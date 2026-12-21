// SPDX-License-Identifier: MIT
#include <jni.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#include "auth.h"
#include "engine.h"
#include "log.h"

struct runner {
    pthread_t thread;
    struct engine *engine;
    JNIEnv *env; // of the engine thread
    jobject service;
    jmethodID protect;
};

static JavaVM *java_vm;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct runner *active; // protected by lock

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;
    java_vm = vm;
    return JNI_VERSION_1_6;
}

static bool protect_socket(void *context, int fd) {
    struct runner *r = context;
    jboolean ok = (*r->env)->CallBooleanMethod(r->env, r->service, r->protect, (jint) fd);
    if ((*r->env)->ExceptionCheck(r->env)) {
        (*r->env)->ExceptionDescribe(r->env);
        (*r->env)->ExceptionClear(r->env);
        return false;
    }
    return ok == JNI_TRUE;
}

static void *run(void *arg) {
    struct runner *r = arg;
    JavaVMAttachArgs args = {JNI_VERSION_1_6, "tunproxy", NULL};
    if ((*java_vm)->AttachCurrentThread(java_vm, &r->env, &args) != JNI_OK) {
        LOGE("AttachCurrentThread failed");
        return NULL;
    }
    engine_run(r->engine);
    (*java_vm)->DetachCurrentThread(java_vm);
    return NULL;
}

static void copy_string(JNIEnv *env, jstring string, char *out, size_t size) {
    const char *chars = (*env)->GetStringUTFChars(env, string, NULL);
    snprintf(out, size, "%s", chars != NULL ? chars : "");
    if (chars != NULL) {
        (*env)->ReleaseStringUTFChars(env, string, chars);
    }
}

static bool set_proxy(struct engine_config *config, const char *ip, int port) {
    char service[8];
    struct addrinfo hints = {
            .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV, .ai_socktype = SOCK_STREAM
    };
    struct addrinfo *info;
    snprintf(service, sizeof(service), "%d", port);
    if (getaddrinfo(ip, service, &hints, &info) != 0) {
        return false;
    }
    memcpy(&config->proxy, info->ai_addr, info->ai_addrlen);
    config->proxy_len = info->ai_addrlen;
    config->proxy_port = (uint16_t) port;
    freeaddrinfo(info);
    return true;
}

static void set_dhcp_dns(JNIEnv *env, struct engine_config *config, jobjectArray servers) {
    jsize count = (*env)->GetArrayLength(env, servers);
    for (jsize i = 0; i < count && config->dhcp_dns_count < DHCP_DNS_MAX; i++) {
        char ip[INET_ADDRSTRLEN];
        jstring server = (*env)->GetObjectArrayElement(env, servers, i);
        copy_string(env, server, ip, sizeof(ip));
        (*env)->DeleteLocalRef(env, server);
        if (inet_pton(AF_INET, ip, config->dhcp_dns[config->dhcp_dns_count]) == 1) {
            config->dhcp_dns_count++;
        }
    }
}

static void set_credentials(JNIEnv *env, jstring user, jstring password, jstring challenge) {
    const char *u = (*env)->GetStringUTFChars(env, user, NULL);
    const char *p = (*env)->GetStringUTFChars(env, password, NULL);
    const char *c = (*env)->GetStringUTFChars(env, challenge, NULL);
    auth_init(u, p);
    if (auth_enabled() && c != NULL && c[0] != '\0') {
        auth_parse_challenge(c, strlen(c), NULL);
    }
    if (u != NULL) (*env)->ReleaseStringUTFChars(env, user, u);
    if (p != NULL) (*env)->ReleaseStringUTFChars(env, password, p);
    if (c != NULL) (*env)->ReleaseStringUTFChars(env, challenge, c);
}

static void destroy(JNIEnv *env, struct runner *r) {
    if (r->engine != NULL) {
        engine_destroy(r->engine);
    }
    (*env)->DeleteGlobalRef(env, r->service);
    free(r);
}

static struct runner *launch(JNIEnv *env, jobject service, struct engine_config *config) {
    struct runner *r = calloc(1, sizeof(*r));
    if (r == NULL) {
        return NULL;
    }
    r->service = (*env)->NewGlobalRef(env, service);
    r->protect = (*env)->GetMethodID(env, (*env)->GetObjectClass(env, service), "protect", "(I)Z");
    config->protect = protect_socket;
    config->protect_context = r;
    if (r->service != NULL && r->protect != NULL &&
        (r->engine = engine_create(config)) != NULL &&
        pthread_create(&r->thread, NULL, run, r) == 0) {
        return r;
    }
    destroy(env, r);
    return NULL;
}

JNIEXPORT jint JNICALL
Java_tun_proxy_service_Tun2HttpVpnService_nativeMtu(JNIEnv *env, jclass type) {
    (void) env;
    (void) type;
    return TUN_MTU;
}

JNIEXPORT jboolean JNICALL
Java_tun_proxy_service_Tun2HttpVpnService_nativeStart(
        JNIEnv *env, jobject service, jint tun, jstring proxy_ip, jint proxy_port, jint proxy_type,
        jstring user, jstring password, jstring challenge, jobjectArray dhcp_dns,
        jboolean proxy_dns) {
    struct engine_config config = {.tun = tun, .proxy_type = (enum proxy_type) proxy_type};
    char ip[128];
    copy_string(env, proxy_ip, ip, sizeof(ip));
    if (!set_proxy(&config, ip, proxy_port)) {
        LOGE("Invalid proxy address %s", ip);
        return JNI_FALSE;
    }
    set_dhcp_dns(env, &config, dhcp_dns);
    config.proxy_dns = proxy_dns == JNI_TRUE;

    pthread_mutex_lock(&lock);
    if (active == NULL) {
        // Only the engine thread uses the credentials once it is running
        set_credentials(env, user, password, challenge);
        active = launch(env, service, &config);
    } else {
        LOGE("Already running");
    }
    bool ok = active != NULL;
    pthread_mutex_unlock(&lock);
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_tun_proxy_service_Tun2HttpVpnService_nativeStop(JNIEnv *env, jclass type) {
    (void) type;
    pthread_mutex_lock(&lock);
    struct runner *r = active;
    active = NULL;
    if (r != NULL) {
        engine_stop(r->engine);
        pthread_join(r->thread, NULL);
        destroy(env, r);
    }
    pthread_mutex_unlock(&lock);
}
