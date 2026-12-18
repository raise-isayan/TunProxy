// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_LOG_H
#define TUNPROXY_LOG_H

#include <android/log.h>

#define LOG_TAG "tunproxy"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#endif
