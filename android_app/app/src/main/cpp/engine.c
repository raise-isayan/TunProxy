// SPDX-License-Identifier: MIT
#include "engine.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "log.h"

#define MAX_FLOWS 1000
#define RESERVED_FILES 128   // file descriptors left for the rest of the application
#define EVICT_IDLE_MS 30000  // when full, flows idle for this long make room for new ones
#define EVENT_BATCH 64
#define PACKET_BATCH 128     // packets read before looking at the sockets again
#define NO_DEADLINE INT64_MAX

static int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Flow table

static struct flow **bucket_of(struct engine *e, const struct flow_key *key) {
    // FNV-1a
    const uint8_t *p = (const uint8_t *) key;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof(*key); i++) {
        h = (h ^ p[i]) * 16777619u;
    }
    return &e->buckets[(h ^ h >> 16) & (FLOW_BUCKETS - 1)];
}

struct flow *flow_find(struct engine *e, const struct flow_key *key) {
    struct flow *f = *bucket_of(e, key);
    while (f != NULL && memcmp(&f->key, key, sizeof(*key)) != 0) {
        f = f->hash_next;
    }
    return f;
}

static bool evict_idle_flow(struct engine *e) {
    struct flow *oldest = NULL;
    for (struct flow *f = e->flows; f != NULL; f = f->next) {
        if (oldest == NULL || f->last_active < oldest->last_active) {
            oldest = f;
        }
    }
    if (oldest == NULL || e->now - oldest->last_active < EVICT_IDLE_MS) {
        return false;
    }
    flow_close(e, oldest);
    return true;
}

struct flow *flow_create(struct engine *e, const struct flow_key *key, const struct flow_ops *ops,
                         size_t size) {
    if (e->flow_count >= e->flow_limit && !evict_idle_flow(e)) {
        LOGW("Too many connections (%d)", e->flow_count);
        return NULL;
    }
    struct flow *f = calloc(1, size);
    if (f == NULL) {
        return NULL;
    }
    f->key = *key;
    f->ops = ops;
    f->fd = -1;
    f->last_active = e->now;
    f->deadline = NO_DEADLINE;

    struct flow **bucket = bucket_of(e, key);
    f->hash_next = *bucket;
    *bucket = f;
    f->next = e->flows;
    if (e->flows != NULL) {
        e->flows->prev = f;
    }
    e->flows = f;
    e->flow_count++;
    return f;
}

void flow_close(struct engine *e, struct flow *f) {
    if (f->closed) {
        return;
    }
    f->closed = true;
    flow_set_fd(e, f, -1);

    struct flow **link = bucket_of(e, &f->key);
    while (*link != f) {
        link = &(*link)->hash_next;
    }
    *link = f->hash_next;

    if (f->prev != NULL) {
        f->prev->next = f->next;
    } else {
        e->flows = f->next;
    }
    if (f->next != NULL) {
        f->next->prev = f->prev;
    }
    e->flow_count--;

    // Pending events and callers may still refer to the flow
    f->hash_next = e->closed;
    e->closed = f;
}

static void free_closed_flows(struct engine *e) {
    while (e->closed != NULL) {
        struct flow *f = e->closed;
        e->closed = f->hash_next;
        if (f->ops->release != NULL) {
            f->ops->release(f);
        }
        free(f);
    }
}

void flow_set_fd(struct engine *e, struct flow *f, int fd) {
    if (f->fd >= 0) {
        flow_set_interest(e, f, 0);
        close(f->fd);
    }
    f->interest = 0;
    f->fd = fd;
}

void flow_set_interest(struct engine *e, struct flow *f, uint32_t events) {
    if (f->fd < 0 || events == f->interest) {
        return;
    }
    // Without interest the socket is removed, because errors and hang-ups would
    // be reported over and over otherwise
    int op = events == 0 ? EPOLL_CTL_DEL : f->interest == 0 ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    struct epoll_event ev = {.events = events, .data.ptr = f};
    if (epoll_ctl(e->epoll, op, f->fd, &ev) != 0) {
        LOGE("epoll_ctl %d: %s", op, strerror(errno));
        return;
    }
    f->interest = events;
}

void flow_set_deadline(struct engine *e, struct flow *f, int64_t deadline) {
    f->deadline = deadline;
    if (deadline < e->next_deadline) {
        e->next_deadline = deadline;
    }
}

static void run_deadlines(struct engine *e) {
    if (e->now < e->next_deadline) {
        return;
    }
    e->next_deadline = NO_DEADLINE;
    struct flow *next;
    for (struct flow *f = e->flows; f != NULL; f = next) {
        next = f->next;
        if (f->deadline <= e->now) {
            f->deadline = NO_DEADLINE;
            f->ops->on_deadline(e, f);
        } else if (f->deadline < e->next_deadline) {
            e->next_deadline = f->deadline;
        }
    }
}

// Sockets and packets

int engine_socket(struct engine *e, int family, int type, int protocol) {
    int fd = socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
    if (fd < 0) {
        LOGE("socket: %s", strerror(errno));
        return -1;
    }
    if (!e->config.protect(e->config.protect_context, fd)) {
        LOGE("The socket could not be excluded from the VPN");
        close(fd);
        return -1;
    }
    return fd;
}

socklen_t flow_remote_address(const struct flow_key *key, struct sockaddr_storage *out) {
    memset(out, 0, sizeof(*out));
    if (key->version == 4) {
        struct sockaddr_in *sin = (struct sockaddr_in *) out;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(key->dport);
        memcpy(&sin->sin_addr, key->dst, 4);
        return sizeof(*sin);
    }
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) out;
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(key->dport);
    memcpy(&sin6->sin6_addr, key->dst, 16);
    return sizeof(*sin6);
}

bool engine_reply(struct engine *e, const struct flow_key *key, size_t body_len) {
    size_t len = ip_header_len(key->version) + body_len;
    packet_write_reply_header(e->packet, key, body_len);
    ssize_t n = write(e->config.tun, e->packet, len);
    if (n != (ssize_t) len) {
        LOGW("tun write %zd/%zu: %s", n, len, n < 0 ? strerror(errno) : "");
        return false;
    }
    return true;
}

// Returns false when the device can not be used any more
static bool read_tun(struct engine *e) {
    uint8_t buffer[TUN_MTU];
    for (int i = 0; i < PACKET_BATCH; i++) {
        ssize_t n = read(e->config.tun, buffer, sizeof(buffer));
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                return true;
            }
            LOGE("tun read: %s", n < 0 ? strerror(errno) : "end of file");
            return false;
        }
        struct packet p;
        if (!packet_parse(buffer, (size_t) n, &p)) {
            continue;
        }
        if (p.key.proto == PROTO_TCP) {
            tcp_input(e, &p);
        } else if (p.key.proto == PROTO_UDP) {
            udp_input(e, &p);
        } else if (p.key.proto == (p.key.version == 4 ? PROTO_ICMP : PROTO_ICMPV6)) {
            icmp_input(e, &p);
        }
    }
    return true;
}

// Life cycle

static int flow_limit(void) {
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        return MAX_FLOWS / 4;
    }
    if (limit.rlim_cur < limit.rlim_max) {
        limit.rlim_cur = limit.rlim_max;
        setrlimit(RLIMIT_NOFILE, &limit);
        getrlimit(RLIMIT_NOFILE, &limit);
    }
    if (limit.rlim_cur >= MAX_FLOWS + RESERVED_FILES) {
        return MAX_FLOWS;
    }
    return limit.rlim_cur > 2 * RESERVED_FILES ? (int) (limit.rlim_cur - RESERVED_FILES)
                                               : RESERVED_FILES;
}

static bool watch(struct engine *e, int fd, void *tag) {
    struct epoll_event ev = {.events = EPOLLIN, .data.ptr = tag};
    return epoll_ctl(e->epoll, EPOLL_CTL_ADD, fd, &ev) == 0;
}

struct engine *engine_create(const struct engine_config *config) {
    struct engine *e = calloc(1, sizeof(*e));
    if (e == NULL) {
        return NULL;
    }
    e->config = *config;
    e->flow_limit = flow_limit();
    e->next_deadline = NO_DEADLINE;
    e->epoll = epoll_create1(EPOLL_CLOEXEC);
    e->stop_event = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    e->fake_dns = config->proxy_dns ? fake_dns_create() : NULL;
    int flags = fcntl(config->tun, F_GETFL);
    if ((config->proxy_dns && e->fake_dns == NULL) || e->epoll < 0 || e->stop_event < 0 || flags < 0 ||
        fcntl(config->tun, F_SETFL, flags | O_NONBLOCK) != 0 ||
        !watch(e, e->stop_event, &e->stop_event) || !watch(e, config->tun, &e->config.tun)) {
        LOGE("Engine setup: %s", strerror(errno));
        engine_destroy(e);
        return NULL;
    }
    return e;
}

static int wait_time(const struct engine *e) {
    if (e->next_deadline == NO_DEADLINE) {
        return -1;
    }
    int64_t ms = e->next_deadline - monotonic_ms();
    return ms < 0 ? 0 : ms > 3600000 ? 3600000 : (int) ms;
}

void engine_run(struct engine *e) {
    LOGI("Engine started, at most %d connections", e->flow_limit);
    for (;;) {
        struct epoll_event events[EVENT_BATCH];
        int n = epoll_wait(e->epoll, events, EVENT_BATCH, wait_time(e));
        if (n < 0 && errno != EINTR) {
            LOGE("epoll_wait: %s", strerror(errno));
            return;
        }
        e->now = monotonic_ms();
        for (int i = 0; i < n; i++) {
            void *tag = events[i].data.ptr;
            if (tag == &e->stop_event) {
                LOGI("Engine stopped");
                return;
            }
            if (tag == &e->config.tun) {
                if (!read_tun(e)) {
                    return;
                }
                continue;
            }
            struct flow *f = tag;
            if (!f->closed) {
                f->ops->on_event(e, f, events[i].events);
            }
        }
        run_deadlines(e);
        free_closed_flows(e);
    }
}

void engine_stop(struct engine *e) {
    eventfd_write(e->stop_event, 1);
}

void engine_destroy(struct engine *e) {
    while (e->flows != NULL) {
        flow_close(e, e->flows);
    }
    free_closed_flows(e);
    if (e->epoll >= 0) {
        close(e->epoll);
    }
    if (e->stop_event >= 0) {
        close(e->stop_event);
    }
    fake_dns_destroy(e->fake_dns);
    free(e);
}
