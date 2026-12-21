// SPDX-License-Identifier: MIT
#include <errno.h>
#include <netinet/in.h>
#include <sys/epoll.h>

#include "engine.h"
#include "log.h"

/*
 * Echo requests are forwarded with the unprivileged "ping" sockets of Linux.
 * The kernel replaces the identifier by one of its own and verifies that the
 * replies match, so the original identifier (kept as source port of the flow)
 * has to be restored.
 */

#define ECHO_HEADER_LEN 8
#define ECHO_IDLE_MS 15000
#define ECHO_MAX (65535 - IP_HEADER_MAX)
#define V4_ECHO_REQUEST 8
#define V6_ECHO_REQUEST 128
#define V4_UNREACHABLE 3
#define CODE_PORT 3
#define QUOTE_LEN 8 // bytes of the datagram behind its IP header, RFC 792

static void icmp_event(struct engine *e, struct flow *f, uint32_t events) {
    (void) events;
    uint8_t *echo = engine_reply_body(e, f->key.version);
    ssize_t n = recv(f->fd, echo, ECHO_MAX, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
        return;
    }
    if (n < ECHO_HEADER_LEN) {
        LOGW("ICMP receive: %s", n < 0 ? strerror(errno) : "short message");
        flow_close(e, f);
        return;
    }
    f->last_active = e->now;
    put_be16(echo + 4, f->key.sport);
    put_be16(echo + 2, 0);
    put_be16(echo + 2, f->key.version == 4
                       ? inet_checksum(echo, (size_t) n)
                       : packet_reply_checksum(&f->key, echo, (size_t) n));
    engine_reply(e, &f->key, (size_t) n);
}

static void icmp_deadline(struct engine *e, struct flow *f) {
    if (f->last_active + ECHO_IDLE_MS <= e->now) {
        flow_close(e, f);
    } else {
        flow_set_deadline(e, f, f->last_active + ECHO_IDLE_MS);
    }
}

static const struct flow_ops icmp_ops = {icmp_event, icmp_deadline, NULL};

void icmp_input(struct engine *e, struct packet *p) {
    bool v4 = p->key.version == 4;
    if (p->len < ECHO_HEADER_LEN || p->body[0] != (v4 ? V4_ECHO_REQUEST : V6_ECHO_REQUEST)) {
        return;
    }
    if (e->fake_dns != NULL && fake_dns_is_fake(&p->key)) {
        return; // there is no host to ask
    }
    p->key.sport = get_be16(p->body + 4);

    struct flow *f = flow_find(e, &p->key);
    if (f == NULL) {
        f = flow_create(e, &p->key, &icmp_ops, sizeof(*f));
        if (f == NULL) {
            return;
        }
        int fd = engine_socket(e, v4 ? AF_INET : AF_INET6, SOCK_DGRAM,
                               v4 ? IPPROTO_ICMP : IPPROTO_ICMPV6);
        if (fd < 0) {
            flow_close(e, f);
            return;
        }
        flow_set_fd(e, f, fd);
        flow_set_interest(e, f, EPOLLIN);
        flow_set_deadline(e, f, e->now + ECHO_IDLE_MS);
    }
    f->last_active = e->now;

    struct sockaddr_storage to;
    socklen_t to_len = flow_remote_address(&p->key, &to);
    // The kernel computes the checksum
    if (sendto(f->fd, p->body, p->len, MSG_NOSIGNAL, (struct sockaddr *) &to, to_len) < 0 &&
        errno != EAGAIN && errno != EINTR) {
        LOGW("ICMP send: %s", strerror(errno));
        flow_close(e, f);
    }
}

void icmp_port_unreachable(struct engine *e, const struct packet *p) {
    if (p->key.version != 4 || p->len < QUOTE_LEN) {
        return;
    }
    struct flow_key key = p->key;
    key.proto = PROTO_ICMP;
    uint8_t *icmp = engine_reply_body(e, 4);
    put_be32(icmp, V4_UNREACHABLE << 24 | CODE_PORT << 16);
    put_be32(icmp + 4, 0);

    // The quoted header points from the application to the remote side
    struct flow_key quoted = p->key;
    memcpy(quoted.src, p->key.dst, sizeof(quoted.src));
    memcpy(quoted.dst, p->key.src, sizeof(quoted.dst));
    uint8_t *quote = icmp + ECHO_HEADER_LEN;
    packet_write_reply_header(quote, &quoted, p->len);
    memcpy(quote + IPV4_HEADER_LEN, p->body, QUOTE_LEN);

    size_t len = ECHO_HEADER_LEN + IPV4_HEADER_LEN + QUOTE_LEN;
    put_be16(icmp + 2, inet_checksum(icmp, len));
    engine_reply(e, &key, len);
}
