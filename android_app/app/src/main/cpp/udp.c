// SPDX-License-Identifier: MIT
#include <errno.h>
#include <netinet/in.h>
#include <sys/epoll.h>

#include "engine.h"
#include "log.h"

#define UDP_HEADER_LEN 8
#define PORT_DNS 53
#define PORT_DHCP_SERVER 67
#define PORT_DHCP_CLIENT 68
#define DNS_IDLE_MS 15000
#define UDP_IDLE_MS 300000
#define UDP_PAYLOAD_MAX (65535 - IP_HEADER_MAX - UDP_HEADER_LEN)
#define READ_BATCH 32

struct udp_flow {
    struct flow base;
    bool group;          // broadcast or multicast, anybody may answer
    uint32_t unanswered; // DNS queries
};

static int64_t idle_limit(const struct flow *f) {
    return f->key.dport == PORT_DNS ? DNS_IDLE_MS : UDP_IDLE_MS;
}

static bool is_expected_sender(const struct udp_flow *u, const struct sockaddr_storage *from) {
    const struct flow_key *key = &u->base.key;
    if (u->group) {
        return true;
    }
    if (from->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *) from;
        return memcmp(&sin->sin_addr, key->dst, 4) == 0 && ntohs(sin->sin_port) == key->dport;
    }
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) from;
    return memcmp(&sin6->sin6_addr, key->dst, 16) == 0 && ntohs(sin6->sin6_port) == key->dport;
}

bool udp_reply(struct engine *e, const struct flow_key *key, size_t payload_len) {
    uint8_t *udp = engine_reply_body(e, key->version);
    size_t len = UDP_HEADER_LEN + payload_len;
    put_be16(udp, key->dport);
    put_be16(udp + 2, key->sport);
    put_be16(udp + 4, (uint16_t) len);
    put_be16(udp + 6, 0);
    uint16_t checksum = packet_reply_checksum(key, udp, len);
    put_be16(udp + 6, checksum != 0 ? checksum : 0xFFFF); // zero means "no checksum"
    return engine_reply(e, key, len);
}

static void udp_event(struct engine *e, struct flow *f, uint32_t events) {
    struct udp_flow *u = (struct udp_flow *) f;
    (void) events; // errors are returned by recvfrom
    for (int i = 0; i < READ_BATCH; i++) {
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        uint8_t *payload = engine_reply_body(e, f->key.version) + UDP_HEADER_LEN;
        ssize_t n = recvfrom(f->fd, payload, UDP_PAYLOAD_MAX, 0,
                             (struct sockaddr *) &from, &from_len);
        if (n < 0) {
            if (errno != EAGAIN && errno != EINTR) {
                LOGW("UDP receive: %s", strerror(errno));
                flow_close(e, f);
            }
            return;
        }
        if (!is_expected_sender(u, &from)) {
            continue;
        }
        f->last_active = e->now;
        udp_reply(e, &f->key, (size_t) n);

        // Resolvers use a new port for nearly every query: do not keep the sockets around
        if (f->key.dport == PORT_DNS && (u->unanswered == 0 || --u->unanswered == 0)) {
            flow_close(e, f);
            return;
        }
    }
}

static void udp_deadline(struct engine *e, struct flow *f) {
    int64_t end = f->last_active + idle_limit(f);
    if (end <= e->now) {
        flow_close(e, f);
    } else {
        flow_set_deadline(e, f, end);
    }
}

static const struct flow_ops udp_ops = {udp_event, udp_deadline, NULL};

static void join_group(struct udp_flow *u) {
    int on = 1;
    const struct flow_key *key = &u->base.key;
    if (key->version == 4) {
        u->group = get_be32(key->dst) == INADDR_BROADCAST || (key->dst[0] & 0xF0) == 0xE0;
        if (u->group) {
            setsockopt(u->base.fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
        }
    } else if (key->dst[0] == 0xFF) {
        struct ipv6_mreq group = {0};
        memcpy(&group.ipv6mr_multiaddr, key->dst, 16);
        u->group = true;
        if (setsockopt(u->base.fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &group, sizeof(group)) != 0) {
            LOGW("UDP multicast: %s", strerror(errno));
        }
    }
}

static struct udp_flow *udp_open(struct engine *e, const struct flow_key *key) {
    struct udp_flow *u = (struct udp_flow *) flow_create(e, key, &udp_ops, sizeof(*u));
    if (u == NULL) {
        return NULL;
    }
    int fd = engine_socket(e, key->version == 4 ? AF_INET : AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        flow_close(e, &u->base);
        return NULL;
    }
    flow_set_fd(e, &u->base, fd);
    join_group(u);
    flow_set_interest(e, &u->base, EPOLLIN);
    flow_set_deadline(e, &u->base, e->now + idle_limit(&u->base));
    return u;
}

void udp_input(struct engine *e, struct packet *p) {
    if (p->len < UDP_HEADER_LEN) {
        return;
    }
    size_t len = get_be16(p->body + 4);
    if (len < UDP_HEADER_LEN || len > p->len) {
        return;
    }
    p->key.sport = get_be16(p->body);
    p->key.dport = get_be16(p->body + 2);
    const uint8_t *payload = p->body + UDP_HEADER_LEN;
    len -= UDP_HEADER_LEN;

    if ((p->key.sport == PORT_DHCP_CLIENT || p->key.dport == PORT_DHCP_SERVER) &&
        dhcp_input(e, &p->key, payload, len)) {
        return;
    }

    if (e->fake_dns != NULL) {
        if (p->key.dport == PORT_DNS) {
            uint8_t *reply = engine_reply_body(e, p->key.version) + UDP_HEADER_LEN;
            size_t reply_len = fake_dns_answer(e->fake_dns, payload, len, reply);
            if (reply_len > 0) {
                udp_reply(e, &p->key, reply_len);
            }
            return;
        }
        if (fake_dns_is_fake(&p->key)) {
            // The proxy relays TCP only. The error makes applications give up QUIC at once.
            icmp_port_unreachable(e, p);
            return;
        }
    }

    struct udp_flow *u = (struct udp_flow *) flow_find(e, &p->key);
    if (u == NULL && (u = udp_open(e, &p->key)) == NULL) {
        return;
    }
    u->base.last_active = e->now;

    struct sockaddr_storage to;
    socklen_t to_len = flow_remote_address(&p->key, &to);
    ssize_t n = sendto(u->base.fd, payload, len, MSG_NOSIGNAL, (struct sockaddr *) &to, to_len);
    if (n >= 0) {
        u->unanswered++;
    } else if (errno != EAGAIN && errno != EINTR) {
        LOGW("UDP send: %s", strerror(errno));
        flow_close(e, &u->base);
    }
}
