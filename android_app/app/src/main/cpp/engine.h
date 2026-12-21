// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_ENGINE_H
#define TUNPROXY_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "fake_dns.h"
#include "packet.h"
#include "proxy_handshake.h"

#define TUN_MTU 10000
#define DHCP_DNS_MAX 2
#define FLOW_BUCKETS 1024 // power of two

struct engine_config {
    int tun; // owned by the caller
    struct sockaddr_storage proxy;
    socklen_t proxy_len;
    uint16_t proxy_port;
    enum proxy_type proxy_type;
    uint8_t dhcp_dns[DHCP_DNS_MAX][4];
    int dhcp_dns_count;
    bool proxy_dns; // names are resolved by the proxy, see fake_dns.h
    // Exclude a socket from the VPN, called on the engine thread
    bool (*protect)(void *context, int fd);
    void *protect_context;
};

struct engine;
struct flow;

struct flow_ops {
    void (*on_event)(struct engine *e, struct flow *f, uint32_t events);
    // Called when the deadline has passed. Set a new one, or call flow_close.
    void (*on_deadline)(struct engine *e, struct flow *f);
    void (*release)(struct flow *f);
};

// Common part of all conversations, first member of the protocol specific structs
struct flow {
    struct flow_key key;
    const struct flow_ops *ops;
    int fd;
    uint32_t interest; // registered epoll events, 0 when not registered
    int64_t last_active;
    int64_t deadline;
    bool closed;
    struct flow *hash_next;
    struct flow *prev, *next;
};

struct engine {
    struct engine_config config;
    int epoll;
    int stop_event;
    int64_t now; // monotonic milliseconds, updated once per loop
    int64_t next_deadline;
    struct flow *buckets[FLOW_BUCKETS];
    struct flow *flows;
    struct flow *closed;
    int flow_count;
    int flow_limit;
    struct fake_dns *fake_dns; // NULL unless proxy_dns is set
    uint8_t packet[IP_HEADER_MAX + 65536];
};

struct engine *engine_create(const struct engine_config *config);

// Process events until engine_stop is called or the tun device fails
void engine_run(struct engine *e);

// Can be called from any thread
void engine_stop(struct engine *e);

void engine_destroy(struct engine *e);

// For the protocol handlers

struct flow *flow_find(struct engine *e, const struct flow_key *key);

// Allocate (size includes the common part) and register a flow, NULL when there are too many
struct flow *flow_create(struct engine *e, const struct flow_key *key, const struct flow_ops *ops,
                         size_t size);

// Close the socket and forget the flow, the memory is freed after the current events
void flow_close(struct engine *e, struct flow *f);

void flow_set_fd(struct engine *e, struct flow *f, int fd);

void flow_set_interest(struct engine *e, struct flow *f, uint32_t events);

void flow_set_deadline(struct engine *e, struct flow *f, int64_t deadline);

// Open a non-blocking socket that bypasses the VPN, -1 on failure
int engine_socket(struct engine *e, int family, int type, int protocol);

// Location for the body of the packet passed to engine_reply
static inline uint8_t *engine_reply_body(struct engine *e, int version) {
    return e->packet + ip_header_len(version);
}

// Send a packet from the remote side of the flow to the application
bool engine_reply(struct engine *e, const struct flow_key *key, size_t body_len);

socklen_t flow_remote_address(const struct flow_key *key, struct sockaddr_storage *out);

void tcp_input(struct engine *e, struct packet *p);

void udp_input(struct engine *e, struct packet *p);

void icmp_input(struct engine *e, struct packet *p);

// Tell the application that nobody listens on the port of an IPv4 datagram
void icmp_port_unreachable(struct engine *e, const struct packet *p);

// Answer a DHCP request, returns false when the datagram should be forwarded instead
bool dhcp_input(struct engine *e, const struct flow_key *key, const uint8_t *data, size_t len);

// Fill in the UDP header for the payload at offset 8 of the reply body, and send it
bool udp_reply(struct engine *e, const struct flow_key *key, size_t payload_len);

#endif
