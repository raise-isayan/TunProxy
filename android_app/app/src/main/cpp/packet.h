// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_PACKET_H
#define TUNPROXY_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17
#define PROTO_ICMPV6 58

#define IPV4_HEADER_LEN 20
#define IPV6_HEADER_LEN 40
#define IP_HEADER_MAX IPV6_HEADER_LEN

/*
 * Identifies a conversation as seen by the application: src is the local
 * application, dst the remote peer. Ports are in host byte order. IPv4
 * addresses occupy the first 4 bytes, the rest is zero. The struct has no
 * padding, so that it can be hashed and compared as raw bytes.
 */
struct flow_key {
    uint8_t version; // 4 or 6
    uint8_t proto;
    uint16_t sport;
    uint16_t dport;
    uint8_t src[16];
    uint8_t dst[16];
};

// A parsed packet read from the tun device. Ports in the key are not filled in.
struct packet {
    struct flow_key key;
    const uint8_t *body; // transport header and payload
    size_t len;
};

static inline uint16_t get_be16(const uint8_t *p) {
    return (uint16_t) (p[0] << 8 | p[1]);
}

static inline uint32_t get_be32(const uint8_t *p) {
    return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    put_be16(p, (uint16_t) (v >> 16));
    put_be16(p + 2, (uint16_t) v);
}

static inline size_t ip_header_len(int version) {
    return version == 4 ? IPV4_HEADER_LEN : IPV6_HEADER_LEN;
}

static inline size_t ip_addr_len(int version) {
    return version == 4 ? 4 : 16;
}

// Returns false for packets that are malformed, fragmented or not understood
bool packet_parse(const uint8_t *data, size_t len, struct packet *out);

// Write the IP header of a packet that answers the flow (remote to application)
void packet_write_reply_header(uint8_t *out, const struct flow_key *key, size_t body_len);

// Transport checksum including the pseudo header of a packet answering the flow.
// The checksum field within the body must be zero.
uint16_t packet_reply_checksum(const struct flow_key *key, const uint8_t *body, size_t len);

// RFC 1071 checksum without pseudo header
uint16_t inet_checksum(const uint8_t *data, size_t len);

#endif
