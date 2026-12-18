// SPDX-License-Identifier: MIT
#include "packet.h"

#define DEFAULT_TTL 64

// Sum of big endian 16 bit words (RFC 1071), folded later
static uint64_t sum_words(uint64_t sum, const uint8_t *data, size_t len) {
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        sum += get_be16(data + i);
    }
    if (i < len) {
        sum += (uint64_t) data[i] << 8;
    }
    return sum;
}

static uint16_t fold_complement(uint64_t sum) {
    while (sum > 0xFFFF) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t) ~sum;
}

uint16_t inet_checksum(const uint8_t *data, size_t len) {
    return fold_complement(sum_words(0, data, len));
}

uint16_t packet_reply_checksum(const struct flow_key *key, const uint8_t *body, size_t len) {
    // Addition is commutative: the IPv4 and IPv6 pseudo headers give the same
    // sum as adding the addresses, the protocol and the length separately
    size_t alen = ip_addr_len(key->version);
    uint64_t sum = (uint64_t) key->proto + (len >> 16) + (len & 0xFFFF);
    sum = sum_words(sum, key->src, alen);
    sum = sum_words(sum, key->dst, alen);
    return fold_complement(sum_words(sum, body, len));
}

static bool parse_ipv4(const uint8_t *data, size_t len, struct packet *out) {
    if (len < IPV4_HEADER_LEN) {
        return false;
    }
    size_t header = (size_t) (data[0] & 0x0F) * 4;
    size_t total = get_be16(data + 2);
    if (header < IPV4_HEADER_LEN || total < header || total > len) {
        return false;
    }
    if (get_be16(data + 6) & 0x3FFF) { // more fragments, or fragment offset
        return false;
    }
    out->key.proto = data[9];
    memcpy(out->key.src, data + 12, 4);
    memcpy(out->key.dst, data + 16, 4);
    out->body = data + header;
    out->len = total - header;
    return true;
}

static bool parse_ipv6(const uint8_t *data, size_t len, struct packet *out) {
    if (len < IPV6_HEADER_LEN) {
        return false;
    }
    size_t end = IPV6_HEADER_LEN + (size_t) get_be16(data + 4);
    if (end > len) {
        return false;
    }
    uint8_t next = data[6];
    size_t pos = IPV6_HEADER_LEN;
    // Options that precede the transport header: hop-by-hop, routing, destination.
    // Other extension headers (fragments, IPsec) are left as "unknown protocol".
    while (next == 0 || next == 43 || next == 60) {
        if (pos + 8 > end) {
            return false;
        }
        next = data[pos];
        pos += ((size_t) data[pos + 1] + 1) * 8;
    }
    if (pos > end) {
        return false;
    }
    out->key.proto = next;
    memcpy(out->key.src, data + 8, 16);
    memcpy(out->key.dst, data + 24, 16);
    out->body = data + pos;
    out->len = end - pos;
    return true;
}

bool packet_parse(const uint8_t *data, size_t len, struct packet *out) {
    memset(out, 0, sizeof(*out));
    if (len == 0) {
        return false;
    }
    out->key.version = data[0] >> 4;
    switch (out->key.version) {
        case 4:
            return parse_ipv4(data, len, out);
        case 6:
            return parse_ipv6(data, len, out);
        default:
            return false;
    }
}

void packet_write_reply_header(uint8_t *out, const struct flow_key *key, size_t body_len) {
    if (key->version == 4) {
        memset(out, 0, IPV4_HEADER_LEN);
        out[0] = 0x45;
        put_be16(out + 2, (uint16_t) (IPV4_HEADER_LEN + body_len));
        out[8] = DEFAULT_TTL;
        out[9] = key->proto;
        memcpy(out + 12, key->dst, 4);
        memcpy(out + 16, key->src, 4);
        put_be16(out + 10, inet_checksum(out, IPV4_HEADER_LEN));
    } else {
        memset(out, 0, IPV6_HEADER_LEN);
        out[0] = 0x60;
        put_be16(out + 4, (uint16_t) body_len);
        out[6] = key->proto;
        out[7] = DEFAULT_TTL;
        memcpy(out + 8, key->dst, 16);
        memcpy(out + 24, key->src, 16);
    }
}
