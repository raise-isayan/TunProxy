// SPDX-License-Identifier: MIT
#include "engine.h"
#include "log.h"

/*
 * Minimal DHCP server (RFC 2131), always hands out the same lease.
 *
 * Message layout: op(0) htype(1) hlen(2) hops(3) xid(4) secs(8) flags(10)
 * ciaddr(12) yiaddr(16) siaddr(20) giaddr(24) chaddr(28) sname(44) file(108)
 * cookie(236) options(240)
 */

#define OFFSET_YIADDR 16
#define OFFSET_SIADDR 20
#define OFFSET_CHADDR 28
#define OFFSET_COOKIE 236
#define OFFSET_OPTIONS 240
#define REPLY_LEN 500
#define UDP_HEADER_LEN 8
#define MAGIC_COOKIE 0x63825363u

#define BOOTREQUEST 1
#define BOOTREPLY 2

enum dhcp_message {
    DHCP_DISCOVER = 1,
    DHCP_OFFER = 2,
    DHCP_REQUEST = 3,
    DHCP_ACK = 5
};

enum dhcp_option {
    OPTION_PAD = 0,
    OPTION_NETMASK = 1,
    OPTION_ROUTER = 3,
    OPTION_DNS = 6,
    OPTION_LEASE_TIME = 51,
    OPTION_MESSAGE_TYPE = 53,
    OPTION_SERVER_ID = 54,
    OPTION_END = 255
};

static const uint8_t server_address[4] = {10, 1, 10, 1};
static const uint8_t client_address[4] = {10, 1, 10, 2};
static const uint8_t netmask[4] = {255, 255, 255, 0};
static const uint8_t lease_time[4] = {0, 0, 0x0E, 0x10}; // 3600 seconds

static int message_type(const uint8_t *options, size_t len) {
    const uint8_t *end = options + len;
    for (const uint8_t *p = options; p < end && *p != OPTION_END;) {
        if (*p == OPTION_PAD) {
            p++;
            continue;
        }
        if (end - p < 2 || end - p < 2 + p[1]) {
            break;
        }
        if (p[0] == OPTION_MESSAGE_TYPE && p[1] == 1) {
            return p[2];
        }
        p += 2 + p[1];
    }
    return -1;
}

static uint8_t *put_option(uint8_t *p, enum dhcp_option code, const void *value, size_t len) {
    *p++ = (uint8_t) code;
    *p++ = (uint8_t) len;
    memcpy(p, value, len);
    return p + len;
}

bool dhcp_input(struct engine *e, const struct flow_key *key, const uint8_t *data, size_t len) {
    if (key->version != 4 || len < OFFSET_OPTIONS ||
        get_be32(data + OFFSET_COOKIE) != MAGIC_COOKIE ||
        data[1] != 1 || data[2] != 6) { // Ethernet addresses only
        return false;
    }
    if (data[0] != BOOTREQUEST) {
        return true;
    }
    uint8_t answer;
    switch (message_type(data + OFFSET_OPTIONS, len - OFFSET_OPTIONS)) {
        case DHCP_DISCOVER:
            answer = DHCP_OFFER;
            break;
        case DHCP_REQUEST:
            answer = DHCP_ACK;
            break;
        default:
            return true;
    }

    uint8_t *reply = engine_reply_body(e, 4) + UDP_HEADER_LEN;
    memset(reply, 0, REPLY_LEN);
    memcpy(reply, data, 8); // up to and including the transaction id
    reply[0] = BOOTREPLY;
    memcpy(reply + OFFSET_YIADDR, client_address, 4);
    memcpy(reply + OFFSET_SIADDR, server_address, 4);
    memcpy(reply + OFFSET_CHADDR, data + OFFSET_CHADDR, OFFSET_OPTIONS - OFFSET_CHADDR);

    uint8_t *p = reply + OFFSET_OPTIONS;
    p = put_option(p, OPTION_MESSAGE_TYPE, &answer, 1);
    p = put_option(p, OPTION_SERVER_ID, server_address, 4);
    p = put_option(p, OPTION_LEASE_TIME, lease_time, 4);
    p = put_option(p, OPTION_NETMASK, netmask, 4);
    p = put_option(p, OPTION_ROUTER, server_address, 4);
    if (e->config.dhcp_dns_count > 0) {
        p = put_option(p, OPTION_DNS, e->config.dhcp_dns, (size_t) e->config.dhcp_dns_count * 4);
    }
    *p = OPTION_END;

    // The client has no address yet: broadcast the answer
    struct flow_key to = *key;
    memcpy(to.dst, server_address, 4);
    memset(to.src, 0xFF, 4);
    LOGI("DHCP message %d answered", answer);
    udp_reply(e, &to, REPLY_LEN);
    return true;
}
