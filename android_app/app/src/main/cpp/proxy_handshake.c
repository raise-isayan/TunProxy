// SPDX-License-Identifier: MIT
#include "proxy_handshake.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "auth.h"
#include "http_request.h"
#include "packet.h"

#define REPLY_HEAD_MAX 16384
#define MAX_AUTH_ATTEMPTS 3

static bool put_port(const struct proxy_handshake *h, struct bytebuf *out) {
    uint8_t port[2];
    put_be16(port, h->port);
    return bb_append(out, port, sizeof(port));
}

// RFC 9110 9.3.6
static bool request_http(const struct proxy_handshake *h, struct bytebuf *out) {
    char authority[sizeof(h->host) + 10];
    char credentials[2048];
    bool ipv6 = strchr(h->host, ':') != NULL;
    snprintf(authority, sizeof(authority), ipv6 ? "[%s]:%u" : "%s:%u", h->host, h->port);
    if (auth_build_header("CONNECT", authority, credentials, sizeof(credentials)) <= 0) {
        credentials[0] = '\0';
    }
    return bb_append_str(out, "CONNECT ") && bb_append_str(out, authority) &&
           bb_append_str(out, " HTTP/1.0\r\nHost: ") && bb_append_str(out, authority) &&
           bb_append_str(out, "\r\n") && bb_append_str(out, credentials) &&
           bb_append_str(out, "\r\n");
}

// SOCKS4: VN CD DSTPORT DSTIP USERID NUL, SOCKS4a: DSTIP 0.0.0.1 and the host name at the end
static bool request_socks4(const struct proxy_handshake *h, struct bytebuf *out) {
    uint8_t ip[4] = {0, 0, 0, 1};
    if (strchr(h->host, ':') != NULL) {
        return false; // no IPv6
    }
    bool literal = inet_pton(AF_INET, h->host, ip) == 1;
    return bb_append(out, "\x04\x01", 2) && put_port(h, out) && bb_append(out, ip, 4) &&
           bb_append(out, "", 1) && (literal || bb_append(out, h->host, strlen(h->host) + 1));
}

// RFC 1928 4
static bool request_socks5(const struct proxy_handshake *h, struct bytebuf *out) {
    uint8_t address[16];
    uint8_t name_len = (uint8_t) strlen(h->host);
    bool ok = bb_append(out, "\x05\x01\x00", 3);
    if (inet_pton(AF_INET, h->host, address) == 1) {
        ok = ok && bb_append(out, "\x01", 1) && bb_append(out, address, 4);
    } else if (inet_pton(AF_INET6, h->host, address) == 1) {
        ok = ok && bb_append(out, "\x04", 1) && bb_append(out, address, 16);
    } else {
        ok = ok && bb_append(out, "\x03", 1) && bb_append(out, &name_len, 1) &&
             bb_append(out, h->host, name_len);
    }
    return ok && put_port(h, out);
}

bool handshake_start(struct proxy_handshake *h, struct bytebuf *to_proxy) {
    if (h->host[0] == '\0') {
        return false;
    }
    switch (h->type) {
        case PROXY_HTTP:
            h->step = HS_HTTP_REPLY;
            return request_http(h, to_proxy);
        case PROXY_SOCKS4:
            h->step = HS_SOCKS4_REPLY;
            return request_socks4(h, to_proxy);
        case PROXY_SOCKS5:
            h->step = HS_SOCKS5_METHOD;
            // Offer "no authentication" and, when configured, "username/password"
            return auth_enabled() ? bb_append(to_proxy, "\x05\x02\x00\x02", 4)
                                  : bb_append(to_proxy, "\x05\x01\x00", 3);
    }
    return false;
}

static enum handshake_result receive_http(struct proxy_handshake *h, struct bytebuf *in) {
    size_t head = http_head_length(bb_data(in), in->len);
    if (head == 0) {
        return in->len < REPLY_HEAD_MAX ? HANDSHAKE_PENDING : HANDSHAKE_FAILED;
    }
    h->error = http_status(bb_data(in), head);
    if (h->error >= 200 && h->error < 300) {
        bb_drop(in, head);
        return HANDSHAKE_DONE;
    }
    if (h->error != 407 || !auth_enabled()) {
        return HANDSHAKE_FAILED;
    }
    int stale = 0;
    if (!auth_parse_challenge((const char *) bb_data(in), head, &stale)) {
        return HANDSHAKE_FAILED;
    }
    // A second refusal means wrong credentials, unless only the nonce was expired
    if (h->auth_attempts >= MAX_AUTH_ATTEMPTS || (h->auth_attempts > 0 && !stale)) {
        return HANDSHAKE_FAILED;
    }
    h->auth_attempts++;
    return HANDSHAKE_RECONNECT;
}

static enum handshake_result receive_socks4(struct proxy_handshake *h, struct bytebuf *in) {
    const uint8_t *p = bb_data(in);
    if (in->len < 8) {
        return HANDSHAKE_PENDING;
    }
    h->error = p[1];
    if (p[0] != 0 || p[1] != 0x5A) {
        return HANDSHAKE_FAILED;
    }
    bb_drop(in, 8);
    return HANDSHAKE_DONE;
}

static enum handshake_result receive_socks5(struct proxy_handshake *h, struct bytebuf *in,
                                            struct bytebuf *out) {
    while (in->len >= 2) {
        const uint8_t *p = bb_data(in);
        h->error = p[1];
        if (h->step == HS_SOCKS5_METHOD) {
            if (p[0] != 5) {
                return HANDSHAKE_FAILED;
            }
            if (p[1] == 0) {
                h->step = HS_SOCKS5_REPLY;
                if (!request_socks5(h, out)) {
                    return HANDSHAKE_FAILED;
                }
            } else if (p[1] == 2 && auth_enabled()) {
                uint8_t login[3 + 255 + 255];
                int len = auth_build_socks5_request(login, sizeof(login));
                h->step = HS_SOCKS5_AUTH;
                if (len < 0 || !bb_append(out, login, (size_t) len)) {
                    return HANDSHAKE_FAILED;
                }
            } else {
                return HANDSHAKE_FAILED;
            }
            bb_drop(in, 2);
        } else if (h->step == HS_SOCKS5_AUTH) {
            h->step = HS_SOCKS5_REPLY;
            if (p[1] != 0 || !request_socks5(h, out)) {
                return HANDSHAKE_FAILED;
            }
            bb_drop(in, 2);
        } else {
            // VER REP RSV ATYP BND.ADDR BND.PORT
            if (p[0] != 5 || p[1] != 0) {
                return HANDSHAKE_FAILED;
            }
            if (in->len < 5) {
                break;
            }
            size_t address = p[3] == 1 ? 4 : p[3] == 4 ? 16 : p[3] == 3 ? 1u + p[4] : 0;
            if (address == 0) {
                return HANDSHAKE_FAILED;
            }
            if (in->len < 4 + address + 2) {
                break;
            }
            bb_drop(in, 4 + address + 2);
            return HANDSHAKE_DONE;
        }
    }
    return HANDSHAKE_PENDING;
}

enum handshake_result handshake_receive(struct proxy_handshake *h, struct bytebuf *from_proxy,
                                        struct bytebuf *to_proxy) {
    switch (h->step) {
        case HS_HTTP_REPLY:
            return receive_http(h, from_proxy);
        case HS_SOCKS4_REPLY:
            return receive_socks4(h, from_proxy);
        case HS_SOCKS5_METHOD:
        case HS_SOCKS5_AUTH:
        case HS_SOCKS5_REPLY:
            return receive_socks5(h, from_proxy, to_proxy);
        case HS_IDLE:
            break;
    }
    return HANDSHAKE_FAILED;
}
