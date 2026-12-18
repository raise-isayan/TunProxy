// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_PROXY_HANDSHAKE_H
#define TUNPROXY_PROXY_HANDSHAKE_H

#include <stdbool.h>
#include <stdint.h>

#include "bytebuf.h"

// Must match MyApplication.ProxyType ordinal
enum proxy_type {
    PROXY_HTTP = 0,
    PROXY_SOCKS5 = 1,
    PROXY_SOCKS4 = 2
};

enum handshake_step {
    HS_IDLE,
    HS_HTTP_REPLY,
    HS_SOCKS4_REPLY,
    HS_SOCKS5_METHOD,
    HS_SOCKS5_AUTH,
    HS_SOCKS5_REPLY
};

enum handshake_result {
    HANDSHAKE_PENDING,   // more data from the proxy is needed
    HANDSHAKE_DONE,      // the tunnel is open
    HANDSHAKE_RECONNECT, // connect again and restart, credentials are known now
    HANDSHAKE_FAILED
};

/*
 * Asks a proxy to open a tunnel. Does not perform any I/O: data for the proxy
 * is appended to a buffer, data from the proxy is taken from a buffer.
 */
struct proxy_handshake {
    enum proxy_type type;
    enum handshake_step step;
    char host[256]; // host name or IP literal
    uint16_t port;
    int auth_attempts;
    int error; // reply code of the proxy, for logging
};

// Begin (or restart) the handshake, returns false when the destination is not supported
bool handshake_start(struct proxy_handshake *h, struct bytebuf *to_proxy);

// Process received data. Data following the proxy reply is left in from_proxy.
enum handshake_result handshake_receive(struct proxy_handshake *h, struct bytebuf *from_proxy,
                                        struct bytebuf *to_proxy);

#endif
