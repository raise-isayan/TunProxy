// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_SNI_H
#define TUNPROXY_SNI_H

#include <stddef.h>
#include <stdint.h>

enum sni_result {
    SNI_NOT_TLS,    // not a TLS ClientHello
    SNI_INCOMPLETE, // looks like a ClientHello, more data is needed
    SNI_NONE,       // ClientHello without a usable server name
    SNI_FOUND       // host was filled in
};

// Extract the server name (RFC 6066) from the first bytes sent by a TLS client
enum sni_result sni_extract(const uint8_t *data, size_t len, char *host, size_t host_size);

#endif
