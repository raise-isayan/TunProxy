// SPDX-License-Identifier: MIT
#include "sni.h"

#include <ctype.h>
#include <stdbool.h>
#include <string.h>

#define RECORD_HEADER_LEN 5
#define RECORD_TYPE_HANDSHAKE 22
#define HANDSHAKE_CLIENT_HELLO 1
#define EXTENSION_SERVER_NAME 0
#define NAME_TYPE_HOST 0
#define HELLO_MAX 16384

// Bounds checked reader: after the first short read everything yields zero
struct reader {
    const uint8_t *p;
    size_t left;
    bool bad;
};

static const uint8_t *take(struct reader *r, size_t n) {
    if (r->bad || n > r->left) {
        r->bad = true;
        r->left = 0;
        return NULL;
    }
    const uint8_t *p = r->p;
    r->p += n;
    r->left -= n;
    return p;
}

static size_t take_uint(struct reader *r, size_t width) {
    const uint8_t *p = take(r, width);
    size_t v = 0;
    for (size_t i = 0; p != NULL && i < width; i++) {
        v = v << 8 | p[i];
    }
    return v;
}

// A vector in TLS presentation language: length prefix followed by the content
static struct reader take_vector(struct reader *r, size_t width) {
    size_t n = take_uint(r, width);
    const uint8_t *p = take(r, n);
    struct reader v = {p, p != NULL ? n : 0, p == NULL};
    return v;
}

// The name ends up in proxy requests, do not let anything unexpected through
static bool copy_host(const struct reader *name, char *host, size_t host_size) {
    if (name->left == 0 || name->left > 255 || name->left >= host_size) {
        return false;
    }
    for (size_t i = 0; i < name->left; i++) {
        uint8_t c = name->p[i];
        if (!isalnum(c) && c != '.' && c != '-' && c != '_') {
            return false;
        }
    }
    memcpy(host, name->p, name->left);
    host[name->left] = '\0';
    return true;
}

static enum sni_result find_server_name(struct reader extensions, char *host, size_t host_size) {
    while (extensions.left > 0) {
        size_t type = take_uint(&extensions, 2);
        struct reader body = take_vector(&extensions, 2);
        if (body.bad) {
            break;
        }
        if (type != EXTENSION_SERVER_NAME) {
            continue;
        }
        struct reader names = take_vector(&body, 2);
        while (names.left > 0) {
            size_t name_type = take_uint(&names, 1);
            struct reader name = take_vector(&names, 2);
            if (!name.bad && name_type == NAME_TYPE_HOST) {
                return copy_host(&name, host, host_size) ? SNI_FOUND : SNI_NONE;
            }
        }
        break;
    }
    return SNI_NONE;
}

enum sni_result sni_extract(const uint8_t *data, size_t len, char *host, size_t host_size) {
    if (len == 0 || data[0] != RECORD_TYPE_HANDSHAKE) {
        return SNI_NOT_TLS;
    }
    if (len > 1 && data[1] != 3) {
        return SNI_NOT_TLS;
    }
    if (len > RECORD_HEADER_LEN && data[RECORD_HEADER_LEN] != HANDSHAKE_CLIENT_HELLO) {
        return SNI_NOT_TLS;
    }

    // The ClientHello may be split over several records: strip the record headers
    uint8_t hello[HELLO_MAX];
    size_t have = 0;
    size_t need = 4;
    size_t pos = 0;
    while (have < need) {
        if (len - pos < RECORD_HEADER_LEN) {
            return SNI_INCOMPLETE;
        }
        if (data[pos] != RECORD_TYPE_HANDSHAKE) {
            return SNI_NONE;
        }
        size_t record = (size_t) data[pos + 3] << 8 | data[pos + 4];
        pos += RECORD_HEADER_LEN;
        if (record == 0 || record > sizeof(hello) - have) {
            return SNI_NONE;
        }
        if (record > len - pos) {
            return SNI_INCOMPLETE;
        }
        memcpy(hello + have, data + pos, record);
        have += record;
        pos += record;
        if (have >= 4) {
            need = 4 + ((size_t) hello[1] << 16 | (size_t) hello[2] << 8 | hello[3]);
            if (need > sizeof(hello)) {
                return SNI_NONE;
            }
        }
    }

    struct reader r = {hello + 4, need - 4, false};
    take(&r, 2 + 32);     // legacy_version, random
    take_vector(&r, 1);   // legacy_session_id
    take_vector(&r, 2);   // cipher_suites
    take_vector(&r, 1);   // legacy_compression_methods
    struct reader extensions = take_vector(&r, 2);
    return r.bad ? SNI_NONE : find_server_name(extensions, host, host_size);
}
