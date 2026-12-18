// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_HTTP_REQUEST_H
#define TUNPROXY_HTTP_REQUEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bytebuf.h"

enum http_request_state {
    HTTP_REQ_HEAD,
    HTTP_REQ_BODY,
    HTTP_REQ_CHUNK_SIZE,
    HTTP_REQ_CHUNK_DATA,
    HTTP_REQ_TRAILER,
    HTTP_REQ_RAW // not HTTP (any more), everything is copied unchanged
};

/*
 * Converts the requests an application sends to an origin server to requests
 * for a HTTP proxy: the target becomes absolute (RFC 9112 3.2.2) and the
 * proxy credentials are added. Bodies are copied.
 */
struct http_request_stream {
    enum http_request_state state;
    uint64_t left; // bytes left of the body or chunk
};

// Do the first bytes of a connection look like a HTTP/1.x request (other than CONNECT)?
bool http_is_request(const uint8_t *data, size_t len);

// Move converted data from in to out, eof: there will not be more input.
// Data stays in the input while a header is incomplete. Returns false when out of memory.
bool http_request_convert(struct http_request_stream *s, struct bytebuf *in, struct bytebuf *out,
                          bool eof);

// Length of a header block including the blank line, 0 when incomplete
size_t http_head_length(const uint8_t *data, size_t len);

// Status code of a response, -1 when this is not the start of a HTTP/1.x response
int http_status(const uint8_t *data, size_t len);

#endif
