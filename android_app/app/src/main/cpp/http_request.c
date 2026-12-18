// SPDX-License-Identifier: MIT
#include "http_request.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "auth.h"

#define HEAD_MAX 65536
#define CHUNK_LINE_MAX 4096
#define METHOD_MAX 31

struct slice {
    const char *p;
    size_t len;
};

struct request_line {
    struct slice method;
    struct slice target;
    size_t size; // of the complete line, including the line end
};

static struct slice trim(struct slice s) {
    while (s.len > 0 && (s.p[0] == ' ' || s.p[0] == '\t')) {
        s.p++;
        s.len--;
    }
    while (s.len > 0 && strchr(" \t\r\n", s.p[s.len - 1]) != NULL) {
        s.len--;
    }
    return s;
}

static bool parse_request_line(const uint8_t *data, size_t len, struct request_line *out) {
    const char *p = (const char *) data;
    const char *lf = memchr(p, '\n', len);
    if (lf == NULL) {
        return false;
    }
    struct slice line = trim((struct slice) {p, (size_t) (lf - p)});
    const char *end = line.p + line.len;

    const char *sp1 = memchr(line.p, ' ', line.len);
    if (sp1 == NULL || sp1 == p || sp1 - p > METHOD_MAX) {
        return false;
    }
    const char *target = sp1 + 1;
    const char *sp2 = memchr(target, ' ', (size_t) (end - target));
    if (sp2 == NULL || sp2 == target) {
        return false;
    }
    if (end - sp2 != 9 || memcmp(sp2 + 1, "HTTP/1.", 7) != 0) {
        return false;
    }
    for (const char *m = p; m < sp1; m++) {
        if (!isupper((unsigned char) *m) && *m != '-') {
            return false;
        }
    }
    out->method = (struct slice) {p, (size_t) (sp1 - p)};
    out->target = (struct slice) {target, (size_t) (sp2 - target)};
    out->size = (size_t) (lf - p) + 1;
    return true;
}

static bool slice_is(struct slice s, const char *text) {
    return s.len == strlen(text) && memcmp(s.p, text, s.len) == 0;
}

bool http_is_request(const uint8_t *data, size_t len) {
    struct request_line line;
    return parse_request_line(data, len, &line) && !slice_is(line.method, "CONNECT");
}

// Could this still become a request line once more data is received?
static bool maybe_request(const uint8_t *data, size_t len) {
    struct request_line line;
    if (memchr(data, '\n', len) != NULL) {
        return parse_request_line(data, len, &line) && !slice_is(line.method, "CONNECT");
    }
    for (size_t i = 0; i < len && data[i] != ' '; i++) {
        if (i >= METHOD_MAX || (!isupper(data[i]) && data[i] != '-')) {
            return false;
        }
    }
    return true;
}

size_t http_head_length(const uint8_t *data, size_t len) {
    const uint8_t *end = data + len;
    for (const uint8_t *p = data; p < end && (p = memchr(p, '\n', (size_t) (end - p))); p++) {
        if (p + 1 < end && p[1] == '\n') {
            return (size_t) (p + 2 - data);
        }
        if (p + 2 < end && p[1] == '\r' && p[2] == '\n') {
            return (size_t) (p + 3 - data);
        }
    }
    return 0;
}

int http_status(const uint8_t *data, size_t len) {
    if (len < 12 || memcmp(data, "HTTP/1.", 7) != 0 || data[8] != ' ') {
        return -1;
    }
    int status = 0;
    for (int i = 9; i < 12; i++) {
        if (!isdigit(data[i])) {
            return -1;
        }
        status = status * 10 + (data[i] - '0');
    }
    return status;
}

// Look up a field in a complete block of header lines
static bool find_field(struct slice fields, const char *name, struct slice *value) {
    size_t name_len = strlen(name);
    const char *p = fields.p;
    const char *end = p + fields.len;
    while (p < end) {
        const char *lf = memchr(p, '\n', (size_t) (end - p));
        size_t line_len = (size_t) ((lf != NULL ? lf : end) - p);
        if (line_len > name_len && p[name_len] == ':' && strncasecmp(p, name, name_len) == 0) {
            *value = trim((struct slice) {p + name_len + 1, line_len - name_len - 1});
            return true;
        }
        p += line_len + 1;
    }
    return false;
}

static bool append_slice(struct bytebuf *b, struct slice s) {
    return bb_append(b, s.p, s.len);
}

static bool append_credentials(struct bytebuf *out, struct slice method, const char *uri) {
    char name[METHOD_MAX + 1];
    memcpy(name, method.p, method.len);
    name[method.len] = '\0';

    size_t size = strlen(uri) + 4096;
    char *header = malloc(size);
    if (header == NULL) {
        return false;
    }
    int len = auth_build_header(name, uri, header, size);
    bool ok = len <= 0 || bb_append(out, header, (size_t) len);
    free(header);
    return ok;
}

// What follows the header? RFC 9112 6.3
static void select_body(struct http_request_stream *s, struct slice fields) {
    struct slice value;
    s->state = HTTP_REQ_HEAD;
    if (find_field(fields, "Transfer-Encoding", &value)) {
        s->state = value.len >= 7 && strncasecmp(value.p + value.len - 7, "chunked", 7) == 0
                   ? HTTP_REQ_CHUNK_SIZE : HTTP_REQ_RAW;
    } else if (find_field(fields, "Content-Length", &value)) {
        s->left = strtoull(value.p, NULL, 10); // the value is followed by a line end
        if (s->left > 0) {
            s->state = HTTP_REQ_BODY;
        }
    }
}

static bool convert_head(struct http_request_stream *s, struct bytebuf *in, struct bytebuf *out,
                         size_t head_len, const struct request_line *line) {
    struct slice fields = {(const char *) bb_data(in) + line->size, head_len - line->size};
    struct slice host;
    struct slice target = line->target;
    struct slice ignored;

    // Nothing is added when the target is absolute already, or the host is unknown
    bool origin_form = target.p[0] == '/' || slice_is(target, "*");
    bool add_host = origin_form && find_field(fields, "Host", &host) && host.len > 0;
    if (slice_is(target, "*") && add_host) {
        target.len = 0; // "OPTIONS *" is sent to a proxy without a path
    }

    struct bytebuf uri = {0};
    bool ok = !add_host || (bb_append_str(&uri, "http://") && append_slice(&uri, host));
    ok = ok && append_slice(&uri, target) && bb_append(&uri, "", 1);

    // METHOD SP URI SP VERSION CRLF
    const char *rest = line->target.p + line->target.len;
    ok = ok && append_slice(out, line->method) && bb_append(out, " ", 1) &&
         bb_append(out, bb_data(&uri), uri.len - 1) &&
         bb_append(out, rest, (size_t) (fields.p - rest));

    if (ok && auth_enabled() && (add_host || !origin_form) &&
        !find_field(fields, "Proxy-Authorization", &ignored)) {
        ok = append_credentials(out, line->method, (const char *) bb_data(&uri));
    }
    ok = ok && append_slice(out, fields);
    bb_free(&uri);

    select_body(s, fields);
    bb_drop(in, head_len);
    return ok;
}

static bool move(struct bytebuf *in, struct bytebuf *out, size_t n) {
    bool ok = bb_append(out, bb_data(in), n);
    bb_drop(in, n);
    return ok;
}

// Length of the next line including the line end, 0 when incomplete
static size_t line_length(const struct bytebuf *in) {
    const uint8_t *lf = memchr(bb_data(in), '\n', in->len);
    return lf != NULL ? (size_t) (lf - bb_data(in)) + 1 : 0;
}

bool http_request_convert(struct http_request_stream *s, struct bytebuf *in, struct bytebuf *out,
                          bool eof) {
    while (in->len > 0) {
        size_t n = in->len;
        switch (s->state) {
            case HTTP_REQ_HEAD: {
                struct request_line line;
                size_t head_len;
                if (bb_data(in)[0] == '\r' || bb_data(in)[0] == '\n') {
                    n = 1; // empty lines between requests are allowed
                    break;
                }
                if (!maybe_request(bb_data(in), in->len)) {
                    s->state = HTTP_REQ_RAW;
                    continue;
                }
                head_len = http_head_length(bb_data(in), in->len);
                if (head_len == 0) {
                    if (!eof && in->len < HEAD_MAX) {
                        return true;
                    }
                    s->state = HTTP_REQ_RAW;
                    continue;
                }
                parse_request_line(bb_data(in), head_len, &line);
                if (!convert_head(s, in, out, head_len, &line)) {
                    return false;
                }
                continue;
            }
            case HTTP_REQ_BODY:
            case HTTP_REQ_CHUNK_DATA:
                if (n > s->left) {
                    n = (size_t) s->left;
                }
                s->left -= n;
                if (s->left == 0) {
                    s->state = s->state == HTTP_REQ_BODY ? HTTP_REQ_HEAD : HTTP_REQ_CHUNK_SIZE;
                }
                break;
            case HTTP_REQ_CHUNK_SIZE:
            case HTTP_REQ_TRAILER:
                n = line_length(in);
                if (n == 0) {
                    if (!eof && in->len < CHUNK_LINE_MAX) {
                        return true;
                    }
                    s->state = HTTP_REQ_RAW;
                    continue;
                }
                if (s->state == HTTP_REQ_TRAILER) {
                    if (n == 1 || (n == 2 && bb_data(in)[0] == '\r')) {
                        s->state = HTTP_REQ_HEAD;
                    }
                } else if (!isxdigit(bb_data(in)[0])) {
                    s->state = HTTP_REQ_RAW;
                } else {
                    s->left = strtoull((const char *) bb_data(in), NULL, 16);
                    s->state = s->left > 0 ? HTTP_REQ_CHUNK_DATA : HTTP_REQ_TRAILER;
                    s->left += 2; // CRLF after the data
                }
                break;
            case HTTP_REQ_RAW:
                break;
        }
        if (!move(in, out, n)) {
            return false;
        }
    }
    return true;
}
