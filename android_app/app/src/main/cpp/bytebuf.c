// SPDX-License-Identifier: MIT
#include "bytebuf.h"

#include <stdlib.h>
#include <string.h>

uint8_t *bb_reserve(struct bytebuf *b, size_t n) {
    if (b->cap - b->head - b->len >= n && b->mem != NULL) {
        return b->mem + b->head + b->len;
    }
    if (b->head >= b->len && b->head > 0) { // moving is cheap compared to what was consumed
        memmove(b->mem, b->mem + b->head, b->len);
        b->head = 0;
    }
    size_t used = b->head + b->len;
    if (b->cap - used < n || b->mem == NULL) {
        size_t cap = b->cap > 0 ? b->cap : 2048;
        while (cap - used < n) {
            cap *= 2;
        }
        uint8_t *mem = realloc(b->mem, cap);
        if (mem == NULL) {
            return NULL;
        }
        b->mem = mem;
        b->cap = cap;
    }
    return b->mem + used;
}

void bb_commit(struct bytebuf *b, size_t n) {
    b->len += n;
}

bool bb_append(struct bytebuf *b, const void *data, size_t n) {
    if (n == 0) {
        return true;
    }
    uint8_t *dst = bb_reserve(b, n);
    if (dst == NULL) {
        return false;
    }
    memcpy(dst, data, n);
    b->len += n;
    return true;
}

bool bb_append_str(struct bytebuf *b, const char *s) {
    return bb_append(b, s, strlen(s));
}

void bb_drop(struct bytebuf *b, size_t n) {
    if (n < b->len) {
        b->head += n;
        b->len -= n;
    } else {
        // Idle connections should not pin memory
        bb_free(b);
    }
}

void bb_free(struct bytebuf *b) {
    free(b->mem);
    memset(b, 0, sizeof(*b));
}
