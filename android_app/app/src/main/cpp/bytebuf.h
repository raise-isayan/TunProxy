// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_BYTEBUF_H
#define TUNPROXY_BYTEBUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// FIFO of bytes: append at the tail, drop from the head
struct bytebuf {
    uint8_t *mem;
    size_t head; // offset of the first valid byte
    size_t len;  // number of valid bytes
    size_t cap;
};

static inline uint8_t *bb_data(const struct bytebuf *b) {
    return b->mem + b->head;
}

// Make room for n more bytes and return the write position, NULL when out of memory
uint8_t *bb_reserve(struct bytebuf *b, size_t n);

// Account for n bytes written to the position returned by bb_reserve
void bb_commit(struct bytebuf *b, size_t n);

bool bb_append(struct bytebuf *b, const void *data, size_t n);

bool bb_append_str(struct bytebuf *b, const char *s);

void bb_drop(struct bytebuf *b, size_t n);

void bb_free(struct bytebuf *b);

#endif
