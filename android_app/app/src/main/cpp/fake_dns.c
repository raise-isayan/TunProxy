// SPDX-License-Identifier: MIT
#include "fake_dns.h"

#include <stdlib.h>
#include <string.h>

#define RANGE_FIRST 0xC6120000u // 198.18.0.0
#define RANGE_SIZE 0x20000u     // /15
#define RESERVED 256u           // not handed out, contains the address of the DNS server
#define ENTRIES 16384u
#define BUCKETS 4096u           // power of two
#define NONE UINT32_MAX

#define DNS_HEADER_LEN 12
#define NAME_MAX_LEN 253
#define LABEL_MAX 63
#define ANSWER_LEN 16
#define TTL_SECONDS 60

#define FLAGS_QR 0x8000
#define FLAGS_OPCODE 0x7800
#define FLAGS_RD 0x0100
#define FLAGS_RA 0x0080

#define RCODE_OK 0
#define RCODE_NAME_ERROR 3
#define RCODE_NOT_IMPLEMENTED 4

#define TYPE_A 1
#define TYPE_AAAA 28
#define TYPE_SVCB 64
#define TYPE_HTTPS 65
#define CLASS_IN 1

struct entry {
    char *name; // NULL when not used yet
    uint32_t bucket_next;
    uint32_t newer, older;
};

struct fake_dns {
    // Differs from run to run: an address remembered by an application should
    // rather be unknown than belong to another name
    uint32_t first;
    uint32_t newest, oldest;
    uint32_t buckets[BUCKETS];
    struct entry entries[ENTRIES];
};

struct fake_dns *fake_dns_create(void) {
    struct fake_dns *d = calloc(1, sizeof(*d));
    if (d == NULL) {
        return NULL;
    }
    d->first = RANGE_FIRST + RESERVED + arc4random_uniform(RANGE_SIZE - RESERVED - ENTRIES);
    for (uint32_t i = 0; i < BUCKETS; i++) {
        d->buckets[i] = NONE;
    }
    for (uint32_t i = 0; i < ENTRIES; i++) {
        d->entries[i].newer = i > 0 ? i - 1 : NONE;
        d->entries[i].older = i + 1 < ENTRIES ? i + 1 : NONE;
    }
    d->newest = 0;
    d->oldest = ENTRIES - 1;
    return d;
}

void fake_dns_destroy(struct fake_dns *d) {
    if (d == NULL) {
        return;
    }
    for (uint32_t i = 0; i < ENTRIES; i++) {
        free(d->entries[i].name);
    }
    free(d);
}

// Names

static uint32_t *bucket_of(struct fake_dns *d, const char *name) {
    // FNV-1a
    uint32_t h = 2166136261u;
    for (const char *p = name; *p != '\0'; p++) {
        h = (h ^ (uint8_t) *p) * 16777619u;
    }
    return &d->buckets[(h ^ h >> 16) & (BUCKETS - 1)];
}

static void mark_used(struct fake_dns *d, uint32_t i) {
    struct entry *entry = &d->entries[i];
    if (d->newest == i) {
        return;
    }
    d->entries[entry->newer].older = entry->older;
    if (entry->older != NONE) {
        d->entries[entry->older].newer = entry->newer;
    } else {
        d->oldest = entry->newer;
    }
    entry->newer = NONE;
    entry->older = d->newest;
    d->entries[d->newest].newer = i;
    d->newest = i;
}

// Entry of a name, a new one replaces the entry that was not used for the longest time
static uint32_t find_or_add(struct fake_dns *d, const char *name) {
    uint32_t *bucket = bucket_of(d, name);
    for (uint32_t i = *bucket; i != NONE; i = d->entries[i].bucket_next) {
        if (strcmp(d->entries[i].name, name) == 0) {
            mark_used(d, i);
            return i;
        }
    }
    char *copy = strdup(name);
    if (copy == NULL) {
        return NONE;
    }
    uint32_t i = d->oldest;
    struct entry *entry = &d->entries[i];
    if (entry->name != NULL) {
        uint32_t *link = bucket_of(d, entry->name);
        while (*link != i) {
            link = &d->entries[*link].bucket_next;
        }
        *link = entry->bucket_next;
        free(entry->name);
    }
    entry->name = copy;
    entry->bucket_next = *bucket;
    *bucket = i;
    mark_used(d, i);
    return i;
}

bool fake_dns_is_fake(const struct flow_key *key) {
    return key->version == 4 && get_be32(key->dst) - RANGE_FIRST < RANGE_SIZE;
}

const char *fake_dns_name(struct fake_dns *d, const struct flow_key *key) {
    uint32_t i = get_be32(key->dst) - d->first;
    if (key->version != 4 || i >= ENTRIES || d->entries[i].name == NULL) {
        return NULL;
    }
    mark_used(d, i);
    return d->entries[i].name;
}

// Queries, RFC 1035 4.1

// The name becomes part of the request to the proxy: accept host names only
static bool is_host_char(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

/*
 * Read the name of the question in lower case. Returns the offset behind the
 * name, 0 when it is malformed. A name that is not a host name becomes empty.
 */
static size_t read_name(const uint8_t *query, size_t len, char name[NAME_MAX_LEN + 1]) {
    size_t at = DNS_HEADER_LEN;
    size_t n = 0;
    bool valid = true;
    while (at < len && query[at] != 0) {
        size_t label = query[at++];
        if (label > LABEL_MAX || label > len - at || n + 1 + label > NAME_MAX_LEN) {
            return 0;
        }
        if (n > 0) {
            name[n++] = '.';
        }
        for (size_t i = 0; i < label; i++) {
            uint8_t c = query[at++];
            if (c >= 'A' && c <= 'Z') {
                c = (uint8_t) (c - 'A' + 'a');
            }
            valid = valid && is_host_char(c);
            name[n++] = (char) c;
        }
    }
    if (at >= len) {
        return 0;
    }
    name[valid ? n : 0] = '\0';
    return at + 1;
}

size_t fake_dns_answer(struct fake_dns *d, const uint8_t *query, size_t len,
                       uint8_t reply[FAKE_DNS_REPLY_MAX]) {
    char name[NAME_MAX_LEN + 1];
    if (len < DNS_HEADER_LEN) {
        return 0;
    }
    uint16_t flags = get_be16(query + 2);
    if ((flags & (FLAGS_QR | FLAGS_OPCODE)) != 0 || get_be16(query + 4) != 1) {
        return 0;
    }
    size_t end = read_name(query, len, name);
    if (end == 0 || len - end < 4) {
        return 0;
    }
    uint16_t type = get_be16(query + end);
    uint16_t class = get_be16(query + end + 2);
    end += 4;

    uint32_t entry = NONE;
    uint16_t rcode = RCODE_OK;
    if (class != CLASS_IN) {
        rcode = RCODE_NOT_IMPLEMENTED;
    } else if (name[0] == '\0') {
        rcode = RCODE_NAME_ERROR;
    } else if (type == TYPE_A) {
        entry = find_or_add(d, name);
        if (entry == NONE) {
            return 0;
        }
    } else if (type != TYPE_AAAA && type != TYPE_SVCB && type != TYPE_HTTPS) {
        // The proxy protocols offer no way to look up anything else. The types above
        // are reported as missing instead, so that applications use the IPv4 address.
        rcode = RCODE_NOT_IMPLEMENTED;
    }

    memcpy(reply, query, end);
    put_be16(reply + 2, (uint16_t) (FLAGS_QR | (flags & FLAGS_RD) | FLAGS_RA | rcode));
    put_be16(reply + 6, entry != NONE ? 1 : 0);
    put_be32(reply + 8, 0); // no authority and additional records
    if (entry != NONE) {
        uint8_t *answer = reply + end;
        put_be16(answer, 0xC000 | DNS_HEADER_LEN); // the name of the question
        put_be16(answer + 2, TYPE_A);
        put_be16(answer + 4, CLASS_IN);
        put_be32(answer + 6, TTL_SECONDS);
        put_be16(answer + 10, 4);
        put_be32(answer + 12, d->first + entry);
        end += ANSWER_LEN;
    }
    return end;
}
