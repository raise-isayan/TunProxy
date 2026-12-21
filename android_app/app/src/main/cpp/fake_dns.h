// SPDX-License-Identifier: MIT
#ifndef TUNPROXY_FAKE_DNS_H
#define TUNPROXY_FAKE_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "packet.h"

/*
 * Leaves the name resolution to the proxy: every name is answered with an
 * address out of 198.18.0.0/15 (RFC 2544, not used in the internet). When the
 * application connects to such an address, the proxy is given the name.
 */

// Large enough for every answer
#define FAKE_DNS_REPLY_MAX 512

struct fake_dns;

struct fake_dns *fake_dns_create(void);

void fake_dns_destroy(struct fake_dns *d);

// Answer a DNS query. Returns the length of the reply, 0 when the query should be ignored.
size_t fake_dns_answer(struct fake_dns *d, const uint8_t *query, size_t len,
                       uint8_t reply[FAKE_DNS_REPLY_MAX]);

// Does the destination belong to the range of the fake addresses?
bool fake_dns_is_fake(const struct flow_key *key);

// Name behind a fake destination, NULL when unknown. Valid until the next query.
const char *fake_dns_name(struct fake_dns *d, const struct flow_key *key);

#endif
