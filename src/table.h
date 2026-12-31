/*
 * Copyright (c) 2011 and 2012, Dustin Lundquist <dustin@null-ptr.net>
 * Copyright (c) 2025, Renaud Allard <renaud@allard.it>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
#ifndef TABLE_H
#define TABLE_H

#include <stdio.h>
#include <stdint.h>
#include <sys/queue.h>
#include "backend.h"

#define TABLE_CACHE_MAX_NAME_LEN 255
#define TABLE_CACHE_BITS 8
#define TABLE_CACHE_SIZE (1u << TABLE_CACHE_BITS)

/* Tables by the hash of their name, so that finding each of many tables
 * does not walk through all of them */
#define TABLE_BUCKETS 256
SLIST_HEAD(Table_bucket, Table);
struct Table_head {
    struct Table_bucket buckets[TABLE_BUCKETS];
};

struct TableCacheEntry {
    uint32_t hash;
    uint16_t name_len;
    char name[TABLE_CACHE_MAX_NAME_LEN];     /* not NUL terminated */
    struct Backend *backend;
};

struct Table {
    char *name;
    int backend_affinity;

    /* Runtime fields */
    int reference_count;
    struct Backend_head backends;
    struct TableCacheEntry cache[TABLE_CACHE_SIZE];
    SLIST_ENTRY(Table) entries;
};

struct LookupResult {
    const struct Address *address;
    int caller_free_address;
    enum proxy_protocol_mode use_proxy_header;
    /* No address, and the fallback must not be used either */
    int refused;
    /* address is the requested hostname, from a '*' entry */
    int wildcard;
};

void init_tables(struct Table_head *);
struct Table *new_table(void);
int accept_table_arg(struct Table *, const char *);
int accept_table_backend_affinity(struct Table *, const char *);
void add_table(struct Table_head *, struct Table *);
struct Table *table_lookup(const struct Table_head *, const char *);
int table_uses_proxy_header(const struct Table *);
int table_uses_unix_socket(const struct Table *);
const struct Backend *table_portless_backend(const struct Table *);
struct LookupResult table_lookup_server_address(struct Table *,
                                                const char *, size_t);
void reload_tables(struct Table_head *, struct Table_head *);
void print_table_config(FILE *, struct Table *);
int valid_table(struct Table *);
void table_ref_put(struct Table *);
struct Table *table_ref_get(struct Table *);
void cleanup_table(void *);

void free_tables(struct Table_head *);

#endif
