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
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include "table.h"
#include "backend.h"
#include "address.h"
#include "logger.h"
#include "util.h"


static void free_table(struct Table *);

static inline uint32_t
table_hash_hostname(const char *name, size_t len) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint8_t)name[i];
        hash *= 16777619u;
    }
    return hash;
}

static struct Backend *
table_cache_probe(const struct Table *table, const char *name, size_t len, uint32_t hash) {
    if (len > TABLE_CACHE_MAX_NAME_LEN)
        return NULL;

    const struct TableCacheEntry *entry = &table->cache[hash & (TABLE_CACHE_SIZE - 1u)];
    if (entry->backend == NULL)
        return NULL;
    if (entry->hash != hash || entry->name_len != len)
        return NULL;
    if (memcmp(entry->name, name, len) != 0)
        return NULL;
    return entry->backend;
}

static void
table_cache_store(struct Table *table, const char *name, size_t len, uint32_t hash, struct Backend *backend) {
    if (len > TABLE_CACHE_MAX_NAME_LEN)
        return;

    struct TableCacheEntry *entry = &table->cache[hash & (TABLE_CACHE_SIZE - 1u)];
    entry->hash = hash;
    entry->name_len = (uint16_t)len;
    memcpy(entry->name, name, len);
    entry->backend = backend;
}

struct Table *
new_table(void) {
    struct Table *table;

    table = calloc(1, sizeof(struct Table));
    if (table == NULL) {
        err("malloc: %s", strerror(errno));
        return NULL;
    }

    STAILQ_INIT(&table->backends);

    return table;
}

int
accept_table_arg(struct Table *table, const char *arg) {
    if (table->name == NULL) {
        table->name = strdup(arg);
        if (table->name == NULL) {
            err("strdup: %s", strerror(errno));
            return -1;
        }
    } else {
        err("Unexpected table argument: %s", arg);
        return -1;
    }

    return 1;
}

int
accept_table_backend_affinity(struct Table *table, const char *value) {
    int affinity = parse_boolean(value);
    if (affinity < 0) {
        err("Unable to parse '%s' as a boolean value", value);
        return 0;
    }

    table->backend_affinity = affinity;
    return 1;
}

void
init_tables(struct Table_head *tables) {
    for (size_t i = 0; i < TABLE_BUCKETS; i++)
        SLIST_INIT(&tables->buckets[i]);
}

static size_t
table_bucket(const char *name) {
    return name == NULL ? 0 :
            table_hash_hostname(name, strlen(name)) % TABLE_BUCKETS;
}

void
add_table(struct Table_head *tables, struct Table *table) {
    table_ref_get(table);
    SLIST_INSERT_HEAD(&tables->buckets[table_bucket(table->name)], table,
            entries);
}

/* Move every backend of from to the end of to. STAILQ_CONCAT would do it,
 * but FreeBSD's STAILQ_EMPTY in it is a GNU statement expression, which
 * -Wpedantic warns of. */
static void
backends_move(struct Backend_head *to, struct Backend_head *from) {
    struct Backend *backend;

    while ((backend = STAILQ_FIRST(from)) != NULL) {
        STAILQ_REMOVE_HEAD(from, entries);
        STAILQ_INSERT_TAIL(to, backend, entries);
    }
}

int
valid_table(struct Table *table) {
    if (STAILQ_FIRST(&table->backends) == NULL) {
        err("Table \"%s\" does not define any backends",
                table->name != NULL ? table->name : "(default)");
        return 0;
    }

    return 1;
}

void
free_tables(struct Table_head *tables) {
    struct Table *iter;

    for (size_t i = 0; i < TABLE_BUCKETS; i++)
        while ((iter = SLIST_FIRST(&tables->buckets[i])) != NULL) {
            SLIST_REMOVE_HEAD(&tables->buckets[i], entries);
            table_ref_put(iter);
        }
}

static struct Table *
bucket_lookup(const struct Table_bucket *bucket, const char *name) {
    struct Table *iter;

    SLIST_FOREACH(iter, bucket, entries)
        if (iter->name == NULL || name == NULL ? iter->name == name :
                strcmp(iter->name, name) == 0)
            return iter;

    return NULL;
}

struct Table *
table_lookup(const struct Table_head *tables, const char *name) {
    return bucket_lookup(&tables->buckets[table_bucket(name)], name);
}

int
table_uses_proxy_header(const struct Table *table) {
    const struct Backend *backend;

    STAILQ_FOREACH(backend, &table->backends, entries)
        if (backend->use_proxy_header != PROXY_PROTOCOL_NONE)
            return 1;

    return 0;
}


static int
backend_is_unix_socket(const struct Backend *backend) {
    return address_is_sockaddr(backend->address) &&
            address_sa(backend->address)->sa_family == AF_UNIX;
}

int
table_uses_unix_socket(const struct Table *table) {
    const struct Backend *backend;

    STAILQ_FOREACH(backend, &table->backends, entries)
        if (backend_is_unix_socket(backend))
            return 1;

    return 0;
}

/* The first entry whose address has no port and is not a unix socket,
 * which takes the port of the listener it serves, or NULL */
const struct Backend *
table_portless_backend(const struct Table *table) {
    const struct Backend *backend;

    STAILQ_FOREACH(backend, &table->backends, entries)
        if (address_port(backend->address) == 0 &&
                !backend_is_unix_socket(backend))
            return backend;

    return NULL;
}

struct LookupResult
table_lookup_server_address(struct Table *table, const char *name, size_t name_len) {
    uint32_t hash = table_hash_hostname(name, name_len);
    struct Backend *backend = table_cache_probe(table, name, name_len, hash);

    if (backend == NULL) {
        int match_error = 0;

        backend = lookup_backend(&table->backends, name, name_len,
                &match_error);
        if (match_error)
            return (struct LookupResult){.address = NULL, .refused = 1};
        if (backend == NULL) {
            info("No match found for %.*s", (int)name_len, name);
            return (struct LookupResult){.address = NULL};
        }
        table_cache_store(table, name, name_len, hash, backend);
    }

    return (struct LookupResult){.address = backend->address,
                                 .use_proxy_header = backend->use_proxy_header};
}

static void
reload_bucket(struct Table_bucket *tables, struct Table_bucket *new_tables) {
    struct Table *iter;

    /* Remove unused tables which were removed from the new configuration */
    /* Unused elements at the beginning of the list */
    while ((iter = SLIST_FIRST(tables)) != NULL &&
            bucket_lookup(new_tables, SLIST_FIRST(tables)->name) == NULL) {
        SLIST_REMOVE_HEAD(tables, entries);
        table_ref_put(iter);
    }
    /* Remove elements following first used element */
    iter = SLIST_FIRST(tables);
    while (iter != NULL) {
        if (SLIST_NEXT(iter, entries) != NULL &&
                bucket_lookup(new_tables,
                        SLIST_NEXT(iter, entries)->name) == NULL) {
            struct Table *temp = SLIST_NEXT(iter, entries);
            /* SLIST remove next */
            SLIST_NEXT(iter, entries) = SLIST_NEXT(temp, entries);
            table_ref_put(temp);
        } else {
            iter = SLIST_NEXT(iter, entries);
        }
    }


    while ((iter = SLIST_FIRST(new_tables)) != NULL) {
        SLIST_REMOVE_HEAD(new_tables, entries);

        struct Table *existing = bucket_lookup(tables, iter->name);
        if (existing) {
            /* Swap table contents. A STAILQ head cannot be swapped by
             * value: an empty list's tail pointer refers back into its own
             * head, so a struct copy would leave existing->backends with a
             * tail pointer dangling into the freed iter. Move the backends
             * instead, which keeps the tail pointers right. iter keeps the
             * old backends and frees them when it is released below. */
            struct Backend_head temp;
            STAILQ_INIT(&temp);
            backends_move(&temp, &existing->backends);
            backends_move(&existing->backends, &iter->backends);
            backends_move(&iter->backends, &temp);
            existing->backend_affinity = iter->backend_affinity;
            /* The cache points to the old backends */
            memset(existing->cache, 0, sizeof(existing->cache));
        } else {
            table_ref_get(iter);
            SLIST_INSERT_HEAD(tables, iter, entries);
        }
        table_ref_put(iter);
    }
}

void
reload_tables(struct Table_head *tables, struct Table_head *new_tables) {
    for (size_t i = 0; i < TABLE_BUCKETS; i++)
        reload_bucket(&tables->buckets[i], &new_tables->buckets[i]);
}

void
print_table_config(FILE *file, struct Table *table) {
    struct Backend *backend = STAILQ_FIRST(&table->backends);

    if (table->name == NULL)
        fprintf(file, "table {\n");
    else
        fprintf(file, "table %s {\n", table->name);

    if (table->backend_affinity)
        fprintf(file, "\tbackend_affinity on\n");

    while (backend != NULL) {
        print_backend_config(file, backend);
        backend = STAILQ_NEXT(backend, entries);
    }
    fprintf(file, "}\n\n");
}

static void
free_table(struct Table *table) {
    struct Backend *iter;

    while ((iter = STAILQ_FIRST(&table->backends)) != NULL)
        remove_backend(&table->backends, iter);

    free(table->name);
    free(table);
}

void
table_ref_put(struct Table *table) {
    if (table == NULL)
        return;

    if (table->reference_count <= 0) {
        err("table_ref_put called on table \"%s\" with non-positive references",
                table->name != NULL ? table->name : "(unnamed)");
        return;
    }
    table->reference_count--;
    if (table->reference_count == 0)
        free_table(table);
}

struct Table *
table_ref_get(struct Table *table) {
    if (table == NULL) {
        err("table_ref_get called with NULL table");
        return NULL;
    }

    if (table->reference_count == INT_MAX) {
        err("table_ref_get called on table \"%s\" with maximum references",
                table->name != NULL ? table->name : "(unnamed)");
        return table;
    }
    table->reference_count++;
    return table;
}

void
cleanup_table(void *table_ptr) {
    struct Table *table = (struct Table *)table_ptr;
    if (table == NULL)
        return;

    /* Use reference counting to properly free table and its resources */
    table_ref_get(table);
    table_ref_put(table);
}
