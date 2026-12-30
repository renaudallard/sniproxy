/*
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
#include <stdlib.h>
#include <string.h>
#undef NDEBUG
#include <assert.h>

#include "table.h"
#include "backend.h"


static void test_empty_table(void);
static void test_single_entry_table(void);
static void test_invalid_regex_refused(void);
static void test_match_error_refused(void);
static void append_entry(struct Table *, const char *, const char *);
static void add_new_table(struct Table_head *, const char *, const char **);
static void test_add_table(void);
static void test_tables_reload(void);
static void test_many_tables_reload(void);
static int count_tables(const struct Table_head *);
static void test_table_validation(void);
static void test_literal_hostname(void);
static void test_long_alternation(void);
static void test_pattern_case_insensitive(void);
static void test_first_match_wins(void);


int main(void) {
    test_empty_table();
    test_single_entry_table();
    test_add_table();
    test_tables_reload();
    test_many_tables_reload();
    test_invalid_regex_refused();
    test_match_error_refused();
    test_table_validation();
    test_literal_hostname();
    test_pattern_case_insensitive();
    test_first_match_wins();
    test_long_alternation();
}

/* Entries are tried in the order of the table, and the first one that
 * matches is used, even when a later one matches too. */
static void
test_first_match_wins(void) {
    struct Table *table = new_table();
    assert(table != NULL);
    table_ref_get(table);
    accept_table_arg(table, "order");

    append_entry(table, "^www\\.example\\.com$", "192.0.2.1");
    append_entry(table, ".*\\.example\\.com$", "192.0.2.2");
    append_entry(table, ".*", "192.0.2.3");

    static const struct {
        const char *hostname;
        const char *backend;
    } cases[] = {
        { "www.example.com", "192.0.2.1" },
        { "mail.example.com", "192.0.2.2" },
        { "example.org", "192.0.2.3" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char buffer[ADDRESS_BUFFER_SIZE];
        struct LookupResult result = table_lookup_server_address(table,
                cases[i].hostname, strlen(cases[i].hostname));
        assert(result.address != NULL);
        display_address(result.address, buffer, sizeof(buffer));
        assert(strcmp(buffer, cases[i].backend) == 0);
    }

    table_ref_put(table);
}

/* Hostnames reach the table lowercased, so a pattern spelled with
 * uppercase letters must still match. */
static void
test_pattern_case_insensitive(void) {
    struct Table *table = new_table();
    assert(table != NULL);
    table_ref_get(table);
    accept_table_arg(table, "case");

    append_entry(table, "EXAMPLE.com", "192.0.2.10");
    append_entry(table, "^MAIL\\.example\\.NET$", "192.0.2.20");

    struct LookupResult result;

    result = table_lookup_server_address(table, "example.com",
            strlen("example.com"));
    assert(result.address != NULL);

    result = table_lookup_server_address(table, "mail.example.net",
            strlen("mail.example.net"));
    assert(result.address != NULL);

    table_ref_put(table);
}

static void
test_empty_table(void) {
    struct Table *table = new_table();
    assert(table != NULL);

    table_ref_get(table);

    const char *name = "table_name";
    accept_table_arg(table, name);
    assert(table->name != NULL);
    assert(strcmp(name, table->name) == 0);
    assert(name != table->name);

    const char *server_query = "example.com";
    struct LookupResult result = table_lookup_server_address(table,
            server_query, strlen(server_query));
    assert(result.address == NULL);

    table_ref_put(table);
}

static void
append_entry(struct Table *table, const char *pattern, const char *address) {
    struct Backend *backend = new_backend();
    assert(backend != NULL);
    accept_backend_arg(backend, pattern);
    accept_backend_arg(backend, address);
    assert(strcmp(pattern, backend->pattern) == 0);
    assert(pattern != backend->pattern);
    assert(init_backend(backend));

    add_backend(&table->backends, backend);
}

static void
test_single_entry_table(void) {
    struct Table *table = new_table();
    assert(table != NULL);

    table_ref_get(table);

    const char *name = "table_name";
    accept_table_arg(table, name);
    assert(table->name != NULL);
    assert(strcmp(name, table->name) == 0);
    assert(name != table->name);

    append_entry(table, "^example\\.com$", "192.0.2.10");

    const char *server_query = "example.com";
    struct LookupResult result = table_lookup_server_address(table,
            server_query, strlen(server_query));
    assert(result.address != NULL);

    table_ref_put(table);
}

static void
add_new_table(struct Table_head *tables, const char *name, const char **entries) {
    struct Table *table = new_table();
    assert(table != NULL);

    accept_table_arg(table, name);
    assert(table->name != NULL);
    assert(table->name != name);
    assert(strcmp(table->name, name) == 0);

    while (entries != NULL && entries[0] != NULL && entries[1] != NULL) {
        append_entry(table, entries[0], entries[1]);
        entries += 2;
    }

    add_table(tables, table);
}

static int
count_tables(const struct Table_head *tables) {
    struct Table *iter;
    int count = 0;

    for (size_t i = 0; i < TABLE_BUCKETS; i++)
        SLIST_FOREACH(iter, &tables->buckets[i], entries)
            count++;

    return count;
}

static void
test_add_table(void) {
    struct Table_head tables;

    init_tables(&tables);

    add_new_table(&tables, "foo", (const char *[]){
            "^example\\.com$", "192.0.2.10",
            "^.*$", "*",
            NULL});
    add_new_table(&tables, "bar", (const char *[]){
            "^example\\.net$", "192.0.2.11",
            NULL});
    add_new_table(&tables, "baz", (const char *[]){
            "^example\\.org$", "192.0.2.12",
            NULL});

    struct Table *result = table_lookup(&tables, "baz");
    assert(result != NULL);
    assert(strcmp("baz", result->name) == 0);

    result = table_lookup(&tables, "foo");
    assert(result != NULL);
    assert(strcmp("foo", result->name) == 0);

    result = table_lookup(&tables, "bar");
    assert(result != NULL);
    assert(strcmp("bar", result->name) == 0);

    result = table_lookup(&tables, "qvf");
    assert(result == NULL);

    assert(count_tables(&tables) == 3);

    free_tables(&tables);
}

static void
test_tables_reload(void) {
    struct Table_head existing;
    struct Table_head new;
    struct Table *table = NULL;

    init_tables(&existing);
    init_tables(&new);

    add_new_table(&existing, "foo", (const char *[]){
            "^example\\.com$", "192.0.2.10",
            "^.*$", "*",
            NULL});
    add_new_table(&existing, "bar", (const char *[]){
            "^example\\.net$", "192.0.2.11",
            NULL});

    add_new_table(&new, "baz", (const char *[]){
            "^example\\.org$", "192.0.2.12",
            NULL});
    add_new_table(&new, "foo", (const char *[]){
            "^.*$", "*",
            NULL});

    struct Table *bar = table_lookup(&existing, "bar");
    assert(bar != NULL);
    table_ref_get(bar);

    reload_tables(&existing, &new);

    assert(count_tables(&new) == 0);
    free_tables(&new);

    assert(count_tables(&existing) == 2);

    table = table_lookup(&existing, "baz");
    assert(table != NULL);
    assert(strcmp("baz", table->name) == 0);

    table = table_lookup(&existing, "foo");
    assert(table != NULL);
    assert(strcmp("foo", table->name) == 0);

    free_tables(&existing);
    table_ref_put(bar);
}

/* A reload with many tables, one without a name among them: those kept take
 * the new entries and stay the same object, the others come and go */
static void
test_many_tables_reload(void) {
    const int count = 3000;
    struct Table_head existing;
    struct Table_head new;
    struct Table *kept[3000];
    char name[16];
    char address[16];

    init_tables(&existing);
    init_tables(&new);
    for (int i = 0; i < count; i++) {
        snprintf(name, sizeof(name), "t%d", i);
        add_new_table(&existing, name, (const char *[]){
                "a.example", "192.0.2.1", NULL});
        kept[i] = table_lookup(&existing, name);
        assert(kept[i] != NULL);
    }
    assert(table_lookup(&existing, NULL) == NULL);
    add_table(&existing, new_table());
    struct Table *nameless = table_lookup(&existing, NULL);
    assert(nameless != NULL && nameless->name == NULL);

    for (int i = count / 2; i < count * 3 / 2; i++) {
        snprintf(name, sizeof(name), "t%d", i);
        snprintf(address, sizeof(address), "192.0.2.%d", 2 + i % 200);
        add_new_table(&new, name, (const char *[]){
                "a.example", address, NULL});
    }
    add_table(&new, new_table());
    reload_tables(&existing, &new);

    assert(count_tables(&new) == 0);
    assert(count_tables(&existing) == count + 1);
    assert(table_lookup(&existing, NULL) == nameless);
    for (int i = 0; i < count * 3 / 2; i++) {
        char expected[ADDRESS_BUFFER_SIZE];
        snprintf(name, sizeof(name), "t%d", i);
        snprintf(address, sizeof(address), "192.0.2.%d", 2 + i % 200);

        struct Table *table = table_lookup(&existing, name);
        if (i < count / 2) {
            assert(table == NULL);
            continue;
        }
        assert(table != NULL && (i >= count || table == kept[i]));
        struct LookupResult result = table_lookup_server_address(table,
                "a.example", strlen("a.example"));
        assert(strcmp(display_address(result.address, expected,
                        sizeof(expected)), address) == 0);
    }

    free_tables(&existing);
    assert(count_tables(&existing) == 0);
    free_tables(&new);
}

/* A pattern that does not compile is refused, which makes it an error in
 * the configuration */
static void
test_invalid_regex_refused(void) {
    struct Backend *backend = new_backend();
    assert(backend != NULL);
    accept_backend_arg(backend, "(");
    accept_backend_arg(backend, "192.0.2.10");

    assert(init_backend(backend) == 0);
    free_backend(backend);
}

/* A name whose match against an entry fails, here on the match limit, is
 * refused: neither a later entry nor the fallback may take it */
static void
test_match_error_refused(void) {
    struct Table *table = new_table();
    assert(table != NULL);

    table_ref_get(table);

    append_entry(table,
            "^(([a-z0-9]+)-?)+(\\.(([a-z0-9]+)-?)+)*\\.internal\\.example\\.com$",
            "192.0.2.10");
    append_entry(table, ".*", "192.0.2.11");

    const char *name = "aaaaaaaaaaaaaaaaaaaaaaaa.internal.example.com";
    struct LookupResult result = table_lookup_server_address(table,
            name, strlen(name));
    assert(result.address == NULL);
    assert(result.refused);

    const char *other = "other.example";
    result = table_lookup_server_address(table, other, strlen(other));
    assert(result.address != NULL);
    assert(!result.refused);

    table_ref_put(table);
}

/* Ordinary names are not refused for the time that many alternatives take,
 * also when these are tried at each character */
static void
test_long_alternation(void) {
    /* The limits count for the interpreter, which runs without JIT, as on
     * OpenBSD or in the packaged systemd unit */
    static const char *const forms[] = { "(%s)", ".*(%s)", "^.*(%s).*$",
        "(*NO_JIT)(%s)", "(*NO_JIT).*(%s)", "(*NO_JIT)^.*(%s).*$" };
    const char *names[] = { "www.example.com", "a.example",
        "mail.service.internal.example.org" };
    char words[4000];
    char pattern[4096];

    for (size_t len = 2; len <= 8; len++)
        for (size_t f = 0; f < sizeof(forms) / sizeof(forms[0]); f++) {
            struct Table *table = new_table();
            assert(table != NULL);
            table_ref_get(table);

            /* Not all the same: PCRE2 looks for a letter they share first */
            unsigned int next = 1;
            for (size_t i = 0; i < sizeof(words); i++) {
                next = next * 1103515245u + 12345u;
                words[i] = i % (len + 1) == len ? '|' :
                        (char)('a' + (next >> 16) % 26);
            }
            words[sizeof(words) - sizeof(words) % (len + 1) - 1] = '\0';
            snprintf(pattern, sizeof(pattern), forms[f], words);
            append_entry(table, pattern, "192.0.2.10");
            append_entry(table, ".*", "192.0.2.11");

            for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
                struct LookupResult result = table_lookup_server_address(
                        table, names[i], strlen(names[i]));
                assert(!result.refused && result.address != NULL);
            }
            table_ref_put(table);
        }
}

static void
test_literal_hostname(void) {
    struct Table *table = new_table();
    assert(table != NULL);
    table_ref_get(table);
    accept_table_arg(table, "literal");

    /* Bare hostname: matches that name only */
    append_entry(table, "example.com", "192.0.2.10");

    /* Regex pattern (has metacharacters): left as-is */
    append_entry(table, ".*\\.example\\.net", "192.0.2.20");

    /* A trailing dot is left out, as the parsers strip it from names */
    append_entry(table, "example.org.", "192.0.2.30");

    struct LookupResult result;

    /* Exact match on literal entry */
    result = table_lookup_server_address(table, "example.com",
            strlen("example.com"));
    assert(result.address != NULL);

    /* Subdomain must NOT match the literal entry */
    result = table_lookup_server_address(table, "sub.example.com",
            strlen("sub.example.com"));
    assert(result.address == NULL);

    /* Unrelated name with "example.com" as substring must not match */
    result = table_lookup_server_address(table, "myexample.com",
            strlen("myexample.com"));
    assert(result.address == NULL);

    /* Regex entry still works for subdomain matches */
    result = table_lookup_server_address(table, "foo.example.net",
            strlen("foo.example.net"));
    assert(result.address != NULL);

    /* Regex entry: bare "example.net" should NOT match .*\. pattern */
    result = table_lookup_server_address(table, "example.net",
            strlen("example.net"));
    assert(result.address == NULL);

    result = table_lookup_server_address(table, "example.org",
            strlen("example.org"));
    assert(result.address != NULL);

    table_ref_put(table);
}

static void
test_table_validation(void) {
    struct Table *table = new_table();
    assert(table != NULL);

    table_ref_get(table);
    accept_table_arg(table, "empty");
    assert(valid_table(table) == 0);
    table_ref_put(table);

    table = new_table();
    assert(table != NULL);

    table_ref_get(table);
    accept_table_arg(table, "complete");
    struct Backend *backend = new_backend();
    assert(backend != NULL);
    accept_backend_arg(backend, "^example\\.net$");
    accept_backend_arg(backend, "192.0.2.20");
    add_backend(&table->backends, backend);
    assert(valid_table(table) == 1);
    table_ref_put(table);
}
