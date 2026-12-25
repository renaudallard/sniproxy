/*
 * Copyright (c) 2011 and 2012, Dustin Lundquist <dustin@null-ptr.net>
 * Copyright (c) 2025, Renaud Allard <renaud@allard.it>
 * Copyright (c) 2011 Manuel Kasper <mk@neon1.net>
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
#include <stdint.h>
#include <limits.h>
#include <sys/queue.h>
#include "backend.h"
#include "address.h"
#include "hostname_sanitize.h"
#include "logger.h"

#define BACKEND_REGEX_DEPTH_LIMIT 1000

/* Without JIT, a match of a name against an alternation tries every
 * alternative at each label, so the steps a match needs grow with the
 * length of both. One step per hostname character is allowed for every
 * PATTERN_CHARS characters of the pattern, which leaves an alternation
 * filling the longest word the configuration takes about twice what it
 * needs, while a short pattern that backtracks stays bounded by the
 * length of the name. The limit only guards the arithmetic, as names
 * and patterns are too short to reach it. */
#define BACKEND_REGEX_MATCH_LIMIT 1000000
#define BACKEND_REGEX_MATCH_BASE 256
#define BACKEND_REGEX_MATCH_PER_CHAR 32
#define BACKEND_REGEX_MATCH_PATTERN_CHARS 8

static const char *backend_config_options(const struct Backend *);
static uint32_t backend_regex_match_limit(size_t, size_t);
static int pattern_has_regex_metachar(const char *);
static int set_literal(struct Backend *);
static int literal_can_match(const struct Backend *);
static const char *pattern_error(int, PCRE2_UCHAR *, size_t);
static int compile_pattern(struct Backend *);

static uint32_t
backend_regex_match_limit(size_t name_len, size_t pattern_len) {
    uint64_t per_char = BACKEND_REGEX_MATCH_PER_CHAR +
        pattern_len / BACKEND_REGEX_MATCH_PATTERN_CHARS;

    /* Either factor beyond the limit already reaches it */
    if (name_len > BACKEND_REGEX_MATCH_LIMIT)
        name_len = BACKEND_REGEX_MATCH_LIMIT;
    if (per_char > BACKEND_REGEX_MATCH_LIMIT)
        per_char = BACKEND_REGEX_MATCH_LIMIT;

    uint64_t limit = BACKEND_REGEX_MATCH_BASE + (uint64_t)name_len * per_char;
    if (limit > BACKEND_REGEX_MATCH_LIMIT)
        limit = BACKEND_REGEX_MATCH_LIMIT;

    return (uint32_t)limit;
}

static pcre2_match_context *backend_match_ctx;
static int backend_match_ctx_registered;
static void backend_regex_runtime_init(void);
static void backend_regex_cleanup(void);


struct Backend *
new_backend(void) {
    struct Backend *backend;

    backend = calloc(1, sizeof(struct Backend));
    if (backend == NULL) {
        err("malloc");
        return NULL;
    }

    backend->pattern = NULL;
    backend->address = NULL;
    backend->use_proxy_header = PROXY_PROTOCOL_NONE;
    backend->pattern_re = NULL;
    backend->pattern_match_data = NULL;

    return backend;
}

int
accept_backend_arg(struct Backend *backend, const char *arg) {
    if (backend->pattern == NULL) {
        backend->pattern = strdup(arg);
        if (backend->pattern == NULL) {
            err("strdup failed");
            return -1;
        }
    } else if (backend->address == NULL) {

        backend->address = new_address(arg);
        if (backend->address == NULL) {
            err("invalid address: %s", arg);
            return -1;
        }

        const char *hostname = address_hostname(backend->address);
        if (hostname != NULL &&
                hostname_last_label_numeric(hostname, strlen(hostname)))
            warn("%s is not an IP address and is looked up as a hostname",
                    arg);
    } else if (address_port(backend->address) == 0 && is_numeric(arg)) {
        /* A unix socket address has no port, so it would stay at 0 and
         * accept any number of them */
        if (address_is_sockaddr(backend->address) &&
                address_sa(backend->address)->sa_family == AF_UNIX) {
            err("Unix socket backend takes no port: %s", arg);
            return -1;
        }
        if (!address_set_port_str(backend->address, arg)) {
            err("Invalid port: %s", arg);
            return -1;
        }
    } else if (backend->use_proxy_header == PROXY_PROTOCOL_NONE &&
        strcasecmp(arg, "proxy_protocol") == 0) {
        backend->use_proxy_header = PROXY_PROTOCOL_V1;
    } else if (backend->use_proxy_header == PROXY_PROTOCOL_NONE &&
        strcasecmp(arg, "proxy_protocol_v2") == 0) {
        backend->use_proxy_header = PROXY_PROTOCOL_V2;
    } else {
        err("Unexpected table backend argument: %s", arg);
        return -1;
    }

    return 1;
}

void
add_backend(struct Backend_head *backends, struct Backend *backend) {
    STAILQ_INSERT_TAIL(backends, backend, entries);
}

/*
 * Return non-zero if the pattern contains any PCRE2 metacharacter other
 * than the dot, which appears in every hostname. Without any of these
 * characters the pattern is a literal hostname, so that "example.com"
 * matches only "example.com", not "sub.example.com".
 */
static int
pattern_has_regex_metachar(const char *p) {
    for (; *p != '\0'; p++) {
        switch (*p) {
        case '\\': case '*': case '+': case '?':
        case '[':  case ']': case '(': case ')':
        case '{':  case '}': case '^': case '$':
        case '|':
            return 1;
        }
    }
    return 0;
}

/*
 * Keep a plain host name as the parsers give the names they look up, in
 * lower case and without trailing dots, so that it can be compared byte
 * by byte. Returns 0 on malloc failure.
 */
static int
set_literal(struct Backend *backend) {
    size_t len = strlen(backend->pattern);

    while (len > 1 && backend->pattern[len - 1] == '.')
        len--;

    backend->literal = malloc(len + 1);
    if (backend->literal == NULL)
        return 0;

    for (size_t i = 0; i < len; i++) {
        char c = backend->pattern[i];

        backend->literal[i] = c >= 'A' && c <= 'Z' ? (char)(c + 'a' - 'A') : c;
    }
    backend->literal[len] = '\0';
    backend->literal_len = len;

    return 1;
}

/* Whether a request can carry the name: the parsers refuse any that
 * sanitize_hostname() does, such as .example.com or example.com:443 */
static int
literal_can_match(const struct Backend *backend) {
    char name[256];
    size_t len = backend->literal_len;

    if (len >= sizeof(name))
        return 0;
    memcpy(name, backend->literal, len + 1);

    return sanitize_hostname(name, &len, sizeof(name) - 1);
}

static const char *
pattern_error(int code, PCRE2_UCHAR *msg, size_t size) {
    if (pcre2_get_error_message(code, msg, size) < 0)
        snprintf((char *)msg, size, "error %d", code);

    return (const char *)msg;
}

static int
compile_pattern(struct Backend *backend) {
    int reerr;
    size_t reerroffset;

    backend_regex_runtime_init();
    if (backend_match_ctx == NULL) {
        err("Failed to initialize regex match context");
        return 0;
    }

    /* Hostnames are case insensitive, and the parsers lowercase them
     * before lookup, so a pattern written with any uppercase letter
     * would otherwise never match. */
    backend->pattern_re =
        pcre2_compile((const uint8_t *)backend->pattern, PCRE2_ZERO_TERMINATED,
                PCRE2_CASELESS, &reerr, &reerroffset, NULL);
    if (backend->pattern_re == NULL) {
        PCRE2_UCHAR msg[128];

        err("Regex compilation of \"%s\" failed at offset %zu: %s",
                backend->pattern, reerroffset,
                pattern_error(reerr, msg, sizeof(msg)));
        return 0;
    }

    backend->pattern_match_data =
        pcre2_match_data_create_from_pattern(backend->pattern_re, NULL);
    if (backend->pattern_match_data == NULL) {
        err("Failed to allocate regex match data for pattern \"%s\"",
                backend->pattern);
        pcre2_code_free(backend->pattern_re);
        backend->pattern_re = NULL;
        return 0;
    }

    /* JIT failure is non-fatal; pcre2_match falls back to interpreter */
    pcre2_jit_compile(backend->pattern_re, PCRE2_JIT_COMPLETE);

    return 1;
}

int
init_backend(struct Backend *backend) {
    if (backend == NULL || backend->pattern == NULL || backend->address == NULL) {
        err("Incomplete backend configuration");
        return 0;
    }

    if (backend->literal != NULL || backend->pattern_re != NULL)
        return 1;

    if (!pattern_has_regex_metachar(backend->pattern)) {
        if (!set_literal(backend)) {
            err("Failed to copy hostname \"%s\": malloc failure",
                    backend->pattern);
            return 0;
        }
        if (!literal_can_match(backend))
            warn("\"%s\" is not a hostname a request can name: this table "
                    "entry never matches", backend->pattern);
    } else if (!compile_pattern(backend)) {
        return 0;
    }

    char address[ADDRESS_BUFFER_SIZE];
    debug("Parsed %s %s",
            backend->pattern,
            display_address(backend->address,
                address, sizeof(address)));

    return 1;
}

int
valid_backend(const struct Backend *backend) {
    if (backend == NULL) {
        err("Invalid backend definition");
        return 0;
    }

    if (backend->pattern == NULL) {
        err("Backend is missing a match pattern");
        return 0;
    }

    if (backend->address == NULL) {
        err("Backend \"%s\" is missing a destination address", backend->pattern);
        return 0;
    }

    return 1;
}

/* The first entry whose pattern matches name, or NULL. When matching a
 * pattern fails, as on reaching the match limit, *match_error is set and
 * NULL returned: whether the name matches that entry is unknown, and the
 * later entries or the fallback could send it where that entry was meant
 * to keep it from. */
struct Backend *
lookup_backend(const struct Backend_head *head, const char *name,
        size_t name_len, int *match_error) {
    struct Backend *iter;

    if (name == NULL) {
        name = "";
        name_len = 0;
    }

    for (iter = STAILQ_FIRST(head); iter != NULL; iter = STAILQ_NEXT(iter, entries)) {
        if (iter->literal != NULL) {
            if (iter->literal_len == name_len &&
                    memcmp(iter->literal, name, name_len) == 0)
                return iter;
            continue;
        }

        if (iter->pattern_re == NULL)
            continue;

        pcre2_match_data *md = iter->pattern_match_data;
        if (md == NULL)
            continue;

        pcre2_set_match_limit(backend_match_ctx,
                backend_regex_match_limit(name_len, strlen(iter->pattern)));
        int ret = pcre2_match(iter->pattern_re, (const uint8_t *)name, name_len, 0, 0, md, backend_match_ctx);
        if (ret >= 0)
            return iter;
        if (ret != PCRE2_ERROR_NOMATCH) {
            PCRE2_UCHAR msg[128];

            warn("Matching %.*s against pattern %s failed: %s, refusing",
                    (int)name_len, name, iter->pattern,
                    pattern_error(ret, msg, sizeof(msg)));
            *match_error = 1;
            return NULL;
        }
    }

    return NULL;
}

void
print_backend_config(FILE *file, const struct Backend *backend) {
    if (backend == NULL)
        return;

    char address[ADDRESS_BUFFER_SIZE];

    fprintf(file, "\t%s %s%s\n",
            backend->pattern,
            display_address(backend->address, address, sizeof(address)),
            backend_config_options(backend));
}

static const char *
backend_config_options(const struct Backend *backend) {
    if (backend == NULL)
        return "";

    switch (backend->use_proxy_header) {
    case PROXY_PROTOCOL_V1:
        return " proxy_protocol";
    case PROXY_PROTOCOL_V2:
        return " proxy_protocol_v2";
    default:
        return "";
    }
}

void
remove_backend(struct Backend_head *head, struct Backend *backend) {
    STAILQ_REMOVE(head, backend, Backend, entries);
    free_backend(backend);
}

void
free_backend(struct Backend *backend) {
    if (backend == NULL)
        return;

    free(backend->pattern);
    free(backend->literal);
    free(backend->address);
    if (backend->pattern_match_data != NULL)
        pcre2_match_data_free(backend->pattern_match_data);
    if (backend->pattern_re != NULL)
        pcre2_code_free(backend->pattern_re);
    free(backend);
}

static void
backend_regex_cleanup(void) {
    if (backend_match_ctx != NULL) {
        pcre2_match_context_free(backend_match_ctx);
        backend_match_ctx = NULL;
    }
}

static void
backend_regex_runtime_init(void) {
    if (backend_match_ctx != NULL || backend_match_ctx_registered == -1)
        return;

    backend_match_ctx = pcre2_match_context_create(NULL);
    if (backend_match_ctx == NULL) {
        err("Failed to allocate PCRE2 match context for backend lookups");
        backend_match_ctx_registered = -1;
        return;
    }

    pcre2_set_match_limit(backend_match_ctx, BACKEND_REGEX_MATCH_LIMIT);
    pcre2_set_depth_limit(backend_match_ctx, BACKEND_REGEX_DEPTH_LIMIT);

    if (!backend_match_ctx_registered) {
        atexit(backend_regex_cleanup);
        backend_match_ctx_registered = 1;
    }
}
