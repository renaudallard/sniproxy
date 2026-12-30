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
#ifndef LISTENER_H
#define LISTENER_H
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdint.h>
#include <ev.h>
#include "table.h"

SLIST_HEAD(Listener_head, Listener);
SLIST_HEAD(ListenerACLRule_head, ListenerACLRule);

enum ListenerACLMode {
    LISTENER_ACL_MODE_DISABLED = 0,
    LISTENER_ACL_MODE_ALLOW_EXCEPT,
    LISTENER_ACL_MODE_DENY_EXCEPT,
};

struct Logger;

struct ListenerACLRule {
    int family;
    uint8_t prefix_len;
    union {
        struct in_addr in;
        struct in6_addr in6;
    } network;
    SLIST_ENTRY(ListenerACLRule) entries;
};


struct Listener {
    /* Configuration fields */
    struct Address *address, *fallback_address, *source_address;
    const struct Protocol *protocol;
    int protocol_given;         /* set by a protocol directive */
    char *table_name;
    struct Logger *access_log;
    int log_bad_requests, reuseport, transparent_proxy, ipv6_v6only,
        accept_proxy_protocol;
    enum proxy_protocol_mode fallback_use_proxy_header;
    enum ListenerACLMode acl_mode;
    struct ListenerACLRule_head acl_rules;

    /* Runtime fields */
    int reference_count;
    struct ev_io watcher;
    struct ev_timer backoff_timer;
    int backoff_seconds;  /* While it cannot accept, or be opened */
    int tcp_fastopen;     /* The socket was opened with it */
    dev_t unix_dev;       /* The file its unix socket was bound to */
    ino_t unix_ino;
    struct Table *table;
    SLIST_ENTRY(Listener) entries;
};


struct Listener *new_listener(void);
int accept_listener_arg(struct Listener *, const char *);
int accept_listener_table_name(struct Listener *, const char *);
int accept_listener_fallback_address(struct Listener *, const char *);
int accept_listener_source_address(struct Listener *, const char *);
int accept_listener_protocol(struct Listener *, const char *);
int accept_listener_reuseport(struct Listener *, const char *);
int accept_listener_ipv6_v6only(struct Listener *, const char *);
int accept_listener_bad_request_action(struct Listener *, const char *);
int accept_listener_accept_proxy_protocol(struct Listener *, const char *);

int listener_compare(const struct Listener *, const struct Listener *);
void add_listener(struct Listener_head *, struct Listener *);
void init_listeners(struct Listener_head *, const struct Table_head *, struct ev_loop *);
void listeners_reload(struct Listener_head *, struct Listener_head *, const struct Table_head *, struct ev_loop *);
void free_listeners(struct Listener_head *, struct ev_loop *);
void listeners_set_tcp_fastopen(int enabled);
void listeners_set_socket_owner(uid_t);
int listeners_unix_paths_trusted(const struct Listener_head *);

int valid_listener(const struct Listener *);
struct LookupResult listener_lookup_server_address(const struct Listener *,
        const char *, size_t);
void print_listener_config(FILE *, const struct Listener *);
void listener_ref_put(struct Listener *);
struct Listener *listener_ref_get(struct Listener *);
void cleanup_listener(void *);
void listener_watch_failed(struct Listener *, struct ev_loop *);
int listener_acl_allows(const struct Listener *, const struct sockaddr_storage *);
int acl_rules_allow(enum ListenerACLMode, const struct ListenerACLRule_head *,
        const struct sockaddr_storage *);

#endif
