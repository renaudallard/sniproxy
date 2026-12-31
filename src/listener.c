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
#include <stdlib.h>
#include <string.h>
#include <stddef.h> /* offsetof */
#include <stdint.h>
#include <limits.h>
#include <strings.h> /* strcasecmp() */
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/queue.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include "address.h"
#include "listener.h"
#include "logger.h"
#include "binder.h"
#include "protocol.h"
#include "tls.h"
#include "dtls.h"
#include "http.h"
#include "xmpp.h"
#include "minecraft.h"
#include "fd_util.h"
#include "connection.h"
#include "udp_connection.h"
#include "util.h"

#define LISTENER_ACCEPT_MAX_BATCH 64
/* Yield to the event loop after this many successful accepts to avoid starvation. */
#define LISTENER_ACCEPT_YIELD_BATCH 16

static void close_listener(struct ev_loop *, struct Listener *);
static int bind_listener(int, const struct Listener *);
static void listener_recv_dst_addr(int, const struct Listener *);
static int unix_listener_path(const struct Listener *, char *, size_t);
static void note_unix_listener(struct Listener *);
static void unlink_unix_listener(const struct Listener *);
static int unix_listener_is_stale(const struct Listener *, const char *);
static void accept_cb(struct ev_loop *, struct ev_io *, int);
static void backoff_timer_cb(struct ev_loop *, struct ev_timer *, int);
static int listener_wants_tcp_fastopen(const struct Listener *);
static int init_listener(struct Listener *, const struct Table_head *, struct ev_loop *);
static int open_listener(struct Listener *, struct ev_loop *);
static int listener_back_off(struct Listener *, struct ev_loop *);
static void listener_watch(struct Listener *, struct ev_loop *);
static void listener_update(struct Listener *, struct Listener *,  const struct Table_head *);
static void free_listener(struct Listener *);
static void remove_listener(struct Listener_head *, struct Listener *, struct ev_loop *);
static int accept_boolean(const char *);


static void listener_acl_clear(struct Listener *);
static int listener_tcp_fastopen;
static uid_t listener_socket_uid = (uid_t)-1;
static void listener_acl_move(struct Listener *, struct Listener *);
static int acl_rules_contain(const struct ListenerACLRule_head *, const struct sockaddr_storage *);
static int listener_acl_rule_match_v4(const struct ListenerACLRule *, const struct in_addr *);
static int listener_acl_rule_match_v6(const struct ListenerACLRule *, const struct in6_addr *);
static const char *listener_acl_rule_to_string(const struct ListenerACLRule *, char *, size_t);


static int
accept_boolean(const char *value) {
    int result = parse_boolean(value);
    if (result < 0)
        err("Unable to parse '%s' as a boolean value", value);

    return result;
}

static void
listener_acl_clear(struct Listener *listener) {
    struct ListenerACLRule *rule;

    while ((rule = SLIST_FIRST(&listener->acl_rules)) != NULL) {
        SLIST_REMOVE_HEAD(&listener->acl_rules, entries);
        free(rule);
    }

    listener->acl_mode = LISTENER_ACL_MODE_DISABLED;
}

static void
listener_acl_move(struct Listener *dst, struct Listener *src) {
    listener_acl_clear(dst);
    dst->acl_mode = src->acl_mode;
    dst->acl_rules = src->acl_rules;
    SLIST_INIT(&src->acl_rules);
    src->acl_mode = LISTENER_ACL_MODE_DISABLED;
}

static int
listener_acl_rule_match_v4(const struct ListenerACLRule *rule, const struct in_addr *addr) {
    if (rule->prefix_len == 0)
        return 1;

    uint32_t mask = rule->prefix_len == 32 ? UINT32_MAX : (~0u << (32 - rule->prefix_len));
    uint32_t addr_val = ntohl(addr->s_addr);
    uint32_t net_val = ntohl(rule->network.in.s_addr);

    return (addr_val & mask) == (net_val & mask);
}

static int
listener_acl_rule_match_v6(const struct ListenerACLRule *rule, const struct in6_addr *addr) {
    if (rule->prefix_len == 0)
        return 1;

    unsigned full_bytes = rule->prefix_len / 8;
    unsigned remaining_bits = rule->prefix_len % 8;

    if (full_bytes > 0) {
        if (memcmp(addr->s6_addr, rule->network.in6.s6_addr, full_bytes) != 0)
            return 0;
    }

    if (remaining_bits > 0 && full_bytes < sizeof(rule->network.in6.s6_addr)) {
        uint8_t mask = (uint8_t)(0xFF << (8 - remaining_bits));
        if ((addr->s6_addr[full_bytes] & mask) !=
                (rule->network.in6.s6_addr[full_bytes] & mask))
            return 0;
    }

    return 1;
}

static int
acl_rules_contain(const struct ListenerACLRule_head *rules, const struct sockaddr_storage *addr) {
    const struct ListenerACLRule *rule;

    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        SLIST_FOREACH(rule, rules, entries) {
            if (rule->family == AF_INET &&
                    listener_acl_rule_match_v4(rule, &sin->sin_addr))
                return 1;
        }
    } else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            struct in_addr v4;
            memcpy(&v4.s_addr, &sin6->sin6_addr.s6_addr[12], sizeof(v4.s_addr));
            SLIST_FOREACH(rule, rules, entries) {
                if (rule->family == AF_INET &&
                        listener_acl_rule_match_v4(rule, &v4))
                    return 1;
            }
        } else {
            SLIST_FOREACH(rule, rules, entries) {
                if (rule->family == AF_INET6 &&
                        listener_acl_rule_match_v6(rule, &sin6->sin6_addr))
                    return 1;
            }
        }
    }

    return 0;
}

static const char *
listener_acl_rule_to_string(const struct ListenerACLRule *rule, char *buffer, size_t len) {
    /* network is a union, and len takes the longest address and /128 */
    if (inet_ntop(rule->family, &rule->network, buffer, len) == NULL)
        return "(invalid)";

    size_t used = strlen(buffer);
    snprintf(buffer + used, len - used, "/%u", rule->prefix_len);

    return buffer;
}

/*
 * Initialize each listener.
 */
void
init_listeners(struct Listener_head *listeners,
        const struct Table_head *tables, struct ev_loop *loop) {
    struct Listener *iter = SLIST_FIRST(listeners);
    char address[ADDRESS_BUFFER_SIZE];

    while (iter != NULL) {
        if (init_listener(iter, tables, loop) < 0) {
            err("Failed to initialize listener %s",
                    display_address(iter->address, address, sizeof(address)));
            exit(1);
        }
        iter = SLIST_NEXT(iter, entries);
    }
}

void
listeners_reload(struct Listener_head *existing_listeners,
        struct Listener_head *new_listeners,
        const struct Table_head *tables, struct ev_loop *loop) {
    struct Listener *iter_existing = SLIST_FIRST(existing_listeners);
    struct Listener *iter_new = SLIST_FIRST(new_listeners);
    char address[ADDRESS_BUFFER_SIZE];
    int tcp_fastopen_kept = 0;

    /* Close the listeners the new config drops before adding any: one of
     * them may hold a port an added listener needs, as 127.0.0.1:443 does
     * for 0.0.0.0:443. */
    while (iter_existing != NULL) {
        int compare_result = iter_new == NULL ? -1 :
                listener_compare(iter_existing, iter_new);

        if (compare_result >= 0)
            iter_new = SLIST_NEXT(iter_new, entries);
        if (compare_result > 0)
            continue;

        struct Listener *listener = iter_existing;
        iter_existing = SLIST_NEXT(iter_existing, entries);

        if (compare_result < 0)
            notice("Listener %s removed.",
                    display_address(listener->address,
                            address, sizeof(address)));
        /* One waiting to be opened is added again below, which tries at
         * once */
        if (compare_result < 0 || listener->watcher.fd < 0)
            remove_listener(existing_listeners, listener, loop);
    }

    iter_existing = SLIST_FIRST(existing_listeners);
    iter_new = SLIST_FIRST(new_listeners);
    while (iter_new != NULL) {
        if (iter_existing == NULL ||
                listener_compare(iter_existing, iter_new) > 0) {
            struct Listener *new_listener = iter_new;
            iter_new = SLIST_NEXT(iter_new, entries);

            notice("Listener %s added.",
                    display_address(new_listener->address,
                            address, sizeof(address)));

            /* Using SLIST_REMOVE rather than remove_listener to defer
             * decrementing reference count until after adding to the running
             * config */
            SLIST_REMOVE(new_listeners, new_listener, Listener, entries);
            add_listener(existing_listeners, new_listener);
            /* Its address may be in use for a while yet: on OpenBSD by the
             * connections of a listener opened as root at the start */
            if (init_listener(new_listener, tables, loop) < 0)
                err("Failed to initialize listener %s, trying again in "
                        "%d seconds",
                        display_address(new_listener->address,
                                address, sizeof(address)),
                        listener_back_off(new_listener, loop));

            /* -1 for removing from new_listeners */
            listener_ref_put(new_listener);
        } else {
            notice ("Listener %s updated.",
                    display_address(iter_existing->address,
                            address, sizeof(address)));

            listener_update(iter_existing, iter_new, tables);
            if (iter_existing->tcp_fastopen !=
                    listener_wants_tcp_fastopen(iter_existing))
                tcp_fastopen_kept = 1;

            iter_existing = SLIST_NEXT(iter_existing, entries);
            iter_new = SLIST_NEXT(iter_new, entries);
        }
    }

    /* It is set on the socket when that is opened */
    if (tcp_fastopen_kept)
        warn("ignoring changed tcp_fastopen directive on reload for existing "
                "listeners (requires restart)");
}

/*
 * Copy contents of new_listener into existing listener
 */
static void
listener_update(struct Listener *existing_listener, struct Listener *new_listener, const struct Table_head *tables) {
    if (existing_listener->fallback_address != new_listener->fallback_address) {
        free(existing_listener->fallback_address);
        existing_listener->fallback_address = new_listener->fallback_address;
        new_listener->fallback_address = NULL;
    }
    /* If no port was specified on the fallback address, inherit from the
     * listening address (same logic as init_listener) */
    if (existing_listener->fallback_address &&
            address_port(existing_listener->fallback_address) == 0)
        address_set_port(existing_listener->fallback_address,
                address_port(existing_listener->address));
    existing_listener->fallback_use_proxy_header =
            new_listener->fallback_use_proxy_header;

    if (existing_listener->source_address != new_listener->source_address) {
        free(existing_listener->source_address);
        existing_listener->source_address = new_listener->source_address;
        new_listener->source_address = NULL;
    }
    existing_listener->transparent_proxy = new_listener->transparent_proxy;

    existing_listener->protocol = new_listener->protocol;

    if (existing_listener->table_name != new_listener->table_name) {
        free(existing_listener->table_name);
        existing_listener->table_name = new_listener->table_name;
        new_listener->table_name = NULL;
    }

    logger_ref_put(existing_listener->access_log);
    existing_listener->access_log = logger_ref_get(new_listener->access_log);

    existing_listener->log_bad_requests = new_listener->log_bad_requests;
    existing_listener->accept_proxy_protocol = new_listener->accept_proxy_protocol;
    if (existing_listener->reuseport != new_listener->reuseport)
        warn("ignoring changed reuseport directive on reload "
             "(requires listener restart)");
    if (existing_listener->ipv6_v6only != new_listener->ipv6_v6only)
        warn("ignoring changed ipv6_v6only directive on reload "
             "(requires listener restart)");

    listener_acl_move(existing_listener, new_listener);

    struct Table *new_table =
            table_lookup(tables, existing_listener->table_name);

    if (new_table != NULL) {
        table_ref_put(existing_listener->table);
        existing_listener->table = table_ref_get(new_table);
    } else {
        /* Unreachable since init_config() validates listener table
         * references, but do not fail silently if it ever happens. */
        err("Table \"%s\" not defined; listener keeps its previous table",
                existing_listener->table_name != NULL ?
                existing_listener->table_name : "(default)");
    }
}

struct Listener *
new_listener(void) {
    struct Listener *listener = calloc(1, sizeof(struct Listener));
    if (listener == NULL) {
        err("calloc");
        return NULL;
    }

    listener->protocol = tls_protocol;
    listener->ipv6_v6only = -1; /* unset: the system default applies */
    /* Initializes sock fd to negative sentinel value to indicate watchers
     * are not active */
    ev_io_init(&listener->watcher, accept_cb, -1, EV_READ);
    ev_timer_init(&listener->backoff_timer, backoff_timer_cb, 0.0, 0.0);
    listener->watcher.data = listener;
    listener->backoff_timer.data = listener;

    return listener;
}

int
accept_listener_arg(struct Listener *listener, const char *arg) {
    if (listener->address == NULL && !is_numeric(arg)) {
        listener->address = new_address(arg);

        if (listener->address == NULL ||
                !address_is_sockaddr(listener->address)) {
            err("Invalid listener argument %s: %s", arg, address_error());
            return -1;
        }

        if (address_is_ipv6_link_local(listener->address)) {
            err("Listener address %s cannot be used: a link-local address "
                    "needs an interface, which cannot be given", arg);
            return -1;
        }

        /* [::ffff:192.0.2.1] only gets IPv4, but FreeBSD cannot answer
         * datagrams there and OpenBSD does not bind it: take it as such */
        struct sockaddr_storage addr, plain;
        socklen_t len = address_sa_len(listener->address);
        memcpy(&addr, address_sa(listener->address), len);
        len = sockaddr_unmap_ipv4(&addr, len, &plain);
        struct Address *address = new_address_sa(
                (const struct sockaddr *)&plain, len);
        if (address == NULL) {
            err("Unable to allocate memory for the listener address");
            return -1;
        }
        free(listener->address);
        listener->address = address;
    } else if (listener->address == NULL && is_numeric(arg)) {
        listener->address = new_address("[::]");

        if (listener->address == NULL ||
                !address_is_sockaddr(listener->address)) {
            err("Unable to initialize default address");
            return -1;
        }
        if (!address_set_port_str(listener->address, arg)) {
            err("Invalid port %s", arg);
            return -1;
        }
    } else if (address_port(listener->address) == 0 && is_numeric(arg)) {
        /* A unix socket address has no port, so it would stay at 0 and
         * accept any number of them */
        if (address_sa(listener->address)->sa_family == AF_UNIX) {
            err("Unix socket listener takes no port: %s", arg);
            return -1;
        }
        if (!address_set_port_str(listener->address, arg)) {
            err("Invalid port %s", arg);
            return -1;
        }
    } else {
        err("Invalid listener argument %s", arg);
        return -1;
    }

    return 1;
}

int
accept_listener_table_name(struct Listener *listener, const char *table_name) {
    if (listener->table_name != NULL) {
        err("Duplicate table: %s", table_name);
        return 0;
    }
    listener->table_name = strdup(table_name);
    if (listener->table_name == NULL) {
        err("%s: strdup", __func__);
        return -1;
    }

    return 1;
}

int
accept_listener_protocol(struct Listener *listener, const char *protocol) {
    /* A second one would change the protocol but not the default port
     * that the first one gave the listener */
    if (listener->protocol_given) {
        err("Duplicate protocol '%s'", protocol);
        return -1;
    }
    listener->protocol_given = 1;

    if (strcasecmp(protocol, http_protocol->name) == 0)
        listener->protocol = http_protocol;
    else if (strcasecmp(protocol, xmpp_protocol->name) == 0)
        listener->protocol = xmpp_protocol;
    else if (strcasecmp(protocol, minecraft_protocol->name) == 0)
        listener->protocol = minecraft_protocol;
    else if (strcasecmp(protocol, "tls") == 0)
        listener->protocol = tls_protocol;
    else if (strcasecmp(protocol, dtls_protocol->name) == 0)
        listener->protocol = dtls_protocol;
    else {
        err("unknown protocol '%s'", protocol);
        return -1;
    }

    if (address_port(listener->address) == 0)
        address_set_port(listener->address, listener->protocol->default_port);

    return 1;
}

int
accept_listener_reuseport(struct Listener *listener, const char *reuseport) {
    listener->reuseport = accept_boolean(reuseport);
    if (listener->reuseport == -1) {
        return 0;
    }

#ifndef SO_REUSEPORT
    if (listener->reuseport == 1) {
        err("Reuseport not supported in this build");
        return 0;
    }
#endif

    return 1;
}

int
accept_listener_ipv6_v6only(struct Listener *listener, const char *ipv6_v6only) {
    int value = accept_boolean(ipv6_v6only);
    if (value == -1)
        return 0;

#ifdef IPV6_V6ONLY
    listener->ipv6_v6only = value;
    return 1;
#else
    err("IPV6_V6ONLY not supported in this build");
    return 0;
#endif
}

int
accept_listener_fallback_address(struct Listener *listener, const char *fallback) {
    enum proxy_protocol_mode mode = PROXY_PROTOCOL_NONE;

    if (strcasecmp("proxy_protocol", fallback) == 0 ||
            strcasecmp("proxy", fallback) == 0)
        mode = PROXY_PROTOCOL_V1;
    else if (strcasecmp("proxy_protocol_v2", fallback) == 0)
        mode = PROXY_PROTOCOL_V2;

    if (mode != PROXY_PROTOCOL_NONE) {
        if (listener->fallback_address == NULL) {
            err("fallback address must be specified before %s",
                    mode == PROXY_PROTOCOL_V1 ?
                    "proxy_protocol" : "proxy_protocol_v2");
            return 0;
        }
        if (listener->fallback_use_proxy_header != PROXY_PROTOCOL_NONE) {
            err("Unexpected fallback argument: %s", fallback);
            return 0;
        }
        listener->fallback_use_proxy_header = mode;
        return 1;
    }

    if (listener->fallback_address != NULL) {
        err("Duplicate fallback address: %s", fallback);
        return 0;
    }

    struct Address *fallback_address = new_address(fallback);
    if (fallback_address == NULL) {
        err("Unable to parse fallback address: %s: %s", fallback,
                address_error());
        return 0;
    } else if (address_is_sockaddr(fallback_address)) {
        if (address_is_ipv6_link_local(fallback_address))
            warn("Fallback address %s cannot be reached: a link-local "
                    "address needs an interface, which cannot be given",
                    fallback);
        listener->fallback_address = fallback_address;
        return 1;
    } else if (address_is_hostname(fallback_address)) {
        warn("Using hostname as fallback address is strongly discouraged");
        listener->fallback_address = fallback_address;
        return 1;
    } else if (address_is_wildcard(fallback_address)) {
        /* The wildcard functionality requires successfully parsing the
         * hostname from the client's request, if we couldn't find the
         * hostname and are using a fallback address it doesn't make
         * much sense to configure it as a wildcard. */
        err("Wildcard address prohibited as fallback address");
        free(fallback_address);
        return 0;
    } else {
        fatal("Unexpected fallback address type");
        return 0;
    }
}

int
accept_listener_source_address(struct Listener *listener, const char *source) {
    if (listener->source_address != NULL || listener->transparent_proxy) {
        err("Duplicate source address: %s", source);
        return 0;
    }

    if (strcasecmp("client", source) == 0) {
#ifdef IP_TRANSPARENT
        listener->transparent_proxy = 1;
        return 1;
#else
        err("Transparent proxy not supported on this platform.");
        return 0;
#endif
    }

    listener->source_address = new_address(source);
    if (listener->source_address == NULL) {
        err("Unable to parse source address: %s: %s", source,
                address_error());
        return 0;
    }
    if (!address_is_sockaddr(listener->source_address) ||
            (address_sa(listener->source_address)->sa_family != AF_INET &&
             address_sa(listener->source_address)->sa_family != AF_INET6)) {
        err("Only IPv4 and IPv6 source addresses permitted: %s", source);
        free(listener->source_address);
        listener->source_address = NULL;
        return 0;
    }
    if (address_is_ipv6_link_local(listener->source_address))
        warn("Source address %s cannot be used: a link-local address needs "
                "an interface, which cannot be given", source);
    if (address_port(listener->source_address) != 0) {
        char address[ADDRESS_BUFFER_SIZE];
        err("Source address on listener %s set to non zero port, "
                "this prevents multiple connection to each backend server.",
                display_address(listener->address, address, sizeof(address)));
    }

    return 1;
}

int
accept_listener_bad_request_action(struct Listener *listener, const char *action) {
    if (strcasecmp("log", action) == 0) {
        listener->log_bad_requests = 1;
    } else {
        err("unknown bad_requests action '%s'", action);
        return -1;
    }

    return 1;
}

int
accept_listener_accept_proxy_protocol(struct Listener *listener, const char *value) {
    listener->accept_proxy_protocol = accept_boolean(value);
    if (listener->accept_proxy_protocol == -1)
        return 0;
    return 1;
}

/*
 * Order listeners by address, then by socket type: a TCP and a dtls
 * listener may share an address, and a reload must pair each with its
 * own counterpart.
 */
int
listener_compare(const struct Listener *a, const struct Listener *b) {
    int result = address_compare(a->address, b->address);
    if (result != 0)
        return result;

    return (a->protocol->sock_type > b->protocol->sock_type) -
            (a->protocol->sock_type < b->protocol->sock_type);
}

/*
 * Insert an additional listener in to the sorted list of listeners
 */
void
add_listener(struct Listener_head *listeners, struct Listener *listener) {
    if (listeners == NULL || listener == NULL || listener->address == NULL)
        return;
    listener_ref_get(listener);

    if (SLIST_FIRST(listeners) == NULL ||
            listener_compare(listener, SLIST_FIRST(listeners)) < 0) {
        SLIST_INSERT_HEAD(listeners, listener, entries);
        return;
    }

    struct Listener *iter;
    SLIST_FOREACH(iter, listeners, entries) {
        if (SLIST_NEXT(iter, entries) == NULL ||
                listener_compare(listener, SLIST_NEXT(iter, entries)) < 0) {
            SLIST_INSERT_AFTER(iter, listener, entries);
            return;
        }
    }
}

static void
remove_listener(struct Listener_head *listeners, struct Listener *listener, struct ev_loop *loop) {
    close_listener(loop, listener);
    SLIST_REMOVE(listeners, listener, Listener, entries);
    listener_ref_put(listener);
}

int
valid_listener(const struct Listener *listener) {
    if (listener->address == NULL) {
        err("No address specified");
        return 0;
    }

    if (address_sa(listener->address)->sa_family != AF_UNIX &&
            address_port(listener->address) == 0) {
        err("No port specified");
        return 0;
    }

    if (listener->transparent_proxy && listener->accept_proxy_protocol) {
        err("source client (transparent proxy) cannot be combined with "
            "proxy_protocol: the PROXY header is untrusted, so letting it "
            "drive the transparent source bind would allow source spoofing");
        return 0;
    }

    /* DTLS sessions neither read nor send a PROXY header. */
    if (listener->protocol->sock_type == SOCK_DGRAM &&
            (listener->accept_proxy_protocol ||
             listener->fallback_use_proxy_header != PROXY_PROTOCOL_NONE)) {
        err("PROXY protocol is not supported on dtls listeners");
        return 0;
    }

    /* A DTLS session is keyed on the client's IP address and port */
    if (listener->protocol->sock_type == SOCK_DGRAM &&
            address_sa(listener->address)->sa_family == AF_UNIX) {
        err("dtls listeners cannot use a unix socket");
        return 0;
    }

    /* A datagram sent to a unix socket from an unbound one carries no
     * address the backend could answer to */
    if (listener->protocol->sock_type == SOCK_DGRAM &&
            listener->fallback_address != NULL &&
            address_is_sockaddr(listener->fallback_address) &&
            address_sa(listener->fallback_address)->sa_family == AF_UNIX) {
        err("dtls listeners cannot use a unix socket fallback");
        return 0;
    }

    /* A socket path is bound once, and Linux refuses SO_REUSEPORT on
     * unix sockets, which would fail the start that -t accepted */
    if (listener->reuseport == 1 &&
            address_sa(listener->address)->sa_family == AF_UNIX) {
        err("reuseport cannot be used on a unix socket listener");
        return 0;
    }

    /* A unix socket client has no address a range could match, so
     * deny_except would refuse every one and allow_except none */
    if (listener->acl_mode != LISTENER_ACL_MODE_DISABLED &&
            address_sa(listener->address)->sa_family == AF_UNIX) {
        err("acl cannot be used on a unix socket listener, "
                "use the permissions of its directory instead");
        return 0;
    }

    /* source client binds to the client's address */
    if (listener->transparent_proxy &&
            address_sa(listener->address)->sa_family == AF_UNIX) {
        err("source client cannot be used on a unix socket listener, "
                "whose clients have none");
        return 0;
    }

    return 1;
}

/* Whether a socket opened now for the listener gets TCP_FASTOPEN */
static int
listener_wants_tcp_fastopen(const struct Listener *listener) {
    return listener_tcp_fastopen &&
            listener->protocol->sock_type == SOCK_STREAM &&
            address_sa(listener->address)->sa_family != AF_UNIX;
}

static int
init_listener(struct Listener *listener, const struct Table_head *tables,
        struct ev_loop *loop) {
    struct Table *table = table_lookup(tables, listener->table_name);
    if (table == NULL) {
        err("Table \"%s\" not defined", listener->table_name);
        return -1;
    }
    listener->table = table_ref_get(table);

    /* If no port was specified on the fallback address, inherit the address
     * from the listening address */
    if (listener->fallback_address &&
            address_port(listener->fallback_address) == 0)
        address_set_port(listener->fallback_address,
                address_port(listener->address));

    return open_listener(listener, loop);
}

static int
open_listener(struct Listener *listener, struct ev_loop *loop) {
    int sockfd = -1;
    int rc = -1;
    int bound = 0;
    char address[ADDRESS_BUFFER_SIZE];
    int is_dgram = listener->protocol->sock_type == SOCK_DGRAM;
    int socket_type = listener->protocol->sock_type;
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif
#ifdef __linux__
    /* Linux lets sockets share a port with SO_REUSEPORT only when the
     * same user created them, and the binder runs as that user */
    sockfd = socket_as_user(address_sa(listener->address)->sa_family,
            socket_type, listener_socket_uid);
#else
    /* Elsewhere those bound at startup stay root's, which the kernel
     * keeps processes of the configured user, the helpers, from sharing */
    sockfd = socket(address_sa(listener->address)->sa_family, socket_type, 0);
#endif
    if (sockfd < 0) {
        err("socket failed: %s", strerror(errno));
        rc = sockfd;
        goto error;
    }

    if (set_cloexec(sockfd) < 0) {
        err("failed to set close-on-exec on listener socket: %s", strerror(errno));
        rc = -1;
        goto error;
    }

    int on = 1;
    int result;

    if (listen_socket_reuseaddr(listener->protocol->sock_type)) {
        result = setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (result < 0) {
            err("setsockopt SO_REUSEADDR failed: %s", strerror(errno));
            rc = result;
            goto error;
        }
    }

    /* The parser refuses reuseport and ipv6_v6only without the options */
#ifdef SO_REUSEPORT
    if (listener->reuseport == 1) {
        /* set SO_REUSEPORT on server socket to allow binding of multiple
         * processes on the same ip:port */
        result = setsockopt(sockfd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
        if (result < 0) {
            err("setsockopt SO_REUSEPORT failed: %s", strerror(errno));
            rc = result;
            goto error;
        }
    }
#endif

#ifdef IPV6_V6ONLY
    if (listener->ipv6_v6only != -1 &&
            address_sa(listener->address)->sa_family == AF_INET6) {
        /* yes accepts IPv6 connections only, no IPv4 ones as well */
        int v6only = listener->ipv6_v6only;
        result = setsockopt(sockfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                sizeof(v6only));
        if (result < 0) {
            err("setsockopt IPV6_V6ONLY failed: %s", strerror(errno));
            rc = result;
            goto error;
        }
    }
#endif

    result = bind_listener(sockfd, listener);
    if (result < 0 && errno == EADDRINUSE &&
            address_sa(listener->address)->sa_family == AF_UNIX) {
        /* A unix socket file survives its listener, so a file left
         * behind by a previous instance blocks bind() forever. When
         * nothing accepts connections on it, remove it and retry. */
        int bind_errno = errno;
        char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 1];
        if (unix_listener_path(listener, path, sizeof(path)) &&
                unix_listener_is_stale(listener, path)) {
            if (unlink(path) == 0) {
                notice("removed stale unix socket %s", path);
                result = bind_listener(sockfd, listener);
            } else {
                /* The binder cannot replace it either */
                warn("stale unix socket %s cannot be removed: %s",
                        path, strerror(errno));
                errno = bind_errno;
            }
        } else {
            errno = bind_errno;
        }
    }
    if (result < 0 && errno == EACCES) {
        /* Retry using binder module */
        close(sockfd);
        sockfd = bind_socket(address_sa(listener->address),
                address_sa_len(listener->address),
                listener->protocol->sock_type,
                listener->ipv6_v6only,
                listener->reuseport);
        if (sockfd < 0) {
            err("binder failed to bind to %s",
                display_address(listener->address, address, sizeof(address)));
            rc = sockfd;
            goto error;
        }
        bound = 1;
        note_unix_listener(listener);

        if (set_cloexec(sockfd) < 0) {
            err("failed to set close-on-exec on bound listener socket: %s", strerror(errno));
            rc = -1;
            goto error;
        }

        /* IPV6_V6ONLY and SO_REUSEPORT are passed to the binder and set
         * before bind(): Linux rejects IPV6_V6ONLY after bind, and
         * SO_REUSEPORT applied after bind would not allow further
         * processes to share the port. */
    } else if (result < 0) {
        err("bind %s failed: %s",
            display_address(listener->address, address, sizeof(address)),
            strerror(errno));
        rc = result;
        goto error;
    } else {
        bound = 1;
        note_unix_listener(listener);
    }

    if (!is_dgram) {
        /* Accepted sockets inherit SO_KEEPALIVE, so that abandoned client
         * connections do not linger forever */
        result = setsockopt(sockfd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
        if (result < 0) {
            err("setsockopt SO_KEEPALIVE failed: %s", strerror(errno));
            rc = result;
            goto error;
        }

        /* As many as the system allows: SOMAXCONN is 128 on the BSDs and
         * with musl, whatever the administrator has set */
        result = listen(sockfd, INT_MAX);
        if (result < 0) {
            err("listen failed: %s", strerror(errno));
            rc = result;
            goto error;
        }

        listener->tcp_fastopen = listener_wants_tcp_fastopen(listener);
#ifdef TCP_FASTOPEN
        if (listener->tcp_fastopen) {
            int tfo_qlen = 256;
            if (setsockopt(sockfd, IPPROTO_TCP, TCP_FASTOPEN,
                    &tfo_qlen, sizeof(tfo_qlen)) < 0)
                info("setsockopt TCP_FASTOPEN failed: %s", strerror(errno));
        }
#endif
    }

    if (is_dgram) {
        listener_recv_dst_addr(sockfd, listener);
        socket_fit_datagrams(sockfd);
    }

    /* A blocking listener socket would freeze the event loop when
     * accept() has no pending connections */
    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags < 0) {
        err("fcntl F_GETFL failed: %s", strerror(errno));
        rc = -1;
        goto error;
    }
    if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
        err("fcntl F_SETFL O_NONBLOCK failed: %s", strerror(errno));
        rc = -1;
        goto error;
    }

    if (is_dgram)
        ev_io_init(&listener->watcher, udp_recv_cb, sockfd, EV_READ);
    else
        ev_io_init(&listener->watcher, accept_cb, sockfd, EV_READ);

    listener_watch(listener, loop);

    return sockfd;

error:
    if (bound)
        unlink_unix_listener(listener);
    if (sockfd >= 0)
        close(sockfd);
    return rc;
}

static void
warn_refused_name(const struct Listener *listener, const char *reason,
        const char *name, size_t name_len) {
    static ev_tstamp last_logged;

    /* The source of a datagram may be forged */
    if (listener->protocol->sock_type == SOCK_DGRAM &&
            !log_due(&last_logged, ev_time()))
        return;

    warn("%s %.*s in client request", reason, (int)name_len, name);
}

/*
 * Look up the server for a name: the first matching table entry, a new
 * address made from the name when that entry's target is '*', or the
 * fallback when none matches or the name cannot be such an address. The
 * result is refused, with no address, when a pattern could not be
 * matched, or when memory runs out, as the name has an entry then. The
 * caller frees the address when caller_free_address is set.
 */
struct LookupResult
listener_lookup_server_address(const struct Listener *listener,
        const char *name, size_t name_len) {
    const struct LookupResult fallback = {
        .address = listener->fallback_address,
        .use_proxy_header = listener->fallback_use_proxy_header,
    };
    const struct LookupResult refused = { .refused = 1 };

    if (name == NULL || name_len == 0)
        return fallback;

    struct LookupResult table_result =
        table_lookup_server_address(listener->table, name, name_len);

    if (table_result.refused) {
        return table_result;
    } else if (table_result.address == NULL) {
        /* No match in table, use fallback address if present */
        return fallback;
    } else if (address_is_wildcard(table_result.address)) {
        /* Wildcard table entry, create a new address from hostname */
        struct Address *new_addr = new_address(name);
        if (new_addr == NULL && errno == ENOMEM) {
            warn_refused_name(listener, "Out of memory for", name, name_len);

            return refused;
        } else if (new_addr == NULL) {
            warn_refused_name(listener, "Invalid hostname", name, name_len);

            return fallback;
        } else if (address_is_sockaddr(new_addr) ||
                hostname_last_label_numeric(name, name_len)) {
            warn_refused_name(listener,
                    "Refusing to proxy to socket address literal",
                    name, name_len);
            free(new_addr);

            return fallback;
        }

        /* We created a valid new_addr, use the port from wildcard address if
         * present otherwise the listener */
        address_set_port(new_addr, address_port(table_result.address) != 0 ?
                                   address_port(table_result.address) :
                                   address_port(listener->address));


        return (struct LookupResult){
            .address = new_addr,
            .caller_free_address = 1,
            .use_proxy_header = table_result.use_proxy_header,
            .wildcard = 1
        };
    } else if (address_port(table_result.address) == 0) {
        /* If the server port isn't specified return a new address using the
         * port from the listen, this allows sharing table across listeners */
        struct Address *new_addr = copy_address(table_result.address);

        if (new_addr == NULL) {
            warn_refused_name(listener, "Out of memory for", name, name_len);

            return refused;
        }

        address_set_port(new_addr, address_port(listener->address));

        return (struct LookupResult){
            .address = new_addr,
            .caller_free_address = 1,
            .use_proxy_header = table_result.use_proxy_header
        };
    } else {
        return table_result;
    }
}

int
listener_acl_allows(const struct Listener *listener,
        const struct sockaddr_storage *addr) {
    return acl_rules_allow(listener->acl_mode, &listener->acl_rules, addr);
}

/* Whether the rules of a listener's acl or of backend_acl let addr through.
 * An IPv4-mapped address is matched against the IPv4 rules. */
int
acl_rules_allow(enum ListenerACLMode mode,
        const struct ListenerACLRule_head *rules,
        const struct sockaddr_storage *addr) {
    if (mode == LISTENER_ACL_MODE_DISABLED)
        return 1;

    int matched = acl_rules_contain(rules, addr);

    return mode == LISTENER_ACL_MODE_DENY_EXCEPT ? matched : !matched;
}

void
print_listener_config(FILE *file, const struct Listener *listener) {
    char address[ADDRESS_BUFFER_SIZE];
    const struct ListenerACLRule *rule;

    fprintf(file, "listener %s {\n",
            display_address(listener->address, address, sizeof(address)));

    fprintf(file, "\tprotocol %s\n", listener->protocol->name);

    if (listener->table_name)
        fprintf(file, "\ttable %s\n", listener->table_name);

    if (listener->fallback_address) {
        const char *pp = "";
        if (listener->fallback_use_proxy_header == PROXY_PROTOCOL_V1)
            pp = " proxy_protocol";
        else if (listener->fallback_use_proxy_header == PROXY_PROTOCOL_V2)
            pp = " proxy_protocol_v2";
        fprintf(file, "\tfallback %s%s\n",
                display_address(listener->fallback_address,
                    address, sizeof(address)), pp);
    }

    if (listener->source_address)
        fprintf(file, "\tsource %s\n",
                display_address(listener->source_address,
                    address, sizeof(address)));

    if (listener->transparent_proxy)
        fprintf(file, "\tsource client\n");

    if (listener->accept_proxy_protocol)
        fprintf(file, "\tproxy_protocol on\n");

    if (listener->log_bad_requests)
        fprintf(file, "\tbad_requests log\n");

    if (listener->reuseport)
        fprintf(file, "\treuseport on\n");

    if (listener->ipv6_v6only != -1)
        fprintf(file, "\tipv6_v6only %s\n",
                listener->ipv6_v6only ? "yes" : "no");

    if (listener->acl_mode != LISTENER_ACL_MODE_DISABLED) {
        const char *policy = listener->acl_mode == LISTENER_ACL_MODE_ALLOW_EXCEPT ?
                "allow_except" : "deny_except";
        fprintf(file, "\tacl %s {\n", policy);
        SLIST_FOREACH(rule, &listener->acl_rules, entries) {
            char cidr_buf[INET6_ADDRSTRLEN + 8];
            fprintf(file, "\t\t%s\n", listener_acl_rule_to_string(rule,
                    cidr_buf, sizeof(cidr_buf)));
        }
        fprintf(file, "\t}\n");
    }

    fprintf(file, "}\n\n");
}

/*
 * A dtls listener on a wildcard address learns the destination of each
 * datagram, so that its replies can leave from the address the client
 * sent to, see udp_connection.c: the kernel would otherwise pick a source
 * address by route, which a client that reached another local address,
 * a secondary or temporary one, ignores.
 */
static void
listener_recv_dst_addr(int sockfd, const struct Listener *listener) {
    const struct sockaddr *sa = address_sa(listener->address);
    int on = 1;
    int result = 0;

    if (sa->sa_family == AF_INET) {
        if (((const struct sockaddr_in *)sa)->sin_addr.s_addr != htonl(INADDR_ANY))
            return;
#if defined(IP_PKTINFO)
        result = setsockopt(sockfd, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on));
#elif defined(IP_RECVDSTADDR) && defined(IP_SENDSRCADDR)
        result = setsockopt(sockfd, IPPROTO_IP, IP_RECVDSTADDR, &on, sizeof(on));
#endif
    } else if (sa->sa_family == AF_INET6) {
        if (!IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)sa)->sin6_addr))
            return;
#ifdef IPV6_RECVPKTINFO
        result = setsockopt(sockfd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
#endif
    }

    if (result < 0)
        warn("setsockopt to learn datagram destinations failed: %s",
                strerror(errno));
}

/*
 * bind() creates the node of an AF_UNIX listener with the process umask,
 * 077 once the daemon has detached, which lets only its own user connect.
 * A listener is meant to be reachable, so create the node with mode 0666
 * whatever the umask; the permissions of the directory holding it decide
 * who can get there.
 */
static int
bind_listener(int sockfd, const struct Listener *listener) {
    const struct sockaddr *sa = address_sa(listener->address);
    socklen_t sa_len = address_sa_len(listener->address);

    if (sa->sa_family != AF_UNIX)
        return bind(sockfd, sa, sa_len);

    mode_t old_umask = umask(0111);
    int result = bind(sockfd, sa, sa_len);
    int saved_errno = errno;
    umask(old_umask);
    errno = saved_errno;

    return result;
}

/* Copy the filesystem path of an AF_UNIX listener address into buf.
 * Returns 0 when the listener is not a pathname unix socket. */
static int
unix_listener_path(const struct Listener *listener, char *buf, size_t buf_len) {
    const struct sockaddr *sa = address_sa(listener->address);
    socklen_t sa_len = address_sa_len(listener->address);
    if (sa == NULL || sa->sa_family != AF_UNIX ||
            (size_t)sa_len <= offsetof(struct sockaddr_un, sun_path))
        return 0;

    const struct sockaddr_un *sun = (const struct sockaddr_un *)sa;
    size_t max_len = sa_len - offsetof(struct sockaddr_un, sun_path);
    size_t path_len = strnlen(sun->sun_path, max_len);
    if (path_len == 0 || sun->sun_path[0] != '/' || path_len >= buf_len)
        return 0;

    memcpy(buf, sun->sun_path, path_len);
    buf[path_len] = '\0';
    return 1;
}

/* Probe an AF_UNIX listener path that failed to bind: when no process has
 * a socket there, the file is a stale leftover. Only a socket qualifies,
 * as connect() also fails with ECONNREFUSED on a regular file on Linux.
 * The probe is a datagram socket, for which a listener is of the wrong
 * type: the BSDs refuse a stream one with ECONNREFUSED too when the
 * listener's queue is full. */
static int
unix_listener_is_stale(const struct Listener *listener, const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode))
        return 0;

    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;

    int rc = connect(fd, address_sa(listener->address),
            address_sa_len(listener->address));
    int saved_errno = errno;
    close(fd);

    return rc < 0 && saved_errno == ECONNREFUSED;
}

/* Keep which file a listener was just bound to */
static void
note_unix_listener(struct Listener *listener) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 1];
    struct stat st = { .st_ino = 0 };

    if (unix_listener_path(listener, path, sizeof(path)) &&
            lstat(path, &st) != 0)
        info("cannot look at unix socket %s: %s", path, strerror(errno));
    listener->unix_dev = st.st_dev;
    listener->unix_ino = st.st_ino;
}

/* Remove the socket file of a listener so that the path can be bound again,
 * unless it is by now that of another instance, started once the file was
 * gone. No other file gets its inode number until the socket is closed.
 * This may fail when the binder created the file in a root-owned directory
 * after privileges were dropped; such leftovers are removed by the stale
 * check on the next start. */
static void
unlink_unix_listener(const struct Listener *listener) {
    char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 1];
    struct stat st;

    if (!unix_listener_path(listener, path, sizeof(path)))
        return;
    if (lstat(path, &st) == 0 && (st.st_dev != listener->unix_dev ||
                st.st_ino != listener->unix_ino))
        info("unix socket %s left in place: it was replaced", path);
    else if (unlink(path) < 0 && errno != ENOENT)
        info("unix socket %s left in place: %s", path, strerror(errno));
}

static void
close_listener(struct ev_loop *loop, struct Listener *listener) {
    ev_timer_stop(loop, &listener->backoff_timer);

    if (listener->watcher.fd >= 0) {
        ev_io_stop(loop, &listener->watcher);
        if (listener->protocol->sock_type == SOCK_DGRAM)
            udp_free_sessions(listener, loop);
        unlink_unix_listener(listener);
        close(listener->watcher.fd);
        listener->watcher.fd = -1;
    }
}

static void
free_listener(struct Listener *listener) {
    listener_acl_clear(listener);

    free(listener->address);
    free(listener->fallback_address);
    free(listener->source_address);
    free(listener->table_name);

    table_ref_put(listener->table);
    logger_ref_put(listener->access_log);
    free(listener);
}

void
listeners_set_tcp_fastopen(int enabled) {
    listener_tcp_fastopen = enabled;
}

void
listeners_set_socket_owner(uid_t uid) {
    listener_socket_uid = uid;
}

/* A start as root binds unix socket listeners, and removes a stale socket
 * in their place, by path: refuse one whose path a user other than root
 * could make lead to another directory */
int
listeners_unix_paths_trusted(const struct Listener_head *listeners) {
    const struct Listener *listener;

    SLIST_FOREACH(listener, listeners, entries) {
        char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 1];
        const char *name;

        if (!unix_listener_path(listener, path, sizeof(path)))
            continue;
        int fd = dir_open_as_root(path, &name, 1);
        if (fd >= 0)
            close(fd);
        else if (errno == EPERM)
            return 0;
    }

    return 1;
}

void
free_listeners(struct Listener_head *listeners, struct ev_loop *loop) {
    struct Listener *iter;

    while ((iter = SLIST_FIRST(listeners)) != NULL)
        remove_listener(listeners, iter, loop);
}

/*
 * Listener reference counting
 *
 * Since when reloading the configuration a listener with active connections
 * could be removed and connections require a reference to the listener on
 * which they were received we need to allow listeners to linger outside the
 * listeners list in the active configuration, and free them when their last
 * connection closes.
 *
 * Accomplishing this with reference counting: membership in a Config listener
 * list counts as one as does each connection and each UDP session.
 */
void
listener_ref_put(struct Listener *listener) {
    if (listener == NULL)
        return;

    if (listener->reference_count == 0) {
        err("%s: reference_count underflow", __func__);
        return;
    }
    listener->reference_count--;
    if (listener->reference_count == 0)
        free_listener(listener);
}

struct Listener *
listener_ref_get(struct Listener *listener) {
    if (listener == NULL)
        return NULL;

    if (listener->reference_count == INT_MAX) {
        err("%s: reference_count overflow", __func__);
        return listener;
    }
    listener->reference_count++;
    return listener;
}

void
cleanup_listener(void *listener_ptr) {
    struct Listener *listener = (struct Listener *)listener_ptr;
    if (listener == NULL)
        return;

    /* Use reference counting to properly free listener and its resources */
    listener_ref_get(listener);
    listener_ref_put(listener);
}

/* Whether accept() failed for want of descriptors or memory */
static int
accept_lacks_resources(int error) {
    return error == EMFILE || error == ENFILE ||
            error == ENOMEM || error == ENOBUFS;
}

static void
accept_cb(struct ev_loop *loop, struct ev_io *w, int revents) {
    struct Listener *listener = (struct Listener *)w->data;

    if (revents & EV_ERROR) {
        listener_watch_failed(listener, loop);
        return;
    }
    if (!(revents & EV_READ))
        return;

    int last_errno = 0;
    int accepted = 0;

    for (int i = 0; i < LISTENER_ACCEPT_MAX_BATCH; i++) {
        int result = accept_connection(listener, loop);
        if (result > 0) {
            last_errno = 0;
            accepted++;
            if (accepted >= LISTENER_ACCEPT_YIELD_BATCH)
                break;
            continue;
        }

        last_errno = errno;

        /* Any other error may concern one client, such as one that went
         * away before it was accepted, and leaves the others waiting */
        if (last_errno == EAGAIN || last_errno == EWOULDBLOCK ||
                accept_lacks_resources(last_errno))
            break;
    }

    /* Reset exponential backoff on successful accept */
    if (accepted > 0)
        listener->backoff_seconds = 0;

    /* Out of descriptors or of memory, or refused each time as by a security
     * module, the client stays queued and the listener readable: without a
     * pause the loop would spin on it */
    if (last_errno != 0 && last_errno != EAGAIN &&
            last_errno != EWOULDBLOCK && last_errno != EINTR &&
            last_errno != ECONNABORTED && last_errno != EPROTO) {
        char address_buf[ADDRESS_BUFFER_SIZE];

        err("%s! Suspending accepting new connections on %s for %d seconds",
            last_errno == EMFILE || last_errno == ENFILE ?
                "File descriptor limit reached" :
            accept_lacks_resources(last_errno) ?
                "Out of memory" : strerror(last_errno),
            display_address(listener->address, address_buf, sizeof(address_buf)),
            listener_back_off(listener, loop));
    }
}

/* The kernel could not watch the socket, for want of memory in general, and
 * libev has stopped the watcher */
void
listener_watch_failed(struct Listener *listener, struct ev_loop *loop) {
    char address[ADDRESS_BUFFER_SIZE];

    err("Unable to wait for clients on listener %s, trying again in %d seconds",
            display_address(listener->address, address, sizeof(address)),
            listener_back_off(listener, loop));
}

/* Try again later: after 2 seconds first, then twice as long each time, up
 * to a minute. Returns the seconds. */
static int
listener_back_off(struct Listener *listener, struct ev_loop *loop) {
    if (listener->backoff_seconds == 0)
        listener->backoff_seconds = 2;
    else if (listener->backoff_seconds < 60)
        listener->backoff_seconds = listener->backoff_seconds * 2;
    if (listener->backoff_seconds > 60)
        listener->backoff_seconds = 60;

    ev_io_stop(loop, &listener->watcher);
    ev_timer_stop(loop, &listener->backoff_timer);
    ev_timer_set(&listener->backoff_timer, listener->backoff_seconds, 0.0);
    ev_timer_start(loop, &listener->backoff_timer);

    return listener->backoff_seconds;
}

/* libev only tells that the kernel could not watch a socket once the loop
 * wakes up, so have it do that at once */
static void
listener_watch(struct Listener *listener, struct ev_loop *loop) {
    ev_io_start(loop, &listener->watcher);
    ev_timer_set(&listener->backoff_timer, 0.0, 0.0);
    ev_timer_start(loop, &listener->backoff_timer);
}

static void
backoff_timer_cb(struct ev_loop *loop, struct ev_timer *w,
        int revents __attribute__((unused))) {
    struct Listener *listener = (struct Listener *)w->data;
    char address[ADDRESS_BUFFER_SIZE];

    if (listener->watcher.fd >= 0) {
        if (!ev_is_active(&listener->watcher))
            listener_watch(listener, loop);
        return;
    }

    /* A reload could not open it */
    if (open_listener(listener, loop) < 0) {
        err("Failed to initialize listener %s, trying again in %d seconds",
                display_address(listener->address, address, sizeof(address)),
                listener_back_off(listener, loop));
        return;
    }
    listener->backoff_seconds = 0;
    notice("Listener %s opened.",
            display_address(listener->address, address, sizeof(address)));
}
