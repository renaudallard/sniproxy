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
#ifndef CONNECTION_H
#define CONNECTION_H

#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <ev.h>
#include "listener.h"

/* Kernel splicing of established connections is done with OpenBSD's
 * SO_SPLICE. FreeBSD 14.2 and later have the option too, with different
 * semantics, which this code was not written for. */
#if defined(SO_SPLICE) && defined(__OpenBSD__)
#define USE_SO_SPLICE 1
#endif

struct Buffer;
struct DnsClientUsageEntry;
struct Protocol;

enum dns_acquire_status {
    DNS_ACQUIRE_OK = 0,
    DNS_ACQUIRE_GLOBAL_LIMIT,
    DNS_ACQUIRE_PER_CLIENT_LIMIT,
};

struct Connection {
    enum State {
        NEW,            /* Before successful accept */
        ACCEPTED,       /* Newly accepted client connection */
        PARSED,         /* Parsed initial request and extracted hostname */
        RESOLVING,      /* DNS query in progress */
        RESOLVED,       /* Server socket address resolved */
        CONNECTED,      /* Connected to server */
        SERVER_CLOSED,  /* Server socket closed */
        CLIENT_CLOSED,  /* Client socket closed */
        CLOSED          /* Both sockets closed */
    } state;

    struct {
        struct sockaddr_storage addr, local_addr;
        socklen_t addr_len, local_addr_len;
        struct ev_io watcher;
        struct Buffer *buffer;
    } client;
    struct {
        struct sockaddr_storage addr;
        socklen_t addr_len;
        struct ev_io watcher;
        struct Buffer *buffer;
    } server;
    struct sockaddr_storage peer_addr; /* Original peer address for conn_count */
    struct ev_timer idle_timer;
    /* How much later than armed the idle timer should expire, after
     * activity that did not re-arm it; in the monotonic clock of the
     * timer, not wall clock time. */
    ev_tstamp idle_extend;
    int idle_send_tried;    /* since the last activity, see the timer */
#ifdef __linux__
    /* What the peers of unix sockets had yet to read at the last idle
     * check */
    int client_unread, server_unread;
#endif
    /* Snapshot at accept time, so that a reload changing idle_timeout
     * leaves the timers of existing connections alone */
    ev_tstamp idle_timeout;
    struct ev_timer header_timer;
    struct Listener *listener;
    const struct Protocol *protocol; /* Snapshot at accept time */
    /* Snapshots too: a reload that starts trusting PROXY headers, or
     * connecting from the client's address, must not apply to connections
     * that the listener's ACL, checked at accept, let in before. */
    int accept_proxy_protocol;
    int transparent_proxy;
    const char *hostname; /* Requested hostname */
    size_t hostname_len;
    size_t incoming_proxy_len;
    size_t request_parsed_len;  /* request bytes the last parse found incomplete */
    /* The client or server shut down its sending side: its socket stays
     * open for the other direction, and once what it sent has gone out
     * our sending side towards the other peer is shut down too. */
    int client_eof, server_eof;
    int client_shut, server_shut;   /* shutdown(SHUT_WR) done on that socket */
    int reset_client;   /* the answer was cut short: reset the client */
    int per_ip_counted; /* against per_ip_max_connections */
    struct ResolvQuery *query_handle;
    ev_tstamp established_timestamp;
    enum proxy_protocol_mode use_proxy_header;
    /* Routed by a '*' entry, which a client may lead to a listener of
     * this sniproxy: while the backend socket lives, the address and
     * port it sends from are kept in a table, and a connection accepted
     * from them towards its backend is refused, see backend_socket_find() */
    int wildcard;
    struct sockaddr_storage backend_local;
    socklen_t backend_local_len;    /* 0 when not in the table */
    uint32_t backend_local_hash;
    struct Connection *next_backend;
#ifdef USE_SO_SPLICE
    int spliced;
    /* Bytes the kernel had moved out of each socket at the last idle
     * check; the buffer timestamps do not advance while spliced. */
    off_t splice_client_bytes;
    off_t splice_server_bytes;
#endif

    TAILQ_ENTRY(Connection) entries;
    TAILQ_ENTRY(Connection) shrink_entries;
    int shrink_candidate;
    ev_tstamp shrink_deadline;
};

void init_connections(void);
void connections_wipe_buffers(void);
int accept_connection(struct Listener *, struct ev_loop *);
void free_connections(struct ev_loop *);
void print_connections(void);

#define DEFAULT_DNS_QUERY_CONCURRENCY 512
#define DEFAULT_DNS_QUERIES_PER_CLIENT 16

void connections_set_per_ip_connection_rate(double rate);
void connections_set_idle_timeout(double seconds);
void connections_set_per_ip_max_connections(size_t limit);
void connections_set_per_ip_ipv6_prefix(unsigned int prefix);
void connections_set_dns_query_limit(size_t limit);
void connections_set_dns_query_per_client_limit(size_t limit);

/* DNS query accounting keyed on the client address, for TCP connections
 * and, with udp set, for UDP sessions, which are counted apart and may
 * have at most half of the lookups in flight. On DNS_ACQUIRE_OK,
 * *out_entry holds the per-client tracking entry (NULL when per-client
 * limiting is disabled) and must be handed back, with the same udp, to
 * connections_dns_query_release_entry exactly once. */
enum dns_acquire_status connections_dns_query_acquire_addr(
        const struct sockaddr_storage *addr, int udp,
        struct DnsClientUsageEntry **out_entry);
void connections_dns_query_release_entry(struct DnsClientUsageEntry *entry,
        int udp);
void connections_set_buffer_limits(size_t client_limit, size_t server_limit);
void connections_set_global_limit(size_t limit);
int connections_udp_socket_acquire(void);
void connections_udp_socket_release(void);
void connections_set_backend_acl(int mode,
        struct ListenerACLRule_head *rules);
int backend_acl_allows(const struct sockaddr_storage *);
void connections_set_tcp_fastopen(int enabled);

/* The per-IP rate and count of UDP sessions, kept apart from those of TCP
 * connections, as a datagram's source address may be forged */
int connections_udp_session_rate_limit_allow(const struct sockaddr_storage *,
        ev_tstamp now);
int connections_udp_session_count_allow(const struct sockaddr_storage *);
int connections_udp_session_count_increment(const struct sockaddr_storage *);
void connections_udp_session_count_decrement(const struct sockaddr_storage *);

#define CONNECTION_DEFAULT_HEADER_TIMEOUT 5.0
#define CONNECTION_DEFAULT_IDLE_TIMEOUT 60.0

#endif
