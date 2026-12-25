/*
 * Copyright (c) 2011-2014, Dustin Lundquist <dustin@null-ptr.net>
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
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <unistd.h> /* close */
#include <string.h>
#include <errno.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <sys/queue.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h> /* getaddrinfo */
#include <fcntl.h>
#include <arpa/inet.h>
#include <time.h>
#include <sys/time.h>
#include <ev.h>
#include <sys/stat.h>
#ifdef HAVE_BSD_STDLIB_H
#include <bsd/stdlib.h>
#endif
#ifdef HAVE_BSD_UNISTD_H
#include <bsd/unistd.h>
#endif
#include "connection.h"
#include "buffer.h"
#include "resolv.h"
#include "address.h"
#include "protocol.h"
#include "logger.h"
#include "tls.h"
#include "http.h"
#include "fd_util.h"
#include "util.h"
#include "udp_connection.h"
#include "capsicum.h"

#if !(defined(HAVE_ARC4RANDOM) || defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__APPLE__) || defined(__linux__))
#error "arc4random() is required (available on OpenBSD, FreeBSD, NetBSD, macOS, and modern Linux)."
#endif


/* EINPROGRESS: the first write to a TCP Fast Open backend started an
 * ordinary connect, as the kernel no longer had a cookie for it */
#define IS_TEMPORARY_SOCKERR(_errno) ((_errno) == EAGAIN || \
                                      (_errno) == EWOULDBLOCK || \
                                      (_errno) == EINPROGRESS || \
                                      (_errno) == EINTR)
/* shutdown() of a socket whose peer has already gone away */
#define IS_PEER_GONE_SOCKERR(_errno) ((_errno) == ENOTCONN || \
                                      (_errno) == ECONNRESET || \
                                      (_errno) == EPIPE)
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define CLIENT_BUFFER_INITIAL_SIZE 16384
#define CLIENT_BUFFER_MIN_SIZE 8192
#define CLIENT_BUFFER_MAX_SIZE (1U << 20)
#define SERVER_BUFFER_INITIAL_SIZE 32768
#define SERVER_BUFFER_MIN_SIZE 32768
#define SERVER_BUFFER_MAX_SIZE (1U << 20)
#define BUFFER_SHRINK_IDLE_SECONDS 1.0
#define LINGER_TIMEOUT 2.0  /* seconds */

static double connection_idle_timeout = CONNECTION_DEFAULT_IDLE_TIMEOUT;
static double connection_header_timeout = CONNECTION_DEFAULT_HEADER_TIMEOUT;
#define CONNECTION_MEMORY_PRESSURE_LIMIT (64U * 1024 * 1024)
#define CONNECTION_MEMORY_PRESSURE_COOLDOWN 0.25
#define DNS_CLIENT_BUCKET_BITS 10
#define DNS_CLIENT_BUCKETS (1u << DNS_CLIENT_BUCKET_BITS)


struct resolv_cb_data {
    struct Connection *connection;
    const struct Address *address;
    struct ev_loop *loop;
    int cb_free_addr;
    /* The query's slot under the DNS limits. It belongs to the query, not
     * to the connection, as the lookup outlives a connection that closes
     * while it runs; free_resolv_cb_data() releases it. */
    int dns_slot;
    struct DnsClientUsageEntry *dns_client_usage;
};


static TAILQ_HEAD(ConnectionHead, Connection) connections;
static TAILQ_HEAD(BufferIdleQueue, Connection) shrink_candidates;

static struct ev_timer buffer_shrink_timer;
static struct ev_loop *buffer_shrink_loop;
static int buffer_shrink_timer_configured;
static ev_tstamp buffer_pressure_last_run;
static size_t client_buffer_max_size = CLIENT_BUFFER_MAX_SIZE;
static size_t server_buffer_max_size = SERVER_BUFFER_MAX_SIZE;

/* Limit shrink candidate queue to prevent unbounded memory growth */
#define SHRINK_CANDIDATES_MAX_SIZE 4096
static size_t shrink_candidates_count = 0;

static inline int client_socket_open(const struct Connection *);
static inline int server_socket_open(const struct Connection *);

static void reactivate_watcher(struct ev_loop *, struct ev_io *, int, int, int,
        const struct Buffer *, const struct Buffer *);
static int server_buffer_may_grow(int);

static void connection_cb(struct ev_loop *, struct ev_io *, int);
static void resolv_cb(struct Address *, void *);
static void reactivate_watchers(struct Connection *, struct ev_loop *);
static void reactivate_watchers_with_state(struct Connection *, struct ev_loop *, int, int);
static int insert_proxy_v1_header(struct Connection *);
static int ensure_proxy_header(struct Connection *);
static int parse_incoming_proxy_header(struct Connection *);
static void parse_client_request(struct Connection *, struct ev_loop *);
static int resolve_server_address(struct Connection *, struct ev_loop *);
static void initiate_server_connect(struct Connection *, struct ev_loop *);
static void close_connection(struct Connection *, struct ev_loop *);
static void close_client_socket(struct Connection *, struct ev_loop *);
static void abort_connection(struct Connection *, struct ev_loop *);
static void close_server_socket(struct Connection *, struct ev_loop *);
static struct Connection *new_connection(struct ev_loop *);
static void log_connection(struct Connection *);
static void log_bad_request(struct Connection *, const char *, size_t, int);
static void free_connection(struct Connection *);
static int cache_client_local_addr(struct Connection *, int);
static int client_reset(int);
static void print_connection(FILE *, const struct Connection *);
static void free_resolv_cb_data(void *);
static void log_client_failed(const struct Connection *, int);
static void warn_backend_failed(const struct Connection *, const char *);
static void connection_idle_cb(struct ev_loop *, struct ev_timer *, int);
static void connection_header_timeout_cb(struct ev_loop *, struct ev_timer *, int);
static size_t connections_memory_usage_bytes(void);
static size_t connections_memory_peak_bytes(void);
static size_t connections_active_count(void);
static size_t connections_peak_count(void);
static void copy_sockaddr_to_storage(struct sockaddr_storage *, const void *, socklen_t);
static void reset_idle_timer(struct Connection *, struct ev_loop *);
static void connection_pass_eof(struct Connection *, struct ev_loop *);
static int server_connecting(const struct Connection *);
static int backend_connect_pending(const struct Connection *);
static int server_eof_pending(const struct Connection *);
static int backend_answered(const struct Connection *);
#ifdef __linux__
static double data_moved_ago(int);
#endif
static void read_server_rest(struct Connection *, struct ev_loop *);
static void server_failed(struct Connection *, struct ev_loop *);
static void push_abort_message(struct Connection *);
static void stop_idle_timer(struct Connection *, struct ev_loop *);
static int client_lingers(struct Connection *, struct ev_loop *);
static void start_header_timer(struct Connection *, struct ev_loop *);
static void stop_header_timer(struct Connection *, struct ev_loop *);

static void buffer_shrink_timer_cb(struct ev_loop *, struct ev_timer *, int);
static void start_buffer_shrink_timer(struct ev_loop *);
static void stop_buffer_shrink_timer(struct ev_loop *);
static void maybe_stop_buffer_shrink_timer(struct ev_loop *);
static void shrink_idle_buffers(ev_tstamp now, int force);
static void connection_memory_apply_pressure(void);
static void shrink_candidate_update(struct Connection *, struct ev_loop *, ev_tstamp);
static void shrink_candidate_remove(struct Connection *);
static void shrink_candidate_insert(struct Connection *);
static ev_tstamp connection_last_activity(const struct Connection *);
#ifdef USE_SO_SPLICE
static int try_splice(struct Connection *, struct ev_loop *);
static void splice_cb(struct ev_loop *, struct ev_io *, int);
static int splice_progressed(struct Connection *);
static void splice_account(struct Connection *, ev_tstamp);
static int socket_disconnected(int);
static void splice_server_failed(struct Connection *, struct ev_loop *, int);
#endif

/* A bucket lives for RATE_LIMIT_IDLE_TTL after its last connection. A
 * chain is kept in the order its sources were last seen, and holds at
 * most RATE_LIMIT_MAX_CHAIN_LENGTH buckets, and the table at most
 * RATE_LIMIT_MAX_BUCKETS, some 100 MB: a new source then takes the bucket
 * of the source its chain saw least recently, which only gets a fresh
 * allowance when it comes back. A client from a large IPv6 prefix can
 * bring that many sources in that window. */
#define RATE_LIMIT_TABLE_SIZE 65536
#define RATE_LIMIT_IDLE_TTL 300.0
#define RATE_LIMIT_CLEANUP_INTERVAL 60.0
#define RATE_LIMIT_MAX_CHAIN_LENGTH 32
#define RATE_LIMIT_MAX_BUCKETS 524288
/* Buckets for sources first seen in a UDP datagram, whose address may be
 * forged: they are limited in number and may only fill half of a chain,
 * so that forged datagrams cannot grow the table without bound or leave
 * no room for TCP clients. */
#define RATE_LIMIT_MAX_UDP_BUCKETS 65536
#define RATE_LIMIT_MAX_UDP_CHAIN_LENGTH (RATE_LIMIT_MAX_CHAIN_LENGTH / 2)

/* What a source is allowed: TCP connections have one token bucket, and
 * new UDP sessions, whose source address may be forged, one of their own,
 * so that forged datagrams cannot use up the TCP allowance of the address
 * they name */
enum rate_limit_kind {
    RATE_LIMIT_CONNECTION,
    RATE_LIMIT_UDP_SESSION,
    RATE_LIMIT_KINDS
};

struct RateLimitBucket {
    struct sockaddr_storage addr;
    struct {
        ev_tstamp last_check;
        double allowance;
    } limit[RATE_LIMIT_KINDS];
    struct RateLimitBucket *next;
    uint32_t addr_hash;
    uint32_t addr_v4;
    int is_v4;
    int udp_created;
};

static struct RateLimitBucket *rate_limit_bucket_acquire(void);
static void rate_limit_bucket_release(struct RateLimitBucket *bucket);

static struct RateLimitBucket *rate_limit_table[RATE_LIMIT_TABLE_SIZE];
/* Buckets in the table: an empty table is never scanned, as on OpenBSD
 * even reading an untouched page makes it resident */
static size_t rate_limit_count;
static size_t rate_limit_udp_count;
static struct RateLimitBucket *rate_limit_free_list;
static size_t rate_limit_free_count;
#define RATE_LIMIT_MAX_FREE 2048
static ev_tstamp rate_limit_last_cleanup;
static double per_ip_connection_rate_limit;
static uint32_t rate_limit_hash_seed;
/* backend_affinity hashes the client with a seed of its own: the record a
 * client is sent to lets it work out its hash, which must tell it nothing
 * about the seed of the per-IP tables */
static uint32_t affinity_hash_seed;
/* Prefix length used to group native IPv6 clients for the per-IP limits.
 * Default /64 (the usual single-subscriber allocation); overridden at
 * startup and reload from per_ip_ipv6_prefix (DEFAULT_PER_IP_IPV6_PREFIX). */
static unsigned int per_ip_ipv6_prefix_bits = 64;

static enum ListenerACLMode backend_acl_mode = LISTENER_ACL_MODE_DISABLED;
static struct ListenerACLRule_head backend_acl_rules =
    SLIST_HEAD_INITIALIZER(backend_acl_rules);
static int tcp_fastopen_enabled;

/* Sized like the rate limiter table: a full chain refuses connections. */
#define CONN_COUNT_TABLE_SIZE 65536
#define CONN_COUNT_MAX_CHAIN_LENGTH 32

/* TCP connections and UDP sessions are counted apart against
 * per_ip_max_connections, for the reason the rate limit gives them an
 * allowance each */
enum conn_count_kind {
    CONN_COUNT_TCP,
    CONN_COUNT_UDP,
    CONN_COUNT_KINDS
};

struct ConnCountBucket {
    struct sockaddr_storage addr;
    size_t count[CONN_COUNT_KINDS];
    struct ConnCountBucket *next;
    uint32_t addr_hash;
    uint32_t addr_v4;
    int is_v4;
};

static struct ConnCountBucket *conn_count_table[CONN_COUNT_TABLE_SIZE];
static struct ConnCountBucket *conn_count_free_list;
static size_t conn_count_free_count;
#define CONN_COUNT_MAX_FREE 2048
static size_t per_ip_max_connections_limit;

/* The connections a '*' entry routed, by the address and port their
 * backend socket sends from. Such an entry leads where the client says,
 * which may be a listener of this sniproxy: the connection that listener
 * then accepts comes from the backend socket's own address and port, and
 * is refused. Each hop would otherwise open the next, charged to this
 * host's address rather than the client's, until the connection ceiling;
 * the dtls sessions have a table of the same kind. */
#define BACKEND_SOCKET_BUCKETS 1024
static struct Connection *backend_socket_table[BACKEND_SOCKET_BUCKETS];
static uint64_t backend_socket_key;

/* Lookups of UDP sessions are counted apart from those of TCP connections,
 * as a datagram's source address may be forged */
struct DnsClientUsageEntry {
    struct sockaddr_storage addr;
    uint32_t addr_hash;
    uint32_t addr_v4;
    int is_v4;
    int udp;
    size_t outstanding;
    struct DnsClientUsageEntry *next;
};

static struct DnsClientUsageEntry *dns_client_table[DNS_CLIENT_BUCKETS];
static size_t max_dns_queries_per_client = DEFAULT_DNS_QUERIES_PER_CLIENT;

static size_t connection_memory_in_use;
static size_t connection_memory_peak;
static size_t connection_active_count;
static size_t connection_peak_count;
static size_t max_global_connections;
/* Backend sockets of dtls sessions. They share the descriptors of
 * max_global_connections, which counts two for each TCP connection. */
static size_t udp_socket_count;
static ev_tstamp max_connections_log_throttle;

static void connection_memory_adjust(ssize_t delta);
static void buffer_memory_observer(ssize_t delta);
static int descriptor_budget_allows(size_t, size_t);
static void connection_account_add(void);
static void connection_account_remove(void);

static inline double rate_limit_bucket_capacity(void);
static void rate_limit_reset(void);
static void rate_limit_cleanup(ev_tstamp);
static uint32_t hash_sockaddr_ip(const struct sockaddr_storage *, uint32_t *, int *);
static uint32_t hash_sockaddr_ip_seeded(const struct sockaddr_storage *,
        uint32_t, uint32_t *, int *);
static int conn_count_allow(const struct sockaddr_storage *,
        enum conn_count_kind);
static void conn_count_increment(const struct sockaddr_storage *,
        enum conn_count_kind);
static void conn_count_decrement(const struct sockaddr_storage *,
        enum conn_count_kind);
static void conn_count_bucket_release(struct ConnCountBucket *);
static int sockaddr_equal_ip(const struct sockaddr_storage *,
        const struct sockaddr_storage *);
static int rate_limit_allow_connection(const struct sockaddr_storage *,
        ev_tstamp, enum rate_limit_kind);
static const char *format_sockaddr_ip(const struct sockaddr_storage *, char *, size_t);
static void backend_socket_add(struct Connection *, int);
static void backend_socket_remove(struct Connection *);
static int backend_socket_find(const struct sockaddr_storage *, socklen_t, int);


static int push_proxy_header(struct Connection *, const char *, size_t);

static ev_tstamp
loop_now(struct ev_loop *loop) {
    if (loop != NULL)
        return ev_now(loop);

    return ev_time();
}


/*
 * Zero the data every TCP connection still holds in its buffers, and free
 * them, as the helper would keep its copy once main changes them. A helper
 * restarted at run time is forked from the main process and holds a copy
 * of its memory: it calls this right after the fork, so that a compromised
 * helper does not get the requests and answers main had yet to pass on.
 * What the buffers already passed on is zeroed as it goes, and buffers and
 * decoded HTTP/2 headers are zeroed when they are freed; other copies main
 * keeps, such as hostnames and a ClientHello waiting on a DTLS lookup, are
 * not wiped.
 */
void
connections_wipe_buffers(void) {
    struct Connection *con;

    TAILQ_FOREACH(con, &connections, entries) {
        buffer_wipe(con->client.buffer);
        buffer_wipe(con->server.buffer);
        free(con->client.buffer->buffer);
        free(con->server.buffer->buffer);
        con->client.buffer->buffer = con->server.buffer->buffer = NULL;
    }
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}

void
init_connections(void) {
    TAILQ_INIT(&connections);
    TAILQ_INIT(&shrink_candidates);
    buffer_pressure_last_run = 0.0;

    /* Initialize hash seeds for all IP-based hash tables (rate limiting,
     * per-IP connection counting, DNS client tracking) and for backend
     * affinity */
    if (rate_limit_hash_seed == 0) {
        rate_limit_hash_seed = arc4random();
        if (rate_limit_hash_seed == 0)
            rate_limit_hash_seed = 0xdeadbeef;
    }
    while (affinity_hash_seed == 0 ||
            affinity_hash_seed == rate_limit_hash_seed)
        affinity_hash_seed = arc4random();
    arc4random_buf(&backend_socket_key, sizeof(backend_socket_key));

    rate_limit_reset();
    buffer_set_memory_observer(buffer_memory_observer);
    for (size_t i = 0; i < DNS_CLIENT_BUCKETS; i++)
        dns_client_table[i] = NULL;

    if (BUFFER_SHRINK_IDLE_SECONDS > 0.0) {
        ev_timer_init(&buffer_shrink_timer, buffer_shrink_timer_cb,
                BUFFER_SHRINK_IDLE_SECONDS, BUFFER_SHRINK_IDLE_SECONDS);
        buffer_shrink_timer.data = NULL;
        buffer_shrink_timer_configured = 1;
        buffer_shrink_loop = NULL;
    }
}

/**
 * Accept a new incoming connection
 *
 * Returns 1 on success or 0 on error;
 */
int
accept_connection(struct Listener *listener, struct ev_loop *loop) {
    int sockfd = -1;
    int rc = 0;
    struct Connection *con = new_connection(loop);
    if (con == NULL) {
        err("new_connection failed");
        /* Set a deterministic errno: accept_cb inspects errno after a
         * <= 0 return to decide on a backoff, and err() above may have
         * clobbered it. ENOMEM pauses accepting, as EMFILE does, since
         * the client stays queued and the listener readable. */
        errno = ENOMEM;
        return 0;
    }
    con->listener = listener_ref_get(listener);
    con->protocol = listener->protocol;
    con->accept_proxy_protocol = listener->accept_proxy_protocol;
    con->transparent_proxy = listener->transparent_proxy;

#ifdef HAVE_ACCEPT4
    int accept_flags = SOCK_NONBLOCK;
#ifdef SOCK_CLOEXEC
    accept_flags |= SOCK_CLOEXEC;
#endif
    sockfd = accept4(listener->watcher.fd,
                    (struct sockaddr *)&con->client.addr,
                    &con->client.addr_len,
                    accept_flags);
#else
    sockfd = accept(listener->watcher.fd,
                    (struct sockaddr *)&con->client.addr,
                    &con->client.addr_len);
#endif
    if (sockfd < 0) {
        int saved_errno = errno;

        /* ECONNABORTED and EPROTO only say that a client went away
         * before it was accepted, as the BSDs report it */
        if (saved_errno == EMFILE || saved_errno == ENFILE)
            warn("accept failed (%s); hitting fd limit", strerror(saved_errno));
        else if (!IS_TEMPORARY_SOCKERR(saved_errno) &&
                saved_errno != ECONNABORTED && saved_errno != EPROTO)
            warn("accept failed: %s", strerror(saved_errno));

        errno = saved_errno;
        goto cleanup;
    }

#if !defined(HAVE_ACCEPT4) || !defined(SOCK_CLOEXEC)
    if (set_cloexec(sockfd) < 0) {
        int saved_errno = errno;
        warn("fcntl(FD_CLOEXEC) failed on accepted socket: %s", strerror(errno));
        errno = saved_errno;
        goto cleanup;
    }
#endif

#ifndef HAVE_ACCEPT4
    {
        int flags = fcntl(sockfd, F_GETFL, 0);
        if (flags < 0) {
            warn("fcntl F_GETFL failed on accepted socket: %s", strerror(errno));
            goto cleanup;
        }
        if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
            warn("fcntl F_SETFL O_NONBLOCK failed on accepted socket: %s", strerror(errno));
            goto cleanup;
        }
    }
#endif

    /* TCP options only exist on TCP sockets; on a unix listener the call
     * fails and would log a warning for every connection. */
    if (address_sa(listener->address)->sa_family != AF_UNIX) {
        int on = 1;
        if (setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) < 0) {
            if (client_reset(errno))
                debug("setsockopt TCP_NODELAY failed: %s", strerror(errno));
            else
                warn("setsockopt TCP_NODELAY failed: %s", strerror(errno));
        }
    }

    if (!listener_acl_allows(listener, &con->client.addr)) {
        char addrbuf[INET6_ADDRSTRLEN];
        char listener_buf[ADDRESS_BUFFER_SIZE];
        const char *ip = format_sockaddr_ip(&con->client.addr, addrbuf, sizeof(addrbuf));

        info("Connection from %s denied by ACL on %s",
                ip != NULL ? ip : "(unknown)",
                display_address(listener->address, listener_buf, sizeof(listener_buf)));
        rc = 1;
        goto cleanup;
    }

    ev_tstamp now = loop_now(loop);
    /* A client over its limits may keep trying, so only one refusal a
     * second is a notice */
    static ev_tstamp last_limit_notice;

    if (backend_socket_find(&con->client.addr, con->client.addr_len, sockfd)) {
        static ev_tstamp last_logged;

        if (log_due(&last_logged, now)) {
            char addrbuf[INET6_ADDRSTRLEN + 8];
            char listener_buf[ADDRESS_BUFFER_SIZE];

            warn("refusing a connection from %s on %s, which a backend "
                    "socket of sniproxy opened: a '*' entry leads back to "
                    "a listener",
                    display_sockaddr(&con->client.addr, con->client.addr_len,
                            addrbuf, sizeof(addrbuf)),
                    display_address(listener->address, listener_buf,
                            sizeof(listener_buf)));
        }
        /* Reset it, whether its request has arrived yet or not, so that
         * the connection it comes from sees a backend that failed, and
         * its client gets the protocol's error rather than an empty
         * answer */
        struct linger reset = { .l_onoff = 1, .l_linger = 0 };
        if (setsockopt(sockfd, SOL_SOCKET, SO_LINGER, &reset,
                    sizeof(reset)) < 0)
            warn("setsockopt SO_LINGER failed: %s", strerror(errno));
        rc = 1;
        goto cleanup;
    }

    int allowed = rate_limit_allow_connection(&con->client.addr, now,
            RATE_LIMIT_CONNECTION);
    if (allowed <= 0) {
        char addrbuf[INET6_ADDRSTRLEN];
        const char *ip = format_sockaddr_ip(&con->client.addr, addrbuf, sizeof(addrbuf));

        if (allowed < 0)
            info("Per-IP rate limiter has no room for %s, refusing its connection",
                    ip != NULL ? ip : "(unknown)");
        else
            (log_due(&last_limit_notice, now) ? notice : info)(
                    "Per-IP connection rate (%.0f a second) exceeded for %s",
                    per_ip_connection_rate_limit,
                    ip != NULL ? ip : "(unknown)");
        rc = 1;
        goto cleanup;
    }

    if (!conn_count_allow(&con->client.addr, CONN_COUNT_TCP)) {
        char addrbuf[INET6_ADDRSTRLEN];
        const char *ip = format_sockaddr_ip(&con->client.addr, addrbuf, sizeof(addrbuf));

        (log_due(&last_limit_notice, now) ? notice : info)(
                "Per-IP max connections (%zu) exceeded for %s",
                per_ip_max_connections_limit,
                ip != NULL ? ip : "(unknown)");
        rc = 1;
        goto cleanup;
    }

    if (!descriptor_budget_allows(connection_active_count + 1,
                udp_socket_count)) {
        /* A last time later than now means the wall clock went back */
        if (now < max_connections_log_throttle ||
                now - max_connections_log_throttle >= 1.0) {
            char addrbuf[INET6_ADDRSTRLEN];
            const char *ip = format_sockaddr_ip(&con->client.addr, addrbuf, sizeof(addrbuf));
            notice("Maximum global connections (%zu) reached; dropping %s",
                    max_global_connections,
                    ip != NULL ? ip : "(unknown)");
            max_connections_log_throttle = now;
        }
        rc = 1;
        goto cleanup;
    }

    if (cache_client_local_addr(con, sockfd) != 0) {
        if (client_reset(errno))
            debug("getsockname failed on accepted socket: %s",
                    strerror(errno));
        else
            warn("getsockname failed on accepted socket: %s",
                    strerror(errno));
    }

    /* Avoiding type-punned pointer warning */
    struct ev_io *client_watcher = &con->client.watcher;
    ev_io_init(client_watcher, connection_cb, sockfd, EV_READ);
    con->client.watcher.data = con;
    con->state = ACCEPTED;
    con->established_timestamp = now;

    con->peer_addr = con->client.addr;

    TAILQ_INSERT_HEAD(&connections, con, entries);
    connection_account_add();
    conn_count_increment(&con->peer_addr, CONN_COUNT_TCP);
    start_buffer_shrink_timer(loop);

    ev_io_start(loop, client_watcher);
    reset_idle_timer(con, loop);
    start_header_timer(con, loop);

    shrink_candidate_update(con, loop, 0.0);
    return 1;

cleanup:
    {
        int saved_errno = errno;
        if (sockfd >= 0)
            close(sockfd);
        free_connection(con);
        errno = saved_errno;
    }
    return rc;
}

/*
 * Close and free all connections
 */
void
free_connections(struct ev_loop *loop) {
    struct Connection *iter;
    while ((iter = TAILQ_FIRST(&connections)) != NULL) {
        TAILQ_REMOVE(&connections, iter, entries);
        connection_account_remove();
        conn_count_decrement(&iter->peer_addr, CONN_COUNT_TCP);
#ifdef USE_SO_SPLICE
        if (iter->spliced)
            splice_account(iter, ev_now(loop));
#endif
        close_connection(iter, loop);
        /* Connections still open at shutdown end here, and get their
         * access log line like any other */
        if (iter->listener->access_log)
            log_connection(iter);
        free_connection(iter);
    }
    stop_buffer_shrink_timer(loop);
}

/*
 * Get or create a secure directory for temporary files.
 * Returns a static buffer containing the path, or NULL on error.
 * The directory is created with mode 0700 (owner-only access).
 */
static int tempdir_fd = -1;

static const char *
get_secure_temp_dir(void) {
    static char temp_dir[PATH_MAX];
    static int initialized = 0;

    /* Dumps are made in the directory opened, which a cleaner of /tmp
     * may remove, and another user then put something else at its path:
     * a directory the path no longer leads to is set up again */
    if (initialized) {
        struct stat st_path, st_fd;

        if (lstat(temp_dir, &st_path) == 0 && fstat(tempdir_fd, &st_fd) == 0 &&
                st_path.st_dev == st_fd.st_dev && st_path.st_ino == st_fd.st_ino)
            return temp_dir;
        close(tempdir_fd);
        tempdir_fd = -1;
        initialized = 0;
    }

    /* Try XDG_RUNTIME_DIR first (user-specific, auto-cleaned) */
    const char *xdg_runtime = getenv("XDG_RUNTIME_DIR");
    if (xdg_runtime != NULL && xdg_runtime[0] == '/') {
        struct stat st;
        /* SECURITY: Use lstat() instead of stat() to reject symlinks.
         * An attacker could set XDG_RUNTIME_DIR to a symlink pointing to
         * a privileged location, causing us to create files there.
         * lstat() does not follow symlinks, protecting against this attack. */
        if (lstat(xdg_runtime, &st) == 0 && S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
            /* Verify it's owned by us and has secure permissions */
            if (st.st_uid == getuid() && (st.st_mode & (S_IRWXG | S_IRWXO)) == 0) {
                if (snprintf(temp_dir, sizeof(temp_dir), "%s/sniproxy",
                            xdg_runtime) >= (int)sizeof(temp_dir)) {
                    warn("XDG_RUNTIME_DIR path too long");
                    goto fallback;
                }

                /* Create sniproxy subdirectory if needed */
                if (mkdir(temp_dir, 0700) < 0 && errno != EEXIST) {
                    warn("Failed to create %s: %s", temp_dir, strerror(errno));
                    goto fallback;
                }

                /* SECURITY: Open directory with O_DIRECTORY to atomically verify it's
                 * a directory and not a symlink (TOCTOU-safe validation).
                 * O_DIRECTORY fails if path is a symlink, and O_NOFOLLOW provides
                 * additional protection. fstat() on the fd ensures we're checking
                 * the actual directory we opened, not a replacement. */
                int dir_fd = open(temp_dir, O_RDONLY | O_DIRECTORY
#ifdef O_NOFOLLOW
                    | O_NOFOLLOW
#endif
#ifdef O_CLOEXEC
                    | O_CLOEXEC
#endif
                    , 0);
                if (dir_fd < 0) {
                    warn("Failed to open directory %s: %s", temp_dir, strerror(errno));
                    goto fallback;
                }

                /* Verify ownership and permissions using fstat on the fd */
                if (fstat(dir_fd, &st) == 0 && S_ISDIR(st.st_mode) &&
                    st.st_uid == getuid() && (st.st_mode & (S_IRWXG | S_IRWXO)) == 0) {
                    tempdir_fd = dir_fd;
                    initialized = 1;
                    return temp_dir;
                }
                close(dir_fd);
                warn("Security check failed for %s", temp_dir);
            }
        }
    }

fallback:
    /* Fallback: Use /var/run/sniproxy or /tmp/sniproxy-<uid> */
    {
        /* First try /var/run/sniproxy (system-wide location) */
        const char *fallback_dir = "/var/run/sniproxy";
        struct stat st;

    if (mkdir(fallback_dir, 0700) == 0 || errno == EEXIST) {
        int dir_fd = open(fallback_dir, O_RDONLY | O_DIRECTORY
#ifdef O_NOFOLLOW
            | O_NOFOLLOW
#endif
#ifdef O_CLOEXEC
            | O_CLOEXEC
#endif
            , 0);
        if (dir_fd >= 0) {
            if (fstat(dir_fd, &st) == 0 && S_ISDIR(st.st_mode) &&
                st.st_uid == getuid() &&
                (st.st_mode & (S_IRWXG | S_IRWXO)) == 0) {
                if (snprintf(temp_dir, sizeof(temp_dir), "%s",
                        fallback_dir) < (int)sizeof(temp_dir)) {
                    tempdir_fd = dir_fd;
                    initialized = 1;
                    return temp_dir;
                }
                close(dir_fd);
            } else {
                close(dir_fd);
            }
        }
    }

    /* Last resort: Use /tmp/sniproxy-<uid> for backwards compatibility,
     * but with uid in the path to avoid conflicts */
    if (snprintf(temp_dir, sizeof(temp_dir), "/tmp/sniproxy-%u", getuid())
        >= (int)sizeof(temp_dir)) {
        warn("Failed to construct temp directory path");
        return NULL;
    }

    if (mkdir(temp_dir, 0700) < 0 && errno != EEXIST) {
        warn("Failed to create %s: %s", temp_dir, strerror(errno));
        return NULL;
    }

    /* SECURITY: Reject symlinks via lstat before opening */
    if (lstat(temp_dir, &st) != 0) {
        warn("lstat failed for %s: %s", temp_dir, strerror(errno));
        return NULL;
    }

    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) {
        warn("%s exists but is not a secure directory", temp_dir);
        return NULL;
    }

    /* SECURITY: Atomically verify directory with fstat on fd (TOCTOU-safe) */
    int dir_fd = open(temp_dir, O_RDONLY | O_DIRECTORY
#ifdef O_NOFOLLOW
        | O_NOFOLLOW
#endif
#ifdef O_CLOEXEC
        | O_CLOEXEC
#endif
        , 0);
    if (dir_fd < 0) {
        warn("Failed to open directory %s: %s", temp_dir, strerror(errno));
        return NULL;
    }

    if (fstat(dir_fd, &st) != 0) {
        int saved_errno = errno;
        close(dir_fd);
        warn("fstat failed for %s: %s", temp_dir, strerror(saved_errno));
        return NULL;
    }

    if (!S_ISDIR(st.st_mode)) {
        close(dir_fd);
        warn("%s exists but is not a directory", temp_dir);
        return NULL;
    }

    if (st.st_uid != getuid()) {
        close(dir_fd);
        warn("%s is not owned by current user (uid %u != %u)",
             temp_dir, st.st_uid, getuid());
        return NULL;
    }

    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        close(dir_fd);
        warn("%s has insecure permissions (mode 0%o)", temp_dir, st.st_mode & 0777);
        return NULL;
    }

    tempdir_fd = dir_fd;
    initialized = 1;
    return temp_dir;
    }
}

/* dumps a list of all connections for debugging */
void
print_connections(void) {
    const char *temp_dir = get_secure_temp_dir();
    if (temp_dir == NULL) {
        warn("Failed to get secure temp directory");
        return;
    }

    char filename[PATH_MAX];
    char dump_name[64];
    int fd = -1;
    int attempts = 0;
    int open_flags = O_WRONLY | O_CREAT | O_EXCL;
    /* Like the log files, write-only once they were handed over by root:
     * a helper process compromised from the network runs as the same
     * user and must not read the clients' addresses from the dump */
    mode_t dump_mode = logger_files_write_only() ? S_IWUSR : S_IRUSR | S_IWUSR;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif

    /* O_CREAT | O_EXCL refuses to follow a symlink at the chosen name */
    mode_t old_umask = umask(077);
    do {
        snprintf(dump_name, sizeof(dump_name), "connections-%08x",
                (unsigned int)arc4random());
        if (snprintf(filename, sizeof(filename), "%s/%s", temp_dir,
                    dump_name) >= (int)sizeof(filename)) {
            umask(old_umask);
            warn("Temp filename path too long");
            return;
        }
        fd = openat(tempdir_fd, dump_name, open_flags, dump_mode);
    } while (fd < 0 && errno == EEXIST && ++attempts < 16);
    umask(old_umask);
    if (fd < 0) {
        warn("Failed to create %s: %s", filename, strerror(errno));
        return;
    }

#ifndef O_CLOEXEC
    if (set_cloexec(fd) < 0) {
        warn("set_cloexec failed for %s: %s", filename, strerror(errno));
        close(fd);
        (void)unlinkat(tempdir_fd, dump_name, 0);
        return;
    }
#endif

    FILE *temp = fdopen(fd, "w");
    if (temp == NULL) {
        warn("fdopen failed: %s", strerror(errno));
        close(fd);
        (void)unlinkat(tempdir_fd, dump_name, 0);
        return;
    }

    fprintf(temp, "Running connections:\n");
    fprintf(temp, "  active=%zu peak=%zu memory=%zuB peak_memory=%zuB\n\n",
            connections_active_count(), connections_peak_count(),
            connections_memory_usage_bytes(), connections_memory_peak_bytes());
    struct Connection *iter = TAILQ_FIRST(&connections);
    while (iter != NULL) {
        print_connection(temp, iter);
        iter = TAILQ_NEXT(iter, entries);
    }

    udp_print_sessions(temp);

    if (fclose(temp) < 0) {
        warn("fclose failed: %s", strerror(errno));
        (void)unlinkat(tempdir_fd, dump_name, 0);
        return;
    }

    notice("Dumped connections to %s", filename);
}

/*
 * Test is client socket is open
 *
 * Returns true iff the client socket is opened based on connection state.
 */
static inline int
client_socket_open(const struct Connection *con) {
    return con->state == ACCEPTED ||
        con->state == PARSED ||
        con->state == RESOLVING ||
        con->state == RESOLVED ||
        con->state == CONNECTED ||
        con->state == SERVER_CLOSED;
}

/*
 * Test is server socket is open
 *
 * Returns true iff the server socket is opened based on connection state.
 */
static inline int
server_socket_open(const struct Connection *con) {
    return con->state == CONNECTED ||
        con->state == CLIENT_CLOSED;
}

/*
 * Main client callback: this is used by both the client and server watchers
 *
 * The logic is almost the same except for:
 *  + input buffer
 *  + output buffer
 *  + how to close the socket
 *
 */
static void
connection_cb(struct ev_loop *loop, struct ev_io *w, int revents) {
    struct Connection *con = (struct Connection *)w->data;
    int is_client = &con->client.watcher == w;
    struct Buffer *input_buffer =
        is_client ? con->client.buffer : con->server.buffer;
    struct Buffer *output_buffer =
        is_client ? con->server.buffer : con->client.buffer;
        int client_open = client_socket_open(con);
    int server_open = server_socket_open(con);
    
    /* A full server buffer only has a read pending when
     * reactivate_watcher() allowed it to double: grow it before reading.
     * If that fails, keep this size, so that the backend simply waits for
     * the client instead of the read being retried. */
    if (revents & EV_READ && !is_client && buffer_room(input_buffer) == 0 &&
            server_buffer_may_grow(client_open) &&
            buffer_can_double(input_buffer) &&
            buffer_resize(input_buffer, buffer_size(input_buffer) * 2) < 0) {
        char server[ADDRESS_BUFFER_SIZE];

        warn("Unable to grow the buffer for %s beyond %zu bytes: %s",
                display_sockaddr(&con->server.addr, con->server.addr_len,
                        server, sizeof(server)),
                buffer_size(input_buffer), strerror(errno));
        buffer_set_max_size(input_buffer, buffer_size(input_buffer));
    }

    if (revents & EV_READ && buffer_room(input_buffer)) {
        ssize_t bytes_received = 0;
        int read_activity = 0;

        do {
            bytes_received = buffer_recv(input_buffer, w->fd, 0, loop);
            if (bytes_received > 0) {
                read_activity = 1;
                continue;
            }

            /*
             * Stop retrying within this callback even when interrupted so
             * other watchers can run. EINTR is treated as a temporary error
             * below.
             */
            break;
        } while (buffer_room(input_buffer));

        if (read_activity)
            reset_idle_timer(con, loop);

        if (bytes_received < 0 && !IS_TEMPORARY_SOCKERR(errno)) {
            if (is_client) {
                log_client_failed(con, errno);
                close_client_socket(con, loop);
                client_open = 0;
            } else {
                warn_backend_failed(con, strerror(errno));
                server_failed(con, loop);
                server_open = 0;
            }
            revents = 0; /* Clear revents so we don't try to send */
        } else if (bytes_received == 0) {
            /* The peer shut down its sending side. It may still read what
             * the other peer sends, so keep its socket open and only stop
             * reading it; connection_pass_eof() passes the end on. A
             * server that ends while the client is gone closes. */
            if (is_client)
                con->client_eof = 1;
            else if (con->state == CONNECTED)
                con->server_eof = 1;
            else {
                close_server_socket(con, loop);
                server_open = 0;
            }
            revents = 0;
        }
    }

    /* Transmit */
    if (revents & EV_WRITE && buffer_len(output_buffer)) {
        ssize_t bytes_transmitted = 0;
        int write_activity = 0;

        do {
            bytes_transmitted = buffer_send(output_buffer, w->fd, 0, loop);
            if (bytes_transmitted > 0) {
                write_activity = 1;
                continue;
            }

            /* See comment above for receive side. */
            break;
        } while (buffer_len(output_buffer));

        if (write_activity)
            reset_idle_timer(con, loop);

        if (bytes_transmitted < 0 && !IS_TEMPORARY_SOCKERR(errno)) {
            if (is_client) {
                log_client_failed(con, errno);
                close_client_socket(con, loop);
                client_open = 0;
            } else {
                warn_backend_failed(con, strerror(errno));
                read_server_rest(con, loop);
                server_failed(con, loop);
                server_open = 0;
            }
        }
    }

    /* Handle any state specific logic, note we may transition through several
     * states during a single call */
    if (is_client && con->state == ACCEPTED)
        parse_client_request(con, loop);
    if (is_client && con->state == PARSED) {
        if (resolve_server_address(con, loop) < 0)
            return;
    }
    if (is_client && con->state == RESOLVED) {
        initiate_server_connect(con, loop);
        server_open = server_socket_open(con);
    }

#ifdef USE_SO_SPLICE
    /* Attempt kernel-level splice once both buffers have been flushed,
     * while both directions are still open */
    if (con->state == CONNECTED && !con->spliced &&
            !con->client_eof && !con->server_eof &&
            buffer_len(con->client.buffer) == 0 &&
            buffer_len(con->server.buffer) == 0) {
        if (try_splice(con, loop))
            return;
    }
#endif

    connection_pass_eof(con, loop);
    client_open = client_socket_open(con);
    server_open = server_socket_open(con);

    /* Close other socket if we have flushed corresponding buffer */
    if (con->state == SERVER_CLOSED && buffer_len(con->server.buffer) == 0 &&
            !client_lingers(con, loop)) {
        close_client_socket(con, loop);
        client_open = 0;
    }
    if (con->state == CLIENT_CLOSED && buffer_len(con->client.buffer) == 0) {
        close_server_socket(con, loop);
        server_open = 0;
    }

    if (con->state == CLOSED) {
        stop_idle_timer(con, loop);
        stop_header_timer(con, loop);
        TAILQ_REMOVE(&connections, con, entries);
        connection_account_remove();
        conn_count_decrement(&con->peer_addr, CONN_COUNT_TCP);

        if (con->listener->access_log)
            log_connection(con);

        free_connection(con);
        maybe_stop_buffer_shrink_timer(loop);
        return;
    }

    reactivate_watchers_with_state(con, loop, client_open, server_open);
}

/*
 * Once all a peer sent before shutting down its sending side has gone
 * out, shut down our sending side towards the other peer, and close the
 * connection once both directions have ended this way.
 */
static void
connection_pass_eof(struct Connection *con, struct ev_loop *loop) {
    if (con->state != CONNECTED)
        return;

    if (server_eof_pending(con) && !server_connecting(con)) {
        if (shutdown(con->server.watcher.fd, SHUT_WR) < 0 &&
                !IS_PEER_GONE_SOCKERR(errno))
            warn("shutdown(server): %s", strerror(errno));
        con->server_shut = 1;
    }

    if (con->server_eof && !con->client_shut &&
            buffer_len(con->server.buffer) == 0) {
        if (shutdown(con->client.watcher.fd, SHUT_WR) < 0 &&
                !IS_PEER_GONE_SOCKERR(errno))
            warn("shutdown(client): %s", strerror(errno));
        con->client_shut = 1;
    }

    if (con->client_shut && con->server_shut) {
        close_server_socket(con, loop);
        close_client_socket(con, loop);
    }
}

/*
 * A client whose HTTP request was refused may still be sending the body.
 * Closing now would reset the connection, and the reset can overtake the
 * answer: end our side and drop what comes until the client ends its side,
 * for at most LINGER_TIMEOUT seconds.
 */
static int
client_lingers(struct Connection *con, struct ev_loop *loop) {
    if (con->protocol != http_protocol || con->client_eof ||
            con->server.buffer->rx_bytes > 0)
        return 0;

    buffer_pop(con->client.buffer, NULL, buffer_len(con->client.buffer));
    if (!con->client_shut) {
        if (shutdown(con->client.watcher.fd, SHUT_WR) < 0)
            return 0;
        con->client_shut = 1;
        stop_header_timer(con, loop);
        ev_timer_set(&con->header_timer, LINGER_TIMEOUT, 0.0);
        ev_timer_start(loop, &con->header_timer);
    }

    return 1;
}

/*
 * Whether the client's end of data waits to be passed to the backend.
 * Only once something reached the backend, which shows its socket
 * finished connecting: the request always gets there first.
 */
static int
server_eof_pending(const struct Connection *con) {
    return con->state == CONNECTED && con->client_eof && !con->server_shut &&
            buffer_len(con->client.buffer) == 0 &&
            con->client.buffer->tx_bytes > 0;
}

/*
 * With TCP Fast Open the request leaves with the SYN, so it can reach
 * the backend while the socket is still connecting, and a shutdown()
 * then aborts the connection instead of sending a FIN.
 */
/* The backend's TCP connection is still being set up */
static int
backend_connect_pending(const struct Connection *con) {
    struct sockaddr_storage peer;
    socklen_t len = sizeof(peer);

    if (server_connecting(con))
        return 1;

    return getpeername(con->server.watcher.fd, (struct sockaddr *)&peer,
            &len) < 0 && errno == ENOTCONN;
}

static int
server_connecting(const struct Connection *con) {
#if defined(TCP_FASTOPEN_CONNECT) && defined(TCP_INFO)
    struct tcp_info info;
    socklen_t len = sizeof(info);

    /* Whether or not tcp_fastopen is still on after a reload */
    if (con->server.addr.ss_family != AF_UNIX &&
            getsockopt(con->server.watcher.fd, IPPROTO_TCP, TCP_INFO,
                &info, &len) == 0)
        return info.tcpi_state == TCP_SYN_SENT;
#else
    (void)con;
#endif
    return 0;
}

static void
reactivate_watchers(struct Connection *con, struct ev_loop *loop) {
    reactivate_watchers_with_state(con, loop,
            client_socket_open(con),
            server_socket_open(con));
}

static void
reactivate_watchers_with_state(struct Connection *con, struct ev_loop *loop,
        int client_open, int server_open) {
    struct ev_io *client_watcher = &con->client.watcher;
    struct ev_io *server_watcher = &con->server.watcher;

    connection_pass_eof(con, loop);
    client_open = client_open && client_socket_open(con);
    server_open = server_open && server_socket_open(con);

    /* Close other socket if we have flushed corresponding buffer.
     * This handles protocols with no abort message (e.g. Minecraft)
     * where abort_connection leaves the server buffer empty. Without
     * this check, calls from outside connection_cb (e.g. resolv_cb)
     * would leave the connection with no active watchers. */
    if (con->state == SERVER_CLOSED && buffer_len(con->server.buffer) == 0
            && client_open && !client_lingers(con, loop)) {
        close_client_socket(con, loop);
        client_open = 0;
    }
    if (con->state == CLIENT_CLOSED && buffer_len(con->client.buffer) == 0
            && server_open) {
        close_server_socket(con, loop);
        server_open = 0;
    }

    if (con->state == CLOSED) {
        stop_idle_timer(con, loop);
        stop_header_timer(con, loop);
        TAILQ_REMOVE(&connections, con, entries);
        connection_account_remove();
        conn_count_decrement(&con->peer_addr, CONN_COUNT_TCP);

        if (con->listener->access_log)
            log_connection(con);

        free_connection(con);
        maybe_stop_buffer_shrink_timer(loop);
        return;
    }

    /* Reactivate watchers */
    if (client_open)
        reactivate_watcher(loop, client_watcher, 0, con->client_eof, 0,
                con->client.buffer, con->server.buffer);

    /* An end of data held back until the backend is connected needs to
     * know when it is, which the socket shows by becoming writable */
    if (server_open)
        reactivate_watcher(loop, server_watcher,
                server_buffer_may_grow(client_open), con->server_eof,
                server_eof_pending(con) && server_connecting(con),
                con->server.buffer, con->client.buffer);

    /* Validate watcher state consistency */
    if ((!client_open && ev_is_active(client_watcher)) ||
            (!server_open && ev_is_active(server_watcher))) {
        warn("watcher active on closed socket");
        return;
    }

    if (!(ev_is_active(client_watcher) && con->client.watcher.events) &&
            !(ev_is_active(server_watcher) && con->server.watcher.events) &&
            con->state != RESOLVING) {
        warn("no active watcher and not resolving");
        return;
    }

    shrink_candidate_update(con, loop, 0.0);
}

/* No buffer grows once the connections use more memory than the pressure
 * limit on top of their smallest buffers, so that clients cannot make
 * every connection hold its full limit: the server buffer while they stop
 * reading, the client buffer while they send a request slowly. What every
 * connection needs does not count, or about 1600 of them would do. */
static int
buffer_memory_allows_growth(void) {
    size_t needed = connection_active_count * (sizeof(struct Connection) +
            2 * sizeof(struct Buffer) + CLIENT_BUFFER_MIN_SIZE +
            SERVER_BUFFER_MIN_SIZE);

    return connection_memory_in_use <= needed ||
            connection_memory_in_use - needed <=
            CONNECTION_MEMORY_PRESSURE_LIMIT;
}

/* Above the pressure limit a client buffer still grows to this size for a
 * request being parsed, which holds large cookies or a ClientHello with a
 * post-quantum key share, but no further */
#define CLIENT_BUFFER_PRESSURE_SIZE (64U * 1024)

static int
client_buffer_may_grow(const struct Buffer *buffer) {
    return buffer_memory_allows_growth() ||
            buffer_size(buffer) < CLIENT_BUFFER_PRESSURE_SIZE;
}

/* The server buffer grows, up to server_buffer_limit, while the client
 * reads slower than the backend sends */
static int
server_buffer_may_grow(int client_open) {
    return client_open && buffer_memory_allows_growth();
}

static void
reactivate_watcher(struct ev_loop *loop, struct ev_io *w, int may_grow,
        int read_done, int want_write, const struct Buffer *input_buffer,
        const struct Buffer *output_buffer) {
    int events = 0;

    /* A socket at the end of its data would always be readable */
    if (!read_done && (buffer_room(input_buffer) ||
            (may_grow && buffer_can_double(input_buffer))))
        events |= EV_READ;

    if (buffer_len(output_buffer) || want_write)
        events |= EV_WRITE;

    if (ev_is_active(w)) {
        if (events == 0)
            ev_io_stop(loop, w);
        else if (events != (w->events & (EV_READ | EV_WRITE))) {
            ev_io_stop(loop, w);
            ev_io_set(w, w->fd, events);
            ev_io_start(loop, w);
        }
    } else if (events != 0) {
        ev_io_set(w, w->fd, events);
        ev_io_start(loop, w);
    }
}

static void
reset_idle_timer(struct Connection *con, struct ev_loop *loop) {
    if (con->idle_timeout <= 0.0)
        return;

    if (ev_is_active(&con->idle_timer)) {
        /* Skip the timer churn while more than half the timeout
         * remains, noting instead how much later it should expire.
         * ev_timer_remaining() is the documented accessor; the
         * watcher's own deadline field is private and lives in the
         * monotonic clock domain, not in ev_now() time. */
        ev_tstamp remaining = ev_timer_remaining(loop, &con->idle_timer);
        if (remaining > con->idle_timeout * 0.5) {
            con->idle_extend = con->idle_timeout - remaining;
            return;
        }
        ev_timer_stop(loop, &con->idle_timer);
    }

    con->idle_extend = 0.0;
    ev_timer_set(&con->idle_timer, con->idle_timeout, 0.0);
    ev_timer_start(loop, &con->idle_timer);
}

static void
stop_idle_timer(struct Connection *con, struct ev_loop *loop) {
    if (ev_is_active(&con->idle_timer))
        ev_timer_stop(loop, &con->idle_timer);
    else if (ev_is_pending((struct ev_watcher *)&con->idle_timer))
        ev_clear_pending(loop, (struct ev_watcher *)&con->idle_timer);
}

static void
start_header_timer(struct Connection *con, struct ev_loop *loop) {
    if (connection_header_timeout <= 0.0)
        return;

    /* libev does not allow setting an active timer */
    if (ev_is_active(&con->header_timer))
        return;

    ev_timer_set(&con->header_timer, connection_header_timeout, 0.0);
    ev_timer_start(loop, &con->header_timer);
}

static void
stop_header_timer(struct Connection *con, struct ev_loop *loop) {
    if (ev_is_active(&con->header_timer))
        ev_timer_stop(loop, &con->header_timer);
    else if (ev_is_pending((struct ev_watcher *)&con->header_timer))
        ev_clear_pending(loop, (struct ev_watcher *)&con->header_timer);
}

static inline double
rate_limit_bucket_capacity(void) {
    return per_ip_connection_rate_limit <= 1.0 ? 1.0 : per_ip_connection_rate_limit;
}

static struct RateLimitBucket *
rate_limit_bucket_acquire(void) {
    if (rate_limit_free_list != NULL) {
        struct RateLimitBucket *bucket = rate_limit_free_list;
        rate_limit_free_list = bucket->next;
        if (rate_limit_free_count > 0)
            rate_limit_free_count--;
        memset(bucket, 0, sizeof(*bucket));
        return bucket;
    }

    return calloc(1, sizeof(struct RateLimitBucket));
}

static void
rate_limit_bucket_release(struct RateLimitBucket *bucket) {
    if (bucket == NULL)
        return;

    if (rate_limit_free_count >= RATE_LIMIT_MAX_FREE) {
        memset(bucket, 0, sizeof(*bucket));
        free(bucket);
        return;
    }

    memset(bucket, 0, sizeof(*bucket));
    bucket->next = rate_limit_free_list;
    rate_limit_free_list = bucket;
    rate_limit_free_count++;
}

static void
rate_limit_reset(void) {
    if (rate_limit_count == 0)
        return;

    for (size_t i = 0; i < RATE_LIMIT_TABLE_SIZE; i++) {
        struct RateLimitBucket *bucket = rate_limit_table[i];

        /* Writing NULL over NULL would make the page resident */
        if (bucket == NULL)
            continue;

        while (bucket != NULL) {
            struct RateLimitBucket *next = bucket->next;
            rate_limit_bucket_release(bucket);
            bucket = next;
        }

        rate_limit_table[i] = NULL;
    }

    rate_limit_count = 0;
    rate_limit_udp_count = 0;
    rate_limit_last_cleanup = 0.0;
}

/* The times come from the wall clock, which can be set back: a time
 * later than now counts as now */
static void
rate_limit_cleanup(ev_tstamp now) {
    if (rate_limit_count == 0 || (now >= rate_limit_last_cleanup &&
            now - rate_limit_last_cleanup < RATE_LIMIT_CLEANUP_INTERVAL))
        return;

    for (size_t i = 0; i < RATE_LIMIT_TABLE_SIZE; i++) {
        struct RateLimitBucket **current = &rate_limit_table[i];

        while (*current != NULL) {
            struct RateLimitBucket *bucket = *current;
            ev_tstamp last_check = 0.0;

            for (int k = 0; k < RATE_LIMIT_KINDS; k++) {
                if (bucket->limit[k].last_check > now)
                    bucket->limit[k].last_check = now;
                if (bucket->limit[k].last_check > last_check)
                    last_check = bucket->limit[k].last_check;
            }

            if (now - last_check > RATE_LIMIT_IDLE_TTL) {
                *current = bucket->next;
                if (bucket->udp_created)
                    rate_limit_udp_count--;
                rate_limit_bucket_release(bucket);
                rate_limit_count--;
            } else {
                current = &bucket->next;
            }
        }
    }

    rate_limit_last_cleanup = now;
}

/* Mixed with the seed so that which addresses share a chain cannot be
 * known without it. Every bit of the address reaches the low bits that
 * index the table: the shift and multiply mix used before left bits 29
 * to 31 out of them, so eight addresses that differ only there and in
 * bits 13 to 15 shared a chain whatever the seed. */
static uint32_t
hash_ipv4(uint32_t value, uint32_t seed, uint32_t *out_v4) {
    if (out_v4 != NULL)
        *out_v4 = value;
    return hash_mix64_to_32((((uint64_t)seed << 32) | seed) ^ value);
}

/* Copy an IPv6 address with the host bits below the configured per-IP
 * prefix zeroed, so that clients sharing a prefix hash and compare as one
 * source for the per-IP limits. */
static void
mask_ipv6_prefix(const struct in6_addr *src, uint8_t out[16]) {
    unsigned int prefix = per_ip_ipv6_prefix_bits;
    if (prefix > 128)
        prefix = 128;

    for (int i = 0; i < 16; i++) {
        if (prefix >= 8) {
            out[i] = src->s6_addr[i];
            prefix -= 8;
        } else if (prefix > 0) {
            out[i] = src->s6_addr[i] & (uint8_t)(0xFF << (8 - prefix));
            prefix = 0;
        } else {
            out[i] = 0;
        }
    }
}

static uint32_t
hash_sockaddr_ip(const struct sockaddr_storage *addr, uint32_t *out_v4,
        int *out_is_v4) {
    return hash_sockaddr_ip_seeded(addr, rate_limit_hash_seed, out_v4,
            out_is_v4);
}

static uint32_t
hash_sockaddr_ip_seeded(const struct sockaddr_storage *addr, uint32_t seed,
        uint32_t *out_v4, int *out_is_v4) {
    if (out_v4 != NULL)
        *out_v4 = 0;
    if (out_is_v4 != NULL)
        *out_is_v4 = 0;

    switch (addr->ss_family) {
        case AF_INET: {
            const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
            if (out_is_v4 != NULL)
                *out_is_v4 = 1;
            return hash_ipv4(ntohl(in->sin_addr.s_addr), seed, out_v4);
        }
        case AF_INET6: {
            const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;

            /* Normalize IPv4-mapped IPv6 (::ffff:x.x.x.x) to IPv4 so
             * the same client hashes to the same rate limit bucket
             * regardless of address family */
            if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
                uint32_t v4;
                memcpy(&v4, &in6->sin6_addr.s6_addr[12], sizeof(v4));
                if (out_is_v4 != NULL)
                    *out_is_v4 = 1;
                return hash_ipv4(ntohl(v4), seed, out_v4);
            }

            uint8_t masked[16];
            mask_ipv6_prefix(&in6->sin6_addr, masked);
            uint32_t words[4];
            memcpy(words, masked, sizeof(words));
            uint64_t acc = ((uint64_t)seed << 32) | (uint64_t)seed;
            acc ^= (uint64_t)in6->sin6_scope_id;

            for (int i = 0; i < 4; i++)
                acc = ((uint64_t)words[i] ^ acc) + hash_mix64_to_32(acc);

            return hash_mix64_to_32(acc);
        }
        default:
            return 0;
    }
}

static int
sockaddr_equal_ip(const struct sockaddr_storage *a, const struct sockaddr_storage *b) {
    if (a == b)
        return 1;
    if (a->ss_family != b->ss_family)
        return 0;

    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *in_a = (const struct sockaddr_in *)a;
        const struct sockaddr_in *in_b = (const struct sockaddr_in *)b;
        return memcmp(&in_a->sin_addr, &in_b->sin_addr, sizeof(struct in_addr)) == 0;
    } else if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *in_a = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *in_b = (const struct sockaddr_in6 *)b;

        if (in_a->sin6_scope_id != in_b->sin6_scope_id)
            return 0;

        uint8_t ma[16], mb[16];
        mask_ipv6_prefix(&in_a->sin6_addr, ma);
        mask_ipv6_prefix(&in_b->sin6_addr, mb);
        return memcmp(ma, mb, sizeof(ma)) == 0;
    }

    return 0;
}

/* Returns 1 when the source may open a connection or session of this kind,
 * 0 when it went over its rate, and -1 when it cannot be tracked: its
 * chain is full or its bucket could not be made. */
static int
rate_limit_allow_connection(const struct sockaddr_storage *addr, ev_tstamp now,
        enum rate_limit_kind kind) {
    if (per_ip_connection_rate_limit <= 0.0)
        return 1;

    if (addr->ss_family != AF_INET && addr->ss_family != AF_INET6)
        return 1;

    rate_limit_cleanup(now);

    uint32_t addr_v4 = 0;
    int is_v4 = 0;
    uint32_t hash = hash_sockaddr_ip(addr, &addr_v4, &is_v4);
    size_t bucket_index = hash % RATE_LIMIT_TABLE_SIZE;
    struct RateLimitBucket *bucket = rate_limit_table[bucket_index];
    struct RateLimitBucket *prev = NULL;
    double capacity = rate_limit_bucket_capacity();
    size_t chain_length = 0;

    struct RateLimitBucket *before_prev = NULL;
    while (bucket != NULL) {
        if (bucket->addr_hash == hash && bucket->is_v4 == is_v4) {
            if (is_v4 && bucket->addr_v4 == addr_v4)
                break;
            if (!is_v4 && sockaddr_equal_ip(&bucket->addr, addr))
                break;
        }
        chain_length++;
        before_prev = prev;
        prev = bucket;
        bucket = bucket->next;
    }

    if (bucket == NULL) {
        int udp_created = (kind == RATE_LIMIT_UDP_SESSION);

        if (udp_created && (rate_limit_udp_count >= RATE_LIMIT_MAX_UDP_BUCKETS ||
                    chain_length >= RATE_LIMIT_MAX_UDP_CHAIN_LENGTH))
            return -1;

        /* Full: the last bucket of the chain was seen least recently.
         * An empty chain still gets one, which takes the table at most
         * RATE_LIMIT_TABLE_SIZE buckets beyond RATE_LIMIT_MAX_BUCKETS. */
        if (prev != NULL && (chain_length >= RATE_LIMIT_MAX_CHAIN_LENGTH ||
                    rate_limit_count >= RATE_LIMIT_MAX_BUCKETS)) {
            bucket = prev;
            if (before_prev != NULL)
                before_prev->next = NULL;
            else
                rate_limit_table[bucket_index] = NULL;
            if (bucket->udp_created)
                rate_limit_udp_count--;
            rate_limit_count--;
            memset(bucket, 0, sizeof(*bucket));
        } else {
            bucket = rate_limit_bucket_acquire();
            if (bucket == NULL) {
                /* Untracked: a TCP connection is refused, a DTLS
                 * session let through */
                err("rate limit bucket allocation failed: %s", strerror(errno));
                return -1;
            }
        }

        bucket->addr = *addr;
        bucket->addr_hash = hash;
        bucket->addr_v4 = addr_v4;
        bucket->is_v4 = is_v4;
        for (int k = 0; k < RATE_LIMIT_KINDS; k++) {
            bucket->limit[k].last_check = now;
            bucket->limit[k].allowance = capacity;
        }
        bucket->limit[kind].allowance -= 1.0;
        bucket->udp_created = udp_created;
        bucket->next = rate_limit_table[bucket_index];
        rate_limit_table[bucket_index] = bucket;
        rate_limit_count++;
        if (udp_created)
            rate_limit_udp_count++;
        return 1;
    }

    if (prev != NULL) {
        prev->next = bucket->next;
        bucket->next = rate_limit_table[bucket_index];
        rate_limit_table[bucket_index] = bucket;
    }

    /* With the wall clock set back, no time has passed rather than a
     * negative one, which would refuse the client for as long */
    double allowance = bucket->limit[kind].allowance;
    if (now > bucket->limit[kind].last_check)
        allowance += (now - bucket->limit[kind].last_check) *
                per_ip_connection_rate_limit;
    if (allowance > capacity)
        allowance = capacity;

    bucket->limit[kind].last_check = now;

    if (allowance < 1.0) {
        bucket->limit[kind].allowance = allowance;
        return 0;
    }

    bucket->limit[kind].allowance = allowance - 1.0;
    return 1;
}

static const char *
format_sockaddr_ip(const struct sockaddr_storage *addr, char *buffer, size_t len) {
    if (buffer == NULL || len == 0)
        return "(unknown)";

    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        if (inet_ntop(AF_INET, &in->sin_addr, buffer, len) != NULL)
            return buffer;
    } else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        if (inet_ntop(AF_INET6, &in6->sin6_addr, buffer, len) != NULL)
            return buffer;
    }

    snprintf(buffer, len, "(unknown)");
    return buffer;
}

static inline size_t
dns_client_bucket_index(uint32_t hash) {
    return hash & (DNS_CLIENT_BUCKETS - 1u);
}

static struct DnsClientUsageEntry *
dns_client_lookup_entry(const struct sockaddr_storage *addr, uint32_t hash,
        uint32_t addr_v4, int is_v4, int udp) {
    size_t bucket = dns_client_bucket_index(hash);
    struct DnsClientUsageEntry *entry = dns_client_table[bucket];

    while (entry != NULL) {
        if (entry->addr_hash == hash && entry->udp == udp) {
            if (is_v4 && entry->is_v4 && entry->addr_v4 == addr_v4)
                return entry;
            if (!is_v4 && !entry->is_v4 &&
                    sockaddr_equal_ip(&entry->addr, addr))
                return entry;
        }
        entry = entry->next;
    }

    return NULL;
}

/* Account one outstanding DNS query against the per-client limit for addr.
 * On success *out_entry holds the tracking entry (NULL when per-client
 * limiting is disabled) for a later dns_client_decrement_entry. */
static int
dns_client_increment_addr(const struct sockaddr_storage *addr, int udp,
        struct DnsClientUsageEntry **out_entry) {
    *out_entry = NULL;

    if (max_dns_queries_per_client == 0)
        return 1;

    uint32_t addr_v4 = 0;
    int is_v4 = 0;
    uint32_t hash = hash_sockaddr_ip(addr, &addr_v4, &is_v4);
    struct DnsClientUsageEntry *entry = dns_client_lookup_entry(
            addr, hash, addr_v4, is_v4, udp);

    if (entry == NULL) {
        entry = calloc(1, sizeof(*entry));
        if (entry == NULL) {
            warn("Failed to allocate DNS client usage entry: %s", strerror(errno));
            return 0;
        }
        entry->addr = *addr;
        entry->addr_hash = hash;
        entry->addr_v4 = addr_v4;
        entry->is_v4 = is_v4;
        entry->udp = udp;
        size_t bucket = dns_client_bucket_index(hash);
        entry->next = dns_client_table[bucket];
        dns_client_table[bucket] = entry;
    }

    if (entry->outstanding >= max_dns_queries_per_client) {
        /* A freshly allocated entry has outstanding 0 < limit, so it is only
         * reachable here for an existing entry and is never leaked. */
        return 0;
    }

    entry->outstanding++;
    *out_entry = entry;
    return 1;
}

static void
dns_client_decrement_entry(struct DnsClientUsageEntry *entry) {
    if (entry == NULL)
        return;

    if (entry->outstanding > 0)
        entry->outstanding--;

    if (entry->outstanding == 0) {
        size_t bucket = dns_client_bucket_index(entry->addr_hash);
        struct DnsClientUsageEntry **iter = &dns_client_table[bucket];
        while (*iter != NULL) {
            if (*iter == entry) {
                *iter = entry->next;
                free(entry);
                break;
            }
            iter = &(*iter)->next;
        }
    }
}



static void
copy_sockaddr_to_storage(struct sockaddr_storage *dst, const void *src, socklen_t len) {
    if (dst == NULL)
        return;

    if (src == NULL || len <= 0) {
        memset(dst, 0, sizeof(*dst));
        return;
    }

    size_t written = 0;

    if (len == (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)src;
        *(struct sockaddr_in *)dst = *in;
        written = sizeof(struct sockaddr_in);
    } else if (len == (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)src;
        *(struct sockaddr_in6 *)dst = *in6;
        written = sizeof(struct sockaddr_in6);
    } else {
        size_t copy_len = (size_t)len;
        if (copy_len > sizeof(*dst))
            copy_len = sizeof(*dst);
        memcpy(dst, src, copy_len);
        written = copy_len;
    }

    if (written < sizeof(*dst)) {
        memset((char *)dst + written, 0, sizeof(*dst) - written);
    }
}

void
connections_set_per_ip_connection_rate(double rate) {
    if (rate < 0.0)
        rate = 0.0;

    /* Reloads call this on every SIGHUP. Dropping the buckets when the
     * rate has not changed would hand every throttled client a full
     * token bucket, so only reset when the limit actually changes. */
    if (rate == per_ip_connection_rate_limit)
        return;

    per_ip_connection_rate_limit = rate;
    rate_limit_reset();
}

/* Connections accepted from now on use this value; 0 disables the timer */
void
connections_set_idle_timeout(double seconds) {
    connection_idle_timeout = seconds > 0.0 ? seconds : 0.0;
}

/* Drop every per-IP connection count. */
static void
conn_count_clear(void) {
    for (size_t i = 0; i < CONN_COUNT_TABLE_SIZE; i++) {
        struct ConnCountBucket *b = conn_count_table[i];
        /* Writing to an empty slot would only make its page resident */
        if (b == NULL)
            continue;
        while (b != NULL) {
            struct ConnCountBucket *next = b->next;
            conn_count_bucket_release(b);
            b = next;
        }
        conn_count_table[i] = NULL;
    }
}

/* Count the connections and UDP sessions that are open into an empty
 * table. Without this their eventual close would decrement buckets they
 * never incremented, letting a client hold more than
 * per_ip_max_connections at once. Both containers are statically zeroed,
 * so this is also safe when the startup config is applied before they
 * are initialized. */
static void
conn_count_recount(void) {
    struct Connection *con;
    TAILQ_FOREACH(con, &connections, entries)
        conn_count_increment(&con->peer_addr, CONN_COUNT_TCP);

    udp_sessions_recount_per_ip();
}

void
connections_set_per_ip_ipv6_prefix(unsigned int prefix) {
    if (prefix > 128)
        prefix = 128;

    if (prefix == per_ip_ipv6_prefix_bits)
        return;

    per_ip_ipv6_prefix_bits = prefix;

    /* The existing buckets are keyed on the old prefix, so drop them to
     * avoid stale grouping after a reload changes the prefix. */
    rate_limit_reset();
    conn_count_clear();
    conn_count_recount();
}

void
connections_set_per_ip_max_connections(size_t limit) {
    size_t previous = per_ip_max_connections_limit;

    if (limit == 0 && previous != 0)
        conn_count_clear();

    per_ip_max_connections_limit = limit;

    /* Nothing is counted while the limit is off */
    if (previous == 0 && limit != 0)
        conn_count_recount();
}

static struct ConnCountBucket *
conn_count_bucket_acquire(void) {
    struct ConnCountBucket *b = conn_count_free_list;
    if (b != NULL) {
        conn_count_free_list = b->next;
        if (conn_count_free_count > 0)
            conn_count_free_count--;
        return b;
    }
    return calloc(1, sizeof(*b));
}

static void
conn_count_bucket_release(struct ConnCountBucket *b) {
    if (conn_count_free_count >= CONN_COUNT_MAX_FREE) {
        free(b);
        return;
    }
    b->next = conn_count_free_list;
    conn_count_free_list = b;
    conn_count_free_count++;
}

static int
conn_count_allow(const struct sockaddr_storage *addr,
        enum conn_count_kind kind) {
    if (per_ip_max_connections_limit == 0)
        return 1;

    if (addr->ss_family != AF_INET && addr->ss_family != AF_INET6)
        return 1;

    uint32_t addr_v4 = 0;
    int is_v4 = 0;
    uint32_t hash = hash_sockaddr_ip(addr, &addr_v4, &is_v4);
    size_t bucket_index = hash % CONN_COUNT_TABLE_SIZE;
    struct ConnCountBucket *b = conn_count_table[bucket_index];
    size_t chain_length = 0;

    while (b != NULL) {
        chain_length++;
        if (b->addr_hash == hash) {
            if (is_v4 && b->is_v4 && b->addr_v4 == addr_v4)
                return b->count[kind] < per_ip_max_connections_limit;
            if (!is_v4 && !b->is_v4 &&
                    sockaddr_equal_ip(&b->addr, addr))
                return b->count[kind] < per_ip_max_connections_limit;
        }
        b = b->next;
    }

    /* A full hash chain means conn_count_increment can no longer add a
     * bucket for this address, so an untracked address would escape the
     * per-IP cap. Fail closed to prevent the bypass: unlike the rate
     * limiter's, these buckets count live connections and cannot be
     * forgotten. */
    if (chain_length >= CONN_COUNT_MAX_CHAIN_LENGTH)
        return 0;

    /* A DTLS client's address can be forged: its sessions only start an
     * entry in the first half of a chain, so that forged sources cannot
     * fill the chain of an address and refuse its TCP connections */
    if (kind == CONN_COUNT_UDP &&
            chain_length >= CONN_COUNT_MAX_CHAIN_LENGTH / 2)
        return 0;

    return 1;
}

static void
conn_count_increment(const struct sockaddr_storage *addr,
        enum conn_count_kind kind) {
    if (per_ip_max_connections_limit == 0)
        return;

    if (addr->ss_family != AF_INET && addr->ss_family != AF_INET6)
        return;

    uint32_t addr_v4 = 0;
    int is_v4 = 0;
    uint32_t hash = hash_sockaddr_ip(addr, &addr_v4, &is_v4);
    size_t bucket_index = hash % CONN_COUNT_TABLE_SIZE;
    struct ConnCountBucket *b = conn_count_table[bucket_index];
    size_t chain_length = 0;

    while (b != NULL) {
        chain_length++;
        if (b->addr_hash == hash) {
            if (is_v4 && b->is_v4 && b->addr_v4 == addr_v4) {
                b->count[kind]++;
                return;
            }
            if (!is_v4 && !b->is_v4 &&
                    sockaddr_equal_ip(&b->addr, addr)) {
                b->count[kind]++;
                return;
            }
        }
        b = b->next;
    }

    if (chain_length >= CONN_COUNT_MAX_CHAIN_LENGTH) {
        warn("Per-IP connection count hash chain too long (bucket %zu)",
                bucket_index);
        return;
    }

    b = conn_count_bucket_acquire();
    if (b == NULL)
        return;

    b->addr = *addr;
    b->addr_hash = hash;
    b->addr_v4 = addr_v4;
    b->is_v4 = is_v4;
    memset(b->count, 0, sizeof(b->count));
    b->count[kind] = 1;
    b->next = conn_count_table[bucket_index];
    conn_count_table[bucket_index] = b;
}

static void
conn_count_decrement(const struct sockaddr_storage *addr,
        enum conn_count_kind kind) {
    if (per_ip_max_connections_limit == 0)
        return;

    if (addr->ss_family != AF_INET && addr->ss_family != AF_INET6)
        return;

    uint32_t addr_v4 = 0;
    int is_v4 = 0;
    uint32_t hash = hash_sockaddr_ip(addr, &addr_v4, &is_v4);
    size_t bucket_index = hash % CONN_COUNT_TABLE_SIZE;
    struct ConnCountBucket *b = conn_count_table[bucket_index];
    struct ConnCountBucket *prev = NULL;

    while (b != NULL) {
        if (b->addr_hash == hash) {
            int match = 0;
            if (is_v4 && b->is_v4 && b->addr_v4 == addr_v4)
                match = 1;
            else if (!is_v4 && !b->is_v4 &&
                    sockaddr_equal_ip(&b->addr, addr))
                match = 1;

            if (match) {
                size_t total = 0;

                if (b->count[kind] > 0)
                    b->count[kind]--;
                for (int k = 0; k < CONN_COUNT_KINDS; k++)
                    total += b->count[k];
                if (total == 0) {
                    if (prev != NULL)
                        prev->next = b->next;
                    else
                        conn_count_table[bucket_index] = b->next;
                    conn_count_bucket_release(b);
                }
                return;
            }
        }
        prev = b;
        b = b->next;
    }
}

static size_t max_concurrent_dns_queries = DEFAULT_DNS_QUERY_CONCURRENCY;
static size_t active_dns_queries;
static size_t active_udp_dns_queries;

/* UDP sessions may have at most half of the lookups in flight, so that
 * datagrams from forged sources cannot keep TCP connections from
 * resolving */
static size_t
udp_dns_query_limit(void) {
    return max_concurrent_dns_queries > 1 ?
            max_concurrent_dns_queries / 2 : 1;
}

enum dns_acquire_status
connections_dns_query_acquire_addr(const struct sockaddr_storage *addr,
        int udp, struct DnsClientUsageEntry **out_entry) {
    *out_entry = NULL;

    if (active_dns_queries >= max_concurrent_dns_queries ||
            (udp && active_udp_dns_queries >= udp_dns_query_limit()))
        return DNS_ACQUIRE_GLOBAL_LIMIT;

    if (!dns_client_increment_addr(addr, udp, out_entry))
        return DNS_ACQUIRE_PER_CLIENT_LIMIT;

    active_dns_queries++;
    if (udp)
        active_udp_dns_queries++;
    return DNS_ACQUIRE_OK;
}

void
connections_dns_query_release_entry(struct DnsClientUsageEntry *entry,
        int udp) {
    if (active_dns_queries > 0)
        active_dns_queries--;
    if (udp && active_udp_dns_queries > 0)
        active_udp_dns_queries--;

    dns_client_decrement_entry(entry);
}

void
connections_set_dns_query_limit(size_t limit) {
    if (limit == 0)
        limit = 1;

    max_concurrent_dns_queries = limit;
}

void
connections_set_dns_query_per_client_limit(size_t limit) {
    max_dns_queries_per_client = limit;
}

void
connections_set_buffer_limits(size_t client_limit, size_t server_limit) {
    if (client_limit == 0)
        client_limit = CLIENT_BUFFER_MAX_SIZE;
    if (server_limit == 0)
        server_limit = SERVER_BUFFER_MAX_SIZE;

    client_buffer_max_size = client_limit;
    server_buffer_max_size = server_limit;

    if (!TAILQ_EMPTY(&connections)) {
        struct Connection *con;
        TAILQ_FOREACH(con, &connections, entries) {
            buffer_set_max_size(con->client.buffer, client_buffer_max_size);
            buffer_set_max_size(con->server.buffer, server_buffer_max_size);
        }
    }
}

void
connections_set_global_limit(size_t limit) {
    max_global_connections = limit;
}

void
connections_set_backend_acl(int mode, struct ListenerACLRule_head *rules) {
    /* Free existing rules */
    while (!SLIST_EMPTY(&backend_acl_rules)) {
        struct ListenerACLRule *rule = SLIST_FIRST(&backend_acl_rules);
        SLIST_REMOVE_HEAD(&backend_acl_rules, entries);
        free(rule);
    }

    backend_acl_mode = (enum ListenerACLMode)mode;

    if (rules == NULL)
        return;

    /* Move rules from config to global state */
    while (!SLIST_EMPTY(rules)) {
        struct ListenerACLRule *rule = SLIST_FIRST(rules);
        SLIST_REMOVE_HEAD(rules, entries);
        SLIST_INSERT_HEAD(&backend_acl_rules, rule, entries);
    }
}

static int
backend_acl_rule_match_v4(const struct ListenerACLRule *rule,
        const struct in_addr *addr) {
    if (rule->prefix_len == 0)
        return 1;

    uint32_t mask = rule->prefix_len == 32 ?
        UINT32_MAX : (~0u << (32 - rule->prefix_len));
    uint32_t addr_val = ntohl(addr->s_addr);
    uint32_t net_val = ntohl(rule->network.in.s_addr);

    return (addr_val & mask) == (net_val & mask);
}

static int
backend_acl_rule_match_v6(const struct ListenerACLRule *rule,
        const struct in6_addr *addr) {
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

/* The unspecified address, which connect() takes to mean the local host */
static int
sockaddr_is_unspecified(const struct sockaddr_storage *addr) {
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        return sin->sin_addr.s_addr == htonl(INADDR_ANY);
    }

    if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        static const uint8_t zero[4];

        return IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr) ||
                (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr) &&
                 memcmp(&sin6->sin6_addr.s6_addr[12], zero,
                     sizeof(zero)) == 0);
    }

    return 0;
}

/* Enter con in backend_socket_table under the address fd sends from */
static void
backend_socket_add(struct Connection *con, int fd) {
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);

    if (getsockname(fd, (struct sockaddr *)&local, &local_len) < 0 ||
            (local.ss_family != AF_INET && local.ss_family != AF_INET6))
        return;
    con->backend_local_len = sockaddr_unmap_ipv4(&local, local_len,
            &con->backend_local);
    con->backend_local_hash = sockaddr_hash_addr_port(&con->backend_local,
            backend_socket_key);

    struct Connection **head = &backend_socket_table[
            con->backend_local_hash & (BACKEND_SOCKET_BUCKETS - 1)];
    con->next_backend = *head;
    *head = con;
}

static void
backend_socket_remove(struct Connection *con) {
    if (con->backend_local_len == 0)
        return;

    struct Connection **pp = &backend_socket_table[
            con->backend_local_hash & (BACKEND_SOCKET_BUCKETS - 1)];
    while (*pp != NULL) {
        if (*pp == con) {
            *pp = con->next_backend;
            break;
        }
        pp = &(*pp)->next_backend;
    }
    con->next_backend = NULL;
    con->backend_local_len = 0;
}

/*
 * Whether the connection accepted on fd from peer comes from the backend
 * socket of a connection that a '*' entry routed. Its peer is then the
 * address and port that socket sends from, and what it was accepted on
 * is the address that socket connected to: no other connection has both
 * while the socket lives. The peer alone would not do: the kernel gives
 * a connection the local port of another connected socket when the
 * destinations differ, so a client on this host, or the client of a
 * source client connection, whose socket took its address and port, may
 * share it towards another listener.
 */
static int
backend_socket_find(const struct sockaddr_storage *peer, socklen_t peer_len,
        int fd) {
    struct sockaddr_storage unmapped, local, dst, target;

    (void)sockaddr_unmap_ipv4(peer, peer_len, &unmapped);
    uint32_t hash = sockaddr_hash_addr_port(&unmapped, backend_socket_key);

    for (const struct Connection *con =
            backend_socket_table[hash & (BACKEND_SOCKET_BUCKETS - 1)];
            con != NULL; con = con->next_backend) {
        socklen_t local_len = sizeof(local);

        if (con->backend_local_hash != hash ||
                !sockaddr_addr_port_equal(&con->backend_local, &unmapped))
            continue;

        if (getsockname(fd, (struct sockaddr *)&local, &local_len) < 0)
            return 1;
        (void)sockaddr_unmap_ipv4(&local, local_len, &dst);
        (void)sockaddr_unmap_ipv4(&con->server.addr, con->server.addr_len,
                &target);
        /* The resolver gives a link-local address no scope */
        if (dst.ss_family == AF_INET6)
            ((struct sockaddr_in6 *)&dst)->sin6_scope_id =
                    ((struct sockaddr_in6 *)&target)->sin6_scope_id;
        if (sockaddr_addr_port_equal(&dst, &target))
            return 1;
    }

    return 0;
}

int
backend_acl_allows(const struct sockaddr_storage *addr) {
    if (backend_acl_mode == LISTENER_ACL_MODE_DISABLED)
        return 1;

    /* A connection to 0.0.0.0 or :: goes to the local host, loopback on
     * Linux and an address of the host elsewhere, so no rule says where
     * it ends up. A hostname that resolves to it must not get past an
     * ACL that keeps loopback out. */
    if (sockaddr_is_unspecified(addr))
        return 0;

    const struct ListenerACLRule *rule;
    int matched = 0;

    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        SLIST_FOREACH(rule, &backend_acl_rules, entries) {
            if (rule->family == AF_INET &&
                    backend_acl_rule_match_v4(rule, &sin->sin_addr)) {
                matched = 1;
                break;
            }
        }
    } else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            struct in_addr v4;
            memcpy(&v4.s_addr, &sin6->sin6_addr.s6_addr[12],
                    sizeof(v4.s_addr));
            SLIST_FOREACH(rule, &backend_acl_rules, entries) {
                if (rule->family == AF_INET &&
                        backend_acl_rule_match_v4(rule, &v4)) {
                    matched = 1;
                    break;
                }
            }
        } else {
            SLIST_FOREACH(rule, &backend_acl_rules, entries) {
                if (rule->family == AF_INET6 &&
                        backend_acl_rule_match_v6(rule, &sin6->sin6_addr)) {
                    matched = 1;
                    break;
                }
            }
        }
    }

    if (backend_acl_mode == LISTENER_ACL_MODE_ALLOW_EXCEPT)
        return matched ? 0 : 1;

    if (backend_acl_mode == LISTENER_ACL_MODE_DENY_EXCEPT)
        return matched ? 1 : 0;

    return 1;
}

void
connections_set_tcp_fastopen(int enabled) {
    tcp_fastopen_enabled = enabled;
}

/* A source that cannot be tracked, as forged datagrams took the room UDP
 * may have in the table, opens its session untracked: refusing it would
 * let some 220 forged datagrams a second keep every new DTLS client out.
 * The connection counts, the session table and the descriptor budget
 * still bound what one source can open. */
int
connections_udp_session_rate_limit_allow(const struct sockaddr_storage *addr,
        ev_tstamp now) {
    return rate_limit_allow_connection(addr, now, RATE_LIMIT_UDP_SESSION) != 0;
}

int
connections_udp_session_count_allow(const struct sockaddr_storage *addr) {
    return conn_count_allow(addr, CONN_COUNT_UDP);
}

void
connections_udp_session_count_increment(const struct sockaddr_storage *addr) {
    conn_count_increment(addr, CONN_COUNT_UDP);
}

void
connections_udp_session_count_decrement(const struct sockaddr_storage *addr) {
    conn_count_decrement(addr, CONN_COUNT_UDP);
}

static void
connection_memory_adjust(ssize_t delta) {
    if (delta >= 0) {
        connection_memory_in_use += (size_t)delta;
        if (connection_memory_in_use > connection_memory_peak)
            connection_memory_peak = connection_memory_in_use;
    } else {
        size_t abs_delta = (size_t)(-delta);
        if (abs_delta > connection_memory_in_use)
            connection_memory_in_use = 0;
        else
            connection_memory_in_use -= abs_delta;
    }

    if (connection_memory_in_use > CONNECTION_MEMORY_PRESSURE_LIMIT)
        connection_memory_apply_pressure();
}

static void
buffer_memory_observer(ssize_t delta) {
    connection_memory_adjust(delta);
}

/* Whether tcp connections and udp dtls backend sockets fit in the
 * descriptors max_global_connections allows */
static int
descriptor_budget_allows(size_t tcp, size_t udp) {
    if (max_global_connections == 0)
        return 1;
    if (tcp > max_global_connections)
        return 0;

    /* 2 * tcp + udp <= 2 * max, without letting 2 * max wrap around */
    return udp / 2 + udp % 2 <= max_global_connections - tcp;
}

/* A dtls backend socket may take at most half of the descriptors: a
 * client's source address can be forged, and forged sessions must leave
 * room for TCP connections, at least half of max_global_connections */
int
connections_udp_socket_acquire(void) {
    if (max_global_connections != 0 &&
            udp_socket_count >= max_global_connections)
        return 0;
    if (!descriptor_budget_allows(connection_active_count,
                udp_socket_count + 1))
        return 0;

    udp_socket_count++;
    return 1;
}

void
connections_udp_socket_release(void) {
    if (udp_socket_count > 0)
        udp_socket_count--;
}

static void
connection_account_add(void) {
    connection_active_count++;
    if (connection_active_count > connection_peak_count)
        connection_peak_count = connection_active_count;
}

static void
connection_account_remove(void) {
    if (connection_active_count > 0)
        connection_active_count--;
}

static size_t
connections_memory_usage_bytes(void) {
    return connection_memory_in_use;
}

static size_t
connections_memory_peak_bytes(void) {
    return connection_memory_peak;
}

static size_t
connections_active_count(void) {
    return connection_active_count;
}

static size_t
connections_peak_count(void) {
    return connection_peak_count;
}

#ifdef __linux__
/*
 * Seconds since the kernel last sent data to the peer of a TCP socket and
 * heard from it. Linux only reports a socket writable once a third of its
 * send queue is free. That queue grows to megabytes for a fast peer: when
 * it becomes slow, nothing is written for minutes while it takes them.
 */
static double
data_moved_ago(int fd) {
    struct tcp_info info;
    socklen_t len = sizeof(info);

    /* Not a TCP socket, or not connected yet */
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) < 0 ||
            info.tcpi_state == TCP_SYN_SENT)
        return 1e9;

    return MAX(info.tcpi_last_data_sent, info.tcpi_last_ack_recv) / 1000.0;
}
#endif

/* A client that resets its connection is nothing unusual */
static void
log_client_failed(const struct Connection *con, int error) {
    char client[ADDRESS_BUFFER_SIZE];

    (IS_PEER_GONE_SOCKERR(error) ? info : warn)("Client %s: %s, closing connection",
            display_sockaddr(&con->client.addr, con->client.addr_len,
                client, sizeof(client)),
            strerror(error));
}

static void
warn_backend_failed(const struct Connection *con, const char *reason) {
    char client[ADDRESS_BUFFER_SIZE];
    char server[ADDRESS_BUFFER_SIZE];

    warn("Backend %s for %.*s from %s: %s, closing connection",
            display_sockaddr(&con->server.addr, con->server.addr_len,
                server, sizeof(server)),
            con->hostname != NULL ? (int)con->hostname_len : 1,
            con->hostname != NULL ? con->hostname : "-",
            display_sockaddr(&con->client.addr, con->client.addr_len,
                client, sizeof(client)),
            reason);
}

static void
connection_idle_cb(struct ev_loop *loop, struct ev_timer *w, int revents __attribute__((unused))) {
    struct Connection *con = w->data;
    char client[INET6_ADDRSTRLEN + 8];

#ifdef USE_SO_SPLICE
    /* The kernel moves the data while spliced, so the buffer timestamps
     * never reset this timer; the byte counters tell whether either
     * direction was active since the previous check. */
    if (con->spliced && splice_progressed(con)) {
        con->idle_extend = 0.0;
        ev_timer_set(&con->idle_timer, con->idle_timeout, 0.0);
        ev_timer_start(loop, &con->idle_timer);
        return;
    }
#endif

    /* Activity that did not re-arm the timer left how much later it
     * should expire: wait for that before closing. */
    if (con->idle_extend > 0.0) {
        ev_timer_set(&con->idle_timer, con->idle_extend, 0.0);
        con->idle_extend = 0.0;
        ev_timer_start(loop, &con->idle_timer);
        return;
    }

#ifdef __linux__
    double ago = con->idle_timeout;

    if (client_socket_open(con))
        ago = MIN(ago, data_moved_ago(con->client.watcher.fd));
    if (server_socket_open(con))
        ago = MIN(ago, data_moved_ago(con->server.watcher.fd));
    if (ago < con->idle_timeout) {
        ev_timer_set(&con->idle_timer, con->idle_timeout - ago, 0.0);
        ev_timer_start(loop, &con->idle_timer);
        return;
    }
#endif

    /* A backend whose connection never completed, such as one dropping
     * the packets, gets the client the protocol's abort message, as one
     * refusing the connection does. The timer then gives the client one
     * more period to take it. */
    if (con->state == CONNECTED &&
#ifdef USE_SO_SPLICE
            !con->spliced &&
#endif
            !backend_answered(con) && backend_connect_pending(con)) {
        warn_backend_failed(con, "no answer within idle_timeout");
        server_failed(con, loop);
        if (client_socket_open(con) && buffer_len(con->server.buffer) > 0) {
            reactivate_watchers(con, loop);
            ev_timer_set(&con->idle_timer, con->idle_timeout, 0.0);
            ev_timer_start(loop, &con->idle_timer);
            return;
        }
    }

    warn("Closing idle connection from %s after %.0f seconds without activity",
            display_sockaddr(&con->client.addr, con->client.addr_len, client, sizeof(client)),
            con->idle_timeout);

    /* Tell the client that the answer it did not take is cut short */
    if (buffer_len(con->server.buffer) > 0)
        con->reset_client = 1;

#ifdef USE_SO_SPLICE
    if (con->spliced) {
        /* Nothing moved during the last idle period, so the connection
         * went quiet about one period ago. */
        splice_account(con, ev_now(loop) - con->idle_timeout);
        setsockopt(con->client.watcher.fd, SOL_SOCKET, SO_SPLICE, NULL, 0);
        setsockopt(con->server.watcher.fd, SOL_SOCKET, SO_SPLICE, NULL, 0);
    }
#endif

    close_connection(con, loop);
    TAILQ_REMOVE(&connections, con, entries);
    connection_account_remove();
    conn_count_decrement(&con->peer_addr, CONN_COUNT_TCP);

    if (con->listener->access_log)
        log_connection(con);

    free_connection(con);
    maybe_stop_buffer_shrink_timer(loop);
}

static void
connection_header_timeout_cb(struct ev_loop *loop, struct ev_timer *w,
        int revents __attribute__((unused))) {
    struct Connection *con = w->data;
    char client[INET6_ADDRSTRLEN + 8];

    /* The request was refused, and the client did not end its side */
    if (!con->client_shut)
        warn("Closing connection from %s after %.0f seconds without %s",
                display_sockaddr(&con->client.addr, con->client.addr_len,
                    client, sizeof(client)),
                connection_header_timeout,
                con->client.buffer->rx_bytes > con->incoming_proxy_len ?
                        "a complete request" : "initial request data");

    close_connection(con, loop);
    TAILQ_REMOVE(&connections, con, entries);
    connection_account_remove();
    conn_count_decrement(&con->peer_addr, CONN_COUNT_TCP);

    if (con->listener->access_log)
        log_connection(con);

    free_connection(con);
    maybe_stop_buffer_shrink_timer(loop);
}

static void
buffer_shrink_timer_cb(struct ev_loop *loop, struct ev_timer *w __attribute__((unused)),
        int revents __attribute__((unused))) {
    if (TAILQ_EMPTY(&connections))
        return;

    shrink_idle_buffers(loop_now(loop), 0);
}

static void
start_buffer_shrink_timer(struct ev_loop *loop) {
    if (!buffer_shrink_timer_configured || BUFFER_SHRINK_IDLE_SECONDS <= 0.0)
        return;

    if (buffer_shrink_loop == NULL)
        buffer_shrink_loop = loop;

    if (buffer_shrink_loop != loop) {
        warn("buffer_shrink_loop mismatch");
        return;
    }

    if (!ev_is_active(&buffer_shrink_timer))
        ev_timer_start(loop, &buffer_shrink_timer);
}

static void
stop_buffer_shrink_timer(struct ev_loop *loop __attribute__((unused))) {
    if (!buffer_shrink_timer_configured || BUFFER_SHRINK_IDLE_SECONDS <= 0.0)
        return;

    if (buffer_shrink_loop == NULL)
        return;

    struct ev_loop *active_loop = buffer_shrink_loop;

    if (ev_is_active(&buffer_shrink_timer))
        ev_timer_stop(active_loop, &buffer_shrink_timer);
    else if (ev_is_pending((struct ev_watcher *)&buffer_shrink_timer))
        ev_clear_pending(active_loop, (struct ev_watcher *)&buffer_shrink_timer);

    buffer_shrink_loop = NULL;
}

static void
maybe_stop_buffer_shrink_timer(struct ev_loop *loop) {
    if (TAILQ_EMPTY(&connections))
        stop_buffer_shrink_timer(loop);
}


static ev_tstamp
connection_last_activity(const struct Connection *con) {
    ev_tstamp last = 0.0;
    const struct Buffer *buffers[2] = { con->client.buffer, con->server.buffer };

    for (size_t i = 0; i < sizeof(buffers) / sizeof(buffers[0]); i++) {
        if (buffers[i] == NULL)
            continue;
        if (buffers[i]->last_recv > last)
            last = buffers[i]->last_recv;
        if (buffers[i]->last_send > last)
            last = buffers[i]->last_send;
    }

    return last;
}

static void
shrink_candidate_insert(struct Connection *con) {
    struct Connection *iter;

    /* Enforce maximum queue size to prevent unbounded memory growth
     * Apply backpressure: when queue is full, force-shrink oldest entries */
    if (shrink_candidates_count >= SHRINK_CANDIDATES_MAX_SIZE) {
        static ev_tstamp last_warning = 0.0;
        ev_tstamp now = ev_time();

        /* Throttle warnings to once per minute, or the wall clock set
         * back would silence them for as long */
        if (now < last_warning || now - last_warning > 60.0) {
            warn("Shrink candidates queue full (%zu entries), applying backpressure",
                 (size_t)SHRINK_CANDIDATES_MAX_SIZE);
            last_warning = now;
        }

        /* Force-shrink the oldest 10% of entries to make room
         * This provides backpressure while maintaining queue functionality */
        size_t to_shrink = SHRINK_CANDIDATES_MAX_SIZE / 10;
        if (to_shrink < 1)
            to_shrink = 1;

        struct Connection *oldest;
        for (size_t i = 0; i < to_shrink && (oldest = TAILQ_FIRST(&shrink_candidates)) != NULL; i++) {
            TAILQ_REMOVE(&shrink_candidates, oldest, shrink_entries);
            oldest->shrink_candidate = 0;
            if (shrink_candidates_count > 0)
                shrink_candidates_count--;

            /* Force shrink the buffers immediately */
            buffer_maybe_shrink_idle(oldest->server.buffer, now, 0.0);
            buffer_maybe_shrink_idle(oldest->client.buffer, now, 0.0);
        }
    }

    /* A connection comes back with a deadline one idle period away, later
     * than nearly all the others, so its place is looked for from the end */
    TAILQ_FOREACH_REVERSE(iter, &shrink_candidates, BufferIdleQueue,
            shrink_entries) {
        if (iter->shrink_deadline <= con->shrink_deadline) {
            TAILQ_INSERT_AFTER(&shrink_candidates, iter, con, shrink_entries);
            shrink_candidates_count++;
            return;
        }
    }

    TAILQ_INSERT_HEAD(&shrink_candidates, con, shrink_entries);
    shrink_candidates_count++;
}

static void
shrink_candidate_remove(struct Connection *con) {
    if (!buffer_shrink_timer_configured || !con->shrink_candidate)
        return;

    TAILQ_REMOVE(&shrink_candidates, con, shrink_entries);
    con->shrink_candidate = 0;
    if (shrink_candidates_count > 0)
        shrink_candidates_count--;
}

static void
shrink_candidate_update(struct Connection *con, struct ev_loop *loop, ev_tstamp now_hint) {
    if (!buffer_shrink_timer_configured || BUFFER_SHRINK_IDLE_SECONDS <= 0.0) {
        shrink_candidate_remove(con);
        return;
    }

    if (con->state == CLOSED ||
            buffer_len(con->client.buffer) != 0 ||
            buffer_len(con->server.buffer) != 0) {
        shrink_candidate_remove(con);
        return;
    }

    ev_tstamp now = now_hint;
    if (now == 0.0) {
        if (loop != NULL)
            now = loop_now(loop);
        else if (buffer_shrink_loop != NULL)
            now = loop_now(buffer_shrink_loop);
        else
            now = ev_time();
    }

    ev_tstamp last_activity = connection_last_activity(con);
    if (last_activity == 0.0 || last_activity > now)
        last_activity = now;

    ev_tstamp deadline = last_activity + BUFFER_SHRINK_IDLE_SECONDS;
    if (deadline <= now)
        deadline = now + BUFFER_SHRINK_IDLE_SECONDS;
    con->shrink_deadline = deadline;

    if (con->shrink_candidate) {
        TAILQ_REMOVE(&shrink_candidates, con, shrink_entries);
        if (shrink_candidates_count > 0)
            shrink_candidates_count--;
    } else {
        con->shrink_candidate = 1;
    }

    shrink_candidate_insert(con);
}

static void
shrink_idle_buffers(ev_tstamp now, int force) {
    struct Connection *con;

    /* A deadline more than one idle period away was set before the wall
     * clock went back: due one idle period from now instead. The queue is
     * sorted, so such deadlines are at its end, and stay so. */
    TAILQ_FOREACH_REVERSE(con, &shrink_candidates, BufferIdleQueue,
            shrink_entries) {
        if (con->shrink_deadline <= now + BUFFER_SHRINK_IDLE_SECONDS)
            break;
        con->shrink_deadline = now + BUFFER_SHRINK_IDLE_SECONDS;
    }

    while ((con = TAILQ_FIRST(&shrink_candidates)) != NULL) {
        if (!force && con->shrink_deadline > now)
            break;

        TAILQ_REMOVE(&shrink_candidates, con, shrink_entries);
        con->shrink_candidate = 0;
        if (shrink_candidates_count > 0)
            shrink_candidates_count--;

        if (force) {
            /* Force-shrink ignoring idle time.  Do NOT re-insert via
             * shrink_candidate_update to prevent an infinite loop when
             * buffers are already at minimum size.  Connections will be
             * re-added by future buffer activity if needed. */
            buffer_maybe_shrink_idle(con->server.buffer, now, 0.0);
            buffer_maybe_shrink_idle(con->client.buffer, now, 0.0);
        } else {
            buffer_maybe_shrink_idle(con->server.buffer, now, BUFFER_SHRINK_IDLE_SECONDS);
            buffer_maybe_shrink_idle(con->client.buffer, now, BUFFER_SHRINK_IDLE_SECONDS);
            shrink_candidate_update(con, buffer_shrink_loop, now);
        }
    }
}

static void
connection_memory_apply_pressure(void) {
    if (buffer_shrink_loop == NULL)
        return;

    ev_tstamp now = loop_now(buffer_shrink_loop);
    if (now == 0.0)
        now = ev_time();

    /* A last run later than now means the wall clock went back */
    if (buffer_pressure_last_run != 0.0 && now >= buffer_pressure_last_run &&
            now - buffer_pressure_last_run < CONNECTION_MEMORY_PRESSURE_COOLDOWN)
        return;

    /* Record the run time before shrinking: shrink_idle_buffers can re-enter
     * this function via the buffer memory observer, and the cooldown check
     * above should suppress those reentrant passes (the loop below already
     * drains the whole candidate queue on its own). */
    buffer_pressure_last_run = now;
    shrink_idle_buffers(now, 1);
}

static int
push_proxy_header(struct Connection *con, const char *header, size_t len) {
    if (con == NULL || header == NULL || len == 0)
        return 0;

    /* The request may have filled the client buffer up to its limit. The
     * header is a few hundred bytes at most, so let the buffer double for
     * it. A buffer that grew keeps its size as its limit, which does not
     * matter: the client buffer only grows while the request is parsed. */
    struct Buffer *buffer = con->client.buffer;
    size_t max_size = buffer->max_size;
    if (buffer_room(buffer) < len)
        buffer_set_max_size(buffer, buffer_size(buffer) * 2);
    size_t pushed = buffer_prepend(buffer, header, len);
    buffer_set_max_size(buffer, max_size);
    if (pushed != len) {
        char client[INET6_ADDRSTRLEN + 8];
        warn("Failed to prepend PROXY header for %s: out of memory",
                display_sockaddr(&con->client.addr, con->client.addr_len,
                        client, sizeof(client)));
        return 0;
    }

    con->header_len += len;
    return 1;
}

static int
insert_proxy_v1_header(struct Connection *con) {
    char header[256];
    size_t len;

    switch (con->client.addr.ss_family) {
        case AF_INET: {
            char src_ip[INET_ADDRSTRLEN];
            char dst_ip[INET_ADDRSTRLEN];
            const struct sockaddr_in *src =
                    (const struct sockaddr_in *)&con->client.addr;
            const struct sockaddr_in *dst =
                    (const struct sockaddr_in *)&con->client.local_addr;

            if (inet_ntop(AF_INET, &src->sin_addr, src_ip, sizeof(src_ip)) == NULL ||
                    inet_ntop(AF_INET, &dst->sin_addr, dst_ip, sizeof(dst_ip)) == NULL)
                break;

            int n = snprintf(header, sizeof(header),
                    "PROXY TCP4 %s %s %u %u\r\n",
                    src_ip, dst_ip, ntohs(src->sin_port), ntohs(dst->sin_port));
            if (n <= 0 || (size_t)n >= sizeof(header))
                break;

            len = (size_t)n;
            return push_proxy_header(con, header, len);
        }
        case AF_INET6: {
            const struct sockaddr_in6 *src6 =
                    (const struct sockaddr_in6 *)&con->client.addr;
            const struct sockaddr_in6 *dst6 =
                    (const struct sockaddr_in6 *)&con->client.local_addr;

            if (IN6_IS_ADDR_V4MAPPED(&src6->sin6_addr) &&
                    IN6_IS_ADDR_V4MAPPED(&dst6->sin6_addr)) {
                char src_ip[INET_ADDRSTRLEN];
                char dst_ip[INET_ADDRSTRLEN];
                const struct in_addr *src4 =
                        (const struct in_addr *)&src6->sin6_addr.s6_addr[12];
                const struct in_addr *dst4 =
                        (const struct in_addr *)&dst6->sin6_addr.s6_addr[12];

                if (inet_ntop(AF_INET, src4, src_ip, sizeof(src_ip)) == NULL ||
                        inet_ntop(AF_INET, dst4, dst_ip, sizeof(dst_ip)) == NULL)
                    break;

                int n = snprintf(header, sizeof(header),
                        "PROXY TCP4 %s %s %u %u\r\n",
                        src_ip, dst_ip,
                        ntohs(src6->sin6_port), ntohs(dst6->sin6_port));
                if (n <= 0 || (size_t)n >= sizeof(header))
                    break;

                len = (size_t)n;
                return push_proxy_header(con, header, len);
            }

            char src_ip[INET6_ADDRSTRLEN];
            char dst_ip[INET6_ADDRSTRLEN];

            if (inet_ntop(AF_INET6, &src6->sin6_addr, src_ip, sizeof(src_ip)) == NULL ||
                    inet_ntop(AF_INET6, &dst6->sin6_addr, dst_ip, sizeof(dst_ip)) == NULL)
                break;

            int n = snprintf(header, sizeof(header),
                    "PROXY TCP6 %s %s %u %u\r\n",
                    src_ip, dst_ip,
                    ntohs(src6->sin6_port), ntohs(dst6->sin6_port));
            if (n <= 0 || (size_t)n >= sizeof(header))
                break;

            len = (size_t)n;
            return push_proxy_header(con, header, len);
        }
        default:
            break;
    }

    static const char proxy_unknown[] = "PROXY UNKNOWN\r\n";
    return push_proxy_header(con, proxy_unknown, sizeof(proxy_unknown) - 1);
}

static const uint8_t proxy_v2_sig[12] = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A,
    0x51, 0x55, 0x49, 0x54, 0x0A
};

static int
insert_proxy_v2_header(struct Connection *con) {
    uint8_t header[52]; /* max: 16 fixed + 36 IPv6 addrs */
    size_t len;

    memcpy(header, proxy_v2_sig, 12);
    header[12] = 0x21; /* version 2, command PROXY */

    switch (con->client.addr.ss_family) {
        case AF_INET: {
            const struct sockaddr_in *src =
                    (const struct sockaddr_in *)&con->client.addr;
            const struct sockaddr_in *dst =
                    (const struct sockaddr_in *)&con->client.local_addr;

            header[13] = 0x11; /* AF_INET, STREAM */
            header[14] = 0;
            header[15] = 12;   /* 2*4 addr + 2*2 port */
            memcpy(&header[16], &src->sin_addr, 4);
            memcpy(&header[20], &dst->sin_addr, 4);
            memcpy(&header[24], &src->sin_port, 2);
            memcpy(&header[26], &dst->sin_port, 2);
            len = 28;
            return push_proxy_header(con, (const char *)header, len);
        }
        case AF_INET6: {
            const struct sockaddr_in6 *src6 =
                    (const struct sockaddr_in6 *)&con->client.addr;
            const struct sockaddr_in6 *dst6 =
                    (const struct sockaddr_in6 *)&con->client.local_addr;

            if (IN6_IS_ADDR_V4MAPPED(&src6->sin6_addr) &&
                    IN6_IS_ADDR_V4MAPPED(&dst6->sin6_addr)) {
                header[13] = 0x11; /* AF_INET, STREAM */
                header[14] = 0;
                header[15] = 12;
                memcpy(&header[16], &src6->sin6_addr.s6_addr[12], 4);
                memcpy(&header[20], &dst6->sin6_addr.s6_addr[12], 4);
                memcpy(&header[24], &src6->sin6_port, 2);
                memcpy(&header[26], &dst6->sin6_port, 2);
                len = 28;
                return push_proxy_header(con, (const char *)header, len);
            }

            header[13] = 0x21; /* AF_INET6, STREAM */
            header[14] = 0;
            header[15] = 36;   /* 2*16 addr + 2*2 port */
            memcpy(&header[16], &src6->sin6_addr, 16);
            memcpy(&header[32], &dst6->sin6_addr, 16);
            memcpy(&header[48], &src6->sin6_port, 2);
            memcpy(&header[50], &dst6->sin6_port, 2);
            len = 52;
            return push_proxy_header(con, (const char *)header, len);
        }
        default:
            break;
    }

    /* Unknown address family: LOCAL command, no addresses */
    header[12] = 0x20; /* version 2, command LOCAL */
    header[13] = 0x00; /* AF_UNSPEC, UNSPEC */
    header[14] = 0;
    header[15] = 0;
    return push_proxy_header(con, (const char *)header, 16);
}

static int
ensure_proxy_header(struct Connection *con) {
    if (con == NULL || con->use_proxy_header == PROXY_PROTOCOL_NONE)
        return 1;

    if (con->header_len != 0)
        return 1;

    if (con->client.local_addr.ss_family == AF_UNSPEC &&
            cache_client_local_addr(con, con->client.watcher.fd) != 0) {
        warn("getsockname failed: %s", strerror(errno));
        return 0;
    }

    if (con->use_proxy_header == PROXY_PROTOCOL_V2)
        return insert_proxy_v2_header(con);

    return insert_proxy_v1_header(con);
}

/* A PROXY v1 port: one to five decimal digits, 65535 at most */
static int
parse_proxy_port(const char *str, uint16_t *port) {
    size_t len = strlen(str);

    if (len == 0 || len > 5 || strspn(str, "0123456789") != len)
        return 0;

    unsigned long value = strtoul(str, NULL, 10);
    if (value > UINT16_MAX)
        return 0;

    *port = (uint16_t)value;
    return 1;
}

/*
 * Parse an incoming PROXY protocol v1 or v2 header from the client buffer.
 * Returns the header length on success, -1 if incomplete, -2 on error.
 * On success, overwrites con->client.addr and con->client.local_addr with
 * the addresses from the header.
 */
static int
parse_incoming_proxy_header(struct Connection *con) {
    const char *data;
    size_t len = buffer_coalesce(con->client.buffer, (const void **)&data);

    if (len < 6)
        return -1; /* need at least enough to distinguish v1/v2 */

    /* Check for partial v2 signature before attempting full parse */
    if (len < 16 && len >= 6 && memcmp(data, proxy_v2_sig, len < 12 ? len : 12) == 0)
        return -1; /* looks like v2, wait for full 16-byte header */

    /* PROXY protocol v2: 12-byte signature */
    if (len >= 16 && memcmp(data, proxy_v2_sig, 12) == 0) {
        uint8_t ver_cmd = (uint8_t)data[12];
        uint8_t fam = (uint8_t)data[13];
        uint16_t addr_len = ((uint8_t)data[14] << 8) | (uint8_t)data[15];

        if ((ver_cmd & 0xF0) != 0x20)
            return -2; /* not version 2 */

        size_t total = 16 + (size_t)addr_len;
        if (len < total)
            return -1; /* incomplete */

        uint8_t cmd = ver_cmd & 0x0F;
        /* PROXY protocol v2 defines only LOCAL (0x00) and PROXY (0x01).
         * Anything else is a protocol violation - reject rather than
         * silently treating it as LOCAL. */
        if (cmd != 0x00 && cmd != 0x01)
            return -2;
        if (cmd == 0x01) { /* PROXY command */
            uint8_t af = (fam >> 4) & 0x0F;
            uint8_t transport = fam & 0x0F;

            /* Families and transports beyond those assigned, and address
             * blocks too short for their family, must be refused */
            if (af > 0x03 || transport > 0x02 ||
                    (af == 0x01 && addr_len < 12) ||
                    (af == 0x02 && addr_len < 36) ||
                    (af == 0x03 && addr_len < 216))
                return -2;

            if (af == 0x01) {
                /* AF_INET */
                struct sockaddr_in *src =
                        (struct sockaddr_in *)&con->client.addr;
                struct sockaddr_in *dst =
                        (struct sockaddr_in *)&con->client.local_addr;

                memset(src, 0, sizeof(*src));
                src->sin_family = AF_INET;
                memcpy(&src->sin_addr, data + 16, 4);
                memcpy(&src->sin_port, data + 24, 2);
                con->client.addr_len = sizeof(*src);

                memset(dst, 0, sizeof(*dst));
                dst->sin_family = AF_INET;
                memcpy(&dst->sin_addr, data + 20, 4);
                memcpy(&dst->sin_port, data + 26, 2);
                con->client.local_addr_len = sizeof(*dst);
            } else if (af == 0x02) {
                /* AF_INET6 */
                struct sockaddr_in6 *src =
                        (struct sockaddr_in6 *)&con->client.addr;
                struct sockaddr_in6 *dst =
                        (struct sockaddr_in6 *)&con->client.local_addr;

                memset(src, 0, sizeof(*src));
                src->sin6_family = AF_INET6;
                memcpy(&src->sin6_addr, data + 16, 16);
                memcpy(&src->sin6_port, data + 48, 2);
                con->client.addr_len = sizeof(*src);

                memset(dst, 0, sizeof(*dst));
                dst->sin6_family = AF_INET6;
                memcpy(&dst->sin6_addr, data + 32, 16);
                memcpy(&dst->sin6_port, data + 50, 2);
                con->client.local_addr_len = sizeof(*dst);
            }
            /* AF_UNSPEC and AF_UNIX: keep the real peer address */
        }
        /* cmd == 0x00 (LOCAL): health check, keep real peer address */

        return (int)total;
    }

    /* PROXY protocol v1: text line "PROXY ...\r\n" */
    if (len >= 6 && memcmp(data, "PROXY ", 6) == 0) {
        /* Find the \r\n terminator */
        const char *end = NULL;
        size_t search_len = len > 107 ? 107 : len; /* v1 max is ~107 bytes */
        for (size_t i = 6; i + 1 < search_len; i++) {
            if (data[i] == '\r' && data[i + 1] == '\n') {
                end = data + i;
                break;
            }
        }
        if (end == NULL) {
            if (len >= 107)
                return -2; /* too long for v1 */
            return -1; /* incomplete */
        }

        size_t line_len = (size_t)(end - data);
        size_t total = line_len + 2; /* include \r\n */

        /* Parse: "PROXY TCP4|TCP6|UNKNOWN src dst sport dport" */
        char line[108];
        memcpy(line, data + 6, line_len - 6);
        line[line_len - 6] = '\0';

        /* UNKNOWN may be followed by anything, which is ignored */
        if (strncasecmp(line, "UNKNOWN", 7) == 0 &&
                (line[7] == '\0' || line[7] == ' '))
            return (int)total; /* keep the real peer */

        char proto[8], src_str[46], dst_str[46];
        char sport_str[16], dport_str[16];
        int end_offset = 0;

        /* Anything other than the five fields of TCP4 and TCP6, with
         * exactly one space between them, must be refused rather than
         * ignored */
        if (line[0] == ' ' || strstr(line, "  ") != NULL ||
                strpbrk(line, "\t\n\v\f\r") != NULL ||
                sscanf(line, "%7s %45s %45s %15s %15s%n", proto, src_str,
                    dst_str, sport_str, dport_str, &end_offset) != 5 ||
                (size_t)end_offset != line_len - 6)
            return -2;

        /* Fill in local copies and only take them once the whole
         * line is valid: the error logged for an invalid header must
         * name the peer, not an address the peer made up. */
        struct sockaddr_storage src, dst;
        socklen_t addr_len;
        uint16_t sport, dport;
        int family;

        if (strcasecmp(proto, "TCP4") == 0)
            family = AF_INET;
        else if (strcasecmp(proto, "TCP6") == 0)
            family = AF_INET6;
        else
            return -2;

        if (!parse_proxy_port(sport_str, &sport) ||
                !parse_proxy_port(dport_str, &dport))
            return -2;

        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));
        if (family == AF_INET) {
            struct sockaddr_in *src4 = (struct sockaddr_in *)&src;
            struct sockaddr_in *dst4 = (struct sockaddr_in *)&dst;

            if (inet_pton(AF_INET, src_str, &src4->sin_addr) != 1 ||
                    inet_pton(AF_INET, dst_str, &dst4->sin_addr) != 1)
                return -2;
            src4->sin_family = dst4->sin_family = AF_INET;
            src4->sin_port = htons(sport);
            dst4->sin_port = htons(dport);
            addr_len = sizeof(struct sockaddr_in);
        } else {
            struct sockaddr_in6 *src6 = (struct sockaddr_in6 *)&src;
            struct sockaddr_in6 *dst6 = (struct sockaddr_in6 *)&dst;

            if (inet_pton(AF_INET6, src_str, &src6->sin6_addr) != 1 ||
                    inet_pton(AF_INET6, dst_str, &dst6->sin6_addr) != 1)
                return -2;
            src6->sin6_family = dst6->sin6_family = AF_INET6;
            src6->sin6_port = htons(sport);
            dst6->sin6_port = htons(dport);
            addr_len = sizeof(struct sockaddr_in6);
        }

        con->client.addr = src;
        con->client.addr_len = addr_len;
        con->client.local_addr = dst;
        con->client.local_addr_len = addr_len;

        return (int)total;
    }

    /* No valid PROXY signature */
    return -2;
}

static void
parse_client_request(struct Connection *con, struct ev_loop *loop) {
    const char *payload;
    size_t payload_len = buffer_coalesce(con->client.buffer, (const void **)&payload);
    char *hostname = NULL;

    /* Parse incoming PROXY protocol header if expected */
    if (con->accept_proxy_protocol && con->incoming_proxy_len == 0) {
        int rc = parse_incoming_proxy_header(con);
        if (rc == -1) {
            /* Incomplete: a v2 header may be up to 64 KiB long, so make
             * room for the rest when the buffer is full. No more comes
             * after the client's end of data. */
            if (!con->client_eof && (buffer_room(con->client.buffer) > 0 ||
                    (client_buffer_may_grow(con->client.buffer) &&
                    buffer_reserve(con->client.buffer,
                        buffer_size(con->client.buffer)) == 0)))
                return;
            rc = -2;
        }
        /* Closed without a byte, as the health check of a load balancer
         * does: not a header, and nobody to send an error to */
        if (rc == -2 && con->client_eof && con->client.buffer->rx_bytes == 0) {
            close_client_socket(con, loop);
            return;
        }
        if (rc == -2) {
            char client[INET6_ADDRSTRLEN + 8];
            warn("Invalid PROXY protocol header from %s",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
            abort_connection(con, loop);
            return;
        }
        con->incoming_proxy_len = (size_t)rc;
        buffer_pop(con->client.buffer, NULL, con->incoming_proxy_len);
        /* Dropped, not sent to the backend: keep it out of the access
         * log's count of bytes sent */
        con->client.buffer->tx_bytes -= con->incoming_proxy_len;
        /* The request now starts after the header, as when a reload has
         * turned on proxy_protocol while it was arriving */
        con->request_parsed_len = 0;

        /* Re-coalesce after popping the header */
        payload_len = buffer_coalesce(con->client.buffer, (const void **)&payload);
    }

    /* Avoid payload_len underflow and empty request. A client that ends
     * its data without sending a request is simply closed. */
    if (payload_len <= con->header_len) {
        if (con->client_eof)
            close_client_socket(con, loop);
        return;
    }

    payload += con->header_len;
    payload_len -= con->header_len;

    /* Each read parses the whole buffer again from its start, so a client
     * trickling a large request would make every byte cost a pass over
     * all of it. Skip the parse when what arrived since the last one
     * cannot have completed the request. */
    int result;
    if (con->request_parsed_len != 0 &&
            con->protocol->request_may_complete != NULL &&
            !con->protocol->request_may_complete(payload, payload_len,
                con->request_parsed_len))
        result = -1;
    else
        result = con->protocol->parse_packet(payload, payload_len, &hostname);
    if (result < 0) {
        char client[INET6_ADDRSTRLEN + 8];
        int fatal_parse_error = 0;

        if (result == -1 && con->client_eof) {
            warn("Request from %s ended before it was complete",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
        } else if (result == -1) { /* incomplete request */
            con->request_parsed_len = payload_len;
            if (buffer_room(con->client.buffer) > 0)
                return; /* give client a chance to send more data */

            if (!client_buffer_may_grow(con->client.buffer))
                warn("Request from %s exceeded %zu byte buffer size, "
                        "which cannot grow further while connections use "
                        "more than %u MiB beyond their smallest buffers",
                        display_sockaddr(&con->client.addr,
                            con->client.addr_len,
                            client, sizeof(client)),
                        buffer_size(con->client.buffer),
                        CONNECTION_MEMORY_PRESSURE_LIMIT / (1024U * 1024U));
            else if (buffer_reserve(con->client.buffer,
                               buffer_size(con->client.buffer)) == 0)
                return; /* buffer successfully expanded */
            else
                warn("Request from %s exceeded %zu byte buffer size",
                        display_sockaddr(&con->client.addr,
                            con->client.addr_len,
                            client, sizeof(client)),
                        buffer_size(con->client.buffer));
            /* The version of a ClientHello too large for the buffer has
             * not been checked against the -T minimum, so it must not go
             * to the fallback */
            if (con->protocol == tls_protocol)
                fatal_parse_error = 1;
        } else if (result == TLS_ERR_CLIENT_RENEGOTIATION) {
            /* A renegotiation hello cannot open a connection, so the
             * fallback would only receive a handshake it cannot finish. */
            warn("Client from %s attempted TLS renegotiation, rejecting",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
            fatal_parse_error = 1;
        } else if (result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO) {
            warn("Client from %s sent a ClientHello version that is not accepted (SSL 2.0, SSL 3.0, below the -T minimum, or not readable), rejecting",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
            fatal_parse_error = 1;
        } else if (result == TLS_ERR_NOT_HANDSHAKE) {
            /* A ClientHello may follow it, unchecked against the -T
             * minimum, so the fallback must not get it */
            warn("Request from %s began with a TLS record other than a handshake, rejecting",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
            if (con->listener->log_bad_requests)
                log_bad_request(con, payload, payload_len, result);
            fatal_parse_error = 1;
        } else if (result == -4) {
            /* The name, which may have a backend of its own, or the
             * version of a ClientHello is not known, so the fallback must
             * not get it */
            warn("Out of memory for the request from %s, rejecting",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
            fatal_parse_error = 1;
        } else if (result == -2) {
            warn("Request from %s did not include a hostname",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)));
        } else {
            warn("Unable to parse request from %s: parse_packet returned %d",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    result);

            if (con->listener->log_bad_requests)
                log_bad_request(con, payload, payload_len, result);
        }

        if (hostname != NULL) {
            free(hostname);
            hostname = NULL;
        }

        if (fatal_parse_error || con->listener->fallback_address == NULL) {
            abort_connection(con, loop);
            return;
        }

        /* Parsing failed but a fallback backend is configured. Treat this as a
         * request without a usable hostname so downstream lookups do not see a
         * bogus length derived from the negative parser return value. */
        result = 0;
    }

    con->hostname = hostname;
    con->hostname_len = (size_t)result;
    stop_header_timer(con, loop);
    con->state = PARSED;
}

static void
abort_connection(struct Connection *con, struct ev_loop *loop) {
    if (!client_socket_open(con))
        return;

    stop_header_timer(con, loop);
    push_abort_message(con);

    con->state = SERVER_CLOSED;
}

/* Queue the protocol's abort message for the client. It does not come
 * from the backend, so keep it out of the bytes the access log counts as
 * received from there. */
static void
push_abort_message(struct Connection *con) {
    size_t pushed = buffer_push(con->server.buffer,
            con->protocol->abort_message,
            con->protocol->abort_message_len);

    con->server.buffer->rx_bytes -= pushed;
}

static int
resolve_server_address(struct Connection *con, struct ev_loop *loop) {
    stop_header_timer(con, loop);

    struct LookupResult result =
        listener_lookup_server_address(con->listener, con->hostname, con->hostname_len);

    if (result.address == NULL) {
        abort_connection(con, loop);
        return 0;
    }
    con->wildcard = result.wildcard;

    if (address_is_hostname(result.address)) {
        struct resolv_cb_data *cb_data = calloc(1, sizeof(struct resolv_cb_data));
        if (cb_data == NULL) {
            err("%s: calloc", __func__);

            if (result.caller_free_address)
                free((void *)result.address);

            abort_connection(con, loop);
            return 0;
        }
        cb_data->connection = con;
        cb_data->loop = loop;
        con->use_proxy_header = result.use_proxy_header;

        /* Always copy the address so the callback owns it.
         * A borrowed pointer into a backend can be freed by
         * reload_tables() during async DNS resolution. */
        cb_data->address = copy_address(result.address);
        if (cb_data->address == NULL) {
            err("%s: copy_address", __func__);

            if (result.caller_free_address)
                free((void *)result.address);

            free(cb_data);
            abort_connection(con, loop);
            return 0;
        }
        cb_data->cb_free_addr = 1;

        if (result.caller_free_address)
            free((void *)result.address);

        if (!ensure_proxy_header(con)) {
            free((void *)cb_data->address);
            free(cb_data);
            abort_connection(con, loop);
            return 0;
        }

        const char *hostname = address_hostname(cb_data->address);
        if (hostname == NULL || hostname[0] == '\0') {
            err("%s: hostname lookup returned empty result", __func__);

            free((void *)cb_data->address);
            free(cb_data);

            abort_connection(con, loop);
            return 0;
        }

        char hostname_buf[ADDRESS_BUFFER_SIZE];
        snprintf(hostname_buf, sizeof(hostname_buf), "%s", hostname);

        int resolv_mode = RESOLV_MODE_DEFAULT;
        if (con->transparent_proxy) {
            char listener_address[ADDRESS_BUFFER_SIZE];
            struct sockaddr_storage client;
            (void)sockaddr_unmap_ipv4(&con->client.addr,
                    con->client.addr_len, &client);
            switch (client.ss_family) {
                case AF_INET:
                    resolv_mode = RESOLV_MODE_IPV4_ONLY;
                    break;
                case AF_INET6:
                    resolv_mode = RESOLV_MODE_IPV6_ONLY;
                    break;
                default:
                    warn("attempt to use transparent proxy with hostname %s "
                            "on non-IP listener %s, falling back to "
                            "non-transparent mode",
                            hostname_buf,
                            display_address(con->listener->address,
                                    listener_address, sizeof(listener_address))
                            );
            }
        }

        enum dns_acquire_status dns_status =
                connections_dns_query_acquire_addr(&con->client.addr, 0,
                        &cb_data->dns_client_usage);
        if (dns_status != DNS_ACQUIRE_OK) {
            char client[INET6_ADDRSTRLEN + 8];
            const char *client_ip = display_sockaddr(&con->client.addr,
                    con->client.addr_len, client, sizeof(client));

            if (dns_status == DNS_ACQUIRE_GLOBAL_LIMIT) {
                notice("Maximum concurrent DNS queries (%zu) reached for %s, closing connection",
                        max_concurrent_dns_queries, client_ip);
            } else {
                notice("Per-client DNS query limit (%zu) reached for %s, closing connection",
                        max_dns_queries_per_client, client_ip);
            }

            free((void *)cb_data->address);
            free(cb_data);

            abort_connection(con, loop);
            return 0;
        }

        cb_data->dns_slot = 1;
        con->state = RESOLVING;

        uint32_t affinity_seed = 0;
        if (con->listener->table != NULL &&
                con->listener->table->backend_affinity) {
            affinity_seed = hash_sockaddr_ip_seeded(&con->client.addr,
                    affinity_hash_seed, NULL, NULL);
            /* 0 means no affinity. Setting the low bit instead would make
             * every seed odd, and the pick among an even number of
             * records would never land on an even index. */
            if (affinity_seed == 0)
                affinity_seed = 1;
        }

        struct ResolvQuery *qh = (result.wildcard ?
                resolv_query_as_is : resolv_query)(hostname,
                resolv_mode, affinity_seed, resolv_cb,
                free_resolv_cb_data, cb_data);

        if (qh == NULL) {
            /* resolv_query() failed synchronously and already invoked
             * the callback which handled abort and cleanup.  The
             * connection may have been freed (e.g. for protocols with
             * no abort message like Minecraft), so do not touch con. */
            return -1;
        }
        con->query_handle = qh;
    } else if (address_is_sockaddr(result.address)) {
        con->server.addr_len = address_sa_len(result.address);
        if (con->server.addr_len > sizeof(con->server.addr)) {
            err("server address length exceeds storage");
            if (result.caller_free_address)
                free((void *)result.address);
            abort_connection(con, loop);
            return 0;
        }
        copy_sockaddr_to_storage(&con->server.addr,
                address_sa(result.address),
                (socklen_t)con->server.addr_len);
        con->use_proxy_header = result.use_proxy_header;

        if (!ensure_proxy_header(con)) {
            if (result.caller_free_address)
                free((void *)result.address);
            abort_connection(con, loop);
            return 0;
        }

        if (result.caller_free_address)
            free((void *)result.address);

        con->state = RESOLVED;
    } else {
        err("invalid address type in backend lookup");
        if (result.caller_free_address)
            free((void *)result.address);
        abort_connection(con, loop);
        return 0;
    }

    return 0;
}

static void
resolv_cb(struct Address *result, void *data) {
    struct resolv_cb_data *cb_data = (struct resolv_cb_data *)data;
    struct Connection *con = cb_data->connection;
    struct ev_loop *loop = cb_data->loop;

    if (con->state != RESOLVING) {
        warn("resolv_cb() called for connection not in RESOLVING state");
        return;
    }

    if (result == NULL) {
        const char *hostname = address_hostname(cb_data->address);
        notice("unable to resolve %s, closing connection",
                hostname != NULL ? hostname : "(unknown)");
        abort_connection(con, loop);
    } else {
        if (!address_is_sockaddr(result)) {
            err("resolver returned non-sockaddr address");
            abort_connection(con, loop);
        } else if (address_sa_len(result) > sizeof(con->server.addr)) {
            err("resolved address length exceeds storage");
            abort_connection(con, loop);
        } else {
            /* copy port from server_address */
            address_set_port(result, address_port(cb_data->address));

            con->server.addr_len = address_sa_len(result);
            copy_sockaddr_to_storage(&con->server.addr, address_sa(result),
                    (socklen_t)con->server.addr_len);

            con->state = RESOLVED;

            initiate_server_connect(con, loop);
        }
    }

    con->query_handle = NULL;
    reactivate_watchers(con, loop);
}

static void
free_resolv_cb_data(void *data) {
    struct resolv_cb_data *cb_data = (struct resolv_cb_data *)data;
    if (cb_data->dns_slot)
        connections_dns_query_release_entry(cb_data->dns_client_usage, 0);
    if (cb_data->cb_free_addr)
        free((void *)cb_data->address);
    free(cb_data);
}

/*
 * Bind a backend socket to its source address. A port given with it may
 * still be held by an earlier connection in TIME_WAIT, which SO_REUSEADDR
 * lets pass. Without one, SO_REUSEADDR would let the BSDs pick the port of
 * a connection to the same backend, which connect() then refuses, and
 * Linux is told to leave the choice to connect(), which can use a port
 * again for another backend.
 */
static int
bind_source(int fd, const struct sockaddr *addr, socklen_t len) {
    int on = 1;
    int has_port = addr->sa_family == AF_INET6 ?
            ((const struct sockaddr_in6 *)addr)->sin6_port != 0 :
            ((const struct sockaddr_in *)addr)->sin_port != 0;

    if (has_port && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on,
                sizeof(on)) < 0)
        return -1;
#ifdef IP_BIND_ADDRESS_NO_PORT
    if (!has_port)
        (void)setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &on,
                sizeof(on));
#endif

    return bind(fd, addr, len);
}

static void
initiate_server_connect(struct Connection *con, struct ev_loop *loop) {
    if (sockaddr_is_multicast(&con->server.addr)) {
        char server[ADDRESS_BUFFER_SIZE];
        char client[INET6_ADDRSTRLEN + 8];
        warn("Refusing multicast backend address %s for %.*s from %s",
                display_sockaddr(&con->server.addr,
                    con->server.addr_len,
                    server, sizeof(server)),
                (int)con->hostname_len,
                con->hostname ? con->hostname : "",
                display_sockaddr(&con->client.addr,
                    con->client.addr_len,
                    client, sizeof(client)));
        abort_connection(con, loop);
        return;
    }

    /* The kernel connects to the unspecified address as to one of this
     * host's, which a client could lead a '*' entry back to without the
     * loop guard of accept_connection() seeing the address it compares */
    if (con->wildcard && sockaddr_is_unspecified(&con->server.addr)) {
        char server[ADDRESS_BUFFER_SIZE];
        char client[INET6_ADDRSTRLEN + 8];
        warn("Refusing the unspecified address %s for %.*s from %s",
                display_sockaddr(&con->server.addr,
                    con->server.addr_len,
                    server, sizeof(server)),
                (int)con->hostname_len,
                con->hostname ? con->hostname : "",
                display_sockaddr(&con->client.addr,
                    con->client.addr_len,
                    client, sizeof(client)));
        abort_connection(con, loop);
        return;
    }

    if (!backend_acl_allows(&con->server.addr)) {
        char server[ADDRESS_BUFFER_SIZE];
        char client[INET6_ADDRSTRLEN + 8];
        warn("backend ACL denied connection to %s for %.*s from %s",
                display_sockaddr(&con->server.addr,
                    con->server.addr_len,
                    server, sizeof(server)),
                (int)con->hostname_len,
                con->hostname ? con->hostname : "",
                display_sockaddr(&con->client.addr,
                    con->client.addr_len,
                    client, sizeof(client)));
        abort_connection(con, loop);
        return;
    }

    int socket_type = SOCK_STREAM;
#ifdef HAVE_ACCEPT4
    socket_type |= SOCK_NONBLOCK;
#endif
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif
    int sockfd = socket(con->server.addr.ss_family, socket_type, 0);
    if (sockfd < 0) {
        char client[INET6_ADDRSTRLEN + 8];
        warn("socket failed: %s, closing connection from %s",
                strerror(errno),
                display_sockaddr(&con->client.addr,
                    con->client.addr_len,
                    client, sizeof(client)));
        abort_connection(con, loop);
        return;
    }

#ifndef SOCK_CLOEXEC
    if (set_cloexec(sockfd) < 0) {
        char client[INET6_ADDRSTRLEN + 8];
        warn("fcntl(FD_CLOEXEC) failed on server socket: %s, closing connection from %s",
                strerror(errno),
                display_sockaddr(&con->client.addr,
                    con->client.addr_len,
                    client, sizeof(client)));
        close(sockfd);
        abort_connection(con, loop);
        return;
    }
#endif

#ifndef HAVE_ACCEPT4
    {
        int flags = fcntl(sockfd, F_GETFL, 0);
        if (flags < 0) {
            warn("fcntl F_GETFL failed on server socket: %s", strerror(errno));
            close(sockfd);
            abort_connection(con, loop);
            return;
        }
        if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
            warn("fcntl F_SETFL O_NONBLOCK failed on server socket: %s", strerror(errno));
            close(sockfd);
            abort_connection(con, loop);
            return;
        }
    }
#endif

    /* TCP options only exist on TCP sockets; a unix backend would log a
     * failure for every connection. */
    if (con->server.addr.ss_family != AF_UNIX) {
        int on = 1;
        if (setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) < 0)
            warn("setsockopt TCP_NODELAY failed: %s", strerror(errno));

#ifdef TCP_FASTOPEN_CONNECT
        if (tcp_fastopen_enabled &&
                setsockopt(sockfd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &on,
                    sizeof(on)) < 0)
            info("setsockopt TCP_FASTOPEN_CONNECT failed: %s", strerror(errno));
#endif
    }

    /* An IPv4 client of a dual-stack listener is bound as plain IPv4 */
    struct sockaddr_storage source;
    socklen_t source_len = sockaddr_unmap_ipv4(&con->client.addr,
            con->client.addr_len, &source);

    if (con->transparent_proxy &&
            source.ss_family == con->server.addr.ss_family) {
#ifdef IP_TRANSPARENT
        int on = 1;
        int result = setsockopt(sockfd, SOL_IP, IP_TRANSPARENT, &on, sizeof(on));
#else
        int result = -EPERM;
        /* This path should not be reached since the configuration
         * parser prohibits transparent_proxy without IP_TRANSPARENT. */
#endif
        if (result < 0) {
            err("setsockopt IP_TRANSPARENT failed: %s", strerror(errno));
            close(sockfd);
            abort_connection(con, loop);
            return;
        }

        result = bind_source(sockfd, (struct sockaddr *)&source, source_len);
        if (result < 0) {
            err("bind failed: %s", strerror(errno));
            close(sockfd);
            abort_connection(con, loop);
            return;
        }
    } else if (con->listener->source_address != NULL &&
            address_sa(con->listener->source_address)->sa_family ==
            con->server.addr.ss_family) {
        int result = bind_source(sockfd,
                address_sa(con->listener->source_address),
                address_sa_len(con->listener->source_address));
        if (result < 0) {
            err("bind failed: %s", strerror(errno));
            close(sockfd);
            abort_connection(con, loop);
            return;
        }
    }

    int result = connect(sockfd,
            (struct sockaddr *)&con->server.addr,
            con->server.addr_len);

    if (result < 0 && errno != EINPROGRESS) {
        char server[ADDRESS_BUFFER_SIZE];
        warn("Failed to open connection to %s: %s",
                display_sockaddr(&con->server.addr,
                    con->server.addr_len,
                    server, sizeof(server)),
                strerror(errno));
        close(sockfd);
        abort_connection(con, loop);
        return;
    }

    /* A client chooses where a '*' entry leads, so these connections
     * alone could make a loop through a listener of this sniproxy */
    if (con->wildcard)
        backend_socket_add(con, sockfd);

    if (con->header_len && con->use_proxy_header == PROXY_PROTOCOL_NONE) {
        /* If we prepended the PROXY header and this backend isn't configured
         * to receive it, consume it now */
        buffer_pop(con->client.buffer, NULL, con->header_len);
    }

    struct ev_io *server_watcher = &con->server.watcher;
    ev_io_init(server_watcher, connection_cb, sockfd, EV_WRITE);
    con->server.watcher.data = con;
    con->state = CONNECTED;

    ev_io_start(loop, server_watcher);
}

/* Close client socket.
 * Caller must ensure that it has not been closed before.
 */
static void
close_client_socket(struct Connection *con, struct ev_loop *loop) {
    if (con->state == CLOSED || con->state == CLIENT_CLOSED) {
        warn("close_client_socket called in invalid state");
        return;
    }

    if (con->listener->access_log &&
            con->client.local_addr.ss_family == AF_UNSPEC &&
            cache_client_local_addr(con, con->client.watcher.fd) != 0) {
        if (client_reset(errno))
            debug("getsockname failed: %s", strerror(errno));
        else
            warn("getsockname failed: %s", strerror(errno));
    }

    ev_io_stop(loop, &con->client.watcher);

    /* A reset tells the client its answer was cut short */
    if (con->reset_client) {
        struct linger reset = { .l_onoff = 1, .l_linger = 0 };
        if (setsockopt(con->client.watcher.fd, SOL_SOCKET, SO_LINGER,
                    &reset, sizeof(reset)) < 0)
            warn("setsockopt SO_LINGER failed: %s", strerror(errno));
    }

    if (close(con->client.watcher.fd) < 0)
        warn("close failed: %s", strerror(errno));

    if (con->state == RESOLVING) {
        /* The lookup goes on in the resolver; its DNS slot is released
         * with the query once it ends, see free_resolv_cb_data(). */
        struct ResolvQuery *query_handle = con->query_handle;

        con->query_handle = NULL;
        resolv_cancel(query_handle);
        con->state = PARSED;
    }

    /* next state depends on previous state */
    if (con->state == SERVER_CLOSED
            || con->state == ACCEPTED
            || con->state == PARSED
            || con->state == RESOLVING
            || con->state == RESOLVED)
        con->state = CLOSED;
    else
        con->state = CLIENT_CLOSED;
}

/* A backend that ended its data may have done so without answering, but
 * the client has been told that end and cannot take more */
static int
backend_answered(const struct Connection *con) {
    return con->server.buffer->rx_bytes > 0 || con->server_eof;
}

/*
 * Read what a backend that failed had sent before, which the kernel still
 * holds, as far as the server buffer may grow: an answer sent just ahead
 * of a reset must reach the client.
 */
static void
read_server_rest(struct Connection *con, struct ev_loop *loop) {
    struct Buffer *buffer = con->server.buffer;

    for (;;) {
        if (buffer_room(buffer) == 0 &&
                (!server_buffer_may_grow(client_socket_open(con)) ||
                !buffer_can_double(buffer) ||
                buffer_resize(buffer, buffer_size(buffer) * 2) < 0))
            return;
        if (buffer_recv(buffer, con->server.watcher.fd, 0, loop) <= 0)
            return;
    }
}

/*
 * The backend socket failed. A backend that never answered, such as one
 * that refused the connection, gets the client the protocol's abort
 * message, as an unroutable request does. Once it has answered, the
 * client is reset after what it sent is delivered, so that it can tell
 * the answer was cut short.
 */
static void
server_failed(struct Connection *con, struct ev_loop *loop) {
    int answered = backend_answered(con);

    close_server_socket(con, loop);
    if (!client_socket_open(con))
        return;

    if (answered)
        con->reset_client = 1;
    else
        push_abort_message(con);
}

/* Close server socket.
 * Caller must ensure that it has not been closed before.
 */
static void
close_server_socket(struct Connection *con, struct ev_loop *loop) {
    if (con->state == CLOSED || con->state == SERVER_CLOSED) {
        warn("close_server_socket called in invalid state");
        return;
    }

    ev_io_stop(loop, &con->server.watcher);
    backend_socket_remove(con);

    if (close(con->server.watcher.fd) < 0)
        warn("close failed: %s", strerror(errno));

    /* next state depends on previous state */
    if (con->state == CLIENT_CLOSED)
        con->state = CLOSED;
    else
        con->state = SERVER_CLOSED;
}

static void
close_connection(struct Connection *con, struct ev_loop *loop) {
    if (con->state == NEW) {
        warn("close_connection called on NEW connection");
        return;
    }

    shrink_candidate_remove(con);
    stop_idle_timer(con, loop);
    stop_header_timer(con, loop);

    if (server_socket_open(con))
        close_server_socket(con, loop);

    if (client_socket_open(con))
        close_client_socket(con, loop);

    if (con->state != CLOSED)
        warn("connection state not CLOSED after close_connection");
}

/*
 * Allocate and initialize a new connection
 */
static struct Connection *
new_connection(struct ev_loop *loop) {
    struct Connection *con = calloc(1, sizeof(struct Connection));
    if (con == NULL)
        return NULL;

    connection_memory_adjust((ssize_t)sizeof(struct Connection));

    con->state = NEW;
    con->client.addr_len = sizeof(con->client.addr);
    con->client.local_addr = (struct sockaddr_storage){.ss_family = AF_UNSPEC};
    con->client.local_addr_len = sizeof(con->client.local_addr);
    con->server.addr_len = sizeof(con->server.addr);
    con->server.local_addr = (struct sockaddr_storage){.ss_family = AF_UNSPEC};
    con->server.local_addr_len = sizeof(con->server.local_addr);
    con->hostname = NULL;
    con->hostname_len = 0;
    con->header_len = 0;
    con->incoming_proxy_len = 0;
    con->query_handle = NULL;
    con->use_proxy_header = PROXY_PROTOCOL_NONE;
    ev_timer_init(&con->idle_timer, connection_idle_cb, 0.0, 0.0);
    con->idle_timer.data = con;
    con->idle_timeout = connection_idle_timeout;
    ev_timer_init(&con->header_timer, connection_header_timeout_cb, 0.0, 0.0);
    /* After the requests that wait to be read */
    ev_set_priority(&con->header_timer, EV_MINPRI);
    con->header_timer.data = con;

    con->client.buffer = new_buffer(CLIENT_BUFFER_INITIAL_SIZE, loop);
    if (con->client.buffer == NULL) {
        free_connection(con);
        return NULL;
    }
    buffer_set_max_size(con->client.buffer, client_buffer_max_size);
    con->client.buffer->min_size = CLIENT_BUFFER_MIN_SIZE;

    con->server.buffer = new_buffer(SERVER_BUFFER_INITIAL_SIZE, loop);
    if (con->server.buffer == NULL) {
        free_connection(con);
        return NULL;
    }

    buffer_set_max_size(con->server.buffer, server_buffer_max_size);
    con->server.buffer->min_size = SERVER_BUFFER_MIN_SIZE;

    return con;
}

static void
log_connection(struct Connection *con) {
    ev_tstamp last_activity = MAX(con->client.buffer->last_recv,
                                   con->server.buffer->last_recv);
    ev_tstamp duration = last_activity - con->established_timestamp;

    /* Guard against negative duration due to system time adjustments
     * (NTP sync, manual time change, or clock drift). Clamp to 0.0. */
    if (duration < 0.0) {
        duration = 0.0;
    }

    char client_address[ADDRESS_BUFFER_SIZE];
    char listener_address[ADDRESS_BUFFER_SIZE];
    char server_address[ADDRESS_BUFFER_SIZE];


    display_sockaddr(&con->client.addr, con->client.addr_len,
            client_address, sizeof(client_address));
    /* A unix socket the binder bound knows only the name relative to its
     * directory, and a client reset before it was accepted leaves no
     * address at all, so show the address the listener was configured
     * with. */
    if (con->client.local_addr.ss_family == AF_UNIX ||
            con->client.local_addr.ss_family == AF_UNSPEC)
        display_address(con->listener->address, listener_address,
                sizeof(listener_address));
    else
        display_sockaddr(&con->client.local_addr, con->client.local_addr_len,
                listener_address, sizeof(listener_address));
    display_sockaddr(&con->server.addr, con->server.addr_len,
            server_address, sizeof(server_address));

    const char *logged_hostname = con->hostname != NULL ? con->hostname : "-";
    size_t raw_hostname_len = con->hostname != NULL ? con->hostname_len : 1;
    int hostname_len = raw_hostname_len > (size_t)INT_MAX ? INT_MAX :
            (int)raw_hostname_len;

    log_msg(con->listener->access_log,
           LOG_NOTICE,
           "%s -> %s -> %s [%.*s] %" PRIu64 "/%" PRIu64 " bytes tx %" PRIu64
           "/%" PRIu64 " bytes rx %1.3f seconds",
           client_address,
           listener_address,
           server_address,
           hostname_len,
           logged_hostname,
           con->server.buffer->tx_bytes,
           con->server.buffer->rx_bytes,
           con->client.buffer->tx_bytes,
           con->client.buffer->rx_bytes,
           duration);
}

static void
log_bad_request(struct Connection *con __attribute__((unused)), const char *req, size_t req_len, int parse_result) {
    if (req == NULL)
        return;

    debug("parse_packet([redacted], %zu, ...) = %d", req_len, parse_result);
}

/*
 * Free a connection and associated data
 *
 * Requires that no watchers remain active
 */
static void
free_connection(struct Connection *con) {
    if (con == NULL)
        return;

    shrink_candidate_remove(con);
    backend_socket_remove(con);

    listener_ref_put(con->listener);
    free_buffer(con->client.buffer);
    free_buffer(con->server.buffer);
    free((void *)con->hostname); /* cast away const'ness */
    connection_memory_adjust(-(ssize_t)sizeof(struct Connection));
    free(con);
}

/* Whether a call on a client socket failed because the client reset the
 * connection, which OpenBSD reports for one reset before accept() returned:
 * ECONNRESET, then EINVAL once the socket is disconnected */
static int
client_reset(int error) {
    return error == ECONNRESET || error == EINVAL;
}

static int
cache_client_local_addr(struct Connection *con, int fd) {
    if (con->client.local_addr.ss_family != AF_UNSPEC)
        return 0;

    socklen_t len = sizeof(con->client.local_addr);
    if (getsockname(fd, (struct sockaddr *)&con->client.local_addr, &len) != 0)
        return -1;

    con->client.local_addr_len = len;
    return 0;
}

static void
print_connection(FILE *file, const struct Connection *con) {
    char client[INET6_ADDRSTRLEN + 8];
    char server[ADDRESS_BUFFER_SIZE];

    switch (con->state) {
        case NEW:
            fprintf(file, "NEW           -\t-\n");
            break;
        case ACCEPTED:
            fprintf(file, "ACCEPTED      %s %zu/%zu\t-\n",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    buffer_len(con->client.buffer), buffer_size(con->client.buffer));
            break;
        case PARSED:
            fprintf(file, "PARSED        %s %zu/%zu\t-\n",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    buffer_len(con->client.buffer), buffer_size(con->client.buffer));
            break;
        case RESOLVING:
            fprintf(file, "RESOLVING     %s %zu/%zu\t-\n",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    buffer_len(con->client.buffer), buffer_size(con->client.buffer));
            break;
        case RESOLVED:
            fprintf(file, "RESOLVED      %s %zu/%zu\t-\n",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    buffer_len(con->client.buffer), buffer_size(con->client.buffer));
            break;
        case CONNECTED:
            fprintf(file, "CONNECTED     %s %zu/%zu\t%s %zu/%zu\n",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    buffer_len(con->client.buffer), buffer_size(con->client.buffer),
                    display_sockaddr(&con->server.addr,
                        con->server.addr_len,
                        server, sizeof(server)),
                    buffer_len(con->server.buffer), buffer_size(con->server.buffer));
            break;
        /* Once a side has closed, what is left is what it sent, on its way
         * to the other */
        case SERVER_CLOSED:
            fprintf(file, "SERVER_CLOSED %s %zu/%zu\t-\n",
                    display_sockaddr(&con->client.addr,
                        con->client.addr_len,
                        client, sizeof(client)),
                    buffer_len(con->server.buffer), buffer_size(con->server.buffer));
            break;
        case CLIENT_CLOSED:
            fprintf(file, "CLIENT_CLOSED -\t%s %zu/%zu\n",
                    display_sockaddr(&con->server.addr,
                        con->server.addr_len,
                        server, sizeof(server)),
                    buffer_len(con->client.buffer), buffer_size(con->client.buffer));
            break;
        case CLOSED:
            fprintf(file, "CLOSED        -\t-\n");
            break;
    }
}

#ifdef USE_SO_SPLICE
/*
 * Attempt to splice two connected sockets in the kernel.
 * Returns 1 if splice was set up successfully (caller should return),
 * or 0 if splice failed and user-space forwarding should continue.
 */
static int
try_splice(struct Connection *con, struct ev_loop *loop) {
    int client_fd = con->client.watcher.fd;
    int server_fd = con->server.watcher.fd;

    /* No kernel idle timeout: it is kept per direction, so a client that
     * stays silent while it receives a long response would be cut off
     * after the idle timeout with data still flowing the other way.
     * Idle detection stays with the connection's own timer, which polls
     * the splice byte counters instead. */
    struct splice sp;
    memset(&sp, 0, sizeof(sp));

    /* Splice client -> server */
    sp.sp_fd = server_fd;
    if (setsockopt(client_fd, SOL_SOCKET, SO_SPLICE, &sp, sizeof(sp)) < 0)
        return 0;

    /* Splice server -> client */
    sp.sp_fd = client_fd;
    if (setsockopt(server_fd, SOL_SOCKET, SO_SPLICE, &sp, sizeof(sp)) < 0) {
        /* Undo the first splice. A backend that failed in between has
         * ended it already, which gives EPROTO here, and the kernel
         * copied an error onto the client socket: clear it while the
         * client is still connected, so that the failure is handled as
         * the backend's and the client gets its answer. */
        if (setsockopt(client_fd, SOL_SOCKET, SO_SPLICE, NULL, 0) < 0 &&
                errno != EPROTO)
            warn("failed to unsplice client socket: %s", strerror(errno));
        if (!socket_disconnected(client_fd)) {
            int error;
            socklen_t len = sizeof(error);

            (void)getsockopt(client_fd, SOL_SOCKET, SO_ERROR, &error, &len);
        }
        return 0;
    }

    con->spliced = 1;
    con->splice_client_bytes = 0;
    con->splice_server_bytes = 0;

    /* Both buffers are empty (checked before calling try_splice) and will
     * never be used again, the kernel handles all forwarding. Shrink them
     * to reclaim memory; only the Buffer struct metadata (timestamps, byte
     * counters) is kept for log_connection(). */
    buffer_resize(con->client.buffer, 4096);
    buffer_resize(con->server.buffer, 4096);

    /* Stop normal read/write watchers, the kernel handles forwarding */
    ev_io_stop(loop, &con->client.watcher);
    ev_io_stop(loop, &con->server.watcher);

    /* Watch both sockets for readability: when a splice ends (peer close,
     * error, or idle timeout), the source socket becomes readable with 0
     * bytes or an error. */
    ev_io_init(&con->client.watcher, splice_cb, client_fd, EV_READ);
    con->client.watcher.data = con;
    ev_io_start(loop, &con->client.watcher);

    ev_io_init(&con->server.watcher, splice_cb, server_fd, EV_READ);
    con->server.watcher.data = con;
    ev_io_start(loop, &con->server.watcher);

    /* Keep the idle timer running; connection_idle_cb() checks the
     * splice counters before it declares the connection idle. */
    reset_idle_timer(con, loop);

    return 1;
}

/*
 * Read how many bytes the kernel has moved out of each spliced socket and
 * report whether either direction carried data since the previous call.
 */
static int
splice_progressed(struct Connection *con) {
    off_t client_bytes = con->splice_client_bytes;
    off_t server_bytes = con->splice_server_bytes;
    socklen_t len;

    len = sizeof(client_bytes);
    (void)getsockopt(con->client.watcher.fd, SOL_SOCKET, SO_SPLICE,
            &client_bytes, &len);
    len = sizeof(server_bytes);
    (void)getsockopt(con->server.watcher.fd, SOL_SOCKET, SO_SPLICE,
            &server_bytes, &len);

    int progressed = client_bytes != con->splice_client_bytes ||
            server_bytes != con->splice_server_bytes;

    con->splice_client_bytes = client_bytes;
    con->splice_server_bytes = server_bytes;

    return progressed;
}

/*
 * Fold the bytes the kernel moved while spliced into the buffer counters
 * the access log reports, and record when the connection was last active.
 */
static void
splice_account(struct Connection *con, ev_tstamp last_activity) {
    (void)splice_progressed(con);

    con->client.buffer->rx_bytes += (uint64_t)con->splice_client_bytes;
    con->client.buffer->tx_bytes += (uint64_t)con->splice_client_bytes;
    con->server.buffer->rx_bytes += (uint64_t)con->splice_server_bytes;
    con->server.buffer->tx_bytes += (uint64_t)con->splice_server_bytes;
    con->client.buffer->last_recv = last_activity;
    con->server.buffer->last_recv = last_activity;
}

/* Whether a socket has lost its connection, as one reset by its peer */
static int
socket_disconnected(int fd) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);

    return getpeername(fd, (struct sockaddr *)&addr, &len) < 0;
}

/*
 * The backend of an unspliced connection failed. What it sent that the
 * kernel had not moved on yet is still in its socket: read it, as far as
 * the server buffers may grow, then go back to user space to handle the
 * failure as without splicing, the abort message for a backend that sent
 * nothing, a reset for one that answered.
 */
static void
splice_server_failed(struct Connection *con, struct ev_loop *loop,
        int server_error) {
    con->spliced = 0;
    read_server_rest(con, loop);

    /* After an answer, the reset is mostly the backend's kernel refusing
     * what the client sent once the backend had closed, such as a TLS
     * close_notify, which the splice moved before its end was seen */
    if (con->server.buffer->rx_bytes == 0)
        warn_backend_failed(con, strerror(server_error));

    ev_io_init(&con->client.watcher, connection_cb, con->client.watcher.fd,
            EV_READ);
    ev_io_init(&con->server.watcher, connection_cb, con->server.watcher.fd,
            EV_READ);
    server_failed(con, loop);
    reactivate_watchers(con, loop);
}

/*
 * Callback for spliced connections.  Fires when splice terminates
 * (peer close, error, or idle timeout).
 */
static void
splice_cb(struct ev_loop *loop, struct ev_io *w, int revents __attribute__((unused))) {
    struct Connection *con = (struct Connection *)w->data;
    int is_client = w == &con->client.watcher;
    int error = 0;
    socklen_t error_len = sizeof(error);
    char byte;

    /* A splice that ends at the end of its source's data leaves the other
     * one running, and the kernel does not pass the end on: do it, and
     * wait for the other direction. Anything else ends both. */
    if (getsockopt(w->fd, SOL_SOCKET, SO_ERROR, &error, &error_len) == 0 &&
            error == 0 &&
            recv(w->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0 &&
            !(is_client ? con->server_eof : con->client_eof)) {
        int drain_fd = is_client ?
                con->server.watcher.fd : con->client.watcher.fd;

        ev_io_stop(loop, w);
        if (shutdown(drain_fd, SHUT_WR) < 0 && !IS_PEER_GONE_SOCKERR(errno))
            warn("shutdown(%s): %s", is_client ? "server" : "client",
                    strerror(errno));
        if (is_client) {
            con->client_eof = 1;
            con->server_shut = 1;
        } else {
            con->server_eof = 1;
            con->client_shut = 1;
        }
        return;
    }

    splice_account(con, ev_now(loop));

    /* Unsplice both directions. EPROTO is expected: the kernel already
     * tore down the splice (which is why this callback fired). */
    if (setsockopt(con->client.watcher.fd, SOL_SOCKET, SO_SPLICE, NULL, 0) < 0
            && errno != EPROTO)
        warn("failed to unsplice client socket: %s", strerror(errno));
    if (setsockopt(con->server.watcher.fd, SOL_SOCKET, SO_SPLICE, NULL, 0) < 0
            && errno != EPROTO)
        warn("failed to unsplice server socket: %s", strerror(errno));

    /* After a reset both sockets carry its error, as each splice copies
     * the error of its drain onto its source: the side that failed is the
     * one no longer connected. The other socket is read once unspliced,
     * as its splice can copy an error onto it until then. */
    int client_error = is_client ? error : 0;
    int server_error = is_client ? 0 : error;
    error_len = sizeof(int);
    (void)getsockopt(is_client ? con->server.watcher.fd : con->client.watcher.fd,
            SOL_SOCKET, SO_ERROR, is_client ? &server_error : &client_error,
            &error_len);
    int server_gone = server_error != 0 &&
            socket_disconnected(con->server.watcher.fd);
    int client_gone = client_error != 0 &&
            socket_disconnected(con->client.watcher.fd);

    /* Stop splice watchers */
    ev_io_stop(loop, &con->client.watcher);
    ev_io_stop(loop, &con->server.watcher);

    if (server_gone && !client_gone) {
        splice_server_failed(con, loop, server_error);
        return;
    }
    /* Otherwise a backend error tells the client its answer was cut */
    if (server_error != 0 && !client_gone)
        con->reset_client = 1;

    /* Close the connection: after a splice ends there is no attempt to
     * fall back to user-space forwarding, both directions are finished. */
    close_connection(con, loop);

    TAILQ_REMOVE(&connections, con, entries);
    connection_account_remove();
    conn_count_decrement(&con->peer_addr, CONN_COUNT_TCP);

    if (con->listener->access_log)
        log_connection(con);

    free_connection(con);
    maybe_stop_buffer_shrink_timer(loop);
}
#endif
