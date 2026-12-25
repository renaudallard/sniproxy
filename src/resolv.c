/*
 * Copyright (c) 2014, Dustin Lundquist <dustin@null-ptr.net>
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
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <limits.h>
#include <sys/wait.h>
#include <ev.h>
#include <ctype.h>
#include <time.h>
#include <sys/time.h>
#include <strings.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <poll.h>
#include <sys/uio.h>
#include <sys/queue.h>
#include <ares.h>
#include <ares_dns.h>
#ifdef HAVE_BSD_STDLIB_H
#include <bsd/stdlib.h>
#endif
#ifdef HAVE_BSD_STRING_H
#include <bsd/string.h>
#endif
#ifdef HAVE_BSD_UNISTD_H
#include <bsd/unistd.h>
#endif
#include "util.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
#include "tests/include/resolver_fuzz.h"
#endif
#if !(defined(HAVE_ARC4RANDOM) || defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__APPLE__) || defined(__linux__))
#error "arc4random() is required (available on OpenBSD, FreeBSD, NetBSD, macOS, and modern Linux)."
#endif

#ifdef __linux__
#include <sys/prctl.h>
#endif
#include "resolv.h"
#include "address.h"
#include "logger.h"
#include "fd_util.h"
#include "ipc_crypto.h"
#include "seccomp_filter.h"
#include "capsicum.h"
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
#include <sys/capsicum.h>
#endif

/*
 * Implement DNS resolution interface using a dedicated resolver child process
 */

/* Helper macro for debug logging - only logs if resolver debug is enabled */
#define debug_log(...) do { if (get_resolver_debug()) notice(__VA_ARGS__); } while (0)

#define RESOLVER_CMD_QUERY      1u
#define RESOLVER_CMD_RESULT     3u
#define RESOLVER_CMD_SHUTDOWN   4u
/* The answer to a query whose lookup of the other address family still
 * runs, and the end of that lookup */
#define RESOLVER_CMD_EARLY_RESULT 6u
#define RESOLVER_CMD_DONE      7u
/* A message of the child for the error log, its priority as the id */
#define RESOLVER_CMD_LOG       8u

#define RESOLVER_MAX_HOSTNAME_LEN    1023
#define RESOLVER_IPC_MAX_PAYLOAD     4096
#define RESOLVER_IPC_FRAMES_PER_READ      64
/* Frames of the child that do nothing tolerated in a second: answers to
 * no query, forged or malformed frames, messages over the log cap. A
 * genuine child sends a few at most, answers to queries given up long
 * ago; one sending more is taken for compromised and replaced, as a child
 * forked anew from the main process is not. */
#define RESOLVER_USELESS_FRAMES_PER_SECOND 1000
#define RESOLVER_IPC_MAX_FRAME        (sizeof(struct resolver_ipc_header) + \
        RESOLVER_IPC_MAX_PAYLOAD + IPC_CRYPTO_OVERHEAD)
#define RESOLVER_MAX_ADDR_LEN        ((size_t)sizeof(struct sockaddr_storage))
#define RESOLVER_MAX_DNS_RESPONSES   64

struct resolver_ipc_header {
    uint32_t type;
    uint32_t id;
    uint32_t payload_len;
};

struct ResolverPending;

struct ResolvQuery {
    struct ResolverPending *pending;
    void (*client_cb)(struct Address *, void *);
    void (*client_free_cb)(void *);
    void *client_cb_data;
    struct ResolvQuery *next_client;
};

struct ResolverPending {
    uint32_t id;
    int resolv_mode;
    uint32_t affinity_seed;
    char *hostname;
    size_t hostname_len;
    uint32_t host_hash;
    struct ResolvQuery *clients;
    struct ResolverPending *next_id;
    struct ResolverPending *next_host;
    struct ResolverPending *next_unsent;
    int unsent;             /* waiting for room on the IPC socket */
    /* Times on resolver_clock() */
    ev_tstamp asked;        /* when the first client asked */
    ev_tstamp answered;     /* when answered early, see resolver_answered */
};

enum dot_min_tls_version {
    DOT_TLS_VERSION_1_2 = 0,  /* Default: TLS 1.2 minimum */
    DOT_TLS_VERSION_1_3 = 1,  /* TLS 1.3 minimum */
};

/* Addresses kept for a DoT server given by hostname */
#define RESOLVER_DOT_MAX_ADDRESSES 4

struct ResolverDotServer {
    struct sockaddr_storage addr[RESOLVER_DOT_MAX_ADDRESSES];
    socklen_t addr_len[RESOLVER_DOT_MAX_ADDRESSES];
    size_t addr_count;
    char *sni_hostname;
    int verify_certificate;
    enum dot_min_tls_version min_tls_version;
    /* Set for a server given by hostname until its address is known */
    char *lookup_hostname;
    uint16_t lookup_port;
};

/* ares_dns_parse() came with c-ares 1.22 */
#if ARES_VERSION >= 0x011600
#define RESOLVER_DOT_CHECK_ANSWERS
#endif

struct ResolverChildDotSocket {
    ares_socket_t fd;
    struct ResolverDotServer *server;
    SSL *ssl;
    int handshake_complete;
    int forcing_events;
    int base_events;
    int handshake_events;
    int failed;
    ev_tstamp waiting;      /* since when nothing came back, or 0 */
#ifdef RESOLVER_DOT_CHECK_ANSWERS
    uint8_t *in;            /* read, and not yet passed to c-ares */
    size_t in_len;
    size_t in_checked;      /* of which whole answers found good */
#endif
    struct ResolverChildDotSocket *next;
};
#ifdef RESOLVER_DOT_CHECK_ANSWERS
/* The start of an answer, and what one more TLS record can add to it */
#define RESOLVER_DOT_IN_SIZE (2 + 65535 + 16384)
#endif
/* A DNS-over-TLS connection that waits this long is given up */
#define RESOLVER_DOT_SILENT_TIMEOUT 5.0

#define RESOLVER_IPC_CHANNEL_ID 0x52535652u

static int resolver_sock = -1;
static pid_t resolver_pid = -1;
/* Flags for the sends on the IPC socket. FreeBSD ends a SEQPACKET record
 * only at MSG_EOR, and returns records sent without it in one read. */
static int resolver_send_flags = 0;
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
/* Set once the startup has limited the rights on the IPC socket, so the
 * socket of a restarted resolver gets the same limits. */
static int resolver_rights_limited = 0;
#endif
static struct ipc_crypto_state resolver_ipc_crypto;
static uint32_t resolver_next_query_prng(void);
#define RESOLVER_QUERY_BUCKETS 1024u
#define RESOLVER_HOST_BUCKETS 2048u
static struct ResolverPending *resolver_queries[RESOLVER_QUERY_BUCKETS];
static struct ResolverPending *resolver_hosts[RESOLVER_HOST_BUCKETS];
static uint32_t resolver_bucket_salt;
static inline size_t resolver_query_bucket_index(uint32_t id) {
    uint32_t mixed = id ^ resolver_bucket_salt;
    mixed ^= mixed >> 16;
    return mixed & (RESOLVER_QUERY_BUCKETS - 1u);
}
static inline size_t resolver_host_bucket_index(uint32_t hash) {
    return hash & (RESOLVER_HOST_BUCKETS - 1u);
}

static uint32_t
resolver_hostname_hash(const char *hostname, size_t len, int mode) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint8_t)hostname[i];
        hash *= 16777619u;
    }
    hash ^= (uint32_t)mode;
    hash *= 16777619u;
    return hash ? hash : 0x9e3779b1u;
}

static struct ResolverPending *
resolver_find_pending_host(const char *hostname, size_t len, int mode, uint32_t hash,
        uint32_t affinity_seed) {
    size_t bucket = resolver_host_bucket_index(hash);
    struct ResolverPending *iter = resolver_hosts[bucket];
    while (iter != NULL) {
        /* Only coalesce queries that resolve to the same backend. With
         * backend_affinity the chosen address depends on affinity_seed, so a
         * pending may only absorb a client carrying the same seed; otherwise
         * the coalesced clients would all be pinned to the first client's
         * backend. seed 0 (no affinity) groups together as before. */
        if (iter->resolv_mode == mode && iter->host_hash == hash &&
                iter->affinity_seed == affinity_seed &&
                iter->hostname_len == len &&
                memcmp(iter->hostname, hostname, len) == 0)
            return iter;
        iter = iter->next_host;
    }
    return NULL;
}
static uint32_t
resolver_next_query_prng(void) {
    /* arc4random() delivers cryptographically secure random numbers. */
    return arc4random();
}

/* Resolver Concurrency Design
 * ===========================
 * The resolver uses three independent mutexes to coordinate concurrent DNS
 * queries and resolver restarts.  These locks are generally not nested.
 *
 * Lock ordering (to prevent deadlock):
 *   resolver_pending_lock -> resolver_queries_lock
 *
 * This nesting occurs in resolv_shutdown() which holds resolver_pending_lock
 * while calling resolver_detach_pending_queries() (acquires queries_lock).
 * No code path acquires these locks in the reverse order.
 *
 * 1. resolver_queries_lock
 *    Protects: resolver_queries[] and resolver_hosts[] hash tables
 *    Scope: Query lookup, attachment, detachment
 *    Critical sections: Can be held during allocations and network I/O
 *                      (resolver_emit_query to make attach+send atomic)
 *
 * 2. resolver_restart_lock
 *    Protects: resolver_restart_in_progress flag
 *    Scope: Restart coordination and serialization
 *    Critical sections: Very short, just flag checks/updates
 *
 * 3. resolver_pending_lock
 *    Protects: resolver_pending_restart_list
 *    Scope: Queries captured during restart for resubmission
 *    Critical sections: Medium, list transfers during restart
 *
 * Key Invariant: resolver_attach_query() + resolver_emit_query() is atomic
 * under resolver_queries_lock to prevent restart from capturing queries
 * before they're sent to the child process.
 */

static pthread_mutex_t resolver_queries_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ev_io resolver_ipc_watcher;
/* Queries not sent yet because the IPC socket was full, oldest first.
 * Protected by resolver_queries_lock. */
static struct ResolverPending *resolver_unsent_head = NULL;
static struct ResolverPending **resolver_unsent_tail = &resolver_unsent_head;
static struct ev_io resolver_write_watcher;
/* Some systems, macOS 15 among them, report a full AF_UNIX datagram
 * socket as writable, so a write watcher that sends nothing gives way
 * to a timer rather than spin. */
#define RESOLVER_SEND_RETRY_DELAY 0.01
static struct ev_timer resolver_send_retry_timer;
static int default_resolv_mode = RESOLV_MODE_IPV4_ONLY;
static struct ev_loop *resolver_loop_ref = NULL;
static char **resolver_saved_nameservers = NULL;
static char **resolver_saved_search = NULL;
static int resolver_saved_dnssec_mode = DEFAULT_DNSSEC_VALIDATION_MODE;
static unsigned int resolver_saved_cache_ttl;
static int resolver_saved_mode = RESOLV_MODE_IPV4_ONLY;
/* resolv.conf as it was when the resolver process, which reads it only
 * then, was started */
static struct stat resolver_saved_conf;

/* Frames of the resolver that did nothing, and the second they came in */
static ev_tstamp useless_second;
static unsigned int useless_frames;

static int resolver_restart_in_progress = 0;
static pthread_mutex_t resolver_restart_lock = PTHREAD_MUTEX_INITIALIZER;
/* Delay before retrying a restart that was throttled or that failed. The
 * retry runs from the event loop so a crash-looping or unstartable child
 * never blocks the proxy and never leaves the resolver permanently down.
 * The delay doubles at each retry, up to the maximum, while the children
 * keep dying, and is back to the first one after a child lived. */
#define RESOLVER_RESTART_RETRY_DELAY 1.0
#define RESOLVER_RESTART_MAX_DELAY 30.0
static ev_tstamp resolver_restart_delay = RESOLVER_RESTART_RETRY_DELAY;
/* How long the child waits for room on the IPC socket before giving up on
 * a result frame: at most TIMEOUT without progress and TOTAL in all. It
 * pauses PAUSE when the socket polled writable yet still refused it. */
#define RESOLVER_CHILD_SEND_TIMEOUT_MS 1000
#define RESOLVER_CHILD_SEND_TOTAL_MS 5000
#define RESOLVER_CHILD_SEND_PAUSE_MS 10
static struct ev_timer resolver_restart_timer;
static int resolver_restart_timer_active = 0;
/* A query no client waits for any more is kept until the child answers
 * it, so that it still counts against the DNS limits. One whose answer
 * never comes, because the child could not deliver it, is given up this
 * long after it was asked, past the time c-ares takes to give up on three
 * dead servers: new clients would join it, and keep their DNS limits
 * taken, for as long as the hostname is asked for. With the checks this
 * often, its waiting clients get their error before the 60 second idle
 * timeout of their connections. */
#define RESOLVER_ANSWER_TIMEOUT 50.0
#define RESOLVER_OVERDUE_CHECK 5.0
/* A query answered on its first address family only, whose lookup is never
 * reported done, is dropped this long after that answer */
#define RESOLVER_ANSWERED_TIMEOUT 60.0
static struct ev_timer resolver_overdue_timer;
static int resolver_overdue_timer_active = 0;
/* When the child last sent something, or was started */
static ev_tstamp resolver_heard = 0.0;
/* Queries answered while the child still looks up their other address
 * family, linked by next_host: kept until it reports the lookup done, so
 * that they still count against the DNS limits */
static struct ResolverPending *resolver_answered = NULL;
static struct ResolverPending *resolver_pending_restart_list = NULL;
static pthread_mutex_t resolver_pending_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ResolverDotServer *child_dot_servers = NULL;
static size_t child_dot_server_count = 0;
static size_t child_dot_server_capacity = 0;
static SSL_CTX *child_dot_ssl_ctx = NULL;
static struct ResolverChildDotSocket *child_dot_socket_list = NULL;
/* Nameserver list waiting for the DoT server names to be looked up */
static char **child_pending_nameservers = NULL;
static size_t child_dot_lookups_pending = 0;

static const char *resolver_cafile_fallbacks[] = {
    "/etc/ssl/cert.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-certificates.crt",
    NULL
};

static const char *resolver_cadir_fallbacks[] = {
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    NULL
};


/* Parent-side helpers */
static int resolver_send_message(uint32_t type, uint32_t id,
        const void *payload, size_t payload_len);
static void resolver_ipc_cb(struct ev_loop *loop, struct ev_io *w, int revents);
static int resolver_process_datagram(const uint8_t *buffer, ssize_t len);
static int resolver_handle_result(uint32_t id, const uint8_t *payload, size_t payload_len);
static int resolver_handle_early_result(uint32_t, const uint8_t *, size_t);
static int resolver_handle_done(uint32_t);
static int resolver_handle_log(uint32_t, const uint8_t *, size_t);
static int resolver_frame_useless(struct ev_loop *);
static int resolver_child_forward_log(int, const char *, size_t);
static int resolver_emit_query(struct ResolverPending *pending);
static int resolver_submit_query(struct ResolverPending *pending);
static void resolver_send_unsent(void);
static void resolver_attach_query(struct ResolverPending *pending);
static struct ResolverPending *resolver_take_query(uint32_t id);
static int resolver_query_id_in_use(uint32_t id);
static void resolver_remove_pending(struct ResolverPending *pending);
static struct ResolverPending *resolver_detach_pending_queries(void);
static void resolver_cleanup_pending_queries(void);
static void resolver_free_pending_list(struct ResolverPending *list, int notify_clients);
static int resolver_pending_wanted(const struct ResolverPending *pending);
static void resolver_watch_overdue(void);
static ev_tstamp resolver_clock(void);
static int resolver_restart(int);
static void resolver_stat_conf(struct stat *);
static void resolver_cancel_scheduled_restart(void);
static void resolver_resubmit_pending_queries(void);
static void resolver_fail_pending_restart_list(void);

/* Child-side declarations */
struct ResolverChildQuery;

static void resolver_child_main(int sockfd, char **nameservers,
        char **search_domains, int default_mode, int dnssec_mode,
        unsigned int cache_ttl) __attribute__((noreturn));
static void resolver_child_setup_dns(struct ev_loop *loop, char **nameservers,
        char **search_domains, int default_mode, int dnssec_mode,
        unsigned int cache_ttl);
static void resolver_child_shutdown_dns(struct ev_loop *loop);
static void resolver_child_ipc_cb(struct ev_loop *loop, struct ev_io *w, int revents);
static void resolver_child_submit_query(uint32_t id, int mode,
        uint32_t affinity_seed, const char *hostname, size_t hostname_len);
static void resolver_child_send_result(uint32_t id, const struct Address *address, int status);
static void resolver_child_send_answer(uint32_t, uint32_t,
        const struct Address *, int);
static int resolver_child_send(uint32_t, uint32_t, const uint8_t *, size_t);
static void resolver_child_cancel_all(void);
static void resolver_child_remove_query(struct ResolverChildQuery *query);
static void resolver_child_free_query(struct ResolverChildQuery *query);
static void resolver_child_dns_timeout_cb(struct ev_loop *loop, struct ev_timer *w, int revents);
static void resolver_child_deferred_free_cb(struct ev_loop *loop, struct ev_timer *w, int revents);
static void resolver_child_dot_apply_cb(struct ev_loop *loop, struct ev_timer *w, int revents);
static void resolver_child_use_dot_socket_functions(void);
static void resolver_child_schedule_timeout(struct ev_loop *loop);
static void resolver_child_dot_drop_silent(void);
static void resolver_child_cares_io_cb(struct ev_loop *loop, struct ev_io *w, int revents);
static void resolver_child_process_fd(ares_socket_t read_fd, ares_socket_t write_fd);
static void resolver_child_sock_state_cb(void *data, ares_socket_t socket_fd, int readable, int writable);
static void resolver_child_watch_fd(struct ev_loop *loop, ares_socket_t fd, int events);
static void resolver_child_process_callback(struct ResolverChildQuery *query,
        int family);
static void resolver_child_maybe_process_callback(struct ResolverChildQuery *query);
static int resolver_child_address_family(const struct Address *);
static int resolver_child_compare_addresses(const void *, const void *);
static void resolver_child_dns_query_v4_cb(void *arg, int status, int timeouts, struct ares_addrinfo *result);
static void resolver_child_dns_query_v6_cb(void *arg, int status, int timeouts, struct ares_addrinfo *result);
static void resolver_child_handle_addrinfo(struct ResolverChildQuery *query, int status, struct ares_addrinfo *result, int family);
static void resolver_child_maybe_free_query(struct ResolverChildQuery *query);
static char *resolver_child_nameservers_csv(char **nameservers);
static int resolver_child_process_nameservers(char **nameservers, char ***processed_out);
static void resolver_child_exit(int status) __attribute__((noreturn));
static void resolver_child_free_processed_nameservers(char **list);
static int resolver_child_apply_nameservers(char **processed);
static size_t resolver_child_start_dot_bootstrap(struct ev_loop *loop);
static void resolver_child_dot_lookup_cb(void *arg, int status, int timeouts,
        struct ares_addrinfo *result);
static void resolver_child_free_dot_servers(void);
static int resolver_child_handle_dot_server(const char *target, char **converted);
static struct ResolverDotServer *resolver_child_find_dot_server_sa(const struct sockaddr *addr, ares_socklen_t addrlen);
static int resolver_child_sockaddr_equal(const struct sockaddr *a, ares_socklen_t alen,
        const struct sockaddr *b, ares_socklen_t blen);
static int resolver_child_init_dot_ssl_ctx(void);
static void resolver_child_free_dot_ssl_ctx(void);
static struct ResolverChildDotSocket *resolver_child_dot_socket_get(ares_socket_t fd);
static void resolver_child_dot_socket_detach(ares_socket_t fd);
static int resolver_child_dot_socket_attach(ares_socket_t fd, struct ResolverDotServer *server);
static int resolver_child_dot_ensure_handshake(struct ResolverChildDotSocket *sock);
static ares_socket_t resolver_child_dot_asocket(int domain, int type, int protocol, void *user_data);
static int resolver_child_dot_aclose(ares_socket_t fd, void *user_data);
static int resolver_child_dot_aconnect(ares_socket_t fd, const struct sockaddr *address, ares_socklen_t addrlen, void *user_data);
static ares_ssize_t resolver_child_dot_arecvfrom(ares_socket_t fd, void *buffer, size_t len, int flags,
        struct sockaddr *addr, ares_socklen_t *addrlen, void *user_data);
static ares_ssize_t resolver_child_dot_asendv(ares_socket_t fd, const struct iovec *iov, int iovcnt, void *user_data);
static const struct ares_socket_functions resolver_child_dot_socket_functions;

static int child_default_resolv_mode = RESOLV_MODE_IPV4_ONLY;
static int child_sock = -1;
static struct ev_loop *child_loop = NULL;
static struct ResolverChildQuery *child_queries = NULL;
static ares_channel child_channel = NULL;
/* For a name sent with a final dot, such as one a client asked a '*'
 * entry for: looked up as it is, never with the search domains */
static ares_channel child_channel_as_is = NULL;
static int child_shutting_down = 0;
static struct ev_io child_ipc_watcher;
static struct ev_timer child_dns_timeout_watcher;
static struct ev_timer child_deferred_free_timer;
static struct ev_timer child_dot_apply_timer;
static struct ResolverChildQuery *child_queries_to_free = NULL;
/* One per socket c-ares asked to watch, with no fixed limit: c-ares 1.34.6
 * opens a new UDP socket for each query sent to a server that has failed. */
struct resolver_child_cares_io {
    struct ev_io watcher;
    ares_socket_t fd;
    int events;
    SLIST_ENTRY(resolver_child_cares_io) entries;
};
static SLIST_HEAD(, resolver_child_cares_io) child_dns_watchers =
    SLIST_HEAD_INITIALIZER(child_dns_watchers);

struct ResolverChildQuery {
    uint32_t id;
    int resolv_mode;
    uint32_t affinity_seed;
    size_t response_count;
    struct Address **responses;
    size_t ipv4_response_count;
    size_t ipv6_response_count;
    int callback_completed;
    int cancelled;
    int pending_v4;
    int pending_v6;
    int marked_for_free;  /* Prevents duplicate marking for deferred free */
    int answered_early;   /* Answered while a family was still looked up */
    char *hostname;
    struct Address *best_address;
    struct ResolverChildQuery *next;
};

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
struct ResolverChildQuery *
resolver_fuzz_query_create(void) {
    return calloc(1, sizeof(struct ResolverChildQuery));
}

void
resolver_fuzz_query_set_id(struct ResolverChildQuery *query, uint32_t id) {
    if (query == NULL)
        return;
    query->id = id;
}

void
resolver_fuzz_query_configure(struct ResolverChildQuery *query,
        int cancelled, int pending_v4, int pending_v6, int callback_completed) {
    if (query == NULL)
        return;

    query->cancelled = cancelled ? 1 : 0;
    query->pending_v4 = pending_v4;
    query->pending_v6 = pending_v6;
    query->callback_completed = callback_completed ? 1 : 0;
}

void
resolver_fuzz_query_reset(struct ResolverChildQuery *query) {
    if (query == NULL)
        return;

    if (query->responses != NULL) {
        for (size_t i = 0; i < query->response_count; i++) {
            free(query->responses[i]);
        }
        free(query->responses);
    }

    query->responses = NULL;
    query->response_count = 0;
    query->ipv4_response_count = 0;
    query->ipv6_response_count = 0;
    query->best_address = NULL;
}

void
resolver_fuzz_query_free(struct ResolverChildQuery *query) {
    if (query == NULL)
        return;

    resolver_fuzz_query_reset(query);
    if (query->hostname != NULL) {
        free(query->hostname);
        query->hostname = NULL;
    }
    free(query);
}

size_t
resolver_fuzz_query_response_count(const struct ResolverChildQuery *query) {
    return query != NULL ? query->response_count : 0;
}

void
resolver_fuzz_handle_addrinfo(struct ResolverChildQuery *query,
        int status, struct ares_addrinfo *result, int family) {
    resolver_child_handle_addrinfo(query, status, result, family);
}
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

static void
resolver_stat_conf(struct stat *st) {
    memset(st, 0, sizeof(*st));
    if (stat("/etc/resolv.conf", st) < 0)
        memset(st, 0, sizeof(*st));
}

int
resolv_init(struct ev_loop *loop, char **nameservers, char **search, int mode,
        int dnssec_mode, unsigned int cache_ttl) {
    int sockets[2];
    /* Use SOCK_SEQPACKET for message boundaries with reliable delivery.
     * Falls back to SOCK_DGRAM if SEQPACKET is not available. */
#ifdef SOCK_SEQPACKET
    int socket_type = SOCK_SEQPACKET;
    resolver_send_flags = MSG_EOR;
#else
    int socket_type = SOCK_DGRAM;
    notice("SOCK_SEQPACKET not available, using SOCK_DGRAM for resolver IPC");
#endif

    resolver_loop_ref = loop;
    useless_frames = 0;
    /* Fresh per-instance key salt before the parent derives keys and forks, so
     * the parent and child match and a restarted resolver never reuses the
     * previous instance's (key, nonce) stream. */
    if (ipc_crypto_prepare_channel(RESOLVER_IPC_CHANNEL_ID) < 0) {
        err("Failed to prepare resolver IPC channel salt");
        return -1;
    }
    if (ipc_crypto_channel_init(&resolver_ipc_crypto, RESOLVER_IPC_CHANNEL_ID,
                IPC_CRYPTO_ROLE_PARENT) < 0) {
        err("Failed to initialize resolver IPC crypto");
        return -1;
    }
    resolver_saved_nameservers = nameservers;
    resolver_saved_search = search;
    resolver_saved_mode = mode;
    resolver_saved_dnssec_mode = dnssec_mode;
    resolver_saved_cache_ttl = cache_ttl;
    resolver_stat_conf(&resolver_saved_conf);

    if (resolver_bucket_salt == 0) {
        resolver_bucket_salt = arc4random();
        if (resolver_bucket_salt == 0)
            resolver_bucket_salt = 0x6d2535a1;
    }

#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif
#ifdef SOCK_NONBLOCK
    socket_type |= SOCK_NONBLOCK;
#endif

    if (socketpair(AF_UNIX, socket_type, 0, sockets) < 0) {
#ifdef SOCK_SEQPACKET
        /* SEQPACKET might not be supported, try DGRAM as fallback */
        if (errno == EPROTONOSUPPORT || errno == EPROTOTYPE) {
            notice("SOCK_SEQPACKET not supported, falling back to SOCK_DGRAM for resolver IPC");
            socket_type = SOCK_DGRAM;
            resolver_send_flags = 0;
#ifdef SOCK_CLOEXEC
            socket_type |= SOCK_CLOEXEC;
#endif
#ifdef SOCK_NONBLOCK
            socket_type |= SOCK_NONBLOCK;
#endif
            if (socketpair(AF_UNIX, socket_type, 0, sockets) < 0) {
                err("resolver socketpair failed: %s", strerror(errno));
                goto fail_crypto;
            }
        } else
#endif
        {
            err("resolver socketpair failed: %s", strerror(errno));
            goto fail_crypto;
        }
    }

#ifndef SOCK_CLOEXEC
    if (set_cloexec(sockets[0]) < 0 || set_cloexec(sockets[1]) < 0) {
        err("Failed to set close-on-exec on resolver socket: %s",
                strerror(errno));
        close(sockets[0]);
        close(sockets[1]);
        goto fail_crypto;
    }
#endif

#ifndef SOCK_NONBLOCK
    int flags = fcntl(sockets[0], F_GETFL, 0);
    if (flags < 0 || fcntl(sockets[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        err("fcntl O_NONBLOCK on resolver socket failed: %s", strerror(errno));
        close(sockets[0]);
        close(sockets[1]);
        goto fail_crypto;
    }
    flags = fcntl(sockets[1], F_GETFL, 0);
    if (flags < 0 || fcntl(sockets[1], F_SETFL, flags | O_NONBLOCK) < 0) {
        err("fcntl O_NONBLOCK on resolver socket failed: %s", strerror(errno));
        close(sockets[0]);
        close(sockets[1]);
        goto fail_crypto;
    }
#endif

    pid_t pid = fork();
    if (pid < 0) {
        err("resolver fork failed: %s", strerror(errno));
        close(sockets[0]);
        close(sockets[1]);
        goto fail_crypto;
    } else if (pid == 0) {
        close(sockets[0]);
        /* Close the inherited descriptors first and only then detach the
         * parent's logging state: the detach opens this child's own
         * syslog connection, which has to survive the cleanup, and it
         * must run before anything logs, or a failed IPC send would
         * SIGKILL the parent's logger child. */
        int child_fd = fd_child_setup(sockets[1]);
        int setup_errno = errno;
        logger_post_fork_child_disinherit();
        if (child_fd < 0) {
            err("resolver child: failed to set up IPC socket: %s",
                    strerror(setup_errno));
            resolver_child_exit(EXIT_FAILURE);
        }
        resolver_child_main(child_fd, nameservers, search, mode,
                dnssec_mode, cache_ttl);
    }

    close(sockets[1]);

    resolver_sock = sockets[0];
    resolver_pid = pid;
    resolver_heard = resolver_clock();
    default_resolv_mode = mode;
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    if (resolver_rights_limited)
        resolv_parent_capsicum_limit_rights();
#endif

    ev_io_init(&resolver_ipc_watcher, resolver_ipc_cb, resolver_sock, EV_READ);
    ev_io_start(loop, &resolver_ipc_watcher);

    return resolver_sock;

fail_crypto:
    ipc_crypto_state_clear(&resolver_ipc_crypto);
    return -1;
}

void
resolv_parent_capsicum_limit_rights(void) {
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    resolver_rights_limited = 1;
    if (resolver_sock < 0)
        return;
    cap_rights_t rights;
    cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_SEND, CAP_RECV,
            CAP_EVENT);
    if (cap_rights_limit(resolver_sock, &rights) < 0 && errno != ENOSYS)
        warn("resolver: parent cap_rights_limit failed: %s", strerror(errno));
#endif
}

void
resolv_shutdown(struct ev_loop *loop) {
    resolver_cancel_scheduled_restart();
    if (resolver_overdue_timer_active) {
        ev_timer_stop(loop, &resolver_overdue_timer);
        resolver_overdue_timer_active = 0;
    }
    /* Unconditionally: the socket may already be closed */
    ev_io_stop(loop, &resolver_write_watcher);
    ev_timer_stop(loop, &resolver_send_retry_timer);

    pthread_mutex_lock(&resolver_restart_lock);
    int restarting = resolver_restart_in_progress;
    pthread_mutex_unlock(&resolver_restart_lock);

    if (resolver_sock >= 0) {
        ev_io_stop(loop, &resolver_ipc_watcher);
        /* Only send SHUTDOWN if not restarting (socket may be dead during restart) */
        if (!restarting) {
            resolver_send_message(RESOLVER_CMD_SHUTDOWN, 0, NULL, 0);
        }
        close(resolver_sock);
        resolver_sock = -1;
    }

    if (resolver_pid > 0) {
        int status;
        pid_t result = waitpid(resolver_pid, &status, WNOHANG);
        if (result > 0)
            helper_report_status(resolver_pid, status);
        if (result < 0) {
            /* ECHILD means child was already reaped, not an error */
            if (errno != ECHILD)
                err("waitpid on resolver failed: %s", strerror(errno));
        } else if (result == 0) {
            /* A child that has not reached its IPC loop yet, for example
             * one still blocked resolving a dot:// nameserver hostname,
             * never sees the closed socket. Signal it so shutdown does
             * not wait out the system resolver timeout. One being
             * replaced is killed outright and reaped by the child
             * watcher: a child that closed its socket and ignores SIGTERM
             * must not keep the main loop waiting for it. */
            if (restarting) {
                kill(resolver_pid, SIGKILL);
            } else {
                kill(resolver_pid, SIGTERM);
                helper_wait_exit(resolver_pid);
            }
        }
        resolver_pid = -1;
    }

    if (restarting) {
        pthread_mutex_lock(&resolver_pending_lock);
        if (resolver_pending_restart_list != NULL)
            resolver_free_pending_list(resolver_pending_restart_list, 1);
        resolver_pending_restart_list = resolver_detach_pending_queries();
        pthread_mutex_unlock(&resolver_pending_lock);
    } else {
        resolver_cleanup_pending_queries();
    }

    ipc_crypto_state_clear(&resolver_ipc_crypto);
}

/* resolv_query() for a name to look up as it is, never with the search
 * domains appended, such as one a client asked a '*' entry for. The final
 * dot added to it tells the resolver process. */
struct ResolvQuery *
resolv_query_as_is(const char *hostname, int mode, uint32_t affinity_seed,
        void (*client_cb)(struct Address *, void *),
        void (*client_free_cb)(void *), void *client_cb_data) {
    char name[RESOLVER_MAX_HOSTNAME_LEN + 2];
    size_t len = hostname != NULL ? strlen(hostname) : 0;

    if (len == 0 || len > RESOLVER_MAX_HOSTNAME_LEN ||
            hostname[len - 1] == '.')
        return resolv_query(hostname, mode, affinity_seed, client_cb,
                client_free_cb, client_cb_data);

    memcpy(name, hostname, len);
    name[len] = '.';
    name[len + 1] = '\0';
    return resolv_query(name, mode, affinity_seed, client_cb,
            client_free_cb, client_cb_data);
}

struct ResolvQuery *
resolv_query(const char *hostname, int mode, uint32_t affinity_seed,
        void (*client_cb)(struct Address *, void *),
        void (*client_free_cb)(void *), void *client_cb_data) {
    if (resolver_sock < 0 || hostname == NULL) {
        if (client_cb != NULL)
            client_cb(NULL, client_cb_data);
        if (client_free_cb != NULL)
            client_free_cb(client_cb_data);
        return NULL;
    }

    size_t hostname_len = strlen(hostname);
    if (hostname_len == 0 || hostname_len > RESOLVER_MAX_HOSTNAME_LEN) {
        if (client_cb != NULL)
            client_cb(NULL, client_cb_data);
        if (client_free_cb != NULL)
            client_free_cb(client_cb_data);
        return NULL;
    }

    struct ResolvQuery *handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        err("Failed to allocate memory for DNS query callback data.");
        if (client_cb != NULL)
            client_cb(NULL, client_cb_data);
        if (client_free_cb != NULL)
            client_free_cb(client_cb_data);
        return NULL;
    }

    handle->client_cb = client_cb;
    handle->client_free_cb = client_free_cb;
    handle->client_cb_data = client_cb_data;
    handle->next_client = NULL;

    int requested_mode = mode != RESOLV_MODE_DEFAULT ? mode : default_resolv_mode;
    uint32_t host_hash = resolver_hostname_hash(hostname, hostname_len, requested_mode);

    pthread_mutex_lock(&resolver_queries_lock);
    struct ResolverPending *pending = resolver_find_pending_host(hostname, hostname_len,
            requested_mode, host_hash, affinity_seed);
    if (pending != NULL) {
        handle->pending = pending;
        handle->next_client = pending->clients;
        pending->clients = handle;
        pthread_mutex_unlock(&resolver_queries_lock);
        return handle;
    }
    pthread_mutex_unlock(&resolver_queries_lock);

    struct ResolverPending *new_pending = calloc(1, sizeof(*new_pending));
    if (new_pending == NULL) {
        err("Failed to allocate resolver pending entry");
        free(handle);
        if (client_cb != NULL)
            client_cb(NULL, client_cb_data);
        if (client_free_cb != NULL)
            client_free_cb(client_cb_data);
        return NULL;
    }

    new_pending->hostname = malloc(hostname_len + 1);
    if (new_pending->hostname == NULL) {
        free(new_pending);
        free(handle);
        err("malloc failed while queuing DNS query");
        if (client_cb != NULL)
            client_cb(NULL, client_cb_data);
        if (client_free_cb != NULL)
            client_free_cb(client_cb_data);
        return NULL;
    }
    memcpy(new_pending->hostname, hostname, hostname_len);
    new_pending->hostname[hostname_len] = '\0';

    new_pending->hostname_len = hostname_len;
    new_pending->resolv_mode = requested_mode;
    new_pending->affinity_seed = affinity_seed;
    new_pending->host_hash = host_hash;
    new_pending->asked = resolver_clock();
    /* id is assigned under resolver_queries_lock below, where uniqueness
     * among in-flight queries can be guaranteed. */

    handle->pending = new_pending;
    handle->next_client = NULL;
    new_pending->clients = handle;

    pthread_mutex_lock(&resolver_queries_lock);
    struct ResolverPending *race = resolver_find_pending_host(hostname, hostname_len,
            requested_mode, host_hash, affinity_seed);
    if (race != NULL) {
        free(new_pending->hostname);
        free(new_pending);
        handle->pending = race;
        handle->next_client = race->clients;
        race->clients = handle;
        pthread_mutex_unlock(&resolver_queries_lock);
        return handle;
    }

    /* Assign a query id unique among in-flight queries so an incoming RESULT
     * is never mis-routed to a different pending (resolver_take_query matches
     * on id alone). Done under resolver_queries_lock. 64 retries makes a
     * residual collision astronomically unlikely at any concurrency. */
    new_pending->id = resolver_next_query_prng();
    for (int tries = 0;
            (new_pending->id == 0 || resolver_query_id_in_use(new_pending->id))
                && tries < 64;
            tries++)
        new_pending->id = resolver_next_query_prng();

    resolver_attach_query(new_pending);
    /* Hold lock during send to make attach+emit atomic.
     * This prevents a race where resolver_restart() could capture
     * a query between attach and emit, leading to the query being
     * sent on a stale socket and potentially duplicated or lost. */
    int send_result = resolver_submit_query(new_pending);
    pthread_mutex_unlock(&resolver_queries_lock);

    if (send_result < 0) {
        int needs_restart = (send_result == -2);
        pthread_mutex_lock(&resolver_queries_lock);
        resolver_remove_pending(new_pending);
        pthread_mutex_unlock(&resolver_queries_lock);
        if (needs_restart)
            resolver_restart(0);
        if (client_cb != NULL)
            client_cb(NULL, client_cb_data);
        if (client_free_cb != NULL)
            client_free_cb(client_cb_data);
        free(handle);
        free(new_pending->hostname);
        free(new_pending);
        return NULL;
    }

    return handle;
}

/* Drop the answer to a query. The lookup itself keeps running in the
 * resolver child, which has no way to stop it, so the handle is kept and
 * its free callback only runs once the child reports the lookup done:
 * callers that count lookups in flight release them there. */
void
resolv_cancel(struct ResolvQuery *handle) {
    if (handle == NULL)
        return;

    if (handle->pending == NULL) {
        if (handle->client_free_cb != NULL)
            handle->client_free_cb(handle->client_cb_data);
        free(handle);
        return;
    }

    pthread_mutex_lock(&resolver_queries_lock);
    handle->client_cb = NULL;
    pthread_mutex_unlock(&resolver_queries_lock);
}

/* The time on a clock that a change of the wall clock leaves alone */
static ev_tstamp
resolver_clock(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ev_tstamp)ts.tv_sec + (ev_tstamp)ts.tv_nsec * 1e-9;
}

/* Give up the queries left unanswered, or never reported done, for too
 * long, and stop checking once none is left */
static void
resolver_overdue_cb(struct ev_loop *loop, struct ev_timer *w,
        int revents __attribute__((unused))) {
    ev_tstamp now = resolver_clock();
    struct ResolverPending *expired = NULL;
    struct ResolverPending *unanswered = NULL;
    int remaining = 0;

    pthread_mutex_lock(&resolver_queries_lock);
    /* One that waits to be sent goes when its time is up as well */
    struct ResolverPending **unsent = &resolver_unsent_head;
    while (*unsent != NULL) {
        struct ResolverPending *pending = *unsent;

        if (now - pending->asked >= RESOLVER_ANSWER_TIMEOUT) {
            *unsent = pending->next_unsent;
            pending->next_unsent = NULL;
            pending->unsent = 0;
        } else {
            unsent = &pending->next_unsent;
        }
    }
    resolver_unsent_tail = unsent;
    for (size_t i = 0; i < RESOLVER_HOST_BUCKETS; i++) {
        struct ResolverPending *iter = resolver_hosts[i];

        while (iter != NULL) {
            struct ResolverPending *next = iter->next_host;

            if (now - iter->asked >= RESOLVER_ANSWER_TIMEOUT) {
                resolver_remove_pending(iter);
                iter->next_host = unanswered;
                unanswered = iter;
            } else {
                remaining = 1;
            }
            iter = next;
        }
    }
    for (struct ResolverPending **iter = &resolver_answered; *iter != NULL;) {
        struct ResolverPending *pending = *iter;

        if (now - pending->answered >= RESOLVER_ANSWERED_TIMEOUT) {
            *iter = pending->next_host;
            pending->next_host = expired;
            expired = pending;
        } else {
            remaining = 1;
            iter = &pending->next_host;
        }
    }
    pthread_mutex_unlock(&resolver_queries_lock);

    resolver_free_pending_list(expired, 0);
    for (struct ResolverPending *pending = unanswered; pending != NULL;
            pending = pending->next_host)
        warn("No answer from the resolver for %s after %.0f seconds, "
                "giving up", pending->hostname, RESOLVER_ANSWER_TIMEOUT);
    int silent = unanswered != NULL &&
            now - resolver_heard >= RESOLVER_ANSWER_TIMEOUT;
    resolver_free_pending_list(unanswered, 1);

    if (!remaining) {
        ev_timer_stop(loop, w);
        resolver_overdue_timer_active = 0;
    }
    if (silent) {
        err("resolver child said nothing for %.0f seconds; replacing it",
                RESOLVER_ANSWER_TIMEOUT);
        resolver_restart(0);
    }
}

static void
resolver_watch_overdue(void) {
    if (resolver_loop_ref == NULL || resolver_overdue_timer_active)
        return;

    ev_timer_init(&resolver_overdue_timer, resolver_overdue_cb,
            RESOLVER_OVERDUE_CHECK, RESOLVER_OVERDUE_CHECK);
    ev_timer_start(resolver_loop_ref, &resolver_overdue_timer);
    resolver_overdue_timer_active = 1;
}

static int
resolver_send_message(uint32_t type, uint32_t id, const void *payload, size_t payload_len) {
    if (resolver_sock < 0)
        return -1;

    if (payload_len > RESOLVER_IPC_MAX_PAYLOAD) {
        err("resolver payload too large: %zu", payload_len);
        return -1;
    }

    uint8_t plain[sizeof(struct resolver_ipc_header) + RESOLVER_IPC_MAX_PAYLOAD];
    struct resolver_ipc_header header;

    header.type = htonl(type);
    header.id = htonl(id);
    header.payload_len = htonl((uint32_t)payload_len);

    memcpy(plain, &header, sizeof(header));
    if (payload_len > 0 && payload != NULL)
        memcpy(plain + sizeof(header), payload, payload_len);

    uint8_t *frame = NULL;
    size_t frame_len = 0;
    if (ipc_crypto_seal(&resolver_ipc_crypto, plain, sizeof(header) + payload_len,
            &frame, &frame_len) < 0) {
        err("resolver crypto seal failed");
        return -1;
    }

    ssize_t written;

    do {
        written = send(resolver_sock, frame, frame_len, resolver_send_flags);
    } while (written < 0 && errno == EINTR);

    if (written == (ssize_t)frame_len) {
        free(frame);
        return 0;
    }

    int send_errno = errno;
    free(frame);

    if (written >= 0) {
        /* Partial write should never happen with SOCK_SEQPACKET/DGRAM. */
        send_errno = EIO;
    }

    /* The child has not caught up yet: the caller can queue the message.
     * A datagram socket reports this as ENOBUFS on macOS. The sealed frame
     * is simply dropped, the peer only requires increasing counters. */
    if (send_errno == EAGAIN || send_errno == EWOULDBLOCK ||
            send_errno == ENOBUFS)
        return 1;

    err("resolver send failed: %s", strerror(send_errno));

    /* Return -2 for connection-dead errors to signal the caller that a
     * restart is needed. Do NOT call resolver_restart() here because
     * callers may hold resolver_queries_lock, and resolver_restart() ->
     * resolv_shutdown() -> resolver_detach_pending_queries() also acquires
     * that lock, causing a deadlock. */
    if (send_errno == EDESTADDRREQ || send_errno == ENOTCONN ||
            send_errno == ECONNRESET || send_errno == EPIPE)
        return -2;
    return -1;
}

static void
resolver_ipc_cb(struct ev_loop *loop, struct ev_io *w, int revents) {
    int reset = 0;

    if (!(revents & EV_READ))
        return;

    /* A bounded batch: the watcher is level triggered, so the rest is read
     * on the next loop pass, after the other events. A child flooding the
     * socket, such as one run by an attacker sending frames that each cost
     * the rekey of a large generation gap, cannot hold the loop. */
    for (int frames = 0; frames < RESOLVER_IPC_FRAMES_PER_READ; frames++) {
        uint8_t buffer[RESOLVER_IPC_MAX_FRAME];
        ssize_t len = recv(w->fd, buffer, sizeof(buffer), 0);
        if (len < 0) {
            if (!reset && (errno == EAGAIN || errno == EWOULDBLOCK))
                break;
            if (errno == EINTR)
                continue;
            /* A child that exited with queries unread: what it sent
             * before is still queued, its last messages among it */
            if (!reset && errno == ECONNRESET) {
                reset = 1;
                continue;
            }

            int saved_errno = reset ? ECONNRESET : errno;
            err("resolver recv failed: %s", strerror(saved_errno));
            /* Trigger restart on recv failures indicating dead child */
            pthread_mutex_lock(&resolver_restart_lock);
            int restarting = resolver_restart_in_progress;
            pthread_mutex_unlock(&resolver_restart_lock);
            if (!restarting &&
                    (saved_errno == ECONNRESET || saved_errno == ENOTCONN || saved_errno == EPIPE)) {
                resolver_restart(0);
            }
            break;
        }

        if (len == 0) {
            warn("resolver socket closed by child");
            ev_io_stop(loop, w);
            if (resolver_sock >= 0) {
                close(resolver_sock);
                resolver_sock = -1;
            }
            /* Child exited unexpectedly, restart if not shutting down */
            pthread_mutex_lock(&resolver_restart_lock);
            int restarting = resolver_restart_in_progress;
            pthread_mutex_unlock(&resolver_restart_lock);
            if (!restarting) {
                resolver_restart(0);
            }
            break;
        }

        resolver_heard = resolver_clock();
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        int useful = ipc_crypto_open(&resolver_ipc_crypto, buffer,
                    (size_t)len,
                    sizeof(struct resolver_ipc_header) + RESOLVER_IPC_MAX_PAYLOAD,
                    &plain, &plain_len) == 0 &&
                resolver_process_datagram(plain, (ssize_t)plain_len);
        free(plain);

        if (!useful && resolver_frame_useless(loop)) {
            err("resolver child sent more than %d frames in a second that "
                    "answer nothing; replacing it",
                    RESOLVER_USELESS_FRAMES_PER_SECOND);
            resolver_restart(0);
            return;
        }
    }
}

/* Counts a frame of the child that did nothing, and says whether there
 * were too many of them in the last second */
static int
resolver_frame_useless(struct ev_loop *loop) {
    ev_tstamp now = ev_now(loop);

    if (now < useless_second || now - useless_second >= 1.0) {
        useless_second = now;
        useless_frames = 0;
    }

    return ++useless_frames > RESOLVER_USELESS_FRAMES_PER_SECOND;
}

static int
resolver_process_datagram(const uint8_t *buffer, ssize_t len) {
    if (len < (ssize_t)sizeof(struct resolver_ipc_header))
        return 0;

    struct resolver_ipc_header header;
    memcpy(&header, buffer, sizeof(header));

    uint32_t type = ntohl(header.type);
    uint32_t id = ntohl(header.id);
    uint32_t payload_len = ntohl(header.payload_len);

    if (payload_len > RESOLVER_IPC_MAX_PAYLOAD)
        return 0;

    if ((ssize_t)payload_len != len - (ssize_t)sizeof(header))
        return 0;

    const uint8_t *payload = buffer + sizeof(header);

    switch (type) {
        case RESOLVER_CMD_RESULT:
            return resolver_handle_result(id, payload, payload_len);
        case RESOLVER_CMD_EARLY_RESULT:
            return resolver_handle_early_result(id, payload, payload_len);
        case RESOLVER_CMD_DONE:
            return resolver_handle_done(id);
        case RESOLVER_CMD_LOG:
            return resolver_handle_log(id, payload, payload_len);
        default:
            return 0;
    }
}

/* A message the cap drops counts as useless, unless -d asked for many */
static int
resolver_handle_log(uint32_t priority, const uint8_t *payload, size_t len) {
    return log_helper_message("resolver",
            priority > LOG_DEBUG ? LOG_ERR : (int)priority, payload, len) ||
            get_resolver_debug();
}

/* The address an answer from the child carries, or NULL for a failed
 * lookup */
static struct Address *
resolver_parse_result(const uint8_t *payload, size_t payload_len) {
    int32_t status = -1;
    struct Address *address = NULL;

    if (payload_len >= sizeof(uint32_t) * 2) {
        uint32_t status_net;
        memcpy(&status_net, payload, sizeof(uint32_t));
        status = (int32_t)ntohl(status_net);

        uint32_t addr_len_net;
        memcpy(&addr_len_net, payload + sizeof(uint32_t), sizeof(uint32_t));
        uint32_t addr_len = ntohl(addr_len_net);

        if (status == 0) {
            if (addr_len == 0 || payload_len != sizeof(uint32_t) * 2 + addr_len) {
                status = -1;
            } else if (addr_len > RESOLVER_MAX_ADDR_LEN) {
                status = -1;
            } else {
                struct sockaddr_storage storage;
                memset(&storage, 0, sizeof(storage));
                memcpy(&storage, payload + sizeof(uint32_t) * 2, addr_len);
                /* A DNS answer is an IPv4 or IPv6 address, nothing else;
                 * a child that sent another family, such as a unix socket
                 * path, would have the connection made to it. */
                if (!(storage.ss_family == AF_INET &&
                            addr_len == sizeof(struct sockaddr_in)) &&
                        !(storage.ss_family == AF_INET6 &&
                            addr_len == sizeof(struct sockaddr_in6)))
                    status = -1;
                else if ((address = new_address_sa(
                                (struct sockaddr *)&storage,
                                (socklen_t)addr_len)) == NULL)
                    status = -1;
            }
        }
    }

    if (status != 0 && address != NULL) {
        free(address);
        address = NULL;
    }

    return address;
}

static int
resolver_handle_result(uint32_t id, const uint8_t *payload, size_t payload_len) {
    struct ResolverPending *pending = resolver_take_query(id);
    if (pending == NULL)
        return 0;

    /* Extract the detached clients list from temporary storage.
     * resolver_take_query() stored it in next_id to safely transfer
     * ownership of the list to us without holding the mutex. */
    struct ResolvQuery *clients = (struct ResolvQuery *)pending->next_id;
    pending->next_id = NULL;

    struct Address *address = resolver_parse_result(payload, payload_len);

    /* Process the detached clients list. This is now safe from concurrent
     * modification by resolv_cancel() because:
     * 1. The pending is no longer in the hash tables (removed by resolver_take_query)
     * 2. pending->clients was set to NULL atomically while holding the mutex
     * 3. We're iterating our private copy of the list
     * Any concurrent resolv_cancel() will find pending->clients == NULL and
     * will not attempt to modify this list. */
    struct ResolvQuery *client = clients;
    while (client != NULL) {
        struct ResolvQuery *next_client = client->next_client;
        if (client->client_cb != NULL)
            client->client_cb(address, client->client_cb_data);
        if (client->client_free_cb != NULL)
            client->client_free_cb(client->client_cb_data);
        free(client);
        client = next_client;
    }

    if (address != NULL)
        free(address);

    free(pending->hostname);
    free(pending);
    return 1;
}

/* Answer the clients of a query while the child still looks up its other
 * address family. The query and its handles are kept until the child
 * reports that lookup done, when their free callbacks release the DNS
 * limits; it is not shared with new clients, who start one of their own. */
static int
resolver_handle_early_result(uint32_t id, const uint8_t *payload,
        size_t payload_len) {
    struct ResolverPending *pending = resolver_take_query(id);
    if (pending == NULL)
        return 0;

    struct ResolvQuery *clients = (struct ResolvQuery *)pending->next_id;
    pending->next_id = NULL;

    struct Address *address = resolver_parse_result(payload, payload_len);

    for (struct ResolvQuery *client = clients; client != NULL;
            client = client->next_client) {
        void (*client_cb)(struct Address *, void *) = client->client_cb;

        client->client_cb = NULL;
        if (client_cb != NULL)
            client_cb(address, client->client_cb_data);
    }

    if (address != NULL)
        free(address);

    pthread_mutex_lock(&resolver_queries_lock);
    pending->clients = clients;
    pending->answered = resolver_clock();
    pending->next_host = resolver_answered;
    resolver_answered = pending;
    pthread_mutex_unlock(&resolver_queries_lock);

    resolver_watch_overdue();
    return 1;
}

static int
resolver_handle_done(uint32_t id) {
    struct ResolverPending *pending = NULL;

    pthread_mutex_lock(&resolver_queries_lock);
    for (struct ResolverPending **iter = &resolver_answered; *iter != NULL;
            iter = &(*iter)->next_host) {
        if ((*iter)->id == id) {
            pending = *iter;
            *iter = pending->next_host;
            pending->next_host = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&resolver_queries_lock);

    resolver_free_pending_list(pending, 0);
    return pending != NULL;
}

static int
resolver_emit_query(struct ResolverPending *pending) {
    if (pending == NULL || resolver_sock < 0)
        return -1;

    size_t hostname_len = pending->hostname_len;
    if (hostname_len == 0 || hostname_len > RESOLVER_MAX_HOSTNAME_LEN)
        return -1;

    uint8_t payload[2 * sizeof(uint32_t) + RESOLVER_MAX_HOSTNAME_LEN];
    uint32_t mode_net = htonl((uint32_t)pending->resolv_mode);
    uint32_t seed_net = htonl(pending->affinity_seed);
    memcpy(payload, &mode_net, sizeof(mode_net));
    memcpy(payload + sizeof(mode_net), &seed_net, sizeof(seed_net));
    memcpy(payload + sizeof(mode_net) + sizeof(seed_net),
            pending->hostname, hostname_len);

    return resolver_send_message(RESOLVER_CMD_QUERY, pending->id,
            payload, sizeof(mode_net) + sizeof(seed_net) + hostname_len);
}

static void
resolver_send_unsent_io_cb(struct ev_loop *loop __attribute__((unused)),
        struct ev_io *w __attribute__((unused)),
        int revents __attribute__((unused))) {
    resolver_send_unsent();
}

static void
resolver_send_unsent_timer_cb(struct ev_loop *loop __attribute__((unused)),
        struct ev_timer *w __attribute__((unused)),
        int revents __attribute__((unused))) {
    resolver_send_unsent();
}

/* Wait for room on the IPC socket: through the write watcher, or through
 * the retry timer once the watcher fired without anything getting out.
 * Caller must hold resolver_queries_lock. */
static void
resolver_wait_unsent(int use_timer) {
    if (resolver_loop_ref == NULL || resolver_sock < 0)
        return;

    if (use_timer) {
        ev_io_stop(resolver_loop_ref, &resolver_write_watcher);
        if (!ev_is_active(&resolver_send_retry_timer)) {
            ev_timer_init(&resolver_send_retry_timer,
                    resolver_send_unsent_timer_cb,
                    RESOLVER_SEND_RETRY_DELAY, 0.0);
            ev_timer_start(resolver_loop_ref, &resolver_send_retry_timer);
        }
    } else if (!ev_is_active(&resolver_write_watcher) &&
            !ev_is_active(&resolver_send_retry_timer)) {
        ev_io_init(&resolver_write_watcher, resolver_send_unsent_io_cb,
                resolver_sock, EV_WRITE);
        ev_io_start(resolver_loop_ref, &resolver_write_watcher);
    }
}

/* Send a query to the child, or queue it behind the ones still waiting
 * for room on the IPC socket. Caller must hold resolver_queries_lock. */
static int
resolver_submit_query(struct ResolverPending *pending) {
    /* A lost answer would otherwise keep the query, and the DNS limits
     * of the clients that join it, for good */
    resolver_watch_overdue();

    if (resolver_unsent_head == NULL) {
        int rc = resolver_emit_query(pending);
        if (rc <= 0)
            return rc;
    }

    pending->unsent = 1;
    pending->next_unsent = NULL;
    *resolver_unsent_tail = pending;
    resolver_unsent_tail = &pending->next_unsent;
    resolver_wait_unsent(0);
    return 0;
}

static void
resolver_send_unsent(void) {
    struct ResolverPending *failed = NULL;
    struct ResolverPending *unwanted = NULL;
    struct ResolverPending *pending;
    int sent = 0;
    int rc = 0;

    pthread_mutex_lock(&resolver_queries_lock);
    while ((pending = resolver_unsent_head) != NULL) {
        /* A query every client gave up on while it waited is dropped:
         * the child never saw it, so no answer would come to free it. */
        int wanted = resolver_pending_wanted(pending);

        rc = wanted ? resolver_emit_query(pending) : 0;
        /* Socket full again, or child gone: the restart hands every
         * pending query, the waiting ones included, to the new child. */
        if (rc > 0 || rc == -2)
            break;

        resolver_unsent_head = pending->next_unsent;
        pending->next_unsent = NULL;
        pending->unsent = 0;

        if (wanted && rc == 0) {
            sent++;
            continue;
        }
        resolver_remove_pending(pending);
        if (wanted) {
            pending->next_host = failed;
            failed = pending;
        } else {
            pending->next_host = unwanted;
            unwanted = pending;
        }
    }

    if (resolver_unsent_head == NULL) {
        resolver_unsent_tail = &resolver_unsent_head;
        if (resolver_loop_ref != NULL) {
            ev_io_stop(resolver_loop_ref, &resolver_write_watcher);
            ev_timer_stop(resolver_loop_ref, &resolver_send_retry_timer);
        }
    } else if (rc > 0) {
        resolver_wait_unsent(sent == 0);
    }
    pthread_mutex_unlock(&resolver_queries_lock);

    resolver_free_pending_list(unwanted, 0);
    resolver_free_pending_list(failed, 1);

    if (rc == -2)
        resolver_restart(0);
}


static void
resolver_attach_query(struct ResolverPending *pending) {
    if (pending == NULL)
        return;

    size_t id_bucket = resolver_query_bucket_index(pending->id);
    pending->next_id = resolver_queries[id_bucket];
    resolver_queries[id_bucket] = pending;

    size_t host_bucket = resolver_host_bucket_index(pending->host_hash);
    pending->next_host = resolver_hosts[host_bucket];
    resolver_hosts[host_bucket] = pending;
}

/* Whether a query id is already used by an in-flight pending.
 * Caller must hold resolver_queries_lock. */
static int
resolver_query_id_in_use(uint32_t id) {
    size_t bucket = resolver_query_bucket_index(id);
    for (struct ResolverPending *iter = resolver_queries[bucket];
            iter != NULL; iter = iter->next_id)
        if (iter->id == id)
            return 1;
    return 0;
}

static struct ResolverPending *
resolver_take_query(uint32_t id) {
    pthread_mutex_lock(&resolver_queries_lock);
    size_t bucket = resolver_query_bucket_index(id);
    struct ResolverPending **iter = &resolver_queries[bucket];
    while (*iter != NULL) {
        if ((*iter)->id == id) {
            struct ResolverPending *found = *iter;
            /* A query still waiting for room on the socket was never
             * seen by the child, so no answer to it can be genuine, and
             * taking it would free it while the unsent queue holds it */
            if (found->unsent)
                break;
            *iter = found->next_id;

            size_t host_bucket = resolver_host_bucket_index(found->host_hash);
            struct ResolverPending **host_iter = &resolver_hosts[host_bucket];
            while (*host_iter != NULL) {
                if (*host_iter == found) {
                    *host_iter = found->next_host;
                    break;
                }
                host_iter = &(*host_iter)->next_host;
            }

            /* Atomically detach the clients list to prevent concurrent
             * modification by resolv_cancel(). We temporarily store the
             * clients list in next_id field (which we're clearing anyway)
             * so the caller can retrieve it safely. This prevents use-after-free
             * if a client calls resolv_cancel() while we process callbacks. */
            found->next_id = (struct ResolverPending *)found->clients;
            found->next_host = NULL;
            found->clients = NULL;

            pthread_mutex_unlock(&resolver_queries_lock);
            return found;
        }
        iter = &(*iter)->next_id;
    }
    pthread_mutex_unlock(&resolver_queries_lock);
    return NULL;
}

static void
resolver_remove_pending(struct ResolverPending *pending) {
    if (pending == NULL)
        return;

    size_t bucket = resolver_query_bucket_index(pending->id);
    struct ResolverPending **iter = &resolver_queries[bucket];
    while (*iter != NULL) {
        if (*iter == pending) {
            *iter = pending->next_id;
            break;
        }
        iter = &(*iter)->next_id;
    }

    size_t host_bucket = resolver_host_bucket_index(pending->host_hash);
    iter = &resolver_hosts[host_bucket];
    while (*iter != NULL) {
        if (*iter == pending) {
            *iter = pending->next_host;
            break;
        }
        iter = &(*iter)->next_host;
    }

    pending->next_id = NULL;
    pending->next_host = NULL;
}

static struct ResolverPending *
resolver_detach_pending_queries(void) {
    pthread_mutex_lock(&resolver_queries_lock);
    struct ResolverPending *pending_list = NULL;
    for (size_t i = 0; i < RESOLVER_HOST_BUCKETS; i++) {
        struct ResolverPending *iter = resolver_hosts[i];
        resolver_hosts[i] = NULL;
        while (iter != NULL) {
            struct ResolverPending *next = iter->next_host;
            iter->next_host = pending_list;
            pending_list = iter;
            iter = next;
        }
    }
    memset(resolver_queries, 0, sizeof(resolver_queries));
    /* The child that ran their lookups is gone */
    while (resolver_answered != NULL) {
        struct ResolverPending *pending = resolver_answered;
        resolver_answered = pending->next_host;
        pending->next_host = pending_list;
        pending_list = pending;
    }
    while (resolver_unsent_head != NULL) {
        struct ResolverPending *pending = resolver_unsent_head;
        resolver_unsent_head = pending->next_unsent;
        pending->next_unsent = NULL;
        pending->unsent = 0;
    }
    resolver_unsent_tail = &resolver_unsent_head;
    pthread_mutex_unlock(&resolver_queries_lock);

    return pending_list;
}

static void
resolver_free_pending_list(struct ResolverPending *pending_list, int notify_clients) {
    while (pending_list != NULL) {
        struct ResolverPending *next_pending = pending_list->next_host;
        struct ResolvQuery *client = pending_list->clients;
        while (client != NULL) {
            struct ResolvQuery *next_client = client->next_client;
            if (notify_clients && client->client_cb != NULL)
                client->client_cb(NULL, client->client_cb_data);
            if (client->client_free_cb != NULL)
                client->client_free_cb(client->client_cb_data);
            free(client);
            client = next_client;
        }
        free(pending_list->hostname);
        free(pending_list);
        pending_list = next_pending;
    }
}

static void
resolver_cleanup_pending_queries(void) {
    struct ResolverPending *pending_list = resolver_detach_pending_queries();
    resolver_free_pending_list(pending_list, 1);
}

/* Whether a client still wants the answer to a pending query */
static int
resolver_pending_wanted(const struct ResolverPending *pending) {
    for (const struct ResolvQuery *client = pending->clients; client != NULL;
            client = client->next_client)
        if (client->client_cb != NULL)
            return 1;
    return 0;
}

static void
resolver_resubmit_pending_queries(void) {
    pthread_mutex_lock(&resolver_pending_lock);
    struct ResolverPending *pending_list = resolver_pending_restart_list;
    resolver_pending_restart_list = NULL;
    pthread_mutex_unlock(&resolver_pending_lock);

    while (pending_list != NULL) {
        struct ResolverPending *next = pending_list->next_host;
        pending_list->next_host = NULL;
        pending_list->next_id = NULL;

        /* Every client cancelled while the child was down */
        if (!resolver_pending_wanted(pending_list)) {
            resolver_free_pending_list(pending_list, 0);
            pending_list = next;
            continue;
        }

        pthread_mutex_lock(&resolver_queries_lock);
        resolver_attach_query(pending_list);
        int send_result = resolver_submit_query(pending_list);
        if (send_result < 0)
            resolver_remove_pending(pending_list);
        pthread_mutex_unlock(&resolver_queries_lock);

        if (send_result < 0)
            resolver_free_pending_list(pending_list, 1);

        pending_list = next;
    }
}

static void
resolver_fail_pending_restart_list(void) {
    pthread_mutex_lock(&resolver_pending_lock);
    if (resolver_pending_restart_list == NULL) {
        pthread_mutex_unlock(&resolver_pending_lock);
        return;
    }

    resolver_free_pending_list(resolver_pending_restart_list, 1);
    resolver_pending_restart_list = NULL;
    pthread_mutex_unlock(&resolver_pending_lock);
}


static void
resolver_restart_timer_cb(struct ev_loop *loop, struct ev_timer *w,
        int revents __attribute__((unused))) {
    ev_timer_stop(loop, w);
    resolver_restart_timer_active = 0;

    /* resolver_restart() reports the reason and schedules the next attempt
     * itself, so a failure here needs no further logging */
    (void)resolver_restart(1);
}

static void
resolver_schedule_restart(void) {
    if (resolver_loop_ref == NULL || resolver_restart_timer_active)
        return;

    ev_timer_init(&resolver_restart_timer, resolver_restart_timer_cb,
            resolver_restart_delay, 0.0);
    ev_timer_start(resolver_loop_ref, &resolver_restart_timer);
    resolver_restart_timer_active = 1;

    resolver_restart_delay *= 2;
    if (resolver_restart_delay > RESOLVER_RESTART_MAX_DELAY)
        resolver_restart_delay = RESOLVER_RESTART_MAX_DELAY;
}

static void
resolver_cancel_scheduled_restart(void) {
    if (!resolver_restart_timer_active || resolver_loop_ref == NULL)
        return;

    ev_timer_stop(resolver_loop_ref, &resolver_restart_timer);
    resolver_restart_timer_active = 0;
}

/* retry is set when the restart timer calls: its delay was the throttle,
 * so that attempt is made however fast the child has been dying. */
static int
resolver_restart(int retry) {
    if (resolver_loop_ref == NULL)
        return -1;

    /* Prevent concurrent restart attempts */
    pthread_mutex_lock(&resolver_restart_lock);
    if (resolver_restart_in_progress) {
        pthread_mutex_unlock(&resolver_restart_lock);
        return -1;
    }
    resolver_restart_in_progress = 1;
    pthread_mutex_unlock(&resolver_restart_lock);

    /* Throttle restart storms: a child that dies right after every
     * restart, for example due to a persistent startup failure, would
     * otherwise be respawned hundreds of times per second. */
    static struct timespec last_restart;
    static int rapid_restarts;
    struct timespec now_ts = {0, 0};
    int throttled = 0;
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    /* A retry follows an attempt that started no child, so the time since
     * that attempt does not tell how long a child lived */
    if (!retry) {
        if (last_restart.tv_sec != 0 &&
                now_ts.tv_sec - last_restart.tv_sec < 2) {
            if (++rapid_restarts >= 3)
                throttled = 1;
        } else {
            rapid_restarts = 0;
            resolver_restart_delay = RESOLVER_RESTART_RETRY_DELAY;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &last_restart);

    notice("replacing the resolver process");
    /* Tear the dead channel down first either way: it stops the IPC
     * watcher, so a deferred retry cannot spin on a socket at EOF. */
    resolv_shutdown(resolver_loop_ref);

    int rc;
    if (throttled) {
        warn("resolver child keeps failing; retrying in %.0f seconds",
                (double)resolver_restart_delay);
        rc = -1;
    } else {
        rc = resolv_init(resolver_loop_ref, resolver_saved_nameservers,
                resolver_saved_search, resolver_saved_mode,
                resolver_saved_dnssec_mode, resolver_saved_cache_ttl);
    }

    if (rc >= 0)
        resolver_resubmit_pending_queries();
    else
        resolver_fail_pending_restart_list();

    pthread_mutex_lock(&resolver_restart_lock);
    resolver_restart_in_progress = 0;
    pthread_mutex_unlock(&resolver_restart_lock);

    /* Retry from the event loop rather than blocking it here, and so that
     * a failed restart cannot leave the resolver down for good: nothing
     * else would ever call back into this function once the IPC watcher
     * is gone and resolv_query() fails fast on a closed socket. */
    if (rc < 0)
        resolver_schedule_restart();

    return rc;
}

/* On reload: a new resolver process, which takes over the lookups in
 * flight, when its settings or resolv.conf have changed, and only then, as
 * it has to find a dot:// server given by name again. The vectors must
 * outlive the resolver. */
void
resolv_reload(char **nameservers, char **search, int mode, int dnssec_mode,
        unsigned int cache_ttl, int changed) {
    struct stat st;

    resolver_saved_nameservers = nameservers;
    resolver_saved_search = search;
    resolver_saved_mode = mode;
    resolver_saved_dnssec_mode = dnssec_mode;
    resolver_saved_cache_ttl = cache_ttl;

    resolver_stat_conf(&st);
    if (!changed && st.st_dev == resolver_saved_conf.st_dev &&
            st.st_ino == resolver_saved_conf.st_ino &&
            st.st_size == resolver_saved_conf.st_size &&
            st.st_mtime == resolver_saved_conf.st_mtime &&
            st.st_ctime == resolver_saved_conf.st_ctime)
        return;

    notice("%s changed", changed ? "resolver settings" : "/etc/resolv.conf");
    (void)resolver_restart(1);
}

static void __attribute__((noreturn))
resolver_child_exit(int status) {
    ipc_crypto_state_clear(&resolver_ipc_crypto);
    _exit(status);
}

static void
resolver_child_main(int sockfd, char **nameservers, char **search_domains,
        int default_mode, int dnssec_mode, unsigned int cache_ttl) {
    child_sock = sockfd;
    child_default_resolv_mode = default_mode;
    if (ipc_crypto_channel_set_role(&resolver_ipc_crypto,
                IPC_CRYPTO_ROLE_CHILD) < 0) {
        fprintf(stderr, "resolver child: failed to set crypto role\n");
        resolver_child_exit(EXIT_FAILURE);
    }
    logger_forward_to_parent(resolver_child_forward_log);

    notice("resolver child starting (pid=%d)", getpid());
    debug_log("resolver child: debug logging ENABLED");

    /* fd_child_setup() has set the other signal dispositions.
     * SIGPIPE stays ignored: writes to a dead parent socket are handled
     * by the send() error paths. */
    signal(SIGPIPE, SIG_IGN);

    helper_install_crash_handler("resolver child");

#ifdef __linux__
    (void)prctl(PR_SET_NAME, "sniproxy-resolver", 0, 0, 0);
#endif
#ifdef HAVE_SETPROCTITLE
    setproctitle("sniproxy-resolver");
#endif

    /* Forked after the privilege drop: give up the CAP_NET_RAW the main
     * process may keep for "source client". */
    if (getuid() != 0 && geteuid() != 0 && caps_drop_all() < 0) {
        err("resolver: capset failed: %s", strerror(errno));
        resolver_child_exit(EXIT_FAILURE);
    }

#ifndef SOCK_CLOEXEC
    (void)set_cloexec(child_sock);
#endif
#ifndef SOCK_NONBLOCK
    int flags = fcntl(child_sock, F_GETFL, 0);
    if (flags < 0 || fcntl(child_sock, F_SETFL, flags | O_NONBLOCK) < 0)
        err("fcntl O_NONBLOCK on resolver child socket failed: %s",
                strerror(errno));
#endif

    child_loop = ev_loop_new(EVFLAG_AUTO);
    if (child_loop == NULL) {
        err("resolver child: ev_loop_new failed");
        resolver_child_exit(EXIT_FAILURE);
    }

    int ares_status = ares_library_init(ARES_LIB_INIT_ALL);
    if (ares_status != ARES_SUCCESS) {
        err("resolver child: ares_library_init failed: %s", ares_strerror(ares_status));
        resolver_child_exit(EXIT_FAILURE);
    }

    resolver_child_setup_dns(child_loop, nameservers, search_domains,
            default_mode, dnssec_mode, cache_ttl);

#ifdef __OpenBSD__
    /* Allow rpath so OpenSSL can read trusted CA bundles for DoT verification. */
    if (pledge("stdio rpath inet dns", NULL) == -1) {
        err("resolver: pledge failed: %s", strerror(errno));
        resolver_child_exit(EXIT_FAILURE);
    }
#endif

    ev_io_init(&child_ipc_watcher, resolver_child_ipc_cb, child_sock, EV_READ);

    /* Install seccomp filter after all initialization is complete */
    if (seccomp_available()) {
        if (seccomp_install_filter(SECCOMP_PROCESS_RESOLVER) < 0) {
            err("resolver: failed to install seccomp filter: %s", strerror(errno));
            resolver_child_exit(EXIT_FAILURE);
        }
    }

#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    /* No capability mode here: c-ares has to connect() to the
     * nameservers, which capability mode does not permit. Limit the
     * rights on the IPC socket instead. */
    if (capsicum_available()) {
        cap_rights_t rights;
        cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_SEND, CAP_RECV,
                CAP_EVENT);
        if (cap_rights_limit(child_sock, &rights) < 0 && errno != ENOSYS) {
            err("resolver: cap_rights_limit failed: %s", strerror(errno));
            resolver_child_exit(EXIT_FAILURE);
        }
    }
#endif

    /* Queries from the main process are read once the nameservers are
     * set, which waits for any DoT server names to be looked up. */
    if (resolver_child_start_dot_bootstrap(child_loop) == 0)
        ev_io_start(child_loop, &child_ipc_watcher);

    ev_run(child_loop, 0);

    resolver_child_cancel_all();
    resolver_child_shutdown_dns(child_loop);
    ares_library_cleanup();

    ev_io_stop(child_loop, &child_ipc_watcher);
    logger_forward_to_parent(NULL);
    close(child_sock);

    if (child_loop != NULL && child_loop != EV_DEFAULT)
        ev_loop_destroy(child_loop);

    resolver_child_exit(EXIT_SUCCESS);
}

static void
resolver_child_setup_dns(struct ev_loop *loop, char **nameservers,
        char **search_domains, int default_mode, int dnssec_mode,
        unsigned int cache_ttl) {
    struct ares_options options;
    struct ares_options *options_ptr = NULL;
    int optmask = 0;
    memset(&options, 0, sizeof(options));

    options.sock_state_cb = resolver_child_sock_state_cb;
    options.sock_state_cb_data = loop;
    optmask |= ARES_OPT_SOCK_STATE_CB;
    options_ptr = &options;

    /* The only thing dnssec_validation changes: c-ares cannot report
     * the AD flag, so no validation happens here. */
    if (dnssec_mode != DNSSEC_VALIDATION_OFF) {
#ifdef ARES_FLAG_EDNS
        options.flags |= ARES_FLAG_EDNS;
#endif
    }

    /* From c-ares 1.31 on the cache is on unless turned off here, and
     * it keeps every answer, so each name a client has a '*' entry look
     * up stays in memory for as long as cache_ttl allows. */
#ifdef ARES_OPT_QUERY_CACHE
    options.qcache_max_ttl = cache_ttl;
    optmask |= ARES_OPT_QUERY_CACHE;
#else
    if (cache_ttl > 0)
        warn("resolver: cache_ttl needs c-ares 1.23 or later, "
                "answers are not cached");
#endif

    /* The defaults differ between c-ares versions: a lookup could run for
     * 75 seconds, longer than RESOLVER_ANSWER_TIMEOUT, with old ones, and
     * for less than two with new ones once the name server was fast. With
     * these, up to three dead servers are given up in under 45 seconds. */
    options.timeout = 2000;
#ifdef ARES_OPT_MAXTIMEOUTMS
    options.tries = 5;
    options.maxtimeout = 3000;
    optmask |= ARES_OPT_MAXTIMEOUTMS;
#else
    options.tries = 3;
#endif
    optmask |= ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES;

    /* When c-ares gets a UDP answer it cannot parse, it closes the socket
     * and counts a try against every query on it. One query to a socket,
     * or a client with a broken zone would fail everybody's lookups. */
#ifdef ARES_OPT_UDP_MAX_QUERIES
    options.udp_max_queries = 1;
    optmask |= ARES_OPT_UDP_MAX_QUERIES;
#endif

    if (search_domains != NULL && search_domains[0] != NULL) {
        int ndomains = 0;
        while (search_domains[ndomains] != NULL)
            ndomains++;
        options.domains = search_domains;
        options.ndomains = ndomains;
        optmask |= ARES_OPT_DOMAINS;
    }

    resolver_child_free_dot_servers();
    char **processed_nameservers = NULL;
    if (resolver_child_process_nameservers(nameservers, &processed_nameservers) < 0) {
        err("resolver child: failed to process nameserver list");
        resolver_child_exit(EXIT_FAILURE);
    }

    if (child_dot_server_count > 0)
        options.flags |= ARES_FLAG_USEVC;

    if (options.flags != 0)
        optmask |= ARES_OPT_FLAGS;

    int status = ares_init_options(&child_channel, options_ptr, optmask);
    if (status == ARES_SUCCESS) {
        /* Flags given here take the place of the defaults, of which EDNS0
         * is one from c-ares 1.22 on */
#if ARES_VERSION >= 0x011600
        if (!(optmask & ARES_OPT_FLAGS))
            options.flags |= ARES_FLAG_EDNS;
#endif
        options.flags |= ARES_FLAG_NOSEARCH;
        /* ares_getaddrinfo() ignores the flag before c-ares 1.23 */
        options.domains = NULL;
        options.ndomains = 0;
        status = ares_init_options(&child_channel_as_is, options_ptr,
                optmask | ARES_OPT_FLAGS | ARES_OPT_DOMAINS);
    }
    if (status != ARES_SUCCESS) {
        err("resolver child: ares_init failed: %s", ares_strerror(status));
        resolver_child_exit(EXIT_FAILURE);
    }

    int lookups_needed = 0;
    for (size_t i = 0; i < child_dot_server_count; i++)
        if (child_dot_servers[i].lookup_hostname != NULL)
            lookups_needed = 1;

    if (processed_nameservers != NULL && lookups_needed) {
        /* Until the DoT server names are known the channel keeps the
         * system servers, which only the bootstrap lookups use. */
        child_pending_nameservers = processed_nameservers;
    } else if (processed_nameservers != NULL && processed_nameservers[0] != NULL) {
        int rc = resolver_child_apply_nameservers(processed_nameservers);
        resolver_child_free_processed_nameservers(processed_nameservers);
        if (rc < 0)
            resolver_child_exit(EXIT_FAILURE);
    } else {
        resolver_child_free_processed_nameservers(processed_nameservers);
    }

    /* The DoT server names are looked up with the default socket
     * functions: c-ares sorts the addresses it finds by reachability only
     * with those. */
    if (child_dot_server_count > 0 && !lookups_needed)
        resolver_child_use_dot_socket_functions();

    child_default_resolv_mode = default_mode;

    ev_timer_init(&child_dns_timeout_watcher, resolver_child_dns_timeout_cb, 0.0, 0.0);
    ev_timer_init(&child_deferred_free_timer, resolver_child_deferred_free_cb, 0.0, 0.0);
    ev_timer_init(&child_dot_apply_timer, resolver_child_dot_apply_cb, 0.0, 0.0);

    resolver_child_schedule_timeout(loop);
}

static void
resolver_child_shutdown_dns(struct ev_loop *loop) {
    resolver_child_free_processed_nameservers(child_pending_nameservers);
    child_pending_nameservers = NULL;

    struct resolver_child_cares_io *io;
    while ((io = SLIST_FIRST(&child_dns_watchers)) != NULL) {
        SLIST_REMOVE_HEAD(&child_dns_watchers, entries);
        ev_io_stop(loop, &io->watcher);
        free(io);
    }

    if (ev_is_active(&child_dns_timeout_watcher))
        ev_timer_stop(loop, &child_dns_timeout_watcher);

    if (ev_is_active(&child_deferred_free_timer))
        ev_timer_stop(loop, &child_deferred_free_timer);

    if (ev_is_active(&child_dot_apply_timer))
        ev_timer_stop(loop, &child_dot_apply_timer);

    if (child_channel != NULL) {
        /* ares_destroy will invoke callbacks for all pending queries.
         * After it returns, c-ares no longer holds any query pointers. */
        ares_destroy(child_channel);
        child_channel = NULL;
    }
    if (child_channel_as_is != NULL) {
        ares_destroy(child_channel_as_is);
        child_channel_as_is = NULL;
    }

    while (child_dot_socket_list != NULL)
        resolver_child_dot_socket_detach(child_dot_socket_list->fd);

    resolver_child_free_dot_ssl_ctx();
    resolver_child_free_dot_servers();

    /* Free any remaining queries that weren't freed by callbacks.
     * This can happen if callbacks failed to allocate memory or
     * if there were internal c-ares issues. */
    struct ResolverChildQuery *query = child_queries;
    child_queries = NULL;
    while (query != NULL) {
        struct ResolverChildQuery *next = query->next;
        resolver_child_free_query(query);
        query = next;
    }

    /* Free any queries pending deferred free */
    query = child_queries_to_free;
    child_queries_to_free = NULL;
    while (query != NULL) {
        struct ResolverChildQuery *next = query->next;
        resolver_child_free_query(query);
        query = next;
    }
}

static void
resolver_child_ipc_cb(struct ev_loop *loop, struct ev_io *w, int revents) {
    if (!(revents & EV_READ))
        return;

    for (;;) {
        uint8_t buffer[RESOLVER_IPC_MAX_FRAME];
        ssize_t len = recv(w->fd, buffer, sizeof(buffer), 0);
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;

            err("resolver child recv failed: %s (errno=%d), exiting", strerror(errno), errno);
            ev_break(loop, EVBREAK_ALL);
            break;
        }

        if (len == 0) {
            notice("resolver child: parent closed socket, exiting");
            ev_break(loop, EVBREAK_ALL);
            break;
        }

        uint8_t *plain = NULL;
        size_t plain_len = 0;
        if (ipc_crypto_open(&resolver_ipc_crypto, buffer, (size_t)len,
                    sizeof(struct resolver_ipc_header) + RESOLVER_IPC_MAX_PAYLOAD,
                    &plain, &plain_len) < 0)
            continue;

        if (plain_len < sizeof(struct resolver_ipc_header)) {
            free(plain);
            continue;
        }

        struct resolver_ipc_header header;
        memcpy(&header, plain, sizeof(header));

        uint32_t type = ntohl(header.type);
        uint32_t id = ntohl(header.id);
        uint32_t payload_len = ntohl(header.payload_len);

        if (payload_len > RESOLVER_IPC_MAX_PAYLOAD) {
            free(plain);
            continue;
        }

        if ((ssize_t)payload_len != (ssize_t)plain_len - (ssize_t)sizeof(header)) {
            free(plain);
            continue;
        }

        const uint8_t *payload = plain + sizeof(header);

        switch (type) {
            case RESOLVER_CMD_QUERY:
                if (payload_len < 2 * sizeof(uint32_t))
                    break;
                {
                    uint32_t mode_net, seed_net;
                    memcpy(&mode_net, payload, sizeof(uint32_t));
                    memcpy(&seed_net, payload + sizeof(uint32_t), sizeof(uint32_t));
                    int requested_mode = (int)ntohl(mode_net);
                    uint32_t affinity_seed = ntohl(seed_net);
                    size_t hostname_len = payload_len - 2 * sizeof(uint32_t);
                    resolver_child_submit_query(id, requested_mode,
                            affinity_seed,
                            (const char *)(payload + 2 * sizeof(uint32_t)),
                            hostname_len);
                }
                break;
            case RESOLVER_CMD_SHUTDOWN:
                ev_break(loop, EVBREAK_ALL);
                break;
            default:
                break;
        }

        free(plain);
    }
}

static void
resolver_child_submit_query(uint32_t id, int mode,
        uint32_t affinity_seed, const char *hostname, size_t hostname_len) {
    if (hostname_len == 0 || hostname_len > RESOLVER_MAX_HOSTNAME_LEN) {
        resolver_child_send_result(id, NULL, -1);
        return;
    }

    char *hostname_copy = malloc(hostname_len + 1);
    if (hostname_copy == NULL) {
        resolver_child_send_result(id, NULL, -1);
        return;
    }
    memcpy(hostname_copy, hostname, hostname_len);
    hostname_copy[hostname_len] = '\0';

    /* A final dot asks for the name as it is. c-ares would not find such
     * a name in the hosts file, so it goes without the dot to the channel
     * that never appends the search domains. */
    ares_channel channel = child_channel;
    if (hostname_len > 1 && hostname_copy[hostname_len - 1] == '.') {
        hostname_copy[hostname_len - 1] = '\0';
        channel = child_channel_as_is;
    }

    struct ResolverChildQuery *query = calloc(1, sizeof(*query));
    if (query == NULL) {
        free(hostname_copy);
        resolver_child_send_result(id, NULL, -1);
        return;
    }

    query->id = id;
    query->resolv_mode = mode != RESOLV_MODE_DEFAULT ?
            mode : child_default_resolv_mode;
    query->affinity_seed = affinity_seed;
    query->hostname = hostname_copy;
    query->responses = NULL;
    query->response_count = 0;
    query->ipv4_response_count = 0;
    query->ipv6_response_count = 0;
    query->callback_completed = 0;
    query->cancelled = 0;
    query->pending_v4 = 0;
    query->pending_v6 = 0;
    query->marked_for_free = 0;
    query->next = child_queries;
    child_queries = query;

    if (child_channel == NULL) {
        resolver_child_remove_query(query);
        resolver_child_send_result(id, NULL, -1);
        resolver_child_free_query(query);
        return;
    }

    /* Set both pending flags before calling ares_getaddrinfo because
     * c-ares may call the callback synchronously (e.g. on ARES_ENOMEM).
     * If pending_v6 is still 0 when the v4 callback fires, the callback
     * chain sees both flags as 0 and schedules the query for deferred
     * free, causing use-after-free when the v6 query completes later. */
    if (query->resolv_mode != RESOLV_MODE_IPV6_ONLY)
        query->pending_v4 = 1;
    if (query->resolv_mode != RESOLV_MODE_IPV4_ONLY)
        query->pending_v6 = 1;

    /* No sorting by reachability, which makes a socket for each address
     * and whose result is not used */
    if (query->pending_v4) {
        struct ares_addrinfo_hints hints = {
            .ai_flags = ARES_AI_NOSORT,
            .ai_family = AF_INET,
            .ai_socktype = SOCK_STREAM,
            .ai_protocol = IPPROTO_TCP,
        };
        ares_getaddrinfo(channel, hostname_copy, NULL, &hints,
                resolver_child_dns_query_v4_cb, query);
    }

    if (query->pending_v6) {
        struct ares_addrinfo_hints hints = {
            .ai_flags = ARES_AI_NOSORT,
            .ai_family = AF_INET6,
            .ai_socktype = SOCK_STREAM,
            .ai_protocol = IPPROTO_TCP,
        };
        ares_getaddrinfo(channel, hostname_copy, NULL, &hints,
                resolver_child_dns_query_v6_cb, query);
    }

    if (query->pending_v4 == 0 && query->pending_v6 == 0) {
        resolver_child_maybe_process_callback(query);
        resolver_child_maybe_free_query(query);
        return;
    }

    resolver_child_schedule_timeout(child_loop);
}

static void
resolver_child_send_result(uint32_t id, const struct Address *address, int status) {
    resolver_child_send_answer(RESOLVER_CMD_RESULT, id, address, status);
}

static void
resolver_child_send_answer(uint32_t type, uint32_t id,
        const struct Address *address, int status) {
    uint32_t addr_len = 0;

    if (status == 0) {
        if (address == NULL || !address_is_sockaddr(address))
            status = -1;
        else {
            addr_len = (uint32_t)address_sa_len(address);
            if (addr_len == 0 || addr_len > RESOLVER_MAX_ADDR_LEN)
                status = -1;
        }
    }

    uint32_t status_net = htonl((uint32_t)status);
    uint32_t addr_len_net = htonl((status == 0) ? addr_len : 0);
    size_t offset = sizeof(status_net) + sizeof(addr_len_net);

    uint8_t payload[sizeof(uint32_t) * 2 + RESOLVER_MAX_ADDR_LEN];
    memcpy(payload, &status_net, sizeof(status_net));
    memcpy(payload + sizeof(status_net), &addr_len_net, sizeof(addr_len_net));

    if (status == 0 && addr_len > 0)
        memcpy(payload + offset, address_sa(address), addr_len);

    resolver_child_send(type, id, payload,
            offset + (status == 0 ? addr_len : 0));
}

static int
resolver_child_send(uint32_t type, uint32_t id, const uint8_t *payload,
        size_t payload_len) {
    struct resolver_ipc_header header;
    header.type = htonl(type);
    header.id = htonl(id);
    header.payload_len = htonl((uint32_t)payload_len);

    uint8_t buffer[sizeof(header) + RESOLVER_IPC_MAX_PAYLOAD];
    if (payload_len > RESOLVER_IPC_MAX_PAYLOAD)
        return -1;
    memcpy(buffer, &header, sizeof(header));
    if (payload_len > 0)
        memcpy(buffer + sizeof(header), payload, payload_len);

    uint8_t *frame = NULL;
    size_t frame_len = 0;
    if (ipc_crypto_seal(&resolver_ipc_crypto, buffer,
            sizeof(header) + payload_len, &frame, &frame_len) < 0) {
        err("resolver child: crypto seal failed");
        return -1;
    }

    ssize_t written;
    struct timespec start;
    int polled = 0;

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        written = send(child_sock, frame, frame_len, resolver_send_flags);
        if (written >= 0)
            break;
        if (errno == EINTR)
            continue;
        /* A datagram socket reports a full buffer as ENOBUFS on macOS */
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS)
            break;

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long left = RESOLVER_CHILD_SEND_TOTAL_MS -
                ((long)(now.tv_sec - start.tv_sec) * 1000 +
                (now.tv_nsec - start.tv_nsec) / 1000000);
        if (left <= 0) {
            errno = EAGAIN;
            break;
        }

        /* A socket that polled writable can still refuse the frame: one
         * larger than the space left is refused anywhere, and macOS
         * reports a full datagram socket as writable. Pause rather than
         * spin through the time left. */
        if (polled) {
            struct timespec pause = {
                0, RESOLVER_CHILD_SEND_PAUSE_MS * 1000000L
            };
            nanosleep(&pause, NULL);
            polled = 0;
            continue;
        }

        /* The parent has not drained the socket yet. Waiting for room is
         * better than dropping the frame: the query is already off the
         * child's list, so a dropped result leaves the client hanging
         * until its idle timeout expires. */
        struct pollfd pfd;
        pfd.fd = child_sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        if (poll(&pfd, 1, left < RESOLVER_CHILD_SEND_TIMEOUT_MS ?
                (int)left : RESOLVER_CHILD_SEND_TIMEOUT_MS) <= 0)
            break;
        polled = 1;
    }

    if (written == (ssize_t)frame_len) {
        free(frame);
        return 0;
    }

    int send_errno = errno;
    free(frame);

    if (written >= 0)
        send_errno = EIO;

    err("resolver child send failed: %s (errno=%d)",
            strerror(send_errno), send_errno);
    if (send_errno == ECONNRESET || send_errno == EPIPE ||
            send_errno == ENOTCONN) {
        notice("resolver child: parent socket dead, exiting");
        if (child_loop != NULL)
            ev_break(child_loop, EVBREAK_ALL);
    }
    return -1;
}

/* The main process writes 100 messages a second, counts the others, and
 * takes a resolver that sends very many for a compromised one. Stop at
 * twice that number. */
#define RESOLVER_CHILD_LOGS_PER_SECOND 200

static int
resolver_child_forward_log(int priority, const char *text, size_t len) {
    static ev_tstamp second;
    static unsigned int sent;
    ev_tstamp now = resolver_clock();

    if (child_sock < 0 || len > RESOLVER_IPC_MAX_PAYLOAD)
        return -1;

    if (now - second >= 1.0) {
        second = now;
        sent = 0;
    }
    if (sent >= RESOLVER_CHILD_LOGS_PER_SECOND)
        return 0;
    sent++;

    return resolver_child_send(RESOLVER_CMD_LOG, (uint32_t)priority,
            (const uint8_t *)text, len);
}

static void
resolver_child_cancel_all(void) {
    /* Set shutdown flag to prevent callbacks from freeing queries.
     * Mark all queries as cancelled but don't free them yet.
     * The cleanup will happen in shutdown_dns after ares_destroy(). */
    child_shutting_down = 1;

    struct ResolverChildQuery *query = child_queries;
    while (query != NULL) {
        query->cancelled = 1;
        query = query->next;
    }
}

static void
resolver_child_remove_query(struct ResolverChildQuery *query) {
    struct ResolverChildQuery **iter = &child_queries;
    while (*iter != NULL) {
        if (*iter == query) {
            *iter = query->next;
            query->next = NULL;
            return;
        }
        iter = &(*iter)->next;
    }
}

static void
resolver_child_deferred_free_cb(struct ev_loop *loop, struct ev_timer *w, int revents) {
    (void)loop;
    (void)revents;
    (void)w;

    debug_log("resolver child: deferred_free_cb processing free list");

    struct ResolverChildQuery *query = child_queries_to_free;
    child_queries_to_free = NULL;

    while (query != NULL) {
        struct ResolverChildQuery *next = query->next;
        query->next = NULL;

        uint32_t query_id = query->id;
        debug_log("resolver child: deferred free_query START query_id=%u response_count=%zu",
                  query_id, query->response_count);

        if (query->responses != NULL) {
            for (size_t i = 0; i < query->response_count; i++) {
                if (query->responses[i] != NULL)
                    free(query->responses[i]);
            }
            free(query->responses);
        }

        free(query->hostname);
        free(query);

        debug_log("resolver child: deferred free_query END query_id=%u", query_id);

        query = next;
    }

    debug_log("resolver child: deferred_free_cb complete");
}

static void
resolver_child_free_query(struct ResolverChildQuery *query) {
    if (query == NULL)
        return;

    uint32_t query_id = query->id;
    debug_log("resolver child: free_query START query_id=%u response_count=%zu",
              query_id, query->response_count);

    if (query->responses != NULL) {
        for (size_t i = 0; i < query->response_count; i++) {
            if (query->responses[i] != NULL)
                free(query->responses[i]);
        }
        free(query->responses);
    }

    free(query->hostname);
    free(query);

    debug_log("resolver child: free_query END query_id=%u", query_id);
}

static void
resolver_child_watch_fd(struct ev_loop *loop, ares_socket_t fd, int events) {
    struct resolver_child_cares_io *io;

    SLIST_FOREACH(io, &child_dns_watchers, entries)
        if (io->fd == fd)
            break;

    if (events == 0) {
        if (io != NULL) {
            /* May run from this watcher's own callback, which does not
             * touch the watcher after c-ares returns. */
            ev_io_stop(loop, &io->watcher);
            SLIST_REMOVE(&child_dns_watchers, io, resolver_child_cares_io,
                    entries);
            free(io);
        }
        return;
    }

    if (io == NULL) {
        io = malloc(sizeof(*io));
        if (io == NULL) {
            err("resolver child: failed to allocate a DNS socket watcher");
            return;
        }
        io->fd = fd;
        io->events = events;
        ev_io_init(&io->watcher, resolver_child_cares_io_cb, fd, events);
        ev_io_start(loop, &io->watcher);
        SLIST_INSERT_HEAD(&child_dns_watchers, io, entries);
        return;
    }

    if (io->events != events) {
        ev_io_stop(loop, &io->watcher);
        ev_io_set(&io->watcher, fd, events);
        io->events = events;
        ev_io_start(loop, &io->watcher);
    }
}

static void
resolver_child_sock_state_cb(void *data, ares_socket_t socket_fd, int readable, int writable) {
    struct ev_loop *loop = (struct ev_loop *)data;
    int events = 0;

    if (readable)
        events |= EV_READ;
    if (writable)
        events |= EV_WRITE;

    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(socket_fd);
    if (sock != NULL && sock->server != NULL) {
        sock->base_events = events;
        if (!sock->handshake_complete && events != 0) {
            /* During the TLS handshake watch only the direction the SSL
             * layer needs (tracked in handshake_events), not whatever c-ares
             * asked for, otherwise an always-writable socket spins the loop. */
            events = sock->handshake_events;
            sock->forcing_events = 1;
        } else if (sock->handshake_complete) {
            sock->forcing_events = 0;
        }
    }

    resolver_child_watch_fd(loop, socket_fd, events);
    resolver_child_schedule_timeout(loop);
}

static void
resolver_child_cares_io_cb(struct ev_loop *loop, struct ev_io *w, int revents) {
    if (child_channel == NULL)
        return;

    ares_socket_t read_fd = (revents & EV_READ) ? w->fd : ARES_SOCKET_BAD;
    ares_socket_t write_fd = (revents & EV_WRITE) ? w->fd : ARES_SOCKET_BAD;

    resolver_child_process_fd(read_fd, write_fd);

    resolver_child_schedule_timeout(loop);
}

/*
 * SSL_read() decrypts a whole TLS record, of which c-ares may take only
 * a part: c-ares 1.18 and 1.19 read the length of a TCP answer and the
 * answer in separate calls. The rest then waits in the SSL layer while
 * the socket is no longer readable, and the answer times out. Offer that
 * data to c-ares again for as long as it takes some.
 */
static void
resolver_child_ares_process(ares_socket_t read_fd, ares_socket_t write_fd) {
    /* Each channel leaves alone a socket that is not its own */
    ares_process_fd(child_channel, read_fd, write_fd);
    ares_process_fd(child_channel_as_is, read_fd, write_fd);
}

static void
resolver_child_process_fd(ares_socket_t read_fd, ares_socket_t write_fd) {
    resolver_child_ares_process(read_fd, write_fd);

    struct ResolverChildDotSocket *sock = child_dot_socket_list;
    while (sock != NULL) {
        ares_socket_t fd = sock->fd;
        int pending = sock->ssl != NULL ? SSL_pending(sock->ssl) : 0;

        if (pending > 0)
            resolver_child_ares_process(fd, ARES_SOCKET_BAD);

        sock = resolver_child_dot_socket_get(fd);
        if (sock == NULL) {
            /* Closed meanwhile, which may have changed the list */
            sock = child_dot_socket_list;
            continue;
        }
        if (pending > 0 && sock->ssl != NULL && SSL_pending(sock->ssl) < pending)
            continue;
        sock = sock->next;
    }
}

static void
resolver_child_dns_timeout_cb(struct ev_loop *loop, struct ev_timer *w __attribute__((unused)), int revents) {
    if (!(revents & EV_TIMER) || child_channel == NULL)
        return;

    resolver_child_process_fd(ARES_SOCKET_BAD, ARES_SOCKET_BAD);
    resolver_child_dot_drop_silent();

    resolver_child_schedule_timeout(loop);
}

static void
resolver_child_schedule_timeout(struct ev_loop *loop) {
    if (child_channel == NULL)
        return;

    struct timeval tv = { 0, 0 };
    struct timeval tv_as_is = { 0, 0 };
    struct timeval *next_timeout = ares_timeout(child_channel, NULL, &tv);
    next_timeout = ares_timeout(child_channel_as_is, next_timeout, &tv_as_is);

    if (next_timeout == NULL) {
        if (ev_is_active(&child_dns_timeout_watcher))
            ev_timer_stop(loop, &child_dns_timeout_watcher);
        return;
    }

    ev_tstamp after = next_timeout->tv_sec + next_timeout->tv_usec / 1000000.0;
    if (after < 0.0)
        after = 0.0;

    if (ev_is_active(&child_dns_timeout_watcher))
        ev_timer_stop(loop, &child_dns_timeout_watcher);
    ev_timer_set(&child_dns_timeout_watcher, after, 0.0);
    ev_timer_start(loop, &child_dns_timeout_watcher);
}


/* Answer a query with an address of a family, or with a failure when there
 * is none (AF_UNSPEC) */
static void
resolver_child_process_callback(struct ResolverChildQuery *query, int family) {
    if (query == NULL) {
        err("resolver child: process_callback called with NULL query");
        return;
    }

    if (query->callback_completed || query->cancelled) {
        debug_log("resolver child: process_callback SKIP query_id=%u (callback_completed=%d cancelled=%d)",
                  query->id, query->callback_completed, query->cancelled);
        return;
    }

    debug_log("resolver child: process_callback PROCESSING query_id=%u responses=%zu",
              query->id, query->response_count);

    query->callback_completed = 1;

    struct Address *best_address = NULL;
    size_t candidate_count = 0;
    if (family == AF_INET)
        candidate_count = query->ipv4_response_count;
    else if (family == AF_INET6)
        candidate_count = query->ipv6_response_count;

    /* Of several addresses take one at random, which distributes the
     * connections across DNS round-robin backends, or with backend
     * affinity (seed != 0) the one the seed picks. */
    if (candidate_count > 0) {
        size_t pick = 0;

        if (candidate_count > 1 && query->affinity_seed != 0) {
            /* Sort so the same set of IPs always produces the
             * same ordering regardless of DNS response order. */
            qsort(query->responses, query->response_count,
                    sizeof(query->responses[0]),
                    resolver_child_compare_addresses);
            pick = query->affinity_seed % candidate_count;
        } else if (candidate_count > 1) {
            pick = arc4random_uniform((uint32_t)candidate_count);
        }

        for (size_t i = 0; i < query->response_count; i++)
            if (resolver_child_address_family(query->responses[i]) == family &&
                    pick-- == 0) {
                best_address = query->responses[i];
                break;
            }
    }

    /* During shutdown, keep queries in the list so cleanup can free them all.
     * During normal operation, remove from list so it can be freed when ready. */
    if (!child_shutting_down) {
        debug_log("resolver child: removing query_id=%u from list", query->id);
        resolver_child_remove_query(query);
    }

    if (!query->cancelled) {
        /* With a lookup of the other family still running the parent is
         * told so, and keeps counting the query until it is done */
        query->answered_early = query->pending_v4 > 0 || query->pending_v6 > 0;
        debug_log("resolver child: sending result for query_id=%u", query->id);
        resolver_child_send_answer(query->answered_early ?
                RESOLVER_CMD_EARLY_RESULT : RESOLVER_CMD_RESULT,
                query->id, best_address, best_address == NULL ? -1 : 0);
    }

    /* Query lifetime is managed by the caller once pending lookups finish. */
}

/* Fill the empty entries left for DoT servers given by hostname with the
 * addresses found for them, in order, and hand the list to c-ares. */
static int
resolver_child_apply_nameservers(char **processed) {
    size_t next = 0;

    if (processed == NULL)
        return -1;

    for (size_t i = 0; processed[i] != NULL; i++) {
        if (processed[i][0] != '\0')
            continue;
        while (next < child_dot_server_count &&
                child_dot_servers[next].lookup_hostname == NULL)
            next++;
        if (next == child_dot_server_count)
            return -1;

        const struct ResolverDotServer *server = &child_dot_servers[next++];
        char list[RESOLVER_DOT_MAX_ADDRESSES * (ADDRESS_BUFFER_SIZE + 1)] = "";
        for (size_t j = 0; j < server->addr_count; j++) {
            char buffer[ADDRESS_BUFFER_SIZE];
            display_sockaddr(&server->addr[j], server->addr_len[j],
                    buffer, sizeof(buffer));
            if (j > 0)
                (void)strlcat(list, ",", sizeof(list));
            (void)strlcat(list, buffer, sizeof(list));
        }
        char *entry = strdup(list);
        if (entry == NULL)
            return -1;
        free(processed[i]);
        processed[i] = entry;
    }

    char *csv = resolver_child_nameservers_csv(processed);
    if (csv == NULL) {
        err("resolver child: failed to allocate nameserver list");
        return -1;
    }
    debug_log("resolver child: nameservers %s", csv);
    /* Before c-ares 1.24 ares_set_servers_csv() drops the ports, which
     * would send the queries for a DoT server in cleartext to port 53. */
    int status = ares_set_servers_ports_csv(child_channel, csv);
    if (status == ARES_SUCCESS)
        status = ares_set_servers_ports_csv(child_channel_as_is, csv);
    free(csv);
    if (status != ARES_SUCCESS) {
        err("resolver child: ares_set_servers_ports_csv failed: %s", ares_strerror(status));
        return -1;
    }
    return 0;
}

/* Look up the DoT servers given by hostname. This runs once the process is
 * sandboxed, through the same c-ares channel as every other query, which
 * still uses the system servers at this point. Returns the number of
 * lookups started; queries from the main process are only read once all of
 * them have succeeded. */
static size_t
resolver_child_start_dot_bootstrap(struct ev_loop *loop) {
    size_t count = 0;

    for (size_t i = 0; i < child_dot_server_count; i++)
        if (child_dot_servers[i].lookup_hostname != NULL &&
                child_dot_servers[i].addr_count == 0)
            count++;
    if (count == 0)
        return 0;

    /* Set before the first lookup: c-ares may call back synchronously,
     * for instance on a hosts file match. */
    child_dot_lookups_pending = count;
    for (size_t i = 0; i < child_dot_server_count; i++) {
        const struct ResolverDotServer *server = &child_dot_servers[i];
        if (server->lookup_hostname == NULL || server->addr_count != 0)
            continue;

        char port_str[6];
        snprintf(port_str, sizeof(port_str), "%u", (unsigned)server->lookup_port);
        struct ares_addrinfo_hints hints = {
            .ai_flags = ARES_AI_NUMERICSERV,
            .ai_family = AF_UNSPEC,
            .ai_socktype = SOCK_STREAM,
            .ai_protocol = IPPROTO_TCP,
        };
        debug_log("resolver child: looking up DoT nameserver %s",
                server->lookup_hostname);
        ares_getaddrinfo(child_channel, server->lookup_hostname, port_str,
                &hints, resolver_child_dot_lookup_cb, (void *)(uintptr_t)i);
    }

    resolver_child_schedule_timeout(loop);
    return count;
}

static void
resolver_child_dot_lookup_cb(void *arg, int status,
        int timeouts __attribute__((unused)), struct ares_addrinfo *result) {
    const struct ares_addrinfo_node *node = NULL;

    /* The channel is being destroyed on the way out */
    if (status == ARES_EDESTRUCTION) {
        if (result != NULL)
            ares_freeaddrinfo(result);
        return;
    }

    struct ResolverDotServer *server = &child_dot_servers[(size_t)(uintptr_t)arg];

    /* Keep several addresses, in the order c-ares sorted them, so that
     * one the host cannot reach does not leave it without DNS. */
    if (status == ARES_SUCCESS && result != NULL) {
        for (node = result->nodes; node != NULL &&
                server->addr_count < RESOLVER_DOT_MAX_ADDRESSES;
                node = node->ai_next) {
            if ((size_t)node->ai_addrlen > sizeof(server->addr[0]))
                continue;
            memcpy(&server->addr[server->addr_count], node->ai_addr,
                    node->ai_addrlen);
            server->addr_len[server->addr_count] = (socklen_t)node->ai_addrlen;
            server->addr_count++;
        }
    }
    if (server->addr_count == 0) {
        /* Going on without this server would leave c-ares with the
         * cleartext system servers. An operator who asked for DoT must
         * never be downgraded silently, so fail closed instead. */
        err("resolver child: unable to resolve DoT nameserver '%s': %s",
                server->lookup_hostname, status == ARES_SUCCESS ?
                "no usable address" : ares_strerror(status));
        if (result != NULL)
            ares_freeaddrinfo(result);
        resolver_child_exit(EXIT_FAILURE);
    }

    ares_freeaddrinfo(result);

    if (--child_dot_lookups_pending > 0)
        return;

    /* c-ares is still processing the answer here, and changing its
     * servers would free the connection it is reading from, so set
     * them once it has returned. */
    ev_timer_start(child_loop, &child_dot_apply_timer);
}

static void
resolver_child_dot_apply_cb(struct ev_loop *loop, struct ev_timer *w __attribute__((unused)),
        int revents __attribute__((unused))) {
    resolver_child_use_dot_socket_functions();
    int rc = resolver_child_apply_nameservers(child_pending_nameservers);
    resolver_child_free_processed_nameservers(child_pending_nameservers);
    child_pending_nameservers = NULL;
    if (rc < 0)
        resolver_child_exit(EXIT_FAILURE);
    ev_io_start(loop, &child_ipc_watcher);
}

static void
resolver_child_use_dot_socket_functions(void) {
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    ares_set_socket_functions(child_channel, &resolver_child_dot_socket_functions, NULL);
    ares_set_socket_functions(child_channel_as_is,
            &resolver_child_dot_socket_functions, NULL);
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
}

static char *
resolver_child_nameservers_csv(char **nameservers) {
    size_t total_len = 0;
    size_t count = 0;

    for (size_t i = 0; nameservers[i] != NULL; i++) {
        total_len += strlen(nameservers[i]) + 1;
        count++;
    }

    if (count == 0)
        return NULL;

    char *csv = malloc(total_len);
    if (csv == NULL)
        return NULL;

    char *ptr = csv;
    for (size_t i = 0; nameservers[i] != NULL; i++) {
        size_t len = strlen(nameservers[i]);
        memcpy(ptr, nameservers[i], len);
        ptr += len;
        if (nameservers[i + 1] != NULL)
            *ptr++ = ',';
    }
    *ptr = '\0';

    return csv;
}

static void
resolver_child_free_processed_nameservers(char **list) {
    if (list == NULL)
        return;

    for (size_t i = 0; list[i] != NULL; i++) {
        free(list[i]);
        list[i] = NULL;
    }

    free(list);
}

static int
resolver_child_append_processed_nameserver(char ***list_ptr, size_t *count_ptr, const char *entry) {
    if (entry == NULL)
        return 0;

    char **list = *list_ptr;
    size_t count = *count_ptr;
    char **tmp = reallocarray(list, count + 2, sizeof(char *));
    if (tmp == NULL)
        return -1;

    list = tmp;
    *list_ptr = list;
    list[count] = strdup(entry);
    if (list[count] == NULL)
        return -1;
    list[count + 1] = NULL;

    *count_ptr = count + 1;
    return 0;
}

static int
resolver_child_process_nameservers(char **nameservers, char ***processed_out) {
    *processed_out = NULL;

    if (nameservers == NULL)
        return 0;

    size_t count = 0;
    char **processed = NULL;

    for (size_t i = 0; nameservers[i] != NULL; i++) {
        const char *entry = nameservers[i];
        if (strncasecmp(entry, "dot://", 6) == 0) {
            const char *target = entry + 6;
            char *converted = NULL;
            if (resolver_child_handle_dot_server(target, &converted) < 0) {
                resolver_child_free_processed_nameservers(processed);
                return -1;
            }
            if (converted == NULL)
                continue;
            if (resolver_child_append_processed_nameserver(&processed, &count, converted) < 0) {
                free(converted);
                resolver_child_free_processed_nameservers(processed);
                return -1;
            }
            free(converted);
        } else {
            if (resolver_child_append_processed_nameserver(&processed, &count, entry) < 0) {
                resolver_child_free_processed_nameservers(processed);
                return -1;
            }
        }
    }

    *processed_out = processed;
    return 0;
}

static int
resolver_child_handle_dot_server(const char *target, char **converted) {
    if (target == NULL || converted == NULL)
        return -1;

    const char *address_part = target;
    char *address_copy = NULL;
    char *sni_override = NULL;
    int insecure_override = 0;
    enum dot_min_tls_version min_tls_version = DOT_TLS_VERSION_1_2;

    const char *slash = strchr(target, '/');
    if (slash != NULL) {
        if (slash == target) {
            warn("resolver child: DoT nameserver '%s' is missing an address before '/'", target);
            return -1;
        }

        size_t addr_len = (size_t)(slash - target);
        address_copy = malloc(addr_len + 1);
        if (address_copy == NULL)
            return -1;
        memcpy(address_copy, target, addr_len);
        address_copy[addr_len] = '\0';
        address_part = address_copy;

        const char *sni_part = slash + 1;
        if (*sni_part == '\0') {
            warn("resolver child: DoT nameserver '%s' is missing a TLS hostname after '/'", target);
            free(address_copy);
            return -1;
        }

        /* Check for optional third field (TLS version) */
        const char *second_slash = strchr(sni_part, '/');
        char *sni_copy = NULL;
        const char *tls_version_part = NULL;

        if (second_slash != NULL) {
            /* Have a third field */
            size_t sni_len = (size_t)(second_slash - sni_part);
            if (sni_len == 0) {
                warn("resolver child: DoT nameserver '%s' is missing TLS hostname between slashes", target);
                free(address_copy);
                return -1;
            }
            sni_copy = malloc(sni_len + 1);
            if (sni_copy == NULL) {
                free(address_copy);
                return -1;
            }
            memcpy(sni_copy, sni_part, sni_len);
            sni_copy[sni_len] = '\0';
            sni_part = sni_copy;

            tls_version_part = second_slash + 1;
            if (*tls_version_part == '\0') {
                warn("resolver child: DoT nameserver '%s' is missing TLS version after second '/'", target);
                free(sni_copy);
                free(address_copy);
                return -1;
            }
            if (strchr(tls_version_part, '/') != NULL) {
                warn("resolver child: DoT nameserver '%s' contains too many '/' characters", target);
                free(sni_copy);
                free(address_copy);
                return -1;
            }

            /* Parse TLS version */
            if (strcasecmp(tls_version_part, "tls1.2") == 0) {
                min_tls_version = DOT_TLS_VERSION_1_2;
            } else if (strcasecmp(tls_version_part, "tls1.3") == 0) {
                min_tls_version = DOT_TLS_VERSION_1_3;
            } else {
                warn("resolver child: DoT nameserver '%s' has invalid TLS version '%s' (expected tls1.2 or tls1.3)", target, tls_version_part);
                free(sni_copy);
                free(address_copy);
                return -1;
            }
        }

        if (strcasecmp(sni_part, "insecure") == 0) {
            insecure_override = 1;
        } else {
            struct Address *sni_addr = new_address(sni_part);
            if (sni_addr == NULL || !address_is_hostname(sni_addr)) {
                /* sni_part points into sni_copy or address_copy */
                warn("resolver child: DoT nameserver '%s' has invalid TLS hostname '%s'", target, sni_part);
                free(sni_addr);
                free(sni_copy);
                free(address_copy);
                return -1;
            }
            const char *canon = address_hostname(sni_addr);
            if (canon == NULL) {
                free(sni_addr);
                free(sni_copy);
                free(address_copy);
                return -1;
            }
            sni_override = strdup(canon);
            free(sni_addr);
            if (sni_override == NULL) {
                free(sni_copy);
                free(address_copy);
                return -1;
            }
        }
        free(sni_copy);
    }

    struct Address *addr = new_address(address_part);
    if (addr == NULL) {
        free(address_copy);
        free(sni_override);
        return -1;
    }

    *converted = NULL;

    uint16_t port = address_port(addr);
    if (port == 0)
        port = 853;
    address_set_port(addr, port);

    struct ResolverDotServer server;
    memset(&server, 0, sizeof(server));

    if (address_is_sockaddr(addr)) {
        const struct sockaddr *sa = address_sa(addr);
        socklen_t len = address_sa_len(addr);
        if (sa == NULL || len == 0) {
            free(addr);
            free(address_copy);
            free(sni_override);
            return -1;
        }
        if (len > (socklen_t)sizeof(server.addr[0])) {
            free(addr);
            free(address_copy);
            free(sni_override);
            return -1;
        }
        memcpy(&server.addr[0], sa, len);
        server.addr_len[0] = len;
        server.addr_count = 1;
        if (insecure_override) {
            server.sni_hostname = NULL;
            server.verify_certificate = 0;
            warn("SECURITY WARNING: DoT nameserver '%s' configured without certificate verification; DNS responses may be tampered with", target);
        } else if (sni_override != NULL) {
            server.sni_hostname = sni_override;
            server.verify_certificate = 1;
            sni_override = NULL;
        } else {
            free(addr);
            free(address_copy);
            free(sni_override);
            warn("resolver child: DoT nameserver '%s' must specify a TLS hostname or '/insecure' when using an IP literal", target);
            return -1;
        }
    } else if (address_is_hostname(addr)) {
        if (insecure_override) {
            free(addr);
            free(address_copy);
            free(sni_override);
            warn("resolver child: DoT nameserver '%s' cannot use '/insecure' with a hostname; specify a TLS hostname instead", target);
            return -1;
        }
        const char *hostname = address_hostname(addr);
        if (hostname == NULL) {
            free(addr);
            free(address_copy);
            free(sni_override);
            return -1;
        }
        /* The address is looked up through c-ares once the sandbox is
         * in place, see resolver_child_start_dot_bootstrap(). */
        server.lookup_hostname = strdup(hostname);
        if (server.lookup_hostname == NULL) {
            free(addr);
            free(address_copy);
            free(sni_override);
            return -1;
        }
        server.lookup_port = port;
        if (sni_override != NULL) {
            server.sni_hostname = sni_override;
            sni_override = NULL;
        } else {
            server.sni_hostname = strdup(hostname);
            if (server.sni_hostname == NULL) {
                free(server.lookup_hostname);
                free(addr);
                free(address_copy);
                free(sni_override);
                return -1;
            }
        }
        server.verify_certificate = 1;
    } else {
        free(addr);
        free(address_copy);
        free(sni_override);
        return -1;
    }

    free(addr);
    free(address_copy);
    free(sni_override);

    server.min_tls_version = min_tls_version;

    if (child_dot_server_count == child_dot_server_capacity) {
        size_t new_cap;
        if (child_dot_server_capacity == 0)
            new_cap = 4;
        else if (child_dot_server_capacity > SIZE_MAX / 2) {
            free(server.sni_hostname);
            free(server.lookup_hostname);
            return -1;
        } else
            new_cap = child_dot_server_capacity * 2;
        struct ResolverDotServer *tmp = reallocarray(child_dot_servers, new_cap, sizeof(*tmp));
        if (tmp == NULL) {
            free(server.sni_hostname);
            free(server.lookup_hostname);
            return -1;
        }
        child_dot_servers = tmp;
        child_dot_server_capacity = new_cap;
    }

    /* A server still to be looked up keeps its place in the nameserver
     * list with an empty entry, filled in by
     * resolver_child_apply_nameservers(). */
    char buffer[ADDRESS_BUFFER_SIZE] = "";
    if (server.lookup_hostname == NULL)
        display_sockaddr(&server.addr[0], server.addr_len[0], buffer, sizeof(buffer));
    *converted = strdup(buffer);
    if (*converted == NULL) {
        free(server.sni_hostname);
        free(server.lookup_hostname);
        return -1;
    }

    /* A final dot is no part of the name in a certificate or in SNI */
    size_t sni_len = server.sni_hostname != NULL ?
            strlen(server.sni_hostname) : 0;
    if (sni_len > 1 && server.sni_hostname[sni_len - 1] == '.')
        server.sni_hostname[sni_len - 1] = '\0';

    child_dot_servers[child_dot_server_count] = server;
    child_dot_server_count++;

    return 0;
}

static void
resolver_child_free_dot_servers(void) {
    if (child_dot_servers == NULL) {
        child_dot_server_count = 0;
        child_dot_server_capacity = 0;
        return;
    }

    for (size_t i = 0; i < child_dot_server_count; i++) {
        free(child_dot_servers[i].sni_hostname);
        child_dot_servers[i].sni_hostname = NULL;
        free(child_dot_servers[i].lookup_hostname);
        child_dot_servers[i].lookup_hostname = NULL;
        child_dot_servers[i].addr_count = 0;
    }

    free(child_dot_servers);
    child_dot_servers = NULL;
    child_dot_server_count = 0;
    child_dot_server_capacity = 0;
}

static struct ResolverDotServer *
resolver_child_find_dot_server_sa(const struct sockaddr *addr, ares_socklen_t addrlen) {
    if (addr == NULL || addrlen == 0)
        return NULL;

    for (size_t i = 0; i < child_dot_server_count; i++) {
        struct ResolverDotServer *server = &child_dot_servers[i];
        for (size_t j = 0; j < server->addr_count; j++)
            if (resolver_child_sockaddr_equal(
                        (const struct sockaddr *)&server->addr[j],
                        server->addr_len[j], addr, addrlen))
                return server;
    }

    return NULL;
}

static int
resolver_child_sockaddr_equal(const struct sockaddr *a, ares_socklen_t alen,
        const struct sockaddr *b, ares_socklen_t blen) {
    if (a == NULL || b == NULL)
        return 0;

    if (a->sa_family != b->sa_family)
        return 0;

    switch (a->sa_family) {
        case AF_INET: {
            if (alen < (ares_socklen_t)sizeof(struct sockaddr_in) ||
                    blen < (ares_socklen_t)sizeof(struct sockaddr_in))
                return 0;
            const struct sockaddr_in *a4 = (const struct sockaddr_in *)a;
            const struct sockaddr_in *b4 = (const struct sockaddr_in *)b;
            return a4->sin_port == b4->sin_port &&
                    memcmp(&a4->sin_addr, &b4->sin_addr, sizeof(a4->sin_addr)) == 0;
        }
        case AF_INET6: {
            if (alen < (ares_socklen_t)sizeof(struct sockaddr_in6) ||
                    blen < (ares_socklen_t)sizeof(struct sockaddr_in6))
                return 0;
            const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
            const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
            return a6->sin6_port == b6->sin6_port &&
                    memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(a6->sin6_addr)) == 0;
        }
        default:
            if (alen != blen)
                return 0;
            return memcmp(a, b, alen) == 0;
    }
}

static int
resolver_child_init_dot_ssl_ctx(void) {
    if (child_dot_ssl_ctx != NULL)
        return 0;

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_library_init();
    SSL_load_error_strings();
#else
    if (OPENSSL_init_ssl(0, NULL) != 1)
        return -1;
#endif

    child_dot_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (child_dot_ssl_ctx == NULL)
        return -1;

    if (SSL_CTX_set_default_verify_paths(child_dot_ssl_ctx) != 1) {
        SSL_CTX_free(child_dot_ssl_ctx);
        child_dot_ssl_ctx = NULL;
        return -1;
    }

    /* A library built for a directory of its own finds nothing there. An
     * operator who named other CAs in the environment gets only those. */
    int own_paths = getenv(X509_get_default_cert_file_env()) != NULL ||
            getenv(X509_get_default_cert_dir_env()) != NULL;

    for (size_t i = 0; !own_paths && resolver_cafile_fallbacks[i] != NULL; i++) {
        if (SSL_CTX_load_verify_locations(child_dot_ssl_ctx, resolver_cafile_fallbacks[i], NULL) == 1)
            break;
    }

    for (size_t i = 0; !own_paths && resolver_cadir_fallbacks[i] != NULL; i++) {
        if (SSL_CTX_load_verify_locations(child_dot_ssl_ctx, NULL, resolver_cadir_fallbacks[i]) == 1)
            break;
    }

    SSL_CTX_set_verify(child_dot_ssl_ctx, SSL_VERIFY_PEER, NULL);

    /* Disable TLS session tickets to preserve forward secrecy.
     * Without this, a compromised ticket key could decrypt past sessions. */
    SSL_CTX_set_options(child_dot_ssl_ctx, SSL_OP_NO_TICKET);

#ifdef SSL_OP_NO_RENEGOTIATION
    /* A server that asks for one and then goes quiet would leave the
     * socket writable with nothing to write, and the loop spinning */
    SSL_CTX_set_options(child_dot_ssl_ctx, SSL_OP_NO_RENEGOTIATION);
#endif

#ifdef SSL_OP_ENABLE_KTLS
    /* Kernel TLS, which the system's OpenSSL configuration may turn on,
     * sets options at a socket level the seccomp filter refuses */
    SSL_CTX_clear_options(child_dot_ssl_ctx, SSL_OP_ENABLE_KTLS);
#endif

    return 0;
}

static void
resolver_child_free_dot_ssl_ctx(void) {
    if (child_dot_ssl_ctx != NULL) {
        SSL_CTX_free(child_dot_ssl_ctx);
        child_dot_ssl_ctx = NULL;
    }
}

static struct ResolverChildDotSocket *
resolver_child_dot_socket_get(ares_socket_t fd) {
    struct ResolverChildDotSocket *iter = child_dot_socket_list;
    while (iter != NULL) {
        if (iter->fd == fd)
            return iter;
        iter = iter->next;
    }
    return NULL;
}

static void
resolver_child_dot_socket_detach(ares_socket_t fd) {
    struct ResolverChildDotSocket **iter = &child_dot_socket_list;
    while (*iter != NULL) {
        if ((*iter)->fd == fd) {
            struct ResolverChildDotSocket *cur = *iter;
            *iter = cur->next;
            if (cur->ssl != NULL)
                SSL_free(cur->ssl);
#ifdef RESOLVER_DOT_CHECK_ANSWERS
            free(cur->in);
#endif
            free(cur);
            break;
        }
        iter = &(*iter)->next;
    }
}

static int
resolver_child_dot_socket_attach(ares_socket_t fd, struct ResolverDotServer *server) {
    if (server == NULL)
        return 0;

    if (resolver_child_init_dot_ssl_ctx() < 0)
        return -1;

    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(fd);
    if (sock == NULL) {
        sock = calloc(1, sizeof(*sock));
        if (sock == NULL)
            return -1;
        sock->fd = fd;
        sock->next = child_dot_socket_list;
        child_dot_socket_list = sock;
    } else if (sock->ssl != NULL) {
        SSL_free(sock->ssl);
        sock->ssl = NULL;
    }

    sock->server = server;
    sock->handshake_complete = 0;
    sock->forcing_events = 0;
    sock->base_events = 0;
    sock->handshake_events = EV_READ | EV_WRITE;
    sock->failed = 0;
    sock->waiting = resolver_clock();
#ifdef RESOLVER_DOT_CHECK_ANSWERS
    sock->in_len = 0;
    sock->in_checked = 0;
#endif

    sock->ssl = SSL_new(child_dot_ssl_ctx);
    if (sock->ssl == NULL) {
        resolver_child_dot_socket_detach(fd);
        return -1;
    }

    /* Set minimum TLS version based on server configuration */
    int min_version = TLS1_2_VERSION;
#ifdef TLS1_3_VERSION
    if (server->min_tls_version == DOT_TLS_VERSION_1_3)
        min_version = TLS1_3_VERSION;
#else
    if (server->min_tls_version == DOT_TLS_VERSION_1_3) {
        warn("resolver child: TLS 1.3 requested for DoT upstream but not supported by this OpenSSL build; falling back to TLS 1.2");
        min_version = TLS1_2_VERSION;
    }
#endif
    if (SSL_set_min_proto_version(sock->ssl, min_version) != 1)
        goto error;

    /* c-ares sends a query again from its own buffer, copied each time */
    SSL_set_mode(sock->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_set_connect_state(sock->ssl);
    if (SSL_set_fd(sock->ssl, fd) != 1)
        goto error;

    if (server->sni_hostname != NULL && server->verify_certificate) {
        if (SSL_set_tlsext_host_name(sock->ssl, server->sni_hostname) != 1)
            goto error;
        X509_VERIFY_PARAM *param = SSL_get0_param(sock->ssl);
        if (param != NULL) {
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_host(param, server->sni_hostname, 0) != 1)
                goto error;
        }
        SSL_set_verify(sock->ssl, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_set_verify(sock->ssl, SSL_VERIFY_NONE, NULL);
    }

    return 0;

error:
    sock->failed = 1;
    if (sock->ssl != NULL) {
        SSL_free(sock->ssl);
        sock->ssl = NULL;
    }
    resolver_child_dot_socket_detach(fd);
    return -1;
}

/* What made a TLS call fail with errcode: the OpenSSL error, or for a
 * socket error, which leaves none, the errno it set, if any */
/* How to call the server of a DoT connection in the log */
static const char *
resolver_child_dot_name(const struct ResolverChildDotSocket *sock, char *buf,
        size_t len) {
    const struct ResolverDotServer *server = sock->server;

    if (server->sni_hostname != NULL)
        return server->sni_hostname;

    return display_sockaddr(&server->addr[0], server->addr_len[0], buf, len);
}

static const char *
resolver_child_dot_error(int errcode, int saved_errno, char *buf, size_t len) {
    unsigned long ssl_err = ERR_get_error();

    if (ssl_err != 0)
        ERR_error_string_n(ssl_err, buf, len);
    else if (errcode == SSL_ERROR_SYSCALL && saved_errno != 0)
        snprintf(buf, len, "%s", strerror(saved_errno));
    else if (errcode == SSL_ERROR_SYSCALL)
        snprintf(buf, len, "connection closed by the server");
    else
        snprintf(buf, len, "TLS error %d", errcode);
    ERR_clear_error();

    return buf;
}

static int
resolver_child_dot_ensure_handshake(struct ResolverChildDotSocket *sock) {
    if (sock == NULL || sock->ssl == NULL) {
        errno = ECONNABORTED;
        return -1;
    }

    if (sock->failed) {
        errno = ECONNABORTED;
        return -1;
    }

    if (sock->handshake_complete)
        return 0;

    /* Empty the thread error queue so SSL_get_error()/ERR_get_error()
     * below reflect only this operation (OpenSSL SSL_get_error(3)). */
    ERR_clear_error();
    errno = 0;
    int ret = SSL_do_handshake(sock->ssl);
    int saved_errno = errno;
    if (ret == 1) {
        sock->handshake_complete = 1;
        sock->waiting = 0.0;
        if (sock->forcing_events) {
            resolver_child_watch_fd(child_loop, sock->fd, sock->base_events);
            sock->forcing_events = 0;
        }
        return 0;
    }

    int errcode = SSL_get_error(sock->ssl, ret);
    if (errcode == SSL_ERROR_WANT_READ || errcode == SSL_ERROR_WANT_WRITE) {
        /* Watch only the direction the TLS layer actually needs. A connected
         * socket is almost always writable, so forcing EV_WRITE while merely
         * waiting for the peer's ServerHello (WANT_READ) would spin the event
         * loop at 100% CPU until the handshake timed out. */
        int want = (errcode == SSL_ERROR_WANT_WRITE) ? EV_WRITE : EV_READ;
        if (!sock->forcing_events || sock->handshake_events != want) {
            sock->handshake_events = want;
            sock->forcing_events = 1;
            resolver_child_watch_fd(child_loop, sock->fd, want);
        }
        errno = EWOULDBLOCK;
        return -1;
    }

    char name[ADDRESS_BUFFER_SIZE];

    /* A server given with /insecure may have any certificate */
    if (errcode == SSL_ERROR_SSL && sock->server->verify_certificate) {
        long verify_err = SSL_get_verify_result(sock->ssl);
        if (verify_err != X509_V_OK)
            warn("resolver child: DoT certificate verification failed for %s: %s",
                    resolver_child_dot_name(sock, name, sizeof(name)),
                    X509_verify_cert_error_string(verify_err));
    }

    char buf[256];
    err("resolver child: DoT handshake with %s failed: %s",
            resolver_child_dot_name(sock, name, sizeof(name)),
            resolver_child_dot_error(errcode, saved_errno, buf, sizeof(buf)));
    sock->failed = 1;
    errno = ECONNABORTED;
    return -1;
}

/* c-ares keeps a TCP connection for as long as queries wait on it, even
 * when each of them times out. Fail one that has not answered at all for
 * a while, so that it sends them again on a new one. */
static void
resolver_child_dot_drop_silent(void) {
    struct ResolverChildDotSocket *sock = child_dot_socket_list;
    ev_tstamp now = resolver_clock();

    while (sock != NULL) {
        if (sock->failed || sock->waiting == 0.0 ||
                now - sock->waiting < RESOLVER_DOT_SILENT_TIMEOUT) {
            sock = sock->next;
            continue;
        }
        char name[ADDRESS_BUFFER_SIZE];
        warn("resolver child: no answer from DoT server %s for %.0f "
                "seconds, closing the connection",
                resolver_child_dot_name(sock, name, sizeof(name)),
                RESOLVER_DOT_SILENT_TIMEOUT);
        sock->failed = 1;
        resolver_child_ares_process(sock->fd, ARES_SOCKET_BAD);
        /* c-ares closed it, and maybe others: start again */
        sock = child_dot_socket_list;
    }
}

static ares_socket_t
resolver_child_dot_asocket(int domain, int type, int protocol, void *user_data __attribute__((unused))) {
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    int fd = socket(domain, type, protocol);
    if (fd < 0)
        return fd;

    /* c-ares does not configure sockets created through custom socket
     * functions, so blocking mode must be cleared here. The event loop
     * and the DoT handshake machinery (SSL_ERROR_WANT_READ handling,
     * forced events) require non-blocking sockets; a blocking socket
     * stalls the whole resolver child in connect() or SSL_read(). */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}

static int
resolver_child_dot_aclose(ares_socket_t fd, void *user_data __attribute__((unused))) {
    resolver_child_dot_socket_detach(fd);
    return close(fd);
}

static int
resolver_child_dot_aconnect(ares_socket_t fd, const struct sockaddr *address, ares_socklen_t addrlen, void *user_data __attribute__((unused))) {
    struct ResolverDotServer *server = resolver_child_find_dot_server_sa(address, addrlen);
    if (server != NULL) {
        if (resolver_child_dot_socket_attach(fd, server) < 0) {
            /* A failed TLS setup need not set errno, and an EINPROGRESS
             * left in it would make c-ares wait for a connection that
             * was never started */
            errno = EIO;
            return -1;
        }
    }

    return connect(fd, address, addrlen);
}

#ifdef RESOLVER_DOT_CHECK_ANSWERS
/* For an answer it cannot parse c-ares closes the connection, which all the
 * lookups under way share, and counts a try against each of them. Leave
 * such an answer out, so that only its own lookup times out, and copy as
 * much of the good ones to buffer as fits. */
static size_t
resolver_child_dot_pass_answers(struct ResolverChildDotSocket *sock,
        void *buffer, size_t len) {
    while (sock->in_len - sock->in_checked >= 2) {
        uint8_t *msg = sock->in + sock->in_checked;
        size_t msg_len = 2 + ((size_t)msg[0] << 8 | msg[1]);
        ares_dns_record_t *record = NULL;

        if (sock->in_len - sock->in_checked < msg_len)
            break;
        if (ares_dns_parse(msg + 2, msg_len - 2, 0, &record) == ARES_SUCCESS) {
            sock->in_checked += msg_len;
        } else {
            info("resolver child: DoT answer that cannot be parsed ignored");
            sock->in_len -= msg_len;
            memmove(msg, msg + msg_len, sock->in_len - sock->in_checked);
        }
        ares_dns_record_destroy(record);
    }

    if (len > sock->in_checked)
        len = sock->in_checked;
    if (len == 0)
        return 0;
    memcpy(buffer, sock->in, len);
    sock->in_checked -= len;
    sock->in_len -= len;
    memmove(sock->in, sock->in + len, sock->in_len);
    /* The socket itself would not tell of what is left here */
    if (sock->in_checked > 0)
        ev_feed_fd_event(child_loop, sock->fd, EV_READ);

    return len;
}
#endif

static ares_ssize_t
resolver_child_dot_arecvfrom(ares_socket_t fd, void *buffer, size_t len, int flags,
        struct sockaddr *addr, ares_socklen_t *addrlen, void *user_data __attribute__((unused))) {
    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(fd);
    if (sock == NULL || sock->server == NULL)
        return recvfrom(fd, buffer, len, flags, addr, addrlen);

    if (sock->failed) {
        errno = ECONNABORTED;
        return -1;
    }

    if (!sock->handshake_complete) {
        if (resolver_child_dot_ensure_handshake(sock) < 0)
            return -1;
    }

#ifdef RESOLVER_DOT_CHECK_ANSWERS
    if (sock->in == NULL &&
            (sock->in = malloc(RESOLVER_DOT_IN_SIZE)) == NULL) {
        errno = ENOMEM;
        return -1;
    }
    size_t passed = resolver_child_dot_pass_answers(sock, buffer, len);
    if (passed > 0)
        return (ares_ssize_t)passed;
    /* At most the start of one answer is left, so a whole record fits */
    uint8_t *to = sock->in + sock->in_len;
    size_t room = RESOLVER_DOT_IN_SIZE - sock->in_len;
#else
    uint8_t *to = buffer;
    size_t room = len;
#endif
    ERR_clear_error();
    errno = 0;
    int ret = SSL_read(sock->ssl, to, room > INT_MAX ? INT_MAX : (int)room);
    int saved_errno = errno;
    if (ret > 0) {
        sock->waiting = 0.0;
#ifdef RESOLVER_DOT_CHECK_ANSWERS
        sock->in_len += (size_t)ret;
        passed = resolver_child_dot_pass_answers(sock, buffer, len);
        if (passed == 0) {
            errno = EWOULDBLOCK;
            return -1;
        }
        return (ares_ssize_t)passed;
#else
        return ret;
#endif
    }

    int errcode = SSL_get_error(sock->ssl, ret);
    if (errcode == SSL_ERROR_WANT_READ || errcode == SSL_ERROR_WANT_WRITE) {
        errno = EWOULDBLOCK;
        return -1;
    }

    if (errcode == SSL_ERROR_ZERO_RETURN) {
        /* Clean TLS shutdown by peer */
        sock->failed = 1;
        return 0;
    }

    char buf[256];
    char name[ADDRESS_BUFFER_SIZE];
    err("resolver child: DoT read from %s failed: %s",
            resolver_child_dot_name(sock, name, sizeof(name)),
            resolver_child_dot_error(errcode, saved_errno, buf, sizeof(buf)));
    sock->failed = 1;
    errno = ECONNABORTED;
    return -1;
}

static ares_ssize_t
resolver_child_dot_asendv(ares_socket_t fd, const struct iovec *iov, int iovcnt, void *user_data __attribute__((unused))) {
    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(fd);
    if (sock == NULL || sock->server == NULL)
        return writev(fd, iov, iovcnt);

    if (sock->failed) {
        errno = ECONNABORTED;
        return -1;
    }

    if (!sock->handshake_complete) {
        if (resolver_child_dot_ensure_handshake(sock) < 0)
            return -1;
    }

    size_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (total > SIZE_MAX - iov[i].iov_len) {
            errno = EMSGSIZE;
            return -1;
        }
        total += iov[i].iov_len;
    }

    if (total == 0)
        return 0;

    if (total > INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }

    uint8_t stack_buf[512];
    uint8_t *buf = stack_buf;
    int use_heap = 0;
    if (total > sizeof(stack_buf)) {
        buf = malloc(total);
        if (buf == NULL)
            return -1;
        use_heap = 1;
    }

    size_t offset = 0;
    for (int i = 0; i < iovcnt; i++) {
        memcpy(buf + offset, iov[i].iov_base, iov[i].iov_len);
        offset += iov[i].iov_len;
    }

    ERR_clear_error();
    errno = 0;
    int ret = SSL_write(sock->ssl, buf, (int)total);
    int saved_errno = errno;
    if (use_heap)
        free(buf);

    if (sock->waiting == 0.0)
        sock->waiting = resolver_clock();
    if (ret > 0)
        return ret;

    int errcode = SSL_get_error(sock->ssl, ret);
    if (errcode == SSL_ERROR_WANT_READ || errcode == SSL_ERROR_WANT_WRITE) {
        errno = EWOULDBLOCK;
        return -1;
    }

    char errbuf[256];
    char name[ADDRESS_BUFFER_SIZE];
    err("resolver child: DoT write to %s failed: %s",
            resolver_child_dot_name(sock, name, sizeof(name)),
            resolver_child_dot_error(errcode, saved_errno, errbuf, sizeof(errbuf)));
    sock->failed = 1;
    errno = ECONNABORTED;
    return -1;
}

static const struct ares_socket_functions resolver_child_dot_socket_functions = {
    .asocket = resolver_child_dot_asocket,
    .aclose = resolver_child_dot_aclose,
    .aconnect = resolver_child_dot_aconnect,
    .arecvfrom = resolver_child_dot_arecvfrom,
    .asendv = resolver_child_dot_asendv,
};

static void
resolver_child_maybe_free_query(struct ResolverChildQuery *query) {
    if (query == NULL) {
        err("resolver child: maybe_free_query called with NULL query");
        return;
    }

    if (query->pending_v4 == 0 && query->pending_v6 == 0 &&
            (query->callback_completed || query->cancelled)) {

        /* Check if already marked to prevent duplicate free */
        if (query->marked_for_free) {
            debug_log("resolver child: query_id=%u already marked for free, skipping", query->id);
            return;
        }

        debug_log("resolver child: MARKING query_id=%u for deferred free (callback_completed=%d cancelled=%d)",
                  query->id, query->callback_completed, query->cancelled);

        query->marked_for_free = 1;

        if (query->answered_early && !query->cancelled && !child_shutting_down)
            resolver_child_send(RESOLVER_CMD_DONE, query->id, NULL, 0);

        /* Move the query onto the deferred free list, taking it off the
         * active list first so it lives on exactly one list. During normal
         * operation it was already removed in process_callback/cancel (so
         * this is a no-op), but when the final callback fires from
         * ares_destroy() during shutdown the query is still on child_queries;
         * removing it here prevents both a leak (an orphan that shutdown_dns
         * would never free) and a double free. Freeing stays deferred so a
         * later c-ares callback with the same pointer cannot use freed
         * memory. */
        resolver_child_remove_query(query);
        query->next = child_queries_to_free;
        child_queries_to_free = query;

        /* Schedule a timer to free queries outside c-ares callbacks. During
         * shutdown the event loop is no longer running and shutdown_dns frees
         * the deferred list directly, so the timer would never fire. */
        if (!child_shutting_down && !ev_is_active(&child_deferred_free_timer)) {
            ev_timer_set(&child_deferred_free_timer, 0.0, 0.0);
            ev_timer_start(child_loop, &child_deferred_free_timer);
        }
    }
}

/* Whether this host has a route to an address: connect() on a UDP socket
 * looks one up and sends nothing. A link-local address from the DNS says
 * nothing about the interface it is on. */
static int
resolver_child_has_route(const struct Address *addr) {
    struct sockaddr_storage ss;
    socklen_t len = (socklen_t)address_sa_len(addr);
    int fd, routed;

    memset(&ss, 0, sizeof(ss));
    memcpy(&ss, address_sa(addr), len);
    if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

        if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr))
            return 0;
        sin6->sin6_port = htons(9);
    } else {
        ((struct sockaddr_in *)&ss)->sin_port = htons(9);
    }

    fd = socket(ss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;
    routed = connect(fd, (struct sockaddr *)&ss, len) == 0;
    close(fd);

    return routed;
}

static int
resolver_child_address_family(const struct Address *addr) {
    return address_sa(addr)->sa_family;
}

/* Whether the first address of a family that answered can be reached */
static int
resolver_child_family_has_route(const struct ResolverChildQuery *query,
        int family) {
    for (size_t i = 0; i < query->response_count; i++)
        if (resolver_child_address_family(query->responses[i]) == family)
            return resolver_child_has_route(query->responses[i]);

    return 0;
}

/* The family to take the answer from, or AF_UNSPEC while that depends on a
 * lookup still running, or when there is no address. The one the mode
 * prefers, or without a preference the first to answer, unless this host
 * has no route to it and the other one is of use. */
static int
resolver_child_choose_family(const struct ResolverChildQuery *query) {
    int v6_first = query->resolv_mode == RESOLV_MODE_IPV6_ONLY ||
            query->resolv_mode == RESOLV_MODE_IPV6_FIRST;

    if (query->resolv_mode == RESOLV_MODE_DEFAULT && query->response_count > 0)
        v6_first = resolver_child_address_family(query->responses[0]) ==
                AF_INET6;

    int first = v6_first ? AF_INET6 : AF_INET;
    int other = v6_first ? AF_INET : AF_INET6;
    size_t first_count = v6_first ? query->ipv6_response_count :
            query->ipv4_response_count;
    size_t other_count = v6_first ? query->ipv4_response_count :
            query->ipv6_response_count;
    int first_pending = v6_first ? query->pending_v6 : query->pending_v4;
    int other_pending = v6_first ? query->pending_v4 : query->pending_v6;

    if (first_count > 0 && ((other_count == 0 && !other_pending) ||
                resolver_child_family_has_route(query, first)))
        return first;
    if (first_pending)
        return AF_UNSPEC;
    if (other_count > 0 && (first_count == 0 ||
                resolver_child_family_has_route(query, other)))
        return other;
    if (other_pending)
        return AF_UNSPEC;

    /* No route to either: connecting to the first will say why */
    return first_count > 0 ? first : AF_UNSPEC;
}

static void
resolver_child_maybe_process_callback(struct ResolverChildQuery *query) {
    if (query == NULL)
        return;

    if (query->callback_completed || query->cancelled)
        return;

    int family = resolver_child_choose_family(query);
    if (family != AF_UNSPEC || (!query->pending_v4 && !query->pending_v6))
        resolver_child_process_callback(query, family);
}

/*
 * Compare two Address pointers for qsort.  Orders by address family
 * (AF_INET before AF_INET6), then by raw IP bytes.  NULL and non-sockaddr
 * entries sort to the end.
 */
static int
resolver_child_compare_addresses(const void *a, const void *b) {
    const struct Address *addr_a = *(const struct Address *const *)a;
    const struct Address *addr_b = *(const struct Address *const *)b;

    /* Push NULLs and non-sockaddrs to the end */
    int valid_a = (addr_a != NULL && address_is_sockaddr(addr_a));
    int valid_b = (addr_b != NULL && address_is_sockaddr(addr_b));
    if (!valid_a && !valid_b) return 0;
    if (!valid_a) return 1;
    if (!valid_b) return -1;

    const struct sockaddr *sa_a = address_sa(addr_a);
    const struct sockaddr *sa_b = address_sa(addr_b);
    if (sa_a == NULL && sa_b == NULL) return 0;
    if (sa_a == NULL) return 1;
    if (sa_b == NULL) return -1;

    /* Sort by family first */
    if (sa_a->sa_family != sa_b->sa_family)
        return (sa_a->sa_family < sa_b->sa_family) ? -1 : 1;

    if (sa_a->sa_family == AF_INET) {
        const struct sockaddr_in *in_a = (const struct sockaddr_in *)sa_a;
        const struct sockaddr_in *in_b = (const struct sockaddr_in *)sa_b;
        return memcmp(&in_a->sin_addr, &in_b->sin_addr,
                sizeof(in_a->sin_addr));
    }

    if (sa_a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6_a = (const struct sockaddr_in6 *)sa_a;
        const struct sockaddr_in6 *in6_b = (const struct sockaddr_in6 *)sa_b;
        return memcmp(&in6_a->sin6_addr, &in6_b->sin6_addr,
                sizeof(in6_a->sin6_addr));
    }

    return 0;
}

static void
resolver_child_dns_query_v4_cb(void *arg, int status, int timeouts __attribute__((unused)), struct ares_addrinfo *result) {
    struct ResolverChildQuery *query = (struct ResolverChildQuery *)arg;

    if (query == NULL) {
        err("resolver child: v4 callback received NULL query pointer");
        if (result != NULL)
            ares_freeaddrinfo(result);
        return;
    }

    resolver_child_handle_addrinfo(query, status, result, AF_INET);
}

static void
resolver_child_dns_query_v6_cb(void *arg, int status, int timeouts __attribute__((unused)), struct ares_addrinfo *result) {
    struct ResolverChildQuery *query = (struct ResolverChildQuery *)arg;

    if (query == NULL) {
        err("resolver child: v6 callback received NULL query pointer");
        if (result != NULL)
            ares_freeaddrinfo(result);
        return;
    }

    resolver_child_handle_addrinfo(query, status, result, AF_INET6);
}

static void
resolver_child_handle_addrinfo(struct ResolverChildQuery *query, int status, struct ares_addrinfo *result, int family) {
    size_t responses_added = 0;

    if (query == NULL) {
        err("resolver child: handle_addrinfo received NULL query, status=%d family=%d", status, family);
        if (result != NULL)
            ares_freeaddrinfo(result);
        return;
    }

    debug_log("resolver child: handle_addrinfo START query_id=%u family=%d status=%d pending_v4=%d pending_v6=%d callback_completed=%d",
              query->id, family, status, query->pending_v4, query->pending_v6, query->callback_completed);

    if (query->cancelled) {
        debug_log("resolver child: query_id=%u cancelled, ignoring response family=%d status=%d",
                query->id, family, status);
    } else if (status == ARES_SUCCESS && result != NULL) {
        size_t family_count = family == AF_INET ?
                query->ipv4_response_count : query->ipv6_response_count;

        for (struct ares_addrinfo_node *node = result->nodes; node != NULL; node = node->ai_next) {
            if (node->ai_family != family || node->ai_addr == NULL)
                continue;

            /* Limit DNS responses to prevent memory exhaustion from
             * malicious servers. Each family has its own limit, so that
             * the addresses of one cannot crowd out those of the other,
             * which ipv4_first and ipv6_first rely on. */
            if (family_count + responses_added >= RESOLVER_MAX_DNS_RESPONSES) {
                err("resolver child: more than %zu addresses of a family for %s, ignoring the others",
                    (size_t)RESOLVER_MAX_DNS_RESPONSES,
                    query->hostname != NULL ? query->hostname : "a name");
                break;
            }

            struct Address *response = new_address_sa(node->ai_addr, (socklen_t)node->ai_addrlen);
            if (response == NULL) {
                err("resolver child: failed to allocate memory for DNS query result address");
                continue;
            }

            struct Address **tmp = reallocarray(query->responses,
                    query->response_count + 1, sizeof(struct Address *));
            if (tmp == NULL) {
                err("resolver child: failed to expand DNS response list");
                free(response);
                break;
            }

            query->responses = tmp;
            query->responses[query->response_count++] = response;
            responses_added++;
        }
    } else if (status != ARES_ENOTFOUND && status != ARES_ENODATA && status != ARES_EDESTRUCTION) {
        info("resolver child: lookup of %s failed: %s",
                query->hostname != NULL ? query->hostname : "a name",
                ares_strerror(status));
    }

    if (result != NULL)
        ares_freeaddrinfo(result);

    if (family == AF_INET)
        query->ipv4_response_count += responses_added;
    else
        query->ipv6_response_count += responses_added;

    /* Save query ID early to avoid any use-after-free */
    uint32_t saved_query_id = query->id;

    if (family == AF_INET) {
        debug_log("resolver child: query_id=%u marking v4 complete", saved_query_id);
        query->pending_v4 = 0;
    } else {
        debug_log("resolver child: query_id=%u marking v6 complete", saved_query_id);
        query->pending_v6 = 0;
    }

    debug_log("resolver child: query_id=%u calling maybe_process_callback (pending_v4=%d pending_v6=%d)",
              saved_query_id, query->pending_v4, query->pending_v6);
    resolver_child_maybe_process_callback(query);

    debug_log("resolver child: query_id=%u calling maybe_free_query", saved_query_id);
    resolver_child_maybe_free_query(query);

    debug_log("resolver child: query_id=%u handle_addrinfo END", saved_query_id);
}
