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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <limits.h>
#include <sys/wait.h>
#include "loop.h"
#include <time.h>
#include <sys/time.h>
#include <strings.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <sys/uio.h>
#include <sys/queue.h>
#include <ares.h>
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
/* Sent while lookups wait for name servers that do not answer, so that the
 * main process does not take the resolver for one that hangs */
#define RESOLVER_CMD_ALIVE     9u
#define RESOLVER_ALIVE_INTERVAL 5.0

#define RESOLVER_MAX_HOSTNAME_LEN    1023
#define RESOLVER_IPC_MAX_PAYLOAD     4096
#define RESOLVER_IPC_FRAMES_PER_READ      64
/* Frames of the child that do nothing tolerated in a second: answers to
 * no query, malformed ones, messages over the log cap. A genuine child
 * sends answers to queries given up long ago, as many at once as
 * max_concurrent_queries allows, 512 by default; one sending more is
 * taken for compromised and replaced, as a child forked anew from the main
 * process is not. */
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

struct ResolvQuery {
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
    /* Times on monotonic_now() */
    double asked;        /* when the first client asked */
    double answered;     /* when answered early, see resolver_answered */
    int ask_mode;           /* resolv_mode, or for the only family needed */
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
    char *sni_hostname;     /* NULL to accept any certificate (/insecure) */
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
    double waiting;      /* since when nothing came back, or 0 */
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
/* A connection to a name server that waits this long is given up: c-ares
 * keeps one for as long as queries wait on it, even when each of them times
 * out, and sends the new ones on it */
#define RESOLVER_SILENT_TIMEOUT 5.0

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
static int resolver_is_child;   /* which goes on with the keys above */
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

static int
resolver_same_name(const struct ResolverPending *pending, const char *hostname,
        size_t len, int mode, uint32_t hash) {
    return pending->resolv_mode == mode && pending->host_hash == hash &&
            pending->hostname_len == len &&
            memcmp(pending->hostname, hostname, len) == 0;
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
        if (iter->affinity_seed == affinity_seed &&
                resolver_same_name(iter, hostname, len, mode, hash))
            return iter;
        iter = iter->next_host;
    }
    return NULL;
}

/* Waits for answers, and for room while there are queries to send */
static struct loop_io resolver_ipc_watcher;
/* Queries not sent yet because the IPC socket was full, oldest first */
static struct ResolverPending *resolver_unsent_head = NULL;
static struct ResolverPending **resolver_unsent_tail = &resolver_unsent_head;
/* Some systems, macOS 15 among them, report a full AF_UNIX datagram
 * socket as writable, so a socket found writable that takes nothing gives
 * way to a timer rather than spin. */
#define RESOLVER_SEND_RETRY_DELAY 0.01
static struct loop_timer resolver_send_retry_timer;
static struct loop *resolver_loop_ref = NULL;
static char **resolver_saved_nameservers = NULL;
static char **resolver_saved_search = NULL;
static int resolver_saved_dnssec_mode = DEFAULT_DNSSEC_VALIDATION_MODE;
static unsigned int resolver_saved_cache_ttl;
static int resolver_saved_mode = RESOLV_MODE_IPV4_ONLY;
/* resolv.conf as it was when the resolver process, which reads it only
 * then, was started */
static struct stat resolver_saved_conf;

/* Frames of the resolver that did nothing, and the second they came in */
static double useless_second;
static unsigned int useless_frames;

static int resolver_restart_in_progress = 0;
/* Delay before retrying a restart that was throttled or that failed. The
 * retry runs from the event loop so a crash-looping or unstartable child
 * never blocks the proxy and never leaves the resolver permanently down.
 * The delay doubles at each retry, up to the maximum, while the children
 * keep dying, and is back to the first one after a child lived. */
#define RESOLVER_RESTART_RETRY_DELAY 1.0
#define RESOLVER_RESTART_MAX_DELAY 30.0
static double resolver_restart_delay = RESOLVER_RESTART_RETRY_DELAY;
static struct timespec resolver_last_restart;
/* How long the child waits for room on the IPC socket before giving up on
 * a result frame: at most TIMEOUT without progress and TOTAL in all. It
 * pauses PAUSE when the socket polled writable yet still refused it. */
#define RESOLVER_CHILD_SEND_TIMEOUT_MS 1000
#define RESOLVER_CHILD_SEND_TOTAL_MS 5000
#define RESOLVER_CHILD_SEND_PAUSE_MS 10
static struct loop_timer resolver_restart_timer;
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
static struct loop_timer resolver_overdue_timer;
static int resolver_overdue_timer_active = 0;
/* When the child last sent something, or was started */
static double resolver_heard = 0.0;
/* Queries answered while the child still looks up their other address
 * family, linked by next_host: kept until it reports the lookup done, so
 * that they still count against the DNS limits */
static struct ResolverPending *resolver_answered = NULL;
/* What the clients of a failed lookup are told, while they are */
static const char *resolver_error = NULL;
static struct ResolverPending *resolver_pending_restart_list = NULL;
static struct ResolverDotServer *child_dot_servers = NULL;
static size_t child_dot_server_count = 0;
static SSL_CTX *child_dot_ssl_ctx = NULL;
static double child_dot_ssl_ctx_made;
/* The certificate authorities are read again after a certificate did not
 * verify, but no sooner than this after the last time */
#define RESOLVER_DOT_CA_INTERVAL 5.0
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
static void resolver_ipc_cb(struct loop *loop, struct loop_io *w, int revents);
static int resolver_process_datagram(const uint8_t *buffer, ssize_t len);
static int resolver_handle_result(uint32_t id, const uint8_t *payload, size_t payload_len);
static int resolver_handle_early_result(uint32_t, const uint8_t *, size_t);
static int resolver_handle_done(uint32_t);
static int resolver_handle_log(uint32_t, const uint8_t *, size_t);
static int resolver_frame_useless(struct loop *);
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
static void resolver_child_setup_dns(struct loop *loop, char **nameservers,
        char **search_domains, int dnssec_mode, unsigned int cache_ttl);
static void resolver_child_shutdown_dns(struct loop *loop);
static void resolver_child_ipc_cb(struct loop *loop, struct loop_io *w, int revents);
static void resolver_child_orphan_cb(struct loop *loop, struct loop_timer *w);
static void resolver_child_listen(struct loop *loop);
static void resolver_child_submit_query(uint32_t id, int mode,
        uint32_t affinity_seed, const char *hostname, size_t hostname_len);
static void resolver_child_send_result(uint32_t id, const struct Address *address, int status);
static void resolver_child_send_answer(uint32_t, uint32_t,
        const struct Address *, int);
static int resolver_child_send(uint32_t, uint32_t, const uint8_t *, size_t);
static void resolver_child_free_query(struct ResolverChildQuery *query);
static void resolver_child_dns_timeout_cb(struct loop *loop, struct loop_timer *w);
static void resolver_child_dot_apply_cb(struct loop *loop, struct loop_timer *w);
static void resolver_child_use_dot_socket_functions(void);
static void resolver_child_schedule_timeout(struct loop *loop);
static void resolver_child_dot_drop_silent(void);
static void resolver_child_tcp_silent_cb(struct loop *, struct loop_timer *);
static void resolver_child_cares_io_cb(struct loop *loop, struct loop_io *w, int revents);
static void resolver_child_process_fd(ares_socket_t read_fd, ares_socket_t write_fd);
static void resolver_child_sock_state_cb(void *data, ares_socket_t socket_fd, int readable, int writable);
static void resolver_child_watch_fd(struct loop *loop, ares_socket_t fd, int events);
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
static size_t resolver_child_start_dot_bootstrap(struct loop *loop);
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
static struct loop *child_loop = NULL;
static ares_channel child_channel = NULL;
/* For a name sent with a final dot, such as one a client asked a '*'
 * entry for: looked up as it is, never with the search domains */
static ares_channel child_channel_as_is = NULL;
static int child_shutting_down = 0;
static int child_stopping = 0;
static struct loop_io child_ipc_watcher;
/* How often a resolver process on a datagram socket looks whether the main
 * process is still there */
#ifndef RESOLVER_ORPHAN_CHECK
#define RESOLVER_ORPHAN_CHECK 60.0
#endif
static struct loop_timer child_orphan_timer;
static struct loop_timer child_dns_timeout_watcher;
static struct loop_timer child_dot_apply_timer;
/* One per socket c-ares asked to watch, with no fixed limit: c-ares 1.34.6
 * opens a new UDP socket for each query sent to a server that has failed.
 * They are in lists by descriptor, as there may be thousands. */
struct resolver_child_cares_io {
    struct loop_io watcher;
    struct loop_timer silent; /* since when an answer over TCP is waited for */
    int tcp;                /* without TLS, which has a check of its own */
    ares_socket_t fd;
    int events;
    SLIST_ENTRY(resolver_child_cares_io) entries;
};
#define DNS_WATCHER_LISTS 1024
static SLIST_HEAD(dns_watcher_list, resolver_child_cares_io)
    child_dns_watchers[DNS_WATCHER_LISTS];

struct ResolverChildQuery {
    uint32_t id;
    int resolv_mode;
    uint32_t affinity_seed;
    size_t response_count;
    struct Address **responses;
    size_t ipv4_response_count;
    size_t ipv6_response_count;
    int ipv4_has_route;     /* Whether this host has one to its addresses */
    int ipv6_has_route;
    int callback_completed;
    int pending_v4;
    int pending_v6;
    int answered_early;   /* Answered while a family was still looked up */
    int status;           /* What went wrong, for a query without address */
    char *hostname;
};

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
struct ResolverChildQuery *
resolver_fuzz_query_create(void) {
    /* Without a key each answer would wait for memory to be sealed */
    if (resolver_ipc_crypto.seal_ctx == NULL &&
            (ipc_crypto_system_init() < 0 ||
             ipc_crypto_channel_init(&resolver_ipc_crypto,
                 RESOLVER_IPC_CHANNEL_ID, IPC_CRYPTO_ROLE_CHILD) < 0))
        abort();

    return calloc(1, sizeof(struct ResolverChildQuery));
}

void
resolver_fuzz_query_set_id(struct ResolverChildQuery *query, uint32_t id) {
    query->id = id;
}

void
resolver_fuzz_query_configure(struct ResolverChildQuery *query,
        int shutting_down, int pending_v4, int pending_v6,
        int callback_completed) {
    child_shutting_down = shutting_down;
    query->pending_v4 = pending_v4;
    query->pending_v6 = pending_v6;
    query->callback_completed = callback_completed;
}

void
resolver_fuzz_query_free(struct ResolverChildQuery *query) {
    resolver_child_free_query(query);
}

void
resolver_fuzz_handle_addrinfo(struct ResolverChildQuery *query,
        int status, struct ares_addrinfo *result, int family) {
    int other_pending = family == AF_INET ? query->pending_v6 :
            query->pending_v4;

    resolver_child_handle_addrinfo(query, status, result, family);
    /* The last lookup of a query frees it */
    if (other_pending)
        resolver_child_free_query(query);
}
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

static void
resolver_stat_conf(struct stat *st) {
    memset(st, 0, sizeof(*st));
    if (stat("/etc/resolv.conf", st) < 0)
        memset(st, 0, sizeof(*st));
}

int
resolv_init(struct loop *loop, char **nameservers, char **search, int mode,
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
    /* Within the same second it may change again without a trace: have the
     * next reload take it as changed */
    time_t age = time(NULL) - resolver_saved_conf.st_ctime;
    if (age >= -1 && age <= 1)
        resolver_saved_conf.st_size = -1;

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
        resolver_is_child = 1;
        /* Close the inherited descriptors first and only then detach the
         * parent's logging state: the detach opens this child's own
         * syslog connection, which has to survive the cleanup, and it
         * must run before anything logs, or the message would go to a
         * closed IPC socket and be lost. */
        int child_fd = fd_child_setup(sockets[1]);
        int setup_errno = errno;
        logger_post_fork_child_disinherit();
        if (child_fd < 0) {
            err("resolver child: failed to set up IPC socket: %s",
                    strerror(setup_errno));
            resolver_child_exit(EXIT_FAILURE);
        }
        fd_child_lower_limit();
        resolver_child_main(child_fd, nameservers, search, mode,
                dnssec_mode, cache_ttl);
    }

    close(sockets[1]);

    resolver_sock = sockets[0];
    resolver_pid = pid;
    resolver_heard = monotonic_now();
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    if (resolver_rights_limited)
        resolv_parent_capsicum_limit_rights();
#endif

    loop_io_init(&resolver_ipc_watcher, resolver_ipc_cb, resolver_sock, LOOP_READ);
    loop_io_start(loop, &resolver_ipc_watcher);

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
    if (capsicum_limit_ipc(resolver_sock) < 0)
        warn("resolver: parent cap_rights_limit failed: %s", strerror(errno));
#endif
}

void
resolv_shutdown(struct loop *loop) {
    resolver_cancel_scheduled_restart();
    if (resolver_overdue_timer_active) {
        loop_timer_stop(loop, &resolver_overdue_timer);
        resolver_overdue_timer_active = 0;
    }
    loop_timer_stop(loop, &resolver_send_retry_timer);

    int restarting = resolver_restart_in_progress;

    if (resolver_sock >= 0) {
        loop_io_stop(loop, &resolver_ipc_watcher);
        /* A datagram socket, used where there is no SOCK_SEQPACKET as on
         * macOS, does not tell the child that this end is closed. A socket
         * being replaced may be dead. */
        if (!restarting)
            resolver_send_message(RESOLVER_CMD_SHUTDOWN, 0, NULL, 0);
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
             * one still looking up the hostname of a dot:// nameserver,
             * does not see the closed socket yet. Signal it so shutdown
             * does not wait for that lookup to end. One being
             * replaced is killed outright and reaped when SIGCHLD
             * comes: a child that closed its socket and ignores SIGTERM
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
        resolver_pending_restart_list = resolver_detach_pending_queries();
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
    struct ResolvQuery *handle = NULL;
    struct ResolverPending *new_pending = NULL;

    if (resolver_sock < 0 || hostname == NULL)
        goto fail;

    size_t hostname_len = strlen(hostname);
    if (hostname_len == 0 || hostname_len > RESOLVER_MAX_HOSTNAME_LEN)
        goto fail;

    handle = calloc(1, sizeof(*handle));
    if (handle == NULL) {
        err("Failed to allocate memory for DNS query callback data.");
        goto fail;
    }

    handle->client_cb = client_cb;
    handle->client_free_cb = client_free_cb;
    handle->client_cb_data = client_cb_data;

    uint32_t host_hash = resolver_hostname_hash(hostname, hostname_len, mode);

    struct ResolverPending *pending = resolver_find_pending_host(hostname, hostname_len,
            mode, host_hash, affinity_seed);
    if (pending != NULL) {
        handle->next_client = pending->clients;
        pending->clients = handle;
        return handle;
    }

    new_pending = calloc(1, sizeof(*new_pending));
    if (new_pending == NULL) {
        err("Failed to allocate resolver pending entry");
        goto fail;
    }

    new_pending->hostname = malloc(hostname_len + 1);
    if (new_pending->hostname == NULL) {
        err("malloc failed while queuing DNS query");
        goto fail;
    }
    memcpy(new_pending->hostname, hostname, hostname_len);
    new_pending->hostname[hostname_len] = '\0';

    new_pending->hostname_len = hostname_len;
    /* The resolver process knows the default mode, which a reload may
     * change while the name is looked up */
    new_pending->resolv_mode = mode;
    new_pending->ask_mode = mode;
    /* The name was answered while its other address family is still looked
     * up, for seconds if nothing answers that: do without it this time, or
     * these lookups use up the DNS limits */
    for (struct ResolverPending *iter = resolver_answered; iter != NULL;
            iter = iter->next_host)
        if (resolver_same_name(iter, hostname, hostname_len, mode,
                    host_hash)) {
            new_pending->ask_mode = iter->ask_mode;
            break;
        }
    new_pending->affinity_seed = affinity_seed;
    new_pending->host_hash = host_hash;
    new_pending->asked = monotonic_now();
    new_pending->clients = handle;

    /* Assign a query id unique among in-flight queries so an incoming RESULT
     * is never mis-routed to a different pending (resolver_take_query matches
     * on id alone). 64 retries makes a residual collision astronomically
     * unlikely at any concurrency. */
    new_pending->id = arc4random();
    for (int tries = 0;
            (new_pending->id == 0 || resolver_query_id_in_use(new_pending->id))
                && tries < 64;
            tries++)
        new_pending->id = arc4random();

    resolver_attach_query(new_pending);
    if (resolver_submit_query(new_pending) < 0) {
        resolver_remove_pending(new_pending);
        goto fail;
    }

    return handle;

fail:
    if (client_cb != NULL)
        client_cb(NULL, client_cb_data);
    if (client_free_cb != NULL)
        client_free_cb(client_cb_data);
    if (new_pending != NULL)
        free(new_pending->hostname);
    free(new_pending);
    free(handle);
    return NULL;
}

/* Drop the answer to a query. The lookup itself keeps running in the
 * resolver child, which has no way to stop it, so the handle is kept and
 * its free callback only runs once the child reports the lookup done:
 * callers that count lookups in flight release them there. */
void
resolv_cancel(struct ResolvQuery *handle) {
    if (handle != NULL)
        handle->client_cb = NULL;
}

/* Give up the queries left unanswered, or never reported done, for too
 * long, and stop checking once none is left */
static void
resolver_overdue_cb(struct loop *loop, struct loop_timer *w) {
    /* The next check comes after the answers that wait are read */
    if (loop_io_ready(loop, &resolver_ipc_watcher, LOOP_READ))
        return;

    double now = monotonic_now();
    struct ResolverPending *expired = NULL;
    struct ResolverPending *unanswered = NULL;
    int remaining = 0;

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

    resolver_free_pending_list(expired, 0);
    if (unanswered != NULL) {
        size_t others = 0;

        for (struct ResolverPending *pending = unanswered->next_host;
                pending != NULL; pending = pending->next_host)
            others++;
        warn("No answer from the resolver for %s and %zu more after "
                "%.0f seconds, giving up", unanswered->hostname, others,
                RESOLVER_ANSWER_TIMEOUT);
    }
    int silent = unanswered != NULL &&
            now - resolver_heard >= RESOLVER_ANSWER_TIMEOUT;
    resolver_free_pending_list(unanswered, 1);

    if (!remaining) {
        loop_timer_stop(loop, w);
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
    if (resolver_overdue_timer_active)
        return;

    loop_timer_init(&resolver_overdue_timer, resolver_overdue_cb,
            RESOLVER_OVERDUE_CHECK, RESOLVER_OVERDUE_CHECK);
    loop_timer_start(resolver_loop_ref, &resolver_overdue_timer);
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

    uint8_t frame[RESOLVER_IPC_MAX_FRAME];
    size_t frame_len;
    /* Without memory for a new key nothing is sent, and the next try
     * starts over, as when the kernel has none */
    if (ipc_crypto_seal(&resolver_ipc_crypto, plain, sizeof(header) + payload_len,
            frame, sizeof(frame), &frame_len) < 0)
        return 1;

    ssize_t written;

    do {
        written = send(resolver_sock, frame, frame_len, resolver_send_flags);
    } while (written < 0 && errno == EINTR);

    if (written == (ssize_t)frame_len)
        return 0;

    int send_errno = errno;

    if (written >= 0) {
        /* Partial write should never happen with SOCK_SEQPACKET/DGRAM. */
        send_errno = EIO;
    }

    /* The child has not caught up yet, or the kernel is short of memory:
     * the caller can queue the message. The sealed frame is simply dropped,
     * the peer only requires increasing counters. */
    if (ipc_crypto_send_may_retry(send_errno))
        return 1;

    err("resolver send failed: %s", strerror(send_errno));

    /* Return -2 for connection-dead errors to signal the caller that a
     * restart is needed. Do not call resolver_restart() here: it takes
     * all queries off the lists the callers are working on. */
    if (send_errno == EDESTADDRREQ || send_errno == ENOTCONN ||
            send_errno == ECONNRESET || send_errno == EPIPE)
        return -2;
    return -1;
}

/* Read what the resolver process sent. Returns 0 when it was replaced
 * meanwhile. */
static int
resolver_ipc_read(struct loop *loop, struct loop_io *w) {
    int reset = 0;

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
            resolver_restart(0);
            return 0;
        }

        if (len == 0) {
            warn("resolver socket closed by child");
            loop_io_stop(loop, w);
            if (resolver_sock >= 0) {
                close(resolver_sock);
                resolver_sock = -1;
            }
            /* Child exited unexpectedly */
            resolver_restart(0);
            return 0;
        }

        resolver_heard = monotonic_now();
        uint8_t plain[sizeof(struct resolver_ipc_header) + RESOLVER_IPC_MAX_PAYLOAD];
        size_t plain_len;
        /* It may have been an answer: have the queries asked again */
        if (ipc_crypto_open(&resolver_ipc_crypto, buffer, (size_t)len, plain,
                    sizeof(plain), &plain_len) < 0) {
            resolver_restart(0);
            return 0;
        }
        int useful = resolver_process_datagram(plain, (ssize_t)plain_len);

        if (!useful && resolver_frame_useless(loop)) {
            err("resolver child sent more than %d frames in a second that "
                    "answer nothing; replacing it",
                    RESOLVER_USELESS_FRAMES_PER_SECOND);
            resolver_restart(0);
            return 0;
        }
    }

    return 1;
}

/* What waits to be read comes first: a resolver process that is gone has
 * left its answers and its last messages there, and a send that fails has
 * it replaced and them thrown away. */
static void
resolver_ipc_cb(struct loop *loop, struct loop_io *w, int revents) {
    pid_t pid = resolver_pid;

    if (revents & LOOP_READ)
        (void)resolver_ipc_read(loop, w);
    /* Not to the process that took its place: its socket has just been
     * made, and may have the number of the old one */
    if ((revents & LOOP_WRITE) && resolver_pid == pid && resolver_sock >= 0)
        resolver_send_unsent();
}

/* Counts a frame of the child that did nothing, and says whether there
 * were too many of them in the last second */
static int
resolver_frame_useless(struct loop *loop) {
    double now = loop_now(loop);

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
        case RESOLVER_CMD_ALIVE:    /* so rare that it may count as useless */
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

/* For the other helper processes, which are forked from the main process
 * and have no use for the keys of its channel to the resolver */
void
resolv_forget_channel(void) {
    if (!resolver_is_child)
        ipc_crypto_state_clear(&resolver_ipc_crypto);
}

/* A child of the main process ended, which may be the resolver process.
 * macOS has no SOCK_SEQPACKET, and its kernel does not wake the one who
 * watches a datagram socket when the other end is closed: look at the
 * socket now, or the lookups under way wait for the next check of them. */
void
resolv_child_ended(struct loop *loop) {
    (void)loop_io_ready(loop, &resolver_ipc_watcher, LOOP_READ);
}

/* Why a lookup whose callback got no address failed, for that callback */
const char *
resolv_error(void) {
    return resolver_error != NULL ? resolver_error :
            "no answer from the resolver process";
}

/* The address an answer from the child carries, or NULL for a failed
 * lookup */
static struct Address *
resolver_parse_result(const uint8_t *payload, size_t payload_len) {
    int32_t status = -1;
    int no_memory = 0;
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
                    no_memory = 1;
            }
        }
    }

    if (status != 0 && address != NULL) {
        free(address);
        address = NULL;
    }
    resolver_error = status > 0 ? ares_strerror(status) :
            no_memory ? "no memory for the answer" :
            "invalid answer from the resolver process";

    return address;
}

static int
resolver_handle_result(uint32_t id, const uint8_t *payload, size_t payload_len) {
    struct ResolverPending *pending = resolver_take_query(id);
    if (pending == NULL)
        return 0;

    struct Address *address = resolver_parse_result(payload, payload_len);

    struct ResolvQuery *client = pending->clients;
    while (client != NULL) {
        struct ResolvQuery *next_client = client->next_client;
        if (client->client_cb != NULL)
            client->client_cb(address, client->client_cb_data);
        if (client->client_free_cb != NULL)
            client->client_free_cb(client->client_cb_data);
        free(client);
        client = next_client;
    }
    resolver_error = NULL;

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

    struct Address *address = resolver_parse_result(payload, payload_len);

    for (struct ResolvQuery *client = pending->clients; client != NULL;
            client = client->next_client) {
        void (*client_cb)(struct Address *, void *) = client->client_cb;

        client->client_cb = NULL;
        if (client_cb != NULL)
            client_cb(address, client->client_cb_data);
    }
    resolver_error = NULL;

    if (address != NULL) {
        pending->ask_mode = address_sa(address)->sa_family == AF_INET6 ?
                RESOLV_MODE_IPV6_ONLY : RESOLV_MODE_IPV4_ONLY;
        free(address);
    }

    pending->answered = monotonic_now();
    pending->next_host = resolver_answered;
    resolver_answered = pending;

    resolver_watch_overdue();
    return 1;
}

static int
resolver_handle_done(uint32_t id) {
    struct ResolverPending *pending = NULL;

    for (struct ResolverPending **iter = &resolver_answered; *iter != NULL;
            iter = &(*iter)->next_host) {
        if ((*iter)->id == id) {
            pending = *iter;
            *iter = pending->next_host;
            pending->next_host = NULL;
            break;
        }
    }

    resolver_free_pending_list(pending, 0);
    return pending != NULL;
}

static int
resolver_emit_query(struct ResolverPending *pending) {
    size_t hostname_len = pending->hostname_len;
    if (hostname_len == 0 || hostname_len > RESOLVER_MAX_HOSTNAME_LEN)
        return -1;

    uint8_t payload[2 * sizeof(uint32_t) + RESOLVER_MAX_HOSTNAME_LEN];
    uint32_t mode_net = htonl((uint32_t)pending->ask_mode);
    uint32_t seed_net = htonl(pending->affinity_seed);
    memcpy(payload, &mode_net, sizeof(mode_net));
    memcpy(payload + sizeof(mode_net), &seed_net, sizeof(seed_net));
    memcpy(payload + sizeof(mode_net) + sizeof(seed_net),
            pending->hostname, hostname_len);

    return resolver_send_message(RESOLVER_CMD_QUERY, pending->id,
            payload, sizeof(mode_net) + sizeof(seed_net) + hostname_len);
}

static void
resolver_send_unsent_timer_cb(struct loop *loop __attribute__((unused)),
        struct loop_timer *w __attribute__((unused))) {
    resolver_send_unsent();
}

/* Whether the IPC socket is also waited on for room to send */
static void
resolver_wait_room(int wait) {
    if (loop_io_active(&resolver_ipc_watcher))
        loop_io_events(resolver_loop_ref, &resolver_ipc_watcher,
                wait ? LOOP_READ | LOOP_WRITE : LOOP_READ);
}

/* Wait for room on the IPC socket: through its watcher, or through the
 * retry timer once the socket was found writable without anything getting
 * out. */
static void
resolver_wait_unsent(int use_timer) {
    if (resolver_sock < 0)
        return;

    if (use_timer) {
        resolver_wait_room(0);
        if (!loop_timer_active(&resolver_send_retry_timer)) {
            loop_timer_init(&resolver_send_retry_timer,
                    resolver_send_unsent_timer_cb,
                    RESOLVER_SEND_RETRY_DELAY, 0.0);
            loop_timer_start(resolver_loop_ref, &resolver_send_retry_timer);
        }
    } else if (!loop_timer_active(&resolver_send_retry_timer)) {
        resolver_wait_room(1);
    }
}

/* Send a query to the child, or queue it behind the ones still waiting
 * for room on the IPC socket */
static int
resolver_submit_query(struct ResolverPending *pending) {
    /* A lost answer would otherwise keep the query, and the DNS limits
     * of the clients that join it, for good */
    resolver_watch_overdue();

    if (resolver_unsent_head == NULL) {
        int rc = resolver_emit_query(pending);
        /* With the child gone it waits for the next one */
        if (rc <= 0 && rc != -2)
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
        resolver_wait_room(0);
        loop_timer_stop(resolver_loop_ref, &resolver_send_retry_timer);
    } else if (rc > 0) {
        resolver_wait_unsent(sent == 0);
    }

    resolver_free_pending_list(unwanted, 0);
    resolver_free_pending_list(failed, 1);

    if (rc == -2)
        resolver_restart(0);
}


static void
resolver_attach_query(struct ResolverPending *pending) {
    size_t id_bucket = resolver_query_bucket_index(pending->id);
    pending->next_id = resolver_queries[id_bucket];
    resolver_queries[id_bucket] = pending;

    size_t host_bucket = resolver_host_bucket_index(pending->host_hash);
    pending->next_host = resolver_hosts[host_bucket];
    resolver_hosts[host_bucket] = pending;
}

/* Whether a query id is already used by an in-flight pending */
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
            resolver_remove_pending(found);
            return found;
        }
        iter = &(*iter)->next_id;
    }
    return NULL;
}

static void
resolver_remove_pending(struct ResolverPending *pending) {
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
    struct ResolverPending *pending_list = resolver_pending_restart_list;
    resolver_pending_restart_list = NULL;

    while (pending_list != NULL) {
        struct ResolverPending *next = pending_list->next_host;
        pending_list->next_host = NULL;
        pending_list->next_id = NULL;

        /* Every client cancelled before the child was lost */
        if (!resolver_pending_wanted(pending_list)) {
            resolver_free_pending_list(pending_list, 0);
            pending_list = next;
            continue;
        }

        /* The new process may be to look up another address family */
        pending_list->ask_mode = pending_list->resolv_mode;
        resolver_attach_query(pending_list);
        if (resolver_submit_query(pending_list) < 0) {
            resolver_remove_pending(pending_list);
            resolver_free_pending_list(pending_list, 1);
        }

        pending_list = next;
    }
}

static void
resolver_fail_pending_restart_list(void) {
    resolver_free_pending_list(resolver_pending_restart_list, 1);
    resolver_pending_restart_list = NULL;
}


static void
resolver_restart_timer_cb(struct loop *loop, struct loop_timer *w) {
    loop_timer_stop(loop, w);
    resolver_restart_timer_active = 0;

    /* resolver_restart() reports the reason and schedules the next attempt
     * itself, so a failure here needs no further logging */
    (void)resolver_restart(1);
}

static void
resolver_schedule_restart(void) {
    if (resolver_restart_timer_active)
        return;

    loop_timer_init(&resolver_restart_timer, resolver_restart_timer_cb,
            resolver_restart_delay, 0.0);
    loop_timer_start(resolver_loop_ref, &resolver_restart_timer);
    resolver_restart_timer_active = 1;

    resolver_restart_delay *= 2;
    if (resolver_restart_delay > RESOLVER_RESTART_MAX_DELAY)
        resolver_restart_delay = RESOLVER_RESTART_MAX_DELAY;
}

static void
resolver_cancel_scheduled_restart(void) {
    if (!resolver_restart_timer_active)
        return;

    loop_timer_stop(resolver_loop_ref, &resolver_restart_timer);
    resolver_restart_timer_active = 0;
}

/* retry is set when the restart timer calls: its delay was the throttle,
 * so that attempt is made however fast the child has been dying. */
static int
resolver_restart(int retry) {
    /* A client called back below may find the socket dead again */
    if (resolver_restart_in_progress)
        return -1;
    resolver_restart_in_progress = 1;

    /* Throttle restart storms: a child that dies right after every
     * restart, for example due to a persistent startup failure, would
     * otherwise be respawned hundreds of times per second. */
    static int rapid_restarts;
    struct timespec now_ts = {0, 0};
    int throttled = 0;
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    /* A retry follows an attempt that started no child, so the time since
     * that attempt does not tell how long a child lived */
    if (!retry) {
        if (resolver_last_restart.tv_sec != 0 &&
                now_ts.tv_sec - resolver_last_restart.tv_sec < 2) {
            if (++rapid_restarts >= 3)
                throttled = 1;
        } else {
            rapid_restarts = 0;
            resolver_restart_delay = RESOLVER_RESTART_RETRY_DELAY;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &resolver_last_restart);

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

    resolver_restart_in_progress = 0;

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
    resolver_restart_delay = RESOLVER_RESTART_RETRY_DELAY;
    (void)resolver_restart(1);
    /* A child that dies soon after a reload has not been dying before */
    resolver_last_restart.tv_sec = 0;
}

/* c-ares goes on without a file it cannot read and does not tell */
static void
resolver_child_check_files(void) {
    static const char *const files[] = { "/etc/resolv.conf", "/etc/hosts" };

    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        int fd = open(files[i], O_RDONLY | O_CLOEXEC);

        if (fd >= 0)
            close(fd);
        else if (errno != ENOENT)
            warn("Names are looked up without %s: %s", files[i],
                    strerror(errno));
    }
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
    ipc_crypto_forget_master();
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

    child_loop = loop_new();
    if (child_loop == NULL) {
        err("resolver child: no memory for the event loop");
        resolver_child_exit(EXIT_FAILURE);
    }

    int ares_status = ares_library_init(ARES_LIB_INIT_ALL);
    if (ares_status != ARES_SUCCESS) {
        err("resolver child: ares_library_init failed: %s", ares_strerror(ares_status));
        resolver_child_exit(EXIT_FAILURE);
    }

    resolver_child_setup_dns(child_loop, nameservers, search_domains,
            dnssec_mode, cache_ttl);

#ifdef __OpenBSD__
    /* Allow rpath so OpenSSL can read trusted CA bundles for DoT verification. */
    if (pledge("stdio rpath inet dns", NULL) == -1) {
        err("resolver: pledge failed: %s", strerror(errno));
        resolver_child_exit(EXIT_FAILURE);
    }
#endif

    loop_io_init(&child_ipc_watcher, resolver_child_ipc_cb, child_sock, LOOP_READ);
    loop_timer_init(&child_orphan_timer, resolver_child_orphan_cb,
            RESOLVER_ORPHAN_CHECK, RESOLVER_ORPHAN_CHECK);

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
    if (capsicum_available() && capsicum_limit_ipc(child_sock) < 0) {
        err("resolver: cap_rights_limit failed: %s", strerror(errno));
        resolver_child_exit(EXIT_FAILURE);
    }
#endif

    resolver_child_check_files();

    /* Queries from the main process are read once the nameservers are
     * set, which waits for any DoT server names to be looked up. */
    if (resolver_child_start_dot_bootstrap(child_loop) == 0)
        resolver_child_listen(child_loop);

    int failed = !child_stopping && loop_run(child_loop, 0) < 0;

    if (failed)
        err("resolver child: the event loop failed: %s", strerror(errno));

    child_shutting_down = 1;
    resolver_child_shutdown_dns(child_loop);
    ares_library_cleanup();

    loop_io_stop(child_loop, &child_ipc_watcher);
    loop_timer_stop(child_loop, &child_orphan_timer);
    logger_forward_to_parent(NULL);
    close(child_sock);

    loop_free(child_loop);

    resolver_child_exit(failed ? EXIT_FAILURE : EXIT_SUCCESS);
}

/* End the event loop. It may not have started yet, and would forget that
 * it was stopped then. */
static void
resolver_child_stop(void) {
    child_stopping = 1;
    if (child_loop != NULL)
        loop_stop(child_loop);
}

static void
resolver_child_setup_dns(struct loop *loop, char **nameservers,
        char **search_domains, int dnssec_mode, unsigned int cache_ttl) {
    struct ares_options options;
#if ARES_VERSION >= 0x011500 && ARES_VERSION < 0x011700
    char root[] = ".";
    char *root_domain[] = { root };
#endif
    int optmask = 0;
    memset(&options, 0, sizeof(options));

    options.sock_state_cb = resolver_child_sock_state_cb;
    options.sock_state_cb_data = loop;
    optmask |= ARES_OPT_SOCK_STATE_CB;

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

    char **processed_nameservers = NULL;
    if (resolver_child_process_nameservers(nameservers, &processed_nameservers) < 0) {
        err("resolver child: failed to process nameserver list");
        resolver_child_exit(EXIT_FAILURE);
    }

    if (child_dot_server_count > 0) {
        options.flags |= ARES_FLAG_USEVC;
#ifndef ARES_OPT_MAXTIMEOUTMS
        /* Over TCP this c-ares asks each server once only */
        options.timeout = 5000;
#endif
    }

    if (options.flags != 0)
        optmask |= ARES_OPT_FLAGS;

    int status = ares_init_options(&child_channel, &options, optmask);
    if (status == ARES_SUCCESS) {
        /* Flags given here take the place of the defaults, of which EDNS0
         * is one from c-ares 1.22 on */
#if ARES_VERSION >= 0x011600
        if (!(optmask & ARES_OPT_FLAGS))
            options.flags |= ARES_FLAG_EDNS;
#endif
        options.flags |= ARES_FLAG_NOSEARCH;
        /* ares_getaddrinfo() ignores the flag before c-ares 1.23, and with
         * no domain given 1.21 and 1.22 take those of the system */
        options.domains = NULL;
        options.ndomains = 0;
#if ARES_VERSION >= 0x011500 && ARES_VERSION < 0x011700
        options.domains = root_domain;
        options.ndomains = 1;
#endif
        status = ares_init_options(&child_channel_as_is, &options,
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
    } else if (processed_nameservers != NULL) {
        int rc = resolver_child_apply_nameservers(processed_nameservers);
        resolver_child_free_processed_nameservers(processed_nameservers);
        if (rc < 0)
            resolver_child_exit(EXIT_FAILURE);
    }

    /* The DoT server names are looked up with the default socket
     * functions: c-ares sorts the addresses it finds by reachability only
     * with those. */
    if (child_dot_server_count > 0 && !lookups_needed)
        resolver_child_use_dot_socket_functions();

    loop_timer_init(&child_dns_timeout_watcher, resolver_child_dns_timeout_cb, 0.0, 0.0);
    loop_timer_init(&child_dot_apply_timer, resolver_child_dot_apply_cb, 0.0, 0.0);
}

static void
resolver_child_shutdown_dns(struct loop *loop) {
    resolver_child_free_processed_nameservers(child_pending_nameservers);
    child_pending_nameservers = NULL;

    for (size_t i = 0; i < DNS_WATCHER_LISTS; i++) {
        struct resolver_child_cares_io *io;

        while ((io = SLIST_FIRST(&child_dns_watchers[i])) != NULL) {
            SLIST_REMOVE_HEAD(&child_dns_watchers[i], entries);
            loop_io_stop(loop, &io->watcher);
            loop_timer_stop(loop, &io->silent);
            free(io);
        }
    }

    if (loop_timer_active(&child_dns_timeout_watcher))
        loop_timer_stop(loop, &child_dns_timeout_watcher);

    if (loop_timer_active(&child_dot_apply_timer))
        loop_timer_stop(loop, &child_dot_apply_timer);

    if (child_channel != NULL) {
        /* ares_destroy will invoke callbacks for all pending queries,
         * which free them */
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
}

/* As in resolv_child_ended(): on macOS the kernel does not wake the one
 * who watches a datagram socket when its other end is closed. Without this
 * look a resolver process whose main process was killed would stay for
 * ever. */
static void
resolver_child_orphan_cb(struct loop *loop,
        struct loop_timer *w __attribute__((unused))) {
    (void)loop_io_ready(loop, &child_ipc_watcher, LOOP_READ);
}

/* Read the queries of the main process from now on */
static void
resolver_child_listen(struct loop *loop) {
    loop_io_start(loop, &child_ipc_watcher);
    /* MSG_EOR is only left out on a datagram socket, used where there is
     * no SOCK_SEQPACKET as on macOS */
    if (resolver_send_flags == 0)
        loop_timer_start(loop, &child_orphan_timer);
}

static void
resolver_child_ipc_cb(struct loop *loop __attribute__((unused)),
        struct loop_io *w, int revents) {
    if (!(revents & LOOP_READ))
        return;

    for (;;) {
        uint8_t buffer[RESOLVER_IPC_MAX_FRAME];
        ssize_t len = recv(w->fd, buffer, sizeof(buffer), 0);
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;
        }

        /* A reset when it had not read all of ours */
        if (len < 0 && errno != ECONNRESET) {
            err("resolver child recv failed: %s (errno=%d), exiting", strerror(errno), errno);
            resolver_child_stop();
            break;
        }

        if (len <= 0) {
            notice("resolver child: parent closed socket, exiting");
            resolver_child_stop();
            break;
        }

        uint8_t plain[sizeof(struct resolver_ipc_header) + RESOLVER_IPC_MAX_PAYLOAD];
        size_t plain_len;
        if (ipc_crypto_open(&resolver_ipc_crypto, buffer, (size_t)len,
                    plain, sizeof(plain), &plain_len) < 0) {
            /* A query is lost: the next process is asked it again */
            resolver_child_stop();
            break;
        }

        if (plain_len < sizeof(struct resolver_ipc_header))
            continue;

        struct resolver_ipc_header header;
        memcpy(&header, plain, sizeof(header));

        uint32_t type = ntohl(header.type);
        uint32_t id = ntohl(header.id);
        uint32_t payload_len = ntohl(header.payload_len);

        if (payload_len > RESOLVER_IPC_MAX_PAYLOAD)
            continue;

        if ((ssize_t)payload_len != (ssize_t)plain_len - (ssize_t)sizeof(header))
            continue;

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
                resolver_child_stop();
                break;
            default:
                break;
        }
    }
}

/* A final dot asks for the name as it is. c-ares would not find such a name
 * in the hosts file, so it is cut off, and the name goes to the channel that
 * never appends the search domains. */
static ares_channel
resolver_child_channel_for(char *name) {
    size_t len = strlen(name);

    if (len < 2 || name[len - 1] != '.')
        return child_channel;
    name[len - 1] = '\0';

    return child_channel_as_is;
}

static void
resolver_child_submit_query(uint32_t id, int mode,
        uint32_t affinity_seed, const char *hostname, size_t hostname_len) {
    if (hostname_len == 0 || hostname_len > RESOLVER_MAX_HOSTNAME_LEN) {
        resolver_child_send_result(id, NULL, ARES_EBADNAME);
        return;
    }

    char *hostname_copy = malloc(hostname_len + 1);
    if (hostname_copy == NULL) {
        resolver_child_send_result(id, NULL, ARES_ENOMEM);
        return;
    }
    memcpy(hostname_copy, hostname, hostname_len);
    hostname_copy[hostname_len] = '\0';

    ares_channel channel = resolver_child_channel_for(hostname_copy);

    struct ResolverChildQuery *query = calloc(1, sizeof(*query));
    if (query == NULL) {
        free(hostname_copy);
        resolver_child_send_result(id, NULL, ARES_ENOMEM);
        return;
    }

    query->id = id;
    query->resolv_mode = mode != RESOLV_MODE_DEFAULT ?
            mode : child_default_resolv_mode;
    query->affinity_seed = affinity_seed;
    query->hostname = hostname_copy;

    /* Set both pending flags before calling ares_getaddrinfo because
     * c-ares may call the callback synchronously (e.g. on ARES_ENOMEM):
     * the last one frees the query, which is not touched after that. */
    int want_v4 = query->resolv_mode != RESOLV_MODE_IPV6_ONLY;
    int want_v6 = query->resolv_mode != RESOLV_MODE_IPV4_ONLY;
    query->pending_v4 = want_v4;
    query->pending_v6 = want_v6;

    /* No sorting by reachability, which makes a socket for each address
     * and whose result is not used */
    if (want_v4) {
        struct ares_addrinfo_hints hints = {
            .ai_flags = ARES_AI_NOSORT,
            .ai_family = AF_INET,
            .ai_socktype = SOCK_STREAM,
            .ai_protocol = IPPROTO_TCP,
        };
        ares_getaddrinfo(channel, hostname_copy, NULL, &hints,
                resolver_child_dns_query_v4_cb, query);
    }

    if (want_v6) {
        struct ares_addrinfo_hints hints = {
            .ai_flags = ARES_AI_NOSORT,
            .ai_family = AF_INET6,
            .ai_socktype = SOCK_STREAM,
            .ai_protocol = IPPROTO_TCP,
        };
        ares_getaddrinfo(channel, hostname_copy, NULL, &hints,
                resolver_child_dns_query_v6_cb, query);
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

    uint8_t frame[RESOLVER_IPC_MAX_FRAME];
    size_t frame_len = 0;
    ssize_t written;
    struct timespec start;
    int polled = 0;

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        /* Fails without memory for a new key, and can be tried again */
        if (frame_len == 0 && ipc_crypto_seal(&resolver_ipc_crypto, buffer,
                    sizeof(header) + payload_len, frame, sizeof(frame),
                    &frame_len) < 0) {
            written = -1;
            errno = ENOMEM;
        } else {
            written = send(child_sock, frame, frame_len, resolver_send_flags);
        }
        if (written >= 0)
            break;
        if (errno == EINTR)
            continue;
        if (!ipc_crypto_send_may_retry(errno))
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
         * child's list, so the client of a dropped result waits until
         * the parent gives the lookup up. */
        struct pollfd pfd;
        pfd.fd = child_sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        if (poll(&pfd, 1, left < RESOLVER_CHILD_SEND_TIMEOUT_MS ?
                (int)left : RESOLVER_CHILD_SEND_TIMEOUT_MS) <= 0)
            break;
        polled = 1;
    }

    if (written == (ssize_t)frame_len)
        return 0;

    int send_errno = errno;

    if (written >= 0)
        send_errno = EIO;

    err("resolver child send failed: %s (errno=%d)",
            strerror(send_errno), send_errno);
    if (send_errno == ECONNRESET || send_errno == EPIPE ||
            send_errno == ENOTCONN) {
        notice("resolver child: parent socket dead, exiting");
        resolver_child_stop();
    }
    return -1;
}

/* The main process writes 100 messages a second, counts the others, and
 * takes a resolver that sends very many for a compromised one. Stop at
 * twice that number. */
#define RESOLVER_CHILD_LOGS_PER_SECOND 200

static int
resolver_child_forward_log(int priority, const char *text, size_t len) {
    static double second;
    static unsigned int sent;
    double now = monotonic_now();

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
resolver_child_free_query(struct ResolverChildQuery *query) {
    debug_log("resolver child: free_query query_id=%u response_count=%zu",
              query->id, query->response_count);

    for (size_t i = 0; i < query->response_count; i++)
        free(query->responses[i]);
    free(query->responses);
    free(query->hostname);
    free(query);
}

static void
resolver_child_tcp_wait(struct loop *loop,
        struct resolver_child_cares_io *io) {
    if (!io->tcp || loop_timer_active(&io->silent))
        return;

    loop_timer_set(&io->silent, RESOLVER_SILENT_TIMEOUT, 0.0);
    loop_timer_start(loop, &io->silent);
}

static struct resolver_child_cares_io *
resolver_child_watched(ares_socket_t fd) {
    struct resolver_child_cares_io *io;

    SLIST_FOREACH(io, &child_dns_watchers[(size_t)fd % DNS_WATCHER_LISTS],
            entries)
        if (io->fd == fd)
            break;

    return io;
}

static void
resolver_child_watch_fd(struct loop *loop, ares_socket_t fd, int events) {
    struct dns_watcher_list *list =
            &child_dns_watchers[(size_t)fd % DNS_WATCHER_LISTS];
    struct resolver_child_cares_io *io = resolver_child_watched(fd);

    if (events == 0) {
        if (io != NULL) {
            /* May run from this watcher's own callback, which does not
             * touch the watcher after c-ares returns. */
            loop_io_stop(loop, &io->watcher);
            loop_timer_stop(loop, &io->silent);
            SLIST_REMOVE(list, io, resolver_child_cares_io, entries);
            free(io);
        }
        return;
    }

    if (io == NULL) {
        io = malloc(sizeof(*io));
        if (io == NULL) {
            err("resolver child: failed to allocate a DNS socket watcher");
            /* c-ares would wait for nothing: the next process is asked */
            resolver_child_stop();
            return;
        }
        io->fd = fd;
        io->events = events;
        loop_io_init(&io->watcher, resolver_child_cares_io_cb, fd, events);
        io->watcher.data = io;
        loop_io_start(loop, &io->watcher);
        SLIST_INSERT_HEAD(list, io, entries);

        int type = 0;
        socklen_t len = sizeof(type);
        loop_timer_init(&io->silent, resolver_child_tcp_silent_cb, 0.0, 0.0);
        io->silent.data = io;
        io->tcp = resolver_child_dot_socket_get(fd) == NULL &&
                getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0 &&
                type == SOCK_STREAM;
        resolver_child_tcp_wait(loop, io);
        return;
    }

    if (io->events != events) {
        io->events = events;
        loop_io_events(loop, &io->watcher, events);
    }
}

static void
resolver_child_sock_state_cb(void *data, ares_socket_t socket_fd, int readable, int writable) {
    struct loop *loop = (struct loop *)data;
    int events = 0;

    if (readable)
        events |= LOOP_READ;
    if (writable)
        events |= LOOP_WRITE;

    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(socket_fd);
    if (sock != NULL) {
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
resolver_child_cares_io_cb(struct loop *loop, struct loop_io *w, int revents) {
    if (child_channel == NULL)
        return;

    struct resolver_child_cares_io *io = w->data;
    if (revents & LOOP_READ)
        loop_timer_stop(loop, &io->silent);
#ifndef ARES_OPT_UDP_MAX_QUERIES
    /* Before 1.20 c-ares keeps a connection nothing waits on for as long as
     * any query is under way, and it sends only after this event */
    if (revents & LOOP_WRITE)
#endif
        resolver_child_tcp_wait(loop, io);

    ares_socket_t read_fd = (revents & LOOP_READ) ? w->fd : ARES_SOCKET_BAD;
    ares_socket_t write_fd = (revents & LOOP_WRITE) ? w->fd : ARES_SOCKET_BAD;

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
resolver_child_dns_timeout_cb(struct loop *loop, struct loop_timer *w __attribute__((unused))) {
    if (child_channel == NULL)
        return;

    resolver_child_process_fd(ARES_SOCKET_BAD, ARES_SOCKET_BAD);
    resolver_child_dot_drop_silent();

    static double alive_sent = 0.0;
    double now = monotonic_now();
    if (now - alive_sent >= RESOLVER_ALIVE_INTERVAL) {
        alive_sent = now;
        resolver_child_send(RESOLVER_CMD_ALIVE, 0, NULL, 0);
    }

    resolver_child_schedule_timeout(loop);
}

static void
resolver_child_schedule_timeout(struct loop *loop) {
    if (child_channel == NULL)
        return;

    struct timeval tv = { 0, 0 };
    struct timeval tv_as_is = { 0, 0 };
    struct timeval *next_timeout = ares_timeout(child_channel, NULL, &tv);
    next_timeout = ares_timeout(child_channel_as_is, next_timeout, &tv_as_is);

    if (next_timeout == NULL) {
        if (loop_timer_active(&child_dns_timeout_watcher))
            loop_timer_stop(loop, &child_dns_timeout_watcher);
        return;
    }

    double after = next_timeout->tv_sec + next_timeout->tv_usec / 1000000.0;
    if (after < 0.0)
        after = 0.0;

    if (loop_timer_active(&child_dns_timeout_watcher))
        loop_timer_stop(loop, &child_dns_timeout_watcher);
    loop_timer_set(&child_dns_timeout_watcher, after, 0.0);
    loop_timer_start(loop, &child_dns_timeout_watcher);
}


/* Answer a query with an address of a family, or with a failure when there
 * is none (AF_UNSPEC) */
static void
resolver_child_process_callback(struct ResolverChildQuery *query, int family) {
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

    /* With a lookup of the other family still running the parent is told so,
     * and keeps counting the query until it is done */
    query->answered_early = query->pending_v4 > 0 || query->pending_v6 > 0;
    debug_log("resolver child: sending result for query_id=%u", query->id);
    resolver_child_send_answer(query->answered_early ?
            RESOLVER_CMD_EARLY_RESULT : RESOLVER_CMD_RESULT,
            query->id, best_address, best_address != NULL ? ARES_SUCCESS :
            query->status != ARES_SUCCESS ? query->status : ARES_ENODATA);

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
resolver_child_start_dot_bootstrap(struct loop *loop) {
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
        ares_getaddrinfo(resolver_child_channel_for(server->lookup_hostname),
                server->lookup_hostname, port_str, &hints,
                resolver_child_dot_lookup_cb, (void *)(uintptr_t)i);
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
    loop_timer_start(child_loop, &child_dot_apply_timer);
}

static void
resolver_child_dot_apply_cb(struct loop *loop, struct loop_timer *w __attribute__((unused))) {
    resolver_child_use_dot_socket_functions();
    int rc = resolver_child_apply_nameservers(child_pending_nameservers);
    resolver_child_free_processed_nameservers(child_pending_nameservers);
    child_pending_nameservers = NULL;
    if (rc < 0)
        resolver_child_exit(EXIT_FAILURE);
    resolver_child_listen(loop);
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
        char *converted = NULL;
        int rc = 0;

        if (strncasecmp(entry, "dot://", 6) == 0)
            rc = resolver_child_handle_dot_server(entry + 6, &converted);
        if (rc == 0)
            rc = resolver_child_append_processed_nameserver(&processed,
                    &count, converted != NULL ? converted : entry);
        free(converted);
        if (rc < 0) {
            resolver_child_free_processed_nameservers(processed);
            return -1;
        }
    }

    *processed_out = processed;
    return 0;
}

/* Take apart ADDRESS[/HOSTNAME|/insecure[/tls1.2|tls1.3]]. Any other form
 * is refused here as well, but accept_resolver_nameserver() has done so
 * before and told what is wrong with it. */
static int
resolver_child_handle_dot_server(const char *target, char **converted) {
    struct ResolverDotServer server;
    struct Address *addr = NULL;
    struct Address *sni = NULL;
    char *copy = strdup(target);
    char *rest = copy;
    const char *host = strsep(&rest, "/");
    const char *name = strsep(&rest, "/");
    const char *version = strsep(&rest, "/");
    int insecure = name != NULL && strcasecmp(name, "insecure") == 0;
    int rc = -1;

    memset(&server, 0, sizeof(server));
    if (rest != NULL || (addr = new_address(host)) == NULL)
        goto out;

    if (version != NULL && strcasecmp(version, "tls1.3") == 0)
        server.min_tls_version = DOT_TLS_VERSION_1_3;
    else if (version != NULL && strcasecmp(version, "tls1.2") != 0)
        goto out;

    uint16_t port = address_port(addr);
    if (port == 0)
        port = 853;
    address_set_port(addr, port);

    if (address_is_sockaddr(addr)) {
        socklen_t len = address_sa_len(addr);
        if (len > (socklen_t)sizeof(server.addr[0]))
            goto out;
        memcpy(&server.addr[0], address_sa(addr), len);
        server.addr_len[0] = len;
        server.addr_count = 1;
    } else if (address_is_hostname(addr) && !insecure) {
        /* The address is looked up through c-ares once the sandbox is
         * in place, see resolver_child_start_dot_bootstrap(). */
        server.lookup_hostname = strdup(address_hostname(addr));
        if (server.lookup_hostname == NULL)
            goto out;
        server.lookup_port = port;
        if (name == NULL)
            name = server.lookup_hostname;
    } else {
        goto out;
    }

    if (insecure) {
        warn("SECURITY WARNING: DoT nameserver '%s' configured without certificate verification; DNS responses may be tampered with", target);
    } else {
        sni = new_address(name);
        if (sni == NULL || !address_is_hostname(sni))
            goto out;
        server.sni_hostname = strdup(address_hostname(sni));
        if (server.sni_hostname == NULL)
            goto out;

        /* A final dot is no part of the name in a certificate or in SNI */
        size_t sni_len = strlen(server.sni_hostname);
        if (sni_len > 1 && server.sni_hostname[sni_len - 1] == '.')
            server.sni_hostname[sni_len - 1] = '\0';
    }

    struct ResolverDotServer *servers = reallocarray(child_dot_servers,
            child_dot_server_count + 1, sizeof(*servers));
    if (servers == NULL)
        goto out;
    child_dot_servers = servers;

    /* A server still to be looked up keeps its place in the nameserver
     * list with an empty entry, filled in by
     * resolver_child_apply_nameservers(). */
    char buffer[ADDRESS_BUFFER_SIZE] = "";
    if (server.lookup_hostname == NULL)
        display_sockaddr(&server.addr[0], server.addr_len[0], buffer, sizeof(buffer));
    *converted = strdup(buffer);
    if (*converted == NULL)
        goto out;

    child_dot_servers[child_dot_server_count++] = server;
    rc = 0;

out:
    if (rc < 0) {
        free(server.sni_hostname);
        free(server.lookup_hostname);
    }
    free(sni);
    free(addr);
    free(copy);
    return rc;
}

static void
resolver_child_free_dot_servers(void) {
    for (size_t i = 0; i < child_dot_server_count; i++) {
        free(child_dot_servers[i].sni_hostname);
        free(child_dot_servers[i].lookup_hostname);
    }

    free(child_dot_servers);
    child_dot_servers = NULL;
    child_dot_server_count = 0;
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

    if (OPENSSL_init_ssl(0, NULL) != 1)
        return -1;

    child_dot_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (child_dot_ssl_ctx == NULL)
        return -1;
    child_dot_ssl_ctx_made = monotonic_now();

    /* An operator who named other CAs in the environment gets those instead.
     * OpenSSL itself does not look there once a process has changed its user
     * on FreeBSD, or has capabilities from its file on Linux. */
    const char *own_file = NULL, *own_dir = NULL;
#ifndef LIBRESSL_VERSION_NUMBER
    own_file = getenv(X509_get_default_cert_file_env());
    own_dir = getenv(X509_get_default_cert_dir_env());
#endif
    int own_paths = own_file != NULL || own_dir != NULL;

    if (own_paths) {
        if (SSL_CTX_load_verify_locations(child_dot_ssl_ctx,
                    own_file != NULL ? own_file : X509_get_default_cert_file(),
                    NULL) != 1 && own_file != NULL)
            warn("DoT: no certificate could be read from SSL_CERT_FILE, "
                    "\"%s\"", own_file);
        (void)SSL_CTX_load_verify_locations(child_dot_ssl_ctx, NULL,
                own_dir != NULL ? own_dir : X509_get_default_cert_dir());
    } else if (SSL_CTX_set_default_verify_paths(child_dot_ssl_ctx) != 1) {
        SSL_CTX_free(child_dot_ssl_ctx);
        child_dot_ssl_ctx = NULL;
        return -1;
    }

    /* A library built for a directory of its own finds nothing there */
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
    sock->handshake_events = LOOP_READ | LOOP_WRITE;
    sock->failed = 0;
    sock->waiting = monotonic_now();
#ifdef RESOLVER_DOT_CHECK_ANSWERS
    sock->in_len = 0;
    sock->in_checked = 0;
#endif

    sock->ssl = SSL_new(child_dot_ssl_ctx);
    if (sock->ssl == NULL)
        goto error;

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

    if (server->sni_hostname != NULL) {
        if (SSL_set_tlsext_host_name(sock->ssl, server->sni_hostname) != 1)
            goto error;
        X509_VERIFY_PARAM *param = SSL_get0_param(sock->ssl);
        if (param == NULL)
            goto error;
        /* A name in the subject alone does not count (RFC 8310) */
        X509_VERIFY_PARAM_set_hostflags(param,
                X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (X509_VERIFY_PARAM_set1_host(param, server->sni_hostname, 0) != 1)
            goto error;
        SSL_set_verify(sock->ssl, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_set_verify(sock->ssl, SSL_VERIFY_NONE, NULL);
    }

    return 0;

error:
    resolver_child_dot_socket_detach(fd);
    return -1;
}

/* How to call the server of a DoT connection in the log */
static const char *
resolver_child_dot_name(const struct ResolverChildDotSocket *sock, char *buf,
        size_t len) {
    const struct ResolverDotServer *server = sock->server;

    if (server->sni_hostname != NULL)
        return server->sni_hostname;

    return display_sockaddr(&server->addr[0], server->addr_len[0], buf, len);
}

/* What made a TLS call fail with errcode: the OpenSSL error, or for a
 * socket error, which leaves none, the errno it set, if any. On the BSDs that
 * is a broken pipe for a connection that was refused: the socket knows more. */
static const char *
resolver_child_dot_error(ares_socket_t fd, int errcode, int saved_errno,
        char *buf, size_t len) {
    unsigned long ssl_err = ERR_get_error();
    int so_error = 0;
    socklen_t so_len = sizeof(so_error);

    if (errcode == SSL_ERROR_SYSCALL && getsockopt(fd, SOL_SOCKET, SO_ERROR,
                &so_error, &so_len) == 0 && so_error != 0)
        snprintf(buf, len, "%s", strerror(so_error));
    else if (ssl_err != 0)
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
         * socket is almost always writable, so forcing LOOP_WRITE while merely
         * waiting for the peer's ServerHello (WANT_READ) would spin the event
         * loop at 100% CPU until the handshake timed out. */
        int want = (errcode == SSL_ERROR_WANT_WRITE) ? LOOP_WRITE : LOOP_READ;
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
    if (errcode == SSL_ERROR_SSL && sock->server->sni_hostname != NULL) {
        long verify_err = SSL_get_verify_result(sock->ssl);
        if (verify_err != X509_V_OK)
            warn("resolver child: DoT certificate verification failed for %s: %s",
                    resolver_child_dot_name(sock, name, sizeof(name)),
                    X509_verify_cert_error_string(verify_err));
        /* The authorities may have changed, or could not be read: the next
         * connection reads them again */
        if (verify_err != X509_V_OK && monotonic_now() -
                child_dot_ssl_ctx_made >= RESOLVER_DOT_CA_INTERVAL)
            resolver_child_free_dot_ssl_ctx();
    }

    char buf[256];
    err("resolver child: DoT handshake with %s failed: %s",
            resolver_child_dot_name(sock, name, sizeof(name)),
            resolver_child_dot_error(sock->fd, errcode, saved_errno, buf,
                sizeof(buf)));
    sock->failed = 1;
    errno = ECONNABORTED;
    return -1;
}

/* An answer may wait on a connection that seems silent, one that came while
 * this process was stopped, and is read next */
static int
resolver_child_unread(int fd) {
    struct pollfd pfd = { .fd = fd, .events = POLLIN };

    return poll(&pfd, 1, 0) > 0;
}

/* Once shut down it reads as ended, and c-ares closes it and sends what
 * waited on it again */
static void
resolver_child_tcp_silent_cb(struct loop *loop __attribute__((unused)),
        struct loop_timer *w) {
    const struct resolver_child_cares_io *io = w->data;
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    char buf[ADDRESS_BUFFER_SIZE];
    const char *server = "a name server";

    if (resolver_child_unread(io->fd))
        return;

    if (getpeername(io->fd, (struct sockaddr *)&addr, &len) == 0)
        server = display_sockaddr(&addr, len, buf, sizeof(buf));
    warn("resolver child: no answer over TCP from %s for %.0f seconds, "
            "closing the connection", server, RESOLVER_SILENT_TIMEOUT);
    (void)shutdown(io->fd, SHUT_RDWR);
}

/* Fail a connection that has not answered at all for a while, so that c-ares
 * sends the queries again on a new one */
static void
resolver_child_dot_drop_silent(void) {
    struct ResolverChildDotSocket *sock = child_dot_socket_list;
    double now = monotonic_now();

    while (sock != NULL) {
        if (sock->failed || sock->waiting == 0.0 ||
                now - sock->waiting < RESOLVER_SILENT_TIMEOUT ||
                resolver_child_unread(sock->fd)) {
            sock = sock->next;
            continue;
        }
        char name[ADDRESS_BUFFER_SIZE];
        warn("resolver child: no answer from DoT server %s for %.0f "
                "seconds, closing the connection",
                resolver_child_dot_name(sock, name, sizeof(name)),
                RESOLVER_SILENT_TIMEOUT);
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
            static double last_logged;
            if (log_due(&last_logged, monotonic_now()))
                info("resolver child: DoT answer that cannot be parsed "
                        "ignored");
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
    if (sock->in_checked > 0) {
        struct resolver_child_cares_io *io = resolver_child_watched(sock->fd);

        if (io != NULL)
            loop_io_feed(child_loop, &io->watcher, LOOP_READ);
    }

    return len;
}
#endif

static ares_ssize_t
resolver_child_dot_arecvfrom(ares_socket_t fd, void *buffer, size_t len, int flags,
        struct sockaddr *addr, ares_socklen_t *addrlen, void *user_data __attribute__((unused))) {
    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(fd);
    if (sock == NULL)
        return recvfrom(fd, buffer, len, flags, addr, addrlen);

    if (resolver_child_dot_ensure_handshake(sock) < 0)
        return -1;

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
        /* The rest of an answer is waited for as well */
        if (sock->in_len > sock->in_checked)
            sock->waiting = monotonic_now();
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
            resolver_child_dot_error(fd, errcode, saved_errno, buf,
                sizeof(buf)));
    sock->failed = 1;
    errno = ECONNABORTED;
    return -1;
}

static ares_ssize_t
resolver_child_dot_asendv(ares_socket_t fd, const struct iovec *iov, int iovcnt, void *user_data __attribute__((unused))) {
    struct ResolverChildDotSocket *sock = resolver_child_dot_socket_get(fd);
    if (sock == NULL)
        return writev(fd, iov, iovcnt);

    if (resolver_child_dot_ensure_handshake(sock) < 0)
        return -1;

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
        sock->waiting = monotonic_now();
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
            resolver_child_dot_error(fd, errcode, saved_errno, errbuf,
                sizeof(errbuf)));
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
    if (query->pending_v4 == 0 && query->pending_v6 == 0 &&
            (query->callback_completed || child_shutting_down)) {
        if (query->answered_early && !child_shutting_down)
            resolver_child_send(RESOLVER_CMD_DONE, query->id, NULL, 0);

        resolver_child_free_query(query);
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
    int first_has_route = v6_first ? query->ipv6_has_route :
            query->ipv4_has_route;
    int other_has_route = v6_first ? query->ipv4_has_route :
            query->ipv6_has_route;

    if (first_count > 0 && ((other_count == 0 && !other_pending) ||
                first_has_route))
        return first;
    if (first_pending)
        return AF_UNSPEC;
    if (other_count > 0 && (first_count == 0 || other_has_route))
        return other;
    if (other_pending)
        return AF_UNSPEC;

    /* No route to either: connecting to the first will say why */
    return first_count > 0 ? first : AF_UNSPEC;
}

static void
resolver_child_maybe_process_callback(struct ResolverChildQuery *query) {
    if (query->callback_completed || child_shutting_down)
        return;

    int family = resolver_child_choose_family(query);
    if (family != AF_UNSPEC || (!query->pending_v4 && !query->pending_v6))
        resolver_child_process_callback(query, family);
}

/*
 * Compare two Address pointers for qsort.  Orders by address family
 * (AF_INET before AF_INET6), then by raw IP bytes.
 */
static int
resolver_child_compare_addresses(const void *a, const void *b) {
    const struct sockaddr *sa_a = address_sa(*(const struct Address *const *)a);
    const struct sockaddr *sa_b = address_sa(*(const struct Address *const *)b);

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
    resolver_child_handle_addrinfo(arg, status, result, AF_INET);
}

static void
resolver_child_dns_query_v6_cb(void *arg, int status, int timeouts __attribute__((unused)), struct ares_addrinfo *result) {
    resolver_child_handle_addrinfo(arg, status, result, AF_INET6);
}

static void
resolver_child_handle_addrinfo(struct ResolverChildQuery *query, int status, struct ares_addrinfo *result, int family) {
    size_t responses_added = 0;
    int *family_has_route = family == AF_INET ?
            &query->ipv4_has_route : &query->ipv6_has_route;

    debug_log("resolver child: handle_addrinfo START query_id=%u family=%d status=%d pending_v4=%d pending_v6=%d callback_completed=%d",
              query->id, family, status, query->pending_v4, query->pending_v6, query->callback_completed);

    if (child_shutting_down) {
        debug_log("resolver child: query_id=%u shutting down, ignoring response family=%d status=%d",
                query->id, family, status);
    } else if (status == ARES_SUCCESS && result != NULL) {
        size_t seen = 0;

        for (struct ares_addrinfo_node *node = result->nodes; node != NULL; node = node->ai_next) {
            if (node->ai_family != family || node->ai_addr == NULL)
                continue;

            /* Limit DNS responses to prevent memory exhaustion from
             * malicious servers. Each family has its own limit, so that
             * the addresses of one cannot crowd out those of the other,
             * which ipv4_first and ipv6_first rely on. */
            if (++seen > RESOLVER_MAX_DNS_RESPONSES) {
                static double last_logged;
                if (log_due(&last_logged, monotonic_now()))
                    err("resolver child: more than %zu addresses of a family "
                            "for %s, ignoring the others",
                            (size_t)RESOLVER_MAX_DNS_RESPONSES,
                            query->hostname != NULL ?
                                    query->hostname : "a name");
                break;
            }

            struct Address *response = new_address_sa(node->ai_addr, (socklen_t)node->ai_addrlen);
            if (response == NULL) {
                err("resolver child: failed to allocate memory for DNS query result address");
                status = ARES_ENOMEM;
                continue;
            }

            /* An address this host has no route to is only kept while it
             * has a route to none, when connecting to it will say why */
            int has_route = resolver_child_has_route(response);
            if (has_route && !*family_has_route) {
                *family_has_route = 1;
                for (; responses_added > 0; responses_added--)
                    free(query->responses[--query->response_count]);
            } else if (!has_route && *family_has_route) {
                free(response);
                continue;
            }

            struct Address **tmp = reallocarray(query->responses,
                    query->response_count + 1, sizeof(struct Address *));
            if (tmp == NULL) {
                err("resolver child: failed to expand DNS response list");
                free(response);
                status = ARES_ENOMEM;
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

    /* Of two reasons to tell, the one other than that there is no address */
    if (status != ARES_SUCCESS && (query->status == ARES_SUCCESS ||
                query->status == ARES_ENOTFOUND ||
                query->status == ARES_ENODATA))
        query->status = status;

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
