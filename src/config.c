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
#ifdef HAVE_BSD_STDLIB_H
#include <bsd/stdlib.h>
#endif
#include <limits.h>
#include <sys/types.h>
#include <stdint.h>
#include <string.h>
#include "util.h"
#include <arpa/inet.h>
#include <sys/stat.h>
#include <strings.h>
#include <errno.h>
#include <ctype.h>
#include <math.h>
#include <netinet/tcp.h>
#include "cfg_parser.h"

#define DEFAULT_IO_COLLECT_INTERVAL 0.0
#define DEFAULT_TIMEOUT_COLLECT_INTERVAL 0.005
#define MAX_IO_COLLECT_INTERVAL 0.1
#define MAX_TIMEOUT_COLLECT_INTERVAL 0.5
#define MAX_IDLE_TIMEOUT 86400
#define MAX_RESOLVER_CACHE_TTL 86400
#include "config.h"
#include "http.h"
#include "resolv.h"
#include "logger.h"
#include "connection.h"
#include "binder.h"
#include <fcntl.h>
#include <unistd.h>
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
#include <libgen.h>
#endif


struct LoggerBuilder {
    const char *filename;
    const char *syslog_facility;
    int priority;
    int priority_given;
};

struct ListenerACLBuilder {
    enum ListenerACLMode mode;
    struct ListenerACLRule_head rules;
};

struct ListenerACLRuleValue {
    char *value;
};

enum GlobalACLPolicy {
    GLOBAL_ACL_POLICY_UNSET = 0,
    GLOBAL_ACL_POLICY_ALLOW,
    GLOBAL_ACL_POLICY_DENY,
};

static enum GlobalACLPolicy global_acl_policy = GLOBAL_ACL_POLICY_UNSET;
static int allow_group_read = 0;
static int allow_immutable = 0;

static int accept_username(struct Config *, const char *);
static int accept_groupname(struct Config *, const char *);
static int accept_pidfile(struct Config *, const char *);
static int accept_per_ip_connection_rate(struct Config *, const char *);
static int accept_per_ip_max_connections(struct Config *, const char *);
static int accept_per_ip_ipv6_prefix(struct Config *, const char *);
static int accept_max_connections(struct Config *, const char *);
static int accept_io_collect_interval(struct Config *, const char *);
static int accept_timeout_collect_interval(struct Config *, const char *);
static int accept_connection_buffer_limit(struct Config *, const char *);
static int accept_client_buffer_limit(struct Config *, const char *);
static int accept_server_buffer_limit(struct Config *, const char *);
static int accept_http_max_headers(struct Config *, const char *);
static int accept_idle_timeout(struct Config *, const char *);
static int accept_tcp_fastopen(struct Config *, const char *);
static int parse_size_value(const char *value, size_t min, size_t max, size_t *out);
static int end_listener_stanza(struct Config *, struct Listener *);
static int end_table_stanza(struct Config *, struct Table *);
static int end_backend(struct Table *, struct Backend *);
static struct LoggerBuilder *new_logger_builder(void);
static int accept_logger_filename(struct LoggerBuilder *, const char *);
static int accept_logger_syslog_facility(struct LoggerBuilder *, const char *);
static int accept_logger_priority(struct LoggerBuilder *, const char *);
static void cleanup_logger_builder(void *);
static int end_error_logger_stanza(struct Config *, struct LoggerBuilder *);
static int end_global_access_logger_stanza(struct Config *, struct LoggerBuilder *);
static int end_listener_access_logger_stanza(struct Listener *, struct LoggerBuilder *);
static struct ResolverConfig *new_resolver_config(void);
static void cleanup_resolver_config(void *);
static int accept_resolver_nameserver(struct ResolverConfig *, const char *);
static int accept_resolver_search(struct ResolverConfig *, const char *);
static int accept_resolver_mode(struct ResolverConfig *, const char *);
static int accept_resolver_max_queries(struct ResolverConfig *, const char *);
static int accept_resolver_max_queries_per_client(struct ResolverConfig *, const char *);
static int accept_resolver_dnssec_validation(struct ResolverConfig *, const char *);
static int accept_resolver_cache_ttl(struct ResolverConfig *, const char *);
static int end_resolver_stanza(struct Config *, struct ResolverConfig *);
static inline size_t string_vector_len(char **);
static int append_to_string_vector(char ***, const char *) __attribute__((nonnull(1)));
static void free_string_vector(char **);
static int string_vectors_equal(char **, char **);
static void print_resolver_config(FILE *, struct ResolverConfig *);
static int validate_config_path(const char *setting, const char *path,
        char **normalized_out);
static int table_serves_port_listener(const struct Config *,
        const struct Table *);


static void *new_listener_acl_builder(void);
static int accept_listener_acl_policy(struct ListenerACLBuilder *, const char *);
static int accept_listener_acl_cidr(struct ListenerACLBuilder *, const char *);
static int end_listener_acl_stanza(struct Listener *, struct ListenerACLBuilder *);
static int accept_backend_acl_policy(struct ListenerACLBuilder *, const char *);
static int end_backend_acl_stanza(struct Config *, struct ListenerACLBuilder *);
static struct ListenerACLRule *new_listener_acl_rule_from_cidr(const char *);
static void *new_listener_acl_value(void);
static int accept_listener_acl_value(struct ListenerACLRuleValue *, const char *);
static int end_listener_acl_value(struct ListenerACLBuilder *, struct ListenerACLRuleValue *);
static void free_listener_acl_builder(struct ListenerACLBuilder *);
static void cleanup_listener_acl_builder(void *);
static void cleanup_listener_acl_value(void *);

#define DEFINE_KEYWORD_PARSE_WRAPPER(fn, type) \
    static int kw_parse_##fn(void *ctx, const char *arg) { \
        return fn((type *)ctx, arg); \
    }

#define DEFINE_KEYWORD_FINALIZE_WRAPPER(fn, parent_type, child_type) \
    static int kw_finalize_##fn(void *parent, void *child) { \
        return fn((parent_type *)parent, (child_type *)child); \
    }

#define DEFINE_KEYWORD_CREATE_WRAPPER(fn) \
    static void *kw_create_##fn(void) { \
        return fn(); \
    }

#define DEFINE_KEYWORD_CLEANUP_WRAPPER(fn, type) \
    static void kw_cleanup_##fn(void *ptr) { \
        fn((type *)ptr); \
    }

DEFINE_KEYWORD_CREATE_WRAPPER(new_logger_builder)
DEFINE_KEYWORD_CREATE_WRAPPER(new_resolver_config)
DEFINE_KEYWORD_CREATE_WRAPPER(new_listener)
DEFINE_KEYWORD_CREATE_WRAPPER(new_table)
DEFINE_KEYWORD_CREATE_WRAPPER(new_backend)

DEFINE_KEYWORD_PARSE_WRAPPER(accept_logger_filename, struct LoggerBuilder)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_logger_syslog_facility, struct LoggerBuilder)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_logger_priority, struct LoggerBuilder)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_nameserver, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_search, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_mode, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_max_queries, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_max_queries_per_client, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_dnssec_validation, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_resolver_cache_ttl, struct ResolverConfig)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_acl_cidr, struct ListenerACLBuilder)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_acl_value, struct ListenerACLRuleValue)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_listener_acl_value, struct ListenerACLBuilder, struct ListenerACLRuleValue)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_protocol, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_reuseport, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_ipv6_v6only, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_table_name, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_fallback_address, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_source_address, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_acl_policy, struct ListenerACLBuilder)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_listener_acl_stanza, struct Listener, struct ListenerACLBuilder)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_backend_acl_policy, struct ListenerACLBuilder)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_backend_acl_stanza, struct Config, struct ListenerACLBuilder)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_listener_access_logger_stanza, struct Listener, struct LoggerBuilder)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_bad_request_action, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_accept_proxy_protocol, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_listener_arg, struct Listener)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_backend_arg, struct Backend)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_backend, struct Table, struct Backend)
DEFINE_KEYWORD_CLEANUP_WRAPPER(free_backend, struct Backend)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_table_arg, struct Table)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_table_backend_affinity, struct Table)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_table_stanza, struct Config, struct Table)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_username, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_groupname, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_pidfile, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_per_ip_connection_rate, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_per_ip_max_connections, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_per_ip_ipv6_prefix, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_max_connections, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_io_collect_interval, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_timeout_collect_interval, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_connection_buffer_limit, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_client_buffer_limit, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_server_buffer_limit, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_http_max_headers, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_idle_timeout, struct Config)
DEFINE_KEYWORD_PARSE_WRAPPER(accept_tcp_fastopen, struct Config)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_resolver_stanza, struct Config, struct ResolverConfig)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_error_logger_stanza, struct Config, struct LoggerBuilder)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_global_access_logger_stanza, struct Config, struct LoggerBuilder)
DEFINE_KEYWORD_FINALIZE_WRAPPER(end_listener_stanza, struct Config, struct Listener)

static const struct Keyword logger_stanza_grammar[] = {
    {
        .keyword="filename",
        .parse_arg=kw_parse_accept_logger_filename,
    },
    {
        .keyword="syslog",
        .parse_arg=kw_parse_accept_logger_syslog_facility,
    },
    {
        .keyword="priority",
        .parse_arg=kw_parse_accept_logger_priority,
    },
    {
        .keyword = NULL,
    },
};

static const struct Keyword resolver_stanza_grammar[] = {
    {
        .keyword="nameserver",
        .parse_arg=kw_parse_accept_resolver_nameserver,
    },
    {
        .keyword="search",
        .parse_arg=kw_parse_accept_resolver_search,
    },
    {
        .keyword="mode",
        .single=1,
        .parse_arg=kw_parse_accept_resolver_mode,
    },
    {
        .keyword="max_concurrent_queries",
        .single=1,
        .parse_arg=kw_parse_accept_resolver_max_queries,
    },
    {
        .keyword="max_concurrent_queries_per_client",
        .single=1,
        .parse_arg=kw_parse_accept_resolver_max_queries_per_client,
    },
    {
        .keyword="dnssec_validation",
        .single=1,
        .parse_arg=kw_parse_accept_resolver_dnssec_validation,
    },
    {
        .keyword="cache_ttl",
        .single=1,
        .parse_arg=kw_parse_accept_resolver_cache_ttl,
    },
    {
        .keyword = NULL,
    },
};

static const struct Keyword listener_acl_stanza_grammar[] = {
    {
        .keyword="cidr",
        .parse_arg=kw_parse_accept_listener_acl_cidr,
    },
    {
        .create=new_listener_acl_value,
        .parse_arg=kw_parse_accept_listener_acl_value,
        .finalize=kw_finalize_end_listener_acl_value,
        .cleanup=cleanup_listener_acl_value,
    },
    {
        .keyword = NULL,
    },
};

static const struct Keyword listener_stanza_grammar[] = {
    {
        .keyword="protocol",
        .parse_arg=kw_parse_accept_listener_protocol,
    },
    {
        .keyword="proto",
        .parse_arg=kw_parse_accept_listener_protocol,
    },
    {
        .keyword="reuseport",
        .single=1,
        .parse_arg=kw_parse_accept_listener_reuseport,
    },
    {
        .keyword="ipv6_v6only",
        .single=1,
        .parse_arg=kw_parse_accept_listener_ipv6_v6only,
    },
    {
        .keyword="table",
        .parse_arg=kw_parse_accept_listener_table_name,
    },
    {
        .keyword="fallback",
        .parse_arg=kw_parse_accept_listener_fallback_address,
    },
    {
        .keyword="source",
        .parse_arg=kw_parse_accept_listener_source_address,
    },
    {
        .keyword="access_log",
        .create=kw_create_new_logger_builder,
        .parse_arg=kw_parse_accept_logger_filename,
        .block_grammar=logger_stanza_grammar,
        .finalize=kw_finalize_end_listener_access_logger_stanza,
        .cleanup=cleanup_logger_builder,
    },
    {
        .keyword="acl",
        .single=1,
        .create=new_listener_acl_builder,
        .parse_arg=kw_parse_accept_listener_acl_policy,
        .block_grammar=listener_acl_stanza_grammar,
        .finalize=kw_finalize_end_listener_acl_stanza,
        .cleanup=cleanup_listener_acl_builder,
    },
    {
        .keyword="bad_requests",
        .single=1,
        .parse_arg=kw_parse_accept_listener_bad_request_action,
    },
    {
        .keyword="proxy_protocol",
        .single=1,
        .parse_arg=kw_parse_accept_listener_accept_proxy_protocol,
    },
    {
        .keyword = NULL,
    },
};

static struct Keyword table_stanza_grammar[] = {
    {
        .keyword="backend_affinity",
        .single=1,
        .parse_arg=kw_parse_accept_table_backend_affinity,
    },
    {
        .create=kw_create_new_backend,
        .parse_arg=kw_parse_accept_backend_arg,
        .finalize=kw_finalize_end_backend,
        .cleanup=kw_cleanup_free_backend,
    },
    {
        .keyword = NULL,
    },
};

static struct Keyword global_grammar[] = {
    {
        .keyword="username",
        .parse_arg=kw_parse_accept_username,
    },
    {
        .keyword="user",
        .parse_arg=kw_parse_accept_username,
    },
    {
        .keyword="groupname",
        .parse_arg=kw_parse_accept_groupname,
    },
    {
        .keyword="group",
        .parse_arg=kw_parse_accept_groupname,
    },
    {
        .keyword="pidfile",
        .parse_arg=kw_parse_accept_pidfile,
    },
    {
        .keyword="per_ip_connection_rate",
        .single=1,
        .parse_arg=kw_parse_accept_per_ip_connection_rate,
    },
    {
        .keyword="per_ip_max_connections",
        .single=1,
        .parse_arg=kw_parse_accept_per_ip_max_connections,
    },
    {
        .keyword="per_ip_ipv6_prefix",
        .single=1,
        .parse_arg=kw_parse_accept_per_ip_ipv6_prefix,
    },
    {
        .keyword="max_connections",
        .single=1,
        .parse_arg=kw_parse_accept_max_connections,
    },
    {
        .keyword="io_collect_interval",
        .single=1,
        .parse_arg=kw_parse_accept_io_collect_interval,
    },
    {
        .keyword="timeout_collect_interval",
        .single=1,
        .parse_arg=kw_parse_accept_timeout_collect_interval,
    },
    {
        .keyword="connection_buffer_limit",
        .single=1,
        .parse_arg=kw_parse_accept_connection_buffer_limit,
    },
    {
        .keyword="client_buffer_limit",
        .single=1,
        .parse_arg=kw_parse_accept_client_buffer_limit,
    },
    {
        .keyword="server_buffer_limit",
        .single=1,
        .parse_arg=kw_parse_accept_server_buffer_limit,
    },
    {
        .keyword="http_max_headers",
        .single=1,
        .parse_arg=kw_parse_accept_http_max_headers,
    },
    {
        .keyword="idle_timeout",
        .single=1,
        .parse_arg=kw_parse_accept_idle_timeout,
    },
    {
        .keyword="tcp_fastopen",
        .single=1,
        .parse_arg=kw_parse_accept_tcp_fastopen,
    },
    {
        .keyword="resolver",
        .create=kw_create_new_resolver_config,
        .block_grammar=resolver_stanza_grammar,
        .finalize=kw_finalize_end_resolver_stanza,
        .cleanup=cleanup_resolver_config,
    },
    {
        .keyword="error_log",
        .create=kw_create_new_logger_builder,
        .block_grammar=logger_stanza_grammar,
        .finalize=kw_finalize_end_error_logger_stanza,
        .cleanup=cleanup_logger_builder,
    },
    {
        .keyword="access_log",
        .create=kw_create_new_logger_builder,
        .block_grammar=logger_stanza_grammar,
        .finalize=kw_finalize_end_global_access_logger_stanza,
        .cleanup=cleanup_logger_builder,
    },
    {
        .keyword="listener",
        .create=kw_create_new_listener,
        .parse_arg=kw_parse_accept_listener_arg,
        .block_grammar=listener_stanza_grammar,
        .finalize=kw_finalize_end_listener_stanza,
        .cleanup=cleanup_listener,
    },
    {
        .keyword="listen",
        .create=kw_create_new_listener,
        .parse_arg=kw_parse_accept_listener_arg,
        .block_grammar=listener_stanza_grammar,
        .finalize=kw_finalize_end_listener_stanza,
        .cleanup=cleanup_listener,
    },
    {
        .keyword="backend_acl",
        .single=1,
        .create=new_listener_acl_builder,
        .parse_arg=kw_parse_accept_backend_acl_policy,
        .block_grammar=listener_acl_stanza_grammar,
        .finalize=kw_finalize_end_backend_acl_stanza,
        .cleanup=cleanup_listener_acl_builder,
    },
    {
        .keyword="table",
        .create=kw_create_new_table,
        .parse_arg=kw_parse_accept_table_arg,
        .block_grammar=table_stanza_grammar,
        .finalize=kw_finalize_end_table_stanza,
        .cleanup=cleanup_table,
    },
    {
        .keyword = NULL,
    },
};

static const char *const resolver_mode_names[] = {
    "DEFAULT",
    "ipv4_only",
    "ipv6_only",
    "ipv4_first",
    "ipv6_first",
};

static const char *const dnssec_validation_mode_names[] = {
    "off",
    "relaxed",
};


/* Whether path, its symlinks followed, is a FIFO in the filesystem. On
 * Linux /dev/fd/N leads to a link to "pipe:[...]", which names nothing;
 * elsewhere it is a character device. */
static int
path_names_fifo(const char *path) {
    struct stat st;
    char *resolved = realpath(path, NULL);
    int fifo = resolved != NULL && lstat(resolved, &st) == 0 &&
        S_ISFIFO(st.st_mode);

    free(resolved);
    return fifo;
}

struct Config *
init_config(const char *filename, struct ev_loop *loop, int fatal_on_perm_error) {
    struct Config *config = calloc(1, sizeof(struct Config));
    if (config == NULL) {
        err("%s: malloc", __func__);
        return NULL;
    }

    config->resolver.max_concurrent_queries = DEFAULT_DNS_QUERY_CONCURRENCY;
    config->resolver.max_queries_per_client = DEFAULT_DNS_QUERIES_PER_CLIENT;
    config->resolver.dnssec_validation_mode = DEFAULT_DNSSEC_VALIDATION_MODE;
    config->per_ip_connection_rate = DEFAULT_PER_IP_CONNECTION_RATE;
    config->per_ip_max_connections = DEFAULT_PER_IP_MAX_CONNECTIONS;
    config->per_ip_ipv6_prefix = DEFAULT_PER_IP_IPV6_PREFIX;
    config->client_buffer_limit = DEFAULT_CLIENT_BUFFER_LIMIT;
    config->server_buffer_limit = DEFAULT_SERVER_BUFFER_LIMIT;
    config->http_max_headers = HTTP_DEFAULT_MAX_HEADERS;
    config->idle_timeout = CONNECTION_DEFAULT_IDLE_TIMEOUT;
    config->max_connections = DEFAULT_MAX_CONNECTIONS;

    SLIST_INIT(&config->listeners);
    SLIST_INIT(&config->tables);
    SLIST_INIT(&config->backend_acl_rules);

    config->io_collect_interval = DEFAULT_IO_COLLECT_INTERVAL;
    config->timeout_collect_interval = DEFAULT_TIMEOUT_COLLECT_INTERVAL;

    config->filename = strdup(filename);
    if (config->filename == NULL) {
        err("%s: strdup", __func__);
        free_config(config, loop);
        return NULL;
    }

    global_acl_policy = GLOBAL_ACL_POLICY_UNSET;

    /* O_NONBLOCK keeps a FIFO with no writer from blocking the open,
     * which is then refused below */
    int config_fd = open(config->filename, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int config_flags;
    FILE *file = NULL;
    if (config_fd >= 0 && (config_flags = fcntl(config_fd, F_GETFL)) != -1 &&
            fcntl(config_fd, F_SETFL, config_flags & ~O_NONBLOCK) != -1)
        file = fdopen(config_fd, "r");
    if (file == NULL) {
        err("%s: unable to open configuration file: %s",
                __func__, config->filename);
        if (config_fd >= 0)
            close(config_fd);
        free_config(config, loop);
        return NULL;
    }

    /* Check permissions on opened file to prevent TOCTOU.
     * With -g flag, group-read (0640) is allowed for SIGHUP reload support.
     * Without -g, only owner access (0600) is permitted. With -i, a file
     * no one may write, as on an immutable store such as the Nix store,
     * may be read by anyone. The owner must be root or the user sniproxy
     * runs as: whoever may edit the file picks, among others, the log
     * files that a start as root hands over to the configured user. */
    struct stat config_st;
    if (fstat(fileno(file), &config_st) != 0) {
        err("%s: unable to stat configuration file %s: %s",
            __func__, config->filename, strerror(errno));
        fclose(file);
        free_config(config, loop);
        return NULL;
    }

    /* Reading a directory fails, which would otherwise look like the
     * end of an empty configuration, and so does reading a FIFO no one
     * writes to. A pipe named by a path such as /dev/stdin or /dev/fd/63,
     * as <(...) in a shell gives, has a writer: that path does not lead
     * to a FIFO in the filesystem, even through symlinks. */
    if (S_ISDIR(config_st.st_mode)) {
        err("%s: configuration file %s is a directory",
                __func__, config->filename);
        fclose(file);
        free_config(config, loop);
        return NULL;
    }
    if (!S_ISREG(config_st.st_mode) &&
            !(S_ISFIFO(config_st.st_mode) &&
                !path_names_fifo(config->filename))) {
        err("%s: configuration file %s is not a regular file",
                __func__, config->filename);
        fclose(file);
        free_config(config, loop);
        return NULL;
    }

    mode_t perm_mask = allow_group_read ? 0037 : 0077;
    int read_only = (config_st.st_mode & 0222) == 0;
    const char *perm_msg = NULL;
    if (config_st.st_uid != 0 && config_st.st_uid != geteuid())
        perm_msg = geteuid() == 0
            ? "must be owned by root when sniproxy runs as root"
            : "must be owned by root or by the user running sniproxy";
    else if ((config_st.st_mode & perm_mask) != 0 &&
            !(allow_immutable && read_only)) {
        if (read_only && (config_st.st_mode & 0007) != 0)
            perm_msg = allow_group_read
                ? "must not be world accessible "
                    "(use -i on an immutable store)"
                : "must not be group/world accessible "
                    "(use -i on an immutable store)";
        else if (allow_group_read)
            perm_msg = "must not be group-writable or world accessible "
                "(max 0640)";
        else
            perm_msg = "must not be group/world accessible "
                "(max 0600, use -g for 0640)";
    }
    if (perm_msg != NULL) {
        if (fatal_on_perm_error) {
            /* Use original filename parameter to avoid use-after-free.
             * config->filename will be freed by free_config() below, so we
             * must not dereference it in the fatal() call. */
            fprintf(stderr, "FATAL: Config file %s %s (owner %u, mode %04o)\n",
                filename, perm_msg, (unsigned int)config_st.st_uid,
                config_st.st_mode & 0777);
            fclose(file);
            free_config(config, loop);
            fatal("Config file %s %s (owner %u, mode %04o)",
                filename, perm_msg, (unsigned int)config_st.st_uid,
                config_st.st_mode & 0777);
        }
        err("%s: Config file %s %s (owner %u, mode %04o)",
            __func__, config->filename, perm_msg,
            (unsigned int)config_st.st_uid, config_st.st_mode & 0777);
        fclose(file);
        free_config(config, loop);
        return NULL;
    }

    int parsed = parse_config(config, file, global_grammar, "global");

    /* A read error ends the tokenizer as the end of the file would, and
     * must not leave a reload with what was read up to it */
    if (parsed > 0 && ferror(file)) {
        err("%s: error reading configuration file %s", __func__,
                config->filename);
        fclose(file);
        free_config(config, loop);
        return NULL;
    }

    if (parsed <= 0) {
        off_t whence = ftello(file);
        char line[256];

        err("error parsing %s at %jd near:", filename, (intmax_t)whence);

        /* SECURITY: Validate seek position to prevent reading before file start.
         * Only seek back if we're at least 20 bytes into the file to avoid
         * negative positions which could expose unintended data. */
        if (whence >= 20) {
            fseeko(file, (off_t)-20, SEEK_CUR);
        } else if (whence > 0) {
            /* Seek to start of file if we're less than 20 bytes in */
            fseeko(file, 0, SEEK_SET);
        }
        /* Else: already at start, no seek needed */

        for (int i = 0; i < 5; i++) {
            off_t line_pos = ftello(file);
            if (line_pos < 0) break;  /* ftello error */
            if (fgets(line, sizeof(line), file) != NULL)
                err(" %jd\t%s", (intmax_t)line_pos, line);
        }

        free_config(config, loop);
        config = NULL;
    }

    fclose(file);

    /* Reset global ACL policy state - only needed during parsing */
    global_acl_policy = GLOBAL_ACL_POLICY_UNSET;

    /* An empty file, or a pipe read to its end before, parses without
     * error; applied by a reload it would close every listener */
    if (config != NULL && SLIST_EMPTY(&config->listeners)) {
        err("%s: configuration file %s defines no listener", __func__,
                config->filename);
        free_config(config, loop);
        config = NULL;
    }

    /* Listeners without access logger defined used global access log */
    if (config != NULL && config->access_log != NULL) {
        struct Listener *listener = SLIST_FIRST(&config->listeners);
        while (listener != NULL) {
            if (listener->access_log == NULL) {
                listener->access_log = logger_ref_get(config->access_log);
            }
            listener = SLIST_NEXT(listener, entries);
        }
    }

    /* Every listener must reference a defined table. Checking here makes
     * config test, startup and reload reject such configs uniformly,
     * instead of config test passing and reload silently keeping the
     * previous table while init_listener fails only at startup. */
    if (config != NULL) {
        struct Listener *listener = SLIST_FIRST(&config->listeners);
        while (listener != NULL) {
            const char *table_name = listener->table_name != NULL ?
                    listener->table_name : "(default)";
            struct Table *table = table_lookup(&config->tables,
                    listener->table_name);
            if (table == NULL) {
                err("Table \"%s\" not defined", table_name);
                free_config(config, loop);
                return NULL;
            }
            /* A table may be shared with TCP listeners, so this is legal. */
            if (listener->protocol->sock_type == SOCK_DGRAM &&
                    table_uses_proxy_header(table))
                warn("dtls listener using table \"%s\" ignores the "
                        "proxy_protocol option of its entries", table_name);
            /* A unix socket listener has no port to give the entries and
             * the fallback that leave theirs out */
            if (address_sa(listener->address)->sa_family == AF_UNIX) {
                const struct Backend *portless = table_portless_backend(table);
                const struct Address *fallback = listener->fallback_address;
                char address[ADDRESS_BUFFER_SIZE];
                char listener_address[ADDRESS_BUFFER_SIZE];

                if (portless != NULL) {
                    display_address(portless->address, address,
                            sizeof(address));
                    display_address(listener->address, listener_address,
                            sizeof(listener_address));
                    /* The entry may be meant for a listener with a port
                     * that shares the table */
                    if (table_serves_port_listener(config, table)) {
                        warn("Table \"%s\" entry %s has no port, so unix "
                                "socket listener %s cannot use it",
                                table_name, address, listener_address);
                    } else {
                        err("Table \"%s\" entry %s needs a port to serve "
                                "unix socket listener %s", table_name,
                                address, listener_address);
                        free_config(config, loop);
                        return NULL;
                    }
                }
                if (fallback != NULL && address_port(fallback) == 0 &&
                        !(address_is_sockaddr(fallback) &&
                          address_sa(fallback)->sa_family == AF_UNIX)) {
                    err("Fallback %s of unix socket listener %s needs a port",
                            display_address(fallback, address,
                                sizeof(address)),
                            display_address(listener->address,
                                listener_address, sizeof(listener_address)));
                    free_config(config, loop);
                    return NULL;
                }
            }
            listener = SLIST_NEXT(listener, entries);
        }
    }

    /* The caller switches to the new error log once it takes the config:
     * a failed reload keeps the running one, and a start as root first
     * checks the log files it is about to write to */
    return(config);
}

/* Whether a listener other than a unix socket one uses the table */
static int
table_serves_port_listener(const struct Config *config,
        const struct Table *table) {
    const struct Listener *listener;

    SLIST_FOREACH(listener, &config->listeners, entries)
        if (address_sa(listener->address)->sa_family != AF_UNIX &&
                table_lookup(&config->tables, listener->table_name) == table)
            return 1;

    return 0;
}

void
free_config(struct Config *config, struct ev_loop *loop) {
    free(config->filename);
    free(config->user);
    free(config->group);
    free(config->pidfile);

    free_string_vector(config->resolver.nameservers);
    config->resolver.nameservers = NULL;
    free_string_vector(config->resolver.search);
    config->resolver.search = NULL;

    logger_ref_put(config->access_log);
    logger_ref_put(config->error_log);
    free_listeners(&config->listeners, loop);
    free_tables(&config->tables);

    while (!SLIST_EMPTY(&config->backend_acl_rules)) {
        struct ListenerACLRule *rule = SLIST_FIRST(&config->backend_acl_rules);
        SLIST_REMOVE_HEAD(&config->backend_acl_rules, entries);
        free(rule);
    }

    free(config);
}

void
reload_config(struct Config *config, struct ev_loop *loop) {
    notice("reloading configuration from %s", config->filename);

    struct Config *new_config = init_config(config->filename, loop, 0);
    if (new_config == NULL) {
        err("failed to reload %s", config->filename);
        return;
    }
    set_default_logger(new_config->error_log);

    /* Warn if user or group changed since privileges cannot be re-dropped */
    if ((config->user == NULL) != (new_config->user == NULL) ||
            (config->user != NULL && new_config->user != NULL &&
             strcmp(config->user, new_config->user) != 0))
        warn("ignoring changed user directive on reload "
             "(privilege drop is irreversible)");
    if ((config->group == NULL) != (new_config->group == NULL) ||
            (config->group != NULL && new_config->group != NULL &&
             strcmp(config->group, new_config->group) != 0))
        warn("ignoring changed group directive on reload "
             "(privilege drop is irreversible)");

    /* The pidfile was written, and is removed at exit, using the path from
     * the startup config; a new path would orphan the existing file. */
    if ((config->pidfile == NULL) != (new_config->pidfile == NULL) ||
            (config->pidfile != NULL && new_config->pidfile != NULL &&
             strcmp(config->pidfile, new_config->pidfile) != 0))
        warn("ignoring changed pidfile directive on reload "
             "(requires restart)");

    /* TCP_FASTOPEN is set on the listening socket when it is created, so a
     * change only reaches listeners that are created by this reload. */
    if (config->tcp_fastopen != new_config->tcp_fastopen)
        warn("ignoring changed tcp_fastopen directive on reload for existing "
             "listeners (requires restart)");

    /* The resolver process reads its settings, and resolv.conf, only when it
     * starts. The current ones outlive it, so take over the new vectors. */
    struct ResolverConfig *cur = &config->resolver;
    struct ResolverConfig *want = &new_config->resolver;
    int changed = !string_vectors_equal(cur->nameservers, want->nameservers) ||
            !string_vectors_equal(cur->search, want->search) ||
            cur->mode != want->mode ||
            cur->dnssec_validation_mode != want->dnssec_validation_mode ||
            cur->cache_ttl != want->cache_ttl;
    if (changed) {
        char **nameservers = cur->nameservers;
        char **search = cur->search;

        cur->nameservers = want->nameservers;
        cur->search = want->search;
        want->nameservers = nameservers;
        want->search = search;
        cur->mode = want->mode;
        cur->dnssec_validation_mode = want->dnssec_validation_mode;
        cur->cache_ttl = want->cache_ttl;
    }
    resolv_reload(cur->nameservers, cur->search, cur->mode,
            cur->dnssec_validation_mode, cur->cache_ttl, changed);

    /* update access_log */
    logger_ref_put(config->access_log);
    config->access_log = logger_ref_get(new_config->access_log);

    /* The new error log is the default logger now; adopt it here too so
     * the one from the previous config is released instead of being
     * pinned for the lifetime of the process. */
    logger_ref_put(config->error_log);
    config->error_log = logger_ref_get(new_config->error_log);

    reload_tables(&config->tables, &new_config->tables);

    /* Register new listener addresses with the binder before reload so
     * that listeners on privileged ports can be bound successfully */
    struct Listener *new_listener = SLIST_FIRST(&new_config->listeners);
    while (new_listener != NULL) {
        const struct sockaddr *sa = address_sa(new_listener->address);
        socklen_t sa_len = address_sa_len(new_listener->address);
        if (sa != NULL && sa_len > 0 &&
                binder_register_allowed_address(sa, (size_t)sa_len) < 0) {
            if (errno == ENOSPC)
                err("The binder knows %d listener addresses at most: a "
                        "privileged one past them cannot be bound",
                        BINDER_MAX_ALLOWED);
            else
                err("Failed to register listener address with binder; "
                        "binding privileged addresses may fail");
        }
        new_listener = SLIST_NEXT(new_listener, entries);
    }

    listeners_set_tcp_fastopen(new_config->tcp_fastopen);

    listeners_reload(&config->listeners, &new_config->listeners,
            &config->tables, loop);

    config->per_ip_connection_rate = new_config->per_ip_connection_rate;
    connections_set_per_ip_connection_rate(config->per_ip_connection_rate);

    config->per_ip_max_connections = new_config->per_ip_max_connections;
    connections_set_per_ip_max_connections(config->per_ip_max_connections);

    config->per_ip_ipv6_prefix = new_config->per_ip_ipv6_prefix;
    connections_set_per_ip_ipv6_prefix(config->per_ip_ipv6_prefix);

    config->max_connections = new_config->max_connections;

    config->io_collect_interval = new_config->io_collect_interval;
    config->timeout_collect_interval = new_config->timeout_collect_interval;

    config->resolver.max_queries_per_client = new_config->resolver.max_queries_per_client;
    connections_set_dns_query_per_client_limit(config->resolver.max_queries_per_client);
    config->resolver.max_concurrent_queries = new_config->resolver.max_concurrent_queries;
    connections_set_dns_query_limit(config->resolver.max_concurrent_queries);
    config->client_buffer_limit = new_config->client_buffer_limit;
    config->server_buffer_limit = new_config->server_buffer_limit;
    connections_set_buffer_limits(config->client_buffer_limit,
            config->server_buffer_limit);
    config->http_max_headers = new_config->http_max_headers;
    http_set_max_headers(config->http_max_headers);
    config->idle_timeout = new_config->idle_timeout;
    connections_set_idle_timeout(config->idle_timeout);

    config->backend_acl_mode = new_config->backend_acl_mode;
    connections_set_backend_acl(config->backend_acl_mode,
            &new_config->backend_acl_rules);

    config->tcp_fastopen = new_config->tcp_fastopen;
    connections_set_tcp_fastopen(config->tcp_fastopen);

    free_config(new_config, loop);
}

void
print_config(FILE *file, struct Config *config) {
    struct Listener *listener = NULL;
    struct Table *table = NULL;

    if (config->filename)
        fprintf(file, "# Config loaded from %s\n\n", config->filename);

    if (config->user)
        fprintf(file, "username %s\n\n", config->user);

    if (config->group)
        fprintf(file, "groupname %s\n\n", config->group);

    if (config->pidfile)
        fprintf(file, "pidfile %s\n\n", config->pidfile);

    if (config->per_ip_connection_rate > 0.0)
        fprintf(file, "per_ip_connection_rate %.3f\n\n", config->per_ip_connection_rate);

    if (config->per_ip_max_connections > 0)
        fprintf(file, "per_ip_max_connections %zu\n\n", config->per_ip_max_connections);

    if (config->per_ip_ipv6_prefix != DEFAULT_PER_IP_IPV6_PREFIX)
        fprintf(file, "per_ip_ipv6_prefix %u\n\n", config->per_ip_ipv6_prefix);

    if (config->max_connections > 0)
        fprintf(file, "max_connections %zu\n\n", config->max_connections);

    if (config->io_collect_interval > 0.0)
        fprintf(file, "io_collect_interval %.6f\n\n", config->io_collect_interval);

    if (config->timeout_collect_interval > 0.0)
        fprintf(file, "timeout_collect_interval %.6f\n\n", config->timeout_collect_interval);

    if (config->client_buffer_limit == config->server_buffer_limit)
        fprintf(file, "connection_buffer_limit %zu\n\n",
                config->client_buffer_limit);
    else {
        fprintf(file, "client_buffer_limit %zu\n", config->client_buffer_limit);
        fprintf(file, "server_buffer_limit %zu\n\n", config->server_buffer_limit);
    }

    if (config->http_max_headers != HTTP_DEFAULT_MAX_HEADERS)
        fprintf(file, "http_max_headers %zu\n\n", config->http_max_headers);

    if (config->idle_timeout != CONNECTION_DEFAULT_IDLE_TIMEOUT)
        fprintf(file, "idle_timeout %.0f\n\n", config->idle_timeout);

    if (config->tcp_fastopen)
        fprintf(file, "tcp_fastopen on\n\n");

    if (config->backend_acl_mode == LISTENER_ACL_MODE_ALLOW_EXCEPT)
        fprintf(file, "backend_acl allow_except { ... }\n\n");
    else if (config->backend_acl_mode == LISTENER_ACL_MODE_DENY_EXCEPT)
        fprintf(file, "backend_acl deny_except { ... }\n\n");

    print_resolver_config(file, &config->resolver);

    SLIST_FOREACH(listener, &config->listeners, entries) {
        print_listener_config(file, listener);
    }

    SLIST_FOREACH(table, &config->tables, entries) {
        print_table_config(file, table);
    }
}

static int
parse_size_value(const char *value, size_t min, size_t max, size_t *out) {
    if (value == NULL || out == NULL)
        return -1;

    if (strchr(value, '-') != NULL)
        return -1;

    errno = 0;
    char *end = NULL;
    unsigned long long base = strtoull(value, &end, 10);
    if (errno != 0 || end == value)
        return -1;

    unsigned long long factor = 1;
    if (*end != '\0') {
        if (end[1] != '\0')
            return -1;
        switch (tolower((unsigned char)*end)) {
            case 'k':
                factor = 1024ULL;
                break;
            case 'm':
                factor = 1024ULL * 1024ULL;
                break;
            case 'g':
                factor = 1024ULL * 1024ULL * 1024ULL;
                break;
            default:
                return -1;
        }
    }

    if (base > (unsigned long long)(SIZE_MAX / factor))
        return -1;

    size_t bytes = (size_t)(base * factor);
    if (bytes < min || bytes > max)
        return -1;

    *out = bytes;
    return 0;
}

static int
accept_connection_buffer_limit(struct Config *config, const char *value) {
    size_t bytes;
    if (parse_size_value(value, MIN_CONNECTION_BUFFER_LIMIT,
            MAX_CONNECTION_BUFFER_LIMIT, &bytes) < 0) {
        err("Invalid connection_buffer_limit '%s', must be a size from "
                "8k to 1g", value);
        return -1;
    }

    config->client_buffer_limit = bytes;
    config->server_buffer_limit = bytes;
    return 1;
}

static int
accept_client_buffer_limit(struct Config *config, const char *value) {
    size_t bytes;
    if (parse_size_value(value, MIN_CONNECTION_BUFFER_LIMIT,
            MAX_CONNECTION_BUFFER_LIMIT, &bytes) < 0) {
        err("Invalid client_buffer_limit '%s', must be a size from "
                "8k to 1g", value);
        return -1;
    }

    config->client_buffer_limit = bytes;
    return 1;
}

static int
accept_server_buffer_limit(struct Config *config, const char *value) {
    size_t bytes;
    if (parse_size_value(value, MIN_CONNECTION_BUFFER_LIMIT,
            MAX_CONNECTION_BUFFER_LIMIT, &bytes) < 0) {
        err("Invalid server_buffer_limit '%s', must be a size from "
                "8k to 1g", value);
        return -1;
    }

    config->server_buffer_limit = bytes;
    return 1;
}

static int
accept_http_max_headers(struct Config *config, const char *value) {
    char *endptr = NULL;
    unsigned long parsed;

    if (value == NULL)
        return -1;

    errno = 0;
    parsed = strtoul(value, &endptr, 10);
    if (errno != 0 || endptr == value || *endptr != '\0') {
        err("Invalid http_max_headers '%s'", value);
        return -1;
    }

    if (parsed < MIN_HTTP_MAX_HEADERS || parsed > MAX_HTTP_MAX_HEADERS) {
        err("http_max_headers must be between %u and %u",
                MIN_HTTP_MAX_HEADERS, MAX_HTTP_MAX_HEADERS);
        return -1;
    }

    config->http_max_headers = (size_t)parsed;
    return 1;
}

static int
accept_tcp_fastopen(struct Config *config, const char *value) {
    if (value == NULL)
        return 0;

    int enabled = parse_boolean(value);
    if (enabled < 0) {
        err("Invalid tcp_fastopen value '%s' (expected yes or no)", value);
        return 0;
    }
    config->tcp_fastopen = enabled;

#if !defined(TCP_FASTOPEN)
    if (config->tcp_fastopen) {
        err("TCP Fast Open not supported on this platform");
        return 0;
    }
#endif

    return 1;
}

static void *
new_listener_acl_builder(void) {
    struct ListenerACLBuilder *builder = calloc(1, sizeof(*builder));
    if (builder == NULL) {
        err("%s: calloc", __func__);
        return NULL;
    }

    builder->mode = LISTENER_ACL_MODE_ALLOW_EXCEPT;
    SLIST_INIT(&builder->rules);

    return builder;
}

static void
free_listener_acl_builder(struct ListenerACLBuilder *builder) {
    struct ListenerACLRule *rule;

    if (builder == NULL)
        return;

    while ((rule = SLIST_FIRST(&builder->rules)) != NULL) {
        SLIST_REMOVE_HEAD(&builder->rules, entries);
        free(rule);
    }

    free(builder);
}

static void
cleanup_listener_acl_builder(void *builder_ptr) {
    free_listener_acl_builder((struct ListenerACLBuilder *)builder_ptr);
}

static struct ListenerACLRule *
new_listener_acl_rule_from_cidr(const char *value) {
    struct ListenerACLRule *rule = NULL;
    char *tmp = NULL;
    char *slash = NULL;
    char *prefix = NULL;
    char *endptr = NULL;
    long prefix_len;

    if (value == NULL)
        return NULL;

    tmp = strdup(value);
    if (tmp == NULL) {
        err("%s: strdup", __func__);
        return NULL;
    }

    slash = strchr(tmp, '/');
    if (slash == NULL) {
        err("ACL entry must be specified as CIDR: %s", value);
        free(tmp);
        return NULL;
    }

    *slash = '\0';
    prefix = slash + 1;
    errno = 0;
    prefix_len = strtol(prefix, &endptr, 10);
    if (errno != 0 || endptr == prefix || *endptr != '\0' || prefix_len < 0) {
        err("Invalid prefix length in ACL entry: %s", value);
        free(tmp);
        return NULL;
    }

    rule = calloc(1, sizeof(*rule));
    if (rule == NULL) {
        err("%s: calloc", __func__);
        free(tmp);
        return NULL;
    }

    if (inet_pton(AF_INET, tmp, &rule->network.in) == 1) {
        if (prefix_len > 32) {
            err("IPv4 prefix length out of range in ACL entry: %s", value);
            free(rule);
            free(tmp);
            return NULL;
        }
        rule->family = AF_INET;
    } else if (inet_pton(AF_INET6, tmp, &rule->network.in6) == 1) {
        if (prefix_len > 128) {
            err("IPv6 prefix length out of range in ACL entry: %s", value);
            free(rule);
            free(tmp);
            return NULL;
        }
        rule->family = AF_INET6;

        /* Addresses in the IPv4-mapped range are matched against the IPv4
         * rules, so a rule for them, as copied from a log line such as
         * [::ffff:192.0.2.1]:4711, is kept as the IPv4 rule it stands
         * for; as an IPv6 rule it would never match. */
        if (IN6_IS_ADDR_V4MAPPED(&rule->network.in6) && prefix_len >= 96) {
            struct in_addr in;

            memcpy(&in, &rule->network.in6.s6_addr[12], sizeof(in));
            memset(&rule->network, 0, sizeof(rule->network));
            rule->network.in = in;
            rule->family = AF_INET;
            prefix_len -= 96;
        }
    } else {
        err("Invalid network address in ACL entry: %s", value);
        free(rule);
        free(tmp);
        return NULL;
    }

    rule->prefix_len = (uint8_t)prefix_len;

    free(tmp);

    return rule;
}

static void *
new_listener_acl_value(void) {
    struct ListenerACLRuleValue *value = calloc(1, sizeof(*value));
    if (value == NULL) {
        err("%s: calloc", __func__);
        return NULL;
    }

    return value;
}

static void
cleanup_listener_acl_value(void *value_ptr) {
    struct ListenerACLRuleValue *value = (struct ListenerACLRuleValue *)value_ptr;
    if (value == NULL)
        return;

    free(value->value);
    free(value);
}

static int
accept_listener_acl_value(struct ListenerACLRuleValue *entry, const char *value) {
    if (entry == NULL || value == NULL)
        return 0;

    if (entry->value != NULL) {
        err("Unexpected extra token in ACL entry: %s", value);
        return 0;
    }

    entry->value = strdup(value);
    if (entry->value == NULL) {
        err("%s: strdup", __func__);
        return -1;
    }

    return 1;
}

static int
end_listener_acl_value(struct ListenerACLBuilder *builder, struct ListenerACLRuleValue *entry) {
    int result = 0;

    if (builder == NULL || entry == NULL)
        return 0;

    if (entry->value == NULL) {
        err("ACL entry must specify an address or network");
        return 0;
    }

    result = accept_listener_acl_cidr(builder, entry->value);

    if (result > 0) {
        free(entry->value);
        free(entry);
    }

    return result;
}

static int
accept_listener_acl_policy(struct ListenerACLBuilder *builder, const char *policy) {
    if (builder == NULL || policy == NULL)
        return 0;

    if (strcasecmp(policy, "allow_except") == 0) {
        if (global_acl_policy == GLOBAL_ACL_POLICY_DENY) {
            err("acl allow_except and deny_except stanzas are mutually exclusive");
            return 0;
        }
        global_acl_policy = GLOBAL_ACL_POLICY_ALLOW;
        builder->mode = LISTENER_ACL_MODE_ALLOW_EXCEPT;
    } else if (strcasecmp(policy, "deny_except") == 0) {
        if (global_acl_policy == GLOBAL_ACL_POLICY_ALLOW) {
            err("acl allow_except and deny_except stanzas are mutually exclusive");
            return 0;
        }
        global_acl_policy = GLOBAL_ACL_POLICY_DENY;
        builder->mode = LISTENER_ACL_MODE_DENY_EXCEPT;
    } else {
        err("Unknown ACL policy: %s", policy);
        return 0;
    }

    return 1;
}

static int
accept_listener_acl_cidr(struct ListenerACLBuilder *builder, const char *value) {
    struct ListenerACLRule *rule;

    if (builder == NULL || value == NULL)
        return 0;

    rule = new_listener_acl_rule_from_cidr(value);
    if (rule == NULL)
        return 0;

    SLIST_INSERT_HEAD(&builder->rules, rule, entries);
    return 1;
}

static int
end_listener_acl_stanza(struct Listener *listener, struct ListenerACLBuilder *builder) {
    if (listener == NULL || builder == NULL)
        return 0;

    if (listener->acl_mode != LISTENER_ACL_MODE_DISABLED ||
            !SLIST_EMPTY(&listener->acl_rules)) {
        err("Duplicate ACL definition for listener");
        return 0;
    }

    /* Enforce mutual exclusivity even when the policy was implicit
     * (defaulting to allow_except when no policy argument given). */
    enum GlobalACLPolicy effective = (builder->mode == LISTENER_ACL_MODE_DENY_EXCEPT) ?
            GLOBAL_ACL_POLICY_DENY : GLOBAL_ACL_POLICY_ALLOW;

    if (global_acl_policy == GLOBAL_ACL_POLICY_UNSET) {
        global_acl_policy = effective;
    } else if (global_acl_policy != effective) {
        err("acl allow_except and deny_except stanzas are mutually exclusive");
        return 0;
    }

    listener->acl_mode = builder->mode;
    listener->acl_rules = builder->rules;
    SLIST_INIT(&builder->rules);

    free_listener_acl_builder(builder);
    return 1;
}

static int
accept_backend_acl_policy(struct ListenerACLBuilder *builder, const char *policy) {
    if (builder == NULL || policy == NULL)
        return 0;

    if (strcasecmp(policy, "allow_except") == 0) {
        builder->mode = LISTENER_ACL_MODE_ALLOW_EXCEPT;
    } else if (strcasecmp(policy, "deny_except") == 0) {
        builder->mode = LISTENER_ACL_MODE_DENY_EXCEPT;
    } else {
        err("Unknown backend_acl policy: %s", policy);
        return 0;
    }

    return 1;
}

static int
end_backend_acl_stanza(struct Config *config, struct ListenerACLBuilder *builder) {
    if (config == NULL || builder == NULL)
        return 0;

    if (config->backend_acl_mode != LISTENER_ACL_MODE_DISABLED ||
            !SLIST_EMPTY(&config->backend_acl_rules)) {
        err("Duplicate backend_acl definition");
        return 0;
    }

    config->backend_acl_mode = builder->mode;
    config->backend_acl_rules = builder->rules;
    SLIST_INIT(&builder->rules);

    free_listener_acl_builder(builder);
    return 1;
}

enum path_canon_result {
    PATH_CANON_OK = 0,
    PATH_CANON_NOT_ABSOLUTE,
    PATH_CANON_PARENT_REFERENCE,
    PATH_CANON_TOO_LONG,
    PATH_CANON_INVALID
};

static enum path_canon_result
canonicalize_absolute_path(const char *path, char *normalized,
        size_t normalized_len) {
    if (path == NULL || normalized == NULL || normalized_len == 0)
        return PATH_CANON_INVALID;

    if (*path != '/')
        return PATH_CANON_NOT_ABSOLUTE;

    size_t out = 0;
    normalized[out++] = '/';

    const char *p = path;
    while (*p == '/')
        p++;

    if (*p == '\0') {
        if (out >= normalized_len)
            return PATH_CANON_TOO_LONG;
        normalized[out] = '\0';
        return PATH_CANON_OK;
    }

    while (*p != '\0') {
        const char *component = p;
        while (*p != '/' && *p != '\0')
            p++;
        size_t len = (size_t)(p - component);

        while (*p == '/')
            p++;

        if (len == 0)
            continue;

        if (len == 1 && component[0] == '.')
            continue;

        if (len == 2 && component[0] == '.' && component[1] == '.')
            return PATH_CANON_PARENT_REFERENCE;

        if (out > 1) {
            if (out >= normalized_len)
                return PATH_CANON_TOO_LONG;
            normalized[out++] = '/';
        }

        if (len >= normalized_len - out)
            return PATH_CANON_TOO_LONG;

        memcpy(normalized + out, component, len);
        out += len;
    }

    if (out >= normalized_len)
        return PATH_CANON_TOO_LONG;

    normalized[out] = '\0';

    return PATH_CANON_OK;
}

static int
validate_config_path(const char *setting, const char *path,
        char **normalized_out) {
    if (path == NULL || setting == NULL) {
        err("Invalid %s path", setting != NULL ? setting : "(unknown)");
        return 0;
    }

    char normalized[PATH_MAX];
    enum path_canon_result result = canonicalize_absolute_path(path, normalized,
            sizeof(normalized));

    switch (result) {
        case PATH_CANON_OK:
            break;
        case PATH_CANON_NOT_ABSOLUTE:
            err("%s path must be absolute: %s", setting, path);
            return 0;
        case PATH_CANON_PARENT_REFERENCE:
            err("%s path must not include '..' components: %s", setting, path);
            return 0;
        case PATH_CANON_TOO_LONG:
            err("%s path is too long after normalization: %s", setting, path);
            return 0;
        case PATH_CANON_INVALID:
        default:
            err("Invalid %s path", setting);
            return 0;
    }

    if (normalized_out != NULL) {
        char *copy = strdup(normalized);
        if (copy == NULL) {
            err("%s: strdup", __func__);
            return 0;
        }
        *normalized_out = copy;
    }

    return 1;
}

static int
accept_username(struct Config *config, const char *username) {
    if (config->user != NULL) {
        err("Duplicate username: %s", username);
        return 0;
    }
    config->user = strdup(username);
    if (config->user == NULL) {
        err("%s: strdup", __func__);
        return -1;
    }

    return 1;
}

static int
accept_groupname(struct Config *config, const char *groupname) {
    if (config->group != NULL) {
        err("Duplicate groupname: %s", groupname);
        return 0;
    }
    config->group = strdup(groupname);
    if (config->group == NULL) {
        err("%s: strdup", __func__);
        return -1;
    }

    return 1;
}

static int
accept_pidfile(struct Config *config, const char *pidfile) {
    if (config->pidfile != NULL) {
        err("Duplicate pidfile: %s", pidfile);
        return 0;
    }
    char *normalized = NULL;
    if (!validate_config_path("pidfile", pidfile, &normalized))
        return 0;
    config->pidfile = normalized;

    return 1;
}

static int
accept_per_ip_connection_rate(struct Config *config, const char *value) {
    char *endptr = NULL;
    double rate = strtod(value, &endptr);

    if (endptr == value || (endptr != NULL && *endptr != '\0')) {
        err("Unable to parse per_ip_connection_rate '%s'", value);
        return 0;
    }
    if (rate < 0.0) {
        err("per_ip_connection_rate must be non-negative: %s", value);
        return 0;
    }
    if (!isfinite(rate)) {
        err("per_ip_connection_rate must be a finite number: %s", value);
        return 0;
    }

    config->per_ip_connection_rate = rate;

    return 1;
}

static int
accept_per_ip_max_connections(struct Config *config, const char *value) {
    if (value == NULL)
        return 0;

    if (strchr(value, '-') != NULL) {
        err("Invalid per_ip_max_connections '%s'", value);
        return 0;
    }

    errno = 0;
    char *end = NULL;
    unsigned long long limit = strtoull(value, &end, 10);
    if (errno != 0 || end == value || (end != NULL && *end != '\0')) {
        err("Unable to parse per_ip_max_connections '%s'", value);
        return 0;
    }

    if (limit > SIZE_MAX) {
        warn("per_ip_max_connections %llu exceeds platform limit, clamping to %zu",
                limit, SIZE_MAX);
        limit = SIZE_MAX;
    }

    config->per_ip_max_connections = (size_t)limit;
    return 1;
}

static int
accept_idle_timeout(struct Config *config, const char *value) {
    if (value == NULL)
        return 0;

    if (strchr(value, '-') != NULL) {
        err("Invalid idle_timeout '%s'", value);
        return 0;
    }

    errno = 0;
    char *end = NULL;
    unsigned long seconds = strtoul(value, &end, 10);
    if (errno != 0 || end == value || (end != NULL && *end != '\0')) {
        err("Unable to parse idle_timeout '%s'", value);
        return 0;
    }

    if (seconds > MAX_IDLE_TIMEOUT) {
        err("idle_timeout must be between 0 and %d: %s",
                MAX_IDLE_TIMEOUT, value);
        return 0;
    }

    config->idle_timeout = (double)seconds;
    return 1;
}

static int
accept_per_ip_ipv6_prefix(struct Config *config, const char *value) {
    if (value == NULL)
        return 0;

    if (strchr(value, '-') != NULL) {
        err("Invalid per_ip_ipv6_prefix '%s'", value);
        return 0;
    }

    errno = 0;
    char *end = NULL;
    unsigned long prefix = strtoul(value, &end, 10);
    if (errno != 0 || end == value || (end != NULL && *end != '\0')) {
        err("Unable to parse per_ip_ipv6_prefix '%s'", value);
        return 0;
    }

    if (prefix > 128) {
        err("per_ip_ipv6_prefix must be between 0 and 128: %s", value);
        return 0;
    }

    config->per_ip_ipv6_prefix = (unsigned int)prefix;
    return 1;
}

static int
accept_max_connections(struct Config *config, const char *value) {
    if (value == NULL)
        return 0;

    if (strchr(value, '-') != NULL) {
        err("Invalid max_connections '%s'", value);
        return 0;
    }

    errno = 0;
    char *end = NULL;
    unsigned long long limit = strtoull(value, &end, 10);
    if (errno != 0 || end == value || (end != NULL && *end != '\0')) {
        err("Unable to parse max_connections '%s'", value);
        return 0;
    }

    if (limit > SIZE_MAX) {
        warn("max_connections %llu exceeds platform limit, clamping to %zu",
                limit, SIZE_MAX);
        limit = SIZE_MAX;
    }

    config->max_connections = (size_t)limit;
    return 1;
}

static int
accept_io_collect_interval(struct Config *config, const char *value) {
    char *endptr = NULL;
    double interval = strtod(value, &endptr);

    if (endptr == value || (endptr != NULL && *endptr != '\0')) {
        err("Unable to parse io_collect_interval '%s'", value);
        return 0;
    }
    if (interval < 0.0) {
        err("io_collect_interval must be non-negative: %s", value);
        return 0;
    }
    if (!isfinite(interval)) {
        err("io_collect_interval must be a finite number: %s", value);
        return 0;
    }
    if (interval > MAX_IO_COLLECT_INTERVAL) {
        warn("io_collect_interval %.6f exceeds safety limit %.3f; clamping",
                interval, MAX_IO_COLLECT_INTERVAL);
        interval = MAX_IO_COLLECT_INTERVAL;
    }

    config->io_collect_interval = interval;

    return 1;
}

static int
accept_timeout_collect_interval(struct Config *config, const char *value) {
    char *endptr = NULL;
    double interval = strtod(value, &endptr);

    if (endptr == value || (endptr != NULL && *endptr != '\0')) {
        err("Unable to parse timeout_collect_interval '%s'", value);
        return 0;
    }
    if (interval < 0.0) {
        err("timeout_collect_interval must be non-negative: %s", value);
        return 0;
    }
    if (!isfinite(interval)) {
        err("timeout_collect_interval must be a finite number: %s", value);
        return 0;
    }
    if (interval > MAX_TIMEOUT_COLLECT_INTERVAL) {
        warn("timeout_collect_interval %.6f exceeds safety limit %.3f; clamping",
                interval, MAX_TIMEOUT_COLLECT_INTERVAL);
        interval = MAX_TIMEOUT_COLLECT_INTERVAL;
    }

    config->timeout_collect_interval = interval;

    return 1;
}

static int
end_listener_stanza(struct Config *config, struct Listener *listener) {
    listener->accept_cb = &accept_connection;

    if (valid_listener(listener) <= 0) {
        err("Invalid listener");
        print_listener_config(stderr, listener);
        return -1;
    }

    /* Two blocks for one address could both bind it with reuseport, and
     * the kernel would then split the clients between their settings,
     * ACLs included. TCP and DTLS listeners may share an address. */
    const struct Listener *iter;
    SLIST_FOREACH(iter, &config->listeners, entries) {
        if (listener_compare(iter, listener) == 0) {
            char address[ADDRESS_BUFFER_SIZE];

            err("Listener %s defined more than once",
                    display_address(listener->address, address,
                        sizeof(address)));
            return -1;
        }
    }

    add_listener(&config->listeners, listener);

    return 1;
}

static int
end_table_stanza(struct Config *config, struct Table *table) {
    if (valid_table(table) <= 0) {
        err("Invalid table");
        print_table_config(stderr, table);
        return -1;
    }

    /* Duplicate names would make table_lookup() ambiguous: startup
     * would route per the last definition and a reload would flip to
     * the first one. */
    if (table_lookup(&config->tables, table->name) != NULL) {
        err("Table \"%s\" defined more than once",
                table->name != NULL ? table->name : "(default)");
        return -1;
    }

    add_table(&config->tables, table);

    return 1;
}

static int
end_backend(struct Table *table, struct Backend *backend) {
    const char *table_name = table->name != NULL ? table->name : "(default)";

    if (!valid_backend(backend)) {
        err("Invalid backend in table \"%s\"", table_name);
        return -1;
    }

    /* Compile the pattern now rather than leaving it to init_table(), so
     * that a pattern which does not compile is a configuration error that
     * "sniproxy -t" reports, instead of a backend silently dropped at
     * startup with its traffic falling through to the fallback. */
    if (!init_backend(backend)) {
        err("Invalid backend pattern \"%s\" in table \"%s\"",
                backend->pattern != NULL ? backend->pattern : "(null)",
                table_name);
        return -1;
    }

    add_backend(&table->backends, backend);

    return 1;
}

static struct LoggerBuilder *
new_logger_builder(void) {
    struct LoggerBuilder *lb = calloc(1, sizeof(struct LoggerBuilder));
    if (lb == NULL) {
        err("%s: calloc", __func__);
        return NULL;
    }

    lb->filename = NULL;
    lb->syslog_facility = NULL;
    lb->priority = LOG_NOTICE;

    return lb;
}

static void
cleanup_logger_builder(void *lb_ptr) {
    struct LoggerBuilder *lb = (struct LoggerBuilder *)lb_ptr;
    if (lb == NULL)
        return;

    free((char *)lb->filename);
    free((char *)lb->syslog_facility);
    free(lb);
}

static int
accept_logger_filename(struct LoggerBuilder *lb, const char *filename) {
    if (lb == NULL)
        return 0;

    /* Also catches a listener's access_log given a filename both as its
     * argument and in its block */
    if (lb->filename != NULL) {
        err("Duplicate logger filename '%s'", filename);
        return 0;
    }

    char *normalized = NULL;
    if (!validate_config_path("logger filename", filename, &normalized))
        return 0;

    lb->filename = normalized;

    return 1;
}

static int
accept_logger_syslog_facility(struct LoggerBuilder *lb, const char *facility) {
    if (lb == NULL)
        return 0;

    if (lb->syslog_facility != NULL) {
        err("Duplicate syslog facility '%s'", facility);
        return 0;
    }

    if (!logger_syslog_facility_valid(facility)) {
        err("Unknown syslog facility '%s'", facility);
        return 0;
    }

    char *new_facility = strdup(facility);
    if (new_facility == NULL) {
        err("%s: strdup", __func__);
        return -1;
    }

    lb->syslog_facility = new_facility;

    return 1;
}

static int
accept_logger_priority(struct LoggerBuilder *lb, const char *priority) {
    if (lb == NULL)
        return 0;

    const struct {
        const char *name;
        int priority;
    } priorities[] = {
        { "emergency",  LOG_EMERG },
        { "alert",      LOG_ALERT },
        { "critical",   LOG_CRIT },
        { "error",      LOG_ERR },
        { "warning",    LOG_WARNING },
        { "notice",     LOG_NOTICE },
        { "info",       LOG_INFO },
        { "debug",      LOG_DEBUG },
    };

    if (priority == NULL || *priority == '\0') {
        err("Empty log priority");
        return -1;
    }

    if (lb->priority_given) {
        err("Duplicate log priority '%s'", priority);
        return -1;
    }
    lb->priority_given = 1;

    for (size_t i = 0; i < sizeof(priorities) / sizeof(priorities[0]); i++)
        if (strcasecmp(priorities[i].name, priority) == 0) {
            lb->priority = priorities[i].priority;
            return 1;
        }

    err("Unknown log priority '%s'", priority);
    return -1;
}

static int
end_error_logger_stanza(struct Config *config, struct LoggerBuilder *lb) {
    struct Logger *logger = NULL;

    if (config->seen_error_log) {
        err("Duplicate error_log block");
        return -1;
    }
    config->seen_error_log = 1;

    if (lb->filename != NULL && lb->syslog_facility == NULL)
        logger = new_file_logger(lb->filename);
    else if (lb->syslog_facility != NULL && lb->filename == NULL)
        logger = new_syslog_logger(lb->syslog_facility);
    else
        err(lb->filename != NULL ?
                "Logger can not be both file logger and syslog logger" :
                "Logger must specify either filename or syslog facility");

    if (logger == NULL)
        return -1;

    set_logger_priority(logger, lb->priority);
    /* Stage the logger in the config; it becomes the default error
     * logger only once the whole file has parsed and validated, so a
     * failed reload does not switch the running error log. */
    logger_ref_put(config->error_log);
    config->error_log = logger_ref_get(logger);

    cleanup_logger_builder(lb);
    return 1;
}

static int
end_global_access_logger_stanza(struct Config *config, struct LoggerBuilder *lb) {
    struct Logger *logger = NULL;

    if (config->seen_access_log) {
        err("Duplicate access_log block");
        return -1;
    }
    config->seen_access_log = 1;

    if (lb->filename != NULL && lb->syslog_facility == NULL)
        logger = new_file_logger(lb->filename);
    else if (lb->syslog_facility != NULL && lb->filename == NULL)
        logger = new_syslog_logger(lb->syslog_facility);
    else
        err(lb->filename != NULL ?
                "Logger can not be both file logger and syslog logger" :
                "Logger must specify either filename or syslog facility");

    if (logger == NULL)
        return -1;

    set_logger_priority(logger, lb->priority);
    logger_ref_put(config->access_log);
    config->access_log = logger_ref_get(logger);

    cleanup_logger_builder(lb);
    return 1;
}

static int
end_listener_access_logger_stanza(struct Listener *listener, struct LoggerBuilder *lb) {
    struct Logger *logger = NULL;

    if (listener->access_log != NULL) {
        err("Duplicate access_log in listener");
        return -1;
    }

    if (lb->filename != NULL && lb->syslog_facility == NULL)
        logger = new_file_logger(lb->filename);
    else if (lb->syslog_facility != NULL && lb->filename == NULL)
        logger = new_syslog_logger(lb->syslog_facility);
    else
        err(lb->filename != NULL ?
                "Logger can not be both file logger and syslog logger" :
                "Logger must specify either filename or syslog facility");

    if (logger == NULL)
        return -1;

    set_logger_priority(logger, lb->priority);
    logger_ref_put(listener->access_log);
    listener->access_log = logger_ref_get(logger);

    cleanup_logger_builder(lb);
    return 1;
}

static struct ResolverConfig *
new_resolver_config(void) {
    struct ResolverConfig *resolver = calloc(1, sizeof(struct ResolverConfig));

    if (resolver != NULL) {
        resolver->nameservers = NULL;
        resolver->search = NULL;
        resolver->mode = 0;
        resolver->max_concurrent_queries = DEFAULT_DNS_QUERY_CONCURRENCY;
        resolver->max_queries_per_client = DEFAULT_DNS_QUERIES_PER_CLIENT;
        resolver->dnssec_validation_mode = DEFAULT_DNSSEC_VALIDATION_MODE;
    }

    return resolver;
}

static void
cleanup_resolver_config(void *resolver_ptr) {
    struct ResolverConfig *resolver = (struct ResolverConfig *)resolver_ptr;
    if (resolver == NULL)
        return;

    free_string_vector(resolver->nameservers);
    free_string_vector(resolver->search);
    free(resolver);
}

static size_t
string_vector_len(char **vector) {
    size_t len = 0;
    while (vector != NULL && *vector++ != NULL)
        len++;

    return len;
}

static int
append_to_string_vector(char ***vector_ptr, const char *string) {
    char **vector = *vector_ptr;

    size_t len = string_vector_len(vector);
    vector = reallocarray(vector, len + 2, sizeof(char *));
    if (vector == NULL) {
        err("%s: realloc", __func__);
        return -1;
    }

    *vector_ptr = vector;

    vector[len] = strdup(string);
    if (vector[len] == NULL) {
        err("%s: strdup", __func__);
        return -1;
    }
    vector[len + 1] = NULL;

    return len + 1;
}

static void
free_string_vector(char **vector) {
    for (int i = 0; vector != NULL && vector[i] != NULL; i++) {
        free(vector[i]);
        vector[i] = NULL;
    }

    free(vector);
}

static int
string_vectors_equal(char **a, char **b) {
    if (a == NULL && b == NULL)
        return 1;
    if (a == NULL || b == NULL)
        return 0;
    for (int i = 0; ; i++) {
        if (a[i] == NULL && b[i] == NULL)
            return 1;
        if (a[i] == NULL || b[i] == NULL)
            return 0;
        if (strcmp(a[i], b[i]) != 0)
            return 0;
    }
}

/* Nameservers are reached over IPv4 or IPv6, never a unix socket. */
static int
address_is_inet(const struct Address *address) {
    if (!address_is_sockaddr(address))
        return 0;

    sa_family_t family = address_sa(address)->sa_family;
    return family == AF_INET || family == AF_INET6;
}

static int
accept_resolver_nameserver(struct ResolverConfig *resolver, const char *nameserver) {
    const char *value = nameserver;
    char *dot_target_copy = NULL;
    int is_dot = 0;
    int has_sni = 0;
    int sni_insecure = 0;

    const char *scheme_sep = strstr(nameserver, "://");
    if (scheme_sep != NULL) {
        size_t scheme_len = (size_t)(scheme_sep - nameserver);
        if (scheme_len == 3 && strncasecmp(nameserver, "dot", 3) == 0) {
            value = scheme_sep + 3; /* skip :// */
            is_dot = 1;
            if (*value == '\0') {
                err("resolver nameserver 'dot://' entry is missing a host or IP");
                return -1;
            }
        } else {
            err("resolver nameserver protocol '%.*s://' is not supported (use dot:// or omit the scheme)",
                    (int)scheme_len, nameserver);
            return -1;
        }
    }

    if (is_dot) {
        const char *slash = strchr(value, '/');
        if (slash != NULL) {
            if (slash == value) {
                err("resolver nameserver '%s' is missing an address before '/'", nameserver);
                return -1;
            }

            size_t addr_len = (size_t)(slash - value);
            dot_target_copy = malloc(addr_len + 1);
            if (dot_target_copy == NULL) {
                err("%s: malloc", __func__);
                return -1;
            }
            memcpy(dot_target_copy, value, addr_len);
            dot_target_copy[addr_len] = '\0';
            value = dot_target_copy;

            const char *sni_part = slash + 1;
            if (*sni_part == '\0') {
                err("resolver nameserver '%s' is missing a TLS hostname after '/'", nameserver);
                free(dot_target_copy);
                return -1;
            }

            /* Optional third field: dot://ADDR/SNI/tls1.2|tls1.3 selects
             * the minimum TLS version.  The resolver child re-parses
             * and enforces this; here we just bound-check the syntax. */
            const char *second_slash = strchr(sni_part, '/');
            size_t sni_len;
            if (second_slash != NULL) {
                sni_len = (size_t)(second_slash - sni_part);
                const char *tls_ver = second_slash + 1;
                if (*tls_ver == '\0') {
                    err("resolver nameserver '%s' is missing a TLS version after second '/'", nameserver);
                    free(dot_target_copy);
                    return -1;
                }
                if (strchr(tls_ver, '/') != NULL) {
                    err("resolver nameserver '%s' contains too many '/' characters", nameserver);
                    free(dot_target_copy);
                    return -1;
                }
                if (strcasecmp(tls_ver, "tls1.2") != 0 &&
                        strcasecmp(tls_ver, "tls1.3") != 0) {
                    err("resolver nameserver '%s' has invalid TLS version '%s' (expected tls1.2 or tls1.3)", nameserver, tls_ver);
                    free(dot_target_copy);
                    return -1;
                }
            } else {
                sni_len = strlen(sni_part);
            }

            if (sni_len == 0) {
                err("resolver nameserver '%s' has an empty TLS hostname", nameserver);
                free(dot_target_copy);
                return -1;
            }

            char sni_buf[256];
            if (sni_len >= sizeof(sni_buf)) {
                err("resolver nameserver '%s' TLS hostname is too long", nameserver);
                free(dot_target_copy);
                return -1;
            }
            memcpy(sni_buf, sni_part, sni_len);
            sni_buf[sni_len] = '\0';

            /* "insecure" is accepted by the child for IP-literal targets. */
            if (strcasecmp(sni_buf, "insecure") != 0) {
                struct Address *sni_address = new_address(sni_buf);
                if (sni_address == NULL || !address_is_hostname(sni_address)) {
                    free(dot_target_copy);
                    if (sni_address != NULL)
                        free(sni_address);
                    err("resolver nameserver '%s' has an invalid TLS hostname '%s'", nameserver, sni_buf);
                    return -1;
                }
                free(sni_address);
            } else {
                sni_insecure = 1;
            }
            has_sni = 1;
        }
    }

    struct Address *ns_address = new_address(value);
    if (ns_address == NULL) {
        err("Unable to parse resolver nameserver '%s'", value);
        free(dot_target_copy);
        return -1;
    }

    /* Mirror the resolver child's rules so an entry it would refuse is
     * rejected at config load instead of crashing the child at startup:
     * an IP literal needs a TLS hostname (or an explicit /insecure),
     * and /insecure makes no sense with a hostname target. */
    int valid = 0;
    if (is_dot) {
        if (address_is_inet(ns_address)) {
            if (!has_sni) {
                err("resolver nameserver '%s' must specify a TLS hostname "
                        "or '/insecure' when using an IP literal", nameserver);
                free(ns_address);
                free(dot_target_copy);
                return -1;
            }
            valid = 1;
        } else if (address_is_hostname(ns_address)) {
            if (sni_insecure) {
                err("resolver nameserver '%s' cannot use '/insecure' with "
                        "a hostname; specify a TLS hostname instead", nameserver);
                free(ns_address);
                free(dot_target_copy);
                return -1;
            }
            valid = 1;
        }
    } else if (address_is_inet(ns_address)) {
        valid = 1;
    }

    free(ns_address);
    free(dot_target_copy);
    if (!valid) {
        err("resolver nameserver '%s' is not an IPv4 or IPv6 address%s",
                nameserver, is_dot ? " or a hostname" : "");
        return -1;
    }

    return append_to_string_vector(&resolver->nameservers, nameserver);
}

static int
accept_resolver_search(struct ResolverConfig *resolver, const char *search) {
    if (search == NULL || *search == '\0') {
        err("Empty resolver search domain");
        return -1;
    }
    return append_to_string_vector(&resolver->search, search);
}

static int
accept_resolver_mode(struct ResolverConfig *resolver, const char *mode) {
    if (mode == NULL || *mode == '\0') {
        err("Empty resolver mode");
        return -1;
    }

    for (size_t i = 0; i < sizeof(resolver_mode_names) / sizeof(resolver_mode_names[0]); i++)
        if (strcasecmp(resolver_mode_names[i], mode) == 0) {
            resolver->mode = i;
            return 1;
        }

    err("Unknown resolver mode '%s'", mode);
    return -1;
}

static int
accept_resolver_dnssec_validation(struct ResolverConfig *resolver, const char *value) {
    if (value == NULL || *value == '\0')
        return -1;

    if (strcasecmp(value, "off") == 0 || strcasecmp(value, "no") == 0 ||
            strcasecmp(value, "false") == 0 || strcasecmp(value, "disable") == 0 ||
            strcasecmp(value, "disabled") == 0) {
        resolver->dnssec_validation_mode = DNSSEC_VALIDATION_OFF;
        return 1;
    }

    if (strcasecmp(value, "relaxed") == 0 || strcasecmp(value, "allow_insecure") == 0 ||
            strcasecmp(value, "permissive") == 0 || strcasecmp(value, "fail_open") == 0 ||
            strcasecmp(value, "fail-open") == 0) {
        resolver->dnssec_validation_mode = DNSSEC_VALIDATION_RELAXED;
        return 1;
    }

    /* c-ares cannot report the AD flag of an answer, so a mode that
     * requires it cannot be honoured. Accept it for existing configs. */
    if (strcasecmp(value, "strict") == 0 || strcasecmp(value, "require") == 0 ||
            strcasecmp(value, "enforce") == 0 || strcasecmp(value, "on") == 0 ||
            strcasecmp(value, "yes") == 0 || strcasecmp(value, "true") == 0) {
        warn("dnssec_validation %s is not supported, using relaxed: "
                "sniproxy does not validate DNSSEC", value);
        resolver->dnssec_validation_mode = DNSSEC_VALIDATION_RELAXED;
        return 1;
    }

    err("Unknown dnssec_validation mode '%s'", value);
    return -1;
}

static int
accept_resolver_cache_ttl(struct ResolverConfig *resolver, const char *value) {
    char *endptr = NULL;
    unsigned long parsed = 0;
    int valid = 0;

    if (value != NULL && *value != '\0' && strchr(value, '-') == NULL) {
        errno = 0;
        parsed = strtoul(value, &endptr, 10);
        valid = errno == 0 && endptr != value && *endptr == '\0' &&
                parsed <= MAX_RESOLVER_CACHE_TTL;
    }

    if (!valid) {
        err("Invalid cache_ttl '%s' (expected a number from 0 to %d)",
                value != NULL ? value : "", MAX_RESOLVER_CACHE_TTL);
        return -1;
    }

    resolver->cache_ttl = (unsigned int)parsed;
    return 1;
}

static int
accept_resolver_max_queries(struct ResolverConfig *resolver, const char *value) {
    char *endptr = NULL;
    unsigned long parsed = 0;

    if (value != NULL && *value != '\0' && strchr(value, '-') == NULL) {
        errno = 0;
        parsed = strtoul(value, &endptr, 10);
        if (errno != 0 || endptr == value || *endptr != '\0')
            parsed = 0;
    }

    if (parsed == 0 || parsed > SIZE_MAX) {
        err("Invalid max_concurrent_queries '%s' (expected a number from 1)",
                value != NULL ? value : "");
        return -1;
    }

    resolver->max_concurrent_queries = (size_t)parsed;
    return 1;
}

static int
accept_resolver_max_queries_per_client(struct ResolverConfig *resolver, const char *value) {
    char *endptr = NULL;
    unsigned long parsed = 0;
    int valid = 0;

    if (value != NULL && *value != '\0' && strchr(value, '-') == NULL) {
        errno = 0;
        parsed = strtoul(value, &endptr, 10);
        valid = errno == 0 && endptr != value && *endptr == '\0' &&
                parsed <= SIZE_MAX;
    }

    if (!valid) {
        err("Invalid max_concurrent_queries_per_client '%s' (expected a number)",
                value != NULL ? value : "");
        return -1;
    }

    resolver->max_queries_per_client = (size_t)parsed;
    return 1;
}

static int
end_resolver_stanza(struct Config *config, struct ResolverConfig *resolver) {
    if (config->seen_resolver) {
        err("Duplicate resolver block");
        return -1;
    }
    config->seen_resolver = 1;

    /* c-ares treats all configured servers as one failover pool, so a
     * cleartext entry alongside a dot:// one lets a broken TLS handshake
     * fall back to unauthenticated DNS without any further notice. */
    int have_dot = 0;
    int have_cleartext = 0;
    for (int i = 0; resolver->nameservers != NULL &&
            resolver->nameservers[i] != NULL; i++) {
        if (strncasecmp(resolver->nameservers[i], "dot://", 6) == 0)
            have_dot = 1;
        else
            have_cleartext = 1;
    }
    if (have_dot && have_cleartext)
        warn("resolver: mixing dot:// and cleartext nameservers allows "
                "fallback to unauthenticated DNS; list only dot:// entries "
                "to require DNS-over-TLS");

    free_string_vector(config->resolver.nameservers);
    config->resolver.nameservers = NULL;
    free_string_vector(config->resolver.search);
    config->resolver.search = NULL;

    config->resolver = *resolver;
    free(resolver);

    return 1;
}

static void
print_resolver_config(FILE *file, struct ResolverConfig *resolver) {
    fprintf(file, "resolver {\n");

    for (int i = 0; resolver->nameservers != NULL && resolver->nameservers[i] != NULL; i++)
        fprintf(file, "\tnameserver %s\n", resolver->nameservers[i]);

    for (int i = 0; resolver->search != NULL && resolver->search[i] != NULL; i++)
        fprintf(file, "\tsearch %s\n", resolver->search[i]);

    fprintf(file, "\tmode %s\n", resolver_mode_names[resolver->mode]);
    fprintf(file, "\tmax_concurrent_queries %zu\n", resolver->max_concurrent_queries);
    fprintf(file, "\tmax_concurrent_queries_per_client %zu\n",
            resolver->max_queries_per_client);
    fprintf(file, "\tdnssec_validation %s\n",
            dnssec_validation_mode_names[resolver->dnssec_validation_mode]);
    fprintf(file, "\tcache_ttl %u\n", resolver->cache_ttl);

    fprintf(file, "}\n\n");
}

void
config_set_allow_group_read(int enabled) {
    allow_group_read = enabled;
}

int
config_get_allow_group_read(void) {
    return allow_group_read;
}

void
config_set_allow_immutable(int enabled) {
    allow_immutable = enabled;
}
