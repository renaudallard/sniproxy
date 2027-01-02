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

#include <errno.h>
#include "loop.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <pwd.h>
#include <grp.h>
#include <arpa/inet.h>
#include "config.h"
#include "connection.h"
#include "listener.h"
#include "table.h"
#include "util.h"

/* Never run: the configuration only keeps it for its listeners */
static struct loop *test_loop;

/* address.c is built in here, with a malloc() that can be made to fail */
static int malloc_fails;

static void *
test_malloc(size_t size) {
    if (malloc_fails) {
        errno = ENOMEM;
        return NULL;
    }

    return malloc(size);
}

#define malloc(size) test_malloc(size)
#include "../src/address.c"
#undef malloc

static char *generated_log_path;

/* Honor TMPDIR if the caller exported one; default to /tmp so that
 * `make check` works without extra setup. */
static const char *
config_test_tmpdir(void) {
    const char *t = getenv("TMPDIR");
    return (t != NULL && t[0] == '/') ? t : "/tmp";
}

static char *
generate_test_config(void) {
    char template[256];
    if (snprintf(template, sizeof(template),
                "%s/sniproxy-config-testXXXXXX",
                config_test_tmpdir()) >= (int)sizeof(template))
        return NULL;
    int fd = mkstemp(template);
    if (fd < 0)
        return NULL;

    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(template);
        return NULL;
    }

    char log_template[256];
    if (snprintf(log_template, sizeof(log_template),
                "%s/sniproxy-config-logXXXXXX",
                config_test_tmpdir()) >= (int)sizeof(log_template)) {
        fclose(fp);
        unlink(template);
        return NULL;
    }
    int log_fd = mkstemp(log_template);
    if (log_fd < 0) {
        fclose(fp);
        unlink(template);
        return NULL;
    }
    close(log_fd);
    free(generated_log_path);
    generated_log_path = strdup(log_template);

    struct passwd *pw = getpwuid(geteuid());
    struct group *gr = getgrgid(getegid());
    const char *user = pw != NULL ? pw->pw_name : "nobody";
    const char *group = gr != NULL ? gr->gr_name : "nogroup";

    fprintf(fp,
            "user %s\n"
            "group %s\n"
            "error_log { filename \"%s\" }\n"
            "access_log { filename \"%s\" }\n"
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "}\n\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n",
            user, group, log_template, log_template);

    fclose(fp);

    return strdup(template);
}

/* Parse a configuration given as text; NULL when it is refused */
static struct Config *
load_test_config(const char *text) {
    char template[256];
    if (snprintf(template, sizeof(template),
                "%s/sniproxy-config-testXXXXXX",
                config_test_tmpdir()) >= (int)sizeof(template))
        return NULL;
    int fd = mkstemp(template);
    if (fd < 0)
        return NULL;

    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(template);
        return NULL;
    }
    fputs(text, fp);
    fclose(fp);

    struct Config *config = init_config(template, test_loop, 1);
    unlink(template);
    return config;
}

/* A directive on the last line of a file without a trailing newline
 * must not be silently dropped. */
static int
test_missing_trailing_newline(void) {
    struct Config *config = load_test_config(
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n"
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "}\n"
            "listen 127.0.0.1 8082");
    if (config == NULL) {
        fprintf(stderr, "Failed to parse config without trailing newline\n");
        return 1;
    }

    int listeners = 0;
    struct Listener *listener;
    SLIST_FOREACH(listener, &config->listeners, entries)
        listeners++;

    free_config(config, test_loop);

    if (listeners != 2) {
        fprintf(stderr, "Expected 2 listeners, got %d: final directive "
                "without trailing newline was dropped\n", listeners);
        return 1;
    }

    return 0;
}

/* A listener referencing a table the config does not define must be
 * rejected at config load, not only by init_listener() at startup. */
static int
test_undefined_table_rejected(void) {
    struct Config *config = load_test_config(
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "    table missing\n"
            "}\n"
            "table hosts {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n");
    if (config != NULL) {
        fprintf(stderr, "Config with undefined table reference was accepted\n");
        free_config(config, test_loop);
        return 1;
    }

    return 0;
}

/* Duplicate table names make table_lookup() ambiguous and must be
 * rejected at config load. */
static int
test_duplicate_table_rejected(void) {
    struct Config *config = load_test_config(
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "    table hosts\n"
            "}\n"
            "table hosts {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n"
            "table hosts {\n"
            "    localhost 127.0.0.1 8082\n"
            "}\n");
    if (config != NULL) {
        fprintf(stderr, "Config with duplicate table names was accepted\n");
        free_config(config, test_loop);
        return 1;
    }

    return 0;
}

static int
acl_allows(const struct Listener *listener, int family, const char *ip) {
    struct sockaddr_storage ss;

    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t)family;
    if (family == AF_INET)
        inet_pton(AF_INET, ip, &((struct sockaddr_in *)&ss)->sin_addr);
    else
        inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&ss)->sin6_addr);

    return listener_acl_allows(listener, &ss);
}

/* An ACL rule written as an IPv4-mapped address, as client addresses
 * appear in the logs of a dual-stack listener, applies to those clients. */
static int
test_mapped_acl_rule(void) {
    struct Config *config = load_test_config(
            "listen [::]:8080 {\n"
            "    proto http\n"
            "    acl allow_except {\n"
            "        ::ffff:192.0.2.0/120\n"
            "    }\n"
            "}\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n");
    if (config == NULL) {
        fprintf(stderr, "Config with an IPv4-mapped ACL rule was refused\n");
        return 1;
    }

    const struct Listener *listener = SLIST_FIRST(&config->listeners);
    int ok = !acl_allows(listener, AF_INET6, "::ffff:192.0.2.7") &&
            !acl_allows(listener, AF_INET, "192.0.2.7") &&
            acl_allows(listener, AF_INET6, "::ffff:198.51.100.1") &&
            acl_allows(listener, AF_INET6, "2001:db8::1");
    free_config(config, test_loop);

    if (!ok) {
        fprintf(stderr, "IPv4-mapped ACL rule did not apply to IPv4 clients\n");
        return 1;
    }

    return 0;
}

/* However a name server is written, c-ares gets its address and port in the
 * form all versions take, and an IPv4-mapped one as the IPv4 one */
static int
test_nameserver_forms(void) {
    static const char *const expected[] = {
        "192.0.2.1:5353", "192.0.2.2:53", "192.0.2.3:53",
        "[2001:db8::1]:5353", "[2001:db8::2]:53", "[2001:db8::3]:5353",
        "[2001:db8::4]:53",
    };
    struct Config *config = load_test_config(
            "resolver {\n"
            "    nameserver [::ffff:192.0.2.1]:5353\n"
            "    nameserver ::ffff:c000:202\n"
            "    nameserver 192.0.2.3\n"
            "    nameserver [2001:db8::1]:5353\n"
            "    nameserver 2001:db8::2\n"
            "    nameserver 2001:db8:0:0:0:0:0:3:5353\n"
            "    nameserver [2001:db8::4]\n"
            "}\n"
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "}\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n");
    char **nameservers = config != NULL ? config->resolver.nameservers : NULL;
    const size_t count = sizeof(expected) / sizeof(expected[0]);
    size_t i = 0;

    while (nameservers != NULL && i < count && nameservers[i] != NULL &&
            strcmp(nameservers[i], expected[i]) == 0)
        i++;
    if (i < count) {
        fprintf(stderr, "Name server %s is not taken as such\n", expected[i]);
        return 1;
    }
    free_config(config, test_loop);

    return 0;
}

/* A prefix may end within a byte, and one of 96 bits or more is still one
 * of IPv6 unless its address is an IPv4-mapped one */
static int
test_acl_prefix(void) {
    struct Config *config = load_test_config(
            "listen [::]:8080 {\n"
            "    proto http\n"
            "    acl deny_except {\n"
            "        2001:db8:80::/41\n"
            "        2001:db8:1::c633:6400/120\n"
            "        192.0.2.64/26\n"
            "    }\n"
            "}\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n");
    if (config == NULL) {
        fprintf(stderr, "Config with an ACL was refused\n");
        return 1;
    }

    const struct Listener *listener = SLIST_FIRST(&config->listeners);
    int ok = acl_allows(listener, AF_INET6, "2001:db8:80::1") &&
            acl_allows(listener, AF_INET6, "2001:db8:ff:ffff::1") &&
            !acl_allows(listener, AF_INET6, "2001:db8:7f:ffff::1") &&
            !acl_allows(listener, AF_INET6, "2001:db8:100::1") &&
            acl_allows(listener, AF_INET6, "2001:db8:1::c633:64ff") &&
            !acl_allows(listener, AF_INET6, "2001:db8:1::c633:6500") &&
            !acl_allows(listener, AF_INET, "198.51.100.1") &&
            acl_allows(listener, AF_INET, "192.0.2.64") &&
            acl_allows(listener, AF_INET, "192.0.2.127") &&
            !acl_allows(listener, AF_INET, "192.0.2.63") &&
            !acl_allows(listener, AF_INET, "192.0.2.128");
    free_config(config, test_loop);

    if (!ok) {
        fprintf(stderr, "ACL prefixes were not applied to their last bit\n");
        return 1;
    }

    return 0;
}

/* The version of the PROXY protocol a fallback is sent */
static int
test_fallback_proxy_header(void) {
    static const struct {
        const char *text;
        enum proxy_protocol_mode mode;
    } cases[] = {
        { "", PROXY_PROTOCOL_NONE },
        { " proxy", PROXY_PROTOCOL_V1 },
        { " proxy_protocol", PROXY_PROTOCOL_V1 },
        { " proxy_protocol_v2", PROXY_PROTOCOL_V2 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char text[256];
        snprintf(text, sizeof(text),
                "listen 127.0.0.1 8080 {\n"
                "    proto http\n"
                "    fallback 192.0.2.1:80%s\n"
                "}\n"
                "table {\n"
                "    localhost 127.0.0.1 8081\n"
                "}\n", cases[i].text);

        struct Config *config = load_test_config(text);
        if (config == NULL) {
            fprintf(stderr, "fallback with '%s' was refused\n",
                    cases[i].text);
            return 1;
        }
        enum proxy_protocol_mode mode =
                SLIST_FIRST(&config->listeners)->fallback_use_proxy_header;
        free_config(config, test_loop);
        if (mode != cases[i].mode) {
            fprintf(stderr, "fallback with '%s' has mode %d\n",
                    cases[i].text, (int)mode);
            return 1;
        }
    }

    return 0;
}

/* Two listener blocks for one address are refused, unless one is TCP and
 * the other DTLS. */
static int
test_duplicate_listener_rejected(void) {
    struct Config *config = load_test_config(
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "    reuseport yes\n"
            "}\n"
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "    reuseport yes\n"
            "}\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n");
    if (config != NULL) {
        fprintf(stderr, "Config with a duplicate listener was accepted\n");
        free_config(config, test_loop);
        return 1;
    }

    config = load_test_config(
            "listen 127.0.0.1 8443 {\n"
            "    proto tls\n"
            "}\n"
            "listen 127.0.0.1 8443 {\n"
            "    proto dtls\n"
            "}\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n");
    if (config == NULL) {
        fprintf(stderr, "TCP and DTLS listeners on one address were refused\n");
        return 1;
    }
    free_config(config, test_loop);

    return 0;
}

static int
backend_allowed(int family, const char *ip) {
    struct sockaddr_storage ss;

    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t)family;
    if (family == AF_INET)
        inet_pton(AF_INET, ip, &((struct sockaddr_in *)&ss)->sin_addr);
    else
        inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&ss)->sin6_addr);

    return !sockaddr_is_multicast(&ss) && backend_acl_allows(&ss);
}

/* A backend_acl refuses the ranges it lists, their IPv4-mapped form and
 * the unspecified addresses, and multicast groups are refused with or
 * without one. */
static int
test_backend_acl(void) {
    struct Config *config = load_test_config(
            "backend_acl allow_except {\n"
            "    10.0.0.0/8\n"
            "}\n"
            "listen 127.0.0.1:8080 {\n"
            "    proto http\n"
            "}\n"
            "table {\n"
            "    example.com 192.0.2.1:80\n"
            "}\n");
    int ok;

    if (config == NULL) {
        fprintf(stderr, "backend_acl test config failed to load\n");
        return 1;
    }

    connections_set_backend_acl(config->backend_acl_mode,
            &config->backend_acl_rules);
    ok = !backend_allowed(AF_INET, "10.1.2.3") &&
            !backend_allowed(AF_INET6, "::ffff:10.1.2.3") &&
            !backend_allowed(AF_INET, "0.0.0.0") &&
            !backend_allowed(AF_INET6, "::") &&
            !backend_allowed(AF_INET, "239.255.42.42") &&
            backend_allowed(AF_INET, "192.0.2.1") &&
            backend_allowed(AF_INET6, "2001:db8::1");

    connections_set_backend_acl(LISTENER_ACL_MODE_DISABLED, NULL);
    ok = ok && !backend_allowed(AF_INET, "224.0.0.1") &&
            !backend_allowed(AF_INET6, "ff02::1") &&
            !backend_allowed(AF_INET6, "::ffff:239.1.1.1") &&
            backend_allowed(AF_INET, "10.1.2.3");

    free_config(config, test_loop);
    if (!ok) {
        fprintf(stderr, "backend_acl or multicast check failed\n");
        return 1;
    }

    return 0;
}

/* Whether the config in path loads with mode, as a reload would load it */
static int
loads_with_mode(const char *path, mode_t mode, int group_read,
        int immutable) {
    struct Config *config;

    if (chmod(path, mode) != 0)
        return -1;
    config_set_allow_group_read(group_read);
    config_set_allow_immutable(immutable);
    config = init_config(path, test_loop, 0);
    config_set_allow_group_read(0);
    config_set_allow_immutable(0);
    if (config == NULL)
        return 0;
    free_config(config, test_loop);
    return 1;
}

/* The config may be read by its owner only, or with -g by its group too,
 * and written by its owner only. With -i, one no one may write may be
 * read by anyone, and so may any when built to accept that. */
static int
test_config_permissions(void) {
    char template[256];
    if (snprintf(template, sizeof(template),
                "%s/sniproxy-config-testXXXXXX",
                config_test_tmpdir()) >= (int)sizeof(template))
        return 1;
    int fd = mkstemp(template);
    if (fd < 0)
        return 1;

    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(template);
        return 1;
    }
    fputs("listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "}\n"
            "table {\n"
            "    localhost 127.0.0.1 8081\n"
            "}\n", fp);
    fclose(fp);

#ifdef WORLD_READABLE_CONFIG
    int ok = loads_with_mode(template, 0600, 0, 0) == 1 &&
            loads_with_mode(template, 0640, 0, 0) == 1 &&
            loads_with_mode(template, 0644, 0, 0) == 1 &&
            loads_with_mode(template, 0444, 0, 0) == 1 &&
            loads_with_mode(template, 0644, 1, 0) == 1 &&
            loads_with_mode(template, 0644, 0, 1) == 1 &&
            loads_with_mode(template, 0555, 0, 1) == 1 &&
            loads_with_mode(template, 0555, 0, 0) == 0 &&
            loads_with_mode(template, 0620, 0, 0) == 0 &&
            loads_with_mode(template, 0602, 0, 0) == 0 &&
            loads_with_mode(template, 0666, 1, 1) == 0;
#else
    int ok = loads_with_mode(template, 0600, 0, 0) == 1 &&
            loads_with_mode(template, 0640, 0, 0) == 0 &&
            loads_with_mode(template, 0604, 0, 0) == 0 &&
            loads_with_mode(template, 0602, 0, 0) == 0 &&
            loads_with_mode(template, 0444, 0, 0) == 0 &&
            loads_with_mode(template, 0640, 1, 0) == 1 &&
            loads_with_mode(template, 0604, 1, 0) == 0 &&
            loads_with_mode(template, 0620, 1, 0) == 0 &&
            loads_with_mode(template, 0444, 1, 0) == 0 &&
            loads_with_mode(template, 0600, 0, 1) == 1 &&
            loads_with_mode(template, 0444, 0, 1) == 1 &&
            loads_with_mode(template, 0555, 0, 1) == 1 &&
            loads_with_mode(template, 0440, 0, 1) == 1 &&
            loads_with_mode(template, 0640, 0, 1) == 0 &&
            loads_with_mode(template, 0644, 0, 1) == 0 &&
            loads_with_mode(template, 0464, 0, 1) == 0 &&
            loads_with_mode(template, 0446, 0, 1) == 0 &&
            loads_with_mode(template, 0644, 1, 1) == 0;
#endif
    unlink(template);
    if (!ok) {
        fprintf(stderr, "config permission check failed\n");
        return 1;
    }

    return 0;
}

/* idle_timeout takes whole seconds from 0, which disables it, to a day,
 * and defaults to CONNECTION_DEFAULT_IDLE_TIMEOUT. */
static int
test_idle_timeout(void) {
    static const struct {
        const char *value;
        double expected;    /* -1 when the value must be refused */
    } cases[] = {
        { NULL, CONNECTION_DEFAULT_IDLE_TIMEOUT },
        { "0", 0.0 },
        { "3600", 3600.0 },
        { "86400", 86400.0 },
        { "86401", -1.0 },
        { "-1", -1.0 },
        { "1.5", -1.0 },
        { "abc", -1.0 },
        { "99999999999999999999999", -1.0 },
        { "", -1.0 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char text[256];
        snprintf(text, sizeof(text),
                "%s%s%s"
                "listen 127.0.0.1 8080 {\n"
                "    proto http\n"
                "}\n"
                "table {\n"
                "    localhost 127.0.0.1 8081\n"
                "}\n",
                cases[i].value != NULL ? "idle_timeout " : "",
                cases[i].value != NULL ? cases[i].value : "",
                cases[i].value != NULL ? "\n" : "");

        struct Config *config = load_test_config(text);
        if (cases[i].expected < 0.0) {
            if (config != NULL) {
                fprintf(stderr, "idle_timeout '%s' was accepted\n",
                        cases[i].value);
                free_config(config, test_loop);
                return 1;
            }
            continue;
        }

        if (config == NULL) {
            fprintf(stderr, "idle_timeout '%s' was refused\n",
                    cases[i].value != NULL ? cases[i].value : "(default)");
            return 1;
        }
        double got = config->idle_timeout;
        free_config(config, test_loop);
        if (got != cases[i].expected) {
            fprintf(stderr, "idle_timeout '%s' gave %.0f, expected %.0f\n",
                    cases[i].value != NULL ? cases[i].value : "(default)",
                    got, cases[i].expected);
            return 1;
        }
    }

    return 0;
}

/* The resolver's cache_ttl takes whole seconds from 0, the default,
 * which turns the c-ares cache off, to a day. */
static int
test_resolver_cache_ttl(void) {
    static const struct {
        const char *value;
        long expected;      /* -1 when the value must be refused */
    } cases[] = {
        { NULL, 0 },
        { "0", 0 },
        { "60", 60 },
        { "86400", 86400 },
        { "86401", -1 },
        { "-1", -1 },
        { "1.5", -1 },
        { "abc", -1 },
        { "99999999999999999999999", -1 },
        { "", -1 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char text[256];
        snprintf(text, sizeof(text),
                "resolver {\n"
                "%s%s%s"
                "}\n"
                "listen 127.0.0.1 8080 {\n"
                "    proto http\n"
                "}\n"
                "table {\n"
                "    localhost 127.0.0.1 8081\n"
                "}\n",
                cases[i].value != NULL ? "    cache_ttl \"" : "",
                cases[i].value != NULL ? cases[i].value : "",
                cases[i].value != NULL ? "\"\n" : "");

        struct Config *config = load_test_config(text);
        if (cases[i].expected < 0) {
            if (config != NULL) {
                fprintf(stderr, "cache_ttl '%s' was accepted\n",
                        cases[i].value);
                free_config(config, test_loop);
                return 1;
            }
            continue;
        }

        if (config == NULL) {
            fprintf(stderr, "cache_ttl '%s' was refused\n",
                    cases[i].value != NULL ? cases[i].value : "(default)");
            return 1;
        }
        long got = (long)config->resolver.cache_ttl;
        free_config(config, test_loop);
        if (got != cases[i].expected) {
            fprintf(stderr, "cache_ttl '%s' gave %ld, expected %ld\n",
                    cases[i].value != NULL ? cases[i].value : "(default)",
                    got, cases[i].expected);
            return 1;
        }
    }

    return 0;
}

/* Lines at the end of a small configuration, and whether it loads with them */
static int
test_directives(void) {
    static const struct {
        const char *text;
        int accepted;
    } cases[] = {
        { "", 1 },
        { "http_max_headers 100\n", 1 },
        { "http_max_headers -18446744073709551516\n", 0 },
        { "http_max_headers 100x\n", 0 },
        { "http_max_headers +100\n", 0 },
        { "http_max_headers \" 100\"\n", 0 },
        { "client_buffer_limit \" 64k\"\n", 0 },
        { "per_ip_connection_rate 0.5\n", 1 },
        { "per_ip_connection_rate .5\n", 1 },
        { "per_ip_connection_rate -1\n", 0 },
        { "per_ip_connection_rate +5\n", 0 },
        { "per_ip_connection_rate \" 5\"\n", 0 },
        { "per_ip_connection_rate .\n", 0 },
        { "io_collect_interval -0\n", 0 },
        { "per_ip_connection_rate 0e-400\n", 1 },
        { "per_ip_connection_rate 1e-400\n", 0 },
        { "backend_acl deny_except { 10.0.0.0/8 }\n", 1 },
        { "backend_acl deny_except { 10.0.0.0/-0 }\n", 0 },
        { "backend_acl deny_except { \"10.0.0.0/ 0\" }\n", 0 },
        { "backend_acl deny_except { 10.0.0.0/ }\n", 0 },
        { "backend_acl deny_except deny_except { 10.0.0.0/8 }\n", 0 },
        { "backend_acl deny_except allow_except { 10.0.0.0/8 }\n", 0 },
        { "listen 127.0.0.1 8082 { acl deny_except allow_except }\n", 0 },
        { "listen [2001:db8::1]:8082 { bad_requests log }\n", 1 },
        { "listen [fe80::1]:8082 { bad_requests log }\n", 0 },
        { "listen fe80::1 8082 { bad_requests log }\n", 0 },
        { "listen 127.0.0.1 8082 { bad_requests log }\n", 1 },
        { "listen 127.0.0.1 8082 { bad_requests LOG }\n", 1 },
        { "listen 127.0.0.1 8082 { bad_requests off }\n", 0 },
        { "listen 127.0.0.1 8082 { proto HTTP\n reuseport YES }\n", 1 },
        { "error_log\nresolver\n", 0 },
        { "error_log resolver\n", 0 },
        { "resolver resolver\n", 0 },
        { "resolver { mode IPV4_ONLY\n dnssec_validation RELAXED }\n", 1 },
        { "resolver { nameserver 192.0.2.1 }\n", 1 },
        { "resolver { nameserver 192.0.2.1:53 }\n", 1 },
        { "resolver { nameserver 192.0.2.1:0 }\n", 0 },
        { "resolver { nameserver 192.0.2.1:00053 }\n", 1 },
        { "resolver { nameserver 192.0.2.1:000053 }\n", 0 },
        { "resolver { nameserver [2001:db8::1]:000053 }\n", 0 },
        { "resolver { nameserver 2001:db8::1:0 }\n", 1 },
        { "resolver { nameserver [2001:db8::1] }\n", 1 },
        { "resolver { nameserver [2001:db8::1]:0 }\n", 0 },
        { "resolver { nameserver dot://192.0.2.1/dns.example }\n", 1 },
        { "resolver { nameserver dot://192.0.2.1:0/dns.example }\n", 0 },
        { "resolver { nameserver dot://192.0.2.1/192.0.2.2 }\n", 0 },
        { "resolver { nameserver dot://192.0.2.1/insecure }\n", 1 },
        { "resolver { nameserver dot://dns.example/insecure }\n", 0 },
        { "resolver { nameserver dot://dns.example/other.example }\n", 1 },
        { "resolver { nameserver dot://192.0.2.1/dns.example/tls1.1 }\n", 0 },
        { "resolver { nameserver dot://192.0.2.1/dns.example/tls1.2 }\n", 1 },
        { "resolver { nameserver dot://192.0.2.1/insecure/tls1.3 }\n", 1 },
        { "resolver { nameserver dot://dns.example:0 }\n", 0 },
        { "resolver { search example.com }\n", 1 },
        { "resolver { search example.com. }\n", 1 },
        { "resolver { search . }\n", 1 },
        { "resolver { search .. }\n", 0 },
        { "resolver { search .example.com }\n", 0 },
        { "resolver { search example..com }\n", 0 },
        { "resolver { search \"a b\" }\n", 0 },
        { "resolver { search \"(\" }\n", 0 },
        { "resolver { search \303\251.example }\n", 0 },
        { "resolver { search xn--9ca.example }\n", 1 },
        { "resolver { search _tcp.example }\n", 1 },
        { "resolver { search "
            "a123456789012345678901234567890123456789012345678901234567890123"
            ".example }\n", 0 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char text[512];
        snprintf(text, sizeof(text),
                "listen 127.0.0.1 8080 {\n"
                "    proto http\n"
                "}\n"
                "table {\n"
                "    localhost 127.0.0.1 8081\n"
                "}\n"
                "%s", cases[i].text);

        struct Config *config = load_test_config(text);
        int accepted = config != NULL;
        if (config != NULL)
            free_config(config, test_loop);
        if (accepted != cases[i].accepted) {
            fprintf(stderr, "'%s' was %s\n", cases[i].text,
                    accepted ? "accepted" : "refused");
            return 1;
        }
    }

    return 0;
}

/* A name with an entry in the table is refused when there is no memory for
 * the address of its server, and does not go to the fallback */
static int
test_lookup_out_of_memory(void) {
    static const struct {
        const char *name;
        int has_entry;
    } cases[] = {
        { "portless.example", 1 },
        { "www.wildcard.example", 1 },
        { "other.example", 0 },
    };
    struct Config *config = load_test_config(
            "listen 127.0.0.1 8080 {\n"
            "    proto http\n"
            "    fallback 192.0.2.1:80\n"
            "}\n"
            "table {\n"
            "    portless.example 192.0.2.2\n"
            "    .*\\\\.wildcard\\\\.example$ *\n"
            "}\n");
    if (config == NULL) {
        fprintf(stderr, "Failed to parse config with a fallback\n");
        return 1;
    }

    struct Listener *listener = SLIST_FIRST(&config->listeners);
    listener->table = table_ref_get(table_lookup(&config->tables,
                listener->table_name));

    int failed = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const char *name = cases[i].name;

        for (malloc_fails = 0; malloc_fails < 2; malloc_fails++) {
            struct LookupResult result = listener_lookup_server_address(
                    listener, name, strlen(name));
            int is_fallback = result.address == listener->fallback_address;
            int is_refused = result.address == NULL && result.refused;

            if (is_fallback != !cases[i].has_entry ||
                    is_refused != (cases[i].has_entry && malloc_fails)) {
                fprintf(stderr, "Lookup of %s %s memory: fallback %d, "
                        "refused %d\n", name,
                        malloc_fails ? "without" : "with",
                        is_fallback, is_refused);
                failed = 1;
            }
            if (result.caller_free_address)
                free((void *)result.address);
        }
    }
    malloc_fails = 0;

    free_config(config, test_loop);

    return failed;
}

int main(int argc, char **argv) {
    test_loop = loop_new();
    if (test_loop == NULL)
        return 1;

    const char *config_file = NULL;
    char *generated = NULL;
    struct Config *config;

    if (argc >= 2) {
        config_file = argv[1];
    } else {
        generated = generate_test_config();
        config_file = generated;
    }

    if (config_file == NULL) {
        fprintf(stderr, "Failed to write temporary config\n");
        return 1;
    }

    config = init_config(config_file, test_loop, 1);
    if (config == NULL) {
        fprintf(stderr, "Failed to parse config\n");
        if (generated != NULL) {
            unlink(generated);
            free(generated);
        }
        return 1;
    }

    free_config(config, test_loop);
    if (generated != NULL) {
        unlink(generated);
        free(generated);
    }
    if (generated_log_path != NULL) {
        unlink(generated_log_path);
        free(generated_log_path);
        generated_log_path = NULL;
    }

    if (test_missing_trailing_newline() != 0)
        return 1;

    if (test_duplicate_table_rejected() != 0)
        return 1;

    if (test_undefined_table_rejected() != 0)
        return 1;

    if (test_nameserver_forms() != 0)
        return 1;

    if (test_mapped_acl_rule() != 0)
        return 1;

    if (test_fallback_proxy_header() != 0)
        return 1;

    if (test_acl_prefix() != 0)
        return 1;

    if (test_duplicate_listener_rejected() != 0)
        return 1;

    if (test_backend_acl() != 0)
        return 1;

    if (test_idle_timeout() != 0)
        return 1;

    if (test_resolver_cache_ttl() != 0)
        return 1;

    if (test_config_permissions() != 0)
        return 1;

    if (test_directives() != 0)
        return 1;

    if (test_lookup_out_of_memory() != 0)
        return 1;

    return 0;
}
