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
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "address.h"

struct Test {
    const char *input;
    const char *output;
    int expected_type;
    int port;
};

#define TYPE_HOSTNAME 1
#define TYPE_SOCKADDR 2
#define TYPE_WILDCARD 4

static const struct Test good[] = {
    {"www.example.com", "www.example.com", TYPE_HOSTNAME, 0},
    {"www.example.com:80", "www.example.com:80", TYPE_HOSTNAME, 80},
    {"hyphens-are-permited.example.com", "hyphens-are-permited.example.com", TYPE_HOSTNAME, 0},
    {"79423.all-numeric-labels-are-permitted.com", "79423.all-numeric-labels-are-permitted.com", TYPE_HOSTNAME, 0},
    {"localhost", "localhost", TYPE_HOSTNAME, 0},
    {"192.0.2.10", "192.0.2.10", TYPE_SOCKADDR, 0},
    {"192.0.2.10:80", "192.0.2.10:80", TYPE_SOCKADDR, 80},
    {"0.0.0.0", "0.0.0.0", TYPE_SOCKADDR, 0},
    {"0.0.0.0:80", "0.0.0.0:80", TYPE_SOCKADDR, 80},
    {"255.255.255.255:80", "255.255.255.255:80", TYPE_SOCKADDR, 80},
    {"192.0.2.10:65535", "192.0.2.10:65535", TYPE_SOCKADDR, 65535},
    {"::", "[::]", TYPE_SOCKADDR, 0},
    {"::1", "[::1]", TYPE_SOCKADDR, 0},
    {"[::]", "[::]", TYPE_SOCKADDR, 0},
    {"[::1]", "[::1]", TYPE_SOCKADDR, 0},
    {"[::]:80", "[::]:80", TYPE_SOCKADDR, 80},
    {"[::]:8080", "[::]:8080", TYPE_SOCKADDR, 8080},
    {"2001:db8:0000:0000:0000:0000:0000:0001", "[2001:db8::1]", TYPE_SOCKADDR, 0},
    {"[2001:db8:0000:0000:0000:0000:0000:0001]:65535", "[2001:db8::1]:65535", TYPE_SOCKADDR, 65535},
    {"2001:db8::192.0.2.0", "[2001:db8::c000:200]", TYPE_SOCKADDR, 0},
    /* An IPv4-mapped address is the IPv4 one */
    {"::ffff:192.0.2.10", "192.0.2.10", TYPE_SOCKADDR, 0},
    {"::ffff:c000:20a", "192.0.2.10", TYPE_SOCKADDR, 0},
    {"[::ffff:192.0.2.10]", "192.0.2.10", TYPE_SOCKADDR, 0},
    {"[::ffff:192.0.2.10]:80", "192.0.2.10:80", TYPE_SOCKADDR, 80},
    {"unix:/tmp/foo.sock", "unix:/tmp/foo.sock", TYPE_SOCKADDR, 0},
    {"unix:/a -> b\n", "unix:/a\\x20->\\x20b\\x0a", TYPE_SOCKADDR, 0},
    {"*", "*", TYPE_WILDCARD, 0},
    {"*:80", "*:80", TYPE_WILDCARD, 80},
    /* Please don't do this (add the port to the end of an IPv6 address) */
    {"2001:db8:0:0:0:0:0:1:80", "[2001:db8::1]:80", TYPE_SOCKADDR, 80}
};
static const char *bad[] = {
    NULL,
    "www..example.com",
    "-www.example.com",
    "1n\\/l1|>|-|0$T|\\|4M",
    "example.com:1e3",
    "example.com:999999999999999999999999",
    "example.com:+443",
    "example.com:-1",
    "example.com: 80",
    /* only one trailing port, and nothing after a closing bracket */
    "192.0.2.10:80:81",
    "example.com:443:8080",
    "[::1]:80:81",
    "[::1]junk",
    "[::1]:80x",
    /* brackets hold an IPv6 address and nothing else */
    "[192.0.2.1]",
    "[192.0.2.1]:80",
    "[backend.example]:8080",
    "[]:80",
    /* unix socket paths must be absolute */
    "unix:",
    "unix:relative.sock"
};

int compare_address_strings(const char *a, const char *b) {
    struct Address *addr_a = new_address(a);
    struct Address *addr_b = new_address(b);

    int result = address_compare(addr_a, addr_b);

    free(addr_a);
    free(addr_b);

    return result;
}

/* A name of the DNS has room for 253 characters and a final dot */
static void test_name_length(void) {
    static const char *const ends[] = { "", ".", ":65535", ".:65535" };

    for (size_t i = 0; i < 4 * 10; i++) {
        size_t len = 247 + i / 4;
        char name[260], input[270];

        for (size_t j = 0; j < len; j++)
            name[j] = j % 60 == 59 && j + 1 < len ? '.' : 'a';
        name[len] = '\0';
        snprintf(input, sizeof(input), "%s%s", name, ends[i % 4]);

        struct Address *addr = new_address(input);
        assert((addr != NULL) == (len <= 253));
        assert(addr == NULL || address_is_hostname(addr));
        free(addr);
    }
}

int main(void) {
    test_name_length();

    /* using volatile variables so we can examine core dumps */
    for (volatile unsigned int i = 0; i < sizeof(good) / sizeof(struct Test); i++) {
        int port;
        char buffer[255];
        struct Address *addr = new_address(good[i].input);

        assert(addr != NULL);
        assert(address_compare(addr, addr) == 0);
        assert(address_compare(NULL, addr) < 0);
        assert(address_compare(addr, NULL) > 0);
        assert(address_len(addr) > 0);

        if (good[i].expected_type & TYPE_HOSTNAME) {
            assert(address_is_hostname(addr));
            assert(!address_is_sockaddr(addr));
            assert(!address_is_wildcard(addr));
            assert(address_hostname(addr) != NULL);
            assert(address_sa(addr) == NULL);
            assert(address_sa_len(addr) == 0);
        } else if (good[i].expected_type & TYPE_SOCKADDR) {
            assert(!address_is_hostname(addr));
            assert(address_is_sockaddr(addr));
            assert(!address_is_wildcard(addr));
            assert(address_hostname(addr) == NULL);
            assert(address_sa(addr) != NULL);
            assert(address_sa_len(addr) > 0);
        } else if (good[i].expected_type & TYPE_WILDCARD) {
            assert(!address_is_hostname(addr));
            assert(!address_is_sockaddr(addr));
            assert(address_is_wildcard(addr));
            assert(address_hostname(addr) == NULL);
            assert(address_sa(addr) == NULL);
            assert(address_sa_len(addr) == 0);
        }

        display_address(addr, buffer, sizeof(buffer));

        if (strcmp(buffer, good[i].output)) {
            fprintf(stderr, "display_address(%p) returned \"%s\", expected \"%s\"\n", (void *)addr, buffer, good[i].output);
            return 1;
        }

        const char *invalid_display = display_address(addr, NULL, 0);
        assert(invalid_display != NULL);
        assert(strcmp(invalid_display, "(invalid)") == 0);

        port = address_port(addr);

        if (good[i].port != port) {
            fprintf(stderr, "address_port(%p) return %d, expected %d\n", (void *)addr, port, good[i].port);
            return 1;
        }

        /* A new port reads back, except on a unix socket, which has none */
        address_set_port(addr, 8443);
        int expected_port = address_is_sockaddr(addr) &&
                address_sa(addr)->sa_family == AF_UNIX ? 0 : 8443;
        port = address_port(addr);

        if (port != expected_port) {
            fprintf(stderr, "address_port(%p) return %d after address_set_port, expected %d\n", (void *)addr, port, expected_port);
            return 1;
        }

        free(addr);
    }

    for (volatile unsigned int i = 0; i < sizeof(bad) / sizeof(const char *); i++) {
        struct Address *addr = new_address(bad[i]);

        if (addr != NULL) {
            fprintf(stderr, "Accepted bad hostname \"%s\"\n", bad[i]);
            return 1;
        }
    }

    assert(compare_address_strings("unix:/dev/log", "127.0.0.1") < 0);
    assert(compare_address_strings("unix:/dev/log", "unix:/dev/logsocket") < 0);
    assert(compare_address_strings("example.co", "example.com") != 0);
    assert(compare_address_strings("0.0.0.0", "127.0.0.1") < 0);
    assert(compare_address_strings("127.0.0.1", "0.0.0.0") > 0);
    assert(compare_address_strings("127.0.0.1", "127.0.0.1") == 0);
    assert(compare_address_strings("127.0.0.1:80", "127.0.0.1:81") < 0);
    assert(compare_address_strings("*:80", "*:81") < 0);
    assert(compare_address_strings("*:81", "*:80") > 0);
    assert(compare_address_strings("example.com", "example.net") < 0);
    assert(compare_address_strings("example.net", "example.com") > 0);
    assert(compare_address_strings("example.com", "example.com.net") < 0);
    assert(compare_address_strings("example.com.net", "example.com") > 0);
    assert(compare_address_strings("example.com", "example.com:80") < 0);
    assert(compare_address_strings("example.com:80", "example.com") > 0);
    assert(compare_address_strings(NULL, "example.com") < 0);
    assert(compare_address_strings("example.com", NULL) > 0);
    assert(compare_address_strings("example.com", "::") < 0);
    assert(compare_address_strings("::", "example.com") > 0);
    assert(compare_address_strings("0.0.0.0", "*") < 0);
    assert(compare_address_strings("*", "0.0.0.0") > 0);

    do {
        struct Address *addr = new_address("*");

        assert(addr != NULL);
        assert(address_len(addr) > 0);

        free(addr);
    } while (0);

    /* A unix socket has no port, so the one a protocol default would set
     * must not make two listeners on one path compare different */
    do {
        struct Address *a = new_address("unix:/run/same.sock");
        struct Address *b = new_address("unix:/run/same.sock");

        assert(a != NULL && b != NULL);
        address_set_port(a, 443);
        address_set_port(b, 80);
        assert(address_port(a) == 0);
        assert(address_compare(a, b) == 0);

        free(a);
        free(b);
    } while (0);

    /* An IPv4-mapped IPv6 address becomes plain IPv4, others are copied */
    do {
        struct sockaddr_storage in, out;
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&in;
        const struct sockaddr_in *out4 = (const struct sockaddr_in *)&out;
        struct in_addr expected;

        memset(&in, 0, sizeof(in));
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(4433);
        assert(inet_pton(AF_INET6, "::ffff:192.0.2.6", &in6->sin6_addr) == 1);
        assert(sockaddr_unmap_ipv4(&in, sizeof(*in6), &out) ==
                sizeof(struct sockaddr_in));
        assert(out4->sin_family == AF_INET);
        assert(out4->sin_port == htons(4433));
        assert(inet_pton(AF_INET, "192.0.2.6", &expected) == 1);
        assert(out4->sin_addr.s_addr == expected.s_addr);

        assert(inet_pton(AF_INET6, "2001:db8::6", &in6->sin6_addr) == 1);
        assert(sockaddr_unmap_ipv4(&in, sizeof(*in6), &out) == sizeof(*in6));
        assert(memcmp(&in, &out, sizeof(*in6)) == 0);

        /* A length too short for an IPv6 address is copied, not read */
        assert(inet_pton(AF_INET6, "::ffff:192.0.2.6", &in6->sin6_addr) == 1);
        memset(&out, 0, sizeof(out));
        assert(sockaddr_unmap_ipv4(&in, sizeof(*in6) - 1, &out) ==
                sizeof(*in6) - 1);
        assert(memcmp(&in, &out, sizeof(*in6) - 1) == 0);

        /* What a short address does not fill is zeroed, not left as it
         * was: macOS accepts a connection with an address of length 0 */
        static const struct sockaddr_storage zeros;
        memset(&out, 0x5a, sizeof(out));
        assert(sockaddr_unmap_ipv4(&in, 0, &out) == 0);
        assert(memcmp(&out, &zeros, sizeof(out)) == 0);
        memset(&out, 0x5a, sizeof(out));
        assert(sockaddr_unmap_ipv4(&in, 2, &out) == 2);
        assert(memcmp(&out, &in, 2) == 0);
        assert(memcmp((const char *)&out + 2, &zeros, sizeof(out) - 2) == 0);
    } while (0);

    static const struct {
        const char *input;
        int expected;
    } link_local[] = {
        { "fe80::1", 1 }, { "[fe80::1]:80", 1 }, { "[febf::1]:80", 1 },
        { "fec0::1", 0 }, { "fe7f::1", 0 }, { "::1", 0 },
#ifdef __OpenBSD__
        { "fe80:3::1", 0 },
#else
        { "fe80:3::1", 1 },
#endif
        { "fe80:0:3::1", 1 },
        { "::ffff:169.254.0.1", 0 }, { "169.254.0.1", 0 },
        { "unix:/fe80", 0 }, { "fe80.example", 0 }, { "*", 0 },
    };
    for (size_t i = 0; i < sizeof(link_local) / sizeof(link_local[0]); i++) {
        struct Address *addr = new_address(link_local[i].input);
        assert(addr != NULL);
        assert(address_is_ipv6_link_local(addr) == link_local[i].expected);
        free(addr);
    }

    return 0;
}
