/*
 * Copyright (c) 2013, Dustin Lundquist <dustin@null-ptr.net>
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
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h> /* tolower */
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h> /* inet_pton */
#include <sys/un.h>
#ifdef HAVE_BSD_STRING_H
#include <bsd/string.h>
#endif
#include "address.h"
#include "hostname_sanitize.h"
#include "util.h"


struct Address {
    enum {
        HOSTNAME,
        SOCKADDR,
        WILDCARD,
    } type;

    size_t len;     /* length of data */
    uint16_t port;  /* the port, also of a SOCKADDR */
    union {
        long double ld;
        void *ptr;
        uintmax_t um;
    } align;        /* ensure data[] is suitably aligned */
    char data[];
};


static const char valid_label_bytes[] =
"-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";


static struct Address *
apply_port_if_needed(struct Address *addr, int has_port, uint16_t port) {
    if (addr != NULL && has_port)
        address_set_port(addr, port);

    return addr;
}

/* An IPv4-mapped address, as in [::ffff:192.0.2.1], stands for the IPv4 one
 * and is taken as such: it only gets IPv4, but a source address or the
 * address of a client would not match its family, FreeBSD cannot answer
 * datagrams there and OpenBSD does not bind it. */
static struct Address *
new_address_in6(const struct sockaddr_storage *in6) {
    struct sockaddr_storage plain;
    socklen_t len = sockaddr_unmap_ipv4(in6, sizeof(struct sockaddr_in6),
            &plain);

    return new_address_sa((const struct sockaddr *)&plain, len);
}

struct Address *
new_address(const char *hostname_or_ip) {
    /* See address_error() */
    errno = 0;

    if (hostname_or_ip == NULL)
        return NULL;

    union {
        struct sockaddr a;
        struct sockaddr_in in;
        struct sockaddr_in6 in6;
        struct sockaddr_un un;
        struct sockaddr_storage s;
    } s;
    /* Once a port has been split off, input points into this buffer and
     * only the copied bytes have been written. The compiler knows how
     * large the buffer is and may compare more bytes at a time than the
     * string holds, which valgrind then reports as a use of uninitialised
     * memory, so start from a defined buffer. */
    char ip_buf[ADDRESS_BUFFER_SIZE] = "";
    const char *input = hostname_or_ip;
    uint16_t parsed_port = 0;
    int has_port = 0;

    for (;;) {
        const char *port;
        size_t len;

        /* IPv6 address */
        /* Test for a raw IPv6 address before IPv4 with a port, since its
         * colons would give false positives */
        memset(&s, 0, sizeof(s));
        if (inet_pton(AF_INET6, input, &s.in6.sin6_addr) == 1) {
            s.in6.sin6_family = AF_INET6;
            return apply_port_if_needed(new_address_in6(&s.s),
                    has_port, parsed_port);
        }

        /* Unix socket */
        memset(&s, 0, sizeof(s));
        if (strncmp("unix:", input, 5) == 0) {
            /* Only pathname unix sockets are supported, with an absolute
             * path: the binder refuses others, and a daemon resolves a
             * relative one from / */
            if (input[5] != '/')
                return NULL;
            s.un.sun_family = AF_UNIX;
            if (strlcpy(s.un.sun_path, input + 5, sizeof(s.un.sun_path))
                >= sizeof(s.un.sun_path))
                return NULL;

            return new_address_sa(&s.a, offsetof(struct sockaddr_un, sun_path) +
                    strlen(s.un.sun_path) + 1);
        }

        /* Trailing port, at most one */
        if (!has_port && (port = strrchr(input, ':')) != NULL &&
                is_numeric(port + 1)) {
            len = (size_t)(port - input);
            errno = 0;
            unsigned long port_num = strtoul(port + 1, NULL, 10);

            if (len < sizeof(ip_buf) && errno == 0 && port_num <= UINT16_MAX) {
                memmove(ip_buf, input, len);
                ip_buf[len] = '\0';
                input = ip_buf;
                parsed_port = (uint16_t)port_num;
                has_port = 1;
                continue;
            }
        }

        /* Wildcard */
        if (strcmp("*", input) == 0) {
            struct Address *addr = malloc(sizeof(struct Address));
            if (addr != NULL) {
                addr->type = WILDCARD;
                addr->len = 0;
                address_set_port(addr, 0);
            }
            return apply_port_if_needed(addr, has_port, parsed_port);
        }

        /* IPv4 address */
        memset(&s, 0, sizeof(s));
        if (inet_pton(AF_INET, input, &s.in.sin_addr) == 1) {
            s.in.sin_family = AF_INET;
            return apply_port_if_needed(new_address_sa(&s.a, sizeof(s.in)),
                    has_port, parsed_port);
        }

        /* [IPv6 address], nothing may follow the closing bracket once the
         * port has been split off. Brackets hold nothing else: what they
         * hold is not looked at as a hostname. */
        memset(&s, 0, sizeof(s));
        if (input[0] == '[') {
            if ((port = strchr(input, ']')) == NULL || port[1] != '\0')
                return NULL;
            len = (size_t)(port - input - 1);
            if (len >= sizeof(ip_buf))
                return NULL;

            /* inet_pton() will not parse the IP correctly unless it is in a
             * separate string. Use memmove() instead of memcpy() because
             * input may already point inside ip_buf when we've previously
             * stripped a trailing port.
             */
            memmove(ip_buf, input + 1, len);
            ip_buf[len] = '\0';

            if (inet_pton(AF_INET6, ip_buf,
                          &s.in6.sin6_addr) != 1)
                return NULL;
            s.in6.sin6_family = AF_INET6;

            return apply_port_if_needed(new_address_in6(&s.s),
                    has_port, parsed_port);
        }

        /* hostname */
        if (valid_hostname(input)) {
            len = strlen(input);
            struct Address *addr = malloc(
                    offsetof(struct Address, data) + len + 1);
            if (addr != NULL) {
                addr->type = HOSTNAME;
                addr->port = 0;
                addr->len = len;
                memcpy(addr->data, input, len);
                addr->data[addr->len] = '\0';

                /* Store address in lower case */
                for (char *c = addr->data; *c != '\0'; c++)
                    *c = (char)tolower((unsigned char)*c);
            }

            return apply_port_if_needed(addr, has_port, parsed_port);
        }

        return NULL;
    }
}

struct Address *
new_address_sa(const struct sockaddr *sa, socklen_t sa_len) {
    /* Require the sa_family field, the second byte on the BSDs:
     * address_port() below reads it before any per-family length check. */
    if (sa == NULL || sa_len < offsetof(struct sockaddr, sa_data) ||
            sa_len > sizeof(struct sockaddr_storage))
        return NULL;

    struct Address *addr = malloc(offsetof(struct Address, data) + sa_len);
    if (addr != NULL) {
        addr->type = SOCKADDR;
        addr->len = sa_len;
        memcpy(addr->data, sa, sa_len);
        addr->port = address_port(addr);
    }

    return addr;
}

struct Address *
copy_address(const struct Address *addr) {
    if (addr == NULL)
        return NULL;

    size_t len = address_len(addr);
    struct Address *new_addr = malloc(len);

    if (new_addr != NULL)
        memcpy(new_addr, addr, len);

    return new_addr;
}

size_t
address_len(const struct Address *addr) {
    if (addr == NULL)
        return 0;

    switch (addr->type) {
        case HOSTNAME:
            /* include trailing null byte */
            return offsetof(struct Address, data) + addr->len + 1;
        case SOCKADDR:
            return offsetof(struct Address, data) + addr->len;
        case WILDCARD:
            return sizeof(struct Address);
        default:
            return 0;
    }
}

int
address_compare(const struct Address *addr_1, const struct Address *addr_2) {
    if (addr_1 == NULL && addr_2 == NULL)
        return 0;
    if (addr_1 == NULL)
        return -1;
    if (addr_2 == NULL)
        return 1;

    if (addr_1->type < addr_2->type)
        return -1;
    if (addr_1->type > addr_2->type)
        return 1;

    size_t addr1_len = addr_1->len;
    size_t addr2_len = addr_2->len;
    int result = memcmp(addr_1->data, addr_2->data, MIN(addr1_len, addr2_len));

    if (result == 0) { /* they match, find a tie breaker */
        if (addr1_len < addr2_len)
            return -1;
        if (addr1_len > addr2_len)
            return 1;

        if (addr_1->port < addr_2->port)
            return -1;
        if (addr_1->port > addr_2->port)
            return 1;
    }

    return result;
}

int
address_is_hostname(const struct Address *addr) {
    return addr != NULL && addr->type == HOSTNAME;
}

int
address_is_sockaddr(const struct Address *addr) {
    return addr != NULL && addr->type == SOCKADDR;
}

int
address_is_wildcard(const struct Address *addr) {
    return addr != NULL && addr->type == WILDCARD;
}

/* Such an address needs an interface, which new_address() does not take, so
 * it can neither be bound nor connected to. Only OpenBSD takes the number of
 * one in the second group, as in fe80:3::1. */
int
address_is_ipv6_link_local(const struct Address *addr) {
    if (!address_is_sockaddr(addr) ||
            address_sa(addr)->sa_family != AF_INET6)
        return 0;

    const struct in6_addr *in6 =
            &((const struct sockaddr_in6 *)address_sa(addr))->sin6_addr;

#ifdef __OpenBSD__
    if (in6->s6_addr[2] != 0 || in6->s6_addr[3] != 0)
        return 0;
#endif

    return IN6_IS_ADDR_LINKLOCAL(in6);
}

const char *
address_hostname(const struct Address *addr) {
    if (addr == NULL)
        return NULL;

    if (addr->type != HOSTNAME)
        return NULL;

    return addr->data;
}

const struct sockaddr *
address_sa(const struct Address *addr) {
    if (addr == NULL)
        return NULL;

    if (addr->type != SOCKADDR)
        return NULL;

    return (struct sockaddr *)addr->data;
}

socklen_t
address_sa_len(const struct Address *addr) {
    if (addr == NULL)
        return 0;

    if (addr->type != SOCKADDR)
        return 0;

    return addr->len;
}

uint16_t
address_port(const struct Address *addr) {
    if (addr == NULL)
        return 0;

    switch (addr->type) {
        case HOSTNAME:
            return addr->port;
        case SOCKADDR: {
            const struct sockaddr *sa = address_sa(addr);
            socklen_t sa_len = address_sa_len(addr);

            switch (sa->sa_family) {
                case AF_INET:
                    if (sa_len < sizeof(struct sockaddr_in))
                        return 0;
                    return ntohs(((struct sockaddr_in *)addr->data)
                            ->sin_port);
                case AF_INET6:
                    if (sa_len < sizeof(struct sockaddr_in6))
                        return 0;
                    return ntohs(((struct sockaddr_in6 *)addr->data)
                            ->sin6_port);
                default:
                    return 0;
            }
        }
        case WILDCARD:
            return addr->port;
        default:
            /* invalid Address type */
            return 0;
    }
}

void
address_set_port(struct Address *addr, uint16_t port) {
    if (addr == NULL)
        return;

    switch (addr->type) {
        case SOCKADDR: {
            struct sockaddr *sa = (struct sockaddr *)address_sa(addr);
            socklen_t sa_len = address_sa_len(addr);

            switch (sa->sa_family) {
                case AF_INET:
                    if (sa_len < sizeof(struct sockaddr_in))
                        break;
                    (((struct sockaddr_in *)sa) ->sin_port) =
                        htons(port);
                    break;
                case AF_INET6:
                    if (sa_len < sizeof(struct sockaddr_in6))
                        break;
                    (((struct sockaddr_in6 *)sa) ->sin6_port) =
                        htons(port);
                    break;
                default:
                    break;
            }
            /* Keep the cached port what address_port() reports: a unix
             * socket has none, and address_compare() looks at it. */
            addr->port = address_port(addr);
            break;
        }
        case HOSTNAME:
        case WILDCARD:
            addr->port = port;
            break;
        default:
            /* invalid Address type */
            break;
    }
}

int
address_set_port_str(struct Address *addr, const char* str) {
    char *endptr;
    unsigned long port;

    if (str == NULL || *str == '\0')
        return 0;

    errno = 0;
    port = strtoul(str, &endptr, 10);

    if (errno != 0 || *endptr != '\0' || port > UINT16_MAX)
        return 0;

    address_set_port(addr, (uint16_t)port);
    return 1;
}

const char *
display_address(const struct Address *addr, char *buffer, size_t buffer_len) {
    if (buffer == NULL || buffer_len == 0)
        return "(invalid)";

    if (addr == NULL) {
        snprintf(buffer, buffer_len, "(null)");
        return buffer;
    }

    switch (addr->type) {
        case HOSTNAME:
            if (addr->port != 0)
                snprintf(buffer, buffer_len, "%s:%" PRIu16,
                        addr->data,
                        addr->port);
            else
                snprintf(buffer, buffer_len, "%s",
                        addr->data);
            return buffer;
        case SOCKADDR:
            return display_sockaddr(addr->data,
                    (socklen_t)addr->len,
                    buffer, buffer_len);
        case WILDCARD:
            if (addr->port != 0)
                snprintf(buffer, buffer_len, "*:%" PRIu16,
                        addr->port);
            else
                snprintf(buffer, buffer_len, "*");
            return buffer;
        default:
            snprintf(buffer, buffer_len, "(invalid)");
            return buffer;
    }
}

/*
 * A dual-stack listener reports an IPv4 client with an IPv4-mapped IPv6
 * address. Copy addr to out, turning such an address into plain IPv4,
 * and return the length of the copy. What the copy does not fill is
 * zeroed: the callers look at out whatever its length, and macOS accepts
 * a connection that was reset meanwhile with an address of length 0.
 */
socklen_t
sockaddr_unmap_ipv4(const struct sockaddr_storage *addr, socklen_t len,
        struct sockaddr_storage *out) {
    const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;

    /* Only an address long enough for its family is looked into */
    if (len < (socklen_t)sizeof(*in6) || addr->ss_family != AF_INET6 ||
            !IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
        if (len > sizeof(*out))
            len = sizeof(*out);
        memcpy(out, addr, len);
        memset((char *)out + len, 0, sizeof(*out) - len);
        return len;
    }

    struct sockaddr_in *in = (struct sockaddr_in *)out;
    memset(out, 0, sizeof(*out));
    in->sin_family = AF_INET;
    in->sin_port = in6->sin6_port;
    memcpy(&in->sin_addr, &in6->sin6_addr.s6_addr[12], sizeof(in->sin_addr));
    return sizeof(*in);
}

const char *
display_sockaddr(const void *sa_ptr, socklen_t sa_len, char *buffer, size_t buffer_len) {
    const struct sockaddr *sa = (const struct sockaddr *)sa_ptr;
    char ip[INET6_ADDRSTRLEN];

    if (buffer == NULL || buffer_len == 0)
        return "(invalid)";

    buffer[0] = '\0';

    if (sa == NULL || sa_len < offsetof(struct sockaddr, sa_data)) {
        snprintf(buffer, buffer_len, "(null)");
        return buffer;
    }

    switch (sa->sa_family) {
        case AF_INET:
            if (sa_len < (socklen_t)sizeof(struct sockaddr_in))
                break;

            if (inet_ntop(AF_INET,
                      &((const struct sockaddr_in *)sa)->sin_addr,
                      ip, sizeof(ip)) == NULL)
                break;

            if (((const struct sockaddr_in *)sa)->sin_port != 0)
                snprintf(buffer, buffer_len, "%s:%" PRIu16, ip,
                        ntohs(((const struct sockaddr_in *)sa)->sin_port));
            else
                snprintf(buffer, buffer_len, "%s", ip);

            break;
        case AF_INET6:
            if (sa_len < (socklen_t)sizeof(struct sockaddr_in6))
                break;

            if (inet_ntop(AF_INET6,
                      &((const struct sockaddr_in6 *)sa)->sin6_addr,
                      ip, sizeof(ip)) == NULL)
                break;

            if (((const struct sockaddr_in6 *)sa)->sin6_port != 0)
                snprintf(buffer, buffer_len, "[%s]:%" PRIu16, ip,
                         ntohs(((const struct sockaddr_in6 *)sa)->sin6_port));
            else
                snprintf(buffer, buffer_len, "[%s]", ip);

            break;
        case AF_UNIX: {
            const struct sockaddr_un *sun = (const struct sockaddr_un *)sa;
            size_t offset = offsetof(struct sockaddr_un, sun_path);
            size_t available = 0;

            if (sa_len > (socklen_t)offset)
                available = (size_t)(sa_len - (socklen_t)offset);
            if (available > sizeof(sun->sun_path))
                available = sizeof(sun->sun_path);

            while (available > 0 && sun->sun_path[available - 1] == '\0')
                available--;

            size_t pos = snprintf(buffer, buffer_len, "unix:");
            if (pos >= buffer_len)
                return buffer;

            if (available == 0)
                break;

            const unsigned char *name = (const unsigned char *)sun->sun_path;
            if (sun->sun_path[0] == '\0') {
                if (pos + 1 >= buffer_len) {
                    buffer[buffer_len - 1] = '\0';
                    break;
                }
                buffer[pos++] = '@';
                name++;
                available--;
            }

            for (size_t i = 0; i < available && pos < buffer_len - 1; i++) {
                unsigned char ch = name[i];

                /* Not a space: it separates the fields of the access log */
                if (isgraph(ch) && ch != '\\') {
                    buffer[pos++] = (char)ch;
                } else {
                    /* The escape does not fit: end the string here, as
                     * the bytes after pos were never written */
                    if (pos + 4 >= buffer_len)
                        break;

                    int written = snprintf(buffer + pos, buffer_len - pos,
                            "\\x%02x", ch);
                    if (written < 0)
                        break;
                    pos += (size_t)written;
                }
            }

            buffer[MIN(pos, buffer_len - 1)] = '\0';
            break;
        }
        case AF_UNSPEC:
            snprintf(buffer, buffer_len, "NONE");
            break;
        default:
            snprintf(buffer, buffer_len, "UNKNOWN");
            break;
    }

    return buffer;
}

int
is_numeric(const char *s) {
    char *endptr;

    if (s == NULL || *s == '\0')
        return 0;

    if (*s == '+' || *s == '-' || isspace((unsigned char)*s))
        return 0;

    errno = 0;
    (void)strtoul(s, &endptr, 10);

    if (errno != 0)
        return 0;

    return *endptr == '\0'; /* entire string was numeric */
}

int
valid_hostname(const char *hostname) {
    size_t hostname_len = strlen(hostname);
    if (hostname_len < 1 || hostname_len > (size_t)HOSTNAME_MAX_LEN +
            (hostname[hostname_len - 1] == '.'))
        return 0;

    const char *hostname_end = hostname + hostname_len;
    for (const char *label = hostname; label < hostname_end;) {
        size_t label_len = (size_t)(hostname_end - label);
        const char *next_dot = strchr(label, '.');
        if (next_dot != NULL)
            label_len = (size_t)(next_dot - label);
        if (label + label_len > hostname_end)
            return 0;

        if (label_len > 63 || label_len < 1)
            return 0;

        if (label[0] == '-' || label[label_len - 1] == '-')
            return 0;

        if (strspn(label, valid_label_bytes) < label_len)
            return 0;

        label += label_len + 1;
    }

    return 1;
}

/*
 * Hash a socket address with its port, mixed with key, for the tables of
 * sessions and sockets: a session is kept apart from another client
 * behind the same NAT by its port. An IPv4-mapped address is hashed as
 * it is, so callers unmap it first where both forms are to meet.
 */
uint32_t
sockaddr_hash_addr_port(const struct sockaddr_storage *addr, uint64_t key) {
    switch (addr->ss_family) {
    case AF_INET: {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        uint64_t v = ((uint64_t)ntohl(in->sin_addr.s_addr) << 16) |
                ntohs(in->sin_port);

        return hash_mix64_to_32(key ^ v);
    }
    case AF_INET6: {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        uint64_t words[2];

        memcpy(words, &in6->sin6_addr, sizeof(words));
        uint64_t h = hash_mix64(key ^ words[0]);
        h = hash_mix64(h ^ words[1]);
        return hash_mix64_to_32(h ^ ((uint64_t)in6->sin6_scope_id << 16 |
                    ntohs(in6->sin6_port)));
    }
    default:
        return 0;
    }
}

/* Whether two socket addresses name the same address and port */
int
sockaddr_addr_port_equal(const struct sockaddr_storage *a,
        const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family)
        return 0;

    switch (a->ss_family) {
    case AF_INET: {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)a;
        const struct sockaddr_in *b4 = (const struct sockaddr_in *)b;
        return a4->sin_port == b4->sin_port &&
            a4->sin_addr.s_addr == b4->sin_addr.s_addr;
    }
    case AF_INET6: {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
        /* The same link-local address may be in use on two links */
        return a6->sin6_port == b6->sin6_port &&
            a6->sin6_scope_id == b6->sin6_scope_id &&
            memcmp(&a6->sin6_addr, &b6->sin6_addr,
                    sizeof(a6->sin6_addr)) == 0;
    }
    default:
        return 0;
    }
}

/*
 * c-ares resolves a name made of digits and dots as an IPv4 address by
 * itself, in forms inet_pton() refuses such as 127.0.0.01. No top-level
 * domain is numeric, so a name whose last label is all digits is an
 * address literal.
 */
int
hostname_last_label_numeric(const char *name, size_t name_len) {
    size_t start = name_len;
    while (start > 0 && name[start - 1] != '.')
        start--;
    if (start == name_len)
        return 0;

    for (size_t i = start; i < name_len; i++)
        if (!isdigit((unsigned char)name[i]))
            return 0;

    return 1;
}
