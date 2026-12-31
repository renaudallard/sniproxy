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
#include "http2.h"
#include "http.h"

static const unsigned char http2_preface[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static const unsigned char http2_single_request[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x0e\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x09"
    "localhost";

static const unsigned char http2_unbracketed_ipv6[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x10\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x0b"
    "2001:db8::1";

static const unsigned char http_host_with_nul[] =
    "GET / HTTP/1.1\r\n"
    "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
    "Host: example.com\0.evil\r\n"
    "Accept: */*\r\n"
    "\r\n";

/* SETTINGS_HEADER_TABLE_SIZE describes the client's own decoder and may
 * carry any value; it must not fail parsing of the request that follows. */
static const unsigned char http2_large_table_size_setting[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x06\x04\x00\x00\x00\x00\x00"
    "\x00\x01\x00\x10\x00\x00"
    "\x00\x00\x0e\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x09"
    "localhost";

/* A NUL in :authority must not hide what follows the port */
static const unsigned char http2_authority_with_nul[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x13\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x0e"
    "a.com:443\0evil";

/* An empty port is taken off, as in an HTTP/1 Host header */
static const unsigned char http2_authority_empty_port[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x0f\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x0a"
    "localhost:";

/* Only the first complete header block, the client's first request, is
 * searched for the host: a later block is not decoded, and a first block
 * without a host fails at once instead of waiting for more data. */
static const unsigned char http2_hostless_then_host[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x03\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84"
    "\x00\x00\x0e\x01\x05\x00\x00\x00\x03"
    "\x82\x87\x84\x41\x09"
    "localhost";

static const unsigned char http2_hostless_then_partial[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x03\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84"
    "\x00\x00\x10\x00\x00\x00\x00\x00\x01";

/* A host header must name the host :authority does */
static const unsigned char http2_host_same_as_authority[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x19\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x09"
    "localhost"
    "\x66\x09"
    "localhost";

static const unsigned char http2_host_other_than_authority[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x15\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x09"
    "localhost"
    "\x66\x05"
    "other";

/* Nor may one of the two be empty */
static const unsigned char http2_empty_authority_then_host[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x10\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x00\x66\x09"
    "localhost";

static const unsigned char http2_authority_then_empty_host[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x10\x01\x05\x00\x00\x00\x01"
    "\x82\x87\x84\x41\x09"
    "localhost"
    "\x66\x00";

/* At most two dynamic table size updates, and only at the start of the
 * header block */
static const unsigned char http2_two_table_size_updates[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x10\x01\x05\x00\x00\x00\x01"
    "\x20\x20\x82\x87\x84\x41\x09"
    "localhost";

static const unsigned char http2_three_table_size_updates[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x11\x01\x05\x00\x00\x00\x01"
    "\x20\x20\x20\x82\x87\x84\x41\x09"
    "localhost";

static const unsigned char http2_late_table_size_update[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x0f\x01\x05\x00\x00\x00\x01"
    "\x82\x20\x87\x84\x41\x09"
    "localhost";

struct http_request_case {
    const char *request;
    const char *expected_host;
};

static const struct http_request_case good[] = {
    {
        "\r\n\r\r\n"
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: localhost\r\n"
        "Accept: */*\r\n"
        "\r\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: LOCALHOST\r\n"
        "Accept: */*\r\n"
        "\r\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "HOST:\t     localhost\r\n"
        "Accept: */*\r\n"
        "\r\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "HOST:\t     localhost:8080\r\n"
        "Accept: */*\r\n"
        "\r\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\n"
        "Host: localhost\n"
        "Accept: */*\n"
        "\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: [2001:db8::1]:443\r\n"
        "Accept: */*\r\n"
        "\r\n",
        "[2001:db8::1]"
    },
    /* Trailing whitespace after the port */
    {
        "GET / HTTP/1.1\r\n"
        "Host: localhost:8080 \t\r\n"
        "\r\n",
        "localhost"
    },
    {
        "GET / HTTP/1.1\r\n"
        "Host: [2001:db8::1]:443 \r\n"
        "\r\n",
        "[2001:db8::1]"
    },
    /* Other headers may start with the same name */
    {
        "GET / HTTP/1.1\r\n"
        "Hostname : example.com\r\n"
        "X-Host : example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
        "localhost"
    },
    /* An absolute-form target names the host, which the Host header
     * must agree with when there is one */
    {
        "GET http://Example.com:8080/path HTTP/1.1\r\n"
        "Host: example.com.:8080\r\n"
        "\r\n",
        "example.com"
    },
    {
        "GET http://example.com HTTP/1.0\r\n"
        "\r\n",
        "example.com"
    },
    {
        "\r\n"
        "GET HTTPS://example.com?q HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n",
        "example.com"
    },
    {
        "GET http://[2001:DB8::1]:80/ HTTP/1.1\r\n"
        "Host: [2001:db8::1]\r\n"
        "\r\n",
        "[2001:db8::1]"
    },
    /* A URL in the path is not an absolute target, nor a path that of
     * CONNECT */
    {
        "GET /go?to=http://other.example/ HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n",
        "example.com"
    },
    {
        "CONNECT /rpc HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n",
        "example.com"
    },
    /* The port may be empty (RFC 3986 3.2.3) */
    {
        "GET / HTTP/1.1\r\n"
        "Host: example.com:\r\n"
        "\r\n",
        "example.com"
    },
    {
        "GET / HTTP/1.1\r\n"
        "Host: [2001:db8::1]:\r\n"
        "\r\n",
        "[2001:db8::1]"
    },
    {
        "GET http://example.com:/ HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n",
        "example.com"
    },
    /* A folded header, and a body with what no header may hold */
    {
        "POST / HTTP/1.1\r\n"
        "X-Pad: a\r\n"
        " b\r\n"
        "Host: localhost\r\n"
        "Content-Length: 20\r\n"
        "\r\n"
        " a\rHost: example.com",
        "localhost"
    },
};
static const char *bad[] = {
    "GET / HTTP/1.0\r\n"
        "\r\n",
    /* White space ahead of the colon, which some servers accept */
    "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Host : example.com\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "hOST \t : example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
    "GET http://localhost/ HTTP/1.1\r\n"
        "Host\t:localhost\r\n"
        "\r\n",
    /* A bare CR, which some servers take as the end of a line */
    "GET / HTTP/1.1\r\n"
        "X-Pad: a\rHost: example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "X-Pad: a\r\r\n"
        "\r\n",
    "GET / HTTP/1.1\rHost: example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
    /* White space ahead of the first header, which some servers skip */
    "GET / HTTP/1.1\r\n"
        " Host: example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
    "GET / HTTP/1.1\n"
        "\tX-Pad: a\n"
        "Host: localhost\n"
        "\n",
    /* A Host header continued on the next line, which many servers join */
    "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        " .example.com\r\n"
        "\r\n",
    "GET / HTTP/1.1\n"
        "X-Pad: a\n"
        "Host: localhost\n"
        "\texample.com\n"
        "\n",
    /* HTTP::Daemon takes any white space for that */
    "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\vexample.com\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "\fHost: example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
    /* A line without a colon, which php -S joins with the next one */
    "GET / HTTP/1.1\r\n"
        "H\r\n"
        "ost: example.com\r\n"
        "Host: localhost\r\n"
        "\r\n",
    "GET http://localhost/ HTTP/1.1\n"
        "Host: localhost\n"
        "Host\n"
        "\n",
    /* A wildcard table entry would take "*" as its own wildcard */
    "GET / HTTP/1.1\r\n"
        "Host: *\r\n"
        "\r\n",
    /* No IPv6 address, an empty label, one that ends with '-' and one of
     * 64 characters */
    "GET / HTTP/1.1\r\nHost: [abc]\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: www..example.com\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: a-.example.com\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com\r\n\r\n",
    "",
    "G",
    "GET ",
    "GET / HTTP/1.0\n"
        "\n",
    "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Hostname: localhost\r\n"
        "Accept: */*\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Accept: */*\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: 2001:db8::1\r\n"
        "Accept: */*\r\n"
        "\r\n",
    /* Only one empty port is taken off */
    "GET / HTTP/1.1\r\nHost: example.com::\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: example.com:80:\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: 2001:db8::\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: :\r\n\r\n",
    "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: example.com/evil\r\n"
        "Accept: */*\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: example.com@evil\r\n"
        "Accept: */*\r\n"
        "\r\n",
    "GET / HTTP/1.1\r\n"
        "User-Agent: curl/7.21.0 (x86_64-pc-linux-gnu) libcurl/7.21.0 OpenSSL/0.9.8o zlib/1.2.3.4 libidn/1.18\r\n"
        "Host: localhost\r\n"
        "Host: duplicate.example\r\n"
        "Accept: */*\r\n"
        "\r\n",
    /* Bare Host: with no value */
    "GET / HTTP/1.1\r\n"
        "Host:\r\n"
        "Accept: */*\r\n"
        "\r\n",
    /* Bare Host: followed by a second Host header */
    "GET / HTTP/1.1\r\n"
        "Host:\r\n"
        "Host: evil.com\r\n"
        "Accept: */*\r\n"
        "\r\n",
};

/* Append an HPACK integer with the given prefix size and first byte bits */
static size_t
hpack_put_int(unsigned char *out, size_t value, unsigned prefix_bits,
        unsigned char first) {
    size_t max = ((size_t)1 << prefix_bits) - 1;
    size_t pos = 0;

    if (value < max) {
        out[pos++] = (unsigned char)(first | value);
        return pos;
    }
    out[pos++] = (unsigned char)(first | max);
    value -= max;
    while (value >= 128) {
        out[pos++] = (unsigned char)((value & 0x7f) | 0x80);
        value >>= 7;
    }
    out[pos++] = (unsigned char)value;
    return pos;
}

/*
 * A prior knowledge request for "localhost" whose header block also holds
 * an authorization field of token_len bytes, before or after :authority,
 * in frames of 16384 bytes. With bad_field, a field whose value length
 * does not fit a size_t follows :authority. With huffman, the token is
 * Huffman coded: token_len letters 'a', 5 bits each. Returns its length.
 */
static size_t
build_large_http2_request(unsigned char *buf, size_t token_len,
        int authority_first, int bad_field, int huffman) {
    static unsigned char block[200000];
    size_t block_len = 0, pos = 0, sent = 0;
    unsigned char authority[16], token_header[16];
    size_t authority_len, token_header_len;

    authority_len = hpack_put_int(authority, 1, 4, 0x00);
    authority[authority_len++] = 9;
    memcpy(authority + authority_len, "localhost", 9);
    authority_len += 9;
    size_t token_bytes = huffman ? (token_len * 5 + 7) / 8 : token_len;
    token_header_len = hpack_put_int(token_header, 23, 4, 0x00);
    token_header_len += hpack_put_int(token_header + token_header_len,
            token_bytes, 7, huffman ? 0x80 : 0x00);

    block[block_len++] = 0x82;      /* :method GET */
    block[block_len++] = 0x86;      /* :scheme http */
    block[block_len++] = 0x84;      /* :path / */
    if (authority_first) {
        memcpy(block + block_len, authority, authority_len);
        block_len += authority_len;
    }
    if (bad_field) {
        /* Literal field "x", its value length an integer too large */
        memcpy(block + block_len, "\x00\x01x\x7f"
                "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", 15);
        block_len += 15;
    }
    memcpy(block + block_len, token_header, token_header_len);
    block_len += token_header_len;
    if (huffman) {
        /* 'a' is 00011; the last byte is padded with 1 bits (EOS) */
        memset(block + block_len, 0xff, token_bytes);
        for (size_t bit = 0; bit < token_len * 5; bit++) {
            if (bit % 5 < 3)
                block[block_len + bit / 8] &= (unsigned char)~(0x80 >> (bit % 8));
        }
    } else {
        memset(block + block_len, 'A', token_len);
    }
    block_len += token_bytes;
    if (!authority_first) {
        memcpy(block + block_len, authority, authority_len);
        block_len += authority_len;
    }

    memcpy(buf, http2_preface, sizeof(http2_preface) - 1);
    pos = sizeof(http2_preface) - 1;
    memcpy(buf + pos, "\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9);
    pos += 9;
    while (sent < block_len) {
        size_t len = block_len - sent < 16384 ? block_len - sent : 16384;
        int last = sent + len == block_len;

        buf[pos++] = 0;
        buf[pos++] = (unsigned char)(len >> 8);
        buf[pos++] = (unsigned char)len;
        buf[pos++] = sent == 0 ? 0x1 : 0x9;     /* HEADERS, CONTINUATION */
        buf[pos++] = last ? 0x4 : 0x0;          /* END_HEADERS */
        memcpy(buf + pos, "\x00\x00\x00\x01", 4);
        pos += 4;
        memcpy(buf + pos, block + sent, len);
        pos += len;
        sent += len;
    }

    return pos;
}

/* Append a frame of stream 1, or 0 for SETTINGS and PING */
static size_t
put_http2_frame(unsigned char *out, size_t pos, unsigned char type,
        unsigned char flags, const void *payload, size_t len) {
    out[pos++] = (unsigned char)(len >> 16);
    out[pos++] = (unsigned char)(len >> 8);
    out[pos++] = (unsigned char)len;
    out[pos++] = type;
    out[pos++] = flags;
    out[pos++] = 0;
    out[pos++] = 0;
    out[pos++] = 0;
    out[pos++] = type == 0x4 || type == 0x6 ? 0 : 1;
    if (len > 0)
        memcpy(out + pos, payload, len);
    return pos + len;
}

static void
check_http2(const unsigned char *data, size_t len, const char *expected) {
    char *hostname = NULL;
    int result = http_protocol->parse_packet((const char *)data, len,
            &hostname);

    if (expected == NULL) {
        assert(result < -1);
        assert(hostname == NULL);
        return;
    }
    assert(result == (int)strlen(expected));
    assert(hostname != NULL && strcmp(hostname, expected) == 0);
    free(hostname);
}

/* Requests in the forms real clients send them, and the limits on frames */
static void
test_http2_frames(void) {
    static unsigned char buf[40000];
    static unsigned char block[16385];
    const size_t start = sizeof(http2_preface) - 1;
    /* RFC 7541 C.4.1, :authority www.example.com Huffman coded as curl
     * does, then x: y, and that field again from the dynamic table */
    static const unsigned char huffman[] =
        "\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff"
        "\x40\x01x\x01y" "\xbe";
    /* 5 bytes of padding, and a priority */
    static const unsigned char padded[] =
        "\x05" "\x00\x00\x00\x00\x10"
        "\x82\x86\x84\x41\x09localhost" "\0\0\0\0\0";
    static const unsigned char plain[] = "\x82\x86\x84\x41\x09localhost";
    const size_t plain_len = sizeof(plain) - 1;
    size_t len;

    memcpy(buf, http2_preface, start);

    len = put_http2_frame(buf, start, 0x1, 0x5, huffman, sizeof(huffman) - 1);
    check_http2(buf, len, "www.example.com");

    len = put_http2_frame(buf, start, 0x1, 0x2d, padded, sizeof(padded) - 1);
    check_http2(buf, len, "localhost");

    /* A frame of 16384 bytes and one of 16385, filled by a field x */
    memcpy(block, plain, plain_len);
    for (size_t size = 16384; size <= 16385; size++) {
        size_t value = size - plain_len - 6;

        memcpy(block + plain_len, "\x00\x01x\x7f", 4);
        block[plain_len + 4] = (unsigned char)(0x80 | ((value - 127) & 0x7f));
        block[plain_len + 5] = (unsigned char)((value - 127) >> 7);
        memset(block + plain_len + 6, 'a', value);
        len = put_http2_frame(buf, start, 0x1, 0x5, block, size);
        check_http2(buf, len, size == 16384 ? "localhost" : NULL);
    }

    /* PING frames before the request */
    for (size_t pings = HTTP2_DEFAULT_MAX_FRAMES_PER_CONNECTION - 1;
            pings <= HTTP2_DEFAULT_MAX_FRAMES_PER_CONNECTION; pings++) {
        len = start;
        for (size_t i = 0; i < pings; i++)
            len = put_http2_frame(buf, len, 0x6, 0x0, "12345678", 8);
        len = put_http2_frame(buf, len, 0x1, 0x5, plain, plain_len);
        check_http2(buf, len,
                pings < HTTP2_DEFAULT_MAX_FRAMES_PER_CONNECTION ?
                "localhost" : NULL);
    }

    /* A header block in many CONTINUATION frames */
    for (size_t more = HTTP2_DEFAULT_MAX_CONTINUATION_FRAMES;
            more <= HTTP2_DEFAULT_MAX_CONTINUATION_FRAMES + 1; more++) {
        len = put_http2_frame(buf, start, 0x1, 0x1, plain, 1);
        for (size_t i = 1; i < more; i++)
            len = put_http2_frame(buf, len, 0x9, 0x0, NULL, 0);
        len = put_http2_frame(buf, len, 0x9, 0x4, plain + 1, plain_len - 1);
        check_http2(buf, len,
                more == HTTP2_DEFAULT_MAX_CONTINUATION_FRAMES ?
                "localhost" : NULL);
    }
}

int main(void) {
    unsigned int i;
    int result;
    char *hostname;

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        hostname = NULL;

        result = http_protocol->parse_packet(good[i].request,
                strlen(good[i].request), &hostname);

        assert(result == (int)strlen(good[i].expected_host));

        assert(NULL != hostname);

        assert(strcmp(good[i].expected_host, hostname) == 0);

        free(hostname);
    }

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_single_request,
            sizeof(http2_single_request) - 1, &hostname);
    assert(result == (int)strlen("localhost"));
    assert(hostname != NULL);
    assert(strcmp("localhost", hostname) == 0);
    free(hostname);

    /* A header block over the decoding limit, as a Kerberos token can
     * make, is routed on the :authority found before the limit */
    {
        static unsigned char large[220000];
        size_t large_len = build_large_http2_request(large, 70000, 1, 0, 0);

        hostname = NULL;
        result = http_protocol->parse_packet((const char *)large,
                large_len, &hostname);
        assert(result == (int)strlen("localhost"));
        assert(hostname != NULL);
        assert(strcmp("localhost", hostname) == 0);
        free(hostname);

        large_len = build_large_http2_request(large, 70000, 0, 0, 0);
        hostname = NULL;
        result = http_protocol->parse_packet((const char *)large,
                large_len, &hostname);
        assert(result == -2);
        assert(hostname == NULL);

        /* So is a block within the limit whose fields decode past it */
        large_len = build_large_http2_request(large, 80000, 1, 0, 1);
        hostname = NULL;
        result = http_protocol->parse_packet((const char *)large,
                large_len, &hostname);
        assert(result == (int)strlen("localhost"));
        assert(hostname != NULL);
        assert(strcmp("localhost", hostname) == 0);
        free(hostname);

        large_len = build_large_http2_request(large, 80000, 0, 0, 1);
        hostname = NULL;
        result = http_protocol->parse_packet((const char *)large,
                large_len, &hostname);
        assert(result == -2);
        assert(hostname == NULL);

        /* A malformed field before the limit is refused whatever the
         * size of the block */
        large_len = build_large_http2_request(large, 70000, 1, 1, 0);
        hostname = NULL;
        result = http_protocol->parse_packet((const char *)large,
                large_len, &hostname);
        assert(result == -5);
        assert(hostname == NULL);

        large_len = build_large_http2_request(large, 10, 1, 1, 0);
        hostname = NULL;
        result = http_protocol->parse_packet((const char *)large,
                large_len, &hostname);
        assert(result == -5);
        assert(hostname == NULL);
    }
    free(hostname);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_unbracketed_ipv6,
            sizeof(http2_unbracketed_ipv6) - 1, &hostname);
    assert(result < 0);
    assert(hostname == NULL);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http_host_with_nul,
            sizeof(http_host_with_nul) - 1, &hostname);
    assert(result < 0);
    assert(hostname == NULL);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_large_table_size_setting,
            sizeof(http2_large_table_size_setting) - 1, &hostname);
    assert(result == (int)strlen("localhost"));
    assert(hostname != NULL);
    assert(strcmp("localhost", hostname) == 0);
    free(hostname);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_authority_with_nul,
            sizeof(http2_authority_with_nul) - 1, &hostname);
    assert(result < 0);
    assert(hostname == NULL);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_authority_empty_port,
            sizeof(http2_authority_empty_port) - 1, &hostname);
    assert(result == 9);
    assert(strcmp("localhost", hostname) == 0);
    free(hostname);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_hostless_then_host,
            sizeof(http2_hostless_then_host) - 1, &hostname);
    assert(result == -2);
    assert(hostname == NULL);

    hostname = NULL;
    result = http_protocol->parse_packet((const char *)http2_hostless_then_partial,
            sizeof(http2_hostless_then_partial) - 1, &hostname);
    assert(result == -2);
    assert(hostname == NULL);

    static const struct {
        const unsigned char *request;
        size_t len;
        int accepted;
    } h2_cases[] = {
        { http2_host_same_as_authority,
            sizeof(http2_host_same_as_authority) - 1, 1 },
        { http2_host_other_than_authority,
            sizeof(http2_host_other_than_authority) - 1, 0 },
        { http2_empty_authority_then_host,
            sizeof(http2_empty_authority_then_host) - 1, 0 },
        { http2_authority_then_empty_host,
            sizeof(http2_authority_then_empty_host) - 1, 0 },
        { http2_two_table_size_updates,
            sizeof(http2_two_table_size_updates) - 1, 1 },
        { http2_three_table_size_updates,
            sizeof(http2_three_table_size_updates) - 1, 0 },
        { http2_late_table_size_update,
            sizeof(http2_late_table_size_update) - 1, 0 },
    };
    for (size_t c = 0; c < sizeof(h2_cases) / sizeof(h2_cases[0]); c++) {
        hostname = NULL;
        result = http_protocol->parse_packet((const char *)h2_cases[c].request,
                h2_cases[c].len, &hostname);
        if (h2_cases[c].accepted) {
            assert(result == 9);
            assert(hostname != NULL && strcmp(hostname, "localhost") == 0);
            free(hostname);
        } else {
            assert(result < 0);
            assert(hostname == NULL);
        }
    }

    /* Data without a new line cannot complete an HTTP/1 request, while
     * HTTP/2 frames are always parsed again. */
    static const char partial[] = "GET / HTTP/1.1\r\nX-Pad: aaaa";
    size_t partial_len = sizeof(partial) - 1;
    assert(http_protocol->request_may_complete(partial, partial_len,
            partial_len - 4) == 0);
    assert(http_protocol->request_may_complete(partial, partial_len,
            partial_len) == 0);
    /* What is no request is refused as early in pieces as in one */
    static const char *const none[] = { "M]-abc", "PROXY TCP4", "GET\tx",
        "\r\nab\x01", "abcdefghijklmnopqrstuvwxyzabcdefghijklmn\x80" };
    for (size_t j = 0; j < sizeof(none) / sizeof(none[0]); j++) {
        size_t len = strlen(none[j]), parsed = 0;
        result = -1;
        for (size_t have = 1; have <= len && result == -1; have++) {
            if (parsed == 0 || http_protocol->request_may_complete(none[j],
                        have, parsed))
                result = http_protocol->parse_packet(none[j], have,
                        &hostname);
            parsed = have;
        }
        assert(result == -5);
        assert(http_protocol->parse_packet(none[j], len, &hostname) == -5);
    }

    static const char more[] = "GET / HTTP/1.1\r\nX-Pad: aaaa\r\n";
    assert(http_protocol->request_may_complete(more, sizeof(more) - 1,
            partial_len) == 1);
    assert(http_protocol->request_may_complete(
            (const char *)http2_single_request,
            sizeof(http2_single_request) - 1,
            sizeof(http2_single_request) - 2) == 1);

    /* A start that was parsed as the HTTP/2 preface is parsed again when
     * what follows departs from it, which ends the request, even without
     * a new line; a request merely beginning with P is not */
    static const char split_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\0\0";
    assert(http_protocol->request_may_complete(split_preface,
            sizeof(split_preface) - 1, 18) == 1);
    hostname = NULL;
    result = http_protocol->parse_packet(split_preface,
            sizeof(split_preface) - 1, &hostname);
    assert(result == -2);
    assert(hostname == NULL);
    static const char post[] = "POST / HTTP/1.1\r\nX-Pad: aaaa";
    assert(http_protocol->request_may_complete(post, sizeof(post) - 1,
            sizeof(post) - 5) == 0);

    for (i = 0; i < sizeof(bad) / sizeof(const char *); i++) {
        hostname = NULL;

        result = http_protocol->parse_packet(bad[i], strlen(bad[i]), &hostname);

        assert(result < 0);

        assert(hostname == NULL);
    }

    test_http2_frames();

    /* A PROXY header the client sent itself is not a request line: the
     * request is invalid, whatever its Host header says */
    static const char client_proxy[] =
        "PROXY TCP4 192.0.2.1 192.0.2.2 1234 80\r\n"
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n";
    hostname = NULL;
    result = http_protocol->parse_packet(client_proxy,
            sizeof(client_proxy) - 1, &hostname);
    assert(result == -5);
    assert(hostname == NULL);

    /* Nor is the binary form of the PROXY header, which starts with
     * empty lines, or a request line that does not start with a method */
    static const char client_proxy_v2[] =
        "\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c"
        "\xcb\x00\x71\x42\xc0\x00\x02\x01\x11\x5c\x00\x50"
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n";
    hostname = NULL;
    result = http_protocol->parse_packet(client_proxy_v2,
            sizeof(client_proxy_v2) - 1, &hostname);
    assert(result == -5);
    assert(hostname == NULL);
    static const char *const no_method[] = {
        " GET http://internal.example/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "\tGET / HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "GET\t/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "G(ET / HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
    };
    for (i = 0; i < sizeof(no_method) / sizeof(no_method[0]); i++) {
        hostname = NULL;
        result = http_protocol->parse_packet(no_method[i],
                strlen(no_method[i]), &hostname);
        assert(result == -5);
        assert(hostname == NULL);
    }
    /* A method not yet followed by its space may still be one */
    hostname = NULL;
    result = http_protocol->parse_packet("\r\nGET", 5, &hostname);
    assert(result == -1);
    assert(hostname == NULL);

    /* More empty lines ahead of the request line than a client sends are
     * invalid, or a client sending nothing else would have them parsed
     * again at every read */
    static const char many_blank[] =
        "\r\n\r\n\r\n\r\n\r\n"
        "GET / HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n";
    hostname = NULL;
    result = http_protocol->parse_packet(many_blank,
            sizeof(many_blank) - 1, &hostname);
    assert(result == -5);
    assert(hostname == NULL);
    hostname = NULL;
    result = http_protocol->parse_packet(many_blank, 10, &hostname);
    assert(result == -5);
    assert(hostname == NULL);

    /* An absolute-form target naming another host than the Host header,
     * or one with user information, no host or a bad one, is invalid */
    static const char *const bad_target[] = {
        "GET http://internal.example/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "\n"
            "GET http://internal.example/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "\r\r\n"
            "GET http://internal.example/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "\r\n\r\r\n"
            "GET http://internal.example/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "GET  http://example.com:81/ HTTP/1.1\r\n"
            "Host: example.org:81\r\n"
            "\r\n",
        "GET http://user@example.com/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "GET http:///x HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "GET http://exa*mple.com/ HTTP/1.0\r\n"
            "\r\n",
        "CONNECT internal.example/ HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "\r\n",
        "CONNECT internal.example:443 HTTP/1.1\r\n"
            "Host: example.com:443\r\n"
            "\r\n",
        "CONNECT  HTTP/1.1\r\n"
            "\r\n",
    };
    for (i = 0; i < sizeof(bad_target) / sizeof(bad_target[0]); i++) {
        hostname = NULL;
        result = http_protocol->parse_packet(bad_target[i],
                strlen(bad_target[i]), &hostname);
        assert(result <= -5);
        assert(hostname == NULL);
    }

    /* CONNECT is routed on the host it names, as an absolute-form
     * request is, with or without a Host header naming the same one */
    static const char *const connect_target[] = {
        "CONNECT example.com:443 HTTP/1.1\r\n"
            "Host: example.com:443\r\n"
            "\r\n",
        "CONNECT Example.COM:443 HTTP/1.1\r\n"
            "\r\n",
    };
    for (i = 0; i < sizeof(connect_target) / sizeof(connect_target[0]); i++) {
        hostname = NULL;
        result = http_protocol->parse_packet(connect_target[i],
                strlen(connect_target[i]), &hostname);
        assert(result == 11);
        assert(hostname != NULL && strcmp(hostname, "example.com") == 0);
        free(hostname);
    }

    /* A name of the DNS has room for 253 characters and a final dot */
    static const char *const formats[] = {
        "GET / HTTP/1.1\r\nHost: %s%s%s\r\n\r\n",
        "GET http://%s%s%s/ HTTP/1.1\r\n\r\n",
        "CONNECT %s%s%s HTTP/1.1\r\n\r\n",
    };
    static const char *const ports[] = { "", ":", ":80", ":65535" };
    for (i = 0; i < 3 * 4 * 2 * 10; i++) {
        const char *format = formats[i % 3], *port = ports[i / 3 % 4];
        const char *dot = i / 12 % 2 ? "." : "";
        size_t len = 247 + i / 24;
        char name[260], request[400];

        for (size_t j = 0; j < len; j++)
            name[j] = j % 60 == 59 && j + 1 < len ? '.' : 'a';
        name[len] = '\0';
        snprintf(request, sizeof(request), format, name, dot, port);

        hostname = NULL;
        result = http_protocol->parse_packet(request, strlen(request),
                &hostname);
        assert(result == (len <= 253 ? (int)len : -5));
        assert(len <= 253 ? strcmp(hostname, name) == 0 : hostname == NULL);
        free(hostname);
    }

    return 0;
}

