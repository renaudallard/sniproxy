/*
 * Copyright (c) 2026, Renaud Allard <renaud@allard.it>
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
#include "dtls.h"
#include "tls.h"

/*
 * DTLS 1.2 ClientHello with SNI "localhost" (89 bytes total)
 * Generated with correct length fields.
 */
const unsigned char dtls12_sni_localhost[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x4c, 0x01, 0x00, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0xfe, 0xfd, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
    0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x20, 0x00, 0x00, 0x00, 0x04, 0x00,
    0x2f, 0x00, 0xff, 0x01, 0x00, 0x00, 0x12, 0x00,
    0x00, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x00, 0x09,
    0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73,
    0x74,
};

/*
 * DTLS 1.2 ClientHello with the invalid SNI "bad-" and a renegotiation_info
 * naming a previous connection: refused, not sent to the fallback
 */
const unsigned char dtls12_reneg_bad_sni[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x4e, 0x01, 0x00, 0x00,
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x42, 0xfe, 0xfd, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
    0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x20, 0x00, 0x00, 0x00, 0x04, 0x00,
    0x2f, 0x00, 0xff, 0x01, 0x00, 0x00, 0x14, 0x00,
    0x00, 0x00, 0x09, 0x00, 0x07, 0x00, 0x00, 0x04,
    'b', 'a', 'd', '-', 0xff, 0x01, 0x00, 0x03,
    0x02, 0x01, 0x02,
};

/*
 * DTLS 1.0 ClientHello with SNI "example.com" and a cookie (95 bytes total)
 */
const unsigned char dtls10_sni_example[] = {
    0x16, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x52, 0x01, 0x00, 0x00,
    0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x46, 0xfe, 0xff, 0xaa, 0xbb, 0xcc, 0xdd, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
    0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x20, 0x00, 0x04, 0xde, 0xad, 0xbe,
    0xef, 0x00, 0x04, 0x00, 0x2f, 0x00, 0xff, 0x01,
    0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x10, 0x00,
    0x0e, 0x00, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d,
    0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

/* DTLS record that is not a handshake */
const unsigned char dtls_not_handshake[] = {
    0x17,                   /* ContentType: Application Data */
    0xFE, 0xFD,
    0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x05,
    0x01, 0x02, 0x03, 0x04, 0x05,
};

/* DTLS ClientHello with no extensions (69 bytes total) */
const unsigned char dtls_no_extensions[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x38, 0x01, 0x00, 0x00,
    0x2c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x2c, 0xfe, 0xfd, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
    0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x20, 0x00, 0x00, 0x00, 0x04, 0x00,
    0x2f, 0x00, 0xff, 0x01, 0x00,
};

/* Truncated DTLS record (too short for header) */
const unsigned char dtls_truncated[] = {
    0x16, 0xFE, 0xFD, 0x00, 0x00,
};

/* A DTLS 1.2 record with a connection ID (RFC 9146), as an association
 * sends once its handshake is over */
const unsigned char dtls12_cid_record[] = {
    0x19, 0xFE, 0xFD, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x04,
    0x01, 0x02, 0x03, 0x04,
};

/* A DTLS 1.3 record with the unified header, as an association sends
 * once its handshake is over: its first byte cannot be told from those
 * of other protocols, so it may go to the fallback */
const unsigned char dtls13_unified_header[] = {
    0x2f, 0x12, 0x34, 0x00, 0x14,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13,
};

/* An OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 packet, whose first byte
 * falls in the range RFC 7983 gives DTLS */
const unsigned char openvpn_hard_reset[] = {
    0x38, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x00, 0x00, 0x00, 0x00, 0x00,
};

/* An NTP version 4 client request */
const unsigned char ntp_client_request[48] = { 0x23 };

/* A STUN binding request, which is not DTLS and may go to the fallback */
const unsigned char stun_binding_request[] = {
    0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c,
};

/* DTLS with non-zero epoch (rekeyed, not initial handshake) */
const unsigned char dtls_nonzero_epoch[] = {
    0x16,
    0xFE, 0xFD,
    0x00, 0x01,             /* Epoch: 1 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x05,
    0x01, 0x02, 0x03, 0x04, 0x05,
};

/* DTLS with fragmented ClientHello (fragment_offset != 0) */
const unsigned char dtls_fragmented[] = {
    0x16,
    0xFE, 0xFD,
    0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x18,             /* Length: 24 */
    /* Handshake header */
    0x01,                   /* Type: ClientHello */
    0x00, 0x01, 0x00,       /* Length: 256 (full handshake) */
    0x00, 0x00,             /* Message sequence: 0 */
    0x00, 0x00, 0x80,       /* Fragment offset: 128 (not 0) */
    0x00, 0x00, 0x0C,       /* Fragment length: 12 */
    /* fragment data */
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
};

struct test_case {
    const char *name;
    const unsigned char *data;
    size_t len;
    int expected_result;
    const char *expected_hostname;
};

static struct test_case tests[] = {
    {
        "DTLS 1.2 ClientHello with SNI localhost",
        dtls12_sni_localhost,
        sizeof(dtls12_sni_localhost),
        9,
        "localhost",
    },
    {
        "DTLS 1.0 ClientHello with cookie and SNI example.com",
        dtls10_sni_example,
        sizeof(dtls10_sni_example),
        11,
        "example.com",
    },
    {
        "DTLS renegotiation with an invalid SNI",
        dtls12_reneg_bad_sni,
        sizeof(dtls12_reneg_bad_sni),
        TLS_ERR_CLIENT_RENEGOTIATION,
        NULL,
    },
    {
        "DTLS not a handshake",
        dtls_not_handshake,
        sizeof(dtls_not_handshake),
        TLS_ERR_NOT_HANDSHAKE,
        NULL,
    },
    {
        "DTLS ClientHello with no extensions",
        dtls_no_extensions,
        sizeof(dtls_no_extensions),
        -2,
        NULL,
    },
    {
        "DTLS truncated",
        dtls_truncated,
        sizeof(dtls_truncated),
        -1,
        NULL,
    },
    {
        "DTLS 1.2 connection ID record",
        dtls12_cid_record,
        sizeof(dtls12_cid_record),
        TLS_ERR_NOT_HANDSHAKE,
        NULL,
    },
    {
        "DTLS 1.3 unified header",
        dtls13_unified_header,
        sizeof(dtls13_unified_header),
        -5,
        NULL,
    },
    {
        "OpenVPN hard reset",
        openvpn_hard_reset,
        sizeof(openvpn_hard_reset),
        -5,
        NULL,
    },
    {
        "NTP client request",
        ntp_client_request,
        sizeof(ntp_client_request),
        -5,
        NULL,
    },
    {
        "STUN binding request",
        stun_binding_request,
        sizeof(stun_binding_request),
        -5,
        NULL,
    },
    {
        "DTLS non-zero epoch",
        dtls_nonzero_epoch,
        sizeof(dtls_nonzero_epoch),
        TLS_ERR_NOT_HANDSHAKE,
        NULL,
    },
    {
        "DTLS fragmented ClientHello",
        dtls_fragmented,
        sizeof(dtls_fragmented),
        DTLS_ERR_FRAGMENT,
        NULL,
    },
    {
        "NULL hostname pointer",
        dtls12_sni_localhost,
        sizeof(dtls12_sni_localhost),
        -3,
        NULL,
    },
    {
        "Empty data",
        (const unsigned char *)"",
        0,
        -1,
        NULL,
    },
};

/* A ClientHello that is sound but for one byte of its handshake header */
static int
test_handshake_header(void) {
    static const struct {
        const char *what;
        size_t offset;
        unsigned char value;
        int result;
    } cases[] = {
        { "a ServerHello", 13, 0x02, -5 },
        { "a later fragment", 21, 0x01, DTLS_ERR_FRAGMENT },
        { "a fragment shorter than the hello", 24, 0x22,
            DTLS_ERR_FRAGMENT },
    };
    int failures = 0;

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char data[sizeof(dtls12_sni_localhost)];
        char *hostname = NULL;

        memcpy(data, dtls12_sni_localhost, sizeof(data));
        data[cases[i].offset] = (char)cases[i].value;
        int result = dtls_protocol->parse_packet(data, sizeof(data),
                &hostname);
        if (result != cases[i].result || hostname != NULL) {
            fprintf(stderr, "FAIL: %s gave %d\n", cases[i].what, result);
            failures++;
        }
        free(hostname);
    }

    /* A fragment longer than its record */
    char data[sizeof(dtls12_sni_localhost)];
    char *hostname = NULL;
    memcpy(data, dtls12_sni_localhost, sizeof(data));
    data[16]++;
    data[24]++;
    int result = dtls_protocol->parse_packet(data, sizeof(data), &hostname);
    if (result != -5 || hostname != NULL) {
        fprintf(stderr, "FAIL: a fragment past its record gave %d\n", result);
        failures++;
    }
    free(hostname);

    return failures;
}

/* The random of a ClientHello is read from an epoch 0 handshake record
 * that holds it, be it only the first fragment, and from nothing else */
static int
test_client_hello_random(void) {
    uint8_t random[DTLS_RANDOM_LEN];
    int failures = 0;

    if (dtls_client_hello_random((const char *)dtls12_sni_localhost,
                sizeof(dtls12_sni_localhost), random) != 1 ||
            memcmp(random, dtls12_sni_localhost + 27, sizeof(random)) != 0 ||
            random[0] != 0x01 || random[31] != 0x20) {
        fprintf(stderr, "FAIL: random of the DTLS 1.2 ClientHello\n");
        failures++;
    }
    if (dtls_client_hello_random((const char *)dtls10_sni_example,
                sizeof(dtls10_sni_example), random) != 1 ||
            memcmp(random, dtls10_sni_example + 27, sizeof(random)) != 0) {
        fprintf(stderr, "FAIL: random of the ClientHello with a cookie\n");
        failures++;
    }
    if (dtls_client_hello_random((const char *)dtls_fragmented,
                sizeof(dtls_fragmented), random) != 0) {
        fprintf(stderr, "FAIL: a fragment has no random\n");
        failures++;
    }
    if (dtls_client_hello_random((const char *)dtls12_sni_localhost,
                sizeof(dtls12_sni_localhost) - 1, random) != 0) {
        fprintf(stderr, "FAIL: a truncated record has no random\n");
        failures++;
    }

    unsigned char epoch1[sizeof(dtls12_sni_localhost)];
    memcpy(epoch1, dtls12_sni_localhost, sizeof(epoch1));
    epoch1[4] = 1;
    if (dtls_client_hello_random((const char *)epoch1, sizeof(epoch1),
                random) != 0) {
        fprintf(stderr, "FAIL: a later epoch has no random\n");
        failures++;
    }

    /* A later fragment, and a first one too short to hold it all */
    unsigned char fragment[sizeof(dtls12_sni_localhost)];
    memcpy(fragment, dtls12_sni_localhost, sizeof(fragment));
    fragment[21] = 40;
    if (dtls_client_hello_random((const char *)fragment, sizeof(fragment),
                random) != 0) {
        fprintf(stderr, "FAIL: a later fragment has no random\n");
        failures++;
    }
    fragment[21] = 0;
    fragment[24] = 33;
    if (dtls_client_hello_random((const char *)fragment, sizeof(fragment),
                random) != 0) {
        fprintf(stderr, "FAIL: a fragment of 33 bytes has no whole random\n");
        failures++;
    }

    return failures;
}

/* The DTLS 1.2 hello for "localhost" with n empty extensions after its
 * server_name one. Returns its length. */
static size_t
build_many_extensions_hello(unsigned char *buf, size_t n) {
    const size_t ext_start = 71;
    size_t pos = sizeof(dtls12_sni_localhost);

    memcpy(buf, dtls12_sni_localhost, pos);
    for (size_t i = 0; i < n; i++) {
        buf[pos++] = 0xfa;
        buf[pos++] = (unsigned char)i;
        buf[pos++] = 0x00;
        buf[pos++] = 0x00;
    }

    size_t record_len = pos - 13;
    size_t body_len = pos - 25;
    size_t ext_len = pos - ext_start;
    buf[11] = (unsigned char)(record_len >> 8);
    buf[12] = (unsigned char)record_len;
    buf[14] = buf[22] = (unsigned char)(body_len >> 16);
    buf[15] = buf[23] = (unsigned char)(body_len >> 8);
    buf[16] = buf[24] = (unsigned char)body_len;
    buf[ext_start - 2] = (unsigned char)(ext_len >> 8);
    buf[ext_start - 1] = (unsigned char)ext_len;

    return pos;
}

/* A hello may carry TLS_DEFAULT_MAX_EXTENSIONS extensions, and not one
 * more */
static int
test_extension_cap(void) {
    unsigned char hello[sizeof(dtls12_sni_localhost) +
        4 * TLS_DEFAULT_MAX_EXTENSIONS];
    int failures = 0;
    char *hostname = NULL;

    size_t len = build_many_extensions_hello(hello,
            TLS_DEFAULT_MAX_EXTENSIONS - 1);
    int result = dtls_protocol->parse_packet((const char *)hello, len,
            &hostname);
    if (result != 9 || hostname == NULL ||
            strcmp(hostname, "localhost") != 0) {
        fprintf(stderr, "FAIL: a hello with the most extensions allowed\n");
        failures++;
    }
    free(hostname);

    hostname = NULL;
    len = build_many_extensions_hello(hello, TLS_DEFAULT_MAX_EXTENSIONS);
    result = dtls_protocol->parse_packet((const char *)hello, len,
            &hostname);
    if (result != -5 || hostname != NULL) {
        fprintf(stderr, "FAIL: a hello with one extension too many\n");
        failures++;
    }
    free(hostname);

    return failures;
}

int main(void) {
    int failures = test_client_hello_random();
    failures += test_handshake_header();
    failures += test_extension_cap();

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        struct test_case *t = &tests[i];
        char *hostname = NULL;
        char **hostname_ptr = &hostname;

        /* Special case: test NULL hostname pointer */
        if (t->expected_result == -3)
            hostname_ptr = NULL;

        int result = dtls_protocol->parse_packet(
                (const char *)t->data, t->len, hostname_ptr);

        if (result != t->expected_result) {
            fprintf(stderr, "FAIL: %s: expected %d, got %d\n",
                    t->name, t->expected_result, result);
            failures++;
            free(hostname);
            continue;
        }

        if (t->expected_hostname != NULL) {
            if (hostname == NULL) {
                fprintf(stderr, "FAIL: %s: expected hostname '%s', got NULL\n",
                        t->name, t->expected_hostname);
                failures++;
                continue;
            }
            if (strcmp(hostname, t->expected_hostname) != 0) {
                fprintf(stderr, "FAIL: %s: expected hostname '%s', got '%s'\n",
                        t->name, t->expected_hostname, hostname);
                failures++;
                free(hostname);
                continue;
            }
        } else if (hostname != NULL) {
            fprintf(stderr, "FAIL: %s: expected NULL hostname, got '%s'\n",
                    t->name, hostname);
            failures++;
            free(hostname);
            continue;
        }

        printf("PASS: %s\n", t->name);
        free(hostname);
    }

    if (failures > 0) {
        fprintf(stderr, "\n%d test(s) FAILED\n", failures);
        return 1;
    }

    printf("\nAll DTLS parser tests passed\n");
    return 0;
}
