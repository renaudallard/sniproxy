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
#include "tls.h"

struct test_packet {
    const char *packet;
    size_t len;
    int result;
};

const unsigned char good_data_1[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0x68, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x64,  // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x4e, 0x55, 0xde, 0x32, 0x80, 0x07, 0x92, 0x9f,
        0x50, 0x41, 0xe4, 0xf9, 0x58, 0x32, 0xfc, 0x4f,
        0x10, 0xb3, 0xde, 0x44, 0x4d, 0xa9, 0x67, 0x78,
        0xea, 0xd1, 0x5f, 0x29, 0x09, 0x04, 0xc1, 0x06,
        0x00, // Session ID Length
        0x00, 0x28, // Cipher Suites Length
            0x00, 0x39,
            0x00, 0x38,
            0x00, 0x35,
            0x00, 0x16,
            0x00, 0x13,
            0x00, 0x0a,
            0x00, 0x33,
            0x00, 0x32,
            0x00, 0x2f,
            0x00, 0x05,
            0x00, 0x04,
            0x00, 0x15,
            0x00, 0x12,
            0x00, 0x09,
            0x00, 0x14,
            0x00, 0x11,
            0x00, 0x08,
            0x00, 0x06,
            0x00, 0x03,
            0x00, 0xff,
        0x02, // Compression Methods
            0x01,
            0x00,
        0x00, 0x12, // Extensions Length
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74
};

const unsigned char good_data_2[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0x48, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x44, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, // Session ID Length
        0x00, 0x04, // Cipher Suites Length
            0x00, 0x01, // NULL-MD5
            0x00, 0xff, // RENEGOTIATION INFO SCSV
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x17, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74,
            // Extension
            0x00, 0x0f, // Extension Type: Heart Beat
            0x00, 0x01, // Length
            0x01 // Mode: Peer allows to send requests
};

const unsigned char good_data_3[] = {
    // Testing different extension order
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0x48, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x44, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, // Session ID Length
        0x00, 0x04, // Cipher Suites Length
            0x00, 0x01, // NULL-MD5
            0x00, 0xff, // RENEGOTIATION INFO SCSV
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x17, // Extensions Length
            // Extension
            0x00, 0x0f, // Extension Type: Heart Beat
            0x00, 0x01, // Length
            0x01, // Mode: Peer allows to send requests
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74
};

const unsigned char good_data_4[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0x47, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x43, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, // Session ID Length
        0x00, 0x04, // Cipher Suites Length
            0x00, 0x01, // NULL-MD5
            0x00, 0xff, // RENEGOTIATION INFO SCSV
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x16, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74,
            // Extension
            0x00, 0x23, // Extension Type: Session Ticket TLS
            0x00, 0x00, // Length
};

const unsigned char good_data_5[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0xec, // Length 236
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0xe8,  // Length 232
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x4e, 0x55, 0xde, 0x32, 0x80, 0x07, 0x92, 0x9f,
        0x50, 0x41, 0xe4, 0xf9, 0x58, 0x32, 0xfc, 0x4f,
        0x10, 0xb3, 0xde, 0x44, 0x4d, 0xa9, 0x67, 0x78,
        0xea, 0xd1, 0x5f, 0x29, 0x09, 0x04, 0xc1, 0x06,
        0x00, // Session ID Length
        0x00, 0x28, // Cipher Suites Length
            0x00, 0x39,
            0x00, 0x38,
            0x00, 0x35,
            0x00, 0x16,
            0x00, 0x13,
            0x00, 0x0a,
            0x00, 0x33,
            0x00, 0x32,
            0x00, 0x2f,
            0x00, 0x05,
            0x00, 0x04,
            0x00, 0x15,
            0x00, 0x12,
            0x00, 0x09,
            0x00, 0x14,
            0x00, 0x11,
            0x00, 0x08,
            0x00, 0x06,
            0x00, 0x03,
            0x00, 0xff,
        0x02, // Compression Methods
            0x01,
            0x00,
        0x00, 0x96, // Extensions Length 18 + 4 + 132 = 150
            0x00, 0x15, // Extension Type: Padding
            0x00, 0x80, // Length
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74
};

const unsigned char tls10_client_hello[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0x68, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x64,  // Length
        0x03, 0x01, // Version: TLS 1.0
        // Random
        0x4e, 0x55, 0xde, 0x32, 0x80, 0x07, 0x92, 0x9f,
        0x50, 0x41, 0xe4, 0xf9, 0x58, 0x32, 0xfc, 0x4f,
        0x10, 0xb3, 0xde, 0x44, 0x4d, 0xa9, 0x67, 0x78,
        0xea, 0xd1, 0x5f, 0x29, 0x09, 0x04, 0xc1, 0x06,
        0x00, // Session ID Length
        0x00, 0x28, // Cipher Suites Length
            0x00, 0x39,
            0x00, 0x38,
            0x00, 0x35,
            0x00, 0x16,
            0x00, 0x13,
            0x00, 0x0a,
            0x00, 0x33,
            0x00, 0x32,
            0x00, 0x2f,
            0x00, 0x05,
            0x00, 0x04,
            0x00, 0x15,
            0x00, 0x12,
            0x00, 0x09,
            0x00, 0x14,
            0x00, 0x11,
            0x00, 0x08,
            0x00, 0x06,
            0x00, 0x03,
            0x00, 0xff,
        0x02, // Compression Methods
            0x01,
            0x00,
        0x00, 0x12, // Extensions Length
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74
};

const unsigned char ssl30_request[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x00, // Version: SSL 3.0
    0x00, 0x7f, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x7b, // Length
        0x03, 0x00, // Version: SSL 3.0
        // Random
        0x53, 0x11, 0x25, 0xc2, 0x92, 0xd6, 0xca, 0xf1,
        0x79, 0x90, 0xba, 0x38, 0x8f, 0xad, 0xc8, 0x13,
        0xa3, 0x1b, 0x57, 0xd9, 0xf4, 0x3e, 0xd2, 0x8b,
        0xb6, 0x5e, 0xe3, 0x12, 0xca, 0x81, 0x2f, 0xc5,
        0x00, // Session ID Length
        0x00, 0x54, // Cipher Suites Length
            0xc0, 0x14,
            0xc0, 0x0a,
            0xc0, 0x22,
            0xc0, 0x21,
            0x00, 0x39,
            0x00, 0x38,
            0xc0, 0x0f,
            0xc0, 0x05,
            0x00, 0x35,
            0xc0, 0x12,
            0xc0, 0x08,
            0xc0, 0x1c,
            0xc0, 0x1b,
            0x00, 0x16,
            0x00, 0x13,
            0xc0, 0x0d,
            0xc0, 0x03,
            0x00, 0x0a,
            0xc0, 0x13,
            0xc0, 0x09,
            0xc0, 0x1f,
            0xc0, 0x1e,
            0x00, 0x33,
            0x00, 0x32,
            0xc0, 0x0e,
            0xc0, 0x04,
            0x00, 0x2f,
            0xc0, 0x11,
            0xc0, 0x07,
            0xc0, 0x0c,
            0xc0, 0x02,
            0x00, 0x05,
            0x00, 0x04,
            0x00, 0x15,
            0x00, 0x12,
            0x00, 0x09,
            0x00, 0x14,
            0x00, 0x11,
            0x00, 0x08,
            0x00, 0x06,
            0x00, 0x03,
            0x00, 0xff,
        0x01, // Compression Methods
            0x00
};

const unsigned char ssl20_client_hello[] = {
    0x80, 0x67, // Length (leading bit set)
    0x01, // Handshake Type: Client Hello
    0x03, 0x01, // Version
    0x00, 0x4e, // Cipher spec length
    0x00, 0x00, // Session ID length
    0x00, 0x10, // Challenge length
        // Cipher Suites
        0x00, 0x00, 0x39,
        0x00, 0x00, 0x38,
        0x00, 0x00, 0x35,
        0x00, 0x00, 0x16,
        0x00, 0x00, 0x13,
        0x00, 0x00, 0x0a,
        0x07, 0x00,
        0xc0, 0x00,
        0x00, 0x33,
        0x00, 0x00, 0x32,
        0x00, 0x00, 0x2f,
        0x03, 0x00,
        0x80, 0x00,
        0x00, 0x05,
        0x00, 0x00, 0x04,
        0x01, 0x00,
        0x80, 0x00,
        0x00, 0x15,
        0x00, 0x00, 0x12,
        0x00, 0x00, 0x09,
        0x06, 0x00,
        0x40, 0x00,
        0x00, 0x14, 0x00,
        0x00, 0x11, 0x00,
        0x00, 0x08, 0x00,
        0x00, 0x06, 0x04,
        0x00, 0x80, 0x00,
        0x00, 0x03, 0x02,
        0x00, 0x80, 0x00,
        0x00, 0xff,
        // Session ID
        0x74, 0x15, 0xdc, 0x11, 0x0b, 0xcb, 0x2b, 0x03,
        0x5d, 0xb1, 0x5a, 0x2f, 0xac, 0x72, 0x45, 0x2e
};

const unsigned char bad_data_1[] = {
    0x16, 0x03, 0x01, 0x00, 0x68, 0x01, 0x00, 0x00,
    0x64, 0x03, 0x01, 0x4e, 0x4e, 0xbe, 0xc2, 0xa1,
    0x21, 0xad, 0xbc, 0x28, 0x33, 0xca, 0xa1, 0xd6,
    0x6e, 0x57, 0xb9, 0x1f, 0x8c, 0x19, 0x0e, 0x44,
    0x16, 0x9e, 0x7d, 0x20, 0x35, 0x4b, 0x65, 0xb2,
    0xc0, 0xd5, 0xa8, 0x00, 0x00, 0x28, 0x00, 0x39,
    0x00, 0x38, 0x00, 0x35, 0x00, 0x16, 0x00, 0x13,
    0x00, 0x0a, 0x00, 0x33, 0x00, 0x32, 0x00, 0x2f,
    0x00, 0x05, 0x00, 0x04, 0x00, 0x15, 0x00, 0x12,
    0x00, 0x09, 0x00, 0x14, 0x00, 0x11, 0x00, 0x08,
    0x00, 0x06, 0x00, 0x03, 0x00, 0xff, 0x02, 0x01,
    0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x0e, 0x00,
    0x0c, 0x00, 0x00, 0x09, 0x6c, 0x6f, 0x64, 0x61,
    0x6c, 0x68, 0x6f, 0x73, 0x74
};

const unsigned char bad_data_2[] = {
    0x16, 0x03, 0x01, 0x00, 0x68, 0x01, 0x00, 0x00,
    0x64, 0x03, 0x01, 0x4e, 0x4e, 0xbe, 0xc2, 0xa1,
    0x21, 0xad, 0xbc, 0x28, 0x33, 0xca, 0xa1, 0xd6,
    0x6e, 0x57, 0xb9, 0x1f, 0x8c, 0x19, 0x0e, 0x44,
    0x16, 0x9e, 0x7d, 0x20, 0x35, 0x4b, 0x65, 0xb2,
    0xc0, 0xd5, 0xa8, 0x00, 0x00, 0x28, 0x00, 0x39,
    0x00, 0x38, 0x00, 0x35, 0x00, 0x16, 0x00, 0x13,
    0x00, 0x0a, 0x00, 0x33, 0x00, 0x32, 0x00, 0x2f,
    0x00, 0x05, 0x00, 0x04, 0x00, 0x15, 0x00, 0x12,
    0x00, 0x09, 0x00, 0x14, 0x00, 0x11, 0x00, 0x08,
    0x00, 0x06, 0x00, 0x03, 0x00, 0xff, 0x02, 0x01,
    0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x0e, 0x00
};

const unsigned char bad_data_3[] = {
    0x16, 0x03, 0x01, 0x00
};

const unsigned char good_data_8[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x01, // Version: TLS 1.0
    0x00, 0x48, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x44, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, // Session ID Length
        0x00, 0x04, // Cipher Suites Length
            0x00, 0x01, // NULL-MD5
            0x00, 0xff, // RENEGOTIATION INFO SCSV
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x17, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74,
            // Extension
            0x00, 0x0f, // Extension Type: Heart Beat
            0x00, 0x01, // Length
            0x01 // Mode: Peer allows to send requests
};

const unsigned char bad_data_5[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x03, // Version: TLS 1.2
    0x00, 0x44, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x40, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00, // Session ID Length
        0x00, 0x02, // Cipher Suites Length
            0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x15, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0a, // Length
            0x00, 0x08, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x05, // Length
                0x72, 0x65, 0x6e, 0x65, 0x67, // "reneg"
            // Extension
            0xff, 0x01, // Extension Type: Renegotiation Info
            0x00, 0x03, // Length
                0x02, // renegotiated_connection length
                0x01, 0x02 // verify_data
};

const unsigned char good_data_6[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x03, // Version: TLS 1.2
    0x00, 0x46, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x42, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00, // Session ID Length
        0x00, 0x02, // Cipher Suites Length
            0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x17, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74,
            // Extension
            0xff, 0x01, // Extension Type: Renegotiation Info
            0x00, 0x01, // Length
                0x00 // renegotiated_connection length
};

const unsigned char good_data_7[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x03, // Version: TLS 1.2
    0x00, 0x46, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x42, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00, // Session ID Length
        0x00, 0x02, // Cipher Suites Length
            0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x17, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "LOCALHOST"
                0x4c, 0x4f, 0x43, 0x41, 0x4c, 0x48, 0x4f, 0x53, 0x54,
            // Extension
            0xff, 0x01, // Extension Type: Renegotiation Info
            0x00, 0x01, // Length
                0x00 // renegotiated_connection length
};
/* A server_name extension without a host_name entry, followed by a
 * renegotiation_info with a renegotiated_connection: the renegotiation
 * is refused, not left for the fallback */
const unsigned char bad_data_6[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x03, // Version: TLS 1.2
    0x00, 0x44, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x40, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00, // Session ID Length
        0x00, 0x02, // Cipher Suites Length
            0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x15, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0a, // Length
            0x00, 0x08, // Server Name Indication Length
                0x01, // Server Name Type: not host_name
                0x00, 0x05, // Length
                0x72, 0x65, 0x6e, 0x65, 0x67, // "reneg"
            // Extension
            0xff, 0x01, // Extension Type: Renegotiation Info
            0x00, 0x03, // Length
                0x02, // renegotiated_connection length
                0x01, 0x02 // verify_data
};

/* Two server_name extensions, the first without a host_name entry: a
 * duplicate extension is refused whatever the first one held */
const unsigned char bad_data_7[] = {
    // TLS record
    0x16, // Content Type: Handshake
    0x03, 0x03, // Version: TLS 1.2
    0x00, 0x4f, // Length
        // Handshake
        0x01, // Handshake Type: Client Hello
        0x00, 0x00, 0x4b, // Length
        0x03, 0x03, // Version: TLS 1.2
        // Random
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00, // Session ID Length
        0x00, 0x02, // Cipher Suites Length
            0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x01, // Compression Methods
            0x00, // NULL
        0x00, 0x20, // Extensions Length
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0a, // Length
            0x00, 0x08, // Server Name Indication Length
                0x01, // Server Name Type: not host_name
                0x00, 0x05, // Length
                0x72, 0x65, 0x6e, 0x65, 0x67, // "reneg"
            // Extension
            0x00, 0x00, // Extension Type: Server Name
            0x00, 0x0e, // Length
            0x00, 0x0c, // Server Name Indication Length
                0x00, // Server Name Type: host_name
                0x00, 0x09, // Length
                // "localhost"
                0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74
};

static struct test_packet good[] = {
    { (char *)good_data_1, sizeof(good_data_1), 9 },
    { (char *)good_data_2, sizeof(good_data_2), 9 },
    { (char *)good_data_3, sizeof(good_data_3), 9 },
    { (char *)good_data_4, sizeof(good_data_4), 9 },
    { (char *)good_data_5, sizeof(good_data_5), 9 },
    { (char *)good_data_6, sizeof(good_data_6), 9 },
    { (char *)good_data_7, sizeof(good_data_7), 9 },
    { (char *)good_data_8, sizeof(good_data_8), 9 }
};

static struct test_packet bad[] = {
    { (char *)ssl30_request, sizeof(ssl30_request),
        TLS_ERR_UNSUPPORTED_CLIENT_HELLO },
    { (char *)ssl20_client_hello, sizeof(ssl20_client_hello),
        TLS_ERR_UNSUPPORTED_CLIENT_HELLO },
    { (char *)bad_data_1, sizeof(bad_data_1),
        TLS_ERR_UNSUPPORTED_CLIENT_HELLO },
    { (char *)bad_data_2, sizeof(bad_data_2), -1 },
    { (char *)bad_data_3, sizeof(bad_data_3), -1 },
    { (char *)bad_data_5, sizeof(bad_data_5), TLS_ERR_CLIENT_RENEGOTIATION },
    { (char *)bad_data_6, sizeof(bad_data_6), TLS_ERR_CLIENT_RENEGOTIATION },
    { (char *)bad_data_7, sizeof(bad_data_7), -5 }
};

/* legacy_version 3.3 with supported_versions [0x0a0a GREASE, TLS 1.2] and
 * an SNI of "localhost": a TLS 1.2 client that happens to send GREASE */
static const unsigned char tls13_grease_client_hello[] = {
    0x16, 0x03, 0x01, 0x00, 0x4a, 0x01, 0x00, 0x00, 0x46, 0x03, 0x03, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x02, 0x13, 0x01,
    0x01, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x00,
    0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x00, 0x2b,
    0x00, 0x05, 0x04, 0x0a, 0x0a, 0x03, 0x03,
};

/* the same hello advertising supported_versions [TLS 1.3] */
static const unsigned char tls13_client_hello[] = {
    0x16, 0x03, 0x01, 0x00, 0x48, 0x01, 0x00, 0x00, 0x44, 0x03, 0x03, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x02, 0x13, 0x01,
    0x01, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x00,
    0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x00, 0x2b,
    0x00, 0x03, 0x02, 0x03, 0x04,
};

/* the same hello with a legacy_version of TLS 1.2 advertising
 * supported_versions [TLS 1.1] only */
static const unsigned char tls11_supported_versions_client_hello[] = {
    0x16, 0x03, 0x01, 0x00, 0x48, 0x01, 0x00, 0x00, 0x44, 0x03, 0x03, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x02, 0x13, 0x01,
    0x01, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x00,
    0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x00, 0x2b,
    0x00, 0x03, 0x02, 0x03, 0x02,
};

static const unsigned char localhost_sni[] = {
    0x00, 0x00, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x00, 0x09,
    'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
};

/*
 * Write to buf the header of a TLS 1.2 ClientHello with one cipher suite
 * whose extensions take ext_len bytes, which the caller appends. Returns
 * the length of the header.
 */
static size_t
build_client_hello_header(unsigned char *buf, size_t ext_len) {
    size_t body_len = 2 + 32 + 1 + 4 + 2 + 2 + ext_len;
    size_t pos = 0;

    buf[pos++] = 0x16;
    buf[pos++] = 0x03;
    buf[pos++] = 0x01;
    buf[pos++] = (unsigned char)((body_len + 4) >> 8);
    buf[pos++] = (unsigned char)(body_len + 4);
    buf[pos++] = 0x01;
    buf[pos++] = 0x00;
    buf[pos++] = (unsigned char)(body_len >> 8);
    buf[pos++] = (unsigned char)body_len;
    buf[pos++] = 0x03;
    buf[pos++] = 0x03;
    memset(buf + pos, 0x5a, 32);
    pos += 32;
    buf[pos++] = 0x00;                      /* session id */
    buf[pos++] = 0x00;                      /* one cipher suite */
    buf[pos++] = 0x02;
    buf[pos++] = 0x13;
    buf[pos++] = 0x01;
    buf[pos++] = 0x01;                      /* null compression */
    buf[pos++] = 0x00;
    buf[pos++] = (unsigned char)(ext_len >> 8);
    buf[pos++] = (unsigned char)ext_len;

    return pos;
}

/*
 * A ClientHello for "localhost" followed by a padding extension of
 * pad_len bytes, which only the server_name extension's size limit could
 * refuse. Returns its length.
 */
static size_t
build_padded_client_hello(unsigned char *buf, size_t pad_len) {
    size_t pos = build_client_hello_header(buf,
            sizeof(localhost_sni) + 4 + pad_len);

    memcpy(buf + pos, localhost_sni, sizeof(localhost_sni));
    pos += sizeof(localhost_sni);
    buf[pos++] = 0x00;                      /* padding */
    buf[pos++] = 0x15;
    buf[pos++] = (unsigned char)(pad_len >> 8);
    buf[pos++] = (unsigned char)pad_len;
    memset(buf + pos, 0, pad_len);
    pos += pad_len;

    return pos;
}

/*
 * A ClientHello for "localhost" with n empty extensions of unassigned
 * types, then a supported_versions extension listing version, followed by
 * second unless it is 0. Returns its length.
 */
static size_t
build_many_extensions_client_hello(unsigned char *buf, size_t n,
        uint16_t version, uint16_t second) {
    size_t sv_len = second != 0 ? 4 : 2;
    size_t pos = build_client_hello_header(buf,
            sizeof(localhost_sni) + 4 * n + 5 + sv_len);

    memcpy(buf + pos, localhost_sni, sizeof(localhost_sni));
    pos += sizeof(localhost_sni);
    for (size_t i = 0; i < n; i++) {
        buf[pos++] = 0xfa;
        buf[pos++] = (unsigned char)i;
        buf[pos++] = 0x00;
        buf[pos++] = 0x00;
    }
    buf[pos++] = 0x00;                      /* supported_versions */
    buf[pos++] = 0x2b;
    buf[pos++] = 0x00;
    buf[pos++] = (unsigned char)(sv_len + 1);
    buf[pos++] = (unsigned char)sv_len;
    buf[pos++] = (unsigned char)(version >> 8);
    buf[pos++] = (unsigned char)version;
    if (second != 0) {
        buf[pos++] = (unsigned char)(second >> 8);
        buf[pos++] = (unsigned char)second;
    }

    return pos;
}

/* Append to ext a server_name extension holding the host_name name, of
 * name_len bytes, and return the new length of ext */
static size_t
append_sni(unsigned char *ext, size_t len, const char *name, size_t name_len) {
    ext[len++] = 0x00;
    ext[len++] = 0x00;
    ext[len++] = (unsigned char)((name_len + 5) >> 8);
    ext[len++] = (unsigned char)(name_len + 5);
    ext[len++] = (unsigned char)((name_len + 3) >> 8);
    ext[len++] = (unsigned char)(name_len + 3);
    ext[len++] = 0x00;
    ext[len++] = (unsigned char)(name_len >> 8);
    ext[len++] = (unsigned char)name_len;
    memcpy(ext + len, name, name_len);
    return len + name_len;
}

/*
 * A renegotiation hello is refused whatever else is wrong with it: the
 * rest of the parse sends an invalid hello to the fallback, which must
 * not get a renegotiation.
 */
static void
test_renegotiation_refused(void) {
    static const unsigned char reneg[] = {
        0xff, 0x01, 0x00, 0x03, 0x02, 0x01, 0x02,
    };
    static const unsigned char reneg_empty[] = {
        0xff, 0x01, 0x00, 0x01, 0x00,
    };
    static const unsigned char reneg_short[] = {
        0xff, 0x01, 0x00, 0x00,
    };
    static const unsigned char tls12_versions[] = {
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03,
    };
    static unsigned char ext[8192];
    static unsigned char hello[8192];
    static char long_name[5000];
    enum { BAD_NAME, INVALID_NAME, TWO_SNI, LONG_NAME, LARGE_SNI,
        MANY_EXTENSIONS, CASES };

    memset(long_name, 'a', sizeof(long_name));

    for (int c = 0; c < CASES; c++) {
        size_t len = 0;

        switch (c) {
        case BAD_NAME:
            len = append_sni(ext, len, "bad-", 4);
            break;
        case INVALID_NAME:
            len = append_sni(ext, len, "_x.example", 10);
            break;
        case TWO_SNI:
            len = append_sni(ext, len, "localhost", 9);
            len = append_sni(ext, len, "localhost", 9);
            break;
        case LONG_NAME:
            len = append_sni(ext, len, long_name, 300);
            break;
        case LARGE_SNI:
            len = append_sni(ext, len, long_name, sizeof(long_name));
            break;
        case MANY_EXTENSIONS:
            len = append_sni(ext, len, "localhost", 9);
            memcpy(ext + len, tls12_versions, sizeof(tls12_versions));
            len += sizeof(tls12_versions);
            for (size_t i = 0; i < 70; i++) {
                ext[len++] = 0xfa;
                ext[len++] = (unsigned char)i;
                ext[len++] = 0x00;
                ext[len++] = 0x00;
            }
            break;
        }
        memcpy(ext + len, reneg, sizeof(reneg));
        len += sizeof(reneg);

        size_t hello_len = build_client_hello_header(hello, len);
        memcpy(hello + hello_len, ext, len);
        hello_len += len;

        char *hostname = NULL;
        int result = tls_protocol->parse_packet((char *)hello, hello_len,
                &hostname);
        assert(result == TLS_ERR_CLIENT_RENEGOTIATION);
        assert(hostname == NULL);
    }

    /* An empty renegotiation_info is a first handshake: an invalid name
     * still goes to the fallback, and a valid one is routed */
    size_t len = append_sni(ext, 0, "bad-", 4);
    memcpy(ext + len, reneg_empty, sizeof(reneg_empty));
    len += sizeof(reneg_empty);
    size_t hello_len = build_client_hello_header(hello, len);
    memcpy(hello + hello_len, ext, len);
    hello_len += len;
    char *hostname = NULL;
    int result = tls_protocol->parse_packet((char *)hello, hello_len,
            &hostname);
    assert(result == -5);
    assert(hostname == NULL);

    len = append_sni(ext, 0, "localhost", 9);
    memcpy(ext + len, reneg_empty, sizeof(reneg_empty));
    len += sizeof(reneg_empty);
    hello_len = build_client_hello_header(hello, len);
    memcpy(hello + hello_len, ext, len);
    hello_len += len;
    result = tls_protocol->parse_packet((char *)hello, hello_len, &hostname);
    assert(result == 9);
    assert(hostname != NULL && strcmp(hostname, "localhost") == 0);
    free(hostname);

    /* A renegotiation_info too short to hold its length is malformed */
    memcpy(ext, reneg_short, sizeof(reneg_short));
    len = append_sni(ext, sizeof(reneg_short), "localhost", 9);
    hello_len = build_client_hello_header(hello, len);
    memcpy(hello + hello_len, ext, len);
    hello_len += len;
    hostname = NULL;
    result = tls_protocol->parse_packet((char *)hello, hello_len, &hostname);
    assert(result == -5);
    assert(hostname == NULL);
}

/*
 * Copy the single record ClientHello in, of in_len bytes, to out as two
 * records, the first one carrying first_len bytes of the handshake.
 * Returns the length of out.
 */
static size_t
split_client_hello(const unsigned char *in, size_t in_len, size_t first_len,
        unsigned char *out) {
    size_t handshake_len = in_len - 5;
    size_t second_len = handshake_len - first_len;

    memcpy(out, in, 3);
    out[3] = (unsigned char)(first_len >> 8);
    out[4] = (unsigned char)first_len;
    memcpy(out + 5, in + 5, first_len);
    memcpy(out + 5 + first_len, in, 3);
    out[5 + first_len + 3] = (unsigned char)(second_len >> 8);
    out[5 + first_len + 4] = (unsigned char)second_len;
    memcpy(out + 10 + first_len, in + 5 + first_len, second_len);

    return in_len + 5;
}

/* A hello may end after its compression methods, whatever the version of
 * its record: it names no host, and is not TLS 1.3 */
static void
test_no_extensions(void) {
    unsigned char hello[128];
    size_t len = build_client_hello_header(hello, 0) - 2;
    char *hostname = NULL;

    hello[4] = (unsigned char)(hello[4] - 2);
    hello[8] = (unsigned char)(hello[8] - 2);
    for (unsigned char minor = 0; minor < 4; minor++) {
        hello[2] = minor;
        assert(tls_protocol->parse_packet((const char *)hello, len,
                    &hostname) == -2);
        assert(hostname == NULL);
    }

    tls_set_min_client_hello_version(3, 4);
    assert(tls_protocol->parse_packet((const char *)hello, len,
                &hostname) == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    tls_set_min_client_hello_version(3, 3);
}

/* An entry of an unknown type, wherever it is in the list of names, is
 * passed over even when it is empty */
static void
test_unknown_name_type(void) {
    static const unsigned char last[] = {
        0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x01, 0x00, 0x00,
    };
    static const unsigned char first[] = {
        0x00, 0x00, 0x00, 0x11, 0x00, 0x0f, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
    };
    unsigned char hello[128];
    char *hostname = NULL;

    size_t len = build_client_hello_header(hello, sizeof(last));
    memcpy(hello + len, last, sizeof(last));
    assert(tls_protocol->parse_packet((const char *)hello,
                len + sizeof(last), &hostname) == -2);
    assert(hostname == NULL);

    len = build_client_hello_header(hello, sizeof(first));
    memcpy(hello + len, first, sizeof(first));
    assert(tls_protocol->parse_packet((const char *)hello,
                len + sizeof(first), &hostname) == 9);
    assert(strcmp(hostname, "localhost") == 0);
    free(hostname);
}

/* Handshake records that cannot carry a ClientHello in full */
static void
test_records(void) {
    static const struct {
        unsigned char data[16];
        size_t len;
        int result;
    } records[] = {
        /* A ServerHello */
        { "\x16\x03\x03\x00\x04\x02\x00\x00\x00", 9, -5 },
        /* A ClientHello of 65535 bytes, header included, may still come,
         * one of 65537 is refused */
        { "\x16\x03\x03\x00\x04\x01\x00\xff\xfb", 9, -1 },
        { "\x16\x03\x03\x00\x04\x01\x00\xff\xfd", 9,
            TLS_ERR_UNSUPPORTED_CLIENT_HELLO },
        /* The rest of the hello in an empty record, in one of another type */
        { "\x16\x03\x03\x00\x01\x01\x16\x03\x03\x00\x00", 11,
            TLS_ERR_UNSUPPORTED_CLIENT_HELLO },
        { "\x16\x03\x03\x00\x01\x01\x15\x03\x03\x00\x01", 11,
            TLS_ERR_UNSUPPORTED_CLIENT_HELLO },
    };

    for (size_t i = 0; i < sizeof(records) / sizeof(records[0]); i++) {
        char *hostname = NULL;

        assert(tls_protocol->parse_packet((const char *)records[i].data,
                    records[i].len, &hostname) == records[i].result);
        assert(hostname == NULL);
    }

    /* A sound hello in a record of version 2.1 */
    char old_record[sizeof(good_data_1)];
    char *name = NULL;
    memcpy(old_record, good_data_1, sizeof(old_record));
    old_record[1] = 0x02;
    assert(tls_protocol->parse_packet(old_record, sizeof(old_record),
                &name) == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(name == NULL);

    /* A hello of 256 bytes, one in each record: no more than 128 records
     * are read */
    unsigned char pieces[128 * 6];
    for (size_t i = 0; i < 128; i++)
        memcpy(pieces + i * 6, "\x16\x03\x03\x00\x01\x00", 6);
    pieces[5] = 0x01;
    pieces[2 * 6 + 5] = 0x01;
    for (size_t count = 127; count <= 128; count++) {
        char *hostname = NULL;

        assert(tls_protocol->parse_packet((const char *)pieces,
                    count * 6, &hostname) ==
                (count == 127 ? -1 : TLS_ERR_UNSUPPORTED_CLIENT_HELLO));
        assert(hostname == NULL);
    }
}

int main(void) {
    unsigned int i;
    int result;
    char *hostname;
    static unsigned char padded[8192];
    static unsigned char split[8192];
    size_t padded_len, split_len;
    struct test_packet legacy_tls10 = { (char *)tls10_client_hello,
        sizeof(tls10_client_hello), TLS_ERR_UNSUPPORTED_CLIENT_HELLO };

    for (i = 0; i < sizeof(good) / sizeof(struct test_packet); i++) {
        hostname = NULL;

        result = tls_protocol->parse_packet(good[i].packet, good[i].len, &hostname);

        assert(result == good[i].result);

        assert(NULL != hostname);

        assert(0 == strcmp("localhost", hostname));

        free(hostname);
    }

    result = tls_protocol->parse_packet(good[0].packet, good[0].len, NULL);
    assert(result == -3);

    test_renegotiation_refused();

    /* Large extensions other than server_name, such as session tickets
     * holding a client certificate chain, must not be refused */
    padded_len = build_padded_client_hello(padded, 5000);
    hostname = NULL;
    result = tls_protocol->parse_packet((char *)padded, padded_len, &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    assert(0 == strcmp("localhost", hostname));
    free(hostname);

    /* A ClientHello split over two records, as RFC 8446 allows, is
     * incomplete until the second record has arrived */
    padded_len = build_padded_client_hello(padded, 100);
    split_len = split_client_hello(padded, padded_len, 60, split);
    for (size_t prefix = 0; prefix < split_len; prefix++) {
        hostname = NULL;
        result = tls_protocol->parse_packet((char *)split, prefix, &hostname);
        assert(result == -1);
        assert(hostname == NULL);
    }
    hostname = NULL;
    result = tls_protocol->parse_packet((char *)split, split_len, &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    assert(0 == strcmp("localhost", hostname));
    free(hostname);

    /* The same with the 4 byte handshake header itself split */
    split_len = split_client_hello(padded, padded_len, 2, split);
    for (size_t prefix = 0; prefix < split_len; prefix++) {
        hostname = NULL;
        result = tls_protocol->parse_packet((char *)split, prefix, &hostname);
        assert(result == -1);
        assert(hostname == NULL);
    }
    hostname = NULL;
    result = tls_protocol->parse_packet((char *)split, split_len, &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    assert(0 == strcmp("localhost", hostname));
    free(hostname);

    /* Splitting the header must not get a version below the minimum past
     * the -T check to the fallback */
    split_len = split_client_hello(tls10_client_hello,
            sizeof(tls10_client_hello), 2, split);
    hostname = NULL;
    result = tls_protocol->parse_packet((char *)split, split_len, &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    /* Nor may a ClientHello too short to hold its version */
    {
        static const unsigned char short_hello[] = {
            0x16, 0x03, 0x01, 0x00, 0x08,
            0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00,
        };

        hostname = NULL;
        result = tls_protocol->parse_packet((const char *)short_hello,
                sizeof(short_hello), &hostname);
        assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
        assert(hostname == NULL);
    }

    /* Nor may a record of another type in front of it, such as a warning
     * alert some servers skip, while data that is not TLS still goes to
     * the fallback */
    {
        static const unsigned char alert[] = {
            0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a,
        };
        static unsigned char prefixed[sizeof(alert) + sizeof(tls10_client_hello)];
        static const char not_tls[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

        memcpy(prefixed, alert, sizeof(alert));
        memcpy(prefixed + sizeof(alert), tls10_client_hello,
                sizeof(tls10_client_hello));
        hostname = NULL;
        result = tls_protocol->parse_packet((const char *)prefixed,
                sizeof(prefixed), &hostname);
        assert(result == TLS_ERR_NOT_HANDSHAKE);
        assert(hostname == NULL);

        hostname = NULL;
        result = tls_protocol->parse_packet(not_tls, sizeof(not_tls) - 1,
                &hostname);
        assert(result == -5);
        assert(hostname == NULL);
    }

    hostname = NULL;
    result = tls_protocol->parse_packet(legacy_tls10.packet, legacy_tls10.len, &hostname);
    assert(result == legacy_tls10.result);
    assert(hostname == NULL);

    tls_set_min_client_hello_version(3, 1);

    hostname = NULL;
    result = tls_protocol->parse_packet(legacy_tls10.packet, legacy_tls10.len, &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    assert(0 == strcmp("localhost", hostname));
    free(hostname);

    tls_set_min_client_hello_version(3, 3);

    /* A TLS 1.3 minimum is only met by a real TLS version in
     * supported_versions, never by a GREASE or unknown value. */
    tls_set_min_client_hello_version(3, 4);

    /* Nor by a hello without that extension, which is one of TLS 1.2 */
    hostname = NULL;
    padded_len = build_padded_client_hello(padded, 100);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    hostname = NULL;
    result = tls_protocol->parse_packet((char *)tls13_grease_client_hello,
            sizeof(tls13_grease_client_hello), &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    hostname = NULL;
    result = tls_protocol->parse_packet((char *)tls13_client_hello,
            sizeof(tls13_client_hello), &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    assert(0 == strcmp("localhost", hostname));
    free(hostname);

    /* An unassigned version above TLS 1.3 next to TLS 1.2 does not make
     * the hello a TLS 1.3 one: the server would pick 1.2 from the list */
    hostname = NULL;
    padded_len = build_many_extensions_client_hello(padded, 0, 0x0305, 0x0303);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    hostname = NULL;
    padded_len = build_many_extensions_client_hello(padded, 0, 0x0304, 0x0303);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    free(hostname);

    /* A hello may carry TLS_DEFAULT_MAX_EXTENSIONS extensions, here the
     * server name, supported_versions and the others, and not one more.
     * With a minimum version, one whose extensions are not all read is
     * refused rather than sent to the fallback. */
    hostname = NULL;
    padded_len = build_many_extensions_client_hello(padded,
            TLS_DEFAULT_MAX_EXTENSIONS - 2, 0x0304, 0);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    free(hostname);

    hostname = NULL;
    padded_len = build_many_extensions_client_hello(padded,
            TLS_DEFAULT_MAX_EXTENSIONS - 1, 0x0304, 0);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    tls_set_min_client_hello_version(3, 3);

    /* Below TLS 1.3 the legacy_version passes, but a server takes the
     * version from supported_versions when it is sent, so that is checked
     * too: listing only TLS 1.1 is refused, TLS 1.3 or GREASE next to 1.2
     * is not. */
    hostname = NULL;
    result = tls_protocol->parse_packet(
            (char *)tls11_supported_versions_client_hello,
            sizeof(tls11_supported_versions_client_hello), &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    hostname = NULL;
    result = tls_protocol->parse_packet((char *)tls13_client_hello,
            sizeof(tls13_client_hello), &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    free(hostname);

    /* More extensions than are read before supported_versions must not
     * let a hello listing only TLS 1.0 through to the fallback */
    hostname = NULL;
    padded_len = build_many_extensions_client_hello(padded, 70, 0x0301, 0);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == TLS_ERR_UNSUPPORTED_CLIENT_HELLO);
    assert(hostname == NULL);

    hostname = NULL;
    padded_len = build_many_extensions_client_hello(padded, 3, 0x0303, 0);
    result = tls_protocol->parse_packet((char *)padded, padded_len,
            &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    free(hostname);

    hostname = NULL;
    result = tls_protocol->parse_packet((char *)tls13_grease_client_hello,
            sizeof(tls13_grease_client_hello), &hostname);
    assert(result == 9);
    assert(NULL != hostname);
    free(hostname);

    for (i = 0; i < sizeof(bad) / sizeof(struct test_packet); i++) {
        hostname = NULL;

        result = tls_protocol->parse_packet(bad[i].packet, bad[i].len, &hostname);

        /* The number decides whether the fallback gets the hello */
        assert(result == bad[i].result);
        assert(hostname == NULL);
    }

    test_no_extensions();
    test_unknown_name_type();
    test_records();

    return 0;
}
