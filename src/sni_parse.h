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

/*
 * Shared SNI extension parsing routines used by both the TLS and DTLS
 * ClientHello parsers.  These functions operate on the raw extensions
 * block that follows the cipher suites and compression methods in a
 * ClientHello message.
 */
#ifndef SNI_PARSE_H
#define SNI_PARSE_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "tls.h"
#include "logger.h"
#include "hostname_sanitize.h"

/* The newest TLS version: supported_versions entries above it are not
 * versions a server can negotiate */
#define SNI_TLS_VERSION_MAX 0x0304

static inline int
sni_parse_server_name_extension(const uint8_t *data, size_t data_len,
        char **hostname) {
    /* ServerNameList = uint16 length + at least one ServerName entry
     * (RFC 6066 section 3).  Reject truncated headers and lists whose
     * declared length does not match the remaining bytes. */
    if (data_len < 2)
        return -5;
    size_t list_len = ((size_t)data[0] << 8) | (size_t)data[1];
    if (list_len == 0 || list_len != data_len - 2)
        return -5;

    size_t pos = 2; /* skip server name list length */
    size_t len;

    while (pos < data_len) {
        size_t remaining = data_len - pos;
        if (remaining <= 3)
            break;
        len = ((size_t)data[pos + 1] << 8) +
            (size_t)data[pos + 2];

        if (len > remaining - 3)
            return -5;

        switch (data[pos]) { /* name type */
            case 0x00: /* host_name */
                return copy_hostname(data + pos + 3, len, hostname);
            default:
                debug("Unknown server name extension name type: %" PRIu8,
                      data[pos]);
        }
        pos += 3 + len;
    }
    /* Check we ended where we expected to */
    if (pos != data_len)
        return -5;

    return -2;
}

/* Look for a renegotiation_info naming a previous connection before
 * anything else is checked: a hello the rest of the parse finds invalid
 * goes to the fallback, which a renegotiation hello must not reach. The
 * walk stops where the extension lengths stop making sense, as no
 * extension can be found past that point. Returns 0, -5 when a
 * renegotiation_info is malformed, or TLS_ERR_CLIENT_RENEGOTIATION. */
static inline int
sni_check_renegotiation(const uint8_t *data, size_t data_len) {
    size_t pos = 0;
    int malformed = 0;

    while (data_len - pos >= 4) {
        size_t len = ((size_t)data[pos + 2] << 8) +
            (size_t)data[pos + 3];

        if (len > data_len - pos - 4)
            break;

        if (data[pos] == 0xff && data[pos + 1] == 0x01) {
            if (len >= 1 && data[pos + 4] != 0) {
                debug("Client-initiated TLS renegotiation is not supported.");
                return TLS_ERR_CLIENT_RENEGOTIATION;
            }
            if (len != 1)
                malformed = 1;
        }

        pos += 4 + len;
    }

    return malformed ? -5 : 0;
}

static inline int
sni_parse_extensions(const uint8_t *data, size_t data_len, char **hostname) {
    size_t pos = 0;
    size_t ext_count = 0;
    int sni_result = -2;
    int sni_seen = 0;

    int rc = sni_check_renegotiation(data, data_len);
    if (rc < 0)
        return rc;

    while (data_len - pos >= 4) {
        if (ext_count++ >= TLS_DEFAULT_MAX_EXTENSIONS) {
            debug("ClientHello exceeded maximum extension count (%d)",
                    TLS_DEFAULT_MAX_EXTENSIONS);
            break;
        }

        size_t len = ((size_t)data[pos + 2] << 8) +
            (size_t)data[pos + 3];

        if (len > data_len - pos - 4)
            break;

        /* Only server_name is copied out: the others are skipped or only
         * have a few bytes read, and some are legitimately large, such
         * as a session ticket that embeds a client certificate chain or
         * post-quantum key shares. */
        if (data[pos] == 0x00 && data[pos + 1] == 0x00) {
            /* Only the first server_name is accepted, and the scan goes
             * on after it, with or without a host_name, so that a second
             * one is refused. */
            if (sni_seen || len > TLS_DEFAULT_MAX_EXTENSION_LENGTH)
                break;
            sni_seen = 1;
            sni_result = sni_parse_server_name_extension(data + pos + 4,
                    len, hostname);
            if (sni_result < 0 && sni_result != -2)
                return sni_result;
        }

        pos += 4 + len;
    }

    /* The scan stopped early, or bytes are left over */
    if (pos != data_len) {
        if (sni_result > 0) {
            free(*hostname);
            *hostname = NULL;
        }
        return -5;
    }

    return sni_result;
}

/* Returns 1 when the extension lists the required version or a later one,
 * TLS_ERR_UNSUPPORTED_CLIENT_HELLO when it does not, or -5 when it is
 * malformed */
static inline int
sni_parse_supported_versions_extension(const uint8_t *data, size_t data_len,
        uint16_t required) {
    if (data_len < 1)
        return -5;

    size_t list_len = data[0];
    data++;
    data_len--;

    if (list_len == 0 || list_len != data_len)
        return -5;
    if ((list_len & 1) != 0)
        return -5;

    for (size_t i = 0; i < list_len; i += 2) {
        uint16_t version = ((uint16_t)data[i] << 8) | data[i + 1];
        /* Only real TLS versions count: GREASE values such as 0x0a0a and
         * other unknown codes, 0x0305 to 0x03ff included, compare higher
         * than any TLS version and would otherwise satisfy a TLS 1.3
         * minimum for a client that only speaks 1.2, which a server picks
         * from the same list. */
        if (version >= required && version <= SNI_TLS_VERSION_MAX)
            return 1;
    }

    return TLS_ERR_UNSUPPORTED_CLIENT_HELLO;
}

/* As above for the supported_versions among the extensions, or 0 when
 * there is none */
static inline int
sni_extensions_have_required_version(const uint8_t *data, size_t data_len,
        uint16_t required) {
    size_t pos = 0;
    size_t ext_count = 0;

    while (data_len - pos >= 4) {
        if (ext_count++ >= TLS_DEFAULT_MAX_EXTENSIONS)
            return -5;

        size_t len = ((size_t)data[pos + 2] << 8) +
            (size_t)data[pos + 3];

        if (len > data_len - pos - 4)
            return -5;

        if (data[pos] == 0x00 && data[pos + 1] == 0x2b)
            return sni_parse_supported_versions_extension(data + pos + 4,
                    len, required);

        pos += 4 + len;
    }

    return 0;
}

#endif /* SNI_PARSE_H */
