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
#ifndef RESOLV_H
#define RESOLV_H

#include "address.h"

struct loop;

struct ResolvQuery;

int resolv_init(struct loop *, char **, char **, int, int, unsigned int);
struct ResolvQuery *resolv_query(const char *, int, uint32_t,
        void(*)(struct Address *, void *), void (*)(void *), void *);
struct ResolvQuery *resolv_query_as_is(const char *, int, uint32_t,
        void(*)(struct Address *, void *), void (*)(void *), void *);
const char *resolv_error(void);
void resolv_cancel(struct ResolvQuery *);
void resolv_shutdown(struct loop *);
void resolv_reload(char **, char **, int, int, unsigned int, int);
void resolv_parent_capsicum_limit_rights(void);
void resolv_forget_channel(void);
void resolv_child_ended(struct loop *);

enum resolv_mode {
    RESOLV_MODE_DEFAULT = 0,
    RESOLV_MODE_IPV4_ONLY = 1,
    RESOLV_MODE_IPV6_ONLY = 2,
    RESOLV_MODE_IPV4_FIRST = 3,
    RESOLV_MODE_IPV6_FIRST = 4,
};

enum dnssec_validation_mode {
    DNSSEC_VALIDATION_OFF = 0,
    DNSSEC_VALIDATION_RELAXED = 1,
};

#ifndef DEFAULT_DNSSEC_VALIDATION_MODE
#define DEFAULT_DNSSEC_VALIDATION_MODE DNSSEC_VALIDATION_RELAXED
#endif

#endif
