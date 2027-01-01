/*
 * Copyright (c) 2012, Dustin Lundquist <dustin@null-ptr.net>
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
#ifndef BINDER_H
#define BINDER_H

#include <stddef.h>
#include <sys/socket.h>
#include <sys/types.h>

void start_binder(uid_t, gid_t, int);
/* An allowlist only grows, by the listener addresses each configuration
 * loaded brings. The bound leaves room for far more than any setup has,
 * and keeps a compromised main process from making the binder take
 * memory without end. */
#define BINDER_MAX_ALLOWED 4096

int binder_register_allowed_address(const struct sockaddr *, size_t);
int binder_unix_path_allowed(const char *);
/* ipv6_v6only: -1 keeps the system default, 0 clears IPV6_V6ONLY, 1 sets it */
int bind_socket(const struct sockaddr *, size_t, int sock_type, int ipv6_v6only,
        int reuseport);
void stop_binder(void);
void binder_child_ended(pid_t, int);
void binder_parent_capsicum_limit_rights(void);
void binder_forget_channel(void);

#endif
