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
#include "capsicum.h"

#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)

#include <sys/capsicum.h>
#include <errno.h>
#include "util.h"

int
capsicum_available(void) {
    return !env_is_set("SNIPROXY_DISABLE_CAPSICUM");
}

int
capsicum_enter(void) {
    if (cap_enter() < 0) {
        if (errno == ENOSYS)
            return 0;
        return -1;
    }

    return 0;
}

/* Leave an IPC socket the rights to be polled, read, written and shut down */
int
capsicum_limit_ipc(int fd) {
    cap_rights_t rights;

    cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_SEND, CAP_RECV,
            CAP_EVENT, CAP_SHUTDOWN);
    return cap_rights_limit(fd, &rights) < 0 && errno != ENOSYS ? -1 : 0;
}

#else /* !(__FreeBSD__ && HAVE_CAPSICUM) */

int
capsicum_available(void) {
    return 0;
}

int
capsicum_enter(void) {
    return 0;
}

#endif
