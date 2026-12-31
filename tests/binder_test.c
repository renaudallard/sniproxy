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
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#undef NDEBUG
#include <assert.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pwd.h>
#include <unistd.h>
#include "binder.h"
#include "failing_ipc_crypto.h"

static int test_binder(int);
static int test_binder_reuseport(int);
static int test_binder_allowlist_bound(int);
static int test_binder_not_allowed(int);
#ifndef __FreeBSD__
static int test_binder_no_descriptor(int);
#endif
static int test_binder_no_memory_to_answer(int);

/* A loopback port nothing is bound to right now, so the test does not
 * depend on fixed ports being free. */
static int
free_port(void) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = 0,
    };
    socklen_t len = sizeof(addr);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    assert(rc == 0);
    rc = getsockname(fd, (struct sockaddr *)&addr, &len);
    assert(rc == 0);
    close(fd);

    return ntohs(addr.sin_port);
}

/* A privileged loopback port nothing is bound to right now, or 0 */
static int
free_privileged_port(void) {
    for (int port = 1023; port >= 600; port--) {
        struct sockaddr_in addr = {
            .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
            .sin_port = htons(port),
        };
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= 0);
        int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
        close(fd);
        if (rc == 0)
            return port;
    }

    return 0;
}

int main(void) {
    int i;

    if (geteuid() != 0) {
        fprintf(stderr, "binder_test requires root privileges; skipping\n");
        return 77;
    }

    /* Started as root, the binder becomes this user on Linux and must
     * still bind privileged ports */
    struct passwd *pw = getpwnam("nobody");
    if (pw == NULL) {
        fprintf(stderr, "binder_test needs a nobody user; skipping\n");
        return 77;
    }
    failing_sends_init();
    start_binder(pw->pw_uid, pw->pw_gid, 0);
    for (i = 0; i < 5; i++)
        test_binder(free_port());

    int privileged = free_privileged_port();
    if (privileged != 0)
        test_binder(privileged);

    test_binder_reuseport(free_port());

    test_binder_not_allowed(free_port());

    int lost = free_port();
#ifndef __FreeBSD__
    test_binder_no_descriptor(lost);
#endif
    for (i = 0; i < 8; i++)
        test_binder(free_port());
    test_binder(lost);

    test_binder_no_memory_to_answer(free_port());

    test_binder_allowlist_bound(free_port());

    stop_binder();

    return 0;
}

/* Nothing is bound that was not in the configuration the binder was told */
static int
test_binder_not_allowed(int port) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };
    pid_t binder = last_helper();

    assert(bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
                0, 0) == -1);
    assert(last_helper() == binder);
    test_binder(port);

    return 0;
}

/* An answer the kernel has no memory for at first must arrive later, from the
 * same binder: one started after the privilege drop has no root. */
static int
test_binder_no_memory_to_answer(int port) {
    pid_t binder = last_helper();

    fail_sends(FAIL_HELPER, 40);
    test_binder(port);
    assert(failed_sends() > 0);
    fail_sends(FAIL_HELPER, 0);
    assert(last_helper() == binder);

    /* Nor is it given up for a request there is no memory for at first */
    port = free_port();
    fail_sends(FAIL_MAIN, 40);
    test_binder(port);
    assert(failed_sends() > 0);
    fail_sends(FAIL_MAIN, 0);
    port = free_port();
    fail_rekey();
    test_binder(port);
    assert(last_helper() == binder);

    return 0;
}

/* Two binder-bound sockets with reuseport must be able to share a
 * port, which requires the binder to set SO_REUSEPORT before bind. */
static int
test_binder_reuseport(int port) {
#ifdef SO_REUSEPORT
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };

    int rc = binder_register_allowed_address((struct sockaddr *)&addr, sizeof(addr));
    assert(rc == 0);

    int fd = bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
            0, 1);
    assert(fd >= 0);
    assert(listen(fd, 5) == 0);

    int fd2 = bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
            0, 1);
    assert(fd2 >= 0);
    assert(listen(fd2, 5) == 0);

    close(fd2);
    close(fd);
#else
    (void)port;
#endif

    return 0;
}

static int
test_binder(int port) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };

    int rc = binder_register_allowed_address((struct sockaddr *)&addr, sizeof(addr));
    assert(rc == 0);

    int fd = bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
            0, 0);

    assert(fd >= 0);

    /* Verify we obtained the expected socket address */
    struct sockaddr_storage addr_verify;
    socklen_t len = sizeof(addr_verify);
    if (getsockname(fd, (struct sockaddr *)&addr_verify, &len) < 0) {
        perror("getsockname:");
        exit(1);
    }

    assert(addr.sin_family == ((struct sockaddr_in *)&addr_verify)->sin_family);
    assert(addr.sin_addr.s_addr == ((struct sockaddr_in *)&addr_verify)->sin_addr.s_addr);
    assert(addr.sin_port == ((struct sockaddr_in *)&addr_verify)->sin_port);

    /* Verify we can listen to it */
    if (listen(fd, 5) < 0) {
        perror("listen:");
        exit(1);
    }

    /* Test error handling: bind same port while still held */
    int fd2 = bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
            0, 0);
    assert(fd2 == -1);

    close(fd);

#ifdef __linux__
    /* A socket with another address than asked for is not taken, as here,
     * where the kernel chooses the port */
    addr.sin_port = 0;
    assert(binder_register_allowed_address((struct sockaddr *)&addr,
                sizeof(addr)) == 0);
    assert(bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
                0, 0) == -1);
#endif

    return 0;
}

#ifndef __FreeBSD__
/* A socket the main process has no descriptor left for is lost, but the
 * binder's next answers must still go to their own requests. The kernel of
 * FreeBSD 15 loops forever here, and the process cannot be killed. */
static int
test_binder_no_descriptor(int port) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };
    struct rlimit limit, none;

    int rc = binder_register_allowed_address((struct sockaddr *)&addr, sizeof(addr));
    assert(rc == 0);

    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    int next = dup(STDERR_FILENO);
    assert(next >= 0);
    close(next);
    none = limit;
    none.rlim_cur = (rlim_t)next;
    assert(setrlimit(RLIMIT_NOFILE, &none) == 0);
    int fd = bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
            0, 0);
    assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);

    /* Valgrind does not pass the limit on to the kernel */
    if (fd >= 0)
        close(fd);

    return 0;
}
#endif

/* The allowlist stops growing at some point, and what it holds can still
 * be registered again and bound */
static int
test_binder_allowlist_bound(int port) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };

    int rc = binder_register_allowed_address((struct sockaddr *)&addr, sizeof(addr));
    assert(rc == 0);

    /* Distinct loopback addresses, port 1 */
    struct sockaddr_in other = addr;
    other.sin_port = htons(1);
    int refused = 0;
    for (uint32_t i = 2; i < 0x200000 && !refused; i++) {
        other.sin_addr.s_addr = htonl(0x7f000000u | i);
        refused = binder_register_allowed_address((struct sockaddr *)&other,
                sizeof(other)) < 0;
    }
    assert(refused);

    rc = binder_register_allowed_address((struct sockaddr *)&addr, sizeof(addr));
    assert(rc == 0);

    int fd = bind_socket((struct sockaddr *)&addr, sizeof(addr), SOCK_STREAM,
            0, 0);
    assert(fd >= 0);
    close(fd);

    return 0;
}
