/*
 * Copyright (c) 2012, Dustin Lundquist <dustin@null-ptr.net>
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
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <string.h> /* memcpy() */
#include <errno.h> /* errno */
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <poll.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <signal.h>
#ifdef HAVE_BSD_STRING_H
#include <bsd/string.h>
#endif
#ifdef HAVE_BSD_UNISTD_H
#include <bsd/unistd.h>
#endif
#include "binder.h"
#include "logger.h"
#include "fd_util.h"
#include "ipc_crypto.h"
#include "seccomp_filter.h"
#include "util.h"
#include "capsicum.h"

/*
 * binder is a child process we spawn before dropping privileges that is
 * responsible for creating new bound sockets to low ports
 */

static void binder_main(int);
static int binder_spawn_child(void);
static int binder_restart_child(void);
static void binder_cleanup_child(int block);
static int binder_drop_unanswered(void);
#ifndef __OpenBSD__
static int binder_bind_unix(int, const struct sockaddr_un *);
#endif
static int binder_validate_sockaddr(const struct sockaddr *addr, size_t addr_len,
        int bind_check);
static int binder_sockaddr_equal(const struct sockaddr *a, size_t alen,
        const struct sockaddr *b, size_t blen);
static int binder_sync_allowlist_to_child(void);
static int binder_recv_reply(uint8_t *, size_t, size_t *, int *);
static int binder_send_request(const void *, size_t);
static void binder_drain_log(void);
static int binder_forward_log(int, const char *, size_t);
static int binder_send_register(const struct sockaddr *addr, size_t addr_len);


struct binder_request {
    uint8_t cmd;
    uint8_t reserved[7];
    size_t address_len;
    struct sockaddr address[];
};

static int binder_handle_request(const struct binder_request *, size_t, char *,
        size_t);
static int binder_open_socket(const struct binder_request *, char *, size_t);

#define BINDER_CMD_BIND     1
#define BINDER_CMD_REGISTER 2

#define BINDER_IPC_MAX_PAYLOAD 512
#define BINDER_IPC_MAX_FRAME (IPC_CRYPTO_OVERHEAD + BINDER_IPC_MAX_PAYLOAD)
/* First byte of a frame carrying a message of the binder for the error
 * log, followed by its priority and the text. No answer starts with it. */
#define BINDER_LOG_MARK 0x01
/* Messages read ahead of an answer at most, so that a compromised binder
 * cannot keep the main process reading them */
#define BINDER_MAX_LOG_FRAMES 16

/* A request and room for its address, aligned as the request needs */
union binder_request_buffer {
    struct binder_request request;
    uint8_t bytes[sizeof(struct binder_request) + BINDER_IPC_MAX_PAYLOAD];
};

#define BINDER_IPC_CHANNEL_ID 0x424e4452u /* BNDR */
/* Seconds the main process waits for an answer from the binder */
#define BINDER_REPLY_TIMEOUT 30

static int binder_sock = -1; /* socket to binder */
static int binder_child_sock = -1; /* in the binder, its socket */
static pid_t binder_pid = -1;
static int binder_privileged = 0;   /* when it was started */
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
/* Set once the startup has limited the rights on the IPC socket, so the
 * socket of a restarted binder gets the same limits. */
static int binder_rights_limited = 0;
#endif
static struct ipc_crypto_state binder_crypto_parent;
static struct ipc_crypto_state binder_crypto_child;

struct binder_allowed_addr {
    struct sockaddr_storage addr;
    socklen_t len;
};

static struct binder_allowed_addr *allowed_addrs;
static size_t allowed_count;
static size_t allowed_capacity;
static struct binder_allowed_addr *parent_allowed;
static size_t parent_allowed_count;
static size_t parent_allowed_capacity;

static int
allowlist_contains(const struct binder_allowed_addr *list, size_t count,
        const struct sockaddr *addr, size_t addr_len) {
    for (size_t i = 0; i < count; i++)
        if (binder_sockaddr_equal(addr, addr_len,
                    (const struct sockaddr *)&list[i].addr, list[i].len))
            return 1;

    return 0;
}

/* Returns 1 when addr was added, 0 when the list already held it and -1
 * when it is full, with errno ENOSPC, or cannot grow */
static int
allowlist_add(struct binder_allowed_addr **list, size_t *count,
        size_t *capacity, const struct sockaddr *addr, size_t addr_len) {
    if (allowlist_contains(*list, *count, addr, addr_len))
        return 0;

    if (*count == BINDER_MAX_ALLOWED) {
        errno = ENOSPC;
        return -1;
    }

    if (*count == *capacity) {
        size_t new_cap = *capacity == 0 ? 8 : *capacity * 2;
        struct binder_allowed_addr *tmp = realloc(*list,
                new_cap * sizeof(*tmp));
        if (tmp == NULL)
            return -1;
        *list = tmp;
        *capacity = new_cap;
    }

    struct binder_allowed_addr *slot = &(*list)[*count];
    memset(slot, 0, sizeof(*slot));
    slot->len = (socklen_t)addr_len;
    memcpy(&slot->addr, addr, addr_len);
    (*count)++;

    return 1;
}

static void __attribute__((noreturn))
binder_child_exit(int status) {
    ipc_crypto_state_clear(&binder_crypto_child);
    _exit(status);
}

/* The user a binder started as root switches to, and whether it keeps
 * the capability to create unix sockets in directories of other users */
/* For the other helper processes, which are forked from the main process
 * and have no use for the keys of its channel to the binder */
void
binder_forget_channel(void) {
    ipc_crypto_state_clear(&binder_crypto_parent);
}

static uid_t binder_run_uid;
static gid_t binder_run_gid;
static int binder_unix_listeners;

void
start_binder(uid_t uid, gid_t gid, int unix_listeners) {
    binder_run_uid = uid;
    binder_run_gid = gid;
    binder_unix_listeners = unix_listeners;

    if (binder_spawn_child() < 0)
        err("failed to start binder helper");
}

static int
binder_send_register(const struct sockaddr *addr, size_t addr_len) {
    if (addr_len > BINDER_IPC_MAX_PAYLOAD - sizeof(struct binder_request))
        return -1;

    if (!binder_validate_sockaddr(addr, addr_len, 0))
        return -1;

    union binder_request_buffer buffer;
    struct binder_request *req = &buffer.request;
    memset(req, 0, sizeof(*req));
    req->cmd = BINDER_CMD_REGISTER;
    req->address_len = addr_len;
    memcpy(&req->address, addr, addr_len);

    if (binder_pid <= 0 || binder_sock < 0) {
        errno = EPIPE;
        return -1;
    }

    if (binder_send_request(buffer.bytes, sizeof(*req) + addr_len) < 0) {
        /* A partial frame desyncs the stream. Drop the channel so the next
         * bind request respawns the child rather than talking to a child
         * that is still waiting for the rest of this frame. Restarting here
         * would recurse, since the restart re-sends the allowlist. */
        if (errno == EPROTO) {
            err("binder registration send desynced the channel; "
                    "dropping it");
            close(binder_sock);
            binder_sock = -1;
            errno = EPIPE;
        }
        return -1;
    }

    uint8_t reply[BINDER_IPC_MAX_PAYLOAD];
    size_t reply_len = 0;
    int rc = binder_recv_reply(reply, sizeof(reply), &reply_len, NULL);
    if (rc == 0 || (rc < 0 && binder_drop_unanswered()))
        errno = EPIPE;
    if (rc <= 0)
        return -1;

    if (reply_len != 1 || reply[0] != 0) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

/* The binder's answer to a request. The messages it logged meanwhile come
 * first, each in a frame of its own, and go to the error log. */
static int
binder_recv_reply(uint8_t *reply, size_t reply_size, size_t *reply_len,
        int *received_fd) {
    uint8_t frame[BINDER_IPC_MAX_FRAME];

    /* A binder that does not answer, stopped or stuck, or that sends one
     * byte after the other, must not block the main loop for good */
    binder_crypto_parent.recv_deadline = monotonic_now() +
            BINDER_REPLY_TIMEOUT;
    for (int logged = 0; logged < BINDER_MAX_LOG_FRAMES; logged++) {
        int rc = ipc_crypto_recv_msg(&binder_crypto_parent, binder_sock,
                frame, sizeof(frame), reply, reply_size, reply_len,
                received_fd);
        if (rc <= 0 || *reply_len < 2 || reply[0] != BINDER_LOG_MARK ||
                (received_fd != NULL && *received_fd >= 0))
            return rc;

        log_helper_message("binder", reply[1], reply + 2, *reply_len - 2);
    }

    err("binder sent too many messages without an answer");
    errno = EPROTO;
    return -1;
}

/* A binder that died, at startup for instance, may have logged why before
 * it went: those messages are read from its socket when sending to it
 * fails, and before the socket is closed. The socket is not waited on. */
static void
binder_drain_log(void) {
    int saved_errno = errno;
    struct pollfd pfd = { .fd = binder_sock, .events = POLLIN };

    binder_crypto_parent.recv_deadline = monotonic_now();
    for (int i = 0; binder_sock >= 0 && i < BINDER_MAX_LOG_FRAMES &&
            poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN); i++) {
        uint8_t frame[BINDER_IPC_MAX_FRAME];
        uint8_t msg[BINDER_IPC_MAX_PAYLOAD];
        size_t len = 0;

        if (ipc_crypto_recv_msg(&binder_crypto_parent, binder_sock,
                    frame, sizeof(frame), msg, sizeof(msg), &len, NULL) <= 0)
            break;
        if (len >= 2 && msg[0] == BINDER_LOG_MARK)
            log_helper_message("binder", msg[1], msg + 2, len - 2);
    }

    errno = saved_errno;
}

static int
binder_send_request(const void *request, size_t len) {
    uint8_t frame[BINDER_IPC_MAX_FRAME];

    if (ipc_crypto_send_retry(&binder_crypto_parent, binder_sock, request, len,
                frame, sizeof(frame), -1) < 0) {
        binder_drain_log();
        return -1;
    }

    return 0;
}

/* In the binder, hands a message over to the main process */
static int
binder_forward_log(int priority, const char *text, size_t len) {
    uint8_t msg[BINDER_IPC_MAX_PAYLOAD];
    uint8_t frame[BINDER_IPC_MAX_FRAME];

    if (binder_child_sock < 0)
        return -1;
    if (len > sizeof(msg) - 2)
        len = sizeof(msg) - 2;
    msg[0] = BINDER_LOG_MARK;
    msg[1] = (uint8_t)priority;
    memcpy(msg + 2, text, len);

    return ipc_crypto_send_msg(&binder_crypto_child, binder_child_sock,
            msg, len + 2, frame, sizeof(frame), -1) < 0 ? -1 : 0;
}

int
binder_register_allowed_address(const struct sockaddr *addr, size_t addr_len) {
    if (addr == NULL || addr_len == 0)
        return -1;

    if (!binder_validate_sockaddr(addr, addr_len, 0))
        return -1;

    int rc = allowlist_add(&parent_allowed, &parent_allowed_count,
            &parent_allowed_capacity, addr, addr_len);
    if (rc <= 0)
        return rc;

    if (binder_send_register(addr, addr_len) == 0)
        return 0;

    /* A binder that is gone leaves the list to the one started next. One
     * that goes on without the address has to be told again: forget it, so
     * that the next reload does. */
    if (errno != EPIPE && errno != ECONNRESET)
        parent_allowed_count--;

    return -1;
}

static int
binder_spawn_child(void) {
    /* Initialize the IPC master key in the parent before fork, so that the
     * child inherits it */
    if (ipc_crypto_system_init() < 0) {
        err("failed to initialize IPC crypto");
        return -1;
    }

    /* Fresh per-instance key salt before fork so the parent and child derive
     * matching keys and a restarted binder never reuses the previous
     * instance's (key, nonce) stream. */
    if (ipc_crypto_prepare_channel(BINDER_IPC_CHANNEL_ID) < 0) {
        err("failed to prepare binder IPC channel salt");
        return -1;
    }

    int sockets[2];
    int socket_type = SOCK_STREAM;
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif

    if (socketpair(AF_UNIX, socket_type, 0, sockets) < 0) {
        err("socketpair: %s", strerror(errno));
        return -1;
    }

    if (set_cloexec(sockets[0]) < 0 || set_cloexec(sockets[1]) < 0) {
        err("failed to set close-on-exec on binder socket: %s", strerror(errno));
        close(sockets[0]);
        close(sockets[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid == -1) { /* error case */
        err("fork: %s", strerror(errno));
        close(sockets[0]);
        close(sockets[1]);
        return -1;
    } else if (pid == 0) { /* child */
        close(sockets[0]);
        /* Close the inherited descriptors first and only then detach the
         * parent's logging state, see the resolver child for why. */
        int child_fd = fd_child_setup(sockets[1]);
        int setup_errno = errno;
        logger_post_fork_child_disinherit();
        if (child_fd < 0) {
            err("binder child: failed to set up IPC socket: %s",
                    strerror(setup_errno));
            binder_child_exit(EXIT_FAILURE);
        }

        binder_main(child_fd);
        binder_child_exit(EXIT_SUCCESS);
    }

    close(sockets[1]);
    binder_sock = sockets[0];
    binder_pid = pid;
    binder_privileged = caps_bind_privileged();

    if (ipc_crypto_channel_init(&binder_crypto_parent, BINDER_IPC_CHANNEL_ID,
                IPC_CRYPTO_ROLE_PARENT) < 0) {
        err("Failed to initialize binder IPC crypto");
        binder_cleanup_child(1);
        return -1;
    }
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    if (binder_rights_limited)
        binder_parent_capsicum_limit_rights();
#endif

    return 0;
}

/*
 * After a receive that failed for the lack of an answer, or within one, drop
 * the channel: what arrives late would be taken for the answer to the next
 * request, and give a listener the socket of another. The next bind request
 * starts another binder. Returns 1 if it was dropped.
 */
static int
binder_drop_unanswered(void) {
    /* The answer was read, but there was no descriptor left for its socket,
     * or the binder is gone, and the caller starts another one */
    if (errno == EMFILE || errno == EPIPE || errno == ECONNRESET)
        return 0;

    if (errno == EAGAIN || errno == EWOULDBLOCK)
        err("binder did not answer within %d seconds", BINDER_REPLY_TIMEOUT);
    else
        err("binder answer cannot be read: %s; dropping the binder",
                strerror(errno));

    /* Closed here, as binder_cleanup_child() would read on */
    close(binder_sock);
    binder_sock = -1;
    binder_cleanup_child(0);
    return 1;
}

static void
binder_cleanup_child(int block) {
    if (binder_sock >= 0) {
        binder_drain_log();
        close(binder_sock);
        binder_sock = -1;
    }

    if (binder_pid > 0 && block) {
        /* It exits once it sees the socket closed */
        helper_wait_exit(binder_pid);
        binder_pid = -1;
    } else if (binder_pid > 0) {
        pid_t result;
        int status;
        do {
            result = waitpid(binder_pid, &status, WNOHANG);
        } while (result < 0 && errno == EINTR);

        if (result > 0)
            helper_report_status(binder_pid, status);
        if (result > 0 || (result < 0 && errno == ECHILD))
            binder_pid = -1;
    }

    if (binder_pid <= 0)
        ipc_crypto_state_clear(&binder_crypto_parent);
}

static int
binder_sync_allowlist_to_child(void) {
    for (size_t i = 0; i < parent_allowed_count; i++) {
        const struct binder_allowed_addr *entry = &parent_allowed[i];
        if (binder_send_register((struct sockaddr *)&entry->addr,
                    (size_t)entry->len) < 0) {
            return -1;
        }
    }

    return 0;
}

/* Unlike the other helpers it is only missed when it is needed. SIGTERM may
 * have gone to all processes, to stop sniproxy. */
void
binder_child_ended(pid_t pid, int status) {
    if (pid <= 0 || pid != binder_pid)
        return;

    /* Another process may be given its number */
    binder_pid = -1;

    if (!(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM))
        warn("The binder process ended%s", binder_privileged ?
                ": a reload may no longer be able to bind privileged ports" :
                "");
}

static int
binder_restart_child(void) {
    int was_privileged = binder_privileged;

    binder_cleanup_child(0);

    /* One still alive is discarded: killed outright and reaped by the
     * child watcher, rather than waited for in the main loop. A binder
     * that kept root cannot be signalled from here and exits on its own
     * once it sees the socket closed. */
    if (binder_pid > 0) {
        (void)kill(binder_pid, SIGKILL);
        binder_pid = -1;
        ipc_crypto_state_clear(&binder_crypto_parent);
    }

    if (binder_spawn_child() < 0)
        return -1;

    /* Forked from the main process after it dropped its privileges */
    if (was_privileged && !binder_privileged)
        warn("binder restarted without privileges: a reload can no longer "
                "bind privileged ports or unix sockets in root's "
                "directories");

    /* One that knows only part of the list would never learn the rest */
    if (binder_sync_allowlist_to_child() < 0) {
        binder_cleanup_child(0);
        return -1;
    }

    return 0;
}

/* On Linux a compromised binder may neither listen nor accept, and must not
 * have the main process do it on an address of the binder's choosing. A unix
 * socket is bound with a path relative to its directory, so only the family
 * counts. Elsewhere it could listen itself, and in a FreeBSD jail without a
 * network stack of its own the kernel binds to another address than asked
 * for. */
static int
binder_socket_matches(int fd, const struct sockaddr *addr, size_t addr_len) {
#ifdef __linux__
    struct sockaddr_storage bound;
    socklen_t len = sizeof(bound);

    memset(&bound, 0, sizeof(bound));
    if (getsockname(fd, (struct sockaddr *)&bound, &len) < 0)
        return 0;
    if (addr->sa_family == AF_UNIX)
        return bound.ss_family == AF_UNIX;

    return binder_sockaddr_equal((struct sockaddr *)&bound, len, addr,
            addr_len);
#else
    (void)fd;
    (void)addr;
    (void)addr_len;
    return 1;
#endif
}

int
bind_socket(const struct sockaddr *addr, size_t addr_len, int sock_type,
        int ipv6_v6only, int reuseport) {
    if (addr_len > BINDER_IPC_MAX_PAYLOAD - sizeof(struct binder_request))
        fatal("bind_socket: address length %zu exceeds buffer", addr_len);

    size_t request_len = sizeof(struct binder_request) + addr_len;
    union binder_request_buffer buffer;
    struct binder_request *request = &buffer.request;
    memset(request, 0, sizeof(*request));
    request->cmd = BINDER_CMD_BIND;
    request->reserved[0] = (sock_type == SOCK_DGRAM) ? 1 : 0;
    /* 0 leaves IPV6_V6ONLY at the system default, 1 sets it, 2 clears it */
    request->reserved[1] = ipv6_v6only < 0 ? 0 : ipv6_v6only ? 1 : 2;
    request->reserved[2] = reuseport ? 1 : 0;
    request->address_len = addr_len;
    memcpy(&request->address, addr, addr_len);

    for (int attempt = 0; attempt < 2; attempt++) {
        if (binder_pid <= 0 || binder_sock < 0) {
            if (binder_restart_child() < 0) {
                err("%s: Binder not started", __func__);
                return -1;
            }
        }

        if (binder_send_request(buffer.bytes, request_len) < 0) {
            /* EPROTO means a partial frame reached the child, leaving the
             * stream desynced; only a fresh channel recovers from that. */
            int send_errno = errno;
            if ((send_errno == EPIPE || send_errno == ECONNRESET ||
                        send_errno == EPROTO) && binder_restart_child() == 0)
                continue;
            err("binder request send failed: %s", strerror(send_errno));
            return -1;
        }

        uint8_t reply[BINDER_IPC_MAX_PAYLOAD];
        size_t reply_len = 0;
        int received_fd = -1;
        int rc = binder_recv_reply(reply, sizeof(reply), &reply_len,
                &received_fd);
        int recv_errno = errno;
        if (rc <= 0) {
            if (rc < 0 && binder_drop_unanswered())
                return -1;
            /* rc == 0 is end of stream: the binder child died before
             * replying. recvmsg() does not set errno in that case, so
             * it must not be consulted. */
            if ((rc == 0 || recv_errno == EPIPE || recv_errno == ECONNRESET) &&
                    binder_restart_child() == 0)
                continue;
            if (rc == 0)
                err("binder closed the IPC socket");
            else
                err("binder response recv failed: %s", strerror(recv_errno));
            return -1;
        }

        if (received_fd >= 0) {
            if (set_cloexec(received_fd) < 0) {
                err("failed to set close-on-exec on bound socket: %s",
                        strerror(errno));
                close(received_fd);
                return -1;
            }
            if (!binder_socket_matches(received_fd, addr, addr_len)) {
                err("binder answered with another socket than asked for");
                close(received_fd);
                return -1;
            }
            return received_fd;
        }

        if (reply_len > 0) {
            /* A compromised binder must not write lines of its own into
             * the error log */
            for (size_t i = 0; i < reply_len; i++)
                if (!isprint(reply[i]))
                    reply[i] = '?';
            err("binder returned: %.*s", (int)reply_len, (char *)reply);
        } else
            err("binder returned unknown error");
        return -1;
    }

    return -1;
}


void
stop_binder(void) {
    binder_cleanup_child(1);
    free(parent_allowed);
    parent_allowed = NULL;
    parent_allowed_count = 0;
    parent_allowed_capacity = 0;
}

void
binder_parent_capsicum_limit_rights(void) {
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    binder_rights_limited = 1;
    if (binder_sock < 0)
        return;
    if (capsicum_limit_ipc(binder_sock) < 0)
        warn("binder: cap_rights_limit failed: %s", strerror(errno));
#endif
}

static void
binder_main(int sockfd) {
    helper_install_crash_handler("binder child");
#ifdef __linux__
    (void)prctl(PR_SET_NAME, "sniproxy-binder", 0, 0, 0);
#endif
#ifdef HAVE_SETPROCTITLE
    setproctitle("sniproxy-binder");
#endif

    /* First, or what follows could tell syslog only why it failed */
    if (ipc_crypto_channel_init(&binder_crypto_child, BINDER_IPC_CHANNEL_ID,
            IPC_CRYPTO_ROLE_CHILD) < 0) {
        err("binder child: failed to initialize crypto context");
        binder_child_exit(EXIT_FAILURE);
    }
    ipc_crypto_forget_master();
    binder_child_sock = sockfd;
    logger_forward_to_parent(binder_forward_log);

    /* The binder keeps only the capabilities binding needs, whether it
     * was given them or started as root. On Linux root then becomes the
     * user sniproxy runs as; elsewhere it needs root to bind. */
    if (caps_limit_binder(binder_run_uid, binder_run_gid,
                binder_unix_listeners) < 0) {
        err("binder: dropping privileges failed: %s", strerror(errno));
        binder_child_exit(EXIT_FAILURE);
    }
    /* setuid() makes a process dumpable again */
    make_undumpable();

#ifdef __OpenBSD__
    /* id: as root it creates sockets for the user sniproxy runs as. A
     * binder restarted later is not root, and forked from a main process
     * that gave up id, which a promise cannot be added back to. */
    if (pledge(geteuid() == 0 ? "stdio unix inet sendfd id" :
                "stdio unix inet sendfd", NULL) == -1) {
        err("binder: pledge failed: %s", strerror(errno));
        binder_child_exit(EXIT_FAILURE);
    }
#endif

    /* Install seccomp filter after initialization. It lets the binder
     * read nothing, so the time zone its log lines need is loaded first. */
    if (seccomp_available()) {
        tzset();
        if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0) {
            err("binder: failed to install seccomp filter: %s", strerror(errno));
            binder_child_exit(EXIT_FAILURE);
        }
    }

    /* Capsicum is not used for the binder process because it must
     * call bind() on AF_UNIX paths, which requires VFS lookups
     * that are forbidden in capability mode. */

    for (;;) {
        union binder_request_buffer buffer;
        uint8_t frame[BINDER_IPC_MAX_FRAME];
        size_t len = 0;
        char error[128] = "";
        int fd = -1;
        int rc = ipc_crypto_recv_msg(&binder_crypto_child, sockfd, frame,
                sizeof(frame), buffer.bytes, BINDER_IPC_MAX_PAYLOAD, &len,
                NULL);
        /* Each request gets one answer, or the main process would take an
         * answer for that of another request. A request that was not read
         * to its end ends the channel. */
        if (rc == 0 || (rc < 0 && errno != EBADMSG))
            break;
        if (rc < 0)
            snprintf(error, sizeof(error), "recv(): %s", strerror(errno));
        else
            fd = binder_handle_request(&buffer.request, len, error,
                    sizeof(error));

        /* The answer is what went wrong, or a zero byte, which the socket
         * of a bind comes with */
        rc = ipc_crypto_send_retry(&binder_crypto_child, sockfd, error,
                error[0] != '\0' ? strlen(error) : 1, frame, sizeof(frame),
                fd);
        /* The main process would wait for the answer until its timeout */
        if (rc < 0) {
            err("binder child: failed to send an answer: %s",
                    strerror(errno));
            break;
        }
        if (fd >= 0)
            close(fd);
    }
}

/* Do what a request of the main process asks for. Returns the socket of a
 * bind, and -1 after a registration, or a failure which error then tells. */
static int
binder_handle_request(const struct binder_request *req, size_t len,
        char *error, size_t error_size) {
    if (len < sizeof(*req)) {
        snprintf(error, error_size, "Incomplete request");
        return -1;
    }

    /* Too short to tell its family, which is looked at below */
    if (req->address_len < offsetof(struct sockaddr, sa_data) ||
            req->address_len > len - sizeof(*req)) {
        snprintf(error, error_size, "Invalid address length: %zu",
                req->address_len);
        return -1;
    }

    if (req->cmd != BINDER_CMD_BIND && req->cmd != BINDER_CMD_REGISTER) {
        snprintf(error, error_size, "Unknown binder command");
        return -1;
    }

    if (!binder_validate_sockaddr(req->address, req->address_len,
            req->cmd == BINDER_CMD_BIND)) {
        snprintf(error, error_size, req->address->sa_family == AF_UNIX ?
                "Only unix sockets below /run or /var/run are permitted" :
                "Address family or format not permitted");
        return -1;
    }

    if (req->cmd == BINDER_CMD_REGISTER) {
        if (allowlist_add(&allowed_addrs, &allowed_count, &allowed_capacity,
                    req->address, req->address_len) < 0)
            snprintf(error, error_size, "Unable to add to the allowlist");
        return -1;
    }

    if (allowed_count == 0) {
        snprintf(error, error_size, "Binder allowlist empty; cannot bind");
        return -1;
    }

    if (!allowlist_contains(allowed_addrs, allowed_count,
                req->address, req->address_len)) {
        snprintf(error, error_size, "Requested bind address not in allowlist");
        return -1;
    }

    return binder_open_socket(req, error, error_size);
}

/* The socket a validated request asks for, bound, or -1 with the reason in
 * error */
static int
binder_open_socket(const struct binder_request *req, char *error,
        size_t error_size) {
    int on = 1;
    int type = req->reserved[0] ? SOCK_DGRAM : SOCK_STREAM;
    int flags = 0;
#ifdef SOCK_CLOEXEC
    flags = SOCK_CLOEXEC;
#endif
    const char *step = "socket()";
    int fd = socket_as_user(req->address[0].sa_family, type | flags,
            binder_run_uid);
    if (fd < 0)
        goto fail;

    step = "fcntl(FD_CLOEXEC)";
    if (set_cloexec(fd) < 0)
        goto fail;

    step = "setsockopt SO_REUSEADDR failed";
    if (listen_socket_reuseaddr(type) &&
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
        goto fail;

#ifdef IPV6_V6ONLY
    if (req->reserved[1] != 0 && req->address[0].sa_family == AF_INET6) {
        int v6only = req->reserved[1] == 1;

        step = "setsockopt IPV6_V6ONLY failed";
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY,
                &v6only, sizeof(v6only)) < 0)
            goto fail;
    }
#endif

    /* SO_REUSEPORT must be set before bind() on every socket that
     * shares the port; setting it on the returned socket afterwards
     * would not allow further binds to the same address. */
    if (req->reserved[2]) {
#ifdef SO_REUSEPORT
        step = "setsockopt SO_REUSEPORT failed";
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) < 0)
            goto fail;
#else
        snprintf(error, error_size,
                "SO_REUSEPORT not supported on this platform");
        close(fd);
        return -1;
#endif
    }

    /* Like the main process, create a unix socket node that anyone
     * may connect to, whatever umask the daemon runs with. */
    mode_t old_umask = umask(0111);
    int bound;
#ifndef __OpenBSD__
    if (req->address[0].sa_family == AF_UNIX)
        bound = binder_bind_unix(fd,
                (const struct sockaddr_un *)req->address);
    else
#endif
        bound = bind(fd, req->address, req->address_len);
    int bind_errno = errno;
    umask(old_umask);
    errno = bind_errno;
    step = "bind()";
    if (bound == -2) {
        snprintf(error, error_size, "bind(): the socket is in no "
                "directory below /run or /var/run that can be used");
        close(fd);
        return -1;
    }
    if (bound < 0)
        goto fail;

    return fd;

fail:
    snprintf(error, error_size, "%s: %s", step, strerror(errno));
    if (fd >= 0)
        close(fd);
    return -1;
}

#ifndef __OpenBSD__
/* Whether dir, as given by getcwd(), is root or lies below it. root is
 * resolved first, since /var/run is a symlink on Linux and macOS. */
static int
binder_dir_within(const char *dir, const char *root) {
    char resolved[PATH_MAX];

    if (realpath(root, resolved) == NULL)
        return 0;

    size_t len = strlen(resolved);
    return strncmp(dir, resolved, len) == 0 &&
            (dir[len] == '\0' || dir[len] == '/');
}

/* Bind a unix socket in the directory its path really leads to. The path
 * was only checked by name in binder_validate_sockaddr(), and a symlink
 * among its directories could lead out of /run, so open the directory,
 * check where it is and bind the last component relative to it: the
 * directory cannot be swapped once it is open. OpenBSD needs none of
 * this, as unveil(2) confines the binder to the real paths already.
 * Returns what bind() does, or -2 when the directory cannot be used,
 * whatever the reason: the binder looks with more rights than the user
 * the main process runs as, and the reason would tell that process what
 * exists where it may not look, through a symbolic link anywhere. */
static int
binder_bind_unix(int fd, const struct sockaddr_un *sun) {
    const char *slash = strrchr(sun->sun_path, '/');
    struct sockaddr_un local;
    char dir[sizeof(sun->sun_path)];
    char cwd[PATH_MAX];
    int result = -1;

    if (slash == NULL || slash[1] == '\0') {
        errno = EINVAL;
        return -1;
    }

    size_t dir_len = slash == sun->sun_path ? 1 :
            (size_t)(slash - sun->sun_path);
    memcpy(dir, sun->sun_path, dir_len);
    dir[dir_len] = '\0';

    memset(&local, 0, sizeof(local));
    local.sun_family = AF_UNIX;
    size_t name_len = strlcpy(local.sun_path, slash + 1,
            sizeof(local.sun_path));

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0)
        return -2;

    result = -2;
    if (fchdir(dirfd) == 0) {
        if (getcwd(cwd, sizeof(cwd)) != NULL &&
                (binder_dir_within(cwd, "/run") ||
                 binder_dir_within(cwd, "/var/run")))
            result = bind(fd, (struct sockaddr *)&local,
                    (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                        name_len + 1));

        /* Every path the binder is given is absolute, so where it
         * returns to does not matter. */
        int saved_errno = errno;
        if (chdir("/") < 0)
            warn("binder: chdir(\"/\"): %s", strerror(errno));
        errno = saved_errno;
    }

    int saved_errno = errno;
    close(dirfd);
    errno = saved_errno;
    return result;
}
#endif

static int
binder_validate_sockaddr(const struct sockaddr *addr, size_t addr_len,
        int bind_check) {
    if (addr == NULL || addr_len < offsetof(struct sockaddr, sa_data) ||
            addr_len > sizeof(struct sockaddr_storage))
        return 0;

    switch (addr->sa_family) {
        case AF_INET:
        case AF_INET6: {
            if (addr_len < (addr->sa_family == AF_INET ?
                        sizeof(struct sockaddr_in) :
                        sizeof(struct sockaddr_in6)))
                return 0;
            /* Root may bind a multicast group on the port of another
             * user's socket, which the kernel refuses to anyone else */
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            memcpy(&ss, addr, addr_len);
            return !bind_check || !sockaddr_is_multicast(&ss);
        }
        case AF_UNIX: {
            if (addr_len < offsetof(struct sockaddr_un, sun_path) + 2)
                return 0;
            const struct sockaddr_un *sun = (const struct sockaddr_un *)addr;
            size_t max_len = addr_len - offsetof(struct sockaddr_un, sun_path);
            size_t path_len = strnlen(sun->sun_path, max_len);
            if (path_len == 0 || path_len >= max_len)
                return 0;
            /* The address may be longer than a sockaddr_un, but the path
             * must fit in sun_path with its NUL, like any path bind()
             * accepts; binder_bind_unix() copies it into buffers of that
             * size. */
            if (path_len >= sizeof(sun->sun_path))
                return 0;
            /* Reject abstract sockets and relative paths. */
            if (sun->sun_path[0] != '/')
                return 0;
            if (!bind_check)
                return 1;
            /* Confine binder-created unix sockets to the conventional
             * runtime directories. A unix listener whose directory is
             * root-owned is the only case that reaches the privileged binder
             * (the unprivileged main binds user-writable directories
             * directly), so this does not affect normal use but stops a
             * compromised main from driving the binder to create a
             * socket node at an arbitrary, sensitive path. The confinement
             * applies only when actually binding so that allowlist
             * registration of user-bindable listener paths cannot fail.
             * No ".." component may escape the prefix. */
            return binder_unix_path_allowed(sun->sun_path);
        }
        default:
            return 0;
    }
}

/* Whether the binder may create a unix socket at path: below /run or
 * /var/run, with no ".." component */
int
binder_unix_path_allowed(const char *path) {
    for (const char *p = path; (p = strstr(p, "/..")) != NULL; p += 3)
        if (p[3] == '/' || p[3] == '\0')
            return 0;

    return strncmp(path, "/run/", 5) == 0 || strncmp(path, "/var/run/", 9) == 0;
}

static int
binder_sockaddr_equal(const struct sockaddr *a, size_t alen,
        const struct sockaddr *b, size_t blen) {
    if (a == NULL || b == NULL || a->sa_family != b->sa_family)
        return 0;

    switch (a->sa_family) {
        case AF_INET: {
            if (alen < sizeof(struct sockaddr_in) || blen < sizeof(struct sockaddr_in))
                return 0;
            const struct sockaddr_in *a4 = (const struct sockaddr_in *)a;
            const struct sockaddr_in *b4 = (const struct sockaddr_in *)b;
            return a4->sin_port == b4->sin_port &&
                memcmp(&a4->sin_addr, &b4->sin_addr, sizeof(a4->sin_addr)) == 0;
        }
        case AF_INET6: {
            if (alen < sizeof(struct sockaddr_in6) || blen < sizeof(struct sockaddr_in6))
                return 0;
            const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
            const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
            return a6->sin6_port == b6->sin6_port &&
                a6->sin6_flowinfo == b6->sin6_flowinfo &&
                a6->sin6_scope_id == b6->sin6_scope_id &&
                memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(a6->sin6_addr)) == 0;
        }
        case AF_UNIX: {
            if (alen < offsetof(struct sockaddr_un, sun_path) + 1 ||
                    blen < offsetof(struct sockaddr_un, sun_path) + 1)
                return 0;
            const struct sockaddr_un *au = (const struct sockaddr_un *)a;
            const struct sockaddr_un *bu = (const struct sockaddr_un *)b;
            size_t a_max = alen - offsetof(struct sockaddr_un, sun_path);
            size_t b_max = blen - offsetof(struct sockaddr_un, sun_path);
            size_t a_len = strnlen(au->sun_path, a_max);
            size_t b_len = strnlen(bu->sun_path, b_max);
            if (a_len == 0 || b_len == 0 || a_len >= a_max || b_len >= b_max)
                return 0;
            return a_len == b_len && memcmp(au->sun_path, bu->sun_path, a_len) == 0;
        }
        default:
            return 0;
    }
}
