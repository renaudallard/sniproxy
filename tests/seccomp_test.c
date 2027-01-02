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
#if defined(__linux__) && defined(HAVE_SECCOMP)

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/netlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <seccomp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../src/seccomp_filter.h"

/* Where socket calls can also go through socketcall(2), as on i386,
 * s390x and ppc64le, libseccomp gives them numbers of its own and the
 * filters cannot see the arguments of a call made that way, so the
 * checks of those arguments are skipped there */
static int socket_multiplexed;

static int
test_allowed_operations(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        perror("socketpair");
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(sv[0]);
        close(sv[1]);
        return 1;
    } else if (pid == 0) {
        close(sv[0]);
        if (write(sv[1], "x", 1) != 1)
            _exit(1);
        _exit(0);
    }

    close(sv[1]);
    char buf;
    if (read(sv[0], &buf, 1) != 1) {
        perror("read");
        close(sv[0]);
        return 1;
    }
    close(sv[0]);

    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return 1;

#ifdef SYS_memfd_create
    /* As PCRE2 JIT uses when built with --enable-jit-sealloc */
    int fd = (int)syscall(SYS_memfd_create, "test", 1U);
    if (fd >= 0) {
        if (ftruncate(fd, 4096) < 0) {
            perror("ftruncate");
            return 1;
        }
        close(fd);
    }
#endif

    return 0;
}

static int
test_blocked_ptrace(void) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    } else if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        _exit(0);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        return (sig == SIGSYS || sig == SIGKILL) ? 0 : 1;
    }

    /* Returning normally would mean the disallowed syscall was not blocked */
    return 1;
}

/* Run fn in a child and check that the filter kills it */
static int
expect_killed(void (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    } else if (pid == 0) {
        fn();
        _exit(0);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    return WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS ? 0 : 1;
}

static void
clone_new_user(void) {
#if defined(__s390__) || defined(__s390x__)
    /* The stack comes first there */
    pid_t pid = (pid_t)syscall(SYS_clone, 0, CLONE_NEWUSER | SIGCHLD, 0, 0, 0);
#else
    pid_t pid = (pid_t)syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
#endif
    if (pid == 0)
        _exit(0);
}

static void
inet_sctp(void) {
    (void)socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
}

/* A netlink protocol other than NETLINK_ROUTE, here that of nf_tables */
static void
netlink_netfilter(void) {
    (void)socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
}

#ifdef TIOCLINUX
static void
ioctl_tiolinux(void) {
    char arg = 0;
    (void)ioctl(STDIN_FILENO, TIOCLINUX, &arg);
}
#endif

static void
ioctl_tiocsti(void) {
    char c = 0;
    (void)ioctl(STDIN_FILENO, TIOCSTI, &c);
}

/* The resolver child connects its sockets but never binds, listens or
 * accepts */
static void
resolver_bind(void) {
    struct sockaddr_in sin;

    if (seccomp_install_filter(SECCOMP_PROCESS_RESOLVER) < 0)
        _exit(1);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        _exit(1);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    (void)bind(fd, (struct sockaddr *)&sin, sizeof(sin));
}

static void
resolver_listen(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_RESOLVER) < 0)
        _exit(1);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        _exit(1);
    (void)listen(fd, 1);
}

static void
resolver_netlink_netfilter(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_RESOLVER) < 0)
        _exit(1);
    netlink_netfilter();
}

/* No process changes the times of a file */
static void
main_utimensat(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_MAIN) < 0)
        _exit(1);
    (void)syscall(SYS_utimensat, AT_FDCWD, ".", NULL, 0);
}

/* Once root handed the log files over as write-only files, the main
 * process and the logger may not give themselves the read permission back
 * with fchmod(); without the handover, as started by the user, any mode goes */
static int
fchmod_modes(enum seccomp_process_type type, int write_only) {
    char name[] = "seccomp_fchmod_XXXXXX";
    int fd = mkstemp(name);

    if (fd < 0) {
        perror("mkstemp");
        return 1;
    }
    unlink(name);
    seccomp_set_write_only_files(write_only);
    if (seccomp_install_filter(type) < 0)
        return 1;

    if (fchmod(fd, S_IWUSR) != 0)
        return 1;
    errno = 0;
    if (write_only)
        return fchmod(fd, S_IRUSR | S_IWUSR) == -1 && errno == EPERM &&
            fchmod(fd, S_IRUSR) == -1 && errno == EPERM &&
            fchmod(fd, S_IWUSR | S_IRGRP) == 0 ? 0 : 1;
    return fchmod(fd, S_IRUSR | S_IWUSR) == 0 ? 0 : 1;
}

static int
test_fchmod_modes(void) {
    for (int type = 0; type < 2; type++) {
        for (int write_only = 0; write_only < 2; write_only++) {
            pid_t pid = fork();
            if (pid < 0) {
                perror("fork");
                return 1;
            } else if (pid == 0) {
                _exit(fchmod_modes(type == 0 ? SECCOMP_PROCESS_MAIN :
                            SECCOMP_PROCESS_LOGGER, write_only));
            }

            int status;
            if (waitpid(pid, &status, 0) < 0) {
                perror("waitpid");
                return 1;
            }
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                fprintf(stderr, "fchmod modes: %s filter, write_only %d\n",
                        type == 0 ? "main" : "logger", write_only);
                return 1;
            }
        }
    }
    return 0;
}

/* A NETLINK_ROUTE socket, which libc may open, fails as on a kernel
 * without netlink rather than killing the process */
static int
netlink_route_refused(void) {
    errno = 0;
    return socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) != -1 ||
        errno != EAFNOSUPPORT;
}

/* realpath() resolves a path whose directory is followed by "." or
 * "..", as a config file named that way is on reload */
static int
test_realpath_dot(void) {
    char buf[PATH_MAX];

    return realpath("/etc/.", buf) != NULL &&
            realpath("/etc/../etc/", buf) != NULL ? 0 : 1;
}

/* The socket options of the main filter that CAP_NET_RAW would allow,
 * a firewall mark and a priority, fail */
static int
main_options_refused(int fd) {
    int on = 1;

    errno = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &on, sizeof(on)) != -1 ||
            errno != EPERM)
        return 1;
    errno = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &on, sizeof(on)) != -1 ||
            errno != EPERM)
        return 1;
#if ULONG_MAX > 0xffffffffUL
    /* The kernel reads only the low 32 bits of the level and option */
    errno = 0;
    if (syscall(SYS_setsockopt, fd, (long)SOL_SOCKET | (1L << 32),
                (long)SO_PRIORITY, &on, (long)sizeof(on)) != -1 ||
            errno != EPERM)
        return 1;
    errno = 0;
    if (syscall(SYS_setsockopt, fd, (long)SOL_SOCKET,
                (long)SO_PRIORITY | (1L << 32), &on, (long)sizeof(on)) != -1 ||
            errno != EPERM)
        return 1;
#endif

    return 0;
}

/* Under the main filter: no process in new namespaces, no netlink
 * socket, no TIOCSTI or TIOCLINUX; clone3() fails with ENOSYS,
 * so that libc falls back to clone(), and other requests near the
 * refused ones still reach the kernel. */
static int
test_process_and_socket_limits(void) {
    if (expect_killed(clone_new_user) != 0)
        return 1;
    if (!socket_multiplexed && expect_killed(inet_sctp) != 0)
        return 1;
#ifdef TIOCLINUX
    if (expect_killed(ioctl_tiolinux) != 0)
        return 1;
#endif
    if (expect_killed(ioctl_tiocsti) != 0)
        return 1;

#ifdef SYS_clone3
    errno = 0;
    if (syscall(SYS_clone3, NULL, 0) != -1 || errno != ENOSYS)
        return 1;
#endif

    if (!socket_multiplexed && (netlink_route_refused() != 0 ||
            expect_killed(netlink_netfilter) != 0))
        return 1;

    /* Socket options are set as before, but for a firewall mark or a
     * priority, which CAP_NET_RAW would allow */
    int probe = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int on = 1;
    if (probe < 0 ||
            setsockopt(probe, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0)
        return 1;
    if (!socket_multiplexed && main_options_refused(probe) != 0)
        return 1;
    close(probe);

    static const int protocols[][2] = {
        { SOCK_STREAM, 0 }, { SOCK_STREAM, IPPROTO_TCP },
        { SOCK_DGRAM, 0 }, { SOCK_DGRAM, IPPROTO_UDP },
    };
    for (size_t i = 0; i < sizeof(protocols) / sizeof(protocols[0]); i++) {
        int s = socket(AF_INET, protocols[i][0] | SOCK_CLOEXEC,
                protocols[i][1]);
        if (s < 0)
            return 1;
        close(s);
    }

    int fds[2];
    if (pipe(fds) < 0)
        return 1;
    static const unsigned long near[] = { TIOCGWINSZ, TIOCSWINSZ, FIONREAD };
    for (size_t i = 0; i < sizeof(near) / sizeof(near[0]); i++) {
        struct winsize ws = { 0 };
        (void)ioctl(fds[0], near[i], &ws);
    }
    close(fds[0]);
    close(fds[1]);

    return 0;
}

/* Under the resolver filter: the socket options c-ares sets, but not
 * those that would let a socket share the port of a reuseport listener */
static int
test_resolver_socket_options(void) {
    int on = 1;
    int udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

    if (udp < 0 || tcp < 0 ||
            (!socket_multiplexed && netlink_route_refused() != 0))
        return 1;
    if (setsockopt(udp, SOL_SOCKET, SO_RCVBUF, &on, sizeof(on)) != 0 ||
            setsockopt(udp, SOL_SOCKET, SO_SNDBUF, &on, sizeof(on)) != 0 ||
            setsockopt(tcp, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) != 0)
        return 1;
    if (!socket_multiplexed) {
        errno = 0;
        if (setsockopt(udp, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) != -1 ||
                errno != EPERM)
            return 1;
        errno = 0;
        if (setsockopt(udp, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != -1 ||
                errno != EPERM)
            return 1;
    }
    close(udp);
    close(tcp);

    return 0;
}

/* Under the binder filter: directories open, files, unix datagram sockets,
 * connect and closing descriptor 0 fail, and only the sends it makes
 * itself go through */
static int
test_binder_files(void) {
    int dir = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        return 1;
    close(dir);

    errno = 0;
    if (open("/etc/passwd", O_RDONLY | O_CLOEXEC) != -1 || errno != EPERM)
        return 1;

    if (!socket_multiplexed) {
        errno = 0;
        if (socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0) != -1 ||
                errno != EPERM)
            return 1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sun;
    if (fd < 0)
        return 1;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "/nonexistent/socket");
    errno = 0;
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != -1 ||
            errno != EPERM)
        return 1;
    close(fd);

    /* It keeps the descriptor flags, send() and sendto() without an
     * address, and sendmsg() on descriptor 0 */
    int udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (udp < 0 || fcntl(udp, F_GETFD) < 0)
        return 1;
    errno = 0;
    if (send(udp, "x", 1, 0) != -1 || errno != EDESTADDRREQ)
        return 1;
    errno = 0;
    if (sendto(udp, "x", 1, 0, NULL, 0) != -1 || errno != EDESTADDRREQ)
        return 1;
    close(udp);

    int on = 1;
    int tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (tcp < 0 ||
            setsockopt(tcp, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
            setsockopt(tcp, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) != 0)
        return 1;
    close(tcp);
    /* It fails, but is let through, whether there is IPv6 here or not */
    (void)setsockopt(-1, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    /* Descriptor 0, its IPC socket, stays */
    errno = 0;
    if (close(0) != -1 || errno != EPERM)
        return 1;

    /* It reads what a path leads to, which its log lines and realpath()
     * need: readlink() reaches the kernel, which finds no symbolic link
     * there */
    struct stat st;
    char target[256];
    errno = 0;
    if (stat(".", &st) != 0 ||
            readlink(".", target, sizeof(target)) != -1 || errno != EINVAL)
        return 1;

    return 0;
}

/* The binder sends and receives with sendmsg() and recvmsg() on
 * descriptor 0, here an unconnected socket put there before its filter */
static int
test_binder_sendmsg(void) {
    pid_t pid = fork();

    if (pid < 0)
        return 1;
    if (pid == 0) {
        struct msghdr msg;
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

        if (fd < 0 || (fd != 0 && dup2(fd, 0) < 0) ||
                seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
            _exit(1);
        memset(&msg, 0, sizeof(msg));
        errno = 0;
        if (sendmsg(0, &msg, 0) != -1 || errno != EDESTADDRREQ)
            _exit(1);
        /* and receives there */
        errno = 0;
        _exit(recvmsg(0, &msg, MSG_DONTWAIT) == -1 && errno == EAGAIN ? 0 : 1);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0)
        return 1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

/* The binder moves no descriptor and names no destination */
static void
binder_dup(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    if (dup(1) >= 0)
        _exit(0);
}

static void
binder_dupfd(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)fcntl(1, F_DUPFD_CLOEXEC, 10);
}

/* The main process shares the status flags of its listening sockets */
static void
binder_setfl(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)fcntl(1, F_SETFL, 0);
}

static void
binder_fionbio(void) {
    int off = 0;

    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)ioctl(1, FIONBIO, &off);
}

static void
binder_sendto_address(void) {
    struct sockaddr_in sin;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

    if (fd < 0 || seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(9);
    (void)sendto(fd, "x", 1, 0, (struct sockaddr *)&sin, sizeof(sin));
}

static void
binder_recvmsg_other(void) {
    struct msghdr msg;
    int fd = fcntl(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0),
            F_DUPFD_CLOEXEC, 3);

    if (fd < 0 || seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    memset(&msg, 0, sizeof(msg));
    (void)recvmsg(fd, &msg, MSG_DONTWAIT);
}

static void
binder_sendmsg_other(void) {
    struct msghdr msg;
    /* Above descriptor 0, which may be closed in this test */
    int fd = fcntl(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0),
            F_DUPFD_CLOEXEC, 3);

    if (fd < 0 || seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    memset(&msg, 0, sizeof(msg));
    (void)sendmsg(fd, &msg, 0);
}

/* The binder asks nothing else about a path */
static void
binder_access(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)access("/", F_OK);
}

static void
binder_statfs(void) {
    struct statfs sfs;

    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)statfs("/", &sfs);
}

/* What it set on a socket it handed over would hold up the main process */
static void
binder_linger(void) {
    struct linger linger = { .l_onoff = 1, .l_linger = 60 };

    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)setsockopt(-1, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
}

static void
binder_recverr(void) {
    int on = 1;

    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)setsockopt(-1, IPPROTO_IP, IP_RECVERR, &on, sizeof(on));
}

/* The binder lists no directory */
static void
binder_getdents(void) {
    char buf[256];

    if (seccomp_install_filter(SECCOMP_PROCESS_BINDER) < 0)
        _exit(1);
    (void)syscall(SYS_getdents64, 0, buf, sizeof(buf));
}

struct thread_sync_state {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int ready;
    int go;
};

static void *
ptrace_thread(void *arg) {
    struct thread_sync_state *state = arg;

    pthread_mutex_lock(&state->lock);
    state->ready = 1;
    pthread_cond_signal(&state->cond);
    while (!state->go)
        pthread_cond_wait(&state->cond, &state->lock);
    pthread_mutex_unlock(&state->lock);

    ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    return (void *)0;
}

static int
test_tsync_applies_to_threads(void) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    } else if (pid == 0) {
        struct thread_sync_state state = {
            .lock = PTHREAD_MUTEX_INITIALIZER,
            .cond = PTHREAD_COND_INITIALIZER,
            .ready = 0,
            .go = 0,
        };

        pthread_t tid;
        if (pthread_create(&tid, NULL, ptrace_thread, &state) != 0)
            _exit(1);

        pthread_mutex_lock(&state.lock);
        while (!state.ready)
            pthread_cond_wait(&state.cond, &state.lock);
        pthread_mutex_unlock(&state.lock);

        if (seccomp_install_filter(SECCOMP_PROCESS_MAIN) < 0)
            _exit(1);

        pthread_mutex_lock(&state.lock);
        state.go = 1;
        pthread_cond_signal(&state.cond);
        pthread_mutex_unlock(&state.lock);

        pthread_join(tid, NULL);
        _exit(0);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        return (sig == SIGSYS || sig == SIGKILL) ? 0 : 1;
    }

    /* If the child returned normally, seccomp did not apply to pre-existing threads */
    return 1;
}

/* A child forked at runtime to replace a dead helper process inherits the
 * main filter and must still be able to install its own filter. */
static int
test_forked_child_can_install_filter(void) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    } else if (pid == 0) {
        if (seccomp_install_filter(SECCOMP_PROCESS_MAIN) < 0)
            _exit(1);

        pid_t child = fork();
        if (child < 0)
            _exit(1);
        if (child == 0) {
            if (seccomp_install_filter(SECCOMP_PROCESS_RESOLVER) < 0)
                _exit(1);
            _exit(0);
        }

        int status;
        if (waitpid(child, &status, 0) < 0)
            _exit(1);
        _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 1);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return 1;

    return 0;
}

static const enum seccomp_process_type helper_types[] = {
    SECCOMP_PROCESS_LOGGER, SECCOMP_PROCESS_RESOLVER, SECCOMP_PROCESS_BINDER,
};
static enum seccomp_process_type helper_type;
static int signal_way;

/* The ways to have the kernel send the main process a signal */
static void
helper_signal_main(void) {
    int on = 1;
    int pid = (int)getppid();

    if (seccomp_install_filter(helper_type) < 0)
        _exit(1);
    switch (signal_way) {
        case 0:
            (void)fcntl(STDERR_FILENO, F_SETOWN, pid);
            break;
        case 1:
            (void)fcntl(STDERR_FILENO, F_SETSIG, SIGKILL);
            break;
        case 2:
            (void)fcntl(STDERR_FILENO, F_SETFL, O_NONBLOCK | O_ASYNC);
            break;
        case 3:
            (void)ioctl(STDERR_FILENO, FIOSETOWN, &pid);
            break;
        case 4:
            (void)ioctl(STDERR_FILENO, FIOASYNC, &on);
            break;
    }
}

/* Only the main process and the resolver have an event loop */
static void
helper_epoll(void) {
    if (seccomp_install_filter(helper_type) < 0)
        _exit(1);
    (void)epoll_create1(0);
}

static void
helper_pipe(void) {
    int fds[2];

    if (seccomp_install_filter(helper_type) < 0)
        _exit(1);
    if (pipe(fds) < 0)
        _exit(1);
}

/* The event loop waits with epoll alone: no process may make an eventfd
 * or a timerfd */
static void
main_eventfd(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_MAIN) < 0)
        _exit(1);
    (void)syscall(SYS_eventfd2, 0, 0);
}

static void
resolver_timerfd(void) {
    if (seccomp_install_filter(SECCOMP_PROCESS_RESOLVER) < 0)
        _exit(1);
    (void)syscall(SYS_timerfd_create, 1, 0);
}

static void
logger_getdents(void) {
    char entries[4096];
    int fd = open(".", O_RDONLY | O_DIRECTORY);

    if (seccomp_install_filter(SECCOMP_PROCESS_LOGGER) < 0)
        _exit(1);
    (void)syscall(SYS_getdents64, fd, entries, sizeof(entries));
}

/* What libraries do with a descriptor */
static int
test_helper_descriptors(void) {
    int fd = open(".", O_RDONLY | O_DIRECTORY);
    int flags = fcntl(fd, F_GETFL);
    int available;

    if (fd < 0 || flags < 0 || fcntl(fd, F_GETFD) < 0 ||
            fcntl(fd, F_SETFD, FD_CLOEXEC) != 0)
        return 1;
    (void)isatty(fd);
    (void)ioctl(fd, FIONREAD, &available);
    if (helper_type != SECCOMP_PROCESS_BINDER &&
            (fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
            fcntl(fd, F_DUPFD_CLOEXEC, 3) < 0))
        return 1;
    if (helper_type == SECCOMP_PROCESS_RESOLVER) {
        char name[IF_NAMESIZE];
        unsigned int lo = if_nametoindex("lo");
        if (lo != 0 && if_indextoname(lo, name) == NULL)
            return 1;
    }

    return 0;
}

static int
run_child_with_seccomp(enum seccomp_process_type type, int (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    } else if (pid == 0) {
        if (seccomp_install_filter(type) < 0)
            _exit(1);
        _exit(fn());
    }

    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (!WIFEXITED(status))
        return 1;

    return WEXITSTATUS(status);
}

int
main(void) {
    unsetenv("SNIPROXY_DISABLE_SECCOMP");

    if (!seccomp_available())
        return 77;

    socket_multiplexed = seccomp_syscall_resolve_name("socket") < 0;
    if (socket_multiplexed)
        printf("seccomp_test: socket calls can go through socketcall(2) "
                "here, so the checks of their arguments are skipped\n");

    if (run_child_with_seccomp(SECCOMP_PROCESS_MAIN,
                test_allowed_operations) != 0)
        return 1;

    if (run_child_with_seccomp(SECCOMP_PROCESS_MAIN, test_blocked_ptrace) != 0)
        return 1;

    if (run_child_with_seccomp(SECCOMP_PROCESS_MAIN,
                test_process_and_socket_limits) != 0)
        return 1;

    if (run_child_with_seccomp(SECCOMP_PROCESS_RESOLVER,
                test_resolver_socket_options) != 0)
        return 1;

    if (run_child_with_seccomp(SECCOMP_PROCESS_MAIN, test_realpath_dot) != 0 ||
            run_child_with_seccomp(SECCOMP_PROCESS_LOGGER,
                test_realpath_dot) != 0 ||
            run_child_with_seccomp(SECCOMP_PROCESS_RESOLVER,
                test_realpath_dot) != 0)
        return 1;

    if (run_child_with_seccomp(SECCOMP_PROCESS_BINDER, test_binder_files) != 0)
        return 1;

    if (test_binder_sendmsg() != 0)
        return 1;

    if (test_tsync_applies_to_threads() != 0)
        return 1;

    if (test_forked_child_can_install_filter() != 0)
        return 1;

    if (test_fchmod_modes() != 0)
        return 1;

    for (size_t i = 0; i < sizeof(helper_types) / sizeof(helper_types[0]);
            i++) {
        helper_type = helper_types[i];
        if (run_child_with_seccomp(helper_type, test_helper_descriptors) != 0)
            return 1;
        for (signal_way = 0; signal_way < 5; signal_way++)
            if (expect_killed(helper_signal_main) != 0) {
                fprintf(stderr, "signal way %d of helper %zu not refused\n",
                        signal_way, i);
                return 1;
            }
        if (helper_type != SECCOMP_PROCESS_RESOLVER &&
                (expect_killed(helper_epoll) != 0 ||
                expect_killed(helper_pipe) != 0)) {
            fprintf(stderr, "event loop of helper %zu not refused\n", i);
            return 1;
        }
    }

    if (expect_killed(resolver_bind) != 0 ||
            expect_killed(resolver_listen) != 0 ||
            expect_killed(main_utimensat) != 0 ||
            expect_killed(main_eventfd) != 0 ||
            expect_killed(resolver_timerfd) != 0 ||
            expect_killed(binder_getdents) != 0 ||
            expect_killed(logger_getdents) != 0 ||
            expect_killed(binder_access) != 0 ||
            expect_killed(binder_statfs) != 0 ||
            expect_killed(binder_dup) != 0 ||
            expect_killed(binder_dupfd) != 0 ||
            expect_killed(binder_setfl) != 0 ||
            expect_killed(binder_fionbio) != 0)
        return 1;

    if (!socket_multiplexed &&
            (expect_killed(resolver_netlink_netfilter) != 0 ||
            expect_killed(binder_linger) != 0 ||
            expect_killed(binder_recverr) != 0 ||
            expect_killed(binder_sendto_address) != 0 ||
            expect_killed(binder_sendmsg_other) != 0 ||
            expect_killed(binder_recvmsg_other) != 0))
        return 1;

    return 0;
}

#else /* !(defined(__linux__) && defined(HAVE_SECCOMP)) */

#include <stdio.h>

int
main(void) {
    printf("seccomp_test skipped: requires Linux with libseccomp\n");
    return 77; /* Automake skip */
}

#endif /* defined(__linux__) && defined(HAVE_SECCOMP) */
