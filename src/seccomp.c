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
#include <unistd.h>
#include "seccomp_filter.h"

#if defined(__linux__) && defined(HAVE_SECCOMP)

#include <errno.h>
#include <fcntl.h>
#include <linux/net.h>
#include <linux/netlink.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <sched.h>
#include <seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include "util.h"

/* The macros of libseccomp leave fields out, which clang warns of */
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"

/* The lists name each call in all its forms: 32-bit ABIs such as i386 and
 * ARM have their own for some of them (mmap2, fcntl64, getuid32, _llseek,
 * the *_time64 calls). allow_syscall() skips the names the architecture
 * does not have, and a 32-bit libc calls the other forms, so a list with
 * only the 64-bit names kills every process on those systems. */
static const char *const common_syscalls[] = {
    "write", "writev", "pwrite64", "pwritev",
    "lseek", "_llseek", "fstat", "fstat64",
    "brk", "madvise", "mmap", "mmap2", "mprotect", "mremap", "munmap",
    "clock_gettime", "clock_gettime64", "clock_getres",
    "clock_getres_time64", "clock_nanosleep", "clock_nanosleep_time64",
    "gettimeofday", "nanosleep", "time",
    "getpid", "getppid", "gettid", "getrusage",
    "getuid", "getuid32", "geteuid", "geteuid32", "getgid", "getgid32",
    "getegid", "getegid32", "getgroups", "getgroups32", "getcwd",
    "uname", "sysinfo",
    "futex", "futex_time64", "set_robust_list", "set_tid_address",
    "sched_yield", "sched_getaffinity", "sched_getparam",
    "restart_syscall", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
    "sigreturn", "sigaltstack", "rt_sigtimedwait",
    "rt_sigtimedwait_time64",
    "prctl", "getrlimit", "ugetrlimit", "setrlimit",
    "getrandom",
    "umask",
    "exit", "exit_group",
    NULL,
};

/* Opening files, in any mode: the main process and the logger write
 * files. The resolver only reads them, see allow_open_read(), and the
 * binder opens directories only, see allow_binder_files(). */
static const char *const open_syscalls[] = {
    "open", "openat", "openat2",
    NULL,
};

/* Reading what a path leads to: the stat calls, which libc makes on the
 * time zone file when it logs, and readlink, which realpath() uses */
static const char *const path_read_syscalls[] = {
    "stat", "stat64", "lstat", "lstat64", "newfstatat", "fstatat64",
    "statx",
    "readlink", "readlinkat",
    NULL,
};

/* What every process but the binder may also ask about a path: with
 * CAP_DAC_OVERRIDE the binder would get an answer for the paths of root
 * too, and it needs neither. glibc's realpath() checks a directory with
 * faccessat2 when "." or ".." follows it. */
static const char *const fs_read_syscalls[] = {
    "fstatfs", "fstatfs64", "statfs", "statfs64",
    "faccessat", "faccessat2", "access",
    NULL,
};

/* Handing log files over to the user at the privilege drop, on their
 * descriptors only; fchmod has a rule of its own, see allow_fchmod() */
static const char *const fs_write_syscalls[] = {
    "fchown", "fchown32",
    NULL,
};

/* Whether the log files were, or will be, handed over to the user as
 * write-only files, see seccomp_set_write_only_files() */
static int write_only_files;

/* What the main process adds: creating the connection dump directory,
 * and removing the dump file, the pidfile and stale unix sockets */
static const char *const main_fs_write_syscalls[] = {
    "unlink", "unlinkat",
    "mkdir", "mkdirat",
    NULL,
};

static const char *const fs_misc_syscalls[] = {
    "fsync", "fdatasync",
    "pipe", "pipe2",
    NULL,
};

/* The binder binds a unix socket from within its directory */
static const char *const chdir_syscalls[] = {
    "chdir", "fchdir",
    NULL,
};

/* Moving and closing descriptors, which every process but the binder
 * may do freely, see allow_binder_descriptors() */
static const char *const descriptor_syscalls[] = {
    "dup", "dup2", "dup3",
    "close", "close_range",
    NULL,
};

/* The main process may use any command, a helper see allow_helper_fcntl() */
static const char *const fcntl_syscalls[] = {
    "fcntl", "fcntl64",
    NULL,
};

/* Listing a directory, which the main process and the resolver may do: with
 * CAP_DAC_OVERRIDE the binder would see into those of root */
static const char *const dir_read_syscalls[] = {
    "getdents", "getdents64",
    NULL,
};

static const char *const network_syscalls[] = {
    "socketpair",
    "connect",
    "getsockopt",
    "getsockname", "getpeername",
    "shutdown",
    "sendto", "send", "recvfrom", "recv", "sendmsg", "recvmsg",
    "sendmmsg", "recvmmsg", "recvmmsg_time64",
    NULL,
};

/* What the main process adds: its listeners. The resolver child never
 * binds, listens or accepts, and could otherwise join a reuseport
 * listener, which belongs to the same user, and take its clients. */
static const char *const listen_syscalls[] = {
    "bind", "listen", "accept", "accept4",
    NULL,
};

/* Restricted network subset for the logger child: IPC over its AF_UNIX
 * socketpair plus syslog (openlog needs a unix socket, which
 * allow_sockets() permits, and connect, syslog needs sendto).  Does not
 * include bind, listen, accept, recvfrom, socketpair, sendmmsg, recvmmsg,
 * or getpeername. */
static const char *const logger_network_syscalls[] = {
    "connect",
    "sendto", "send", "sendmsg", "recvmsg",
    "getsockopt", "setsockopt",
    "getsockname",
    "shutdown",
    NULL,
};

/* Restricted network subset for the binder child: it binds privileged
 * ports and passes the resulting sockets back over its IPC channel via
 * sendmsg, receiving its requests as allow_binder_receive() lets it; it
 * never listens or accepts.  allow_sockets() lets it
 * create the unix stream, IPv4 and IPv6 sockets it binds.  send is kept
 * because, after disinheriting the logger process, the binder logs its
 * own errors directly, which reaches vsyslog() when error_log uses
 * syslog; the connection was made before its filter, see
 * allow_binder_files(), and sendmsg and sendto are limited, see
 * allow_binder_descriptors().  Excludes connect, listen, accept,
 * accept4, recvfrom, sendmmsg, recvmmsg, getsockname, getpeername, and
 * socketpair (created in the parent before fork). */
static const char *const binder_network_syscalls[] = {
    "bind",
    "send",
    NULL,
};

/* Every process but the binder reads with these. The binder receives
 * over its IPC socket with recvmsg() only: on Linux it runs as the user
 * the listeners belong to, and a compromised one could otherwise read
 * the datagrams of a reuseport dtls listener through a socket of its
 * own. */
static const char *const read_syscalls[] = {
    "read", "readv", "pread64", "preadv",
    NULL,
};

/* Any process looks for room on standard error before it writes there */
static const char *const poll_syscalls[] = {
    "poll", "ppoll", "ppoll_time64",
    NULL,
};

/* What an event loop needs, which only the main process and the resolver
 * have */
static const char *const event_syscalls[] = {
    "select", "_newselect", "pselect6",
    "pselect6_time64",
    "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait",
    "epoll_pwait2",
    "timerfd_create", "timerfd_settime", "timerfd_settime64",
    "timerfd_gettime", "timerfd_gettime64",
    "eventfd", "eventfd2",
    "signalfd4",
    "alarm", "setitimer", "getitimer",
    NULL,
};

/* clone and clone3 are added by allow_clone() */
static const char *const process_syscalls[] = {
    "fork", "vfork",
    "wait4", "waitid",
    "kill",
    "setpgid", "getpgid", "getsid", "setsid",
    "setgid", "setgid32", "setuid", "setuid32", "setgroups", "setgroups32",
    "capget", "capset",
    /* Helper processes forked at runtime to replace a dead child run
     * under the inherited main filter until they install their own,
     * which libseccomp loads via seccomp(2). Allowing it here cannot
     * loosen the sandbox since a second filter only restricts further. */
    "seccomp",
    NULL,
};

/* Calls that may name another process. raise() and abort() send a
 * signal to the caller with tgkill or, with musl, tkill, and setrlimit()
 * is prlimit64 on pid 0. The main process may use them on any process:
 * the helpers it forks run under its filter too. Each helper may only
 * name itself, see allow_self_calls(), nor have the kernel send another a
 * signal, see allow_helper_fcntl(). */
static const char *const self_syscalls[] = {
    "tgkill", "tkill", "prlimit64", "sched_setscheduler",
    NULL,
};

static const char *const privilege_syscalls[] = {
    "setgid", "setgid32", "setuid", "setuid32", "setgroups", "setgroups32",
    "capset",
    NULL,
};

/* What PCRE2 JIT needs when a reload compiles the tables: ARM and RISC-V
 * the instruction cache flushed after it writes code, and any system a
 * memory file when PCRE2 was built with --enable-jit-sealloc. */
static const char *const jit_syscalls[] = {
    "cacheflush",
    "riscv_flush_icache",
    "memfd_create",
    "ftruncate", "ftruncate64",
    NULL,
};

static int
allow_syscall(scmp_filter_ctx ctx, const char *name) {
    int nr = seccomp_syscall_resolve_name(name);
    if (nr == __NR_SCMP_ERROR)
        return 0; /* a name this libseccomp does not know */

    int rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0);
    if (rc == -EEXIST)
        return 0;

    return rc;
}

static int
allow_syscalls(scmp_filter_ctx ctx, const char *const *names) {
    for (size_t i = 0; names[i] != NULL; i++) {
        int rc = allow_syscall(ctx, names[i]);

        if (rc < 0)
            return rc;
    }

    return 0;
}

/* ioctl, except TIOCSTI and TIOCLINUX: run with -f, every process
 * shares the terminal sniproxy was started from, and TIOCSTI would let
 * one push input into it, as would pasting a selection with TIOCLINUX on
 * a virtual console. The kernel reads the request as 32 bits, so bits
 * set above them must not get it past the filter; and an unconditional
 * rule would override one refusing them. So allow each request whose low
 * 32 bits differ from both in a bit where they agree, with a rule per
 * bit, then each remaining value of the bits where they differ but the
 * two refused ones. */
static int
allow_ioctl(scmp_filter_ctx ctx) {
    const uint64_t low = 0xffffffffu;
    const uint64_t sti = TIOCSTI;
#ifdef TIOCLINUX
    const uint64_t linux_req = TIOCLINUX;
#else
    const uint64_t linux_req = TIOCSTI;
#endif
    const uint64_t differ = sti ^ linux_req;
    int rc;

    for (unsigned int bit = 0; bit < 32; bit++) {
        uint64_t mask = (uint64_t)1 << bit;
        if (differ & mask)
            continue;
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, mask, ~sti & mask));
        if (rc < 0 && rc != -EEXIST)
            return rc;
    }

    /* Every subset of the differing bits, set on the bits they share */
    uint64_t sub = 0;
    do {
        uint64_t req = (sti & ~differ) | sub;
        if (req != sti && req != linux_req) {
            rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1,
                    SCMP_A1(SCMP_CMP_MASKED_EQ, low, req));
            if (rc < 0 && rc != -EEXIST)
                return rc;
        }
        sub = (sub - differ) & differ;
    } while (sub != 0);

    return 0;
}

/* The requests of a helper: libc asks whether a stream is a terminal and for
 * the name or number of an interface, a library how much there is to read,
 * and makes a socket non-blocking, except for the binder, see
 * allow_helper_fcntl(). FIOSETOWN and FIOASYNC would have the kernel send
 * signals to another process, as explained there too. */
static int
allow_helper_ioctl(scmp_filter_ctx ctx, int binder) {
    static const unsigned int requests[] = {
        FIONREAD, TCGETS, TIOCGWINSZ, SIOCGIFINDEX, SIOCGIFNAME, FIONBIO,
    };
    size_t count = sizeof(requests) / sizeof(requests[0]) - (binder ? 1 : 0);
    int rc = 0;

    for (size_t i = 0; rc == 0 && i < count; i++)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffff, requests[i]));
#ifdef TCGETS2
    /* Used by glibc since 2.42. The headers do not give the size of its
     * structure, which is a part of the number. */
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ,
                    0xffffffff & ~((uint64_t)_IOC_SIZEMASK << _IOC_SIZESHIFT),
                    _IOC(_IOC_READ, 'T', 0x2A, 0)));
#endif

    return rc;
}

/* The descriptor and status flags, and a copy of a descriptor. The kernel
 * signals the owner of a descriptor when data arrives, and F_SETOWN could
 * make the main process the owner of a helper's socket, F_SETSIG SIGKILL
 * the signal. O_ASYNC, which turns this on, is refused too, as the owner of
 * a terminal is all of its foreground processes. The binder may only look
 * at the status flags: the main process shares them for the listening
 * sockets it is given, and would wait in accept() without O_NONBLOCK. */
static int
allow_helper_fcntl(scmp_filter_ctx ctx, int binder) {
    static const int commands[] = {
        F_GETFD, F_SETFD, F_GETFL, F_DUPFD, F_DUPFD_CLOEXEC,
    };
    size_t count = sizeof(commands) / sizeof(commands[0]) - (binder ? 2 : 0);
    int rc = 0;

    for (size_t i = 0; rc == 0 && fcntl_syscalls[i] != NULL; i++) {
        int nr = seccomp_syscall_resolve_name(fcntl_syscalls[i]);
        if (nr == __NR_SCMP_ERROR)
            continue;
        for (size_t c = 0; rc == 0 && c < count; c++)
            rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                    SCMP_A1(SCMP_CMP_EQ, commands[c]));
        if (rc == 0 && !binder)
            rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 2,
                    SCMP_A1(SCMP_CMP_EQ, F_SETFL),
                    SCMP_A2(SCMP_CMP_MASKED_EQ, O_ASYNC, 0));
    }

    return rc;
}

/* Process creation for the main process, which forks the helpers, but no
 * new namespaces: in a user namespace of its own, a compromised process
 * could reach kernel interfaces such as nf_tables that are kept from
 * unprivileged users. clone3() takes its flags in a structure the filter
 * cannot read, so it fails with ENOSYS, on which libc falls back to
 * clone(). */
static int
allow_clone(scmp_filter_ctx ctx) {
    uint64_t ns = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC |
            CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
#ifdef CLONE_NEWCGROUP
    ns |= CLONE_NEWCGROUP;
#endif
    int rc;

#if defined(__s390__) || defined(__s390x__)
    /* The stack comes first there */
    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(clone), 1,
            SCMP_A1(SCMP_CMP_MASKED_EQ, ns, 0));
#else
    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(clone), 1,
            SCMP_A0(SCMP_CMP_MASKED_EQ, ns, 0));
#endif
    if (rc < 0)
        return rc;

    int nr = seccomp_syscall_resolve_name("clone3");
    if (nr == __NR_SCMP_ERROR)
        return 0;

    return seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), nr, 0);
}

/* Where libc sets options through socketcall(2), as on i386 and s390x, the
 * arguments are behind a pointer the filter cannot follow: setsockopt() stays
 * allowed there */
static int
allow_socketcall_setsockopt(scmp_filter_ctx ctx) {
    return seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socketcall), 1,
            SCMP_A0(SCMP_CMP_EQ, SYS_SETSOCKOPT));
}

/* One option of setsockopt(). Only the low 32 bits of the level and option
 * are compared, as the kernel reads no more of these int arguments, and only
 * for equality, so that no value the rules do not name gets past them. */
static int
add_setsockopt_rule(scmp_filter_ctx ctx, uint32_t action, int level,
        int option) {
    int nr = seccomp_syscall_resolve_name("setsockopt");
    int rc;

    if (nr == __NR_SCMP_ERROR)
        return 0;

    rc = seccomp_rule_add(ctx, action, nr, 2,
            SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffff, level),
            SCMP_A2(SCMP_CMP_MASKED_EQ, 0xffffffff, option));
    return rc == -EEXIST ? 0 : rc;
}

/* setsockopt() at the IP, IPv6 and TCP levels, and at the socket level
 * with the options given only, refused ones failing with EPERM. The rules do
 * not overlap, as libseccomp lets a rule without conditions win over one with
 * conditions whatever their actions. */
static int
allow_setsockopt(scmp_filter_ctx ctx, const int *options, size_t option_count,
        const int *refused, size_t refused_count) {
    static const int levels[] = { IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP };
    int nr = seccomp_syscall_resolve_name("setsockopt");
    int rc = allow_socketcall_setsockopt(ctx);

    if (nr == __NR_SCMP_ERROR)
        return rc;

    for (size_t i = 0; rc == 0 && i < sizeof(levels) / sizeof(levels[0]); i++)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, 0xffffffff, levels[i]));
    for (size_t i = 0; rc == 0 && i < option_count; i++)
        rc = add_setsockopt_rule(ctx, SCMP_ACT_ALLOW, SOL_SOCKET, options[i]);
    for (size_t i = 0; rc == 0 && i < refused_count; i++)
        rc = add_setsockopt_rule(ctx, SCMP_ACT_ERRNO(EPERM), SOL_SOCKET,
                refused[i]);

    return rc;
}

/* The main process, with the socket options it sets. With "source
 * client" it keeps CAP_NET_RAW, which also lets a socket be given any
 * firewall mark or a priority above 6: SO_MARK and SO_PRIORITY fail. The
 * same values in the control messages of sendmsg() are out of the
 * filter's reach. */
static int
allow_main_setsockopt(scmp_filter_ctx ctx) {
    static const int options[] = {
        SO_REUSEADDR, SO_REUSEPORT, SO_KEEPALIVE, SO_LINGER,
    };
    static const int refused[] = { SO_MARK, SO_PRIORITY };

    return allow_setsockopt(ctx, options, sizeof(options) / sizeof(options[0]),
            refused, sizeof(refused) / sizeof(refused[0]));
}

/* The resolver, with what c-ares may set at the socket level. It never
 * binds, but a socket with SO_REUSEPORT that sends before binding gets
 * a port of the system's choosing, which may be that of a reuseport
 * listener of the same user, and joins it. */
static int
allow_resolver_setsockopt(scmp_filter_ctx ctx) {
    static const int options[] = { SO_SNDBUF, SO_RCVBUF, SO_BINDTODEVICE };
    static const int refused[] = { SO_REUSEADDR, SO_REUSEPORT };

    return allow_setsockopt(ctx, options, sizeof(options) / sizeof(options[0]),
            refused, sizeof(refused) / sizeof(refused[0]));
}

/* The binder, with what it sets on a socket before it binds it and nothing
 * else. It could keep a copy of one it hands over, and the connections
 * accepted there take its options: with SO_LINGER the main process would wait
 * in close(), and with IP_RECVERR on a dtls listener it would go round for
 * errors nobody reads. */
static int
allow_binder_setsockopt(scmp_filter_ctx ctx) {
    int rc = allow_socketcall_setsockopt(ctx);

    if (rc == 0)
        rc = add_setsockopt_rule(ctx, SCMP_ACT_ALLOW, SOL_SOCKET,
                SO_REUSEADDR);
    if (rc == 0)
        rc = add_setsockopt_rule(ctx, SCMP_ACT_ALLOW, SOL_SOCKET,
                SO_REUSEPORT);
    if (rc == 0)
        rc = add_setsockopt_rule(ctx, SCMP_ACT_ALLOW, IPPROTO_IPV6,
                IPV6_V6ONLY);

    return rc;
}

/* The binder: recvmsg() on its IPC socket, which the child setup makes
 * descriptor 0 and allow_binder_descriptors() keeps there, and no read at
 * all. A read fails rather than kills, as libc reads the time zone file
 * again if it changed since the binder loaded it before its filter. Where
 * recvmsg() can go through socketcall(2) the descriptor is out of the
 * filter's reach. */
static int
allow_binder_receive(scmp_filter_ctx ctx) {
    int nr = seccomp_syscall_resolve_name("recvmsg");
    int rc = 0;

    if (nr != __NR_SCMP_ERROR)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A0(SCMP_CMP_EQ, 0));

    for (size_t i = 0; rc == 0 && read_syscalls[i] != NULL; i++) {
        nr = seccomp_syscall_resolve_name(read_syscalls[i]);
        if (nr != __NR_SCMP_ERROR)
            rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), nr, 0);
    }

    return rc;
}

/* The calls of self_syscalls, for the calling process only: its pid, or
 * 0 where that means the caller. */
static int
allow_self_calls(scmp_filter_ctx ctx) {
    const uint64_t self = (uint64_t)getpid();

    for (size_t i = 0; self_syscalls[i] != NULL; i++) {
        int nr = seccomp_syscall_resolve_name(self_syscalls[i]);
        if (nr == __NR_SCMP_ERROR)
            continue;

        int rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A0(SCMP_CMP_EQ, self));
        if (rc == 0)
            rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                    SCMP_A0(SCMP_CMP_EQ, 0));
        if (rc < 0 && rc != -EEXIST)
            return rc;
    }

    return 0;
}

/*
 * fchmod(), which the main process and the logger use to take group and
 * world write permission from a log file, and the owner's read permission
 * once root handed the files over to the user. From then on a mode with the
 * owner's read bit is refused with EPERM: the owner of a write-only file
 * could otherwise give itself the permission back, and read what the other
 * clients sent. The others' bits do not help it. Started as that user, the
 * files are its own to read anyway and any mode goes through.
 */
static int
allow_fchmod(scmp_filter_ctx ctx) {
    int nr = seccomp_syscall_resolve_name("fchmod");
    int rc;

    if (nr == __NR_SCMP_ERROR)
        return 0;
    if (!write_only_files)
        return seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0);
    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
            SCMP_A1(SCMP_CMP_MASKED_EQ, S_IRUSR, 0));
    /* A rule without argument would take precedence over the one above,
     * whatever the order they are added in */
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), nr, 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, S_IRUSR, S_IRUSR));
    return rc;
}

/* open() and openat() for reading only. openat2() takes its flags in a
 * structure the filter cannot read, and no libc uses it for open(). */
static int
allow_open_read(scmp_filter_ctx ctx) {
    const uint64_t mask = O_ACCMODE | O_CREAT | O_TRUNC;
    int nr = seccomp_syscall_resolve_name("open");
    int rc = 0;

    if (nr != __NR_SCMP_ERROR)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, mask, O_RDONLY));
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(openat), 1,
                SCMP_A2(SCMP_CMP_MASKED_EQ, mask, O_RDONLY));

    return rc;
}

/* The binder sends on its IPC socket, descriptor 0, with sendmsg(), and
 * to syslog with send() or a sendto() without an address, and it moves no
 * descriptor and never closes descriptor 0, so that no other socket takes
 * its place: with CAP_DAC_OVERRIDE its syslog socket could otherwise be
 * sent through to any unix datagram socket, and one of its own sent from
 * a privileged port anywhere. Only the low 32 bits of a descriptor
 * count, so close() is allowed when one of them is set, and fails when
 * none is. Through socketcall(2) the arguments are behind a pointer, so
 * sendto() and sendmsg() stay allowed there, before libseccomp would
 * compare that pointer. */
static int
allow_binder_descriptors(scmp_filter_ctx ctx) {
    int rc;

    rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socketcall), 1,
            SCMP_A0(SCMP_CMP_EQ, SYS_SENDTO));
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socketcall), 1,
                SCMP_A0(SCMP_CMP_EQ, SYS_SENDMSG));
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(sendmsg), 1,
                SCMP_A0(SCMP_CMP_EQ, 0));
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(sendto), 1,
                SCMP_A4(SCMP_CMP_EQ, 0));

    for (unsigned int bit = 0; rc == 0 && bit < 32; bit++) {
        uint64_t mask = (uint64_t)1 << bit;
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(close), 1,
                SCMP_A0(SCMP_CMP_MASKED_EQ, mask, mask));
    }
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(close), 1,
                SCMP_A0(SCMP_CMP_MASKED_EQ, 0xffffffff, 0));

    if (rc == 0)
        rc = allow_helper_fcntl(ctx, 1);

    return rc;
}

/* The binder: with CAP_DAC_OVERRIDE it may open any directory, for the
 * unix sockets it creates there, but no file, which it could map and
 * read, and it may connect nowhere, which would reach the unix sockets
 * of root, such as a container engine's. Both fail rather than kill: libc
 * opens the time zone file again if it changed, and connects again to
 * the syslog socket when its connection broke. */
static int
allow_binder_files(scmp_filter_ctx ctx) {
    const uint64_t mask = O_ACCMODE | O_CREAT | O_TRUNC | O_DIRECTORY;
    const uint64_t file_mask = O_DIRECTORY;
    int nr = seccomp_syscall_resolve_name("open");
    int rc = 0;

    if (nr != __NR_SCMP_ERROR) {
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, mask, O_RDONLY | O_DIRECTORY));
        if (rc == 0)
            rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), nr, 1,
                    SCMP_A1(SCMP_CMP_MASKED_EQ, file_mask, 0));
    }
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(openat), 1,
                SCMP_A2(SCMP_CMP_MASKED_EQ, mask, O_RDONLY | O_DIRECTORY));
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(openat), 1,
                SCMP_A2(SCMP_CMP_MASKED_EQ, file_mask, 0));
    if (rc == 0)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(connect), 0);

    return rc;
}

#define SOCKETS_UNIX    0x1
#define SOCKETS_NO_NETLINK 0x2
#define SOCKETS_INET    0x4
#define SOCKETS_UNIX_STREAM 0x8

/* The sockets a process may create, among unix sockets and stream and
 * datagram sockets over IPv4 and IPv6; a NETLINK_ROUTE socket may fail
 * rather than kill. With "source client" the main process keeps CAP_NET_RAW,
 * and raw or packet sockets would let it read the host's traffic; the
 * binder keeps the right to bind privileged ports. Where socket() can go
 * through socketcall(2), as on i386, s390x and ppc64le, libseccomp gives
 * it a number of its own and its arguments are out of the filter's
 * reach, so any socket stays allowed there. */
static int
allow_sockets(scmp_filter_ctx ctx, unsigned int kinds) {
    static const int families[] = { AF_INET, AF_INET6 };
    static const int types[] = { SOCK_STREAM, SOCK_DGRAM };
    int nr = seccomp_syscall_resolve_name("socket");
    int rc = 0;

    if (nr < 0)
        return allow_syscall(ctx, "socket");

    if (kinds & SOCKETS_UNIX)
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1,
                SCMP_A0(SCMP_CMP_EQ, AF_UNIX));
    /* The binder binds unix stream sockets only. A datagram one could
     * send to any datagram socket CAP_DAC_OVERRIDE lets it reach, and
     * fails rather than kills, as libc tries one first to connect again
     * to the syslog socket. */
    if (rc == 0 && (kinds & SOCKETS_UNIX_STREAM))
        rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 2,
                SCMP_A0(SCMP_CMP_EQ, AF_UNIX),
                SCMP_A1(SCMP_CMP_MASKED_EQ, 0xf, SOCK_STREAM));
    if (rc == 0 && (kinds & SOCKETS_UNIX_STREAM))
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), nr, 2,
                SCMP_A0(SCMP_CMP_EQ, AF_UNIX),
                SCMP_A1(SCMP_CMP_MASKED_EQ, 0xf, SOCK_DGRAM));
    /* No netlink socket: nothing here opens one, and the routes and
     * neighbours of the host are no business of a compromised process.
     * NETLINK_ROUTE, which libc opens for getaddrinfo() with
     * AI_ADDRCONFIG or several answers to sort, getifaddrs() and
     * if_nameindex(), should a library ever call them, fails as on a
     * kernel without netlink, which they handle, rather than kills. Any
     * other protocol, such as that of nf_tables, kills the process. */
    if (rc == 0 && (kinds & SOCKETS_NO_NETLINK))
        rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EAFNOSUPPORT), nr, 2,
                SCMP_A0(SCMP_CMP_EQ, AF_NETLINK),
                SCMP_A2(SCMP_CMP_EQ, NETLINK_ROUTE));
    /* The low four bits of the type argument hold the socket type, the
     * others the SOCK_NONBLOCK and SOCK_CLOEXEC flags. The protocol is
     * the default one, or TCP or UDP named, so that no other protocol,
     * SCTP or L2TP, has its module loaded and its code reached. */
    for (size_t f = 0; rc == 0 && (kinds & SOCKETS_INET) &&
            f < sizeof(families) / sizeof(families[0]); f++)
        for (size_t t = 0; rc == 0 &&
                t < sizeof(types) / sizeof(types[0]); t++) {
            rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 3,
                    SCMP_A0(SCMP_CMP_EQ, families[f]),
                    SCMP_A1(SCMP_CMP_MASKED_EQ, 0xf, types[t]),
                    SCMP_A2(SCMP_CMP_EQ, 0));
            if (rc == 0)
                rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 3,
                        SCMP_A0(SCMP_CMP_EQ, families[f]),
                        SCMP_A1(SCMP_CMP_MASKED_EQ, 0xf, types[t]),
                        SCMP_A2(SCMP_CMP_EQ, types[t] == SOCK_STREAM ?
                            IPPROTO_TCP : IPPROTO_UDP));
        }

    return rc;
}

int
seccomp_available(void) {
    return !env_is_set("SNIPROXY_DISABLE_SECCOMP") && seccomp_api_get() > 0;
}

/* The rules of a kind of process. Returns a negative errno on failure, as
 * libseccomp does. */
static int
add_rules(scmp_filter_ctx ctx, enum seccomp_process_type type) {
    int rc;

    /* Apply filter to the whole thread group, not just the caller */
    if ((rc = seccomp_attr_set(ctx, SCMP_FLTATR_CTL_TSYNC, 1)) < 0)
        return rc;

    /* Common syscalls for all processes */
    if ((rc = allow_syscalls(ctx, common_syscalls)) < 0 ||
        (rc = allow_syscalls(ctx, poll_syscalls)) < 0 ||
        (rc = type == SECCOMP_PROCESS_MAIN ? allow_ioctl(ctx) :
         allow_helper_ioctl(ctx, type == SECCOMP_PROCESS_BINDER)) < 0 ||
        (type != SECCOMP_PROCESS_BINDER &&
         (rc = allow_syscalls(ctx, read_syscalls)) < 0)) {
        return rc;
    }

    /* Process-specific rules */
    switch (type) {
        case SECCOMP_PROCESS_MAIN:
            if ((rc = allow_sockets(ctx, SOCKETS_UNIX | SOCKETS_NO_NETLINK |
                    SOCKETS_INET)) < 0 ||
                (rc = allow_syscalls(ctx, network_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, listen_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, self_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, open_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, path_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_write_syscalls)) < 0 ||
                (rc = allow_fchmod(ctx)) < 0 ||
                (rc = allow_syscalls(ctx, main_fs_write_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, event_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_misc_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, chdir_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, descriptor_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fcntl_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, dir_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, process_syscalls)) < 0 ||
                (rc = allow_clone(ctx)) < 0 ||
                (rc = allow_main_setsockopt(ctx)) < 0 ||
                (rc = allow_syscalls(ctx, jit_syscalls)) < 0) {
                return rc;
            }
            break;

        case SECCOMP_PROCESS_LOGGER:
            if ((rc = allow_self_calls(ctx)) < 0 ||
                (rc = allow_sockets(ctx, SOCKETS_UNIX)) < 0 ||
                (rc = allow_syscalls(ctx, logger_network_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, open_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, path_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_write_syscalls)) < 0 ||
                (rc = allow_fchmod(ctx)) < 0 ||
                (rc = allow_syscalls(ctx, descriptor_syscalls)) < 0 ||
                (rc = allow_helper_fcntl(ctx, 0)) < 0 ||
                (rc = allow_syscalls(ctx, privilege_syscalls)) < 0) {
                return rc;
            }
            break;

        case SECCOMP_PROCESS_RESOLVER:
            if ((rc = allow_self_calls(ctx)) < 0 ||
                (rc = allow_sockets(ctx, SOCKETS_UNIX | SOCKETS_NO_NETLINK |
                    SOCKETS_INET)) < 0 ||
                (rc = allow_syscalls(ctx, network_syscalls)) < 0 ||
                (rc = allow_resolver_setsockopt(ctx)) < 0 ||
                (rc = allow_open_read(ctx)) < 0 ||
                (rc = allow_syscalls(ctx, path_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, event_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, fs_misc_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, descriptor_syscalls)) < 0 ||
                (rc = allow_helper_fcntl(ctx, 0)) < 0 ||
                (rc = allow_syscalls(ctx, dir_read_syscalls)) < 0) {
                return rc;
            }
            break;

        case SECCOMP_PROCESS_BINDER:
            /* path_read is needed by the binder itself: after it
             * disinherits the logger process it formats its log lines
             * locally, and libc may stat the time zone file for each
             * (newfstatat), and realpath(), with which binder_bind_unix()
             * checks where a directory lies, reads symbolic links. Without
             * them the first err() or unix bind would be killed by
             * SCMP_ACT_KILL_PROCESS. */
            if ((rc = allow_self_calls(ctx)) < 0 ||
                (rc = allow_sockets(ctx, SOCKETS_UNIX_STREAM | SOCKETS_INET)) < 0 ||
                (rc = allow_syscalls(ctx, binder_network_syscalls)) < 0 ||
                (rc = allow_binder_setsockopt(ctx)) < 0 ||
                (rc = allow_binder_receive(ctx)) < 0 ||
                (rc = allow_binder_files(ctx)) < 0 ||
                (rc = allow_binder_descriptors(ctx)) < 0 ||
                (rc = allow_syscalls(ctx, path_read_syscalls)) < 0 ||
                (rc = allow_syscalls(ctx, chdir_syscalls)) < 0) {
                return rc;
            }
            break;
    }

    return 0;
}

/* For the caller to use once seccomp_available() */
int
seccomp_install_filter(enum seccomp_process_type type) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    int rc;
    int saved_errno;

    /* It does not say why: the kernel, or the filter of a container, knows
     * nothing of the action */
    if (ctx == NULL) {
        errno = EOPNOTSUPP;
        return -1;
    }

    rc = add_rules(ctx, type);
    if (rc == 0)
        rc = seccomp_load(ctx);
    /* That stands for a system call that failed, and set errno */
    saved_errno = rc == -ECANCELED ? errno : -rc;
    seccomp_release(ctx);
    if (rc < 0) {
        errno = saved_errno;
        return -1;
    }

    return 0;
}

/* Called before the filter is installed, with whether the log files are
 * write-only files handed over by root, or will be once this process
 * drops its privileges */
void
seccomp_set_write_only_files(int write_only) {
    write_only_files = write_only;
}

#else /* !(__linux__ && HAVE_SECCOMP) */

int
seccomp_available(void) {
    return 0;
}

void
seccomp_set_write_only_files(int write_only) {
    (void)write_only;
}

int
seccomp_install_filter(enum seccomp_process_type type) {
    (void)type;
    return 0;
}

#endif

/*
 * Linux capabilities. A listener with "source client" needs CAP_NET_RAW
 * for IP_TRANSPARENT after the main process has dropped root, so the main
 * process keeps that single capability across setuid(). Helpers forked
 * once privileges are dropped give it up again.
 */
#if defined(__linux__) && defined(HAVE_LINUX_CAPABILITY_H)

#include <errno.h>
#include <grp.h>
#include <linux/capability.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Keep the count capabilities listed in keep, permitted and effective,
 * and drop every other one */
static int
caps_set(const int *keep, size_t count) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];

    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    for (size_t i = 0; i < count; i++) {
        data[CAP_TO_INDEX(keep[i])].permitted |= CAP_TO_MASK(keep[i]);
        data[CAP_TO_INDEX(keep[i])].effective |= CAP_TO_MASK(keep[i]);
    }
    return (int)syscall(SYS_capset, &hdr, data);
}

int
caps_keep_on_setuid(void) {
    return prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
}

int
caps_limit_to_net_raw(void) {
    static const int keep[] = { CAP_NET_RAW };

    if (caps_set(keep, sizeof(keep) / sizeof(keep[0])) < 0)
        return -1;
    /* No setuid() follows, so that keeping capabilities across one no
     * longer matters, and may have been locked on */
    (void)prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0);
    return 0;
}

int
caps_drop_all(void) {
    return caps_set(NULL, 0);
}

/* Whether this process may bind privileged ports */
int
caps_bind_privileged(void) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct cur[_LINUX_CAPABILITY_U32S_3];

    memset(&hdr, 0, sizeof(hdr));
    memset(cur, 0, sizeof(cur));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    if (syscall(SYS_capget, &hdr, cur) < 0)
        return geteuid() == 0;

    return (cur[CAP_TO_INDEX(CAP_NET_BIND_SERVICE)].effective &
            CAP_TO_MASK(CAP_NET_BIND_SERVICE)) != 0;
}

/* What the binder uses of the capabilities it holds: binding privileged
 * ports, and, with keep_dac_override, unix sockets in a directory under
 * /run that another user may own. Started as root it switches to the user
 * sniproxy runs as, so that services trusting a peer by its uid, such as
 * the system manager's control socket, no longer take it for root. Without
 * keep_dac_override it cannot read the files root owns either. */
int
caps_limit_binder(uid_t uid, gid_t gid, int keep_dac_override) {
    int is_root = getuid() == 0 || geteuid() == 0;
    static const int wanted[] = { CAP_NET_BIND_SERVICE, CAP_DAC_OVERRIDE };
    size_t wanted_count = keep_dac_override ? 2 : 1;
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct cur[_LINUX_CAPABILITY_U32S_3];
    int keep[sizeof(wanted) / sizeof(wanted[0])];
    size_t count = 0;

    if (is_root && (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0 ||
            setgroups(1, &gid) < 0 || setgid(gid) < 0 || setuid(uid) < 0))
        return -1;
    if (is_root && (getuid() == 0 || geteuid() == 0 || getgid() == 0 ||
            getegid() == 0)) {
        errno = EPERM;
        return -1;
    }

    /* capset() refuses to add a capability the process does not hold,
     * as when the bounding set of a service or container left it out */
    memset(&hdr, 0, sizeof(hdr));
    memset(cur, 0, sizeof(cur));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    if (syscall(SYS_capget, &hdr, cur) < 0)
        return -1;
    for (size_t i = 0; i < wanted_count; i++)
        if (cur[CAP_TO_INDEX(wanted[i])].permitted & CAP_TO_MASK(wanted[i]))
            keep[count++] = wanted[i];

    if (caps_set(keep, count) < 0)
        return -1;
    return is_root ? prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) : 0;
}

#else /* !(__linux__ && HAVE_LINUX_CAPABILITY_H) */

#include <errno.h>

int
caps_keep_on_setuid(void) {
#ifdef __linux__
    /* Only reached with a "source client" listener, which cannot work
     * without keeping CAP_NET_RAW. */
    errno = ENOSYS;
    return -1;
#else
    return 0;
#endif
}

int
caps_limit_to_net_raw(void) {
    return 0;
}

int
caps_drop_all(void) {
    return 0;
}

int
caps_bind_privileged(void) {
    return geteuid() == 0;
}

int
caps_limit_binder(uid_t uid, gid_t gid, int keep_dac_override) {
    (void)uid;
    (void)gid;
    (void)keep_dac_override;
    return 0;
}

#endif
