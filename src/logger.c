/*
 * Copyright (c) 2013, Dustin Lundquist <dustin@null-ptr.net>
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
#ifndef PACKAGE_NAME
#define PACKAGE_NAME "sniproxy"
#endif
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <limits.h>
#include <sys/queue.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <poll.h>
#include <grp.h>
#include <ev.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#ifdef HAVE_BSD_UNISTD_H
#include <bsd/unistd.h>
#endif
#include "logger.h"
#include "fd_util.h"
#include "util.h"
#include "ipc_crypto.h"
#include "seccomp_filter.h"
#include "capsicum.h"
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
#include <libgen.h>
#endif

struct Logger {
    struct LogSink *sink;
    int priority;
    int facility;
    int reference_count;
};

/* Lines that could not be written to a log, on a full disk for instance */
struct LogLoss {
    unsigned long lines;
    int error;          /* why the last of them could not */
    int cut;            /* the log ends in half a line */
};

struct LogSink {
    enum {
        LOG_SINK_SYSLOG,
        LOG_SINK_STDERR,
        LOG_SINK_FILE
    } type;
    const char *filepath;

    FILE *fd;
    int fd_owned;
    int trusted;        /* As root: 2 created here, 1 in a root-only dir */
    uint32_t id;
    int reference_count;
    struct LogLoss loss;
    SLIST_ENTRY(LogSink) entries;
};

struct ChildSink {
    uint32_t id;
    int type;
    int fd;             /* written to directly, a stream needs memory */
    char *filepath;
    int dirfd;
    char *file_basename;
    struct LogLoss loss;
    SLIST_ENTRY(ChildSink) entries;
};

SLIST_HEAD(ChildSink_head, ChildSink);

#if defined(__linux__) && !defined(HAVE_SETPROCTITLE)
extern char **environ;

static char **logger_title_argv = NULL;
static int logger_title_argc = 0;
static char *logger_title_buf = NULL;
static size_t logger_title_buf_len = 0;

static int
logger_copy_environment(void) {
    size_t env_count = 0;
    while (environ != NULL && environ[env_count] != NULL)
        env_count++;

    if (env_count == 0)
        return 1;

    char **new_environ = calloc(env_count + 1, sizeof(char *));
    if (new_environ == NULL)
        return 0;

    for (size_t i = 0; i < env_count; i++) {
        new_environ[i] = strdup(environ[i]);
        if (new_environ[i] == NULL) {
            for (size_t j = 0; j < i; j++)
                free(new_environ[j]);
            free(new_environ);
            return 0;
        }
    }
    new_environ[env_count] = NULL;

    environ = new_environ;

    return 1;
}

static void
logger_set_process_title_fallback(const char *title) {
    if (logger_title_buf == NULL || logger_title_buf_len == 0)
        return;

    size_t len = strnlen(title, logger_title_buf_len - 1);
    memset(logger_title_buf, '\0', logger_title_buf_len);
    memcpy(logger_title_buf, title, len);

    logger_title_argv[0] = logger_title_buf;
    for (int i = 1; i < logger_title_argc; i++)
        logger_title_argv[i] = NULL;
}
#endif

#if defined(__linux__) && !defined(HAVE_SETPROCTITLE)
void
logger_prepare_process_title(int argc, char **argv) {
    if (argc <= 0 || argv == NULL || argv[0] == NULL)
        return;

    logger_title_argv = argv;
    logger_title_argc = argc;

    char *start = argv[0];
    char *end = start + strlen(start);

    for (int i = 1; i < argc && argv[i] != NULL; i++) {
        char *candidate = argv[i] + strlen(argv[i]);
        if (candidate > end)
            end = candidate;
    }

    if (environ != NULL) {
        for (char **env = environ; *env != NULL; env++) {
            char *candidate = *env + strlen(*env);
            if (candidate > end)
                end = candidate;
        }
    }

    logger_title_buf = start;
    logger_title_buf_len = (size_t)(end - start);

    if (!logger_copy_environment())
        logger_title_buf = NULL;
}
#elif defined(HAVE_SETPROCTITLE_INIT)
extern char **environ;

/* libbsd's setproctitle() writes over the memory holding argv and the
 * environment, and does nothing until it knows where that is. It copies
 * argv[1] onwards and the environment elsewhere first, which is why this
 * runs before getopt() keeps pointers into argv. */
void
logger_prepare_process_title(int argc, char **argv) {
    setproctitle_init(argc, argv, environ);
}
#else
void
logger_prepare_process_title(int argc __attribute__((unused)), char **argv __attribute__((unused))) {
}
#endif

static struct Logger *default_logger = NULL;
static SLIST_HEAD(LogSink_head, LogSink) sinks = SLIST_HEAD_INITIALIZER(sinks);

static pid_t logger_pid = -1;
static int logger_sock = -1;
static struct ipc_crypto_state logger_crypto_parent;
static struct ipc_crypto_state logger_crypto_child;
static uint32_t next_sink_id = 1;
static int logger_process_enabled = 0;
static int logger_process_failed = 0;
static int initializing = 0;    /* init_default_logger() runs */
/* Our end of the socket of a logger killed for not answering, kept until
 * it is gone: in a write to a file system that hangs it only dies once the
 * write returns */
static int logger_stuck_sock = -1;
/* Set from then until another logger runs: this process does not write the
 * log itself meanwhile, as what stopped the logger would stop it too */
static int logger_unresponsive = 0;
/* The log files are to be reopened once a logger answers again */
static int logger_reopen_wanted = 0;
static int logger_parent_fs_locked = 0;
/* Set once the main process has pledged without fattr, see
 * logger_parent_notify_pledged(). */
static int logger_parent_pledged = 0;

/* Set once a start as root hands the log files over to the user
 * sniproxy runs as. That user may then append to them but not read them,
 * so that a helper process compromised from the network, which runs as
 * the same user, cannot read what every other client did. */
static int log_files_write_only = 0;
/* Messages dropped because the logger's socket was full, or for want of
 * kernel memory */
static unsigned long logger_dropped = 0;

/* Set in a logger child restarted after the main process pledged, which
 * only gets the promises needed to write its files, see
 * logger_child_main(). */
static int logger_child_reduced_pledge = 0;

/* Credentials sent with LOGGER_CMD_PRIVILEGES, kept so a logger child
 * restarted by the health check tightens its sandbox like the original. */
static uid_t logger_priv_uid;
static gid_t logger_priv_gid;
static int logger_priv_recorded = 0;

/* Health check state */
#define LOGGER_HEALTH_CHECK_INTERVAL 30.0
#define LOGGER_HEALTH_CHECK_TIMEOUT 5.0
#define LOGGER_CONTROL_TIMEOUT 1.0
#define LOGGER_CONTROL_RETRY_MS 10
#define LOGGER_CONTROL_NOMEM_TRIES 8
/* Seconds the messages of one reload have waited, together, and when the
 * last of them stopped waiting */
static double logger_control_waited = 0.0;
static double logger_control_last = 0.0;
static struct ev_timer logger_health_timer;
static struct ev_loop *logger_health_loop = NULL;
static uint32_t logger_ping_id = 0;
static int logger_ping_pending = 0;
static ev_tstamp logger_ping_sent_at = 0.0;
/* Set when a check found the logger socket full, with the number of
 * messages sent to the logger by then */
static int logger_ping_blocked = 0;
static unsigned long logger_sent_at_block = 0;
/* Messages sent to the logger */
static unsigned long logger_sent = 0;
/* In a helper, unless it logs to standard error, the function that hands
 * its messages to the main process: it cannot write a log file, and a
 * syslog daemon that stops reading would hold it up. Syslog takes those
 * it could not hand over. */
static int (*log_forward)(int, const char *, size_t) = NULL;
/* A logger found gone is replaced at a check brought forward to this
 * delay. It doubles, up to the check interval, while the loggers started
 * in its place are lost too, and is back to its first value once one
 * answers a ping. */
#define LOGGER_LOST_CHECK_DELAY 1.0
static ev_tstamp logger_lost_delay = LOGGER_LOST_CHECK_DELAY;

struct logger_ipc_header;

static void free_logger(struct Logger *);
static void init_default_logger(void);
static unsigned long *vlog_msg(struct Logger *, int, const char *, va_list);
static int logger_requires_payload(const struct Logger *);
static void report_logger_dropped(void);
static int syslog_has_room(void);
static void report_dropped(unsigned long *, const char *, ...)
        __attribute__((format(printf, 2, 3)));
static size_t format_log_payload(char *, size_t, const char *, va_list, int);
static void free_at_exit(void);
static int lookup_syslog_facility(const char *);
static size_t timestamp(char *, size_t);
static unsigned long *write_line(int, struct LogLoss *, const char *, size_t);
static struct LogSink *obtain_stderr_sink(void);
static struct LogSink *obtain_syslog_sink(void);
static struct LogSink *obtain_file_sink(const char *);
static struct LogSink *log_sink_ref_get(struct LogSink *);
static void log_sink_ref_put(struct LogSink *);
static void free_sink(struct LogSink *);
static int ensure_logger_process(void);
static int logger_peer_alive(int);
static int logger_is_stuck(void);
static int logger_dup_for_child(FILE *);
static int logger_restart_child(void);
static void logger_process_shutdown(void);
static void disable_logger_process(void);
static void logger_child_main(int) __attribute__((noreturn));
static int send_logger_message(const struct logger_ipc_header *, const void *,
        size_t, int);
static int send_logger_control(const struct logger_ipc_header *, const void *,
        size_t, int);
static int send_logger_new_sink(struct LogSink *, int fd_to_send);
static int send_logger_log(struct Logger *, int, const char *, size_t);
static int send_logger_reopen(struct LogSink *, int fd_to_send);
static int send_logger_drop(struct LogSink *);
static int send_logger_privileges(uid_t, gid_t);
static int logger_send_privileges(uid_t uid, gid_t gid);
static void logger_child_handle_message(int, struct logger_ipc_header *, int, char *);
static struct ChildSink *child_sink_lookup(struct ChildSink_head *, uint32_t);
static void child_sink_free(struct ChildSink_head *, struct ChildSink *);
#ifdef __OpenBSD__
static void logger_child_unveil(void);
#endif
static int logger_child_open_file(const char *filepath, int dirfd,
        const char *file_basename);
static void logger_resend_sinks(void);
static void logger_health_check_cb(struct ev_loop *, struct ev_timer *, int);
static void logger_check_soon(void);
static void logger_check_in(double);
static int logger_send_ping(void);
static int logger_check_pong(void);

static void __attribute__((noreturn))
logger_child_exit(int status) {
    ipc_crypto_state_clear(&logger_crypto_child);
    _exit(status);
}

#define LOGGER_CMD_NEW_SINK       1U
#define LOGGER_CMD_LOG            2U
#define LOGGER_CMD_REOPEN         3U
#define LOGGER_CMD_DROP           4U
#define LOGGER_CMD_PRIVILEGES     6U
#define LOGGER_CMD_PING           7U
#define LOGGER_CMD_PONG           8U

#define LOGGER_IPC_CHANNEL_ID 0x4c4f4752u /* LOGR */
#define LOGGER_IPC_MAX_PAYLOAD (64 * 1024)

#define LOGGER_IPC_MAX_FRAME (IPC_CRYPTO_OVERHEAD + \
        sizeof(struct logger_ipc_header) + LOGGER_IPC_MAX_PAYLOAD)

struct logger_privileges_payload {
    uint32_t uid;
    uint32_t gid;
};

struct logger_ipc_header {
    uint32_t type;
    uint32_t sink_id;
    uint32_t arg0;
    uint32_t arg1;
    uint32_t arg2;
    uint32_t payload_len;
};

#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
/* Set once the startup has limited the rights on the IPC socket, so the
 * socket of a restarted logger gets the same limits. */
static int logger_rights_limited = 0;
#endif

static int logger_process_initialized = 0;
/* Set when sniproxy will daemonize: the logger is forked before that,
 * and must not keep the standard output and error of whoever started
 * sniproxy open, as a shell capturing them would wait for it. */
static int logger_child_null_stdio = 0;
/* What every helper runs right after it is forked, see
 * logger_set_fork_child_hook() */
static void (*fork_child_hook)(void);
static struct ChildSink_head child_sink_head = SLIST_HEAD_INITIALIZER(child_sink_head);
/* Set once the child can no longer connect to the syslog socket, so the
 * connection it opened before must be kept. */
static int logger_child_syslog_pinned = 0;

struct Logger *
new_syslog_logger(const char *facility) {
    ensure_logger_process();

    struct Logger *logger = calloc(1, sizeof(struct Logger));
    if (logger == NULL) {
        err("%s: calloc", __func__);
    } else {
        logger->sink = obtain_syslog_sink();
        if (logger->sink == NULL) {
            free(logger);
            return NULL;
        }
        int facility_number = lookup_syslog_facility(facility);

        logger->priority = LOG_DEBUG;
        logger->facility = facility_number >= 0 ? facility_number : LOG_USER;
        logger->reference_count = 0;

        log_sink_ref_get(logger->sink);
    }

    return logger;
}

struct Logger *
new_file_logger(const char *filepath) {
    ensure_logger_process();

    struct Logger *logger = calloc(1, sizeof(struct Logger));
    if (logger == NULL) {
        err("%s: calloc", __func__);
    } else {
        logger->sink = obtain_file_sink(filepath);
        if (logger->sink == NULL) {
            free(logger);
            return NULL;
        }
        logger->priority = LOG_DEBUG;
        logger->facility = 0;
        logger->reference_count = 0;

        log_sink_ref_get(logger->sink);
    }

    return logger;
}

/* Symbolic links followed while opening the directory of a file */
#define DIR_MAX_LINKS 16

/*
 * Read the symbolic link name in the directory dirfd, for root, who only
 * follows one that belongs to root. In a directory that root alone may
 * write to that is all there is to it. In any other, a user could exchange
 * the link between the test of its owner and the reading of it, or have
 * made it as a hard link to a link of root's in another place. So on Linux
 * the link is opened, both are done on that descriptor, and one with a
 * second name is refused. Elsewhere a link in such a directory is not
 * followed. path is what is being opened, for the warnings. Returns the
 * length of the target, -1 with errno set, or -2 when name is no symbolic
 * link.
 */
static ssize_t
read_link_as_root(int dirfd, const char *name, const char *path,
        char *target, size_t size) {
    struct stat st, dir_st;
    int dir_of_root = fstat(dirfd, &dir_st) == 0 && dir_st.st_uid == 0 &&
            (dir_st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
#if defined(__linux__) && defined(O_PATH)
    int link_fd = openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);

    if (link_fd < 0)
        return -1;
    if (fstat(link_fd, &st) < 0 || !S_ISLNK(st.st_mode)) {
        close(link_fd);
        return -2;
    }
#else
    int link_fd = -1;

    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0 ||
            !S_ISLNK(st.st_mode))
        return -2;
    if (!dir_of_root) {
        warn("Refusing %s: %s is a symbolic link in a directory that a "
                "user other than root may write to", path, name);
        errno = EPERM;
        return -1;
    }
#endif

    ssize_t n = -1;
    if (st.st_uid != 0) {
        warn("Refusing %s: %s is a symbolic link not owned by root", path,
                name);
        errno = EPERM;
    } else if (st.st_nlink > 1 && !dir_of_root) {
        warn("Refusing %s: %s is a symbolic link with another name", path,
                name);
        errno = EPERM;
    } else {
        n = link_fd >= 0 ? readlinkat(link_fd, "", target, size - 1) :
                readlinkat(dirfd, name, target, size - 1);
        if (n == 0) {
            errno = ENOENT;
            n = -1;
        }
    }

    if (link_fd >= 0) {
        int saved_errno = errno;
        close(link_fd);
        errno = saved_errno;
    }
    if (n > 0)
        target[n] = '\0';
    return n;
}

/*
 * Open the directory of an absolute path for root, who hands a file in it
 * over to the unprivileged user or creates one there: a symbolic link on
 * the way is only followed when root owns it, see read_link_as_root(), as
 * a user who can write to one of the directories could otherwise replace
 * the next one with a link to a directory of root's and have a file
 * created there. Each directory
 * is opened from the one before with O_NOFOLLOW, so none can be swapped
 * between a check and the open. With trusted_parents, every directory
 * above the last one must also belong to root and be writable by root
 * only, so that the path still leads there when used by name later.
 * Returns a descriptor of the directory and points *file_basename at the
 * last component of path.
 */
int
dir_open_as_root(const char *path, const char **file_basename,
        int trusted_parents) {
    char rest[PATH_MAX], next[PATH_MAX];
    const char *slash = strrchr(path, '/');
    unsigned int links = 0;
    /* Search permission on each directory is enough, as with an open()
     * of the whole path */
#ifdef O_PATH
    int dir_flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
    int dir_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#endif

    if (path[0] != '/' || slash == NULL || slash[1] == '\0' ||
            (size_t)(slash - path) >= sizeof(rest)) {
        errno = EINVAL;
        return -1;
    }
    *file_basename = slash + 1;
    memcpy(rest, path, (size_t)(slash - path));
    rest[slash - path] = '\0';

    int fd = open("/", dir_flags);
    if (fd < 0)
        return -1;

    char *p = rest;
    for (;;) {
        while (*p == '/')
            p++;
        if (*p == '\0')
            return fd;

        char *end = strchr(p, '/');
        if (end != NULL)
            *end = '\0';

        struct stat st;
        if (trusted_parents && (fstat(fd, &st) < 0 || st.st_uid != 0 ||
                    (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)) {
            warn("Refusing %s: a directory on its path may be changed by "
                    "a user other than root", path);
            close(fd);
            errno = EPERM;
            return -1;
        }

        int next_fd = openat(fd, p, dir_flags | O_NOFOLLOW);
        if (next_fd >= 0) {
            close(fd);
            fd = next_fd;
            if (end == NULL)
                return fd;
            p = end + 1;
            continue;
        }

        /* Not a directory, or a symbolic link to follow */
        int saved_errno = errno;
        char target[PATH_MAX];
        ssize_t n = read_link_as_root(fd, p, path, target, sizeof(target));
        if (n > 0 && ++links > DIR_MAX_LINKS) {
            errno = ELOOP;
            n = -1;
        }
        if (n < 0) {
            /* What kept it from being opened says more of what is no
             * link */
            if (n != -2)
                saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }

        /* Carry on with the link's target and what followed the link */
        int len = snprintf(next, sizeof(next), "%s/%s", target,
                end != NULL ? end + 1 : "");
        if (len < 0 || (size_t)len >= sizeof(next)) {
            close(fd);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(rest, next, (size_t)len + 1);
        p = rest;

        if (target[0] == '/') {
            close(fd);
            fd = open("/", dir_flags);
            if (fd < 0)
                return -1;
        }
    }
}

/* Open a log file as root in dirfd. *trusted tells whether no one but
 * root can have put it there: 2 when it was created here, 1 when it is in
 * a directory that only root may write to. An existing file is opened
 * without O_CREAT, so that one appearing between the two opens cannot
 * pass for a new one. */
static int
log_file_open_as_root(int dirfd, const char *name, int flags, mode_t mode,
        int *trusted) {
    for (int tries = 0; tries < 4; tries++) {
        int fd = openat(dirfd, name, flags | O_EXCL, mode);
        if (fd >= 0) {
            if (trusted != NULL)
                *trusted = 2;
            return fd;
        }
        if (errno != EEXIST)
            return -1;

        fd = openat(dirfd, name, flags & ~O_CREAT);
        if (fd >= 0) {
            struct stat dir_st;

            if (trusted != NULL && fstat(dirfd, &dir_st) == 0 &&
                    dir_st.st_uid == 0 &&
                    (dir_st.st_mode & (S_IWGRP | S_IWOTH)) == 0)
                *trusted = 1;
            return fd;
        }
        if (errno != ENOENT)
            return -1;
    }

    return -1;
}

/* Open a log file for appending, relative to dirfd unless it is -1, and
 * fill in st. The file is opened as root at startup and then handed to
 * the unprivileged user, so it must be the regular file named by the
 * path: O_NOFOLLOW refuses a symlink, O_NONBLOCK keeps a FIFO from
 * blocking the open, and a file with more than one link is refused, as a
 * hard link planted in the log directory could name any file on the
 * same filesystem. A link can be removed again between the open and the
 * check, so as root *trusted also tells whether only root can have put
 * the file there: logger_check_file_owners() refuses any other the user
 * does not own. */
static int
log_file_open(int dirfd, const char *path, struct stat *st, int *trusted) {
    mode_t create_mode = log_files_write_only ? 0200 : 0600;
    int open_flags = O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK |
            O_CLOEXEC | O_NOFOLLOW;

    int fd;
    if (dirfd >= 0) {
        fd = openat(dirfd, path, open_flags, create_mode);
    } else if (geteuid() == 0) {
        const char *file_basename;
        int root_dirfd = dir_open_as_root(path, &file_basename, 0);

        if (root_dirfd < 0)
            return -1;
        fd = log_file_open_as_root(root_dirfd, file_basename, open_flags,
                create_mode, trusted);
        int saved_errno = errno;
        close(root_dirfd);
        errno = saved_errno;
    } else {
        fd = open(path, open_flags, create_mode);
    }
    if (fd < 0) {
        /* FreeBSD's way to say that O_NOFOLLOW met a symbolic link */
        if (errno == EMLINK)
            errno = ELOOP;
        return -1;
    }

    if (fstat(fd, st) != 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    if (!S_ISREG(st->st_mode) || st->st_nlink != 1) {
        close(fd);
        errno = S_ISREG(st->st_mode) ? EMLINK : EINVAL;
        return -1;
    }

    return fd;
}

static const char *
log_file_strerror(int error) {
    return error == ELOOP ? "a symbolic link in its path is not followed" :
            strerror(error);
}

/* The permission bits a log file must not have: group and world write,
 * and, once the files are handed over from root to the user sniproxy
 * runs as, the owner's read and execute bits */
static mode_t
log_file_forbidden_mode(void) {
    mode_t forbidden = S_IWGRP | S_IWOTH;

    if (log_files_write_only)
        forbidden |= S_IRUSR | S_IXUSR;

    return forbidden;
}

/* Take away the permissions a log file must not have, as its owner or as
 * root */
static void
log_file_restrict(int fd, mode_t mode, const char *filepath) {
    if ((mode & log_file_forbidden_mode()) != 0 &&
            fchmod(fd, (mode & 07777) & ~log_file_forbidden_mode()) < 0)
        warn("Failed to restrict permissions on log file %s: %s",
                filepath, strerror(errno));
}

/* A stream that writes line by line to fd, which is closed on failure */
static FILE *
log_file_stream(int fd) {
    FILE *file = fdopen(fd, "a");

    if (file == NULL) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return NULL;
    }
    setvbuf(file, NULL, _IOLBF, 0);

    return file;
}

/* Open a log file defensively and verify the fd still refers to the on-disk path.
 * This limits TOCTOU exposure between open() and validation by rejecting
 * mismatched inode/device pairs or non-regular files. */
static FILE *
open_log_file_checked(const char *filepath) {
    struct stat st_fd;
    int fd = log_file_open(-1, filepath, &st_fd, NULL);
    if (fd < 0)
        return NULL;

    /* Ensure the path we opened still refers to the same inode to block
     * post-open symlink/hardlink swaps. */
    struct stat st_path;
    int saved_errno = 0;
    if (lstat(filepath, &st_path) != 0)
        saved_errno = errno;
    else if (!S_ISREG(st_path.st_mode) ||
            st_fd.st_dev != st_path.st_dev ||
            st_fd.st_ino != st_path.st_ino)
        /* errno is left from earlier calls, so name the replacement */
        saved_errno = ESTALE;
    if (saved_errno != 0) {
        close(fd);
        errno = saved_errno;
        return NULL;
    }

    FILE *file = log_file_stream(fd);
    if (file == NULL)
        return NULL;

    /* The pledge no longer lets the logger take it away */
    if (!logger_parent_pledged)
        log_file_restrict(fd, st_fd.st_mode, filepath);
    else if (log_files_write_only && (st_fd.st_mode & S_IRUSR) != 0)
        warn("Log file %s can be read by the user sniproxy runs as, have "
                "the log rotation create it with mode 0200 or 0240",
                filepath);

    return file;
}

void
reopen_loggers(void) {
    struct LogSink *sink;

    /* First in a reload, which shares one second to wait for the logger */
    logger_control_waited = 0.0;

    /* A file system that hangs and has stopped the logger would stop this
     * process as well */
    logger_reopen_wanted = logger_unresponsive;
    if (logger_reopen_wanted)
        return;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_SYSLOG) {
            if (logger_process_enabled) {
                if (send_logger_reopen(sink, -1) < 0) {
                    int saved_errno = errno;
                    disable_logger_process();
                    err("failed to reopen syslog sink: %s",
                            strerror(saved_errno));
                }
            } else {
                closelog();
                openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
            }
        } else if (sink->type == LOG_SINK_FILE) {
            if (logger_process_enabled) {
                int fd_for_child = -1;

                /* A file this process opened itself is still reachable
                 * once the filesystem is locked: on OpenBSD its path is
                 * unveiled and the main process keeps wpath and cpath.
                 * The child gets the new file too, as it may be unable
                 * to open it, in FreeBSD capability mode for a file
                 * first named by a reload. */
                if (sink->fd_owned) {
                    FILE *file = open_log_file_checked(sink->filepath);
                    if (file == NULL) {
                        /* Keep the current mirror open rather than
                         * silently losing the fallback sink. The logger
                         * process still tries to open the new file. */
                        err("failed to reopen log file %s: %s; should the "
                                "logger process be replaced, the next one "
                                "goes on with the current file",
                                sink->filepath, log_file_strerror(errno));
                    } else {
                        fclose(sink->fd);
                        sink->fd = file;
                        fd_for_child = logger_dup_for_child(file);
                    }
                }
                /* send_logger_reopen always closes fd_for_child */
                if (send_logger_reopen(sink, fd_for_child) < 0) {
                    int saved_errno = errno;
                    disable_logger_process();
                    err("failed to request reopen for log file %s: %s",
                            sink->filepath, strerror(saved_errno));
                }
            } else if (sink->fd_owned) {
                FILE *file = open_log_file_checked(sink->filepath);
                if (file == NULL) {
                    /* Only swap when reopen produced a new file;
                     * closing the working sink here would silently
                     * disable logging until a later reopen succeeds. */
                    err("failed to reopen log file %s: %s; "
                            "keeping current file",
                            sink->filepath, log_file_strerror(errno));
                } else {
                    fclose(sink->fd);
                    sink->fd = file;
                }
            }
        }
        sink = SLIST_NEXT(sink, entries);
    }
}

void
logger_for_each_file_sink(void (*callback)(const char *, void *), void *userdata) {
    struct LogSink *sink;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_FILE)
            callback(sink->filepath, userdata);
        sink = SLIST_NEXT(sink, entries);
    }
}

/* Whether files handed over by root lose their owner's read permission */
int
logger_files_write_only(void) {
    return log_files_write_only;
}

/* Whether a start as root may write to logger before the log file owner
 * check: syslog and standard error always, a file only when it was found
 * in a directory only root may write to. One created by this start is
 * left empty, to be removed if the start fails. */
int
logger_writable_before_owner_check(const struct Logger *logger) {
    return logger == NULL || logger->sink == NULL ||
            logger->sink->type != LOG_SINK_FILE || logger->sink->trusted == 1;
}

/* Whether the file st describes was created by this start under another
 * path, as when two log paths name it through a symlinked directory */
static int
log_file_created_here(const struct stat *st) {
    struct LogSink *sink;

    SLIST_FOREACH(sink, &sinks, entries) {
        struct stat created;

        if (sink->type == LOG_SINK_FILE && sink->fd != NULL &&
                sink->trusted == 2 && fstat(fileno(sink->fd), &created) == 0 &&
                created.st_dev == st->st_dev && created.st_ino == st->st_ino)
            return 1;
    }

    return 0;
}

/* After a start as root, whether the log files may be handed over to uid:
 * each must have been created here, be in a directory only root may write
 * to, or be owned by uid already. Any other file at a log path, such as a
 * hard link to a file of root's planted by a user who can write to the
 * directory, is refused before anything is written to it. */
int
logger_check_file_owners(uid_t uid) {
    struct LogSink *sink;

    SLIST_FOREACH(sink, &sinks, entries) {
        struct stat st;

        if (sink->type != LOG_SINK_FILE || sink->fd == NULL ||
                !sink->fd_owned || sink->trusted)
            continue;
        if (fstat(fileno(sink->fd), &st) != 0) {
            err("Unable to check log file %s: %s", sink->filepath,
                    strerror(errno));
            return -1;
        }
        if (st.st_uid != uid && !log_file_created_here(&st)) {
            err("Log file %s is owned by uid %u, not by the user sniproxy "
                    "runs as: remove it or change its owner",
                    sink->filepath, (unsigned int)st.st_uid);
            return -1;
        }
    }

    return 0;
}

void
logger_chown_files(uid_t uid, gid_t gid) {
    struct LogSink *sink;

    /* Inherited by the logger processes forked from now on */
    log_files_write_only = 1;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_FILE && sink->fd != NULL && sink->fd_owned) {
            int fd = fileno(sink->fd);
            struct stat st;

            /* One the user already owns keeps its group, which root may
             * have changed to let its members read the log */
            if (fd >= 0 && (fstat(fd, &st) < 0 || st.st_uid != uid) &&
                    fchown(fd, uid, gid) < 0)
                warn("Failed to chown log file %s: %s",
                        sink->filepath, strerror(errno));
        }
        sink = SLIST_NEXT(sink, entries);
    }
}

/* Called once the user the log files were handed to is the only one
 * left: as their owner it may take their read permission away, which
 * root could only do with CAP_FOWNER, missing from the systemd unit. */
void
logger_restrict_files(void) {
    struct LogSink *sink;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_FILE && sink->fd != NULL && sink->fd_owned) {
            int fd = fileno(sink->fd);
            struct stat st;

            if (fd >= 0 && fstat(fd, &st) == 0)
                log_file_restrict(fd, st.st_mode, sink->filepath);
        }
        sink = SLIST_NEXT(sink, entries);
    }
}

int
logger_drop_privileges(uid_t uid, gid_t gid) {
    logger_priv_uid = uid;
    logger_priv_gid = gid;
    logger_priv_recorded = 1;

    if (!logger_process_enabled)
        return 0;

    return logger_send_privileges(uid, gid);
}

void
set_default_logger(struct Logger *new_logger) {
    struct Logger *old_default_logger = default_logger;

    if (new_logger == NULL) {
        /* Back to standard error, as without an error_log block */
        default_logger = NULL;
        init_default_logger();
        if (default_logger == NULL) {
            default_logger = old_default_logger;
            err("No memory to log to standard error, keeping the old log");
            return;
        }
    } else {
        default_logger = logger_ref_get(new_logger);
    }
    logger_ref_put(old_default_logger);
}

void
set_logger_priority(struct Logger *logger, int priority) {
    if (logger == NULL)
        return;
    if (priority < LOG_EMERG || priority > LOG_DEBUG)
        return;
    logger->priority = priority;
}

void
logger_ref_put(struct Logger *logger) {
    if (logger == NULL)
        return;

    if (logger->reference_count <= 0)
        return;
    logger->reference_count--;
    if (logger->reference_count == 0)
        free_logger(logger);
}

struct Logger *
logger_ref_get(struct Logger *logger) {
    if (logger == NULL)
        return NULL;

    if (logger->reference_count == INT_MAX) {
        err("%s: reference_count overflow", __func__);
        return logger;
    }
    logger->reference_count++;

    return logger;
}

static void
free_logger(struct Logger *logger) {
    if (logger == NULL)
        return;

    log_sink_ref_put(logger->sink);
    logger->sink = NULL;

    free(logger);
}

void
log_msg(struct Logger *logger, int priority, const char *format, ...) {
    va_list args;

    va_start(args, format);
    vlog_msg(logger, priority, format, args);
    va_end(args);
}

void
fatal(const char *format, ...) {
    va_list args;

    init_default_logger();

    va_start(args, format);
    vlog_msg(default_logger, LOG_CRIT, format, args);
    va_end(args);

    logger_process_shutdown();

    exit(EXIT_FAILURE);
}

void
err(const char *format, ...) {
    va_list args;

    init_default_logger();

    va_start(args, format);
    vlog_msg(default_logger, LOG_ERR, format, args);
    va_end(args);
}

void
warn(const char *format, ...) {
    va_list args;

    init_default_logger();

    va_start(args, format);
    vlog_msg(default_logger, LOG_WARNING, format, args);
    va_end(args);
}

void
notice(const char *format, ...) {
    va_list args;

    init_default_logger();

    va_start(args, format);
    vlog_msg(default_logger, LOG_NOTICE, format, args);
    va_end(args);
}

void
info(const char *format, ...) {
    va_list args;

    init_default_logger();

    va_start(args, format);
    vlog_msg(default_logger, LOG_INFO, format, args);
    va_end(args);
}

void
debug(const char *format, ...) {
    va_list args;

    init_default_logger();

    va_start(args, format);
    vlog_msg(default_logger, LOG_DEBUG, format, args);
    va_end(args);
}

/* Returns where a message that was lost has been counted, or NULL */
static unsigned long *
vlog_msg(struct Logger *logger, int priority, const char *format, va_list args) {
    if (logger == NULL)
        return NULL;

    if (priority > logger->priority)
        return NULL;

    /* What forwarding logs itself goes to syslog */
    static int forwarding = 0;
    if (log_forward != NULL && logger == default_logger && !forwarding) {
        char text[1024];
        va_list args_copy;

        va_copy(args_copy, args);
        size_t text_len = format_log_payload(text, sizeof(text), format,
                args_copy, 0);
        va_end(args_copy);
        if (text_len > 1) {
            /* Without the new line format_log_payload() ends it with */
            forwarding = 1;
            int rc = log_forward(priority, text, text_len - 1);
            forwarding = 0;
            if (rc == 0)
                return NULL;
        }
    }

    char buffer[1024];
    size_t payload_len = 0;
    int have_payload = 0;
    const int need_payload = logger_requires_payload(logger);

    if (need_payload) {
        va_list args_copy;
        va_copy(args_copy, args);
        int with_timestamp = logger->sink->type != LOG_SINK_SYSLOG;
        payload_len = format_log_payload(buffer, sizeof(buffer), format,
                args_copy, with_timestamp);
        va_end(args_copy);
        if (payload_len > 0)
            have_payload = 1;
    }

    if (logger_process_enabled && have_payload &&
            logger->sink->type != LOG_SINK_STDERR) {
        if (send_logger_log(logger, priority, buffer, payload_len) == 0) {
            report_logger_dropped();
            return NULL;
        }

        if (ipc_crypto_send_may_retry(errno)) {
            /* Socket buffer temporarily full under heavy logging, or no
             * kernel memory. Drop this message rather than killing the
             * logger child process, and count it. */
            logger_dropped++;
            return &logger_dropped;
        }

        disable_logger_process();
    }

    if (logger_unresponsive && logger->sink->type != LOG_SINK_STDERR) {
        logger_dropped++;
        /* Once it is gone there is no reason to wait with another one */
        if (logger_stuck_sock >= 0 && !logger_is_stuck())
            logger_check_in(0.0);
        return &logger_dropped;
    }

    if (logger->sink->type == LOG_SINK_SYSLOG) {
        if (!syslog_has_room()) {
            logger_dropped++;
            return &logger_dropped;
        }
        vsyslog(logger->facility | priority, format, args);
        report_logger_dropped();
    } else if (logger->sink->fd != NULL && have_payload) {
        return write_line(fileno(logger->sink->fd), &logger->sink->loss,
                buffer, payload_len);
    }

    return NULL;
}

/* For reports of lost messages: a warning, or as severe as the error log
 * asks for, so that its priority never hides them */
static int
report_priority(void) {
    return default_logger != NULL && default_logger->priority < LOG_WARNING ?
            default_logger->priority : LOG_WARNING;
}

/* Say how many messages were lost, once they go through again */
static void
report_dropped(unsigned long *count, const char *format, ...) {
    unsigned long dropped = *count;
    va_list args;

    if (dropped == 0)
        return;

    *count = 0;
    init_default_logger();
    va_start(args, format);
    unsigned long *lost = vlog_msg(default_logger, report_priority(), format,
            args);
    va_end(args);
    /* The report was lost as well: those it told of count in its place */
    if (lost != NULL)
        *lost += dropped - 1;
}

static void
report_logger_dropped(void) {
    report_dropped(&logger_dropped, "%lu log messages were dropped while "
            "the logger process or syslog could not take them",
            logger_dropped);
}

/* On Linux syslog() waits for a daemon that has stopped reading. Without a
 * logger process that would stop this one, so ask first. Elsewhere such a
 * line is lost without a wait. Each line leaves from a new socket: what the
 * last one sent and nobody has read yet would count against it. */
static int
syslog_has_room(void) {
    int room = 1;
#ifdef __linux__
    struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = _PATH_LOG };
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

    if (fd < 0)
        return 1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };

        room = poll(&pfd, 1, 0) != 0;
        if (room) {
            closelog();
            openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
        }
    }
    close(fd);
#endif
    return room;
}

/* In a new helper process: the main process reports the lines it lost */
static void
logger_forget_losses(void) {
    struct LogSink *sink;

    logger_dropped = 0;
    SLIST_FOREACH(sink, &sinks, entries)
        memset(&sink->loss, 0, sizeof(sink->loss));
}

/* On Linux and FreeBSD poll() finds room in a terminal that has less than a
 * line needs, and the write then waits for its reader. Opened once more it
 * does not wait, and the shell's own descriptors stay as they are. */
void
logger_open_terminal_again(void) {
    const char *name = isatty(STDERR_FILENO) ? ttyname(STDERR_FILENO) : NULL;

    if (name == NULL)
        return;

    int fd = open(name, O_WRONLY | O_NOCTTY | O_NONBLOCK);
    if (fd >= 0) {
        (void)dup2(fd, STDERR_FILENO);
        close(fd);
    }
}

static void
init_default_logger(void) {
    struct Logger *logger = NULL;

    if (default_logger != NULL)
        return;

    if (initializing)
        return;

    initializing = 1;

    ensure_logger_process();

    logger = calloc(1, sizeof(struct Logger));
    if (logger != NULL) {
        logger->sink = obtain_stderr_sink();
        if (logger->sink == NULL) {
            free(logger);
            initializing = 0;
            return;
        }
        logger->priority = LOG_DEBUG;
        logger->facility = 0;
        logger->reference_count = 0;

        log_sink_ref_get(logger->sink);
    }

    if (logger == NULL) {
        initializing = 0;
        return;
    }

    if (!logger_process_initialized) {
        atexit(free_at_exit);
        logger_process_initialized = 1;
    }

    default_logger = logger_ref_get(logger);
    initializing = 0;
}

static void
free_at_exit(void) {
    logger_ref_put(default_logger);
    default_logger = NULL;
    logger_process_shutdown();
}

static int
lookup_syslog_facility(const char *facility) {
    static const struct {
        const char *name;
        int number;
    } facilities[] = {
        { "auth",   LOG_AUTH },
        { "cron",   LOG_CRON },
        { "daemon", LOG_DAEMON },
        { "ftp",    LOG_FTP },
        { "local0", LOG_LOCAL0 },
        { "local1", LOG_LOCAL1 },
        { "local2", LOG_LOCAL2 },
        { "local3", LOG_LOCAL3 },
        { "local4", LOG_LOCAL4 },
        { "local5", LOG_LOCAL5 },
        { "local6", LOG_LOCAL6 },
        { "local7", LOG_LOCAL7 },
        { "mail",   LOG_MAIL },
        { "news",   LOG_NEWS },
        { "user",   LOG_USER },
        { "uucp",   LOG_UUCP },
    };

    if (facility == NULL)
        return LOG_USER;

    for (size_t i = 0; i < sizeof(facilities) / sizeof(facilities[0]); i++)
        if (strcasecmp(facilities[i].name, facility) == 0)
            return facilities[i].number;

    return -1;
}

int
logger_syslog_facility_valid(const char *facility) {
    return facility != NULL && lookup_syslog_facility(facility) >= 0;
}

static struct LogSink *
obtain_stderr_sink(void) {
    struct LogSink *sink;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_STDERR)
            return sink;
        sink = SLIST_NEXT(sink, entries);
    }

    sink = calloc(1, sizeof(struct LogSink));
    if (sink != NULL) {
        sink->type = LOG_SINK_STDERR;
        sink->fd = stderr;
        sink->id = next_sink_id++;

        SLIST_INSERT_HEAD(&sinks, sink, entries);
    }

    return sink;
}

static struct LogSink *
obtain_syslog_sink(void) {
    struct LogSink *sink;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_SYSLOG)
            return sink;
        sink = SLIST_NEXT(sink, entries);
    }

    sink = calloc(1, sizeof(struct LogSink));
    if (sink == NULL) {
        err("%s: calloc", __func__);
    } else {
        sink->type = LOG_SINK_SYSLOG;
        sink->id = next_sink_id++;

        if (!logger_process_enabled)
            openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);

        SLIST_INSERT_HEAD(&sinks, sink, entries);

        if (logger_process_enabled) {
            if (send_logger_new_sink(sink, -1) < 0) {
                int saved_errno = errno;
                disable_logger_process();
                err("failed to register syslog sink with logger process: %s",
                        strerror(saved_errno));
            }
        }
    }

    return sink;
}

static struct LogSink *
obtain_file_sink(const char *filepath) {
    struct LogSink *sink;

    if (filepath == NULL)
        return NULL;

    sink = SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_FILE &&
                strcmp(sink->filepath, filepath) == 0)
            return sink;
        sink = SLIST_NEXT(sink, entries);
    }

    sink = calloc(1, sizeof(struct LogSink));
    if (sink == NULL) {
        err("%s: calloc", __func__);
        return NULL;
    }

    sink->type = LOG_SINK_FILE;
    sink->filepath = strdup(filepath);
    if (sink->filepath == NULL) {
        int saved_errno = errno;
        free(sink);
        errno = saved_errno;
        err("Failed to duplicate log file path: %s", filepath);
        return NULL;
    }
    sink->id = next_sink_id++;

    int fd_for_child = -1;

    if (!logger_parent_fs_locked) {
        struct stat st;

        /* Ended by a signal before it hands its log files over, a start as
         * root would leave files of root's that the next start refuses.
         * main() lets the signals through again. */
        if (geteuid() == 0 && !log_files_write_only) {
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGTERM);
            sigaddset(&mask, SIGINT);
            (void)sigprocmask(SIG_BLOCK, &mask, NULL);
        }

        int fd = log_file_open(-1, filepath, &st, &sink->trusted);
        if (fd < 0) {
            int saved_errno = errno;
            free((char *)sink->filepath);
            free(sink);
            errno = saved_errno;
            if (saved_errno == EINVAL)
                err("Refusing to write to non-regular log file: %s", filepath);
            else
                err("Failed to open new log file %s: %s", filepath,
                        log_file_strerror(saved_errno));
            return NULL;
        }

        /* As root, not before logger_check_file_owners() accepted it */
        if (!logger_parent_pledged && (geteuid() != 0 || sink->trusted))
            log_file_restrict(fd, st.st_mode, filepath);

        FILE *file = log_file_stream(fd);
        if (file == NULL) {
            int saved_errno = errno;
            free((char *)sink->filepath);
            free(sink);
            errno = saved_errno;
            err("Failed to associate stream with log file: %s", filepath);
            return NULL;
        }

        sink->fd = file;
    } else {
        /* Only the paths named at the start can still be opened */
        sink->fd = open_log_file_checked(filepath);
        if (sink->fd == NULL)
            warn("Log file %s cannot be opened before a restart, what goes "
                    "to it is lost until then: %s",
                    filepath, strerror(errno));
    }
    sink->fd_owned = sink->fd != NULL;

    if (logger_process_enabled) {
        if (sink->fd != NULL &&
                (fd_for_child = logger_dup_for_child(sink->fd)) < 0) {
            int saved_errno = errno;
            fclose(sink->fd);
            free((char *)sink->filepath);
            free(sink);
            errno = saved_errno;
            err("Failed to duplicate log file descriptor: %s", filepath);
            return NULL;
        }
        /* send_logger_new_sink always closes fd_for_child */
        if (send_logger_new_sink(sink, fd_for_child) < 0) {
            int saved_errno = errno;
            /* Fall back to in-process logging, which also gets the
             * message instead of the logger that failed */
            disable_logger_process();
            err("Failed to register log file %s with logger process: %s", filepath,
                    strerror(saved_errno));
        }
    }

    if (!logger_process_enabled && sink->fd == NULL) {
        /* Once the filesystem is locked, a path named at startup is still
         * unveiled to this process, but one first named by a reload is
         * not, and only standard error is left for it */
        FILE *file = open_log_file_checked(filepath);
        if (file != NULL) {
            sink->fd = file;
            sink->fd_owned = 1;
        } else {
            sink->fd = stderr;
        }
    }

    SLIST_INSERT_HEAD(&sinks, sink, entries);

    return sink;
}

static struct LogSink *
log_sink_ref_get(struct LogSink *sink) {
    if (sink == NULL)
        return NULL;

    if (sink->reference_count == INT_MAX) {
        err("%s: reference_count overflow", __func__);
        return sink;
    }
    sink->reference_count++;

    return sink;
}

static void
log_sink_ref_put(struct LogSink *sink) {
    if (sink == NULL)
        return;

    if (sink->reference_count <= 0)
        return;
    sink->reference_count--;
    if (sink->reference_count == 0)
        free_sink(sink);
}

/* A log file a start as root created and dropped before handing it over,
 * as when the configuration turns out invalid, would stay owned by root,
 * and the next start would refuse it: remove it while it is empty and
 * still the file at its path. */
static void
log_file_remove_unused(struct LogSink *sink) {
    const char *file_basename;
    struct stat st_fd, st_path;

    if (sink->trusted != 2 || log_files_write_only || geteuid() != 0 ||
            sink->fd == NULL || fstat(fileno(sink->fd), &st_fd) != 0 ||
            st_fd.st_size != 0)
        return;

    int dirfd = dir_open_as_root(sink->filepath, &file_basename, 0);
    if (dirfd < 0)
        return;
    if (fstatat(dirfd, file_basename, &st_path, AT_SYMLINK_NOFOLLOW) == 0 &&
            st_path.st_dev == st_fd.st_dev && st_path.st_ino == st_fd.st_ino)
        (void)unlinkat(dirfd, file_basename, 0);
    close(dirfd);
}

static void
free_sink(struct LogSink *sink) {
    SLIST_REMOVE(&sinks, sink, LogSink, entries);

    /* The logger process was never told of standard error */
    if (logger_process_enabled && sink->type != LOG_SINK_STDERR &&
            send_logger_drop(sink) < 0)
        disable_logger_process();

    if (sink->type == LOG_SINK_SYSLOG) {
        if (!logger_process_enabled)
            closelog();
    } else if (sink->type == LOG_SINK_FILE) {
        if (sink->fd_owned) {
            log_file_remove_unused(sink);
            fclose(sink->fd);
        }
        free((char *)sink->filepath);
    }

    free(sink);
}

static int
logger_requires_payload(const struct Logger *logger) {
    if (logger_process_enabled)
        return 1;

    return logger->sink->type != LOG_SINK_SYSLOG;
}

static size_t
format_log_payload(char *buffer, size_t buffer_len, const char *format,
        va_list args, int with_timestamp) {
    if (buffer == NULL || buffer_len < 3)
        return 0;

    size_t len = with_timestamp ? timestamp(buffer, buffer_len) : 0;
    size_t remaining = buffer_len > len ? buffer_len - len : 0;

    int written = vsnprintf(buffer + len, remaining, format, args);
    if (written < 0)
        return 0;

    size_t total = len + (size_t)written;
    if (total >= buffer_len)
        total = buffer_len - 1;
    if (total + 2 >= buffer_len)
        total = buffer_len - 2;
    buffer[total++] = '\n';
    buffer[total] = '\0';

    return total;
}

static size_t
timestamp(char *dst, size_t dst_len) {
    /* Uses time() because the ev_loop is not available in the
     * logger formatting path without a significant refactor. */
    time_t now = time(NULL);
    static struct {
        time_t when;
        char string[32];
        size_t len;
    } timestamp_cache = { .when = 0, .string = {'\0'}, .len = 0 };

    if (now != timestamp_cache.when) {
#ifdef RFC3339_TIMESTAMP
        struct tm *tmp = gmtime(&now);
#else
        struct tm *tmp = localtime(&now);
#endif
        if (tmp == NULL) {
            timestamp_cache.len = 0;
            timestamp_cache.string[0] = '\0';
        } else {
#ifdef RFC3339_TIMESTAMP
            timestamp_cache.len = strftime(timestamp_cache.string,
                    sizeof(timestamp_cache.string), "%FT%TZ ", tmp);
#else
            timestamp_cache.len = strftime(timestamp_cache.string,
                    sizeof(timestamp_cache.string), "%F %T ", tmp);
#endif
        }

        timestamp_cache.when = now;
    }

    if (dst_len == 0)
        return 0;

    size_t copy_len = timestamp_cache.len;
    if (copy_len > sizeof(timestamp_cache.string) - 1)
        copy_len = sizeof(timestamp_cache.string) - 1;

    if (copy_len >= dst_len)
        copy_len = dst_len - 1;

    memcpy(dst, timestamp_cache.string, copy_len);
    dst[copy_len] = '\0';

    return copy_len;
}

/* poll() may find room for less than a line, and the write of a whole one
 * then waits for the reader: a pipe on OpenBSD has room for PIPE_BUF bytes,
 * a socket on FreeBSD for a single one */
static ssize_t
write_stderr(const char *text, size_t len) {
    if (!stderr_has_room()) {
        errno = EAGAIN;
        return -1;
    }

    ssize_t n = send(STDERR_FILENO, text, len, MSG_DONTWAIT);
    if (n < 0 && errno == ENOTSOCK)
        n = write(STDERR_FILENO, text, len > PIPE_BUF ? PIPE_BUF : len);

    return n;
}

/* Returns how much was written; errno says why it was not all */
static size_t
write_all(int fd, const char *text, size_t len) {
    size_t done = 0;

    while (done < len) {
        ssize_t n = fd == STDERR_FILENO ?
                write_stderr(text + done, len - done) :
                write(fd, text + done, len - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        done += (size_t)n;
    }

    return done;
}

/* For what goes to no log. It is lost when there is no room for it. */
void
write_to_stderr(const char *text) {
    (void)write_all(STDERR_FILENO, text, strlen(text));
}

/* Whether a file was emptied, or replaced by a new one, since a line was
 * cut in it */
static int
file_is_empty(int fd) {
    struct stat st;

    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0;
}

/* Write a line to a log. One that cannot be written is counted, and the
 * count written on a line of its own before the next one that can. Returns
 * the count when this line is in it, or NULL. */
static unsigned long *
write_line(int fd, struct LogLoss *loss, const char *text, size_t len) {
    if (loss->lines > 0) {
        char report[256];
        size_t cut = loss->cut && !file_is_empty(fd);

        report[0] = '\n';
        size_t used = cut + timestamp(report + cut, sizeof(report) - cut);
        int n = snprintf(report + used, sizeof(report) - used,
                "%lu log messages could not be written: %s\n",
                loss->lines, loss->error == EAGAIN ?
                "nobody reads them" : strerror(loss->error));
        if (n > 0 && (size_t)n < sizeof(report) - used)
            used += (size_t)n;

        size_t done = write_all(fd, report, used);
        if (done < used) {
            loss->error = errno;
            /* With nothing but the new line the log ends in a whole one */
            if (done > 0)
                loss->cut = done > cut;
            loss->lines++;
            return &loss->lines;
        }
        loss->lines = 0;
        loss->cut = 0;
    }

    size_t done = write_all(fd, text, len);
    if (done < len) {
        loss->error = errno;
        loss->lines++;
        loss->cut = done > 0;
        return &loss->lines;
    }

    return NULL;
}

static void
disable_logger_process(void) {
    if (!logger_process_enabled && logger_sock < 0) {
        logger_process_failed = 1;
        return;
    }

    int peer_alive = logger_peer_alive(logger_sock);

    if (peer_alive) {
        /* Not killed yet, and never waited for, see logger_is_stuck().
         * One stopped before it gave up root cannot be killed: it exits
         * by itself at the end of its input once it runs again. */
        logger_stuck_sock = logger_sock;
        (void)shutdown(logger_stuck_sock, SHUT_WR);
        logger_unresponsive = 1;
    } else if (logger_sock >= 0) {
        close(logger_sock);
    }
    logger_sock = -1;

    if (logger_pid > 0) {
        int status;
        int wr = waitpid(logger_pid, &status, WNOHANG);
        if (wr > 0)
            helper_report_status(logger_pid, status);
        /* Not a child: a daemon forks its first logger before
         * daemonize(). While it holds its end of the socket the pid is
         * still its own; init reaps it, and libev a child. */
        if (wr == 0 || (wr < 0 && errno == ECHILD && peer_alive))
            kill(logger_pid, SIGKILL);
        /* Otherwise libev already reaped the child, or it is gone;
         * sending SIGKILL to logger_pid would target whatever process
         * the kernel later allocated that PID to. */
        logger_pid = -1;
    }

    logger_process_enabled = 0;
    logger_process_failed = 1;
    logger_check_soon();

    /* Without an answer nothing is logged here either, see vlog_msg() */
    struct LogSink *sink = logger_unresponsive ? NULL : SLIST_FIRST(&sinks);
    while (sink != NULL) {
        if (sink->type == LOG_SINK_FILE && sink->fd == NULL) {
            /* As in obtain_file_sink(): standard error only for a path
             * the locked filesystem no longer shows this process */
            sink->fd = open_log_file_checked(sink->filepath);
            if (sink->fd != NULL)
                sink->fd_owned = 1;
            else
                sink->fd = stderr;
        } else if (sink->type == LOG_SINK_SYSLOG) {
            openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
        }
        sink = SLIST_NEXT(sink, entries);
    }

    ipc_crypto_state_clear(&logger_crypto_parent);
}

/* A close-on-exec copy of a log file's descriptor to hand to the logger
 * process, or -1. */
static int
logger_dup_for_child(FILE *file) {
    int fd = dup(fileno(file));
    if (fd < 0)
        return -1;

    if (set_cloexec(fd) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}

/* Whether a logger that was killed for not answering is still there */
static int
logger_is_stuck(void) {
    if (logger_stuck_sock >= 0 && !logger_peer_alive(logger_stuck_sock)) {
        close(logger_stuck_sock);
        logger_stuck_sock = -1;
    }

    return logger_stuck_sock >= 0;
}

/* Whether a logger process still holds its end of a socket. */
static int
logger_peer_alive(int sock) {
    if (sock < 0)
        return 0;

    struct pollfd pfd = { .fd = sock, .events = POLLIN };
    int rc = poll(&pfd, 1, 0);
    if (rc < 0 || (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
        return 0;
    if (rc == 0)
        return 1;

    /* Readable: a pending pong, or the end of the stream */
    char byte;
    return recv(sock, &byte, 1, MSG_PEEK | MSG_DONTWAIT) > 0;
}

static int
ensure_logger_process(void) {
    if (logger_process_enabled || logger_process_failed)
        return logger_process_enabled;

    /* A logger just killed is gone in a moment, unless it hangs in a write,
     * where another one would hang like it */
    for (int i = 0; i < 20 && logger_is_stuck(); i++) {
        const struct timespec step = { 0, 1000000L };
        nanosleep(&step, NULL);
    }
    if (logger_is_stuck()) {
        logger_process_failed = 1;
        return 0;
    }

    /* Initialize the IPC master key in the parent before fork, so that the
     * child inherits it */
    if (ipc_crypto_system_init() < 0) {
        logger_process_failed = 1;
        return 0;
    }

    /* Fresh per-instance key salt before fork so the parent and child derive
     * matching keys and a restarted logger never reuses the previous
     * instance's (key, nonce) stream. */
    if (ipc_crypto_prepare_channel(LOGGER_IPC_CHANNEL_ID) < 0) {
        logger_process_failed = 1;
        return 0;
    }

    int sockets[2];
    int socket_type = SOCK_STREAM;
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif

    if (socketpair(AF_UNIX, socket_type, 0, sockets) < 0) {
        logger_process_failed = 1;
        return 0;
    }

    if (set_cloexec(sockets[0]) < 0 || set_cloexec(sockets[1]) < 0) {
        close(sockets[0]);
        close(sockets[1]);
        logger_process_failed = 1;
        return 0;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(sockets[0]);
        close(sockets[1]);
        logger_process_failed = 1;
        return 0;
    } else if (pid == 0) {
        close(sockets[0]);
        int child_fd = fd_child_setup(sockets[1]);
        if (child_fd < 0)
            _exit(EXIT_FAILURE);
        fd_child_lower_limit();
        /* The main process's syslog connection went with its descriptors,
         * unknown to libc, which would use whatever takes its number */
        closelog();
        if (fork_child_hook != NULL)
            fork_child_hook();
        if (logger_child_null_stdio) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
                    dup2(devnull, STDERR_FILENO) < 0)
                _exit(EXIT_FAILURE);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
        logger_child_main(child_fd);
    }

    close(sockets[1]);
    logger_sock = sockets[0];
    logger_control_waited = 0.0;
    logger_pid = pid;
    /* Only the first logger is forked before sniproxy daemonizes; later
     * ones share the main process's /dev/null, and on OpenBSD could not
     * open it once the file system view is locked. */
    logger_child_null_stdio = 0;

    /* Set non-blocking to prevent mainloop stall under heavy logging */
    int flags = fcntl(logger_sock, F_GETFL);
    if (flags >= 0)
        fcntl(logger_sock, F_SETFL, flags | O_NONBLOCK);

    if (ipc_crypto_channel_init(&logger_crypto_parent, LOGGER_IPC_CHANNEL_ID,
                IPC_CRYPTO_ROLE_PARENT) < 0) {
        /* Not err(), to avoid recursion:
         * err() -> init_default_logger() -> ensure_logger_process() */
        write_to_stderr("Failed to initialize logger IPC crypto\n");
        disable_logger_process();
        return 0;
    }
    logger_process_enabled = 1;
    logger_unresponsive = 0;
    logger_resend_sinks();

#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    if (logger_rights_limited)
        logger_parent_capsicum_limit_rights();
#endif

    /* A child started after the privilege drop must tighten its sandbox
     * and pre-connect syslog exactly like the original one did. */
    if (logger_process_enabled && logger_priv_recorded &&
            send_logger_privileges(logger_priv_uid, logger_priv_gid) < 0)
        err("failed to send privileges to restarted logger process: %s",
                strerror(errno));

    return logger_process_enabled;
}

static void
logger_process_shutdown(void) {
    if (!logger_process_enabled)
        return;

    if (logger_sock >= 0) {
        close(logger_sock);
        logger_sock = -1;
    }

    if (logger_pid > 0) {
        /* The child writes everything queued before the end of the stream
         * and exits. Give it up to a second, so that the last messages,
         * such as the reason for a fatal exit, reach the log, and kill it
         * if it is stuck, on filesystem I/O for instance. ECHILD means
         * libev already reaped the child, and its PID must not be
         * signalled, as the kernel may have given it to another process. */
        helper_wait_exit(logger_pid);
    }

    logger_pid = -1;
    logger_process_enabled = 0;
    ipc_crypto_state_clear(&logger_crypto_parent);
}

static int
send_logger_message(const struct logger_ipc_header *header,
        const void *payload, size_t payload_len, int fd_to_send) {
    if (logger_sock < 0) {
        errno = EPIPE;
        return -1;
    }

    static uint8_t frame[LOGGER_IPC_MAX_FRAME];
    size_t total = sizeof(*header) + payload_len;
    uint8_t stack_buf[sizeof(*header) + 1024];
    uint8_t *buf;

    if (total <= sizeof(stack_buf)) {
        buf = stack_buf;
    } else {
        buf = malloc(total);
        if (buf == NULL)
            return -1;
    }

    memcpy(buf, header, sizeof(*header));
    if (payload_len > 0 && payload != NULL)
        memcpy(buf + sizeof(*header), payload, payload_len);

    int rc = ipc_crypto_send_msg(&logger_crypto_parent, logger_sock,
            buf, total, frame, sizeof(frame), fd_to_send);
    if (rc >= 0)
        logger_sent++;

    if (buf != stack_buf)
        free(buf);

    return rc;
}

/* Messages that change what the logger does cannot be dropped like log
 * lines when its socket is full or the kernel has no memory, or the logger
 * would keep writing to a rotated file, or miss a sink. Give the logger a
 * second to make room, and the kernel about a tenth of one; then errno is
 * ETIMEDOUT. */
static int
send_logger_control(const struct logger_ipc_header *header,
        const void *payload, size_t payload_len, int fd_to_send) {
    for (;;) {
        int rc = send_logger_message(header, payload, payload_len,
                fd_to_send);
        if (rc >= 0 || !ipc_crypto_send_may_retry(errno))
            return rc;

        int full = errno == EAGAIN || errno == EWOULDBLOCK;

        /* One sent later has as long as a reload has */
        double start = monotonic_now();
        if (start - logger_control_last > LOGGER_CONTROL_TIMEOUT)
            logger_control_waited = 0.0;
        if (logger_control_waited >= LOGGER_CONTROL_TIMEOUT) {
            errno = ETIMEDOUT;
            return -1;
        }

        /* Linux calls the socket writable only once three quarters of it
         * are free, so try again before that. Without kernel memory it is
         * writable all along: just wait, but not as long, as this may last
         * and all clients wait as well. The clock tells how long a wait was:
         * it takes twice what was asked for on OpenBSD. */
        struct pollfd pfd = {
            .fd = logger_sock, .events = full ? POLLOUT : 0
        };
        (void)poll(&pfd, 1, LOGGER_CONTROL_RETRY_MS);
        logger_control_last = monotonic_now();
        logger_control_waited += full ? logger_control_last - start :
                LOGGER_CONTROL_TIMEOUT / LOGGER_CONTROL_NOMEM_TRIES;
    }
}

static int
send_logger_new_sink(struct LogSink *sink, int fd_to_send) {
    struct logger_ipc_header header = {
        .type = LOGGER_CMD_NEW_SINK,
        .sink_id = sink->id,
        .arg0 = (uint32_t)sink->type,
        /* What this process could not write without a logger */
        .arg1 = (uint32_t)sink->loss.lines,
        .arg2 = (uint32_t)sink->loss.error << 1 | (uint32_t)sink->loss.cut,
        .payload_len = 0,
    };

    const char *payload = NULL;
    if (sink->type == LOG_SINK_FILE)
        payload = sink->filepath;

    if (payload != NULL)
        header.payload_len = (uint32_t)(strlen(payload) + 1);

    int rc = send_logger_control(&header, payload, header.payload_len,
            fd_to_send);

    if (fd_to_send >= 0)
        close(fd_to_send);
    if (rc >= 0)
        memset(&sink->loss, 0, sizeof(sink->loss));

    return rc;
}

static int
send_logger_log(struct Logger *logger, int priority, const char *message,
        size_t len) {
    struct logger_ipc_header header = {
        .type = LOGGER_CMD_LOG,
        .sink_id = logger->sink->id,
        .arg0 = (uint32_t)priority,
        .arg1 = (uint32_t)logger->facility,
        .payload_len = (uint32_t)(len + 1),
    };

    return send_logger_message(&header, message, header.payload_len, -1);
}

static int
send_logger_reopen(struct LogSink *sink, int fd_to_send) {
    struct logger_ipc_header header = {
        .type = LOGGER_CMD_REOPEN,
        .sink_id = sink->id,
        .arg0 = 0,
        .arg1 = 0,
        .payload_len = 0,
    };

    int rc = send_logger_control(&header, NULL, 0, fd_to_send);

    if (fd_to_send >= 0)
        close(fd_to_send);

    return rc;
}

static int
send_logger_drop(struct LogSink *sink) {
    struct logger_ipc_header header = {
        .type = LOGGER_CMD_DROP,
        .sink_id = sink->id,
        .arg0 = 0,
        .arg1 = 0,
        .payload_len = 0,
    };

    return send_logger_control(&header, NULL, 0, -1);
}

static int
send_logger_privileges(uid_t uid, gid_t gid) {
    if (uid > UINT32_MAX || gid > UINT32_MAX) {
        errno = EOVERFLOW;
        return -1;
    }

    struct logger_privileges_payload payload = {
        .uid = (uint32_t)uid,
        .gid = (uint32_t)gid,
    };

    struct logger_ipc_header header = {
        .type = LOGGER_CMD_PRIVILEGES,
        .sink_id = 0,
        .arg0 = 0,
        .arg1 = 0,
        .payload_len = sizeof(payload),
    };

    return send_logger_control(&header, &payload, sizeof(payload), -1);
}

static int
logger_send_privileges(uid_t uid, gid_t gid) {
    int attempt = 0;
    while (attempt < 2) {
        if (send_logger_privileges(uid, gid) == 0)
            return 0;

        int saved_errno = errno;
        if (saved_errno != EPIPE && saved_errno != ECONNRESET) {
            errno = saved_errno;
            return -1;
        }

        if (!logger_restart_child()) {
            errno = saved_errno;
            return -1;
        }
        attempt++;
    }

    errno = EIO;
    return -1;
}

/* The payload stays valid until the next message */
static int
recv_logger_message(int fd, struct logger_ipc_header *header,
        char **payload, int *received_fd) {
    static uint8_t frame[LOGGER_IPC_MAX_FRAME];
    static union {
        struct logger_ipc_header header;
        uint8_t bytes[sizeof(struct logger_ipc_header) +
            LOGGER_IPC_MAX_PAYLOAD];
    } plain;
    size_t plain_len = 0;
    int rc = ipc_crypto_recv_msg(&logger_crypto_child, fd,
            frame, sizeof(frame), plain.bytes, sizeof(plain.bytes),
            &plain_len, received_fd);
    if (rc <= 0)
        return rc;

    if (plain_len < sizeof(*header))
        goto fail_close_fd;

    *header = plain.header;

    size_t data_len = plain_len - sizeof(*header);
    if (data_len != header->payload_len)
        goto fail_close_fd;

    if (data_len > 0) {
        *payload = (char *)plain.bytes + sizeof(*header);

        if (header->type == LOGGER_CMD_NEW_SINK ||
                header->type == LOGGER_CMD_LOG) {
            (*payload)[data_len - 1] = '\0';
        }
    } else {
        *payload = NULL;
    }

    return 1;

fail_close_fd:
    if (*received_fd >= 0) {
        close(*received_fd);
        *received_fd = -1;
    }
    return -1;
}

static struct ChildSink *
child_sink_lookup(struct ChildSink_head *head, uint32_t id) {
    struct ChildSink *sink = SLIST_FIRST(head);

    while (sink != NULL) {
        if (sink->id == id)
            return sink;
        sink = SLIST_NEXT(sink, entries);
    }

    return NULL;
}

static void
child_sink_free(struct ChildSink_head *head, struct ChildSink *sink) {
    SLIST_REMOVE(head, sink, ChildSink, entries);
    if (sink->type == LOG_SINK_FILE && sink->fd >= 0)
        close(sink->fd);
    else if (sink->type == LOG_SINK_SYSLOG && !logger_child_syslog_pinned)
        closelog();
    if (sink->dirfd >= 0)
        close(sink->dirfd);
    free(sink->file_basename);
    free(sink->filepath);
    free(sink);
}

#ifdef __OpenBSD__
/* The logger is forked before the main process locks its unveil view, so
 * it restricts its own to the log files it writes; "c" lets a file moved
 * away by log rotation be created again. The pledge that follows drops
 * the unveil promise, so this runs once. */
static void
logger_child_unveil(void) {
    static int unveiled;
    struct ChildSink *sink;

    if (unveiled)
        return;
    SLIST_FOREACH(sink, &child_sink_head, entries) {
        if (sink->filepath == NULL)
            continue;
        if (unveil(sink->filepath, "wc") == -1) {
            fprintf(stderr, "logger: unveil %s failed: %s\n",
                    sink->filepath, strerror(errno));
            logger_child_exit(EXIT_FAILURE);
        }
    }
    if (unveil(NULL, NULL) == -1) {
        fprintf(stderr, "logger: unveil lock failed: %s\n", strerror(errno));
        logger_child_exit(EXIT_FAILURE);
    }
    unveiled = 1;
}
#endif

/* Drop the permissions a log file must not have, see
 * log_file_forbidden_mode(), when the child's pledge allows it. */
static void
logger_child_restrict_mode(int fd, mode_t mode) {
    if ((mode & log_file_forbidden_mode()) != 0 &&
            !logger_child_reduced_pledge)
        (void)fchmod(fd, (mode & 07777) & ~log_file_forbidden_mode());
}

static int
logger_child_open_file(const char *filepath, int dirfd,
        const char *file_basename) {
    int fd;
    struct stat st;

    if (dirfd >= 0 && file_basename != NULL)
        fd = log_file_open(dirfd, file_basename, &st, NULL);
    else
        fd = log_file_open(-1, filepath, &st, NULL);
    if (fd >= 0)
        logger_child_restrict_mode(fd, st.st_mode);

    return fd;
}

static void
logger_resend_sinks(void) {
    struct LogSink *sink;

    SLIST_FOREACH(sink, &sinks, entries) {
        int fd_for_child = -1;

        /* This process writes to standard error itself */
        if (sink->type == LOG_SINK_STDERR)
            continue;

        /* A file it could not open itself, once the filesystem is locked,
         * may still be one the logger can open */
        if ((sink->fd_owned &&
                    (fd_for_child = logger_dup_for_child(sink->fd)) < 0) ||
                send_logger_new_sink(sink, fd_for_child) < 0) {
            err("failed to register log sink %u with logger process: %s",
                    sink->id, strerror(errno));
            disable_logger_process();
            break;
        }
    }
}

#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
static void
logger_child_sink_init_dirfd(struct ChildSink *sink) {
    char *pathcopy, *dir, *base;

    if (sink->filepath == NULL)
        return;

    /* Extract basename */
    pathcopy = strdup(sink->filepath);
    if (pathcopy == NULL)
        return;
    base = basename(pathcopy);
    sink->file_basename = strdup(base);
    free(pathcopy);
    if (sink->file_basename == NULL)
        return;

    /* Extract dirname and open as directory fd */
    pathcopy = strdup(sink->filepath);
    if (pathcopy == NULL) {
        free(sink->file_basename);
        sink->file_basename = NULL;
        return;
    }
    dir = dirname(pathcopy);
    sink->dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(pathcopy);
    if (sink->dirfd < 0) {
        free(sink->file_basename);
        sink->file_basename = NULL;
    }
}
#endif

static void
logger_child_handle_message(int sockfd, struct logger_ipc_header *header,
        int received_fd, char *payload) {
    struct ChildSink *sink;

    switch (header->type) {
        case LOGGER_CMD_NEW_SINK:
            /* Without the sink its lines would be dropped, and nobody would
             * know. The main process replaces a logger that exits, and
             * hands over its sinks again. */
            sink = calloc(1, sizeof(*sink));
            if (sink == NULL || (payload != NULL &&
                    (sink->filepath = strdup(payload)) == NULL)) {
                fprintf(stderr, "logger: cannot add a log: %s\n",
                        strerror(errno));
                logger_child_exit(EXIT_FAILURE);
            }
            sink->id = header->sink_id;
            sink->type = (int)header->arg0;
            sink->loss.lines = header->arg1;
            sink->loss.error = (int)(header->arg2 >> 1);
            sink->loss.cut = header->arg2 & 1;
            sink->fd = -1;
            sink->dirfd = -1;
            SLIST_INSERT_HEAD(&child_sink_head, sink, entries);

            if (sink->type == LOG_SINK_FILE) {
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
                if (capsicum_available())
                    logger_child_sink_init_dirfd(sink);
#endif
                if (received_fd >= 0)
                    sink->fd = received_fd;
                else if (sink->filepath != NULL)
                    sink->fd = logger_child_open_file(sink->filepath,
                            sink->dirfd, sink->file_basename);
                /* The main process has said so */
                if (sink->fd < 0)
                    child_sink_free(&child_sink_head, sink);
            } else if (sink->type == LOG_SINK_SYSLOG) {
                if (received_fd >= 0)
                    close(received_fd);
                openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
            } else {
                /* Unknown sink type */
                if (received_fd >= 0)
                    close(received_fd);
                child_sink_free(&child_sink_head, sink);
            }
            break;
        case LOGGER_CMD_LOG:
            sink = child_sink_lookup(&child_sink_head, header->sink_id);
            if (sink == NULL)
                break;
            if (sink->type == LOG_SINK_SYSLOG) {
                if (payload != NULL) {
                    /* Strip trailing newline - syslog adds its own */
                    size_t plen = header->payload_len;
                    if (plen >= 2 && payload[plen - 2] == '\n')
                        payload[plen - 2] = '\0';
                    syslog((int)header->arg1 | (int)header->arg0, "%s", payload);
                }
            } else if (sink->fd >= 0 && payload != NULL &&
                    header->payload_len > 0) {
                write_line(sink->fd, &sink->loss, payload,
                        header->payload_len - 1);
            }
            break;
        case LOGGER_CMD_REOPEN:
            sink = child_sink_lookup(&child_sink_head, header->sink_id);
            if (sink == NULL) {
                if (received_fd >= 0)
                    close(received_fd);
                break;
            }
            if (sink->type == LOG_SINK_FILE) {
                int fd = received_fd;
                if (received_fd >= 0) {
                    struct stat st;
                    if (fstat(received_fd, &st) == 0)
                        logger_child_restrict_mode(received_fd, st.st_mode);
                } else if (sink->filepath != NULL) {
                    fd = logger_child_open_file(sink->filepath,
                            sink->dirfd, sink->file_basename);
                }
                /* Only swap if reopen actually produced a new file -
                 * otherwise we would close the working sink and leave
                 * none behind, silently disabling logging. */
                if (fd >= 0) {
                    if (sink->fd >= 0)
                        close(sink->fd);
                    sink->fd = fd;
                }
            } else if (sink->type == LOG_SINK_SYSLOG) {
                if (received_fd >= 0)
                    close(received_fd);
                if (!logger_child_syslog_pinned) {
                    closelog();
                    openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
                }
            } else {
                if (received_fd >= 0)
                    close(received_fd);
            }
            break;
        case LOGGER_CMD_PRIVILEGES:
            if (payload == NULL ||
                    header->payload_len != sizeof(struct logger_privileges_payload))
                break;
#ifdef __OpenBSD__
            /* Before the privileges go: unveil() needs to reach the log
             * files, which may lie in a directory only root can search */
            if (!logger_child_reduced_pledge)
                logger_child_unveil();
#endif
            if (geteuid() == 0) {
                struct logger_privileges_payload *priv =
                        (struct logger_privileges_payload *)payload;
                gid_t gid = (gid_t)priv->gid;
                uid_t uid = (uid_t)priv->uid;
                gid_t groups[1];

                groups[0] = gid;
                log_files_write_only = 1;
                if (setgroups(1, groups) < 0) {
                    fprintf(stderr, "sniproxy logger: setgroups: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                if (setgid(gid) < 0) {
                    fprintf(stderr, "sniproxy logger: setgid: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                if (setuid(uid) < 0) {
                    fprintf(stderr, "sniproxy logger: setuid: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                /* Verify privileges were actually dropped */
                if (getuid() == 0 || geteuid() == 0 ||
                        getgid() == 0 || getegid() == 0) {
                    fprintf(stderr,
                            "sniproxy logger: failed to drop privileges\n");
                    logger_child_exit(EXIT_FAILURE);
                }
                /* setuid() clears the capabilities, unless the securebits
                 * say otherwise */
                if (caps_drop_all() < 0) {
                    fprintf(stderr, "sniproxy logger: capset: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                make_undumpable();
            }
#ifdef __OpenBSD__
            /* Tighten pledge - no longer need id or unveil, nor fattr:
             * the files are created with the mode they are to have, and
             * without fattr the owner of a write-only log file cannot
             * give itself the read permission back. Runs whether or not
             * the child was root when the message arrived, so the logger
             * drops these promises even when sniproxy was started
             * directly as the unprivileged target user (the geteuid()==0
             * block is skipped there). */
            if (!logger_child_reduced_pledge) {
                if (pledge("stdio wpath cpath recvfd",
                            NULL) == -1) {
                    fprintf(stderr,
                            "logger: pledge tighten failed: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                logger_child_reduced_pledge = 1;
            }
#endif
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
            if (capsicum_available()) {
                /* Connect to syslog and load the time zone its lines need
                 * before entering capability mode */
                openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
                tzset();

                if (capsicum_limit_ipc(sockfd) < 0) {
                    fprintf(stderr,
                            "logger: cap_rights_limit failed: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                if (capsicum_enter() < 0) {
                    fprintf(stderr,
                            "logger: cap_enter failed: %s\n",
                            strerror(errno));
                    logger_child_exit(EXIT_FAILURE);
                }
                /* connect() is refused in capability mode */
                logger_child_syslog_pinned = 1;
            }
#endif
            break;
        case LOGGER_CMD_DROP:
            sink = child_sink_lookup(&child_sink_head, header->sink_id);
            if (sink != NULL)
                child_sink_free(&child_sink_head, sink);
            if (received_fd >= 0)
                close(received_fd);
            break;
        case LOGGER_CMD_PING:
            {
                /* Respond with PONG to indicate we're alive */
                struct logger_ipc_header pong = {
                    .type = LOGGER_CMD_PONG,
                    .sink_id = 0,
                    .arg0 = header->arg0, /* Echo back the ping ID */
                    .arg1 = 0,
                    .payload_len = 0,
                };
                uint8_t frame[IPC_CRYPTO_OVERHEAD + sizeof(pong)];
                (void)ipc_crypto_send_retry(&logger_crypto_child, sockfd,
                        &pong, sizeof(pong), frame, sizeof(frame), -1);
            }
            break;
        default:
            break;
    }

    if (received_fd >= 0 && header->type != LOGGER_CMD_NEW_SINK &&
            header->type != LOGGER_CMD_REOPEN &&
            header->type != LOGGER_CMD_DROP)
        close(received_fd);
}

static void
logger_child_main(int sockfd) {
    helper_install_crash_handler("logger child");

    /* What this process has to say itself goes to standard error: not to a
     * logger it would start, nor to files of the main process, which are
     * closed here */
    default_logger = NULL;
    initializing = 0;
    logger_process_failed = 1;
    logger_forget_losses();

#ifdef __linux__
    (void)prctl(PR_SET_NAME, "sniproxy-logger", 0, 0, 0);
#endif
#ifdef HAVE_SETPROCTITLE
    setproctitle("sniproxy-logger");
#elif defined(__linux__)
    logger_set_process_title_fallback("sniproxy-logger");
#endif

    /* On platforms without MSG_NOSIGNAL (e.g. macOS), writing to the IPC
     * socket after the parent closes it would deliver SIGPIPE and kill the
     * child. */
    signal(SIGPIPE, SIG_IGN);

    /* The logger is also forked before daemonize() detaches the main
     * process from the terminal. Leave the session, so that the terminal
     * sniproxy was started from is not the logger's controlling terminal
     * and the logger cannot push input into it with TIOCSTI. */
    (void)setsid();

    /* A logger restarted after the privilege drop must not inherit the
     * CAP_NET_RAW the main process may keep for "source client". */
    if (getuid() != 0 && geteuid() != 0 && caps_drop_all() < 0) {
        fprintf(stderr, "logger: capset failed: %s\n", strerror(errno));
        logger_child_exit(EXIT_FAILURE);
    }

#ifdef __OpenBSD__
    /* 'id' for setuid/setgid/setgroups and 'unveil' for the log files,
     * both only until privileges are dropped. A logger restarted after
     * the main process pledged cannot ask for promises the main process
     * no longer has, and pledge() fails with EPERM. Such a logger already
     * runs unprivileged within the main process's unveil view, so it
     * keeps what writing its files needs, without fattr, and skips its
     * own unveil and the tighter pledge. */
    if (pledge("stdio wpath cpath fattr id recvfd unveil",
            NULL) == -1) {
        if (errno != EPERM ||
                pledge("stdio wpath cpath recvfd", NULL) == -1) {
            fprintf(stderr, "logger: pledge failed: %s\n", strerror(errno));
            logger_child_exit(EXIT_FAILURE);
        }
        logger_child_reduced_pledge = 1;
    }
#endif

    if (ipc_crypto_channel_init(&logger_crypto_child, LOGGER_IPC_CHANNEL_ID,
            IPC_CRYPTO_ROLE_CHILD) < 0) {
        fprintf(stderr, "logger child: failed to initialize crypto context\n");
        logger_child_exit(EXIT_FAILURE);
    }
    ipc_crypto_forget_master();

    /* Install seccomp filter after initialization. A logger started as
     * root hands the files over at the privilege drop; one forked after
     * it inherits what the main process did. */
    if (seccomp_available()) {
        seccomp_set_write_only_files(geteuid() == 0 || log_files_write_only);
        if (seccomp_install_filter(SECCOMP_PROCESS_LOGGER) < 0) {
            fprintf(stderr, "logger: failed to install seccomp filter: %s\n",
                    strerror(errno));
            logger_child_exit(EXIT_FAILURE);
        }
    }

    for (;;) {
        struct logger_ipc_header header;
        char *payload = NULL;
        int received_fd = -1;
        int ret = recv_logger_message(sockfd, &header, &payload,
                &received_fd);
        if (ret <= 0)
            break;

        logger_child_handle_message(sockfd, &header, received_fd, payload);
    }

    close(sockfd);

    struct ChildSink *cs = SLIST_FIRST(&child_sink_head);
    while (cs != NULL) {
        struct ChildSink *next = SLIST_NEXT(cs, entries);
        child_sink_free(&child_sink_head, cs);
        cs = next;
    }

    logger_child_exit(EXIT_SUCCESS);
}

int
logger_process_is_active(void) {
    return logger_process_enabled;
}

void
logger_set_daemon_mode(void) {
    logger_child_null_stdio = 1;
}

void
logger_parent_notify_fs_locked(void) {
    logger_parent_fs_locked = 1;
}

/* The main process's pledge(2) has no fattr once privileges are
 * dropped, so a log file it opens from then on, with the logger process
 * gone, is left as it is instead of having fchmod() abort the process. */
void
logger_parent_notify_pledged(void) {
    logger_parent_pledged = 1;
}

void
logger_parent_capsicum_limit_rights(void) {
#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    logger_rights_limited = 1;
    if (logger_sock < 0)
        return;
    if (capsicum_limit_ipc(logger_sock) < 0)
        err("logger: parent cap_rights_limit failed: %s", strerror(errno));
#endif
}

/*
 * Have each helper forked from now on run hook first, which the main
 * process uses to wipe the client data a helper it restarts would
 * otherwise hold a copy of.
 */
void
logger_set_fork_child_hook(void (*hook)(void)) {
    fork_child_hook = hook;
}

/*
 * Reset the logging state inherited from the parent. Called by sibling
 * children (binder, resolver) right after fd_child_setup() has closed
 * the inherited descriptors. Without this, any err()/warn()/notice() in
 * the child would attempt IPC on a closed fd and lose the
 * message.
 *
 * The parent's log files are closed in this process as well, so a file
 * sink left in place would write into whatever descriptor later reuses
 * that number. Detach them, and when the default logger was such a file
 * switch it to syslog so the child's own diagnostics stay visible; a
 * stderr default logger keeps working as it is. The parent's syslog
 * connection went with its descriptors, unknown to libc, which would
 * send on whatever later takes that number: a child logging to syslog
 * connects again now, as the binder may not connect once its filter is
 * in.
 */
void
logger_post_fork_child_disinherit(void) {
    struct LogSink *sink;

    if (fork_child_hook != NULL)
        fork_child_hook();

    logger_sock = -1;
    logger_stuck_sock = -1;
    logger_unresponsive = 0;
    logger_pid = -1;
    logger_process_enabled = 0;
    logger_process_failed = 1;
    ipc_crypto_state_clear(&logger_crypto_parent);

    logger_forget_losses();
    SLIST_FOREACH(sink, &sinks, entries) {
        if (sink->type == LOG_SINK_FILE) {
            sink->fd = NULL;
            sink->fd_owned = 0;
        }
    }

    if (default_logger == NULL || default_logger->sink == NULL)
        return;

    if (default_logger->sink->type == LOG_SINK_FILE) {
        struct Logger *fallback = new_syslog_logger("daemon");
        if (fallback == NULL)
            return;
        set_logger_priority(fallback, default_logger->priority);
        set_default_logger(fallback);
    }

    if (default_logger->sink->type == LOG_SINK_SYSLOG) {
        closelog();
        openlog(PACKAGE_NAME, LOG_PID | LOG_NDELAY, 0);
    }
}

/* Messages of the helper processes written a second at most, so that a
 * compromised helper cannot fill the disk through the main process. Those
 * over it are counted, and the count logged with the next one written. */
#define LOG_HELPER_MAX_PER_SECOND 100

/* A message a helper process handed over, for the error log after the
 * helper's name. A compromised helper must not write lines of its own
 * into the log, nor log above error. Returns 0 when the cap dropped it. */
int
log_helper_message(const char *helper, int priority, const uint8_t *msg,
        size_t len) {
    static time_t second;
    static unsigned int written;
    static unsigned long dropped;
    char text[1024];
    time_t now = time(NULL);

    if (now != second) {
        second = now;
        written = 0;
    }
    if (written >= LOG_HELPER_MAX_PER_SECOND) {
        dropped++;
        return 0;
    }
    written++;

    init_default_logger();
    report_dropped(&dropped, "at least %lu messages of the helper processes "
            "were dropped, more than %d came in a second",
            dropped, LOG_HELPER_MAX_PER_SECOND);

    if (len >= sizeof(text))
        len = sizeof(text) - 1;
    for (size_t i = 0; i < len; i++)
        text[i] = isprint(msg[i]) ? (char)msg[i] : '?';
    text[len] = '\0';

    if (priority < LOG_ERR || priority > LOG_DEBUG)
        priority = LOG_ERR;

    log_msg(default_logger, priority, "%s: %s", helper, text);
    return 1;
}

/* Called by a helper once it can reach the main process, with NULL when
 * it no longer can. An error log file has become syslog by then. */
void
logger_forward_to_parent(int (*forward)(int, const char *, size_t)) {
    log_forward = default_logger != NULL && default_logger->sink != NULL &&
            default_logger->sink->type == LOG_SINK_SYSLOG ? forward : NULL;
}

/*
 * Logger health check implementation
 *
 * Periodically sends a PING to the logger child process and waits for a PONG
 * response. If the logger fails to respond, it is considered dead and is
 * replaced.
 */

static int
logger_send_ping(void) {
    if (!logger_process_enabled || logger_sock < 0)
        return -1;

    logger_ping_id++;
    struct logger_ipc_header header = {
        .type = LOGGER_CMD_PING,
        .sink_id = 0,
        .arg0 = logger_ping_id,
        .arg1 = 0,
        .payload_len = 0,
    };

    if (send_logger_message(&header, NULL, 0, -1) < 0)
        return -1;

    logger_ping_pending = 1;
    return 0;
}

static int
logger_check_pong(void) {
    if (!logger_process_enabled || logger_sock < 0 || !logger_ping_pending)
        return -1;

    /* Non-blocking check: the parent socket is already O_NONBLOCK
     * and the child had LOGGER_HEALTH_CHECK_TIMEOUT at least to respond.
     * Using poll(0) avoids blocking the event loop. */
    struct pollfd pfd;
    pfd.fd = logger_sock;
    pfd.events = POLLIN;

    int ret = poll(&pfd, 1, 0);
    if (ret <= 0)
        return -1; /* No response or error */

    /* Try to receive the PONG */
    struct logger_ipc_header pong;
    uint8_t frame[IPC_CRYPTO_OVERHEAD + sizeof(pong)];
    size_t pong_len = 0;

    ret = ipc_crypto_recv_msg(&logger_crypto_parent, logger_sock,
            frame, sizeof(frame), (uint8_t *)&pong, sizeof(pong),
            &pong_len, NULL);
    if (ret <= 0 || pong_len != sizeof(pong))
        return -1;

    if (pong.type != LOGGER_CMD_PONG || pong.arg0 != logger_ping_id)
        return -1;

    logger_ping_pending = 0;
    logger_lost_delay = LOGGER_LOST_CHECK_DELAY;
    return 0;
}

static int
logger_restart_child(void) {
    disable_logger_process();
    logger_process_failed = 0;
    return ensure_logger_process();
}

/* Replace the logger, then say why: said before, the message would go
 * to the logger being replaced, which is stuck or gone. A restart that
 * fails, at the descriptor or process limit say, is tried again at each
 * check, as the cause may not last; it is reported once. */
static void
logger_health_restart(const char *reason) {
    /* Why the logger is replaced, while that fails */
    static const char *failing = NULL;

    logger_ping_pending = 0;
    logger_ping_blocked = 0;

    if (logger_restart_child()) {
        if (failing != NULL)
            warn("Logger process %s, restarted it after failed attempts",
                    failing);
        else
            warn("Logger process %s, restarted it", reason);
        failing = NULL;
        if (logger_reopen_wanted)
            logger_check_in(0.0);
        return;
    }

    logger_check_soon();
    /* While the old one hangs nothing can be logged */
    if (failing == NULL && !logger_unresponsive)
        err("Logger process %s and could not be restarted, logging "
                "in-process until it can be", reason);
    if (failing == NULL)
        failing = reason;
}

static void
logger_health_check_cb(struct ev_loop *loop, struct ev_timer *w, int revents) {
    (void)w;
    (void)revents;

    /* A send failed since the last check, so the logger died or stopped
     * taking messages, which could not be logged then, or its channel broke,
     * or a restart failed and is tried again */
    if (!logger_process_enabled) {
        logger_health_restart(logger_unresponsive ?
                "stopped taking messages" : "was lost");
        return;
    }

    /* After a stall libev runs an overdue repeating timer twice in a row:
     * a ping sent a moment ago has had no time to be answered. A send
     * time later than now means the wall clock went back. */
    ev_tstamp now = ev_now(loop);
    if (logger_ping_pending && logger_ping_sent_at > now)
        logger_ping_sent_at = now;
    if (logger_ping_pending &&
            now - logger_ping_sent_at < LOGGER_HEALTH_CHECK_TIMEOUT)
        return;

    /* Check if previous ping got a response */
    if (logger_ping_pending) {
        if (logger_check_pong() < 0) {
            logger_health_restart("did not answer the health check");
            return;
        }
        if (logger_reopen_wanted)
            reopen_loggers();
    }

    /* Send new ping. A socket found full again at the next check, with
     * nothing sent in between, means the logger stopped reading it; a
     * slow one still makes room for some messages. */
    if (logger_send_ping() < 0) {
        int blocked = errno == EAGAIN || errno == EWOULDBLOCK;
        /* No kernel memory, which says nothing about the logger */
        if (!blocked && ipc_crypto_send_may_retry(errno))
            return;
        if (blocked &&
                (!logger_ping_blocked || logger_sent != logger_sent_at_block)) {
            logger_ping_blocked = 1;
            logger_sent_at_block = logger_sent;
            return;
        }
        logger_health_restart(blocked ?
                "stopped reading its socket" : "could not be sent a ping");
        return;
    }
    logger_ping_sent_at = now;
    logger_ping_blocked = 0;
    if (logger_reopen_wanted)
        logger_check_in(LOGGER_HEALTH_CHECK_TIMEOUT);
}

static void
logger_check_in(double delay) {
    if (logger_health_loop == NULL)
        return;

    ev_timer_stop(logger_health_loop, &logger_health_timer);
    ev_timer_set(&logger_health_timer, delay, LOGGER_HEALTH_CHECK_INTERVAL);
    ev_timer_start(logger_health_loop, &logger_health_timer);
}

static void
logger_check_soon(void) {
    if (logger_health_loop == NULL ||
            ev_timer_remaining(logger_health_loop, &logger_health_timer) <=
            logger_lost_delay)
        return;

    logger_check_in(logger_lost_delay);

    logger_lost_delay *= 2;
    if (logger_lost_delay > LOGGER_HEALTH_CHECK_INTERVAL)
        logger_lost_delay = LOGGER_HEALTH_CHECK_INTERVAL;
}

void
logger_start_health_check(struct ev_loop *loop) {
    if (logger_health_loop != NULL)
        return;

    logger_health_loop = loop;
    logger_ping_pending = 0;
    logger_ping_blocked = 0;
    logger_ping_id = 0;

    ev_timer_init(&logger_health_timer, logger_health_check_cb,
            LOGGER_HEALTH_CHECK_INTERVAL, LOGGER_HEALTH_CHECK_INTERVAL);
    ev_timer_start(loop, &logger_health_timer);
}

void
logger_stop_health_check(void) {
    if (logger_health_loop == NULL)
        return;

    ev_timer_stop(logger_health_loop, &logger_health_timer);
    logger_health_loop = NULL;
    logger_ping_pending = 0;
}

/* Global resolver debug flag */
static int resolver_debug_enabled = 0;

void
set_resolver_debug(int enabled) {
    resolver_debug_enabled = enabled;
}

int
get_resolver_debug(void) {
    return resolver_debug_enabled;
}
