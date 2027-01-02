/*
 * Copyright (c) 2011-2014, Dustin Lundquist <dustin@null-ptr.net>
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
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <getopt.h>
#include <pwd.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <signal.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#ifdef HAVE_BSD_UNISTD_H
#include <bsd/unistd.h>
#endif
#include <sys/un.h>
#include <limits.h>
#include <ev.h>
#include <openssl/err.h>
#include "binder.h"
#include "config.h"
#include "connection.h"
#include "listener.h"
#include "resolv.h"
#include "util.h"
#include "logger.h"
#include "ipc_crypto.h"
#include "tls.h"
#include "udp_connection.h"
#include "seccomp_filter.h"
#include "capsicum.h"
#include "address.h"
#include "table.h"
#include "backend.h"
#include "fd_util.h"


static void usage(void);
static void use_error_log(void);
static void tell_failed_start(void);
static void daemonize(void);
static int write_pidfile(const char *, pid_t, int);
static void fit_fd_limit(rlim_t);
static rlim_t set_limits(rlim_t);
static void drop_perms(uid_t, gid_t);
static int lookup_user(const char *, const char *, uid_t *, gid_t *);
static int running_as_user(uid_t, gid_t, const char *);
static int config_has_unix_listener(const struct Config *);
static int config_uses_transparent_proxy(const struct Config *);
static void perror_exit(const char *);
static void signal_handler(int);
static int signal_pipe_open(void);
static void signal_watch(struct ev_loop *);
static void signal_pipe_cb(struct ev_loop *, struct ev_io *, int);
static void signal_timer_cb(struct ev_loop *, struct ev_timer *, int);
static void handle_signals(struct ev_loop *);
static void forget_in_helper(void);
static void loop_failed(const char *);
static void *loop_realloc(void *, long);
static void rename_main_process(void);
static void apply_mainloop_settings(struct ev_loop *, const struct Config *);
static size_t effective_max_connections(const struct Config *);
static int parse_min_tls_version(const char *value, uint8_t *major, uint8_t *minor);

#ifdef __OpenBSD__
struct openbsd_unveil_data {
    const char *permissions;
    int allow_create;
};

static void openbsd_unveil_path(const char *path, const char *permissions,
        int allow_create);
static void openbsd_logger_unveil_cb(const char *path, void *userdata);
static void openbsd_unveil_address(const struct Address *address,
        const char *permissions, int allow_create);
#endif


static const char *sniproxy_version = PACKAGE_VERSION;
static const char *default_username = "daemon";
static struct Config *config;
/* Cleared when root was dropped without keeping CAP_NET_RAW, so a
 * "source client" added by a reload cannot work until a restart. */
static int transparent_proxy_capable = 1;
static rlim_t configured_fd_limit;
/* A signal sets its flag and writes a byte to a pipe the event loop watches.
 * The flags also hold what comes before the loop runs. */
static volatile sig_atomic_t got_sighup;
static volatile sig_atomic_t got_sigusr1;
static volatile sig_atomic_t got_stop;      /* SIGINT or SIGTERM */
static volatile sig_atomic_t got_sigchld;
static int signal_pipe[2] = { -1, -1 };
static struct ev_io signal_watcher;
/* Runs while the kernel refuses to watch the pipe */
static struct ev_timer signal_timer;
#define SIGNAL_RETRY_INTERVAL 1.0
static int stopping;    /* SIGINT or SIGTERM came */
/* The write end of the pipe on which the starting process waits to learn
 * whether the daemon came up, -1 when there is none */
static int daemon_ready_fd = -1;
/* The process that was started, until it serves or a daemon does */
static pid_t starting_pid = 0;
static const char *pidfile_path_at_exit = NULL;
static int pidfile_fd = -1;

/* Whether path still names the file open as fd. While it is open no other
 * file gets its inode number. */
static int
path_names_file(const char *path, int fd) {
    struct stat st, now;

    return fstat(fd, &st) == 0 && lstat(path, &now) == 0 &&
            now.st_dev == st.st_dev && now.st_ino == st.st_ino;
}

/* Remove a leftover pidfile, unless it names a process that is alive:
 * then returns -1, as another instance runs. Returns 0 when the path is
 * free, and 1 when something stays there. */
static int
pidfile_remove_stale(const char *path) {
    /* O_NONBLOCK so a FIFO left at this path cannot hang the open,
     * O_NOFOLLOW so a symlink cannot point us at another file. */
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : 1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        /* Not a pidfile we could have written; leave it alone and let
         * write_pidfile() refuse the path. */
        close(fd);
        return 1;
    }

    FILE *fp = fdopen(fd, "r");
    if (fp == NULL) {
        close(fd);
        return 1;
    }

    /* An empty one may be just about to be written by another instance */
    if (st.st_size == 0) {
        const struct timespec pause = { 0, 100 * 1000000L };

        nanosleep(&pause, NULL);
    }

    char line[32];
    long pid = 0;
    if (fgets(line, sizeof(line), fp) != NULL) {
        char *end;
        errno = 0;
        pid = strtol(line, &end, 10);
        /* Anything but a pid in range is not ours: 0 and -1 would name
         * a process group or every process to kill(). */
        if (errno != 0 || end == line || pid <= 0 || pid > INT_MAX)
            pid = 0;
    } else if (ferror(fp)) {
        /* It may name an instance that runs */
        fclose(fp);
        return 1;
    }

    /* Treat an existing pid as live; EPERM means it exists but belongs
     * to another user. A recycled pid is indistinguishable from a live
     * instance, in that case the operator must remove the file. */
    if (pid > 0 && (kill((pid_t)pid, 0) == 0 || errno == EPERM)) {
        fclose(fp);
        return -1;
    }

    /* Another instance starting now may have replaced it already */
    int same = path_names_file(path, fd);
    int failed = same && remove(path) != 0 && errno != ENOENT;
    fclose(fp);
    if (same && !failed)
        notice("removed stale PID file %s", path);

    return failed;
}

/* Whether no user but root can make the pidfile path lead to another
 * directory */
static int
pidfile_path_trusted(const char *path) {
    const char *name;
    int fd = dir_open_as_root(path, &name, 1);

    if (fd >= 0)
        close(fd);
    return fd >= 0 || errno != EPERM;
}

static void
pidfile_cleanup(void) {
    if (pidfile_path_at_exit == NULL)
        return;
    /* It may have been removed, and another instance have made its own */
    if (path_names_file(pidfile_path_at_exit, pidfile_fd))
        (void)unlink(pidfile_path_at_exit);
    pidfile_path_at_exit = NULL;
}


#ifdef __OpenBSD__
static void
openbsd_unveil_path(const char *path, const char *permissions, int allow_create) {
    if (path == NULL || permissions == NULL)
        return;

    if (path[0] == '\0')
        return;

    /* A path that does not exist yet may still be created once unveiled,
     * so its directory needs no unveil of its own, which would open all
     * of it, as all of /var/run for a pidfile there */
    if (unveil(path, permissions) == -1) {
        /* Only a missing directory gives ENOENT */
        if (errno != ENOENT)
            fatal("unveil %s failed: %s", path, strerror(errno));
        if (!allow_create)
            warn("The directory of %s is missing: it can only be reached "
                    "after a restart", path);
    }
}

/*
 * Make the directory print_connections() will write its dump to, owned by
 * the user sniproxy runs as once privileges are dropped, and unveil only
 * it: an unveiled path that does not exist yet can be made a directory but
 * not filled, and unveiling its parent would open all of /tmp or
 * /var/run. The candidates are the two get_secure_temp_dir() can reach
 * under unveil, in its order and with its checks: it first looks at
 * $XDG_RUNTIME_DIR itself, which stays hidden.
 */
static void
openbsd_unveil_dump_dir(uid_t uid, gid_t gid) {
    char dirs[2][PATH_MAX];
    struct stat st;

    (void)strlcpy(dirs[0], "/var/run/sniproxy", sizeof(dirs[0]));
    (void)snprintf(dirs[1], sizeof(dirs[1]), "/tmp/sniproxy-%lu",
            (unsigned long)uid);

    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        if (mkdir(dirs[i], 0700) == 0 && geteuid() != uid &&
                chown(dirs[i], uid, gid) < 0) {
            warn("chown %s: %s", dirs[i], strerror(errno));
            continue;
        }

        if (lstat(dirs[i], &st) == 0 && S_ISDIR(st.st_mode) &&
                st.st_uid == uid &&
                (st.st_mode & (S_IRWXG | S_IRWXO)) == 0) {
            if (unveil(dirs[i], "rwc") == -1)
                fatal("unveil %s failed: %s", dirs[i], strerror(errno));
            return;
        }
    }
}

static void
openbsd_logger_unveil_cb(const char *path, void *userdata) {
    const struct openbsd_unveil_data *data = userdata;

    if (data == NULL)
        return;

    openbsd_unveil_path(path, data->permissions, data->allow_create);
}

static void
openbsd_unveil_address(const struct Address *address, const char *permissions,
        int allow_create) {
    const struct sockaddr *sa;
    socklen_t sa_len;
    const struct sockaddr_un *sun;
    size_t max_len;
    size_t path_len;
    char path_buf[PATH_MAX];

    if (address == NULL || permissions == NULL)
        return;

    if (!address_is_sockaddr(address))
        return;

    sa = address_sa(address);
    sa_len = address_sa_len(address);
    if (sa == NULL || sa_len <= (socklen_t)offsetof(struct sockaddr_un, sun_path))
        return;

    if (sa->sa_family != AF_UNIX)
        return;

    sun = (const struct sockaddr_un *)sa;
    max_len = (size_t)sa_len - offsetof(struct sockaddr_un, sun_path);
    if (max_len == 0)
        return;

    if (sun->sun_path[0] == '\0')
        return;

    path_len = strnlen(sun->sun_path, max_len);
    if (path_len == 0 || path_len >= sizeof(path_buf))
        return;

    memcpy(path_buf, sun->sun_path, path_len);
    path_buf[path_len] = '\0';

    /* connect() needs the socket path only, not its directory */
    openbsd_unveil_path(path_buf, permissions, allow_create);
}

#endif


/* The open descriptor a configuration path such as /dev/fd/7 names, or -1 */
static int
config_path_descriptor(const char *path) {
    static const char *const prefixes[] = { "/dev/fd/", "/proc/self/fd/" };

    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = strlen(prefixes[i]);
        char *end;

        if (strncmp(path, prefixes[i], len) != 0)
            continue;

        errno = 0;
        long fd = strtol(path + len, &end, 10);
        if (errno == 0 && end != path + len && *end == '\0' &&
                fd > STDERR_FILENO && fd <= INT_MAX &&
                fcntl((int)fd, F_GETFD) >= 0)
            return (int)fd;
    }

    return -1;
}

int
main(int argc, char **argv) {
    const char *config_file = "/etc/sniproxy.conf";
    int background_flag = 1;
    int test_config = 0;
    rlim_t max_nofiles = 65536;
    int opt;
    struct sigaction noted;

    /* Until the event loop handles them, a SIGHUP or SIGUSR1 would kill
     * the process: note it instead, to be acted on once the loop runs */
    memset(&noted, 0, sizeof(noted));
    noted.sa_handler = signal_handler;
    sigfillset(&noted.sa_mask);
    noted.sa_flags = SA_RESTART;
    (void)sigaction(SIGHUP, &noted, NULL);
    (void)sigaction(SIGUSR1, &noted, NULL);

    /* The kernel drops a SIGTERM for the first process of a container that
     * has no handler: hold it back until there is one */
    sigset_t mask;
    sigemptyset(&mask);
    if (getpid() == 1) {
        sigaddset(&mask, SIGTERM);
        sigaddset(&mask, SIGINT);
        (void)sigprocmask(SIG_BLOCK, &mask, NULL);
    }
    /* A log file or a connection dump reaching a file size limit fails
     * the write with EFBIG instead of killing the process, from the
     * first log line on; the helpers forked later inherit it */
    signal(SIGXFSZ, SIG_IGN);
    uint8_t min_tls_major = 3;
    uint8_t min_tls_minor = 3;
    struct ev_loop *loop = NULL;

    /* Make sure the standard descriptors are open. Otherwise the first
     * descriptor this process creates takes the place of stdin, stdout or
     * stderr, and later output, from this process or from the helper
     * children that keep fd 1 and 2, would land on that descriptor. */
    for (int fd = 0; fd <= 2; fd++) {
        if (fcntl(fd, F_GETFD) != -1)
            continue;

        int devnull = open("/dev/null", fd == 0 ? O_RDONLY : O_WRONLY);
        /* Whatever keeps the number taken, where there is no /dev */
        if (devnull < 0)
            devnull = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (devnull >= 0 && devnull != fd) {
            (void)dup2(devnull, fd);
            close(devnull);
        }
    }

    /* Before the helpers are forked, which inherit it */
    make_undumpable();

    logger_prepare_process_title(argc, argv);

    while ((opt = getopt(argc, argv, "fc:gin:tT:Vd")) != -1) {
        switch (opt) {
            case 'c':
                config_file = optarg;
                break;
            case 'f': /* foreground */
                background_flag = 0;
                break;
            case 'n':
                {
                    errno = 0;
                    char *endptr = NULL;
                    unsigned long value = strtoul(optarg, &endptr, 10);
                    if (errno != 0 || !isdigit((unsigned char)*optarg) ||
                            *endptr != '\0') {
                        err("Invalid file descriptor limit '%s'", optarg);
                        return EXIT_FAILURE;
                    }
                    if (value == 0) {
                        err("max file descriptor limit must be > 0");
                        return EXIT_FAILURE;
                    }
                    max_nofiles = (rlim_t)value;
                }
                break;
            case 'g':
                config_set_allow_group_read(1);
                break;
            case 'i':
                config_set_allow_immutable(1);
                break;
            case 't':
                test_config = 1;
                break;
            case 'V':
                printf("sniproxy %s\n", sniproxy_version);
                return EXIT_SUCCESS;
            case 'T':
                {
                    uint8_t parsed_major;
                    uint8_t parsed_minor;
                    if (!parse_min_tls_version(optarg, &parsed_major, &parsed_minor)) {
                        err("Invalid TLS version '%s'. Supported values: 1.0, 1.1, 1.2, 1.3", optarg);
                        return EXIT_FAILURE;
                    }
                    min_tls_major = parsed_major;
                    min_tls_minor = parsed_minor;
                }
                break;
            case 'd': /* debug */
                set_resolver_debug(1);
                write_to_stderr("Resolver debug logging enabled\n");
                break;
            default:
                err("Invalid command line arguments");
                usage();
                return EXIT_FAILURE;
        }
    }

    if (optind != argc) {
        err("Unexpected command line argument '%s'", argv[optind]);
        usage();
        return EXIT_FAILURE;
    }

    /* Nothing above the standard descriptors is ours: one inherited from
     * whatever started sniproxy, a file opened as root for instance, would
     * otherwise stay open after the privilege drop. Only the one a -c
     * path such as /dev/fd/7, or <(...) in a shell, names is kept. This
     * comes before anything here opens a descriptor of its own. */
    int config_fd = config_path_descriptor(config_file);
    if (config_fd < 0) {
        close_descriptors_from(STDERR_FILENO + 1);
    } else {
        for (int fd = STDERR_FILENO + 1; fd < config_fd; fd++)
            (void)close(fd);
        close_descriptors_from(config_fd + 1);
    }

    if (ipc_crypto_system_init() < 0) {
        fatal("Unable to initialize IPC crypto: %s (it needs "
                "ChaCha20-Poly1305, which FIPS mode does not have)",
                ERR_error_string(ERR_peek_last_error(), NULL));
    }

    /* Make the config path absolute, as a daemon moves to / and would then
     * open a relative path from there. Only its directory is resolved: a
     * symbolic link to the file itself is left for each reload to follow,
     * as with an absolute path. realpath() can return a directory below
     * one the user may not search, which is no use as a path. */
    char config_path_buf[PATH_MAX];
    if (config_file[0] != '/') {
        const char *slash = strrchr(config_file, '/');
        char dir[PATH_MAX];
        char real_dir[PATH_MAX];
        const char *error = NULL;
        struct stat st;
        int len;

        len = snprintf(dir, sizeof(dir), "%.*s",
                slash != NULL ? (int)(slash - config_file) : 1,
                slash != NULL ? config_file : ".");
        if (len < 0 || (size_t)len >= sizeof(dir)) {
            error = strerror(ENAMETOOLONG);
        } else if (realpath(dir, real_dir) == NULL ||
                stat(real_dir, &st) < 0) {
            error = strerror(errno);
        } else {
            len = snprintf(config_path_buf, sizeof(config_path_buf),
                    "%s/%s", strcmp(real_dir, "/") == 0 ? "" : real_dir,
                    slash != NULL ? slash + 1 : config_file);
            if (len < 0 || (size_t)len >= sizeof(config_path_buf))
                error = strerror(ENAMETOOLONG);
            else
                config_file = config_path_buf;
        }
        /* In the foreground the relative path keeps working */
        if (error != NULL && background_flag && !test_config)
            fatal("Unable to make configuration file path %s absolute: %s",
                    config_file, error);
    }

    /* The config file is unveiled together with every other resource once
     * it has been parsed.  Unveiling it here instead would start
     * restricting the process before init_config() opens the log files it
     * names, and those paths are only known after parsing, so opening them
     * would fail with ENOENT. */

    /* Config file permissions are checked in init_config() using fstat() */

    /* A daemon must not keep the directory it was started from busy.
     * daemon() moves to / too late for the logger, which init_config()
     * starts, and on OpenBSD it cannot once unveil() has been locked. */
    if (background_flag && !test_config) {
        if (chdir("/") < 0)
            fatal("chdir(/): %s", strerror(errno));
        logger_set_daemon_mode();
    }

    tls_set_min_client_hello_version(min_tls_major, min_tls_minor);

    /* Not what LIBEV_FLAGS says: the seccomp filters allow no io_uring */
    unsigned int backends = EVFLAG_NOENV;
#ifndef __APPLE__
    /* libev does not pick kqueue on OpenBSD because of descriptors that are
     * neither sockets nor pipes, which this loop never watches, and poll()
     * takes time for every open connection at each pass. What libev
     * recommends stays allowed, for when there is no kqueue. */
    if (ev_supported_backends() & EVBACKEND_KQUEUE)
        backends |= ev_recommended_backends() | EVBACKEND_KQUEUE;
#endif
    ev_set_syserr_cb(loop_failed);
    ev_set_allocator(loop_realloc);
    /* Not the default loop: that one takes SIGCHLD and hears of it through
     * a pipe of its own, and libev ends the process when a signal comes
     * while the kernel refuses to watch that pipe */
    loop = ev_loop_new(backends);
    if (loop == NULL) {
        fatal("Unable to initialize libev main loop");
    }

    /* Ahead of the first helper: one that ends is to be reaped */
    if (signal_pipe_open() < 0)
        fatal("Unable to make the pipe signals are heard through: %s",
                strerror(errno));
    (void)sigaction(SIGCHLD, &noted, NULL);

    /* ignore SIGPIPE, or it will kill us. init_config() starts the logger,
     * which may already be gone when the next message goes to it. */
    signal(SIGPIPE, SIG_IGN);

    /* The log files of the configuration take descriptors too, and the
     * logger takes its limit from this one. What cannot be had is reported
     * once there is an error log. */
    fit_fd_limit(max_nofiles);

    /* Ahead of the first helper, the logger, which is started with the
     * configuration */
    logger_set_fork_child_hook(forget_in_helper);
    config = init_config(config_file, loop, 1);
    if (config == NULL) {
        err("Unable to load %s", config_file);
        return EXIT_FAILURE;
    }

    /* Looked up before the first unveil() on OpenBSD, which hides the
     * password database, and before -t returns, so that it fails on a
     * user or group that a start would. A binder started as root on
     * Linux switches to this user, and the SIGUSR1 dump directory is
     * made for it. */
    uid_t run_uid;
    gid_t run_gid;
    /* So that the refusals below reach the configured error log rather
     * than standard error only, which a service manager may discard; -t
     * is run by hand and keeps them on standard error */
    if (!test_config && (geteuid() != 0 ||
                logger_writable_before_owner_check(config->error_log)))
        use_error_log();
    if (lookup_user(config->user ? config->user : default_username,
                config->group, &run_uid, &run_gid) < 0 ||
            ((getuid() != 0 || geteuid() != 0) &&
             running_as_user(run_uid, run_gid, config->user ?
                 config->user : default_username) < 0)) {
        free_config(config, loop);
        return EXIT_FAILURE;
    }

    /* Checked before anything is written to them, and handed over before
     * anything else can fail, so that a failed start leaves no file of
     * root's that the next one would refuse. -t hands them over too. */
    if (geteuid() == 0) {
        if (logger_check_file_owners(run_uid) < 0) {
            free_config(config, loop);
            return EXIT_FAILURE;
        }
        logger_chown_files(run_uid, run_gid);
    }
    /* Blocked by the first log file root opened. This also clears what the
     * caller may have left blocked. */
    (void)sigprocmask(SIG_SETMASK, &mask, NULL);
    if (!test_config)
        use_error_log();

    /* Root creates the pidfile and unix socket listeners, and removes
     * stale ones, by path */
    if (geteuid() == 0 && ((background_flag && config->pidfile != NULL &&
                    !pidfile_path_trusted(config->pidfile)) ||
                !listeners_unix_paths_trusted(&config->listeners))) {
        free_config(config, loop);
        return EXIT_FAILURE;
    }

#ifndef WORLD_READABLE_CONFIG
    if (config_get_allow_group_read())
        warn("SECURITY WARNING: running with -g flag. "
             "Config file group-read (0640) is permitted. "
             "Ensure the config file group is restricted to "
             "the sniproxy user group.");
#endif

    if (test_config) {
        fprintf(stderr, "configuration file %s test is successful\n",
                config_file);
        free_config(config, loop);
        return EXIT_SUCCESS;
    }

    apply_mainloop_settings(loop, config);

#ifdef __OpenBSD__
    {
        struct openbsd_unveil_data data = {
            .permissions = "rwc",
            .allow_create = 1,
        };
        struct Listener *listener;
        struct Table *table;
        struct Backend *backend;

        /* Before the first unveil(), which hides every other path: the
         * directory print_connections() writes the SIGUSR1 dump to */
        openbsd_unveil_dump_dir(run_uid, run_gid);

        /* Readable so that a SIGHUP reload can parse it again. */
        openbsd_unveil_path(config_file, "r", 0);

        /* The resolver child inherits this view, and c-ares reads the
         * system resolver configuration and the hosts file through it.
         * Without them it falls back to a server on 127.0.0.1. */
        static const char *const resolver_files[] = {
            "/etc/resolv.conf",
            "/etc/hosts",
        };
        for (size_t i = 0; i < sizeof(resolver_files) / sizeof(resolver_files[0]); i++)
            if (unveil(resolver_files[i], "r") == -1 && errno != ENOENT)
                fatal("unveil %s failed: %s", resolver_files[i], strerror(errno));

        if (config->pidfile != NULL)
            openbsd_unveil_path(config->pidfile, "rwc", 1);

        logger_for_each_file_sink(openbsd_logger_unveil_cb, &data);

        listener = SLIST_FIRST(&config->listeners);
        while (listener != NULL) {
            openbsd_unveil_address(listener->address, "rwc", 1);
            openbsd_unveil_address(listener->fallback_address, "rw", 0);
            listener = SLIST_NEXT(listener, entries);
        }

        for (size_t i = 0; i < TABLE_BUCKETS; i++)
            SLIST_FOREACH(table, &config->tables.buckets[i], entries)
                STAILQ_FOREACH(backend, &table->backends, entries)
                    openbsd_unveil_address(backend->address, "rw", 0);

        /* Allow resolver child to read the default CA bundle */
        openbsd_unveil_path("/etc/ssl/cert.pem", "r", 0);

        if (unveil(NULL, NULL) == -1) {
            fatal("unveil commit failed: %s", strerror(errno));
        }

        /* The log files were handed over to the unprivileged user
         * before the binds, while fattr is needed until drop_perms(),
         * once it is that user, has restricted them with fchmod(); the
         * pledge after the privilege drop no longer includes it. cpath
         * lets the atexit handler remove the pidfile and wpath the
         * SIGUSR1 connection dump (print_connections) write its temp
         * file; unveil bounds both to their directories. */
        if (pledge("stdio inet dns rpath proc id wpath cpath fattr unix sendfd recvfd", NULL) == -1) {
            fatal("main: pledge failed: %s", strerror(errno));
        }
        logger_parent_notify_pledged();
    }
#endif

    int leftover = 0;
    if (background_flag) {
        if (config->pidfile != NULL)
            leftover = pidfile_remove_stale(config->pidfile);
        if (leftover < 0)
            fatal("PID file %s names a running process; "
                    "is another instance already running?", config->pidfile);

        daemonize();
        ev_loop_fork(loop);
    }
#ifndef __OpenBSD__
    /* OpenBSD has no need of it, and hides the terminal by now */
    else
        logger_open_terminal_again();
#endif

    /* Held back until the event loop handles them, or the pidfile and the
     * unix sockets made from here on would stay */
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    (void)sigprocmask(SIG_BLOCK, &mask, NULL);

    if (background_flag && config->pidfile != NULL &&
            write_pidfile(config->pidfile, getpid(), leftover == 0) == 0) {
        /* Register atexit so a fatal() between here and the normal
         * shutdown path still removes the pidfile. Only arm cleanup
         * when we actually created the file, so a failed write never
         * removes a pidfile owned by another instance. */
        pidfile_path_at_exit = config->pidfile;
        atexit(pidfile_cleanup);
    }

#ifdef __OpenBSD__
    if (logger_process_is_active())
        logger_parent_notify_fs_locked();
#endif

    start_binder(run_uid, run_gid, config_has_unix_listener(config));

    /* Seed binder allowlist with configured listener addresses so the binder
     * child will refuse unexpected bind requests. */
    struct Listener *binder_listener = SLIST_FIRST(&config->listeners);
    int binder_full_warned = 0;
    while (binder_listener != NULL) {
        const struct sockaddr *sa = address_sa(binder_listener->address);
        socklen_t sa_len = address_sa_len(binder_listener->address);
        /* The listeners are bound below by this process: a full
         * allowlist only matters to a later bind through the binder */
        if (sa != NULL && sa_len > 0 &&
                binder_register_allowed_address(sa, (size_t)sa_len) < 0) {
            if (errno != ENOSPC)
                fatal("Failed to register listener address with binder");
            if (!binder_full_warned)
                warn("The binder knows %d listener addresses at most: "
                        "those past them cannot be bound through it",
                        BINDER_MAX_ALLOWED);
            binder_full_warned = 1;
        }
        binder_listener = SLIST_NEXT(binder_listener, entries);
    }

    configured_fd_limit = set_limits(max_nofiles);

    config_apply_settings(config);
    connections_set_global_limit(effective_max_connections(config));
    listeners_set_tcp_fastopen(config->tcp_fastopen);
    listeners_set_socket_owner(run_uid);

    init_listeners(&config->listeners, &config->tables, loop);

    /* Drop permissions only when we can */
    drop_perms(run_uid, run_gid);
    rename_main_process();

#ifdef __OpenBSD__
    /* Tighten pledge after dropping privileges - no longer need id.
     * cpath kept for the atexit pidfile removal; wpath kept so the SIGUSR1
     * connection dump (print_connections) can write its temp file; unveil
     * bounds both to the pidfile and temp directories. */
    if (pledge("stdio inet dns rpath wpath proc cpath unix sendfd recvfd", NULL) == -1) {
        fatal("main: pledge failed: %s", strerror(errno));
    }
#endif

    (void)sigaction(SIGINT, &noted, NULL);
    (void)sigaction(SIGTERM, &noted, NULL);
    (void)sigprocmask(SIG_UNBLOCK, &mask, NULL);
    signal_watch(loop);

    if (resolv_init(loop, config->resolver.nameservers,
            config->resolver.search, config->resolver.mode,
            config->resolver.dnssec_validation_mode,
            config->resolver.cache_ttl) < 0)
        fatal("Failed to initialize resolver");

    init_connections();
    udp_init_sessions();

    /* Install seccomp filter after all initialization is complete */
#if defined(__linux__) && defined(HAVE_SECCOMP)
    if (env_is_set("SNIPROXY_DISABLE_SECCOMP"))
        warn("SNIPROXY_DISABLE_SECCOMP is set: running without seccomp");
#endif
    if (seccomp_available()) {
        seccomp_set_write_only_files(logger_files_write_only());
        if (seccomp_install_filter(SECCOMP_PROCESS_MAIN) < 0) {
            fatal("main: failed to install seccomp filter: %s", strerror(errno));
        }
    }

#if defined(__FreeBSD__) && defined(HAVE_CAPSICUM)
    if (env_is_set("SNIPROXY_DISABLE_CAPSICUM"))
        warn("SNIPROXY_DISABLE_CAPSICUM is set: running without Capsicum");
    /* The main process stays out of capability mode: connect() is not
     * permitted there at all, and it has to reach arbitrary backends.
     * Limit the rights on its end of the IPC sockets instead so they
     * cannot be used to bind or connect elsewhere. */
    if (capsicum_available()) {
        logger_parent_capsicum_limit_rights();
        resolv_parent_capsicum_limit_rights();
        binder_parent_capsicum_limit_rights();
    }
#endif

    /* Start logger health check watchdog */
    logger_start_health_check(loop);

    /* What the loop needs of the kernel it asks for in its first pass, and
     * ends the process when it cannot have it */
    ev_run(loop, EVRUN_NOWAIT);

    starting_pid = 0;
    /* The helpers closed their copy of this descriptor */
    if (daemon_ready_fd >= 0) {
        if (write(daemon_ready_fd, "", 1) < 0)
            debug("nobody waits for the start: %s", strerror(errno));
        close(daemon_ready_fd);
        daemon_ready_fd = -1;
    }

    if (!stopping)
        ev_run(loop, 0);

    logger_stop_health_check();
    udp_free_sessions(NULL, loop);
    free_connections(loop);
    resolv_shutdown(loop);

    pidfile_cleanup();

    free_config(config, loop);

    stop_binder();

    return 0;
}

/* A start that fails from here on tells why in the error log only */
static void
use_error_log(void) {
    set_default_logger(config->error_log);
    if (config->error_log != NULL && starting_pid == 0) {
        starting_pid = getpid();
        atexit(tell_failed_start);
    }
}

static void
tell_failed_start(void) {
    if (getpid() == starting_pid)
        write_to_stderr("sniproxy did not start, see its error log\n");
}

static void
daemonize(void) {
    int ready[2];
    pid_t child;

    /* The process that was started waits until the daemon serves, or is
     * gone, so that its exit status covers the whole start */
    if (pipe(ready) < 0)
        perror_exit("pipe()");
    child = fork();
    if (child < 0)
        perror_exit("fork()");
    if (child != 0) {
        char byte;
        ssize_t len;

        close(ready[1]);
        while ((len = read(ready[0], &byte, 1)) < 0 && errno == EINTR)
            ;
        if (len != 1)
            write_to_stderr("sniproxy did not start, see its error log, "
                    "or run it with -f if it has none\n");
        _exit(len == 1 ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    close(ready[0]);
    daemon_ready_fd = ready[1];

#if defined(HAVE_DAEMON) || defined(__OpenBSD__)
    if (daemon(0, 0) < 0)
        perror_exit("daemon()");
#else
    pid_t pid;

    /* daemon(0,0) part */
    pid = fork();
    if (pid < 0)
        perror_exit("fork()");
    else if (pid != 0)
        _exit(EXIT_SUCCESS);

    if (setsid() < 0)
        perror_exit("setsid()");

    if (chdir("/") < 0)
        perror_exit("chdir()");

    if (freopen("/dev/null", "r", stdin) == NULL)
        perror_exit("freopen(stdin)");

    if (freopen("/dev/null", "a", stdout) == NULL)
        perror_exit("freopen(stdout)");

    if (freopen("/dev/null", "a", stderr) == NULL)
        perror_exit("freopen(stderr)");

    pid = fork();
    if (pid < 0)
        perror_exit("fork()");
    else if (pid != 0)
        _exit(EXIT_SUCCESS);
#endif

    /* local part */
    /*
     * Use a restrictive umask so any files we create (pid files, debug
     * dumps, log files before permissions are adjusted, etc.) are not left
     * world or group accessible by default.  Individual file creation code
     * will relax permissions explicitly when needed.
     */
    umask(077);
}

/* Set the soft limit alone, which needs no privileges up to the hard one */
static void
fit_fd_limit(rlim_t max_nofiles) {
    struct rlimit fd_limit;

    if (getrlimit(RLIMIT_NOFILE, &fd_limit) == 0) {
        fd_limit.rlim_cur = fd_limit.rlim_max < max_nofiles ?
                fd_limit.rlim_max : max_nofiles;
        (void)setrlimit(RLIMIT_NOFILE, &fd_limit);
    }
}

/* Set the file descriptor limit to that of -n, or as near as allowed.
 * Returns the one in force afterwards. */
static rlim_t
set_limits(rlim_t max_nofiles) {
    struct rlimit fd_limit = {
        .rlim_cur = max_nofiles,
        .rlim_max = max_nofiles,
    };

    int result = setrlimit(RLIMIT_NOFILE, &fd_limit);
    if (result < 0) {
        warn("Failed to set file handle limit: %s", strerror(errno));
        fit_fd_limit(max_nofiles);
    }

    /* A failure leaves the previous limit, and OpenBSD silently caps it
     * at kern.maxfiles. */
    if (getrlimit(RLIMIT_NOFILE, &fd_limit) < 0 ||
            fd_limit.rlim_cur == RLIM_INFINITY ||
            fd_limit.rlim_cur >= max_nofiles)
        return max_nofiles;

    warn("File handle limit is %llu, lower than the %llu requested",
            (unsigned long long)fd_limit.rlim_cur,
            (unsigned long long)max_nofiles);
    return fd_limit.rlim_cur;
}

/* The uid and gid of the user and group sniproxy runs as, or -1 after
 * logging why there are none to use. It returns rather than exits so
 * that the caller frees the config, which removes the log files a start
 * as root created and has not handed over yet. */
static int
lookup_user(const char *username, const char *groupname, uid_t *uid,
        gid_t *gid) {
    /* errno only says something when no entry is returned */
    errno = 0;
    struct passwd *user = getpwnam(username);
    if (user == NULL) {
        if (errno != 0)
            err("getpwnam(): user %s: %s", username, strerror(errno));
        else
            err("getpwnam(): user %s does not exist", username);
        return -1;
    }

    *uid = user->pw_uid;
    *gid = user->pw_gid;

    if (groupname != NULL) {
        errno = 0;
        struct group *group = getgrnam(groupname);
        if (group == NULL) {
            if (errno != 0)
                err("getgrnam(): group %s: %s", groupname, strerror(errno));
            else
                err("getgrnam(): group %s does not exist", groupname);
            return -1;
        }

        *gid = group->gr_gid;
    }

    /* Root drops its privileges to them, and checks they are gone after */
    if (geteuid() == 0 && *uid == 0) {
        err("user %s is root: sniproxy must run as another user", username);
        return -1;
    }
    if (geteuid() == 0 && *gid == 0) {
        if (groupname != NULL)
            err("group %s is gid 0: sniproxy must run as another group",
                    groupname);
        else
            err("user %s has gid 0: give sniproxy another group", username);
        return -1;
    }

    return 0;
}

/* Started without root, sniproxy must already run as the configured user
 * and group, as it cannot switch to them: 0, or -1 after saying why not */
static int
running_as_user(uid_t uid, gid_t gid, const char *username) {
    if (getuid() != uid || geteuid() != uid) {
        err("Process UID does not match configured user %s", username);
        return -1;
    }
    if (getgid() != gid || getegid() != gid) {
        err("Process GID does not match configured gid %lu",
                (unsigned long)gid);
        return -1;
    }

    return 0;
}

static void
drop_perms(uid_t uid, gid_t gid) {
    /* Without root it already runs as uid and gid, see main() */
    if (getuid() != 0 || geteuid() != 0) {
        /* Started without root, it may still hold the capabilities of
         * its file, such as CAP_NET_BIND_SERVICE: they go as root does,
         * the initial listeners being bound and the binder holding its
         * own, but for CAP_NET_RAW for source client when it has it.
         * Only one given up here makes a reload adding source client
         * need a restart. */
        int had_net_raw = caps_limit_to_net_raw() == 0;
        int keep_net_raw = had_net_raw && config_uses_transparent_proxy(config);
        if (!keep_net_raw && caps_drop_all() < 0)
            fatal("dropping capabilities: %s", strerror(errno));
        transparent_proxy_capable = keep_net_raw || !had_net_raw;
        /* Still notify logger child so it can tighten sandboxing */
        if (logger_drop_privileges(uid, gid) < 0)
            fatal("logger_drop_privileges(): %s", strerror(errno));
        return;
    }

    /* drop any supplementary groups */
    if (setgroups(1, &gid) < 0)
        fatal("setgroups(): %s", strerror(errno));

    /* set the main gid */
    if (setgid(gid) < 0)
        fatal("setgid(): %s", strerror(errno));

    /* "source client" needs CAP_NET_RAW for IP_TRANSPARENT once root
     * is gone; keep the capabilities across setuid() and cut them down
     * to that one right after. */
    int keep_net_raw = config_uses_transparent_proxy(config);
    transparent_proxy_capable = keep_net_raw;
    if (keep_net_raw && caps_keep_on_setuid() < 0)
        fatal("keeping CAP_NET_RAW for source client: %s", strerror(errno));

    /* set the main uid - this is irreversible */
    if (setuid(uid) < 0)
        fatal("setuid(): %s", strerror(errno));

    /* verify privileges were actually dropped */
    if (getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0)
        fatal("Failed to drop privileges");
    make_undumpable();

    /* Now the owner of the log files, take their read permission away
     * from that user */
    logger_restrict_files();

    /* setuid() cleared them all, unless kept above or by the securebits */
    if (keep_net_raw && caps_limit_to_net_raw() < 0)
        fatal("limiting capabilities to CAP_NET_RAW: %s", strerror(errno));
    if (!keep_net_raw && caps_drop_all() < 0)
        fatal("dropping capabilities: %s", strerror(errno));

    /* Now that main process is unprivileged, tell logger child to drop too */
    if (logger_drop_privileges(uid, gid) < 0)
        fatal("logger_drop_privileges(): %s", strerror(errno));
}

/* Whether a unix socket listener is in a directory the binder could bind
 * one in again after a reload */
static int
config_has_unix_listener(const struct Config *cfg) {
    const struct Listener *listener;

    SLIST_FOREACH(listener, &cfg->listeners, entries) {
        const struct sockaddr *sa = address_sa(listener->address);
        if (sa != NULL && sa->sa_family == AF_UNIX &&
                binder_unix_path_allowed(
                    ((const struct sockaddr_un *)sa)->sun_path))
            return 1;
    }

    return 0;
}

static int
config_uses_transparent_proxy(const struct Config *cfg) {
    const struct Listener *listener;

    SLIST_FOREACH(listener, &cfg->listeners, entries)
        if (listener->transparent_proxy)
            return 1;
    return 0;
}

static void
rename_main_process(void) {
#ifdef __linux__
    (void)prctl(PR_SET_NAME, "sniproxy-mainloop", 0, 0, 0);
#endif
#if defined(HAVE_SETPROCTITLE) && !defined(__OpenBSD__)
    setproctitle("sniproxy-mainloop");
#endif
}

static void
perror_exit(const char *msg) {
    fatal("%s: %s", msg, strerror(errno));
}

static void
usage(void) {
    fprintf(stderr, "Usage: sniproxy [-c <config>] [-f] [-g] [-i] [-t] [-n <max file descriptor limit>] [-V] [-T <min TLS version>] [-d]\n");
#ifdef WORLD_READABLE_CONFIG
    fprintf(stderr, "       -g no effect: this build accepts a config up to mode 0644\n");
#else
    fprintf(stderr, "       -g allow group-read (0640) config permissions for SIGHUP reload\n");
#endif
    fprintf(stderr, "       -i allow a read-only config readable by all (immutable stores such as Nix)\n");
    fprintf(stderr, "       -c configuration file (default /etc/sniproxy.conf)\n");
    fprintf(stderr, "       -f run in the foreground\n");
    fprintf(stderr, "       -n file descriptor limit (default 65536)\n");
    fprintf(stderr, "       -t test configuration and exit\n");
    fprintf(stderr, "       -V print the version and exit\n");
    fprintf(stderr, "       -T <1.0|1.1|1.2|1.3> set minimum TLS client hello version (default 1.2)\n");
    fprintf(stderr, "       -d enable resolver debug logging\n");
}

static void
apply_mainloop_settings(struct ev_loop *loop, const struct Config *cfg) {
    ev_set_io_collect_interval(loop, cfg->io_collect_interval);
    ev_set_timeout_collect_interval(loop, cfg->timeout_collect_interval);
}

static size_t
effective_max_connections(const struct Config *cfg) {
    if (cfg->max_connections > 0) {
        /* The connections past it would get an error, not be refused */
        if (configured_fd_limit != 0 &&
                cfg->max_connections >= (size_t)configured_fd_limit / 2)
            warn("max_connections %zu needs more file descriptors than the "
                    "limit of %llu, two for each connection",
                    cfg->max_connections,
                    (unsigned long long)configured_fd_limit);
        return cfg->max_connections;
    }

    if (configured_fd_limit == 0)
        return 0;

    /* Keep 20% for listeners, resolver, etc., at least 256 descriptors
     * or half of a smaller limit. */
    size_t fd_budget = (size_t)configured_fd_limit;
    size_t headroom = fd_budget / 5;
    size_t min_headroom = fd_budget / 2 < 256 ? fd_budget / 2 : 256;
    if (headroom < min_headroom)
        headroom = min_headroom;

    /* A proxied connection holds two descriptors: the client socket and
     * the backend one. */
    size_t ceiling = (fd_budget - headroom) / 2;
    return ceiling > 0 ? ceiling : 1;
}

static int
parse_min_tls_version(const char *value, uint8_t *major, uint8_t *minor) {
    if (strlen(value) != 3 || strncmp(value, "1.", 2) != 0 ||
            value[2] < '0' || value[2] > '3')
        return 0;

    *major = 3;
    *minor = (uint8_t)(value[2] - '0' + 1);

    return 1;
}

/* Remove a pidfile just created, open as fd, unless the path names
 * another file by now */
static void
discard_pidfile(const char *path, int fd) {
    if (path_names_file(path, fd))
        (void)unlink(path);
    close(fd);
    if (pidfile_fd >= 0)
        close(pidfile_fd);
    pidfile_fd = -1;
}

/* Create the pidfile with O_EXCL and write our pid into it. Returns 0 when
 * this process created the file (the caller should then arrange removal at
 * exit), or -1 when no pidfile was created by this call (e.g. it already
 * existed). Post-creation validation failures still return 0: we own the
 * freshly created file and want it cleaned up. pidfile_fd is left open for
 * reading only, as the pid in it is not for this process to change. */
static int
write_pidfile(const char *path, pid_t pid, int was_free) {
    /* O_EXCL refuses an existing file, a hard or symbolic link included */
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno == EEXIST && was_free)
            fatal("PID file %s was just created: another instance is "
                    "starting", path);
        else if (errno == EEXIST)
            err("No PID file is written: %s exists and cannot be replaced",
                    path);
        else
            err("open PID file %s: %s", path, strerror(errno));
        return -1;
    }

    /* Without pidfile_fd the file would stay behind at exit. The path is
     * opened a second time for it, and in a directory of the unprivileged
     * user a process of that user can put another file or a link there
     * in between, which root must not open and keep. */
    struct stat st, again;
    pidfile_fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    int open_errno = errno;
    int replaced;
    if (pidfile_fd >= 0)
        replaced = fstat(fd, &st) != 0 || fstat(pidfile_fd, &again) != 0 ||
                again.st_dev != st.st_dev || again.st_ino != st.st_ino;
    else
        /* A link there is not followed, which fails in its own way on
         * each system. Any other failure of an open of the file just
         * made costs the pidfile only, as long as the path is seen to
         * name that file. */
        replaced = open_errno == ELOOP || open_errno == EMLINK ||
                !path_names_file(path, fd);
    if (replaced)
        fatal("PID file %s was replaced: another instance is starting", path);
    if (pidfile_fd < 0) {
        err("No PID file is written: cannot open %s again: %s", path,
                strerror(open_errno));
        discard_pidfile(path, fd);
        return -1;
    }

    /* Defense-in-depth: verify file was just created and we own it */
    if (st.st_nlink > 1) {
        err("PID file has unexpected link count: %lu",
                (unsigned long)st.st_nlink);
        close(fd);
        return 0;
    }

    if (st.st_uid != getuid()) {
        err("PID file owned by unexpected UID: %u (expected %u)",
                (unsigned int)st.st_uid, (unsigned int)getuid());
        close(fd);
        return 0;
    }

    if (dprintf(fd, "%d\n", (int)pid) < 0) {
        err("write PID file %s: %s", path, strerror(errno));
        discard_pidfile(path, fd);
        return -1;
    }
    /* While it was empty another one may have taken it for a stale file */
    if (!path_names_file(path, fd))
        fatal("PID file %s was replaced: another instance is starting", path);
    close(fd);

    return 0;
}

/* Only what a signal handler may do: note the signal and wake the loop. A
 * pipe that is full wakes it already. */
static void
signal_handler(int signum) {
    int saved_errno = errno;

    switch (signum) {
        case SIGHUP:
            got_sighup = 1;
            break;
        case SIGUSR1:
            got_sigusr1 = 1;
            break;
        case SIGCHLD:
            got_sigchld = 1;
            break;
        default:
            got_stop = 1;
    }
    if (signal_pipe[1] >= 0) {
        ssize_t written = write(signal_pipe[1], "", 1);

        (void)written;
    }
    errno = saved_errno;
}

static int
signal_pipe_open(void) {
    int fds[2];

    if (pipe(fds) < 0)
        return -1;
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(fds[i], F_GETFL);

        if (flags < 0 || fcntl(fds[i], F_SETFL, flags | O_NONBLOCK) < 0 ||
                set_cloexec(fds[i]) < 0) {
            int saved_errno = errno;

            close(fds[0]);
            close(fds[1]);
            errno = saved_errno;
            return -1;
        }
    }
    signal_pipe[0] = fds[0];
    signal_pipe[1] = fds[1];

    return 0;
}

/* Have the loop watch the pipe. A signal that came before there was a pipe
 * left no byte in it: the one written here has the first pass look at the
 * flags. */
static void
signal_watch(struct ev_loop *loop) {
    ev_io_init(&signal_watcher, signal_pipe_cb, signal_pipe[0], EV_READ);
    ev_timer_init(&signal_timer, signal_timer_cb, SIGNAL_RETRY_INTERVAL,
            SIGNAL_RETRY_INTERVAL);
    ev_io_start(loop, &signal_watcher);
    if (write(signal_pipe[1], "", 1) < 0)
        debug("signal pipe: %s", strerror(errno));
}

static void
signal_pipe_cb(struct ev_loop *loop, struct ev_io *w __attribute__((unused)),
        int revents) {
    /* The kernel could not watch the pipe, for want of memory in general,
     * and libev stopped the watcher: until it can, the flags are looked at
     * each second */
    if (revents & EV_ERROR) {
        if (!ev_is_active(&signal_timer))
            ev_timer_start(loop, &signal_timer);
        return;
    }

    handle_signals(loop);
}

static void
signal_timer_cb(struct ev_loop *loop, struct ev_timer *w,
        int revents __attribute__((unused))) {
    /* Still watched a second after it was asked for: the kernel took it */
    if (ev_is_active(&signal_watcher)) {
        ev_timer_stop(loop, w);
    } else {
        ev_io_set(&signal_watcher, signal_pipe[0], EV_READ);
        ev_io_start(loop, &signal_watcher);
    }

    handle_signals(loop);
}

/* Act on the signals that came. A flag is cleared before its signal is
 * acted on: one that comes meanwhile sets it again, and has written to the
 * pipe. */
static void
handle_signals(struct ev_loop *loop) {
    char drain[64];

    while (read(signal_pipe[0], drain, sizeof(drain)) == (ssize_t)sizeof(drain))
        continue;

    if (got_sigchld) {
        pid_t pid;
        int status;

        got_sigchld = 0;
        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            helper_report_status(pid, status);
            binder_child_ended(pid, status);
        }
    }

    if (got_sighup) {
        got_sighup = 0;
        reopen_loggers();
        reload_config(config, loop);
        if (!transparent_proxy_capable &&
                config_uses_transparent_proxy(config))
            warn("source client needs a restart: CAP_NET_RAW "
                    "was given up when privileges were dropped");
        apply_mainloop_settings(loop, config);
        connections_set_global_limit(effective_max_connections(config));
    }

    if (got_sigusr1) {
        got_sigusr1 = 0;
        print_connections();
    }

    if (got_stop) {
        stopping = 1;
        ev_break(loop, EVBREAK_ALL);
    }
}

/* What a helper process, forked from this one, is not to keep of it: the
 * buffers of the connections and the keys of the channels to the other
 * helpers */
static void
forget_in_helper(void) {
    connections_wipe_buffers();
    binder_forget_channel();
    resolv_forget_channel();
}

/* When libev cannot go on it says why on standard error, which a daemon does
 * not have, and aborts */
static void
loop_failed(const char *msg) {
    err("The event loop failed: %s: %s", msg, strerror(errno));
    abort();
}

static void *
loop_realloc(void *ptr, long size) {
    static int failed = 0;

    if (size == 0) {
        free(ptr);
        return NULL;
    }

    ptr = realloc(ptr, (size_t)size);
    /* Once only: logging may start a timer, which takes memory as well */
    if (ptr == NULL && !failed) {
        failed = 1;
        err("The event loop is out of memory");
    }

    return ptr;
}
