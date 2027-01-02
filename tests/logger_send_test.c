/* A logger that the kernel has no memory to pass messages to for a while must
 * go on: only the lines of that time are missing, and they are counted. So
 * are those the file system has no room for. */

#undef NDEBUG
#include <assert.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "loop.h"
#include "fd_util.h"
#include "logger.h"
#include "failing_ipc_crypto.h"

/* The one loop of the tests that need one */
static struct loop *
test_loop(void) {
    static struct loop *loop;

    if (loop == NULL)
        loop = loop_new();
    assert(loop != NULL);
    return loop;
}

static void
read_file(const char *path, char *text, size_t size) {
    FILE *file = fopen(path, "r");
    size_t len = 0;

    if (file != NULL) {
        len = fread(text, 1, size - 1, file);
        fclose(file);
    }
    text[len] = '\0';
}

/* The logger writes in its own time: give it five seconds */
static int
appears(const char *path, const char *line) {
    const struct timespec pause = { 0, 10 * 1000000L };
    char text[4096];

    for (int i = 0; i < 500; i++) {
        read_file(path, text, sizeof(text));
        if (strstr(text, line) != NULL)
            return 1;
        nanosleep(&pause, NULL);
    }

    return 0;
}

static int
open_files(void) {
    int count = 0;

    for (int fd = 0; fd < 256; fd++)
        count += fcntl(fd, F_GETFD) != -1;

    return count;
}

/* How many lines a log says could not be written */
static long
lost_lines(const char *text) {
    const char *p = strstr(text, " log messages could not be written: ");

    if (p == NULL)
        return 0;
    while (p > text && isdigit((unsigned char)p[-1]))
        p--;

    return strtol(p, NULL, 10);
}

static int
whole_lines(const char *text) {
    int count = 0;

    while ((text = strchr(text, '\n')) != NULL) {
        text++;
        count++;
    }

    return count;
}

/* The channel to the logger holds no more than 8 kB on macOS, and a line that
 * does not fit is dropped. A second log tells when the logger has dealt with
 * the lines so far. */
static void
log_200_lines(struct Logger *marks, const char *marks_path) {
    static int count = 0;
    char mark[32];

    for (int i = 0; i < 200; i++) {
        notice("message %d", i);
        if (i % 10 == 9) {
            snprintf(mark, sizeof(mark), "mark %d\n", ++count);
            log_msg(marks, LOG_NOTICE, "mark %d", count);
            assert(appears(marks_path, mark));
        }
    }
}

/* A limit on the file size stands in for a full disk. A rotation makes room,
 * and so does cutting the file short. */
static void
test_full_log(const char *path, const char *rotated, const char *marks_path) {
    const struct rlimit limit = { 4096, 4096 };
    char text[8192];

    signal(SIGXFSZ, SIG_IGN);
    assert(setrlimit(RLIMIT_FSIZE, &limit) == 0);
    set_default_logger(new_file_logger(path));
    struct Logger *marks = logger_ref_get(new_file_logger(marks_path));
    assert(marks != NULL);
    assert(logger_process_is_active());

    log_200_lines(marks, marks_path);
    assert(rename(path, rotated) == 0);
    reopen_loggers();
    notice("after the rotation");
    assert(appears(path, "after the rotation\n"));

    read_file(rotated, text, sizeof(text));
    int whole = whole_lines(text);
    read_file(path, text, sizeof(text));
    assert(whole > 0 && whole < 200);
    assert(whole + lost_lines(text) == 200);
    assert(whole_lines(text) == 2 && text[0] != '\n');

    log_200_lines(marks, marks_path);
    logger_ref_put(marks);

#ifndef __APPLE__
    /* macOS checks the limit at the end of the last write, not of the file,
     * so that cutting the file short makes no room there */
    read_file(path, text, sizeof(text));
    /* Not every system writes a part of a line */
    if (text[strlen(text) - 1] != '\n') {
        size_t len = (size_t)(strchr(text + 1000, '\n') - text) + 5;

        assert(truncate(path, (off_t)len) == 0);
        notice("with room again");
        assert(appears(path, "with room again\n"));
        whole = whole_lines(text);
        read_file(path, text, sizeof(text));
        assert(text[len] == '\n');
        assert(whole - 2 + lost_lines(text + len) == 200);
        assert(whole_lines(text + len) == 3);
    }
#endif
}

static volatile pid_t *logger_pid;

static void
note_logger_pid(void) {
    *logger_pid = getpid();
}

/* Before the first logger starts */
static void
learn_logger_pid(void) {
    logger_pid = mmap(NULL, sizeof(*logger_pid), PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANON, -1, 0);
    assert(logger_pid != MAP_FAILED);
    logger_set_fork_child_hook(note_logger_pid);
}

static void
kill_logger(void) {
    pid_t pid = *logger_pid;

    assert(pid > 0 && kill(pid, SIGKILL) == 0);
    assert(waitpid(pid, NULL, 0) == pid);
}

/* What the main process could not write while there was no logger is told
 * by the next one, and only once */
static void
test_full_log_without_logger(const char *path, const char *rotated,
        const char *marks_path) {
    const struct rlimit limit = { 4096, 4096 };
    char text[4096];

    signal(SIGXFSZ, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    assert(setrlimit(RLIMIT_FSIZE, &limit) == 0);
    learn_logger_pid();
    set_default_logger(new_file_logger(path));
    struct Logger *marks = logger_ref_get(new_file_logger(marks_path));
    logger_start_health_check(test_loop());

    log_200_lines(marks, marks_path);
    kill_logger();
    for (int i = 0; i < 20; i++)
        notice("without a logger");
    assert(!logger_process_is_active());
    for (int i = 0; i < 10 && !logger_process_is_active(); i++)
        assert(loop_run(test_loop(), LOOP_ONCE) == 0);
    assert(logger_process_is_active());

    assert(rename(path, rotated) == 0);
    reopen_loggers();
    notice("after the rotation");
    assert(appears(path, "after the rotation\n"));
    read_file(path, text, sizeof(text));
    assert(lost_lines(text) >= 20);

    kill_logger();
    notice("without a logger again");
    read_file(path, text, sizeof(text));
    assert(strstr(text, "without a logger again") != NULL);
    assert(lost_lines(strstr(text, "after the rotation")) == 0);
    logger_ref_put(marks);
}

/* The width message i of a round is padded to */
static int
message_width(int round, int i) {
    return 4 + (i * 37 + round) % 900;
}

/* The messages of a round that came whole, and those reported as lost */
static long
accounted_for(const char *text, int round) {
    static const char start[] = "nobody reads message ";
    static const char report[] = " log messages could not be written: ";
    long count = 0;

    for (const char *p = text; (p = strstr(p, start)) != NULL; ) {
        p += strlen(start);
        count += strspn(p, "0123456789") ==
                (size_t)message_width(round, atoi(p));
    }
    for (const char *p = text; (p = strstr(p, report)) != NULL; p++)
        count += lost_lines(p - 10);

    return count;
}

/* Standard error may be a pipe, a socket or a terminal whose reader has
 * stopped */
static void
fill_stderr(int reader, int writer) {
    static char text[1 << 20];

    assert(dup2(writer, STDERR_FILENO) == STDERR_FILENO);
    logger_open_terminal_again();
    assert(fcntl(reader, F_SETFL, O_NONBLOCK) == 0);

    alarm(20);
    for (int round = 0; round < 50; round++) {
        size_t len = 0;

        for (int i = 0; i < 2000; i++)
            notice("nobody reads message %0*d", message_width(round, i), i);
        for (int again = 0; again < 2; again++) {
            for (ssize_t n; (n = read(reader, text + len,
                            sizeof(text) - 1 - len)) > 0; )
                len += (size_t)n;
            if (!again)
                notice("read again");
        }
        text[len] = '\0';
        assert(strstr(text, "read again") != NULL);
        assert(lost_lines(text) > 0);
        assert(accounted_for(text, round) >= 2000);
    }
}

/* A helper process leaves the report of what was lost to the main process */
static void
test_helper_reports_nothing(const char *path __attribute__((unused)),
        const char *rotated __attribute__((unused)),
        const char *marks_path __attribute__((unused))) {
    static char text[1 << 20];
    int fds[2], status;

    assert(pipe(fds) == 0);
    assert(dup2(fds[1], STDERR_FILENO) == STDERR_FILENO);
    for (int i = 0; i < 5000; i++)
        notice("nobody reads message %d", i);
    assert(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
    while (read(fds[0], text, sizeof(text)) > 0)
        ;

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        logger_post_fork_child_disinherit();
        notice("the helper starts");
        _exit(EXIT_SUCCESS);
    }
    assert(waitpid(pid, &status, 0) == pid && status == 0);
    notice("the main process goes on");
    ssize_t len = read(fds[0], text, sizeof(text) - 1);
    assert(len > 0);
    text[len] = '\0';
    const char *report = strstr(text, "could not be written");
    assert(report != NULL && strstr(text, "the helper starts") < report);
    assert(strstr(report + 1, "could not be written") == NULL);
}

/* The number of lines a log lost is kept while nobody reads the report of it */
static void
test_unread_report(const char *path, const char *rotated __attribute__((unused)),
        const char *marks_path __attribute__((unused))) {
    static char text[1 << 20];
    int fds[2];

    failing_sends_init();
    struct Logger *file = logger_ref_get(new_file_logger(path));
    assert(file != NULL && logger_process_is_active());
    assert(pipe(fds) == 0);
    fail_sends(FAIL_MAIN, 60000);
    for (int i = 0; i < 300; i++)
        log_msg(file, LOG_NOTICE, "line %d", i);
    assert(failed_sends() == 300);
    fail_sends(FAIL_MAIN, 0);

    assert(dup2(fds[1], STDERR_FILENO) == STDERR_FILENO);
    for (int i = 0; i < 5000; i++)
        notice("nobody reads message %0*d", message_width(0, i), i);
    for (int i = 0; i < 3; i++)
        log_msg(file, LOG_NOTICE, "taken again");
    assert(appears(path, "taken again"));
    assert(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);

    size_t len = 0;
    for (int again = 0; again < 2; again++) {
        for (ssize_t n; (n = read(fds[0], text + len,
                        sizeof(text) - 1 - len)) > 0; )
            len += (size_t)n;
        if (!again)
            notice("read again");
    }
    text[len] = '\0';
    assert(accounted_for(text, 0) == 5000 + 300);
    logger_ref_put(file);
}

static void
stop_loop(struct loop *loop, struct loop_timer *w __attribute__((unused))) {
    loop_stop(loop);
}

/* What stops the logger, as a file system that hangs, is not to stop the
 * main process as well: it opens no log file until another logger answers */
static void
test_reopen_without_answer(const char *path, const char *rotated,
        const char *marks_path __attribute__((unused))) {
    struct loop *loop = test_loop();
    struct loop_timer timer;

    learn_logger_pid();
    set_default_logger(new_file_logger(path));
    assert(loop != NULL && logger_process_is_active());
    logger_start_health_check(loop);
    notice("before");
    assert(appears(path, "before"));

    assert(*logger_pid > 0 && kill(*logger_pid, SIGSTOP) == 0);
    for (int i = 0; i < 20000; i++)
        notice("line %d that no logger reads", i);
    reopen_loggers();
    assert(!logger_process_is_active());

    assert(rename(path, rotated) == 0);
    reopen_loggers();
    assert(access(path, F_OK) != 0);

    loop_timer_init(&timer, stop_loop, 0.5, 0.5);
    loop_timer_start(loop, &timer);
    /* Five seconds at best, and half a minute more if a check comes early */
    for (int i = 0; i < 90 && access(path, F_OK) != 0; i++)
        assert(loop_run(loop, 0) == 0);
    notice("after");
    assert(appears(path, "after"));
}

static void
test_unread_stderr(const char *path __attribute__((unused)),
        const char *rotated __attribute__((unused)),
        const char *marks_path __attribute__((unused))) {
    int fds[2];

    assert(pipe(fds) == 0);
    fill_stderr(fds[0], fds[1]);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    fill_stderr(fds[0], fds[1]);

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) < 0 || unlockpt(master) < 0)
        return;
    int terminal = open(ptsname(master), O_RDWR | O_NOCTTY);
    if (terminal >= 0)
        fill_stderr(master, terminal);
}

/* A helper that crashes ends then, for the main process to replace it */
static void
test_unread_crash(const char *path __attribute__((unused)),
        const char *rotated __attribute__((unused)),
        const char *marks_path __attribute__((unused))) {
    const struct rlimit no_core = { 0, 0 };
    int fds[2], status;

    assert(pipe(fds) == 0 && fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0);
    while (write(fds[1], "x", 1) == 1)
        ;
    assert(fcntl(fds[1], F_SETFL, 0) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        assert(setrlimit(RLIMIT_CORE, &no_core) == 0);
        assert(dup2(fds[1], STDERR_FILENO) == STDERR_FILENO);
        helper_install_crash_handler("helper");
        alarm(10);
        raise(SIGSEGV);
        _exit(EXIT_SUCCESS);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
}

/* In a process of its own, as the limit stays */
static void
run(void (*test)(const char *, const char *, const char *), const char *path,
        const char *rotated, const char *marks_path) {
    int status;
    pid_t pid = fork();

    assert(pid >= 0);
    if (pid == 0) {
        test(path, rotated, marks_path);
        exit(EXIT_SUCCESS);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
    unlink(path);
    unlink(rotated);
    unlink(marks_path);
}

int
main(void) {
    char cwd[PATH_MAX - 32], path[PATH_MAX], rotated[PATH_MAX];
    char marks[PATH_MAX];
    char text[4096];

    /* As root the logger takes no relative path */
    assert(getcwd(cwd, sizeof(cwd)) != NULL);
    snprintf(path, sizeof(path), "%s/logger_send_test.out", cwd);
    snprintf(rotated, sizeof(rotated), "%s/logger_send_test.out.1", cwd);
    snprintf(marks, sizeof(marks), "%s/logger_send_test.out.2", cwd);
    unlink(path);
    unlink(rotated);
    unlink(marks);

    failing_sends_init();
    run(test_full_log, path, rotated, marks);
    run(test_full_log_without_logger, path, rotated, marks);
    run(test_reopen_without_answer, path, rotated, marks);
    run(test_unread_stderr, path, rotated, marks);
    run(test_unread_crash, path, rotated, marks);
    run(test_helper_reports_nothing, path, rotated, marks);
    run(test_unread_report, path, rotated, marks);

    struct Logger *logger = new_file_logger(path);
    assert(logger != NULL);
    set_default_logger(logger);
    assert(logger_process_is_active());

    notice("line one");
    fail_sends(FAIL_MAIN, 60000);
    notice("line two");
    assert(failed_sends() == 1);
    fail_sends(FAIL_MAIN, 0);
    assert(logger_process_is_active());
    notice("line three");
    assert(appears(path, "1 log messages were dropped"));
    read_file(path, text, sizeof(text));
    assert(strstr(text, "line one") != NULL);
    assert(strstr(text, "line two") == NULL);
    assert(strstr(text, "line three") != NULL);

    /* Nor is the logger replaced when there is no memory for a new key */
    fail_rekey();
    notice("line of the failed rekey");
    notice("line of the new key");
    assert(appears(path, "line of the new key"));
    read_file(path, text, sizeof(text));
    assert(strstr(text, "line of the failed rekey") == NULL);
    assert(logger_process_is_active());

    /* The count is not hidden by the priority of the log */
    set_logger_priority(logger, LOG_ERR);
    for (int i = 0; i < 3; i++) {
        fail_sends(FAIL_MAIN, i < 2 ? 60000 : 0);
        err("line of an error");
    }
    assert(appears(path, "2 log messages were dropped"));
    set_logger_priority(logger, LOG_DEBUG);

    /* A rotation is not given up at once */
    assert(rename(path, rotated) == 0);
    fail_sends(FAIL_MAIN, 40);
    reopen_loggers();
    assert(failed_sends() > 0);
    fail_sends(FAIL_MAIN, 0);
    assert(logger_process_is_active());
    notice("line four");
    assert(appears(path, "line four"));

    /* The files are the logger's: none stays open here */
    int before = open_files();
    for (int i = 0; i < 3; i++)
        reopen_loggers();
    struct Logger *other = logger_ref_get(new_file_logger(marks));
    assert(other != NULL);
    logger_ref_put(other);
    assert(open_files() == before);
    unlink(marks);

    unlink(path);
    unlink(rotated);

    return 0;
}
