/* Unit tests for the event loop: descriptors, timers, signals, and a
 * kernel that refuses to watch. A slow machine does not fail them: what is
 * asked of time is that it passes. Three places ask more: that a signal is
 * acted on within 0.8 seconds in one of three tries, that the process is
 * not held up for 0.4 seconds between two passes that follow each other,
 * and not for a second twice while the kernel refuses. A loop that waits
 * where it should not is ended by a timer of 100 seconds, which the test
 * then finds used up, or by an alarm. */

#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#include <sys/syscall.h>
#else
#include <sys/event.h>
#include <dlfcn.h>
#endif
#include "loop.h"

/* While set, the kernel takes no new descriptor to watch */
static int refuse;
/* The signal to raise once, right before the next wait */
static int raise_in_wait;
/* How often the loop waited, for how long the last time (below zero for as
 * long as it takes), and how often the kernel refused */
static int waits;
static double last_wait;
static int refusals;

/* loop.c, linked into this program, calls these in place of the system's */
#ifdef __linux__
/* While set, the kernel changes nothing for a descriptor it watches */
static int refuse_change;

int
epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    if ((refuse && op == EPOLL_CTL_ADD) ||
            (refuse_change && op == EPOLL_CTL_MOD)) {
        refusals++;
        errno = ENOSPC;
        return -1;
    }
    return (int)syscall(SYS_epoll_ctl, epfd, op, fd, event);
}

int
epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    if (raise_in_wait != 0) {
        int signum = raise_in_wait;

        raise_in_wait = 0;
        (void)raise(signum);
    }
    waits++;
    last_wait = timeout < 0 ? -1.0 : (double)timeout / 1000.0;
    return (int)syscall(SYS_epoll_pwait, epfd, events, maxevents, timeout,
            NULL, (size_t)8);
}
#else
int
kevent(int kq, const struct kevent *changes, int nchanges,
        struct kevent *events, int nevents, const struct timespec *timeout) {
    static int (*real)(int, const struct kevent *, int, struct kevent *, int,
            const struct timespec *);
    int refused = 0;

    if (real == NULL) {
        void *found = dlsym(RTLD_NEXT, "kevent");

        memcpy(&real, &found, sizeof(real));
    }
    if (raise_in_wait != 0 && nevents > 0) {
        int signum = raise_in_wait;

        raise_in_wait = 0;
        (void)raise(signum);
    }
    if (nevents > 0) {
        waits++;
        last_wait = timeout == NULL ? -1.0 :
                (double)timeout->tv_sec + (double)timeout->tv_nsec / 1e9;
    }
    if (!refuse)
        return real(kq, changes, nchanges, events, nevents, timeout);

    /* As the kernel does: a change it refuses comes back as an event, the
     * others are made, and it does not wait then */
    for (int i = 0; i < nchanges; i++) {
        if (!(changes[i].flags & EV_ADD)) {
            (void)real(kq, &changes[i], 1, NULL, 0, NULL);
        } else if (refused < nevents) {
            events[refused] = changes[i];
            events[refused].flags = EV_ERROR;
            events[refused].data = ENOMEM;
            refused++;
            refusals++;
        }
    }
    if (refused > 0)
        return refused;
    return real(kq, NULL, 0, events, nevents, timeout);
}
#endif

static double
now(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void
pair(int fds[2]) {
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
}

static int
near(double a, double b) {
    return a - b < 0.001 && b - a < 0.001;
}

static int
open_descriptors(void) {
    int count = 0;

    for (int fd = 0; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) != -1)
            count++;
    return count;
}

/* Passes without waiting until nothing more happens in one */
static int calls;

static void
settle(struct loop *loop) {
    int before;

    do {
        before = calls;
        assert(loop_run(loop, LOOP_NOWAIT) == 0);
    } while (calls != before);
}

static void
stop_cb(struct loop *loop, struct loop_timer *w) {
    (void)w;
    loop_stop(loop);
}

/* Run for this long, or until something stops the run */
static void
run_for(struct loop *loop, double seconds) {
    struct loop_timer end;

    loop_update(loop);
    loop_timer_init(&end, stop_cb, seconds, 0.0);
    loop_timer_start(loop, &end);
    assert(loop_run(loop, 0) == 0);
    loop_timer_stop(loop, &end);
}

/* With nothing ready and nothing due the loop waits: it does not go round */
static void
quiet(struct loop *loop) {
    clock_t used = clock();
    double start = now();

    run_for(loop, 0.3);
    assert((double)(clock() - used) / CLOCKS_PER_SEC < (now() - start) / 2);
}

static int last_events;

static void
count_cb(struct loop *loop, struct loop_io *w, int events) {
    (void)loop;
    (void)w;
    calls++;
    last_events = events;
}

static void
test_io(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    int fds[2];

    assert(loop != NULL);
    pair(fds);

    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    assert(!loop_io_active(&w));
    loop_io_start(loop, &w);
    assert(loop_io_active(&w));
    calls = 0;
    settle(loop);
    assert(calls == 0);

    assert(write(fds[1], "x", 1) == 1);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1 && last_events == LOOP_READ);
    /* Still there to be read: found again */
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 2);

    /* Both, of which only what is waited for is passed on */
    loop_io_events(loop, &w, LOOP_READ | LOOP_WRITE);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 3 && last_events == (LOOP_READ | LOOP_WRITE));
    loop_io_events(loop, &w, LOOP_WRITE);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 4 && last_events == LOOP_WRITE);

    /* Waiting for nothing stops it */
    loop_io_events(loop, &w, 0);
    assert(!loop_io_active(&w));
    settle(loop);
    assert(calls == 4);

    /* Stopped, it is not called for what its descriptor is still ready for */
    loop_io_events(loop, &w, LOOP_READ | LOOP_WRITE);
    loop_io_start(loop, &w);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 5);
    loop_io_stop(loop, &w);
    assert(!loop_io_active(&w));
    settle(loop);
    assert(calls == 5);

    /* No longer waited on for room to write, the kernel is told so: the
     * loop does not go round for a socket that has room all the time */
    char c;
    assert(read(fds[0], &c, 1) == 1);
    loop_io_start(loop, &w);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 6 && last_events == LOOP_WRITE);
    loop_io_events(loop, &w, LOOP_READ);
    quiet(loop);
    assert(calls == 6);
    loop_io_stop(loop, &w);

    /* Neither a closed descriptor nor one that waits for nothing starts */
    close(fds[0]);
    close(fds[1]);
    loop_io_init(&w, count_cb, -1, LOOP_READ);
    loop_io_start(loop, &w);
    assert(!loop_io_active(&w));
    loop_free(loop);
}

/* The other end of a pipe that is closed is told to the one that waits at
 * this end, though there is nothing to read and no room to write. OpenBSD
 * does not tell the writer of a full pipe that its reader is gone. */
static void
test_pipe_ends(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    int fds[2];

    assert(pipe(fds) == 0);
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    loop_io_start(loop, &w);
    calls = 0;
    settle(loop);
    assert(calls == 0);
    close(fds[1]);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1 && last_events == LOOP_READ);
    loop_io_stop(loop, &w);
    close(fds[0]);

#ifdef __linux__
    char block[4096];

    assert(pipe(fds) == 0);
    assert(fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0);
    memset(block, 0, sizeof(block));
    while (write(fds[1], block, sizeof(block)) > 0)
        continue;
    loop_io_init(&w, count_cb, fds[1], LOOP_WRITE);
    loop_io_start(loop, &w);
    calls = 0;
    settle(loop);
    assert(calls == 0);
    close(fds[0]);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1 && last_events == LOOP_WRITE);
    loop_io_stop(loop, &w);
    close(fds[1]);
#endif

    loop_free(loop);
}

/* One that is stopped by another in the pass in which both are ready is not
 * called, and the loop has no more to do with it: what it is part of may be
 * freed */
static struct loop_io one, two;

static void
stop_other_cb(struct loop *loop, struct loop_io *w, int events) {
    struct loop_io *other = w == &one ? &two : &one;

    (void)events;
    calls++;
    loop_io_stop(loop, other);
    memset(other, 0xff, sizeof(*other));
}

static void
test_stop_other(void) {
    struct loop *loop = loop_new();
    int a[2], b[2];

    pair(a);
    pair(b);
    assert(write(a[1], "x", 1) == 1);
    assert(write(b[1], "x", 1) == 1);
    loop_io_init(&one, stop_other_cb, a[0], LOOP_READ);
    loop_io_init(&two, stop_other_cb, b[0], LOOP_READ);
    loop_io_start(loop, &one);
    loop_io_start(loop, &two);
    calls = 0;
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1);

    /* The one that was called is the one left */
    loop_io_stop(loop, one.cb == stop_other_cb ? &one : &two);
    close(a[0]);
    close(a[1]);
    close(b[0]);
    close(b[1]);
    loop_free(loop);
}

/* Two that are ready in the same pass: the first to be called stops the
 * other, closes its descriptor and has a new one watched in its place */
static struct loop_io first, second;
static int fresh[2] = { -1, -1 };

static void
replace_cb(struct loop *loop, struct loop_io *w, int events) {
    struct loop_io *other = w == &first ? &second : &first;
    char c;

    (void)events;
    calls++;
    assert(read(w->fd, &c, 1) == 1);
    if (fresh[0] >= 0)
        return;

    loop_io_stop(loop, other);
    close(other->fd);
    pair(fresh);
    loop_io_init(other, replace_cb, fresh[0], LOOP_READ);
    loop_io_start(loop, other);
}

static void
test_stop_in_callback(void) {
    struct loop *loop = loop_new();
    int a[2], b[2];

    pair(a);
    pair(b);
    loop_io_init(&first, replace_cb, a[0], LOOP_READ);
    loop_io_init(&second, replace_cb, b[0], LOOP_READ);
    loop_io_start(loop, &first);
    loop_io_start(loop, &second);
    assert(write(a[1], "x", 1) == 1);
    assert(write(b[1], "x", 1) == 1);

    /* What the kernel found for the one that was stopped is not passed to
     * the one that took its place */
    calls = 0;
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1);
    settle(loop);
    assert(calls == 1);

    assert(write(fresh[1], "y", 1) == 1);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 2);

    loop_io_stop(loop, &first);
    loop_io_stop(loop, &second);
    close(first.fd);
    close(second.fd);
    close(a[1]);
    close(b[1]);
    close(fresh[1]);
    fresh[0] = fresh[1] = -1;
    loop_free(loop);
}

/* A watcher that is stopped is no more the loop's, whatever the loop had
 * done with it so far */
static void
test_gone_watchers(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    int fds[2];

    pair(fds);
    assert(write(fds[1], "x", 1) == 1);

    /* Before the kernel was told of it */
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    loop_io_start(loop, &w);
    loop_io_stop(loop, &w);
    memset(&w, 0xff, sizeof(w));
    calls = 0;
    settle(loop);
    assert(calls == 0);

    /* Once the kernel watches it, with the descriptor closed right after */
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    loop_io_start(loop, &w);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1);
    loop_io_stop(loop, &w);
    close(fds[0]);
    memset(&w, 0xff, sizeof(w));
    settle(loop);
    assert(calls == 1);

    close(fds[1]);
    loop_free(loop);
}

/* More than the kernel is told of, or tells of, at once */
#define CROWD 600
static struct loop_io crowd[CROWD];
static int crowd_fd[CROWD];
static int crowd_calls[CROWD];

static void
crowd_cb(struct loop *loop, struct loop_io *w, int events) {
    (void)loop;
    (void)events;
    crowd_calls[w - crowd]++;
}

static void
test_many_watchers(void) {
    struct rlimit limit;
    struct loop *loop;
    int called = 0;

    /* Not where that many descriptors cannot be had */
    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    if (limit.rlim_cur < CROWD + 64) {
        limit.rlim_cur = CROWD + 64;
        if (limit.rlim_max < limit.rlim_cur ||
                setrlimit(RLIMIT_NOFILE, &limit) < 0) {
            fprintf(stderr, "loop_test: the limit of open files does not "
                    "allow the test with %d watchers\n", CROWD);
            return;
        }
    }

    loop = loop_new();
    memset(crowd_calls, 0, sizeof(crowd_calls));
    for (int i = 0; i < CROWD; i += 2)
        pair(&crowd_fd[i]);
    for (int i = 0; i < CROWD; i++) {
        loop_io_init(&crowd[i], crowd_cb, crowd_fd[i], LOOP_WRITE);
        loop_io_start(loop, &crowd[i]);
    }

    /* All of them have room: each is called, within a few passes */
    for (int pass = 0; pass < 6; pass++)
        assert(loop_run(loop, LOOP_ONCE) == 0);
    for (int i = 0; i < CROWD; i++)
        called += crowd_calls[i] > 0;
    assert(called == CROWD);

    for (int i = 0; i < CROWD; i++) {
        loop_io_stop(loop, &crowd[i]);
        close(crowd_fd[i]);
    }
    memset(crowd, 0xff, sizeof(crowd));
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    loop_free(loop);
}

static void
test_feed(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    int fds[2];

    pair(fds);
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);

    /* Not to one that is stopped */
    calls = 0;
    loop_io_feed(loop, &w, LOOP_READ);
    settle(loop);
    assert(calls == 0);

    loop_io_start(loop, &w);
    loop_io_feed(loop, &w, LOOP_READ);
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    assert(calls == 1 && last_events == LOOP_READ);
    /* Nor what it does not wait for */
    loop_io_feed(loop, &w, LOOP_WRITE);
    settle(loop);
    assert(calls == 1);
    /* Nor once it was stopped */
    loop_io_feed(loop, &w, LOOP_READ);
    loop_io_stop(loop, &w);
    loop_io_start(loop, &w);
    settle(loop);
    assert(calls == 1);

    assert(!loop_io_ready(loop, &w, LOOP_READ));
    assert(!loop_io_ready(loop, &w, LOOP_WRITE));
    assert(write(fds[1], "x", 1) == 1);
    assert(loop_io_ready(loop, &w, LOOP_READ));
    /* Which has it called, also when what was there is gone by then */
    char c;
    assert(read(fds[0], &c, 1) == 1);
    calls = 0;
    settle(loop);
    assert(calls == 1 && last_events == LOOP_READ);
    assert(write(fds[1], "x", 1) == 1);
    loop_io_stop(loop, &w);
    assert(!loop_io_ready(loop, &w, LOOP_READ));

    close(fds[0]);
    close(fds[1]);
    loop_free(loop);
}

/* What can be written to is called ahead of what can only be read, in
 * whichever order they were started */
static struct loop_io *called[4];
static int called_events[4];
static int called_len;

static void
called_cb(struct loop *loop, struct loop_io *w, int events) {
    (void)loop;
    assert(called_len < 4);
    called_events[called_len] = events;
    called[called_len++] = w;
}

static void
test_write_first(void) {
    int a[2], b[2];

    pair(a);
    pair(b);
    assert(write(a[1], "x", 1) == 1);
    for (int swap = 0; swap <= 1; swap++) {
        struct loop *loop = loop_new();
        struct loop_io reader, writer;

        loop_io_init(&reader, called_cb, a[0], LOOP_READ);
        loop_io_init(&writer, called_cb, b[0], LOOP_WRITE);
        loop_io_start(loop, swap ? &writer : &reader);
        loop_io_start(loop, swap ? &reader : &writer);
        called_len = 0;
        assert(loop_run(loop, LOOP_ONCE) == 0);
        assert(called_len == 2 && called[0] == &writer &&
                called[1] == &reader);
        loop_io_stop(loop, &reader);
        loop_io_stop(loop, &writer);

        /* What was fed and what the kernel finds for one watcher is one
         * call, ahead of the others when it can be written to */
        loop_io_events(loop, &writer, LOOP_READ | LOOP_WRITE);
        loop_io_start(loop, &reader);
        loop_io_start(loop, &writer);
        loop_io_feed(loop, &reader, LOOP_READ);
        loop_io_feed(loop, &writer, LOOP_READ);
        called_len = 0;
        assert(loop_run(loop, LOOP_ONCE) == 0);
        assert(called_len == 2 && called[0] == &writer &&
                called_events[0] == (LOOP_READ | LOOP_WRITE) &&
                called[1] == &reader);
        loop_io_stop(loop, &reader);
        loop_io_stop(loop, &writer);
        loop_free(loop);
    }
    close(a[0]);
    close(a[1]);
    close(b[0]);
    close(b[1]);
}

/* One that feeds itself is called once in a pass, so that timers run */
static void
greedy_cb(struct loop *loop, struct loop_io *w, int events) {
    (void)events;
    calls++;
    loop_io_feed(loop, w, LOOP_READ);
}

static int timer_calls;

static void
timer_count_cb(struct loop *loop, struct loop_timer *w) {
    (void)loop;
    (void)w;
    timer_calls++;
}

static void
test_feed_is_fair(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    struct loop_timer t;
    int fds[2];

    pair(fds);
    loop_io_init(&w, greedy_cb, fds[0], LOOP_READ);
    loop_io_start(loop, &w);
    loop_io_feed(loop, &w, LOOP_READ);
    loop_timer_init(&t, timer_count_cb, 0.0, 0.0);
    loop_timer_start(loop, &t);

    calls = timer_calls = 0;
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 2 && timer_calls == 1);

    loop_io_stop(loop, &w);
    close(fds[0]);
    close(fds[1]);
    loop_free(loop);
}

#define ORDER_MAX 8
static struct loop_timer *order[ORDER_MAX];
static int order_len;

static void
order_cb(struct loop *loop, struct loop_timer *w) {
    (void)loop;
    assert(order_len < ORDER_MAX);
    order[order_len++] = w;
}

/* Stops the run at its third call */
static void
third_cb(struct loop *loop, struct loop_timer *w) {
    (void)w;
    if (++timer_calls == 3)
        loop_stop(loop);
}

static void
test_timers(void) {
    struct loop *loop = loop_new();
    struct loop_timer a, b, c;
    double start, left;

    /* In the order they are due, whatever the order they were started in */
    loop_update(loop);
    loop_timer_init(&a, order_cb, 0.03, 0.0);
    loop_timer_init(&b, order_cb, 0.01, 0.0);
    loop_timer_init(&c, order_cb, 0.02, 0.0);
    loop_timer_start(loop, &a);
    loop_timer_start(loop, &b);
    loop_timer_start(loop, &c);
    assert(loop_timer_active(&a));
    left = loop_timer_remaining(loop, &a);
    assert(left > 0.029 && left < 0.031);
    order_len = 0;
    start = loop_now(loop);
    /* Ends by itself once nothing is waited for, and none runs early */
    assert(loop_run(loop, 0) == 0);
    assert(now() - start >= 0.03);
    assert(order_len == 3 && order[0] == &b && order[1] == &c &&
            order[2] == &a);
    assert(!loop_timer_active(&a));

    /* One that is stopped does not run, and keeps the time it had left */
    loop_update(loop);
    loop_timer_set(&a, 1000.0, 0.0);
    loop_timer_start(loop, &a);
    run_for(loop, 0.02);
    loop_timer_stop(loop, &a);
    assert(!loop_timer_active(&a));
    left = loop_timer_remaining(loop, &a);
    assert(left > 0.0 && left < 1000.0);
    order_len = 0;
    run_for(loop, 0.02);
    assert(order_len == 0);
    assert(loop_timer_remaining(loop, &a) == left);
    /* With which it goes on when it is started again */
    loop_timer_start(loop, &a);
    assert(loop_timer_active(&a));
    assert(near(loop_timer_remaining(loop, &a), left));
    /* Neither a second start nor a new time changes one that runs */
    loop_timer_start(loop, &a);
    loop_timer_set(&a, 0.0, 0.0);
    assert(near(loop_timer_remaining(loop, &a), left));
    run_for(loop, 0.02);
    assert(order_len == 0);
    loop_timer_stop(loop, &a);

    /* Each period, until it is stopped */
    loop_update(loop);
    loop_timer_init(&a, third_cb, 0.01, 0.01);
    loop_timer_start(loop, &a);
    timer_calls = 0;
    start = loop_now(loop);
    run_for(loop, 1000.0);
    assert(timer_calls == 3 && now() - start >= 0.03);
    assert(loop_timer_active(&a));
    assert(loop_timer_remaining(loop, &a) <= 0.01);

    /* Started anew, its period begins again */
    loop_timer_stop(loop, &a);
    a.repeat = 1000.0;
    loop_timer_again(loop, &a);
    assert(loop_timer_active(&a));
    run_for(loop, 0.02);
    left = loop_timer_remaining(loop, &a);
    assert(left < 1000.0);
    loop_timer_again(loop, &a);
    assert(loop_timer_remaining(loop, &a) > left);
    /* Without a period that stops it */
    a.repeat = 0.0;
    loop_timer_again(loop, &a);
    assert(!loop_timer_active(&a));

    loop_free(loop);
}

static void
pause_for(long milliseconds) {
    struct timespec ts;

    ts.tv_sec = milliseconds / 1000;
    ts.tv_nsec = milliseconds % 1000 * 1000000L;

    while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
        continue;
}

static double late_left;

static void
late_cb(struct loop *loop, struct loop_timer *w) {
    if (++timer_calls == 1)
        late_left = loop_timer_remaining(loop, w);
}

static void
busy_cb(struct loop *loop, struct loop_timer *w) {
    (void)loop;
    (void)w;
    pause_for(250);
}

/* What the callers count on when the process was held up */
static void
test_late(void) {
    struct loop *loop = loop_new();
    struct loop_timer t, end;
    double start;

    /* A timer with a period that is late by several of them is called for
     * the one that is due and once more, as it is still behind: not for
     * each it missed. It has nothing left of its period then, which tells
     * that it was late. */
    loop_update(loop);
    loop_timer_init(&t, late_cb, 0.2, 0.2);
    loop_timer_start(loop, &t);
    pause_for(900);
    timer_calls = 0;
    for (int pass = 0; pass < 4; pass++)
        assert(loop_run(loop, LOOP_NOWAIT) == 0);
    assert(timer_calls >= 1 && timer_calls <= 3 && late_left <= 0.0);
    loop_timer_stop(loop, &t);

    /* The time something took is not added to the wait that follows */
    loop_update(loop);
    loop_timer_init(&t, busy_cb, 0.0, 0.0);
    loop_timer_init(&end, stop_cb, 0.4, 0.0);
    loop_timer_start(loop, &t);
    loop_timer_start(loop, &end);
    assert(loop_run(loop, 0) == 0);
    assert(last_wait >= 0.0 && last_wait < 0.2);

    /* Nor the time the process spent away from the loop to a timer that
     * is started then, when the loop is told */
    pause_for(200);
    start = now();
    loop_update(loop);
    loop_timer_init(&end, stop_cb, 0.1, 0.0);
    loop_timer_start(loop, &end);
    assert(loop_run(loop, 0) == 0);
    assert(now() - start >= 0.1);

    loop_free(loop);
}

/* Two that are due in the same pass: the first to be called stops the
 * other, or starts it anew, and may free it then */
static struct loop_timer due_one, due_two;
static int due_again;

static void
due_cb(struct loop *loop, struct loop_timer *w) {
    struct loop_timer *other = w == &due_one ? &due_two : &due_one;

    timer_calls++;
    /* Due without a period, it is no longer active */
    assert(!loop_timer_active(other));
    if (due_again)
        loop_timer_again(loop, other);
    else
        loop_timer_stop(loop, other);
    memset(other, 0xff, sizeof(*other));
}

static void
test_due_stopped(void) {
    struct loop *loop = loop_new();

    for (due_again = 0; due_again <= 1; due_again++) {
        loop_timer_init(&due_one, due_cb, 0.0, 0.0);
        loop_timer_init(&due_two, due_cb, 0.0, 0.0);
        loop_timer_start(loop, &due_one);
        loop_timer_start(loop, &due_two);
        timer_calls = 0;
        while (timer_calls == 0)
            assert(loop_run(loop, LOOP_ONCE) == 0);
        assert(loop_run(loop, LOOP_NOWAIT) == 0);
        assert(timer_calls == 1);
    }

    loop_free(loop);
}

/* A timer started by another with no time to wait is for the next pass */
static struct loop_timer chained;

static void
chain_cb(struct loop *loop, struct loop_timer *w) {
    (void)w;
    timer_calls++;
    loop_timer_set(&chained, 0.0, 0.0);
    loop_timer_start(loop, &chained);
}

/* One that starts itself again with no time left runs once in a pass */
static void
restart_cb(struct loop *loop, struct loop_timer *w) {
    timer_calls++;
    loop_timer_start(loop, w);
}

static void
test_timer_chain(void) {
    struct loop *loop = loop_new();
    struct loop_timer a;

    loop_timer_init(&a, restart_cb, 0.0, 0.0);
    loop_timer_start(loop, &a);
    timer_calls = 0;
    for (int pass = 1; pass <= 3; pass++) {
        assert(loop_run(loop, LOOP_ONCE) == 0);
        assert(timer_calls == pass);
    }
    loop_timer_stop(loop, &a);

    loop_timer_init(&chained, timer_count_cb, 0.0, 0.0);
    loop_timer_init(&a, chain_cb, 0.0, 0.0);
    loop_timer_start(loop, &a);
    timer_calls = 0;
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(timer_calls == 1);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(timer_calls == 2);

    loop_free(loop);
}

/* Many timers, some stopped before they are due, some by others */
#define MANY 3000
static struct loop_timer many[MANY];
static double due_at[MANY];
static int ran[MANY];
static double last_due;
static int many_left;

static void
many_cb(struct loop *loop, struct loop_timer *w) {
    size_t i = (size_t)(w - many);

    assert(i < MANY && ran[i] == 0);
    ran[i] = 1;
    assert(due_at[i] >= last_due);
    last_due = due_at[i];
    assert(loop_now(loop) >= due_at[i]);
    many_left--;

    /* Every seventh takes a later one with it */
    if (i % 7 == 0 && i + 1 < MANY && loop_timer_active(&many[i + 1])) {
        loop_timer_stop(loop, &many[i + 1]);
        ran[i + 1] = -1;
        many_left--;
    }
}

static void
test_many_timers(void) {
    struct loop *loop = loop_new();
    unsigned int seed = 12345;

    memset(ran, 0, sizeof(ran));
    last_due = 0.0;
    many_left = MANY;
    for (size_t i = 0; i < MANY; i++) {
        double after;

        seed = seed * 1103515245u + 12345u;
        after = (double)((seed >> 8) % 5000) / 100000.0;
        loop_timer_init(&many[i], many_cb, after, 0.0);
        loop_timer_start(loop, &many[i]);
        due_at[i] = loop_now(loop) + after;
    }
    for (size_t i = 0; i < MANY; i += 3) {
        loop_timer_stop(loop, &many[i]);
        ran[i] = -1;
        many_left--;
    }

    assert(loop_run(loop, 0) == 0);
    assert(many_left == 0);
    for (size_t i = 0; i < MANY; i++) {
        assert(ran[i] != 0);
        assert(!loop_timer_active(&many[i]));
    }

    loop_free(loop);
}

static void
test_collect(void) {
    struct loop *loop = loop_new();
    struct loop_timer t;
    struct loop_io w;
    int fds[2];
    double start;

    /* A timer waits for others that are due soon after it */
    loop_collect(loop, 0.0, 0.05);
    loop_update(loop);
    loop_timer_init(&t, timer_count_cb, 0.001, 0.0);
    loop_timer_start(loop, &t);
    start = loop_now(loop);
    timer_calls = 0;
    assert(loop_run(loop, 0) == 0);
    assert(timer_calls == 1 && now() - start >= 0.049);

    /* And a descriptor that is ready for others that are soon after it:
     * no pass looks at them sooner than that after the one before */
    loop_collect(loop, 0.05, 0.0);
    pair(fds);
    assert(write(fds[1], "x", 1) == 1);
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    loop_io_start(loop, &w);
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    start = loop_now(loop);
    calls = 0;
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1 && loop_now(loop) - start >= 0.049);

    loop_io_stop(loop, &w);
    close(fds[0]);
    close(fds[1]);

    /* Times below zero count as none: a timer that is due does not wait */
    loop_collect(loop, -1.0, -1.0);
    loop_timer_init(&t, timer_count_cb, 0.0, 0.0);
    loop_timer_start(loop, &t);
    timer_calls = 0;
    assert(loop_run(loop, 0) == 0);
    assert(timer_calls == 1);

    loop_free(loop);
}

static int got_usr1, got_usr2;

static void
signal_cb(struct loop *loop, int signum) {
    if (signum == SIGUSR1)
        got_usr1++;
    else if (signum == SIGUSR2)
        got_usr2++;
    loop_stop(loop);
}

static void
raise_cb(struct loop *loop, struct loop_timer *w) {
    (void)loop;
    (void)w;
    assert(raise(SIGUSR2) == 0);
}

/* Gets its signal once more while it is called for it */
static int again_calls;

static void
again_cb(struct loop *loop, int signum) {
    if (++again_calls == 1)
        assert(raise(signum) == 0);
    else
        loop_stop(loop);
}

/* Children that send this process the signal a moment after they are told
 * to. Forked before anything is allocated, so that they have nothing to
 * free. */
#define SENDERS 3
static pid_t sender[SENDERS];
static int trigger[SENDERS];

static void
senders_start(int signum) {
    for (int i = 0; i < SENDERS; i++) {
        int fds[2];

        assert(pipe(fds) == 0);
        sender[i] = fork();
        assert(sender[i] >= 0);
        if (sender[i] == 0) {
            struct timespec ts = { 0, 100000000L };
            char c;

            for (int j = 0; j < i; j++)
                close(trigger[j]);
            close(fds[1]);
            if (read(fds[0], &c, 1) == 1) {
                (void)nanosleep(&ts, NULL);
                (void)kill(getppid(), signum);
            }
            _exit(0);
        }
        close(fds[0]);
        trigger[i] = fds[1];
    }
}

static void
senders_end(void) {
    for (int i = 0; i < SENDERS; i++) {
        close(trigger[i]);
        assert(waitpid(sender[i], NULL, 0) == sender[i]);
    }
}

static void
test_signals(int refused) {
    struct loop *loop, *other;
    struct loop_timer t, keep;
    struct sigaction sa;
    int attempt;

    senders_start(SIGUSR1);
    loop = loop_new();
    other = loop_new();
    refuse = refused;
    /* A loop that could not take a signal is not the one that takes them */
    assert(loop_signal(other, SIGKILL, signal_cb) < 0);
    assert(loop_signal(loop, SIGUSR1, signal_cb) == 0);
    assert(loop_signal(loop, SIGUSR2, signal_cb) == 0);
    /* Only one loop takes signals */
    assert(loop_signal(other, SIGUSR1, signal_cb) < 0);
    assert(loop_signal(loop, 0, signal_cb) < 0);
    /* One that cannot be taken changes nothing */
    assert(loop_signal(loop, SIGKILL, signal_cb) < 0);

    /* One that came before the loop ever ran, when nothing could wake it */
    loop_timer_init(&keep, timer_count_cb, 100.0, 0.0);
    loop_timer_start(loop, &keep);
    got_usr1 = got_usr2 = 0;
    assert(raise(SIGUSR1) == 0);
    assert(loop_run(loop, 0) == 0);
    assert(got_usr1 == 1 && got_usr2 == 0);
    /* Ended by the signal, not by the timer */
    assert(loop_timer_active(&keep));
    /* After which the loop waits again */
    quiet(loop);
    assert(got_usr1 == 1);

    /* Signals do not keep a run going by themselves */
    loop_timer_stop(loop, &keep);
    assert(loop_run(loop, 0) == 0);
    loop_timer_start(loop, &keep);

    /* One that comes while something is called, and only that one */
    loop_timer_init(&t, raise_cb, 0.01, 0.0);
    loop_timer_start(loop, &t);
    assert(loop_run(loop, 0) == 0);
    assert(got_usr1 == 1 && got_usr2 == 1);

    /* One that comes while the loop waits is acted on at once, also when
     * the kernel does not watch the pipe that tells of it: not a second
     * later, when the kernel is asked again. A machine that is busy may be
     * late, but not each time. */
    for (attempt = 0; attempt < SENDERS; attempt++) {
        int before = got_usr1;
        double start;

        assert(write(trigger[attempt], "x", 1) == 1);
        start = now();
        assert(loop_run(loop, 0) == 0);
        assert(got_usr1 == before + 1);
        if (now() - start < 0.8)
            break;
    }
    assert(attempt < SENDERS && got_usr2 == 1);

    /* The other loop does not act on them */
    got_usr1 = 0;
    assert(raise(SIGUSR1) == 0);
    calls = 0;
    settle(other);
    assert(got_usr1 == 0);
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    assert(got_usr1 == 1);

    loop_timer_stop(loop, &keep);
    loop_free(loop);
    refuse = 0;

    /* Freed, the signals have their default again, and another loop may
     * take them */
    assert(sigaction(SIGUSR1, NULL, &sa) == 0 && sa.sa_handler == SIG_DFL);
    assert(sigaction(SIGUSR2, NULL, &sa) == 0 && sa.sa_handler == SIG_DFL);
    assert(loop_signal(other, SIGUSR1, signal_cb) == 0);
    loop_free(other);
    senders_end();
}

/* A signal that comes after the loop looked for signals and before it
 * waits: the pipe ends the wait. Where the kernel does not watch the pipe,
 * the signal is seen when the kernel is asked again. */
static void
test_signal_in_wait(int refused) {
    struct loop *loop = loop_new();
    struct loop_timer keep;
    double start;

    refuse = refused;
    assert(loop_signal(loop, SIGUSR1, signal_cb) == 0);
    loop_timer_init(&keep, timer_count_cb, 100.0, 0.0);
    loop_timer_start(loop, &keep);
    assert(loop_run(loop, LOOP_NOWAIT) == 0);

    got_usr1 = 0;
    raise_in_wait = SIGUSR1;
    start = now();
    assert(loop_run(loop, 0) == 0);
    assert(got_usr1 == 1 && raise_in_wait == 0);
    assert(now() - start < 50.0 && loop_timer_active(&keep));

    /* One that comes while its function is called is not lost: the
     * function is called for it again */
    assert(loop_signal(loop, SIGUSR2, again_cb) == 0);
    again_calls = 0;
    assert(raise(SIGUSR2) == 0);
    assert(loop_run(loop, 0) == 0);
    assert(again_calls == 2 && loop_timer_active(&keep));

    loop_timer_stop(loop, &keep);
    loop_free(loop);
    refuse = 0;
}

static int refused_told, taken_told, gone_calls;

static void
refused_cb(struct loop *loop, int error) {
    (void)loop;
    if (error != 0)
        refused_told++;
    else
        taken_told++;
}

static void
gone_cb(struct loop *loop, struct loop_io *w, int events) {
    (void)loop;
    (void)w;
    (void)events;
    gone_calls++;
}

static void
test_refused(void) {
    struct loop *loop = loop_new();
    struct loop_io w, gone;
    int fds[2], more[2];
    double start;

    pair(fds);
    pair(more);
    assert(write(fds[1], "x", 1) == 1);
    assert(write(more[1], "x", 1) == 1);
    loop_on_refused(loop, refused_cb);
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    loop_io_init(&gone, gone_cb, more[0], LOOP_READ);

    refuse = 1;
    refused_told = taken_told = calls = gone_calls = 0;
    loop_io_start(loop, &w);
    loop_io_start(loop, &gone);
    run_for(loop, 0.05);
    /* Told once, not for each, and the watchers stay active */
    assert(calls == 0 && refused_told == 1 && taken_told == 0);
    assert(loop_io_active(&w) && loop_io_active(&gone));
    /* One that is stopped meanwhile is not asked for again, and may be
     * freed */
    loop_io_stop(loop, &gone);
    memset(&gone, 0xff, sizeof(gone));

    /* Asked again each second: twice in this time, and once or twice more
     * when the process was held up. Held up at the end, the time to ask
     * has come and the next pass does. */
    refusals = 0;
    run_for(loop, 2.5);
    assert(calls == 0 && refused_told == 1 && taken_told == 0);
    assert(refusals <= 4);
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    assert(refusals >= 1);
    refuse = 0;
    start = now();
    while (calls == 0 && now() - start < 100.0)
        run_for(loop, 0.05);
    assert(calls >= 1 && gone_calls == 0);
    assert(refused_told == 1 && taken_told == 1);

    /* What is watched already is not lost to a refusal */
    refuse = 1;
    calls = 0;
    loop_io_events(loop, &w, LOOP_READ | LOOP_WRITE);
    run_for(loop, 0.05);
    assert(calls > 0);
    refuse = 0;

    /* Once the kernel has taken all, the loop no longer wakes to ask */
    loop_io_stop(loop, &w);
    run_for(loop, 1.2);
    waits = 0;
    run_for(loop, 2.5);
    assert(waits <= 2);

    close(fds[0]);
    close(fds[1]);
    close(more[0]);
    close(more[1]);
    loop_free(loop);
}

#ifdef __linux__
/* A change the kernel refuses for a descriptor it watches: the descriptor
 * is not left watched for what is no longer waited for, and the kernel is
 * asked again like for one it never took */
static void
test_refused_change(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    int fds[2];
    double start;

    pair(fds);
    assert(write(fds[1], "x", 1) == 1);
    loop_on_refused(loop, refused_cb);
    loop_io_init(&w, count_cb, fds[0], LOOP_READ | LOOP_WRITE);
    loop_io_start(loop, &w);
    calls = 0;
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1);

    refused_told = taken_told = calls = 0;
    refuse_change = 1;
    loop_io_events(loop, &w, LOOP_READ);
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    assert(refused_told == 1 && loop_io_active(&w));
    assert(loop_run(loop, LOOP_NOWAIT) == 0);
    assert(calls == 0);
    refuse_change = 0;
    start = now();
    while (calls == 0 && now() - start < 100.0)
        run_for(loop, 0.05);
    assert(calls > 0 && last_events == LOOP_READ && taken_told == 1);

    loop_io_stop(loop, &w);
    close(fds[0]);
    close(fds[1]);
    loop_free(loop);
}
#endif

/* A child forked from the process that runs the loop lets go of the loop,
 * and does nothing then to what the kernel watches for its parent. A signal
 * that reaches the child before that is noted by the handler it inherited,
 * which tells the parent's pipe. */
static void
test_forked(int early_signal) {
    struct loop *loop = loop_new();
    struct loop_timer keep;
    struct loop_io w;
    int fds[2];
    int status;
    pid_t pid;

    pair(fds);
    assert(loop_signal(loop, SIGUSR1, signal_cb) == 0);
    loop_timer_init(&keep, timer_count_cb, 100.0, 0.0);
    loop_timer_start(loop, &keep);
    loop_io_init(&w, count_cb, fds[0], LOOP_READ);
    loop_io_start(loop, &w);
    calls = got_usr1 = 0;
    settle(loop);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int result;

        if (early_signal)
            (void)raise(SIGUSR1);
        loop_disown(loop);
        (void)raise(SIGUSR1);
        loop_io_stop(loop, &w);
        result = loop_run(loop, LOOP_NOWAIT);
        loop_timer_stop(loop, &keep);
        loop_free(loop);
        _exit(result == 0);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Neither acted on here, nor a reason for the loop to go round */
    quiet(loop);
    assert(got_usr1 == 0 && calls == 0);

    assert(write(fds[1], "x", 1) == 1);
    assert(loop_run(loop, LOOP_ONCE) == 0);
    assert(calls == 1);

    loop_io_stop(loop, &w);
    loop_timer_stop(loop, &keep);
    close(fds[0]);
    close(fds[1]);
    loop_free(loop);
}

/* Stops itself */
static void
once_cb(struct loop *loop, struct loop_io *w, int events) {
    (void)events;
    calls++;
    loop_io_stop(loop, w);
}

static void
test_run_ends(void) {
    struct loop *loop = loop_new();
    struct loop_io w;
    int fds[2];

    /* Nothing to wait for */
    assert(loop_run(loop, 0) == 0);
    assert(loop_now(loop) <= now());

    /* Nor once the last watcher was stopped, which a second start did not
     * make two of */
    pair(fds);
    loop_io_init(&w, once_cb, fds[0], LOOP_WRITE);
    loop_io_start(loop, &w);
    loop_io_start(loop, &w);
    calls = 0;
    assert(loop_run(loop, 0) == 0);
    assert(calls == 1 && !loop_io_active(&w));

    close(fds[0]);
    close(fds[1]);
    loop_free(loop);
    loop_free(NULL);
}

int
main(void) {
    int descriptors = open_descriptors();

    /* A loop that waits where it should not would do so for ever */
    alarm(600);

    test_run_ends();
    test_io();
    test_pipe_ends();
    test_stop_other();
    test_stop_in_callback();
    test_gone_watchers();
    test_many_watchers();
    test_feed();
    test_feed_is_fair();
    test_write_first();
    test_timers();
    test_late();
    test_due_stopped();
    test_timer_chain();
    test_many_timers();
    test_collect();
    /* The first loop of the process to take signals needs its pipe here */
    test_signal_in_wait(0);
    test_signal_in_wait(1);
    test_signals(0);
    test_signals(1);
    test_refused();
#ifdef __linux__
    test_refused_change();
#endif
    test_forked(0);
    test_forked(1);

    /* Every loop closed what it had opened */
    assert(open_descriptors() == descriptors);

    return 0;
}
