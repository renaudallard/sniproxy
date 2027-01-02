/*
 * Copyright (c) 2027, Renaud Allard <renaud@allard.it>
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

#include <sys/types.h>
#include <sys/time.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif
#include "loop.h"

/* How many events are taken from the kernel in one pass */
#define LOOP_BATCH 512
/* How often the kernel is asked again for what it refused, in seconds */
#define LOOP_RETRY 1.0
#define LOOP_NSIG 65

/* The state of a watcher of a descriptor */
#define IO_ACTIVE 1
#define IO_CHANGED 2    /* the kernel is to be told what it waits for */
#define IO_REFUSED 4    /* the kernel did not take it */
#define IO_FOUND 8      /* has events to be passed on */
/* The state of a timer */
#define TIMER_ACTIVE 1
#define TIMER_DUE 2     /* to be called in this pass */
/* Of either: the loop's own, which does not keep a run going */
#define INNER 16

TAILQ_HEAD(loop_io_list, loop_io);
TAILQ_HEAD(loop_timer_list, loop_timer);

struct loop {
    int fd;                 /* the kernel's queue, -1 until the first run */
    int disowned;
    int stop;
    double now;
    double woke;            /* when the last wait ended */
    double io_collect;
    double timeout_collect;
    unsigned int watched;   /* the active watchers and timers of the caller */
    struct loop_io_list changed;
    struct loop_io_list refused;
    struct loop_io_list found;
    unsigned int nfound;
    int refusing;           /* the kernel refuses, as far as the caller knows */
    int refused_error;      /* why it began to, until the caller is told */
    loop_refused_cb *on_refused;
    struct loop_timer retry;
    struct loop_timer *timers;  /* a heap, the first to be due on top */
    struct loop_timer_list due;
#ifdef __linux__
    struct epoll_event events[LOOP_BATCH];
#else
    struct kevent events[LOOP_BATCH];
    /* What the kernel is to be told with the next wait. No more than it
     * can answer in events, should it refuse them all. */
    struct kevent changes[LOOP_BATCH];
    int nchanges;
#endif
};

static void io_refused(struct loop *, struct loop_io *, int);

/* Signals belong to one loop of the process. The handler notes them, and
 * writes to a pipe that loop watches. */
static struct loop *signal_loop;
static struct loop_io signal_io = { .fd = -1 };
static volatile sig_atomic_t signal_wake = -1;  /* the pipe's write end */
static volatile sig_atomic_t signal_seen;
static volatile sig_atomic_t signal_got[LOOP_NSIG];
static loop_signal_cb *signal_fn[LOOP_NSIG];

static double
clock_now(void) {
    struct timespec now = { 0, 0 };

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

/*
 * The kernel's side. kernel_set() has the kernel watch a descriptor for
 * what its watcher waits for, and the watcher tells in "kernel" what it is
 * watched for. kernel_unset() ends that before the watcher may be gone.
 */
#ifdef __linux__
static int
kernel_open(void) {
    return epoll_create1(EPOLL_CLOEXEC);
}

static void
kernel_unset(struct loop *l, struct loop_io *w) {
    struct epoll_event ev;

    if (l->fd < 0 || w->kernel == 0)
        return;
    /* Kernels before 2.6.9 want a pointer here as well */
    memset(&ev, 0, sizeof(ev));
    (void)epoll_ctl(l->fd, EPOLL_CTL_DEL, w->fd, &ev);
    w->kernel = 0;
}

static int
kernel_set(struct loop *l, struct loop_io *w) {
    struct epoll_event ev;
    int error;

    memset(&ev, 0, sizeof(ev));
    ev.events = (w->events & LOOP_READ ? EPOLLIN : 0) |
            (w->events & LOOP_WRITE ? EPOLLOUT : 0);
    ev.data.ptr = w;
    if (epoll_ctl(l->fd, w->kernel != 0 ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                w->fd, &ev) == 0) {
        w->kernel = w->events;
        return 0;
    }

    error = errno;
    kernel_unset(l, w);
    errno = error;
    return -1;
}

static int
kernel_wait(struct loop *l, double timeout) {
    int ms = -1;
    int n;

    /* Up, or a timer would not be due yet when the wait ends */
    if (timeout >= 0.0)
        ms = timeout > 3600.0 ? 3600000 : (int)(timeout * 1e3 + 0.9999);

    n = epoll_wait(l->fd, l->events, LOOP_BATCH, ms);
    if (n < 0)
        return errno == EINTR ? 0 : -1;

    return n;
}

static struct loop_io *
kernel_event(struct loop *l, int i, int *events) {
    uint32_t got = l->events[i].events;

    /* An error or a peer that closed is for whichever is waited for */
    *events = (got & (EPOLLIN | EPOLLERR | EPOLLHUP) ? LOOP_READ : 0) |
            (got & (EPOLLOUT | EPOLLERR | EPOLLHUP) ? LOOP_WRITE : 0);
    return l->events[i].data.ptr;
}
#else
static int
kernel_open(void) {
    int fd = kqueue();

    if (fd >= 0)
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

static struct loop_io *
kernel_event(struct loop *l, int i, int *events) {
    const struct kevent *ev = &l->events[i];
    struct loop_io *w = (struct loop_io *)ev->udata;

    *events = ev->filter == EVFILT_READ ? LOOP_READ :
            ev->filter == EVFILT_WRITE ? LOOP_WRITE : 0;
    /* A change the kernel did not make. Only one that adds names its
     * watcher: what another was to remove is gone. */
    if (ev->flags & EV_ERROR) {
        if (w != NULL) {
            w->kernel &= ~*events;
            io_refused(l, w, (int)ev->data);
        }
        return NULL;
    }

    return w;
}

/* Tell the kernel now what would go with the next wait. What it finds
 * ready meanwhile it finds again then. */
static void
kernel_flush(struct loop *l) {
    static const struct timespec none = { 0, 0 };
    int events;
    int n;

    /* It does not wait, so it is not interrupted; a queue that is broken
     * fails the next wait as well, which ends the run */
    n = kevent(l->fd, l->changes, l->nchanges, l->events, LOOP_BATCH, &none);
    l->nchanges = 0;
    for (int i = 0; i < n; i++)
        (void)kernel_event(l, i, &events);
}

/* The kernel makes the changes in their order before it looks for events,
 * and closing a descriptor ends what it was watched for: a removal that
 * comes late finds nothing, and never what was added since. */
static void
kernel_change(struct loop *l, struct loop_io *w, int event, int add) {
    if (l->nchanges == LOOP_BATCH)
        kernel_flush(l);
    EV_SET(&l->changes[l->nchanges], w->fd,
            event == LOOP_READ ? EVFILT_READ : EVFILT_WRITE,
            add ? EV_ADD : EV_DELETE, 0, 0, add ? (void *)w : NULL);
    l->nchanges++;
    if (add)
        w->kernel |= event;
    else
        w->kernel &= ~event;
}

static void
kernel_unset(struct loop *l, struct loop_io *w) {
    if (l->fd < 0)
        return;
    if (w->kernel & LOOP_READ)
        kernel_change(l, w, LOOP_READ, 0);
    if (w->kernel & LOOP_WRITE)
        kernel_change(l, w, LOOP_WRITE, 0);
}

/* A refusal comes back with the events of the wait, see kernel_event() */
static int
kernel_set(struct loop *l, struct loop_io *w) {
    static const int each[] = { LOOP_READ, LOOP_WRITE };

    for (size_t i = 0; i < sizeof(each) / sizeof(each[0]); i++)
        if ((w->events & each[i]) != (w->kernel & each[i]))
            kernel_change(l, w, each[i], w->events & each[i]);

    return 0;
}

static int
kernel_wait(struct loop *l, double timeout) {
    struct timespec ts;
    int n;

    if (timeout >= 0.0) {
        if (timeout > 3600.0)
            timeout = 3600.0;
        ts.tv_sec = (time_t)timeout;
        ts.tv_nsec = (long)((timeout - (double)ts.tv_sec) * 1e9);
    }

    /* Interrupted, it has made the changes */
    n = kevent(l->fd, l->changes, l->nchanges, l->events, LOOP_BATCH,
            timeout >= 0.0 ? &ts : NULL);
    l->nchanges = 0;
    if (n < 0)
        return errno == EINTR ? 0 : -1;

    return n;
}
#endif

/*
 * The timers are kept in a pairing heap, which needs no memory of its own.
 * A root has neither next nor prev; the prev of a first child is its
 * parent, that of another child the one before it.
 */
static struct loop_timer *
heap_meld(struct loop_timer *a, struct loop_timer *b) {
    if (a == NULL)
        return b;
    if (b == NULL)
        return a;
    if (b->at < a->at) {
        struct loop_timer *swap = a;

        a = b;
        b = swap;
    }

    b->prev = a;
    b->next = a->child;
    if (a->child != NULL)
        a->child->prev = b;
    a->child = b;

    return a;
}

/* Make one heap of a list of children. Not by recursion: a heap that was
 * only added to has all its timers in one such list. */
static struct loop_timer *
heap_combine(struct loop_timer *first) {
    struct loop_timer *pairs = NULL;
    struct loop_timer *root = NULL;

    /* In pairs from the left, kept in a list with the last pair first */
    while (first != NULL) {
        struct loop_timer *a = first;
        struct loop_timer *b = a->next;

        first = b != NULL ? b->next : NULL;
        a->next = a->prev = NULL;
        if (b != NULL)
            b->next = b->prev = NULL;
        a = heap_meld(a, b);
        a->next = pairs;
        pairs = a;
    }

    /* Then the pairs from the right */
    while (pairs != NULL) {
        struct loop_timer *pair = pairs;

        pairs = pair->next;
        pair->next = NULL;
        root = heap_meld(root, pair);
    }

    return root;
}

static void
heap_insert(struct loop *l, struct loop_timer *w) {
    w->child = w->next = w->prev = NULL;
    l->timers = heap_meld(l->timers, w);
}

static void
heap_remove(struct loop *l, struct loop_timer *w) {
    if (w == l->timers) {
        l->timers = heap_combine(w->child);
    } else {
        if (w->prev->child == w)
            w->prev->child = w->next;
        else
            w->prev->next = w->next;
        if (w->next != NULL)
            w->next->prev = w->prev;
        w->next = w->prev = NULL;
        l->timers = heap_meld(l->timers, heap_combine(w->child));
    }
    w->child = w->next = w->prev = NULL;
}

void
loop_timer_init(struct loop_timer *w, loop_timer_cb *cb, double after,
        double repeat) {
    w->cb = cb;
    w->at = after;
    w->repeat = repeat;
    w->state = 0;
    w->child = w->next = w->prev = NULL;
}

void
loop_timer_set(struct loop_timer *w, double after, double repeat) {
    if (w->state & TIMER_ACTIVE)
        return;
    w->at = after;
    w->repeat = repeat;
}

int
loop_timer_active(const struct loop_timer *w) {
    return (w->state & TIMER_ACTIVE) != 0;
}

void
loop_timer_start(struct loop *l, struct loop_timer *w) {
    if (w->state & TIMER_ACTIVE)
        return;

    w->at += l->now;
    heap_insert(l, w);
    w->state |= TIMER_ACTIVE;
    if (!(w->state & INNER))
        l->watched++;
}

/* Leaves the timer the time it had left, for a later start */
static void
timer_idle(struct loop *l, struct loop_timer *w) {
    heap_remove(l, w);
    w->at -= l->now;
    w->state &= ~TIMER_ACTIVE;
    if (!(w->state & INNER))
        l->watched--;
}

void
loop_timer_stop(struct loop *l, struct loop_timer *w) {
    if (w->state & TIMER_DUE) {
        TAILQ_REMOVE(&l->due, w, due);
        w->state &= ~TIMER_DUE;
    }
    if (w->state & TIMER_ACTIVE)
        timer_idle(l, w);
}

void
loop_timer_again(struct loop *l, struct loop_timer *w) {
    if (w->state & TIMER_DUE) {
        TAILQ_REMOVE(&l->due, w, due);
        w->state &= ~TIMER_DUE;
    }

    if (!(w->state & TIMER_ACTIVE)) {
        if (w->repeat > 0.0) {
            w->at = w->repeat;
            loop_timer_start(l, w);
        }
    } else if (w->repeat > 0.0) {
        heap_remove(l, w);
        w->at = l->now + w->repeat;
        heap_insert(l, w);
    } else {
        timer_idle(l, w);
    }
}

double
loop_timer_remaining(const struct loop *l, const struct loop_timer *w) {
    return w->at - (w->state & TIMER_ACTIVE ? l->now : 0.0);
}

/* Those that are due are listed first and called then: one that is started
 * by another with no time to wait runs in the next pass, after the
 * descriptors */
static void
timers_run(struct loop *l) {
    struct loop_timer *w;

    while ((w = l->timers) != NULL && w->at < l->now) {
        if (w->repeat > 0.0) {
            heap_remove(l, w);
            w->at += w->repeat;
            /* Late by more than a period: once now, not for each missed */
            if (w->at < l->now)
                w->at = l->now;
            heap_insert(l, w);
        } else {
            timer_idle(l, w);
        }
        if (!(w->state & TIMER_DUE)) {
            w->state |= TIMER_DUE;
            TAILQ_INSERT_TAIL(&l->due, w, due);
        }
    }

    while ((w = TAILQ_FIRST(&l->due)) != NULL) {
        TAILQ_REMOVE(&l->due, w, due);
        w->state &= ~TIMER_DUE;
        w->cb(l, w);
    }
}

void
loop_io_init(struct loop_io *w, loop_io_cb *cb, int fd, int events) {
    w->cb = cb;
    w->fd = fd;
    w->events = events;
    w->kernel = 0;
    w->ready = 0;
    w->state = 0;
}

int
loop_io_active(const struct loop_io *w) {
    return (w->state & IO_ACTIVE) != 0;
}

void
loop_io_start(struct loop *l, struct loop_io *w) {
    if ((w->state & IO_ACTIVE) || w->fd < 0 || w->events == 0)
        return;

    w->kernel = 0;
    w->ready = 0;
    w->state |= IO_ACTIVE | IO_CHANGED;
    TAILQ_INSERT_TAIL(&l->changed, w, change);
    if (!(w->state & INNER))
        l->watched++;
}

/* What the kernel finds later must not point at the watcher, which may be
 * gone by then: epoll is told at once, kqueue ahead of its next wait */
void
loop_io_stop(struct loop *l, struct loop_io *w) {
    if (!(w->state & IO_ACTIVE))
        return;

    if (w->state & IO_CHANGED)
        TAILQ_REMOVE(&l->changed, w, change);
    if (w->state & IO_REFUSED)
        TAILQ_REMOVE(&l->refused, w, change);
    if (w->state & IO_FOUND) {
        TAILQ_REMOVE(&l->found, w, found);
        l->nfound--;
    }
    kernel_unset(l, w);
    w->kernel = 0;
    w->ready = 0;
    w->state &= INNER;
    if (!(w->state & INNER))
        l->watched--;
}

void
loop_io_events(struct loop *l, struct loop_io *w, int events) {
    if (events == 0)
        loop_io_stop(l, w);
    w->events = events;
    if (!(w->state & IO_ACTIVE))
        return;

    if (!(w->state & (IO_CHANGED | IO_REFUSED))) {
        w->state |= IO_CHANGED;
        TAILQ_INSERT_TAIL(&l->changed, w, change);
    }
}

void
loop_io_feed(struct loop *l, struct loop_io *w, int events) {
    if (!(w->state & IO_ACTIVE))
        return;

    w->ready |= events;
    if (!(w->state & IO_FOUND)) {
        w->state |= IO_FOUND;
        TAILQ_INSERT_TAIL(&l->found, w, found);
        l->nfound++;
    }
}

/* What the kernel found. A descriptor that can be written to comes ahead
 * of those that can only be read: what waits to be sent makes room before
 * more is taken in, or a relay would fill its buffers where it could pass
 * the data on. */
static void
found_add(struct loop *l, struct loop_io *w, int events) {
    w->ready |= events;
    if (w->state & IO_FOUND) {
        if (!(events & LOOP_WRITE))
            return;
        TAILQ_REMOVE(&l->found, w, found);
        l->nfound--;
    }
    w->state |= IO_FOUND;
    if (events & LOOP_WRITE)
        TAILQ_INSERT_HEAD(&l->found, w, found);
    else
        TAILQ_INSERT_TAIL(&l->found, w, found);
    l->nfound++;
}

int
loop_io_ready(struct loop *l, struct loop_io *w, int event) {
    short ready = event == LOOP_READ ? POLLIN : POLLOUT;
    struct pollfd pfd = { .fd = w->fd, .events = ready };

    if (!(w->state & IO_ACTIVE) || !(w->events & event) ||
            poll(&pfd, 1, 0) <= 0 || !(pfd.revents & ready))
        return 0;

    loop_io_feed(l, w, event);
    return 1;
}

/* Ask the kernel again for what it refused */
static void
retry_cb(struct loop *l, struct loop_timer *w) {
    struct loop_io *io;

    if (TAILQ_EMPTY(&l->refused)) {
        loop_timer_stop(l, w);
        return;
    }

    while ((io = TAILQ_FIRST(&l->refused)) != NULL) {
        TAILQ_REMOVE(&l->refused, io, change);
        io->state = (io->state & ~IO_REFUSED) | IO_CHANGED;
        TAILQ_INSERT_TAIL(&l->changed, io, change);
    }
}

/* The kernel did not take the watcher: it is asked again later */
static void
io_refused(struct loop *l, struct loop_io *w, int error) {
    if (w->state & IO_CHANGED) {
        TAILQ_REMOVE(&l->changed, w, change);
        w->state &= ~IO_CHANGED;
    }
    if (!(w->state & IO_REFUSED)) {
        w->state |= IO_REFUSED;
        TAILQ_INSERT_TAIL(&l->refused, w, change);
    }
    if (!loop_timer_active(&l->retry)) {
        loop_timer_set(&l->retry, LOOP_RETRY, LOOP_RETRY);
        loop_timer_start(l, &l->retry);
    }
    if (!l->refusing && l->refused_error == 0)
        l->refused_error = error != 0 ? error : ENOMEM;
}

/* Tell the caller when the kernel begins to refuse, and when nothing is
 * refused any more. Not from where a refusal is found: the caller may
 * start and stop watchers when it is told. */
static void
refusals_tell(struct loop *l) {
    int error = l->refused_error;

    if (error != 0) {
        l->refused_error = 0;
        l->refusing = 1;
        if (l->on_refused != NULL)
            l->on_refused(l, error);
    } else if (l->refusing && TAILQ_EMPTY(&l->refused)) {
        l->refusing = 0;
        if (l->on_refused != NULL)
            l->on_refused(l, 0);
    }
}

/* Tell the kernel what changed since the last pass */
static void
changes_apply(struct loop *l) {
    struct loop_io *w;

    while ((w = TAILQ_FIRST(&l->changed)) != NULL) {
        TAILQ_REMOVE(&l->changed, w, change);
        w->state &= ~IO_CHANGED;
        if (w->events != w->kernel && kernel_set(l, w) < 0)
            io_refused(l, w, errno);
    }
}

static void
signal_note(int signum) {
    int saved_errno = errno;

    if (signum > 0 && signum < LOOP_NSIG)
        signal_got[signum] = 1;
    signal_seen = 1;
    /* A pipe that is full wakes the loop already */
    if (signal_wake >= 0) {
        ssize_t written = write(signal_wake, "", 1);

        (void)written;
    }
    errno = saved_errno;
}

/* The pipe only wakes the loop, which looks at what was noted after every
 * wait. It is emptied whatever was noted: a byte may be from a process
 * forked from this one that has not set its own handlers yet. */
static void
signal_io_cb(struct loop *l, struct loop_io *w, int events) {
    char drain[64];

    (void)l;
    (void)events;
    while (read(w->fd, drain, sizeof(drain)) == (ssize_t)sizeof(drain))
        continue;
}

static int
signal_open(struct loop *l) {
    int fds[2];

    if (pipe(fds) < 0)
        return -1;
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(fds[i], F_GETFL);

        if (flags < 0 || fcntl(fds[i], F_SETFL, flags | O_NONBLOCK) < 0 ||
                fcntl(fds[i], F_SETFD, FD_CLOEXEC) < 0) {
            int error = errno;

            close(fds[0]);
            close(fds[1]);
            errno = error;
            return -1;
        }
    }

    loop_io_init(&signal_io, signal_io_cb, fds[0], LOOP_READ);
    signal_io.state = INNER;
    loop_io_start(l, &signal_io);
    signal_wake = fds[1];

    return 0;
}

static void
signal_close(struct loop *l) {
    int wake = signal_wake;

    signal_wake = -1;
    if (wake >= 0)
        close(wake);
    if (signal_io.fd >= 0) {
        loop_io_stop(l, &signal_io);
        close(signal_io.fd);
        signal_io.fd = -1;
    }
}

/* A signal is marked as handled before its function is called: one that
 * comes meanwhile is noted again */
static void
signals_run(struct loop *l) {
    signal_seen = 0;
    for (int signum = 1; signum < LOOP_NSIG; signum++) {
        if (!signal_got[signum])
            continue;
        signal_got[signum] = 0;
        if (signal_fn[signum] != NULL)
            signal_fn[signum](l, signum);
    }
}

int
loop_signal(struct loop *l, int signum, loop_signal_cb *fn) {
    struct sigaction sa;

    if (signum <= 0 || signum >= LOOP_NSIG || fn == NULL ||
            (signal_loop != NULL && signal_loop != l)) {
        errno = EINVAL;
        return -1;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_note;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    if (sigaction(signum, &sa, NULL) < 0)
        return -1;

    /* The handler only notes the signal: the function is called from the
     * loop */
    signal_fn[signum] = fn;
    signal_loop = l;

    return 0;
}

struct loop *
loop_new(void) {
    struct loop *l = calloc(1, sizeof(*l));

    if (l == NULL)
        return NULL;

    l->fd = -1;
    l->now = l->woke = clock_now();
    TAILQ_INIT(&l->changed);
    TAILQ_INIT(&l->refused);
    TAILQ_INIT(&l->found);
    TAILQ_INIT(&l->due);
    loop_timer_init(&l->retry, retry_cb, LOOP_RETRY, LOOP_RETRY);
    l->retry.state = INNER;

    return l;
}

void
loop_free(struct loop *l) {
    if (l == NULL)
        return;

    if (l == signal_loop) {
        for (int signum = 1; signum < LOOP_NSIG; signum++) {
            if (signal_fn[signum] != NULL)
                (void)signal(signum, SIG_DFL);
            signal_fn[signum] = NULL;
            signal_got[signum] = 0;
        }
        signal_close(l);
        signal_loop = NULL;
        signal_seen = 0;
    }
    if (l->fd >= 0)
        close(l->fd);
    free(l);
}

void
loop_disown(struct loop *l) {
    l->disowned = 1;
    l->fd = -1;
    if (l == signal_loop) {
        signal_wake = -1;
        signal_io.fd = -1;
    }
}

void
loop_stop(struct loop *l) {
    l->stop = 1;
}

double
loop_now(const struct loop *l) {
    return l->now;
}

void
loop_update(struct loop *l) {
    l->now = clock_now();
}

void
loop_collect(struct loop *l, double io, double timeout) {
    l->io_collect = io > 0.0 ? io : 0.0;
    l->timeout_collect = timeout > 0.0 ? timeout : 0.0;
}

void
loop_on_refused(struct loop *l, loop_refused_cb *cb) {
    l->on_refused = cb;
}

/* How long to wait for the descriptors: -1 for as long as it takes */
static double
wait_time(struct loop *l, int nowait) {
    double timeout = -1.0;

    if (nowait || l->watched == 0 || l->nfound > 0 ||
            (l == signal_loop && signal_seen))
        return 0.0;

    /* Not below zero for a timer that is overdue: that is to wait for as
     * long as it takes */
    if (l->timers != NULL) {
        timeout = l->timers->at - l->now;
        if (timeout < l->timeout_collect)
            timeout = l->timeout_collect;
    }

    if (l->io_collect > 0.0) {
        double rest = l->io_collect - (l->now - l->woke);

        if (timeout >= 0.0 && rest > timeout)
            rest = timeout;
        if (rest > 0.0) {
            struct timespec ts;

            ts.tv_sec = (time_t)rest;
            ts.tv_nsec = (long)((rest - (double)ts.tv_sec) * 1e9);
            (void)nanosleep(&ts, NULL);
            if (timeout >= 0.0)
                timeout -= rest;
        }
    }

    return timeout;
}

static int
loop_pass(struct loop *l, int nowait) {
    struct loop_io *w;
    unsigned int left;
    int events;
    int n;

    if (l == signal_loop && signal_io.fd < 0 && signal_open(l) < 0)
        return -1;

    changes_apply(l);

    l->now = clock_now();
    n = kernel_wait(l, wait_time(l, nowait));
    if (n < 0)
        return -1;
    l->now = l->woke = clock_now();

    /* All of them before anything is called: a watcher that is stopped
     * takes itself off the list, and the kernel's are not looked at again */
    for (int i = 0; i < n; i++)
        if ((w = kernel_event(l, i, &events)) != NULL)
            found_add(l, w, events);
    refusals_tell(l);

    if (l == signal_loop && signal_seen)
        signals_run(l);

    /* What is fed from here on is for the next pass, so that the timers
     * get their turn */
    for (left = l->nfound; left > 0 &&
            (w = TAILQ_FIRST(&l->found)) != NULL; left--) {
        TAILQ_REMOVE(&l->found, w, found);
        l->nfound--;
        w->state &= ~IO_FOUND;
        events = w->ready & w->events;
        w->ready = 0;
        if (events != 0)
            w->cb(l, w, events);
    }

    timers_run(l);

    return 0;
}

int
loop_run(struct loop *l, int flags) {
    if (l->disowned) {
        errno = EINVAL;
        return -1;
    }
    if (l->fd < 0 && (l->fd = kernel_open()) < 0)
        return -1;

    l->stop = 0;
    do {
        if (loop_pass(l, flags & LOOP_NOWAIT) < 0)
            return -1;
    } while (!l->stop && !(flags & (LOOP_ONCE | LOOP_NOWAIT)) &&
            l->watched > 0);

    return 0;
}
