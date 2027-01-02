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

#ifndef LOOP_H
#define LOOP_H

#include <sys/queue.h>

/*
 * The event loop: descriptors that are waited on, timers and signals, over
 * epoll on Linux and kqueue elsewhere.
 *
 * A watcher is part of what it belongs to and is never copied; the loop
 * allocates nothing for one, so starting one cannot fail. A descriptor, a
 * socket or a pipe, has at most one active watcher, which is stopped before
 * the descriptor is closed. When the kernel cannot watch a descriptor, for
 * want of memory in general, the watcher stays active and the loop asks
 * again each second, whatever reason the kernel gave.
 *
 * Within a pass the descriptors that are ready come first, those that can
 * be written to ahead of those that can only be read, then the timers that
 * are due. Times are seconds on a clock that setting the time does not
 * change.
 */

#define LOOP_READ 1
#define LOOP_WRITE 2

/* For loop_run(): one pass, and one that does not wait */
#define LOOP_ONCE 1
#define LOOP_NOWAIT 2

struct loop;
struct loop_io;
struct loop_timer;

typedef void loop_io_cb(struct loop *, struct loop_io *, int);
typedef void loop_timer_cb(struct loop *, struct loop_timer *);
typedef void loop_signal_cb(struct loop *, int);
/* Called with the reason when the kernel first refuses to watch a
 * descriptor, and with 0 once none is refused any more */
typedef void loop_refused_cb(struct loop *, int);

struct loop_io {
    loop_io_cb *cb;
    void *data;
    int fd;
    int events;     /* waited for, to change with loop_io_events() */
    /* The rest is the loop's */
    int kernel;     /* what the kernel watches it for */
    int ready;      /* what was found, not yet passed on */
    int state;
    TAILQ_ENTRY(loop_io) change;
    TAILQ_ENTRY(loop_io) found;
};

struct loop_timer {
    loop_timer_cb *cb;
    void *data;
    double repeat;  /* the period, or 0 for one that runs once */
    /* The rest is the loop's */
    double at;      /* when it is due; seconds from its start while idle */
    int state;
    struct loop_timer *child;
    struct loop_timer *next;
    struct loop_timer *prev;
    TAILQ_ENTRY(loop_timer) due;
};

struct loop *loop_new(void);
void loop_free(struct loop *);
/* For a process forked from the one that runs the loop: the loop is the
 * parent's, and nothing done to it here reaches the kernel any more. The
 * handlers of the signals it took stay until the process sets its own. */
void loop_disown(struct loop *);
/* Returns once loop_stop() was called or nothing is waited for any more,
 * and -1 when the kernel fails it. Signals alone do not keep it going. */
int loop_run(struct loop *, int);
/* Ends the run under way; one that is made before a run is forgotten */
void loop_stop(struct loop *);
/* The time of the pass under way */
double loop_now(const struct loop *);
/* Take the time anew, for timers that are started after the process was
 * busy with something else than the loop */
void loop_update(struct loop *);
/* Wait this long before looking at the descriptors, and no less than that
 * for a timer, to handle more of them in one pass */
void loop_collect(struct loop *, double, double);
void loop_on_refused(struct loop *, loop_refused_cb *);

void loop_io_init(struct loop_io *, loop_io_cb *, int, int);
void loop_io_start(struct loop *, struct loop_io *);
void loop_io_stop(struct loop *, struct loop_io *);
/* Also for an active watcher. No events stops it. */
void loop_io_events(struct loop *, struct loop_io *, int);
int loop_io_active(const struct loop_io *);
/* Have the watcher called in this pass or the next as if the events had
 * been found */
void loop_io_feed(struct loop *, struct loop_io *, int);
/* Whether the descriptor is ready now for an event its active watcher
 * waits for, which is then fed */
int loop_io_ready(struct loop *, struct loop_io *, int);

/* Due after the first number of seconds, then each period if there is one */
void loop_timer_init(struct loop_timer *, loop_timer_cb *, double, double);
/* For an idle timer only */
void loop_timer_set(struct loop_timer *, double, double);
/* One that was stopped goes on with the time it had left */
void loop_timer_start(struct loop *, struct loop_timer *);
void loop_timer_stop(struct loop *, struct loop_timer *);
/* Start the period anew; stops one that has none */
void loop_timer_again(struct loop *, struct loop_timer *);
double loop_timer_remaining(const struct loop *, const struct loop_timer *);
/* One without a period is no longer active once it is due, though it is
 * only called later in that pass: stop it before what it is part of goes */
int loop_timer_active(const struct loop_timer *);

/* Have the signal noted by a handler and the function called from the
 * loop. Only one loop of a process takes signals. */
int loop_signal(struct loop *, int, loop_signal_cb *);

#endif
