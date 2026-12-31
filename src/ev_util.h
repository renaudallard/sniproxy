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

#ifndef EV_UTIL_H
#define EV_UTIL_H

#include <poll.h>
#include <ev.h>

/* libev stops a watcher whose socket the kernel cannot watch, for want of
 * memory in general, and calls it with EV_ERROR: start it again. Without
 * ev_io_set() libev would take the socket for watched. */
static inline int
watch_failed(struct ev_loop *loop, struct ev_io *w, int revents) {
    if (!(revents & EV_ERROR))
        return 0;

    ev_io_set(w, w->fd, w->events & (EV_READ | EV_WRITE));
    ev_io_start(loop, w);
    return 1;
}

/* After the process stood still, a timer comes due before the sockets are
 * looked at: tell whether that of w is ready for the event, one w waits for,
 * and have w called for it. */
static inline int
io_waits(struct ev_loop *loop, struct ev_io *w, int event) {
    short ready = event == EV_READ ? POLLIN : POLLOUT;
    struct pollfd pfd = { .fd = w->fd, .events = ready };

    if (!ev_is_active(w) || !(w->events & event) ||
            poll(&pfd, 1, 0) <= 0 || !(pfd.revents & ready))
        return 0;

    ev_feed_event(loop, w, event);
    return 1;
}

#endif
