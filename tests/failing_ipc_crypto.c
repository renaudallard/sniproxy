/* The IPC of sniproxy, with sends that fail on demand as they do when the
 * kernel is out of memory, and a rekey that fails for the same reason */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "failing_ipc_crypto.h"

/* Seen by the test and the helper processes it forks */
static struct {
    pid_t test;
    volatile pid_t helper;
    volatile enum failing_side side;
    volatile int ms;
    volatile long long until;
    volatile int failed;
    volatile time_t ahead;
    volatile int fail_malloc;
} *shared;

static long long
now_ms(void) {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* To be called before the helper processes are started */
void
failing_sends_init(void) {
    shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANON, -1, 0);
    assert(shared != MAP_FAILED);
    shared->test = getpid();
}

/* Let the sends of one side fail for this long from the next one on, or no
 * longer with 0 */
void
fail_sends(enum failing_side side, int ms) {
    shared->failed = 0;
    shared->side = side;
    shared->until = 0;
    shared->ms = ms;
}

int
failed_sends(void) {
    return shared->failed;
}

/* Have the next message of the test start a new key, as a week later, and find
 * no memory for it */
void
fail_rekey(void) {
    shared->ahead += 8 * 24 * 60 * 60;
    shared->fail_malloc = 1;
}

/* The helper process that sent last */
pid_t
last_helper(void) {
    return shared->helper;
}

static ssize_t
failing_sendmsg(int fd, const struct msghdr *msg, int flags) {
    enum failing_side side = getpid() == shared->test ? FAIL_MAIN : FAIL_HELPER;

    if (side == FAIL_HELPER)
        shared->helper = getpid();
    if (side == shared->side && shared->ms > 0) {
        if (shared->failed == 0)
            shared->until = now_ms() + shared->ms;
        if (now_ms() < shared->until) {
            shared->failed++;
            errno = ENOBUFS;
            return -1;
        }
    }

    return sendmsg(fd, msg, flags);
}

static time_t
time_ahead(time_t *now) {
    return time(now) + shared->ahead;
}

static void *
failing_malloc(size_t size) {
    if (shared->fail_malloc && getpid() == shared->test) {
        shared->fail_malloc = 0;
        errno = ENOMEM;
        return NULL;
    }

    return malloc(size);
}

#define sendmsg failing_sendmsg
#define time time_ahead
#define malloc failing_malloc
#include "../src/ipc_crypto.c"
