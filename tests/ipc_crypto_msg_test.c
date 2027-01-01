/*
 * A message lost on the way must not shift the ones after it: the binder's
 * answers would then go to other requests than their own.
 */
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "../src/ipc_crypto.h"
#include "../src/util.h"

#define MAX_PAYLOAD 64
#define MAX_FRAME (IPC_CRYPTO_OVERHEAD + MAX_PAYLOAD)

static struct ipc_crypto_state sender, receiver;
static int sockets[2];

static void
open_channel(void) {
    assert(ipc_crypto_channel_init(&sender, 0x54455354,
                IPC_CRYPTO_ROLE_PARENT) == 0);
    assert(ipc_crypto_channel_init(&receiver, 0x54455354,
                IPC_CRYPTO_ROLE_CHILD) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);

    /* Fail rather than hang */
    struct timeval timeout = { 5, 0 };
    assert(setsockopt(sockets[1], SOL_SOCKET, SO_RCVTIMEO, &timeout,
                sizeof(timeout)) == 0);
}

static void
close_channel(void) {
    if (sockets[0] >= 0)
        close(sockets[0]);
    close(sockets[1]);
    ipc_crypto_state_clear(&sender);
    ipc_crypto_state_clear(&receiver);
}

static int
put(const char *text, int fd) {
    uint8_t frame[MAX_FRAME];

    return ipc_crypto_send_msg(&sender, sockets[0], text, strlen(text),
            frame, sizeof(frame), fd);
}

static void
put_raw(uint32_t announced, const void *data, size_t len) {
    uint32_t net = htonl(announced);

    assert(write(sockets[0], &net, sizeof(net)) == (ssize_t)sizeof(net));
    assert(write(sockets[0], data, len) == (ssize_t)len);
}

static int
get(char *text, int *fd) {
    uint8_t frame[MAX_FRAME];
    uint8_t plain[MAX_PAYLOAD];
    size_t len = 0;
    int rc = ipc_crypto_recv_msg(&receiver, sockets[1], frame, sizeof(frame),
            plain, sizeof(plain), &len, fd);

    text[0] = '\0';
    if (rc > 0) {
        assert(len <= sizeof(plain));
        memcpy(text, plain, len);
        text[len] = '\0';
    }
    return rc;
}

static void
expect(const char *text, int with_fd) {
    char got[MAX_PAYLOAD + 1];
    int fd = -1;

    assert(get(got, &fd) == 1);
    assert(strcmp(got, text) == 0);
    assert((fd >= 0) == with_fd);
    if (fd >= 0)
        assert(close(fd) == 0);
}

/* The descriptor the next open() would return */
static int
next_descriptor(void) {
    int fd = dup(sockets[0]);

    assert(fd >= 0);
    close(fd);
    return fd;
}

#ifndef __FreeBSD__
/* Only the message whose descriptor finds no room is lost. The kernel of
 * FreeBSD 15 loops forever here, and the process cannot be killed. */
static void
test_no_descriptor_left(void) {
    struct rlimit limit, none;
    char got[MAX_PAYLOAD + 1];
    int fd = -1;

    open_channel();
    assert(put("first", sockets[0]) == 0);
    assert(put("second", sockets[0]) == 0);
    assert(put("third", -1) == 0);

    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    none = limit;
    none.rlim_cur = (rlim_t)next_descriptor();
    assert(setrlimit(RLIMIT_NOFILE, &none) == 0);
    int rc = get(got, &fd);
    int saved_errno = errno;
    assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);

    if (rc == 1) {
        /* Valgrind does not pass the limit on to the kernel */
        printf("the descriptor limit has no effect here\n");
        assert(strcmp(got, "first") == 0 && fd >= 0);
        close(fd);
    } else {
        assert(rc == -1 && saved_errno == EMFILE && fd == -1);
    }

    expect("second", 1);
    expect("third", 0);
    close_channel();
}
#endif

/* A frame that does not open is read to its end, whatever its length, and
 * the descriptor it came with is closed */
static void
test_refused(void) {
    struct ipc_crypto_state stranger;
    uint8_t junk[MAX_FRAME];
    uint8_t frame[MAX_FRAME];
    char got[MAX_PAYLOAD + 1];

    open_channel();
    memset(junk, 0x5a, sizeof(junk));
    for (size_t len = 1; len <= sizeof(junk); len++) {
        put_raw((uint32_t)len, junk, len);
        assert(put("next", len & 1 ? sockets[0] : -1) == 0);
        assert(get(got, NULL) == -1 && errno == EBADMSG);
        expect("next", len & 1);
    }

    assert(ipc_crypto_channel_init(&stranger, 0x54455355,
                IPC_CRYPTO_ROLE_PARENT) == 0);
    int fd = next_descriptor();
    assert(ipc_crypto_send_msg(&stranger, sockets[0], "x", 1, frame,
                sizeof(frame), sockets[0]) == 0);
    assert(put("next", -1) == 0);
    assert(get(got, NULL) == -1 && errno == EBADMSG);
    assert(next_descriptor() == fd);
    expect("next", 0);
    ipc_crypto_state_clear(&stranger);
    close_channel();
}

/* A message is taken once, and never after a later one */
static void
test_replay(void) {
    uint8_t frames[3][MAX_FRAME];
    size_t len[3];
    char got[MAX_PAYLOAD + 1];

    open_channel();
    for (size_t i = 0; i < 3; i++)
        assert(ipc_crypto_seal(&sender, (const uint8_t *)"012" + i, 1,
                    frames[i], sizeof(frames[i]), &len[i]) == 0);

    put_raw((uint32_t)len[0], frames[0], len[0]);
    expect("0", 0);
    put_raw((uint32_t)len[0], frames[0], len[0]);
    assert(get(got, NULL) == -1 && errno == EBADMSG);
    put_raw((uint32_t)len[2], frames[2], len[2]);
    expect("2", 0);
    put_raw((uint32_t)len[1], frames[1], len[1]);
    assert(get(got, NULL) == -1 && errno == EBADMSG);
    close_channel();
}

/* What cannot be read to its end is told from a refused message */
static void
test_out_of_step(void) {
    static const uint32_t announced[] = { 0, MAX_FRAME + 1, UINT32_MAX };
    uint8_t junk[MAX_FRAME + 1] = { 0 };
    char got[MAX_PAYLOAD + 1];

    for (size_t i = 0; i < sizeof(announced) / sizeof(announced[0]); i++) {
        open_channel();
        put_raw(announced[i], junk, sizeof(junk));
        assert(get(got, NULL) == -1 && errno == EPROTO);
        close_channel();
    }

    /* The peer dies within the length, or within the message */
    for (size_t len = 0; len < sizeof(uint32_t) + 8; len++) {
        uint8_t part[sizeof(uint32_t) + 8] = { 0, 0, 0, 40 };

        open_channel();
        assert(write(sockets[0], part, len) == (ssize_t)len);
        close(sockets[0]);
        sockets[0] = -1;
        int rc = get(got, NULL);
        assert(len == 0 ? rc == 0 : rc == -1 && errno == EPROTO);
        close_channel();
    }
}

/* What does not fit is not sent at all */
static void
test_too_long(void) {
    char text[MAX_PAYLOAD + 2];

    open_channel();
    memset(text, 'x', sizeof(text));
    text[MAX_PAYLOAD + 1] = '\0';
    assert(put(text, -1) == -1 && errno == EMSGSIZE);
    text[MAX_PAYLOAD] = '\0';
    assert(put(text, -1) == 0);
    expect(text, 0);
    assert(put("", -1) == 0);
    expect("", 0);
    close_channel();
}

/* A descriptor whose message does not come in time is closed again */
static void
test_descriptor_without_message(void) {
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control;
    char byte = 0;
    struct iovec iov = { &byte, 1 };
    struct msghdr msg;
    char got[MAX_PAYLOAD + 1];
    int fd = -1;

    open_channel();
    memset(&control, 0, sizeof(control));
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.buf;
    msg.msg_controllen = sizeof(control.buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &sockets[0], sizeof(int));

    int next = next_descriptor();
    assert(sendmsg(sockets[0], &msg, 0) == 1);
    receiver.recv_deadline = monotonic_now() + 0.05;
    assert(get(got, &fd) == -1 && errno == EAGAIN && fd == -1);
    assert(next_descriptor() == next);
    close_channel();
}

/* A peer that sends byte by byte cannot stretch the deadline */
static void
test_deadline(void) {
    const struct timespec pause = { 0, 10 * 1000000L };
    uint8_t frame[MAX_FRAME], part[sizeof(uint32_t) + MAX_FRAME];
    char got[MAX_PAYLOAD + 1];
    size_t len = 0;

    open_channel();
    assert(ipc_crypto_seal(&sender, (const uint8_t *)"slow", 4, frame,
                sizeof(frame), &len) == 0);
    uint32_t net = htonl((uint32_t)len);
    memcpy(part, &net, sizeof(net));
    memcpy(part + sizeof(net), frame, len);
    len += sizeof(net);

    for (int in_time = 0; in_time < 2; in_time++) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            for (size_t i = 0; i < len; i++) {
                if (write(sockets[0], part + i, 1) != 1)
                    _exit(1);
                nanosleep(&pause, NULL);
            }
            _exit(0);
        }

        double start = monotonic_now();
        receiver.recv_deadline = start + (in_time ? 20.0 : 0.1);
        int rc = get(got, NULL);
        int error = errno;
        double took = monotonic_now() - start;
        if (in_time) {
            assert(rc == 1 && strcmp(got, "slow") == 0);
        } else {
            assert(rc == -1 && error == EAGAIN);
            assert(took >= 0.1 && took < 0.4);
        }

        /* Drop what is left of the first one */
        assert(waitpid(pid, NULL, 0) == pid);
        while (recv(sockets[1], frame, sizeof(frame), MSG_DONTWAIT) > 0)
            ;
    }

    /* Once it has passed, only what is there already is read */
    receiver.recv_deadline = monotonic_now();
    assert(get(got, NULL) == -1 && errno == EAGAIN);
    assert(put("there", -1) == 0);
    expect("there", 0);
    close_channel();
}

/* Nor can one that sends an out-of-band byte, where a local socket has them */
static void
test_out_of_band(void) {
    char got[MAX_PAYLOAD + 1];

    open_channel();
    if (send(sockets[0], "x", 1, MSG_OOB) == 1) {
        receiver.recv_deadline = monotonic_now() + 0.1;
        alarm(5);
        assert(get(got, NULL) == -1);
        alarm(0);
    }
    close_channel();
}

/* No waiting for good when poll() fails, as it does without descriptors on
 * Linux and OpenBSD */
static void
test_poll_error(void) {
    char got[MAX_PAYLOAD + 1];
    struct rlimit limit, none;

    open_channel();
    assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    none = limit;
    none.rlim_cur = 0;
    assert(setrlimit(RLIMIT_NOFILE, &none) == 0);
    receiver.recv_deadline = monotonic_now() + 0.05;
    alarm(5);
    assert(get(got, NULL) == -1);
    alarm(0);
    assert(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    assert(put("later", -1) == 0);
    receiver.recv_deadline = monotonic_now() + 5;
    expect("later", 0);
    close_channel();
}

/* A helper process forgets the key all channels are derived from: the
 * channel it has goes on, and no other can be set up in it */
static void
test_forget_master(void) {
    struct ipc_crypto_state other;

    open_channel();
    ipc_crypto_forget_master();
    assert(put("after", -1) == 0);
    expect("after", 0);
    assert(ipc_crypto_channel_init(&other, 0x4f544852,
                IPC_CRYPTO_ROLE_PARENT) == -1);
    assert(ipc_crypto_system_init() == -1);
    assert(put("still", -1) == 0);
    expect("still", 0);
    close_channel();
}

int
main(void) {
    assert(ipc_crypto_system_init() == 0);

#ifndef __FreeBSD__
    test_no_descriptor_left();
#endif
    test_refused();
    test_replay();
    test_out_of_step();
    test_too_long();
    test_descriptor_without_message();
    test_deadline();
    test_out_of_band();
    test_poll_error();
    /* The last one: no channel can be opened after it */
    test_forget_master();

    return 0;
}
