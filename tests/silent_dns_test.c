/* A name server may stop answering on a TCP connection without closing it:
 * the lookups that keep coming must go on, on a new connection. */

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <ev.h>
#include "address.h"
#include "resolv.h"

static int answered;

/* Make the answer to the question of len bytes, with the address 192.0.2.7,
 * or one that says it was cut and is to be asked for over TCP */
static size_t
answer(unsigned char *message, size_t len, int cut) {
    static const unsigned char record[] = {
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7
    };
    size_t end = 12;

    while (end < len && message[end] != 0)
        end += 1 + (size_t)message[end];
    end += 5;
    assert(end <= len);

    message[2] = cut ? 0x83 : 0x81;
    message[3] = 0x80;
    memset(message + 6, 0, 6);
    if (!cut) {
        message[7] = 1;
        memcpy(message + end, record, sizeof(record));
        end += sizeof(record);
    }

    return end;
}

/* Questions over UDP are to be asked again over TCP, where the first
 * connection says nothing */
static void
serve(int udp, int tcp) {
    struct pollfd fds[16] = {
        { .fd = udp, .events = POLLIN }, { .fd = tcp, .events = POLLIN }
    };
    unsigned char message[2 + 512 + 16];
    nfds_t used = 2;

    signal(SIGPIPE, SIG_IGN);
    alarm(60);
    for (;;) {
        assert(poll(fds, used, -1) > 0);
        if (fds[0].revents != 0) {
            struct sockaddr_in from;
            socklen_t from_len = sizeof(from);
            ssize_t n = recvfrom(udp, message, 512, 0,
                    (struct sockaddr *)&from, &from_len);
            if (n > 12)
                (void)sendto(udp, message, answer(message, (size_t)n, 1), 0,
                        (struct sockaddr *)&from, from_len);
        }
        for (nfds_t i = 2; i < used; i++) {
            if (fds[i].revents == 0)
                continue;
            /* One question at a time, as c-ares sends each at once */
            ssize_t n = recv(fds[i].fd, message, 2, MSG_WAITALL);
            size_t len = n == 2 ? (size_t)message[0] << 8 | message[1] : 0;
            if (len <= 12 || len > 512 || recv(fds[i].fd, message + 2, len,
                        MSG_WAITALL) != (ssize_t)len) {
                close(fds[i].fd);
                fds[i].fd = -1;
            } else if (i > 2) {
                len = answer(message + 2, len, 0);
                message[0] = (unsigned char)(len >> 8);
                message[1] = (unsigned char)len;
                (void)send(fds[i].fd, message, 2 + len, 0);
            }
        }
        if (fds[1].revents != 0 && used < 16) {
            fds[used].events = POLLIN;
            fds[used].revents = 0;
            fds[used].fd = accept(tcp, NULL, NULL);
            assert(fds[used].fd >= 0);
            used++;
        }
    }
}

static void
answer_cb(struct Address *address, void *data) {
    char text[ADDRESS_BUFFER_SIZE];

    if (address == NULL)
        return;
    answered = strcmp(display_address(address, text, sizeof(text)),
            "192.0.2.7") == 0;
    ev_break(data, EVBREAK_ALL);
}

static void
ask_cb(struct ev_loop *loop, struct ev_timer *w __attribute__((unused)),
        int revents __attribute__((unused))) {
    static int asked;
    char name[32];

    snprintf(name, sizeof(name), "name%d.test", asked++);
    (void)resolv_query(name, RESOLV_MODE_IPV4_ONLY, 0, answer_cb, NULL, loop);
}

int
main(void) {
    struct ev_loop *loop = EV_DEFAULT;
    struct sockaddr_in sin;
    socklen_t len = sizeof(sin);
    int udp, tcp;

    /* The same port for both */
    for (int tries = 0; ; tries++) {
        assert(tries < 100);
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        udp = socket(AF_INET, SOCK_DGRAM, 0);
        tcp = socket(AF_INET, SOCK_STREAM, 0);
        assert(udp >= 0 && tcp >= 0);
        assert(bind(tcp, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        assert(getsockname(tcp, (struct sockaddr *)&sin, &len) == 0);
        if (bind(udp, (struct sockaddr *)&sin, sizeof(sin)) == 0)
            break;
        close(udp);
        close(tcp);
    }
    assert(listen(tcp, 8) == 0);

    pid_t server = fork();
    assert(server >= 0);
    if (server == 0)
        serve(udp, tcp);
    close(udp);
    close(tcp);

    char name_server[32];
    char *servers[] = { name_server, NULL };
    snprintf(name_server, sizeof(name_server), "127.0.0.1:%u",
            (unsigned int)ntohs(sin.sin_port));
    assert(resolv_init(loop, servers, NULL, RESOLV_MODE_IPV4_ONLY, 0, 0) > 0);

    struct ev_timer ask;
    ev_timer_init(&ask, ask_cb, 0.0, 0.3);
    ev_timer_start(loop, &ask);
    alarm(30);
    ev_run(loop, 0);
    ev_timer_stop(loop, &ask);
    resolv_shutdown(loop);

    int status;
    assert(waitpid(server, &status, WNOHANG) == 0);
    kill(server, SIGKILL);
    waitpid(server, NULL, 0);

    return answered ? 0 : 1;
}
