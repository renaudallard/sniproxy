/* Lookups must get their answer while the kernel has no memory for the
 * messages to and from the resolver process, and from a name server that
 * leaves some questions unanswered. */

#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "ipc_crypto.h"

/* Seen by the test, the resolver process and the name server */
static struct {
    pid_t test;
    volatile int fail_main;     /* messages of the main process to fail */
    volatile int fail_child;    /* and of the resolver process */
    volatile int fail_seal;     /* before they are sealed */
    volatile int unopened_main; /* messages that cannot be opened */
    volatile int unopened_child;
    volatile int fail_recv;     /* answers the main process cannot read */
    volatile size_t fail_malloc;    /* the size, in the resolver process */
    volatile int questions;     /* for an AAAA record */
} *shared;

static int
fails(void) {
    volatile int *left = getpid() == shared->test ?
            &shared->fail_main : &shared->fail_child;

    if (*left == 0)
        return 0;
    (*left)--;
    errno = ENOMEM;
    return 1;
}

static ssize_t
failing_send(int fd, const void *data, size_t len, int flags) {
    return !shared->fail_seal && fails() ? -1 : send(fd, data, len, flags);
}

static ssize_t
failing_recv(int fd, void *data, size_t len, int flags) {
    if (getpid() == shared->test && shared->fail_recv > 0) {
        shared->fail_recv--;
        errno = EACCES;
        return -1;
    }

    return recv(fd, data, len, flags);
}

static int
failing_seal(struct ipc_crypto_state *state, const uint8_t *plaintext,
        size_t plaintext_len, uint8_t *frame, size_t frame_size,
        size_t *frame_len) {
    return shared->fail_seal && fails() ? -1 : ipc_crypto_seal(state,
            plaintext, plaintext_len, frame, frame_size, frame_len);
}

static int
failing_open(struct ipc_crypto_state *state, const uint8_t *frame,
        size_t frame_len, uint8_t *plaintext, size_t plaintext_size,
        size_t *plaintext_len) {
    volatile int *left = getpid() == shared->test ?
            &shared->unopened_main : &shared->unopened_child;

    if (*left > 0) {
        (*left)--;
        return -1;
    }

    return ipc_crypto_open(state, frame, frame_len, plaintext, plaintext_size,
            plaintext_len);
}

static void *
failing_malloc(size_t size) {
    if (size == shared->fail_malloc && getpid() != shared->test) {
        shared->fail_malloc = 0;
        errno = ENOMEM;
        return NULL;
    }

    return malloc(size);
}

/* In place of a minute */
#define RESOLVER_ORPHAN_CHECK 0.5
#define malloc failing_malloc
#define send failing_send
#define recv failing_recv
#define ipc_crypto_seal failing_seal
#define ipc_crypto_open failing_open
#include "../src/resolv.c"
#undef malloc
#undef send
#undef recv
#undef ipc_crypto_seal
#undef ipc_crypto_open

struct lookup {
    char address[ADDRESS_BUFFER_SIZE];
    char error[64];
    int answered;
    int done;
};

static void
answer_cb(struct Address *address, void *data) {
    struct lookup *lookup = data;

    lookup->answered = 1;
    if (address != NULL)
        display_address(address, lookup->address, sizeof(lookup->address));
    else
        snprintf(lookup->error, sizeof(lookup->error), "%s", resolv_error());
}

static void
done_cb(void *data) {
    ((struct lookup *)data)->done = 1;
}

static void
stop_cb(struct loop *loop, struct loop_timer *w __attribute__((unused))) {
    loop_stop(loop);
}

static void
run_for(struct loop *loop, double seconds) {
    struct loop_timer timer;

    loop_timer_init(&timer, stop_cb, seconds, 0.0);
    loop_update(loop);
    loop_timer_start(loop, &timer);
    assert(loop_run(loop, 0) == 0);
}

/* As the main process does when a child of it ended */
static void
child_ended(struct loop *loop, int signum __attribute__((unused))) {
    resolv_child_ended(loop);
}

/* Five seconds for what a lookup waits for */
static int
wait_for(struct loop *loop, const int *what) {
    for (int i = 0; i < 1000 && !*what; i++)
        run_for(loop, 0.005);

    return *what;
}

/* Every name has the address 127.0.0.1, which every host has a route to,
 * and no IPv6 one, and is not told so when it begins with "half". One that
 * begins with "mixed" has ::1 among link-local addresses, one with
 * "several" four addresses, each answer beginning with the next of them,
 * and one with "none" does not exist. */
static void
serve_names(int sock) {
    static const uint8_t record[] = { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0,
        0, 4, 127, 0, 0, 1 };
    static const uint8_t aaaa_record[] = { 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 0,
        0, 16 };
    uint8_t packet[1024];
    struct sockaddr_storage from;

    for (;;) {
        socklen_t from_len = sizeof(from);
        ssize_t len = recvfrom(sock, packet, 512, 0,
                (struct sockaddr *)&from, &from_len);
        if (len < 17)
            continue;

        size_t end = 12;
        while (end + 5 < (size_t)len && packet[end] != 0)
            end += packet[end] + 1u;
        if (end + 5 > (size_t)len)
            continue;
        int is_aaaa = packet[end + 2] == 28;
        end += 5;

        if (is_aaaa) {
            shared->questions++;
            if (memcmp(packet + 13, "half", 4) == 0)
                continue;
        }
        packet[2] |= 0x80;      /* an answer */
        packet[3] = 0x80;
        memset(packet + 6, 0, 6);
        if (memcmp(packet + 13, "none", 4) == 0) {
            packet[3] |= 3;
        } else if (!is_aaaa && memcmp(packet + 13, "several", 7) == 0) {
            static int turn;

            turn++;
            packet[7] = 4;
            for (int i = 0; i < 4; i++) {
                memcpy(packet + end, record, sizeof(record) - 4);
                end += sizeof(record) - 4;
                packet[end++] = 192;
                packet[end++] = 0;
                packet[end++] = 2;
                packet[end++] = (uint8_t)(1 + (turn + i) % 4);
            }
        } else if (!is_aaaa) {
            packet[7] = 1;
            memcpy(packet + end, record, sizeof(record));
            end += sizeof(record);
        } else if (memcmp(packet + 13, "mixed", 5) == 0) {
            packet[7] = 4;
            for (int i = 0; i < 4; i++) {
                struct in6_addr addr;

                assert(inet_pton(AF_INET6, i == 2 ? "::1" : "fe80::1", &addr)
                        == 1);
                memcpy(packet + end, aaaa_record, sizeof(aaaa_record));
                end += sizeof(aaaa_record);
                memcpy(packet + end, &addr, sizeof(addr));
                end += sizeof(addr);
            }
        }
        (void)sendto(sock, packet, end, 0, (struct sockaddr *)&from, from_len);
    }
}

static pid_t
start_name_server(char *address, size_t size) {
    struct sockaddr_in sin;
    socklen_t len = sizeof(sin);
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(sock >= 0 && bind(sock, (struct sockaddr *)&sin, len) == 0);
    assert(getsockname(sock, (struct sockaddr *)&sin, &len) == 0);
    snprintf(address, size, "127.0.0.1:%d", ntohs(sin.sin_port));

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        alarm(60);  /* a failed assertion leaves it behind */
        serve_names(sock);
    }
    close(sock);

    return pid;
}

static void
look_up(struct loop *loop, const char *name, int mode, uint32_t seed,
        struct lookup *lookup) {
    memset(lookup, 0, sizeof(*lookup));
    assert(resolv_query(name, mode, seed, answer_cb, done_cb, lookup) != NULL);
    assert(wait_for(loop, &lookup->done));
}

static void
expect_answer(struct loop *loop, const char *name) {
    struct lookup lookup;

    look_up(loop, name, RESOLV_MODE_DEFAULT, 0, &lookup);
    assert(strcmp(lookup.address, "127.0.0.1") == 0);
}

/* A resolver process leaves when the main process is gone without a word,
 * also where the kernel does not wake it for that */
static void
test_orphan(struct loop *loop, char **nameservers) {
    struct timespec pause = { 0, 10000000 };
    pid_t gone = 0;
    int status = 0;

    assert(resolv_init(loop, nameservers, NULL, RESOLV_MODE_IPV4_FIRST,
                DNSSEC_VALIDATION_OFF, 0) >= 0);
    /* Its resolver process waits for the next question after this */
    expect_answer(loop, "orphan.example");

    /* What a main process that is killed leaves of the socket */
    pid_t pid = resolver_pid;
    assert(pid > 0);
    loop_io_stop(loop, &resolver_ipc_watcher);
    close(resolver_sock);
    resolver_sock = -1;
    resolver_pid = -1;
    resolv_shutdown(loop);

    for (int i = 0; i < 500 && gone == 0; i++) {
        nanosleep(&pause, NULL);
        gone = waitpid(pid, &status, WNOHANG);
    }
    /* It would stay for ever */
    if (gone == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    /* Not its status, which a leak checker changes that takes what is
     * still reachable at the end for an error */
    assert(gone == pid && WIFEXITED(status));
}

/* A name server is not waited for whose socket is not watched. Until it has
 * had an answer, the resolver process would do so for two seconds. */
static void
test_no_watcher(struct loop *loop) {
    struct lookup lookup;
    double start = monotonic_now();

    shared->fail_malloc = sizeof(struct resolver_child_cares_io);
    look_up(loop, "watcher.example", RESOLV_MODE_IPV4_ONLY, 0, &lookup);
    assert(shared->fail_malloc == 0);
    assert(strcmp(lookup.address, "127.0.0.1") == 0);
    assert(monotonic_now() - start < 1.5);
}

/* A message that finds no memory is sent a little later */
static void
test_no_memory(struct loop *loop) {
    for (int seal = 0; seal <= 1; seal++) {
        shared->fail_seal = seal;
        shared->fail_main = 3;
        expect_answer(loop, "main.example");
        assert(shared->fail_main == 0);

        shared->fail_child = 3;
        expect_answer(loop, "child.example");
        assert(shared->fail_child == 0);
    }
}

/* A question or an answer that is lost is asked for again */
static void
test_not_opened(struct loop *loop) {
    shared->unopened_main = 1;
    expect_answer(loop, "main.example");
    assert(shared->unopened_main == 0);

    shared->unopened_child = 1;
    expect_answer(loop, "child.example");
    assert(shared->unopened_child == 0);
}

/* A question that finds the resolver process gone goes to the next one */
static void
kill_child(void) {
    siginfo_t info;

    /* -1 would stand for every process of the user */
    assert(resolver_pid > 0 && kill(resolver_pid, SIGKILL) == 0);
    assert(waitid(P_PID, (id_t)resolver_pid, &info, WEXITED | WNOWAIT) == 0);
}

/* Only the fourth death in quick succession has it start with a delay, and
 * a reload begins the count anew */
static void
test_dead_child(struct loop *loop) {
    resolv_reload(resolver_saved_nameservers, NULL, RESOLV_MODE_IPV4_FIRST,
            DNSSEC_VALIDATION_OFF, 0, 1);
    for (int i = 0; i < 3; i++) {
        kill_child();
        expect_answer(loop, "dead.example");
    }

    /* One whose answers cannot be read is replaced too */
    run_for(loop, 2.1);
    pid_t pid = resolver_pid;
    shared->fail_recv = 1;
    expect_answer(loop, "unread.example");
    assert(resolver_pid != pid);
}

/* While nothing answers for the IPv6 address of a name, only the first
 * lookup is held up by that, and only until it is given up */
static void
test_half_dead_name(struct loop *loop) {
    /* The first one is only done after this returns */
    static struct lookup lookups[20];

    for (size_t i = 0; i < sizeof(lookups) / sizeof(lookups[0]); i++) {
        assert(resolv_query("half.example", RESOLV_MODE_DEFAULT, 0,
                    answer_cb, done_cb, &lookups[i]) != NULL);
        assert(wait_for(loop, &lookups[i].answered));
        assert(strcmp(lookups[i].address, lookups[0].address) == 0);
        assert(lookups[i].address[0] != '\0');
        if (i > 0)
            assert(wait_for(loop, &lookups[i].done));
    }

    /* Another name is asked for with both */
    int before = shared->questions;
    expect_answer(loop, "other.example");
    assert(shared->questions > before);
}

/* A lookup under way takes the mode a reload brings, also one that asks
 * for one address family only as it was the first to be answered */
static void
test_new_mode(struct loop *loop) {
    static struct lookup lookups[2];

    for (size_t i = 0; i < 2; i++) {
        assert(resolv_query("half.reload", RESOLV_MODE_DEFAULT, 0,
                    answer_cb, done_cb, &lookups[i]) != NULL);
        if (i == 0)
            assert(wait_for(loop, &lookups[i].answered));
    }

    int before = shared->questions;
    resolv_reload(resolver_saved_nameservers, NULL, RESOLV_MODE_IPV6_ONLY,
            DNSSEC_VALIDATION_OFF, 0, 1);
    for (int i = 0; i < 1000 && shared->questions == before; i++)
        run_for(loop, 0.005);
    assert(shared->questions > before);
    run_for(loop, 0.2);
    assert(!lookups[1].answered);

    resolv_reload(resolver_saved_nameservers, NULL, RESOLV_MODE_IPV4_FIRST,
            DNSSEC_VALIDATION_OFF, 0, 1);
    assert(wait_for(loop, &lookups[1].answered));
    assert(strcmp(lookups[1].address, "127.0.0.1:0") == 0 ||
            strcmp(lookups[1].address, "127.0.0.1") == 0);
}

static void
test_errors(struct loop *loop) {
    struct lookup lookup;

    look_up(loop, "none.example", RESOLV_MODE_IPV4_FIRST, 0, &lookup);
    assert(strcmp(lookup.error, ares_strerror(ARES_ENOTFOUND)) == 0);
    look_up(loop, "ipv4.example", RESOLV_MODE_IPV6_ONLY, 0, &lookup);
    assert(strcmp(lookup.error, ares_strerror(ARES_ENODATA)) == 0);
}

/* Of several addresses one is taken that this host has a route to */
static void
test_addresses_without_route(struct loop *loop) {
    struct lookup lookup;
    struct Address *address = new_address("[::1]");

    assert(address != NULL);
    if (resolver_child_has_route(address))
        for (uint32_t seed = 0; seed < 40; seed++) {
            look_up(loop, "mixed.example", seed % 2 ? RESOLV_MODE_IPV6_ONLY :
                    RESOLV_MODE_IPV6_FIRST, seed / 4, &lookup);
            assert(strcmp(lookup.address, "[::1]") == 0);
        }
    else
        printf("no route to ::1, addresses without a route not tested\n");
    free(address);
}

/* With backend_affinity a client gets the same one of several addresses
 * whatever their order, and another client may get another one */
static void
test_affinity(struct loop *loop) {
    char first[4][ADDRESS_BUFFER_SIZE];
    struct lookup lookup;

    for (uint32_t i = 0; i < 12; i++) {
        look_up(loop, "several.example", RESOLV_MODE_IPV4_ONLY, 1 + i % 4,
                &lookup);
        assert(strncmp(lookup.address, "192.0.2.", 8) == 0);
        if (i < 4)
            memcpy(first[i], lookup.address, sizeof(first[i]));
        else
            assert(strcmp(lookup.address, first[i % 4]) == 0);
        for (uint32_t j = 0; j < i && i < 4; j++)
            assert(strcmp(first[j], first[i]) != 0);
    }
}

/* Which family answers, of the one preferred and the other one */
static void
test_choice_of_family(void) {
    enum { NONE, FIRST, OTHER };
    static const struct {
        size_t first, other;    /* how many addresses */
        int first_pending, other_pending;
        int first_has_route, other_has_route;
        int choice;
    } cases[] = {
        { 1, 0, 0, 0, 1, 0, FIRST },
        { 1, 0, 0, 0, 0, 0, FIRST },
        { 1, 0, 0, 1, 1, 0, FIRST },
        { 1, 0, 0, 1, 0, 0, NONE },
        { 1, 1, 0, 0, 1, 1, FIRST },
        { 1, 1, 0, 0, 0, 1, OTHER },
        { 1, 1, 0, 0, 0, 0, FIRST },
        { 0, 1, 1, 0, 0, 1, NONE },
        { 0, 1, 0, 0, 0, 1, OTHER },
        { 0, 1, 0, 0, 0, 0, OTHER },
        { 0, 0, 1, 0, 0, 0, NONE },
        { 0, 0, 0, 1, 0, 0, NONE },
        { 0, 0, 0, 0, 0, 0, NONE },
    };
    static const int modes[] = {
        RESOLV_MODE_IPV4_FIRST, RESOLV_MODE_IPV6_FIRST, RESOLV_MODE_DEFAULT,
        RESOLV_MODE_DEFAULT
    };
    struct Address *addresses[] = {
        new_address("192.0.2.1"), new_address("[2001:db8::1]")
    };

    assert(addresses[0] != NULL && addresses[1] != NULL);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]) * 4; i++) {
        size_t mode = i % 4;
        size_t n = i / 4;
        int v6 = mode % 2 == 1;
        int families[] = { AF_UNSPEC, v6 ? AF_INET6 : AF_INET,
            v6 ? AF_INET : AF_INET6 };

        /* Without a preference the first to answer is the first */
        if (modes[mode] == RESOLV_MODE_DEFAULT && cases[n].first == 0)
            continue;

        struct ResolverChildQuery query = {
            .resolv_mode = modes[mode],
            .response_count = cases[n].first + cases[n].other,
            .responses = &addresses[v6],
            .ipv4_response_count = v6 ? cases[n].other : cases[n].first,
            .ipv6_response_count = v6 ? cases[n].first : cases[n].other,
            .pending_v4 = v6 ? cases[n].other_pending :
                    cases[n].first_pending,
            .pending_v6 = v6 ? cases[n].first_pending :
                    cases[n].other_pending,
            .ipv4_has_route = v6 ? cases[n].other_has_route :
                    cases[n].first_has_route,
            .ipv6_has_route = v6 ? cases[n].first_has_route :
                    cases[n].other_has_route,
        };
        if (resolver_child_choose_family(&query) !=
                families[cases[n].choice]) {
            fprintf(stderr, "case %zu with mode %d, %s first\n", n,
                    modes[mode], v6 ? "IPv6" : "IPv4");
            abort();
        }
    }
    free(addresses[0]);
    free(addresses[1]);
}

int
main(void) {
    struct loop *loop = loop_new();
    char address[32];
    char *nameservers[] = { address, NULL };

    /* As sniproxy does, which writes to processes that may be gone */
    signal(SIGPIPE, SIG_IGN);
    shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANON, -1, 0);
    assert(shared != MAP_FAILED);
    shared->test = getpid();

    pid_t server = start_name_server(address, sizeof(address));
    assert(loop != NULL && loop_signal(loop, SIGCHLD, child_ended) == 0);
    assert(ipc_crypto_system_init() == 0);
    test_orphan(loop, nameservers);
    assert(resolv_init(loop, nameservers, NULL, RESOLV_MODE_IPV4_FIRST,
                DNSSEC_VALIDATION_OFF, 0) >= 0);

    test_no_watcher(loop);
    test_no_memory(loop);
    test_not_opened(loop);
    test_half_dead_name(loop);
    test_addresses_without_route(loop);
    test_choice_of_family();
    test_affinity(loop);
    test_errors(loop);
    test_new_mode(loop);
    test_dead_child(loop);

    resolv_shutdown(loop);
    kill(server, SIGKILL);
    waitpid(server, NULL, 0);

    return 0;
}
