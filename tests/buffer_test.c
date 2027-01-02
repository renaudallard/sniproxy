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

#include <stdio.h>
#include <stdlib.h>
#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <string.h>
#include "loop.h"
#include "buffer.h"

static struct loop *test_loop;

static void test1(void) {
    struct Buffer *buffer;
    char input[] = "This is a test.";
    char output[sizeof(input)];
    int len, i;

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    len = buffer_push(buffer, input, sizeof(input));
    assert(len == sizeof(input));


    len = buffer_peek(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    /* second peek to ensure the first didn't permute the state of the buffer */
    len = buffer_peek(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    /* test pop */
    len = buffer_pop(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    len = buffer_pop(buffer, output, sizeof(output));
    assert(len == 0);

    free_buffer(buffer);
}

static void test2(void) {
    struct Buffer *buffer;
    char input[] = "Testing wrap around behaviour.";
    char output[sizeof(input)];
    int len, i = 0;

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    while (i < 236) {
        len = buffer_push(buffer, input, sizeof(input));
        assert(len == sizeof(input));

        i += len;
    }

    /* All but one byte, as an empty buffer starts at its beginning again */
    buffer_pop(buffer, NULL, buffer_len(buffer) - 1);

    len = buffer_push(buffer, input, sizeof(input));
    assert(len == sizeof(input));
    assert(buffer->head + buffer_len(buffer) > buffer_size(buffer));
    assert(buffer_pop(buffer, NULL, 1) == 1);

    len = buffer_peek(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    len = buffer_pop(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    len = buffer_push(buffer, input, sizeof(input));
    assert(len == sizeof(input));


    len = buffer_peek(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    free_buffer(buffer);
}

/* Resize, read and write while the free or the used part is in two pieces */
static void test_buffer_wrapped(void) {
    char filler[500] = {0};
    char data[200];
    char output[512];
    int fds[2];

    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (char)(i + 1);

    struct Buffer *buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);
    buffer_set_max_size(buffer, 1024);
    assert(buffer_push(buffer, filler, 240) == 240);
    buffer_pop(buffer, NULL, 239);
    assert(buffer_push(buffer, data, sizeof(data)) == sizeof(data));
    assert(buffer->head + buffer_len(buffer) > buffer_size(buffer));

    assert(buffer_resize(buffer, 512) >= 0);
    assert(buffer_size(buffer) == 512);
    assert(buffer_pop(buffer, output, sizeof(output)) == sizeof(data) + 1);
    assert(memcmp(output + 1, data, sizeof(data)) == 0);

    /* Free from 500 to the end, and from the start to 499 */
    assert(buffer_push(buffer, filler, sizeof(filler)) == sizeof(filler));
    buffer_pop(buffer, NULL, sizeof(filler) - 1);
    assert(buffer_size(buffer) == 512);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    assert(write(fds[1], data, sizeof(data)) == sizeof(data));
    assert(buffer_recv(buffer, fds[0], 0, test_loop) == sizeof(data));
    assert(buffer->head + buffer_len(buffer) > buffer_size(buffer));
    assert(buffer_send(buffer, fds[1], 0, test_loop) == sizeof(data) + 1);
    assert(buffer_len(buffer) == 0);
    assert(read(fds[0], output, sizeof(output)) == sizeof(data) + 1);
    assert(output[0] == 0);
    assert(memcmp(output + 1, data, sizeof(data)) == 0);

    close(fds[0]);
    close(fds[1]);
    free_buffer(buffer);
}

static void test3(void) {
    struct Buffer *buffer;
    char input[] = "Test buffer resizing.";
    char output[sizeof(input)];
    int len, i;

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    len = buffer_push(buffer, input, sizeof(input));
    assert(len == sizeof(input));

    /* Test resizing to too small of a buffer size */
    len = buffer_resize(buffer, 8);
    assert(len == -1);


    buffer_resize(buffer, 32);
    assert(buffer_room(buffer) == 32 - sizeof(input));

    len = buffer_peek(buffer, output, sizeof(output));
    assert(len == sizeof(input));

    for (i = 0; i < len; i++)
        assert(input[i] == output[i]);

    free_buffer(buffer);
}

static void test4(void) {
    struct Buffer *buffer;
    char block[5000] = {0};
    int fds[2];

    buffer = new_buffer(16384, test_loop);
    assert(buffer != NULL);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

    while (buffer->tx_bytes < 65536) {
        assert(write(fds[1], block, sizeof(block)) == sizeof(block));
        assert(buffer_recv(buffer, fds[0], 0, test_loop) == sizeof(block));
        assert(buffer_send(buffer, fds[0], 0, test_loop) == sizeof(block));
        assert(read(fds[1], block, sizeof(block)) == sizeof(block));
    }
    assert(buffer->rx_bytes == buffer->tx_bytes);

    close(fds[0]);
    close(fds[1]);
    free_buffer(buffer);
}

static void test_buffer_coalesce(void) {
    struct Buffer *buffer;
    char input[] = "Test buffer resizing.";
    char output[sizeof(input)];
    int len;

    buffer = new_buffer(16384, test_loop);
    len = buffer_push(buffer, input, sizeof(input));
    assert(len == sizeof(input));

    len = buffer_pop(buffer, output, sizeof(output));
    assert(len == sizeof(output));
    assert(buffer_len(buffer) == 0);
    assert(buffer->head != 0);

    len = buffer_coalesce(buffer, NULL);
    assert(len == 0);

    free_buffer(buffer);
}

static void test_buffer_reserve_and_expand(void) {
    struct Buffer *buffer;
    char payload[8] = {0};
    char extra[32];
    size_t len;

    buffer = new_buffer(8, test_loop);
    assert(buffer != NULL);

    len = buffer_push(buffer, payload, sizeof(payload));
    assert(len == sizeof(payload));

    assert(buffer_reserve(buffer, sizeof(payload)) == 0);
    assert(buffer_room(buffer) >= sizeof(payload));

    for (size_t i = 0; i < sizeof(extra); i++)
        extra[i] = (char)i;

    len = buffer_push(buffer, extra, sizeof(extra));
    assert(len == sizeof(extra));
    assert(buffer_len(buffer) == sizeof(payload) + sizeof(extra));

    free_buffer(buffer);
}

static void test_buffer_reserve_overflow(void) {
    struct Buffer *buffer = new_buffer(1024, test_loop);
    assert(buffer != NULL);

    assert(buffer_reserve(buffer, SIZE_MAX) == -1);

    free_buffer(buffer);
}

static void test_buffer_maybe_shrink_idle(void) {
    struct Buffer *buffer = new_buffer(16, test_loop);
    char payload[128] = {0};

    assert(buffer != NULL);

    assert(buffer_push(buffer, payload, sizeof(payload)) == sizeof(payload));
    assert(buffer_size(buffer) >= sizeof(payload));

    assert(buffer_pop(buffer, NULL, sizeof(payload)) == sizeof(payload));
    assert(buffer_len(buffer) == 0);

    /* Not before it was idle for long enough */
    double now = buffer->last_recv;
    assert(buffer_maybe_shrink_idle(buffer, now + 1.0, 2.0) == 0);
    assert(buffer_size(buffer) >= sizeof(payload));

    /* Past the limit and not at it: on a clock that counts from the start
     * of the system a sum may round to less than what was added */
    assert(buffer_maybe_shrink_idle(buffer, now + 3.0, 2.0) == 0);
    assert(buffer_size(buffer) == 16);

    free_buffer(buffer);
}

static void test_buffer_prepend(void) {
    struct Buffer *buffer;
    char header[] = "PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\r\n";
    char request[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    char output[256];
    size_t len;

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    /* Push request data first (simulates client data arriving) */
    len = buffer_push(buffer, request, sizeof(request) - 1);
    assert(len == sizeof(request) - 1);

    /* Prepend header (simulates deferred PROXY header insertion) */
    len = buffer_prepend(buffer, header, sizeof(header) - 1);
    assert(len == sizeof(header) - 1);

    /* Verify total length */
    assert(buffer_len(buffer) == sizeof(header) - 1 + sizeof(request) - 1);

    /* Pop and verify header comes first, then request */
    len = buffer_pop(buffer, output, sizeof(header) - 1);
    assert(len == sizeof(header) - 1);
    assert(memcmp(output, header, sizeof(header) - 1) == 0);

    len = buffer_pop(buffer, output, sizeof(request) - 1);
    assert(len == sizeof(request) - 1);
    assert(memcmp(output, request, sizeof(request) - 1) == 0);

    assert(buffer_len(buffer) == 0);

    free_buffer(buffer);
}

static void test_buffer_prepend_empty(void) {
    struct Buffer *buffer;
    char data[] = "hello";
    char output[16];
    size_t len;

    buffer = new_buffer(64, test_loop);
    assert(buffer != NULL);

    /* Prepend to empty buffer */
    len = buffer_prepend(buffer, data, sizeof(data) - 1);
    assert(len == sizeof(data) - 1);
    assert(buffer_len(buffer) == sizeof(data) - 1);

    len = buffer_pop(buffer, output, sizeof(output));
    assert(len == sizeof(data) - 1);
    assert(memcmp(output, data, sizeof(data) - 1) == 0);

    free_buffer(buffer);
}

static void test_buffer_prepend_wrap(void) {
    struct Buffer *buffer;
    char data[] = "PREPEND";
    char tail[] = "TAIL";
    char output[256];
    size_t len;

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    /* Move head to 3 bytes from the start of the buffer */
    len = buffer_push(buffer, "xyz", 3);
    assert(len == 3);
    len = buffer_push(buffer, tail, sizeof(tail) - 1);
    assert(len == sizeof(tail) - 1);
    len = buffer_pop(buffer, NULL, 3);
    assert(len == 3);

    /* Prepend forces head to wrap backward */
    len = buffer_prepend(buffer, data, sizeof(data) - 1);
    assert(len == sizeof(data) - 1);
    assert(buffer->head == 252);

    /* Verify prepended data comes first */
    size_t total = buffer_len(buffer);
    assert(total == sizeof(data) - 1 + sizeof(tail) - 1);

    len = buffer_pop(buffer, output, sizeof(data) - 1);
    assert(len == sizeof(data) - 1);
    assert(memcmp(output, data, sizeof(data) - 1) == 0);

    len = buffer_pop(buffer, output, sizeof(tail) - 1);
    assert(len == sizeof(tail) - 1);
    assert(memcmp(output, tail, sizeof(tail) - 1) == 0);

    free_buffer(buffer);
}

/* buffer_wipe() zeroes the data held, wrapped or not, empties the
 * buffer and writes nothing else */
static void test_buffer_wipe(void) {
    struct Buffer *buffer;
    char filler[200];
    char data[100];

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    /* Consumed bytes are zeroed as they go; one is kept, so that the
     * head does not go back to the start */
    memset(filler, 'A', sizeof(filler));
    assert(buffer_push(buffer, filler, sizeof(filler)) == sizeof(filler));
    buffer_pop(buffer, NULL, sizeof(filler) - 1);
    for (size_t i = 0; i < sizeof(filler) - 1; i++)
        assert(buffer->buffer[i] == 0);
    assert(buffer->buffer[sizeof(filler) - 1] == 'A');

    /* 57 bytes at the end of the storage, 44 at its start */
    memset(data, 'B', sizeof(data));
    assert(buffer_push(buffer, data, sizeof(data)) == sizeof(data));
    assert(buffer->head + buffer->len > 256);

    buffer_wipe(buffer);
    assert(buffer_len(buffer) == 0);
    for (size_t i = 0; i < 256; i++)
        assert(buffer->buffer[i] == 0);

    /* Consumed across the end of the storage */
    assert(buffer_push(buffer, filler, sizeof(filler)) == sizeof(filler));
    buffer_pop(buffer, NULL, sizeof(filler) - 1);
    assert(buffer_push(buffer, data, sizeof(data)) == sizeof(data));
    buffer_pop(buffer, NULL, 100);
    assert(buffer->head < 56);
    for (size_t i = 0; i < 256; i++)
        assert(buffer->buffer[i] == (i == buffer->head ? 'B' : 0));
    buffer_pop(buffer, NULL, 0);

    /* Contiguous data */
    assert(buffer_push(buffer, data, 10) == 10);
    buffer_wipe(buffer);
    assert(buffer_len(buffer) == 0);
    for (size_t i = 0; i < 10; i++)
        assert(buffer->buffer[i] == 0);

    free_buffer(buffer);
}

/* Wrapped data pulled to the start of the storage leaves no copy of
 * itself behind */
static void test_buffer_coalesce_stale(void) {
    struct Buffer *buffer;
    char filler[200];
    char data[100];
    const void *contiguous;

    buffer = new_buffer(256, test_loop);
    assert(buffer != NULL);

    memset(filler, 'A', sizeof(filler));
    assert(buffer_push(buffer, filler, sizeof(filler)) == sizeof(filler));
    buffer_pop(buffer, NULL, sizeof(filler) - 1);

    /* 57 bytes at the end of the storage, 44 at its start */
    memset(data, 'B', sizeof(data));
    assert(buffer_push(buffer, data, sizeof(data)) == sizeof(data));
    assert(buffer->head + buffer->len > 256);

    assert(buffer_coalesce(buffer, &contiguous) == 101);
    assert(contiguous == buffer->buffer);
    assert(buffer->buffer[0] == 'A');
    for (size_t i = 1; i < 101; i++)
        assert(buffer->buffer[i] == 'B');
    for (size_t i = 101; i < 256; i++)
        assert(buffer->buffer[i] == 0);

    free_buffer(buffer);
}

int main(void) {
    test_loop = loop_new();
    assert(test_loop != NULL);

    test1();

    test2();

    test_buffer_wrapped();

    test3();

    test4();

    test_buffer_coalesce();

    test_buffer_reserve_and_expand();

    test_buffer_reserve_overflow();

    test_buffer_maybe_shrink_idle();

    test_buffer_prepend();

    test_buffer_prepend_empty();

    test_buffer_prepend_wrap();

    test_buffer_wipe();
    test_buffer_coalesce_stale();

    loop_free(test_loop);
}
