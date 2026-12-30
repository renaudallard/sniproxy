/*
 * Test for IPC crypto automatic rekeying functionality
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef NDEBUG
#include <assert.h>
#include "../src/ipc_crypto.h"

/* Test that rekey happens at threshold and keys change */
static void test_rekey_at_threshold(void) {
    struct ipc_crypto_state parent_state;
    struct ipc_crypto_state child_state;

    printf("Test: Rekey at threshold...\n");

    assert(ipc_crypto_system_init() == 0);
    assert(ipc_crypto_channel_init(&parent_state, 0x54455354, IPC_CRYPTO_ROLE_PARENT) == 0);
    assert(ipc_crypto_channel_init(&child_state, 0x54455354, IPC_CRYPTO_ROLE_CHILD) == 0);

    /* Save original keys */
    uint8_t orig_parent_send[32];
    memcpy(orig_parent_send, parent_state.send_key, 32);

    /* Manually set counter at threshold (will trigger rekey on next seal) */
    parent_state.send_counter = ((uint64_t)1 << 63);
    assert(parent_state.send_generation == 0);
    assert(parent_state.recv_generation == 0);

    /* Send a message - should trigger rekey */
    const uint8_t test_msg[] = "test message";
    uint8_t frame[1024];
    size_t frame_len = 0;

    assert(ipc_crypto_seal(&parent_state, test_msg, sizeof(test_msg), frame, sizeof(frame), &frame_len) == 0);

    /* Check that send rekey happened */
    assert(parent_state.send_generation == 1);
    assert(parent_state.recv_generation == 0); /* Recv side unchanged */
    assert(parent_state.send_counter == 1); /* Reset to 0, then incremented for message */

    /* Check that send key changed */
    assert(memcmp(orig_parent_send, parent_state.send_key, 32) != 0);

    /* Child should be able to receive - generation is explicit in protocol,
     * so child will automatically rekey to match sender's generation */
    uint8_t plaintext[1024];
    size_t plaintext_len = 0;

    assert(ipc_crypto_open(&child_state, frame, frame_len,
                plaintext, sizeof(plaintext), &plaintext_len) == 0);
    assert(plaintext_len == sizeof(test_msg));
    assert(memcmp(plaintext, test_msg, sizeof(test_msg)) == 0);
    assert(child_state.recv_generation == 1); /* Recv side auto-rekeyed based on protocol generation */
    assert(child_state.recv_counter == 1); /* Counter was reset and updated to message counter */
    assert(child_state.send_generation == 0); /* Send side unchanged */

    ipc_crypto_state_clear(&parent_state);
    ipc_crypto_state_clear(&child_state);

    printf("  PASSED\n");
}

/* Test that generation overflow is handled */
static void test_generation_overflow_protection(void) {
    struct ipc_crypto_state state;

    printf("Test: Generation overflow protection...\n");

    assert(ipc_crypto_system_init() == 0);
    assert(ipc_crypto_channel_init(&state, 0x54455354, IPC_CRYPTO_ROLE_PARENT) == 0);

    /* Set send generation to max */
    state.send_generation = UINT32_MAX;
    state.send_counter = ((uint64_t)1 << 63);

    /* Try to seal - should fail due to generation overflow */
    const uint8_t test_msg[] = "test";
    uint8_t frame[1024];
    size_t frame_len = 0;

    int result = ipc_crypto_seal(&state, test_msg, sizeof(test_msg), frame, sizeof(frame), &frame_len);
    assert(result < 0); /* Should fail */

    ipc_crypto_state_clear(&state);

    printf("  PASSED\n");
}

/* Test normal operation without rekey */
static void test_normal_operation(void) {
    struct ipc_crypto_state parent_state;
    struct ipc_crypto_state child_state;

    printf("Test: Normal operation without rekey...\n");

    assert(ipc_crypto_system_init() == 0);
    assert(ipc_crypto_channel_init(&parent_state, 0x54455354, IPC_CRYPTO_ROLE_PARENT) == 0);
    assert(ipc_crypto_channel_init(&child_state, 0x54455354, IPC_CRYPTO_ROLE_CHILD) == 0);

    /* Send multiple messages - should not trigger rekey */
    for (int i = 0; i < 100; i++) {
        const uint8_t test_msg[] = "test message";
        uint8_t frame[1024];
        size_t frame_len = 0;

        assert(ipc_crypto_seal(&parent_state, test_msg, sizeof(test_msg), frame, sizeof(frame), &frame_len) == 0);

        uint8_t plaintext[1024];
        size_t plaintext_len = 0;

        assert(ipc_crypto_open(&child_state, frame, frame_len,
                    plaintext, sizeof(plaintext), &plaintext_len) == 0);
        assert(plaintext_len == sizeof(test_msg));
        assert(memcmp(plaintext, test_msg, sizeof(test_msg)) == 0);
    }

    /* Should not have rekeyed */
    assert(parent_state.send_generation == 0);
    assert(parent_state.recv_generation == 0);
    assert(child_state.send_generation == 0);
    assert(child_state.recv_generation == 0);
    assert(parent_state.send_counter == 100);
    assert(child_state.recv_counter == 100);

    ipc_crypto_state_clear(&parent_state);
    ipc_crypto_state_clear(&child_state);

    printf("  PASSED\n");
}

/* The cipher contexts are set up once and only keyed for each message:
 * a frame refused for its tag must not keep the next ones from opening,
 * and messages of different lengths must come out intact */
static void test_context_reuse(void) {
    struct ipc_crypto_state parent_state;
    struct ipc_crypto_state child_state;

    printf("Test: Context reuse across messages...\n");

    assert(ipc_crypto_system_init() == 0);
    assert(ipc_crypto_channel_init(&parent_state, 0x54455354, IPC_CRYPTO_ROLE_PARENT) == 0);
    assert(ipc_crypto_channel_init(&child_state, 0x54455354, IPC_CRYPTO_ROLE_CHILD) == 0);

    uint8_t msg[300];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = (uint8_t)(i * 7);

    for (size_t round = 0; round < 50; round++) {
        size_t len = 1 + (round * 37) % sizeof(msg);
        uint8_t frame[1024];
        size_t frame_len = 0;
        uint8_t plaintext[1024];
        size_t plaintext_len = 0;

        assert(ipc_crypto_seal(&parent_state, msg, len, frame, sizeof(frame), &frame_len) == 0);

        if (round % 5 == 2) {
            /* A forged copy first: refused, and the genuine one opens */
            uint8_t *forged = malloc(frame_len);
            assert(forged != NULL);
            memcpy(forged, frame, frame_len);
            forged[frame_len - 1] ^= 0x01;
            assert(ipc_crypto_open(&child_state, forged, frame_len,
                        plaintext, sizeof(plaintext), &plaintext_len) < 0);
            free(forged);
        }

        assert(ipc_crypto_open(&child_state, frame, frame_len,
                    plaintext, sizeof(plaintext), &plaintext_len) == 0);
        assert(plaintext_len == len);
        assert(memcmp(plaintext, msg, len) == 0);

        /* And the other way */
        assert(ipc_crypto_seal(&child_state, msg, len, frame, sizeof(frame), &frame_len) == 0);
        assert(ipc_crypto_open(&parent_state, frame, frame_len,
                    plaintext, sizeof(plaintext), &plaintext_len) == 0);
        assert(plaintext_len == len && memcmp(plaintext, msg, len) == 0);
    }

    ipc_crypto_state_clear(&parent_state);
    ipc_crypto_state_clear(&child_state);

    printf("  PASSED\n");
}

/* What does not fit is refused, and the message still opens after it */
static void test_room(void) {
    struct ipc_crypto_state parent_state;
    struct ipc_crypto_state child_state;
    const uint8_t msg[] = "room";
    uint8_t frame[IPC_CRYPTO_OVERHEAD + sizeof(msg)];
    uint8_t plaintext[sizeof(msg)];
    size_t frame_len = 0, plaintext_len = 0;

    printf("Test: Room for frame and plaintext...\n");

    assert(ipc_crypto_system_init() == 0);
    assert(ipc_crypto_channel_init(&parent_state, 0x54455354, IPC_CRYPTO_ROLE_PARENT) == 0);
    assert(ipc_crypto_channel_init(&child_state, 0x54455354, IPC_CRYPTO_ROLE_CHILD) == 0);

    assert(ipc_crypto_seal(&parent_state, msg, sizeof(msg), frame, 0, &frame_len) < 0);
    assert(ipc_crypto_seal(&parent_state, msg, sizeof(msg), frame,
                sizeof(frame) - 1, &frame_len) < 0);
    assert(ipc_crypto_seal(&parent_state, msg, sizeof(msg), frame,
                sizeof(frame), &frame_len) == 0);
    assert(frame_len == sizeof(frame));

    assert(ipc_crypto_open(&child_state, frame, frame_len, plaintext,
                sizeof(plaintext) - 1, &plaintext_len) < 0);
    assert(ipc_crypto_open(&child_state, frame, frame_len, plaintext,
                sizeof(plaintext), &plaintext_len) == 0);
    assert(plaintext_len == sizeof(msg));
    assert(memcmp(plaintext, msg, sizeof(msg)) == 0);

    ipc_crypto_state_clear(&parent_state);
    ipc_crypto_state_clear(&child_state);

    printf("  PASSED\n");
}

/* A receiver follows a sender up to two generations ahead, no further */
static void test_generation_gap(void) {
    printf("Test: Generation gap...\n");

    assert(ipc_crypto_system_init() == 0);
    for (unsigned int gap = 1; gap <= 3; gap++) {
        struct ipc_crypto_state parent_state;
        struct ipc_crypto_state child_state;
        const uint8_t msg[] = "gap";
        uint8_t frame[1024], plaintext[1024];
        size_t frame_len = 0, plaintext_len = 0;

        assert(ipc_crypto_channel_init(&parent_state, 0x54455354, IPC_CRYPTO_ROLE_PARENT) == 0);
        assert(ipc_crypto_channel_init(&child_state, 0x54455354, IPC_CRYPTO_ROLE_CHILD) == 0);
        for (unsigned int i = 0; i < gap; i++) {
            parent_state.send_counter = ((uint64_t)1 << 63);
            assert(ipc_crypto_seal(&parent_state, msg, sizeof(msg), frame, sizeof(frame), &frame_len) == 0);
        }
        assert(parent_state.send_generation == gap);
        int result = ipc_crypto_open(&child_state, frame, frame_len,
                plaintext, sizeof(plaintext), &plaintext_len);
        assert(gap <= 2 ? result == 0 : result < 0);
        ipc_crypto_state_clear(&parent_state);
        ipc_crypto_state_clear(&child_state);
    }
    printf("  PASSED\n");
}

int main(void) {
    printf("IPC Crypto Rekey Tests\n");
    printf("======================\n\n");

    test_room();
    test_generation_gap();
    test_normal_operation();
    test_rekey_at_threshold();
    test_generation_overflow_protection();
    test_context_reuse();

    printf("\nAll tests PASSED!\n");
    return 0;
}
