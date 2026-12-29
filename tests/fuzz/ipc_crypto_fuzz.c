#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ipc_crypto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct ipc_crypto_state state;
    size_t plaintext_len = 0;

    /* Limit size to avoid excessive memory usage */
    if (size == 0 || size > 65536)
        return 0;

    /* Initialize crypto system once */
    static int initialized = 0;
    if (!initialized) {
        if (ipc_crypto_system_init() < 0)
            return 0;
        initialized = 1;
    }

    /* Initialize a crypto state */
    if (ipc_crypto_channel_init(&state, 0x54455354u /* 'TEST' */,
                                IPC_CRYPTO_ROLE_PARENT) < 0)
        return 0;

    /* Test 1: Try to decrypt arbitrary data as if it were an encrypted frame */
    size_t max_payload = 4096;
    uint8_t *plaintext = malloc(max_payload);
    if (plaintext != NULL)
        ipc_crypto_open(&state, data, size, plaintext, max_payload,
                &plaintext_len);
    free(plaintext);

    /* Test 2: Encrypt the fuzzer input and then decrypt it (round-trip).
     * Use a child state for decryption since parent and child have
     * matching send/recv keys (parent sends with P2C, child receives
     * with P2C). */
    struct ipc_crypto_state child_state;
    if (ipc_crypto_channel_init(&child_state, 0x54455354u /* 'TEST' */,
                                IPC_CRYPTO_ROLE_CHILD) == 0) {
        /* Buffers without a byte to spare, for ASan to find an overrun */
        size_t frame_size = IPC_CRYPTO_OVERHEAD + size;
        uint8_t *frame = malloc(frame_size);
        size_t frame_len = 0;
        plaintext = malloc(size);

        if (frame != NULL && plaintext != NULL &&
                ipc_crypto_seal(&state, data, size, frame, frame_size,
                    &frame_len) == 0) {
            if (ipc_crypto_open(&child_state, frame, frame_len, plaintext,
                        size, &plaintext_len) == 0) {
                /* Verify round-trip integrity */
                if (plaintext_len == size &&
                    memcmp(plaintext, data, size) != 0) {
                    abort();
                }
            }
        }
        free(plaintext);
        free(frame);
        ipc_crypto_state_clear(&child_state);
    }

    /* Clean up */
    ipc_crypto_state_clear(&state);
    return 0;
}
