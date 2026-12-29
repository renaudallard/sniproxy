#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include "ipc_crypto.h"

static int
ensure_crypto_init(void) {
    static int initialized = 0;
    if (!initialized) {
        if (ipc_crypto_system_init() < 0)
            return 0;
        initialized = 1;
    }
    return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL || size == 0)
        return 0;

    if (size > 65536)
        size = 65536;

    if (!ensure_crypto_init())
        return 0;

    struct ipc_crypto_state sender;
    struct ipc_crypto_state receiver;

    if (ipc_crypto_channel_init(&sender, 0x4d534731u /* MSG1 */,
                IPC_CRYPTO_ROLE_PARENT) < 0)
        return 0;
    if (ipc_crypto_channel_init(&receiver, 0x4d534731u,
                IPC_CRYPTO_ROLE_CHILD) < 0) {
        ipc_crypto_state_clear(&sender);
        return 0;
    }

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        ipc_crypto_state_clear(&sender);
        ipc_crypto_state_clear(&receiver);
        return 0;
    }

    const size_t max_payload = 4096;
    uint8_t frame[IPC_CRYPTO_OVERHEAD + 4096];
    uint8_t plaintext[4096];
    size_t plaintext_len = 0;
    int received_fd = -1;

    /* The first byte tells what follows: a message for the sender, or a
     * frame as a hostile peer could write it, broken in any way */
    int raw = data[0] & 1;
    data++;
    size--;

    if (raw) {
        uint32_t net_len = htonl((uint32_t)size);

        if (write(sv[0], &net_len, sizeof(net_len)) !=
                (ssize_t)sizeof(net_len) ||
                write(sv[0], data, size) != (ssize_t)size)
            abort();
        /* The peer is gone after it, so that a short frame ends */
        shutdown(sv[0], SHUT_WR);
    } else if (ipc_crypto_send_msg(&sender, sv[0], data,
                size < max_payload ? size : max_payload,
                frame, sizeof(frame), -1) < 0) {
        goto out;
    }

    int received = ipc_crypto_recv_msg(&receiver, sv[1], frame,
            sizeof(frame), plaintext, max_payload, &plaintext_len,
            &received_fd);
    /* Without the key nobody makes a frame that opens */
    if (raw && received > 0)
        abort();
    if (received_fd >= 0)
        close(received_fd);

out:
    close(sv[0]);
    close(sv[1]);
    ipc_crypto_state_clear(&sender);
    ipc_crypto_state_clear(&receiver);

    return 0;
}
