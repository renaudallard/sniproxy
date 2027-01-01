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

#ifndef IPC_CRYPTO_H
#define IPC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <openssl/evp.h>

enum ipc_crypto_role {
    IPC_CRYPTO_ROLE_PARENT = 0,
    IPC_CRYPTO_ROLE_CHILD = 1,
};

#define IPC_CRYPTO_NONCE_LEN 12
#define IPC_CRYPTO_TAG_LEN 16
/* Header: magic(4) + length(4) + generation(4) + nonce(12) = 24 bytes */
#define IPC_CRYPTO_HEADER_LEN (sizeof(uint32_t) * 3 + IPC_CRYPTO_NONCE_LEN)
#define IPC_CRYPTO_OVERHEAD (IPC_CRYPTO_HEADER_LEN + IPC_CRYPTO_TAG_LEN)
#define IPC_CRYPTO_MAGIC 0x49504332u /* 'IPC2' - protocol v2 with explicit generation */

struct ipc_crypto_state {
    uint32_t channel_id;
    uint8_t base_key[32];
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint64_t send_counter;
    uint64_t recv_counter;
    uint32_t send_generation;
    uint32_t recv_generation;
    time_t send_key_timestamp;   /* Time when send_key was last derived */
    double recv_deadline;        /* When ipc_crypto_recv_msg() gives up, on
                                  * monotonic_now(), or 0 for never */
    enum ipc_crypto_role role;
    EVP_CIPHER_CTX *seal_ctx;    /* Cached context for seal operations */
    EVP_CIPHER_CTX *open_ctx;    /* Cached context for open operations */
};

int ipc_crypto_system_init(void);
void ipc_crypto_forget_master(void);
/* Generate a fresh per-instance salt for a channel. The parent must call this
 * before forking the child (so both inherit the salt and derive matching
 * keys); calling it again on restart yields new keys, preventing (key, nonce)
 * reuse across child restarts. */
int ipc_crypto_prepare_channel(uint32_t channel_id);
int ipc_crypto_channel_init(struct ipc_crypto_state *state, uint32_t channel_id,
        enum ipc_crypto_role role);
int ipc_crypto_channel_set_role(struct ipc_crypto_state *state,
        enum ipc_crypto_role role);
/* The caller brings the memory for the result, so that no message is lost for
 * want of it; only a rekey allocates. A frame takes IPC_CRYPTO_OVERHEAD bytes
 * more than its plaintext. */
int ipc_crypto_seal(struct ipc_crypto_state *state, const uint8_t *plaintext,
        size_t plaintext_len, uint8_t *frame, size_t frame_size,
        size_t *frame_len);
int ipc_crypto_open(struct ipc_crypto_state *state, const uint8_t *frame,
        size_t frame_len, uint8_t *plaintext, size_t plaintext_size,
        size_t *plaintext_len);
/* Messages over a stream socket. frame is room for the encrypted message. */
int ipc_crypto_send_msg(struct ipc_crypto_state *state, int sockfd,
        const void *payload, size_t payload_len, uint8_t *frame,
        size_t frame_size, int fd_to_send);
/* The same for a request to a helper or its answer, which must not get lost:
 * while there is no memory for it, try again for a tenth of a second. */
int ipc_crypto_send_retry(struct ipc_crypto_state *state, int sockfd,
        const void *payload, size_t payload_len, uint8_t *frame,
        size_t frame_size, int fd_to_send);
/* Whether a send that failed with this errno sent nothing, for want of room or
 * of kernel memory: the channel goes on, and a later one may succeed. */
int ipc_crypto_send_may_retry(int error);
/* Returns 1 for a message, 0 when the peer is gone and -1 on failure. Only
 * with errno EBADMSG, the message was refused, or EMFILE, there was no
 * descriptor left for the one it came with, was the message read to its end.
 * After anything else the next read may start within a message, and the
 * channel must not be used any more. That includes EAGAIN, a message that was
 * not there in full by the deadline. */
int ipc_crypto_recv_msg(struct ipc_crypto_state *state, int sockfd,
        uint8_t *frame, size_t frame_size, uint8_t *plaintext,
        size_t plaintext_size, size_t *plaintext_len, int *received_fd);
void ipc_crypto_state_clear(struct ipc_crypto_state *state);

#endif /* IPC_CRYPTO_H */
