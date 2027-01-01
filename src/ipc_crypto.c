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

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/crypto.h>
#include "ipc_crypto.h"
#include "logger.h"
#include "util.h"

/* Ancillary data for one descriptor, aligned for the struct cmsghdr that
 * CMSG_FIRSTHDR() returns a pointer to */
union ipc_fd_control {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
};

/* The halves are in network byte order, but not swapped with each other:
 * both ends of a channel are the same program. */
static uint64_t host_to_be64(uint64_t host) {
    uint32_t high = (uint32_t)(host >> 32);
    uint32_t low = (uint32_t)(host & 0xffffffffu);
    uint64_t converted = ((uint64_t)htonl(high) << 32) | htonl(low);
    return converted;
}

/* What a frame starts with. All but the nonce is authenticated as it is. */
struct __attribute__((__packed__)) ipc_frame_header {
    uint32_t magic;
    uint32_t length;
    uint32_t generation;
    uint8_t nonce[IPC_CRYPTO_NONCE_LEN];
};
#define IPC_FRAME_AAD_LEN offsetof(struct ipc_frame_header, nonce)

/* Rekey threshold: trigger rekey at 2^63 to stay well below counter max.
 * This provides 9.2 quintillion messages before rekey, which should be
 * sufficient for any realistic IPC workload while preventing counter
 * exhaustion and nonce reuse. */
#define IPC_CRYPTO_REKEY_THRESHOLD ((uint64_t)1 << 63)

/* Time-based rekey interval: rotate keys every week (7 days).
 * This provides defense-in-depth by limiting key lifetime even if
 * the counter threshold is never reached. */
#define IPC_CRYPTO_REKEY_INTERVAL (7 * 24 * 60 * 60)  /* 7 days in seconds */

/* How far ahead of the receiver's generation a frame may claim to be.
 * The receiver derives one key per generation it skips before the tag
 * check tells a forged frame from a genuine one, and a compromised peer
 * can send such frames without any key, so each one costs the receiver
 * that many derivations. The sockets keep order, and a sender moves on
 * one generation at a time, so a gap of more than one only arises when
 * no frame of a whole generation reached the receiver, as when every log
 * line of one was dropped on a full socket. */
#define IPC_CRYPTO_MAX_GENERATION_GAP 2

/* The main process waits meanwhile, and so do all clients */
#define IPC_CRYPTO_RETRY_TRIES 10
#define IPC_CRYPTO_RETRY_PAUSE_MS 10

/* HKDF-SHA256 key derivation function.
 * This replaces raw SHA256 hashing with proper HKDF as per RFC 5869.
 * salt: optional salt value (can be NULL)
 * salt_len: length of salt (0 if salt is NULL)
 * ikm: input key material
 * ikm_len: length of input key material
 * info: optional context/application specific info (can be NULL)
 * info_len: length of info (0 if info is NULL)
 * out: output buffer (must be 32 bytes for SHA256)
 */
static int
hkdf_sha256(const uint8_t *salt, size_t salt_len,
        const uint8_t *ikm, size_t ikm_len,
        const uint8_t *info, size_t info_len,
        uint8_t out[32]) {
    if (ikm == NULL || ikm_len == 0 || out == NULL)
        return -1;
    if (ikm_len > INT_MAX || salt_len > INT_MAX || info_len > INT_MAX)
        return -1;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    /* OpenSSL 3.0+ uses EVP_KDF */
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (kdf == NULL)
        return -1;

    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (kctx == NULL)
        return -1;

    OSSL_PARAM params[5];
    int p = 0;
    char digest_name[] = "SHA256";
    params[p++] = OSSL_PARAM_construct_utf8_string("digest", digest_name, 0);
    params[p++] = OSSL_PARAM_construct_octet_string("key", (void *)ikm, ikm_len);
    if (salt != NULL && salt_len > 0)
        params[p++] = OSSL_PARAM_construct_octet_string("salt", (void *)salt, salt_len);
    if (info != NULL && info_len > 0)
        params[p++] = OSSL_PARAM_construct_octet_string("info", (void *)info, info_len);
    params[p] = OSSL_PARAM_construct_end();

    int ok = EVP_KDF_derive(kctx, out, 32, params) == 1 ? 0 : -1;
    EVP_KDF_CTX_free(kctx);
    return ok;
#else
    /* OpenSSL 1.1.0+ uses EVP_PKEY_derive with HKDF */
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (pctx == NULL)
        return -1;

    int ok = 0;
    do {
        if (EVP_PKEY_derive_init(pctx) != 1)
            break;
        if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) != 1)
            break;
        if (EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, (int)ikm_len) != 1)
            break;
        if (salt != NULL && salt_len > 0) {
            if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, (int)salt_len) != 1)
                break;
        }
        if (info != NULL && info_len > 0) {
            if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) != 1)
                break;
        }
        size_t outlen = 32;
        if (EVP_PKEY_derive(pctx, out, &outlen) != 1 || outlen != 32)
            break;
        ok = 1;
    } while (0);

    EVP_PKEY_CTX_free(pctx);
    return ok ? 0 : -1;
#endif
}

static uint8_t ipc_crypto_master_key[32];
static int ipc_crypto_master_initialized = 0;

/* A peer sending refused messages in a loop, as a compromised helper could,
 * must not fill the log: at most one refusal a second is reported, after
 * the count of those left out since the last one. */
static int
ipc_crypto_report_refusal(void) {
    static struct timespec last;
    static unsigned long left_out;
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    if (last.tv_sec != 0 && now.tv_sec - last.tv_sec < 1) {
        left_out++;
        return 0;
    }
    if (left_out > 0)
        warn("IPC: %lu more refused messages were not logged", left_out);
    left_out = 0;
    last = now;
    return 1;
}

/* The four letters a channel is numbered with, BNDR, LOGR or RSVR */
static const char *
channel_name(const struct ipc_crypto_state *state, char name[5]) {
    for (int i = 0; i < 4; i++)
        name[i] = (char)(state->channel_id >> (24 - 8 * i) & 0x7f);
    name[4] = '\0';

    return name;
}

static void
ipc_crypto_mask_failure(size_t payload_len) {
    const size_t MIN_PAD = 32;
    const size_t MAX_PAD = 4096;
    size_t work = payload_len;

    if (work < MIN_PAD)
        work = MIN_PAD;
    if (work > MAX_PAD)
        work = MAX_PAD;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return;

    uint8_t *scratch = calloc(1, work);
    if (scratch == NULL) {
        EVP_CIPHER_CTX_free(ctx);
        return;
    }

    uint8_t zero_key[32] = {0};
    uint8_t zero_nonce[IPC_CRYPTO_NONCE_LEN] = {0};
    uint8_t zero_tag[IPC_CRYPTO_TAG_LEN] = {0};
    uint8_t aad[sizeof(uint32_t) * 2] = {0};
    int len;

    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                IPC_CRYPTO_NONCE_LEN, NULL) == 1 &&
            EVP_DecryptInit_ex(ctx, NULL, NULL, zero_key, zero_nonce) == 1 &&
            EVP_DecryptUpdate(ctx, NULL, &len, aad, sizeof(aad)) == 1) {
        size_t remaining = work;
        while (remaining > 0) {
            size_t chunk = remaining > (size_t)INT_MAX ? (size_t)INT_MAX : remaining;
            if (EVP_DecryptUpdate(ctx, scratch, &len, scratch, (int)chunk) != 1)
                break;
            remaining -= chunk;
        }
        (void)EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                IPC_CRYPTO_TAG_LEN, zero_tag);
        (void)EVP_DecryptFinal_ex(ctx, scratch, &len);
    }

    OPENSSL_cleanse(scratch, work);
    free(scratch);
    EVP_CIPHER_CTX_free(ctx);
}

static void
ipc_crypto_master_cleanup(void) {
    secure_memzero(ipc_crypto_master_key, sizeof(ipc_crypto_master_key));
    ipc_crypto_master_initialized = 0;
}

static int
derive_key(const uint8_t *base, size_t base_len,
        const char *label, uint8_t out[32]) {
    size_t label_len = 0;
    if (label != NULL) {
        label_len = strlen(label);
        if (label_len > 1024)
            return -1;
    }
    /* Use HKDF with base key as IKM and label as info for domain separation */
    return hkdf_sha256(NULL, 0, base, base_len,
            (const uint8_t *)label, label_len, out);
}

/* OpenSSL in FIPS mode refuses it: better found here than with the first
 * helper, in the middle of the start */
static int
ipc_crypto_cipher_available(void) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int available = ctx != NULL && EVP_EncryptInit_ex(ctx,
            EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1;

    EVP_CIPHER_CTX_free(ctx);
    return available;
}

int
ipc_crypto_system_init(void) {
    /* Forgotten in a helper, which is not to make a key of its own */
    if (ipc_crypto_master_initialized)
        return ipc_crypto_master_initialized > 0 ? 0 : -1;

    if (!ipc_crypto_cipher_available() ||
            RAND_bytes(ipc_crypto_master_key,
                sizeof(ipc_crypto_master_key)) != 1)
        return -1;

    (void)atexit(ipc_crypto_master_cleanup);
    ipc_crypto_master_initialized = 1;
    return 0;
}

#define IPC_CRYPTO_SALT_LEN 16
#define IPC_CRYPTO_MAX_CHANNELS 4

/* Per-channel instance salt. The parent generates a fresh salt with
 * ipc_crypto_prepare_channel() before forking a child, so the parent and the
 * inheriting child derive matching keys while every (re)start uses a new salt.
 * Without it a restarted channel would reset its counter to 0 under the same
 * derived key and reuse the previous instance's (key, nonce) keystream. */
static struct {
    uint32_t channel_id;
    uint8_t salt[IPC_CRYPTO_SALT_LEN];
    int valid;
} ipc_crypto_channel_salts[IPC_CRYPTO_MAX_CHANNELS];

/* For a helper process, once the keys of its own channel are derived: it has
 * no use for the key every channel is derived from, nor for the salts, with
 * which it could work out the keys of the other helpers' channels. No
 * channel can be set up in this process afterwards. */
void
ipc_crypto_forget_master(void) {
    secure_memzero(ipc_crypto_master_key, sizeof(ipc_crypto_master_key));
    secure_memzero(ipc_crypto_channel_salts, sizeof(ipc_crypto_channel_salts));
    ipc_crypto_master_initialized = -1;
}

static const uint8_t *
ipc_crypto_channel_salt(uint32_t channel_id) {
    for (size_t i = 0; i < IPC_CRYPTO_MAX_CHANNELS; i++)
        if (ipc_crypto_channel_salts[i].valid &&
                ipc_crypto_channel_salts[i].channel_id == channel_id)
            return ipc_crypto_channel_salts[i].salt;
    return NULL;
}

int
ipc_crypto_prepare_channel(uint32_t channel_id) {
    int slot = -1;
    for (size_t i = 0; i < IPC_CRYPTO_MAX_CHANNELS; i++) {
        if (ipc_crypto_channel_salts[i].valid &&
                ipc_crypto_channel_salts[i].channel_id == channel_id) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0)
        for (size_t i = 0; i < IPC_CRYPTO_MAX_CHANNELS; i++)
            if (!ipc_crypto_channel_salts[i].valid) {
                slot = (int)i;
                break;
            }
    if (slot < 0)
        return -1;

    if (RAND_bytes(ipc_crypto_channel_salts[slot].salt,
                IPC_CRYPTO_SALT_LEN) != 1)
        return -1;

    ipc_crypto_channel_salts[slot].channel_id = channel_id;
    ipc_crypto_channel_salts[slot].valid = 1;
    return 0;
}

static int
derive_base_key(uint32_t channel_id, uint8_t out[32]) {
    if (ipc_crypto_system_init() < 0)
        return -1;

    uint8_t channel_be[4];
    uint32_t value = htonl(channel_id);
    memcpy(channel_be, &value, sizeof(channel_be));

    /* Fold the per-instance salt (if one was prepared for this channel) into
     * the HKDF info so each (re)started channel derives unique keys. When no
     * salt is prepared (e.g. unit tests) both endpoints fall back to the same
     * saltless derivation and still agree. */
    const uint8_t *salt = ipc_crypto_channel_salt(channel_id);

    /* Use HKDF with master key as IKM, channel ID as salt for domain
     * separation, and the per-instance salt as info. */
    return hkdf_sha256(channel_be, sizeof(channel_be),
            ipc_crypto_master_key, sizeof(ipc_crypto_master_key),
            salt, salt != NULL ? IPC_CRYPTO_SALT_LEN : 0, out);
}

static int
derive_rekey_key(const uint8_t *base_key, uint32_t generation,
        const char *label, uint8_t out[32]) {
    /* Construct info parameter: "REKEY" || generation || label */
    uint32_t gen_be = htonl(generation);
    size_t label_len = label != NULL ? strlen(label) : 0;
    if (label_len > 1024)
        return -1;
    size_t info_len = 5 + sizeof(gen_be) + label_len;
    uint8_t *info = malloc(info_len);
    if (info == NULL)
        return -1;

    memcpy(info, "REKEY", 5);
    memcpy(info + 5, &gen_be, sizeof(gen_be));
    if (label_len > 0)
        memcpy(info + 5 + sizeof(gen_be), label, label_len);

    /* Use HKDF with base key as IKM and combined info for domain separation */
    int ret = hkdf_sha256(NULL, 0, base_key, 32, info, info_len, out);
    secure_memzero(info, info_len);
    free(info);
    return ret;
}

/* The labels of the two directions, for the one role sends with, which is
 * the one the other receives with */
static const char *
send_label(enum ipc_crypto_role role) {
    return role == IPC_CRYPTO_ROLE_PARENT ? "P2C" : "C2P";
}

static const char *
recv_label(enum ipc_crypto_role role) {
    return role == IPC_CRYPTO_ROLE_PARENT ? "C2P" : "P2C";
}

int
ipc_crypto_channel_set_role(struct ipc_crypto_state *state,
        enum ipc_crypto_role role) {
    if (state == NULL)
        return -1;

    if (derive_key(state->base_key, sizeof(state->base_key),
                send_label(role), state->send_key) < 0)
        return -1;
    if (derive_key(state->base_key, sizeof(state->base_key),
                recv_label(role), state->recv_key) < 0)
        return -1;

    state->role = role;
    state->send_counter = 0;
    state->recv_counter = 0;
    state->send_generation = 0;
    state->recv_generation = 0;
    state->send_key_timestamp = time(NULL);

    return 0;
}

static int
ipc_crypto_rekey_send(struct ipc_crypto_state *state) {
    if (state == NULL)
        return -1;

    /* Check for generation overflow (extremely unlikely but handle safely).
     * This would require ~4 billion rekeys to trigger. Each rekey happens
     * after 2^63 messages or 7 days, making this practically impossible. */
    if (state->send_generation == UINT32_MAX)
        return -1;

    uint32_t new_generation = state->send_generation + 1;

    /* Derive new send key from base_key with rekey generation */
    if (derive_rekey_key(state->base_key, new_generation,
                send_label(state->role), state->send_key) < 0)
        return -1;

    /* Commit generation only after successful key derivation */
    state->send_generation = new_generation;

    /* Reset send counter and update timestamp for new key generation */
    state->send_counter = 0;
    state->send_key_timestamp = time(NULL);

    return 0;
}

static int
ipc_crypto_rekey_recv(struct ipc_crypto_state *state) {
    if (state == NULL)
        return -1;

    /* Check for generation overflow (extremely unlikely but handle safely) */
    if (state->recv_generation == UINT32_MAX)
        return -1;

    uint32_t new_generation = state->recv_generation + 1;

    /* Derive new recv key from base_key with rekey generation */
    if (derive_rekey_key(state->base_key, new_generation,
                recv_label(state->role), state->recv_key) < 0)
        return -1;

    /* Commit generation only after successful key derivation */
    state->recv_generation = new_generation;

    /* Reset recv counter for new key generation */
    state->recv_counter = 0;

    return 0;
}

int
ipc_crypto_channel_init(struct ipc_crypto_state *state, uint32_t channel_id,
        enum ipc_crypto_role role) {
    if (state == NULL)
        return -1;

    state->channel_id = channel_id;
    state->recv_deadline = 0.0;
    state->seal_ctx = EVP_CIPHER_CTX_new();
    state->open_ctx = EVP_CIPHER_CTX_new();
    if (state->seal_ctx == NULL || state->open_ctx == NULL ||
            derive_base_key(channel_id, state->base_key) < 0 ||
            EVP_EncryptInit_ex(state->seal_ctx, EVP_chacha20_poly1305(),
                NULL, NULL, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(state->seal_ctx, EVP_CTRL_AEAD_SET_IVLEN,
                IPC_CRYPTO_NONCE_LEN, NULL) != 1 ||
            EVP_DecryptInit_ex(state->open_ctx, EVP_chacha20_poly1305(),
                NULL, NULL, NULL) != 1 ||
            EVP_CIPHER_CTX_ctrl(state->open_ctx, EVP_CTRL_AEAD_SET_IVLEN,
                IPC_CRYPTO_NONCE_LEN, NULL) != 1 ||
            ipc_crypto_channel_set_role(state, role) < 0) {
        ipc_crypto_state_clear(state);
        return -1;
    }

    return 0;
}

static void
format_nonce(const struct ipc_crypto_state *state, uint64_t counter,
        uint8_t nonce[IPC_CRYPTO_NONCE_LEN]) {
    uint32_t channel_be = htonl(state->channel_id);
    memcpy(nonce, &channel_be, sizeof(channel_be));

    uint64_t counter_be = host_to_be64(counter);
    memcpy(nonce + sizeof(channel_be), &counter_be, sizeof(counter_be));
}

static uint64_t
extract_counter_from_nonce(const uint8_t nonce[IPC_CRYPTO_NONCE_LEN]) {
    uint64_t counter_be;
    memcpy(&counter_be, nonce + sizeof(uint32_t), sizeof(counter_be));

    uint32_t high = ntohl((uint32_t)(counter_be >> 32));
    uint32_t low = ntohl((uint32_t)(counter_be & 0xffffffffu));
    return ((uint64_t)high << 32) | low;
}


static int
seal_internal(struct ipc_crypto_state *state, const uint8_t *plaintext,
        size_t plaintext_len, uint8_t *frame) {
    /* Check if we need to rekey send direction based on counter threshold or time */
    time_t now = time(NULL);
    time_t key_age = now - state->send_key_timestamp;

    if (state->send_counter >= IPC_CRYPTO_REKEY_THRESHOLD ||
        key_age >= IPC_CRYPTO_REKEY_INTERVAL) {
        if (ipc_crypto_rekey_send(state) < 0)
            return -1;
    }

    struct ipc_frame_header header;

    header.magic = htonl(IPC_CRYPTO_MAGIC);
    header.length = htonl((uint32_t)plaintext_len);
    header.generation = htonl(state->send_generation);

    if (state->send_counter == UINT64_MAX)
        return -1; /* counter would wrap and re-use nonce */

    uint64_t counter = ++state->send_counter;
    format_nonce(state, counter, header.nonce);

    memcpy(frame, &header, sizeof(header));

    EVP_CIPHER_CTX *ctx = state->seal_ctx;
    if (ctx == NULL)
        return -1;

    int ok = 0;
    int len;
    uint8_t *ciphertext = frame + sizeof(header);
    uint8_t *tag = frame + sizeof(header) + plaintext_len;

    do {
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, state->send_key,
                    header.nonce) != 1)
            break;
        /* AAD includes magic, length, and generation for integrity */
        if (EVP_EncryptUpdate(ctx, NULL, &len, (uint8_t *)&header,
                    IPC_FRAME_AAD_LEN) != 1)
            break;
        if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext,
                    (int)plaintext_len) != 1)
            break;
        if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1)
            break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                    IPC_CRYPTO_TAG_LEN, tag) != 1)
            break;
        ok = 1;
    } while (0);

    return ok ? 0 : -1;
}

int
ipc_crypto_seal(struct ipc_crypto_state *state, const uint8_t *plaintext,
        size_t plaintext_len, uint8_t *frame, size_t frame_size,
        size_t *frame_len) {
    if (state == NULL || plaintext == NULL || frame == NULL || frame_len == NULL)
        return -1;

    if (plaintext_len > INT_MAX || frame_size < IPC_CRYPTO_OVERHEAD ||
            plaintext_len > frame_size - IPC_CRYPTO_OVERHEAD)
        return -1;

    size_t total_len = IPC_CRYPTO_OVERHEAD + plaintext_len;
    if (seal_internal(state, plaintext, plaintext_len, frame) < 0) {
        secure_memzero(frame, total_len);
        return -1;
    }

    *frame_len = total_len;
    return 0;
}

static int
ipc_crypto_refuse(const struct ipc_crypto_state *state, uint32_t payload_len,
        const char *reason) {
    char name[5];

    if (ipc_crypto_report_refusal())
        warn("IPC message on channel %s refused: %s",
                channel_name(state, name), reason);
    ipc_crypto_mask_failure(payload_len);

    return -1;
}

/* LibreSSL needs memory here for each message, which cannot be read again:
 * try once more a little later */
static int
open_init(EVP_CIPHER_CTX *ctx, const uint8_t *key, const uint8_t *nonce) {
    const struct timespec pause = {
        0, IPC_CRYPTO_RETRY_PAUSE_MS * 1000000L
    };

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1)
        return 1;
    nanosleep(&pause, NULL);

    return EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce);
}

int
ipc_crypto_open(struct ipc_crypto_state *state, const uint8_t *frame,
        size_t frame_len, uint8_t *plaintext, size_t plaintext_size,
        size_t *plaintext_len) {
    if (state == NULL || frame == NULL || plaintext == NULL || plaintext_len == NULL)
        return -1;

    if (frame_len < IPC_CRYPTO_OVERHEAD)
        return ipc_crypto_refuse(state, 0, "too short");

    struct ipc_frame_header header;

    memcpy(&header, frame, sizeof(header));

    if (ntohl(header.magic) != IPC_CRYPTO_MAGIC)
        return ipc_crypto_refuse(state, 0, "not a message");

    uint32_t payload_len = ntohl(header.length);
    uint32_t msg_generation = ntohl(header.generation);

    /* Validate payload_len against the room and INT_MAX (OpenSSL API limit) */
    if (payload_len > plaintext_size || payload_len > INT_MAX)
        return ipc_crypto_refuse(state, payload_len, "too long");

    if (frame_len != IPC_CRYPTO_OVERHEAD + payload_len)
        return ipc_crypto_refuse(state, payload_len, "wrong length");

    /* Extract counter from nonce for replay protection */
    uint64_t msg_counter = extract_counter_from_nonce(header.nonce);

    const uint8_t *ciphertext = frame + IPC_CRYPTO_HEADER_LEN;
    const uint8_t *tag = frame + IPC_CRYPTO_HEADER_LEN + payload_len;

    EVP_CIPHER_CTX *ctx = state->open_ctx;
    if (ctx == NULL)
        return ipc_crypto_refuse(state, payload_len, "no cipher context");

    const char *reason = "no memory to open it";
    int ok = 0;
    int len = 0;
    char name[5];

    /* Handle generation mismatch - explicit rekey detection via protocol */
    if (msg_generation < state->recv_generation) {
        /* Message from old generation - replay attack */
        if (ipc_crypto_report_refusal())
            warn("IPC replay attack on channel %s: msg_generation=%u < "
                    "recv_generation=%u",
                    channel_name(state, name), msg_generation,
                    state->recv_generation);
        ipc_crypto_mask_failure(payload_len);
        return -1;
    }

    /* Reject excessive generation gap to prevent DoS via forced rekey loop */
    if (msg_generation - state->recv_generation > IPC_CRYPTO_MAX_GENERATION_GAP) {
        if (ipc_crypto_report_refusal())
            warn("IPC generation gap too large on channel %s: "
                    "msg_generation=%u, recv_generation=%u, gap=%u",
                    channel_name(state, name), msg_generation,
                    state->recv_generation,
                    msg_generation - state->recv_generation);
        ipc_crypto_mask_failure(payload_len);
        return -1;
    }

    /* Within same generation, enforce strictly monotonic counters; they
     * start again at 0 in the next one */
    uint64_t recv_counter = msg_generation == state->recv_generation ?
            state->recv_counter : 0;
    if (msg_counter <= recv_counter) {
        if (ipc_crypto_report_refusal())
            warn("IPC replay attack on channel %s: msg_counter=%llu <= "
                    "recv_counter=%llu (generation=%u)",
                    channel_name(state, name),
                    (unsigned long long)msg_counter,
                    (unsigned long long)recv_counter, msg_generation);
        ipc_crypto_mask_failure(payload_len);
        return -1;
    }

    /* Save recv state before speculative rekey so we can roll back
     * if AEAD verification fails (e.g. corrupted or forged message) */
    uint8_t saved_recv_key[32];
    uint32_t saved_recv_generation = state->recv_generation;
    uint64_t saved_recv_counter = state->recv_counter;
    memcpy(saved_recv_key, state->recv_key, sizeof(saved_recv_key));

    /* Advance recv_generation to match sender if needed */
    while (state->recv_generation < msg_generation)
        if (ipc_crypto_rekey_recv(state) < 0)
            goto done;

    do {
        if (open_init(ctx, state->recv_key, header.nonce) != 1)
            break;
        reason = "it cannot be decrypted";
        /* AAD includes magic, length, and generation for integrity */
        if (EVP_DecryptUpdate(ctx, NULL, &len, (uint8_t *)&header,
                    IPC_FRAME_AAD_LEN) != 1)
            break;
        if (payload_len > 0) {
            if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext,
                        (int)payload_len) != 1)
                break;
        } else {
            len = 0;
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                    IPC_CRYPTO_TAG_LEN, (void *)tag) != 1)
            break;
        if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) != 1)
            break;
        ok = 1;
    } while (0);

done:
    if (!ok) {
        /* Refused - restore recv state */
        state->recv_generation = saved_recv_generation;
        state->recv_counter = saved_recv_counter;
        memcpy(state->recv_key, saved_recv_key, sizeof(state->recv_key));
        OPENSSL_cleanse(plaintext, payload_len);
    }
    OPENSSL_cleanse(saved_recv_key, sizeof(saved_recv_key));
    if (!ok)
        return ipc_crypto_refuse(state, payload_len, reason);

    /* Update recv_counter to enforce monotonicity for next message */
    state->recv_counter = msg_counter;

    *plaintext_len = payload_len;
    return 0;
}


int
ipc_crypto_send_msg(struct ipc_crypto_state *state, int sockfd,
        const void *payload, size_t payload_len, uint8_t *frame,
        size_t frame_size, int fd_to_send) {
    size_t frame_len;

    /* Callers distinguish a droppable failure from one that requires
     * tearing the channel down by inspecting errno, so every failure
     * path here has to set it rather than leave a stale value behind. */
    if (state == NULL || frame == NULL || payload == NULL) {
        errno = EINVAL;
        return -1;
    }

    if (frame_size < IPC_CRYPTO_OVERHEAD ||
            payload_len > frame_size - IPC_CRYPTO_OVERHEAD ||
            payload_len > INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }

    if (ipc_crypto_seal(state, payload, payload_len, frame, frame_size,
                &frame_len) < 0) {
        /* The new key of a rekey could not be derived, and nothing was
         * sent: the next message tries again */
        errno = ENOMEM;
        return -1;
    }

    uint32_t frame_len_net = htonl((uint32_t)frame_len);
    struct iovec iov[2];
    iov[0].iov_base = &frame_len_net;
    iov[0].iov_len = sizeof(frame_len_net);
    iov[1].iov_base = frame;
    iov[1].iov_len = frame_len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;

    union ipc_fd_control control_buf;
    if (fd_to_send >= 0) {
        /* CMSG_SPACE includes padding after the descriptor that the
         * macros never write; hand the kernel a fully defined buffer. */
        memset(&control_buf, 0, sizeof(control_buf));
        msg.msg_control = control_buf.buf;
        msg.msg_controllen = sizeof(control_buf.buf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        if (cmsg == NULL)
            return -1;
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));
    }

    ssize_t sent;
    do {
        sent = sendmsg(sockfd, &msg,
#ifdef MSG_NOSIGNAL
                MSG_NOSIGNAL
#else
                0
#endif
                );
    } while (sent < 0 && errno == EINTR);

    if (sent < 0)
        return -1;

    /* A partial write leaves a half-frame in the stream, desyncing the
     * channel. Report EPROTO so the caller tears the channel down
     * rather than treating it as a transient, droppable failure. */
    if ((size_t)sent != sizeof(frame_len_net) + frame_len) {
        errno = EPROTO;
        return -1;
    }

    return 0;
}

int
ipc_crypto_send_may_retry(int error) {
    return error == EAGAIN || error == EWOULDBLOCK || error == ENOBUFS ||
            error == ENOMEM;
}

int
ipc_crypto_send_retry(struct ipc_crypto_state *state, int sockfd,
        const void *payload, size_t payload_len, uint8_t *frame,
        size_t frame_size, int fd_to_send) {
    const struct timespec pause = {
        0, IPC_CRYPTO_RETRY_PAUSE_MS * 1000000L
    };

    for (int tries = 1; ; tries++) {
        int rc = ipc_crypto_send_msg(state, sockfd, payload, payload_len,
                frame, frame_size, fd_to_send);
        if (rc == 0 || !ipc_crypto_send_may_retry(errno) ||
                tries == IPC_CRYPTO_RETRY_TRIES)
            return rc;
        nanosleep(&pause, NULL);
    }
}

/* Walk the ancillary data of a recvmsg result.  Capture the first
 * SCM_RIGHTS fd into *out_fd (if none is there yet); close every other fd
 * that arrived (multi-fd payloads, additional SCM_RIGHTS cmsgs).
 * The kernel installs each fd in our process before recvmsg returns,
 * so any fd we do not explicitly keep must be explicitly closed. */
static void
ipc_crypto_drain_fds(const struct msghdr *msg, int *out_fd) {
    struct cmsghdr *c;
    for (c = CMSG_FIRSTHDR((struct msghdr *)msg); c != NULL;
            c = CMSG_NXTHDR((struct msghdr *)msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
        if (c->cmsg_len < CMSG_LEN(sizeof(int)))
            continue;
        size_t nfds = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < nfds; i++) {
            int fd = -1;
            memcpy(&fd, (const unsigned char *)CMSG_DATA(c) + i * sizeof(int),
                    sizeof(int));
            if (fd < 0)
                continue;
            if (out_fd != NULL && *out_fd < 0)
                *out_fd = fd;
            else
                close(fd);
        }
    }
}

/* Wait for data until the deadline, and no longer after it: then only what is
 * there already is read. -1 without data, as the read would then block for
 * good. SO_RCVTIMEO would not do, as with MSG_WAITALL OpenBSD starts it again
 * with each byte. */
static int
ipc_crypto_wait_data(int sockfd, double deadline) {
    struct pollfd pfd = { .fd = sockfd, .events = POLLIN };

    for (;;) {
        double left = deadline - monotonic_now();
        int rc = poll(&pfd, 1, left > 0 ? (int)(left * 1000) + 1 : 0);

        if (rc > 0)
            return 0;
        if (rc < 0 && errno != EINTR)
            return -1;
        if (rc == 0 && left <= 0) {
            errno = EAGAIN;
            return -1;
        }
    }
}

/* Fill buf from the socket, and take the descriptor that comes with it. On
 * the BSDs a read fails when there is no descriptor left for that one: it is
 * gone then, but not the data, which the next read returns. Linux returns
 * the data at once, flagged. *lost tells of both. The kernel of FreeBSD 15
 * loops forever if more data is queued, so one has to be free there: the
 * caller of bind_socket() has just closed a socket, and the logger has only
 * its logs open. */
static ssize_t
ipc_crypto_recv_all(int sockfd, double deadline, void *buf, size_t len,
        int *fd, int *lost) {
    size_t done = 0;

    while (done < len) {
        struct iovec iov = {
            .iov_base = (uint8_t *)buf + done, .iov_len = len - done
        };
        union ipc_fd_control control_buf;
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control_buf.buf;
        msg.msg_controllen = sizeof(control_buf.buf);

        if (deadline > 0 && ipc_crypto_wait_data(sockfd, deadline) < 0)
            return -1;

        ssize_t ret = recvmsg(sockfd, &msg,
                deadline > 0 ? MSG_DONTWAIT : MSG_WAITALL);
        if (ret < 0 && errno == EINTR)
            continue;
        /* On Linux poll() finds an out-of-band byte, which nobody sends
         * here, and the read passes over it */
        if (ret < 0 && deadline > 0 &&
                (errno == EAGAIN || errno == EWOULDBLOCK)) {
            errno = EPROTO;
            return -1;
        }
        if (ret < 0 && (errno == EMSGSIZE || errno == EMFILE) && !*lost) {
            *lost = 1;
            continue;
        }
        /* On error the control buffer is garbage */
        if (ret < 0)
            return -1;
        if (ret == 0)
            break;
        ipc_crypto_drain_fds(&msg, fd);
        if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
            *lost = 1;
        done += (size_t)ret;
    }

    return (ssize_t)done;
}

int
ipc_crypto_recv_msg(struct ipc_crypto_state *state, int sockfd,
        uint8_t *frame, size_t frame_size, uint8_t *plaintext,
        size_t plaintext_size, size_t *plaintext_len, int *received_fd) {
    uint32_t frame_len_net = 0;
    int fd = -1;
    int lost = 0;

    if (received_fd != NULL)
        *received_fd = -1;
    if (state == NULL || frame == NULL || plaintext == NULL ||
            plaintext_len == NULL) {
        errno = EINVAL;
        return -1;
    }

    /* The sender packs length, frame and descriptor into one sendmsg(), so
     * the descriptor comes with the length */
    ssize_t ret = ipc_crypto_recv_all(sockfd, state->recv_deadline,
            &frame_len_net, sizeof(frame_len_net), &fd, &lost);
    if (ret < 0)
        goto fail;
    if (ret == 0)
        return 0;

    size_t frame_len = ntohl(frame_len_net);
    if ((size_t)ret != sizeof(frame_len_net) || frame_len == 0 ||
            frame_len > frame_size) {
        errno = EPROTO;
        goto fail;
    }

    ret = ipc_crypto_recv_all(sockfd, state->recv_deadline, frame, frame_len,
            &fd, &lost);
    if (ret < 0 || (size_t)ret != frame_len) {
        if (ret >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
            errno = EPROTO;
        goto fail;
    }

    if (lost) {
        errno = EMFILE;
        goto fail;
    }

    if (ipc_crypto_open(state, frame, frame_len, plaintext, plaintext_size,
                plaintext_len) < 0) {
        errno = EBADMSG;
        goto fail;
    }

    if (received_fd != NULL)
        *received_fd = fd;
    else if (fd >= 0)
        close(fd);

    return 1;

fail:
    if (fd >= 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }
    return -1;
}

void
ipc_crypto_state_clear(struct ipc_crypto_state *state) {
    if (state == NULL)
        return;
    EVP_CIPHER_CTX_free(state->seal_ctx);
    EVP_CIPHER_CTX_free(state->open_ctx);
    state->seal_ctx = NULL;
    state->open_ctx = NULL;
    secure_memzero(state, sizeof(*state));
}
