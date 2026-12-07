/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef OPENPGP_PQC_SIGN_H
#define OPENPGP_PQC_SIGN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* SSH composite key slots. */
#define PQC_SLOT_COUNT 8u
#define PQC_FID_FIRST 0x1020u
#define PQC_FID_LAST (PQC_FID_FIRST + PQC_SLOT_COUNT - 1u)
#define PQC_UIF_FID 0x00d9u

#define PQC_RECORD_VERSION 1u
#define PQC_MODE_SSH_COMPOSITE 1u
#define PQC_MODE_SSH_ECDSA 2u

/* A standalone classical key has no ML-DSA component. */
#define PQC_LEVEL_STANDALONE 0u
#define PQC_STANDALONE_P521_LABEL "ecdsa-sha2-nistp521"

#define PQC_FLAG_REQUIRE_BUTTON 0x01u

#define PQC_CLASSICAL_ED25519 1u
#define PQC_CLASSICAL_ED448 2u
#define PQC_CLASSICAL_ECDSA_P256 3u
#define PQC_CLASSICAL_ECDSA_P384 4u
#define PQC_CLASSICAL_ECDSA_P521 5u

#define PQC_LABEL_MAX 64u
#define PQC_COMMENT_MAX 128u
#define PQC_MLDSA_SEED_SIZE 32u
#define PQC_CLASSICAL_PRIVATE_MAX 66u
#define PQC_CLASSICAL_PUBLIC_MAX 133u

#define PQC_PRIVATE_RECORD_SIZE 169u
#define PQC_PUBLIC_RECORD_SIZE 2928u

#define PQC_DIGEST_SIZE 64u
#define PQC_MLDSA_PUBLIC_MAX 2592u
#define PQC_MAX_SIGNATURE_SIZE (4627u + 133u)
#define PQC_MAX_PUBLIC_REPLY_SIZE (2u + PQC_MLDSA_PUBLIC_MAX + 2u + PQC_CLASSICAL_PUBLIC_MAX)

#define PQC_STATUS_SECURITY_VERSION 1u
#define PQC_STATUS_SECURITY_PAYLOAD_LEN 12u
#define PQC_STATUS_SECURITY_EXT_LEN (2u + PQC_STATUS_SECURITY_PAYLOAD_LEN)

/* Shared, side-effect-free bounds arithmetic. These helpers are used by the
 * APDU handlers below and by the CBMC harness, so the properties verified
 * there are the properties the firmware actually executes. */
static inline bool pqc_slot_in_range(uint8_t slot) {
    return slot < PQC_SLOT_COUNT;
}

static inline bool pqc_status_response_size(size_t level_count, bool has_security, size_t capacity, size_t *size) {
    if (level_count > 16u) {
        return false;
    }
    size_t total = 5u + level_count + (has_security ? PQC_STATUS_SECURITY_EXT_LEN : 0u);
    if (total > capacity) {
        return false;
    }
    *size = total;
    return true;
}

static inline bool pqc_public_response_size(size_t ml_public_len, size_t classical_public_len, size_t capacity,
                                            size_t *size) {
    if (ml_public_len > PQC_MLDSA_PUBLIC_MAX || classical_public_len > PQC_CLASSICAL_PUBLIC_MAX ||
        ml_public_len > SIZE_MAX - 4u || classical_public_len > SIZE_MAX - ml_public_len - 4u) {
        return false;
    }
    size_t total = 4u + ml_public_len + classical_public_len;
    if (total > capacity) {
        return false;
    }
    *size = total;
    return true;
}

static inline bool pqc_list_record_size(size_t label_len, size_t comment_len, size_t *size) {
    if (label_len > PQC_LABEL_MAX || comment_len > PQC_COMMENT_MAX || label_len > SIZE_MAX - 6u ||
        comment_len > SIZE_MAX - label_len - 6u) {
        return false;
    }
    *size = 6u + label_len + comment_len;
    return true;
}

static inline bool pqc_output_has_room(size_t used, size_t record_size, size_t capacity) {
    return record_size <= capacity && used <= capacity - record_size;
}

bool pqc_fid_supported(uint16_t fid);

/* Defined in openpgp.c. Unlike the card's UIF files, SSH composite keys carry
 * their presence requirement in the key record itself. */
bool wait_button_pressed_required(bool required);

int cmd_pqc_status(void);
int cmd_pqc_list(void);
int cmd_pqc_key(void);
int cmd_pqc_sign(void);

#endif
