/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef OPENPGP_PQC_UPDATE_H
#define OPENPGP_PQC_UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Protocol constants (ADR-001). */
#define PQC_OTA_PROTOCOL_VERSION 1u
#define PQC_OTA_MAX_CHUNK 4096u
#define PQC_OTA_DATA_HEADER_SIZE 4u
#define PQC_OTA_SHA256_SIZE 32u

#define PQC_OTA_MANIFEST_MAGIC "PQCOTA01"
#define PQC_OTA_MANIFEST_MAGIC_SIZE 8u
#define PQC_OTA_MANIFEST_VERSION 1u
#define PQC_OTA_MLDSA_LEVEL 87u
#define PQC_OTA_MLDSA87_PK_SIZE 2592u
#define PQC_OTA_MLDSA87_SIG_SIZE 4627u
#define PQC_OTA_TARGET_ID "esp32s2-pqcard"
#define PQC_OTA_TARGET_ID_SIZE 16u
#define PQC_OTA_APP_VERSION_SIZE 32u
#define PQC_OTA_NONCE_SIZE 16u
#define PQC_OTA_MANIFEST_SIZE 120u
#define PQC_OTA_BEGIN_PAYLOAD_SIZE (PQC_OTA_MANIFEST_SIZE + PQC_OTA_MLDSA87_SIG_SIZE)

#define PQC_OTA_MANIFEST_CTX "pqcard-ota-manifest-v1"
#define PQC_OTA_MANIFEST_CTX_SIZE 22u
#define PQC_OTA_ROTATE_MAGIC "PQCOTAROT01"
#define PQC_OTA_ROTATE_MAGIC_SIZE 11u
#define PQC_OTA_ROTATE_MSG_SIZE (PQC_OTA_ROTATE_MAGIC_SIZE + 1u + PQC_OTA_SHA256_SIZE)
#define PQC_OTA_ROTATE_CTX "pqcard-ota-rotate-v1"
#define PQC_OTA_ROTATE_CTX_SIZE 20u

/* Persistent EF in part0 storing the owner ML-DSA-87 update public key. */
#define PQC_OTA_KEY_FID 0x1028u
#define PQC_OTA_KEY_RECORD_VERSION 1u
#define PQC_OTA_KEY_RECORD_SIZE (2u + PQC_OTA_MLDSA87_PK_SIZE)

/* Running software security version (manifest security_version must be >= this). */
#ifndef PQCARD_SECURITY_VERSION
#define PQCARD_SECURITY_VERSION 1u
#endif

/* Subcommands for INS_PQC_UPDATE (0x74). */
#define PQC_UPDATE_P1_BEGIN 0x01u
#define PQC_UPDATE_P1_DATA 0x02u
#define PQC_UPDATE_P1_END 0x03u
#define PQC_UPDATE_P1_ACTIVATE 0x04u
#define PQC_UPDATE_P1_ABORT 0x05u
#define PQC_UPDATE_P1_STATUS 0x06u
#define PQC_UPDATE_P1_SET_KEY 0x07u
#define PQC_UPDATE_P1_GET_KEY 0x08u

/* Session states. */
#define PQC_OTA_STATE_IDLE 0u
#define PQC_OTA_STATE_RECEIVING 1u
#define PQC_OTA_STATE_VERIFIED 2u

/* Boot states reported in STATUS. */
#define PQC_OTA_BOOT_CONFIRMED 0u
#define PQC_OTA_BOOT_PENDING_VERIFY 1u
#define PQC_OTA_BOOT_UNKNOWN 2u

/* Last error codes reported in STATUS. */
#define PQC_OTA_ERR_NONE 0u
#define PQC_OTA_ERR_MANIFEST 1u
#define PQC_OTA_ERR_SIG 2u
#define PQC_OTA_ERR_BOUNDS 3u
#define PQC_OTA_ERR_DIGEST 4u
#define PQC_OTA_ERR_OTA_END 5u
#define PQC_OTA_ERR_INTERNAL 6u

/* STATUS response length: 6 bytes header + 3*4 bytes u32 + 1 byte ver_len + 32 bytes ver = 51. */
#define PQC_OTA_STATUS_RESPONSE_SIZE 51u

typedef enum {
    PQC_OTA_OK = 0,
    PQC_OTA_FAIL_STATE = 1,
    PQC_OTA_FAIL_BOUNDS = 2,
    PQC_OTA_FAIL_DIGEST = 3,
    PQC_OTA_FAIL_VERIFY = 4,
    PQC_OTA_FAIL_INTERNAL = 5,
} pqc_ota_rc_t;

typedef struct {
    uint8_t running_slot;
    uint8_t boot_state;
    uint8_t session_state;
    uint8_t key_provisioned;
    uint8_t last_error;
    uint32_t bytes_written;
    uint32_t expected_size;
    uint32_t running_security_version;
    uint8_t app_version_len;
    char app_version[PQC_OTA_APP_VERSION_SIZE];
} pqc_ota_status_t;

/* Shared, side-effect-free bounds arithmetic (verified by CBMC). */
static inline bool pqc_ota_image_size_valid(uint32_t image_size, uint32_t slot_size) {
    return image_size > 0u && image_size <= slot_size;
}

static inline bool pqc_ota_chunk_valid(uint32_t offset, uint32_t bytes_written, size_t chunk_len,
                                       uint32_t expected_size) {
    if (chunk_len == 0u || chunk_len > PQC_OTA_MAX_CHUNK) {
        return false;
    }
    if (offset != bytes_written || bytes_written > expected_size) {
        return false;
    }
    return chunk_len <= (size_t)(expected_size - bytes_written);
}

static inline bool pqc_ota_next_offset(uint32_t bytes_written, size_t chunk_len, uint32_t expected_size,
                                       uint32_t *next_out) {
    if (!next_out || !pqc_ota_chunk_valid(bytes_written, bytes_written, chunk_len, expected_size)) {
        return false;
    }
    *next_out = bytes_written + (uint32_t)chunk_len;
    return true;
}

static inline bool pqc_ota_data_apdu_split(size_t apdu_nc, size_t *chunk_len_out) {
    if (!chunk_len_out || apdu_nc <= PQC_OTA_DATA_HEADER_SIZE) {
        return false;
    }
    size_t chunk_len = apdu_nc - PQC_OTA_DATA_HEADER_SIZE;
    if (chunk_len > PQC_OTA_MAX_CHUNK) {
        return false;
    }
    *chunk_len_out = chunk_len;
    return true;
}

/* Core OTA lifecycle and startup self-test (OTA-02). */
void pqc_update_self_test_and_confirm(void);
void pqc_update_reset_session(void);
void pqc_update_get_status(pqc_ota_status_t *out);
void pqc_update_set_last_error(uint8_t err_code);

pqc_ota_rc_t pqc_update_begin_session(uint32_t expected_size, const uint8_t expected_sha256[PQC_OTA_SHA256_SIZE],
                                      uint8_t *target_slot_out, uint32_t *slot_size_out);
pqc_ota_rc_t pqc_update_write_chunk(uint32_t offset, const uint8_t *data, size_t len, uint32_t *next_offset_out);
pqc_ota_rc_t pqc_update_end_session(uint8_t digest_out[PQC_OTA_SHA256_SIZE]);
pqc_ota_rc_t pqc_update_activate_session(void);

/* Vendor APDU handler for INS_PQC_UPDATE (0x74) (OTA-03). */
int cmd_pqc_update(void);

#endif
