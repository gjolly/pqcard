/* SPDX-License-Identifier: AGPL-3.0-only */
#include "pqc_update.h"

#include <stdio.h>
#include <string.h>

#include "apdu.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "files.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "openpgp.h"
#include "usb.h"

#ifdef PQCARD_LOCKDOWN
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_flash_encrypt.h"
#include "esp_secure_boot.h"
#endif

#define MLD_CONFIG_API_NO_SUPERCOP 1
#define MLD_CONFIG_API_PARAMETER_SET 87
#define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa87
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_API_PARAMETER_SET
#undef MLD_CONFIG_API_NAMESPACE_PREFIX

_Static_assert(MLDSA_PUBLICKEYBYTES(87) == PQC_OTA_MLDSA87_PK_SIZE, "ML-DSA-87 pk size mismatch");
_Static_assert(MLDSA_BYTES(87) == PQC_OTA_MLDSA87_SIG_SIZE, "ML-DSA-87 sig size mismatch");
_Static_assert(USB_BUFFER_SIZE >= PQC_OTA_BEGIN_PAYLOAD_SIZE + 19u, "BEGIN APDU must fit CCID buffer");
_Static_assert(USB_BUFFER_SIZE >= PQC_OTA_DATA_HEADER_SIZE + PQC_OTA_MAX_CHUNK + 19u, "DATA APDU must fit CCID buffer");

typedef struct {
    uint8_t state;
    uint8_t last_error;
    const esp_partition_t *target_part;
    esp_ota_handle_t ota_handle;
    bool ota_handle_open;
    uint32_t expected_size;
    uint32_t bytes_written;
    uint8_t expected_sha256[PQC_OTA_SHA256_SIZE];
    mbedtls_sha256_context sha_ctx;
    bool sha_active;
    bool pending_key_staged;
    uint8_t pending_key[PQC_OTA_MLDSA87_PK_SIZE];
} pqc_ota_session_t;

typedef struct {
    uint32_t security_version;
    uint32_t image_size;
    uint8_t image_sha256[PQC_OTA_SHA256_SIZE];
    char app_version[PQC_OTA_APP_VERSION_SIZE];
} pqc_ota_manifest_t;

static pqc_ota_session_t g_ota_session = {0};

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) | ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8u);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)((v >> 16u) & 0xFFu);
    p[2] = (uint8_t)((v >> 8u) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint8_t slot_index_for_partition(const esp_partition_t *part) {
    if (!part) {
        return 0xFFu;
    }
    if (part->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0) {
        return 0u;
    }
    if (part->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_1) {
        return 1u;
    }
    return 0xFFu;
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

static bool ota_key_read(uint8_t pk_out[PQC_OTA_MLDSA87_PK_SIZE]) {
    file_t *ef = file_search_by_fid(PQC_OTA_KEY_FID, NULL, SPECIFY_EF);
    if (!file_has_data(ef) || file_get_size(ef) != PQC_OTA_KEY_RECORD_SIZE) {
        return false;
    }
    const uint8_t *raw = file_get_data(ef);
    if (!raw || raw[0] != PQC_OTA_KEY_RECORD_VERSION || raw[1] != PQC_OTA_MLDSA_LEVEL) {
        return false;
    }
    if (pk_out) {
        memcpy(pk_out, raw + 2u, PQC_OTA_MLDSA87_PK_SIZE);
    }
    return true;
}

static bool ota_key_is_provisioned(void) {
    return ota_key_read(NULL);
}

static bool ota_key_store(const uint8_t pk[PQC_OTA_MLDSA87_PK_SIZE]) {
    file_t *ef = file_search_by_fid(PQC_OTA_KEY_FID, NULL, SPECIFY_EF);
    if (!ef) {
        return false;
    }
    uint8_t *record = malloc(PQC_OTA_KEY_RECORD_SIZE);
    if (!record) {
        return false;
    }
    record[0] = PQC_OTA_KEY_RECORD_VERSION;
    record[1] = PQC_OTA_MLDSA_LEVEL;
    memcpy(record + 2u, pk, PQC_OTA_MLDSA87_PK_SIZE);
    int rc = file_put_data(ef, CONST_BYTE_ARRAY(record, PQC_OTA_KEY_RECORD_SIZE));
    free(record);
    if (rc != PICOKEYS_OK) {
        return false;
    }
    flash_commit();
    return true;
}

static bool sha256_bytes(const uint8_t *data, size_t len, uint8_t out[PQC_OTA_SHA256_SIZE]) {
    return mbedtls_sha256(data, len, out, 0) == 0;
}

static bool parse_canonical_manifest(const uint8_t raw[PQC_OTA_MANIFEST_SIZE], pqc_ota_manifest_t *out) {
    if (memcmp(raw, PQC_OTA_MANIFEST_MAGIC, PQC_OTA_MANIFEST_MAGIC_SIZE) != 0) {
        return false;
    }
    if (raw[8] != PQC_OTA_MANIFEST_VERSION || raw[9] != PQC_OTA_MLDSA_LEVEL) {
        return false;
    }
    if (raw[10] != 0u || raw[11] != 0u) {
        return false;
    }

    uint8_t expected_target[PQC_OTA_TARGET_ID_SIZE];
    memset(expected_target, 0, sizeof(expected_target));
    memcpy(expected_target, PQC_OTA_TARGET_ID, sizeof(PQC_OTA_TARGET_ID) - 1u);
    if (memcmp(raw + 12u, expected_target, PQC_OTA_TARGET_ID_SIZE) != 0) {
        return false;
    }

    const uint8_t *ver = raw + 28u;
    size_t ver_len = strnlen((const char *)ver, PQC_OTA_APP_VERSION_SIZE);
    if (ver_len == 0u || ver_len >= PQC_OTA_APP_VERSION_SIZE) {
        return false;
    }
    for (size_t i = 0u; i < ver_len; i++) {
        if (ver[i] < 0x20u || ver[i] > 0x7Eu) {
            return false;
        }
    }
    for (size_t i = ver_len; i < PQC_OTA_APP_VERSION_SIZE; i++) {
        if (ver[i] != 0u) {
            return false;
        }
    }

    uint32_t security_version = read_u32_be(raw + 60u);
    uint32_t image_size = read_u32_be(raw + 64u);
    uint32_t flags = read_u32_be(raw + 100u);
    if (flags != 0u || image_size == 0u || security_version < PQCARD_SECURITY_VERSION) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->security_version = security_version;
    out->image_size = image_size;
    memcpy(out->image_sha256, raw + 68u, PQC_OTA_SHA256_SIZE);
    memcpy(out->app_version, ver, ver_len);
    out->app_version[ver_len] = '\0';
    return true;
}

static void delayed_restart_task(void *arg) {
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(150));
    esp_restart();
}

void pqc_update_set_last_error(uint8_t err_code) {
    g_ota_session.last_error = err_code;
}

void pqc_update_reset_session(void) {
    uint8_t saved_err = g_ota_session.last_error;
    if (g_ota_session.ota_handle_open) {
        (void)esp_ota_abort(g_ota_session.ota_handle);
        g_ota_session.ota_handle_open = false;
        g_ota_session.ota_handle = 0;
    }
    if (g_ota_session.sha_active) {
        mbedtls_sha256_free(&g_ota_session.sha_ctx);
        g_ota_session.sha_active = false;
    }
    mbedtls_platform_zeroize(g_ota_session.expected_sha256, sizeof(g_ota_session.expected_sha256));
    mbedtls_platform_zeroize(g_ota_session.pending_key, sizeof(g_ota_session.pending_key));
    g_ota_session.pending_key_staged = false;
    g_ota_session.state = PQC_OTA_STATE_IDLE;
    g_ota_session.target_part = NULL;
    g_ota_session.expected_size = 0u;
    g_ota_session.bytes_written = 0u;
    g_ota_session.last_error = saved_err;
}

#ifdef PQCARD_LOCKDOWN
static void disable_legacy_rom_download(void) {
    /* Earlier lockdown versions left UART ROM Secure Download Mode available.
     * Once the updated image is confirmed, close ROM download on provisioned
     * cards that still have DIS_DOWNLOAD_MODE clear. */
    if (esp_efuse_read_field_bit(ESP_EFUSE_DIS_DOWNLOAD_MODE) || !esp_secure_boot_enabled() ||
        esp_get_flash_encryption_mode() != ESP_FLASH_ENC_MODE_RELEASE) {
        return;
    }

    esp_err_t err = esp_efuse_disable_rom_download_mode();
    if (err != ESP_OK || !esp_efuse_read_field_bit(ESP_EFUSE_DIS_DOWNLOAD_MODE)) {
        printf("PQCARD ROM download migration failed: DIS_DOWNLOAD_MODE not confirmed (0x%x)\r\n", (unsigned)err);
        return;
    }
    printf("PQCARD ROM download migration set DIS_DOWNLOAD_MODE=1\r\n");
}
#endif

void pqc_update_self_test_and_confirm(void) {
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    const esp_partition_t *part0 = esp_partition_find_first(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, "part0");

    if (!running || !next || !part0) {
        printf("PQCARD OTA self-test failed: missing required partition(s)\r\n");
        return;
    }

#if defined(PQCARD_TEST_CRASH_ON_BOOT) && PQCARD_TEST_CRASH_ON_BOOT
    printf("PQCARD OTA test-crash-on-boot enabled: rebooting without confirming image\r\n");
    vTaskDelay(pdMS_TO_TICKS(100));
    esp_restart();
#endif

    esp_ota_img_states_t ota_state = ESP_OTA_IMG_UNDEFINED;
    if (esp_ota_get_state_partition(running, &ota_state) != ESP_OK) {
        return;
    }
    if (ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
        esp_err_t confirm_err = esp_ota_mark_app_valid_cancel_rollback();
        if (confirm_err != ESP_OK) {
            printf("PQCARD OTA confirm failed: 0x%x\r\n", (unsigned)confirm_err);
            return;
        }
        ota_state = ESP_OTA_IMG_VALID;
        printf("PQCARD OTA self-test passed: confirmed slot %u\r\n", (unsigned)slot_index_for_partition(running));
    }
#ifdef PQCARD_LOCKDOWN
    /* Also finish the migration if power was lost after confirming the OTA slot. */
    if (ota_state == ESP_OTA_IMG_VALID) {
        disable_legacy_rom_download();
    }
#endif
}

void pqc_update_get_status(pqc_ota_status_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    const esp_partition_t *running = esp_ota_get_running_partition();
    out->running_slot = slot_index_for_partition(running);

    esp_ota_img_states_t ota_state = ESP_OTA_IMG_UNDEFINED;
    if (running && esp_ota_get_state_partition(running, &ota_state) == ESP_OK) {
        if (ota_state == ESP_OTA_IMG_VALID) {
            out->boot_state = PQC_OTA_BOOT_CONFIRMED;
        }
        else if (ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
            out->boot_state = PQC_OTA_BOOT_PENDING_VERIFY;
        }
        else {
            out->boot_state = PQC_OTA_BOOT_UNKNOWN;
        }
    }
    else if (running) {
        /* Empty otadata boots ota_0 directly without an explicit VALID entry. */
        out->boot_state = PQC_OTA_BOOT_CONFIRMED;
    }
    else {
        out->boot_state = PQC_OTA_BOOT_UNKNOWN;
    }

    out->session_state = g_ota_session.state;
    out->key_provisioned = ota_key_is_provisioned() ? 1u : 0u;
    out->last_error = g_ota_session.last_error;
    out->bytes_written = g_ota_session.bytes_written;
    out->expected_size = g_ota_session.expected_size;
    out->running_security_version = PQCARD_SECURITY_VERSION;

    const esp_app_desc_t *desc = esp_app_get_description();
    if (desc) {
        size_t len = strnlen(desc->version, PQC_OTA_APP_VERSION_SIZE - 1u);
        memcpy(out->app_version, desc->version, len);
        out->app_version[len] = '\0';
        out->app_version_len = (uint8_t)len;
    }
}

pqc_ota_rc_t pqc_update_begin_session(uint32_t expected_size, const uint8_t expected_sha256[PQC_OTA_SHA256_SIZE],
                                      uint8_t *target_slot_out, uint32_t *slot_size_out) {
    if (!expected_sha256 || !target_slot_out || !slot_size_out) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        return PQC_OTA_FAIL_INTERNAL;
    }
    if (g_ota_session.state != PQC_OTA_STATE_IDLE) {
        return PQC_OTA_FAIL_STATE;
    }

    const esp_partition_t *target = esp_ota_get_next_update_partition(NULL);
    if (!target) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        return PQC_OTA_FAIL_INTERNAL;
    }
    if (!pqc_ota_image_size_valid(expected_size, target->size)) {
        g_ota_session.last_error = PQC_OTA_ERR_BOUNDS;
        return PQC_OTA_FAIL_BOUNDS;
    }

    esp_ota_handle_t handle = 0;
    esp_err_t err = esp_ota_begin(target, expected_size, &handle);
    if (err != ESP_OK) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        return PQC_OTA_FAIL_INTERNAL;
    }

    mbedtls_sha256_init(&g_ota_session.sha_ctx);
    if (mbedtls_sha256_starts(&g_ota_session.sha_ctx, 0) != 0) {
        mbedtls_sha256_free(&g_ota_session.sha_ctx);
        (void)esp_ota_abort(handle);
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        return PQC_OTA_FAIL_INTERNAL;
    }

    g_ota_session.state = PQC_OTA_STATE_RECEIVING;
    g_ota_session.last_error = PQC_OTA_ERR_NONE;
    g_ota_session.target_part = target;
    g_ota_session.ota_handle = handle;
    g_ota_session.ota_handle_open = true;
    g_ota_session.expected_size = expected_size;
    g_ota_session.bytes_written = 0u;
    memcpy(g_ota_session.expected_sha256, expected_sha256, PQC_OTA_SHA256_SIZE);
    g_ota_session.sha_active = true;

    *target_slot_out = slot_index_for_partition(target);
    *slot_size_out = target->size;
    return PQC_OTA_OK;
}

pqc_ota_rc_t pqc_update_write_chunk(uint32_t offset, const uint8_t *data, size_t len, uint32_t *next_offset_out) {
    if (!data || !next_offset_out) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_INTERNAL;
    }
    if (g_ota_session.state != PQC_OTA_STATE_RECEIVING || !g_ota_session.ota_handle_open || !g_ota_session.sha_active) {
        return PQC_OTA_FAIL_STATE;
    }
    uint32_t next_offset = 0u;
    if (!pqc_ota_chunk_valid(offset, g_ota_session.bytes_written, len, g_ota_session.expected_size) ||
        !pqc_ota_next_offset(g_ota_session.bytes_written, len, g_ota_session.expected_size, &next_offset)) {
        g_ota_session.last_error = PQC_OTA_ERR_BOUNDS;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_BOUNDS;
    }

    esp_err_t err = esp_ota_write(g_ota_session.ota_handle, data, len);
    if (err != ESP_OK) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_INTERNAL;
    }
    if (mbedtls_sha256_update(&g_ota_session.sha_ctx, data, len) != 0) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_INTERNAL;
    }

    g_ota_session.bytes_written = next_offset;
    *next_offset_out = next_offset;
    return PQC_OTA_OK;
}

pqc_ota_rc_t pqc_update_end_session(uint8_t digest_out[PQC_OTA_SHA256_SIZE]) {
    if (!digest_out) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_INTERNAL;
    }
    if (g_ota_session.state != PQC_OTA_STATE_RECEIVING || !g_ota_session.ota_handle_open || !g_ota_session.sha_active) {
        return PQC_OTA_FAIL_STATE;
    }
    if (g_ota_session.bytes_written != g_ota_session.expected_size) {
        g_ota_session.last_error = PQC_OTA_ERR_BOUNDS;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_BOUNDS;
    }

    uint8_t actual_sha256[PQC_OTA_SHA256_SIZE];
    int sha_rc = mbedtls_sha256_finish(&g_ota_session.sha_ctx, actual_sha256);
    mbedtls_sha256_free(&g_ota_session.sha_ctx);
    g_ota_session.sha_active = false;
    if (sha_rc != 0) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_INTERNAL;
    }

    if (!ct_equal(actual_sha256, g_ota_session.expected_sha256, PQC_OTA_SHA256_SIZE)) {
        mbedtls_platform_zeroize(actual_sha256, sizeof(actual_sha256));
        g_ota_session.last_error = PQC_OTA_ERR_DIGEST;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_DIGEST;
    }

    esp_ota_handle_t handle = g_ota_session.ota_handle;
    g_ota_session.ota_handle_open = false;
    g_ota_session.ota_handle = 0;

    esp_err_t err = esp_ota_end(handle);
    if (err != ESP_OK) {
        mbedtls_platform_zeroize(actual_sha256, sizeof(actual_sha256));
        g_ota_session.last_error = PQC_OTA_ERR_OTA_END;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_VERIFY;
    }

    memcpy(digest_out, actual_sha256, PQC_OTA_SHA256_SIZE);
    mbedtls_platform_zeroize(actual_sha256, sizeof(actual_sha256));
    g_ota_session.state = PQC_OTA_STATE_VERIFIED;
    g_ota_session.last_error = PQC_OTA_ERR_NONE;
    return PQC_OTA_OK;
}

pqc_ota_rc_t pqc_update_activate_session(void) {
    if (g_ota_session.state != PQC_OTA_STATE_VERIFIED || !g_ota_session.target_part) {
        return PQC_OTA_FAIL_STATE;
    }
    esp_err_t err = esp_ota_set_boot_partition(g_ota_session.target_part);
    if (err != ESP_OK) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        pqc_update_reset_session();
        return PQC_OTA_FAIL_INTERNAL;
    }

    pqc_update_reset_session();
    if (xTaskCreate(delayed_restart_task, "ota_reboot", 2048, NULL, 5, NULL) != pdPASS) {
        esp_restart();
    }
    return PQC_OTA_OK;
}

static int map_ota_rc_to_sw(pqc_ota_rc_t rc) {
    switch (rc) {
    case PQC_OTA_OK:
        return SW_OK();
    case PQC_OTA_FAIL_STATE:
        return SW_CONDITIONS_NOT_SATISFIED();
    case PQC_OTA_FAIL_BOUNDS:
    case PQC_OTA_FAIL_DIGEST:
    case PQC_OTA_FAIL_VERIFY:
        return set_res_sw(0x6Au, 0x80u);
    case PQC_OTA_FAIL_INTERNAL:
    default:
        return SW_EXEC_ERROR();
    }
}

static int handle_update_begin(void) {
    if (P2(apdu) != 0x00u) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (apdu.nc != PQC_OTA_BEGIN_PAYLOAD_SIZE) {
        return SW_WRONG_LENGTH();
    }
    if (g_ota_session.state != PQC_OTA_STATE_IDLE) {
        return SW_CONDITIONS_NOT_SATISFIED();
    }

    uint8_t *pk = malloc(PQC_OTA_MLDSA87_PK_SIZE);
    if (!pk) {
        g_ota_session.last_error = PQC_OTA_ERR_INTERNAL;
        return SW_EXEC_ERROR();
    }
    if (!ota_key_read(pk)) {
        free(pk);
        return SW_CONDITIONS_NOT_SATISFIED();
    }

    pqc_ota_manifest_t manifest;
    if (!parse_canonical_manifest(apdu.data, &manifest)) {
        free(pk);
        g_ota_session.last_error = PQC_OTA_ERR_MANIFEST;
        return set_res_sw(0x6Au, 0x80u);
    }

    /* Verify ML-DSA-87 manifest signature BEFORE erasing the inactive slot. */
    const uint8_t *sig = apdu.data + PQC_OTA_MANIFEST_SIZE;
    int verify_rc = mldsa87_verify(sig, PQC_OTA_MLDSA87_SIG_SIZE, apdu.data, PQC_OTA_MANIFEST_SIZE,
                                   (const uint8_t *)PQC_OTA_MANIFEST_CTX, PQC_OTA_MANIFEST_CTX_SIZE, pk);
    free(pk);
    if (verify_rc != 0) {
        g_ota_session.last_error = PQC_OTA_ERR_SIG;
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }

    uint8_t target_slot = 0xFFu;
    uint32_t slot_size = 0u;
    pqc_ota_rc_t rc = pqc_update_begin_session(manifest.image_size, manifest.image_sha256, &target_slot, &slot_size);
    if (rc != PQC_OTA_OK) {
        return map_ota_rc_to_sw(rc);
    }

    res_APDU[0] = target_slot;
    write_u16_be(res_APDU + 1u, (uint16_t)PQC_OTA_MAX_CHUNK);
    write_u32_be(res_APDU + 3u, slot_size);
    res_APDU_size = 7u;
    return SW_OK();
}

static int handle_update_data(void) {
    if (P2(apdu) != 0x00u) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    size_t chunk_len = 0u;
    if (!pqc_ota_data_apdu_split(apdu.nc, &chunk_len)) {
        g_ota_session.last_error = PQC_OTA_ERR_BOUNDS;
        pqc_update_reset_session();
        return SW_WRONG_LENGTH();
    }

    uint32_t offset = read_u32_be(apdu.data);
    uint32_t next_offset = 0u;
    pqc_ota_rc_t rc = pqc_update_write_chunk(offset, apdu.data + PQC_OTA_DATA_HEADER_SIZE, chunk_len, &next_offset);
    if (rc != PQC_OTA_OK) {
        return map_ota_rc_to_sw(rc);
    }

    write_u32_be(res_APDU, next_offset);
    res_APDU_size = 4u;
    return SW_OK();
}

static int handle_update_end(void) {
    if (P2(apdu) != 0x00u) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (apdu.nc != 0u) {
        return SW_WRONG_LENGTH();
    }

    uint8_t digest[PQC_OTA_SHA256_SIZE];
    pqc_ota_rc_t rc = pqc_update_end_session(digest);
    if (rc != PQC_OTA_OK) {
        return map_ota_rc_to_sw(rc);
    }

    memcpy(res_APDU, digest, PQC_OTA_SHA256_SIZE);
    res_APDU_size = PQC_OTA_SHA256_SIZE;
    return SW_OK();
}

static int handle_update_activate(void) {
    if (P2(apdu) != 0x00u) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (apdu.nc != 0u) {
        return SW_WRONG_LENGTH();
    }
    return map_ota_rc_to_sw(pqc_update_activate_session());
}

static int handle_update_abort(void) {
    if (P2(apdu) != 0x00u) {
        return SW_INCORRECT_P1P2();
    }
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (apdu.nc != 0u) {
        return SW_WRONG_LENGTH();
    }
    pqc_update_reset_session();
    return SW_OK();
}

static int handle_update_status(void) {
    if (P2(apdu) != 0x00u) {
        return SW_INCORRECT_P1P2();
    }
    if (apdu.nc != 0u) {
        return SW_WRONG_LENGTH();
    }

    pqc_ota_status_t st;
    pqc_update_get_status(&st);

    res_APDU[0] = PQC_OTA_PROTOCOL_VERSION;
    res_APDU[1] = st.running_slot;
    res_APDU[2] = st.boot_state;
    res_APDU[3] = st.session_state;
    res_APDU[4] = st.key_provisioned;
    res_APDU[5] = st.last_error;
    write_u32_be(res_APDU + 6u, st.bytes_written);
    write_u32_be(res_APDU + 10u, st.expected_size);
    write_u32_be(res_APDU + 14u, st.running_security_version);
    res_APDU[18] = st.app_version_len;
    memcpy(res_APDU + 19u, st.app_version, PQC_OTA_APP_VERSION_SIZE);
    res_APDU_size = PQC_OTA_STATUS_RESPONSE_SIZE;
    return SW_OK();
}

static int handle_update_set_key(void) {
    if (!has_pw3) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    if (P2(apdu) == 0x00u) {
        if (apdu.nc != 1u + PQC_OTA_MLDSA87_PK_SIZE) {
            return SW_WRONG_LENGTH();
        }
        if (apdu.data[0] != PQC_OTA_MLDSA_LEVEL) {
            return set_res_sw(0x6Au, 0x80u);
        }
        const uint8_t *new_pk = apdu.data + 1u;
        uint8_t digest[PQC_OTA_SHA256_SIZE];
        if (!sha256_bytes(new_pk, PQC_OTA_MLDSA87_PK_SIZE, digest)) {
            return SW_EXEC_ERROR();
        }

        if (!ota_key_is_provisioned()) {
            if (!ota_key_store(new_pk)) {
                return SW_EXEC_ERROR();
            }
        }
        else {
            memcpy(g_ota_session.pending_key, new_pk, PQC_OTA_MLDSA87_PK_SIZE);
            g_ota_session.pending_key_staged = true;
        }
        memcpy(res_APDU, digest, PQC_OTA_SHA256_SIZE);
        res_APDU_size = PQC_OTA_SHA256_SIZE;
        return SW_OK();
    }
    if (P2(apdu) == 0x01u) {
        if (apdu.nc != PQC_OTA_MLDSA87_SIG_SIZE) {
            return SW_WRONG_LENGTH();
        }
        if (!g_ota_session.pending_key_staged) {
            return SW_CONDITIONS_NOT_SATISFIED();
        }
        uint8_t *current_pk = malloc(PQC_OTA_MLDSA87_PK_SIZE);
        if (!current_pk) {
            return SW_EXEC_ERROR();
        }
        if (!ota_key_read(current_pk)) {
            free(current_pk);
            return SW_CONDITIONS_NOT_SATISFIED();
        }

        uint8_t new_digest[PQC_OTA_SHA256_SIZE];
        if (!sha256_bytes(g_ota_session.pending_key, PQC_OTA_MLDSA87_PK_SIZE, new_digest)) {
            free(current_pk);
            return SW_EXEC_ERROR();
        }

        uint8_t rot_msg[PQC_OTA_ROTATE_MSG_SIZE];
        memcpy(rot_msg, PQC_OTA_ROTATE_MAGIC, PQC_OTA_ROTATE_MAGIC_SIZE);
        rot_msg[PQC_OTA_ROTATE_MAGIC_SIZE] = PQC_OTA_MLDSA_LEVEL;
        memcpy(rot_msg + PQC_OTA_ROTATE_MAGIC_SIZE + 1u, new_digest, PQC_OTA_SHA256_SIZE);

        int verify_rc = mldsa87_verify(apdu.data, PQC_OTA_MLDSA87_SIG_SIZE, rot_msg, sizeof(rot_msg),
                                       (const uint8_t *)PQC_OTA_ROTATE_CTX, PQC_OTA_ROTATE_CTX_SIZE, current_pk);
        free(current_pk);
        if (verify_rc != 0) {
            mbedtls_platform_zeroize(g_ota_session.pending_key, sizeof(g_ota_session.pending_key));
            g_ota_session.pending_key_staged = false;
            g_ota_session.last_error = PQC_OTA_ERR_SIG;
            return SW_SECURITY_STATUS_NOT_SATISFIED();
        }

        bool stored = ota_key_store(g_ota_session.pending_key);
        mbedtls_platform_zeroize(g_ota_session.pending_key, sizeof(g_ota_session.pending_key));
        g_ota_session.pending_key_staged = false;
        if (!stored) {
            return SW_EXEC_ERROR();
        }
        memcpy(res_APDU, new_digest, PQC_OTA_SHA256_SIZE);
        res_APDU_size = PQC_OTA_SHA256_SIZE;
        return SW_OK();
    }
    return SW_INCORRECT_P1P2();
}

static int handle_update_get_key(void) {
    if (apdu.nc != 0u) {
        return SW_WRONG_LENGTH();
    }
    uint8_t *pk = malloc(PQC_OTA_MLDSA87_PK_SIZE);
    if (!pk) {
        return SW_EXEC_ERROR();
    }
    bool provisioned = ota_key_read(pk);
    if (P2(apdu) == 0x00u) {
        memset(res_APDU, 0, 2u + PQC_OTA_SHA256_SIZE);
        if (provisioned) {
            res_APDU[0] = 1u;
            res_APDU[1] = PQC_OTA_MLDSA_LEVEL;
            if (!sha256_bytes(pk, PQC_OTA_MLDSA87_PK_SIZE, res_APDU + 2u)) {
                free(pk);
                return SW_EXEC_ERROR();
            }
        }
        free(pk);
        res_APDU_size = 2u + PQC_OTA_SHA256_SIZE;
        return SW_OK();
    }
    if (P2(apdu) == 0x01u) {
        if (!provisioned) {
            free(pk);
            return SW_REFERENCE_NOT_FOUND();
        }
        res_APDU[0] = PQC_OTA_MLDSA_LEVEL;
        memcpy(res_APDU + 1u, pk, PQC_OTA_MLDSA87_PK_SIZE);
        free(pk);
        res_APDU_size = 1u + PQC_OTA_MLDSA87_PK_SIZE;
        return SW_OK();
    }
    free(pk);
    return SW_INCORRECT_P1P2();
}

int cmd_pqc_update(void) {
    switch (P1(apdu)) {
    case PQC_UPDATE_P1_BEGIN:
        return handle_update_begin();
    case PQC_UPDATE_P1_DATA:
        return handle_update_data();
    case PQC_UPDATE_P1_END:
        return handle_update_end();
    case PQC_UPDATE_P1_ACTIVATE:
        return handle_update_activate();
    case PQC_UPDATE_P1_ABORT:
        return handle_update_abort();
    case PQC_UPDATE_P1_STATUS:
        return handle_update_status();
    case PQC_UPDATE_P1_SET_KEY:
        return handle_update_set_key();
    case PQC_UPDATE_P1_GET_KEY:
        return handle_update_get_key();
    default:
        return SW_INCORRECT_P1P2();
    }
}
