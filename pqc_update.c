/* SPDX-License-Identifier: AGPL-3.0-only */
#include "pqc_update.h"

#include <stdio.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "files.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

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
} pqc_ota_session_t;

static pqc_ota_session_t g_ota_session = {0};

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

static bool ota_key_is_provisioned(void) {
    file_t *ef = file_search_by_fid(PQC_OTA_KEY_FID, NULL, SPECIFY_EF);
    return file_has_data(ef) && file_get_size(ef) == PQC_OTA_KEY_RECORD_SIZE;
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
    g_ota_session.state = PQC_OTA_STATE_IDLE;
    g_ota_session.target_part = NULL;
    g_ota_session.expected_size = 0u;
    g_ota_session.bytes_written = 0u;
    g_ota_session.last_error = saved_err;
}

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
    esp_err_t err = esp_ota_get_state_partition(running, &ota_state);
    if (err == ESP_OK && ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
        esp_err_t confirm_err = esp_ota_mark_app_valid_cancel_rollback();
        if (confirm_err == ESP_OK) {
            printf("PQCARD OTA self-test passed: confirmed slot %u\r\n", (unsigned)slot_index_for_partition(running));
        }
        else {
            printf("PQCARD OTA confirm failed: 0x%x\r\n", (unsigned)confirm_err);
        }
    }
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
