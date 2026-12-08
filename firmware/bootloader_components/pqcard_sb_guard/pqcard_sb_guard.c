#include "sdkconfig.h"

#ifdef CONFIG_SECURE_BOOT_V2_ENABLED

#include "esp_err.h"
#include "esp_image_format.h"
#include "esp_log.h"
#include "esp_secure_boot.h"

static const char *TAG = "pqcard_sb";

/*
 * PQCARD never auto-burns eFuses from the bootloader on first boot (SB-01 /
 * SB-03). All eFuse writes are performed explicitly by the host via
 * `pqcard lockdown`.
 *
 * When SECURE_BOOT_EN is already 1, stock esp_secure_boot_v2_permanently_enable
 * is a no-op returning ESP_OK (all signature verification has already been
 * enforced by ROM for the bootloader and by esp_image_verify for the app).
 * When SECURE_BOOT_EN is 0 (Phase 1 or Stage 2a pre-gate rehearsal), skipping
 * the auto-burn lets the signed lockdown image boot and verify signatures
 * without prematurely burning SECURE_BOOT_EN or disabling USB ROM download.
 */
esp_err_t __wrap_esp_secure_boot_v2_permanently_enable(const esp_image_metadata_t *image_data);

esp_err_t __wrap_esp_secure_boot_v2_permanently_enable(const esp_image_metadata_t *image_data) {
    (void)image_data;
    if (esp_secure_boot_enabled()) {
        return ESP_OK;
    }
    ESP_LOGI(TAG, "Secure Boot v2 eFuse not enabled yet; skipping bootloader auto-burn "
                  "(use pqcard lockdown)");
    return ESP_OK;
}

#endif
