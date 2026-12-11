#include "sdkconfig.h"

#if defined(CONFIG_SECURE_BOOT_V2_ENABLED) || defined(CONFIG_SECURE_FLASH_ENC_ENABLED)

#include "esp_err.h"
#include "esp_log.h"

static const char *TAG = "pqcard_sb";

#ifdef CONFIG_SECURE_BOOT_V2_ENABLED
#include "esp_image_format.h"
#include "esp_secure_boot.h"

/*
 * PQCARD never auto-burns eFuses from the bootloader on first boot (SB-01 /
 * FE-02). Initial eFuse provisioning is performed explicitly by the host via
 * `pqcard lockdown`.
 *
 * When SECURE_BOOT_EN is already 1, stock esp_secure_boot_v2_permanently_enable
 * is a no-op returning ESP_OK (all signature verification has already been
 * enforced by ROM for the bootloader and by esp_image_verify for the app).
 * When SECURE_BOOT_EN is 0, refusing auto-burn prevents the bootloader from
 * burning eFuses unexpectedly.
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

#ifdef CONFIG_SECURE_FLASH_ENC_ENABLED
#include "esp_flash_encrypt.h"

/*
 * In Release Flash Encryption mode, ESP-IDF's Kconfig does not allow selecting
 * CONFIG_SECURE_FLASH_REQUIRE_ALREADY_ENABLED. Wrapping esp_flash_encrypt_init
 * enforces the same invariant: the bootloader never auto-generates an FE key,
 * never encrypts flash in-place, and never burns SPI_BOOT_CRYPT_CNT. Host
 * `pqcard lockdown --confirm` pre-encrypts flash with the owner's BYOK key and
 * burns SPI_BOOT_CRYPT_CNT=7 atomically.
 */
esp_err_t __wrap_esp_flash_encrypt_init(void);

esp_err_t __wrap_esp_flash_encrypt_init(void) {
    if (esp_flash_encryption_enabled()) {
        return ESP_OK;
    }
    ESP_LOGE(TAG, "Flash Encryption eFuse (SPI_BOOT_CRYPT_CNT) not enabled yet; "
                  "refusing bootloader auto-burn (use pqcard lockdown)");
    return ESP_ERR_INVALID_STATE;
}
#endif

#endif
