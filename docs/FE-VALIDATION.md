# Unified Flash Encryption + Secure Boot v2 Validation Record (FE-02 / FE-04 / FE-05)

This document records the build, static-analysis, and end-to-end QEMU validation results for unified all-or-nothing lockdown (HMAC eFuse root + RSA-3072 Secure Boot v2 + Release XTS-AES-256 Flash Encryption) and the physical LOLIN S2 Mini validation checklist.

## 1. Configuration and Build Verification (`nix run .#check`)

- **Lockdown build (`PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3`)**:
  - `CONFIG_SECURE_BOOT=y`, `CONFIG_SECURE_BOOT_V2_ENABLED=y`, `CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES=n`
  - `CONFIG_SECURE_FLASH_ENC_ENABLED=y`, `CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y`, `CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y`
  - `part0` marked `encrypted` in `pico-keys-sdk/config/esp32/partitions.csv` (`firmware/sdk.patch`)
  - Bootloader auto-burn hooks (`esp_secure_boot_v2_permanently_enable` and `esp_flash_encrypt_init`) guarded by `firmware/bootloader_components/pqcard_sb_guard`
  - `soft` and `efuse` builds remain unsigned and unencrypted (`CONFIG_SECURE_BOOT` and `CONFIG_SECURE_FLASH_ENC_ENABLED` rejected at compile time)
- **Signed image size budgets**:
  - `bootloader-signed.bin`: `40,960 / 61,440 B` (20,480 B free before partition table at `0x10000`)
  - `pico_openpgp-signed.bin`: `659,456 / 1,048,576 B` (389,120 B free in 1 MiB OTA slot)
- **Host & static analysis**:
  - Ruff, mypy strict (Python 3.10), type-ignore policy, 134 pytest unit/integration tests (including unified `pqcard lockdown` and `pqcard export --encrypt` round-trip tests), clang-format, CBMC (all 9 APDU/OTA bounds helpers), GCC strict, GCC `-fanalyzer`, and Espressif `clang-tidy` across `soft`, `efuse`, and `lockdown` builds.

## 2. Headless ESP32-S2 QEMU E2E Validation (`nix run .#qemu-ci -- fe`)

Validated against pinned `gjolly/qemu` revision `3c4c15f76036a57838a2c2560573c4dbfb1b776f` (`esp-develop`, including ESP32-S2 XTS-AES Flash Encryption emulation from `gjolly/qemu#4`) with real ESP32-S2 ROM, persistent 4 KB `efuse.bin`, and Linux KVM USB/IP CCID:

| # | Scenario / Assertion | Result |
|---|---|---|
| 1 | **Scenario A — Virgin board unified lockdown**: `pqcard lockdown --plan` (read-only) + `--confirm` (single all-or-nothing session burning `BLOCK_KEY3/1/2`, `BLOCK_KEY0` + revoking slots 1 & 2, erasing `part0`, signing + XTS-AES-256 pre-encrypting and flashing all 4 images, burning atomic activation batch with `SPI_BOOT_CRYPT_CNT=7`, `SECURE_BOOT_EN=1`, `ENABLE_SECURITY_DOWNLOAD=1`, `HARD/SOFT_DIS_JTAG=1`, `DIS_DOWNLOAD_MANUAL_ENCRYPT=1`, `DIS_DOWNLOAD_ICACHE/DCACHE=1`, `DIS_BOOT_REMAP=1`, `DIS_LEGACY_SPI_BOOT=1`, `WR_DIS_RD_DIS=1`; never `DIS_DOWNLOAD_MODE`) | **PASS** |
| 2 | **Post-lockdown `pqcard status`**: reports `build=lockdown hmac_key_id=3`, `hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)`, `fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose)`, `fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)`, `crypt_cnt=7(enabled)`, `secure_boot=enabled digests=0:present,1:revoked,2:revoked`, `secure_download=enabled jtag=hard+soft-disabled` | **PASS** |
| 3 | **Encrypted `part0` operations & persistence**: `pqcard keygen` (slot 0 `ssh-mldsa44-ed25519`), `pqcard import` (slot 1 `ecdsa-sha2-nistp521`), `pqcard pin change`, BOOT-approved `ssh-keygen -Y sign` + `verify`, and full reboot persistence on encrypted `part0` | **PASS** |
| 4 | **Post-lockdown negative CCID OTA checks**: unsigned v2 app (`0x6A80` at `END`), wrong-RSA v2 app (`0x6A80` at `END`), wrong-ML-DSA-87 v2 app (`0x6982` at `BEGIN` before slot erase) | **PASS** |
| 5 | **Post-lockdown dual-signed CCID A/B OTA (`0.6.0 -> 0.6.1`)**: plaintext dual-signed image streamed over CCID, encrypted in hardware by `esp_ota_write()`, rebooted into slot 1 (`confirmed`), and post-OTA SSH signing verified | **PASS** |
| 6 | **Post-lockdown crash rollback (`0.6.1 -> 0.6.2-crash -> 0.6.1`)**: automatic bootloader rollback to slot 1 (`0.6.1`) and post-rollback SSH signing verified | **PASS** |
| 7 | **Raw flash ciphertext inspection**: `bootloader` (`0x1000`), `partition-table` (`0x10000`), `ota_0` (`0x20000`), `ota_1` (`0x300000`), and `part0` (`0x200000`) verified encrypted at rest (no plaintext `0xE9`/`0xAA50` magics, version strings, or SSH comments); `espsecure decrypt-flash-data --aes-xts` on `ota_1` recovers valid `0.6.1` app image | **PASS** |
| 8 | **`pqcard export --encrypt` QEMU boot verification**: exported `.enc.bin` artifacts merged via `esptool merge-bin @flash_args` boot cleanly in QEMU under post-lockdown `efuse.bin` | **PASS** |
| 9 | **Bootloader & ROM wrong-RSA rejection under active FE + SBv2**: pre-encrypted wrong-RSA-key app rejected by SBv2 bootloader; pre-encrypted wrong-RSA-key bootloader rejected by ESP32-S2 ROM | **PASS** |
| 10 | **Scenario B — Already-Phase-1-locked board upgrade**: board with `BLOCK_KEY1`–`BLOCK_KEY3` pre-burned & locked, `BLOCK_KEY0` virgin, `SPI_BOOT_CRYPT_CNT=0`, `SECURE_BOOT_EN=0` -> `pqcard lockdown --plan` (confirms Phase 1 blocks untouched) + single `--confirm` -> post-reboot `pqcard status` (`crypt_cnt=7(enabled)`, `secure_boot=enabled`), `part0` wiped, keygen + BOOT-approved signing verified on encrypted `part0` | **PASS** |

## 3. Physical LOLIN S2 Mini Validation (`80:65:99:4f:3d:88`)

Executed on physical LOLIN S2 Mini (`80:65:99:4f:3d:88`, previously Phase-1-locked) without UART:

- [x] Put board `80:65:99:4f:3d:88` into USB ROM download mode (`/dev/ttyACM0`).
- [x] Ran `pqcard lockdown --keys pqcard-keys-80:65:99:4f:3d:88.tar.age --port /dev/ttyACM0 --build-dir build-lockdown-v0.6.0 --plan` and verified `Board state: Phase-1-locked (BLOCK_KEY1..3 locked)`, `CRYPT_CNT: 0 -> 7`, `SECURE_BOOT: disabled -> enabled`, `DIS_DOWNLOAD_MODE is NOT burned`.
- [x] Ran `pqcard lockdown --confirm --serial 80:65:99:4f:3d:88`, typed `LOCKDOWN 80:65:99:4f:3d:88`, and pressed **RST** when prompted. Pre-activation summary confirmed `SB0 (BLOCK_KEY0): purpose=SECURE_BOOT_DIGEST0 rd_dis=False wr_dis=True purpose_wr_dis=True`, `HMAC`/`FE1`/`FE2` rd/wr/purpose protected, and `REVOKE=(0, 1, 1)`.
- [x] Verified post-reboot `pqcard status` over CCID:
  ```text
  version=1 slots=8 pw1_retries=3 pw3_retries=3
  levels=44,65,87
  build=lockdown hmac_key_id=3
  hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)
  fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)
  crypt_cnt=7(enabled)
  secure_boot=enabled digests=0:present,1:revoked,2:revoked
  secure_download=enabled jtag=hard+soft-disabled
  ```
- [x] Provisioned ML-DSA-87 update key (`pqcard update-key provision`) on encrypted `part0`.
- [x] Verified post-lockdown dual-signed CCID A/B OTA (`pqcard update`) without UART:
  ```text
  Updated slot 0 -> 1 (0.6.0 -> 0.6.0, boot=confirmed, 659456 bytes in 13.5s)
  ```
- [x] Imported an SSH key onto encrypted `part0` before `pqcard update`, confirmed it survived the `slot 0 -> 1` OTA switch + reboot, and verified signing works post-OTA.
