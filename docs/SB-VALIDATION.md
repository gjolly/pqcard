# Phase 2 Secure Boot v2 Validation

- **Issues**: [#23 (SB-01)](https://github.com/gjolly/pqcard/issues/23), [#25 (SB-03)](https://github.com/gjolly/pqcard/issues/25), [#26 (SB-04)](https://github.com/gjolly/pqcard/issues/26), [#27 (SB-05)](https://github.com/gjolly/pqcard/issues/27)
- **Design**: [SECURITY-PLAN.md](SECURITY-PLAN.md), [ONBOARDING.md](ONBOARDING.md)
- **Date**: 2026-12-08

## 1. Phase 2 Security Claim and Residual Risks

- **Claim**: With `SECURE_BOOT_EN=1`, `BLOCK_KEY0` (`SECURE_BOOT_DIGEST0`, write-protected), unused digest slots 1 and 2 revoked (`SECURE_BOOT_KEY_REVOKE1=1`, `SECURE_BOOT_KEY_REVOKE2=1`), `ENABLE_SECURITY_DOWNLOAD=1`, `HARD_DIS_JTAG=1`, `SOFT_DIS_JTAG=1`, and `WR_DIS_RD_DIS=1`:
  - ESP32-S2 ROM only boots second-stage bootloaders signed by the owner's RSA-3072 Secure Boot key.
  - The second-stage bootloader only boots application slots (`ota_0` / `ota_1`) signed by that same RSA-3072 key.
  - The CCID A/B updater (`PQC_UPDATE`) enforces **dual signatures**: ML-DSA-87 manifest authorization at `BEGIN` (before erasing the inactive slot, returning `0x6982` on failure) and RSA-3072 Secure Boot v2 verification inside `esp_ota_end()` at `END` (returning `0x6A80` on failure).
  - `SPI_BOOT_CRYPT_CNT` remains `0` (Flash Encryption stays disabled until Phase 3).
  - `DIS_DOWNLOAD_MODE` is **not** burned (see [SECURITY-PLAN.md](SECURITY-PLAN.md#dis_download_mode-evaluation-sb-07)).
- **Residual risks**:
  - **No Flash Encryption yet**: `part0` metadata, public keys, PIN verifiers, and retry counters remain readable via external SPI flash dump until Phase 3 (`FE-01`–`FE-03`). Private key material remains encrypted under the PIN + `BLOCK_KEY3` (`HMAC_UP`) storage root.
  - **BYOK owner-extraction tradeoff**: Anyone holding `secure_boot_signing_key.pem` (plus an update path) can sign modified firmware. Permanently preventing even the owner from flashing new firmware requires intentionally destroying `secure_boot_signing_key.pem` after lockdown (which permanently freezes the firmware).
  - **No ROM USB recovery on LOLIN S2 Mini**: Enabling `SECURE_BOOT_EN=1` disables the ESP32-S2 ROM USB-OTG download stack. Because the LOLIN S2 Mini does not expose UART0 (`GPIO43`/`GPIO44`) on its castellated pads, CCID `pqcard update` is the only remaining update path without microsoldering.
  - **No hardware anti-rollback**: `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` is intentionally disabled; an attacker with a previously owner-signed vulnerable image and valid ML-DSA-87 manifest could downgrade firmware.

## 2. Observed Error Codes (SB-04)

| Failure Condition | Enforcement Layer | APDU Status Word / UART Output | Slot / Device Impact |
| --- | --- | --- | --- |
| Unsigned app image (with valid ML-DSA-87 manifest) | `pqc_update.c` -> `esp_ota_end()` (`secure_boot_v2`) | `0x6A80` (`SW_WRONG_DATA`); UART: `Secure boot signature verification failed`, `image valid, signature bad` | Active slot unchanged; `otadata` untouched; card remains recoverable via CCID |
| Wrong-RSA-3072-key app image (with valid ML-DSA-87 manifest) | `pqc_update.c` -> `esp_ota_end()` (`secure_boot_v2`) | `0x6A80` (`SW_WRONG_DATA`); UART: `Secure boot signature verification failed` | Active slot unchanged; `otadata` untouched; card remains recoverable via CCID |
| Wrong-ML-DSA-87-key manifest (with valid RSA-3072 app) | `pqc_update.c` `BEGIN` (`PQC_UPDATE_BEGIN`) | `0x6982` (`SW_SECURITY_STATUS_NOT_SATISFIED`) | Rejected **before** erasing inactive OTA slot |
| Wrong-RSA-3072-key app in flash on reboot | Second-stage SBv2 bootloader (`esp_image_verify`) | UART: `Sig block 0 signed with untrusted key`, `Secure Boot V2 verification failed.`, `OTA app partition slot 1 is not bootable` | App refused; bootloader falls back to valid slot or halts |
| Wrong-RSA-3072-key bootloader in flash on reboot | ESP32-S2 ROM bootloader | UART: `secure boot` verification failure | Bootloader refused by ROM |

## 3. Automated Emulated Hardware Validation (ESP32-S2 QEMU + Linux KVM USB/IP)

Executed via:

```sh
nix run .#qemu-ci -- sb
```

(Also included in the default `nix run .#qemu-ci` target run by `.github/workflows/checks.yml`.)

Uses pinned ESP32-S2 QEMU (`bfa3588c4a` with real ESP32-S2 ROM, `esp32s2_hmac`, and persistent 4 KB `nvram.esp32s2.efuse` backing file) and real compiled `PQCARD_LOCKDOWN=1` (`OPENPGP_HMAC_KEY_ID=3`, `CONFIG_SECURE_BOOT_V2_ENABLED=y`) firmware images (`0.5.0`, `0.5.1`, `0.5.2-crash`):

| # | Test Case | Expected Behavior | Observed Result | Status |
| --- | --- | --- | --- | --- |
| 1 | Phase 1 lockdown (`pqcard lockdown --stage phase1 --confirm --build-dir ...`) | Burns `BLOCK_KEY3` (`HMAC_UP`) + `BLOCK_KEY1/2` (`XTS_AES_256_KEY_1/2`), auto-signs SBv2 v1 (`0.5.0`), boots without auto-burning `SECURE_BOOT_EN` or `ENABLE_SECURITY_DOWNLOAD` | `PASS_STAGE_P1` (`secure_boot=disabled digests=0:absent,1:absent,2:absent secure_download=disabled jtag=enabled`) | **PASS** |
| 2 | SSH keygen (slot 0), BOOT-approved sign, ML-DSA-87 `update-key provision` | Keygen/sign succeed under `BLOCK_KEY3`; update key stored in `0x1028` | `PASS_P1_KEY_AND_UPDATE_KEY` | **PASS** |
| 3 | Stage 2a lockdown (`--stage 2a --plan` & `--confirm`) on already-Phase-1-locked board | Burns `BLOCK_KEY0` (`SECURE_BOOT_DIGEST0`, wr/purpose protected, readable), revokes slots 1 & 2, keeps `SECURE_BOOT_EN=0` and `CRYPT_CNT=0`, preserves `part0` | `PASS_STAGE_2A` (`secure_boot=disabled digests=0:present,1:revoked,2:revoked secure_download=disabled jtag=enabled`; slot 0 key survived) | **PASS** |
| 4a | Stage 2a pre-gate: unsigned `0.5.1` (valid ML-DSA-87 manifest) over CCID | `esp_ota_end()` rejects at `END` | `PASS_2A_REJECT_UNSIGNED` (`0x6A80`) | **PASS** |
| 4b | Stage 2a pre-gate: wrong-RSA-key `0.5.1` (valid ML-DSA-87 manifest) over CCID | `esp_ota_end()` rejects at `END` | `PASS_2A_REJECT_WRONG_RSA` (`0x6A80`) | **PASS** |
| 5 | Stage 2b lockdown (`--stage 2b --plan` & `--confirm`) | Single atomic batch burns `DIS_BOOT_REMAP`, `DIS_LEGACY_SPI_BOOT`, `HARD_DIS_JTAG`, `SOFT_DIS_JTAG`, `ENABLE_SECURITY_DOWNLOAD`, `SECURE_BOOT_EN`, `WR_DIS_RD_DIS`; never burns `DIS_DOWNLOAD_MODE` or `CRYPT_CNT` | `PASS_STAGE_2B` (`secure_boot=enabled digests=0:present,1:revoked,2:revoked secure_download=enabled jtag=hard+soft-disabled crypt_cnt=0(disabled)`; slot 0 SSH signing verified) | **PASS** |
| 6a | Post-`SECURE_BOOT_EN=1`: unsigned `0.5.1` (valid ML-DSA-87 manifest) over CCID | `esp_ota_end()` rejects against eFuse `BLOCK_KEY0` | `PASS_2B_REJECT_UNSIGNED` (`0x6A80`) | **PASS** |
| 6b | Post-`SECURE_BOOT_EN=1`: wrong-RSA-key `0.5.1` (valid ML-DSA-87 manifest) over CCID | `esp_ota_end()` rejects against eFuse `BLOCK_KEY0` | `PASS_2B_REJECT_WRONG_RSA` (`0x6A80`) | **PASS** |
| 6c | Post-`SECURE_BOOT_EN=1`: wrong-ML-DSA-87-key `0.5.1` (valid RSA-3072 signature) over CCID | `PQC_UPDATE_BEGIN` rejects before erasing inactive slot | `PASS_2B_REJECT_WRONG_MLDSA` (`0x6982`) | **PASS** |
| 7 | Post-`SECURE_BOOT_EN=1`: dual-signed CCID A/B OTA (`0.5.0 -> 0.5.1`) | Switches `ota_0 -> ota_1`, ROM + SBv2 bootloader verify & boot `0.5.1`, self-test confirms (`boot=confirmed`), slot 0 SSH signing survives | `PASS_2B_OTA_SWITCH` (`slot=1 boot=confirmed ver='0.5.1'`) | **PASS** |
| 8 | Post-`SECURE_BOOT_EN=1`: dual-signed crash image (`0.5.2-crash`, `PQCARD_TEST_CRASH_ON_BOOT=1`) | Bootloader automatically rolls back to `slot=1` (`0.5.1`); slot 0 SSH signing survives | `PASS_2B_CRASH_ROLLBACK` | **PASS** |
| 9a | Post-`SECURE_BOOT_EN=1`: wrong-RSA-key app in flash on reboot | Second-stage SBv2 bootloader rejects app | `PASS_BOOTLOADER_REJECT_WRONG_RSA_APP` (`Secure Boot V2 verification failed`) | **PASS** |
| 9b | Post-`SECURE_BOOT_EN=1`: wrong-RSA-key bootloader in flash on reboot | ESP32-S2 ROM rejects bootloader | `PASS_ROM_REJECT_WRONG_RSA_BOOTLOADER` (`secure boot`) | **PASS** |

## 4. Physical LOLIN S2 Mini Validation Checklist (Pending Hardware)

Execute on the Phase-1-locked LOLIN S2 Mini (`80:65:99:4f:3d:88`) only after `FE-02` (#31, marking `part0` `encrypted` in `partitions.csv`) is also landed and verified:

1. Enter USB ROM download mode (hold **BOOT**, tap **RST**, release **BOOT**).
2. Stage 2a dry-run:
   ```sh
   pqcard lockdown --keys pqcard-keys-80:65:99:4f:3d:88.tar.age --port /dev/ttyACM0 \
     --build-dir pico-openpgp/build-lockdown --stage 2a --plan
   ```
3. Stage 2a burn & signed firmware rehearsal (`SECURE_BOOT_EN=0`):
   ```sh
   pqcard lockdown --keys pqcard-keys-80:65:99:4f:3d:88.tar.age --port /dev/ttyACM0 \
     --build-dir pico-openpgp/build-lockdown --stage 2a --confirm --serial 80:65:99:4f:3d:88
   ```
4. Tap **RST**, verify `pqcard status` (`secure_boot=disabled digests=0:present,1:revoked,2:revoked`), confirm unsigned/wrong-RSA-key CCID updates fail with `0x6A80`, and confirm a dual-signed `pqcard update` succeeds.
5. Re-enter USB ROM download mode for Stage 2b (irreversible):
   ```sh
   pqcard lockdown --keys pqcard-keys-80:65:99:4f:3d:88.tar.age --port /dev/ttyACM0 --stage 2b --plan
   pqcard lockdown --keys pqcard-keys-80:65:99:4f:3d:88.tar.age --port /dev/ttyACM0 --stage 2b --confirm --serial 80:65:99:4f:3d:88
   ```
6. Tap **RST**, verify `pqcard status` (`secure_boot=enabled digests=0:present,1:revoked,2:revoked secure_download=enabled jtag=hard+soft-disabled crypt_cnt=0(disabled)`), verify CCID rejection of unsigned / wrong-RSA / wrong-ML-DSA images, verify dual-signed CCID OTA across A/B slots, verify crash rollback, and confirm SSH signing + `part0` key persistence.
