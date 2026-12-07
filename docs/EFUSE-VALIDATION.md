# Phase 1 HMAC eFuse Provisioning & Lockdown Validation

- **Issues**: [#18 (EFU-01)](https://github.com/gjolly/pqcard/issues/18), [#19 (EFU-02)](https://github.com/gjolly/pqcard/issues/19), [#20 (EFU-03)](https://github.com/gjolly/pqcard/issues/20), [#21 (EFU-04)](https://github.com/gjolly/pqcard/issues/21), [#22 (EFU-05)](https://github.com/gjolly/pqcard/issues/22)
- **Design**: [SECURITY-PLAN.md](SECURITY-PLAN.md)
- **Date**: 2026-12-07

## 1. Phase 1 Security Claim and Non-Claim

- **Claim**: With `PQCARD_LOCKDOWN=1` (`OPENPGP_HMAC_KEY_ID=3`), the on-chip storage root (`kbase`) is derived from a read-, write-, and purpose-protected `HMAC_UP` key in `BLOCK_KEY3` instead of the public chip serial. A raw flash dump of `part0` alone does not allow offline PIN brute force.
- **Explicit Non-Claim**: **Phase 1 is NOT protection against attacker-controlled firmware or code execution.** While `SECURE_BOOT_EN=0`, an attacker with physical ROM download access can flash arbitrary firmware, call `esp_hmac_calculate()` on `BLOCK_KEY3`, derive `_otp_key_1`, and brute-force the PIN offline. Full code-execution protection requires Phase 2 Secure Boot (`SB-01`–`SB-07`).

## 2. Verified ESP32-S2 eFuse Block Map

Enforced at CMake configure time (`pico-openpgp/CMakeLists.txt`), C compile time (`firmware/sdk-efuse.patch`), and host lockdown pre-flight (`host/src/pqcard/lockdown.py` / `host/src/pqcard/keys.py`):

| Block | Purpose | Protection | Phase 1 State | Notes |
| --- | --- | --- | --- | --- |
| `BLOCK_KEY0` | `SECURE_BOOT_DIGEST0` | write-protected (Phase 2) | **Untouched** | Reserved for owner RSA-3072 digest in SB-03 (#25). |
| `BLOCK_KEY1` | `XTS_AES_256_KEY_1` | read + write + purpose | **Burned & protected** | First 32 B of `flash_encryption_key.bin`; inert while `SPI_BOOT_CRYPT_CNT=0`. |
| `BLOCK_KEY2` | `XTS_AES_256_KEY_2` | read + write + purpose | **Burned & protected** | Second 32 B of `flash_encryption_key.bin`; inert while `SPI_BOOT_CRYPT_CNT=0`. |
| `BLOCK_KEY3` | `HMAC_UP` | read + write + purpose | **Burned & protected** | Fresh random 32 B per-chip storage root (`OPENPGP_HMAC_KEY_ID=3`). |
| `BLOCK_KEY4` | unused (`USER`) | none | **Untouched** | Do not assign a purpose. |
| `BLOCK_KEY5` | unused (`USER`) | none | **Untouched** | Do not assign a purpose. |
| `SPI_BOOT_CRYPT_CNT` | flash encryption counter | — | **`0` (disabled)** | Must remain even (`0`); FE is never enabled in Phase 1. |
| `SECURE_BOOT_EN` | secure boot enable | — | **`0` (disabled)** | Deferred to Phase 2 (`SB-03` / `SB-05`). |

## 3. Key-Loss Consequences

- **Hardware failure / lost chip**: The 32-byte `HMAC_UP` key in `BLOCK_KEY3` is generated randomly at lockdown time, read-protected in silicon, and never stored off-chip. Any SSH key generated on-card (`pqcard keygen`) is permanently unrecoverable if the chip is lost or damaged. Always keep an offline recovery path (e.g., a second card or offline SSH recovery key).
- **Wiping `part0` during lockdown**: Switching from software-rooted storage to `HMAC_UP` (`pqcard lockdown --confirm`) erases `part0` (`0x200000`, 1 MiB) so stale software-rooted records cannot persist. Back up or re-enroll any pre-existing SSH keys before running `--confirm`.
- **Lost offline `KeyBundle` (`.tar.age` or `age` passphrase/identity)**:
  - Losing `update_signing_key.pem` prevents signing future ML-DSA-87 CCID OTA updates or rotating the on-device update key (`0x1028`).
  - Losing `secure_boot_signing_key.pem` (once Phase 2 Secure Boot is enabled) prevents signing future bootable firmware images for that device.
  - Losing `flash_encryption_key.bin` prevents pre-encrypting recovery images if Phase 3 Flash Encryption is ever enabled later.
- **Handover / soft reset (`pqcard reset` / `pqcard delete --all`)**: Requires Admin PIN (PW3) and explicit confirmation (`--yes` non-interactively). Deletes all occupied SSH key slots (`0..7`), while preserving PW1/PW3 PINs, retry counters, and the on-device ML-DSA-87 OTA update key (`0x1028`).

## 4. Automated Emulated Hardware Validation (ESP32-S2 QEMU + Linux KVM USB/IP)

Executed via:

```sh
nix run .#qemu-ci -- efuse
```

(Also included in the default `nix run .#qemu-ci` target run by `.github/workflows/checks.yml`.)

Uses pinned ESP32-S2 QEMU (`b1607a44f8` with `esp32s2_hmac` and persistent 4 KB `nvram.esp32s2.efuse` backing file) and real compiled `soft` and `PQCARD_LOCKDOWN=1` (`OPENPGP_HMAC_KEY_ID=3`) ESP32-S2 firmware images:

| # | Test Case | Expected Behavior | Observed Result | Status |
| --- | --- | --- | --- | --- |
| 0 | Unprovisioned `PQCARD_LOCKDOWN=1` boot on zeroed `efuse.bin` | `otp_platform_init()` aborts with `ESP_ERR_INVALID_STATE` | `PASS_UNPROVISIONED_REJECTED` (`ESP_ERR_INVALID_STATE` on UART0) | **PASS** |
| 1 | Unprovisioned `soft` firmware `pqcard status` + seed `part0` slot 0 | `build=soft hmac_key_id=none`, `BLOCK_KEY3:USER(none)`, `BLOCK_KEY1/2:USER(none)`, `crypt_cnt=0(disabled)`, `secure_boot=disabled`, `secure_download=disabled jtag=enabled` | Exact match; seeded `pre-lockdown` key in slot 0 | **PASS** |
| 2 | `pqcard keys init` / `pack` / `unpack` (`age`) | Round-trip encrypted `.tar.age` bundle matches `device.json` byte-for-byte | `PASS_KEYS_AGE` | **PASS** |
| 3 | `pqcard lockdown --plan` + refusal cases (wrong `--serial`, wrong `--confirm-phrase`) | `--plan` prints full plan without burning; refusals exit non-zero; `efuse.bin` unchanged | `PASS_LOCKDOWN_PLAN`, `PASS_LOCKDOWN_REFUSALS` | **PASS** |
| 4 | `pqcard lockdown --confirm` with `.tar.age` bundle + `PQCARD_LOCKDOWN=1` build | Single-batch `espefuse burn-key` (`BLOCK_KEY3` `HMAC_UP`, `BLOCK_KEY1/2` `XTS_AES_256_KEY_1/2`), `CRYPT_CNT=0`, `esptool erase-region 0x200000 0x100000`, `esptool write-flash` | `PASS_LOCKDOWN_CONFIRM`; `efuse.bin` SHA-256 updated (`ad7facb2586f -> 7484692330e0`) | **PASS** |
| 5 | Lockdown CCID `pqcard status` + `part0` wipe verification | `build=lockdown hmac_key_id=3`, `BLOCK_KEY3:HMAC_UP(rd,wr,purpose)`, `BLOCK_KEY1/2:XTS_AES_256_KEY_1/2(rd,wr,purpose)`, `crypt_cnt=0(disabled)`, pre-lockdown slot 0 erased | `PASS_LOCKDOWN_STATUS`, `PASS_PART0_WIPED` | **PASS** |
| 6 | Host scenarios under `HMAC_UP`: `keygen` (slot 0), `import` P-521 (slot 1), `list`, `pubkey`, `pin change --pin pw1`, `pqcard-agent` + BOOT-approved sign & verify | All operations succeed using changed PW1 (`654321`) and `BLOCK_KEY3` storage root | `PASS_PIN_CHANGE`, `PASS_HMAC_SIGN` (`Good "file" signature`) | **PASS** |
| 7 | Cold reboot (`RELAUNCH`) persistence under `BLOCK_KEY3` `HMAC_UP` | Slot 0 & slot 1 public keys match byte-for-byte; BOOT-approved sign with changed PW1 succeeds | `PASS_REBOOT_PERSISTENCE` | **PASS** |
| 8 | ML-DSA-87 `update-key provision` + PW3 soft reset (`pqcard reset`) | Wrong PW3 rejected (`63C2`, `pw3_retries=2`), confirmation refusal leaves keys intact; valid `reset --yes` deletes slots 0 & 1, restores `pw3_retries=3`, preserves PW1/PW3 and ML-DSA-87 update key (`0x1028`), post-reset keygen + BOOT sign succeeds | `PASS_SOFT_RESET`, `PASS_POST_RESET_USABLE` | **PASS** |

## 5. Host, CBMC, and Static Analysis Gate

Executed via `nix run .#check`:

- **Host suite (`host/tests/`)**: 128 passed (`test_cli.py`, `test_lockdown.py`, plus existing suites), Ruff + mypy strict clean.
- **CBMC (`tools/cbmc.sh`)**: `VERIFICATION SUCCESSFUL` on all 9 APDU/OTA/status bounds helpers (including `pqc_status_response_size`).
- **Firmware builds & static analysis (`tools/check.sh` / `tools/static_analysis.py`)**: Clean `soft`, `efuse` (`OPENPGP_HMAC_KEY_ID=0`), and `lockdown` (`PQCARD_LOCKDOWN=1`, `OPENPGP_HMAC_KEY_ID=3`) builds; all pass ADR-001 4 KB signature headroom checks (bootloader `27,616 / 61,440 B`, app `588,480 / 1,048,576 B`) and GCC strict / `-fanalyzer` / Espressif `clang-tidy`.

## 6. Physical LOLIN S2 Mini Validation Results

- **Date**: 2026-12-07
- **Hardware**: LOLIN S2 Mini (`ESP32-S2FNR2`, MAC `80:65:99:4f:3d:88`)
- **Firmware**: `PQCARD_LOCKDOWN=1` (`OPENPGP_HMAC_KEY_ID=3`), bootloader `27,616 / 61,440 B`, app `588,480 / 1,048,576 B` (with 4 KB signature headroom)

| Step | Action | Observed Result | Status |
| --- | --- | --- | --- |
| 1 | `pqcard lockdown --keys pqcard-keys-80:65:99:4f:3d:88.tar.age --port /dev/ttyACM0 --build-dir pico-openpgp/build-lockdown --plan` | Matched MAC `80:65:99:4f:3d:88`, `CRYPT_CNT: 0`, `SECURE_BOOT: disabled`, `BLOCK_KEY1`–`BLOCK_KEY3` virgin; dry-run modified nothing | **PASS** |
| 2 | `pqcard lockdown --confirm --serial 80:65:99:4f:3d:88` + manual `RST` tap to exit ROM download mode | Burned & protected `BLOCK_KEY3` (`HMAC_UP`), `BLOCK_KEY1`/`BLOCK_KEY2` (`XTS_AES_256_KEY_1/2`), verified `CRYPT_CNT=0`, wiped `part0`, flashed `PQCARD_LOCKDOWN=1` | **PASS** |
| 3 | Post-reboot `pqcard status` over USB CCID | `build=lockdown hmac_key_id=3`, `hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)`, `fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)`, `crypt_cnt=0(disabled)`, `secure_boot=disabled digests=0:absent,1:absent,2:absent`, `secure_download=disabled jtag=enabled` | **PASS** |
