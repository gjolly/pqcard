# CCID A/B Firmware Update Protocol, Partition Layout, Recovery, and Residual Risks

- **Issue**: [#17 (OTA-09)](https://github.com/gjolly/pqcard/issues/17)
- **Design ADR**: [ADR-001](ADR-001-CCID-OTA.md)
- **Validation Matrix**: [OTA-VALIDATION.md](OTA-VALIDATION.md)

This document is the developer-facing reference for PQCARD's application-level USB CCID A/B firmware update protocol.

## 1. Partition Layout (4 MB Flash)

The legacy single `factory` partition is removed. `part0` remains fixed at `0x200000` so OpenPGP and PQCARD key material survives layout upgrades and OTA updates untouched.

| Region / Partition | Type | SubType | Offset | Size | End | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| *(bootloader)* | — | — | `0x001000` | max `0x0F000` (60 KB) | `0x010000` | ~27.5 KB with 4 KB RSA-3072 sig headroom (62% free) |
| *(partition table)* | — | — | `0x010000` | `0x01000` (4 KB) | `0x011000` | `CONFIG_PARTITION_TABLE_OFFSET=0x10000` |
| `nvs` | `data` | `nvs` | `0x011000` | `0x06000` (24 KB) | `0x017000` | Unchanged |
| `phy_init` | `data` | `phy` | `0x017000` | `0x01000` (4 KB) | `0x018000` | Unchanged |
| `otadata` | `data` | `ota` | `0x018000` | `0x02000` (8 KB) | `0x01A000` | Two 4 KB sectors; empty `0xFF` boots `ota_0` |
| `ota_0` | `app` | `ota_0` | `0x020000` | `0x100000` (1 MB) | `0x120000` | 64 KB aligned; ~587 KB with 4 KB sig headroom (44% free) |
| *(unallocated)* | — | — | `0x120000` | `0x0E0000` (896 KB) | `0x200000` | Reserved |
| `part0` | `0x40` | `0x01` | `0x200000` | `0x100000` (1 MB) | `0x300000` | Unmoved key store (OpenPGP + PQCARD + `0x1028` OTA key) |
| `ota_1` | `app` | `ota_1` | `0x300000` | `0x100000` (1 MB) | `0x400000` | 64 KB aligned; equal 1 MB slot |

Build-time checks in `firmware/build.sh` fail the build if `bootloader.bin + 4096 B > 0xF000` or `pico_openpgp.bin + 4096 B > 0x100000`.

## 2. APDU Framing and `INS_PQC_UPDATE` (`0x74`) Sequence

### Transport Limits

- Firmware CCID buffer: `USB_BUFFER_SIZE = 5120` bytes (`dwMaxCCIDMessageLength = 5120`, `dwFeatures = 0x40840`).
- Max CCID APDU frame: `5110` bytes (`USB_BUFFER_SIZE - 10` CCID header).
- Max ISO 7816-4 extended APDU payload (`Lc`): `5101` bytes (`5110 - 9` bytes header/Lc/Le).
- Data chunk size: `4096` bytes (`4096 + 4` B offset = `4100` B payload, aligned to ESP32 flash sectors).
- Measured transfer time in ESP32-S2 QEMU over USB/IP CCID: **~13.9 s** for a 589,824-byte signed image.

### Subcommands (`CLA=0x00`, `INS=0x74`)

| `P1` | `P2` | Subcommand | PW3 | Request Data | Response Data |
| --- | --- | --- | --- | --- | --- |
| `0x01` | `0x00` | `BEGIN` | Yes | `manifest(120) \|\| mldsa87_sig(4627)` (`4747` B) | `target_slot(1) \|\| max_chunk(2 BE) \|\| slot_size(4 BE)` (`7` B) |
| `0x02` | `0x00` | `DATA` | Yes | `offset(4 BE) \|\| chunk(1..4096)` | `next_offset(4 BE)` (`4` B) |
| `0x03` | `0x00` | `END` | Yes | empty | `image_sha256(32)` (`32` B) |
| `0x04` | `0x00` | `ACTIVATE` | Yes | empty | empty (`0x9000`, then delayed `esp_restart()`) |
| `0x05` | `0x00` | `ABORT` | Yes | empty | empty |
| `0x06` | `0x00` | `STATUS` | No | empty | `51`-byte status struct |
| `0x07` | `0x00` | `SET_KEY` (initial / stage) | Yes | `level=87(1) \|\| pk(2592)` (`2593` B) | `sha256(pk)` (`32` B) |
| `0x07` | `0x01` | `SET_KEY` (commit rotation) | Yes | `mldsa87_rot_sig(4627)` (`4627` B) | `sha256(new_pk)` (`32` B) |
| `0x08` | `0x00` | `GET_KEY` (fingerprint) | No | empty | `provisioned(1) \|\| level(1) \|\| sha256(pk)(32)` (`34` B) |
| `0x08` | `0x01` | `GET_KEY` (full key) | No | empty | `level(1) \|\| pk(2592)` (`2593` B) |

### Canonical Manifest v1 (`120` bytes, big-endian)

Signed with pure FIPS 204 ML-DSA-87 using context string `"pqcard-ota-manifest-v1"` (22 bytes):

`magic("PQCOTA01", 8) || version(1) || level(87) || reserved(0x0000, 2) || target_id("esp32s2-pqcard\0\0", 16) || app_version(NUL-padded ASCII, 32) || security_version(u32 BE) || image_size(u32 BE) || image_sha256(32) || flags(0, u32 BE) || nonce(16)`.

Rotation statement (`44` bytes), signed by the current update key with context string `"pqcard-ota-rotate-v1"` (20 bytes):

`magic("PQCOTAROT01", 11) || new_level(87) || sha256(new_pk)(32)`.

### Status Words

| SW | Meaning |
| --- | --- |
| `0x9000` | Success |
| `0x6982` | Security status not satisfied: PW3 not verified, or ML-DSA-87 manifest/rotation signature invalid |
| `0x6985` | Conditions not satisfied: wrong OTA session state, no update key provisioned, or rotation not staged |
| `0x6A80` | Wrong data: malformed manifest, unsupported target/version/flags, offset/bounds error, SHA-256 mismatch, or `esp_ota_end()` verification failure |
| `0x6700` | Wrong length: APDU `Lc` does not match subcommand or chunk > 4096 B |
| `0x6A86` | Incorrect `P1`/`P2` |
| `0x6A88` | Referenced data not found (`GET_KEY P2=0x01` when unprovisioned) |
| `0x6400` / `0x6F00` | Execution / flash / `esp_ota_write` error (session aborted) |

## 3. PW3 Gating and Verification Pipeline

1. **PW3 authentication**: All mutating subcommands (`BEGIN`, `DATA`, `END`, `ACTIVATE`, `ABORT`, `SET_KEY`) require `VERIFY PW3` (`00 20 00 83`). Failed PW3 attempts decrement the standard OpenPGP 3-retry counter (`0x63Cx`). `STATUS` and `GET_KEY` are read-only.
2. **Pre-erase ML-DSA-87 check (`BEGIN`)**: Firmware parses the 120-byte canonical manifest, checks `security_version >= PQCARD_SECURITY_VERSION` and `0 < image_size <= next_slot.size`, and verifies the ML-DSA-87 signature against the provisioned key in `0x1028` **before** calling `esp_ota_begin()`. Unauthorized requests never erase the inactive flash slot.
3. **Streamed integrity (`DATA` + `END`)**: `DATA` enforces monotonic `offset == bytes_written`, `1 <= chunk <= 4096`, and `bytes_written + chunk <= expected_size` (verified with CBMC). `END` verifies `bytes_written == expected_size`, constant-time compares the incremental SHA-256 against `manifest.image_sha256`, and calls `esp_ota_end()` (verifying ESP-IDF image structure, SHA-256 checksum, and RSA-3072 Secure Boot v2 signature when enabled).
4. **Activation and bootloader verification**: `ACTIVATE` calls `esp_ota_set_boot_partition()` only from `VERIFIED` state, returns `0x9000`, and schedules `esp_restart()` (~150 ms later). On boot, the second-stage bootloader verifies the image (and RSA-3072 signature when Secure Boot is enabled) before jumping to it.

## 4. Power-Loss Safety, Rollback, and Failure/Recovery Flows

`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` is enabled in `sdkconfig.defaults`.

- **Startup self-test**: On boot, after `otp_init()`, `low_flash_init()`, `file_scan_flash()`, `tinyusb_driver_install()`, and `picokey_init()`, `pqc_update_self_test_and_confirm()` checks required partitions (`running`, `next`, `part0`) and calls `esp_ota_mark_app_valid_cancel_rollback()` if the running slot is `ESP_OTA_IMG_PENDING_VERIFY`.
- **Session cleanup**: `pqc_update_reset_session()` runs on `ABORT`, any `BEGIN`/`DATA`/`END` failure, `SELECT AID` (`init_openpgp`), or card reset/disconnect (`openpgp_unload`), aborting any open `esp_ota_handle_t` and zeroing RAM state.

### Failure and Recovery Matrix

| Failure Scenario | Device Behavior | Host (`pqcard update`) Behavior | Recovery |
| --- | --- | --- | --- |
| Wrong/missing ML-DSA-87 key at `BEGIN` | Returns `0x6982`; inactive slot is **not** erased | Raises `ManifestAuthError` (exit code `2`) | Use the matching owner key bundle or provision/rotate update key |
| Altered bytes under valid manifest | `END` fails SHA-256 check (`0x6A80`), aborts session, keeps current slot | Raises `ImageVerifyError` (exit code `3`) | Re-verify firmware file and retry `pqcard update` |
| Corrupt image or invalid RSA-3072 sig | `esp_ota_write` (`0x6400`) or `esp_ota_end` (`0x6A80`) rejects, keeps current slot | Raises `TransferError` (`4`) or `ImageVerifyError` (`3`) | Sign with the device's owner RSA-3072 key and retry |
| USB unplug / power loss during `DATA` | `otadata` untouched; next boot runs previous slot with `session=idle` | Raises `TransferError` (exit code `4`) | Reconnect USB and re-run `pqcard update` |
| Validly signed image crashes / hangs on boot | Never calls `esp_ota_mark_app_valid_cancel_rollback()`; next reset rolls back to previous slot | Reconnects, sees `running_slot == old_slot`, raises `RollbackDetectedError` (exit code `5`) | Fix firmware bug, rebuild, and re-run `pqcard update` |
| Device does not re-enumerate after `ACTIVATE` | May still be booting or hung pending watchdog/power cycle | Raises `ReconnectTimeoutError` (exit code `6`) | Power-cycle USB; bootloader rolls back if unconfirmed; inspect `pqcard update-key status` |

## 5. Host CLI Workflows

```sh
# 1. Create and back up a per-device key bundle (RSA-3072 + ML-DSA-87 + FE key)
pqcard keys init --serial <SERIAL> --out keys/
pqcard keys pack --out pqcard-keys-<SERIAL>.tar.age keys/

# 2. Provision (or rotate) the ML-DSA-87 update public key on the card
pqcard update-key provision --keys pqcard-keys-<SERIAL>.tar.age
pqcard update-key status

# 3. Perform an end-to-end dual-signed CCID A/B update
pqcard update --keys pqcard-keys-<SERIAL>.tar.age pico_openpgp.bin

# 4. Offline export of signed standard esptool artifacts (no device required)
pqcard export --keys pqcard-keys-<SERIAL>.tar.age --build-dir <build_dir> --out out/
```

## 6. Hardware Constraints and Residual Risks

- **No-UART constraint on LOLIN S2 Mini**: The S2 Mini does not expose UART0 (GPIO43/GPIO44). Once `SECURE_BOOT_EN` is burned, ESP32-S2 ROM USB download (`303a:0002`) is permanently disabled; CCID A/B update is the **only** update path. Never burn `DIS_DOWNLOAD_MODE` (#29) until physical rehearsal (#27) is complete.
- **No eFuse anti-rollback / no eFuse secure version**: `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` is intentionally disabled (see [SECURITY-PLAN.md](SECURITY-PLAN.md)). While `BEGIN` enforces software `security_version >= PQCARD_SECURITY_VERSION`, an attacker with physical flash access or a previously dual-signed image of equal `security_version` can replay an older image. Mitigated by PW3 gating, BYOK custody, and not retaining obsolete signed images.
- **RSA-3072 hardware boot root**: ESP32-S2 ROM Secure Boot v2 enforces RSA-3072 only. ML-DSA-87 protects the application-level CCID update gate (and becomes the sole update gate once ROM download is locked down in #29), but does not replace the ROM's RSA-3072 boot verification.
- **Flash encryption deferred (Phase 3)**: Until flash encryption is enabled, flash partitions (`ota_0`, `ota_1`, `part0` metadata/public records/retry counters) remain readable and modifiable with physical flash access.
- **Lost signing keys**: Losing the owner RSA-3072 Secure Boot key or the owner ML-DSA-87 update key freezes the device to its currently running firmware (existing SSH keys and signing continue to work, but no future firmware updates can be installed). Keep two offline encrypted backups of the key bundle.
