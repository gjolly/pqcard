# CCID A/B Firmware Update Protocol

This document is the technical reference for PQCARD's application-level USB CCID A/B firmware update protocol (`INS_PQC_UPDATE`, `0x74`), flash partition layout, dual-signature verification pipeline, rollback mechanism, and error/recovery behavior.

For card signing APDUs (`0x70`–`0x73`), see [PROTOCOL.md](PROTOCOL.md). For the hardware threat model and lockdown architecture, see [SECURITY-ARCH.md](SECURITY-ARCH.md).

---

## 1. Partition Layout (4 MB Flash)

PQCARD uses an A/B OTA partition table (`otadata`, `ota_0`, `ota_1`) with no `factory` partition. The partition table sits at `0x10000` (giving the RSA-3072 signed bootloader a 60 KB budget), and `part0` stays fixed at `0x200000` so OpenPGP and PQCARD key material survives layout upgrades and OTA updates untouched.

| Region / Partition | Type | SubType | Offset | Size | End | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| *(bootloader)* | — | — | `0x001000` | max `0x0F000` (60 KB) | `0x010000` | Includes 4 KB RSA-3072 signature block headroom |
| *(partition table)* | — | — | `0x010000` | `0x01000` (4 KB) | `0x011000` | `CONFIG_PARTITION_TABLE_OFFSET=0x10000` |
| `nvs` | `data` | `nvs` | `0x011000` | `0x06000` (24 KB) | `0x017000` | — |
| `phy_init` | `data` | `phy` | `0x017000` | `0x01000` (4 KB) | `0x018000` | — |
| `otadata` | `data` | `ota` | `0x018000` | `0x02000` (8 KB) | `0x01A000` | Two 4 KB sectors; empty `0xFF` boots `ota_0` |
| `ota_0` | `app` | `ota_0` | `0x020000` | `0x100000` (1 MB) | `0x120000` | 64 KB aligned; includes 4 KB RSA-3072 signature headroom |
| *(unallocated)* | — | — | `0x120000` | `0x0E0000` (896 KB) | `0x200000` | Reserved |
| `part0` | `0x40` | `0x01` | `0x200000` | `0x100000` (1 MB) | `0x300000` | Marked `encrypted` in `partitions.csv`; holds OpenPGP + PQCARD slots + `0x1028` OTA key |
| `ota_1` | `app` | `ota_1` | `0x300000` | `0x100000` (1 MB) | `0x400000` | 64 KB aligned; equal 1 MB slot |

**Design rationale:**
- Removing `factory` frees space for two full 1 MB OTA slots plus the 1 MB `part0` within 4 MB flash, and eliminates an unpatchable fallback image if `otadata` is erased.
- Placing `ota_1` at `0x300000` instead of `0x120000` keeps `part0` fixed at `0x200000`.
- Build-time checks in `firmware/build.sh` fail the build if `bootloader.bin + 4096 B > 0xF000` or `pico_openpgp.bin + 4096 B > 0x100000`.

---

## 2. APDU Framing and `INS_PQC_UPDATE` (`0x74`)

### 2.1 Transport limits

- Firmware CCID buffer: `USB_BUFFER_SIZE = 5120` bytes (`dwMaxCCIDMessageLength = 5120`, `dwFeatures = 0x40840`, short + extended APDU).
- Max CCID APDU frame: `5110` bytes (`USB_BUFFER_SIZE - 10` CCID header).
- Max ISO 7816-4 extended APDU payload (`Lc`): `5101` bytes (`5110 - 9` bytes header/Lc/Le).
- Data chunk size: `4096` bytes (`4096 + 4` B offset = `4100` B payload), aligned to ESP32 SPI flash sectors (~12–14 s end-to-end for a ~590–660 KB signed image over Full-Speed USB CCID).
- `BEGIN` carries the 120-byte manifest and 4627-byte ML-DSA-87 signature in a single extended APDU (`4747` B payload).

### 2.2 Subcommands (`CLA = 0x00`, `INS = 0x74`)

| `P1` | `P2` | Subcommand | PW3 | Request Data | Response Data |
| --- | --- | --- | --- | --- | --- |
| `0x01` | `0x00` | `BEGIN` | Yes | `manifest(120) \|\| mldsa87_sig(4627)` (`4747` B) | `target_slot(1) \|\| max_chunk(2 BE) \|\| slot_size(4 BE)` (`7` B) |
| `0x02` | `0x00` | `DATA` | Yes | `offset(4 BE) \|\| chunk(1..4096)` | `next_offset(4 BE)` (`4` B) |
| `0x03` | `0x00` | `END` | Yes | empty | `image_sha256(32)` (`32` B) |
| `0x04` | `0x00` | `ACTIVATE` | Yes | empty | empty (`0x9000`, then delayed `esp_restart()`) |
| `0x05` | `0x00` | `ABORT` | Yes | empty | empty |
| `0x06` | `0x00` | `STATUS` | No | empty | 51-byte status struct (see §2.4) |
| `0x07` | `0x00` | `SET_KEY` (initial / stage) | Yes | `level=87(1) \|\| pk(2592)` (`2593` B) | `sha256(pk)` (`32` B) |
| `0x07` | `0x01` | `SET_KEY` (commit rotation) | Yes | `mldsa87_rot_sig(4627)` (`4627` B) | `sha256(new_pk)` (`32` B) |
| `0x08` | `0x00` | `GET_KEY` (fingerprint) | No | empty | `provisioned(1) \|\| level(1) \|\| sha256(pk)(32)` (`34` B) |
| `0x08` | `0x01` | `GET_KEY` (full key) | No | empty | `level(1) \|\| pk(2592)` (`2593` B) |

### 2.3 Canonical Manifest v1 (120 bytes, big-endian)

Signed with pure FIPS 204 ML-DSA-87 using domain-separation context `"pqcard-ota-manifest-v1"` (22 bytes):

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | 8 | `magic` | ASCII `"PQCOTA01"` |
| `8` | 1 | `manifest_version` | `0x01` |
| `9` | 1 | `mldsa_level` | `87` (`0x57`, ML-DSA-87) |
| `10` | 2 | `reserved` | `0x0000` (must be zero) |
| `12` | 16 | `target_id` | ASCII NUL-padded `"esp32s2-pqcard\0\0"` |
| `28` | 32 | `app_version` | ASCII NUL-padded version string (matches `esp_app_desc_t.version`, ≤ 31 bytes + NUL) |
| `60` | 4 | `security_version` | `uint32_t` BE software security version (must be `>= PQCARD_SECURITY_VERSION`) |
| `64` | 4 | `image_size` | `uint32_t` BE exact byte length of the RSA-signed app image (`0 < image_size <= target_slot_size`) |
| `68` | 32 | `image_sha256` | SHA-256 of the exact RSA-signed app image bytes |
| `100` | 4 | `flags` | `uint32_t` BE (`0x00000000` in v1; non-zero rejected) |
| `104` | 16 | `nonce` | 16-byte random manifest salt |

#### Update key storage and 2-step rotation

The owner's ML-DSA-87 update public key is stored in `part0` at internal EF `PQC_OTA_KEY_FID = 0x1028` (`version(1) || level(1) || pk(2592)` = 2594 bytes).

- **Initial provisioning**: when unprovisioned, `SET_KEY` (`P1=0x07, P2=0x00`) with `PW3` stores the key directly.
- **Rotation**: when a key is already provisioned, rotation uses two steps so each APDU fits within `USB_BUFFER_SIZE`:
  1. `SET_KEY` (`P1=0x07, P2=0x00`): stages `level(1) || new_pk(2592)` in RAM.
  2. `SET_KEY` (`P1=0x07, P2=0x01`): sends a 4627-byte ML-DSA-87 signature by the **current** key over the 44-byte rotation statement:
     ```text
     magic("PQCOTAROT01", 11) || new_level(87, 1) || sha256(new_pk)(32)
     ```
     signed with context `"pqcard-ota-rotate-v1"` (20 bytes). Any error, abort, or disconnect clears the staged key.

### 2.4 `STATUS` (`P1 = 0x06`) response (51 bytes)

| Offset | Size | Field | Values |
| --- | --- | --- | --- |
| `0` | 1 | `protocol_version` | `0x01` |
| `1` | 1 | `running_slot` | `0` (`ota_0`), `1` (`ota_1`), `0xFF` (unknown) |
| `2` | 1 | `boot_state` | `0` = confirmed, `1` = pending-verify, `2` = unknown |
| `3` | 1 | `session_state` | `0` = idle, `1` = receiving, `2` = verified |
| `4` | 1 | `key_provisioned` | `0` = no, `1` = yes |
| `5` | 1 | `last_error` | `0` = none, `1` = manifest, `2` = sig, `3` = bounds, `4` = digest, `5` = ota_end, `6` = internal |
| `6` | 4 | `bytes_written` | `uint32_t` BE |
| `10` | 4 | `expected_size` | `uint32_t` BE |
| `14` | 4 | `running_security_version` | `uint32_t` BE |
| `18` | 1 | `app_version_len` | `0..32` |
| `19` | 32 | `app_version` | NUL-padded ASCII from `esp_app_get_description()->version` |

### 2.5 Status words

| SW | Meaning |
| --- | --- |
| `0x9000` | Success |
| `0x6982` | Security status not satisfied: `PW3` not verified, or ML-DSA-87 manifest/rotation signature invalid |
| `0x6985` | Conditions not satisfied: wrong OTA session state, no update key provisioned, or rotation not staged |
| `0x6A80` | Wrong data: malformed manifest, unsupported target/version/flags, offset/bounds error, SHA-256 mismatch, or `esp_ota_end()` verification failure (including missing/wrong RSA-3072 signature) |
| `0x6700` | Wrong length: APDU `Lc` does not match subcommand or chunk > 4096 B |
| `0x6A86` | Incorrect `P1`/`P2` |
| `0x6A88` | Referenced data not found (`GET_KEY P2=0x01` when unprovisioned) |
| `0x6400` / `0x6F00` | Execution / flash / `esp_ota_write` error (session aborted) |

---

## 3. Dual-Signature Verification Pipeline

ESP32-S2 ROM Secure Boot v2 enforces RSA-3072 as the hardware boot root. PQCARD layers a post-quantum ML-DSA-87 manifest gate in front of it so CCID updates require **PW3 + ML-DSA-87 + RSA-3072**:

1. **`PW3` authentication**: All mutating subcommands (`BEGIN`, `DATA`, `END`, `ACTIVATE`, `ABORT`, `SET_KEY`) require `VERIFY PW3` (`00 20 00 83`, 3-retry counter). `STATUS` and `GET_KEY` are read-only.
2. **Pre-erase ML-DSA-87 check (`BEGIN`)**: Firmware parses the 120-byte manifest, checks `security_version >= PQCARD_SECURITY_VERSION` and `0 < image_size <= next_slot.size`, and verifies the ML-DSA-87 signature against `0x1028` **before** calling `esp_ota_begin()`. Unauthorized requests never erase the inactive flash slot.
3. **Streamed integrity (`DATA` + `END`)**: `DATA` enforces monotonic `offset == bytes_written`, `1 <= chunk <= 4096`, and `bytes_written + chunk <= expected_size` (verified with CBMC). When Flash Encryption is active in lockdown builds, `esp_ota_write()` transparently encrypts the streamed plaintext dual-signed image into the inactive slot in hardware. `END` verifies `bytes_written == expected_size`, constant-time compares incremental SHA-256 against `manifest.image_sha256`, and calls `esp_ota_end()` (verifying ESP-IDF image structure, checksum, and RSA-3072 Secure Boot v2 signature in lockdown builds).
4. **Activation & boot verification (`ACTIVATE`)**: Only from `VERIFIED` state, firmware calls `esp_ota_set_boot_partition()`, returns `0x9000`, and schedules `esp_restart()` (~150 ms later). On reboot, the second-stage bootloader verifies the image (and RSA-3072 signature under Secure Boot) before booting it.

---

## 4. Power-Loss Safety, Rollback, and Failure Matrix

`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` is enabled in `sdkconfig.defaults`.

- **Startup self-test**: On boot, after `otp_init()`, `low_flash_init()`, `file_scan_flash()`, `tinyusb_driver_install()`, and `picokey_init()`, `pqc_update_self_test_and_confirm()` validates required partitions (`running`, `next`, `part0`) and calls `esp_ota_mark_app_valid_cancel_rollback()` if the running slot is `ESP_OTA_IMG_PENDING_VERIFY`.
- **Session cleanup**: `pqc_update_reset_session()` runs on `ABORT`, any `BEGIN`/`DATA`/`END` failure, `SELECT AID`, or card reset/disconnect, aborting any open `esp_ota_handle_t` and zeroing RAM state.
- **Host reconnect timeout**: `pqcard update` defaults `--reconnect-timeout` to **60 s**. During a crash-reboot rollback, Linux `xhci_hcd` can hit two 15 s USB descriptor timeouts (~32 s total) before re-enumerating the rolled-back slot; the 60 s default ensures rollback is detected reliably rather than timing out prematurely.

| Failure Scenario | Enforcement Layer | Device Behavior | Host (`pqcard update`) Behavior | Recovery |
| --- | --- | --- | --- | --- |
| Wrong / missing ML-DSA-87 key at `BEGIN` | `pqc_update.c` `BEGIN` | `0x6982`; inactive slot is **not** erased | `ManifestAuthError` (exit `2`) | Use matching key bundle or provision/rotate update key |
| Altered bytes under valid manifest | `pqc_update.c` `END` | `0x6A80` (SHA-256 mismatch); session aborted; active slot unchanged | `ImageVerifyError` (exit `3`) | Re-verify firmware archive and retry |
| Unsigned or wrong-RSA-3072 app image (valid ML-DSA-87 manifest) | `esp_ota_end()` at `END` | `0x6A80`; `otadata` untouched; active slot unchanged | `ImageVerifyError` (exit `3`) | Sign with the device's owner RSA-3072 key and retry |
| Corrupt image or flash write failure | `esp_ota_write` / `esp_ota_end` | `0x6400` / `0x6A80`; active slot unchanged | `TransferError` (`4`) or `ImageVerifyError` (`3`) | Retry with a valid signed image |
| USB unplug / power loss during `DATA` | Bootloader + `otadata` | `otadata` untouched; next boot runs previous slot (`session=idle`) | `TransferError` (exit `4`) | Reconnect USB and re-run `pqcard update` |
| Validly signed image crashes / hangs on boot | Second-stage bootloader | Never confirms `PENDING_VERIFY`; next reset rolls back to previous slot | `RollbackDetectedError` (exit `5`) | Fix firmware bug, rebuild, and retry |
| Wrong-RSA-3072 app or bootloader in flash on reboot | SBv2 bootloader / ESP32-S2 ROM | Refuses boot (falls back to valid slot or halts) | — | Flash valid owner-signed image via CCID or UART0 |
| Device does not re-enumerate within timeout | Host USB stack | May still be booting or pending power cycle | `ReconnectTimeoutError` (exit `6`) | Power-cycle USB and inspect `pqcard update-key status` |

---

## 5. Security Boundaries and Residual Risks

- **Hardware boot root vs CCID gate**: ESP32-S2 ROM Secure Boot v2 enforces RSA-3072 only. ML-DSA-87 protects the application-level CCID update gate (requiring PW3 + ML-DSA-87 + RSA-3072 over USB CCID).
- **Flash Encryption**: On locked-down devices (`SPI_BOOT_CRYPT_CNT=7`), `pqcard update` streams plaintext dual-signed images over CCID and `esp_ota_write()` encrypts them into the inactive OTA slot in hardware. Offline UART0 recovery requires pre-encrypted images (`pqcard export --encrypt`).
- **No eFuse anti-rollback**: `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` is intentionally disabled. While `BEGIN` enforces software `security_version >= PQCARD_SECURITY_VERSION`, an attacker with an update path and a previously dual-signed image of equal `security_version` can replay an older image.
- **No-UART constraint on LOLIN S2 Mini**: Once `SECURE_BOOT_EN=1` disables ROM USB download, CCID A/B OTA is the only update path on boards that do not expose UART0 (`GPIO43`/`GPIO44`). See [SECURITY-ARCH.md](SECURITY-ARCH.md) for the full threat model and `DIS_DOWNLOAD_MODE` policy.
