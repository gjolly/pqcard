# ADR-001: CCID A/B Firmware Update Protocol, Partition Layout, Rollback, and Dual-Signature Authorization

- **Status**: Accepted
- **Date**: 2026-12-07
- **Issue**: [#8 (OTA-00)](https://github.com/gjolly/pqcard/issues/8)
- **Related**: [#40](https://github.com/gjolly/pqcard/issues/40), [#9–#17](https://github.com/gjolly/pqcard/issues), [#29](https://github.com/gjolly/pqcard/issues/29), [docs/SECURITY-PLAN.md](SECURITY-PLAN.md)

## Context

The current PQCARD firmware uses a single `factory` app partition at `0x20000` (1 MB) and a `part0` key store at `0x200000` (1 MB), and relies on the ESP32-S2 ROM USB-OTG download path (`303a:0002`) for flashing.

Enabling ESP32-S2 Secure Boot v2 (`SECURE_BOOT_EN`) permanently disables the ROM USB-OTG stack, leaving UART0 as the only ROM download transport. The current development board (LOLIN S2 Mini v1.0.0) does not expose UART0 (GPIO43/GPIO44) on its pads. Therefore, an application-level A/B firmware update over the existing USB CCID interface—with power-loss safety, automatic OTA rollback, and post-quantum update authorization—is a prerequisite before burning `SECURE_BOOT_EN` or evaluating ROM download lockdown (#29).

## Decisions

### 1. Partition Layout (4 MB Flash) and Factory Removal

We adopt an A/B OTA partition table (`otadata`, `ota_0`, `ota_1`), **remove `factory`**, move the partition table offset from `0x8000` to `0x10000` (giving the RSA-3072 signed bootloader a 60 KB budget), and **keep `part0` fixed at `0x200000`** so existing OpenPGP and PQCARD key material is preserved in place across layout upgrades.

| Name | Type | SubType | Offset | Size | End | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| *(bootloader)* | — | — | `0x001000` | max `0x0F000` (60 KB) | `0x010000` | Unsigned ~23.4 KB; RSA-3072 signed ~28–36 KB |
| *(partition table)* | — | — | `0x010000` | `0x01000` (4 KB) | `0x011000` | `CONFIG_PARTITION_TABLE_OFFSET=0x10000` |
| `nvs` | `data` | `nvs` | `0x011000` | `0x06000` (24 KB) | `0x017000` | Unchanged offset and size |
| `phy_init` | `data` | `phy` | `0x017000` | `0x01000` (4 KB) | `0x018000` | Unchanged offset and size |
| `otadata` | `data` | `ota` | `0x018000` | `0x02000` (8 KB) | `0x01A000` | Two 4 KB sectors in the existing `0x18000..0x20000` gap |
| `ota_0` | `app` | `ota_0` | `0x020000` | `0x100000` (1 MB) | `0x120000` | 64 KB aligned; same offset as previous `factory` |
| *(unallocated)* | — | — | `0x120000` | `0x0E0000` (896 KB) | `0x200000` | Reserved space |
| `part0` | `0x40` | `0x01` | `0x200000` | `0x100000` (1 MB) | `0x300000` | **Unmoved** key store (preserves keys across upgrade) |
| `ota_1` | `app` | `ota_1` | `0x300000` | `0x100000` (1 MB) | `0x400000` | 64 KB aligned; fits cleanly within 4 MB (`0x400000`) |

**Why `factory` is removed**:
- Keeping a `factory` partition on a 4 MB flash would leave insufficient room for two 1 MB OTA slots plus the 1 MB `part0` key store without shrinking slots or moving `part0`.
- A `factory` partition also introduces an unpatchable fallback image if `otadata` is erased.
- With `factory` removed and `otadata` empty (`0xFF`), ESP-IDF's second-stage bootloader boots `ota_0` directly.

**How `part0` is preserved**:
- `part0` remains at `0x200000` with size `1M` (`0x100000`).
- Initial migration from the legacy `factory` layout writes the new bootloader (`0x1000`), partition table (`0x10000`), erased `otadata` (`0x18000`), and app (`0x20000` = `ota_0`), never touching `0x200000..0x300000`.
- Build-time checks enforce that the bootloader fits in `0x10000 - 0x1000 = 0xF000` bytes (including 4 KB RSA-3072 signature block headroom) and that `pico_openpgp.bin` plus 4 KB RSA-3072 signature block fits in `0x100000` (1 MB; current app is ~570 KB, leaving >450 KB headroom).

### 2. Transport Framing: Extended APDUs with 4 KB Data Chunks

We use **ISO 7816-4 extended APDUs** (`CLA INS P1 P2 0x00 Lc_hi Lc_lo <data> [Le_hi Le_lo]`) for `PQC_UPDATE` commands with payloads > 255 bytes, and keep short APDUs for small subcommands and all existing `0x70`–`0x73` commands.

- `pico-keys-sdk` already compiles PQCARD with `USB_BUFFER_SIZE=5120u`, advertises CCID `dwFeatures=0x40840` (short + extended APDU) and `dwMaxCCIDMessageLength=5120`, and parses extended APDUs in `apdu.c` up to `dwLength <= USB_BUFFER_SIZE - 10 = 5110` bytes (`Lc <= 5101` bytes after 7-byte header and 2-byte `Le`).
- `UPDATE_DATA` uses **4096-byte (4 KB) chunks** plus a 4-byte big-endian offset (`4100` bytes payload, `4109` bytes total APDU <= `5110` bytes). This aligns with ESP32 SPI flash erase/write sectors.
- `UPDATE_BEGIN` carries the canonical manifest (120 bytes) and ML-DSA-87 signature (4627 bytes) in a single extended APDU (`4747` bytes payload, `4756` bytes total APDU <= `5110` bytes).
- **Expected transfer time**: A ~580 KB signed firmware image requires ~145 `DATA` APDUs (vs. ~2,400 with 255-byte short APDUs). Over Full-Speed USB CCID (64-byte bulk packets plus flash programming), expected end-to-end transfer time is **~5–15 seconds**.

### 3. Dual-Signature Update Model (ML-DSA-87 Manifest + RSA-3072 Secure Boot)

ESP32-S2 ROM Secure Boot v2 verifies RSA-3072 signatures only (the hardware boot root). To authorize CCID updates with a post-quantum signature while retaining hardware Secure Boot v2:

1. **RSA-3072 Secure Boot v2 (boot root)**: The host signs the app image with the owner's RSA-3072 Secure Boot key (producing the ESP-IDF 4 KB signature block appended to the app image). On device, `esp_ota_end()` (when built with Secure Boot) and the ROM/second-stage bootloader verify this RSA-3072 signature.
2. **ML-DSA-87 Manifest (update authorization)**: The owner holds a **dedicated ML-DSA-87 firmware-signing key** in the key bundle (separate from SSH keys and the RSA Secure Boot key). The host constructs a canonical v1 manifest binding the exact RSA-signed app bytes and signs it with ML-DSA-87 using pure FIPS 204 ML-DSA with domain-separation context `"pqcard-ota-manifest-v1"` (22 bytes).

#### Canonical Manifest v1 Layout (120 bytes, big-endian)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | 8 | `magic` | ASCII `"PQCOTA01"` |
| `8` | 1 | `manifest_version` | `0x01` |
| `9` | 1 | `mldsa_level` | `87` (`0x57`, ML-DSA-87) |
| `10` | 2 | `reserved` | `0x0000` (must be zero) |
| `12` | 16 | `target_id` | ASCII NUL-padded `"esp32s2-pqcard\0\0"` |
| `28` | 32 | `app_version` | ASCII NUL-padded version string (matches `esp_app_desc_t.version`, <= 31 bytes + NUL) |
| `60` | 4 | `security_version` | `uint32_t` BE software security version (recorded; see downgrade policy) |
| `64` | 4 | `image_size` | `uint32_t` BE exact byte length of the signed app image (`> 0` and `<= target_slot_size`) |
| `68` | 32 | `image_sha256` | SHA-256 of the exact RSA-signed app image bytes |
| `100` | 4 | `flags` | `uint32_t` BE (`0x00000000` in v1; non-zero rejected) |
| `104` | 16 | `nonce` | 16-byte random manifest salt |

#### Verification Order (Defense in Depth)

1. **`BEGIN` (before slot erase)**: Require PW3 -> require provisioned ML-DSA-87 update public key -> validate all canonical manifest fields and `image_size <= next_partition->size` -> verify ML-DSA-87 signature with `mldsa87_verify` and context `"pqcard-ota-manifest-v1"`. **Only if verification succeeds** does firmware call `esp_ota_begin()` (erasing the inactive slot) and initialize incremental SHA-256.
2. **`DATA`**: Enforce PW3, active `RECEIVING` session, monotonic `offset == bytes_written`, `1 <= chunk_len <= 4096`, and `bytes_written + chunk_len <= expected_size`. Stream bytes to `esp_ota_write()` and `mbedtls_sha256_update()`.
3. **`END`**: Enforce PW3, `RECEIVING`, and `bytes_written == expected_size`. Finalize SHA-256 and compare in constant time against `manifest.image_sha256`. Call `esp_ota_end()` (verifies ESP-IDF image header, checksum/SHA-256, and RSA-3072 Secure Boot signature when enabled). Only when **both** manifest digest/length and `esp_ota_end()` succeed does the session enter `VERIFIED`.
4. **`ACTIVATE`**: Enforce PW3 and `VERIFIED`. Call `esp_ota_set_boot_partition(target)`, return `0x9000`, flush CCID response, and reboot.

#### Owner ML-DSA Public-Key Provisioning and Rotation

- The owner's ML-DSA-87 update public key is stored in `part0` as internal file `PQC_OTA_KEY_FID = 0x1028` (`version(1) || level(1) || pk(2592)` = 2594 bytes).
- **Initial provisioning**: When no update key is stored, `PQC_UPDATE SET_KEY` (`P1=0x07, P2=0x00`) with PW3 verified stores `level(1) || pk(2592)` and commits to flash.
- **Rotation**: When an update key is already stored, rotation requires **both PW3 and an ML-DSA-87 authorization signature from the current key** in two steps (fitting within `USB_BUFFER_SIZE=5120`):
  1. `SET_KEY` (`P1=0x07, P2=0x00`): stages `level(1) || new_pk(2592)` in RAM.
  2. `SET_KEY` (`P1=0x07, P2=0x01`): sends a 4627-byte ML-DSA-87 signature by the **current** key over the 44-byte rotation statement `"PQCOTAROT01" (11 B) || new_level (1 B) || SHA-256(new_pk) (32 B)` with context `"pqcard-ota-rotate-v1"`. On success, overwrites `0x1028` and commits to flash.
- Any error, abort, or disconnect clears the staged `new_pk`.

### 4. `INS_PQC_UPDATE` (`0x74`) Subcommands and Status Words

| `P1` | `P2` | Name | PW3 | Request Payload | Response Payload |
| --- | --- | --- | --- | --- | --- |
| `0x01` | `0x00` | `BEGIN` | Required | `manifest(120) \|\| sig(4627)` (4747 B) | `target_slot(1) \|\| max_chunk(2 BE) \|\| slot_size(4 BE)` (7 B) |
| `0x02` | `0x00` | `DATA` | Required | `offset(4 BE) \|\| chunk(1..4096)` | `next_offset(4 BE)` (4 B) |
| `0x03` | `0x00` | `END` | Required | empty | `image_sha256(32)` (32 B) |
| `0x04` | `0x00` | `ACTIVATE` | Required | empty | empty (`0x9000`, then reboot) |
| `0x05` | `0x00` | `ABORT` | Required | empty | empty |
| `0x06` | `0x00` | `STATUS` | No | empty | `ota_status` (see below) |
| `0x07` | `0x00` | `SET_KEY` (set/stage) | Required | `level(1) \|\| pk(2592)` (2593 B) | `pk_sha256(32)` (32 B) |
| `0x07` | `0x01` | `SET_KEY` (commit rotation) | Required | `sig(4627)` (4627 B) | `pk_sha256(32)` (32 B) |
| `0x08` | `0x00` | `GET_KEY` (fingerprint) | No | empty | `provisioned(1) \|\| level(1) \|\| pk_sha256(32)` (34 B) |
| `0x08` | `0x01` | `GET_KEY` (full key) | No | empty | `level(1) \|\| pk(2592)` (2593 B) |

**`STATUS` (`P1=0x06`) response format (51 bytes)**:
- `protocol_version` (1 B): `0x01`
- `running_slot` (1 B): `0` (`ota_0`), `1` (`ota_1`), `0xFF` (other/unknown)
- `boot_state` (1 B): `0` = valid/confirmed, `1` = pending-verify, `2` = unknown
- `session_state` (1 B): `0` = idle, `1` = receiving, `2` = verified
- `key_provisioned` (1 B): `0` = no, `1` = yes
- `last_error` (1 B): `0` = none, `1` = manifest invalid, `2` = sig invalid, `3` = offset/bounds, `4` = digest mismatch, `5` = ota_end failed, `6` = flash/internal
- `bytes_written` (4 B BE)
- `expected_size` (4 B BE)
- `running_security_version` (4 B BE)
- `app_version_len` (1 B) + `app_version` (32 B, NUL-padded ASCII from `esp_app_get_description()->version`)

**Status Words**:
- `0x9000`: Success.
- `0x6982`: Security status not satisfied (PW3 not verified, or ML-DSA manifest/rotation signature verification failed).
- `0x6985`: Conditions of use not satisfied (wrong session state, update key not provisioned, or `BEGIN` while a session is active).
- `0x6A80`: Wrong data (malformed manifest, wrong target/version/flags, image too large for slot, non-monotonic offset, SHA-256 mismatch, or `esp_ota_end()` verification failure).
- `0x6700`: Wrong length (APDU `Lc` does not match expected subcommand length or chunk exceeds 4096 B).
- `0x6A86`: Incorrect `P1`/`P2`.
- `0x6F00`: Execution/flash/OTA error.

### 5. PW3 Gating and Session Cleanup

- `BEGIN`, `DATA`, `END`, `ACTIVATE`, `ABORT`, and `SET_KEY` all require `has_pw3 == true` (standard OpenPGP `VERIFY` `00 20 00 83`, with standard 3-retry PW3 counter and `0x63Cx` retry reporting).
- `STATUS` and `GET_KEY` are read-only and do not require PW3.
- Any failure in `BEGIN`, `DATA`, or `END`, an explicit `ABORT`, a card reset / `SELECT` of the OpenPGP AID, or a USB disconnect clears the in-RAM update session and calls `esp_ota_abort()` if an OTA handle is open.

### 6. Power-Loss Safety, Rollback, and Startup Self-Test

- `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` is enabled in `sdkconfig`.
- During `DATA`, only the inactive OTA slot is written; `otadata` is untouched until `ACTIVATE`. Power loss during `BEGIN`, `DATA`, or `END` leaves the previous slot selected and bootable.
- `ACTIVATE` calls `esp_ota_set_boot_partition()`, marking the new slot `ESP_OTA_IMG_NEW`. On reboot, the bootloader marks it `ESP_OTA_IMG_PENDING_VERIFY` and boots it.
- During startup, after `part0` mounts, `otp_platform_init()` completes, OpenPGP files initialize, and the TinyUSB CCID device starts, the firmware runs `pqc_update_self_test_and_confirm()`:
  - Checks running partition validity, `part0` availability, and PQC subsystem readiness.
  - Calls `esp_ota_mark_app_valid_cancel_rollback()` only if all checks pass.
- If the new image crashes, panics, trips the watchdog, or fails self-test before confirmation, the next reset rolls back automatically to the previous valid slot.

### 7. Host Reconnect and Version-Check Behavior

After `ACTIVATE` returns `0x9000`:
1. The host disconnects the PC/SC handle and waits for the device to reboot and re-enumerate over USB CCID (polling with a configurable timeout, default 30 s).
2. On reconnect, the host queries `PQC_UPDATE STATUS` (`0x74 06 00`).
3. The host compares `running_slot` and `app_version` against the pre-update slot and expected manifest version:
   - **Success**: `running_slot != old_slot`, `app_version == manifest.app_version`, and `boot_state == confirmed`.
   - **Rollback detected**: `running_slot == old_slot` after reboot (reported with a distinct non-zero exit code).
   - **Timeout**: Device did not reappear within timeout (distinct exit code).

### 8. Signed Downgrade Policy and Trust Boundary

- **Boot root**: ESP32-S2 ROM Secure Boot v2 enforces RSA-3072 signatures on the bootloader and app. This hardware root cannot be replaced with ML-DSA.
- **Update gate**: The running firmware enforces ML-DSA-87 manifest authorization before erasing or activating an OTA slot. Once ROM download is locked down (#29), an attacker who breaks RSA-3072 cannot install a new image over CCID without also breaking ML-DSA-87 (and passing PW3).
- **Downgrade policy**: eFuse anti-rollback (`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK`) is **not** enabled (see `docs/SECURITY-PLAN.md`). In software, `BEGIN` rejects any manifest whose `security_version` is strictly less than the running firmware's `security_version` (preventing accidental or unauthorized downgrade to a lower software security version over CCID), while equal `security_version` is permitted for same-version rebuilds/re-flashes. Because eFuse anti-rollback is off, physical flash replay or an older dual-signed image with equal `security_version` remains a documented residual risk.

## Rejected Alternatives

1. **255-byte short APDUs for `DATA`**: Requires ~2,400 round-trips for a ~580 KB image (~40–60 s) and cannot carry a 4627-byte ML-DSA-87 manifest signature in a single `BEGIN` APDU without a separate signature-streaming state machine. Rejected because `pico-keys-sdk` already supports extended APDUs up to 5110 bytes.
2. **Keeping `factory` alongside `ota_0`/`ota_1`**: Does not fit three 1 MB app slots plus 1 MB `part0` in 4 MB flash without shrinking slots or moving `part0`, and leaves an unpatchable fallback image.
3. **Placing `ota_1` at `0x120000` and moving `part0` to `0x220000`**: Breaks existing `part0` key storage on flashed boards. Placing `ota_1` at `0x300000` preserves `part0` at `0x200000` with zero migration risk.
4. **RSA-only CCID updates (no ML-DSA manifest)**: Leaves CCID update authorization dependent solely on RSA-3072 once ROM download is locked down. Dual-signature authorization adds post-quantum protection to the CCID update gate at negligible firmware cost (ML-DSA-87 is already linked into the firmware).

## Open Questions

1. **ROM download lockdown (#29)**: Permanent `DIS_DOWNLOAD_MODE` remains gated on completing the full hardware validation matrix (#16) and Secure Boot rehearsal (#27) on a rehearsal S2 Mini.
2. **Flash encryption interaction (Phase 3)**: When flash encryption is eventually enabled, `part0` will be marked `encrypted` (FE-02 / #31); `ota_0` and `ota_1` are transparently encrypted by `esp_ota_write` when flash encryption is active.
3. **Manifest key loss**: If the owner's ML-DSA-87 update private key is lost, the device continues to operate normally for SSH signing, but can no longer accept CCID updates or rotate the update key (same frozen-firmware semantics as losing the RSA Secure Boot key).

## Follow-up Issues Impact

- **OTA-01 (#9)**: Adopt the exact partition table above (`CONFIG_PARTITION_TABLE_OFFSET=0x10000`, `otadata` at `0x18000`, `ota_0` at `0x20000`, `part0` unmoved at `0x200000`, `ota_1` at `0x300000`).
- **OTA-02 (#10)** & **OTA-03 (#11)**: Implement `pqc_update.c` / `pqc_update.h` with `INS_PQC_UPDATE` (`0x74`), ML-DSA-87 manifest verification before slot erase, 2-step key rotation, `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`, startup self-test, and CBMC bounds proofs.
- **OTA-04 (#12)**: Add extended APDU framing (`apdu_extended`) to `host/src/pqcard/transport.py` with 4096-byte chunks, timeouts, retries, and abort handling.
- **OTA-06 (#14)**: Include the dedicated ML-DSA-87 update signing key (`update_signing_key.pem`) and its SHA-256 fingerprint in `device.json` alongside RSA-3072 and XTS-AES-256 FE keys.
- **OTA-05 (#13)**: Implement `pqcard update` (RSA sign + ML-DSA-87 manifest sign + host-side verification + PW3 + CCID stream + reboot/reconnect/version check) and `pqcard update-key` provisioning/rotation.
