# Security Provisioning Plan

Status: **developer-only**. There are no users yet and no user-facing security
release. Until Phase 2 is complete, nothing in this document should be presented
as "the device is secure".

This plan covers:

1. The HMAC eFuse storage root.
2. Secure boot, signed updates, and debug/download lockdown.
3. Provisioning of a flash-encryption key without enabling flash encryption.

It deliberately excludes anti-rollback, factory reset, NVS encryption, OTA, and
enabling flash encryption.

## 1. Decisions

| Decision | Choice |
| --- | --- |
| Secure-boot key model | BYOK. The owner generates and holds the RSA-3072 signing key. |
| Vendor-signed releases | None. Firmware bundles are unsigned and plaintext. |
| Secure-boot digests | One production digest. No recovery digest. |
| Unused digest slots | Revoked during lockdown. |
| Flash-encryption key | Per device, XTS-AES-256 (64 bytes, two eFuse blocks), burned and protected, **not enabled**. |
| `CRYPT_CNT` after lockdown | Even (0). Flash encryption remains off. |
| `part0` partition | Marked `encrypted` now. No effect while flash encryption is off. |
| Key bundle format | A `keys/` directory, packed into one `age`-encrypted tarball. |
| Update transport | Application-level USB CCID update (planned). UART0 on boards that expose it. USB ROM download/DFU is disabled by secure boot on ESP32-S2. |
| Rollback protection | Not implemented. See residual risks. |
| Factory reset | Not implemented. Key removal is a PW3-authenticated CLI action. |
| NVS encryption | Not used. |

One-board constraint: only one ESP32-S2 board (LOLIN S2 Mini v1.0.0) is
available. It is suitable for Phase 1 and application testing, but not for
Phase 2 as-is. Buy a board with UART0 exposed or an onboard USB-UART bridge
before the secure-boot milestone, or implement an application-level USB update
path.

Board constraint: the S2 Mini does not route UART0 (GPIO43/GPIO44) to its
castellated pads. The exposed GPIO39/GPIO37 are UART1 remaps, not the ROM UART0
pins. Since secure boot disables the ROM USB stack, the S2 Mini cannot be
reflashed after `SECURE_BOOT_EN` without a different board, an application-level
USB update path, or microsoldering to the ESP32-S2 UART0 pins. Do not burn
`SECURE_BOOT_EN` on this board until that path exists.

USB ROM download constraint: on ESP32-S2, enabling secure boot or flash
encryption disables the USB-OTG USB stack in the ROM. DFU and USB serial-
emulation download stop working. The application's USB OTG/TinyUSB stack is a
separate stack and is expected to keep working, so CCID should still enumerate,
but firmware updates after lockdown require UART0. See "Update transport after
lockdown" below.

## 2. Security claims and non-claims

### Phase 1: HMAC eFuse root

Claim:

- The storage root is bound to the chip. A flash dump alone does not allow
  offline PIN brute force, because `kbase` depends on a read-protected `HMAC_UP`
  key instead of the public chip serial.

Non-claim:

- This is not protection against attacker-controlled firmware. With secure boot
  off, an attacker can flash code, call `esp_hmac_calculate()`, derive
  `_otp_key_1`, and brute-force the PIN offline.

### Phase 2: Secure boot

Claim:

- Only firmware signed by the owner's key boots.
- Attacker-controlled firmware cannot bypass PIN checks, use the HMAC block as
  an oracle, or dump `_otp_key_1`/`kbase`/the DEK from RAM.
- JTAG and the insecure ROM download stub are disabled.

Non-claim:

- Secure boot is not confidentiality. Without flash encryption, metadata, public
  records, PIN verifiers, and retry counters remain readable.
- Secure boot does not prevent data-partition replay or physical flash access.
- Non-exportability is enforced by signed firmware, not by an isolated hardware
  key vault. Anyone who holds the owner's RSA-3072 Secure Boot signing key (and
  an update path) can sign and flash modified firmware to extract private keys
  with the PIN, or dump `_otp_key_1` to brute-force the PIN offline. Preventing
  even the owner from doing this requires destroying the Secure Boot signing key
  after lockdown, permanently freezing the firmware.
- Secure boot disables the ROM USB stack on ESP32-S2. Firmware updates after
  lockdown require UART0 unless an application-level USB update path is added.

### Phase 3: Flash encryption (active in unified lockdown)

Claim (active after unified `pqcard lockdown --confirm`, `SPI_BOOT_CRYPT_CNT=7`):

- All flash contents (`bootloader`, `partition-table`, `otadata`, `ota_0`/`ota_1`, and `part0` marked `encrypted`) are encrypted at rest with Release XTS-AES-256 (`BLOCK_KEY1`/`BLOCK_KEY2`).
- `part0` metadata, public keys, PIN verifiers, and retry counters are confidential at rest against raw SPI flash dumps.
- Data partitions cannot be forged without the per-device XTS-AES-256 key, only replayed.
- Routine CCID A/B OTA updates (`pqcard update`) continue to send plaintext dual-signed images which `esp_ota_write()` encrypts in hardware; offline UART0 recovery uses `pqcard export --encrypt`.

Non-claim / residual risks:

- Flash encryption does not prevent physical flash replay or provide freshness (e.g., replaying an older `part0` snapshot to reset PIN retry counters).
- Flash encryption does not protect against code execution or physical tamper/side-channel attacks.
- Under the BYOK model, whoever holds the owner's RSA-3072 Secure Boot key (and an update path) can sign modified firmware; see `README.md` (`## Limitations`).
- On boards without exposed UART0 (`GPIO43`/`GPIO44`) such as the LOLIN S2 Mini, CCID `pqcard update` is the only update path once `SECURE_BOOT_EN=1` disables USB ROM download.

## 3. eFuse map

Proposed allocation (validate against the actual board before burning):

| Block | Purpose | Notes |
| --- | --- | --- |
| `BLOCK_KEY0` | `SECURE_BOOT_DIGEST0` | RSA-3072 public key digest. Write-protected, not read-protected. |
| `BLOCK_KEY1` | `XTS_AES_256_KEY_1` | First half of the per-device FE key. Read/write/purpose protected. |
| `BLOCK_KEY2` | `XTS_AES_256_KEY_2` | Second half of the per-device FE key. Read/write/purpose protected. |
| `BLOCK_KEY3` | `HMAC_UP` | `OPENPGP_HMAC_KEY_ID=3`. Read/write/purpose protected. |
| `BLOCK_KEY4` | unused | Do not assign a purpose. |
| `BLOCK_KEY5` | unused | Do not assign a purpose. |

Unused secure-boot digest slots 1 and 2 must be revoked
(`SECURE_BOOT_KEY_REVOKE1=1`, `SECURE_BOOT_KEY_REVOKE2=1`).

Ordering rules:

1. Burn and protect the HMAC key.
2. Burn and protect the FE key blocks.
3. Burn the secure-boot digest.
4. Verify the signed image boots with secure boot still disabled.
5. Burn `SECURE_BOOT_EN=1`.
6. Verify signed boot and update flow.
7. Burn secure-download and JTAG-disable fuses last.

All read-protected keys must be burned before `SECURE_BOOT_EN=1`. After secure
boot is enabled, ESP-IDF disables further eFuse read-protection by default.

Do not enable flash encryption. `CRYPT_CNT` stays even. The FE key is inert.

## 4. Key bundle

On-disk layout:

```text
keys/
  secure_boot_signing_key.pem   RSA-3072 private key, passphrase-protected
  flash_encryption_key.bin      64 bytes, per-device XTS-AES-256 key
  device.json                   chip, serial/MAC, block map, fingerprints
  README.txt                    recovery and loss instructions
```

`device.json` records at least:

- chip target and MAC/serial;
- secure-boot scheme and public-key SHA-256;
- HMAC block index;
- FE key block indices and key size;
- `CRYPT_CNT` state at provisioning time;
- tool and ESP-IDF versions;
- creation date.

Packing:

```sh
pqcard keys pack --out pqcard-keys-<serial>.tar.age keys/
```

The CLI accepts either the directory or the packed archive. Unpacked material
must go to a `0700` temporary directory and be removed afterwards. Use `age` by
default; allow `gpg` only if it can be added without inventing crypto.

Loss consequences, to be stated in the bundle README and onboarding doc:

- Lost signing key: the device can still run the current signed firmware and
  new user keys can be provisioned, but no new firmware can ever be signed.
- Lost FE key: the device remains usable with flash encryption off, but flash
  encryption can never be enabled on that device.
- Lost PIN: keys are not recoverable; use the PW3-authenticated delete path
  before handover.

Keys must never be committed. Add `*.pem`, `*.bin` key files, `*.age`, and
flash backups to `.gitignore`.

## 5. CLI

Proposed commands. Exact names can change, but keep the verbs separate.

### `pqcard keys init`

Generate the per-device bundle:

- RSA-3072 secure-boot signing key;
- 64-byte XTS-AES-256 FE key;
- `device.json`.

Refuse to overwrite an existing bundle without `--force`.

### `pqcard keys pack` / `pqcard keys unpack`

Pack or unpack the `keys/` directory. Unpack into a temporary directory with
`0700` permissions. Never print key material.

### `pqcard lockdown`

One-time, irreversible provisioning. It must:

1. Read the eFuse summary and validate the board, block map, and expected state.
2. Print a plan and require `--confirm` plus the device serial.
3. Burn the HMAC key with read/write/purpose protection.
4. Burn the FE key halves with read/write/purpose protection.
5. Burn the secure-boot digest and revoke digest slots 1 and 2.
6. Sign the firmware bundle.
7. Flash the signed bootloader, partition table, and app while secure boot is
   still disabled.
8. Verify boot and signature acceptance.
9. Burn `SECURE_BOOT_EN=1`.
10. Verify signed boot.
11. Burn secure-download mode and JTAG-disable fuses.
12. Verify the update path and report the final security state.

Before step 9, confirm the UART0 recovery harness can sync with the ROM. USB ROM
download will be gone after `SECURE_BOOT_EN` is burned.

`--plan` must be safe to run on a production device and change nothing.
`--confirm` is the only mode that writes eFuses.

Do **not** enable flash encryption in this command. The FE key is only reserved.

### `pqcard flash`

Sign and flash an update:

- validate the bundle against `device.json`;
- sign the bootloader and app;
- write the signed images over UART0;
- use `--no-stub` when Secure Download mode is active;
- never touch eFuses.

Refuse if the device does not match the key bundle or is not locked down.
The CLI must not assume USB ROM download is available after lockdown.

### `pqcard export`

Produce artifacts for standard tools:

```text
out/
  bootloader.signed.bin
  partition-table.bin
  pico_openpgp.signed.bin
  flash_args
  README.txt
```

No flash encryption is applied. The README must include the UART `esptool
--no-stub write_flash @flash_args` command and the signing/verification steps.
This is the manual/repurposing path.

### `pqcard status` / `pqcard verify`

Before secure-download mode: parse `espefuse summary`.

After secure-download mode: use `esptool get_security_info` and boot logs, since
`espefuse.py` no longer works.

Report at least:

- secure boot enabled;
- digest slot state;
- HMAC block purpose/protection;
- FE key presence/protection and `CRYPT_CNT` state;
- secure download mode;
- JTAG-disable state.

### Update transport after lockdown

On ESP32-S2, `SECURE_BOOT_EN` disables the ROM's USB-OTG stack. DFU and USB
serial-emulation download are no longer available, and Secure Download Mode is
UART-only. The application's USB OTG/TinyUSB stack is separate and is expected
to keep working, so the CCID interface and signing should still work over USB.

Options, in order of preference for the current hardware:

1. **Application-level update over USB CCID (planned).** Add OTA-style
   partitions and a vendor APDU that streams a signed image into the inactive
   slot. This is the only software-only update path for the S2 Mini and the
   preferred one-cable UX for a future board.
2. **UART0 ROM download.** Requires UART0 (GPIO43/44) to be physically
   accessible, or an onboard USB-UART bridge. Wire TX/RX/GND to a 3.3V USB-UART
   adapter or Raspberry Pi. Use Secure Download Mode and `esptool --no-stub`.
   The LOLIN S2 Mini does not expose these pins.
3. **USB-UART bridge on a future board revision.** Put a CP210x/FTDI-class
   bridge on the same USB-C connector. This gives one-cable flashing without
   relying on the native USB ROM stack.
4. **DFU over native USB.** Not available after secure boot. Do not plan on it.

Do not set `DIS_DOWNLOAD_MODE` until the CCID update path and OTA rollback have
been validated. On a board with UART0, keep ROM download as a recovery path.
On the S2 Mini, UART is already inaccessible, so the CCID path is mandatory
before secure boot.

### CCID firmware update design

See:
- [ADR-001: CCID A/B Firmware Update Protocol, Partition Layout, Rollback, and Dual-Signature Authorization](ADR-001-CCID-OTA.md)
- [CCID A/B Firmware Update Protocol, Partition Layout, Recovery, and Residual Risks](CCID-OTA-PROTOCOL.md)
- [CCID A/B OTA Validation Matrix](OTA-VALIDATION.md)

The update is an A/B OTA update over the existing CCID transport:

- Partition table: `otadata`, `ota_0`, `ota_1`; remove `factory` or keep it only
  as an explicitly understood recovery image. The current 4 MB layout can fit
  two 1 MB OTA slots plus the 1 MB `part0`; validate the exact offsets and
  bootloader size.
- Firmware uses `esp_ota_get_next_update_partition()`,
  `esp_ota_begin()`, `esp_ota_write()`, `esp_ota_end()`, and
  `esp_ota_set_boot_partition()`.
- `esp_ota_end()` verifies the image and, when built with secure boot, the
  secure-boot signature. The bootloader verifies it again on boot. The device
  must check the return value and only switch slots on success.
- The host sends the **signed** app image (including its signature block), not
  a raw unsigned binary. The host also verifies the signature before sending.
- Protocol: vendor APDU commands for begin (size, version, SHA-256), data
  chunks (offset + payload), end, activate, abort, and status. Require PW3/admin
  authentication before starting an update to prevent unauthorized downgrade
  or DoS.
- Power-loss safety: write to the inactive slot; the old slot stays bootable
  until `esp_ota_set_boot_partition()` succeeds. If power fails mid-write, the
  old slot boots.
- Rollback: enable `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` and have the app call
  `esp_ota_mark_app_valid_cancel_rollback()` after a startup self-test. Without
  this, a validly signed but crashing image can brick the device because there
  is no UART recovery. This is OTA rollback, not eFuse anti-rollback.
- The host tool waits for the device to reboot, reconnects over CCID, checks the
  running version, and reports whether the update succeeded or rolled back.
- Security limits: without anti-rollback, a validly signed older image can be
  replayed. PW3 gating and not retaining signed images reduce exposure. Document
  the residual risk.

## 6. Build and firmware work

- Add a lockdown build flavor, e.g. `PQCARD_LOCKDOWN=1`, with:
  - `OPENPGP_HMAC_KEY_ID=3`;
  - `CONFIG_SECURE_BOOT=y`;
  - RSA-3072 signing key path;
  - signed-binary generation enabled (or signing done by the CLI);
  - secure-boot configuration that revokes unused digest slots;
  - **no** `CONFIG_SECURE_FLASH_ENC_ENABLED`.
- Relax the `#error` guard in `firmware/sdk-efuse.patch` only for the lockdown
  build, and continue to reject flash encryption and anti-rollback in normal
  builds.
- Mark `part0` with the `encrypted` flag in the partition table now. This is a
  no-op while flash encryption is off and avoids a later partition-table update.
- Add build-time checks for:
  - HMAC block index versus the eFuse map;
  - secure-boot scheme (RSA-3072);
  - signed bootloader size versus the partition-table offset;
  - signed app size plus signature block versus the app partition size;
  - key bundle/device match.
- Keep `otp_platform_init()` validation as-is. It already checks purpose,
  read protection, write protection, and purpose-write protection.
- Add a PW3-authenticated "delete all keys" CLI path if it does not already
  exist. This is the soft-reset path for handover. It does not erase PINs.
- No firmware change is needed for FE; it stays off.

## 7. Documentation

- `docs/SECURITY-ARCH.md`: threat model, claims per layer, residual risks.
- `docs/ONBOARDING.md`: developer runbook with these phases:
  1. Try the normal build; provision a disposable key; sign and verify.
  2. Generate and back up the key bundle; rehearse unpacking it.
  3. Lockdown (wipe `part0`, burn eFuses, flash signed image).
  4. Provision real keys; sign and verify.
  5. Update with a signed image over UART0, including the expected loss of USB
     ROM download after secure boot.
  6. Export artifacts for manual/standard-tool flashing over UART0.
  7. Recovery: bad update, lost key, UART0 fallback.
- `README.md`: short security section linking to the docs. Update the existing
  "default build uses zero eFuse slots" text.
- Key bundle README: backup, loss, and handover instructions.
- Explicit statement that vendor bundles are unsigned and that vendor-signed
  images will not boot on owner-keyed devices.

## 8. Test plan

### Without eFuse burns

- Host tests for `keys init/pack/unpack`, bundle mismatch refusal, signature
  verification, `flash_args` parsing, and export output.
- Build tests for soft, HMAC-only, and lockdown configurations.
- `espsecure.py verify_signature` on every signed artifact.
- CI must never burn eFuses.

### Phase 0: board and update-path readiness

- The current LOLIN S2 Mini has no exposed UART0 and loses USB ROM download
  after secure boot. It is a development board for Phase 1 only.
- Acquire a board with UART0 (GPIO43/44) on a header or pads, or an onboard
  USB-UART bridge, or implement CCID update before Phase 2.
- Verify normal UART flashing, `--no-stub` flashing, and recovery before any
  irreversible eFuse burn.

### CCID update validation

1. Change the partition table to `otadata`, `ota_0`, `ota_1`; verify the app
   still fits with the secure-boot signature block.
2. With secure boot off, send a signed image over CCID and confirm
   `esp_ota_end()` accepts it, the boot partition switches, and the device
   reconnects after reboot.
3. Send a corrupted or wrong-key image and confirm `esp_ota_end()` rejects it
   without switching slots.
4. Cut power mid-write and confirm the old slot still boots.
5. Flash a deliberately crashing but validly signed image and confirm OTA
   rollback returns to the previous slot.
6. Repeat with secure boot enabled and confirm the bootloader verifies the new
   image.

### Phase 1 hardware

On the S2 Mini:

1. Record eFuse summary and flash backup.
2. Burn the HMAC block and protections.
3. Build with `OPENPGP_HMAC_KEY_ID=3`.
4. Provision, sign, reboot, and verify persistence.
5. Confirm the device still boots unsigned firmware (secure boot not enabled).

Phase 1 is low risk: a wrong HMAC index is recoverable by rebuilding with the
correct index; no existing keys need to survive.

### Phase 2a hardware

Prerequisite: a board with a validated UART0 or USB-UART update path. The S2
Mini is not eligible.

1. Build and flash the signed image with secure boot still disabled. Confirm it
   boots and signs.
2. Burn the secure-boot digest and revoke unused digest slots.
3. Burn `SECURE_BOOT_EN=1`.
4. Confirm the signed image boots and an unsigned image is rejected.
5. Confirm a signed update works over UART0 (USB ROM download is already gone).
6. Keep full UART ROM download mode enabled until this is stable.

### Phase 2b hardware

1. Confirm the UART0 harness works before any irreversible step. USB ROM
   download is expected to stop working after `SECURE_BOOT_EN`.
2. Burn secure-download mode and JTAG-disable fuses.
3. Confirm `esptool --no-stub` can flash a signed update over UART0.
4. Confirm `esptool get_security_info` reports the expected state.
5. Confirm native USB still enumerates as CCID and signing works.

Note: on ESP32-S2, secure boot disables the ROM USB stack, so DFU and USB
serial-emulation download are no longer available. Secure Download Mode is
UART-only. The application's USB OTG/TinyUSB stack is separate and is expected
to keep working; verify it on the board. Do not burn `SECURE_BOOT_EN` until the
UART0 recovery path is tested.

### Phase 3 (future, deferred)

- Enable flash encryption using the already-burned key.
- Wipe/re-provision or test in-place encryption on a populated `part0` on a
  separate board.
- Verify `part0` is encrypted and that key operations still work.
- Do not enable FE on the only production board without a rehearsal.

## 9. Phases and acceptance criteria

### Phase 1: HMAC root

Acceptance:

- HMAC block has purpose `HMAC_UP` and read/write/purpose protection.
- Firmware derives `kbase` from the HMAC block.
- Key generation, import, sign, reboot, and persistence work.
- Docs state clearly that Phase 1 is not protection against code execution.

### Phase 2a: Secure boot

Acceptance:

- Signed bootloader and app boot.
- Unsigned or wrong-key images are rejected.
- Signed update works over UART0.
- PIN and signing behavior unchanged.
- E2E test with `ssh-add -T` or `ssh-keygen -Y sign` on the signed firmware.

### Phase 2b: Debug/download lockdown

Acceptance:

- Secure Download mode active.
- `esptool --no-stub` update works over UART0.
- USB ROM download/DFU is confirmed unavailable (expected).
- JTAG disabled.
- `pqcard status` reports the expected state without `espefuse`.
- Native USB CCID and signing still work.

### CCID firmware update

Acceptance:

- Partition table has `otadata`, `ota_0`, `ota_1`; no `factory` fallback unless
  its rollback risk is explicitly accepted.
- A signed image updates over CCID with no UART access.
- A corrupted or wrong-key image is rejected by `esp_ota_end()` and the boot
  slot is not switched.
- Power loss mid-write leaves the old slot bootable.
- A validly signed but crashing image rolls back to the previous slot.
- The host reconnects after reboot and reports the running version.
- PW3 is required to start an update.

### FE key reservation

Acceptance:

- FE key blocks have `XTS_AES_256_KEY_1/2` purpose and protections.
- `CRYPT_CNT` is 0/even.
- `part0` is marked `encrypted`.
- FE key is present in the key bundle.
- Docs state that FE is not enabled and that losing the key prevents future FE.

## 10. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Lost signing key | Two offline copies in separate locations; verify restore before lockdown; document that the device becomes frozen to current firmware. |
| Lost FE key | Include in the bundle; document that FE can never be enabled on that device. |
| Wrong HMAC block index | Rebuild with the correct index; no existing keys at Phase 1. |
| Wrong FE key burned | Verify key fingerprints before burn; FE is off, so the device still boots. |
| Bad signed image after `SECURE_BOOT_EN` | Keep full UART ROM download mode until verified; reflash a corrected signed image over UART0. |
| USB ROM download/DFU is disabled by secure boot on ESP32-S2 | UART0 path required for updates and recovery; never set `DIS_DOWNLOAD_MODE`; consider a USB-UART bridge or app-level CCID update later. |
| S2 Mini has no exposed UART0 | Do not burn `SECURE_BOOT_EN` on it until CCID update and OTA rollback work; otherwise it is unflashable. |
| No recovery path after CCID update failure | A/B slots, OTA rollback, startup self-test, and a validated power-loss test; never set `DIS_DOWNLOAD_MODE` early. |
| Partition layout cannot fit two OTA slots | Size the slots against the signed app; adjust offsets and verify the bootloader still fits before the partition table. |
| APDU update is slow or times out | Chunk size/throughput test; resumable offset; clear timeout and abort handling in host and firmware. |
| Unauthorized downgrade over CCID | Require PW3 to start an update; do not retain signed images; anti-rollback is deferred and documented. |
| Secure Download mode blocks `espefuse` | Do all eFuse verification before enabling it; use `esptool get_security_info` afterwards. |
| Bootloader grows past partition table | Build-time size check; adjust partition-table offset if needed. |
| App signature block overflows partition | Build-time size check. |
| Unused secure-boot digest slots | Revoke slots 1 and 2 at lockdown. |
| No anti-rollback | Document residual risk; BYOK and ephemeral signed images reduce exposure. |
| No flash encryption | Document that metadata, retry counters, and data partitions are readable/modifiable with physical flash access. |
| Single board, no rehearsal | The S2 Mini cannot be a Phase 2 target. Buy a board with UART0/USB-UART before lockdown and rehearse there; use `--plan` and keep the UART recovery path. |

## 11. Deferred work

- Anti-rollback: requires `ota_0`/`ota_1`/`otadata`, removal of the `factory`
  app partition, bootloader config, and app-side valid/invalid marking. Not
  compatible with the current single `factory` partition.
- Factory reset without the old PIN: out of scope. Soft reset is PW3-authenticated
  key deletion.
- Flash encryption enablement: later milestone using the pre-burned key.
- NVS encryption: not needed for the current key storage.
- OTA: not implemented.
- Second secure-boot digest / recovery key: not planned.
- `age` vs `gpg`: choose `age` unless there is a reason not to.

## 12. `DIS_DOWNLOAD_MODE` Evaluation (SB-07)

### Context

`ENABLE_SECURITY_DOWNLOAD` (Secure Download Mode, burned in Stage 2b via `pqcard lockdown --stage 2b`) disables the ROM flasher stub, `espefuse`, SRAM/register reads and writes, and arbitrary code execution in ROM download mode, while still allowing `esptool --no-stub write-flash` over UART0. By contrast, `DIS_DOWNLOAD_MODE` permanently disables ROM download mode altogether—eliminating the UART0 flash-write path (which otherwise bypasses the app-level ML-DSA-87 manifest check for any previously owner-signed RSA-3072 image), at the cost of permanently removing last-resort UART0 recovery.

### Decision

| Target | Decision | Rationale |
| --- | --- | --- |
| **Default `pqcard lockdown` (Stages phase1, 2a, 2b)** | **Do NOT burn `DIS_DOWNLOAD_MODE`** | No stage of `pqcard lockdown` burns `DIS_DOWNLOAD_MODE`. Secure Download Mode (`ENABLE_SECURITY_DOWNLOAD=1`) + `SECURE_BOOT_EN=1` + JTAG disable is the default production baseline. |
| **Deployed LOLIN S2 Mini** | **Keep unburned by default (optional manual final step)** | `SECURE_BOOT_EN=1` already permanently disables the ESP32-S2 ROM USB-OTG download stack, and the S2 Mini does not route UART0 (`GPIO43`/`GPIO44`) to castellated pads. With `ENABLE_SECURITY_DOWNLOAD=1`, an attacker with microsoldering still cannot run unsigned code or `espefuse`; the only residual UART0 risk is flashing an older owner-signed RSA-3072 image (downgrade without ML-DSA-87). Operators who explicitly want to close even microsoldering UART0 downgrade may burn `DIS_DOWNLOAD_MODE=1` manually **only after** physical `SB-05` (#27) passes and a backup card is enrolled. |
| **UART0-equipped boards (`HW-01`)** | **Keep unburned for recovery/dev/CI; optional manual opt-in for deployed units** | Preserves `esptool --no-stub` UART0 recovery if the bootloader or both OTA slots become unusable. Development and hardware CI boards must **never** burn `DIS_DOWNLOAD_MODE`. |

### Brick risk, replacement, and credential re-enrollment plan

- **Brick risk**: If the bootloader or both `ota_0`/`ota_1` partitions become unbootable on a board with `DIS_DOWNLOAD_MODE=1` (or on a LOLIN S2 Mini without microsoldering once `SECURE_BOOT_EN=1`), the board is permanently bricked and cannot be reflashed.
- **Key loss on replacement**: Because `BLOCK_KEY3` (`HMAC_UP`) is randomly generated per chip, read-protected in silicon, and never exported, SSH private keys generated on-card are permanently lost when a board is bricked or replaced.
- **Replacement & re-enrollment procedure**:
  1. Always maintain a second enrolled PQCARD (or an offline recovery SSH key) in `authorized_keys` / GitHub before deploying a locked-down card as a primary credential.
  2. Revoke the bricked/lost card's SSH public keys from all hosts and forges.
  3. Generate a fresh per-device key bundle (`pqcard keys init`) for the replacement board's MAC, back it up as `.tar.age`, and onboard it via [ONBOARDING.md](ONBOARDING.md) (including [Section 7](ONBOARDING.md#7-unified-lockdown-hmac--secure-boot-v2--release-flash-encryption-irreversible)).
  4. Generate new SSH keys on the replacement card (`pqcard keygen`) and enroll the new public keys.

### Cross-references

- [SECURITY-ARCH.md — Security Architecture and Threat Model](SECURITY-ARCH.md)
- [ONBOARDING.md — Section 7: Unified Lockdown](ONBOARDING.md#7-unified-lockdown-hmac--secure-boot-v2--release-flash-encryption-irreversible)
- [FE-VALIDATION.md — Unified Flash Encryption + Secure Boot v2 Validation](FE-VALIDATION.md)
- [SB-VALIDATION.md — Phase 2 Secure Boot v2 Validation](SB-VALIDATION.md)
