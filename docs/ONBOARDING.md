# PQCARD Onboarding and Firmware Update Guide

This guide walks through the full lifecycle of a PQCARD device (LOLIN S2 Mini / ESP32-S2):

1. Generating and backing up your per-device signing key bundle.
2. Downloading, verifying, and signing the latest published firmware release.
3. Performing the initial flash over USB ROM download mode.
4. Changing default PINs, provisioning the on-device ML-DSA-87 update key, and creating SSH keys.
5. Applying future firmware updates over USB CCID (A/B OTA) — with no ROM download mode or UART required.

> **Note on eFuses:** Following sections 1–6 burns **zero eFuses**. Your device remains recoverable over USB ROM download mode until you explicitly opt into Phase 1 HMAC eFuse lockdown (`pqcard lockdown --plan/--confirm`, see [EFUSE-VALIDATION.md](EFUSE-VALIDATION.md)) or Phase 2 hardware Secure Boot (see [SECURITY-PLAN.md](SECURITY-PLAN.md)). Phase 1 binds `part0` storage to a read-protected `HMAC_UP` eFuse (`BLOCK_KEY3`) so a flash dump alone cannot be brute-forced offline, but **Phase 1 is NOT protection against attacker-controlled firmware / code execution** until Secure Boot is enabled. Also note that `HMAC_UP` is generated on-chip and never backed up; losing the chip destroys on-card keys, and losing your `.tar.age` `KeyBundle` prevents signing future updates.

## Contents

- [Prerequisites](#prerequisites)
- [1. Generate and Back Up Your Key Bundle](#1-generate-and-back-up-your-key-bundle)
  - [1.1 Find your board's serial or MAC](#11-find-your-boards-serial-or-mac)
  - [1.2 Generate the bundle](#12-generate-the-bundle)
  - [1.3 Encrypt, back up, and rehearse restore](#13-encrypt-back-up-and-rehearse-restore)
- [2. Download, Verify, and Sign the Latest Firmware](#2-download-verify-and-sign-the-latest-firmware)
  - [2.1 Download and verify the release archive](#21-download-and-verify-the-release-archive)
  - [2.2 Sign and export `esptool` artifacts](#22-sign-and-export-esptool-artifacts)
- [3. Initial Flash Over USB ROM Download Mode](#3-initial-flash-over-usb-rom-download-mode)
- [4. Set PINs, Provision the Update Key, and Create SSH Keys](#4-set-pins-provision-the-update-key-and-create-ssh-keys)
  - [4.1 Change the default PINs](#41-change-the-default-pins)
  - [4.2 Provision the on-device ML-DSA-87 update key](#42-provision-the-on-device-ml-dsa-87-update-key)
  - [4.3 Provision SSH key(s)](#43-provision-ssh-keys)
- [5. Updating Firmware Over USB CCID (A/B OTA)](#5-updating-firmware-over-usb-ccid-ab-ota)
  - [5.1 Download and verify the new release](#51-download-and-verify-the-new-release)
  - [5.2 Sign and upload over CCID](#52-sign-and-upload-over-ccid)
  - [5.3 Confirm status and key persistence](#53-confirm-status-and-key-persistence)
- [6. Rotating the ML-DSA-87 Update Key](#6-rotating-the-ml-dsa-87-update-key)
- [7. Phase 1 HMAC eFuse Lockdown (Optional)](#7-phase-1-hmac-efuse-lockdown-optional)
- [8. Phase 2 Secure Boot v2 Lockdown (Irreversible)](#8-phase-2-secure-boot-v2-lockdown-irreversible)
- [9. Recovery and Troubleshooting](#9-recovery-and-troubleshooting)

---

## Prerequisites

- **Hardware**: LOLIN S2 Mini (ESP32-S2) and a USB-C **data** cable.
- **Host software**: `pqcard`, `pqcard-agent`, `esptool`, `espsecure`, `openssl` 3.5+ (with `ML-DSA-87`), `age`, `pinentry`, and a running `pcscd` service. Follow [INSTALL.md](INSTALL.md) for Ubuntu/Debian and NixOS setup instructions before starting.

---

## 1. Generate and Back Up Your Key Bundle

Each PQCARD device gets its own offline key bundle containing:

- `secure_boot_signing_key.pem` — RSA-3072 key used to sign the bootloader and app (ESP32-S2 Secure Boot v2 format).
- `update_signing_key.pem` / `update_signing_key.pub.bin` — dedicated ML-DSA-87 key used to authorize CCID OTA manifests.
- `flash_encryption_key.bin` — 64-byte per-device key (reserved for future Flash Encryption).
- `device.json` — chip, device serial/MAC, and SHA-256 public-key fingerprints.

### 1.1 Find your board's serial or MAC

- **New / un-flashed board**: put the board into USB ROM download mode (hold **BOOT**, press and release **RST**, then release **BOOT**) and run:
  ```sh
  esptool --chip esp32s2 --port /dev/ttyACM0 chip-id
  ```
  Use the printed `MAC:` (for example `80:65:99:4f:3d:88`) as `<BOARD-SERIAL>`.
- **Board already running PQCARD**: read the USB serial string:
  ```sh
  lsusb -d 2e8a:10ff -v 2>/dev/null | grep iSerial
  ```

### 1.2 Generate the bundle

```sh
pqcard keys init --serial <BOARD-SERIAL> --out keys-<BOARD-SERIAL>
```

Expected output:

```text
Created key bundle in keys-<BOARD-SERIAL>
  chip=esp32s2 serial=<BOARD-SERIAL>
  secure_boot_sha256=<64-hex>
  update_signing_sha256=<64-hex>
  flash_encryption_sha256=<64-hex>
```

### 1.3 Encrypt, back up, and rehearse restore

Pack the bundle into an `age`-encrypted archive (prompts for a strong passphrase, or pass `--recipient age1...` to encrypt to an `age` public key):

```sh
pqcard keys pack --out pqcard-keys-<BOARD-SERIAL>.tar.age keys-<BOARD-SERIAL>
```

Rehearse decrypting the backup right away to verify your passphrase/identity and archive integrity:

```sh
pqcard keys unpack --out keys-verify pqcard-keys-<BOARD-SERIAL>.tar.age
diff -ru keys-<BOARD-SERIAL> keys-verify
rm -rf keys-verify
```

Store `pqcard-keys-<BOARD-SERIAL>.tar.age` in an offline backup (password manager, encrypted USB drive, etc.). Once verified, you can remove the plaintext `keys-<BOARD-SERIAL>/` directory — both `pqcard export` and `pqcard update` accept `.tar.age` directly (pass `--identity <keyfile>` if you encrypted with an `age` recipient instead of a passphrase).

---

## 2. Download, Verify, and Sign the Latest Firmware

### 2.1 Download and verify the release archive

Download the latest `pqcard-firmware-<VERSION>.zip` and `SHA256SUMS` from the [GitHub Releases page](https://github.com/gjolly/pqcard/releases):

```sh
VERSION=v0.4.0   # replace with the latest published tag
BASE_URL="https://github.com/gjolly/pqcard/releases/download/${VERSION}"

curl -fsSLO "${BASE_URL}/pqcard-firmware-${VERSION}.zip"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

Or with the GitHub CLI:

```sh
gh release download --repo gjolly/pqcard \
  --pattern "pqcard-firmware-*.zip" \
  --pattern "SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

Unzip the release into a working directory:

```sh
unzip -d pqcard-fw "pqcard-firmware-${VERSION}.zip"
```

Each GitHub Release publishes two top-level assets built from the pinned ESP-IDF 5.5 toolchain with the default software-fallback storage mode (`OPENPGP_HMAC_KEY_ID` unset) and `esp_app_desc_t.version` set to the tag without the leading `v` (for example `v0.4.0` → `0.4.0`):

- `SHA256SUMS` — SHA-256 checksum covering `pqcard-firmware-<VERSION>.zip`.
- `pqcard-firmware-<VERSION>.zip` — unsigned ESP32-S2 A/B OTA build outputs at the archive root:
  - `bootloader/bootloader.bin` (flash offset `0x1000`)
  - `partition_table/partition-table.bin` (flash offset `0x10000`)
  - `ota_data_initial.bin` (flash offset `0x18000`)
  - `pico_openpgp.bin` (flash offset `0x20000` for initial flash, or streamed into the inactive A/B slot via `pqcard update`)
  - `flash_args` (ESP-IDF `esptool` options and offsets; leaves `part0` at `0x200000` untouched)

### 2.2 Sign and export `esptool` artifacts

Use `pqcard export` to sign the bootloader and application image with your device's RSA-3072 key, verify both signatures host-side via `espsecure`, and generate a self-contained `flash_args` directory:

```sh
pqcard export \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --build-dir pqcard-fw \
  --out out-signed
```

Expected output:

```text
Exported signed esptool artifacts to out-signed
  bootloader : bootloader.signed.bin
  part table : partition-table.bin
  otadata    : ota_data_initial.bin
  app        : pico_openpgp.signed.bin
  flash_args : flash_args
```

> `out-signed/flash_args` writes only `0x1000` (bootloader), `0x10000` (partition table), `0x18000` (`otadata`), and `0x20000` (`ota_0`). The key-storage partition `part0` (`0x200000`, 1 MB) is **not** touched, so any pre-existing SSH/OpenPGP keys on the card survive an A/B layout upgrade intact.

---

## 3. Initial Flash Over USB ROM Download Mode

1. Put the LOLIN S2 Mini into **USB ROM download mode**:
   - Hold the **BOOT** button (`GPIO0`),
   - Press and release **RST**,
   - Release **BOOT**.
2. Confirm the ROM bootloader serial port appeared (usually `/dev/ttyACM0`):
   ```sh
   ls -la /dev/ttyACM*
   ```
3. Flash the signed A/B image:
   ```sh
   (cd out-signed && esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args)
   ```
4. Press **RST** on the board to leave ROM download mode and boot into normal USB CCID mode.
5. Verify the card responds and reports the expected firmware version and A/B OTA state:
   ```sh
   pqcard status
   pqcard update-key status
   ```
   Expected output:
   ```text
   version=1 slots=8 pw1_retries=3 pw3_retries=3
   levels=44,65,87
   slot=0 boot=confirmed session=idle version=0.4.0 security_version=1
   update_key=unprovisioned
   ```
   If you are upgrading an existing card, confirm your keys survived with `pqcard list`.

---

## 4. Set PINs, Provision the Update Key, and Create SSH Keys

### 4.1 Change the default PINs

Fresh cards ship with the standard OpenPGP defaults: Signing PIN (`PW1`) = `123456`, Admin PIN (`PW3`) = `12345678`. Change both immediately:

```sh
pqcard pin change --pin pw3
pqcard pin change --pin pw1
```

### 4.2 Provision the on-device ML-DSA-87 update key

Store your bundle's ML-DSA-87 public key on the card (prompts for Admin PIN / `PW3`):

```sh
pqcard update-key provision --keys pqcard-keys-<BOARD-SERIAL>.tar.age
pqcard update-key status
```

Expected output:

```text
Provisioned ML-DSA-87 update key sha256=<64-hex>
slot=0 boot=confirmed session=idle version=0.4.0 security_version=1
update_key=ML-DSA-87 sha256=<64-hex>
```

Verify that the printed `sha256` matches `update_signing.public_key_sha256` in your key bundle's `device.json`. Unplug and replug the USB cable and run `pqcard update-key status` once more to confirm persistence.

### 4.3 Provision SSH key(s)

Generate a post-quantum composite SSH key on the card (private material never leaves the device; prompts for Admin PIN / `PW3`):

```sh
pqcard keygen --alg ssh-mldsa44-ed25519 --comment "user@host"
pqcard list
```

For legacy servers or GitHub (until they support composite ML-DSA keys), you can also generate a transitional `ecdsa-sha2-nistp521` key in another slot:

```sh
pqcard keygen --alg ecdsa-sha2-nistp521 --comment "user@host-github"
```

Start the SSH agent and verify the keys are visible to OpenSSH:

```sh
pqcard agent
eval "$(pqcard env)"
ssh-add -l
```

---

## 5. Updating Firmware Over USB CCID (A/B OTA)

After initial onboarding, you **do not** need ROM download mode, `esptool`, or a UART adapter to update firmware. Updates are streamed directly over USB CCID into the inactive A/B slot (`ota_0` ↔ `ota_1`), dual-signed with your RSA-3072 and ML-DSA-87 keys, and automatically rolled back by the bootloader if the new image fails to boot.

### 5.1 Download and verify the new release

```sh
NEW_VERSION=v0.4.1   # replace with the target release tag
BASE_URL="https://github.com/gjolly/pqcard/releases/download/${NEW_VERSION}"

curl -fsSLO "${BASE_URL}/pqcard-firmware-${NEW_VERSION}.zip"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
unzip -d pqcard-fw-new "pqcard-firmware-${NEW_VERSION}.zip"
```

### 5.2 Sign and upload over CCID

Run `pqcard update` with your key bundle and the new `pico_openpgp.bin`:

```sh
pqcard update \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  pqcard-fw-new/pico_openpgp.bin
```

What happens automatically:

1. **Host-side dual signing**: `pqcard` signs `pico_openpgp.bin` with your RSA-3072 key (`espsecure`), verifies the RSA signature, builds the 120-byte canonical OTA manifest, and signs it with your ML-DSA-87 key.
2. **Pre-erase authorization**: prompts for your Admin PIN (`PW3`) and sends the signed manifest (`BEGIN`). The card verifies the ML-DSA-87 signature against its provisioned update key **before** erasing the inactive flash slot.
3. **Chunked CCID streaming**: streams the ~590 KB signed image in 4 KB chunks (~12 seconds on real hardware).
4. **Verification & activation**: the card verifies the streamed SHA-256 digest and runs `esp_ota_end()`, marks the new slot as `PENDING_VERIFY`, and reboots automatically.
5. **Self-test & confirmation**: the new firmware boots, runs its startup self-test, confirms the slot (`esp_ota_mark_app_valid_cancel_rollback()`), and re-enumerates over USB CCID. `pqcard update` reconnects and verifies the slot switch and new version string.

Expected output:

```text
Updated slot 0 -> 1 (0.4.0 -> 0.4.1, boot=confirmed, 589824 bytes in 12.2s)
```

### 5.3 Confirm status and key persistence

```sh
pqcard update-key status
pqcard list
```

Your existing SSH keys in `part0` remain untouched across every OTA update.

---

## 6. Rotating the ML-DSA-87 Update Key

If you want to rotate your on-device ML-DSA-87 update key (for example on a schedule or after retiring a backup medium), generate a new bundle and authorize the rotation with the current key (requires Admin PIN / `PW3`):

```sh
pqcard keys init --serial <BOARD-SERIAL> --out keys-v2
pqcard keys pack --out pqcard-keys-<BOARD-SERIAL>-v2.tar.age keys-v2

pqcard update-key rotate \
  --old-keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --new-keys pqcard-keys-<BOARD-SERIAL>-v2.tar.age

pqcard update-key status
```

The rotation statement is signed by the old ML-DSA-87 key; once committed, updates signed with the old key are immediately rejected (`0x6982`, exit code `2`).

> **Important:** Once hardware Secure Boot v2 is enabled on a device, the RSA-3072 Secure Boot digest in eFuse is immutable. Keep your original `secure_boot_signing_key.pem` backed up even if you rotate the ML-DSA-87 update key.

---

## 7. Phase 1 HMAC eFuse Lockdown (Optional)

Phase 1 binds `part0` storage (`kbase`) to a read-, write-, and purpose-protected `HMAC_UP` key in `BLOCK_KEY3` (`OPENPGP_HMAC_KEY_ID=3`) and reserves `BLOCK_KEY1`/`BLOCK_KEY2` for the bundle's XTS-AES-256 flash-encryption key while keeping `SPI_BOOT_CRYPT_CNT=0` (Flash Encryption **off**) and `SECURE_BOOT_EN=0` (Secure Boot **off**).

> **Warnings before proceeding:**
> - **Irreversible eFuse burn:** `BLOCK_KEY1`, `BLOCK_KEY2`, and `BLOCK_KEY3` are permanently written and read/write/purpose protected. Use your real, backed-up `pqcard-keys-<MAC>.tar.age` bundle (section 1).
> - **`part0` is wiped:** `pqcard lockdown --confirm` erases `part0` (`0x200000`, 1 MiB) so stale software-rooted keys and PINs cannot persist. Back up or re-enroll any existing SSH keys first.
> - **Security non-claim:** Phase 1 prevents offline PIN brute force from a raw flash dump alone, but **does NOT protect against attacker-controlled firmware / code execution** until Phase 2 Secure Boot is enabled.
> - **Key loss:** `BLOCK_KEY3` (`HMAC_UP`) is generated randomly at lockdown time and never stored off-chip; losing the chip destroys on-card keys. Losing your `.tar.age` bundle prevents signing future updates or pre-encrypting Phase 3 images.

### 7.1 Download and verify the `lockdown` release archive

Download `pqcard-firmware-lockdown-<TAG>.zip` and `SHA256SUMS` from the [GitHub Releases](https://github.com/gjolly/pqcard/releases) page, verify the checksum, and unzip:

```sh
sha256sum -c --ignore-missing SHA256SUMS
unzip -d pqcard-fw-lockdown pqcard-firmware-lockdown-<TAG>.zip
```

*(Alternatively, on NixOS you can build it locally with `PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3 BUILD_DIR=pqcard-fw-lockdown bash firmware/build.sh`.)*

### 7.2 Inspect the dry-run plan (`--plan`)

Put the board into USB ROM download mode (hold **BOOT**, tap **RST**, release **BOOT**), verify `/dev/ttyACM0` is present, and run `--plan` (strictly read-only):

```sh
pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --build-dir pqcard-fw-lockdown \
  --plan
```

Confirm the printed `Device MAC`, `CRYPT_CNT: 0`, and that `BLOCK_KEY1`–`BLOCK_KEY3` are virgin (`USER`, readable/writeable).

### 7.3 Burn eFuses, wipe `part0`, and flash lockdown firmware (`--confirm`)

With the board still in ROM download mode (if `espefuse` reset `/dev/ttyACM0` after `--plan`, wait 1–2 s for it to re-enumerate):

```sh
pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --build-dir pqcard-fw-lockdown \
  --confirm \
  --serial <BOARD-SERIAL>
```

Type `LOCKDOWN <mac>` when prompted. `pqcard lockdown` will:

1. Burn and read/write/purpose-protect `BLOCK_KEY3` (`HMAC_UP`), `BLOCK_KEY1` (`XTS_AES_256_KEY_1`), and `BLOCK_KEY2` (`XTS_AES_256_KEY_2`) in a single `espefuse burn-key` batch, keeping `SPI_BOOT_CRYPT_CNT=0`.
2. Verify the post-burn `espefuse summary`.
3. Erase `part0` (`0x200000`, `0x100000` = 1 MiB) and flash the `PQCARD_LOCKDOWN=1` A/B firmware.
4. Prompt you to press the **RST** button (or unplug/replug USB) to exit ROM download mode, then wait for CCID re-enumeration and print the post-reboot `pqcard status`.

### 7.4 Verify security state and re-initialize PINs / keys

```sh
pqcard status
```

Confirm the output includes:

```text
build=lockdown hmac_key_id=3
hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)
fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)
crypt_cnt=0(disabled)
secure_boot=disabled digests=0:absent,1:absent,2:absent
secure_download=disabled jtag=enabled
```

Because `part0` was wiped, repeat [Section 4](#4-set-pins-provision-the-update-key-and-create-ssh-keys) to change the default PINs (`pqcard pin change`), re-provision your ML-DSA-87 update key (`pqcard update-key provision`), and generate/import your SSH keys. To clear all SSH slots later without touching PINs or the update key, run `pqcard reset`.

---

## 8. Phase 2 Secure Boot v2 Lockdown (Irreversible)

> **BYOK model:** PQCARD never ships vendor-signed firmware. You own the RSA-3072 Secure Boot key (`secure_boot_signing_key.pem`) inside your `.tar.age` key bundle. Burning `SECURE_BOOT_EN=1` permanently binds the chip to your public-key digest in `BLOCK_KEY0` and **permanently disables ESP32-S2 USB ROM download**. On a LOLIN S2 Mini (which does not expose UART0 `GPIO43`/`GPIO44`), dual-signature CCID A/B OTA (`pqcard update`) is the **only** remaining firmware update path.

### 8.1 Pre-gate checklist (complete BEFORE Stage 2b)

Do **not** run Stage 2b (`SECURE_BOOT_EN=1`) until every item below is verified:

- [ ] Phase 1 HMAC eFuse lockdown ([Section 7](#7-phase-1-hmac-efuse-lockdown-optional)) is complete (`BLOCK_KEY3` `HMAC_UP`, `BLOCK_KEY1`/`BLOCK_KEY2` `XTS_AES_256_KEY_1/2`, `SPI_BOOT_CRYPT_CNT=0`).
- [ ] Dual-signature CCID A/B OTA (`pqcard update`) has been verified on this board ([Section 5](#5-updating-firmware-over-usb-ccid-ab-ota)).
- [ ] Your encrypted key bundle (`pqcard-keys-<SERIAL>.tar.age`) is backed up in two separate locations and restore (`pqcard keys unpack`) has been rehearsed.
- [ ] Emulated Secure Boot v2 rehearsal passes (`nix run .#qemu-ci -- sb`; see [SB-VALIDATION.md](SB-VALIDATION.md)).
- [ ] You accept that USB ROM recovery is permanently disabled on the LOLIN S2 Mini once `SECURE_BOOT_EN=1` is burned.

### 8.2 Stage 2a: Burn `BLOCK_KEY0` digest, revoke slots 1–2, and rehearse signed boot (`SECURE_BOOT_EN=0`)

Stage 2a works on both already-Phase-1-locked boards (preserving `part0` keys and leaving `BLOCK_KEY1`–`BLOCK_KEY3` untouched) and virgin boards (burning Phase 1 + Stage 2a together). It burns your RSA-3072 public-key digest into `BLOCK_KEY0` (`SECURE_BOOT_DIGEST0`, write-protected, readable), revokes unused digest slots 1 and 2 (`SECURE_BOOT_KEY_REVOKE1=1`, `SECURE_BOOT_KEY_REVOKE2=1` — one production digest, no recovery digest), and flashes the RSA-3072-signed `PQCARD_LOCKDOWN=1` (`CONFIG_SECURE_BOOT_V2_ENABLED=y`) bootloader and app while keeping `SECURE_BOOT_EN=0` and `SPI_BOOT_CRYPT_CNT=0`.

Put the board in USB ROM download mode (hold **BOOT**, tap **RST**, release **BOOT**), then run `--plan` first:

```sh
pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --build-dir pqcard-fw-lockdown \
  --stage 2a \
  --plan
```

Confirm the plan shows `BLOCK_KEY0 <- RSA-3072 public-key digest`, `SECURE_BOOT_KEY_REVOKE1=1, SECURE_BOOT_KEY_REVOKE2=1`, `SECURE_BOOT_EN stays 0`, and `CRYPT_CNT: 0`. Then execute Stage 2a:

```sh
pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --build-dir pqcard-fw-lockdown \
  --stage 2a \
  --confirm \
  --serial <BOARD-SERIAL>
```

Type `LOCKDOWN-2A <mac>` when prompted, then press **RST** when prompted to boot into CCID mode. Verify the pre-gate before proceeding:

1. `pqcard status` reports `secure_boot=disabled digests=0:present,1:revoked,2:revoked secure_download=disabled jtag=enabled crypt_cnt=0(disabled)`.
2. Existing SSH keys and signing still work (`pqcard list`, `ssh-keygen -Y sign`).
3. A dual-signed CCID update (`pqcard update`) succeeds cleanly.

### 8.3 Stage 2b: Enable Secure Boot v2, Secure Download Mode, and JTAG disable (**IRREVERSIBLE**)

> **IRREVERSIBLE POINT OF NO RETURN:** Stage 2b burns `DIS_BOOT_REMAP=1`, `DIS_LEGACY_SPI_BOOT=1`, `HARD_DIS_JTAG=1`, `SOFT_DIS_JTAG=1`, `ENABLE_SECURITY_DOWNLOAD=1`, `SECURE_BOOT_EN=1`, and write-protects `RD_DIS` in a single atomic `espefuse` batch. `SPI_BOOT_CRYPT_CNT` remains `0` (Flash Encryption stays off) and `DIS_DOWNLOAD_MODE` is **not** burned. After this step, `espefuse` and USB ROM download are permanently disabled on ESP32-S2.

Re-enter USB ROM download mode, inspect `--plan`, and confirm Stage 2b:

```sh
pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --stage 2b \
  --plan

pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --stage 2b \
  --confirm \
  --serial <BOARD-SERIAL>
```

Type `LOCKDOWN-2B <mac>` when prompted, then press **RST** to boot into signed normal CCID mode. Confirm `pqcard status` reports:

```text
build=lockdown hmac_key_id=3
hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)
fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)
crypt_cnt=0(disabled)
secure_boot=enabled digests=0:present,1:revoked,2:revoked
secure_download=enabled jtag=hard+soft-disabled
```

### 8.4 Key management, key loss, and handover after Secure Boot v2

PQCARD separates two distinct update keys:

| Key | Location | Rotatable? | Loss consequence |
| --- | --- | --- | --- |
| **RSA-3072 Secure Boot key** (`secure_boot_signing_key.pem`) | Digest in `BLOCK_KEY0` (slots 1 & 2 revoked) | **No** (immutable after `SECURE_BOOT_EN=1`) | Permanently freezes the device to its currently installed firmware. Existing SSH keys and new `pqcard keygen` continue to work, but no future firmware can ever be signed. |
| **ML-DSA-87 CCID update key** (`update_signing_key.pem`) | Public key in `part0` (`0x1028`) | **Yes** (`pqcard update-key rotate`, requires PW3 + old key) | Prevents authorizing CCID OTA updates (`pqcard update`). |

- **Handover (`pqcard reset`)**: Requires PW3 (`pqcard reset` / `pqcard delete --all`). Wipes all occupied SSH key slots (`0..7`) while preserving PINs and the ML-DSA-87 update key. Note that a previous owner who retains `secure_boot_signing_key.pem` (and an update path) can still sign firmware for that chip.
- **Intentionally freezing firmware**: Under the BYOK model, destroying `secure_boot_signing_key.pem` after Stage 2b lockdown is the only way to prevent even the owner from signing extracting firmware later (at the cost of permanently preventing future firmware updates).

---

## 9. Recovery and Troubleshooting

Every failure path leaves the active OTA slot bootable and preserves `part0` keys:

| Exit code | Error | Cause | What to do |
| --- | --- | --- | --- |
| `2` | `ManifestAuthError` (`0x6982`) | Wrong ML-DSA-87 key or unauthorized manifest (inactive slot was **not** erased) | Check you passed the matching key bundle for this device (`pqcard update-key status`). |
| `3` | `ImageVerifyError` (`0x6A80`) | Corrupt image, digest mismatch, or invalid RSA-3072 signature at `END` | Re-verify `SHA256SUMS` on the downloaded firmware and retry `pqcard update`. |
| `4` | `TransferError` | USB disconnect, power loss, or transport timeout mid-stream | Replug USB, confirm `pqcard update-key status` shows `session=idle` on the previous slot, and retry. |
| `5` | `RollbackDetectedError` | New firmware crashed or failed self-test and the bootloader automatically rolled back | The card is already safely back on the previous working slot. Do not re-flash the broken image. |
| `6` | `ReconnectTimeoutError` | Card did not re-enumerate within `--reconnect-timeout` (default `60` s) | Unplug and replug USB, then run `pqcard update-key status` to see which slot booted. |

### Wrong Admin PIN (`0x63Cx`)

Entering an incorrect `PW3` returns `Card returned 63C<remaining>` (3 retries total). A single successful `PW3` entry resets the counter to `3`. Do not exhaust all 3 retries.

### Power loss mid-update

Unplugging USB during `pqcard update` is safe: `otadata` is only updated after the full image has been written and verified at `END`. Replug the card, confirm `pqcard update-key status` shows `boot=confirmed session=idle` on your previous slot, and retry the update.

### Further reading

- [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md) — partition layout, APDU wire format, and protocol reference
- [OTA-VALIDATION.md](OTA-VALIDATION.md) — QEMU and physical LOLIN S2 Mini validation results
- [EFUSE-VALIDATION.md](EFUSE-VALIDATION.md) — Phase 1 HMAC eFuse block map, QEMU validation matrix, and physical hardware checklist
- [SB-VALIDATION.md](SB-VALIDATION.md) — Phase 2 Secure Boot v2 QEMU validation matrix, observed error codes, and physical checklist
- [SECURITY-PLAN.md](SECURITY-PLAN.md) — roadmap for eFuse HMAC, Secure Boot v2, `DIS_DOWNLOAD_MODE` evaluation, and Flash Encryption
