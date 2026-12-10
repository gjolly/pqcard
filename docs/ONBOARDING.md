# PQCARD Onboarding and Firmware Update Guide

PQCARD is feature complete. The **lockdown firmware** is the standard release for deploying a PQCARD device (LOLIN S2 Mini / ESP32-S2).

> [!CAUTION]
> **Hardware lockdown is irreversible.** Confirming lockdown permanently burns eFuses, binds the device to your Secure Boot key, disables USB ROM download, and erases any existing PINs, SSH keys, and provisioned update key from the card. On the LOLIN S2 Mini, USB CCID is the only remaining firmware update path. To try PQCARD while keeping USB ROM reflashing available, follow [Development and Evaluation](DEVELOPMENT.md). That setup uses the `soft` firmware and lacks the hardware HMAC storage root, Secure Boot v2, and flash encryption.

## Contents

- [Prerequisites](#prerequisites)
- [1. Generate and Back Up Your Key Bundle](#1-generate-and-back-up-your-key-bundle)
- [2. Download and Verify the Lockdown Firmware](#2-download-and-verify-the-lockdown-firmware)
- [3. Install the Firmware and Permanently Lock Down the Device](#3-install-the-firmware-and-permanently-lock-down-the-device)
  - [3.1 Pre-lockdown checklist](#31-pre-lockdown-checklist)
  - [3.2 Inspect the dry-run plan](#32-inspect-the-dry-run-plan---plan)
  - [3.3 Execute hardware lockdown](#33-execute-hardware-lockdown---confirm-irreversible)
  - [3.4 Verify the security state](#34-verify-the-security-state)
- [4. Set PINs, Provision the Update Key, and Create SSH Keys](#4-set-pins-provision-the-update-key-and-create-ssh-keys)
- [5. Updating Firmware Over USB CCID (A/B OTA)](#5-updating-firmware-over-usb-ccid-ab-ota)
- [6. Rotating the ML-DSA-87 Update Key](#6-rotating-the-ml-dsa-87-update-key)
- [7. Key Custody and UART0 Recovery](#7-key-custody-and-uart0-recovery)
- [8. Recovery and Troubleshooting](#8-recovery-and-troubleshooting)

---

## Prerequisites

- **Hardware**: LOLIN S2 Mini (ESP32-S2) and a USB-C **data** cable.
- **Host software**: `pqcard`, `pqcard-agent`, `esptool`, `espefuse`, `espsecure`, `openssl` 3.5+ (with `ML-DSA-87`), `age`, `pinentry`, and a running `pcscd` service. Follow [INSTALL.md](INSTALL.md) for Ubuntu/Debian and NixOS setup instructions before starting.

---

## 1. Generate and Back Up Your Key Bundle

Each PQCARD device gets its own offline key bundle containing:

- `secure_boot_signing_key.pem` — RSA-3072 key used to sign the bootloader and app (ESP32-S2 Secure Boot v2 format).
- `update_signing_key.pem` / `update_signing_key.pub.bin` — dedicated ML-DSA-87 key used to authorize CCID OTA manifests.
- `flash_encryption_key.bin` — 64-byte per-device XTS-AES-256 Flash Encryption key (burned during hardware lockdown and used for offline UART0 recovery via `pqcard export --encrypt`).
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

Store `pqcard-keys-<BOARD-SERIAL>.tar.age` in an offline backup (password manager, encrypted USB drive, etc.). Once verified, you can remove the plaintext `keys-<BOARD-SERIAL>/` directory — `pqcard lockdown`, `pqcard export`, and `pqcard update` accept `.tar.age` directly (pass `--identity <keyfile>` if you encrypted with an `age` recipient instead of a passphrase).

---

## 2. Download and Verify the Lockdown Firmware

Download the lockdown archive and its checksums from [GitHub Releases](https://github.com/gjolly/pqcard/releases). PQCARD publishes unsigned, unencrypted firmware under a bring-your-own-keys model. In the next step, `pqcard lockdown` signs and encrypts the images with your per-device key bundle before flashing them.

```sh
VERSION=vX.Y.Z   # replace with the release tag you want to install
BASE_URL="https://github.com/gjolly/pqcard/releases/download/${VERSION}"
ARCHIVE="pqcard-firmware-lockdown-${VERSION}.zip"

curl -fsSLO "${BASE_URL}/${ARCHIVE}"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

Once the lockdown archive reports `OK`, extract it.

```sh
unzip -d pqcard-fw-lockdown "${ARCHIVE}"
```

---

## 3. Install the Firmware and Permanently Lock Down the Device

`pqcard lockdown` can provision a fresh board directly. It enables the HMAC eFuse storage root, RSA-3072 Secure Boot v2, and Release XTS-AES-256 Flash Encryption in one ROM download session.

### 3.1 Pre-lockdown checklist

Complete these checks before running `pqcard lockdown --confirm`.

- [ ] Your encrypted key bundle is backed up in two separate locations and you have rehearsed restoring it with `pqcard keys unpack`.
- [ ] You have a second enrolled PQCARD or an offline recovery SSH key in `authorized_keys` or GitHub before relying on this card for access.
- [ ] If the board already holds SSH keys, you are ready to re-enroll replacements or re-import keys you hold separately. Lockdown erases the card's storage partition (`part0`).
- [ ] You accept the permanent loss of USB ROM download. On a LOLIN S2 Mini, future firmware updates require a working USB CCID connection and the matching signing keys.

### 3.2 Inspect the dry-run plan (`--plan`)

Put the board into USB ROM download mode (hold **BOOT**, tap **RST**, release **BOOT**), verify `/dev/ttyACM0` is present, and run `--plan` (strictly read-only):

```sh
pqcard lockdown \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --port /dev/ttyACM0 \
  --build-dir pqcard-fw-lockdown \
  --plan
```

Confirm the printed `Device MAC`, `CRYPT_CNT: 0 -> 7`, `SECURE_BOOT: disabled -> enabled`, and `DIS_DOWNLOAD_MODE is NOT burned`.

### 3.3 Execute hardware lockdown (`--confirm`, **IRREVERSIBLE**)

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

1. **Before burning any eFuses:** RSA-3072 sign and verify `bootloader.bin` and `pico_openpgp.bin`, check the 4 KB signature size budgets, and XTS-AES-256 pre-encrypt all four flash artifacts (`0x1000`, `0x10000`, `0x18000`, `0x20000`) with `flash_encryption_key.bin` (with round-trip verification).
2. Burn any unprovisioned symmetric keys (`BLOCK_KEY3` `HMAC_UP`, `BLOCK_KEY1`/`BLOCK_KEY2` `XTS_AES_256_KEY_1/2`, all rd/wr/purpose protected).
3. Burn `BLOCK_KEY0` (`SECURE_BOOT_DIGEST0`, write/purpose protected, readable) and revoke unused digest slots 1 & 2 (`SECURE_BOOT_KEY_REVOKE1=1`, `SECURE_BOOT_KEY_REVOKE2=1`), then verify the key blocks via `espefuse summary`.
4. Erase `part0` (`0x200000`, 1 MiB) and flash the four signed + pre-encrypted artifacts with `esptool write-flash --after no-reset`.
5. Burn all security activation eFuses in one atomic `espefuse` batch (`DIS_BOOT_REMAP=1`, `DIS_LEGACY_SPI_BOOT=1`, `DIS_DOWNLOAD_ICACHE=1`, `DIS_DOWNLOAD_DCACHE=1`, `DIS_DOWNLOAD_MANUAL_ENCRYPT=1`, `HARD_DIS_JTAG=1`, `SOFT_DIS_JTAG=1`, `ENABLE_SECURITY_DOWNLOAD=1`, `SPI_BOOT_CRYPT_CNT=7`, `SECURE_BOOT_EN=1`, `write-protect-efuse RD_DIS`).
6. Prompt you to press the **RST** button (or unplug/replug USB) to exit ROM download mode, wait for CCID re-enumeration, and verify the post-reboot `pqcard status`.

### 3.4 Verify the security state

```sh
pqcard status
```

Confirm the output includes:

```text
build=lockdown hmac_key_id=3
hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)
fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)
crypt_cnt=7(enabled)
secure_boot=enabled digests=0:present,1:revoked,2:revoked
secure_download=enabled jtag=hard+soft-disabled
```

Continue to [Section 4](#4-set-pins-provision-the-update-key-and-create-ssh-keys) to set PINs and provision the update key and SSH keys on the locked-down device.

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

Use the **lockdown** archive for every update to a locked-down board. Check that the archive reports `OK` before extracting it.

```sh
NEW_VERSION=vX.Y.Z   # replace with the target release tag
BASE_URL="https://github.com/gjolly/pqcard/releases/download/${NEW_VERSION}"

curl -fsSLO "${BASE_URL}/pqcard-firmware-lockdown-${NEW_VERSION}.zip"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

```sh
unzip -d pqcard-fw-new "pqcard-firmware-lockdown-${NEW_VERSION}.zip"
```

### 5.2 Sign and upload over CCID

Run `pqcard update` with your key bundle and the new `pico_openpgp.bin`. If you have rotated the ML-DSA-87 key, follow the [update instructions after rotation](#updating-after-rotation).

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
pqcard status
pqcard update-key status
pqcard list
```

Confirm that the firmware still reports `build=lockdown`, the new version is running with `boot=confirmed`, and your SSH keys are present.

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

### Updating after rotation

Sign the new app with the original Secure Boot key, then use the rotated bundle to sign the update manifest.

```sh
pqcard export \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --build-dir pqcard-fw-new \
  --out out-ota-signed

pqcard update --no-rsa-sign \
  --keys pqcard-keys-<BOARD-SERIAL>-v2.tar.age \
  out-ota-signed/pico_openpgp.signed.bin
```

---

## 7. Key Custody and UART0 Recovery

Your encrypted `.tar.age` key bundle contains three per-device keys (plus the on-chip `BLOCK_KEY3` `HMAC_UP` key which never leaves the silicon):

| Key | Location | Needed for CCID OTA (`pqcard update`)? | Needed for UART0 recovery (`pqcard export --encrypt`)? | Rotatable? | Loss consequence |
| --- | --- | --- | --- | --- | --- |
| **RSA-3072 Secure Boot key** (`secure_boot_signing_key.pem`) | Digest in `BLOCK_KEY0` (slots 1 & 2 revoked) | **Yes** (signs the app image) | **Yes** (signs bootloader & app) | **No** (immutable after `SECURE_BOOT_EN=1`) | Permanently freezes the device to its currently installed firmware. Existing SSH keys and new `pqcard keygen` continue to work, but no future firmware can ever be signed. |
| **ML-DSA-87 CCID update key** (`update_signing_key.pem`) | Public key in encrypted `part0` (`0x1028`) | **Yes** (signs the OTA manifest) | No | **Yes** (`pqcard update-key rotate`, requires PW3 + old key) | Prevents authorizing CCID OTA updates (`pqcard update`). |
| **XTS-AES-256 Flash Encryption key** (`flash_encryption_key.bin`) | Burned in `BLOCK_KEY1`/`BLOCK_KEY2` (rd/wr/purpose protected) | **No** (`pqcard update` sends plaintext dual-signed images which `esp_ota_write()` encrypts in hardware) | **Yes** (pre-encrypts all 4 flash images for `--no-stub` UART0 Secure Download Mode) | **No** (immutable after lockdown) | Routine CCID OTA (`pqcard update`) continues working normally, but offline UART0 pre-encrypted recovery (`pqcard export --encrypt`) is no longer possible. |
| **HMAC storage root** (`BLOCK_KEY3` `HMAC_UP`) | On-chip eFuse only (generated randomly at lockdown, never exported) | No | No | **No** | Chip-bound; losing or destroying the chip destroys on-card keys. |

- **Offline UART0 recovery (`pqcard export --encrypt`):** On boards with UART0 (`GPIO43`/`GPIO44`) exposed, you can generate verified RSA-3072-signed + XTS-AES-256 pre-encrypted `esptool` artifacts offline without touching the device:

  ```sh
  pqcard export \
    --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
    --build-dir pqcard-fw-lockdown \
    --encrypt \
    --out ./out-encrypted

  cd ./out-encrypted
  esptool --chip esp32s2 --port /dev/ttyUSB0 --no-stub write-flash @flash_args
  ```

- **Handover (`pqcard reset`):** Requires PW3 (`pqcard reset` / `pqcard delete --all`). Wipes all occupied SSH key slots (`0..7`) while preserving PINs and the ML-DSA-87 update key. Note that a previous owner who retains `secure_boot_signing_key.pem` (and an update path) can still sign firmware for that chip.
- **Intentionally freezing firmware:** Under the BYOK model, destroying `secure_boot_signing_key.pem` after lockdown is the only way to prevent even the owner from signing extracting firmware later (at the cost of permanently preventing future firmware updates).

---

## 8. Recovery and Troubleshooting

These errors apply to `pqcard update` over USB CCID. An incomplete transfer leaves the active OTA slot and `part0` intact.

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

### Neither OTA slot boots after lockdown

On a LOLIN S2 Mini, replace the board and re-enroll your SSH keys. Boards with exposed UART0 may be recoverable with the original Secure Boot and flash encryption keys. See [Section 7](#7-key-custody-and-uart0-recovery) for UART0 recovery and the [board replacement procedure](SECURITY-ARCH.md#brick-risk-and-replacement-procedure) for migration.

### Further reading

- [SECURITY-ARCH.md](SECURITY-ARCH.md) — security architecture, threat model, `DIS_DOWNLOAD_MODE` policy, and board replacement procedure
- [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md) — partition layout, `INS_PQC_UPDATE` (`0x74`) wire format, and OTA state machine
- [PROTOCOL.md](PROTOCOL.md) — card key records, signing APDUs (`0x70`–`0x73`), and SSH agent protocol
