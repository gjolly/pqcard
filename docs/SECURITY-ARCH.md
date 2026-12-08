# PQCARD Security Architecture and Threat Model

This document is the authoritative security architecture reference for PQCARD on ESP32-S2 (LOLIN S2 Mini). It defines the trust boundaries, what each hardware and software layer protects after unified lockdown (`pqcard lockdown --confirm`), explicit non-claims, and residual risks.

> **Status:** PQCARD is a developer/research project and has not undergone an independent security audit.

---

## 1. Platform Model and Build Flavors

PQCARD runs on an ESP32-S2 microcontroller (general-purpose MCU, not a certified smartcard secure element). Two firmware flavors are built and published under a **Bring Your Own Keys (BYOK)** model — PQCARD never ships vendor-signed firmware:

| Flavor | Build flags | eFuses | Intended use |
|---|---|---|---|
| **soft** (default) | `OPENPGP_HMAC_KEY_ID=` unset | Zero eFuses burned | Development, evaluation, and zero-eFuse onboarding |
| **lockdown** | `PQCARD_LOCKDOWN=1`, `OPENPGP_HMAC_KEY_ID=3`, `CONFIG_SECURE_BOOT_V2_ENABLED=y`, `CONFIG_SECURE_FLASH_ENC_ENABLED=y` (`AES256`, `RELEASE`) | Unified eFuse lockdown (`pqcard lockdown --confirm`) | Hardened deployment with hardware root of trust and encrypted flash |

Bootloader auto-burn hooks (`esp_secure_boot_v2_permanently_enable` and `esp_flash_encrypt_init`) are wrapped by `firmware/bootloader_components/pqcard_sb_guard` so firmware never burns eFuses autonomously at boot; all eFuse writes are performed explicitly by the host in a single verified ROM download session.

---

## 2. Layered Security Architecture (After Unified Lockdown)

### Layer 1 — HMAC eFuse Storage Root (`BLOCK_KEY3`, `HMAC_UP`)

- **Mechanism:** `pqcard lockdown --confirm` burns a fresh random 32-byte key into `BLOCK_KEY3` with purpose `HMAC_UP` and sets read, write, and purpose-write protection (`rd_dis`, `wr_dis`, `purpose_wr_dis`). The raw key is never stored off-chip. At boot, `otp_platform_init()` verifies the purpose and protection bits (refusing to boot on unprovisioned silicon) and derives `_otp_key_1` via `esp_hmac_calculate(3, "Pico OpenPGP ESP32-S2 storage root v1")`, which wraps the Pico OpenPGP storage DEK alongside the user PIN.
- **Claims:**
  - Private SSH keys in `part0` are cryptographically bound to the physical chip; a raw SPI flash dump alone cannot decrypt private keys or brute-force PINs offline.
- **Non-claims:**
  - On its own (without Secure Boot), `HMAC_UP` does not stop attacker-controlled firmware from calling `esp_hmac_calculate(3, ...)` to dump `_otp_key_1`.

### Layer 2 — RSA-3072 Secure Boot v2 (`BLOCK_KEY0`, `SECURE_BOOT_DIGEST0`)

- **Mechanism:** `BLOCK_KEY0` stores the SHA-256 digest of the owner's per-device RSA-3072 public key (`secure_boot_signing_key.pem`, write-protected and readable). Unused digest slots 1 and 2 are permanently revoked (`SECURE_BOOT_KEY_REVOKE1=1`, `SECURE_BOOT_KEY_REVOKE2=1`). The atomic activation batch burns `SECURE_BOOT_EN=1`, `DIS_BOOT_REMAP=1`, `DIS_LEGACY_SPI_BOOT=1`, `HARD_DIS_JTAG=1`, `SOFT_DIS_JTAG=1`, `ENABLE_SECURITY_DOWNLOAD=1`, and write-protects `RD_DIS`.
- **Claims:**
  - Hardware root of trust: the ESP32-S2 ROM verifies the second-stage bootloader, and the bootloader + `esp_ota_end()` verify app images against the immutable `BLOCK_KEY0` digest. Unsigned or wrong-key images cannot boot or be activated via OTA.
  - JTAG debugging and `espefuse` / flash-readback stub commands are permanently disabled.
  - ESP32-S2 ROM USB download is permanently disabled by `SECURE_BOOT_EN=1`.
- **Non-claims:**
  - Secure Boot v2 uses RSA-3072 as the hardware root of trust (constrained by ESP32-S2 ROM); it is not post-quantum.
  - Secure Boot provides code integrity/authenticity, not confidentiality or anti-rollback.

### Layer 3 — Release XTS-AES-256 Flash Encryption (`BLOCK_KEY1`/`BLOCK_KEY2`, `SPI_BOOT_CRYPT_CNT=7`)

- **Mechanism:** The owner's 64-byte `flash_encryption_key.bin` is burned into `BLOCK_KEY1` (`XTS_AES_256_KEY_1`) and `BLOCK_KEY2` (`XTS_AES_256_KEY_2`) with read/write/purpose protection. Before burning `SPI_BOOT_CRYPT_CNT=7` (permanent Release mode), `pqcard lockdown` wipes `part0` (`0x200000`, 1 MiB) and flashes pre-encrypted `bootloader`, `partition-table`, `otadata`, and `ota_0`. `part0` is marked `encrypted` in `partitions.csv`, and `DIS_DOWNLOAD_ICACHE=1`, `DIS_DOWNLOAD_DCACHE=1`, `DIS_DOWNLOAD_MANUAL_ENCRYPT=1` are burned in the atomic batch.
- **Claims:**
  - All flash contents — bootloader, partition table, `otadata`, `ota_0`/`ota_1`, and `part0` (including public keys, metadata, PIN verifiers, and retry counters) — are confidential at rest against raw SPI flash reads.
  - Flash contents cannot be forged without the per-device 512-bit XTS-AES-256 key.
  - Routine CCID A/B OTA updates (`pqcard update`) stream plaintext dual-signed images over USB CCID; `esp_ota_write()` encrypts them into the inactive OTA slot in hardware.
- **Non-claims:**
  - XTS-AES does **not** provide freshness or replay protection (an attacker with physical SPI flash access can snapshot and replay older `part0` sectors, e.g. to reset PIN retry counters).
  - Flash Encryption does not protect against malicious signed code execution.

### Layer 4 — Dual-Signature CCID A/B OTA (`ML-DSA-87` + `RSA-3072` + `PW3`)

- **Mechanism:** Firmware updates over USB CCID (`INS_PQC_UPDATE`, `0x74`, see [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md)) require three independent gates:
  1. **Admin PIN (`PW3`)** verification (3 retries).
  2. **Post-quantum ML-DSA-87 manifest signature** (`update_signing_key.pem`, public key stored in encrypted `part0` at FID `0x1028`) verified at `BEGIN` **before** erasing the inactive OTA slot (`0x6982` on failure).
  3. **RSA-3072 Secure Boot v2 image signature** (`secure_boot_signing_key.pem`) + SHA-256 digest match verified by `esp_ota_end()` at `END` (`0x6A80` on failure) before updating `otadata`.
- **Trust boundary:**
  - Over USB CCID, an attacker must compromise **PW3 + ML-DSA-87 + RSA-3072** to install firmware.
  - Over UART0 Secure Download Mode (`ENABLE_SECURITY_DOWNLOAD=1`, `DIS_DOWNLOAD_MODE` not burned), the ESP32-S2 ROM bypasses application-level PW3 and ML-DSA-87 checks, but still enforces **RSA-3072** (Secure Boot v2) and **XTS-AES-256** (Flash Encryption, requiring pre-encrypted `pqcard export --encrypt` artifacts).
  - On the LOLIN S2 Mini, UART0 (`GPIO43`/`GPIO44`) is not routed to board pads, so CCID `pqcard update` is the only practical update path after lockdown (see [SECURITY-PLAN.md](SECURITY-PLAN.md#12-dis_download_mode-evaluation-sb-07)).
  - Power loss mid-stream leaves the running slot untouched; a broken or crashing image automatically rolls back to the previous confirmed slot via `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` and `pqc_update_self_test_and_confirm()`.

---

## 3. Container Encryption and Firmware-Enforced Non-Exportability

- **Firmware-enforced, not hardware-isolated:** The ESP32-S2 does not have isolated hardware key slots for ML-DSA, EdDSA, or ECDSA. Private keys are encrypted at rest in `part0` under the `HMAC_UP`-derived storage root + PIN-wrapped DEK, and decrypted into CPU RAM during signing. Non-exportability is enforced by the signed PQCARD firmware (no export APDU exists).
- **BYOK owner-extraction tradeoff:** Anyone who holds the device's `secure_boot_signing_key.pem` and has an update path (CCID OTA with `update_signing_key.pem` + `PW3`, or UART0 with `flash_encryption_key.bin`) can sign and flash a modified firmware that returns decrypted private keys once the PIN is entered, or dumps `_otp_key_1` to brute-force the PIN offline without retry limits.
- **Freezing firmware:** Treat `pqcard-keys-<SERIAL>.tar.age` with the same confidentiality as your private keys. Destroying `secure_boot_signing_key.pem` after lockdown is the only way to prevent even the owner from signing extracting firmware later — at the cost of permanently preventing all future firmware updates.

---

## 4. eFuse Block Map and Key Custody

| eFuse / Key | Purpose & Protection | Rotatable? | Loss Consequence |
|---|---|---|---|
| `BLOCK_KEY0` (`secure_boot_signing_key.pem`) | `SECURE_BOOT_DIGEST0` (wr/purpose protected, readable; slots 1 & 2 revoked) | **No** | Permanently freezes the device to its currently installed firmware. Existing SSH keys and `keygen` continue working. |
| `BLOCK_KEY1` + `BLOCK_KEY2` (`flash_encryption_key.bin`) | `XTS_AES_256_KEY_1` + `XTS_AES_256_KEY_2` (rd/wr/purpose protected) | **No** | Routine CCID OTA (`pqcard update`) still works; offline UART0 pre-encrypted recovery (`pqcard export --encrypt`) is no longer possible. |
| `BLOCK_KEY3` (on-chip random) | `HMAC_UP` (`OPENPGP_HMAC_KEY_ID=3`, rd/wr/purpose protected, never exported) | **No** | Chip-bound; destroying the chip destroys on-card keys. |
| `part0` FID `0x1028` (`update_signing_key.pem`) | ML-DSA-87 CCID OTA manifest public key | **Yes** (`pqcard update-key rotate`, requires PW3 + old key) | Prevents authorizing CCID OTA updates (`pqcard update`). |
| `BLOCK_KEY4`, `BLOCK_KEY5` | Unused | — | Reserved. |

---

## 5. Explicit Non-Claims and Residual Risks

- **No anti-rollback (`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` disabled):** An attacker with an update path can re-flash an older firmware version signed by the same `secure_boot_signing_key.pem`.
- **No flash replay protection:** Direct physical SPI flash access can snapshot and replay older encrypted `part0` sectors (e.g. resetting PIN retry counters).
- **No physical tamper or side-channel hardening:** The ESP32-S2 lacks active tamper meshes and certified countermeasures against power/EM side-channel or fault-injection attacks.
- **No factory reset beyond `pqcard reset`:** `pqcard reset` (PW3-gated) deletes all occupied SSH key slots (`0..7`) while preserving PINs and the ML-DSA-87 update key. On handover, a previous owner who retained `secure_boot_signing_key.pem` could still sign firmware for that chip.
- **Compromised running firmware:** If a vulnerability in running firmware yields arbitrary code execution, an attacker can call `esp_hmac_calculate(3, ...)` and read decrypted `part0` through the cache.
- **No-UART recovery caveat on LOLIN S2 Mini:** Once `SECURE_BOOT_EN=1` disables ROM USB download, a board without exposed UART0 pads cannot be recovered via `esptool` if both OTA slots ever become unbootable (mitigated by A/B slots, `esp_ota_end()` verification, and automatic crash rollback; treat the ~$4 board as replaceable and keep SSH keys backed up or re-enrollable).

---

## 6. Cross-References

- [ONBOARDING.md](ONBOARDING.md) — end-to-end key bundle setup, flashing, CCID OTA, and unified lockdown runbook
- [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md) — partition layout, APDU wire format, and OTA state machine
- [SECURITY-PLAN.md](SECURITY-PLAN.md) — security roadmap and `DIS_DOWNLOAD_MODE` evaluation (§12)
- [FE-VALIDATION.md](FE-VALIDATION.md) — unified Flash Encryption + Secure Boot v2 QEMU and physical LOLIN S2 Mini validation results
- [OTA-VALIDATION.md](OTA-VALIDATION.md), [EFUSE-VALIDATION.md](EFUSE-VALIDATION.md), [SB-VALIDATION.md](SB-VALIDATION.md) — earlier milestone validation records
