# PQCARD Architecture and Runtime Stack

This document explains how PQCARD's host tools, ESP32-S2 firmware, and underlying runtime dependencies fit together — from OpenSSH on the host down to FreeRTOS, ESP-IDF, and the ESP32-S2 silicon.

For wire formats and APDU specifications, see [PROTOCOL.md](PROTOCOL.md) and [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md). For the threat model and hardware lockdown layers, see [SECURITY-ARCH.md](SECURITY-ARCH.md).

---

## 1. End-to-End Runtime Stack

```text
HOST (Linux)
┌──────────────────────────────────────────────────────────────────────────┐
│  OpenSSH (ssh / ssh-add / ssh-keygen -Y)                                 │
│      │  OpenSSH agent protocol (Unix socket, SSH_AUTH_SOCK, mode 0600)   │
│      ▼                                                                   │
│  pqcard-agent / pqcard  (Python, first-party)                            │
│      ├── pinentry / systemd-ask-password   (PW1 / PW3 prompts)           │
│      ├── openssl 3.5+ / age / espsecure    (key bundles, OTA, export)    │
│      ├── esptool / espefuse                (initial flash & lockdown)    │
│      ▼  pyscard (PC/SC bindings)                                         │
│  pcscd + libccid  (system smart-card daemon & USB CCID driver)           │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │  USB Full-Speed CCID (2e8a:10ff)
                                │  Short & Extended APDUs (up to 5110 B)
┌───────────────────────────────▼──────────────────────────────────────────┐
│  ESP32-S2 FIRMWARE                                                       │
│                                                                          │
│  PQCARD Applet Extensions (first-party C)                                │
│    pqc_sign.c (INS 0x70–0x73)  │  pqc_update.c (INS 0x74, OTA self-test) │
│                                │                                         │
│  pico-openpgp  (AID D27600012401, PINs PW1/PW3, encrypted key container) │
│  pico-keys-sdk (CCID transport, APDU framing, part0 flash FS, button/LED)│
│  mldsa-native (FIPS 204 ML-DSA-44/65/87) │ mbedTLS (EdDSA, ECDSA, SHA)   │
│                                                                          │
│  ESP-IDF 5.5                                                             │
│    FreeRTOS (tasks, queues, mutexes, timers)                             │
│    TinyUSB (USB-OTG DWC2 device stack)                                   │
│    esp_ota_ops │ esp_partition │ esp_efuse │ esp_hmac │ esp_random       │
│    Second-stage bootloader + pqcard_sb_guard (no auto-burn)              │
│                                                                          │
│  ESP32-S2 Silicon & ROM                                                  │
│    Xtensa LX7 (internal SRAM only) │ USB-OTG │ GPIO0 (BOOT) │ 4 MB Flash │
│    ROM Secure Boot v2 (RSA-3072) │ XTS-AES-256 FE │ HMAC_UP │ TRNG       │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Firmware Runtime Layers (ESP32-S2)

### 2.1 ESP32-S2 Silicon and ROM

PQCARD targets the ESP32-S2 (single-core Xtensa LX7 MCU, 4 MB internal SPI flash):

- **Internal SRAM only**: `CONFIG_SPIRAM` is refused at compile time so private key material never touches external SPI RAM.
- **Hardware security blocks** (activated by `pqcard lockdown`):
  - **ROM Secure Boot v2**: verifies the second-stage bootloader against the owner's RSA-3072 public-key digest in `BLOCK_KEY0`.
  - **XTS-AES-256 Flash Encryption**: transparently encrypts/decrypts flash reads and writes using the 512-bit key in `BLOCK_KEY1`/`BLOCK_KEY2`.
  - **Hardware HMAC (`HMAC_UP`)**: derives the chip-bound storage root (`_otp_key_1`) from a read-protected 32-byte key in `BLOCK_KEY3` without exposing the raw key to software.
  - **Hardware TRNG (`esp_fill_random`)**: provides entropy for on-card key generation and nonces.
- **Peripherals**: native Full-Speed USB-OTG (DWC2) for CCID, `GPIO0` (active-low BOOT button) for physical user-presence approval, and status LED.

### 2.2 ESP-IDF 5.5 and FreeRTOS

**ESP-IDF 5.5** is the underlying OS, bootloader, and hardware-abstraction platform:

- **Second-stage bootloader**: parses the partition table at `0x10000`, selects `ota_0` or `ota_1` via `otadata`, verifies RSA-3072 signatures on lockdown builds, and performs automatic rollback (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`) if a new image crashes before confirming itself.
- **`pqcard_sb_guard`** (`firmware/bootloader_components/pqcard_sb_guard/`): links into the second-stage bootloader to wrap `esp_secure_boot_v2_permanently_enable` and `esp_flash_encrypt_init`, guaranteeing the firmware never burns eFuses autonomously at boot.
- **ESP-IDF subsystems**:
  - `esp_partition`: backs `part0` (marked `encrypted`, so reads/writes are transparently encrypted when Flash Encryption is active).
  - `esp_ota_ops`: streams, verifies (`esp_ota_end()`), activates (`esp_ota_set_boot_partition()`), and confirms (`esp_ota_mark_app_valid_cancel_rollback()`) A/B firmware updates.
  - `esp_hmac` & `esp_efuse`: derives the storage root from `BLOCK_KEY3` at boot and reads live eFuse security state for `PQC_STATUS`.
  - **TinyUSB (`esp_tinyusb`)**: drives the ESP32-S2 USB-OTG peripheral and exposes the USB CCID interface (`2e8a:10ff`).

#### Role of FreeRTOS

Although the ESP32-S2 has a single CPU core, **FreeRTOS** provides preemptive multitasking so USB communication stays responsive during slow cryptographic operations and physical button waits. Because `pico-keys-sdk` was originally designed for dual-core MCUs (`core0` USB/events + `core1` card worker), its ESP32 compatibility layer (`esp_compat.h`) maps those roles onto prioritized FreeRTOS tasks, queues, mutexes, and semaphores:

| FreeRTOS Task | Priority | Role |
| --- | --- | --- |
| **TinyUSB task** | Highest (`CONFIG_TINYUSB_TASK_PRIORITY`) | Services USB-OTG interrupts, handles USB enumeration, and moves raw 64-byte CCID bulk packets. |
| **`core0` task** | `CONFIG_TINYUSB_TASK_PRIORITY - 1` | Runs `pico-keys-sdk`'s CCID framing, polls the BOOT button and drives LED blinks, sends CCID `WTX` (Waiting Time Extension) keepalives to the host while the card is busy, and passes assembled APDUs to the card worker over FreeRTOS queues. |
| **`core1` card-worker task** | `CONFIG_TINYUSB_TASK_PRIORITY - 2` | Runs `pico-openpgp`, `pqc_sign.c`, and `pqc_update.c` with a large dedicated stack for ML-DSA/ECDSA math and flash writes. Running at lower priority ensures heavy crypto or a 30-second BOOT-button wait never starves USB. |
| **`ota_reboot` task** *(one-shot)* | `5` | Spawned by `pqc_update.c` on `ACTIVATE`: waits 150 ms (`vTaskDelay`) so TinyUSB finishes flushing the `0x9000` CCID response back to the host, then calls `esp_restart()`. |

### 2.3 Cryptographic Libraries (`mldsa-native` and `mbedTLS`)

- **`mldsa-native`** (vendored in `pico-keys-sdk/third-party/mldsa`): formally verified, constant-time FIPS 204 ML-DSA implementation compiled for all three levels (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). Used by `pqc_sign.c` for SSH composite keygen/signing and by `pqc_update.c` for verifying ML-DSA-87 OTA manifests and key-rotation signatures.
- **`mbedTLS`** (bundled with ESP-IDF / `pico-keys-sdk`): provides classical cryptography — ECDSA (`P-256`, `P-384`, `P-521`), EdDSA (`Ed25519`, `Ed448`), SHA-256 / SHA-384 / SHA-512, AES key-container encryption, and `mbedtls_platform_zeroize` for scrubbing secrets from RAM.

### 2.4 Smart-Card Framework (`pico-keys-sdk` and `pico-openpgp`)

- **`pico-keys-sdk`** (pinned in `firmware/prepare.sh`, patched by `firmware/sdk.patch` and `firmware/sdk-efuse.patch`):
  - Implements the USB CCID class protocol (`USB_BUFFER_SIZE = 5120`, short + extended APDUs, `0x61xx` `GET RESPONSE` chaining).
  - Implements the wear-leveled flash filesystem (`low_flash.c` / `file.c`) on `part0`, storing internal EFs (`0x1020`–`0x1028`, `0x00D9`, PIN records).
  - Implements `otp_esp32.c` (storage root derivation from `HMAC_UP` in lockdown builds or chip serial in `soft` builds) and physical BOOT-button / LED event handling.
- **`pico-openpgp`** (pinned in `firmware/prepare.sh`, patched by `firmware/pico-openpgp.patch`):
  - Provides the OpenPGP smart-card applet (`AID D27600012401`), `PW1`/`PW3` PIN verification and 3-retry counters, the encrypted key container (`openpgp_key_container_*` wrapping private key blobs with the PIN-wrapped DEK + chip storage root), signature counter, and the APDU dispatcher that routes vendor `INS 0x70`–`0x74` to PQCARD.

### 2.5 PQCARD First-Party Firmware

- **`pqc_sign.c` / `pqc_sign.h`**: implements the 8 SSH key slots (`0x1020`–`0x1027`), composite `m'` message construction, standalone P-521 signing, BOOT-button gating, and `PQC_STATUS` eFuse reporting (`INS 0x70`–`0x73`).
- **`pqc_update.c` / `pqc_update.h`**: implements the dual-signature CCID A/B OTA state machine (`INS 0x74`), ML-DSA-87 update key storage/rotation (`0x1028`), and boot-time self-test / rollback confirmation.

---

## 3. Host Runtime Layers (Linux)

The host side is split cleanly from the firmware by the USB CCID APDU boundary:

- **`pcscd` + `libccid`**: system PC/SC smart-card daemon and generic USB CCID driver. Arbitrates exclusive/shared reader access so `pqcard-agent` and `pqcard` talk to the board without raw USB permissions.
- **`pyscard`**: the sole Python runtime dependency of `pqcard`. Wraps `libpcsclite` to send short/extended APDUs and handle `0x61xx` `GET RESPONSE` chaining (`host/src/pqcard/transport.py`).
- **`pqcard-agent`** (`host/src/pqcard/agent.py`): listens on `$XDG_RUNTIME_DIR/pqcard/agent.sock` (`0600`), translates OpenSSH agent requests (`REQUEST_IDENTITIES`, `SIGN_REQUEST`, `ADD_IDENTITY`, `LOCK`/`UNLOCK`) into CCID APDUs, and encodes/decodes OpenSSH public-key and signature wire formats.
- **`pqcard`** (`host/src/pqcard/bringup.py` and submodules): management CLI for key slots, PIN changes, per-device key bundles, offline artifact export, CCID OTA updates, and hardware lockdown.
- **External CLI tools** (invoked as subprocesses only when the corresponding feature is used):
  - **`pinentry`** (fallback: `systemd-ask-password`, then TTY): prompts for `PW1` / `PW3` without exposing PINs on the command line.
  - **`openssl` 3.5+**: generates FIPS 204 `ML-DSA-87` update keys and signs CCID OTA manifests and rotation statements.
  - **`age`**: encrypts and decrypts per-device `.tar.age` key bundles.
  - **`esptool` / `espsecure` / `espefuse`**: initial USB ROM flashing, RSA-3072 Secure Boot v2 signing/verification, XTS-AES-256 flash pre-encryption, and one-time eFuse lockdown.
  - **OpenSSH** (`ssh`, `ssh-add`, `ssh-keygen`): standard SSH client tools consuming `pqcard-agent` over `SSH_AUTH_SOCK`.

---

## 4. Runtime Dependency Summary

| Dependency | Side | Role | License |
| --- | --- | --- | --- |
| **ESP-IDF 5.5** (incl. FreeRTOS, TinyUSB, mbedTLS) | Firmware | RTOS, bootloader, OTA/partition/eFuse/HMAC drivers, USB-OTG stack, classical crypto | Apache-2.0 (FreeRTOS: MIT) |
| **pico-keys-sdk** | Firmware | USB CCID class, APDU framing, `part0` flash FS, button/LED events, OTP root | AGPL-3.0 |
| **pico-openpgp** | Firmware | OpenPGP applet (`AID D27600012401`), PINs, encrypted key container, APDU dispatcher | AGPL-3.0 |
| **mldsa-native** | Firmware | Constant-time FIPS 204 ML-DSA-44/65/87 signing & verification | Apache-2.0 / MIT / ISC |
| **pcscd + libccid** | Host (system) | PC/SC smart-card daemon and USB CCID driver | BSD / LGPL-2.1 |
| **pyscard** | Host (Python) | PC/SC Python bindings for CCID APDU transport | LGPL-2.1 |
| **pinentry** | Host (CLI) | Interactive PIN prompt for `PW1` / `PW3` | GPL-2.0+ |
| **OpenSSL 3.5+** | Host (CLI) | FIPS 204 ML-DSA-87 keygen and OTA manifest signing | Apache-2.0 |
| **age** | Host (CLI) | Encrypted `.tar.age` key-bundle backup/restore | BSD-3-Clause |
| **esptool / espsecure / espefuse** | Host (CLI) | ROM flashing, RSA-3072 signing, XTS-AES-256 pre-encryption, eFuse lockdown | GPL-2.0+ |

*(For build-time and CI/verification tools — Nix, Ruff, mypy, pytest, CBMC, clang-tidy, CodeQL, and pinned ESP32-S2 QEMU — see [BUILD.md](BUILD.md), [STATIC-ANALYSIS.md](STATIC-ANALYSIS.md), and [QEMU-CI.md](QEMU-CI.md).)*
