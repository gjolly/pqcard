# PQCARD: post-quantum SSH keys on a USB smart card

The world is changing rapidly. Trusted cryptographic primitives are failing on us, and agents are taking ownership of our laptops. We need a way to store PQC keys outside an agent's reach, but very few hardware security modules implement them. This project turns a cheap ESP32-S2 board into a secure enclave that holds your keys and signs payloads without ever allowing them to be extracted from the device.

The target use case is limited to OpenSSH for now, with three signing methods:

- `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519)
- `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384)
- `ecdsa-sha2-nistp521` (standalone ECDSA P-521, transitional classical key)

`ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` are the post-quantum composite target. `ecdsa-sha2-nistp521` is deliberately **not** post-quantum: we expose it so users can carry a hardware-backed P-521 key today, while server-side software and distro OpenSSH catch up and start accepting the composite algorithms. At the time of writing, we believe that ECC algorithms offering less than 200 bits of security are compromised; P-521 is the strongest NIST-approved ECC algorithm. It is meant as a transition bridge, not a replacement for PQC. Users should move to a composite ML-DSA key once their servers and clients support it.

**Why these algorithms.** The card does not invent its own key types. It exposes key types that upstream OpenSSH already understands, so keys work with stock `ssh`, `ssh-add`, `ssh-keygen`, and `sshd` without a custom client:

- `ssh-mldsa44-ed25519` is enabled by default in stock OpenSSH 10.6+.
- `ssh-mldsa87-p384` is implemented upstream but is not enabled by default; it needs a build containing commit `fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94` (or the 10.6p2 backport linked below).
- `ecdsa-sha2-nistp521` is a standard RFC 5656 key type that stock OpenSSH and GitHub already accept.

The card also implements ML-DSA-44/65/87 and Ed25519/Ed448/ECDSA P-256/P-384/P-521 internally, but it only exposes composite algorithms that upstream OpenSSH can verify (plus the transitional standalone P-521 key). If upstream adopts another composite using the same primitives, adding it is a host-side mapping change, not a firmware rewrite.

The private keys never leave the card. A small host agent exposes them through `SSH_AUTH_SOCK`, so with the agent running, normal OpenSSH tools can use them:

```sh
ssh-add -l                       # list the card's keys through the agent
ssh-add ~/.ssh/id_mldsa87_p384   # import an existing key into the card
ssh user@host                    # authenticate with a card key
ssh-keygen -Y sign -f ~/.ssh/id_mldsa87_p384.pub -n file message.txt
```

## What you need

- A LOLIN S2 Mini (ESP32-S2) and a USB-C **data** cable.
- A recent Ubuntu or Debian release, or NixOS.
- A running PC/SC service (`pcscd`) on the host.
- OpenSSH 10.6+ for `ssh-mldsa44-ed25519`; a patched build for `ssh-mldsa87-p384` (see [docs/USAGE.md](docs/USAGE.md#openssh-compatibility)). Ubuntu 24.04 and Debian 12 ship older OpenSSH versions, so their packaged clients cannot use the composite keys yet; the transitional `ecdsa-sha2-nistp521` key works with those older clients.
- Firmware builds currently require NixOS. Ubuntu/Debian users should flash a release image.

## Getting started

| Guide | What it covers |
| --- | --- |
| [docs/INSTALL.md](docs/INSTALL.md) | Install host tools (`pqcard`, `pqcard-agent`, `pcscd`, `esptool`, `openssl` 3.5+, `age`, `pinentry`) on **Ubuntu / Debian** and **NixOS** |
| [docs/ONBOARDING.md](docs/ONBOARDING.md) | Generate & back up your per-device key bundle, download/sign/flash the initial release, provision the ML-DSA-87 update key, run **CCID A/B OTA updates**, and execute unified **HMAC + Secure Boot v2 + Release Flash Encryption lockdown** |
| [docs/USAGE.md](docs/USAGE.md) | Quick start, creating/importing/deleting SSH keys, running `pqcard-agent` as a user service, PIN/BOOT approval, and OpenSSH compatibility |
| [docs/BUILD.md](docs/BUILD.md) | Build the ESP32-S2 firmware from source on NixOS, inspect/back up flash, and run local checks (`nix run .#check`, `nix run .#qemu-ci`, CodeQL) |

## Architecture

```text
  ssh / ssh-add / ssh-keygen -Y
              |
              | SSH agent protocol (Unix socket)
              v
        pqcard-agent          (host, PC/SC)
              |
              | CCID APDU
              v
     ESP32-S2 firmware
       PQC composite slots
       encrypted key container
```

The card holds the keys and runs the ML-DSA/EdDSA/ECDSA primitives. The host agent handles the SSH wire formats. OpenSSH's own composite signer cannot be used directly because it expects the private key in host memory.

For a composite signature, the agent sends only the 64-byte SHA-512 digest of the data. The card builds the message representative from the label stored with the key:

```text
m' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(data)
```

ML-DSA signs `m'` with `ctx = label`; EdDSA signs `m'` directly; ECDSA signs `m'` with the curve hash. The host then encodes the component signatures in the standard SSH format. The card enforces the label, so the host cannot request a signature under a different label for an existing key. Each successful use also increments the signature counter and blinks the green LED.

## Security notes

- Private keys are generated on-card or imported once; there is no export command.
- Signing uses PW1 and, by default, waits for the BOOT button. Generate, import, delete, and OTA operations use PW3.
- Import sends only private material; the card derives the public key and the host rejects a mismatch. The agent imports into a free slot and never overwrites or deletes a card key. `pqcard import` asks before replacing an occupied slot, and `pqcard delete` asks before erasing one.
- PIN retries and the encrypted key container use the Pico OpenPGP storage design. The default release runs with zero eFuses burned (software storage fallback); optional unified lockdown (`PQCARD_LOCKDOWN=1` / `pqcard lockdown`) binds storage to a read-protected `HMAC_UP` eFuse (`BLOCK_KEY3`), enables RSA-3072 Secure Boot v2, and enables Release XTS-AES-256 Flash Encryption. See [docs/SECURITY-ARCH.md](docs/SECURITY-ARCH.md) and [docs/ONBOARDING.md](docs/ONBOARDING.md).
- `keygen --unsafe-no-button` exists only for development and prints a warning.
- The standalone `ecdsa-sha2-nistp521` key type is classical-only and is not post-quantum. It exists so users can keep a hardware-backed key while server and distro support for composite ML-DSA catches up.
- This firmware is developer-oriented and has not been audited for production use; anti-rollback is not enabled.

## Limitations

- **Non-exportability is enforced by firmware, not hardware isolation.** The ESP32-S2 is a general-purpose MCU, not a dedicated secure element with isolated hardware key slots for ML-DSA, EdDSA, or ECDSA. Private keys are encrypted in flash with a symmetric key derived from the chip's read-protected `HMAC_UP` eFuse and the PIN-wrapped DEK, and the CPU decrypts them into RAM when signing.
- **Whoever holds the firmware signing keys can extract card keys.** Under the BYOK Secure Boot model, anyone with access to the device's RSA-3072 Secure Boot key (and an update path, such as UART0 or CCID OTA with the ML-DSA-87 update key and PW3) can sign and flash a modified firmware that returns the decrypted private keys when the PIN is entered—or dumps the eFuse-derived storage root (`_otp_key_1`) to brute-force the PIN offline without retry limits. Treat your key bundle (`.tar.age`) with the same care as your private keys. The only way to prevent even the owner from doing this is to destroy the Secure Boot signing key after lockdown, which permanently prevents future firmware updates.
- **No physical tamper or side-channel hardening.** Unlike a certified smartcard secure element, an ESP32-S2 does not provide active tamper meshes or hardware countermeasures against physical side-channel or fault-injection attacks.
- **Flash encryption provides confidentiality at rest, not rollback/replay protection.** After unified lockdown (`pqcard lockdown --confirm`), Release XTS-AES-256 Flash Encryption (`SPI_BOOT_CRYPT_CNT=7`) encrypts the bootloader, partition table, OTA app slots, and `part0` (including metadata, PIN verifiers, and retry counters) at rest. However, XTS-AES does not prevent an attacker with direct physical SPI flash access from replaying an older `part0` snapshot (for example, to reset PIN retry counters).
- **No-UART recovery caveat on LOLIN S2 Mini.** Once `SECURE_BOOT_EN=1` is burned, ESP32-S2 USB ROM download is permanently disabled. `DIS_DOWNLOAD_MODE` is not burned, so UART0 Secure Download Mode (`pqcard export --encrypt` + `esptool --no-stub`) remains available on boards that expose UART0 (`GPIO43`/`GPIO44`), but on a LOLIN S2 Mini without exposed UART0 pads, CCID `pqcard update` is the only remaining update path.

## Repository layout

| Path | Purpose |
| --- | --- |
| `pqc_sign.c` / `pqc_sign.h` | SSH composite key slots and signing APDUs |
| `pqc_update.c` / `pqc_update.h` | CCID A/B dual-signature OTA protocol and rollback self-test |
| `firmware/` | Pinned ESP-IDF / Pico OpenPGP build, patches, and CBMC harness |
| `host/src/pqcard/` | Management CLI (`pqcard`), SSH agent (`pqcard-agent`), keys, export, and OTA client |
| `host/tests/` | Host-side unit and stock-OpenSSH socket integration tests |
| `host/pyproject.toml` | Python package and entry points |
| `host/package.nix` / `flake.nix` | Nix package, dev shell, checks, QEMU CI, and flake outputs |
| `nix/module.nix` | NixOS module for the `pqcard-agent` systemd user service |
| `SPEC-PQCARD.md` | Design, key records, and APDU contract |
| `docs/` | User guides, OTA protocol reference, security plan, and validation records |

## Reference documentation

- [`SPEC-PQCARD.md`](SPEC-PQCARD.md): design, key records, APDU contract.
- [`docs/SECURITY-ARCH.md`](docs/SECURITY-ARCH.md): authoritative security architecture, threat model, trust boundaries, and residual risks.
- [`docs/CCID-OTA-PROTOCOL.md`](docs/CCID-OTA-PROTOCOL.md): CCID A/B OTA partition layout, APDU wire format, and recovery.
- [`docs/SECURITY-PLAN.md`](docs/SECURITY-PLAN.md): security hardening roadmap (OTA, eFuse HMAC, Secure Boot v2, Flash Encryption).
- [`docs/OTA-VALIDATION.md`](docs/OTA-VALIDATION.md): QEMU and physical LOLIN S2 Mini OTA validation results.
- [`docs/EFUSE-VALIDATION.md`](docs/EFUSE-VALIDATION.md): Phase 1 HMAC eFuse lockdown QEMU and physical validation results.
- [`docs/SB-VALIDATION.md`](docs/SB-VALIDATION.md): Phase 2 Secure Boot v2 QEMU validation matrix, error codes, and physical checklist.
- [`docs/FE-VALIDATION.md`](docs/FE-VALIDATION.md): Unified Flash Encryption + Secure Boot v2 QEMU validation matrix, raw flash ciphertext checks, and physical S2 Mini checklist.
- [`docs/M1-VALIDATION.md`](docs/M1-VALIDATION.md), [`docs/M2-VALIDATION.md`](docs/M2-VALIDATION.md), [`docs/M3-VALIDATION.md`](docs/M3-VALIDATION.md): milestone hardware validation records.
- [`docs/STATIC-ANALYSIS.md`](docs/STATIC-ANALYSIS.md): local and CI checks, baseline and suppression policy.
- [`docs/QEMU-CI.md`](docs/QEMU-CI.md): headless ESP32-S2 QEMU + Linux KVM USB/IP test harness.

## Project tracking

- [PQCARD roadmap project](https://github.com/users/gjolly/projects/1)
- [Security roadmap epic #40](https://github.com/gjolly/pqcard/issues/40)
- [All issues](https://github.com/gjolly/pqcard/issues)
