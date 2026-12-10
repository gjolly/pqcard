# PQCARD: post-quantum SSH keys on a USB smart card

PQCARD turns an inexpensive ESP32-S2 board into a USB smart card for storing post-quantum SSH keys off-host. Very few hardware security modules currently support post-quantum signature algorithms, yet keeping private keys off a general-purpose laptop—out of reach of local software and autonomous agents—remains important. PQCARD holds your keys on the device and signs payloads on-card without exposing the private key material.

PQCARD exposes three SSH key types.

- `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519)
- `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384)
- `ecdsa-sha2-nistp521` (standalone ECDSA P-521, transitional classical key)

`ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` are the post-quantum composite target. `ecdsa-sha2-nistp521` is deliberately **not** post-quantum: we expose it so users can carry a hardware-backed P-521 key today, while server-side software and distro OpenSSH catch up and start accepting the composite algorithms. In light of recent reports of AI-assisted cryptanalytic advances and calls to accelerate post-quantum migration, we conservatively prefer P-521 for transitional classical authentication because of its higher classical security margin. This is a precautionary choice, not a claim that smaller curves have been publicly demonstrated to be practically broken. It is meant as a transition bridge, not a replacement for PQC. Users should move to a composite ML-DSA key once their servers and clients support it.

**Why these algorithms.** The card does not invent its own key types. It exposes key types that upstream OpenSSH already understands, so keys work with stock `ssh`, `ssh-add`, `ssh-keygen`, and `sshd` without a custom client:

- `ssh-mldsa44-ed25519` is enabled by default in stock OpenSSH 10.6+.
- `ssh-mldsa87-p384` is implemented upstream but is not enabled by default; it needs a build containing commit `fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94` (or the 10.6p2 backport linked below).
- `ecdsa-sha2-nistp521` is a standard RFC 5656 key type that stock OpenSSH and GitHub already accept.

The card also implements ML-DSA-44/65/87 and Ed25519/Ed448/ECDSA P-256/P-384/P-521 internally, but it only exposes composite algorithms that upstream OpenSSH can verify (plus the transitional standalone P-521 key). A future SSH composite can be added through a host-side mapping if it uses the primitives and signing format the firmware already supports.

The private keys never leave the card. A small host agent exposes them through `SSH_AUTH_SOCK`, so with the agent running, normal OpenSSH tools can use them:

```sh
ssh-add -l                       # list the card's keys through the agent
ssh-add ~/.ssh/id_mldsa87_p384   # import an existing key into the card
ssh user@host                    # authenticate with a card key
ssh-keygen -Y sign -f ~/.ssh/id_mldsa87_p384.pub -n file message.txt
```

## Why this project exists

PQCARD lets OpenSSH use post-quantum composite keys while the card holds the private keys and performs the signing. `pqcard-agent` connects the card to OpenSSH through the SSH agent protocol. GnuPG can still use the same device as a conventional OpenPGP card, including with P-521 in the standard OpenPGP slots.

1. **OpenPGP packets and smart-card commands are specified separately.** RFC 9980 defines post-quantum OpenPGP packet formats and algorithm IDs. The OpenPGP Card specification v3.4.1 leaves ML-DSA and ML-KEM card formats unspecified, including algorithm attributes (`C1`–`C3`), composite key encodings for public-key reads (`7F49`) and imports (`4D`), and ML-DSA signing inputs for `PSO:CDS` and `INTERNAL AUTHENTICATE`. Putting custom attributes into the standard slots could disrupt existing tools such as `gpg --card-status`. See [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) and the [OpenPGP Card specification](https://www.gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf).
2. **OpenPGP and SSH use different algorithm pairs.** RFC 9980 pairs ML-DSA-65 with Ed25519 (ID 30) and ML-DSA-87 with Ed448 (ID 31). The SSH composite schemes supported by PQCARD pair ML-DSA-44 with Ed25519 (`ssh-mldsa44-ed25519`) and ML-DSA-87 with ECDSA P-384 (`ssh-mldsa87-p384`). Changing the encoding of a signature cannot change the algorithms that produced it. See [RFC 9980 §5.1](https://www.rfc-editor.org/rfc/rfc9980.html#section-5.1) and the [SSH composite signatures draft](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs).
3. **The ML-DSA signing context must match.** RFC 9980 uses an empty FIPS 204 context (`ctx`). SSH composite signing uses the algorithm label as the ML-DSA context, for example `COMPSIG-MLDSA44-Ed25519-SHA512`. Even if both protocols used the same algorithm pair, the context is part of the signing operation, so the agent cannot convert an OpenPGP signature into a valid SSH signature. See [RFC 9980 §5.1.2](https://www.rfc-editor.org/rfc/rfc9980.html#section-5.1.2) and the [PQCARD signing protocol](docs/PROTOCOL.md#23-message-representative).

`pqcard-agent` uses PC/SC to reach dedicated SSH key slots through vendor commands (`0x70`–`0x73`) on the same USB CCID interface. When interoperable post-quantum OpenPGP card formats are available, the firmware can reuse its existing signing primitives in the standard `pico-openpgp` command path independently of the SSH slots. See the [card firmware design](docs/PROTOCOL.md#3-card-firmware-design).

## What you need

- A LOLIN S2 Mini (ESP32-S2) and a USB-C **data** cable.
- A recent Ubuntu or Debian release, or NixOS.
- A running PC/SC service (`pcscd`) on the host.
- OpenSSH 10.6+ for `ssh-mldsa44-ed25519`; a patched build for `ssh-mldsa87-p384` (see [docs/USAGE.md](docs/USAGE.md#openssh-compatibility)). Ubuntu 24.04 and Debian 12 ship older OpenSSH versions, so their packaged clients cannot use the composite keys yet; the transitional `ecdsa-sha2-nistp521` key works with those older clients.
- Firmware builds currently require NixOS. Ubuntu/Debian users should flash a release image.

## Disclaimer

> [!CAUTION]
> **USE AT YOUR OWN RISK — NO WARRANTY, NO AUDIT, NO SUPPORT.**
>
> This project is experimental software and firmware that has **not** undergone an independent security audit or formal cryptographic review. It is provided **"AS IS"** and **"AS AVAILABLE"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, non-infringement, or security.
>
> To the maximum extent permitted by applicable law, in no event shall the maintainer or contributors be liable or assume any responsibility for any direct, indirect, incidental, special, exemplary, or consequential damages or losses arising out of or in connection with the use or inability to use this project — including, without limitation, **hardware damage or permanently non-functional ("bricked") devices** (such as from irreversible eFuse programming or failed firmware updates), **permanent loss of cryptographic keys or access to systems**, or **unauthorized extraction, disclosure, or compromise of private keys**.
>
> This project is provided with **no guarantee of suitability, continued maintenance, security updates, or technical support**. By building, flashing, or using PQCARD, you acknowledge and accept all associated risks.

Bug reports and security disclosures are welcome and may be reviewed or addressed at the maintainer's sole discretion on a voluntary basis, without any obligation, timeline, or service-level agreement (SLA).

## Getting started

| Guide | What it covers |
| --- | --- |
| [docs/INSTALL.md](docs/INSTALL.md) | Install host tools (`pqcard`, `pqcard-agent`, `pcscd`, `esptool`, `openssl` 3.5+, `age`, `pinentry`) on **Ubuntu / Debian** and **NixOS** |
| [docs/ONBOARDING.md](docs/ONBOARDING.md) | Generate & back up your per-device key bundle, download/sign/flash the initial release, provision the ML-DSA-87 update key, run **CCID A/B OTA updates**, and execute **hardware lockdown** (HMAC + Secure Boot v2 + Release Flash Encryption) |
| [docs/USAGE.md](docs/USAGE.md) | Quick start, creating/importing/deleting SSH keys, running `pqcard-agent` as a user service, PIN/BOOT approval, and OpenSSH compatibility |
| [docs/BUILD.md](docs/BUILD.md) | Build the ESP32-S2 firmware from source on NixOS, inspect/back up flash, and run local checks (`nix run .#check`, `nix run .#qemu-ci`, CodeQL) |

## Technical documentation

| Document | What it covers |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | End-to-end architecture and runtime dependency stack (ESP-IDF, FreeRTOS, TinyUSB, `pico-keys-sdk`, `pico-openpgp`, `mldsa-native`, `mbedTLS`, and host stack) |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | Card key records, OpenSSH wire formats, signing APDUs (`0x70`–`0x73`), and SSH agent protocol |
| [docs/CCID-OTA-PROTOCOL.md](docs/CCID-OTA-PROTOCOL.md) | 4 MB flash partition layout, `INS_PQC_UPDATE` (`0x74`) wire format, dual-signature verification, and rollback |
| [docs/SECURITY-ARCH.md](docs/SECURITY-ARCH.md) | Security architecture, threat model, eFuse map, `DIS_DOWNLOAD_MODE` policy, and residual risks |
| [docs/STATIC-ANALYSIS.md](docs/STATIC-ANALYSIS.md) | Local and CI checks, CBMC, CodeQL, baseline and suppression policy |
| [docs/QEMU-CI.md](docs/QEMU-CI.md) | Headless ESP32-S2 QEMU + Linux KVM USB/IP test harness |

## Threat model

PQCARD prioritizes cryptographic resilience under uncertainty and keeping SSH private keys off general-purpose hosts. The following table describes design priorities, not independently verified security guarantees. Hardware-dependent protections assume successful hardware lockdown.

| Threat | Priority | Mitigation or residual risk |
| --- | --- | --- |
| AI-assisted ECC cryptanalysis | Critical | Composite ML-DSA signatures; standalone P-521 is transitional and classical-only |
| Host malware extracting SSH keys | Critical | On-card generation and signing; imported keys may have existing off-card copies |
| Autonomous software requesting signatures | Critical | On-card physical presence by default |
| Device theft | High | Hardware-bound storage and PIN after lockdown |
| Malicious or vulnerable firmware | High | Owner-controlled Secure Boot and dual-signature CCID OTA; firmware rollback remains possible |
| Physical flash replay | Residual risk | Flash encryption does not provide replay protection |
| Laboratory-grade physical attacks | Outside current assurance target | Stronger guarantees require different hardware |
| Quantum compromise of ROM Secure Boot | Residual platform limitation | Immutable RSA-3072 root of trust; future hardware migration |

Physical presence prevents unattended signing when enabled, but does not establish informed authorization of a specific SSH destination or operation. The card receives a digest, not a trusted display of the request. A compromised host can therefore substitute a signing request while the user is approving another operation.

Under the BYOK model, keeping owner signing keys private and deleting obsolete signed firmware artifacts reduces the availability of valid rollback images, but does not prevent replay of captured flash snapshots or reuse of old signed images retained elsewhere. The device does not enforce firmware anti-rollback.

See [docs/SECURITY-ARCH.md](docs/SECURITY-ARCH.md) for the detailed security architecture and residual risks.

## Security notes

- Private keys are generated on-card or imported once; there is no export command.
- Signing uses PW1 and, by default, waits for the BOOT button. Generate, import, delete, and OTA operations use PW3.
- Import sends only private material; the card derives the public key and the host rejects a mismatch. The agent imports into a free slot and never overwrites or deletes a card key. `pqcard import` asks before replacing an occupied slot, and `pqcard delete` asks before erasing one.
- PIN retries and the encrypted key container use the Pico OpenPGP storage design. The default `soft` release runs with zero eFuses burned (software storage fallback); optional hardware lockdown (`PQCARD_LOCKDOWN=1` / `pqcard lockdown`) binds storage to a read-protected `HMAC_UP` eFuse (`BLOCK_KEY3`), enables RSA-3072 Secure Boot v2, and enables Release XTS-AES-256 Flash Encryption. See [docs/SECURITY-ARCH.md](docs/SECURITY-ARCH.md) and [docs/ONBOARDING.md](docs/ONBOARDING.md).
- `keygen --unsafe-no-button` exists only for development and prints a warning.
- The standalone `ecdsa-sha2-nistp521` key type is classical-only and is not post-quantum. It exists so users can keep a hardware-backed key while server and distro support for composite ML-DSA catches up.
- This firmware is developer-oriented and has not been audited for production use; anti-rollback is not enabled.

## Limitations

- **Non-exportability is enforced by firmware, not hardware isolation.** The ESP32-S2 is a general-purpose MCU, not a dedicated secure element with isolated hardware key slots for ML-DSA, EdDSA, or ECDSA. Private keys are encrypted in flash with a symmetric key derived from the chip's read-protected `HMAC_UP` eFuse and the PIN-wrapped DEK, and the CPU decrypts them into RAM when signing.
- **Whoever holds the firmware signing keys can extract card keys.** Under the BYOK Secure Boot model, anyone with access to the device's RSA-3072 Secure Boot key (and an update path, such as UART0 or CCID OTA with the ML-DSA-87 update key and PW3) can sign and flash a modified firmware that returns the decrypted private keys when the PIN is entered—or dumps the eFuse-derived storage root (`_otp_key_1`) to brute-force the PIN offline without retry limits. Treat your key bundle (`.tar.age`) with the same care as your private keys. The only way to prevent even the owner from doing this is to destroy the Secure Boot signing key after lockdown, which permanently prevents future firmware updates.
- **No physical tamper or side-channel hardening.** Unlike a certified smartcard secure element, an ESP32-S2 does not provide active tamper meshes or hardware countermeasures against physical side-channel or fault-injection attacks.
- **Flash encryption provides confidentiality at rest, not rollback/replay protection.** After hardware lockdown (`pqcard lockdown --confirm`), Release XTS-AES-256 Flash Encryption (`SPI_BOOT_CRYPT_CNT=7`) encrypts the bootloader, partition table, OTA app slots, and `part0` (including metadata, PIN verifiers, and retry counters) at rest. However, XTS-AES does not prevent an attacker with direct physical SPI flash access from replaying an older `part0` snapshot (for example, to reset PIN retry counters).
- **No-UART recovery caveat on LOLIN S2 Mini.** Once `SECURE_BOOT_EN=1` is burned, ESP32-S2 USB ROM download is permanently disabled. `DIS_DOWNLOAD_MODE` is not burned, so UART0 Secure Download Mode (`pqcard export --encrypt` + `esptool --no-stub`) remains available on boards that expose UART0 (`GPIO43`/`GPIO44`), but on a LOLIN S2 Mini without exposed UART0 pads, CCID `pqcard update` is the only remaining update path.

## ESP32-S2 QEMU emulation

Building and testing PQCARD involved implementing [an ESP32-S2 machine in QEMU](https://github.com/gjolly/qemu-esp32s2/blob/esp-develop/docs/system/xtensa/esp32s2.rst). It enables headless end-to-end testing of the firmware—including USB CCID, ROM flashing, A/B OTA updates, eFuse lockdown, Flash Encryption, and Secure Boot v2—without physical hardware. See [docs/QEMU-CI.md](docs/QEMU-CI.md) for details on the emulation setup and CI test suite.

## License

PQCARD is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE](LICENSE) for the full license text.
