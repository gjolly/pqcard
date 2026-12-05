> **Legacy OpenPGP mode.** This document describes the original OpenPGP
> smart-card firmware and its RFC 9980 suites. The project's primary goal is
> now [PQCARD](../README.md): composite ML-DSA keys for OpenSSH. The OpenPGP
> code still builds and runs on the same card.

# Composite OpenPGP signing on the LOLIN S2 Mini

This firmware turns a LOLIN S2 Mini (ESP32-S2) into a USB OpenPGP smart card. It generates and stores both private components on the board for each RFC 9980 signing suite. Signing uses the card's signing PIN and configured user-presence policy. The standard OpenPGP authentication slot supports RSA-4096 for SSH through gpg-agent. [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html#section-5)

| Algorithm | Signing suite |
| --- | --- |
| 30 | ML-DSA-65 + Ed25519 |
| 31 | ML-DSA-87 + Ed448 |

**The default setup below consumes zero eFuse key slots.** This firmware disables Pico's automatic eFuse provisioning and its eFuse-based secure-boot commands. You can build, flash, generate keys, and sign using the default storage mode. If you want one hardware-backed storage root, read the optional setup section before generating OpenPGP keys.

## 1. Build on NixOS

You need a LOLIN S2 Mini, a USB-C data cable, and NixOS with `nix-shell` available. The first build needs internet access to fetch the pinned Pico OpenPGP checkout, its SDK submodule, and ESP-IDF v5.5 with its tools. Run the commands from this repository's root. The build downloads tools into the project and builds the image on your computer. [Pinned Pico OpenPGP build workflow](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/workflows/autobuild.sh)

```sh
nix-shell
OPENPGP_HMAC_KEY_ID= bash firmware/build.sh
```

Continue in that Nix shell after the build succeeds.

## 2. Inspect, back up, and flash

1. Plug in the board. Hold **0 / BOOT**, tap **RESET**, then release **0** to enter ROM download mode.
2. Run `ls -l /dev/ttyACM*` and identify the port that appeared. Substitute it below. The account running the commands needs access to that serial device.
3. Load the project's ESP-IDF tools and read the eFuse summary. The `summary` command is read-only. Check `SECURE_BOOT_EN` and `SPI_BOOT_CRYPT_CNT`. If Secure Boot or flash encryption is active, stop here and use the board's existing update procedure. [Espressif eFuse summary](https://docs.espressif.com/projects/esptool/en/latest/esp32s2/espefuse/summary-cmd.html)

```sh
export IDF_TOOLS_PATH="$PWD/.idf-tools"
source ./esp-idf/export.sh
port=/dev/ttyACM0  # substitute the board's ROM port
python -m espefuse --chip esp32s2 --port "$port" summary
```

If you want to preserve the board's current contents, back up the full flash first. The backup may contain private keys. The command creates a private directory for it under your home directory. [Espressif flash backup](https://docs.espressif.com/projects/esptool/en/latest/esp32s2/esptool/basic-commands.html#read-flash-contents-read-flash)

```sh
backup_dir=$(mktemp -d "$HOME/s2-mini-backup.XXXXXX")
python -m esptool --chip esp32s2 --port "$port" --before no_reset --after no_reset \
  read_flash 0 ALL "$backup_dir/flash.bin"
```

When you're ready to replace the board's installed firmware and partition table, re-enter ROM download mode and check the port again. Use the build's generated `flash_args`. The manual reset sequence avoids DTR/RTS toggling on the S2 Mini's native USB port.

```sh
(
  cd pico-openpgp/build &&
  python -m esptool --chip esp32s2 --port "$port" --before no_reset --after no_reset \
    write_flash @flash_args
)
```

Wait for esptool to verify the flash writes. Then tap **RESET** with **0 / BOOT** released to start Pico OpenPGP. The board now uses USB CCID to appear as a smart-card reader. If you want to confirm the fuse state, re-enter ROM mode and repeat the read-only summary, then boot normally again.

## 3. Generate keys and sign

Open a fresh terminal in the project directory. The commands below use `nix run .#pqcard-openpgp -- ...`. The Java verifier still needs `nix-shell` for `java`. The ESP-IDF environment from the flash step selects a different Python that lacks `pyscard`.

The host needs a running PC/SC service and a CCID driver that recognizes Pico's USB VID/PID `2e8a:10ff`. If PC/SC is disabled on NixOS, set `services.pcscd.enable = true;` in your NixOS configuration and apply it. If several readers are connected, add `--reader "exact reader name"` before the subcommand. Close any application holding the reader, including an active GnuPG smart-card session, so the client can open it exclusively. [Pico OpenPGP driver notes](https://github.com/polhenarejos/pico-openpgp/blob/9b232765dc32859ff5ba59856aa13562be18e51c/README.md)

A factory-initialized card starts with signing PIN `123456` and admin PIN `12345678`. Change both before putting real credentials into use. Run `gpg --change-pin` with the card connected and follow the prompts. This client expects the card's OpenPGP KDF data object to be disabled, which is the factory default.

```sh
printf '%s\n' 'OpenPGP composite signature test' > message.txt
nix run .#pqcard-openpgp -- --suite 30 provision suite30.pgp
nix run .#pqcard-openpgp -- --suite 31 provision suite31.pgp
nix run .#pqcard-openpgp -- --suite 30 sign suite30.pgp message.txt message.30.sig
nix run .#pqcard-openpgp -- --suite 31 sign suite31.pgp message.txt message.31.sig
```

`provision` reads the existing public key or prompts for the admin PIN to generate a new key in an empty slot. It then uses the signing PIN to create a self-signed public certificate. `sign` checks the card's public key against that certificate before requesting a detached signature. Both private components stay on the card. The output filenames must be unused.

## 4. Verify both suites

Put the Bouncy Castle 1.87 `bcprov-jdk18on`, `bcpg-jdk18on`, and `bcutil-jdk18on` JARs in `host/lib/`. The Nix shell provides Java for this verifier. It checks each original signature, then alters each component separately and requires both altered signatures to fail. [Bouncy Castle Java 1.87](https://www.bouncycastle.org/resources/new-release-bouncy-castle-java-1-87/) · [Bouncy Castle downloads](https://www.bouncycastle.org/download/bouncy-castle-java/)

```sh
java -cp 'host/lib/*' host/VerifyComposite.java suite30.pgp message.30.sig message.txt
java -cp 'host/lib/*' host/VerifyComposite.java suite31.pgp message.31.sig message.txt
```

To test persistence, reconnect the board and sign again with the same certificates and new signature filenames. GnuPG 2.5.24 can handle RSA-4096 through the standard authentication slot and gpg-agent. The composite signatures need a verifier that supports algorithms 30 and 31. [GnuPG 2.5.24 algorithm definitions](https://github.com/gpg/gnupg/blob/gnupg-2.5.24/common/openpgpdefs.h) · [gpg-agent SSH support](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html)

## Optional hardware-backed storage root

**Only provision an eFuse key if you deliberately want a permanent hardware-backed root.** The default workflow is sufficient for evaluating the firmware. It uses Pico's software fallback on a board without a legacy Pico storage root.

- **Existing usable root.** Reuse the board's known `HMAC_UP` block if its key bytes are read- and write-protected and its purpose is write-protected. Record the block index. This consumes zero additional eFuse slots.
- **New root.** Read all six `KEY_PURPOSE_n` values before making any change. If an `HMAC_UP` block exists and you cannot identify it, stop and identify it. If none exists and you choose to provision one, follow Espressif's procedure for a 32-byte `HMAC_UP` key using one explicit, confirmed blank and unprotected block. Keep the tool's normal confirmation and default protections. Read the summary afterward and record that index with the board. [Espressif burn-key documentation](https://docs.espressif.com/projects/esptool/en/latest/esp32s2/espefuse/burn-key-cmd.html)

In the project Nix shell, build against the recorded index. Replace the example value with your board's index:

```sh
OPENPGP_HMAC_KEY_ID=2 bash firmware/build.sh
```

Flash that build using step 2. Use the same index on future builds for that board. The firmware checks the selected block's purpose and protections before opening card storage. If the check fails, startup stops. Both composite suites and RSA share the derived storage root. Select the root before generating OpenPGP keys, since changing it on an existing Pico installation requires a separate migration.

## CCID command extension

This firmware uses the OpenPGP AID and Pico's standard CCID, PIN, and response chaining. The suite ID is carried in P2 to address one of the two additional slots independently of the OpenPGP algorithm attribute for the standard signature slot. No import or vault export command addresses the composite slots.

| INS / P1 / P2 | Input | Response |
| --- | --- | --- |
| `47 80 1E` or `47 80 1F` | `B6 00` and four-byte v6 creation timestamp | Public-key packet body |
| `47 81 1E` or `47 81 1F` | `B6 00` | Stored public-key packet body |
| `2A 9E 1E` or `2A 9E 1F` | SHA-512 digest | EdDSA signature followed by ML-DSA signature |

The host uses short APDUs and GET RESPONSE to collect the large replies.

## PQCARD SSH key slots (firmware M1)

The same firmware also exposes the SSH-composite and standalone ECDSA key store described in `SPEC-PQCARD.md`. It is independent of OpenPGP suites 30/31 and is used by the `pqcard-agent` SSH agent.

- Eight slots use FIDs `0x1020`–`0x1027`.
- Levels 44, 65, and 87 are compiled in; classical Ed25519, Ed448, ECDSA P-256, P-384, and P-521 are accepted for composite keys.
- Composite keys use `m' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(data)` built from the label stored with the key.
- ML-DSA signs `m'` with `ctx = label`. EdDSA signs `m'` directly. ECDSA hashes `m'` with SHA-256/384/512 for P-256/384/521 and returns fixed-width `r || s`.
- Slots can also hold a standalone `ecdsa-sha2-nistp521` key (`mode=2`, `level=0`). This is a classical-only transition key for stock OpenSSH and GitHub; it is not post-quantum. It signs the SHA-512 digest directly with ECDSA P-521 and returns fixed-width `r || s`.
- Generate/import/delete require PW3. Sign requires PW1. Per-key button approval defaults on; signing waits up to 30 seconds for BOOT and returns `6600` on timeout.
- `PQC_SIGN` increments the OpenPGP signature counter and blinks the green LED after a successful private-key use, matching the OpenPGP path.
- Import accepts only private material. The card derives both public keys and returns them, so the host can compare the result with the expected public key.

| INS / P1 / P2 | Input | Response |
| --- | --- | --- |
| `70 00 00` | – | version, slot count, PW1/PW3 retries, supported levels |
| `71 00 00` | – | repeated slot metadata, without public keys |
| `72 01 slot` | descriptor | public components |
| `72 02 slot` | descriptor and private material | public components |
| `72 03 slot` | – | OK |
| `72 04 slot` | – | public components |
| `73 9E slot` | 64-byte SHA-512 digest | ML-DSA signature followed by classical signature |

The composite import payload is `descriptor || mldsa_seed(32) || classical_priv_len(1) || classical_priv`. The standalone P-521 import payload omits the ML-DSA seed: `descriptor || classical_priv_len(1) || classical_priv`. Both fit in short APDUs.

The host-side encoders and tests for `m'`, SSH public keys, mpint handling, and signature blobs do not need a card:

```sh
nix build .#default   # runs the test suite
# or, outside Nix:
uv run pytest
```

With a card attached, `nix run .#pqcard -- ...` can exercise status, list, generate, get-public, delete, and sign over PC/SC. `keygen` and `get` print a standard base64 `.pub` line. The tool cannot import yet; M3 implements import through the SSH agent. It is a bring-up tool, not the M2 SSH agent.

`keygen --unsafe-no-button` stores a key that signs without user presence. It is a development-only escape hatch and prints a warning; leave it unset for normal use.

The firmware does not implement host-side SSH agent or PKCS#11 support in this milestone.
