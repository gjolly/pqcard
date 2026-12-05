# PQCARD: composite ML-DSA SSH signer on the LOLIN S2 Mini

PQCARD turns a LOLIN S2 Mini (ESP32-S2) into a USB CCID smart card that holds
composite ML-DSA private keys. The target use case is OpenSSH:

- `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519)
- `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384)

The private keys never leave the card. A small host agent exposes them through
`SSH_AUTH_SOCK`, so normal OpenSSH tools can use them:

```sh
ssh-add -l
ssh-add ~/.ssh/id_mldsa87_p384
ssh user@host
ssh-keygen -Y sign -f ~/.ssh/id_mldsa87_p384.pub -n file message.txt
```

The original OpenPGP card functionality still builds and runs on the same
board. It is now a secondary mode; see [`docs/OPENPGP.md`](docs/OPENPGP.md).

## Status

| Milestone | State |
| --- | --- |
| M1 firmware: composite slots, keygen/import/sign | ✅ implemented and hardware-validated |
| M2 SSH agent: `pqcard-agent`, `SSH_AUTH_SOCK` | ⬜ next ([#1](https://github.com/gjolly/esp32s2-security-module/issues/1)) |
| M3 key import + `pqcard` CLI | ⬜ planned ([#2](https://github.com/gjolly/esp32s2-security-module/issues/2)) |
| M4 OpenSSH certificates, file signing, polish | ⬜ planned ([#3](https://github.com/gjolly/esp32s2-security-module/issues/3)) |
| M5 PKCS#11 provider | ⬜ planned ([#4](https://github.com/gjolly/esp32s2-security-module/issues/4)) |

The pinned roadmap is issue
[#6](https://github.com/gjolly/esp32s2-security-module/issues/6). The detailed
design and APDU contract are in [`SPEC-PQCARD.md`](SPEC-PQCARD.md); the M1
review and hardware results are in
[`REVIEW-M1-FIXES.md`](REVIEW-M1-FIXES.md).

## Architecture

```text
  ssh / ssh-add / ssh-keygen -Y
              |
              | SSH agent protocol (Unix socket)
              v
        pqcard-agent          (M2; host, PC/SC)
              |
              | CCID APDU
              v
     ESP32-S2 firmware
       PQC composite slots
       encrypted key container
```

The card holds the keys and runs the ML-DSA/EdDSA/ECDSA primitives. The host
agent handles the SSH wire formats. OpenSSH's own composite signer cannot be
used directly because it expects the private key in host memory.

## Current firmware (M1)

- 8 composite key slots (`0x1020`–`0x1027`), independent of the OpenPGP suites.
- ML-DSA-44/65/87 compiled in.
- Classical components: Ed25519, Ed448, ECDSA P-256/P-384/P-521.
- Generate, import, delete, get-public, and sign commands.
- SSH composite construction:
  `m' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(data)`.
- ML-DSA signs `m'` with `ctx = label`; EdDSA signs `m'` directly; ECDSA uses the
  curve hash and returns fixed-width `r || s`.
- Signing requires PW1; generate/import/delete require PW3.
- Per-key BOOT-button approval, 30-second timeout, `0x6600` on timeout.
- Encrypted key container; no private-key export operation.
- OpenPGP signature counter and green LED signal on successful use.

Hardware validation covered both SSH algorithms, OpenSSH `.pub`/SSHSIG
verification, the largest response chaining, import, button success/timeout,
persistence across reset/reflash, and delete.

## Build and flash

You need a LOLIN S2 Mini, a USB-C data cable, and NixOS with `nix-shell`.

```sh
nix-shell
OPENPGP_HMAC_KEY_ID= bash firmware/build.sh
```

The default build uses zero eFuse key slots and the software storage fallback.
For the detailed flash and backup procedure, see
[`docs/OPENPGP.md` section 2](docs/OPENPGP.md#2-inspect-back-up-and-flash).
The short version is: enter ROM download mode with **0 / BOOT** + **RESET**,
then use the generated flash args from `pico-openpgp/build`:

```sh
cd pico-openpgp/build
python -m esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no_reset --after no_reset write_flash @flash_args
```

Reset with **0 / BOOT** released. The board appears as a CCID reader with USB
VID:PID `2e8a:10ff`. Enable PC/SC on NixOS if needed:

```nix
services.pcscd.enable = true;
```

Factory PINs are signing PIN `123456` and admin PIN `12345678`. Change them
before real use. The OpenPGP KDF data object must remain disabled for the
current host tooling, which is the factory default.

## M1 bring-up tool

The host needs a running PC/SC service and an exclusive reader connection.

```sh
nix-shell
python3 host/pqc_card.py --reader "your reader name" status
python3 host/pqc_card.py --reader "your reader name" \
  keygen --slot 0 --alg ssh-mldsa44-ed25519
python3 host/pqc_card.py --reader "your reader name" \
  get --slot 0 --alg ssh-mldsa44-ed25519 > id_pqc.pub
ssh-keygen -lf id_pqc.pub
```

`get` and `keygen` print a standard base64 `.pub` line. `ssh-keygen -lf`
accepts `ssh-mldsa44-ed25519` with stock OpenSSH 10.6+. For
`ssh-mldsa87-p384`, use the patched build described below.

The host-side encoders and the composite message construction have unit tests
that do not need a card:

```sh
python3 host/test_pqc_encoding.py
```

This is a bring-up tool, not the final SSH agent. The agent in M2 takes over the
`SSH_AUTH_SOCK` integration; import through `ssh-add` arrives in M3.

## OpenSSH testing

`ssh-mldsa44-ed25519` is in stock OpenSSH 10.6+.

`ssh-mldsa87-p384` is newer than the 10.6p2 release. Use a build containing
commit `fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94`, or the 10.6p2 backport:

- <https://github.com/jemilsson/openssh-mldsa87-p384>

The local development workspace keeps a patched build, a standalone `sshd`
harness, and host keys in the sibling directory `../ssh-upstream/` (not
committed to this repository). With a patched client:

```sh
ssh -Q key | grep -E 'mldsa44|mldsa87'
ssh -o PubkeyAcceptedAlgorithms=+ssh-mldsa87-p384 user@host
```

On the server, add `PubkeyAcceptedAlgorithms +ssh-mldsa87-p384` to
`sshd_config`.

## Security notes

- Private keys are generated on-card or imported once; there is no export
  command.
- Signing uses PW1 and, by default, waits for the BOOT button. Generate,
  import, and delete use PW3.
- PIN retries and the encrypted key container follow the existing Pico OpenPGP
  storage design. See [`docs/OPENPGP.md`](docs/OPENPGP.md) for the optional HMAC
  eFuse-backed storage root.
- `keygen --unsafe-no-button` exists only for development and prints a warning.
- This firmware has not been audited for production use.

## Legacy OpenPGP mode

The original OpenPGP card application, RFC 9980 suites 30/31, and RSA-4096
authentication through gpg-agent remain available. Their build, key, and
verification workflow is preserved in [`docs/OPENPGP.md`](docs/OPENPGP.md).

The M1 button-timeout fix changed the shared button-wait helper used by both
PQC and OpenPGP UIF. Regression coverage for suites 30/31 is tracked in
[#5](https://github.com/gjolly/esp32s2-security-module/issues/5).

## Repository layout

| Path | Purpose |
| --- | --- |
| `pqc_sign.c` / `pqc_sign.h` | SSH composite key slots and APDUs |
| `composite_sign.c` / `composite_sign.h` | Legacy OpenPGP composite suites 30/31 |
| `firmware/` | Pinned build and patch workflow |
| `host/pqc_card.py` | M1 card bring-up tool |
| `host/pqc_encoding.py` | SSH encoding helpers |
| `host/test_pqc_encoding.py` | Host-side unit tests |
| `SPEC-PQCARD.md` | Design and APDU contract |
| `REVIEW-M1-FIXES.md` | M1 review and hardware results |
| `docs/OPENPGP.md` | Legacy OpenPGP firmware guide |

## Project tracking

- [PQCARD roadmap project](https://github.com/users/gjolly/projects/1)
- [Roadmap issue #6](https://github.com/gjolly/esp32s2-security-module/issues/6)
- [All issues](https://github.com/gjolly/esp32s2-security-module/issues)
- Milestones: M2 SSH agent, M3 key import + CLI, M4 OpenSSH integration,
  M5 PKCS#11.
