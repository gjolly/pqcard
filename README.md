# PQCARD: composite ML-DSA SSH signer on the LOLIN S2 Mini

PQCARD turns a LOLIN S2 Mini (ESP32-S2) into a USB CCID smart card that holds
composite ML-DSA private keys. The target use case is OpenSSH:

- `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519)
- `ssh-mldsa87-p384` (ML-DSA-87 + ECDSA P-384)
- `ecdsa-sha2-nistp521` (standalone ECDSA P-521, transitional classical key)

`ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` are the post-quantum composite
target. `ecdsa-sha2-nistp521` is deliberately **not** post-quantum: we expose
it so users can carry a hardware-backed P-521 key today, while server-side
software and distro OpenSSH catch up and start accepting the composite
algorithms. It is a transition bridge, not a replacement for PQC. Users should
move to a composite ML-DSA key once their servers and clients support it.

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
| M2 SSH agent: `pqcard-agent`, `SSH_AUTH_SOCK` | ✅ implemented and hardware-validated ([#1](https://github.com/gjolly/esp32s2-security-module/issues/1)) |
| M3 key import + `pqcard` CLI | ✅ implemented and hardware-validated ([#2](https://github.com/gjolly/esp32s2-security-module/issues/2), [results](docs/M3-VALIDATION.md)) |
| M4 OpenSSH certificates, file signing, polish | ⬜ planned ([#3](https://github.com/gjolly/esp32s2-security-module/issues/3)) |
| M5 PKCS#11 provider | ⬜ planned ([#4](https://github.com/gjolly/esp32s2-security-module/issues/4)) |

The pinned roadmap is issue
[#6](https://github.com/gjolly/esp32s2-security-module/issues/6). The detailed
design and APDU contract are in [`SPEC-PQCARD.md`](SPEC-PQCARD.md); hardware
results are in [`docs/M1-VALIDATION.md`](docs/M1-VALIDATION.md),
[`docs/M2-VALIDATION.md`](docs/M2-VALIDATION.md), and
[`docs/M3-VALIDATION.md`](docs/M3-VALIDATION.md).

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

- 8 key slots (`0x1020`–`0x1027`), independent of the OpenPGP suites.
- ML-DSA-44/65/87 compiled in.
- Composite classical components: Ed25519, Ed448, ECDSA P-256/P-384/P-521.
- Standalone `ecdsa-sha2-nistp521` keys for GitHub-compatible accounts during
  the transition to PQC. This mode has no ML-DSA component.
- Generate, import, delete, get-public, and sign commands.
- SSH composite construction:
  `m' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(data)`.
- ML-DSA signs `m'` with `ctx = label`; EdDSA signs `m'` directly; ECDSA uses the
  curve hash and returns fixed-width `r || s`.
- Standalone ECDSA P-521 signs the SSH SHA-512 digest directly and returns
  fixed-width `r || s`; the host wraps it in the standard SSH ECDSA signature
  format.
- Signing requires PW1; generate/import/delete require PW3.
- Per-key BOOT-button approval, 30-second timeout, `0x6600` on timeout.
- Encrypted key container; no private-key export operation.
- OpenPGP signature counter and green LED signal on successful use.

Hardware validation covered both composite SSH algorithms, OpenSSH
`.pub`/SSHSIG verification, the largest response chaining, import, button
success/timeout, persistence across reset/reflash, and delete. The standalone
P-521 path is covered by host tests and a clean firmware build; card-level
hardware validation is the remaining step.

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

## Management CLI (`pqcard`)

The host needs a running PC/SC service and an exclusive reader connection.
`pqcard` is the management CLI; it is packaged in the same Nix output as the
agent.

```sh
nix run .#pqcard -- --reader "your reader name" status
nix run .#pqcard -- --reader "your reader name" list

# Generate on the card (no backup; the private key never leaves the card):
nix run .#pqcard -- --reader "your reader name" \
  keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment laptop
nix run .#pqcard -- --reader "your reader name" \
  pubkey --slot 0 > id_pqc.pub
ssh-keygen -lf id_pqc.pub

# Transitional, GitHub-compatible classical key:
nix run .#pqcard -- --reader "your reader name" \
  keygen --slot 1 --alg ecdsa-sha2-nistp521
nix run .#pqcard -- --reader "your reader name" \
  pubkey --slot 1 > id_ecdsa_p521.pub
```

`pubkey`/`get` and `keygen` print a standard base64 `.pub` line. `--slot` is
optional for `keygen` and `import`; when omitted, the first free slot is used.

Import an existing OpenSSH private key (the file is your backup):

```sh
pqcard import /tmp/id_mldsa87_p384
pqcard pubkey --slot N > ~/.ssh/id_mldsa87_p384.pub
shred -u /tmp/id_mldsa87_p384
```

`pqcard import` accepts unencrypted `openssh-key-v1` files for
`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, and `ecdsa-sha2-nistp521`. For an
encrypted key, let `ssh-add` decrypt it and import through the agent (below).
Import compares the public key derived by the card with the key in the file and
refuses a mismatch. If the target slot is occupied, the CLI asks before
replacing the card key.

Other commands:

```sh
pqcard delete --slot N          # asks first; the only card erase operation
pqcard pin change               # admin PIN (PW3) by default
pqcard pin change --pin pw1     # signing PIN
pqcard env                      # print the SSH_AUTH_SOCK export line
pqcard agent [--reader NAME] [--pin-timeout SECONDS]
```

`ssh-keygen -lf` accepts `ssh-mldsa44-ed25519` with stock OpenSSH 10.6+. For
`ssh-mldsa87-p384`, use the patched build described below.
`ecdsa-sha2-nistp521` is a standard key type accepted by stock OpenSSH and
GitHub today, so it needs no patched client. Remember that this key is
classical-only and exists to bridge the transition; use a composite key when
your servers support one.

The host-side encoders, import parsers, and the composite message construction
have unit tests that do not need a card:

```sh
nix build .#default   # runs the test suite
# or, outside Nix:
uv run pytest
```

## M2 SSH agent

`pqcard-agent` owns the PC/SC reader and exposes the card's composite keys on
the standard SSH agent socket. The default is
`$XDG_RUNTIME_DIR/pqcard/agent.sock` with mode `0600`:

```sh
nix run .#default -- --reader "your reader name"
# or:
nix build .#default
./result/bin/pqcard-agent --reader "your reader name"

export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pqcard/agent.sock"
ssh-add -l
ssh-add -L
```

The agent implements `SSH2_AGENTC_REQUEST_IDENTITIES`,
`SSH2_AGENTC_SIGN_REQUEST`, `SSH_AGENTC_ADD_IDENTITY`,
`SSH_AGENTC_ADD_ID_CONSTRAINED`, lock/unlock, remove-identity, and
remove-all. It enumerates the card with `PQC_LIST` + get-public and supports
`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, and the transitional standalone
`ecdsa-sha2-nistp521` key type.

`ssh-add <private-key>` imports an existing key into the first free card slot.
The agent parses the OpenSSH private-key blob, sends only the ML-DSA seed and
classical private material to the card with PW3, and verifies that the public
key derived by the card matches the supplied key. A full card reports an error;
`pqcard delete --slot N` frees a slot. `ssh-add -c` and `ssh-add -t` constraints
are accepted; the per-key button flag already provides confirmation, and a
lifetime hides the imported identity from the current agent session after it
expires. Keys already present on the card are not re-imported.

On the first signature it asks for PW1. The PIN is cached in memory for
`--pin-timeout` seconds (default 300) and cleared on lock or card reset. Use
`pinentry` when installed; otherwise the agent falls back to
`systemd-ask-password` and then a controlling-terminal prompt. Before a button
wait it prints (or sends a desktop notification) `Press the BOOT button on the
card`. A card-side timeout (`0x6600`) is reported as a button timeout, not a
PIN error.

```sh
ssh-add -x   # lock the agent; signing is refused until unlocked
ssh-add -X   # unlock with the agent passphrase
ssh-add -D   # hide identities in this agent session only
```

`ssh-add -d`/`-D` never erase the card. Use
`nix run .#pqcard -- --reader "your reader name" delete --slot N` to erase a
slot; the CLI asks for confirmation before deleting.

The agent is resilient to a missing card: it still starts, reports no
identities, and reconnects/refreshes on the next request when the card returns.
Use `--reader` to select one of several PC/SC readers; `--list-readers` prints
their names.

### systemd user unit

The package installs `lib/systemd/user/pqcard-agent.service`. On NixOS, the
flake exposes a module so the service and `SSH_AUTH_SOCK` are set up for you:

```nix
{
  inputs.pqcard.url = "path:/path/to/esp32-security-module/openpgp";

  # In your NixOS configuration:
  imports = [ inputs.pqcard.nixosModules.default ];
  services.pqcard-agent.enable = true;
  # services.pqcard-agent.reader = "Pol Henarejos Pico OpenPGP [HID Interface]";
}
```

Then enable the user service once:

```sh
systemctl --user enable --now pqcard-agent
systemctl --user status pqcard-agent
```

Without the module, run `pqcard agent` under your own supervisor, or link the
packaged unit manually.

### Tests

The unit and host integration suites do not need a card:

```sh
nix build .#default   # runs the test suite
# or, outside Nix:
uv run pytest
```

`tests/test_integration.py` starts the real Unix socket server, drives it with
stock `ssh-add -l`/`-L`, and checks sign, lock/unlock, remove, restart, and
stale-socket handling against a fake card backend. Hardware validation uses the
same agent with a real card and the `sshd` harness described below.

## OpenSSH testing

`ecdsa-sha2-nistp521` is a standard SSH key type. It works with stock OpenSSH
and GitHub, and is intended for users who need a hardware-backed key before
their server environment supports composite ML-DSA signatures.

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
- Import sends only private material; the card derives the public key and the
  host rejects a mismatch. The agent imports into a free slot and never
  overwrites or deletes a card key. `pqcard import` asks before replacing an
  occupied slot, and `pqcard delete` asks before erasing one.
- PIN retries and the encrypted key container follow the existing Pico OpenPGP
  storage design. See [`docs/OPENPGP.md`](docs/OPENPGP.md) for the optional HMAC
  eFuse-backed storage root.
- `keygen --unsafe-no-button` exists only for development and prints a warning.
- The standalone `ecdsa-sha2-nistp521` key type is classical-only and is not
  post-quantum. It exists so users can keep a hardware-backed key while server
  and distro support for composite ML-DSA catches up.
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
| `host/src/pqcard/bringup.py` | Management CLI (`pqcard`) |
| `host/src/pqcard/agent.py` | SSH agent (`pqcard-agent`) |
| `host/src/pqcard/keyfile.py` | OpenSSH private-key and ADD_IDENTITY parsing |
| `host/src/pqcard/openpgp.py` | OpenPGP provisioning tool (`pqcard-openpgp`) |
| `host/src/pqcard/transport.py` | Shared PC/SC APDU and response helpers |
| `host/src/pqcard/encoding.py` | SSH encoding helpers |
| `host/tests/test_encoding.py` | Host-side encoding unit tests |
| `host/tests/test_keyfile.py` | Private-key and import-request unit tests |
| `host/tests/test_agent.py` | Agent protocol/backend unit tests |
| `host/tests/test_integration.py` | Agent socket + `ssh-add` integration tests |
| `host/pyproject.toml` | Python package and entry points |
| `host/package.nix` / `flake.nix` | Nix package, systemd unit, and flake outputs |
| `nix/module.nix` | NixOS module for the systemd user service |
| `SPEC-PQCARD.md` | Design and APDU contract |
| `docs/M1-VALIDATION.md` | M1 hardware validation results |
| `docs/M2-VALIDATION.md` | M2 SSH agent hardware validation results |
| `docs/M3-VALIDATION.md` | M3 import/CLI hardware validation results |
| `docs/OPENPGP.md` | Legacy OpenPGP firmware guide |

## Project tracking

- [PQCARD roadmap project](https://github.com/users/gjolly/projects/1)
- [Roadmap issue #6](https://github.com/gjolly/esp32s2-security-module/issues/6)
- [All issues](https://github.com/gjolly/esp32s2-security-module/issues)
- Milestones: M2 SSH agent, M3 key import + CLI, M4 OpenSSH integration,
  M5 PKCS#11.
