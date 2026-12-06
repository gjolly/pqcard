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
- A recent Ubuntu or Debian release, or NixOS. Both are supported host environments; the instructions below cover Ubuntu/Debian first, then NixOS.
- A running PC/SC service (`pcscd`) on the host. `pqcard-agent --list-readers` prints the available reader names.
- OpenSSH 10.6+ for `ssh-mldsa44-ed25519`; a patched build for `ssh-mldsa87-p384` (see [OpenSSH compatibility](#openssh-compatibility)). Ubuntu 24.04 and Debian 12 ship older OpenSSH versions, so their packaged clients cannot use the composite keys yet. The transitional `ecdsa-sha2-nistp521` key works with those older clients.
- Optional: `pinentry` for PIN prompts.
- Firmware builds currently require NixOS. Ubuntu/Debian users should flash a release image.

## Installation

The host tools (`pqcard` and `pqcard-agent`) are a small Python package. Install them on the machine that will talk to the card.

### Ubuntu / Debian

**1. Install the PC/SC stack and build prerequisites.**

```sh
sudo apt update
sudo apt install -y \
  pcscd libccid libpcsclite1 libpcsclite-dev \
  python3 python3-venv python3-dev pipx \
  swig pkg-config build-essential git unzip \
  pinentry-gnome3
sudo systemctl enable --now pcscd
```

On a headless machine, replace `pinentry-gnome3` with `pinentry-curses`.

**2. Install the host tools with `pipx`.**

```sh
pipx ensurepath
pipx install "git+https://github.com/gjolly/pqcard.git@main#subdirectory=host"
```

Replace `@main` with a release tag once version tags are published. Open a new terminal, or add `$HOME/.local/bin` to `PATH` in the current shell, then check the installation:

```sh
export PATH="$HOME/.local/bin:$PATH"
pqcard --version
pqcard-agent --list-readers
```

`pqcard-agent --list-readers` only lists readers; it is normal to see no reader until the firmware is flashed and the card is plugged in.

### NixOS

NixOS is fully supported and is also the firmware development environment. The steps below install the host tools from the flake.

**1. Enable PC/SC.** Add this to `configuration.nix` and rebuild:

```nix
services.pcscd.enable = true;
```

```sh
sudo nixos-rebuild switch
```

**2. Install the host tools from the flake.**

```sh
nix profile install github:gjolly/pqcard
# or, from a local checkout:
nix profile install .#default
```

**3. Check the installation.**

```sh
pqcard --version
pqcard-agent --list-readers
```

The NixOS module that runs the agent as a user service is covered in [Running the agent](#running-the-agent).

## Flash the firmware

Firmware images are published on the [Releases page](https://github.com/gjolly/pqcard/releases). The release archive is named `pqcard-firmware-<version>.zip` and contains the bootloader, partition table, application image, and `flash_args`. A separate `SHA256SUMS` asset covers the download. Release images use the default zero-eFuse/software storage mode.

Release automation is tracked in [#7](https://github.com/gjolly/pqcard/issues/7). Until the first automated release is published, build the firmware from source on NixOS; see [Build the firmware](#build-the-firmware-nixos-only).

### Ubuntu / Debian

**1. Install `esptool`.**

```sh
pipx install esptool
export PATH="$HOME/.local/bin:$PATH"
```

**2. Download and verify the release.**

Download `pqcard-firmware-<version>.zip` and `SHA256SUMS` into a working directory, then verify and extract:

```sh
mkdir -p ~/pqcard-firmware
cd ~/pqcard-firmware
# Download the two release assets into this directory.
sha256sum -c SHA256SUMS
unzip pqcard-firmware-*.zip -d image
cd image
```

**3. Enter ROM download mode.**

Hold **0 / BOOT**, tap **RESET**, then release **0 / BOOT**. The board appears as a serial device.

**4. Find the port and check permissions.**

```sh
ls -l /dev/ttyACM*
```

Substitute the port shown above if it is not `/dev/ttyACM0`. If your user cannot access the device, add yourself to the `dialout` group and log in again:

```sh
sudo usermod -aG dialout "$USER"
```

**5. Flash the image.**

```sh
esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no_reset --after no_reset write_flash @flash_args
```

**6. Reset the board.**

Tap **RESET** with **0 / BOOT** released. The board now appears as a CCID reader with USB VID:PID `2e8a:10ff`.

### NixOS

Install `esptool` directly, or use a temporary Nix shell:

```sh
nix profile install nixpkgs#esptool
# or:
nix-shell -p esptool
```

Then follow the same download, ROM-mode, and flashing steps as Ubuntu/Debian. The flash command is unchanged:

```sh
esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no_reset --after no_reset write_flash @flash_args
```

Add `dialout` to your user's `extraGroups` if the serial device is not writable.

## Quick start

The card must be flashed and plugged in. Factory PINs are signing PIN `123456` and admin PIN `12345678`; change them before real use (see [Create and manage keys](#create-and-manage-keys)).

Run these commands on the host where you installed the tools:

```sh
pqcard --reader "your reader name" status
pqcard --reader "your reader name" list

# Generate a key on the card, or import an existing one.
pqcard --reader "your reader name" \
  keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment laptop
pqcard --reader "your reader name" \
  pubkey --slot 0 > ~/.ssh/id_mldsa44_ed25519.pub

# Start the agent and use standard OpenSSH.
pqcard-agent --reader "your reader name" &
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pqcard/agent.sock"
ssh-add -l
ssh user@host
```

Append the `.pub` line to `authorized_keys` on the server before connecting. For day-to-day use, run the agent as a user service instead of starting it by hand; see [Running the agent](#running-the-agent).

## Create and manage keys

Each card has 8 slots. `keygen` creates a key on the card: the private key never leaves it, and there is no backup. `import` copies an existing OpenSSH private key into the card; the source file remains your backup, so handle it carefully and delete it after a successful import.

Generate on-card:

```sh
pqcard --reader "your reader name" \
  keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment laptop
pqcard --reader "your reader name" \
  pubkey --slot 0 > ~/.ssh/id_mldsa44_ed25519.pub
ssh-keygen -lf ~/.ssh/id_mldsa44_ed25519.pub
```

`ssh-keygen -lf` recognizes `ssh-mldsa44-ed25519` with stock OpenSSH 10.6+. For `ssh-mldsa87-p384`, use the patched build described in [OpenSSH compatibility](#openssh-compatibility).

Import an existing `openssh-key-v1` private key:

```sh
pqcard --reader "your reader name" \
  import --slot 1 /tmp/id_mldsa87_p384
pqcard --reader "your reader name" \
  pubkey --slot 1 > ~/.ssh/id_mldsa87_p384.pub
shred -u /tmp/id_mldsa87_p384
```

Replace `1` with any free slot, or omit `--slot` to use the first free one.

`pqcard import` accepts unencrypted `openssh-key-v1` files for `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, and `ecdsa-sha2-nistp521`. For an encrypted key, let `ssh-add` decrypt it and import through the agent (see [Importing through ssh-add](#importing-through-ssh-add)). Import compares the public key derived by the card with the key in the file and refuses a mismatch. If the target slot is occupied, the CLI asks before replacing the card key.

`--slot` is optional for `keygen` and `import`; when omitted, the first free slot is used. `pubkey` (also available as `get`) prints a standard base64 `.pub` line.

| Command | Purpose |
| --- | --- |
| `pqcard status` | firmware version, slot count, PIN retries |
| `pqcard list` | occupied slots, algorithms, fingerprints, comments |
| `pqcard keygen [--slot N] --alg <ssh-algorithm> [--comment TEXT]` | generate a key on the card |
| `pqcard import [--slot N] [--yes] <private-key-file>` | import an existing key |
| `pqcard pubkey --slot N` | print the SSH public key |
| `pqcard delete --slot N [--yes]` | erase a slot; the only card erase operation |
| `pqcard pin change [--pin pw1\|pw3]` | change the admin (PW3) or signing (PW1) PIN |
| `pqcard env` | print the `SSH_AUTH_SOCK` export line |
| `pqcard agent [--reader NAME] [--pin-timeout SECONDS]` | run the agent in the foreground |
| `pqcard sign --slot N --message FILE --output FILE` | debug/direct file signing |

Add `--reader "your reader name"` before the command when more than one PC/SC reader is connected.

Factory PINs are signing PIN `123456` and admin PIN `12345678`. Change them before real use with `pqcard pin change` (admin/PW3) and `pqcard pin change --pin pw1` (signing/PW1). The OpenPGP KDF data object must remain disabled for the current host tooling, which is the factory default.

## Running the agent

`pqcard-agent` owns the PC/SC reader and exposes the card's keys on the standard SSH agent socket. The default is `$XDG_RUNTIME_DIR/pqcard/agent.sock` with mode `0600`.

### Ubuntu / Debian

Create a systemd user unit so the agent starts with your session:

```sh
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/pqcard-agent.service <<'EOF'
[Unit]
Description=PQCARD OpenSSH agent
After=default.target

[Service]
Type=simple
ExecStart=%h/.local/bin/pqcard-agent
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now pqcard-agent
systemctl --user status pqcard-agent
```

If you have several readers, add `--reader "your reader name"` to the `ExecStart` line.

Add the socket path to your shell startup file (for example, `~/.bashrc`):

```sh
echo 'export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pqcard/agent.sock"' >> ~/.bashrc
```

Open a new terminal, or run the export in the current shell, then:

```sh
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pqcard/agent.sock"
ssh-add -l
ssh-add -L
```

### NixOS

The flake exposes a module that enables the systemd user service and sets `SSH_AUTH_SOCK` through `environment.d`:

```nix
{
  inputs.pqcard.url = "github:gjolly/pqcard";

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

### Manual run

The agent can also run in the foreground. Start it in one terminal:

```sh
pqcard-agent --reader "your reader name"
```

Then use the agent from another terminal:

```sh
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pqcard/agent.sock"
ssh-add -l
ssh-add -L
```

Use `--reader` to select one of several PC/SC readers; `--list-readers` prints their names.

### PIN, button approval, and errors

On the first signature the agent asks for PW1 through `pinentry` when available, then `systemd-ask-password`, then a controlling-terminal prompt. The PIN is cached in memory for `--pin-timeout` seconds (default 300) and cleared on lock or card reset.

Signing waits for the card's BOOT button by default, with a 30-second card-side timeout. Before the wait the agent prints (or sends a desktop notification) `Press the BOOT button on the card`. A timeout is reported as a button timeout (`0x6600`), not as a PIN error. Wrong-PIN status words include the remaining retries.

### Importing through ssh-add

`ssh-add <private-key>` imports an existing key into the first free card slot. The agent parses the OpenSSH private-key blob, sends only the ML-DSA seed and classical private material to the card with PW3, and verifies that the public key derived by the card matches the supplied key. This is also the path for encrypted private keys, because `ssh-add` decrypts them first.

A full card reports an error; `pqcard delete --slot N` frees a slot. Keys already present on the card are not re-imported. `ssh-add -c` and `ssh-add -t` constraints are accepted; the per-key button flag already provides confirmation, and a lifetime hides the imported identity from the current agent session after it expires.

### Locking and removing

```sh
ssh-add -x   # lock the agent; signing is refused until unlocked
ssh-add -X   # unlock with the agent passphrase
ssh-add -D   # hide identities in this agent session only
```

`ssh-add -d`/`-D` never erase the card. Use `pqcard --reader "your reader name" delete --slot N` to erase a slot; the CLI asks for confirmation before deleting.

The agent is resilient to a missing card: it still starts, reports no identities, and reconnects/refreshes on the next request when the card returns.

## OpenSSH compatibility

| Algorithm | Client support | Notes |
| --- | --- | --- |
| `ssh-mldsa44-ed25519` | stock OpenSSH 10.6+ | enabled by default; composite, ML-DSA-44 + Ed25519 |
| `ssh-mldsa87-p384` | patched OpenSSH build | not enabled by default; composite, ML-DSA-87 + ECDSA P-384 |
| `ecdsa-sha2-nistp521` | stock OpenSSH and GitHub | standard classical key; **not** post-quantum |

The OpenSSH shipped by Ubuntu 24.04 and Debian 12 is older than 10.6, so it cannot use the composite keys. Use a newer OpenSSH build for the composite algorithms, or use the transitional `ecdsa-sha2-nistp521` key until your distro and servers catch up.

`ssh-mldsa87-p384` is newer than the 10.6p2 release. Use a build containing commit `fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94`, or the 10.6p2 backport:

- <https://github.com/jemilsson/openssh-mldsa87-p384>

The local development workspace keeps a patched build, a standalone `sshd` harness, and host keys in the sibling directory `../ssh-upstream/` (not committed to this repository).

With a patched client:

```sh
ssh -Q key | grep -E 'mldsa44|mldsa87'
ssh -o PubkeyAcceptedAlgorithms=+ssh-mldsa87-p384 user@host
```

On the server, add `PubkeyAcceptedAlgorithms +ssh-mldsa87-p384` to `sshd_config`.

File signing uses the standard OpenSSH interface:

```sh
ssh-keygen -Y sign -f ~/.ssh/id_mldsa44_ed25519.pub -n file message.txt
ssh-keygen -Y verify -f allowed_signers -I user@host -n file \
  -s message.txt.sig < message.txt
```

Certificate variants and the final end-to-end `ssh-keygen -Y` validation are tracked in [#3](https://github.com/gjolly/pqcard/issues/3).

`ecdsa-sha2-nistp521` uses the stock SSH codepath and works with stock OpenSSH and GitHub. Remember that it is classical-only and exists to bridge the transition; prefer a composite key when your servers support one.

## Build the firmware (NixOS only)

Most users do not need this section. Firmware compilation is supported only on NixOS. The build pins ESP-IDF 5.5 and the Pico OpenPGP tree, so the first build needs network access and several GB of disk space.

### Ubuntu / Debian

There is no supported Ubuntu/Debian build path. Flash a release image instead. Firmware development requires NixOS.

### NixOS

From the repository root:

```sh
nix-shell
OPENPGP_HMAC_KEY_ID= bash firmware/build.sh
```

The default build uses zero eFuse key slots and the software storage fallback. To use an `HMAC_UP` eFuse block as a hardware-backed storage root instead, record its block index and pass it as `OPENPGP_HMAC_KEY_ID` when building. The firmware checks that the block has the expected purpose and protections at startup. Use the same index on future builds for that board.

The build output is in `pico-openpgp/build/`. Before flashing, load the project's ESP-IDF tools and inspect the read-only eFuse summary:

```sh
export IDF_TOOLS_PATH="$PWD/.idf-tools"
source ./esp-idf/export.sh
python -m espefuse --chip esp32s2 --port /dev/ttyACM0 summary
```

If you want to preserve the board's current contents, back up the full flash first. The backup may contain private keys:

```sh
python -m esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no_reset --after no_reset read_flash 0 ALL ~/s2-mini-backup.bin
```

Then flash the build using the generated `flash_args`, with the same ROM-mode procedure as the release image:

```sh
cd pico-openpgp/build
esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no_reset --after no_reset write_flash @flash_args
```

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
- Signing uses PW1 and, by default, waits for the BOOT button. Generate, import, and delete use PW3.
- Import sends only private material; the card derives the public key and the host rejects a mismatch. The agent imports into a free slot and never overwrites or deletes a card key. `pqcard import` asks before replacing an occupied slot, and `pqcard delete` asks before erasing one.
- PIN retries and the encrypted key container use the Pico OpenPGP storage design. The build section covers the optional HMAC eFuse-backed storage root.
- `keygen --unsafe-no-button` exists only for development and prints a warning.
- The standalone `ecdsa-sha2-nistp521` key type is classical-only and is not post-quantum. It exists so users can keep a hardware-backed key while server and distro support for composite ML-DSA catches up.
- This firmware has not been audited for production use.

## Development and tests

Run the complete no-hardware check suite before handing off a change:

```sh
nix run .#check
```

This is the canonical command. It runs Ruff (`check` and `format --check`),
mypy with Python 3.10 as the target, the Python unit and stock-OpenSSH socket
integration tests, clang-format, the CBMC APDU-arithmetic proof, clean
software-storage and eFuse-backed ESP-IDF builds, strict GCC warnings, GCC
`-fanalyzer`, and Espressif clang-tidy. It exits nonzero on any failure or new
static-analysis finding.

Targeted reruns:

```sh
nix run .#check -- host       # Python + C formatting + CBMC
nix run .#check -- python     # Ruff, mypy, type-ignore policy, pytest
nix run .#check -- lint       # Ruff and mypy only
nix run .#check -- test       # pytest only
nix run .#check -- firmware   # clean firmware builds and C analyzers
nix run .#check -- cbmc
nix run .#check -- format
```

The pinned tools come from `flake.lock`. If you prefer an interactive shell,
use `nix develop` and then `./tools/check.sh [TARGET ...]`. The GitHub Actions
workflow in `.github/workflows/checks.yml` runs the same `host` and `firmware`
targets on pull requests and pushes to `main`.

Existing upstream findings are tracked in
`firmware/static-analysis-baseline.json`. The baseline is deliberately
separate from ordinary checks; regenerate it only for genuinely pre-existing
findings with `nix run .#check -- update-baseline`. New diagnostics, tool
failures, or missing expected first-party files fail the gate. Python
suppressions must use `# type: ignore[error-code]  # reason`; blanket ignores
are rejected.

CodeQL security-extended runs separately because results are uploaded from
GitHub:

```sh
nix develop .#codeql --command python3 tools/codeql_check.py
```

`.github/workflows/codeql.yml` runs the same checks for Python and C/C++ on pull
requests and pushes to `main`. The C/C++ database is created from the real
firmware build and verifies that `pqc_sign.c` and the patched first-party
translation units were extracted.

`host/tests/test_integration.py` starts the real Unix socket server, drives it
with stock `ssh-add -l`/`-L`, and checks sign, lock/unlock, remove, restart, and
stale-socket handling against a fake card backend. Hardware validation uses the
same agent with a real card and the `sshd` harness described above.

### Repository layout

| Path | Purpose |
| --- | --- |
| `pqc_sign.c` / `pqc_sign.h` | SSH composite key slots and APDUs |
| `firmware/` | Pinned build and patch workflow |
| `host/src/pqcard/bringup.py` | Management CLI (`pqcard`) |
| `host/src/pqcard/agent.py` | SSH agent (`pqcard-agent`) |
| `host/src/pqcard/keyfile.py` | OpenSSH private-key and ADD_IDENTITY parsing |
| `host/src/pqcard/transport.py` | Shared PC/SC APDU and response helpers |
| `host/src/pqcard/encoding.py` | SSH encoding helpers |
| `host/tests/` | Host-side unit and integration tests |
| `host/pyproject.toml` | Python package and entry points |
| `host/package.nix` / `flake.nix` | Nix package, systemd unit, and flake outputs |
| `nix/module.nix` | NixOS module for the systemd user service |
| `SPEC-PQCARD.md` | Design and APDU contract |
| `docs/*-VALIDATION.md` | Hardware validation records |

### Documentation

- [`SPEC-PQCARD.md`](SPEC-PQCARD.md): design, key records, APDU contract.
- [`docs/M1-VALIDATION.md`](docs/M1-VALIDATION.md): firmware and signing.
- [`docs/M2-VALIDATION.md`](docs/M2-VALIDATION.md): SSH agent.
- [`docs/M3-VALIDATION.md`](docs/M3-VALIDATION.md): import and CLI.
- [`docs/STATIC-ANALYSIS.md`](docs/STATIC-ANALYSIS.md): local and CI checks, baseline and suppression policy.

## Project tracking

- [PQCARD roadmap project](https://github.com/users/gjolly/projects/1)
- [Roadmap issue #6](https://github.com/gjolly/pqcard/issues/6)
- [All issues](https://github.com/gjolly/pqcard/issues)
