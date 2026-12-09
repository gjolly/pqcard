# AGENTS.md

Instructions for coding agents working on PQCARD.

## Project context

PQCARD is an ESP32-S2 USB CCID smart card for SSH keys. It supports composite
ML-DSA signatures (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) and a transitional
standalone `ecdsa-sha2-nistp521` key for stock OpenSSH/GitHub compatibility.

The firmware lives in `pqc_sign.{c,h}` and `pqc_update.{c,h}` (copied into
`pico-openpgp/src/openpgp/` by `firmware/prepare.sh`) plus the bootloader
eFuse auto-burn guard in `firmware/bootloader_components/pqcard_sb_guard/`.
The host tools are in `host/src/pqcard/`.

## Repository layout

| Path | Purpose |
| --- | --- |
| `pqc_sign.c` / `pqc_sign.h` | SSH composite key slots and signing APDUs (`0x70`–`0x73`) |
| `pqc_update.c` / `pqc_update.h` | CCID A/B dual-signature OTA protocol (`0x74`) and rollback self-test |
| `firmware/` | Pinned ESP-IDF / Pico OpenPGP build scripts, patches, lockdown config, bootloader guard, and CBMC harness |
| `host/src/pqcard/` | Management CLI (`pqcard`), SSH agent (`pqcard-agent`), keys, export, lockdown, and OTA client |
| `host/tests/` | Host-side unit and stock-OpenSSH socket integration tests |
| `host/pyproject.toml` | Python package and entry points |
| `host/package.nix` / `flake.nix` | Nix package, dev shell, checks, QEMU CI, and flake outputs |
| `nix/module.nix` | NixOS module for the `pqcard-agent` systemd user service |
| `tools/` | Check runner, static-analysis driver, CodeQL scripts, firmware packager, and QEMU test scripts |
| `docs/` | User guides, protocol & security references, and developer verification docs |

## Local checks (run before handing off)

The canonical no-hardware command is:

```sh
nix run .#check
```

It runs the Python suite (Ruff, mypy, unit and stock-OpenSSH socket tests), C
formatting, the CBMC APDU-arithmetic proof, clean `soft`, `efuse`, and
`lockdown` firmware builds, GCC strict warnings, GCC `-fanalyzer`, and
Espressif clang-tidy. Any failed check exits nonzero. For emulated hardware
tests (ESP32-S2 QEMU + KVM USB/IP), run `nix run .#qemu-ci`.

Targeted reruns:

```sh
nix run .#check -- host       # Python + formatting + CBMC
nix run .#check -- python     # Ruff, mypy, type-ignore policy, pytest
nix run .#check -- lint       # Ruff and mypy only
nix run .#check -- test       # pytest only
nix run .#check -- firmware   # clean builds and C analyzers
nix run .#check -- firmware-build  # builds only (used by CodeQL)
nix run .#check -- cbmc
nix run .#check -- format
```

If Nix is not available, use the pinned development environment directly with
`nix develop --command ./tools/check.sh [TARGET ...]`; do not substitute
unpinned system tools.

### Baseline and suppression policy

- Existing findings live in `firmware/static-analysis-baseline.json`. New
  diagnostics, tool failures, and missing expected first-party coverage fail
  the gate.
- Regenerate the baseline only when a finding is genuinely pre-existing and
  upstream (or explicitly accepted), using the separate command
  `nix run .#check -- update-baseline`. Never update it to hide a finding in
  code introduced by the current change.
- Baseline fingerprints are stable across line shifts (logical file, tool,
  check, and normalized message). Stale entries are reported so they can be
  pruned deliberately.
- Python suppressions use `# type: ignore[error-code]  # reason`; blanket
  ignores are rejected by `tools/check_type_ignores.py`. C suppressions use a
  narrow `NOLINT(check)` with a reason and are reviewed like code.
- Keep formatting-only edits (Ruff format, clang-format) separate from
  functional changes where practical.

CodeQL is a separate invocation because the local suite cannot upload results:
`nix develop .#codeql --command python3 tools/codeql_check.py` (or
`--skip-python` / `--skip-cpp`). GitHub runs the same security-extended queries
in `.github/workflows/codeql.yml` on pull requests and pushes to `main`.

### Firmware build

```sh
nix-shell   # then, inside the shell:
OPENPGP_HMAC_KEY_ID= bash firmware/build.sh
```

`firmware/build.sh` accepts `BUILD_DIR` for a separate build directory and
`OPENPGP_HMAC_KEY_ID=0` for the eFuse-backed configuration. If
`nix-shell --run ...` is unavailable, use the CMake/Ninja build tree that
`firmware/build.sh` configured, with the paths it generated. Do not hardcode
Nix store paths in repository files; they change between environments.

## Hardware testing

**The agent runs the commands. The user only performs physical actions.**

Do not ask the user to run shell commands for a hardware test. Run `pqcard`,
`pqcard-agent`, `ssh-add`, `ssh-keygen`, `ssh`, and `esptool` yourself, capture
their output, and interpret the result.

Ask the user only when a physical action is required:

- **PIN entry** — when a command opens a PIN/pinentry/TTY prompt, ask the user
  to enter it there. Never ask the user to send a PIN in chat.
- **BOOT button** — when a signing command is waiting for user presence, ask the
  user to press the card's BOOT button, then continue.
- **Board access** — ask the user to enter ROM download mode, reset the board, or
  plug/unplug the card when flashing or reconnect testing needs it.
- **Destructive confirmation** — ask before deleting a slot, erasing flash, or
  replacing an existing key. These actions are not reversible.

### Hardware test sequence

1. Run `pqcard status`; confirm the card answers the PQC vendor commands.
2. Run `pqcard list`; reuse an existing free slot, or ask before deleting one.
3. Run `pqcard keygen ...` and `pqcard pubkey ...`; ask the user for the Admin PIN
   when prompted.
4. Run `ssh-keygen -lf` on the public key.
5. Start `pqcard-agent`, then run `ssh-add -l` and `ssh-add -L`.
6. Run an actual signing check (`ssh`, `ssh-keygen -Y sign`, or `ssh-add -T`).
   Ask the user for the signing PIN and to press BOOT when required.
7. Run the real target check (for example `ssh -T git@github.com` after adding
   the public key to GitHub).
8. Reset/reconnect the card and repeat listing/signing to confirm persistence.

Report exact outputs and status words (`0x6600` button timeout, `0x63Cx` PIN
retries, etc.). Do not describe a hardware test as passed until the command
actually ran and its output was observed.

## Safety notes

- Never read or export private key material.
- Never ask for PINs in chat; let the user type them into the prompt the agent
  launched.
- Do not modify the user's NixOS configuration unless they explicitly ask for
  that change in their current message.
