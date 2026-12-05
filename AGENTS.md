# AGENTS.md

Instructions for coding agents working on PQCARD.

## Project context

PQCARD is an ESP32-S2 USB CCID smart card for SSH keys. It supports composite
ML-DSA signatures (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) and a transitional
standalone `ecdsa-sha2-nistp521` key for stock OpenSSH/GitHub compatibility.

The firmware lives in `pqc_sign.c` / `pqc_sign.h` and is copied into
`pico-openpgp/src/openpgp/` by `firmware/prepare.sh`. The host tools are in
`host/src/pqcard/`.

## Build and host tests

Run these yourself unless the task specifically requires hardware:

```sh
# Host tests (no card or pyscard needed)
cd host
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v

# Firmware build
cd ..
nix-shell   # then, inside the shell:
OPENPGP_HMAC_KEY_ID= bash firmware/build.sh
```

If `nix-shell --run ...` is unavailable in the current environment, use the
CMake/Ninja build tree that `firmware/build.sh` already configured, with the
toolchain paths it generated. Do not hardcode Nix store paths in repository
files; they change between environments.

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
3. Run `pqcard keygen ...` and `pqcard get ...`; ask the user for the Admin PIN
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
