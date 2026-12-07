# Using PQCARD

This guide covers day-to-day usage once your board is flashed and host tools are installed.

- Need to install the host tools? See [INSTALL.md](INSTALL.md).
- Need to generate signing keys, flash the initial firmware, or run a CCID OTA update? See [ONBOARDING.md](ONBOARDING.md).

## Contents

- [Quick start](#quick-start)
- [Create and manage keys](#create-and-manage-keys)
  - [CLI command reference](#cli-command-reference)
- [Running the agent](#running-the-agent)
  - [Ubuntu / Debian](#ubuntu--debian)
  - [NixOS](#nixos)
  - [Manual run](#manual-run)
  - [PIN, button approval, and errors](#pin-button-approval-and-errors)
  - [Importing through `ssh-add`](#importing-through-ssh-add)
  - [Locking and removing](#locking-and-removing)
- [OpenSSH compatibility](#openssh-compatibility)

---

## Quick start

The card must be flashed and plugged in. Factory PINs are signing PIN `123456` and admin PIN `12345678`; change them before real use (`pqcard pin change` and `pqcard pin change --pin pw1`).

```sh
pqcard status
pqcard list

# Generate a key on the card, or import an existing one.
pqcard keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment laptop
pqcard pubkey --slot 0 > ~/.ssh/id_mldsa44_ed25519.pub

# Start the agent and use standard OpenSSH.
pqcard-agent &
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pqcard/agent.sock"
ssh-add -l
ssh user@host
```

Add `--reader "your reader name"` before the subcommand if more than one PC/SC reader is connected (`pqcard-agent --list-readers` prints available names).

Append the `.pub` line to `authorized_keys` on the server before connecting. For day-to-day use, run the agent as a user service instead of starting it by hand; see [Running the agent](#running-the-agent).

---

## Create and manage keys

Each card has 8 slots. `keygen` creates a key on the card: the private key never leaves it, and there is no backup. `import` copies an existing OpenSSH private key into the card; the source file remains your backup, so handle it carefully and delete it after a successful import.

Generate on-card:

```sh
pqcard keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment laptop
pqcard pubkey --slot 0 > ~/.ssh/id_mldsa44_ed25519.pub
ssh-keygen -lf ~/.ssh/id_mldsa44_ed25519.pub
```

`ssh-keygen -lf` recognizes `ssh-mldsa44-ed25519` with stock OpenSSH 10.6+. For `ssh-mldsa87-p384`, use the patched build described in [OpenSSH compatibility](#openssh-compatibility).

Import an existing `openssh-key-v1` private key:

```sh
pqcard import --slot 1 /tmp/id_mldsa87_p384
pqcard pubkey --slot 1 > ~/.ssh/id_mldsa87_p384.pub
shred -u /tmp/id_mldsa87_p384
```

Replace `1` with any free slot, or omit `--slot` to use the first free one.

`pqcard import` accepts unencrypted `openssh-key-v1` files for `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, and `ecdsa-sha2-nistp521`. For an encrypted key, let `ssh-add` decrypt it and import through the agent (see [Importing through `ssh-add`](#importing-through-ssh-add)). Import compares the public key derived by the card with the key in the file and refuses a mismatch. If the target slot is occupied, the CLI asks before replacing the card key.

`--slot` is optional for `keygen` and `import`; when omitted, the first free slot is used. `pubkey` (also available as `get`) prints a standard base64 `.pub` line.

### CLI command reference

| Command | Purpose |
| --- | --- |
| `pqcard status` | firmware version, slot count, PIN retries, and on-chip eFuse security state (HMAC/FE/CRYPT_CNT/SB/SDM/JTAG) |
| `pqcard list` | occupied slots, algorithms, fingerprints, comments |
| `pqcard keygen [--slot N] --alg <ssh-algorithm> [--comment TEXT]` | generate a key on the card |
| `pqcard import [--slot N] [--yes] <private-key-file>` | import an existing key |
| `pqcard pubkey --slot N` | print the SSH public key |
| `pqcard delete --slot N [--yes]` | erase a single SSH key slot |
| `pqcard reset [--yes]` (or `pqcard delete --all [--yes]`) | PW3-authenticated soft reset: delete all occupied SSH key slots (`0..7`), preserving PINs, retry counters, and the ML-DSA-87 update key (`0x1028`) |
| `pqcard lockdown --keys <bundle> --port <tty> --plan\|--confirm` | inspect or execute Phase 1 eFuse provisioning (`BLOCK_KEY3` `HMAC_UP` + reserved `BLOCK_KEY1/2` FE key, `CRYPT_CNT=0`, `part0` wipe, lockdown flash) |
| `pqcard pin change [--pin pw1\|pw3]` | change the admin (PW3) or signing (PW1) PIN |
| `pqcard env` | print the `SSH_AUTH_SOCK` export line |
| `pqcard agent [--reader NAME] [--pin-timeout SECONDS]` | run the agent in the foreground |
| `pqcard sign --slot N --message FILE --output FILE` | debug/direct file signing |
| `pqcard keys {init,pack,unpack}` | manage per-device Secure Boot & OTA signing key bundles |
| `pqcard export --keys ... --build-dir ... --out ...` | sign and export standard `esptool` artifacts offline |
| `pqcard update-key {status,provision,rotate}` | inspect, provision, or rotate the ML-DSA-87 OTA key |
| `pqcard update --keys ... <pico_openpgp.bin>` | dual-signed CCID A/B firmware update |

Add `--reader "your reader name"` before the command when more than one PC/SC reader is connected.

Factory PINs are signing PIN `123456` and admin PIN `12345678`. Change them before real use with `pqcard pin change` (admin/PW3) and `pqcard pin change --pin pw1` (signing/PW1). The OpenPGP KDF data object must remain disabled for the current host tooling, which is the factory default.

---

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

### Importing through `ssh-add`

`ssh-add <private-key>` imports an existing key into the first free card slot. The agent parses the OpenSSH private-key blob, sends only the ML-DSA seed and classical private material to the card with PW3, and verifies that the public key derived by the card matches the supplied key. This is also the path for encrypted private keys, because `ssh-add` decrypts them first.

A full card reports an error; `pqcard delete --slot N` frees a slot. Keys already present on the card are not re-imported. `ssh-add -c` and `ssh-add -t` constraints are accepted; the per-key button flag already provides confirmation, and a lifetime hides the imported identity from the current agent session after it expires.

### Locking and removing

```sh
ssh-add -x   # lock the agent; signing is refused until unlocked
ssh-add -X   # unlock with the agent passphrase
ssh-add -D   # hide identities in this agent session only
```

`ssh-add -d`/`-D` never erase the card. Use `pqcard delete --slot N` to erase a slot; the CLI asks for confirmation before deleting.

The agent is resilient to a missing card: it still starts, reports no identities, and reconnects/refreshes on the next request when the card returns.

---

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
