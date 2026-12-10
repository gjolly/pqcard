# Installing PQCARD Host Tools and Prerequisites

This guide covers installing everything needed on your host machine to flash, sign, update, and use a PQCARD device:

- `pqcard` and `pqcard-agent` (management CLI and OpenSSH agent)
- PC/SC smart-card daemon (`pcscd` + `libccid`)
- `esptool`, `espefuse`, and `espsecure` (initial flashing, hardware lockdown, and RSA-3072 Secure Boot v2 signing)
- `openssl` 3.5+ (FIPS 204 `ML-DSA-87` key generation and CCID OTA manifest signing)
- `age` (encrypted key-bundle backup and restore)
- `pinentry` (PIN prompts for `PW1` / `PW3`)

## Contents

- [Ubuntu / Debian](#ubuntu--debian)
- [NixOS](#nixos)
- [Verify your installation](#verify-your-installation)
- [Next steps](#next-steps)

---

## Ubuntu / Debian

### 1. Install system packages and enable PC/SC

```sh
sudo apt update
sudo apt install -y \
  pcscd libccid libpcsclite1 libpcsclite-dev \
  python3 python3-venv python3-dev pipx \
  swig pkg-config build-essential git curl unzip \
  age pinentry-gnome3
sudo systemctl enable --now pcscd
```

On a headless machine, replace `pinentry-gnome3` with `pinentry-curses`.

### 2. Grant serial port access for initial flashing

Initial flashing over USB ROM download mode uses `/dev/ttyACM*`. Add your user to the `dialout` group and log out and back in for the change to take effect:

```sh
sudo usermod -aG dialout "$USER"
```

### 3. Install `pqcard`, `pqcard-agent`, and `esptool` with `pipx`

```sh
pipx ensurepath
pipx install "git+https://github.com/gjolly/pqcard.git@main#subdirectory=host"
pipx install esptool
```

`esptool` also installs `espefuse` and `espsecure`. You can replace `@main` with a specific release tag (for example `@v0.1.0`). Open a new terminal, or update `PATH` in your current shell:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

### 4. Register PQCARD with libccid if needed

Older libccid packages may be missing the entry for PQCARD's USB ID
`2e8a:10ff`. Preview the registration as your normal user. You can do this
before plugging in or flashing your card.

```sh
pqcard setup-ccid --diff
```

If the preview shows changes, apply them with administrator privileges. The
absolute path lets `sudo` find the `pipx` installation of `pqcard`.

```sh
sudo "$(command -v pqcard)" setup-ccid
```

The command saves a copy of the original `/etc/libccid_Info.plist` as
`/etc/libccid_Info.plist.bak.<suffix>` before atomically replacing the file
with the validated update. Keep the backup at the path printed by the command.

After a successful update, reload the driver configuration.

```sh
sudo systemctl restart pcscd
```

With a flashed card connected, run `pqcard status` to verify that PC/SC can find it.

### 5. Check OpenSSL 3.5+ (for ML-DSA-87)

`pqcard keys` and `pqcard update` require OpenSSL 3.5 or newer with FIPS 204 `ML-DSA-87` support. Check your installed version:

```sh
openssl version
openssl list -signature-algorithms | grep -i mldsa87
```

Ubuntu 24.04 LTS and Debian 12 ship OpenSSL 3.0, which does **not** include `ML-DSA-87`. If the check above returns no match, use one of:

- Ubuntu 25.10+ / Debian 13 (`trixie`) or newer,
- The pinned Nix development shell (`nix develop github:gjolly/pqcard`), which provides OpenSSL 3.5+, `esptool`, `age`, and `pinentry-gnome3` automatically, or
- A local build of OpenSSL 3.5+ ahead of `/usr/bin` on `PATH`.

> **Note on OpenSSH:** Stock OpenSSH 10.6+ is required for `ssh-mldsa44-ed25519` (and a patched build for `ssh-mldsa87-p384`). Older distro OpenSSH clients still work with the transitional `ecdsa-sha2-nistp521` key. See [USAGE.md — OpenSSH compatibility](USAGE.md#openssh-compatibility).

---

## NixOS

NixOS is fully supported and is also the firmware development environment.

### 1. Enable PC/SC and serial port access

Add the following to your `configuration.nix` and rebuild:

```nix
services.pcscd.enable = true;
users.users.<your-user>.extraGroups = [ "dialout" ];
```

```sh
sudo nixos-rebuild switch
```

Log out and back in if you just added `dialout`.

### 2. Install `pqcard` and `pqcard-agent` from the flake

```sh
nix profile install github:gjolly/pqcard
# or, from a local checkout:
nix profile install .#default
```

For running `pqcard-agent` as a systemd user service on NixOS, see [USAGE.md — Running the agent](USAGE.md#running-the-agent).

### 3. Install signing and flashing tools

Option A — **use the repo's pinned dev shell** (recommended; pins `esptool`, `espsecure`, `openssl` 3.5+, `age`, and `pinentry-gnome3` together):

```sh
nix develop github:gjolly/pqcard
# or, inside a local checkout:
nix develop
```

Option B — **install globally** in `configuration.nix`:

```nix
environment.systemPackages = with pkgs; [
  age
  esptool
  openssl
  pinentry-gnome3
];
```

Or into your user profile:

```sh
nix profile install nixpkgs#esptool nixpkgs#age nixpkgs#openssl nixpkgs#pinentry-gnome3
```

---

## Verify your installation

Run the following checks on either Ubuntu/Debian or NixOS:

```sh
pqcard --version
pqcard-agent --list-readers
esptool version
espefuse --help
espsecure version
age --version
openssl version
openssl list -signature-algorithms | grep -i mldsa87
```

`pqcard-agent --list-readers` only lists connected smart-card readers; it is normal to see no reader until the board is flashed with PQCARD firmware and plugged in.

---

## Next steps

Once the host tools are installed, follow [ONBOARDING.md](ONBOARDING.md) to install the standard lockdown firmware and provision your device. For a reversible setup without hardware lockdown, follow [Development and Evaluation](DEVELOPMENT.md).
