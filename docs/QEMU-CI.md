# PQCARD Headless QEMU ESP32-S2 CI

This repository runs headless integration tests against a pinned ESP32-S2 QEMU
emulator revision with a one-way dependency: `pqcard` pins and consumes QEMU,
while QEMU contains no `pqcard`-specific code or tests.

## 1. Pinned QEMU revision

The exact ESP32-S2 QEMU commit is pinned in [nix/qemu-pin.json](../nix/qemu-pin.json).

To update the pin after verifying a new QEMU commit:

1. Update `rev` in `nix/qemu-pin.json` to the full 40-character commit SHA.
2. Push that commit to `gjolly/qemu` (`esp-develop`) before expecting remote CI
   runners to fetch it.
3. For local testing against an unpushed commit, pass `QEMU_SRC=/path/to/qemu`
   (the runner still asserts `git -C "$QEMU_SRC" rev-parse HEAD == rev`).

## 2. Running the QEMU CI entry point

Prerequisites on Linux x86_64:
- Nix with flakes enabled
- `/dev/kvm` access for the disposable Linux USB/IP test VM (`vhci-hcd`,
  `cdc-acm`, `pcscd`, `libccid`, `esptool`, `pqcard`, `openssh` — all provided
  by `flake.nix`, with no host system configuration changes)

From any clean `pqcard` checkout:

```sh
# Fetch/build the pinned QEMU revision, build PQCARD firmware, and run verified flows:
nix run .#qemu-ci

# Or against a local checkout of the exact pinned QEMU commit (before pushing):
QEMU_SRC=/path/to/qemu nix run .#qemu-ci

# Individual targets:
nix run .#qemu-ci -- boot      # PQCARD UART0 boot + QMP BOOT-button/download-mode checks
nix run .#qemu-ci -- rom-usb   # Linux KVM USB/IP ROM 303a:0002 enumeration, esptool, reconnect
nix run .#qemu-ci -- normal    # Full CCID 2e8a:10ff + pqcard-agent + BOOT signing + 0x6600
nix run .#qemu-ci -- flash     # ROM USB esptool write-flash + return to CCID + key persistence
nix run .#qemu-ci -- ota       # Full 8-step CCID A/B dual-signature OTA + power-loss + rollback matrix
nix run .#qemu-ci -- efuse     # Unified lockdown, status, persistence & soft-reset matrix
nix run .#qemu-ci -- fe        # Unified FE + SBv2 lockdown (virgin & Phase-1-locked), ciphertext, export --encrypt & OTA matrix
nix run .#qemu-ci -- sb        # Alias for 'fe'
```

Build outputs and per-run logs are written under `build-qemu-ci/` (git-ignored).

## 3. PQCARD host/firmware contract exercised by QEMU CI

- **Normal-mode USB identity**: `2e8a:10ff` (TinyUSB on ESP32-S2 internal FS
  DWC2 OTG at `0x60080000`), Interface 0 CCID (`0x0B`, EP1 OUT/IN Bulk 64 B,
  EP2 IN Interrupt 64 B), Interface 1 WebCCID (`0xFF`, EP3 OUT/IN Bulk 64 B).
- **PC/SC transport**: `pcscd` + `libccid`, discovered by
  `pqcard-agent --list-readers` and selected by exact `--reader` name; selects
  OpenPGP AID `D27600012401` with short APDU + `0x61xx` `GET RESPONSE` chaining.
- **BOOT button**: active-low `GPIO_NUM_0` (`0` = pressed, `1` = released),
  controlled in QEMU via QMP `qom-set /machine boot-button true|false` and
  `system_reset`. Runtime signing approval requires press+release before timeout;
  timeout returns `0x6600`.
- **ROM download mode & flashing**: holding BOOT across reset selects
  `boot:0x0 (DOWNLOAD(USB/UART0/1/SPI))`, enumerating `303a:0002` (`/dev/ttyACM*`)
  for `esptool --chip esp32s2 --port /dev/ttyACM0 --before no-reset --after no-reset write_flash @flash_args`.

## 4. Current verification status

| Flow | Test / Command | Status |
|---|---|---|
| PQCARD firmware boot (ROM -> IDF v5.5 bootloader -> QIO flash -> `pico_openpgp` -> TinyUSB `2e8a:10ff` init) | `nix run .#qemu-ci -- boot` | **PASS** |
| Host-controlled BOOT press/release & reset into ROM download mode (`boot:0x0`) and back to `boot:0x8` | `nix run .#qemu-ci -- boot` | **PASS** |
| Linux KVM USB/IP enumeration of ROM `303a:0002` (`/dev/ttyACM0`), `esptool` stub upload + `chip-id`, disconnect/reconnect | `nix run .#qemu-ci -- rom-usb` | **PASS** |
| Unmodified `pqcard-agent --list-readers`, CCID APDU exchange, `ssh-mldsa44-ed25519` keygen, BOOT-approved signing + verify, and `0x6600` timeout | `nix run .#qemu-ci -- normal` | **PASS** |
| ROM USB `esptool write-flash @flash_args`, return to CCID `2e8a:10ff`, slot-0 key persistence, and post-flash BOOT-approved signing | `nix run .#qemu-ci -- flash` | **PASS** |
| CCID A/B dual-signature OTA matrix: key provisioning, wrong ML-DSA rejection before slot erase, altered/corrupt image rejection, mid-write power loss, `0.4.0 -> 0.4.1` slot switch (589 KB in 13.9 s), and crash-on-boot rollback | `nix run .#qemu-ci -- ota` | **PASS** |
| Unified HMAC + FE + SBv2 lockdown & soft-reset matrix: unprovisioned lockdown boot rejection without auto-burning eFuses, `pqcard lockdown --plan/--confirm`, `pqcard status` (`crypt_cnt=7(enabled)`, `secure_boot=enabled`), `keygen`/`import`/`pin change`/BOOT-approved sign/reboot persistence on encrypted `part0`, and PW3 `pqcard reset` preserving PINs & ML-DSA-87 update key | `nix run .#qemu-ci -- efuse` | **PASS** |
| Unified Flash Encryption + Secure Boot v2 E2E matrix: virgin board & already-Phase-1-locked board -> single `pqcard lockdown --confirm`, raw flash ciphertext inspection (`bootloader`, `partition-table`, `ota_0`, `ota_1`, `part0`), `pqcard export --encrypt` QEMU boot verification, unsigned/wrong-RSA (`0x6A80`) & wrong-ML-DSA (`0x6982`) CCID OTA rejection, hardware-encrypted dual-signed `0.6.0 -> 0.6.1` A/B switch, crash rollback (`0.6.2-crash -> 0.6.1`), SSH signing persistence, and SBv2 bootloader + ROM rejection of pre-encrypted wrong-RSA-key images | `nix run .#qemu-ci -- fe` | **PASS** |
