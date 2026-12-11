# Building PQCARD Firmware and Running Checks

Most users do not need to build from source — flash a prebuilt release image instead (see [ONBOARDING.md](ONBOARDING.md)). Firmware compilation is supported on **NixOS** (or Linux hosts with Nix flakes). The build pins ESP-IDF 5.5 and the Pico OpenPGP tree, so the first build requires network access and several GB of disk space.

## Contents

- [Supported build environments](#supported-build-environments)
- [Build the firmware](#build-the-firmware)
  - [Soft firmware](#soft-firmware)
  - [Lockdown firmware](#lockdown-firmware)
  - [Build options](#build-options)
- [Inspect eFuses, back up flash, and flash a local build](#inspect-efuses-back-up-flash-and-flash-a-local-build)
- [Local checks, QEMU CI, and CodeQL](#local-checks-qemu-ci-and-codeql)

---

## Supported build environments

- **NixOS**: fully supported via `flake.nix` (`nix develop` / `nix run .#check`).
- **Ubuntu / Debian**: there is no supported native Ubuntu/Debian firmware build path. Flash a release image via [ONBOARDING.md](ONBOARDING.md) instead.

---

## Build the firmware

Run these commands from the repository root. Each firmware flavor gets its own build directory because ESP-IDF saves its configuration there.

### Soft firmware

Use the soft build for development or evaluation on an unprovisioned board. It uses software-backed key storage and leaves USB ROM flashing available.

```sh
nix develop --command env \
  PQCARD_LOCKDOWN=0 OPENPGP_HMAC_KEY_ID= PQCARD_FORCE_STAGE=1 \
  BUILD_DIR="$PWD/pico-openpgp/build-soft" \
  bash firmware/build.sh
```

### Lockdown firmware

Use the lockdown build for initial hardware provisioning or signed CCID updates on a provisioned card. It uses HMAC key block 3, Secure Boot v2, and release flash encryption. The build produces unsigned artifacts for signing with your per-device key bundle. See the onboarding steps for [initial provisioning](ONBOARDING.md#3-install-the-firmware-and-permanently-lock-down-the-device) and [signed CCID updates](ONBOARDING.md#5-updating-firmware-over-usb-ccid-ab-ota).

```sh
nix develop --command env \
  PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3 PQCARD_FORCE_STAGE=1 \
  BUILD_DIR="$PWD/pico-openpgp/build-lockdown" \
  bash firmware/build.sh
```

`firmware/build.sh` stages `pqc_sign.{c,h}` and `pqc_update.{c,h}` into `pico-openpgp/`, activates the project-local ESP-IDF 5.5 toolchain, compiles the A/B OTA firmware for `esp32s2`, and enforces the Secure Boot v2 size budgets (reserving 4 KB signature headroom on both bootloader and app).

Both build directories contain the following files.

- `bootloader/bootloader.bin`
- `partition_table/partition-table.bin`
- `ota_data_initial.bin`
- `pico_openpgp.bin`
- `flash_args`
- `sdkconfig`

For a signed OTA update, pass the matching flavor's `pico_openpgp.bin` to `pqcard update`. To embed a version in either local build, add `PQCARD_APP_VERSION=0.2.0` to the `env` arguments.

### Build options

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `OPENPGP_HMAC_KEY_ID` | *(unset)* | Unset uses zero eFuse key slots (software storage fallback). Set to a burned `HMAC_UP` eFuse block index (e.g. `0`) for hardware-backed storage root; use the same index on future builds for that board. |
| `PQCARD_LOCKDOWN` | `0` | Set to `1` to build the lockdown flavor. Defaults to `OPENPGP_HMAC_KEY_ID=3`, applies `firmware/sdkconfig.lockdown` (RSA-3072 Secure Boot v2 + Release XTS-AES-256 Flash Encryption, encrypted `part0`, unsigned/unencrypted BYOK outputs), and disables bootloader eFuse auto-burn (`pqcard_sb_guard`) so initial provisioning remains host-controlled via `pqcard lockdown`. |
| `PQCARD_SIGNING_KEY` | *(unset)* | Optional path to an owner RSA-3072 Secure Boot v2 private key PEM. When set, `firmware/build.sh` signs and verifies `bootloader/bootloader-signed.bin` and `pico_openpgp-signed.bin` alongside the unsigned binaries (never burning eFuses). |
| `BUILD_DIR` | `pico-openpgp/build` | Custom build directory (relative paths are resolved against the caller's working directory). |
| `PQCARD_APP_VERSION` | *(IDF default)* | Override `esp_app_desc_t.version` (e.g. `0.4.0`). |
| `PQCARD_FORCE_STAGE` | `0` | Set to `1` to force re-staging `pico-openpgp/` from the pinned upstream commit and re-applying patches. |
| `PQCARD_TEST_CRASH_ON_BOOT` | *(unset)* | Set to `1` to build a test image that restarts without confirming OTA (for rollback validation only). |

---

## Inspect eFuses, back up flash, and flash a local build

Before flashing a board for the first time, you can inspect its read-only eFuse summary (with the board in USB ROM download mode):

```sh
espefuse --chip esp32s2 --port /dev/ttyACM0 summary
```

If you want to preserve the board's current flash contents, back up the full 4 MB flash first (**the backup may contain private keys — store it securely**):

```sh
esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no_reset --after no_reset read-flash 0 ALL ~/s2-mini-backup.bin
```

To sign and flash the soft build with your per-device key bundle, use `pqcard export`. Replace `<SERIAL>` with your board's MAC in the archive filename.

```sh
pqcard export --keys 'pqcard-keys-<SERIAL>.tar.age' --build-dir pico-openpgp/build-soft --out out-signed
(cd out-signed && esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args)
```

Or flash the unsigned local build directly during development:

```sh
(cd pico-openpgp/build-soft && esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args)
```

Tap **RST** after flashing to boot into normal USB CCID mode. For subsequent development updates over CCID, use the local app image with the same firmware flavor as the installed image. See [Development and Evaluation](DEVELOPMENT.md#try-card-features-and-firmware-updates). For production provisioning, use a lockdown build and follow [ONBOARDING.md](ONBOARDING.md).

---

## Local checks, QEMU CI, and CodeQL

Run the complete no-hardware check suite before handing off a change:

```sh
nix run .#check
```

This runs Ruff (`check` and `format --check`), mypy (strict, Python 3.10 target), type-ignore policy, Python unit and stock-OpenSSH socket integration tests, `clang-format`, the CBMC APDU-arithmetic proof, clean software-storage and eFuse-backed ESP-IDF builds, strict GCC warnings, GCC `-fanalyzer`, and Espressif `clang-tidy`. It exits nonzero on any failure or new static-analysis finding.

Targeted reruns:

```sh
nix run .#check -- host       # Python + C formatting + CBMC
nix run .#check -- python     # Ruff, mypy, type-ignore policy, pytest
nix run .#check -- lint       # Ruff and mypy only
nix run .#check -- test       # pytest only
nix run .#check -- firmware   # clean firmware builds and C analyzers
nix run .#check -- cbmc       # CBMC APDU bounds proof
nix run .#check -- format     # clang-format check
```

If you prefer an interactive shell, use `nix develop` and run `./tools/check.sh [TARGET ...]`.

### Headless ESP32-S2 QEMU integration tests

Run the full emulated ESP32-S2 + Linux KVM USB/IP CCID & OTA test matrix:

```sh
nix run .#qemu-ci           # full suite (boot, rom-usb, normal, flash, ota, efuse, fe)
nix run .#qemu-ci -- ota    # CCID A/B OTA + power-loss + rollback matrix only
nix run .#qemu-ci -- fe     # hardware lockdown (FE + SBv2) + OTA + ciphertext matrix only
```

See [QEMU-CI.md](QEMU-CI.md) for details.

### Static-analysis baseline & CodeQL

Existing upstream findings are tracked in `firmware/static-analysis-baseline.json`. Regenerate the baseline only for genuinely pre-existing upstream findings with `nix run .#check -- update-baseline`. Python suppressions must use `# type: ignore[error-code]  # reason`; blanket ignores are rejected. See [STATIC-ANALYSIS.md](STATIC-ANALYSIS.md).

Run CodeQL security-extended locally:

```sh
nix develop .#codeql --command python3 tools/codeql_check.py
```

`.github/workflows/checks.yml` and `.github/workflows/codeql.yml` run the `host`, `firmware`, `qemu-esp32s2`, and CodeQL suites on pull requests and pushes to `main`.

### Automated firmware releases

Pushing a `v*` tag (for example `v0.4.0`) triggers `.github/workflows/release.yml`, which first runs all CI checks (`.github/workflows/checks.yml` and `.github/workflows/codeql.yml`) and only proceeds if every check passes. Once CI passes, it builds both unsigned BYOK ESP32-S2 A/B OTA flavors with `PQCARD_APP_VERSION=${tag#v}`:

- **soft** (`OPENPGP_HMAC_KEY_ID` unset) -> `pqcard-firmware-<tag>.zip`
- **lockdown** (`PQCARD_LOCKDOWN=1`, `OPENPGP_HMAC_KEY_ID=3`, Secure Boot v2 + Release XTS-AES-256 Flash Encryption) -> `pqcard-firmware-lockdown-<tag>.zip`

It packages both archives and `SHA256SUMS` via `tools/package_firmware.py`, smoke-tests the onboarding flow (`sha256sum`, `unzip`, `pqcard export`, `espsecure verify-signature --version 2`, and `esptool merge-bin @flash_args`), and creates or updates the GitHub Release. You can also trigger `.github/workflows/release.yml` manually via `workflow_dispatch` for a build-and-smoke-test dry run without publishing a release, or package a local build directly:

```sh
nix develop --command python3 tools/package_firmware.py \
  --tag v0.4.0 \
  --flavor lockdown \
  --build-dir pico-openpgp/build-lockdown \
  --out-dir dist
```
