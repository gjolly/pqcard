#!/usr/bin/env bash
# Build the A/B OTA firmware image with a project-local ESP-IDF install.
set -eo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
idf="$root/esp-idf"
idf_tag=v5.5
build_dir="${BUILD_DIR:-$root/pico-openpgp/build}"
if [[ "$build_dir" != /* ]]; then
    build_dir="$PWD/$build_dir"
fi
signing_key="${PQCARD_SIGNING_KEY:-}"
if [[ -n "$signing_key" && "$signing_key" != /* ]]; then
    signing_key="$PWD/$signing_key"
fi
if [[ -n "$signing_key" && ! -f "$signing_key" ]]; then
    echo "ERROR: PQCARD_SIGNING_KEY file not found: $signing_key" >&2
    exit 1
fi
export IDF_TOOLS_PATH="$root/.idf-tools"
export PQCARD_FORCE_STAGE="${PQCARD_FORCE_STAGE:-0}"

# ESP-IDF ships prebuilt glibc binaries (toolchain, openocd, gdb). The Nix shell
# exports Nix libraries for the host tools, but they are built against a newer
# glibc than a non-NixOS host provides, so the host loader rejects them. Keep
# those binaries on the host libraries there; on NixOS the Nix glibc is the
# host glibc and nix-ld expects the Nix path.
if [[ ! -e /etc/NIXOS ]]; then
    unset LD_LIBRARY_PATH
fi
# Isolate ESP-IDF's Python 3.12 virtualenv from host/Nix PYTHONPATH (e.g.
# Python 3.14 esptool/click/cryptography packages exported by `nix develop`).
unset PYTHONPATH

bash "$root/firmware/prepare.sh"
if [[ ! -d "$idf/.git" ]]; then
    git clone --branch "$idf_tag" --recursive https://github.com/espressif/esp-idf.git "$idf"
fi
if [[ $(git -C "$idf" rev-parse HEAD) != "$(git -C "$idf" rev-parse "refs/tags/$idf_tag^{commit}")" ]]; then
    echo "Expected ESP-IDF $idf_tag at $idf" >&2
    exit 1
fi

cd "$idf"
if ! python3 tools/idf_tools.py check >/dev/null 2>&1 ||
   ! python3 tools/idf_tools.py check-python-dependencies >/dev/null 2>&1; then
    ./install.sh esp32s2
fi
source "$idf/export.sh"

cd "$root/pico-openpgp"
extra_cmake_args=()
lockdown="${PQCARD_LOCKDOWN:-0}"
hmac_key_id="${OPENPGP_HMAC_KEY_ID:-}"
if [[ "$lockdown" == "1" ]]; then
    if [[ -z "$hmac_key_id" ]]; then
        hmac_key_id=3
    fi
    extra_cmake_args+=(
        -DPQCARD_LOCKDOWN=1
        "-DSDKCONFIG_DEFAULTS=pico-keys-sdk/config/esp32/sdkconfig.defaults;$root/firmware/sdkconfig.lockdown"
    )
elif [[ "$lockdown" != "0" ]]; then
    echo "ERROR: PQCARD_LOCKDOWN must be 0 or 1 (got '$lockdown')" >&2
    exit 1
fi
if [[ -n "${PQCARD_TEST_CRASH_ON_BOOT:-}" ]]; then
    extra_cmake_args+=(-DPQCARD_TEST_CRASH_ON_BOOT="${PQCARD_TEST_CRASH_ON_BOOT}")
fi
if [[ -n "${PQCARD_APP_VERSION:-}" ]]; then
    extra_cmake_args+=(-DPROJECT_VER="${PQCARD_APP_VERSION}")
fi
idf.py -B "$build_dir" -DSDKCONFIG="$build_dir/sdkconfig" -DIDF_TARGET=esp32s2 \
    -DOPENPGP_HMAC_KEY_ID="$hmac_key_id" "${extra_cmake_args[@]}" build

# Build-time size checks (ADR-001): reserve 4096 bytes for the RSA-3072
# Secure Boot v2 signature block on both bootloader and app images.
bootloader_bin="$build_dir/bootloader/bootloader.bin"
app_bin="$build_dir/pico_openpgp.bin"
sig_block_bytes=4096
max_bootloader_bytes=$((0x10000 - 0x1000))
max_app_slot_bytes=$((0x100000))

bootloader_size=$(stat -c '%s' "$bootloader_bin")
app_size=$(stat -c '%s' "$app_bin")

if (( bootloader_size + sig_block_bytes > max_bootloader_bytes )); then
    echo "ERROR: bootloader.bin ($bootloader_size B) + $sig_block_bytes B signature exceeds $max_bootloader_bytes B budget before partition table at 0x10000" >&2
    exit 1
fi
if (( app_size + sig_block_bytes > max_app_slot_bytes )); then
    echo "ERROR: pico_openpgp.bin ($app_size B) + $sig_block_bytes B signature exceeds $max_app_slot_bytes B OTA slot size" >&2
    exit 1
fi
printf 'Size check OK: bootloader=%d/%d B (with 4 KB sig headroom), app=%d/%d B (with 4 KB sig headroom)\n' \
    "$((bootloader_size + sig_block_bytes))" "$max_bootloader_bytes" \
    "$((app_size + sig_block_bytes))" "$max_app_slot_bytes"

if [[ -n "$signing_key" ]]; then
    bootloader_signed="$build_dir/bootloader/bootloader-signed.bin"
    app_signed="$build_dir/pico_openpgp-signed.bin"
    espsecure.py sign_data --version 2 --keyfile "$signing_key" --output "$bootloader_signed" "$bootloader_bin"
    espsecure.py verify_signature --version 2 --keyfile "$signing_key" "$bootloader_signed"
    espsecure.py sign_data --version 2 --keyfile "$signing_key" --output "$app_signed" "$app_bin"
    espsecure.py verify_signature --version 2 --keyfile "$signing_key" "$app_signed"
    bootloader_signed_size=$(stat -c '%s' "$bootloader_signed")
    app_signed_size=$(stat -c '%s' "$app_signed")
    if (( bootloader_signed_size > max_bootloader_bytes )); then
        echo "ERROR: bootloader-signed.bin ($bootloader_signed_size B) exceeds $max_bootloader_bytes B budget" >&2
        exit 1
    fi
    if (( app_signed_size > max_app_slot_bytes )); then
        echo "ERROR: pico_openpgp-signed.bin ($app_signed_size B) exceeds $max_app_slot_bytes B OTA slot size" >&2
        exit 1
    fi
    printf 'Signed size check OK: bootloader-signed=%d/%d B, app-signed=%d/%d B\n' \
        "$bootloader_signed_size" "$max_bootloader_bytes" \
        "$app_signed_size" "$max_app_slot_bytes"
fi
