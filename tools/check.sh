#!/usr/bin/env bash
# Canonical local check entry point. Run through `nix run .#check` so Ruff,
# mypy, clang-format, clang-tidy, CBMC, pytest, and the ESP-IDF toolchain are
# pinned by flake.lock.
set -euo pipefail

if [[ -n "${PQCARD_ROOT:-}" ]]; then
    root=$PQCARD_ROOT
elif git rev-parse --show-toplevel >/dev/null 2>&1; then
    root=$(git rev-parse --show-toplevel)
else
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
fi
cd "$root"

usage() {
    cat <<'EOF'
Usage: nix run .#check -- [TARGET ...]

Targets:
  all       host + firmware (default)
  host      Python lint/type/tests, C formatting, CBMC
  python    Ruff check/format, mypy, type-ignore policy, pytest
  lint      Ruff check/format and mypy only
  test      pytest only
  firmware  clean software/eFuse/lockdown builds + GCC strict, -fanalyzer, clang-tidy
  firmware-build
            clean software/eFuse/lockdown builds only (used by CodeQL)
  cbmc      CBMC APDU arithmetic proof
  format    clang-format check for checked-in C and headers
  update-baseline
            rebuild the firmware and regenerate the static-analysis baseline
  codeql    run local CodeQL security-extended (requires `codeql` on PATH)
EOF
}

run_host() {
    run_python
    run_format
    run_cbmc
}

run_python() {
    echo "==> Python: Ruff"
    ruff check host/src host/tests
    ruff format --check host/src host/tests

    echo "==> Python: mypy (Python 3.10, strict)"
    mypy --config-file host/pyproject.toml host/src host/tests

    echo "==> Python: type-ignore policy"
    python3 tools/check_type_ignores.py host/src host/tests host/typings

    echo "==> Python: unit and integration tests"
    PYTHONPATH=host/src python3 -m pytest -q host/tests tools/test_package_firmware.py
}

run_format() {
    echo "==> C: clang-format"
    clang-format --dry-run --Werror \
        pqc_sign.c pqc_sign.h pqc_update.c pqc_update.h \
        firmware/cbmc/pqc_bounds_harness.c \
        firmware/bootloader_components/pqcard_sb_guard/pqcard_sb_guard.c
}

run_cbmc() {
    echo "==> C: CBMC APDU bounds"
    bash tools/cbmc.sh
}

run_lint() {
    echo "==> Python: Ruff"
    ruff check host/src host/tests
    ruff format --check host/src host/tests

    echo "==> Python: mypy (Python 3.10, strict)"
    mypy --config-file host/pyproject.toml host/src host/tests

    echo "==> Python: type-ignore policy"
    python3 tools/check_type_ignores.py host/src host/tests host/typings
}

build_config() {
    local label=$1
    local key_id=$2
    local lockdown=${3:-0}
    local build_dir="$root/pico-openpgp/build-check-$label"
    use_host_glibc_for_espidf
    if [[ "${PQCARD_KEEP_BUILD:-0}" == "1" && -f "$build_dir/compile_commands.json" ]]; then
        echo "==> Firmware ($label): reusing $build_dir"
        return
    fi
    rm -rf "$build_dir"
    echo "==> Firmware ($label): clean build in $build_dir"
    PQCARD_FORCE_STAGE=1 \
    BUILD_DIR="$build_dir" \
    OPENPGP_HMAC_KEY_ID="$key_id" \
    PQCARD_LOCKDOWN="$lockdown" \
        bash firmware/build.sh
}

# ESP-IDF ships prebuilt glibc binaries (toolchain, openocd, gdb, clang-tidy).
# The Nix shell exports Nix libraries for the host tools, but they are built
# against a newer glibc than a non-NixOS host provides, so the host loader
# rejects them. Keep those binaries on the host libraries there; on NixOS the
# Nix glibc is the host glibc and nix-ld expects the Nix path.
use_host_glibc_for_espidf() {
    if [[ ! -e /etc/NIXOS ]]; then
        unset LD_LIBRARY_PATH
    fi
}

find_clang_tidy() {
    use_host_glibc_for_espidf
    local matches=()
    while IFS= read -r -d '' path; do
        matches+=("$path")
    done < <(find "$root/.idf-tools/tools/esp-clang" -path '*/bin/clang-tidy' -print0 2>/dev/null | sort -z)
    if [[ ${#matches[@]} -eq 0 ]]; then
        echo "==> Installing Espressif clang-tidy (pinned by ESP-IDF tools.json)" >&2
        IDF_TOOLS_PATH="$root/.idf-tools" \
            python3 "$root/esp-idf/tools/idf_tools.py" install esp-clang >&2
        while IFS= read -r -d '' path; do
            matches+=("$path")
        done < <(find "$root/.idf-tools/tools/esp-clang" -path '*/bin/clang-tidy' -print0 2>/dev/null | sort -z)
    fi
    if [[ ${#matches[@]} -eq 0 ]]; then
        echo "clang-tidy from Espressif's toolchain could not be installed" >&2
        return 1
    fi
    printf '%s\n' "${matches[-1]}"
}

verify_secure_boot_signing() {
    local soft_cfg="$root/pico-openpgp/build-check-soft/sdkconfig"
    local efuse_cfg="$root/pico-openpgp/build-check-efuse/sdkconfig"
    local lock_dir="$root/pico-openpgp/build-check-lockdown"
    local lock_cfg="$lock_dir/sdkconfig"

    echo "==> Firmware: Secure Boot v2 + Release Flash Encryption sdkconfig & signing check"
    if grep -q '^CONFIG_SECURE_BOOT=y$' "$soft_cfg"; then
        echo "ERROR: soft build must not enable CONFIG_SECURE_BOOT" >&2
        return 1
    fi
    if grep -q '^CONFIG_SECURE_BOOT=y$' "$efuse_cfg"; then
        echo "ERROR: efuse build must not enable CONFIG_SECURE_BOOT" >&2
        return 1
    fi
    if grep -q '^CONFIG_SECURE_FLASH_ENC_ENABLED=y$' "$soft_cfg"; then
        echo "ERROR: soft build must not enable CONFIG_SECURE_FLASH_ENC_ENABLED" >&2
        return 1
    fi
    if grep -q '^CONFIG_SECURE_FLASH_ENC_ENABLED=y$' "$efuse_cfg"; then
        echo "ERROR: efuse build must not enable CONFIG_SECURE_FLASH_ENC_ENABLED" >&2
        return 1
    fi
    grep -q '^CONFIG_SECURE_BOOT=y$' "$lock_cfg"
    grep -q '^CONFIG_SECURE_BOOT_V2_ENABLED=y$' "$lock_cfg"
    grep -q '^# CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES is not set$' "$lock_cfg"
    grep -q '^CONFIG_SECURE_FLASH_ENC_ENABLED=y$' "$lock_cfg"
    grep -q '^CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y$' "$lock_cfg"
    grep -q '^CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y$' "$lock_cfg"
    if grep -q '^CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC=y$' "$lock_cfg"; then
        echo "ERROR: lockdown build must not enable CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC" >&2
        return 1
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "${tmp_dir:-}"' RETURN
    local key_pem="$tmp_dir/ephemeral-sb-rsa3072.pem"
    local bl_signed="$tmp_dir/bootloader-signed.bin"
    local app_signed="$tmp_dir/pico_openpgp-signed.bin"

    espsecure generate-signing-key --version 2 --scheme rsa3072 "$key_pem"
    espsecure sign-data --version 2 --keyfile "$key_pem" --output "$bl_signed" \
        "$lock_dir/bootloader/bootloader.bin"
    espsecure verify-signature --version 2 --keyfile "$key_pem" "$bl_signed"
    espsecure sign-data --version 2 --keyfile "$key_pem" --output "$app_signed" \
        "$lock_dir/pico_openpgp.bin"
    espsecure verify-signature --version 2 --keyfile "$key_pem" "$app_signed"

    local bl_size app_size
    bl_size=$(stat -c '%s' "$bl_signed")
    app_size=$(stat -c '%s' "$app_signed")
    if (( bl_size > 0x10000 - 0x1000 )); then
        echo "ERROR: signed bootloader ($bl_size B) exceeds 61440 B budget" >&2
        return 1
    fi
    if (( app_size > 0x100000 )); then
        echo "ERROR: signed app ($app_size B) exceeds 1048576 B OTA slot" >&2
        return 1
    fi
    printf 'Secure Boot v2 CI sign/verify OK: bootloader-signed=%d/61440 B, app-signed=%d/1048576 B\n' \
        "$bl_size" "$app_size"
}

run_firmware_build() {
    if [[ ! -d "$root/esp-idf/.git" ]]; then
        echo "ESP-IDF is not installed; firmware/build.sh will clone it (network required)."
    fi
    build_config soft "" 0
    build_config efuse "0" 0
    build_config lockdown "3" 1
    verify_secure_boot_signing
}

run_firmware() {
    run_firmware_build

    local clang_tidy
    clang_tidy=$(find_clang_tidy)
    echo "==> C: GCC strict, GCC -fanalyzer, clang-tidy"
    python3 tools/static_analysis.py \
        --build "software=$root/pico-openpgp/build-check-soft" \
        --build "efuse=$root/pico-openpgp/build-check-efuse" \
        --build "lockdown=$root/pico-openpgp/build-check-lockdown" \
        --clang-tidy "$clang_tidy"
}

run_update_baseline() {
    build_config soft "" 0
    build_config efuse "0" 0
    build_config lockdown "3" 1
    local clang_tidy
    clang_tidy=$(find_clang_tidy)
    python3 tools/static_analysis.py \
        --build "software=$root/pico-openpgp/build-check-soft" \
        --build "efuse=$root/pico-openpgp/build-check-efuse" \
        --build "lockdown=$root/pico-openpgp/build-check-lockdown" \
        --clang-tidy "$clang_tidy" \
        --update-baseline
}

run_codeql() {
    echo "==> CodeQL security-extended (local)"
    python3 tools/codeql_check.py
}

if [[ $# -eq 0 ]]; then
    set -- all
fi

for target in "$@"; do
    case "$target" in
        all) run_host; run_firmware ;;
        host) run_host ;;
        python) run_python ;;
        lint) run_lint ;;
        test) PYTHONPATH=host/src python3 -m pytest -q host/tests tools/test_package_firmware.py ;;
        firmware) run_firmware ;;
        firmware-build) run_firmware_build ;;
        cbmc) run_cbmc ;;
        format) run_format ;;
        update-baseline) run_update_baseline ;;
        codeql) run_codeql ;;
        -h|--help) usage ;;
        *) echo "unknown target: $target" >&2; usage >&2; exit 2 ;;
    esac
done
