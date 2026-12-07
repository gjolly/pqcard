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
        pqc_sign.c pqc_sign.h pqc_update.c pqc_update.h firmware/cbmc/pqc_bounds_harness.c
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

run_firmware_build() {
    if [[ ! -d "$root/esp-idf/.git" ]]; then
        echo "ESP-IDF is not installed; firmware/build.sh will clone it (network required)."
    fi
    build_config soft "" 0
    build_config efuse "0" 0
    build_config lockdown "3" 1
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
