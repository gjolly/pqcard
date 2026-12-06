#!/usr/bin/env bash
# Build the factory image with a project-local ESP-IDF install.
set -eo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
idf="$root/esp-idf"
idf_tag=v5.5
build_dir="${BUILD_DIR:-$root/pico-openpgp/build}"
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
idf.py -B "$build_dir" -DIDF_TARGET=esp32s2 \
    -DOPENPGP_HMAC_KEY_ID="${OPENPGP_HMAC_KEY_ID:-}" build
