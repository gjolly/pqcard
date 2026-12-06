#!/usr/bin/env bash
# Build hook for `codeql database create --command`. CodeQL's C/C++ extractor
# traces these real ESP-IDF builds; no source is preprocessed or stubbed.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

for config in soft efuse; do
    if [[ "$config" == "efuse" ]]; then
        key_id=0
    else
        key_id=
    fi
    build_dir="$root/pico-openpgp/build-codeql-$config"
    if [[ "${PQCARD_KEEP_BUILD:-0}" != "1" ]]; then
        rm -rf "$build_dir"
    fi
    PQCARD_FORCE_STAGE=1 \
    BUILD_DIR="$build_dir" \
    OPENPGP_HMAC_KEY_ID="$key_id" \
        bash firmware/build.sh
done
