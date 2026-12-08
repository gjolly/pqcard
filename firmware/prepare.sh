#!/usr/bin/env bash
# Prepare a dedicated checkout. This script never runs esptool.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source_tree="$root/pico-openpgp"
revision=9b232765dc32859ff5ba59856aa13562be18e51c
# Newer than the submodule revision recorded by the pico-openpgp commit. It
# includes the upstream CCID bulk-IN fix required by TinyUSB >= 0.21 (44f657c)
# plus the large-response chaining fix that the composite signatures need.
sdk_revision=bbac2486695b297e314e0e9376ccc1f5729fa225

if [[ ! -d "$source_tree/.git" ]]; then
    git clone https://github.com/polhenarejos/pico-openpgp.git "$source_tree"
    git -C "$source_tree" checkout --detach "$revision"
fi
if [[ $(git -C "$source_tree" rev-parse HEAD) != "$revision" ]]; then
    echo "Expected Pico OpenPGP revision $revision in $source_tree" >&2
    exit 1
fi

if [[ ! -e "$source_tree/pico-keys-sdk/.git" ]]; then
    git -C "$source_tree" submodule update --init pico-keys-sdk
fi
if [[ $(git -C "$source_tree/pico-keys-sdk" rev-parse HEAD) != "$sdk_revision" ]]; then
    git -C "$source_tree/pico-keys-sdk" fetch origin
    git -C "$source_tree/pico-keys-sdk" checkout --detach "$sdk_revision"
fi
if [[ $(git -C "$source_tree/pico-keys-sdk" rev-parse HEAD) != "$sdk_revision" ]]; then
    echo "Expected Pico Keys SDK revision $sdk_revision" >&2
    exit 1
fi

apply_patch() {
    local checkout=$1 patch=$2
    if ! git -C "$checkout" apply --reverse --check "$patch"; then
        git -C "$checkout" apply "$patch"
    fi
}
apply_patch "$source_tree/pico-keys-sdk" "$root/firmware/sdk.patch"
apply_patch "$source_tree/pico-keys-sdk" "$root/firmware/sdk-efuse.patch"
apply_patch "$source_tree" "$root/firmware/pico-openpgp.patch"
for file in pqc_sign.c pqc_sign.h pqc_update.c pqc_update.h composite_sign.c composite_sign.h; do
    [[ -e "$root/$file" ]] || continue
    dest="$source_tree/src/openpgp/$file"
    if [[ -e "$dest" ]] && ! cmp -s "$root/$file" "$dest"; then
        if [[ "${PQCARD_FORCE_STAGE:-0}" != "1" ]]; then
            echo "Staged source differs from $root/$file at $dest" >&2
            echo "Set PQCARD_FORCE_STAGE=1 to refresh the staged copy." >&2
            exit 1
        fi
    fi
    cp "$root/$file" "$dest"
done
mkdir -p "$source_tree/bootloader_components/pqcard_sb_guard"
for file in CMakeLists.txt pqcard_sb_guard.c; do
    src="$root/firmware/bootloader_components/pqcard_sb_guard/$file"
    dest="$source_tree/bootloader_components/pqcard_sb_guard/$file"
    if [[ -e "$dest" ]] && ! cmp -s "$src" "$dest"; then
        if [[ "${PQCARD_FORCE_STAGE:-0}" != "1" ]]; then
            echo "Staged source differs from $src at $dest" >&2
            echo "Set PQCARD_FORCE_STAGE=1 to refresh the staged copy." >&2
            exit 1
        fi
    fi
    cp "$src" "$dest"
done
printf 'Prepared %s at %s\n' "$source_tree" "$revision"
