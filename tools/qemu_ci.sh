#!/usr/bin/env bash
# Canonical PQCARD QEMU ESP32-S2 integration CI entry point.
# Run via: nix run .#qemu-ci -- [TARGET]
#
# Targets:
#   default   Build/verify pinned QEMU + PQCARD 4MB flash, run all verified tests
#             (boot, rom-usb, normal CCID + signing, ROM USB flash + persistence,
#             CCID A/B dual-signature OTA + power-loss + rollback matrix, and
#             Phase 1 HMAC eFuse lockdown + status + soft-reset matrix)
#   boot      Run PQCARD UART0 boot & BOOT-button acceptance only
#   rom-usb   Run Linux KVM USB/IP ROM enumeration, esptool transfer & reconnect
#   normal    Run full normal-mode CCID + pqcard-agent + BOOT approval + 0x6600
#   flash     Run ROM USB esptool write-flash + return to CCID + key persistence
#   ota       Run full 8-step CCID A/B dual-signature OTA + power-loss + rollback matrix
#   efuse     Run unified lockdown, status, persistence & soft-reset matrix
#   fe        Run full unified FE + SBv2 lockdown (virgin & Phase-1-locked), ciphertext, export --encrypt & OTA matrix
#   sb        Alias for 'fe'
#
# Environment overrides:
#   QEMU_SRC        Local git checkout of ESP32-S2 QEMU (verified against nix/qemu-pin.json)
#   QEMU_BUILD_DIR  Prebuilt QEMU build directory containing qemu-system-xtensa and pc-bios/
#   PQCARD_FLASH    Pre-merged 4MB PQCARD flash image (skips firmware build)
set -euo pipefail

if [[ -n "${PQCARD_ROOT:-}" ]]; then
    ROOT="$PQCARD_ROOT"
elif git rev-parse --show-toplevel >/dev/null 2>&1; then
    ROOT="$(git rev-parse --show-toplevel)"
else
    ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
fi
cd "$ROOT"

TARGET="${1:-default}"
PIN_FILE="$ROOT/nix/qemu-pin.json"
WORK="$ROOT/build-qemu-ci"
mkdir -p "$WORK"

PIN_REPO="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["repo"])' "$PIN_FILE")"
PIN_BRANCH="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["branch"])' "$PIN_FILE")"
PIN_REV="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rev"])' "$PIN_FILE")"

echo "==> PQCARD QEMU CI (pinned QEMU rev: $PIN_REV)"

ensure_qemu() {
    if [[ -n "${QEMU_BUILD_DIR:-}" && -x "$QEMU_BUILD_DIR/qemu-system-xtensa" ]]; then
        echo "==> Using prebuilt QEMU_BUILD_DIR=$QEMU_BUILD_DIR"
        QEMU_BUILD="$(cd -- "$QEMU_BUILD_DIR" && pwd)"
        return
    fi

    local src_dir
    if [[ -n "${QEMU_SRC:-}" ]]; then
        src_dir="$(cd -- "$QEMU_SRC" && pwd)"
        local actual_rev
        actual_rev="$(git -C "$src_dir" rev-parse HEAD)"
        if [[ "$actual_rev" != "$PIN_REV" && "${PQCARD_ALLOW_UNPINNED_QEMU:-0}" != "1" ]]; then
            echo "ERROR: QEMU_SRC ($src_dir) is at $actual_rev, expected pinned $PIN_REV" >&2
            echo "       Set PQCARD_ALLOW_UNPINNED_QEMU=1 to override." >&2
            exit 1
        fi
        echo "==> Verified local QEMU_SRC at pinned rev $actual_rev"
    else
        src_dir="$WORK/qemu-src"
        if [[ ! -d "$src_dir/.git" ]]; then
            echo "==> Cloning pinned QEMU from $PIN_REPO ($PIN_BRANCH @ $PIN_REV)"
            git clone --branch "$PIN_BRANCH" "$PIN_REPO" "$src_dir"
        fi
        if [[ "$(git -C "$src_dir" rev-parse HEAD)" != "$PIN_REV" ]]; then
            git -C "$src_dir" fetch origin "$PIN_REV"
            git -C "$src_dir" checkout --detach "$PIN_REV"
        fi
    fi

    QEMU_BUILD="$WORK/qemu-build"
    mkdir -p "$QEMU_BUILD"
    if [[ ! -f "$QEMU_BUILD/build.ninja" ]]; then
        echo "==> Configuring QEMU (xtensa-softmmu) in $QEMU_BUILD"
        (cd "$QEMU_BUILD" && "$src_dir/configure" --target-list=xtensa-softmmu --disable-fdt --disable-werror --disable-docs)
    fi
    echo "==> Building qemu-system-xtensa and esp-qtest"
    ninja -C "$QEMU_BUILD" -j"$(nproc)" qemu-system-xtensa tests/qtest/esp/esp-qtest
}

ensure_pqcard_flash() {
    if [[ -n "${PQCARD_FLASH:-}" && -f "$PQCARD_FLASH" ]]; then
        FLASH_IMG="$(cd -- "$(dirname -- "$PQCARD_FLASH")" && pwd)/$(basename -- "$PQCARD_FLASH")"
        echo "==> Using PQCARD_FLASH=$FLASH_IMG"
        return
    fi

    local fw_build="$WORK/fw-build"
    if [[ ! -f "$fw_build/flash_args" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        echo "==> Building PQCARD firmware via firmware/build.sh into $fw_build"
        BUILD_DIR="$fw_build" bash "$ROOT/firmware/build.sh"
    fi

    FLASH_IMG="$WORK/pqcard-4mb.bin"
    echo "==> Merging 4MB flash image via esptool merge-bin"
    (cd "$fw_build" && esptool --chip esp32s2 merge-bin --fill-flash-size 4MB -o "$FLASH_IMG" @flash_args)
}

ensure_qemu
ensure_pqcard_flash

RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
ulimit -c 0

run_ota_matrix() {
    local v1_build="$WORK/fw-ota-v1"
    local v2_build="$WORK/fw-ota-v2"
    local crash_build="$WORK/fw-ota-crash"
    echo "==> Building OTA v1 (0.4.0), v2 (0.4.1), and crash (0.4.2-crash) images"
    if [[ ! -f "$v1_build/flash_args" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        PQCARD_FORCE_STAGE=1 PQCARD_APP_VERSION="0.4.0" BUILD_DIR="$v1_build" bash "$ROOT/firmware/build.sh"
    fi
    if [[ ! -f "$v2_build/pico_openpgp.bin" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        PQCARD_FORCE_STAGE=1 PQCARD_APP_VERSION="0.4.1" BUILD_DIR="$v2_build" bash "$ROOT/firmware/build.sh"
    fi
    if [[ ! -f "$crash_build/pico_openpgp.bin" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        PQCARD_FORCE_STAGE=1 PQCARD_APP_VERSION="0.4.2-crash" PQCARD_TEST_CRASH_ON_BOOT=1 BUILD_DIR="$crash_build" bash "$ROOT/firmware/build.sh"
    fi
    local ota_v1_flash="$WORK/pqcard-ota-v1-4mb.bin"
    (cd "$v1_build" && esptool --chip esp32s2 merge-bin --fill-flash-size 4MB -o "$ota_v1_flash" @flash_args)
    python3 "$ROOT/tools/qemu/test_pqcard_ota.py" \
        "$WORK/run-ota-$RUN_ID" \
        --flash "$ota_v1_flash" \
        --v1-version "0.4.0" \
        --v2-app "$v2_build/pico_openpgp.bin" \
        --crash-app "$crash_build/pico_openpgp.bin" \
        --qemu-build "$QEMU_BUILD"
}

run_efuse_matrix() {
    local lockdown_build="$WORK/fw-lockdown"
    echo "==> Building PQCARD_LOCKDOWN=1 (OPENPGP_HMAC_KEY_ID=3) firmware"
    if [[ ! -f "$lockdown_build/flash_args" || ! -f "$lockdown_build/bootloader/bootloader-signed.bin" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        local ephem_key="$WORK/efuse-test-sb.pem"
        if [[ ! -f "$ephem_key" ]]; then
            espsecure generate-signing-key --version 2 --scheme rsa3072 "$ephem_key"
        fi
        PQCARD_FORCE_STAGE=1 PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3 \
            PQCARD_SIGNING_KEY="$ephem_key" \
            BUILD_DIR="$lockdown_build" bash "$ROOT/firmware/build.sh"
    fi
    local lockdown_flash="$WORK/pqcard-lockdown-4mb.bin"
    esptool --chip esp32s2 merge-bin --fill-flash-size 4MB -o "$lockdown_flash" \
        --flash-mode dio --flash-freq 80m --flash-size 4MB \
        0x1000 "$lockdown_build/bootloader/bootloader-signed.bin" \
        0x10000 "$lockdown_build/partition_table/partition-table.bin" \
        0x18000 "$lockdown_build/ota_data_initial.bin" \
        0x20000 "$lockdown_build/pico_openpgp-signed.bin"
    python3 "$ROOT/tools/qemu/test_pqcard_efuse.py" \
        "$WORK/run-efuse-$RUN_ID" \
        --soft-flash "$FLASH_IMG" \
        --lockdown-flash "$lockdown_flash" \
        --lockdown-build-dir "$lockdown_build" \
        --qemu-build "$QEMU_BUILD"
}

run_fe_matrix() {
    local fe_v1_build="$WORK/fw-fe-v1"
    local fe_v2_build="$WORK/fw-fe-v2"
    local fe_crash_build="$WORK/fw-fe-crash"
    echo "==> Building unified FE + SBv2 lockdown v1 (0.6.0), v2 (0.6.1), and crash (0.6.2-crash) images"
    if [[ ! -f "$fe_v1_build/flash_args" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        PQCARD_FORCE_STAGE=1 PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3 PQCARD_APP_VERSION="0.6.0" \
            BUILD_DIR="$fe_v1_build" bash "$ROOT/firmware/build.sh"
    fi
    if [[ ! -f "$fe_v2_build/pico_openpgp.bin" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        PQCARD_FORCE_STAGE=1 PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3 PQCARD_APP_VERSION="0.6.1" \
            BUILD_DIR="$fe_v2_build" bash "$ROOT/firmware/build.sh"
    fi
    if [[ ! -f "$fe_crash_build/pico_openpgp.bin" || "${PQCARD_REBUILD_FW:-0}" == "1" ]]; then
        PQCARD_FORCE_STAGE=1 PQCARD_LOCKDOWN=1 OPENPGP_HMAC_KEY_ID=3 PQCARD_APP_VERSION="0.6.2-crash" \
            PQCARD_TEST_CRASH_ON_BOOT=1 BUILD_DIR="$fe_crash_build" bash "$ROOT/firmware/build.sh"
    fi
    python3 "$ROOT/tools/qemu/test_pqcard_fe.py" \
        "$WORK/run-fe-$RUN_ID" \
        --soft-flash "$FLASH_IMG" \
        --v1-build-dir "$fe_v1_build" \
        --v1-version "0.6.0" \
        --v2-app "$fe_v2_build/pico_openpgp.bin" \
        --v2-version "0.6.1" \
        --crash-app "$fe_crash_build/pico_openpgp.bin" \
        --qemu-build "$QEMU_BUILD"
}

case "$TARGET" in
    boot)
        python3 "$ROOT/tools/qemu/test_pqcard_boot.py" \
            "$WORK/run-boot-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        ;;
    rom-usb)
        python3 "$ROOT/tools/qemu/test_usbip_rom.py" \
            "$WORK/run-rom-usb-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        ;;
    normal)
        python3 "$ROOT/tools/qemu/test_pqcard_normal.py" \
            "$WORK/run-normal-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        ;;
    flash)
        python3 "$ROOT/tools/qemu/test_pqcard_flash.py" \
            "$WORK/run-flash-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        ;;
    ota)
        run_ota_matrix
        ;;
    efuse)
        run_efuse_matrix
        ;;
    fe|sb)
        run_fe_matrix
        ;;
    default|all)
        python3 "$ROOT/tools/qemu/test_pqcard_boot.py" \
            "$WORK/run-boot-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        python3 "$ROOT/tools/qemu/test_usbip_rom.py" \
            "$WORK/run-rom-usb-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        python3 "$ROOT/tools/qemu/test_pqcard_normal.py" \
            "$WORK/run-normal-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        python3 "$ROOT/tools/qemu/test_pqcard_flash.py" \
            "$WORK/run-flash-$RUN_ID" \
            --flash "$FLASH_IMG" \
            --qemu-build "$QEMU_BUILD"
        run_ota_matrix
        run_efuse_matrix
        run_fe_matrix
        ;;
    *)
        echo "Unknown target: $TARGET (expected: default, boot, rom-usb, normal, flash, ota, efuse, fe, sb)" >&2
        exit 2
        ;;
esac
