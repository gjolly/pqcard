# CCID A/B OTA Validation Matrix

- **Issue**: [#16 (OTA-08)](https://github.com/gjolly/pqcard/issues/16)
- **Design**: [ADR-001: CCID A/B Firmware Update Protocol](ADR-001-CCID-OTA.md)
- **Date**: 2026-12-07

## 1. Automated Emulated Hardware Validation (ESP32-S2 QEMU + Linux KVM USB/IP)

Executed via:

```sh
nix run .#qemu-ci -- ota
```

This builds three real ESP32-S2 firmware variants (`0.4.0`, `0.4.1`, and `0.4.2-crash` with `PQCARD_TEST_CRASH_ON_BOOT=1`), signs them with owner RSA-3072 + ML-DSA-87 keys (`espsecure` + OpenSSL 3.6), boots `0.4.0` on a mutable 4 MB flash image in pinned ESP32-S2 QEMU, attaches its TinyUSB CCID interface (`2e8a:10ff`) over USB/IP into a disposable Linux KVM VM running `pcscd` + `libccid`, and runs [tools/qemu/test_pqcard_ota.py](../tools/qemu/test_pqcard_ota.py) with no UART flashing.

| # | Test Case | Expected Behavior | Observed Result | Status |
| --- | --- | --- | --- | --- |
| 1 | Initial OTA status (`ota_0`, empty `otadata`, no `factory`) | `slot=0`, `boot=confirmed`, `ver='0.4.0'`, `key_provisioned=False` | `slot=0 boot=confirmed ver='0.4.0' key=False` | **PASS** |
| 2 | PW3-gated ML-DSA-87 update key provisioning (`SET_KEY` + `GET_KEY`) | Stores 2592 B key in `part0` (`0x1028`), persists across reboot | Provisioned & persisted (`scan fid 1028, len 2594`) | **PASS** |
| 3 | Valid owner-RSA-signed app with wrong ML-DSA-87 manifest signature | Rejected at `BEGIN` with `0x6982` **before** erasing `ota_1` | `CardStatus 0x6982` at `BEGIN`, slot untouched | **PASS** |
| 4 | Altered image bytes under valid owner ML-DSA-87 manifest | Rejected at `END` with `0x6A80`, slot unchanged | `CardStatus 0x6A80` at `END`, `slot=0 session=idle` | **PASS** |
| 5 | Corrupt ESP-IDF image under valid owner ML-DSA-87 manifest | Rejected by `esp_ota_end()` at `END` with `0x6A80`, slot unchanged | `CardStatus 0x6A80` at `END`, `slot=0 session=idle` | **PASS** |
| 6 | Hard power loss mid-`DATA` (after 8 KB written) | Device boots back into `slot=0`, `ver='0.4.0'`, `session=idle` | Clean recovery to `slot=0`, `ver='0.4.0'` | **PASS** |
| 7 | Valid dual-signed update (`0.4.0` -> `0.4.1`) over USB CCID | Switches `slot 0 -> 1`, self-test confirms, reports `0.4.1` | `slot=1 boot=confirmed ver='0.4.1'`, **589,824 B in 13.87 s** | **PASS** |
| 8 | Validly signed crashing image (`0.4.2-crash`, no confirm) | Bootloader marks `PENDING_VERIFY` aborted and rolls back to `slot=1` | Rolled back to `slot=1 boot=confirmed ver='0.4.1'` | **PASS** |

## 2. Host Unit, Protocol, and Formal Verification Matrix

Executed via:

```sh
nix run .#check
```

- **Host tests (`host/tests/`)**: 109 passed (`test_transport.py`, `test_keys.py`, `test_update.py`, `test_export.py`, plus existing agent/CLI/encoding/keyfile/integration suites), covering 600 KB chunked transfer within `MAX_CCID_APDU_SIZE=5110`, retries, timeouts, abort-on-error, `age` pack/unpack, device mismatch refusal, 2-step ML-DSA-87 key rotation, wrong-key/altered-image/`esp_ota_end`/rollback exit codes, and `espsecure` RSA-3072 signing/verification.
- **CBMC (`tools/cbmc.sh`)**: `VERIFICATION SUCCESSFUL` on all 8 APDU/OTA bounds helpers (`pqc_ota_image_size_valid`, `pqc_ota_chunk_valid`, `pqc_ota_next_offset`, `pqc_ota_data_apdu_split`, plus the 4 `pqc_sign.h` helpers).
- **Firmware static analysis (`tools/static_analysis.py`)**: Clean across software-storage and eFuse-backed builds under GCC strict warnings, GCC `-fanalyzer`, and Espressif `clang-tidy`.
- **Size budgets**: Bootloader `27,536 / 61,440 B` (with 4 KB signature headroom), app `586,832 / 1,048,576 B` (with 4 KB signature headroom, 44% free).

## 3. Repeatable Physical Rehearsal Procedure (S2 Mini)

Before enabling Secure Boot (`SB-05` / [#27](https://github.com/gjolly/pqcard/issues/27)) or evaluating ROM download lockdown (`SB-07` / [#29](https://github.com/gjolly/pqcard/issues/29)), repeat on a physical rehearsal S2 Mini:

1. Generate a per-device key bundle and back it up:
   ```sh
   pqcard keys init --serial <SERIAL> --out keys-rehearsal
   pqcard keys pack --out pqcard-keys-<SERIAL>.tar.age keys-rehearsal
   ```
2. Flash the A/B layout image (`0.4.0`) over USB ROM download (before `SECURE_BOOT_EN`) using `pqcard export --keys keys-rehearsal --build-dir <build> --out out/` and `esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args`.
3. Provision the owner ML-DSA-87 update key over CCID:
   ```sh
   pqcard update-key provision --keys keys-rehearsal
   pqcard update-key status
   ```
4. Verify rejection cases (wrong ML-DSA key, altered image) leave `slot=0` active.
5. Perform a real dual-signed CCID update to `0.4.1`:
   ```sh
   pqcard update --keys keys-rehearsal pico_openpgp_0.4.1.bin
   ```
   Confirm `slot 0 -> 1`, `boot=confirmed`, and `version=0.4.1` with no UART connected.
6. Flash `0.4.2-crash` (`PQCARD_TEST_CRASH_ON_BOOT=1`) via `pqcard update` and confirm `pqcard update` exits with code `5` (`RollbackDetectedError`) while the card stays bootable on `slot=1` (`0.4.1`).
7. Unplug USB mid-transfer during a `pqcard update`, replug, and confirm `pqcard update-key status` reports `slot=1`, `boot=confirmed`, `session=idle`.
8. Repeat steps 4–6 after enabling Secure Boot v2 in [#27](https://github.com/gjolly/pqcard/issues/27) and before/after evaluating ROM download lockdown in [#29](https://github.com/gjolly/pqcard/issues/29) (including verifying that an ML-DSA-authorized image with an invalid RSA signature is rejected by `esp_ota_end()` before activation).
