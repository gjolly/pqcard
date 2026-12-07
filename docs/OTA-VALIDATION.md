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

## 4. Physical Hardware Validation Results (LOLIN S2 Mini, #42)

- **Issue**: [#42](https://github.com/gjolly/pqcard/issues/42)
- **Date**: 2026-12-07
- **Hardware**: LOLIN S2 Mini (`ESP32-S2FNR2` rev `v1.0`, 4 MB embedded flash, MAC `80:65:99:4f:3d:88`, USB `iSerial=883D4F9965800000`)
- **eFuses burned**: `0` (zero eFuses touched)
- **Test images**: `0.4.0`, `0.4.1`, `0.4.2-crash` (`PQCARD_TEST_CRASH_ON_BOOT=1`); signed `0.4.0` / `0.4.1` app size `589,824 B` (bootloader `27,616 / 61,440 B`, app `586,560 / 1,048,576 B` with 4 KB signature headroom)

| Section | Test Case | Observed Result | Status |
| --- | --- | --- | --- |
| 1 | Key bundle `init`/`pack`/`unpack` (`age`), `pqcard export`, initial `esptool` A/B flash (`0.4.0`), `part0` preservation | `age` pack/unpack byte-for-byte match; `esptool` flashed `0x1000`/`0x10000`/`0x18000`/`0x20000` cleanly; `pqcard status` answered (`version=1 slots=8 pw1_retries=3 pw3_retries=3`); `update-key status` reported `slot=0 boot=confirmed session=idle version=0.4.0 security_version=1 update_key=unprovisioned`; all 3 pre-existing `part0` keys (slots 0–2) matched byte-for-byte | **PASS** |
| 2 | Disposable SSH key (`slot 3`, `hw-ota-test`) + ML-DSA-87 update key provisioning + USB unplug/replug persistence | Provisioned `ssh-mldsa44-ed25519` (`SHA256:E21gfyak9j8U9pImo9UpohHB4AMwp+oRL2lFZe5Gu0s`) in slot 3 and ML-DSA-87 key (`sha256=167f1926...`); survived physical USB unplug/replug with identical fingerprint | **PASS** |
| 3a | Wrong ML-DSA-87 key (`keys-wrong`) | Rejected at `BEGIN`: `manifest authorization rejected by card (Card returned 6982)`, exit code `2`; `slot=0 boot=confirmed session=idle version=0.4.0` untouched | **PASS** |
| 3b | Wrong Admin PIN (PW3) | Rejected immediately: `Card returned 63C2`, `pw3_retries=2`; `slot=1 boot=confirmed session=idle version=0.4.1` untouched | **PASS** |
| 3c | Corrupt/tampered image (`corrupt-v2.bin`, `--no-rsa-sign`) | Rejected at `END`: `image verification rejected by card at END (Card returned 6A80)`, exit code `3`; `pw3_retries=3` restored, `slot=1 boot=confirmed session=idle version=0.4.1` untouched | **PASS** |
| 4 | Dual-signed CCID update (`0.4.0` → `0.4.1`) + key persistence + BOOT-approved SSH sign | `Updated slot 0 -> 1 (0.4.0 -> 0.4.1, boot=confirmed, 589824 bytes in 12.2s)` (~48.3 KB/s over USB CCID); all 4 `part0` keys (slots 0–3) matched byte-for-byte; `pqcard-agent` + `ssh-keygen -Y sign` (PW1 + physical BOOT button) verified with `ssh-keygen -Y verify` | **PASS** |
| 5 | Real USB power-loss mid-write (~2–3 s after PW3) + replug + SSH sign | Transfer aborted cleanly on physical unplug (`0x80100011`); after replug `update-key status` reported `slot=1 boot=confirmed session=idle version=0.4.1`; `ssh-keygen -Y sign` + `verify` succeeded | **PASS** |
| 6 | Automatic OTA rollback (`0.4.2-crash`, no confirm) | Board booted `0.4.2-crash`, restarted without confirming, automatically rolled back to `slot=1` (`0.4.1`), and `pqcard update` exited with code `5` (`update rolled back: card rebooted into previous slot 1 (version='0.4.1', expected '0.4.2-crash')`); `update-key status` confirmed `slot=1 boot=confirmed session=idle version=0.4.1` | **PASS** |
| 7 | ML-DSA-87 update key rotation (`keys-hw-test` → `keys-hw-v2`) + old-key rejection + `slot 1 -> 0` update | Rotated to `sha256=fed22708...`; old key rejected (`Card returned 6982`, exit code `2`); new key succeeded: `Updated slot 1 -> 0 (0.4.1 -> 0.4.0, boot=confirmed, 589824 bytes in 12.0s)` (~49.2 KB/s); all 4 `part0` keys (slots 0–3) matched byte-for-byte | **PASS** |

### Real-Hardware Findings Fixed During Validation

1. **Linux `xhci_hcd` enumeration delay during crash-reboot rollback**: On real hardware, when `0.4.2-crash` initialized TinyUSB and restarted ~100 ms later without confirming, Linux `xhci_hcd` hit two 15 s `device descriptor read/64, error -110` timeouts (~32 s total) before re-enumerating the rolled-back `0.4.1` image. The initial default `--reconnect-timeout` of `30.0 s` timed out 1 s early (exit code `6`). Bumping the default `--reconnect-timeout` to `60.0 s` in `host/src/pqcard/bringup.py` and `host/src/pqcard/update.py` fixed rollback detection on real Linux USB hosts (exit code `5` observed cleanly on rerun).
2. **`nix develop` `PYTHONPATH` isolation in `firmware/build.sh`**: Unsetting `PYTHONPATH` before activating ESP-IDF prevents nixpkgs Python 3.14 `esptool`/`click`/`cryptography` packages in `nix develop` from shadowing ESP-IDF's Python 3.12 virtualenv.
