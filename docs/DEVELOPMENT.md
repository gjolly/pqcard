# PQCARD Development and Evaluation

Use the `soft` firmware to try PQCARD or develop on an ESP32-S2 without permanently provisioning the board. Flashing this firmware burns zero eFuses, so USB ROM download mode remains available for reflashing. It uses software-backed key storage and runs without the hardware HMAC storage root, Secure Boot v2, or hardware flash encryption.

For the standard deployment, follow [ONBOARDING.md](ONBOARDING.md). Hardware lockdown erases the card's existing PINs, SSH keys, and provisioned update key, so plan to re-enroll any keys you use during evaluation.

## Prepare the board and host

1. Set up a LOLIN S2 Mini (ESP32-S2) with a USB-C data cable and install the [host tools](INSTALL.md).
2. [Generate and back up a per-device key bundle](ONBOARDING.md#1-generate-and-back-up-your-key-bundle) for signing the release image and testing firmware updates.

## Download and sign the soft firmware

Download `pqcard-firmware-<VERSION>.zip` and `SHA256SUMS` from [GitHub Releases](https://github.com/gjolly/pqcard/releases).

```sh
VERSION=vX.Y.Z   # replace with the release tag you want to test
BASE_URL="https://github.com/gjolly/pqcard/releases/download/${VERSION}"

curl -fsSLO "${BASE_URL}/pqcard-firmware-${VERSION}.zip"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

Once the soft archive reports `OK`, extract it. Use `pqcard export` to sign and verify the bootloader and application with the device's RSA-3072 key and prepare the `esptool` files.

```sh
unzip -d pqcard-fw "pqcard-firmware-${VERSION}.zip"
pqcard export \
  --keys pqcard-keys-<BOARD-SERIAL>.tar.age \
  --build-dir pqcard-fw \
  --out out-signed
```

The exported `flash_args` writes the bootloader, partition table, initial OTA data, and first application slot. Existing keys in `part0` survive an A/B layout upgrade.

## Flash over USB ROM download mode

1. Put the LOLIN S2 Mini into **USB ROM download mode**:
   - Hold the **BOOT** button (`GPIO0`),
   - Press and release **RST**,
   - Release **BOOT**.
2. Confirm the ROM bootloader serial port appeared (usually `/dev/ttyACM0`):
   ```sh
   ls -la /dev/ttyACM*
   ```
3. Flash the signed A/B image:
   ```sh
   (cd out-signed && esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args)
   ```
4. Press **RST** on the board to leave ROM download mode and boot into normal USB CCID mode.
5. Verify the card responds and reports the expected firmware version and A/B OTA state:
   ```sh
   pqcard status
   pqcard update-key status
   ```
   Expected output:
   ```text
   version=1 slots=8 pw1_retries=3 pw3_retries=3
   levels=44,65,87
   slot=0 boot=confirmed session=idle version=0.4.0 security_version=1
   update_key=unprovisioned
   ```
   If you are upgrading an existing card, confirm your keys survived with `pqcard list`.

---

## Try card features and firmware updates

- [Set PINs, provision the ML-DSA-87 update key, and create SSH keys](ONBOARDING.md#4-set-pins-provision-the-update-key-and-create-ssh-keys) using the same key bundle.
- To test USB CCID A/B OTA, download and verify the target version of the **soft** archive as above. [Sign and upload over CCID](ONBOARDING.md#52-sign-and-upload-over-ccid) using the `pico_openpgp.bin` from that verified soft archive, then confirm the new version and key persistence with `pqcard update-key status` and `pqcard list`.
- [BUILD.md](BUILD.md) covers local builds, direct flashing, and development checks. [USAGE.md](USAGE.md) covers SSH and the host agent.
