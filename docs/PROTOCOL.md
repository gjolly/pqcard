# PQCARD Card and SSH Agent Protocol Reference

This document specifies the internal design of PQCARD: supported key algorithms, OpenSSH wire formats, on-card key records, flash file layout, vendor CCID APDUs (`0x70`–`0x73`), PIN/presence semantics, and the host SSH agent protocol.

For the CCID A/B firmware update protocol (`INS 0x74`), see [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md). For the hardware threat model and lockdown architecture, see [SECURITY-ARCH.md](SECURITY-ARCH.md).

---

## 1. Architecture

```text
  ssh / ssh-add / ssh-keygen -Y
              |
              | SSH agent protocol (Unix socket, mode 0600)
              v
        pqcard-agent  (host; PC/SC)
              |
              | CCID APDU (OpenPGP AID D27600012401 + vendor INS 0x70–0x74)
              v
     ESP32-S2 firmware (pico-openpgp + pico-keys-sdk + mldsa-native)
       PQC key slots (0x1020–0x1027) & OTA update key (0x1028)
       encrypted key container (part0 flash)
```

The host agent (`pqcard-agent`) is the only component that implements SSH wire formats. The card stores key records, constructs composite message representatives (`m'`), and executes ML-DSA, EdDSA, and ECDSA primitives. Because the card stores the composite label with each key and enforces it during signing, a compromised host cannot request a signature under a different label for an existing key.

---

## 2. Algorithms and Wire Formats

### 2.1 Supported SSH key types

| SSH algorithm | Mode | ML-DSA | Classical | Canonical label | Notes |
| --- | --- | --- | --- | --- | --- |
| `ssh-mldsa44-ed25519` | `1` (composite) | 44 | Ed25519 | `COMPSIG-MLDSA44-Ed25519-SHA512` | Enabled by default in stock OpenSSH 10.6+ |
| `ssh-mldsa87-p384` | `1` (composite) | 87 | ECDSA P-384 | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | Requires explicit `PubkeyAcceptedAlgorithms` and a build with upstream commit `fc6f265302ad` |
| `ecdsa-sha2-nistp521` | `2` (standalone ECDSA) | `0` (none) | ECDSA P-521 | `ecdsa-sha2-nistp521` | Classical-only transition key for stock OpenSSH and GitHub |

Internally, the firmware implements ML-DSA-44/65/87 and Ed25519/Ed448/ECDSA P-256/P-384/P-521. Adding a future OpenSSH composite algorithm using these primitives is a host-side table change rather than a firmware rewrite.

### 2.2 Key descriptors

Each stored key is described by:

- `mode`: `1` = SSH composite (`PQC_MODE_SSH_COMPOSITE`), `2` = standalone ECDSA (`PQC_MODE_SSH_ECDSA`).
- `mldsa_level`: `44`, `65`, or `87` for composite keys; `0` (`PQC_LEVEL_STANDALONE`) for standalone keys.
- `classical`: `1` = Ed25519, `2` = Ed448, `3` = ECDSA P-256, `4` = ECDSA P-384, `5` = ECDSA P-521. Standalone mode accepts only ECDSA P-521.
- `label`: ASCII composite label (up to 64 bytes), or `"ecdsa-sha2-nistp521"` for standalone keys.
- `flags`: bit 0 (`0x01`) = require physical BOOT button approval (enabled by default).
- `comment`: user-facing UTF-8/ASCII comment (up to 128 bytes).

### 2.3 Message representative

For composite signatures (`mode = 1`), the host sends only `SHA-512(data)` (64 bytes), and the card builds:

```text
m' = "CompositeAlgorithmSignatures2025"
   || label
   || 0x00                       # empty composite context per SSH draft
   || SHA-512(data)
```

- ML-DSA signs `m'` using pure FIPS 204 ML-DSA with `ctx = label`.
- Ed25519 / Ed448 sign `m'` directly (pure EdDSA; the algorithm hashes internally).
- ECDSA signs `m'` with the curve's hash: P-256/SHA-256, P-384/SHA-384, P-521/SHA-512.
- The composite context is empty (`0x00`); `label` is passed as the ML-DSA context, not the composite context.

For standalone ECDSA P-521 (`mode = 2`), the host sends `SHA-512(data)` (64 bytes) and the card signs that digest directly with ECDSA P-521 (RFC 5656 semantics, no `m'`, no ML-DSA).

### 2.4 OpenSSH public-key and signature encodings

`ssh-mldsa44-ed25519`:

```text
public    = string("ssh-mldsa44-ed25519")
          || string( mldsa_pk[1312] || ed25519_pk[32] )

signature = string("ssh-mldsa44-ed25519")
          || string( mldsa_sig[2420] || ed25519_sig[64] )
```

`ssh-mldsa87-p384`:

```text
public    = string("ssh-mldsa87-p384")
          || string( mldsa_pk[2592] || string(Q_uncompressed[97]) )

signature = string("ssh-mldsa87-p384")
          || string( mldsa_sig[4627] || mpint(r) || mpint(s) )
```

`ecdsa-sha2-nistp521` (standalone):

```text
public    = string("ecdsa-sha2-nistp521")
          || string("nistp521")
          || string(Q_uncompressed[133])

signature = string("ecdsa-sha2-nistp521")
          || string( mpint(r) || mpint(s) )
```

---

## 3. Card Firmware Design

### 3.1 Key records

Each slot stores two fixed-size blobs in the Pico OpenPGP encrypted key container (`openpgp_key_container_*`):

Private record (`PQC_PRIVATE_RECORD_SIZE = 169` bytes, encrypted at rest under PIN-wrapped DEK + storage root):

```c
struct pqc_private_record {
    uint8_t version;              /* 1 */
    uint8_t mode;                 /* 1 = SSH composite, 2 = standalone ECDSA */
    uint8_t mldsa_level;          /* 44, 65, 87; 0 = standalone */
    uint8_t classical;            /* 1=Ed25519, 2=Ed448, 3=P256, 4=P384, 5=P521 */
    uint8_t flags;                /* bit 0 = require BOOT button */
    uint8_t label_len;            /* <= 64 */
    uint8_t label[64];
    uint8_t mldsa_seed[32];       /* zero in standalone mode */
    uint8_t classical_priv_len;   /* <= 66 */
    uint8_t classical_priv[66];   /* seed or scalar, left-padded */
};
```

Public record (`PQC_PUBLIC_RECORD_SIZE = 2928` bytes, readable without PIN):

```c
struct pqc_public_record {
    uint8_t version;              /* 1 */
    uint8_t mode;                 /* 1 = SSH composite, 2 = standalone ECDSA */
    uint8_t mldsa_level;          /* 0 in standalone mode */
    uint8_t classical;
    uint8_t flags;
    uint8_t label_len;
    uint8_t label[64];
    uint8_t comment_len;          /* <= 128 */
    uint8_t comment[128];
    uint16_t mldsa_pk_len;        /* 0 in standalone mode */
    uint8_t mldsa_pk[2592];
    uint16_t classical_pk_len;
    uint8_t classical_pk[133];    /* raw Ed key or uncompressed EC point */
};
```

`PQC_LIST` and `PQC_KEY` get-public read only the public record; the private record is decrypted only during `PQC_SIGN` after `PW1` verification. On both generate and import, the card derives the public key from the private material and writes both blobs itself so they cannot disagree.

### 3.2 Flash slots and FIDs

All PQC internal EFs live in `part0` (`0x200000`, 1 MB) as `FILE_TYPE_INTERNAL_EF | FILE_DATA_FLASH`, `FILE_EF_TRANSPARENT`, `ACL_NONE`:

| FID | Purpose |
| --- | --- |
| `0x1020`–`0x1027` | 8 SSH key slots (`0`–`7`), handled via `openpgp_key_container_*` |
| `0x1028` | Owner ML-DSA-87 CCID OTA update public key (`PQC_OTA_KEY_FID`; see [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md)) |
| `0x00D9` | Dedicated PQC UIF file (`PQC_UIF_FID`), initialized to `{0x00, 0x20}` for green LED blink on PQC signing |

### 3.3 Vendor APDU contract (`INS 0x70`–`0x74`)

All vendor commands are dispatched inside the OpenPGP application (`AID D27600012401`, `CLA = 0x00`):

| INS | Name | P1 | P2 | Auth | Input | Response |
| --- | --- | --- | --- | --- | --- | --- |
| `0x70` | `PQC_STATUS` | `0x00` | `0x00` | None | empty | 22-byte status + eFuse security state (see below) |
| `0x71` | `PQC_LIST` | `0x00` | `0x00` | None | empty | repeated compact metadata records |
| `0x72` | `PQC_KEY` | `0x01` generate, `0x02` import, `0x03` delete, `0x04` get-public | slot (`0`–`7`) | `PW3` (`0x01`–`0x03`), None (`0x04`) | see below | public key reply / empty |
| `0x73` | `PQC_SIGN` | `0x9E` | slot (`0`–`7`) | `PW1` | `SHA-512(data)` (64 B) | raw component signature(s) |
| `0x74` | `PQC_UPDATE` | `0x01`–`0x08` | subparam | `PW3` (mutating) | see [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md) | see [CCID-OTA-PROTOCOL.md](CCID-OTA-PROTOCOL.md) |
| `0x20` | `VERIFY` | `0x00` | `0x81` (`PW1`) / `0x83` (`PW3`) | — | PIN | standard OpenPGP (`0x9000` / `0x63Cx`) |
| `0x24` | `CHANGE_PIN` | `0x00` | `0x81` / `0x83` | — | old PIN \|\| new PIN | standard OpenPGP |

#### `PQC_STATUS` (`0x70`) response (22 bytes)

Core header (8 bytes):

```text
version(1) || slot_count(1) || pw1_retries(1) || pw3_retries(1)
|| level_count(1 = 3) || levels[3] ({44, 65, 87})
```

Security state extension (14 bytes: 2-byte TLV header + 12-byte payload):

| Offset (from ext start) | Size | Field | Meaning |
| --- | --- | --- | --- |
| `0` | 1 | `sec_version` | `1` (`PQC_STATUS_SECURITY_VERSION`) |
| `1` | 1 | `sec_len` | `12` (`PQC_STATUS_SECURITY_PAYLOAD_LEN`) |
| `2` | 1 | `build_flags` | bit 0: `PQCARD_LOCKDOWN` build; bit 1: `OPENPGP_HMAC_KEY_ID` enabled |
| `3` | 1 | `hmac_block_id` | Configured HMAC key block index (default `3` in lockdown) |
| `4` | 1 | `hmac_purpose` | `esp_efuse_key_purpose` of the HMAC block |
| `5` | 1 | `hmac_prot` | Protection bits of the HMAC block (`rd`, `wr`, `purpose`) |
| `6` | 1 | `fe1_purpose` | `esp_efuse_key_purpose` of `BLOCK_KEY1` |
| `7` | 1 | `fe1_prot` | Protection bits of `BLOCK_KEY1` |
| `8` | 1 | `fe2_purpose` | `esp_efuse_key_purpose` of `BLOCK_KEY2` |
| `9` | 1 | `fe2_prot` | Protection bits of `BLOCK_KEY2` |
| `10` | 1 | `crypt_cnt` | 3-bit `SPI_BOOT_CRYPT_CNT` (`0` = off, `7` = Release FE enabled) |
| `11` | 1 | `sb_digest_mask` | bits 0–2: digest 0–2 present; bits 4–6: digest 0–2 revoked |
| `12` | 1 | `sec_flags` | bit 0: `SECURE_BOOT_EN`; bit 1: `ENABLE_SECURITY_DOWNLOAD`; bit 2: `HARD_DIS_JTAG`; bit 3: `SOFT_DIS_JTAG`; bit 4: `DIS_DOWNLOAD_MODE`; bit 5: firmware reports bit 4 (clear on older firmware) |
| `13` | 1 | `reserved` | `0x00` |

#### `PQC_LIST` (`0x71`) record layout

```text
slot(1) || mldsa_level(1) || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
```

#### `PQC_KEY` (`0x72`) payloads

Generate (`P1 = 0x01`, requires empty slot):

```text
mldsa_level(1) || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
```

Import (`P1 = 0x02`, composite):

```text
mldsa_level(1) || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
|| mldsa_seed(32)
|| classical_priv_len(1) || classical_priv
```

Import (`P1 = 0x02`, standalone ECDSA P-521, `mldsa_level = 0`, no ML-DSA seed):

```text
0x00 || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
|| classical_priv_len(1) || classical_priv
```

Import carries only private material and fits within a short APDU; the card derives the public key and returns it in the get-public format so the host can reject any mismatch.

Get-public (`P1 = 0x04`, also returned by generate and import):

```text
mldsa_pk_len(2 BE) || mldsa_pk
|| classical_pk_len(2 BE) || classical_pk
```

There is no export operation on `PQC_KEY`.

#### `PQC_SIGN` (`0x73`) behavior

Input is exactly 64 bytes (`SHA-512(data)`). The card:

1. Requires `PW1` (`has_pw1`).
2. Loads and decrypts the private record for the slot.
3. If `flags & 0x01`, waits for a physical BOOT button press via `EV_PRESS_BUTTON_WITH_TIMEOUT(...)` (default 30 s). Timeout returns `0x6600`.
4. Signs:
   - **Composite**: builds `m'`, signs with ML-DSA (`ctx = label`) and the classical algorithm over `m'`, returns `mldsa_sig || classical_sig`.
   - **Standalone P-521**: signs the 64-byte digest directly, returns `r[66] || s[66]` (132 bytes).
   - ECDSA signatures are fixed-width `r || s` (not DER); the host converts them to SSH `mpint`. Ed25519/Ed448 return raw signatures.
5. Increments the signature counter (failing the command if the counter update fails), blinks the green LED, and zeroizes secret material in RAM via `mbedtls_platform_zeroize`.

The CCID buffer is `USB_BUFFER_SIZE = 5120` bytes, accommodating the largest reply (`PQC_MAX_SIGNATURE_SIZE = 4627 + 133 = 4760` bytes) via standard `0x61xx` `GET RESPONSE` chaining.

### 3.4 Firmware source layout

- `pqc_sign.c` / `pqc_sign.h`: SSH key slots, APDU handlers `0x70`–`0x73`, and CBMC-verified bounds helpers.
- `pqc_update.c` / `pqc_update.h`: CCID A/B OTA handler `0x74` and startup self-test.
- `firmware/prepare.sh` & `firmware/build.sh`: stages sources into pinned `pico-openpgp/` (ESP-IDF 5.5 + `pico-keys-sdk` + `mldsa-native` for levels 44/65/87), applies patches, and enforces Secure Boot v2 size budgets and `CONFIG_SPIRAM` refusal.
- `firmware/bootloader_components/pqcard_sb_guard/`: wraps bootloader eFuse auto-burn hooks so firmware never burns eFuses autonomously.
- `firmware/sdkconfig.lockdown`: overlay enabling RSA-3072 Secure Boot v2 and Release XTS-AES-256 Flash Encryption while keeping build outputs unsigned/unencrypted (BYOK).

---

## 4. Host Agent Protocol (`pqcard-agent`)

### 4.1 Transport and lifecycle

- Implemented in `host/src/pqcard/` (`pyscard` + PC/SC).
- Listens on a Unix domain socket (default `$XDG_RUNTIME_DIR/pqcard/agent.sock`, mode `0600`).
- Resilient to card unplug/replug: starts without a card, reports no identities when detached, and reconnects/refreshes on the next request.
- Uses `pinentry` when available, falling back to `systemd-ask-password`, then a controlling-terminal prompt. PINs are cached in memory only (default 300 s) and cleared on lock, exit, or card reset.

### 4.2 Supported SSH agent messages

- `SSH2_AGENTC_REQUEST_IDENTITIES` (11): returns cached public blobs from `PQC_LIST` + `PQC_KEY` get-public.
- `SSH2_AGENTC_SIGN_REQUEST` (13): looks up `key_blob -> slot`, verifies `PW1`, sends `SHA-512(data)` via `PQC_SIGN`, notifies before BOOT button wait, encodes the SSH signature blob.
- `SSH_AGENTC_ADD_IDENTITY` (17) & `SSH_AGENTC_ADD_ID_CONSTRAINED` (25): parses `openssh-key-v1` material, normalizes ECDSA `d` to curve width, sends `PQC_KEY` import with `PW3` to the first free slot, verifies the card-derived public key matches, and refreshes the cache. Accepts `lifetime` (`1`) and `confirm` (`2`) constraints; rejects extension constraints (`255`). Never overwrites an occupied slot.
- `SSH_AGENTC_REMOVE_IDENTITY` (18) & `SSH_AGENTC_REMOVE_ALL_IDENTITIES` (19): hides keys in the **current agent session only**; never erases the card. Card erasure is exclusively `pqcard delete` / `pqcard reset` (`PW3` + confirmation).
- `SSH_AGENTC_LOCK` (22) & `SSH_AGENTC_UNLOCK` (23): locks/unlocks signing with a session passphrase.
- `SSH_AGENTC_EXTENSION` (27): returns failure for unsupported extensions.

For day-to-day CLI and agent usage, see [USAGE.md](USAGE.md).
