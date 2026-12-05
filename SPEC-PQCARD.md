# PQCARD: composite ML-DSA card + SSH agent

Status: draft  
Target hardware: LOLIN S2 Mini (ESP32-S2), CCID over native USB  
Base: this `openpgp/` tree (pico-openpgp + pico-keys-sdk + mldsa-native)  
Related: `../clean/` (original serial ML-DSA-65 demo), `host/src/pqcard/openpgp.py`, `composite_sign.c`

## 1. Summary

Turn the card into a general composite-ML-DSA signer and put a standard
OpenSSH agent in front of it.

The card keeps the existing CCID transport, PIN handling, button approval,
and encrypted key container. It gains a small, slot-based key store for
OpenSSH composite keys and a vendor APDU set for generate/import/list/delete/
sign. The host gains `pqcard-agent`, a Unix-socket SSH agent, and `pqcard`, a
small management CLI.

The user-facing interface is standard OpenSSH:

```sh
ssh-add -l
ssh-add ~/.ssh/id_mldsa87_p384
ssh user@host
ssh-keygen -Y sign -f ~/.ssh/id_mldsa87_p384.pub -n file message.txt
```

No gpg-agent, no OpenPGP key semantics, and no PGP keygrip is required for
these keys. The existing OpenPGP functionality may remain available on the
same card, but it is independent.

## 2. Goals and non-goals

### Goals

- Support every composite ML-DSA algorithm that upstream OpenSSH implements
  now or adopts later, without redesigning the card.
- Generate keys on-card or import existing OpenSSH private keys.
- Keep private keys on the card. No export command.
- Use standard OpenSSH tools for listing, import, SSH auth, and file signing.
- Keep the current PIN, button approval, and encrypted-storage model.
- Make the card key record descriptive enough that a new OpenSSH composite
  label is a host-side/table change, not a firmware rewrite.

### Non-goals (current phase)

- PKCS#11. A later phase may add `libpqcard-pkcs11.so`.
- gpg-agent integration for the composite keys.
- Private-key export or backup from the card.
- Composites without ML-DSA, or algorithms not supported by upstream
  OpenSSH.
- Changing the existing secure-boot / flash-encryption policy.
- Acting as an SSH host key or CA key in phase 1. User auth and `ssh-keygen -Y`
  file signing only.

## 3. Current state and gap

### 3.1 `../clean/`

The original tutorial is a single-key serial demo:

- ML-DSA-65 only, one key in NVS.
- USB CDC text protocol: `PROVISION`, `SIGN <hex>`.
- BOOT-button approval.
- Optional HMAC-encrypted NVS guard.
- ~235 lines of custom code.
- No CCID, no PIN, no smart-card application, no import, no composite
  signing, no SSH agent.

It is useful as a reference for the NVS/HMAC guard and the button flow, but it
is not a base for the card.

### 3.2 This repository

Already present:

- USB CCID smart-card transport.
- OpenPGP card application, PIN verification, UIF/button handling.
- Encrypted key container (`openpgp_key_container_*`).
- On-card key generation for two OpenPGP composite suites:
  - 30: ML-DSA-65 + Ed25519
  - 31: ML-DSA-87 + Ed448
- ML-DSA-65/87 and Ed25519/Ed448 signing.
- Host PC/SC helper (`host/src/pqcard/openpgp.py`) with short APDUs and GET RESPONSE.
- Pinned ESP-IDF 5.5, pico-openpgp, pico-keys-sdk, mldsa-native.

Implemented for this spec:

- ML-DSA-44/65/87 key generation and signing.
- Composite ECDSA P-256/P-384/P-521 signing.
- Standalone ECDSA P-521 keys (`ecdsa-sha2-nistp521`) for transition-period
  compatibility with stock OpenSSH and GitHub. This mode is classical-only.
- OpenSSH composite message construction (`m'`).
- OpenSSH public-key and signature encodings.
- Generic multi-slot key records.
- SSH agent and management CLI.
- Key import through `ssh-add` (`ADD_IDENTITY`/`ADD_ID_CONSTRAINED`) and
  `pqcard import`.

Still missing:

- OpenSSH certificates and broader interop coverage (M4).

### 3.3 OpenSSH upstream

As of upstream `master`, OpenSSH supports exactly two composite ML-DSA key
types, plus their cert variants:

| SSH algorithm | ML-DSA | Classical | Label | Default |
| --- | --- | --- | --- | --- |
| `ssh-mldsa44-ed25519` | 44 | Ed25519 | `COMPSIG-MLDSA44-Ed25519-SHA512` | yes |
| `ssh-mldsa87-p384` | 87 | ECDSA P-384 | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | no, explicit |

The existing firmware suites 30/31 do **not** match either. Suite 30 uses
ML-DSA-65 + Ed25519; suite 31 uses ML-DSA-87 + Ed448. They are OpenPGP
suites and stay on the OpenPGP path.

## 4. Architecture

```text
  ssh / ssh-add / ssh-keygen -Y
              |
              | SSH agent protocol (Unix socket)
              v
        pqcard-agent  (host; PC/SC)
              |
              | CCID APDU
              v
     ESP32-S2 firmware
       OpenPGP app + vendor PQC commands
       key container (flash, encrypted)
```

The agent is the only process that needs to understand SSH. The card only
needs to understand a key record, a message representative, and the component
signature operations. The card enforces the label; the agent cannot ask it to
sign under an arbitrary label for an existing key.

## 5. Algorithms and wire formats

### 5.1 Key descriptors

A key is described by:

- `mode`: SSH composite (1) or standalone ECDSA (2). The OpenPGP suites keep
  their own path.
- `mldsa_level`: 44, 65, or 87 for composite keys; 0 for standalone keys.
- `classical`: Ed25519, Ed448, ECDSA P-256, ECDSA P-384, or ECDSA P-521 for
  composite keys. Standalone mode currently accepts only ECDSA P-521.
- `label`: the ASCII composite label, or `ecdsa-sha2-nistp521` for standalone
  keys.
- `flags`: bit 0 = require button approval (default on).
- `comment`: a user-facing label/comment.

Standalone ECDSA is intentionally limited to `ecdsa-sha2-nistp521`. It is a
transitional classical key type: stock OpenSSH and GitHub accept it today,
while composite ML-DSA SSH support is still rolling out. It is not a
post-quantum algorithm.

The card stores the label with the key. On sign it builds `m'` using that
label, so a future OpenSSH composite algorithm with the same component
algorithms needs no firmware change beyond a host-side mapping.

### 5.2 Message representative

For SSH composite signatures:

```text
m' = "CompositeAlgorithmSignatures2025"
   || label
   || 0x00                       # empty context, per the SSH draft
   || SHA-512(data)
```

- ML-DSA signs `m'` with `ctx = label`.
- Ed25519/Ed448 sign `m'` directly (pure EdDSA; the algorithm hashes internally).
- ECDSA signs `m'` with the curve's hash: P-256/SHA-256, P-384/SHA-384,
  P-521/SHA-512.
- SSH uses an empty composite context. Do not put the label in the `len(ctx)`
  field; the label is the ML-DSA context, not the composite context.

Standalone ECDSA P-521 does not use `m'`. The host sends
`SHA-512(data)` and the card signs that digest directly with ECDSA, matching
RFC 5656 / the standard SSH `ecdsa-sha2-nistp521` signature semantics.

### 5.3 Public keys and signatures

`ssh-mldsa44-ed25519`:

```text
public  = string("ssh-mldsa44-ed25519")
        || string( mldsa_pk[1312] || ed25519_pk[32] )

signature = string("ssh-mldsa44-ed25519")
          || string( mldsa_sig[2420] || ed25519_sig[64] )
```

`ssh-mldsa87-p384`:

```text
public  = string("ssh-mldsa87-p384")
        || string( mldsa_pk[2592] || string(Q_uncompressed[97]) )

signature = string("ssh-mldsa87-p384")
          || string( mldsa_sig[4627] || mpint(r) || mpint(s) )
```

`ecdsa-sha2-nistp521` (standalone, no ML-DSA):

```text
public  = string("ecdsa-sha2-nistp521")
        || string("nistp521")
        || string(Q_uncompressed[133])

signature = string("ecdsa-sha2-nistp521")
          || string( mpint(r) || mpint(s) )
```

The standalone wire format is the standard RFC 5656 ECDSA format. Certificate
variants use the same operations and signature encodings with the `-cert` key
type name.

## 6. Card firmware design

### 6.1 Key record

Store two opaque blobs per key in the existing key container:

Private blob (protected):

```c
struct pqc_private_record {
    uint8_t version;          /* 1 */
    uint8_t mode;             /* 1 = SSH composite, 2 = standalone ECDSA */
    uint8_t mldsa_level;      /* 44, 65, 87; 0 = no ML-DSA */
    uint8_t classical;        /* 1=Ed25519, 2=Ed448, 3=P256, 4=P384, 5=P521 */
    uint8_t flags;            /* bit 0 = require button */
    uint8_t label_len;
    uint8_t label[64];
    uint8_t mldsa_seed[32];   /* unused (zero) in standalone mode */
    uint8_t classical_priv_len;
    uint8_t classical_priv[66]; /* seed or scalar, left-padded */
};
```

Public blob (readable without PIN):

```c
struct pqc_public_record {
    uint8_t version;
    uint8_t mode;             /* 1 = SSH composite, 2 = standalone ECDSA */
    uint8_t mldsa_level;      /* 0 in standalone mode */
    uint8_t classical;
    uint8_t flags;
    uint8_t label_len;
    uint8_t label[64];
    uint8_t comment_len;
    uint8_t comment[128];
    uint16_t mldsa_pk_len;    /* 0 in standalone mode */
    uint8_t mldsa_pk[2592];
    uint16_t classical_pk_len;
    uint8_t classical_pk[133];  /* raw Ed key or uncompressed EC point */
};
```

For standalone ECDSA P-521, `mode = 2`, `mldsa_level = 0`,
`label = "ecdsa-sha2-nistp521"`, `mldsa_pk_len = 0`, and
`classical_pk` is the 133-byte uncompressed P-521 point.

The public blob is the source for `LIST` and `GET_PUBLIC`; the private blob is
read only for `SIGN` (and only after PW1). The card derives the public key from
the private key on import/generate and builds the public blob itself, so the
two records cannot disagree.

### 6.2 Slots and FIDs

- 8 slots, numbered 0–7.
- New EF range `0x1020..0x1027` (verify against `files.c` before merging).
- Extend `composite_fid()`/`openpgp_key_container_supported()` to accept the
  new range.
- Add the files to `files.c` with `FILE_TYPE_INTERNAL_EF | FILE_DATA_FLASH`,
  `FILE_EF_TRANSPARENT`, `ACL_NONE`.
- The existing OpenPGP composite EFs `0x101E`/`0x101F` remain untouched.

### 6.3 APDUs

Add vendor INS values to `openpgp.c`'s command table. 0x70–0x73 are not used by
the OpenPGP dispatcher.

| INS | Name | P1 | P2 | Input | Response |
| --- | --- | --- | --- | --- | --- |
| `0x70` | `PQC_STATUS` | 0 | 0 | – | version, slot count, PIN retries, supported levels |
| `0x71` | `PQC_LIST` | 0 | 0 | – | repeated metadata records (no public key) |
| `0x72` | `PQC_KEY` | `0x01` generate, `0x02` import, `0x03` delete, `0x04` get public | slot | see below | public blob / OK |
| `0x73` | `PQC_SIGN` | `0x9E` | slot | SHA-512 digest (64 bytes) | component signature |
| `0x20` | `VERIFY` | 0 | `0x81` PW1 / `0x83` PW3 | PIN | existing |
| `0x24` | `CHANGE_PIN` | existing | existing | existing | existing |

`PQC_LIST` returns compact metadata:

```text
slot(1) || mldsa_level(1) || classical(1) || flags(1)
        || label_len(1) || label
        || comment_len(1) || comment
```

`PQC_KEY` generate input:

```text
mldsa_level(1) || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
```

`PQC_KEY` import input (composite):

```text
mldsa_level(1) || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
|| mldsa_seed(32)
|| classical_priv_len(1) || classical_priv
```

`PQC_KEY` import input (standalone ECDSA, no ML-DSA seed):

```text
mldsa_level = 0 || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
|| classical_priv_len(1) || classical_priv
```

Import carries only private material; the card derives both public keys. All
supported forms fit in a short APDU, so import does not need extended APDUs.

`PQC_KEY` get-public response:

```text
mldsa_pk_len(2) || mldsa_pk
|| classical_pk_len(2) || classical_pk
```

`PQC_SIGN` input is exactly 64 bytes. The card:

1. Requires `has_pw1`.
2. Loads the private record for the slot.
3. Checks `mode` is `SSH_COMPOSITE` or standalone ECDSA.
4. Waits up to 30 seconds (or the configured button timeout) if `flags & 1`.
   A timeout returns `0x6600`, distinguishable from a PIN error.
5. Composite mode: builds `m'` from the stored label and the 64-byte digest,
   signs with ML-DSA using `ctx = label`, then signs with the classical
   algorithm over `m'`. Returns `mldsa_sig || classical_sig` in SSH order.
6. Standalone ECDSA mode: signs the 64-byte SHA-512 digest directly with
   ECDSA P-521. Returns only `classical_sig`.
7. Increments the OpenPGP signature counter.

For ECDSA, return fixed-width `r || s` (one curve-size integer each), not DER.
The agent converts to SSH `mpint`. For Ed25519/Ed448, return the raw signature.
Standalone P-521 signatures are 132 bytes (`r[66] || s[66]`).

Generate/import/delete require `has_pw3`.

### 6.4 Key generation and import

Generate:

- Validate the descriptor.
- Composite mode: draw the ML-DSA seed and the classical private key from
  `esp_fill_random`.
- Standalone mode: draw only the P-521 private scalar; the ML-DSA seed is zero.
- Derive the public components.
- Build the public/private records.
- Store with `openpgp_key_container_store(fid, private, public, true)`.
- Return the public components in the get-public layout.

Import:

- Validate the descriptor and lengths.
- Composite mode: read the 32-byte ML-DSA seed followed by the classical key.
- Standalone mode: read only the classical private key.
- Derive the public components from the supplied private material.
- Build the public record from the derived public keys instead of trusting a
  host-supplied copy.
- Store as above and return the derived public components.
- The host compares the returned public key with the expected key from the SSH
  private-key file.

Import can overwrite an existing slot, unlike generate, which requires an
empty slot. The agent only imports into a free slot; `pqcard import --slot N`
requires explicit confirmation before replacing an existing card key.

The card never exports the private blob. `PQC_KEY` has no export operation.

### 6.5 PIN and button

- `PQC_SIGN`: PW1 (signing PIN).
- `PQC_KEY` generate/import/delete: PW3 (admin PIN).
- Existing PIN retry counters and KDF behavior are reused.
- Button approval is per key (`flags` bit 0), default on. Reuse the existing
  button-wait helper; do not tie SSH keys to the OpenPGP `EF_UIF_SIG` policy.
  Add a dedicated `EF_UIF_PQC` or call the underlying wait function directly.
- `PQC_UIF_FID` is initialized to `{0x00, 0x20}` at startup, like the OpenPGP
  UIF files, so the green LED blink after a PQC private-key use is explicit.
- The management CLI exposes disabling presence only as
  `keygen --unsafe-no-button`, which prints a warning. This is development-only
  and not part of the normal CLI.
- Send `EV_PRESS_BUTTON_WITH_TIMEOUT(...)`, not a bare `EV_PRESS_BUTTON`; a
  zero timeout makes the SDK complete the wait immediately. Use the configured
  button timeout, falling back to 30 seconds.
- On button timeout, return `0x6600`, which the agent can distinguish from a bad
  PIN.
- Increment the OpenPGP signature counter on each successful `PQC_SIGN`, and
  fail the command if the counter cannot be updated.

### 6.6 Build and file layout

- Add `mldsa44` to the ESP-IDF component list in `firmware/sdk.patch` (currently
  only `mldsa65`/`mldsa87`).
- Add `mldsa44` to the `REQUIRES` in the `src/openpgp/CMakeLists.txt` patch.
- Add a new `pqc_sign.c`/`pqc_sign.h` for the SSH path. Keep
  `composite_sign.c` for the OpenPGP suites. Add both to `prepare.sh` and the
  build patch.
- Include all three ML-DSA levels:
  ```c
  #define MLD_CONFIG_API_PARAMETER_SET 44
  #define MLD_CONFIG_API_NAMESPACE_PREFIX mldsa44
  #include "mldsa_native.h"
  /* repeat for 65 and 87 */
  ```
- `CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED`, `SECP384R1`, `SECP521R1`, and
  `MBEDTLS_ECDSA_C` are already enabled.
- Keep `USB_BUFFER_SIZE=5120`. The largest response is 4627 + 96 = 4723 bytes,
  which fits after the existing response-chaining logic.
- Extend the static assert in `composite_sign.c` (or add an equivalent in
  `pqc_sign.c`) to cover the new maximum.

## 7. Host agent

### 7.1 Process and transport

- Python 3.12 + `pyscard` for phase 1. The `host/` package provides both the
  `pqcard-agent` and the `pqcard` management CLI; `nix build .#default` builds
  it.
- One process owns the card in `SCARD_SHARE_EXCLUSIVE` mode.
- Reuse the APDU/GET RESPONSE helper from `host/src/pqcard/openpgp.py`, factored
  into a module.
- Listen on a Unix socket, default
  `$XDG_RUNTIME_DIR/pqcard/agent.sock`, mode `0600`.
- Control socket for the CLI, or a small JSON request/response protocol on a
  second socket. The agent is the only card owner while running.

### 7.2 SSH agent protocol

Implement the standard messages:

- `SSH2_AGENTC_REQUEST_IDENTITIES` (11)
- `SSH2_AGENTC_SIGN_REQUEST` (13)
- `SSH_AGENTC_ADD_IDENTITY` (17)
- `SSH_AGENTC_ADD_ID_CONSTRAINED` (25)
- `SSH_AGENTC_REMOVE_IDENTITY` (18)
- `SSH_AGENTC_REMOVE_ALL_IDENTITIES` (19)
- `SSH_AGENTC_LOCK` (22)
- `SSH_AGENTC_UNLOCK` (23)
- `SSH_AGENTC_EXTENSION` (27) optional; return failure if unsupported.

Identity response:

```text
uint32 n
repeat: string key_blob, string comment
```

Sign request: `string key_blob, string data, uint32 flags`. Response:
`string signature_blob`.

`ADD_IDENTITY` layout (the same key-specific serialization as
`openssh-key-v1`):

```text
string key_type_name
string key_specific_public
string key_specific_private
string comment
repeat: byte constraint_type, constraint data
```

`ADD_ID_CONSTRAINED` uses the same body. Constraints are `1` (lifetime,
uint32 seconds), `2` (confirm, no data), and `255` (extension: string name,
string data). The agent accepts lifetime and confirm; extension constraints are
rejected because a persistent card key cannot honour them.

This is exactly the draft format, so standard `ssh-add` can drive import:

- `ssh-mldsa44-ed25519`: public = ML-DSA pk (1312) || Ed25519 pk (32);
  private = ML-DSA seed (32) || Ed25519 seed (32).
- `ssh-mldsa87-p384`: public = ML-DSA pk (2592) || string Q;
  private = ML-DSA seed (32) || mpint d.
- `ecdsa-sha2-nistp521`: public = string curve || string Q;
  private = mpint d. This standalone key has no ML-DSA seed.

The agent parses the private material, normalizes `d` to the curve width, and
sends `PQC_KEY` import with PW3 to the first free slot. It compares the public
components returned by the card with the expected public key, rejects a
mismatch, then refreshes its cache. If every slot is occupied, import fails and
the user must run `pqcard delete`. The agent never overwrites a card key.
`pqcard import --slot N` may target an occupied slot but asks for explicit
confirmation first.

### 7.3 Card mapping and signing

- On startup: `PQC_LIST`, then `PQC_GET_PUBLIC` for each slot. Build the SSH
  public blob for each key and map `key_blob -> slot`.
- On `SIGN_REQUEST`: look up the slot, prompt/verify PW1 if needed, compute
  `SHA-512(data)`, send `PQC_SIGN`, wait for the card/button, encode the SSH
  signature, return it.
- Refresh the cache after import/delete, or when the card reports a config
  change.

### 7.4 PIN, presence, and errors

- Prompt for PW1/PW3 through `pinentry` when available; fall back to
  `systemd-ask-password`, then a controlling-terminal prompt.
- Cache PINs in memory only, with a configurable timeout (default 300 s).
  Clear on lock, exit, and card reset.
- Show a notification or message before a button wait:
  `Press the BOOT button on the card`.
- Map card status words to useful errors: wrong PIN with retries left, PIN
  locked, button timeout, no key, unsupported algorithm, card removed.
- `ssh-add -x`/`-X` map to agent lock/unlock. Lock prevents signing; unlock
  requires the agent passphrase.
- The package installs a systemd user unit
  (`lib/systemd/user/pqcard-agent.service`). The flake also exports a NixOS
  module that enables the user service and sets `SSH_AUTH_SOCK` through
  `environment.d`.

### 7.5 Remove/delete semantics

- `ssh-add -d` / `ssh-add -D` remove keys from the **agent session only**.
  They do not erase the card.
- `pqcard delete --slot N` is the only erase operation. It requires PW3 and an
  explicit confirmation (or `--yes` in a non-interactive script).
- This avoids a normal agent cleanup command destroying a hardware key.
- The agent imports into the first free slot. Importing through
  `pqcard import --slot N` into an occupied slot replaces the stored key only
  after explicit confirmation.

## 8. CLI and user experience

### 8.1 Commands

```text
pqcard status
pqcard list
pqcard keygen [--slot N] --alg <ssh-algorithm> [--label LABEL] [--comment TEXT]
pqcard import [--slot N] [--comment TEXT] [--yes] <private-key-file>
pqcard pubkey --slot N
pqcard delete --slot N [--yes]
pqcard pin change [--pin pw1|pw3]
pqcard agent [--foreground] [--reader NAME] [--pin-timeout SECONDS]
pqcard env
```

`--slot` is optional for `keygen` and `import`; when omitted the first free
slot is used. `--label` must match the algorithm's canonical composite label.
`pqcard import` parses unencrypted `openssh-key-v1` files directly; encrypted
keys are imported through `ssh-add`, which decrypts the file before sending
`ADD_IDENTITY`. The primary supported import path remains standard `ssh-add`.

### 8.2 First-time setup

Generate on-card:

```sh
$ pqcard status
$ pqcard keygen --slot 0 --alg ssh-mldsa87-p384
$ pqcard pubkey --slot 0 > ~/.ssh/id_mldsa87_p384.pub
$ cat ~/.ssh/id_mldsa87_p384.pub   # paste into authorized_keys
```

Import an existing key:

```sh
$ ssh-keygen -t mldsa87-p384 -f /tmp/id_pq -N ''
$ pqcard import --slot 0 /tmp/id_pq
$ shred -u /tmp/id_pq
$ pqcard pubkey --slot 0 > ~/.ssh/id_mldsa87_p384.pub
```

`keygen` means the key never leaves the card and has no backup. `import` means
the source file is your backup. Make this explicit in `--help` and the README.

### 8.3 Agent use

```sh
$ systemctl --user enable --now pqcard-agent
$ export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/pqcard/agent.sock"

$ ssh-add -l
$ ssh-add -L
$ ssh-add ~/.ssh/id_mldsa87_p384     # import through ADD_IDENTITY
$ ssh user@host
$ ssh-keygen -Y sign -f ~/.ssh/id_mldsa87_p384.pub -n file message.txt
```

`pqcard env` prints the `SSH_AUTH_SOCK` export line. The package provides a
systemd user unit and an `environment.d` snippet; the flake's NixOS module
installs both and enables the user service.

### 8.4 Listing

```text
$ pqcard list
SLOT  ALGORITHM            FINGERPRINT                                       COMMENT
0     ssh-mldsa44-ed25519  SHA256:XQn+pPwgpzWLMDXjH9GOaNecj2J83r01wtXtuWMG7/I  laptop
1     ssh-mldsa87-p384     SHA256:bMu3iG86uPzWE3lStN8JMEdWOlN0cl2mIZqDreped3Y  backup-key
```

Fingerprints are the standard OpenSSH SHA-256 fingerprints of the public key
blob. The card record does not distinguish generated from imported keys, so
`list` does not print an origin column.

## 9. OpenSSH integration

- Build upstream OpenSSH with ML-DSA and OpenSSL support.
- `ssh-mldsa44-ed25519` is in the default algorithm list.
- `ssh-mldsa87-p384` is not default in the current commit. Enable it on both
  client and server:
  ```sh
  ssh -o PubkeyAcceptedAlgorithms=+ssh-mldsa87-p384 user@host
  # sshd_config: PubkeyAcceptedAlgorithms +ssh-mldsa87-p384
  ```
- `authorized_keys` contains the composite public key line from `pqcard pubkey`
  or `ssh-add -L`.
- `ssh-keygen -Y sign` and `ssh-keygen -Y verify` are the standard file-signing
  interface.
- `ecdsa-sha2-nistp521` uses the stock SSH codepath and works with stock
  OpenSSH and GitHub. It is a transitional classical key, not PQC; prefer a
  composite key when the server supports one.
- Certificate variants use the same agent signing path. If the card key is a
  CA, `ssh-keygen -s` can use it through the agent; support this after basic
  user auth works.
- The server and client must both be built from a tree with the composite
  support. Distro OpenSSH will not work until it ships.

## 10. Security

- Private keys are stored only in the existing encrypted key container.
  Optional HMAC eFuse storage remains as documented in the README.
- `PQC_KEY` generate/import/delete require PW3; `PQC_SIGN` requires PW1.
- Button approval is per key and defaults on.
- The card builds `m'` from the stored label. A host cannot request a
  signature under a different label for an existing key.
- Import carries only private material. The card derives the public key and the
  host compares the returned key with the expected one; the card never trusts a
  host-supplied public key.
- The agent socket is `0600` and owned by the user.
- PINs are cached in memory only and cleared on lock/exit.
- Zeroize seeds, private keys, and intermediate ML-DSA secret material after
  use. Reuse `mbedtls_platform_zeroize`.
- Standalone `ecdsa-sha2-nistp521` is classical-only and is intentionally
  offered as a transition bridge, not as PQC. Document it as such and migrate
  to a composite key when the server environment supports one.
- Do not add a private-key export command in this phase.
- Keep the existing no-auto-eFuse / no-secure-boot policy.

## 11. Testing

### Unit / vectors

- `m'` construction for both composite labels against the draft/OpenSSH test
  vectors.
- SSH public key encoding and signature encoding for both composite types.
- Standalone `ecdsa-sha2-nistp521` public-key and signature encoding, including
  the standard `string(name) || string(curve) || string(Q)` layout.
- `mpint` encoding, especially leading zero handling for P-384/P-521 `r`/`s`.
- ML-DSA context handling: sign with `ctx=label`, verify with `ctx=label`.
- Ed25519/Ed448 pure signing over `m'`.
- ECDSA hash selection per curve.
- Standalone P-521 signs the SHA-512 digest directly (no `m'`, no ML-DSA).

### Card tests

- Generate, list, get public, sign, verify for composite and standalone keys.
- Standalone P-521 key appears as `ecdsa-sha2-nistp521` in `ssh-add -L` and can
  authenticate to a stock OpenSSH server or GitHub.
- Import an externally generated key; verify the public key matches.
- Reject mismatched public/private import.
- Reject unsupported levels/curves/labels.
- Wrong PW1/PW3, retry counter behavior, PIN lock.
- Button timeout and button success.
- Delete, re-create, persistence across reboot.
- Response chaining for the largest public key and signature.

### Host/integration tests

- `ssh-add -l` and `ssh-add -L` show the card key.
- `ssh-add key` imports to a free slot.
- `ssh-add -d` hides without deleting; `pqcard delete` erases.
- Local `sshd` with `PubkeyAcceptedAlgorithms` accepts
  `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`.
- Stock OpenSSH/GitHub accepts the standalone `ecdsa-sha2-nistp521` key.
- `ssh-keygen -Y sign` / `-Y verify`.
- Agent restart, card unplug/replug, reader selection.
- Negative: no card, wrong PIN, unsupported algorithm, stale cache.

## 12. Milestones

1. **Firmware M1**: generic key record, ML-DSA-44, ECDSA P-256/384/521,
   `PQC_STATUS`/`LIST`/`KEY`/`SIGN`, host test tool signs and verifies.
   Transitional standalone `ecdsa-sha2-nistp521` keys are also supported.
2. **Agent M2**: SSH agent socket, identities, sign request; `ssh` user auth
   with one generated key.
3. **Import M3**: `ADD_IDENTITY`, multi-slot, `pqcard` CLI, delete/lock.
4. **Polish M4**: `ssh-keygen -Y`, certs, systemd unit, docs, negative tests,
   persistence.
5. **PKCS#11 M5 (later)**: `libpqcard-pkcs11.so` over the same card commands.

## 13. Open questions

- Vendor INS in the existing OpenPGP AID vs a dedicated PQC AID. Phase 1 uses
  vendor INS for least code; phase 2 can split.
- Number of slots (8 proposed) and FID range.
- Whether to keep the OpenPGP suites 30/31 on the same card or move them to a
  separate build/profile.
- PIN sharing between the OpenPGP app and the SSH key store.
- Agent implementation language: Python for phase 1, Rust/Go later if needed.
- Whether `pqcard import` should parse OpenSSH private keys itself or require
  `ssh-add`.
- Certificate/host-key support timing.

Resolved in the M1 review:

- Import uses the slim private-material request; no extended APDUs are needed.
- PQC signatures increment the OpenPGP signature counter and blink the green
  LED like the OpenPGP path.
- A per-key “no touch” flag is available only as the CLI’s
  `--unsafe-no-button`; the normal workflow does not expose it.
