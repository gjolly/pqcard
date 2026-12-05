# M1 review fixes

Status: implemented; hardware smoke test passed  
Repository: `/home/gauthier/dev/esp32-security-module/openpgp`  
Spec: `SPEC-PQCARD.md`  
Scope: fixes from the M1 code review, before M2 starts.

## Context

M1 is implemented in `pqc_sign.c` / `pqc_sign.h`, the patch files under
`firmware/`, and the host tools under `host/`. The firmware builds, and
`python3 host/test_pqc_encoding.py` passes 15 tests.

The crypto primitives are not being reimplemented: ML-DSA comes from
mldsa-native, Ed25519/Ed448/ECDSA from mbedTLS. The review is about the
composite glue, SSH encoders, and transport assumptions.

## Resolution

- **Task 1 — done.** `public_key_line()` now emits a base64 `.pub` line,
  `keygen` includes the comment, and tests cover the line shape plus
  `ssh-keygen -lf` when the local OpenSSH supports the algorithm.
- **Task 2 — done (slim import chosen).** `PQC_KEY` import accepts only the
  descriptor, ML-DSA seed, and classical private key. The card derives both
  public keys and returns them for the host to compare. Import fits a short
  APDU for both SSH algorithms. The spec and README were updated.
- **Task 3 — done.** Flashed a LOLIN S2 Mini and ran the full smoke test:
  status/list, keygen for both algorithms, get with OpenSSH fingerprints, SSHSIG
  signing verified with OpenSSH for both algorithms, button success and timeout,
  import of external keys with public-key comparison, persistence across reset,
  and delete. See [Hardware test result](#hardware-test-result).
- **Task 3 finding — fixed.** The per-key button gate did not wait: the firmware
  sent `EV_PRESS_BUTTON` with a zero timeout, so `button_wait_start_timeout(0)`
  completed immediately. `wait_button_pressed_required()` now sends the event
  with `button_timeout_seconds()` and a 30-second fallback. Re-tested: signing
  waits, and a no-button attempt returns `0x6600` after about 32 seconds.
- **Task 4 — done.** `PQC_SIGN` increments the OpenPGP signature counter and
  fails the command if the counter cannot be updated.
- **Task 5 — done.** `--no-button` is now `--unsafe-no-button` and prints a
  warning. It stays out of the normal M2/M3 CLI.
- **Task 6 — done.** `PQC_UIF_FID` is initialized to `{0x00, 0x20}` at startup,
  matching the OpenPGP UIF files, so the green LED blink is explicit.
- **Task 7 — done.** The spec records that import overwrites an occupied slot
  and that M3 must require explicit confirmation before replacing a card key.

## Task 1 — Fix invalid `.pub` output (High)

File: `host/pqc_card.py`, `public_key_line()` around line 112.

Problem:

```python
return algorithm + " " + pqc.encode_public_key(alg, ml, classical).hex()
```

OpenSSH `.pub` lines are:

```text
algorithm base64(public_key_blob) comment
```

not hex. This was verified against the local OpenSSH 10.6p2 with a synthetic
`ssh-mldsa44-ed25519` key:

- current hex line -> `is not a public key file`
- base64 line -> `512 SHA256:... comment (MLDSA44-ED25519)`

Fix:

- Import `base64`.
- Encode the binary blob with `base64.b64encode(...).decode()`.
- Include the comment when available.
- Suggested:

```python
def public_key_line(algorithm, public_response, comment=""):
    alg = pqc.ALGORITHMS[algorithm]
    ml, classical = parse_public_response(public_response)
    blob = pqc.encode_public_key(alg, ml, classical)
    line = f"{algorithm} {base64.b64encode(blob).decode()}"
    return f"{line} {comment}".rstrip()
```

- Update callers (`command_keygen`, `command_get`) to pass the comment when
  known.
- Add a test that checks the line shape and, when `ssh-keygen` is available,
  writes it to a temp file and runs `ssh-keygen -lf`. The local OpenSSH 10.6
  supports `ssh-mldsa44-ed25519`, so use that algorithm for the test.

Acceptance:

- `host/pqc_card.py ... get` output parses with `ssh-keygen -lf`.
- The new test fails with the old `.hex()` implementation and passes with
  base64.

## Task 2 — Fix or decide the import transport (High)

File: `pqc_sign.c`, `pqc_import()` around line 528.  
Related: `SPEC-PQCARD.md` sections 6.3/6.4, `README.md`, `host/pqc_card.py`.

Problem:

The current `PQC_KEY` import request includes the full public key:

```text
descriptor
|| mldsa_seed(32)
|| classical_priv_len(1) || classical_priv
|| mldsa_pk_len(2) || mldsa_pk
|| classical_pk_len(2) || classical_pk
```

Payload sizes with a 33-byte label and 6-byte comment:

| Algorithm | Import payload |
| --- | ---: |
| `ssh-mldsa44-ed25519` | ~1457 bytes |
| `ssh-mldsa87-p384` | ~2818 bytes |

Command chaining is limited to 2038 bytes by `APDU_CHAIN_DATA_SIZE` in
`pico-openpgp/pico-keys-sdk/src/apdu.c`. Therefore:

- `ssh-mldsa44-ed25519` can use command chaining.
- `ssh-mldsa87-p384` cannot; it needs an extended APDU.
- The firmware can stage extended APDUs up to `APDU_STAGING_DATA_SIZE` (5120),
  so 2818 fits, but `host/pqc_card.py` only sends short APDUs and rejects
  data >255.
- The spec/README currently say the host uses short APDUs and do not mention
  this exception.

Preferred fix: **slim the import format** to private material only.

New `PQC_KEY` import input:

```text
mldsa_level(1) || classical(1) || flags(1)
|| label_len(1) || label
|| comment_len(1) || comment
|| mldsa_seed(32)
|| classical_priv_len(1) || classical_priv
```

The card:

1. Parses the descriptor and private material.
2. Derives the ML-DSA public key from the seed.
3. Derives the classical public key from the private key.
4. Builds the public record itself.
5. Stores both records.
6. Returns the derived public components in the existing get-public layout:
   `mldsa_pk_len(2) || mldsa_pk || classical_pk_len(2) || classical_pk`.

This keeps the “public matches private” property by construction: the card
derives the public key instead of trusting the host’s copy. The host can
compare the returned public key with the expected public key from the SSH
private key file.

Slim import sizes become ~109 bytes (`mldsa44-ed25519`) and ~125 bytes
(`mldsa87-p384`), comfortably inside short APDUs.

Implementation notes:

- Remove the `supplied_ml_public_len` / `supplied_classical_public_len`
  parsing and comparisons from `pqc_import`.
- After the private key, require `offset == len`.
- Keep the existing derivation and record-building code.
- Update `SPEC-PQCARD.md` section 6.3/6.4 and the README APDU table.
- The M3 agent should send the slim import and compare the returned public
  key with the expected key.
- `host/pqc_card.py` may continue to leave import to M3, but document that
  the tool cannot import.

Alternative (only if slim import is rejected):

- Keep the current format and implement extended APDUs in the tool/agent.
- Verify the reader/PC-SC stack supports extended APDUs.
- Document that short APDUs are not sufficient for `ssh-mldsa87-p384`
  import.
- Add a hardware test.

Acceptance:

- A decision is recorded in `SPEC-PQCARD.md`.
- If slim import is chosen: `PQC_KEY` import payload is <255 bytes for both
  algorithms, firmware builds, and the import test compares the returned
  public key with the expected one.
- If extended APDU is chosen: a hardware test proves the full 2818-byte
  import works.

## Task 3 — Hardware smoke test (Medium)

No card has been exercised yet. Before M2:

- Build and flash a test board.
- Run `host/pqc_card.py` for both algorithms:
  - `status`
  - `keygen` in a free slot
  - `list`
  - `get`
  - `sign` a message
  - `delete`
- Check that the public key survives a reconnect.
- Check the button timeout and success paths.
- Check the largest public response and largest signature response (GET
  RESPONSE chaining).
- After Task 2, check import and compare the returned public key with the
  expected public key.

Do not flash unless the user explicitly asks; record the result in the
session summary.

### Hardware test result

Board: LOLIN S2 Mini, full build flashed twice (initial M1 image and the button
gate fix). Card state after the test: generated keys remain in slots 0 and 1;
the imported test keys in slots 2 and 3 were deleted.

- `status`: `version=1 slots=8 pw1_retries=3 pw3_retries=3`, levels
  `44,65,87`.
- `keygen` for both algorithms succeeded. Fingerprints:
  - slot 0 `ssh-mldsa44-ed25519`: `SHA256:XQn+pPwgpzWLMDXjH9GOaNecj2J83r01wtXtuWMG7/I`
  - slot 1 `ssh-mldsa87-p384`: `SHA256:bMu3iG86uPzWE3lStN8JMEdWOlN0cl2mIZqDreped3Y`
- `get` returned standard `.pub` lines. `ssh-keygen -lf` accepted slot 0 with
  stock OpenSSH. The stock build lacks `ssh-mldsa87-p384`, so slot 1 was checked
  with the build under `~/dev/esp32-security-module/ssh-upstream/`; its wire
  layout was also checked directly (nested uncompressed `Q`, 97 bytes).
- `PQC_SIGN` produced SSHSIG signatures that both verified:
  - `Good "file" signature for test@pqcard with MLDSA44-ED25519 key ...`
  - `Good "file" signature for test@pqcard with MLDSA87-P384 key ...`
- Largest responses worked through GET RESPONSE chaining: slot-1 public key
  (2717-byte blob) and slot-1 signature (4757-byte SSH blob).
- Button gate after the fix: signing waits for BOOT; a no-button attempt
  returned `Card returned 6600` after 32 seconds.
- Slim import: external keys generated with the ML-DSA-87 OpenSSH build were
  imported into slots 2 and 3. The card returned exactly the expected public
  keys:
  - slot 2: `SHA256:EoQGQRGjSDfvYMn3kOfyafb9tt3FLer8uK17d7j02ng`
  - slot 3: `SHA256:5B5bSY/DUELS6RDYAmXcTZJgOHKmO2nbFhQlY4d2dLw`
- All four keys survived a reset with unchanged fingerprints. Import plus
  delete left only slots 0 and 1.

## Task 4 — Decide signature counter behavior (Medium/Low)

`cmd_pqc_sign()` calls `signal_private_key_use()` but not `inc_sig_count()`.
The existing OpenPGP composite path increments the signature counter.

Decide whether PQC signatures should increment it. If yes, add it and check
the return value before reporting success.

## Task 5 — Gate or rename `--no-button` (Low)

`host/pqc_card.py` exposes `--no-button`, and the firmware stores the flag
per key. This is useful for development but allows a key that signs without
user presence.

Options:

- Keep it but rename to `--unsafe-no-button` and print a warning.
- Gate it behind a build-time development flag.
- Remove it from the normal CLI and keep it only in the test tooling.

Document the choice.

## Task 6 — PQC UIF / LED behavior (Low)

`PQC_UIF_FID` is added only for LED signaling and is never initialized.
`signal_private_key_use()` therefore blinks green after every PQC signature.

Decide whether to:

- initialize the file so the behavior is explicit, or
- skip the signal for PQC keys, or
- keep the current behavior and document it.

## Task 7 — Import overwrite semantics (Low)

`PQC_KEY` import overwrites an existing slot; generate requires an empty
slot. That is documented, but the M3 agent must require explicit confirmation
before replacing a card key. Record this in the spec/M3 notes.

## What is correct and should not be changed

- `m' = "CompositeAlgorithmSignatures2025" || label || 0x00 || SHA-512(data)`.
- ML-DSA signs `m'` with `ctx = label`.
- Ed25519/Ed448 sign `m'` directly.
- ECDSA uses SHA-256/384/512 for P-256/384/521 and returns fixed-width
  `r || s`.
- Output order is ML-DSA first, then classical.
- Public/private record layouts and their static asserts.
- PW1 for sign; PW3 for generate/import/delete.
- Zeroization of seeds, private records, ML-DSA secret keys, and `m'`.
- Existing OpenPGP suites 30/31 are untouched.
- FIDs `0x1020`–`0x1027` and INS `0x70`–`0x73` are free.
- The patch-based build workflow is reproducible.

## Build and test commands

```sh
cd /home/gauthier/dev/esp32-security-module/openpgp

python3 -m py_compile host/pqc_encoding.py host/pqc_card.py host/test_pqc_encoding.py
python3 host/test_pqc_encoding.py

nix-shell
OPENPGP_HMAC_KEY_ID= bash firmware/build.sh
```

Do not flash unless explicitly requested.

## Definition of done

- [x] `.pub` output is base64 and parses with `ssh-keygen -lf`.
- [x] A test covers the `.pub` line format.
- [x] Import transport decision recorded in `SPEC-PQCARD.md`.
- [x] If slim import: firmware import changed, docs updated, build passes.
- [ ] If extended APDU: hardware import test recorded. (Not applicable; slim
      import chosen.)
- [x] Hardware smoke test for generate/list/get/delete/sign — passed; see
      [Hardware test result](#hardware-test-result).
- [x] Signature counter decision recorded/implemented.
- [x] `--no-button` policy recorded.
- [x] PQC UIF/LED decision recorded.
- [x] Existing OpenPGP suites 30/31 still build and behave unchanged. (Full
      image builds; their code path is unchanged apart from the shared signature
      counter and UIF initialization.)
- [x] `README.md` and `SPEC-PQCARD.md` match the final behavior.
