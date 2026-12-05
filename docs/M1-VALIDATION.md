# M1 hardware validation

Status: passed  
Board: LOLIN S2 Mini (ESP32-S2), CCID over native USB  
Firmware: M1 image plus the button-timeout fix in commit
`fd92c5c72ad46b9c8b30993398ea968814f0ea80`

The board was flashed twice: the initial M1 image and the button-gate fix.
Generated keys remain in slots 0 and 1; the imported test keys in slots 2 and 3
were deleted after the test.

## Results

- `PQC_STATUS`: `version=1 slots=8 pw1_retries=3 pw3_retries=3`, levels
  `44,65,87`.
- `PQC_LIST`: empty before key generation, correct records after
  keygen/import/delete.
- `keygen` for both SSH algorithms succeeded:
  - slot 0 `ssh-mldsa44-ed25519`:
    `SHA256:XQn+pPwgpzWLMDXjH9GOaNecj2J83r01wtXtuWMG7/I`
  - slot 1 `ssh-mldsa87-p384`:
    `SHA256:bMu3iG86uPzWE3lStN8JMEdWOlN0cl2mIZqDreped3Y`
- `PQC_KEY` get-public returned standard base64 `.pub` lines. Stock
  `ssh-keygen -lf` accepted slot 0. Slot 1 was checked with the
  `ssh-mldsa87-p384` build under `../ssh-upstream/`; its wire layout was also
  checked directly (nested uncompressed `Q`, 97 bytes).
- `PQC_SIGN` produced SSHSIG signatures that verified with OpenSSH:
  - `Good "file" signature for test@pqcard with MLDSA44-ED25519 key ...`
  - `Good "file" signature for test@pqcard with MLDSA87-P384 key ...`
- Response chaining worked for the largest replies: the slot-1 public key
  (2717-byte blob) and the slot-1 signature (4757-byte SSH blob).
- Button gate: signing waits for BOOT and succeeds after a press. A no-button
  attempt returned `Card returned 6600` after about 32 seconds and produced no
  signature.
- Slim import: externally generated keys imported into slots 2 and 3. The card
  returned exactly the expected public keys:
  - slot 2: `SHA256:EoQGQRGjSDfvYMn3kOfyafb9tt3FLer8uK17d7j02ng`
  - slot 3: `SHA256:5B5bSY/DUELS6RDYAmXcTZJgOHKmO2nbFhQlY4d2dLw`
- A P-384 private scalar with a leading-zero mpint byte was normalized
  correctly.
- Import payloads were 108 and 128 bytes, inside a short APDU.
- All four keys survived reset/reconnect and a reflash with unchanged
  fingerprints.
- Delete removed the imported slots; only slots 0 and 1 remained.

## Button-timeout fix

The first M1 image did not enforce the per-key button flag:
`wait_button_pressed_required()` sent a bare `EV_PRESS_BUTTON`, which resulted
in a zero timeout. The fix sends
`EV_PRESS_BUTTON_WITH_TIMEOUT(button_timeout_seconds())` with a 30-second
fallback. The button success and timeout cases above were tested after the fix.

## References

- [`SPEC-PQCARD.md`](../SPEC-PQCARD.md)
- Commit `fd92c5c` for the full hardware-test log
- [`README.md`](../README.md)
