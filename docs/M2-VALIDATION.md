# M2 SSH agent hardware validation

Status: passed  
Board: LOLIN S2 Mini (ESP32-S2), CCID over native USB  
Firmware: M1 image, commit `fd92c5c72ad46b9c8b30993398ea968814f0ea80`  
Agent: `pqcard-agent` (M2, `host/src/pqcard/agent.py`)

The card kept its M1 keys in slots 0 and 1, so this validation also confirms
that the agent consumes the existing slot format without firmware changes.

## Environment

- Stock OpenSSH 10.6p2 for `ssh-mldsa44-ed25519`.
- Patched OpenSSH from `../ssh-upstream/openssh-mldsa87/bin` for
  `ssh-mldsa87-p384`.
- `pyscard` for Python 3.14, `pcscd` socket-activated.
- Reader: `Pol Henarejos Pico OpenPGP [HID Interface]`.

## Results

- `PQC_STATUS`: `version=1 slots=8 pw1_retries=3 pw3_retries=3`, levels
  `44,65,87`.
- `PQC_LIST` returned the two M1 keys:
  - slot 0: `ssh-mldsa44-ed25519`, label
    `COMPSIG-MLDSA44-Ed25519-SHA512`, comment `hw44`, flags `0x01`
  - slot 1: `ssh-mldsa87-p384`, label
    `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, comment `hw87`, flags `0x01`
- Agent socket was created with mode `0600`.
- Stock `ssh-add -l` listed slot 0:
  `SHA256:XQn+pPwgpzWLMDXjH9GOaNecj2J83r01wtXtuWMG7/I`.
- Patched `ssh-add -l` listed both:
  - `SHA256:XQn+pPwgpzWLMDXjH9GOaNecj2J83r01wtXtuWMG7/I` (44)
  - `SHA256:bMu3iG86uPzWE3lStN8JMEdWOlN0cl2mIZqDreped3Y` (87)
- Both fingerprints match the M1 hardware validation record.
- `ssh-add -T` succeeded for both slot public keys (exit 0), so the card
  produced valid signatures through the agent for both algorithms.
- Agent restart: killing and restarting `pqcard-agent`, then `ssh-add -l`,
  listed both keys again.
- SSH user authentication through a local patched `sshd` succeeded:
  - `Accepted publickey ... MLDSA44-ED25519`
  - `Accepted publickey ... MLDSA87-P384`
- PIN entry worked through `pinentry-gnome3`. The first attempt exposed an
  Assuan parsing bug: pinentry's initial `OK Pleased to meet you` greeting was
  mistaken for the PIN result, which made the agent fall through to a hung
  `systemd-ask-password`. The parser now ignores the greeting and waits for the
  `D <pin>` + `OK` pair after `GETPIN`; regression tests cover both success and
  cancellation.
- Card removal/reconnect: after unplugging the card, `ssh-add -l` reported no
  identities; after replugging, the next request reconnected and listed both
  keys again. The agent logged the stale T1 reader and the temporary
  "no PC/SC readers" condition without exiting.
- Agent lock/unlock: `ssh-add -x` locked the agent, `ssh-add -T` then failed
  with `agent refused operation`, and `ssh-add -X` restored signing. Listing
  identities still worked while locked, as intended.

## Notes

- `ssh-add -D`/`-d` are session-only by design; erasing a slot remains
  `nix run .#pqcard -- --reader "your reader name" delete --slot N`.
- `ADD_IDENTITY` is intentionally rejected in M2. Import through `ssh-add`
  belongs to M3.
- The private key blobs are never read by the agent. Signing sends only
  `SHA-512(data)` in `PQC_SIGN`; the card builds `m'` from its stored label.

## Test commands

```sh
nix build .#default   # runs the test suite
# or, outside Nix:
uv run pytest
```

All host tests pass. With the patched OpenSSH build on `PATH`, the
`ssh-mldsa87-p384` integration test also runs instead of being skipped.
