# M3 key import and CLI hardware validation

Status: passed for import, signing, slot allocation, and delete  
Board: LOLIN S2 Mini (ESP32-S2), CCID over native USB  
Firmware: M1 image (host-only M3 changes)  
Host: `pqcard` / `pqcard-agent` 0.3.0

## Environment

- Existing card keys in slots 0–2 were left in place.
- Patched OpenSSH from `../ssh-upstream/openssh-mldsa87/bin` for both
  `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`.
- Reader: `Pol Henarejos Pico OpenPGP [HID Interface]`.
- The existing image was reflashed without erasing the key container; the
  original slot 0–2 fingerprints were unchanged afterwards.

## Results

- `pqcard status`:
  `version=1 slots=8 pw1_retries=3 pw3_retries=3`, levels `44,65,87`.
- `pqcard list` printed the three pre-existing keys with their OpenSSH
  SHA-256 fingerprints and comments.
- `ssh-add /tmp/.../id87` imported an existing `ssh-mldsa87-p384` key into
  the first free slot (slot 3):
  `SHA256:5B5bSY/DUELS6RDYAmXcTZJgOHKmO2nbFhQlY4d2dLw import87`.
  This matches the M1 import validation fingerprint.
- `ssh-add /tmp/.../id44` imported an existing `ssh-mldsa44-ed25519` key into
  the next free slot (slot 4):
  `SHA256:EoQGQRGjSDfvYMn3kOfyafb9tt3FLer8uK17d7j02ng import44`.
  This also matches the M1 import validation fingerprint.
- `ssh-add -l` and `ssh-add -L` showed both imported keys while the agent ran.
- `ssh-add -T` succeeded for both imported keys (exit 0), so the card produced
  valid signatures through the agent. The agent logged the BOOT-button
  notification before each card signature, and the signatures completed after
  the button press.
- After the import and signing tests, `pqcard list` showed both imported slots.
- `pqcard import --slot 3 /tmp/.../id87` also worked directly (without
  `ssh-add`), and `pqcard pubkey --slot 3` produced the expected `.pub` line:
  `SHA256:5B5bSY/DUELS6RDYAmXcTZJgOHKmO2nbFhQlY4d2dLw import87`.
- `pqcard delete --slot 3 --yes` and `pqcard delete --slot 4 --yes` erased the
  imported test keys. `pqcard list` then showed only the original slots 0–2.
- The new agent was restarted on the default socket and listed the original
  three keys again.

## Notes

- `--yes` was used to bypass the interactive confirmation during this scripted
  validation. Without `--yes`, `pqcard delete` asks before erasing a slot.
- `pqcard pin change` was not exercised to avoid changing the user's PINs.
- The NixOS systemd module was evaluated, but the service was not enabled for
  this test; the agent was run directly with `pqcard-agent`.

## Commands

```sh
pqcard status
pqcard list

export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/pqcard/agent.sock"
pqcard-agent --reader "your reader name" &
ssh-add /tmp/id_mldsa87_p384
ssh-add /tmp/id_mldsa44_ed25519
ssh-add -l
ssh-add -L
ssh-add -T /tmp/id_mldsa87_p384.pub
ssh-add -T /tmp/id_mldsa44_ed25519.pub
pqcard delete --slot 3 --yes
pqcard delete --slot 4 --yes

# Direct CLI import path:
pqcard import --slot 3 /tmp/id_mldsa87_p384
pqcard pubkey --slot 3 > /tmp/id_mldsa87_p384.pub
pqcard delete --slot 3 --yes
pqcard list
```
