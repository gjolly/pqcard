# Static analysis and verification

The canonical local entry point is:

```sh
nix run .#check
```

It is hardware-free and exits nonzero if any check fails. `nix develop` plus
`./tools/check.sh [TARGET ...]` is the equivalent when already inside the
pinned development environment.

## What runs

| Area | Tool | Configuration |
| --- | --- | --- |
| Python style | Ruff | `host/pyproject.toml`, `select = ["ALL"]` |
| Python types | mypy | strict, target Python 3.10, no implicit `Any` |
| Python tests | pytest | unit, CLI, and stock-OpenSSH Unix-socket tests with the fake card |
| C formatting | clang-format | `.clang-format`, checked-in C and headers |
| C invariant proof | CBMC | `firmware/cbmc/pqc_bounds_harness.c` |
| C warnings | xtensa GCC | real ESP-IDF compile database, strict flags, `-Werror` |
| C path analysis | xtensa GCC | `-fanalyzer`, separate invocation |
| C static analysis | Espressif clang-tidy | `.clang-tidy`, `clang-analyzer-*` plus the CERT/bugprone/readability allowlist |
| C extraction | CodeQL | separate command and GitHub workflow |
| Release gate | GitHub Actions | `.github/workflows/checks.yml`, `.github/workflows/codeql.yml` |

Firmware analysis builds clean configurations (`soft` with `OPENPGP_HMAC_KEY_ID=` unset, `efuse` with `OPENPGP_HMAC_KEY_ID=0`, and `lockdown` with `PQCARD_LOCKDOWN=1`, `OPENPGP_HMAC_KEY_ID=3`) via `firmware/build.sh`; no flashing is performed. The driver reads the real `compile_commands.json`, maps staged copies back to checked-in sources, and requires the expected first-party files to be present:

- `pqc_sign.c`, `pqc_update.c`
- `openpgp.c`, `files.c`, `key_container.c` from `firmware/pico-openpgp.patch`
- `otp_esp32.c` from `firmware/sdk-efuse.patch`

## Baseline policy

`firmware/static-analysis-baseline.json` contains pre-existing upstream
findings. Fingerprints are `tool + logical file + check + normalized message`,
so line movement and build-directory paths do not change them.

- Ordinary checks fail on **new** diagnostics, tool failures, and missing
  expected coverage.
- Stale baseline entries are reported for deliberate pruning.
- Baseline generation is a separate command:
  `nix run .#check -- update-baseline`.
- Never regenerate the baseline to silence a diagnostic introduced by the
  current change. Fix it or add a narrow, reviewed suppression.

## Suppressions

- Python: `# type: ignore[error-code]  # reason`. Blanket ignores are rejected
  by `tools/check_type_ignores.py`.
- C: use `NOLINT(check): reason` for a single line or
  `NOLINTBEGIN(check): reason` / `NOLINTEND(check)` for a range, and keep it as
  narrow as possible.

## CodeQL

CodeQL is not part of `nix run .#check` because the GitHub workflow uploads
SARIF; the local command is:

```sh
nix develop .#codeql --command python3 tools/codeql_check.py
# or one language at a time:
nix develop .#codeql --command python3 tools/codeql_check.py --skip-cpp
nix develop .#codeql --command python3 tools/codeql_check.py --skip-python
```

The C/C++ database is created by `tools/codeql_build.sh` (the real
software-storage and eFuse builds), then `tools/codeql_extract.py` replays the
first-party compile commands from the resulting compilation databases so CodeQL
traces only project code while still using ESP-IDF's target flags and headers.
A custom query verifies that CodeQL extracted the expected first-party
translation units before the command succeeds. GitHub runs the same
security-extended queries and uploads SARIF from `codeql-python` and
`codeql-cpp`.

## Known limitations

- The local CodeQL query packs are pinned in
  `tools/codeql/{python,cpp}/codeql-pack.lock.yml`; the CodeQL CLI version comes
  from the flake.
- Firmware analysis depends on the ESP-IDF v5.5 toolchain downloaded by
  `firmware/build.sh`. On a cold CI cache this download dominates runtime.
