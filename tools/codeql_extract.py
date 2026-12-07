#!/usr/bin/env python3
"""Re-run the real first-party compilation commands for CodeQL extraction.

The firmware is built first with ESP-IDF (see codeql_build.sh). CodeQL's tracer
then watches these commands, which come from the generated compile_commands
databases, so extraction sees the real target flags and headers without
extracting the whole ESP-IDF tree.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_DIRS = [
    ROOT / "pico-openpgp" / "build-codeql-soft",
    ROOT / "pico-openpgp" / "build-codeql-efuse",
]
SOURCES = (
    "/src/openpgp/pqc_sign.c",
    "/src/openpgp/composite_sign.c",
    "/src/openpgp/openpgp.c",
    "/src/openpgp/files.c",
    "/src/openpgp/key_container.c",
    "/pico-keys-sdk/src/otp/otp_esp32.c",
)
DROP_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ", "-MJ"}
DROP = {"-c", "-MD", "-MMD", "-MP"}


def rewrite(command: str, output: Path) -> list[str]:
    tokens = shlex.split(command)
    result = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in DROP_WITH_VALUE:
            index += 2
            continue
        if token in DROP:
            index += 1
            continue
        result.append(token)
        index += 1
    return [*result, "-c", "-o", str(output)]


def main() -> int:
    seen: set[str] = set()
    # Keep prebuilt ESP-IDF compiler binaries on the host glibc on non-NixOS
    # hosts (matches firmware/build.sh and tools/check.sh).
    env = os.environ.copy()
    if not Path("/etc/NIXOS").exists():
        env.pop("LD_LIBRARY_PATH", None)
    with tempfile.TemporaryDirectory(prefix="pqcard-codeql-") as directory:
        temp = Path(directory)
        for build in BUILD_DIRS:
            database = build / "compile_commands.json"
            if not database.is_file():
                print(f"missing {database}; run codeql_build.sh first", file=sys.stderr)
                return 1
            for entry in json.loads(database.read_text(encoding="utf-8")):
                file = entry["file"]
                if not any(suffix in file for suffix in SOURCES):
                    continue
                key = hashlib.sha256(
                    f"{build.name}:{file}".encode()
                ).hexdigest()[:16]
                seen.add(key)
                command = rewrite(entry["command"], temp / f"{key}.o")
                completed = subprocess.run(
                    command,
                    cwd=entry["directory"],
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if completed.returncode != 0:
                    print(completed.stderr[-4000:], file=sys.stderr)
                    return completed.returncode
                print(f"extracted {file}")
    if not seen:
        print("no first-party translation units found in compile databases", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
