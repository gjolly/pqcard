#!/usr/bin/env python3
"""Run CodeQL security-extended locally and verify first-party extraction.

This is deliberately a separate invocation from the ordinary check suite: the
GitHub workflow runs the same queries with the official CodeQL action and
uploads the SARIF. Locally, run it with CodeQL on PATH:

    nix shell --impure .#codeql -c nix run .#check -- codeql

The C/C++ database is created from the real ESP-IDF builds (software-storage
and eFuse-backed configurations), not from a host stub build.
"""

from __future__ import annotations

import argparse
import csv
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_ROOT = ROOT / ".codeql"
EXPECTED_CPP = {
    "pqc_sign.c",
    "openpgp.c",
    "files.c",
    "key_container.c",
    "otp_esp32.c",
}
EXPECTED_PYTHON = {
    "agent.py",
    "bringup.py",
    "encoding.py",
    "keyfile.py",
    "transport.py",
}


class CodeQLError(RuntimeError):
    """CodeQL failed or did not capture expected code."""


def run(command: list[str]) -> None:
    print("+", " ".join(command), flush=True)
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
    )
    if completed.returncode != 0:
        raise CodeQLError(f"command failed with exit {completed.returncode}")


def database_create(
    name: str, language: str, command: str | None, source_root: Path = ROOT
) -> Path:
    database = BUILD_ROOT / f"{name}-db"
    shutil.rmtree(database, ignore_errors=True)
    args = [
        "codeql",
        "database",
        "create",
        str(database),
        f"--language={language}",
        f"--source-root={source_root}",
        "--overwrite",
    ]
    if command is not None:
        args.append(f"--command={command}")
    run(args)
    return database


def analyze(database: Path, name: str, suite: str) -> Path:
    sarif = BUILD_ROOT / f"{name}.sarif"
    run(
        [
            "codeql",
            "database",
            "analyze",
            str(database),
            f"codeql/{'cpp' if 'cpp' in suite else 'python'}-queries:"
            f"codeql-suites/{suite}",
            "--download",
            "--format=sarif-latest",
            f"--output={sarif}",
        ]
    )
    return sarif


def captured_files(database: Path, query: Path, report: Path) -> set[str]:
    run(
        [
            "codeql",
            "database",
            "analyze",
            str(database),
            str(query),
            "--download",
            "--format=csv",
            f"--output={report}",
        ]
    )
    captured: set[str] = set()
    with report.open(newline="", encoding="utf-8") as stream:
        for row in csv.reader(stream):
            for cell in row:
                if "/" in cell and cell.endswith((".py", ".c", ".h")):
                    captured.add(Path(cell).name)
    return captured


def require(expected: set[str], captured: set[str], label: str) -> None:
    missing = expected - captured
    if missing:
        raise CodeQLError(
            f"{label}: CodeQL did not extract expected first-party files: "
            f"{', '.join(sorted(missing))}"
        )
    print(f"{label}: verified {', '.join(sorted(expected))}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skip-cpp",
        action="store_true",
        help="run only the Python database (development shortcut)",
    )
    parser.add_argument(
        "--skip-python",
        action="store_true",
        help="run only the C/C++ database",
    )
    args = parser.parse_args(argv)

    if shutil.which("codeql") is None:
        raise CodeQLError(
            "codeql is not on PATH; use `nix shell --impure .#codeql -c ...`"
        )

    BUILD_ROOT.mkdir(exist_ok=True)
    if not args.skip_python:
        run(["codeql", "pack", "install", str(ROOT / "tools" / "codeql" / "python")])
        database = database_create("python", "python", None, ROOT / "host")
        analyze(database, "python", "python-security-extended.qls")
        captured = captured_files(
            database,
            ROOT / "tools" / "codeql" / "python" / "python_expected_code.ql",
            BUILD_ROOT / "python-files.csv",
        )
        require(EXPECTED_PYTHON, captured, "CodeQL Python")

    if not args.skip_cpp:
        run(["codeql", "pack", "install", str(ROOT / "tools" / "codeql" / "cpp")])
        # Build the real firmware first (not traced), then let CodeQL trace a
        # replay of the first-party compile commands from the real compilation
        # databases. This keeps the database focused on project code while
        # still using the ESP-IDF target flags and headers.
        run(["bash", str(ROOT / "tools" / "codeql_build.sh")])
        database = database_create(
            "cpp",
            "cpp",
            f"bash {ROOT / 'tools' / 'codeql_extract.sh'}",
        )
        analyze(database, "cpp", "cpp-security-extended.qls")
        captured = captured_files(
            database,
            ROOT / "tools" / "codeql" / "cpp" / "cpp_expected_code.ql",
            BUILD_ROOT / "cpp-files.csv",
        )
        expected = set(EXPECTED_CPP)
        if (ROOT / "composite_sign.c").is_file():
            expected.add("composite_sign.c")
        require(expected, captured, "CodeQL C/C++")

    print(f"CodeQL passed; SARIF files are under {BUILD_ROOT}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except CodeQLError as error:
        print(f"CodeQL failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
