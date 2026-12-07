#!/usr/bin/env python3
"""Strict GCC, GCC -fanalyzer, and clang-tidy gate for the PQCARD firmware.

The firmware is built by ESP-IDF in one or more clean build directories. This
driver reads the real ``compile_commands.json`` produced by those builds, so the
analyzers see the same include paths, defines, and target flags as the firmware.

Only first-party translation units are analyzed:

* ``pqc_sign.c`` (checked in and staged into pico-openpgp)
* ``composite_sign.c`` when it exists in this revision
* upstream files modified by ``firmware/pico-openpgp.patch``
* the pico-keys-sdk file modified by ``firmware/sdk-efuse.patch``

Diagnostics are fingerprinted from the logical checked-in source path, the
check, and the normalized message. Line numbers and absolute paths are not part
of the fingerprint, so unrelated edits do not invalidate the baseline.

Usage:
    python3 tools/static_analysis.py \
        --build software=pico-openpgp/build-check-soft \
        --build efuse=pico-openpgp/build-check-efuse \
        --build lockdown=pico-openpgp/build-check-lockdown \
        --clang-tidy /path/to/clang-tidy

    # Deliberately separate from ordinary checks:
    python3 tools/static_analysis.py ... --update-baseline
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "firmware" / "static-analysis-baseline.json"

STRICT_FLAGS = [
    "-Wall",
    "-Wextra",
    "-Wformat=2",
    "-Wconversion",
    "-Wsign-conversion",
    "-Wshadow",
    "-Wstrict-prototypes",
    "-Wmissing-prototypes",
    "-Wcast-qual",
    "-Wundef",
    "-Wvla",
]

# GCC options that would otherwise hide a warning we explicitly requested.
# `-Werror` is appended after these, so it still promotes everything.
STRIP_FLAGS = {
    "-c",
    "-MD",
    "-MMD",
    "-MP",
    "-Wno-error",
    "-Wno-sign-compare",
    "-Wno-unused-parameter",
    "-Wno-enum-conversion",
    "-Wno-old-style-declaration",
    "-Wno-error=extra",
    "-Wno-error=unused-function",
    "-Wno-error=unused-variable",
    "-Wno-error=unused-but-set-variable",
    "-Wno-error=deprecated-declarations",
}

# Flags that GCC understands but clang-tidy's driver does not.
CLANG_TIDY_STRIP_FLAGS = {
    "-fno-shrink-wrap",
    "-fno-tree-switch-conversion",
    "-fstrict-volatile-bitfields",
    "-fno-jump-tables",
}

# Staged path suffix -> logical checked-in path. The first two files are copied
# by firmware/prepare.sh; the rest are produced by checked-in patches.
SOURCE_MAP = {
    "pico-openpgp/src/openpgp/pqc_sign.c": "pqc_sign.c",
    "pico-openpgp/src/openpgp/pqc_sign.h": "pqc_sign.h",
    "pico-openpgp/src/openpgp/pqc_update.c": "pqc_update.c",
    "pico-openpgp/src/openpgp/pqc_update.h": "pqc_update.h",
    "pico-openpgp/src/openpgp/composite_sign.c": "composite_sign.c",
    "pico-openpgp/src/openpgp/composite_sign.h": "composite_sign.h",
    "pico-openpgp/src/openpgp/openpgp.c": "firmware/pico-openpgp.patch::src/openpgp/openpgp.c",
    "pico-openpgp/src/openpgp/files.c": "firmware/pico-openpgp.patch::src/openpgp/files.c",
    "pico-openpgp/src/openpgp/key_container.c": (
        "firmware/pico-openpgp.patch::src/openpgp/key_container.c"
    ),
    "pico-openpgp/pico-keys-sdk/src/otp/otp_esp32.c": (
        "firmware/sdk-efuse.patch::src/otp/otp_esp32.c"
    ),
    "pico-openpgp/pico-keys-sdk/src/compat/esp_compat.h": (
        "firmware/sdk.patch::src/compat/esp_compat.h"
    ),
}

REQUIRED_SOURCES = [
    "pico-openpgp/src/openpgp/pqc_sign.c",
    "pico-openpgp/src/openpgp/pqc_update.c",
    "pico-openpgp/src/openpgp/openpgp.c",
    "pico-openpgp/src/openpgp/files.c",
    "pico-openpgp/src/openpgp/key_container.c",
    "pico-openpgp/pico-keys-sdk/src/otp/otp_esp32.c",
]
OPTIONAL_SOURCES = [
    "pico-openpgp/src/openpgp/composite_sign.c",
]

DIAGNOSTIC_RE = re.compile(
    r"^(?P<file>.*?):(?P<line>\d+):(?P<col>\d+): "
    r"(?P<kind>warning|error): (?P<message>.*?) "
    r"\[(?P<check>[^\]]+)\]\s*$"
)


class AnalysisError(RuntimeError):
    """A tool failed or expected coverage was missing."""


@dataclass(frozen=True)
class Diagnostic:
    tool: str
    build: str
    file: str
    check: str
    message: str
    context: str

    @property
    def fingerprint(self) -> str:
        normalized = " ".join(self.message.split())
        payload = f"{self.tool}|{self.file}|{self.check}|{normalized}|{self.context}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

    def as_json(self) -> dict[str, str]:
        return {
            "fingerprint": self.fingerprint,
            "tool": self.tool,
            "file": self.file,
            "check": self.check,
            "message": self.message,
            "context": self.context,
        }


@dataclass(frozen=True)
class CompileEntry:
    file: str
    directory: str
    command: str


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def logical_path(path: str) -> str:
    resolved = Path(path).resolve()
    relative = rel(resolved)
    if relative in SOURCE_MAP:
        return SOURCE_MAP[relative]
    return relative


def source_context(path: str, line: int) -> str:
    """Return the stripped source line, used to distinguish duplicate findings.

    Line numbers are deliberately not part of the fingerprint: the context text
    moves with the code when unrelated lines are inserted or removed.
    """
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if 1 <= line <= len(lines):
        return " ".join(lines[line - 1].split())
    return ""


def load_compile_db(build_dir: Path) -> list[CompileEntry]:
    path = build_dir / "compile_commands.json"
    if not path.is_file():
        raise AnalysisError(f"missing compilation database: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = [
        CompileEntry(
            file=item["file"],
            directory=item["directory"],
            command=item.get("command") or "",
        )
        for item in raw
    ]
    if not any(entry.command for entry in entries):
        raise AnalysisError(f"{path} does not contain command entries")
    return entries


def find_entry(entries: Sequence[CompileEntry], suffix: str) -> CompileEntry | None:
    matches = [entry for entry in entries if rel(Path(entry.file)).endswith(suffix)]
    return matches[0] if matches else None


def rewrite_command(entry: CompileEntry, *, clang_tidy: bool) -> list[str]:
    tokens = shlex.split(entry.command)
    source_dir = Path(entry.file).resolve().parent.as_posix()
    result: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in {"-o", "-MF", "-MT", "-MQ", "-MJ"}:
            index += 2
            continue
        if token in STRIP_FLAGS:
            index += 1
            continue
        if clang_tidy and token in CLANG_TIDY_STRIP_FLAGS:
            index += 1
            continue
        if token.startswith("-I") and len(token) > 2:
            include = token[2:]
            if clang_tidy or not _keep_include(include, source_dir):
                result += ["-isystem", include]
            else:
                result.append(token)
            index += 1
            continue
        if token == "-I" and index + 1 < len(tokens):
            include = tokens[index + 1]
            if clang_tidy or not _keep_include(include, source_dir):
                result += ["-isystem", include]
            else:
                result += ["-I", include]
            index += 2
            continue
        result.append(token)
        index += 1
    return result


def _keep_include(include: str, source_dir: str) -> bool:
    path = Path(include).resolve().as_posix()
    return (
        path == source_dir
        or path.endswith("/src/openpgp")
        or path.endswith("/src/piv")
        or path.endswith("/src/otp")
    )


def parse_gcc_json(stderr: str, tool: str, build: str) -> list[Diagnostic]:
    text = stderr.strip()
    if not text:
        return []
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as error:
        raise AnalysisError(
            f"{tool} did not produce JSON diagnostics: {error}\n{stderr[:2000]}"
        ) from error
    diagnostics = []
    for item in raw:
        kind = item.get("kind")
        if kind not in {"warning", "error"}:
            continue
        locations = item.get("locations") or []
        if not locations:
            continue
        caret = locations[0].get("caret", {})
        location = caret.get("file")
        if not isinstance(location, str):
            continue
        logical = logical_path(location)
        if logical.startswith(("/", "pico-openpgp/pico-keys-sdk/third-party/")):
            continue
        if logical.startswith(("esp-idf/", ".idf-tools/")):
            continue
        check = item.get("option") or f"gcc-{kind}"
        check = check.removeprefix("-Werror=")
        line = caret.get("line", 0)
        diagnostics.append(
            Diagnostic(
                tool=tool,
                build=build,
                file=logical,
                check=check,
                message=item.get("message", "").strip(),
                context=source_context(location, line) if isinstance(line, int) else "",
            )
        )
    return diagnostics


def run_gcc(entry: CompileEntry, flags: Sequence[str], tool: str, build: str) -> list[Diagnostic]:
    command = rewrite_command(entry, clang_tidy=False)
    command += ["-fdiagnostics-format=json", "-fno-diagnostics-color", *flags]
    completed = subprocess.run(
        command,
        cwd=entry.directory,
        capture_output=True,
        text=True,
        check=False,
    )
    diagnostics = parse_gcc_json(completed.stderr, tool, build)
    if completed.returncode != 0 and not diagnostics:
        raise AnalysisError(
            f"{tool} failed for {logical_path(entry.file)} "
            f"(exit {completed.returncode})\n{completed.stderr[:4000]}"
        )
    return diagnostics


def run_strict(entry: CompileEntry, build: str) -> list[Diagnostic]:
    return run_gcc(
        entry,
        [*STRICT_FLAGS, "-Werror", "-fsyntax-only"],
        "gcc-strict",
        build,
    )


def run_analyzer(entry: CompileEntry, build: str) -> list[Diagnostic]:
    with tempfile.TemporaryDirectory(prefix="pqcard-analyzer-") as directory:
        output = Path(directory) / "analyzer.o"
        command = rewrite_command(entry, clang_tidy=False)
        command += [
            "-fdiagnostics-format=json",
            "-fno-diagnostics-color",
            "-fanalyzer",
            "-Wno-analyzer-too-complex",
            "-c",
            "-o",
            str(output),
        ]
        completed = subprocess.run(
            command,
            cwd=entry.directory,
            capture_output=True,
            text=True,
            check=False,
        )
        diagnostics = parse_gcc_json(completed.stderr, "gcc-analyzer", build)
        if completed.returncode != 0 or not output.is_file():
            raise AnalysisError(
                f"gcc -fanalyzer failed for {logical_path(entry.file)} "
                f"(exit {completed.returncode})\n{completed.stderr[:4000]}"
            )
        return diagnostics


def clang_tidy_include() -> str:
    matches = sorted(
        (ROOT / ".idf-tools" / "tools" / "xtensa-esp-elf").glob(
            "*/xtensa-esp-elf/xtensa-esp-elf/include"
        )
    )
    if not matches:
        raise AnalysisError(
            "cannot find the xtensa newlib headers under .idf-tools; "
            "run firmware/build.sh first"
        )
    return str(matches[-1])


def write_clang_tidy_db(build_dir: Path, entries: Sequence[CompileEntry]) -> Path:
    target = build_dir / "clang-tidy-db"
    target.mkdir(exist_ok=True)
    rewritten = []
    for entry in entries:
        rewritten.append(
            {
                "directory": entry.directory,
                "file": entry.file,
                "command": " ".join(
                    shlex.quote(token)
                    for token in rewrite_command(entry, clang_tidy=True)
                ),
            }
        )
    (target / "compile_commands.json").write_text(
        json.dumps(rewritten, indent=2) + "\n", encoding="utf-8"
    )
    return target


def run_clang_tidy(
    entry: CompileEntry,
    db_dir: Path,
    clang_tidy: str,
    build: str,
) -> list[Diagnostic]:
    command = [
        clang_tidy,
        "-p",
        str(db_dir),
        entry.file,
        "--extra-arg=-isystem",
        f"--extra-arg={clang_tidy_include()}",
    ]
    completed = subprocess.run(
        command, capture_output=True, text=True, check=False
    )
    combined = completed.stdout + completed.stderr
    if completed.returncode != 0:
        raise AnalysisError(
            f"clang-tidy failed for {logical_path(entry.file)}\n"
            f"{combined[-5000:]}"
        )
    if "Error while processing" in combined:
        raise AnalysisError(
            f"clang-tidy could not process {logical_path(entry.file)}\n"
            f"{combined[-5000:]}"
        )
    diagnostics = []
    for line in combined.splitlines():
        match = DIAGNOSTIC_RE.match(line)
        if not match:
            continue
        logical = logical_path(match.group("file"))
        if logical.startswith(("/", "esp-idf/", ".idf-tools/")):
            continue
        diagnostics.append(
            Diagnostic(
                tool="clang-tidy",
                build=build,
                file=logical,
                check=match.group("check"),
                message=match.group("message"),
                context=source_context(
                    match.group("file"), int(match.group("line"))
                ),
            )
        )
    return diagnostics


def analyze_build(
    label: str,
    build_dir: Path,
    clang_tidy: str | None,
) -> tuple[list[Diagnostic], list[str]]:
    entries = load_compile_db(build_dir)
    notes = []
    missing = [suffix for suffix in REQUIRED_SOURCES if find_entry(entries, suffix) is None]
    if missing:
        raise AnalysisError(
            f"{label}: compilation database is missing expected first-party "
            f"sources: {', '.join(missing)}"
        )
    selected_suffixes = list(REQUIRED_SOURCES)
    for suffix in OPTIONAL_SOURCES:
        if find_entry(entries, suffix) is None:
            notes.append(
                f"{label}: {SOURCE_MAP.get(suffix, suffix)} is not part of this "
                "revision; skipping (the gate still requires pqc_sign.c)"
            )
        else:
            selected_suffixes.append(suffix)

    selected = [
        entry
        for entry in entries
        if any(rel(Path(entry.file)).endswith(suffix) for suffix in selected_suffixes)
    ]
    diagnostics: list[Diagnostic] = []
    tidy_db = write_clang_tidy_db(build_dir, entries) if clang_tidy else None
    for entry in selected:
        source = logical_path(entry.file)
        print(f"[{label}] gcc strict: {source}", flush=True)
        diagnostics.extend(run_strict(entry, label))
        print(f"[{label}] gcc -fanalyzer: {source}", flush=True)
        diagnostics.extend(run_analyzer(entry, label))
        if clang_tidy and tidy_db is not None:
            print(f"[{label}] clang-tidy: {source}", flush=True)
            diagnostics.extend(run_clang_tidy(entry, tidy_db, clang_tidy, label))
    return diagnostics, notes


def load_baseline(path: Path) -> dict[str, dict[str, str]]:
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = raw.get("entries", [])
    return {entry["fingerprint"]: entry for entry in entries}


def write_baseline(path: Path, diagnostics: Iterable[Diagnostic]) -> None:
    entries = sorted(
        {diagnostic.fingerprint: diagnostic.as_json() for diagnostic in diagnostics}.values(),
        key=lambda entry: entry["fingerprint"],
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"version": 1, "entries": entries}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )


def parse_build(value: str) -> tuple[str, Path]:
    label, separator, directory = value.partition("=")
    if not separator or not label or not directory:
        raise argparse.ArgumentTypeError("expected LABEL=BUILD_DIR")
    return label, (ROOT / directory if not Path(directory).is_absolute() else Path(directory))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build",
        action="append",
        type=parse_build,
        required=True,
        metavar="LABEL=DIR",
        help="clean ESP-IDF build directory containing compile_commands.json",
    )
    parser.add_argument(
        "--clang-tidy",
        help="path to Espressif clang-tidy (required for clang-tidy coverage)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help=f"baseline file (default: {DEFAULT_BASELINE.relative_to(ROOT)})",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="replace the baseline with current findings (separate from checks)",
    )
    args = parser.parse_args(argv)

    if not args.clang_tidy:
        args.clang_tidy = shutil.which("clang-tidy")
    if not args.clang_tidy:
        raise AnalysisError(
            "clang-tidy is required; pass --clang-tidy or put Espressif "
            "clang-tidy on PATH"
        )

    all_diagnostics: list[Diagnostic] = []
    notes: list[str] = []
    for label, build_dir in args.build:
        diagnostics, build_notes = analyze_build(label, build_dir, args.clang_tidy)
        all_diagnostics.extend(diagnostics)
        notes.extend(build_notes)

    for note in notes:
        print(f"note: {note}")

    if args.update_baseline:
        write_baseline(args.baseline, all_diagnostics)
        print(
            f"updated {args.baseline.relative_to(ROOT)} with "
            f"{len({d.fingerprint for d in all_diagnostics})} entries"
        )
        return 0

    baseline = load_baseline(args.baseline)
    current = {diagnostic.fingerprint: diagnostic for diagnostic in all_diagnostics}
    new = sorted(set(current) - set(baseline))
    stale = sorted(set(baseline) - set(current))

    if new:
        print("\nNew static-analysis findings:", file=sys.stderr)
        for fingerprint in new:
            diagnostic = current[fingerprint]
            print(
                f"  {diagnostic.tool} [{diagnostic.build}] {diagnostic.file}: "
                f"{diagnostic.check}: {diagnostic.message}",
                file=sys.stderr,
            )
        print(
            "\nFix the finding, or — only for pre-existing upstream code — "
            "regenerate the baseline with the documented command.",
            file=sys.stderr,
        )
        return 1

    if stale:
        print(
            "note: baseline contains entries that no longer reproduce; run "
            "`tools/check.sh update-baseline` to prune them",
            file=sys.stderr,
        )

    unique = len({diagnostic.fingerprint for diagnostic in all_diagnostics})
    print(
        f"static analysis passed: {unique} baselined finding(s), "
        f"{len(args.build)} build configuration(s), clang-tidy enabled"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AnalysisError as error:
        print(f"static analysis failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
