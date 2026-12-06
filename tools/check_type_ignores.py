#!/usr/bin/env python3
"""Enforce the project's `type: ignore` policy.

Every suppression must name at least one mypy error code and carry a reason
comment, e.g.:

    value = cast("Thing", value)  # type: ignore[assignment]  # test monkeypatch

Blanket suppressions (`# type: ignore`) and bare `# type: ignore[...]` without a
reason are rejected. This keeps suppressions reviewable and prevents an
unrelated mypy upgrade from hiding behind an unexplained ignore.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

CODE_RE = re.compile(r"#\s*type:\s*ignore(?:\[(?P<codes>[^\]]*)\])?(?P<rest>.*)$")
VALID_CODE_RE = re.compile(r"^[a-z][a-z0-9-]*(?:,\s*[a-z][a-z0-9-]*)*$")


def check_file(path: Path) -> list[str]:
    problems = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        marker = CODE_RE.search(line)
        if marker is None:
            continue
        codes = (marker.group("codes") or "").strip()
        rest = marker.group("rest").strip()
        if not codes:
            problems.append(
                f"{path}:{number}: blanket `type: ignore`; add an error code "
                "and a reason"
            )
            continue
        if not VALID_CODE_RE.match(codes):
            problems.append(
                f"{path}:{number}: invalid mypy error code list {codes!r}"
            )
        if not rest.startswith("#") or len(rest.lstrip("# ").strip()) < 8:
            problems.append(
                f"{path}:{number}: `type: ignore[...]` needs a reason comment "
                "after the directive"
            )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args(argv)

    problems: list[str] = []
    for root in args.paths:
        files = (
            [root]
            if root.is_file()
            else sorted(
                [*root.rglob("*.py"), *root.rglob("*.pyi")]
            )
        )
        for path in files:
            if "__pycache__" in path.parts:
                continue
            problems.extend(check_file(path))

    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print("type-ignore policy passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
