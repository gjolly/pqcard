#!/usr/bin/env bash
# CodeQL extraction hook: replay the real first-party compilation commands
# captured after the complete ESP-IDF builds.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
exec python3 tools/codeql_extract.py
