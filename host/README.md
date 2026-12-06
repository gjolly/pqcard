# pqcard host tools

Python package for the PQCARD SSH agent and management CLI.

## Installation

The main [project README](https://github.com/gjolly/pqcard#installation) covers installation. In short:

```sh
# Ubuntu / Debian
pipx install "git+https://github.com/gjolly/pqcard.git@main#subdirectory=host"

# NixOS
nix profile install github:gjolly/pqcard
```

After installation, use the `pqcard` and `pqcard-agent` commands directly.

## Development

From the repository root, the canonical check command is:

```sh
nix run .#check -- python
```

It runs the pinned Ruff, mypy (Python 3.10 target), and pytest suite. Targeted
commands are documented in the main README and `AGENTS.md`.

For a lightweight local loop with `uv`:

```sh
uv sync
uv run pytest
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy --config-file pyproject.toml src tests
```

`pyscard` is the only runtime Python dependency. On Linux it is built from
source, so `swig`, `pkg-config`, and the PC/SC development headers must be
installed. macOS and Windows ship the PC/SC library with the OS.
