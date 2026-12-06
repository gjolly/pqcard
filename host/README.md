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

After installation, use the `pqcard`, `pqcard-agent`, and `pqcard-openpgp` commands directly.

## Development

From this directory:

```sh
uv sync
uv run pytest
```

`pyscard` is the only runtime Python dependency. On Linux it is built from source, so `swig`, `pkg-config`, and the PC/SC development headers must be installed. macOS and Windows ship the PC/SC library with the OS.
