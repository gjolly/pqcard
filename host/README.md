# pqcard host tools

Python package for the PQCARD SSH agent and card bring-up tools.

## NixOS

From the repository root:

```sh
nix run .#default -- --reader "your reader name"
nix run .#pqcard -- --reader "your reader name" status
nix run .#pqcard-openpgp -- --suite 30 provision suite30.pgp
```

`nix build .#default` builds the package and runs the test suite.

## Other systems

From this directory:

```sh
uv sync
uv run pqcard-agent --reader "your reader name"
uv run pqcard --reader "your reader name" status
uv run pqcard-openpgp --suite 30 provision suite30.pgp
```

`pyscard` is the only runtime Python dependency. On Linux it is built from source, so
`swig`, `pkg-config`, and the PC/SC development headers must be installed.
macOS and Windows ship the PC/SC library with the OS.
