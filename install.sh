#!/bin/sh
# Installs the wapper command for the current user. Works on any Linux
# distribution, macOS or BSD that has Python 3.8 or newer.
#
# wapper has no dependencies, so it is packed into one executable file with the
# zipapp module of the standard library. That needs no pip, no virtual
# environment and no network access, and it is not affected by distributions
# that forbid "pip install" outside a virtual environment (PEP 668).
set -eu

cd "$(dirname "$0")"
target="${1:-$HOME/.local/bin}"

if ! command -v python3 >/dev/null 2>&1; then
    echo "install.sh: python3 not found. Install Python 3.8 or newer first." >&2
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
    echo "install.sh: wapper needs Python 3.8 or newer, found $(python3 -V 2>&1)." >&2
    exit 1
fi

build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT
mkdir "$build/wapper"
cp wapper/*.py "$build/wapper/"
cp wapper/__main__.py "$build/__main__.py"

mkdir -p "$target"
python3 -m zipapp "$build" -p "/usr/bin/env python3" -o "$target/wapper"
echo "Installed $("$target/wapper" --version) to $target/wapper"

case ":$PATH:" in
    *":$target:"*) ;;
    *) echo "Add $target to your PATH to run it as \"wapper\":"
       echo "  echo 'export PATH=\"$target:\$PATH\"' >> ~/.profile" ;;
esac
