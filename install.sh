#!/bin/sh
# Installs the wapper command for the current user. Works on Linux, macOS and BSD.
#
# wapper is one static binary with no dependencies. When Go is installed, this script
# builds it from the source in this folder. Without Go it downloads the binary of the
# latest release for this system.
set -eu

cd "$(dirname "$0")"
target="${1:-$HOME/.local/bin}"
repository="gabrielcampeao/wappersecurity"

mkdir -p "$target"
if command -v go >/dev/null 2>&1; then
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$target/wapper" ./cmd/wapper
else
    system="$(uname -s | tr '[:upper:]' '[:lower:]')"
    case "$(uname -m)" in
        x86_64|amd64) machine=amd64 ;;
        aarch64|arm64) machine=arm64 ;;
        armv7l|armv6l) machine=arm ;;
        i386|i686) machine=386 ;;
        *) echo "install.sh: no release binary for $(uname -m). Install Go and run this again." >&2
           exit 1 ;;
    esac
    url="https://github.com/$repository/releases/latest/download/wapper-$system-$machine"
    echo "Go not found, downloading $url"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$target/wapper.download" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$target/wapper.download" "$url"
    else
        echo "install.sh: install Go, curl or wget and run this again." >&2
        exit 1
    fi
    chmod +x "$target/wapper.download"
    mv "$target/wapper.download" "$target/wapper"
fi
echo "Installed $("$target/wapper" --version) to $target/wapper"

case ":$PATH:" in
    *":$target:"*) ;;
    *) echo "Add $target to your PATH to run it as \"wapper\":"
       echo "  echo 'export PATH=\"$target:\$PATH\"' >> ~/.profile" ;;
esac
