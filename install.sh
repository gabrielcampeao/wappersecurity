#!/bin/sh
# Installs the wapper command for the current user. Works on Linux, macOS and BSD.
#
# wapper is one static binary with no dependencies. When Go is installed, this script
# builds it from the source in this folder. Without Go it downloads the binary of the
# latest release for this system, with the GitHub CLI, curl or wget.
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
    asset="wapper-$system-$machine"
    url="https://github.com/$repository/releases/latest/download/$asset"
    echo "Go not found, downloading $asset from the latest release"
    # The GitHub CLI comes first because it also works while the repository is private.
    if command -v gh >/dev/null 2>&1 &&
        gh release download --repo "$repository" --pattern "$asset" --output "$target/wapper.download" --clobber 2>/dev/null; then
        :
    elif command -v curl >/dev/null 2>&1 && curl -fsSL -o "$target/wapper.download" "$url" 2>/dev/null; then
        :
    elif command -v wget >/dev/null 2>&1 && wget -q -O "$target/wapper.download" "$url" 2>/dev/null; then
        :
    else
        rm -f "$target/wapper.download"
        echo "install.sh: could not download $url" >&2
        echo "Install Go and run this again. If the repository is private, the GitHub CLI" >&2
        echo "also works: install gh, run \"gh auth login\" and run this again." >&2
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
