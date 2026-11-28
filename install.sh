#!/bin/sh
# Installs the wapper command for the current user. Works on Linux, macOS, BSD and
# Windows (Git Bash, MSYS2 or Cygwin).
#
# wapper is one static binary with no dependencies. When Go is installed, this script
# builds it from the source in this folder. Without Go it downloads the binary of the
# latest release for this system, with the GitHub CLI, curl or wget.
set -eu

cd "$(dirname "$0")"
target="${1:-$HOME/.local/bin}"
repository="gabrielcampeao/wappersecurity"

system="$(uname -s | tr '[:upper:]' '[:lower:]')"
exe=""
case "$system" in
    mingw*|msys*|cygwin*) system=windows; exe=".exe" ;;
esac
bin="$target/wapper$exe"

mkdir -p "$target"
if command -v go >/dev/null 2>&1; then
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$bin" ./cmd/wapper
else
    case "$(uname -m)" in
        x86_64|amd64) machine=amd64 ;;
        aarch64|arm64) machine=arm64 ;;
        armv7l|armv6l) machine=arm ;;
        i386|i686) machine=386 ;;
        *) echo "install.sh: no release binary for $(uname -m). Install Go and run this again." >&2
           exit 1 ;;
    esac
    asset="wapper-$system-$machine$exe"
    base="https://github.com/$repository/releases/latest/download"
    url="$base/$asset"
    echo "Go not found, downloading $asset from the latest release"
    # fetch NAME FILE downloads one file of the latest release. The GitHub CLI comes first
    # because it also works while the repository is private.
    fetch() {
        if command -v gh >/dev/null 2>&1 &&
            gh release download --repo "$repository" --pattern "$1" --output "$2" --clobber 2>/dev/null; then
            :
        elif command -v curl >/dev/null 2>&1 && curl -fsSL -o "$2" "$base/$1" 2>/dev/null; then
            :
        elif command -v wget >/dev/null 2>&1 && wget -q -O "$2" "$base/$1" 2>/dev/null; then
            :
        else
            return 1
        fi
    }
    if ! fetch "$asset" "$target/wapper.download"; then
        rm -f "$target/wapper.download"
        echo "install.sh: could not download $url" >&2
        echo "Install Go and run this again. If the repository is private, the GitHub CLI" >&2
        echo "also works: install gh, run \"gh auth login\" and run this again." >&2
        exit 1
    fi
    # The release lists the SHA-256 of every binary. Comparing catches a download that was
    # cut short or changed on the way.
    if ! fetch SHA256SUMS "$target/wapper.sums"; then
        rm -f "$target/wapper.download" "$target/wapper.sums"
        echo "install.sh: could not download the checksums of the release" >&2
        exit 1
    fi
    wanted="$(awk -v name="$asset" '$2 == name || $2 == "*" name { print $1 }' "$target/wapper.sums")"
    rm -f "$target/wapper.sums"
    if command -v sha256sum >/dev/null 2>&1; then
        got="$(sha256sum < "$target/wapper.download" | cut -d' ' -f1)"
    elif command -v shasum >/dev/null 2>&1; then
        got="$(shasum -a 256 < "$target/wapper.download" | cut -d' ' -f1)"
    elif command -v sha256 >/dev/null 2>&1; then
        got="$(sha256 -q < "$target/wapper.download")"
    else
        rm -f "$target/wapper.download"
        echo "install.sh: no SHA-256 tool found (sha256sum, shasum or sha256), so the download cannot be checked" >&2
        exit 1
    fi
    if [ -z "$wanted" ] || [ "$got" != "$wanted" ]; then
        rm -f "$target/wapper.download"
        echo "install.sh: the checksum of $asset does not match the release" >&2
        exit 1
    fi
    chmod +x "$target/wapper.download"
    mv -f "$target/wapper.download" "$bin"
fi
echo "Installed $("$bin" --version) to $bin"

case ":$PATH:" in
    *":$target:"*) ;;
    *) echo "Add $target to your PATH to run it as \"wapper\":"
       echo "  echo 'export PATH=\"$target:\$PATH\"' >> ~/.profile" ;;
esac
