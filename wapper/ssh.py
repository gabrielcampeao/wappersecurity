"""SSH audit: the algorithms a server offers before authentication."""

from __future__ import annotations

import asyncio
import re
import struct

from wapper import __version__
from wapper.notes import SEVERITIES, Note
from wapper.scanner import close, safe
from wapper.targets import Target

MSG_KEXINIT = 20
MAX_PACKET = 35000  # RFC 4253 section 6.1
BANNER_LINES = 20  # a server may send text lines before its version string
STRICT_KEX = "kex-strict-s-v00@openssh.com"

# Algorithm class -> index of its name-list in SSH_MSG_KEXINIT (server to client direction).
NAME_LISTS = {"key exchange": 0, "host key": 1, "cipher": 3, "MAC": 5}

# Algorithm class -> (pattern, severity). The first pattern that matches decides.
WEAK = {
    "key exchange": (
        (r"diffie-hellman-group1-sha1|rsa1024-sha1", "high"),  # 1024 bit, Logjam
        (r"sha1", "medium"),
    ),
    "host key": (
        (r"ssh-dss", "high"),
        (r"ssh-rsa(-cert-v0[01]@openssh\.com)?$", "low"),  # RSA signature with SHA-1
    ),
    "cipher": (
        (r"none|arcfour|3des|^des|blowfish|cast128", "high"),
        (r"-cbc", "medium"),
    ),
    "MAC": (
        (r"none|md5|ripemd|umac-64|-96", "medium"),
        (r"hmac-sha1$", "low"),  # SHA-1 in encrypt-and-MAC mode
    ),
}


def parse_kexinit(packet: bytes) -> dict[str, list[str]] | None:
    """Return the offered algorithms of each class from one binary SSH packet."""
    if len(packet) < 6 or packet[5] != MSG_KEXINIT:
        return None
    offset = 6 + 16  # length, padding length, message type and the random cookie
    lists = []
    for _ in range(10):
        if offset + 4 > len(packet):
            return None
        (length,) = struct.unpack_from("!I", packet, offset)
        offset += 4
        if offset + length > len(packet):
            return None
        names = packet[offset : offset + length].decode("ascii", "replace")
        lists.append([safe(name, 80) for name in names.split(",") if name])
        offset += length
    return {kind: lists[index] for kind, index in NAME_LISTS.items()}


def _severity(kind: str, name: str) -> str | None:
    return next((level for pattern, level in WEAK[kind] if re.search(pattern, name)), None)


def audit(banner: str, algorithms: dict[str, list[str]] | None) -> list[tuple[str, str]]:
    """Judge a version string and an algorithm offer. Returns (severity, finding) pairs."""
    found = []
    if re.match(r"SSH-1\.", banner):
        found.append(("high", "SSH protocol 1 is enabled; it is broken and long obsolete"))
    for kind in WEAK if algorithms else ():
        weak = [(name, _severity(kind, name)) for name in algorithms[kind]]
        weak = [(name, level) for name, level in weak if level]
        if weak:
            worst = min((level for _, level in weak), key=SEVERITIES.index)
            names = ", ".join(name for name, _ in weak)
            plural = "s" if len(weak) > 1 else ""
            found.append((worst, f"SSH offers weak {kind}{plural}: {names}"))
    if algorithms and STRICT_KEX not in algorithms["key exchange"]:
        ciphers, macs = algorithms["cipher"], algorithms["MAC"]
        cbc_etm = any("-cbc" in c for c in ciphers) and any("-etm@" in m for m in macs)
        if "chacha20-poly1305@openssh.com" in ciphers or cbc_etm:
            found.append(("medium", "SSH is open to the Terrapin attack (CVE-2023-48795)"))
    return found


async def _exchange(target: Target, port: int, timeout: float):
    """Trade version strings with the server and read its first binary packet."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(target.address, port), timeout)
    try:
        for _ in range(BANNER_LINES):
            line = await asyncio.wait_for(reader.readline(), timeout)
            if line.startswith(b"SSH-") or not line:
                break
        banner = safe(line.decode("utf-8", "replace"))
        if not banner.startswith("SSH-"):
            return "", b""
        writer.write(f"SSH-2.0-wapper_{__version__}\r\n".encode())
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout)
        (length,) = struct.unpack("!I", header)
        if not 2 <= length <= MAX_PACKET:
            return banner, b""
        return banner, header + await asyncio.wait_for(reader.readexactly(length), timeout)
    finally:
        await close(writer)


async def audit_ssh(target: Target, port: int, timeout: float = 1.5) -> list[Note]:
    """Findings for one SSH server. A server that stops talking yields what was seen so far."""
    banner = packet = None
    # Servers drop new connections at random when several arrive at once (MaxStartups
    # in OpenSSH), and the scan has just made some, so one failure gets a second try.
    for _ in range(2):
        try:
            banner, packet = await _exchange(target, port, timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError, ValueError):
            # ValueError: a line longer than the stream limit, so not an SSH server
            continue
        if packet:
            break
    if banner is None:
        return []
    return [
        Note(target.address, f"{port}/tcp", severity, text)
        for severity, text in audit(banner, parse_kexinit(packet))
    ]
