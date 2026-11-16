"""Minimal X.509 reader: names, issuer and expiry date of a TLS certificate.

The standard library only decodes a certificate it has verified, and a scanner
looks at certificates it has no reason to trust, so the few fields the report
needs are read straight from the DER encoding.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

OID_COMMON_NAME = bytes.fromhex("550403")
OID_ORGANIZATION = bytes.fromhex("55040a")
OID_ALT_NAMES = bytes.fromhex("551d11")
MAX_NAMES = 20


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    expires: str  # ISO date, UTC
    names: tuple[str, ...] = ()  # DNS names and IP addresses the certificate covers
    self_signed: bool = False

    def days_left(self, now: datetime | None = None) -> int:
        expires = datetime.strptime(self.expires, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return (expires - (now or datetime.now(timezone.utc))).days


def _items(data: bytes) -> list[tuple[int, bytes]]:
    """Split DER content into (tag, value) pairs. Raises ValueError on truncated input."""
    items, offset = [], 0
    while offset < len(data):
        if offset + 2 > len(data):
            raise ValueError("truncated DER header")
        tag, length = data[offset], data[offset + 1]
        offset += 2
        if length & 0x80:
            size = length & 0x7F
            if not 1 <= size <= 4 or offset + size > len(data):
                raise ValueError("unsupported DER length")
            length = int.from_bytes(data[offset : offset + size], "big")
            offset += size
        if offset + length > len(data):
            raise ValueError("truncated DER value")
        items.append((tag, data[offset : offset + length]))
        offset += length
    return items


def _string(tag: int, value: bytes) -> str:
    text = value.decode("utf-16-be" if tag == 0x1E else "utf-8", "replace")
    return "".join(c for c in text if c.isprintable() and c != "�").strip()[:100]


def _name(data: bytes) -> str:
    """Common name of a distinguished name, or its organization when it has none."""
    found = {}
    for _, group in _items(data):
        for _, attribute in _items(group):
            (_, oid), (tag, value) = _items(attribute)[:2]
            found.setdefault(oid, _string(tag, value))
    return found.get(OID_COMMON_NAME) or found.get(OID_ORGANIZATION) or ""


def _date(tag: int, value: bytes) -> str:
    text = value.decode("ascii")
    if tag == 0x17:  # UTCTime has a two digit year: 50-99 is 19xx, 00-49 is 20xx
        text = ("19" if text[:2] >= "50" else "20") + text
    return datetime.strptime(text[:8], "%Y%m%d").strftime("%Y-%m-%d")


def _alt_names(extensions: bytes) -> tuple[str, ...]:
    names: list[str] = []
    for _, extension in _items(_items(extensions)[0][1]):
        fields = _items(extension)
        if fields[0][1] != OID_ALT_NAMES:
            continue
        for tag, value in _items(_items(fields[-1][1])[0][1]):
            if tag == 0x82:  # dNSName
                names.append(_string(0x0C, value))
            elif tag == 0x87 and len(value) == 4:  # IPv4 address
                names.append(".".join(str(byte) for byte in value))
    return tuple(name for name in names if name)[:MAX_NAMES]


def parse_certificate(der: bytes) -> Certificate | None:
    """Read a DER certificate. Returns None for anything that is not one."""
    try:
        fields = _items(_items(_items(der)[0][1])[0][1])  # Certificate > TBSCertificate
        if fields[0][0] == 0xA0:  # explicit version, absent in version 1 certificates
            fields = fields[1:]
        issuer, validity, subject = fields[2][1], fields[3][1], fields[4][1]
        expires = _date(*_items(validity)[1])
        extensions = next((value for tag, value in fields if tag == 0xA3), b"")
        names = _alt_names(extensions) if extensions else ()
        return Certificate(_name(subject), _name(issuer), expires, names, issuer == subject)
    except (ValueError, IndexError, UnicodeError):
        return None
