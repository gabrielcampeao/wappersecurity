"""Detection of VPN services: IPsec IKE, OpenVPN, PPTP, SSTP and SSL VPN portals."""

from __future__ import annotations

import asyncio
import os
import re
import struct
from dataclasses import dataclass, replace

from wapper import __version__
from wapper.scanner import PortResult, close, read_some, safe, tls_request
from wapper.targets import Target

IKE_PORT = 500
IKE_NAT_PORT = 4500  # IKE packets on this port carry a four byte zero marker
OPENVPN_PORT = 1194
PPTP_PORT = 1723
# TCP ports added to a scan when VPN detection is on.
VPN_TCP_PORTS = (443, 943, OPENVPN_PORT, PPTP_PORT, 4443, 8443, 10443)

PPTP_COOKIE = 0x1A2B3C4D
PPTP_REPLY = struct.Struct("!HHIHHHBBIIHH64s64s")

# Vendor ID payloads that name the IKE implementation.
IKE_VENDORS = {
    bytes.fromhex("882fe56d6fd20dbc2251613b2ebe5beb"): "strongSwan",  # MD5 of the product name
    bytes.fromhex("12f5f28c457168a9702d9fe274cc"): "Cisco Unity",
    bytes.fromhex("1e2b516905991c7d7c96fcbfb587e461"): "Microsoft",
}

# Login pages of SSL VPN products: (product, path, text found in a 200 response).
WEB_PORTALS = (
    ("Fortinet FortiGate SSL VPN", "/remote/login", r"/remote/logincheck|FortiToken"),
    ("Palo Alto GlobalProtect", "/global-protect/login.esp", r"GlobalProtect"),
    ("Cisco AnyConnect (ASA)", "/+CSCOE+/logon.html", r"webvpn"),
    (
        "Ivanti Connect Secure (Pulse)",
        "/dana-na/auth/url_default/welcome.cgi",
        r"DSSIGNIN|Pulse Secure|Ivanti Connect",
    ),
    ("SonicWall SSL VPN", "/cgi-bin/welcome", r"(?i)sonicwall"),
    ("Citrix Gateway", "/vpn/index.html", r"Citrix Gateway|NetScaler|/vpn/js/"),
)
IVANTI_VERSION_PATH = "/dana-na/nc/nc_gina_ver.txt"
SSTP_REQUEST = (
    "SSTP_DUPLEX_POST /sra_{{BA195980-CD49-458b-9E23-C84EE0ADCD75}}/ HTTP/1.1\r\n"
    "Host: {host}\r\nContent-Length: 18446744073709551615\r\n\r\n"
)


@dataclass(frozen=True)
class VpnFinding:
    host: str
    address: str
    port: int
    transport: str  # "tcp" or "udp"
    name: str
    detail: str = ""


class _Reply(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.reply: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def _finish(self, data: bytes) -> None:
        if not self.reply.done():
            self.reply.set_result(data)

    def datagram_received(self, data: bytes, addr) -> None:
        self._finish(data)

    def error_received(self, exc: Exception) -> None:
        self._finish(b"")  # ICMP port unreachable: nothing listens there


async def udp_exchange(address: str, port: int, payload: bytes, timeout: float) -> bytes:
    """Send one datagram and return the first reply, or nothing."""
    loop = asyncio.get_running_loop()
    try:
        transport, protocol = await loop.create_datagram_endpoint(
            _Reply, remote_addr=(address, port)
        )
    except OSError:
        return b""
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(protocol.reply, timeout)
    except (asyncio.TimeoutError, OSError):
        return b""
    finally:
        transport.close()


async def tcp_exchange(address: str, port: int, payload: bytes, timeout: float) -> bytes:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout)
    except (asyncio.TimeoutError, OSError):
        return b""
    try:
        writer.write(payload)
        await writer.drain()
        return await read_some(reader, timeout)
    except OSError:
        return b""
    finally:
        await close(writer)


# IPsec IKE


def _payload(next_payload: int, body: bytes) -> bytes:
    return struct.pack("!BBH", next_payload, 0, 4 + len(body)) + body


def _ike_header(spi: bytes, first: int, version: int, exchange: int, flags: int, body: bytes):
    return spi + bytes(8) + struct.pack("!BBBBII", first, version, exchange, flags, 0, 28 + len(body)) + body


def ike_v2_probe(spi: bytes) -> bytes:
    """IKE_SA_INIT request offering AES, SHA1, SHA2 and DH group 14."""
    # (transform type, transform ID, key length)
    offers = [(1, 12, 256), (1, 12, 128), (2, 5, 0), (2, 2, 0), (3, 12, 0), (3, 2, 0), (4, 14, 0)]
    transforms = b""
    for index, (kind, ident, bits) in enumerate(offers):
        attribute = struct.pack("!HH", 0x800E, bits) if bits else b""
        more = 3 if index < len(offers) - 1 else 0
        transforms += struct.pack("!BBHBBH", more, 0, 8 + len(attribute), kind, 0, ident) + attribute
    proposal = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, len(offers)) + transforms
    body = (
        _payload(34, proposal)  # security association, followed by key exchange
        + _payload(40, struct.pack("!HH", 14, 0) + b"\x7f" + os.urandom(255))
        + _payload(0, os.urandom(32))  # nonce
    )
    return _ike_header(spi, 33, 0x20, 34, 0x08, body)


def ike_v1_probe(spi: bytes) -> bytes:
    """Main Mode request offering AES and 3DES with a preshared key."""
    # (cipher, key length, hash, DH group)
    offers = [
        (7, 256, 2, 14), (7, 256, 2, 2), (7, 128, 2, 14), (7, 128, 2, 2),
        (5, 0, 2, 14), (5, 0, 2, 2), (5, 0, 1, 2),
    ]
    transforms = b""
    for index, (cipher, bits, digest, group) in enumerate(offers):
        fields = [(1, cipher), (2, digest), (3, 1), (4, group), (11, 1), (12, 28800)]
        if bits:
            fields.append((14, bits))
        attributes = b"".join(struct.pack("!HH", 0x8000 | kind, value) for kind, value in fields)
        more = 3 if index < len(offers) - 1 else 0
        transforms += (
            struct.pack("!BBHBBH", more, 0, 8 + len(attributes), index + 1, 1, 0) + attributes
        )
    proposal = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, len(offers)) + transforms
    body = _payload(0, struct.pack("!II", 1, 1) + proposal)  # DOI IPsec, identity only
    return _ike_header(spi, 1, 0x10, 2, 0, body)


def _vendor(data: bytes) -> str:
    for prefix, name in IKE_VENDORS.items():
        if data.startswith(prefix):
            return name
    text = data.decode("ascii", "replace")
    return text if len(text) >= 4 and text.isprintable() and "�" not in text else ""


def parse_ike(data: bytes, spi: bytes) -> tuple[int, list[str]] | None:
    """Return the IKE major version and vendor names of a reply to our SPI."""
    if len(data) < 28 or data[:8] != spi or data[17] >> 4 not in (1, 2):
        return None
    major = data[17] >> 4
    vendor_payload = 43 if major == 2 else 13
    vendors: list[str] = []
    kind, offset = data[16], 28
    while kind and offset + 4 <= len(data):
        following, _, length = struct.unpack_from("!BBH", data, offset)
        if length < 4:
            break
        if kind == vendor_payload:
            name = _vendor(data[offset + 4 : offset + length])
            if name:
                vendors.append(name)
        kind, offset = following, offset + length
    return major, vendors


async def detect_ike(target: Target, port: int, timeout: float) -> VpnFinding | None:
    """Try both IKE versions, because a gateway that still accepts IKEv1 is worth knowing."""
    marker = bytes(4) if port == IKE_NAT_PORT else b""
    versions: set[int] = set()
    vendors: list[str] = []

    async def ask(probe):
        spi = os.urandom(8)
        reply = await udp_exchange(target.address, port, marker + probe(spi), timeout)
        if marker and reply.startswith(marker):
            reply = reply[4:]
        return parse_ike(reply, spi)

    # Both versions are asked at once, so a host without IKE costs one timeout and not two.
    for found in await asyncio.gather(ask(ike_v2_probe), ask(ike_v1_probe)):
        if found:
            versions.add(found[0])
            vendors += [name for name in found[1] if name not in vendors]
    if not versions:
        return None
    name = "IPsec " + " and ".join(f"IKEv{version}" for version in sorted(versions))
    detail = "vendor: " + ", ".join(vendors) if vendors else ""
    return VpnFinding(target.name, target.address, port, "udp", name, detail)


# OpenVPN


def openvpn_probe(session: bytes) -> bytes:
    """P_CONTROL_HARD_RESET_CLIENT_V2 with no acknowledgements and packet ID 0."""
    return b"\x38" + session + bytes(5)


def is_openvpn(reply: bytes, session: bytes) -> bool:
    """True for a P_CONTROL_HARD_RESET_SERVER_V2 that acknowledges our session."""
    return len(reply) >= 14 and reply[0] >> 3 == 8 and session in reply[9:]


async def detect_openvpn(target: Target, port: int, transport: str, timeout: float):
    session = os.urandom(8)
    probe = openvpn_probe(session)
    if transport == "udp":
        reply = await udp_exchange(target.address, port, probe, timeout)
    else:  # over TCP every packet carries a two byte length prefix
        framed = struct.pack("!H", len(probe)) + probe
        reply = (await tcp_exchange(target.address, port, framed, timeout))[2:]
    if is_openvpn(reply, session):
        return VpnFinding(target.name, target.address, port, transport, "OpenVPN")
    return None


# PPTP


def pptp_probe() -> bytes:
    """Start Control Connection Request."""
    return struct.pack(
        "!HHIHHHHIIHH64s64s", 156, 1, PPTP_COOKIE, 1, 0, 0x0100, 0, 1, 1, 0, 0, b"", b"wapper"
    )


def _c_string(raw: bytes) -> str:
    text = raw.split(b"\0", 1)[0].decode("latin-1")
    return "".join(c for c in text if c.isprintable()).strip()


def parse_pptp(reply: bytes) -> str | None:
    """Return vendor, firmware and host name from a Start Control Connection Reply."""
    if len(reply) < PPTP_REPLY.size:
        return None
    fields = PPTP_REPLY.unpack_from(reply)
    if fields[2] != PPTP_COOKIE or fields[3] != 2:
        return None
    firmware, host, vendor = fields[11], _c_string(fields[12]), _c_string(fields[13])
    parts = [f"vendor: {vendor}"] if vendor else []
    parts.append(f"firmware: {firmware}")
    if host:
        parts.append(f"host: {host}")
    return ", ".join(parts)


async def detect_pptp(target: Target, port: int, timeout: float) -> VpnFinding | None:
    detail = parse_pptp(await tcp_exchange(target.address, port, pptp_probe(), timeout))
    if detail is None:
        return None
    return VpnFinding(target.name, target.address, port, "tcp", "PPTP", detail)


# SSL VPN portals and SSTP


async def _https(target: Target, port: int, request: str, timeout: float) -> str:
    reply = await tls_request(target, port, request.encode("ascii", "replace"), timeout)
    return reply[1].decode("utf-8", "replace") if reply else ""


def _get(target: Target, path: str) -> str:
    return (
        f"GET {path} HTTP/1.1\r\nHost: {target.name}\r\n"
        f"User-Agent: wapper/{__version__}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )


def _is_ok(response: str) -> bool:
    return re.match(r"HTTP/1\.[01] 200\b", response) is not None


async def detect_web_vpn(target: Target, port: int, banner: str, timeout: float):
    def finding(name: str, detail: str = "") -> VpnFinding:
        return VpnFinding(target.name, target.address, port, "tcp", name, detail)

    if "OpenVPN-AS" in banner:
        return finding("OpenVPN Access Server")
    for name, path, marker in WEB_PORTALS:
        response = await _https(target, port, _get(target, path), timeout)
        if not (_is_ok(response) and re.search(marker, response)):
            continue
        detail = ""
        if "Ivanti" in name:
            page = await _https(target, port, _get(target, IVANTI_VERSION_PATH), timeout)
            version = re.search(r'ProductVersion"\s+VALUE="([\w.]+)"', page)
            detail = f"version: {version.group(1)}" if version and _is_ok(page) else ""
        return finding(name, detail)
    response = await _https(target, port, SSTP_REQUEST.format(host=target.name), timeout)
    if _is_ok(response):
        server = re.search(r"(?im)^Server:\s*(.+?)\s*$", response)
        return finding("SSTP", f"server: {safe(server.group(1))}" if server else "")
    return None


async def detect_vpn(
    targets: list[Target],
    results: list[PortResult],
    *,
    timeout: float = 1.5,
    concurrency: int = 256,
) -> list[VpnFinding]:
    """Probe the usual UDP ports of every target and every open TCP port found."""
    jobs = []
    for target in targets:
        jobs.append(detect_ike(target, IKE_PORT, timeout))
        jobs.append(detect_ike(target, IKE_NAT_PORT, timeout))
        jobs.append(detect_openvpn(target, OPENVPN_PORT, "udp", timeout))
    for result in results:
        if result.state != "open":
            continue
        target = Target(result.host, result.address)
        if result.tls:
            jobs.append(detect_web_vpn(target, result.port, result.banner, timeout))
        if result.port == PPTP_PORT:
            jobs.append(detect_pptp(target, result.port, timeout))
        elif result.tls or not result.banner:
            # OpenVPN can share a port with a TLS server, so TLS ports get the probe too.
            jobs.append(detect_openvpn(target, result.port, "tcp", timeout))

    limit = asyncio.Semaphore(concurrency)

    async def run(job):
        async with limit:
            return await job

    found = await asyncio.gather(*(run(job) for job in jobs))
    order = {target.address: index for index, target in enumerate(targets)}
    return sorted(
        (f for f in found if f), key=lambda f: (order[f.address], f.port, f.transport)
    )


def label_services(results: list[PortResult], findings: list[VpnFinding]) -> list[PortResult]:
    """Name ports the port list did not know after the VPN found on them."""
    names = {(f.address, f.port): f.name.lower() for f in findings if f.transport == "tcp"}
    return [
        replace(r, service=names[r.address, r.port])
        if r.service == "unknown" and (r.address, r.port) in names
        else r
        for r in results
    ]
