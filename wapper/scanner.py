"""Asynchronous TCP connect scanning and banner grabbing."""

from __future__ import annotations

import asyncio
import ssl
from contextlib import suppress
from dataclasses import dataclass

from wapper.services import identify
from wapper.targets import Target

HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
PASSIVE_WAIT = 0.5  # seconds to wait for a service that speaks first
MAX_BANNER = 120
MIN_BANNER = 4  # shorter fragments are almost always binary protocol noise
TLS_PORTS = frozenset({443, 465, 636, 990, 993, 995, 4443, 5986, 6443, 8443, 8883, 10443})


def _tls_context() -> ssl.SSLContext:
    """Accept any certificate and old protocol versions: the goal is to look, not to trust."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with suppress(ssl.SSLError, ValueError):
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        context.set_ciphers("ALL:@SECLEVEL=0")
    return context


TLS_CONTEXT = _tls_context()


@dataclass(frozen=True)
class PortResult:
    host: str
    address: str
    port: int
    state: str  # "open", "closed" or "filtered"
    service: str
    banner: str = ""
    tls: str = ""  # negotiated protocol version, empty when the port does not speak TLS


def _printable(char: str) -> bool:
    return char.isprintable() and char != "�"  # U+FFFD marks undecodable bytes


def _text(line: str) -> str:
    """First printable run of a line, so binary framing around text is dropped."""
    start = next((i for i, c in enumerate(line) if _printable(c)), len(line))
    end = next((i for i in range(start, len(line)) if not _printable(line[i])), len(line))
    return line[start:end].strip()


def clean_banner(data: bytes) -> str:
    """Reduce a raw response to one printable line."""
    lines = [_text(line) for line in data.decode("utf-8", "replace").splitlines()]
    first = next((i for i, line in enumerate(lines) if len(line) >= MIN_BANNER), None)
    if first is None:
        return ""
    banner = lines[first]
    if banner.startswith("HTTP/"):
        for line in lines[first + 1 :]:
            if not line:
                break  # end of the response headers
            if line.lower().startswith("server:"):
                banner += " | " + line.split(":", 1)[1].strip()
                break
    return banner[:MAX_BANNER]


async def read_some(reader: asyncio.StreamReader, wait: float) -> bytes:
    """Return whatever arrives first, or nothing after the wait."""
    try:
        return await asyncio.wait_for(reader.read(1024), wait)
    except (asyncio.TimeoutError, OSError):
        return b""


async def read_response(reader: asyncio.StreamReader, wait: float, limit: int = 65536) -> bytes:
    """Read until the peer closes, the limit is reached or the wait runs out."""
    data = bytearray()

    async def fill() -> None:
        while len(data) < limit:
            chunk = await reader.read(limit - len(data))
            if not chunk:
                return
            data.extend(chunk)

    with suppress(asyncio.TimeoutError, OSError):
        await asyncio.wait_for(fill(), wait)
    return bytes(data)


async def close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with suppress(asyncio.TimeoutError, OSError):
        await asyncio.wait_for(writer.wait_closed(), 1)


async def tls_request(
    target: Target, port: int, request: bytes, timeout: float
) -> tuple[str, bytes] | None:
    """Send a request over TLS. Returns the protocol version and the response."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                target.address, port, ssl=TLS_CONTEXT, server_hostname=target.name
            ),
            timeout,
        )
    except (asyncio.TimeoutError, OSError, ValueError):
        return None
    try:
        version = writer.get_extra_info("ssl_object").version() or "TLS"
        with suppress(OSError):
            writer.write(request)
            await writer.drain()
        return version, await read_response(reader, timeout)
    finally:
        await close(writer)


async def grab_banner(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float
) -> str:
    """Wait for the service to speak first, then fall back to an HTTP probe."""
    data = await read_some(reader, min(timeout, PASSIVE_WAIT))
    if not data:
        try:
            writer.write(HTTP_PROBE)
            await writer.drain()
        except OSError:
            return ""
        data = await read_some(reader, timeout)
    return clean_banner(data)


async def scan_port(
    target: Target, port: int, timeout: float = 1.5, banners: bool = True
) -> PortResult:
    def result(state: str, banner: str = "", tls: str = "") -> PortResult:
        service = identify(port, banner, tls)
        return PortResult(target.name, target.address, port, state, service, banner, tls)

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target.address, port), timeout
        )
    except ConnectionRefusedError:
        return result("closed")
    except (asyncio.TimeoutError, OSError):
        return result("filtered")
    try:
        # A local scan can connect a socket to itself when the kernel picks the
        # scanned port as the source port. Nothing is listening in that case.
        if writer.get_extra_info("sockname") == writer.get_extra_info("peername"):
            return result("closed")
        banner = tls = ""
        if banners and port not in TLS_PORTS:
            banner = await grab_banner(reader, writer, timeout)
        # A silent port or an HTTP 400 often means the service expects TLS.
        if banners and (not banner or banner.startswith("HTTP/") and " 400 " in banner):
            secure = await tls_request(target, port, HTTP_PROBE, timeout)
            if secure:
                tls, banner = secure[0], clean_banner(secure[1])
            elif port in TLS_PORTS:
                banner = await grab_banner(reader, writer, timeout)
        return result("open", banner, tls)
    finally:
        await close(writer)


async def scan(
    targets: list[Target],
    ports: list[int],
    *,
    timeout: float = 1.5,
    concurrency: int = 256,
    banners: bool = True,
) -> list[PortResult]:
    """Scan every port on every target with a fixed number of workers."""
    jobs = ((target, port) for target in targets for port in ports)
    results: list[PortResult] = []

    async def worker() -> None:
        for target, port in jobs:
            results.append(await scan_port(target, port, timeout, banners))

    await asyncio.gather(*(worker() for _ in range(concurrency)))
    order = {target.address: index for index, target in enumerate(targets)}
    return sorted(results, key=lambda r: (order[r.address], r.port))
