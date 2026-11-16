"""Asynchronous TCP connect scanning and banner grabbing."""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import signal
import socket
import ssl
import struct
from contextlib import suppress
from dataclasses import dataclass

from wapper.cert import Certificate, parse_certificate
from wapper.services import identify
from wapper.targets import Target

HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
PASSIVE_WAIT = 0.5  # seconds to wait for a service that speaks first
MAX_BANNER = 120
MIN_BANNER = 4  # shorter fragments are almost always binary protocol noise
DISCOVERY_PORTS = (22, 80, 443, 445, 3389)  # an answer of any kind shows the host is up
PARALLEL_MIN_JOBS = 20000  # below this, starting processes costs more than it saves
MAX_WORKERS = 8
CHUNK = 2048  # connections handed to a worker process at a time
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
    cert: Certificate | None = None
    http: str = ""  # page title, redirect and software of a web server


def _printable(char: str) -> bool:
    return char.isprintable() and char != "�"  # U+FFFD marks undecodable bytes


def safe(text: str, limit: int = 200) -> str:
    """Drop control characters, so text from a server cannot inject terminal escapes."""
    return "".join(c for c in text if _printable(c)).strip()[:limit]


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
) -> tuple[str, bytes, bytes] | None:
    """Send a request over TLS. Returns the protocol version, the response and the certificate."""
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
        session = writer.get_extra_info("ssl_object")
        version = session.version() or "TLS"
        certificate = session.getpeercert(True) or b""
        with suppress(OSError):
            writer.write(request)
            await writer.drain()
        return version, await read_response(reader, timeout), certificate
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
    def result(state: str, banner: str = "", tls: str = "", cert=None) -> PortResult:
        service = identify(port, banner, tls)
        return PortResult(target.name, target.address, port, state, service, banner, tls, cert)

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
        cert = None
        if banners and port not in TLS_PORTS:
            banner = await grab_banner(reader, writer, timeout)
        # A silent port or an HTTP 400 often means the service expects TLS.
        if banners and (not banner or banner.startswith("HTTP/") and " 400 " in banner):
            secure = await tls_request(target, port, HTTP_PROBE, timeout)
            if secure:
                tls, banner = secure[0], clean_banner(secure[1])
                cert = parse_certificate(secure[2])
            elif port in TLS_PORTS:
                banner = await grab_banner(reader, writer, timeout)
        return result("open", banner, tls, cert)
    finally:
        await close(writer)


async def scan(
    targets: list[Target],
    ports: list[int],
    *,
    timeout: float = 1.5,
    concurrency: int = 256,
    banners: bool = True,
    progress=None,
) -> list[PortResult]:
    """Scan every port on every target with a fixed number of workers.

    `progress`, when given, is called with the number of ports finished so far.
    """
    jobs = ((target, port) for target in targets for port in ports)
    results: list[PortResult] = []

    async def worker() -> None:
        for target, port in jobs:
            results.append(await scan_port(target, port, timeout, banners))
            if progress:
                progress(len(results))

    await asyncio.gather(*(worker() for _ in range(concurrency)))
    order = {target.address: index for index, target in enumerate(targets)}
    return sorted(results, key=lambda r: (order[r.address], r.port))


def _echo_request(v6: bool) -> bytes:
    """ICMP echo request. The kernel sets the identifier, and the IPv6 checksum."""
    packet = struct.pack("!BBHHH", 128 if v6 else 8, 0, 0, 0, 1)
    total = sum(struct.unpack("!4H", packet))
    total = (total >> 16) + (total & 0xFFFF)
    return packet[:2] + struct.pack("!H", ~total & 0xFFFF) + packet[4:]


async def ping(address: str, timeout: float) -> bool:
    """ICMP echo without root, on systems that allow datagram ICMP sockets (Linux, macOS)."""
    v6 = ":" in address
    family = socket.AF_INET6 if v6 else socket.AF_INET
    protocol = socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM, protocol)
    except OSError:
        return False  # not permitted here: the TCP probes decide alone
    with sock:
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        try:
            sock.connect((address, 0))  # a datagram socket connects at once, without waiting
            await loop.sock_sendall(sock, _echo_request(v6))
            await asyncio.wait_for(loop.sock_recv(sock, 64), timeout)
            return True
        except (asyncio.TimeoutError, OSError):
            return False


async def is_up(target: Target, timeout: float) -> bool:
    """A host is up when it answers a ping, or accepts or refuses one of a few connections."""
    probes = [scan_port(target, port, timeout, banners=False) for port in DISCOVERY_PORTS]
    answers = await asyncio.gather(ping(target.address, timeout), *probes)
    return bool(answers[0]) or any(result.state != "filtered" for result in answers[1:])


async def discover(
    targets: list[Target], *, timeout: float = 1.5, concurrency: int = 256
) -> list[Target]:
    """Return the targets that are up, in their original order."""
    limit = asyncio.Semaphore(max(1, concurrency // (len(DISCOVERY_PORTS) + 1)))

    async def check(target: Target) -> bool:
        async with limit:
            return await is_up(target, timeout)

    up = await asyncio.gather(*(check(target) for target in targets))
    return [target for target, answered in zip(targets, up) if answered]


def worker_count(jobs: int, concurrency: int) -> int:
    """Processes worth using for a scan: one unless it is large and has cores to spread over."""
    if jobs < PARALLEL_MIN_JOBS:
        return 1
    return max(1, min(os.cpu_count() or 1, MAX_WORKERS, concurrency // 32))


def _chunks(targets: list[Target], ports: list[int]):
    """Cut the scan into pieces of about CHUNK connections."""
    if len(ports) >= CHUNK:
        for target in targets:
            for start in range(0, len(ports), CHUNK):
                yield [target], ports[start : start + CHUNK]
    else:
        step = max(1, CHUNK // len(ports))
        for start in range(0, len(targets), step):
            yield targets[start : start + step], ports


def _ignore_interrupt() -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C is handled by the parent


def _scan_chunk(job) -> list[PortResult]:
    targets, ports, timeout, concurrency, banners = job
    return asyncio.run(scan(targets, ports, timeout=timeout, concurrency=concurrency, banners=banners))


def scan_parallel(
    targets: list[Target],
    ports: list[int],
    *,
    timeout: float = 1.5,
    concurrency: int = 256,
    banners: bool = True,
    workers: int = 2,
    progress=None,
) -> list[PortResult]:
    """Scan with several processes, because one Python process uses one core.

    The connection limit is shared out, so the total stays at `concurrency`.
    """
    share = max(1, concurrency // workers)
    jobs = [(group, part, timeout, share, banners) for group, part in _chunks(targets, ports)]
    results: list[PortResult] = []
    # Leaving the block terminates the workers, which is what Ctrl+C needs.
    with multiprocessing.Pool(workers, _ignore_interrupt) as pool:
        for found in pool.imap_unordered(_scan_chunk, jobs):
            results += found
            if progress:
                progress(len(results))
    order = {target.address: index for index, target in enumerate(targets)}
    return sorted(results, key=lambda r: (order[r.address], r.port))
