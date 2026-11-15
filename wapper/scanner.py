"""Asynchronous TCP connect scanning and banner grabbing."""

from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import dataclass

from wapper.services import identify
from wapper.targets import Target

HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
PASSIVE_WAIT = 0.5  # seconds to wait for a service that speaks first
MAX_BANNER = 120
MIN_BANNER = 4  # shorter fragments are almost always binary protocol noise


@dataclass(frozen=True)
class PortResult:
    host: str
    address: str
    port: int
    state: str  # "open", "closed" or "filtered"
    service: str
    banner: str = ""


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


async def _read(reader: asyncio.StreamReader, wait: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(1024), wait)
    except (asyncio.TimeoutError, OSError):
        return b""


async def grab_banner(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float
) -> str:
    """Wait for the service to speak first, then fall back to an HTTP probe."""
    data = await _read(reader, min(timeout, PASSIVE_WAIT))
    if not data:
        try:
            writer.write(HTTP_PROBE)
            await writer.drain()
        except OSError:
            return ""
        data = await _read(reader, timeout)
    return clean_banner(data)


async def scan_port(
    target: Target, port: int, timeout: float = 1.5, banners: bool = True
) -> PortResult:
    def result(state: str, banner: str = "") -> PortResult:
        return PortResult(
            target.name, target.address, port, state, identify(port, banner), banner
        )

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
        banner = await grab_banner(reader, writer, timeout) if banners else ""
        return result("open", banner)
    finally:
        writer.close()
        with suppress(asyncio.TimeoutError, OSError):
            await asyncio.wait_for(writer.wait_closed(), 1)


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
