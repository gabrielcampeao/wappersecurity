"""A closer look at web servers: page title, redirect, software and transport security."""

from __future__ import annotations

import asyncio
import html
import re

from wapper import __version__
from wapper.notes import Note
from wapper.scanner import PortResult, close, read_response, safe, tls_request
from wapper.targets import Target

MAX_TITLE = 70
REQUEST = (
    "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: wapper/{version}\r\n"
    "Accept: */*\r\nConnection: close\r\n\r\n"
)


async def fetch(target: Target, port: int, secure: bool, timeout: float) -> str:
    """Request the front page and return the raw response, or nothing."""
    request = REQUEST.format(host=target.name, version=__version__).encode("ascii", "replace")
    if secure:
        reply = await tls_request(target, port, request, timeout)
        return reply[1].decode("utf-8", "replace") if reply else ""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target.address, port), timeout
        )
    except (asyncio.TimeoutError, OSError):
        return ""
    try:
        writer.write(request)
        await writer.drain()
        return (await read_response(reader, timeout)).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        await close(writer)


def _header(head: str, name: str) -> str:
    found = re.search(rf"(?im)^{re.escape(name)}:[ \t]*(.*?)[ \t]*$", head)
    return safe(found.group(1)) if found else ""


def describe(response: str, secure: bool) -> tuple[str, list[tuple[str, str]]]:
    """Summarize a response as one line and judge it. Returns (line, findings)."""
    head, _, body = response.partition("\r\n\r\n")
    status = re.match(r"HTTP/1\.[01] (\d{3})", head)
    if not status:
        return "", []
    parts = []
    title = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
    if title:
        text = safe(" ".join(html.unescape(title.group(1)).split()), MAX_TITLE)
        if text:
            parts.append(f'title: "{text}"')
    location = _header(head, "Location")
    if location and status.group(1).startswith("3"):
        parts.append(f"redirects to: {location}")
    powered = _header(head, "X-Powered-By")
    if powered:
        parts.append(f"powered by: {powered}")
    findings = []
    if secure and not _header(head, "Strict-Transport-Security"):
        text = "HTTPS without Strict-Transport-Security; browsers may still be sent to plain HTTP"
        findings.append(("low", text))
    return ", ".join(parts), findings


async def inspect(result: PortResult, timeout: float = 1.5) -> tuple[str, list[Note]]:
    """Detail line and findings for one open port that speaks HTTP."""
    target = Target(result.host, result.address)
    secure = bool(result.tls)
    line, findings = describe(await fetch(target, result.port, secure, timeout), secure)
    where = f"{result.port}/tcp"
    return line, [Note(result.address, where, severity, text) for severity, text in findings]
