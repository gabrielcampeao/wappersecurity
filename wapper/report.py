"""Text and JSON rendering of scan results."""

from __future__ import annotations

import json
from collections import Counter

from wapper import __version__
from wapper.scanner import PortResult
from wapper.vpn import VpnFinding

GREEN, YELLOW, RED, RESET = "\033[32m", "\033[33m", "\033[31m", "\033[0m"
STATE_COLORS = {"open": GREEN, "filtered": YELLOW, "closed": RED}


def paint(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{RESET}" if enabled else text


def _by_host(results: list[PortResult]) -> dict[tuple[str, str], list[PortResult]]:
    hosts: dict[tuple[str, str], list[PortResult]] = {}
    for result in results:
        hosts.setdefault((result.host, result.address), []).append(result)
    return hosts


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _shown(ports: list[PortResult], show_all: bool) -> list[PortResult]:
    return [p for p in ports if show_all or p.state == "open"]


def _banner(port: PortResult) -> str:
    return " | ".join(part for part in (port.tls, port.banner) if part)


def render_text(
    results: list[PortResult],
    elapsed: float,
    show_all: bool = False,
    findings: list[VpnFinding] | None = None,
    color: bool = False,
) -> str:
    """Render a table per host. `findings` is None when VPN detection did not run."""
    hosts = _by_host(results)
    lines = [f"wapper {__version__} scan report", ""]
    for (name, address), ports in hosts.items():
        shown = _shown(ports, show_all)
        vpns = [f for f in findings or [] if f.address == address]
        if not shown and not vpns:
            continue
        lines.append(f"Host: {name}" if name == address else f"Host: {name} ({address})")
        if shown:
            width = max(len("SERVICE"), *(len(p.service) for p in shown))
            lines.append(f"{'PORT':<7}{'STATE':<10}{'SERVICE':<{width + 2}}BANNER")
        for p in shown:
            state = paint(f"{p.state:<10}", STATE_COLORS[p.state], color)
            lines.append(f"{p.port:<7}{state}{p.service:<{width + 2}}{_banner(p)}".rstrip())
        if vpns:
            lines.append(paint("VPN services", GREEN, color))
            width = max(len(f.name) for f in vpns)
            for f in vpns:
                where = f"{f.port}/{f.transport}"
                lines.append(f"  {where:<11}{f.name:<{width + 2}}{f.detail}".rstrip())
        lines.append("")
    states = Counter(r.state for r in results)
    summary = (
        f"Scanned {_count(len(hosts), 'host')} and {_count(len(results), 'port')} "
        f"in {elapsed:.2f}s: "
        f"{states['open']} open, {states['closed']} closed, {states['filtered']} filtered."
    )
    if findings is not None:
        summary += f" {_count(len(findings), 'VPN service')} detected."
    lines.append(summary)
    return "\n".join(lines)


def render_json(
    results: list[PortResult],
    elapsed: float,
    show_all: bool = False,
    findings: list[VpnFinding] | None = None,
) -> str:
    states = Counter(r.state for r in results)
    hosts = []
    for (name, address), ports in _by_host(results).items():
        host = {
            "host": name,
            "address": address,
            "ports": [
                {
                    "port": p.port,
                    "state": p.state,
                    "service": p.service,
                    "tls": p.tls,
                    "banner": p.banner,
                }
                for p in _shown(ports, show_all)
            ],
        }
        if findings is not None:
            host["vpn"] = [
                {"port": f.port, "transport": f.transport, "name": f.name, "detail": f.detail}
                for f in findings
                if f.address == address
            ]
        hosts.append(host)
    report = {
        "scanner": "wapper",
        "version": __version__,
        "elapsed": round(elapsed, 3),
        "summary": {s: states[s] for s in ("open", "closed", "filtered")},
        "hosts": hosts,
    }
    return json.dumps(report, indent=2)
