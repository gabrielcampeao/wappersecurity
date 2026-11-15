"""Text and JSON rendering of scan results."""

from __future__ import annotations

import json
from collections import Counter

from wapper import __version__
from wapper.scanner import PortResult


def _by_host(results: list[PortResult]) -> dict[tuple[str, str], list[PortResult]]:
    hosts: dict[tuple[str, str], list[PortResult]] = {}
    for result in results:
        hosts.setdefault((result.host, result.address), []).append(result)
    return hosts


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _shown(ports: list[PortResult], show_all: bool) -> list[PortResult]:
    return [p for p in ports if show_all or p.state == "open"]


def render_text(results: list[PortResult], elapsed: float, show_all: bool = False) -> str:
    hosts = _by_host(results)
    lines = [f"wapper {__version__} scan report", ""]
    for (name, address), ports in hosts.items():
        shown = _shown(ports, show_all)
        if not shown:
            continue
        title = name if name == address else f"{name} ({address})"
        width = max(len("SERVICE"), *(len(p.service) for p in shown))
        lines.append(f"Host: {title}")
        lines.append(f"{'PORT':<7}{'STATE':<10}{'SERVICE':<{width + 2}}BANNER")
        for p in shown:
            row = f"{p.port:<7}{p.state:<10}{p.service:<{width + 2}}{p.banner}"
            lines.append(row.rstrip())
        lines.append("")
    states = Counter(r.state for r in results)
    lines.append(
        f"Scanned {_count(len(hosts), 'host')} and {_count(len(results), 'port')} "
        f"in {elapsed:.2f}s: "
        f"{states['open']} open, {states['closed']} closed, {states['filtered']} filtered."
    )
    return "\n".join(lines)


def render_json(results: list[PortResult], elapsed: float, show_all: bool = False) -> str:
    states = Counter(r.state for r in results)
    report = {
        "scanner": "wapper",
        "version": __version__,
        "elapsed": round(elapsed, 3),
        "summary": {s: states[s] for s in ("open", "closed", "filtered")},
        "hosts": [
            {
                "host": name,
                "address": address,
                "ports": [
                    {"port": p.port, "state": p.state, "service": p.service, "banner": p.banner}
                    for p in _shown(ports, show_all)
                ],
            }
            for (name, address), ports in _by_host(results).items()
        ],
    }
    return json.dumps(report, indent=2)
