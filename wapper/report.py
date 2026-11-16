"""Text and JSON rendering of scan results."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict

from wapper import __version__
from wapper.hostinfo import HostInfo
from wapper.notes import Note
from wapper.scanner import PortResult
from wapper.vpn import VpnFinding

GREEN, YELLOW, RED, RESET = "\033[32m", "\033[33m", "\033[31m", "\033[0m"
STATE_COLORS = {"open": GREEN, "filtered": YELLOW, "closed": RED}
SEVERITY_COLORS = {"high": RED, "medium": YELLOW, "low": "", "info": ""}
SHOWN_NAMES = 4  # certificate names printed before the rest is counted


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


def _certificate(port: PortResult) -> str:
    cert = port.cert
    names = [name for name in cert.names if name != cert.subject]
    text = f"cert: {cert.subject or '(no name)'}, issuer: {cert.issuer or '(no name)'}"
    text += f", expires: {cert.expires}"
    if names:
        text += ", names: " + ", ".join(names[:SHOWN_NAMES])
        if len(names) > SHOWN_NAMES:
            text += f" (+{len(names) - SHOWN_NAMES} more)"
    return text


def render_text(
    results: list[PortResult],
    elapsed: float,
    show_all: bool = False,
    findings: list[VpnFinding] | None = None,
    color: bool = False,
    notes: list[Note] | None = None,
    info: dict[str, HostInfo] | None = None,
    down: int = 0,
) -> str:
    """Render a table per host. `findings` and `notes` are None when detection did not run.

    `down` counts the hosts that discovery left out of the scan.
    """
    hosts = _by_host(results)
    lines = [f"wapper {__version__} scan report", ""]
    for (name, address), ports in hosts.items():
        shown = _shown(ports, show_all)
        vpns = [f for f in findings or [] if f.address == address]
        if not shown and not vpns:
            continue
        lines.append(f"Host: {name}" if name == address else f"Host: {name} ({address})")
        about = (info or {}).get(address) or HostInfo()
        labels = (("rDNS", about.rdns), ("Network", about.network), ("Hosting", about.provider))
        lines += [f"  {label}: {value}" for label, value in labels if value and value != name]
        if shown:
            width = max(len("SERVICE"), *(len(p.service) for p in shown))
            lines.append(f"{'PORT':<7}{'STATE':<10}{'SERVICE':<{width + 2}}BANNER")
        for p in shown:
            state = paint(f"{p.state:<10}", STATE_COLORS[p.state], color)
            lines.append(f"{p.port:<7}{state}{p.service:<{width + 2}}{_banner(p)}".rstrip())
            if p.http:
                lines.append(f"{'':<7}{p.http}")
            if p.cert:
                lines.append(f"{'':<7}{_certificate(p)}")
        if vpns:
            lines.append(paint("VPN services", GREEN, color))
            width = max(len(f.name) for f in vpns)
            for f in vpns:
                where = f"{f.port}/{f.transport}"
                lines.append(f"  {where:<11}{f.name:<{width + 2}}{f.detail}".rstrip())
        found = [n for n in notes or [] if n.address == address]
        if found:
            lines.append(paint("Findings", YELLOW, color))
            for n in found:
                level = paint(f"{n.severity:<8}", SEVERITY_COLORS[n.severity], color)
                lines.append(f"  {level}{n.where:<11}{n.text}")
        lines.append("")
    states = Counter(r.state for r in results)
    summary = (
        f"Scanned {_count(len(hosts), 'host')} and {_count(len(results), 'port')} "
        f"in {elapsed:.2f}s: "
        f"{states['open']} open, {states['closed']} closed, {states['filtered']} filtered."
    )
    if findings is not None:
        summary += f" {_count(len(findings), 'VPN service')} detected."
    if notes is not None:
        summary += f" {_count(len(notes), 'finding')}."
    lines.append(summary)
    if down:
        verb = "host did" if down == 1 else "hosts did"
        lines.append(f"{down} {verb} not answer and were not scanned. Use -Pn to scan them anyway.")
    return "\n".join(lines)


def render_json(
    results: list[PortResult],
    elapsed: float,
    show_all: bool = False,
    findings: list[VpnFinding] | None = None,
    notes: list[Note] | None = None,
    info: dict[str, HostInfo] | None = None,
    down: int = 0,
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
                    **({"http": p.http} if p.http else {}),
                    **({"cert": asdict(p.cert)} if p.cert else {}),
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
        if info is not None:
            host.update(asdict(info.get(address) or HostInfo()))
        if notes is not None:
            host["findings"] = [
                {"severity": n.severity, "where": n.where, "text": n.text}
                for n in notes
                if n.address == address
            ]
        hosts.append(host)
    report = {
        "scanner": "wapper",
        "version": __version__,
        "elapsed": round(elapsed, 3),
        "summary": {s: states[s] for s in ("open", "closed", "filtered")},
        "hosts_down": down,
        "hosts": hosts,
    }
    return json.dumps(report, indent=2)
