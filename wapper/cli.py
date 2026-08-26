"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time

from wapper import __version__
from wapper.report import GREEN, paint, render_json, render_text
from wapper.scanner import scan
from wapper.services import COMMON_PORTS, top_ports
from wapper.targets import expand_targets, parse_ports
from wapper.vpn import VPN_TCP_PORTS, detect_vpn, label_services

LOGO = r"""
 _      ______ _____  ____  ___  _____
| | /| / / __ `/ __ \/ __ \/ _ \/ ___/
| |/ |/ / /_/ / /_/ / /_/ /  __/ /
|__/|__/\__,_/ .___/ .___/\___/_/
            /_/   /_/
"""

QUICK_START = """\
Commands:
  wapper 192.168.1.10                     scan the 100 most common ports
  wapper 192.168.1.0/24 --top 20          scan every host in a network
  wapper example.com -p 22,80,8000-8100   scan chosen ports and ranges
  wapper example.com --vpn                detect VPN services and versions
  wapper 10.0.0.5 -p 1-65535 --quick      scan all ports without banners
  wapper 10.0.0.5 --json -o report.json   save a JSON report
  wapper -h                               show every option
"""


def use_color(stream) -> bool:
    """Color only a real terminal, and respect the NO_COLOR convention."""
    if not stream.isatty() or os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        os.system("")  # switches the Windows console to ANSI escape processing
    return True


def logo(stream) -> str:
    title = f"  TCP port scanner and VPN detector, version {__version__}"
    notice = "  Scan only systems you own or have written permission to test."
    return paint(f"{LOGO}\n{title}", GREEN, use_color(stream)) + f"\n{notice}\n"


def _positive(kind):
    def convert(text: str):
        value = kind(text)
        if not value > 0:  # also rejects NaN
            raise argparse.ArgumentTypeError(f"must be greater than zero: {text}")
        return value

    convert.__name__ = kind.__name__  # argparse uses this in its error message
    return convert


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wapper",
        description="Asynchronous TCP port scanner with banner grabbing and VPN detection.",
        epilog="Scan only systems you own or have written permission to test.",
    )
    parser.add_argument("targets", nargs="+", help="IP address, CIDR block or host name")
    ports = parser.add_mutually_exclusive_group()
    ports.add_argument("-p", "--ports", help='ports to scan, for example "22,80,8000-8100"')
    ports.add_argument(
        "--top",
        type=int,
        default=len(COMMON_PORTS),
        metavar="N",
        help=f"scan the N most common ports (default: {len(COMMON_PORTS)})",
    )
    parser.add_argument(
        "-t", "--timeout", type=_positive(float), default=1.5,
        help="seconds to wait for each connection (default: 1.5)",
    )
    parser.add_argument(
        "-c", "--concurrency", type=_positive(int), default=256,
        help="simultaneous connections (default: 256)",
    )
    parser.add_argument(
        "--vpn", action="store_true",
        help="detect IPsec, OpenVPN, PPTP, SSTP and SSL VPN services",
    )
    parser.add_argument("--quick", action="store_true", help="skip banner grabbing")
    parser.add_argument("--all", action="store_true", help="also list closed and filtered ports")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument("-q", "--quiet", action="store_true", help="do not print the logo")
    parser.add_argument("--version", action="version", version=f"wapper {__version__}")
    return parser


async def _run(args, targets, ports):
    results = await scan(
        targets, ports, timeout=args.timeout, concurrency=args.concurrency, banners=not args.quick
    )
    if not args.vpn:
        return results, None
    findings = await detect_vpn(
        targets, results, timeout=args.timeout, concurrency=args.concurrency
    )
    return label_services(results, findings), findings


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        print(logo(sys.stdout))
        print(QUICK_START, end="")
        return 0

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.vpn and args.quick:
        parser.error("--vpn needs banners, so it cannot be combined with --quick")
    try:
        ports = parse_ports(args.ports) if args.ports else top_ports(args.top)
        targets = expand_targets(args.targets)
    except ValueError as error:
        parser.error(str(error))
    if args.vpn:
        ports = sorted({*ports, *VPN_TCP_PORTS})

    # The logo goes to stderr so that piped and redirected reports stay clean.
    if not args.quiet and sys.stderr.isatty():
        print(logo(sys.stderr), file=sys.stderr)

    started = time.monotonic()
    try:
        results, findings = asyncio.run(_run(args, targets, ports))
    except KeyboardInterrupt:
        print("wapper: interrupted", file=sys.stderr)
        return 130
    elapsed = time.monotonic() - started

    if args.json:
        report = render_json(results, elapsed, args.all, findings)
    else:
        color = not args.output and use_color(sys.stdout)
        report = render_text(results, elapsed, args.all, findings, color)
    if not args.output:
        print(report)
        return 0
    try:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report + "\n")
    except OSError as error:
        print(f"wapper: cannot write {args.output}: {error.strerror}", file=sys.stderr)
        return 1
    print(f"wapper: report written to {args.output}", file=sys.stderr)
    return 0
