"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import sys
import time

from wapper import __version__
from wapper.report import render_json, render_text
from wapper.scanner import scan
from wapper.services import COMMON_PORTS, top_ports
from wapper.targets import expand_targets, parse_ports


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
        description="Asynchronous TCP port scanner with banner grabbing.",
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
    parser.add_argument("--quick", action="store_true", help="skip banner grabbing")
    parser.add_argument("--all", action="store_true", help="also list closed and filtered ports")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument("--version", action="version", version=f"wapper {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        ports = parse_ports(args.ports) if args.ports else top_ports(args.top)
        targets = expand_targets(args.targets)
    except ValueError as error:
        parser.error(str(error))

    started = time.monotonic()
    try:
        results = asyncio.run(
            scan(
                targets,
                ports,
                timeout=args.timeout,
                concurrency=args.concurrency,
                banners=not args.quick,
            )
        )
    except KeyboardInterrupt:
        print("wapper: interrupted", file=sys.stderr)
        return 130
    elapsed = time.monotonic() - started

    render = render_json if args.json else render_text
    report = render(results, elapsed, args.all)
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
