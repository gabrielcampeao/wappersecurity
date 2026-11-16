"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import os
import socket
import sys
import time

from wapper import __version__, cve
from wapper.hostinfo import lookup
from wapper.notes import collect
from wapper.report import GREEN, paint, render_json, render_text
from wapper.scanner import discover, scan, scan_parallel, worker_count
from wapper.services import COMMON_PORTS, top_ports
from wapper.ssh import audit_ssh
from wapper.targets import Target, expand_targets, parse_ports, read_targets
from wapper.vpn import VPN_TCP_PORTS, detect_vpn, label_services
from wapper.web import inspect

FAST_PORTS = 20
# -T level -> (seconds to wait for each connection, simultaneous connections), as in nmap:
# 0 is the slowest and quietest, 3 the default, 5 the most aggressive.
TIMING = {0: (10.0, 1), 1: (5.0, 16), 2: (3.0, 64), 3: (1.5, 256), 4: (1.0, 512), 5: (0.5, 1024)}
RESERVED_FILES = 64  # descriptors left for the interpreter, DNS and the report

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
  wapper 192.168.1.0/24 -F                scan the top 20 ports of a network
  wapper example.com -p 22,80,8000-8100   scan chosen ports and ranges
  wapper 10.0.0.5 -p- -T4                 scan all 65535 ports, faster
  wapper 10.0.0.5 -p- --quick             only find open ports, no detection
  wapper -iL targets.txt --json -o r.json scan a list and save a JSON report
  wapper -h                               show every option

SSH, TLS, VPN and hosting provider detection run on their own for every scan.
"""


def use_color(stream) -> bool:
    """Color only a real terminal, and respect the NO_COLOR convention."""
    if not stream.isatty() or os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        os.system("")  # switches the Windows console to ANSI escape processing
    return True


def logo(stream) -> str:
    title = f"  TCP port scanner with SSH, TLS, VPN and hosting detection, version {__version__}"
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
        description=(
            "Asynchronous TCP port scanner. Every scan also grabs banners, audits SSH and "
            "TLS, detects VPN services and names the hosting provider, unless --quick is given."
        ),
        epilog="Scan only systems you own or have written permission to test.",
    )
    parser.add_argument("targets", nargs="*", help="IP address, CIDR block or host name")
    parser.add_argument("-iL", dest="target_file", metavar="FILE", help="read targets from FILE")
    family = parser.add_mutually_exclusive_group()
    family.add_argument(
        "-4", dest="family", action="store_const", const=socket.AF_INET, default=0,
        help="resolve host names to IPv4 only",
    )
    family.add_argument(
        "-6", dest="family", action="store_const", const=socket.AF_INET6,
        help="resolve host names to IPv6 only",
    )
    ports = parser.add_mutually_exclusive_group()
    ports.add_argument(
        "-p", "--ports", help='ports to scan, for example "22,80,8000-8100", or "-p-" for all'
    )
    ports.add_argument(
        "-F", "--fast", dest="top", action="store_const", const=FAST_PORTS,
        help=f"scan only the {FAST_PORTS} most common ports",
    )
    ports.add_argument(
        "--top",
        type=int,
        default=len(COMMON_PORTS),
        metavar="N",
        help=f"scan the N most common ports (default: {len(COMMON_PORTS)})",
    )
    parser.add_argument(
        "-T", dest="timing", type=int, choices=sorted(TIMING), default=3, metavar="0-5",
        help="timing template, from 0 (slow and quiet) to 5 (fast and noisy) (default: 3)",
    )
    parser.add_argument(
        "-t", "--timeout", type=_positive(float),
        help="seconds to wait for each connection (default: 1.5, set by -T)",
    )
    parser.add_argument(
        "-c", "--concurrency", type=_positive(int),
        help="simultaneous connections (default: 256, set by -T)",
    )
    parser.add_argument(
        "--vpn", action="store_true",
        help="also scan the usual VPN ports (VPN detection itself always runs)",
    )
    parser.add_argument(
        "--quick", action="store_true",
        help="only find open ports: no banners and no SSH, TLS, VPN or hosting detection",
    )
    parser.add_argument(
        "-Pn", dest="no_discovery", action="store_true",
        help="scan every host, also those that look down (discovery runs for two or more hosts)",
    )
    parser.add_argument(
        "--no-lookup", action="store_true",
        help="send nothing to third parties: no address registry (RDAP) and no CVE database",
    )
    parser.add_argument("--all", action="store_true", help="also list closed and filtered ports")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument("-q", "--quiet", action="store_true", help="do not print the logo")
    parser.add_argument("--version", action="version", version=f"wapper {__version__}")
    parser.set_defaults(top=len(COMMON_PORTS))  # -F shares the destination and would unset it
    return parser


def _file_limit(concurrency: int) -> int:
    """Keep the connection count under the open file limit, raising the limit when allowed."""
    try:
        import resource  # not available on Windows
    except ImportError:
        return concurrency
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = concurrency + RESERVED_FILES
    if soft != resource.RLIM_INFINITY and soft < wanted:
        try:
            new = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (new, hard))
            soft = new
        except (ValueError, OSError):
            pass
    if soft == resource.RLIM_INFINITY or soft >= wanted:
        return concurrency
    return max(1, soft - RESERVED_FILES)


def _progress(total: int):
    """Counter on stderr for long scans. Returns None when stderr is not a terminal."""
    if not sys.stderr.isatty():
        return None
    last = [time.monotonic()]

    def show(done: int) -> None:
        now = time.monotonic()
        if done == total:
            print("\r\033[K", end="", file=sys.stderr, flush=True)  # erase the counter
        elif now - last[0] >= 0.5:
            last[0] = now
            share = 100 * done // total
            print(f"\r  {done}/{total} ports ({share}%)", end="", file=sys.stderr, flush=True)

    return show


def _scan(args, targets, ports):
    """Find the open ports, with several processes when the scan is large enough."""
    if not targets:
        return []
    jobs = len(targets) * len(ports)
    options = dict(
        timeout=args.timeout, concurrency=args.concurrency, banners=not args.quick,
        progress=None if args.quiet else _progress(jobs),
    )
    workers = worker_count(jobs, args.concurrency)
    if workers > 1:
        try:
            return scan_parallel(targets, ports, workers=workers, **options)
        except (OSError, ImportError):
            pass  # no processes on this platform: one process still does the job
    return asyncio.run(scan(targets, ports, **options))


async def _detect(args, targets, results):
    """Run every detection. Returns (results, VPN findings, notes, host info)."""
    findings = await detect_vpn(
        targets, results, timeout=args.timeout, concurrency=args.concurrency
    )
    results = label_services(results, findings)

    limit = asyncio.Semaphore(args.concurrency)

    async def audit(result):
        async with limit:
            return await audit_ssh(Target(result.host, result.address), result.port, args.timeout)

    async def look(result):
        async with limit:
            return await inspect(result, args.timeout)

    is_open = [r for r in results if r.state == "open"]
    servers = [r for r in is_open if r.banner.startswith("SSH-")]
    sites = [r for r in is_open if r.banner.startswith("HTTP/")]
    audits = await asyncio.gather(*(audit(r) for r in servers))
    pages = await asyncio.gather(*(look(r) for r in sites))
    lines = {(r.address, r.port): line for r, (line, _) in zip(sites, pages)}
    results = [
        dataclasses.replace(r, http=lines.get((r.address, r.port), "")) for r in results
    ]
    extra = [note for found in audits for note in found]
    extra += [note for _, found in pages for note in found]
    covered = set()
    if not args.no_lookup:
        known, covered = await cve.find(results)
        extra += known
    notes = collect(results, findings, extra, covered)

    # Only hosts that answered are worth describing.
    alive = {r.address for r in results if r.state == "open"} | {f.address for f in findings}
    info = await lookup([t for t in targets if t.address in alive], online=not args.no_lookup)
    return results, findings, notes, info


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
        specs = args.targets + (read_targets(args.target_file) if args.target_file else [])
    except (OSError, UnicodeError) as error:
        parser.error(f"cannot read {args.target_file}: {getattr(error, 'strerror', None) or error}")
    if not specs:
        parser.error("no targets given")
    try:
        ports = parse_ports(args.ports) if args.ports else top_ports(args.top)
        targets = expand_targets(specs, args.family)
    except ValueError as error:
        parser.error(str(error))
    timeout, concurrency = TIMING[args.timing]
    args.timeout = args.timeout or timeout
    args.concurrency = _file_limit(args.concurrency or concurrency)
    if args.vpn:
        ports = sorted({*ports, *VPN_TCP_PORTS})

    # The logo goes to stderr so that piped and redirected reports stay clean.
    if not args.quiet and sys.stderr.isatty():
        print(logo(sys.stderr), file=sys.stderr)

    started = time.monotonic()
    findings = notes = info = None
    down = 0
    try:
        if len(targets) > 1 and not args.no_discovery:
            up = asyncio.run(discover(targets, timeout=args.timeout, concurrency=args.concurrency))
            down, targets = len(targets) - len(up), up
        results = _scan(args, targets, ports)
        if not args.quick:
            results, findings, notes, info = asyncio.run(_detect(args, targets, results))
    except KeyboardInterrupt:
        print("wapper: interrupted", file=sys.stderr)
        return 130
    elapsed = time.monotonic() - started

    if args.json:
        report = render_json(results, elapsed, args.all, findings, notes, info, down)
    else:
        color = not args.output and use_color(sys.stdout)
        report = render_text(results, elapsed, args.all, findings, color, notes, info, down)
    if not args.output:
        try:
            print(report)
            sys.stdout.flush()
        except BrokenPipeError:
            # The reader left early, as in "wapper ... | head". Point stdout at nothing
            # so the interpreter does not fail again when it flushes on exit.
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return 141  # 128 + SIGPIPE, what a shell reports for this
        return 0
    try:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report + "\n")
    except OSError as error:
        print(f"wapper: cannot write {args.output}: {error.strerror}", file=sys.stderr)
        return 1
    print(f"wapper: report written to {args.output}", file=sys.stderr)
    return 0
