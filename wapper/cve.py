"""Known vulnerabilities of the software versions that banners name.

The data comes from the public CVE database of Shodan (cvedb.shodan.io), which needs
no key. A query carries a product name and a version, never the address of the target.
"""

from __future__ import annotations

import asyncio
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from wapper import __version__
from wapper.notes import BACKPORT_CAVEAT, Note
from wapper.scanner import PortResult

API = "https://cvedb.shodan.io/cves?"
SHOWN = 3  # vulnerabilities named in a finding
# shortcut: the service publishes no rate limit, so a run asks about at most this many
# different versions. Raise it, or mirror the data, if scans of large networks need more.
MAX_QUERIES = 20

VERSION = r"(\d+(?:\.\d+)+)"
# (pattern that captures the version, name in the report, vendor:product of its CPE name).
PRODUCTS = (
    (rf"OpenSSH_{VERSION}", "OpenSSH", "openbsd:openssh"),
    (rf"dropbear_{VERSION}", "Dropbear SSH", "dropbear_ssh_project:dropbear_ssh"),
    (rf"Apache/{VERSION}", "Apache httpd", "apache:http_server"),
    (rf"nginx/{VERSION}", "nginx", "f5:nginx"),
    (rf"openresty/{VERSION}", "OpenResty", "openresty:openresty"),
    (rf"lighttpd/{VERSION}", "lighttpd", "lighttpd:lighttpd"),
    (rf"Jetty\({VERSION}", "Jetty", "eclipse:jetty"),
    (r"OpenSSL/(\d+\.\d+\.\d+[a-z]*)", "OpenSSL", "openssl:openssl"),
    (rf"PHP/{VERSION}", "PHP", "php:php"),
    (rf"vsFTPd {VERSION}", "vsFTPd", "vsftpd_project:vsftpd"),
    (rf"ProFTPD {VERSION}", "ProFTPD", "proftpd:proftpd"),
    (rf"Exim {VERSION}", "Exim", "exim:exim"),
    (rf"{VERSION}-MariaDB", "MariaDB", "mariadb:mariadb"),
)


@dataclass(frozen=True)
class Summary:
    total: int
    exploited: int  # listed as exploited in the wild (CISA KEV)
    top: tuple[tuple[str, float], ...]  # (identifier, CVSS score), most likely exploited first


def products(text: str) -> list[tuple[str, str, str]]:
    """Software named in a banner, as (name, CPE vendor:product, version)."""
    found = []
    for pattern, name, cpe in PRODUCTS:
        match = re.search(pattern, text)
        if match:
            found.append((name, cpe, match.group(1)))
    return found


def _get(cpe: str, version: str, timeout: float, **options) -> dict | None:
    """One query. None means the database has nothing, {} that it could not be asked."""
    query = urllib.parse.urlencode({"cpe23": f"cpe:2.3:a:{cpe}:{version}", **options})
    request = urllib.request.Request(API + query, headers={"User-Agent": f"wapper/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            document = json.loads(response.read(1 << 20))
    except urllib.error.HTTPError as error:
        return None if error.code == 404 else {}
    except (OSError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def _score(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def summarize(count: dict, exploited: dict | None, ranked: dict) -> Summary | None:
    """Build a summary from the three answers of the database. None when they make no sense."""
    total = count.get("total")
    entries = ranked.get("cves")
    if not isinstance(total, int) or total < 1 or not isinstance(entries, list):
        return None
    top = []
    for entry in entries[:SHOWN]:
        identifier = entry.get("cve_id") if isinstance(entry, dict) else None
        if isinstance(identifier, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier):
            top.append((identifier, _score(entry.get("cvss"))))
    known = (exploited or {}).get("total")
    return Summary(total, known if isinstance(known, int) else 0, tuple(top))


def lookup(cpe: str, version: str, timeout: float = 8.0) -> Summary | None:
    """Vulnerabilities recorded for one version of one product."""
    count = _get(cpe, version, timeout, count="true")
    if count is None and version.count(".") > 1:
        # The database files 6.6.1 under 6.6 when it has no entry for the patch release.
        version = version.rsplit(".", 1)[0]
        count = _get(cpe, version, timeout, count="true")
    if not count:
        return None
    exploited = _get(cpe, version, timeout, count="true", is_kev="true")
    ranked = _get(cpe, version, timeout, sort_by_epss="true", limit=str(SHOWN))
    return summarize(count, exploited, ranked or {})


def describe(name: str, version: str, summary: Summary) -> tuple[str, str]:
    """Turn a summary into (severity, finding)."""
    plural = "CVE" if summary.total == 1 else "CVEs"
    text = f"{name} {version} has {summary.total} known {plural}"
    if summary.exploited:
        text += f", {summary.exploited} exploited in the wild"
    if summary.top:
        named = ", ".join(f"{cve} (CVSS {score:.1f})" if score else cve for cve, score in summary.top)
        text += f". Most likely to be exploited: {named}"
    worst = max((score for _, score in summary.top), default=0.0)
    severity = "high" if summary.exploited else "medium" if worst >= 7 else "low"
    return severity, f"{text}; {BACKPORT_CAVEAT}"


async def find(results: list[PortResult]) -> tuple[list[Note], set[tuple[str, int]]]:
    """Look up every version the open ports name.

    Returns the findings and the ports the database answered for, so that the built in
    list of flaws is only used where the database had nothing to say.
    """
    wanted: dict[tuple[str, int], list[tuple[str, str, str]]] = {}
    for result in results:
        if result.state == "open":
            named = products(f"{result.banner} {result.http}")
            if named:
                wanted[result.address, result.port] = named
    versions = list(dict.fromkeys((cpe, version) for named in wanted.values() for _, cpe, version in named))
    loop = asyncio.get_running_loop()
    answers = await asyncio.gather(
        *(loop.run_in_executor(None, lookup, cpe, version) for cpe, version in versions[:MAX_QUERIES])
    )
    known = dict(zip(versions, answers))
    notes, covered = [], set()
    for (address, port), named in wanted.items():
        for name, cpe, version in named:
            summary = known.get((cpe, version))
            if summary:
                severity, text = describe(name, version, summary)
                notes.append(Note(address, f"{port}/tcp", severity, text))
                covered.add((address, port))
    return notes, covered
