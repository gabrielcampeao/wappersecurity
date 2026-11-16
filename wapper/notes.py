"""Security findings drawn from what the scan already observed."""

from __future__ import annotations

import re
from dataclasses import dataclass

from wapper.scanner import PortResult
from wapper.vpn import VpnFinding

SEVERITIES = ("high", "medium", "low", "info")
OLD_TLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
EXPIRY_WARNING_DAYS = 30

# Service name -> (severity, finding) for a port that is open.
SERVICE_NOTES = {
    "telnet": ("high", "Telnet sends logins and data in clear text"),
    "ftp": ("medium", "FTP sends logins and data in clear text"),
    "docker": ("high", "Docker API without TLS gives root on the host to anyone who reaches it"),
    "exec": ("high", "rexec is a legacy remote shell without encryption"),
    "login": ("high", "rlogin is a legacy remote shell without encryption"),
    "shell": ("high", "rsh is a legacy remote shell without encryption"),
    "redis": ("medium", "Redis is reachable; confirm it requires authentication"),
    "mongodb": ("medium", "MongoDB is reachable; confirm it requires authentication"),
    "elasticsearch": ("medium", "Elasticsearch is reachable; confirm it requires authentication"),
    "memcached": ("medium", "memcached is reachable and has no authentication by default"),
    "etcd": ("medium", "etcd is reachable; confirm it requires client certificates"),
    "couchdb": ("medium", "CouchDB is reachable; confirm it requires authentication"),
    "smb": ("low", "SMB is exposed; it should not be reachable from untrusted networks"),
    "rdp": ("low", "RDP is exposed; confirm network level authentication and a VPN in front"),
    "vnc": ("low", "VNC is exposed; confirm it requires a password and encryption"),
}


# (pattern that captures the version in a banner, first affected, first fixed, problem).
# Only flaws that are well documented and serious enough to check by hand.
VERSION_NOTES = (
    (r"OpenSSH_(\d+\.\d+)", (8, 5), (9, 8),
     "CVE-2024-6387 (regreSSHion), remote code execution on glibc Linux"),
    (r"OpenSSH_(\d+\.\d+)", (2, 3), (7, 8), "CVE-2018-15473, user name enumeration"),
    (r"Apache/(2\.4\.\d+)", (2, 4, 49), (2, 4, 51),
     "CVE-2021-41773 and CVE-2021-42013, path traversal and remote code execution"),
    (r"vsFTPd (\d+\.\d+\.\d+)", (2, 3, 4), (2, 3, 5), "CVE-2011-2523, a backdoored release"),
    (r"ProFTPD (\d+\.\d+\.\d+)(?![\w.])", (1, 3, 5), (1, 3, 6),
     "CVE-2015-3306, file copy without authentication through mod_copy"),
    (r"Exim (\d+\.\d+)", (4, 87), (4, 92), "CVE-2019-10149, remote command execution"),
)
BACKPORT_CAVEAT = "distributions often patch without changing the version, so confirm it"


@dataclass(frozen=True)
class Note:
    address: str
    where: str  # "22/tcp", "500/udp"
    severity: str  # one of SEVERITIES
    text: str


def version_notes(banner: str) -> list[str]:
    """Known flaws of the software version a banner names."""
    found = []
    for pattern, first, fixed, problem in VERSION_NOTES:
        match = re.search(pattern, banner)
        if not match:
            continue
        version = tuple(int(part) for part in match.group(1).split("."))
        if first <= version < fixed:
            name = match.group(0).replace("_", " ").replace("/", " ")
            found.append(f"{name} is in the range affected by {problem}; {BACKPORT_CAVEAT}")
    return found


def port_notes(result: PortResult, now=None, versions: bool = True) -> list[Note]:
    if result.state != "open":
        return []

    def note(severity: str, text: str) -> Note:
        return Note(result.address, f"{result.port}/tcp", severity, text)

    notes = []
    if result.service in SERVICE_NOTES:
        notes.append(note(*SERVICE_NOTES[result.service]))
    if versions:
        notes += [note("medium", text) for text in version_notes(result.banner)]
    if result.tls in OLD_TLS:
        notes.append(note("medium", f"the best TLS version offered is the obsolete {result.tls}"))
    cert = result.cert
    if cert:
        days = cert.days_left(now)
        if days < 0:
            notes.append(note("medium", f"TLS certificate expired on {cert.expires}"))
        elif days < EXPIRY_WARNING_DAYS:
            notes.append(note("low", f"TLS certificate expires on {cert.expires}"))
        if cert.self_signed:
            notes.append(note("low", "TLS certificate is self-signed"))
    return notes


def vpn_notes(finding: VpnFinding) -> list[Note]:
    where = f"{finding.port}/{finding.transport}"
    if "IKEv1" in finding.name:
        text = "IKEv1 is still accepted; it is deprecated in favour of IKEv2 (RFC 9395)"
        return [Note(finding.address, where, "medium", text)]
    if finding.name == "PPTP":
        text = "PPTP authentication and encryption (MS-CHAPv2, MPPE) are broken"
        return [Note(finding.address, where, "high", text)]
    return []


def collect(
    results: list[PortResult],
    findings: list[VpnFinding],
    extra: list[Note] = (),
    covered=frozenset(),
) -> list[Note]:
    """All findings, most severe first and then by port.

    `covered` holds the (address, port) pairs the CVE database answered for. The built in
    list of vulnerable versions is left out there, so nothing is reported twice.
    """
    notes = [
        n for r in results for n in port_notes(r, versions=(r.address, r.port) not in covered)
    ]
    notes += [n for f in findings for n in vpn_notes(f)]
    notes += extra

    def key(note: Note):
        return SEVERITIES.index(note.severity), int(note.where.split("/")[0]), note.text

    return sorted(notes, key=key)
