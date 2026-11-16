"""Parsing of target and port specifications."""

from __future__ import annotations

import ipaddress
import socket
from typing import NamedTuple

MAX_HOSTS = 65536


class Target(NamedTuple):
    name: str  # what the user typed
    address: str  # IP address the scanner connects to


def parse_ports(spec: str) -> list[int]:
    """Turn a specification such as "22,80,8000-8100" into a sorted port list."""
    ports: set[int] = set()
    for part in spec.split(","):
        first, dash, last = part.strip().partition("-")
        try:
            # An open end takes the limit of the range, as in nmap: "-p-", "-100", "8000-".
            low = int(first) if first or not dash else 1
            high = low if not dash else int(last) if last else 65535
        except ValueError:
            raise ValueError(f"invalid port specification: {part.strip()!r}") from None
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"port range out of bounds: {part.strip()!r}")
        ports.update(range(low, high + 1))
    return sorted(ports)


def resolve(name: str, family: int = 0) -> str:
    try:
        info = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise ValueError(f"cannot resolve target: {name!r}") from None
    return info[0][4][0]


def read_targets(path: str) -> list[str]:
    """Targets from a file: separated by spaces or lines, with # starting a comment."""
    with open(path, encoding="utf-8") as handle:
        return [spec for line in handle for spec in line.split("#", 1)[0].split()]


def expand_targets(specs: list[str], family: int = 0) -> list[Target]:
    """Expand IP addresses, CIDR blocks and host names into scan targets.

    `family` restricts host names to socket.AF_INET or socket.AF_INET6.
    """
    targets: dict[str, Target] = {}
    for spec in specs:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            address = resolve(spec, family)
            targets.setdefault(address, Target(spec, address))
            continue
        if network.num_addresses > MAX_HOSTS:
            raise ValueError(f"{spec} has more than {MAX_HOSTS} addresses")
        for host in list(network.hosts()) or [network.network_address]:
            targets.setdefault(str(host), Target(str(host), str(host)))
    if len(targets) > MAX_HOSTS:
        raise ValueError(f"more than {MAX_HOSTS} hosts requested")
    return list(targets.values())
