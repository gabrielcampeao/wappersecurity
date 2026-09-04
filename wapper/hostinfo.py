"""Who runs an address: reverse DNS name, registered network and hosting provider."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import urllib.request
from dataclasses import dataclass

from wapper import __version__
from wapper.scanner import safe
from wapper.targets import Target

RDAP_URL = "https://rdap.org/ip/{}"  # redirects to the registry responsible for the address
# shortcut: rdap.org limits anonymous clients, so only the first hosts of a run are
# looked up. Query the registries directly if larger runs need it.
MAX_RDAP_HOSTS = 16

# (pattern over the DNS name and the registration data, provider, kind). First match wins.
PROVIDERS = (
    (r"cloudfront", "Amazon CloudFront", "CDN"),
    (r"amazonaws|amazon|\baws\b|\bec2\b", "Amazon AWS", "cloud/VPS"),
    (r"googleusercontent|google[- ]cloud|\bgcp\b", "Google Cloud", "cloud/VPS"),
    (r"azure|cloudapp\.net|\bmsft\b|microsoft", "Microsoft Azure", "cloud/VPS"),
    (r"digitalocean", "DigitalOcean", "cloud/VPS"),
    (r"linode", "Akamai Linode", "cloud/VPS"),
    (r"vultr|choopa|constant company", "Vultr", "cloud/VPS"),
    (r"hetzner|your-server\.de", "Hetzner", "cloud/VPS"),
    (r"\bovh\b|ovh\.(net|com|ca)|ovhcloud", "OVHcloud", "cloud/VPS"),
    (r"contabo", "Contabo", "cloud/VPS"),
    (r"oraclecloud|oracle", "Oracle Cloud", "cloud/VPS"),
    (r"scaleway|poneytelecom|online s\.a\.s", "Scaleway", "cloud/VPS"),
    (r"alibaba|aliyun", "Alibaba Cloud", "cloud/VPS"),
    (r"tencent", "Tencent Cloud", "cloud/VPS"),
    (r"hostinger", "Hostinger", "cloud/VPS"),
    (r"leaseweb", "Leaseweb", "cloud/VPS"),
    (r"ionos|1and1|1&1", "IONOS", "cloud/VPS"),
    (r"godaddy|secureserver\.net", "GoDaddy", "cloud/VPS"),
    (r"hostgator", "HostGator", "cloud/VPS"),
    (r"locaweb", "Locaweb", "cloud/VPS"),
    (r"kinghost", "KingHost", "cloud/VPS"),
    (r"cloudflare", "Cloudflare", "CDN"),
    (r"fastly", "Fastly", "CDN"),
    (r"akamai", "Akamai", "CDN"),
    (r"incapsula|imperva", "Imperva", "CDN"),
    (r"sucuri", "Sucuri", "CDN"),
)


@dataclass(frozen=True)
class HostInfo:
    rdns: str = ""
    network: str = ""  # network name and owner from the address registry
    provider: str = ""  # "DigitalOcean (cloud/VPS)", empty when no known provider matches


def classify(*texts: str) -> str:
    """Name the hosting provider that the given names and descriptions point to."""
    text = " ".join(texts).lower()
    for pattern, provider, kind in PROVIDERS:
        if re.search(pattern, text):
            return f"{provider} ({kind})"
    return ""


def reverse_dns(address: str) -> str:
    try:
        return safe(socket.gethostbyaddr(address)[0])
    except (OSError, UnicodeError):
        return ""


def parse_rdap(document: dict) -> str:
    """Network name and registrant from an RDAP answer, as "NAME (Owner)"."""
    owner = ""
    for entity in document.get("entities") or []:
        card = entity.get("vcardArray") or [None, []]
        name = next((item[3] for item in card[1] if item[0] == "fn" and len(item) > 3), "")
        if isinstance(name, str) and name and (not owner or "registrant" in entity.get("roles", [])):
            owner = name
    network = document.get("name")
    network = safe(network) if isinstance(network, str) else ""
    owner = safe(owner)
    return f"{network} ({owner})" if network and owner else network or owner


def rdap_network(address: str, timeout: float) -> str:
    request = urllib.request.Request(
        RDAP_URL.format(address),
        headers={"User-Agent": f"wapper/{__version__}", "Accept": "application/rdap+json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return parse_rdap(json.loads(response.read(1 << 20)))
    except (OSError, ValueError, TypeError, AttributeError, LookupError):
        return ""  # no network, an address the registries do not know, or a malformed answer


def describe(address: str, online: bool, timeout: float = 5.0) -> HostInfo:
    rdns = reverse_dns(address)
    public = ipaddress.ip_address(address.split("%")[0]).is_global
    network = rdap_network(address, timeout) if online and public else ""
    return HostInfo(rdns, network, classify(rdns, network))


async def lookup(targets: list[Target], online: bool = True) -> dict[str, HostInfo]:
    """Describe every target. `online` allows the registry query, which a third party sees."""
    loop = asyncio.get_running_loop()
    jobs = [
        loop.run_in_executor(None, describe, target.address, online and index < MAX_RDAP_HOSTS)
        for index, target in enumerate(targets)
    ]
    found = await asyncio.gather(*jobs)
    return {target.address: info for target, info in zip(targets, found)}
