"""Tests for the detection that runs on its own: certificates, SSH, hosting and findings."""

import asyncio
import contextlib
import io
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

import urllib.error

from wapper import cve, hostinfo, notes, scanner, ssh, web
from wapper.cert import Certificate, parse_certificate
from wapper.cli import main
from wapper.report import render_json, render_text
from wapper.scanner import PortResult, safe, scan
from wapper.targets import Target, expand_targets, parse_ports, read_targets
from wapper.vpn import VpnFinding

LOCALHOST = Target("127.0.0.1", "127.0.0.1")
MODERN = {
    "key exchange": ["curve25519-sha256", ssh.STRICT_KEX],
    "host key": ["ssh-ed25519", "rsa-sha2-512"],
    "cipher": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
    "MAC": ["hmac-sha2-256-etm@openssh.com"],
}


def kexinit(algorithms: dict) -> bytes:
    """Binary SSH_MSG_KEXINIT packet that offers the given algorithms."""
    order = ["key exchange", "host key", "cipher", "cipher", "MAC", "MAC"]
    lists = [",".join(algorithms[kind]) for kind in order] + ["none", "none", "", ""]
    body = bytes([ssh.MSG_KEXINIT]) + bytes(16)
    body += b"".join(struct.pack("!I", len(names)) + names.encode() for names in lists)
    body += bytes(5)  # first_kex_packet_follows and the reserved field
    return struct.pack("!IB", len(body) + 5, 4) + body + bytes(4)


def port_result(port=443, service="https", **fields) -> PortResult:
    return PortResult("gw", "10.0.0.1", port, "open", service, **fields)


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue()


class PortSpecTest(unittest.TestCase):
    def test_open_ended_ranges(self):
        self.assertEqual(len(parse_ports("-")), 65535)
        self.assertEqual(parse_ports("-3"), [1, 2, 3])
        self.assertEqual(parse_ports("65534-"), [65534, 65535])

    def test_target_file_and_address_family(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "targets.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# lab\n10.0.0.1 10.0.0.2\n\n10.0.0.3  # gateway\n")
            self.assertEqual(read_targets(path), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        (target,) = expand_targets(["localhost"], socket.AF_INET)
        self.assertEqual(target.address, "127.0.0.1")


class SafeTest(unittest.TestCase):
    def test_control_characters_are_dropped(self):
        self.assertEqual(safe("ok\x1b[2J\x07\r\n"), "ok[2J")
        self.assertEqual(len(safe("A" * 500)), 200)


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to create a test certificate")
class CertificateTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.key, cls.pem = (os.path.join(cls.folder.name, n) for n in ("key.pem", "cert.pem"))
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/O=Lab/CN=gw.example", "-keyout", cls.key, "-out", cls.pem,
             "-addext", "subjectAltName=DNS:gw.example,DNS:vpn.example,IP:10.0.0.1"],
            check=True, capture_output=True,
        )
        with open(cls.pem, encoding="ascii") as handle:
            cls.der = ssl.PEM_cert_to_DER_cert(handle.read())

    def test_fields(self):
        cert = parse_certificate(self.der)
        self.assertEqual((cert.subject, cert.issuer, cert.self_signed), ("gw.example", "gw.example", True))
        self.assertEqual(cert.names, ("gw.example", "vpn.example", "10.0.0.1"))
        self.assertIn(cert.days_left(), (1, 2))

    def test_garbage_and_truncation_are_rejected(self):
        self.assertIsNone(parse_certificate(b""))
        self.assertIsNone(parse_certificate(b"not a certificate"))
        self.assertIsNone(parse_certificate(os.urandom(600)))
        for size in range(0, len(self.der), 7):
            self.assertIsNone(parse_certificate(self.der[:size]), size)

    def test_two_digit_years(self):
        from wapper.cert import _date

        self.assertEqual(_date(0x17, b"491231235959Z"), "2049-12-31")
        self.assertEqual(_date(0x17, b"500101000000Z"), "1950-01-01")
        self.assertEqual(_date(0x18, b"20500101000000Z"), "2050-01-01")

    async def test_scan_reads_the_certificate(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.pem, self.key)
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: None)

        async def handle(reader, writer):
            with contextlib.suppress(OSError, asyncio.IncompleteReadError):
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\nServer: testd\r\n\r\n")
                await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        (result,) = await scan([LOCALHOST], [server.sockets[0].getsockname()[1]], timeout=1)
        self.assertEqual(result.cert.subject, "gw.example")
        text = render_text([result], 0.1, notes=notes.collect([result], []))
        self.assertIn("cert: gw.example, issuer: gw.example, expires: ", text)
        self.assertIn("names: vpn.example, 10.0.0.1", text)
        self.assertIn("TLS certificate is self-signed", text)
        port = json.loads(render_json([result], 0.1))["hosts"][0]["ports"][0]
        self.assertEqual(port["cert"]["names"], ["gw.example", "vpn.example", "10.0.0.1"])


class SshAuditTest(unittest.IsolatedAsyncioTestCase):
    def test_parse_kexinit(self):
        self.assertEqual(ssh.parse_kexinit(kexinit(MODERN)), MODERN)
        packet = kexinit(MODERN)
        for broken in (b"", packet[:5], packet[:40], packet[:5] + b"\x15" + packet[6:]):
            self.assertIsNone(ssh.parse_kexinit(broken))

    def test_modern_server_has_no_findings(self):
        self.assertEqual(ssh.audit("SSH-2.0-OpenSSH_9.9", MODERN), [])
        self.assertEqual(ssh.audit("SSH-2.0-OpenSSH_9.9", None), [])

    def test_weak_algorithms_and_severity(self):
        old = {
            "key exchange": ["curve25519-sha256", "diffie-hellman-group1-sha1"],
            "host key": ["ssh-rsa", "rsa-sha2-256"],
            "cipher": ["aes128-ctr", "aes128-cbc"],
            "MAC": ["hmac-sha2-256", "hmac-md5", "hmac-sha1"],
        }
        self.assertEqual(
            ssh.audit("SSH-1.99-Old", old),
            [
                ("high", "SSH protocol 1 is enabled; it is broken and long obsolete"),
                ("high", "SSH offers weak key exchange: diffie-hellman-group1-sha1"),
                ("low", "SSH offers weak host key: ssh-rsa"),
                ("medium", "SSH offers weak cipher: aes128-cbc"),
                ("medium", "SSH offers weak MACs: hmac-md5, hmac-sha1"),
            ],
        )

    def test_terrapin(self):
        exposed = dict(MODERN, **{"key exchange": ["curve25519-sha256"]})
        self.assertEqual(
            ssh.audit("SSH-2.0-x", exposed),
            [("medium", "SSH is open to the Terrapin attack (CVE-2023-48795)")],
        )
        gcm_only = dict(exposed, cipher=["aes256-gcm@openssh.com"])
        self.assertEqual(ssh.audit("SSH-2.0-x", gcm_only), [])

    async def serve(self, *chunks: bytes) -> int:
        async def handle(reader, writer):
            with contextlib.suppress(OSError):
                for chunk in chunks:
                    writer.write(chunk)
                await writer.drain()
                await reader.read()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    async def test_audit_over_the_network(self):
        weak = dict(MODERN, cipher=["3des-cbc"])
        port = await self.serve(b"welcome\r\n", b"SSH-2.0-Test\r\n", kexinit(weak))
        (note,) = await ssh.audit_ssh(LOCALHOST, port, 1)
        self.assertEqual(note, notes.Note("127.0.0.1", f"{port}/tcp", "high", "SSH offers weak cipher: 3des-cbc"))

    async def test_servers_that_misbehave_give_no_findings(self):
        replies = (
            (b"HTTP/1.1 400 Bad Request\r\n\r\n",),  # not SSH
            (b"SSH-2.0-Test\r\n",),  # silent after the version string
            (b"SSH-2.0-Test\r\n", struct.pack("!I", 2**31)),  # absurd packet length
            (b"SSH-2.0-Test\r\n", kexinit(MODERN)[:30]),  # truncated packet
            (b"A" * 200000,),  # one endless line
            (),  # closes at once
        )
        for chunks in replies:
            with self.subTest(chunks=chunks[:1]):
                self.assertEqual(await ssh.audit_ssh(LOCALHOST, await self.serve(*chunks), 0.3), [])


class HostInfoTest(unittest.TestCase):
    def test_classify(self):
        cases = {
            "ec2-3-80-1-2.compute-1.amazonaws.com": "Amazon AWS (cloud/VPS)",
            "server-1.fra2.r.cloudfront.net AMAZON": "Amazon CloudFront (CDN)",
            "static.1.2.3.4.clients.your-server.de": "Hetzner (cloud/VPS)",
            "DIGITALOCEAN-45 (DigitalOcean, LLC)": "DigitalOcean (cloud/VPS)",
            "vps-1a2b3c.vps.ovh.net": "OVHcloud (cloud/VPS)",
            "LINODE (Linode)": "Akamai Linode (cloud/VPS)",
            "200-1-2-3.static.uol.com.br (Universo Online S.A.)": "",
            "novhost.example": "",  # "ovh" inside another word is not a match
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(hostinfo.classify(text), expected)

    def test_parse_rdap(self):
        document = {
            "name": "LINODE\x1b[31m",
            "entities": [
                {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"]]]},
                {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Linode"]]]},
            ],
        }
        self.assertEqual(hostinfo.parse_rdap(document), "LINODE[31m (Linode)")
        self.assertEqual(hostinfo.parse_rdap({"name": "NET"}), "NET")
        self.assertEqual(hostinfo.parse_rdap({"name": 7, "entities": [{"vcardArray": None}]}), "")

    def test_private_addresses_never_reach_the_registry(self):
        with mock.patch.object(hostinfo, "rdap_network", return_value="NET") as rdap, \
                mock.patch.object(hostinfo, "reverse_dns", return_value="host.linode.com"):
            for address in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "fe80::1%eth0", "::1"):
                self.assertEqual(hostinfo.describe(address, True).network, "")
            self.assertEqual(hostinfo.describe("8.8.8.8", False).network, "")
            rdap.assert_not_called()
            info = hostinfo.describe("8.8.8.8", True)
            self.assertEqual((info.network, info.provider), ("NET", "Akamai Linode (cloud/VPS)"))

    def test_registry_failures_are_silent(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            self.assertEqual(hostinfo.rdap_network("8.8.8.8", 1), "")
        reply = mock.MagicMock()
        reply.__enter__.return_value.read.return_value = b"<html>rate limited</html>"
        with mock.patch("urllib.request.urlopen", return_value=reply):
            self.assertEqual(hostinfo.rdap_network("8.8.8.8", 1), "")
        reply.__enter__.return_value.read.return_value = b'["not", "an", "object"]'
        with mock.patch("urllib.request.urlopen", return_value=reply):
            self.assertEqual(hostinfo.rdap_network("8.8.8.8", 1), "")


class NotesTest(unittest.TestCase):
    def test_port_notes(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        expired = Certificate("a", "ca", "2025-12-01")
        soon = Certificate("a", "a", "2026-01-10", self_signed=True)
        fine = Certificate("a", "ca", "2027-01-01")
        texts = lambda result: [(n.severity, n.text) for n in notes.port_notes(result, now)]
        self.assertEqual(texts(port_result(23, "telnet"))[0][0], "high")
        self.assertEqual(texts(port_result(cert=fine, tls="TLSv1.3")), [])
        self.assertEqual(
            texts(port_result(cert=expired, tls="TLSv1")),
            [("medium", "the best TLS version offered is the obsolete TLSv1"),
             ("medium", "TLS certificate expired on 2025-12-01")],
        )
        self.assertEqual(
            texts(port_result(cert=soon)),
            [("low", "TLS certificate expires on 2026-01-10"), ("low", "TLS certificate is self-signed")],
        )
        closed = PortResult("gw", "10.0.0.1", 23, "closed", "telnet")
        self.assertEqual(notes.port_notes(closed), [])

    def test_collect_orders_by_severity_then_port(self):
        results = [port_result(6379, "redis"), port_result(23, "telnet")]
        findings = [
            VpnFinding("gw", "10.0.0.1", 500, "udp", "IPsec IKEv1 and IKEv2"),
            VpnFinding("gw", "10.0.0.1", 1723, "tcp", "PPTP"),
            VpnFinding("gw", "10.0.0.1", 1194, "udp", "OpenVPN"),
        ]
        extra = [notes.Note("10.0.0.1", "22/tcp", "low", "x")]
        found = notes.collect(results, findings, extra)
        self.assertEqual(
            [(n.severity, n.where) for n in found],
            [("high", "23/tcp"), ("high", "1723/tcp"), ("medium", "500/udp"),
             ("medium", "6379/tcp"), ("low", "22/tcp")],
        )

    def test_report_shows_findings_and_host_information(self):
        results = [port_result(23, "telnet")]
        found = notes.collect(results, [])
        info = {"10.0.0.1": hostinfo.HostInfo("gw.linode.com", "LINODE", "Akamai Linode (cloud/VPS)")}
        text = render_text(results, 1.0, findings=[], notes=found, info=info)
        self.assertIn("  rDNS: gw.linode.com\n  Network: LINODE\n  Hosting: Akamai Linode (cloud/VPS)", text)
        self.assertIn("Findings\n  high    23/tcp     Telnet sends", text)
        self.assertTrue(text.endswith("0 VPN services detected. 1 finding."))
        self.assertIn("\033[31mhigh    \033[0m", render_text(results, 1.0, notes=found, color=True))
        host = json.loads(render_json(results, 1.0, notes=found, info=info))["hosts"][0]
        self.assertEqual(host["provider"], "Akamai Linode (cloud/VPS)")
        self.assertEqual(host["findings"][0]["severity"], "high")
        plain = json.loads(render_json(results, 1.0))["hosts"][0]
        self.assertNotIn("findings", plain)
        self.assertNotIn("rdns", plain)


class DiscoveryTest(unittest.IsolatedAsyncioTestCase):
    DEAD = Target("192.0.2.1", "192.0.2.1")  # TEST-NET-1, reserved for documentation

    async def test_host_that_refuses_connections_is_up_and_silence_is_down(self):
        up = await scanner.discover([self.DEAD, LOCALHOST], timeout=0.3)
        self.assertEqual(up, [LOCALHOST])

    def test_echo_request_checksum(self):
        packet = scanner._echo_request(False)
        total = sum(struct.unpack("!4H", packet))
        self.assertEqual((total & 0xFFFF) + (total >> 16), 0xFFFF)  # a valid checksum sums to ones
        self.assertEqual((packet[0], scanner._echo_request(True)[0]), (8, 128))

    async def test_ping_where_the_system_allows_it(self):
        try:
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP).close()
        except OSError:
            self.skipTest("this system does not allow ICMP sockets without root")
        self.assertTrue(await scanner.ping("127.0.0.1", 1))
        self.assertFalse(await scanner.ping("192.0.2.1", 0.3))

    async def test_ping_fails_quietly_when_sockets_are_refused(self):
        with mock.patch("socket.socket", side_effect=PermissionError):
            self.assertFalse(await scanner.ping("127.0.0.1", 0.2))


class ParallelTest(unittest.TestCase):
    def test_worker_count(self):
        with mock.patch("os.cpu_count", return_value=16):
            self.assertEqual(scanner.worker_count(100, 1000), 1)  # too small to be worth it
            self.assertEqual(scanner.worker_count(65535, 1000), 8)
            self.assertEqual(scanner.worker_count(65535, 100), 3)
            self.assertEqual(scanner.worker_count(65535, 1), 1)
        with mock.patch("os.cpu_count", return_value=None):
            self.assertEqual(scanner.worker_count(65535, 1000), 1)

    def test_chunks_cover_every_connection_once(self):
        targets = [Target(str(i), str(i)) for i in range(7)]
        for ports in (list(range(1, 5001)), list(range(1, 101)), [80]):
            pairs = [
                (target, port)
                for group, part in scanner._chunks(targets, ports)
                for target in group
                for port in part
            ]
            self.assertEqual(len(pairs), len(targets) * len(ports))
            self.assertEqual(len(set(pairs)), len(pairs))

    def test_parallel_scan_matches_the_single_process_scan(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            low = max(1, min(port - 2500, 65535 - 5000))
            ports = list(range(low, low + 5000))
            options = dict(timeout=1, concurrency=64, banners=False)
            seen = []
            parallel = scanner.scan_parallel([LOCALHOST], ports, workers=2, progress=seen.append, **options)
            single = asyncio.run(scan([LOCALHOST], ports, **options))
        self.assertEqual([r.port for r in parallel], ports)
        self.assertEqual({r.port for r in parallel if r.state == "open"} & {port}, {port})
        self.assertEqual(
            [r for r in parallel if r.port == port], [r for r in single if r.port == port]
        )
        self.assertEqual(seen[-1], 5000)


class WebTest(unittest.IsolatedAsyncioTestCase):
    def test_describe(self):
        page = (
            "HTTP/1.1 200 OK\r\nServer: x\r\nX-Powered-By: PHP/8.1\r\n\r\n"
            "<html><TITLE lang=en>\n  Router &amp; Admin\x1b[2J  </TITLE>"
        )
        self.assertEqual(
            web.describe(page, False), ('title: "Router & Admin[2J", powered by: PHP/8.1', [])
        )
        moved = "HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\n\r\n"
        self.assertEqual(web.describe(moved, False), ("redirects to: https://example.com/", []))
        self.assertEqual(web.describe("HTTP/1.1 200 OK\r\nLocation: /x\r\n\r\n", False), ("", []))
        self.assertEqual(web.describe("SSH-2.0-x", True), ("", []))
        self.assertEqual(web.describe("", True), ("", []))

    def test_transport_security(self):
        plain = "HTTP/1.1 200 OK\r\n\r\n"
        strict = "HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=1\r\n\r\n"
        self.assertEqual(web.describe(plain, False)[1], [])
        self.assertEqual(web.describe(strict, True)[1], [])
        ((severity, text),) = web.describe(plain, True)[1]
        self.assertEqual(severity, "low")
        self.assertIn("Strict-Transport-Security", text)
        long_title = "HTTP/1.1 200 OK\r\n\r\n<title>" + "A" * 500 + "</title>"
        self.assertEqual(len(web.describe(long_title, False)[0]), len('title: ""') + web.MAX_TITLE)

    async def test_inspect_over_the_network(self):
        async def handle(reader, writer):
            request = await reader.readuntil(b"\r\n\r\n")
            host = b"Host: 127.0.0.1" in request and request.startswith(b"GET / ")
            body = b"<title>Lab</title>" if host else b"<title>wrong request</title>"
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n" + body)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        port = server.sockets[0].getsockname()[1]
        result = PortResult("127.0.0.1", "127.0.0.1", port, "open", "http", "HTTP/1.1 200 OK")
        self.assertEqual(await web.inspect(result, 1), ('title: "Lab"', []))
        gone = PortResult("127.0.0.1", "127.0.0.1", 1, "open", "http", "HTTP/1.1 200 OK")
        self.assertEqual(await web.inspect(gone, 0.3), ("", []))


class VersionNotesTest(unittest.TestCase):
    def test_ranges(self):
        cases = {
            "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13": ["CVE-2018-15473"],
            "SSH-2.0-OpenSSH_7.7": ["CVE-2018-15473"],
            "SSH-2.0-OpenSSH_7.8": [],
            "SSH-2.0-OpenSSH_8.4": [],
            "SSH-2.0-OpenSSH_8.5": ["CVE-2024-6387"],
            "SSH-2.0-OpenSSH_9.7p1 Debian": ["CVE-2024-6387"],
            "SSH-2.0-OpenSSH_9.8": [],
            "SSH-2.0-OpenSSH_10.0": [],
            "HTTP/1.1 200 OK | Apache/2.4.49 (Unix)": ["CVE-2021-41773"],
            "HTTP/1.1 200 OK | Apache/2.4.50": ["CVE-2021-41773"],
            "HTTP/1.1 200 OK | Apache/2.4.51": [],
            "HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu)": [],
            "220 (vsFTPd 2.3.4)": ["CVE-2011-2523"],
            "220 (vsFTPd 3.0.5)": [],
            "220 ProFTPD 1.3.5 Server (Debian)": ["CVE-2015-3306"],
            "220 ProFTPD 1.3.5e Server": [],
            "220 mail ESMTP Exim 4.90_1 Ubuntu": ["CVE-2019-10149"],
            "220 mail ESMTP Exim 4.92": [],
            "HTTP/1.1 200 OK | nginx": [],
            "": [],
        }
        for banner, expected in cases.items():
            with self.subTest(banner=banner):
                found = notes.version_notes(banner)
                self.assertEqual(len(found), len(expected), found)
                for text, cve in zip(found, expected):
                    self.assertIn(cve, text)
                    self.assertIn("confirm it", text)

    def test_version_becomes_a_finding_and_report_shows_the_page(self):
        result = port_result(80, "http", banner="HTTP/1.1 200 OK | Apache/2.4.49", http='title: "Lab"')
        (note,) = notes.collect([result], [])
        self.assertEqual(note.severity, "medium")
        self.assertTrue(note.text.startswith("Apache 2.4.49 is in the range affected by CVE-2021-41773"))
        text = render_text([result], 1.0, notes=[note], down=3)
        self.assertIn('\n       title: "Lab"\n', text)
        self.assertTrue(text.endswith("3 hosts did not answer and were not scanned. Use -Pn to scan them anyway."))
        self.assertIn("1 host did not answer", render_text([result], 1.0, down=1))
        self.assertNotIn("did not answer", render_text([result], 1.0))
        report = json.loads(render_json([result], 1.0, down=3))
        self.assertEqual(report["hosts_down"], 3)
        self.assertEqual(report["hosts"][0]["ports"][0]["http"], 'title: "Lab"')


class CveTest(unittest.IsolatedAsyncioTestCase):
    SUMMARY = cve.Summary(57, 1, (("CVE-2018-15473", 5.3), ("CVE-2023-38408", 9.8)))

    def test_products_in_banners(self):
        self.assertEqual(
            cve.products("HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu) OpenSSL/1.0.1f PHP/5.5.9"),
            [("Apache httpd", "apache:http_server", "2.4.7"), ("OpenSSL", "openssl:openssl", "1.0.1f"),
             ("PHP", "php:php", "5.5.9")],
        )
        self.assertEqual(
            cve.products("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu"), [("OpenSSH", "openbsd:openssh", "6.6.1")]
        )
        self.assertEqual(cve.products("5.5.5-10.6.28-MariaDB-ubu2204"), [("MariaDB", "mariadb:mariadb", "10.6.28")])
        self.assertEqual(cve.products("220 mail ESMTP Exim 4.90_1"), [("Exim", "exim:exim", "4.90")])
        self.assertEqual(cve.products('HTTP/1.1 200 OK | nginx title: "x", powered by: PHP/8.1.2'), [("PHP", "php:php", "8.1.2")])
        for text in ("", "HTTP/1.1 200 OK | nginx", "SSH-2.0-Test", "Apache"):
            self.assertEqual(cve.products(text), [])

    def test_summarize_accepts_only_sane_answers(self):
        ranked = {"cves": [
            {"cve_id": "CVE-2018-15473", "cvss": 5.3}, {"cve_id": "CVE-2023-38408", "cvss": "9.8"},
            {"cve_id": "\x1b[2J", "cvss": 1}, "junk", {"cve_id": "CVE-2020-1", "cvss": None},
        ]}
        self.assertEqual(cve.summarize({"total": 57}, {"total": 1}, ranked), self.SUMMARY)
        self.assertEqual(cve.summarize({"total": 3}, None, {"cves": []}), cve.Summary(3, 0, ()))
        self.assertEqual(cve.summarize({"total": 3}, {"total": "x"}, {"cves": [{"cve_id": "CVE-2020-12345"}]}),
                         cve.Summary(3, 0, (("CVE-2020-12345", 0.0),)))
        for count, ranked in (({}, {"cves": []}), ({"total": "9"}, {"cves": []}), ({"total": 0}, {"cves": []}), ({"total": 2}, {})):
            self.assertIsNone(cve.summarize(count, None, ranked))

    def test_describe(self):
        self.assertEqual(
            cve.describe("OpenSSH", "6.6.1", self.SUMMARY),
            ("high", "OpenSSH 6.6.1 has 57 known CVEs, 1 exploited in the wild. Most likely to be exploited: "
                     "CVE-2018-15473 (CVSS 5.3), CVE-2023-38408 (CVSS 9.8); " + notes.BACKPORT_CAVEAT),
        )
        severity, text = cve.describe("X", "1", cve.Summary(1, 0, (("CVE-2020-12345", 0.0),)))
        self.assertEqual(severity, "low")
        self.assertTrue(text.startswith("X 1 has 1 known CVE. Most likely to be exploited: CVE-2020-12345;"))
        self.assertEqual(cve.describe("X", "1", cve.Summary(4, 0, (("CVE-2020-12345", 7.5),)))[0], "medium")
        self.assertTrue(cve.describe("X", "1", cve.Summary(4, 0, ()))[1].startswith("X 1 has 4 known CVEs;"))

    def test_lookup_falls_back_to_the_shorter_version(self):
        asked = []

        def answer(cpe, version, timeout, **options):
            asked.append((version, tuple(sorted(options))))
            if version == "6.6.1":
                return None
            if "is_kev" in options:
                return {"total": 1}
            if "sort_by_epss" in options:
                return {"cves": [{"cve_id": "CVE-2018-15473", "cvss": 5.3}, {"cve_id": "CVE-2023-38408", "cvss": 9.8}]}
            return {"total": 57}

        with mock.patch.object(cve, "_get", side_effect=answer):
            self.assertEqual(cve.lookup("openbsd:openssh", "6.6.1"), self.SUMMARY)
        self.assertEqual([version for version, _ in asked], ["6.6.1", "6.6", "6.6", "6.6"])
        with mock.patch.object(cve, "_get", return_value=None) as get:
            self.assertIsNone(cve.lookup("f5:nginx", "1.18"))  # two components are not shortened
            self.assertEqual(get.call_count, 1)
        with mock.patch.object(cve, "_get", return_value={}):
            self.assertIsNone(cve.lookup("f5:nginx", "1.18.0"))  # the database could not be reached

    def test_get_tells_nothing_known_from_not_reachable(self):
        def reply(body):
            answer = mock.MagicMock()
            answer.__enter__.return_value.read.return_value = body
            return answer

        missing = urllib.error.HTTPError("u", 404, "Not Found", None, None)
        broken = urllib.error.HTTPError("u", 503, "Unavailable", None, None)
        cases = (
            (mock.patch("urllib.request.urlopen", side_effect=missing), None),
            (mock.patch("urllib.request.urlopen", side_effect=broken), {}),
            (mock.patch("urllib.request.urlopen", side_effect=OSError("offline")), {}),
            (mock.patch("urllib.request.urlopen", return_value=reply(b"<html>")), {}),
            (mock.patch("urllib.request.urlopen", return_value=reply(b"[1]")), {}),
            (mock.patch("urllib.request.urlopen", return_value=reply(b'{"total": 2}')), {"total": 2}),
        )
        for patch, expected in cases:
            with patch as urlopen:
                self.assertEqual(cve._get("openbsd:openssh", "6.6", 1, count="true"), expected)
        url = urlopen.call_args[0][0].full_url
        self.assertEqual(url, "https://cvedb.shodan.io/cves?cpe23=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A6.6&count=true")

    async def test_find_asks_once_per_version_and_marks_what_was_answered(self):
        old = "SSH-2.0-OpenSSH_6.6.1p1"
        results = [
            PortResult("a", "10.0.0.1", 22, "open", "ssh", old),
            PortResult("b", "10.0.0.2", 22, "open", "ssh", old),
            PortResult("b", "10.0.0.2", 21, "open", "ftp", "220 (vsFTPd 2.3.4)"),
            PortResult("b", "10.0.0.2", 2222, "closed", "ssh", old),
            PortResult("b", "10.0.0.2", 80, "open", "http", "HTTP/1.1 200 OK | nginx"),
        ]
        answers = {("openbsd:openssh", "6.6.1"): self.SUMMARY, ("vsftpd_project:vsftpd", "2.3.4"): None}
        with mock.patch.object(cve, "lookup", side_effect=lambda cpe, version: answers[cpe, version]) as lookup:
            found, covered = await cve.find(results)
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(covered, {("10.0.0.1", 22), ("10.0.0.2", 22)})
        self.assertEqual([(n.address, n.where, n.severity) for n in found],
                         [("10.0.0.1", "22/tcp", "high"), ("10.0.0.2", "22/tcp", "high")])
        texts = [n.text for n in notes.collect(results, [], found, covered)]
        # The database answered for OpenSSH, so the built in entry is left out there,
        # and it had nothing for vsFTPd, so the built in entry stays.
        self.assertEqual(sum("CVE-2018-15473, user name enumeration" in t for t in texts), 0)
        self.assertEqual(sum("CVE-2011-2523" in t for t in texts), 1)
        self.assertEqual(sum(t.startswith("OpenSSH 6.6.1 has 57 known CVEs") for t in texts), 2)

    async def test_find_limits_the_number_of_queries(self):
        results = [
            PortResult("a", "10.0.0.1", port, "open", "http", f"HTTP/1.1 200 OK | nginx/1.{port}.0")
            for port in range(1, cve.MAX_QUERIES + 6)
        ]
        with mock.patch.object(cve, "lookup", return_value=None) as lookup:
            self.assertEqual(await cve.find(results), ([], set()))
        self.assertEqual(lookup.call_count, cve.MAX_QUERIES)


class CliTest(unittest.IsolatedAsyncioTestCase):
    """Runs the command line against a fake SSH server on localhost."""

    async def asyncSetUp(self):
        weak = dict(MODERN, cipher=["3des-cbc"])

        async def handle(reader, writer):
            with contextlib.suppress(OSError):
                writer.write(b"SSH-2.0-Test\r\n" + kexinit(weak))
                await writer.drain()
                await reader.read()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        self.port = server.sockets[0].getsockname()[1]

    async def cli(self, *args):
        return await asyncio.get_running_loop().run_in_executor(None, run_cli, *args)

    async def test_detection_runs_without_being_asked(self):
        code, out = await self.cli("127.0.0.1", "-p", str(self.port), "--json", "-t", "0.5")
        host = json.loads(out)["hosts"][0]
        self.assertEqual(code, 0)
        self.assertEqual(host["ports"][0]["service"], "ssh")  # SSH on an unusual port
        self.assertEqual(host["vpn"], [])
        self.assertEqual(
            host["findings"],
            [{"severity": "high", "where": f"{self.port}/tcp", "text": "SSH offers weak cipher: 3des-cbc"}],
        )
        self.assertEqual(host["network"], "")  # a private address is never looked up

    async def test_no_lookup_sends_nothing_to_third_parties(self):
        args = ("127.0.0.1", "-p", str(self.port), "--json", "-t", "0.5")
        with mock.patch.object(cve, "lookup") as lookup, mock.patch("urllib.request.urlopen") as urlopen:
            code, _ = await self.cli(*args, "--no-lookup")
            self.assertEqual(code, 0)
            lookup.assert_not_called()
            urlopen.assert_not_called()

    async def test_quick_runs_no_detection(self):
        code, out = await self.cli("127.0.0.1", "-p", str(self.port), "--json", "--quick")
        host = json.loads(out)["hosts"][0]
        self.assertEqual(code, 0)
        for key in ("vpn", "findings", "rdns"):
            self.assertNotIn(key, host)

    async def test_target_file_timing_and_fast(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "targets.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("127.0.0.1\n")
            code, out = await self.cli("-iL", path, "-F", "-T5", "--quick", "--json", "--all")
            self.assertEqual(code, 0)
            self.assertEqual(len(json.loads(out)["hosts"][0]["ports"]), 20)
            code, out = await self.cli("-iL", path, "-p-", "-T5", "--quick", "--json", "-4")
            self.assertEqual(sum(json.loads(out)["summary"].values()), 65535)

    async def test_hosts_that_do_not_answer_are_skipped_unless_asked(self):
        args = ("192.0.2.1", "127.0.0.1", "-p", str(self.port), "--quick", "--json", "--all", "-t", "0.3")
        code, out = await self.cli(*args)
        report = json.loads(out)
        self.assertEqual((code, report["hosts_down"]), (0, 1))
        self.assertEqual([h["address"] for h in report["hosts"]], ["127.0.0.1"])
        code, out = await self.cli(*args, "-Pn")
        report = json.loads(out)
        self.assertEqual(report["hosts_down"], 0)
        self.assertEqual([h["address"] for h in report["hosts"]], ["192.0.2.1", "127.0.0.1"])
        code, out = await self.cli("192.0.2.1", "192.0.2.2", "-F", "-t", "0.3")
        self.assertEqual(code, 0)
        self.assertIn("Scanned 0 hosts and 0 ports", out)
        self.assertIn("2 hosts did not answer", out)

    def test_reader_that_leaves_early_causes_no_traceback(self):
        command = [sys.executable, "-m", "wapper", "127.0.0.1", "-p", "1-30000", "--all", "--quick"]
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            process.stdout.readline()
            process.stdout.close()
            errors = process.stderr.read().decode()
            process.stderr.close()
        self.assertEqual((errors, process.returncode), ("", 141))

    def test_usage_errors_exit_with_2(self):
        for args in (
            ["-iL", "/no/such/file"],
            ["--quick"],  # no targets
            ["127.0.0.1", "-T", "9"],
            ["127.0.0.1", "-F", "-p", "80"],
            ["localhost", "-4", "-6"],
        ):
            with self.subTest(args=args), self.assertRaises(SystemExit) as raised:
                run_cli(*args)
            self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
