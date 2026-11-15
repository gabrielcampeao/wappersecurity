import asyncio
import contextlib
import io
import json
import os
import shutil
import ssl
import struct
import subprocess
import tempfile
import unittest

from wapper import vpn
from wapper.cli import main
from wapper.report import render_json, render_text
from wapper.scanner import scan
from wapper.targets import Target

LOCALHOST = Target("127.0.0.1", "127.0.0.1")


def ike_reply(spi: bytes, version: int, vendor: bytes) -> bytes:
    """An IKE reply made of one notify payload followed by one vendor ID payload."""
    notify, vendor_id = (41, 43) if version == 0x20 else (11, 13)
    body = struct.pack("!BBH", vendor_id, 0, 12) + bytes(8)
    body += struct.pack("!BBH", 0, 0, 4 + len(vendor)) + vendor
    header = struct.pack("!BBBBII", notify, version, 34, 0x20, 0, 28 + len(body))
    return spi + os.urandom(8) + header + body


class ProbeFormatTest(unittest.TestCase):
    def test_ike_length_fields_match_packet_size(self):
        for build in (vpn.ike_v2_probe, vpn.ike_v1_probe):
            packet = build(b"12345678")
            self.assertEqual(packet[:8], b"12345678")
            self.assertEqual(struct.unpack_from("!I", packet, 24)[0], len(packet))
            kind, offset = packet[16], 28
            while kind:  # every payload length must chain exactly to the end
                kind, _, length = struct.unpack_from("!BBH", packet, offset)
                offset += length
            self.assertEqual(offset, len(packet))

    def test_parse_ike(self):
        spi = b"ABCDEFGH"
        strongswan = bytes.fromhex("882fe56d6fd20dbc2251613b2ebe5beb")
        self.assertEqual(vpn.parse_ike(ike_reply(spi, 0x20, strongswan), spi), (2, ["strongSwan"]))
        self.assertEqual(vpn.parse_ike(ike_reply(spi, 0x10, b"FLEXVPN"), spi), (1, ["FLEXVPN"]))
        self.assertEqual(vpn.parse_ike(ike_reply(spi, 0x20, b"\x01\x02\x03\xff"), spi), (2, []))
        self.assertIsNone(vpn.parse_ike(ike_reply(b"otherspi", 0x20, b""), spi))
        self.assertIsNone(vpn.parse_ike(ike_reply(spi, 0x30, b""), spi))
        self.assertIsNone(vpn.parse_ike(b"short", spi))
        truncated = ike_reply(spi, 0x20, strongswan)[:-10]
        self.assertEqual(vpn.parse_ike(truncated, spi), (2, []))

    def test_openvpn_reply_check(self):
        session = b"SESSION!"
        reply = b"\x40" + b"serverid" + b"\x01" + bytes(4) + session + bytes(4)
        self.assertTrue(vpn.is_openvpn(reply, session))
        self.assertFalse(vpn.is_openvpn(reply, b"another!"))
        self.assertFalse(vpn.is_openvpn(b"\x38" + reply[1:], session))
        self.assertFalse(vpn.is_openvpn(vpn.openvpn_probe(session), session))  # an echo

    def test_pptp(self):
        self.assertEqual(len(vpn.pptp_probe()), 156)
        reply = vpn.PPTP_REPLY.pack(
            156, 1, vpn.PPTP_COOKIE, 2, 0, 0x0100, 1, 0, 3, 3, 0, 7, b"gw\0junk", b"MikroTik"
        )
        self.assertEqual(vpn.parse_pptp(reply), "vendor: MikroTik, firmware: 7, host: gw")
        self.assertIsNone(vpn.parse_pptp(reply[:100]))
        self.assertIsNone(vpn.parse_pptp(vpn.pptp_probe()))  # a request is not a reply


class UdpResponder(asyncio.DatagramProtocol):
    def __init__(self, answer):
        self.answer = answer

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        reply = self.answer(data)
        if reply:
            self.transport.sendto(reply, addr)


class DetectTest(unittest.IsolatedAsyncioTestCase):
    async def udp_server(self, answer) -> int:
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: UdpResponder(answer), local_addr=("127.0.0.1", 0)
        )
        self.addCleanup(transport.close)
        return transport.get_extra_info("sockname")[1]

    async def tcp_server(self, handler) -> int:
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    async def test_ike_reports_every_version_that_answers(self):
        def both(data):
            return ike_reply(data[:8], data[17], b"strongSwan-test")

        def only_v2(data):
            return ike_reply(data[:8], 0x20, b"") if data[17] == 0x20 else None

        found = await vpn.detect_ike(LOCALHOST, await self.udp_server(both), 1)
        self.assertEqual(found.name, "IPsec IKEv1 and IKEv2")
        self.assertEqual(found.detail, "vendor: strongSwan-test")
        found = await vpn.detect_ike(LOCALHOST, await self.udp_server(only_v2), 0.3)
        self.assertEqual((found.name, found.detail, found.transport), ("IPsec IKEv2", "", "udp"))

    async def test_ike_ignores_silence_garbage_and_closed_ports(self):
        silent = await self.udp_server(lambda data: None)
        garbage = await self.udp_server(lambda data: b"\x00" * 64)
        echo = await self.udp_server(lambda data: data[:8] + b"not ike at all, just text")
        closed = await self.udp_server(lambda data: None)
        self._cleanups.pop()[0]()  # close the last server so its port is free
        for port in (silent, garbage, echo, closed):
            self.assertIsNone(await vpn.detect_ike(LOCALHOST, port, 0.3))

    async def test_openvpn_over_udp_and_tcp(self):
        def answer(data):
            return b"\x40" + b"serverid" + b"\x01" + bytes(4) + data[1:9] + bytes(4)

        async def tcp(reader, writer):
            size = struct.unpack("!H", await reader.readexactly(2))[0]
            reply = answer(await reader.readexactly(size))
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
            writer.close()

        found = await vpn.detect_openvpn(LOCALHOST, await self.udp_server(answer), "udp", 1)
        self.assertEqual((found.name, found.transport), ("OpenVPN", "udp"))
        tcp_port = await self.tcp_server(tcp)
        found = await vpn.detect_openvpn(LOCALHOST, tcp_port, "tcp", 1)
        self.assertEqual((found.name, found.port), ("OpenVPN", tcp_port))
        echo = await self.udp_server(lambda data: data)
        self.assertIsNone(await vpn.detect_openvpn(LOCALHOST, echo, "udp", 0.3))

    async def test_pptp(self):
        async def pptp(reader, writer):
            await reader.readexactly(156)
            writer.write(
                vpn.PPTP_REPLY.pack(
                    156, 1, vpn.PPTP_COOKIE, 2, 0, 0x0100, 1, 0, 3, 3, 0, 1, b"local", b"linux"
                )
            )
            await writer.drain()
            writer.close()

        async def http(reader, writer):
            await reader.read(64)
            writer.write(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            writer.close()

        found = await vpn.detect_pptp(LOCALHOST, await self.tcp_server(pptp), 1)
        self.assertEqual(found.detail, "vendor: linux, firmware: 1, host: local")
        self.assertIsNone(await vpn.detect_pptp(LOCALHOST, await self.tcp_server(http), 1))


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to create a test certificate")
class TlsTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        key, cert = (os.path.join(cls.folder.name, name) for name in ("key.pem", "cert.pem"))
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
            check=True, capture_output=True,
        )
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cert, key)

    async def asyncSetUp(self):
        # The fake server would log a traceback for every probe that is not TLS.
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: None)

    async def https_server(self, pages: dict, server: str = "testd") -> int:
        """Serve `pages` (request line prefix -> body) over TLS, 404 for the rest."""

        async def handle(reader, writer):
            with contextlib.suppress(OSError, asyncio.IncompleteReadError):
                request = (await reader.readuntil(b"\r\n\r\n")).decode()
                body = next((b for start, b in pages.items() if request.startswith(start)), None)
                status = "404 Not Found" if body is None else "200 OK"
                writer.write(f"HTTP/1.1 {status}\r\nServer: {server}\r\n\r\n{body or ''}".encode())
                await writer.drain()
            writer.close()

        listener = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=self.context)
        self.addAsyncCleanup(listener.wait_closed)
        self.addCleanup(listener.close)
        return listener.sockets[0].getsockname()[1]

    async def detect(self, pages: dict, server: str = "testd"):
        port = await self.https_server(pages, server)
        results = await scan([LOCALHOST], [port], timeout=1)
        self.assertTrue(results[0].tls.startswith("TLSv1."), results[0])
        findings = [
            f for f in await vpn.detect_vpn([LOCALHOST], results, timeout=1) if f.port == port
        ]
        return results[0], findings

    async def test_tls_port_gets_version_banner_and_service(self):
        result, findings = await self.detect({"HEAD / ": ""})
        self.assertEqual(result.banner, "HTTP/1.1 200 OK | testd")
        self.assertEqual(result.service, "https")
        self.assertEqual(findings, [])  # an ordinary HTTPS site is not a VPN

    async def test_portal_that_echoes_the_path_in_a_404_is_not_a_vpn(self):
        _, findings = await self.detect({})
        self.assertEqual(findings, [])

    async def test_fortinet_portal(self):
        page = '<form action="/remote/logincheck">'
        _, (finding,) = await self.detect({"GET /remote/login ": page})
        self.assertEqual(finding.name, "Fortinet FortiGate SSL VPN")

    async def test_ivanti_portal_with_version(self):
        pages = {
            "GET /dana-na/auth/url_default/welcome.cgi ": "Set DSSIGNIN cookie",
            "GET /dana-na/nc/nc_gina_ver.txt ": '<PARAM NAME="ProductVersion" VALUE="22.7.2.3191">',
        }
        _, (finding,) = await self.detect(pages)
        self.assertEqual(finding.name, "Ivanti Connect Secure (Pulse)")
        self.assertEqual(finding.detail, "version: 22.7.2.3191")

    async def test_sstp(self):
        _, (finding,) = await self.detect({"SSTP_DUPLEX_POST /sra_{BA195980": ""}, "Microsoft-HTTPAPI/2.0")
        self.assertEqual((finding.name, finding.detail), ("SSTP", "server: Microsoft-HTTPAPI/2.0"))

    async def test_openvpn_access_server_from_banner(self):
        _, (finding,) = await self.detect({"HEAD / ": ""}, "OpenVPN-AS")
        self.assertEqual(finding.name, "OpenVPN Access Server")


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.finding = vpn.VpnFinding("gw", "10.0.0.1", 500, "udp", "IPsec IKEv2", "vendor: x")
        self.results = asyncio.run(scan([Target("gw", "127.0.0.1")], [1], timeout=1, banners=False))
        self.results = [vpn.replace(r, address="10.0.0.1") for r in self.results]

    def test_text_shows_vpn_only_hosts_and_colors(self):
        plain = render_text(self.results, 1.0, findings=[self.finding])
        self.assertIn("Host: gw (10.0.0.1)", plain)
        self.assertIn("  500/udp    IPsec IKEv2  vendor: x", plain)
        self.assertIn("1 VPN service detected.", plain)
        self.assertNotIn("\033[", plain)
        self.assertIn("\033[32mVPN services\033[0m", render_text(self.results, 1.0, findings=[self.finding], color=True))
        self.assertNotIn("VPN", render_text(self.results, 1.0))
        self.assertIn("0 VPN services detected.", render_text(self.results, 1.0, findings=[]))

    def test_json_has_vpn_key_only_when_detection_ran(self):
        host = json.loads(render_json(self.results, 1.0, findings=[self.finding]))["hosts"][0]
        self.assertEqual(
            host["vpn"],
            [{"port": 500, "transport": "udp", "name": "IPsec IKEv2", "detail": "vendor: x"}],
        )
        self.assertNotIn("vpn", json.loads(render_json(self.results, 1.0))["hosts"][0])

    def test_label_services(self):
        tcp = vpn.VpnFinding("gw", "10.0.0.1", 1, "tcp", "OpenVPN")
        unknown = [vpn.replace(r, service="unknown") for r in self.results]
        self.assertEqual(vpn.label_services(unknown, [tcp])[0].service, "openvpn")
        self.assertEqual(vpn.label_services(unknown, [self.finding])[0].service, "unknown")


class CliTest(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(list(args))
        return code, out.getvalue()

    def test_no_arguments_prints_logo_and_commands(self):
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("|__/|__/\\__,_/ .___/ .___/\\___/_/", out)
        self.assertIn("wapper example.com --vpn", out)
        self.assertNotIn("\033[", out)  # no color codes when the output is not a terminal

    def test_vpn_adds_its_ports_and_rejects_quick(self):
        code, out = self.run_cli("127.0.0.1", "-p", "1", "--vpn", "--json", "--all", "-t", "0.3")
        host = json.loads(out)["hosts"][0]
        self.assertEqual(code, 0)
        self.assertEqual({p["port"] for p in host["ports"]}, {1, *vpn.VPN_TCP_PORTS})
        self.assertIn("vpn", host)
        with self.assertRaises(SystemExit) as raised:
            self.run_cli("127.0.0.1", "--vpn", "--quick")
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
