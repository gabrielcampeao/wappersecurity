import asyncio
import contextlib
import io
import json
import os
import socket
import tempfile
import unittest

from wapper.cli import main
from wapper.report import render_text
from wapper.scanner import clean_banner, scan
from wapper.services import COMMON_PORTS, identify, top_ports
from wapper.targets import Target, expand_targets, parse_ports

LOCALHOST = Target("127.0.0.1", "127.0.0.1")


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class ParsePortsTest(unittest.TestCase):
    def test_lists_and_ranges(self):
        self.assertEqual(parse_ports("443, 22,80,8000-8002,80"), [22, 80, 443, 8000, 8001, 8002])

    def test_rejects_bad_input(self):
        for spec in ("", "abc", "0", "65536", "90-80", "80,,443", "1-2-3"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_ports(spec)


class ExpandTargetsTest(unittest.TestCase):
    def test_cidr_and_single_address(self):
        targets = expand_targets(["10.0.0.0/30", "10.0.0.1", "192.168.1.5"])
        self.assertEqual([t.address for t in targets], ["10.0.0.1", "10.0.0.2", "192.168.1.5"])

    def test_host_name_keeps_its_name(self):
        (target,) = expand_targets(["localhost"])
        self.assertEqual(target.name, "localhost")
        self.assertIn(target.address, ("127.0.0.1", "::1"))

    def test_rejects_huge_and_unresolvable(self):
        for spec in ("10.0.0.0/8", "no such host.invalid"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                expand_targets([spec])


class ServicesTest(unittest.TestCase):
    def test_top_ports(self):
        self.assertEqual(top_ports(3), [22, 80, 443])
        self.assertEqual(len(top_ports(len(COMMON_PORTS))), len(COMMON_PORTS))
        with self.assertRaises(ValueError):
            top_ports(len(COMMON_PORTS) + 1)

    def test_identify(self):
        self.assertEqual(identify(8080, "SSH-2.0-OpenSSH_9.6"), "ssh")
        self.assertEqual(identify(443, "HTTP/1.1 400 Bad Request"), "https")
        self.assertEqual(identify(49999, "HTTP/1.1 200 OK"), "http")
        self.assertEqual(identify(49999), "unknown")


class BannerTest(unittest.TestCase):
    def test_clean_banner(self):
        raw = b"\r\nHTTP/1.1 200 OK\r\nDate: now\r\nServer: nginx/1.24\r\n\r\nServer: body"
        self.assertEqual(clean_banner(raw), "HTTP/1.1 200 OK | nginx/1.24")
        self.assertEqual(clean_banner(b"J\x00\x00\x00\n8.0.36\x00salt\x01\xff\n"), "8.0.36")
        self.assertEqual(clean_banner(b"\x00\x01ok\x7f\r\n"), "")
        self.assertEqual(clean_banner(b"\r\n\r\n"), "")
        self.assertEqual(len(clean_banner(b"A" * 500)), 120)


class ScanTest(unittest.IsolatedAsyncioTestCase):
    async def serve(self, handler) -> int:
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    async def test_states_banners_and_services(self):
        async def ssh(reader, writer):
            writer.write(b"SSH-2.0-Test_1.0\r\n")
            await writer.drain()
            writer.close()

        async def http(reader, writer):
            await reader.readline()
            writer.write(b"HTTP/1.0 200 OK\r\nServer: testd\r\n\r\n")
            await writer.drain()
            writer.close()

        async def silent(reader, writer):
            await reader.read()
            writer.close()

        ssh_port = await self.serve(ssh)
        http_port = await self.serve(http)
        silent_port = await self.serve(silent)
        closed = closed_port()

        ports = [ssh_port, http_port, silent_port, closed]
        results = await scan([LOCALHOST], ports, timeout=1, concurrency=2)
        found = {r.port: r for r in results}

        self.assertEqual([r.port for r in results], sorted(ports))
        self.assertEqual(found[ssh_port].state, "open")
        self.assertEqual(found[ssh_port].service, "ssh")
        self.assertEqual(found[ssh_port].banner, "SSH-2.0-Test_1.0")
        self.assertEqual(found[http_port].banner, "HTTP/1.0 200 OK | testd")
        self.assertEqual(found[http_port].service, "http")
        self.assertEqual((found[silent_port].state, found[silent_port].banner), ("open", ""))
        self.assertEqual(found[closed].state, "closed")

    async def test_quick_scan_skips_banners(self):
        async def ssh(reader, writer):
            writer.write(b"SSH-2.0-Test_1.0\r\n")
            writer.close()

        port = await self.serve(ssh)
        (result,) = await scan([LOCALHOST], [port], timeout=1, banners=False)
        self.assertEqual((result.state, result.banner), ("open", ""))

    async def test_text_report_lists_only_open_ports_by_default(self):
        results = await scan([LOCALHOST], [closed_port()], timeout=1)
        self.assertNotIn("Host:", render_text(results, 0.1))
        self.assertIn("closed", render_text(results, 0.1, show_all=True).splitlines()[4])


class CliTest(unittest.TestCase):
    def setUp(self):
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(list(args))
        return code, out.getvalue()

    def test_json_report(self):
        closed = closed_port()
        code, out = self.run_cli(
            "127.0.0.1", "-p", f"{self.port},{closed}", "--quick", "--json", "--all"
        )
        report = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"], {"open": 1, "closed": 1, "filtered": 0})
        states = {p["port"]: p["state"] for p in report["hosts"][0]["ports"]}
        self.assertEqual(states, {self.port: "open", closed: "closed"})

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "report.txt")
            code, out = self.run_cli("127.0.0.1", "-p", str(self.port), "--quick", "-o", path)
            self.assertEqual((code, out), (0, ""))
            with open(path, encoding="utf-8") as handle:
                self.assertIn(f"{self.port}", handle.read())
            code, _ = self.run_cli("127.0.0.1", "-p", str(self.port), "--quick", "-o", folder)
            self.assertEqual(code, 1)

    def test_usage_errors_exit_with_2(self):
        for args in (
            ["127.0.0.1", "-p", "99999"],
            ["127.0.0.1", "--top", "0"],
            ["127.0.0.1", "-t", "0"],
            ["127.0.0.1", "-c", "nope"],
            ["127.0.0.1", "-p", "80", "--top", "5"],
            ["10.0.0.0/8"],
            [],
        ):
            with self.subTest(args=args), self.assertRaises(SystemExit) as raised:
                self.run_cli(*args)
            self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
