# wapper design

## Purpose

wapper is a port scanner for the reconnaissance phase of an authorized penetration test. It answers three questions about a target: which TCP ports accept connections, what software answers on them, and whether the host runs a VPN service.

## Scope

In scope:

* TCP connect scanning of IPv4 and IPv6 addresses, CIDR blocks and host names
* Port lists and ranges, plus a list of the 100 most common ports
* Banner grabbing, passive first and then with an HTTP probe
* TLS detection with the negotiated protocol version
* VPN detection for IPsec IKE, OpenVPN, PPTP, SSTP and SSL VPN portals
* Text and JSON reports, on screen or in a file

Out of scope for now: SYN scans, general UDP scans, certificate parsing, operating system detection, scripting, and any form of exploitation.

## Constraints

* Standard library only. A security tool with no dependencies has nothing to audit besides its own code, and it installs anywhere Python 3.10 runs.
* No root. Connect scans work through the normal socket API.
* A typo must not start a huge scan. One run is capped at 65536 hosts.

## Modules

* `targets.py` parses port specifications and expands targets into addresses. Host names are resolved once, before the scan starts.
* `services.py` holds the common port list and names the service on a port.
* `scanner.py` connects, classifies the port state, then grabs and cleans the banner.
* `vpn.py` builds the VPN probes, parses the replies and turns them into findings.
* `report.py` renders results as text or JSON.
* `cli.py` parses arguments, runs the scan, writes the report and sets the exit code.

## Decisions

### Port states

An accepted connection is open, a refused one is closed. A timeout or any other socket error is filtered, because from the outside a firewall drop and an unreachable host look the same.

### Worker pool

A fixed number of coroutines consume one shared generator of (target, port) pairs. Creating one task per port would allocate millions of objects on a large range. The pool keeps memory flat and makes `--concurrency` an exact limit on open sockets.

### Banner cleaning

Binary protocols such as MySQL wrap readable text in framing bytes. wapper keeps the first printable run of each line and uses the first line with at least four characters. That turns a MySQL handshake into its version string and drops pure binary noise.

### Service naming

The port number decides the name. An SSH banner overrides it because SSH identifies itself reliably on any port. An HTTP banner names only unknown ports, since a plain HTTP error from port 443 does not make that port plain HTTP.

### Self connections

When scanning localhost, the kernel can pick the scanned port as the source port and connect the socket to itself. wapper compares both ends of the connection and reports such a port as closed.

### TLS

The scanner tries TLS on ports that normally carry it, on ports that stay silent, and on ports that answer a plain request with HTTP 400. The TLS context accepts any certificate and the oldest protocol versions OpenSSL still allows, because the scanner wants to observe the service and has no reason to trust it. Certificate fields are not reported: the standard library only decodes a certificate it has verified.

### VPN probes

Every probe is the first packet a real client would send, and a finding needs a reply that only that protocol produces.

* IKE replies must carry the random SPI wapper sent. Both IKE versions are tried on every host, since IKEv1 support matters to a tester even when IKEv2 also answers.
* An OpenVPN reply must be a server reset that contains the session ID from the probe, which rules out echo services.
* A PPTP reply must carry the protocol magic cookie and the reply message type.
* A portal needs HTTP 200 and product text. Status alone is not enough because many sites answer 200 for any path, and text alone is not enough because error pages repeat the requested path.

UDP checks only run against the fixed VPN ports. wapper has no general UDP scan, so it cannot find OpenVPN or IKE on an unusual UDP port.

### Terminal output

Color is used only when the stream is a terminal and `NO_COLOR` is unset. During a scan the logo goes to stderr, so a report that is piped or redirected stays clean.

### Exit codes

0 for a finished scan, 1 when the report file cannot be written, 2 for invalid arguments, 130 on Ctrl+C.

## Testing

The test suite runs against real listeners on 127.0.0.1: one that speaks first, one that answers HTTP, one that stays silent, a TLS server, and a port with nothing bound. Simulated IKE, OpenVPN, PPTP, SSTP and portal servers cover the VPN checks, including replies that must be rejected such as echoes, wrong SPIs and 404 pages. The suite also covers parsing, target expansion, banner cleaning, both report formats and the argument errors.

Three things were checked by hand. The filtered state needs a host that drops packets, so it was tested against an unroutable address. The IKE, OpenVPN and PPTP probes were run against strongSwan 6.0, OpenVPN 2.6 and pptpd in containers, where strongSwan logged the IKEv2 request as a valid `IKE_SA_INIT` and completed the exchange. The colored output was checked in a pseudo terminal.

## Review notes for 0.2.0

Questions asked of the design before release, and what changed because of them.

1. Does the logo break scripts that parse the output? It would have on stdout, so it moved to stderr and prints only on a terminal.
2. Can an ordinary HTTPS site be reported as a VPN? A test server that answers 404 to everything, and one that serves a normal page, both produce no finding.
3. Is one IKE version enough? No. The first draft stopped at the first reply. It now tries both and reports each version that answers.
4. Why did a real OpenVPN TCP server go undetected in the first full scan? The test server was a single client instance that restarts after any bad packet, and the banner probe had just sent one. A server in normal multi client mode answered every time, so the probe order stayed as it was.
5. Why did strongSwan stop reporting its vendor ID after repeated scans? It limits half open handshakes per address. That is the gateway protecting itself, and the README lists it as a limit.
6. What should an unknown port be called when a VPN is found on it? It now takes the name of the VPN service.
