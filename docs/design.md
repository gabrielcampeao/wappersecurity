# wapper design

## Purpose

wapper is a port scanner for the reconnaissance phase of an authorized penetration test. It answers five questions about a target: which TCP ports accept connections, what software answers on them, whether the host runs a VPN service, who hosts the address, and which of the things it saw deserve attention first.

## Scope

In scope:

* TCP connect scanning of IPv4 and IPv6 addresses, CIDR blocks and host names
* Port lists and ranges, plus a list of the 100 most common ports
* Options that follow nmap where the meaning is the same: `-p-`, `-F`, `-T0` to `-T5`, `-iL`, `-4`, `-6`
* Banner grabbing, passive first and then with an HTTP probe
* TLS detection with the negotiated protocol version
* VPN detection for IPsec IKE, OpenVPN, PPTP, SSTP and SSL VPN portals
* SSH audit of the algorithms offered before authentication
* TLS certificate names, issuer and expiry
* Hosting provider from reverse DNS and the address registry
* Web page title, redirect and transport security
* Known flaws of the versions that banners name
* Host discovery before a scan of two or more hosts
* Findings with a severity, drawn from all of the above
* Text and JSON reports, on screen or in a file

Out of scope for now: SYN scans, general UDP scans, operating system detection, scripting, and any form of exploitation.

## Constraints

* Standard library only. A security tool with no dependencies has nothing to audit besides its own code, and it installs anywhere Python 3.8 runs.
* No root. Connect scans work through the normal socket API.
* A typo must not start a huge scan. One run is capped at 65536 hosts.

## Modules

* `targets.py` parses port specifications and expands targets into addresses. Host names are resolved once, before the scan starts.
* `services.py` holds the common port list and names the service on a port.
* `scanner.py` connects, classifies the port state, then grabs and cleans the banner.
* `vpn.py` builds the VPN probes, parses the replies and turns them into findings.
* `cert.py` reads the few certificate fields the report needs from the DER encoding.
* `ssh.py` reads the algorithm offer of an SSH server and judges it.
* `hostinfo.py` looks up the reverse DNS name and the registered network, and names the provider.
* `web.py` requests the front page of web servers and summarizes the answer.
* `cve.py` maps banners to product names and asks the CVE database about each version.
* `notes.py` turns what the other modules observed into findings with a severity.
* `report.py` renders results as text or JSON.
* `cli.py` parses arguments, runs the scan, writes the report and sets the exit code.

## Decisions

### Several processes

One Python process uses one core, and on a target that answers at once the scan is bound by CPU. A scan of 20000 connections or more is therefore cut into pieces of 2048 connections and handed to a pool of up to eight processes, each with its share of the connection limit so the total stays what the user asked for. Smaller scans stay in one process, where starting workers would cost more than it saves. The workers ignore Ctrl+C and the parent terminates them, so an interrupted scan leaves nothing behind. Measured on all 65535 ports of localhost: 6.0 seconds before, 0.9 after.

### Host discovery

A network range is mostly empty addresses, and each one costs a full timeout per port. With two or more targets wapper first asks every host whether it is up: one ICMP echo through an unprivileged datagram socket, and connections to five common ports, where a refusal counts as much as an acceptance. On the lab network of 254 addresses this cut the default scan from 188 seconds to 9.6.

The risk is a host that drops every probe and still has an open port elsewhere. That is why a single target is never skipped, the report always says how many hosts were left out, and `-Pn` turns discovery off. The ping is a bonus and no more: this machine forbids unprivileged ICMP, so it was verified in Alpine and Debian containers, for IPv4 and IPv6.

### Known vulnerabilities

The first version of this check was a table of six flaws that I could state exactly. It was correct and far too small, so wapper now asks a CVE database.

Which database: the NVD API answered 503 when I tried it and limits anonymous clients to five requests in thirty seconds. The CVE database of Shodan needs no key, answered twelve requests in a row, and returns what a tester wants for triage: the CVSS score, the EPSS probability of exploitation and whether the CVE is in the list of flaws exploited in the wild.

For each version wapper sends three small queries: the total, the number exploited in the wild, and the three entries with the highest EPSS. One query for everything would be simpler, but the full answer for Apache 2.4.7 is 600 KB. When the database has no entry for a patch release such as 6.6.1, the query is repeated for 6.6. A 404 means nothing is known and any other failure means the database could not be asked, and only the first is treated as an answer.

Severity is high when a CVE of that version is exploited in the wild, medium when one of the three named has a CVSS of 7 or more, and low otherwise. The old table stays as the fallback for `--no-lookup` and for when the database is unreachable, and it is left out for any port the database answered for, so nothing is reported twice.

What this does not do: it trusts the version in the banner, which distributions keep while they patch, and it trusts the matching of the database, which listed a 2017 CVE of another product for MariaDB 10.6.28. Every finding says to confirm it. It was checked against a real Apache 2.4.49 in a container, where CVE-2021-41773 came first, and against nginx 1.30.5, which gave no finding.

### Detection is on by default

Version 0.2.0 ran VPN detection only with `--vpn`. A tester who has to know in advance what to look for misses what they did not expect, so every scan now runs every check and `--quick` turns them all off. The cost is noise on the target, which the README states. `--vpn` remains and adds the usual VPN ports to the scan.

### SSH audit

The algorithm lists are in the first packet a server sends after the version strings, so wapper reads that packet and disconnects. No key exchange takes place. Each algorithm class has an ordered list of patterns with a severity, and a finding takes the worst severity among its algorithms. Terrapin is reported when the server offers ChaCha20-Poly1305 or a CBC cipher with an encrypt-then-MAC MAC and does not announce the strict key exchange countermeasure.

### Certificates

The standard library returns the raw certificate of an unverified connection but only decodes verified ones. wapper walks the DER structure itself for the subject, issuer, expiry date and alternative names. The parser returns nothing on any malformed input. It was run against 200000 corrupted copies of a real certificate and 50000 random inputs without an unhandled error.

### Hosting provider

Two sources are combined: the reverse DNS name and the network registration from RDAP. Either alone misses cases, since many addresses have no reverse name and registration names are sometimes opaque. The provider list matches on word boundaries where a short name could appear inside another word. The registry query is the only traffic to a third party, so it has its own switch, never runs for private addresses and is capped per run.

### Text from the network

Banners, certificate names, DNS names, registry data and algorithm names all come from machines the tester does not control. Control characters are removed from every such string before it reaches the report, so a hostile server cannot plant terminal escape sequences in the output.

### Installing

Distributions that follow PEP 668 reject `pip install .` outside a virtual environment. Because wapper has no dependencies, `install.sh` packs it into a single executable archive with `zipapp`. That needs no pip, no virtual environment and no network.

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

The scanner tries TLS on ports that normally carry it, on ports that stay silent, and on ports that answer a plain request with HTTP 400. The TLS context accepts any certificate and the oldest protocol versions OpenSSL still allows, because the scanner wants to observe the service and has no reason to trust it. Certificate fields are read by `cert.py`.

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

0 for a finished scan, 1 when the report file cannot be written, 2 for invalid arguments, 130 on Ctrl+C, 141 when the reader of a pipe leaves early.

## Testing

The test suite runs against real listeners on 127.0.0.1: one that speaks first, one that answers HTTP, one that stays silent, a TLS server, and a port with nothing bound. Simulated IKE, OpenVPN, PPTP, SSTP and portal servers cover the VPN checks, including replies that must be rejected such as echoes, wrong SPIs and 404 pages. The suite also covers parsing, target expansion, banner cleaning, both report formats and the argument errors.

Three things were checked by hand. The filtered state needs a host that drops packets, so it was tested against an unroutable address. The IKE, OpenVPN and PPTP probes were run against strongSwan 6.0, OpenVPN 2.6 and pptpd in containers, where strongSwan logged the IKEv2 request as a valid `IKE_SA_INIT` and completed the exchange. The colored output was checked in a pseudo terminal.

For 0.3.0 the suite gained a fake SSH server that sends chosen algorithm lists and misbehaves in six ways, a certificate with alternative names created by `openssl`, registry answers that are malformed or missing, and the new options. It has 79 tests and passes on Python 3.8, 3.9, 3.10, 3.11, 3.12, 3.13 and 3.14. The installed executable was also run on 3.8, 3.12 and 3.14 through the path that uses several processes, because 3.14 starts worker processes in a different way. `install.sh` followed by the suite was run in clean Debian 13, Ubuntu 22.04 and Alpine containers. The automatic detection was also run against scanme.nmap.org, where it named Linode as the host and reported the old SSH algorithms of that server.

## Review notes for 0.3.0

1. Does the tool fail when its output is piped to `head`? It did, with a traceback, in 0.2.0 as well. It now exits quietly with 141.
2. Does the default scan take longer because of the detection? The two IKE probes ran one after the other and cost two timeouts on every host without IPsec. They now run together.
3. What happens with `-T5` on a system that allows 1024 open files? Connections would fail locally and ports would look filtered. wapper raises the limit when it may and lowers the connection count when it may not.
4. Can a server inject terminal escapes through a banner or a certificate? See "Text from the network" above. The SSTP `Server` header was the one place in 0.2.0 that passed text through unfiltered.

5. Did the SSH findings always appear? No. Against scanme.nmap.org they went missing in one run, because the server dropped the audit connection right after the scan had opened others. The audit now tries a second time.
6. Did the ping work? Not at first. It returned false everywhere, also where the system allows it, because the event loop tried to resolve port 0 as a service name. The tests could not see it on a machine that forbids ICMP sockets. It was found by running it in containers, and a test now covers it wherever ICMP is allowed.

## Review notes for 0.2.0

Questions asked of the design before release, and what changed because of them.

1. Does the logo break scripts that parse the output? It would have on stdout, so it moved to stderr and prints only on a terminal.
2. Can an ordinary HTTPS site be reported as a VPN? A test server that answers 404 to everything, and one that serves a normal page, both produce no finding.
3. Is one IKE version enough? No. The first draft stopped at the first reply. It now tries both and reports each version that answers.
4. Why did a real OpenVPN TCP server go undetected in the first full scan? The test server was a single client instance that restarts after any bad packet, and the banner probe had just sent one. A server in normal multi client mode answered every time, so the probe order stayed as it was.
5. Why did strongSwan stop reporting its vendor ID after repeated scans? It limits half open handshakes per address. That is the gateway protecting itself, and the README lists it as a limit.
6. What should an unknown port be called when a VPN is found on it? It now takes the name of the VPN service.
