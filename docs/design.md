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
* Web page title, redirect, transport security, security headers and cookie flags
* Files served by mistake, such as `/.git/` and `/.env`
* Services that answer without authentication: Redis, memcached, Elasticsearch, Docker, CouchDB, etcd and anonymous FTP
* Known flaws of the versions that banners name
* Host discovery before a scan of two or more hosts
* Findings with a severity, drawn from all of the above
* Text and JSON reports, on screen or in a file

Out of scope for now: SYN scans, general UDP scans, operating system detection, scripting, and any form of exploitation.

## Constraints

* Standard library only. A security tool with no dependencies has nothing to audit besides its own code, and the result is one static binary that runs on any system Go compiles for.
* No root. Connect scans work through the normal socket API.
* A typo must not start a huge scan. One run is capped at 65536 hosts.

## Files

Everything lives in `cmd/wapper`, as one Go package.

* `targets.go` parses port specifications and expands targets into addresses. Host names are resolved once, before the scan starts.
* `services.go` holds the common port list and names the service on a port.
* `scanner.go` connects, classifies the port state, then grabs and cleans the banner.
* `vpn.go` builds the VPN probes, parses the replies and turns them into findings.
* `cert.go` picks the few certificate fields the report needs.
* `ssh.go` reads the algorithm offer of an SSH server and judges it.
* `hostinfo.go` looks up the reverse DNS name and the registered network, and names the provider; `osint.go` adds the domain registration lookup and the GHunt/Sherlock handoff for --osint.
* `web.go` requests the front page of web servers and summarizes the answer; `webrecon.go` adds the HTTP method and CORS checks and the Shodan favicon hash.
* `snmp.go` reads sysDescr with the public community, `dns.go` tries a zone transfer, and `tlscheck.go` offers only weak ciphers to see if the server takes one.
* `checks.go` asks services whether they let anyone in and web servers for files served by mistake.
* `vulnchecks.go` runs the read-only SMB, RDP and LDAP checks; `ms17010.go` confirms MS17-010 through a null session; `heartbleed.go` tests the TLS heartbeat; `handoff.go` writes the Metasploit script and the target lists.
* `export.go` writes the nmap XML a tool imports, and ranks the hosts into priority targets with their ATT&CK techniques.
* `scope.go` matches a target against the authorized `--scope`, and `opsec.go` holds the probe order, the rate gate and the identity strings.
* `netproxy.go` is the one place every target connection goes through: the SOCKS5 proxy of `--proxy` and the record of `--activity-log`.
* `cve.go` maps banners to product names and asks the CVE database about each version.
* `cvebuiltin.go` matches a version against the CVE data compiled into wapper, which `cvedata.go` holds. `tools/cvedata` writes that file.
* `notes.go` turns what the other modules observed into findings with a severity.
* `report.go` renders results as text or JSON, and `html.go` as an HTML page.
* `diff.go` compares a scan with an earlier report.
* `legacy.go` finds servers stuck on SSL 3.0 and SSL 2.0.
* `main.go` parses arguments, runs the scan, writes the report and sets the exit code.

## Decisions

### Go

Versions up to 0.3.0 were written in Python. 0.4.0 is a port to Go, file by file, that keeps the options, the report formats and the exit codes. The workers are goroutines, so a scan uses every core, and wapper is one static binary that needs nothing installed on the machine.

To check the port, both versions scanned the same targets and their JSON reports were compared field by field: localhost, a lab network with a vulnerable Apache, a current nginx, PostgreSQL and MariaDB, and github.com. More than 3000 fields, no differences. The usage errors were compared too, and both versions exit with the same codes.

### Host discovery

A network range is mostly empty addresses, and each one costs a full timeout per port. With two or more targets wapper first asks every host whether it is up: one ICMP echo through an unprivileged datagram socket, and connections to five common ports, where a refusal counts as much as an acceptance. On the lab network of 254 addresses this cut the default scan from 188 seconds to 9.6.

The risk is a host that drops every probe and still has an open port elsewhere. That is why a single target is never skipped, the report always says how many hosts were left out, and `-Pn` turns discovery off. The ping is a bonus and no more: this machine forbids unprivileged ICMP, so it was verified in Alpine and Debian containers, for IPv4 and IPv6.

### Known vulnerabilities

The first version of this check was a table of six flaws that I could state exactly. It was correct and far too small, so wapper now asks a CVE database.

Which database: the NVD API answered 503 when I tried it and limits anonymous clients to five requests in thirty seconds. The CVE database of Shodan needs no key, answered twelve requests in a row, and returns what a tester wants for triage: the CVSS score, the EPSS probability of exploitation and whether the CVE is in the list of flaws exploited in the wild.

For each version wapper sends three small queries: the total, the number exploited in the wild, and the three entries with the highest EPSS. One query for everything would be simpler, but the full answer for Apache 2.4.7 is 600 KB. When the database has no entry for a patch release such as 6.6.1, the query is repeated for 6.6. A 404 means nothing is known and any other failure means the database could not be asked, and only the first is treated as an answer.

A run makes dozens of these queries, and also the RDAP queries, so all of them share one HTTP client that keeps its connections alive. The first query to a service pays for the TCP and TLS handshake; the rest reuse the connection, which is most of the weight of a lookup. The queries, the headers and the answers are unchanged, so this only makes them lighter; the body of a non-200 answer, and anything past the size limit of a large one, is drained so the connection can be reused.

Severity is high when a CVE of that version is exploited in the wild, medium when one of the three named has a CVSS of 7 or more, and low otherwise. Where the database gives no answer, the CVE data built into wapper does (see below). The old table is the last resort, for a version neither source knows, and it is left out for any port one of them answered for, so nothing is reported twice.

What this does not do: it trusts the version in the banner, which distributions keep while they patch, and it trusts the matching of the database, which listed a 2017 CVE of another product for MariaDB 10.6.28. Every finding says to confirm it. It was checked against a real Apache 2.4.49 in a container, where CVE-2021-41773 came first, and against nginx 1.30.5, which gave no finding.

### Built-in CVE data

The online database answers only when wapper may and can reach it, and only for 20 versions a run. Everything else used to fall back on a list of six flaws, which aged with every release. wapper now carries the CVEs of the 13 products it recognises, as the NVD records them.

Where the data comes from: the NVD for the affected versions and the CVSS score, since it is the source the others copy and it gives version ranges rather than single versions; the CISA catalog for the CVEs known to be exploited; FIRST for the EPSS score that ranks them, the same order the online database uses. All three are public and need no key. A CVE that names the product only as the platform another product runs on is left out, which avoids the kind of wrong match the online database made for MariaDB.

How it gets into the binary: `tools/cvedata` writes it as Go source, `cvedata.go`, one CVE per line. The audit tests forbid the `embed` package, and generated source keeps that rule while still putting the data in the binary, with nothing to read at run time. Version numbers such as 1.3.1.1 look like addresses, so the address check of the audit tests skips this file, and `TestBuiltinCVEData` checks instead that each of its strings is a CVE identifier or a version range.

How it stays current: the tool is run by hand before a release, and no automation changes the repository on its own. It runs on the machine of the maintainer, not of the user, so the promise that wapper talks to two services and writes one file still holds. The tool refuses data in which a product loses more than a tenth of its CVEs, which is what a partial answer of the NVD during an outage looks like, and it prints the new CVEs, the ones newly known to be exploited and the ones removed. wapper warns when the data it used is more than 30 days old, which is the reminder to run it again.

Versions compare as numbers, with letters after numbers (OpenSSL 1.1.1k after 1.1.1) and release candidates before the release. Two cleanups match the NVD to what banners show: the `p1` of OpenSSH and the date suffix of Jetty are dropped.

### Retries

A lost packet and a firewall look the same from outside: no answer. Scanners that never ask again report open ports as filtered when the network is busy, and that is a common complaint about the fast ones. wapper asks a silent port once more. The second try is skipped on a host where more than one port in five is silent, because that pattern is a filter and a retry would double the time of the scan for nothing.

### Comparing scans

The earlier report is the JSON file wapper wrote, so no database or state folder is involved. Three rules keep the comparison honest. A port is only called closed when this scan looked at it. A host that discovery found down counts as scanned, so the ports it had open are reported as closed, which was a bug in the first draft: the host that disappeared was the one change the comparison did not show. Findings are compared only when this run looked for findings.

Text from the old file is cleaned of control characters like text from the network, since the file may come from someone else.

### Ctrl+C

Up to 0.6.0 Ctrl+C ended the process at once, and a long scan lost everything it had found. Now the first Ctrl+C closes a channel that every worker pool checks before it starts a job: the port scan, the retries, host discovery and each detection step. The jobs under way finish, since each is bounded by the timeout, and the report is written from what they returned. A second Ctrl+C still ends the process at once, for when a slow check is not worth the wait.

The report says where the run stopped, and the rules for comparing scans take it into account. A port that was never checked is not in the report, so it is not called closed. A run stopped during detection does not call any finding resolved. A run stopped before any port was checked writes nothing, so that an empty file does not replace an earlier report. The exit code is 130 whatever was found, because a pipeline should not pass or fail on half a scan.

### HTML report

The page is one file with inline styles, no scripts and no reference to any other site, so it works offline and can be attached to a ticket. It is rendered with `html/template`, which escapes every value. That matters here more than in most programs, because banners, page titles and certificate names are written by the machines being scanned. A test feeds markup through every field and checks that none of it survives.

### Trust

wapper is run by people with access to networks, against machines they answer for. What it may do is therefore written down in the README and enforced by tests in `audit_test.go`: which hosts the code may name, which addresses it may contain, which packages it may import, where it may write, and that it has no dependencies. Each of those tests was checked by breaking the rule on purpose and watching it fail.

The same was checked from outside with strace during a scan. With `--no-lookup` the process connected only to the target. With lookups on it also reached the local resolver and the two addresses of the CVE database. It opened no file for writing and started no process.

The workflows pin actions to commits, since a moved tag on a third party action would otherwise run new code with access to the repository. Each change runs govulncheck against the code and the Go version.

### Detection is on by default

Version 0.2.0 ran VPN detection only with `--vpn`. A tester who has to know in advance what to look for misses what they did not expect, so every scan now runs every check and `--quick` turns them all off. The cost is noise on the target, which the README states. `--vpn` remains and adds the usual VPN ports to the scan.

### SSH audit

The algorithm lists are in the first packet a server sends after the version strings, so wapper reads that packet and disconnects. No key exchange takes place. Each algorithm class has an ordered list of patterns with a severity, and a finding takes the worst severity among its algorithms. Terrapin is reported when the server offers ChaCha20-Poly1305 or a CBC cipher with an encrypt-then-MAC MAC and does not announce the strict key exchange countermeasure.

### Certificates

The TLS library of Go hands over the certificate of a connection it was told not to verify, already decoded. wapper takes the subject, issuer, expiry date and alternative names from it.

### Hosting provider

Two sources are combined: the reverse DNS name and the network registration from RDAP. Either alone misses cases, since many addresses have no reverse name and registration names are sometimes opaque. The provider list matches on word boundaries where a short name could appear inside another word. The registry query is the only traffic to a third party, so it has its own switch, never runs for private addresses and is capped per run.

### Text from the network

Banners, certificate names, DNS names, registry data and algorithm names all come from machines the tester does not control. Control characters are removed from every such string before it reaches the report, so a hostile server cannot plant terminal escape sequences in the output.

### Installing

wapper is a static binary, built with cgo turned off, so it does not depend on the C library of the system. `install.sh` builds it when Go is present and downloads a release binary when it is not. A release is made by pushing a version tag, which builds the binaries for eight systems and attaches them with their checksums.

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

The scanner tries TLS on ports that normally carry it, on ports that stay silent, and on ports that answer a plain request with HTTP 400. The TLS configuration accepts any certificate, every cipher suite and versions back to TLS 1.0, because the scanner wants to observe the service and has no reason to trust it. Go has no SSL 3.0 and no SSL 2.0. For servers stuck there, `legacy.go` sends a ClientHello by hand, in the SSL 3.0 record format and without extensions, and reads the version in the answer. A second probe sends an SSL 2.0 hello. Neither needs cryptography, since the version is known before any key is exchanged. They only run when the failed handshake looked like TLS or the port normally carries it, so a silent port costs no extra wait. Both were checked against OpenSSL 1.0.1e servers limited to SSL 3.0, TLS 1.0 and SSL 2.0. Certificate fields are read by `cert.go`.

### VPN probes

Every probe is the first packet a real client would send, and a finding needs a reply that only that protocol produces.

* IKE replies must carry the random SPI wapper sent. Both IKE versions are tried on every host, since IKEv1 support matters to a tester even when IKEv2 also answers.
* An OpenVPN reply must be a server reset that contains the session ID from the probe, which rules out echo services.
* A PPTP reply must carry the protocol magic cookie and the reply message type.
* A portal needs HTTP 200 and product text. Status alone is not enough because many sites answer 200 for any path, and text alone is not enough because error pages repeat the requested path.

UDP checks only run against the fixed VPN ports. wapper has no general UDP scan, so it cannot find OpenVPN or IKE on an unusual UDP port.

### From recon to the attack

wapper does not exploit anything, by design, so the value it adds past the findings is pointing the tools that do exploit at the right place. A `.xml` report is written in the XML format of nmap, enough of it that Metasploit reads it with `db_import`: host, address, host name, and each open port with its state and service. The text report ends, for a scan of more than one host with findings, with a list of priority targets: the hosts ranked by a score that starts from the worst severity and rises for the marks of a foothold anyone could use, such as a service with no password or a CVE exploited in the wild. Each reason carries the MITRE ATT&CK technique a keyword in its text maps to, so the list reads as a plan. The mapping and the score are heuristics from the finding text, stated as such, not a measured verdict.

`--handoff DIR` goes further and writes the input the attack tools read, into an existing directory (it does not create one, since the audit tests forbid `os.MkdirAll`). `metasploit.rc` is a resource script: a workspace, a reminder to `db_import` the XML, and a `use` / `set RHOSTS` block for every finding that maps to a module, the mapping being a table from a keyword in the finding to a module name. The `targets-*.txt` files are host or URL lists, one per line, grouped by service, for NetExec, nuclei and ffuf. wapper writes them and nothing else; the operator runs the tools. The files are written by one call site in `main.go`, so the audit test allows three writes now, the report, the activity log and the handoff files, all still in `main.go`.

### SMB, RDP, LDAP and the validation checks

These confirm a weakness from what the server announces, without logging in or sending an exploit, so they stay inside the rule that wapper only reads. SMB signing and SMBv1 both come from the negotiate step: the SMB2 negotiate response carries a security mode whose bit says whether signing is required, and a separate SMB1 negotiate shows whether the server still accepts an SMBv1 dialect, the precondition of MS17-010. RDP sends an X.224 connection request that asks only for standard RDP security; a server that confirms it, rather than answering with a negotiation failure, does not require Network Level Authentication. The checks run beside the other detection, keyed on the service name, and a closed or silent port yields nothing. When SMBv1 is on, wapper confirms MS17-010 itself: it opens a null session, connects to the IPC$ share and sends a Peek Named Pipe transaction with an invalid handle, then reads the NT status of the answer. A vulnerable host returns `STATUS_INSUFF_SERVER_RESOURCES` (0xC0000205); the confirmation replaces the weaker SMBv1 note, so the report is not noisy. No exploit and no write is sent, only the four requests the check needs, and the status is read. On a TLS port, `heartbleed.go` sends a raw ClientHello that offers the heartbeat extension and then one well-formed heartbeat, whose declared length equals its payload so the server returns no extra memory; a heartbeat answer means the extension is live, the precondition of Heartbleed, which wapper reports as a lead rather than proof, since proving the bug needs the malformed over-read it will not send. The SMB session setup and the ClientHello are built by hand and verified against simulated servers, as the SSTP and portal checks are, so a match is a strong lead to confirm against a known host. LDAP is checked with an anonymous simple bind, built as BER by hand since the standard library has no LDAP; a result code of zero means the directory is readable without credentials, and a base-scope search of the rootDSE then names the domain. Only plaintext LDAP on 389 is checked; LDAP over TLS on 636 is left for later, like FTP over TLS.

### One place to connect

Every connection to a target goes through `dialTCP` or `dialUDP` in `netproxy.go`, so two engagement needs are met in one place. `--proxy` sends the TCP connections through a SOCKS5 proxy (RFC 1928, with the username/password method of RFC 1929), to reach a network only a pivot host can see; the SOCKS5 client is written by hand, since the standard library has none. UDP cannot cross a SOCKS5 proxy, so a UDP probe under `--proxy` is skipped rather than sent straight out, which would reveal the real source. `--activity-log` appends one JSON line per connection, the record a blue team reads to separate an authorized test from an attack. Neither touches the two third-party services, which keep their own path; `--no-lookup` still governs those. The dial is a package variable, so the tests replace it to drive a proxy or a log without a real one, and the audit test now allows the two file writes, the report and the log, both still opened only in `main.go`.

### Scope

An engagement is authorized for a list of addresses, and scanning anything else is the mistake a tester most fears. `--scope` holds that list, in the form of a target file, and the run fails before any probe when a target is outside it. It fails closed: one out-of-scope target, which is usually a typo, stops the whole run and is named, rather than being dropped while the rest is scanned. The check compares the resolved address against CIDR blocks and ranges without expanding them, so a `/8` in the scope costs nothing. A host name in the scope is resolved once, like a target.

### Staying discreet

A connect scan always shows in the logs of the target, so wapper cannot be silent, but it can be less obvious. The ports of a scan are probed in a random order by default, so a worker does not march through a network host by host and port by port; `--sequential` restores the plain order, which the tests use when they expect a known order. `--max-rate` gates how many probes start each second, with a ticker shared by the workers that also unblocks on Ctrl+C so a slow rate does not hold up the stop. `--user-agent` and `--ssh-banner` set the two strings wapper otherwise reveals itself with, the HTTP `User-Agent` and the SSH client identification; both are validated to hold no line break, so neither can inject a header or a second protocol line. The defaults still name wapper, because the honest value is the right one unless the operator chooses otherwise.

### Terminal output

Color is used only when the stream is a terminal and `NO_COLOR` is unset. During a scan the logo goes to stderr, so a report that is piped or redirected stays clean.

### Exit codes

0 for a finished scan, 1 when the report file cannot be written, 2 for invalid arguments, 130 on Ctrl+C (after the partial report is written), 141 when the reader of a pipe leaves early.

## Testing

The test suite runs against real listeners on 127.0.0.1: one that speaks first, one that answers HTTP, one that stays silent, a TLS server, and a port with nothing bound. Simulated IKE, OpenVPN, PPTP, SSTP and portal servers cover the VPN checks, including replies that must be rejected such as echoes, wrong SPIs and 404 pages. The suite also covers parsing, target expansion, banner cleaning, both report formats and the argument errors.

Three things were checked by hand. The filtered state needs a host that drops packets, so it was tested against an unroutable address. The IKE, OpenVPN and PPTP probes were run against strongSwan 6.0, OpenVPN 2.6 and pptpd in containers, where strongSwan logged the IKEv2 request as a valid `IKE_SA_INIT` and completed the exchange. The colored output was checked in a pseudo terminal.

The suite has 202 tests and 8 fuzz tests, and covers 95 percent of the statements of wapper. Eight more tests cover `tools/cvedata` against simulated NVD, CISA and EPSS servers. It runs with the race detector. Five fuzz tests feed random bytes to every parser that reads from the network, and each ran for 25 seconds without a failure. The other two check properties: the header lookup that replaced a regular expression after 0.6.0 gives the same answer as the expression for any response (2.5 million inputs), and the order of addresses in `--diff` never contradicts itself, which sorting needs. The binary was run in clean Debian 13, Ubuntu 22.04 and Alpine containers that have neither Go nor Python. Every change runs the suite on Linux, macOS, Windows and FreeBSD. The Windows build has its own code for three things the other systems share: telling a refused connection from a filtered one, the ICMP ping, and switching the console to ANSI colors.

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
