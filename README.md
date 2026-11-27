<div align="center">

<img src="docs/assets/mascot.svg" alt="Wappy, the wapper mascot" width="200">

# wapper

**Fast, dependency-free TCP port scanner for authorized penetration tests.**

[![License](https://img.shields.io/github/license/gabrielcampeao/wappersecurity?label=License&color=21c7a8)](LICENSE)
[![Release](https://img.shields.io/github/v/release/gabrielcampeao/wappersecurity?label=release&color=5b4bb5)](https://github.com/gabrielcampeao/wappersecurity/releases/latest)
[![Tests](https://github.com/gabrielcampeao/wappersecurity/actions/workflows/tests.yml/badge.svg)](https://github.com/gabrielcampeao/wappersecurity/actions/workflows/tests.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/gabrielcampeao/wappersecurity?label=Go&color=00ADD8)](go.mod)
[![Stars](https://img.shields.io/github/stars/gabrielcampeao/wappersecurity?label=stars&color=5b4bb5)](https://github.com/gabrielcampeao/wappersecurity/stargazers)

[Install](#install) · [Usage](#usage) · [How it works](#how-it-works) · [Roadmap](#roadmap) · [Legal](#legal)

</div>

wapper is a TCP port scanner written in Go for the reconnaissance phase of an authorized penetration test. It finds open ports on a host or a network range and then, without being asked, reads the banner of each service, audits SSH servers, reads TLS certificates, detects VPN services and names the hosting provider behind the address. A list of findings with a severity closes the report. It is one static binary built from the Go standard library alone, and it runs without root.

This is version 0.6.0. nmap does far more, and the roadmap below lists what I plan to add next.

## Install

wapper is a single binary with no dependencies. It runs on Linux, macOS, Windows and FreeBSD, and the tests run on all four for every change.

```
git clone https://github.com/gabrielcampeao/wappersecurity.git
cd wappersecurity
sh install.sh
```

On Windows, download `wapper-windows-amd64.exe` from the releases page instead.

`install.sh` puts the binary at `~/.local/bin/wapper`. With Go 1.21 or newer installed it builds from the source. Without Go it downloads the binary of the latest release for your system, with the GitHub CLI when it is installed and with curl or wget otherwise. While this repository is private only the GitHub CLI can download, after `gh auth login`. Pass another folder to install elsewhere, for example `sudo sh install.sh /usr/local/bin`. To update, pull and run it again. To remove wapper, delete that file.

With Go you can also install it in one step:

```
go install github.com/gabrielcampeao/wappersecurity/cmd/wapper@latest
```

The binary is statically linked, so the same file works on any Linux distribution of the same processor type, whatever its age or C library.

## Usage

Run `wapper` with no arguments to see the logo and the main commands. In a terminal the logo and the port states are colored; set `NO_COLOR=1` to turn that off.

```
$ wapper

 _      ______ _____  ____  ___  _____
| | /| / / __ `/ __ \/ __ \/ _ \/ ___/
| |/ |/ / /_/ / /_/ / /_/ /  __/ /
|__/|__/\__,_/ .___/ .___/\___/_/
            /_/   /_/

  TCP port scanner with SSH, TLS, VPN, web, hosting and CVE detection, version 0.6.0
  Scan only systems you own or have written permission to test.

Commands:
  wapper 192.168.1.10                     scan the 100 most common ports
  wapper 192.168.1.0/24 -F                scan the top 20 ports of a network
  wapper example.com -p 22,80,8000-8100   scan chosen ports and ranges
  wapper 10.0.0.5 -p- -T4                 scan all 65535 ports, faster
  wapper 10.0.0.5 -p- --quick             only find open ports, no detection
  wapper -iL targets.txt --json -o r.json scan a list and save a JSON report
  wapper -h                               show every option

SSH, TLS, VPN, web, hosting provider and CVE detection run on their own for every scan.
```

Targets can be addresses, ranges such as `10.0.0.1-50`, CIDR blocks and host names, and `--exclude` leaves some of them out. `--scope FILE` is the other side of that: a file of the addresses, CIDR blocks, ranges and host names an engagement is allowed to touch, and wapper refuses to run when any target falls outside it. The boundary fails closed, so one out-of-scope target, such as a typo, stops the whole scan rather than reaching a system no one authorized.

Several options follow nmap, so they should feel familiar: `-p-` for all ports, `-F` for a fast scan, `-T0` to `-T5` for timing, `-iL` for a target file, `-Pn` to skip host discovery, `-4` and `-6` to pick the address family.

For an engagement that must stay discreet, wapper probes the ports of a scan in a random order, so it does not walk a network address by address; `--sequential` turns that off. `--max-rate` caps how many probes start each second, to stay under a rate the defender watches for. `--user-agent` and `--ssh-banner` set what wapper calls itself to the servers it talks to, so its requests do not stand out as a scanner in their logs; both name wapper by default.

All options:

```
positional arguments:
  targets               IP address, range such as 10.0.0.1-50, CIDR block or
                        host name

options:
  -h, --help            show this help message and exit
  -iL FILE              read targets from FILE
  --exclude LIST        leave out these targets, separated by commas
  -4                    resolve host names to IPv4 only
  -6                    resolve host names to IPv6 only
  -p PORTS, --ports PORTS
                        ports to scan, for example "22,80,8000-8100", or "-p-"
                        for all
  -F, --fast            scan only the 20 most common ports
  --top N               scan the N most common ports (default: 100)
  -T 0-5                timing template, from 0 (slow and quiet) to 5 (fast and
                        noisy) (default: 3)
  -t TIMEOUT, --timeout TIMEOUT
                        seconds to wait for each connection (default: 1.5, set
                        by -T)
  -c CONCURRENCY, --concurrency CONCURRENCY
                        simultaneous connections (default: 256, set by -T)
  --retries N           ask silent ports again N times, to tell a lost packet
                        from a firewall (default: 1, set by -T)
  --sequential          probe the ports in order; by default the order is random
  --max-rate N          start at most N probes a second (default: no limit)
  --user-agent STRING   the User-Agent header to send (default: wapper/VERSION)
  --ssh-banner STRING   the SSH client string to send, after "SSH-2.0-"
                        (default: wapper_VERSION)
  --proxy URL           reach the targets through a SOCKS5 proxy, for example
                        socks5://proxy:1080 (TCP only; UDP probes are skipped)
  --activity-log FILE   append a line to FILE for every connection, as a record
                        of what was touched and when
  --handoff DIR         write a Metasploit resource script and target lists for
                        NetExec, nuclei and ffuf into the existing directory DIR
  --vpn                 also scan the usual VPN ports (VPN detection itself
                        always runs)
  --quick               only find open ports: no banners and no SSH, TLS, VPN,
                        web, hosting or CVE detection
  -Pn                   scan every host, also those that look down (discovery
                        runs for two or more hosts)
  --no-lookup           send nothing to third parties: no reverse DNS, no
                        address registry (RDAP) and no CVE database
  --all                 also list closed and filtered ports
  --json                print the report as JSON
  -o FILE, --output FILE
                        write the report to FILE. A name that ends in .json,
                        .html or .xml (nmap format) chooses that format
  --diff FILE           compare with an earlier JSON report and list what
                        changed
  --fail-on SEVERITY    exit with 3 when a finding is at least this severe:
                        high, medium, low or info
  -q, --quiet           do not print the logo
  --version             show the version and exit
```

The timing templates set the timeout and the number of simultaneous connections. `-t` and `-c` override them.

| Template | Timeout | Connections |
|----------|---------|-------------|
| `-T0` | 10 s | 1 |
| `-T1` | 5 s | 16 |
| `-T2` | 3 s | 64 |
| `-T3` (default) | 1.5 s | 256 |
| `-T4` | 1 s | 512 |
| `-T5` | 0.5 s | 1024 |

During a long scan a counter on stderr shows how many ports are done. It appears only on a terminal, so piped and redirected reports stay clean.

## Reports

The report goes to the terminal as text. `-o` writes it to a file, and the name chooses the format: `report.json` for JSON, `report.html` for a page you can open in a browser and attach to a ticket, `report.xml` for the XML format of nmap, which Metasploit and other tools read with `db_import` so you can carry the open ports straight into the attack phase. The HTML page is one file with no scripts and no links to other sites. The report file can be read only by you (mode 0600, also when it replaces an older file), since it lists the weak points of a network.

When a scan covers more than one host with findings, the text report ends with a list of **priority targets**: the hosts ordered by how easy they look to get into, each with the few findings that make it a target and the MITRE ATT&CK technique each one maps to (T1190 for a public-facing exploit, T1557 for an NTLM relay, T1552 for exposed credentials, and so on). The tags come from the finding text and are a guide for where to point a tool next, not a verdict.

### Comparing two scans

Keep the JSON report of a scan and give it to the next one with `--diff`:

```
$ wapper 10.0.0.0/24 -o monday.json
$ wapper 10.0.0.0/24 --diff monday.json
...
Changes since the earlier report: 2
  closed      10.0.0.10 8080/tcp  was http, now the host does not answer
  opened      10.0.0.40 5432/tcp  postgresql
```

The comparison lists ports that opened or closed, banners that changed, hosts that stopped answering, and findings that are new or resolved. It only speaks about ports the new scan looked at, so a narrower scan does not report everything else as closed.

### In a pipeline

`--fail-on` makes the exit code say what was found. `wapper 10.0.0.5 --fail-on high` exits with 3 when a finding is rated high, and with 0 otherwise. The severities are `high`, `medium`, `low` and `info`, and the code is set for the chosen one and everything above it.

### Stopping a scan early

Ctrl+C stops a scan without losing what it found. No new check starts, the checks under way finish, and the report of the ports checked so far is printed or written to the `-o` file as usual. A line at the end says that the report is partial and how far the scan got:

```
Scanned 1 host and 39320 ports in 3.51s: 6 open, 39313 closed, 1 filtered.
Interrupted with Ctrl+C during the port scan after 39320 of 65535 ports, before any detection ran. This report is partial.
```

The JSON report then has an `interrupted` field with the stage, the ports checked and the ports planned. Press Ctrl+C a second time to quit at once, without a report.

After a partial report wapper exits with 130, also with `--fail-on`, because an incomplete scan should neither pass nor fail a pipeline. When no port was checked yet, nothing is written, so an older file of the same name stays as it was. A run stopped during detection never reports a finding as resolved in `--diff`, since the check that would have found it again may be the one that was stopped. Given a partial report as the earlier one, `--diff` warns that the changes may be incomplete.

## Examples

This scan ran against scanme.nmap.org, a host the Nmap project keeps online so people can test scanners. Nothing besides the target and `-F` was asked for: the hosting provider, the page title and the SSH findings came on their own.

```
$ wapper scanme.nmap.org -F
wapper 0.6.0 scan report

Host: scanme.nmap.org (45.33.32.156)
  Network: LINODE (Linode)
  Hosting: Akamai Linode (cloud/VPS)
PORT   STATE     SERVICE  BANNER
22     open      ssh      SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80     open      http     HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu)
       title: "Go ahead and ScanMe!"
Findings
  high    22/tcp     OpenSSH 6.6.1 has 57 known CVEs, 1 exploited in the wild. Most likely to be exploited: CVE-2018-15473 (CVSS 5.3), CVE-2023-48795 (CVSS 5.9), CVE-2023-38408 (CVSS 9.8); distributions often patch without changing the version, so confirm it
  high    22/tcp     SSH offers weak ciphers: arcfour256, arcfour128, aes128-cbc, 3des-cbc, blowfish-cbc, cast128-cbc, aes192-cbc, aes256-cbc, arcfour, rijndael-cbc@lysator.liu.se
  high    22/tcp     SSH offers weak host keys: ssh-rsa, ssh-dss
  high    22/tcp     SSH offers weak key exchanges: diffie-hellman-group-exchange-sha1, diffie-hellman-group14-sha1, diffie-hellman-group1-sha1
  high    80/tcp     Apache httpd 2.4.7 has 138 known CVEs, 2 exploited in the wild. Most likely to be exploited: CVE-2021-40438 (CVSS 9.0), CVE-2024-38475 (CVSS 9.1), CVE-2021-44790 (CVSS 9.8); distributions often patch without changing the version, so confirm it
  medium  22/tcp     SSH is open to the Terrapin attack (CVE-2023-48795)
  medium  22/tcp     SSH offers weak MACs: hmac-md5-etm@openssh.com, umac-64-etm@openssh.com, hmac-ripemd160-etm@openssh.com, hmac-sha1-96-etm@openssh.com, hmac-md5-96-etm@openssh.com, hmac-md5, hmac-sha1, umac-64@openssh.com, hmac-ripemd160, hmac-ripemd160@openssh.com, hmac-sha1-96, hmac-md5-96

Scanned 1 host and 20 ports in 3.60s: 2 open, 14 closed, 4 filtered. 0 VPN services detected. 7 findings.
```

This one ran with `--vpn` against a lab on my machine with strongSwan 6.0, OpenVPN 2.6 and pptpd in containers.

```
$ wapper 127.0.0.1 -p 11943 --vpn
wapper 0.6.0 scan report

Host: 127.0.0.1
PORT   STATE     SERVICE  BANNER
1723   open      pptp
11943  open      openvpn
VPN services
  1194/udp   OpenVPN
  1723/tcp   PPTP                   vendor: linux, firmware: 1, host: local
  4500/udp   IPsec IKEv1 and IKEv2  vendor: strongSwan
  11943/tcp  OpenVPN

Findings
  high    1723/tcp   PPTP authentication and encryption (MS-CHAPv2, MPPE) are broken
  medium  4500/udp   IKEv1 is still accepted; it is deprecated in favour of IKEv2 (RFC 9395)

Scanned 1 host and 8 ports in 0.52s: 2 open, 6 closed, 0 filtered. 4 VPN services detected. 2 findings.
```

## How it works

wapper tries a full TCP connection to each port. A port that accepts is open, one that refuses is closed, and one that gives no answer before the timeout is filtered.

On an open port, wapper waits half a second for the service to speak first, which SSH, FTP and SMTP servers do. If nothing arrives it sends `HEAD / HTTP/1.0` and reads the reply. From an HTTP reply it keeps the status line and the `Server` header. When a port stays silent, answers with HTTP 400, or is a port that normally carries TLS, wapper tries a TLS handshake and repeats the HTTP probe inside it. The report then shows the negotiated TLS version before the banner.

Some servers speak only SSL 3.0 or SSL 2.0, which no current TLS library accepts. When a handshake fails on a port that does look like TLS, wapper sends a hello by hand and reads which version the server answers with. Such a port is reported as `SSLv3` or `SSLv2` with a finding rated high.

A fixed pool of workers pulls ports from one shared queue, so the number of open connections never passes `--concurrency`. Every port checked stays in memory for the report, about 130 bytes each, so one run checks at most 16.7 million ports (a full scan of a /24, about 2 GB). Split a larger job into several runs.

Ports 9100 to 9107 are only checked for being open. Printers print whatever arrives there, so wapper sends them nothing.

The workers are goroutines, so a scan uses every core of the machine. On mine, all 65535 ports of localhost take 0.3 seconds with `-c 1000 --quick`.

When you give two or more hosts, wapper first checks which of them are up and scans only those. A host counts as up when it answers a ping, or when it accepts or refuses a connection on port 22, 80, 443, 445 or 3389. On a lab network of 254 addresses with four hosts up, the default scan took 9.6 seconds with discovery and 188 seconds without it. A port that gives no answer is asked once more before it is called filtered, because a packet lost on the way looks exactly like a firewall. That second try is skipped on a host where more than one port in five is silent, since that is a filter and asking again would only double the time. A scan of fewer than five ports is always asked again, because there is no share to judge by. `--retries` changes the number of tries, and `-T4` and `-T5` turn them off.

A host behind a firewall that drops all of those probes looks down, so the report says how many hosts were skipped and `-Pn` scans them anyway. The ping needs no root. It works on Windows, on macOS and on Linux systems that allow unprivileged ICMP sockets. Elsewhere, FreeBSD included, the connections decide alone.

## What runs on its own

Every scan runs the checks below. `--quick` turns all of them off and only reports which ports are open.

### SSH

Any port that answers with an SSH version string is treated as SSH, whatever its number. wapper then starts the SSH handshake, reads the list of algorithms the server offers and stops before authentication. It reports protocol 1, weak key exchanges, host keys, ciphers and MACs, and servers open to the Terrapin attack (CVE-2023-48795). It cannot see settings that only apply after login, such as whether passwords are allowed.

### TLS certificates

On every TLS port wapper reads the certificate: the name it was issued to, the issuer, the expiry date and the other names it covers. Those names often reveal more host names of the same organization. An expired certificate, one that expires within 30 days, a self-signed one and a server whose best protocol is older than TLS 1.2 each become a finding. So do an RSA key shorter than 2048 bits, a signature made with SHA-1 or MD5, and a certificate that does not cover the host name you scanned.

### Hosting provider

For every host that answered, wapper looks up the reverse DNS name and asks the public address registry (RDAP, through rdap.org) which network the address belongs to. From both it names the provider when it knows it: AWS, Google Cloud, Azure, DigitalOcean, Linode, Vultr, Hetzner, OVHcloud, Contabo, Oracle Cloud and others are reported as cloud/VPS, and Cloudflare, CloudFront, Fastly, Akamai and Imperva as CDN. A CDN in the report means the open ports belong to the CDN and the real server is somewhere else.

The registry query reveals the address you are looking at to a third party, and the reverse DNS query can reach the name servers of the network you are scanning. `--no-lookup` turns both off, together with the CVE query described below. Private addresses are never sent. Only the first 16 hosts of a run are looked up, because rdap.org limits anonymous clients.

### OSINT: who owns the domain, and the people-search handoff

`--osint` adds a passive look at the target's own records. For a target given by a name, wapper reads the domain registration from RDAP (the same rdap.org, domain side): who registered it, the registrar it was bought from and the registration date, shown as `Registrant`, `Registrar` and `Registered` in the report. Whether an address has DNS is already in the `rDNS` line.

For the people-OSINT tools it writes a handoff, since wapper runs no other program and those need your own authenticated session. With `--handoff`, `--osint` also writes `osint.txt`: per scanned domain, the commands to run next — `theHarvester` and `amass` to gather emails and subdomains, then `ghunt email <email>` on a Google address and `sherlock <username>` on a handle. You run them, under your own authorization.

### Web servers

For every port that answers HTTP, wapper requests the front page and reports its title, where it redirects to and the `X-Powered-By` header. It also fetches `/favicon.ico` and prints its hash in the Shodan form (MurmurHash3 of the base64 of the icon), the fingerprint you paste into Shodan to find the same application on other hosts. An HTTPS server that sends no `Strict-Transport-Security` header becomes a finding, when you scanned it by name.

wapper asks with `OPTIONS` which methods the server allows, and reports the dangerous ones: `PUT` and `DELETE` can change content, `TRACE` enables cross-site tracing. It sends one request carrying the null `Origin` and reports a CORS policy that echoes it back, more so when credentials are allowed too, since a sandboxed page could then read authenticated responses.

A page that a browser renders is also judged by its headers. Missing `Content-Security-Policy`, `X-Frame-Options` and `X-Content-Type-Options` are listed in one finding of severity info. Cookies set without `HttpOnly`, or without `Secure` over HTTPS, become a low finding, and so does a directory listing.

wapper then asks the server for five files that are served by mistake more often than any other: `/.git/HEAD`, `/.env`, `/server-status`, `/phpinfo.php` and `/.DS_Store`. A file counts only when the answer is HTTP 200 and carries text that belongs to that file, because many servers answer 200 with an error page for any path. An exposed Git repository or `.env` file is a high finding.

### Known vulnerabilities

When a banner names a product and a version, wapper asks the public CVE database of Shodan (cvedb.shodan.io) what is recorded for it. The finding gives the number of CVEs, how many of them are known to be exploited in the wild, and the three most likely to be exploited with their CVSS scores. A version with an exploited CVE is rated high. wapper recognises OpenSSH, Dropbear, Apache httpd, nginx, OpenResty, lighttpd, Jetty, OpenSSL, PHP, vsFTPd, ProFTPD, Exim and MariaDB.

The query carries the product and the version, never the address of the target. One run asks about at most 20 different versions.

wapper also carries CVE data of its own, compiled into the binary: every CVE the NVD lists for those 13 products, about 2,200, with the versions each one affects, its CVSS score, its EPSS score and whether CISA lists it as exploited. It answers wherever the online database does not: with `--no-lookup`, when the database cannot be reached or knows nothing of a version, and for the versions past the limit of 20. Reading it sends nothing anywhere. The report then says so and gives the date of the data:

```
Some CVE findings come from the data built into wapper, from 2026-11-22.
```

To refresh it, run `go run ./tools/cvedata` before a release. It downloads the NVD, the CISA catalog of known exploited vulnerabilities and the EPSS scores of FIRST, rewrites `cmd/wapper/cvedata.go` and prints what changed; then run the tests. wapper warns when the data it uses is more than 30 days old. A short list of the best known flaws stays as the last resort, for a version neither source knows.

Read these findings as leads. Distributions patch old versions without changing the number, so the OpenSSH 6.6.1 of an Ubuntu server may have most of its CVEs fixed. The online database also matches by version alone, and now and then it lists a CVE that belongs to another product built on the one you scanned. The built-in data uses the version ranges of the NVD instead and leaves out CVEs that name the product only as the platform of another one, so the two sources can give different counts.

### Handoff to the attack tools

wapper does not exploit anything; `--handoff DIR` writes, into an existing directory, the input the tools that do exploit expect, so you move from recon to the attack phase without retyping targets:

* `metasploit.rc`, a Metasploit resource script that sets up a workspace and, for each finding that maps to a module, writes a `use` / `set RHOSTS` block ready to review and run (for example `exploit/windows/smb/ms17_010_eternalblue` when a host is vulnerable to MS17-010, or `auxiliary/scanner/ssl/openssl_heartbleed`). Pair it with `-o scan.xml` and `db_import scan.xml`.
* `targets-ssh.txt`, `targets-smb.txt`, `targets-rdp.txt`, `targets-ldap.txt` and `targets-web.txt`, one host or URL per line, for `nxc smb targets-smb.txt` (NetExec), `nuclei -l targets-web.txt`, `ffuf -u URL/FUZZ`, and the like.
* `impacket.txt`, the NetExec, impacket and shell commands for each finding (for example `nxc smb HOST -u '' -p '' --shares` for a null session, `snmpwalk -v1 -c public HOST`), and `searchsploit.txt`, a `searchsploit` query for every product version a banner named.

You run those tools yourself, under your own authorization. wapper only names the target and the module.

### SMB, RDP and LDAP weaknesses

On an open SMB port (445 or 139) wapper runs two read-only checks that a red team looks for first. It reads the SMB2 negotiate answer and reports when the server does not require message signing, which is what lets a man in the middle relay authentication (NTLM relay). It then asks whether the server still speaks SMBv1, the obsolete protocol of the EternalBlue family (MS17-010). When SMBv1 is on, wapper opens a null session, connects to the IPC$ share and sends a Peek Named Pipe request with an invalid handle: a server that answers with `STATUS_INSUFF_SERVER_RESOURCES` is vulnerable to MS17-010, and that confirmation replaces the weaker "SMBv1 is enabled" note. When the null session itself succeeds, that is reported too, since an anonymous client can then enumerate users and shares. No exploit is sent; only the status code of the answer is read. On an open RDP port (3389) it asks whether the server accepts standard RDP security, which means Network Level Authentication is not enforced. On an open LDAP port (389) it tries an anonymous bind, and reports it when the server allows one, since the directory can then be read without credentials; it also reads the rootDSE to name the domain. On a TLS port it sends a ClientHello that offers the heartbeat extension and one well-formed heartbeat (its declared length matches its payload, so no memory is read back): a heartbeat answer means the extension is live, which is the precondition of Heartbleed (CVE-2014-0160), reported as a lead to confirm. It also offers only the broken ciphers (RC4, DES, 3DES, the export suites, NULL) and reports a server that still negotiates one. On every host it probes UDP 161 with the `public` SNMP community, the SNMP equivalent of the anonymous account, and reports the system description when the agent answers. On an open DNS port (53) it asks the name server for a zone transfer (AXFR) of the scanned name and its parent, and reports a server that hands out the zone, which lists the hosts of the network. These checks only read the server's own answer; none logs in with a password or sends an exploit.

### Exposed services

Open ports of services that should not face an untrusted network become findings: Telnet, FTP, the r-services, a Docker API without TLS, and databases and caches such as Redis, MongoDB, Elasticsearch and memcached. These come from the port number, so read them as a prompt to check.

Where the service can answer the question itself, wapper asks it. Redis gets a `PING`, memcached a `version`, and Elasticsearch, the Docker API, CouchDB and etcd one GET request. A service that answers without asking for a password becomes a high finding that replaces the guess. One that asks for authentication becomes a low finding instead. An FTP server is tried with the public account `anonymous`, and letting it in is a medium finding.

These checks only read. wapper never tries a guessed password, never writes data and never changes a setting. `--quick` turns them off with all other detection.

### VPN services

VPN detection probes the open ports found and the usual VPN UDP ports. `--vpn` also adds the usual VPN TCP ports to the scan (443, 943, 1194, 1723, 4443, 8443 and 10443), which matters when you chose the ports with `-p`.

* IPsec, on UDP 500 and 4500. wapper sends an IKEv2 and an IKEv1 handshake and reports which versions answer, plus any vendor ID that names the implementation. A gateway that still accepts IKEv1 is worth a note in a report.
* OpenVPN, on UDP 1194 and on every open TCP port that gave no banner. A server answers the first handshake packet with a reset of its own. The protocol does not reveal the server version before authentication, so wapper reports the service only.
* PPTP, on TCP 1723. The reply carries the vendor name, the firmware revision and the host name.
* SSTP, on every TLS port. wapper reports the `Server` header of the reply.
* SSL VPN portals, on every TLS port: Fortinet FortiGate, Palo Alto GlobalProtect, Cisco AnyConnect, Ivanti Connect Secure, SonicWall, Citrix Gateway and OpenVPN Access Server. A portal counts only when its login page returns HTTP 200 with text specific to the product. For Ivanti, wapper also reads the product version from a page the appliance publishes.

A gateway that accepts IKEv1 and any PPTP server also become findings.

I checked the IPsec, OpenVPN and PPTP probes against real servers. The SSTP and portal checks follow public documentation of those products and so far have run only against simulated servers in the tests, so treat a match from them as a lead to confirm by hand.

## What wapper does on your machine and on the network

A security tool runs with your access against systems you are responsible for, so it should be easy to check what it does.

* It connects to the targets you give it, and to nothing else, when you pass `--no-lookup`.
* Without that option it also asks two public services: rdap.org for the owner of an address and cvedb.shodan.io for the CVEs of a version. The first receives the address, the second a product name and a version.
* What it sends to a target only reads: connections, handshakes, GET requests, a Redis `PING`, a memcached `version` and an FTP login as `anonymous`. It never guesses a password and never writes to a service. Printer ports 9100 to 9107 receive nothing.
* It sends no usage data and checks for no updates.
* It writes the report you name with `-o`, and the activity log you name with `--activity-log`, and nothing else; it reads the files you name with `-iL`, `--diff` and `--scope`. Its CVE data is compiled in, so it reads no data file and downloads none.
* With `--proxy` it connects to the targets through the SOCKS5 proxy you name instead of directly; without it there is no proxy.
* It starts no other program.
* It is built from the Go standard library alone. `go.mod` lists no dependency.

An engagement often needs a record of what a scan touched, so the blue team can tell an authorized test from a real attack; `--activity-log FILE` appends one JSON line per connection, with the time, the address and the result. To reach a network that only a compromised host can see, `--proxy socks5://host:port` sends every TCP connection through that SOCKS5 proxy (set up with `ssh -D` or chisel); UDP probes, which a SOCKS5 proxy cannot carry, are skipped rather than sent straight out.

Tests in `audit_test.go` hold the code to this. They fail when a source file names a host other than those two, contains an IP address outside the reserved ranges, imports the packages that run programs or load code, writes a file anywhere else, or when `go.mod` gains a dependency. I also traced the binary with strace during a scan: with `--no-lookup` it reached only the target, and with lookups on it reached the local DNS resolver and the two addresses of cvedb.shodan.io besides. It opened no file for writing and started no process.

The workflows pin every action to a commit, and each change is checked with govulncheck. Every release comes with `SHA256SUMS`. The CVE data is built by `tools/cvedata`, run by hand, which is the only program that talks to the NVD, CISA and FIRST.

## Limits

* Connect scans complete the TCP handshake, so they show up in the logs of the target. The detection adds more requests on top: UDP probes, an SSH handshake and several HTTPS requests per TLS port. Use `--quick` when you need to stay quiet. There is no SYN scan and no general UDP port scan yet.
* The hosting provider comes from names and registration data. A provider that is not in the list is shown by its network name only, and a VPN or proxy in front of a host hides what is behind it.
* WireGuard cannot be detected. It never answers a packet from someone who lacks the public key of the server.
* An OpenVPN server that uses `tls-auth` or `tls-crypt` ignores the probe for the same reason.
* L2TP is not probed. It normally runs inside IPsec, which the IKE check finds.
* Gateways throttle repeated handshakes. After several scans in a minute, strongSwan answered with less detail and stopped answering IKEv1 until its limit expired.
* Service names come from the port number. A banner or a VPN finding overrides that only for SSH and for ports wapper does not know.
* One run accepts at most 65536 hosts.
* wapper lowers `-c` when the open file limit of the system is too small for it.

## Roadmap

1. UDP port scanning
2. SYN scanning for users who run as root
3. Version fingerprints for more services
4. Version ranges for the online CVE database too, as the built-in data already has them
5. Resuming a scan that was interrupted

## Tests

```
go test -race ./cmd/... ./tools/...
```

To rebuild the CVE data: `go run ./tools/cvedata`. It takes about two minutes, or a few seconds with an NVD API key in `NVD_API_KEY`.

The tests start real listeners on localhost and scan them, including TLS servers with a certificate created in the test. Fuzz tests feed random bytes to every parser that reads data from the network. The tests need no network access and no packages besides Go.

## Legal

Scan only systems you own or have written permission to test. Scanning without permission is a crime in many countries, and the responsibility for how you use this tool is yours.

## License

MIT. See [LICENSE](LICENSE).
