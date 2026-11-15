# wapper

wapper is a TCP port scanner and VPN detector written in Python. It finds open ports on a host or a network range, reads the banner each service sends, checks which ports speak TLS, and can identify VPN services along with the version details they reveal. It uses only the Python standard library and runs without root.

This is version 0.2.0. nmap does far more, and the roadmap below lists what I plan to add next.

## Install

wapper needs Python 3.10 or newer.

```
git clone https://github.com/gabrielcampeao/wappersecurity.git
cd wappersecurity
pip install .
```

You can also skip the install and run `python -m wapper` from the repository folder.

## Usage

Run `wapper` with no arguments to see the logo and the main commands. In a terminal the logo and the port states are colored; set `NO_COLOR=1` to turn that off.

```
$ wapper

 _      ______ _____  ____  ___  _____
| | /| / / __ `/ __ \/ __ \/ _ \/ ___/
| |/ |/ / /_/ / /_/ / /_/ /  __/ /
|__/|__/\__,_/ .___/ .___/\___/_/
            /_/   /_/

  TCP port scanner and VPN detector, version 0.2.0
  Scan only systems you own or have written permission to test.

Commands:
  wapper 192.168.1.10                     scan the 100 most common ports
  wapper 192.168.1.0/24 --top 20          scan every host in a network
  wapper example.com -p 22,80,8000-8100   scan chosen ports and ranges
  wapper example.com --vpn                detect VPN services and versions
  wapper 10.0.0.5 -p 1-65535 --quick      scan all ports without banners
  wapper 10.0.0.5 --json -o report.json   save a JSON report
  wapper -h                               show every option
```

All options:

```
positional arguments:
  targets               IP address, CIDR block or host name

options:
  -h, --help            show this help message and exit
  -p PORTS, --ports PORTS
                        ports to scan, for example "22,80,8000-8100"
  --top N               scan the N most common ports (default: 100)
  -t TIMEOUT, --timeout TIMEOUT
                        seconds to wait for each connection (default: 1.5)
  -c CONCURRENCY, --concurrency CONCURRENCY
                        simultaneous connections (default: 256)
  --vpn                 detect IPsec, OpenVPN, PPTP, SSTP and SSL VPN services
  --quick               skip banner grabbing
  --all                 also list closed and filtered ports
  --json                print the report as JSON
  -o FILE, --output FILE
                        write the report to FILE
  -q, --quiet           do not print the logo
  --version             show program's version number and exit
```

## Examples

This scan ran against scanme.nmap.org, a host the Nmap project keeps online so people can test scanners.

```
$ wapper scanme.nmap.org --top 25
wapper 0.2.0 scan report

Host: scanme.nmap.org (2600:3c01::f03c:91ff:fe18:bb2f)
PORT   STATE     SERVICE  BANNER
22     open      ssh      SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80     open      http     HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu)

Scanned 1 host and 25 ports in 1.50s: 2 open, 19 closed, 4 filtered.
```

This one ran with `--vpn` against a lab on my machine with strongSwan 6.0, OpenVPN 2.6 and pptpd in containers.

```
$ wapper 127.0.0.1 -p 11943 --vpn
wapper 0.2.0 scan report

Host: 127.0.0.1
PORT   STATE     SERVICE  BANNER
1723   open      pptp
11943  open      openvpn
VPN services
  1194/udp   OpenVPN
  1723/tcp   PPTP                   vendor: linux, firmware: 1, host: local
  4500/udp   IPsec IKEv1 and IKEv2  vendor: strongSwan
  11943/tcp  OpenVPN

Scanned 1 host and 8 ports in 0.52s: 2 open, 6 closed, 0 filtered. 4 VPN services detected.
```

## How it works

wapper tries a full TCP connection to each port. A port that accepts is open, one that refuses is closed, and one that gives no answer before the timeout is filtered.

On an open port, wapper waits half a second for the service to speak first, which SSH, FTP and SMTP servers do. If nothing arrives it sends `HEAD / HTTP/1.0` and reads the reply. From an HTTP reply it keeps the status line and the `Server` header. When a port stays silent, answers with HTTP 400, or is a port that normally carries TLS, wapper tries a TLS handshake and repeats the HTTP probe inside it. The report then shows the negotiated TLS version before the banner.

A fixed pool of workers pulls ports from one shared queue, so memory use stays flat even on a scan of all 65535 ports. On my machine that scan of localhost takes about six seconds with `-c 1000 --quick`.

## VPN detection

`--vpn` adds the usual VPN ports to the scan (443, 943, 1194, 1723, 4443, 8443 and 10443) and then runs these checks.

* IPsec, on UDP 500 and 4500. wapper sends an IKEv2 and an IKEv1 handshake and reports which versions answer, plus any vendor ID that names the implementation. A gateway that still accepts IKEv1 is worth a note in a report.
* OpenVPN, on UDP 1194 and on every open TCP port that gave no banner. A server answers the first handshake packet with a reset of its own. The protocol does not reveal the server version before authentication, so wapper reports the service only.
* PPTP, on TCP 1723. The reply carries the vendor name, the firmware revision and the host name.
* SSTP, on every TLS port. wapper reports the `Server` header of the reply.
* SSL VPN portals, on every TLS port: Fortinet FortiGate, Palo Alto GlobalProtect, Cisco AnyConnect, Ivanti Connect Secure, SonicWall, Citrix Gateway and OpenVPN Access Server. A portal counts only when its login page returns HTTP 200 with text specific to the product. For Ivanti, wapper also reads the product version from a page the appliance publishes.

I checked the IPsec, OpenVPN and PPTP probes against real servers. The SSTP and portal checks follow public documentation of those products and so far have run only against simulated servers in the tests, so treat a match from them as a lead to confirm by hand.

## Limits

* Connect scans complete the TCP handshake, so they show up in the logs of the target. There is no SYN scan and no general UDP port scan yet.
* wapper reports the TLS version but does not read the certificate.
* WireGuard cannot be detected. It never answers a packet from someone who lacks the public key of the server.
* An OpenVPN server that uses `tls-auth` or `tls-crypt` ignores the probe for the same reason.
* L2TP is not probed. It normally runs inside IPsec, which the IKE check finds.
* Gateways throttle repeated handshakes. After several scans in a minute, strongSwan answered with less detail and stopped answering IKEv1 until its limit expired.
* Service names come from the port number. A banner or a VPN finding overrides that only for SSH and for ports wapper does not know.
* One run accepts at most 65536 hosts.
* Keep `-c` below the open file limit of your shell (`ulimit -n`). Above it, connections fail locally and the ports look filtered.

## Roadmap

1. TLS certificate details
2. UDP port scanning
3. SYN scanning for users who run as root
4. Version fingerprints for more services

## Tests

```
python -m unittest discover -s tests
```

The tests start real listeners on localhost and scan them, including TLS servers with a certificate created by the `openssl` command. They need no network access and no extra Python packages.

## Legal

Scan only systems you own or have written permission to test. Scanning without permission is a crime in many countries, and the responsibility for how you use this tool is yours.

## License

MIT. See [LICENSE](LICENSE).
