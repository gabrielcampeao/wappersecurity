# wapper

wapper is a TCP port scanner written in Python. It finds open ports on a host or a network range, reads the banner each service sends, and prints the result as a table or as JSON. It uses only the Python standard library and runs without root.

This is version 0.1.0, the first release. It does TCP connect scans and banner grabbing. nmap does far more, and the roadmap below lists what I plan to add next.

## Install

wapper needs Python 3.10 or newer.

```
git clone https://github.com/gabrielcampeao/wappersecurity.git
cd wappersecurity
pip install .
```

You can also skip the install and run `python -m wapper` from the repository folder.

## Usage

```
wapper 192.168.1.10                      # 100 most common ports
wapper 192.168.1.0/24 --top 20           # every host in a network
wapper example.com -p 22,80,8000-8100    # chosen ports and ranges
wapper 10.0.0.5 -p 1-65535 --quick       # all ports, no banners
wapper 10.0.0.5 --json -o report.json    # JSON report in a file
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
  --quick               skip banner grabbing
  --all                 also list closed and filtered ports
  --json                print the report as JSON
  -o FILE, --output FILE
                        write the report to FILE
  --version             show program's version number and exit
```

## Example

This scan ran against scanme.nmap.org, a host the Nmap project keeps online so people can test scanners.

```
$ wapper scanme.nmap.org --top 25
wapper 0.1.0 scan report

Host: scanme.nmap.org (2600:3c01::f03c:91ff:fe18:bb2f)
PORT   STATE     SERVICE  BANNER
22     open      ssh      SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80     open      http     HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu)

Scanned 1 host and 25 ports in 1.50s: 2 open, 19 closed, 4 filtered.
```

## How it works

wapper tries a full TCP connection to each port. A port that accepts is open, one that refuses is closed, and one that gives no answer before the timeout is filtered.

On an open port, wapper waits half a second for the service to speak first, which SSH, FTP and SMTP servers do. If nothing arrives it sends `HEAD / HTTP/1.0` and reads the reply. From an HTTP reply it keeps the status line and the `Server` header.

A fixed pool of workers pulls ports from one shared queue, so memory use stays flat even on a scan of all 65535 ports. On my machine that scan of localhost takes about six seconds with `-c 1000 --quick`.

## Limits

* Connect scans complete the TCP handshake, so they show up in the logs of the target. There is no SYN scan and no UDP scan yet.
* wapper does not speak TLS. It reports an HTTPS port as open but cannot read a banner from it.
* Service names come from the port number. The banner overrides that only when it identifies SSH, or HTTP on a port wapper does not know.
* One run accepts at most 65536 hosts.
* Keep `-c` below the open file limit of your shell (`ulimit -n`). Above it, connections fail locally and the ports look filtered.

## Roadmap

1. TLS probing with certificate details
2. UDP scanning
3. SYN scanning for users who run as root
4. Version fingerprints for more services

## Tests

```
python -m unittest discover -s tests
```

The tests start real listeners on localhost and scan them. They need no network access and no extra packages.

## Legal

Scan only systems you own or have written permission to test. Scanning without permission is a crime in many countries, and the responsibility for how you use this tool is yours.

## License

MIT. See [LICENSE](LICENSE).
