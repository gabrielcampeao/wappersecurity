# wapper 0.1.0 design

## Purpose

wapper is a port scanner for the reconnaissance phase of an authorized penetration test. The first release answers two questions about a target: which TCP ports accept connections, and what software answers on them.

## Scope of 0.1.0

In scope:

* TCP connect scanning of IPv4 and IPv6 addresses, CIDR blocks and host names
* Port lists and ranges, plus a list of the 100 most common ports
* Banner grabbing, passive first and then with an HTTP probe
* Text and JSON reports, on screen or in a file

Out of scope for now: SYN scans, UDP, TLS, operating system detection, scripting, and any form of exploitation. The README roadmap orders the first four.

## Constraints

* Standard library only. A security tool with no dependencies has nothing to audit besides its own code, and it installs anywhere Python 3.10 runs.
* No root. Connect scans work through the normal socket API.
* A typo must not start a huge scan. One run is capped at 65536 hosts.

## Modules

* `targets.py` parses port specifications and expands targets into addresses. Host names are resolved once, before the scan starts.
* `services.py` holds the common port list and names the service on a port.
* `scanner.py` connects, classifies the port state, then grabs and cleans the banner.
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

### Exit codes

0 for a finished scan, 1 when the report file cannot be written, 2 for invalid arguments, 130 on Ctrl+C.

## Testing

The test suite runs against real listeners on 127.0.0.1: one that speaks first, one that answers HTTP, one that stays silent, and a port with nothing bound. It also covers parsing, target expansion, banner cleaning, both report formats and the argument errors. The filtered state has no automated test because it needs a host that drops packets; it was checked by hand against an unroutable address.
