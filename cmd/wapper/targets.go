package main

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

const maxHosts = 65536

// Target is one host to scan.
type Target struct {
	Name    string // what the user typed
	Address string // IP address the scanner connects to
}

// parsePorts turns a specification such as "22,80,8000-8100" into a sorted port list.
// An open end takes the limit of the range, as in nmap: "-", "-100", "8000-".
func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		first, last, dash := strings.Cut(part, "-")
		low, high := 1, 65535
		var err error
		if first != "" || !dash {
			if low, err = strconv.Atoi(first); err != nil {
				return nil, fmt.Errorf("invalid port specification: %q", part)
			}
		}
		if !dash {
			high = low
		} else if last != "" {
			if high, err = strconv.Atoi(last); err != nil {
				return nil, fmt.Errorf("invalid port specification: %q", part)
			}
		}
		if low < 1 || low > high || high > 65535 {
			return nil, fmt.Errorf("port range out of bounds: %q", part)
		}
		for port := low; port <= high; port++ {
			seen[port] = true
		}
	}
	ports := make([]int, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports, nil
}

// resolve returns the first address of a host name. network is "ip", "ip4" or "ip6".
func resolve(name, network string) (string, error) {
	addresses, err := net.DefaultResolver.LookupIP(nil2ctx(), network, name)
	if err != nil || len(addresses) == 0 {
		return "", fmt.Errorf("cannot resolve target: %q", name)
	}
	return addresses[0].String(), nil
}

// readTargets reads targets from a file: separated by spaces or lines, with # starting a comment.
func readTargets(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var specs []string
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		specs = append(specs, strings.Fields(line)...)
	}
	return specs, lines.Err()
}

// networkHosts lists the usable addresses of a network. As in most tools, the network and
// broadcast addresses of an IPv4 network are left out, and the first address of an IPv6 one.
func networkHosts(prefix netip.Prefix) []netip.Addr {
	prefix = prefix.Masked()
	bits := prefix.Addr().BitLen() - prefix.Bits()
	var all []netip.Addr
	for address := prefix.Addr(); address.IsValid() && prefix.Contains(address); address = address.Next() {
		all = append(all, address)
	}
	switch {
	case bits <= 1:
		return all
	case prefix.Addr().Is4():
		return all[1 : len(all)-1]
	default:
		return all[1:]
	}
}

// addressRange expands "10.0.0.1-50" and "10.0.0.1-10.0.0.50", as nmap writes ranges.
// ok is false when the text is not a range, so that a host name with a dash stays a name.
func addressRange(spec string) (hosts []netip.Addr, ok bool, err error) {
	first, last, dash := strings.Cut(spec, "-")
	start, parseError := netip.ParseAddr(first)
	if !dash || parseError != nil || !start.Is4() {
		return nil, false, nil
	}
	end, parseError := netip.ParseAddr(last)
	if parseError != nil {
		octet, numberError := strconv.Atoi(last)
		if numberError != nil || octet < 0 || octet > 255 {
			return nil, true, fmt.Errorf("invalid address range: %q", spec)
		}
		bytes := start.As4()
		bytes[3] = byte(octet)
		end = netip.AddrFrom4(bytes)
	}
	if !end.Is4() || end.Less(start) {
		return nil, true, fmt.Errorf("invalid address range: %q", spec)
	}
	for address := start; ; address = address.Next() {
		if len(hosts) >= maxHosts {
			return nil, true, fmt.Errorf("%s has more than %d addresses", spec, maxHosts)
		}
		hosts = append(hosts, address)
		if address == end {
			return hosts, true, nil
		}
	}
}

// excludeTargets drops the targets whose address is in the excluded list.
func excludeTargets(targets, excluded []Target) []Target {
	skip := map[string]bool{}
	for _, target := range excluded {
		skip[target.Address] = true
	}
	var kept []Target
	for _, target := range targets {
		if !skip[target.Address] {
			kept = append(kept, target)
		}
	}
	return kept
}

// expandTargets expands IP addresses, ranges, CIDR blocks and host names into scan targets.
func expandTargets(specs []string, network string) ([]Target, error) {
	var targets []Target
	seen := map[string]bool{}
	add := func(name, address string) {
		if !seen[address] {
			seen[address] = true
			targets = append(targets, Target{name, address})
		}
	}
	for _, spec := range specs {
		if len(targets) > maxHosts { // checked per item, so a long list cannot fill the memory
			return nil, fmt.Errorf("more than %d hosts requested", maxHosts)
		}
		if address, err := netip.ParseAddr(spec); err == nil {
			add(address.String(), address.String())
			continue
		}
		if hosts, isRange, err := addressRange(spec); isRange {
			if err != nil {
				return nil, err
			}
			for _, host := range hosts {
				add(host.String(), host.String())
			}
			continue
		}
		prefix, err := netip.ParsePrefix(spec)
		if err != nil {
			address, err := resolve(spec, network)
			if err != nil {
				return nil, err
			}
			add(spec, address)
			continue
		}
		if prefix.Addr().BitLen()-prefix.Bits() > 16 {
			return nil, fmt.Errorf("%s has more than %d addresses", spec, maxHosts)
		}
		for _, host := range networkHosts(prefix) {
			add(host.String(), host.String())
		}
	}
	if len(targets) > maxHosts {
		return nil, fmt.Errorf("more than %d hosts requested", maxHosts)
	}
	return targets, nil
}
