package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// An engagement is run against an agreed list of addresses. --scope holds that list, and
// wapper refuses to scan anything outside it. The boundary fails closed: one target out of
// scope stops the whole run, so a typo in a target cannot reach a system that was not
// authorized. The file has the same form as a target file: addresses, CIDR blocks, ranges
// and host names, separated by spaces or lines, with # starting a comment.

type scopeRange struct{ lo, hi netip.Addr }

type scope struct {
	prefixes []netip.Prefix
	ranges   []scopeRange
}

// rangeBounds returns the first and last address of "10.0.0.1-50" or "10.0.0.1-10.0.0.50"
// without expanding the range. ok is false when the text is not a range.
func rangeBounds(spec string) (lo, hi netip.Addr, ok bool, err error) {
	first, last, dash := strings.Cut(spec, "-")
	start, parseError := netip.ParseAddr(first)
	if !dash || parseError != nil || !start.Is4() {
		return netip.Addr{}, netip.Addr{}, false, nil
	}
	end, parseError := netip.ParseAddr(last)
	if parseError != nil {
		octet, numberError := strconv.Atoi(last)
		if numberError != nil || octet < 0 || octet > 255 {
			return netip.Addr{}, netip.Addr{}, true, fmt.Errorf("invalid address range: %q", spec)
		}
		bytes := start.As4()
		bytes[3] = byte(octet)
		end = netip.AddrFrom4(bytes)
	}
	if !end.Is4() || end.Less(start) {
		return netip.Addr{}, netip.Addr{}, true, fmt.Errorf("invalid address range: %q", spec)
	}
	return start, end, true, nil
}

// loadScope turns the specifications of a scope file into a matcher. network is "ip",
// "ip4" or "ip6", for resolving any host names.
func loadScope(specs []string, network string) (*scope, error) {
	s := &scope{}
	single := func(address string) {
		addr := netip.MustParseAddr(address).Unmap()
		s.prefixes = append(s.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		if addr, err := netip.ParseAddr(spec); err == nil {
			single(addr.String())
			continue
		}
		if lo, hi, isRange, err := rangeBounds(spec); isRange {
			if err != nil {
				return nil, err
			}
			s.ranges = append(s.ranges, scopeRange{lo, hi})
			continue
		}
		if prefix, err := netip.ParsePrefix(spec); err == nil {
			s.prefixes = append(s.prefixes, prefix.Masked())
			continue
		}
		address, err := resolve(spec, network)
		if err != nil {
			return nil, fmt.Errorf("scope: %v", err)
		}
		single(address)
	}
	if len(s.prefixes) == 0 && len(s.ranges) == 0 {
		return nil, fmt.Errorf("the scope file lists no targets")
	}
	return s, nil
}

// contains reports whether an address is in scope.
func (s *scope) contains(address string) bool {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range s.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	for _, span := range s.ranges {
		if span.lo.BitLen() == addr.BitLen() && span.lo.Compare(addr) <= 0 && addr.Compare(span.hi) <= 0 {
			return true
		}
	}
	return false
}

// outOfScope returns the targets a scope does not allow, named as the user wrote them.
func outOfScope(allow *scope, targets []Target) []string {
	var out []string
	for _, target := range targets {
		if !allow.contains(target.Address) {
			name := target.Name
			if name != target.Address {
				name += " (" + target.Address + ")"
			}
			out = append(out, name)
		}
	}
	return out
}
