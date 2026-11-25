package main

import (
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
	"time"
)

// DNS zone transfer (AXFR). A name server that answers an AXFR hands out every record of a
// zone, which maps the internal network: host names, addresses and services. wapper asks
// for the transfer of the zone the scanned name points to, and of its parent, and reports
// a server that answers with records. It only reads what the server sends.

const dnsTypeAXFR = 252

// dnsName encodes a domain name as DNS labels, ending with a zero length.
func dnsName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

// dnsAXFRQuery builds an AXFR query for a zone, with the two-byte length prefix TCP uses.
func dnsAXFRQuery(zone string) []byte {
	header := join(be16(0x7761), be16(0x0000), be16(1), be16(0), be16(0), be16(0)) // id, flags, qd=1, an/ns/ar=0
	question := join(dnsName(zone), be16(dnsTypeAXFR), be16(1))                    // qtype AXFR, qclass IN
	message := join(header, question)
	return join(be16(len(message)), message)
}

// axfrAnswered reads the first response and reports whether it is a successful transfer
// (no error, at least one answer record), and how many records it carries.
func axfrAnswered(reply []byte) (records int, ok bool) {
	if len(reply) < 14 { // length prefix plus a 12-byte header
		return 0, false
	}
	length := int(binary.BigEndian.Uint16(reply))
	message := reply[2:]
	if length < 12 || len(message) < 12 {
		return 0, false
	}
	flags := binary.BigEndian.Uint16(message[2:])
	if flags&0x000F != 0 { // rcode: anything other than 0 is an error, such as refused
		return 0, false
	}
	answers := int(binary.BigEndian.Uint16(message[6:]))
	return answers, answers > 0
}

// parentDomain returns the zone one level up, or an empty string when there is none. An
// address has no parent domain, so its dotted form is not treated as one.
func parentDomain(name string) string {
	name = strings.Trim(name, ".")
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	if _, rest, found := strings.Cut(name, "."); found && strings.Contains(rest, ".") {
		return rest
	}
	return ""
}

// dnsDial is the connection for a zone transfer, replaced in tests.
var dnsDial = dialTCP

// checkDNS tries a zone transfer of the scanned name and of its parent.
func checkDNS(result PortResult, timeout time.Duration) []Note {
	zones := []string{}
	for _, zone := range []string{result.Host, parentDomain(result.Host)} {
		if zone != "" && zone != result.Address && !contains(zones, zone) {
			zones = append(zones, zone)
		}
	}
	for _, zone := range zones {
		conn, err := dnsDial(endpoint(result.Address, result.Port), timeout)
		if err != nil {
			continue
		}
		conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(dnsAXFRQuery(zone)); err != nil {
			conn.Close()
			continue
		}
		conn.SetReadDeadline(time.Now().Add(timeout))
		reply := make([]byte, 4096)
		n, _ := io.ReadFull(conn, reply[:14]) // enough to read the counts
		conn.Close()
		if records, ok := axfrAnswered(reply[:n]); ok {
			return []Note{portNote(result, "high",
				"DNS allows a zone transfer (AXFR) of "+safe(zone, 80)+", which lists the hosts of the network: "+
					count(records, "record")+" in the first response")}
		}
	}
	return nil
}
