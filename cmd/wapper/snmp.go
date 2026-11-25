package main

import (
	"time"
)

// SNMP read with the default community. "public" is the public read community of SNMPv1,
// the SNMP equivalent of the anonymous FTP account, not a guessed password. When the
// agent answers, its system description is readable without a credential, which leaks the
// device model and firmware. The request is built as BER by hand, like the LDAP one.

var snmpPort = 161

// snmpGetSysDescr builds an SNMPv1 GetRequest for sysDescr.0 with a community.
func snmpGetSysDescr(community string) []byte {
	sysDescr := []byte{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00} // OID of sysDescr.0, BER-encoded
	binding := tlv(0x30, join(tlv(0x06, sysDescr), tlv(0x05, nil)))    // OID, NULL value
	pdu := tlv(0xA0, join(                                             // GetRequest PDU
		tlv(0x02, []byte{0x01}), // request id
		tlv(0x02, []byte{0x00}), // error status
		tlv(0x02, []byte{0x00}), // error index
		tlv(0x30, binding),      // variable bindings
	))
	return tlv(0x30, join(
		tlv(0x02, []byte{0x00}),      // version 0 (SNMPv1)
		tlv(0x04, []byte(community)), // community
		pdu,
	))
}

// snmpSysDescr returns the system description from a GetResponse, or an empty string. It
// is the longest printable string in the answer that is not the community.
func snmpSysDescr(reply []byte, community string) string {
	var leaves [][]byte
	berLeaves(reply, &leaves)
	best := ""
	for _, leaf := range leaves {
		text := string(leaf)
		if printableASCII(leaf) && text != community && len(text) > len(best) {
			best = text
		}
	}
	return best
}

// checkSNMP probes UDP 161 with the public community and reports the system description
// when the agent answers.
func checkSNMP(target Target, timeout time.Duration) []Note {
	conn, err := dialUDP(endpoint(target.Address, snmpPort), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(snmpGetSysDescr("public")); err != nil {
		return nil
	}
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil
	}
	descr := snmpSysDescr(buffer[:n], "public")
	if descr == "" {
		return nil
	}
	return []Note{{target.Address, "161/udp", "medium",
		"SNMP answers the public community (SNMPv1), so the device is readable without a credential; sysDescr: " + safe(descr, 120)}}
}

// snmpChecks probes every target's UDP 161 for the public community.
func snmpChecks(stop <-chan struct{}, targets []Target, timeout time.Duration, concurrency int) []Note {
	found := make([][]Note, len(targets))
	limited(stop, len(targets), concurrency, func(index int) {
		found[index] = checkSNMP(targets[index], timeout)
	})
	var notes []Note
	for _, list := range found {
		notes = append(notes, list...)
	}
	return notes
}
