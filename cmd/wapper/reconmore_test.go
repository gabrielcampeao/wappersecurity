package main

import (
	"net"
	"testing"
	"time"
)

// SNMP

func snmpResponse(community, descr string) []byte {
	sysDescr := []byte{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	binding := tlv(0x30, join(tlv(0x06, sysDescr), tlv(0x04, []byte(descr))))
	pdu := tlv(0xA2, join(tlv(0x02, []byte{0x01}), tlv(0x02, []byte{0x00}), tlv(0x02, []byte{0x00}), tlv(0x30, binding)))
	return tlv(0x30, join(tlv(0x02, []byte{0x00}), tlv(0x04, []byte(community)), pdu))
}

func TestSNMPRequestAndParse(t *testing.T) {
	request := snmpGetSysDescr("public")
	equal(t, request[0], byte(0x30))
	has(t, string(request), "public")
	descr := snmpSysDescr(snmpResponse("public", "Linux router 5.10"), "public")
	equal(t, descr, "Linux router 5.10")
	equal(t, snmpSysDescr(snmpResponse("public", ""), "public"), "") // nothing longer than the community
}

func TestCheckSNMPOverTheNetwork(t *testing.T) {
	port := serveUDP(t, func(request []byte) []byte { return snmpResponse("public", "Cisco IOS 15.1") })
	stub(t, &snmpPort, port)
	notes := checkSNMP(Target{"127.0.0.1", "127.0.0.1"}, second)
	equal(t, len(notes), 1)
	has(t, notes[0].Text, "SNMP answers the public community")
	has(t, notes[0].Text, "Cisco IOS 15.1")
	equal(t, attackTechnique(notes[0].Text).id, "T1046")
}

// DNS AXFR

func TestDNSQueryAndParse(t *testing.T) {
	query := dnsAXFRQuery("example.com")
	length := int(query[0])<<8 | int(query[1])
	equal(t, length+2, len(query))
	has(t, string(query), "example")
	has(t, string(query), "com")

	// A response with answers and rcode 0 is a successful transfer.
	ok := join(be16(20), be16(0x7761), be16(0x8400), be16(1), be16(5), be16(0), be16(0))
	records, good := axfrAnswered(ok)
	equal(t, good, true)
	equal(t, records, 5)
	// Refused (rcode 5) is not.
	refused := join(be16(12), be16(0x7761), be16(0x8405), be16(1), be16(0), be16(0), be16(0))
	_, good = axfrAnswered(refused)
	equal(t, good, false)
}

func TestParentDomain(t *testing.T) {
	equal(t, parentDomain("ns1.corp.example.com"), "corp.example.com")
	equal(t, parentDomain("example.com"), "")
	equal(t, parentDomain("10.0.0.1"), "")
}

func TestCheckDNSOverTheNetwork(t *testing.T) {
	port := serve(t, func(conn net.Conn) {
		buffer := make([]byte, 512)
		conn.Read(buffer)
		message := join(be16(0x7761), be16(0x8400), be16(1), be16(3), be16(0), be16(0))
		conn.Write(join(be16(len(message)), message))
		conn.Close()
	})
	result := PortResult{Host: "lab.example", Address: "127.0.0.1", Port: port, State: "open", Service: "domain"}
	notes := checkDNS(result, second)
	equal(t, len(notes), 1)
	has(t, notes[0].Text, "zone transfer (AXFR) of lab.example")
	equal(t, attackTechnique(notes[0].Text).id, "T1590")

	// A target that is a bare address has no zone to ask for.
	ip := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "domain"}
	equal(t, len(checkDNS(ip, second)), 0)
}

// TLS weak cipher

func TestWeakCipherDetection(t *testing.T) {
	serverHello := join([]byte{22, 3, 3}, be16(4), []byte{2, 0, 0, 0})
	equal(t, serverChoseWeakCipher(serverHello), true)
	alert := []byte{21, 3, 3, 0, 2, 2, 40} // handshake failure alert
	equal(t, serverChoseWeakCipher(alert), false)
	equal(t, serverChoseWeakCipher(nil), false)
	// The hello offers only weak suites.
	hello := weakCipherHello()
	equal(t, hello[0], byte(22))
}

func TestCheckWeakTLSCiphers(t *testing.T) {
	accept := serve(t, func(conn net.Conn) {
		readSome(conn, second)
		conn.Write(join([]byte{22, 3, 3}, be16(4), []byte{2, 0, 0, 0}))
		conn.Close()
	})
	result := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: accept, State: "open", Service: "https", TLS: "TLSv1.2"}
	has(t, noteText(checkWeakTLSCiphers(result, second)), "weak cipher")

	reject := serve(t, func(conn net.Conn) { readSome(conn, second); conn.Write([]byte{21, 3, 3, 0, 2, 2, 40}); conn.Close() })
	result.Port = reject
	equal(t, len(checkWeakTLSCiphers(result, second)), 0)
}

// SMB null session

func TestSMBNullSessionReported(t *testing.T) {
	stub(t, &ms17010Dial, func(address string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", address, timeout)
	})
	port := ms17010ServerWithSMBv1(t, 0xC0000008) // session ok, not MS17-010 vulnerable
	notes := checkSMB(ms17010Target(port), second)
	text := noteText(notes)
	has(t, text, "null session")
	hasNot(t, text, "vulnerable to MS17-010")
	has(t, text, "SMBv1 is enabled") // still noted, since MS17-010 was not confirmed
}

// Handoff expansion

func TestHandoffExtraFiles(t *testing.T) {
	report := Report{
		Results: []PortResult{{Host: "gw", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"}},
		Notes: []Note{
			{"10.0.0.1", "445/tcp", "medium", "SMB allows a null session (anonymous access)"},
			{"10.0.0.9", "161/udp", "medium", "SNMP answers the public community (SNMPv1)"},
		},
	}
	files := handoffFiles(report, false)
	has(t, files["impacket.txt"], "nxc smb 10.0.0.1 -u '' -p ''")
	has(t, files["impacket.txt"], "snmpwalk -v1 -c public 10.0.0.9")
	has(t, files["searchsploit.txt"], "searchsploit OpenSSH 9.6")
	has(t, files["metasploit.rc"], "auxiliary/scanner/smb/smb_enumshares")
}
