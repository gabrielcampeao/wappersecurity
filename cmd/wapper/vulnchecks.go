package main

import (
	"encoding/binary"
	"strings"
	"time"
)

// Read-only validation of a few weaknesses that a red team looks for first. Each check
// sends the first packet of the protocol and reads one answer. None of them logs in,
// writes anything or sends an exploit: they only observe what the server announces, which
// is enough to tell, for example, that SMB signing is off or that RDP does not require
// Network Level Authentication.

func le16(value int) []byte { return binary.LittleEndian.AppendUint16(nil, uint16(value)) }

// netbiosFrame wraps an SMB message in the four-byte NetBIOS session header SMB uses on
// port 445: a zero byte and a three-byte length.
func netbiosFrame(body []byte) []byte {
	n := len(body)
	return join([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, body)
}

// smb2Negotiate builds an SMB2 NEGOTIATE request offering the SMB 2 and 3 dialects.
func smb2Negotiate() []byte {
	header := join(
		[]byte{0xFE, 'S', 'M', 'B'}, le16(64), // ProtocolId, StructureSize
		make([]byte, 12), // CreditCharge, Status, Command(0 = NEGOTIATE), CreditRequest
		make([]byte, 48), // Flags, NextCommand, MessageId, Reserved, TreeId, SessionId, Signature
	)
	dialects := []int{0x0202, 0x0210, 0x0300, 0x0302}
	body := join(
		le16(36), le16(len(dialects)), // StructureSize, DialectCount
		le16(1), le16(0), // SecurityMode (signing enabled), Reserved
		make([]byte, 4), // Capabilities
		random(16),      // ClientGuid
		make([]byte, 8), // ClientStartTime
	)
	for _, dialect := range dialects {
		body = join(body, le16(dialect))
	}
	return netbiosFrame(join(header, body))
}

// smb2SigningRequired reads the SMB2 NEGOTIATE response and reports whether the server
// requires signing, and whether the answer was a valid SMB2 response at all.
func smb2SigningRequired(reply []byte) (required, ok bool) {
	if len(reply) < 4+64+4 {
		return false, false
	}
	message := reply[4:] // drop the NetBIOS header
	if string(message[:4]) != "\xFESMB" {
		return false, false
	}
	securityMode := binary.LittleEndian.Uint16(message[64+2:]) // StructureSize then SecurityMode
	return securityMode&0x02 != 0, true                        // 0x02 = SMB2_NEGOTIATE_SIGNING_REQUIRED
}

// smb1Negotiate builds an SMB1 SMB_COM_NEGOTIATE offering the NT LM 0.12 dialect.
func smb1Negotiate() []byte {
	header := join(
		[]byte{0xFF, 'S', 'M', 'B', 0x72}, // ProtocolId, Command = NEGOTIATE
		make([]byte, 4),                   // Status
		[]byte{0x18},                      // Flags
		le16(0),                           // Flags2
		make([]byte, 2+8+2),               // PIDHigh, SecuritySignature, Reserved
		[]byte{0xFF, 0xFF},                // TID
		make([]byte, 2+2+2),               // PIDLow, UID, MID
	)
	dialect := append([]byte{0x02}, append([]byte("NT LM 0.12"), 0)...) // format byte, name, NUL
	body := join([]byte{0}, le16(len(dialect)), dialect)                // WordCount, ByteCount, dialects
	return netbiosFrame(join(header, body))
}

// smb1Enabled reports whether an SMB1 negotiate response accepted a dialect, which means
// the server still speaks SMBv1.
func smb1Enabled(reply []byte) bool {
	if len(reply) < 4+33+2 {
		return false
	}
	message := reply[4:]
	if string(message[:4]) != "\xFFSMB" || message[4] != 0x72 {
		return false
	}
	// The response word count is at offset 32; a negotiate response has words, the first of
	// which is the index of the chosen dialect. 0xFFFF means none was accepted.
	if message[32] == 0 {
		return false
	}
	return binary.LittleEndian.Uint16(message[33:]) != 0xFFFF
}

// checkSMB probes an SMB server for signing and for SMBv1.
func checkSMB(result PortResult, timeout time.Duration) []Note {
	var notes []Note
	if reply := tcpExchange(result.Address, result.Port, smb2Negotiate(), timeout); len(reply) > 0 {
		if required, ok := smb2SigningRequired(reply); ok && !required {
			notes = append(notes, portNote(result, "medium",
				"SMB signing is not required, so a man in the middle can relay authentication (NTLM relay)"))
		}
	}
	if smb1Enabled(tcpExchange(result.Address, result.Port, smb1Negotiate(), timeout)) {
		// checkMS17010 reports a null session and, when it fires, MS17-010 itself. Only add
		// the weaker "SMBv1 is enabled" note when MS17-010 was not confirmed, to keep the
		// report from repeating itself.
		smbNotes := checkMS17010(result, timeout)
		confirmed := false
		for _, note := range smbNotes {
			if strings.Contains(note.Text, "MS17-010") {
				confirmed = true
			}
		}
		notes = append(notes, smbNotes...)
		if !confirmed {
			notes = append(notes, portNote(result, "high",
				"SMBv1 is enabled; it is obsolete and is the protocol of the EternalBlue family (MS17-010), which is worth confirming"))
		}
	}
	return notes
}

// RDP: an X.224 Connection Request carrying an RDP Negotiation Request that asks for the
// standard RDP security. A server that confirms it does not require Network Level
// Authentication, which leaves it open to older attacks and credential prompts over a
// weaker channel.

const (
	tpktVersion = 3
	x224CR      = 0xE0 // Connection Request
	x224CC      = 0xD0 // Connection Confirm
)

// rdpNegotiate builds a Connection Request that asks only for standard RDP security.
func rdpNegotiate() []byte {
	negotiation := join([]byte{0x01, 0x00}, le16(8), make([]byte, 4)) // type REQUEST, flags, length 8, requestedProtocols 0
	x224 := join([]byte{byte(6 + len(negotiation)), x224CR, 0, 0, 0, 0, 0}, negotiation)
	total := 4 + len(x224)
	return join([]byte{tpktVersion, 0, byte(total >> 8), byte(total)}, x224)
}

// rdpAllowsStandard reads the Connection Confirm and reports whether the server accepted
// standard RDP security, which means Network Level Authentication is not required.
func rdpAllowsStandard(reply []byte) (standard, ok bool) {
	if len(reply) < 11 || reply[0] != tpktVersion || reply[5] != x224CC {
		return false, false
	}
	// The X.224 Connection Confirm may carry an RDP Negotiation Response (type 0x02, which
	// holds the selected protocol in its last four bytes) or a Negotiation Failure (type
	// 0x03). A failure means the server demanded TLS or NLA.
	if len(reply) >= 19 && reply[11] == 0x02 {
		selected := binary.LittleEndian.Uint32(reply[15:19])
		return selected == 0, true // 0 = PROTOCOL_RDP, standard security
	}
	if len(reply) >= 12 && reply[11] == 0x03 {
		return false, true // NLA or TLS required
	}
	return true, true // confirmed with no upgrade demanded: standard RDP works
}

// checkRDP probes an RDP server for whether it requires Network Level Authentication.
func checkRDP(result PortResult, timeout time.Duration) []Note {
	reply := tcpExchange(result.Address, result.Port, rdpNegotiate(), timeout)
	if standard, ok := rdpAllowsStandard(reply); ok && standard {
		return []Note{portNote(result, "medium",
			"RDP allows standard security, so Network Level Authentication is not required; it should be enforced")}
	}
	return nil
}

// LDAP: an anonymous simple bind, and then a read of the rootDSE. A directory that lets
// anyone bind can be enumerated without credentials, and the rootDSE names the domain. The
// messages are BER, which the few builders below produce by hand. Only plaintext LDAP is
// checked; LDAP over TLS (636) is left for a later version, like FTP over TLS.

// berLen encodes a BER length, short form under 128 and long form above.
func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

// tlv builds one BER element from a tag and its value.
func tlv(tag byte, value []byte) []byte {
	return join([]byte{tag}, berLen(len(value)), value)
}

// ldapAnonymousBind builds a version 3 simple bind with an empty name and password.
func ldapAnonymousBind() []byte {
	bind := tlv(0x60, join( // BindRequest [APPLICATION 0]
		tlv(0x02, []byte{3}), // version 3
		tlv(0x04, nil),       // name ""
		tlv(0x80, nil),       // simple authentication ""
	))
	return tlv(0x30, join(tlv(0x02, []byte{1}), bind)) // LDAPMessage, messageID 1
}

// ldapRootDSE builds a base-scope search of the empty DN for the naming contexts.
func ldapRootDSE() []byte {
	attributes := join(tlv(0x04, []byte("namingContexts")), tlv(0x04, []byte("defaultNamingContext")))
	search := tlv(0x63, join( // SearchRequest [APPLICATION 3]
		tlv(0x04, nil),                   // baseObject ""
		tlv(0x0A, []byte{0}),             // scope baseObject
		tlv(0x0A, []byte{0}),             // derefAliases never
		tlv(0x02, []byte{0}),             // sizeLimit none
		tlv(0x02, []byte{0}),             // timeLimit none
		tlv(0x01, []byte{0}),             // typesOnly false
		tlv(0x87, []byte("objectClass")), // filter: present(objectClass)
		tlv(0x30, attributes),
	))
	return tlv(0x30, join(tlv(0x02, []byte{2}), search)) // messageID 2
}

// berLength reads a BER length and how many bytes it took.
func berLength(data []byte) (length, header int) {
	if len(data) == 0 {
		return 0, 0
	}
	if data[0] < 0x80 {
		return int(data[0]), 1
	}
	count := int(data[0] & 0x7F)
	if count == 0 || count > 4 || 1+count > len(data) {
		return 0, 0
	}
	for i := 0; i < count; i++ {
		length = length<<8 | int(data[1+i])
	}
	return length, 1 + count
}

// berLeaves collects the value of every primitive element, walking into constructed ones.
func berLeaves(data []byte, out *[][]byte) {
	for len(data) >= 2 {
		length, header := berLength(data[1:])
		start := 1 + header
		if header == 0 || start+length > len(data) {
			return
		}
		value := data[start : start+length]
		if data[0]&0x20 != 0 { // constructed
			berLeaves(value, out)
		} else {
			*out = append(*out, value)
		}
		data = data[start+length:]
	}
}

// ldapBindSucceeded reports whether a BindResponse carries result code 0 (success).
func ldapBindSucceeded(reply []byte) bool {
	for i := 0; i+1 < len(reply); i++ {
		if reply[i] != 0x61 { // BindResponse [APPLICATION 1]
			continue
		}
		length, header := berLength(reply[i+1:])
		start := i + 1 + header
		if header == 0 || length < 3 || start+length > len(reply) {
			continue
		}
		content := reply[start : start+length]
		if content[0] == 0x0A && content[1] == 0x01 { // ENUMERATED resultCode, one byte
			return content[2] == 0
		}
	}
	return false
}

func printableASCII(data []byte) bool {
	for _, b := range data {
		if b < 0x20 || b > 0x7E {
			return false
		}
	}
	return len(data) > 0
}

// namingContexts pulls the directory's naming contexts out of a rootDSE answer, which
// name the domain. They are the leaf values that look like a distinguished name.
func namingContexts(reply []byte) []string {
	var leaves [][]byte
	berLeaves(reply, &leaves)
	var found []string
	seen := map[string]bool{}
	for _, leaf := range leaves {
		text := string(leaf)
		if printableASCII(leaf) && strings.Contains(strings.ToLower(text), "dc=") && !seen[text] {
			seen[text] = true
			found = append(found, text)
		}
	}
	return found
}

// checkLDAP probes an LDAP server for an anonymous bind, and names the domain when it can.
func checkLDAP(result PortResult, timeout time.Duration) []Note {
	if result.TLS != "" {
		return nil // LDAP over TLS is not checked yet
	}
	if !ldapBindSucceeded(tcpExchange(result.Address, result.Port, ldapAnonymousBind(), timeout)) {
		return nil
	}
	note := portNote(result, "medium", "LDAP allows an anonymous bind, so the directory can be read without credentials")
	if contexts := namingContexts(tcpExchange(result.Address, result.Port, ldapRootDSE(), timeout)); len(contexts) > 0 {
		note.Text += " (naming context " + safe(contexts[0], 80) + ")"
	}
	return []Note{note}
}

// protocolChecks runs the read-only protocol checks on the open ports that carry a service
// they apply to. The notes it returns are added to the report like any other finding.
func protocolChecks(stop <-chan struct{}, results []PortResult, timeout time.Duration, concurrency int) []Note {
	var jobs []func() []Note
	for _, result := range results {
		if result.State != "open" {
			continue
		}
		result := result
		switch result.Service {
		case "smb", "netbios":
			jobs = append(jobs, func() []Note { return checkSMB(result, timeout) })
		case "rdp":
			jobs = append(jobs, func() []Note { return checkRDP(result, timeout) })
		case "ldap":
			jobs = append(jobs, func() []Note { return checkLDAP(result, timeout) })
		case "domain":
			jobs = append(jobs, func() []Note { return checkDNS(result, timeout) })
		}
		if result.TLS != "" {
			jobs = append(jobs, func() []Note { return checkHeartbleed(result, timeout) })
			jobs = append(jobs, func() []Note { return checkWeakTLSCiphers(result, timeout) })
		}
	}
	found := make([][]Note, len(jobs))
	limited(stop, len(jobs), concurrency, func(index int) { found[index] = jobs[index]() })
	var notes []Note
	for _, list := range found {
		notes = append(notes, list...)
	}
	return notes
}
