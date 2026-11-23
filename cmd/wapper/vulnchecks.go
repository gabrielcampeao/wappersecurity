package main

import (
	"encoding/binary"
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
		notes = append(notes, portNote(result, "high",
			"SMBv1 is enabled; it is obsolete and is the protocol of the EternalBlue family (MS17-010), which is worth confirming"))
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
