package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// Canned server responses.

func smb2Response(signingRequired bool) []byte {
	header := join([]byte{0xFE, 'S', 'M', 'B'}, make([]byte, 60)) // 64-byte header
	mode := 0x0001                                                // signing enabled
	if signingRequired {
		mode = 0x0003
	}
	body := join(le16(65), le16(mode), le16(0x0300), make([]byte, 8)) // StructureSize, SecurityMode, dialect, more
	return netbiosFrame(join(header, body))
}

func smb1Response(dialectIndex int) []byte {
	header := join([]byte{0xFF, 'S', 'M', 'B', 0x72}, make([]byte, 27)) // 32-byte header
	body := join([]byte{17}, le16(dialectIndex))                        // WordCount, DialectIndex
	return netbiosFrame(join(header, body))
}

func rdpNegResponse(selected int) []byte {
	negotiation := join([]byte{0x02, 0x00}, le16(8), binary.LittleEndian.AppendUint32(nil, uint32(selected)))
	return rdpConfirm(negotiation)
}

func rdpNegFailure() []byte {
	return rdpConfirm(join([]byte{0x03, 0x00}, le16(8), make([]byte, 4)))
}

func rdpConfirm(negotiation []byte) []byte {
	x224 := join([]byte{byte(6 + len(negotiation)), x224CC, 0, 0, 0, 0, 0}, negotiation)
	total := 4 + len(x224)
	return join([]byte{tpktVersion, 0, byte(total >> 8), byte(total)}, x224)
}

func TestSMB2SigningParse(t *testing.T) {
	required, ok := smb2SigningRequired(smb2Response(true))
	equal(t, required && ok, true)
	required, ok = smb2SigningRequired(smb2Response(false))
	equal(t, required, false)
	equal(t, ok, true)
	_, ok = smb2SigningRequired([]byte{0, 0, 0, 0, 'n', 'o'})
	equal(t, ok, false)
}

func TestSMB1EnabledParse(t *testing.T) {
	equal(t, smb1Enabled(smb1Response(0)), true)       // a dialect was accepted
	equal(t, smb1Enabled(smb1Response(3)), true)       // another index, still accepted
	equal(t, smb1Enabled(smb1Response(0xFFFF)), false) // none accepted: SMBv1 off
	equal(t, smb1Enabled(nil), false)
	equal(t, smb1Enabled(smb2Response(false)), false) // an SMB2 answer is not SMBv1
}

func TestRDPParse(t *testing.T) {
	standard, ok := rdpAllowsStandard(rdpNegResponse(0))
	equal(t, standard && ok, true) // PROTOCOL_RDP selected
	standard, ok = rdpAllowsStandard(rdpNegResponse(2))
	equal(t, standard, false) // PROTOCOL_HYBRID (NLA)
	equal(t, ok, true)
	standard, ok = rdpAllowsStandard(rdpNegFailure())
	equal(t, standard, false)
	equal(t, ok, true)
	standard, ok = rdpAllowsStandard(rdpConfirm(nil)) // confirmed, no negotiation data
	equal(t, standard && ok, true)
	_, ok = rdpAllowsStandard([]byte{tpktVersion, 0, 0, 5, 0}) // too short / not a CC
	equal(t, ok, false)
}

// smbPort serves the two SMB responses, picking by the version byte of the request.
func smbPort(t *testing.T, signingRequired bool, dialectIndex int) PortResult {
	port := serve(t, func(conn net.Conn) {
		request := readSome(conn, second)
		if len(request) > 4 && request[4] == 0xFE {
			conn.Write(smb2Response(signingRequired))
		} else if len(request) > 4 && request[4] == 0xFF {
			conn.Write(smb1Response(dialectIndex))
		}
		conn.Close()
	})
	return PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "smb"}
}

func TestCheckSMBOverTheNetwork(t *testing.T) {
	// Signing not required and SMBv1 enabled: two findings.
	notes := checkSMB(smbPort(t, false, 0), second)
	text := noteText(notes)
	has(t, text, "SMB signing is not required")
	has(t, text, "SMBv1 is enabled")

	// Signing required, SMBv1 off: no findings.
	notes = checkSMB(smbPort(t, true, 0xFFFF), second)
	equal(t, len(notes), 0)

	// A port that is not SMB at all: no findings, no panic.
	silent := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: closedPort(t), State: "open", Service: "smb"}
	equal(t, len(checkSMB(silent, 300*1000*1000)), 0)
}

func TestCheckRDPOverTheNetwork(t *testing.T) {
	standard := serve(t, func(conn net.Conn) { readSome(conn, second); conn.Write(rdpNegResponse(0)); conn.Close() })
	notes := checkRDP(PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: standard, State: "open", Service: "rdp"}, second)
	has(t, noteText(notes), "Network Level Authentication is not required")

	nla := serve(t, func(conn net.Conn) { readSome(conn, second); conn.Write(rdpNegFailure()); conn.Close() })
	equal(t, len(checkRDP(PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: nla, State: "open", Service: "rdp"}, second)), 0)
}

func TestProtocolChecksDispatch(t *testing.T) {
	smb := smbPort(t, false, 0xFFFF) // signing off, SMBv1 off
	rdp := serve(t, func(conn net.Conn) { readSome(conn, second); conn.Write(rdpNegResponse(0)); conn.Close() })
	results := []PortResult{
		smb,
		{Host: "127.0.0.1", Address: "127.0.0.1", Port: rdp, State: "open", Service: "rdp"},
		{Host: "127.0.0.1", Address: "127.0.0.1", Port: 80, State: "open", Service: "http"},        // not probed
		{Host: "127.0.0.1", Address: "127.0.0.1", Port: smb.Port, State: "closed", Service: "smb"}, // closed, skipped
	}
	text := noteText(protocolChecks(nil, results, second, 8))
	has(t, text, "SMB signing is not required")
	has(t, text, "Network Level Authentication is not required")
}

func noteText(notes []Note) string {
	var parts []string
	for _, note := range notes {
		parts = append(parts, note.Text)
	}
	return strings.Join(parts, "\n")
}
