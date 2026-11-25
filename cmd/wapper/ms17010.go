package main

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

// MS17-010 (EternalBlue) confirmation. After SMBv1 is seen, wapper opens a null session,
// connects to the IPC$ share and sends a Peek Named Pipe transaction with an invalid
// handle. A vulnerable server answers with STATUS_INSUFF_SERVER_RESOURCES (0xC0000205); a
// patched one answers with a different status. Nothing is written and no exploit is sent:
// only the status code of the answer is read. The exchange follows the public description
// of the check and is tested here against simulated servers, so a match is a strong lead
// to confirm, in the same spirit as the other probes.

const (
	statusInsuffServerResources = 0xC0000205 // the answer a vulnerable host gives
	smbComSessionSetup          = 0x73
	smbComTreeConnect           = 0x75
	smbComTransaction           = 0x25
)

// smb1Message builds an SMB1 message: the 32-byte header with the command, tree id and
// user id, then the parameter words and the data bytes.
func smb1Message(command byte, tree, user int, words, data []byte) []byte {
	header := join(
		[]byte{0xFF, 'S', 'M', 'B', command},
		make([]byte, 4),     // Status
		[]byte{0x18},        // Flags: canonical paths, case insensitive
		le16(0x4001),        // Flags2: long names and NT status, ASCII strings
		make([]byte, 2+8+2), // PIDHigh, SecuritySignature, Reserved
		le16(tree),          // TID
		le16(0xFEFF),        // PIDLow
		le16(user),          // UID
		le16(0),             // MID
	)
	body := join([]byte{byte(len(words) / 2)}, words, le16(len(data)), data)
	return netbiosFrame(join(header, body))
}

// smb1SessionSetup builds a null-session SESSION_SETUP_ANDX: no user, no password.
func smb1SessionSetup() []byte {
	words := join(
		[]byte{0xFF, 0x00}, le16(0), // AndXCommand none, AndXOffset
		le16(4356),      // MaxBufferSize
		le16(10),        // MaxMpxCount
		le16(1),         // VcNumber
		make([]byte, 4), // SessionKey
		le16(0),         // OEM password length
		le16(0),         // Unicode password length
		make([]byte, 4), // Reserved
		le16(0x50),      // Capabilities: NT SMBs and NT status
		le16(0),         // high word of capabilities
	)
	data := []byte{0x00, 0x00, 0x00, 0x00} // empty account, domain, native OS, native LAN manager
	return smb1Message(smbComSessionSetup, 0, 0, words, data)
}

// smb1TreeConnect builds a TREE_CONNECT_ANDX to the IPC$ share of the host.
func smb1TreeConnect(address string, user int) []byte {
	words := join(
		[]byte{0xFF, 0x00}, le16(0), // AndXCommand none, AndXOffset
		le16(0), // Flags
		le16(1), // Password length (one null byte)
	)
	path := "\\\\" + address + "\\IPC$"
	data := join([]byte{0x00}, []byte(path), []byte{0x00}, []byte("?????"), []byte{0x00})
	return smb1Message(smbComTreeConnect, 0, user, words, data)
}

// smb1PeekTransaction builds the Peek Named Pipe transaction with an invalid handle.
func smb1PeekTransaction(tree, user int) []byte {
	words := join(
		le16(0), le16(0), // TotalParameterCount, TotalDataCount
		le16(0xFFFF), le16(0xFFFF), // MaxParameterCount, MaxDataCount
		[]byte{0x00, 0x00}, // MaxSetupCount, Reserved
		le16(0),            // Flags
		make([]byte, 4),    // Timeout
		le16(0),            // Reserved2
		le16(0), le16(0),   // ParameterCount, ParameterOffset
		le16(0), le16(0), // DataCount, DataOffset
		[]byte{0x02, 0x00}, // SetupCount, Reserved3
		le16(0x0023),       // Setup[0]: Peek Named Pipe
		le16(0x0000),       // Setup[1]: invalid file id
	)
	data := join([]byte("\\PIPE\\"), []byte{0x00})
	return smb1Message(smbComTransaction, tree, user, words, data)
}

// readSMB reads one NetBIOS-framed SMB message from a stream.
func readSMB(conn net.Conn, timeout time.Duration) ([]byte, error) {
	header := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if length < 32 || length > maxPacket {
		return nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, length)
	conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

// smb1Status returns the NT status of an SMB1 response, and the ids it carries.
func smb1Status(message []byte) (status uint32, tree, user int, ok bool) {
	if len(message) < 32 || string(message[:4]) != "\xFFSMB" {
		return 0, 0, 0, false
	}
	status = binary.LittleEndian.Uint32(message[5:9])
	tree = int(binary.LittleEndian.Uint16(message[24:26]))
	user = int(binary.LittleEndian.Uint16(message[28:30]))
	return status, tree, user, true
}

// vulnerableToMS17010 reports whether the Peek transaction's status is the one a
// vulnerable host returns.
func vulnerableToMS17010(status uint32) bool {
	return status == statusInsuffServerResources
}

// ms17010Dial is the function that opens the connection, replaced in tests.
var ms17010Dial = dialTCP

// checkMS17010 runs the null session, tree connect and Peek transaction, and reports the
// host as vulnerable when the last answer carries STATUS_INSUFF_SERVER_RESOURCES.
func checkMS17010(result PortResult, timeout time.Duration) []Note {
	conn, err := ms17010Dial(endpoint(result.Address, result.Port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	send := func(message []byte) ([]byte, bool) {
		conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(message); err != nil {
			return nil, false
		}
		reply, err := readSMB(conn, timeout)
		return reply, err == nil
	}

	if _, ok := send(smb1Negotiate()); !ok {
		return nil
	}
	reply, ok := send(smb1SessionSetup())
	if !ok {
		return nil
	}
	status, _, user, ok := smb1Status(reply)
	if !ok || status != 0 { // the null session was refused
		return nil
	}
	// The anonymous session setup succeeded, so a null session is allowed.
	notes := []Note{portNote(result, "medium",
		"SMB allows a null session (anonymous access); enumerate users and shares with enum4linux or NetExec")}
	reply, ok = send(smb1TreeConnect(result.Address, user))
	if !ok {
		return nil
	}
	status, tree, _, ok := smb1Status(reply)
	if !ok || status != 0 { // IPC$ was not reachable
		return notes
	}
	reply, ok = send(smb1PeekTransaction(tree, user))
	if !ok {
		return notes
	}
	if status, _, _, ok := smb1Status(reply); ok && vulnerableToMS17010(status) {
		notes = append(notes, portNote(result, "high",
			"SMB is vulnerable to MS17-010 (EternalBlue): the server answered the check with STATUS_INSUFF_SERVER_RESOURCES"))
	}
	return notes
}
