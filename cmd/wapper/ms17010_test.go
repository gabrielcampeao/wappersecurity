package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// smb1ResponseFor builds a minimal SMB1 response with a command, status and ids.
func smb1ResponseFor(command byte, status uint32, tree, user int) []byte {
	header := make([]byte, 32)
	copy(header, []byte{0xFF, 'S', 'M', 'B', command})
	binary.LittleEndian.PutUint32(header[5:], status)
	binary.LittleEndian.PutUint16(header[24:], uint16(tree))
	binary.LittleEndian.PutUint16(header[28:], uint16(user))
	body := []byte{0x00, 0x00, 0x00} // WordCount 0, ByteCount 0
	return netbiosFrame(join(header, body))
}

// ms17010Server answers the four steps of the check, giving the Peek transaction the
// status passed in. sessionStatus lets a test refuse the null session.
func ms17010Server(t *testing.T, sessionStatus, transStatus uint32) int {
	return serve(t, func(conn net.Conn) {
		defer conn.Close()
		for {
			request, err := readSMB(conn, second)
			if err != nil || len(request) < 5 {
				return
			}
			switch request[4] {
			case 0x72: // negotiate
				conn.Write(smb1ResponseFor(0x72, 0, 0, 0))
			case smbComSessionSetup:
				conn.Write(smb1ResponseFor(smbComSessionSetup, sessionStatus, 0, 0x0800))
			case smbComTreeConnect:
				conn.Write(smb1ResponseFor(smbComTreeConnect, 0, 0x0001, 0x0800))
			case smbComTransaction:
				conn.Write(smb1ResponseFor(smbComTransaction, transStatus, 0x0001, 0x0800))
			default:
				return
			}
		}
	})
}

func ms17010Target(port int) PortResult {
	return PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "smb"}
}

func TestMS17010Parsing(t *testing.T) {
	equal(t, vulnerableToMS17010(statusInsuffServerResources), true)
	equal(t, vulnerableToMS17010(0xC0000008), false) // STATUS_INVALID_HANDLE, a patched answer
	// smb1Status reads a de-framed message, as readSMB hands it; drop the NetBIOS header.
	status, tree, user, ok := smb1Status(smb1ResponseFor(smbComTreeConnect, 0, 0x0007, 0x0800)[4:])
	equal(t, ok, true)
	equal(t, status, uint32(0))
	equal(t, tree, 0x0007)
	equal(t, user, 0x0800)
	_, _, _, ok = smb1Status([]byte{0xFF, 'S', 'M'}) // too short
	equal(t, ok, false)
}

func TestMS17010RequestsAreFramed(t *testing.T) {
	for _, message := range [][]byte{smb1SessionSetup(), smb1TreeConnect("10.0.0.1", 0x0800), smb1PeekTransaction(1, 0x0800)} {
		equal(t, message[0], byte(0)) // NetBIOS session message
		length := int(message[1])<<16 | int(message[2])<<8 | int(message[3])
		equal(t, length+4, len(message))
		equal(t, string(message[4:8]), "\xFFSMB")
	}
	// The Peek transaction names the pipe and asks for the Peek subcommand.
	peek := smb1PeekTransaction(1, 0x0800)
	has(t, string(peek), "\\PIPE\\")
}

func TestCheckMS17010Vulnerable(t *testing.T) {
	port := ms17010Server(t, 0, statusInsuffServerResources)
	notes := checkMS17010(ms17010Target(port), second)
	// The null session succeeds and the host is vulnerable: two notes.
	text := noteText(notes)
	has(t, text, "null session")
	has(t, text, "vulnerable to MS17-010 (EternalBlue)")
	has(t, text, "STATUS_INSUFF_SERVER_RESOURCES")
	equal(t, attackTechnique("vulnerable to MS17-010 (EternalBlue)").id, "T1210")
}

func TestCheckMS17010Patched(t *testing.T) {
	port := ms17010Server(t, 0, 0xC0000008) // STATUS_INVALID_HANDLE: not vulnerable
	notes := checkMS17010(ms17010Target(port), second)
	// The null session still worked, so the null-session note stays, without MS17-010.
	has(t, noteText(notes), "null session")
	hasNot(t, noteText(notes), "MS17-010")
}

func TestCheckMS17010NoNullSession(t *testing.T) {
	port := ms17010Server(t, 0xC0000022, statusInsuffServerResources) // ACCESS_DENIED on session setup
	equal(t, len(checkMS17010(ms17010Target(port), second)), 0)       // cannot reach the transaction
}

func TestCheckMS17010ClosedPort(t *testing.T) {
	equal(t, len(checkMS17010(ms17010Target(closedPort(t)), 300000000)), 0)
}

func TestSMBReplacesTheSMBv1NoteWhenVulnerable(t *testing.T) {
	// checkSMB runs the MS17-010 check when SMBv1 is on; a vulnerable host gets the stronger
	// finding instead of the generic "SMBv1 is enabled".
	stub(t, &ms17010Dial, func(address string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", address, timeout)
	})
	port := ms17010ServerWithSMBv1(t, statusInsuffServerResources)
	notes := checkSMB(ms17010Target(port), second)
	text := noteText(notes)
	has(t, text, "vulnerable to MS17-010")
	hasNot(t, text, "SMBv1 is enabled;")
}

// ms17010ServerWithSMBv1 answers the SMB1 negotiate (so the SMBv1 detection fires), then
// the null session, tree connect and Peek transaction on the same connection. It ignores
// the SMB2 probe. Each of the two negotiate probes of checkSMB uses its own connection.
func ms17010ServerWithSMBv1(t *testing.T, transStatus uint32) int {
	return serve(t, func(conn net.Conn) {
		defer conn.Close()
		for {
			request, err := readSMB(conn, second)
			if err != nil || len(request) < 5 {
				return
			}
			switch request[4] {
			case 0xFE: // an SMB2 negotiate probe
				return
			case 0x72: // SMB1 negotiate: accept a dialect, and keep the connection open
				conn.Write(smb1Response(0))
			case smbComSessionSetup:
				conn.Write(smb1ResponseFor(smbComSessionSetup, 0, 0, 0x0800))
			case smbComTreeConnect:
				conn.Write(smb1ResponseFor(smbComTreeConnect, 0, 0x0001, 0x0800))
			case smbComTransaction:
				conn.Write(smb1ResponseFor(smbComTransaction, transStatus, 0x0001, 0x0800))
			default:
				return
			}
		}
	})
}
