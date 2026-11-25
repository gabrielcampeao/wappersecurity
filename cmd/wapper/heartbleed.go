package main

import (
	"net/netip"
	"time"
)

// Heartbleed (CVE-2014-0160). wapper sends a TLS ClientHello that offers the heartbeat
// extension, then one well-formed heartbeat request: its declared length matches the
// payload it carries, so the server has no reason to return extra memory. A heartbeat
// response means the extension is live, which is the precondition of Heartbleed. wapper
// does not send the malformed request that leaks memory, so it reports this as a lead to
// confirm with a tool that does the controlled over-read, not as proof on its own.

func uint24(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }

// tlsExtension builds one TLS extension from its type and data.
func tlsExtension(kind int, data []byte) []byte {
	return join(be16(kind), be16(len(data)), data)
}

// heartbeatClientHello builds a TLS 1.2 ClientHello that advertises the heartbeat
// extension, with the common extensions a server needs to answer.
func heartbeatClientHello(serverName string) []byte {
	ciphers := []int{0xc02f, 0xc030, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x0033, 0x0039, 0x000a}
	var cipherBytes []byte
	for _, cipher := range ciphers {
		cipherBytes = append(cipherBytes, be16(cipher)...)
	}

	groups := join(be16(6), be16(0x001d), be16(0x0017), be16(0x0018))   // supported_groups: x25519, secp256r1, secp384r1
	points := []byte{0x01, 0x00}                                        // ec_point_formats: uncompressed
	sigAlgs := join(be16(12), be16(0x0403), be16(0x0401), be16(0x0503), // signature_algorithms
		be16(0x0501), be16(0x0603), be16(0x0201))
	extensions := join(
		tlsExtension(0x000a, groups),
		tlsExtension(0x000b, points),
		tlsExtension(0x000d, sigAlgs),
		tlsExtension(0x000f, []byte{0x01}), // heartbeat: peer_allowed_to_send
	)
	if serverName != "" {
		name := join([]byte{0x00}, be16(len(serverName)), []byte(serverName)) // host_name entry
		extensions = join(tlsExtension(0x0000, join(be16(len(name)), name)), extensions)
	}

	body := join(
		[]byte{0x03, 0x03}, random(32), []byte{0x00}, // client version, random, no session id
		be16(len(cipherBytes)), cipherBytes,
		[]byte{0x01, 0x00}, // one compression method: null
		be16(len(extensions)), extensions,
	)
	handshake := join([]byte{0x01}, uint24(len(body)), body)               // ClientHello
	return join([]byte{0x16, 0x03, 0x01}, be16(len(handshake)), handshake) // record
}

// heartbeatRequest builds a well-formed heartbeat request: the declared length is the
// real length of the payload, so a sound server returns only that payload.
func heartbeatRequest() []byte {
	payload := []byte("wapper")
	body := join([]byte{0x01}, be16(len(payload)), payload, make([]byte, 16)) // request, length, payload, padding
	return join([]byte{0x18, 0x03, 0x03}, be16(len(body)), body)              // heartbeat record
}

// heartbeatAlive walks the TLS records in a reply and reports whether a heartbeat response
// is among them.
func heartbeatAlive(data []byte) bool {
	for len(data) >= 5 {
		kind := data[0]
		length := int(data[3])<<8 | int(data[4])
		if length < 0 || 5+length > len(data) {
			break
		}
		payload := data[5 : 5+length]
		if kind == 0x18 && len(payload) >= 1 && payload[0] == 0x02 { // heartbeat response
			return true
		}
		if kind == 0x15 { // an alert: the server will not answer the heartbeat
			return false
		}
		data = data[5+length:]
	}
	return false
}

// checkHeartbleed reports whether the TLS heartbeat extension is live on a port.
func checkHeartbleed(result PortResult, timeout time.Duration) []Note {
	serverName := result.Host
	if _, err := netip.ParseAddr(serverName); err == nil {
		serverName = "" // a bare address is not a valid server name
	}
	conn, err := dialTCP(endpoint(result.Address, result.Port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	// Send the ClientHello and the heartbeat together, as the known Heartbleed test does.
	// A vulnerable or heartbeat-enabled server answers without the handshake finishing, so
	// there is no server-hello flight to wait for, which also keeps the timing robust.
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(append(heartbeatClientHello(serverName), heartbeatRequest()...)); err != nil {
		return nil
	}
	if heartbeatAlive(readResponse(conn, timeout)) {
		return []Note{portNote(result, "low",
			"TLS heartbeat extension is enabled; an unpatched OpenSSL is then vulnerable to Heartbleed (CVE-2014-0160), worth confirming with a controlled test")}
	}
	return nil
}
