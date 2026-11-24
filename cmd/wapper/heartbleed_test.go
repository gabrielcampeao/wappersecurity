package main

import (
	"net"
	"testing"
)

func heartbeatResponseRecord(payload string) []byte {
	body := join([]byte{0x02}, be16(len(payload)), []byte(payload))
	return join([]byte{0x18, 0x03, 0x03}, be16(len(body)), body)
}

func TestHeartbeatParsing(t *testing.T) {
	// A heartbeat response among other records is found.
	serverHello := join([]byte{0x16, 0x03, 0x03}, be16(4), []byte{0x02, 0, 0, 0})
	equal(t, heartbeatAlive(join(serverHello, heartbeatResponseRecord("wapper"))), true)
	// A request record (type 1), not a response (type 2), does not count.
	request := join([]byte{0x18, 0x03, 0x03}, be16(3), []byte{0x01, 0x00, 0x06})
	equal(t, heartbeatAlive(request), false)
	// An alert stops the walk.
	alert := join([]byte{0x15, 0x03, 0x03}, be16(2), []byte{0x02, 0x0a})
	equal(t, heartbeatAlive(join(alert, heartbeatResponseRecord("x"))), false)
	equal(t, heartbeatAlive(nil), false)
}

func TestClientHelloIsWellFormed(t *testing.T) {
	hello := heartbeatClientHello("example.com")
	equal(t, hello[0], byte(0x16)) // handshake record
	recordLen := int(hello[3])<<8 | int(hello[4])
	equal(t, recordLen+5, len(hello))
	equal(t, hello[5], byte(0x01)) // ClientHello
	handshakeLen := int(hello[6])<<16 | int(hello[7])<<8 | int(hello[8])
	equal(t, handshakeLen+9, len(hello))
	// The heartbeat extension (0x000f) and the server name are present.
	has(t, string(hello), "\x00\x0f\x00\x01\x01")
	has(t, string(hello), "example.com")

	request := heartbeatRequest()
	equal(t, request[0], byte(0x18)) // heartbeat record
	equal(t, request[5], byte(0x01)) // request, declared length matches the payload
	equal(t, int(request[6])<<8|int(request[7]), len("wapper"))
}

func tlsPortResult(port int) PortResult {
	return PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "https", TLS: "TLSv1.2"}
}

func TestCheckHeartbleedDetectsLiveHeartbeat(t *testing.T) {
	// A server that reads the hello and the heartbeat request, then answers the heartbeat.
	port := serve(t, func(conn net.Conn) {
		readSome(conn, second) // ClientHello
		readSome(conn, second) // heartbeat request
		conn.Write(heartbeatResponseRecord("wapper"))
		conn.Close()
	})
	notes := checkHeartbleed(tlsPortResult(port), second)
	equal(t, len(notes), 1)
	has(t, notes[0].Text, "Heartbleed (CVE-2014-0160)")
	equal(t, notes[0].Severity, "low")

	// A server that never answers a heartbeat: no finding.
	silent := serve(t, func(conn net.Conn) { readSome(conn, second); conn.Close() })
	equal(t, len(checkHeartbleed(tlsPortResult(silent), second)), 0)
}

func TestHeartbleedRunsOnlyOnTLSPorts(t *testing.T) {
	var connections int32
	port := serve(t, func(conn net.Conn) { connections++; conn.Close() })
	plain := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "http"} // no TLS
	notes := protocolChecks(nil, []PortResult{plain}, second, 4)
	// A plain HTTP port gets no heartbeat probe.
	for _, note := range notes {
		hasNot(t, note.Text, "heartbeat")
	}
}
