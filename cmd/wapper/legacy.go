package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// The TLS library of Go speaks TLS 1.0 and newer, and it refuses some servers for other
// reasons too. The two probes below send a hello by hand and only read which protocol
// version the server answers with, so they need no cryptography. They find servers that
// are stuck on SSL 3.0 or SSL 2.0, which is exactly what a tester wants to hear about.

var legacyVersions = map[uint16]string{0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2"}

// Cipher suites for the hand made hello: the ones old servers have, then common newer ones.
var legacyCiphers = []uint16{0x0004, 0x0005, 0x000a, 0x002f, 0x0035, 0x0033, 0x0039, 0x0016,
	0x003c, 0x003d, 0x009c, 0x009d, 0xc013, 0xc014, 0xc02f, 0xc030, 0xc009, 0xc00a, 0xc02b, 0xc02c}

// sslHello builds a ClientHello in the SSL 3.0 record format that offers up to TLS 1.2.
// It has no extensions, so a server of any age can read it.
func sslHello() []byte {
	body := join([]byte{3, 3}, random(32), []byte{0}, be16(2*len(legacyCiphers)))
	for _, cipher := range legacyCiphers {
		body = append(body, be16(int(cipher))...)
	}
	body = append(body, 1, 0) // one compression method: none
	handshake := join([]byte{1, 0}, be16(len(body)), body)
	return join([]byte{22, 3, 0}, be16(len(handshake)), handshake)
}

// parseServerHello returns the protocol version a server chose, or nothing when the
// answer is not a ServerHello.
func parseServerHello(reply []byte) string {
	// record: type 22, version, length. handshake: type 2, length, chosen version.
	if len(reply) < 11 || reply[0] != 22 || reply[1] != 3 || reply[5] != 2 {
		return ""
	}
	return legacyVersions[binary.BigEndian.Uint16(reply[9:])]
}

// ssl2Hello builds an SSL 2.0 CLIENT-HELLO.
func ssl2Hello() []byte {
	ciphers := []byte{1, 0, 0x80, 2, 0, 0x80, 3, 0, 0x80, 4, 0, 0x80, 5, 0, 0x80, 6, 0, 0x40, 7, 0, 0xc0}
	body := join([]byte{1, 0, 2}, be16(len(ciphers)), be16(0), be16(16), ciphers, random(16))
	return join(be16(0x8000|len(body)), body)
}

// isSSL2ServerHello recognises an SSL 2.0 SERVER-HELLO: a two byte record header, the
// message type 4, and the version 0.2 after the session and certificate bytes.
func isSSL2ServerHello(reply []byte) bool {
	return len(reply) >= 7 && reply[0]&0x80 != 0 && reply[2] == 4 && reply[5] == 0 && reply[6] == 2
}

func helloExchange(target Target, port int, hello []byte, size int, timeout time.Duration) []byte {
	conn, err := net.DialTimeout("tcp", endpoint(target.Address, port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(hello); err != nil {
		return nil
	}
	reply := make([]byte, size)
	n, _ := io.ReadFull(conn, reply)
	return reply[:n]
}

// legacyTLSVersion asks a server which protocol version it speaks, when the TLS library
// could not complete a handshake with it. Both probes run at once.
func legacyTLSVersion(target Target, port int, timeout time.Duration) string {
	modern, old := make(chan string, 1), make(chan bool, 1)
	go func() { modern <- parseServerHello(helloExchange(target, port, sslHello(), 11, timeout)) }()
	go func() { old <- isSSL2ServerHello(helloExchange(target, port, ssl2Hello(), 7, timeout)) }()
	version, ssl2 := <-modern, <-old
	if version == "" && ssl2 {
		return "SSLv2"
	}
	return version
}

// looksLikeTLS says whether a failed handshake came from a server that does speak some
// form of SSL or TLS, as opposed to one that stayed silent or answered something else.
func looksLikeTLS(err error) bool {
	if err == nil {
		return false
	}
	if netError, ok := err.(net.Error); ok && netError.Timeout() {
		return false
	}
	// The answer was not a TLS record. It can still be SSL 2.0, whose records start with
	// the high bit set. Anything else is another protocol, such as plain HTTP.
	var header tls.RecordHeaderError
	if errors.As(err, &header) {
		return header.RecordHeader[0]&0x80 != 0
	}
	return strings.Contains(err.Error(), "tls:")
}
