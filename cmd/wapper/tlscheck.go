package main

import (
	"time"
)

// A TLS server that still negotiates a broken cipher (RC4, DES, 3DES, the export suites or
// a NULL cipher) can be downgraded to it. wapper offers only those ciphers in a hello by
// hand; a server that answers with a ServerHello accepted one, and a server that answers
// with an alert did not. No cryptography is needed, since the choice is in the clear.

var weakCipherSuites = []uint16{
	0x0001, 0x0002, // NULL
	0x0003, 0x0006, 0x0008, // export RC4 and RC2
	0x0004, 0x0005, // RC4
	0x0009, 0x000A, // DES and 3DES
	0x0011, 0x0014, 0x0019, // more DES/export in EDH form
	0xC011, 0xC007, // ECDHE RC4
}

// weakCipherHello builds a TLS 1.2 ClientHello that offers only the weak ciphers.
func weakCipherHello() []byte {
	body := join([]byte{3, 3}, random(32), []byte{0}, be16(2*len(weakCipherSuites)))
	for _, suite := range weakCipherSuites {
		body = append(body, be16(int(suite))...)
	}
	body = append(body, 1, 0) // one compression method: none
	handshake := join([]byte{1, 0}, be16(len(body)), body)
	return join([]byte{22, 3, 1}, be16(len(handshake)), handshake)
}

// serverChoseWeakCipher reports whether the answer is a ServerHello, which means the server
// accepted one of the weak ciphers offered.
func serverChoseWeakCipher(reply []byte) bool {
	return len(reply) >= 6 && reply[0] == 22 && reply[5] == 2 // handshake record, ServerHello
}

// checkWeakTLSCiphers reports whether a TLS port negotiates a weak cipher.
func checkWeakTLSCiphers(result PortResult, timeout time.Duration) []Note {
	reply := helloExchange(Target{result.Host, result.Address}, result.Port, weakCipherHello(), 11, timeout)
	if serverChoseWeakCipher(reply) {
		return []Note{portNote(result, "medium",
			"TLS negotiates a weak cipher (RC4, DES, 3DES, an export suite or NULL); remove these from the server")}
	}
	return nil
}
