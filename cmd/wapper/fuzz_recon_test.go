package main

import "testing"

// Every parser that reads bytes from a machine the tester does not control must never
// panic. These feed random bytes to the parsers added for the red-team checks.

func FuzzReconParsers(f *testing.F) {
	f.Add([]byte("\xFFSMBrandom"))
	f.Add([]byte("\xFESMBrandom"))
	f.Add([]byte{0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x00})
	f.Add(snmpResponse("public", "device"))
	f.Add(dnsAXFRQuery("example.com"))
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		// SMB
		smb1Status(data)
		smb1Enabled(data)
		smb2SigningRequired(data)
		vulnerableToMS17010(uint32(len(data)))
		// RDP
		rdpAllowsStandard(data)
		// LDAP and BER
		ldapBindSucceeded(data)
		namingContexts(data)
		var leaves [][]byte
		berLeaves(data, &leaves)
		berLength(data)
		// SNMP and DNS
		snmpSysDescr(data, "public")
		axfrAnswered(data)
		// TLS
		heartbeatAlive(data)
		serverChoseWeakCipher(data)
		parseServerHello(data)
		isSSL2ServerHello(data)
		// Favicon
		mmh3(data)
		base64Wrapped(data)
	})
}
