package main

import (
	"net"
	"testing"
)

// ldapBindResponse builds an LDAPMessage carrying a BindResponse with the given result code.
func ldapBindResponse(code int) []byte {
	response := tlv(0x61, join(tlv(0x0A, []byte{byte(code)}), tlv(0x04, nil), tlv(0x04, nil)))
	return tlv(0x30, join(tlv(0x02, []byte{1}), response))
}

// ldapRootDSEEntry builds a SearchResultEntry that reports one naming context.
func ldapRootDSEEntry(context string) []byte {
	attribute := tlv(0x30, join(tlv(0x04, []byte("namingContexts")), tlv(0x31, tlv(0x04, []byte(context)))))
	entry := tlv(0x64, join(tlv(0x04, nil), tlv(0x30, attribute)))
	return tlv(0x30, join(tlv(0x02, []byte{2}), entry))
}

func TestLDAPRequestsAreWellFormed(t *testing.T) {
	// The builders must produce a valid outer SEQUENCE whose declared length matches.
	for _, request := range [][]byte{ldapAnonymousBind(), ldapRootDSE()} {
		equal(t, request[0], byte(0x30))
		length, header := berLength(request[1:])
		equal(t, 1+header+length, len(request))
	}
}

func TestLDAPBindResult(t *testing.T) {
	equal(t, ldapBindSucceeded(ldapBindResponse(0)), true)   // success
	equal(t, ldapBindSucceeded(ldapBindResponse(49)), false) // invalid credentials
	equal(t, ldapBindSucceeded(nil), false)
	equal(t, ldapBindSucceeded([]byte{0x30, 0x02, 0x61, 0x00}), false) // a 0x61 with no result code
}

func TestNamingContexts(t *testing.T) {
	got := namingContexts(ldapRootDSEEntry("DC=lab,DC=local"))
	equal(t, got, []string{"DC=lab,DC=local"})
	equal(t, len(namingContexts(ldapBindResponse(0))), 0) // no naming context in a bind response
	equal(t, len(namingContexts(nil)), 0)
}

func TestBERLengthLongForm(t *testing.T) {
	equal(t, berLen(5), []byte{5})
	equal(t, berLen(200), []byte{0x81, 200})
	equal(t, berLen(0x1234), []byte{0x82, 0x12, 0x34})
	length, header := berLength([]byte{0x82, 0x01, 0x00, 0xAA})
	equal(t, length, 256)
	equal(t, header, 3)
	_, header = berLength([]byte{0x85, 1, 2}) // more length bytes than are present
	equal(t, header, 0)
}

func TestCheckLDAPOverTheNetwork(t *testing.T) {
	// A server that answers the bind with success and the search with a naming context.
	port := serve(t, func(conn net.Conn) {
		request := readSome(conn, second)
		if len(request) > 0 && containsByte(request, 0x60) {
			conn.Write(ldapBindResponse(0))
		} else {
			conn.Write(ldapRootDSEEntry("DC=lab,DC=local"))
		}
		conn.Close()
	})
	ldap := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "ldap"}
	notes := checkLDAP(ldap, second)
	equal(t, len(notes), 1)
	has(t, notes[0].Text, "LDAP allows an anonymous bind")
	has(t, notes[0].Text, "naming context DC=lab,DC=local")
	equal(t, attackTechnique(notes[0].Text).id, "T1087")

	// A server that refuses the bind: no finding.
	refuse := serve(t, func(conn net.Conn) { readSome(conn, second); conn.Write(ldapBindResponse(49)); conn.Close() })
	equal(t, len(checkLDAP(PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: refuse, State: "open", Service: "ldap"}, second)), 0)

	// LDAP over TLS is skipped for now.
	ldap.TLS = "TLSv1.2"
	equal(t, len(checkLDAP(ldap, second)), 0)
}

func containsByte(data []byte, b byte) bool {
	for _, x := range data {
		if x == b {
			return true
		}
	}
	return false
}
