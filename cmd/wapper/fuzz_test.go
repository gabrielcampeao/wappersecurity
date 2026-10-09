package main

import (
	"encoding/json"
	"testing"
)

// The parsers below read bytes from machines the tester does not control. They must
// never panic, whatever arrives.

func FuzzParseKexinit(f *testing.F) {
	f.Add(kexinit(modernSSH))
	f.Add([]byte{0, 0, 0, 1, 0, msgKexinit})
	f.Fuzz(func(t *testing.T, packet []byte) {
		if algorithms := parseKexinit(packet); algorithms != nil {
			auditSSH("SSH-2.0-x", algorithms)
		}
	})
}

func FuzzParseIKE(f *testing.F) {
	spi := []byte("12345678")
	f.Add(ikeReply(spi, 2, []byte("vendor")))
	f.Add(ikeV1Probe(spi))
	f.Fuzz(func(t *testing.T, data []byte) {
		parseIKE(data, spi)
		if len(data) >= 8 {
			parseIKE(data, data[:8])
		}
	})
}

func FuzzParsePPTP(f *testing.F) {
	f.Add(pptpReply("vendor", "host", 1))
	f.Add(serverHello(0x0300))
	f.Add([]byte{0x83, 0x38, 4, 0, 1, 0, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		parsePPTP(data)
		parseServerHello(data)
		isSSL2ServerHello(data)
	})
}

func FuzzText(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nServer: x\r\nLocation: /\r\n\r\n<title>t</title>"))
	f.Add([]byte("J\x00\x00\x00\n8.0.36\x00salt\x01\xff\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		banner := cleanBanner(data)
		if len([]rune(banner)) > maxBanner {
			t.Fatalf("banner of %d characters", len([]rune(banner)))
		}
		for _, r := range banner + safe(string(data), 200) {
			if !printable(r) {
				t.Fatalf("control character %U survived", r)
			}
		}
		describePage(string(data), true)
		knownVersionFlaws(string(data))
		productsIn(string(data))
		isOpenVPN(data, []byte("12345678"))
	})
}

func FuzzJSONAnswers(f *testing.F) {
	f.Add([]byte(`{"name": "NET", "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Owner"]]]}]}`))
	f.Add([]byte(`{"total": 3, "cves": [{"cve_id": "CVE-2020-12345", "cvss": "9.8"}]}`))
	f.Add([]byte(`{"scanner": "wapper", "hosts": [{"address": "10.0.0.1", "ports": [{"port": 22, "state": "open", "banner": "x"}], "findings": [{"where": "22/tcp", "text": "t"}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var document map[string]any
		if json.Unmarshal(data, &document) != nil {
			return
		}
		parseRDAP(document)
		// A report file given to --diff is read the same way, and may be anything.
		var old jsonReport
		if json.Unmarshal(data, &old) == nil {
			current := Report{Results: []PortResult{openPort(22, "ssh")}, Notes: []Note{}, Compared: true}
			current.Changes = compareReports(&old, current)
			renderHTML(current)
			renderText(current, false)
		}
		if summary := summarize(document, document, document); summary != nil {
			describeCVE("X", "1", summary)
		}
	})
}
