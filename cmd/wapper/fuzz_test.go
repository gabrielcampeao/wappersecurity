package main

import (
	"encoding/json"
	"regexp"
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

// regexpHeader is how header() worked up to 0.6.0. The line scan that replaced it must
// give the same answer for any response.
func regexpHeader(head, name string) string {
	pattern := regexp.MustCompile(`(?im)^` + regexp.QuoteMeta(name) + `:[ \t]*(.*?)[ \t]*$`)
	if found := pattern.FindStringSubmatch(head); found != nil {
		return safe(found[1], 200)
	}
	return ""
}

func FuzzHeaderMatchesRegexp(f *testing.F) {
	f.Add("HTTP/1.1 200 OK\r\nServer:  nginx \t\r\nLocation:/x\r\n", uint8(0))
	f.Add("HTTP/1.1 301 Moved\r\nlocation: http://a:8080/\r\nX-Powered-By: PHP\r\n", uint8(1))
	f.Add("x\nSET-COOKIE: a=b\r\n\x1b[2J\nſERVER: long s\n", uint8(0))
	names := []string{"Server", "Location", "X-Powered-By", "Content-Type", "Content-Security-Policy",
		"X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security"}
	f.Fuzz(func(t *testing.T, head string, which uint8) {
		name := names[int(which)%len(names)]
		if got, want := header(head, name), regexpHeader(head, name); got != want {
			t.Fatalf("header(%q, %q) = %q, the regular expression gave %q", head, name, got, want)
		}
	})
}

func FuzzAddressOrder(f *testing.F) {
	f.Add("10.0.0.9", "10.0.0.10")
	f.Add("::1", "127.0.0.1")
	f.Add("fe80::1%eth0", "host.example")
	f.Fuzz(func(t *testing.T, a, b string) {
		// sort needs an order that does not contradict itself.
		forward, backward := compareAddresses(a, b), compareAddresses(b, a)
		if forward < 0 != (backward > 0) || forward == 0 != (backward == 0) {
			t.Fatalf("compareAddresses(%q, %q) = %d but (%q, %q) = %d", a, b, forward, b, a, backward)
		}
		if compareAddresses(a, a) != 0 {
			t.Fatalf("%q is not equal to itself", a)
		}
	})
}
