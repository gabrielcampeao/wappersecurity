package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// SSH

func TestParseKexinit(t *testing.T) {
	packet := kexinit(modernSSH)
	equal(t, parseKexinit(packet), modernSSH)
	wrongType := append([]byte(nil), packet...)
	wrongType[5] = 21
	huge := append([]byte(nil), packet[:22]...)
	huge = append(huge, 0xff, 0xff, 0xff, 0xff)
	for _, broken := range [][]byte{nil, packet[:5], packet[:40], wrongType, huge} {
		if parseKexinit(broken) != nil {
			t.Errorf("accepted a broken packet of %d bytes", len(broken))
		}
	}
}

func TestAuditSSH(t *testing.T) {
	equal(t, auditSSH("SSH-2.0-OpenSSH_9.9", modernSSH), [][2]string(nil))
	equal(t, auditSSH("SSH-2.0-OpenSSH_9.9", nil), [][2]string(nil))
	old := map[string][]string{
		"key exchange": {"curve25519-sha256", "diffie-hellman-group1-sha1"},
		"host key":     {"ssh-rsa", "rsa-sha2-256"},
		"cipher":       {"aes128-ctr", "aes128-cbc"},
		"MAC":          {"hmac-sha2-256", "hmac-md5", "hmac-sha1"},
	}
	equal(t, auditSSH("SSH-1.99-Old", old), [][2]string{
		{"high", "SSH protocol 1 is enabled; it is broken and long obsolete"},
		{"high", "SSH offers weak key exchange: diffie-hellman-group1-sha1"},
		{"low", "SSH offers weak host key: ssh-rsa"},
		{"medium", "SSH offers weak cipher: aes128-cbc"},
		{"medium", "SSH offers weak MACs: hmac-md5, hmac-sha1"},
	})
}

func TestTerrapin(t *testing.T) {
	exposed := withSSH("key exchange", "curve25519-sha256")
	equal(t, auditSSH("SSH-2.0-x", exposed), [][2]string{{"medium", "SSH is open to the Terrapin attack (CVE-2023-48795)"}})
	exposed["cipher"] = []string{"aes256-gcm@openssh.com"}
	equal(t, auditSSH("SSH-2.0-x", exposed), [][2]string(nil))
}

func sshServer(t *testing.T, chunks ...[]byte) int {
	return serve(t, func(conn net.Conn) {
		for _, chunk := range chunks {
			conn.Write(chunk)
		}
		if len(chunks) > 0 {
			waitClose(conn)
		}
	})
}

func TestAuditSSHOverTheNetwork(t *testing.T) {
	port := sshServer(t, []byte("welcome\r\n"), []byte("SSH-2.0-Test\r\n"), kexinit(withSSH("cipher", "3des-cbc")))
	notes := auditSSHServer(localhost, port, second)
	equal(t, len(notes), 1)
	equal(t, notes[0].Severity+" "+notes[0].Text, "high SSH offers weak cipher: 3des-cbc")
	equal(t, notes[0].Address, "127.0.0.1")
}

func TestSSHServersThatMisbehaveGiveNoFindings(t *testing.T) {
	absurd := binary.BigEndian.AppendUint32([]byte("SSH-2.0-Test\r\n"), 1<<31)
	replies := map[string][][]byte{
		"not SSH":                         {[]byte("HTTP/1.1 400 Bad Request\r\n\r\n")},
		"silent after the version string": {[]byte("SSH-2.0-Test\r\n")},
		"absurd packet length":            {absurd},
		"truncated packet":                {[]byte("SSH-2.0-Test\r\n"), kexinit(modernSSH)[:30]},
		"one endless line":                {bytes.Repeat([]byte("A"), 200000)},
		"closes at once":                  {},
	}
	for name, chunks := range replies {
		if notes := auditSSHServer(localhost, sshServer(t, chunks...), 300*time.Millisecond); len(notes) != 0 {
			t.Errorf("%s: %v", name, notes)
		}
	}
}

// SSL 3.0 and older

// serverHello builds the start of a ServerHello record that chooses the given version.
func serverHello(version int) []byte {
	return join([]byte{22, 3, 0}, be16(42), []byte{2, 0, 0, 38}, be16(version), random(36))
}

func TestHandMadeHellos(t *testing.T) {
	hello := sslHello()
	equal(t, int(binary.BigEndian.Uint16(hello[3:])), len(hello)-5)                   // record length
	equal(t, int(hello[6])<<16|int(binary.BigEndian.Uint16(hello[7:])), len(hello)-9) // handshake length
	equal(t, hello[:3], []byte{22, 3, 0})
	old := ssl2Hello()
	equal(t, int(binary.BigEndian.Uint16(old))&0x7fff, len(old)-2)
	equal(t, old[2:5], []byte{1, 0, 2})

	for version, name := range map[int]string{0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2"} {
		equal(t, parseServerHello(serverHello(version)), name)
	}
	alert := []byte{21, 3, 0, 0, 2, 2, 40, 0, 0, 0, 0}
	for _, reply := range [][]byte{nil, alert, serverHello(0x0300)[:10], serverHello(0x0200), []byte("HTTP/1.1 400 Bad Request")} {
		equal(t, parseServerHello(reply), "")
	}
	equal(t, isSSL2ServerHello([]byte{0x83, 0x38, 4, 0, 1, 0, 2}), true) // captured from OpenSSL 1.0.1e
	for _, reply := range [][]byte{nil, {0x83, 0x38, 4}, {0x83, 0x38, 0, 0, 1, 0, 2}, {0x03, 0x38, 4, 0, 1, 0, 2}, serverHello(0x0300)} {
		equal(t, isSSL2ServerHello(reply), false)
	}
}

func TestServersStuckOnOldSSLAreNamed(t *testing.T) {
	// Like a real server, this one answers a TLS record and nothing else. Answering the
	// plain text probe too would hand the scan random bytes that can pass for a banner.
	ssl3 := serve(t, func(conn net.Conn) {
		hello := make([]byte, 1024)
		if n, _ := conn.Read(hello); n > 0 && hello[0] == 22 {
			conn.Write(serverHello(0x0300))
		}
	})
	ssl2 := serve(t, func(conn net.Conn) {
		hello := make([]byte, 1024)
		if n, _ := conn.Read(hello); n > 2 && hello[0]&0x80 != 0 && hello[2] == 1 {
			conn.Write([]byte{0x83, 0x38, 4, 0, 1, 0, 2})
		}
	})
	equal(t, legacyTLSVersion(localhost, ssl3, second), "SSLv3")
	equal(t, legacyTLSVersion(localhost, ssl2, second), "SSLv2")
	equal(t, legacyTLSVersion(localhost, serve(t, waitClose), 300*time.Millisecond), "")
	equal(t, legacyTLSVersion(localhost, closedPort(t), 300*time.Millisecond), "")

	// The TLS library refuses SSL 3.0, and the scan still names it.
	result := scanPort(localhost, ssl3, second, true)
	equal(t, [3]string{result.State, result.TLS, result.Service}, [3]string{"open", "SSLv3", "unknown"})
	notes := portNotes(result, time.Now(), true)
	equal(t, notes[0].Severity+" "+notes[0].Text, "high the best TLS version offered is the obsolete SSLv3")
	// A port that never answers costs no extra probe: nothing there looks like TLS.
	silent := scanPort(localhost, serve(t, waitClose), 300*time.Millisecond, true)
	equal(t, [2]string{silent.State, silent.TLS}, [2]string{"open", ""})
}

func TestLooksLikeTLS(t *testing.T) {
	_, refused := tlsHandshake(localhost, closedPort(t), nil, second)
	_, plain := tlsHandshake(localhost, serve(t, func(conn net.Conn) { conn.Write([]byte("SSH-2.0-Test\r\n")); waitClose(conn) }), nil, second)
	_, old := tlsHandshake(localhost, serve(t, func(conn net.Conn) {
		conn.Read(make([]byte, 1024))
		conn.Write(serverHello(0x0300))
	}), nil, second)
	_, quiet := tlsHandshake(localhost, serve(t, waitClose), nil, 200*time.Millisecond)
	_, ssl2 := tlsHandshake(localhost, serve(t, func(conn net.Conn) {
		conn.Read(make([]byte, 1024))
		conn.Write([]byte{0x80, 3, 0, 0, 1}) // an SSL 2.0 error record
	}), nil, second)
	equal(t, [6]bool{looksLikeTLS(nil), looksLikeTLS(refused), looksLikeTLS(old), looksLikeTLS(quiet), looksLikeTLS(plain), looksLikeTLS(ssl2)},
		[6]bool{false, false, true, false, false, true})
}

// VPN

func ikeReply(spi []byte, version byte, vendor []byte) []byte {
	payload := byte(13)
	if version == 2 {
		payload = 43
	}
	return ikeHeader(spi, payload, version<<4, 34, 0x20, ikePayload(0, vendor))[:28+4+len(vendor)]
}

func TestIKELengthFieldsMatchPacketSize(t *testing.T) {
	spi := random(8)
	for _, probe := range [][]byte{ikeV2Probe(spi), ikeV1Probe(spi)} {
		equal(t, int(binary.BigEndian.Uint32(probe[24:])), len(probe))
		equal(t, probe[:8], spi)
		// Walk the payload chain to the end of the packet.
		kind, offset := probe[16], 28
		for kind != 0 {
			kind, offset = probe[offset], offset+int(binary.BigEndian.Uint16(probe[offset+2:]))
		}
		equal(t, offset, len(probe))
	}
}

func TestParseIKE(t *testing.T) {
	spi := random(8)
	strongswan := ikeVendors[0].prefix
	major, vendors, ok := parseIKE(ikeReply(spi, 2, strongswan), spi)
	equal(t, ok, true)
	equal(t, major, 2)
	equal(t, vendors, []string{"strongSwan"})
	major, vendors, _ = parseIKE(ikeReply(spi, 1, []byte("Custom VPN 1.0")), spi)
	equal(t, major, 1)
	equal(t, vendors, []string{"Custom VPN 1.0"})
	_, vendors, _ = parseIKE(ikeReply(spi, 2, []byte("\x01\x02binary\x1b")), spi)
	equal(t, vendors, []string(nil))
	for name, data := range map[string][]byte{
		"wrong SPI": ikeReply(random(8), 2, nil), "short": spi, "bad version": ikeReply(spi, 3, nil), "empty": nil} {
		if _, _, ok := parseIKE(data, spi); ok {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestOpenVPNReplyCheck(t *testing.T) {
	session := random(8)
	reply := join([]byte{0x40}, random(8), []byte{1}, be32(0), session, be32(0))
	equal(t, isOpenVPN(reply, session), true)
	equal(t, isOpenVPN(openvpnProbe(session), session), false) // an echo of our own probe
	equal(t, isOpenVPN(reply, random(8)), false)
	equal(t, isOpenVPN(reply[:10], session), false)
}

func pptpReply(vendor, host string, firmware int) []byte {
	reply := pptpProbe()
	binary.BigEndian.PutUint16(reply[8:], 2)
	binary.BigEndian.PutUint16(reply[26:], uint16(firmware))
	copy(reply[28:92], make([]byte, 64))
	copy(reply[28:], host)
	copy(reply[92:156], make([]byte, 64))
	copy(reply[92:], vendor)
	return reply
}

func TestPPTP(t *testing.T) {
	equal(t, len(pptpProbe()), pptpSize)
	detail, ok := parsePPTP(pptpReply("linux", "local\x1b[2J", 1))
	equal(t, ok, true)
	equal(t, detail, "vendor: linux, firmware: 1, host: local[2J")
	for _, bad := range [][]byte{nil, pptpProbe(), pptpReply("x", "y", 1)[:100]} {
		if _, ok := parsePPTP(bad); ok {
			t.Error("accepted a reply that is not a Start Control Connection Reply")
		}
	}
}

func TestIKEReportsEveryVersionThatAnswers(t *testing.T) {
	port := serveUDP(t, func(data []byte) []byte {
		return ikeReply(data[:8], data[17]>>4, ikeVendors[0].prefix)
	})
	finding := detectIKE(localhost, port, second)
	equal(t, *finding, VpnFinding{"127.0.0.1", "127.0.0.1", port, "udp", "IPsec IKEv1 and IKEv2", "vendor: strongSwan"})

	onlyV2 := serveUDP(t, func(data []byte) []byte {
		if data[17]>>4 != 2 {
			return nil
		}
		return ikeReply(data[:8], 2, nil)
	})
	equal(t, detectIKE(localhost, onlyV2, 300*time.Millisecond).Name, "IPsec IKEv2")
}

func TestIKEIgnoresSilenceGarbageAndClosedPorts(t *testing.T) {
	silent := serveUDP(t, func([]byte) []byte { return nil })
	garbage := serveUDP(t, func(data []byte) []byte { return []byte("not ike at all, just some text here") })
	echo := serveUDP(t, func(data []byte) []byte { return ikeReply(random(8), 2, nil) })
	closed, _ := net.ListenPacket("udp", "127.0.0.1:0")
	closedPort := closed.LocalAddr().(*net.UDPAddr).Port
	closed.Close()
	for _, port := range []int{silent, garbage, echo, closedPort} {
		if finding := detectIKE(localhost, port, 300*time.Millisecond); finding != nil {
			t.Errorf("port %d: %v", port, finding)
		}
	}
}

func openvpnAnswer(probe []byte) []byte {
	return join([]byte{0x40}, random(8), []byte{1}, be32(0), probe[1:9], be32(0))
}

func TestOpenVPNOverUDPAndTCP(t *testing.T) {
	udp := serveUDP(t, openvpnAnswer)
	equal(t, *detectOpenVPN(localhost, udp, "udp", second), VpnFinding{"127.0.0.1", "127.0.0.1", udp, "udp", "OpenVPN", ""})
	tcp := serve(t, func(conn net.Conn) {
		data := make([]byte, 64)
		n, _ := conn.Read(data)
		answer := openvpnAnswer(data[2:n])
		conn.Write(join(be16(len(answer)), answer))
	})
	equal(t, detectOpenVPN(localhost, tcp, "tcp", second).Transport, "tcp")
	echo := serve(t, func(conn net.Conn) {
		data := make([]byte, 64)
		n, _ := conn.Read(data)
		conn.Write(data[:n])
	})
	if detectOpenVPN(localhost, echo, "tcp", second) != nil {
		t.Error("an echo service was reported as OpenVPN")
	}
}

func TestPPTPOverTheNetwork(t *testing.T) {
	port := serve(t, func(conn net.Conn) {
		conn.Read(make([]byte, 256))
		conn.Write(pptpReply("MikroTik", "gw", 1))
	})
	equal(t, detectPPTP(localhost, port, second).Detail, "vendor: MikroTik, firmware: 1, host: gw")
}

func scanTLS(t *testing.T, pages map[string]string, server string) (PortResult, []VpnFinding) {
	port := serveHTTPS(t, pages, server)
	results := scan([]Target{localhost}, []int{port}, ScanOptions{Timeout: second, Concurrency: 1, Banners: true})
	if !strings.HasPrefix(results[0].TLS, "TLSv1.") {
		t.Fatalf("no TLS: %+v", results[0])
	}
	var findings []VpnFinding
	for _, finding := range detectVPN(nil, []Target{localhost}, results, second, 16) {
		if finding.Port == port {
			findings = append(findings, finding)
		}
	}
	return results[0], findings
}

func TestWebPortals(t *testing.T) {
	_, findings := scanTLS(t, map[string]string{"HEAD / ": ""}, "testd")
	equal(t, len(findings), 0) // an ordinary HTTPS site is not a VPN

	_, findings = scanTLS(t, map[string]string{}, "testd") // answers 404 to everything
	equal(t, len(findings), 0)

	_, findings = scanTLS(t, map[string]string{"GET /remote/login ": `<form action="/remote/logincheck">`}, "testd")
	equal(t, findings[0].Name, "Fortinet FortiGate SSL VPN")

	_, findings = scanTLS(t, map[string]string{
		"GET /dana-na/auth/url_default/welcome.cgi ": "Set DSSIGNIN cookie",
		"GET /dana-na/nc/nc_gina_ver.txt ":           `<PARAM NAME="ProductVersion" VALUE="22.7.2.3191">`,
	}, "testd")
	equal(t, [2]string{findings[0].Name, findings[0].Detail}, [2]string{"Ivanti Connect Secure (Pulse)", "version: 22.7.2.3191"})

	_, findings = scanTLS(t, map[string]string{"SSTP_DUPLEX_POST /sra_{BA195980": ""}, "Microsoft-HTTPAPI/2.0\r\nContent-Length: 18446744073709551615")
	equal(t, [2]string{findings[0].Name, findings[0].Detail}, [2]string{"SSTP", "server: Microsoft-HTTPAPI/2.0"})

	_, findings = scanTLS(t, map[string]string{"HEAD / ": ""}, "OpenVPN-AS")
	equal(t, findings[0].Name, "OpenVPN Access Server")
}

func TestLabelServices(t *testing.T) {
	results := []PortResult{openPort(1, "unknown"), openPort(2, "http")}
	tcp := []VpnFinding{{"gw", "10.0.0.1", 1, "tcp", "OpenVPN", ""}, {"gw", "10.0.0.1", 2, "tcp", "SSTP", ""}}
	labelled := labelServices(results, tcp)
	equal(t, [2]string{labelled[0].Service, labelled[1].Service}, [2]string{"openvpn", "http"})
	udp := []VpnFinding{{"gw", "10.0.0.1", 1, "udp", "IPsec IKEv2", ""}}
	equal(t, labelServices([]PortResult{openPort(1, "unknown")}, udp)[0].Service, "unknown")
}

// Hosting

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"ec2-3-80-1-2.compute-1.amazonaws.com":               "Amazon AWS (cloud/VPS)",
		"server-1.fra2.r.cloudfront.net AMAZON":              "Amazon CloudFront (CDN)",
		"static.1.2.3.4.clients.your-server.de":              "Hetzner (cloud/VPS)",
		"DIGITALOCEAN-45 (DigitalOcean, LLC)":                "DigitalOcean (cloud/VPS)",
		"vps-1a2b3c.vps.ovh.net":                             "OVHcloud (cloud/VPS)",
		"LINODE (Linode)":                                    "Akamai Linode (cloud/VPS)",
		"200-1-2-3.static.uol.com.br (Universo Online S.A.)": "",
		"novhost.example":                                    "", // "ovh" inside another word is not a match
	}
	for text, want := range cases {
		if got := classify(text); got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
}

func card(name string) []any {
	return []any{"vcard", []any{[]any{"fn", map[string]any{}, "text", name}}}
}

func TestParseRDAP(t *testing.T) {
	document := map[string]any{
		"name": "LINODE\x1b[31m",
		"entities": []any{
			map[string]any{"roles": []any{"abuse"}, "vcardArray": card("Abuse")},
			map[string]any{"roles": []any{"registrant"}, "vcardArray": card("Linode")},
		},
	}
	equal(t, parseRDAP(document), "LINODE[31m (Linode)")
	equal(t, parseRDAP(map[string]any{"name": "NET"}), "NET")
	equal(t, parseRDAP(map[string]any{"name": 7.0, "entities": []any{map[string]any{"vcardArray": nil}, "junk", 3.0}}), "")
	equal(t, parseRDAP(map[string]any{}), "")
}

func TestPrivateAddressesNeverReachTheRegistry(t *testing.T) {
	asked := 0
	stub(t, &rdapNetwork, func(string) string { asked++; return "NET" })
	stub(t, &reverseDNS, func(string) string { return "host.linode.com" })
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.31.77.10", "169.254.1.1",
		"100.64.0.1", "192.0.2.1", "fe80::1%eth0", "::1", "fd00::1", "2001:db8::1", "not an address"} {
		if info := describeHost(Target{address, address}, true, true, false); info.Network != "" {
			t.Errorf("%s was sent to the registry", address)
		}
	}
	equal(t, describeHost(Target{"8.8.8.8", "8.8.8.8"}, true, false, false).Network, "")
	equal(t, asked, 0)
	equal(t, describeHost(Target{"8.8.8.8", "8.8.8.8"}, true, true, false), HostInfo{RDNS: "host.linode.com", Network: "NET", Provider: "Akamai Linode (cloud/VPS)"})
	equal(t, describeHost(Target{"2600:3c01::1", "2600:3c01::1"}, true, true, false).Network, "NET")
}

func jsonServer(t *testing.T, status int, body string) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.UserAgent(), "wapper/") {
			t.Errorf("user agent: %q", r.UserAgent())
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestRegistryFailuresAreSilent(t *testing.T) {
	stub(t, &rdapURL, "http://127.0.0.1:1/")
	equal(t, rdapNetwork("8.8.8.8"), "")
	for _, body := range []string{"<html>rate limited</html>", `["not", "an", "object"]`, ""} {
		stub(t, &rdapURL, jsonServer(t, 200, body)+"/")
		equal(t, rdapNetwork("8.8.8.8"), "")
	}
	stub(t, &rdapURL, jsonServer(t, 429, `{"name": "NET"}`)+"/")
	equal(t, rdapNetwork("8.8.8.8"), "")
	stub(t, &rdapURL, jsonServer(t, 200, `{"name": "NET"}`)+"/")
	equal(t, rdapNetwork("8.8.8.8"), "NET")
}

// Web

func TestDescribePage(t *testing.T) {
	page := "HTTP/1.1 200 OK\r\nServer: x\r\nX-Powered-By: PHP/8.1\r\n\r\n<html><TITLE lang=en>\n  Router &amp; Admin\x1b[2J  </TITLE>"
	line, findings := describePage(page, false)
	equal(t, line, `title: "Router & Admin[2J", powered by: PHP/8.1`)
	equal(t, len(findings), 0)
	line, _ = describePage("HTTP/1.1 301 Moved\r\nLocation: https://example.com/\r\n\r\n", false)
	equal(t, line, "redirects to: https://example.com/")
	for _, response := range []string{"HTTP/1.1 200 OK\r\nLocation: /x\r\n\r\n", "SSH-2.0-x", ""} {
		line, findings := describePage(response, false)
		equal(t, line, "")
		equal(t, len(findings), 0)
	}
	long, _ := describePage("HTTP/1.1 200 OK\r\n\r\n<title>"+strings.Repeat("A", 500)+"</title>", false)
	equal(t, len(long), len(`title: ""`)+maxTitle)
}

func TestTransportSecurity(t *testing.T) {
	plain := "HTTP/1.1 200 OK\r\n\r\n"
	strict := "HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=1\r\n\r\n"
	_, findings := describePage(plain, false)
	equal(t, len(findings), 0)
	_, findings = describePage(strict, true)
	equal(t, len(findings), 0)
	_, findings = describePage(plain, true)
	equal(t, findings[0][0], "low")
	has(t, findings[0][1], "Strict-Transport-Security")
}

func TestInspectPageOverTheNetwork(t *testing.T) {
	port := serve(t, func(conn net.Conn) {
		data := make([]byte, 1024)
		n, _ := conn.Read(data)
		request := string(data[:n])
		body := "<title>wrong request</title>"
		if strings.HasPrefix(request, "GET / ") && strings.Contains(request, "Host: 127.0.0.1") {
			body = "<title>Lab</title>"
		}
		conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n" + body))
	})
	result := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Banner: "HTTP/1.1 200 OK"}
	line, notes := inspectPage(result, second)
	has(t, line, `title: "Lab"`)
	equal(t, len(notes), 0)
	result.Port = closedPort(t)
	line, _ = inspectPage(result, 300*time.Millisecond)
	equal(t, line, "")
}

func TestHostHeader(t *testing.T) {
	for _, case_ := range []struct {
		name   string
		port   int
		secure bool
		want   string
	}{
		{"example.com", 80, false, "example.com"},
		{"example.com", 443, true, "example.com"},
		{"example.com", 443, false, "example.com:443"},
		{"example.com", 8443, true, "example.com:8443"},
		{"10.0.0.1", 8080, false, "10.0.0.1:8080"},
		{"::1", 80, false, "[::1]"},
		{"2001:db8::1", 443, true, "[2001:db8::1]"},
		{"2001:db8::1", 8443, true, "[2001:db8::1]:8443"},
	} {
		equal(t, hostHeader(case_.name, case_.port, case_.secure), case_.want)
	}
	has(t, getRequest(Target{"::1", "::1"}, 8080, false, "/x"), "GET /x HTTP/1.1\r\nHost: [::1]:8080\r\n")
}

func TestHeader(t *testing.T) {
	head := "HTTP/1.1 200 OK\r\nserver:  nginx \t\r\nX-Powered-By:PHP/8.2\r\nLocation: http://a:8080/b\r\n" +
		"X-Evil: \x1b[2Jhi\r\nServer: second"
	equal(t, header(head, "Server"), "nginx")
	equal(t, header(head, "x-powered-by"), "PHP/8.2")
	equal(t, header(head, "Location"), "http://a:8080/b")
	equal(t, header(head, "X-Evil"), "[2Jhi")
	equal(t, header(head, "Missing"), "")
	equal(t, header(head, "HTTP/1.1 200 OK"), "")
}
