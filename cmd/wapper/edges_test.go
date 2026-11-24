package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Edge cases of the scan, the checks and the reports that the other files leave out.

func TestCounter(t *testing.T) {
	var out bytes.Buffer
	show := counter(&out, 4, 0)
	for done := 1; done <= 4; done++ {
		show(done)
	}
	equal(t, out.String(), "\r  1/4 ports (25%)\r  2/4 ports (50%)\r  3/4 ports (75%)\r\033[K")

	// Between two updates the counter waits, but the last call always erases it.
	out.Reset()
	show = counter(&out, 1000, time.Hour)
	for done := 1; done <= 1000; done++ {
		show(done)
	}
	equal(t, out.String(), "\r\033[K")
	equal(t, progress(&out, 10) == nil, true) // a buffer is not a terminal
}

func TestNoProgressAfterCtrlC(t *testing.T) {
	// Ctrl+C comes once the closed port is done and the three slow services are being read.
	// Waiting for both matters: a check that has not started when Ctrl+C comes is skipped,
	// and on Linux a closed port answers before the other workers have even started.
	stop := make(chan struct{})
	var calls, reading atomic.Int32
	var once sync.Once
	ctrlC := func() {
		if calls.Load() >= 1 && reading.Load() == 3 {
			once.Do(func() { close(stop) })
		}
	}
	slow := func(conn net.Conn) {
		reading.Add(1)
		ctrlC()
		time.Sleep(300 * time.Millisecond)
		conn.Write([]byte("220 slow\r\n"))
		conn.Close()
	}
	ports := []int{closedPort(t), serve(t, slow), serve(t, slow), serve(t, slow)}
	results := scan([]Target{localhost}, ports, ScanOptions{Timeout: second, Concurrency: 4, Banners: true, Stop: stop,
		Progress: func(int) {
			calls.Add(1)
			ctrlC()
		}})
	if !stopped(stop) {
		t.Fatal("Ctrl+C never came, so the test proves nothing")
	}
	banners := 0
	for _, result := range results {
		if result.Banner == "220 slow" {
			banners++
		}
	}
	equal(t, banners, 3)             // the checks under way finished
	equal(t, calls.Load(), int32(1)) // but the counter did not move under the Ctrl+C message
}

func TestLimitedWithoutALimit(t *testing.T) {
	var ran atomic.Int32
	limited(nil, 5, 0, func(int) { ran.Add(1) })
	equal(t, ran.Load(), int32(5))
}

func TestAnonymousFTPInAScan(t *testing.T) {
	open := textService(t, "ftp", map[string]string{"": "220 ready\r\n",
		"USER anonymous": "331 send your e-mail\r\n", "PASS anonymous@": "230 logged in\r\n"})
	notes, judged := runChecks(nil, []PortResult{open}, second, 4)
	equal(t, notes, []Note{{"127.0.0.1", fmt.Sprintf("%d/tcp", open.Port), "medium", "FTP lets anyone log in as anonymous"}})
	equal(t, len(judged), 0) // the clear text finding of FTP stays

	// FTP over TLS is not tried, since the login would be sent in the clear.
	var connections atomic.Int32
	port := serve(t, func(conn net.Conn) { connections.Add(1); conn.Close() })
	secure := PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "ftp", TLS: "TLSv1.2"}
	notes, _ = runChecks(nil, []PortResult{secure}, second, 4)
	equal(t, len(notes), 0)
	equal(t, connections.Load(), int32(0))
}

func certificate(t *testing.T, subject, issuer pkix.Name, names []string) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: subject, Issuer: issuer,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: names}
	parent := *template
	parent.Subject = issuer
	der, err := x509.CreateCertificate(rand.Reader, template, &parent, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCertificateNames(t *testing.T) {
	var many []string
	for i := 0; i < 25; i++ {
		many = append(many, fmt.Sprintf("host%d.example", i))
	}
	// Without a common name the organization names the certificate.
	cert := describeCertificate(certificate(t, pkix.Name{Organization: []string{"Lab\x1b[2J"}},
		pkix.Name{CommonName: "Lab CA"}, many), "")
	equal(t, cert.Subject, "Lab[2J")
	equal(t, cert.Issuer, "Lab CA")
	equal(t, cert.SelfSigned, false)
	equal(t, len(cert.Names), maxCertNames)
	equal(t, cert.Mismatch, false) // no name was scanned, so there is nothing to compare
	has(t, certificateLine(cert), "names: host0.example, host1.example, host2.example, host3.example (+16 more)")

	// With neither, the report says so instead of printing nothing.
	cert = describeCertificate(certificate(t, pkix.Name{}, pkix.Name{}, []string{"gw.example"}), "other.example")
	equal(t, cert.Subject, "")
	equal(t, cert.Mismatch, true)
	has(t, certificateLine(cert), "cert: (no name), issuer: (no name)")

	equal(t, (&Certificate{Expires: "not a date"}).daysLeft(time.Now()), 0)
}

func TestTLSPortThatSpeaksPlainText(t *testing.T) {
	// A port that normally carries TLS, such as 8443, sometimes serves something else.
	port := serve(t, func(conn net.Conn) {
		conn.Write([]byte("220 plain service\r\n"))
		waitClose(conn)
		conn.Close()
	})
	stub(t, &tlsPorts, map[int]bool{port: true})
	result := scanPort(localhost, port, second, true)
	equal(t, result.State, "open")
	equal(t, result.TLS, "")
	equal(t, result.Banner, "220 plain service")
}

func TestHostLimitCountsEveryItem(t *testing.T) {
	targets, err := expandTargets([]string{"10.0.0.0/16", "10.1.0.1", "10.1.0.2"}, "ip")
	equal(t, err, nil)
	equal(t, len(targets), maxHosts) // 65534 hosts of the network and two more
	_, err = expandTargets([]string{"10.0.0.0/16", "10.1.0.1", "10.1.0.2", "10.1.0.3"}, "ip")
	equal(t, fmt.Sprint(err), "more than 65536 hosts requested")
	targets, err = expandTargets([]string{"10.0.0.0/16", "10.0.0.1", "10.0.0.0/16"}, "ip")
	equal(t, err, nil)
	equal(t, len(targets), 65534) // an address given twice counts once
}

func TestEmptyPortSpecification(t *testing.T) {
	for _, args := range [][]string{{"-p", ""}, {"--ports="}, {"--ports", ""}} {
		code, _, errors := cli(t, append([]string{"127.0.0.1"}, args...)...)
		equal(t, code, 2)
		has(t, errors, "argument -p/--ports: expected a port specification")
	}
}

func TestFindingsStayWithTheirHost(t *testing.T) {
	report := Report{
		Results: []PortResult{openPort(22, "ssh"),
			{Host: "db", Address: "10.0.0.2", Port: 5432, State: "open", Service: "postgresql"},
			{Host: "db", Address: "10.0.0.2", Port: 23, State: "closed", Service: "telnet"},
			{Host: "db", Address: "10.0.0.2", Port: 25, State: "filtered", Service: "smtp"}},
		Notes: []Note{{"10.0.0.1", "22/tcp", "high", "gateway finding"}, {"10.0.0.2", "5432/tcp", "low", "database finding"}},
		Findings: []VpnFinding{{"gw", "10.0.0.1", 500, "udp", "IPsec IKEv2", "vendor: strongSwan"},
			{"db", "10.0.0.2", 1194, "udp", "OpenVPN", ""}},
		ShowAll: true,
	}
	text := renderText(report, false)
	// Look only at the per-host tables; the priority list at the end repeats findings on
	// purpose, across hosts.
	text, _, _ = strings.Cut(text, "Priority targets")
	gateway, database, _ := strings.Cut(text, "Host: db (10.0.0.2)")
	has(t, gateway, "gateway finding")
	hasNot(t, gateway, "database finding")
	has(t, gateway, "500/udp    IPsec IKEv2")
	hasNot(t, gateway, "OpenVPN")
	has(t, database, "database finding")
	hasNot(t, database, "gateway finding")
	has(t, database, "1194/udp   OpenVPN")

	_, hosts := hostsOf(t, renderJSON(report))
	vpn := func(index int) []any { return hosts[index].(map[string]any)["vpn"].([]any) }
	equal(t, len(vpn(0)), 1)
	equal(t, vpn(0)[0].(map[string]any)["detail"], "vendor: strongSwan")
	equal(t, vpn(1)[0].(map[string]any)["name"], "OpenVPN")

	html := renderHTML(report)
	has(t, html, `<span class="open">2 open</span><span class="closed">1 closed</span><span class="filtered">1 filtered</span>`)
}

func TestChangesOnTheSamePort(t *testing.T) {
	old := oldReport(t, `{"scanner":"wapper","hosts":[{"host":"10.0.0.1","address":"10.0.0.1","ports":[],
	 "findings":[{"severity":"medium","where":"500/udp","text":"IKEv1"}]}]}`)
	current := Report{Ports: []int{500}, Notes: []Note{{"10.0.0.1", "500/tcp", "low", "web"}},
		Results: []PortResult{{Host: "10.0.0.1", Address: "10.0.0.1", Port: 500, State: "closed"}}}
	var got []string
	for _, change := range compareReports(old, current) {
		got = append(got, change.Kind+" "+change.Where)
	}
	equal(t, got, []string{"new finding 500/tcp", "resolved 500/udp"}) // same port: TCP first
	equal(t, compareAddresses("name", "10.0.0.1"), 1)
	equal(t, compareAddresses("10.0.0.1", "10.0.0.1"), 0)
}

func TestVPNFindingsAreSorted(t *testing.T) {
	openvpn := func(conn net.Conn) {
		data := make([]byte, 64)
		n, _ := conn.Read(data)
		if n > 2 {
			answer := openvpnAnswer(data[2:n])
			conn.Write(join(be16(len(answer)), answer))
		}
		conn.Close()
	}
	low, high := serve(t, openvpn), serve(t, openvpn)
	if low > high {
		low, high = high, low
	}
	// The ports come in the wrong order, as they may after a retry.
	results := []PortResult{
		{Host: "127.0.0.1", Address: "127.0.0.1", Port: high, State: "open"},
		{Host: "127.0.0.1", Address: "127.0.0.1", Port: low, State: "open"},
	}
	var ports []int
	for _, finding := range detectVPN(nil, []Target{localhost}, results, second, 16) {
		if finding.Name == "OpenVPN" && finding.Transport == "tcp" {
			ports = append(ports, finding.Port)
		}
	}
	equal(t, ports, []int{low, high})
}

func TestInspectPageOverIPv6(t *testing.T) {
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 on this machine:", err)
	}
	port := accept(t, listener, func(conn net.Conn) {
		data := make([]byte, 1024)
		n, _ := conn.Read(data)
		body := "<title>wrong Host</title>"
		// A bare ::1 is not a valid Host, and nginx answers it with 400.
		if strings.Contains(string(data[:n]), "\r\nHost: [::1]:"+strconv.Itoa(portOf(listener))+"\r\n") {
			body = "<title>Lab</title>"
		}
		conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n" + body))
		conn.Close()
	})
	line, _ := inspectPage(PortResult{Host: "::1", Address: "::1", Port: port, State: "open", Banner: "HTTP/1.1 200 OK"}, second)
	equal(t, line, `title: "Lab"`)
}
