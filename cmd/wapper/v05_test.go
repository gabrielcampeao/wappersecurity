package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Targets

func TestAddressRanges(t *testing.T) {
	targets, err := expandTargets([]string{"10.0.0.1-3", "10.0.0.254-10.0.1.1"}, "ip")
	equal(t, err, nil)
	equal(t, addresses(targets), []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"})
	single, _ := expandTargets([]string{"10.0.0.7-7"}, "ip")
	equal(t, addresses(single), []string{"10.0.0.7"})
	for _, spec := range []string{"10.0.0.5-1", "10.0.0.1-999", "10.0.0.1-x", "10.0.0.1-", "10.0.0.0-10.2.0.0", "10.0.0.1-fd00::1"} {
		if _, err := expandTargets([]string{spec}, "ip"); err == nil {
			t.Errorf("%q was accepted", spec)
		}
	}
	// A host name with a dash is still a host name, and this one does not resolve.
	_, err = expandTargets([]string{"no-such-host.invalid"}, "ip")
	has(t, err.Error(), "cannot resolve target")
}

func TestExcludeTargets(t *testing.T) {
	all, _ := expandTargets([]string{"10.0.0.0/29"}, "ip")
	out, _ := expandTargets([]string{"10.0.0.2", "10.0.0.4-5", "10.9.9.9"}, "ip")
	equal(t, addresses(excludeTargets(all, out)), []string{"10.0.0.1", "10.0.0.3", "10.0.0.6"})
	equal(t, len(excludeTargets(all, all)), 0)
}

// Retries

func TestRetryAsksSilentPortsAgain(t *testing.T) {
	open := serve(t, waitClose)
	var results []PortResult
	for i := 0; i < 9; i++ {
		results = append(results, PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: closedPort(t), State: "closed"})
	}
	// The scan missed this port: it is open, and the first try was lost on the way.
	results = append(results, PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: open, State: "filtered"})
	options := ScanOptions{Timeout: second, Concurrency: 4}
	equal(t, retryFiltered(append([]PortResult(nil), results...), nil, options, 0)[9].State, "filtered")
	again := retryFiltered(results, nil, options, 1)
	equal(t, again[9].State, "open")
	equal(t, again[9].Port, open)
	equal(t, again[0].State, "closed")
}

func TestRetryLeavesFilteredHostsAlone(t *testing.T) {
	var results []PortResult
	for port := 1; port <= 50; port++ {
		results = append(results, PortResult{Host: "192.0.2.1", Address: "192.0.2.1", Port: port, State: "filtered"})
	}
	started := time.Now()
	again := retryFiltered(results, nil, ScanOptions{Timeout: 2 * second, Concurrency: 4}, 3)
	if time.Since(started) > second {
		t.Fatal("a host behind a filter was scanned again")
	}
	equal(t, again[49].State, "filtered")
}

// Certificates

func TestCertificateNameIsCheckedOnlyForNames(t *testing.T) {
	port := serveHTTPS(t, map[string]string{"HEAD / ": ""}, "testd")
	options := ScanOptions{Timeout: second, Concurrency: 1, Banners: true}
	byAddress := scan([]Target{localhost}, []int{port}, options)[0]
	equal(t, byAddress.Cert.Mismatch, false) // an address was scanned, so there is no name to compare
	byName := scan([]Target{{"localhost", "127.0.0.1"}}, []int{port}, options)[0]
	equal(t, byName.Cert.Mismatch, true) // the certificate is for gw.example
	equal(t, byName.Cert.KeyBits, 0)     // an elliptic curve key
	has(t, byName.Cert.Signature, "ECDSA")
	texts := ""
	for _, note := range portNotes(byName, time.Now().UTC(), true) {
		texts += note.Severity + " " + note.Text + "\n"
	}
	has(t, texts, "low TLS certificate does not cover the name localhost")
}

func TestWeakCertificateKeyAndSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	equal(t, err, nil)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "old.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * 365 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	equal(t, err, nil)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	equal(t, err, nil)
	port := accept(t, listener, func(conn net.Conn) { conn.Read(make([]byte, 64)) })
	result := scan([]Target{localhost}, []int{port}, ScanOptions{Timeout: second, Concurrency: 1, Banners: true})[0]
	equal(t, result.Cert.KeyBits, 1024)
	notes := severityAndText(portNotes(result, time.Now().UTC(), true))
	equal(t, notes, [][2]string{{"low", "TLS certificate is self-signed"},
		{"medium", "TLS certificate has an RSA key of only 1024 bits"}})

	sha1 := openPort(443, "https")
	sha1.Cert = &Certificate{Subject: "a", Issuer: "ca", Expires: "2099-01-01", KeyBits: 2048, Signature: "SHA1-RSA"}
	equal(t, severityAndText(portNotes(sha1, time.Now().UTC(), true)),
		[][2]string{{"medium", "TLS certificate is signed with the broken SHA1-RSA"}})
	sha1.Cert.Signature = "SHA256-RSA"
	equal(t, len(portNotes(sha1, time.Now().UTC(), true)), 0)
}

// Comparison

func oldReport(t *testing.T, text string) *jsonReport {
	path := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(path, []byte(text), 0o600)
	report, err := readReport(path)
	equal(t, err, nil)
	return report
}

func TestCompareReports(t *testing.T) {
	old := oldReport(t, `{"scanner": "wapper", "hosts": [{"host": "gw", "address": "10.0.0.1", "ports": [
		{"port": 22, "state": "open", "service": "ssh", "banner": "SSH-2.0-OpenSSH_8.9"},
		{"port": 21, "state": "open", "service": "ftp", "banner": "220 old\u001b[2J"},
		{"port": 80, "state": "open", "service": "http", "banner": "HTTP/1.1 200 OK"},
		{"port": 9999, "state": "open", "service": "unknown", "banner": ""},
		{"port": 25, "state": "closed", "service": "smtp", "banner": ""}],
		"findings": [{"severity": "medium", "where": "21/tcp", "text": "FTP sends logins and data in clear text"},
		             {"severity": "low", "where": "80/tcp", "text": "still here"}]},
		{"host": "other", "address": "10.0.0.9", "ports": [{"port": 22, "state": "open", "service": "ssh", "banner": ""}],
		 "findings": [{"severity": "low", "where": "22/tcp", "text": "not scanned this time"}]}]}`)
	ssh := openPort(22, "ssh")
	ssh.Banner = "SSH-2.0-OpenSSH_9.6"
	web := openPort(80, "http")
	web.Banner = "HTTP/1.1 200 OK"
	ftp := openPort(21, "ftp")
	ftp.State = "closed"
	current := Report{Results: []PortResult{ftp, ssh, web, openPort(8080, "http")},
		Notes: []Note{{"10.0.0.1", "80/tcp", "low", "still here"}, {"10.0.0.1", "8080/tcp", "high", "fresh"}}}
	var got []string
	for _, change := range compareReports(old, current) {
		got = append(got, change.Kind+" "+change.Address+" "+change.Where+" "+change.Detail)
	}
	equal(t, got, []string{
		"closed 10.0.0.1 21/tcp was ftp, now closed",
		"resolved 10.0.0.1 21/tcp FTP sends logins and data in clear text",
		"changed 10.0.0.1 22/tcp SSH-2.0-OpenSSH_8.9 -> SSH-2.0-OpenSSH_9.6",
		"new finding 10.0.0.1 8080/tcp high: fresh",
		"opened 10.0.0.1 8080/tcp http",
	})
	// Port 9999 and host 10.0.0.9 were not scanned this time, so nothing is said about them.
	// A scan without detection does not report every old finding as resolved.
	quick := compareReports(old, Report{Results: []PortResult{ssh, web}})
	equal(t, len(quick), 1)
	equal(t, quick[0].Kind, "changed")
	equal(t, len(compareReports(old, Report{})), 0)

	// A host that no longer answers takes its open ports and findings with it, but only
	// for the ports this run would have scanned.
	gone := Report{Skipped: map[string]bool{"10.0.0.9": true}, Ports: []int{22, 80}, Notes: []Note{}}
	got = nil
	for _, change := range compareReports(old, gone) {
		got = append(got, change.Kind+" "+change.Address+" "+change.Where+" "+change.Detail)
	}
	equal(t, got, []string{"closed 10.0.0.9 22/tcp was ssh, now the host does not answer",
		"resolved 10.0.0.9 22/tcp not scanned this time"})
	gone.Ports = []int{443}
	equal(t, len(compareReports(old, gone)), 0) // port 22 was not in this scan, so neither it nor its finding
}

func TestReadReportRejectsOtherFiles(t *testing.T) {
	folder := t.TempDir()
	for name, text := range map[string]string{"broken.json": "{", "other.json": `{"scanner": "nmap"}`, "text.json": "hello"} {
		path := filepath.Join(folder, name)
		os.WriteFile(path, []byte(text), 0o600)
		if _, err := readReport(path); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := readReport(filepath.Join(folder, "missing.json")); err == nil {
		t.Error("a missing file was accepted")
	}
}

// HTML

func TestHTMLReportEscapesWhatServersSend(t *testing.T) {
	hostile := openPort(80, "http")
	hostile.Banner = `<script>alert(1)</script>`
	hostile.HTTP = `title: "<img src=x onerror=alert(2)>"`
	hostile.Cert = &Certificate{Subject: `"><b>x`, Issuer: "ca", Expires: "2030-01-01"}
	notes := []Note{{"10.0.0.1", "80/tcp", "high", "finding with <b>markup</b> & more"}}
	report := Report{Results: []PortResult{hostile}, Elapsed: 1.5, Notes: notes, Down: 2, Compared: true,
		Findings: []VpnFinding{{"gw", "10.0.0.1", 500, "udp", "IPsec IKEv2", "vendor: <i>x</i>"}},
		Info:     map[string]HostInfo{"10.0.0.1": {RDNS: "gw.example", Network: "NET", Provider: "Akamai Linode (cloud/VPS)"}},
		Changes:  []Change{{"opened", "10.0.0.1", "80/tcp", "<u>http</u>"}}}
	page := renderHTML(report)
	for _, part := range []string{"<!doctype html>", "gw (10.0.0.1)", "&lt;script&gt;alert(1)&lt;/script&gt;", `class="sev high"`,
		"finding with &lt;b&gt;markup&lt;/b&gt; &amp; more", "IPsec IKEv2", "Akamai Linode (cloud/VPS)", "2 hosts did not answer",
		"Changes since the earlier report", "&lt;u&gt;http&lt;/u&gt;", "1 open", "<span>1 finding</span>", "<span>1 host</span>"} {
		has(t, page, part)
	}
	for _, part := range []string{"<script", "<img", "<b>", "<i>", "<u>", "onerror=alert(2)>\"<", "javascript:"} {
		hasNot(t, page, part)
	}
	// The page stands alone: it loads nothing from anywhere.
	if found := regexp.MustCompile(`(?i)(https?:)?//[a-z0-9]|<link|<iframe|@import|url\(`).FindString(page); found != "" {
		t.Fatalf("the page refers to something outside itself: %q", found)
	}
	empty := renderHTML(Report{Compared: true})
	has(t, empty, "Nothing changed.")
	hasNot(t, empty, "findings")
}

// Command line

func TestFailOnSetsTheExitCode(t *testing.T) {
	noThirdParties(t)
	port := itoa(weakSSHServer(t)) // gives one finding rated high
	code, _, _ := cli(t, "127.0.0.1", "-p", port, "-t", "0.5", "--fail-on", "high")
	equal(t, code, 3)
	code, _, _ = cli(t, "127.0.0.1", "-p", port, "-t", "0.5", "--fail-on", "info")
	equal(t, code, 3)
	code, _, _ = cli(t, "127.0.0.1", "-p", port, "-t", "0.5")
	equal(t, code, 0)
	code, _, _ = cli(t, "127.0.0.1", "-p", itoa(closedPort(t)), "-t", "0.5", "--fail-on", "low")
	equal(t, code, 0)
	path := filepath.Join(t.TempDir(), "r.txt")
	code, _, _ = cli(t, "127.0.0.1", "-p", port, "-t", "0.5", "--fail-on", "medium", "-o", path)
	equal(t, code, 3) // the report is written and the exit code still says what was found
	written, _ := os.ReadFile(path)
	has(t, string(written), "SSH offers weak cipher")
}

func TestOutputFormatFollowsTheFileName(t *testing.T) {
	noThirdParties(t)
	port := itoa(weakSSHServer(t))
	folder := t.TempDir()
	page, data, plain := filepath.Join(folder, "r.HTML"), filepath.Join(folder, "r.json"), filepath.Join(folder, "r.txt")
	for _, path := range []string{page, data, plain} {
		code, out, _ := cli(t, "127.0.0.1", "-p", port, "-t", "0.5", "-o", path)
		equal(t, [2]any{code, out}, [2]any{0, ""})
	}
	html, _ := os.ReadFile(page)
	has(t, string(html), "<!doctype html>")
	has(t, string(html), "SSH offers weak cipher: 3des-cbc")
	raw, _ := os.ReadFile(data)
	var report map[string]any
	equal(t, json.Unmarshal(raw, &report), nil)
	equal(t, report["scanner"], "wapper")
	text, _ := os.ReadFile(plain)
	has(t, string(text), "wapper "+version+" scan report")
}

func TestDiffBetweenTwoRuns(t *testing.T) {
	noThirdParties(t)
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	gone := portOf(listener)
	stays := weakSSHServer(t)
	fresh := closedPort(t)
	ports := strings.Join([]string{itoa(gone), itoa(stays), itoa(fresh)}, ",")
	old := filepath.Join(t.TempDir(), "old.json")
	code, _, _ := cli(t, "127.0.0.1", "-p", ports, "-t", "0.5", "-o", old)
	equal(t, code, 0)

	listener.Close()
	opened, err := net.Listen("tcp", "127.0.0.1:"+itoa(fresh))
	equal(t, err, nil)
	defer opened.Close()
	_, out, _ := cli(t, "127.0.0.1", "-p", ports, "-t", "0.5", "--diff", old, "--json")
	report, _ := hostsOf(t, out)
	var got []string
	for _, item := range report["changes"].([]any) {
		change := item.(map[string]any)
		got = append(got, change["change"].(string)+" "+change["where"].(string))
	}
	want := []string{"closed " + itoa(gone) + "/tcp", "opened " + itoa(fresh) + "/tcp"}
	sort.Strings(got)
	sort.Strings(want)
	equal(t, got, want)

	// The text report says the same, and a run with nothing new says so too.
	_, text, _ := cli(t, "127.0.0.1", "-p", ports, "-t", "0.5", "--diff", old)
	has(t, text, "Changes since the earlier report: 2")
	has(t, text, "closed      127.0.0.1 "+itoa(gone)+"/tcp  was unknown, now closed")
	_, text, _ = cli(t, "127.0.0.1", "-p", itoa(stays), "-t", "0.5", "--diff", old)
	has(t, text, "Changes since the earlier report: 0")
}

func TestExcludeRetriesAndBadValues(t *testing.T) {
	port := itoa(weakSSHServer(t))
	_, out, _ := cli(t, "127.0.0.1", "192.0.2.1", "--exclude", "192.0.2.1,192.0.2.5-9", "-p", port, "--quick", "--json")
	report, hosts := hostsOf(t, out)
	equal(t, report["hosts_down"], 0.0)
	equal(t, len(hosts), 1)
	for _, args := range [][]string{
		{"127.0.0.1", "--exclude", "127.0.0.1"}, {"127.0.0.1", "--exclude", "10.0.0.9-1"},
		{"127.0.0.1", "--retries", "11"}, {"127.0.0.1", "--retries", "x"}, {"127.0.0.1", "--fail-on", "severe"},
		{"127.0.0.1", "--diff", "/no/such/report.json"},
	} {
		code, _, errors := cli(t, args...)
		if code != 2 || !strings.Contains(errors, "wapper: error: ") {
			t.Errorf("%v: code %d, stderr %q", args, code, errors)
		}
	}
	o, err := parseArgs([]string{"a", "-T5"})
	equal(t, err, nil)
	equal(t, o.retries, -1)
	equal(t, [2]int{timings[3].retries, timings[5].retries}, [2]int{1, 0})
}

// Regression tests for the findings of the code review.

func TestNothingIsWrittenToPrinterPorts(t *testing.T) {
	for port := 9100; port <= 9107; port++ {
		equal(t, rawPrint(port), true)
	}
	equal(t, rawPrint(9099) || rawPrint(9108) || rawPrint(80), false)
	listener, err := net.Listen("tcp", "127.0.0.1:9100")
	if err != nil {
		t.Skip("port 9100 is in use here")
	}
	var written atomic.Int64
	accept(t, listener, func(conn net.Conn) {
		conn.SetDeadline(time.Now().Add(second))
		n, _ := conn.Read(make([]byte, 4096))
		written.Add(int64(n))
	})
	noThirdParties(t)
	code, out, _ := cli(t, "127.0.0.1", "-p", "9100", "--no-lookup", "-t", "0.3")
	equal(t, code, 0)
	has(t, out, "9100   open      jetdirect")
	time.Sleep(1500 * time.Millisecond)
	if n := written.Load(); n > 0 {
		t.Fatalf("%d bytes were written to a printer port", n)
	}
}

func TestNarrowScanDoesNotResolveWhatItDidNotLookAt(t *testing.T) {
	old := oldReport(t, `{"scanner":"wapper","hosts":[{"host":"10.0.0.1","address":"10.0.0.1",
	 "ports":[{"port":23,"state":"open","service":"telnet"}],
	 "findings":[{"severity":"high","where":"23/tcp","text":"Telnet"},{"severity":"medium","where":"500/udp","text":"IKEv1"}]}]}`)
	narrow := Report{Ports: []int{22}, Notes: []Note{},
		Results: []PortResult{{Host: "10.0.0.1", Address: "10.0.0.1", Port: 22, State: "closed"}}}
	equal(t, compareReports(old, narrow), []Change{{"resolved", "10.0.0.1", "500/udp", "IKEv1"}})
	down := Report{Ports: []int{23}, Notes: []Note{}, Skipped: map[string]bool{"10.0.0.1": true}}
	equal(t, len(compareReports(old, down)), 3) // the port closed and both findings went with the host
}

func TestRefusedIKEv1IsNotCalledAccepted(t *testing.T) {
	refuse := func(probe []byte) []byte { // an Informational exchange with NO-PROPOSAL-CHOSEN
		return ikeHeader(probe[:8], 11, 0x10, 5, 0, ikePayload(0, join(be32(1), []byte{1, 0}, be16(14))))
	}
	both := serveUDP(t, func(probe []byte) []byte {
		if probe[17] == 0x10 {
			return refuse(probe)
		}
		return ikeReply(probe[:8], 2, nil)
	})
	equal(t, detectIKE(localhost, both, second).Name, "IPsec IKEv2")
	only := serveUDP(t, func(probe []byte) []byte {
		if probe[17] == 0x10 {
			return refuse(probe)
		}
		return nil
	})
	finding := detectIKE(localhost, only, second)
	equal(t, finding.Name, "IPsec IKE")
	equal(t, len(vpnNotes(*finding)), 0)
}

func TestCatchAllServerIsNotSSTPAndAddressesNeedNoHSTS(t *testing.T) {
	result, findings := scanTLS(t, map[string]string{"": "hello"}, "catch-all")
	equal(t, len(findings), 0)
	_, notes := inspectPage(result, second)
	equal(t, len(notes), 0)
	result.Host = "gw.example"
	_, notes = inspectPage(result, second)
	equal(t, len(notes), 1)
}

func TestIvantiVersionIsCut(t *testing.T) {
	_, findings := scanTLS(t, map[string]string{"GET /dana-na/auth": "DSSIGNIN",
		"GET " + ivantiVersionPath: `<PARAM NAME="ProductVersion" VALUE="` + strings.Repeat("9", 5000) + `">`}, "x")
	equal(t, len(findings[0].Detail), len("version: ")+40)
}

func TestFewPortsAreRetried(t *testing.T) {
	port := closedPort(t)
	results := []PortResult{{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "filtered"}}
	again := retryFiltered(results, nil, ScanOptions{Timeout: second, Concurrency: 4}, 1)
	equal(t, again[0].State, "closed")
}

func TestReviewedArgumentsAndLimits(t *testing.T) {
	for _, args := range [][]string{{"h", "--quick", "--fail-on", "high"}, {"h", "-t", "1e-10"}, {"h", "-c", "65536"}} {
		if _, err := parseArgs(args); err == nil {
			t.Fatalf("%v was accepted", args)
		}
	}
	o, err := parseArgs([]string{"h", "-o=r.json", "-p=80"})
	equal(t, err, nil)
	equal(t, [2]string{o.output, o.ports}, [2]string{"r.json", "80"})

	var specs []string
	for i := 0; i < 250; i++ {
		specs = append(specs, "10."+itoa(i)+".0.0/16")
	}
	started := time.Now()
	if _, err := expandTargets(specs, "ip"); err == nil || time.Since(started) > second {
		t.Fatalf("a list of large networks was expanded: %v", err)
	}
	code, _, errors := cli(t, "10.0.0.0/23", "-p-", "-Pn", "--quick")
	equal(t, code, 2)
	has(t, errors, "scan fewer hosts or ports")

	path := filepath.Join(t.TempDir(), "r.json")
	cli(t, "127.0.0.1", "-p", itoa(closedPort(t)), "--quick", "-o", path)
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the report is readable by others: %v", info.Mode())
	}
	os.Chmod(path, 0o644) // a report that is written over an older file is closed too
	cli(t, "127.0.0.1", "-p", itoa(closedPort(t)), "--quick", "-o", path)
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the report written over an older file is readable by others: %v", info.Mode())
	}
}

func TestNoLookupSkipsReverseDNS(t *testing.T) {
	stub(t, &reverseDNS, func(string) string { t.Error("reverse DNS was asked"); return "x" })
	equal(t, lookupHosts(nil, []Target{localhost}, false, false)["127.0.0.1"], HostInfo{})
}

func TestQuickReportGivesNoNewFindings(t *testing.T) {
	// The earlier run used --quick, so it wrote no findings at all for 10.0.0.1. Every
	// finding of this run would otherwise be listed as new.
	old := oldReport(t, `{"scanner":"wapper","hosts":[{"host":"10.0.0.1","address":"10.0.0.1",
	 "ports":[{"port":23,"state":"open","service":"telnet"}]}]}`)
	current := Report{Ports: []int{23, 80},
		Results: []PortResult{{Host: "10.0.0.1", Address: "10.0.0.1", Port: 23, State: "open", Service: "telnet"},
			{Host: "10.0.0.2", Address: "10.0.0.2", Port: 80, State: "open", Service: "http"}},
		Notes: []Note{{"10.0.0.1", "23/tcp", "high", "Telnet"}, {"10.0.0.2", "80/tcp", "low", "fresh"}}}
	// 10.0.0.2 was not in the earlier report at all, so its finding is new.
	equal(t, compareReports(old, current), []Change{
		{"new finding", "10.0.0.2", "80/tcp", "low: fresh"},
		{"opened", "10.0.0.2", "80/tcp", "http"},
	})
}

func TestChangesAreSortedAsNumbers(t *testing.T) {
	old := oldReport(t, `{"scanner":"wapper","hosts":[]}`)
	var results []PortResult
	for _, place := range []struct {
		address string
		port    int
	}{{"10.0.0.10", 22}, {"10.0.0.9", 1723}, {"10.0.0.9", 22}, {"::1", 80}, {"10.0.0.9", 443}} {
		results = append(results, PortResult{Host: place.address, Address: place.address, Port: place.port, State: "open", Service: "x"})
	}
	var got []string
	for _, change := range compareReports(old, Report{Results: results}) {
		got = append(got, change.Address+" "+change.Where)
	}
	equal(t, got, []string{"10.0.0.9 22/tcp", "10.0.0.9 443/tcp", "10.0.0.9 1723/tcp", "10.0.0.10 22/tcp", "::1 80/tcp"})
	equal(t, compareAddresses("10.0.0.1", "name") < 0, true)
	equal(t, compareAddresses("b", "a") > 0, true)
}
