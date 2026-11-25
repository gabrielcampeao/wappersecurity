package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// CVE

var sshSummary = &cveSummary{57, 1, []scoredCVE{{"CVE-2018-15473", 5.3}, {"CVE-2023-38408", 9.8}}}

func TestProductsInBanners(t *testing.T) {
	equal(t, productsIn("HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu) OpenSSL/1.0.1f PHP/5.5.9"), []namedProduct{
		{"Apache httpd", "apache:http_server", "2.4.7"}, {"OpenSSL", "openssl:openssl", "1.0.1f"}, {"PHP", "php:php", "5.5.9"}})
	equal(t, productsIn("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu"), []namedProduct{{"OpenSSH", "openbsd:openssh", "6.6.1"}})
	equal(t, productsIn("5.5.5-10.6.28-MariaDB-ubu2204"), []namedProduct{{"MariaDB", "mariadb:mariadb", "10.6.28"}})
	equal(t, productsIn("220 mail ESMTP Exim 4.90_1"), []namedProduct{{"Exim", "exim:exim", "4.90"}})
	equal(t, productsIn(`HTTP/1.1 200 OK | nginx title: "x", powered by: PHP/8.1.2`), []namedProduct{{"PHP", "php:php", "8.1.2"}})
	for _, text := range []string{"", "HTTP/1.1 200 OK | nginx", "SSH-2.0-Test", "Apache"} {
		equal(t, len(productsIn(text)), 0)
	}
}

func parse(t *testing.T, text string) map[string]any {
	var document map[string]any
	if err := json.Unmarshal([]byte(text), &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func TestSummarizeAcceptsOnlySaneAnswers(t *testing.T) {
	ranked := parse(t, `{"cves": [{"cve_id": "CVE-2018-15473", "cvss": 5.3}, {"cve_id": "CVE-2023-38408", "cvss": "9.8"},
		{"cve_id": "\u001b[2J", "cvss": 1}, "junk"]}`)
	equal(t, summarize(parse(t, `{"total": 57}`), parse(t, `{"total": 1}`), ranked), sshSummary)
	equal(t, summarize(parse(t, `{"total": 3}`), nil, parse(t, `{"cves": []}`)), &cveSummary{total: 3})
	equal(t, summarize(parse(t, `{"total": 3}`), parse(t, `{"total": "x"}`), parse(t, `{"cves": [{"cve_id": "CVE-2020-12345"}]}`)),
		&cveSummary{3, 0, []scoredCVE{{"CVE-2020-12345", 0}}})
	for _, answers := range [][2]string{{`{}`, `{"cves": []}`}, {`{"total": "9"}`, `{"cves": []}`},
		{`{"total": 0}`, `{"cves": []}`}, {`{"total": 2.5}`, `{"cves": []}`}, {`{"total": 2}`, `{}`}} {
		if summarize(parse(t, answers[0]), nil, parse(t, answers[1])) != nil {
			t.Errorf("accepted %v", answers)
		}
	}
}

func TestDescribeCVE(t *testing.T) {
	severity, text := describeCVE("OpenSSH", "6.6.1", sshSummary)
	equal(t, severity, "high")
	equal(t, text, "OpenSSH 6.6.1 has 57 known CVEs, 1 exploited in the wild. Most likely to be exploited: "+
		"CVE-2018-15473 (CVSS 5.3), CVE-2023-38408 (CVSS 9.8); "+backportCaveat)
	severity, text = describeCVE("X", "1", &cveSummary{1, 0, []scoredCVE{{"CVE-2020-12345", 0}}})
	equal(t, severity, "low")
	has(t, text, "X 1 has 1 known CVE. Most likely to be exploited: CVE-2020-12345;")
	severity, _ = describeCVE("X", "1", &cveSummary{4, 0, []scoredCVE{{"CVE-2020-12345", 7.5}}})
	equal(t, severity, "medium")
	_, text = describeCVE("X", "1", &cveSummary{total: 4})
	has(t, text, "X 1 has 4 known CVEs;")
}

func TestLookupFallsBackToTheShorterVersion(t *testing.T) {
	var asked []string
	stub(t, &cveQuery, func(cpe, version string, options ...string) (map[string]any, bool, bool) {
		asked = append(asked, version)
		if version == "6.6.1" {
			return nil, false, true
		}
		switch strings.Join(options, " ") {
		case "count true is_kev true":
			return parse(t, `{"total": 1}`), true, true
		case "count true":
			return parse(t, `{"total": 57}`), true, true
		}
		return parse(t, `{"cves": [{"cve_id": "CVE-2018-15473", "cvss": 5.3}, {"cve_id": "CVE-2023-38408", "cvss": 9.8}]}`), true, true
	})
	equal(t, lookupCVE("openbsd:openssh", "6.6.1"), sshSummary)
	equal(t, asked, []string{"6.6.1", "6.6", "6.6", "6.6"})

	calls := 0
	stub(t, &cveQuery, func(string, string, ...string) (map[string]any, bool, bool) { calls++; return nil, false, true })
	if lookupCVE("f5:nginx", "1.18") != nil || calls != 1 { // two components are not shortened
		t.Fatalf("calls: %d", calls)
	}
	calls = 0
	stub(t, &cveQuery, func(string, string, ...string) (map[string]any, bool, bool) { calls++; return nil, false, false })
	if lookupCVE("f5:nginx", "1.18.0") != nil || calls != 1 { // the database could not be reached
		t.Fatalf("calls: %d", calls)
	}
}

func TestQueryTellsNothingKnownFromNotReachable(t *testing.T) {
	type answer struct{ known, reached bool }
	ask := func(status int, body string) answer {
		stub(t, &cveAPI, jsonServer(t, status, body)+"/cves?")
		_, known, reached := cveQuery("openbsd:openssh", "6.6", "count", "true")
		return answer{known, reached}
	}
	equal(t, ask(404, `{"detail": "No information available"}`), answer{false, true})
	equal(t, ask(503, "busy"), answer{false, false})
	equal(t, ask(200, "<html>"), answer{false, false})
	equal(t, ask(200, "[1]"), answer{false, false})
	equal(t, ask(200, `{"total": 2}`), answer{true, true})
	stub(t, &cveAPI, "http://127.0.0.1:1/cves?")
	_, known, reached := cveQuery("openbsd:openssh", "6.6")
	equal(t, answer{known, reached}, answer{false, false})
}

func TestFindCVEsAsksOncePerVersionAndMarksWhatWasAnswered(t *testing.T) {
	old := "SSH-2.0-OpenSSH_6.6.1p1"
	results := []PortResult{
		{Host: "a", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh", Banner: old},
		{Host: "b", Address: "10.0.0.2", Port: 22, State: "open", Service: "ssh", Banner: old},
		{Host: "b", Address: "10.0.0.2", Port: 21, State: "open", Service: "ftp", Banner: "220 (vsFTPd 2.3.4)"},
		{Host: "b", Address: "10.0.0.2", Port: 2222, State: "closed", Service: "ssh", Banner: old},
		{Host: "b", Address: "10.0.0.2", Port: 80, State: "open", Service: "http", Banner: "HTTP/1.1 200 OK | nginx"},
	}
	queries := make(chan string, 64)
	stub(t, &cveQuery, func(cpe, version string, options ...string) (map[string]any, bool, bool) {
		if len(options) == 2 && options[0] == "count" {
			queries <- cpe
		}
		if cpe != "openbsd:openssh" {
			return nil, false, true
		}
		if len(options) == 2 && options[0] == "sort_by_epss" || len(options) == 4 && options[0] == "sort_by_epss" {
			return parse(t, `{"cves": [{"cve_id": "CVE-2018-15473", "cvss": 5.3}]}`), true, true
		}
		return parse(t, `{"total": 57}`), true, true
	})
	notes, covered, _ := findCVEs(nil, results, true)
	equal(t, covered, map[portKey]bool{{"10.0.0.1", 22}: true, {"10.0.0.2", 22}: true})
	equal(t, len(notes), 2)
	close(queries)
	counts := map[string]int{}
	for cpe := range queries {
		counts[cpe]++
	}
	// OpenSSH is asked once although two hosts run it. vsFTPd 2.3.4 is asked twice,
	// once in full and once as 2.3.
	equal(t, counts, map[string]int{"openbsd:openssh": 1, "vsftpd_project:vsftpd": 2})

	texts := ""
	for _, note := range collectNotes(results, nil, notes, covered) {
		texts += note.Text + "\n"
	}
	// The database answered for OpenSSH, so the built in entry is left out there, and it
	// had nothing for vsFTPd, so the built in entry stays.
	equal(t, strings.Count(texts, "CVE-2018-15473, user name enumeration"), 0)
	equal(t, strings.Count(texts, "CVE-2011-2523"), 1)
	equal(t, strings.Count(texts, "OpenSSH 6.6.1 has 57 known CVEs"), 2)
}

func TestFindCVEsLimitsTheNumberOfQueries(t *testing.T) {
	var results []PortResult
	for port := 1; port <= maxCVEQueries+5; port++ {
		results = append(results, PortResult{Address: "10.0.0.1", Port: port, State: "open",
			Banner: "HTTP/1.1 200 OK | nginx/1." + strings.Repeat("1", port%7+1)})
	}
	for port := 100; port < 100+maxCVEQueries+5; port++ {
		results = append(results, PortResult{Address: "10.0.0.1", Port: port, State: "open",
			Banner: "HTTP/1.1 200 OK | lighttpd/1." + string(rune('0'+port%10)) + string(rune('0'+port/10%10))})
	}
	asked := make(chan struct{}, 1024)
	stub(t, &cveQuery, func(string, string, ...string) (map[string]any, bool, bool) {
		asked <- struct{}{}
		return nil, false, true
	})
	notes, covered, _ := findCVEs(nil, results, true)
	equal(t, len(notes)+len(covered), 0)
	if len(asked) > maxCVEQueries {
		t.Fatalf("%d queries", len(asked))
	}
}

// Findings

func TestKnownVersionFlaws(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13": "CVE-2018-15473",
		"SSH-2.0-OpenSSH_7.7":                        "CVE-2018-15473",
		"SSH-2.0-OpenSSH_7.8":                        "",
		"SSH-2.0-OpenSSH_8.4":                        "",
		"SSH-2.0-OpenSSH_8.5":                        "CVE-2024-6387",
		"SSH-2.0-OpenSSH_9.7p1 Debian":               "CVE-2024-6387",
		"SSH-2.0-OpenSSH_9.8":                        "",
		"SSH-2.0-OpenSSH_10.0":                       "",
		"HTTP/1.1 200 OK | Apache/2.4.49 (Unix)":     "CVE-2021-41773",
		"HTTP/1.1 200 OK | Apache/2.4.50":            "CVE-2021-41773",
		"HTTP/1.1 200 OK | Apache/2.4.51":            "",
		"HTTP/1.1 200 OK | Apache/2.4.7 (Ubuntu)":    "",
		"220 (vsFTPd 2.3.4)":                         "CVE-2011-2523",
		"220 (vsFTPd 3.0.5)":                         "",
		"220 ProFTPD 1.3.5 Server (Debian)":          "CVE-2015-3306",
		"220 ProFTPD 1.3.5e Server":                  "",
		"220 mail ESMTP Exim 4.90_1 Ubuntu":          "CVE-2019-10149",
		"220 mail ESMTP Exim 4.92":                   "",
		"HTTP/1.1 200 OK | nginx":                    "",
		"":                                           "",
	}
	for banner, cve := range cases {
		found := knownVersionFlaws(banner)
		if cve == "" && len(found) != 0 || cve != "" && (len(found) != 1 || !strings.Contains(found[0], cve) || !strings.Contains(found[0], "confirm it")) {
			t.Errorf("%q: %v", banner, found)
		}
	}
	equal(t, knownVersionFlaws("HTTP/1.1 200 OK | Apache/2.4.49")[0][:57], "Apache 2.4.49 is in the range affected by CVE-2021-41773 ")
}

func severityAndText(notes []Note) [][2]string {
	var list [][2]string
	for _, note := range notes {
		list = append(list, [2]string{note.Severity, note.Text})
	}
	return list
}

func TestPortNotes(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	telnet := portNotes(openPort(23, "telnet"), now, true)
	equal(t, telnet[0].Severity+" "+telnet[0].Where, "high 23/tcp")

	fine := openPort(443, "https")
	fine.TLS, fine.Cert = "TLSv1.3", &Certificate{Subject: "a", Issuer: "ca", Expires: "2027-01-01"}
	equal(t, len(portNotes(fine, now, true)), 0)

	expired := openPort(443, "https")
	expired.TLS, expired.Cert = "TLSv1", &Certificate{Subject: "a", Issuer: "ca", Expires: "2025-12-01"}
	equal(t, severityAndText(portNotes(expired, now, true)), [][2]string{
		{"medium", "the best TLS version offered is the obsolete TLSv1"},
		{"medium", "TLS certificate expired on 2025-12-01"}})
	expired.TLS = "SSLv3"
	equal(t, portNotes(expired, now, true)[0].Severity, "high")

	soon := openPort(443, "https")
	soon.Cert = &Certificate{Subject: "a", Issuer: "a", Expires: "2026-01-10", SelfSigned: true}
	equal(t, severityAndText(portNotes(soon, now, true)), [][2]string{
		{"low", "TLS certificate expires on 2026-01-10"}, {"low", "TLS certificate is self-signed"}})

	closed := openPort(23, "telnet")
	closed.State = "closed"
	equal(t, len(portNotes(closed, now, true)), 0)

	old := openPort(22, "ssh")
	old.Banner = "SSH-2.0-OpenSSH_6.6"
	equal(t, len(portNotes(old, now, true)), 1)
	equal(t, len(portNotes(old, now, false)), 0)
}

func TestCollectOrdersBySeverityThenPort(t *testing.T) {
	results := []PortResult{openPort(6379, "redis"), openPort(23, "telnet")}
	findings := []VpnFinding{
		{"gw", "10.0.0.1", 500, "udp", "IPsec IKEv1 and IKEv2", ""},
		{"gw", "10.0.0.1", 1723, "tcp", "PPTP", ""},
		{"gw", "10.0.0.1", 1194, "udp", "OpenVPN", ""},
	}
	extra := []Note{{"10.0.0.1", "22/tcp", "low", "x"}}
	var order [][2]string
	for _, note := range collectNotes(results, findings, extra, nil) {
		order = append(order, [2]string{note.Severity, note.Where})
	}
	equal(t, order, [][2]string{{"high", "23/tcp"}, {"high", "1723/tcp"}, {"medium", "500/udp"},
		{"medium", "6379/tcp"}, {"low", "22/tcp"}})
	if collectNotes(nil, nil, nil, nil) == nil {
		t.Fatal("no findings must still be an empty list, so the report says that detection ran")
	}
}

// Report

func TestTextReport(t *testing.T) {
	closed := openPort(1, "unknown")
	closed.State = "closed"
	report := Report{Results: []PortResult{closed}, Elapsed: 0.1}
	hasNot(t, renderText(report, false), "Host:")
	report.ShowAll = true
	equal(t, strings.Split(renderText(report, false), "\n")[4], "1      closed    unknown")

	finding := VpnFinding{"gw", "10.0.0.1", 500, "udp", "IPsec IKEv2", "vendor: x"}
	report = Report{Results: []PortResult{closed}, Elapsed: 1, Findings: []VpnFinding{finding}}
	plain := renderText(report, false)
	has(t, plain, "Host: gw (10.0.0.1)")
	has(t, plain, "  500/udp    IPsec IKEv2  vendor: x")
	has(t, plain, "1 VPN service detected.")
	hasNot(t, plain, "\033[")
	has(t, renderText(report, true), "\033[32mVPN services\033[0m")
	hasNot(t, renderText(Report{Results: []PortResult{closed}}, false), "VPN")
	has(t, renderText(Report{Results: []PortResult{closed}, Findings: []VpnFinding{}}, false), "0 VPN services detected.")
}

func TestReportShowsFindingsHostInformationAndPages(t *testing.T) {
	telnet := openPort(23, "telnet")
	web := openPort(443, "https")
	web.TLS, web.Banner, web.HTTP = "TLSv1.3", "HTTP/1.1 200 OK", `title: "Lab"`
	web.Cert = &Certificate{Subject: "gw.example", Issuer: "", Expires: "2030-01-01",
		Names: []string{"gw.example", "a", "b", "c", "d", "e", "f"}}
	results := []PortResult{telnet, web}
	notes := collectNotes(results, nil, nil, nil)
	info := map[string]HostInfo{"10.0.0.1": {RDNS: "gw.linode.com", Network: "LINODE", Provider: "Akamai Linode (cloud/VPS)"}}
	report := Report{Results: results, Elapsed: 1, Findings: []VpnFinding{}, Notes: notes, Info: info, Down: 3}
	text := renderText(report, false)
	has(t, text, "  rDNS: gw.linode.com\n  Network: LINODE\n  Hosting: Akamai Linode (cloud/VPS)")
	has(t, text, "443    open      https    TLSv1.3 | HTTP/1.1 200 OK\n       title: \"Lab\"\n       cert: gw.example, issuer: (no name), expires: 2030-01-01, names: a, b, c, d (+2 more)")
	has(t, text, "Findings\n  high    23/tcp     Telnet sends")
	has(t, text, "0 VPN services detected. 1 finding.\n3 hosts did not answer and were not scanned. Use -Pn to scan them anyway.")
	has(t, renderText(report, true), "\033[31mhigh    \033[0m")
	report.Down = 1
	has(t, renderText(report, false), "1 host did not answer")

	var parsed map[string]any
	json.Unmarshal([]byte(renderJSON(report)), &parsed)
	host := parsed["hosts"].([]any)[0].(map[string]any)
	equal(t, parsed["hosts_down"], 1.0)
	equal(t, host["provider"], "Akamai Linode (cloud/VPS)")
	equal(t, host["findings"].([]any)[0].(map[string]any)["severity"], "high")
	equal(t, host["vpn"], []any{})
	port := host["ports"].([]any)[1].(map[string]any)
	equal(t, port["http"], `title: "Lab"`)
	equal(t, port["cert"].(map[string]any)["self_signed"], false)

	json.Unmarshal([]byte(renderJSON(Report{Results: results})), &parsed)
	host = parsed["hosts"].([]any)[0].(map[string]any)
	for _, key := range []string{"vpn", "findings", "rdns", "network", "provider"} {
		if _, present := host[key]; present {
			t.Errorf("%s is present although detection did not run", key)
		}
	}
	equal(t, parsed["summary"], map[string]any{"open": 2.0, "closed": 0.0, "filtered": 0.0})
	has(t, renderJSON(Report{Results: []PortResult{{Host: "h", Address: "a", Port: 1, State: "open", Banner: "<&>"}}}), `"banner": "<&>"`)
}

// Command line

func cli(t *testing.T, args ...string) (code int, out, errors string) {
	var stdout, stderr bytes.Buffer
	code = run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func hostsOf(t *testing.T, out string) (map[string]any, []any) {
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v in:\n%s", err, out)
	}
	return report, report["hosts"].([]any)
}

func weakSSHServer(t *testing.T) int {
	return sshServer(t, []byte("SSH-2.0-Test\r\n"), kexinit(withSSH("cipher", "3des-cbc")))
}

func noThirdParties(t *testing.T) {
	stub(t, &cveQuery, func(string, string, ...string) (map[string]any, bool, bool) {
		t.Error("the CVE database was asked")
		return nil, false, false
	})
	stub(t, &rdapNetwork, func(string) string { t.Error("the address registry was asked"); return "" })
}

func TestNoArgumentsPrintsLogoAndCommands(t *testing.T) {
	code, out, _ := cli(t)
	equal(t, code, 0)
	has(t, out, `|__/|__/\__,_/ .___/ .___/\___/_/`)
	has(t, out, "wapper 10.0.0.5 -p- -T4")
	hasNot(t, out, "\033[") // no color codes when the output is not a terminal
	code, out, _ = cli(t, "--version")
	equal(t, out, "wapper "+version+"\n")
	equal(t, code, 0)
	code, out, _ = cli(t, "-h")
	has(t, out, "-Pn")
	equal(t, code, 0)
}

func TestParseArgsForms(t *testing.T) {
	o, err := parseArgs([]string{"-p-", "-T4", "a", "--timeout=2.5", "-c", "7", "-oout.txt", "-iL", "f", "--", "-b"})
	equal(t, err, nil)
	equal(t, o.ports+" "+o.output+" "+o.targetFile, "- out.txt f")
	equal(t, o.targets, []string{"a", "-b"})
	equal(t, [2]int{o.timing, o.concurrency}, [2]int{4, 7})
	equal(t, o.timeout, 2.5)
	o, _ = parseArgs([]string{"-F", "-Pn", "-6", "x"})
	equal(t, [2]bool{o.noDiscovery, o.top == fastPorts}, [2]bool{true, true})
	equal(t, o.network, "ip6")
	for _, args := range [][]string{{"-p"}, {"--bogus"}, {"-x", "a"}, {"-t", "NaN", "a"}, {"-t", "-1", "a"}, {"-c", "0", "a"}, {"--top", "x", "a"}} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

func TestUsageErrorsExitWith2(t *testing.T) {
	for _, args := range [][]string{
		{"127.0.0.1", "-p", "99999"}, {"127.0.0.1", "--top", "0"}, {"127.0.0.1", "-t", "0"},
		{"127.0.0.1", "-c", "nope"}, {"127.0.0.1", "-p", "80", "--top", "5"}, {"10.0.0.0/8"},
		{"-iL", "/no/such/file"}, {"--quick"}, {"127.0.0.1", "-T", "9"}, {"127.0.0.1", "-F", "-p", "80"},
		{"localhost", "-4", "-6"}, {"127.0.0.1", "--vpn", "--quick"},
	} {
		code, out, errors := cli(t, args...)
		if code != 2 || out != "" || !strings.Contains(errors, "wapper: error: ") {
			t.Errorf("%v: code %d, stderr %q", args, code, errors)
		}
	}
}

func TestJSONReportAndOutputFile(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	defer listener.Close()
	open, closed := portOf(listener), closedPort(t)
	ports := strings.Join([]string{itoa(open), itoa(closed)}, ",")
	code, out, _ := cli(t, "127.0.0.1", "-p", ports, "--quick", "--json", "--all")
	report, hosts := hostsOf(t, out)
	equal(t, code, 0)
	equal(t, report["summary"], map[string]any{"open": 1.0, "closed": 1.0, "filtered": 0.0})
	states := map[float64]any{}
	for _, port := range hosts[0].(map[string]any)["ports"].([]any) {
		states[port.(map[string]any)["port"].(float64)] = port.(map[string]any)["state"]
	}
	equal(t, states, map[float64]any{float64(open): "open", float64(closed): "closed"})
	for _, key := range []string{"vpn", "findings", "rdns"} {
		if _, present := hosts[0].(map[string]any)[key]; present {
			t.Errorf("--quick ran detection: %s", key)
		}
	}

	folder := t.TempDir()
	path := filepath.Join(folder, "report.txt")
	code, out, errors := cli(t, "127.0.0.1", "-p", itoa(open), "--quick", "-o", path)
	equal(t, [2]any{code, out}, [2]any{0, ""})
	has(t, errors, "report written to")
	written, _ := os.ReadFile(path)
	has(t, string(written), itoa(open)+"  ")
	code, _, errors = cli(t, "127.0.0.1", "-p", itoa(open), "--quick", "-o", folder)
	equal(t, code, 1)
	has(t, errors, "wapper: cannot write")
}

func itoa(number int) string { return strconv.Itoa(number) }

func TestDetectionRunsWithoutBeingAsked(t *testing.T) {
	noThirdParties(t) // nothing in this scan names a product, and the address is private
	port := weakSSHServer(t)
	code, out, _ := cli(t, "127.0.0.1", "-p", itoa(port), "--json", "-t", "0.5")
	_, hosts := hostsOf(t, out)
	host := hosts[0].(map[string]any)
	equal(t, code, 0)
	equal(t, host["ports"].([]any)[0].(map[string]any)["service"], "ssh") // SSH on an unusual port
	equal(t, host["vpn"], []any{})
	equal(t, host["findings"], []any{map[string]any{"severity": "high", "where": itoa(port) + "/tcp", "text": "SSH offers weak cipher: 3des-cbc"}})
	equal(t, host["network"], "") // a private address is never looked up
}

func TestNoLookupSendsNothingToThirdParties(t *testing.T) {
	noThirdParties(t)
	port := serve(t, func(conn net.Conn) { conn.Write([]byte("SSH-2.0-OpenSSH_6.6.1p1\r\n")); waitClose(conn) })
	code, out, _ := cli(t, "127.0.0.1", "-p", itoa(port), "--no-lookup", "-t", "0.5")
	equal(t, code, 0)
	has(t, out, "OpenSSH 6.6 is in the range affected by CVE-2018-15473") // the built in list still works
}

func TestTheDatabaseAnswerReplacesTheBuiltInList(t *testing.T) {
	stub(t, &cveQuery, func(cpe, version string, options ...string) (map[string]any, bool, bool) {
		if options[0] == "sort_by_epss" {
			return parse(t, `{"cves": [{"cve_id": "CVE-2018-15473", "cvss": 5.3}]}`), true, true
		}
		return parse(t, `{"total": 57}`), true, true
	})
	port := serve(t, func(conn net.Conn) { conn.Write([]byte("SSH-2.0-OpenSSH_6.6\r\n")); waitClose(conn) })
	_, out, _ := cli(t, "127.0.0.1", "-p", itoa(port), "-t", "0.5")
	has(t, out, "high    "+itoa(port)+"/tcp")
	has(t, out, "OpenSSH 6.6 has 57 known CVEs, 57 exploited in the wild. Most likely to be exploited: CVE-2018-15473 (CVSS 5.3)")
	hasNot(t, out, "is in the range affected by")
}

func TestTargetFileTimingFastAndAllPorts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(path, []byte("127.0.0.1\n"), 0o600)
	code, out, _ := cli(t, "-iL", path, "-F", "-T5", "--quick", "--json", "--all")
	_, hosts := hostsOf(t, out)
	equal(t, code, 0)
	equal(t, len(hosts[0].(map[string]any)["ports"].([]any)), 20)
	_, out, _ = cli(t, "-iL", path, "-p-", "-T5", "--quick", "--json", "-4")
	report, _ := hostsOf(t, out)
	summary := report["summary"].(map[string]any)
	equal(t, summary["open"].(float64)+summary["closed"].(float64)+summary["filtered"].(float64), 65535.0)
}

func TestVPNFlagAddsItsPorts(t *testing.T) {
	noThirdParties(t)
	stub(t, &reverseDNS, func(string) string { return "" })
	_, out, _ := cli(t, "127.0.0.1", "-p", "1", "--vpn", "--json", "--all", "-t", "0.3", "--no-lookup")
	_, hosts := hostsOf(t, out)
	scanned := map[float64]bool{}
	for _, port := range hosts[0].(map[string]any)["ports"].([]any) {
		scanned[port.(map[string]any)["port"].(float64)] = true
	}
	want := map[float64]bool{1: true}
	for _, port := range vpnTCPPorts {
		want[float64(port)] = true
	}
	equal(t, scanned, want)
}

func TestHostsThatDoNotAnswerAreSkippedUnlessAsked(t *testing.T) {
	port := weakSSHServer(t)
	args := []string{"192.0.2.1", "127.0.0.1", "-p", itoa(port), "--quick", "--json", "--all", "-t", "0.3"}
	_, out, _ := cli(t, args...)
	report, hosts := hostsOf(t, out)
	equal(t, report["hosts_down"], 1.0)
	equal(t, len(hosts), 1)
	equal(t, hosts[0].(map[string]any)["address"], "127.0.0.1")

	_, out, _ = cli(t, append(args, "-Pn")...)
	report, hosts = hostsOf(t, out)
	equal(t, report["hosts_down"], 0.0)
	equal(t, len(hosts), 2)

	code, out, _ := cli(t, "192.0.2.1", "192.0.2.2", "-F", "-t", "0.3")
	equal(t, code, 0)
	has(t, out, "Scanned 0 hosts and 0 ports")
	has(t, out, "2 hosts did not answer")
}
