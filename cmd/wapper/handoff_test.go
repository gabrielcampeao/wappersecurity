package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func handoffReport() Report {
	return Report{
		Results: []PortResult{
			{Host: "gw", Address: "10.0.0.1", Port: 445, State: "open", Service: "smb"},
			{Host: "gw", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh"},
			{Host: "web", Address: "10.0.0.5", Port: 443, State: "open", Service: "https", TLS: "TLSv1.2"},
			{Host: "web", Address: "10.0.0.5", Port: 80, State: "open", Service: "http"},
			{Host: "dc", Address: "10.0.0.9", Port: 389, State: "open", Service: "ldap"},
			{Host: "dc", Address: "10.0.0.9", Port: 23, State: "closed", Service: "telnet"},
		},
		Notes: []Note{
			{"10.0.0.1", "445/tcp", "high", "SMB is vulnerable to MS17-010 (EternalBlue): the server answered with STATUS_INSUFF_SERVER_RESOURCES"},
			{"10.0.0.5", "443/tcp", "low", "TLS heartbeat extension is enabled; Heartbleed (CVE-2014-0160) if unpatched"},
			{"10.0.0.9", "389/tcp", "medium", "LDAP allows an anonymous bind"},
		},
	}
}

func TestMsfResourceScript(t *testing.T) {
	script := msfResourceScript(handoffReport())
	has(t, script, "workspace -a wapper")
	has(t, script, "db_import scan.xml")
	has(t, script, "use exploit/windows/smb/ms17_010_eternalblue")
	has(t, script, "set RHOSTS 10.0.0.1")
	has(t, script, "set RPORT 445")
	has(t, script, "use auxiliary/scanner/ssl/openssl_heartbleed")
	has(t, script, "use auxiliary/gather/ldap_query")

	// A report with no mapped finding says so instead of an empty script.
	empty := msfResourceScript(Report{Notes: []Note{{"10.0.0.1", "22/tcp", "low", "weak host key"}}})
	has(t, empty, "No finding mapped")
}

func TestTargetLists(t *testing.T) {
	files := targetLists(handoffReport())
	equal(t, strings.TrimSpace(files["targets-ssh.txt"]), "gw:22")
	equal(t, strings.TrimSpace(files["targets-smb.txt"]), "gw")
	equal(t, strings.TrimSpace(files["targets-ldap.txt"]), "dc:389")
	// Both web ports, as URLs with the right scheme.
	web := strings.Split(strings.TrimSpace(files["targets-web.txt"]), "\n")
	sort.Strings(web)
	equal(t, web, []string{"http://web:80", "https://web:443"})
	// A closed port is not listed anywhere.
	for _, content := range files {
		hasNot(t, content, "23")
	}
}

func TestHandoffWritesTheFiles(t *testing.T) {
	noThirdParties(t)
	dir := t.TempDir()
	port := serve(t, func(conn net.Conn) { conn.Write([]byte("SSH-2.0-x\r\n")); waitClose(conn) })
	code, _, errors := cli(t, "127.0.0.1", "-p", fmt.Sprint(port), "--no-lookup", "-t", "0.5", "--handoff", dir)
	equal(t, code, 0)
	has(t, errors, "handoff files written to "+dir)

	rc, err := os.ReadFile(filepath.Join(dir, "metasploit.rc"))
	equal(t, err, nil)
	has(t, string(rc), "workspace -a wapper")
	ssh, err := os.ReadFile(filepath.Join(dir, "targets-ssh.txt"))
	equal(t, err, nil)
	has(t, string(ssh), fmt.Sprintf("127.0.0.1:%d", port))
}

func TestHandoffNeedsAnExistingDirectory(t *testing.T) {
	code, _, errors := cli(t, "127.0.0.1", "-p", "1", "--handoff", filepath.Join(t.TempDir(), "missing"))
	equal(t, code, 2)
	has(t, errors, "--handoff needs an existing directory")
}
