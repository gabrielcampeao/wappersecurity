package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttackTechnique(t *testing.T) {
	for text, id := range map[string]string{
		"OpenSSH 6.6.1 has 57 known CVEs, 1 exploited in the wild":                      "T1190",
		"Redis answers without a password":                                              "T1190",
		"SMB signing is not required, so a man in the middle can relay authentication":  "T1557",
		"the Git repository is served at /.git/":                                        "T1552",
		"Telnet sends logins and data in clear text":                                    "T1040",
		"RDP allows standard security, so Network Level Authentication is not required": "T1133",
		"SMBv1 is enabled":                    "T1210",
		"FTP lets anyone log in as anonymous": "T1078",
		"something with no mapping":           "",
	} {
		equal(t, text[:10]+" "+attackTechnique(text).id, text[:10]+" "+id)
	}
}

func priorityReport() Report {
	return Report{
		Results: []PortResult{
			{Host: "web", Address: "10.0.0.5", Port: 80, State: "open", Service: "http", Banner: "HTTP/1.1 200 OK | Apache/2.4.49"},
			{Host: "gw", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh", Banner: "SSH-2.0-OpenSSH_6.6"},
			{Host: "db", Address: "10.0.0.9", Port: 6379, State: "open", Service: "redis"},
		},
		Notes: []Note{
			{"10.0.0.1", "22/tcp", "low", "SSH offers weak host keys: ssh-rsa"},
			{"10.0.0.9", "6379/tcp", "high", "Redis answers without a password; its data can be read and changed"},
			{"10.0.0.5", "80/tcp", "medium", "Apache 2.4.49 is in the range affected by path traversal"},
		},
	}
}

func TestPrioritizeRanksByFoothold(t *testing.T) {
	hosts := prioritize(priorityReport())
	equal(t, len(hosts), 3)
	// The no-password Redis (high + bonus) ranks first, then the RCE, then the weak key.
	equal(t, hosts[0].Address, "10.0.0.9")
	equal(t, hosts[0].Name, "db")
	equal(t, hosts[1].Address, "10.0.0.5")
	equal(t, hosts[2].Address, "10.0.0.1")
	equal(t, hosts[0].Reasons[0].Attack.id, "T1190")
	if hosts[0].Score <= hosts[2].Score {
		t.Fatalf("scores not ordered: %d then %d", hosts[0].Score, hosts[2].Score)
	}
}

func TestPriorityTextOnlyForSeveralHosts(t *testing.T) {
	lines := priorityTextLines(priorityReport(), false)
	text := strings.Join(lines, "\n")
	has(t, text, "Priority targets")
	has(t, text, "1. db (10.0.0.9)")
	has(t, text, "[T1190 Exploit Public-Facing Application]")

	// One host with findings: the section is left out, since it only repeats them.
	one := Report{Results: []PortResult{{Host: "gw", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh"}},
		Notes: []Note{{"10.0.0.1", "22/tcp", "high", "Redis answers without a password"}}}
	equal(t, len(priorityTextLines(one, false)), 0)
}

func TestRenderNmapXMLParsesBack(t *testing.T) {
	report := Report{
		Elapsed: 3.5,
		Results: []PortResult{
			{Host: "gw", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"},
			{Host: "gw", Address: "10.0.0.1", Port: 23, State: "closed", Service: "telnet"},
			{Host: "6", Address: "2001:db8::1", Port: 443, State: "open", Service: "https"},
		},
		ShowAll: true,
	}
	out := renderNmapXML(report)
	has(t, out, `<?xml version="1.0" encoding="UTF-8"?>`)
	has(t, out, "<!DOCTYPE nmaprun>")

	var run xmlRun
	equal(t, xml.Unmarshal([]byte(out), &run), nil)
	equal(t, run.Scanner, "nmap")
	equal(t, len(run.Hosts), 2)
	equal(t, run.Hosts[0].Address, xmlAddress{"10.0.0.1", "ipv4"})
	equal(t, run.Hosts[0].Hostnames[0].Name, "gw")
	equal(t, run.Hosts[0].Ports[0].PortID, 22)
	equal(t, run.Hosts[0].Ports[0].State.State, "open")
	equal(t, run.Hosts[0].Ports[0].Service.Name, "ssh")
	equal(t, run.Hosts[0].Ports[0].Service.Product, "OpenSSH")
	equal(t, run.Hosts[0].Ports[0].Service.Version, "9.6")
	equal(t, run.Hosts[0].Ports[1].Service == nil, true) // a closed port has no service
	equal(t, run.Hosts[1].Address, xmlAddress{"2001:db8::1", "ipv6"})
}

func TestXMLOutputGoesToTheFile(t *testing.T) {
	noThirdParties(t)
	path := filepath.Join(t.TempDir(), "scan.xml")
	code, _, _ := cli(t, "127.0.0.1", "-p", fmt.Sprint(closedPort(t)), "--no-lookup", "--all", "-t", "0.3", "-Pn", "-o", path)
	equal(t, code, 0)
	data, err := os.ReadFile(path)
	equal(t, err, nil)
	has(t, string(data), "<nmaprun")
	var run xmlRun
	equal(t, xml.Unmarshal(data, &run), nil)
}
