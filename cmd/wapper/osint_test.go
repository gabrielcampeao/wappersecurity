package main

import (
	"encoding/json"
	"testing"
)

func parseJSON(t *testing.T, text string) map[string]any {
	var document map[string]any
	if err := json.Unmarshal([]byte(text), &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func TestParseDomainRDAP(t *testing.T) {
	document := parseJSON(t, `{
		"events": [{"eventAction": "registration", "eventDate": "2001-08-13T04:00:00Z"}],
		"entities": [
			{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "MarkMonitor Inc."]]]},
			{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]}
		]}`)
	registrar, registrant, created := parseDomainRDAP(document)
	equal(t, registrar, "MarkMonitor Inc.")
	equal(t, registrant, "Google LLC")
	equal(t, created, "2001-08-13T04:00:00Z")

	// Missing pieces give empty strings, no panic.
	r, g, c := parseDomainRDAP(map[string]any{})
	equal(t, r+g+c, "")
}

func TestDescribeHostOSINT(t *testing.T) {
	stub(t, &domainRDAP, func(name string) (string, string, string) {
		equal(t, name, "example.com")
		return "Example Registrar", "Example Owner", "1995-08-14"
	})
	stub(t, &reverseDNS, func(string) string { return "" })
	stub(t, &rdapNetwork, func(string) string { return "" })

	// A name target with --osint gets the registration.
	info := describeHost(Target{"example.com", "93.184.216.34"}, true, true, true)
	equal(t, info.Registrar, "Example Registrar")
	equal(t, info.Registrant, "Example Owner")
	equal(t, info.Registered, "1995-08-14")

	// Without --osint, no registration lookup.
	equal(t, describeHost(Target{"example.com", "93.184.216.34"}, true, true, false).Registrar, "")
	// A bare address has no domain to look up.
	equal(t, describeHost(Target{"93.184.216.34", "93.184.216.34"}, true, true, true).Registrar, "")
}

func TestUniqueDomains(t *testing.T) {
	report := Report{Results: []PortResult{
		{Host: "example.com", Address: "10.0.0.1", Port: 80, State: "open"},
		{Host: "example.com", Address: "10.0.0.1", Port: 443, State: "open"},
		{Host: "10.0.0.2", Address: "10.0.0.2", Port: 22, State: "open"}, // an address, not a domain
		{Host: "corp.test", Address: "10.0.0.3", Port: 25, State: "open"},
	}}
	equal(t, uniqueDomains(report), []string{"example.com", "corp.test"})
}

func TestOSINTHandoffFile(t *testing.T) {
	report := Report{Results: []PortResult{{Host: "example.com", Address: "10.0.0.1", Port: 80, State: "open"}}}
	// osint on: the file is written and names the tools.
	files := handoffFiles(report, true)
	osint := files["osint.txt"]
	has(t, osint, "theHarvester -d example.com")
	has(t, osint, "amass enum -passive -d example.com")
	has(t, osint, "ghunt email <email>")
	has(t, osint, "sherlock <username>")

	// osint off: no file.
	_, present := handoffFiles(report, false)["osint.txt"]
	equal(t, present, false)
}

func TestOSINTRegistrationInReports(t *testing.T) {
	report := Report{
		Results: []PortResult{{Host: "example.com", Address: "10.0.0.1", Port: 80, State: "open", Service: "http"}},
		Info:    map[string]HostInfo{"10.0.0.1": {RDNS: "example.com", Registrar: "GoDaddy", Registrant: "Acme Inc", Registered: "2010-01-01"}},
	}
	text := renderText(report, false)
	has(t, text, "Registrar: GoDaddy")
	has(t, text, "Registrant: Acme Inc")
	has(t, text, "Registered: 2010-01-01")

	host := parseJSON(t, renderJSON(report))["hosts"].([]any)[0].(map[string]any)
	equal(t, host["registrar"], "GoDaddy")
	equal(t, host["registrant"], "Acme Inc")

	has(t, renderHTML(report), "Registrar")
}
