package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScopeMatching(t *testing.T) {
	allow, err := loadScope([]string{"10.0.0.0/24", "192.168.1.5", "172.16.0.10-172.16.0.20", "2001:db8::/32"}, "ip")
	equal(t, err, nil)
	for address, want := range map[string]bool{
		"10.0.0.1":    true,
		"10.0.0.255":  true,
		"10.0.1.1":    false,
		"192.168.1.5": true,
		"192.168.1.6": false,
		"172.16.0.10": true,
		"172.16.0.15": true,
		"172.16.0.20": true,
		"172.16.0.21": false,
		"172.16.0.9":  false,
		"2001:db8::1": true,
		"2001:db9::1": false,
		"not an ip":   false,
	} {
		equal(t, address+" "+boolText(allow.contains(address)), address+" "+boolText(want))
	}
}

func boolText(b bool) string {
	if b {
		return "in"
	}
	return "out"
}

func TestScopeErrors(t *testing.T) {
	_, err := loadScope(nil, "ip")
	has(t, err.Error(), "lists no targets")
	_, err = loadScope([]string{"10.0.0.50-10.0.0.1"}, "ip") // end before start
	has(t, err.Error(), "invalid address range")
}

func writeFile(t *testing.T, text string) string {
	path := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScanRefusesTargetsOutOfScope(t *testing.T) {
	scopeFile := writeFile(t, "10.0.0.0/24  # the lab\n192.168.1.5\n")

	// A target outside the scope stops the whole run, naming the offender.
	code, _, errors := cli(t, "10.0.0.1", "192.168.1.6", "-p", "1", "--no-lookup", "--scope", scopeFile)
	equal(t, code, 2)
	has(t, errors, "192.168.1.6 outside --scope")
	has(t, errors, "refusing to scan any target")

	// Every target in scope: the scan runs. 10.0.0.1 is not listening here, so it is closed
	// or filtered, but the point is that --scope did not block it.
	code, _, errors = cli(t, "10.0.0.1", "-p", "1", "--no-lookup", "--scope", scopeFile, "-t", "0.2", "-Pn")
	equal(t, code, 0)
	hasNot(t, errors, "scope")

	// A missing scope file is an argument error, not an empty scope that allows nothing.
	code, _, errors = cli(t, "10.0.0.1", "--scope", filepath.Join(t.TempDir(), "nope.txt"))
	equal(t, code, 2)
	has(t, errors, "cannot read")
}

func TestScopeWithHostname(t *testing.T) {
	// 127.0.0.1 resolves in scope; the loopback name is used so no network is needed.
	scopeFile := writeFile(t, "127.0.0.0/8\n")
	code, _, errors := cli(t, "127.0.0.1", "-p", "1", "--no-lookup", "--scope", scopeFile, "-t", "0.2")
	equal(t, code, 0)
	hasNot(t, errors, "outside --scope")
}
