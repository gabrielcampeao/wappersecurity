package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// These tests guard what wapper is allowed to do, so that a change which makes it talk to
// a new place, run another program or pull in outside code fails the build.

func sources(t *testing.T) map[string]string {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files found")
	}
	found := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		found[name] = string(text)
	}
	return found
}

func TestOnlyDocumentedThirdParties(t *testing.T) {
	host := regexp.MustCompile(`https?://([A-Za-z0-9.-]+)`)
	seen := map[string]bool{}
	for _, text := range sources(t) {
		for _, match := range host.FindAllStringSubmatch(text, -1) {
			seen[match[1]] = true
		}
	}
	var hosts []string
	for name := range seen {
		hosts = append(hosts, name)
	}
	sort.Strings(hosts)
	// The address registry and the CVE database, both turned off by --no-lookup.
	equal(t, hosts, []string{"cvedb.shodan.io", "rdap.org"})
}

func TestNoHiddenAddresses(t *testing.T) {
	// Any address written into the code must be one of these: the documentation ranges
	// and the ranges that are never routed, which the registry lookup leaves out.
	allowed := regexp.MustCompile(`^(100\.64\.|192\.0\.|198\.18\.|198\.51\.100\.|203\.0\.113\.|240\.|10\.0\.0\.|192\.168\.1\.)`)
	address := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	for name, text := range sources(t) {
		if name == "cvedata.go" {
			// Version numbers such as 1.3.1.1 look like addresses. TestBuiltinCVEData checks
			// that every string in this generated file is a CVE identifier or a version range.
			continue
		}
		for _, found := range address.FindAllString(text, -1) {
			if !allowed.MatchString(found) {
				t.Errorf("%s contains the address %s", name, found)
			}
		}
	}
}

func TestNothingRunsOtherProgramsOrLoadsCode(t *testing.T) {
	forbidden := []string{`"os/exec"`, `"plugin"`, `"net/rpc"`, `"net/smtp"`, `"embed"`, `"debug/`, `"runtime/debug"`, `"C"`}
	for name, text := range sources(t) {
		for _, bad := range forbidden {
			if strings.Contains(text, bad) {
				t.Errorf("%s imports %s", name, bad)
			}
		}
		if strings.Contains(text, `"unsafe"`) && name != "ping_windows.go" {
			t.Errorf("%s imports unsafe", name) // the Windows ICMP call needs it, nothing else does
		}
		if regexp.MustCompile(`os\.(Setenv|Chmod|Chown|Remove|RemoveAll|Rename|Symlink|Mkdir|MkdirAll)\(`).MatchString(text) {
			t.Errorf("%s changes files or the environment", name)
		}
	}
}

func TestWritesOnlyTheReportFile(t *testing.T) {
	writes := 0
	for name, text := range sources(t) {
		count := strings.Count(text, "os.WriteFile(") + strings.Count(text, "os.Create(") + strings.Count(text, "os.OpenFile(")
		if count > 0 && name != "main.go" {
			t.Errorf("%s writes a file", name)
		}
		writes += count
	}
	equal(t, writes, 3) // the -o report, the --activity-log file and the --handoff files, all in main.go
}

func TestNoDependencies(t *testing.T) {
	module, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(module), "require") {
		t.Fatalf("go.mod pulls in outside code:\n%s", module)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "go.sum")); err == nil {
		t.Fatal("go.sum exists, so something outside the standard library is used")
	}
	if _, err := os.Stat(filepath.Join("..", "..", "vendor")); err == nil {
		t.Fatal("a vendor folder exists")
	}
}
