package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Ctrl+C: the run stops early and still writes what it found.

func runStopped(t *testing.T, stop chan struct{}, args ...string) (code int, out, errors string) {
	var stdout, stderr bytes.Buffer
	code = runUntil(stop, args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func closedChannel() chan struct{} {
	stop := make(chan struct{})
	close(stop)
	return stop
}

func TestLimitedStops(t *testing.T) {
	var ran atomic.Int32
	limited(closedChannel(), 10, 4, func(int) { ran.Add(1) })
	equal(t, ran.Load(), int32(0))

	// One job at a time: the third closes the channel, so no fourth one starts.
	stop := make(chan struct{})
	limited(stop, 10, 1, func(index int) {
		ran.Add(1)
		if index == 2 {
			close(stop)
		}
	})
	equal(t, ran.Load(), int32(3))
}

func TestScanStopsAndKeepsWhatWasChecked(t *testing.T) {
	var ports []int
	for i := 0; i < 10; i++ {
		ports = append(ports, closedPort(t))
	}
	stop := make(chan struct{})
	options := ScanOptions{Timeout: second, Concurrency: 1, Stop: stop, Progress: func(done int) {
		if done == 3 {
			close(stop)
		}
	}}
	results := scan([]Target{localhost}, ports, options)
	equal(t, len(results), 3)
	for _, result := range results {
		equal(t, result.State, "closed")
	}
	equal(t, len(scan([]Target{localhost}, ports, options)), 0) // already stopped

	// Silent ports are not asked again after Ctrl+C.
	silent := []PortResult{{Host: "127.0.0.1", Address: "127.0.0.1", Port: ports[0], State: "filtered"}}
	equal(t, retryFiltered(silent, nil, options, 1)[0].State, "filtered")
}

// lowestFirst returns `count` ports on localhost. The lowest one runs `handle`, and the
// others are closed. A scan checks ports in ascending order, so the server port comes first.
func lowestFirst(t *testing.T, count int, handle func(net.Conn)) (server int, all []int) {
	var listeners []net.Listener
	for i := 0; i < count; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
	}
	sort.Slice(listeners, func(a, b int) bool { return portOf(listeners[a]) < portOf(listeners[b]) })
	for _, listener := range listeners[1:] {
		all = append(all, portOf(listener))
		listener.Close()
	}
	server = accept(t, listeners[0], handle)
	return server, append([]int{server}, all...)
}

func portList(ports []int) string {
	var parts []string
	for _, port := range ports {
		parts = append(parts, strconv.Itoa(port))
	}
	return strings.Join(parts, ",")
}

// stoppedOnFirstPort runs wapper on 11 ports of localhost, and Ctrl+C comes while the
// first of them is being checked.
func stoppedOnFirstPort(t *testing.T, args ...string) (server, code int, out, errors string) {
	stop := make(chan struct{})
	var once sync.Once
	server, ports := lowestFirst(t, 11, func(conn net.Conn) {
		once.Do(func() { close(stop) })
		conn.Write([]byte("220 lab ready\r\n"))
		conn.Close()
	})
	// --sequential so the lowest port, the server, is the one checked first.
	args = append([]string{"127.0.0.1", "-p", portList(ports), "-c", "1", "-t", "0.5", "--no-lookup", "--sequential"}, args...)
	code, out, errors = runStopped(t, stop, args...)
	return server, code, out, errors
}

func TestCtrlCDuringPortScanWritesPartialReport(t *testing.T) {
	noThirdParties(t)
	path := filepath.Join(t.TempDir(), "partial.json")
	server, code, _, errors := stoppedOnFirstPort(t, "-o", path)
	equal(t, code, exitInterrupted)
	has(t, errors, "partial report written to "+path)
	data, err := os.ReadFile(path)
	equal(t, err, nil)
	var report jsonReport
	equal(t, json.Unmarshal(data, &report), nil)
	equal(t, report.Interrupted, &Interruption{"port scan", 1, 11})
	equal(t, report.Summary.Open, 1)
	equal(t, report.Hosts[0].Ports[0].Port, server)
	equal(t, report.Hosts[0].Findings == nil, true) // detection did not run

	// The same report as text, on the terminal.
	server, code, out, _ := stoppedOnFirstPort(t)
	equal(t, code, exitInterrupted)
	has(t, out, pad(strconv.Itoa(server), 7)+"open")
	has(t, out, "Interrupted with Ctrl+C during the port scan after 1 of 11 ports, before any detection ran. This report is partial.")
}

// stoppedDuringDetection scans one web server on localhost. With a stop channel, Ctrl+C
// comes when detection asks for the page, after the scan. It returns how many connections
// the server received.
func stoppedDuringDetection(t *testing.T, stop chan struct{}, args ...string) (code int, out, errors string, connections int32) {
	var count atomic.Int32
	port := serve(t, func(conn net.Conn) {
		if count.Add(1) == 2 && stop != nil { // the first is the scan, the second asks for the page
			close(stop)
		}
		data := make([]byte, 1024)
		conn.Read(data)
		conn.Write([]byte("HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Lab</title>"))
		conn.Close()
	})
	args = append([]string{"127.0.0.1", "-p", strconv.Itoa(port), "-t", "0.5", "--no-lookup"}, args...)
	code, out, errors = runStopped(t, stop, args...)
	return code, out, errors, count.Load()
}

func TestCtrlCDuringDetectionKeepsTheScan(t *testing.T) {
	noThirdParties(t)
	code, out, _, connections := stoppedDuringDetection(t, make(chan struct{}), "--json")
	equal(t, code, exitInterrupted)
	var report jsonReport
	equal(t, json.Unmarshal([]byte(out), &report), nil)
	equal(t, report.Interrupted, &Interruption{"detection", 1, 1})
	has(t, report.Hosts[0].Ports[0].HTTP, `title: "Lab"`) // the check under way finished
	if report.Hosts[0].Findings == nil {
		t.Fatal("the findings gathered before Ctrl+C are missing")
	}
	// The scan, then the page and the favicon of the one inspectPage check that was under
	// way; no new check started after Ctrl+C.
	equal(t, connections, int32(3))

	// Without Ctrl+C the exposed files are asked for too.
	code, out, _, connections = stoppedDuringDetection(t, nil, "--json")
	equal(t, code, 0)
	hasNot(t, out, "interrupted")
	if connections <= 2 {
		t.Fatalf("only %d connections without Ctrl+C", connections)
	}
}

func TestCtrlCOverridesFailOn(t *testing.T) {
	noThirdParties(t)
	// The page lacks security headers, which is a finding of severity info.
	code, _, _, _ := stoppedDuringDetection(t, nil, "--fail-on", "info")
	equal(t, code, exitFindings)
	code, out, _, _ := stoppedDuringDetection(t, make(chan struct{}), "--fail-on", "info")
	equal(t, code, exitInterrupted)
	has(t, out, "missing security headers") // found before Ctrl+C, and still reported
}

func TestCtrlCWritesPartialHTML(t *testing.T) {
	noThirdParties(t)
	path := filepath.Join(t.TempDir(), "partial.html")
	_, code, _, errors := stoppedOnFirstPort(t, "-o", path)
	equal(t, code, exitInterrupted)
	has(t, errors, "partial report written")
	page, err := os.ReadFile(path)
	equal(t, err, nil)
	has(t, string(page), `<p class="partial">Interrupted with Ctrl&#43;C during the port scan after 1 of 11 ports`)
}

func TestCtrlCDuringDiscovery(t *testing.T) {
	// Two hosts start with host discovery. Ctrl+C before it ends leaves nothing to report,
	// and the hosts it did not ask must not be listed as down.
	code, out, errors := runStopped(t, closedChannel(), "127.0.0.1", "::1", "-p", "1", "--no-lookup")
	equal(t, code, exitInterrupted)
	equal(t, out, "")
	has(t, errors, "no report was written")
	hasNot(t, errors, "did not answer")
}

func TestCtrlCKeepsAnOlderReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monday.json")
	os.WriteFile(path, []byte(`{"scanner":"wapper"}`), 0o600)
	code, _, _ := runStopped(t, closedChannel(), "127.0.0.1", "-p", strconv.Itoa(closedPort(t)), "-o", path)
	equal(t, code, exitInterrupted)
	data, err := os.ReadFile(path)
	equal(t, err, nil)
	equal(t, string(data), `{"scanner":"wapper"}`)
}

func TestCtrlCBeforeAnyPortWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	code, out, errors := runStopped(t, closedChannel(), "127.0.0.1", "-p", strconv.Itoa(closedPort(t)), "--quick", "-o", path)
	equal(t, code, exitInterrupted)
	equal(t, out, "")
	has(t, errors, "interrupted before any port was checked, so no report was written")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a report was written")
	}
}

func TestPartialReportRendering(t *testing.T) {
	report := Report{Results: []PortResult{openPort(22, "ssh")}, Notes: []Note{},
		Interrupted: &Interruption{"detection", 1, 100}}
	has(t, renderText(report, false), "Interrupted with Ctrl+C during detection, so some findings may be missing.")
	has(t, renderHTML(report), `<p class="partial">Interrupted with Ctrl&#43;C during detection`) // + is escaped
	has(t, renderJSON(report), `"interrupted": {
    "stage": "detection",
    "checked": 1,
    "planned": 100
  }`)
	equal(t, Interruption{"port scan", 100, 100}.String(),
		"Interrupted with Ctrl+C during the port scan, before any detection ran. This report is partial.")

	report.Interrupted = nil
	for _, text := range []string{renderText(report, false), renderHTML(report), renderJSON(report)} {
		hasNot(t, text, "nterrupted")
	}
}

func TestPartialRunResolvesNothing(t *testing.T) {
	old := oldReport(t, `{"scanner":"wapper","hosts":[{"host":"10.0.0.1","address":"10.0.0.1",
	 "ports":[{"port":22,"state":"open","service":"ssh"}],
	 "findings":[{"severity":"high","where":"22/tcp","text":"weak"}]}]}`)
	current := Report{Ports: []int{22}, Results: []PortResult{openPort(22, "ssh")},
		Notes: []Note{{"10.0.0.1", "22/tcp", "low", "fresh"}}, Interrupted: &Interruption{"detection", 1, 1}}
	// The detection that would have found "weak" again may be the one Ctrl+C stopped.
	equal(t, compareReports(old, current), []Change{{"new finding", "10.0.0.1", "22/tcp", "low: fresh"}})
	current.Interrupted = nil
	equal(t, len(compareReports(old, current)), 2)
}

func TestDiffAgainstPartialReportWarns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(path, []byte(`{"scanner":"wapper","hosts":[],"interrupted":{"stage":"port scan","checked":5,"planned":100}}`), 0o600)
	code, _, errors := cli(t, "127.0.0.1", "-p", strconv.Itoa(closedPort(t)), "--quick", "--diff", path)
	equal(t, code, 0)
	has(t, errors, "is a partial report, so the changes listed may be incomplete")
}
