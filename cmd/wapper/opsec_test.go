package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShufflePermutes(t *testing.T) {
	order := make([]int, 100)
	for i := range order {
		order[i] = i
	}
	shuffle(order)
	seen := map[int]bool{}
	for _, value := range order {
		seen[value] = true
	}
	equal(t, len(seen), 100) // still a permutation of 0..99
	sorted := append([]int(nil), order...)
	sort.Ints(sorted)
	same := true
	for i, value := range sorted {
		if order[i] != value {
			same = false
		}
	}
	if same {
		t.Error("shuffle left the slice in order")
	}
}

func TestScanProbesEveryPortWhenShuffled(t *testing.T) {
	var ports []int
	for i := 0; i < 20; i++ {
		ports = append(ports, closedPort(t))
	}
	results := scan([]Target{localhost}, ports, ScanOptions{Timeout: second, Concurrency: 4, Shuffle: true})
	equal(t, len(results), 20)
	got := map[int]bool{}
	for index, result := range results {
		got[result.Port] = true
		if index > 0 {
			equal(t, results[index-1].Port < result.Port, true) // the report is sorted, shuffle or not
		}
	}
	equal(t, len(got), 20)
}

func TestMaxRateLimitsProbes(t *testing.T) {
	var ports []int
	for i := 0; i < 20; i++ {
		ports = append(ports, closedPort(t))
	}
	started := time.Now()
	results := scan([]Target{localhost}, ports, ScanOptions{Timeout: second, Concurrency: 20, MaxRate: 25})
	elapsed := time.Since(started)
	equal(t, len(results), 20)
	// 20 probes at 25 a second need at least the time of the last 19 ticks, about 0.76s.
	if elapsed < 500*time.Millisecond {
		t.Fatalf("20 probes at 25/s took only %v", elapsed)
	}
}

func TestMaxRateDoesNotHoldUpCtrlC(t *testing.T) {
	var ports []int
	for i := 0; i < 100; i++ {
		ports = append(ports, closedPort(t))
	}
	stop := make(chan struct{})
	var once sync.Once
	var calls atomic.Int32
	started := time.Now()
	scan([]Target{localhost}, ports, ScanOptions{Timeout: second, Concurrency: 4, MaxRate: 1, Stop: stop,
		Progress: func(int) {
			if calls.Add(1) >= 1 {
				once.Do(func() { close(stop) })
			}
		}})
	// At one probe a second, 100 probes would take over a minute. Ctrl+C ends it at once.
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("Ctrl+C under --max-rate took %v", elapsed)
	}
}

func TestIdentityIsSentOverTheNetwork(t *testing.T) {
	stub(t, &scanIdentity, identity{userAgent: "Mozilla/5.0 Test", sshClient: "OpenSSH_9.6"})

	// The SSH client string, read by a server that speaks first and then reads one line.
	sshClient := make(chan string, 1)
	ssh := serve(t, func(conn net.Conn) {
		conn.Write([]byte("SSH-2.0-Server\r\n"))
		line := make([]byte, 256)
		n, _ := conn.Read(line)
		sshClient <- strings.TrimSpace(string(line[:n]))
		conn.Close()
	})
	sshExchange(localhost, ssh, second)
	equal(t, <-sshClient, "SSH-2.0-OpenSSH_9.6")

	// The User-Agent of an HTTP request.
	userAgent := make(chan string, 1)
	web := serve(t, func(conn net.Conn) {
		data := make([]byte, 1024)
		n, _ := conn.Read(data)
		for _, header := range strings.Split(string(data[:n]), "\r\n") {
			if value, ok := strings.CutPrefix(header, "User-Agent: "); ok {
				userAgent <- value
			}
		}
		conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\n"))
		conn.Close()
	})
	fetchPage(localhost, web, false, "/", second)
	equal(t, <-userAgent, "Mozilla/5.0 Test")
}

func TestIdentityFlagsWireIntoTheScan(t *testing.T) {
	noThirdParties(t)
	cli(t, "127.0.0.1", "-p", fmt.Sprint(closedPort(t)), "--no-lookup", "-t", "0.3",
		"--ssh-banner", "OpenSSH_9.6", "--user-agent", "Mozilla/5.0 Test")
	equal(t, scanIdentity, identity{userAgent: "Mozilla/5.0 Test", sshClient: "OpenSSH_9.6"})

	// A run that gives neither restores the honest default.
	cli(t, "127.0.0.1", "-p", fmt.Sprint(closedPort(t)), "--no-lookup", "-t", "0.3")
	equal(t, scanIdentity, identity{userAgent: "wapper/" + version, sshClient: "wapper_" + version})
}

func TestOpsecArgumentErrors(t *testing.T) {
	for _, c := range []struct{ args, message string }{
		{"--max-rate 0", "--max-rate: must be a whole number"},
		{"--max-rate ten", "--max-rate: must be a whole number"},
		{"--ssh-banner ", "--ssh-banner: must be a non-empty string"},
		{"--user-agent a\rb", "--user-agent: must not contain a line break"},
	} {
		args := append([]string{"127.0.0.1"}, strings.Fields(c.args)...)
		if strings.HasSuffix(c.args, " ") { // an empty value, which Fields drops
			args = []string{"127.0.0.1", strings.TrimSpace(c.args), ""}
		}
		if strings.Contains(c.args, "\r") {
			args = []string{"127.0.0.1", "--user-agent", "a\rb"}
		}
		_, err := parseArgs(args)
		if err == nil || !strings.Contains(err.Error(), c.message) {
			t.Fatalf("%q gave %v", c.args, err)
		}
	}
}

func TestRateGateUnlimited(t *testing.T) {
	wait, done := rateGate(0, nil)
	defer done()
	start := time.Now()
	for i := 0; i < 1000; i++ {
		wait()
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("an unlimited gate blocked")
	}
}
