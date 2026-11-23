package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts("443, 22,80,8000-8002,80")
	equal(t, err, nil)
	equal(t, ports, []int{22, 80, 443, 8000, 8001, 8002})
	for _, spec := range []string{"", "abc", "0", "65536", "90-80", "80,,443", "1-2-3", "--", "a-", "1.5"} {
		if _, err := parsePorts(spec); err == nil {
			t.Errorf("%q was accepted", spec)
		}
	}
	all, _ := parsePorts("-")
	equal(t, len(all), 65535)
	low, _ := parsePorts("-3")
	equal(t, low, []int{1, 2, 3})
	high, _ := parsePorts("65534-")
	equal(t, high, []int{65534, 65535})
}

func addresses(targets []Target) []string {
	var list []string
	for _, target := range targets {
		list = append(list, target.Address)
	}
	return list
}

func TestExpandTargets(t *testing.T) {
	targets, err := expandTargets([]string{"10.0.0.0/30", "10.0.0.1", "192.168.1.5"}, "ip")
	equal(t, err, nil)
	equal(t, addresses(targets), []string{"10.0.0.1", "10.0.0.2", "192.168.1.5"})

	cases := map[string][]string{
		"10.0.0.5/24": nil, // checked by length below
		"10.0.0.4/31": {"10.0.0.4", "10.0.0.5"},
		"10.0.0.7/32": {"10.0.0.7"},
		"fd00::/126":  {"fd00::1", "fd00::2", "fd00::3"},
		"fd00::8/127": {"fd00::8", "fd00::9"},
		"::1":         {"::1"},
	}
	for spec, want := range cases {
		targets, err := expandTargets([]string{spec}, "ip")
		equal(t, err, nil)
		if want == nil {
			equal(t, len(targets), 254)
			equal(t, targets[0].Address+" "+targets[253].Address, "10.0.0.1 10.0.0.254")
		} else {
			equal(t, addresses(targets), want)
		}
	}

	named, err := expandTargets([]string{"localhost"}, "ip4")
	equal(t, err, nil)
	equal(t, named, []Target{{"localhost", "127.0.0.1"}})

	for _, spec := range []string{"10.0.0.0/8", "fd00::/64", "no such host.invalid"} {
		if _, err := expandTargets([]string{spec}, "ip"); err == nil {
			t.Errorf("%q was accepted", spec)
		}
	}
}

func TestReadTargets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(path, []byte("# lab\n10.0.0.1 10.0.0.2\n\n10.0.0.3  # gateway\n"), 0o600)
	specs, err := readTargets(path)
	equal(t, err, nil)
	equal(t, specs, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"})
	if _, err := readTargets(path + ".missing"); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestServices(t *testing.T) {
	top, _ := topPorts(3)
	equal(t, top, []int{22, 80, 443})
	all, _ := topPorts(len(commonPorts))
	equal(t, len(all), 100)
	for _, count := range []int{0, 101} {
		if _, err := topPorts(count); err == nil {
			t.Errorf("--top %d was accepted", count)
		}
	}
	equal(t, identify(8080, "SSH-2.0-OpenSSH_9.6", ""), "ssh")
	equal(t, identify(443, "HTTP/1.1 400 Bad Request", ""), "https")
	equal(t, identify(49999, "HTTP/1.1 200 OK", ""), "http")
	equal(t, identify(49999, "HTTP/1.1 200 OK", "TLSv1.3"), "https")
	equal(t, identify(49999, "", ""), "unknown")
}

func TestCleanBanner(t *testing.T) {
	equal(t, cleanBanner([]byte("\r\nHTTP/1.1 200 OK\r\nDate: now\r\nServer: nginx/1.24\r\n\r\nServer: body")),
		"HTTP/1.1 200 OK | nginx/1.24")
	equal(t, cleanBanner([]byte("J\x00\x00\x00\n8.0.36\x00salt\x01\xff\n")), "8.0.36")
	equal(t, cleanBanner([]byte("\x00\x01ok\x7f\r\n")), "")
	equal(t, cleanBanner([]byte("\r\n\r\n")), "")
	equal(t, cleanBanner(nil), "")
	equal(t, len(cleanBanner([]byte(strings.Repeat("A", 500)))), 120)
}

func TestSafe(t *testing.T) {
	equal(t, safe("ok\x1b[2J\x07\r\n", 200), "ok[2J")
	equal(t, len(safe(strings.Repeat("A", 500), 200)), 200)
	equal(t, safe("caf\xc3\xa9 \xff", 200), "café")
}

func TestScanStatesBannersAndServices(t *testing.T) {
	ssh := serve(t, func(conn net.Conn) { conn.Write([]byte("SSH-2.0-Test_1.0\r\n")) })
	web := serve(t, func(conn net.Conn) {
		conn.Read(make([]byte, 1024))
		conn.Write([]byte("HTTP/1.0 200 OK\r\nServer: testd\r\n\r\n"))
	})
	silent := serve(t, waitClose)
	closed := closedPort(t)

	results := scan([]Target{localhost}, []int{ssh, web, silent, closed},
		ScanOptions{Timeout: second, Concurrency: 2, Banners: true})
	found := map[int]PortResult{}
	last := 0
	for _, result := range results {
		found[result.Port] = result
		if result.Port < last {
			t.Fatal("results are not sorted by port")
		}
		last = result.Port
	}
	equal(t, len(results), 4)
	equal(t, [3]string{found[ssh].State, found[ssh].Service, found[ssh].Banner}, [3]string{"open", "ssh", "SSH-2.0-Test_1.0"})
	equal(t, [2]string{found[web].Service, found[web].Banner}, [2]string{"http", "HTTP/1.0 200 OK | testd"})
	equal(t, [2]string{found[silent].State, found[silent].Banner}, [2]string{"open", ""})
	equal(t, found[closed].State, "closed")

	quick := scan([]Target{localhost}, []int{ssh}, ScanOptions{Timeout: second, Concurrency: 1})
	equal(t, [2]string{quick[0].State, quick[0].Banner}, [2]string{"open", ""})
}

func TestScanReportsProgress(t *testing.T) {
	done := make(chan int, 16)
	ports := []int{closedPort(t), closedPort(t), closedPort(t)}
	scan([]Target{localhost}, ports, ScanOptions{Timeout: second, Concurrency: 3, Progress: func(n int) { done <- n }})
	close(done)
	seen := map[int]bool{}
	for n := range done {
		seen[n] = true
	}
	equal(t, seen, map[int]bool{1: true, 2: true, 3: true})
}

func TestScanReadsTLSAndTheCertificate(t *testing.T) {
	port := serveHTTPS(t, map[string]string{"HEAD / ": ""}, "testd")
	result := scan([]Target{localhost}, []int{port}, ScanOptions{Timeout: second, Concurrency: 1, Banners: true})[0]
	equal(t, result.TLS, "TLSv1.3")
	equal(t, result.Banner, "HTTP/1.1 200 OK | testd")
	equal(t, result.Service, "https")
	cert := result.Cert
	equal(t, [2]string{cert.Subject, cert.Issuer}, [2]string{"gw.example", "gw.example"})
	equal(t, cert.Names, []string{"gw.example", "vpn.example", "10.0.0.1"})
	equal(t, cert.SelfSigned, true)
	if days := cert.daysLeft(time.Now().UTC()); days < 1 || days > 2 {
		t.Fatalf("days left: %d", days)
	}
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for expires, want := range map[string]int{"2026-01-10": 8, "2026-01-02": 0, "2026-01-01": -1, "2025-12-01": -32} {
		equal(t, (&Certificate{Expires: expires}).daysLeft(now), want)
	}
}

func TestDiscovery(t *testing.T) {
	dead := Target{"192.0.2.1", "192.0.2.1"} // TEST-NET-1, reserved for documentation
	up := discover(nil, []Target{dead, localhost}, 300*time.Millisecond, 64)
	if len(up) != 1 {
		// Say which probe took the dead address for a live one.
		t.Logf("ping: %v", ping(dead.Address, 300*time.Millisecond))
		for _, port := range discoveryPorts {
			t.Logf("port %d: %s", port, scanPort(dead, port, 300*time.Millisecond, false).State)
		}
	}
	equal(t, up, []Target{localhost})
}

func TestPingWhereTheSystemAllowsIt(t *testing.T) {
	if !ping("127.0.0.1", second) {
		t.Skip("this system does not allow ICMP sockets without root")
	}
	equal(t, ping("192.0.2.1", 300*time.Millisecond), false)
}

func TestLimitedRunsEveryJobWithinTheLimit(t *testing.T) {
	running, peak, total := 0, 0, 0
	lock := make(chan struct{}, 1)
	limited(nil, 50, 4, func(int) {
		lock <- struct{}{}
		running++
		total++
		if running > peak {
			peak = running
		}
		<-lock
		time.Sleep(time.Millisecond)
		lock <- struct{}{}
		running--
		<-lock
	})
	if total != 50 || peak > 4 {
		t.Fatal(fmt.Sprint("total ", total, " peak ", peak))
	}
}
