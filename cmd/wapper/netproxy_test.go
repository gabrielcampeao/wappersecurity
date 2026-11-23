package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseProxy(t *testing.T) {
	config, err := parseProxy("socks5://127.0.0.1:1080")
	equal(t, err, nil)
	equal(t, config.proxy, "127.0.0.1:1080")
	config, err = parseProxy("user:secret@10.0.0.1:9050")
	equal(t, err, nil)
	equal(t, config.proxy, "10.0.0.1:9050")
	equal(t, config.user, "user")
	equal(t, config.pass, "secret")
	config, _ = parseProxy("socks5h://[::1]:1080")
	equal(t, config.proxy, "[::1]:1080")

	for _, bad := range []string{"http://127.0.0.1:8080", "socks5://127.0.0.1", "socks5://:1080"} {
		if _, err := parseProxy(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// socks5Server runs a minimal SOCKS5 proxy that relays to the address it is asked for.
func socks5Server(t *testing.T, user, pass string) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go relaySocks(conn, user, pass)
		}
	}()
	return listener.Addr().String()
}

func relaySocks(conn net.Conn, user, pass string) {
	defer conn.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	io.ReadFull(conn, make([]byte, head[1])) // the method bytes
	if user != "" {
		conn.Write([]byte{0x05, 0x02})
		auth := make([]byte, 2)
		io.ReadFull(conn, auth)
		gotUser := make([]byte, auth[1])
		io.ReadFull(conn, gotUser)
		plen := make([]byte, 1)
		io.ReadFull(conn, plen)
		gotPass := make([]byte, plen[0])
		io.ReadFull(conn, gotPass)
		if string(gotUser) != user || string(gotPass) != pass {
			conn.Write([]byte{0x01, 0x01})
			return
		}
		conn.Write([]byte{0x01, 0x00})
	} else {
		conn.Write([]byte{0x05, 0x00})
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	var host string
	switch request[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(conn, l)
		b := make([]byte, l[0])
		io.ReadFull(conn, b)
		host = string(b)
	}
	portBytes := make([]byte, 2)
	io.ReadFull(conn, portBytes)
	port := int(portBytes[0])<<8 | int(portBytes[1])
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go io.Copy(target, conn)
	io.Copy(conn, target)
	target.Close()
}

func TestDialThroughSocks5(t *testing.T) {
	target := serve(t, func(conn net.Conn) { conn.Write([]byte("hello")); conn.Close() })
	stub(t, &dialer, dialConfig{proxy: socks5Server(t, "", "")})
	conn, err := dialTCP(endpoint("127.0.0.1", target), second)
	equal(t, err, nil)
	defer conn.Close()
	equal(t, string(readSome(conn, second)), "hello")
}

func TestDialThroughSocks5WithAuth(t *testing.T) {
	target := serve(t, func(conn net.Conn) { conn.Write([]byte("hi")); conn.Close() })
	proxy := socks5Server(t, "user", "secret")

	stub(t, &dialer, dialConfig{proxy: proxy, user: "user", pass: "secret"})
	conn, err := dialTCP(endpoint("127.0.0.1", target), second)
	equal(t, err, nil)
	equal(t, string(readSome(conn, second)), "hi")
	conn.Close()

	// The wrong password is refused.
	stub(t, &dialer, dialConfig{proxy: proxy, user: "user", pass: "wrong"})
	if _, err := dialTCP(endpoint("127.0.0.1", target), second); err == nil {
		t.Fatal("a wrong password was accepted")
	}
}

func TestActivityLogRecordsEveryConnection(t *testing.T) {
	var buffer bytes.Buffer
	stub(t, &dialer, dialConfig{log: &activityLog{w: &buffer}})
	open := serve(t, func(conn net.Conn) { conn.Close() })
	dialTCP(endpoint("127.0.0.1", open), second)
	dialTCP(endpoint("127.0.0.1", closedPort(t)), second)

	lines := strings.Split(strings.TrimSpace(buffer.String()), "\n")
	equal(t, len(lines), 2)
	results := map[string]string{}
	for _, line := range lines {
		var entry struct{ Network, Address, Result, Time string }
		equal(t, json.Unmarshal([]byte(line), &entry), nil)
		equal(t, entry.Network, "tcp")
		if entry.Time == "" {
			t.Fatal("a log line has no time")
		}
		results[entry.Address] = entry.Result
	}
	equal(t, results[endpoint("127.0.0.1", open)], "open")
}

func TestUDPIsNotSentThroughTheProxy(t *testing.T) {
	stub(t, &dialer, dialConfig{proxy: "127.0.0.1:1080"})
	if _, err := dialUDP(endpoint("127.0.0.1", 500), second); err != errNoUDPProxy {
		t.Fatalf("UDP dial under a proxy gave %v", err)
	}
}

func TestActivityLogFileAndProxyErrors(t *testing.T) {
	noThirdParties(t)
	path := filepath.Join(t.TempDir(), "activity.log")
	code, _, errors := cli(t, "127.0.0.1", "-p", fmt.Sprint(closedPort(t)), "--no-lookup", "-t", "0.2", "-Pn", "--activity-log", path)
	equal(t, code, 0)
	data, err := os.ReadFile(path)
	equal(t, err, nil)
	has(t, string(data), `"network":"tcp"`)
	_ = errors

	code, _, errors = cli(t, "127.0.0.1", "-p", "1", "--proxy", "http://127.0.0.1:8080")
	equal(t, code, 2)
	has(t, errors, "--proxy supports only socks5")
}
