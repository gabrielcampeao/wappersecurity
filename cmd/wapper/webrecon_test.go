package main

import (
	"net"
	"strings"
	"testing"
)

func TestMMH3KnownVectors(t *testing.T) {
	// The values the Python mmh3 library returns for seed 0, signed.
	equal(t, mmh3([]byte("")), int32(0))
	equal(t, mmh3([]byte("foo")), int32(-156908512))
	equal(t, mmh3([]byte("hello")), int32(613153351))
	equal(t, mmh3([]byte("The quick brown fox")), int32(1621279277))
}

func TestBase64Wrapped(t *testing.T) {
	out := string(base64Wrapped([]byte("A")))
	equal(t, out, "QQ==\n")
	// A long input wraps at 76 characters, with a trailing newline.
	long := base64Wrapped([]byte(strings.Repeat("x", 100)))
	lines := strings.Split(strings.TrimRight(string(long), "\n"), "\n")
	equal(t, len(lines[0]), 76)
	equal(t, strings.HasSuffix(string(long), "\n"), true)
}

func TestMethodListed(t *testing.T) {
	equal(t, methodListed("GET, PUT, OPTIONS", "PUT"), true)
	equal(t, methodListed("GET,HEAD", "PUT"), false)
	equal(t, methodListed("GET, PUTX", "PUT"), false) // not a substring match
}

// webServer answers each probe by what the request asks for.
func webServer(t *testing.T, handle func(method, path, headers string) string) PortResult {
	port := serve(t, func(conn net.Conn) {
		data := make([]byte, 2048)
		n, _ := conn.Read(data)
		request := string(data[:n])
		line, headers, _ := strings.Cut(request, "\r\n")
		fields := strings.Fields(line)
		method, path := "", "/"
		if len(fields) >= 2 {
			method, path = fields[0], fields[1]
		}
		conn.Write([]byte(handle(method, path, headers)))
		conn.Close()
	})
	return PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: "http", Banner: "HTTP/1.1 200 OK"}
}

func TestCheckHTTPMethods(t *testing.T) {
	result := webServer(t, func(method, path, headers string) string {
		if method == "OPTIONS" {
			return "HTTP/1.1 200 OK\r\nAllow: GET, HEAD, POST, PUT, DELETE, TRACE\r\n\r\n"
		}
		return "HTTP/1.1 200 OK\r\n\r\n"
	})
	note := checkHTTPMethods(result, second)
	if note == nil {
		t.Fatal("no finding for PUT/DELETE/TRACE")
	}
	has(t, note.Text, "PUT, DELETE, TRACE")
	equal(t, note.Severity, "medium") // PUT and DELETE raise it

	// Only safe methods: no finding.
	safe := webServer(t, func(string, string, string) string { return "HTTP/1.1 200 OK\r\nAllow: GET, HEAD, POST\r\n\r\n" })
	equal(t, checkHTTPMethods(safe, second), (*Note)(nil))
}

func TestCheckCORS(t *testing.T) {
	reflect := webServer(t, func(method, path, headers string) string {
		if strings.Contains(headers, "Origin: "+corsProbeOrigin) {
			return "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: " + corsProbeOrigin +
				"\r\nAccess-Control-Allow-Credentials: true\r\n\r\n"
		}
		return "HTTP/1.1 200 OK\r\n\r\n"
	})
	note := checkCORS(reflect, second)
	if note == nil {
		t.Fatal("no finding for reflected origin with credentials")
	}
	has(t, note.Text, "reflects the null origin and allows credentials")
	equal(t, note.Severity, "medium")

	// A same-origin policy: no finding.
	strict := webServer(t, func(string, string, string) string { return "HTTP/1.1 200 OK\r\n\r\n" })
	equal(t, checkCORS(strict, second), (*Note)(nil))
}

func TestFaviconHash(t *testing.T) {
	result := webServer(t, func(method, path, headers string) string {
		if path == "/favicon.ico" {
			return "HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\n\r\nICONDATA"
		}
		return "HTTP/1.1 404 Not Found\r\n\r\n"
	})
	hash := faviconHash(result, second)
	// The hash is the Shodan hash of "ICONDATA": base64, wrapped, mmh3.
	equal(t, hash, "-1802696489")

	// No favicon: empty hash.
	none := webServer(t, func(string, string, string) string { return "HTTP/1.1 404 Not Found\r\n\r\n" })
	equal(t, faviconHash(none, second), "")
}

func TestWebChecksRunInAScan(t *testing.T) {
	result := webServer(t, func(method, path, headers string) string {
		if method == "OPTIONS" {
			return "HTTP/1.1 200 OK\r\nAllow: GET, PUT\r\n\r\n"
		}
		return "HTTP/1.1 200 OK\r\n\r\n"
	})
	notes, _ := runChecks(nil, []PortResult{result}, second, 4)
	has(t, noteText(notes), "HTTP allows the methods PUT")
}
