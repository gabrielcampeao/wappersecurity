package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Read-only web checks beyond the front page: the HTTP methods the server allows, a CORS
// policy that trusts any origin, and the hash of the favicon, the fingerprint Shodan uses
// to find the same application elsewhere. None of them writes or logs in.

// webRequestString builds an HTTP request with a method, a path and optional extra headers.
func webRequestString(result PortResult, method, path, extra string) string {
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n%sConnection: close\r\n\r\n",
		method, path, hostHeader(result.Host, result.Port, result.TLS != ""), scanIdentity.userAgent, extra)
}

// webExchange sends one request to a web port and returns the raw response.
func webExchange(result PortResult, request string, timeout time.Duration) string {
	if result.TLS != "" {
		return httpsExchange(Target{result.Host, result.Address}, result.Port, request, timeout)
	}
	conn, err := dialTCP(endpoint(result.Address, result.Port), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(request)); err != nil {
		return ""
	}
	return string(readResponse(conn, timeout))
}

func responseHead(response string) string {
	head, _, _ := strings.Cut(response, "\r\n\r\n")
	return head
}

// methodListed reports whether an Allow header, already upper-cased, lists a method.
func methodListed(allow, method string) bool {
	for _, part := range strings.Split(allow, ",") {
		if strings.TrimSpace(part) == method {
			return true
		}
	}
	return false
}

// checkHTTPMethods asks the server, with OPTIONS, which methods it allows, and reports the
// ones that change content or enable cross-site tracing.
func checkHTTPMethods(result PortResult, timeout time.Duration) *Note {
	allow := strings.ToUpper(header(responseHead(webExchange(result, webRequestString(result, "OPTIONS", "/", ""), timeout)), "Allow"))
	if allow == "" {
		return nil
	}
	var risky []string
	for _, method := range []string{"PUT", "DELETE", "CONNECT", "TRACE", "PATCH"} {
		if methodListed(allow, method) {
			risky = append(risky, method)
		}
	}
	if len(risky) == 0 {
		return nil
	}
	severity := "low"
	if methodListed(allow, "PUT") || methodListed(allow, "DELETE") {
		severity = "medium"
	}
	note := portNote(result, severity, "HTTP allows the methods "+strings.Join(risky, ", ")+
		"; PUT and DELETE can change content, TRACE enables cross-site tracing")
	return &note
}

// The probe sends the null origin, which a sandboxed page (an iframe, a local file) also
// sends. A server that echoes it back trusts a source the browser cannot vouch for. The
// value is not a host wapper connects to; it only goes in the request header.
const corsProbeOrigin = "null"

// checkCORS sends a cross-origin request and reports a policy that trusts an origin it
// should not.
func checkCORS(result PortResult, timeout time.Duration) *Note {
	head := responseHead(webExchange(result, webRequestString(result, "GET", "/", "Origin: "+corsProbeOrigin+"\r\n"), timeout))
	origin := header(head, "Access-Control-Allow-Origin")
	credentials := strings.EqualFold(header(head, "Access-Control-Allow-Credentials"), "true")
	switch {
	case origin == corsProbeOrigin && credentials:
		note := portNote(result, "medium",
			"CORS reflects the null origin and allows credentials, so a sandboxed page can read authenticated responses")
		return &note
	case origin == corsProbeOrigin:
		note := portNote(result, "low", "CORS reflects the null origin, which a sandboxed page can abuse")
		return &note
	case origin == "*" && credentials:
		note := portNote(result, "low", "CORS allows any origin (*) together with credentials")
		return &note
	}
	return nil
}

// webChecks runs the method and CORS checks and returns their findings.
func webChecks(result PortResult, timeout time.Duration) []Note {
	var notes []Note
	if note := checkHTTPMethods(result, timeout); note != nil {
		notes = append(notes, *note)
	}
	if note := checkCORS(result, timeout); note != nil {
		notes = append(notes, *note)
	}
	return notes
}

// base64Wrapped encodes bytes the way Python's base64.encodebytes does: standard base64,
// a newline every 76 characters and a trailing newline. Shodan hashes exactly this.
func base64Wrapped(data []byte) []byte {
	encoded := base64.StdEncoding.EncodeToString(data)
	var out strings.Builder
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		out.WriteString(encoded[i:end])
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

// mmh3 is the 32-bit MurmurHash3 (x86) with seed 0, as a signed integer, which is the form
// Shodan reports a favicon hash in.
func mmh3(data []byte) int32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	var h uint32
	blocks := len(data) / 4
	for i := 0; i < blocks; i++ {
		k := binary.LittleEndian.Uint32(data[i*4:])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
		h = h<<13 | h>>19
		h = h*5 + 0xe6546b64
	}
	var k uint32
	tail := data[blocks*4:]
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return int32(h)
}

// faviconHash fetches /favicon.ico and returns its Shodan hash, or an empty string.
func faviconHash(result PortResult, timeout time.Duration) string {
	response := webExchange(result, webRequestString(result, "GET", "/favicon.ico", ""), timeout)
	head, body, found := strings.Cut(response, "\r\n\r\n")
	if !found || !okStatus.MatchString(head) || body == "" {
		return ""
	}
	return strconv.FormatInt(int64(mmh3(base64Wrapped([]byte(body)))), 10)
}
