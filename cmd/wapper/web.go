package main

import (
	"fmt"
	"html"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	maxTitle    = 70
	shownCookie = 3 // cookies named in a finding
	hstsFinding = "HTTPS without Strict-Transport-Security; browsers may still be sent to plain HTTP"
)

var (
	statusLine = regexp.MustCompile(`^HTTP/1\.[01] (\d{3})`)
	titleTag   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	setCookie  = regexp.MustCompile(`(?im)^Set-Cookie:[ \t]*([^=;\s]+)=([^\r\n]*)`)
)

// auditHeaders judges the headers of a page that a browser would render: the ones that
// are missing, and cookies a script or a plain HTTP request could give away.
func auditHeaders(head string, secure bool) (findings [][2]string) {
	if !strings.Contains(strings.ToLower(header(head, "Content-Type")), "text/html") {
		return nil
	}
	policy := strings.ToLower(header(head, "Content-Security-Policy"))
	var missing []string
	if policy == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	if header(head, "X-Frame-Options") == "" && !strings.Contains(policy, "frame-ancestors") {
		missing = append(missing, "X-Frame-Options")
	}
	if header(head, "X-Content-Type-Options") == "" {
		missing = append(missing, "X-Content-Type-Options")
	}
	if len(missing) > 0 {
		findings = append(findings, [2]string{"info", "missing security headers: " + strings.Join(missing, ", ")})
	}
	var weak []string
	for _, cookie := range setCookie.FindAllStringSubmatch(head, -1) {
		flags := map[string]bool{} // whole attributes, so "Path=/secure" is not the Secure flag
		for _, attribute := range strings.Split(strings.ToLower(cookie[2]), ";")[1:] {
			flags[strings.TrimSpace(attribute)] = true
		}
		var lacks []string
		if !flags["httponly"] {
			lacks = append(lacks, "no HttpOnly")
		}
		if secure && !flags["secure"] {
			lacks = append(lacks, "no Secure")
		}
		if len(lacks) > 0 && len(weak) < shownCookie {
			weak = append(weak, safe(cookie[1], 40)+" ("+strings.Join(lacks, ", ")+")")
		}
	}
	if len(weak) > 0 {
		findings = append(findings, [2]string{"low", "cookies set without protection: " + strings.Join(weak, ", ")})
	}
	return findings
}

// fetchPage requests one page and returns the raw response, or nothing.
func fetchPage(target Target, port int, secure bool, path string, timeout time.Duration) string {
	request := getRequest(target, port, secure, path)
	if secure {
		return httpsExchange(target, port, request, timeout)
	}
	conn, err := dialTCP(endpoint(target.Address, port), timeout)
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

// header returns the value of the first header with this name, or nothing. Header names
// do not depend on case.
func header(head, name string) string {
	for _, line := range strings.Split(head, "\n") {
		if key, value, found := strings.Cut(line, ":"); found && strings.EqualFold(key, name) {
			return safe(value, 200)
		}
	}
	return ""
}

// describePage summarizes a response as one line and judges it.
func describePage(response string, secure bool) (line string, findings [][2]string) {
	head, body, _ := strings.Cut(response, "\r\n\r\n")
	status := statusLine.FindStringSubmatch(head)
	if status == nil {
		return "", nil
	}
	var parts []string
	if title := titleTag.FindStringSubmatch(body); title != nil {
		text := safe(strings.Join(strings.Fields(html.UnescapeString(title[1])), " "), maxTitle)
		if text != "" {
			parts = append(parts, fmt.Sprintf("title: %q", text))
		}
		listing := strings.HasPrefix(text, "Index of /") || strings.HasPrefix(text, "Directory listing for /")
		if listing && strings.HasPrefix(status[1], "2") {
			findings = append(findings, [2]string{"low", "directory listing is on; the files of the folder are shown to anyone"})
		}
	}
	if location := header(head, "Location"); location != "" && strings.HasPrefix(status[1], "3") {
		parts = append(parts, "redirects to: "+location)
	}
	if powered := header(head, "X-Powered-By"); powered != "" {
		parts = append(parts, "powered by: "+powered)
	}
	if secure && header(head, "Strict-Transport-Security") == "" {
		findings = append(findings, [2]string{"low", hstsFinding})
	}
	if strings.HasPrefix(status[1], "2") {
		findings = append(findings, auditHeaders(head, secure)...)
	}
	return strings.Join(parts, ", "), findings
}

// inspectPage returns the detail line and findings for one open port that speaks HTTP.
func inspectPage(result PortResult, timeout time.Duration) (string, []Note) {
	target := Target{result.Host, result.Address}
	secure := result.TLS != ""
	// Browsers ignore Strict-Transport-Security for an address (RFC 6797), so only a name is judged.
	_, addressError := netip.ParseAddr(result.Host)
	line, findings := describePage(fetchPage(target, result.Port, secure, "/", timeout), secure)
	if hash := faviconHash(result, timeout); hash != "" {
		if line != "" {
			line += ", "
		}
		line += "favicon: " + hash
	}
	var notes []Note
	for _, found := range findings {
		if found[1] == hstsFinding && addressError == nil {
			continue
		}
		notes = append(notes, Note{result.Address, fmt.Sprintf("%d/tcp", result.Port), found[0], found[1]})
	}
	return line, notes
}
