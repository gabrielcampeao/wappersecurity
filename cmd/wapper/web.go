package main

import (
	"fmt"
	"html"
	"net"
	"regexp"
	"strings"
	"time"
)

const maxTitle = 70

var (
	statusLine = regexp.MustCompile(`^HTTP/1\.[01] (\d{3})`)
	titleTag   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

// fetchPage requests the front page and returns the raw response, or nothing.
func fetchPage(target Target, port int, secure bool, timeout time.Duration) string {
	request := getRequest(target, "/")
	if secure {
		return httpsExchange(target, port, request, timeout)
	}
	conn, err := net.DialTimeout("tcp", endpoint(target.Address, port), timeout)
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

func header(head, name string) string {
	pattern := regexp.MustCompile(`(?im)^` + regexp.QuoteMeta(name) + `:[ \t]*(.*?)[ \t]*$`)
	if found := pattern.FindStringSubmatch(head); found != nil {
		return safe(found[1], 200)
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
	}
	if location := header(head, "Location"); location != "" && strings.HasPrefix(status[1], "3") {
		parts = append(parts, "redirects to: "+location)
	}
	if powered := header(head, "X-Powered-By"); powered != "" {
		parts = append(parts, "powered by: "+powered)
	}
	if secure && header(head, "Strict-Transport-Security") == "" {
		findings = append(findings, [2]string{"low",
			"HTTPS without Strict-Transport-Security; browsers may still be sent to plain HTTP"})
	}
	return strings.Join(parts, ", "), findings
}

// inspectPage returns the detail line and findings for one open port that speaks HTTP.
func inspectPage(result PortResult, timeout time.Duration) (string, []Note) {
	target := Target{result.Host, result.Address}
	secure := result.TLS != ""
	line, findings := describePage(fetchPage(target, result.Port, secure, timeout), secure)
	var notes []Note
	for _, found := range findings {
		notes = append(notes, Note{result.Address, fmt.Sprintf("%d/tcp", result.Port), found[0], found[1]})
	}
	return line, notes
}
