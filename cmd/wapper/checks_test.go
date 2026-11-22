package main

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// serveHTTP answers the paths in pages with 200 and the rest with `other`.
func serveHTTP(t *testing.T, pages map[string]string, other string) PortResult {
	port := serve(t, func(conn net.Conn) {
		line, _ := bufio.NewReader(conn).ReadString('\n')
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return
		}
		if body, ok := pages[fields[1]]; ok {
			conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n" + body))
		} else {
			conn.Write([]byte(other))
		}
	})
	return PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Banner: "HTTP/1.1 200 OK", Service: "http"}
}

const notFound = "HTTP/1.1 404 Not Found\r\n\r\nnothing"

func TestExposedFilesNeedTheirOwnContent(t *testing.T) {
	site := serveHTTP(t, map[string]string{
		"/.git/HEAD":     "ref: refs/heads/main\n",
		"/.env":          "APP_ENV=production\nDB_PASSWORD=hunter2\n",
		"/server-status": "<html><title>Apache Server Status for lab</title></html>",
	}, notFound)
	equal(t, severityAndText(findExposedFiles(site, second)), [][2]string{
		{"high", exposedFiles[0].text}, {"high", exposedFiles[1].text}, {"medium", exposedFiles[2].text}})

	// A server that answers every path with the same page has none of the files.
	page := "<!doctype html><html><title>App</title>ref: refs/ PHP Version Bud1\nAPP_ENV=x\n</html>"
	catchAll := serveHTTP(t, nil, "HTTP/1.1 200 OK\r\n\r\n"+page)
	equal(t, len(findExposedFiles(catchAll, second)), 0)
	info := serveHTTP(t, map[string]string{"/phpinfo.php": "<html><title>PHP 8.3.1 - phpinfo()</title></html>"}, notFound)
	equal(t, len(findExposedFiles(info, second)), 1)
	equal(t, len(findExposedFiles(serveHTTP(t, nil, notFound), second)), 0)
	chunked := serveHTTP(t, map[string]string{"/.git/HEAD": "15\r\nref: refs/heads/main\n\r\n0\r\n\r\n"}, notFound)
	equal(t, len(findExposedFiles(chunked, second)), 1)
}

func textService(t *testing.T, service string, answers map[string]string) PortResult {
	port := serve(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if greeting, ok := answers[""]; ok {
			conn.Write([]byte(greeting))
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			conn.Write([]byte(answers[strings.TrimSpace(line)]))
		}
	})
	return PortResult{Host: "127.0.0.1", Address: "127.0.0.1", Port: port, State: "open", Service: service}
}

func TestServicesSayWhetherTheyAreOpen(t *testing.T) {
	severity := func(result PortResult) string {
		if note := checkAccess(result, second); note != nil {
			return note.Severity + ": " + note.Text
		}
		return ""
	}
	has(t, severity(textService(t, "redis", map[string]string{"PING": "+PONG\r\n"})), "high: Redis answers without a password")
	has(t, severity(textService(t, "redis", map[string]string{"PING": "-NOAUTH Authentication required.\r\n"})), "low: Redis asks for authentication")
	equal(t, severity(textService(t, "redis", map[string]string{"PING": "garbage\r\n"})), "")
	has(t, severity(textService(t, "memcached", map[string]string{"version": "VERSION 1.6.21\x1b[31m\r\n"})), "(version 1.6.21[31m)")

	elastic := serveHTTP(t, map[string]string{"/": `{"name":"n1","cluster_name":"lab"}`}, notFound)
	elastic.Service = "elasticsearch"
	has(t, severity(elastic), "high: Elasticsearch answers without authentication")
	locked := serveHTTP(t, nil, "HTTP/1.1 401 Unauthorized\r\n\r\n")
	locked.Service = "elasticsearch"
	has(t, severity(locked), "low: Elasticsearch asks for authentication")
	docker := serveHTTP(t, map[string]string{"/version": `{"ApiVersion":"1.43"}`}, notFound)
	docker.Service = "docker"
	has(t, severity(docker), "high: the Docker API answers")
	guarded := serveHTTP(t, nil, "HTTP/1.1 401 Unauthorized\r\n\r\n")
	guarded.Service = "docker"
	has(t, severity(guarded), "low: The Docker API asks for authentication")
	other := serveHTTP(t, nil, notFound)
	other.Service = "couchdb"
	equal(t, severity(other), "")
	secure := textService(t, "redis", map[string]string{"PING": "+PONG\r\n"})
	secure.TLS = "TLSv1.3"
	equal(t, severity(secure), "")
}

func TestAnonymousFTP(t *testing.T) {
	open := textService(t, "ftp", map[string]string{"": "220-Welcome\r\n220 ready\r\n",
		"USER anonymous": "331 send your e-mail\r\n", "PASS anonymous@": "230 logged in\r\n"})
	equal(t, ftpAnonymous(open, second), true)
	closed := textService(t, "ftp", map[string]string{"": "220 ready\r\n",
		"USER anonymous": "331 password\r\n", "PASS anonymous@": "530 login incorrect\r\n"})
	equal(t, ftpAnonymous(closed, second), false)
	refused := textService(t, "ftp", map[string]string{"": "220 ready\r\n", "USER anonymous": "530 no anonymous\r\n"})
	equal(t, ftpAnonymous(refused, second), false)
	equal(t, ftpAnonymous(textService(t, "ftp", map[string]string{"": "SSH-2.0-x\r\n"}), second), false)
	open.Port = closedPort(t)
	equal(t, ftpAnonymous(open, second), false)
}

func TestHeadersAndCookies(t *testing.T) {
	html := "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
	_, findings := describePage(html+"Set-Cookie: sid=1; Path=/\r\nSet-Cookie: theme=dark; HttpOnly; Secure\r\n\r\n", true)
	equal(t, findings, [][2]string{{"low", hstsFinding},
		{"info", "missing security headers: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options"},
		{"low", "cookies set without protection: sid (no HttpOnly, no Secure)"}})
	_, findings = describePage(html+"X-Frame-Options: DENY\r\nSet-Cookie: mode=insecure; httponly\r\n\r\n", true)
	equal(t, findings[2], [2]string{"low", "cookies set without protection: mode (no Secure)"})
	// A flag counts only as an attribute of its own, not as part of a path or domain.
	_, findings = describePage(html+"X-Frame-Options: DENY\r\nSet-Cookie: sid=1; Path=/secure/httponly\r\n\r\n", true)
	equal(t, findings[2], [2]string{"low", "cookies set without protection: sid (no HttpOnly, no Secure)"})
	good := html + "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n" +
		"Set-Cookie: sid=1; HttpOnly\r\n\r\n"
	_, findings = describePage(good, false) // over plain HTTP the Secure flag is not asked for
	equal(t, len(findings), 0)
	// Answers a browser does not render as a page are left alone.
	_, findings = describePage("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}", false)
	equal(t, len(findings), 0)
	_, findings = describePage("HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n", false)
	equal(t, len(findings), 0)
	_, findings = describePage("HTTP/1.1 200 OK\r\n\r\n<title>Index of /backup</title>", false)
	equal(t, findings, [][2]string{{"low", "directory listing is on; the files of the folder are shown to anyone"}})
}

func TestAnAnswerReplacesTheGuessFromThePortNumber(t *testing.T) {
	redis := textService(t, "redis", map[string]string{"PING": "+PONG\r\n"})
	silent := textService(t, "mongodb", nil)
	results := []PortResult{redis, silent}
	extra, judged := runChecks(nil, results, second, 4)
	notes := withoutGuesses(collectNotes(results, nil, extra, nil), results, judged)
	equal(t, severityAndText(notes), [][2]string{
		{"high", "Redis answers without a password; its data can be read and changed"},
		{"medium", serviceNotes["mongodb"][1]}})
}

func TestChecksRunInAScanAndNotWithQuick(t *testing.T) {
	site := serveHTTP(t, map[string]string{"/": "<title>Lab</title>", "/.env": "DB_PASSWORD=hunter2\n"}, notFound)
	noThirdParties(t)
	code, out, _ := cli(t, "127.0.0.1", "-p", itoa(site.Port), "--no-lookup", "--fail-on", "high")
	equal(t, code, exitFindings)
	has(t, out, "/.env is served")
	_, out, _ = cli(t, "127.0.0.1", "-p", itoa(site.Port), "--quick")
	hasNot(t, out, ".env")
}
