package main

import (
	"bufio"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Checks that run on the open ports and confirm what a port number only suggests: a
// service that lets anyone in, and files a web server should not hand out. Every check
// only reads. None of them logs in with a guessed password, writes data or changes a setting.

type httpCheck struct {
	path           string
	marker         *regexp.Regexp // found in the body of a 200 answer
	plain          bool           // the file is never HTML, so an HTML answer is an error page
	severity, text string
}

// Files that are served by mistake. A match needs HTTP 200 and text specific to the
// file, because many servers answer 200 with an error page for any path.
var exposedFiles = []httpCheck{
	{"/.git/HEAD", regexp.MustCompile(`(?m)^ref: refs/|^[0-9a-f]{40}\s*$`), true, "high",
		"the Git repository is served at /.git/; the source code and its history can be downloaded"},
	{"/.env", regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=\S`), true, "high",
		"/.env is served; such a file usually holds passwords and API keys"},
	{"/server-status", regexp.MustCompile(`Apache Server Status`), false, "medium",
		"/server-status is public; it shows the requests and addresses of other visitors"},
	{"/phpinfo.php", regexp.MustCompile(`<title>[^<]*phpinfo\(\)`), false, "medium",
		"/phpinfo.php is public; it shows the server configuration and environment"},
	{"/.DS_Store", regexp.MustCompile(`Bud1`), true, "low",
		"/.DS_Store is served; it lists the file names of the folder"},
}

// Service name -> a page that only an open API answers, and what that means.
var openAPIs = map[string]httpCheck{
	"elasticsearch": {"/", regexp.MustCompile(`"cluster_name"`), false, "high",
		"Elasticsearch answers without authentication; its data can be read and deleted"},
	"docker": {"/version", regexp.MustCompile(`"ApiVersion"`), false, "high",
		"the Docker API answers without authentication; anyone who reaches it has root on the host"},
	"couchdb": {"/_all_dbs", regexp.MustCompile(`(?m)^\[`), false, "high",
		"CouchDB lists its databases without authentication"},
	"etcd": {"/version", regexp.MustCompile(`"etcdserver"`), false, "high",
		"etcd answers without a client certificate; it often holds the secrets of a cluster"},
}

var apiNames = map[string]string{"elasticsearch": "Elasticsearch", "docker": "The Docker API",
	"couchdb": "CouchDB", "etcd": "etcd"}

var (
	deniedStatus = regexp.MustCompile(`^HTTP/1\.[01] 40[13]\b`)
	htmlPage     = regexp.MustCompile(`(?i)<html|<!doctype`)
	ftpReply     = regexp.MustCompile(`^(\d{3}) `) // the last line of a reply has a space after the code
)

func portNote(result PortResult, severity, text string) Note {
	return Note{result.Address, fmt.Sprintf("%d/tcp", result.Port), severity, text}
}

func protected(result PortResult, name string) *Note {
	note := portNote(result, "low", name+" asks for authentication, but should not be reachable from untrusted networks")
	return &note
}

// httpGet returns the status line with headers, and the body, of one GET request.
func httpGet(result PortResult, path string, timeout time.Duration) (head, body string) {
	response := fetchPage(Target{result.Host, result.Address}, result.Port, result.TLS != "", path, timeout)
	head, body, _ = strings.Cut(response, "\r\n\r\n")
	return head, body
}

func (check httpCheck) found(head, body string) bool {
	return okStatus.MatchString(head) && check.marker.MatchString(body) && !(check.plain && htmlPage.MatchString(body))
}

// findExposedFiles asks a web server for the files in exposedFiles.
func findExposedFiles(result PortResult, timeout time.Duration) []Note {
	var notes []Note
	for _, check := range exposedFiles {
		if check.found(httpGet(result, check.path, timeout)) {
			notes = append(notes, portNote(result, check.severity, check.text))
		}
	}
	return notes
}

// checkAccess asks a service whether it lets anyone in. It returns nil when the answer
// does not say, and then the finding that comes from the port number stays.
func checkAccess(result PortResult, timeout time.Duration) *Note {
	open := func(text string) *Note {
		note := portNote(result, "high", text)
		return &note
	}
	if check, ok := openAPIs[result.Service]; ok {
		head, body := httpGet(result, check.path, timeout)
		if check.found(head, body) {
			return open(check.text)
		}
		if deniedStatus.MatchString(head) {
			return protected(result, apiNames[result.Service])
		}
		return nil
	}
	if result.TLS != "" {
		return nil // the text protocols below are spoken in the clear
	}
	switch result.Service {
	case "redis":
		reply := string(tcpExchange(result.Address, result.Port, []byte("PING\r\n"), timeout))
		if strings.HasPrefix(reply, "+PONG") {
			return open("Redis answers without a password; its data can be read and changed")
		}
		if strings.HasPrefix(reply, "-NOAUTH") || strings.HasPrefix(reply, "-DENIED") {
			return protected(result, "Redis")
		}
	case "memcached":
		reply := string(tcpExchange(result.Address, result.Port, []byte("version\r\n"), timeout))
		if strings.HasPrefix(reply, "VERSION ") {
			return open("memcached answers without authentication (version " + safe(reply[len("VERSION "):], 40) + ")")
		}
	}
	return nil
}

// ftpAnonymous reports whether an FTP server lets the user "anonymous" in, which is the
// public account of the protocol and not a guessed password.
func ftpAnonymous(result PortResult, timeout time.Duration) bool {
	conn, err := dialTCP(endpoint(result.Address, result.Port), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 4096)
	reply := func() string { // the code of the next reply, which may span lines
		for i := 0; i < bannerLines; i++ {
			conn.SetDeadline(time.Now().Add(timeout))
			line, err := reader.ReadString('\n')
			if found := ftpReply.FindStringSubmatch(line); found != nil {
				return found[1]
			}
			if err != nil {
				break
			}
		}
		return ""
	}
	if reply() != "220" {
		return false
	}
	fmt.Fprint(conn, "USER anonymous\r\n")
	code := reply()
	if code == "331" {
		fmt.Fprint(conn, "PASS anonymous@\r\n")
		code = reply()
	}
	fmt.Fprint(conn, "QUIT\r\n")
	return code == "230"
}

// runChecks runs the checks above on the open ports. `judged` holds the ports where a
// service said for itself whether it is open, which replaces the guess from the port number.
func runChecks(stop <-chan struct{}, results []PortResult, timeout time.Duration, concurrency int) (notes []Note, judged map[portKey]bool) {
	type outcome struct {
		notes  []Note
		judged bool
	}
	var jobs []func() outcome
	var ports []portKey
	add := func(result PortResult, job func() outcome) {
		jobs = append(jobs, job)
		ports = append(ports, portKey{result.Address, result.Port})
	}
	for _, result := range results {
		if result.State != "open" {
			continue
		}
		result := result
		if strings.HasPrefix(result.Banner, "HTTP/") {
			add(result, func() outcome { return outcome{findExposedFiles(result, timeout), false} })
			add(result, func() outcome { return outcome{webChecks(result, timeout), false} })
		}
		if _, api := openAPIs[result.Service]; api || result.Service == "redis" || result.Service == "memcached" {
			add(result, func() outcome {
				if note := checkAccess(result, timeout); note != nil {
					return outcome{[]Note{*note}, true}
				}
				return outcome{}
			})
		}
		if result.Service == "ftp" && result.TLS == "" {
			add(result, func() outcome {
				if ftpAnonymous(result, timeout) {
					return outcome{[]Note{portNote(result, "medium", "FTP lets anyone log in as anonymous")}, false}
				}
				return outcome{}
			})
		}
	}
	found := make([]outcome, len(jobs))
	limited(stop, len(jobs), concurrency, func(index int) { found[index] = jobs[index]() })
	judged = map[portKey]bool{}
	for index, result := range found {
		notes = append(notes, result.notes...)
		if result.judged {
			judged[ports[index]] = true
		}
	}
	return notes, judged
}

// withoutGuesses drops the finding that comes from the port number alone on the ports
// where the service has answered the question itself.
func withoutGuesses(notes []Note, results []PortResult, judged map[portKey]bool) []Note {
	guess := map[Note]bool{}
	for _, result := range results {
		if entry, ok := serviceNotes[result.Service]; ok && judged[portKey{result.Address, result.Port}] {
			guess[portNote(result, entry[0], entry[1])] = true
		}
	}
	kept := []Note{}
	for _, note := range notes {
		if !guess[note] {
			kept = append(kept, note)
		}
	}
	return kept
}
