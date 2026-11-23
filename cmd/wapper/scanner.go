package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	passiveWait = 500 * time.Millisecond // how long to wait for a service that speaks first
	maxBanner   = 120
	minBanner   = 4 // shorter fragments are almost always binary protocol noise
	retryShare  = 5 // a host is retried when at most one in this many of its ports is silent
	// Every checked port stays in memory for the report, about 130 bytes each. This is a
	// full scan of a /24, and about 2 GB.
	maxProbes = 1 << 24
)

var (
	httpProbe = []byte("HEAD / HTTP/1.0\r\n\r\n")
	tlsPorts  = map[int]bool{443: true, 465: true, 636: true, 990: true, 993: true, 995: true,
		4443: true, 5986: true, 6443: true, 8443: true, 8883: true, 10443: true}
	discoveryPorts = []int{22, 80, 443, 445, 3389} // an answer of any kind shows the host is up
	tlsVersions    = map[uint16]string{tls.VersionTLS10: "TLSv1", tls.VersionTLS11: "TLSv1.1",
		tls.VersionTLS12: "TLSv1.2", tls.VersionTLS13: "TLSv1.3"}
)

// PortResult is what the scan learned about one port.
type PortResult struct {
	Host    string
	Address string
	Port    int
	State   string // "open", "closed" or "filtered"
	Service string
	Banner  string
	TLS     string // negotiated protocol version, empty when the port does not speak TLS
	Cert    *Certificate
	HTTP    string // page title, redirect and software of a web server
}

// rawPrint is true for the ports where a printer prints whatever it receives (JetDirect),
// so nothing is ever written to them.
func rawPrint(port int) bool { return port >= 9100 && port <= 9107 }

func nil2ctx() context.Context { return context.Background() }

func printable(r rune) bool { return unicode.IsPrint(r) && r != unicode.ReplacementChar }

func cut(text string, limit int) string {
	runes := []rune(text)
	if len(runes) > limit {
		return string(runes[:limit])
	}
	return text
}

// safe drops control characters, so text from a server cannot inject terminal escapes.
func safe(text string, limit int) string {
	kept := strings.Map(func(r rune) rune {
		if printable(r) {
			return r
		}
		return -1
	}, strings.ToValidUTF8(text, ""))
	return cut(strings.TrimSpace(kept), limit)
}

// firstRun returns the first printable run of a line, so binary framing around text is dropped.
func firstRun(line string) string {
	runes := []rune(line)
	start := 0
	for start < len(runes) && !printable(runes[start]) {
		start++
	}
	end := start
	for end < len(runes) && printable(runes[end]) {
		end++
	}
	return strings.TrimSpace(string(runes[start:end]))
}

// cleanBanner reduces a raw response to one printable line.
func cleanBanner(data []byte) string {
	text := strings.ToValidUTF8(string(data), string(unicode.ReplacementChar))
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = firstRun(lines[i])
	}
	for i, line := range lines {
		if len([]rune(line)) < minBanner {
			continue
		}
		banner := line
		if strings.HasPrefix(banner, "HTTP/") {
			for _, header := range lines[i+1:] {
				if header == "" {
					break // end of the response headers
				}
				if strings.HasPrefix(strings.ToLower(header), "server:") {
					banner += " | " + strings.TrimSpace(header[len("server:"):])
					break
				}
			}
		}
		return cut(banner, maxBanner)
	}
	return ""
}

func endpoint(address string, port int) string {
	return net.JoinHostPort(address, strconv.Itoa(port))
}

// readSome returns whatever arrives first, or nothing after the wait.
func readSome(conn net.Conn, wait time.Duration) []byte {
	buffer := make([]byte, 1024)
	conn.SetReadDeadline(time.Now().Add(wait))
	n, _ := conn.Read(buffer)
	return buffer[:n]
}

// readResponse reads until the peer closes, the limit is reached or the wait runs out.
func readResponse(conn net.Conn, wait time.Duration) []byte {
	conn.SetReadDeadline(time.Now().Add(wait))
	data, _ := io.ReadAll(io.LimitReader(conn, 65536))
	return data
}

var tlsConfigBase = func() *tls.Config {
	// Accept any certificate and old protocol versions: the goal is to look, not to trust.
	var suites []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, suite.ID)
	}
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: suites}
}()

type tlsReply struct {
	version  string
	response []byte
	cert     *Certificate
}

// tlsRequest sends a request over TLS and returns the protocol version, the response and
// the certificate, or nil when the port does not speak TLS.
func tlsRequest(target Target, port int, request []byte, timeout time.Duration) *tlsReply {
	reply, _ := tlsHandshake(target, port, request, timeout)
	return reply
}

// tlsHandshake is tlsRequest that also says why a handshake failed.
func tlsHandshake(target Target, port int, request []byte, timeout time.Duration) (*tlsReply, error) {
	config := tlsConfigBase.Clone()
	if net.ParseIP(target.Name) == nil {
		config.ServerName = target.Name
	}
	raw, err := dialTCP(endpoint(target.Address, port), timeout)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, config)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if err := conn.Handshake(); err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	state := conn.ConnectionState()
	reply := &tlsReply{version: tlsVersions[state.Version]}
	if reply.version == "" {
		reply.version = "TLS"
	}
	if len(state.PeerCertificates) > 0 {
		// A name check only makes sense when the user scanned a name and not an address.
		reply.cert = describeCertificate(state.PeerCertificates[0], config.ServerName)
	}
	conn.SetWriteDeadline(time.Now().Add(timeout))
	conn.Write(request)
	reply.response = readResponse(conn, timeout)
	return reply, nil
}

// grabBanner waits for the service to speak first, then falls back to an HTTP probe.
func grabBanner(conn net.Conn, timeout time.Duration) string {
	wait := passiveWait
	if timeout < wait {
		wait = timeout
	}
	data := readSome(conn, wait)
	if len(data) == 0 {
		conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(httpProbe); err != nil {
			return ""
		}
		data = readSome(conn, timeout)
	}
	return cleanBanner(data)
}

func scanPort(target Target, port int, timeout time.Duration, banners bool) PortResult {
	result := PortResult{Host: target.Name, Address: target.Address, Port: port}
	finish := func(state string) PortResult {
		result.State = state
		result.Service = identify(port, result.Banner, result.TLS)
		return result
	}
	conn, err := dialTCP(endpoint(target.Address, port), timeout)
	if err != nil {
		if isRefused(err) {
			return finish("closed")
		}
		return finish("filtered")
	}
	defer conn.Close()
	// A local scan can connect a socket to itself when the kernel picks the scanned port
	// as the source port. Nothing is listening in that case.
	if conn.LocalAddr().String() == conn.RemoteAddr().String() {
		return finish("closed")
	}
	if !banners || rawPrint(port) {
		return finish("open")
	}
	if !tlsPorts[port] {
		result.Banner = grabBanner(conn, timeout)
	}
	// A silent port or an HTTP 400 often means the service expects TLS.
	if result.Banner == "" || strings.HasPrefix(result.Banner, "HTTP/") && strings.Contains(result.Banner, " 400 ") {
		// The first connection is done. Closing it now matters for servers that take one
		// client at a time, which would leave the next connection waiting.
		conn.Close()
		secure, err := tlsHandshake(target, port, httpProbe, timeout)
		if secure != nil {
			result.TLS, result.Banner, result.Cert = secure.version, cleanBanner(secure.response), secure.cert
		} else {
			// The server may speak a version the TLS library does not, such as SSL 3.0.
			if tlsPorts[port] || looksLikeTLS(err) {
				result.TLS = legacyTLSVersion(target, port, timeout)
			}
			if tlsPorts[port] && result.TLS == "" {
				if plain, err := dialTCP(endpoint(target.Address, port), timeout); err == nil {
					result.Banner = grabBanner(plain, timeout)
					plain.Close()
				}
			}
		}
	}
	return finish("open")
}

// ScanOptions holds what every scan needs.
type ScanOptions struct {
	Timeout     time.Duration
	Concurrency int
	Banners     bool
	Progress    func(done int)  // called with the number of ports finished so far
	Stop        <-chan struct{} // closed on Ctrl+C: no new checks start after that
	Shuffle     bool            // probe the ports in a random order
	MaxRate     int             // at most this many probes a second, 0 for no limit
}

// stopped reports whether the stop channel is closed. A nil channel never is.
func stopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

func sortResults(results []PortResult, targets []Target) {
	order := map[string]int{}
	for index, target := range targets {
		order[target.Address] = index
	}
	sort.SliceStable(results, func(a, b int) bool {
		if order[results[a].Address] != order[results[b].Address] {
			return order[results[a].Address] < order[results[b].Address]
		}
		return results[a].Port < results[b].Port
	})
}

type scanJob struct {
	target Target
	port   int
}

// scan checks every port on every target with a fixed number of workers.
func scan(targets []Target, ports []int, options ScanOptions) []PortResult {
	count := len(targets) * len(ports)
	order := make([]int, count)
	for index := range order {
		order[index] = index
	}
	if options.Shuffle {
		shuffle(order)
	}
	results := scanJobs(count, func(index int) scanJob {
		at := order[index]
		return scanJob{targets[at/len(ports)], ports[at%len(ports)]}
	}, options)
	sortResults(results, targets)
	return results
}

// retryFiltered checks again the ports that gave no answer, because a packet lost on the
// way looks exactly like a firewall. A host where a large share of the ports is silent is
// behind a filter, and asking again would only double the time, so it is left alone.
func retryFiltered(results []PortResult, targets []Target, options ScanOptions, retries int) []PortResult {
	options.Progress = nil
	for attempt := 0; attempt < retries && !stopped(options.Stop); attempt++ {
		scanned, silent := map[string]int{}, map[string]int{}
		for _, result := range results {
			scanned[result.Address]++
			if result.State == "filtered" {
				silent[result.Address]++
			}
		}
		var again []scanJob
		at := map[portKey]int{}
		for index, result := range results {
			// With only a few ports there is no share to judge by, so they are asked again.
			few := scanned[result.Address] < retryShare
			if result.State == "filtered" && (few || silent[result.Address]*retryShare <= scanned[result.Address]) {
				at[portKey{result.Address, result.Port}] = index
				again = append(again, scanJob{Target{result.Host, result.Address}, result.Port})
			}
		}
		if len(again) == 0 {
			break
		}
		for _, result := range scanJobs(len(again), func(index int) scanJob { return again[index] }, options) {
			results[at[portKey{result.Address, result.Port}]] = result
		}
	}
	return results
}

// scanJobs runs `count` checks with a fixed number of workers, in no particular order.
// The checks are made one at a time by `at`, so no list of them is held in memory. Once
// options.Stop is closed no new check starts, the checks under way finish, and only the
// ports that were checked are returned.
func scanJobs(count int, at func(index int) scanJob, options ScanOptions) []PortResult {
	type job = scanJob
	workers := options.Concurrency
	if workers > count {
		workers = count
	}
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan job, workers)
	results := make([]PortResult, 0, count)
	var lock sync.Mutex
	var group sync.WaitGroup
	var done atomic.Int64
	wait, stopGate := rateGate(options.MaxRate, options.Stop)
	defer stopGate()
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := range jobs {
				if stopped(options.Stop) {
					continue // a check that was queued but had not started
				}
				wait() // keep the probes under --max-rate
				if stopped(options.Stop) {
					continue
				}
				result := scanPort(j.target, j.port, options.Timeout, options.Banners)
				lock.Lock()
				results = append(results, result)
				lock.Unlock()
				if count := done.Add(1); options.Progress != nil && !stopped(options.Stop) {
					options.Progress(int(count))
				}
			}
		}()
	}
	for index := 0; index < count && !stopped(options.Stop); index++ {
		select {
		case jobs <- at(index):
		case <-options.Stop:
		}
	}
	close(jobs)
	group.Wait()
	return results
}

// isUp reports whether a host answers a ping, or accepts or refuses one of a few connections.
func isUp(target Target, timeout time.Duration) bool {
	answers := make(chan bool, len(discoveryPorts)+1)
	go func() { answers <- ping(target.Address, timeout) }()
	for _, port := range discoveryPorts {
		go func(port int) {
			answers <- scanPort(target, port, timeout, false).State != "filtered"
		}(port)
	}
	up := false
	for i := 0; i <= len(discoveryPorts); i++ {
		if <-answers {
			up = true
		}
	}
	return up
}

// limited runs the jobs with at most `limit` of them at a time. Once `stop` is closed no
// new job starts, and it returns when the jobs under way have finished.
func limited(stop <-chan struct{}, count, limit int, job func(index int)) {
	if limit < 1 {
		limit = 1
	}
	slots := make(chan struct{}, limit)
	var group sync.WaitGroup
	for index := 0; index < count; index++ {
		select {
		case slots <- struct{}{}:
		case <-stop:
		}
		if stopped(stop) { // also when both cases above were ready
			break
		}
		group.Add(1)
		go func(index int) {
			defer group.Done()
			job(index)
			<-slots
		}(index)
	}
	group.Wait()
}

// discover returns the targets that are up, in their original order.
func discover(stop <-chan struct{}, targets []Target, timeout time.Duration, concurrency int) []Target {
	up := make([]bool, len(targets))
	limited(stop, len(targets), concurrency/(len(discoveryPorts)+1), func(index int) {
		up[index] = isUp(targets[index], timeout)
	})
	var alive []Target
	for index, target := range targets {
		if up[index] {
			alive = append(alive, target)
		}
	}
	return alive
}
