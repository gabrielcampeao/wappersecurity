// wapper is a TCP port scanner with SSH, TLS, VPN, web, hosting and CVE detection.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	version   = "0.7.0"
	fastPorts = 20
	logoArt   = `
 _      ______ _____  ____  ___  _____
| | /| / / __ ` + "`" + `/ __ \/ __ \/ _ \/ ___/
| |/ |/ / /_/ / /_/ / /_/ /  __/ /
|__/|__/\__,_/ .___/ .___/\___/_/
            /_/   /_/
`
	quickStart = `Commands:
  wapper 192.168.1.10                     scan the 100 most common ports
  wapper 192.168.1.0/24 -F                scan the top 20 ports of a network
  wapper example.com -p 22,80,8000-8100   scan chosen ports and ranges
  wapper 10.0.0.5 -p- -T4                 scan all 65535 ports, faster
  wapper 10.0.0.5 -p- --quick             only find open ports, no detection
  wapper -iL targets.txt --json -o r.json scan a list and save a JSON report
  wapper -h                               show every option

SSH, TLS, VPN, web, hosting provider and CVE detection run on their own for every scan.
`
	notice = "Scan only systems you own or have written permission to test."
	usage  = "usage: wapper [options] target [target ...]"
	help   = usage + `

Asynchronous TCP port scanner. Every scan also grabs banners, audits SSH and TLS,
looks at web pages and their headers, checks for exposed files and services
without authentication, detects VPN services, names the hosting provider and
looks up known CVEs, unless --quick is given.

positional arguments:
  targets               IP address, range such as 10.0.0.1-50, CIDR block or
                        host name

options:
  -h, --help            show this help message and exit
  -iL FILE              read targets from FILE
  --scope FILE          refuse to scan any target that FILE does not list, to
                        keep a scan inside an authorized engagement
  --exclude LIST        leave out these targets, separated by commas
  -4                    resolve host names to IPv4 only
  -6                    resolve host names to IPv6 only
  -p PORTS, --ports PORTS
                        ports to scan, for example "22,80,8000-8100", or "-p-"
                        for all
  -F, --fast            scan only the 20 most common ports
  --top N               scan the N most common ports (default: 100)
  -T 0-5                timing template, from 0 (slow and quiet) to 5 (fast and
                        noisy) (default: 3)
  -t TIMEOUT, --timeout TIMEOUT
                        seconds to wait for each connection (default: 1.5, set
                        by -T)
  -c CONCURRENCY, --concurrency CONCURRENCY
                        simultaneous connections (default: 256, set by -T)
  --retries N           ask silent ports again N times, to tell a lost packet
                        from a firewall (default: 1, set by -T)
  --sequential          probe the ports in order; by default the order is random
  --max-rate N          start at most N probes a second (default: no limit)
  --user-agent STRING   the User-Agent header to send (default: wapper/VERSION)
  --ssh-banner STRING   the SSH client string to send, after "SSH-2.0-"
                        (default: wapper_VERSION)
  --proxy URL           reach the targets through a SOCKS5 proxy, for example
                        socks5://proxy:1080 (TCP only; UDP probes are skipped)
  --activity-log FILE   append a line to FILE for every connection, as a record
                        of what was touched and when
  --handoff DIR         write a Metasploit resource script and target lists for
                        NetExec, nuclei and ffuf into the existing directory DIR
  --vpn                 also scan the usual VPN ports (VPN detection itself
                        always runs)
  --quick               only find open ports: no banners and no SSH, TLS, VPN,
                        web, hosting or CVE detection
  -Pn                   scan every host, also those that look down (discovery
                        runs for two or more hosts)
  --no-lookup           send nothing to third parties: no reverse DNS, no
                        address registry (RDAP) and no CVE database
  --osint               also read the domain registration (registrar, owner)
                        and write OSINT handoff (GHunt, Sherlock, theHarvester)
  --all                 also list closed and filtered ports
  --json                print the report as JSON
  -o FILE, --output FILE
                        write the report to FILE. A name that ends in .json,
                        .html or .xml (nmap format) chooses that format
  --diff FILE           compare with an earlier JSON report and list what
                        changed
  --fail-on SEVERITY    exit with 3 when a finding is at least this severe:
                        high, medium, low or info
  -q, --quiet           do not print the logo
  --version             show the version and exit

` + notice + "\n"
)

type timing struct {
	timeout     float64
	concurrency int
	retries     int
}

// -T level -> seconds to wait for each connection, simultaneous connections and how often
// a silent port is asked again, as in nmap: 0 is the slowest and quietest, 3 the default,
// 5 the most aggressive.
var timings = []timing{{10, 1, 2}, {5, 16, 2}, {3, 64, 1}, {1.5, 256, 1}, {1, 512, 0}, {0.5, 1024, 0}}

const (
	exitFindings    = 3   // --fail-on found something at or above the chosen severity
	exitInterrupted = 130 // Ctrl+C, as a shell reports a process stopped by SIGINT
)

type options struct {
	targets                       []string
	targetFile, ports, output     string
	network                       string // "ip", "ip4" or "ip6"
	top, timing, concurrency      int
	timeout                       float64
	fast, vpn, quick, noDiscovery bool
	noLookup, all, json, quiet    bool
	showVersion, showHelp         bool
	topGiven, family4, family6    bool
	exclude, failOn, diff         string
	retries                       int // -1 until set, then how often silent ports are asked again
	userAgent, sshBanner, scope   string
	proxy, activityLog, handoff   string
	sequential                    bool // probe the ports in order, not at random
	osint                         bool // look up the domain registration and write OSINT handoff
	maxRate                       int  // probes a second, 0 for no limit
}

var valueOptions = map[string]string{"-p": "ports", "--ports": "ports", "--top": "top", "-T": "timing",
	"-t": "timeout", "--timeout": "timeout", "-c": "concurrency", "--concurrency": "concurrency",
	"-o": "output", "--output": "output", "-iL": "file", "--exclude": "exclude",
	"--retries": "retries", "--fail-on": "fail-on", "--diff": "diff",
	"--user-agent": "user-agent", "--ssh-banner": "ssh-banner", "--max-rate": "max-rate", "--scope": "scope",
	"--proxy": "proxy", "--activity-log": "activity-log", "--handoff": "handoff"}

func parseArgs(args []string) (*options, error) {
	o := &options{top: len(commonPorts), timing: 3, network: "ip", retries: -1}
	flags := map[string]*bool{"-F": &o.fast, "--fast": &o.fast, "--vpn": &o.vpn, "--quick": &o.quick,
		"-Pn": &o.noDiscovery, "--no-lookup": &o.noLookup, "--all": &o.all, "--json": &o.json,
		"-q": &o.quiet, "--quiet": &o.quiet, "--version": &o.showVersion, "-h": &o.showHelp,
		"--help": &o.showHelp, "-4": &o.family4, "-6": &o.family6, "--sequential": &o.sequential, "--osint": &o.osint}
	set := func(name, value string) error {
		var err error
		switch valueOptions[name] {
		case "ports":
			o.ports = value
			if value == "" {
				return fmt.Errorf("argument -p/--ports: expected a port specification")
			}
		case "top":
			o.topGiven = true
			if o.top, err = strconv.Atoi(value); err != nil {
				return fmt.Errorf("argument --top: invalid int value: %q", value)
			}
		case "timing":
			if o.timing, err = strconv.Atoi(value); err != nil || o.timing < 0 || o.timing >= len(timings) {
				return fmt.Errorf("argument -T: invalid choice: %q (choose from 0 to 5)", value)
			}
		case "timeout":
			// !(x >= ...) also rejects NaN
			if o.timeout, err = strconv.ParseFloat(value, 64); err != nil || !(o.timeout >= 0.001) || o.timeout > 3600 {
				return fmt.Errorf("argument -t/--timeout: must be a number of seconds from 0.001 to 3600: %q", value)
			}
		case "concurrency":
			if o.concurrency, err = strconv.Atoi(value); err != nil || o.concurrency < 1 || o.concurrency > 65535 {
				return fmt.Errorf("argument -c/--concurrency: must be a whole number from 1 to 65535: %q", value)
			}
		case "exclude":
			o.exclude = value
		case "diff":
			o.diff = value
		case "retries":
			if o.retries, err = strconv.Atoi(value); err != nil || o.retries < 0 || o.retries > 10 {
				return fmt.Errorf("argument --retries: must be a whole number from 0 to 10: %q", value)
			}
		case "fail-on":
			if o.failOn = value; severityRank(value) >= len(severities) {
				return fmt.Errorf("argument --fail-on: invalid choice: %q (choose from %s)", value, strings.Join(severities, ", "))
			}
		case "output":
			o.output = value
		case "file":
			o.targetFile = value
		case "user-agent":
			if o.userAgent = value; strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("argument --user-agent: must not contain a line break")
			}
		case "ssh-banner":
			if o.sshBanner = value; value == "" || strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("argument --ssh-banner: must be a non-empty string without a line break")
			}
		case "max-rate":
			if o.maxRate, err = strconv.Atoi(value); err != nil || o.maxRate < 1 || o.maxRate > 1000000 {
				return fmt.Errorf("argument --max-rate: must be a whole number of probes a second, from 1: %q", value)
			}
		case "scope":
			o.scope = value
		case "proxy":
			o.proxy = value
		case "activity-log":
			o.activityLog = value
		case "handoff":
			o.handoff = value
		}
		return nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			o.targets = append(o.targets, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			o.targets = append(o.targets, arg)
			continue
		}
		if flag, ok := flags[arg]; ok {
			*flag = true
			continue
		}
		name, value, attached := arg, "", false
		if strings.HasPrefix(arg, "--") {
			name, value, attached = strings.Cut(arg, "=")
		} else if _, ok := valueOptions[arg]; !ok && len(arg) > 2 {
			name, value, attached = arg[:2], strings.TrimPrefix(arg[2:], "="), true // "-p80", "-p-", "-T4", "-o=x"
		}
		if _, ok := valueOptions[name]; !ok {
			return nil, fmt.Errorf("unrecognized argument: %s", arg)
		}
		if !attached {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("argument %s: expected one argument", name)
			}
			i++
			value = args[i]
		}
		if err := set(name, value); err != nil {
			return nil, err
		}
	}
	chosen := 0
	for _, given := range []bool{o.ports != "", o.fast, o.topGiven} {
		if given {
			chosen++
		}
	}
	switch {
	case chosen > 1:
		return nil, errors.New("-p, -F and --top cannot be combined")
	case o.family4 && o.family6:
		return nil, errors.New("-4 and -6 cannot be combined")
	case o.vpn && o.quick:
		return nil, errors.New("--vpn needs banners, so it cannot be combined with --quick")
	case o.failOn != "" && o.quick:
		return nil, errors.New("--fail-on needs findings, so it cannot be combined with --quick")
	}
	if o.fast {
		o.top = fastPorts
	}
	if o.family4 {
		o.network = "ip4"
	} else if o.family6 {
		o.network = "ip6"
	}
	return o, nil
}

func isTerminal(stream io.Writer) bool {
	file, ok := stream.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// useColor colors only a real terminal, and respects the NO_COLOR convention.
func useColor(stream io.Writer) bool {
	return isTerminal(stream) && os.Getenv("NO_COLOR") == "" && enableColor(stream.(*os.File))
}

func logo(stream io.Writer) string {
	title := "  TCP port scanner with SSH, TLS, VPN, web, hosting and CVE detection, version " + version
	return paint(logoArt+"\n"+title, green, useColor(stream)) + "\n  " + notice + "\n"
}

// progress returns a counter on stderr for long scans, or nil when stderr is not a terminal.
func progress(stderr io.Writer, total int) func(int) {
	if !isTerminal(stderr) {
		return nil
	}
	return counter(stderr, total, 500*time.Millisecond)
}

// counter shows how many of `total` ports are done, at most once per `every`, and erases
// itself when all of them are.
func counter(stderr io.Writer, total int, every time.Duration) func(int) {
	var lock sync.Mutex
	last := time.Now()
	return func(done int) {
		lock.Lock()
		defer lock.Unlock()
		if done == total {
			fmt.Fprint(stderr, "\r\033[K") // erase the counter
		} else if time.Since(last) >= every {
			last = time.Now()
			fmt.Fprintf(stderr, "\r  %d/%d ports (%d%%)", done, total, 100*done/total)
		}
	}
}

// detect runs every detection on the open ports. Once `stop` is closed no new check
// starts, and what the checks under way find still goes into the report.
func detect(o *options, targets []Target, report *Report, timeout time.Duration, stop <-chan struct{}) {
	report.Findings = detectVPN(stop, targets, report.Results, timeout, o.concurrency)
	results := labelServices(report.Results, report.Findings)

	var servers, sites []int
	for index, result := range results {
		if result.State != "open" {
			continue
		}
		if strings.HasPrefix(result.Banner, "SSH-") {
			servers = append(servers, index)
		} else if strings.HasPrefix(result.Banner, "HTTP/") {
			sites = append(sites, index)
		}
	}
	audits := make([][]Note, len(servers))
	pages := make([][]Note, len(sites))
	limited(stop, len(servers)+len(sites), o.concurrency, func(index int) {
		if index < len(servers) {
			result := results[servers[index]]
			audits[index] = auditSSHServer(Target{result.Host, result.Address}, result.Port, timeout)
			return
		}
		at := sites[index-len(servers)]
		results[at].HTTP, pages[index-len(servers)] = inspectPage(results[at], timeout)
	})
	var extra []Note
	for _, found := range append(audits, pages...) {
		extra = append(extra, found...)
	}
	checked, judged := runChecks(stop, results, timeout, o.concurrency)
	extra = append(extra, checked...)
	extra = append(extra, protocolChecks(stop, results, timeout, o.concurrency)...)
	extra = append(extra, snmpChecks(stop, targets, timeout, o.concurrency)...)
	known, covered, builtin := findCVEs(stop, results, !o.noLookup)
	extra = append(extra, known...)
	report.CVEData = builtin
	report.Results = results
	report.Notes = withoutGuesses(collectNotes(results, report.Findings, extra, covered), results, judged)

	// Only hosts that answered are worth describing.
	alive := map[string]bool{}
	for _, result := range results {
		if result.State == "open" {
			alive[result.Address] = true
		}
	}
	for _, finding := range report.Findings {
		alive[finding.Address] = true
	}
	var answered []Target
	for _, target := range targets {
		if alive[target.Address] {
			answered = append(answered, target)
		}
	}
	report.Info = lookupHosts(stop, answered, !o.noLookup, o.osint)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runUntil(nil, args, stdout, stderr)
}

// runUntil is run that stops early when `stop` is closed, which main does on Ctrl+C. The
// checks under way finish, and the report then holds what was found up to that point.
func runUntil(stop <-chan struct{}, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, logo(stdout))
		fmt.Fprint(stdout, quickStart)
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s\nwapper: error: %v\n", usage, err)
		return 2
	}
	o, err := parseArgs(args)
	if err != nil {
		return fail(err)
	}
	if o.showHelp {
		fmt.Fprint(stdout, help)
		return 0
	}
	if o.showVersion {
		fmt.Fprintln(stdout, "wapper "+version)
		return 0
	}
	specs := o.targets
	if o.targetFile != "" {
		fromFile, err := readTargets(o.targetFile)
		if err != nil {
			var pathError *os.PathError
			if errors.As(err, &pathError) {
				err = pathError.Err
			}
			return fail(fmt.Errorf("cannot read %s: %v", o.targetFile, err))
		}
		specs = append(specs, fromFile...)
	}
	if len(specs) == 0 {
		return fail(errors.New("no targets given"))
	}
	var ports []int
	if o.ports != "" {
		ports, err = parsePorts(o.ports)
	} else {
		ports, err = topPorts(o.top)
	}
	if err != nil {
		return fail(err)
	}
	targets, err := expandTargets(specs, o.network)
	if err != nil {
		return fail(err)
	}
	if o.exclude != "" {
		excluded, err := expandTargets(strings.FieldsFunc(o.exclude, func(r rune) bool { return r == ',' }), o.network)
		if err != nil {
			return fail(err)
		}
		if targets = excludeTargets(targets, excluded); len(targets) == 0 {
			return fail(errors.New("--exclude leaves no targets"))
		}
	}
	if o.scope != "" {
		specs, err := readTargets(o.scope)
		if err != nil {
			var pathError *os.PathError
			if errors.As(err, &pathError) {
				err = pathError.Err
			}
			return fail(fmt.Errorf("cannot read %s: %v", o.scope, err))
		}
		allow, err := loadScope(specs, o.network)
		if err != nil {
			return fail(err)
		}
		if out := outOfScope(allow, targets); len(out) > 0 {
			return fail(fmt.Errorf("%s outside --scope; refusing to scan any target, since one out of scope may be a typo",
				strings.Join(out, ", ")))
		}
	}
	var previous *jsonReport
	if o.diff != "" {
		if previous, err = readReport(o.diff); err != nil {
			return fail(fmt.Errorf("cannot read %s: %v", o.diff, err))
		}
		if previous.Interrupted != nil {
			fmt.Fprintf(stderr, "wapper: warning: %s is a partial report, so the changes listed may be incomplete\n", o.diff)
		}
	}
	if o.vpn {
		ports = append(ports, vpnTCPPorts...)
		sort.Ints(ports)
		unique := ports[:0]
		for index, port := range ports {
			if index == 0 || port != ports[index-1] {
				unique = append(unique, port)
			}
		}
		ports = unique
	}
	if o.timeout == 0 {
		o.timeout = timings[o.timing].timeout
	}
	if o.concurrency == 0 {
		o.concurrency = timings[o.timing].concurrency
	}
	if o.retries < 0 {
		o.retries = timings[o.timing].retries
	}
	o.concurrency = fileLimit(o.concurrency)
	timeout := time.Duration(o.timeout * float64(time.Second))
	scanIdentity = identity{userAgent: "wapper/" + version, sshClient: "wapper_" + version}
	if o.userAgent != "" {
		scanIdentity.userAgent = o.userAgent
	}
	if o.sshBanner != "" {
		scanIdentity.sshClient = o.sshBanner
	}

	dialer = dialConfig{}
	if o.proxy != "" {
		proxy, err := parseProxy(o.proxy)
		if err != nil {
			return fail(err)
		}
		dialer = proxy
	}
	if o.activityLog != "" {
		file, err := os.OpenFile(o.activityLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			var pathError *os.PathError
			if errors.As(err, &pathError) {
				err = pathError.Err
			}
			return fail(fmt.Errorf("cannot write %s: %v", o.activityLog, err))
		}
		defer file.Close()
		dialer.log = &activityLog{w: file}
	}
	if o.handoff != "" {
		if info, err := os.Stat(o.handoff); err != nil || !info.IsDir() {
			return fail(fmt.Errorf("--handoff needs an existing directory: %s", o.handoff))
		}
	}

	// The logo goes to stderr so that piped and redirected reports stay clean.
	if !o.quiet && isTerminal(stderr) {
		fmt.Fprintln(stderr, logo(stderr))
	}

	started := time.Now()
	report := Report{ShowAll: o.all, Ports: ports}
	if len(targets) > 1 && !o.noDiscovery {
		up := discover(stop, targets, timeout, o.concurrency)
		report.Skipped = map[string]bool{}
		for _, target := range targets {
			report.Skipped[target.Address] = true
		}
		for _, target := range up {
			delete(report.Skipped, target.Address)
		}
		report.Down, targets = len(targets)-len(up), up
	}
	if int64(len(targets))*int64(len(ports)) > maxProbes {
		return fail(fmt.Errorf("%d hosts and %d ports are more than %d checks; scan fewer hosts or ports at a time",
			len(targets), len(ports), maxProbes))
	}
	planned := len(targets) * len(ports)
	scanOptions := ScanOptions{Timeout: timeout, Concurrency: o.concurrency, Banners: !o.quick, Stop: stop,
		Shuffle: !o.sequential, MaxRate: o.maxRate}
	if !o.quiet {
		scanOptions.Progress = progress(stderr, planned)
	}
	report.Results = retryFiltered(scan(targets, ports, scanOptions), targets, scanOptions, o.retries)
	if stopped(stop) {
		report.Interrupted = &Interruption{"port scan", len(report.Results), planned}
	} else if !o.quick {
		detect(o, targets, &report, timeout, stop)
		if stopped(stop) {
			report.Interrupted = &Interruption{"detection", len(report.Results), planned}
		}
	}
	if report.CVEData != "" {
		if days := builtinCVEs.daysOld(time.Now()); days > staleCVEDays {
			fmt.Fprintf(stderr, "wapper: warning: the CVE data built into wapper is %d days old; a newer release has newer data\n", days)
		}
	}
	if stopped(stop) && len(report.Results) == 0 {
		// An empty report would only replace an older file with nothing.
		fmt.Fprintln(stderr, "wapper: interrupted before any port was checked, so no report was written")
		return exitInterrupted
	}
	report.Elapsed = time.Since(started).Seconds()
	if previous != nil {
		report.Changes = compareReports(previous, report)
		report.Compared = true
	}

	code := 0
	if o.failOn != "" {
		for _, note := range report.Notes {
			if severityRank(note.Severity) <= severityRank(o.failOn) {
				code = exitFindings
			}
		}
	}
	if stopped(stop) {
		code = exitInterrupted // the report is partial, so its findings decide nothing
	}
	var text string
	extension := strings.ToLower(filepath.Ext(o.output))
	switch {
	case o.json || extension == ".json":
		text = renderJSON(report)
	case extension == ".html" || extension == ".htm":
		text = renderHTML(report)
	case extension == ".xml":
		text = renderNmapXML(report)
	default:
		text = renderText(report, o.output == "" && useColor(stdout))
	}
	if o.handoff != "" {
		for name, content := range handoffFiles(report, o.osint) {
			path := filepath.Join(o.handoff, name)
			if writeError := os.WriteFile(path, []byte(content), 0o600); writeError != nil {
				fmt.Fprintf(stderr, "wapper: cannot write %s: %v\n", path, writeError)
			}
		}
		fmt.Fprintf(stderr, "wapper: handoff files written to %s\n", o.handoff)
	}
	if o.output == "" {
		fmt.Fprintln(stdout, text)
		return code
	}
	// The mode given here only counts for a new file, so an older file is closed before the
	// report goes into it. Devices such as /dev/stdout are left as they are.
	file, err := os.OpenFile(o.output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		if info, statError := file.Stat(); statError == nil && info.Mode().IsRegular() {
			if file.Chmod(0o600) != nil { // the file of another user, for example
				fmt.Fprintf(stderr, "wapper: warning: %s may be readable by others\n", o.output)
			}
		}
		_, err = file.WriteString(text + "\n")
		if closeError := file.Close(); err == nil {
			err = closeError
		}
	}
	if err != nil {
		var pathError *os.PathError
		if errors.As(err, &pathError) {
			err = pathError.Err
		}
		fmt.Fprintf(stderr, "wapper: cannot write %s: %v\n", o.output, err)
		return 1
	}
	if report.Interrupted != nil {
		fmt.Fprintf(stderr, "wapper: partial report written to %s\n", o.output)
	} else {
		fmt.Fprintf(stderr, "wapper: report written to %s\n", o.output)
	}
	return code
}

// main stops the run on the first Ctrl+C, so that the report of what was found so far is
// still written. A second Ctrl+C quits at once.
func main() {
	stop := make(chan struct{})
	interrupt := make(chan os.Signal, 2)
	signal.Notify(interrupt, os.Interrupt)
	go func() {
		<-interrupt
		fmt.Fprintln(os.Stderr, "\nwapper: interrupted; finishing the checks under way to write a partial report. "+
			"Press Ctrl+C again to quit at once.")
		close(stop)
		<-interrupt
		fmt.Fprintln(os.Stderr, "wapper: interrupted")
		os.Exit(exitInterrupted)
	}()
	os.Exit(runUntil(stop, os.Args[1:], os.Stdout, os.Stderr))
}
