package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

const (
	green, yellow, red, reset = "\033[32m", "\033[33m", "\033[31m", "\033[0m"
	shownNames                = 4 // certificate names printed before the rest is counted
)

var (
	stateColors    = map[string]string{"open": green, "filtered": yellow, "closed": red}
	severityColors = map[string]string{"high": red, "medium": yellow}
)

// Report is everything a run produced.
type Report struct {
	Results  []PortResult
	Elapsed  float64
	ShowAll  bool
	Findings []VpnFinding        // nil when VPN detection did not run
	Notes    []Note              // nil when detection did not run
	Info     map[string]HostInfo // nil when hosts were not looked up
	Down     int                 // hosts that discovery left out of the scan
	Changes  []Change            // differences from an earlier report
	Compared bool                // an earlier report was given, so Changes is meaningful
	Skipped  map[string]bool     // addresses that discovery found down
	Ports    []int               // ports this run scanned on every host
	// Set when Ctrl+C stopped the run early, so the report is partial.
	Interrupted *Interruption
	CVEData     string // the date of the built-in CVE data, when some finding comes from it
}

// Interruption says where Ctrl+C stopped a run and how far the port scan got.
type Interruption struct {
	Stage   string `json:"stage"`   // "port scan" or "detection"
	Checked int    `json:"checked"` // ports checked
	Planned int    `json:"planned"` // ports the run meant to check
}

func (i Interruption) String() string {
	if i.Stage == "detection" {
		return "Interrupted with Ctrl+C during detection, so some findings may be missing. This report is partial."
	}
	text := "Interrupted with Ctrl+C during the port scan"
	if i.Checked < i.Planned {
		text += fmt.Sprintf(" after %d of %d ports", i.Checked, i.Planned)
	}
	return text + ", before any detection ran. This report is partial."
}

func paint(text, color string, enabled bool) string {
	if enabled && color != "" {
		return color + text + reset
	}
	return text
}

type hostResults struct {
	name, address string
	ports         []PortResult
}

func byHost(results []PortResult) []hostResults {
	var hosts []hostResults
	index := map[string]int{}
	for _, result := range results {
		key := result.Host + "\x00" + result.Address
		at, ok := index[key]
		if !ok {
			at = len(hosts)
			index[key] = at
			hosts = append(hosts, hostResults{name: result.Host, address: result.Address})
		}
		hosts[at].ports = append(hosts[at].ports, result)
	}
	return hosts
}

func count(number int, noun string) string {
	if number == 1 {
		return fmt.Sprintf("%d %s", number, noun)
	}
	return fmt.Sprintf("%d %ss", number, noun)
}

func shown(ports []PortResult, showAll bool) []PortResult {
	var kept []PortResult
	for _, port := range ports {
		if showAll || port.State == "open" {
			kept = append(kept, port)
		}
	}
	return kept
}

func bannerColumn(port PortResult) string {
	var parts []string
	for _, part := range []string{port.TLS, port.Banner} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, " | ")
}

func orNoName(name string) string {
	if name == "" {
		return "(no name)"
	}
	return name
}

func certificateLine(cert *Certificate) string {
	var names []string
	for _, name := range cert.Names {
		if name != cert.Subject {
			names = append(names, name)
		}
	}
	line := fmt.Sprintf("cert: %s, issuer: %s, expires: %s", orNoName(cert.Subject), orNoName(cert.Issuer), cert.Expires)
	if len(names) > 0 {
		extra := ""
		if len(names) > shownNames {
			extra = fmt.Sprintf(" (+%d more)", len(names)-shownNames)
			names = names[:shownNames]
		}
		line += ", names: " + strings.Join(names, ", ") + extra
	}
	return line
}

func pad(text string, width int) string {
	if missing := width - len([]rune(text)); missing > 0 {
		return text + strings.Repeat(" ", missing)
	}
	return text
}

// renderText renders a table per host.
func renderText(report Report, color bool) string {
	hosts := byHost(report.Results)
	lines := []string{fmt.Sprintf("wapper %s scan report", version), ""}
	for _, host := range hosts {
		ports := shown(host.ports, report.ShowAll)
		var vpns []VpnFinding
		for _, finding := range report.Findings {
			if finding.Address == host.address {
				vpns = append(vpns, finding)
			}
		}
		if len(ports) == 0 && len(vpns) == 0 {
			continue
		}
		if host.name == host.address {
			lines = append(lines, "Host: "+host.name)
		} else {
			lines = append(lines, fmt.Sprintf("Host: %s (%s)", host.name, host.address))
		}
		about := report.Info[host.address]
		for _, label := range [][2]string{{"rDNS", about.RDNS}, {"Network", about.Network}, {"Hosting", about.Provider}, {"Registrar", about.Registrar}, {"Registrant", about.Registrant}, {"Registered", about.Registered}} {
			if label[1] != "" && label[1] != host.name {
				lines = append(lines, fmt.Sprintf("  %s: %s", label[0], label[1]))
			}
		}
		width := len("SERVICE")
		for _, port := range ports {
			if len(port.Service) > width {
				width = len(port.Service)
			}
		}
		if len(ports) > 0 {
			lines = append(lines, pad("PORT", 7)+pad("STATE", 10)+pad("SERVICE", width+2)+"BANNER")
		}
		for _, port := range ports {
			state := paint(pad(port.State, 10), stateColors[port.State], color)
			line := pad(fmt.Sprint(port.Port), 7) + state + pad(port.Service, width+2) + bannerColumn(port)
			lines = append(lines, strings.TrimRight(line, " "))
			if port.HTTP != "" {
				lines = append(lines, pad("", 7)+port.HTTP)
			}
			if port.Cert != nil {
				lines = append(lines, pad("", 7)+certificateLine(port.Cert))
			}
		}
		if len(vpns) > 0 {
			lines = append(lines, paint("VPN services", green, color))
			width := 0
			for _, finding := range vpns {
				if len(finding.Name) > width {
					width = len(finding.Name)
				}
			}
			for _, finding := range vpns {
				where := fmt.Sprintf("%d/%s", finding.Port, finding.Transport)
				lines = append(lines, strings.TrimRight("  "+pad(where, 11)+pad(finding.Name, width+2)+finding.Detail, " "))
			}
		}
		first := true
		for _, note := range report.Notes {
			if note.Address != host.address {
				continue
			}
			if first {
				lines = append(lines, paint("Findings", yellow, color))
				first = false
			}
			level := paint(pad(note.Severity, 8), severityColors[note.Severity], color)
			lines = append(lines, "  "+level+pad(note.Where, 11)+note.Text)
		}
		lines = append(lines, "")
	}
	states := map[string]int{}
	for _, result := range report.Results {
		states[result.State]++
	}
	summary := fmt.Sprintf("Scanned %s and %s in %.2fs: %d open, %d closed, %d filtered.",
		count(len(hosts), "host"), count(len(report.Results), "port"), report.Elapsed,
		states["open"], states["closed"], states["filtered"])
	if report.Findings != nil {
		summary += fmt.Sprintf(" %s detected.", count(len(report.Findings), "VPN service"))
	}
	if report.Notes != nil {
		summary += fmt.Sprintf(" %s.", count(len(report.Notes), "finding"))
	}
	lines = append(lines, summary)
	if report.CVEData != "" {
		lines = append(lines, cveDataLine(report.CVEData))
	}
	if report.Interrupted != nil {
		lines = append(lines, paint(report.Interrupted.String(), yellow, color))
	}
	lines = append(lines, priorityTextLines(report, color)...)
	if report.Compared {
		lines = append(lines, "", fmt.Sprintf("Changes since the earlier report: %d", len(report.Changes)))
		for _, change := range report.Changes {
			lines = append(lines, "  "+change.String())
		}
	}
	if report.Down > 0 {
		verb := "hosts did"
		if report.Down == 1 {
			verb = "host did"
		}
		lines = append(lines, fmt.Sprintf("%d %s not answer and were not scanned. Use -Pn to scan them anyway.", report.Down, verb))
	}
	return strings.Join(lines, "\n")
}

type jsonPort struct {
	Port    int          `json:"port"`
	State   string       `json:"state"`
	Service string       `json:"service"`
	TLS     string       `json:"tls"`
	Banner  string       `json:"banner"`
	HTTP    string       `json:"http,omitempty"`
	Cert    *Certificate `json:"cert,omitempty"`
}

type jsonVPN struct {
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	Name      string `json:"name"`
	Detail    string `json:"detail"`
}

type jsonFinding struct {
	Severity string `json:"severity"`
	Where    string `json:"where"`
	Text     string `json:"text"`
}

type jsonHost struct {
	Host       string         `json:"host"`
	Address    string         `json:"address"`
	Ports      []jsonPort     `json:"ports"`
	VPN        *[]jsonVPN     `json:"vpn,omitempty"`
	RDNS       *string        `json:"rdns,omitempty"`
	Registrar  *string        `json:"registrar,omitempty"`
	Registrant *string        `json:"registrant,omitempty"`
	Registered *string        `json:"registered,omitempty"`
	Network    *string        `json:"network,omitempty"`
	Provider   *string        `json:"provider,omitempty"`
	Findings   *[]jsonFinding `json:"findings,omitempty"`
}

type jsonReport struct {
	Scanner string  `json:"scanner"`
	Version string  `json:"version"`
	Elapsed float64 `json:"elapsed"`
	Summary struct {
		Open     int `json:"open"`
		Closed   int `json:"closed"`
		Filtered int `json:"filtered"`
	} `json:"summary"`
	HostsDown   int           `json:"hosts_down"`
	Hosts       []jsonHost    `json:"hosts"`
	Changes     *[]Change     `json:"changes,omitempty"`
	Interrupted *Interruption `json:"interrupted,omitempty"` // only in a partial report
	CVEData     string        `json:"cve_data,omitempty"`    // date of the built-in CVE data, when used
}

func renderJSON(report Report) string {
	out := jsonReport{Scanner: "wapper", Version: version, HostsDown: report.Down, Hosts: []jsonHost{},
		Interrupted: report.Interrupted, CVEData: report.CVEData}
	out.Elapsed = math.Round(report.Elapsed*1000) / 1000
	for _, result := range report.Results {
		switch result.State {
		case "open":
			out.Summary.Open++
		case "closed":
			out.Summary.Closed++
		default:
			out.Summary.Filtered++
		}
	}
	for _, host := range byHost(report.Results) {
		entry := jsonHost{Host: host.name, Address: host.address, Ports: []jsonPort{}}
		for _, port := range shown(host.ports, report.ShowAll) {
			entry.Ports = append(entry.Ports, jsonPort{port.Port, port.State, port.Service, port.TLS, port.Banner, port.HTTP, port.Cert})
		}
		if report.Findings != nil {
			vpns := []jsonVPN{}
			for _, finding := range report.Findings {
				if finding.Address == host.address {
					vpns = append(vpns, jsonVPN{finding.Port, finding.Transport, finding.Name, finding.Detail})
				}
			}
			entry.VPN = &vpns
		}
		if report.Info != nil {
			about := report.Info[host.address]
			entry.RDNS, entry.Network, entry.Provider = &about.RDNS, &about.Network, &about.Provider
			if about.Registrar != "" {
				entry.Registrar = &about.Registrar
			}
			if about.Registrant != "" {
				entry.Registrant = &about.Registrant
			}
			if about.Registered != "" {
				entry.Registered = &about.Registered
			}
		}
		if report.Notes != nil {
			findings := []jsonFinding{}
			for _, note := range report.Notes {
				if note.Address == host.address {
					findings = append(findings, jsonFinding{note.Severity, note.Where, note.Text})
				}
			}
			entry.Findings = &findings
		}
		out.Hosts = append(out.Hosts, entry)
	}
	if report.Compared {
		changes := append([]Change{}, report.Changes...)
		out.Changes = &changes
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false) // banners are shown as they are, not as <
	encoder.SetIndent("", "  ")
	encoder.Encode(out)
	return strings.TrimRight(buffer.String(), "\n")
}
