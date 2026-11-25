package main

import (
	"encoding/xml"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Two ways to carry a scan on to the attack phase without wapper doing the attack itself.
// renderNmapXML writes the open ports in the XML format of nmap, which Metasploit and other
// tools import with db_import. prioritize ranks the hosts by how easy they look to get into,
// so a tester knows where to point those tools first, and tags each reason with the MITRE
// ATT&CK technique it belongs to. The tags are a guide from the finding text, not a verdict.

type attackTag struct {
	id, name string
}

// attackRules maps a substring of a finding to an ATT&CK technique. The first match wins,
// so the more specific rules come first.
var attackRules = []struct {
	marker string
	tag    attackTag
}{
	{"exploited in the wild", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"remote code execution", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"path traversal", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"without a password", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"without authentication", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"lets anyone log in", attackTag{"T1078", "Valid Accounts"}},
	{"relay authentication", attackTag{"T1557", "Adversary-in-the-Middle"}},
	{"zone transfer", attackTag{"T1590", "Gather Victim Network Information"}},
	{"null session", attackTag{"T1135", "Network Share Discovery"}},
	{"public community", attackTag{"T1046", "Network Service Discovery"}},
	{"weak cipher", attackTag{"T1557", "Adversary-in-the-Middle"}},
	{"allows the methods", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"cors reflects", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"anonymous bind", attackTag{"T1087", "Account Discovery"}},
	{"man in the middle", attackTag{"T1557", "Adversary-in-the-Middle"}},
	{"git repository", attackTag{"T1552", "Unsecured Credentials"}},
	{".env", attackTag{"T1552", "Unsecured Credentials"}},
	{"passwords and api keys", attackTag{"T1552", "Unsecured Credentials"}},
	{"clear text", attackTag{"T1040", "Network Sniffing"}},
	{"network level authentication", attackTag{"T1133", "External Remote Services"}},
	{"eternalblue", attackTag{"T1210", "Exploitation of Remote Services"}},
	{"smbv1", attackTag{"T1210", "Exploitation of Remote Services"}},
	{"terrapin", attackTag{"T1557", "Adversary-in-the-Middle"}},
	{"pptp", attackTag{"T1133", "External Remote Services"}},
	{"ikev1", attackTag{"T1133", "External Remote Services"}},
	{"known cves", attackTag{"T1190", "Exploit Public-Facing Application"}},
	{"is exposed", attackTag{"T1133", "External Remote Services"}},
	{"is reachable", attackTag{"T1133", "External Remote Services"}},
}

// attackTechnique returns the ATT&CK technique a finding points to, or an empty tag.
func attackTechnique(text string) attackTag {
	lower := strings.ToLower(text)
	for _, rule := range attackRules {
		if strings.Contains(lower, rule.marker) {
			return rule.tag
		}
	}
	return attackTag{}
}

// noteWeight scores one finding for ranking a host. The severity sets the floor, and a few
// marks of a reachable foothold raise it, so a host anyone could walk into sorts first.
func noteWeight(note Note) int {
	floors := []int{100, 10, 1, 0, 0} // by severityRank: high, medium, low, info, unknown
	weight := floors[severityRank(note.Severity)]
	lower := strings.ToLower(note.Text)
	for marker, bonus := range map[string]int{
		"exploited in the wild":  200,
		"without a password":     150,
		"without authentication": 150,
		"git repository":         150,
		"lets anyone log in":     120,
		"relay authentication":   60,
	} {
		if strings.Contains(lower, marker) {
			weight += bonus
		}
	}
	return weight
}

type priorityReason struct {
	Severity, Where, Text string
	Attack                attackTag
}

type priorityHost struct {
	Name, Address string
	Score         int
	Reasons       []priorityReason
}

const priorityReasons = 4 // findings shown per host in the prioritized list

// prioritize ranks the hosts that have findings, worst first, each with the few findings
// that make it a target.
func prioritize(report Report) []priorityHost {
	byAddress := map[string]*priorityHost{}
	var order []string
	for _, note := range report.Notes {
		host, ok := byAddress[note.Address]
		if !ok {
			host = &priorityHost{Address: note.Address, Name: note.Address}
			byAddress[note.Address] = host
			order = append(order, note.Address)
		}
		host.Score += noteWeight(note)
		host.Reasons = append(host.Reasons, priorityReason{note.Severity, note.Where, note.Text, attackTechnique(note.Text)})
	}
	for _, result := range report.Results {
		if host, ok := byAddress[result.Address]; ok && host.Name == host.Address && result.Host != result.Address {
			host.Name = result.Host
		}
	}
	var hosts []priorityHost
	for _, address := range order {
		host := byAddress[address]
		sort.SliceStable(host.Reasons, func(a, b int) bool {
			return severityRank(host.Reasons[a].Severity) < severityRank(host.Reasons[b].Severity)
		})
		if len(host.Reasons) > priorityReasons {
			host.Reasons = host.Reasons[:priorityReasons]
		}
		hosts = append(hosts, *host)
	}
	sort.SliceStable(hosts, func(a, b int) bool { return hosts[a].Score > hosts[b].Score })
	return hosts
}

const priorityTextWidth = 90 // a finding is cut to this in the prioritized list

// priorityTextLines renders the prioritized targets for the text report, or nothing when
// fewer than two hosts have findings, since on a single host the list only repeats them.
func priorityTextLines(report Report, color bool) []string {
	hosts := prioritize(report)
	withFindings := 0
	for _, host := range hosts {
		if len(host.Reasons) > 0 {
			withFindings++
		}
	}
	if withFindings < 2 {
		return nil
	}
	lines := []string{"", paint("Priority targets", yellow, color) + " (easiest first; ATT&CK technique in brackets)"}
	for index, host := range hosts {
		if len(host.Reasons) == 0 {
			continue
		}
		name := host.Address
		if host.Name != host.Address {
			name = host.Name + " (" + host.Address + ")"
		}
		lines = append(lines, fmt.Sprintf("  %d. %s", index+1, name))
		for _, reason := range host.Reasons {
			tag := ""
			if reason.Attack.id != "" {
				tag = "  [" + reason.Attack.id + " " + reason.Attack.name + "]"
			}
			level := paint(pad(reason.Severity, 8), severityColors[reason.Severity], color)
			lines = append(lines, "       "+level+pad(reason.Where, 11)+cut(reason.Text, priorityTextWidth)+tag)
		}
	}
	return lines
}

// nmap XML, enough of it for Metasploit and other tools to import the open ports.

type xmlState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type xmlService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr,omitempty"`
	Version string `xml:"version,attr,omitempty"`
	Method  string `xml:"method,attr"`
	Conf    string `xml:"conf,attr"`
}

type xmlPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    xmlState    `xml:"state"`
	Service  *xmlService `xml:"service,omitempty"`
}

type xmlHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xmlAddress struct {
	Addr string `xml:"addr,attr"`
	Type string `xml:"addrtype,attr"`
}

type xmlHost struct {
	Status    xmlState      `xml:"status"`
	Address   xmlAddress    `xml:"address"`
	Hostnames []xmlHostname `xml:"hostnames>hostname,omitempty"`
	Ports     []xmlPort     `xml:"ports>port,omitempty"`
}

type xmlFinished struct {
	Time int64 `xml:"time,attr"`
}

type xmlRun struct {
	XMLName          xml.Name    `xml:"nmaprun"`
	Scanner          string      `xml:"scanner,attr"`
	Args             string      `xml:"args,attr"`
	Start            int64       `xml:"start,attr"`
	Version          string      `xml:"version,attr"`
	XMLOutputVersion string      `xml:"xmloutputversion,attr"`
	Hosts            []xmlHost   `xml:"host"`
	Finished         xmlFinished `xml:"runstats>finished"`
}

var stateReason = map[string]string{"open": "syn-ack", "closed": "conn-refused", "filtered": "no-response"}

// renderNmapXML renders the report in the XML format of nmap, so a tool such as Metasploit
// can import it with db_import. Only the ports the report shows are written.
func renderNmapXML(report Report) string {
	finished := time.Now().Unix()
	run := xmlRun{
		Scanner: "nmap", Args: "wapper", Version: "7.94", XMLOutputVersion: "1.05",
		Start: finished - int64(report.Elapsed), Finished: xmlFinished{finished},
	}
	for _, host := range byHost(report.Results) {
		ports := shown(host.ports, report.ShowAll)
		if len(ports) == 0 {
			continue
		}
		addrType := "ipv4"
		if strings.Contains(host.address, ":") {
			addrType = "ipv6"
		}
		entry := xmlHost{
			Status:  xmlState{"up", "user-set"},
			Address: xmlAddress{host.address, addrType},
		}
		if host.name != host.address {
			entry.Hostnames = []xmlHostname{{host.name, "user"}}
		}
		for _, port := range ports {
			xp := xmlPort{Protocol: "tcp", PortID: port.Port, State: xmlState{port.State, stateReason[port.State]}}
			if port.State == "open" {
				service := &xmlService{Name: port.Service, Method: "probed", Conf: "10"}
				if named := productsIn(port.Banner + " " + port.HTTP); len(named) > 0 {
					service.Product, service.Version = named[0].name, named[0].version
				}
				xp.Service = service
			}
			entry.Ports = append(entry.Ports, xp)
		}
		run.Hosts = append(run.Hosts, entry)
	}
	out, err := xml.MarshalIndent(run, "", "  ")
	if err != nil {
		return `<?xml version="1.0"?>` + "\n<!-- the report could not be rendered as XML -->"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>` + "\n<!DOCTYPE nmaprun>\n" + string(out)
}
