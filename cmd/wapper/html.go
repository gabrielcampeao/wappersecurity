package main

import (
	"bytes"
	"html/template"
	"time"
)

// The HTML report is one file with no scripts and no links to other sites, so it can be
// opened offline and attached to a ticket. html/template escapes every value, which
// matters because banners, titles and certificate names come from the machines scanned.
var htmlReport = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>wapper scan report</title>
<style>
body { font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 70rem; padding: 0 1rem; color: #1b1f24; background: #fff; }
h1 { font-size: 1.5rem; margin-bottom: 0; }
h2 { font-size: 1.15rem; margin: 2rem 0 0.3rem; border-bottom: 1px solid #d0d7de; padding-bottom: 0.3rem; }
h3 { font-size: 1rem; margin: 1rem 0 0.3rem; }
p.meta, td.detail, .about { color: #57606a; }
table { border-collapse: collapse; width: 100%; margin: 0.3rem 0; }
th, td { text-align: left; padding: 0.3rem 0.6rem; border-bottom: 1px solid #eaeef2; vertical-align: top; }
th { background: #f6f8fa; font-weight: 600; }
td.mono, .about code { font-family: ui-monospace, monospace; font-size: 0.9em; overflow-wrap: anywhere; }
.open { color: #1a7f37; } .closed { color: #cf222e; } .filtered { color: #9a6700; }
.sev { display: inline-block; min-width: 4.5rem; padding: 0 0.4rem; border-radius: 0.3rem; font-weight: 600; text-align: center; }
.high { background: #ffebe9; color: #cf222e; } .medium { background: #fff8c5; color: #9a6700; }
.low, .info { background: #eaeef2; color: #57606a; }
.totals span { display: inline-block; margin-right: 1.5rem; }
.partial { background: #fff8c5; color: #6f4e00; padding: 0.4rem 0.6rem; border-radius: 0.3rem; }
</style>
</head>
<body>
<h1>wapper scan report</h1>
<p class="meta">wapper {{.Version}}, {{.When}}, {{printf "%.2f" .Elapsed}} seconds</p>
<p class="totals"><span>{{.HostText}}</span><span class="open">{{.Open}} open</span><span class="closed">{{.Closed}} closed</span><span class="filtered">{{.Filtered}} filtered</span>{{if .Detection}}<span>{{.FindingText}}</span>{{end}}{{if .DownText}}<span>{{.DownText}}</span>{{end}}</p>
{{if .Partial}}<p class="partial">{{.Partial}}</p>{{end}}
{{if .CVEData}}<p class="meta">{{.CVEData}}</p>{{end}}
{{if .Compared}}<h2>Changes since the earlier report</h2>
{{if .Changes}}<table><tr><th>Change</th><th>Address</th><th>Port</th><th>Detail</th></tr>
{{range .Changes}}<tr><td>{{.Kind}}</td><td class="mono">{{.Address}}</td><td class="mono">{{.Where}}</td><td class="mono">{{.Detail}}</td></tr>
{{end}}</table>{{else}}<p>Nothing changed.</p>{{end}}{{end}}
{{range .Hosts}}<h2>{{.Name}}{{if ne .Name .Address}} ({{.Address}}){{end}}</h2>
{{if .About}}<p class="about">{{range .About}}{{.Label}}: <code>{{.Value}}</code> {{end}}</p>{{end}}
{{if .Ports}}<table><tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th></tr>
{{range .Ports}}<tr><td class="mono">{{.Port}}</td><td class="{{.State}}">{{.State}}</td><td>{{.Service}}</td><td class="mono">{{.Banner}}{{range .Details}}<br><span class="about">{{.}}</span>{{end}}</td></tr>
{{end}}</table>{{end}}
{{if .VPNs}}<h3>VPN services</h3><table><tr><th>Port</th><th>Service</th><th>Detail</th></tr>
{{range .VPNs}}<tr><td class="mono">{{.Port}}/{{.Transport}}</td><td>{{.Name}}</td><td class="mono">{{.Detail}}</td></tr>
{{end}}</table>{{end}}
{{if .Findings}}<h3>Findings</h3><table><tr><th>Severity</th><th>Port</th><th>Finding</th></tr>
{{range .Findings}}<tr><td><span class="sev {{.Severity}}">{{.Severity}}</span></td><td class="mono">{{.Where}}</td><td>{{.Text}}</td></tr>
{{end}}</table>{{end}}
{{end}}
</body>
</html>
`))

type htmlLabel struct{ Label, Value string }

type htmlPort struct {
	Port                   int
	State, Service, Banner string
	Details                []string
}

type htmlHost struct {
	Name, Address string
	About         []htmlLabel
	Ports         []htmlPort
	VPNs          []VpnFinding
	Findings      []Note
}

type htmlData struct {
	Version, When          string
	Elapsed                float64
	Open, Closed, Filtered int
	HostText, FindingText  string
	DownText, Partial      string
	CVEData                string
	Detection, Compared    bool
	Changes                []Change
	Hosts                  []htmlHost
}

// renderHTML renders the report as one self-contained HTML page.
func renderHTML(report Report) string {
	data := htmlData{Version: version, When: time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		Elapsed: report.Elapsed, Detection: report.Notes != nil,
		FindingText: count(len(report.Notes), "finding"), Compared: report.Compared, Changes: report.Changes}
	if report.Down > 0 {
		data.DownText = count(report.Down, "host") + " did not answer"
	}
	if report.Interrupted != nil {
		data.Partial = report.Interrupted.String()
	}
	if report.CVEData != "" {
		data.CVEData = cveDataLine(report.CVEData)
	}
	for _, result := range report.Results {
		switch result.State {
		case "open":
			data.Open++
		case "closed":
			data.Closed++
		default:
			data.Filtered++
		}
	}
	for _, host := range byHost(report.Results) {
		entry := htmlHost{Name: host.name, Address: host.address}
		about := report.Info[host.address]
		for _, label := range []htmlLabel{{"rDNS", about.RDNS}, {"Network", about.Network}, {"Hosting", about.Provider}, {"Registrar", about.Registrar}, {"Registrant", about.Registrant}, {"Registered", about.Registered}} {
			if label.Value != "" && label.Value != host.name {
				entry.About = append(entry.About, label)
			}
		}
		for _, port := range shown(host.ports, report.ShowAll) {
			line := htmlPort{Port: port.Port, State: port.State, Service: port.Service, Banner: bannerColumn(port)}
			if port.HTTP != "" {
				line.Details = append(line.Details, port.HTTP)
			}
			if port.Cert != nil {
				line.Details = append(line.Details, certificateLine(port.Cert))
			}
			entry.Ports = append(entry.Ports, line)
		}
		for _, finding := range report.Findings {
			if finding.Address == host.address {
				entry.VPNs = append(entry.VPNs, finding)
			}
		}
		for _, note := range report.Notes {
			if note.Address == host.address {
				entry.Findings = append(entry.Findings, note)
			}
		}
		if len(entry.Ports)+len(entry.VPNs) > 0 {
			data.Hosts = append(data.Hosts, entry)
		}
	}
	data.HostText = count(len(data.Hosts), "host")
	var buffer bytes.Buffer
	if err := htmlReport.Execute(&buffer, data); err != nil {
		return "<!doctype html><title>wapper</title><p>The report could not be rendered.</p>"
	}
	return buffer.String()
}
