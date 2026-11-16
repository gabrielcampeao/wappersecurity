package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Change is one difference between an earlier report and this scan.
type Change struct {
	Kind    string `json:"change"` // "opened", "closed", "changed", "new finding" or "resolved"
	Address string `json:"address"`
	Where   string `json:"where"` // "22/tcp"
	Detail  string `json:"detail"`
}

func (c Change) String() string {
	return fmt.Sprintf("%-12s%s %s  %s", c.Kind, c.Address, c.Where, c.Detail)
}

// readReport loads a JSON report that an earlier run wrote.
func readReport(path string) (*jsonReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var pathError *os.PathError
		if errors.As(err, &pathError) {
			err = pathError.Err
		}
		return nil, err
	}
	var report jsonReport
	if err := json.Unmarshal(data, &report); err != nil || report.Scanner != "wapper" {
		return nil, errors.New("not a wapper JSON report")
	}
	return &report, nil
}

// compareReports lists what changed since an earlier report. Only ports that this scan
// looked at are compared, so a narrower scan does not report the rest as closed.
func compareReports(old *jsonReport, current Report) []Change {
	type openPort struct{ service, banner string }
	before := map[portKey]openPort{}
	oldFindings := map[Note]bool{}
	for _, host := range old.Hosts {
		for _, port := range host.Ports {
			if port.State == "open" {
				before[portKey{host.Address, port.Port}] = openPort{safe(port.Service, 40), safe(port.Banner, maxBanner)}
			}
		}
		if host.Findings != nil {
			for _, finding := range *host.Findings {
				oldFindings[Note{host.Address, safe(finding.Where, 20), "", safe(finding.Text, 400)}] = true
			}
		}
	}
	changes := []Change{}
	scanned := map[string]bool{}
	looked := map[portKey]bool{}
	for _, result := range current.Results {
		scanned[result.Address] = true
		key := portKey{result.Address, result.Port}
		looked[key] = true
		where := fmt.Sprintf("%d/tcp", result.Port)
		was, wasOpen := before[key]
		switch {
		case result.State == "open" && !wasOpen:
			changes = append(changes, Change{"opened", result.Address, where, result.Service})
		case result.State != "open" && wasOpen:
			changes = append(changes, Change{"closed", result.Address, where, "was " + was.service + ", now " + result.State})
		case result.State == "open" && was.banner != result.Banner && was.banner != "" && result.Banner != "":
			changes = append(changes, Change{"changed", result.Address, where, was.banner + " -> " + result.Banner})
		}
	}
	// A host that stopped answering was left out of the scan, and everything it had open
	// is gone with it. That is the change a tester least wants to miss.
	wanted := map[int]bool{}
	for _, port := range current.Ports {
		wanted[port] = true
	}
	for key, was := range before {
		if current.Skipped[key.address] && wanted[key.port] {
			changes = append(changes, Change{"closed", key.address, fmt.Sprintf("%d/tcp", key.port),
				"was " + was.service + ", now the host does not answer"})
		}
	}
	// Findings are compared only when both runs looked for them.
	if current.Notes != nil {
		seen := map[Note]bool{}
		for _, note := range current.Notes {
			key := Note{note.Address, note.Where, "", note.Text}
			seen[key] = true
			if !oldFindings[key] {
				changes = append(changes, Change{"new finding", note.Address, note.Where, note.Severity + ": " + note.Text})
			}
		}
		for key := range oldFindings {
			port, transport, _ := strings.Cut(key.Where, "/")
			number, _ := strconv.Atoi(port)
			if transport == "tcp" && !looked[portKey{key.Address, number}] && !(current.Skipped[key.Address] && wanted[number]) {
				continue // this scan did not look at the port, so it cannot say
			}
			if !seen[key] && (scanned[key.Address] || current.Skipped[key.Address]) {
				changes = append(changes, Change{"resolved", key.Address, key.Where, key.Text})
			}
		}
	}
	sort.SliceStable(changes, func(a, b int) bool {
		if changes[a].Address != changes[b].Address {
			return changes[a].Address < changes[b].Address
		}
		if changes[a].Where != changes[b].Where {
			return changes[a].Where < changes[b].Where
		}
		return changes[a].Kind+changes[a].Detail < changes[b].Kind+changes[b].Detail
	})
	return changes
}
