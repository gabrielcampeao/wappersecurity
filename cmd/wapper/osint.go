package main

import (
	"net/netip"
	"strings"
	"time"
)

// OSINT on the target's own records, all passive. For a scanned name, wapper reads the
// domain registration from RDAP: who registered it and the registrar it was bought from.
// For the people-OSINT tools GHunt and Sherlock it writes the commands, since it runs no
// other program and those need the operator's own authenticated session; --handoff carries
// them. The registration lookup goes to rdap.org, the same service as the address lookup,
// and --no-lookup turns it off with the rest.

var rdapDomainURL = "https://rdap.org/domain/"

// vcardFn returns the formatted name of an RDAP entity, from its vCard.
func vcardFn(entity map[string]any) string {
	card, _ := entity["vcardArray"].([]any)
	if len(card) < 2 {
		return ""
	}
	fields, _ := card[1].([]any)
	for _, field := range fields {
		if values, _ := field.([]any); len(values) > 3 && text(values[0]) == "fn" {
			return safe(text(values[3]), 120)
		}
	}
	return ""
}

// parseDomainRDAP pulls the registrar, the registrant and the registration date from an
// RDAP domain answer.
func parseDomainRDAP(document map[string]any) (registrar, registrant, created string) {
	entities, _ := document["entities"].([]any)
	for _, item := range entities {
		entity, _ := item.(map[string]any)
		name := vcardFn(entity)
		roles, _ := entity["roles"].([]any)
		for _, role := range roles {
			switch text(role) {
			case "registrar":
				if registrar == "" {
					registrar = name
				}
			case "registrant":
				if registrant == "" {
					registrant = name
				}
			}
		}
	}
	events, _ := document["events"].([]any)
	for _, item := range events {
		event, _ := item.(map[string]any)
		if text(event["eventAction"]) == "registration" {
			created = safe(text(event["eventDate"]), 40)
		}
	}
	return registrar, registrant, created
}

// domainRDAP reads the registration of a domain name. It is a variable so tests can stub it.
var domainRDAP = func(name string) (registrar, registrant, created string) {
	document, _ := getJSON(rdapDomainURL+name, 5*time.Second)
	if document == nil {
		return "", "", ""
	}
	return parseDomainRDAP(document)
}

// uniqueDomains returns the scanned targets that are names, not addresses.
func uniqueDomains(report Report) []string {
	seen := map[string]bool{}
	var domains []string
	for _, result := range report.Results {
		name := result.Host
		if name == result.Address || seen[name] {
			continue
		}
		if _, err := netip.ParseAddr(name); err == nil {
			continue
		}
		seen[name] = true
		domains = append(domains, name)
	}
	return domains
}

// osintCommands writes the OSINT handoff: the passive-recon and people-search commands a
// tester runs next, filled in with the scanned domains. wapper runs none of them.
func osintCommands(report Report) string {
	lines := []string{
		"# OSINT handoff from wapper. It runs none of these; you run them, under your own",
		"# authorization. GHunt needs your authenticated Google session.",
		"",
	}
	domains := uniqueDomains(report)
	for _, domain := range domains {
		lines = append(lines,
			"# "+domain,
			"theHarvester -d "+domain+" -b all     # emails, subdomains and hosts",
			"amass enum -passive -d "+domain+"     # subdomains",
			"# for each Google email found above:   ghunt email <email>",
			"# for each username or handle found:   sherlock <username>",
			"",
		)
	}
	if len(domains) == 0 {
		lines = append(lines, "# No domain name among the targets; OSINT starts from a domain.")
	}
	return strings.Join(lines, "\n") + "\n"
}
