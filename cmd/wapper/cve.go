package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Known vulnerabilities of the software versions that banners name. The data comes from
// the public CVE database of Shodan, which needs no key. A query carries a product name
// and a version, never the address of the target.

const (
	cveShown = 3 // vulnerabilities named in a finding
	// The service publishes no rate limit, so a run asks about at most this many different
	// versions. The data built into wapper answers for the rest.
	maxCVEQueries = 20
	versionRE     = `(\d+(?:\.\d+)+)`
)

var cveAPI = "https://cvedb.shodan.io/cves?"

type product struct {
	pattern   *regexp.Regexp // captures the version
	name, cpe string         // name in the report, vendor:product of its CPE name
}

var products = []product{
	{regexp.MustCompile(`OpenSSH_` + versionRE), "OpenSSH", "openbsd:openssh"},
	{regexp.MustCompile(`dropbear_` + versionRE), "Dropbear SSH", "dropbear_ssh_project:dropbear_ssh"},
	{regexp.MustCompile(`Apache/` + versionRE), "Apache httpd", "apache:http_server"},
	{regexp.MustCompile(`nginx/` + versionRE), "nginx", "f5:nginx"},
	{regexp.MustCompile(`openresty/` + versionRE), "OpenResty", "openresty:openresty"},
	{regexp.MustCompile(`lighttpd/` + versionRE), "lighttpd", "lighttpd:lighttpd"},
	{regexp.MustCompile(`Jetty\(` + versionRE), "Jetty", "eclipse:jetty"},
	{regexp.MustCompile(`OpenSSL/(\d+\.\d+\.\d+[a-z]*)`), "OpenSSL", "openssl:openssl"},
	{regexp.MustCompile(`PHP/` + versionRE), "PHP", "php:php"},
	{regexp.MustCompile(`vsFTPd ` + versionRE), "vsFTPd", "vsftpd_project:vsftpd"},
	{regexp.MustCompile(`ProFTPD ` + versionRE), "ProFTPD", "proftpd:proftpd"},
	{regexp.MustCompile(`Exim ` + versionRE), "Exim", "exim:exim"},
	{regexp.MustCompile(versionRE + `-MariaDB`), "MariaDB", "mariadb:mariadb"},
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type namedProduct struct{ name, cpe, version string }

type scoredCVE struct {
	id    string
	score float64
}

// cveSummary is what the database records for one version of one product.
type cveSummary struct {
	total     int
	exploited int         // listed as exploited in the wild (CISA KEV)
	top       []scoredCVE // most likely exploited first
}

// productsIn lists the software named in a banner.
func productsIn(banner string) []namedProduct {
	var found []namedProduct
	for _, entry := range products {
		if match := entry.pattern.FindStringSubmatch(banner); match != nil {
			found = append(found, namedProduct{entry.name, entry.cpe, match[1]})
		}
	}
	return found
}

// cveQuery sends one query. known is false when the database has nothing for the version,
// and reached is false when it could not be asked.
var cveQuery = func(cpe, version string, options ...string) (document map[string]any, known, reached bool) {
	query := url.Values{"cpe23": {"cpe:2.3:a:" + cpe + ":" + version}}
	for i := 0; i+1 < len(options); i += 2 {
		query.Set(options[i], options[i+1])
	}
	document, status := getJSON(cveAPI+query.Encode(), 8*time.Second)
	if status == 404 {
		return nil, false, true
	}
	return document, document != nil, document != nil
}

func number(value any) (int, bool) {
	f, ok := value.(float64)
	return int(f), ok && f == float64(int(f))
}

func score(value any) float64 {
	switch v := value.(type) {
	case float64:
		return v
	case string:
		f, _ := strconv.ParseFloat(v, 64)
		return f
	}
	return 0
}

// summarize builds a summary from the three answers of the database, or nil when they make no sense.
func summarize(count, exploited, ranked map[string]any) *cveSummary {
	total, ok := number(count["total"])
	entries, isList := ranked["cves"].([]any)
	if !ok || total < 1 || !isList {
		return nil
	}
	summary := &cveSummary{total: total}
	if len(entries) > cveShown {
		entries = entries[:cveShown]
	}
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		if id := text(entry["cve_id"]); cveID.MatchString(id) {
			summary.top = append(summary.top, scoredCVE{id, score(entry["cvss"])})
		}
	}
	if known, ok := number(exploited["total"]); ok {
		summary.exploited = known
	}
	return summary
}

// lookupCVE returns the vulnerabilities recorded for one version of one product.
func lookupCVE(cpe, version string) *cveSummary {
	count, known, reached := cveQuery(cpe, version, "count", "true")
	if reached && !known && strings.Count(version, ".") > 1 {
		// The database files 6.6.1 under 6.6 when it has no entry for the patch release.
		version = version[:strings.LastIndex(version, ".")]
		count, known, _ = cveQuery(cpe, version, "count", "true")
	}
	if !known {
		return nil
	}
	exploited, _, _ := cveQuery(cpe, version, "count", "true", "is_kev", "true")
	ranked, _, _ := cveQuery(cpe, version, "sort_by_epss", "true", "limit", strconv.Itoa(cveShown))
	return summarize(count, exploited, ranked)
}

// describeCVE turns a summary into a severity and a finding.
func describeCVE(name, version string, summary *cveSummary) (severity, finding string) {
	plural := "CVEs"
	if summary.total == 1 {
		plural = "CVE"
	}
	finding = fmt.Sprintf("%s %s has %d known %s", name, version, summary.total, plural)
	if summary.exploited > 0 {
		finding += fmt.Sprintf(", %d exploited in the wild", summary.exploited)
	}
	worst := 0.0
	var named []string
	for _, entry := range summary.top {
		if entry.score > 0 {
			named = append(named, fmt.Sprintf("%s (CVSS %.1f)", entry.id, entry.score))
		} else {
			named = append(named, entry.id)
		}
		if entry.score > worst {
			worst = entry.score
		}
	}
	if len(named) > 0 {
		finding += ". Most likely to be exploited: " + strings.Join(named, ", ")
	}
	severity = "low"
	if summary.exploited > 0 {
		severity = "high"
	} else if worst >= 7 {
		severity = "medium"
	}
	return severity, finding + "; " + backportCaveat
}

// findCVEs looks up every version the open ports name: in the online database when
// `online` allows it, and in the data built into wapper for every version the database
// gave no answer for. It returns the findings, the ports that got an answer, so that the
// short list of flaws is only used where neither source knew anything, and the date of
// the built-in data when some finding comes from it.
func findCVEs(stop <-chan struct{}, results []PortResult, online bool) ([]Note, map[portKey]bool, string) {
	type versionKey struct{ cpe, version string }
	type wantedPort struct {
		key   portKey
		named []namedProduct
	}
	var wanted []wantedPort
	var versions []versionKey
	seen := map[versionKey]bool{}
	for _, result := range results {
		if result.State != "open" {
			continue
		}
		named := productsIn(result.Banner + " " + result.HTTP)
		if len(named) == 0 {
			continue
		}
		wanted = append(wanted, wantedPort{portKey{result.Address, result.Port}, named})
		for _, entry := range named {
			if key := (versionKey{entry.cpe, entry.version}); !seen[key] {
				seen[key] = true
				versions = append(versions, key)
			}
		}
	}
	answers := make([]*cveSummary, len(versions))
	if online {
		asked := len(versions)
		if asked > maxCVEQueries {
			asked = maxCVEQueries
		}
		limited(stop, asked, 8, func(index int) {
			answers[index] = lookupCVE(versions[index].cpe, versions[index].version)
		})
	}
	builtin := ""
	known := map[versionKey]*cveSummary{}
	for index, key := range versions {
		if answers[index] == nil {
			if answers[index] = builtinCVEs.lookup(key.cpe, key.version); answers[index] != nil {
				builtin = builtinCVEs.date
			}
		}
		known[key] = answers[index]
	}
	var notes []Note
	covered := map[portKey]bool{}
	for _, port := range wanted {
		for _, entry := range port.named {
			if summary := known[versionKey{entry.cpe, entry.version}]; summary != nil {
				severity, finding := describeCVE(entry.name, entry.version, summary)
				notes = append(notes, Note{port.key.address, fmt.Sprintf("%d/tcp", port.key.port), severity, finding})
				covered[port.key] = true
			}
		}
	}
	return notes, covered, builtin
}
