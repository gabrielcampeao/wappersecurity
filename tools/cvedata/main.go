// cvedata builds cmd/wapper/cvedata.go, the CVE data compiled into wapper, from three
// public sources: the NVD for the versions each CVE affects and its CVSS score, the CISA
// catalog of known exploited vulnerabilities, and the EPSS scores of FIRST. Run it by hand
// before a release, then run the tests.
//
// wapper itself never contacts these sources. Only this program does, at build time.
//
//	go run ./tools/cvedata -o cmd/wapper/cvedata.go -summary summary.md
//
// NVD_API_KEY, when set, raises the request limit of the NVD from 5 to 50 in 30 seconds.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	nvdURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	kevURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

	pause     = 6500 * time.Millisecond // between NVD requests: 5 in 30 seconds without a key
	keyPause  = 700 * time.Millisecond  // 50 in 30 seconds with one
	retryWait = 15 * time.Second        // the NVD often answers 503 for a while
	attempts  = 6
	pageSize  = 2000 // the most results the NVD returns at once
	now       = time.Now
)

// shrinkLimit stops an update in which a product loses more than a tenth of its CVEs,
// which happens when the NVD answers with part of the data during an outage.
const shrinkLimit = 0.9

type product struct {
	cpe   string         // vendor:product of the CPE name
	clean *regexp.Regexp // removed from version numbers, to match what banners show
}

// The products wapper recognises. Keep this list in step with `products` in
// cmd/wapper/cve.go: a test there fails when a product has no data.
var products = []product{
	{"apache:http_server", nil},
	{"dropbear_ssh_project:dropbear_ssh", nil},
	{"eclipse:jetty", regexp.MustCompile(`\.v\d{8}$`)}, // 9.4.53.v20231009: banners show 9.4.53
	{"exim:exim", nil},
	{"f5:nginx", nil},
	{"lighttpd:lighttpd", nil},
	{"mariadb:mariadb", nil},
	{"openbsd:openssh", regexp.MustCompile(`p\d+$`)}, // 9.8p1: banners are read as 9.8
	{"openresty:openresty", nil},
	{"openssl:openssl", nil},
	{"php:php", nil},
	{"proftpd:proftpd", nil},
	{"vsftpd_project:vsftpd", nil},
}

var (
	validVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~-]{0,39}$`)
	validID      = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
)

// entry is one CVE of one product, as wapper stores it.
type entry struct {
	id       string
	cvss     float64
	epss     float64
	kev      bool
	versions []string // ">=8.6 <=9.8", "<4.4", "=8.5" or "*"
}

// NVD API 2.0

type nvdMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type nvdCVE struct {
	ID         string `json:"id"`
	VulnStatus string `json:"vulnStatus"`
	Metrics    map[string][]struct {
		Type     string `json:"type"`
		CvssData struct {
			BaseScore float64 `json:"baseScore"`
		} `json:"cvssData"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CpeMatch []nvdMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdPage struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

// cvss returns the base score, preferring the newest common version and the score of
// the NVD itself over one a vendor submitted.
func cvss(cve nvdCVE) float64 {
	for _, version := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"} {
		metrics := cve.Metrics[version]
		for _, metric := range metrics {
			if metric.Type == "Primary" {
				return metric.CvssData.BaseScore
			}
		}
		if len(metrics) > 0 {
			return metrics[0].CvssData.BaseScore
		}
	}
	return 0
}

// ranges turns the configurations of a CVE into the version ranges of one product. A CVE
// that names the product only as the platform another product runs on has none.
func ranges(cve nvdCVE, p product) []string {
	clean := func(version string) (string, bool) {
		if p.clean != nil {
			version = p.clean.ReplaceAllString(version, "")
		}
		return version, validVersion.MatchString(version)
	}
	seen := map[string]bool{}
	for _, configuration := range cve.Configurations {
		for _, node := range configuration.Nodes {
			for _, match := range node.CpeMatch {
				parts := strings.Split(match.Criteria, ":")
				if !match.Vulnerable || len(parts) < 6 || parts[2] != "a" || parts[3]+":"+parts[4] != p.cpe {
					continue
				}
				switch parts[5] {
				case "-": // no version applies
					continue
				case "*":
					var constraints []string
					valid := true
					for _, bound := range [][2]string{{">=", match.VersionStartIncluding}, {">", match.VersionStartExcluding},
						{"<=", match.VersionEndIncluding}, {"<", match.VersionEndExcluding}} {
						if bound[1] == "" {
							continue
						}
						version, ok := clean(bound[1])
						valid = valid && ok
						constraints = append(constraints, bound[0]+version)
					}
					if !valid {
						continue
					}
					if len(constraints) == 0 {
						constraints = []string{"*"} // every version
					}
					seen[strings.Join(constraints, " ")] = true
				default:
					if version, ok := clean(parts[5]); ok {
						seen["="+version] = true
					}
				}
			}
		}
	}
	if seen["*"] {
		return []string{"*"}
	}
	var list []string
	for text := range seen {
		list = append(list, text)
	}
	sort.Strings(list)
	return list
}

type fetcher struct {
	client *http.Client
	key    string
	asked  bool // an NVD request was made, so the next one waits
	log    io.Writer
}

// get downloads a URL, trying again after a failure.
func (f *fetcher) get(address string, header map[string]string) ([]byte, error) {
	var last error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			fmt.Fprintf(f.log, "  %v, trying again\n", last)
			time.Sleep(retryWait * time.Duration(attempt-1))
		}
		request, err := http.NewRequest("GET", address, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("User-Agent", "wapper-cvedata")
		for name, value := range header {
			request.Header.Set(name, value)
		}
		response, err := f.client.Do(request)
		if err != nil {
			last = err
			continue
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 256<<20))
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			last = fmt.Errorf("%s answered %s", address, response.Status)
			continue
		}
		if err != nil {
			last = err
			continue
		}
		return data, nil
	}
	return nil, last
}

// nvd returns every CVE of a product that is not rejected.
func (f *fetcher) nvd(p product) ([]nvdCVE, error) {
	wait := pause
	header := map[string]string{}
	if f.key != "" {
		wait, header["apiKey"] = keyPause, f.key
	}
	var found []nvdCVE
	for start := 0; ; {
		if f.asked {
			time.Sleep(wait)
		}
		f.asked = true
		query := url.Values{"virtualMatchString": {"cpe:2.3:a:" + p.cpe}, "resultsPerPage": {strconv.Itoa(pageSize)},
			"startIndex": {strconv.Itoa(start)}}
		data, err := f.get(nvdURL+"?"+query.Encode()+"&noRejected", header)
		if err != nil {
			return nil, err
		}
		var page nvdPage
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, fmt.Errorf("NVD answer for %s: %v", p.cpe, err)
		}
		for _, item := range page.Vulnerabilities {
			if item.CVE.VulnStatus != "Rejected" {
				found = append(found, item.CVE)
			}
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			return found, nil
		}
	}
}

// kev returns the CVEs in the CISA catalog of known exploited vulnerabilities.
func (f *fetcher) kev() (map[string]bool, string, error) {
	data, err := f.get(kevURL, nil)
	if err != nil {
		return nil, "", err
	}
	var catalog struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		return nil, "", fmt.Errorf("CISA catalog: %v", err)
	}
	if len(catalog.Vulnerabilities) == 0 {
		return nil, "", errors.New("the CISA catalog is empty")
	}
	known := map[string]bool{}
	for _, item := range catalog.Vulnerabilities {
		known[item.CveID] = true
	}
	return known, catalog.CatalogVersion, nil
}

// epss returns the probability of exploitation of every CVE, and the day it was scored.
func (f *fetcher) epss() (map[string]float64, string, error) {
	data, err := f.get(epssURL, nil)
	if err != nil {
		return nil, "", err
	}
	archive, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("EPSS scores: %v", err)
	}
	reader := bufio.NewReader(archive)
	// #model_version:v2025.03.14,score_date:2026-11-22T12:55:00Z
	first, err := reader.ReadString('\n')
	if err != nil {
		return nil, "", fmt.Errorf("EPSS scores: %v", err)
	}
	day := ""
	if _, after, found := strings.Cut(first, "score_date:"); found && len(after) >= 10 {
		day = after[:10]
	}
	rows := csv.NewReader(reader)
	scores := map[string]float64{}
	for {
		row, err := rows.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("EPSS scores: %v", err)
		}
		if len(row) < 2 || row[0] == "cve" {
			continue
		}
		if score, err := strconv.ParseFloat(row[1], 64); err == nil && score >= 0 && score <= 1 {
			scores[row[0]] = score
		}
	}
	if len(scores) == 0 {
		return nil, "", errors.New("no EPSS scores")
	}
	return scores, day, nil
}

// collect builds the entries of every product.
func collect(f *fetcher) (map[string][]entry, string, error) {
	known, catalog, err := f.kev()
	if err != nil {
		return nil, "", err
	}
	scores, scored, err := f.epss()
	if err != nil {
		return nil, "", err
	}
	data := map[string][]entry{}
	for _, p := range products {
		cves, err := f.nvd(p)
		if err != nil {
			return nil, "", err
		}
		seen := map[string]bool{}
		for _, cve := range cves {
			versions := ranges(cve, p)
			if len(versions) == 0 || !validID.MatchString(cve.ID) || seen[cve.ID] {
				continue
			}
			seen[cve.ID] = true
			data[p.cpe] = append(data[p.cpe], entry{cve.ID, cvss(cve), math.Round(scores[cve.ID]*1e4) / 1e4, known[cve.ID], versions})
		}
		sortEntries(data[p.cpe])
		fmt.Fprintf(f.log, "%s: %d CVEs\n", p.cpe, len(data[p.cpe]))
	}
	return data, fmt.Sprintf("NVD on %s, CISA catalog %s, EPSS scores of %s", now().UTC().Format("2006-01-02"), catalog, scored), nil
}

// sortEntries orders CVEs by year and number, so that an update changes few lines.
func sortEntries(entries []entry) {
	key := func(id string) (int, int) {
		parts := strings.Split(id, "-")
		year, _ := strconv.Atoi(parts[1])
		number, _ := strconv.Atoi(parts[2])
		return year, number
	}
	sort.Slice(entries, func(a, b int) bool {
		ya, na := key(entries[a].id)
		yb, nb := key(entries[b].id)
		if ya != yb {
			return ya < yb
		}
		return na < nb
	})
}

func number(value float64) string { return strconv.FormatFloat(value, 'f', -1, 64) }

// render writes the Go source of cvedata.go, one CVE per line.
func render(data map[string][]entry, day, sources string) ([]byte, error) {
	var text strings.Builder
	text.WriteString("// Code generated by tools/cvedata. DO NOT EDIT.\n//\n")
	fmt.Fprintf(&text, "// Sources: %s.\n\npackage main\n\n", sources)
	fmt.Fprintf(&text, "// cveDataDate is the day this data was built.\nconst cveDataDate = %q\n\n", day)
	text.WriteString("// cveDataProducts lists the CVEs of each product: CVSS score, EPSS score, whether it is\n" +
		"// known to be exploited, and the versions it affects.\nvar cveDataProducts = map[string][]cveEntry{\n")
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(&text, "\t%q: {\n", key)
		for _, e := range data[key] {
			quoted := make([]string, len(e.versions))
			for i, version := range e.versions {
				quoted[i] = strconv.Quote(version)
			}
			fmt.Fprintf(&text, "\t\t{%q, %s, %s, %t, []string{%s}},\n", e.id, number(e.cvss), number(e.epss), e.kev, strings.Join(quoted, ", "))
		}
		text.WriteString("\t},\n")
	}
	text.WriteString("}\n")
	return format.Source([]byte(text.String()))
}

var (
	productLine = regexp.MustCompile(`^\t"([^"]+)": \{$`)
	entryLine   = regexp.MustCompile(`^\t\t\{"(CVE-[0-9-]+)", [^,]+, [^,]+, (true|false), `)
)

// previous reads the CVE identifiers, and whether each is known to be exploited, from the
// file this program wrote last time.
func previous(source string) map[string]map[string]bool {
	data := map[string]map[string]bool{}
	product := ""
	for _, line := range strings.Split(source, "\n") {
		if found := productLine.FindStringSubmatch(line); found != nil {
			product = found[1]
			data[product] = map[string]bool{}
		} else if found := entryLine.FindStringSubmatch(line); found != nil && product != "" {
			data[product][found[1]] = found[2] == "true"
		}
	}
	return data
}

// compare checks that no product lost too many CVEs, and describes what changed.
func compare(old map[string]map[string]bool, data map[string][]entry, sources string, force bool) (string, error) {
	var summary strings.Builder
	summary.WriteString("Update of the CVE data compiled into wapper, built by `tools/cvedata`.\n\n")
	summary.WriteString("| Product | CVEs | New | Newly exploited | Removed |\n|---|---:|---:|---:|---:|\n")
	var added, exploited, removed []string
	for _, p := range products {
		before := old[p.cpe]
		if len(data[p.cpe]) == 0 {
			return "", fmt.Errorf("no CVEs for %s; the NVD may have answered with part of the data", p.cpe)
		}
		if !force && float64(len(data[p.cpe])) < shrinkLimit*float64(len(before)) {
			return "", fmt.Errorf("%s would drop from %d to %d CVEs; the NVD may have answered with part of the data (use -force to accept)",
				p.cpe, len(before), len(data[p.cpe]))
		}
		current := map[string]bool{}
		var counts [3]int
		for _, e := range data[p.cpe] {
			current[e.id] = true
			wasKEV, existed := before[e.id]
			if !existed {
				counts[0]++
				added = append(added, e.id)
			}
			if e.kev && !wasKEV {
				counts[1]++
				exploited = append(exploited, e.id)
			}
		}
		for id := range before {
			if !current[id] {
				counts[2]++
				removed = append(removed, id)
			}
		}
		fmt.Fprintf(&summary, "| %s | %d | %d | %d | %d |\n", p.cpe, len(data[p.cpe]), counts[0], counts[1], counts[2])
	}
	list := func(title string, ids []string) {
		if len(ids) == 0 {
			return
		}
		sort.Strings(ids)
		unique := ids[:1] // a CVE of several products, such as an HTTP/2 flaw, is listed once
		for _, id := range ids[1:] {
			if id != unique[len(unique)-1] {
				unique = append(unique, id)
			}
		}
		ids = unique
		shown := ids
		if len(shown) > 40 {
			shown = shown[:40]
		}
		fmt.Fprintf(&summary, "\n%s: %s", title, strings.Join(shown, ", "))
		if len(ids) > len(shown) {
			fmt.Fprintf(&summary, " and %d more", len(ids)-len(shown))
		}
		summary.WriteString("\n")
	}
	list("New CVEs", added)
	list("Newly in the CISA catalog of known exploited vulnerabilities", exploited)
	list("Removed (rejected, or no longer listed for the product)", removed)
	fmt.Fprintf(&summary, "\nSources: %s. EPSS scores change every day, so most lines of the file change.\n", sources)
	return summary.String(), nil
}

func run(output, summaryPath string, force bool, log io.Writer) error {
	f := &fetcher{client: &http.Client{Timeout: 2 * time.Minute}, key: os.Getenv("NVD_API_KEY"), log: log}
	data, sources, err := collect(f)
	if err != nil {
		return err
	}
	old := map[string]map[string]bool{}
	if source, err := os.ReadFile(output); err == nil {
		old = previous(string(source))
	}
	summary, err := compare(old, data, sources, force)
	if err != nil {
		return err
	}
	source, err := render(data, now().UTC().Format("2006-01-02"), sources)
	if err != nil {
		return err
	}
	if err := os.WriteFile(output, source, 0o644); err != nil {
		return err
	}
	fmt.Fprint(log, "\n"+summary)
	if summaryPath != "" {
		return os.WriteFile(summaryPath, []byte(summary), 0o644)
	}
	return nil
}

func main() {
	output := flag.String("o", "cmd/wapper/cvedata.go", "file to write")
	summary := flag.String("summary", "", "also write a summary of the changes, in Markdown, to this file")
	force := flag.Bool("force", false, "accept data in which a product lost more than a tenth of its CVEs")
	flag.Parse()
	if err := run(*output, *summary, *force, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "cvedata:", err)
		os.Exit(1)
	}
}
