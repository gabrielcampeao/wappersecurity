package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got: %#v\nwant: %#v", got, want)
	}
}

func has(t *testing.T, text, part string) {
	t.Helper()
	if !strings.Contains(text, part) {
		t.Fatalf("%q not found in:\n%s", part, text)
	}
}

func stub[T any](t *testing.T, variable *T, value T) {
	old := *variable
	*variable = value
	t.Cleanup(func() { *variable = old })
}

func match(vulnerable bool, criteria string, bounds ...string) nvdMatch {
	m := nvdMatch{Vulnerable: vulnerable, Criteria: criteria}
	for _, bound := range bounds {
		name, value, _ := strings.Cut(bound, "=")
		switch name {
		case "si":
			m.VersionStartIncluding = value
		case "se":
			m.VersionStartExcluding = value
		case "ei":
			m.VersionEndIncluding = value
		case "ee":
			m.VersionEndExcluding = value
		}
	}
	return m
}

func cveWith(id string, matches ...nvdMatch) nvdCVE {
	cve := nvdCVE{ID: id}
	cve.Configurations = append(cve.Configurations, struct {
		Nodes []struct {
			CpeMatch []nvdMatch `json:"cpeMatch"`
		} `json:"nodes"`
	}{Nodes: []struct {
		CpeMatch []nvdMatch `json:"cpeMatch"`
	}{{CpeMatch: matches}}})
	return cve
}

var openssh = product{"openbsd:openssh", regexp.MustCompile(`p\d+$`)}

func TestRanges(t *testing.T) {
	cve := cveWith("CVE-2024-6387",
		match(true, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "si=8.6", "ei=9.8"),
		match(true, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "ee=4.4p1"),
		match(true, "cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*"),
		match(true, "cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*"), // repeated
		match(true, "cpe:2.3:a:openbsd:openssh:-:*:*:*:*:*:*:*"),    // no version applies
		match(false, "cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"),
		match(true, "cpe:2.3:a:openbsd:openssh_other:1.0:*:*:*:*:*:*:*"),
		match(true, "cpe:2.3:o:openbsd:openssh:1.0:*:*:*:*:*:*:*"), // an operating system, not the application
		match(true, "cpe:2.3:a:openbsd:openssh:bad version!:*:*:*:*:*:*:*"),
		match(true, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "se=1.0", "ee=bad version!"),
	)
	equal(t, ranges(cve, openssh), []string{"<4.4", "=8.5", ">=8.6 <=9.8"})

	every := cveWith("CVE-2000-0001", match(true, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"),
		match(true, "cpe:2.3:a:openbsd:openssh:2.0:*:*:*:*:*:*:*"))
	equal(t, ranges(every, openssh), []string{"*"})

	platform := cveWith("CVE-2020-0001", match(false, "cpe:2.3:a:openbsd:openssh:8.0:*:*:*:*:*:*:*"),
		match(true, "cpe:2.3:a:other:product:1.0:*:*:*:*:*:*:*"))
	equal(t, len(ranges(platform, openssh)), 0) // OpenSSH is only the platform here

	jetty := product{"eclipse:jetty", regexp.MustCompile(`\.v\d{8}$`)}
	equal(t, ranges(cveWith("CVE-2023-0001", match(true, "cpe:2.3:a:eclipse:jetty:*:*:*:*:*:*:*:*", "ee=9.4.53.v20231009")), jetty),
		[]string{"<9.4.53"})
}

func TestCVSSPrefersTheNewestPrimaryScore(t *testing.T) {
	var cve nvdCVE
	equal(t, json.Unmarshal([]byte(`{"metrics": {
		"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 5.0}}],
		"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 7.5}}, {"type": "Primary", "cvssData": {"baseScore": 9.8}}],
		"ssvcV203": [{"other": true}]}}`), &cve), nil)
	equal(t, cvss(cve), 9.8)
	delete(cve.Metrics, "cvssMetricV31")
	equal(t, cvss(cve), 5.0)
	equal(t, cvss(nvdCVE{}), 0.0)
}

// feeds serves an NVD, a CISA catalog and EPSS scores. The first NVD request fails, to
// check that it is asked again.
func feeds(t *testing.T) (requests *atomic.Int32) {
	requests = &atomic.Int32{}
	page := func(start int) string {
		all := []string{
			`{"cve": {"id": "CVE-2023-38408", "vulnStatus": "Analyzed", "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8}}]},
			  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.3p2"}]}]}]}}`,
			`{"cve": {"id": "CVE-2023-99999", "vulnStatus": "Rejected"}}`,
			`{"cve": {"id": "CVE-2018-15473", "vulnStatus": "Modified", "metrics": {"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 5.0}}]},
			  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndIncluding": "7.7"}]}]}]}}`,
		}
		end := start + 2
		if end > len(all) {
			end = len(all)
		}
		return fmt.Sprintf(`{"totalResults": %d, "vulnerabilities": [%s]}`, len(all), strings.Join(all[start:end], ","))
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nvd":
			if requests.Add(1) == 1 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			if r.URL.Query().Get("virtualMatchString") != "cpe:2.3:a:openbsd:openssh" || !strings.Contains(r.URL.RawQuery, "noRejected") {
				http.Error(w, "unexpected query "+r.URL.RawQuery, http.StatusBadRequest)
				return
			}
			start := 0
			fmt.Sscan(r.URL.Query().Get("startIndex"), &start)
			io.WriteString(w, page(start))
		case "/kev":
			io.WriteString(w, `{"catalogVersion": "2026.11.20", "vulnerabilities": [{"cveID": "CVE-2018-15473"}, {"cveID": "CVE-2021-41773"}]}`)
		case "/epss":
			var archive bytes.Buffer
			zipper := gzip.NewWriter(&archive)
			io.WriteString(zipper, "#model_version:v2025.03.14,score_date:2026-11-22T12:55:00Z\ncve,epss,percentile\n"+
				"CVE-2023-38408,0.612345,0.98\nCVE-2018-15473,0.9,0.99\nCVE-2000-0001,not a number,0.1\n")
			zipper.Close()
			w.Write(archive.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	stub(t, &nvdURL, server.URL+"/nvd")
	stub(t, &kevURL, server.URL+"/kev")
	stub(t, &epssURL, server.URL+"/epss")
	stub(t, &pause, 0)
	stub(t, &retryWait, 0)
	stub(t, &pageSize, 2)
	stub(t, &products, []product{openssh})
	stub(t, &now, func() time.Time { return time.Date(2026, 11, 22, 8, 0, 0, 0, time.UTC) })
	return requests
}

func TestCollect(t *testing.T) {
	requests := feeds(t)
	var log bytes.Buffer
	data, sources, err := collect(&fetcher{client: http.DefaultClient, log: &log})
	equal(t, err, nil)
	equal(t, data["openbsd:openssh"], []entry{
		{"CVE-2018-15473", 5.0, 0.9, true, []string{"<=7.7"}},
		{"CVE-2023-38408", 9.8, 0.6123, false, []string{"<9.3"}}, // p2 removed, EPSS rounded
	})
	equal(t, sources, "NVD on 2026-11-22, CISA catalog 2026.11.20, EPSS scores of 2026-11-22")
	equal(t, requests.Load(), int32(3)) // one failure, then two pages
	has(t, log.String(), "trying again")
}

func TestFeedsThatFailStopTheUpdate(t *testing.T) {
	feeds(t)
	stub(t, &attempts, 2)
	stub(t, &kevURL, nvdURL+"/missing")
	_, _, err := collect(&fetcher{client: http.DefaultClient, log: io.Discard})
	has(t, fmt.Sprint(err), "404")
}

func TestRenderIsGoThatReadsBack(t *testing.T) {
	data := map[string][]entry{
		"openbsd:openssh": {{"CVE-2018-15473", 5.0, 0.9, true, []string{"<=7.7"}},
			{"CVE-2024-6387", 8.1, 0.43, false, []string{"<4.4", ">=8.6 <=9.8"}}},
		"apache:http_server": {{"CVE-2021-41773", 7.5, 0.94, true, []string{"=2.4.49"}}},
	}
	source, err := render(data, "2026-11-22", "test sources")
	equal(t, err, nil)
	if _, err := parser.ParseFile(token.NewFileSet(), "cvedata.go", source, 0); err != nil {
		t.Fatal(err)
	}
	text := string(source)
	has(t, text, "// Code generated by tools/cvedata. DO NOT EDIT.")
	has(t, text, `const cveDataDate = "2026-11-22"`)
	has(t, text, "\t\t{\"CVE-2024-6387\", 8.1, 0.43, false, []string{\"<4.4\", \">=8.6 <=9.8\"}},\n")
	if strings.Index(text, "apache:http_server") > strings.Index(text, "openbsd:openssh") {
		t.Error("products are not sorted")
	}
	equal(t, previous(text), map[string]map[string]bool{
		"apache:http_server": {"CVE-2021-41773": true},
		"openbsd:openssh":    {"CVE-2018-15473": true, "CVE-2024-6387": false},
	})
	again, _ := render(data, "2026-11-22", "test sources")
	equal(t, string(again), text) // the same data gives the same file
}

func TestSortEntries(t *testing.T) {
	entries := []entry{{id: "CVE-2024-10000"}, {id: "CVE-2024-9999"}, {id: "CVE-1999-0001"}}
	sortEntries(entries)
	equal(t, []string{entries[0].id, entries[1].id, entries[2].id}, []string{"CVE-1999-0001", "CVE-2024-9999", "CVE-2024-10000"})
}

func TestCompare(t *testing.T) {
	stub(t, &products, []product{openssh})
	old := map[string]map[string]bool{"openbsd:openssh": {"CVE-2018-15473": false, "CVE-2016-0001": false}}
	data := map[string][]entry{"openbsd:openssh": {{id: "CVE-2018-15473", kev: true}, {id: "CVE-2024-6387"}}}
	summary, err := compare(old, data, "test sources", false)
	equal(t, err, nil)
	has(t, summary, "| openbsd:openssh | 2 | 1 | 1 | 1 |")
	has(t, summary, "New CVEs: CVE-2024-6387\n")
	has(t, summary, "Newly in the CISA catalog of known exploited vulnerabilities: CVE-2018-15473\n")
	has(t, summary, "Removed (rejected, or no longer listed for the product): CVE-2016-0001\n")
	has(t, summary, "Sources: test sources.")

	// An answer with far fewer CVEs than before is an outage, not news.
	many := map[string]bool{}
	for i := 0; i < 100; i++ {
		many[fmt.Sprintf("CVE-2020-%04d", i)] = false
	}
	_, err = compare(map[string]map[string]bool{"openbsd:openssh": many}, data, "", false)
	has(t, fmt.Sprint(err), "would drop from 100 to 2 CVEs")
	_, err = compare(map[string]map[string]bool{"openbsd:openssh": many}, data, "", true)
	equal(t, err, nil)
	_, err = compare(old, map[string][]entry{}, "", true)
	has(t, fmt.Sprint(err), "no CVEs for openbsd:openssh")
}

func TestRun(t *testing.T) {
	feeds(t)
	folder := t.TempDir()
	output, summary := filepath.Join(folder, "cvedata.go"), filepath.Join(folder, "summary.md")
	equal(t, run(output, summary, false, io.Discard), nil)
	source, err := os.ReadFile(output)
	equal(t, err, nil)
	has(t, string(source), `{"CVE-2023-38408", 9.8, 0.6123, false, []string{"<9.3"}},`)
	has(t, string(source), "// Sources: NVD on 2026-11-22, CISA catalog 2026.11.20, EPSS scores of 2026-11-22.")
	text, err := os.ReadFile(summary)
	equal(t, err, nil)
	has(t, string(text), "| openbsd:openssh | 2 | 2 | 1 | 0 |")

	// The second run compares with the file of the first.
	equal(t, run(output, summary, false, io.Discard), nil)
	text, _ = os.ReadFile(summary)
	has(t, string(text), "| openbsd:openssh | 2 | 0 | 0 | 0 |")
}
