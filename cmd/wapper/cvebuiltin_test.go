package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	// The CVE data built into wapper changes every week, so the tests use none unless they
	// bring their own. TestBuiltinCVEData checks the real data.
	builtinCVEs = cveDatabase{}
	os.Exit(m.Run())
}

var sampleCVEs = cveDatabase{"2026-11-01", map[string][]cveEntry{"openbsd:openssh": {
	{"CVE-2024-6387", 8.1, 0.43, false, []string{">=8.6 <=9.8"}},
	{"CVE-2023-38408", 9.8, 0.60, true, []string{"<9.3"}},
	{"CVE-2018-15473", 5.3, 0.90, true, []string{"<7.8"}},
	{"CVE-2016-0001", 7.0, 0.01, false, []string{"*"}},
	{"CVE-2020-0002", 4.0, 0.01, false, []string{"=6.6"}},
}}}

func TestCompareVersionText(t *testing.T) {
	for _, case_ := range []struct {
		a, b string
		want int
	}{
		{"2.4.49", "2.4.51", -1},
		{"2.4.7", "2.4.49", -1}, // numbers, not text
		{"10.6.28", "10.6.3", 1},
		{"9.8", "9.8", 0},
		{"2.4", "2.4.0", 0},
		{"007", "7", 0},
		{"1.1.1k", "1.1.1", 1}, // OpenSSL letter releases come after
		{"1.1.1k", "1.1.1l", -1},
		{"0.9.8zh", "0.9.8zg", 1},
		{"7.4.0RC1", "7.4.0", -1}, // a release candidate comes before
		{"7.4rc1", "7.4.1", -1},
		{"1.0.2", "1.0.2-beta", 1},
		{"2022.83", "2020.81", 1},
		{"1.99999999999999999999", "1.2", 1}, // no overflow
	} {
		equal(t, fmt.Sprint(case_.a, " ", case_.b, " ", compareVersionText(case_.a, case_.b)),
			fmt.Sprint(case_.a, " ", case_.b, " ", case_.want))
		equal(t, compareVersionText(case_.b, case_.a), -case_.want)
	}
}

func TestAffects(t *testing.T) {
	ssh := []string{">=8.6 <=9.8", "<4.4", "=8.5"}
	for version, want := range map[string]bool{"9.7": true, "9.8": true, "9.9": false, "8.5": true,
		"8.5.1": false, "8.6": true, "4.3": true, "4.4": false, "7.4": false} {
		equal(t, fmt.Sprint(version, " ", affects(ssh, version)), fmt.Sprint(version, " ", want))
	}
	equal(t, affects([]string{"*"}, "1.0"), true)
	equal(t, affects([]string{">2.0 <2.0"}, "2.0"), false)
	equal(t, affects([]string{"~1.0"}, "1.0"), false) // a constraint wapper cannot read matches nothing
	equal(t, affects(nil, "1.0"), false)
}

func TestBuiltinLookup(t *testing.T) {
	summary := sampleCVEs.lookup("openbsd:openssh", "6.6")
	equal(t, summary, &cveSummary{total: 4, exploited: 2,
		top: []scoredCVE{{"CVE-2018-15473", 5.3}, {"CVE-2023-38408", 9.8}, {"CVE-2016-0001", 7.0}}})
	severity, text := describeCVE("OpenSSH", "6.6", summary)
	equal(t, severity, "high")
	has(t, text, "OpenSSH 6.6 has 4 known CVEs, 2 exploited in the wild. Most likely to be exploited: CVE-2018-15473 (CVSS 5.3)")
	equal(t, sampleCVEs.lookup("openbsd:openssh", "9.9").total, 1) // only the CVE of every version
	if sampleCVEs.lookup("f5:nginx", "1.18.0") != nil {
		t.Fatal("a product without data has CVEs")
	}
	equal(t, sampleCVEs.daysOld(time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)), 21)
	equal(t, cveDatabase{}.daysOld(time.Now()), -1)
}

func sshBanner(version string) PortResult {
	return PortResult{Host: "gw", Address: "10.0.0.1", Port: 22, State: "open", Service: "ssh", Banner: "SSH-2.0-OpenSSH_" + version}
}

func TestFindCVEsUsesBuiltinDataWhereTheDatabaseGivesNoAnswer(t *testing.T) {
	stub(t, &builtinCVEs, sampleCVEs)
	results := []PortResult{sshBanner("6.6")}

	// --no-lookup: nothing is asked, the built-in data answers.
	noThirdParties(t)
	notes, covered, builtin := findCVEs(nil, results, false)
	equal(t, len(notes), 1)
	has(t, notes[0].Text, "OpenSSH 6.6 has 4 known CVEs")
	equal(t, covered, map[portKey]bool{{"10.0.0.1", 22}: true})
	equal(t, builtin, "2026-11-01")

	// The database cannot be reached.
	stub(t, &cveQuery, func(string, string, ...string) (map[string]any, bool, bool) { return nil, false, false })
	notes, _, builtin = findCVEs(nil, results, true)
	has(t, notes[0].Text, "has 4 known CVEs")
	equal(t, builtin, "2026-11-01")

	// The database answers, and then it is the one that counts.
	stub(t, &cveQuery, func(cpe, version string, options ...string) (map[string]any, bool, bool) {
		if len(options) > 0 && options[0] == "sort_by_epss" {
			return parse(t, `{"cves": [{"cve_id": "CVE-2018-15473", "cvss": 5.3}]}`), true, true
		}
		return parse(t, `{"total": 57}`), true, true
	})
	notes, _, builtin = findCVEs(nil, results, true)
	has(t, notes[0].Text, "has 57 known CVEs")
	equal(t, builtin, "")
}

func TestBuiltinDataAnswersPastTheQueryLimit(t *testing.T) {
	stub(t, &builtinCVEs, sampleCVEs)
	var results []PortResult
	for minor := 0; minor < maxCVEQueries+5; minor++ {
		result := sshBanner(fmt.Sprintf("9.%d", minor))
		result.Port = 1000 + minor
		results = append(results, result)
	}
	asked := map[string]bool{}
	var lock = make(chan struct{}, 1)
	stub(t, &cveQuery, func(cpe, version string, options ...string) (map[string]any, bool, bool) {
		lock <- struct{}{}
		asked[version] = true
		<-lock
		return nil, false, true // nothing known
	})
	notes, covered, _ := findCVEs(nil, results, true)
	if len(asked) > maxCVEQueries {
		t.Fatalf("%d versions were asked", len(asked))
	}
	equal(t, len(notes), len(results)) // every version got an answer, most from the built-in data
	equal(t, len(covered), len(results))
}

func TestReportsSayWhenBuiltinDataWasUsed(t *testing.T) {
	noThirdParties(t)
	data := sampleCVEs
	data.date = time.Now().UTC().Format("2006-01-02")
	stub(t, &builtinCVEs, data)
	port := sshServer(t, []byte("SSH-2.0-OpenSSH_6.6\r\n"), kexinit(modernSSH))
	code, out, errors := cli(t, "127.0.0.1", "-p", fmt.Sprint(port), "--no-lookup", "-t", "0.5")
	equal(t, code, 0)
	has(t, out, "OpenSSH 6.6 has 4 known CVEs, 2 exploited in the wild")
	has(t, out, "Some CVE findings come from the data built into wapper, from "+data.date+".")
	hasNot(t, out, "is in the range affected by") // the short list stays out where the data answered
	hasNot(t, errors, "days old")

	code, out, _ = cli(t, "127.0.0.1", "-p", fmt.Sprint(port), "--no-lookup", "-t", "0.5", "--json")
	equal(t, code, 0)
	report, _ := hostsOf(t, out)
	equal(t, report["cve_data"], data.date)

	// Old data still answers, with a warning.
	data.date = "2020-01-01"
	stub(t, &builtinCVEs, data)
	_, out, errors = cli(t, "127.0.0.1", "-p", fmt.Sprint(port), "--no-lookup", "-t", "0.5")
	has(t, out, "has 4 known CVEs")
	has(t, errors, "wapper: warning: the CVE data built into wapper is")

	// Without built-in data the report does not mention it.
	stub(t, &builtinCVEs, cveDatabase{})
	_, out, _ = cli(t, "127.0.0.1", "-p", fmt.Sprint(port), "--no-lookup", "-t", "0.5")
	hasNot(t, out, "data built into wapper")
	has(t, out, "OpenSSH 6.6 is in the range affected by CVE-2018-15473") // the short list is the last resort
}

// affectedIDs lists every CVE of the data that affects a version.
func affectedIDs(db cveDatabase, cpe, version string) string {
	var ids []string
	for _, entry := range db.products[cpe] {
		if affects(entry.versions, version) {
			ids = append(ids, entry.id)
		}
	}
	return strings.Join(ids, " ")
}

func TestBuiltinCVEData(t *testing.T) {
	data := cveDatabase{cveDataDate, cveDataProducts}
	if days := data.daysOld(time.Now()); days < 0 {
		t.Fatalf("the built-in CVE data has the date %q", data.date)
	}
	wanted := map[string]bool{}
	for _, p := range products {
		wanted[p.cpe] = true
		if len(data.products[p.cpe]) == 0 {
			t.Errorf("no built-in CVE data for %s: add it to the list in tools/cvedata", p.cpe)
		}
	}
	version := regexp.MustCompile(`^(\*|(=|<|<=|>|>=)[0-9A-Za-z][0-9A-Za-z._+~-]{0,39})$`)
	for cpe, entries := range data.products {
		if !wanted[cpe] {
			t.Errorf("built-in CVE data for %s, which wapper does not recognise", cpe)
		}
		seen := map[string]bool{}
		for _, entry := range entries {
			if !cveID.MatchString(entry.id) || seen[entry.id] {
				t.Errorf("%s: bad or repeated identifier %q", cpe, entry.id)
			}
			seen[entry.id] = true
			if entry.cvss < 0 || entry.cvss > 10 || entry.epss < 0 || entry.epss > 1 || len(entry.versions) == 0 {
				t.Errorf("%s: bad entry %+v", cpe, entry)
			}
			for _, text := range entry.versions {
				for _, constraint := range strings.Fields(text) {
					if !version.MatchString(constraint) {
						t.Errorf("%s %s: unreadable version range %q", cpe, entry.id, text)
					}
				}
			}
		}
	}
	// A few flaws whose affected versions are settled, as a check of the whole chain.
	for _, check := range []struct {
		cpe, id, affected, fixed string
	}{
		{"openbsd:openssh", "CVE-2024-6387", "9.7", "9.9"},
		{"apache:http_server", "CVE-2021-41773", "2.4.49", "2.4.51"},
		{"vsftpd_project:vsftpd", "CVE-2011-2523", "2.3.4", "3.0.5"},
	} {
		has(t, affectedIDs(data, check.cpe, check.affected), check.id)
		hasNot(t, affectedIDs(data, check.cpe, check.fixed), check.id)
	}
	for _, entry := range data.products["apache:http_server"] {
		if entry.id == "CVE-2021-41773" && !entry.kev {
			t.Error("CVE-2021-41773 is not marked as exploited")
		}
	}
}
