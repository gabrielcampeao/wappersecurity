package main

import (
	"sort"
	"strings"
	"time"
	"unicode"
)

// The CVE data compiled into wapper. It lives in cvedata.go, which tools/cvedata writes
// from the NVD, the CISA catalog of known exploited vulnerabilities and the EPSS scores
// of FIRST. Running `go run ./tools/cvedata` before a release brings it up to date.
//
// wapper uses it wherever the online database gives no answer: with --no-lookup, when
// the database cannot be reached or knows nothing of a version, and for the versions
// past the limit of queries. Reading it sends nothing anywhere.

const staleCVEDays = 30 // after this many days the data is called old

// cveEntry is one CVE of one product.
type cveEntry struct {
	id       string
	cvss     float64
	epss     float64 // probability of exploitation in the next 30 days
	kev      bool    // in the CISA catalog of known exploited vulnerabilities
	versions []string
}

type cveDatabase struct {
	date     string // the day the data was built, "2006-01-02"
	products map[string][]cveEntry
}

// builtinCVEs is the data compiled into this binary. Tests replace it with their own,
// since the real data changes with every update.
var builtinCVEs = cveDatabase{cveDataDate, cveDataProducts}

// daysOld returns how many days ago the data was built, or -1 when the date is unknown.
func (db cveDatabase) daysOld(now time.Time) int {
	built, err := time.Parse("2006-01-02", db.date)
	if err != nil {
		return -1
	}
	return int(now.Sub(built).Hours() / 24)
}

// lookup returns what the data records for one version of one product, or nil when no
// CVE affects it.
func (db cveDatabase) lookup(cpe, version string) *cveSummary {
	var matched []cveEntry
	for _, entry := range db.products[cpe] {
		if affects(entry.versions, version) {
			matched = append(matched, entry)
		}
	}
	if len(matched) == 0 {
		return nil
	}
	// The same order as the online database: most likely to be exploited first.
	sort.SliceStable(matched, func(a, b int) bool {
		if matched[a].epss != matched[b].epss {
			return matched[a].epss > matched[b].epss
		}
		return matched[a].cvss > matched[b].cvss
	})
	summary := &cveSummary{total: len(matched)}
	for index, entry := range matched {
		if entry.kev {
			summary.exploited++
		}
		if index < cveShown {
			summary.top = append(summary.top, scoredCVE{entry.id, entry.cvss})
		}
	}
	return summary
}

// affects reports whether a version is in any of the ranges. A range is "*" for every
// version, or constraints separated by spaces, all of which must hold: "=8.5", "<4.4",
// ">=8.6 <=9.8".
func affects(ranges []string, version string) bool {
	for _, text := range ranges {
		if text == "*" {
			return true
		}
		holds := true
		for _, constraint := range strings.Fields(text) {
			operator := strings.TrimRight(constraint, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._+~-")
			order := compareVersionText(version, constraint[len(operator):])
			switch operator {
			case "=":
				holds = holds && order == 0
			case "<":
				holds = holds && order < 0
			case "<=":
				holds = holds && order <= 0
			case ">":
				holds = holds && order > 0
			case ">=":
				holds = holds && order >= 0
			default:
				holds = false // a constraint this version of wapper cannot read
			}
		}
		if holds {
			return true
		}
	}
	return false
}

// versionParts splits a version into numbers and words: "1.1.1k" is 1, 1, 1, "k" and
// "7.4.0RC1" is 7, 4, 0, "rc", 1.
func versionParts(version string) []string {
	var parts []string
	current := ""
	kind := 0 // 1 for digits, 2 for letters
	for _, r := range strings.ToLower(version) {
		next := 0
		switch {
		case unicode.IsDigit(r):
			next = 1
		case unicode.IsLetter(r):
			next = 2
		}
		if next != kind && current != "" {
			parts = append(parts, current)
			current = ""
		}
		if next != 0 {
			current += string(r)
		}
		kind = next
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}

var preRelease = map[string]bool{"alpha": true, "beta": true, "rc": true, "pre": true, "dev": true, "preview": true}

func isNumber(part string) bool { return part != "" && part[0] >= '0' && part[0] <= '9' }

// compareVersionText orders two version numbers. Numbers compare as numbers, and a number
// comes after a word, so 7.4rc1 is before 7.4.1. Of two versions where one goes on
// after the other ends, the longer one is later (1.1.1k after 1.1.1), unless what follows
// is zeros (2.4 is 2.4.0) or a pre-release (7.4.0rc1 before 7.4.0).
func compareVersionText(a, b string) int {
	left, right := versionParts(a), versionParts(b)
	for index := 0; index < len(left) && index < len(right); index++ {
		x, y := left[index], right[index]
		switch {
		case isNumber(x) && isNumber(y):
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
			if x != y {
				return strings.Compare(x, y)
			}
		case isNumber(x):
			return 1
		case isNumber(y):
			return -1
		case x != y:
			return strings.Compare(x, y)
		}
	}
	var rest []string
	longer := 1
	if len(left) > len(right) {
		rest = left[len(right):]
	} else {
		rest, longer = right[len(left):], -1
	}
	if len(rest) == 0 {
		return 0
	}
	if preRelease[rest[0]] {
		return -longer
	}
	for _, part := range rest {
		if !isNumber(part) || strings.TrimLeft(part, "0") != "" {
			return longer
		}
	}
	return 0 // only zeros follow
}

func sign(number int) int {
	switch {
	case number < 0:
		return -1
	case number > 0:
		return 1
	}
	return 0
}

// cveDataLine is the line of the text report that says the built-in data was used.
func cveDataLine(date string) string {
	return "Some CVE findings come from the data built into wapper, from " + date + "."
}
