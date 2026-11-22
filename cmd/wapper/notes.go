package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	expiryWarningDays = 30
	minRSABits        = 2048
	backportCaveat    = "distributions often patch without changing the version, so confirm it"
)

var (
	severities = []string{"high", "medium", "low", "info"}
	oldTLS     = map[string]bool{"SSLv2": true, "SSLv3": true, "TLSv1": true, "TLSv1.1": true}
)

// Service name -> severity and finding for a port that is open.
var serviceNotes = map[string][2]string{
	"telnet":        {"high", "Telnet sends logins and data in clear text"},
	"ftp":           {"medium", "FTP sends logins and data in clear text"},
	"docker":        {"high", "Docker API without TLS gives root on the host to anyone who reaches it"},
	"exec":          {"high", "rexec is a legacy remote shell without encryption"},
	"login":         {"high", "rlogin is a legacy remote shell without encryption"},
	"shell":         {"high", "rsh is a legacy remote shell without encryption"},
	"redis":         {"medium", "Redis is reachable; confirm it requires authentication"},
	"mongodb":       {"medium", "MongoDB is reachable; confirm it requires authentication"},
	"elasticsearch": {"medium", "Elasticsearch is reachable; confirm it requires authentication"},
	"memcached":     {"medium", "memcached is reachable and has no authentication by default"},
	"etcd":          {"medium", "etcd is reachable; confirm it requires client certificates"},
	"couchdb":       {"medium", "CouchDB is reachable; confirm it requires authentication"},
	"smb":           {"low", "SMB is exposed; it should not be reachable from untrusted networks"},
	"rdp":           {"low", "RDP is exposed; confirm network level authentication and a VPN in front"},
	"vnc":           {"low", "VNC is exposed; confirm it requires a password and encryption"},
}

type versionNote struct {
	pattern      *regexp.Regexp // captures the version, and a suffix that must be empty
	first, fixed []int          // first affected version and first fixed one
	problem      string
}

// Flaws that are well documented and serious enough to check by hand. This list is the
// fallback for when the CVE database is turned off or cannot be reached.
var versionNotes = []versionNote{
	{regexp.MustCompile(`OpenSSH_(\d+\.\d+)`), []int{8, 5}, []int{9, 8},
		"CVE-2024-6387 (regreSSHion), remote code execution on glibc Linux"},
	{regexp.MustCompile(`OpenSSH_(\d+\.\d+)`), []int{2, 3}, []int{7, 8}, "CVE-2018-15473, user name enumeration"},
	{regexp.MustCompile(`Apache/(2\.4\.\d+)`), []int{2, 4, 49}, []int{2, 4, 51},
		"CVE-2021-41773 and CVE-2021-42013, path traversal and remote code execution"},
	{regexp.MustCompile(`vsFTPd (\d+\.\d+\.\d+)`), []int{2, 3, 4}, []int{2, 3, 5}, "CVE-2011-2523, a backdoored release"},
	{regexp.MustCompile(`ProFTPD (\d+\.\d+\.\d+)([\w.]?)`), []int{1, 3, 5}, []int{1, 3, 6},
		"CVE-2015-3306, file copy without authentication through mod_copy"},
	{regexp.MustCompile(`Exim (\d+\.\d+)`), []int{4, 87}, []int{4, 92}, "CVE-2019-10149, remote command execution"},
}

// Note is one finding about a port.
type Note struct {
	Address  string
	Where    string // "22/tcp", "500/udp"
	Severity string // one of severities
	Text     string
}

func versionNumbers(version string) []int {
	var numbers []int
	for _, part := range strings.Split(version, ".") {
		number, _ := strconv.Atoi(part)
		numbers = append(numbers, number)
	}
	return numbers
}

func compareVersions(a, b []int) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return len(a) - len(b)
}

// knownVersionFlaws lists the known flaws of the software version a banner names.
func knownVersionFlaws(banner string) []string {
	var found []string
	for _, entry := range versionNotes {
		match := entry.pattern.FindStringSubmatch(banner)
		if match == nil || len(match) > 2 && match[2] != "" {
			continue
		}
		version := versionNumbers(match[1])
		if compareVersions(entry.first, version) <= 0 && compareVersions(version, entry.fixed) < 0 {
			name := strings.NewReplacer("_", " ", "/", " ").Replace(match[0])
			found = append(found, fmt.Sprintf("%s is in the range affected by %s; %s", name, entry.problem, backportCaveat))
		}
	}
	return found
}

func portNotes(result PortResult, now time.Time, versions bool) []Note {
	if result.State != "open" {
		return nil
	}
	var notes []Note
	note := func(severity, text string) {
		notes = append(notes, Note{result.Address, fmt.Sprintf("%d/tcp", result.Port), severity, text})
	}
	if entry, ok := serviceNotes[result.Service]; ok {
		note(entry[0], entry[1])
	}
	if versions {
		for _, text := range knownVersionFlaws(result.Banner) {
			note("medium", text)
		}
	}
	if oldTLS[result.TLS] {
		severity := "medium"
		if strings.HasPrefix(result.TLS, "SSL") {
			severity = "high" // SSL 2.0 and 3.0 are broken, not just old (DROWN, POODLE)
		}
		note(severity, "the best TLS version offered is the obsolete "+result.TLS)
	}
	if cert := result.Cert; cert != nil {
		if days := cert.daysLeft(now); days < 0 {
			note("medium", "TLS certificate expired on "+cert.Expires)
		} else if days < expiryWarningDays {
			note("low", "TLS certificate expires on "+cert.Expires)
		}
		if cert.SelfSigned {
			note("low", "TLS certificate is self-signed")
		}
		if cert.Mismatch {
			note("low", "TLS certificate does not cover the name "+result.Host)
		}
		if cert.KeyBits > 0 && cert.KeyBits < minRSABits {
			note("medium", fmt.Sprintf("TLS certificate has an RSA key of only %d bits", cert.KeyBits))
		}
		if strings.Contains(cert.Signature, "SHA1") || strings.Contains(cert.Signature, "MD5") {
			note("medium", "TLS certificate is signed with the broken "+cert.Signature)
		}
	}
	return notes
}

func vpnNotes(finding VpnFinding) []Note {
	where := fmt.Sprintf("%d/%s", finding.Port, finding.Transport)
	if strings.Contains(finding.Name, "IKEv1") {
		return []Note{{finding.Address, where, "medium",
			"IKEv1 is still accepted; it is deprecated in favour of IKEv2 (RFC 9395)"}}
	}
	if finding.Name == "PPTP" {
		return []Note{{finding.Address, where, "high",
			"PPTP authentication and encryption (MS-CHAPv2, MPPE) are broken"}}
	}
	return nil
}

func severityRank(severity string) int {
	for index, name := range severities {
		if name == severity {
			return index
		}
	}
	return len(severities)
}

type portKey struct {
	address string
	port    int
}

// wherePort returns the port number of a place such as "22/tcp", or 0.
func wherePort(where string) int {
	number, _ := strconv.Atoi(strings.SplitN(where, "/", 2)[0])
	return number
}

// collectNotes returns all findings, most severe first and then by port. `covered` holds
// the ports the CVE database answered for: the built in list is left out there.
func collectNotes(results []PortResult, findings []VpnFinding, extra []Note, covered map[portKey]bool) []Note {
	notes := []Note{}
	now := time.Now().UTC()
	for _, result := range results {
		notes = append(notes, portNotes(result, now, !covered[portKey{result.Address, result.Port}])...)
	}
	for _, finding := range findings {
		notes = append(notes, vpnNotes(finding)...)
	}
	notes = append(notes, extra...)
	sort.SliceStable(notes, func(a, b int) bool {
		if ra, rb := severityRank(notes[a].Severity), severityRank(notes[b].Severity); ra != rb {
			return ra < rb
		}
		if pa, pb := wherePort(notes[a].Where), wherePort(notes[b].Where); pa != pb {
			return pa < pb
		}
		return notes[a].Text < notes[b].Text
	})
	return notes
}
