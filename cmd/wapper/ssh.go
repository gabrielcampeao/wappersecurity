package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

const (
	msgKexinit  = 20
	maxPacket   = 35000 // RFC 4253 section 6.1
	bannerLines = 20    // a server may send text lines before its version string
	maxLine     = 65536
	strictKex   = "kex-strict-s-v00@openssh.com"
)

var sshKinds = []string{"key exchange", "host key", "cipher", "MAC"}

// Algorithm class -> index of its name-list in SSH_MSG_KEXINIT (server to client direction).
var nameLists = map[string]int{"key exchange": 0, "host key": 1, "cipher": 3, "MAC": 5}

type weakRule struct {
	pattern  *regexp.Regexp
	severity string
}

// Algorithm class -> rules. The first pattern that matches decides.
var weakAlgorithms = map[string][]weakRule{
	"key exchange": {
		{regexp.MustCompile(`diffie-hellman-group1-sha1|rsa1024-sha1`), "high"}, // 1024 bit, Logjam
		{regexp.MustCompile(`sha1`), "medium"},
	},
	"host key": {
		{regexp.MustCompile(`ssh-dss`), "high"},
		{regexp.MustCompile(`ssh-rsa(-cert-v0[01]@openssh\.com)?$`), "low"}, // RSA signature with SHA-1
	},
	"cipher": {
		{regexp.MustCompile(`none|arcfour|3des|^des|blowfish|cast128`), "high"},
		{regexp.MustCompile(`-cbc`), "medium"},
	},
	"MAC": {
		{regexp.MustCompile(`none|md5|ripemd|umac-64|-96`), "medium"},
		{regexp.MustCompile(`hmac-sha1$`), "low"}, // SHA-1 in encrypt-and-MAC mode
	},
}

// parseKexinit returns the offered algorithms of each class from one binary SSH packet.
func parseKexinit(packet []byte) map[string][]string {
	if len(packet) < 6 || packet[5] != msgKexinit {
		return nil
	}
	offset := 6 + 16 // length, padding length, message type and the random cookie
	var lists [][]string
	for i := 0; i < 10; i++ {
		if offset+4 > len(packet) {
			return nil
		}
		length := int(binary.BigEndian.Uint32(packet[offset:]))
		offset += 4
		if length < 0 || length > len(packet) || offset+length > len(packet) {
			return nil
		}
		names := []string{}
		for _, name := range strings.Split(string(packet[offset:offset+length]), ",") {
			if name != "" {
				names = append(names, safe(name, 80))
			}
		}
		lists = append(lists, names)
		offset += length
	}
	algorithms := map[string][]string{}
	for kind, index := range nameLists {
		algorithms[kind] = lists[index]
	}
	return algorithms
}

func contains(list []string, wanted string) bool {
	for _, item := range list {
		if item == wanted {
			return true
		}
	}
	return false
}

func anyContains(list []string, part string) bool {
	for _, item := range list {
		if strings.Contains(item, part) {
			return true
		}
	}
	return false
}

// auditSSH judges a version string and an algorithm offer. Returns (severity, finding) pairs.
func auditSSH(banner string, algorithms map[string][]string) [][2]string {
	var found [][2]string
	if strings.HasPrefix(banner, "SSH-1.") {
		found = append(found, [2]string{"high", "SSH protocol 1 is enabled; it is broken and long obsolete"})
	}
	if algorithms == nil {
		return found
	}
	for _, kind := range sshKinds {
		var names []string
		worst := ""
		for _, name := range algorithms[kind] {
			for _, rule := range weakAlgorithms[kind] {
				if rule.pattern.MatchString(name) {
					names = append(names, name)
					if worst == "" || severityRank(rule.severity) < severityRank(worst) {
						worst = rule.severity
					}
					break
				}
			}
		}
		if len(names) > 0 {
			plural := ""
			if len(names) > 1 {
				plural = "s"
			}
			found = append(found, [2]string{worst, fmt.Sprintf("SSH offers weak %s%s: %s", kind, plural, strings.Join(names, ", "))})
		}
	}
	if !contains(algorithms["key exchange"], strictKex) {
		ciphers, macs := algorithms["cipher"], algorithms["MAC"]
		cbcEtm := anyContains(ciphers, "-cbc") && anyContains(macs, "-etm@")
		if contains(ciphers, "chacha20-poly1305@openssh.com") || cbcEtm {
			found = append(found, [2]string{"medium", "SSH is open to the Terrapin attack (CVE-2023-48795)"})
		}
	}
	return found
}

// sshExchange trades version strings with the server and reads its first binary packet.
func sshExchange(target Target, port int, timeout time.Duration) (banner string, packet []byte, err error) {
	conn, err := net.DialTimeout("tcp", endpoint(target.Address, port), timeout)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	reader := bufio.NewReaderSize(io.LimitReader(conn, maxLine+maxPacket), 4096)
	line := ""
	for i := 0; i < bannerLines; i++ {
		conn.SetReadDeadline(time.Now().Add(timeout))
		line, err = reader.ReadString('\n')
		if strings.HasPrefix(line, "SSH-") {
			break
		}
		if err != nil {
			return "", nil, err
		}
	}
	banner = safe(line, 200)
	if !strings.HasPrefix(banner, "SSH-") {
		return "", nil, nil
	}
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err = fmt.Fprintf(conn, "SSH-2.0-%s\r\n", scanIdentity.sshClient); err != nil {
		return banner, nil, err
	}
	header := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err = io.ReadFull(reader, header); err != nil {
		return banner, nil, err
	}
	length := binary.BigEndian.Uint32(header)
	if length < 2 || length > maxPacket {
		return banner, nil, nil
	}
	body := make([]byte, length)
	if _, err = io.ReadFull(reader, body); err != nil {
		return banner, nil, err
	}
	return banner, append(header, body...), nil
}

// auditSSHServer returns the findings for one SSH server.
func auditSSHServer(target Target, port int, timeout time.Duration) []Note {
	banner := ""
	var packet []byte
	// Servers drop new connections at random when several arrive at once (MaxStartups in
	// OpenSSH), and the scan has just made some, so one failure gets a second try.
	for attempt := 0; attempt < 2 && packet == nil; attempt++ {
		seen, data, _ := sshExchange(target, port, timeout)
		if seen != "" {
			banner = seen
		}
		packet = data
	}
	if banner == "" {
		return nil
	}
	var notes []Note
	for _, found := range auditSSH(banner, parseKexinit(packet)) {
		notes = append(notes, Note{target.Address, fmt.Sprintf("%d/tcp", port), found[0], found[1]})
	}
	return notes
}
