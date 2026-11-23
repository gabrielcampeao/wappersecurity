package main

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	ikePort     = 500
	ikeNatPort  = 4500 // IKE packets on this port carry a four byte zero marker
	openvpnPort = 1194
	pptpPort    = 1723
	pptpCookie  = 0x1A2B3C4D
	pptpSize    = 156
)

// TCP ports added to a scan when --vpn is given.
var vpnTCPPorts = []int{443, 943, openvpnPort, pptpPort, 4443, 8443, 10443}

func unhex(text string) []byte {
	data, err := hex.DecodeString(text)
	if err != nil {
		panic(err)
	}
	return data
}

type ikeVendor struct {
	prefix []byte
	name   string
}

// Vendor ID payloads that name the IKE implementation.
var ikeVendors = func() []ikeVendor {
	strongswan := md5.Sum([]byte("strongSwan")) // the vendor ID is the MD5 of the product name
	return []ikeVendor{
		{strongswan[:], "strongSwan"},
		{unhex("12f5f28c457168a9702d9fe274cc"), "Cisco Unity"},
		{unhex("1e2b516905991c7d7c96fcbfb587e461"), "Microsoft"},
	}
}()

type webPortal struct {
	name, path string
	marker     *regexp.Regexp
}

// Login pages of SSL VPN products: product, path and text found in a 200 response.
var webPortals = []webPortal{
	{"Fortinet FortiGate SSL VPN", "/remote/login", regexp.MustCompile(`/remote/logincheck|FortiToken`)},
	{"Palo Alto GlobalProtect", "/global-protect/login.esp", regexp.MustCompile(`GlobalProtect`)},
	{"Cisco AnyConnect (ASA)", "/+CSCOE+/logon.html", regexp.MustCompile(`webvpn`)},
	{"Ivanti Connect Secure (Pulse)", "/dana-na/auth/url_default/welcome.cgi",
		regexp.MustCompile(`DSSIGNIN|Pulse Secure|Ivanti Connect`)},
	{"SonicWall SSL VPN", "/cgi-bin/welcome", regexp.MustCompile(`(?i)sonicwall`)},
	{"Citrix Gateway", "/vpn/index.html", regexp.MustCompile(`Citrix Gateway|NetScaler|/vpn/js/`)},
}

const (
	ivantiVersionPath = "/dana-na/nc/nc_gina_ver.txt"
	sstpRequest       = "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
		"Host: %s\r\nContent-Length: 18446744073709551615\r\n\r\n"
)

var (
	okStatus      = regexp.MustCompile(`^HTTP/1\.[01] 200\b`)
	ivantiVersion = regexp.MustCompile(`ProductVersion"\s+VALUE="([\w.]+)"`)
	serverHeader  = regexp.MustCompile(`(?im)^Server:\s*(.+?)\s*$`)
	// An SSTP server answers with the same impossible length the request carries.
	sstpLength = regexp.MustCompile(`(?im)^Content-Length:[ \t]*18446744073709551615[ \t]*\r?$`)
)

// VpnFinding is one VPN service found on a host.
type VpnFinding struct {
	Host      string
	Address   string
	Port      int
	Transport string // "tcp" or "udp"
	Name      string
	Detail    string
}

func random(size int) []byte {
	data := make([]byte, size)
	rand.Read(data)
	return data
}

// udpExchange sends one datagram and returns the first reply, or nothing.
func udpExchange(address string, port int, payload []byte, timeout time.Duration) []byte {
	conn, err := net.DialTimeout("udp", endpoint(address, port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return nil
	}
	buffer := make([]byte, 65535)
	n, err := conn.Read(buffer) // an ICMP port unreachable arrives here as an error
	if err != nil {
		return nil
	}
	return buffer[:n]
}

func tcpExchange(address string, port int, payload []byte, timeout time.Duration) []byte {
	conn, err := net.DialTimeout("tcp", endpoint(address, port), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return nil
	}
	return readSome(conn, timeout)
}

// IPsec IKE

func be16(value int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(value)) }
func be32(value int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(value)) }

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func ikePayload(next byte, body []byte) []byte {
	return join([]byte{next, 0}, be16(4+len(body)), body)
}

func ikeHeader(spi []byte, first, version, exchange, flags byte, body []byte) []byte {
	return join(spi, make([]byte, 8), []byte{first, version, exchange, flags}, be32(0), be32(28+len(body)), body)
}

func ikeProposal(count int, transforms []byte) []byte {
	return join([]byte{0, 0}, be16(8+len(transforms)), []byte{1, 1, 0, byte(count)}, transforms)
}

func more(index, count int) byte {
	if index < count-1 {
		return 3
	}
	return 0
}

// ikeV2Probe builds an IKE_SA_INIT request offering AES, SHA1, SHA2 and DH group 14.
func ikeV2Probe(spi []byte) []byte {
	offers := [][3]int{{1, 12, 256}, {1, 12, 128}, {2, 5, 0}, {2, 2, 0}, {3, 12, 0}, {3, 2, 0}, {4, 14, 0}} // type, ID, key length
	var transforms []byte
	for index, offer := range offers {
		var attribute []byte
		if offer[2] != 0 {
			attribute = join(be16(0x800E), be16(offer[2]))
		}
		transforms = join(transforms, []byte{more(index, len(offers)), 0}, be16(8+len(attribute)),
			[]byte{byte(offer[0]), 0}, be16(offer[1]), attribute)
	}
	body := join(
		ikePayload(34, ikeProposal(len(offers), transforms)), // security association, then key exchange
		ikePayload(40, join(be16(14), be16(0), []byte{0x7f}, random(255))),
		ikePayload(0, random(32)), // nonce
	)
	return ikeHeader(spi, 33, 0x20, 34, 0x08, body)
}

// ikeV1Probe builds a Main Mode request offering AES and 3DES with a preshared key.
func ikeV1Probe(spi []byte) []byte {
	offers := [][4]int{{7, 256, 2, 14}, {7, 256, 2, 2}, {7, 128, 2, 14}, {7, 128, 2, 2},
		{5, 0, 2, 14}, {5, 0, 2, 2}, {5, 0, 1, 2}} // cipher, key length, hash, DH group
	var transforms []byte
	for index, offer := range offers {
		fields := [][2]int{{1, offer[0]}, {2, offer[2]}, {3, 1}, {4, offer[3]}, {11, 1}, {12, 28800}}
		if offer[1] != 0 {
			fields = append(fields, [2]int{14, offer[1]})
		}
		var attributes []byte
		for _, field := range fields {
			attributes = join(attributes, be16(0x8000|field[0]), be16(field[1]))
		}
		transforms = join(transforms, []byte{more(index, len(offers)), 0}, be16(8+len(attributes)),
			[]byte{byte(index + 1), 1}, be16(0), attributes)
	}
	body := ikePayload(0, join(be32(1), be32(1), ikeProposal(len(offers), transforms))) // DOI IPsec, identity only
	return ikeHeader(spi, 1, 0x10, 2, 0, body)
}

func ikeVendorName(data []byte) string {
	for _, vendor := range ikeVendors {
		if bytes.HasPrefix(data, vendor.prefix) {
			return vendor.name
		}
	}
	if len(data) < 4 {
		return ""
	}
	for _, b := range data {
		if b < 0x20 || b > 0x7e {
			return ""
		}
	}
	return string(data)
}

// parseIKE returns the IKE major version and vendor names of a reply to our SPI.
func parseIKE(data, spi []byte) (major int, vendors []string, ok bool) {
	if len(data) < 28 || !bytes.Equal(data[:8], spi) {
		return 0, nil, false
	}
	major = int(data[17] >> 4)
	if major != 1 && major != 2 {
		return 0, nil, false
	}
	vendorPayload := byte(13)
	if major == 2 {
		vendorPayload = 43
	}
	kind, offset := data[16], 28
	for kind != 0 && offset+4 <= len(data) {
		following := data[offset]
		length := int(binary.BigEndian.Uint16(data[offset+2:]))
		if length < 4 {
			break
		}
		end := offset + length
		if end > len(data) {
			end = len(data)
		}
		if kind == vendorPayload {
			if name := ikeVendorName(data[offset+4 : end]); name != "" {
				vendors = append(vendors, name)
			}
		}
		kind, offset = following, offset+length
	}
	return major, vendors, true
}

// detectIKE tries both IKE versions, because a gateway that still accepts IKEv1 is worth knowing.
func detectIKE(target Target, port int, timeout time.Duration) *VpnFinding {
	var marker []byte
	if port == ikeNatPort {
		marker = make([]byte, 4)
	}
	type answer struct {
		major   int
		vendors []string
		ok      bool
		refused bool // answered with an Informational exchange, which carries an error
	}
	ask := func(probe func([]byte) []byte, out chan<- answer) {
		spi := random(8)
		reply := udpExchange(target.Address, port, join(marker, probe(spi)), timeout)
		if len(marker) > 0 && bytes.HasPrefix(reply, marker) {
			reply = reply[4:]
		}
		major, vendors, ok := parseIKE(reply, spi)
		out <- answer{major, vendors, ok, ok && major == 1 && reply[18] == 5}
	}
	// Both versions are asked at once, so a host without IKE costs one timeout and not two.
	v2, v1 := make(chan answer, 1), make(chan answer, 1)
	go ask(ikeV2Probe, v2)
	go ask(ikeV1Probe, v1)
	versions := map[int]bool{}
	answered := false
	var vendors []string
	for _, found := range []answer{<-v2, <-v1} {
		if !found.ok {
			continue
		}
		answered = true
		versions[found.major] = !found.refused
		for _, name := range found.vendors {
			if !contains(vendors, name) {
				vendors = append(vendors, name)
			}
		}
	}
	if !answered {
		return nil
	}
	var names []string
	for _, major := range []int{1, 2} {
		if versions[major] {
			names = append(names, fmt.Sprintf("IKEv%d", major))
		}
	}
	detail := ""
	if len(vendors) > 0 {
		detail = "vendor: " + strings.Join(vendors, ", ")
	}
	if len(names) == 0 { // only a refusal of version 1 came back: IKE is there, version 1 is not
		names = []string{"IKE"}
	}
	return &VpnFinding{target.Name, target.Address, port, "udp", "IPsec " + strings.Join(names, " and "), detail}
}

// OpenVPN

// openvpnProbe builds a P_CONTROL_HARD_RESET_CLIENT_V2 with no acknowledgements and packet ID 0.
func openvpnProbe(session []byte) []byte {
	return join([]byte{0x38}, session, make([]byte, 5))
}

// isOpenVPN is true for a P_CONTROL_HARD_RESET_SERVER_V2 that acknowledges our session.
func isOpenVPN(reply, session []byte) bool {
	return len(reply) >= 14 && reply[0]>>3 == 8 && bytes.Contains(reply[9:], session)
}

func detectOpenVPN(target Target, port int, transport string, timeout time.Duration) *VpnFinding {
	session := random(8)
	probe := openvpnProbe(session)
	var reply []byte
	if transport == "udp" {
		reply = udpExchange(target.Address, port, probe, timeout)
	} else { // over TCP every packet carries a two byte length prefix
		reply = tcpExchange(target.Address, port, join(be16(len(probe)), probe), timeout)
		if len(reply) >= 2 {
			reply = reply[2:]
		}
	}
	if isOpenVPN(reply, session) {
		return &VpnFinding{target.Name, target.Address, port, transport, "OpenVPN", ""}
	}
	return nil
}

// PPTP

// pptpProbe builds a Start Control Connection Request.
func pptpProbe() []byte {
	host := make([]byte, 64)
	vendor := make([]byte, 64)
	copy(vendor, "wapper")
	return join(be16(pptpSize), be16(1), be32(pptpCookie), be16(1), be16(0), be16(0x0100), be16(0),
		be32(1), be32(1), be16(0), be16(0), host, vendor)
}

func cString(raw []byte) string {
	if end := bytes.IndexByte(raw, 0); end >= 0 {
		raw = raw[:end]
	}
	runes := make([]rune, len(raw))
	for i, b := range raw {
		runes[i] = rune(b) // Latin-1
	}
	return safe(string(runes), 64)
}

// parsePPTP returns vendor, firmware and host name from a Start Control Connection Reply.
func parsePPTP(reply []byte) (string, bool) {
	if len(reply) < pptpSize || binary.BigEndian.Uint32(reply[4:]) != pptpCookie ||
		binary.BigEndian.Uint16(reply[8:]) != 2 {
		return "", false
	}
	firmware := binary.BigEndian.Uint16(reply[26:])
	host, vendor := cString(reply[28:92]), cString(reply[92:156])
	var parts []string
	if vendor != "" {
		parts = append(parts, "vendor: "+vendor)
	}
	parts = append(parts, fmt.Sprintf("firmware: %d", firmware))
	if host != "" {
		parts = append(parts, "host: "+host)
	}
	return strings.Join(parts, ", "), true
}

func detectPPTP(target Target, port int, timeout time.Duration) *VpnFinding {
	detail, ok := parsePPTP(tcpExchange(target.Address, port, pptpProbe(), timeout))
	if !ok {
		return nil
	}
	return &VpnFinding{target.Name, target.Address, port, "tcp", "PPTP", detail}
}

// SSL VPN portals and SSTP

func httpsExchange(target Target, port int, request string, timeout time.Duration) string {
	reply := tlsRequest(target, port, []byte(request), timeout)
	if reply == nil {
		return ""
	}
	return string(reply.response)
}

// hostHeader is the Host header of a request to the port: the name the user typed, in
// brackets when it is an IPv6 address, and with the port when it is not the default of
// the scheme (RFC 9110, section 7.2). A bare IPv6 address such as "::1" is not a valid
// Host, and servers such as nginx answer it with 400.
func hostHeader(name string, port int, secure bool) string {
	if port == 443 && secure || port == 80 && !secure {
		if strings.Contains(name, ":") {
			return "[" + name + "]"
		}
		return name
	}
	return net.JoinHostPort(name, strconv.Itoa(port))
}

func getRequest(target Target, port int, secure bool, path string) string {
	return fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		path, hostHeader(target.Name, port, secure), scanIdentity.userAgent)
}

func detectWebVPN(target Target, port int, banner string, timeout time.Duration) *VpnFinding {
	finding := func(name, detail string) *VpnFinding {
		return &VpnFinding{target.Name, target.Address, port, "tcp", name, detail}
	}
	if strings.Contains(banner, "OpenVPN-AS") {
		return finding("OpenVPN Access Server", "")
	}
	for _, portal := range webPortals {
		response := httpsExchange(target, port, getRequest(target, port, true, portal.path), timeout)
		if !okStatus.MatchString(response) || !portal.marker.MatchString(response) {
			continue
		}
		detail := ""
		if strings.Contains(portal.name, "Ivanti") {
			page := httpsExchange(target, port, getRequest(target, port, true, ivantiVersionPath), timeout)
			if found := ivantiVersion.FindStringSubmatch(page); found != nil && okStatus.MatchString(page) {
				detail = "version: " + safe(found[1], 40)
			}
		}
		return finding(portal.name, detail)
	}
	response := httpsExchange(target, port, fmt.Sprintf(sstpRequest, hostHeader(target.Name, port, true)), timeout)
	if head, _, _ := strings.Cut(response, "\r\n\r\n"); okStatus.MatchString(response) && sstpLength.MatchString(head) {
		detail := ""
		if server := serverHeader.FindStringSubmatch(response); server != nil {
			detail = "server: " + safe(server[1], 200)
		}
		return finding("SSTP", detail)
	}
	return nil
}

// detectVPN probes the usual UDP ports of every target and every open TCP port found.
func detectVPN(stop <-chan struct{}, targets []Target, results []PortResult, timeout time.Duration, concurrency int) []VpnFinding {
	var jobs []func() *VpnFinding
	for _, target := range targets {
		target := target
		jobs = append(jobs,
			func() *VpnFinding { return detectIKE(target, ikePort, timeout) },
			func() *VpnFinding { return detectIKE(target, ikeNatPort, timeout) },
			func() *VpnFinding { return detectOpenVPN(target, openvpnPort, "udp", timeout) })
	}
	for _, result := range results {
		if result.State != "open" {
			continue
		}
		result := result
		target := Target{result.Host, result.Address}
		if result.TLS != "" {
			jobs = append(jobs, func() *VpnFinding { return detectWebVPN(target, result.Port, result.Banner, timeout) })
		}
		if result.Port == pptpPort {
			jobs = append(jobs, func() *VpnFinding { return detectPPTP(target, result.Port, timeout) })
		} else if (result.TLS != "" || result.Banner == "") && !rawPrint(result.Port) {
			// OpenVPN can share a port with a TLS server, so TLS ports get the probe too.
			jobs = append(jobs, func() *VpnFinding { return detectOpenVPN(target, result.Port, "tcp", timeout) })
		}
	}
	found := make([]*VpnFinding, len(jobs))
	limited(stop, len(jobs), concurrency, func(index int) { found[index] = jobs[index]() })

	order := map[string]int{}
	for index, target := range targets {
		order[target.Address] = index
	}
	findings := []VpnFinding{}
	for _, finding := range found {
		if finding != nil {
			findings = append(findings, *finding)
		}
	}
	sort.SliceStable(findings, func(a, b int) bool {
		fa, fb := findings[a], findings[b]
		if order[fa.Address] != order[fb.Address] {
			return order[fa.Address] < order[fb.Address]
		}
		if fa.Port != fb.Port {
			return fa.Port < fb.Port
		}
		return fa.Transport < fb.Transport
	})
	return findings
}

// labelServices names ports the port list did not know after the VPN found on them. It
// changes the results in place, because a copy of a large scan is costly.
func labelServices(results []PortResult, findings []VpnFinding) []PortResult {
	names := map[portKey]string{}
	for _, finding := range findings {
		if finding.Transport == "tcp" {
			names[portKey{finding.Address, finding.Port}] = strings.ToLower(finding.Name)
		}
	}
	for index, result := range results {
		if name, ok := names[portKey{result.Address, result.Port}]; ok && result.Service == "unknown" {
			results[index].Service = name
		}
	}
	return results
}
