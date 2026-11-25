package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// shortcut: rdap.org limits anonymous clients, so only the first hosts of a run are
// looked up. Query the registries directly if larger runs need it.
const maxRDAPHosts = 16

var rdapURL = "https://rdap.org/ip/" // redirects to the registry responsible for the address

type provider struct {
	pattern    *regexp.Regexp
	name, kind string
}

func providerList(entries ...[3]string) []provider {
	var list []provider
	for _, entry := range entries {
		list = append(list, provider{regexp.MustCompile(entry[0]), entry[1], entry[2]})
	}
	return list
}

// Pattern over the DNS name and the registration data, provider and kind. First match wins.
var providers = providerList(
	[3]string{`cloudfront`, "Amazon CloudFront", "CDN"},
	[3]string{`amazonaws|amazon|\baws\b|\bec2\b`, "Amazon AWS", "cloud/VPS"},
	[3]string{`googleusercontent|google[- ]cloud|\bgcp\b`, "Google Cloud", "cloud/VPS"},
	[3]string{`azure|cloudapp\.net|\bmsft\b|microsoft`, "Microsoft Azure", "cloud/VPS"},
	[3]string{`digitalocean`, "DigitalOcean", "cloud/VPS"},
	[3]string{`linode`, "Akamai Linode", "cloud/VPS"},
	[3]string{`vultr|choopa|constant company`, "Vultr", "cloud/VPS"},
	[3]string{`hetzner|your-server\.de`, "Hetzner", "cloud/VPS"},
	[3]string{`\bovh\b|ovh\.(net|com|ca)|ovhcloud`, "OVHcloud", "cloud/VPS"},
	[3]string{`contabo`, "Contabo", "cloud/VPS"},
	[3]string{`oraclecloud|oracle`, "Oracle Cloud", "cloud/VPS"},
	[3]string{`scaleway|poneytelecom|online s\.a\.s`, "Scaleway", "cloud/VPS"},
	[3]string{`alibaba|aliyun`, "Alibaba Cloud", "cloud/VPS"},
	[3]string{`tencent`, "Tencent Cloud", "cloud/VPS"},
	[3]string{`hostinger`, "Hostinger", "cloud/VPS"},
	[3]string{`leaseweb`, "Leaseweb", "cloud/VPS"},
	[3]string{`ionos|1and1|1&1`, "IONOS", "cloud/VPS"},
	[3]string{`godaddy|secureserver\.net`, "GoDaddy", "cloud/VPS"},
	[3]string{`hostgator`, "HostGator", "cloud/VPS"},
	[3]string{`locaweb`, "Locaweb", "cloud/VPS"},
	[3]string{`kinghost`, "KingHost", "cloud/VPS"},
	[3]string{`cloudflare`, "Cloudflare", "CDN"},
	[3]string{`fastly`, "Fastly", "CDN"},
	[3]string{`akamai`, "Akamai", "CDN"},
	[3]string{`incapsula|imperva`, "Imperva", "CDN"},
	[3]string{`sucuri`, "Sucuri", "CDN"},
)

// Ranges that are not private in the strict sense and still never routed on the internet.
var reserved = func() []netip.Prefix {
	var list []netip.Prefix
	for _, text := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		list = append(list, netip.MustParsePrefix(text))
	}
	return list
}()

// HostInfo says who runs an address.
type HostInfo struct {
	RDNS     string
	Network  string // network name and owner from the address registry
	Provider string // "DigitalOcean (cloud/VPS)", empty when no known provider matches
	// Filled only with --osint, for a target given by name: the domain registration.
	Registrar  string // the registrar the domain was bought from
	Registrant string // who registered the domain
	Registered string // the registration date
}

// classify names the hosting provider that the given names and descriptions point to.
func classify(texts ...string) string {
	text := strings.ToLower(strings.Join(texts, " "))
	for _, entry := range providers {
		if entry.pattern.MatchString(text) {
			return entry.name + " (" + entry.kind + ")"
		}
	}
	return ""
}

func isPublic(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var reverseDNS = func(address string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, address)
	if err != nil || len(names) == 0 {
		return ""
	}
	return safe(strings.TrimSuffix(names[0], "."), 200)
}

func text(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return ""
}

// parseRDAP returns the network name and registrant from an RDAP answer, as "NAME (Owner)".
func parseRDAP(document map[string]any) string {
	owner := ""
	entities, _ := document["entities"].([]any)
	for _, item := range entities {
		entity, _ := item.(map[string]any)
		card, _ := entity["vcardArray"].([]any)
		if len(card) < 2 {
			continue
		}
		name := ""
		fields, _ := card[1].([]any)
		for _, field := range fields {
			if values, _ := field.([]any); len(values) > 3 && text(values[0]) == "fn" {
				name = text(values[3])
				break
			}
		}
		registrant := false
		roles, _ := entity["roles"].([]any)
		for _, role := range roles {
			registrant = registrant || text(role) == "registrant"
		}
		if name != "" && (owner == "" || registrant) {
			owner = name
		}
	}
	network, owner := safe(text(document["name"]), 200), safe(owner, 200)
	if network != "" && owner != "" {
		return network + " (" + owner + ")"
	}
	return network + owner
}

// lookupClient is shared by every RDAP and CVE query, so the connections to the two
// services are kept alive and reused instead of a new TCP and TLS handshake per query. A
// run asks the CVE database dozens of times, so this is most of the weight of a lookup.
var lookupClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	},
}

func getJSON(url string, timeout time.Duration) (document map[string]any, status int) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, 0
	}
	request.Header.Set("User-Agent", scanIdentity.userAgent)
	request.Header.Set("Accept", "application/json, application/rdap+json")
	response, err := lookupClient.Do(request)
	if err != nil {
		return nil, 0
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		// Drain the body so the connection can be reused for the next query.
		io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		return nil, response.StatusCode
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	io.Copy(io.Discard, response.Body) // drain anything past the limit, so the connection is reused
	if err != nil || json.Unmarshal(data, &document) != nil {
		return nil, response.StatusCode
	}
	return document, response.StatusCode
}

var rdapNetwork = func(address string) string {
	document, _ := getJSON(rdapURL+address, 5*time.Second)
	if document == nil {
		return "" // no network, an address the registries do not know, or a malformed answer
	}
	return parseRDAP(document)
}

func describeHost(target Target, reverse, online, osint bool) HostInfo {
	var info HostInfo
	if reverse {
		info.RDNS = reverseDNS(target.Address)
	}
	if online && isPublic(target.Address) {
		info.Network = rdapNetwork(target.Address)
	}
	info.Provider = classify(info.RDNS, info.Network)
	// With --osint, for a target given by name, read the domain registration.
	if osint && online && target.Name != target.Address {
		if _, err := netip.ParseAddr(target.Name); err != nil {
			info.Registrar, info.Registrant, info.Registered = domainRDAP(target.Name)
		}
	}
	return info
}

// lookupHosts describes every target. `online` allows the reverse DNS and registry queries,
// which the name servers of the target's network and the registry see. `osint` adds the
// domain registration lookup for targets given by name.
func lookupHosts(stop <-chan struct{}, targets []Target, online, osint bool) map[string]HostInfo {
	found := make([]HostInfo, len(targets))
	limited(stop, len(targets), 32, func(index int) {
		found[index] = describeHost(targets[index], online, online && index < maxRDAPHosts, osint)
	})
	info := map[string]HostInfo{}
	for index, target := range targets {
		info[target.Address] = found[index]
	}
	return info
}
