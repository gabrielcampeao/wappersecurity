package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// parseProxy reads a proxy specification such as "socks5://user:pass@host:1080", or a bare
// "host:1080", and fills in the proxy address, user and password. Only SOCKS5 is supported.
func parseProxy(spec string) (config dialConfig, err error) {
	if !strings.Contains(spec, "://") {
		spec = "socks5://" + spec
	}
	parsed, err := url.Parse(spec)
	if err != nil {
		return config, fmt.Errorf("invalid --proxy value: %q", spec)
	}
	if parsed.Scheme != "socks5" && parsed.Scheme != "socks5h" {
		return config, fmt.Errorf("--proxy supports only socks5, not %q", parsed.Scheme)
	}
	if parsed.Port() == "" || parsed.Hostname() == "" {
		return config, fmt.Errorf("--proxy needs a host and a port: %q", spec)
	}
	config.proxy = net.JoinHostPort(parsed.Hostname(), parsed.Port())
	if parsed.User != nil {
		config.user = parsed.User.Username()
		config.pass, _ = parsed.User.Password()
	}
	return config, nil
}

// Every connection to a target goes through dialTCP or dialUDP, so two engagement needs
// can be met in one place: a SOCKS5 proxy, to reach a network only a pivot host can see,
// and an activity log, the record a blue team uses to tell an authorized test from a real
// attack. Connections to the two third-party services (RDAP, the CVE database) do not go
// through here; --no-lookup governs those.

var errNoUDPProxy = errors.New("UDP is not sent through a SOCKS5 proxy")

// activityLog appends one line per connection to a file the operator names.
type activityLog struct {
	mu sync.Mutex
	w  io.Writer
}

func (a *activityLog) record(network, address, outcome string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fmt.Fprintf(a.w, "{\"time\":%q,\"network\":%q,\"address\":%q,\"result\":%q}\n",
		time.Now().UTC().Format(time.RFC3339), network, address, outcome)
}

// dialConfig is how the target connections are made. It is set in run() and read by every
// dial. The zero value dials directly and logs nothing, which is what the tests use.
type dialConfig struct {
	proxy      string // "host:port" of a SOCKS5 proxy, empty for a direct connection
	user, pass string // optional SOCKS5 user and password
	log        *activityLog
}

var dialer dialConfig

func dialOutcome(err error) string {
	switch {
	case err == nil:
		return "open"
	case isRefused(err):
		return "refused"
	default:
		return "no-response"
	}
}

// dialTCP connects to a target over TCP, through the proxy and the log when they are set.
func dialTCP(address string, timeout time.Duration) (net.Conn, error) {
	var conn net.Conn
	var err error
	if dialer.proxy == "" {
		conn, err = net.DialTimeout("tcp", address, timeout)
	} else {
		conn, err = socks5Dial(dialer, address, timeout)
	}
	dialer.log.record("tcp", address, dialOutcome(err))
	return conn, err
}

// dialUDP connects to a target over UDP. A SOCKS5 proxy carries only TCP, so a UDP probe
// is skipped rather than sent straight out, which would reveal the real source address.
func dialUDP(address string, timeout time.Duration) (net.Conn, error) {
	if dialer.proxy != "" {
		return nil, errNoUDPProxy
	}
	conn, err := net.DialTimeout("udp", address, timeout)
	dialer.log.record("udp", address, dialOutcome(err))
	return conn, err
}

// socks5Dial opens a connection to address through a SOCKS5 proxy (RFC 1928), with the
// optional username and password method (RFC 1929).
func socks5Dial(config dialConfig, address string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", config.proxy, timeout)
	if err != nil {
		return nil, fmt.Errorf("proxy: %v", err)
	}
	conn.SetDeadline(time.Now().Add(timeout))
	if err := socks5Handshake(conn, config, address); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{}) // the caller sets its own deadlines
	return conn, nil
}

func socks5Handshake(conn net.Conn, config dialConfig, address string) error {
	methods := []byte{0x00} // no authentication
	if config.user != "" {
		methods = []byte{0x02, 0x00} // username/password, or none
	}
	if _, err := conn.Write(join([]byte{0x05, byte(len(methods))}, methods)); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 0x05 {
		return errors.New("proxy: not a SOCKS5 server")
	}
	switch reply[1] {
	case 0x00: // no authentication
	case 0x02:
		if err := socks5Auth(conn, config); err != nil {
			return err
		}
	default:
		return errors.New("proxy: no acceptable authentication method")
	}
	return socks5Connect(conn, address)
}

func socks5Auth(conn net.Conn, config dialConfig) error {
	if len(config.user) > 255 || len(config.pass) > 255 {
		return errors.New("proxy: user or password too long")
	}
	request := join([]byte{0x01, byte(len(config.user))}, []byte(config.user),
		[]byte{byte(len(config.pass))}, []byte(config.pass))
	if _, err := conn.Write(request); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[1] != 0x00 {
		return errors.New("proxy: the proxy rejected the user and password")
	}
	return nil
}

func socks5Connect(conn net.Conn, address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return fmt.Errorf("proxy: bad port %q", portText)
	}
	var addr []byte
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			four := ip.As4()
			addr = join([]byte{0x01}, four[:])
		} else {
			sixteen := ip.As16()
			addr = join([]byte{0x04}, sixteen[:])
		}
	} else { // a host name, resolved by the proxy
		if len(host) > 255 {
			return errors.New("proxy: host name too long")
		}
		addr = join([]byte{0x03, byte(len(host))}, []byte(host))
	}
	request := join([]byte{0x05, 0x01, 0x00}, addr, be16(port))
	if _, err := conn.Write(request); err != nil {
		return err
	}
	// Reply: version, reply code, reserved, bound address and port. A code of 0 is success.
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[1] != 0x00 {
		return fmt.Errorf("proxy: the proxy could not connect (SOCKS5 reply %d)", head[1])
	}
	skip := 0
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return err
		}
		skip = int(length[0])
	default:
		return errors.New("proxy: unknown bound address type in the reply")
	}
	_, err = io.ReadFull(conn, make([]byte, skip+2)) // the bound address and the two-byte port
	return err
}
