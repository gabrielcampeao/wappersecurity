package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

const second = time.Second

var localhost = Target{"127.0.0.1", "127.0.0.1"}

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

func hasNot(t *testing.T, text, part string) {
	t.Helper()
	if strings.Contains(text, part) {
		t.Fatalf("%q found in:\n%s", part, text)
	}
}

func portOf(listener net.Listener) int { return listener.Addr().(*net.TCPAddr).Port }

// closedPort returns a port with nothing bound to it.
func closedPort(t *testing.T) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return portOf(listener)
}

// serve runs a TCP server on localhost for the duration of the test.
func serve(t *testing.T, handle func(net.Conn)) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return accept(t, listener, handle)
}

func accept(t *testing.T, listener net.Listener, handle func(net.Conn)) int {
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				handle(conn)
			}()
		}
	}()
	return portOf(listener)
}

// waitClose reads until the client leaves, so the server does not close first.
func waitClose(conn net.Conn) { conn.Read(make([]byte, 4096)) }

// serveUDP answers every datagram with reply(datagram), unless that is nil.
func serveUDP(t *testing.T, reply func([]byte) []byte) int {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if answer := reply(append([]byte(nil), buffer[:n]...)); answer != nil {
				conn.WriteTo(answer, from)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// testCertificate creates a self-signed certificate for gw.example that expires in two days.
func testCertificate(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"Lab"}, CommonName: "gw.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		DNSNames:     []string{"gw.example", "vpn.example"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveHTTPS serves pages (request line prefix -> body) over TLS and answers 404 for the rest.
func serveHTTPS(t *testing.T, pages map[string]string, server string) int {
	config := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	return accept(t, listener, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		request := ""
		for !strings.HasSuffix(request, "\r\n\r\n") {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			request += line
		}
		status, body := "404 Not Found", ""
		for prefix, page := range pages {
			if strings.HasPrefix(request, prefix) {
				status, body = "200 OK", page
			}
		}
		conn.Write([]byte("HTTP/1.1 " + status + "\r\nServer: " + server + "\r\n\r\n" + body))
	})
}

var modernSSH = map[string][]string{
	"key exchange": {"curve25519-sha256", strictKex},
	"host key":     {"ssh-ed25519", "rsa-sha2-512"},
	"cipher":       {"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
	"MAC":          {"hmac-sha2-256-etm@openssh.com"},
}

func withSSH(kind string, names ...string) map[string][]string {
	algorithms := map[string][]string{}
	for key, value := range modernSSH {
		algorithms[key] = value
	}
	algorithms[kind] = names
	return algorithms
}

// kexinit builds a binary SSH_MSG_KEXINIT packet that offers the given algorithms.
func kexinit(algorithms map[string][]string) []byte {
	order := []string{"key exchange", "host key", "cipher", "cipher", "MAC", "MAC"}
	lists := []string{}
	for _, kind := range order {
		lists = append(lists, strings.Join(algorithms[kind], ","))
	}
	lists = append(lists, "none", "none", "", "")
	body := append([]byte{msgKexinit}, make([]byte, 16)...)
	for _, names := range lists {
		body = binary.BigEndian.AppendUint32(body, uint32(len(names)))
		body = append(body, names...)
	}
	body = append(body, make([]byte, 5)...) // first_kex_packet_follows and the reserved field
	packet := binary.BigEndian.AppendUint32(nil, uint32(len(body)+5))
	packet = append(packet, 4)
	packet = append(packet, body...)
	return append(packet, make([]byte, 4)...)
}

func openPort(port int, service string) PortResult {
	return PortResult{Host: "gw", Address: "10.0.0.1", Port: port, State: "open", Service: service}
}

// stub replaces a package variable for the duration of the test.
func stub[T any](t *testing.T, variable *T, value T) {
	old := *variable
	*variable = value
	t.Cleanup(func() { *variable = old })
}
