//go:build linux || darwin

package main

import (
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// echoRequest builds an ICMP echo request. The kernel sets the identifier, and the IPv6 checksum.
func echoRequest(v6 bool) []byte {
	packet := []byte{8, 0, 0, 0, 0, 0, 0, 1}
	if v6 {
		packet[0] = 128
	}
	var total uint32
	for i := 0; i < len(packet); i += 2 {
		total += uint32(packet[i])<<8 | uint32(packet[i+1])
	}
	total = total>>16 + total&0xFFFF
	sum := ^uint16(total)
	packet[2], packet[3] = byte(sum>>8), byte(sum)
	return packet
}

// ping sends an ICMP echo without root, on systems that allow datagram ICMP sockets.
func ping(address string, timeout time.Duration) bool {
	v6 := strings.Contains(address, ":")
	family, protocol := syscall.AF_INET, syscall.IPPROTO_ICMP
	if v6 {
		family, protocol = syscall.AF_INET6, syscall.IPPROTO_ICMPV6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_DGRAM, protocol)
	if err != nil {
		return false // not permitted here: the TCP probes decide alone
	}
	file := os.NewFile(uintptr(fd), "icmp")
	conn, err := net.FilePacketConn(file)
	file.Close()
	if err != nil {
		return false
	}
	defer conn.Close()
	ip, zone, _ := strings.Cut(address, "%")
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.WriteTo(echoRequest(v6), &net.UDPAddr{IP: net.ParseIP(ip), Zone: zone}); err != nil {
		return false
	}
	// The socket also receives ICMP errors, such as a router saying that the destination
	// is unreachable. Only an echo reply from the target itself counts.
	buffer := make([]byte, 256)
	for {
		n, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return false
		}
		if sender, ok := from.(*net.UDPAddr); ok && sender.IP.Equal(net.ParseIP(ip)) && isEchoReply(buffer[:n], v6) {
			return true
		}
	}
}

// isEchoReply recognises an ICMP echo reply. macOS hands over IPv4 packets with their IP
// header in front, and Linux without it.
func isEchoReply(packet []byte, v6 bool) bool {
	if v6 {
		return len(packet) >= 8 && packet[0] == 129
	}
	if len(packet) >= 20 && packet[0]>>4 == 4 {
		header := int(packet[0]&0x0f) * 4
		if len(packet) < header+8 {
			return false
		}
		packet = packet[header:]
	}
	return len(packet) >= 8 && packet[0] == 0
}
