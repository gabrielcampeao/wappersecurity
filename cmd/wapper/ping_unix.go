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
	_, _, err = conn.ReadFrom(make([]byte, 64))
	return err == nil
}
