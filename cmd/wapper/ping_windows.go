//go:build windows

package main

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi        = syscall.NewLazyDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
)

// ping sends an ICMP echo through the Windows ICMP helper, which needs no privileges.
// The helper call used here covers IPv4. For IPv6 the TCP probes decide alone.
func ping(address string, timeout time.Duration) bool {
	ip := net.ParseIP(address).To4()
	if ip == nil || icmpSendEcho.Find() != nil {
		return false
	}
	handle, _, _ := icmpCreateFile.Call()
	if handle == 0 || handle == ^uintptr(0) {
		return false
	}
	defer icmpCloseHandle.Call(handle)
	data := []byte("wapper")
	reply := make([]byte, 256) // room for the reply structure, the data and an ICMP error
	count, _, _ := icmpSendEcho.Call(handle, uintptr(binary.LittleEndian.Uint32(ip)),
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout.Milliseconds()))
	// The status field follows the four byte address. Zero is IP_SUCCESS.
	return count > 0 && binary.LittleEndian.Uint32(reply[4:]) == 0
}
