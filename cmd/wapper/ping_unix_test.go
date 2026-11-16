//go:build linux || darwin

package main

import "testing"

func TestEchoRequestChecksum(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		packet := echoRequest(v6)
		var total uint32
		for i := 0; i < len(packet); i += 2 {
			total += uint32(packet[i])<<8 | uint32(packet[i+1])
		}
		equal(t, total&0xFFFF+total>>16, uint32(0xFFFF)) // a valid checksum sums to ones
	}
	equal(t, [2]byte{echoRequest(false)[0], echoRequest(true)[0]}, [2]byte{8, 128})
}

func TestIsEchoReply(t *testing.T) {
	reply := []byte{0, 0, 0, 0, 0, 1, 0, 1}
	unreachable := []byte{3, 1, 0, 0, 0, 0, 0, 0}
	ipHeader := append([]byte{0x45}, make([]byte, 19)...)
	equal(t, isEchoReply(reply, false), true)
	equal(t, isEchoReply(append(ipHeader, reply...), false), true) // as macOS delivers it
	equal(t, isEchoReply(unreachable, false), false)
	equal(t, isEchoReply(append(ipHeader, unreachable...), false), false)
	equal(t, isEchoReply(ipHeader, false), false)
	equal(t, isEchoReply(nil, false), false)
	equal(t, isEchoReply([]byte{129, 0, 0, 0, 0, 1, 0, 1}, true), true)
	equal(t, isEchoReply([]byte{1, 0, 0, 0, 0, 0, 0, 0}, true), false) // destination unreachable
}
