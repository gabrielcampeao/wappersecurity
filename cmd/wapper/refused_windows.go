//go:build windows

package main

import (
	"errors"
	"os"
	"syscall"
)

const (
	wsaeConnRefused                 = syscall.Errno(10061)
	enableVirtualTerminalProcessing = 0x0004
)

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// isRefused reports whether a connection failed because nothing listens on the port.
func isRefused(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == wsaeConnRefused
}

// enableColor switches the console to ANSI escape processing and reports whether it worked.
// Consoles older than Windows 10 cannot do it, and then the report stays plain.
func enableColor(file *os.File) bool {
	handle := syscall.Handle(file.Fd())
	var mode uint32
	if syscall.GetConsoleMode(handle, &mode) != nil {
		return false
	}
	done, _, _ := setConsoleMode.Call(uintptr(handle), uintptr(mode|enableVirtualTerminalProcessing))
	return done != 0
}
