//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// isRefused reports whether a connection failed because nothing listens on the port.
func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

// enableColor reports whether the terminal understands ANSI colors, which every terminal
// outside Windows does.
func enableColor(*os.File) bool { return true }
