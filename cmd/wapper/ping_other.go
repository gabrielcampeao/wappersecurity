//go:build !linux && !darwin

package main

import "time"

// ping is not available here without privileges: the TCP probes decide alone.
func ping(address string, timeout time.Duration) bool { return false }
