//go:build unix

package main

import "syscall"

const reservedFiles = 64 // descriptors left for the runtime, DNS and the report

// fileLimit keeps the connection count under the open file limit. The Go runtime has
// already raised the soft limit to the hard one at start.
func fileLimit(concurrency int) int {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return concurrency
	}
	if uint64(concurrency+reservedFiles) <= uint64(limit.Cur) {
		return concurrency
	}
	if allowed := int(limit.Cur) - reservedFiles; allowed > 1 {
		return allowed
	}
	return 1
}
