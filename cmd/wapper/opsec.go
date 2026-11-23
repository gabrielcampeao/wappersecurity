package main

import (
	"math/rand"
	"time"
)

// What wapper tells the machines it probes about itself. Red team work often needs these
// neutral, so they can be set on the command line; the default names wapper honestly.
var scanIdentity = identity{userAgent: "wapper/" + version, sshClient: "wapper_" + version}

type identity struct {
	userAgent string // the User-Agent header of every HTTP request
	sshClient string // the part after "SSH-2.0-" of the SSH client string
}

// shuffle reorders a slice in place, so a scan does not walk a network address by address
// and port by port. The report is sorted afterwards, so only the order of the probes on
// the wire changes.
func shuffle(order []int) {
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
}

// rateGate limits how many probes start each second. wait blocks until the next probe may
// start, and done stops the gate. With rate <= 0 nothing is limited. The gate also unblocks
// when stop is closed, so Ctrl+C is not held up by a slow rate.
func rateGate(rate int, stop <-chan struct{}) (wait func(), done func()) {
	if rate <= 0 {
		return func() {}, func() {}
	}
	ticks := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second / time.Duration(rate))
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
			case <-quit:
				return
			case <-stop:
				return
			}
			select {
			case ticks <- struct{}{}:
			case <-quit:
				return
			case <-stop:
				return
			}
		}
	}()
	wait = func() {
		select {
		case <-ticks:
		case <-quit:
		case <-stop:
		}
	}
	return wait, func() { close(quit) }
}
