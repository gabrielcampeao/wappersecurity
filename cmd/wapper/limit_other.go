//go:build !unix

package main

func fileLimit(concurrency int) int { return concurrency }
