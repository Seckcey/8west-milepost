//go:build !linux

package main

import "time"

var processMonoStart = time.Now()

func defaultMonotonicNow() time.Duration {
	return time.Since(processMonoStart)
}
