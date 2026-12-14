//go:build !linux

package main

import "sync"

var (
	defaultMonoOnce sync.Once
	defaultMono     monoClock
)

func defaultMonoClock() monoClock {
	defaultMonoOnce.Do(func() {
		defaultMono = newMonoClock(nil)
	})
	return defaultMono
}

func defaultBootID() (string, error) {
	return "", errTerminalData
}
