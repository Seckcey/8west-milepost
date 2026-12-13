//go:build !linux

package main

func newTerminalHelper() terminalHelper { return nil }
