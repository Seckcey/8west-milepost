//go:build !linux

package main

import (
	"net"
	"time"
)

func runTerminalPolicyInit() int { return 0 }

func (*terminalManager) Open(c *net.UnixConn, _ terminalRequest) { _ = c.Close() }
func (*terminalManager) Status() terminalStatus {
	return terminalStatus{Version: helperVersion, Reason: "no_unit"}
}
func (*terminalManager) Sweep(time.Duration) bool { return false }
func runTerminalRunner(string) int                { return 1 }
func handleTerminalBind(terminalRequest) terminalResponse {
	return terminalResponse{Reason: "unavailable"}
}
func handleTerminalBindCommit(string) terminalResponse {
	return terminalResponse{Reason: "unavailable"}
}
func loadTerminalBinding() (terminalBinding, bool, error) {
	return terminalBinding{}, false, errTerminalData
}
func loadTerminalPolicy(string) (bool, error)                       { return false, errTerminalData }
func openTerminalLedger(string, time.Time) (*terminalLedger, error) { return nil, errTerminalData }
func bindUnresolved() bool                                          { return true }
