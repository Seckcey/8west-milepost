package main

import (
	"os"
	"testing"
)

func TestTerminalUnit(t *testing.T) {
	const want = `[Unit]
Description=Milepost administrator terminal session %i
CollectMode=inactive-or-failed

[Service]
Type=exec
User=root
ExecStart=/usr/lib/milepost-agent/milepost-helper --terminal-runner %i
WorkingDirectory=/
KillMode=control-group
SendSIGHUP=yes
TimeoutStopSec=5s
RuntimeMaxSec=7260
Restart=no
OOMPolicy=continue
TasksMax=infinity
StandardInput=null
StandardOutput=null
StandardError=journal
`
	b, err := os.ReadFile("../../systemd/milepost-agent-terminal@.service")
	if err != nil || string(b) != want {
		t.Fatal("terminal unit differs from login and cleanup contract")
	}
}
