package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTerminalStatusDenials(t *testing.T) {
	now := time.Now()
	b := terminalBinding{AgentUID: bindUID, AgentID: 17}
	for _, tc := range []struct {
		have   terminalChecks
		reason string
	}{
		{terminalChecks{policyErr: true}, "policy_invalid"},
		{terminalChecks{}, "policy_off"},
		{terminalChecks{policy: true, update: true}, "update_active"},
		{terminalChecks{policy: true}, "no_unit"},
		{terminalChecks{policy: true, unit: true}, "cleanup_pending"},
		{terminalChecks{policy: true, unit: true, swept: true}, "storage"},
		{terminalChecks{policy: true, unit: true, swept: true, storage: true}, "no_trust_key"},
		{terminalChecks{policy: true, unit: true, swept: true, storage: true, trust: true}, "no_shell"},
		{terminalChecks{policy: true, unit: true, swept: true, storage: true, trust: true, shell: true}, ""},
	} {
		s := tc.have.status(b, now)
		if s.Reason != tc.reason || s.Ready != (tc.reason == "") || !s.Bound || s.AgentID != 17 || s.AgentUID != bindUID || s.Version != helperVersion {
			t.Fatal("incorrect readiness", tc.reason)
		}
	}
	checks := terminalChecks{policy: true, unit: true, swept: true, storage: true, trust: true, shell: true}
	if s := checks.status(terminalBinding{}, now); s.Reason != "unbound" || s.Ready || s.Bound || s.BindPending {
		t.Fatal("unbound")
	}
	b.LastAttempt = now.Unix()
	b.PendingUntil = b.LastAttempt + 3600
	if s := checks.status(b, now); s.Reason != "unbound" || s.Ready || s.Bound || !s.BindPending || s.AgentID != 0 {
		t.Fatal("pending binding reported ready")
	}
}

func TestTerminalLedgerProtection(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sessions")
	now := time.Now()
	l, err := openTerminalLedger(path, now)
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		if err == nil {
			t.Fatal("unprivileged ledger accepted")
		}
		return
	}
	if err != nil || validateRootRegular(path, 0600) != nil {
		t.Fatal("ledger metadata")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if l.update(now, nil) == nil {
		t.Fatal("insecure ledger not withdrawn")
	}
}

func TestTerminalLaunchPeer(t *testing.T) {
	agent, helper := unixPair(t)
	if !terminalPeerWaiting(helper) {
		t.Fatal("unused peer looked disconnected")
	}
	if _, err := agent.Write([]byte(strings.Repeat("x", 2))); err != nil {
		t.Fatal(err)
	}
	if terminalPeerWaiting(helper) {
		t.Fatal("accepted stream before acknowledgement")
	}
	agent, helper = unixPair(t)
	agent.Close()
	if terminalPeerWaiting(helper) {
		t.Fatal("closed peer looked available")
	}
}
