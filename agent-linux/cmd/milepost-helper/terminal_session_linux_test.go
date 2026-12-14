package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTerminalStatusDenials(t *testing.T) {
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
		s := tc.have.status(b)
		if s.Reason != tc.reason || s.Ready != (tc.reason == "") || !s.Bound || s.AgentID != 17 || s.AgentUID != bindUID || s.Version != helperVersion {
			t.Fatal("incorrect readiness", tc.reason)
		}
	}
	checks := terminalChecks{policy: true, unit: true, swept: true, storage: true, trust: true, shell: true}
	if s := checks.status(terminalBinding{}); s.Reason != "unbound" || s.Ready || s.Bound || s.BindPending {
		t.Fatal("unbound")
	}
	checks.pending = true
	if s := checks.status(terminalBinding{}); s.Reason != "unbound" || s.Ready || s.Bound || !s.BindPending || s.AgentID != 0 {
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
func TestTerminalClockFileProtection(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sessions")
	clockFile := filepath.Join(dir, "terminal-clock.json")
	now := time.Now()
	l, err := openTerminalLedger(path, now)
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		if err == nil {
			t.Fatal("unprivileged clock state accepted")
		}
		return
	}
	if err != nil || validateRootRegular(clockFile, 0600) != nil {
		t.Fatal("clock file metadata", err)
	}
	if err := os.Chmod(clockFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.clockAhead(now); err == nil {
		t.Fatal("unsafe clock mode accepted")
	}
	if err := os.Chmod(clockFile, 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "clock-link")
	if err := os.Link(clockFile, other); err != nil {
		t.Fatal(err)
	}
	if _, err := l.clockAhead(now); err == nil {
		t.Fatal("hardlinked clock file accepted")
	}
	if err := os.Remove(clockFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, clockFile); err != nil {
		t.Fatal(err)
	}
	if _, err := l.clockAhead(now); err == nil {
		t.Fatal("symlinked clock file accepted")
	}
	if _, err := openTerminalLedger(path, now); err == nil {
		t.Fatal("startup accepted symlinked clock file")
	}
	if err := os.Remove(clockFile); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(clockFile, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.clockAhead(now); err == nil {
		t.Fatal("fifo clock file accepted")
	}
	if err := os.Remove(clockFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, clockFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(clockFile, 12345, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := l.clockAhead(now); err == nil {
		t.Fatal("wrong-owner clock file accepted")
	}
}

func TestTerminalClockStatus(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newTerminalManager()
	m.swept = true
	m.ledger = fixtureLedger(t, filepath.Join(t.TempDir(), "sessions"), now.Add(time.Hour))
	c := terminalChecks{policy: true, unit: true, swept: true, trust: true, shell: true}
	b := terminalBinding{AgentUID: bindUID, AgentID: 17}
	for _, at := range []time.Time{now, now.Add(time.Hour), now.Add(time.Hour + time.Second), now.Add(time.Hour + 55*time.Second)} {
		m.checkLedger(&c, at)
		if s := c.status(b); s.Ready || s.Reason != "clock" {
			t.Fatal("future floor advertised ready", at)
		}
	}
	m.checkLedger(&c, now.Add(time.Hour+56*time.Second))
	if s := c.status(b); !s.Ready {
		t.Fatal("clock did not recover")
	}
}

func TestTerminalManagerClockContinuesWithoutLedger(t *testing.T) {
	dir := t.TempDir()
	clk := newFakeClock(time.Unix(1800000000, 0))
	l := newClockLedger(t, dir, clk)
	advanceTicks(t, l, clk, 2*time.Minute)

	m := newTerminalManager()
	m.swept = true
	m.ledger = l
	m.clock = l

	// Reserve two live sessions.
	g1 := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
	g2 := ledgerGrant(2, clk.now().Unix()+terminalGrantTTL)
	s1, reason := m.reserve(g1, clk.now())
	if s1 == nil || reason != "" {
		t.Fatalf("first reserve failed: %s", reason)
	}
	s2, reason := m.reserve(g2, clk.now())
	if s2 == nil || reason != "" {
		t.Fatalf("second reserve failed: %s", reason)
	}

	// Break the ledger file so closing s1 fails and drops m.ledger while s2 stays live.
	origOpen := l.open
	l.open = func(string) (*os.File, error) { return nil, os.ErrPermission }
	if !m.stopped(s1, "user_close", nil, true) {
		t.Fatal("confirmed stop did not release s1")
	}
	if m.ledger != nil || m.slots != 1 {
		t.Fatalf("expected ledger nil and 1 live slot, got ledger=%v slots=%d", m.ledger, m.slots)
	}

	// Clock must keep advancing and writing every 30 s even while m.ledger is nil.
	before := readClockStateFile(t, dir).Est
	clk.advance(clockWriteInterval)
	m.Tick()
	afterTick := readClockStateFile(t, dir).Est
	if afterTick != before+30 {
		t.Fatalf("clock did not advance on Tick while ledger nil: before=%d after=%d", before, afterTick)
	}

	// Shutdown must also flush the clock file while m.ledger is nil.
	clk.advance(15 * time.Second)
	m.Shutdown()
	afterStop := readClockStateFile(t, dir).Est
	if afterStop != afterTick+15 {
		t.Fatalf("clock did not flush on Shutdown while ledger nil: before=%d after=%d", afterTick, afterStop)
	}

	// Restore ledger access, end the remaining session, and verify recovery re-enables opens.
	l.open = origOpen
	if !m.stopped(s2, "user_close", nil, true) {
		t.Fatal("confirmed stop did not release s2")
	}
	if m.slots != 0 {
		t.Fatalf("expected 0 live slots, got %d", m.slots)
	}
	m.Tick()
	if m.ledger == nil {
		t.Fatal("ledger did not recover after all sessions ended")
	}
}
