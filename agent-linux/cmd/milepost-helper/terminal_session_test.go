package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestTerminalLifetime(t *testing.T) {
	start := time.Now()
	at := func(sec int) time.Time { return start.Add(time.Duration(sec) * time.Second) }
	l := newTerminalLifetime(start)
	l.activity(termwire.Output, at(898))
	l.activity(termwire.Resize, at(899))
	if l.reason(at(899), true) != "" || l.reason(at(900), true) != "idle" {
		t.Fatal("output or resize refreshed idle")
	}
	l = newTerminalLifetime(start)
	l.activity(termwire.Input, at(899))
	if l.reason(at(900), true) != "" || l.reason(at(1799), true) != "idle" {
		t.Fatal("input did not refresh idle")
	}
	l = newTerminalLifetime(start)
	for i := 800; i < 7200; i += 800 {
		l.activity(termwire.Input, at(i))
	}
	if l.reason(at(7199), true) != "" || l.reason(at(7200), true) != "max_age" {
		t.Fatal("input changed maximum age")
	}
	if l.reason(at(15), false) != "error" || terminalPolicyInterval != 15*time.Second {
		t.Fatal("policy flip did not end session")
	}
}

func TestTerminalCapacityAndCleanup(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "sessions")
	m := newTerminalManager()
	m.ledger = fixtureLedger(t, path, now.Add(-time.Minute))
	g := ledgerGrant(1, now.Unix()+120)
	a, reason := m.reserve(g, now)
	if reason != "" {
		t.Fatal("first reservation")
	}
	if _, reason = m.reserve(g, now); reason != "grant_invalid" {
		t.Fatal("duplicate reservation")
	}
	b, reason := m.reserve(ledgerGrant(2, g.Exp), now)
	if reason != "" {
		t.Fatal("second reservation")
	}
	third := ledgerGrant(3, g.Exp)
	if _, reason = m.reserve(third, now); reason != "busy" {
		t.Fatal("third session accepted")
	}
	if m.stopped(a, "user_close", nil, false) || m.slots != 2 || m.cleaning != 1 {
		t.Fatal("slot released without stop confirmation")
	}
	if !m.stopped(a, "user_close", nil, true) || m.cleaning != 0 || m.slots != 1 {
		t.Fatal("slot retained after stop")
	}
	c, reason := m.reserve(third, now)
	if reason != "" {
		t.Fatal("busy spent the nonce")
	}
	m.stopped(c, "conpty_failed", nil, true)
	if _, reason = m.reserve(third, now); reason != "grant_invalid" {
		t.Fatal("failed spawn refunded the nonce")
	}
	m.stopped(b, "socket_lost", nil, true)
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `"reason":"conpty_failed"`) || m.slots != 0 {
		t.Fatal("incomplete cleanup")
	}
	if !m.beginOpen() || !m.beginOpen() || m.beginOpen() {
		t.Fatal("pending opens not bounded")
	}
}

func TestTerminalSpendStorageFailure(t *testing.T) {
	now := time.Now()
	m := newTerminalManager()
	m.ledger = fixtureLedger(t, filepath.Join(t.TempDir(), "sessions"), now.Add(-time.Minute))
	m.ledger.open = func(string) (*os.File, error) { return nil, errors.New("failed") }
	if slot, reason := m.reserve(ledgerGrant(1, now.Unix()+120), now); slot != nil || reason != "error" || m.slots != 0 {
		t.Fatal("admitted without durable spend")
	}
}
