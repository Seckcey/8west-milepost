package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

const (
	terminalLimit          = 2
	terminalIdle           = 900 * time.Second
	terminalMaxAge         = 7200 * time.Second
	terminalPolicyInterval = 15 * time.Second
)

type terminalLifetime struct{ start, last time.Time }

func newTerminalLifetime(now time.Time) terminalLifetime { return terminalLifetime{now, now} }

func (l *terminalLifetime) activity(kind byte, now time.Time) {
	if kind == termwire.Input {
		l.last = now
	}
}

func (l terminalLifetime) reason(now time.Time, enabled bool) string {
	switch {
	case !enabled:
		return "error"
	case now.Sub(l.start) >= terminalMaxAge:
		return "max_age"
	case now.Sub(l.last) >= terminalIdle:
		return "idle"
	}
	return ""
}

type terminalManager struct {
	mu               sync.Mutex
	openings         chan struct{}
	supported, swept bool
	slots, cleaning  int
	ledger           *terminalLedger
	clock            *terminalLedger
}

type terminalSlot struct {
	instance, ref string
	started       time.Time
	ledger        *terminalLedger
	cleaning      bool
}

func newTerminalManager() *terminalManager {
	return &terminalManager{openings: make(chan struct{}, 2)}
}

func (m *terminalManager) beginOpen() bool {
	select {
	case m.openings <- struct{}{}:
		return true
	default:
		return false
	}
}

// The caller holds mu through admission, the durable spend and slot reservation.
func (m *terminalManager) reserve(g termwire.Grant, now time.Time) (*terminalSlot, string) {
	if m.slots >= terminalLimit {
		return nil, "busy"
	}
	if m.ledger == nil || m.cleaning != 0 {
		return nil, "unsupported"
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, "error"
	}
	if err := m.ledger.Spend(g, now); err != nil {
		if errors.Is(err, errInvalidGrant) {
			return nil, "grant_invalid"
		}
		return nil, "error"
	}
	m.slots++
	return &terminalSlot{instance: hex.EncodeToString(random[:]), ref: termwire.SessionRef(g.Nonce), started: now, ledger: m.ledger}, ""
}

func (m *terminalManager) stopped(s *terminalSlot, reason string, exit *int, confirmed bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !confirmed {
		if !s.cleaning {
			s.cleaning = true
			m.cleaning++
		}
		return false
	}
	if err := s.ledger.Close(s.ref, reason, max(int64(0), int64(time.Since(s.started)/time.Second)), exit); err != nil {
		// Force recovery before accepting any further opens while keeping the clock handle.
		if m.clock == nil {
			m.clock = s.ledger
		}
		m.ledger = nil
	}
	if s.cleaning {
		m.cleaning--
	}
	m.slots--
	return true
}
