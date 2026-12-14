package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestTerminalLastingClockCapability(t *testing.T) {
	newRunner := func(term *fakeTerminal) *agentRunner {
		return &agentRunner{
			state:           agentState{AgentUID: testAgentUID},
			terminal:        term,
			terminalAgentID: 17,
			terminalKey:     strings.Repeat("d", 64),
		}
	}
	clockStatus := terminalStatus{
		Available: true,
		Bound:     true,
		AgentUID:  testAgentUID,
		AgentID:   17,
		Reason:    "clock",
	}
	readyStatus := terminalStatus{
		Available: true,
		Bound:     true,
		Ready:     true,
		AgentUID:  testAgentUID,
		AgentID:   17,
	}

	ctx := context.Background()

	t.Run("nine clock check-ins send neither and tenth sends blocked", func(t *testing.T) {
		term := &fakeTerminal{status: clockStatus}
		r := newRunner(term)
		for i := 1; i <= 9; i++ {
			caps := r.capabilitiesForHeartbeat(ctx)
			if slices.Contains(caps, "linux_terminal") || slices.Contains(caps, "linux_terminal_blocked") {
				t.Fatalf("check-in %d sent unexpected terminal capability: %v", i, caps)
			}
		}
		for i := 10; i <= 12; i++ {
			caps := r.capabilitiesForHeartbeat(ctx)
			if !slices.Contains(caps, "linux_terminal_blocked") {
				t.Fatalf("check-in %d did not send linux_terminal_blocked: %v", i, caps)
			}
			if slices.Contains(caps, "linux_terminal") {
				t.Fatalf("check-in %d sent linux_terminal with linux_terminal_blocked: %v", i, caps)
			}
		}
	})

	t.Run("ready or other reason resets count", func(t *testing.T) {
		cases := []struct {
			name   string
			status terminalStatus
		}{
			{"ready", readyStatus},
			{"policy_off", terminalStatus{Available: true, Bound: true, AgentUID: testAgentUID, AgentID: 17, Reason: "policy_off"}},
			{"unbound", terminalStatus{Available: true, Reason: "unbound"}},
			{"storage", terminalStatus{Available: true, Bound: true, AgentUID: testAgentUID, AgentID: 17, Reason: "storage"}},
			{"update_active", terminalStatus{Available: true, Bound: true, AgentUID: testAgentUID, AgentID: 17, Reason: "update_active"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				term := &fakeTerminal{status: clockStatus}
				r := newRunner(term)
				for i := 0; i < 9; i++ {
					r.capabilitiesForHeartbeat(ctx)
				}
				term.status = tc.status
				caps := r.capabilitiesForHeartbeat(ctx)
				if tc.name == "ready" && !slices.Contains(caps, "linux_terminal") {
					t.Fatalf("ready status did not send linux_terminal: %v", caps)
				}
				term.status = clockStatus
				for i := 1; i <= 9; i++ {
					caps = r.capabilitiesForHeartbeat(ctx)
					if slices.Contains(caps, "linux_terminal_blocked") || slices.Contains(caps, "linux_terminal") {
						t.Fatalf("check-in %d after reset sent unexpected capability: %v", i, caps)
					}
				}
				caps = r.capabilitiesForHeartbeat(ctx)
				if !slices.Contains(caps, "linux_terminal_blocked") || slices.Contains(caps, "linux_terminal") {
					t.Fatalf("tenth check-in after reset did not send only linux_terminal_blocked: %v", caps)
				}
			})
		}
	})

	t.Run("unanswered probe neither counts nor resets", func(t *testing.T) {
		term := &fakeTerminal{status: clockStatus}
		r := newRunner(term)
		for i := 0; i < 6; i++ {
			if caps := r.capabilitiesForHeartbeat(ctx); slices.Contains(caps, "linux_terminal_blocked") {
				t.Fatalf("unexpected blocked at check-in %d", i+1)
			}
		}
		term.status = terminalStatus{Available: false}
		for i := 0; i < 5; i++ {
			caps := r.capabilitiesForHeartbeat(ctx)
			if slices.Contains(caps, "linux_terminal_blocked") || slices.Contains(caps, "linux_terminal") {
				t.Fatalf("unanswered probe %d sent terminal capability: %v", i+1, caps)
			}
		}
		term.status = clockStatus
		for i := 7; i <= 9; i++ {
			if caps := r.capabilitiesForHeartbeat(ctx); slices.Contains(caps, "linux_terminal_blocked") {
				t.Fatalf("unanswered probes counted toward streak at %d: %v", i, caps)
			}
		}
		caps := r.capabilitiesForHeartbeat(ctx)
		if !slices.Contains(caps, "linux_terminal_blocked") || slices.Contains(caps, "linux_terminal") {
			t.Fatalf("tenth answered clock check-in did not send linux_terminal_blocked: %v", caps)
		}
	})

	t.Run("restart starts count again", func(t *testing.T) {
		term := &fakeTerminal{status: clockStatus}
		r := newRunner(term)
		for i := 0; i < 10; i++ {
			r.capabilitiesForHeartbeat(ctx)
		}
		if caps := r.capabilitiesForHeartbeat(ctx); !slices.Contains(caps, "linux_terminal_blocked") {
			t.Fatalf("expected blocked before restart: %v", caps)
		}
		restarted := newRunner(term)
		for i := 1; i <= 9; i++ {
			if caps := restarted.capabilitiesForHeartbeat(ctx); slices.Contains(caps, "linux_terminal_blocked") {
				t.Fatalf("restarted agent sent blocked at check-in %d", i)
			}
		}
		if caps := restarted.capabilitiesForHeartbeat(ctx); !slices.Contains(caps, "linux_terminal_blocked") {
			t.Fatalf("restarted agent did not send blocked at check-in 10: %v", caps)
		}
	})
}
