package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestTerminalOpenRecheck(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, mode := range []string{"policy", "valid", "expired", "update", "spawn", "retry", "binding changed", "bind in flight", "invalid", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			m := newTerminalManager()
			m.supported, m.swept = true, true
			path := filepath.Join(t.TempDir(), "sessions")
			m.ledger = fixtureLedger(t, path, now.Add(-2*time.Minute))
			agent, helper := unixPair(t)
			control, runner := unixPair(t)
			master, slave, err := openTerminalPTY(terminalSize{80, 24})
			if err != nil {
				t.Fatal(err)
			}
			defer master.Close()
			defer slave.Close()
			c := terminalChecks{policy: true, shell: true, trust: true, storage: true}
			b := terminalBinding{AgentUID: bindUID, AgentID: 17}
			current := now
			g := ledgerGrant(i, now.Unix()+120)
			req := terminalRequest{Grant: signedTerminalGrant(t, priv, g.Nonce, g.Exp), Cols: 100, Rows: 40}
			want := "conpty_failed"
			switch mode {
			case "valid", "bind in flight":
				want = ""
			case "invalid":
				req.Grant = "bad"
				want = "grant_invalid"
			case "unsupported":
				c.policy = false
				want = "unsupported"
			}
			startCalls, stopCalls, sleeps := 0, 0, 0
			host := terminalRuntime{
				now: func() time.Time { return current },
				ready: func() bool {
					if !m.mu.TryLock() {
						t.Error("systemctl ran under manager lock")
						return false
					}
					m.mu.Unlock()
					return true
				},
				read: func() (terminalChecks, terminalBinding, ed25519.PublicKey) { return c, b, pub },
				start: func(instance string, size terminalSize, until time.Time, authorize func(*net.UnixConn, terminalSize) bool) (*net.UnixConn, *os.File, error) {
					startCalls++
					if !terminalRefRE.MatchString(instance) || !m.ledger.reserved(g, now) || len(m.openings) != 1 {
						t.Error("runner before reservation")
					}
					switch mode {
					case "policy":
						c.policy = false
					case "expired":
						current = time.Unix(g.Exp, 0)
					case "update":
						c.update = true
					case "binding changed":
						b.AgentID++
					case "spawn", "retry":
						return nil, nil, errTerminalData
					case "bind in flight":
						bindMu.Lock()
						defer bindMu.Unlock()
					}
					allowed := authorize(control, size)
					if allowed != (want == "") {
						t.Error("incorrect recheck")
					}
					if !allowed {
						return nil, nil, errTerminalData
					}
					var sent terminalSize
					if json.NewDecoder(runner).Decode(&sent) != nil || sent != (terminalSize{100, 40}) || sendMaster(runner, master) != nil {
						t.Error("runner contract")
						return nil, nil, errTerminalData
					}
					passed, err := receiveMaster(control)
					return control, passed, err
				},
				stop: func(pattern string, deadline time.Time) bool {
					stopCalls++
					if len(m.openings) != 0 || m.slots != 1 {
						t.Error("opening held or slot released before cleanup")
					}
					return mode != "retry" || stopCalls > 1
				},
				sleep: func(delay time.Duration) {
					sleeps++
					if delay != 30*time.Second || m.cleaning != 1 || m.slots != 1 || len(m.openings) != 0 {
						t.Error("cleanup retry")
					}
				},
			}
			done := make(chan struct{})
			go func() { defer close(done); m.open(helper, req, host) }()
			var reply terminalResponse
			if err := json.NewDecoder(agent).Decode(&reply); err != nil || reply.Reason != want || reply.OK != (want == "") {
				t.Fatal("unexpected open response", err, reply.Reason)
			}
			if reply.OK {
				if _, err := slave.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				if kind, p, err := termwire.ReadFrame(agent); err != nil || kind != termwire.Output || string(p) != "x" {
					t.Fatal("no PTY output")
				}
				if err := termwire.WriteFrame(agent, termwire.Close, []byte{1}); err != nil {
					t.Fatal(err)
				}
				if kind, p, err := termwire.ReadFrame(agent); err != nil || kind != termwire.End || p[0] != 5 {
					t.Fatal("close failed")
				}
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("open stuck")
			}
			if len(m.openings) != 0 || m.slots != 0 || m.cleaning != 0 {
				t.Fatal("capacity leak")
			}
			if mode == "unsupported" || mode == "invalid" {
				if startCalls != 0 || stopCalls != 0 {
					t.Fatal("spawned invalid request")
				}
				return
			}
			if startCalls != 1 || stopCalls != 1+sleeps || (sleeps == 1) != (mode == "retry") {
				t.Fatal("start/stop count")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			state, err := parseLedger(data)
			if err != nil || len(state.rows) < 3 || len(state.live) != 0 {
				t.Fatal("bad ledger after open")
			}
			last := state.rows[len(state.rows)-1]
			if reply.OK {
				want = "user_close"
			}
			if last.Type != "close" || last.Ref != termwire.SessionRef(g.Nonce) || last.Reason != want || m.ledger.Spend(g, now) == nil {
				t.Fatal("missing close or refunded nonce")
			}
		})
	}
}

func TestTerminalFullBeforeProbe(t *testing.T) {
	m := newTerminalManager()
	m.slots = terminalLimit
	if _, reason := m.admit(termwire.Grant{}, terminalRuntime{ready: func() bool {
		t.Fatal("full manager waited for systemctl")
		return false
	}}); reason != "busy" {
		t.Fatal("capacity not enforced")
	}
}
