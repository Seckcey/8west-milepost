package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

type fakeClock struct {
	wall time.Time
	mono time.Duration
}

func newFakeClock(wall time.Time) *fakeClock {
	return &fakeClock{wall: wall}
}

func (c *fakeClock) now() time.Time           { return c.wall }
func (c *fakeClock) monotonic() time.Duration { return c.mono }

func (c *fakeClock) advance(d time.Duration) {
	c.wall = c.wall.Add(d)
	c.mono += d
}

func (c *fakeClock) stepWall(d time.Duration) {
	c.wall = c.wall.Add(d)
}

func (c *fakeClock) setWall(t time.Time) {
	c.wall = t
}

func newClockLedger(t *testing.T, dir string, clk *fakeClock) *terminalLedger {
	t.Helper()
	l := newClockLedgerUnrecovered(dir, clk)
	if err := l.recover(clk.now()); err != nil {
		t.Fatal(err)
	}
	return l
}

func newClockLedgerUnrecovered(dir string, clk *fakeClock) *terminalLedger {
	return &terminalLedger{
		path:      filepath.Join(dir, "terminal-sessions.jsonl"),
		clockPath: filepath.Join(dir, "terminal-clock.json"),
		open:      func(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0) },
		replace:   func(path string, data []byte) error { return os.WriteFile(path, data, 0600) },
		readClock: os.ReadFile,
		replaceClock: func(path string, data []byte) error {
			return os.WriteFile(path, data, 0600)
		},
		now:  clk.now,
		mono: clk.monotonic,
	}
}

func advanceTicks(t *testing.T, l *terminalLedger, clk *fakeClock, total time.Duration) {
	t.Helper()
	rem := total
	for rem > 0 {
		step := clockWriteInterval
		if rem < step {
			step = rem
		}
		clk.advance(step)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		rem -= step
	}
}

func readClockStateFile(t *testing.T, dir string) clockState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "terminal-clock.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := parseClockState(data)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A grant is refused once its time has passed, even if the clock changes.
func TestTerminalUnusedGrantExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	clk := newFakeClock(now.Add(-time.Minute))
	l := newClockLedger(t, t.TempDir(), clk)
	raw := signedTerminalGrant(t, priv, ledgerGrant(1, 0).Nonce, now.Unix()+120)
	g, err := termwire.ParseGrant(raw)
	if err != nil || verifyTerminalGrant(g, pub, 17, now) != nil {
		t.Fatal("signed grant")
	}
	clk.advance(181 * time.Second)
	expired := clk.now()
	if verifyTerminalGrant(g, pub, 17, expired) == nil || l.update(expired, nil) != nil {
		t.Fatal("expiry")
	}
	clk.stepWall(-68 * time.Second)
	back := clk.now()
	if verifyTerminalGrant(g, pub, 17, back) != nil {
		t.Fatal("outside local time window")
	}
	if l.Spend(g, back) != errInvalidGrant {
		t.Fatal("accepted unused grant after expiry")
	}
}

func TestTerminalUnusedGrantExpiryBackSteps(t *testing.T) {
	steps := []struct {
		name string
		back time.Duration
	}{
		{"68s", 68 * time.Second},
		{"1h", time.Hour},
		{"1y", 365 * 24 * time.Hour},
	}
	for _, restart := range []bool{false, true} {
		for _, tc := range steps {
			name := tc.name
			if restart {
				name += "/restart"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				base := time.Unix(1800000000, 0)
				clk := newFakeClock(base)
				l := newClockLedger(t, dir, clk)
				advanceTicks(t, l, clk, 2*time.Minute)

				unused := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
				used := ledgerGrant(2, clk.now().Unix()+terminalGrantTTL)
				if err := l.Spend(used, clk.now()); err != nil {
					t.Fatal(err)
				}
				if !l.reserved(used, clk.now()) {
					t.Fatal("spent grant not reserved")
				}

				advanceTicks(t, l, clk, 121*time.Second)
				clk.stepWall(-tc.back)
				if err := l.Tick(clk.now()); err != nil {
					t.Fatal(err)
				}
				// Place wall time inside the expired grant's local window when back >= 1h.
				target := time.Unix(unused.Exp-60, 0)
				if tc.back == 68*time.Second {
					target = clk.now()
				}
				if restart {
					clk.mono = 0
					clk.setWall(target)
					l = newClockLedger(t, dir, clk)
				} else {
					clk.setWall(target)
				}
				if !validTerminalWindow(unused.Exp, clk.now()) {
					t.Fatal("expected expired grant inside local window")
				}
				if l.Spend(unused, clk.now()) != errInvalidGrant {
					t.Fatal("accepted unused grant after expiry")
				}
				if l.Spend(used, clk.now()) != errInvalidGrant {
					t.Fatal("accepted used grant after back-step")
				}
				if l.reserved(used, clk.now()) {
					t.Fatal("reserved accepted expired grant after back-step")
				}
			})
		}
	}
}

func TestTerminalClockReservedObeysSameBar(t *testing.T) {
	dir := t.TempDir()
	clk := newFakeClock(time.Unix(1800000000, 0))
	l := newClockLedger(t, dir, clk)
	advanceTicks(t, l, clk, time.Minute)

	g := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
	if err := l.Spend(g, clk.now()); err != nil {
		t.Fatal(err)
	}
	if !l.reserved(g, clk.now()) {
		t.Fatal("live reservation rejected before expiry")
	}
	// Advance past expiry, then step wall back into the window.
	advanceTicks(t, l, clk, 121*time.Second)
	clk.stepWall(-68 * time.Second)
	if l.reserved(g, clk.now()) {
		t.Fatal("reserved accepted grant past est")
	}

	// Verify reserved also refuses a grant inside a closed span.
	dir2 := t.TempDir()
	clk2 := newFakeClock(time.Unix(1800000000, 0))
	l2 := newClockLedger(t, dir2, clk2)
	advanceTicks(t, l2, clk2, time.Minute)
	// Off one day so est is stale and an open span is active.
	clk2.mono = 0
	clk2.setWall(clk2.now().Add(24 * time.Hour))
	l2 = newClockLedger(t, dir2, clk2)
	g2 := ledgerGrant(2, clk2.now().Unix()+terminalGrantTTL)
	if err := l2.Spend(g2, clk2.now()); err != nil {
		t.Fatal(err)
	}
	if !l2.reserved(g2, clk2.now()) {
		t.Fatal("reservation rejected while open span active")
	}
	// Step back > 5 s closes the open span over [from, to+150], which covers g2.Exp.
	clk2.stepWall(-20 * time.Second)
	if l2.reserved(g2, clk2.now()) {
		t.Fatal("reserved accepted grant inside closed span")
	}
}

func TestTerminalClockStartAndPowerCut(t *testing.T) {
	t.Run("start raises floor from stored est", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 5*time.Minute)
		storedEst := readClockStateFile(t, dir).Est
		// Restart with clock stepped back; exp <= storedEst+150 must be refused.
		clk.mono = 0
		clk.stepWall(-60 * time.Second)
		l = newClockLedger(t, dir, clk)
		g := ledgerGrant(1, storedEst+terminalGrantWindow)
		if !validTerminalWindow(g.Exp, clk.now()) {
			t.Fatal("expected grant inside local window")
		}
		if l.Spend(g, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant at stored est + 150 after restart")
		}
	})

	t.Run("power cut 30s stale", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 5*time.Minute)
		// 29 s pass with no tick, grant minted right before abrupt power loss.
		clk.advance(29 * time.Second)
		withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		// Power cut: do not call Tick/clean stop; restart with clock back in window.
		clk.mono = 0
		clk.stepWall(-40 * time.Second)
		l = newClockLedger(t, dir, clk)
		if !validTerminalWindow(withheld.Exp, clk.now()) {
			t.Fatal("expected grant inside local window")
		}
		if l.Spend(withheld, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant after 30s-stale power cut")
		}
	})

	for _, mode := range []string{"clean-restart", "power-cut-30s-stale", "suspend-resume-restart", "suspend-resume-backstep"} {
		t.Run("off-one-day/"+mode, func(t *testing.T) {
			dir := t.TempDir()
			dayBefore := time.Unix(1800000000, 0)
			startTrue := dayBefore.Add(24 * time.Hour)
			clk := newFakeClock(dayBefore)
			l := newClockLedger(t, dir, clk)
			advanceTicks(t, l, clk, 2*time.Minute)

			if mode == "suspend-resume-restart" || mode == "suspend-resume-backstep" {
				// Suspend-style jump: wall jumps +1 day while monotonic does not advance.
				clk.setWall(startTrue)
				if err := l.Tick(clk.now()); err != nil {
					t.Fatal(err)
				}
			} else {
				// Powered off one day, then booted at startTrue.
				clk.mono = 0
				clk.setWall(startTrue)
				l = newClockLedger(t, dir, clk)
			}

			// Grant exp = T + 240 withheld while wall is T + 120.
			advanceTicks(t, l, clk, 2*time.Minute)
			withheld := ledgerGrant(1, startTrue.Unix()+240)
			if !validTerminalWindow(withheld.Exp, clk.now()) {
				t.Fatal("grant not valid when minted")
			}

			// Run to 3 minutes (T + 180).
			if mode == "power-cut-30s-stale" {
				advanceTicks(t, l, clk, 30*time.Second) // disk updated at T + 150
				clk.advance(30 * time.Second)           // power cut at T + 180, disk 30 s stale
			} else {
				advanceTicks(t, l, clk, time.Minute) // T + 180, flushed
			}

			// Set clock back into the withheld grant's window.
			target := time.Unix(startTrue.Unix()+150, 0)
			if mode == "suspend-resume-backstep" {
				clk.setWall(target)
			} else {
				clk.mono = 0
				clk.setWall(target)
				l = newClockLedger(t, dir, clk)
			}
			if !validTerminalWindow(withheld.Exp, clk.now()) {
				t.Fatal("withheld grant outside window after rollback")
			}
			if l.Spend(withheld, clk.now()) != errInvalidGrant {
				t.Fatal("accepted withheld grant after off-one-day scenario", mode)
			}
		})
	}
}

func TestTerminalClockFutureRecoveryAndResidual(t *testing.T) {
	t.Run("year ahead 3m then corrected no restart", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		beforeJump := clk.now()
		withheld := ledgerGrant(1, beforeJump.Unix()+terminalGrantTTL)

		// Jump +1 year ahead for 3 minutes.
		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		advanceTicks(t, l, clk, 3*time.Minute)

		// Correct clock back to true time (beforeJump + 3m), NO restart.
		clk.stepWall(-year)

		// Ready at once, even before any tick or restart.
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready immediately after correction, ahead=%v err=%v", ahead, err)
		}
		// Fresh grant spends immediately.
		fresh := ledgerGrant(2, clk.now().Unix()+terminalGrantTTL)
		if err := l.Spend(fresh, clk.now()); err != nil {
			t.Fatalf("fresh grant refused after correction: %v", err)
		}
		// Disk holds one closed span a year ahead and a clean est.
		st := readClockStateFile(t, dir)
		if st.Open != nil || len(st.Closed) != 1 {
			t.Fatalf("expected 1 closed span and no open span, got open=%v closed=%v", st.Open, st.Closed)
		}
		if st.Est != clk.now().Unix() {
			t.Fatalf("est drifted: got %d want %d", st.Est, clk.now().Unix())
		}
		if st.Closed[0].From < beforeJump.Add(year).Unix() {
			t.Fatalf("closed span not a year ahead: %+v", st.Closed[0])
		}
		// Withheld grant minted before the jump is still refused even if clock steps back into its window.
		clk.setWall(time.Unix(withheld.Exp-60, 0))
		if l.Spend(withheld, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant withheld before future jump")
		}
	})

	t.Run("year ahead while open span active does not lock out", func(t *testing.T) {
		dir := t.TempDir()
		dayBefore := time.Unix(1800000000, 0)
		clk := newFakeClock(dayBefore)
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		// Boot 1 day later so an open span is already active.
		clk.mono = 0
		clk.setWall(dayBefore.Add(24 * time.Hour))
		l = newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, time.Minute)
		withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		advanceTicks(t, l, clk, 30*time.Second)

		// Wrongly jump +1 year for 1 minute, then fix back to true time.
		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		advanceTicks(t, l, clk, time.Minute)
		clk.stepWall(-year)

		// Advance past the short closed span covering the pre-jump minute; must not be locked out for a year.
		advanceTicks(t, l, clk, 2*time.Minute)
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("locked out after temporary future jump during open span: ahead=%v err=%v", ahead, err)
		}
		fresh := ledgerGrant(2, clk.now().Unix()+terminalGrantTTL)
		if err := l.Spend(fresh, clk.now()); err != nil {
			t.Fatalf("fresh grant refused: %v", err)
		}
		clk.setWall(time.Unix(withheld.Exp-60, 0))
		if l.Spend(withheld, clk.now()) != errInvalidGrant {
			t.Fatal("accepted pre-jump grant after rollback")
		}
	})

	t.Run("stable wrong clock over 10m adopted", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		// Stay step-free for 10 minutes: est snaps to the future clock.
		advanceTicks(t, l, clk, clockConfirmDuration)
		st := readClockStateFile(t, dir)
		if st.Est != clk.now().Unix() || st.Open != nil {
			t.Fatalf("stable wrong clock not adopted: %+v", st)
		}
		// Correcting the clock after adoption reports clock not-ready.
		clk.stepWall(-year)
		ahead, err := l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("expected clock not-ready after adopting future clock, ahead=%v err=%v", ahead, err)
		}
	})
}

func TestTerminalClockBackStepAndRepeatedSteps(t *testing.T) {
	t.Run("1h back-step walking forward through old window", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		advanceTicks(t, l, clk, 10*time.Second)

		// Step back 1 hour, then walk forward for 70 minutes (well past 10m confirmation and through the old window).
		clk.stepWall(-time.Hour)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		for step := 0; step < 70*6; step++ {
			clk.advance(10 * time.Second)
			if step%3 == 0 {
				if err := l.Tick(clk.now()); err != nil {
					t.Fatal(err)
				}
			}
			if validTerminalWindow(withheld.Exp, clk.now()) {
				if l.Spend(withheld, clk.now()) != errInvalidGrant {
					t.Fatalf("accepted withheld grant while walking forward at %d", clk.now().Unix())
				}
			}
		}
	})

	t.Run("repeated steps every 5m for an hour", func(t *testing.T) {
		for _, staleStart := range []bool{false, true} {
			name := "synced"
			if staleStart {
				name = "stale"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				trueTime := time.Unix(1800000000, 0)
				clk := newFakeClock(trueTime)
				l := newClockLedger(t, dir, clk)
				advanceTicks(t, l, clk, 2*time.Minute)
				trueTime = clk.now()
				if staleStart {
					trueTime = trueTime.Add(24 * time.Hour)
					clk.mono = 0
					clk.setWall(trueTime)
					l = newClockLedger(t, dir, clk)
				}

				type held struct {
					g   termwire.Grant
					exp int64
				}
				var grants []held
				offsets := []time.Duration{-60 * time.Second, 300 * time.Second, -180 * time.Second, 0, -90 * time.Second, 3600 * time.Second, 0, -120 * time.Second, 24 * time.Hour, 0, -45 * time.Second, 0}
				id := 1
				for round := 0; round < 12; round++ {
					// Spend 30 s with right clock, mint a withheld grant.
					clk.setWall(trueTime)
					if err := l.Tick(clk.now()); err != nil {
						t.Fatal(err)
					}
					g := ledgerGrant(id, trueTime.Unix()+terminalGrantTTL)
					id++
					grants = append(grants, held{g: g, exp: g.Exp})

					// Advance 5 minutes with a step midway.
					for m := 0; m < 10; m++ {
						clk.advance(30 * time.Second)
						trueTime = trueTime.Add(30 * time.Second)
						if m == 5 {
							clk.setWall(trueTime.Add(offsets[round]))
						}
						if err := l.Tick(clk.now()); err != nil {
							t.Fatal(err)
						}
					}
					// Try every expired grant by setting wall into its window (before and after restart).
					for _, h := range grants {
						if trueTime.Unix() <= h.exp {
							continue
						}
						attack := time.Unix(h.exp-60, 0)
						clk.setWall(attack)
						if l.Spend(h.g, clk.now()) != errInvalidGrant {
							t.Fatalf("round %d accepted expired grant %d before restart", round, h.exp)
						}
					}
				}
				// Restart and test all expired grants again.
				if err := l.Tick(clk.now()); err != nil {
					t.Fatal(err)
				}
				for _, h := range grants {
					if trueTime.Unix() <= h.exp {
						continue
					}
					clk.mono = 0
					clk.setWall(time.Unix(h.exp-60, 0))
					restarted := newClockLedger(t, dir, clk)
					if restarted.Spend(h.g, clk.now()) != errInvalidGrant {
						t.Fatalf("accepted expired grant %d after restart", h.exp)
					}
				}
			})
		}
	})

	t.Run("suspend jump does not lock out", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		// Suspend-style forward jump (+6 hours with 0 monotonic elapsed).
		clk.stepWall(6 * time.Hour)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("suspend jump locked out terminal: ahead=%v err=%v", ahead, err)
		}
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("fresh grant refused after suspend jump: %v", err)
		}
	})

	t.Run("small back-steps 1 to 10s never refuse fresh grant", func(t *testing.T) {
		for _, back := range []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second} {
			dir := t.TempDir()
			clk := newFakeClock(time.Unix(1800000000, 0))
			l := newClockLedger(t, dir, clk)
			advanceTicks(t, l, clk, 2*time.Minute)

			clk.stepWall(-back)
			ahead, err := l.clockAhead(clk.now())
			if err != nil || ahead {
				t.Fatalf("back-step %v blocked readiness: ahead=%v err=%v", back, ahead, err)
			}
			if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
				t.Fatalf("back-step %v refused fresh grant: %v", back, err)
			}
		}
	})

	t.Run("small 4s back-step during open span refuses expired and accepts fresh", func(t *testing.T) {
		dir := t.TempDir()
		dayBefore := time.Unix(1800000000, 0)
		clk := newFakeClock(dayBefore)
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		clk.mono = 0
		clk.setWall(dayBefore.Add(24 * time.Hour))
		l = newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, time.Minute)
		expired := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		advanceTicks(t, l, clk, 123*time.Second)

		clk.stepWall(-4 * time.Second)
		if !validTerminalWindow(expired.Exp, clk.now()) {
			t.Fatal("expected expired grant back in window")
		}
		if l.Spend(expired, clk.now()) != errInvalidGrant {
			t.Fatal("4s back-step during open span accepted expired grant")
		}
		if err := l.Spend(ledgerGrant(2, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("4s back-step during open span refused fresh grant: %v", err)
		}
	})
}

func TestTerminalClockSpanMergeAndTornRepair(t *testing.T) {
	t.Run("fifth span merges nearest and preserves all refusals", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)
		base := clk.now()

		// Create 4 disjoint future spans (hours ahead), then a 5th near the 2nd.
		jumps := []time.Duration{
			10 * time.Hour,
			20 * time.Hour,
			40 * time.Hour,
			80 * time.Hour,
			21 * time.Hour,
		}
		var refusedPoints []int64
		for i, jump := range jumps {
			future := base.Add(jump)
			clk.setWall(future)
			if err := l.Tick(clk.now()); err != nil {
				t.Fatal(err)
			}
			clk.advance(10 * time.Second)
			if err := l.Tick(clk.now()); err != nil {
				t.Fatal(err)
			}
			refusedPoints = append(refusedPoints, future.Unix(), future.Unix()+10, future.Unix()+10+terminalGrantWindow)
			// Return to base to close the span.
			clk.setWall(base.Add(time.Duration(i+1) * 10 * time.Second))
			if err := l.Tick(clk.now()); err != nil {
				t.Fatal(err)
			}
		}

		st := readClockStateFile(t, dir)
		if len(st.Closed) != clockMaxSpans {
			t.Fatalf("expected %d closed spans after overflow merge, got %d (%+v)", clockMaxSpans, len(st.Closed), st.Closed)
		}
		for _, exp := range refusedPoints {
			if !st.refuses(0, exp) {
				t.Fatalf("previously refused exp %d became accepted after merge: %+v", exp, st.Closed)
			}
		}
		// Base time must still be ready (the merge combined 20h and 21h, not base).
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("future span merge blocked base time: ahead=%v err=%v", ahead, err)
		}
	})

	t.Run("torn repair while year ahead leaves floor at est+150", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)
		estBefore := readClockStateFile(t, dir).Est

		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		futureNow := clk.now()

		// Append a torn final line to the ledger while wall is a year ahead.
		f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"v":1,"t":"op`); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()

		if err := l.update(futureNow, nil); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(l.path)
		if err != nil {
			t.Fatal(err)
		}
		ls, err := parseLedger(data)
		if err != nil {
			t.Fatal(err)
		}
		if ls.rows[0].Exp != estBefore+terminalGrantWindow {
			t.Fatalf("torn repair wrote raw clock into floor: got %d want %d", ls.rows[0].Exp, estBefore+terminalGrantWindow)
		}
		// Quarantine at futureNow+150 still holds via closed span.
		if l.Spend(ledgerGrant(1, futureNow.Unix()+terminalGrantWindow), futureNow) != errInvalidGrant {
			t.Fatal("torn repair did not quarantine future window")
		}
		// Correcting the clock back and advancing 46 s makes the helper ready (not locked out for a year).
		clk.stepWall(-year)
		advanceTicks(t, l, clk, 46*time.Second)
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("torn repair while ahead poisoned readiness: ahead=%v err=%v", ahead, err)
		}
		if err := l.Spend(ledgerGrant(2, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("fresh grant refused after recovery: %v", err)
		}
	})

	t.Run("missing ledger with clock file while year ahead", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)
		estBefore := readClockStateFile(t, dir).Est

		if err := os.Remove(l.path); err != nil {
			t.Fatal(err)
		}
		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		futureNow := clk.now()

		if err := l.update(futureNow, nil); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(l.path)
		if err != nil {
			t.Fatal(err)
		}
		ls, err := parseLedger(data)
		if err != nil {
			t.Fatal(err)
		}
		if ls.rows[0].Exp != estBefore+terminalGrantWindow {
			t.Fatalf("ledger create wrote raw clock into floor: got %d want %d", ls.rows[0].Exp, estBefore+terminalGrantWindow)
		}
		if l.Spend(ledgerGrant(1, futureNow.Unix()+terminalGrantWindow), futureNow) != errInvalidGrant {
			t.Fatal("ledger create did not quarantine future window")
		}
	})
}

func TestTerminalClockStorageAndWrites(t *testing.T) {
	t.Run("missing clock file with ledger present", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		if err := os.Remove(l.clockPath); err != nil {
			t.Fatal(err)
		}
		// Status previews the loss rule without mutating disk.
		ahead, err := l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("missing clock file should report clock not-ready, ahead=%v err=%v", ahead, err)
		}
		if _, statErr := os.Stat(l.clockPath); !os.IsNotExist(statErr) {
			t.Fatal("clockAhead wrote missing clock file")
		}
		// Restart or ledger op recreates clock file and raises floor to max(floor, now+150).
		l = newClockLedger(t, dir, clk)
		data, err := os.ReadFile(l.path)
		if err != nil {
			t.Fatal(err)
		}
		ls, err := parseLedger(data)
		if err != nil || ls.rows[0].Exp != clk.now().Unix()+terminalGrantWindow {
			t.Fatalf("missing clock file did not raise floor: err=%v rows=%+v", err, ls.rows)
		}
		if st := readClockStateFile(t, dir); st.Est != clk.now().Unix() {
			t.Fatalf("missing clock file est=%d want %d", st.Est, clk.now().Unix())
		}
	})

	t.Run("garbage and invalid clock files give storage", func(t *testing.T) {
		badBodies := []string{
			"",
			"{",
			"garbage\n",
			`{}`,
			`{"v":2,"est":1000}`,
			`{"v":1,"est":0}`,
			`{"v":1,"est":-1}`,
			`{"v":1,"est":1e5}`,
			`{"v":1,"est":1000,"extra":1}`,
			`{"v":1,"est":1000,"est":1000}`,
			`{"v":1,"est":1000,"open":null}`,
			`{"v":1,"est":1000,"open":{"from":200,"to":100}}`,
			`{"v":1,"est":1000,"closed":null}`,
			`{"v":1,"est":1000,"closed":[{"from":1,"to":2},{"from":3,"to":4},{"from":5,"to":6},{"from":7,"to":8},{"from":9,"to":10}]}`,
			`{"v":1,"est":1000}{}`,
			string(bytes.Repeat([]byte(" "), clockFileLimit+1)),
		}
		for _, body := range badBodies {
			dir := t.TempDir()
			clk := newFakeClock(time.Unix(1800000000, 0))
			l := newClockLedger(t, dir, clk)
			if err := os.WriteFile(l.clockPath, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := l.clockAhead(clk.now()); err == nil {
				t.Fatalf("clockAhead accepted bad clock body %q", body)
			}
			if err := l.Tick(clk.now()); err == nil {
				t.Fatalf("Tick accepted bad clock body %q", body)
			}
			if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err == nil {
				t.Fatalf("Spend accepted bad clock body %q", body)
			}
			restarted := newClockLedgerUnrecovered(dir, clk)
			if err := restarted.recover(clk.now()); err == nil {
				t.Fatalf("recover accepted bad clock body %q", body)
			}
		}
	})

	t.Run("write failure gives storage", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, time.Minute)

		failWrite := true
		l.replaceClock = func(path string, data []byte) error {
			if failWrite {
				return errors.New("disk full")
			}
			return os.WriteFile(path, data, 0600)
		}
		clk.advance(clockWriteInterval)
		if err := l.Tick(clk.now()); err == nil {
			t.Fatal("expected write failure from Tick")
		}
		// Status must reflect storage failure without performing writes itself.
		if _, err := l.clockAhead(clk.now()); err == nil {
			t.Fatal("expected clockAhead to report storage after write failure")
		}
		// Recovery once writes succeed again.
		failWrite = false
		if err := l.Tick(clk.now()); err != nil {
			t.Fatalf("Tick failed after write recovery: %v", err)
		}
		if _, err := l.clockAhead(clk.now()); err != nil {
			t.Fatalf("clockAhead still failed after write recovery: %v", err)
		}
	})

	t.Run("no write when unchanged and never on status", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		writes := 0
		l := newClockLedgerUnrecovered(dir, clk)
		l.replaceClock = func(path string, data []byte) error {
			writes++
			return os.WriteFile(path, data, 0600)
		}
		if err := l.recover(clk.now()); err != nil {
			t.Fatal(err)
		}
		if writes != 1 {
			t.Fatalf("expected 1 write on fresh start, got %d", writes)
		}
		// Repeated Tick at same time must not write.
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		if writes != 1 {
			t.Fatalf("Tick wrote when unchanged: %d", writes)
		}
		// clockAhead (terminal_status) must never write or mutate state even across jumps.
		clk.advance(time.Minute)
		if _, err := l.clockAhead(clk.now()); err != nil {
			t.Fatal(err)
		}
		clk.stepWall(time.Hour)
		if _, err := l.clockAhead(clk.now()); err != nil {
			t.Fatal(err)
		}
		if writes != 1 {
			t.Fatalf("clockAhead wrote clock file: %d", writes)
		}
		// Revert wall to +1m, tick writes once.
		clk.stepWall(-time.Hour)
		if err := l.Tick(clk.now()); err != nil {
			t.Fatal(err)
		}
		if writes != 2 {
			t.Fatalf("expected 2 writes after 1m tick, got %d", writes)
		}
		// Spend within 30s without span open/close does not write clock file.
		clk.advance(5 * time.Second)
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatal(err)
		}
		if writes != 2 {
			t.Fatalf("Spend within 30s wrote clock file: %d", writes)
		}
		// Span open writes immediately.
		clk.stepWall(time.Hour)
		if err := l.update(clk.now(), nil); err != nil {
			t.Fatal(err)
		}
		if writes != 3 {
			t.Fatalf("span open did not write immediately: %d", writes)
		}
		// Span close writes immediately.
		clk.stepWall(-time.Hour)
		if err := l.update(clk.now(), nil); err != nil {
			t.Fatal(err)
		}
		if writes != 4 {
			t.Fatalf("span close did not write immediately: %d", writes)
		}
	})
}

func TestTerminalClockReadiness(t *testing.T) {
	t.Run("fresh record", func(t *testing.T) {
		dir := t.TempDir()
		start := time.Unix(1800000000, 0)
		clk := newFakeClock(start)
		l := newClockLedger(t, dir, clk)

		for sec := 0; sec <= 45; sec++ {
			clk.wall = start.Add(time.Duration(sec) * time.Second)
			clk.mono = time.Duration(sec) * time.Second
			ahead, err := l.clockAhead(clk.now())
			if err != nil || !ahead {
				t.Fatalf("expected clock not-ready at +%ds, ahead=%v err=%v", sec, ahead, err)
			}
		}
		// First ready instant: +46s (now+105 = start+151 > floor start+150).
		clk.wall = start.Add(46 * time.Second)
		clk.mono = 46 * time.Second
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready at +46s, ahead=%v err=%v", ahead, err)
		}
		// A grant minted at the first ready instant (and even -15s skewed) is accepted.
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("120s grant refused at first ready instant: %v", err)
		}
		if err := l.Spend(ledgerGrant(2, clk.now().Unix()+terminalReadyLow), clk.now()); err != nil {
			t.Fatalf("105s grant refused at first ready instant: %v", err)
		}
	})

	t.Run("quick restart", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		restartAt := clk.now()
		clk.mono = 0
		l = newClockLedger(t, dir, clk)
		ahead, err := l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("expected clock not-ready right after quick restart, ahead=%v err=%v", ahead, err)
		}
		clk.advance(45 * time.Second)
		ahead, err = l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("expected clock not-ready at +45s after restart, ahead=%v err=%v", ahead, err)
		}
		clk.advance(time.Second)
		ahead, err = l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready at +46s after restart (from %d), ahead=%v err=%v", restartAt.Unix(), ahead, err)
		}
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("grant refused at first ready instant after restart: %v", err)
		}
	})
}

// Model true time separately from wall offset and monotonic time across random steps and restarts.
func TestTerminalClockProperty(t *testing.T) {
	type withheldGrant struct {
		g          termwire.Grant
		exp        int64
		staleWrong bool
	}

	for trial := 0; trial < 40; trial++ {
		rng := mathrand.New(mathrand.NewSource(int64(20261213 + trial)))
		dir := t.TempDir()
		trueSec := int64(1800000000)
		offset := int64(0)
		clk := newFakeClock(time.Unix(trueSec, 0))
		clockWrites := 0
		openLedger := func() *terminalLedger {
			l := newClockLedgerUnrecovered(dir, clk)
			l.replaceClock = func(path string, data []byte) error {
				clockWrites++
				return os.WriteFile(path, data, 0600)
			}
			if err := l.recover(clk.now()); err != nil {
				t.Fatalf("trial %d recover: %v", trial, err)
			}
			return l
		}
		l := openLedger()
		nextID := 1
		var held []withheldGrant
		sinceTick := time.Duration(0)
		wrongStepFree := time.Duration(0)

		markStaleWrong := func() {
			effEst := l.clock.state.Est
			if d := clk.mono - l.clock.lastMono; d > 0 {
				effEst += int64((l.clock.monoCarry + d) / time.Second)
			}
			for i := range held {
				if trueSec <= held[i].exp && effEst < trueSec && offset != 0 {
					held[i].staleWrong = true
				}
			}
		}

		syncWall := func() {
			clk.setWall(time.Unix(trueSec+offset, 0))
		}

		advanceTrue := func(secs int64) {
			rem := secs
			for rem > 0 {
				step := int64(clockWriteInterval / time.Second)
				leftToTick := int64((clockWriteInterval - sinceTick) / time.Second)
				if leftToTick < step {
					step = leftToTick
				}
				if rem < step {
					step = rem
				}
				if step <= 0 {
					step = 1
				}
				trueSec += step
				clk.mono += time.Duration(step) * time.Second
				sinceTick += time.Duration(step) * time.Second
				if offset != 0 {
					wrongStepFree += time.Duration(step) * time.Second
					// Do not hold a wrong clock step-free for 10 minutes so it is not adopted.
					if wrongStepFree >= 8*time.Minute {
						offset = 0
						wrongStepFree = 0
					}
				}
				syncWall()
				markStaleWrong()
				if sinceTick >= clockWriteInterval {
					sinceTick = 0
					if err := l.Tick(clk.now()); err != nil {
						t.Fatalf("trial %d tick: %v", trial, err)
					}
				}
				rem -= step
			}
		}

		for op := 0; op < 60; op++ {
			advanceTrue(int64(1 + rng.Intn(60)))

			action := rng.Intn(10)
			switch {
			case action < 3:
				// Random clock step (back, forward, big jump, or restore to true time).
				choices := []int64{0, 0, -3, -8, -68, -3600, 60, 600, 3600, 365 * 24 * 3600}
				newOffset := choices[rng.Intn(len(choices))]
				delta := newOffset - offset
				if delta < -5 || delta > 5 || newOffset == 0 {
					wrongStepFree = 0
				}
				offset = newOffset
				syncWall()
				markStaleWrong()
			case action < 5:
				// Mint a grant while the clock is right and withhold it.
				if offset != 0 {
					offset = 0
					wrongStepFree = 0
					syncWall()
					if err := l.Tick(clk.now()); err != nil {
						t.Fatalf("trial %d restore tick: %v", trial, err)
					}
				}
				g := ledgerGrant(nextID, trueSec+terminalGrantTTL)
				nextID++
				held = append(held, withheldGrant{g: g, exp: g.Exp})
				markStaleWrong()
			case action == 5:
				// Restart (clean or power-cut with disk up to 30 s stale) after 0..1 day off.
				clean := rng.Intn(2) == 0
				if clean {
					if err := l.Tick(clk.now()); err != nil {
						t.Fatalf("trial %d clean stop: %v", trial, err)
					}
				}
				offChoices := []int64{0, 2, 30, 180, 3600, 86400}
				trueSec += offChoices[rng.Intn(len(offChoices))]
				clk.mono = 0
				sinceTick = 0
				wrongStepFree = 0
				if rng.Intn(2) == 0 {
					offset = 0
				}
				syncWall()
				l = openLedger()
				markStaleWrong()
			case action == 6:
				// Targeted attack: step wall directly into an expired withheld grant's window.
				var expiredIdx []int
				for i, h := range held {
					if trueSec > h.exp && !h.staleWrong {
						expiredIdx = append(expiredIdx, i)
					}
				}
				if len(expiredIdx) > 0 {
					h := held[expiredIdx[rng.Intn(len(expiredIdx))]]
					targetWall := h.exp - int64(1+rng.Intn(120))
					offset = targetWall - trueSec
					wrongStepFree = 0
					syncWall()
					markStaleWrong()
					if l.Spend(h.g, clk.now()) != errInvalidGrant {
						t.Fatalf("trial %d op %d accepted expired grant exp=%d at true=%d wall=%d state=%+v",
							trial, op, h.exp, trueSec, clk.now().Unix(), l.clock.state)
					}
				}
			}

			// No expired grant minted under a right clock is accepted unless est was stale while the wall clock was wrong.
			for _, h := range held {
				if trueSec <= h.exp || h.staleWrong {
					continue
				}
				if validTerminalWindow(h.g.Exp, clk.now()) {
					if l.Spend(h.g, clk.now()) != errInvalidGrant {
						t.Fatalf("trial %d op %d accepted expired grant exp=%d at true=%d wall=%d",
							trial, op, h.exp, trueSec, clk.now().Unix())
					}
				}
			}

			// Invariant 2: whenever helper reports ready, a fresh grant is accepted.
			writesBefore := clockWrites
			ahead, err := l.clockAhead(clk.now())
			if err != nil {
				t.Fatalf("trial %d op %d clockAhead error: %v", trial, op, err)
			}
			if clockWrites != writesBefore {
				t.Fatalf("trial %d op %d clockAhead wrote clock file", trial, op)
			}
			if !ahead {
				fresh := ledgerGrant(nextID, clk.now().Unix()+terminalGrantTTL)
				nextID++
				if err := l.Spend(fresh, clk.now()); err != nil {
					t.Fatalf("trial %d op %d refused fresh grant while ready (wall=%d state=%+v): %v",
						trial, op, clk.now().Unix(), l.clock.state, err)
				}
			}
		}
	}
}
