package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

type fakeClock struct {
	wall       time.Time
	mono       time.Duration
	bootSeq    int
	isBootTime bool
	bootErr    error
}

func newFakeClock(wall time.Time) *fakeClock {
	return &fakeClock{wall: wall, bootSeq: 1, isBootTime: true}
}

func (c *fakeClock) now() time.Time { return c.wall }

func (c *fakeClock) readMono() (time.Duration, error) {
	if c.bootErr != nil {
		return 0, c.bootErr
	}
	return c.mono, nil
}

func (c *fakeClock) monoClock() *monoClock {
	return &monoClock{read: c.readMono, isBootTime: c.isBootTime}
}

func (c *fakeClock) readBootID() (string, error) {
	if c.bootSeq <= 0 {
		return "", errTerminalData
	}
	return fmt.Sprintf("11111111-1111-4111-8111-%012d", c.bootSeq), nil
}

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

func (c *fakeClock) reboot() {
	c.bootSeq++
	c.mono = 0
}

func (c *fakeClock) sleep(d time.Duration, countsSleep bool) {
	c.wall = c.wall.Add(d)
	if countsSleep {
		c.mono += d
	}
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
		now:        clk.now,
		mono:       clk.monoClock(),
		readBootID: clk.readBootID,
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
		if err := l.Tick(); err != nil {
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

func readLedgerFloor(t *testing.T, dir string) int64 {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "terminal-sessions.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ls, err := parseLedger(data)
	if err != nil {
		t.Fatal(err)
	}
	return ls.rows[0].Exp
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
				if err := l.Tick(); err != nil {
					t.Fatal(err)
				}
				// Place wall time inside the expired grant's local window when back >= 1h.
				target := time.Unix(unused.Exp-60, 0)
				if tc.back == 68*time.Second {
					target = clk.now()
				}
				if restart {
					clk.reboot()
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
	clk2.reboot()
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
		// Restart with clock stepped back; exp inside local window and <= storedEst+160 must be refused.
		clk.reboot()
		clk.stepWall(-60 * time.Second)
		l = newClockLedger(t, dir, clk)
		if got := readLedgerFloor(t, dir); got != storedEst+terminalStartMargin {
			t.Fatalf("start floor=%d want %d", got, storedEst+terminalStartMargin)
		}
		g := ledgerGrant(1, clk.now().Unix()+terminalGrantWindow)
		if !validTerminalWindow(g.Exp, clk.now()) {
			t.Fatal("expected grant inside local window")
		}
		if g.Exp > storedEst+terminalStartMargin {
			t.Fatal("expected grant below start floor")
		}
		if l.Spend(g, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant below start floor after restart")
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
		// Power cut: do not call Tick/clean stop; restart with clock back 30 s so grant is in local window.
		clk.reboot()
		clk.stepWall(-30 * time.Second)
		l = newClockLedger(t, dir, clk)
		if !validTerminalWindow(withheld.Exp, clk.now()) {
			t.Fatal("expected grant inside local window")
		}
		if l.Spend(withheld, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant after 30s-stale power cut")
		}
	})

	t.Run("power cut 29s stale with portal 10s ahead", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 5*time.Minute)
		// 29 s pass with no tick, portal is 10 s ahead when minting grant 1 s before power cut.
		clk.advance(29 * time.Second)
		withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL+10)
		clk.advance(time.Second)
		// Power cut and reboot with clock set back into the grant's local window.
		clk.reboot()
		clk.setWall(time.Unix(withheld.Exp-140, 0))
		l = newClockLedger(t, dir, clk)
		if !validTerminalWindow(withheld.Exp, clk.now()) {
			t.Fatal("expected grant inside local window")
		}
		if l.Spend(withheld, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant minted 1s before power cut with 29s stale file and +10s portal skew")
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
				if err := l.Tick(); err != nil {
					t.Fatal(err)
				}
			} else {
				// Powered off one day, then booted at startTrue.
				clk.reboot()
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
				clk.reboot()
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

func TestTerminalClockSameBootStop(t *testing.T) {
	for _, staleEst := range []bool{false, true} {
		for _, clean := range []bool{true, false} {
			name := "synced"
			if staleEst {
				name = "stale-open-span"
			}
			if clean {
				name += "/clean"
			} else {
				name += "/crash-29s-stale"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				base := time.Unix(1800000000, 0)
				clk := newFakeClock(base)
				l := newClockLedger(t, dir, clk)
				advanceTicks(t, l, clk, 2*time.Minute)

				if staleEst {
					// Reboot a day ahead so est is stale and an open span is active.
					clk.reboot()
					clk.setWall(base.Add(24 * time.Hour))
					l = newClockLedger(t, dir, clk)
					advanceTicks(t, l, clk, time.Minute)
				}

				if clean {
					if err := l.Tick(); err != nil {
						t.Fatal(err)
					}
				} else {
					clk.advance(29 * time.Second)
				}

				// Helper stopped for 5 minutes in the same boot; grant minted meanwhile.
				clk.advance(2 * time.Minute)
				withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL+15)
				clk.advance(3 * time.Minute)

				// Start helper with clock set back into the withheld grant's window (same boot id).
				clk.setWall(time.Unix(withheld.Exp-60, 0))
				l = newClockLedger(t, dir, clk)
				if !validTerminalWindow(withheld.Exp, clk.now()) {
					t.Fatal("expected withheld grant inside local window")
				}
				if l.Spend(withheld, clk.now()) != errInvalidGrant {
					t.Fatal("accepted withheld grant across same-boot helper stop")
				}
			})
		}
	}
}

func TestTerminalClockForwardGapAndSleep(t *testing.T) {
	t.Run("forward gap raises floor on disk with span", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 3*time.Minute)
		estBefore := readClockStateFile(t, dir).Est
		floorBefore := readLedgerFloor(t, dir)
		if floorBefore >= estBefore+terminalGrantWindow {
			t.Fatalf("floor already ahead of est+150: floor=%d est=%d", floorBefore, estBefore)
		}

		clk.stepWall(10 * time.Second)
		if err := l.Tick(); err != nil {
			t.Fatal(err)
		}
		if got := readLedgerFloor(t, dir); got != estBefore+terminalGrantWindow {
			t.Fatalf("forward gap did not raise ledger floor on disk: got %d want %d", got, estBefore+terminalGrantWindow)
		}
		st := readClockStateFile(t, dir)
		if st.Open == nil {
			t.Fatalf("forward gap did not persist open span: %+v", st)
		}
	})

	for _, countsSleep := range []bool{true, false} {
		name := "elapsed-counts-sleep"
		if !countsSleep {
			name = "elapsed-pauses-during-sleep"
		}
		t.Run("sleep 1h then rollback/"+name, func(t *testing.T) {
			dir := t.TempDir()
			clk := newFakeClock(time.Unix(1800000000, 0))
			l := newClockLedger(t, dir, clk)
			advanceTicks(t, l, clk, 3*time.Minute)

			withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)

			// Sleep 1 hour, resume, and observe resume tick.
			clk.sleep(time.Hour, countsSleep)
			if err := l.Tick(); err != nil {
				t.Fatal(err)
			}

			// Immediately set wall back into the withheld grant's window.
			clk.setWall(time.Unix(withheld.Exp-60, 0))
			if !validTerminalWindow(withheld.Exp, clk.now()) {
				t.Fatal("withheld grant outside window after rollback")
			}
			if l.Spend(withheld, clk.now()) != errInvalidGrant {
				t.Fatalf("accepted withheld grant after 1h sleep (%s)", name)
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
		if err := l.Tick(); err != nil {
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

	t.Run("year ahead 20s then corrected waits 45s from jump", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 3*time.Minute)

		jumpAt := clk.now()
		withheld := ledgerGrant(1, jumpAt.Unix()+terminalGrantTTL)

		// Jump +1 year for 20 s, then correct back to true time, NO restart.
		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		if err := l.Tick(); err != nil {
			t.Fatal(err)
		}
		clk.advance(20 * time.Second)
		clk.stepWall(-year)
		if err := l.Tick(); err != nil {
			t.Fatal(err)
		}

		// Remains clock until 45 s after the jump (25 s after correction), then ready at +46 s.
		for elapsed := 20; elapsed <= 45; elapsed++ {
			ahead, err := l.clockAhead(clk.now())
			if err != nil || !ahead {
				t.Fatalf("expected clock at +%ds after jump, ahead=%v err=%v", elapsed, ahead, err)
			}
			if elapsed < 45 {
				clk.advance(time.Second)
			}
		}
		clk.advance(time.Second) // +46 s after jump
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready at +46s after jump, ahead=%v err=%v", ahead, err)
		}
		fresh := ledgerGrant(2, clk.now().Unix()+terminalGrantTTL)
		if err := l.Spend(fresh, clk.now()); err != nil {
			t.Fatalf("fresh grant refused at +46s after jump: %v", err)
		}
		st := readClockStateFile(t, dir)
		if st.Open != nil || len(st.Closed) != 1 || st.Closed[0].From < jumpAt.Add(year).Unix() {
			t.Fatalf("expected one closed span a year ahead, got %+v", st)
		}
		clk.setWall(time.Unix(withheld.Exp-60, 0))
		if l.Spend(withheld, clk.now()) != errInvalidGrant {
			t.Fatal("accepted grant withheld before 20s future jump")
		}
	})

	t.Run("year ahead while open span active does not lock out", func(t *testing.T) {
		dir := t.TempDir()
		dayBefore := time.Unix(1800000000, 0)
		clk := newFakeClock(dayBefore)
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		// Boot 1 day later so an open span is already active.
		clk.reboot()
		clk.setWall(dayBefore.Add(24 * time.Hour))
		l = newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, time.Minute)
		withheld := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		advanceTicks(t, l, clk, 30*time.Second)

		// Wrongly jump +1 year for 1 minute, then fix back to true time.
		year := 365 * 24 * time.Hour
		clk.stepWall(year)
		if err := l.Tick(); err != nil {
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
		if err := l.Tick(); err != nil {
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
		if err := l.Tick(); err != nil {
			t.Fatal(err)
		}
		for step := 0; step < 70*6; step++ {
			clk.advance(10 * time.Second)
			if step%3 == 0 {
				if err := l.Tick(); err != nil {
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
					clk.reboot()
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
					if err := l.Tick(); err != nil {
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
						if err := l.Tick(); err != nil {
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
				if err := l.Tick(); err != nil {
					t.Fatal(err)
				}
				for _, h := range grants {
					if trueTime.Unix() <= h.exp {
						continue
					}
					clk.reboot()
					clk.setWall(time.Unix(h.exp-60, 0))
					restarted := newClockLedger(t, dir, clk)
					if restarted.Spend(h.g, clk.now()) != errInvalidGrant {
						t.Fatalf("accepted expired grant %d after restart", h.exp)
					}
				}
			})
		}
	})

	t.Run("est stale repeated small back-steps", func(t *testing.T) {
		cases := []struct {
			name  string
			backs []time.Duration
		}{
			{"5s before every tick for an hour", []time.Duration{5 * time.Second}},
			{"1-4s repeatedly for an hour", []time.Duration{1 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				base := time.Unix(1800000000, 0)
				clk := newFakeClock(base)
				l := newClockLedger(t, dir, clk)
				advanceTicks(t, l, clk, 2*time.Minute)

				// Boot one day later so est is stale and an open span is active.
				trueTime := base.Add(24 * time.Hour)
				clk.reboot()
				clk.setWall(trueTime)
				l = newClockLedger(t, dir, clk)

				type held struct {
					g   termwire.Grant
					exp int64
				}
				var grants []held
				nextID := 1
				// Mint initial grant at true time, plus periodic grants throughout the hour.
				grants = append(grants, held{
					g:   ledgerGrant(nextID, trueTime.Unix()+terminalGrantTTL),
					exp: trueTime.Unix() + terminalGrantTTL,
				})
				nextID++

				for tick := 0; tick < 120; tick++ {
					back := tc.backs[tick%len(tc.backs)]
					clk.advance(clockWriteInterval)
					trueTime = trueTime.Add(clockWriteInterval)
					clk.stepWall(-back)
					if err := l.Tick(); err != nil {
						t.Fatal(err)
					}
					if tick%4 == 0 {
						g := ledgerGrant(nextID, clk.now().Unix()+terminalGrantTTL)
						nextID++
						grants = append(grants, held{g: g, exp: g.Exp})
					}
					// Every already-expired grant that falls in the local window must be refused.
					for _, h := range grants {
						if trueTime.Unix() > h.exp && validTerminalWindow(h.exp, clk.now()) {
							if l.Spend(h.g, clk.now()) != errInvalidGrant {
								t.Fatalf("tick %d accepted expired grant exp=%d at wall=%d", tick, h.exp, clk.now().Unix())
							}
						}
					}
				}

				// Stop stepping back; once the helper reports ready, a fresh grant must open.
				ready := false
				for i := 0; i < 20; i++ {
					ahead, err := l.clockAhead(clk.now())
					if err != nil {
						t.Fatal(err)
					}
					if !ahead {
						ready = true
						break
					}
					clk.advance(clockWriteInterval)
					trueTime = trueTime.Add(clockWriteInterval)
					if err := l.Tick(); err != nil {
						t.Fatal(err)
					}
				}
				if !ready {
					t.Fatal("helper never became ready after small back-steps stopped")
				}
				fresh := ledgerGrant(nextID, clk.now().Unix()+terminalGrantTTL)
				nextID++
				if err := l.Spend(fresh, clk.now()); err != nil {
					t.Fatalf("fresh grant refused when ready: %v", err)
				}

				// Verify every expired grant from the hour is still refused when wall steps into its window.
				for _, h := range grants {
					if trueTime.Unix() <= h.exp {
						continue
					}
					clk.setWall(time.Unix(h.exp-60, 0))
					if l.Spend(h.g, clk.now()) != errInvalidGrant {
						t.Fatalf("accepted expired grant exp=%d after hour of small back-steps", h.exp)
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
		if err := l.Tick(); err != nil {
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

		clk.reboot()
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
			if err := l.Tick(); err != nil {
				t.Fatal(err)
			}
			clk.advance(10 * time.Second)
			if err := l.Tick(); err != nil {
				t.Fatal(err)
			}
			refusedPoints = append(refusedPoints, future.Unix(), future.Unix()+10, future.Unix()+10+terminalGrantWindow)
			// Return to base to close the span.
			clk.setWall(base.Add(time.Duration(i+1) * 10 * time.Second))
			if err := l.Tick(); err != nil {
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
		// Advance past the 45 s forward-gap wait from the 5th jump; base must be ready (merged 20h and 21h, not base).
		advanceTicks(t, l, clk, 36*time.Second)
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("future span merge blocked base time: ahead=%v err=%v", ahead, err)
		}
	})

	t.Run("torn repair while year ahead leaves floor at est+160", func(t *testing.T) {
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
		if got := readLedgerFloor(t, dir); got != estBefore+terminalStartMargin {
			t.Fatalf("torn repair wrote raw clock into floor: got %d want %d", got, estBefore+terminalStartMargin)
		}
		// Quarantine at futureNow+150 still holds via closed span.
		if l.Spend(ledgerGrant(1, futureNow.Unix()+terminalGrantWindow), futureNow) != errInvalidGrant {
			t.Fatal("torn repair did not quarantine future window")
		}
		// Correcting the clock back and advancing 56 s makes the helper ready (not locked out for a year).
		clk.stepWall(-year)
		advanceTicks(t, l, clk, 56*time.Second)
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
		if got := readLedgerFloor(t, dir); got != estBefore+terminalStartMargin {
			t.Fatalf("ledger create wrote raw clock into floor: got %d want %d", got, estBefore+terminalStartMargin)
		}
		if l.Spend(ledgerGrant(1, futureNow.Unix()+terminalGrantWindow), futureNow) != errInvalidGrant {
			t.Fatal("ledger create did not quarantine future window")
		}
	})
}

func TestTerminalClockWallReadBeforeLockAndBootSource(t *testing.T) {
	t.Run("wall read 6s before lock causes no span change", func(t *testing.T) {
		for _, stale := range []bool{false, true} {
			name := "synced"
			if stale {
				name = "open-span"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				base := time.Unix(1800000000, 0)
				clk := newFakeClock(base)
				l := newClockLedger(t, dir, clk)
				advanceTicks(t, l, clk, 2*time.Minute)
				if stale {
					clk.reboot()
					clk.setWall(base.Add(24 * time.Hour))
					l = newClockLedger(t, dir, clk)
					advanceTicks(t, l, clk, time.Minute)
				}
				before := readClockStateFile(t, dir)
				// Caller reads wall time before waiting 6 s for the lock.
				callerNow := clk.now()
				clk.advance(6 * time.Second)
				g := ledgerGrant(1, callerNow.Unix()+terminalGrantTTL)
				if err := l.Spend(g, callerNow); err != nil {
					t.Fatalf("Spend failed after 6s lock delay: %v", err)
				}
				if err := l.Tick(); err != nil {
					t.Fatal(err)
				}
				after := readClockStateFile(t, dir)
				if len(after.Closed) != len(before.Closed) {
					t.Fatalf("6s lock delay caused spurious closed span: before=%+v after=%+v", before, after)
				}
				if (before.Open == nil) != (after.Open == nil) {
					t.Fatalf("6s lock delay changed open span presence: before=%+v after=%+v", before, after)
				}
			})
		}
	})

	t.Run("boot-time source failing once mid-process does not jump est", func(t *testing.T) {
		dir := t.TempDir()
		base := time.Unix(1800000000, 0)
		clk := newFakeClock(base)
		clk.mono = 5000 * time.Second
		failOnce := false
		probe := func() (time.Duration, error) {
			if failOnce {
				return 0, errors.New("clock_gettime failed")
			}
			return clk.mono, nil
		}
		mc := newMonoClock(probe)
		if !mc.isBootTime {
			t.Fatal("expected boot-time source to be selected at start")
		}
		l := newClockLedgerUnrecovered(dir, clk)
		l.mono = &mc
		if err := l.recover(clk.now()); err != nil {
			t.Fatal(err)
		}
		advanceTicks(t, l, clk, 2*time.Minute)
		estBefore := readClockStateFile(t, dir).Est

		// Fail once mid-process: must return storage error and never switch bases or jump est.
		failOnce = true
		clk.advance(clockWriteInterval)
		if err := l.Tick(); err == nil {
			t.Fatal("Tick succeeded despite boot-time failure")
		}
		if _, err := l.clockAhead(clk.now()); err == nil {
			t.Fatal("clockAhead succeeded despite boot-time failure")
		}
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err == nil {
			t.Fatal("Spend succeeded despite boot-time failure")
		}

		// When the boot-time call recovers, est advances cleanly with no jump by uptime.
		failOnce = false
		if err := l.Tick(); err != nil {
			t.Fatalf("Tick failed after boot-time recovery: %v", err)
		}
		estAfter := readClockStateFile(t, dir).Est
		if estAfter != estBefore+30 {
			t.Fatalf("est jumped across transient boot-time failure: before=%d after=%d want=%d", estBefore, estAfter, estBefore+30)
		}
	})

	t.Run("fallback source never stores boot id or boot time", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		mc := newMonoClock(func() (time.Duration, error) {
			return 0, errors.New("unsupported")
		})
		if mc.isBootTime {
			t.Fatal("expected fallback monotonic source")
		}
		l := newClockLedgerUnrecovered(dir, clk)
		l.mono = &mc
		if err := l.recover(clk.now()); err != nil {
			t.Fatal(err)
		}
		st := readClockStateFile(t, dir)
		if st.BootID != "" || st.BootMS != nil {
			t.Fatalf("fallback source stored boot metadata: %+v", st)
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
		// Restart or ledger op recreates clock file and raises floor to max(floor, now+160).
		l = newClockLedger(t, dir, clk)
		if got := readLedgerFloor(t, dir); got != clk.now().Unix()+terminalStartMargin {
			t.Fatalf("missing clock file floor=%d want %d", got, clk.now().Unix()+terminalStartMargin)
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
			`{"v":1,"est":1000,"boot_id":"11111111-1111-4111-8111-000000000001"}`,
			`{"v":1,"est":1000,"boot_ms":100}`,
			`{"v":1,"est":1000,"boot_id":"not-a-uuid","boot_ms":100}`,
			`{"v":1,"est":1000,"boot_id":"11111111-1111-4111-8111-000000000001","boot_ms":-1}`,
			`{"v":1,"est":1000,"boot_id":"11111111-1111-4111-8111-000000000001","boot_ms":null}`,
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
			if err := l.Tick(); err == nil {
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
		if err := l.Tick(); err == nil {
			t.Fatal("expected write failure from Tick")
		}
		// Status must reflect storage failure without performing writes itself.
		if _, err := l.clockAhead(clk.now()); err == nil {
			t.Fatal("expected clockAhead to report storage after write failure")
		}
		// Recovery once writes succeed again.
		failWrite = false
		if err := l.Tick(); err != nil {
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
		if err := l.Tick(); err != nil {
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
		if err := l.Tick(); err != nil {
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

		for sec := 0; sec <= 55; sec++ {
			clk.wall = start.Add(time.Duration(sec) * time.Second)
			clk.mono = time.Duration(sec) * time.Second
			ahead, err := l.clockAhead(clk.now())
			if err != nil || !ahead {
				t.Fatalf("expected clock not-ready at +%ds, ahead=%v err=%v", sec, ahead, err)
			}
		}
		// First ready instant: +56s (now+105 = start+161 > floor start+160).
		clk.wall = start.Add(56 * time.Second)
		clk.mono = 56 * time.Second
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready at +56s, ahead=%v err=%v", ahead, err)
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
		clk.reboot()
		l = newClockLedger(t, dir, clk)
		ahead, err := l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("expected clock not-ready right after quick restart, ahead=%v err=%v", ahead, err)
		}
		clk.advance(55 * time.Second)
		ahead, err = l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("expected clock not-ready at +55s after restart, ahead=%v err=%v", ahead, err)
		}
		clk.advance(time.Second)
		ahead, err = l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready at +56s after restart (from %d), ahead=%v err=%v", restartAt.Unix(), ahead, err)
		}
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("grant refused at first ready instant after restart: %v", err)
		}
	})

	t.Run("wall clock behind est over 25s reports clock", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 3*time.Minute)

		trueTime := clk.now()
		// 25 s behind est is still ready.
		clk.setWall(trueTime.Add(-25 * time.Second))
		ahead, err := l.clockAhead(clk.now())
		if err != nil || ahead {
			t.Fatalf("expected ready at 25s behind est, ahead=%v err=%v", ahead, err)
		}
		// 26 s behind est must report clock.
		clk.setWall(trueTime.Add(-26 * time.Second))
		ahead, err = l.clockAhead(clk.now())
		if err != nil || !ahead {
			t.Fatalf("expected clock at 26s behind est, ahead=%v err=%v", ahead, err)
		}
		// Within 15 s of true time, ready reports true and accepts a grant minted at true time.
		for _, off := range []time.Duration{-15 * time.Second, 0, 15 * time.Second} {
			dir2 := t.TempDir()
			clk2 := newFakeClock(time.Unix(1800000000, 0))
			l2 := newClockLedger(t, dir2, clk2)
			advanceTicks(t, l2, clk2, 3*time.Minute)
			t2 := clk2.now()
			clk2.setWall(t2.Add(off))
			if off > 5*time.Second {
				// Wait past the 45 s forward-gap wait after stepping forward > 5 s.
				advanceTicks(t, l2, clk2, time.Minute)
				t2 = t2.Add(time.Minute)
			}
			ahead2, err2 := l2.clockAhead(clk2.now())
			if err2 != nil || ahead2 {
				t.Fatalf("expected ready at offset %v, ahead=%v err=%v", off, ahead2, err2)
			}
			if err := l2.Spend(ledgerGrant(1, t2.Unix()+terminalGrantTTL), clk2.now()); err != nil {
				t.Fatalf("grant minted at true time refused at offset %v: %v", off, err)
			}
		}
	})
}

func TestTerminalClockLastingRepair(t *testing.T) {
	t.Run("remove both files with clock right refuses used and expired grants", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		expired := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		advanceTicks(t, l, clk, 121*time.Second)
		used := ledgerGrant(2, clk.now().Unix()+terminalGrantTTL)
		if err := l.Spend(used, clk.now()); err != nil {
			t.Fatal(err)
		}

		// Operator stops helper and removes both files while the clock is right.
		if err := os.Remove(l.clockPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(l.path); err != nil {
			t.Fatal(err)
		}
		l = newClockLedger(t, dir, clk)

		if l.Spend(used, clk.now()) != errInvalidGrant {
			t.Fatal("accepted used unexpired grant after repair with right clock")
		}
		if l.Spend(expired, clk.now()) != errInvalidGrant {
			t.Fatal("accepted expired unused grant after repair with right clock")
		}

		// Ready after ~55 s (+56 s), and a fresh grant opens.
		clk.advance(55 * time.Second)
		if ahead, err := l.clockAhead(clk.now()); err != nil || !ahead {
			t.Fatalf("expected clock at +55s after repair, ahead=%v err=%v", ahead, err)
		}
		clk.advance(time.Second)
		if ahead, err := l.clockAhead(clk.now()); err != nil || ahead {
			t.Fatalf("expected ready at +56s after repair, ahead=%v err=%v", ahead, err)
		}
		if err := l.Spend(ledgerGrant(3, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("fresh grant refused once ready after repair: %v", err)
		}
	})

	t.Run("remove both files with clock 10m behind allows replay once clock catches up", func(t *testing.T) {
		dir := t.TempDir()
		clk := newFakeClock(time.Unix(1800000000, 0))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, 2*time.Minute)

		used := ledgerGrant(1, clk.now().Unix()+terminalGrantTTL)
		if err := l.Spend(used, clk.now()); err != nil {
			t.Fatal(err)
		}

		// Unsafe repair while the clock is 10 minutes behind.
		clk.stepWall(-10 * time.Minute)
		if err := os.Remove(l.clockPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(l.path); err != nil {
			t.Fatal(err)
		}
		l = newClockLedger(t, dir, clk)

		// Once the clock walks forward into the old grant's window, the removed record cannot block it.
		advanceTicks(t, l, clk, 10*time.Minute+60*time.Second)
		if !validTerminalWindow(used.Exp, clk.now()) {
			t.Fatal("expected used grant inside local window")
		}
		if err := l.Spend(used, clk.now()); err != nil {
			t.Fatalf("expected replay after unsafe repair with wrong clock, got %v", err)
		}
	})

	t.Run("record created 30 days ahead stays clock across restart and reinstall until repair", func(t *testing.T) {
		dir := t.TempDir()
		trueTime := time.Unix(1800000000, 0)
		clk := newFakeClock(trueTime.Add(30 * 24 * time.Hour))
		l := newClockLedger(t, dir, clk)
		advanceTicks(t, l, clk, time.Minute)
		trueTime = trueTime.Add(time.Minute)

		// Correct the clock back 30 days to true time.
		clk.setWall(trueTime)
		if ahead, err := l.clockAhead(clk.now()); err != nil || !ahead {
			t.Fatalf("expected clock after correcting 30-day-ahead record, ahead=%v err=%v", ahead, err)
		}

		// Helper restart preserves the files and remains clock.
		clk.advance(time.Minute)
		trueTime = trueTime.Add(time.Minute)
		l = newClockLedger(t, dir, clk)
		if ahead, err := l.clockAhead(clk.now()); err != nil || !ahead {
			t.Fatalf("expected clock across restart, ahead=%v err=%v", ahead, err)
		}

		// Reinstall without purge preserves both files and remains clock across a reboot.
		clk.reboot()
		clk.setWall(trueTime.Add(time.Minute))
		l = newClockLedger(t, dir, clk)
		if ahead, err := l.clockAhead(clk.now()); err != nil || !ahead {
			t.Fatalf("expected clock across reinstall without purge, ahead=%v err=%v", ahead, err)
		}

		// Root repair: remove both files with the clock right and restart.
		if err := os.Remove(l.clockPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(l.path); err != nil {
			t.Fatal(err)
		}
		l = newClockLedger(t, dir, clk)
		clk.advance(56 * time.Second)
		if ahead, err := l.clockAhead(clk.now()); err != nil || ahead {
			t.Fatalf("expected ready after repair, ahead=%v err=%v", ahead, err)
		}
		if err := l.Spend(ledgerGrant(1, clk.now().Unix()+terminalGrantTTL), clk.now()); err != nil {
			t.Fatalf("fresh grant refused after repair: %v", err)
		}
	})
}

// Model true time separately from wall offset and monotonic time across random steps, sleeps and restarts.
func TestTerminalClockProperty(t *testing.T) {
	type withheldGrant struct {
		g        termwire.Grant
		exp      int64
		mintTrue int64
		skew     int64
		exempt   bool
	}

	for _, countsSleep := range []bool{true, false} {
		modeName := "counts-sleep"
		if !countsSleep {
			modeName = "no-sleep"
		}
		t.Run(modeName, func(t *testing.T) {
			for trial := 0; trial < 30; trial++ {
				rng := mathrand.New(mathrand.NewSource(int64(20261213 + trial)))
				dir := t.TempDir()
				trueSec := int64(1800000000)
				offset := int64(0)
				clk := newFakeClock(time.Unix(trueSec, 0))
				clockWrites := 0
				lastWriteTrue := trueSec
				lastObservedOffset := int64(0)
				openLedger := func() *terminalLedger {
					l := newClockLedgerUnrecovered(dir, clk)
					l.replaceClock = func(path string, data []byte) error {
						clockWrites++
						lastWriteTrue = trueSec
						return os.WriteFile(path, data, 0600)
					}
					if err := l.recover(clk.now()); err != nil {
						t.Fatalf("trial %d recover: %v", trial, err)
					}
					lastObservedOffset = offset
					return l
				}
				l := openLedger()
				nextID := 1
				var held []withheldGrant
				sinceTick := time.Duration(0)
				wrongStepFree := time.Duration(0)

				// Exempt a grant only when est was stale and wall was at or below est+5 while it was live.
				markExempt := func() {
					effEst := l.clock.state.Est
					if d := clk.mono - l.clock.lastMono; d > 0 {
						effEst += int64((l.clock.monoCarry + d) / time.Second)
					}
					wallSec := clk.now().Unix()
					for i := range held {
						if trueSec <= held[i].exp && effEst < trueSec && wallSec <= effEst+5 {
							held[i].exempt = true
						}
					}
				}

				markDirtyRebootGap := func() {
					for i := range held {
						// Start margin 160 covers up to 30 s file staleness + 10 s skew on a dirty reboot;
						// portal skew +11..+15 s with 26..29 s staleness can exceed 160 by up to 5 s.
						if trueSec <= held[i].exp && (held[i].mintTrue-lastWriteTrue)+held[i].skew > terminalStartMargin-terminalGrantTTL {
							held[i].exempt = true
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
						markExempt()
						if sinceTick >= clockWriteInterval {
							sinceTick = 0
							if err := l.Tick(); err != nil {
								t.Fatalf("trial %d tick: %v", trial, err)
							}
							lastObservedOffset = offset
						}
						rem -= step
					}
				}

				for op := 0; op < 60; op++ {
					advanceTrue(int64(1 + rng.Intn(60)))

					action := rng.Intn(10)
					switch {
					case action < 2:
						// Random clock step including 1-5 s steps, larger jumps, or restore to true time.
						choices := []int64{0, 0, -1, -2, -3, -4, -5, 1, 2, 3, 4, 5, -8, -68, -3600, 60, 600, 3600, 365 * 24 * 3600}
						newOffset := choices[rng.Intn(len(choices))]
						delta := newOffset - offset
						if delta < -5 || delta > 5 || newOffset == 0 {
							wrongStepFree = 0
						}
						offset = newOffset
						syncWall()
						markExempt()
					case action < 4:
						// Mint a grant while wall clock is right with portal skew in [-15, +15].
						if offset != 0 || lastObservedOffset != 0 {
							offset = 0
							wrongStepFree = 0
							syncWall()
							if err := l.Tick(); err != nil {
								t.Fatalf("trial %d restore tick: %v", trial, err)
							}
							lastObservedOffset = 0
						}
						skew := int64(rng.Intn(31) - 15)
						g := ledgerGrant(nextID, trueSec+terminalGrantTTL+skew)
						nextID++
						held = append(held, withheldGrant{g: g, exp: g.Exp, mintTrue: trueSec, skew: skew})
						markExempt()
					case action == 4:
						// Sleep or VM pause; countsSleep controls whether elapsed time advances.
						if countsSleep && offset != 0 {
							offset = 0
							wrongStepFree = 0
							syncWall()
							if err := l.Tick(); err != nil {
								t.Fatalf("trial %d pre-sleep tick: %v", trial, err)
							}
							lastObservedOffset = 0
						}
						sleepChoices := []int64{30, 180, 3600, 86400}
						d := sleepChoices[rng.Intn(len(sleepChoices))]
						trueSec += d
						if countsSleep {
							clk.mono += time.Duration(d) * time.Second
						}
						syncWall()
						markExempt()
						if err := l.Tick(); err != nil {
							t.Fatalf("trial %d resume tick: %v", trial, err)
						}
						lastObservedOffset = offset
						sinceTick = 0
						markExempt()
					case action == 5:
						// Helper restart: same-boot stop or reboot, clean or power-cut (disk up to 30 s stale).
						sameBoot := rng.Intn(2) == 0
						clean := rng.Intn(2) == 0
						if clean {
							if err := l.Tick(); err != nil {
								t.Fatalf("trial %d clean stop: %v", trial, err)
							}
							lastObservedOffset = offset
						}
						offChoices := []int64{0, 2, 30, 180, 3600, 86400}
						off := offChoices[rng.Intn(len(offChoices))]
						if sameBoot {
							// Optionally mint a grant while the helper is stopped in the same boot.
							if off >= 10 && offset == 0 && lastObservedOffset == 0 && rng.Intn(2) == 0 {
								mid := trueSec + off/2
								skew := int64(rng.Intn(31) - 15)
								g := ledgerGrant(nextID, mid+terminalGrantTTL+skew)
								nextID++
								saved := readClockStateFile(t, dir)
								estAtMid := saved.Est + (mid - lastWriteTrue)
								exempt := saved.Open == nil && estAtMid < mid && mid <= estAtMid+5
								held = append(held, withheldGrant{g: g, exp: g.Exp, mintTrue: mid, skew: skew, exempt: exempt})
							}
							trueSec += off
							clk.mono += time.Duration(off) * time.Second
						} else {
							if !clean {
								markDirtyRebootGap()
							}
							trueSec += off
							clk.reboot()
						}
						sinceTick = 0
						wrongStepFree = 0
						if rng.Intn(2) == 0 {
							offset = 0
						}
						syncWall()
						l = openLedger()
						markExempt()
					case action == 6:
						// Targeted attack: step wall into an expired grant's window, sometimes restarting first.
						var expiredIdx []int
						for i, h := range held {
							if trueSec > h.exp && !h.exempt {
								expiredIdx = append(expiredIdx, i)
							}
						}
						if len(expiredIdx) > 0 {
							h := held[expiredIdx[rng.Intn(len(expiredIdx))]]
							targetWall := h.exp - int64(1+rng.Intn(120))
							offset = targetWall - trueSec
							wrongStepFree = 0
							syncWall()
							markExempt()
							if rng.Intn(2) == 0 {
								sameBoot := rng.Intn(2) == 0
								clean := rng.Intn(2) == 0
								if clean {
									if err := l.Tick(); err != nil {
										t.Fatalf("trial %d attack clean stop: %v", trial, err)
									}
								}
								if sameBoot {
									trueSec += 5
									clk.mono += 5 * time.Second
								} else {
									if !clean {
										markDirtyRebootGap()
									}
									trueSec += 5
									clk.reboot()
								}
								sinceTick = 0
								offset = targetWall - trueSec
								syncWall()
								l = openLedger()
								markExempt()
							}
							if l.Spend(h.g, clk.now()) != errInvalidGrant {
								t.Fatalf("trial %d op %d accepted expired grant exp=%d at true=%d wall=%d state=%+v",
									trial, op, h.exp, trueSec, clk.now().Unix(), l.clock.state)
							}
							lastObservedOffset = offset
						}
					}

					// Invariant 1: no expired unexempt grant is accepted.
					for _, h := range held {
						if trueSec <= h.exp || h.exempt {
							continue
						}
						if validTerminalWindow(h.g.Exp, clk.now()) {
							if l.Spend(h.g, clk.now()) != errInvalidGrant {
								t.Fatalf("trial %d op %d accepted expired grant exp=%d at true=%d wall=%d",
									trial, op, h.exp, trueSec, clk.now().Unix())
							}
							lastObservedOffset = offset
						}
					}

					// Invariant 2: whenever helper reports ready and wall is within 15 s of true time,
					// a grant minted at true time is accepted; clockAhead never writes.
					writesBefore := clockWrites
					ahead, err := l.clockAhead(clk.now())
					if err != nil {
						t.Fatalf("trial %d op %d clockAhead error: %v", trial, op, err)
					}
					if clockWrites != writesBefore {
						t.Fatalf("trial %d op %d clockAhead wrote clock file", trial, op)
					}
					if !ahead {
						exp := clk.now().Unix() + terminalGrantTTL
						if offset >= -15 && offset <= 15 {
							exp = trueSec + terminalGrantTTL
						}
						fresh := ledgerGrant(nextID, exp)
						nextID++
						if err := l.Spend(fresh, clk.now()); err != nil {
							t.Fatalf("trial %d op %d refused fresh grant while ready (true=%d wall=%d offset=%d state=%+v): %v",
								trial, op, trueSec, clk.now().Unix(), offset, l.clock.state, err)
						}
						lastObservedOffset = offset
					}
				}
			}
		})
	}
}
