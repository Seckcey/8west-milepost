package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func fixtureLedger(t *testing.T, path string, now time.Time) *terminalLedger {
	t.Helper()
	l := &terminalLedger{path: path, open: func(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0) },
		replace: func(path string, data []byte) error { return os.WriteFile(path, data, 0600) }}
	if err := l.recover(now); err != nil {
		t.Fatal(err)
	}
	return l
}

func ledgerGrant(i int, exp int64) termwire.Grant {
	nonce := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%016d", i)))
	return termwire.Grant{AgentID: 17, UserID: 7, TenantID: 3, Exp: exp, Nonce: nonce}
}

func TestTerminalLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions")
	now := time.Unix(1000, 0)
	l := fixtureLedger(t, path, now)
	if l.Spend(ledgerGrant(1, 1160), now) == nil {
		t.Fatal("new ledger did not quarantine existing grants")
	}
	g := ledgerGrant(1, 1161)
	if l.Spend(g, now) == nil || l.Spend(g, now.Add(time.Hour)) == nil {
		t.Fatal("outside grant window")
	}
	now = now.Add(31 * time.Second)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.Spend(g, now) == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("nonce did not have exactly one winner")
	}
	l = fixtureLedger(t, path, now.Add(2*time.Second))
	if l.Spend(g, now.Add(-time.Second)) == nil {
		t.Fatal("restart and clock rollback forgot nonce")
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(g.Nonce)) || !bytes.Contains(data, []byte(`"reason":"error","secs":2`)) || !bytes.Contains(data, []byte(`"admin":7,"tenant":3,"agent":17`)) {
		t.Fatal("recovery audit")
	}
	if l.Spend(ledgerGrant(2, 1160), now) == nil {
		t.Fatal("restart did not quarantine grants expiring within start margin")
	}
	now = now.Add(56 * time.Second)
	g = ledgerGrant(2, now.Unix()+terminalGrantTTL)
	if err := l.Spend(g, now); err != nil {
		t.Fatal(err)
	}
	if !l.reserved(g, now) {
		t.Fatal("reservation not visible")
	}
	ref := termwire.SessionRef(g.Nonce)
	if l.Close(ref, "unknown", 0, nil) == nil {
		t.Fatal("free form close reason")
	}
	if err := l.Close(ref, "idle", 900, nil); err != nil {
		t.Fatal(err)
	}
	if l.reserved(g, now) {
		t.Fatal("closed reservation is still usable")
	}
	if l.Spend(g, now) == nil {
		t.Fatal("reused closed nonce")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if l.reserved(g, now) {
		t.Fatal("lost ledger retained authority")
	}
	if l.Spend(g, now) == nil {
		t.Fatal("lost ledger allowed replay")
	}
	for _, bad := range []string{"", "{}\n", "bad\n", `{"v":1,"t":"floor","exp":123}`, "{\"v\":1,\"t\":\"floor\",\"exp\":123}\n{}\n"} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if l.recover(now) == nil || l.Spend(g, now) == nil {
			t.Fatal("damaged ledger accepted")
		}
	}
}

func TestTerminalLedgerCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions")
	now := time.Unix(1000, 0)
	l := fixtureLedger(t, path, now)
	now = now.Add(50 * time.Second)
	var b bytes.Buffer
	b.WriteString("{\"v\":1,\"t\":\"floor\",\"exp\":1150}\n")
	for i := 0; i < 999; i++ {
		row := terminalOpenRecord(ledgerGrant(i, 1170), now)
		appendLedgerLine(&b, row)
		fmt.Fprintf(&b, "{\"v\":1,\"t\":\"close\",\"at\":1050,\"ref\":\"%s\",\"reason\":\"user_close\",\"secs\":0}\n", row.Ref)
	}
	if err := os.WriteFile(path, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.Spend(ledgerGrant(1000, 1180), now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Count(string(data), "\n") != 1001 || !bytes.HasPrefix(data, []byte(`{"v":1,"t":"floor","exp":1170}`)) {
		t.Fatal("compaction lost the floor")
	}
	if l.Spend(ledgerGrant(0, 1170), now) == nil || l.Spend(ledgerGrant(1000, 1180), now) == nil {
		t.Fatal("compaction allowed replay")
	}
}

func TestTerminalLedgerInterruptedAppend(t *testing.T) {
	now := time.Unix(1000, 0)
	dir := t.TempDir()
	clk := newFakeClock(now.Add(-6 * time.Minute))
	l := newClockLedger(t, dir, clk)
	path := l.path
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clk.advance(6 * time.Minute)
	for _, failure := range []error{nil, os.ErrPermission} {
		l.write = func(f *os.File, p []byte) (int, error) {
			n, err := f.Write(p[:len(p)/2])
			if err != nil {
				return n, err
			}
			return n, failure
		}
		if l.Spend(ledgerGrant(1, 1100), now) == nil {
			t.Fatal("short append accepted")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("failed append was not rolled back")
		}
	}
	l.write = nil
	for _, at := range []int64{1000, 900} {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteString(`{"v":1,"t":"op`); err != nil {
			t.Fatal(err)
		}
		f.Close()
		clk.setWall(time.Unix(at, 0))
		if err = l.recover(clk.now()); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		state, err := parseLedger(data)
		if err != nil || len(state.rows) != 1 || state.rows[0].Exp != 1160 {
			t.Fatal("repair lost quarantine")
		}
	}
	clk.setWall(now)
	if l.Spend(ledgerGrant(1, 1160), now) == nil {
		t.Fatal("repair allowed replay")
	}
	if err = os.WriteFile(path, append(before, []byte("{}\npartial")...), 0600); err != nil {
		t.Fatal(err)
	}
	if l.recover(now) == nil {
		t.Fatal("repaired earlier corruption")
	}
}

func TestTerminalLedgerClock(t *testing.T) {
	now := time.Unix(1000, 0)
	future := now.Add(time.Hour)
	l := fixtureLedger(t, filepath.Join(t.TempDir(), "ledger"), future)
	for _, tc := range []struct {
		at    time.Time
		ahead bool
	}{
		{now, true},
		{future, true},
		{future.Add(time.Second), true},
		{future.Add(55 * time.Second), true},
		{future.Add(56 * time.Second), false},
		{now, true},
	} {
		ahead, err := l.clockAhead(tc.at)
		if err != nil || ahead != tc.ahead {
			t.Fatal("wrong clock state", tc.at, ahead, err)
		}
	}
}

func TestTerminalLedgerKeepsOutstandingOpen(t *testing.T) {
	now := time.Unix(1050, 0)
	path := filepath.Join(t.TempDir(), "ledger")
	l := fixtureLedger(t, path, now.Add(-time.Minute))
	live := ledgerGrant(2000, 1190)
	var b bytes.Buffer
	appendLedgerLine(&b, ledgerRecord{V: 1, Type: "floor", Exp: 1140})
	appendLedgerLine(&b, terminalOpenRecord(live, now))
	zero := int64(0)
	for i := 0; i < 998; i++ {
		r := terminalOpenRecord(ledgerGrant(i, 1170), now)
		appendLedgerLine(&b, r)
		appendLedgerLine(&b, ledgerRecord{V: 1, Type: "close", At: now.Unix(), Ref: r.Ref, Reason: "idle", Secs: &zero})
	}
	if err := os.WriteFile(path, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{998, 999} {
		if err := l.Spend(ledgerGrant(i, 1180), now); err != nil {
			t.Fatal(err)
		}
	}
	if !l.reserved(live, now) {
		t.Fatal("lost outstanding reservation")
	}
	if err := l.Close(termwire.SessionRef(live.Nonce), "idle", 0, nil); err != nil {
		t.Fatal(err)
	}
	if l.Spend(live, now) == nil {
		t.Fatal("replayed outstanding grant")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseLedger(data)
	if err != nil || len(s.rows) != 1003 || s.rows[0].Exp != 1170 || len(s.live) != 2 {
		t.Fatal("bad compacted ledger", err)
	}
}
