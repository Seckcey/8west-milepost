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
	if l.Spend(ledgerGrant(1, 1150), now) == nil {
		t.Fatal("new ledger did not quarantine existing grants")
	}
	g := ledgerGrant(1, 1151)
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
	g = ledgerGrant(2, 1152)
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
