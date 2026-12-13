package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTerminalBindStorageAndLock(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root-owned operation lock")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "operations.lock")
	txn := filepath.Join(dir, "transaction.json")
	lock, reason := lockTerminalBind(lockPath, txn)
	if reason != "" {
		t.Fatal("first lock")
	}
	if _, reason := lockTerminalBind(lockPath, txn); reason != "busy" {
		t.Fatal("concurrent bind not refused")
	}
	lock.Close()
	if err := os.WriteFile(txn, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, reason := lockTerminalBind(lockPath, txn); reason != "busy" {
		t.Fatal("active update not refused")
	}
	p := filepath.Join(dir, "binding")
	if _, found, err := readTerminalBinding(p); found || err != nil {
		t.Fatal("missing binding")
	}
	b := terminalBinding{AgentUID: bindUID, AgentID: 17, LastAttempt: 1000, PendingUntil: 4600}
	if err := writeRootJSONAtomic(p, b); err != nil {
		t.Fatal(err)
	}
	got, found, err := readTerminalBinding(p)
	if err != nil || !found || got != b || !got.pending(time.Unix(1000, 0)) {
		t.Fatal("binding round trip")
	}
	if err := os.Chmod(p, 0640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readTerminalBinding(p); err == nil {
		t.Fatal("unsafe binding")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{}`, `{"agent_uid":"bad","agent_id":1}`, `{"agent_uid":"` + bindUID + `","agent_id":0}`, `{"agent_uid":"` + bindUID + `","agent_id":1,"agent_id":2}`, `{"agent_uid":"` + bindUID + `","agent_id":1,"Pending_Until":9000}`} {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readTerminalBinding(p); err == nil {
			t.Fatal("invalid binding granted trust")
		}
	}
}
