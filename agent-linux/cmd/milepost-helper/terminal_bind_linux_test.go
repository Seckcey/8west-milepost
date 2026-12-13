package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	b := terminalBinding{AgentUID: bindUID, AgentID: 17}
	if err := writeRootJSONAtomic(p, b); err != nil {
		t.Fatal(err)
	}
	got, found, err := readTerminalBinding(p)
	if err != nil || !found || got != b || !got.bound() {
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

func TestTerminalBindStorageRecovery(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root storage")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	paths := bindPaths(dir)
	req := bindRequestFixture()
	req.Recover = true
	noConfig := func(*terminalBinder) bool { t.Fatal("recovery read config"); return false }
	if r := paths.bind(req, noConfig); r.Reason != "none_pending" {
		t.Fatal("invented pending")
	}
	p := terminalPending{1, bindUID, strings.Repeat("d", 64), 1000, true}
	if err := writeRootJSONAtomic(paths.pending, p); err != nil {
		t.Fatal(err)
	}
	if validateRootRegular(paths.pending, 0600) != nil {
		t.Fatal("pending metadata")
	}
	if err := os.WriteFile(paths.transaction, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if r := paths.bind(req, noConfig); r.Reason != "busy" || r.Token != "" {
		t.Fatal("recovery during transaction")
	}
	if err := os.Remove(paths.transaction); err != nil {
		t.Fatal(err)
	}
	if got := paths.bind(req, noConfig); !got.OK || got.Token != p.Token || got.Bound == nil || *got.Bound {
		t.Fatal("offline recovery")
	}
	if got, err := readTerminalPending(paths.pending); err != nil || got != p {
		t.Fatal("recovery modified pending")
	}
	if !commitTerminalBind(paths.pending, p.Token).OK || terminalBindUnresolved(paths.pending) {
		t.Fatal("commit failed")
	}
	if _, err := os.Lstat(paths.pending); !os.IsNotExist(err) {
		t.Fatal("pending survived commit")
	}
	for _, raw := range []string{`{}`, `{"v":1,"agent_uid":"` + bindUID + `","token":"` + p.Token + `","created_at":1}`, `{"v":1,"agent_uid":"` + bindUID + `","token":"` + p.Token + `","created_at":1,"unresolved":true,"unresolved":false}`} {
		if err := os.WriteFile(paths.pending, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if !terminalBindUnresolved(paths.pending) || paths.bind(req, noConfig).Reason != "unavailable" || commitTerminalBind(paths.pending, p.Token).OK {
			t.Fatal("unsafe pending accepted")
		}
	}
	if err := writeRootJSONAtomic(paths.pending, p); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.pending, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readTerminalPending(paths.pending); err == nil || !terminalBindUnresolved(paths.pending) {
		t.Fatal("unsafe pending mode")
	}
}

func TestTerminalBindStorageInterlock(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root storage")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	paths := bindPaths(dir)
	check := func(blocked bool) {
		t.Helper()
		unresolved := terminalBindUnresolved(paths.pending)
		p := policy{AllowAgentUpdate: true}
		status := featuresWithUpdate(p, unresolved, func() bool { return true })
		stage := stageAgentUpdateChecked(context.Background(), p, 0, nil, unresolved)
		if unresolved != blocked || status.AgentUpdate == blocked || (stage.Output == "terminal rotation is unresolved") != blocked || (!blocked && stage.Output != "internal update request is invalid") {
			t.Error("update gate")
		}
	}
	check(false)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if lock, reason := lockTerminalBind(paths.lock, paths.transaction); reason != "busy" {
			if lock != nil {
				lock.Close()
			}
			t.Error("lock released during rotation")
		}
		check(true)
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, `{"ok":true,"token":"","rotation":"applied","agent_id":17,"heartbeat_secs":60}`)
	}))
	defer server.Close()
	configure := func(b *terminalBinder) bool {
		b.portal = server.URL
		b.transport = server.Client().Transport
		b.key = strings.Repeat("a", 64)
		return true
	}
	req := bindRequestFixture()
	if r := paths.bind(req, configure); r.Reason != "unavailable" {
		t.Fatal("unexpected 503 result")
	}
	check(true)
	p, err := readTerminalPending(paths.pending)
	if err != nil || p.CreatedAt > time.Now().Unix() {
		t.Fatal("bad pending")
	}
	restarted := bindPaths(dir)
	if r := restarted.bind(req, configure); !r.OK || r.Token != p.Token {
		t.Fatal("retry did not reuse durable token")
	}
	check(false)
	if validateRootRegular(paths.binding, 0600) != nil || validateRootRegular(paths.pending, 0600) != nil {
		t.Fatal("unsafe state")
	}
}

func TestTerminalBindStoragePacing(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root storage")
	}
	for _, mode := range []string{"refused", "old", "applied"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			initMust(t, os.Chmod(dir, 0700))
			paths := bindPaths(dir)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				calls.Add(1)
				switch mode {
				case "refused":
					w.WriteHeader(429)
				case "old":
					io.WriteString(w, `{"ok":true,"token":"`+strings.Repeat("d", 64)+`"}`)
				case "applied":
					io.WriteString(w, `{"ok":true,"token":"","agent_id":17,"rotation":"applied","heartbeat_secs":60}`)
				}
			}))
			defer server.Close()
			configure := func(b *terminalBinder) bool {
				b.portal = server.URL
				b.key = strings.Repeat("c", 64)
				b.transport = server.Client().Transport
				return true
			}
			req := bindRequestFixture()
			r := paths.bind(req, configure)
			if mode == "refused" {
				if r.Reason != "refused" {
					t.Fatal("expected refusal")
				}
			} else {
				if !r.OK || !commitTerminalBind(paths.pending, r.Token).OK {
					t.Fatal("token not delivered")
				}
				req.Bearer = r.Token
			}
			if mode != "applied" {
				if _, err := os.Lstat(paths.binding); !os.IsNotExist(err) {
					t.Fatal("unproven identity stored")
				}
			}
			restarted := bindPaths(dir)
			if r := restarted.bind(req, configure); r.Reason != "paced" || calls.Load() != 1 {
				t.Fatal("restart bypassed cooldown")
			}
			data, err := os.ReadFile(paths.lock)
			if err != nil || strings.Contains(string(data), req.Bearer) || strings.Contains(string(data), bindUID) || strings.Contains(string(data), strings.Repeat("c", 64)) {
				t.Fatal("sensitive pacing data")
			}
		})
	}
}

func TestTerminalBindStorageCommitProof(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root storage")
	}
	dir := t.TempDir()
	initMust(t, os.Chmod(dir, 0700))
	paths := bindPaths(dir)
	old := strings.Repeat("a", 64)
	for _, unresolved := range []bool{true, false} {
		p := terminalPending{1, bindUID, strings.Repeat("d", 64), 1000, unresolved}
		initMust(t, writeRootJSONAtomic(paths.pending, p))
		if r := commitTerminalBind(paths.pending, old); r.OK || r.Reason != "refused" {
			t.Fatal("accepted late commit")
		}
		if got, err := readTerminalPending(paths.pending); err != nil || got != p {
			t.Fatal("changed pending rotation")
		}
		for i := 0; i < 2; i++ {
			if r := commitTerminalBind(paths.pending, p.Token); !r.OK || r.Reason != "" {
				t.Fatal("commit not idempotent")
			}
			if _, err := os.Lstat(paths.pending); !os.IsNotExist(err) {
				t.Fatal("pending survived commit")
			}
		}
	}
	for _, data := range []string{"x", "unexpected"} {
		initMust(t, os.WriteFile(paths.lock, []byte(data), 0600))
		reached := false
		paths.bind(bindRequestFixture(), func(*terminalBinder) bool { reached = true; return false })
		if !reached {
			t.Fatal("unknown lock contents blocked bind")
		}
	}
}
