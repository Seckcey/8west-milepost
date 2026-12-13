package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const bindUID = "12345678-1234-4321-8123-123456789abc"

func bindRequestFixture() terminalRequest {
	return terminalRequest{Action: "terminal_bind", AgentUID: bindUID, Bearer: strings.Repeat("b", 64), Hostname: "test", OSVersion: "test"}
}

func TestTerminalBind(t *testing.T) {
	var captured bytes.Buffer
	old := log.Writer()
	log.SetOutput(&captured)
	defer log.SetOutput(old)
	req := bindRequestFixture()
	key, token := strings.Repeat("c", 64), strings.Repeat("d", 64)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if r.Method != "POST" || r.URL.RequestURI() != "/api/enroll.php" || r.Header.Get("Authorization") != "Bearer "+req.Bearer ||
			json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 6 || body["agent_uid"] != bindUID || body["os_name"] != "Linux" ||
			body["agent_version"] != helperVersion || body["enrollment_key"] != key || body["hostname"] != "test" || body["os_version"] != "test" {
			t.Error("enrollment contract")
		}
		id := 16 + calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "token": token, "agent_id": id, "future": true})
	}))
	defer server.Close()
	var stored terminalBinding
	save := func(b terminalBinding) error { stored = b; return nil }
	b := terminalBinder{server.URL, key, server.Client().Transport, save}
	now := time.Unix(1000, 0)
	result := b.bind(context.Background(), req, stored, now)
	if !result.OK || result.Token != token || result.AgentID != 17 || !stored.pending(now) || stored.bound() || stored.AgentUID != bindUID {
		t.Fatal("first bind")
	}
	raw, err := json.Marshal(stored)
	if err != nil || strings.Contains(string(raw), token) || strings.Contains(string(raw), key) || strings.Contains(string(raw), req.Bearer) {
		t.Fatal("secret in binding")
	}
	other := req
	other.AgentUID = "12345678-1234-4321-8123-123456789abd"
	if b.bind(context.Background(), other, stored, now).Reason != "uid_mismatch" || calls.Load() != 1 {
		t.Fatal("pending pin changed")
	}
	if !stored.commit(now) || !stored.bound() || stored.pending(now) {
		t.Fatal("commit")
	}
	if b.bind(context.Background(), other, stored, now).Reason != "uid_mismatch" {
		t.Fatal("pin changed")
	}
	if b.bind(context.Background(), req, stored, now.Add(599*time.Second)).Reason != "paced" || calls.Load() != 1 {
		t.Fatal("rate limit")
	}
	result = b.bind(context.Background(), req, stored, now.Add(600*time.Second))
	if !result.OK || result.AgentID != 18 || stored.AgentID != 18 || !stored.pending(now.Add(600*time.Second)) {
		t.Fatal("pinned re-enrollment")
	}
	if captured.Len() != 0 {
		t.Fatal("bind logged data")
	}
}

func TestBindMissingOrInvalidIDReturnsReplacement(t *testing.T) {
	for _, field := range []string{"", `,"agent_id":0`, `,"agent_id":-1`, `,"agent_id":1.5`, `,"agent_id":true`, `,"agent_id":"17"`, `,"agent_id":null`, `,"agent_id":9007199254740992`, `,"agent_id":{}`, `,"agent_id":17,"agent_id":18`} {
		token := strings.Repeat("d", 64)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"ok":true,"token":"`+token+`"`+field+`}`)
		}))
		stored := terminalBinding{AgentUID: bindUID, AgentID: 17}
		b := terminalBinder{server.URL, strings.Repeat("c", 64), server.Client().Transport, func(next terminalBinding) error { stored = next; return nil }}
		now := time.Unix(1000, 0)
		result := b.bind(context.Background(), bindRequestFixture(), stored, now)
		server.Close()
		raw, _ := json.Marshal(result)
		if result.OK || result.Reason != "unavailable" || result.Token != token || bytes.Contains(raw, []byte("agent_id")) || stored.AgentID != 0 || stored.PendingUntil != 0 || stored.AgentUID != bindUID || stored.commit(now) || stored.bound() {
			t.Fatal("old credential or identity survived invalid ID")
		}
	}
}

func TestBindFailures(t *testing.T) {
	for _, tc := range []struct {
		which, reason string
		pending       bool
	}{{"403", "refused", false}, {"timeout", "unavailable", true}, {"redirect", "unavailable", true}, {"big", "unavailable", true}, {"malformed", "unavailable", true}} {
		t.Run(tc.which, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				switch tc.which {
				case "403":
					w.WriteHeader(403)
				case "redirect":
					http.Redirect(w, r, "/other", 307)
				case "timeout":
					<-r.Context().Done()
				case "big":
					_, _ = io.WriteString(w, `{"ok":true,"token":"`+strings.Repeat("d", 64)+`","agent_id":17}`+strings.Repeat(" ", 65536))
				case "malformed":
					_, _ = io.WriteString(w, "broken")
				}
			}))
			defer server.Close()
			var stored terminalBinding
			b := terminalBinder{server.URL, strings.Repeat("c", 64), server.Client().Transport, func(next terminalBinding) error { stored = next; return nil }}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			now := time.Unix(1000, 0)
			result := b.bind(ctx, bindRequestFixture(), stored, now)
			if result.OK || result.Token != "" || result.Reason != tc.reason || calls.Load() != 1 || stored.pending(now) != tc.pending || stored.pending(now.Add(time.Hour)) || stored.bound() {
				t.Fatal("wrong recovery state")
			}
			if tc.pending {
				prior := stored.PendingUntil
				_ = b.bind(ctx, bindRequestFixture(), stored, now.Add(time.Minute))
				if stored.PendingUntil != prior {
					t.Fatal("retry extended recovery window")
				}
			}
		})
	}
}

func TestBindRecoveryAfterLostResponse(t *testing.T) {
	req := bindRequestFixture()
	req.Bearer = ""
	token := strings.Repeat("e", 64)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("fresh install sent an authorization header")
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"token":"`+token+`","agent_id":17}`)
	}))
	defer server.Close()
	var stored terminalBinding
	b := terminalBinder{server.URL, strings.Repeat("a", 64), server.Client().Transport, func(next terminalBinding) error { stored = next; return nil }}
	now := time.Unix(1000, 0)
	if result := b.bind(context.Background(), req, stored, now); result.OK || !stored.pending(now) || stored.bound() {
		t.Fatal("lost response did not preserve recovery")
	}
	now = now.Add(time.Minute)
	if result := b.bind(context.Background(), req, stored, now); !result.OK || result.Token != token || !stored.commit(now) || !stored.bound() || calls.Load() != 2 {
		t.Fatal("recovery failed")
	}
	if b.bind(context.Background(), req, stored, now).Reason != "paced" {
		t.Fatal("commit did not restore pacing")
	}
}

func TestBindRejectsUnsafeOriginBeforePending(t *testing.T) {
	for _, origin := range []string{"http://example.test", "https://user@example.test", "https://example.test/?q", "https://example.test/#fragment", "https://example.test/%2e", "https://example.test/a b"} {
		b := terminalBinder{portal: origin, key: strings.Repeat("a", 64), save: func(terminalBinding) error { t.Fatal("unsafe origin reached enrollment"); return nil }}
		if b.bind(context.Background(), bindRequestFixture(), terminalBinding{}, time.Now()).Reason != "unavailable" {
			t.Fatal("invalid origin")
		}
	}
}
