package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

const testAgentUID = "12345678-1234-4321-8123-123456789abc"

func TestHeartbeatTerminalFields(t *testing.T) {
	key := strings.Repeat("d", 64)
	var captured bytes.Buffer
	old := log.Writer()
	log.SetOutput(&captured)
	defer log.SetOutput(old)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["terminal_key_id"] != "0123456789abcdef" {
			t.Error("missing key id")
		}
		io.WriteString(w, `{"ok":true,"agent_id":17,"rotate_token":true,"terminal_key":"`+key+`","realtime_url":"wss://example.test/agent","future":{}}`)
	}))
	defer s.Close()
	p := portalClient{baseURL: s.URL, http: s.Client()}
	got, err := p.heartbeat(context.Background(), testToken, heartbeatRequest{TerminalKeyID: "0123456789abcdef"})
	if err != nil || got.AgentID != 17 || !got.RotateToken || got.TerminalKey != key || got.RealtimeURL != "wss://example.test/agent" {
		t.Fatal("heartbeat contract")
	}
	if strings.Contains(captured.String(), testToken) || strings.Contains(captured.String(), key) {
		t.Fatal("logged credential")
	}
}

func helperFixture(t *testing.T, action, reply string) *terminalClient {
	t.Helper()
	return &terminalClient{dial: func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var req map[string]any
			if json.NewDecoder(b).Decode(&req) != nil || req["action"] != action {
				t.Error("wrong helper action")
				return
			}
			if action == "terminal_bind_commit" && (len(req) != 2 || req["token"] != testToken) {
				t.Error("commit without token")
			}
			if action == "terminal_bind" && (len(req) != 4 || req["agent_uid"] != testAgentUID || req["recover"] != true || req["bearer"] != testToken) {
				t.Error("bad bind request")
			}
			io.WriteString(b, reply)
			if action == "terminal_open" {
				// Closing the peer would race the client's deadline reset.
				io.Copy(io.Discard, b)
			}
		}()
		return a, nil
	}}
}

func TestTerminalHelperProtocol(t *testing.T) {
	ctx := context.Background()
	if helperFixture(t, "terminal_status", "{\"ok\":false,\"output\":\"unsupported\"}\n").TerminalStatus(ctx).Available {
		t.Fatal("old helper advertised")
	}
	c := helperFixture(t, "terminal_status", `{"ok":true,"terminal":{"version":"0.3.0","agent_id":17,"agent_uid":"`+testAgentUID+`","ready":true,"bound":true,"bind_pending":false,"reason":""}}`+"\n")
	if s := c.TerminalStatus(ctx); !s.Available || !s.Ready || !s.Bound || s.AgentID != 17 {
		t.Fatal("status")
	}
	c = helperFixture(t, "terminal_bind", `{"ok":true,"bound":false,"agent_id":0,"token":"`+testToken+`"}`+"\n")
	if r, err := c.Bind(ctx, bindRequest{testAgentUID, testToken, true}); err != nil || r.Token != testToken || r.Bound {
		t.Fatal("recovery")
	}
	c = helperFixture(t, "terminal_bind_commit", "{\"ok\":true}\n")
	if err := c.BindCommit(ctx, testToken); err != nil {
		t.Fatal(err)
	}
	c = helperFixture(t, "terminal_open", "{\"ok\":true}\n\x11\x00\x00\x01x")
	conn, reason, err := c.Open(ctx, "grant", 80, 24)
	if err != nil || reason != "" {
		t.Fatal("open")
	}
	defer conn.Close()
	if k, p, err := termwire.ReadFrame(conn); err != nil || k != termwire.Output || string(p) != "x" {
		t.Fatal("lost buffered output")
	}
}

func TestTerminalHelperCancel(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := terminalClient{dial: func(context.Context) (net.Conn, error) { return a, nil }}
	done := make(chan error, 1)
	go func() { _, _, err := c.Open(ctx, "grant", 80, 24); done <- err }()
	if err := json.NewDecoder(b).Decode(new(any)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("uncancelled open")
		}
	case <-time.After(time.Second):
		t.Fatal("hung open")
	}
}
