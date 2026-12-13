package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestTerminalAckPHP(t *testing.T) {
	var v struct {
		Key   string `json:"terminal_key_hex"`
		Ack   string `json:"ack_proof"`
		Grant string
	}
	b, err := os.ReadFile("internal/termwire/testdata/vector-grant-v3.json")
	if err != nil || json.Unmarshal(b, &v) != nil {
		t.Fatal("vector")
	}
	g, err := termwire.ParseGrant(v.Grant)
	key, keyErr := hex.DecodeString(v.Key)
	if err != nil || keyErr != nil || ackProof(key, g.Nonce) != v.Ack {
		t.Fatal("PHP empty-user ACK")
	}
}

func TestTerminalCapabilities(t *testing.T) {
	for _, tc := range []struct{ reason, extra string }{
		{"policy_off", "linux_terminal_off"}, {"policy_invalid", "linux_terminal_off"}, {"no_trust_key", "linux_terminal_blocked"}, {"storage", "linux_terminal_blocked"}, {"no_unit", "linux_terminal_blocked"}, {"no_shell", "linux_terminal_blocked"}, {"update_active", ""}, {"cleanup_pending", ""}, {"unbound", ""}, {"clock", ""}, {"", "linux_terminal"},
	} {
		s := terminalStatus{Available: true, AgentUID: testAgentUID, AgentID: 17, Bound: true, Ready: tc.reason == "", Reason: tc.reason}
		if tc.reason == "unbound" {
			s.Bound = false
		}
		r := &agentRunner{state: agentState{AgentUID: testAgentUID, Token: testToken}, terminal: &fakeTerminal{status: s}, terminalAgentID: 17, terminalKey: strings.Repeat("f", 64)}
		got := r.capabilitiesForHeartbeat(context.Background())
		want := append(slices.Clone(advertisedCapabilities), "linux_realtime_ws")
		if s.Bound {
			want = append(want, "linux_terminal_key")
		}
		if tc.extra != "" {
			want = append(want, tc.extra)
		}
		if !slices.Equal(got, want) {
			t.Fatal("reason", tc.reason, got)
		}
	}
	for _, mode := range []string{"old", "uid", "pending", "no key", "wrong id"} {
		s := terminalStatus{Available: true, AgentUID: testAgentUID, AgentID: 17, Bound: true, Ready: true}
		r := &agentRunner{state: agentState{AgentUID: testAgentUID}, terminalAgentID: 17, terminalKey: testToken}
		switch mode {
		case "old":
			s = terminalStatus{}
		case "uid":
			s.AgentUID = ""
		case "pending":
			s.BindPending = true
		case "no key":
			r.terminalKey = ""
		case "wrong id":
			r.terminalAgentID = 18
		}
		r.terminal = &fakeTerminal{status: s}
		got := r.capabilitiesForHeartbeat(context.Background())
		if slices.Contains(got, "linux_terminal") || slices.Contains(got, "linux_realtime_ws") != (mode != "old") || slices.Contains(got, "linux_terminal_key") != (mode == "no key" || mode == "wrong id") {
			t.Fatal(mode, got)
		}
	}
}

const otherSID = "12345678-1234-4321-8123-123456789abd"
const thirdSID = "12345678-1234-4321-8123-123456789abe"

func relayGrant(id int, exp int64) string {
	payload := fmt.Sprintf("v2.%d.7.3.system.admin.%s.%d", id, strings.Repeat("A", 22), exp)
	key, _ := hex.DecodeString(testToken)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	return "v3." + payload[3:] + "." + hex.EncodeToString(mac.Sum(nil)) + "." + strings.Repeat("0", 128)
}
func openMessage(sid, grant string) envelope {
	e := message("term_open", "", map[string]any{"sid": sid, "grant": grant, "cols": 80, "rows": 24})
	e.ID = thirdSID
	return e
}
func relayTest(t *testing.T, f *fakeTerminal) (*terminalRelay, chan envelope) {
	t.Helper()
	sent := make(chan envelope, 32)
	relay := newTerminalRelay(f, 17, testToken, func(e envelope) bool { sent <- e; return true })
	t.Cleanup(func() { relay.CloseAll("socket_lost") })
	return relay, sent
}
func nextMessage(t *testing.T, from <-chan envelope, kind string) map[string]any {
	t.Helper()
	select {
	case e := <-from:
		var d map[string]any
		if e.Type != kind || json.Unmarshal(e.Data, &d) != nil || (kind == "term_open_ack" && e.Ref != thirdSID) {
			t.Fatal("unexpected envelope", kind)
		}
		return d
	case <-time.After(2 * time.Second):
		t.Fatal("no envelope", kind)
		return nil
	}
}

func TestRelayAdmission(t *testing.T) {
	var calls atomic.Int32
	f := &fakeTerminal{open: func(ctx context.Context, _ string, _, _ int) (terminalStream, string, error) {
		calls.Add(1)
		<-ctx.Done()
		return nil, "error", ctx.Err()
	}}
	relay, sent := relayTest(t, f)
	now := time.Now().Unix()
	valid := relayGrant(17, now+120)
	for _, bad := range []string{"bad", relayGrant(18, now+120), relayGrant(17, now), relayGrant(17, now+200), strings.Replace(valid, "admin", "tech", 1), strings.Replace(valid, "system", "user", 1), strings.Replace(valid, ".7.", ".8.", 1)} {
		relay.HandleOpen(openMessage(testAgentUID, bad))
		if nextMessage(t, sent, "term_open_ack")["reason"] != "grant_invalid" || calls.Load() != 0 {
			t.Fatal("untrusted grant reached helper")
		}
	}
	for _, sid := range []string{testAgentUID, otherSID, thirdSID} {
		relay.HandleOpen(openMessage(sid, valid))
	}
	if nextMessage(t, sent, "term_open_ack")["reason"] != "busy" {
		t.Fatal("session limit")
	}
}

func TestRelayCancelPending(t *testing.T) {
	entered, cancelled := make(chan struct{}), make(chan struct{})
	f := &fakeTerminal{open: func(ctx context.Context, _ string, _, _ int) (terminalStream, string, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return nil, "error", ctx.Err()
	}}
	relay, sent := relayTest(t, f)
	relay.HandleOpen(openMessage(testAgentUID, relayGrant(17, time.Now().Unix()+120)))
	awaitSignal(t, entered, "open")
	if len(sent) != 0 {
		t.Fatal("early ack")
	}
	relay.HandleClose(message("term_close", "", map[string]string{"sid": testAgentUID, "reason": "conpty_failed"}))
	awaitSignal(t, cancelled, "cancel")
	select {
	case <-sent:
		t.Fatal("late ack")
	case <-time.After(20 * time.Millisecond):
	}
}

func liveRelay(t *testing.T) (*terminalRelay, chan envelope, net.Conn) {
	a, b := net.Pipe()
	t.Cleanup(func() { b.Close() })
	b.SetDeadline(time.Now().Add(4 * time.Second))
	f := &fakeTerminal{open: func(context.Context, string, int, int) (terminalStream, string, error) { return a, "", nil }}
	relay, sent := relayTest(t, f)
	relay.HandleOpen(openMessage(testAgentUID, relayGrant(17, time.Now().Unix()+120)))
	ack := nextMessage(t, sent, "term_open_ack")
	if ack["accepted"] != true || ack["user"] != "" || ack["session"] != float64(0) || ack["mode"] != "system" || ack["proof"] == "" {
		t.Fatal("invalid ack")
	}
	return relay, sent, b
}

func TestRelayStream(t *testing.T) {
	relay, sent, b := liveRelay(t)
	payload := strings.Repeat("x", 32768)
	if err := termwire.WriteFrame(b, termwire.Output, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	d := nextMessage(t, sent, "term_out")
	encoded := base64.StdEncoding.EncodeToString([]byte(payload))
	if d["data"] != encoded {
		t.Fatal("base64 output")
	}
	relay.HandleIn(message("term_in", "", map[string]string{"sid": testAgentUID, "data": encoded}))
	if k, p, err := termwire.ReadFrame(b); err != nil || k != termwire.Input || string(p) != payload {
		t.Fatal("input")
	}
	relay.HandleResize(message("term_resize", "", map[string]any{"sid": testAgentUID, "cols": 120, "rows": 42}))
	if k, p, err := termwire.ReadFrame(b); err != nil || k != termwire.Resize || binary.BigEndian.Uint16(p) != 120 || binary.BigEndian.Uint16(p[2:]) != 42 {
		t.Fatal("resize")
	}
	relay.HandleClose(message("term_close", "", map[string]string{"sid": testAgentUID, "reason": "user_close"}))
	if k, p, err := termwire.ReadFrame(b); err != nil || k != termwire.Close || p[0] != 1 {
		t.Fatal("close")
	}
	if err := termwire.WriteFrame(b, termwire.End, []byte{1, 0, 0, 0, 5}); err != nil {
		t.Fatal(err)
	}
	end := nextMessage(t, sent, "term_close")
	if end["reason"] != "shell_exited" || end["exit_code"] != float64(5) {
		t.Fatal("exit status")
	}
}
func TestRelayOverflowAndEOF(t *testing.T) {
	relay, sent, b := liveRelay(t)
	in := message("term_in", "", map[string]string{"sid": testAgentUID, "data": "eA=="})
	for i := 0; i < 20; i++ {
		relay.HandleIn(in)
	}
	for i := 0; i < 3; i++ {
		k, p, err := termwire.ReadFrame(b)
		if err != nil {
			t.Fatal("no overflow close")
		}
		if k == termwire.Close {
			if p[0] != 4 {
				t.Fatal("wrong overflow reason")
			}
			break
		}
		if i == 2 {
			t.Fatal("input was not bounded")
		}
	}
	b.Close()
	if nextMessage(t, sent, "term_close")["reason"] != "error" {
		t.Fatal("EOF not error")
	}
}
func TestRelaySocketLoss(t *testing.T) {
	relay, sent, b := liveRelay(t)
	relay.CloseAll("socket_lost")
	if k, p, err := termwire.ReadFrame(b); err != nil || k != termwire.Close || p[0] != 2 {
		t.Fatal("socket loss")
	}
	b.Close()
	select {
	case <-sent:
		t.Fatal("sent after socket loss")
	case <-time.After(30 * time.Millisecond):
	}
}

type terminalPortal struct {
	asyncTestPortal
	answer heartbeatResponse
}

func (p *terminalPortal) heartbeat(ctx context.Context, token string, h heartbeatRequest) (heartbeatResponse, error) {
	_, err := p.asyncTestPortal.heartbeat(ctx, token, h)
	return p.answer, err
}

func TestTerminalHeartbeatLifecycle(t *testing.T) {
	key := strings.Repeat("f", 64)
	p := &terminalPortal{answer: heartbeatResponse{AgentID: 17, RealtimeURL: "wss://example.test/agent", TerminalKey: key}}
	p.heartbeatSeen = make(chan heartbeatRequest, 1)
	r := asyncRunner(nil, p)
	f := &fakeTerminal{status: terminalStatus{Available: true, Bound: true, Ready: true, AgentUID: r.state.AgentUID, AgentID: 17}}
	r.terminal, r.realtime = f, newRealtimeClient(f)
	heartbeat := func() heartbeatRequest {
		t.Helper()
		if err := r.runHeartbeat(context.Background()); err != nil {
			t.Fatal(err)
		}
		return <-p.heartbeatSeen
	}
	h := heartbeat()
	if !slices.Contains(h.Capabilities, "linux_terminal_key") || slices.Contains(h.Capabilities, "linux_terminal") || h.TerminalKeyID != "" || r.follow == nil || r.realtime.current().key != key {
		t.Fatal("key delivery")
	}
	r.follow = nil
	p.answer.TerminalKey = ""
	h = heartbeat()
	hash := sha256.Sum256([]byte("milepost-term-key-id|" + key))
	if h.TerminalKeyID != hex.EncodeToString(hash[:8]) || !slices.Contains(h.Capabilities, "linux_terminal") || r.follow != nil || r.realtime.current().key != key {
		t.Fatal("key receipt")
	}
	p.answer.RealtimeURL = ""
	heartbeat()
	if r.realtime.current().url != "" {
		t.Fatal("missing target retained")
	}
	p.answer.RealtimeURL = "wss://example.test/agent"
	p.answer.AgentID = 18
	heartbeat()
	if r.terminalKey != "" || r.realtime.current().url != "" {
		t.Fatal("identity mismatch")
	}
	p.answer.AgentID = 17
	p.answer.TerminalKey = key
	heartbeat()
	f.status = terminalStatus{}
	h = heartbeat()
	if r.realtime.current().url != "" || h.TerminalKeyID != "" || r.terminalKey != "" {
		t.Fatal("helper withdrawal")
	}
}

func TestRelayEndDeadline(t *testing.T) {
	t.Parallel()
	relay, sent, b := liveRelay(t)
	b.SetDeadline(time.Now().Add(15 * time.Second))
	start := time.Now()
	relay.HandleClose(message("term_close", "", map[string]string{"sid": testAgentUID, "reason": "user_close"}))
	if k, p, err := termwire.ReadFrame(b); err != nil || k != termwire.Close || p[0] != 1 {
		t.Fatal("close")
	}
	if _, _, err := termwire.ReadFrame(b); err == nil || time.Since(start) < 9*time.Second || time.Since(start) > 12*time.Second {
		t.Fatal("end deadline")
	}
	if nextMessage(t, sent, "term_close")["reason"] != "error" {
		t.Fatal("missing end")
	}
}

func TestRelayOverflowIsLocal(t *testing.T) {
	streams := make(chan net.Conn, 2)
	f := &fakeTerminal{open: func(context.Context, string, int, int) (terminalStream, string, error) {
		a, b := net.Pipe()
		b.SetDeadline(time.Now().Add(3 * time.Second))
		streams <- b
		return a, "", nil
	}}
	relay, sent := relayTest(t, f)
	for _, sid := range []string{testAgentUID, otherSID} {
		relay.HandleOpen(openMessage(sid, relayGrant(17, time.Now().Unix()+120)))
		if nextMessage(t, sent, "term_open_ack")["accepted"] != true {
			t.Fatal("not accepted")
		}
	}
	first, second := <-streams, <-streams
	defer first.Close()
	defer second.Close()
	for i := 0; i < 20; i++ {
		relay.HandleIn(message("term_in", "", map[string]string{"sid": testAgentUID, "data": "eA=="}))
	}
	for {
		k, p, err := termwire.ReadFrame(first)
		if err != nil {
			t.Fatal("no overflow close")
		}
		if k == termwire.Close {
			if p[0] != 4 {
				t.Fatal("close reason")
			}
			break
		}
	}
	first.Close()
	if nextMessage(t, sent, "term_close")["sid"] != testAgentUID {
		t.Fatal("wrong session closed")
	}
	relay.HandleIn(message("term_in", "", map[string]string{"sid": otherSID, "data": "eQ=="}))
	if k, p, err := termwire.ReadFrame(second); err != nil || k != termwire.Input || string(p) != "y" {
		t.Fatal("unrelated stream lost")
	}
}
