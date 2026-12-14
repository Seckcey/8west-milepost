package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const bindUID = "12345678-1234-4321-8123-123456789abc"

func bindRequestFixture() terminalRequest {
	return terminalRequest{Action: "terminal_bind", AgentUID: bindUID, Bearer: strings.Repeat("b", 64)}
}

type bindFixture struct {
	mu       sync.Mutex
	t        *testing.T
	b        terminalBinder
	req      terminalRequest
	prior    terminalBinding
	pending  terminalPending
	previous string
	now      time.Time
	calls    int
	mode     string
	liveHash string
}

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func newBindFixture(t *testing.T) *bindFixture {
	f := &bindFixture{t: t, req: bindRequestFixture(), now: time.Unix(1000, 0)}
	f.liveHash = tokenHash(f.req.Bearer)
	s := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(s.Close)
	f.b = terminalBinder{portal: s.URL, key: strings.Repeat("c", 64), transport: s.Client().Transport, pace: &terminalBindPace{},
		save:        func(b terminalBinding) error { f.prior = b; return nil },
		savePending: func(p terminalPending) error { f.mu.Lock(); defer f.mu.Unlock(); f.pending = p; return nil }}
	return f
}

func (f *bindFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	var body map[string]string
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if r.Method != "POST" || r.URL.RequestURI() != "/api/enroll.php" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
		(bearer != f.previous && bearer != f.pending.Token) || !hexDigestRE.MatchString(f.pending.Token) || !f.pending.Unresolved ||
		json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 5 || body["agent_uid"] != f.pending.AgentUID || body["os_name"] != "Linux" ||
		body["agent_version"] != helperVersion || body["enrollment_key"] != f.b.key || body["rotation_token_sha256"] != tokenHash(f.pending.Token) {
		f.t.Error("rotation contract or durable pending state")
	}
	switch f.mode {
	case "403", "key":
		w.WriteHeader(403)
		io.WriteString(w, `{"error":"key"}`)
		return
	case "400":
		w.WriteHeader(400)
		return
	case "429":
		w.WriteHeader(429)
		return
	case "503":
		w.WriteHeader(503)
		return
	case "redirect":
		http.Redirect(w, r, "/other", 307)
		return
	case "timeout":
		<-r.Context().Done()
		return
	case "big":
		io.WriteString(w, `{"ok":true,"token":"`+strings.Repeat("d", 64)+`","agent_id":17}`+strings.Repeat(" ", 65536))
		return
	case "malformed":
		io.WriteString(w, "broken")
		return
	case "old":
		io.WriteString(w, `{"ok":true,"token":"`+strings.Repeat("d", 64)+`"}`)
		return
	}
	if strings.HasPrefix(f.mode, "{") {
		io.WriteString(w, f.mode)
		return
	}
	if f.mode == "archived" || f.mode == "deleted" || tokenHash(bearer) != f.liveHash {
		w.WriteHeader(403)
		io.WriteString(w, `{"error":"not_rotation"}`)
		return
	}
	rotation := "applied"
	if f.liveHash == body["rotation_token_sha256"] {
		rotation = "already"
	}
	f.liveHash = body["rotation_token_sha256"]
	if f.mode == "lost" {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			f.t.Error("disconnect")
			return
		}
		c.Close()
		return
	}
	id := 17
	if f.mode == "changed" {
		id = 18
	}
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "token": "", "agent_id": id, "rotation": rotation, "heartbeat_secs": 60, "future": true})
}

func (f *bindFixture) call(mode string) terminalResponse {
	f.t.Helper()
	f.mu.Lock()
	f.mode = mode
	f.previous = f.req.Bearer
	before := f.calls
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := f.b.bind(ctx, f.req, f.prior, f.pending, f.now)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls-before > 2 || (f.req.Recover && f.calls != before) || (!got.OK && (got.Token != "" || got.Bound != nil || got.AgentID != nil)) {
		f.t.Fatal("unsafe bind reply or extra portal call")
	}
	return got
}

func (f *bindFixture) success(mode string) {
	f.t.Helper()
	r := f.call(mode)
	if !r.OK || r.Bound == nil || !*r.Bound || r.AgentID == nil || *r.AgentID == 0 || r.Token != f.pending.Token || tokenHash(r.Token) != f.liveHash || f.pending.Unresolved ||
		f.prior != (terminalBinding{AgentUID: bindUID, AgentID: *r.AgentID}) {
		f.t.Fatal("failed proven rotation")
	}
}

func TestTerminalBind(t *testing.T) {
	var captured bytes.Buffer
	old := log.Writer()
	log.SetOutput(&captured)
	defer log.SetOutput(old)
	f := newBindFixture(t)
	f.success("")
	if f.calls != 1 || f.prior.AgentID != 17 || f.req.Bearer == f.pending.Token {
		t.Fatal("first rotation")
	}
	raw, err := json.Marshal(f.prior)
	if err != nil || string(raw) != `{"agent_uid":"`+bindUID+`","agent_id":17}` || bytes.Contains(raw, []byte(f.pending.Token)) || bytes.Contains(raw, []byte(f.req.Bearer)) || bytes.Contains(raw, []byte(f.b.key)) {
		t.Fatal("unexpected data in binding")
	}
	f.req.AgentUID = "12345678-1234-4321-8123-123456789abd"
	if f.call("").Reason != "uid_mismatch" || f.calls != 1 {
		t.Fatal("pin changed")
	}
	f.req.AgentUID = bindUID
	f.req.Bearer = f.pending.Token
	f.pending = terminalPending{} // committed
	f.now = f.now.Add(599 * time.Second)
	if f.call("").Reason != "paced" || f.calls != 1 {
		t.Fatal("rate limit")
	}
	f.now = f.now.Add(time.Second)
	f.success("changed")
	if f.prior.AgentID != 18 {
		t.Fatal("proven replacement ID not stored")
	}
	f.now = f.now.Add(-time.Minute)
	if f.call("403").Reason != "refused" || f.prior.AgentID != 18 {
		t.Fatal("clock rollback or refusal lost binding")
	}
	if captured.Len() != 0 {
		t.Fatal("bind logged data")
	}
}

func TestBindInterruptions(t *testing.T) {
	for _, point := range []string{"before pending", "before send", "refused", "lost", "binding saved", "before persist", "before commit", "power loss", "archived", "deleted"} {
		t.Run(point, func(t *testing.T) {
			f := newBindFixture(t)
			switch point {
			case "before pending":
				save := f.b.savePending
				f.b.savePending = func(terminalPending) error { return os.ErrPermission }
				if f.call("").Reason != "unavailable" || f.calls != 0 || f.pending.Token != "" {
					t.Fatal("sent before pending")
				}
				f.b.savePending = save
				f.success("")
			case "before send":
				f.pending = terminalPending{V: 1, AgentUID: bindUID, Token: strings.Repeat("a", 64), CreatedAt: 1, Unresolved: true}
				f.success("")
				if f.pending.Token != strings.Repeat("a", 64) {
					t.Fatal("proposal changed")
				}
			case "refused":
				if f.call("key").Reason != "refused" || f.pending.Unresolved || f.prior.AgentUID != "" || f.liveHash != tokenHash(f.req.Bearer) {
					t.Fatal("refusal damaged identity")
				}
				pending := f.pending
				if f.call("").Reason != "paced" {
					t.Fatal("unpaced retry")
				}
				f.now = f.now.Add(24 * time.Hour)
				f.success("")
				if f.pending != pending {
					t.Fatal("refusal replaced proposal")
				}
			case "archived", "deleted":
				f.liveHash = ""
				if f.call(point).Reason != "refused" || f.calls != 2 || f.pending.Unresolved || f.prior.AgentUID != "" {
					t.Fatal("row revived")
				}
				f.req.Recover = true
				if r := f.call(""); !r.OK || r.Token != f.pending.Token || f.liveHash != "" {
					t.Fatal("recovery touched portal")
				}
			case "before commit":
				f.success("")
				f.req.Bearer = f.pending.Token
				f.success("")
				if f.calls != 2 {
					t.Fatal("repeat with N did not return already")
				}
			default:
				if point == "lost" || point == "power loss" {
					if f.call("lost").Reason != "unavailable" || !f.pending.Unresolved || f.prior.AgentUID != "" {
						t.Fatal("lost response")
					}
				} else if point == "binding saved" {
					save := f.b.savePending
					f.b.savePending = func(p terminalPending) error {
						if !p.Unresolved {
							return os.ErrPermission
						}
						return save(p)
					}
					if f.call("").Reason != "unavailable" || !f.prior.bound() || !f.pending.Unresolved {
						t.Fatal("binding not saved before clear")
					}
					f.b.savePending = save
				} else {
					f.success("")
				}
				pending, prior := f.pending, f.prior
				if f.liveHash == tokenHash(f.req.Bearer) {
					t.Fatal("old token still live")
				}
				f.now = f.now.Add(72 * time.Hour)
				f.req.Recover = true
				key := f.b.key
				f.b.key = ""
				r := f.call("")
				if !r.OK || r.Bound == nil || *r.Bound != prior.bound() || r.Token != pending.Token || tokenHash(r.Token) != f.liveHash || f.prior != prior || f.pending != pending {
					t.Fatal("offline recovery")
				}
				f.b.key = key
				f.req.Recover = false
				f.success("")
				if f.calls != 3 || f.pending.Token != pending.Token {
					t.Fatal("expected B refusal then N already")
				}
			}
		})
	}
}

func TestBindFailures(t *testing.T) {
	for _, mode := range []string{"400", "403", "429", "timeout", "503", "redirect", "big", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			f := newBindFixture(t)
			f.prior = terminalBinding{AgentUID: bindUID, AgentID: 17}
			prior := f.prior
			definite := strings.HasPrefix(mode, "4")
			want := "unavailable"
			if definite {
				want = "refused"
			}
			if r := f.call(mode); r.OK || r.Reason != want || f.calls != 1 || f.pending.Unresolved == definite || f.prior != prior {
				t.Fatal("wrong failure state")
			}
			token := f.pending.Token
			f.now = f.now.Add(2 * time.Hour)
			f.success("")
			if f.pending.Token != token {
				t.Fatal("proposal changed")
			}
		})
	}
}

func TestBindInvalidRotation(t *testing.T) {
	f := newBindFixture(t)
	for _, field := range []string{"", `,"agent_id":0`, `,"agent_id":-1`, `,"agent_id":1.5`, `,"agent_id":true`, `,"agent_id":"17"`, `,"agent_id":null`, `,"agent_id":9007199254740992`, `,"agent_id":{}`, `,"agent_id":17,"agent_id":18`} {
		if r := f.call(`{"ok":true,"rotation":"applied","token":"","heartbeat_secs":60` + field + `}`); r.Reason != "unavailable" || !f.pending.Unresolved || f.prior.AgentUID != "" {
			t.Fatal("invalid id accepted")
		}
	}
	for _, body := range []string{`{"ok":true,"token":"","agent_id":17}`, `{"ok":false,"token":"` + strings.Repeat("a", 64) + `"}`,
		`{"ok":true,"token":"","rotation":"already","agent_id":17,"heartbeat_secs":60}`,
		`{"ok":true,"token":"` + strings.Repeat("a", 64) + `","rotation":"applied","agent_id":17,"heartbeat_secs":60}`,
		`{"ok":true,"token":"` + strings.Repeat("a", 64) + `","rotation":null}`} {
		if r := f.call(body); r.Reason != "unavailable" || !f.pending.Unresolved || f.prior.AgentUID != "" {
			t.Fatal("ambiguous response accepted")
		}
	}
}

func TestBindOldPortal(t *testing.T) {
	f := newBindFixture(t)
	got := f.call("old")
	if !got.OK || got.Bound == nil || *got.Bound || got.AgentID == nil || *got.AgentID != 0 || got.Token != strings.Repeat("d", 64) || f.prior.AgentUID != "" || f.pending.Unresolved {
		t.Fatal("old portal bound or stranded agent")
	}
	f.req.Recover = true
	if r := f.call(""); !r.OK || r.Token != got.Token {
		t.Fatal("lost old portal token")
	}
	f.pending = terminalPending{}
	f.req.Recover = false
	f.now = f.now.Add(24*time.Hour - time.Second)
	if f.call("").Reason != "paced" {
		t.Fatal("old portal retried early")
	}
	f.now = f.now.Add(time.Second)
	f.success("")
}

func TestBindLocalRefusals(t *testing.T) {
	f := newBindFixture(t)
	f.req.Recover = true
	if f.call("").Reason != "none_pending" {
		t.Fatal("invented pending")
	}
	f.req.Bearer = ""
	for _, recover := range []bool{true, false} {
		f.req.Recover = recover
		if f.call("").Reason != "unavailable" || f.calls != 0 {
			t.Fatal("empty bearer accepted")
		}
	}
	f.req = bindRequestFixture()
	for _, origin := range []string{"http://example.test", "https://user@example.test", "https://example.test/?q", "https://example.test/#fragment", "https://example.test/%2e", "https://example.test/a b"} {
		f.b.portal = origin
		if f.call("").Reason != "unavailable" || f.pending.Token != "" {
			t.Fatal("invalid origin")
		}
	}
}

func TestTerminalBindDecoder(t *testing.T) {
	prefix := `{"action":"terminal_bind","agent_uid":"` + bindUID + `","bearer":"` + bindRequestFixture().Bearer + `"`
	for _, bad := range []string{prefix + "}", prefix + `,"recover":null}`, prefix + `,"recover":0}`, prefix + `,"recover":true,"recover":false}`, prefix + `,"hostname":"test","os_version":"test"}`, strings.Replace(prefix, bindRequestFixture().Bearer, "", 1) + `,"recover":false}`} {
		if _, err := decodeTerminalRequest([]byte(bad)); err == nil {
			t.Fatal("accepted malformed bind")
		}
	}
	for _, v := range []string{"true", "false"} {
		if req, err := decodeTerminalRequest([]byte(prefix + `,"recover":` + v + `}`)); err != nil || req.Recover != (v == "true") {
			t.Fatal("valid bind rejected")
		}
	}
}

func TestBindPaceClockAndRecovery(t *testing.T) {
	f := newBindFixture(t)
	f.success("")
	// A lost reply can be retried immediately, even with the old bearer.
	f.success("")
	if f.calls != 3 {
		t.Fatal("pending retry blocked")
	}
	f.req.Bearer = f.pending.Token
	if f.call("429").Reason != "refused" || f.call("").Reason != "paced" {
		t.Fatal("refusal bypassed cooldown")
	}
	f.now = f.now.Add(-time.Minute)
	f.success("")
}

func TestTerminalBindReplyShape(t *testing.T) {
	token := strings.Repeat("d", 64)
	for _, tc := range []struct {
		reply terminalResponse
		want  string
	}{
		{bindSuccess(token, terminalBinding{AgentUID: bindUID, AgentID: 17}), `{"ok":true,"token":"` + token + `","agent_id":17,"bound":true}`},
		{bindSuccess(token, terminalBinding{}), `{"ok":true,"token":"` + token + `","agent_id":0,"bound":false}`},
		{terminalResponse{Reason: "unavailable"}, `{"ok":false,"reason":"unavailable"}`},
	} {
		raw, err := json.Marshal(tc.reply)
		if err != nil || string(raw) != tc.want {
			t.Fatal("bind reply shape changed")
		}
	}
}

func TestBindNoPinOnRefusal(t *testing.T) {
	f := newBindFixture(t)
	if f.call("403").Reason != "refused" {
		t.Fatal("expected refusal")
	}
	token := f.pending.Token
	f.now = f.now.Add(10 * time.Minute)
	f.req.AgentUID = "12345678-1234-4321-8123-123456789abd"
	if r := f.call(""); !r.OK || r.Token != token || f.prior.AgentUID != f.req.AgentUID || f.prior.AgentID != 17 {
		t.Fatal("refusal pinned UID")
	}
	f.req.Bearer = token
	before := f.calls
	if f.call("archived").Reason != "refused" || f.calls != before+2 || f.pending.Unresolved || !f.prior.bound() {
		t.Fatal("not_rotation recovery with N")
	}
}

func TestBindStorageFailureAfterRotation(t *testing.T) {
	f := newBindFixture(t)
	f.b.save = func(terminalBinding) error { return os.ErrPermission }
	if r := f.call(""); r.Reason != "unavailable" || !f.pending.Unresolved || f.prior.bound() {
		t.Fatal("binding storage failure")
	}
	f.req.Recover = true
	if r := f.call(""); !r.OK || *r.Bound || tokenHash(r.Token) != f.liveHash {
		t.Fatal("unable to recover after failed binding write")
	}
}

func TestRotationIndependentOfHeartbeatInterval(t *testing.T) {
	for _, extra := range []string{"", `,"heartbeat_secs":30`} {
		for _, rotation := range []string{"applied", "already"} {
			f := newBindFixture(t)
			if rotation == "already" {
				f.pending = terminalPending{1, bindUID, f.req.Bearer, 1000, true}
			}
			r := f.call(`{"ok":true,"token":"","rotation":"` + rotation + `","agent_id":17` + extra + `}`)
			if !r.OK || !f.prior.bound() || f.pending.Unresolved || r.Token != f.pending.Token {
				t.Fatal("rotation depended on heartbeat interval", rotation)
			}
		}
	}
}

func TestTerminalCommitDecoder(t *testing.T) {
	token := bindRequestFixture().Bearer
	prefix := `{"action":"terminal_bind_commit"`
	for _, suffix := range []string{"}", `,"token":null}`, `,"token":1}`, `,"token":""}`, `,"token":"invalid"}`, `,"token":"` + token + `","token":"` + token + `"}`} {
		if _, err := decodeTerminalRequest([]byte(prefix + suffix)); err == nil {
			t.Fatal("invalid commit")
		}
	}
	if _, err := decodeTerminalRequest([]byte(prefix + `,"token":"` + token + `"}`)); err != nil {
		t.Fatal("valid commit refused")
	}
}
