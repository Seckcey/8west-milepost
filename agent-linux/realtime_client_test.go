package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The PHP fixture calls mp_rt_hello_cred with the hex-encoded SHA-256
// digest of a bearer. Its synthetic digest has no supplied preimage.
func TestHelloCredential(t *testing.T) {
	var v struct {
		Hello  string `json:"hello_cred"`
		Inputs struct {
			Digest string `json:"token_digest_hex"`
			UID    string `json:"agent_uid"`
		} `json:"hello_inputs"`
	}
	data, err := os.ReadFile("internal/termwire/testdata/vector-grant-v3.json")
	if err != nil || json.Unmarshal(data, &v) != nil {
		t.Fatal("fixture")
	}
	digest, err := hex.DecodeString(v.Inputs.Digest)
	if err != nil || len(digest) != 32 || helloFromDigest(digest, v.Inputs.UID) != v.Hello {
		t.Fatal("PHP hello")
	}
	h := sha256.Sum256([]byte(testToken))
	if helloCredential(testToken, testAgentUID) != helloFromDigest(h[:], testAgentUID) {
		t.Fatal("wrong digest")
	}
}

func readEnvelope(t *testing.T, c net.Conn, want string) envelope {
	t.Helper()
	op, raw, _, err := readClientFrame(c)
	var e envelope
	if err != nil || op != 1 || json.Unmarshal(raw, &e) != nil || e.Type != want {
		t.Fatal("missing envelope", want)
	}
	return e
}
func serverMessage(t *testing.T, c net.Conn, typ, id, ref string, d any) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"t": typ, "id": id, "ref": ref, "d": d, "extra": true})
	if _, err := c.Write(testFrame(129, raw)); err != nil {
		t.Fatal("server write")
	}
}
func pipeDial(t *testing.T, r *realtimeClient) chan net.Conn {
	t.Helper()
	incoming := make(chan net.Conn, 4)
	r.dial = func(ctx context.Context, _ string) (*wsConn, error) {
		a, b := net.Pipe()
		b.SetDeadline(time.Now().Add(4 * time.Second))
		select {
		case incoming <- b:
		case <-ctx.Done():
			b.Close()
			a.Close()
			return nil, ctx.Err()
		}
		return &wsConn{rw: a}, nil
	}
	return incoming
}
func receiveDial(t *testing.T, in <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-in:
		t.Cleanup(func() { c.Close() })
		return c
	case <-time.After(3 * time.Second):
		t.Fatal("no connection")
		return nil
	}
}
func welcomeClient(t *testing.T, c net.Conn, token string) {
	t.Helper()
	e := readEnvelope(t, c, "hello")
	var d struct {
		UID     string `json:"agent_uid"`
		Version string `json:"agent_version"`
		Cred    string `json:"rt_cred"`
		Caps    []string
		Boot    int64 `json:"boot_ts"`
	}
	if !validUUID(e.ID) || bytes.Contains(e.Data, []byte(token)) || json.Unmarshal(e.Data, &d) != nil || d.UID != testAgentUID || d.Cred != helloCredential(token, testAgentUID) || d.Version != agentVersion || strings.Join(d.Caps, ",") != "term" || d.Boot <= 0 {
		t.Fatal("hello contract")
	}
	serverMessage(t, c, "welcome", "", e.ID, map[string]any{"agent_id": 17})
}

func TestRealtimeSession(t *testing.T) {
	r := newRealtimeClient(nil)
	in := pipeDial(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	r.SetTarget("wss://example.test/agent", testAgentUID, testToken, 1)
	c := receiveDial(t, in)
	welcomeClient(t, c, testToken)
	serverMessage(t, c, "future", "", "", nil)
	serverMessage(t, c, "error", "", "", map[string]any{"code": "other"})
	serverMessage(t, c, "ping", testAgentUID, "", nil)
	if e := readEnvelope(t, c, "pong"); e.Ref != testAgentUID || string(e.Data) != "{}" {
		t.Fatal("pong")
	}
	serverMessage(t, c, "command", testAgentUID, "", map[string]any{"job_id": 12})
	ack := readEnvelope(t, c, "cmd_ack")
	if ack.Ref != testAgentUID || !bytes.Contains(ack.Data, []byte(`"accepted":false`)) || !bytes.Contains(ack.Data, []byte(`"reason":"unsupported"`)) || !bytes.Contains(ack.Data, []byte(`"job_id":12`)) {
		t.Fatal("command not refused")
	}
	next := strings.Repeat("b", 64)
	r.SetTarget("wss://example.test/agent", testAgentUID, next, 2)
	if op, p, _, err := readClientFrame(c); err != nil || op != 8 || binary.BigEndian.Uint16(p) != 1000 {
		t.Fatal("rotation close")
	}
	c = receiveDial(t, in)
	welcomeClient(t, c, next)
	serverMessage(t, c, "ping", testAgentUID, "", nil)
	readEnvelope(t, c, "pong")
	cancel()
	readEnvelope(t, c, "bye")
}

func TestRealtimeCloseAndBackoff(t *testing.T) {
	for _, code := range []int{1001, 1002, 1003, 1009, 1011, 1012, 4408, 4401, 4409} {
		r := newRealtimeClient(nil)
		in := pipeDial(t, r)
		ctx, cancel := context.WithCancel(context.Background())
		go r.Run(ctx)
		r.SetTarget("wss://example.test/agent", testAgentUID, testToken, 1)
		c := receiveDial(t, in)
		welcomeClient(t, c, testToken)
		payload := binary.BigEndian.AppendUint16(nil, uint16(code))
		if _, err := c.Write(testFrame(136, payload)); err != nil {
			t.Fatal(err)
		}
		if op, p, _, err := readClientFrame(c); err != nil || op != 8 || !bytes.Equal(p, payload) {
			t.Fatal("no echo", code)
		}
		if code == 4401 || code == 4409 {
			select {
			case <-in:
				t.Fatal("immediate reconnect")
			case <-time.After(20 * time.Millisecond):
			}
			r.SetTarget("wss://example.test/agent", testAgentUID, strings.Repeat("c", 64), 2)
			c = receiveDial(t, in)
			welcomeClient(t, c, strings.Repeat("c", 64))
		}
		cancel()
		c.Close()
	}
	for i, want := range []time.Duration{5, 10, 20, 40, 60, 60, 60, 60, 60, 300, 300} {
		if retryWindow(i+1) != want*time.Second {
			t.Fatal("backoff", i)
		}
	}
}

func TestRealtimeBadWelcomeAndPanic(t *testing.T) {
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	r := newRealtimeClient(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	r.dial = func(context.Context, string) (*wsConn, error) { calls.Add(1); panic(testToken) }
	target := realtimeTarget{url: "wss://example.test/agent", uid: testAgentUID, token: testToken, epoch: 1}
	if result := r.attempt(ctx, target); calls.Load() != 1 || result.healthy || strings.Contains(logs.String(), testToken) || strings.Contains(logs.String(), target.url) {
		t.Fatal("panic isolation")
	}
	in := pipeDial(t, r)
	result := make(chan attemptResult, 1)
	go func() { result <- r.attempt(ctx, target) }()
	c := receiveDial(t, in)
	readEnvelope(t, c, "hello")
	serverMessage(t, c, "welcome", "", "wrong", nil)
	io.Copy(io.Discard, c)
	if got := <-result; got.code != 1002 {
		t.Fatal("accepted wrong welcome")
	}
}

func TestHostileRealtimeDoesNotDelayPolling(t *testing.T) {
	for _, mode := range []string{"hang", "partial", "garbage", "1001", "1002", "1003", "1009", "1011", "1012", "4401", "4408", "4409"} {
		t.Run(mode, func(t *testing.T) {
			active, release := make(chan struct{}, 1), make(chan struct{})
			var attempts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if attempts.Add(1) > 1 {
					<-release
					return
				}
				if mode == "hang" {
					active <- struct{}{}
					<-release
					return
				}
				c := testUpgrade(t, w, req, nil)
				if c == nil {
					return
				}
				defer c.Close()
				var hello envelope
				_, raw, _, err := readClientFrame(c)
				if err != nil || json.Unmarshal(raw, &hello) != nil || hello.Type != "hello" {
					return
				}
				if _, err = c.Write(testFrame(129, message("welcome", hello.ID, struct{}{}).encode())); err != nil {
					return
				}
				var frame []byte
				switch mode {
				case "partial":
					frame = []byte{129, 90, '{'}
				case "garbage":
					frame = []byte{255, 255}
				default:
					code, _ := strconv.Atoi(mode)
					frame = testFrame(136, binary.BigEndian.AppendUint16(nil, uint16(code)))
				}
				if _, err = c.Write(frame); err != nil {
					return
				}
				active <- struct{}{}
				<-release
			}))
			defer server.Close()
			defer close(release)
			p := &terminalPortal{answer: heartbeatResponse{AgentID: 17, RealtimeURL: "wss" + strings.TrimPrefix(server.URL, "https"), TerminalKey: strings.Repeat("f", 64)}}
			p.heartbeatSeen = make(chan heartbeatRequest, 10)
			p.inventorySeen = make(chan struct{}, 2)
			r := asyncRunner(&asyncTestCollector{}, p)
			r.terminal = &fakeTerminal{status: terminalStatus{Available: true, Bound: true, Ready: true, AgentUID: r.state.AgentUID, AgentID: 17}}
			r.realtime = newRealtimeClient(r.terminal)
			r.realtime.dial = func(ctx context.Context, url string) (*wsConn, error) {
				return upgradeRealtime(ctx, url, trustedTransport(server))
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ticks := make(chan time.Time, 1)
			stopped := make(chan error, 1)
			go r.realtime.Run(ctx)
			go func() { stopped <- r.runResident(ctx, ticks, nil) }()
			awaitHeartbeat(t, p.heartbeatSeen)
			awaitSignal(t, p.inventorySeen, "inventory")
			awaitSignal(t, active, "hostile peer")
			cadence := time.NewTicker(10 * time.Millisecond)
			defer cadence.Stop()
			for i := 0; i < 5; i++ {
				ticks <- <-cadence.C
				select {
				case <-p.heartbeatSeen:
				case <-time.After(250 * time.Millisecond):
					t.Fatal("polling delayed")
				}
			}
			cancel()
			awaitResidentStop(t, stopped)
			if p.heartbeatCalls.Load() != 6 || p.inventoryCalls.Load() != 1 {
				t.Fatal("poll count changed")
			}
		})
	}
}

func TestRealtimeWriterPriority(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	s := newRealtimeSession(&wsConn{rw: a})
	s.output = make(chan realtimeWrite, 1)
	s.output <- realtimeWrite{op: 1, data: []byte("output")}
	s.priority <- realtimeWrite{op: 10, data: []byte("ping")}
	go s.writer()
	for _, want := range []byte{10, 1} {
		if op, _, _, err := readClientFrame(b); err != nil || op != want {
			t.Fatal("priority order")
		}
	}
	s.priority <- realtimeWrite{op: 8}
	readClientFrame(b)
	awaitSignal(t, s.done, "writer stop")
}

func TestRealtimeTimeouts(t *testing.T) {
	for _, mode := range []string{"welcome", "silence", "writer"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			b.SetDeadline(time.Now().Add(55 * time.Second))
			start := time.Now()
			c := &wsConn{rw: a}
			if mode == "writer" {
				if c.WriteText([]byte("{}")) == nil || time.Since(start) < 29*time.Second || time.Since(start) > 35*time.Second {
					t.Fatal("writer timeout")
				}
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			session := newRealtimeSession(c)
			go session.run(ctx, realtimeTarget{uid: testAgentUID, token: testToken}, 1, nil)
			want := 10 * time.Second
			if mode == "welcome" {
				readEnvelope(t, b, "hello")
			} else {
				welcomeClient(t, b, testToken)
				want = 45 * time.Second
			}
			op, payload, _, err := readClientFrame(b)
			if len(payload) != 2 || binary.BigEndian.Uint16(payload) != 1000 {
				t.Fatal("timeout close code")
			}
			if elapsed := time.Since(start); err != nil || op != 8 || elapsed < want-time.Second || elapsed > want+5*time.Second {
				t.Fatal("session timeout", elapsed)
			}
			awaitSignal(t, session.done, "session close")
		})
	}
}

func TestRealtimeTerminalRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(4 * time.Second))
	f := &fakeTerminal{open: func(context.Context, string, int, int) (terminalStream, string, error) { return a, "", nil }}
	r := newRealtimeClient(f)
	in := pipeDial(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	r.setTarget(realtimeTarget{url: "wss://example.test", uid: testAgentUID, token: testToken, epoch: 1, agentID: 17, key: testToken})
	c := receiveDial(t, in)
	welcomeClient(t, c, testToken)
	e := openMessage(otherSID, relayGrant(17, time.Now().Unix()+120))
	serverMessage(t, c, e.Type, e.ID, "", e.Data)
	if ack := readEnvelope(t, c, "term_open_ack"); ack.Ref != thirdSID || !bytes.Contains(ack.Data, []byte(`"accepted":true`)) {
		t.Fatal("open ack")
	}
	serverMessage(t, c, "term_in", "", "", map[string]string{"sid": otherSID, "data": "eA=="})
	frame := make([]byte, 5)
	if _, err := io.ReadFull(b, frame); err != nil || !bytes.Equal(frame, []byte{1, 0, 0, 1, 'x'}) {
		t.Fatal("input")
	}
	b.Write([]byte{17, 0, 0, 1, 'y'})
	if out := readEnvelope(t, c, "term_out"); !bytes.Contains(out.Data, []byte("eQ==")) {
		t.Fatal("output")
	}
	r.SetTarget("", "", "", 2)
	if _, err := io.ReadFull(b, frame); err != nil || !bytes.Equal(frame, []byte{3, 0, 0, 1, 2}) {
		t.Fatal("helper did not see socket loss")
	}
	if op, _, _, err := readClientFrame(c); err != nil || op != 8 {
		t.Fatal("withdrawal did not disconnect")
	}
}

func TestRealtimeBeforeWelcome(t *testing.T) {
	for _, code := range []int{4401, 4409} {
		ctx, cancel := context.WithCancel(context.Background())
		r := newRealtimeClient(nil)
		in := pipeDial(t, r)
		go r.Run(ctx)
		r.SetTarget("wss://example.test/agent", testAgentUID, testToken, 1)
		c := receiveDial(t, in)
		hello := readEnvelope(t, c, "hello")
		serverMessage(t, c, "error", "", hello.ID, map[string]string{"code": "not_authenticated"})
		want := binary.BigEndian.AppendUint16(nil, uint16(code))
		if _, err := c.Write(testFrame(136, want)); err != nil {
			cancel()
			t.Fatal("closed before server close")
		}
		if op, p, _, err := readClientFrame(c); err != nil || op != 8 || !bytes.Equal(p, want) {
			cancel()
			t.Fatal("missed close", code)
		}
		r.SetTarget("wss://example.test/changed", testAgentUID, testToken, 1)
		select {
		case <-in:
			cancel()
			t.Fatal("retried before epoch change")
		case <-time.After(50 * time.Millisecond):
		}
		r.SetTarget("wss://example.test/agent", testAgentUID, strings.Repeat("c", 64), 2)
		c = receiveDial(t, in)
		hello = readEnvelope(t, c, "hello")
		serverMessage(t, c, "set_metrics_interval", "", "", map[string]int{"seconds": 10})
		serverMessage(t, c, "welcome", "", hello.ID, struct{}{})
		serverMessage(t, c, "ping", testAgentUID, "", nil)
		if readEnvelope(t, c, "pong").Ref != testAgentUID {
			cancel()
			t.Fatal("welcome after settings")
		}
		cancel()
		c.Close()
	}
}
