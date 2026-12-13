package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func terminalMAC(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func ackProof(key []byte, nonce string) string {
	return hex.EncodeToString(terminalMAC(key, "ack.v2."+nonce+".system.0."))
}

type terminalRelay struct {
	helper   terminalHelper
	agentID  uint64
	key      []byte
	send     func(envelope) bool
	mu       sync.Mutex
	sessions map[string]*relaySession
	closed   bool
}

type relayInput struct {
	kind byte
	data []byte
}
type relaySession struct {
	sid     string
	cancel  context.CancelFunc
	stream  terminalStream
	input   chan relayInput
	close   chan byte
	done    chan struct{}
	closing bool
}

func newTerminalRelay(h terminalHelper, id uint64, key string, send func(envelope) bool) *terminalRelay {
	var raw []byte
	if validBearerToken(key) {
		raw, _ = hex.DecodeString(key)
	}
	return &terminalRelay{helper: h, agentID: id, key: raw, send: send, sessions: make(map[string]*relaySession)}
}

func terminalDimensions(cols, rows int) (int, int) {
	if cols < 1 || cols > 512 || rows < 1 || rows > 512 {
		return 80, 24
	}
	return cols, rows
}

func (t *terminalRelay) refuse(ref, sid, reason string) {
	switch reason {
	case "unsupported", "grant_invalid", "busy", "conpty_failed":
	default:
		reason = "error"
	}
	t.send(message("term_open_ack", ref, map[string]any{"sid": sid, "accepted": false, "reason": reason}))
}

func (t *terminalRelay) HandleOpen(e envelope) {
	var d struct {
		SID, Grant string
		Cols, Rows int
	}
	if json.Unmarshal(e.Data, &d) != nil || !validUUID(d.SID) || !validUUID(e.ID) {
		return
	}
	if t.helper == nil || len(t.key) != 32 || t.agentID == 0 {
		t.refuse(e.ID, d.SID, "unsupported")
		return
	}
	g, err := termwire.ParseGrant(d.Grant)
	now := time.Now().Unix()
	mac, _ := hex.DecodeString(g.MAC)
	if err != nil || g.AgentID != t.agentID || g.Exp <= now || g.Exp > now+150 || !hmac.Equal(mac, terminalMAC(t.key, g.Payload)) {
		t.refuse(e.ID, d.SID, "grant_invalid")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	if len(t.sessions) >= 2 || t.sessions[d.SID] != nil {
		t.refuse(e.ID, d.SID, "busy")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	s := &relaySession{sid: d.SID, cancel: cancel, input: make(chan relayInput, 16), close: make(chan byte, 1), done: make(chan struct{})}
	t.sessions[s.sid] = s
	cols, rows := terminalDimensions(d.Cols, d.Rows)
	go t.open(ctx, s, e.ID, g.Nonce, d.Grant, cols, rows)
}

func (t *terminalRelay) open(ctx context.Context, s *relaySession, ref, nonce, grant string, cols, rows int) {
	defer func() {
		if recover() != nil {
			log.Print("terminal stream failed")
		}
		s.cancel()
		close(s.done)
		t.mu.Lock()
		delete(t.sessions, s.sid)
		t.mu.Unlock()
	}()
	conn, reason, err := t.helper.Open(ctx, grant, cols, rows)
	if conn != nil {
		defer conn.Close()
	}
	if !t.acknowledge(ctx, s, conn, ref, nonce, reason, err) {
		return
	}
	go s.writeInput(conn)
	end := map[string]any{"sid": s.sid, "reason": "error"}
	for {
		kind, p, err := termwire.ReadFrame(conn)
		if err != nil {
			break
		}
		if kind == termwire.End {
			end["reason"] = [...]string{"", "shell_exited", "idle", "max_age", "error", "user_close"}[p[0]]
			if p[0] == 1 {
				end["exit_code"] = int32(binary.BigEndian.Uint32(p[1:]))
			}
			break
		}
		if kind != termwire.Output {
			break
		}
		if !t.send(message("term_out", "", map[string]string{"sid": s.sid, "data": base64.StdEncoding.EncodeToString(p)})) {
			return
		}
	}
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if !closed {
		t.send(message("term_close", "", end))
	}
}

func (t *terminalRelay) acknowledge(ctx context.Context, s *relaySession, conn terminalStream, ref, nonce, reason string, err error) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || s.closing {
		return false
	}
	if err != nil || conn == nil || reason != "" || ctx.Err() != nil {
		t.refuse(ref, s.sid, reason)
		return false
	}
	s.stream = conn
	s.cancel()
	return t.send(message("term_open_ack", ref, map[string]any{
		"sid": s.sid, "accepted": true, "mode": "system", "session": 0, "user": "", "proof": ackProof(t.key, nonce),
	}))
}

func (s *relaySession) writeInput(c terminalStream) {
	defer func() {
		if recover() != nil {
			c.Close()
			log.Print("terminal input failed")
		}
	}()
	for {
		var in relayInput
		select {
		case reason := <-s.close:
			in = relayInput{termwire.Close, []byte{reason}}
		default:
			select {
			case <-s.done:
				return
			case reason := <-s.close:
				in = relayInput{termwire.Close, []byte{reason}}
			case in = <-s.input:
			}
		}
		if c.SetWriteDeadline(time.Now().Add(30*time.Second)) != nil || termwire.WriteFrame(c, in.kind, in.data) != nil {
			c.Close()
			return
		}
		if in.kind == termwire.Close {
			return
		}
	}
}

// Called with the relay lock held. The timer also interrupts a stalled input write.
func (s *relaySession) stop(reason byte) {
	if s.closing {
		return
	}
	s.closing = true
	if s.stream == nil {
		s.cancel()
		return
	}
	s.close <- reason
	time.AfterFunc(10*time.Second, func() {
		select {
		case <-s.done:
		default:
			s.stream.Close()
		}
	})
}

func (t *terminalRelay) queue(sid string, in relayInput) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.sessions[sid]
	if s == nil || s.closing || s.stream == nil {
		return
	}
	if len(in.data) == 0 || len(in.data) > termwire.MaxFrame {
		s.stop(4)
		return
	}
	select {
	case s.input <- in:
	default:
		s.stop(4)
	}
}
func (t *terminalRelay) HandleIn(e envelope) {
	var d struct{ SID, Data string }
	if json.Unmarshal(e.Data, &d) != nil {
		return
	}
	var p []byte
	if len(d.Data) <= base64.StdEncoding.EncodedLen(termwire.MaxFrame) {
		raw, err := base64.StdEncoding.Strict().DecodeString(d.Data)
		if err == nil && base64.StdEncoding.EncodeToString(raw) == d.Data {
			p = raw
		}
	}
	t.queue(d.SID, relayInput{termwire.Input, p})
}
func (t *terminalRelay) HandleResize(e envelope) {
	var d struct {
		SID        string
		Cols, Rows int
	}
	if json.Unmarshal(e.Data, &d) != nil {
		return
	}
	cols, rows := terminalDimensions(d.Cols, d.Rows)
	b := binary.BigEndian.AppendUint16(nil, uint16(cols))
	t.queue(d.SID, relayInput{termwire.Resize, binary.BigEndian.AppendUint16(b, uint16(rows))})
}
func (t *terminalRelay) HandleClose(e envelope) {
	var d struct{ SID, Reason string }
	if json.Unmarshal(e.Data, &d) != nil {
		return
	}
	reason := byte(4)
	switch d.Reason {
	case "user_close":
		reason = 1
	case "socket_lost":
		reason = 2
	case "ack_invalid", "conpty_failed":
		reason = 3
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.sessions[d.SID]; s != nil {
		s.stop(reason)
	}
}
func (t *terminalRelay) CloseAll(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for _, s := range t.sessions {
		s.stop(2)
	}
}
