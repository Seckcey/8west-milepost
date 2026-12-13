package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"sync"
	"time"
)

func helloCredential(token, uid string) string {
	digest := sha256.Sum256([]byte(token))
	return helloFromDigest(digest[:], uid)
}
func helloFromDigest(digest []byte, uid string) string {
	mac := hmac.New(sha256.New, digest)
	mac.Write([]byte("milepost-rt-hello-v1|" + uid))
	return hex.EncodeToString(mac.Sum(nil))
}

type envelope struct {
	Type string          `json:"t"`
	ID   string          `json:"id"`
	Ref  string          `json:"ref"`
	Data json.RawMessage `json:"d"`
}

func message(kind, ref string, body any) envelope {
	data, _ := json.Marshal(body)
	e := envelope{Type: kind, Ref: ref, Data: data}
	switch kind {
	case "hello", "cmd_ack", "term_open_ack", "bye":
		e.ID, _ = newUUIDv4()
	}
	return e
}

func (e envelope) encode() []byte {
	var id, ref any
	if e.ID != "" {
		id = e.ID
	}
	if e.Ref != "" {
		ref = e.Ref
	}
	b, _ := json.Marshal(map[string]any{"t": e.Type, "id": id, "ref": ref, "ts": time.Now().Unix(), "d": e.Data})
	return b
}

type realtimeTarget struct {
	url, uid, token, key string
	epoch, agentID       uint64
}
type realtimeClient struct {
	mu     sync.Mutex
	target realtimeTarget
	wake   chan struct{}
	dial   func(context.Context, string) (*wsConn, error)
	helper terminalHelper
	boot   int64
}

func newRealtimeClient(helper terminalHelper) *realtimeClient {
	boot := time.Now().Unix()
	if uptime, ok := newLinuxInventoryCollector().uptimeSeconds(); ok && uptime < uint64(boot) {
		boot -= int64(uptime)
	}
	return &realtimeClient{wake: make(chan struct{}, 1), dial: dialRealtime, helper: helper, boot: boot}
}
func (r *realtimeClient) SetTarget(url, uid, token string, epoch uint64) {
	r.setTarget(realtimeTarget{url: url, uid: uid, token: token, epoch: epoch})
}
func (r *realtimeClient) setTarget(target realtimeTarget) {
	if !validRealtimeURL(target.url) || !validUUID(target.uid) || !validBearerToken(target.token) {
		target = realtimeTarget{epoch: target.epoch}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if target.epoch < r.target.epoch || r.target == target {
		return
	}
	r.target = target
	select {
	case r.wake <- struct{}{}:
	default:
	}
}
func (r *realtimeClient) current() realtimeTarget {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.target
}

func retryWindow(failures int) time.Duration {
	if failures >= 10 {
		return 300 * time.Second
	}
	return min(5*time.Second<<max(failures-1, 0), 60*time.Second)
}

type attemptResult struct {
	code    int
	healthy bool
}

var errTargetChanged = errors.New("real-time credentials changed")

func (r *realtimeClient) Run(ctx context.Context) {
	failures := 0
	var blockedUntil time.Time
	var blockedEpoch uint64
	for ctx.Err() == nil {
		// A wake for an already observed target must not skip the next backoff.
		select {
		case <-r.wake:
		default:
		}
		target := r.current()
		if target.url == "" {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
				continue
			}
		}
		if blockedEpoch == target.epoch && time.Now().Before(blockedUntil) {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
				continue
			case <-time.After(time.Until(blockedUntil)):
			}
		}
		attemptCtx, stop := context.WithCancelCause(ctx)
		done := make(chan attemptResult, 1)
		go func() { done <- r.attempt(attemptCtx, target) }()
		var result attemptResult
		running := true
		for running {
			select {
			case <-ctx.Done():
				stop(ctx.Err())
				<-done
				return
			case <-r.wake:
				if r.current() != target {
					stop(errTargetChanged)
					<-done
					running = false
				}
			case result = <-done:
				running = false
			}
		}
		stop(nil)
		if target != r.current() {
			failures = 0
			continue
		}
		if result.healthy {
			failures = 0
		}
		if result.code == 4401 {
			blockedEpoch, blockedUntil = target.epoch, time.Now().Add(time.Hour)
			continue
		}
		if result.code == 4409 {
			for r.current() == target {
				select {
				case <-ctx.Done():
					return
				case <-r.wake:
				}
			}
			continue
		}
		failures++
		window := retryWindow(failures)
		if n, err := rand.Int(rand.Reader, big.NewInt(int64(window))); err == nil {
			window = time.Duration(n.Int64())
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-time.After(window):
		}
	}
}

func (r *realtimeClient) attempt(ctx context.Context, target realtimeTarget) (result attemptResult) {
	defer func() {
		if recover() != nil {
			log.Print("real-time attempt failed")
			result = attemptResult{}
		}
	}()
	c, err := r.dial(ctx, target.url)
	if err != nil {
		return result
	}
	defer c.rw.Close()
	s := newRealtimeSession(c)
	return s.run(ctx, target, r.boot, r.helper)
}

type realtimeWrite struct {
	op      byte
	data    []byte
	receipt chan error
}

type realtimeSession struct {
	c                *wsConn
	priority, output chan realtimeWrite
	done             chan struct{}
}

func newRealtimeSession(c *wsConn) *realtimeSession {
	return &realtimeSession{c: c, priority: make(chan realtimeWrite, 32), output: make(chan realtimeWrite), done: make(chan struct{})}
}

func (s *realtimeSession) send(e envelope) bool {
	w := realtimeWrite{op: 1, data: e.encode()}
	if e.Type != "term_out" {
		select {
		case <-s.done:
			return false
		case s.priority <- w:
			return true
		default:
			s.c.rw.Close()
			return false
		}
	}
	// Keep back-pressure on the helper and finish output before term_close.
	w.receipt = make(chan error, 1)
	select {
	case <-s.done:
		return false
	case s.output <- w:
	}
	select {
	case <-s.done:
		return false
	case err := <-w.receipt:
		return err == nil
	}
}

func (s *realtimeSession) writer() {
	defer close(s.done)
	defer s.c.rw.Close()
	defer func() {
		if recover() != nil {
			log.Print("real-time writer failed")
		}
	}()
	for {
		var w realtimeWrite
		select {
		case w = <-s.priority:
		default:
			select {
			case w = <-s.priority:
			case w = <-s.output:
			}
		}
		err := s.c.writeFrame(w.op, w.data)
		if w.receipt != nil {
			w.receipt <- err
		}
		if err != nil || w.op == 8 {
			return
		}
	}
}

func (s *realtimeSession) finish(code int, echo []byte) {
	if echo == nil {
		echo = binary.BigEndian.AppendUint16(nil, uint16(code))
	}
	select {
	case s.priority <- realtimeWrite{op: 8, data: echo}:
	default:
		s.c.rw.Close()
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
		s.c.rw.Close()
	}
}

func (s *realtimeSession) run(ctx context.Context, target realtimeTarget, boot int64, helper terminalHelper) (result attemptResult) {
	hello := message("hello", "", map[string]any{"agent_uid": target.uid, "agent_version": agentVersion, "rt_cred": helloCredential(target.token, target.uid), "caps": []string{"term"}, "boot_ts": boot})
	if hello.ID == "" {
		return result
	}
	s.send(hello)
	go s.writer()
	var echo []byte
	var connected time.Time
	defer func() {
		result.healthy = !connected.IsZero() && time.Since(connected) >= 60*time.Second
		if result.code == 0 {
			result.code = 1011
		}
		s.finish(result.code, echo)
	}()
	frames := make(chan envelope)
	activity := make(chan struct{}, 1)
	stopped := make(chan struct{})
	defer close(stopped)
	s.c.activity = func() {
		select {
		case activity <- struct{}{}:
		default:
		}
	}
	s.c.pong = func(p []byte) error {
		select {
		case s.priority <- realtimeWrite{op: 10, data: p}:
			return nil
		default:
			return errRealtime
		}
	}
	go func() {
		defer close(frames)
		defer func() {
			if recover() != nil {
				log.Print("real-time reader failed")
			}
		}()
		for {
			raw, err := s.c.ReadMessage()
			if err != nil {
				return
			}
			var e envelope
			if json.Unmarshal(raw, &e) != nil || e.Type == "" || len(e.ID) > 128 || len(e.Ref) > 128 {
				s.c.code = 1002
				return
			}
			select {
			case frames <- e:
			case <-stopped:
				return
			}
		}
	}()
	welcome := time.NewTimer(10 * time.Second)
	silence := time.NewTimer(45 * time.Second)
	relay := newTerminalRelay(helper, target.agentID, target.key, s.send)
	defer relay.CloseAll("socket_lost")
	defer welcome.Stop()
	defer silence.Stop()
	for {
		select {
		case <-ctx.Done():
			if !errors.Is(context.Cause(ctx), errTargetChanged) && !connected.IsZero() {
				s.send(message("bye", "", struct{}{}))
			}
			result.code = 1000
			return result
		case <-s.done:
			return result
		case <-welcome.C:
			return result
		case <-silence.C:
			return result
		case <-activity:
			if !silence.Stop() {
				select {
				case <-silence.C:
				default:
				}
			}
			silence.Reset(45 * time.Second)
		case e, ok := <-frames:
			if !ok {
				result.code = s.c.code
				echo = s.c.echo
				return result
			}
			if connected.IsZero() {
				if e.Type != "welcome" || e.Ref != hello.ID {
					result.code = 1002
					return result
				}
				connected = time.Now()
				welcome.Stop()
				continue
			}
			switch e.Type {
			case "ping":
				s.send(message("pong", e.ID, struct{}{}))
			case "term_open":
				relay.HandleOpen(e)
			case "term_in":
				relay.HandleIn(e)
			case "term_resize":
				relay.HandleResize(e)
			case "term_close":
				relay.HandleClose(e)
			case "command":
				var body struct {
					JobID json.RawMessage `json:"job_id"`
				}
				if json.Unmarshal(e.Data, &body) != nil || len(body.JobID) > 130 {
					body.JobID = nil
				}
				s.send(message("cmd_ack", e.ID, map[string]any{"accepted": false, "reason": "unsupported", "job_id": body.JobID}))
			}
		}
	}
}
