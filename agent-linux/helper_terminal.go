package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

type terminalStatus struct {
	Available   bool   `json:"-"`
	Version     string `json:"version"`
	Bound       bool   `json:"bound"`
	AgentUID    string `json:"agent_uid"`
	AgentID     uint64 `json:"agent_id"`
	BindPending bool   `json:"bind_pending"`
	Ready       bool   `json:"ready"`
	Reason      string `json:"reason"`
}

type bindRequest struct {
	AgentUID string `json:"agent_uid"`
	Bearer   string `json:"bearer"`
	Recover  bool   `json:"recover"`
}

type bindResult struct {
	Token   string
	AgentID uint64
	Bound   bool
	Reason  string
}

type terminalStream interface{ net.Conn }

type terminalHelper interface {
	TerminalStatus(context.Context) terminalStatus
	Bind(context.Context, bindRequest) (bindResult, error)
	BindCommit(context.Context, string) error
	Open(context.Context, string, int, int) (terminalStream, string, error)
}

type terminalClient struct {
	dial func(context.Context) (net.Conn, error)
}
type terminalReply struct {
	OK       bool            `json:"ok"`
	Reason   string          `json:"reason"`
	Terminal *terminalStatus `json:"terminal"`
	Token    string          `json:"token"`
	AgentID  *uint64         `json:"agent_id"`
	Bound    *bool           `json:"bound"`
}

var errTerminalHelper = errors.New("terminal helper unavailable")

type bufferedTerminal struct {
	net.Conn
	reader *bufio.Reader
}

func (s *bufferedTerminal) Read(p []byte) (int, error) { return s.reader.Read(p) }

func (c *terminalClient) exchange(ctx context.Context, req any, timeout time.Duration, stream bool) (terminalReply, terminalStream, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fail := terminalReply{}
	conn, err := c.dial(ctx)
	if err != nil {
		return fail, nil, errTerminalHelper
	}
	keep := false
	defer func() {
		if !keep {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil || json.NewEncoder(conn).Encode(req) != nil {
		return fail, nil, errTerminalHelper
	}
	reader := bufio.NewReaderSize(conn, 4096)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return fail, nil, errTerminalHelper
	}
	var reply terminalReply
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&reply) != nil || dec.Decode(new(any)) != io.EOF || reply.OK != (reply.Reason == "") || (!reply.OK && reply.Token != "") {
		return fail, nil, errTerminalHelper
	}
	if stream && reply.OK {
		if !stop() || ctx.Err() != nil || conn.SetDeadline(time.Time{}) != nil {
			return fail, nil, errTerminalHelper
		}
		keep = true
		return reply, &bufferedTerminal{conn, reader}, nil
	}
	return reply, nil, nil
}

func (c *terminalClient) TerminalStatus(ctx context.Context) terminalStatus {
	r, _, err := c.exchange(ctx, map[string]string{"action": "terminal_status"}, helperCapabilityProbeTimeout, false)
	if err != nil || !r.OK || r.Terminal == nil || r.Terminal.Version == "" {
		return terminalStatus{}
	}
	s := *r.Terminal
	if s.Bound && (!validUUID(s.AgentUID) || s.AgentID == 0 || s.AgentID > termwire.MaxID) || s.Ready && (!s.Bound || s.Reason != "") {
		return terminalStatus{}
	}
	s.Available = true
	return s
}
func (c *terminalClient) Bind(ctx context.Context, req bindRequest) (bindResult, error) {
	r, _, err := c.exchange(ctx, struct {
		Action string `json:"action"`
		bindRequest
	}{"terminal_bind", req}, 18*time.Second, false)
	if err != nil {
		return bindResult{}, err
	}
	if !r.OK {
		switch r.Reason {
		case "refused", "unavailable", "busy", "uid_mismatch", "paced", "none_pending":
			return bindResult{Reason: r.Reason}, nil
		}
		return bindResult{}, errTerminalHelper
	}
	if !validBearerToken(r.Token) || r.Bound == nil || r.AgentID == nil || *r.AgentID > termwire.MaxID || *r.Bound != (*r.AgentID != 0) {
		return bindResult{}, errTerminalHelper
	}
	return bindResult{Token: r.Token, Bound: *r.Bound, AgentID: *r.AgentID}, nil
}
func (c *terminalClient) BindCommit(ctx context.Context, token string) error {
	if !validBearerToken(token) {
		return errTerminalHelper
	}
	r, _, err := c.exchange(ctx, map[string]string{"action": "terminal_bind_commit", "token": token}, 2*time.Second, false)
	if err != nil || !r.OK {
		return errTerminalHelper
	}
	return nil
}
func (c *terminalClient) Open(ctx context.Context, grant string, cols, rows int) (terminalStream, string, error) {
	r, s, err := c.exchange(ctx, map[string]any{"action": "terminal_open", "grant": grant, "cols": cols, "rows": rows}, 8*time.Second, true)
	if err != nil {
		return nil, "error", err
	}
	switch r.Reason {
	case "", "unsupported", "grant_invalid", "busy", "conpty_failed", "error":
		return s, r.Reason, nil
	}
	return nil, "error", errTerminalHelper
}
