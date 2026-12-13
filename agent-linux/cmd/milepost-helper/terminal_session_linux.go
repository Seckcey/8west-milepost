package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

type terminalChecks struct {
	policy, policyErr, update, unit, swept, storage, trust, shell bool
}

func (m *terminalManager) dispatch(conn *net.UnixConn, req terminalRequest, agentUID uint32) {
	if req.Action == "terminal_open" {
		m.Open(conn, req)
		return
	}
	var reply terminalResponse
	switch req.Action {
	case "terminal_status":
		status := m.Status()
		reply = terminalResponse{OK: true, Terminal: &status}
	case "terminal_bind":
		reply = handleTerminalBind(req, agentUID)
	case "terminal_bind_commit":
		reply = handleTerminalBindCommit()
	default:
		reply.Reason = "error"
	}
	_ = json.NewEncoder(conn).Encode(reply)
}

func (c terminalChecks) status(b terminalBinding, now time.Time) terminalStatus {
	s := terminalStatus{Version: helperVersion, AgentUID: b.AgentUID, Bound: b.bound(), BindPending: b.pending(now)}
	if s.Bound {
		s.AgentID = b.AgentID
	}
	switch {
	case c.policyErr:
		s.Reason = "policy_invalid"
	case !c.policy:
		s.Reason = "policy_off"
	case c.update:
		s.Reason = "update_active"
	case !c.unit:
		s.Reason = "no_unit"
	case !c.swept:
		s.Reason = "cleanup_pending"
	case !c.storage:
		s.Reason = "storage"
	case !s.Bound:
		s.Reason = "unbound"
	case !c.trust:
		s.Reason = "no_trust_key"
	case !c.shell:
		s.Reason = "no_shell"
	default:
		s.Ready = true
	}
	return s
}

func (m *terminalManager) Sweep(timeout time.Duration) bool {
	m.mu.Lock()
	if m.swept {
		m.mu.Unlock()
		return true
	}
	m.mu.Unlock()
	deadline := time.Now().Add(timeout)
	dirOK := prepareTerminalDirectory()
	version, err := terminalSystemctl(deadline, "show", "--property=Version", "--value")
	supported := err == nil && supportedSystemd(version)
	clean := stopTerminalUnits(terminalUnitPrefix+"*.service", deadline)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.supported = supported
	m.swept = clean && dirOK && supported
	if m.swept {
		m.ledger, _ = openTerminalLedger(ledgerPath, time.Now())
	}
	return m.swept
}

func updateActive() bool {
	_, err := os.Lstat(transactionPath)
	return !os.IsNotExist(err)
}

func (m *terminalManager) inspect() (terminalStatus, ed25519.PublicKey) {
	c := terminalChecks{update: updateActive(), unit: m.supported && terminalUnitReady(), swept: m.swept && m.cleaning == 0}
	policy, err := loadTerminalPolicy(terminalPolicyPath)
	c.policy, c.policyErr = policy, err != nil
	key, err := loadUpdatePublicKey()
	c.trust = err == nil
	shell, _ := terminalShell()
	c.shell = shell != ""
	now := time.Now()
	if m.swept && m.ledger == nil && m.slots == 0 {
		m.ledger, _ = openTerminalLedger(ledgerPath, now)
	}
	binding, _, err := loadTerminalBinding()
	if err != nil {
		binding = terminalBinding{}
	}
	c.storage = err == nil && m.ledger != nil && m.ledger.update(now, nil) == nil
	return c.status(binding, now), key
}

func (m *terminalManager) Status() terminalStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, _ := m.inspect()
	return s
}

func (m *terminalManager) admit(g termwire.Grant) (*terminalSlot, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slots >= terminalLimit {
		return nil, "busy"
	}
	s, key := m.inspect()
	if !s.Ready {
		return nil, "unsupported"
	}
	now := time.Now()
	if verifyTerminalGrant(g, key, s.AgentID, now) != nil {
		return nil, "grant_invalid"
	}
	return m.reserve(g, now)
}

// A cancellation or pipelined input before the open reply cannot start a shell.
func terminalPeerWaiting(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	waiting := false
	err = raw.Control(func(fd uintptr) {
		var b [1]byte
		_, _, e := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		waiting = e == syscall.EAGAIN
	})
	return err == nil && waiting
}

func (m *terminalManager) Open(conn *net.UnixConn, req terminalRequest) {
	deadline := time.Now().Add(8 * time.Second)
	if conn.SetDeadline(deadline) != nil {
		return
	}
	reply := json.NewEncoder(conn)
	if !m.beginOpen() {
		_ = reply.Encode(terminalResponse{Reason: "busy"})
		return
	}
	g, err := termwire.ParseGrant(req.Grant)
	if err != nil {
		<-m.openings
		_ = reply.Encode(terminalResponse{Reason: "grant_invalid"})
		return
	}
	slot, reason := m.admit(g)
	if slot == nil {
		<-m.openings
		_ = reply.Encode(terminalResponse{Reason: reason})
		return
	}

	// Recheck after PID 1 starts the runner, before authorizing the shell.
	authorize := func(c *net.UnixConn, size terminalSize) bool {
		if !bindMu.TryLock() {
			return false
		}
		defer bindMu.Unlock()
		b, _, err := loadTerminalBinding()
		if err != nil || !b.bound() || updateActive() {
			return false
		}
		allow, err := loadTerminalPolicy(terminalPolicyPath)
		if err != nil || !allow || !slot.ledger.reserved(g, time.Now()) {
			return false
		}
		key, err := loadUpdatePublicKey()
		return err == nil && verifyTerminalGrant(g, key, b.AgentID, time.Now()) == nil && terminalPeerWaiting(conn) && sendTerminalSize(c, size)
	}
	until := time.Now().Add(5 * time.Second)
	if deadline.Before(until) {
		until = deadline
	}
	runner, master, err := startTerminalUnit(slot.instance, normalizedSize(req.Cols, req.Rows), until, authorize)
	<-m.openings
	end := terminalEnd{reason: "conpty_failed"}
	if err != nil {
		_ = reply.Encode(terminalResponse{Reason: "conpty_failed"})
	} else {
		end.reason = "socket_lost"
		if reply.Encode(terminalResponse{OK: true}) == nil && conn.SetDeadline(time.Time{}) == nil {
			end = streamTerminal(conn, runner, master, slot.started)
		}
		master.Close()
		runner.Close()
	}
	conn.Close()
	for {
		confirmed := stopTerminalUnits(terminalUnitPrefix+slot.instance+".service", time.Now().Add(10*time.Second))
		if m.stopped(slot, end.reason, end.exit, confirmed) {
			return
		}
		time.Sleep(30 * time.Second)
	}
}
