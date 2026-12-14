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
	clock, pending                                                bool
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
		req.peerUID = agentUID
		reply = handleTerminalBind(req)
	case "terminal_bind_commit":
		reply = handleTerminalBindCommit(req.Token)
	default:
		reply.Reason = "error"
	}
	_ = json.NewEncoder(conn).Encode(reply)
}

func (c terminalChecks) status(b terminalBinding) terminalStatus {
	s := terminalStatus{Version: helperVersion, AgentUID: b.AgentUID, Bound: b.bound(), BindPending: c.pending}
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
	case c.clock:
		s.Reason = "clock"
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
		clk := m.ensureClock()
		if clk.recover(time.Time{}) == nil {
			m.ledger = clk
		}
	}
	return m.swept
}

func (m *terminalManager) ensureClock() *terminalLedger {
	if m.ledger != nil {
		m.clock = m.ledger
	}
	if m.clock == nil {
		m.clock = newProductionLedger(ledgerPath)
	}
	return m.clock
}

func updateActive() bool {
	_, err := os.Lstat(transactionPath)
	return !os.IsNotExist(err)
}

type terminalRuntime struct {
	now   func() time.Time
	ready func() bool
	read  func() (terminalChecks, terminalBinding, ed25519.PublicKey)
	start func(string, terminalSize, time.Time, func(*net.UnixConn, terminalSize) bool) (*net.UnixConn, *os.File, error)
	stop  func(string, time.Time) bool
	sleep func(time.Duration)
}

func terminalSystem() terminalRuntime {
	return terminalRuntime{now: time.Now, ready: terminalUnitReady, read: readTerminalAccess, start: startTerminalUnit, stop: stopTerminalUnits, sleep: time.Sleep}
}

func readTerminalAccess() (terminalChecks, terminalBinding, ed25519.PublicKey) {
	c := terminalChecks{update: updateActive()}
	policy, err := loadTerminalPolicy(terminalPolicyPath)
	c.policy, c.policyErr = policy, err != nil
	key, err := loadUpdatePublicKey()
	c.trust = err == nil
	shell, _ := terminalShell()
	c.shell = shell != ""
	binding, _, err := loadTerminalBinding()
	pending, pendingErr := readTerminalPending(terminalFiles.pending)
	c.pending = pending.Token != ""
	c.storage = err == nil && pendingErr == nil
	return c, binding, key
}

func (m *terminalManager) inspect(host terminalRuntime, ready bool) (terminalStatus, ed25519.PublicKey) {
	c, binding, key := host.read()
	c.unit = m.supported && ready
	c.swept = m.swept && m.cleaning == 0
	if c.storage {
		c.storage = false
		m.checkLedger(&c, host.now())
	}
	return c.status(binding), key
}

func (m *terminalManager) checkLedger(c *terminalChecks, now time.Time) {
	if m.swept && m.ledger == nil && m.slots == 0 {
		clk := m.ensureClock()
		if clk.recover(now) == nil {
			m.ledger = clk
		}
	}
	if m.ledger != nil {
		m.clock = m.ledger
		ahead, err := m.ledger.clockAhead(now)
		c.storage, c.clock = err == nil, ahead
	}
}

func (m *terminalManager) Status() terminalStatus {
	host := terminalSystem()
	ready := host.ready()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, _ := m.inspect(host, ready)
	return s
}

func (m *terminalManager) Tick() {
	m.mu.Lock()
	if m.swept && m.ledger == nil && m.slots == 0 {
		clk := m.ensureClock()
		if clk.recover(time.Time{}) == nil {
			m.ledger = clk
		}
	}
	l := m.ledger
	clk := m.ensureClock()
	m.mu.Unlock()
	if l != nil {
		_ = l.Tick()
		return
	}
	_ = clk.TickClock()
}

func (m *terminalManager) Shutdown() {
	m.mu.Lock()
	l := m.ledger
	clk := m.ensureClock()
	m.mu.Unlock()
	if l != nil {
		_ = l.Tick()
		return
	}
	_ = clk.TickClock()
}

func (m *terminalManager) admit(g termwire.Grant, host terminalRuntime) (*terminalSlot, string) {
	m.mu.Lock()
	full := m.slots >= terminalLimit
	m.mu.Unlock()
	if full {
		return nil, "busy"
	}
	ready := host.ready()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slots >= terminalLimit {
		return nil, "busy"
	}
	s, key := m.inspect(host, ready)
	if !s.Ready {
		return nil, "unsupported"
	}
	now := host.now()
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
	m.open(conn, req, terminalSystem())
}

func (m *terminalManager) open(conn *net.UnixConn, req terminalRequest, host terminalRuntime) {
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
	slot, reason := m.admit(g, host)
	if slot == nil {
		<-m.openings
		_ = reply.Encode(terminalResponse{Reason: reason})
		return
	}

	// Recheck after PID 1 starts the runner, before authorizing the shell.
	authorize := func(c *net.UnixConn, size terminalSize) bool {
		// The binding is atomically replaced. A concurrent rotation cannot veto a spent grant.
		checks, b, key := host.read()
		if !b.bound() || checks.update || checks.policyErr || !checks.policy || !checks.trust || !checks.shell || !slot.ledger.reserved(g, host.now()) {
			return false
		}
		return verifyTerminalGrant(g, key, b.AgentID, host.now()) == nil && terminalPeerWaiting(conn) && sendTerminalSize(c, size)
	}
	until := time.Now().Add(5 * time.Second)
	if deadline.Before(until) {
		until = deadline
	}
	runner, master, err := host.start(slot.instance, normalizedSize(req.Cols, req.Rows), until, authorize)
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
		confirmed := host.stop(terminalUnitPrefix+slot.instance+".service", time.Now().Add(10*time.Second))
		if m.stopped(slot, end.reason, end.exit, confirmed) {
			return
		}
		host.sleep(30 * time.Second)
	}
}
