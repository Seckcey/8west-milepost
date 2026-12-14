package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var errAuthPending = errors.New("credential recovery pending")

const helperProbeMissLimit = 3

type credentialGate struct {
	mu          sync.RWMutex
	snapshot    credentialSnapshot
	unconfirmed bool
	probeMisses int
	exchanges   *sync.WaitGroup
	rotate      sync.Mutex
	helperMu    sync.Mutex
	pollMu      sync.Mutex
	pending     atomic.Bool
	rejected    chan credentialSnapshot
}

func newCredentialGate(c credentialSnapshot) *credentialGate {
	// A previous process may have saved the token before reporting capabilities.
	return &credentialGate{snapshot: c, unconfirmed: true, exchanges: new(sync.WaitGroup)}
}

func (g *credentialGate) Current() credentialSnapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.snapshot
}

func (g *credentialGate) jobsReady(c credentialSnapshot) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.snapshot == c && !g.unconfirmed
}

func (g *credentialGate) holdForProbeFailure(c credentialSnapshot) {
	// Let a bounded poll finish against the previous capabilities. Do not
	// wait for job execution, result delivery or an update download.
	g.pollMu.Lock()
	defer g.pollMu.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.snapshot == c && g.probeMisses < helperProbeMissLimit {
		g.unconfirmed = true
	}
}

func (g *credentialGate) confirmHeartbeat(c credentialSnapshot, helperOK bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.snapshot != c {
		return
	}
	if helperOK {
		g.probeMisses = 0
	} else {
		// Keep diagnostics available during a prolonged helper outage.
		g.probeMisses = min(g.probeMisses+1, helperProbeMissLimit)
	}
	g.unconfirmed = !helperOK && g.probeMisses < helperProbeMissLimit
}

func (g *credentialGate) Use(fn func(credentialSnapshot) error) error {
	g.mu.RLock()
	c, exchanges := g.snapshot, g.exchanges
	exchanges.Add(1)
	g.mu.RUnlock()
	defer exchanges.Done()
	if c.Token == "" {
		return errEnrollmentBlocked
	}
	err := fn(c)
	if errors.Is(err, errUnauthorized) && g.rejected != nil {
		select {
		case g.rejected <- c:
		default:
		}
		return errAuthPending
	}
	return err
}

func (g *credentialGate) Rotate(fn func() (string, error)) error {
	g.rotate.Lock()
	defer g.rotate.Unlock()
	// Only drain exchanges already in flight. Polls keep running during a bind.
	g.mu.Lock()
	prior := g.exchanges
	g.exchanges = new(sync.WaitGroup)
	g.mu.Unlock()
	prior.Wait()
	token, err := fn()
	if err != nil {
		return err
	}
	if !validBearerToken(token) {
		return errTerminalHelper
	}
	g.mu.Lock()
	g.snapshot = credentialSnapshot{token, g.snapshot.Epoch + 1}
	g.unconfirmed = true
	g.probeMisses = 0
	g.mu.Unlock()
	return nil
}

type rotationResult struct {
	reason                                  string
	helperError                             bool
	recovered, switched, committed, blocked bool
}

func (r *agentRunner) initGate() {
	if r.gate != nil {
		return
	}
	r.gate = newCredentialGate(r.currentCredential())
	r.gate.rejected = make(chan credentialSnapshot, 2)
	r.rotations = make(chan rotationResult, 1)
}

func (r *agentRunner) scheduleHeartbeat() {
	if r.follow == nil {
		r.follow = time.After(5 * time.Second)
	}
}

func (r *agentRunner) startRotation(ctx context.Context, recovering bool) {
	if r.terminal == nil || r.rotating || r.state.EnrollmentBlocked {
		return
	}
	r.initGate()
	r.rotating = true
	r.gate.pending.Store(true)
	state := r.state
	probe := heartbeatRequest{LastUser: r.lastUser, LocalIP: r.currentLocalIP(), AgentVersion: agentVersion}
	go func() {
		result := rotationResult{recovered: recovering}
		defer func() {
			if recover() != nil {
				result.reason = "unavailable"
			}
			r.rotations <- result
		}()
		err := r.gate.Rotate(func() (string, error) {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			reply, err := r.bind(ctx, bindRequest{state.AgentUID, state.Token, recovering})
			result.helperError = err != nil
			result.reason = reply.Reason
			if err != nil || !validBearerToken(reply.Token) || reply.Reason != "" {
				result.blocked = recovering && err == nil && reply.Reason == "none_pending"
				return "", errTerminalHelper
			}
			if recovering {
				// Probe independently. No key from the rejected epoch carries over.
				check := agentRunner{state: state, terminal: r.terminal, operations: r.operations}
				probe.Capabilities = check.capabilitiesForHeartbeat(ctx)
				if _, err = r.portal.heartbeat(ctx, reply.Token, probe); err != nil {
					result.blocked = errors.Is(err, errUnauthorized)
					return "", err
				}
			}
			state.Token = reply.Token
			if err := r.store.saveState(state); err != nil {
				return "", errTerminalHelper
			}
			return state.Token, nil
		})
		if err != nil {
			return
		}
		result.switched = true
		if r.realtime != nil {
			r.realtime.SetTarget("", "", "", r.gate.Current().Epoch)
		}
		commitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		result.committed = r.terminal.BindCommit(commitCtx, state.Token) == nil
	}()
}

func (r *agentRunner) bind(ctx context.Context, req bindRequest) (bindResult, error) {
	// Only the bind RPC competes with ordinary jobs for the helper's operation lock.
	r.gate.helperMu.Lock()
	defer r.gate.helperMu.Unlock()
	timeout := 18 * time.Second
	if req.Recover {
		timeout = 2 * time.Second
	}
	bindCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.terminal.Bind(bindCtx, req)
}

func (r *agentRunner) finishRotation(ctx context.Context, result rotationResult) error {
	r.rotating = false
	if result.recovered && result.helperError {
		r.nextRecovery = time.Now().Add(5 * time.Minute)
	}
	retryRecovery := r.authDuringBind && !result.recovered
	r.authDuringBind = false
	if result.blocked {
		return r.blockEnrollment()
	}
	if result.switched {
		c := r.gate.Current()
		r.state.Token, r.credentialEpoch = c.Token, c.Epoch
		r.terminalKey = ""
		r.terminalAgentID = 0
		r.gate.pending.Store(!result.committed)
		r.bindDelay = 0
		r.nextBind = time.Time{}
		r.nextRecovery = time.Time{}
		r.follow = time.After(0)
		return nil
	}
	if retryRecovery {
		r.startRotation(ctx, true)
		return errAuthPending
	}
	delay := 5 * time.Minute
	switch result.reason {
	case "refused", "uid_mismatch":
		r.bindDelay = min(24*time.Hour, max(time.Hour, r.bindDelay*2))
		delay = r.bindDelay
		r.gate.pending.Store(false)
	case "paced":
		r.gate.pending.Store(false)
	case "busy":
		r.gate.pending.Store(r.lastTerminal.BindPending)
	}
	r.nextBind = time.Now().Add(delay)
	return errTerminalHelper
}

func (r *agentRunner) recoverUnauthorized(ctx context.Context) error {
	if r.state.EnrollmentBlocked {
		return errEnrollmentBlocked
	}
	if r.terminal == nil {
		return r.blockEnrollment()
	}
	r.clearTerminal()
	r.cancelRunningInventory()
	if time.Now().Before(r.nextRecovery) {
		return errTerminalHelper
	}
	if r.rotating {
		r.authDuringBind = true
	} else {
		r.startRotation(ctx, true)
	}
	return errAuthPending
}

func (r *agentRunner) considerRotation(ctx context.Context, h heartbeatResponse) {
	s := r.lastTerminal
	if r.terminal == nil || !s.Available || r.rotating || r.once {
		return
	}
	if !s.BindPending {
		r.gate.pending.Store(false)
	}
	if (!s.Bound || s.BindPending || h.RotateToken) && !time.Now().Before(r.nextBind) {
		r.startRotation(ctx, false)
	}
}
