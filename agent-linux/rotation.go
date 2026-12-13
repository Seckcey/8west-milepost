package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

var errAuthPending = errors.New("credential recovery pending")

type credentialGate struct {
	mu        sync.RWMutex
	snapshot  credentialSnapshot
	exchanges *sync.WaitGroup
	rotate    sync.Mutex
	pending   atomic.Bool
	rejected  chan credentialSnapshot
}

func newCredentialGate(c credentialSnapshot) *credentialGate {
	return &credentialGate{snapshot: c, exchanges: new(sync.WaitGroup)}
}

func (g *credentialGate) Current() credentialSnapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.snapshot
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
	g.mu.Unlock()
	return nil
}

type rotationResult struct {
	reason                                  string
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
			timeout := 18 * time.Second
			if recovering {
				timeout = 2 * time.Second
			}
			bindCtx, cancel := context.WithTimeout(ctx, timeout)
			reply, err := r.terminal.Bind(bindCtx, bindRequest{state.AgentUID, state.Token, recovering})
			cancel()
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

func (r *agentRunner) finishRotation(ctx context.Context, result rotationResult) error {
	r.rotating = false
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
		r.follow = time.After(5 * time.Second)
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
