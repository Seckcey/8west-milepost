package main

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The portal stores only the rotation marker until the new token reports capabilities.
type rotatedJobPortal struct {
	fakePortal
	jobPortalFake
	next                      string
	expired, polls, manifests int
}

func newRotationJobs() (*agentRunner, *rotatedJobPortal) {
	p := &rotatedJobPortal{next: strings.Repeat("b", 64)}
	r := asyncRunner(nil, p)
	r.terminal = &fakeTerminal{}
	r.operations = &operationExecutor{helper: &helperFake{status: helperStatus{Available: true, Command: true, AgentUpdate: true}}}
	r.initGate()
	return r, p
}

func (p *rotatedJobPortal) heartbeat(_ context.Context, token string, h heartbeatRequest) (heartbeatResponse, error) {
	p.heartbeats++
	if token != p.next {
		return heartbeatResponse{}, errUnauthorized
	}
	if p.heartbeatErr == nil {
		p.lastHeartbeat = h
	}
	return heartbeatResponse{}, p.heartbeatErr
}

func (p *rotatedJobPortal) ready(token, capability string) bool {
	caps := p.lastHeartbeat.Capabilities
	return token == p.next && slices.Contains(caps, "native_jobs_linux") && slices.Contains(caps, capability)
}

func (p *rotatedJobPortal) pollJob(ctx context.Context, token string) (*jobEnvelope, error) {
	p.polls++
	if !p.ready(token, "native_command_linux") {
		p.expired += len(p.jobs)
		p.jobs = nil
		p.cancel()
		return nil, nil
	}
	return p.jobPortalFake.pollJob(ctx, token)
}

func (p *rotatedJobPortal) Execute(_ context.Context, job nativeJobPayload, token string) operationResult {
	if job.Operation == "agent_update" {
		p.manifests++
		if !p.ready(token, "native_update_linux") {
			return operationResult{Status: "error", ExitCode: 69, Output: "update manifest returned HTTP 403"}
		}
	}
	return operationResult{Status: "done"}
}

func switchJobCredential(t *testing.T, r *agentRunner, token string) {
	t.Helper()
	if err := r.gate.Rotate(func() (string, error) { return token, nil }); err != nil {
		t.Fatal(err)
	}
	if err := r.finishRotation(context.Background(), rotationResult{switched: true, committed: true}); err != nil {
		t.Fatal(err)
	}
}

func TestRotationHoldsUpdateUntilHeartbeat(t *testing.T) {
	ctx := context.Background()
	r, p := newRotationJobs()
	r.gate.pending.Store(true)
	m := newJobManager(p, p, "")
	waits := 0
	m.wait = func(context.Context, time.Duration) error {
		waits++
		switch waits {
		case 1:
			switchJobCredential(t, r, p.next)
		case 2:
			p.heartbeatErr = errors.New("unavailable")
			if !errors.Is(r.runHeartbeat(ctx), p.heartbeatErr) {
				t.Fatal("expected failed heartbeat")
			}
		case 3:
			p.heartbeatErr = nil
			if err := r.runHeartbeat(ctx); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("update did not resume")
		}
		return nil
	}
	got := m.executeJob(ctx, r.gate, opPayload("agent_update", "{}"))
	if got.Status != "done" || waits != 3 || p.manifests != 1 {
		t.Fatalf("held update: waits=%d manifests=%d result=%+v", waits, p.manifests, got)
	}
}

func TestRotationPreservesQueuedCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, p := newRotationJobs()
	p.jobs, p.cancel = []*jobEnvelope{testEnvelope("85", "command")}, cancel
	switchJobCredential(t, r, p.next)
	m := newJobManager(p, p, filepath.Join(t.TempDir(), "jobs.json"))
	m.wait = func(context.Context, time.Duration) error {
		if p.heartbeats != 0 {
			t.Fatal("poll did not resume")
		}
		return r.runHeartbeat(ctx)
	}
	err := m.run(ctx, r.gate)
	if !errors.Is(err, context.Canceled) || p.expired != 0 || p.polls != 1 || len(p.results) != 1 || p.results[0].Status != "done" {
		t.Fatalf("queued command: expired=%d polls=%d results=%v err=%v", p.expired, p.polls, p.results, err)
	}
}

func TestRotationHeartbeatDeadline(t *testing.T) {
	r, p := newRotationJobs()
	switchJobCredential(t, r, p.next)
	select {
	case <-r.follow:
	case <-time.After(time.Second):
		t.Fatal("rotation delayed the follow-up heartbeat")
	}
	r.gate.pending.Store(true)
	r.capabilitiesForHeartbeat(context.Background())
	if r.gate.pending.Load() {
		t.Fatal("expected a completed bind")
	}
	start := time.Unix(1000, 0)
	now := start
	e := &executorFake{result: operationResult{Status: "done"}}
	m := newJobManager(nil, e, "")
	m.now = func() time.Time { return now }
	m.wait = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
	got := m.executeJob(context.Background(), r.gate, opPayload("agent_update", "{}"))
	if e.calls != 0 || got.ExitCode != 75 || now.Sub(start) != 10*time.Minute {
		t.Fatalf("unconfirmed update: calls=%d exit=%d waited=%v", e.calls, got.ExitCode, now.Sub(start))
	}
}

func TestRotationHeartbeatUnauthorized(t *testing.T) {
	ctx := context.Background()
	r, p := newRotationJobs()
	switchJobCredential(t, r, p.next)
	p.heartbeatErr = errUnauthorized
	if !errors.Is(r.runHeartbeat(ctx), errAuthPending) || !r.rotating || !(<-r.rotations).recovered {
		t.Fatal("401 did not enter recovery")
	}
	if r.gate.jobsReady(r.currentCredential()) {
		t.Fatal("401 released jobs")
	}
}

func TestRotationConfirmationEpoch(t *testing.T) {
	r := asyncRunner(nil, &fakePortal{})
	r.initGate()
	g := r.gate
	if err := g.Rotate(func() (string, error) { return "", errTerminalHelper }); err == nil || !g.jobsReady(g.Current()) {
		t.Fatal("unsuccessful rotation held jobs")
	}
	// A recovery can return the same token. The prior epoch cannot confirm it.
	if err := g.Rotate(func() (string, error) { return testToken, nil }); err != nil {
		t.Fatal(err)
	}
	if g.jobsReady(g.Current()) {
		t.Fatal("jobs released before finishRotation")
	}
	if err := r.runHeartbeat(context.Background()); err != nil || g.jobsReady(g.Current()) {
		t.Fatal("prior heartbeat confirmed a new epoch")
	}
}
