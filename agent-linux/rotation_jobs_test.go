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
	diagnostics               bool
	beforeReply               func()
	beforePoll                func()
}

func newRotationJobs() (*agentRunner, *rotatedJobPortal) {
	r, p := newStartupJobs()
	r.gate.confirmHeartbeat(r.currentCredential(), true)
	return r, p
}

func newStartupJobs() (*agentRunner, *rotatedJobPortal) {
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
		if p.beforeReply != nil {
			p.beforeReply()
		}
	}
	return heartbeatResponse{}, p.heartbeatErr
}

func (p *rotatedJobPortal) ready(token, capability string) bool {
	caps := p.lastHeartbeat.Capabilities
	return token == p.next && slices.Contains(caps, "native_jobs_linux") && slices.Contains(caps, capability)
}

func (p *rotatedJobPortal) pollJob(ctx context.Context, token string) (*jobEnvelope, error) {
	if p.beforePoll != nil {
		p.beforePoll()
	}
	p.polls++
	required := "native_command_linux"
	if p.diagnostics {
		required = "native_jobs_linux"
	}
	if !p.ready(token, required) {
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
	if err := r.runHeartbeat(context.Background()); err != nil || !g.jobsReady(g.Current()) {
		t.Fatal("heartbeat without a configured helper did not confirm")
	}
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

func TestStartupHoldsUpdate(t *testing.T) {
	r, p := newStartupJobs()
	p.next = r.state.Token
	m := newJobManager(p, p, "")
	m.wait = func(ctx context.Context, _ time.Duration) error {
		if p.heartbeats != 0 || p.manifests != 0 {
			t.Fatal("unexpected update wait")
		}
		return r.runHeartbeat(ctx)
	}
	got := m.executeJob(context.Background(), r.gate, opPayload("agent_update", "{}"))
	if got.Status != "done" || p.heartbeats != 1 || p.manifests != 1 {
		t.Fatalf("startup update: heartbeats=%d manifests=%d result=%+v", p.heartbeats, p.manifests, got)
	}
}

func TestCommandWaitsForCapabilities(t *testing.T) {
	for _, mode := range []string{"restart", "rotation", "same credential"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			r, p := newRotationJobs()
			p.jobs, p.cancel = []*jobEnvelope{testEnvelope("86", "command")}, cancel
			helper := r.operations.helper.(*helperFake)
			switch mode {
			case "restart":
				store := r.store.(*fakeStateStore)
				store.state.Token = p.next
				r.state, _ = store.loadState()
				r.gate = nil
				r.initGate()
			case "rotation":
				switchJobCredential(t, r, p.next)
			case "same credential":
				p.next = r.state.Token
				if err := r.runHeartbeat(ctx); err != nil || !r.gate.jobsReady(r.currentCredential()) {
					t.Fatal("initial heartbeat did not confirm")
				}
			}
			if mode != "restart" {
				helper.status.Available = false
				p.beforeReply = func() {
					if r.gate.jobsReady(r.currentCredential()) {
						t.Error("poll allowed while the portal had reduced capabilities")
					}
				}
				if err := r.runHeartbeat(ctx); err != nil {
					t.Fatal(err)
				}
				p.beforeReply = nil
			}
			m := newJobManager(p, p, filepath.Join(t.TempDir(), "jobs.json"))
			waits := 0
			m.wait = func(ctx context.Context, _ time.Duration) error {
				waits++
				if waits > 1 || p.polls != 0 {
					t.Fatalf("waits=%d polls=%d expired=%d", waits, p.polls, p.expired)
				}
				helper.status.Available = true
				return r.runHeartbeat(ctx)
			}
			err := m.run(ctx, r.gate)
			if !errors.Is(err, context.Canceled) || waits != 1 || p.expired != 0 || p.polls != 1 || len(p.results) != 1 || p.results[0].Status != "done" {
				t.Fatalf("command: expired=%d polls=%d results=%v err=%v", p.expired, p.polls, p.results, err)
			}
		})
	}
}

func TestUpdateWaitsForHelperProbe(t *testing.T) {
	r, p := newRotationJobs()
	switchJobCredential(t, r, p.next)
	helper := r.operations.helper.(*helperFake)
	helper.status.Available = false
	if err := r.runHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	m := newJobManager(p, p, "")
	m.wait = func(ctx context.Context, _ time.Duration) error {
		if p.heartbeats != 1 || p.manifests != 0 {
			t.Fatal("unexpected update wait")
		}
		helper.status.Available = true
		return r.runHeartbeat(ctx)
	}
	got := m.executeJob(context.Background(), r.gate, opPayload("agent_update", "{}"))
	if got.Status != "done" || p.heartbeats != 2 || p.manifests != 1 {
		t.Fatalf("helper recovery: heartbeats=%d manifests=%d result=%+v", p.heartbeats, p.manifests, got)
	}
}

func TestHelperFailureWaitsForActivePoll(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, p := newRotationJobs()
	p.next, p.jobs, p.cancel = r.state.Token, []*jobEnvelope{testEnvelope("88", "command")}, cancel
	if err := r.runHeartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	p.beforePoll = func() {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	m := newJobManager(p, p, filepath.Join(t.TempDir(), "jobs.json"))
	done := make(chan error, 1)
	go func() { done <- m.run(ctx, r.gate) }()
	awaitSignal(t, entered, "job poll")
	r.operations.helper.(*helperFake).status.Available = false
	beat := make(chan error, 1)
	go func() { beat <- r.runHeartbeat(ctx) }()
	select {
	case <-beat:
		close(release)
		<-done
		t.Fatalf("reduced capabilities overtook the poll: expired=%d", p.expired)
	case <-time.After(30 * time.Millisecond):
		close(release)
	}
	if err := <-beat; err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) || p.expired != 0 || len(p.results) != 1 || p.results[0].Status != "done" {
		t.Fatalf("active poll: expired=%d results=%v err=%v", p.expired, p.results, err)
	}
}

func TestUnavailableHelperReleasesDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, p := newStartupJobs()
	p.next, p.diagnostics = r.state.Token, true
	p.jobs, p.cancel = []*jobEnvelope{testEnvelope("87", "diagnostics")}, cancel
	r.operations.helper.(*helperFake).status = helperStatus{}
	m := newJobManager(p, p, filepath.Join(t.TempDir(), "jobs.json"))
	m.wait = func(ctx context.Context, _ time.Duration) error {
		if p.heartbeats >= 3 {
			t.Fatal("polling stayed on hold")
		}
		return r.runHeartbeat(ctx)
	}
	err := m.run(ctx, r.gate)
	if !errors.Is(err, context.Canceled) || p.heartbeats != 3 || p.polls != 1 || len(p.results) != 1 || p.results[0].Status != "done" {
		t.Fatalf("diagnostics: heartbeats=%d polls=%d results=%v err=%v", p.heartbeats, p.polls, p.results, err)
	}
}

func TestHelperProbeStreak(t *testing.T) {
	r, p := newRotationJobs()
	p.next = r.state.Token
	helper := r.operations.helper.(*helperFake)
	beat := func(available, ready bool) {
		t.Helper()
		// A response with no optional permissions is still a successful probe.
		helper.status = helperStatus{Available: available}
		if err := r.runHeartbeat(context.Background()); err != nil || r.gate.jobsReady(r.currentCredential()) != ready {
			t.Fatalf("heartbeat %d: wanted ready=%v err=%v", p.heartbeats, ready, err)
		}
	}
	beat(false, false)
	beat(false, false)
	beat(true, true)
	beat(false, false)
	beat(false, false)
	p.next = strings.Repeat("b", 64)
	switchJobCredential(t, r, p.next)
	beat(false, false)
	p.heartbeatErr = errors.New("unavailable")
	if !errors.Is(r.runHeartbeat(context.Background()), p.heartbeatErr) {
		t.Fatal("expected failed heartbeat")
	}
	p.heartbeatErr = nil
	beat(false, false)
	beat(false, true)
	beat(false, true)
	beat(true, true)
	beat(false, false)
}
