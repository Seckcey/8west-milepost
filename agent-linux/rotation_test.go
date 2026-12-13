package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTerminal struct {
	status terminalStatus
	bind   func(context.Context, bindRequest) (bindResult, error)
	commit func(string) error
	open   func(context.Context, string, int, int) (terminalStream, string, error)
}

func (f *fakeTerminal) TerminalStatus(context.Context) terminalStatus { return f.status }
func (f *fakeTerminal) Bind(ctx context.Context, req bindRequest) (bindResult, error) {
	if f.bind == nil {
		return bindResult{Reason: "none_pending"}, nil
	}
	return f.bind(ctx, req)
}
func (f *fakeTerminal) BindCommit(_ context.Context, token string) error { return f.commit(token) }
func (f *fakeTerminal) Open(ctx context.Context, g string, x, y int) (terminalStream, string, error) {
	return f.open(ctx, g, x, y)
}

func TestCredentialGate(t *testing.T) {
	g := newCredentialGate(credentialSnapshot{testToken, 1})
	entered, release := make(chan struct{}), make(chan struct{})
	go g.Use(func(c credentialSnapshot) error { close(entered); <-release; return nil })
	<-entered
	done := make(chan error, 1)
	go func() { done <- g.Rotate(func() (string, error) { return strings.Repeat("b", 64), nil }) }()
	select {
	case <-done:
		t.Fatal("rotation passed active exchange")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil || g.Current().Epoch != 2 || g.Current().Token == testToken {
		t.Fatal("credential swap")
	}
	prior := g.Current()
	if g.Rotate(func() (string, error) { return "", errors.New("blocked") }) == nil || prior != g.Current() {
		t.Fatal("failed rotation changed credential")
	}
}

type rotationPortal struct {
	fakePortal
	next     string
	reject   bool
	response heartbeatResponse
}

func (p *rotationPortal) heartbeat(_ context.Context, token string, h heartbeatRequest) (heartbeatResponse, error) {
	p.heartbeats++
	if p.reject || token != p.next {
		return heartbeatResponse{}, errUnauthorized
	}
	return p.response, nil
}

func TestRecoveryNeverEnrolls(t *testing.T) {
	for _, mode := range []string{"missing", "dead", "good", "save failure"} {
		t.Run(mode, func(t *testing.T) {
			next := strings.Repeat("b", 64)
			p := &rotationPortal{next: next, reject: mode == "dead"}
			r := asyncRunner(nil, p)
			store := r.store.(*fakeStateStore)
			if mode == "save failure" {
				store.saveErr = errors.New("disk")
			}
			var calls, commits atomic.Int32
			r.terminal = &fakeTerminal{bind: func(_ context.Context, b bindRequest) (bindResult, error) {
				calls.Add(1)
				if !b.Recover || b.Bearer != testToken || b.AgentUID != r.state.AgentUID {
					t.Error("not offline recovery")
				}
				if mode == "missing" {
					return bindResult{Reason: "none_pending"}, nil
				}
				return bindResult{Token: next}, nil
			}, commit: func(token string) error {
				if token != next || store.state.Token != next || r.gate.Current().Token != next {
					t.Error("commit before durable switch")
				}
				commits.Add(1)
				return nil
			}}
			r.initGate()
			ctx := context.Background()
			if err := r.runHeartbeat(ctx); !errors.Is(err, errAuthPending) {
				t.Fatal("no recovery")
			}
			select {
			case result := <-r.rotations:
				err := r.finishRotation(ctx, result)
				switch mode {
				case "missing", "dead":
					if !errors.Is(err, errEnrollmentBlocked) || !store.state.EnrollmentBlocked || store.state.Token != "" {
						t.Fatal("dead credentials not blocked")
					}
				case "save failure":
					if store.state.Token != testToken || commits.Load() != 0 {
						t.Fatal("discarded recoverable token")
					}
				default:
					if err != nil || r.state.Token != next || r.credentialEpoch != 2 || commits.Load() != 1 {
						t.Fatal("failed recovery")
					}
				}
			case <-time.After(time.Second):
				t.Fatal("hung recovery")
			}
			if calls.Load() != 1 || p.enrollments != 0 || (mode == "missing" && p.heartbeats != 1) || (mode != "missing" && p.heartbeats != 2) {
				t.Fatal("unexpected network call")
			}
		})
	}
}

func TestNormalBindAndRollbackState(t *testing.T) {
	p := &rotationPortal{next: testToken, response: heartbeatResponse{RotateToken: true, AgentID: 17}}
	r := asyncRunner(nil, p)
	path := filepath.Join(t.TempDir(), "state.json")
	r.store = newFileStore("", path)
	if err := r.store.saveState(r.state); err != nil {
		t.Fatal(err)
	}
	next := strings.Repeat("e", 64)
	entered, release := make(chan struct{}), make(chan struct{})
	r.terminal = &fakeTerminal{status: terminalStatus{Available: true}, bind: func(ctx context.Context, b bindRequest) (bindResult, error) {
		if b.Recover || b.Bearer != testToken {
			t.Error("wrong rotation request")
		}
		close(entered)
		<-release
		return bindResult{Token: next, Bound: true, AgentID: 17}, nil
	}, commit: func(s string) error {
		if s != next {
			t.Error("wrong commit proof")
		}
		return nil
	}}
	r.initGate()
	ctx := context.Background()
	if err := r.runHeartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, entered, "bind")
	if err := r.runHeartbeat(ctx); err != nil || p.heartbeats != 2 {
		t.Fatal("bind blocked polling")
	}
	close(release)
	if err := r.finishRotation(ctx, <-r.rotations); err != nil || r.state.Token != next || r.follow == nil {
		t.Fatal("rotation did not schedule heartbeat")
	}
	raw, err := os.ReadFile(path)
	var old struct {
		UID     string `json:"agent_uid"`
		Token   string `json:"token,omitempty"`
		Blocked bool   `json:"enrollment_blocked,omitempty"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&old) != nil || old.Token != next || old.UID != r.state.AgentUID || old.Blocked {
		t.Fatal("rollback schema")
	}
	b, err := os.ReadFile("portal.go")
	if err != nil || strings.Count(string(b), "/api/enroll.php") != 1 {
		t.Fatal("extra enrollment endpoint")
	}
}

type retryExecutor struct {
	results  []operationResult
	calls    int
	accepted int
}

func (e *retryExecutor) Execute(_ context.Context, p nativeJobPayload, token string) operationResult {
	e.calls++
	result := e.results[0]
	if len(e.results) > 1 {
		e.results = e.results[1:]
	}
	if result.Status == "done" || result.Pending {
		e.accepted++
	}
	return result
}

func TestUpdateRefusalRetry(t *testing.T) {
	busy := operationResult{Status: "error", ExitCode: 75, Output: "another privileged operation is active"}
	unresolved := operationResult{Status: "error", ExitCode: 77, Output: "terminal rotation is unresolved"}
	for _, first := range []operationResult{busy, unresolved} {
		ctx, cancel := context.WithCancel(context.Background())
		p := &jobPortalFake{jobs: []*jobEnvelope{testEnvelope("71", "agent_update")}, cancel: cancel}
		exec := &retryExecutor{results: []operationResult{first, {Status: "done"}}}
		m := newJobManager(p, exec, filepath.Join(t.TempDir(), "journal"))
		m.retryDelay = time.Millisecond
		if err := m.Run(ctx, testToken); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		cancel()
		if exec.calls != 2 || exec.accepted != 1 || len(p.results) != 1 || p.results[0].Status != "done" {
			t.Fatal("burned or repeated update")
		}
	}
	for _, tc := range []struct {
		operation string
		result    operationResult
	}{
		{"command", busy}, {"command", operationResult{Status: "error", ExitCode: 75, Output: "script exit"}}, {"agent_update", operationResult{Status: "error", ExitCode: 77, Output: "policy"}}, {"agent_update", operationResult{Pending: true}},
	} {
		exec := &retryExecutor{results: []operationResult{tc.result}}
		m := newJobManager(nil, exec, "")
		m.executeJob(context.Background(), newCredentialGate(credentialSnapshot{testToken, 1}), nativeJobPayload{Operation: tc.operation, TimeoutSeconds: 1})
		if exec.calls != 1 {
			t.Fatal("unsafe retry")
		}
	}
}

func TestBoundedUpdateWait(t *testing.T) {
	g := newCredentialGate(credentialSnapshot{testToken, 1})
	g.pending.Store(true)
	e := &retryExecutor{results: []operationResult{{Status: "error", ExitCode: 77, Output: "terminal rotation is unresolved"}}}
	m := newJobManager(nil, e, "")
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	var waited time.Duration
	m.wait = func(_ context.Context, d time.Duration) error {
		if e.calls != 0 && g.pending.Load() {
			t.Fatal("update entered pending bind")
		}
		waited += d
		now = now.Add(d)
		if waited >= time.Minute {
			g.pending.Store(false)
		}
		return nil
	}
	got := m.executeJob(context.Background(), g, nativeJobPayload{Operation: "agent_update", TimeoutSeconds: 30})
	if got.ExitCode != 77 || waited != 10*time.Minute || e.calls == 0 || e.accepted != 0 {
		t.Fatal("unbounded or untruthful update wait", waited)
	}
}

type rotationJobPortal struct {
	jobPortalFake
	posted string
}

func (p *rotationJobPortal) postJobResult(ctx context.Context, token string, result jobResultRequest) error {
	p.posted = token
	return p.jobPortalFake.postJobResult(ctx, token, result)
}

type runningJob struct {
	entered, release chan struct{}
	calls            int
}

func (e *runningJob) Execute(ctx context.Context, _ nativeJobPayload, _ string) operationResult {
	e.calls++
	close(e.entered)
	select {
	case <-ctx.Done():
		return operationResult{Status: "error"}
	case <-e.release:
		return operationResult{Status: "done"}
	}
}

func TestRotateWhileJobRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	g := newCredentialGate(credentialSnapshot{testToken, 1})
	exec := &runningJob{entered: make(chan struct{}), release: make(chan struct{})}
	p := &rotationJobPortal{jobPortalFake: jobPortalFake{jobs: []*jobEnvelope{testEnvelope("81", "diagnostics")}, cancel: cancel}}
	m := newJobManager(p, exec, filepath.Join(t.TempDir(), "journal"))
	done := make(chan error, 1)
	go func() { done <- m.run(ctx, g) }()
	awaitSignal(t, exec.entered, "job")
	next := strings.Repeat("b", 64)
	if err := g.Rotate(func() (string, error) { return next, nil }); err != nil {
		t.Fatal(err)
	}
	close(exec.release)
	if err := <-done; !errors.Is(err, context.Canceled) || exec.calls != 1 || p.posted != next || len(p.results) != 1 || p.results[0].Status != "done" {
		t.Fatal("job receipt lost across rotation")
	}
}

func TestRotationDoesNotQueueExchanges(t *testing.T) {
	g := newCredentialGate(credentialSnapshot{testToken, 1})
	first, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	go g.Use(func(credentialSnapshot) error { close(first); <-release; return nil })
	<-first
	go g.Rotate(func() (string, error) { return strings.Repeat("b", 64), nil })
	time.Sleep(30 * time.Millisecond)
	polled := make(chan struct{})
	go g.Use(func(credentialSnapshot) error { close(polled); return nil })
	awaitSignal(t, polled, "poll during earlier exchange")
}

func TestRotationPacing(t *testing.T) {
	r := asyncRunner(nil, &fakePortal{})
	r.initGate()
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 24, 24} {
		r.finishRotation(context.Background(), rotationResult{reason: "refused"})
		if r.bindDelay != want*time.Hour || time.Until(r.nextBind) < want*time.Hour-time.Second {
			t.Fatal("refusal pacing")
		}
	}
	r.finishRotation(context.Background(), rotationResult{reason: "unavailable"})
	if wait := time.Until(r.nextBind); wait > 5*time.Minute || wait < 5*time.Minute-time.Second {
		t.Fatal("transport pacing")
	}
}

func TestOnceInventory401RecoversBeforeExit(t *testing.T) {
	p := &asyncTestPortal{inventoryErrs: []error{errUnauthorized}}
	r := asyncRunner(&asyncTestCollector{}, p)
	var committed atomic.Bool
	next := strings.Repeat("e", 64)
	r.terminal = &fakeTerminal{bind: func(ctx context.Context, b bindRequest) (bindResult, error) {
		if !b.Recover || b.Bearer != testToken {
			t.Error("unexpected bind")
		}
		return bindResult{Token: next}, nil
	}, commit: func(token string) error { committed.Store(token == next); return nil }}
	if err := r.run(context.Background(), true); err != nil || !committed.Load() || r.state.Token != next || p.inventoryCalls.Load() != 2 || p.heartbeatCalls.Load() != 2 || p.enrollmentCalls.Load() != 0 {
		t.Fatal("one-shot recovery did not finish")
	}
}

func TestRotationDuringBindDoesNotDelayWorkers(t *testing.T) {
	r := asyncRunner(nil, &fakePortal{})
	entered, release := make(chan struct{}), make(chan struct{})
	r.terminal = &fakeTerminal{bind: func(ctx context.Context, req bindRequest) (bindResult, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return bindResult{Reason: "refused"}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.startRotation(ctx, false)
	awaitSignal(t, entered, "bind")
	g := r.gate
	ready := make(chan struct{})
	go func() {
		m := newJobManager(nil, &executorFake{result: operationResult{Status: "done"}}, "")
		m.executeJob(ctx, g, nativeJobPayload{Operation: "command", TimeoutSeconds: 1})
		g.Use(func(credentialSnapshot) error { close(ready); return nil })
	}()
	awaitSignal(t, ready, "workers during bind")
	close(release)
	r.finishRotation(ctx, <-r.rotations)
	if g.pending.Load() {
		t.Fatal("definite refusal blocked updates")
	}
}

func TestJobRefusalReceipt(t *testing.T) {
	for _, tc := range []struct {
		operation string
		code      int
		output    string
	}{
		{"command", 75, "another privileged operation is active"},
		{"agent_update", 75, "another privileged operation is active"},
		{"agent_update", 77, "terminal rotation is unresolved"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		p := &jobPortalFake{jobs: []*jobEnvelope{testEnvelope("84", tc.operation)}, cancel: cancel}
		e := &retryExecutor{results: []operationResult{{Status: "error", ExitCode: tc.code, Output: tc.output}}}
		m := newJobManager(p, e, filepath.Join(t.TempDir(), "journal"))
		start := time.Unix(1000, 0)
		now := start
		m.now = func() time.Time { return now }
		m.wait = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
		err := m.Run(ctx, testToken)
		cancel()
		if !errors.Is(err, context.Canceled) || len(p.results) != 1 || p.results[0].ExitCode != tc.code || p.results[0].Output != tc.output || p.results[0].Status != "error" || e.accepted != 0 {
			t.Fatal("refusal receipt")
		}
		if tc.operation == "command" && (e.calls != 1 || now != start) {
			t.Fatal("ambiguous command repeated")
		}
		if tc.operation == "agent_update" && (e.calls < 2 || now.Sub(start) != 10*time.Minute) {
			t.Fatal("unbounded update retry")
		}
	}
}

type heldHelper struct {
	helperFake
	entered, release chan struct{}
	calls            atomic.Int32
}

func (h *heldHelper) Execute(ctx context.Context, _ nativeJobPayload) operationResult {
	h.calls.Add(1)
	close(h.entered)
	select {
	case <-h.release:
		return operationResult{Status: "done"}
	case <-ctx.Done():
		return operationResult{Status: "error"}
	}
}

func TestBindAndHelperJobExcludeEachOther(t *testing.T) {
	for _, first := range []string{"bind", "job"} {
		t.Run(first, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			r := asyncRunner(nil, &fakePortal{})
			h := &heldHelper{entered: make(chan struct{}), release: make(chan struct{})}
			r.operations = &operationExecutor{helper: h}
			r.jobs = newJobManager(nil, r.operations, "")
			binding, releaseBind := make(chan struct{}), make(chan struct{})
			r.terminal = &fakeTerminal{bind: func(ctx context.Context, _ bindRequest) (bindResult, error) {
				close(binding)
				select {
				case <-releaseBind:
				case <-ctx.Done():
				}
				return bindResult{Reason: "refused"}, nil
			}}
			r.initGate()
			done := make(chan operationResult, 1)
			job := func() { done <- r.jobs.executeJob(ctx, r.gate, opPayload("command", "{}")) }
			if first == "bind" {
				r.startRotation(ctx, false)
				awaitSignal(t, binding, "bind")
				go job()
				select {
				case <-h.entered:
					t.Fatal("job overlapped bind")
				case <-time.After(50 * time.Millisecond):
				}
				close(releaseBind)
				awaitSignal(t, h.entered, "waiting command")
				close(h.release)
			} else {
				go job()
				awaitSignal(t, h.entered, "long job")
				r.startRotation(ctx, false)
				select {
				case <-binding:
					t.Fatal("bind overlapped job")
				case <-time.After(50 * time.Millisecond):
				}
				close(h.release)
				awaitSignal(t, binding, "deferred bind")
				close(releaseBind)
			}
			if (<-done).Status != "done" || h.calls.Load() != 1 {
				t.Fatal("command lost or repeated")
			}
			r.finishRotation(ctx, <-r.rotations)
		})
	}
}

type lateUpdate struct{ timeout time.Duration }

func (e *lateUpdate) Execute(ctx context.Context, _ nativeJobPayload, _ string) operationResult {
	d, _ := ctx.Deadline()
	e.timeout = time.Until(d)
	return operationResult{Status: "done"}
}
func TestLateUpdateKeepsTimeout(t *testing.T) {
	g := newCredentialGate(credentialSnapshot{testToken, 1})
	g.pending.Store(true)
	e := &lateUpdate{}
	m := newJobManager(nil, e, "")
	now := time.Now()
	m.now = func() time.Time { return now }
	m.retryDelay = 10*time.Minute - time.Millisecond
	m.wait = func(_ context.Context, d time.Duration) error { now = now.Add(d); g.pending.Store(false); return nil }
	if m.executeJob(context.Background(), g, opPayload("agent_update", "{}")).Status != "done" || e.timeout < 29*time.Second {
		t.Fatal("waiting reduced update timeout")
	}
}

func TestRecoveryErrorFloor(t *testing.T) {
	r := asyncRunner(nil, &fakePortal{})
	var calls atomic.Int32
	r.terminal = &fakeTerminal{bind: func(context.Context, bindRequest) (bindResult, error) {
		calls.Add(1)
		return bindResult{}, errTerminalHelper
	}}
	ctx := context.Background()
	r.recoverUnauthorized(ctx)
	before := time.Now()
	r.finishRotation(ctx, <-r.rotations)
	if r.nextRecovery.Before(before.Add(5*time.Minute)) || r.nextRecovery.After(time.Now().Add(5*time.Minute)) {
		t.Fatal("recovery floor must be five minutes")
	}
	r.recoverUnauthorized(ctx)
	if r.rotating || calls.Load() != 1 {
		t.Fatal("repeated recovery after helper transport error")
	}
	r.nextRecovery = time.Now()
	r.recoverUnauthorized(ctx)
	r.finishRotation(ctx, <-r.rotations)
	if calls.Load() != 2 {
		t.Fatal("recovery did not resume")
	}
}

type probingUpdate struct {
	retryExecutor
	helper stagingProbe
}
type stagingProbe struct {
	helperFake
	probes int
}

func (e *probingUpdate) jobHelper() privilegedHelper { return &e.helper }
func (e *stagingProbe) Status(context.Context) helperStatus {
	e.probes++
	return helperStatus{Available: true, AgentUpdate: e.probes >= 3}
}
func TestUpdateRetryChecksStaging(t *testing.T) {
	for _, denial := range []operationResult{{Status: "error", ExitCode: 75, Output: "another privileged operation is active"}, {Status: "error", ExitCode: 77, Output: "terminal rotation is unresolved"}} {
		e := &probingUpdate{retryExecutor: retryExecutor{results: []operationResult{denial, {Status: "done"}}}}
		m := newJobManager(nil, e, "")
		m.retryDelay = time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		got := m.executeJob(ctx, newCredentialGate(credentialSnapshot{testToken, 1}), opPayload("agent_update", "{}"))
		cancel()
		if got.Status != "done" || e.helper.probes != 3 || e.calls != 2 || e.accepted != 1 {
			t.Fatal("download repeated before staging was ready")
		}
	}
}

func TestUpdateWaitReportsLastProbe(t *testing.T) {
	for _, denial := range []operationResult{{Status: "error", ExitCode: 75, Output: "another privileged operation is active"}, {Status: "error", ExitCode: 77, Output: "terminal rotation is unresolved"}} {
		e := &probingUpdate{retryExecutor: retryExecutor{results: []operationResult{denial}}}
		m := newJobManager(nil, e, "")
		now := time.Unix(1000, 0)
		m.now = func() time.Time { return now }
		m.retryDelay = 5 * time.Minute
		m.wait = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
		got := m.executeJob(context.Background(), newCredentialGate(credentialSnapshot{testToken, 1}), opPayload("agent_update", "{}"))
		if e.calls != 1 || e.helper.probes != 1 || got.Status != "error" || got.ExitCode != 77 || got.Output != "update staging unavailable (check helper policy and prerequisites)" {
			t.Error("stale admission failure after staging probe", got.Output)
		}
	}
}
