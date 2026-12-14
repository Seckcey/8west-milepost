package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type jobPortalFake struct {
	mu      sync.Mutex
	jobs    []*jobEnvelope
	results []jobResultRequest
	cancel  context.CancelFunc
}

// Standalone job tests start after a successful heartbeat. The resident worker
// uses the runner's gate so it also sees startup and subsequent rotations.
func confirmedJobGate(token string) *credentialGate {
	g := newCredentialGate(credentialSnapshot{token, 1})
	g.confirmHeartbeat(g.Current(), true)
	return g
}

func (m *jobManager) Run(ctx context.Context, token string) error {
	return m.run(ctx, confirmedJobGate(token))
}

func (p *jobPortalFake) pollJob(ctx context.Context, _ string) (*jobEnvelope, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.jobs) == 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	job := p.jobs[0]
	p.jobs = p.jobs[1:]
	return job, nil
}
func (p *jobPortalFake) postJobResult(_ context.Context, _ string, result jobResultRequest) error {
	p.mu.Lock()
	p.results = append(p.results, result)
	cancel := p.cancel
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

type executorFake struct {
	calls         int
	resolveCalls  int
	result        operationResult
	resolve       updateResolution
	resolutions   []updateResolution
	resolveCancel context.CancelFunc
}

func (e *executorFake) Execute(_ context.Context, payload nativeJobPayload, _ string) operationResult {
	e.calls++
	if e.result.Pending {
		e.result.UpdateKey = payload.UpdateKey
	}
	return e.result
}
func (e *executorFake) ResolveUpdate(context.Context, string) updateResolution {
	e.resolveCalls++
	if len(e.resolutions) > 0 {
		result := e.resolutions[0]
		e.resolutions = e.resolutions[1:]
		if len(e.resolutions) == 0 && e.resolveCancel != nil {
			e.resolveCancel()
		}
		return result
	}
	if e.resolveCancel != nil {
		e.resolveCancel()
	}
	return e.resolve
}

func TestAmbiguousUpdateAcceptanceUsesDurableOutcomeQuery(t *testing.T) {
	id := json.RawMessage(`46`)
	payload := nativeJobPayload{Operation: "agent_update", UpdateKey: updateJobKey(id)}
	result, ok := ambiguousUpdateResult(payload)
	if !ok || !result.Pending || result.UpdateKey != payload.UpdateKey || result.Status != "" {
		t.Fatalf("ambiguous accepted update was finalized: ok=%v result=%+v", ok, result)
	}
	payload.Operation = "package_install"
	if _, ok := ambiguousUpdateResult(payload); ok {
		t.Fatal("non-update transport failure entered update reconciliation")
	}
}

func TestUnavailableUpdateOutcomeIsRetriedThenReportedExactly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	id := json.RawMessage(`47`)
	if err := saveJobJournal(path, jobJournal{Schema: "milepost.native_job_journal.v1", Records: []jobRecord{{
		ID: id, Operation: "agent_update", State: "update_wait", UpdateKey: updateJobKey(id), ClaimedAt: time.Now().UTC(),
	}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	portal := &jobPortalFake{cancel: cancel}
	executor := &executorFake{resolutions: []updateResolution{{Err: errors.New("helper unavailable")}, {Result: operationResult{Status: "done", Output: "verified update complete"}}}}
	manager := newJobManager(portal, executor, path)
	manager.retryDelay = time.Millisecond
	if err := manager.Run(ctx, testToken); !errors.Is(err, context.Canceled) {
		t.Fatalf("run error=%v", err)
	}
	if executor.resolveCalls != 2 || len(portal.results) != 1 || portal.results[0].Status != "done" {
		t.Fatalf("unavailable outcome was not retried exactly: resolves=%d results=%+v", executor.resolveCalls, portal.results)
	}
}

func testEnvelope(id string, operation string) *jobEnvelope {
	payload, _ := json.Marshal(nativeJobPayload{Schema: "milepost.native_job.v1", Operation: operation, Args: json.RawMessage(`{}`), TimeoutSeconds: 30})
	return &jobEnvelope{ID: json.RawMessage(id), JobType: "linux_operation", Payload: string(payload)}
}

func TestJobClaimIsDurableBeforeExecutionAndReceipt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	portal := &jobPortalFake{jobs: []*jobEnvelope{testEnvelope("42", "diagnostics")}, cancel: cancel}
	executor := &executorFake{result: operationResult{Status: "done", Output: "ok"}}
	path := filepath.Join(t.TempDir(), "jobs.json")
	manager := newJobManager(portal, executor, path)
	err := manager.Run(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run error = %v", err)
	}
	if executor.calls != 1 || len(portal.results) != 1 {
		t.Fatalf("calls=%d results=%d", executor.calls, len(portal.results))
	}
	journal, err := loadJobJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(journal.Records) != 1 || journal.Records[0].State != "received" {
		t.Fatalf("journal=%+v", journal)
	}
}

func TestClaimedJobAfterCrashBecomesUncertainWithoutExecution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	journal := jobJournal{Schema: "milepost.native_job_journal.v1", Records: []jobRecord{{ID: json.RawMessage(`7`), Operation: "reboot", State: "claimed", ClaimedAt: time.Now().UTC()}}}
	if err := saveJobJournal(path, journal); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	portal := &jobPortalFake{cancel: cancel}
	executor := &executorFake{}
	err := newJobManager(portal, executor, path).Run(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run error=%v", err)
	}
	if executor.calls != 0 {
		t.Fatalf("uncertain job repeated %d times", executor.calls)
	}
	if len(portal.results) != 1 || portal.results[0].Status != "error" || portal.results[0].ExitCode != 75 {
		t.Fatalf("result=%+v", portal.results)
	}
}

func TestAgentUpdateSpawnIsNeverReportedAsFinalSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	portal := &jobPortalFake{jobs: []*jobEnvelope{testEnvelope("43", "agent_update")}, cancel: cancel}
	executor := &executorFake{
		result:  operationResult{Pending: true, Output: "accepted"},
		resolve: updateResolution{Result: operationResult{Status: "error", ExitCode: 70, Output: "rolled back"}},
	}
	path := filepath.Join(t.TempDir(), "jobs.json")
	err := newJobManager(portal, executor, path).Run(ctx, testToken)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run error=%v", err)
	}
	if executor.calls != 1 || executor.resolveCalls != 1 || len(portal.results) != 1 {
		t.Fatalf("execute=%d resolve=%d results=%+v", executor.calls, executor.resolveCalls, portal.results)
	}
	if portal.results[0].Status != "error" || portal.results[0].Output != "rolled back" {
		t.Fatalf("spawn was incorrectly reported as final success: %+v", portal.results[0])
	}
}

func TestAgentUpdateOutcomeRecoversAcrossDaemonRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	id := json.RawMessage(`44`)
	journal := jobJournal{Schema: "milepost.native_job_journal.v1", Records: []jobRecord{{
		ID: id, Operation: "agent_update", State: "running", UpdateKey: updateJobKey(id), ClaimedAt: time.Now().UTC(),
	}}}
	if err := saveJobJournal(path, journal); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	portal := &jobPortalFake{cancel: cancel}
	executor := &executorFake{resolve: updateResolution{Result: operationResult{Status: "done", Output: "verified update complete"}}}
	err := newJobManager(portal, executor, path).Run(ctx, testToken)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run error=%v", err)
	}
	if executor.calls != 0 || executor.resolveCalls != 1 || len(portal.results) != 1 || portal.results[0].Status != "done" {
		t.Fatalf("restart recovery repeated or lost update: execute=%d resolve=%d results=%+v", executor.calls, executor.resolveCalls, portal.results)
	}
}

func TestPendingAgentUpdateRemainsOutOfResultOutbox(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	portal := &jobPortalFake{jobs: []*jobEnvelope{testEnvelope("45", "agent_update")}}
	executor := &executorFake{result: operationResult{Pending: true}, resolve: updateResolution{Pending: true}, resolveCancel: cancel}
	path := filepath.Join(t.TempDir(), "jobs.json")
	err := newJobManager(portal, executor, path).Run(ctx, testToken)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run error=%v", err)
	}
	journal, err := loadJobJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(portal.results) != 0 || len(journal.Records) != 1 || journal.Records[0].State != "update_wait" {
		t.Fatalf("pending update entered result outbox: results=%+v journal=%+v", portal.results, journal)
	}
}

func TestNativeJobSchemaAndBoundsFailClosed(t *testing.T) {
	bad := testEnvelope("1", "diagnostics")
	bad.Payload = `{"schema":"milepost.native_job.v1","operation":"diagnostics","args":{},"timeout_seconds":901}`
	if _, err := decodeNativeJob(bad); err == nil {
		t.Fatal("oversized timeout accepted")
	}
	bad.Payload = `{"schema":"milepost.native_job.v1","operation":"diagnostics","args":{},"timeout_seconds":30,"extra":true}`
	if _, err := decodeNativeJob(bad); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := normalizeJobID(json.RawMessage(`"../../x"`)); err == nil {
		t.Fatal("unsafe string id accepted")
	}
}

func TestResultOutputIsBounded(t *testing.T) {
	large := make([]byte, maxJobOutput+100)
	for i := range large {
		large[i] = 'x'
	}
	result := boundOperationResult(operationResult{Status: "done", Output: string(large)})
	if len(result.Output) > maxJobOutput+32 {
		t.Fatalf("bounded output length=%d", len(result.Output))
	}
}

func TestMalformedHTTP200DoesNotDeleteResultOutbox(t *testing.T) {
	requestSeen := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true} trailing`)
		requestSeen <- struct{}{}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "jobs.json")
	now := time.Now().UTC()
	journal := jobJournal{Schema: "milepost.native_job_journal.v1", Records: []jobRecord{{
		ID: json.RawMessage(`91`), State: "finished", Status: "done", Output: "durable", ClaimedAt: now, FinishedAt: &now,
	}}}
	if err := saveJobJournal(path, journal); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-requestSeen; time.Sleep(20 * time.Millisecond); cancel() }()
	client := &portalClient{baseURL: server.URL, http: server.Client()}
	err := newJobManager(client, &executorFake{}, path).Run(ctx, testToken)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("manager error=%v", err)
	}
	got, err := loadJobJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 1 || got.Records[0].State != "finished" || got.Records[0].ReceivedAt != nil {
		t.Fatalf("malformed HTTP 200 deleted outbox: %+v", got)
	}
}

func TestStartupPostsFinishedResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p := &jobPortalFake{cancel: cancel}
	m := newJobManager(p, &executorFake{}, filepath.Join(t.TempDir(), "jobs.json"))
	if err := saveJobJournal(m.path, jobJournal{Records: []jobRecord{{
		ID: json.RawMessage("91"), State: "finished", Status: "done", Output: "complete",
	}}}); err != nil {
		t.Fatal(err)
	}
	g := newCredentialGate(credentialSnapshot{testToken, 1})
	err := m.run(ctx, g)
	if !errors.Is(err, context.Canceled) || g.jobsReady(g.Current()) || len(p.results) != 1 || p.results[0].Output != "complete" {
		t.Fatalf("startup receipt: ready=%v results=%v err=%v", g.jobsReady(g.Current()), p.results, err)
	}
}

type conflictPortal struct {
	jobPortalFake
	client   *portalClient
	attempts int
}

func (p *conflictPortal) postJobResult(ctx context.Context, token string, result jobResultRequest) error {
	if string(result.JobID) == "92" {
		p.attempts++
		return p.client.postJobResult(ctx, token, result)
	}
	return p.jobPortalFake.postJobResult(ctx, token, result)
}

func TestResultConflictContinuesAfterRestart(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
	}))
	defer server.Close()
	p := &conflictPortal{client: &portalClient{baseURL: server.URL, http: server.Client()}}
	e := &executorFake{result: operationResult{Status: "done", Output: "complete"}}
	path := filepath.Join(t.TempDir(), "jobs.json")
	for i, id := range []string{"93", "94"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		p.jobs, p.cancel = []*jobEnvelope{testEnvelope("92", "command"), testEnvelope(id, "diagnostics")}, cancel
		err := newJobManager(p, e, path).Run(ctx, testToken)
		cancel()
		if !errors.Is(err, context.Canceled) || p.attempts != 1 || e.calls != i+2 || len(p.results) != i+1 || string(p.results[i].JobID) != id {
			t.Fatalf("run %d: conflicts=%d calls=%d results=%v err=%v", i, p.attempts, e.calls, p.results, err)
		}
		j, err := loadJobJournal(path)
		if err != nil || len(j.Records) != i+2 || j.Records[0].State != "conflict" || j.Records[0].ReceivedAt != nil ||
			j.Records[0].Output != "complete" || j.Records[i+1].State != "received" {
			t.Fatalf("conflict journal=%+v err=%v", j, err)
		}
	}
}

func TestResultConflictLargeResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+1))
	}))
	defer server.Close()
	c := &portalClient{baseURL: server.URL, http: server.Client()}
	if err := c.postJobResult(context.Background(), testToken, jobResultRequest{JobID: json.RawMessage("92")}); !errors.Is(err, errJobResultConflict) {
		t.Fatalf("409 lost on large response: %v", err)
	}
}

func TestResultConflictTrims(t *testing.T) {
	j := jobJournal{Records: make([]jobRecord, maxJobHistory+1)}
	for i := range j.Records {
		j.Records[i].State = "conflict"
	}
	j.Records[1].State = "finished"
	if got := trimJobJournal(j); len(got.Records) != maxJobHistory || got.Records[0].State != "finished" {
		t.Fatal("conflict blocked trimming or displaced an unsent result")
	}
}
