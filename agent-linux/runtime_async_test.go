package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type asyncTestCollector struct {
	started       chan struct{}
	finished      chan struct{}
	release       <-chan struct{}
	ignoreContext bool
	user          string
	calls         atomic.Int32
	active        atomic.Int32
	maxActive     atomic.Int32
}

func (c *asyncTestCollector) OSRelease() map[string]string {
	return map[string]string{"VERSION_ID": "1"}
}
func (c *asyncTestCollector) KernelRelease() string { return "test-kernel" }
func (c *asyncTestCollector) Collect(ctx context.Context) map[string]any {
	c.calls.Add(1)
	active := c.active.Add(1)
	recordMaximum(&c.maxActive, active)
	defer func() {
		c.active.Add(-1)
		if c.finished != nil {
			c.finished <- struct{}{}
		}
	}()
	if c.started != nil {
		c.started <- struct{}{}
	}
	if c.release != nil {
		if c.ignoreContext {
			<-c.release
		} else {
			select {
			case <-c.release:
			case <-ctx.Done():
			}
		}
	}
	users := []string{}
	if c.user != "" {
		users = []string{c.user}
	}
	return testInventory(users)
}

type asyncTestPortal struct {
	heartbeatSeen   chan heartbeatRequest
	inventorySeen   chan struct{}
	uploadRelease   <-chan struct{}
	ignoreContext   bool
	heartbeatCalls  atomic.Int32
	inventoryCalls  atomic.Int32
	inventoryActive atomic.Int32
	inventoryMax    atomic.Int32
	enrollmentCalls atomic.Int32

	mu            sync.Mutex
	heartbeatErrs []error
	inventoryErrs []error
}

func (p *asyncTestPortal) enroll(_ context.Context, _ enrollRequest) (enrollResponse, error) {
	p.enrollmentCalls.Add(1)
	return enrollResponse{OK: true, Token: strings.Repeat("e", 64)}, nil
}

func (p *asyncTestPortal) heartbeat(ctx context.Context, token string, request heartbeatRequest) (heartbeatResponse, error) {
	if !validBearerToken(token) {
		return heartbeatResponse{}, errors.New("invalid test bearer")
	}
	p.heartbeatCalls.Add(1)
	if p.heartbeatSeen != nil {
		select {
		case p.heartbeatSeen <- request:
		case <-ctx.Done():
			return heartbeatResponse{}, ctx.Err()
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.heartbeatErrs) == 0 {
		return heartbeatResponse{}, nil
	}
	err := p.heartbeatErrs[0]
	p.heartbeatErrs = p.heartbeatErrs[1:]
	return heartbeatResponse{}, err
}

func (p *asyncTestPortal) postInventory(ctx context.Context, token string, _ map[string]any) error {
	if !validBearerToken(token) {
		return errors.New("invalid test bearer")
	}
	p.inventoryCalls.Add(1)
	active := p.inventoryActive.Add(1)
	recordMaximum(&p.inventoryMax, active)
	defer p.inventoryActive.Add(-1)
	if p.inventorySeen != nil {
		p.inventorySeen <- struct{}{}
	}
	if p.uploadRelease != nil {
		if p.ignoreContext {
			<-p.uploadRelease
		} else {
			select {
			case <-p.uploadRelease:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.inventoryErrs) == 0 {
		return nil
	}
	err := p.inventoryErrs[0]
	p.inventoryErrs = p.inventoryErrs[1:]
	return err
}

func recordMaximum(maximum *atomic.Int32, candidate int32) {
	for {
		prior := maximum.Load()
		if candidate <= prior || maximum.CompareAndSwap(prior, candidate) {
			return
		}
	}
}

func testInventory(users []string) map[string]any {
	return map[string]any{
		"linux_health": map[string]any{
			"schema":            linuxHealthSchema,
			"logged_in_users":   users,
			"collection_status": []string{},
		},
	}
}

func asyncRunner(collector agentCollector, portal portalAPI) *agentRunner {
	state := agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: testToken}
	return &agentRunner{
		cfg:             config{PortalURL: "https://example.test", EnrollmentKey: strings.Repeat("d", 64)},
		store:           &fakeStateStore{state: state},
		state:           state,
		credentialEpoch: 1,
		portal:          portal,
		collector:       collector,
		localIP:         &fakeLocalIPProvider{value: "192.0.2.20"},
		lastUser:        "cached-user",
		enrollmentOS:    "1",
		enrollmentReady: true,
	}
}

func awaitSignal(t *testing.T, signal <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}

func awaitHeartbeat(t *testing.T, seen <-chan heartbeatRequest) heartbeatRequest {
	t.Helper()
	select {
	case request := <-seen:
		return request
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for heartbeat")
		return heartbeatRequest{}
	}
}

func awaitResidentStop(t *testing.T, stopped <-chan error) error {
	t.Helper()
	select {
	case err := <-stopped:
		return err
	case <-time.After(time.Second):
		t.Fatal("resident loop did not stop while background inventory was blocked")
		return nil
	}
}

func TestPresenceAndShutdownContinueWhileInventoryCollectionIsBlocked(t *testing.T) {
	release := make(chan struct{})
	collector := &asyncTestCollector{
		started: make(chan struct{}, 1), finished: make(chan struct{}, 1), release: release,
		ignoreContext: true, user: "fresh-user",
	}
	portal := &asyncTestPortal{
		heartbeatSeen: make(chan heartbeatRequest, 8),
		inventorySeen: make(chan struct{}, 1),
	}
	runner := asyncRunner(collector, portal)
	var launches atomic.Int32
	runner.launchInventory = func(task func()) {
		launches.Add(1)
		go task()
	}
	heartbeatTicks := make(chan time.Time)
	inventoryTicks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- runner.runResident(ctx, heartbeatTicks, inventoryTicks) }()

	initial := awaitHeartbeat(t, portal.heartbeatSeen)
	if initial.LastUser != "cached-user" || initial.LocalIP != "192.0.2.20" {
		t.Fatalf("initial heartbeat did not use bounded cached facts: %#v", initial)
	}
	awaitSignal(t, collector.started, "blocked inventory collection")
	for i := 0; i < 3; i++ {
		heartbeatTicks <- time.Unix(int64(i+1), 0)
		request := awaitHeartbeat(t, portal.heartbeatSeen)
		if request.LastUser != "cached-user" {
			t.Fatalf("blocked inventory changed cached presence facts: %#v", request)
		}
	}
	for i := 0; i < 4; i++ {
		inventoryTicks <- time.Unix(int64(i+10), 0)
	}
	// This heartbeat is a coordinator barrier: its handler cannot run until the final inventory
	// tick case (including the synchronous launch decision) has completed.
	heartbeatTicks <- time.Unix(99, 0)
	_ = awaitHeartbeat(t, portal.heartbeatSeen)
	if got := launches.Load(); got != 1 {
		t.Fatalf("inventory ticks launched overlapping collections: launches=%d", got)
	}
	if got := collector.calls.Load(); got != 1 {
		t.Fatalf("inventory ticks queued overlapping collections: calls=%d", got)
	}
	if got := collector.maxActive.Load(); got != 1 {
		t.Fatalf("inventory collection overlapped: max_active=%d", got)
	}
	if got := portal.heartbeatCalls.Load(); got != 5 {
		t.Fatalf("presence did not continue while collection blocked: heartbeats=%d", got)
	}

	cancel()
	if err := awaitResidentStop(t, stopped); !errors.Is(err, context.Canceled) {
		t.Fatalf("resident returned unexpected cancellation result: %v", err)
	}
	close(release)
	awaitSignal(t, collector.finished, "blocked collector cleanup")
}

func TestHeartbeat401CancelsBlockedInventoryEvenWhenBlockPersistenceInitiallyFails(t *testing.T) {
	release := make(chan struct{})
	collector := &asyncTestCollector{
		started: make(chan struct{}, 1), finished: make(chan struct{}, 1), release: release,
		ignoreContext: true,
	}
	portal := &asyncTestPortal{
		heartbeatSeen: make(chan heartbeatRequest, 2),
		inventorySeen: make(chan struct{}, 1),
		heartbeatErrs: []error{nil, errUnauthorized},
	}
	runner := asyncRunner(collector, portal)
	store := runner.store.(*fakeStateStore)
	store.saveErr = errors.New("simulated durable-write failure")
	store.saveCalled = make(chan struct{}, 1)
	taskDone := make(chan struct{})
	runner.launchInventory = func(task func()) {
		go func() {
			defer close(taskDone)
			task()
		}()
	}

	heartbeatTicks := make(chan time.Time)
	inventoryTicks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- runner.runResident(ctx, heartbeatTicks, inventoryTicks) }()

	_ = awaitHeartbeat(t, portal.heartbeatSeen)
	awaitSignal(t, collector.started, "blocked inventory collection")
	heartbeatTicks <- time.Unix(1, 0)
	_ = awaitHeartbeat(t, portal.heartbeatSeen)
	awaitSignal(t, store.saveCalled, "enrollment-block persistence attempt")
	if !runner.state.EnrollmentBlocked || runner.state.Token != "" {
		t.Fatalf("401 did not immediately block the in-memory credential: %#v", runner.state)
	}
	close(release)
	awaitSignal(t, taskDone, "canceled inventory task completion")
	if got := portal.inventoryCalls.Load(); got != 0 {
		t.Fatalf("canceled old-token inventory reached the portal: calls=%d", got)
	}
	if got := portal.enrollmentCalls.Load(); got != 0 {
		t.Fatalf("401 recovery reused enrollment automatically: calls=%d", got)
	}

	cancel()
	if err := awaitResidentStop(t, stopped); !errors.Is(err, context.Canceled) {
		t.Fatalf("resident returned unexpected cancellation result: %v", err)
	}
}

func TestPresenceAndShutdownContinueWhileInventoryUploadIsBlocked(t *testing.T) {
	release := make(chan struct{})
	collector := &asyncTestCollector{user: "fresh-user"}
	portal := &asyncTestPortal{
		heartbeatSeen: make(chan heartbeatRequest, 8),
		inventorySeen: make(chan struct{}, 2),
		uploadRelease: release,
		ignoreContext: true,
	}
	runner := asyncRunner(collector, portal)
	var launches atomic.Int32
	runner.launchInventory = func(task func()) {
		launches.Add(1)
		go task()
	}
	heartbeatTicks := make(chan time.Time)
	inventoryTicks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- runner.runResident(ctx, heartbeatTicks, inventoryTicks) }()

	_ = awaitHeartbeat(t, portal.heartbeatSeen)
	awaitSignal(t, portal.inventorySeen, "blocked inventory upload")
	for i := 0; i < 3; i++ {
		heartbeatTicks <- time.Unix(int64(i+1), 0)
		_ = awaitHeartbeat(t, portal.heartbeatSeen)
		inventoryTicks <- time.Unix(int64(i+10), 0)
	}
	heartbeatTicks <- time.Unix(99, 0)
	_ = awaitHeartbeat(t, portal.heartbeatSeen)
	if got := launches.Load(); got != 1 {
		t.Fatalf("inventory ticks launched overlapping uploads: launches=%d", got)
	}
	if got := portal.inventoryCalls.Load(); got != 1 {
		t.Fatalf("inventory ticks queued overlapping uploads: calls=%d", got)
	}
	if got := portal.inventoryMax.Load(); got != 1 {
		t.Fatalf("inventory upload overlapped: max_active=%d", got)
	}
	if got := portal.heartbeatCalls.Load(); got != 5 {
		t.Fatalf("presence did not continue while upload blocked: heartbeats=%d", got)
	}

	cancel()
	if err := awaitResidentStop(t, stopped); !errors.Is(err, context.Canceled) {
		t.Fatalf("resident returned unexpected cancellation result: %v", err)
	}
	close(release)
}

func TestFailedBackgroundInventoryRetriesAfterNextPresence(t *testing.T) {
	collector := &asyncTestCollector{user: "fresh-user"}
	portal := &asyncTestPortal{
		heartbeatSeen: make(chan heartbeatRequest, 8),
		inventorySeen: make(chan struct{}, 8),
		inventoryErrs: []error{errors.New("temporary upload failure"), nil},
	}
	runner := asyncRunner(collector, portal)
	heartbeatTicks := make(chan time.Time)
	inventoryTicks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- runner.runResident(ctx, heartbeatTicks, inventoryTicks) }()
	defer func() {
		cancel()
		_ = awaitResidentStop(t, stopped)
	}()

	_ = awaitHeartbeat(t, portal.heartbeatSeen)
	awaitSignal(t, portal.inventorySeen, "first failed inventory")
	for i := 0; i < 4 && portal.inventoryCalls.Load() < 2; i++ {
		heartbeatTicks <- time.Unix(int64(i+1), 0)
		request := awaitHeartbeat(t, portal.heartbeatSeen)
		if request.LastUser == "fresh-user" {
			awaitSignal(t, portal.inventorySeen, "inventory retry")
			break
		}
	}
	if got := portal.inventoryCalls.Load(); got != 2 {
		t.Fatalf("failed inventory was not retried after presence: calls=%d", got)
	}
}

func TestStaleInventory401CannotRevokeRotatedCredential(t *testing.T) {
	// A portal is allowed to return the same opaque token value during recovery. The process-local
	// epoch must still fence an older in-flight request; token comparison alone is insufficient.
	newToken := testToken
	store := &fakeStateStore{state: agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: newToken}}
	portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: strings.Repeat("e", 64)}}
	runner := testRunner(store, portal)
	runner.state = store.state
	runner.credentialEpoch = 9
	runner.lastUser = "current-user"

	current, succeeded, err := runner.applyInventoryResult(context.Background(), inventoryResult{
		Credential: credentialSnapshot{Token: testToken, Epoch: 8},
		LastUser:   "stale-user",
		UsersKnown: true,
		Err:        errUnauthorized,
	})
	if current || succeeded || err != nil {
		t.Fatalf("stale result was not ignored: current=%v success=%v err=%v", current, succeeded, err)
	}
	if runner.state.Token != newToken || runner.credentialEpoch != 9 || runner.lastUser != "current-user" {
		t.Fatalf("stale 401 changed coordinator state: state=%#v epoch=%d user=%q", runner.state, runner.credentialEpoch, runner.lastUser)
	}
	if len(store.saves) != 0 || portal.enrollments != 0 {
		t.Fatalf("stale 401 caused durable mutation or enrollment: saves=%#v enrollments=%d", store.saves, portal.enrollments)
	}
}
