package main

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

type capabilityRefreshHelper struct {
	mu        sync.Mutex
	status    helperStatus
	deadlines []time.Duration
}

func (h *capabilityRefreshHelper) setStatus(status helperStatus) {
	h.mu.Lock()
	h.status = status
	h.mu.Unlock()
}

func (h *capabilityRefreshHelper) Execute(context.Context, nativeJobPayload) operationResult {
	return operationResult{Status: "error", ExitCode: 77, Output: "not used"}
}

func (h *capabilityRefreshHelper) UpdateResult(context.Context, string) updateResolution {
	return updateResolution{Err: errors.New("not used")}
}

func (h *capabilityRefreshHelper) Status(ctx context.Context) helperStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		h.deadlines = append(h.deadlines, time.Until(deadline))
	} else {
		h.deadlines = append(h.deadlines, 0)
	}
	return h.status
}

func (*capabilityRefreshHelper) ConfirmUpdate(context.Context) error { return nil }

type capabilityRefreshPortal struct {
	mu         sync.Mutex
	heartbeats []heartbeatRequest
}

func (*capabilityRefreshPortal) enroll(context.Context, enrollRequest) (enrollResponse, error) {
	return enrollResponse{}, errors.New("not used")
}

func (p *capabilityRefreshPortal) heartbeat(_ context.Context, _ string, request heartbeatRequest) (heartbeatResponse, error) {
	p.mu.Lock()
	request.Capabilities = append([]string(nil), request.Capabilities...)
	p.heartbeats = append(p.heartbeats, request)
	p.mu.Unlock()
	return heartbeatResponse{}, nil
}

func (*capabilityRefreshPortal) postInventory(context.Context, string, map[string]any) error {
	return errors.New("not used")
}

func (p *capabilityRefreshPortal) capabilities(t *testing.T, index int) []string {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if index < 0 || index >= len(p.heartbeats) {
		t.Fatalf("heartbeat %d missing from %#v", index, p.heartbeats)
	}
	return append([]string(nil), p.heartbeats[index].Capabilities...)
}

func TestOptionalCapabilitiesRefreshAfterHelperRecoveryAndFailure(t *testing.T) {
	helper := &capabilityRefreshHelper{}
	portal := &capabilityRefreshPortal{}
	runner := &agentRunner{
		state:      agentState{Token: testToken},
		portal:     portal,
		operations: &operationExecutor{helper: helper},
	}

	if err := runner.runHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := portal.capabilities(t, 0); !reflect.DeepEqual(got, advertisedCapabilities) {
		t.Fatalf("unavailable helper capabilities = %v", got)
	}

	helper.setStatus(helperStatus{
		Available: true, Command: true, ServiceControl: true, AgentUpdate: true,
	})
	if err := runner.runHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantAvailable := append(append([]string(nil), advertisedCapabilities...),
		"native_command_linux", "native_privileged_linux", "native_update_linux")
	if got := portal.capabilities(t, 1); !reflect.DeepEqual(got, wantAvailable) {
		t.Fatalf("recovered helper capabilities = %v, want %v", got, wantAvailable)
	}

	helper.setStatus(helperStatus{})
	if err := runner.runHeartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := portal.capabilities(t, 2); !reflect.DeepEqual(got, advertisedCapabilities) {
		t.Fatalf("failed helper left stale capabilities = %v", got)
	}
}

func TestCapabilityProbeIsBoundedAndSnapshotsAreIndependent(t *testing.T) {
	helper := &capabilityRefreshHelper{status: helperStatus{Available: true, Command: true}}
	runner := &agentRunner{operations: &operationExecutor{helper: helper}}

	const workers = 32
	results := make(chan []string, workers)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			results <- runner.capabilitiesForHeartbeat(context.Background())
		}()
	}
	group.Wait()
	close(results)
	want := append(append([]string(nil), advertisedCapabilities...), "native_command_linux")
	for got := range results {
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("concurrent capability snapshot = %v, want %v", got, want)
		}
		got[0] = "mutated-by-caller"
	}
	if got := runner.capabilitiesForHeartbeat(context.Background()); !reflect.DeepEqual(got, want) {
		t.Fatalf("caller mutation escaped into later snapshot: %v", got)
	}

	helper.mu.Lock()
	deadlines := append([]time.Duration(nil), helper.deadlines...)
	helper.mu.Unlock()
	if len(deadlines) != workers+1 {
		t.Fatalf("status probe count = %d, want %d", len(deadlines), workers+1)
	}
	for _, remaining := range deadlines {
		if remaining <= 0 || remaining > helperCapabilityProbeTimeout+50*time.Millisecond {
			t.Fatalf("helper status deadline = %s, bound = %s", remaining, helperCapabilityProbeTimeout)
		}
	}
}
