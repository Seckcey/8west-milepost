package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeStateStore struct {
	state      agentState
	loadsErr   error
	saveErr    error
	saveErrors []error
	saves      []agentState
	saveCalled chan struct{}
}

func TestAgentExitCodeTreatsDurableEnrollmentBlockAsContainedStop(t *testing.T) {
	if code := agentExitCode(nil); code != 0 {
		t.Fatalf("successful run exit code = %d, want 0", code)
	}
	if code := agentExitCode(context.Canceled); code != 0 {
		t.Fatalf("canceled run exit code = %d, want 0", code)
	}
	if code := agentExitCode(fmt.Errorf("wrapped: %w", errEnrollmentBlocked)); code != 0 {
		t.Fatalf("durably blocked run exit code = %d, want 0", code)
	}
	if code := agentExitCode(errors.New("unexpected failure")); code != 1 {
		t.Fatalf("unexpected failure exit code = %d, want 1", code)
	}
}

func (s *fakeStateStore) loadState() (agentState, error) { return s.state, s.loadsErr }
func (s *fakeStateStore) saveState(st agentState) error {
	s.saves = append(s.saves, st)
	if s.saveCalled != nil {
		select {
		case s.saveCalled <- struct{}{}:
		default:
		}
	}
	if len(s.saveErrors) != 0 {
		err := s.saveErrors[0]
		s.saveErrors = s.saveErrors[1:]
		if err != nil {
			return err
		}
	}
	if s.saveErr != nil {
		return s.saveErr
	}
	s.state = st
	return nil
}

type fakePortal struct {
	token          string
	lastHeartbeat  heartbeatRequest
	heartbeatErr   error
	inventoryErr   error
	enrollErr      error
	enrollResponse enrollResponse
	heartbeats     int
	inventories    int
	enrollments    int
	seenEnroll     enrollRequest
}

func (p *fakePortal) enroll(_ context.Context, request enrollRequest) (enrollResponse, error) {
	p.enrollments++
	p.seenEnroll = request
	return p.enrollResponse, p.enrollErr
}
func (p *fakePortal) heartbeat(_ context.Context, token string, request heartbeatRequest) (heartbeatResponse, error) {
	p.heartbeats++
	p.token = token
	p.lastHeartbeat = request
	if !reflect.DeepEqual(request.Capabilities, advertisedCapabilities) {
		return heartbeatResponse{}, errors.New("wrong capabilities")
	}
	return heartbeatResponse{}, p.heartbeatErr
}
func (p *fakePortal) postInventory(_ context.Context, token string, _ map[string]any) error {
	p.inventories++
	p.token = token
	return p.inventoryErr
}

type fakeLocalIPProvider struct {
	value     string
	refreshes int
	stops     int
}

func (p *fakeLocalIPProvider) Current() string { return p.value }
func (p *fakeLocalIPProvider) RequestRefresh() { p.refreshes++ }
func (p *fakeLocalIPProvider) Stop()           { p.stops++ }

func testRunner(store *fakeStateStore, portal *fakePortal) *agentRunner {
	source := &fakeHostSource{
		files: map[string][]byte{}, fileErrors: map[string]error{}, commands: map[string]commandResult{},
		filesystems: map[string][2]uint64{}, statErrors: map[string]error{}, arch: "amd64", cpus: 2,
	}
	return &agentRunner{
		cfg:   config{PortalURL: "https://example.test", EnrollmentKey: strings.Repeat("d", 64)},
		store: store, portal: portal, collector: &linuxInventoryCollector{source: source},
		localIP: &fakeLocalIPProvider{value: "192.0.2.10"},
	}
}

func TestUnauthorizedHeartbeatPersistsBlockWithoutReenrollment(t *testing.T) {
	store := &fakeStateStore{state: agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: testToken}}
	portal := &fakePortal{heartbeatErr: errUnauthorized, enrollResponse: enrollResponse{OK: true, Token: strings.Repeat("e", 64)}}
	runner := testRunner(store, portal)
	runner.state = store.state

	err := runner.runCycle(context.Background(), true)
	if !errors.Is(err, errEnrollmentBlocked) {
		t.Fatalf("401 did not enter the durable enrollment block: %v", err)
	}
	if portal.inventories != 0 || portal.enrollments != 0 {
		t.Fatalf("work continued after 401: inventory=%d enroll=%d", portal.inventories, portal.enrollments)
	}
	if len(store.saves) != 1 || store.saves[0].Token != "" || !store.saves[0].EnrollmentBlocked {
		t.Fatalf("revocation block persistence mismatch: %#v", store.saves)
	}
	if runner.state.AgentUID != store.saves[0].AgentUID {
		t.Fatal("stable identity changed during revocation")
	}
}

func TestPersistedEnrollmentBlockRefusesAllNetwork(t *testing.T) {
	store := &fakeStateStore{state: agentState{
		AgentUID: "12345678-1234-4234-9234-123456789abc", EnrollmentBlocked: true,
	}}
	portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: strings.Repeat("e", 64)}}
	runner := testRunner(store, portal)
	err := runner.run(context.Background(), true)
	if !errors.Is(err, errEnrollmentBlocked) {
		t.Fatalf("persisted block did not fail closed: %v", err)
	}
	if portal.enrollments != 0 || portal.heartbeats != 0 || portal.inventories != 0 || len(store.saves) != 0 {
		t.Fatalf("blocked restart used the network or mutated state: portal=%#v saves=%#v", portal, store.saves)
	}
}

func TestRevocationSaveFailureRetriesBlockWithoutReenrollment(t *testing.T) {
	oldState := agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: testToken}
	store := &fakeStateStore{state: oldState, saveErrors: []error{errors.New("disk temporarily full")}}
	portal := &fakePortal{heartbeatErr: errUnauthorized, enrollResponse: enrollResponse{OK: true, Token: strings.Repeat("e", 64)}}
	runner := testRunner(store, portal)
	runner.state = oldState

	firstErr := runner.runCycle(context.Background(), false)
	if firstErr == nil || portal.enrollments != 0 || runner.state.Token != "" || !runner.state.EnrollmentBlocked {
		t.Fatalf("failed revocation write did not stop enrollment: enroll=%d state=%#v portal=%q err=%v", portal.enrollments, runner.state, portal.token, firstErr)
	}
	if store.state.Token != testToken {
		t.Fatalf("failed revocation unexpectedly changed durable state: %#v", store.state)
	}

	secondErr := runner.runCycle(context.Background(), false)
	if !errors.Is(secondErr, errEnrollmentBlocked) {
		t.Fatalf("retry did not preserve the local enrollment block: %v", secondErr)
	}
	if portal.enrollments != 0 || portal.heartbeats != 1 || len(store.saves) != 2 {
		t.Fatalf("revocation retry order mismatch: portal=%#v saves=%#v", portal, store.saves)
	}
	if store.saves[0].Token != "" || !store.saves[0].EnrollmentBlocked ||
		store.saves[1].Token != "" || !store.saves[1].EnrollmentBlocked ||
		store.state.Token != "" || !store.state.EnrollmentBlocked {
		t.Fatalf("durable enrollment block was not retried exactly: saves=%#v state=%#v", store.saves, store.state)
	}
}

func TestUnauthorizedInventoryAlsoStops(t *testing.T) {
	store := &fakeStateStore{state: agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: testToken}}
	portal := &fakePortal{inventoryErr: errUnauthorized, enrollResponse: enrollResponse{OK: true, Token: strings.Repeat("f", 64)}}
	runner := testRunner(store, portal)
	runner.state = store.state
	err := runner.runCycle(context.Background(), true)
	if !errors.Is(err, errEnrollmentBlocked) || portal.heartbeats != 1 || portal.inventories != 1 || portal.enrollments != 0 {
		t.Fatalf("inventory 401 sequence mismatch: hb=%d inv=%d enroll=%d err=%v", portal.heartbeats, portal.inventories, portal.enrollments, err)
	}
	if !store.state.EnrollmentBlocked || store.state.Token != "" {
		t.Fatalf("inventory 401 did not persist the enrollment block: %#v", store.state)
	}
}

func TestOnceCreatesStableIdentityAndPersistsTokenBeforeUse(t *testing.T) {
	store := &fakeStateStore{}
	portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: testToken}}
	runner := testRunner(store, portal)
	if err := runner.run(context.Background(), true); err != nil {
		t.Fatalf("once failed: %v", err)
	}
	if len(store.saves) != 2 || !validUUID(store.saves[0].AgentUID) || store.saves[0].Token != "" || store.saves[1].Token != testToken {
		t.Fatalf("identity/token persistence mismatch: %#v", store.saves)
	}
	if portal.heartbeats != 1 || portal.inventories != 1 || portal.enrollments != 1 {
		t.Fatalf("once did not perform exact cycle: %#v", portal)
	}

	portal2 := &fakePortal{}
	runner2 := testRunner(store, portal2)
	if err := runner2.run(context.Background(), true); err != nil {
		t.Fatalf("second once failed: %v", err)
	}
	if portal2.enrollments != 0 || store.state.AgentUID != store.saves[0].AgentUID {
		t.Fatal("restart rotated stable identity or needlessly re-enrolled")
	}
}

func TestTokenPersistenceFailurePreventsAuthenticatedUse(t *testing.T) {
	store := &fakeStateStore{state: agentState{AgentUID: "12345678-1234-4234-9234-123456789abc"}, saveErr: errors.New("disk full")}
	portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: testToken}}
	runner := testRunner(store, portal)
	runner.state = store.state
	err := runner.enrollAndPersist(context.Background())
	if err == nil || runner.state.Token != "" {
		t.Fatalf("unpersisted token became active: state=%#v portal=%q err=%v", runner.state, portal.token, err)
	}
}

func TestClosedCapabilitiesAndCadence(t *testing.T) {
	want := []string{"heartbeat_presence", "inventory", "linux_host_health", "native_jobs_linux", "native_telemetry_linux"}
	if !reflect.DeepEqual(advertisedCapabilities, want) {
		t.Fatalf("capability drift: %v", advertisedCapabilities)
	}
	if heartbeatInterval.String() != "1m0s" || inventoryInterval.String() != "30m0s" {
		t.Fatalf("cadence drift: %s %s", heartbeatInterval, inventoryInterval)
	}
	if inventoryCollectionTimeout >= heartbeatInterval/2 {
		t.Fatalf("inventory collection can consume the heartbeat cadence: %s", inventoryCollectionTimeout)
	}
	if inventoryTaskTimeout >= heartbeatInterval {
		t.Fatalf("bounded inventory task can consume the heartbeat cadence: %s", inventoryTaskTimeout)
	}
}

func TestEnrollmentOSNameAlwaysCarriesDefinitiveLinuxPlatform(t *testing.T) {
	for _, distro := range []string{"Pop!_OS 24.04", "openSUSE Leap 16", "Windowsfx 11", "Windows Subsystem for Linux"} {
		store := &fakeStateStore{}
		portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: testToken}}
		runner := testRunner(store, portal)
		runner.state.AgentUID = "12345678-1234-4234-9234-123456789abc"
		collector := runner.collector.(*linuxInventoryCollector)
		source := collector.source.(*fakeHostSource)
		source.files["/etc/os-release"] = []byte("PRETTY_NAME=\"" + distro + "\"\nVERSION_ID=\"1\"\n")
		if err := runner.enrollAndPersist(context.Background()); err != nil {
			t.Fatalf("enrollment fixture %q failed: %v", distro, err)
		}
		if portal.seenEnroll.OSName != "Linux" {
			t.Errorf("conflicting distro label %q changed authoritative enrollment platform: %q", distro, portal.seenEnroll.OSName)
		}
	}
}

func TestFailedInventoryStaysDueForNextPresenceCycle(t *testing.T) {
	store := &fakeStateStore{state: agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: testToken}}
	portal := &fakePortal{inventoryErr: errors.New("temporary upload error")}
	runner := testRunner(store, portal)
	runner.state = store.state
	if err := runner.runCycle(context.Background(), true); err == nil {
		t.Fatal("first inventory failure was not surfaced")
	}
	portal.inventoryErr = nil
	if err := runner.runCycle(context.Background(), true); err != nil {
		t.Fatalf("due inventory retry failed: %v", err)
	}
	if portal.heartbeats != 2 || portal.inventories != 2 {
		t.Fatalf("failed inventory was not retried after next presence: hb=%d inv=%d", portal.heartbeats, portal.inventories)
	}
}

func TestPersistedIdentityAndTokenValidation(t *testing.T) {
	store := &fakeStateStore{state: agentState{AgentUID: "not-a-uuid", Token: testToken}}
	runner := testRunner(store, &fakePortal{})
	if err := runner.run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "agent_uid") {
		t.Fatalf("bad UUID accepted: %v", err)
	}
	store.state = agentState{AgentUID: "12345678-1234-4234-9234-123456789abc", Token: "bad"}
	if err := runner.run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "bearer") {
		t.Fatalf("bad token accepted: %v", err)
	}
}

func TestTokenWithoutIdentityFailsBeforeSaveOrNetwork(t *testing.T) {
	for _, token := range []string{testToken, "   \t"} {
		store := &fakeStateStore{state: agentState{Token: token}}
		portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: strings.Repeat("e", 64)}}
		runner := testRunner(store, portal)
		err := runner.run(context.Background(), true)
		if err == nil || !strings.Contains(err.Error(), "no agent_uid") {
			t.Fatalf("token without identity was not refused explicitly for %q: %v", token, err)
		}
		if len(store.saves) != 0 || portal.enrollments != 0 || portal.heartbeats != 0 || portal.inventories != 0 {
			t.Fatalf("token without identity caused mutation or network use for %q: saves=%#v portal=%#v", token, store.saves, portal)
		}
	}
}

func TestWhitespaceTokenWithoutIdentityFailsThroughFileStoreBeforeMutationOrNetwork(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	original := []byte("{\"token\":\"   \\t\"}\n")
	if err := os.WriteFile(statePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	store := newFileStore("unused", statePath)
	store.validateState = validateTestRegularFile
	store.validateOpenState = validateTestOpenedRegularFile
	portal := &fakePortal{enrollResponse: enrollResponse{OK: true, Token: testToken}}
	source := &fakeHostSource{
		files: map[string][]byte{}, fileErrors: map[string]error{}, commands: map[string]commandResult{},
		filesystems: map[string][2]uint64{}, statErrors: map[string]error{}, arch: "amd64", cpus: 2,
	}
	runner := &agentRunner{
		cfg:       config{PortalURL: "https://example.test", EnrollmentKey: strings.Repeat("d", 64)},
		store:     store,
		portal:    portal,
		collector: &linuxInventoryCollector{source: source},
		localIP:   &fakeLocalIPProvider{value: "192.0.2.10"},
	}
	err := runner.run(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "no agent_uid") {
		t.Fatalf("whitespace token without identity was not refused: %v", err)
	}
	if portal.enrollments != 0 || portal.heartbeats != 0 || portal.inventories != 0 {
		t.Fatalf("invalid protected state reached the network: %#v", portal)
	}
	after, readErr := os.ReadFile(statePath)
	if readErr != nil || !reflect.DeepEqual(after, original) {
		t.Fatalf("invalid protected state was rewritten before refusal: after=%q err=%v", after, readErr)
	}
}
