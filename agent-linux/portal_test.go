package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const testToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestNormalizePortalURL(t *testing.T) {
	valid := map[string]string{
		"https://example.com/":             "https://example.com",
		"https://example.com/milepost/":    "https://example.com/milepost",
		"HTTPS://example.com:8443/support": "https://example.com:8443/support",
	}
	for input, want := range valid {
		got, err := normalizePortalURL(input)
		if err != nil || got != want {
			t.Errorf("normalize(%q)=%q,%v want %q", input, got, err, want)
		}
	}
	invalid := []string{
		"", "http://example.com", "https://user:pass@example.com", "https://example.com?q=x",
		"https://example.com/#frag", "https://example.com/../admin", "https://example.com/%2e%2e/admin",
		" https://example.com ", "https://",
	}
	for _, input := range invalid {
		if _, err := normalizePortalURL(input); err == nil {
			t.Errorf("normalize(%q) unexpectedly accepted", input)
		}
	}
}

func TestPortalExactOutboundContracts(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodPost || r.URL.RawQuery != "" {
			t.Errorf("unsafe request target: %s %s", r.Method, r.URL.String())
		}
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/enroll.php":
			if r.Header.Get("Authorization") != "" {
				t.Error("enrollment carried authorization header")
			}
			var request enrollRequest
			if err := json.Unmarshal(body, &request); err != nil || request.EnrollmentKey != strings.Repeat("b", 64) {
				t.Errorf("enroll body mismatch: %s err=%v", body, err)
			}
			_, _ = io.WriteString(w, `{"ok":true,"token":"`+testToken+`","heartbeat_secs":999,"realtime_url":"wss://ignored"}`)
		case "/api/heartbeat.php":
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				t.Error("heartbeat bearer missing")
			}
			var request map[string]any
			_ = json.Unmarshal(body, &request)
			if _, exists := request["linux_host_health"]; exists {
				t.Error("health must never ride the presence heartbeat")
			}
			if len(request) != 4 {
				t.Errorf("heartbeat contains unapproved keys: %#v", request)
			}
			_, _ = io.WriteString(w, `{"ok":true,"pending_jobs":99,"unknown_directive":{"danger":true}}`)
		case "/api/inventory.php":
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				t.Error("inventory bearer missing")
			}
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := &portalClient{baseURL: server.URL, http: server.Client()}
	response, err := client.enroll(context.Background(), enrollRequest{EnrollmentKey: strings.Repeat("b", 64)})
	if err != nil || response.Token != testToken {
		t.Fatalf("enroll failed: %#v %v", response, err)
	}
	hb := heartbeatRequest{LastUser: "alice", LocalIP: "192.0.2.1", AgentVersion: agentVersion, Capabilities: advertisedCapabilities}
	if _, err := client.heartbeat(context.Background(), response.Token, hb); err != nil {
		t.Fatalf("heartbeat failed: %v", err)
	}
	if err := client.postInventory(context.Background(), response.Token, map[string]any{"linux_health": map[string]any{"schema": linuxHealthSchema}}); err != nil {
		t.Fatalf("inventory failed: %v", err)
	}
	if want := []string{"/api/enroll.php", "/api/heartbeat.php", "/api/inventory.php"}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("unexpected API surface: %v", paths)
	}
}

func TestConcurrentAuthenticatedRequestsUseImmutableCredentialSnapshots(t *testing.T) {
	tokenA := strings.Repeat("a", 64)
	tokenB := strings.Repeat("b", 64)
	want := map[string]string{"request-a": "Bearer " + tokenA, "request-b": "Bearer " + tokenB}
	serverErrors := make(chan error, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request heartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			serverErrors <- err
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if got := r.Header.Get("Authorization"); got != want[request.LastUser] {
			serverErrors <- errors.New("credential snapshot crossed concurrent request")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()

	client := &portalClient{baseURL: server.URL, http: server.Client()}
	var wg sync.WaitGroup
	clientErrors := make(chan error, 2)
	for identity, token := range map[string]string{"request-a": tokenA, "request-b": tokenB} {
		identity, token := identity, token
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := client.heartbeat(context.Background(), token, heartbeatRequest{
				LastUser: identity, AgentVersion: agentVersion, Capabilities: advertisedCapabilities,
			})
			clientErrors <- err
		}()
	}
	wg.Wait()
	close(clientErrors)
	close(serverErrors)
	for err := range clientErrors {
		if err != nil {
			t.Fatalf("concurrent heartbeat failed: %v", err)
		}
	}
	for err := range serverErrors {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestPortal401AndBoundaries(t *testing.T) {
	if err := requireOKResponse(http.StatusUnauthorized, []byte(`{"ok":false}`)); !errors.Is(err, errUnauthorized) {
		t.Fatalf("401 did not map to revocation sentinel: %v", err)
	}
	client := &portalClient{baseURL: "https://example.invalid", http: http.DefaultClient}
	if _, err := client.heartbeat(context.Background(), "", heartbeatRequest{}); err == nil || !strings.Contains(err.Error(), "valid bearer") {
		t.Fatalf("tokenless request was not refused locally: %v", err)
	}
	tooLarge := map[string]any{"blob": strings.Repeat("x", maxRequestBytes)}
	if err := client.postInventory(context.Background(), testToken, tooLarge); err == nil || !strings.Contains(err.Error(), "bounded") {
		t.Fatalf("oversize request not refused: %v", err)
	}
}

func TestAuthenticated401WinsOverOversizedResponseBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+1024))
	}))
	defer server.Close()

	client := &portalClient{baseURL: server.URL, http: server.Client()}
	_, err := client.heartbeat(context.Background(), testToken, heartbeatRequest{})
	if !errors.Is(err, errUnauthorized) {
		t.Fatalf("oversized 401 response bypassed revocation sentinel: %v", err)
	}
}

func TestPortalDoesNotReplayRedirectOrLeakBody(t *testing.T) {
	requests := 0
	secret := strings.Repeat("c", 64)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, `{"error":"`+secret+`"}`)
	}))
	defer server.Close()
	httpClient := server.Client()
	httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	client := &portalClient{baseURL: server.URL, http: httpClient}
	_, err := client.enroll(context.Background(), enrollRequest{EnrollmentKey: secret})
	if err == nil || requests != 1 {
		t.Fatalf("redirect was followed: requests=%d err=%v", requests, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("portal response body secret leaked into error")
	}
}

func TestConfiguredPortalClientRefusesUpdateRedirect(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Location", "/api/native_update.php?arch=amd64")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client, err := newPortalClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client.http.Transport = server.Client().Transport
	status, _, err := client.getBounded(context.Background(), "/api/native_update.php?arch=amd64", testToken, 64*1024)
	if err != nil || status != http.StatusTemporaryRedirect || requests != 1 {
		t.Fatalf("update redirect followed or accepted: status=%d err=%v requests=%d", status, err, requests)
	}
}

func TestMalformedHeartbeatCannotAcknowledgeUpdate(t *testing.T) {
	for _, body := range []string{`not-json`, `{"ok":false}`, `{"ok":true} trailing`} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		client := &portalClient{baseURL: server.URL, http: server.Client()}
		helper := &helperFake{}
		runner := &agentRunner{portal: client, state: agentState{Token: testToken}, localIP: &fakeLocalIPProvider{},
			operations: &operationExecutor{helper: helper}, capabilities: advertisedCapabilities}
		if err := runner.runHeartbeat(context.Background()); err == nil {
			t.Fatalf("malformed heartbeat accepted: %q", body)
		}
		if helper.confirmCalls != 0 {
			t.Fatalf("malformed heartbeat acknowledged update: %q", body)
		}
		server.Close()
	}
}

func TestEnrollResponseRequiresValidJSONAndSuccess(t *testing.T) {
	for _, body := range [][]byte{[]byte(`not-json`), []byte(`{"ok":false}`), []byte(`{"ok":true} trailing`)} {
		var response enrollResponse
		if err := decodeJSONResponse(body, &response); err == nil && response.OK && response.Token != "" {
			t.Fatalf("bad body accepted: %q", body)
		}
	}
}
