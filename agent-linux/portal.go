package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	maxRequestBytes  = 1_400_000
	maxResponseBytes = 64 * 1024
	requestTimeout   = 15 * time.Second
)

var errUnauthorized = errors.New("portal authentication rejected")
var errJobResultConflict = errors.New("portal rejected contradictory job result")

type enrollRequest struct {
	EnrollmentKey string `json:"enrollment_key"`
	AgentUID      string `json:"agent_uid"`
	Hostname      string `json:"hostname"`
	OSName        string `json:"os_name"`
	OSVersion     string `json:"os_version"`
	AgentVersion  string `json:"agent_version"`
}

type enrollResponse struct {
	OK    bool   `json:"ok"`
	Token string `json:"token"`
}

type heartbeatRequest struct {
	TerminalKeyID string   `json:"terminal_key_id,omitempty"`
	LastUser      string   `json:"last_user"`
	LocalIP       string   `json:"local_ip"`
	AgentVersion  string   `json:"agent_version"`
	Capabilities  []string `json:"capabilities"`
}

type heartbeatResponse struct {
	AgentID     uint64 `json:"agent_id"`
	RotateToken bool   `json:"rotate_token"`
	TerminalKey string `json:"terminal_key"`
	RealtimeURL string `json:"realtime_url"`
}

type jobEnvelope struct {
	ID      json.RawMessage `json:"id"`
	JobType string          `json:"job_type"`
	Payload string          `json:"payload"`
}

type jobPollResponse struct {
	OK  bool         `json:"ok"`
	Job *jobEnvelope `json:"job"`
}

type jobResultRequest struct {
	JobID    json.RawMessage `json:"job_id"`
	Status   string          `json:"status"`
	ExitCode int             `json:"exit_code"`
	Output   string          `json:"output"`
}

type portalClient struct {
	baseURL string
	http    *http.Client
}

func newPortalClient(baseURL string) (*portalClient, error) {
	normalized, err := normalizePortalURL(baseURL)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &portalClient{
		baseURL: normalized,
		http: &http.Client{
			Transport: transport,
			Timeout:   requestTimeout,
			// Exact API endpoints must not redirect. This prevents a 307/308 from replaying the
			// enrollment key or bearer-authorized body anywhere else.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *portalClient) enroll(ctx context.Context, req enrollRequest) (enrollResponse, error) {
	var response enrollResponse
	status, body, err := c.post(ctx, "/api/enroll.php", false, "", req)
	if err != nil {
		return response, err
	}
	if status != http.StatusOK {
		return response, fmt.Errorf("portal returned HTTP %d", status)
	}
	if err := decodeJSONResponse(body, &response); err != nil {
		return response, fmt.Errorf("enrollment response: %w", err)
	}
	if !response.OK || response.Token == "" {
		return response, errors.New("portal did not accept enrollment")
	}
	return response, nil
}

func (c *portalClient) heartbeat(ctx context.Context, token string, req heartbeatRequest) (heartbeatResponse, error) {
	status, body, err := c.post(ctx, "/api/heartbeat.php", true, token, req)
	if err != nil {
		return heartbeatResponse{}, err
	}
	if err := requireOKResponse(status, body); err != nil {
		return heartbeatResponse{}, err
	}
	var response heartbeatResponse
	// Optional transport metadata cannot invalidate a presence receipt.
	if decodeJSONResponse(body, &response) != nil {
		return heartbeatResponse{}, nil
	}
	return response, nil
}

func (c *portalClient) postInventory(ctx context.Context, token string, inventory map[string]any) error {
	status, body, err := c.post(ctx, "/api/inventory.php", true, token, inventory)
	if err != nil {
		return err
	}
	return requireOKResponse(status, body)
}

func (c *portalClient) postNativeTelemetry(ctx context.Context, token string, telemetry map[string]any) error {
	status, body, err := c.post(ctx, "/api/native_telemetry.php", true, token, map[string]any{"native_telemetry": telemetry})
	if err != nil {
		return err
	}
	return requireOKResponse(status, body)
}

func (c *portalClient) pollJob(ctx context.Context, token string) (*jobEnvelope, error) {
	status, body, err := c.get(ctx, "/api/jobs.php", token)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("portal returned HTTP %d", status)
	}
	var response jobPollResponse
	if err := decodeJSONResponse(body, &response); err != nil {
		return nil, fmt.Errorf("job response: %w", err)
	}
	if !response.OK {
		return nil, errors.New("portal did not confirm job poll")
	}
	return response.Job, nil
}

func (c *portalClient) postJobResult(ctx context.Context, token string, result jobResultRequest) error {
	status, body, err := c.post(ctx, "/api/jobs.php", true, token, result)
	if err != nil {
		return err
	}
	if status == http.StatusConflict {
		return errJobResultConflict
	}
	return requireOKResponse(status, body)
}

func (c *portalClient) get(ctx context.Context, path, token string) (int, []byte, error) {
	return c.getBounded(ctx, path, token, maxResponseBytes)
}

func (c *portalClient) getBounded(ctx context.Context, path, token string, maximum int64) (int, []byte, error) {
	token = strings.TrimSpace(token)
	if !validBearerToken(token) {
		return 0, nil, errors.New("authenticated request refused without a valid bearer token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return 0, nil, errors.New("construct portal request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "MilepostLinuxAgent/"+agentVersion)
	req.Header.Set("Authorization", "Bearer "+token)
	client := c.http
	if maximum > maxResponseBytes {
		clone := *c.http
		clone.Timeout = 0
		client = &clone
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, errors.New("portal request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, nil, errUnauthorized
	}
	limited := io.LimitReader(resp.Body, maximum+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return resp.StatusCode, nil, errors.New("read portal response")
	}
	if int64(len(body)) > maximum {
		return resp.StatusCode, nil, errors.New("portal response exceeds bounded limit")
	}
	return resp.StatusCode, body, nil
}

func (c *portalClient) post(ctx context.Context, path string, authenticated bool, token string, payload any) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("encode request: %w", err)
	}
	if len(body) > maxRequestBytes {
		return 0, nil, errors.New("request exceeds bounded payload limit")
	}
	token = strings.TrimSpace(token)
	if authenticated && !validBearerToken(token) {
		return 0, nil, errors.New("authenticated request refused without a valid bearer token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New("construct portal request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "MilepostLinuxAgent/"+agentVersion)
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, errors.New("portal request failed")
	}
	defer resp.Body.Close()
	// Authentication rejection is authoritative as soon as the response headers arrive. Do not
	// let an oversized, malformed, stalled, or unreadable error body prevent the caller from
	// durably clearing a rejected bearer credential.
	if authenticated && resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, nil, errUnauthorized
	}
	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	responseBody, err := io.ReadAll(limited)
	if err != nil {
		return resp.StatusCode, nil, errors.New("read portal response")
	}
	if len(responseBody) > maxResponseBytes {
		return resp.StatusCode, nil, errors.New("portal response exceeds bounded limit")
	}
	return resp.StatusCode, responseBody, nil
}

func requireOKResponse(status int, body []byte) error {
	if status == http.StatusUnauthorized {
		return errUnauthorized
	}
	if status != http.StatusOK {
		return fmt.Errorf("portal returned HTTP %d", status)
	}
	var response struct {
		OK bool `json:"ok"`
	}
	if err := decodeJSONResponse(body, &response); err != nil {
		return fmt.Errorf("portal response: %w", err)
	}
	if !response.OK {
		return errors.New("portal response did not confirm success")
	}
	return nil
}

func decodeJSONResponse(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON")
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing response data")
	}
	return nil
}
