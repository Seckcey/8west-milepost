package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

var (
	terminalUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	enrollmentKeyRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type terminalBinding struct {
	AgentUID string `json:"agent_uid"`
	AgentID  uint64 `json:"agent_id"`
}

func (b terminalBinding) bound() bool { return b.AgentID != 0 }

type terminalPending struct {
	V          int    `json:"v"`
	AgentUID   string `json:"agent_uid"`
	Token      string `json:"token"`
	CreatedAt  int64  `json:"created_at"`
	Unresolved bool   `json:"unresolved"`
}

const (
	bindApplied byte = iota + 1
	bindRefused
	bindLegacy
)

type terminalBindPace struct {
	At      int64
	Outcome byte
}

func (p terminalBindPace) paced(now time.Time, pending bool) bool {
	if p.At == 0 || (pending && p.Outcome == bindApplied) {
		return false
	}
	delay := 10 * time.Minute
	if p.Outcome == bindLegacy {
		delay = 24 * time.Hour
	}
	elapsed := now.Unix() - p.At
	return elapsed >= 0 && elapsed < int64(delay/time.Second)
}

type terminalBinder struct {
	portal, key string
	transport   http.RoundTripper
	pace        *terminalBindPace
	save        func(terminalBinding) error
	savePending func(terminalPending) error
}

func bindSuccess(token string, b terminalBinding) terminalResponse {
	bound := b.bound()
	return terminalResponse{OK: true, Token: token, AgentID: &b.AgentID, Bound: &bound}
}

func (b terminalBinder) bind(ctx context.Context, req terminalRequest, prior terminalBinding, p terminalPending, now time.Time) terminalResponse {
	unavailable := terminalResponse{Reason: "unavailable"}
	if !terminalUID.MatchString(req.AgentUID) || !hexDigestRE.MatchString(req.Bearer) {
		return unavailable
	}
	if (prior.bound() && prior.AgentUID != req.AgentUID) || ((req.Recover || p.Unresolved) && p.Token != "" && p.AgentUID != req.AgentUID) {
		return terminalResponse{Reason: "uid_mismatch"}
	}
	if req.Recover {
		if p.Token == "" {
			return terminalResponse{Reason: "none_pending"}
		}
		return bindSuccess(p.Token, prior)
	}
	if !p.Unresolved && b.pace.paced(now, p.Token != "") {
		return terminalResponse{Reason: "paced"}
	}
	if !enrollmentKeyRE.MatchString(b.key) || now.Unix() <= 0 || now.Unix() > termwire.MaxID {
		return unavailable
	}
	u, err := url.Parse(b.portal)
	if err != nil || len(b.portal) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		strings.ContainsAny(b.portal, "?#\\ ") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") ||
		strings.Contains(strings.ToLower(u.EscapedPath()), "%2e") {
		return unavailable
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/enroll.php"
	u.RawPath = ""
	if p.Token == "" {
		var raw [32]byte
		if _, err = rand.Read(raw[:]); err != nil {
			return unavailable
		}
		p = terminalPending{V: 1, CreatedAt: now.Unix(), Token: hex.EncodeToString(raw[:])}
	}
	p.AgentUID = req.AgentUID
	p.Unresolved = true
	h := sha256.Sum256([]byte(p.Token))
	body, err := json.Marshal(map[string]string{
		"enrollment_key": b.key, "agent_uid": p.AgentUID, "os_name": "Linux",
		"agent_version": helperVersion, "rotation_token_sha256": hex.EncodeToString(h[:]),
	})
	if err != nil || b.savePending(p) != nil {
		return unavailable
	}
	usingProposal := req.Bearer == p.Token
	answer := b.rotate(ctx, u.String(), body, req.Bearer)
	if answer.kind == "not_rotation" {
		usingProposal = true
		answer = b.rotate(ctx, u.String(), body, p.Token)
	}
	p.Unresolved = false
	switch answer.kind {
	case "applied", "already":
		if (answer.kind == "already") != usingProposal {
			return unavailable
		}
		binding := terminalBinding{AgentUID: req.AgentUID, AgentID: answer.id}
		if (binding != prior && b.save(binding) != nil) || b.savePending(p) != nil {
			return unavailable
		}
		*b.pace = terminalBindPace{now.Unix(), bindApplied}
		return bindSuccess(p.Token, binding)
	case "not_rotation", "refused":
		if b.savePending(p) != nil {
			return unavailable
		}
		*b.pace = terminalBindPace{now.Unix(), bindRefused}
		return terminalResponse{Reason: "refused"}
	case "legacy":
		// The old portal already invalidated B. Keep its token recoverable too.
		p.Token = answer.token
		_ = b.savePending(p)
		*b.pace = terminalBindPace{now.Unix(), bindLegacy}
		return bindSuccess(p.Token, terminalBinding{})
	}
	return unavailable
}

type rotationAnswer struct {
	kind, token string
	id          uint64
}

func (b terminalBinder) rotate(ctx context.Context, endpoint string, body []byte, bearer string) rotationAnswer {
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return rotationAnswer{}
	}
	post.Header.Set("Content-Type", "application/json")
	post.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := b.transport.RoundTrip(post)
	if err != nil {
		return rotationAnswer{}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		if resp.StatusCode == http.StatusForbidden {
			data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
			fields, parseErr := terminalObject(data)
			var reason string
			if err == nil && len(data) <= 65536 && parseErr == nil && terminalField(fields, "error", &reason) && reason == "not_rotation" {
				return rotationAnswer{kind: "not_rotation"}
			}
		}
		return rotationAnswer{kind: "refused"}
	}
	if resp.StatusCode != http.StatusOK {
		return rotationAnswer{}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(data) > 65536 {
		return rotationAnswer{}
	}
	fields, err := terminalObject(data)
	var a rotationAnswer
	var ok bool
	if err != nil || !terminalField(fields, "ok", &ok) || !ok || !terminalField(fields, "token", &a.token) {
		return rotationAnswer{}
	}
	if fields["rotation"] == nil && hexDigestRE.MatchString(a.token) {
		return rotationAnswer{kind: "legacy", token: a.token}
	}
	var heartbeat int
	if a.token != "" || !terminalField(fields, "rotation", &a.kind) || (a.kind != "applied" && a.kind != "already") ||
		!terminalField(fields, "agent_id", &a.id) || a.id == 0 || a.id > termwire.MaxID || !terminalField(fields, "heartbeat_secs", &heartbeat) || heartbeat != 60 {
		return rotationAnswer{}
	}
	return a
}
