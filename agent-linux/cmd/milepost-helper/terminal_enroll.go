package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

var (
	terminalUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	enrollmentKeyRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type terminalBinding struct {
	AgentUID     string `json:"agent_uid"`
	AgentID      uint64 `json:"agent_id,omitempty"`
	LastAttempt  int64  `json:"last_attempt,omitempty"`
	PendingUntil int64  `json:"pending_until,omitempty"`
}

func (b terminalBinding) bound() bool {
	return b.AgentID != 0 && b.PendingUntil == 0
}

func (b terminalBinding) pending(now time.Time) bool {
	return b.LastAttempt > 0 && now.Unix() >= b.LastAttempt && now.Unix() < b.PendingUntil
}

func (b *terminalBinding) commit(now time.Time) bool {
	if !b.pending(now) || b.AgentID == 0 {
		return false
	}
	b.PendingUntil = 0
	return true
}

type terminalBinder struct {
	portal    string
	key       string
	transport http.RoundTripper
	save      func(terminalBinding) error
}

func (b terminalBinder) bind(ctx context.Context, req terminalRequest, prior terminalBinding, now time.Time) terminalResponse {
	unavailable := terminalResponse{Reason: "unavailable"}
	if !terminalUID.MatchString(req.AgentUID) || (req.Bearer != "" && !hexDigestRE.MatchString(req.Bearer)) ||
		strings.TrimSpace(req.Hostname) == "" || utf8.RuneCountInString(req.Hostname) > 128 || utf8.RuneCountInString(req.OSVersion) > 64 ||
		strings.IndexFunc(req.Hostname+req.OSVersion, unicode.IsControl) >= 0 || !enrollmentKeyRE.MatchString(b.key) ||
		now.Unix() <= 0 || now.Unix() > termwire.MaxID-3600 || now.Unix() < prior.LastAttempt {
		return unavailable
	}
	uid := prior.AgentUID
	if uid == "" {
		uid = req.AgentUID
	} else if uid != req.AgentUID {
		return terminalResponse{Reason: "uid_mismatch"}
	}
	next := terminalBinding{AgentUID: uid, LastAttempt: now.Unix(), PendingUntil: now.Unix() + 3600}
	if prior.pending(now) {
		next.PendingUntil = prior.PendingUntil
	} else if prior.LastAttempt > 0 && now.Unix()-prior.LastAttempt < 600 {
		return terminalResponse{Reason: "paced"}
	}

	u, err := url.Parse(b.portal)
	if err != nil || len(b.portal) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		strings.ContainsAny(b.portal, "?#\\ ") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") ||
		strings.Contains(strings.ToLower(u.EscapedPath()), "%2e") {
		return unavailable
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/enroll.php"
	u.RawPath = ""
	body, err := json.Marshal(map[string]string{"enrollment_key": b.key, "agent_uid": uid, "hostname": req.Hostname,
		"os_name": "Linux", "os_version": req.OSVersion, "agent_version": helperVersion})
	if err != nil {
		return unavailable
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return unavailable
	}
	post.Header.Set("Content-Type", "application/json")
	if req.Bearer != "" {
		post.Header.Set("Authorization", "Bearer "+req.Bearer)
	}
	// Invalidate the old ID before the portal can rotate the credential.
	if b.save(next) != nil {
		return unavailable
	}
	resp, err := b.transport.RoundTrip(post)
	if err != nil {
		return unavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusUnauthorized, http.StatusGone, http.StatusTooManyRequests, http.StatusBadRequest:
		next.PendingUntil = 0
		if b.save(next) != nil {
			return unavailable
		}
		return terminalResponse{Reason: "refused"}
	case http.StatusOK:
	default:
		return unavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(data) > 65536 {
		return unavailable
	}
	fields, err := readTerminalObject(data, true)
	var ok bool
	var token string
	if err != nil || !terminalField(fields, "ok", &ok) || !ok || !terminalField(fields, "token", &token) || !hexDigestRE.MatchString(token) {
		return unavailable
	}
	// The old token is already dead, even if the portal omitted a usable ID.
	unavailable.Token = token
	if !terminalField(fields, "agent_id", &next.AgentID) || next.AgentID == 0 || next.AgentID > termwire.MaxID {
		next.AgentID = 0
		next.PendingUntil = 0
		_ = b.save(next)
		return unavailable
	}
	if b.save(next) != nil {
		return unavailable
	}
	return terminalResponse{OK: true, Token: token, AgentID: next.AgentID}
}
