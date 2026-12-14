package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

var errInvalidGrant = errors.New("invalid terminal grant")

func validTerminalWindow(exp int64, now time.Time) bool {
	t := now.Unix()
	return t > 0 && exp > t && exp <= termwire.MaxID && exp-t <= terminalGrantWindow
}

func verifyTerminalGrant(g termwire.Grant, pub ed25519.PublicKey, boundAgentID uint64, now time.Time) error {
	if len(pub) != ed25519.PublicKeySize || g.AgentID != boundAgentID || boundAgentID == 0 || boundAgentID > termwire.MaxID ||
		g.UserID == 0 || g.UserID > termwire.MaxID || g.TenantID == 0 || g.TenantID > termwire.MaxID ||
		!validTerminalWindow(g.Exp, now) || termwire.SessionRef(g.Nonce) == "" {
		return errInvalidGrant
	}
	// The relay's HMAC payload is never an input to root signature verification.
	msg := fmt.Sprintf("milepost-linux-terminal-grant-v3|v2.%d.%d.%d.system.admin.%s.%d", g.AgentID, g.UserID, g.TenantID, g.Nonce, g.Exp)
	if !ed25519.Verify(pub, []byte(msg), g.Sig) {
		return errInvalidGrant
	}
	return nil
}
