package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func signedTerminalGrant(t *testing.T, priv ed25519.PrivateKey, nonce string, exp int64) string {
	t.Helper()
	fields := fmt.Sprintf("17.7.3.system.admin.%s.%d", nonce, exp)
	sig := ed25519.Sign(priv, []byte("milepost-linux-terminal-grant-v3|v2."+fields))
	return fmt.Sprintf("v3.%s.%s.%x", fields, strings.Repeat("a", 64), sig)
}

func TestTerminalVerifier(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := signedTerminalGrant(t, priv, strings.Repeat("A", 22), 1120)
	g, err := termwire.ParseGrant(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		now   int64
		id    uint64
		valid bool
	}{{970, 17, true}, {1119, 17, true}, {1120, 17, false}, {969, 17, false}, {1000, 18, false}, {1000, 0, false}} {
		if (verifyTerminalGrant(g, pub, tc.id, time.Unix(tc.now, 0)) == nil) != tc.valid {
			t.Errorf("window or local binding: %+v", tc)
		}
	}
	now := time.Unix(1000, 0)
	if verifyTerminalGrant(g, nil, 17, now) == nil {
		t.Fatal("missing key")
	}
	for _, mutate := range []func(*termwire.Grant){
		func(v *termwire.Grant) { v.UserID++ }, func(v *termwire.Grant) { v.TenantID++ }, func(v *termwire.Grant) { v.Exp++ },
		func(v *termwire.Grant) { v.Nonce = strings.Repeat("A", 21) + "Q" },
		func(v *termwire.Grant) { v.Sig = make([]byte, 64) },
		func(v *termwire.Grant) { v.Payload = "{}"; v.Sig = ed25519.Sign(priv, []byte(v.Payload)) },
		func(v *termwire.Grant) {
			v.Payload = "arbitrary"
			v.Sig = ed25519.Sign(priv, []byte("milepost-linux-terminal-grant-v3|"+v.Payload))
		},
	} {
		bad := g
		mutate(&bad)
		if verifyTerminalGrant(bad, pub, 17, now) == nil {
			t.Fatal("verified caller-controlled bytes")
		}
	}
	if _, _, err := verifyReleaseEnvelope(base64.StdEncoding.EncodeToString([]byte("{}")), base64.StdEncoding.EncodeToString(g.Sig), pub, "amd64", "0.0.0", now); err == nil {
		t.Fatal("terminal signature accepted for update")
	}
}
