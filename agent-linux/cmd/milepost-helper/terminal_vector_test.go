package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestTerminalPHPGrantSignature(t *testing.T) {
	var v struct {
		Grant     string
		PublicKey string `json:"verify_with_base64"`
		Inputs    struct {
			AgentID uint64 `json:"agent_id"`
			Now     int64
		} `json:"inputs"`
	}
	data, err := os.ReadFile("../../internal/termwire/testdata/vector-grant-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	g, err := termwire.ParseGrant(v.Grant)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(v.Inputs.Now, 0)
	if err = verifyTerminalGrant(g, pub, v.Inputs.AgentID, now); err != nil {
		t.Fatal(err)
	}
	g.Sig[0] ^= 1
	if verifyTerminalGrant(g, pub, v.Inputs.AgentID, now) == nil {
		t.Fatal("accepted changed signature")
	}
}
