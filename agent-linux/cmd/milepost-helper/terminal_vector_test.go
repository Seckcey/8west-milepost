package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestTerminalPHPGrantSignature(t *testing.T) {
	var v struct {
		Grant     string
		PublicKey string `json:"public_key_hex"`
		Inputs    struct {
			AgentID uint64 `json:"agent_id"`
			Now     int64
		} `json:"grant_inputs"`
	}
	data, err := os.ReadFile("../../internal/termwire/testdata/vector-grant-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(v.PublicKey)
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
