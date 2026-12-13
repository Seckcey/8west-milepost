package termwire

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestPHPGrant(t *testing.T) {
	var v struct {
		Grant  string
		Key    string `json:"terminal_key_hex"`
		Inputs struct {
			AgentID  uint64 `json:"agent_id"`
			UserID   uint64 `json:"user_id"`
			TenantID uint64 `json:"tenant_id"`
			Nonce    string `json:"snonce"`
			Exp      int64
		} `json:"grant_inputs"`
	}
	data, err := os.ReadFile("testdata/vector-grant-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	g, err := ParseGrant(v.Grant)
	in := v.Inputs
	if err != nil || g.AgentID != in.AgentID || g.UserID != in.UserID || g.TenantID != in.TenantID || g.Nonce != in.Nonce || g.Exp != in.Exp {
		t.Fatal("grant inputs differ")
	}
	key, err := hex.DecodeString(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(g.Payload))
	if hex.EncodeToString(mac.Sum(nil)) != g.MAC {
		t.Fatal("grant MAC differs")
	}
}
