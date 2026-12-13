package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Mirror the strict pre-terminal decoder independently of the helper types.
type legacyHelperReply struct {
	OK          bool   `json:"ok"`
	Status      string `json:"status"`
	ExitCode    int    `json:"exit_code"`
	Output      string `json:"output"`
	UpdateState string `json:"update_state"`
	Features    struct {
		Available      bool `json:"available"`
		Command        bool `json:"command"`
		ServiceControl bool `json:"service_control"`
		PackageInstall bool `json:"package_install"`
		Reboot         bool `json:"reboot"`
		AgentUpdate    bool `json:"agent_update"`
	} `json:"features"`
}

func helperExchange(t *testing.T, server *helperServer, line string, uid uint32) []byte {
	t.Helper()
	a, b := unixPair(t)
	go server.serve(b, uid, identity{})
	if _, err := io.WriteString(a, line+"\n"); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(a)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLegacyHelperGoldens(t *testing.T) {
	server := helperServer{terminals: newTerminalManager(), policy: func(string) (policy, error) {
		return policy{AllowedServices: []string{"sample.service"}, AllowReboot: true}, nil
	}, confirm: func(uint32) error { return nil }}
	for _, action := range []string{"status", "execute", "confirm_update", "update_result"} {
		t.Run(action, func(t *testing.T) {
			req := `{"action":"` + action + `"}`
			data := helperExchange(t, &server, req, uint32(os.Geteuid()))
			want, err := os.ReadFile(filepath.Join("testdata", action+".golden"))
			if err != nil || !bytes.Equal(data, want) {
				t.Fatal("legacy response changed")
			}
			d := json.NewDecoder(bytes.NewReader(data))
			d.DisallowUnknownFields()
			if d.Decode(new(legacyHelperReply)) != nil || d.Decode(new(any)) != io.EOF {
				t.Fatal("legacy strict decoder failed")
			}
			raw, err := json.Marshal(request{Action: action})
			if err != nil || string(raw) != req {
				t.Fatal("legacy request changed")
			}
		})
	}
}

func TestTerminalDispatchStrict(t *testing.T) {
	for _, line := range []string{
		`{"action":"terminal_status","grant":""}`, `{"action":"terminal_status","action":"terminal_status"}`,
		`{"Action":"terminal_status"}`, `{"action":"terminal_status"} {}`, `{"action":"terminal_other"}`,
		`{"action":"terminal_bind","agent_uid":"test","hostname":"test","os_version":"test","bearer":""}`,
		`{"action":"terminal_bind","agent_id":1}`, `{"action":"terminal_bind_commit","agent_uid":"x"}`,
		`{"action":"terminal_open","grant":"bad","cols":20,"rows":5,"sid":"x"}`,
		`{"action":"terminal_open","grant":"bad","cols":null,"rows":5}`,
		`{"action":"terminal_open","grant":"bad","cols":50.0,"rows":5}`,
	} {
		if _, err := decodeTerminalRequest([]byte(line)); err == nil {
			t.Fatal("invalid terminal request accepted")
		}
	}
	for _, line := range []string{
		`{"action":"terminal_status"}`, `{"action":"terminal_bind_commit","token":"` + bindRequestFixture().Bearer + `"}`,
		`{"action":"terminal_open","grant":"bad","cols":20,"rows":5}`,
		`{"action":"terminal_bind","agent_uid":"` + bindUID + `","bearer":"` + bindRequestFixture().Bearer + `","recover":false}`,
	} {
		if _, err := decodeTerminalRequest([]byte(line)); err != nil {
			t.Fatal("valid request shape refused")
		}
	}
	server := helperServer{terminals: newTerminalManager()}
	req := `{"action":"terminal_open","grant":"bad","cols":20,"rows":5}`
	data := helperExchange(t, &server, req, uint32(os.Geteuid()))
	if string(data) != "{\"ok\":false,\"reason\":\"grant_invalid\"}\n" {
		t.Fatal("terminal action entered legacy handler")
	}
	a, b := unixPair(t)
	go server.serve(b, uint32(os.Geteuid())+1, identity{})
	data, err := io.ReadAll(a)
	if err != nil || !bytes.Contains(data, []byte("peer authorization failed")) {
		t.Fatal("terminal bypassed peer check")
	}
}
