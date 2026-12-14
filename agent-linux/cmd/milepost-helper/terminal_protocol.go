package main

func decodeTerminalRequest(data []byte) (terminalRequest, error) {
	var r terminalRequest
	fields, err := terminalObject(data)
	if err != nil || !terminalField(fields, "action", &r.Action) {
		return terminalRequest{}, errTerminalData
	}
	switch r.Action {
	case "terminal_bind_commit":
		if len(fields) == 2 && terminalField(fields, "token", &r.Token) && hexDigestRE.MatchString(r.Token) {
			return r, nil
		}
	case "terminal_status":
		if len(fields) == 1 {
			return r, nil
		}
	case "terminal_bind":
		if len(fields) == 4 && terminalField(fields, "agent_uid", &r.AgentUID) && terminalField(fields, "bearer", &r.Bearer) &&
			terminalField(fields, "recover", &r.Recover) && terminalUID.MatchString(r.AgentUID) && hexDigestRE.MatchString(r.Bearer) {
			return r, nil
		}
	case "terminal_open":
		if len(fields) == 4 && terminalField(fields, "grant", &r.Grant) && terminalField(fields, "cols", &r.Cols) &&
			terminalField(fields, "rows", &r.Rows) {
			return r, nil
		}
	}
	return terminalRequest{}, errTerminalData
}

type terminalRequest struct {
	peerUID  uint32
	Action   string
	AgentUID string
	Bearer   string
	Token    string
	Recover  bool
	Grant    string
	Cols     int
	Rows     int
}

type terminalResponse struct {
	OK       bool            `json:"ok"`
	Reason   string          `json:"reason,omitempty"`
	Terminal *terminalStatus `json:"terminal,omitempty"`
	Token    string          `json:"token,omitempty"`
	AgentID  *uint64         `json:"agent_id,omitempty"`
	Bound    *bool           `json:"bound,omitempty"`
}

type terminalStatus struct {
	Version     string `json:"version"`
	Bound       bool   `json:"bound"`
	AgentUID    string `json:"agent_uid"`
	AgentID     uint64 `json:"agent_id"`
	BindPending bool   `json:"bind_pending"`
	Ready       bool   `json:"ready"`
	Reason      string `json:"reason"`
}
