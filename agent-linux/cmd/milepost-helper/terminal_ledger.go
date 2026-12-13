package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

const (
	ledgerPath  = updaterDir + "/terminal-sessions.jsonl"
	ledgerLimit = 512 * 1024
)

var terminalRefRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

type terminalLedger struct {
	mu      sync.Mutex
	path    string
	open    func(string) (*os.File, error)
	replace func(string, []byte) error
	write   func(*os.File, []byte) (int, error)
}

type ledgerRecord struct {
	V      int    `json:"v"`
	Type   string `json:"t"`
	At     int64  `json:"at,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Hash   string `json:"nh,omitempty"`
	Exp    int64  `json:"exp,omitempty"`
	Admin  uint64 `json:"admin,omitempty"`
	Tenant uint64 `json:"tenant,omitempty"`
	Agent  uint64 `json:"agent,omitempty"`
	Reason string `json:"reason,omitempty"`
	Secs   *int64 `json:"secs,omitempty"`
	Exit   *int   `json:"exit,omitempty"`
}

func terminalOpenRecord(g termwire.Grant, now time.Time) ledgerRecord {
	h := sha256.Sum256([]byte(g.Nonce))
	return ledgerRecord{V: 1, Type: "open", At: now.Unix(), Ref: termwire.SessionRef(g.Nonce), Hash: hex.EncodeToString(h[:]),
		Exp: g.Exp, Admin: g.UserID, Tenant: g.TenantID, Agent: g.AgentID}
}

func (r ledgerRecord) valid() bool {
	if r.V != 1 {
		return false
	}
	if r.Type == "floor" {
		return r.Exp > 0 && r.Exp <= termwire.MaxID && r == (ledgerRecord{V: 1, Type: "floor", Exp: r.Exp})
	}
	if !terminalRefRE.MatchString(r.Ref) || r.At <= 0 {
		return false
	}
	if r.Type == "open" {
		return validTerminalWindow(r.Exp, time.Unix(r.At, 0)) && hexDigestRE.MatchString(r.Hash) &&
			r.Admin > 0 && r.Admin <= termwire.MaxID && r.Tenant > 0 && r.Tenant <= termwire.MaxID && r.Agent > 0 && r.Agent <= termwire.MaxID &&
			r.Reason == "" && r.Secs == nil && r.Exit == nil
	}
	if r.Type != "close" || r.Secs == nil || *r.Secs < 0 || r.Hash != "" || r.Exp != 0 || r.Admin != 0 || r.Tenant != 0 || r.Agent != 0 {
		return false
	}
	switch r.Reason {
	case "idle", "max_age", "error", "user_close", "socket_lost", "shell_exited", "cancelled", "conpty_failed":
		return true
	}
	return false
}

func appendLedgerLine(b *bytes.Buffer, r ledgerRecord) {
	_ = json.NewEncoder(b).Encode(r)
}

type ledgerState struct {
	rows []ledgerRecord
	live map[string]int64
}

func parseLedger(data []byte) (ledgerState, error) {
	state := ledgerState{live: make(map[string]int64)}
	if len(data) == 0 || data[len(data)-1] != '\n' || len(data) > ledgerLimit+1024 {
		return state, errTerminalData
	}
	for i, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		var r ledgerRecord
		if i >= 2000 || len(line) > 1024 || json.Unmarshal(line, &r) != nil || !r.valid() || (i == 0) != (r.Type == "floor") {
			return state, errTerminalData
		}
		// Only the helper writes these lines. Reject missing, extra or duplicate fields.
		encoded, _ := json.Marshal(r)
		if !bytes.Equal(line, encoded) {
			return state, errTerminalData
		}
		if r.Type == "open" {
			if state.live[r.Ref] != 0 {
				return state, errTerminalData
			}
			state.live[r.Ref] = r.At
		} else if r.Type == "close" {
			delete(state.live, r.Ref)
		}
		state.rows = append(state.rows, r)
	}
	return state, nil
}

func (s ledgerState) compact() []byte {
	floor := s.rows[0]
	var kept bytes.Buffer
	for i, r := range s.rows[1:] {
		// A long-lived session can outlast the retention window.
		if i+1 >= len(s.rows)-1000 || (r.Type == "open" && s.live[r.Ref] == r.At) {
			appendLedgerLine(&kept, r)
		} else if r.Exp > floor.Exp {
			floor.Exp = r.Exp
		}
	}
	var b bytes.Buffer
	appendLedgerLine(&b, floor)
	b.Write(kept.Bytes())
	return b.Bytes()
}

// Revalidate the file on each operation. A missing ledger cannot retain replay memory.
func (l *terminalLedger) update(now time.Time, fn func(ledgerState) ([]ledgerRecord, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Unix() <= 0 || now.Unix() > termwire.MaxID-150 {
		return errTerminalData
	}
	f, err := l.open(l.path)
	if os.IsNotExist(err) {
		var b bytes.Buffer
		appendLedgerLine(&b, ledgerRecord{V: 1, Type: "floor", Exp: now.Unix() + 150})
		if err := l.replace(l.path, b.Bytes()); err != nil {
			return err
		}
		f, err = l.open(l.path)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, ledgerLimit+1025))
	if err != nil {
		return err
	}
	if len(data) > ledgerLimit+1024 {
		return errTerminalData
	}
	end := bytes.LastIndexByte(data, '\n') + 1
	s, err := parseLedger(data[:end])
	if err != nil {
		return err
	}
	if end != len(data) {
		// A torn final append may have contained a spent nonce.
		s.rows[0].Exp = max(s.rows[0].Exp, now.Unix()+150)
		var repaired bytes.Buffer
		for _, r := range s.rows {
			appendLedgerLine(&repaired, r)
		}
		if err = f.Close(); err != nil {
			return err
		}
		data = repaired.Bytes()
		if err = l.replace(l.path, data); err != nil {
			return err
		}
		f, err = l.open(l.path)
		if err != nil {
			return err
		}
		defer f.Close()
	}
	if fn == nil {
		return nil
	}
	rows, err := fn(s)
	if err != nil || len(rows) == 0 {
		return err
	}
	var b bytes.Buffer
	for _, r := range rows {
		if !r.valid() {
			return errTerminalData
		}
		appendLedgerLine(&b, r)
		if r.Type == "open" {
			s.live[r.Ref] = r.At
		} else {
			delete(s.live, r.Ref)
		}
	}
	s.rows = append(s.rows, rows...)
	if len(s.rows) >= 2000 || len(data)+b.Len() >= ledgerLimit {
		if err := f.Close(); err != nil {
			return err
		}
		return l.replace(l.path, s.compact())
	}
	write := l.write
	if write == nil {
		write = (*os.File).Write
	}
	n, err := write(f, b.Bytes())
	if err == nil && n != b.Len() {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		if truncateErr := f.Truncate(int64(len(data))); truncateErr != nil {
			// Some filesystems cannot truncate an append-only handle.
			f.Close()
			if replaceErr := l.replace(l.path, data); replaceErr != nil {
				return replaceErr
			}
			return err
		}
		if syncErr := f.Sync(); syncErr != nil {
			return syncErr
		}
	}
	return err
}

func (l *terminalLedger) clockAhead(now time.Time) (bool, error) {
	var ahead bool
	err := l.update(now, func(s ledgerState) ([]ledgerRecord, error) {
		ahead = s.rows[0].Exp >= now.Unix()+150
		return nil, nil
	})
	return ahead, err
}

func (l *terminalLedger) recover(now time.Time) error {
	return l.update(now, func(s ledgerState) ([]ledgerRecord, error) {
		var rows []ledgerRecord
		for ref, at := range s.live {
			secs := max(int64(0), now.Unix()-at)
			rows = append(rows, ledgerRecord{V: 1, Type: "close", At: now.Unix(), Ref: ref, Reason: "error", Secs: &secs})
		}
		return rows, nil
	})
}

func (l *terminalLedger) Spend(g termwire.Grant, now time.Time) error {
	return l.update(now, func(s ledgerState) ([]ledgerRecord, error) {
		if !validTerminalWindow(g.Exp, now) || g.Exp <= s.rows[0].Exp {
			return nil, errInvalidGrant
		}
		r := terminalOpenRecord(g, now)
		for _, old := range s.rows {
			if old.Hash == r.Hash || old.Ref == r.Ref {
				return nil, errInvalidGrant
			}
		}
		return []ledgerRecord{r}, nil
	})
}

func (l *terminalLedger) reserved(g termwire.Grant, now time.Time) bool {
	return l.update(now, func(s ledgerState) ([]ledgerRecord, error) {
		want := terminalOpenRecord(g, now)
		want.At = s.live[want.Ref]
		if want.At != 0 && g.Exp > s.rows[0].Exp {
			for _, r := range s.rows {
				if r == want {
					return nil, nil
				}
			}
		}
		return nil, errInvalidGrant
	}) == nil
}

func (l *terminalLedger) Close(ref, reason string, secs int64, exit *int) error {
	now := time.Now()
	return l.update(now, func(s ledgerState) ([]ledgerRecord, error) {
		if s.live[ref] == 0 {
			return nil, errTerminalData
		}
		return []ledgerRecord{{V: 1, Type: "close", At: now.Unix(), Ref: ref, Reason: reason, Secs: &secs, Exit: exit}}, nil
	})
}
