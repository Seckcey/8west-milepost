package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
	mu            sync.Mutex
	path          string
	clockPath     string
	open          func(string) (*os.File, error)
	replace       func(string, []byte) error
	write         func(*os.File, []byte) (int, error)
	readClock     func(string) ([]byte, error)
	replaceClock  func(string, []byte) error
	now           func() time.Time
	mono          *monoClock
	readBootID    func() (string, error)
	clock         clockTracker
	clockWriteErr bool
}

func (l *terminalLedger) clockFile() string {
	if l.clockPath != "" {
		return l.clockPath
	}
	return filepath.Join(filepath.Dir(l.path), clockFileName)
}

func (l *terminalLedger) monoClock() monoClock {
	if l.mono != nil {
		return *l.mono
	}
	return defaultMonoClock()
}

// Read wall and elapsed clocks together while l.mu is held.
func (l *terminalLedger) readClocks(callerNow time.Time) (time.Time, time.Duration, string, bool, error) {
	var wall time.Time
	switch {
	case l.now != nil:
		wall = l.now()
	case !callerNow.IsZero():
		wall = callerNow
	default:
		wall = time.Now()
	}
	mc := l.monoClock()
	mono, err := mc.read()
	if err != nil {
		return time.Time{}, 0, "", false, errTerminalData
	}
	if !mc.isBootTime {
		return wall, mono, "", false, nil
	}
	readID := l.readBootID
	if readID == nil {
		readID = defaultBootID
	}
	bootID, err := readID()
	if err != nil || !bootIDRE.MatchString(bootID) {
		return time.Time{}, 0, "", false, errTerminalData
	}
	return wall, mono, bootID, true, nil
}

func (l *terminalLedger) loadClockFile() (*clockState, error) {
	read := l.readClock
	if read == nil {
		read = os.ReadFile
	}
	data, err := read(l.clockFile())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errTerminalData
	}
	st, err := parseClockState(data)
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (l *terminalLedger) saveClockFile(st clockState) error {
	data, err := encodeClockState(st)
	if err != nil {
		return err
	}
	replace := l.replaceClock
	if replace == nil {
		replace = l.replace
	}
	if err := replace(l.clockFile(), data); err != nil {
		l.clockWriteErr = true
		return err
	}
	l.clockWriteErr = false
	return nil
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

// Revalidate the ledger and clock files on each operation.
func (l *terminalLedger) update(callerNow time.Time, fn func(ledgerState, time.Time) ([]ledgerRecord, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.updateLocked(callerNow, false, false, fn)
}

func (l *terminalLedger) Tick() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	stepWall, mono, bootID, hasBoot, err := l.readClocks(time.Time{})
	if err != nil {
		return err
	}
	nowSec := stepWall.Unix()
	if nowSec <= 0 || nowSec > termwire.MaxID-terminalStartMargin {
		return errTerminalData
	}
	loaded, err := l.loadClockFile()
	if err != nil {
		return err
	}
	if loaded == nil || !l.clock.initialized {
		return l.updateLockedWithClocks(stepWall, mono, bootID, hasBoot, !l.clock.initialized, true, nil)
	}
	next := l.clock.clone()
	res := next.step(stepWall, mono)
	if res.minFloor > 0 {
		return l.updateLockedWithClocks(stepWall, mono, bootID, hasBoot, false, true, nil)
	}
	stampBoot(&next.state, bootID, mono, hasBoot)
	if l.clockWriteErr || !next.hasSaved || !next.state.sameContent(next.saved) {
		if err := l.saveClockFile(next.state); err != nil {
			return err
		}
		next.saved = next.state.clone()
		next.hasSaved = true
		next.lastWrite = mono
	}
	l.clock = next
	return nil
}

// Advance and save the clock file without touching the session ledger.
// Never creates a missing clock file so the ledger floor is always raised first.
func (l *terminalLedger) TickClock() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	stepWall, mono, bootID, hasBoot, err := l.readClocks(time.Time{})
	if err != nil {
		return err
	}
	nowSec := stepWall.Unix()
	if nowSec <= 0 || nowSec > termwire.MaxID-terminalStartMargin {
		return errTerminalData
	}
	loaded, err := l.loadClockFile()
	if err != nil {
		return err
	}
	if loaded == nil {
		return errTerminalData
	}
	var next clockTracker
	if !l.clock.initialized {
		next.start(loaded, stepWall, mono, bootID, hasBoot)
	} else {
		next = l.clock.clone()
		next.step(stepWall, mono)
	}
	stampBoot(&next.state, bootID, mono, hasBoot)
	if l.clockWriteErr || !next.hasSaved || !next.state.sameContent(next.saved) {
		if err := l.saveClockFile(next.state); err != nil {
			return err
		}
		next.saved = next.state.clone()
		next.hasSaved = true
		next.lastWrite = mono
	}
	l.clock = next
	return nil
}

func (l *terminalLedger) updateLocked(callerNow time.Time, startup, forceClockWrite bool, fn func(ledgerState, time.Time) ([]ledgerRecord, error)) error {
	stepWall, mono, bootID, hasBoot, err := l.readClocks(callerNow)
	if err != nil {
		return err
	}
	return l.updateLockedWithClocks(stepWall, mono, bootID, hasBoot, startup, forceClockWrite, fn)
}

func (l *terminalLedger) updateLockedWithClocks(stepWall time.Time, mono time.Duration, bootID string, hasBoot, startup, forceClockWrite bool, fn func(ledgerState, time.Time) ([]ledgerRecord, error)) error {
	nowSec := stepWall.Unix()
	if nowSec <= 0 || nowSec > termwire.MaxID-terminalStartMargin {
		return errTerminalData
	}
	loaded, err := l.loadClockFile()
	if err != nil {
		return err
	}
	var next clockTracker
	var minFloor int64
	clockMissing := loaded == nil
	spanChanged := false
	if startup || !l.clock.initialized || clockMissing {
		minFloor, clockMissing = next.start(loaded, stepWall, mono, bootID, hasBoot)
		spanChanged = true
	} else {
		next = l.clock.clone()
		res := next.step(stepWall, mono)
		spanChanged = res.spanChanged
		minFloor = res.minFloor
	}

	var f *os.File
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	var data []byte
	var s ledgerState
	needLedgerRewrite := false

	f, err = l.open(l.path)
	if os.IsNotExist(err) {
		floor := clampUnixAdd(next.state.Est, terminalStartMargin)
		if minFloor > floor {
			floor = minFloor
		}
		if !clockMissing {
			next.state.addClosed(nowSec, clampUnixAdd(nowSec, terminalStartMargin))
			spanChanged = true
		}
		s = ledgerState{
			rows: []ledgerRecord{{V: 1, Type: "floor", Exp: floor}},
			live: make(map[string]int64),
		}
		needLedgerRewrite = true
	} else if err != nil {
		return err
	} else {
		data, err = io.ReadAll(io.LimitReader(f, ledgerLimit+1025))
		if err != nil {
			return err
		}
		if len(data) > ledgerLimit+1024 {
			return errTerminalData
		}
		end := bytes.LastIndexByte(data, '\n') + 1
		s, err = parseLedger(data[:end])
		if err != nil {
			return err
		}
		if end != len(data) {
			// A torn final append may have contained a spent nonce.
			if clockMissing {
				s.rows[0].Exp = max(s.rows[0].Exp, clampUnixAdd(nowSec, terminalStartMargin))
			} else {
				s.rows[0].Exp = max(s.rows[0].Exp, clampUnixAdd(next.state.Est, terminalStartMargin))
				next.state.addClosed(nowSec, clampUnixAdd(nowSec, terminalStartMargin))
				spanChanged = true
			}
			needLedgerRewrite = true
		}
		if minFloor > s.rows[0].Exp {
			s.rows[0].Exp = minFloor
			needLedgerRewrite = true
		}
	}

	stampBoot(&next.state, bootID, mono, hasBoot)

	rewriteLedger := func() error {
		var repaired bytes.Buffer
		for _, r := range s.rows {
			appendLedgerLine(&repaired, r)
		}
		if f != nil {
			if err := f.Close(); err != nil {
				f = nil
				return err
			}
			f = nil
		}
		data = repaired.Bytes()
		if err := l.replace(l.path, data); err != nil {
			return err
		}
		var openErr error
		f, openErr = l.open(l.path)
		return openErr
	}

	persistClock := func() error {
		wantClockWrite := l.clockWriteErr || clockMissing || forceClockWrite || spanChanged || mono-next.lastWrite >= clockWriteInterval
		if wantClockWrite && (l.clockWriteErr || !next.hasSaved || !next.state.sameContent(next.saved)) {
			if err := l.saveClockFile(next.state); err != nil {
				return err
			}
			next.saved = next.state.clone()
			next.hasSaved = true
			next.lastWrite = mono
		}
		return nil
	}

	// Order writes for crash safety: when the clock file is missing, raise the
	// ledger floor before creating it; when present, persist closed spans first.
	if clockMissing {
		if needLedgerRewrite {
			if err := rewriteLedger(); err != nil {
				return err
			}
		}
		if err := persistClock(); err != nil {
			return err
		}
		l.clock = next
	} else {
		if err := persistClock(); err != nil {
			return err
		}
		if needLedgerRewrite {
			if err := rewriteLedger(); err != nil {
				return err
			}
		}
		l.clock = next
	}

	if fn == nil {
		return nil
	}
	rows, err := fn(s, stepWall)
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
			f = nil
			return err
		}
		f = nil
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
			f = nil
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

// Check readiness without mutating clock state or writing files.
func (l *terminalLedger) clockAhead(callerNow time.Time) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.clockWriteErr {
		return false, errTerminalData
	}
	stepWall, mono, bootID, hasBoot, err := l.readClocks(callerNow)
	if err != nil {
		return false, err
	}
	nowSec := stepWall.Unix()
	if nowSec <= 0 || nowSec > termwire.MaxID-terminalStartMargin {
		return false, errTerminalData
	}
	loaded, err := l.loadClockFile()
	if err != nil {
		return false, err
	}
	var preview clockTracker
	var minFloor int64
	clockMissing := loaded == nil
	if !l.clock.initialized || clockMissing {
		minFloor, clockMissing = preview.start(loaded, stepWall, mono, bootID, hasBoot)
	} else {
		preview = l.clock.clone()
		res := preview.step(stepWall, mono)
		minFloor = res.minFloor
	}
	f, err := l.open(l.path)
	if os.IsNotExist(err) {
		floor := clampUnixAdd(preview.state.Est, terminalStartMargin)
		if minFloor > floor {
			floor = minFloor
		}
		if !clockMissing {
			preview.state.addClosed(nowSec, clampUnixAdd(nowSec, terminalStartMargin))
		}
		return preview.state.blocksWindow(floor, nowSec), nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, ledgerLimit+1025))
	if err != nil {
		return false, err
	}
	if len(data) > ledgerLimit+1024 {
		return false, errTerminalData
	}
	end := bytes.LastIndexByte(data, '\n') + 1
	s, err := parseLedger(data[:end])
	if err != nil {
		return false, err
	}
	floor := s.rows[0].Exp
	if end != len(data) {
		if clockMissing {
			floor = max(floor, clampUnixAdd(nowSec, terminalStartMargin))
		} else {
			floor = max(floor, clampUnixAdd(preview.state.Est, terminalStartMargin))
			preview.state.addClosed(nowSec, clampUnixAdd(nowSec, terminalStartMargin))
		}
	}
	if minFloor > floor {
		floor = minFloor
	}
	return preview.state.blocksWindow(floor, nowSec), nil
}

func (l *terminalLedger) recover(callerNow time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.updateLocked(callerNow, true, true, func(s ledgerState, now time.Time) ([]ledgerRecord, error) {
		var rows []ledgerRecord
		for ref, at := range s.live {
			secs := max(int64(0), now.Unix()-at)
			rows = append(rows, ledgerRecord{V: 1, Type: "close", At: now.Unix(), Ref: ref, Reason: "error", Secs: &secs})
		}
		return rows, nil
	})
}

func (l *terminalLedger) Spend(g termwire.Grant, now time.Time) error {
	return l.update(now, func(s ledgerState, _ time.Time) ([]ledgerRecord, error) {
		if !validTerminalWindow(g.Exp, now) || l.clock.state.refuses(s.rows[0].Exp, g.Exp) {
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
	return l.update(now, func(s ledgerState, _ time.Time) ([]ledgerRecord, error) {
		want := terminalOpenRecord(g, now)
		want.At = s.live[want.Ref]
		if want.At != 0 && !l.clock.state.refuses(s.rows[0].Exp, g.Exp) {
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
	return l.update(time.Time{}, func(s ledgerState, now time.Time) ([]ledgerRecord, error) {
		if s.live[ref] == 0 {
			return nil, errTerminalData
		}
		return []ledgerRecord{{V: 1, Type: "close", At: now.Unix(), Ref: ref, Reason: reason, Secs: &secs, Exit: exit}}, nil
	})
}
