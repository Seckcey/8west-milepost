package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

const (
	clockFileName        = "terminal-clock.json"
	clockPath            = updaterDir + "/" + clockFileName
	clockFileLimit       = 4096
	clockMaxSpans        = 4
	terminalGrantTTL     = 120
	terminalGrantWindow  = 150
	terminalStartMargin  = 165 // 120 grant life + 30 save interval + 15 portal difference
	terminalReadyLow     = terminalGrantTTL - 15
	terminalReadyHigh    = terminalGrantTTL + 15
	clockBehindLimit     = 25
	clockStepTolerance   = 5 * time.Second
	clockConfirmDuration = 10 * time.Minute
	clockWriteInterval   = 30 * time.Second
)

var bootIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// monoClock pins one elapsed-time source for the life of the process.
type monoClock struct {
	read       func() (time.Duration, error)
	isBootTime bool
}

func newMonoClock(probe func() (time.Duration, error)) monoClock {
	if probe != nil {
		if _, err := probe(); err == nil {
			return monoClock{read: probe, isBootTime: true}
		}
	}
	start := time.Now()
	return monoClock{
		read: func() (time.Duration, error) {
			return time.Since(start), nil
		},
	}
}

// A grant is refused once its time has passed, even if the clock changes.
type clockSpan struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

type clockState struct {
	V      int         `json:"v"`
	Est    int64       `json:"est"`
	BootID string      `json:"boot_id,omitempty"`
	BootMS *int64      `json:"boot_ms,omitempty"`
	Open   *clockSpan  `json:"open,omitempty"`
	Closed []clockSpan `json:"closed,omitempty"`
}

func stampBoot(st *clockState, bootID string, mono time.Duration, hasBoot bool) {
	if !hasBoot || !bootIDRE.MatchString(bootID) || mono < 0 {
		st.BootID = ""
		st.BootMS = nil
		return
	}
	ms := int64(mono / time.Millisecond)
	if ms < 0 || ms > termwire.MaxID {
		st.BootID = ""
		st.BootMS = nil
		return
	}
	st.BootID = bootID
	st.BootMS = &ms
}

func clampUnixAdd(base, delta int64) int64 {
	if delta <= 0 {
		return base
	}
	if base >= termwire.MaxID-delta {
		return termwire.MaxID
	}
	return base + delta
}

func (s clockState) clone() clockState {
	out := clockState{V: s.V, Est: s.Est, BootID: s.BootID}
	if s.BootMS != nil {
		ms := *s.BootMS
		out.BootMS = &ms
	}
	if s.Open != nil {
		open := *s.Open
		out.Open = &open
	}
	if len(s.Closed) > 0 {
		out.Closed = append([]clockSpan(nil), s.Closed...)
	}
	return out
}

func (s clockState) sameContent(other clockState) bool {
	if s.V != other.V || s.Est != other.Est || s.BootID != other.BootID || (s.BootMS == nil) != (other.BootMS == nil) {
		return false
	}
	if (s.Open == nil) != (other.Open == nil) {
		return false
	}
	if s.Open != nil && *s.Open != *other.Open {
		return false
	}
	if len(s.Closed) != len(other.Closed) {
		return false
	}
	for i := range s.Closed {
		if s.Closed[i] != other.Closed[i] {
			return false
		}
	}
	return true
}

func parseClockInt(fields map[string]json.RawMessage, key string) (int64, bool) {
	raw := fields[key]
	if raw == nil {
		return 0, false
	}
	trimmed := bytes.TrimSpace(raw)
	var v int64
	if json.Unmarshal(trimmed, &v) != nil || !bytes.Equal(trimmed, []byte(strconv.FormatInt(v, 10))) {
		return 0, false
	}
	return v, true
}

func parseClockSpan(data []byte) (clockSpan, bool) {
	fields, err := terminalObject(data)
	if err != nil || len(fields) != 2 {
		return clockSpan{}, false
	}
	from, ok1 := parseClockInt(fields, "from")
	to, ok2 := parseClockInt(fields, "to")
	if !ok1 || !ok2 || from <= 0 || from > to || to > termwire.MaxID {
		return clockSpan{}, false
	}
	return clockSpan{From: from, To: to}, true
}

func parseClockState(data []byte) (clockState, error) {
	if len(data) == 0 || len(data) > clockFileLimit {
		return clockState{}, errTerminalData
	}
	fields, err := terminalObject(data)
	if err != nil {
		return clockState{}, errTerminalData
	}
	v, okV := parseClockInt(fields, "v")
	est, okEst := parseClockInt(fields, "est")
	if !okV || v != 1 || !okEst || est <= 0 || est > termwire.MaxID {
		return clockState{}, errTerminalData
	}
	expected := 2
	s := clockState{V: 1, Est: est}
	_, hasBootID := fields["boot_id"]
	_, hasBootMS := fields["boot_ms"]
	if hasBootID != hasBootMS {
		return clockState{}, errTerminalData
	}
	if hasBootID {
		expected += 2
		var bootID string
		if !terminalField(fields, "boot_id", &bootID) || !bootIDRE.MatchString(bootID) {
			return clockState{}, errTerminalData
		}
		bootMS, okMS := parseClockInt(fields, "boot_ms")
		if !okMS || bootMS < 0 || bootMS > termwire.MaxID {
			return clockState{}, errTerminalData
		}
		s.BootID = bootID
		s.BootMS = &bootMS
	}
	if rawOpen, ok := fields["open"]; ok {
		expected++
		span, valid := parseClockSpan(rawOpen)
		if !valid {
			return clockState{}, errTerminalData
		}
		s.Open = &span
	}
	if rawClosed, ok := fields["closed"]; ok {
		expected++
		if bytes.Equal(bytes.TrimSpace(rawClosed), []byte("null")) {
			return clockState{}, errTerminalData
		}
		var items []json.RawMessage
		if json.Unmarshal(rawClosed, &items) != nil || len(items) > clockMaxSpans {
			return clockState{}, errTerminalData
		}
		for _, item := range items {
			span, valid := parseClockSpan(item)
			if !valid {
				return clockState{}, errTerminalData
			}
			s.Closed = append(s.Closed, span)
		}
	}
	if len(fields) != expected {
		return clockState{}, errTerminalData
	}
	return s, nil
}

func encodeClockState(s clockState) ([]byte, error) {
	s.V = 1
	if len(s.Closed) == 0 {
		s.Closed = nil
	}
	if s.BootID == "" || s.BootMS == nil {
		s.BootID = ""
		s.BootMS = nil
	} else if !bootIDRE.MatchString(s.BootID) || *s.BootMS < 0 || *s.BootMS > termwire.MaxID {
		return nil, errTerminalData
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, errTerminalData
	}
	b = append(b, '\n')
	if len(b) > clockFileLimit {
		return nil, errTerminalData
	}
	return b, nil
}

func (s *clockState) normalizeClosed() {
	if len(s.Closed) == 0 {
		s.Closed = nil
		return
	}
	sorted := append([]clockSpan(nil), s.Closed...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].From != sorted[j].From {
			return sorted[i].From < sorted[j].From
		}
		return sorted[i].To < sorted[j].To
	})
	merged := make([]clockSpan, 0, len(sorted))
	for _, sp := range sorted {
		if len(merged) > 0 && sp.From <= clampUnixAdd(merged[len(merged)-1].To, 1) {
			if sp.To > merged[len(merged)-1].To {
				merged[len(merged)-1].To = sp.To
			}
			continue
		}
		merged = append(merged, sp)
	}
	for len(merged) > clockMaxSpans {
		best := 0
		bestGap := merged[1].From - merged[0].To
		for i := 1; i < len(merged)-1; i++ {
			if gap := merged[i+1].From - merged[i].To; gap < bestGap {
				best = i
				bestGap = gap
			}
		}
		if merged[best+1].To > merged[best].To {
			merged[best].To = merged[best+1].To
		}
		merged = append(merged[:best+1], merged[best+2:]...)
	}
	s.Closed = merged
}

func (s *clockState) addClosed(from, to int64) {
	if from <= 0 {
		from = 1
	}
	if to > termwire.MaxID {
		to = termwire.MaxID
	}
	if from > to {
		return
	}
	s.Closed = append(append([]clockSpan(nil), s.Closed...), clockSpan{From: from, To: to})
	s.pruneClosed()
	s.normalizeClosed()
}

func (s *clockState) pruneClosed() bool {
	if len(s.Closed) == 0 {
		return false
	}
	kept := make([]clockSpan, 0, len(s.Closed))
	for _, sp := range s.Closed {
		if sp.To > s.Est {
			kept = append(kept, sp)
		}
	}
	changed := len(kept) != len(s.Closed)
	if len(kept) == 0 {
		s.Closed = nil
	} else {
		s.Closed = kept
	}
	return changed
}

func (s clockState) refuses(floor, exp int64) bool {
	if exp <= floor || exp <= s.Est {
		return true
	}
	if s.Open != nil && exp >= s.Open.From && exp <= s.Open.To {
		return true
	}
	for _, sp := range s.Closed {
		if exp >= sp.From && exp <= sp.To {
			return true
		}
	}
	return false
}

func (s clockState) blocksWindow(floor, nowSec int64) bool {
	if s.Est-nowSec > clockBehindLimit {
		return true
	}
	lo := clampUnixAdd(nowSec, terminalReadyLow)
	hi := clampUnixAdd(nowSec, terminalReadyHigh)
	if lo <= floor || lo <= s.Est {
		return true
	}
	if s.Open != nil && s.Open.From <= hi && s.Open.To >= lo {
		return true
	}
	for _, sp := range s.Closed {
		if sp.From <= hi && sp.To >= lo {
			return true
		}
	}
	return false
}

type clockStepResult struct {
	spanChanged bool
	minFloor    int64
}

type clockTracker struct {
	state       clockState
	saved       clockState
	hasSaved    bool
	initialized bool
	lastWall    time.Time
	lastMono    time.Duration
	monoCarry   time.Duration
	openCarry   time.Duration
	stableWall  time.Time
	stableMono  time.Duration
	lastWrite   time.Duration
}

func wallOnly(now time.Time) time.Time {
	return time.Unix(0, now.UnixNano())
}

func (c *clockTracker) clone() clockTracker {
	out := *c
	out.state = c.state.clone()
	out.saved = c.saved.clone()
	return out
}

func (c *clockTracker) reset(state clockState, saved *clockState, now time.Time, mono time.Duration) {
	w := wallOnly(now)
	c.state = state.clone()
	if saved != nil {
		c.saved = saved.clone()
		c.hasSaved = true
	} else {
		c.saved = clockState{}
		c.hasSaved = false
	}
	c.initialized = true
	c.lastWall = w
	c.lastMono = mono
	c.monoCarry = 0
	c.openCarry = 0
	c.stableWall = w
	c.stableMono = mono
	c.lastWrite = mono
}

func (c *clockTracker) start(loaded *clockState, now time.Time, mono time.Duration, bootID string, hasBoot bool) (int64, bool) {
	nowSec := now.Unix()
	if loaded == nil {
		st := clockState{V: 1, Est: nowSec}
		stampBoot(&st, bootID, mono, hasBoot)
		c.reset(st, nil, now, mono)
		return clampUnixAdd(nowSec, terminalStartMargin), true
	}
	st := loaded.clone()
	st.V = 1
	var stopDeltaSec int64
	var stopCarry time.Duration
	if hasBoot && bootID != "" && st.BootID == bootID && st.BootMS != nil {
		curMS := int64(mono / time.Millisecond)
		if curMS > *st.BootMS {
			delta := time.Duration(curMS-*st.BootMS) * time.Millisecond
			stopDeltaSec = int64(delta / time.Second)
			stopCarry = delta % time.Second
		}
	}
	if stopDeltaSec > 0 {
		st.Est = clampUnixAdd(st.Est, stopDeltaSec)
	}
	st.pruneClosed()
	st.normalizeClosed()
	if st.Open != nil {
		closeTo := clampUnixAdd(st.Open.To, stopDeltaSec)
		closeTo = clampUnixAdd(closeTo, terminalStartMargin)
		st.addClosed(st.Open.From, closeTo)
		st.Open = nil
	}
	minFloor := clampUnixAdd(st.Est, terminalStartMargin)
	if nowSec > st.Est {
		st.Open = &clockSpan{From: nowSec, To: nowSec}
	}
	stampBoot(&st, bootID, mono, hasBoot)
	c.reset(st, loaded, now, mono)
	c.monoCarry = stopCarry
	return minFloor, false
}

func (c *clockTracker) step(now time.Time, mono time.Duration) clockStepResult {
	wall := wallOnly(now)
	wallSec := now.Unix()
	dMono := mono - c.lastMono
	if dMono < 0 {
		dMono = 0
	}
	c.monoCarry += dMono
	if adv := int64(c.monoCarry / time.Second); adv > 0 {
		c.state.Est = clampUnixAdd(c.state.Est, adv)
		c.monoCarry -= time.Duration(adv) * time.Second
	}
	if c.state.Open != nil {
		c.openCarry += dMono
		if adv := int64(c.openCarry / time.Second); adv > 0 {
			c.state.Open.To = clampUnixAdd(c.state.Open.To, adv)
			c.openCarry -= time.Duration(adv) * time.Second
		}
	} else {
		c.openCarry = 0
	}
	projected := c.lastWall.Add(dMono)
	stepDiff := wall.Sub(projected)
	stableProjected := c.stableWall.Add(mono - c.stableMono)
	cumDiff := wall.Sub(stableProjected)

	var res clockStepResult
	toleranceSec := int64(clockStepTolerance / time.Second)
	switch {
	case stepDiff < -clockStepTolerance || cumDiff < -clockStepTolerance:
		c.stableWall = wall
		c.stableMono = mono
		if c.state.Open != nil {
			end := c.state.Open.To
			if p := projected.Unix(); p > end {
				end = p
			}
			if sp := stableProjected.Unix(); sp > end {
				end = sp
			}
			c.state.addClosed(c.state.Open.From, clampUnixAdd(end, terminalGrantWindow))
			c.state.Open = nil
			c.openCarry = 0
			res.spanChanged = true
		}
		if wallSec > clampUnixAdd(c.state.Est, toleranceSec) {
			c.state.Open = &clockSpan{From: wallSec, To: wallSec}
			c.openCarry = 0
			res.spanChanged = true
		}
	case stepDiff > clockStepTolerance || cumDiff > clockStepTolerance:
		c.stableWall = wall
		c.stableMono = mono
		res.minFloor = clampUnixAdd(c.state.Est, terminalGrantWindow)
		if wallSec > clampUnixAdd(c.state.Est, toleranceSec) {
			if c.state.Open == nil {
				c.state.Open = &clockSpan{From: wallSec, To: wallSec}
				c.openCarry = 0
				res.spanChanged = true
			} else {
				projEnd := c.state.Open.To
				if p := projected.Unix(); p > projEnd {
					projEnd = p
				}
				if wallSec > clampUnixAdd(projEnd, terminalGrantWindow) {
					c.state.addClosed(c.state.Open.From, clampUnixAdd(projEnd, terminalGrantWindow))
					c.state.Open = &clockSpan{From: wallSec, To: wallSec}
					c.openCarry = 0
					res.spanChanged = true
				} else if wallSec > c.state.Open.To {
					c.state.Open.To = wallSec
					c.openCarry = 0
					res.spanChanged = true
				}
			}
		}
	default:
		if mono-c.stableMono >= clockConfirmDuration {
			if wallSec > c.state.Est {
				c.state.Est = wallSec
				c.monoCarry = 0
			}
		}
		if c.state.Open != nil {
			if c.state.Open.To <= c.state.Est && wallSec <= c.state.Est {
				c.state.Open = nil
				c.openCarry = 0
				res.spanChanged = true
			} else {
				end := wallSec
				if p := projected.Unix(); p > end {
					end = p
				}
				if sp := stableProjected.Unix(); sp > end {
					end = sp
				}
				if end > c.state.Open.To {
					c.state.Open.To = end
					c.openCarry = 0
				}
			}
		} else if wallSec > clampUnixAdd(c.state.Est, toleranceSec) {
			c.state.Open = &clockSpan{From: wallSec, To: wallSec}
			c.openCarry = 0
			res.spanChanged = true
		}
	}
	if c.state.pruneClosed() {
		res.spanChanged = true
	}
	if c.state.Open != nil && c.state.Open.To <= c.state.Est && wallSec <= c.state.Est {
		c.state.Open = nil
		c.openCarry = 0
		res.spanChanged = true
	}
	c.lastWall = wall
	c.lastMono = mono
	return res
}
