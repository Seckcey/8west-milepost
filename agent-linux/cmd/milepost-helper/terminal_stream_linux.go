package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

type terminalEnd struct {
	reason string
	exit   *int
}

func terminalInput(agent *net.UnixConn, master *os.File, activity chan<- time.Time, done <-chan struct{}) terminalEnd {
	failed := terminalEnd{reason: "error"}
	for {
		kind, p, err := termwire.ReadFrame(agent)
		if err != nil {
			var network net.Error
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network) {
				return terminalEnd{reason: "socket_lost"}
			}
			return failed
		}
		switch kind {
		case termwire.Input:
			if master.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil {
				return failed
			}
			select {
			case <-done:
				return failed
			default:
			}
			if _, err := master.Write(p); err != nil {
				return failed
			}
			select {
			case activity <- time.Now():
			case <-done:
				return failed
			}
		case termwire.Resize:
			if resizeTerminal(master, int(binary.BigEndian.Uint16(p)), int(binary.BigEndian.Uint16(p[2:]))) != nil {
				return failed
			}
		case termwire.Close:
			return terminalEnd{reason: [...]string{"", "user_close", "socket_lost", "cancelled", "error"}[p[0]]}
		default:
			return failed
		}
	}
}

func terminalOutput(agent *net.UnixConn, master *os.File, done <-chan struct{}) string {
	buf := make([]byte, termwire.MaxFrame)
	for {
		n, err := master.Read(buf)
		if n > 0 {
			if e := agent.SetWriteDeadline(time.Now().Add(30 * time.Second)); e != nil {
				return "socket_lost"
			}
			select {
			case <-done:
				return ""
			default:
			}
			if e := termwire.WriteFrame(agent, termwire.Output, buf[:n]); e != nil {
				return "socket_lost"
			}
		}
		if err != nil {
			if errors.Is(err, syscall.EIO) || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) {
				return ""
			}
			return "error"
		}
	}
}

func terminalExit(c *net.UnixConn) terminalEnd {
	var status int32
	if binary.Read(c, binary.BigEndian, &status) != nil || status < 0 || status > 255 {
		return terminalEnd{reason: "error"}
	}
	code := int(status)
	return terminalEnd{reason: "shell_exited", exit: &code}
}

func (end terminalEnd) frame() []byte {
	p := []byte{4, 0, 0, 0, 0}
	switch end.reason {
	case "shell_exited":
		p[0] = 1
	case "idle":
		p[0] = 2
	case "max_age":
		p[0] = 3
	case "user_close":
		p[0] = 5
	}
	if end.exit != nil {
		binary.BigEndian.PutUint32(p[1:], uint32(*end.exit))
	}
	return p
}

func streamTerminal(agent, runner *net.UnixConn, master *os.File, started time.Time) terminalEnd {
	return streamTerminalWithPolicy(agent, runner, master, started, func() bool {
		enabled, err := loadTerminalPolicy(terminalPolicyPath)
		return err == nil && enabled
	})
}

func streamTerminalWithPolicy(agent, runner *net.UnixConn, master *os.File, started time.Time, allowed func() bool) terminalEnd {
	activity := make(chan time.Time)
	done := make(chan struct{})
	input := make(chan terminalEnd, 1)
	output := make(chan string, 1)
	exited := make(chan terminalEnd, 1)
	go func() { input <- terminalInput(agent, master, activity, done) }()
	go func() { output <- terminalOutput(agent, master, done) }()
	go func() { exited <- terminalExit(runner) }()

	life := newTerminalLifetime(started)
	policy := time.NewTicker(terminalPolicyInterval)
	defer policy.Stop()
	deadline := time.NewTimer(time.Until(started.Add(terminalIdle)))
	defer deadline.Stop()
	end := terminalEnd{}
	writable := true
	for end.reason == "" {
		select {
		case end = <-input:
		case end = <-exited:
		case reason := <-output:
			output = nil
			if reason != "" {
				writable = reason != "socket_lost"
				end.reason = reason
				break
			}
			// PTY hangup may precede the runner's wait status.
			select {
			case end = <-exited:
			case <-time.After(time.Second):
				end.reason = "error"
			}
		case now := <-activity:
			if end.reason = life.reason(now, true); end.reason == "" {
				life.activity(termwire.Input, now)
			}
		case <-policy.C:
			end.reason = life.reason(time.Now(), allowed())
		case <-deadline.C:
			if end.reason = life.reason(time.Now(), true); end.reason == "" {
				deadline.Reset(min(time.Until(life.last.Add(terminalIdle)), time.Until(life.start.Add(terminalMaxAge))))
			}
		}
	}
	if output != nil && end.reason == "shell_exited" {
		// Allow a final short read, even when the runner wins the exit race.
		select {
		case reason := <-output:
			writable = reason != "socket_lost"
			output = nil
		case <-time.After(250 * time.Millisecond):
		}
	}
	close(done)
	_ = master.SetDeadline(time.Now())
	_ = agent.SetDeadline(time.Now())
	if output != nil {
		writable = <-output != "socket_lost"
	}
	// Never append an end frame to a partially written output frame.
	if writable && agent.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
		_ = termwire.WriteFrame(agent, termwire.End, end.frame())
	}
	return end
}
