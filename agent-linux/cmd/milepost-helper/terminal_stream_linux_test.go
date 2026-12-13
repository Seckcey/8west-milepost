package main

import (
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestTerminalStreamEnds(t *testing.T) {
	for _, tc := range []struct {
		kind byte
		code byte
		want string
		end  byte
	}{
		{termwire.Close, 1, "user_close", 5}, {termwire.Close, 2, "socket_lost", 4}, {termwire.Close, 3, "cancelled", 4},
		{termwire.Close, 4, "error", 4}, {termwire.Output, 1, "error", 4}, {0, 0, "socket_lost", 4}, {0, 17, "shell_exited", 1},
	} {
		agent, helper := unixPair(t)
		control, runner := unixPair(t)
		master, slave, err := openTerminalPTY(terminalSize{80, 24})
		if err != nil {
			t.Fatal(err)
		}
		// Exercise the same nonblocking descriptor used by the helper.
		left, right := unixPair(t)
		if err := sendMaster(left, master); err != nil {
			t.Fatal(err)
		}
		master.Close()
		m, err := receiveMaster(right)
		if err != nil {
			t.Fatal(err)
		}
		ended := make(chan terminalEnd, 1)
		go func() { ended <- streamTerminal(helper, control, m, time.Now()) }()
		if _, err := slave.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		k, data, err := termwire.ReadFrame(agent)
		if err != nil || k != termwire.Output || string(data) != "x" {
			t.Fatal("PTY output")
		}
		switch {
		case tc.kind != 0:
			if err := termwire.WriteFrame(agent, tc.kind, []byte{tc.code}); err != nil {
				t.Fatal(err)
			}
		case tc.code == 0:
			if err := agent.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		default:
			slave.Close()
			if err := binary.Write(runner, binary.BigEndian, int32(tc.code)); err != nil {
				t.Fatal(err)
			}
		}
		kind, data, err := termwire.ReadFrame(agent)
		if err != nil || kind != termwire.End || data[0] != tc.end {
			t.Fatal("missing or invalid end frame")
		}
		if tc.want == "shell_exited" && binary.BigEndian.Uint32(data[1:]) != 17 {
			t.Fatal("exit status")
		}
		select {
		case result := <-ended:
			if result.reason != tc.want {
				t.Fatalf("reason %q, want %q", result.reason, tc.want)
			}
		case <-time.After(time.Second):
			t.Fatal("stream hung")
		}
		slave.Close()
		m.Close()
		control.Close()
		helper.Close()
	}
}

func TestTerminalInputAndResize(t *testing.T) {
	agent, helper := unixPair(t)
	m, s, err := openTerminalPTY(terminalSize{80, 24})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer m.Close()
	a, b := unixPair(t)
	if err := sendMaster(a, m); err != nil {
		t.Fatal(err)
	}
	p, err := receiveMaster(b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	done := make(chan struct{})
	defer close(done)
	activity := make(chan time.Time, 1)
	result := make(chan terminalEnd, 1)
	go func() { result <- terminalInput(helper, p, activity, done) }()
	if termwire.WriteFrame(agent, termwire.Resize, []byte{0, 100, 0, 40}) != nil || termwire.WriteFrame(agent, termwire.Input, []byte("x\n")) != nil ||
		termwire.WriteFrame(agent, termwire.Close, []byte{1}) != nil {
		t.Fatal("test write")
	}
	select {
	case end := <-result:
		if end.reason != "user_close" || len(activity) != 1 {
			t.Fatal("activity must count input only")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("input stalled")
	}
	if info, err := s.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		t.Fatal("invalid slave")
	}
	var buf [2]byte
	if n, err := s.Read(buf[:]); err != nil || n != 2 || string(buf[:]) != "x\n" {
		t.Fatal("input not delivered")
	}
}

func TestTerminalStreamFixedTimeouts(t *testing.T) {
	for _, tc := range []struct {
		age  time.Duration
		code byte
	}{{900 * time.Second, 2}, {7200 * time.Second, 3}} {
		agent, helper := unixPair(t)
		control, _ := unixPair(t)
		m, s, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		ended := make(chan terminalEnd, 1)
		start := time.Now().Add(-tc.age)
		go func() { ended <- streamTerminal(helper, control, m, start) }()
		kind, p, err := termwire.ReadFrame(agent)
		if err != nil || kind != termwire.End || p[0] != tc.code {
			t.Fatal("fixed timer did not terminate a silent stream")
		}
		select {
		case <-ended:
		case <-time.After(time.Second):
			t.Fatal("blocked reader outlived session")
		}
		m.Close()
		s.Close()
	}
}
