package main

import (
	"syscall"
	"testing"
	"time"
)

func TestTerminalUnitState(t *testing.T) {
	for _, s := range []string{"244", "245x", "unknown", "", "24", "systemd 245", "-245"} {
		if supportedSystemd(s) {
			t.Fatal("unsupported version accepted")
		}
	}
	for _, s := range []string{"245", "245.4-4ubuntu3\n", "252.1-1", "255 (255.1)"} {
		if !supportedSystemd(s) {
			t.Fatal("supported version refused")
		}
	}
	const name = "milepost-agent-terminal@0123456789abcdef.service"
	for _, s := range []string{"", name + " loaded inactive dead instance\n"} {
		if !inactiveTerminals(s) {
			t.Fatal("inactive instance")
		}
	}
	for _, s := range []string{"ambiguous", name + " loaded active running instance", name + " loaded deactivating stop-sigterm instance",
		name + " loaded inactive dead instance\n" + name + " loaded activating start instance"} {
		if inactiveTerminals(s) {
			t.Fatal("unconfirmed cleanup")
		}
	}
}

func TestTerminalPeer(t *testing.T) {
	a, _ := unixPair(t)
	if _, err := peerUID(a); err != nil {
		t.Fatal(err)
	}
	raw, err := a.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		flags, _, code := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		if code != 0 || flags&syscall.O_NONBLOCK == 0 {
			t.Error("authorization disabled socket deadlines")
		}
	}); err != nil {
		t.Fatal(err)
	}
	peer, err := terminalPeer(a)
	if err != nil || peer.Pid <= 0 {
		t.Fatal("no peer credentials")
	}
}

func TestTerminalFailedUnitCleanup(t *testing.T) {
	const name = terminalUnitPrefix + "0123456789abcdef.service"
	const failed = name + " loaded failed failed instance\n"
	for _, tc := range []struct {
		after           string
		failReset, want bool
	}{
		{"", false, true}, {name + " loaded inactive dead instance", false, true}, {failed, false, false}, {name + " loaded active running instance", false, false}, {"", true, false},
	} {
		resets, lists := 0, 0
		run := func(deadline time.Time, args ...string) (string, error) {
			if args[len(args)-1] != name {
				t.Fatal("wrong instance")
			}
			switch args[0] {
			case "stop":
				return "", nil
			case "list-units":
				lists++
				if lists == 1 {
					return failed, nil
				}
				return tc.after, nil
			case "reset-failed":
				resets++
				if tc.failReset {
					return "", errTerminalData
				}
				return "", nil
			}
			t.Fatal("unexpected command")
			return "", errTerminalData
		}
		if stopTerminalUnitsWith(name, time.Now().Add(time.Second), run) != tc.want || resets != 1 {
			t.Fatal("unconfirmed reset or failed instance retained")
		}
	}
}
