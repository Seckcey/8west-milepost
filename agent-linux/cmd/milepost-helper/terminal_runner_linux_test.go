package main

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var conns [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "stream")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		conns[i] = c.(*net.UnixConn)
	}
	return conns[0], conns[1]
}

func TestTerminalPTYTransfer(t *testing.T) {
	a, b := unixPair(t)
	m, s, err := openTerminalPTY(terminalSize{Cols: 100, Rows: 35})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := sendMaster(a, m); err != nil {
		t.Fatal(err)
	}
	m.Close()
	received, err := receiveMaster(b)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	var size [4]uint16
	if terminalIoctl(s, syscall.TIOCGWINSZ, unsafe.Pointer(&size)) != nil || size[0] != 35 || size[1] != 100 {
		t.Fatal("initial size")
	}
	if resizeTerminal(received, 101, 36) != nil || terminalIoctl(s, syscall.TIOCGWINSZ, unsafe.Pointer(&size)) != nil || size[0] != 36 || size[1] != 101 {
		t.Fatal("resize")
	}
	var term syscall.Termios
	if terminalIoctl(s, syscall.TCGETS, unsafe.Pointer(&term)) != nil || term.Iflag&syscall.IUTF8 == 0 {
		t.Fatal("utf8")
	}
	if err := received.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := received.Read(one[:]); err != nil || one[0] != 'x' {
		t.Fatal("master unreadable")
	}
	if _, err := received.Write([]byte("y\n")); err != nil {
		t.Fatal("master unwritable")
	}
	if _, err := s.Read(one[:]); err != nil || one[0] != 'y' {
		t.Fatal("slave unreadable")
	}
}

func TestRejectRunnerDescriptors(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, fds := range [][]int{nil, {int(f.Fd())}, {int(f.Fd()), int(f.Fd())}} {
		a, b := unixPair(t)
		var rights []byte
		if len(fds) > 0 {
			rights = syscall.UnixRights(fds...)
		}
		if _, _, err := a.WriteMsgUnix([]byte(runnerReady), rights, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := receiveMaster(b); err == nil {
			t.Fatal("invalid master handoff")
		}
	}
}

func TestTerminalRunnerContract(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("A", 16), "123456789012345", "0123456789abcdef0", "../../invalid"} {
		if runTerminalRunner(s) == 0 {
			t.Fatal("runner accepted invalid instance")
		}
	}
	for _, tc := range []struct{ line, want string }{{"LANG=\"en_US.UTF-8\"\n", "en_US.UTF-8"}, {"LANG=C\n", "C"}, {"LANG=$(bad)", "C.UTF-8"}, {"LANG='bad value'", "C.UTF-8"}, {"", "C.UTF-8"}} {
		if terminalLanguage(tc.line) != tc.want {
			t.Fatal("invalid locale choice")
		}
	}
	c := terminalCommand("/bin/bash", "/", "C")
	if c.Args[0] != "-bash" || c.Dir != "/" || !c.SysProcAttr.Setsid || !c.SysProcAttr.Setctty || c.SysProcAttr.Ctty != 0 {
		t.Fatal("login semantics")
	}
	if strings.Join(c.Env, "\n") != "HOME=/\nUSER=root\nLOGNAME=root\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nTERM=xterm-256color\nLANG=C\nHISTFILE=/dev/null\nLESSHISTFILE=-" {
		t.Fatal("unexpected shell environment")
	}
}
