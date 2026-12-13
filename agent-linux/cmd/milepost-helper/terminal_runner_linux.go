package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const terminalDir = "/run/milepost-agent-helper/term"

func terminalText(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return ""
	}
	return string(b)
}

func usableShell(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for _, p := range []string{path, real} {
		if filepath.Base(p) == "false" || filepath.Base(p) == "nologin" {
			return false
		}
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func terminalShell() (string, string) {
	home, shell := "/", ""
	for _, line := range strings.Split(terminalText("/etc/passwd"), "\n") {
		f := strings.Split(line, ":")
		if len(f) == 7 && f[0] == "root" && f[2] == "0" {
			if info, err := os.Stat(f[5]); filepath.IsAbs(f[5]) && err == nil && info.IsDir() {
				home = f[5]
			}
			shell = f[6]
			break
		}
	}
	for _, line := range strings.Split(terminalText("/etc/shells"), "\n") {
		if strings.TrimSpace(line) == shell && usableShell(shell) {
			return shell, home
		}
	}
	for _, path := range []string{"/bin/bash", "/bin/sh"} {
		if usableShell(path) {
			return path, home
		}
	}
	return "", home
}

var localeRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$`)

func terminalLanguage(data string) string {
	for _, line := range strings.Split(data, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "LANG=")
		if !ok {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if localeRE.MatchString(value) {
			return value
		}
		break
	}
	return "C.UTF-8"
}

func terminalCommand(shell, home, language string) *exec.Cmd {
	cmd := exec.Command(shell)
	cmd.Args[0] = "-" + filepath.Base(shell)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "USER=root", "LOGNAME=root", "SHELL=" + shell,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm-256color",
		"LANG=" + language, "HISTFILE=/dev/null", "LESSHISTFILE=-"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	return cmd
}

func terminalPeer(c *net.UnixConn) (*syscall.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var peer *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		peer, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return peer, sockErr
}

func runTerminalRunner(instance string) int {
	if os.Geteuid() != 0 || !terminalRefRE.MatchString(instance) || validateRootDirectory(terminalDir, 0700) != nil {
		return 1
	}
	deadline := time.Now().Add(5 * time.Second)
	conn, err := net.DialTimeout("unix", terminalDir+"/"+instance+".sock", time.Until(deadline))
	if err != nil {
		return 1
	}
	defer conn.Close()
	c := conn.(*net.UnixConn)
	peer, err := terminalPeer(c)
	if err != nil || peer.Uid != 0 || c.SetDeadline(deadline) != nil {
		return 1
	}
	line, err := bufio.NewReader(io.LimitReader(c, 64)).ReadBytes('\n')
	fields, parseErr := terminalObject(line)
	var size terminalSize
	if err != nil || parseErr != nil || len(fields) != 2 || !terminalField(fields, "cols", &size.Cols) || !terminalField(fields, "rows", &size.Rows) ||
		normalizedSize(size.Cols, size.Rows) != size {
		return 1
	}
	shell, home := terminalShell()
	if shell == "" {
		return 1
	}
	cmd := terminalCommand(shell, home, terminalLanguage(terminalText("/etc/default/locale")))
	master, slave, err := openTerminalPTY(size)
	if err != nil {
		return 1
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	err = cmd.Start()
	slave.Close()
	if err == nil {
		err = sendMaster(c, master)
	}
	master.Close()
	if err != nil || c.SetDeadline(time.Time{}) != nil {
		return 1
	}

	lost := make(chan struct{})
	go func() {
		var b [1]byte
		_, _ = c.Read(b[:])
		close(lost)
	}()
	exited := make(chan int, 1)
	go func() {
		_ = cmd.Wait()
		code := cmd.ProcessState.ExitCode()
		if cmd.ProcessState != nil {
			if st, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && st.Signaled() {
				code = 128 + int(st.Signal())
			}
		}
		exited <- code
	}()
	select {
	case <-lost: // PID 1 stops the remaining cgroup on runner exit.
		return 0
	case code := <-exited:
		if c.SetWriteDeadline(time.Now().Add(time.Second)) != nil || binary.Write(c, binary.BigEndian, int32(code)) != nil {
			return 1
		}
		return 0
	}
}
