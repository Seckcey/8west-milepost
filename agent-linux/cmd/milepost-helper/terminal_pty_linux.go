package main

import (
	"io"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"
)

type terminalSize struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

func normalizedSize(cols, rows int) terminalSize {
	if cols < 1 || cols > 512 || rows < 1 || rows > 512 {
		return terminalSize{80, 24}
	}
	return terminalSize{cols, rows}
}

func terminalIoctl(f *os.File, op uintptr, p unsafe.Pointer) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) { _, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, op, uintptr(p)) }); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}

func resizeTerminal(f *os.File, cols, rows int) error {
	d := normalizedSize(cols, rows)
	size := [4]uint16{uint16(d.Rows), uint16(d.Cols)}
	return terminalIoctl(f, syscall.TIOCSWINSZ, unsafe.Pointer(&size))
}

func openTerminalPTY(size terminalSize) (*os.File, *os.File, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if terminalIoctl(m, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)) != nil || resizeTerminal(m, size.Cols, size.Rows) != nil {
		m.Close()
		return nil, nil, errTerminalData
	}
	// TIOCGPTPEER opens this master's slave without resolving a device path.
	const tiocgptpeer = 0x5441
	fd, _, errno := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), tiocgptpeer, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC)
	if errno != 0 {
		m.Close()
		return nil, nil, errno
	}
	s := os.NewFile(fd, "pty slave")
	var term syscall.Termios
	err = terminalIoctl(s, syscall.TCGETS, unsafe.Pointer(&term))
	if err == nil {
		term.Iflag |= syscall.IUTF8
		err = terminalIoctl(s, syscall.TCSETS, unsafe.Pointer(&term))
	}
	if err != nil {
		m.Close()
		s.Close()
		return nil, nil, err
	}
	return m, s, nil
}

const runnerReady = "{\"ok\":true}\n"

func sendMaster(c *net.UnixConn, m *os.File) error {
	rights := syscall.UnixRights(int(m.Fd()))
	n, oob, err := c.WriteMsgUnix([]byte(runnerReady), rights, nil)
	if err != nil || n != len(runnerReady) || oob != len(rights) {
		return errTerminalData
	}
	return nil
}

func receiveMaster(c *net.UnixConn) (*os.File, error) {
	var msg [len(runnerReady)]byte
	oob := make([]byte, syscall.CmsgSpace(4))
	n, size, flags, _, err := c.ReadMsgUnix(msg[:], oob)
	if err != nil {
		return nil, errTerminalData
	}
	headers, err := syscall.ParseSocketControlMessage(oob[:size])
	var files []int
	for _, h := range headers {
		fds, e := syscall.ParseUnixRights(&h)
		if e != nil {
			err = e
		}
		files = append(files, fds...)
	}
	if err != nil || len(headers) != 1 || len(files) != 1 || flags&(syscall.MSG_CTRUNC|syscall.MSG_TRUNC) != 0 {
		for _, fd := range files {
			syscall.Close(fd)
		}
		return nil, errTerminalData
	}
	fd := files[0]
	if _, err := io.ReadFull(c, msg[n:]); err != nil || string(msg[:]) != runnerReady || syscall.SetNonblock(fd, true) != nil {
		syscall.Close(fd)
		return nil, errTerminalData
	}
	// Nonblocking before NewFile makes read and write deadlines interruptible.
	m := os.NewFile(uintptr(fd), "pty master")
	var index uint32
	if terminalIoctl(m, syscall.TIOCGPTN, unsafe.Pointer(&index)) != nil || m.SetDeadline(time.Time{}) != nil {
		m.Close()
		return nil, errTerminalData
	}
	return m, nil
}
