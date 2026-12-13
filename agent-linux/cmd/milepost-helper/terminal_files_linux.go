package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func openTerminalLedger(path string, now time.Time) (*terminalLedger, error) {
	l := &terminalLedger{path: path, open: func(p string) (*os.File, error) {
		if validateRootDirectory(filepath.Dir(p), 0700) != nil {
			return nil, errTerminalData
		}
		return openTerminalFile(p, syscall.O_RDWR|syscall.O_APPEND, 0, 0600)
	}, replace: func(p string, data []byte) error { return copyRootFileAtomic(p, bytes.NewReader(data), 0600) }}
	if err := l.recover(now); err != nil {
		return nil, err
	}
	return l, nil
}

// Check the opened inode before reading, even for a concurrent replacement.
func openTerminalFile(path string, flags int, gid uint32, mode uint32) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode != syscall.S_IFREG|mode || st.Uid != 0 || st.Gid != gid || st.Nlink != 1 {
		syscall.Close(fd)
		return nil, errTerminalData
	}
	return os.NewFile(uintptr(fd), path), nil
}

func readTerminalFile(path string, gid, mode uint32, limit int64) ([]byte, error) {
	f, err := openTerminalFile(path, syscall.O_RDONLY, gid, mode)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errTerminalData
	}
	return b, nil
}

func loadTerminalPolicy(path string) (bool, error) {
	data, err := readTerminalFile(path, 0, 0600, 4096)
	if err != nil {
		return false, err
	}
	return parseTerminalPolicy(data)
}
