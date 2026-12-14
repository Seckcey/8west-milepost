package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	clockBoottime = 7
	bootIDPath    = "/proc/sys/kernel/random/boot_id"
)

var (
	defaultMonoOnce sync.Once
	defaultMono     monoClock
)

func readClockBoottime() (time.Duration, error) {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 || int64(ts.Sec) < 0 || int64(ts.Sec) >= 1<<32 || int64(ts.Nsec) < 0 || int64(ts.Nsec) >= int64(time.Second) {
		return 0, errTerminalData
	}
	return time.Duration(int64(ts.Sec))*time.Second + time.Duration(int64(ts.Nsec)), nil
}

func defaultMonoClock() monoClock {
	defaultMonoOnce.Do(func() {
		defaultMono = newMonoClock(readClockBoottime)
	})
	return defaultMono
}

func defaultBootID() (string, error) {
	data, err := os.ReadFile(bootIDPath)
	if err != nil {
		return "", errTerminalData
	}
	id := strings.ToLower(strings.TrimSpace(string(data)))
	if !bootIDRE.MatchString(id) {
		return "", errTerminalData
	}
	return id, nil
}

func newProductionLedger(path string) *terminalLedger {
	return &terminalLedger{
		path:      path,
		clockPath: filepath.Join(filepath.Dir(path), clockFileName),
		open: func(p string) (*os.File, error) {
			if validateRootDirectory(filepath.Dir(p), 0700) != nil {
				return nil, errTerminalData
			}
			return openTerminalFile(p, syscall.O_RDWR|syscall.O_APPEND, 0, 0600)
		},
		replace: func(p string, data []byte) error {
			return copyRootFileAtomic(p, bytes.NewReader(data), 0600)
		},
		readClock: func(p string) ([]byte, error) {
			if validateRootDirectory(filepath.Dir(p), 0700) != nil {
				return nil, errTerminalData
			}
			return readTerminalFile(p, 0, 0600, clockFileLimit)
		},
		replaceClock: func(p string, data []byte) error {
			return copyRootFileAtomic(p, bytes.NewReader(data), 0600)
		},
		now: time.Now,
	}
}

func openTerminalLedger(path string, now time.Time) (*terminalLedger, error) {
	l := newProductionLedger(path)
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
