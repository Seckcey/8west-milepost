package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTerminalPolicyMetadata(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy")
	refused := func() {
		t.Helper()
		if ok, err := loadTerminalPolicy(p); ok || err == nil {
			t.Fatal("unsafe policy accepted")
		}
	}
	refused()
	if err := os.WriteFile(p, []byte(terminalPolicyFixture), 0600); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		refused()
	} else {
		if ok, err := loadTerminalPolicy(p); !ok || err != nil {
			t.Fatal("secure policy refused")
		}
		if err := os.Chown(p, 12345, 0); err != nil {
			t.Fatal(err)
		}
		refused()
		if err := os.Chown(p, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	refused()
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "other")
	if err := os.Link(p, target); err != nil {
		t.Fatal(err)
	}
	refused()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	refused()
}

func TestTerminalFileSafety(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root-owned files")
	}
	path := filepath.Join(t.TempDir(), "file")
	initMust(t, os.WriteFile(path, []byte("1234"), 0600))
	if _, err := readTerminalFile(path, 0, 0600, 4); err != nil {
		t.Fatal(err)
	}
	if _, err := readTerminalFile(path, 0, 0600, 3); err == nil {
		t.Fatal("read beyond limit")
	}
	initMust(t, os.Chown(path, 0, 12345))
	if _, err := readTerminalFile(path, 0, 0600, 4); err == nil {
		t.Fatal("accepted wrong group")
	}
	initMust(t, os.Remove(path))
	initMust(t, syscall.Mkfifo(path, 0600))
	if _, err := readTerminalFile(path, 0, 0600, 4); err == nil {
		t.Fatal("accepted fifo")
	}
}
