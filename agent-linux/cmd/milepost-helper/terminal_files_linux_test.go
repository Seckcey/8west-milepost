package main

import (
	"os"
	"path/filepath"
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
