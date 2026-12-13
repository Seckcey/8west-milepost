package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func initFixture(t *testing.T) terminalInitPaths {
	t.Helper()
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root-only policy initialization")
	}
	etc, state := t.TempDir(), t.TempDir()
	initMust(t, os.Chmod(etc, 0750))
	initMust(t, os.Chmod(state, 0700))
	p := terminalInitPaths{helper: filepath.Join(etc, "helper-policy.json"), policy: filepath.Join(etc, "terminal-policy.json"), marker: filepath.Join(state, "terminal-policy-init.json")}
	b, err := os.ReadFile("../../packaging/helper-policy.json")
	initMust(t, err)
	initMust(t, os.WriteFile(p.helper, b, 0600))
	return p
}

func checkInitMarker(t *testing.T, p terminalInitPaths, wrote, why string) {
	t.Helper()
	var got terminalInitResult
	initMust(t, readRootJSON(p.marker, &got))
	if got.Schema != "milepost.linux_terminal_policy_init.v1" || got.Wrote != wrote || got.Why != why || got.At != 1000 || got.Version != helperVersion {
		t.Fatal("bad marker", got)
	}
	initMust(t, validateRootRegular(p.marker, 0600))
}

func TestTerminalPolicyInitDecision(t *testing.T) {
	for _, tc := range []struct{ kind, why string }{{"shipped", "default"}, {"missing", "missing"}, {"one byte", "edited"}, {"symlink", "unsafe"}, {"owner", "unsafe"}, {"group", "unsafe"}, {"mode", "unsafe"}, {"links", "unsafe"}, {"oversize", "unsafe"}} {
		t.Run(tc.kind, func(t *testing.T) {
			p := initFixture(t)
			switch tc.kind {
			case "missing":
				initMust(t, os.Remove(p.helper))
			case "one byte":
				b, err := os.ReadFile(p.helper)
				initMust(t, err)
				b[0] ^= 1
				initMust(t, os.WriteFile(p.helper, b, 0600))
			case "symlink":
				initMust(t, os.Rename(p.helper, p.helper+".target"))
				initMust(t, os.Symlink(p.helper+".target", p.helper))
			case "owner":
				initMust(t, os.Chown(p.helper, 12345, 0))
			case "group":
				initMust(t, os.Chown(p.helper, 0, 12345))
			case "mode":
				initMust(t, os.Chmod(p.helper, 0640))
			case "links":
				initMust(t, os.Link(p.helper, p.helper+".link"))
			case "oversize":
				initMust(t, os.Truncate(p.helper, 65537))
			}
			initTerminalPolicy(p, time.Unix(1000, 0))
			want := "off"
			if tc.why == "default" {
				want = "on"
			}
			checkInitMarker(t, p, want, tc.why)
			initMust(t, validateRootRegular(p.policy, 0600))
			if ok, err := loadTerminalPolicy(p.policy); err != nil || ok != (want == "on") {
				t.Fatal("bad switch")
			}
			initMust(t, os.Remove(p.policy))
			initTerminalPolicy(p, time.Unix(2000, 0))
			if _, err := os.Lstat(p.policy); !os.IsNotExist(err) {
				t.Fatal("recreated deleted switch")
			}
			checkInitMarker(t, p, want, tc.why)
		})
	}
}

func TestTerminalPolicyInitPreservesPaths(t *testing.T) {
	for _, path := range []string{"policy", "marker"} {
		for _, kind := range []string{"file", "directory", "symlink", "hardlink"} {
			t.Run(path+"/"+kind, func(t *testing.T) {
				p := initFixture(t)
				target := p.policy
				if path == "marker" {
					target = p.marker
				}
				other := target + ".other"
				initMust(t, os.WriteFile(other, []byte("unchanged"), 0600))
				switch kind {
				case "file":
					initMust(t, os.WriteFile(target, []byte("unchanged"), 0644))
				case "directory":
					initMust(t, os.Mkdir(target, 0700))
				case "symlink":
					initMust(t, os.Symlink(other, target))
				case "hardlink":
					initMust(t, os.Link(other, target))
				}
				before, err := os.Lstat(target)
				initMust(t, err)
				initTerminalPolicy(p, time.Unix(1000, 0))
				after, err := os.Lstat(target)
				initMust(t, err)
				if !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("replaced existing path")
				}
				if kind != "directory" {
					data, err := os.ReadFile(target)
					if err != nil || string(data) != "unchanged" {
						t.Fatal("modified existing path")
					}
				}
				if path == "policy" {
					checkInitMarker(t, p, "none", "preexisting")
				} else if _, err := os.Lstat(p.policy); !os.IsNotExist(err) {
					t.Fatal("ignored marker")
				}
			})
		}
	}
}

func TestTerminalPolicyInitInterrupted(t *testing.T) {
	for _, point := range []string{"before temp", "before link", "after link", "after unlink", "after marker"} {
		t.Run(point, func(t *testing.T) {
			p := initFixture(t)
			tmp := filepath.Join(filepath.Dir(p.policy), ".terminal-policy.stale")
			data := []byte(strings.Replace(terminalPolicyFixture, "true", "false", 1))
			if point != "before temp" {
				initMust(t, os.WriteFile(tmp, data, 0600))
			}
			if point == "after link" {
				initMust(t, os.Link(tmp, p.policy))
				if ok, err := loadTerminalPolicy(p.policy); err == nil || ok {
					t.Fatal("two-link switch accepted")
				}
			}
			if point == "after unlink" {
				initMust(t, os.Rename(tmp, p.policy))
			}
			if point == "after marker" {
				initMust(t, os.WriteFile(p.marker, []byte("exists"), 0600))
			}
			initMust(t, os.Symlink(p.helper, tmp+".sym"))
			initMust(t, os.WriteFile(tmp+".foreign", nil, 0600))
			initMust(t, os.Chown(tmp+".foreign", 12345, 0))
			initTerminalPolicy(p, time.Unix(1000, 0))
			if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
				t.Fatal("stale temporary file")
			}
			for _, keep := range []string{tmp + ".sym", tmp + ".foreign"} {
				if _, err := os.Lstat(keep); err != nil {
					t.Fatal("unsafe cleanup")
				}
			}
			if point == "after marker" {
				if _, err := os.Lstat(p.policy); !os.IsNotExist(err) {
					t.Fatal("ignored marker")
				}
				return
			}
			initMust(t, validateRootRegular(p.policy, 0600))
			if point == "after link" || point == "after unlink" {
				checkInitMarker(t, p, "none", "preexisting")
				got, err := os.ReadFile(p.policy)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal("changed interrupted decision")
				}
			} else {
				checkInitMarker(t, p, "on", "default")
			}
		})
	}
}

func TestTerminalPolicyInitUnsafeDirectory(t *testing.T) {
	for _, which := range []string{"etc", "state"} {
		p := initFixture(t)
		dir := filepath.Dir(p.policy)
		if which == "state" {
			dir = filepath.Dir(p.marker)
		}
		initMust(t, os.Chmod(dir, 0777))
		initTerminalPolicy(p, time.Unix(1000, 0))
		for _, name := range []string{p.policy, p.marker} {
			if _, err := os.Lstat(name); !os.IsNotExist(err) {
				t.Fatal("wrote through unsafe directory")
			}
		}
	}
}

func TestTerminalPolicyInitNoClobber(t *testing.T) {
	p := initFixture(t)
	created := createTerminalPolicy(p.policy, true)
	if created == nil {
		t.Fatal("initial publication failed")
	}
	if createTerminalPolicy(p.policy, false) != nil {
		t.Fatal("replaced existing switch")
	}
	if ok, err := loadTerminalPolicy(p.policy); err != nil || !ok {
		t.Fatal("changed switch on collision")
	}
	initMust(t, os.Rename(p.policy, p.policy+".first"))
	initMust(t, os.WriteFile(p.policy, []byte("owner replacement"), 0600))
	removeCreatedPolicy(p.policy, created)
	data, err := os.ReadFile(p.policy)
	if err != nil || string(data) != "owner replacement" {
		t.Fatal("rollback removed a replacement")
	}
	removeCreatedPolicy(p.policy+".first", created)
	if _, err := os.Lstat(p.policy + ".first"); !os.IsNotExist(err) {
		t.Fatal("rollback left the new switch")
	}
}
