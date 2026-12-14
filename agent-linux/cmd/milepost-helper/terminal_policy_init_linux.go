package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type terminalInitPaths struct{ helper, policy, marker string }

type terminalInitResult struct {
	Schema  string `json:"schema"`
	Wrote   string `json:"wrote"`
	Why     string `json:"why"`
	At      int64  `json:"at"`
	Version string `json:"version"`
}

func runTerminalPolicyInit() int {
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		initTerminalPolicy(terminalInitPaths{policyPath, terminalPolicyPath, updaterDir + "/terminal-policy-init.json"}, time.Now())
	}
	// A failed configure would roll back the entire supervised update.
	return 0
}

func helperPolicyDecision(path string) string {
	data, err := readTerminalFile(path, 0, 0600, 64*1024)
	switch {
	case os.IsNotExist(err):
		return "missing"
	case err != nil:
		return "unsafe"
	case !shippedHelperPolicy(data):
		return "edited"
	default:
		return "default"
	}
}

func initTerminalPolicy(p terminalInitPaths, now time.Time) terminalInitResult {
	var empty terminalInitResult
	dir := filepath.Dir(p.policy)
	var st syscall.Stat_t
	if syscall.Lstat(dir, &st) != nil || st.Mode != syscall.S_IFDIR|0750 || st.Uid != 0 ||
		filepath.Dir(p.helper) != dir || validateRootDirectory(filepath.Dir(p.marker), 0700) != nil {
		return empty
	}
	d, err := os.Open(dir)
	if err != nil {
		return empty
	}
	defer d.Close()
	// Do not clean up another configure's in-progress link.
	if syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return empty
	}
	entries, err := d.ReadDir(-1)
	if err != nil {
		return empty
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".terminal-policy.") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if syscall.Lstat(path, &st) != nil {
			return empty
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Uid == 0 && os.Remove(path) != nil {
			return empty
		}
	}
	if _, err = os.Lstat(p.marker); !os.IsNotExist(err) {
		return empty
	}
	result := terminalInitResult{Schema: "milepost.linux_terminal_policy_init.v1", Wrote: "none", Why: "preexisting", At: now.Unix(), Version: helperVersion}
	decision := helperPolicyDecision(p.helper)
	var created os.FileInfo
	if _, err = os.Lstat(p.policy); os.IsNotExist(err) {
		result.Why = decision
		result.Wrote = "off"
		if decision == "default" {
			result.Wrote = "on"
		}
		created = createTerminalPolicy(p.policy, decision == "default")
		if created == nil {
			return empty
		}
	} else if err != nil {
		return empty
	}
	if d.Sync() != nil || writeRootJSONAtomic(p.marker, result) != nil {
		if created != nil {
			removeCreatedPolicy(p.policy, created)
			_ = d.Sync()
		}
		return empty
	}
	return result
}

func removeCreatedPolicy(path string, created os.FileInfo) {
	if current, err := os.Lstat(path); err == nil && os.SameFile(created, current) {
		_ = os.Remove(path)
	}
}

func createTerminalPolicy(path string, allow bool) os.FileInfo {
	f, err := os.CreateTemp(filepath.Dir(path), ".terminal-policy.")
	if err != nil {
		return nil
	}
	name := f.Name()
	defer f.Close()
	created, err := f.Stat()
	if err != nil {
		_ = os.Remove(name)
		return nil
	}
	data := map[string]any{"schema": "milepost.linux_terminal_policy.v1", "allow_terminal": allow}
	if f.Chmod(0600) != nil || json.NewEncoder(f).Encode(data) != nil || f.Sync() != nil || f.Close() != nil ||
		validateRootRegular(name, 0600) != nil || os.Link(name, path) != nil {
		removeCreatedPolicy(name, created)
		return nil
	}
	if os.Remove(name) != nil {
		removeCreatedPolicy(path, created)
		return nil
	}
	return created
}
