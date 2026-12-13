package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

type terminalBindPaths struct {
	binding, pending, lock, transaction string
}

func bindPaths(dir string) terminalBindPaths {
	return terminalBindPaths{
		binding:     filepath.Join(dir, "terminal-binding.json"),
		pending:     filepath.Join(dir, "terminal-bind-pending.json"),
		lock:        filepath.Join(dir, filepath.Base(operationLockPath)),
		transaction: filepath.Join(dir, filepath.Base(transactionPath)),
	}
}

var (
	bindMu        sync.Mutex
	terminalFiles = bindPaths(updaterDir)
)

func readTerminalBinding(path string) (terminalBinding, bool, error) {
	var b terminalBinding
	if validateRootDirectory(filepath.Dir(path), 0700) != nil {
		return b, false, errTerminalData
	}
	data, err := readTerminalFile(path, 0, 0600, 4096)
	if os.IsNotExist(err) {
		return b, false, nil
	}
	if err != nil {
		return b, false, errTerminalData
	}
	fields, err := terminalObject(data)
	if err != nil || len(fields) != 2 || !terminalField(fields, "agent_uid", &b.AgentUID) || !terminalUID.MatchString(b.AgentUID) ||
		!terminalField(fields, "agent_id", &b.AgentID) || b.AgentID == 0 || b.AgentID > termwire.MaxID {
		return terminalBinding{}, false, errTerminalData
	}
	return b, true, nil
}

func readTerminalPending(path string) (terminalPending, error) {
	if validateRootDirectory(filepath.Dir(path), 0700) != nil {
		return terminalPending{}, errTerminalData
	}
	data, err := readTerminalFile(path, 0, 0600, 4096)
	if os.IsNotExist(err) {
		return terminalPending{}, nil
	}
	if err != nil {
		return terminalPending{}, errTerminalData
	}
	fields, err := terminalObject(data)
	var p terminalPending
	if err != nil || len(fields) != 5 || !terminalField(fields, "v", &p.V) || p.V != 1 ||
		!terminalField(fields, "agent_uid", &p.AgentUID) || !terminalUID.MatchString(p.AgentUID) ||
		!terminalField(fields, "token", &p.Token) || !hexDigestRE.MatchString(p.Token) ||
		!terminalField(fields, "created_at", &p.CreatedAt) || p.CreatedAt <= 0 || p.CreatedAt > termwire.MaxID ||
		!terminalField(fields, "unresolved", &p.Unresolved) {
		return terminalPending{}, errTerminalData
	}
	return p, nil
}

func terminalBindUnresolved(path string) bool {
	p, err := readTerminalPending(path)
	return err != nil || p.Unresolved
}

func bindUnresolved() bool { return terminalBindUnresolved(terminalFiles.pending) }

func loadTerminalBinding() (terminalBinding, bool, error) {
	return readTerminalBinding(terminalFiles.binding)
}

func lockTerminalBind(lockPath, transaction string) (*os.File, string) {
	lock, err := acquireOperationLockAt(lockPath)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, "busy"
	}
	if err != nil {
		return nil, "unavailable"
	}
	if _, err := os.Lstat(transaction); !os.IsNotExist(err) {
		lock.Close()
		if err != nil {
			return nil, "unavailable"
		}
		return nil, "busy"
	}
	return lock, ""
}

func handleTerminalBind(req terminalRequest) terminalResponse {
	return terminalFiles.bind(req, func(b *terminalBinder) bool {
		agent, err := lookupIdentity("milepost-agent")
		if err != nil || agent.uid == 0 || agent.uid != req.peerUID || agent.gid == 0 {
			return false
		}
		raw, err := readTerminalFile(agentConfigPath, agent.gid, 0640, 32768)
		if err != nil {
			return false
		}
		fields, err := terminalObject(raw)
		if err != nil || len(fields) != 2 || !terminalField(fields, "portal_url", &b.portal) || !terminalField(fields, "enrollment_key", &b.key) {
			return false
		}
		b.key = strings.TrimSpace(b.key)
		b.transport = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
			MaxResponseHeaderBytes: 65536, DisableKeepAlives: true, DisableCompression: true,
		}
		return true
	})
}

func (paths *terminalBindPaths) bind(req terminalRequest, configure func(*terminalBinder) bool) terminalResponse {
	if !bindMu.TryLock() {
		return terminalResponse{Reason: "busy"}
	}
	defer bindMu.Unlock()
	unavailable := terminalResponse{Reason: "unavailable"}
	if validateRootDirectory(filepath.Dir(paths.lock), 0700) != nil {
		return unavailable
	}
	lock, reason := lockTerminalBind(paths.lock, paths.transaction)
	if reason != "" {
		return terminalResponse{Reason: reason}
	}
	defer lock.Close()
	prior, _, err := readTerminalBinding(paths.binding)
	if err != nil {
		return unavailable
	}
	pending, err := readTerminalPending(paths.pending)
	if err != nil {
		return unavailable
	}
	// Only bind writes the operation lock. One outcome byte and its mtime
	// preserve pacing across restarts without recording a UID or credential.
	var pace terminalBindPace
	if !req.Recover {
		info, err := lock.Stat()
		if err != nil {
			return unavailable
		}
		if info.Size() == 1 {
			var outcome [1]byte
			if _, err = lock.ReadAt(outcome[:], 0); err != nil {
				return unavailable
			}
			if outcome[0] >= bindApplied && outcome[0] <= bindLegacy {
				pace = terminalBindPace{info.ModTime().Unix(), outcome[0]}
			}
		}
	}
	before := pace
	b := terminalBinder{pace: &pace,
		save:        func(v terminalBinding) error { return writeRootJSONAtomic(paths.binding, v) },
		savePending: func(p terminalPending) error { return writeRootJSONAtomic(paths.pending, p) }}
	if !req.Recover && !configure(&b) {
		return unavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reply := b.bind(ctx, req, prior, pending, time.Now())
	if before != pace {
		if _, err = lock.WriteAt([]byte{pace.Outcome}, 0); err != nil || lock.Truncate(1) != nil || lock.Sync() != nil {
			// A legacy server already invalidated B and chose its own token.
			if pace.Outcome != bindLegacy {
				return unavailable
			}
		}
	}
	return reply
}

func handleTerminalBindCommit(token string) terminalResponse {
	return commitTerminalBind(terminalFiles.pending, token)
}

func commitTerminalBind(path, token string) terminalResponse {
	if !bindMu.TryLock() {
		return terminalResponse{Reason: "busy"}
	}
	defer bindMu.Unlock()
	p, err := readTerminalPending(path)
	if err != nil {
		return terminalResponse{Reason: "unavailable"}
	}
	if p.Token == "" {
		return terminalResponse{OK: true}
	}
	if subtle.ConstantTimeCompare([]byte(p.Token), []byte(token)) != 1 {
		return terminalResponse{Reason: "refused"}
	}
	if os.Remove(path) != nil || syncDirectory(filepath.Dir(path)) != nil {
		return terminalResponse{Reason: "unavailable"}
	}
	return terminalResponse{OK: true}
}
