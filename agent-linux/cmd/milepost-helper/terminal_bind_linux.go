package main

import (
	"context"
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

const bindingPath = updaterDir + "/terminal-binding.json"

var bindMu sync.Mutex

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
	if err != nil || !terminalField(fields, "agent_uid", &b.AgentUID) || !terminalUID.MatchString(b.AgentUID) {
		return b, false, errTerminalData
	}
	delete(fields, "agent_uid")
	for k := range fields {
		switch k {
		case "agent_id":
			if !terminalField(fields, k, &b.AgentID) || b.AgentID == 0 || b.AgentID > termwire.MaxID {
				return b, false, errTerminalData
			}
		case "last_attempt":
			if !terminalField(fields, k, &b.LastAttempt) || b.LastAttempt <= 0 || b.LastAttempt > termwire.MaxID-3600 {
				return b, false, errTerminalData
			}
		case "pending_until":
			if !terminalField(fields, k, &b.PendingUntil) || b.PendingUntil <= 0 {
				return b, false, errTerminalData
			}
		default:
			return b, false, errTerminalData
		}
	}
	if (b.AgentID == 0 && b.LastAttempt == 0) || (b.PendingUntil != 0 && (b.LastAttempt == 0 || b.PendingUntil <= b.LastAttempt || b.PendingUntil > b.LastAttempt+3600)) {
		return b, false, errTerminalData
	}
	return b, true, nil
}

func loadTerminalBinding() (terminalBinding, bool, error) {
	return readTerminalBinding(bindingPath)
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

func handleTerminalBind(req terminalRequest, agentUID uint32) terminalResponse {
	if !bindMu.TryLock() {
		return terminalResponse{Reason: "busy"}
	}
	defer bindMu.Unlock()
	unavailable := terminalResponse{Reason: "unavailable"}
	if validateRootDirectory(updaterDir, 0700) != nil {
		return unavailable
	}
	lock, reason := lockTerminalBind(operationLockPath, transactionPath)
	if reason != "" {
		return terminalResponse{Reason: reason}
	}
	defer lock.Close()
	prior, _, err := loadTerminalBinding()
	if err != nil {
		return unavailable
	}
	agent, err := lookupIdentity("milepost-agent")
	if err != nil || agent.uid != agentUID || agentUID == 0 || agent.gid == 0 {
		return unavailable
	}
	raw, err := readTerminalFile(agentConfigPath, agent.gid, 0640, 32768)
	if err != nil {
		return unavailable
	}
	fields, err := terminalObject(raw)
	var portal, key string
	if err != nil || len(fields) != 2 || !terminalField(fields, "portal_url", &portal) || !terminalField(fields, "enrollment_key", &key) {
		return unavailable
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		MaxResponseHeaderBytes: 65536, DisableKeepAlives: true, DisableCompression: true,
	}
	b := terminalBinder{portal, strings.TrimSpace(key), transport, func(v terminalBinding) error { return writeRootJSONAtomic(bindingPath, v) }}
	return b.bind(ctx, req, prior, time.Now())
}

func handleTerminalBindCommit() terminalResponse {
	if !bindMu.TryLock() {
		return terminalResponse{Reason: "busy"}
	}
	defer bindMu.Unlock()
	b, _, err := loadTerminalBinding()
	if err != nil || !b.commit(time.Now()) || writeRootJSONAtomic(bindingPath, b) != nil {
		return terminalResponse{Reason: "unavailable"}
	}
	return terminalResponse{OK: true}
}
