//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	transactionPath   = updaterDir + "/transaction.json"
	lastTransaction   = updaterDir + "/last-transaction.json"
	ackPath           = updaterDir + "/heartbeat-ack.json"
	rollbackMetaPath  = updaterDir + "/installed.json"
	reloadMarkerPath  = updaterDir + "/helper-reload.json"
	supervisorPath    = updaterDir + "/supervisor"
	updateKeyPath     = "/etc/milepost-agent/update-public-key"
	agentCandidate    = "/var/lib/milepost-agent/update-candidate.deb"
	operationLockPath = updaterDir + "/operations.lock"
	supervisorUnit    = "milepost-agent-update-supervisor.service"
	agentConfigPath   = "/etc/milepost-agent/config.json"
	agentStatePath    = "/var/lib/milepost-agent/state.json"
)

type updateAck struct {
	Schema  string `json:"schema"`
	Nonce   string `json:"nonce"`
	Version string `json:"version"`
	At      int64  `json:"at"`
}

type internalUpdateArgs struct {
	ManifestB64  string `json:"manifest_b64"`
	SignatureB64 string `json:"signature_b64"`
	JobKey       string `json:"job_key"`
}

type rollbackMetadata struct {
	Schema         string `json:"schema"`
	Version        string `json:"version"`
	PackageVersion string `json:"package_version"`
	Architecture   string `json:"architecture"`
	SHA256         string `json:"sha256"`
	SourceCommit   string `json:"source_commit"`
}

func acquireOperationLock() (*os.File, error) {
	return acquireOperationLockAt(operationLockPath)
}

func acquireOperationLockAt(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, errors.New("open operation lock")
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 {
		f.Close()
		return nil, errors.New("unsafe operation lock")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func stageAgentUpdate(ctx context.Context, p policy, agentUID uint32, raw json.RawMessage) response {
	return stageAgentUpdateChecked(ctx, p, agentUID, raw, bindUnresolved())
}

func stageAgentUpdateChecked(ctx context.Context, p policy, agentUID uint32, raw json.RawMessage, unresolved bool) response {
	if !p.AllowAgentUpdate {
		return denied("agent update is disabled by the root-owned policy")
	}
	if unresolved {
		return denied("terminal rotation is unresolved")
	}
	var args internalUpdateArgs
	if err := decodeArgs(raw, &args); err != nil || !hexDigestRE.MatchString(args.JobKey) {
		return denied("internal update request is invalid")
	}
	if _, err := os.Lstat(transactionPath); err == nil {
		return denied("an update transaction is already active")
	}
	if err := validateRootDirectory(updaterDir, 0o700); err != nil {
		return denied("root-owned update directory is unavailable")
	}
	currentAgentVersion, currentPackage, err := installedPackageIdentity()
	if err != nil {
		return denied("installed package identity is unavailable")
	}
	if err := validateRollbackPackage(currentAgentVersion, currentPackage, runtime.GOARCH, true); err != nil {
		return denied("trusted rollback package is unavailable: " + err.Error())
	}
	key, err := loadUpdatePublicKey()
	if err != nil {
		return denied("root-owned update public key is unavailable")
	}
	manifest, _, err := verifyReleaseEnvelope(args.ManifestB64, args.SignatureB64, key, runtime.GOARCH, currentAgentVersion, time.Now())
	if err != nil {
		return denied("signed update refused: " + err.Error())
	}
	agentIdentity, err := lookupIdentity("milepost-agent")
	if err != nil || agentIdentity.uid != agentUID {
		return denied("agent identity is unavailable")
	}
	file, err := openServiceCandidate(agentIdentity)
	if err != nil {
		return denied("staged candidate is unsafe")
	}
	defer file.Close()
	if err := verifyCandidate(file, manifest); err != nil {
		return denied("candidate verification failed")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return denied("candidate could not be rewound")
	}
	keepStaged := false
	defer func() {
		if !keepStaged {
			_ = os.Remove(stagedPackage)
			_ = os.Remove(priorPackage)
			_ = os.Remove(priorMetaPath)
			_ = os.Remove(supervisorPath)
		}
	}()
	var priorMetadata rollbackMetadata
	if err := readRootJSON(rollbackMetaPath, &priorMetadata); err != nil {
		return denied("trusted rollback metadata is unavailable")
	}
	priorSource, err := os.Open(rollbackPackage)
	if err != nil {
		return denied("trusted rollback package could not be opened")
	}
	if err := copyRootFileAtomic(priorPackage, priorSource, 0o600); err != nil {
		priorSource.Close()
		return response{OK: true, Status: "error", ExitCode: 70, Output: "trusted rollback package could not be retained for the update transaction"}
	}
	priorSource.Close()
	if err := writeRootJSONAtomic(priorMetaPath, priorMetadata); err != nil {
		return response{OK: true, Status: "error", ExitCode: 70, Output: "trusted rollback metadata could not be retained for the update transaction"}
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return response{OK: true, Status: "error", ExitCode: 70, Output: "trusted update supervisor source is unavailable"}
	}
	if err := copyRootFileAtomic(supervisorPath, self, 0o700); err != nil {
		self.Close()
		return response{OK: true, Status: "error", ExitCode: 70, Output: "trusted update supervisor could not be retained"}
	}
	self.Close()
	if err := copyRootFileAtomic(stagedPackage, file, 0o600); err != nil {
		return response{OK: true, Status: "error", ExitCode: 70, Output: "verified candidate could not be staged"}
	}
	if err := validateDebianPackage(stagedPackage, manifest.PackageVersion, runtime.GOARCH); err != nil {
		_ = os.Remove(stagedPackage)
		return denied("candidate Debian metadata is invalid")
	}
	_ = os.Remove(agentCandidate)
	configHash, err := protectedIdentityHash(agentConfigPath, 0, agentIdentity.gid, 0o640)
	if err != nil {
		return denied("agent configuration identity is unsafe")
	}
	stateHash, err := protectedIdentityHash(agentStatePath, agentIdentity.uid, agentIdentity.gid, 0o600)
	if err != nil {
		return denied("agent bearer identity is unsafe")
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return response{OK: true, Status: "error", ExitCode: 70, Output: "update nonce unavailable"}
	}
	now := time.Now().UTC()
	txn := updateTransaction{Schema: "milepost.linux_update_transaction.v1", Nonce: hex.EncodeToString(nonceBytes), JobKey: args.JobKey, Phase: "staged", Architecture: runtime.GOARCH,
		PriorVersion: currentAgentVersion, PriorPackage: currentPackage, TargetVersion: manifest.Version, TargetPackage: manifest.PackageVersion,
		CandidateSHA256: manifest.SHA256, CandidateBytes: manifest.SizeBytes, SourceCommit: manifest.SourceCommit, ConfigSHA256: configHash, StateSHA256: stateHash,
		StartedAt: now.Unix(), NotBefore: now.Add(15 * time.Second).Unix(), Deadline: now.Add(6 * time.Minute).Unix()}
	if err := writeRootJSONAtomic(transactionPath, txn); err != nil {
		return response{OK: true, Status: "error", ExitCode: 70, Output: "update transaction could not be persisted"}
	}
	_ = os.Remove(ackPath)
	if err := startUpdateSupervisor(); err != nil {
		_ = os.Remove(transactionPath)
		_ = syncDirectory(updaterDir)
		return response{OK: true, Status: "error", ExitCode: 70, Output: "update supervisor could not start"}
	}
	keepStaged = true
	return response{OK: true, Status: "pending", ExitCode: 0, UpdateState: "pending", Output: "signed update transaction accepted; final result waits for install, authenticated heartbeat, rollback-cache commit, and helper reload"}
}

func updatePrerequisitesReady(agentUID uint32) bool {
	if validateRootDirectory(updaterDir, 0o700) != nil {
		return false
	}
	if _, err := os.Lstat(transactionPath); err == nil {
		return false
	}
	version, pkg, err := installedPackageIdentity()
	if err != nil || validateRollbackPackage(version, pkg, runtime.GOARCH, true) != nil {
		return false
	}
	if _, err := loadUpdatePublicKey(); err != nil {
		return false
	}
	agentIdentity, err := lookupIdentity("milepost-agent")
	if err != nil || agentIdentity.uid != agentUID {
		return false
	}
	configHash, err := protectedIdentityHash(agentConfigPath, 0, agentIdentity.gid, 0o640)
	if err != nil || configHash == "" {
		return false
	}
	stateHash, err := protectedIdentityHash(agentStatePath, agentIdentity.uid, agentIdentity.gid, 0o600)
	return err == nil && stateHash != ""
}

func queryUpdateResult(jobKey string) response {
	if !hexDigestRE.MatchString(jobKey) {
		return response{OK: false, UpdateState: "absent", Output: "update correlation is invalid"}
	}
	var txn updateTransaction
	if err := readRootJSON(transactionPath, &txn); err == nil {
		if txn.JobKey != jobKey {
			return response{OK: false, UpdateState: "absent", Output: "update transaction was not found"}
		}
		if txn.Phase == "rollback_failed" {
			return response{OK: true, Status: "error", ExitCode: 70, UpdateState: "finished", Output: "agent update requires manual recovery: " + sanitizeError(txn.Error)}
		}
		return response{OK: true, Status: "pending", UpdateState: "pending", Output: "agent update is still in progress"}
	} else if !os.IsNotExist(err) {
		return response{OK: false, UpdateState: "unavailable", Output: "update transaction journal is unavailable"}
	}
	var last updateTransaction
	if err := readRootJSON(lastTransaction, &last); err != nil {
		if os.IsNotExist(err) {
			return response{OK: true, Status: "error", ExitCode: 75, UpdateState: "absent", Output: "update transaction was not accepted and was not repeated"}
		}
		return response{OK: false, UpdateState: "unavailable", Output: "update outcome journal is unavailable"}
	}
	if last.JobKey != jobKey {
		return response{OK: true, Status: "error", ExitCode: 75, UpdateState: "absent", Output: "update transaction was not accepted and was not repeated"}
	}
	var marker helperReloadMarker
	markerErr := readRootJSON(reloadMarkerPath, &marker)
	if markerErr == nil {
		if marker.Schema != "milepost.linux_helper_reload.v1" || marker.JobKey != jobKey || marker.Nonce != last.Nonce {
			return response{OK: false, UpdateState: "unavailable", Output: "helper reload journal is invalid"}
		}
		if time.Now().Unix() > marker.Deadline {
			return response{OK: true, Status: "error", ExitCode: 70, UpdateState: "finished", Output: "agent package reached its terminal state, but the privileged helper did not reload before the deadline"}
		}
		return response{OK: true, Status: "pending", UpdateState: "pending", Output: "agent package is verified; waiting for the privileged helper to reload"}
	} else if !os.IsNotExist(markerErr) {
		return response{OK: false, UpdateState: "unavailable", Output: "helper reload journal is unavailable"}
	}
	if last.Phase == "completed" && last.Outcome == "updated" {
		return response{OK: true, Status: "done", ExitCode: 0, UpdateState: "finished", Output: "agent update installed, restarted, authenticated, committed its rollback cache, and reloaded the privileged helper"}
	}
	if last.Phase == "rolled_back" && last.Outcome == "rolled_back" {
		return response{OK: true, Status: "error", ExitCode: 70, UpdateState: "finished", Output: "agent update was rolled back: " + sanitizeError(last.Error)}
	}
	return response{OK: false, UpdateState: "unavailable", Output: "update outcome journal is invalid"}
}

func confirmUpdateAfterHeartbeat(agentUID uint32) error {
	var txn updateTransaction
	if err := readRootJSON(transactionPath, &txn); err != nil {
		return err
	}
	if txn.Phase != "awaiting_heartbeat" || time.Now().Unix() > txn.Deadline {
		return errors.New("not awaiting heartbeat")
	}
	version, pkg, err := installedPackageIdentity()
	if err != nil || version != txn.TargetVersion || pkg != txn.TargetPackage {
		return errors.New("installed target mismatch")
	}
	if err := identityMatches(txn, agentUID); err != nil {
		return err
	}
	ack := updateAck{Schema: "milepost.linux_update_ack.v1", Nonce: txn.Nonce, Version: txn.TargetVersion, At: time.Now().Unix()}
	return writeRootJSONAtomic(ackPath, ack)
}

func resumeUpdateTransaction() {
	var txn updateTransaction
	if err := readRootJSON(transactionPath, &txn); err != nil || txn.Phase == "rollback_failed" {
		return
	}
	_ = startUpdateSupervisor()
}

func startUpdateSupervisor() error {
	if err := validateRootRegular(supervisorPath, 0o700); err != nil {
		return err
	}
	return runRootCommand(10*time.Second, "/usr/bin/systemctl", "--no-block", "start", supervisorUnit)
}

func superviseIndependentUpdate() error {
	deadline := time.Now().Add(30 * time.Second)
	var lock *os.File
	for {
		var err error
		lock, err = acquireOperationLock()
		if err == nil {
			break
		}
		if !time.Now().Before(deadline) {
			return errors.New("update operation lock remained busy")
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer lock.Close()
	var txn updateTransaction
	if err := readRootJSON(transactionPath, &txn); err != nil {
		return err
	}
	if txn.Phase == "rollback_failed" {
		// The durable manual-recovery state intentionally parks the transaction;
		// repeated package mutation or a systemd restart loop would make recovery
		// less safe.
		return nil
	}
	ops := realUpdateOps{}
	return runUpdateSupervisor(&txn, ops)
}

type realUpdateOps struct{}

func (realUpdateOps) Now() time.Time                   { return time.Now() }
func (realUpdateOps) Sleep(d time.Duration)            { time.Sleep(d) }
func (realUpdateOps) Current() (string, string, error) { return installedPackageIdentity() }
func (realUpdateOps) Install(path string) error {
	return runRootCommand(3*time.Minute, "/usr/bin/dpkg", "--force-confold", "--install", "--", path)
}
func (realUpdateOps) Restart() error {
	return runRootCommand(45*time.Second, "/usr/bin/systemctl", "restart", "milepost-agent.service")
}
func (realUpdateOps) Active() bool {
	return runRootCommand(10*time.Second, "/usr/bin/systemctl", "is-active", "--quiet", "milepost-agent.service") == nil
}
func (realUpdateOps) BinaryVersion() (string, error) {
	out, err := commandOutput(10*time.Second, "/usr/lib/milepost-agent/milepost-agent", "--version")
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	if len(f) != 3 {
		return "", errors.New("invalid version output")
	}
	return f[2], nil
}
func (realUpdateOps) IdentityMatches(txn updateTransaction) error {
	account, err := lookupIdentity("milepost-agent")
	if err != nil {
		return err
	}
	return identityMatches(txn, account.uid)
}
func (realUpdateOps) Acknowledged(txn updateTransaction) bool {
	var ack updateAck
	if readRootJSON(ackPath, &ack) != nil {
		return false
	}
	return ack.Schema == "milepost.linux_update_ack.v1" && ack.Nonce == txn.Nonce && ack.Version == txn.TargetVersion && ack.At <= txn.Deadline
}
func (realUpdateOps) Persist(txn updateTransaction) error {
	return writeRootJSONAtomic(transactionPath, txn)
}
func (realUpdateOps) Commit(txn updateTransaction) error {
	f, err := os.Open(stagedPackage)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := copyRootFileAtomic(rollbackPackage, f, 0o600); err != nil {
		return err
	}
	return writeRootJSONAtomic(rollbackMetaPath, rollbackMetadata{Schema: "milepost.linux_rollback.v1", Version: txn.TargetVersion,
		PackageVersion: txn.TargetPackage, Architecture: txn.Architecture, SHA256: txn.CandidateSHA256, SourceCommit: txn.SourceCommit})
}
func (realUpdateOps) RestorePrior(txn updateTransaction) error {
	if err := validatePriorPackage(txn); err != nil {
		return err
	}
	f, err := os.Open(priorPackage)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := copyRootFileAtomic(rollbackPackage, f, 0o600); err != nil {
		return err
	}
	var metadata rollbackMetadata
	if err := readRootJSON(priorMetaPath, &metadata); err != nil {
		return err
	}
	return writeRootJSONAtomic(rollbackMetaPath, metadata)
}
func (realUpdateOps) Finish(txn updateTransaction) error {
	reloadVersion := txn.TargetVersion
	if txn.Phase == "rolled_back" {
		reloadVersion = txn.PriorVersion
	}
	if !txn.HelperReloadStarted {
		deadline := time.Now().Add(2 * time.Minute).Unix()
		marker := helperReloadMarker{Schema: "milepost.linux_helper_reload.v1", Nonce: txn.Nonce, JobKey: txn.JobKey,
			Version: reloadVersion, Deadline: deadline}
		if err := writeRootJSONAtomic(reloadMarkerPath, marker); err != nil {
			return err
		}
		txn.HelperReloadStarted = true
		txn.HelperReloadDeadline = deadline
		if err := writeRootJSONAtomic(transactionPath, txn); err != nil {
			return err
		}
	}
	for {
		var marker helperReloadMarker
		err := readRootJSON(reloadMarkerPath, &marker)
		if os.IsNotExist(err) {
			return finalizeUpdateTransaction(txn)
		}
		if err != nil || marker.Schema != "milepost.linux_helper_reload.v1" || marker.Nonce != txn.Nonce || marker.JobKey != txn.JobKey ||
			marker.Version != reloadVersion || marker.Deadline != txn.HelperReloadDeadline {
			return fmt.Errorf("%w: reload receipt journal is invalid", errHelperReload)
		}
		if time.Now().Unix() > txn.HelperReloadDeadline {
			return fmt.Errorf("%w: readiness deadline expired", errHelperReload)
		}
		if err := runRootCommand(30*time.Second, "/usr/bin/systemctl", "restart", "milepost-agent-helper.service"); err != nil {
			return fmt.Errorf("%w: service restart failed", errHelperReload)
		}
		// The helper acknowledges only after its socket is ready. A bounded loop
		// also covers the interval between systemd readiness and the helper's
		// correlated, durable update acknowledgement.
		for time.Now().Unix() <= txn.HelperReloadDeadline {
			if _, err := os.Lstat(reloadMarkerPath); os.IsNotExist(err) {
				return finalizeUpdateTransaction(txn)
			} else if err != nil {
				return err
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("%w: readiness receipt was not observed", errHelperReload)
	}
}

func finalizeUpdateTransaction(txn updateTransaction) error {
	if !txn.HelperReloadStarted || txn.HelperReloadDeadline < 1 {
		return errors.New("helper reload receipt is not durable")
	}
	if err := writeRootJSONAtomic(lastTransaction, txn); err != nil {
		return err
	}
	// Removing the active journal is the durable commit point visible to the
	// daemon. Retained recovery artifacts are cleaned only after that removal.
	if err := os.Remove(transactionPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := syncDirectory(updaterDir); err != nil {
		return err
	}
	_ = os.Remove(ackPath)
	_ = os.Remove(stagedPackage)
	_ = os.Remove(priorPackage)
	_ = os.Remove(priorMetaPath)
	_ = os.Remove(supervisorPath)
	_ = syncDirectory(updaterDir)
	return nil
}

func validatePriorPackage(txn updateTransaction) error {
	if err := validateDebianPackage(priorPackage, txn.PriorPackage, txn.Architecture); err != nil {
		return err
	}
	var metadata rollbackMetadata
	if err := readRootJSON(priorMetaPath, &metadata); err != nil {
		return err
	}
	if metadata.Schema != "milepost.linux_rollback.v1" || metadata.Version != txn.PriorVersion || metadata.PackageVersion != txn.PriorPackage ||
		metadata.Architecture != txn.Architecture || !hexDigestRE.MatchString(metadata.SHA256) || !commitRE.MatchString(metadata.SourceCommit) {
		return errors.New("prior rollback trust metadata mismatch")
	}
	f, err := os.Open(priorPackage)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(f, maxUpdatePackageBytes+1))
	if err != nil || written < 1 || written > maxUpdatePackageBytes || hex.EncodeToString(hash.Sum(nil)) != metadata.SHA256 {
		return errors.New("prior rollback package digest mismatch")
	}
	return nil
}

func acknowledgeHelperReload() {
	var marker helperReloadMarker
	if err := readRootJSON(reloadMarkerPath, &marker); err != nil {
		return
	}
	var txn updateTransaction
	if err := readRootJSON(transactionPath, &txn); err != nil || !txn.HelperReloadStarted ||
		(txn.Phase != "completed" && txn.Phase != "rolled_back") || txn.Nonce != marker.Nonce || txn.JobKey != marker.JobKey ||
		txn.HelperReloadDeadline != marker.Deadline {
		return
	}
	action, err := helperReloadDecision(marker, time.Now(), helperVersion)
	if err != nil {
		return
	}
	if action == "clear" {
		_ = os.Remove(reloadMarkerPath)
		_ = syncDirectory(updaterDir)
		return
	}
}

func installedPackageIdentity() (string, string, error) {
	pkg, err := commandOutput(10*time.Second, "/usr/bin/dpkg-query", "-W", "-f=${Version}", "milepost-agent")
	if err != nil {
		return "", "", err
	}
	pkg = strings.TrimSpace(pkg)
	version, err := realUpdateOps{}.BinaryVersion()
	return version, pkg, err
}
func validateRollbackPackage(expectedVersion, expectedPackage, arch string, verifyHash bool) error {
	if err := validateDebianPackage(rollbackPackage, expectedPackage, arch); err != nil {
		return err
	}
	var metadata rollbackMetadata
	if err := readRootJSON(rollbackMetaPath, &metadata); err != nil {
		return err
	}
	if metadata.Schema != "milepost.linux_rollback.v1" || metadata.Version != expectedVersion || metadata.PackageVersion != expectedPackage ||
		metadata.Architecture != arch || !hexDigestRE.MatchString(metadata.SHA256) || !commitRE.MatchString(metadata.SourceCommit) {
		return errors.New("rollback trust metadata mismatch")
	}
	if !verifyHash {
		return nil
	}
	f, err := os.Open(rollbackPackage)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(f, maxUpdatePackageBytes+1))
	if err != nil || written < 1 || written > maxUpdatePackageBytes || hex.EncodeToString(hash.Sum(nil)) != metadata.SHA256 {
		return errors.New("rollback package digest mismatch")
	}
	return nil
}
func validateDebianPackage(path, version, arch string) error {
	if err := validateRootRegular(path, 0o600); err != nil {
		return err
	}
	for field, want := range map[string]string{"Package": "milepost-agent", "Version": version, "Architecture": arch} {
		out, err := commandOutput(10*time.Second, "/usr/bin/dpkg-deb", "--field", path, field)
		if err != nil || strings.TrimSpace(out) != want {
			return fmt.Errorf("package %s mismatch", strings.ToLower(field))
		}
	}
	return nil
}
func loadUpdatePublicKey() (ed25519.PublicKey, error) {
	if err := validateRootRegular(updateKeyPath, 0o600); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(updateKeyPath)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errors.New("invalid update key")
	}
	return ed25519.PublicKey(raw), nil
}
func openServiceCandidate(agent identity) (*os.File, error) {
	fd, err := syscall.Open(agentCandidate, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), agentCandidate)
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || st.Uid != agent.uid || st.Gid != agent.gid || st.Nlink != 1 {
		f.Close()
		return nil, errors.New("unsafe candidate")
	}
	return f, nil
}
func protectedIdentityHash(path string, uid, gid uint32, mode os.FileMode) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != mode || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || info.Size() < 1 || info.Size() > 4*1024*1024 {
		return "", errors.New("unsafe identity file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 4*1024*1024)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func identityMatches(txn updateTransaction, agentUID uint32) error {
	agent, e := lookupIdentity("milepost-agent")
	if e != nil || agent.uid != agentUID {
		return errors.New("agent identity mismatch")
	}
	a, e := protectedIdentityHash(agentConfigPath, 0, agent.gid, 0o640)
	if e != nil || a != txn.ConfigSHA256 {
		return errors.New("config identity mismatch")
	}
	b, e := protectedIdentityHash(agentStatePath, agent.uid, agent.gid, 0o600)
	if e != nil || b != txn.StateSHA256 {
		return errors.New("state identity mismatch")
	}
	return nil
}
func validateRootRegular(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != mode || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		return errors.New("unsafe root-owned file")
	}
	return nil
}
func validateRootDirectory(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != mode || st.Uid != 0 || st.Gid != 0 {
		return errors.New("unsafe root-owned directory")
	}
	return nil
}
func copyRootFileAtomic(path string, source io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := validateRootDirectory(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		tmp.Close()
		if !ok {
			os.Remove(name)
		}
	}()
	var written int64
	if err = tmp.Chmod(mode); err == nil {
		written, err = io.Copy(tmp, io.LimitReader(source, maxUpdatePackageBytes+1))
		if err == nil && written > maxUpdatePackageBytes {
			err = errors.New("update file exceeds size limit")
		}
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err == nil {
		var directory *os.File
		directory, err = os.Open(dir)
		if err == nil {
			err = directory.Sync()
			_ = directory.Close()
		}
	}
	if err == nil {
		ok = true
	}
	return err
}
func writeRootJSONAtomic(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(data) > 64*1024 {
		return errors.New("invalid update journal")
	}
	data = append(data, '\n')
	return copyRootFileAtomic(path, bytes.NewReader(data), 0o600)
}
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
func readRootJSON(path string, dst any) error {
	if err := validateRootRegular(path, 0o600); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 64*1024 {
		return errors.New("invalid update journal")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing update journal data")
	}
	return nil
}
func commandOutput(timeout time.Duration, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = fixedEnv()
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	out, err := cmd.Output()
	if len(out) > 64*1024 {
		return "", errors.New("command output too large")
	}
	return string(out), err
}
func runRootCommand(timeout time.Duration, path string, args ...string) error {
	_, err := commandOutput(timeout, path, args...)
	return err
}
