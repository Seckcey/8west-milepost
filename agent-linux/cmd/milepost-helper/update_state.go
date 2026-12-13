package main

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const (
	helperVersion   = "0.3.0"
	updaterDir      = "/var/lib/milepost-agent-updater"
	rollbackPackage = updaterDir + "/installed.deb"
	stagedPackage   = updaterDir + "/candidate.deb"
	priorPackage    = updaterDir + "/prior.deb"
	priorMetaPath   = updaterDir + "/prior.json"
)

var errHelperReload = errors.New("privileged helper reload failed")

type updateTransaction struct {
	Schema               string `json:"schema"`
	Nonce                string `json:"nonce"`
	JobKey               string `json:"job_key"`
	Phase                string `json:"phase"`
	Architecture         string `json:"architecture"`
	PriorVersion         string `json:"prior_version"`
	PriorPackage         string `json:"prior_package_version"`
	TargetVersion        string `json:"target_version"`
	TargetPackage        string `json:"target_package_version"`
	CandidateSHA256      string `json:"candidate_sha256"`
	CandidateBytes       int64  `json:"candidate_bytes"`
	SourceCommit         string `json:"source_commit"`
	ConfigSHA256         string `json:"config_sha256"`
	StateSHA256          string `json:"state_sha256"`
	StartedAt            int64  `json:"started_at"`
	NotBefore            int64  `json:"not_before"`
	AcknowledgedBy       int64  `json:"acknowledged_at,omitempty"`
	Deadline             int64  `json:"deadline"`
	Outcome              string `json:"outcome,omitempty"`
	Error                string `json:"error,omitempty"`
	HelperReloadStarted  bool   `json:"helper_reload_started,omitempty"`
	HelperReloadDeadline int64  `json:"helper_reload_deadline,omitempty"`
}

type helperReloadMarker struct {
	Schema   string `json:"schema"`
	Nonce    string `json:"nonce"`
	JobKey   string `json:"job_key"`
	Version  string `json:"version"`
	Deadline int64  `json:"deadline"`
}

func helperReloadDecision(marker helperReloadMarker, now time.Time, runningVersion string) (string, error) {
	_, nonceErr := hex.DecodeString(marker.Nonce)
	if marker.Schema != "milepost.linux_helper_reload.v1" || len(marker.Nonce) != 32 || nonceErr != nil || !hexDigestRE.MatchString(marker.JobKey) ||
		!versionRE.MatchString(marker.Version) || marker.Deadline < 1 {
		return "", errors.New("invalid helper reload marker")
	}
	if now.Unix() > marker.Deadline {
		return "expired", nil
	}
	if marker.Version == runningVersion {
		return "clear", nil
	}
	return "restart", nil
}

type updateOps interface {
	Now() time.Time
	Sleep(time.Duration)
	Current() (string, string, error)
	Install(string) error
	Restart() error
	Active() bool
	BinaryVersion() (string, error)
	IdentityMatches(updateTransaction) error
	Acknowledged(updateTransaction) bool
	Persist(updateTransaction) error
	Commit(updateTransaction) error
	RestorePrior(updateTransaction) error
	Finish(updateTransaction) error
}

func runUpdateSupervisor(txn *updateTransaction, ops updateOps) error {
	if txn.Schema != "milepost.linux_update_transaction.v1" {
		return errors.New("invalid transaction schema")
	}
	switch txn.Phase {
	case "completed":
		if err := ops.Finish(*txn); err != nil {
			if errors.Is(err, errHelperReload) {
				return rollbackUpdate(txn, ops, "candidate helper reload failed")
			}
			return err
		}
		return nil
	case "rolled_back":
		if err := ops.Finish(*txn); err != nil {
			if errors.Is(err, errHelperReload) {
				return rollbackFailed(txn, ops, "prior helper reload failed")
			}
			return err
		}
		return nil
	case "rollback_failed":
		return errors.New("prior rollback requires manual recovery")
	case "committing":
		version, pkg, err := ops.Current()
		if err != nil || version != txn.TargetVersion || pkg != txn.TargetPackage {
			return rollbackUpdate(txn, ops, "candidate package identity mismatch during resumed commit")
		}
		if err := ops.IdentityMatches(*txn); err != nil {
			return rollbackUpdate(txn, ops, "identity invalid during resumed commit")
		}
		if err := ops.Commit(*txn); err != nil {
			return rollbackUpdate(txn, ops, "could not resume rollback-package promotion")
		}
		txn.Phase = "completed"
		txn.Outcome = "updated"
		txn.Error = ""
		if err := ops.Persist(*txn); err != nil {
			return rollbackUpdate(txn, ops, "could not persist completed update")
		}
		if err := ops.Finish(*txn); err != nil {
			if errors.Is(err, errHelperReload) {
				return rollbackUpdate(txn, ops, "candidate helper reload failed")
			}
			return err
		}
		return nil
	case "staged":
		if !ops.Now().Before(time.Unix(txn.Deadline, 0)) {
			return rollbackUpdate(txn, ops, "update deadline expired before candidate install")
		}
		if wait := time.Unix(txn.NotBefore, 0).Sub(ops.Now()); wait > 0 {
			ops.Sleep(wait)
		}
		if !ops.Now().Before(time.Unix(txn.Deadline, 0)) {
			return rollbackUpdate(txn, ops, "update deadline expired before candidate install")
		}
		txn.Phase = "installing"
		if err := ops.Persist(*txn); err != nil {
			return err
		}
		if err := ops.Install(stagedPackage); err != nil {
			return rollbackUpdate(txn, ops, "candidate install failed")
		}
		version, pkg, err := ops.Current()
		if err != nil || version != txn.TargetVersion || pkg != txn.TargetPackage {
			return rollbackUpdate(txn, ops, "candidate package identity mismatch")
		}
	case "installing":
		version, pkg, err := ops.Current()
		if err != nil || version != txn.TargetVersion || pkg != txn.TargetPackage {
			return rollbackUpdate(txn, ops, "interrupted candidate install was not committed")
		}
	case "rolling_back":
		return rollbackUpdate(txn, ops, txn.Error)
	case "awaiting_heartbeat":
	default:
		return rollbackUpdate(txn, ops, "unknown transaction phase")
	}
	if txn.Phase != "awaiting_heartbeat" {
		if err := ops.Restart(); err != nil {
			return rollbackUpdate(txn, ops, "agent restart failed")
		}
		if !ops.Active() {
			return rollbackUpdate(txn, ops, "agent did not become active")
		}
		version, err := ops.BinaryVersion()
		if err != nil || version != txn.TargetVersion {
			return rollbackUpdate(txn, ops, "running agent version mismatch")
		}
		if err := ops.IdentityMatches(*txn); err != nil {
			return rollbackUpdate(txn, ops, "protected identity changed")
		}
		txn.Phase = "awaiting_heartbeat"
		if err := ops.Persist(*txn); err != nil {
			return rollbackUpdate(txn, ops, "could not persist heartbeat gate")
		}
	}
	for !ops.Acknowledged(*txn) {
		if !ops.Now().Before(time.Unix(txn.Deadline, 0)) {
			return rollbackUpdate(txn, ops, "authenticated heartbeat deadline expired")
		}
		ops.Sleep(2 * time.Second)
	}
	if err := ops.IdentityMatches(*txn); err != nil {
		return rollbackUpdate(txn, ops, "protected identity changed before commit")
	}
	txn.Phase = "committing"
	txn.AcknowledgedBy = ops.Now().Unix()
	if err := ops.Persist(*txn); err != nil {
		return rollbackUpdate(txn, ops, "could not persist commit")
	}
	if err := ops.Commit(*txn); err != nil {
		return rollbackUpdate(txn, ops, "could not promote trusted rollback package")
	}
	txn.Phase = "completed"
	txn.Outcome = "updated"
	txn.Error = ""
	if err := ops.Persist(*txn); err != nil {
		return rollbackUpdate(txn, ops, "could not persist completed update")
	}
	if err := ops.Finish(*txn); err != nil {
		if errors.Is(err, errHelperReload) {
			return rollbackUpdate(txn, ops, "candidate helper reload failed")
		}
		return err
	}
	return nil
}

func rollbackUpdate(txn *updateTransaction, ops updateOps, reason string) error {
	txn.Phase = "rolling_back"
	txn.Error = sanitizeError(reason)
	txn.HelperReloadStarted = false
	txn.HelperReloadDeadline = 0
	// Never mutate package state unless recovery is durably pointed at the
	// rollback branch. Otherwise a crash could reload a stale committing phase
	// after the prior package has already been restored and falsely finalize it
	// as an update.
	if err := ops.Persist(*txn); err != nil {
		return errors.New("could not persist rollback intent")
	}
	version, pkg, _ := ops.Current()
	if version != txn.PriorVersion || pkg != txn.PriorPackage {
		if err := ops.Install(priorPackage); err != nil {
			return rollbackFailed(txn, ops, reason+"; rollback install failed")
		}
	}
	if err := ops.Restart(); err != nil {
		return rollbackFailed(txn, ops, reason+"; rollback restart failed")
	}
	version, pkg, err := ops.Current()
	if err != nil || version != txn.PriorVersion || pkg != txn.PriorPackage || !ops.Active() {
		return rollbackFailed(txn, ops, reason+"; rollback verification failed")
	}
	if err := ops.IdentityMatches(*txn); err != nil {
		return rollbackFailed(txn, ops, reason+"; protected identity changed")
	}
	if err := ops.RestorePrior(*txn); err != nil {
		return rollbackFailed(txn, ops, reason+"; trusted rollback cache restoration failed")
	}
	txn.Phase = "rolled_back"
	txn.Outcome = "rolled_back"
	txn.Error = sanitizeError(reason)
	if err := ops.Persist(*txn); err != nil {
		return rollbackFailed(txn, ops, reason+"; could not persist completed rollback")
	}
	if err := ops.Finish(*txn); err != nil {
		if errors.Is(err, errHelperReload) {
			return rollbackFailed(txn, ops, reason+"; prior helper reload failed")
		}
		return err
	}
	return nil
}

func rollbackFailed(txn *updateTransaction, ops updateOps, reason string) error {
	txn.Phase = "rollback_failed"
	txn.Outcome = "manual_recovery_required"
	txn.Error = sanitizeError(reason)
	_ = ops.Persist(*txn)
	return errors.New(txn.Error)
}
func sanitizeError(s string) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "?")
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}
