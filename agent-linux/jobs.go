package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	jobPollInterval = 15 * time.Second
	maxJobPayload   = 48 * 1024
	maxJobOutput    = 64 * 1024
	maxJobHistory   = 64
	maxJournalBytes = 4 * 1024 * 1024
)

var (
	jobStringID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	updateKeyRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type nativeJobPayload struct {
	Schema         string          `json:"schema"`
	Operation      string          `json:"operation"`
	Args           json.RawMessage `json:"args"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	UpdateKey      string          `json:"-"`
}

type jobRecord struct {
	ID         json.RawMessage `json:"id"`
	Operation  string          `json:"operation"`
	State      string          `json:"state"`
	Status     string          `json:"status,omitempty"`
	ExitCode   int             `json:"exit_code,omitempty"`
	Output     string          `json:"output,omitempty"`
	ClaimedAt  time.Time       `json:"claimed_at"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	ReceivedAt *time.Time      `json:"received_at,omitempty"`
	UpdateKey  string          `json:"update_key,omitempty"`
}

type jobJournal struct {
	Schema  string      `json:"schema"`
	Records []jobRecord `json:"records"`
}

type jobPortal interface {
	pollJob(context.Context, string) (*jobEnvelope, error)
	postJobResult(context.Context, string, jobResultRequest) error
}

type nativeOperationExecutor interface {
	Execute(context.Context, nativeJobPayload, string) operationResult
}

type updateOutcomeResolver interface {
	ResolveUpdate(context.Context, string) updateResolution
}

type updateResolution struct {
	Pending bool
	Result  operationResult
	Err     error
}

type jobManager struct {
	portal     jobPortal
	executor   nativeOperationExecutor
	path       string
	now        func() time.Time
	retryDelay time.Duration
	wait       func(context.Context, time.Duration) error
}

func newJobManager(portal jobPortal, executor nativeOperationExecutor, path string) *jobManager {
	return &jobManager{portal: portal, executor: executor, path: path, now: time.Now, retryDelay: jobPollInterval, wait: waitJobLoop}
}

func (m *jobManager) run(ctx context.Context, gate *credentialGate) error {
	journal, err := loadJobJournal(m.path)
	if err != nil {
		return fmt.Errorf("job journal refused: %w", err)
	}
	changed := false
	for i := range journal.Records {
		if journal.Records[i].State == "claimed" || journal.Records[i].State == "running" {
			if journal.Records[i].Operation == "agent_update" && updateKeyRE.MatchString(journal.Records[i].UpdateKey) {
				journal.Records[i].State = "update_wait"
				changed = true
				continue
			}
			now := m.now().UTC()
			journal.Records[i].State = "finished"
			journal.Records[i].Status = "error"
			journal.Records[i].ExitCode = 75
			journal.Records[i].Output = "agent restarted after the job was claimed; outcome is uncertain and the operation was not repeated"
			journal.Records[i].FinishedAt = &now
			changed = true
		}
	}
	if changed {
		if err := saveJobJournal(m.path, journal); err != nil {
			return fmt.Errorf("recover job journal: %w", err)
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Receipts already waiting in the durable outbox take precedence over a
		// newer long-running update. This preserves prompt exact-result replay even
		// if a recovered journal contains both states.
		if index := nextUnreceived(journal); index >= 0 {
			record := journal.Records[index]
			err := gate.Use(func(c credentialSnapshot) error {
				return m.portal.postJobResult(ctx, c.Token, jobResultRequest{
					JobID: record.ID, Status: record.Status, ExitCode: record.ExitCode, Output: record.Output,
				})
			})
			if errors.Is(err, errUnauthorized) {
				return err
			}
			if errors.Is(err, errJobResultConflict) {
				journal.Records[index].State = "conflict"
				log.Printf("job %s result conflict (HTTP 409)", record.ID)
			} else if err != nil {
				if err := waitJobLoop(ctx, m.retryDelay); err != nil {
					return err
				}
				continue
			} else {
				now := m.now().UTC()
				journal.Records[index].State = "received"
				journal.Records[index].ReceivedAt = &now
			}
			journal = trimJobJournal(journal)
			if err := saveJobJournal(m.path, journal); err != nil {
				return fmt.Errorf("persist job result state: %w", err)
			}
			continue
		}
		if index := nextUpdateWait(journal); index >= 0 {
			resolver, ok := m.executor.(updateOutcomeResolver)
			if !ok {
				return errors.New("update outcome resolver is unavailable")
			}
			resolved := resolver.ResolveUpdate(ctx, journal.Records[index].UpdateKey)
			if resolved.Err != nil || resolved.Pending {
				if err := waitJobLoop(ctx, m.retryDelay); err != nil {
					return err
				}
				continue
			}
			result := boundOperationResult(resolved.Result)
			now := m.now().UTC()
			journal.Records[index].State = "finished"
			journal.Records[index].Status = result.Status
			journal.Records[index].ExitCode = result.ExitCode
			journal.Records[index].Output = result.Output
			journal.Records[index].FinishedAt = &now
			if err := saveJobJournal(m.path, journal); err != nil {
				return fmt.Errorf("persist final update result: %w", err)
			}
			continue
		}
		var envelope *jobEnvelope
		err := gate.Use(func(c credentialSnapshot) error {
			gate.pollMu.Lock()
			defer gate.pollMu.Unlock()
			if !gate.jobsReady(c) {
				return nil
			}
			var pollErr error
			envelope, pollErr = m.portal.pollJob(ctx, c.Token)
			return pollErr
		})
		if errors.Is(err, errUnauthorized) {
			return err
		}
		if err != nil || envelope == nil {
			if err := m.wait(ctx, m.retryDelay); err != nil {
				return err
			}
			continue
		}
		id, err := normalizeJobID(envelope.ID)
		if err != nil {
			return fmt.Errorf("portal supplied invalid job id: %w", err)
		}
		if previous := findJob(journal, id); previous >= 0 {
			// A duplicate claim is never executed again. If the prior receipt was already accepted,
			// make it pending again so the portal can reconcile the duplicate delivery.
			if journal.Records[previous].State == "received" {
				journal.Records[previous].State = "finished"
				journal.Records[previous].ReceivedAt = nil
				if err := saveJobJournal(m.path, journal); err != nil {
					return fmt.Errorf("persist duplicate job reconciliation: %w", err)
				}
			}
			continue
		}

		record := jobRecord{ID: id, State: "claimed", ClaimedAt: m.now().UTC()}
		payload, payloadErr := decodeNativeJob(envelope)
		if payloadErr == nil {
			record.Operation = payload.Operation
			if payload.Operation == "agent_update" {
				record.UpdateKey = updateJobKey(id)
				payload.UpdateKey = record.UpdateKey
			}
		}
		journal.Records = append(journal.Records, record)
		if err := saveJobJournal(m.path, journal); err != nil {
			return fmt.Errorf("persist claimed job: %w", err)
		}
		index := len(journal.Records) - 1
		journal.Records[index].State = "running"
		if err := saveJobJournal(m.path, journal); err != nil {
			return fmt.Errorf("persist running job: %w", err)
		}

		result := operationResult{Status: "error", ExitCode: 64}
		if payloadErr != nil {
			result.Output = "job refused: " + payloadErr.Error()
		} else {
			result = m.executeJob(ctx, gate, payload)
		}
		if result.Pending {
			if record.Operation != "agent_update" || result.UpdateKey != record.UpdateKey || !updateKeyRE.MatchString(result.UpdateKey) {
				result = operationResult{Status: "error", ExitCode: 70, Output: "update helper returned an invalid pending correlation"}
			} else {
				journal.Records[index].State = "update_wait"
				if err := saveJobJournal(m.path, journal); err != nil {
					return fmt.Errorf("persist pending update: %w", err)
				}
				continue
			}
		}
		result = boundOperationResult(result)
		authRejected := errors.Is(result.Err, errUnauthorized)
		now := m.now().UTC()
		journal.Records[index].State = "finished"
		journal.Records[index].Status = result.Status
		journal.Records[index].ExitCode = result.ExitCode
		journal.Records[index].Output = result.Output
		journal.Records[index].FinishedAt = &now
		if err := saveJobJournal(m.path, journal); err != nil {
			return fmt.Errorf("persist job result: %w", err)
		}
		if authRejected {
			return errUnauthorized
		}
	}
}

func (m *jobManager) executeJob(ctx context.Context, g *credentialGate, p nativeJobPayload) operationResult {
	var helper privilegedHelper
	if e, ok := m.executor.(interface{ jobHelper() privilegedHelper }); ok {
		helper = e.jobHelper()
	}
	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	execute := func(token string) operationResult {
		jobCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return m.executor.Execute(jobCtx, p, token)
	}
	if p.Operation != "agent_update" {
		if helper != nil {
			switch p.Operation {
			case "command", "service_control", "package_install", "reboot":
				g.helperMu.Lock()
				defer g.helperMu.Unlock()
			}
		}
		// A command can itself exit 75. Report its result without replaying it.
		return execute(g.Current().Token)
	}
	until := m.now().Add(10 * time.Minute)
	var lastProbe *helperStatus
	result := operationResult{Status: "error", ExitCode: 75, Output: "update not staged while credential rotation was pending"}
	for ctx.Err() == nil && m.now().Before(until) {
		// Check inside Use so a concurrent bind either waits for us or goes first.
		waiting := false
		err := g.Use(func(c credentialSnapshot) error {
			waiting = g.pending.Load() || !g.jobsReady(c)
			if !waiting && helper != nil && updateAdmissionRefused(result) {
				probe, cancel := context.WithTimeout(ctx, min(helperCapabilityProbeTimeout, until.Sub(m.now())))
				status := helper.Status(probe)
				cancel()
				lastProbe = &status
				waiting = !status.Available || !status.AgentUpdate || !m.now().Before(until)
			}
			if !waiting {
				lastProbe = nil
				result = execute(c.Token)
			}
			return result.Err
		})
		if errors.Is(err, errEnrollmentBlocked) {
			return operationResult{Status: "error", ExitCode: 77, Output: "portal authentication rejected"}
		}
		if errors.Is(err, errAuthPending) {
			result.Err = nil
		} else if !waiting && !updateAdmissionRefused(result) {
			return result
		}
		remaining := until.Sub(m.now())
		if remaining <= 0 || m.wait(ctx, min(m.retryDelay, remaining)) != nil {
			break
		}
	}
	if lastProbe != nil {
		if !lastProbe.Available {
			return operationResult{Status: "error", ExitCode: 69, Output: "privileged helper is unavailable"}
		}
		if !lastProbe.AgentUpdate {
			return operationResult{Status: "error", ExitCode: 77, Output: "update staging unavailable (check helper policy and prerequisites)"}
		}
	}
	return result
}

func updateAdmissionRefused(r operationResult) bool {
	return !r.Pending && r.Status == "error" &&
		((r.ExitCode == 75 && r.Output == "another privileged operation is active") ||
			(r.ExitCode == 77 && r.Output == "terminal rotation is unresolved"))
}

func decodeNativeJob(envelope *jobEnvelope) (nativeJobPayload, error) {
	var payload nativeJobPayload
	if envelope.JobType != "linux_operation" {
		return payload, errors.New("job_type must be linux_operation")
	}
	if len(envelope.Payload) == 0 || len(envelope.Payload) > maxJobPayload {
		return payload, errors.New("payload is empty or exceeds the bound")
	}
	decoder := json.NewDecoder(strings.NewReader(envelope.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return payload, errors.New("payload is not the exact native job schema")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return payload, errors.New("payload has trailing data")
	}
	if payload.Schema != "milepost.native_job.v1" {
		return payload, errors.New("unsupported payload schema")
	}
	if payload.TimeoutSeconds < 1 || payload.TimeoutSeconds > 900 {
		return payload, errors.New("timeout_seconds must be between 1 and 900")
	}
	if len(payload.Args) == 0 || string(payload.Args) == "null" || payload.Args[0] != '{' {
		return payload, errors.New("args must be an object")
	}
	return payload, nil
}

func normalizeJobID(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("missing id")
	}
	if trimmed[0] == '"' {
		var value string
		if json.Unmarshal(trimmed, &value) != nil || !jobStringID.MatchString(value) {
			return nil, errors.New("invalid string id")
		}
		encoded, _ := json.Marshal(value)
		return encoded, nil
	}
	var number json.Number
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	if decoder.Decode(&number) != nil || !regexp.MustCompile(`^[1-9][0-9]{0,18}$`).MatchString(number.String()) {
		return nil, errors.New("invalid numeric id")
	}
	return append(json.RawMessage(nil), trimmed...), nil
}

func nextUnreceived(j jobJournal) int {
	for i := range j.Records {
		if j.Records[i].State == "finished" {
			return i
		}
	}
	return -1
}

func nextUpdateWait(j jobJournal) int {
	for i := range j.Records {
		if j.Records[i].State == "update_wait" {
			return i
		}
	}
	return -1
}

func updateJobKey(id json.RawMessage) string {
	sum := sha256.Sum256(id)
	return hex.EncodeToString(sum[:])
}

func findJob(j jobJournal, id json.RawMessage) int {
	for i := range j.Records {
		if bytes.Equal(j.Records[i].ID, id) {
			return i
		}
	}
	return -1
}

func trimJobJournal(j jobJournal) jobJournal {
	if len(j.Records) <= maxJobHistory {
		return j
	}
	firstKeep := 0
	for len(j.Records)-firstKeep > maxJobHistory {
		state := j.Records[firstKeep].State
		if state != "received" && state != "conflict" {
			break
		}
		firstKeep++
	}
	j.Records = append([]jobRecord(nil), j.Records[firstKeep:]...)
	return j
}

func waitJobLoop(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func loadJobJournal(path string) (jobJournal, error) {
	j := jobJournal{Schema: "milepost.native_job_journal.v1"}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return j, nil
	}
	if err := readBoundedProtectedJSON(path, &j, maxJournalBytes); err != nil {
		return j, err
	}
	if j.Schema != "milepost.native_job_journal.v1" || len(j.Records) > maxJobHistory+1 {
		return j, errors.New("job journal schema or history bound is invalid")
	}
	return j, nil
}

func saveJobJournal(path string, j jobJournal) error {
	j.Schema = "milepost.native_job_journal.v1"
	return writeBoundedProtectedJSON(path, j, maxJournalBytes, ".milepost-jobs-")
}

func readBoundedProtectedJSON(path string, dst any, maximum int64) error {
	if err := validateProtectedState(path); err != nil {
		return err
	}
	f, err := openProtectedFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := validateOpenedProtectedState(f); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return errors.New("job journal is unreadable or exceeds its bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("job journal has trailing data")
	}
	return nil
}

func writeBoundedProtectedJSON(path string, value any, maximum int, prefix string) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDirectory(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(data)+1 > maximum {
		return errors.New("job journal exceeds its bound")
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return syncDirectory(dir)
}

type operationResult struct {
	Status    string
	ExitCode  int
	Output    string
	Err       error
	Pending   bool
	UpdateKey string
}

func boundOperationResult(result operationResult) operationResult {
	if result.Status != "done" && result.Status != "error" {
		result.Status = "error"
		result.ExitCode = 70
		result.Output = "executor returned an invalid status"
	}
	result.Output = strings.ToValidUTF8(result.Output, "?")
	if len(result.Output) > maxJobOutput {
		const marker = "\n[output truncated]"
		result.Output = result.Output[:maxJobOutput-len(marker)] + marker
	}
	return result
}
