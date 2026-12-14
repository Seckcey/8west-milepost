package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	unitNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.service$`)
	packageNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
)

type operationExecutor struct {
	source hostSource
	helper privilegedHelper
	portal updatePortal
}

type privilegedHelper interface {
	Execute(context.Context, nativeJobPayload) operationResult
	UpdateResult(context.Context, string) updateResolution
	Status(context.Context) helperStatus
	ConfirmUpdate(context.Context) error
}

func (e *operationExecutor) ResolveUpdate(ctx context.Context, updateKey string) updateResolution {
	if e.helper == nil {
		return updateResolution{Err: errors.New("privileged helper is unavailable")}
	}
	return e.helper.UpdateResult(ctx, updateKey)
}

type helperStatus struct {
	Available      bool `json:"available"`
	Command        bool `json:"command"`
	ServiceControl bool `json:"service_control"`
	PackageInstall bool `json:"package_install"`
	Reboot         bool `json:"reboot"`
	AgentUpdate    bool `json:"agent_update"`
}

func newOperationExecutor(portal updatePortal) *operationExecutor {
	return &operationExecutor{source: realHostSource{}, helper: newHelperClient(defaultHelperSocket), portal: portal}
}

func (e *operationExecutor) jobHelper() privilegedHelper { return e.helper }

func (e *operationExecutor) Execute(ctx context.Context, payload nativeJobPayload, token string) operationResult {
	switch payload.Operation {
	case "diagnostics":
		return e.diagnostics(ctx, payload.Args)
	case "services":
		return e.services(ctx, payload.Args)
	case "logs":
		return e.logs(ctx, payload.Args)
	case "processes":
		return e.processes(ctx, payload.Args)
	case "package_scan":
		return e.packageScan(ctx, payload.Args)
	case "agent_update":
		return prepareLinuxUpdate(ctx, e.portal, e.helper, token, payload)
	case "command", "service_control", "package_install", "reboot":
		if e.helper == nil {
			return operationResult{Status: "error", ExitCode: 69, Output: "privileged helper is not installed or available"}
		}
		return e.helper.Execute(ctx, payload)
	default:
		return operationResult{Status: "error", ExitCode: 64, Output: "unsupported operation"}
	}
}

func ambiguousUpdateResult(payload nativeJobPayload) (operationResult, bool) {
	if payload.Operation != "agent_update" || !updateKeyRE.MatchString(payload.UpdateKey) {
		return operationResult{}, false
	}
	return operationResult{Pending: true, UpdateKey: payload.UpdateKey, Output: "update acceptance is uncertain; waiting for the root-owned transaction outcome"}, true
}

func (e *operationExecutor) diagnostics(ctx context.Context, raw json.RawMessage) operationResult {
	var args struct {
		Sections []string `json:"sections,omitempty"`
	}
	if err := decodeExactArgs(raw, &args); err != nil {
		return invalidArgs(err)
	}
	wanted := map[string]bool{}
	for _, section := range args.Sections {
		if len(args.Sections) > 4 || (section != "system" && section != "network" && section != "storage" && section != "security") || wanted[section] {
			return invalidArgs(errors.New("sections contains an invalid or duplicate value"))
		}
		wanted[section] = true
	}
	include := func(section string) bool { return len(wanted) == 0 || wanted[section] }
	data := map[string]any{}
	for label, fact := range map[string][2]string{
		"loadavg": {"system", "/proc/loadavg"}, "memory": {"system", "/proc/meminfo"}, "uptime": {"system", "/proc/uptime"},
		"pressure_cpu": {"system", "/proc/pressure/cpu"}, "pressure_memory": {"system", "/proc/pressure/memory"}, "pressure_io": {"storage", "/proc/pressure/io"},
	} {
		if !include(fact[0]) {
			continue
		}
		value, err := e.source.ReadFile(fact[1], 32*1024)
		if err != nil {
			data[label+"_status"] = "unavailable"
			continue
		}
		data[label] = strings.TrimSpace(string(value))
	}
	if include("network") {
		interfaces, _, err := e.source.NetworkInterfaces()
		if err != nil {
			data["network_status"] = "unavailable"
		} else {
			data["network_interface_count"] = len(interfaces)
		}
	}
	if include("security") {
		data["security_scope"] = "see native telemetry security posture"
	}
	return jsonResult(data)
}

func (e *operationExecutor) services(ctx context.Context, raw json.RawMessage) operationResult {
	var args struct {
		Names []string `json:"names,omitempty"`
	}
	if err := decodeExactArgs(raw, &args); err != nil {
		return invalidArgs(err)
	}
	if len(args.Names) > 32 {
		return invalidArgs(errors.New("names exceeds 32 entries"))
	}
	commandArgs := []string{"show", "--no-pager", "--property=Id,LoadState,ActiveState,SubState,UnitFileState"}
	for _, name := range args.Names {
		if !unitNameRE.MatchString(name) || strings.Contains(name, "@") {
			return invalidArgs(errors.New("service name is invalid or templated"))
		}
		commandArgs = append(commandArgs, name)
	}
	if len(args.Names) == 0 {
		commandArgs = []string{"list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"}
	}
	return commandOperation(ctx, e.source, []string{"/usr/bin/systemctl", "/bin/systemctl"}, commandArgs, 15*time.Second)
}

func (e *operationExecutor) logs(ctx context.Context, raw json.RawMessage) operationResult {
	var args struct {
		Unit         string `json:"unit,omitempty"`
		Priority     *int   `json:"priority,omitempty"`
		SinceMinutes int    `json:"since_minutes,omitempty"`
		Lines        int    `json:"lines,omitempty"`
	}
	if err := decodeExactArgs(raw, &args); err != nil {
		return invalidArgs(err)
	}
	if args.Lines == 0 {
		args.Lines = 200
	}
	if args.SinceMinutes == 0 {
		args.SinceMinutes = 60
	}
	if args.Lines < 1 || args.Lines > 500 || args.SinceMinutes < 1 || args.SinceMinutes > 1440 {
		return invalidArgs(errors.New("lines or since_minutes is outside the allowed range"))
	}
	commandArgs := []string{"--no-pager", "--output=short-iso", "--since", fmt.Sprintf("-%d minutes", args.SinceMinutes), "--lines", fmt.Sprint(args.Lines)}
	if args.Unit != "" {
		if !unitNameRE.MatchString(args.Unit) || strings.Contains(args.Unit, "@") {
			return invalidArgs(errors.New("unit is invalid or templated"))
		}
		commandArgs = append(commandArgs, "--unit", args.Unit)
	}
	if args.Priority != nil {
		if *args.Priority < 0 || *args.Priority > 7 {
			return invalidArgs(errors.New("priority must be 0 through 7"))
		}
		commandArgs = append(commandArgs, "--priority", fmt.Sprint(*args.Priority))
	}
	return commandOperation(ctx, e.source, []string{"/usr/bin/journalctl", "/bin/journalctl"}, commandArgs, 20*time.Second)
}

func (e *operationExecutor) processes(ctx context.Context, raw json.RawMessage) operationResult {
	var args struct {
		Limit int    `json:"limit,omitempty"`
		Sort  string `json:"sort,omitempty"`
	}
	if err := decodeExactArgs(raw, &args); err != nil {
		return invalidArgs(err)
	}
	if args.Limit == 0 {
		args.Limit = 100
	}
	if args.Limit < 1 || args.Limit > 200 {
		return invalidArgs(errors.New("limit must be 1 through 200"))
	}
	psSort := "-etimes"
	if args.Sort == "cpu" {
		psSort = "-%cpu"
	} else if args.Sort == "memory" {
		psSort = "-%mem"
	} else if args.Sort != "" {
		return invalidArgs(errors.New("sort must be cpu or memory"))
	}
	result := commandOperation(ctx, e.source, []string{"/usr/bin/ps", "/bin/ps"}, []string{"-eo", "pid=,ppid=,user=,stat=,etimes=,pcpu=,pmem=,comm=", "--sort=" + psSort}, 10*time.Second)
	if result.Status == "done" {
		lines := strings.Split(strings.TrimSpace(result.Output), "\n")
		if len(lines) > args.Limit {
			lines = lines[:args.Limit]
			result.Output = strings.Join(lines, "\n") + "\n[process list truncated by requested limit]"
		}
	}
	return result
}

func (e *operationExecutor) packageScan(ctx context.Context, raw json.RawMessage) operationResult {
	var args struct {
		Names []string `json:"names,omitempty"`
	}
	if err := decodeExactArgs(raw, &args); err != nil {
		return invalidArgs(err)
	}
	if len(args.Names) > 128 {
		return invalidArgs(errors.New("names exceeds 128 entries"))
	}
	for _, name := range args.Names {
		if !packageNameRE.MatchString(name) {
			return invalidArgs(errors.New("package name is invalid"))
		}
	}
	// Simulate an upgrade against the device's existing package lists. Never refresh lists,
	// acquire a package lock, install software, or ask the privileged helper during a check.
	result := e.source.Run(ctx, []string{"/usr/bin/apt-get", "/bin/apt-get"},
		[]string{"-s", "-o", "Debug::NoLocking=1", "-o", "APT::Get::Show-Upgraded=true", "upgrade"},
		30*time.Second, maxJobOutput)
	if !result.Found || result.ExitCode != 0 || result.Err != nil || result.Truncated {
		return operationResult{Status: "error", ExitCode: 1, Output: "The available-update check did not complete. No software was installed. Check the device's package manager and try again."}
	}
	updates, err := parseAvailableUpdates(result.Output, args.Names)
	if err != nil {
		return operationResult{Status: "error", ExitCode: 1, Output: "The package manager returned an incomplete or unsupported update list. No software was installed."}
	}
	encoded := jsonResult(map[string]any{"schema": "milepost.package_scan.v1", "complete": true, "source": "local_package_lists", "updates": updates})
	if len(encoded.Output) > maxJobOutput {
		return operationResult{Status: "error", ExitCode: 1, Output: "The available-update list is too large to return safely. No software was installed."}
	}
	return encoded
}

var availableUpdateRE = regexp.MustCompile(`^Inst ([a-z0-9][a-z0-9+.-]{0,127})(?: \[([^\]]+)\])? \(([^ )]+)(?: .*)?\)(?: \[[a-z0-9+.:_ -]*\])?$`)

func parseAvailableUpdates(output string, names []string) ([]map[string]string, error) {
	selected := map[string]bool{}
	for _, name := range names {
		selected[name] = true
	}
	updates := []map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		match := availableUpdateRE.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil || len(updates) >= 500 {
			return nil, errors.New("unsupported or excessive update rows")
		}
		if len(selected) > 0 && !selected[match[1]] {
			continue
		}
		updates = append(updates, map[string]string{"name": match[1], "installed": match[2], "available": match[3]})
	}
	sort.Slice(updates, func(i, j int) bool { return updates[i]["name"] < updates[j]["name"] })
	return updates, nil
}

func commandOperation(ctx context.Context, source hostSource, candidates, args []string, maximum time.Duration) operationResult {
	result := source.Run(ctx, candidates, args, maximum, maxJobOutput)
	if !result.Found {
		return operationResult{Status: "error", ExitCode: 127, Output: "required operating-system command is unavailable"}
	}
	output := strings.TrimSpace(result.Output)
	if result.Truncated {
		output += "\n[output truncated]"
	}
	if result.Err != nil {
		if errors.Is(result.Err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return operationResult{Status: "error", ExitCode: 124, Output: output + "\noperation timed out; the process group was terminated"}
		}
		return operationResult{Status: "error", ExitCode: result.ExitCode, Output: output}
	}
	return operationResult{Status: "done", ExitCode: 0, Output: output}
}

func decodeExactArgs(raw json.RawMessage, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return errors.New("args has invalid fields or values")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("args has trailing data")
	}
	return nil
}

func invalidArgs(err error) operationResult {
	return operationResult{Status: "error", ExitCode: 64, Output: "invalid operation arguments: " + err.Error()}
}

func jsonResult(value any) operationResult {
	encoded, err := json.Marshal(value)
	if err != nil {
		return operationResult{Status: "error", ExitCode: 70, Output: "could not encode operation result"}
	}
	return operationResult{Status: "done", ExitCode: 0, Output: string(encoded)}
}
