//go:build linux

// Command milepost-helper is the narrow root broker for Milepost Linux operations.
// It accepts only a local milepost-agent peer, drops arbitrary scripts to the separate
// milepost-jobs identity, and applies a root-owned allowlist to every privileged operation.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	socketPath = "/run/milepost-agent-helper/helper.sock"
	policyPath = "/etc/milepost-agent/helper-policy.json"
	jobsHome   = "/var/lib/milepost-jobs"
	maxMessage = 64 * 1024
	maxOutput  = 48 * 1024
)

var (
	unitNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}\.service$`)
	packageNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
)

type policy struct {
	Schema           string   `json:"schema"`
	AllowedServices  []string `json:"allowed_services"`
	AllowedPackages  []string `json:"allowed_packages"`
	AllowReboot      bool     `json:"allow_reboot"`
	AllowAgentUpdate bool     `json:"allow_agent_update"`
}

type request struct {
	Action         string          `json:"action"`
	Operation      string          `json:"operation,omitempty"`
	Args           json.RawMessage `json:"args,omitempty"`
	TimeoutSeconds int             `json:"timeout_seconds,omitempty"`
	UpdateKey      string          `json:"update_key,omitempty"`
}

type response struct {
	OK          bool       `json:"ok"`
	Status      string     `json:"status,omitempty"`
	ExitCode    int        `json:"exit_code,omitempty"`
	Output      string     `json:"output,omitempty"`
	UpdateState string     `json:"update_state,omitempty"`
	Features    featureSet `json:"features,omitempty"`
}

type featureSet struct {
	Available      bool `json:"available"`
	Command        bool `json:"command"`
	ServiceControl bool `json:"service_control"`
	PackageInstall bool `json:"package_install"`
	Reboot         bool `json:"reboot"`
	AgentUpdate    bool `json:"agent_update"`
}

type identity struct {
	uid uint32
	gid uint32
}

func main() {
	if terminalPolicyInitArgs(os.Args[1:]) {
		os.Exit(runTerminalPolicyInit())
	}
	if os.Geteuid() != 0 {
		fatal("helper must run as root")
	}
	if len(os.Args) == 2 && os.Args[1] == "--supervise-update" {
		if err := superviseIndependentUpdate(); err != nil {
			fatal("update supervisor: " + err.Error())
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--terminal-runner" && terminalRefRE.MatchString(os.Args[2]) {
		os.Exit(runTerminalRunner(os.Args[2]))
	}
	if len(os.Args) != 1 {
		fatal("arguments are not accepted")
	}
	agent, err := lookupIdentity("milepost-agent")
	if err != nil {
		fatal("resolve milepost-agent: " + err.Error())
	}
	jobs, err := lookupIdentity("milepost-jobs")
	if err != nil {
		fatal("resolve milepost-jobs: " + err.Error())
	}
	if agent.uid == jobs.uid || agent.gid == jobs.gid {
		fatal("agent and job identities must be distinct")
	}
	if err := prepareSocketPath(agent.gid); err != nil {
		fatal(err.Error())
	}
	address := &net.UnixAddr{Name: socketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		fatal("listen: " + err.Error())
	}
	defer listener.Close()
	if err := os.Chown(socketPath, 0, int(agent.gid)); err != nil {
		fatal("chown helper socket: " + err.Error())
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		fatal("chmod helper socket: " + err.Error())
	}
	server := helperServer{terminals: newTerminalManager(), policy: loadPolicy, confirm: confirmUpdateAfterHeartbeat}
	if !server.terminals.Sweep(8 * time.Second) {
		go func() {
			for {
				time.Sleep(30 * time.Second)
				if server.terminals.Sweep(8 * time.Second) {
					return
				}
			}
		}()
	}
	// systemd orders the network agent after this readiness notification. Its
	// initial capability probe must never race socket creation or permissions.
	if err := notifySystemdReady(os.Getenv("NOTIFY_SOCKET")); err != nil {
		fatal("systemd readiness notification failed")
	}
	// A version-bound marker is acknowledged only after the new helper has a
	// ready, correctly owned socket. The independent update supervisor remains
	// alive in its own systemd cgroup until it observes this receipt.
	acknowledgeHelperReload()
	resumeUpdateTransaction()
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		close(stop)
		_ = listener.Close()
	}()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				resumeUpdateTransaction()
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(clockWriteInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				server.terminals.Tick()
			}
		}
	}()
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			select {
			case <-stop:
				server.terminals.Shutdown()
				return
			default:
			}
			fatal("accept: " + err.Error())
		}
		go server.serve(connection, agent.uid, jobs)
	}
}

type helperServer struct {
	terminals *terminalManager
	policy    func(string) (policy, error)
	confirm   func(uint32) error
}

func (s *helperServer) serve(connection *net.UnixConn, agentUID uint32, jobs identity) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(16 * time.Minute))
	uid, err := peerUID(connection)
	if err != nil || uid != agentUID {
		writeResponse(connection, response{OK: false, Output: "peer authorization failed"})
		return
	}
	if connection.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	reader := bufio.NewReader(io.LimitReader(connection, maxMessage+1))
	message, readErr := reader.ReadBytes('\n')
	if readErr != nil || len(message) > maxMessage {
		writeResponse(connection, response{OK: false, Output: "invalid helper request"})
		return
	}
	var peek struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(message, &peek)
	if strings.HasPrefix(peek.Action, "terminal_") {
		req, err := decodeTerminalRequest(message)
		if err != nil || reader.Buffered() != 0 {
			_ = json.NewEncoder(connection).Encode(terminalResponse{Reason: "error"})
			return
		}
		s.terminals.dispatch(connection, req, agentUID)
		return
	}
	var req request
	decoder := json.NewDecoder(bytes.NewReader(message))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeResponse(connection, response{OK: false, Output: "invalid helper request"})
		return
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		writeResponse(connection, response{OK: false, Output: "invalid helper request"})
		return
	}
	p, err := s.policy(policyPath)
	if err != nil {
		writeResponse(connection, response{OK: false, Output: "root-owned helper policy is unavailable or invalid"})
		return
	}
	if req.Action == "status" {
		writeResponse(connection, response{OK: true, Features: features(p, agentUID)})
		return
	}
	if req.Action == "confirm_update" {
		if err := s.confirm(agentUID); err != nil {
			writeResponse(connection, response{OK: false, Output: "update acknowledgement refused"})
		} else {
			writeResponse(connection, response{OK: true})
		}
		return
	}
	if req.Action == "update_result" {
		writeResponse(connection, queryUpdateResult(req.UpdateKey))
		return
	}
	if req.Action != "execute" || req.TimeoutSeconds < 1 || req.TimeoutSeconds > 900 {
		writeResponse(connection, response{OK: false, Output: "request action or timeout is invalid"})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.TimeoutSeconds)*time.Second)
	defer cancel()
	lock, err := acquireOperationLock()
	if err != nil {
		writeResponse(connection, operationLockFailure(err))
		return
	}
	defer lock.Close()
	writeResponse(connection, execute(ctx, p, jobs, agentUID, req, lock))
}

func operationLockFailure(err error) response {
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return response{OK: true, Status: "error", ExitCode: 75, Output: "another privileged operation is active"}
	}
	return response{OK: true, Status: "error", ExitCode: 70, Output: "local operation lock is unavailable or unsafe; administrator repair is required"}
}

func execute(ctx context.Context, p policy, jobs identity, agentUID uint32, req request, lock *os.File) response {
	switch req.Operation {
	case "command":
		var args struct {
			Script string `json:"script"`
		}
		if err := decodeArgs(req.Args, &args); err != nil || len(args.Script) == 0 || len(args.Script) > 32768 || req.TimeoutSeconds > 300 {
			return denied("command requires a non-empty script of at most 32768 bytes and timeout_seconds at most 300")
		}
		workdir, err := os.MkdirTemp(jobsHome, "job-")
		if err != nil || os.Chown(workdir, int(jobs.uid), int(jobs.gid)) != nil || os.Chmod(workdir, 0o700) != nil {
			if workdir != "" {
				_ = os.RemoveAll(workdir)
			}
			return response{OK: true, Status: "error", ExitCode: 70, Output: "isolated job directory could not be created"}
		}
		defer os.RemoveAll(workdir)
		return run(ctx, "/bin/sh", []string{"-s"}, args.Script, &jobs, workdir, []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + workdir, "TMPDIR=" + workdir})
	case "service_control":
		var args struct {
			Name   string `json:"name"`
			Action string `json:"action"`
		}
		if err := decodeArgs(req.Args, &args); err != nil || !unitNameRE.MatchString(args.Name) || strings.Contains(args.Name, "@") || !contains(p.AllowedServices, args.Name) {
			return denied("service is not in the root-owned allowlist")
		}
		if args.Action != "start" && args.Action != "stop" && args.Action != "restart" {
			return denied("service action must be start, stop, or restart")
		}
		return run(ctx, "/usr/bin/systemctl", []string{args.Action, "--", args.Name}, "", nil, "", fixedEnv())
	case "package_install":
		var args struct {
			Packages []string `json:"packages"`
		}
		if err := decodeArgs(req.Args, &args); err != nil || len(args.Packages) == 0 || len(args.Packages) > 32 {
			return denied("packages must contain 1 through 32 allowlisted names")
		}
		seen := map[string]bool{}
		for _, name := range args.Packages {
			if !packageNameRE.MatchString(name) || !contains(p.AllowedPackages, name) || seen[name] {
				return denied("package is invalid, duplicated, or absent from the root-owned allowlist")
			}
			seen[name] = true
		}
		arguments := []string{"-y", "--no-install-recommends", "install", "--"}
		arguments = append(arguments, args.Packages...)
		env := append(fixedEnv(), "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none")
		return run(ctx, "/usr/bin/apt-get", arguments, "", nil, "", env)
	case "reboot":
		var args struct {
			DelaySeconds int `json:"delay_seconds"`
		}
		if err := decodeArgs(req.Args, &args); err != nil || args.DelaySeconds < 60 || args.DelaySeconds > 300 || !p.AllowReboot {
			return denied("reboot is disabled by the root-owned policy")
		}
		// A one-minute schedule gives the agent time to durably deliver the result receipt.
		return run(ctx, "/usr/sbin/shutdown", []string{"-r", fmt.Sprintf("+%d", (args.DelaySeconds+59)/60), "Milepost authorized reboot"}, "", nil, "", fixedEnv())
	case "agent_update":
		return stageAgentUpdate(ctx, p, agentUID, req.Args)
	default:
		return denied("operation is outside the helper policy")
	}
}

func run(ctx context.Context, path string, args []string, stdin string, credential *identity, workingDir string, env []string) response {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return response{OK: true, Status: "error", ExitCode: 127, Output: "required fixed executable is unavailable"}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if credential != nil {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: credential.uid, Gid: credential.gid, Groups: []uint32{}}
		cmd.Dir = workingDir
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return nil
		}
		return err
	}
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	output := &boundedBuffer{maximum: maxOutput}
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Run()
	text := strings.TrimSpace(output.String())
	if output.truncated {
		text += "\n[output truncated]"
	}
	if err == nil {
		return response{OK: true, Status: "done", ExitCode: 0, Output: text}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return response{OK: true, Status: "error", ExitCode: 124, Output: text + "\noperation timed out; the process group was terminated"}
	}
	exitCode := 1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = exitErr.ExitCode()
	} else {
		return response{OK: true, Status: "error", ExitCode: 126, Output: "fixed executable could not start or complete: " + err.Error()}
	}
	return response{OK: true, Status: "error", ExitCode: exitCode, Output: text}
}

func loadPolicy(path string) (policy, error) {
	var p policy
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return p, errors.New("unsafe policy metadata")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 {
		return p, errors.New("unsafe policy ownership")
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&p); err != nil || p.Schema != "milepost.linux_helper_policy.v1" {
		return p, errors.New("invalid policy")
	}
	if len(p.AllowedServices) > 64 || len(p.AllowedPackages) > 256 {
		return p, errors.New("policy allowlist exceeds bound")
	}
	for _, name := range p.AllowedServices {
		if !unitNameRE.MatchString(name) || strings.Contains(name, "@") {
			return p, errors.New("invalid service allowlist")
		}
	}
	for _, name := range p.AllowedPackages {
		if !packageNameRE.MatchString(name) {
			return p, errors.New("invalid package allowlist")
		}
	}
	return p, nil
}

func features(p policy, agentUID uint32) featureSet {
	return featuresWithUpdate(p, bindUnresolved(), func() bool { return updatePrerequisitesReady(agentUID) })
}

func featuresWithUpdate(p policy, unresolved bool, ready func() bool) featureSet {
	return featureSet{Available: true, Command: true, ServiceControl: len(p.AllowedServices) > 0, PackageInstall: len(p.AllowedPackages) > 0, Reboot: p.AllowReboot, AgentUpdate: p.AllowAgentUpdate && !unresolved && ready()}
}

func peerUID(connection *net.UnixConn) (uint32, error) {
	// File().Fd() can put the shared socket in blocking mode and defeat deadlines.
	credentials, err := terminalPeer(connection)
	if err != nil {
		return 0, err
	}
	return credentials.Uid, nil
}

func prepareSocketPath(agentGID uint32) error {
	dir := filepath.Dir(socketPath)
	if err := prepareRuntimeDirectory(dir, agentGID); err != nil {
		return err
	}
	if existing, err := os.Lstat(socketPath); err == nil {
		stat, ok := existing.Sys().(*syscall.Stat_t)
		if !ok || existing.Mode()&os.ModeSocket == 0 || stat.Uid != 0 || stat.Gid != agentGID {
			return errors.New("existing helper socket is unsafe")
		}
		if err := os.Remove(socketPath); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// systemd recreates ownership from User/Group before each service command. Do
// this inside the helper, while retaining root's primary GID for package files
// and recovery journals. An open directory descriptor prevents symlink swaps.
func prepareRuntimeDirectory(dir string, agentGID uint32) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("systemd helper runtime directory is missing or unsafe")
	}
	defer syscall.Close(fd)
	var before syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || before.Uid != 0 || (before.Gid != 0 && before.Gid != agentGID) || before.Mode&0o7777 != 0o750 {
		return errors.New("systemd helper runtime directory ownership or mode is unsafe")
	}
	if err := syscall.Fchown(fd, 0, int(agentGID)); err != nil {
		return errors.New("cannot set helper runtime directory group")
	}
	var after syscall.Stat_t
	if syscall.Fstat(fd, &after) != nil || after.Uid != 0 || after.Gid != agentGID || after.Mode&0o7777 != 0o750 {
		return errors.New("helper runtime directory verification failed")
	}
	return nil
}

func lookupIdentity(name string) (identity, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return identity{}, err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return identity{}, err
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return identity{}, err
	}
	return identity{uid: uint32(uid), gid: uint32(gid)}, nil
}

func decodeArgs(raw json.RawMessage, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func fixedEnv() []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
}
func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
func denied(message string) response {
	return response{OK: true, Status: "error", ExitCode: 77, Output: message}
}
func writeResponse(w io.Writer, value response) { _ = json.NewEncoder(w).Encode(value) }
func fatal(message string)                      { fmt.Fprintln(os.Stderr, "milepost-helper:", message); os.Exit(1) }

type boundedBuffer struct {
	bytes.Buffer
	maximum   int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := b.maximum - b.Len()
	if remaining <= 0 {
		b.truncated = true
		return original, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.Buffer.Write(p)
	return original, nil
}
