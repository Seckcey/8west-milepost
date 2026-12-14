package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sourceRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller path unavailable")
	}
	return filepath.Dir(file)
}

func readContractFile(t *testing.T, relative string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sourceRoot(t), filepath.FromSlash(relative)))
	if err != nil {
		t.Fatalf("read %s: %v", relative, err)
	}
	return string(b)
}

func TestSystemdUnitPinsUnprivilegedHardening(t *testing.T) {
	unit := readContractFile(t, "systemd/milepost-agent.service")
	required := []string{
		"User=milepost-agent", "Group=milepost-agent",
		"ExecStart=/usr/lib/milepost-agent/milepost-agent",
		"StateDirectory=milepost-agent", "StateDirectoryMode=0700",
		"RuntimeDirectory=milepost-agent", "RuntimeDirectoryMode=0700",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "AmbientCapabilities=\n",
		"ProtectSystem=strict", "ProtectHome=yes", "ProtectClock=yes", "ProtectHostname=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
		"ProtectControlGroups=yes", "PrivateTmp=yes", "PrivateDevices=yes", "PrivateMounts=yes",
		"RestrictSUIDSGID=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "MemoryDenyWriteExecute=yes",
	}
	for _, needle := range required {
		if !strings.Contains(unit, needle) {
			t.Errorf("systemd hardening missing %q", needle)
		}
	}
	for _, forbidden := range []string{"User=root", "Group=root", "ExecStart=/usr/local", "PrivateNetwork=yes"} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("unsafe or unusable unit setting present: %q", forbidden)
		}
	}
}

func TestHelperRuntimeOwnershipAndReadiness(t *testing.T) {
	unit := readContractFile(t, "systemd/milepost-agent-helper.service")
	for _, required := range []string{"User=root\n", "Group=root\n", "RuntimeDirectoryMode=0750\n", "Type=notify\n", "NotifyAccess=main\n", "TimeoutStartSec=15s\n"} {
		if !strings.Contains(unit, required) {
			t.Errorf("helper startup contract missing %q", required)
		}
	}
	if strings.Contains(unit, "ExecStartPre=") {
		t.Fatal("runtime ownership must be finalized by the helper, not rewritten before another service command")
	}
	for _, name := range []string{"systemd/milepost-agent-helper.service", "systemd/milepost-agent-update-supervisor.service"} {
		privilegedUnit := readContractFile(t, name)
		if !strings.Contains(privilegedUnit, "AmbientCapabilities=CAP_SETUID\n") || !strings.Contains(privilegedUnit, "NoNewPrivileges=yes\n") {
			t.Fatalf("%s must retain bounded identity switching without disabling NoNewPrivileges", name)
		}
	}
	source := readContractFile(t, "cmd/milepost-helper/main.go")
	ready := strings.Index(source, "if err := notifySystemdReady(")
	permissions := strings.Index(source, "if err := os.Chmod(socketPath, 0o660)")
	ack := strings.Index(source, "\n\tacknowledgeHelperReload()")
	if permissions < 0 || ready < permissions || ack < ready {
		t.Fatal("readiness must follow socket permissions and precede helper reload acknowledgement")
	}
}

func TestInstallAndRemovalContracts(t *testing.T) {
	install := readContractFile(t, "scripts/install.sh")
	requiredInstall := []string{
		"set +x", "BINARY_DEST=/usr/lib/milepost-agent/milepost-agent",
		"--enrollment-key-file", "--replace-config", "existing configuration is preserved by default",
		"chown root:\"$SERVICE_GROUP\" \"$CONFIG_TMP_FILE\"", "chmod 0640 \"$CONFIG_TMP_FILE\"",
		"install -d -o \"$SERVICE\" -g \"$SERVICE_GROUP\" -m 0700 \"$STATE_DIR\"",
		"SYS_UID_MAX", "/nonexistent", "nologin",
		"service account must not have supplementary groups",
		"service group must not list supplementary members",
		"service account numeric UID must be unique", "service group numeric GID must be unique",
		"PASSWD_NAME_COUNT", "GROUP_NAME_COUNT",
		"service group name must resolve to exactly one NSS row",
		"service group GID must resolve uniquely to the service group name",
		"service account name must resolve to exactly one NSS row",
		"service account UID must resolve uniquely to the service account name",
		"service account password must remain locked",
		"--sha256 must be exactly 64 hexadecimal characters",
		`[ "$(id -u "$SERVICE")" = "$FINAL_UID" ]`, `[ "$(id -g "$SERVICE")" = "$FINAL_GID" ]`,
		"the milepost-agent Debian package owns this installation",
		".milepost-state-*", ".config.*", "state path became unsafe while stopping",
		"systemctl stop", "systemctl daemon-reload", "SHOULD_START=0", "SHOULD_ENABLE=0",
		`[ "$REPLACE_CONFIG" -eq 1 ]`, `systemctl is-failed --quiet "$SERVICE.service"`,
		`systemctl reset-failed "$SERVICE.service"`,
	}
	for _, needle := range requiredInstall {
		if !strings.Contains(install, needle) {
			t.Errorf("installer contract missing %q", needle)
		}
	}
	if regexp.MustCompile(`(^|[[:space:]])--key([=[:space:]]|$)`).MatchString(install) {
		t.Fatal("installer exposes enrollment secret as --key argument")
	}
	for _, forbidden := range []string{"/usr/local", "curl ", "wget ", "ssh ", "echo \"$ENROLLMENT_KEY"} {
		if strings.Contains(install, forbidden) {
			t.Errorf("installer contains forbidden surface %q", forbidden)
		}
	}
	for _, line := range strings.Split(install, "\n") {
		if strings.Contains(line, "$ENROLLMENT_KEY") && !strings.Contains(line, "printf '{") &&
			!strings.Contains(line, "case \"$ENROLLMENT_KEY\"") && !strings.Contains(line, "IFS= read") {
			t.Fatalf("enrollment key reached an external-command-shaped line: %s", line)
		}
	}
	stopIndex := strings.Index(install, `systemctl stop "$SERVICE.service"`)
	configReadableIndex := strings.Index(install, `chown root:"$SERVICE_GROUP" "$CONFIG_TMP_FILE"`)
	if stopIndex < 0 || configReadableIndex < stopIndex {
		t.Fatal("replacement enrollment key becomes service-readable before the old service stops")
	}
	if strings.Contains(install, `[ "$REPLACE_CONFIG" -eq 1 ] && [ "$STATE_EXISTS" -eq 1 ]`) {
		t.Fatal("replace-config still relies on a pre-stop state snapshot")
	}
	if strings.Contains(install, `"$BINARY_SOURCE" --version`) {
		t.Fatal("manual installer executes the caller-selected binary path as root")
	}
	stageDirectoryIndex := strings.Index(install, `install -d -o root -g root -m 0755 /usr/lib/milepost-agent`)
	stageNameIndex := strings.Index(install, `BINARY_TMP_FILE=$(mktemp /usr/lib/milepost-agent/.binary.XXXXXX)`)
	stageIndex := strings.Index(install, `runuser -u "$SERVICE" -- /usr/bin/timeout --signal=KILL 30s`)
	stageBoundIndex := strings.Index(install, `/usr/bin/head -c 134217729 -- "$BINARY_SOURCE" > "$BINARY_TMP_FILE"`)
	stageValidationIndex := strings.Index(install, `"0 0 600 1"`)
	stageHashIndex := strings.Index(install, `sha256sum -- "$BINARY_TMP_FILE"`)
	stageExecutableIndex := strings.Index(install, `chmod 0755 "$BINARY_TMP_FILE"`)
	if stageDirectoryIndex < 0 || stageNameIndex < stageDirectoryIndex || stageIndex < stageNameIndex ||
		stageBoundIndex < stageIndex || stageValidationIndex < stageBoundIndex || stageHashIndex < stageValidationIndex ||
		stageExecutableIndex < stageHashIndex {
		t.Fatal("manual binary is not bounded, privately staged, digest-verified, and then made executable in the required order")
	}
	if strings.Contains(install, `"$BINARY_TMP_FILE" --version`) ||
		strings.Contains(install, `install -o root -g root -m 0755 "$BINARY_SOURCE"`) {
		t.Fatal("manual installer still reads or executes caller-controlled binary bytes as root")
	}
	if !strings.Contains(install, `[ "$STAGED_SHA256" = "$BINARY_SHA256" ]`) {
		t.Fatal("manual installer does not bind the staged bytes to the operator-supplied SHA-256")
	}
	if packageRefusal := strings.Index(install, "the milepost-agent Debian package owns this installation"); packageRefusal < 0 || packageRefusal > stageIndex {
		t.Fatal("manual installer does not refuse dpkg ownership before filesystem mutation or binary execution")
	}
	failedCheck := strings.Index(install, `systemctl is-failed --quiet "$SERVICE.service"`)
	failedReset := strings.Index(install, `systemctl reset-failed "$SERVICE.service"`)
	serviceStart := strings.LastIndex(install, `systemctl start "$SERVICE.service"`)
	if failedCheck < 0 || failedReset < failedCheck || serviceStart < failedReset {
		t.Fatal("manual installer does not clear systemd's failed state before an authorized start")
	}
	if !strings.Contains(install, `elif [ "$START_NEW" -eq 1 ] && { [ "$HAD_INSTALL" -eq 0 ] || [ "$REPLACE_CONFIG" -eq 1 ]; }; then`) {
		t.Fatal("explicit replacement does not restart an existing inactive installation by default")
	}
	if !strings.Contains(install, `if [ "$WAS_ACTIVE" -eq 1 ] && { [ "$REPLACE_CONFIG" -eq 0 ] || [ "$START_NEW" -eq 1 ]; }; then`) {
		t.Fatal("replace-config --no-start does not override the prior active-service state")
	}
	enableDecision := strings.Index(install, `SHOULD_ENABLE=1`)
	enableGuard := strings.Index(install, `if [ "$SHOULD_ENABLE" -eq 1 ]; then`)
	enableCall := strings.Index(install, `systemctl enable "$SERVICE.service"`)
	activeDecision := strings.Index(install, `if [ "$WAS_ACTIVE" -eq 1 ]`)
	inactiveDecision := strings.Index(install, `elif [ "$START_NEW" -eq 1 ]`)
	if activeDecision < 0 || inactiveDecision < activeDecision || enableDecision < inactiveDecision ||
		enableGuard < enableDecision || enableCall < enableGuard {
		t.Fatal("service enablement is not limited to fresh installs and inactive explicit replacement")
	}

	uninstall := readContractFile(t, "scripts/uninstall.sh")
	if !strings.Contains(uninstall, "--purge-data") || !strings.Contains(uninstall, "protected config and endpoint identity were preserved") {
		t.Fatal("removal/purge preservation policy missing")
	}
	if strings.Contains(uninstall, "rm -rf") {
		t.Fatal("uninstaller must remove only exact files/directories")
	}
	for _, needle := range []string{".milepost-state-*", ".config.*", "%u %g %a %h"} {
		if !strings.Contains(uninstall, needle) {
			t.Errorf("uninstaller crash-secret cleanup missing %q", needle)
		}
	}
	if !strings.Contains(uninstall, "the milepost-agent Debian package owns this installation") {
		t.Fatal("manual uninstaller does not refuse a dpkg-owned installation")
	}
	if packageRefusal, stop := strings.Index(uninstall, "the milepost-agent Debian package owns this installation"), strings.Index(uninstall, `systemctl disable --now`); packageRefusal < 0 || stop < 0 || packageRefusal > stop {
		t.Fatal("manual uninstaller does not refuse dpkg ownership before stopping or removing package files")
	}
}

func TestProductionStorePinsLinuxOwnershipValidators(t *testing.T) {
	configSource := readContractFile(t, "config.go")
	for _, needle := range []string{"validateConfig:     validateProtectedConfig", "validateState:      validateProtectedState", "validateOpenConfig: validateOpenedProtectedConfig", "validateOpenState:  validateOpenedProtectedState"} {
		if !strings.Contains(configSource, needle) {
			t.Fatalf("production protected-file validator is not pinned: %q", needle)
		}
	}
}

func TestBuildAndDebPackagingContracts(t *testing.T) {
	if agentVersion != "0.3.0" {
		t.Fatalf("agent/capability version drifted: %s", agentVersion)
	}
	helperState := readContractFile(t, "cmd/milepost-helper/update_state.go")
	if !strings.Contains(helperState, `helperVersion   = "0.3.0"`) {
		t.Fatal("root helper reload identity must advance with the packaged agent version")
	}
	build := readContractFile(t, "scripts/build.sh")
	for _, needle := range []string{"CGO_ENABLED=0", "GOOS=linux", "amd64 arm64", "go test -timeout 2m ./...", "go vet ./..."} {
		if !strings.Contains(build, needle) {
			t.Errorf("build contract missing %q", needle)
		}
	}
	packageScript := readContractFile(t, "scripts/package-deb.sh")
	for _, needle := range []string{
		"VERSION=${2:-0.3.0-1}", `[ "$VERSION" = 0.3.0-1 ]`, "Depends: ca-certificates, systemd, passwd, dpkg, apt",
		"dpkg-deb --build --root-owner-group -Zxz", "usr/lib/milepost-agent", "amd64|arm64",
		`ar t "$OUTPUT"`, "debian-binary\ncontrol.tar.xz\ndata.tar.xz",
		"install -d -m 0755", `chmod 0644 "$PKG/DEBIAN/control"`,
		`require_mode 755 "$PKG/usr/lib/milepost-agent/milepost-agent"`,
		`require_mode 644 "$PKG/lib/systemd/system/milepost-agent.service"`,
		`milepost-agent-update-supervisor.service`,
		`require_mode 755 "$PKG/DEBIAN/$SCRIPT"`,
		`DATA_ARCHIVE_LIST=$(dpkg-deb --contents "$OUTPUT")`,
		`CONTROL_ARCHIVE_LIST=$(dpkg-deb --ctrl-tarfile "$OUTPUT" | tar -tvf -)`,
		`"drwxr-xr-x root/root"`, `"-rwxr-xr-x root/root"`, `"-rw-r--r-- root/root"`,
		`require_archive_entry "$CONTROL_ARCHIVE_LIST" "drwxr-xr-x root/root" ./`,
		`dpkg-deb --field "$OUTPUT" Version`, `dpkg-deb --field "$OUTPUT" Architecture`,
	} {
		if !strings.Contains(packageScript, needle) {
			t.Errorf("deb packaging contract missing %q", needle)
		}
	}
	readme := readContractFile(t, "README.md")
	if !strings.Contains(readme, "Linux "+agentVersion+" agent") || !strings.Contains(readme, `tools/linux-release/build-release.sh "$REVIEWED_COMMIT" `+agentVersion+"-1 ") {
		t.Error("Linux release references must match the agent")
	}
	if strings.Count(readme, "scripts/package-deb.sh amd64 0.3.0-1") != 1 ||
		strings.Count(readme, "scripts/package-deb.sh arm64 0.3.0-1") != 1 {
		t.Fatal("Debian package examples must pin release 0.3.0-1")
	}
	for _, script := range []string{"preinst", "postinst", "prerm", "postrm"} {
		body := readContractFile(t, "packaging/"+script)
		if !strings.HasPrefix(body, "#!/bin/sh\nset -eu\n") {
			t.Errorf("maintainer script %s is not fail-closed", script)
		}
	}
	if body := readContractFile(t, "packaging/postrm"); !strings.Contains(body, "if [ \"${1:-}\" = purge ]") {
		t.Fatal("Debian purge does not remove protected local identity")
	}
	preinst := readContractFile(t, "packaging/preinst")
	for _, needle := range []string{
		"numeric UID must be unique", "numeric GID must be unique",
		"PASSWD_NAME_COUNT", "GROUP_NAME_COUNT",
		"group name must resolve to exactly one NSS row",
		"GID must resolve uniquely to the service group name",
		"account name must resolve to exactly one NSS row",
		"UID must resolve uniquely to the service account name",
		"password must remain locked", `id -u "$SERVICE"`, `id -g "$SERVICE"`,
		"manual Milepost unit detected", "pre-existing Milepost binary detected on fresh package install",
	} {
		if !strings.Contains(preinst, needle) {
			t.Errorf("Debian account alias guard missing %q", needle)
		}
	}
	conflictCheck := strings.Index(preinst, "manual Milepost unit detected")
	accountMutation := strings.Index(preinst, `groupadd --system "$SERVICE_GROUP"`)
	if conflictCheck < 0 || accountMutation < 0 || conflictCheck > accountMutation {
		t.Fatal("Debian preinst checks manual ownership only after mutating the service identity")
	}
	if readme := readContractFile(t, "README.md"); !strings.Contains(readme, "mutually exclusive owners") ||
		!strings.Contains(readme, "manual uninstaller without") || !strings.Contains(readme, "use only apt/dpkg") {
		t.Fatal("manual/package ownership and migration policy is not documented")
	}
	prerm := readContractFile(t, "packaging/prerm")
	postinst := readContractFile(t, "packaging/postinst")
	if !strings.Contains(postinst, "systemctl enable milepost-agent-update-supervisor.service") {
		t.Fatal("conditional update recovery supervisor is not enabled for boot-time recovery")
	}
	for _, body := range []string{prerm, postinst} {
		if !strings.Contains(body, "/var/lib/dpkg/milepost-agent.restart-after-upgrade") {
			t.Fatal("upgrade restart receipt is not kept under a root-owned package-state directory")
		}
		if strings.Contains(body, "/var/lib/milepost-agent/.restart-after-upgrade") {
			t.Fatal("upgrade restart receipt leaked into the service-writable state directory")
		}
	}
	if start, remove := strings.Index(postinst, "systemctl start milepost-agent.service"), strings.LastIndex(postinst, `rm -f -- "$MARKER"`); start < 0 || remove < start {
		t.Fatal("Debian postinst consumes restart intent before a successful service start")
	}
	postrm := readContractFile(t, "packaging/postrm")
	for _, needle := range []string{".milepost-state-*", ".config.*", "%u %g %a %h"} {
		if !strings.Contains(postrm, needle) {
			t.Errorf("Debian purge crash-secret cleanup missing %q", needle)
		}
	}
	supervisorSource := readContractFile(t, "cmd/milepost-helper/update_supervisor_linux.go")
	for _, needle := range []string{
		`operationLockPath = updaterDir + "/operations.lock"`,
		`supervisorPath    = updaterDir + "/supervisor"`,
		`startUpdateSupervisor()`,
		`"restart", "milepost-agent-helper.service"`,
	} {
		if !strings.Contains(supervisorSource, needle) {
			t.Errorf("independent update recovery contract missing %q", needle)
		}
	}
	supervisorUnit := readContractFile(t, "systemd/milepost-agent-update-supervisor.service")
	for _, needle := range []string{
		"ExecStart=/var/lib/milepost-agent-updater/supervisor --supervise-update",
		"ConditionFileIsExecutable=/var/lib/milepost-agent-updater/supervisor",
		"Restart=on-failure", "TimeoutStartSec=20min", "WantedBy=multi-user.target", "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
	} {
		if !strings.Contains(supervisorUnit, needle) {
			t.Errorf("independent supervisor unit missing %q", needle)
		}
	}
	if strings.Contains(supervisorUnit, "milepost-agent-helper.service\n") {
		t.Fatal("independent supervisor must not be lifecycle-bound to the helper service")
	}
	if strings.Contains(supervisorUnit, "ConditionPathIsExecutable") {
		t.Fatal("update supervisor uses an unknown systemd executable condition directive")
	}
}

func TestSecretsHaveNoRuntimeArgumentOrLogSurface(t *testing.T) {
	mainSource := readContractFile(t, "main.go")
	if strings.Contains(mainSource, "flag.String(") || strings.Contains(mainSource, "flag.Func(") || strings.Contains(mainSource, "os.Args[") {
		t.Fatal("runtime added a string-valued CLI surface that could accept secrets")
	}
	for _, line := range strings.Split(mainSource, "\n") {
		if !strings.Contains(line, "log.Printf") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "token") || strings.Contains(lower, "enrollment_key") || strings.Contains(line, "EnrollmentKey") || strings.Contains(line, ".Token") {
			t.Fatalf("secret-shaped value reached a runtime log line: %s", line)
		}
	}
	hostSource := readContractFile(t, "host_source.go")
	if strings.Contains(hostSource, "os.Environ") || strings.Contains(hostSource, "EnrollmentKey") || strings.Contains(hostSource, ".Token") {
		t.Fatal("inventory child-process seam can inherit a configured secret")
	}
}

func TestSourceHasNoExecutionRemoteOrInboundSurface(t *testing.T) {
	root := sourceRoot(t)
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	combined := strings.Builder{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		body := readContractFile(t, entry.Name())
		if entry.Name() != "realtime_ws.go" && strings.Contains(strings.ToLower(body), "websocket") {
			t.Fatal("upgrade outside the outbound dialer")
		}
		combined.WriteString(body)
	}
	source := combined.String()
	if strings.Count(source, "func dialRealtime(") != 1 || strings.Count(source, `req.Header.Set("Upgrade", "websocket")`) != 1 {
		t.Fatal("expected exactly one outbound upgrade")
	}
	for _, forbidden := range []string{
		`/api/agent_update.php`, `net.Listen`, `tls.Listen`, `.Accept(`, `http.ListenAndServe`, `http.Serve(`, `http.Server`, `http.Hijacker`, `websocket.Upgrader`,
		`rustdesk`, `golang.org/x/crypto/ssh`, `exec.Command("sh"`, `exec.Command("bash"`,
	} {
		if strings.Contains(strings.ToLower(source), strings.ToLower(forbidden)) {
			t.Errorf("forbidden runtime surface found: %q", forbidden)
		}
	}
	portal := readContractFile(t, "portal.go")
	for _, endpoint := range []string{`/api/enroll.php`, `/api/heartbeat.php`, `/api/inventory.php`} {
		if strings.Count(portal, endpoint) != 1 {
			t.Errorf("endpoint %s count drifted", endpoint)
		}
	}
	if !strings.Contains(readContractFile(t, "host_source.go"), `"os/exec"`) {
		t.Fatal("fixed command seam moved")
	}
}

func TestPortalClientHardBounds(t *testing.T) {
	client, err := newPortalClient("https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	if client.http.Timeout != 15*time.Second {
		t.Fatalf("HTTP timeout drifted: %v", client.http.Timeout)
	}
	transport, ok := client.http.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS minimum is not pinned")
	}
	request, _ := http.NewRequest(http.MethodGet, "https://elsewhere.test", nil)
	if err := client.http.CheckRedirect(request, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy drifted: %v", err)
	}
	if maxRequestBytes >= 1_500_000 || maxResponseBytes > 64*1024 {
		t.Fatal("HTTP body bounds exceed portal/runtime contract")
	}
}

func TestProcessLockIsExclusiveInHermeticRuntime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "agent.lock")
	first, err := acquireProcessLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := acquireProcessLock(path); err == nil {
		t.Fatal("second process lock unexpectedly acquired")
	}
}

func TestTerminalPackage(t *testing.T) {
	unit := readContractFile(t, "systemd/milepost-agent-terminal@.service")
	// The administrator shell must not inherit the broker sandbox.
	const want = `[Unit]
Description=Milepost administrator terminal session %i
CollectMode=inactive-or-failed

[Service]
Type=exec
User=root
ExecStart=/usr/lib/milepost-agent/milepost-helper --terminal-runner %i
WorkingDirectory=/
KillMode=control-group
SendSIGHUP=yes
TimeoutStopSec=5s
RuntimeMaxSec=7260
Restart=no
OOMPolicy=continue
TasksMax=infinity
StandardInput=null
StandardOutput=null
StandardError=journal
`
	if unit != want {
		t.Error("terminal unit or hardening changed")
	}
	pkg := readContractFile(t, "scripts/package-deb.sh")
	for _, part := range []string{
		`install -m 0644 "$ROOT_DIR/systemd/milepost-agent-terminal@.service"`,
		`require_mode 644 "$PKG/lib/systemd/system/milepost-agent-terminal@.service"`,
		`"-rw-r--r-- root/root" ./lib/systemd/system/milepost-agent-terminal@.service`,
		`/etc/milepost-agent/helper-policy.json > "$PKG/DEBIAN/conffiles"`,
		`./etc/milepost-agent/terminal-policy.json`,
	} {
		if !strings.Contains(pkg, part) {
			t.Errorf("package contract missing %q", part)
		}
	}
	for _, line := range strings.Split(pkg, "\n") {
		if strings.Contains(line, "terminal-policy.json") && !strings.Contains(line, "grep -F") {
			t.Error("terminal switch must not ship in package")
		}
	}
	post := readContractFile(t, "packaging/postinst")
	position := -1
	for _, part := range []string{`[ "${1:-}" = configure ]`, `[ -z "${2:-}" ]`, `! -e /var/lib/milepost-agent/state.json`, "terminal-binding.json", "terminal-bind-pending.json", "/usr/lib/milepost-agent/milepost-helper --terminal-policy-init || true", "systemctl daemon-reload", "! -e /var/lib/milepost-agent-updater/transaction.json", "systemctl try-restart milepost-agent-helper.service", "systemctl start milepost-agent.service"} {
		n := strings.Index(post, part)
		if n <= position {
			t.Errorf("postinst missing or out of order %q", part)
		}
		position = n
	}
	for _, script := range []string{"prerm", "postrm"} {
		if !strings.Contains(readContractFile(t, "packaging/"+script), `systemctl stop 'milepost-agent-terminal@*.service'`) {
			t.Error("terminal stop missing", script)
		}
	}
	purge := readContractFile(t, "packaging/postrm")
	for _, name := range []string{"terminal-policy.json", ".terminal-policy.*", "terminal-policy-init.json", "terminal-binding.json", "terminal-bind-pending.json", "terminal-sessions.jsonl", "terminal-clock.json", ".update-*"} {
		if !strings.Contains(purge, name) {
			t.Error("purge missing", name)
		}
	}
	if !strings.Contains(purge, `! -name supervisor -perm 0600`) {
		t.Error("postrm safe-file check no longer covers 0600 updater state files")
	}
	build := readContractFile(t, "scripts/build.sh")
	if !strings.Contains(build, "-tags") || strings.Count(build, "check_build_tags ") != 2 {
		t.Error("release tag checks")
	}
}

func TestHelperPolicyRollbackContract(t *testing.T) {
	sum := sha256.Sum256([]byte(readContractFile(t, "packaging/helper-policy.json")))
	if hex.EncodeToString(sum[:]) != "e7a5377ba2bfaf76bc172ef6a4ea2a94e47924a52ffe63148fb9cee8e4530560" {
		t.Fatal("shipped helper policy changed")
	}
	const policy = "type policy struct {\n" +
		"\tSchema           string   `json:\"schema\"`\n" +
		"\tAllowedServices  []string `json:\"allowed_services\"`\n" +
		"\tAllowedPackages  []string `json:\"allowed_packages\"`\n" +
		"\tAllowReboot      bool     `json:\"allow_reboot\"`\n" +
		"\tAllowAgentUpdate bool     `json:\"allow_agent_update\"`\n}"
	if !strings.Contains(readContractFile(t, "cmd/milepost-helper/main.go"), policy) {
		t.Fatal("helper policy schema changed")
	}
}

func TestTerminalLogArguments(t *testing.T) {
	for _, dir := range []string{".", "cmd/milepost-helper", "internal/termwire"} {
		files, err := filepath.Glob(filepath.Join(sourceRoot(t), dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal("terminal sources missing")
		}
		for _, path := range files {
			name := filepath.Base(path)
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			src := readContractFile(t, filepath.Join(dir, name))
			if dir == "cmd/milepost-helper" && strings.Contains(src, ".config.") {
				t.Error("reserved config temporary name", name)
			}
			if dir != "internal/termwire" && !strings.HasPrefix(name, "terminal_") && !strings.HasPrefix(name, "helper_terminal") && !strings.HasPrefix(name, "realtime_") && name != "rotation.go" {
				continue
			}
			set := token.NewFileSet()
			f, err := parser.ParseFile(set, path, src, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if s, ok := call.Fun.(*ast.SelectorExpr); ok {
					id, ok := s.X.(*ast.Ident)
					if ok && id.Name == "fmt" && len(call.Args) > 0 {
						switch s.Sel.Name {
						case "Fprint", "Fprintf", "Fprintln":
							switch strings.Trim(types.ExprString(call.Args[0]), "()") {
							case "os.Stdout", "os.Stderr":
								t.Error("terminal console write", set.Position(call.Pos()))
							}
						}
					}
					if !ok || id.Name != "log" {
						return true
					}
				} else if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "fatal" {
					return true
				}
				for _, arg := range call.Args {
					if lit, ok := arg.(*ast.BasicLit); !ok || lit.Kind != token.STRING {
						t.Error("nonliteral terminal log", set.Position(arg.Pos()))
					}
				}
				return true
			})
		}
	}
}

func TestTerminalGrantTTLContract(t *testing.T) {
	portal := readContractFile(t, "../portal/lib/terminal_grant.php")
	ttlMatch := regexp.MustCompile(`(?m)^const\s+MP_TERM_GRANT_TTL\s*=\s*([0-9]+)\s*;`).FindStringSubmatch(portal)
	maxMatch := regexp.MustCompile(`(?m)^const\s+MP_TERM_GRANT_MAX_FUTURE\s*=\s*([0-9]+)\s*;`).FindStringSubmatch(portal)
	if len(ttlMatch) != 2 || ttlMatch[1] != "120" || len(maxMatch) != 2 || maxMatch[1] != "150" {
		t.Fatalf("portal grant lifetime constants drifted: ttl=%v max=%v", ttlMatch, maxMatch)
	}
	clockSrc := readContractFile(t, "cmd/milepost-helper/terminal_clock.go")
	for _, pat := range []string{
		`(?m)\bterminalGrantTTL\s*=\s*120\b`,
		`(?m)\bterminalGrantWindow\s*=\s*150\b`,
		`(?m)\bterminalStartMargin\s*=\s*165\b`,
		`(?m)\bterminalReadyLow\s*=\s*terminalGrantTTL\s*-\s*15\b`,
		`(?m)\bterminalReadyHigh\s*=\s*terminalGrantTTL\s*\+\s*15\b`,
		`(?m)\bclockBehindLimit\s*=\s*25\b`,
	} {
		if !regexp.MustCompile(pat).MatchString(clockSrc) {
			t.Errorf("helper clock contract missing pattern %q", pat)
		}
	}
}

func TestInstalledTerminalCI(t *testing.T) {
	script := readContractFile(t, "scripts/ci-root-terminal.sh")
	for _, part := range []string{"go test -c -tags integration", "sudo dpkg -i", "sudo -u milepost-agent", "dpkg-reconfigure", "apt-get", "purge", "trap cleanup EXIT", "reset-failed", "--signal=KILL", "update-public-key", "terminal-clock.json", "clock-back", "date -s"} {
		if !strings.Contains(script, part) {
			t.Error("installed test missing", part)
		}
	}
	src := readContractFile(t, "terminal_integration_linux_test.go")
	if !strings.HasPrefix(src, "//go:build linux && integration") || !strings.Contains(src, "ed25519.GenerateKey") {
		t.Error("test signer must stay in integration tests")
	}
}
