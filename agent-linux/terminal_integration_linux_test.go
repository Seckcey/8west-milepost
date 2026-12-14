//go:build linux && integration

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/8westventures/milepost-agent-linux/internal/termwire"
)

func TestInstalledWrongUID(t *testing.T) {
	// The script grants socket group access to exercise the actual peer check.
	c, err := net.DialTimeout("unix", defaultHelperSocket, 2*time.Second)
	if err != nil {
		t.Fatal("wrong-uid probe did not reach socket")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	var reply helperResponse
	if json.NewDecoder(c).Decode(&reply) != nil || reply.OK || reply.Output != "peer authorization failed" {
		t.Fatal("wrong uid not refused")
	}
}

func installedGrantAt(t *testing.T, key ed25519.PrivateKey, id int, exp int64) string {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("nonce")
	}
	fields := fmt.Sprintf("%d.7.3.system.admin.%s.%d", id, base64.RawURLEncoding.EncodeToString(nonce[:]), exp)
	sig := ed25519.Sign(key, []byte("milepost-linux-terminal-grant-v3|v2."+fields))
	return fmt.Sprintf("v3.%s.%s.%x", fields, strings.Repeat("a", 64), sig)
}

func installedGrant(t *testing.T, key ed25519.PrivateKey, id int) string {
	t.Helper()
	return installedGrantAt(t, key, id, time.Now().Unix()+120)
}

func installedOpen(t *testing.T, h terminalHelper, grant, want string) terminalStream {
	t.Helper()
	c, reason, err := h.Open(context.Background(), grant, 80, 24)
	if err != nil || reason != want || (c == nil) != (want != "") {
		t.Fatal("unexpected helper admission result", reason)
	}
	if c != nil {
		t.Cleanup(func() { c.Close() })
	}
	return c
}

func TestInstalledMissingPolicy(t *testing.T) {
	h := newTerminalHelper()
	if s := h.TerminalStatus(context.Background()); !s.Available || s.Ready || s.Reason != "policy_invalid" {
		t.Fatal("deleted switch restored or ignored")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test signer")
	}
	installedOpen(t, h, installedGrant(t, key, 17), "unsupported")
}

// Split the marker so echoing the command cannot satisfy the check.
func shellCheck(t *testing.T, c terminalStream, check string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	cmd := "if " + check + "; then printf '\\n%s%s\\n' CHECK_ OK; else printf '\\n%s%s\\n' CHECK_ FAILED; fi\n"
	if termwire.WriteFrame(c, termwire.Input, []byte(cmd)) != nil {
		t.Fatal("shell input")
	}
	var output string
	for len(output) < 65536 {
		k, p, err := termwire.ReadFrame(c)
		if err != nil || k != termwire.Output {
			t.Fatal("shell check interrupted")
		}
		output += string(p)
		if strings.Contains(output, "CHECK_FAILED") {
			t.Fatal("shell assertion failed")
		}
		if strings.Contains(output, "CHECK_OK") {
			return
		}
	}
	t.Fatal("shell output exceeded bound")
}

func installedEnd(t *testing.T, c terminalStream, want byte, until time.Time) {
	t.Helper()
	defer c.Close()
	c.SetDeadline(until)
	if want == 5 && termwire.WriteFrame(c, termwire.Close, []byte{1}) != nil {
		t.Fatal("close request")
	}
	for {
		k, p, err := termwire.ReadFrame(c)
		if err != nil {
			t.Fatal("missing end frame")
		}
		if k == termwire.End {
			if p[0] != want {
				t.Fatal("wrong end reason")
			}
			return
		}
	}
}

func checkInstalledJob(t *testing.T) {
	t.Helper()
	const script = `set -eu
test "$(id -u)" = "$(id -u milepost-jobs)"
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" || true)" in /dev/pts/*|/dev/ptmx) exit 1 ;; esac
done
printf job-ok`
	args, _ := json.Marshal(map[string]string{"script": script})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := newHelperClient(defaultHelperSocket).Execute(ctx, nativeJobPayload{Operation: "command", Args: args, TimeoutSeconds: 5})
	if r.Status != "done" || r.ExitCode != 0 || strings.TrimSpace(r.Output) != "job-ok" || ctx.Err() != nil {
		t.Fatal("job delayed or inherited terminal")
	}
}

func TestInstalledTerminal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("run as agent")
	}
	// The controller receives only the public key and fixed synchronization points.
	input := bufio.NewScanner(os.Stdin)
	step := func(name string) {
		t.Helper()
		fmt.Println(name)
		if !input.Scan() || input.Text() != "continue" {
			t.Fatal("controller stopped")
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test signer")
	}
	step(base64.StdEncoding.EncodeToString(pub))
	for _, path := range []string{"/run/milepost-agent-helper/term/.", "/var/lib/milepost-agent-updater/terminal-binding.json", "/var/lib/milepost-agent-updater/terminal-sessions.jsonl", "/var/lib/milepost-agent-updater/terminal-clock.json"} {
		if _, err := os.Open(path); !os.IsPermission(err) {
			t.Fatal("root storage not protected")
		}
	}
	if exec.Command("systemctl", "--no-ask-password", "--no-block", "start", "milepost-agent-terminal@0000000000000000.service").Run() == nil {
		t.Fatal("agent started unit")
	}
	h := newTerminalHelper()
	waitReady := func(expectClockFirst bool) {
		t.Helper()
		first := h.TerminalStatus(context.Background())
		if expectClockFirst && (first.Ready || first.Reason != "clock") {
			t.Fatal("expected initial clock readiness wait", first.Ready, first.Reason)
		}
		deadline := time.Now().Add(75 * time.Second)
		for {
			s := h.TerminalStatus(context.Background())
			if s.Ready && s.AgentID == 17 {
				return
			}
			if s.Reason != "clock" || !time.Now().Before(deadline) {
				t.Fatal("installed helper unavailable", s.Reason)
			}
			time.Sleep(time.Second)
		}
	}
	waitReady(true)
	unusedExp := time.Now().Unix() + 106
	unusedGrant := installedGrantAt(t, key, 17, unusedExp)
	grant := func() string { return installedGrant(t, key, 17) }
	refuse := func(raw, want string) { t.Helper(); installedOpen(t, h, raw, want) }
	open := func(raw string) terminalStream { t.Helper(); return installedOpen(t, h, raw, "") }
	forged := []byte(grant())
	i := len(forged) - 1
	if forged[i] == '0' {
		forged[i] = '1'
	} else {
		forged[i] = '0'
	}
	refuse(string(forged), "grant_invalid")
	refuse(installedGrant(t, key, 18), "grant_invalid")
	step("arm-recheck")
	refuse(grant(), "conpty_failed")
	step("restore")
	first := grant()
	c := open(first)
	refuse(first, "grant_invalid")
	shellCheck(t, c, `test "$(id -u)" = 0 && test "$HISTFILE" = /dev/null`)
	for _, path := range []string{"/tmp", "/dev"} {
		var st syscall.Stat_t
		if syscall.Stat(path, &st) != nil {
			t.Fatal("stat")
		}
		shellCheck(t, c, fmt.Sprintf(`test "$(stat -Lc %%d:%%i %s)" = %d:%d`, path, st.Dev, st.Ino))
	}
	raw, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	last, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || parseErr != nil || last < 0 || last > 63 {
		t.Fatal("kernel capabilities")
	}
	shellCheck(t, c, fmt.Sprintf(`grep -Eq '^CapBnd:[[:space:]]+%016x$' /proc/$$/status && grep -Eq '^NoNewPrivs:[[:space:]]+0$' /proc/$$/status`, (uint64(1)<<(last+1))-1))
	shellCheck(t, c, `grep -Eq '/milepost-agent-terminal@[0-9a-f]{16}\.service$' /proc/$$/cgroup`)
	if termwire.WriteFrame(c, termwire.Resize, []byte{0, 123, 0, 37}) != nil {
		t.Fatal("resize")
	}
	shellCheck(t, c, `test "$(stty size)" = "37 123"`)
	checkInstalledJob(t)
	second := open(grant())
	refuse(grant(), "busy")
	installedEnd(t, second, 5, time.Now().Add(5*time.Second))
	work := filepath.Dir(os.Args[0])
	if !regexp.MustCompile(`^/tmp/milepost-terminal\.[A-Za-z0-9]{8}$`).MatchString(work) {
		t.Fatal("unexpected scratch path")
	}
	shellCheck(t, c, "{ setsid nohup "+work+"/sleep 120 </dev/null >/dev/null 2>&1 & } && systemd-run --quiet --collect --unit="+filepath.Base(work)+".service /bin/sleep 120")
	step("children")
	installedEnd(t, c, 5, time.Now().Add(5*time.Second))
	step("closed")
	c = open(grant())
	until := time.Now().Add(20 * time.Second)
	step("off")
	refuse(grant(), "unsupported")
	installedEnd(t, c, 4, until)
	step("on")
	// Wait until the unused grant has passed expiry, then test refusal after a real clock back-step.
	if wait := time.Until(time.Unix(unusedExp+2, 0)); wait > 0 {
		time.Sleep(wait)
	}
	step("clock-back-20")
	waitReady(false)
	refuse(unusedGrant, "grant_invalid")
	step("clock-back")
	if s := h.TerminalStatus(context.Background()); !s.Available || s.Ready || s.Reason != "clock" {
		t.Fatal("68s clock back-step did not report clock", s.Available, s.Ready, s.Reason)
	}
	refuse(unusedGrant, "unsupported")
	step("clock-restore")
	waitReady(false)
	lastGrant := grant()
	c = open(lastGrant)
	shellCheck(t, c, "true")
	step("kill")
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Fatal("stream survived helper death")
	}
	c.Close()
	waitReady(false)
	refuse(lastGrant, "grant_invalid")
	installedEnd(t, open(grant()), 5, time.Now().Add(5*time.Second))
	step("complete")
}
