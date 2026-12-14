# Milepost Linux native agent

The Linux 0.3.0 agent reports native telemetry, polls for jobs and runs one outbound WebSocket client for
the administrator terminal. The agent daemon opens no listening port. The package's root helper listens on
a protected local Unix socket and authenticates the `milepost-agent` peer with kernel credentials.

- `POST /api/enroll.php` with a stable UUID and the installer-provided enrollment key;
- `POST /api/heartbeat.php` every 60 seconds with presence facts and the base capabilities
  `heartbeat_presence`, `inventory`, `linux_host_health`, `native_jobs_linux`, and
  `native_telemetry_linux` as capabilities;
- `POST /api/inventory.php` at startup and every 30 minutes;
- `POST /api/native_telemetry.php` every 60 seconds; and
- `GET`/`POST /api/jobs.php` for one claimed Linux operation and its durable result receipt.

When the local package helper authenticates, heartbeat also advertises `native_command_linux`; it adds
`native_privileged_linux` only when root policy enables a service, package, or reboot permission, and
`native_update_linux` only when the pinned update key and matching trusted rollback package are ready.

The native job worker supports bounded diagnostics, services, logs, processes, and package scans. Arbitrary
scripts run only through the helper as the separate locked `milepost-jobs` identity, which cannot read agent
configuration/state and has no supplementary groups. Root service control, package installation, and reboot
require exact root-owned allowlists/permission. The pilot package permits only `ca-certificates`, `curl`,
`openssl`, and `tzdata` installs plus delayed reboot; service controls remain empty, including the agent
service itself. Signed updates accept no job-supplied URL or hash: the root
helper verifies the portal-signed manifest and fixed staged package, journals an install/restart transaction,
and launches a retained trusted supervisor in an independent systemd cgroup with a persistent root-only lock.
It keeps the portal job pending across daemon restarts, requires a successful authenticated
heartbeat plus rollback-cache commit and helper reload before reporting `done`, and restores a separately
retained prior package/cache if agent or candidate-helper readiness fails. On a portal `401` for the current
bearer, the agent checks with the helper for a pending replacement. It tests that replacement with a
heartbeat. If there is no pending token or the replacement also gets `401`, the agent clears the bearer,
persists `enrollment_blocked` and exits successfully. To enroll again, replace the local identity explicitly
or purge and reinstall with current enrollment configuration.

In resident mode, presence is coordinated independently from a single background inventory operation.
Only one inventory collection/upload may be in flight, it carries a bounded task context, a failure stays
due for retry after the next presence heartbeat, and shutdown never waits indefinitely for a platform call
that ignores cancellation. Heartbeats read the last known user and local IPv4 from memory; local-address
enumeration is bounded, cached for five minutes, refreshed asynchronously, and single-flight, so it cannot
hold the heartbeat path or accumulate overlapping probes.

At startup and after a credential change, polling and update downloads wait for a successful heartbeat.
If the helper does not answer its status probe, polling and updates pause until it answers or three
successful heartbeats report the outage. This lets diagnostics continue during a longer outage. An
update that fails because the helper was down for about 13 minutes is not offered again for that version.

A claimed job is fsynced to `jobs.json` before execution. Finished results can post before the first
heartbeat. The agent retries delivery until the portal confirms receipt or returns HTTP 409. On 409,
the agent logs the conflict, keeps the result in the bounded journal history and continues with other jobs.
A crash after claim becomes an explicit uncertain terminal result on restart and is never automatically
executed again.

## Inventory contract

The generic inventory keys match the existing Milepost renderer:

- `system`: manufacturer/model/serial when readable, RAM, OS, kernel build, uptime;
- `cpu`: name, core count, and 1/5/15-minute load;
- `disks`: bounded known-local filesystem mounts, type, total GB, and available GB; network and
  userspace mounts are not probed because their stat calls can block outside the agent cadence;
- `network`: bounded active interfaces, IPv4/IPv6 addresses, MAC, and MTU;
- `software`: at most 2,000 locally installed Debian packages from `dpkg-query`.

`linux_health` uses schema `milepost.linux_health.v1`. Its closed fields are architecture, kernel,
uptime, load, total/available memory, systemd state, failed-unit count and at most 50 failed-unit rows,
nullable cached update/reboot facts, package backend, at most 32 logged-in users, logged-in session count,
and the closed `collection_status` vocabulary. The collector reads `/etc/os-release` to populate the generic
OS facts. Unsupported or unreadable facts are omitted, `null`, or marked with a closed collection-status
value; they are never guessed.

All file and command reads have byte/count/time limits. Commands are fixed absolute-path candidates with a
minimal environment and never use a shell. Update counts on supported Debian/Ubuntu hosts come from a local
`apt-get -s` simulation without refreshing repositories or installing anything.

## Runtime security boundary

The network-facing process is **not root**. The unit runs as the static `milepost-agent` system user/group
with an empty capability set and systemd filesystem, kernel, namespace, device, and privilege hardening.
Root is refused at runtime (except `--version`, which performs no I/O).

| Path | Owner/mode | Purpose |
|---|---|---|
| `/usr/lib/milepost-agent/milepost-agent` | `root:root 0755` | immutable executable |
| `/etc/milepost-agent/config.json` | `root:milepost-agent 0640` | portal URL + enrollment key |
| `/var/lib/milepost-agent/` | `milepost-agent:milepost-agent 0700` | systemd StateDirectory |
| `/var/lib/milepost-agent/state.json` | `milepost-agent:milepost-agent 0600` | stable UUID + bearer token |
| `/var/lib/milepost-agent/jobs.json` | `milepost-agent:milepost-agent 0600` | claim journal and result outbox |
| `/usr/lib/milepost-agent/milepost-helper` | `root:root 0755` | narrow local root broker |
| `/etc/milepost-agent/helper-policy.json` | `root:root 0600` | job permissions |
| `/etc/milepost-agent/terminal-policy.json` | `root:root 0600` | owner switch for terminal sessions |
| `/etc/milepost-agent/update-public-key` | `root:root 0600` | pinned Ed25519 release authority |
| `/var/lib/milepost-agent-updater/` | `root:root 0700` | rollback package and finite update journal |
| `/var/lib/milepost-agent-updater/terminal-policy-init.json` | `root:root 0600` | one-time switch initialization record |
| `/var/lib/milepost-agent-updater/terminal-binding.json` | `root:root 0600` | portal-confirmed ID and enrolled UID |
| `/var/lib/milepost-agent-updater/terminal-bind-pending.json` | `root:root 0600` | pending credential change |
| `/var/lib/milepost-agent-updater/terminal-sessions.jsonl` | `root:root 0600` | replay protection and session records |
| `/var/lib/milepost-agent-updater/terminal-clock.json` | `root:root 0600` | clock estimate and grant expiry guard |
| `/lib/systemd/system/milepost-agent-terminal@.service` | `root:root 0644` | root terminal runner template |
| `/run/milepost-agent-helper/term/` | `root:root 0700` | private runner sockets |
| `/var/lib/milepost-jobs/` | `milepost-jobs:milepost-jobs 0700` | isolated script scratch directory |
| `/run/milepost-agent/` | `milepost-agent:milepost-agent 0700` | systemd RuntimeDirectory |
| `/run/milepost-agent/agent.lock` | `milepost-agent:milepost-agent 0600` | nonblocking process lock |

The runtime rejects symlinked or incorrectly owned/mode config and state files. State updates use a bounded,
same-directory, `0600`, fsynced temporary file followed by atomic rename. The agent keeps the bearer out
of process arguments and URLs.

## Administrator terminal

The package initializes the owner's switch once. If you edited `helper-policy.json` before upgrading,
the terminal starts off unless you already provided your own terminal policy. An absent or invalid
terminal policy also turns it off.

Run this to turn it on. To turn it off, run the same block with `false` in place of `true`.

```sh
sudo sh -eu <<'SH'
umask 077
policy=$(mktemp /etc/milepost-agent/.owner-terminal-policy.XXXXXX)
trap 'rm -f -- "$policy"' EXIT
printf '%s\n' '{"schema":"milepost.linux_terminal_policy.v1","allow_terminal":true}' > "$policy"
chown root:root "$policy"
chmod 0600 "$policy"
mv -fT -- "$policy" /etc/milepost-agent/terminal-policy.json
SH
```

The helper reads the switch at each open. Turning it off closes live sessions at the next policy check,
within 15 seconds. Turning it on needs no restart. Allow a few minutes for the computer page to update.

Use `systemd-run` to start long work that must keep running after the terminal closes. Processes that
stay in the terminal's control group are stopped on close, even if detached from the shell. The shell
starts with `HISTFILE=/dev/null` and `LESSHISTFILE=-`. Login profiles or commands can override these settings.
The package leaves root's profile files alone.

If the agent uses a proxy through a systemd drop-in, apply the same proxy environment to
`milepost-agent-helper.service`. The helper uses that environment for its own HTTPS request to the portal
during binding. Reload the systemd configuration and restart the affected services after changing drop-ins.

### Terminal not available

If the computer page says the terminal can't start, check the following on the computer.

- Check `systemctl is-active milepost-agent-helper.service` and the helper journal. The Debian package
  installs the helper. Deleting `/etc/milepost-agent/helper-policy.json` stops the helper service; restore
  it from backup (`root:root`, mode `0600`) or reinstall with `sudo dpkg --force-confmiss -i <package.deb>`,
  then start `milepost-agent-helper.service`.
- Check `systemctl --version`. The terminal needs systemd 245 or later as PID 1. Check that
  `systemctl cat milepost-agent-terminal@.service` finds the package template. The template must be a
  root-owned, single-link regular file with mode 0644. The runner needs its root-owned mode-0700 directory
  under `/run/milepost-agent-helper/term/`.
- Check the pinned Ed25519 update public key at `/etc/milepost-agent/update-public-key`. It must be the
  portal's matching public key and pass the helper's root ownership, mode and format checks.
- Check the updater directory and the root-only binding, pending, clock state and session record files in the
  path table. Wrong ownership, permissions or damaged records can prevent startup. A grant is refused once its
  time has passed, even if the clock changes. After a fresh record or helper restart, readiness stays pending
  for about 55 seconds while the initial window clears. If the clock jumps far ahead while a record already
  exists, the computer page may still offer the terminal button while opens are refused until the clock is
  corrected. The helper's clock estimate never decreases: a host whose clock stays wrong without steps for
  more than 10 minutes, was wrong during a first install, or is corrected only by backward steps (reaching
  `clock` once accumulated drift exceeds 25 seconds) remains in `clock` and reports `linux_terminal_blocked`
  after 10 consecutive check-ins until repaired as root. A hardware clock set back during sleep, a clock kept
  continuously slow, or restoring a disk snapshot are not covered locally.
  To repair a lasting `clock` state:
  1. Confirm the clock is synchronized (`timedatectl` shows `System clock synchronized: yes`). Repairing while
     the clock is still wrong is unsafe because previously used or expired grants could be accepted once the
     clock moves into their window.
  2. Stop the agent and the helper (`sudo systemctl stop milepost-agent.service milepost-agent-helper.service`).
     A running helper can put the old clock file back.
  3. Delete `/var/lib/milepost-agent-updater/terminal-clock.json` and
     `/var/lib/milepost-agent-updater/terminal-sessions.jsonl` as root. The local session record is lost with
     the file.
  4. Start the helper and the agent (`sudo systemctl start milepost-agent-helper.service milepost-agent.service`).
  5. Expect about 55 seconds of not ready while the new initial window clears.
- Check that root's executable shell is listed in `/etc/shells` or that `/bin/bash` or `/bin/sh` is
  executable. The helper excludes `nologin` and `false` as login shells.

See the [Linux terminal contract](../docs/LINUX_TERMINAL.md) for supported systems and the readiness reasons.

### Clone and binding repair

Build images before enrollment. An enrolled disk contains the computer's UID, bearer and root binding.
Keep a clone offline. If it checks in, it can take over the original computer's credential. The original
then needs to be reinstalled. Purge the clone's package with `sudo apt purge milepost-agent` while it is
offline. Reinstall it with the current enrollment key for the intended client so it gets its own identity.
Leave the original computer's portal record in place.

If only the root binding is stale and this computer retains its own valid enrollment, first make sure an
update or credential change is not in progress. Remove the binding file as root and let the next eligible
heartbeat rebind using the current bearer.

```sh
sudo rm -- /var/lib/milepost-agent-updater/terminal-binding.json
```

Keep the pending file if a credential change is unresolved. It can be needed to recover the bearer.

## Build and test

Go 1.21 or newer is enough to run the Go tests. The module declares Go 1.21 in `go.mod` and uses only the
Go standard library.

```sh
cd agent-linux
go test ./...
go vet ./...
```

Release builds require exactly Go 1.26.10. Both build scripts check the local toolchain version before building.

```sh
./scripts/build.sh all
```

The build produces untracked static Linux binaries for `amd64` and `arm64` under `dist/`. Build one Debian
package after its binary exists:

```sh
./scripts/package-deb.sh amd64 0.3.0-1
./scripts/package-deb.sh arm64 0.3.0-1
```

The packager verifies the completed archive's directory, control-file, maintainer-script, executable, and
unit modes plus root ownership and exact package/version/architecture metadata before reporting success.

For an actual combined Milepost release, do not publish the loose `dist/` outputs. From a clean checkout
of the reviewed combined commit on the release build host, create the source-bound two-architecture
bundle instead:

```sh
tools/linux-release/build-release.sh "$REVIEWED_COMMIT" 0.3.0-1 /private/new-linux-bundle
```

That helper runs the Go checks, builds both architectures, packages both Debian archives, records their
exact hashes/sizes/metadata, and validates the result without installing, extracting, or executing either
package. The private stage and publication flow and native-operation acceptance boundary are documented in
`docs/LINUX_AGENT_OPERATIONS.md`; package
publication and the `linux_agent` switch are one combined deployment action, never a later toggle release.

Packages create the static service identity and protected directories, but do not start or enroll the agent
without configuration. Package upgrades safely stop and restart an already-active configured service.
The Debian package and the manual scripts are mutually exclusive owners: manual install/uninstall refuses
any registered `milepost-agent` dpkg record, while a fresh package install refuses a manual `/etc/systemd`
unit or pre-existing agent binary. To migrate a manual install, first run the manual uninstaller without
`--purge-data` so protected configuration and identity remain, then install the package. Once dpkg owns the
agent, use only apt/dpkg for upgrades, removal, and purge.

## Install

Use a 64-hex enrollment key in a root-owned `0600` file; the file path is not secret. The key itself never
appears in process arguments:

```sh
binary=./dist/milepost-agent-linux-amd64
binary_sha256=$(sha256sum "$binary" | awk '{print $1}')
sudo ./scripts/install.sh \
  --portal https://portal.example.com \
  --enrollment-key-file /root/milepost-enrollment-key \
  --binary "$binary" \
  --sha256 "$binary_sha256"
```

Omit `--enrollment-key-file` to read the key from hidden terminal input or redirected stdin. `--no-start`
stages a first installation or an explicit `--replace-config` recovery without enabling it; an active service
is otherwise always restarted safely during an ordinary upgrade. The installer writes configuration before
first start, so installation cannot race an unconfigured service.

An ordinary upgrade takes `--sha256` plus optional `--binary` (otherwise the architecture-default build)
and preserves the exact
existing portal, enrollment key, stable UUID, and bearer token. Supplying a new portal/key against existing
configuration is refused. The separately named `--replace-config` mode is intentionally destructive: with
the service stopped it replaces the root-owned configuration and deletes the old local token and UUID, so
the host enrolls as a new endpoint. By default it also clears a prior systemd failed state and starts an
existing inactive installation; combine it with `--no-start` to stage recovery without enrolling yet. Archive
the prior Milepost endpoint and rotate/deactivate any compromised enrollment key before using that mode.

The manual installer never reads or executes the selected binary as root. The unprivileged service identity
performs a time- and byte-bounded stream into a private root-owned staging file; the staged SHA-256 must match
the explicit operator value before the file becomes executable. It is first executed later by the hardened
systemd unit. Consequently the source path and every parent directory must be readable/traversable by
`milepost-agent`. Recalculate and review `--sha256` for every intended binary change.

`--once` performs one enroll/presence/inventory pass, while `--version` is read-only. For a manual one-shot,
stop the service first and create the same private runtime directory systemd normally supplies:

```sh
sudo systemctl stop milepost-agent
sudo install -d -o milepost-agent -g milepost-agent -m 0700 /run/milepost-agent
sudo -u milepost-agent /usr/lib/milepost-agent/milepost-agent --once
```

`--print-telemetry` is an offline canary: it reads one bounded local telemetry sample and writes JSON to
stdout without loading config/state, enrolling, or opening a network connection.

## Remove and revoke

Ordinary removal preserves the protected configuration and stable endpoint identity for a safe reinstall:

```sh
sudo ./scripts/uninstall.sh
```

These manual commands intentionally refuse to run when a Debian package record exists. Use
`sudo apt remove milepost-agent` or `sudo apt purge milepost-agent` for a package-owned installation.
Package removal keeps the protected configuration, local identity and owner switch for a later install.
Package purge clears the managed configuration, identity, updater state, owner switch and its marker,
terminal binding, pending credential, clock state and session record. Reinstalling after purge needs enrollment configuration.

For permanent removal, reset/archive the endpoint in Milepost, rotate or deactivate any enrollment key that
may be compromised, and then explicitly remove the local enrollment key, bearer token, state, runtime lock,
and any ownership-validated crash-left configuration/state temporary files:

```sh
sudo ./scripts/uninstall.sh --purge-data
```

Removing local files does not itself revoke a server-side bearer token; the portal action is the authority.
Conversely, a portal rejection leaves a durable local enrollment block, so reinstalling the package alone
does not silently reactivate the endpoint while protected state is preserved.
The installer never modifies or deletes the operator-owned source file supplied to `--enrollment-key-file`.
The empty, non-login `milepost-agent` user/group remain reserved after purge so their numeric IDs cannot be
reused by an unrelated account before a later reinstall.
