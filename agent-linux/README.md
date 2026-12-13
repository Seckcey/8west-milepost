# Milepost Linux native agent

The Linux 0.3.0 agent adds outbound native telemetry and durable, policy-gated operations. The agent daemon
opens no listening port. An optional package-installed root helper listens only on a protected local Unix
socket and authenticates the `milepost-agent` peer with kernel credentials.

- `POST /api/enroll.php` with a stable UUID and the installer-provided enrollment key;
- `POST /api/heartbeat.php` every 60 seconds with presence facts and exactly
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
retained prior package/cache if agent or candidate-helper readiness fails. There is no WebSocket client, SSH client/server, remote desktop, retained
SSH credential, network listener, unrestricted sudo, or Docker socket access. Unknown
heartbeat response fields are ignored. A portal `401` clears the rejected bearer credential, persists
`enrollment_blocked`, and stops without reusing the retained enrollment key. This is a deliberate containment
boundary: an explicit local identity/configuration replacement or purge/reinstall is required before the host
can enroll again. The blocked process exits successfully so systemd does not enter a restart/start-limit loop.

In resident mode, presence is coordinated independently from a single background inventory operation.
Only one inventory collection/upload may be in flight, it carries a bounded task context, a failure stays
due for retry after the next presence heartbeat, and shutdown never waits indefinitely for a platform call
that ignores cancellation. Heartbeats read the last known user and local IPv4 from memory; local-address
enumeration is bounded, cached for five minutes, refreshed asynchronously, and single-flight, so it cannot
hold the heartbeat path or accumulate overlapping probes.

A claimed job is fsynced to `jobs.json` before execution. Results remain in the outbox until the portal
confirms receipt. A crash after claim becomes an explicit uncertain terminal result on restart and is never
automatically executed again. The journal retains a bounded receipt history to reconcile duplicate delivery.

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
| `/etc/milepost-agent/helper-policy.json` | `root:root 0600` | service/package/reboot allowlist |
| `/etc/milepost-agent/update-public-key` | `root:root 0600` | pinned Ed25519 release authority |
| `/var/lib/milepost-agent-updater/` | `root:root 0700` | rollback package and finite update journal |
| `/var/lib/milepost-jobs/` | `milepost-jobs:milepost-jobs 0700` | isolated script scratch directory |
| `/run/milepost-agent/` | `milepost-agent:milepost-agent 0700` | systemd RuntimeDirectory |
| `/run/milepost-agent/agent.lock` | `milepost-agent:milepost-agent 0600` | nonblocking process lock |

The runtime rejects symlinked or incorrectly owned/mode config and state files. State updates use a bounded,
same-directory, `0600`, fsynced temporary file followed by atomic rename. Secrets are never accepted as CLI
arguments, placed in URLs, logged, or passed to child-process arguments/environments.

## Build and test

Go 1.21 or newer is required. The module uses only the Go standard library.

```sh
cd agent-linux
go test ./...
go vet ./...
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
of the reviewed combined commit on the Coastline build host, create the source-bound two-architecture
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
  --portal https://support.8westit.com \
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
