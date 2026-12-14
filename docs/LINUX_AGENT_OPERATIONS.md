# Linux native agent operations (0.3.0)

This document covers Linux agent 0.3.0 and Debian package 0.3.0-1. See the [Linux terminal contract](LINUX_TERMINAL.md)
for the terminal protocol and supported systems.

## Runtime and capability boundary

The network-facing process runs as the static, unprivileged `milepost-agent` identity. It opens one outbound
terminal connection when configured and eligible. It opens no inbound network listener.
It advertises `native_jobs_linux` and `native_telemetry_linux` because the polling, journal, bounded read
operations, and telemetry sampler are functional. It advertises `native_command_linux` only after the
package helper authenticates and reports the isolated script runner. It advertises `native_privileged_linux`
only after the
local helper reports at least one enabled service/package/reboot permission. It advertises
`native_update_linux` only when the helper confirms all recovery prerequisites: the pinned Ed25519 public key,
the root-owned cached package matching the installed version and architecture, protected identity files, and
no active update transaction or unresolved credential change.

A portal `401` on the current bearer can trigger local recovery of a pending token. The agent checks the
replacement with one heartbeat. With no pending token or a second `401`, it clears the bearer, persists
`enrollment_blocked`, cancels active local work and exits successfully. Re-enrollment then requires
explicit local configuration and identity replacement or a purge and controlled reinstall.

## Job wire contract

The agent polls `GET /api/jobs.php` with its bearer token. A claim response is:

```json
{"ok":true,"job":{"id":123,"job_type":"linux_operation","payload":"{...JSON string...}"}}
```

`id` may be a positive decimal integer or a bounded identifier containing only letters, digits, `_`, and
`-`. The decoded payload has the exact closed shape below; unknown fields fail closed.

```json
{
  "schema": "milepost.native_job.v1",
  "operation": "diagnostics",
  "args": {},
  "timeout_seconds": 30
}
```

General timeouts are 1 through 900 seconds. `command` is further capped at 300 seconds. Result delivery uses
`POST /api/jobs.php`:

```json
{"job_id":123,"status":"done","exit_code":0,"output":"bounded UTF-8 output"}
```

Output is capped at 64 KiB including its truncation marker. Exit 64 means invalid job or arguments.
Exit 69 means a local helper or dependency is unavailable.
Exit 75 can mean the agent restarted after claim and the outcome is uncertain, another privileged operation
is active, an update transaction was never accepted, or an update could not be staged within the ten-minute wait.
Exit 77 covers helper refusals, including policy denial and unresolved rotation, as well as
`update staging unavailable` and `portal authentication rejected`.
Exit 124 means timeout or process-group termination. Exit 127 means a fixed operating-system executable
is unavailable.

## Durable claim and result rules

`/var/lib/milepost-agent/jobs.json` is service-owned mode 0600. The agent fsyncs and atomically renames the
journal after recording a claim and before executing anything. It records the terminal result before trying
to deliver it, retries that result until the portal confirms receipt, and retains at most 64 received rows for
duplicate reconciliation. A `claimed` or `running` row found at startup becomes a terminal uncertain result;
the operation is never automatically repeated. This rule applies even to read operations because the agent
cannot prove where a process stopped after a crash.

Job work runs in its own goroutine. A blocked or 900-second operation cannot stop the independent 60-second
heartbeat or telemetry loops. Fixed child processes use a new process group; timeout cancellation sends
`SIGKILL` to the group and bounds pipe-copy wait. Result receipt retries do not cause re-execution.
An HTTP 503 or transport failure retries the exact stored result. A contradictory HTTP 409 stops the job
worker for operator reconciliation rather than replacing or endlessly mutating the durable receipt.

## Operation arguments and authorization

| Operation | Exact `args` | Runtime authority |
|---|---|---|
| `diagnostics` | `{ "sections"?: ["system"|"network"|"storage"|"security"] }` (max 4) | daemon reads bounded `/proc` and interface summaries |
| `services` | `{ "names"?: ["sshd.service"] }` (max 32; no templates) | daemon runs fixed `systemctl` read commands |
| `logs` | `{ "unit"?: "sshd.service", "priority"?: 0..7, "since_minutes"?: 1..1440, "lines"?: 1..500 }` | daemon runs fixed `journalctl` arguments |
| `processes` | `{ "limit"?: 1..200, "sort"?: "cpu"|"memory" }` | daemon runs fixed `ps` arguments |
| `package_scan` | `{ "names"?: ["openssl"] }` (max 128) | daemon runs fixed `dpkg-query` arguments |
| `command` | `{ "script": "..." }` (1..32768 bytes; timeout <=300) | helper invokes `/bin/sh -s` as `milepost-jobs`; script travels on stdin, never argv/environment |
| `service_control` | `{ "name": "sshd.service", "action": "start|stop|restart" }` | helper; exact service must be root-allowlisted; templates/path tricks refused |
| `package_install` | `{ "packages": ["name"] }` (1..32 unique) | helper; every package must be root-allowlisted; fixed noninteractive `apt-get install --` |
| `reboot` | `{ "delay_seconds": 60..300 }` | helper only when root policy permits; rounds up to whole shutdown minutes |
| `agent_update` | `{}` | daemon fetches the fixed signed release contract; helper verifies, installs, restarts, heartbeat-gates, and rolls back |

Service and package input validators accept only ordinary unit/package names. The pilot package policy has
no service controls, permits only `ca-certificates`, `curl`, `openssl`, and `tzdata`, and permits a delayed
reboot. Controlling `milepost-agent.service` is intentionally excluded because restarting the caller would
make the job result uncertain. Changing a service/package permission is a root-owned local decision; portal
payloads cannot expand policy. Do not allow the Milepost services themselves, backup/migration services,
network dependencies, Docker/container services, templated units, or broad package patterns without a
separate exact review.

## Root helper isolation

The Debian package creates a second locked `milepost-jobs` UID/GID with no supplementary groups and a private
`/var/lib/milepost-jobs` scratch directory. It cannot traverse `/var/lib/milepost-agent` or read the
root:`milepost-agent` configuration. `milepost-agent-helper.service` runs the root-owned helper and creates
`/run/milepost-agent-helper/helper.sock` as root:`milepost-agent` mode 0660. The helper verifies Linux
`SO_PEERCRED` against the resolved `milepost-agent` UID on every connection.

The root-owned mode-0600 `/etc/milepost-agent/helper-policy.json` has this closed schema:

```json
{
  "schema": "milepost.linux_helper_policy.v1",
  "allowed_services": [],
  "allowed_packages": ["ca-certificates", "curl", "openssl", "tzdata"],
  "allow_reboot": true,
  "allow_agent_update": true
}
```

Privileged operations use compiled absolute executable paths and argument arrays, never a shell. The helper
has no network API and accepts no URL, hash, executable path, UID, environment, or working directory from a
job. The helper is
packaged in both amd64 and arm64 artifacts; a manual 0.1-style binary install does not install it and therefore
cannot advertise privileged capability. The pilot package policy enables only the four package names above and
delayed reboot; service control remains empty. Signed agent updates are allowed by policy, but the separate trust key and matching verified rollback
cache are also required. The policy is a Debian conffile and unattended updates use `--force-confold`, so
local root allowlists survive an agent upgrade.

The helper uses HTTPS to bind the terminal credential. An approved `package_install` delegates repository
access to fixed-path `apt-get`. The helper's systemd write set includes the
package database/cache plus package-manager logs and common Debian trigger state (`debconf`, `man-db`, `ucf`,
`update-notifier`, and `ldconfig`). This is still subject to live Debian/Ubuntu package acceptance; unit tests
do not prove that every repository package or maintainer script works inside the sandbox.

## Native telemetry v1

The agent posts `POST /api/native_telemetry.php` every 60 seconds with
`{"native_telemetry":{...}}`. Full 30-minute inventory also contains the same `native_telemetry` member.
Portal receipt time is authoritative; v1 deliberately contains no agent timestamp, boot ID, or machine ID.

`schema` is exactly `milepost.native_telemetry.v1`. The field set is:

- `uptime_seconds`;
- `cpu`: `logical_count`, nullable first-sample `utilization_pct`, `load_1m`, `load_5m`, `load_15m`;
- `memory`: `total_bytes`, `available_bytes`, `swap_total_bytes`, `swap_free_bytes`;
- `disks[]`: `mountpoint`, `fs_type`, `total_bytes`, `free_bytes`, `available_bytes`, `inodes_total`,
  `inodes_free`, `read_only`;
- `io`: aggregate `read_bytes`, `write_bytes`, `read_ops`, `write_ops` from whole physical-style block
  devices; partitions plus loop, device-mapper, and other stacked layers are excluded to avoid double counting;
- `network.interfaces[]`: `name`, `up`, `mtu`, `rx_bytes`, `tx_bytes`, `rx_packets`, `tx_packets`,
  `rx_errors`, `tx_errors`, `rx_dropped`, `tx_dropped`;
- `processes`: `total`, `running`, `blocked`;
- `services`: `system_state`, `failed_count`, `failed_units` (bounded to 50);
- `updates`: `backend`, nullable cached `available`, `reboot_required`, `scan_status`; update enumeration is
  refreshed by the slower inventory scan rather than running package simulation every minute;
- `hardware`: `architecture`, `kernel_release`, `hostname`, `virtualization`;
- `security`: `selinux`, `apparmor`, nullable `secure_boot`; and
- `containers`: `available:false`, zero counts, and source `unavailable` because neither runtime identity may
  access a container-engine socket; and
- bounded `collection_status` strings. `cpu_utilization_warming` is expected on the first delta sample.

Read-only Docker observations remain unavailable. Telemetry explicitly reports
`container_health_unavailable`; the agent and jobs identity
are never added to the Docker group and never open the Docker socket.

## Signed update and rollback transaction

`agent_update` accepts exactly `{}`; no URL, hash, version, artifact path, key, or executable is accepted from
the job. The daemon requests bearer-authenticated `GET /api/native_update.php?arch=amd64|arm64`, which returns
base64 exact JSON plus a detached Ed25519 signature. The closed signed manifest is
`milepost.native_release.v1` and binds platform, architecture, agent/package versions, SHA-256, byte size,
source commit, issue/expiry times, and the exact same-origin artifact path
`/api/native_update.php?artifact=1&arch=<architecture>&version=<version>`.

The daemon uses the existing no-redirect, same-origin portal client, caps the artifact at 100 MiB, validates
the manifest routing plus size/hash, and atomically stages mode-0600 bytes in its protected state directory.
The root helper accepts only the manifest/signature and that fixed candidate path; it performs no portal or
artifact network request. It independently
verifies canonical Ed25519, validity time, forward version, architecture, fixed package name and version,
candidate size/hash, root key metadata, rollback package metadata, and file owner/mode/link count.

The controlled 0.2.0 package installation retains the exact already-hash-verified `.deb` as
`/var/lib/milepost-agent-updater/installed.deb`, plus root-only `installed.json` binding its agent/package
versions, architecture, SHA-256, and combined source commit. Both are mode 0600 beneath a root-only mode-0700 directory.
The public trust key is installed atomically at `/etc/milepost-agent/update-public-key`. The update path
uses the public key to verify releases. A later update copies its verified candidate into that root-only
area, retains a trusted copy of the currently running helper, hashes config and state without logging their
bytes, and fsyncs a finite root-owned transaction journal. systemd then runs that retained supervisor through
`milepost-agent-update-supervisor.service`, in a cgroup independent from the helper being replaced. Its
operation lock lives in the persistent root-owned updater directory, so helper restart cannot create a second
lock inode and admit a concurrent mutation.

The job stays in a durable local `update_wait` state after the helper accepts the transaction. Nothing is posted
as `done` yet. A correlation hash stored in both the agent journal and root transaction lets a restarted daemon
recover the same final outcome without repeating the update. The supervisor waits 15 seconds for that pending
state to be persisted, then installs through fixed `dpkg` arguments,
restarts the agent, verifies package and running binary versions plus unchanged identity hashes, then waits up
to six minutes for a local nonce/version acknowledgement written only after a successful authenticated portal
heartbeat. The transaction keeps a separate verified copy of the prior package and metadata through candidate
helper restart and a version-bound socket-ready receipt. Only then does it expose a terminal outcome and clean
the retained recovery files. Install, restart, version,
identity, cache promotion, or heartbeat failures reinstall the retained prior package, restore its cache, and
restart it. `staged`, `installing`, `awaiting_heartbeat`, `committing`, `rolling_back`, `completed`, and
`rolled_back` phases resume idempotently after a supervisor or host restart. A failed rollback remains
`rollback_failed` for manual recovery and prevents another update. systemd restarts a failed update supervisor
from its retained trusted binary. The helper also asks systemd to resume an active transaction every 30 seconds.
The independent supervisor restarts the helper and waits for the newly loaded helper to create its correctly
owned socket and clear the nonce/version marker. Candidate helper start or readiness failure triggers rollback
while the old supervisor and prior package still exist. The portal receives `done` only after this receipt and
durable cleanup; failed rollback or prior-helper readiness is reported as manual recovery required.

The updater is functional and covered by pure signature/state-machine failure tests, but live advertisement
still depends on root provisioning and real-host acceptance. An installed 0.1.0 agent cannot self-update; its
first owner-run upgrade to 0.2.0 establishes the cache and key needed for future updates.

### Credential rotation during updates

Binding takes the same operation lock as update staging. An open update transaction blocks bind and
recovery. The helper keeps the proposed credential in root-only storage before it contacts the portal.
While the outcome is unresolved, the helper withdraws update availability and refuses staging. The
agent waits and retries admission for up to ten minutes for a claimed update. If the wait expires,
the update job reports an error. An active terminal session does not defer an update. Package upgrade
stops the terminal units.

### Turn off the terminal

For the fleet, set `terminal.linux_enabled` to `false` in the portal configuration. This hides the Linux
terminal action and refuses new Linux opens. HTTP polling continues. The fleet setting does not stop
sessions already open.

For one computer, set `allow_terminal` to `false` in `/etc/milepost-agent/terminal-policy.json` using the
[agent guide](../agent-linux/README.md#administrator-terminal). The helper refuses new opens immediately
and ends existing sessions at the next 15-second policy check.

### Rollback and manual downgrade

The supervisor restores the retained prior package and cache when a candidate fails its update checks.
The portal does not automatically offer the same target version again to a computer after rollback.
To retry a corrected release, issue a new update explicitly or publish a newer eligible version. Restore
the prior release pins to stop offering a newer release to additional computers.

The update channel accepts only forward versions. Before a manual downgrade, confirm the computer is
checking in on 0.3.0. Do not downgrade while check-ins fail and
`/var/lib/milepost-agent-updater/terminal-bind-pending.json` exists. Agent 0.2.4 cannot finish that credential
change, and the computer would need a reinstall.

For a local downgrade, install the verified prior
package for the computer's architecture with `sudo dpkg -i ./milepost-agent_<version>_<arch>.deb`, then
run `sudo systemctl restart milepost-agent-helper.service`. Verify the installed agent version and
portal check-in. For future automatic updates, confirm the protected rollback cache matches the package
now installed. A local downgrade preserves the owner switch and its initialization marker. Re-upgrading
respects the saved choice, including an owner-deleted switch.

## Build and acceptance

Local checks require Go format, unit/race tests, vet, and Linux amd64/arm64 cross-builds. The source-bound
release tooling builds package 0.3.0-1 and verifies both agent/helper binaries, all four units, the root helper policy,
maintainer scripts, metadata, modes, hashes, sizes, and exact source commit without installing a package.

Native acceptance still requires real root-controlled Debian/Ubuntu hosts for both architectures:

1. upgrade a running 0.1.0 install and prove config, stable UUID, bearer state, enrollment block, job journal,
   boot enablement, and online presence survive;
2. prove daemon/helper/jobs UIDs, groups, socket, paths and modes; prove neither unprivileged identity can read
   the other's protected data and neither belongs to sudo or Docker groups;
3. run every read operation and command isolation, then an explicitly allowlisted disposable service/package,
   denied-unit/package/template cases, timeout descendant kill, crash-after-claim, result outage/retry,
   duplicate delivery, and 401 revocation;
4. compare 60-second telemetry through at least two CPU samples with host commands, including partial-data
   behavior and server receipt time; and
5. exercise a signed forward update, install/start/heartbeat failure rollbacks, helper restart recovery,
   preserved config/UUID/bearer hashes, pinned-key rejection, and rollback-cache promotion on a disposable
   package-owned pilot; and
6. separately exercise reboot only on a disposable pilot host after confirming the one-minute receipt window.

No source test establishes production installation, helper policy activation, live package-manager behavior,
reboot acceptance, update recovery on a real host, or successful live portal receipt.
