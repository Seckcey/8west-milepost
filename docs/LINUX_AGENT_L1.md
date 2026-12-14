# Linux agent L1 contract and release gates

**Status (2026-09-23): combined-release candidate, not yet deployed.** The repository now has a bounded,
source-commit-bound path to build, validate, stage, and publish both Debian packages while enabling the
delivery switch in the same combined Mac/Linux/Android deployment. Code and tests still do not themselves
authorize a production deployment or customer enrollment.

## Product boundary

Linux L1 is an outbound-only observation agent. It enrolls through the existing tenant-owned enrollment
key, sends presence every 60 seconds, and uploads bounded inventory at startup and every 30 minutes. It has
no job poller, command or shell runner, SSH client/server, remote desktop, WebSocket, inbound listener,
patch/service/reboot action, retained SSH credential, or self-update path.

The binary advertises exactly:

- `heartbeat_presence`
- `inventory`
- `linux_host_health` (Linux only, minimum agent version `0.1.0`)

Every existing job remains Windows-only. Heartbeat's `pending_jobs` count is calculated from the same
platform/capability allowlist as locked job claim, so Linux honestly receives zero. `remote.php` rejects
Linux before any RustDesk credential or session work. Portal token reset and archive remain available as
platform-neutral controls. Linux deliberately differs in recovery: any current-token `401` persists a local
`enrollment_blocked` marker and stops without automatically reusing the enrollment key. An explicit local
identity/configuration replacement or purge/reinstall is required before Linux can enroll again. The blocked
process exits successfully, so `Restart=on-failure` does not create a restart/start-limit loop.

## Exact inventory v1

The existing generic keys remain `system`, `cpu`, `disks`, `network`, and `software`. Linux adds
`linux_health.schema = milepost.linux_health.v1`. Its allowlisted fields are:

| Field | Accepted value |
|---|---|
| `architecture` | bounded string |
| `kernel_release` | bounded string |
| `uptime_seconds` | literal integer, 0 through 100 years |
| `load_1m`, `load_5m`, `load_15m` | finite literal number, 0 through 1,000,000 |
| `memory_total_bytes`, `memory_available_bytes` | literal integer, 0 through 1 EiB; available cannot exceed total |
| `systemd_state` | `running`, `degraded`, `maintenance`, `starting`, `stopping`, `offline`, or `unknown` |
| `failed_unit_count` | bounded literal integer, never below the represented row count |
| `failed_units` | at most 50 `{name, active_state, sub_state}` rows |
| `updates_available` | bounded literal integer or `null` |
| `reboot_required` | literal boolean or `null` |
| `package_backend` | `apt` or `unknown` |
| `logged_in_users` | at most 32 unique bounded strings |
| `logged_in_session_count` | bounded literal integer, never below the unique user count |
| `collection_status` | at most 32 unique values from the closed vocabulary below |

The status vocabulary is `os_release_unavailable`, `hardware_partial`, `cpu_partial`, `mounts_partial`,
`network_partial`, `packages_unavailable`, `packages_truncated`, `systemd_unavailable`,
`failed_units_truncated`, `updates_unknown`, `reboot_status_unknown`, `users_unavailable`, and
`inventory_truncated`.

Nested `memory`, nested `os_release`, agent timestamps, invented fields, and invented status values are not
stored. The portal uses the server-owned `inventory.updated_at` receipt time. Unknown fields are discarded;
malformed shapes, type coercions, non-finite/out-of-range values, unauthorized Linux health, and a normalized
document over 1.5 MB fail closed. Linux health is accepted only when the authenticated row authoritatively
normalizes to Linux and advertises `linux_host_health`. The final write locks an active tenant and the same
owned, unarchived agent with the same token hash before upsert.

## Runtime privilege boundary

The network-facing process refuses root and runs as the static `milepost-agent` user/group. The systemd
unit has an empty capability set, `NoNewPrivileges=yes`, private runtime/state directories, a strict
filesystem, and kernel/device/namespace restrictions. Root-only DMI facts may be partial; missing data must
never justify running the daemon as root.

| Path | Required owner/mode |
|---|---|
| `/usr/lib/milepost-agent/milepost-agent` | `root:root 0755` |
| `/etc/milepost-agent/config.json` | `root:milepost-agent 0640` |
| `/var/lib/milepost-agent/` | `milepost-agent:milepost-agent 0700` |
| `/var/lib/milepost-agent/state.json` | `milepost-agent:milepost-agent 0600` |
| `/run/milepost-agent/` | `milepost-agent:milepost-agent 0700` |
| `/run/milepost-agent/agent.lock` | `milepost-agent:milepost-agent 0600` |

Config/state reads reject symlinks and wrong ownership/modes. Bearer state is bounded and written through a
same-directory `0600` temporary file, fsync, atomic rename, and directory sync. The runtime passes no secret
to a child process argument or environment.

## Default-off delivery

`linux_agent.enabled` defaults to `false`. Enabling the route additionally requires a hardened app secret,
a command-safe HTTPS portal URL, an exact Debian package version, and lowercase SHA-256 evidence for both
`amd64` and `arm64`. The reviewed packages are placed out of band as:

- `portal/installers/linux/milepost-agent-amd64.deb`
- `portal/installers/linux/milepost-agent-arm64.deb`

The shareable Add Computers command contains only a signed deployment-share token. A valid share request
creates a fresh HMAC install ticket. That ticket is purpose-bound and expires in at most 60 minutes, but is
**replayable until expiry**; it is not a single-use credential. Every package/key read rechecks the active,
unexpired deployment row. The ticket travels to curl through stdin configuration in an Authorization header,
never a URL or process argument. The enrollment key exists only in the authenticated no-store response body,
a shell variable, and the final protected configuration file; it is absent from URLs, external-process argv,
logs, audit detail, and the rendered bootstrap response.

The root-run bootstrap:

1. accepts only `amd64` or `arm64` from `dpkg`;
2. downloads without redirects and verifies the configured SHA-256;
3. verifies Debian `Package`, `Version`, and `Architecture` and refuses a package that owns `config.json`;
4. rejects symlinked/untrusted configuration paths before package maintainer scripts run;
5. preserves an existing exact `root:milepost-agent 0640` identity and proves the package did not change it;
6. for a new identity, writes with Bash builtin `printf` to a same-directory temporary file and atomically
   renames it only after ownership/mode checks; and
7. enables/starts the service and waits for active state for at most 60 seconds.

Both the hosted bootstrap and explicit manual `--replace-config` recovery clear a prior systemd failed state
before an authorized start. Manual replacement starts an existing inactive installation by default; its
`--no-start` option deliberately stages recovery without enrolling.

## Combined release preparation and publication

The protected portal release deliberately excludes `config.php`, `installers/**`, and binary artifacts.
Linux therefore uses the companion tooling in `tools/linux-release/` immediately after the matching portal
release, inside the same authorized deployment session. It does not change the protected workflow or create
a separate Linux toggle deployment.

On Coastline, from a clean checkout whose `HEAD` is the reviewed combined commit:

```sh
tools/linux-release/build-release.sh "$REVIEWED_COMMIT" 0.1.0-1 /private/new-linux-bundle
```

The output contains the two canonical delivery packages and `linux-agent-release.json`. The manifest binds
the hashes, sizes, Debian metadata, package version, and both architectures to the exact 40-hex combined
source commit. Validation uses `dpkg-deb` only to read archive metadata and listings. It never installs a
package, extracts a package root, or executes a maintainer script or payload.

After the protected portal release has advanced production to that exact commit, prepare a private stage on
the deployment host using the live protected config as its base:

```sh
tools/linux-release/prepare-stage.sh \
  /private/new-linux-bundle \
  /absolute/portal-root/config/config.php \
  "$REVIEWED_COMMIT" \
  /private/new-linux-stage
```

The stage is mode `0700` and contains a production-config copy, so it must stay outside any served or shared
directory. If `linux_agent` is absent, the renderer creates the exact enabled block. If the block is present,
its switch must be a literal boolean: `false` becomes enabled for the first release, while `true` stays
enabled for a future source-bound package upgrade. Malformed present values refuse. The renderer updates
`linux_agent.enabled`, `package_version`, `source_commit` and the two SHA-256 pins. For an already published
native Linux platform it also updates each architecture's native `sha256`, integer `size_bytes` and
`source_commit` in that same config candidate. A newer agent version also moves both native version pins,
provided the installer and native pins agree beforehand; an older version is refused. Artifact paths, scope, keys, unknown fields and the opposite platform stay unchanged; an absent native platform stays absent.
Literal token edits preserve comments and included settings without freezing them. The renderer emits no
secret values. `validate-stage.sh` rechecks the complete expected transition and packages before publication.

Publish that stage in the same deployment session:

```sh
tools/linux-release/publish-stage.sh \
  /private/new-linux-stage \
  /absolute/portal-root \
  /absolute/private-backup-root \
  /absolute/deploy-state/current-sha \
  "$REVIEWED_COMMIT" \
  /run/lock/8west-deploy.lock
```

Resolve the portal, backup, deployed-SHA, and shared operation-lock paths from the active production receiver
configuration; never guess them from a historical checkout. The backup and stage must be outside the portal
root. The production mutex is the existing root-owned regular file `/run/lock/8west-deploy.lock`, mode `0600`.
Run the publisher as an identity that can read it; the publisher itself opens it read-only and takes a
nonblocking exclusive `flock` on descriptor 8. It verifies the opened object's device, inode and observed
metadata and retains the file on success, failure and process exit. It never creates, truncates or unlinks
the mutex. Do not pre-lock a second descriptor around the publisher; it would contend with its own lock.
Publication refuses broad, relative, linked, missing, stale-config, or source-mismatched targets. It
validates before locking, acquires the shared production-operation lock, then revalidates the live config and
deployed SHA both after the lock and immediately before live renames. It takes a private rollback copy, makes
the non-public installer path service-traversable (`0755`) with world-readable packages, moves both packages
into their canonical paths, and atomically replaces `config.php` last. The delivery endpoint therefore cannot
become enabled with a missing or unpinned architecture. The deployed-SHA file must already contain the same
combined commit recorded by the package manifest, which prevents packages from one source revision being
activated with portal code from another.

The first release starts from an absent or disabled Linux block, so packages are fully in place before the
route becomes public. A later already-enabled upgrade replaces two canonical package files before installing
their new pins; during that short bounded interval, a download can fail closed with HTTP 503 because the old
pin no longer matches. Schedule upgrades in a quiet window and retry after the publish receipt. Never weaken
the hash check to avoid that fail-closed interval.

Keep the emitted backup and receipt through acceptance. If publication fails before the final config rename,
the old disabled config remains authoritative even if reviewed packages have been placed. After publication,
verify both on-disk package hashes and the enabled config through the helper, then perform signed-in Add
Computers acceptance for both architectures. Remove the private stage only after that acceptance and the
rollback location have been recorded.

Ordinary package removal preserves configuration, bearer identity, and any local enrollment block for safe
reinstall. Purge removes local identity only after the operator archives/revokes the endpoint in Milepost and
rotates any compromised enrollment key; deleting local files does not revoke the server token.

## Acceptance gates

Code integration gates:

- Go format, vet, unit/race tests, Linux cross-builds, package-script ShellCheck, and package metadata tests;
- PHP lint plus pure inventory/renderer/installer tests;
- repository guards for capability, platform, jobs, tenancy, delivery, artifact hygiene, and CI safety;
- destructive portal tests only against the explicitly approved throwaway database contract; and
- no migrations, new Windows/macOS/SNMP execution surface, realtime behavior, or production deploy workflow
  changes in this slice. Shared heartbeat accounting now counts only jobs an endpoint may actually claim,
  and the existing administrative token-reset action is visible on macOS/Linux as well as Windows. Linux
  fail-closes on the resulting `401`; Windows/macOS retain their existing automatic recovery behavior.

Release gates, still human and deliberately separate:

1. Build reviewed `amd64` and `arm64` packages from the approved commit; capture exact hashes and metadata.
2. Add signed APT repository metadata before calling the distribution channel production-grade. The current
   direct package endpoint is a bounded pilot bootstrap, not an APT repository.
3. On fresh primary-matrix VMs, prove install, non-root process, ownership/modes, enroll, online status,
   complete/partial inventory truthfulness, 30-minute refresh, zero claimable jobs, and Linux Remote In denial.
4. Prove token reset/archive creates a durable Linux enrollment block with no automatic reattachment; then
   prove explicit local replacement/purge and controlled re-enrollment, network loss/recovery, restart/reboot,
   same-version reinstall, version upgrade with identity preservation, removal, and operator-authorized purge.
5. Run one `amd64` and one `arm64` canary for at least two inventory cycles; verify portal receipt time,
   capability visibility, no secret in journal/process argv/audit, and no unexpected outbound/inbound socket.
6. In the first combined Mac/Linux/Android deployment, use the source-bound stage/publish helper to place both
   artifacts, set both pins/version, and enable `linux_agent` atomically; then perform signed-in Add Computers
   acceptance. Do not defer Linux enablement to a separate toggle PR or deployment. A green CI run or merged
   commit is not release approval.
