<p align="center">
  <img src="portal/public/assets/brand/milepost-logo-horizontal-20260907.png" alt="Milepost, part of 8 West IT 365" width="760">
</p>

# Milepost

**Remote monitoring and management for IT teams, within 8 West IT 365.** Milepost brings
managed-device status, alerts, inventory, diagnostics and technician-led remote support into one
workspace. It is built and used by **8 West IT**.

- [Explore 8 West IT 365](https://8westit.com/8-west-it-365/) for the suite and Milepost overview.
- [Sign in to Milepost](https://support.8westit.com/login.php) if you already have access.
- [Contact 8 West IT](https://8westit.com/#contact) about the product or managed IT services.

This is proprietary commercial software. The repository is private; access and deployments are
managed by 8 West IT. Closed source, all rights reserved.

| Start here | Link |
|---|---|
| What is live and what is next | [Product roadmap](docs/MILEPOST_PRODUCT_ROADMAP.md) |
| Ship a portal update | [deploy/README.md](deploy/README.md): `bash deploy/deploy.sh` |
| Rules for anyone changing the code | [CLAUDE.md](CLAUDE.md) |
| Personal settings, MSP administration and client company access | [Settings and access](docs/settings-access.md) |
| Bitdefender setup, roles and installs | [Bitdefender operations](docs/BITDEFENDER_OPERATIONS.md) |
| Customer access and workspace | [Customer access](docs/customer-subject-access.md), [customer workspace](docs/customer-workspace.md) |
| Agent updates and per-device holds | [Agent automatic updates](docs/AGENT_AUTOMATIC_UPDATES.md) |

## What each piece does

| Component | Runs on | Purpose |
|---|---|---|
| `portal/` | AWS EC2 (Ubuntu 24.04, Apache, PHP 8.3, MySQL 8.0) | The web app: dashboard, inventory, alerts, scripts and automation, remote sessions, tenants |
| `agent/` | Windows computers (.NET 4.8 service, signed MSI) | Checks in, reports inventory and health, runs approved jobs, manages RustDesk |
| `agent-mac/` | Managed Macs (Go LaunchDaemon, plus Westy Companion) | Presence, inventory, telemetry, isolated jobs and signed updates ([guide](agent-mac/README.md)) |
| `agent-linux/` | Debian and Ubuntu hosts (Go systemd agent) | Native jobs, isolated scripts, policy-gated operations, telemetry and signed updates ([guide](agent-linux/README.md)) |
| `relay/` | A small Linux VPS | Relays remote-desktop sessions ([guide](relay/README.md)) |
| `realtime/` | The same VPS | Optional live presence, live metrics and instant command delivery ([backend guide](realtime/backend/README.md)) |

## Real-time backend (optional, additive)

Agents poll the portal over HTTPS about every 60 seconds; that is the floor and it never goes away.
The `realtime/` backend adds a WebSocket channel for live presence, live CPU/RAM/disk metrics and
instant "Run now" delivery, and everything falls back to polling when it is unavailable.

```
  .NET Agent ──HTTPS poll──►  PHP Portal + MySQL  ◄──HTTPS service secret──┐
       ╚═══════ WSS ═══════►  Milepost RT Backend (Node + ws, on the VPS)  ┘
```

The portal and MySQL stay the single source of truth. The backend has no database driver: it saves
results and presence by calling the portal's signed `/api/svc/*` endpoints, and keeps live data in
memory, so it writes less to MySQL than polling does. Design: [realtime/PHASE1-SPEC.md](realtime/PHASE1-SPEC.md);
wire protocol: [realtime/PROTOCOL.md](realtime/PROTOCOL.md).

## Continuous integration

Every pull request and every push to `main` runs all jobs of
**[Milepost CI](.github/workflows/ci.yml)**: the repository guards (secret scan, tenant-isolation
scanners and the safety checks around them), the PHP tests, the MySQL tests (two-tenant isolation and
the other database suites), ShellCheck, the real-time backend tests, and the recipe checks on Windows
PowerShell. The database suites run in five parts at the same time, each on its own runner with its
own throwaway in-memory MySQL; the final `MySQL tests` check is green only when all five succeeded.
The platform checks have their own workflows and run when their files change:
[Windows agent](.github/workflows/windows-agent.yml), [macOS agent](.github/workflows/macos-agent.yml),
[Linux agent](.github/workflows/linux-agent.yml) and [portal browser tests](.github/workflows/browser.yml).
GitHub will not merge a pull request while one of the five required checks
(`Repository guards`, `PHP tests`, `MySQL tests`, `ShellCheck`, `Real-time backend tests`) is red.

On pull requests and pushes, the Windows agent workflow runs its installer jobs only when changed files match
their input paths in `tools/ci/windows-agent-scope.mjs`, which also lists the harness inputs. Manual runs and
runs with an unavailable change list enable both groups.

`westy_eval_replay_test.php` checks offline routing, replay decisions, draft gold labels and the independent safety checks on synthetic cases.
`westy_eval_replay_mysql_test.php` checks tenant-scoped admission, authority and retry with rollback-only fixtures. The full-corpus replay runs only in the lab.

The Windows workflow includes an **Authenticode readiness** job that signs and verifies the agent and
the core MSI with a **disposable self-signed certificate** (no production certificate, nothing
published), checks that byte-patching a signed MSI breaks its signature, and runs the immutable
installer bootstrap tests.

CI is test-only: it has no secrets and no production access, and merging is not deploying.

## Deploying

`bash deploy/deploy.sh` ships the portal from a commit on `main`, backs up what it replaces, applies a
database change only when asked with `--migrate` (after a dump), checks the real HTTPS login page and
undoes itself if that check fails. The how-to, rollback and `--check` are in
[deploy/README.md](deploy/README.md). Signed agent installers are published separately with the
release tools in `tools/`.

## Security notes

- Agent-to-portal traffic is HTTPS with a per-agent bearer token; only a hash of it is stored.
- Enrollment needs a key you generate; keys can be disabled at any time. Signed Windows installers
  are delivered byte-for-byte unmodified, with the key passed to `msiexec`.
- Portal logins use `password_hash`/`password_verify`, CSRF-protected forms and an audit log.
- `config.php` is git-ignored and blocked from web access.
- Commands run as SYSTEM or root, so keep portal accounts strong and unique.

## Development

Edit on the Windows desktop. Container builds, test copies and previews run on `ssh coastline`, in a
separate task checkout with a unique Compose project, synthetic data and separate volumes; stop the
containers afterwards. Do not start Docker Desktop. The agent needs the .NET SDK to build and a
Windows machine to run. Test commands are in [CLAUDE.md](CLAUDE.md#tests-and-ci).
