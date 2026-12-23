# Milepost — repo guide for agents

Milepost is the RMM (remote monitoring and management) app in **8 West IT 365**, built by 8 West
Ventures, LLC (DBA 8 West IT). It is proprietary, closed source and private. Treat every commit as
if the repository were public anyway. Live at `https://support.8westit.com`.

- What is live and what comes next: [docs/MILEPOST_PRODUCT_ROADMAP.md](docs/MILEPOST_PRODUCT_ROADMAP.md)
- How to deploy: [deploy/README.md](deploy/README.md)
- This file holds rules, not status. Do not add status, release notes or dated records here.

## The suite

8 West ID owns sign-in and accounts, Coastmark owns billing, Cloudline owns Microsoft 365,
Safeharbor owns help-desk tickets, and Milepost owns devices and endpoint operations. When someone
signs up for 8 West IT 365, 8 West ID provisions the customer in Milepost, Safeharbor and Coastmark.

## Where things are

| Path | What |
|---|---|
| `portal/` | PHP 8.3 + MySQL web app: `public/` (web root; `public/api/svc/*` = HMAC-signed service calls), `lib/`, `cron/`, `db/migrations/`, `tests/`, `config/config.sample.php` |
| `agent/` | Windows agent (C# .NET 4.8 service, WiX 5 MSI, Westy for Windows) |
| `agent-mac/`, `agent-linux/` | macOS agent (Go, plus the Swift Westy Companion) and Linux agent (Go) |
| `realtime/` | Real-time backend (Node + `ws`) on a separate VPS; [protocol](realtime/PROTOCOL.md) |
| `relay/` | RustDesk relay for remote sessions |
| `deploy/` | `deploy.sh` and its runbook |
| `tools/` | Release tools (`mac-release/`, `linux-release/`, `native-release/`), shared UI sync (`w365/`) |
| `tests/repo/` | Repository guards: secret scan, tenant isolation and other safety checks |

Production: application root `/srv/8west/apps/milepost/current`, web root `…/current/public`, logs
`/srv/8west/logs/applications`, deploy state and backups `/srv/8west/apps/milepost/deploy-state/`,
cron `/etc/cron.d/milepost`. The real-time backend runs on its own VPS; agents connect to
`wss://rt.8westit.com/agent`.

## Deploying

- **`bash deploy/deploy.sh` is the one deploy path** ([deploy/README.md](deploy/README.md)). It ships
  only `portal/{lib,public,resources,cron}` from a commit on `main`, never touches `config.php`,
  installers or feature switches, backs up exactly what it changes, stops only Milepost's runtime,
  checks the real HTTPS login page and puts the backup back by itself if that check fails.
  `--check` shows what is live and what would change; `--rollback` puts the last version back.
- **Database changes** are plain SQL files in `portal/db/migrations/`, applied with
  `deploy.sh --migrate` (it dumps the database first). Never run SQL against production by hand.
  SQL must work on MySQL 8.0: no `ADD COLUMN IF NOT EXISTS`, foreign-key names unique per database
  (`fk_<table>_<col>`), check new names against the reserved-word list, and name a child table's
  migration so it sorts after its parent's.
- **Agent installers** are published separately (`tools/mac-release/`, `tools/linux-release/`,
  `.github/workflows/sign-release.yml`) after the portal commit they were built from is live.
- Docs-, test- and CI-only changes are done once they are merged with green checks.
- Do not write release records. The deploy script keeps its own history on the server and git keeps
  the rest.

## Rules that protect customers

1. **Secrets never enter git:** `config.php`, database passwords, `app_secret`, `service_secret`, the
   RustDesk relay key, AI keys. No binaries, installers (`.msi`, `.exe`, `.pfx`), dumps, logs or
   backups either.
2. **Tenant isolation.** Production runs in `pool` mode: every technician belongs to one tenant and
   every read and write carries that tenant boundary. Never use client-only filtering in its place,
   never add a global singleton for tenant-owned state, and never switch back to `single` mode.
   New customer tenants are created only by 8 West ID's HMAC-signed provisioning endpoint, which
   records a durable idempotency receipt; the old one-slug admission doorway must not return.
3. **Safe output and queries.** Any query that includes an outside value is prepared. Front-end code
   is vanilla JS: build the DOM from server data with `textContent`/`createElement`, never by
   injecting server strings into `innerHTML`.
4. **Real-time is additive.** The portal and MySQL are the single source of truth and `jobs.id` is the
   end-to-end idempotency key. The real-time backend has no database driver; it writes only through
   the signed, throttled `POST /api/svc/metrics_snapshot.php`. Every real-time feature must fall back
   to HTTPS polling, and polling is never removed.
5. **Automations never switch themselves on.** Creating or editing a schedule or automation always
   saves it OFF and never writes `is_enabled`. Turning one on is a separate toggle that the server
   refuses unless its master switch is on (`automation.scheduled_enabled` for scheduled scripts,
   `automation.enabled` for event-driven fixes). Turning something OFF is always allowed.
6. **Signed agents.** Every Windows release is Authenticode-signed (`CN=8 West Ventures, LLC`). CI
   proves signing only with a disposable self-signed certificate. A signed MSI is never byte-patched:
   the enrollment key goes in through `msiexec ENROLLKEY=<key>`. RustDesk is never re-signed by
   8 West. The raw enrollment key never appears in a URL, a generated `.cmd`, HTML/JS or logs, and
   install-token logic lives only in `portal/lib/installer_delivery.php`.
7. **Rollout approval.** Frankie approves each agent release for named clients or for all clients;
   an approval covers only the release and clients it names, and silence is never approval.
   Recorded: Mac agent 0.6.0 with Westy Companion for Mac 0.1 is approved for all clients
   (2026-10-18). `signingPolicy.gateStatus` in `agent/signing/signing-manifest.json` says CLOSED on
   purpose, so signing is never read as rollout approval. Do not "fix" it.
8. **Bitdefender installs.** Only an active admin or technician of the tenant may install on up to
   10 selected computers of one client at a time, after reviewing the package and confirming. Client
   mapping, enrollment, scheduled checks, policy evaluation and page views must never start installs
   across a fleet.
   Company mapping is admin-only. Keep the real requester's role in the audit record and recheck
   their authority before the job is delivered. How-to: [Bitdefender operations](docs/BITDEFENDER_OPERATIONS.md).
9. **Mission Control's read-only access.** Mission Control keeps its existing read-only database
   connection to Milepost. Never give it write access or a job/command path, and never change its
   database user, grants or connection, or the meaning of the fields it reads
   ([read contract](docs/contracts/MISSION_CONTROL_READ_CONTRACT_V1.md)). Customer logins never go
   into Milepost's `users` table, customers can never trigger a device action through it, and
   customers never see raw logs, script bodies, job payloads, tokens or secrets.
10. **Agent policy.** Server-only policy keys (`thresholds`, `patch_settings`, `alert_dependency`) stay
    out of the agent-facing policy etag; `policy_agent_etag()` in `lib/policy.php` is the only seam.

## Code conventions

- Helpers: `db()`, `cfg()`, `e()`, `json_out()`, `json_err()`, `read_json_body()`, `audit()` in
  `lib/bootstrap.php`; `require_login()`, `require_admin()`, `current_user()`,
  `csrf_token()`/`csrf_check()` in `lib/auth.php`. `db()` pins the session to UTC; all `DATETIME`
  columns are UTC.
- A JSON endpoint is a session-authed `public/*.php` page (copy `agent_live.php`):
  `enforce_https(); if (!current_user()) json_err('Unauthorized', 401);` then `json_out([...])`, with
  404 for missing or archived ids. It must `require` `render.php` or `auth.php`, or it fails with a 500
  that `php -l` cannot catch, so test new endpoints by calling them.
- Bump `MP_ASSET_VER` in `lib/asset_version.php` whenever `app.css`, `app.js` or a page stylesheet
  changes. `render.php` and the standalone sign-in, setup and password-reset pages read it from there.
- The app drawer and account menu are the shared suite package vendored in
  `portal/public/assets/w365/`. Never edit it in place: change the package repo, tag it and run
  `tools/w365/sync-suite-ui.sh` ([shared suite UI](docs/SHARED_SUITE_UI.md)).
- Westy's browser layout loads only from `https://westy.8westit.com/v1/westy-layout.js`, and CSP allows
  that origin for scripts and styles only ([shared Westy layout](docs/SHARED_WESTY_LAYOUT.md)). Chat
  endpoints, prompts, permissions and actions stay in this repo.
- Bump the Windows agent version in `EightWestAgent.csproj` and `installer/Product.wxs` together; do
  not hard-code it anywhere else.
- `portal/public/.user.ini` is tracked on purpose: it sends PHP errors to a log outside the web tree.

## Tests and CI

- Every pull request runs [Milepost CI](.github/workflows/ci.yml), and GitHub will not merge while a
  required check is red. CI is test-only: no deploy step, no production access, no secrets. What runs
  where: [README, Continuous integration](README.md#continuous-integration).
- Guards: `node --test "tests/repo/*.test.js"` from the repo root. Keep the glob and the quotes;
  `node --test tests/repo/` runs nothing and is easy to misread as a pass.
- Portal and MySQL tests need a throwaway MySQL and a temporary `portal/config/config.php`. Run them
  on the lab (`ssh seckcey@8west-lab`, in a kit folder under `/srv/8west/testing/`), never against the
  live database, and delete the temporary config afterwards.
- Agent: `dotnet build agent/EightWestAgent/EightWestAgent.csproj -c Release`; if restore fails with
  `NU1100`, add `--source https://api.nuget.org/v3/index.json`. Real-time backend:
  `cd realtime/backend && node --test`.

## Who decides

- **Frankie approves** feature work, identity and tenancy decisions, and agent rollout. Approvals are
  Frankie's alone.
- **New features launch enabled** (Frankie, 2026-10-18). A feature may have an operator kill switch,
  but it must not need a switch flip or a separate approval to start working once its release is
  approved. The older default-off switches in `config.php` (`alerts.enabled`, `patch.enabled`,
  `winget.enabled`, `automation.enabled`, `automation.scheduled_enabled`, `ai.enabled`,
  `tools.enabled`, `agent_update.enabled`, `realtime.enabled`) are unchanged:
  turning one of those on is its own release.
- **Safe releases need no extra approval** (Frankie, 2026-09-09). For requested, bounded work: review
  the diff, get green CI, merge, deploy with `deploy.sh`, and check production. Stop for a decision
  only on a real blocker: unexpected scope, red CI you cannot explain, an uncertain production
  target, or a risky change with no way back.
- **Always ask Frankie first for:** destructive or irreversible changes, database migrations, adding
  endpoints to the fleet, endpoint enrollment, remote commands, secret rotation (follow
  [the rotation runbook](docs/security/SERVICE_SECRET_ROTATION_RUNBOOK.md)), billing or financial
  changes, identity or tenancy changes, turning on a feature switch, and anything that risks Mission
  Control's access.
- Do not build ceremonial approval loops.
