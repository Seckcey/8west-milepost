# milepost-rt — Deployment Record (evidence-based)

> **Production RT moved to AWS.** Use the authorized SSH alias `app-relay` for
> `milepost-rt`. The old Linode address no longer belongs to us. Do not connect to it.
> Use §0.7 and its linked AWS procedure for current operations. All other sections are historical.

**Produced:** 2026-07-12, Phase 1A documentation-and-test-only sprint. Baseline commit `5a468f5`.

**Current runtime evidence (October 23, 2026):** the later
[Node security release record](MILEPOST_RT_NODE_SECURITY_20261023.md) supersedes
the historical host, source and runtime assumptions below. The AWS host's copied
source differs from its running image. Use the image-only procedure in §0.7.
Node 24.22.1 is now published and technically verified; §0.7 records the actual
cutover. Frankie customer acceptance remains **Not tested**.

> ## Historical Phase 1A preamble — 2026-07-12
>
> **No server was entered. No service was probed. No DNS was resolved. No container was inspected.**
> Every field below is sourced **only** from version-controlled Milepost files in this repository.
>
> That means this is a record of **what the repository claims**, not of what is running. A field marked
> `REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED` means *"a Milepost file says this"* — it is **not** confirmation
> that production matches. Where the repository is silent or self-contradictory, the field is **UNKNOWN** or
> **CONFLICTING DOCUMENTATION**. **No field has been guessed.**
>
> **Do not assume the host's identity.** The repository *claims* the RT backend runs on a VPS that is also a
> BTCPay Server host. Phase 1A **does not assert that as fact.** It is one documentation claim, unverified.

---

## 0. HISTORICAL MEASURED EVIDENCE — 2026-07-17 (§1 is repository-claims-only)

**The 2026-07-12 preamble above no longer describes every field.** On 2026-07-17 a bounded, passive,
**external** measurement was taken (DNS, TLS metadata, one HTTPS HEAD, and the Milepost portal's own live
configuration). **No RT host was entered, no credential was used, and no network was scanned.** §1 is left
exactly as written — it remains the record of what the repository *claims*. This section is what was
*measured*, and it takes precedence where the two disagree.

| # | Field | Measured value | How | Status |
|---|---|---|---|---|
| M1 | **Public hostname** | `rt.8westit.com` | resolves to exactly **one** public-unicast A record | **PRODUCTION-VERIFIED (exists)** |
| M2 | **Distinct from HostGator** | the RT address is **DIFFERENT** from `support.8westit.com`, `8westit.com`, and `sh00180.hostgator.com` | DNS set comparison | **PRODUCTION-VERIFIED** |
| M3 | **Hosting provider** | **Linode** | reverse DNS (`*.ip.linodeusercontent.com`) | **PRODUCTION-VERIFIED (provider only)** |
| M4 | **TLS** | leaf `CN=rt.8westit.com`, issuer **Let's Encrypt**, valid **2026-07-06 → 2026-10-04** | TLS handshake metadata | **PRODUCTION-VERIFIED** |
| M5 | **Public HTTP edge** | reports `Server: openresty`, answers `application/json`; `/` and `/health` both return **404** | one HTTPS HEAD | **PRODUCTION-VERIFIED (edge banner only)** |
| M6 | **Portal → RT link** | the live portal config's `realtime.backend_url` **and** `agent_ws_url` hosts both equal `rt.8westit.com` (schemes `https` / `wss`), and are **DIFFERENT** from the support host | read in-process on HostGator; values never printed | **PRODUCTION-VERIFIED** |
| M7 | **realtime.enabled** | `true` | live portal config | **PRODUCTION-VERIFIED** |

**What M5 means — and does not.** `openresty` is nginx+Lua. It matches **neither** documented claim: not
Caddy (`DEPLOYMENT.md`), and not the `nginx-proxy` compose file (`CLAUDE.md`), which would normally announce
`nginx`. So **row 13/14's reverse-proxy claims are contradicted by measurement**, but this does *not* identify
the proxy: the banner could belong to a CDN or a front edge ahead of the container. Treat the reverse proxy as
**still UNKNOWN**, now with evidence that both existing claims are doubtful. The `/health` 404 likewise does
**not** prove the backend is unhealthy — the health route may simply not sit at that path on the public edge.

### What was unverified on 2026-07-17 and why it blocked secret rotation

Rows **3 (IP)**, **6 (checkout path — `/opt/milepost` vs `/opt/milepost-rt`)**, **7 (compose file)**,
**9 (systemd unit)**, **13/14 (reverse proxy)**, and the container/runtime rows remain **UNKNOWN** or
**CONFLICTING**, because answering them requires entering the host, and on 2026-07-17 that was **refused** —
correctly — for three reasons:

1. **No authorized credential or alias exists for the RT host.** The only Milepost SSH alias is the HostGator
   account; the only Milepost deploy key targets HostGator's restricted forced command.
2. **No host-key trust exists.** There is no `known_hosts` entry for `rt.8westit.com`, so a first connection
   would mean accepting an unverified key.
3. **It cannot be proven NOT to be Mission Control infrastructure.** Milepost holds **no** Mission Control
   host inventory, and proving the negative would require inspecting Mission Control — which is forbidden.
   Row 18 already records that the box is **SHARED** with other services and that *which* ones is
   **CONFLICTING DOCUMENTATION**; a shared box with undocumented tenants cannot be cleared from the Milepost
   side alone.

**Consequence:** `service_secret` rotation is **BLOCKED**. It is symmetric (portal ⇄ RT), has no
current-plus-previous validation, and therefore requires a coordinated update of *both* sides — impossible
while the RT side cannot be located and authorized. Resolving rows 3/6/7/9 is the prerequisite, and needs a
founder-supplied host identity plus an authorization that is demonstrably **not** Mission Control's.

---

## 0.5. HISTORICAL HOST-ENTERED EVIDENCE — 2026-07-20 (founder-authorized Linode visit)

These findings describe the former Linode at the time of the July 2026 rotation.

**The blocker above cleared on 2026-07-20.** The founder identified and authorized the RT host from hosting
records, and — for the first time — the host was entered (founder-driven, during the `service_secret`
rotation). The rows below are **HOST-VERIFIED** and supersede the earlier UNKNOWN/CONFLICTING entries for the
same fields. Mission Control was confirmed to be a **different** box and was not touched.

| # | Field | Host-verified value |
|---|---|---|
| M8 | **RT host IP** (was row 3, UNKNOWN) | **`173.255.206.232`** (Linode) — the **same box** as the RustDesk relay (`relay.8westit.com`); both DNS names point here |
| M9 | **Distinct from Mission Control** | MC is a **separate** Linode, `45.33.125.99` / `mc.8westit.com` — a different IP entirely; nothing MC runs on the RT box |
| M10 | **Compose project dir** (was row 6, CONFLICTING) | **`/opt/milepost/realtime`** — the parent is `/opt/milepost`, resolving the `/opt/milepost` vs `/opt/milepost-rt` conflict in favor of the former |
| M11 | **Compose file** (was row 7) | `docker-compose.app-relay.yml` — `build:` from `./backend`, `container_name: milepost-rt`, `restart: unless-stopped`, published `127.0.0.1:8090:8090` (loopback-only, as designed) |
| M12 | **Secret mechanism** | On the former Linode, `MILEPOST_SERVICE_SECRET` was supplied via **`env_file: ./backend/.env`** |
| M13 | **Reverse proxy** (was rows 13/14, UNKNOWN; §0 M5 saw `openresty`) | **`jc21/nginx-proxy-manager`** container on the same box (publishes `:80/:81/:443`). The `openresty` banner M5 measured is NPM's frontend — reconciles M5 with a concrete identity. **Neither** Caddy nor the plain `nginx-proxy` compose the repo claimed |
| M14 | **Other tenants on the box** (was row 18, SHARED/CONFLICTING) | RustDesk `hbbs`+`hbbr`, and an unrelated **NocoDB + Postgres** stack (founder's own, not Milepost). All are the founder's; none is Mission Control |

**Verification action taken here (2026-07-20):** the `service_secret` rotation itself — portal-first hard
cutover, both sides re-fingerprinted (new value matches across portal+RT and differs from the retired exposed
value), no `401`s post-cutover, live telemetry resumed.
No secret value or live fingerprint is committed. §0 and §1 are left intact as the historical
repository-claims record; where they disagree with the rows above, **these host-verified values win.**

### M15 — July 2026 proxy network incident and fix on Linode

**Incident (2026-07-20):** during the `service_secret` rotation, `milepost-rt` was recreated with
`docker compose … up -d --force-recreate`. Telemetry and service alerts then **stopped** until the
container's network attachment was restored by hand. Root cause:

- `milepost-rt` was attached to **two** Docker networks — `realtime_default` (auto-created and managed by
  this compose project) **and** `8westbio-lots_default` (the default network of a *different* compose
  project, which is where the `jc21/nginx-proxy-manager` reverse proxy reaches it so `wss://rt.8westit.com`
  routes to `milepost-rt:8090`).
- The `8westbio-lots_default` attachment was made **manually** (`docker network connect`), so it was **not**
  in `docker-compose.app-relay.yml`. `docker compose up` (and any `--force-recreate`) only reattaches
  compose-declared networks, so the manual attachment was silently dropped — the proxy could no longer reach
  the container, the agent WSS path died, and live metrics/alerts stopped (polling still carried the fleet;
  nothing was lost, per the additive-RT design).

**Fix at the time:** the proxy network was declared `external: true` in
`docker-compose.app-relay.yml` and listed on the `milepost-rt` service, so every `up`/recreate reattaches
it. **Never rely on a manual `docker network connect` for `milepost-rt`'s proxy path** — if it isn't in the
compose file, the next recreate will break telemetry again.

- **Fragility to clean up later (not urgent):** `milepost-rt` rides on a network named for an *unrelated*
  project (`8westbio-lots_default`); if that stack is torn down the network vanishes and this breaks. The
  durable end-state is a **dedicated proxy network** shared only by nginx-proxy-manager and `milepost-rt`.
- **July 2026 verification procedure:** after recreating, operators checked both network attachments —
  `docker inspect milepost-rt --format '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}'`
  — and checked live telemetry on a device page.

---

## 0.6. HISTORICAL T-5 CONTAINER REDEPLOY + HOST CORRECTIONS — 2026-08-09

The copy and build procedures in this section describe work on the former Linode.

**The T-5 backend (tenant-aware routing) went live on this host on 2026-08-09 (~22:07Z),** rebuilt by
the founder following the copy-update procedure below, portal-first order satisfied (the portal had
deployed `463aee1` at 21:49Z). Evidence: both Docker networks re-attached after the rebuild
(`8westbio-lots_default` + `realtime_default` — the M15 check), all 4 agents reconnected within
2 seconds of listen, `/healthz` `{ok:true, connections:4, portal_reachable:true}`, no `401`s, and an
**execution proof of the new code from the portal side**: `rt_presence([2], 1)` reports the device
online while `rt_presence([2], 2)` (a wrong-tenant filter) reports it offline — an asymmetry that
exists only in the T-5 backend. Portal logs carried zero `MP_SVC_TENANT_DENY`/`MP_TENANCY_REFUSED`
lines after the cutover, so the echoed tenant claims are flowing and validating.

**Two corrections to earlier sections, measured on the host 2026-08-09:**

| # | Field | Host-verified value |
|---|---|---|
| M16 | **There was no Milepost git checkout on the Linode.** `/opt/milepost` was a **plain copied tree** (no `.git` anywhere under `/opt` belongs to Milepost). §2's documented `git fetch / git checkout origin/main -- …` procedure was therefore **invalid on that host** — it was inherited from pre-Phase-1A claims and had never been executed. **Procedure used on 2026-08-09:** from a current `main` checkout on the operator's machine, `scp` the changed `realtime/backend/src/*.js` files into `/opt/milepost/realtime/backend/src/` (never touching `backend/.env` or `backend/data/`), take a `cp -a` backup of `src/` first, then `cd /opt/milepost/realtime && docker compose -f docker-compose.app-relay.yml up -d --build milepost-rt`, then the M15 network check + logs + `/healthz` + a portal device page. |
| M17 | **A `/opt/mission-control/app/.git` checkout EXISTS on this box**, observed (not inspected) during the M16 discovery. This qualifies M9's "nothing MC runs on the RT box": no MC *service* was observed running, but a checkout is present. Recorded as an observation for the founder; the MC boundary rules mean it was not opened from the Milepost side. |
| M18 | **Correction to M16 (measured 2026-08-09, later the same evening, from the portal side): "scp the changed files" left the container on a MIXED source baseline.** The five-file T-5 copy (connection/dispatch/liveStore/server/wsAuth) omitted `serviceSign.js` and `portalClient.js`, whose query-aware signing landed in `4bb1579` — a commit never shipped to this box. Measured proof: a signed probe against the running container 401s the query-aware base and accepts the path-only base (the old verifier ignores `rawQuery`), while `/healthz` (query-less, bases identical) passes. Before the fix, the portal (at `9ad2561`, which signs query-aware) got signature failures on query-carrying presence GETs and used the MySQL-snapshot fallback. Dispatch POSTs were unaffected. The corrected Linode procedure copied the entire `realtime/backend/src/*.js` set and rebuilt without touching `backend/.env` or `backend/data/`. **RESOLVED 2026-08-09 ~23:51Z — full-`src/` rebuild executed (founder-authorized, assistant-run over the founder's key) and VERIFIED.** Procedure followed as corrected: `cp -a` backup (`src.bak-20260809T235010`; the stray `liveStore.js.bak` moved out of `src/`), all 11 `src/*.js` copied and **SHA-256-verified byte-identical to `main` (`b8914c0`, whose backend source equals release `9ad2561`)**, `docker compose … up -d --build`, M15 check passed (both `8westbio-lots_default` + `realtime_default` re-attached), all 4 agents reconnected within 3 s. Execution proof from the EC2 portal host: (A) a correctly query-aware-signed `/internal/presence` GET → **200** with agent data; (B) the retired path-only signature over the same query-carrying request → **401** (the fallback is really gone in production — the inversion of the pre-rebuild measurement); (C) a signature over a tampered query → **401**; the production helpers show `rt_presence([2],1)` online / `rt_presence([2],2)` offline (tenant filter intact); `/healthz` `{ok, connections:4, portal_reachable}`; zero errors in the container log and zero tenancy refusals/fatals in the portal's Apache log. `agent_ids` and `tenant_id` are now HMAC-protected end-to-end on the portal→backend leg. |

---

## 0.7. AWS NODE SECURITY RELEASE — October 23, 2026 (actual runtime verified)

This section supersedes the older host/rebuild/runtime instructions for the
current deployment. Preserve §§0–0.6 as dated historical evidence.

| Field | Actual current release |
| --- | --- |
| Host/carrier | Existing strict-known-host `app-relay` → `app-relay-aws`, AWS; `/opt/milepost/realtime/docker-compose.aws.json`, project `realtime`, image-only `milepost-rt` service |
| Published runtime | Node 24.22.1, OpenSSL 3.5.9, `ws` 8.22.0, `better-sqlite3` 12.11.1, SQLite 3.53.2 |
| Source/CI | Qualified raw source `75c5c69cfe768453869488d7a76b674b33b5674e`; all RT build/source/test files equal merged `d27d7ecf2d703d12568f4aa2b019baa3222ad17b` ([PR #756](https://github.com/Seckcey/8westit_webapp/pull/756)); all five exact-head PR/main checks passed |
| Image/container | Published image `sha256:bc86b6ea7f1ec8eec22d6ad65666195a1d97bd619e877a11418ef6ea23272817`; config digest and eight layer diff IDs matched the qualified export. New container `722cdabce640710fc1893e69c56a605dc92bd4db4b8ce4f07b7f7735d9e7a5f8` started `2026-10-24T03:15:13.768591958Z` |
| Cutover | Existing RT mutex inode `30:6`, exclusive FD 41 held for the whole window; image load/retag and existing service-only `up --no-build --pull never --no-deps --force-recreate` completed native 0, 1.2-second carrier |
| Preserved state | All 18 service settings, Compose bytes, data bind, both `realtime_default` and `8westbio-lots_default`, and loopback port unchanged; `hbbr`, `hbbs` and `npm` container IDs/images unchanged |
| Technical readbacks | All 13 raw Git source hashes equal; native SQLite enabled/integrity `ok`, result outbox 0; local/public HTTPS health 200/portal reachable/five connections; zero startup errors/warnings |
| Recovery/capture | Old immutable `3c2bf0…` retained, no new pre-update backup. Verified root-private post-update archive at `/var/backups/milepost-rt-security-20261023-01a16bb1/post-update.tar.gz`; full hashes/readback in the release record |
| Cleanup/custody | Literal own temporary DB/sidecars and upload staging removed; unlock 0/FD closed `2026-10-24T03:22:34Z`; canonical inode retained; SSH exited 0/reaped and independent lock probe 0 |

**Never rebuild the stale host copied backend.** The current route loads the
qualified Git-bound image and replaces only the existing RT service; it does not
rotate settings, overwrite data or restart NPM/RustDesk. Follow the
[current backend runbook](../../realtime/backend/README.md#current-production-release-aws-image-only)
and [complete security release record](MILEPOST_RT_NODE_SECURITY_20261023.md) for
artifact identities, publication/rollback commands and private capture evidence.
For a settings change, verify the active settings source on the applicable server.
The AWS references do not establish the production secret file paths. Use the same
service-only Compose recreation to apply RT settings and verify both network
attachments and local/public `/healthz`. No endpoint command or customer
acceptance campaign was performed for the October release.
**Frankie acceptance: Not tested.**

## 1. Historical field record — July 2026 repository claims

| # | Field | Value | Evidence (file:line) | Status |
|---|---|---|---|---|
| 1 | **Hostname (public)** | `rt.8westit.com` | `CLAUDE.md` (pre-sprint):23; `DEPLOYMENT.md:33`; `realtime/PHASE1-SPEC.md:959`; `realtime/PROTOCOL.md:58` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 2 | **Agent WS endpoint** | `wss://rt.8westit.com/agent` | `realtime/PROTOCOL.md:58`; `portal/config/config.sample.php` (`realtime.agent_ws_url`) | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 3 | **IP address** | — | **No RT-host IP exists anywhere in the repository.** A repo-wide IPv4 grep returns only: loopback (`127.0.0.1`), RFC1918 sample telemetry (`10.0.0.x` in spec/test fixtures), `8.8.8.8` (used in `Worker.cs:965` purely as a UDP-connect trick to discover the local outbound interface), and two public-looking IPs in `portal/public/_style-preview.html:51-52` which are **fictional mockup data**. `DEPLOYMENT.md:33` leaves it as the literal placeholder *"(your VPS IP — same box as relay)"*. | **UNKNOWN** (confirmed absent from repo) |
| 4 | **Service / container name** | `milepost-rt` | `realtime/deploy/docker-compose.nginx-proxy.yml:25,27`; `docker-compose.snippet.yml:13` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 5 | **Image** | None — **built from source**, `build: ../backend`; multi-stage `node:20-alpine` | `docker-compose.nginx-proxy.yml:26`; `realtime/backend/Dockerfile:4,15` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 6 | **Repository checkout path** | `/opt/milepost` **or** `/opt/milepost-rt` — **the two documents disagree** | `CLAUDE.md` (pre-sprint):21-22,78 says `/opt/milepost`; `DEPLOYMENT.md:274,280` says `/opt/milepost-rt` | **CONFLICTING DOCUMENTATION** |
| 7 | **Compose file path** | `realtime/deploy/docker-compose.nginx-proxy.yml` (per `CLAUDE.md`) — but `realtime/deploy/docker-compose.snippet.yml` (Caddy) also exists and `DEPLOYMENT.md` presents *it* as the default | `CLAUDE.md` (pre-sprint):22-23,80 vs `DEPLOYMENT.md:299-340` | **CONFLICTING DOCUMENTATION** |
| 8 | **Process manager** | Docker Compose; `restart: unless-stopped` | `docker-compose.nginx-proxy.yml:28`; `docker-compose.snippet.yml:15` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 9 | **systemd unit** | — | No systemd unit file exists in the repository. | **UNKNOWN** |
| 10 | **Listening port** | `8090`, **`expose` only — never published to the host interface** (no `ports:` mapping in either compose file) | `docker-compose.nginx-proxy.yml:37-38`; `docker-compose.snippet.yml:22-23`; `Dockerfile:26` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 11 | **Persistent data path** | Host `realtime/backend/data` → container `/app/data`; SQLite cache `./data/milepost-rt.sqlite` (blank `SQLITE_PATH` ⇒ pure in-memory) | `docker-compose.nginx-proxy.yml:39-40`; `realtime/backend/.env.sample:21`; placeholder dir `realtime/backend/data/.gitkeep` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 12 | **Data criticality** | **Disposable.** The SQLite file is a cache. MySQL is the source of truth; the backend can be wiped with no data loss. | `realtime/PHASE1-SPEC.md:62-65`; `realtime/PROTOCOL.md:43-45` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 13 | **Container hardening** | `read_only: true` root filesystem + `tmpfs: [/tmp]` | `docker-compose.nginx-proxy.yml:41-43`; `docker-compose.snippet.yml:26-27` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 14 | **Reverse proxy** | **Two mutually exclusive options are committed.** (a) *nginx-proxy variant*: no proxy container of its own; joins an **existing** jwilder `nginx-proxy` + acme-companion via `VIRTUAL_HOST` / `VIRTUAL_HOST_NAME` / `VIRTUAL_PORT` / `LETSENCRYPT_HOST` labels on an `external: true` network. (b) *Caddy variant*: its own `caddy:2` container publishing `80:443`, reverse-proxying to `milepost-rt:8090`. `CLAUDE.md` says (a) is live; `DEPLOYMENT.md` presents (b) as default. | (a) `docker-compose.nginx-proxy.yml:32-36,46-49`; (b) `docker-compose.snippet.yml:28-38` + `realtime/deploy/Caddyfile:1-9` | **CONFLICTING DOCUMENTATION** |
| 15 | **Docker network** | nginx-proxy variant: `external: true`, name placeholder `generated_default` ("set to your nginx-proxy network"). Caddy variant: internal named network `milepost`. | `docker-compose.nginx-proxy.yml:46-49`; `docker-compose.snippet.yml:37` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 16 | **TLS** | Let's Encrypt — via acme-companion (nginx-proxy variant) or Caddy auto-TLS (Caddy variant) | `docker-compose.nginx-proxy.yml:35`; `DEPLOYMENT.md:234-235,307,335` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 17 | **DNS relationship** | `rt.8westit.com` — an A record to the VPS. `DEPLOYMENT.md:33` says "same box as relay". **Not resolved** (passive lookup was not needed and was not performed). | `DEPLOYMENT.md:33`; `realtime/PHASE1-SPEC.md:959` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 18 | **Host's other role** | `CLAUDE.md` (pre-sprint):21 **claims** *"a VPS that is the user's BTCPay Server host"*. `DEPLOYMENT.md:299-313` instead describes a box also running a RustDesk relay at `/opt/rustdesk`. | `CLAUDE.md` (pre-sprint):21; `DEPLOYMENT.md:58,299-313` | **CONFLICTING DOCUMENTATION — do not assert either as fact** |
| 19 | **Environment variables (NAMES ONLY)** | `PORT`, `BIND`, `WS_PATH`, `PORTAL_BASE_URL`, `MILEPOST_SERVICE_SECRET`, `SERVICE_REPLAY_WINDOW_SECS`, `PING_INTERVAL_SECS`, `HELLO_TIMEOUT_SECS`, `DEFAULT_METRICS_INTERVAL_SECS`, `WATCHING_METRICS_INTERVAL_SECS`, `VERIFY_CACHE_TTL_SECS`, `METRICS_SNAPSHOT_THROTTLE_SECS`, `PORTAL_MAX_WRITE_RPS`, `WS_BUFFER_HIGH_WATER`, `MAX_WS_PAYLOAD_BYTES`, `RESULT_FALLBACK_GRACE_SECS`, `SQLITE_PATH`, `LOG_LEVEL` (+ proxy labels in the nginx-proxy variant) | `realtime/backend/.env.sample:1-22`; `docker-compose.nginx-proxy.yml:31-36` | REPOSITORY-VERIFIED, PRODUCTION-UNVERIFIED |
| 20 | **Secrets on the host** | `MILEPOST_SERVICE_SECRET` only. **No DB credentials** — the backend has no database driver. Values are **not** in the repo and were not read. | `realtime/backend/package.json` (deps: `ws`); `.env.sample` | REPOSITORY-VERIFIED |
| 21 | **Is it running right now?** | — | Cannot be determined without probing, which is forbidden. Polling masks a dead backend, so "no complaints" is not evidence. | **UNKNOWN** |
| 22 | **Deployed commit on the host** | — | No evidence in the repository. | **UNKNOWN** |
| 23 | **Backup / restore** | None documented — and by design none is needed (see #12). | — | **UNKNOWN** (no procedure documented) |
| 24 | **Monitoring / alerting on the RT service** | `GET /healthz` exists as a health probe route. Whether anything actually watches it: no evidence. | `realtime/PROTOCOL.md:335` | Route: REPOSITORY-VERIFIED · Monitoring: **UNKNOWN** |

---

## 2. Historical deployment procedure (as documented — NOT executed, NOT verified)

Archived from `CLAUDE.md` (pre-sprint):78-81. **Do not run these commands. Use §0.7 for AWS.**

```
# On the VPS:
cd /opt/milepost                                     # ← path CONFLICTS with DEPLOYMENT.md (/opt/milepost-rt)
git checkout origin/main -- <changed file>           # a plain `git pull` is documented to abort, because
                                                     # docker-compose.nginx-proxy.yml was hand-created on the
                                                     # host and only later committed
cd realtime/deploy
docker compose -f docker-compose.nginx-proxy.yml up -d --build milepost-rt

# If rt.8westit.com returns 503:
docker kill -s HUP nginx-gen
```

**A standing warning, preserved because it has bitten before:** the `milepost-rt` backend **must be
redeployed for any backend change**. Metrics keep flowing from the old container, so a forgotten redeploy is
silent.

---

## 3. Historical rollback procedure (as documented — NOT executed, NOT verified)

The July 2026 record listed two mechanisms. **Use the image rollback linked in §0.7 for AWS.**

1. **Config-flag rollback — no server access required.** Set `realtime.enabled = false` in the portal's
   `config.php`. Agents drop the WebSocket within one heartbeat and revert to pure polling.
   — `DEPLOYMENT.md:384-387`; `realtime/backend/README.md:171-174`.
2. **Stop-the-container rollback — server access required.** `docker compose stop milepost-rt`. Agents detect
   the dead socket in ~45 s and keep polling.
   — `DEPLOYMENT.md:388-389`; `realtime/backend/README.md:174-176`.

Both documents state that **nothing in MySQL depends on the backend**, so neither rollback risks data loss.

**Not documented anywhere:** a code-level rollback (e.g. redeploy a previous commit/tag), a documented
health-check-and-verify step after deploy, or any restore procedure. **UNKNOWN.**

---

## 4. Historical resource ownership claims

| Resource | Ownership |
|---|---|
| `milepost-rt` container | **Milepost-only** |
| `realtime/backend/data` volume (SQLite cache) | **Milepost-only**, disposable |
| `MILEPOST_SERVICE_SECRET` | **Milepost-only** |
| `rt.8westit.com` DNS name + its TLS certificate | **Milepost-only** |
| The VPS host itself | **SHARED (claimed).** The repository claims the box also runs other services. **Which ones is CONFLICTING DOCUMENTATION** (BTCPay per `CLAUDE.md`; a RustDesk relay per `DEPLOYMENT.md`). Treat the host as shared and act with corresponding care. |
| The reverse proxy (nginx-proxy **or** Caddy) | **SHARED (claimed)** in the nginx-proxy variant — it is an *existing*, externally-managed proxy that Milepost merely joins. Changing it could affect co-tenant services. |
| Mission Control resources | **NOT APPLICABLE — out of bounds. Never inspected, never touched, never inferred from.** |

---

## 5. Historical Phase 1A evidence gaps

Phase 1A left these fields open and listed the evidence it would have needed.
The table is archived. **Use §0.7 for the AWS deployment.**

| Field | Exact read-only command whose output would resolve it |
|---|---|
| #3 IP, #6 checkout path | `pwd` in the checkout, and the host's public IP as Frankie chooses to disclose it |
| #7 compose file, #14 proxy | `docker compose ls` and/or `docker inspect --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' milepost-rt` |
| #21 running?, #22 deployed commit | `docker ps --filter name=milepost-rt` and `git -C <checkout> rev-parse HEAD` |
| #18 host role | Frankie simply stating what else the box runs |
| #24 monitoring | Whether anything polls `/healthz` |

Phase 1A recorded these fields as **UNKNOWN** or **CONFLICTING DOCUMENTATION**.
