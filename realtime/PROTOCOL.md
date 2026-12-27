# Milepost Real-Time Protocol (`milepost.v1`)

This document describes the agent WebSocket, its service-authenticated portal calls, and the Windows job transport. Current agents use hello v2 on the original `milepost.v1` subprotocol. The original Phase 1 specification describes legacy Windows hello v1. The Linux terminal has its own grant and a complete agent/helper contract. [Linux administrator terminal](../docs/LINUX_TERMINAL.md)

> **Two brand namespaces are intentional.** The agent registry/config namespace stays
> `8WestIT\Agent` (existing); new service identifiers use **Milepost** (`X-Milepost-Service`,
> `service_secret`, `MILEPOST_SERVICE_SECRET`). Do not "fix" one to match the other.

---

## 1. Where this channel sits

There are three trust zones. Real-time is **purely additive** — the existing HTTPS polling
channel is never removed, and every real-time feature degrades to polling.
The interactive terminal is the one existing exception. It requires a live socket, closes on
socket loss and requires a new administrator open. The diagram shows the original Windows agent topology.

```
  ┌──────────────┐  (1) HTTPS poll (UNCHANGED)   ┌───────────────────────────┐
  │  .NET Agent  │──────────────────────────────►│  PHP Portal (HostGator)    │
  │  svc 4.8     │   enroll/heartbeat/jobs/inv    │  MySQL 8 = SOURCE OF TRUTH │
  │ v1.0.3→1.1.0 │                                │  /api/*.php   (agent)      │
  │              │  (2) WSS (NEW, real-time)      │  /api/svc/*.php (service)  │
  │              │═══════════════╗                └───────────────────────────┘
  └──────────────┘               ▼                          ▲
                          ┌───────────────────────────┐     ║ (3) HTTPS + shared service
                          │  Milepost RT Backend (VPS) │═════╝     secret (X-Milepost-*)
                          │  Node + ws (ws://127…:8090)│
                          │  in-mem presence + metrics │
                          └───────────────────────────┘
```

1. **Agent ⇄ Portal (HTTPS poll)** — the existing, always-on floor. Never removed.
2. **Agent ⇄ Backend (WSS)** — the new real-time channel (this document, §2–§5).
3. **Backend ⇄ Portal (HTTPS + shared secret)** — the only path by which live data reaches
   MySQL (§6). The backend has no MySQL driver and no DB credentials.

**Source-of-truth principle.** Backend state (presence, latest metrics, in-flight commands)
is ephemeral and rebuildable. If the backend is wiped, polling still works and the portal is
intact. The portal independently re-authorizes every state-changing service call.

---

## 2. Transport

| Property | Value |
|---|---|
| Protocol | WebSocket (RFC 6455), **one persistent connection per agent** |
| Agent lib | `System.Net.WebSockets.ClientWebSocket` (built into .NET 4.8, no NuGet) |
| Backend lib | Node.js + `ws` |
| Frames | UTF-8 **text** only — exactly **one JSON object per frame**. Binary → close `1003`. |
| Subprotocol | `Sec-WebSocket-Protocol: milepost.v1` — version pinned at the handshake; the server echoes it |
| Public URL | `wss://rt.8westit.com/agent` (Caddy/reverse proxy → `ws://127.0.0.1:8090/agent`) |
| Credentials | Hello v2 carries `agent_uid` and `rt_cred` in the first frame. Legacy Windows hello v1 sends its bearer in that frame. Credentials never enter the URL. |
| Frame size cap | **256 KB** (`maxPayload`). Oversize → close `1009`. |

The subprotocol token `milepost.v1` is the version. There is **no** `v` field in the
envelope. A future `milepost.v2` would be negotiated at the handshake.

---

## 3. Envelope

**Every** message, in both directions, is a single JSON object with this shape:

```json
{ "t": "<type>", "id": "<uuid-or-null>", "ts": 1719600000, "ref": "<id-or-null>", "d": {} }
```

| Field | Type | Meaning |
|---|---|---|
| `t`   | string (required) | Message type. |
| `id`  | uuidv4 \| null | Message id. Present when a reply/ack is expected; `null` for fire-and-forget (e.g. `metrics`). |
| `ts`  | integer | Unix **seconds**, sender clock. **Advisory only — never used for authorization.** |
| `ref` | uuid \| null | The `id` this message responds to. `null`/omitted otherwise. |
| `d`   | object | Type-specific payload. May be `{}`. |

**Forward-compatibility rules (mandatory):**

- Unknown `t` values **MUST be ignored** (optionally reply `error{code:"bad_message"}`; never crash).
- Unknown fields inside `d` **MUST be ignored**.
- IDs are **uuidv4** (the agent already generates GUIDs; the backend uses `crypto.randomUUID()`). No ULID, no extra dependency.

---

## 4. Message catalog

### 4.1 Agent → Backend

#### `hello` — authenticate the connection (MUST be the first frame)

```json
{ "t":"hello","id":"6f1c…","ts":1719600000,"d":{
  "agent_uid":"3F2504E0-4F89-41D3-9A0C-0305E82C3301",
  "rt_cred":"<64 lowercase hexadecimal characters>",
  "agent_version":"1.27.0",
  "caps":["metrics","exec"],
  "boot_ts":1719590000
}}
```

The agent MUST send `hello` within **10 s** of the socket opening, and **no other message
type is accepted before `welcome`**. Miss the deadline → backend closes **4408**.

#### `metrics` — live telemetry, fire-and-forget (`id:null`, lossy by design)

```json
{ "t":"metrics","id":null,"ts":1719600060,"d":{
  "cpu":13.5,
  "mem":42.0,
  "disk_c":68.3,
  "uptime_secs":864000,
  "logged_user":"DESK-7\\frank",
  "net_up":12000,
  "net_down":88000
}}
```

Cadence is dictated by the backend (`welcome.d.metrics_interval` / `set_metrics_interval`):
**15 s** while a tech is watching the device, **60 s** otherwise. Under send pressure the
agent **coalesces** — it keeps only the newest queued `metrics` frame.

#### `cmd_ack` — agent received a `command` and decided to run (or refuse) it

```json
{ "t":"cmd_ack","id":"3a0b…","ts":1719600061,"ref":"<command id>","d":{
  "job_id":501,
  "accepted":true,
  "reason":""
}}
```

`accepted:false` with a `reason` (`"unsupported job_type"`, `"already_ran"`, `"not_after"` …)
means the agent will not execute. The job stays `queued`; the poller picks it up if appropriate.

#### `cmd_result` — terminal result of a command

```json
{ "t":"cmd_result","id":"7c4d…","ts":1719600070,"ref":"<command id>","d":{
  "job_id":501,
  "status":"done",
  "exit_code":0,
  "output":"…stdout+stderr, capped 256 KB on the wire…",
  "truncated":false,
  "launch":{ "way":"file","file":"C:\\ProgramData\\8WestIT\\Agent\\scripts\\job-<32 hex>.ps1","pid":4711,"at":1719600069,"why":"" }
}}
```

- `launch` is optional and only comes with a PowerShell job: how the Agent started it (`way` is `file` or
  `encoded`), the process and when it started, and for `encoded` why no file could be used (`policy`,
  `folder` or `disk`). The backend passes it on unread; the portal ignores one that is not in this form.
- `status ∈ {"done","error"}` — mirrors `JobRunner.JobResult.Success`.
- On-wire `output` is capped at **256 KB** (one frame). The portal stores up to **1,000,000
  bytes** (existing cap). If the agent had more output than fit on the wire, it sets
  `truncated:true`.

#### `event` — unsolicited state change (`id:null`)

```json
{ "t":"event","id":null,"ts":1719600080,"d":{ "kind":"rustdesk_ready","rustdesk_id":"123456789" }}
```

Defined `kind` values: `rustdesk_ready`, `user_login`, `user_logout`, `reboot_pending`.

#### `pong` — reply to backend `ping`

```json
{ "t":"pong","id":null,"ts":1719600090,"ref":"<ping id>","d":{} }
```

#### `bye` — graceful shutdown (service stopping)

```json
{ "t":"bye","id":null,"ts":1719600099,"d":{ "reason":"service_stop" } }
```

---

### 4.2 Backend → Agent

#### `welcome` — auth succeeded

```json
{ "t":"welcome","id":"a91e…","ts":1719600001,"ref":"<hello id>","d":{
  "agent_id":42,
  "session_id":"s-7d2a…",
  "metrics_interval":60,
  "ping_interval":30,
  "server_time":1719600001,
  "features":["exec","metrics"]
}}
```

#### `command` — push a job to run now (mirrors a `jobs` row already minted in MySQL)

```json
{ "t":"command","id":"d44b…","ts":1719600050,"d":{
  "job_id":501,
  "job_type":"powershell",
  "payload":"Get-Service Spooler",
  "timeout_secs":300,
  "not_after":1719600650,
  "tool_action_id":"restart-print-spooler"
}}
```

- **The frame is a wake-up, not an order (agent 1.27.0+).** The realtime backend is an untrusted relay,
  so a current agent runs nothing a frame carries. It takes `job_id` from the frame and claims that job
  from the portal over HTTPS with its bearer token: `GET /api/jobs.php?job_id=N` →
  `{ ok, job: { id, job_type, payload, not_after }, reason }` or `{ ok, job: null, reason }`. It runs
  only the `job_type` and `payload` the portal returned. `job_type` and `payload` in the frame are
  ignored (they remain for agents older than 1.27.0). If the portal hands nothing out (unknown id, not
  this agent's job, no longer realtime-dispatched, refused type) or cannot be reached, the agent answers
  `cmd_ack accepted:false`, and the backend returns the job to the polling queue.
- `job_type` is the existing enum: `powershell | cmd | restart | message`.
- `job_id` is the portal `jobs.id` — the **end-to-end idempotency key**.
- `not_after` (Unix sec): the agent refuses (with `cmd_ack accepted:false`) if past it. A current agent
  uses the portal's deadline; the frame's value can only make it earlier.
- `tool_action_id`: optional governance link; `null` for raw jobs.

#### `set_metrics_interval` — change metrics cadence (`id:null`)

```json
{ "t":"set_metrics_interval","id":null,"ts":1719600100,"d":{ "seconds":15 } }
```

#### `ping` — liveness + idle-proxy keepalive (every 30 s)

```json
{ "t":"ping","id":"e3f0…","ts":1719600030,"d":{} }
```

#### `cmd_result_ack` — backend confirms the result was durably persisted to the portal (`id:null`)

```json
{ "t":"cmd_result_ack","id":null,"ts":1719600071,"ref":"<cmd_result id>","d":{
  "job_id":501,
  "persisted":true
}}
```

Once received, the agent may drop the result from its outbox.

#### `error` — non-fatal protocol problem (does not necessarily close)

```json
{ "t":"error","id":null,"ts":1719600105,"ref":"<offending id or null>","d":{
  "code":"bad_message",
  "msg":"unknown type"
}}
```

Codes: `bad_message`, `rate_limit`, `backpressure`, `not_authenticated`.

---

## 5. Authentication handshake

Windows 1.27.0+ and Linux 0.3.0+ authenticate with hello v2. The agent derives a credential from the bearer it uses with the portal over HTTPS. The first WebSocket frame contains `agent_uid` and `rt_cred`. There is no hello version field. The backend selects v2 when `rt_cred` is a string, and authenticates that credential alone.

```text
key     = SHA256(bearer token bytes)                       # 32 raw bytes
message = ASCII("milepost-rt-hello-v1|" + agent_uid)       # preserve UID case
rt_cred = lowercase_hex(HMAC-SHA256(key, message))
```

On a cache miss, the backend sends `{agent_uid,rt_cred}` to the service-authenticated `POST /api/svc/verify_agent.php`. The portal looks up the active agent by UID and recomputes the credential using its stored token digest. The reply supplies the authenticated agent and tenant. The backend sends `welcome` on success. The v2 cache key is SHA-256 of `hello-v2|<agent_uid>|<rt_cred>`, with a default TTL of 60 seconds. Credentials are never logged.

A first enrollment or re-enrollment on an eligible version rotates the token and records `token_rotated_v2` server-side. An otherwise eligible heartbeat without that marker requests rotation. An older or unusable version, or a proven raw-token hello for a marked row, revokes protected terminal readiness. Legacy Windows hello v1 uses `{token}` and a separate hash cache. Linux always refuses hello v1. On authentication failure the backend closes with `4401`. The agent continues HTTPS polling and retries the socket after token rotation.

---

## 6. Backend ⇄ Portal service auth

Every backend→portal request carries a **static shared-secret header AND an HMAC signature**
(defense in depth — a stolen static header alone is not enough, and HostGator sometimes strips
`Authorization`, so the HMAC is the real check).

```
X-Milepost-Service:   <MILEPOST_SERVICE_SECRET>   # static 64-hex secret, constant-time compared
X-Milepost-Timestamp: <unix seconds>              # replay window ±300 s
X-Milepost-Nonce:     <uuidv4>                     # single-use within the window
X-Milepost-Sign:      <hex HMAC-SHA256( secret,
                        METHOD + "\n" + PATH + "\n" + TS + "\n" + NONCE + "\n" + sha256(body) )>
```

- `PATH` is the request path beginning with `/api/svc/…` (no query string, no scheme/host).
- `body` is the raw request bytes (empty string when there is no body).
- The secret is generated with `openssl rand -hex 32` and stored **byte-identically** in the
  portal `config.php` (`service_secret`) and the backend `.env` (`MILEPOST_SERVICE_SECRET`).
- Timestamps outside ±300 s → `401`. Reused nonces within the window → `401`
  (tracked in `service_nonces`, pruned on a slow cadence).
- All `/api/svc/*` endpoints validate this via `require_service()` in `portal/lib/svc_auth.php`.
  They are reachable by neither agents nor browsers.

### 6.1 Service endpoints (portal side, called by the backend)

| Endpoint | Purpose |
|---|---|
| `POST /api/svc/verify_agent.php` | Verify hello v2 `{agent_uid,rt_cred}` or a supported legacy Windows hello. Returns the device and tenant binding. An unknown credential returns `ok:false`. |
| `POST /api/svc/job_result.php` | Persist a terminal result, idempotent by `job_id`. `delivered_via='realtime'`. Already-terminal → `{ok:true, already:true}`. |
| `POST /api/svc/job_requeue.php` | Drop an RT-claimed `running` job back to `queued`/`poll` when WS delivery failed. |
| `POST /api/svc/metrics_snapshot.php` | Batched presence + latest-metrics upsert (throttled to ≤ 1/agent/60 s). |

> **Retired 2026-08-09:** `POST /api/svc/job_create.php` and `GET /api/svc/agent_policy.php` were
> removed (caller-less in production — the backend never called either; founder decision, T-5 doc
> §8). The portal mints jobs in-process via `portal/lib/job_dispatch.php`, and policy directives
> reach agents through `/api/heartbeat.php`.

### 6.2 Backend routes (backend side, called by the portal)

Same shared secret + header scheme, reverse direction.

| Route | Purpose |
|---|---|
| `POST https://rt.8westit.com/internal/dispatch` | "Run now" → instantly reach an online agent. `delivered:false` → agent offline; portal leaves the job for the poller. |
| `GET  https://rt.8westit.com/internal/presence?agent_ids=42,43` | Live tiles for the dashboard (server-side render; no browser WS in Phase 1). |
| `GET  https://rt.8westit.com/healthz` | Localhost/Caddy health probe. |
| `POST https://rt.8westit.com/svc-term-open` | Open on behalf of the portal with `{agent_id,grant,cols,rows}` and wait for `term_open_ack`. For v2 and v3 grants, return the shape-checked `{mode,session,user,proof}` for portal verification. |
| `POST https://rt.8westit.com/svc-term-close` | The portal refused the agent's signed answer: `{agent_id, sid, reason:"ack_invalid"}` closes that agent's session on both sides → `{ok, closed}`. |

Terminal grant v2 and the signed open answer (`docs/TERMINAL_USER_SHELL_DESIGN.md` §5–§6): the grant is
`v2.<agent>.<user>.<tenant>.<mode>.<role>.<snonce>.<exp>.<sig>` (`mode` ∈ `system|user`, `role` ∈
`admin|tech`), signed under the per-agent `term_key` derived from the portal's `terminal.key_secret`, agent ID and token hash. The portal delivers that key only in the bearer-authenticated HTTPS heartbeat response. The backend cannot derive the key or forge a grant or proof. An agent that accepts a v2 grant sends
`term_open_ack {sid, accepted:true, mode, session, user, proof}` with
`proof = hex HMAC-SHA256(term_key, "ack.v2.<snonce>.<mode>.<session>.<b64url(user)>")`. A SYSTEM shell
answers `session:0, user:""`. An accepted v2 ack without a well-shaped answer for the grant's mode is
refused `ack_invalid`, and the agent gets `term_close`. An opened session that no browser joins within the ticket lifetime (60 s + 5 s) is closed with reason `error`. v1 grants (7 parts) are unchanged and mean
SYSTEM + admin on Windows.

Linux accepts only a v3 grant with the v2 HMAC and a domain-separated Ed25519 signature from the native update authority. It requires the signed system acknowledgment. [Grant bytes, frames, helper checks and limits](../docs/LINUX_TERMINAL.md)

### 6.3 The only writes that reach MySQL

- **Command results** → `job_result.php` immediately on `cmd_result`; on success the backend
  sends `cmd_result_ack`. On portal failure the backend retries with backoff and does **not**
  ack (the agent's REST fallback is the backstop).
- **Presence + latest metrics** → coalesced into `metrics_snapshot.php`, at most **once per
  agent per 60 s**, batched across all agents. This becomes the WS path's `last_seen_at`
  writer. **WS-connected agents therefore write to MySQL *less* than 60 s polling, not more.**
- **Live per-push metrics are never written** — they live in backend memory (+ optional
  SQLite cache). No metrics history table on shared hosting.

---

## 7. Close codes (backend → agent)

| Code | Meaning | Agent action |
|---|---|---|
| `1000` | normal close / `bye` acknowledged | none |
| `1002` | subprotocol/protocol violation | reconnect with backoff |
| `1003` | binary frame / unsupported data | reconnect with backoff |
| `1009` | frame too large | reconnect with backoff |
| `1011` | backend internal error / portal unreachable | reconnect with backoff; **polling carries load** |
| `1012` / `1001` | backend restarting / going away | reconnect with backoff |
| **`4401`** | auth failed / token revoked / archived | **stop WS for this token**; keep polling; restart WS after token rotates |
| **`4408`** | no `hello` within 10 s | reconnect with backoff |
| **`4409`** | duplicate connection (same agent reconnected) | the *older* socket closes silently |

---

## 8. Liveness & correctness mechanics

- **Keepalive.** Backend pings every **30 s**; agent must `pong`. Backend misses **2** pongs →
  close `1011`, mark agent `stale` then `offline` after grace. Agent treats **45 s of silence**
  (no ping/command/anything) as a dead socket → close + reconnect.
- **WS never replaces the portal heartbeat.** The agent keeps POSTing `/api/heartbeat.php` so
  `agents.last_seen_at` (the truth) stays fresh even if the backend is down.
- **Idempotent commands.** `job_id` is the idempotency key end to end. The agent keeps a small
  on-disk LRU (in `AgentState`) of `job_id`s seen in the last ~10 min. If the same `job_id`
  arrives via both WS `command` and a poll claim, it runs **once**. If a redelivered command's
  result was already produced, the agent re-sends `cmd_result` (cheap) rather than re-executing.
- **No double execution.** A `command` is only ever sent for a row the portal already marked
  `running` (minted pre-claimed — `status='running'`, `delivered_via='realtime'` — by
  `portal/lib/job_dispatch.php`; the `job_create.php` HTTP hop was retired 2026-08-09).
  The polling GET only claims `status='queued'`, so it cannot grab an RT-claimed job.
- **No lost results (two-phase ownership).**
  - Backend keeps a `command` in its per-agent outbox until `cmd_result` arrives.
  - Agent keeps a `cmd_result` in its outbox until `cmd_result_ack` arrives **or** a fallback
    timeout (`RtResultFallbackSecs`, default **30 s**) elapses — then it writes the result via
    the existing `POST /api/jobs.php` path. Idempotency by `job_id` makes the eventual
    double-write safe (the second write hits a non-`running` row and no-ops).
- **Backpressure.** Backend watches `ws.bufferedAmount`; above **1 MB** it stops sending
  non-critical frames and emits `error{code:"backpressure"}`; if saturated past a timeout it
  closes `1011`. Metrics are droppable; command/result frames are never silently dropped.

---

## 9. Sequence diagrams

### 9.1 Connect + authenticate

```
Agent                                   Backend                         Portal
  │                                        │                              │
  │── WSS connect (milepost.v1) ──────────►│                              │
  │── hello {rt_cred, agent_uid, …} ──────►│                              │
  │                                        │─ POST verify_agent.php ──────►│
  │                                        │◄── {ok:true, agent_id:42,…} ─│
  │◄── welcome {agent_id:42, metrics_      │  presence=ONLINE             │
  │     interval:60, ping_interval:30} ────│  (flush via metrics_snapshot)│
  │                                        │                              │
  │── metrics {cpu,mem,disk_c,…} (60s) ───►│  store latest in memory      │
  │◄── ping {id:e3f0} (every 30s) ─────────│                              │
  │── pong {ref:e3f0} ────────────────────►│                              │
```

### 9.2 Command round-trip (happy path)

> Historical diagram: the `job_create.php` hop shown below was an in-portal HTTP call that was
> retired 2026-08-09 — the mint now happens in-process via `portal/lib/job_dispatch.php`, then the
> portal POSTs `/internal/dispatch` exactly as drawn.

```
Operator UI         Portal              Backend             Agent
    │                  │                   │                  │
    │─ "Run now" ─────►│                   │                  │
    │                  │─ job_create.php   │                  │
    │                  │   dispatch=realtime│                 │
    │                  │   → job_id=501,    │                 │
    │                  │     status=running │                 │
    │                  │─ POST /internal/dispatch ───────────►│
    │                  │   {job_id:501,job_type,payload,…}    │
    │                  │                   │─ command ───────►│  dedupe job_id (LRU)
    │                  │                   │◄─ cmd_ack ───────│  {accepted:true}
    │                  │                   │   (held in outbox)│  run JobRunner.Execute()
    │                  │                   │                  │  (gate = 1 SYSTEM shell)
    │                  │                   │◄─ cmd_result ────│  {status:done,exit:0,output}
    │                  │◄ job_result.php ──│  persist (idempotent by job_id)
    │                  │  {ok:true,already:false}             │
    │                  │                   │─ cmd_result_ack ►│  agent drops from outbox
    │◄ result shown ───│                   │                  │
```

### 9.3 Reconnect (socket death → backoff → re-auth)

```
Agent                                   Backend
  │── metrics ────────────────────────────►│
  │   …no ping/frame for 45 s…             │   (backend crashed / proxy dropped / network)
  │── (detect death) ──────────────────────│
  │   close local socket                    │
  │                                         │
  │   backoff: delay = rand(0, min(cap, base·2^attempt))
  │   base=5s  cap=60s ; after 10 fails cap→5min
  │   …wait…                                │   (meanwhile: MainLoop still polling /heartbeat
  │                                         │    + /jobs — product behaves exactly like today)
  │── WSS connect (milepost.v1) ───────────►│   backend back up
  │── hello {rt_cred,agent_uid} ───────────►│   (verify cache may still be warm → no portal call)
  │◄── welcome {agent_id,…} ────────────────│   reset attempt=0 after socket survives ≥60s
  │── (resend any unacked cmd_result from outbox) ─►│
```

Duplicate-connection variant: if the agent reconnects before the backend noticed the old
socket died, the backend closes the **older** socket with **4409**; the new socket proceeds.

### 9.4 Fallback to polling (the safety guarantee — constraint 3)

Polling never stops. Three independent fallbacks keep the product fully working with the
backend down or a result unacked.

```
A) WS DOWN  (backend unreachable)
   Agent ── /api/heartbeat.php (≤60s) ──► Portal     ◄─ last_seen_at stays fresh (the truth)
   Agent ── GET /api/jobs.php (claims queued) ──► Portal ── runs job ── POST /api/jobs.php
   Dashboard: "live metrics unavailable, last seen X"   (presence from agent_metrics_latest)

B) RT COMMAND UNDELIVERABLE  (agent offline when "Run now" fired)
   Portal ─ /internal/dispatch ─► Backend ─► {delivered:false}
   Backend ─ job_requeue.php ─► Portal   (status running → queued, delivered_via → poll)
   …next poll cycle…  Agent ─ GET /api/jobs.php ─► claims it ─► runs ─► POST /api/jobs.php

C) RESULT UNACKED  (cmd_result sent, no cmd_result_ack within 30 s, or socket died)
   Agent (RtResultFallbackSecs elapsed) ─ POST /api/jobs.php {job_id,status,exit,output} ─► Portal
   Idempotent by job_id: if job_result.php already persisted it, this write hits a
   non-'running' row and no-ops.  No lost result, no double-apply.
```

When WS is **up**, the agent **relaxes** (never stops) polling: heartbeat at the server's
`heartbeat_secs` (≥ 60 s), and `DrainJobs` still runs each cycle. Because RT jobs are minted
`running`, the poller's `status='queued'` GET will not grab them — so the two channels never
double-execute.

---

## 10. Correctness summary

- **No double execution** — RT jobs are minted `running`; the poller only claims `queued`; the
  agent dedupes by `job_id` (on-disk LRU).
- **No lost results** — ack-gated agent outbox → REST fallback after 30 s; idempotent by `job_id`.
- **No lost commands** — per-agent backend outbox; undeliverable RT jobs are requeued to `poll`.
- **No DB overload** — live data stays in backend memory; only batched, rate-capped, throttled
  snapshots reach HostGator — fewer writes than today's polling.
- **No hard dependency on real-time** — every RT feature has a polling fallback; the PHP portal
  + MySQL remain the single source of truth at all times. The interactive terminal exception is described in section 1.
