# Linux administrator terminal

An administrator types the computer's displayed name to open a root login shell. The Linux agent and helper support this contract starting at 0.3.0. Older Linux agents continue polling.

## Supported systems

Use the amd64 or arm64 Debian package with systemd 245 or later as PID 1. The supported range is Debian 11 and 12 and Ubuntu 20.04, 22.04 and 24.04. SELinux is unsupported.

Debian 12 and Ubuntu 22.04 were tested on real virtual machines. Ubuntu 24.04 runs the hosted installed-package test. Debian 11 and Ubuntu 20.04 are expected to work and have yet to be run. Debian 13 has not been tested.

## Who can start a shell

The staff open endpoint requires an authenticated administrator, CSRF protection, the typed name, and an active computer joined to its client in the administrator's tenant. The stored platform must be Linux. The portal checks the current capability report, token rotation, terminal-key receipt and live connection. The signer must be available before dispatch. A foreign row gives the same response as a missing row. The only Linux request is `mode=system` with `role=admin`. There is no terminal job type, assistant or automation action, customer route, endpoint network listener, SSH session, stored shell password or remote screen.

The network agent runs as `milepost-agent`. It holds its HTTPS bearer and per-agent terminal HMAC key. Only the root helper may start the shell. It verifies the portal's Ed25519 signature with the same protected trust anchor used for Linux package updates. A compromised relay can observe or inject bytes in a session an administrator just opened. It cannot mint another helper grant with its HMAC key. The signed open acknowledgment authenticates the relay's report to the portal. Independent authorization of root execution takes place in the helper.

## Enroll, rotate and connect

1. The agent performs ordinary enrollment at the configured portal's `/api/enroll.php` over verified HTTPS. It sends the enrollment key, stable `agent_uid`, OS and version. The answer supplies a bearer and integer `agent_id`. Stable Linux 0.3.0 or later records `token_rotated_v2`. Heartbeat can ask for rotation with `rotate_token: true`. The agent also asks the helper to bind when it has no binding or a pending bind.
2. Send the full current `capabilities` array and `agent_version` on authenticated `/api/heartbeat.php`. Send `linux_realtime_ws` for the outbound transport, `linux_terminal_key` when the agent can protect and accept a key, and `linux_terminal` only while the local helper reports that opens are available and its policy permits them. Windows names confer no Linux capability. An omitted capability report withdraws Linux terminal readiness. A missing, malformed or below-floor reported version revokes the rotation marker. A valid raw-token hello also revokes it and cannot authenticate a Linux socket.
3. The rotated heartbeat returns `agent_id` and, if a capable agent reports a missing or wrong `terminal_key_id`, `terminal_key` as 64 lowercase hex characters. Keep the key in memory. Report the first 16 lowercase hex characters of `SHA256(ASCII("milepost-term-key-id|" + terminal_key))` as `terminal_key_id` on the next heartbeat. Hash the hex characters for this ID. Decode them to 32 raw bytes for HMAC. The portal derives this key with HMAC-SHA256 keyed by the existing `terminal.key_secret` over `milepost-term-v2|<decimal agent_id>|<lowercase hex SHA256(bearer)>`. Only the portal records the matching key ID alongside the terminal capability. A changed key requires a fresh receipt. Neither the key nor the bearer belongs in a WebSocket frame or URL.
4. Use the `realtime_url` from a rotated, authenticated heartbeat reporting `linux_realtime_ws`. The agent connects while it reports `linux_terminal_key` and the heartbeat returns a usable URL and a matching agent ID. Connect outbound over verified WSS to `/agent`, negotiating `milepost.v1`. Use one UTF-8 JSON object per text message, maximum 256 KiB. The envelope is `{"t":type,"id":uuid_or_null,"ts":unix_seconds,"ref":request_id_or_null,"d":object}`. Envelope time is advisory. Ignore unknown message types and extra body fields. Refuse `command` with `cmd_ack {job_id,accepted:false,reason:"unsupported"}` and set `ref` to the request ID. Interactive terminal traffic shares no job execution path.
5. Send `hello` at connect with a request UUID and `d.agent_uid`, `d.agent_version`, `d.rt_cred`, `d.caps: ["term"]` and `d.boot_ts`. The credential is lowercase hex HMAC-SHA256 with the **raw 32-byte SHA-256 digest of the bearer** as key and ASCII `milepost-rt-hello-v1|` followed by the enrolled UID, preserving its case, as message. Linux uses hello v2 and omits `token`. Wait up to ten seconds for `welcome` referencing the hello ID. Ignore other envelopes during that wait. The relay uses the authenticated HTTPS ID for its own-device check and ignores the ID in `welcome`. The client also ignores realtime `error` envelopes.
6. Reply to `ping` with `pong`, `ref=ping.id` and `d={}`. The backend default is 30 seconds and two missed pongs. Treat 45 seconds of complete silence as a lost connection. Reconnect with full jitter, starting with a 5-second window and doubling to 60 seconds. Use a 300-second window from the tenth failure. Reset the failure count after 60 healthy seconds. Both `4401` and `4409` pause reconnects for an hour on the same credential epoch. A credential change clears that wait. HTTP polling continues. Every reconnect uses a fresh hello and closes any shells from the lost connection.

### Rotation-only binding

The helper reads the protected portal configuration. It chooses a 32-byte random token, encodes it as lowercase hex and saves it before contacting the portal. The request sends `enrollment_key`, `agent_uid`, `os_name: "Linux"`, the helper's `agent_version` and `rotation_token_sha256`. The proposal is the 64-character lowercase hex SHA-256 of the token's hex text. The first request authenticates with the current bearer.

The portal requires a valid enrollment key and proof of the current bearer for an active Linux row in that key's tenant and client. The proposed hash must be unique to that row. Rotation changes the token hash, version and capability record. It preserves the computer's identity, assignment and archive state and cannot create a row. A successful answer has `ok: true`, `agent_id`, `token: ""`, `heartbeat_secs: 60` and `rotation: "applied"` or `"already"`. An `already` answer requires the proposed token as bearer and makes no changes.

A malformed proposal or non-Linux request returns 400. A failed proof or row check can return 403 with `error: "not_rotation"`. Enrollment-key failures keep their own response. Refusals are rate-limited. Six refusals in ten minutes with valid proof trigger the per-computer 429 limit for further refusals. Requests without proof use address limits. On `not_rotation`, the helper retries once with the same proposal as bearer to detect a lost success response. Other 4xx responses are definite refusals. Transport failures, 5xx and unusable success responses leave the change unresolved. If an older portal answers with its own token and no `rotation`, the helper passes that token to the agent without creating a binding and paces the next bind for 24 hours.

The root-owned mode-0600 binding file is `/var/lib/milepost-agent-updater/terminal-binding.json`. It stores `agent_uid` and the portal-confirmed `agent_id`. The pending file in the same directory is `terminal-bind-pending.json`. It has the same ownership and mode and stores `v: 1`, `agent_uid`, `token`, `created_at` and `unresolved`. The helper reuses a pending proposal. Definite refusals clear the unresolved flag and keep the proposal. A normal completed attempt is paced for ten minutes by the helper. An unresolved attempt or an applied attempt with a pending proposal can be retried sooner.

On a 401 for the current bearer, the agent asks the helper to recover the pending token locally and tests it with one heartbeat. A successful heartbeat lets it adopt the token. If there is no pending token or the recovered token also gets 401, the agent records `enrollment_blocked`. Recovery never sends another enrollment request.

After a bind or successful recovery, the agent saves the replacement token, switches the credential epoch, drops the realtime target and calls `terminal_bind_commit` with the saved token. It discards the old terminal key and schedules a heartbeat after five seconds. Once the helper reports a matching binding with no pending token, the heartbeat can request a terminal key and get the realtime URL. The agent may connect from that answer. It schedules another heartbeat after five seconds to report the new key ID and, if the helper is ready, `linux_terminal`. The portal stores the key receipt before an open can proceed.

## Grant v3, byte for byte

All wire text below is ASCII. A dot and a vertical bar each mean one literal byte. There is no whitespace, quoting, newline, trailing NUL or JSON serialization. Split the complete grant on dots and require exactly ten parts and at most 512 bytes.

```text
F       = <agent_id>.<user_id>.<tenant_id>.system.admin.<snonce>.<exp>
P       = v2.<F>
mac     = lowercase_hex(HMAC-SHA256(raw_terminal_key, P))
message = milepost-linux-terminal-grant-v3|<P>
sig     = lowercase_hex(Ed25519_detached_sign(update_private_key, message))
grant   = v3.<F>.<mac>.<sig>
```

Angle brackets above mean substitution. `P` begins with the three bytes `v2.`, even though the outer grant begins with `v3.`. The HMAC has 64 hex characters and the detached pure Ed25519 signature has 128. Both cover the same literal authority fields in the same order. The Ed25519 message excludes the HMAC and contains exactly one vertical bar. IDs and expiration are positive canonical decimal, with no leading zero or sign and a maximum of `9007199254740991`. The nonce is exactly 16 random bytes encoded as 22 unpadded base64url characters. Its last character is one of `A Q g w`. Require canonical encoding. Unix expiration is exclusive. Mint at `now + 120` seconds and accept only `now < exp <= now + 150`.

The portal uses the existing protected `native_agent_management.update_signing_key_file` and its matching `update_public_key`. File ownership, mode, descriptor and portal-tree restrictions apply as they do to native release signing. A missing key, mismatch, unusable signature or unavailable signer refuses the open. The installed trust anchor is `/etc/milepost-agent/update-public-key`, a root-owned mode-0600 file containing the standard base64 encoding of the 32-byte public key. Read it using the helper's existing `loadUpdatePublicKey`. Release envelopes sign the exact UTF-8 JSON manifest bytes. Terminal signatures sign the fixed non-JSON message above. Each verifier accepts only its own input grammar and signature domain.

## Checks at the agent and the helper

- **Relay.** Check v3 shape, mode, role, time, the integer agent ID obtained over authenticated HTTPS, and the HMAC using a constant-time comparison. Pass the complete, unchanged grant and dimensions to the local helper. The relay keeps the backend session ID. Sign the open acknowledgment only after the helper confirms a running shell.
- **Helper.** Independently parse and bound the whole grant. Check the canonical fields, expiration and local agent ID. Refuse any mode other than `system` or role other than `admin`. Rebuild `message` inside the helper from the parsed fields and the fixed context above, then verify `sig` with the protected update public key. Never accept message bytes from the agent or relay.
- **Local agent ID.** The helper uses only its protected binding for the expected grant ID. An absent binding prevents opens. The relay requires the bound UID to match its current identity and the bound ID to match the authenticated heartbeat answer.
- **One use.** Check capacity before spending the nonce. Record the spend durably and reserve a session slot before spawn. A failed spawn keeps the spend and releases the slot after cleanup.

### Owner switch

The switch is `/etc/milepost-agent/terminal-policy.json`. It must be a single-link regular file owned by `root:root` with mode 0600 and at most 4 KiB. It requires schema `milepost.linux_terminal_policy.v1` and a boolean `allow_terminal`. A missing, unreadable, malformed or wrongly owned file means off. Wrong mode, symlinks and extra links also mean off.

The package's first successful terminal policy initialization runs during package configuration. It creates the switch only if the path is absent. It writes true only when the helper policy matches the shipped bytes and passes the root ownership, mode, link and size checks. Otherwise it writes false. The package leaves any existing switch path untouched. It records the choice in `/var/lib/milepost-agent-updater/terminal-policy-init.json`. Once the marker exists, an upgrade, reinstall after removal or reconfigure leaves even a deleted switch absent. A 0.3.0 package purge removes the managed policy and marker. If a purge by an older package left terminal files behind, a fresh 0.3.0 install keeps the switch choice and clears the protected binding and pending files when local agent state is absent. The helper checks the switch at open and every 15 seconds during a session.

### Local helper protocol

Send one newline-terminated JSON request of at most 64 KiB on the protected helper Unix socket. The helper checks the agent UID with kernel peer credentials. Terminal actions have their own strict request fields. Wait for the open reply before sending frames.

| Action | Fields besides `action` | Reply |
| --- | --- | --- |
| `terminal_status` | None | `ok: true` and `terminal` with `version`, `bound`, `agent_uid`, `agent_id`, `bind_pending`, `ready`, `reason`. |
| `terminal_bind` | `agent_uid`, `bearer`, boolean `recover` | `ok: true`, `token`, `agent_id`, `bound`. Failures use `refused`, `unavailable`, `busy`, `uid_mismatch`, `paced` or `none_pending`. Recovery reads pending state without calling the portal. |
| `terminal_bind_commit` | `token` | `ok: true` if no pending token exists or the matching token is removed. Failures use `busy` for a concurrent bind, `unavailable` for a storage error or `refused` for a mismatch. |
| `terminal_open` | `grant`, `cols`, `rows` | `ok: true` followed by binary frames. Failures use `unsupported`, `grant_invalid`, `busy`, `conpty_failed` or `error`. |

Failure replies have `ok: false` and a fixed `reason`. Malformed terminal requests can return `error`. Status gives the first applicable reason in this order.

| Reason | Meaning |
| --- | --- |
| `policy_invalid` | The owner switch is missing or invalid. |
| `policy_off` | The owner set the switch to false. |
| `update_active` | An update transaction is present or cannot be checked. |
| `no_unit` | The systemd version, template or runner directory is unavailable or unsuitable. |
| `cleanup_pending` | Startup cleanup or a session stop awaits confirmation. |
| `storage` | Binding, pending state or the session record cannot be read or validated. |
| `clock` | The clock estimate or replay floor reaches the start of the grant readiness window, a recorded clock span overlaps it, or the computer's clock is more than 25 seconds behind the estimate. This usually clears on its own about 60 seconds after the helper starts. |
| `unbound` | The helper has no validated binding. |
| `no_trust_key` | The pinned update public key is unavailable or invalid. |
| `no_shell` | The runner finds no usable shell. |
| Empty | All readiness checks passed. |

After the successful open reply, each binary frame starts with a type byte and a three-byte big-endian payload length. Invalid lengths, types or reason values end the stream.

| Direction | Type | Payload |
| --- | --- | --- |
| Agent to helper | `0x01` input | 1 to 32,768 raw bytes |
| Agent to helper | `0x02` resize | Columns and rows as two big-endian unsigned 16-bit integers |
| Agent to helper | `0x03` close | One byte. 1 `user_close`, 2 `socket_lost`, 3 `cancelled`, 4 `error`. |
| Helper to agent | `0x11` output | 1 to 32,768 raw bytes |
| Helper to agent | `0x12` end | One reason byte then a big-endian signed 32-bit exit code. Reasons are 1 `shell_exited`, 2 `idle`, 3 `max_age`, 4 `error`, 5 `user_close`. The exit field is zero when absent. |

The request read has a five-second deadline and open has an eight-second deadline. Stream writes have a 30-second deadline, except the helper's final end frame has one second. PTY input writes have ten seconds. The relay buffers 16 input or resize frames per session. Overflow closes that session. On local close, the relay allows up to ten seconds before closing the stream.

## Open, attach and stream

| Direction | Type and body `d` | Handling |
| --- | --- | --- |
| Portal → backend | Signed HTTP `POST /svc-term-open` with `{agent_id,grant,cols,rows}` | The backend checks shape, agent, expiry and live connection ownership. A v3 grant requires a hello-v2 connection in its tenant. The backend holds neither grant signing key. |
| Backend → agent | `term_open {sid,cols,rows,grant}` | `id` is a fresh request UUID. `sid` is a separate UUID for this session. The portal defaults to 80×24, clamps columns to 20–500 and rows to 5–200. |
| Agent → backend | `term_open_ack {sid,accepted:true,mode:"system",session:0,user:"",proof}` | Set `ref` to the exact `term_open.id`. The backend accepts the ack only on the owning socket and for the pending `sid`. `session` is an integer. |
| Agent → backend | `term_open_ack {sid,accepted:false,reason}` | Use `unsupported` for disabled/unavailable capability, `grant_invalid` for invalid or replayed authorization, `busy` for capacity, `conpty_failed` for shell startup failure, or `error`. Send only the fixed reason. |
| Browser → backend | `term_hello {ticket}` on `/term` | The portal issues a browser ticket only after verifying the ack. The backend authenticates that ticket and pairs its agent, tenant and nonce to one session and one browser. Ticket lifetime is 60 seconds. |
| Backend → browser | `term_ready {sid,cols,rows}` | Begin input after this frame. The backend holds output until the browser attaches, up to 65 seconds by default, then closes the shell if the browser is still absent. The buffer holds about 64 KB of output and at most 256 frames per session, with a total limit of 4 MiB of base64 data across sessions. |
| Browser → backend → agent | `term_in {sid,data}` | Standard base64 terminal bytes, up to 32,768 decoded bytes per frame. Feed the session's PTY. Only input counts as activity. |
| Agent → backend → browser | `term_out {sid,data}` | Split raw PTY output into chunks of at most 32,768 bytes and standard-base64 encode each chunk. Keep terminal bytes out of diagnostics. |
| Browser → backend → agent | `term_resize {sid,cols,rows}` | Positive integer dimensions. Browser transport accepts up to 1,000 per axis. The endpoint uses 80×24 if either axis is outside 1–512. |
| Either side | `term_close {sid,reason,exit_code?}` | Tear down once. A shell exit may include an integer exit code. A browser-initiated close becomes `user_close`. The streaming frames use `id:null` and are scoped to their owning session. |

For a Linux open, `proof` is the 64-character lowercase hex HMAC-SHA256 of ASCII `ack.v2.<snonce>.system.0.` with the raw 32-byte per-agent terminal key. The final dot is significant because the base64url encoding of the empty user is empty. The portal checks the exact mode, integer session, empty user and proof using the nonce it minted. An invalid proof returns no ticket and requests `/svc-term-close`. A missing or malformed proof at the backend closes with `ack_invalid`. The default open acknowledgment timeout is 10 seconds. A timed-out v3 open sends a close for any shell that might already be running.

## Session lifetime, cleanup and records

PID 1 starts each root login shell through a runner in its own `milepost-agent-terminal@.service` control group. The runner passes the PTY master to the helper. It uses the shell listed for root in `/etc/passwd` if also listed in `/etc/shells`, then tries `/bin/bash` and `/bin/sh`. A usable shell resolves to a root-owned executable regular file that group and other users cannot write. The runner excludes `false` and `nologin`. The shell uses root's login profiles.

The helper allows two sessions and at most two open handlers at a time. It uses monotonic time for 900 seconds of idle and 7,200 seconds of total lifetime. Only successful PTY input refreshes idle time. The systemd unit has a 7,260-second runtime limit as a backstop.

A close request, shell exit, timeout, policy switch-off, stream error or EOF, realtime disconnect, or service stop ends a session. The helper stops the unit and holds the slot until it confirms cleanup. A helper restart sweeps old units before terminal readiness returns. The runner exits on helper disconnect and systemd cleans up the unit. Package upgrade and removal also stop terminal units.

Cleanup stops processes that stay in the session control group, including detached children in that group. Root is unconfined. Work moved to another group or handed to PID 1 or another scheduler survives session cleanup. This includes work started with `systemd-run`. Files and other changes made by root persist.

Normal close reasons are `user_close`, `shell_exited`, `socket_lost`, `idle`, `max_age` and `error`. Also honor backend cancellation of a pending or accepted open, including `ack_invalid` and `conpty_failed`. Never use a reason field to transmit diagnostics or terminal output. The backend can report `agent_offline` before an open. Browser socket failures use `4401` for an invalid ticket, `4404` when no matching session exists and `4409` when already attached.

The portal records `terminal_open`, `terminal_opened` after proof verification, and `terminal_close` with bounded metadata. A rejected pre-dispatch signing attempt closes its open audit pair. The agent and portal relay terminal content in memory. The runner sets `HISTFILE=/dev/null` and `LESSHISTFILE=-`. Root's login profiles can override those settings.

The helper's replay guard and session record share `/var/lib/milepost-agent-updater/terminal-sessions.jsonl`. It is a single-link root:root file with mode 0600 in the mode-0700 updater directory. Each line is canonical JSON. The first line is a replay floor. The helper keeps `/var/lib/milepost-agent-updater/terminal-clock.json` in the same directory as a root:root file with mode 0600. It stores the clock estimate, boot ID and elapsed boot time when available, and clock spans used to check grant expirations. The helper saves it about every 30 seconds and on a clean stop.

| Record | Fields |
| --- | --- |
| `floor` | `v: 1`, `t: "floor"`, `exp` |
| `open` | `v: 1`, `t: "open"`, Unix `at`, `ref`, `nh`, grant `exp`, `admin`, `tenant`, `agent` |
| `close` | `v: 1`, `t: "close"`, Unix `at`, `ref`, `reason`, elapsed `secs`, optional `exit` |

`ref` matches the portal audit reference. It is the first 16 hex characters of SHA-256 of `milepost-term-ref|` followed by the encoded nonce. `nh` is the full lowercase hex SHA-256 of the encoded nonce. The records contain metadata only.

The helper writes and syncs the open row before spawn. Admission requires an expiration above the replay floor and clock estimate, outside recorded clock spans, and a nonce hash and reference absent from the retained rows. At 2,000 lines or 512 KiB, the helper rewrites the newest 1,000 records and any older open records still live. The floor advances to cover the largest dropped expiration. On startup, the helper writes an `error` close for any unmatched open. A missing session or clock record, repair of a torn final line and helper startup apply a 165-second floor margin (`terminalStartMargin`). The grant window remains 150 seconds. Invalid complete rows or unsafe file metadata report `storage`. A virtual machine paused by its host keeps its old time after it resumes, so grant times there follow the paused clock. An unused grant issued before the pause can then stay valid for the rest of its 120-second life, counted on that clock. Time synchronization shortens this only when it steps the clock forward, which may take minutes. To refuse such a grant at once, restart the helper after resuming a paused virtual machine (`systemctl restart milepost-agent-helper.service`). New terminal opens are then refused for a minute or two.

A compromised relay can forward a genuine grant while reporting `accepted:false`. The portal records the failed open. The local record tracks the shell, and the helper enforces its session limits.

## Status on the computer page

The agent sends `linux_terminal_off` for `policy_off` or `policy_invalid`. It sends `linux_terminal_blocked` for `no_trust_key`, `storage`, `no_shell` or `no_unit`, and from the tenth consecutive check-in with reason `clock`. Before the tenth, `clock` sends neither status name. An unanswered helper probe neither counts toward nor resets the streak. The agent sends at most one of these status names and never with `linux_terminal`. An unavailable helper, `update_active`, `cleanup_pending` and `unbound` send neither status name. The names describe readiness for display only.

With the portal's Linux terminal status support installed, administrators see **Open terminal** when the computer is ready. Otherwise the computer page checks these states in order.

| State | What the page says |
| --- | --- |
| Fleet switch off | Terminal is switched off for Linux computers in the portal settings. |
| Old or unrecognized version | Update to agent 0.3.0 or later and check after the next check-in. |
| Offline | The computer is offline. Check again after it checks in. |
| `linux_terminal_off` | Terminal is turned off on this computer. Root can enable the local policy. |
| Recent rotation refusal | The computer needs to be reinstalled with a current enrollment key. The page gives the refusal reason. |
| Update queued or running | The agent is updating. Check again in a few minutes. |
| `linux_terminal_blocked` | “Terminal: it can't start on this computer.” Check the helper and see [Terminal not available](../agent-linux/README.md#terminal-not-available). For a lasting `clock` state, follow the repair steps there. |
| Live service unavailable | The portal's live connection service is not set up. |
| Otherwise | Terminal is not ready yet. A brief `clock` state can appear here while the helper becomes ready. If this message is still here after 15 minutes, restart the agent and helper services. |

The reinstall notice uses a refusal from the last 48 hours. It skips rotation races and clears after a newer successful enrollment or reattachment. The open endpoint shares the status wording when the fleet switch or advertised readiness prevents an open. It checks the key receipt and live connection separately.
