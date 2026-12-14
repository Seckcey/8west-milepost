# Staff-selected Westy alert queues

Persistent, finite queues are available in **Needs attention**. Production activation completed on October 2, 2026 Pacific time (October 3 at 02:58:53 UTC), covering all nine remaining ordinary customer records and eleven compatible Windows endpoints. That dated activation used a separate one-device automatic-start policy. Current installed capability-policy intake uses managed identity, supported rules and live readiness; the old pilot lists are its pre-policy-storage fallback. See [the current workflow scope](WESTY_MSP_WORKFLOW.md).

New installations still default off. Deployment, schema installation and permission to use a client/computer remain separate gates. The PowerShell troubleshooting queue runs on Windows. Automatic intake also supports the Mac service check below.

## Failed services on a Mac

For a fresh `native_failed_services` alert, Westy can ask the Mac agent to read its service list once. The client must be in the existing `native_agent_management.pilot_customers` scope. The computer needs a fresh heartbeat and a supported native jobs capability and version. Automatic diagnostic permissions, the case owner's role, daily diagnosis limits and current device work are checked before the case starts.

Westy hands the ticket to a technician with the non-zero exit count and a bounded list of service labels. If the list shows no failures, the handoff says the alert may clear by itself. If the check fails or the output is unreadable, the technician receives the usual unreadable-check handoff. Westy runs no shell or model, restarts no services and leaves the ticket open.

The Mac has five minutes to claim the check and three minutes from claim to return its result. At either deadline Westy cancels the receipt, hands the ticket to a technician and releases the queue for the next case. Stop, turning Westy off for the client, loss of diagnostic authority, or a cleared alert also withdraws outstanding work. A late reply cannot add a service list to the ticket.

## Behavior

An active administrator or technician with `auto` or `yolo` permission can select 1–50 alerts and click **Start Westy**. The list shows execution order, client, computer and device ID. Select visible respects filters; selection survives refresh and suspends automatic page refresh. An idempotency key recovers the same queue after an uncertain Start response.

Each tenant can have one active queue. Existing sessions, current device execution ownership and unfinished ticket claims must be accounted for first. Historical unknown results follow the current staff execution preference described below. The existing `cron/westy_workflow.php` advances one bounded transition per invocation, normally once per minute. Closing the browser does not stop it. Queue snapshots and saved-session views only read evidence. The cron account must be able to write both its log and lock. See [scheduler lifecycle and recovery](WESTY_WORKFLOW_SCHEDULER.md).

Scheduled scripts continue on other computers. Westy holds a computer while it works on a case, waits for its terminal, or drains the case. Pausing or stopping the queue keeps those holds. Only the exact scheduled evidence check for the selected case can run there. Pending, deferred and finished cases and baseline observation do not reserve a computer.

When Westy parks a case for human approval, schedules can run there too while the session is waiting and the newest card is pending. An expired card still marked pending counts. Approval restores the hold immediately. The portal rechecks eligibility at pickup, and Westy waits for any running scheduled command to finish. Normal schedule approval, device availability and execution checks still apply. Automations and Westy jobs without a session remain on hold throughout the queue.

Before each item, the worker checks client identity, exact customer/device scope, staff permission, assistant approval, Windows PowerShell capability, fresh heartbeat and live command connectivity. Offline or unconfigured items become **deferred**, with a specific reason. Explicit Retry is limited to unstarted deferred items. No identity, scope grant, recipe or unattended-start policy is created.

Automatic intake can append fresh work after a **never-started automatic item** was deferred for `device_busy` or `device_offline` and that condition has cleared. Every earlier item for the alert must have the same device, client, customer and rule, no session or start time, and a normally completed automatic parent queue. Current readiness, staff authority, tenant policy, AI readiness and execution ownership are checked again before admission.

The old queues and items remain unchanged. The new queue, item and request have new identities; a `westy_queue_continued` audit links the predecessor and new item. The ordinary driver creates a new session later. This path does not retry manual queues, stopped work, started sessions, technician handoffs or uncertain delivered execution. A human-assigned case requires its own supported assignee handback; finishing a queue does not supply that authority.

The current Windows v2 terminal path permits independently reviewed ordinary diagnostics and necessary bounded SYSTEM maintenance with current `auto`/`yolo` permission and capabilities. Dangerous or disruptive work retains exact approval. Older supported devices retain the exact-byte diagnostic catalog; an upgraded device with missing or stale v2 presence does not downgrade to that route. The separate recipe path retains its own reviewed automatic-action and per-action approval rules. The approval card shows the bound client/device, alert, rationale, exact script, impact and expiry. Unknown effects and reversal remain unverified. Model output alone cannot expand authority.

Approval lasts 15 minutes, is single use, and binds the operation, target, policy, assistant/recipe fingerprints and queue generation. Accepting it does not send a command. The worker and existing delivery path revalidate authority and conditions. Pause/resume invalidates outstanding approvals. Changed or expired proposals require fresh review. Decline remains available without connectivity or unexpired execution authority.

After an approved recipe creates its job, repair monitoring revalidates that same job ID and saved script against the consumed approval. A queued job can remain dispatched while it awaits pickup; monitoring does not consume another approval or create a replacement job. Current material, case, sponsor, tenant and Stop checks still apply. This correction does not reopen failed attempts or retry historical jobs.

A retained repair that failed its authority check can finish the queue's existing human handoff once its exact job has expired without pickup or delivery. The queue verifies the consumed approval, failed attempt, closed session, saved material and accepted case handoff; current jobs, execution leases and native owners still hold it. This changes only queue disposition. It preserves the job, receipt, approval, session and failed attempt, including when Stop is selected. It does not treat uncertain native execution as an unsent repair or grant any new execution authority.

A positively proved never-delivered repair can receive a distinct successor only through a fresh current-assignee Safeharbor continuation and a fresh exact action approval. The two successor migrations must be fully installed; absent or partial storage retains `continuation_existing_repair` for this new path while ordinary repairs remain available. The original attempt, run, job, receipt, approval, session and queue stay unchanged. Finishing the historical queue supplies no grant and never rebinds an old receipt.

**Pause** prevents new work and retains the tenant reservation. **Stop** cancels only never-delivered work and prevents later items from starting. **Skip** hands off an item after delivered work is accounted for. A delivered command with an unknown result keeps its evidence through lease expiry, stop, worker restart or tenant reassignment. Only real result evidence or the existing protected reconciliation process can settle it. Allowing independent work does not settle the earlier command or restart stopped work.

The next item starts after verified recovery or a bounded technician handoff. A successful job or generated report alone does not verify recovery. The original alert/rule must retain its identity, fresh healthy monitoring must follow the linked job, and Safeharbor must confirm the result. C: evidence cannot verify E:. The original monitoring threshold is frozen at start. The two-hour deadline sends settled work to review; expiry alone never settles unknown delivered work or clears its device records. A confirmed human handoff can end the investigation's scheduling reservation, as described below. Saved queue sessions remain read-only: technicians review evidence and take over the ticket using existing supported controls.

## Unknown command outcomes

A native action marked **UNKNOWN** does not prove success, failure, or non-execution. A recorded finish time or elapsed lease does not prove that a process stopped or that a repair completed. Preserve the original action, job, repair lease and diagnostic evidence; never remint or replay that command to obtain a result.

Staff execution uses the current active administrator or technician's persisted `users.suite_subject` preference for the actual tenant/client. Missing or unset execution guard means **Allow**; an explicit **Deny** retains the historical-unknown restriction. Local staff without a persisted subject use the same default and never borrow a customer's preference. Admission, job creation, delivery claim and native start use current database authority and locking preference reads. Queue/session, tenant/client, approved material, case ownership and human Stop checks remain effective.

Allow permits new independently authorized work on the same computer despite expired historical unknowns. It never clears, retires, settles, rebinds or replays those records. Queued/running jobs, unexpired queued/claimed/running native actions and unexpired unsettled execution leases still block overlapping work, including a delivered unknown result whose lease has not expired. Native ownership uses the protocol's stored expiry without changing expired rows. A current device owner also honors live leases and native actions retained under a previous tenant; the check reveals only their existence. Only the exact currently authorized job/action can exclude its own reservation at claim/start. A change to Deny before delivery or start is checked again.

For a finished native UNKNOWN, the queue verifies the exact action/job/generation/probe/session association, retained protocol evidence and elapsed recorded lease. Current queued work, a native claim, a running action or a live lease retains its ownership. Partial progress and an accepted UNKNOWN frame remain uncertain evidence; their saved content and digests are preserved, and pruned output is not reconstructed.

The queue refreshes the same case through the existing signed v1 status route. A still-Westy-owned case receives the existing exact-version escalation with a truthful unknown-outcome explanation. Current human ownership or a human-closed case is respected without reopening it or claiming recovery. A lost reply retains the exact event, body and version. The session closes for review while the item drains; the queue advances only after the same-case handoff or current human disposition is confirmed.

This ends the investigation's queue ownership while preserving the command's execution history. Current per-device ownership and the saved execution preference remain effective, and a later authentic result belongs only to the original action/job. A completed UNKNOWN handoff must not become a tenant-wide historical veto against another computer or a later batch. Its recorded original disposition remains valid if that device later changes client or tenant, or receives unrelated work; current readiness is checked on the next target. Normal Stop still processes other parked items and preserves unknown evidence.

This is not verified recovery and is not eligible for the confirmed-unsent return described below. No old result, approval, stopped choice or execution row is cleared to advance the queue.

## Return an assigned case to Westy

For a case in **needs human**, its current Safeharbor assignee can choose **Return to Westy**. This records a pending choice; it does not immediately unassign the ticket, change its status or advance the workflow version. The original creator can cancel an unconsumed choice through the same normal authenticated, CSRF-protected interface. There is no extra confirmation dialog. A later deliberate return has its own grant and intent; an uncertain earlier request retains its original identity and outcome.

This continuation covers a closed session and completed queue whose commands are proven never dispatched. The repair successor path additionally proves the exact failed attempt, expired finished job with no pickup, delivery, output or exit code, expired receipt, consumed original action approval and matching saved material. A bound native action is ineligible for this repair path. A native claim, start, dispatch, output, delivered result or unresolved execution cannot be treated as unsent. An unrelated or standalone automation run for the alert still refuses continuation. The source does not reopen a terminal session, clear another case or retry an old command.

The predecessor remains counted in both the automation's cooldown and daily cap. These windows are checked before freezing or sending a new return intent; dispatch recalculates the ordinary daily, cooldown, tenant-hourly, circuit, device, policy and ownership conditions. No timestamp, counter, rule limit or approval is refunded. A grant or action approval should be requested only when the actual current window permits the intended work; an estimated future time is not eligibility.

The accepted continuation key selects the new attempt and automation run, with a unique reference to the exact predecessor. Its job, receipt and action approval are also new. Even a recipe normally eligible for automatic action requires fresh exact action approval in this path. Reservation and delivery re-prove the saved predecessor and current grant/case binding. Repeated worker processing selects that same successor, and a failure before final binding rolls back its entire new reservation. One parent cannot acquire two successor runs.

The existing minute worker reads the exact current assignee grant through Safeharbor workflow v2. It freezes a durable, non-executing intent and exact request before sending. After verified acceptance and a fresh ownership read, it rechecks Stop, sponsor, tenant policy, alert/customer/computer binding, readiness, active queues and actual execution leases. Only then does one transaction create a new queue, item and session, archive the old association with its hash, and compare-and-swap the same workflow's current session. The Safeharbor ticket and workflow identity remain the same; original sessions, probes, jobs, actions, queues and items remain unchanged.

A lost reply is reconciled using the same event, grant, continuation and raw-body hash. Fresh v2 status includes the complete original receipt and current ownership; state `working` alone is insufficient. The original request is valid for at most 86,400 seconds in the past and 30 seconds in the future. After that window it is never resent: only fresh status and the saved original receipt can prove acceptance. The separate HMAC timestamp may refresh within its existing 300-second window without changing the body. Missing or inconsistent proof leaves the intent unresolved and non-executing.

Safeharbor v2 returns canonical ticket status keys: `open`, `in_progress`, `waiting` and `resolved`. Display labels such as **In Progress** are not protocol values. Preparing a continuation intent requires an eligible canonical ticket status; current Westy ownership requires `working`, `in_progress`, no assignee, no merge or resolution, the same active client binding and the verified original receipt.

Stop or later human ownership still wins after remote acceptance. If no new session can start and Safeharbor is still Westy-owned, the existing exact-version escalation returns the same case for human review with a truthful stopped-before-dispatch explanation. An uncertain escalation keeps its original bytes, event and version, including its configured Safeharbor assignee. A later human change is never overwritten by an old receipt.

An already-accepted, stopped continuation stays stopped. The ordinary minute worker can reconcile its original receipt and complete that same-case human handoff without creating another session, queue, command or repair. Only after the actual eligible case is back with its current assignee can that person deliberately record a fresh return with a distinct grant. The old consumed grant, stopped intent and execution history remain unchanged.

Old saved sessions show **continued** history, retain their real ticket link and offer no command controls or execution/recovery claim. Command authorization uses only the verified current association. Queue completion, an accepted handback, a finished script and a completed repair remain different evidence.

## Release gates

The original diagnostic v2 handback uses the existing transactional audit ledger without a Milepost schema change. Explicit repair successors additionally require the two November 4 migrations and their [release and containment procedure](WESTY_UNSENT_REPAIR_CONTINUATION_RELEASE.md). Safeharbor must first have its separately reviewed additive `036_westy_workflow_resume.sql` persistence and compatible receiver. Existing v1 traffic remains unchanged; unavailable or incomplete v2 support does not downgrade a continuation. Never delete continuation evidence during rollback or treat source publication as migration, recipe approval or a case-specific handback.

For the **original queue installation**, review the exact source, CI, running-release gap, ownership, health and active jobs with the project coordinator. That original migration is `bash deploy/deploy.sh --migrate portal/db/migrations/2026-10-02_westy_alert_queue.sql`. The deploy script dumps the database before applying it ([deploy/README.md](../deploy/README.md)). Only that original installation creates the three queue tables (`westy_alert_queues`, `westy_alert_queue_items` and `westy_queue_approvals`) without changing existing tables or rows. The November 4 repair-successor release instead uses the two ALTER files and exact-schema selection in the linked continuation procedure.

If the migration stops part-way, keep the database dump and arrange operator recovery. Do not replay the migration over populated queue tables.

For a new installation, deploy with `westy_queue.enabled=false` or absent before applying its reviewed migration and activation. All three absent tables are supported only while disabled; partial or unreadable storage refuses rather than losing fences. An authorized activation requires the migration, `repair_execution.enabled=true`, installed execution/reconciliation ledgers, a healthy existing worker and signed Safeharbor integration. Preserve current managed identity, explicit restrictions and repair-recipe switches. Installed capability-policy intake uses current admission rather than historical pilot lists. Only the pre-policy-storage fallback intersects each `auto_start` entry's exact customer/device/rule lists with global workflow scope. No scheduler ownership repair changes those product policies or installs a migration.

An exhausted legacy first claim can be retired with `portal/cron/westy_retire_handoff.php` only by an active tenant administrator, using exact tenant/user/session/workflow IDs, the original pending-body SHA-256, an authorization reference and `--confirm="RETIRE UNCLAIMED WESTY HANDOFF"`. This is an operator CLI and must never be scheduled. Without `--confirm`, it returns a snapshot only. Coordinate the operation and retain verified existing recovery material; this is not a direction to create a new PRE backup. The CLI holds the existing queue/session locks and refuses any command, repair or queue-item history. Safeharbor must authoritatively return `workflow_not_found` for the exact signed status request; a transport failure, HTTP 409, existing remote workflow or uncertain result refuses retirement. The session becomes `aborted`; its original pending claim, attempt count and remote facts remain unchanged. A payload-bound local marker and administrator audit release only this stale handoff's queue fence. This does not delete a ticket, resolve an alert or claim repair success.

When rolling back to a version that predates separate automatic-start scope, disable automatic-start policies or restore the prior global customer/device allowlists before switching source. Older versions ignore per-policy lists. Retired handoffs retain ten exhausted attempts and therefore remain unable to replay under the older runtime, although its queue may still display them as blocking operator holds.

Historical context: the original E: inspection concerned Trueskil client 10 / endpoint 15 (`DESKTOP-FB8I8FE`). On October 2, 2026, the owner authorized removing that client and archiving the endpoint. The supported lifecycle completed at 01:53:14 UTC on October 3: endpoint history was retained under reserved client 13, two setup keys were invalidated, 52 LAN-discovery rows were preserved, and both original undelivered directory/identity events were retained alongside inactive version-2 events. Trueskil is no longer an activation target; its retired identity must stay outside broad dispatch lists. No E: repair or recovery is claimed. The verified root-only rollback and receipt are under `/srv/8west/apps/milepost/deploy-state/backups/westy-cleanup-20261003-01a0fd64/trueskil-apply-01/`. Ticket 488 was preserved.

The same authorized cleanup deleted only Safeharbor ticket 392 and its single owned intake message, while aborting local session 4 in one transaction. The deployed operator CLI then received signed authoritative confirmation that the remote workflow did not exist and retired the stale local handoff. Its original pending bytes, ten attempts and remote facts remain intact. The alert was not resolved and no repair success was recorded.

## Rollback

The older runtime does not understand queue approvals or `westy_queue.enabled`; retaining additive tables alone is insufficient. Prefer keeping the new runtime with queue admission disabled while draining and reconciling work.

Before an older-runtime switch, record releases, configuration values, queue/session/job IDs, receipt states and verified backup hashes without secrets. In a coordinated maintenance window disable **all** execution entry gates understood by the old runtime: `westy_queue.enabled`, `westy_workflow.enabled`, `westy_repairs.enabled`, `repair_execution.enabled` and `ai.enabled`. Account for the temporary effect on ordinary Westy chat/diagnostics. Suspend workflow/provider advancement and confirm no old worker can continue with cached configuration. Leave agent result ingestion available.

Under the new runtime, stop queues and refuse only never-delivered jobs through their existing transaction/fence path. Retain delivered uncertainty. Hold the runtime switch if an in-flight action or provider turn cannot be safely accounted for. Do not fabricate results, reset ownership, delete approvals, drop ledgers, broaden repair scope or release on a timer.

Keep all queue, approval, session, workflow, job, execution and observation tables through rollback. The old execution ledger must refuse automated delivery with its gate off and block successors on unknown delivered jobs. Verify actual job delivery and portal health on the rollback release. Keep gates off until the queue-aware runtime and permissions are revalidated; restoring old configuration blindly can restart older behavior.

## Validation

The isolated Coastline fixture uses synthetic MySQL, presence, AI and Safeharbor responses. It issues no customer endpoint command, identity write, scope expansion, billing or customer message.

- `portal/tests/westy_alert_queue_mysql_test.php` exercises real worker/dispatcher transactions: idempotency, overlap, live readiness races, concurrent controls, tenant movement, approvals/policy changes, single consumption, delivered uncertainty, recipe review and two alerts verified in order. It also applies the pinned migration and refuses partial/drifting schemas.
- `MP_QUEUE_ROLLBACK_SOURCE` enables release rehearsal against an independently extracted older portal. Predecessor `f7dbdce47f4709a6622445eee55817c6669374f8` refused reserved and delivered commands with shutdown gates off and retained evidence in the synthetic fixture. This is not an executed production rollback.
- `portal/tests/westy_alert_queue_browser_test.mjs` renders actual pages/JS/API boundaries, production CSRF functions and scoped readers at 1440/390 pixels. UI state changes use a synthetic model; MySQL tests supply execution proof. The linked evidence path exercises the diagnostic API while provider locks are unavailable.
- `portal/tests/westy_capability_policy_mysql_test.php` covers fresh busy/offline continuation, unchanged predecessor history, repeated intake, manual/human/started/stopped histories, binding and policy races, separate default-Allow staff/customer preferences, explicit Deny and actual execution ownership.
- `portal/tests/westy_repair_continuation_mysql_test.php` applies the actual successor migrations, classifies original/partial/complete/drifted schemas, exercises a real assignee-granted repair successor through exact approval and delivery, proves transaction rollback and competing reservation exclusion, and preserves every old record. It verifies unchanged cooldown/daily counting, current authority inverses and schema-compatible recipe-off containment. Its receiver, device presence and data are synthetic.
- `portal/tests/endpoint_terminal_alert_mysql_test.php` exercises the authenticated agent HTTP route in a separate PHP process, including queued staff claim, single dispatch, original-job result, idempotent receipt, Stop, expiry, revoked staff and human takeover. Provider, presence, receiver and host attestation are synthetic. Required Linux CI supplies genuine `noswap` temporary storage; this is not customer-device acceptance.
- Continuation coverage in `portal/tests/westy_alert_queue_mysql_test.php` exercises durable unsent proof, original-receipt and late recovery, exactly-once binding, Stop and ownership races, real current-recipe delivery, prior-run exclusion and saved archive integrity. `portal/tests/westy_workflow_test.php` checks strict v2 JSON, identities, timestamp boundaries and distinct local/remote client numbers.
- `portal/tests/westy_workflow_browser_test.mjs` checks closed continued sessions at mobile width: only snapshot reads, no command controls or polling, the real case link, and truthful history text. The provider and receiver remain synthetic.
- Existing command, workflow, tenancy, migration and browser regressions plus exact PR/default-branch CI remain release requirements. Record final results and the live marker separately.

Automated browser tests use Playwright. The coordinator independently reviewed the private synthetic preview in the in-app browser, and the production activation received a signed-in Chrome check of cross-customer selection without starting work. Stop task containers and the loopback SSH tunnel, and close task preview tabs after acceptance. Desktop Docker remains disabled.

## Exact historical ticket reset operator

`portal/cron/westy_reset_handoffs.php` is a CLI-only, preview-first operator for the
owner-authorized `WESTY-TICKET-RESET-20261102` reset. It is not scheduled. The release lead
and Safeharbor owner applied this exact reset after source publication, final inventory,
quiescence and the owner's final permanent-delete confirmation. Source availability alone
is never proof of application.

The verified baseline contains six eligible exhausted original claims (sessions 19–24),
two old unattempted provider failures and 189 pending service events (IDs 3759–3947).
The other 16 workflow ledger rows, including already-retired session 4 and 15 legitimate
historical ticket links, remain. Safeharbor deleted the 2,929 approved tickets and retained
18 history parents. Scoped before/after fingerprints verified all 50 protected tables,
the retained parents, their 72 messages and their attachment. Milepost's held POST verified
all preserved workflows, identities and the selected session, queue, job, probe, repair,
approval and execution history, including UNKNOWN job 4446 and its related records.
Refresh the exact rows and hashes for any later operation; these baseline numbers never
authorize selecting all future pending events.

Applied source is `92119851dcff93c778e1c04ae8289d3826a97e7c` (PR #768). The acknowledged
commit released exactly six claims and retired exactly two failure events and 189 service
events. Canonical manifest SHA-256 is
`c26602b4ac92ec8371c9d76e61e45f9402b6ff86ffc743533d74415b99ea98f2`;
verified audit archive SHA-256 is
`0af168ee171a4332dc814ff40214fab19a1c4e09dcba5cbecb35bbb265f2ba97`.
The actual completed Safeharbor receipt has byte SHA-256
`b566bc082202d14299dfd3bee4eacfdd60736807cce3d6a062b1e22f74b495e4`.
All original schedules, service states and lock-file identities were restored. After normal
minute ticks resumed, the 189 retired service rows still had zero attempts, no delivery
claim and unchanged payloads; the two retired failure rows were unchanged. Signed-in
sessions 19 and 20 retained their original states with the reset-history label and no session
Abort control after the snapshot loaded. Fresh automatic queue admission was observed without forcing a job;
a completed repair or customer outcome was not established by this reset.

The scoped Safeharbor POST also recorded temporary `ticket_presence` rows changing from
8 to 5, consistent with the stock ticket-delete cascade. Live foreign-key metadata and
runtime source hashes qualified that explanation. Individual removed presence keys were
not captured in the baseline and were not reconstructed. The 11 canonical receipt effects
remain separate from that documented transient metadata effect. Browser observation
times and database audit times retain their distinct clock bases; no offset was invented.

Preview requires `--tenant`, `--user`, `--sessions` (explicit comma-separated IDs),
`--failures`, `--svc-ids`, `--svc-cutoff` and `--authorization`. The active administrator
must belong to tenant slug `8west`. It returns a SELECT-only manifest plus its canonical
`manifest_sha256`. Save only the `manifest` object to a protected JSON file. The hash
covers canonical JSON (recursive sorted object keys), not whitespace of that file.
Preview never contacts Safeharbor or sends a retained request.

Apply additionally requires `--manifest`, `--manifest-sha256`, `--receipt`,
`--receipt-sha256` (SHA-256 of the exact receipt file bytes) and
`--confirm="RESET EXACT WESTY HANDOFFS"`. Identity and authorization options must match
the manifest. Keep these files outside web roots and retain their reviewed hashes.
The receipt is an operator-issued **completed deletion receipt**, not a simulated signed
absence response. `schema=westy-ticket-reset-safeharbor-v1` requires event, scope
`safeharbor_ticket_delete`, stage `ticket_delete_verified_intake_held`, tenant ID/slug,
actual `actor_user_id` and owner/admin `actor_role`, canonical `authorization_ref`,
`scope_choice_ref`, actual stock 32-hex run key and `captured_at_utc`. It requires
`completed`, `stock_delete_done` and `protected_invariants_match` true, zero unresolved
execution outcomes, matching immutable audit/run/actor proof and Safeharbor intake held.
Neither restored intake nor a completed Milepost reset is a prerequisite for this receipt.
Source/runtime commit identities and the full 15 retained workflow mappings are mandatory.
Protected-invariant, preflight, final-baseline, workflow-map, Milepost pre-reset inventory,
quiescence, recovery and scoped POST references each use `{path,sha256}`. The two window
lock/writer-hold references use the same exact shape. These bind artifact file bytes;
the validator does not read referenced files. The lead independently reviews that evidence.
Pre-reset references contain no Safeharbor receipt hash, avoiding a circular prerequisite.

Deleted/retained arrays must be ascending unique integers with counts 2,929 and 18.
The validator pins their compact JSON hashes respectively to
`ff47076a38d14d92dc0e209a82f91079c4aec420d128a2b2126c80b4cc04b492` and
`ababa2791bf29aeb0c2bfb9c79030dadde95df4748da0807827b7e6a6e90b09e`.
The retained set is 141, 433, 434, 614, 618, 768, 769, 781, 787, 788, 796, 800, 802,
811, 812, 814, 819, 821. Each selected workflow matches exactly one `old_six` entry:
`session_id`, `workflow_key`, `original_event_key`, `pending_sha256_mp_attested`,
`old_ticket_id` in the deleted set, and zero `workflow_rows_after`,
`original_receipt_rows_after`, `old_ticket_rows_after`. The entry carries its actual
`evidence_kind` and `captured_at_utc`. These are owner-attested post-deletion database
facts. A generic HTTP 409 is not absence.

Under existing queue/session named locks and the active-tenant transaction, apply rechecks
current administrator, exact manifest, terminal sessions and queue history. Probes, repair
attempts, approvals or execution leases on a selected session require separate review;
none is deleted to make a workflow eligible. Unrelated UNKNOWN job 4446 is not a reset target.
Complete original workflow and affected outbox rows are archived as ordered base64 chunks
through `mp_audit_write`, each below its 512-character limit. A header binds archive,
manifest, receipt and authorization. The operator reassembles and verifies this archive
inside the same transaction before removing only the selected active workflow ledger rows.
Archive bytes are protected audit evidence and are never emitted in operator receipts.
Session workflow keys, reports, states, timestamps and queue items are untouched. Their
existing missing-workflow guard prevents old sessions from falling back to legacy execution.
Saved `?session=` pages and API snapshots use a verified archive projection for reset
sessions, showing the original error/aborted state with a reset handoff and read-only
history. Normal live-ledger action responses still reconcile/escalate their ticket;
the execution lookup never substitutes archived rows for an active workflow.
Releasing the old unique alert claim allows a new session and workflow for the same alert,
subject to all ordinary permission, Stop, readiness and command rules.

Provider failures retain payload/UUID/attempt count and receive only `dead_lettered_at`
and `last_error=operator_ticket_reset`. Selected service events receive only that error
marker; both dispatcher selection and locked recheck skip it, including with nullable
original errors. New events beyond the exact selection/cutoff remain normal. No identity
or customer-sync outbox is touched. Before COMMIT, a successful rollback is reported as
acknowledged rollback. Once COMMIT has been requested, a lost acknowledgement is **unknown**,
even if a later connection shows that the database committed. The CLI uses exit 2 for
unknown and exit 3 if commit was acknowledged but output failed. Keep intake held and
reconcile the exact same manifest and receipt on a fresh connection; never generate a
replacement manifest or replay retained requests to resolve uncertainty. A known committed
result remains truthful if lock release fails: `lock_release_confirmed=false` requires
release-owner cleanup before restoring intake. Exact reconciliation verifies the archive
and current selected state and returns already applied without duplicating evidence.

Use the existing accepted recovery material; no new PRE dump is requested. Keep intake and
old producers quiesced across Safeharbor deletion and Milepost apply, take scoped POST
receipts, then restore prior approved operation. Code rollback must retain the service
marker exclusions or keep service dispatch quiesced: older source does not recognize that
marker. Never restore active old workflow claims automatically or replay archived requests.
