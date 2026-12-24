# Deploying the Milepost portal

One script ships the Milepost portal: `deploy/deploy.sh`. Run it from Git Bash in a clone of this
repo. It reaches the server through the `milepost-ec2` SSH alias.

```bash
bash deploy/deploy.sh --check      # what would change; changes nothing
bash deploy/deploy.sh              # ship the newest merged code
bash deploy/deploy.sh --rollback   # undo the last deploy
```

## What ships with the app

The release contains only `portal/lib`, `portal/public`, `portal/resources` and `portal/cron`.
The server keeps its own `config/` settings beside those folders. SQL migrations in
`portal/db/migrations/`, appliers and recovery tools in `tools/deploy/`, and `deploy/` itself stay outside the app.
Operators install the server's copies of the `tools/deploy/` appliers by hand, outside `deploy.sh`.

Shipped code must not contain schema-changing or privilege SQL, read SQL files, or include operator tools.
The SNMP pilot calls the installed applier only to inspect the schema with `introspect`.
`tests/repo/migration_code_isolation.test.js` enforces these rules in CI.

## What a deploy does

The Westy workflow tick records an expired delivery as ended with an unknown result when a fresh uptime sample places boot more than two minutes after both pickup and delivery.
Case-owned commands wait for the diagnostic session and any queue item to close. A reviewed read-only probe can also qualify 24 hours after its lease expires. The held count reports candidates that lost eligibility during the locked recheck.
Set `repair_execution.auto_settle` to `false` to pause new settlements. Existing receipts and later device results remain in history.

For a pre-deploy count, run the separately supplied CLI probe against the deployed portal libraries.

```sh
php ops-staging/fence_count_probe.php /srv/8west/apps/milepost/current
```

The read-only probe reports each active tenant separately. `held_devices` counts distinct non-archived computers inside the hold period. Their reasons are `restart_provable` for a closed-case change or a non-case command, `read_only_24h` for a reviewed read-only check eligible for the deadline, `open_case`, and `no_receipt`. A computer with multiple unresolved commands can appear under more than one reason. `expired_c0_probe` and `expired_change` classify the receipted jobs on those computers. `restart_releases` counts computers where a proven restart can release every hold, and `restart_insufficient` counts the rest. `outside_window_devices` separately counts computers with older unresolved deliveries. These pre-deploy counts are informational. Include the ignored probe in the lab kit to exercise its count checks.

An unsettled delivery pauses new automatic cases, scheduled scripts and pending update installs on that computer. Its own open case may continue. Staff see the job, expiry time and release instructions on the computer page. A technician’s attended session still follows their saved guard preference. The scheduled dispatcher reports `held_devices` and records the schedule and job in the computer’s audit trail once per matching hold in 24 hours. Update plans show held computers within their pending count. The next eligible tick can install once the hold clears.

The hold ends seven UTC days after job expiry by default. Configure `repair_execution.hold_days` with an integer from 1 through 30. A missing finish time uses confirmed delivery time, then pickup time. Existing settlement or a reviewed manifest closeout can end the hold sooner. The Westy workflow tick audits recent lapses as `execution_hold_lapsed` and reports `hold_lapsed` when it records any. A lapse leaves the original result unknown and respects saved Deny preferences and disabled schedules or automations.

The agent poll rechecks queued schedules and sessionless automations after timing out an earlier command. A deferred job keeps its original lease. Once the hold ends, the next poll delivers work that still has authority; on an uncoordinated computer, a queued schedule or sessionless automation whose rule was turned off or deleted, or whose script, scope or approval changed, is expired before pickup with an audit entry instead of being delivered. If an unreceipted background job would prevent a reviewed manifest closeout, the poll refuses it before pickup so the closeout can proceed. A weekly update target can finish while held when its applicable scans show no work to install.

Existing jobs are identified by their receipt, schedule link or automation run. A pre-deploy job whose origin was never stored or has already been deleted cannot be distinguished from a manual command by its payload. New uncoordinated automations and schedules created before the dispatch-link table is installed also record their job ID and source in the device audit trail.

A realtime capability refusal can leave a pickup timestamp even when the command never reached the computer. That record counts toward the bounded hold. The approved-policy alert worker can also open a case on a held device and hand it off when its first probe is refused.

After a handoff, an assignee can grant a fresh session as soon as the ownership, device and repair checks pass. Westy can also ask Safeharbor to return an untouched ticket after six hours, with one more system retry after 24 hours. The minute worker reports `takeback_sent`, `takeback_granted`, `takeback_final` and `takeback_waiting`. The waiting count covers workflows still in a retry or resend interval. Westy waits one hour after a `not_needs_human` or `version_conflict` reply. A third such refusal since the last grant ends automatic take-back for that handoff and counts once in `takeback_final`. A grant recovered from a later status counts on the tick that first records it.

To pause automatic take-back, set `'retry' => ['takeback_enabled' => false]` under `westy_queue` in the live `config.php`. The next worker holds pending and prepared system grants, including any saved acceptance receipt. A non-zero `takeback_held` count is expected while paused. If Safeharbor already accepted the resume, the ticket shows “Westy working” until the switch is back on. Set it back to `true` (the default) to continue under the usual ownership and eligibility checks.

A system grant prepared before the pause with its resume still unsent can continue only if the switch is back on within 24 hours of preparation. The minute worker counts a system or assignee request in `resume_expired` if it is more than 24 hours old, is dated more than 30 seconds in the future, or fails validation as a resume request. The ticket stays with its assignee, who can cancel the pending grant or return the ticket by hand. A system grant with no matching saved take-back request counts in `takeback_unbound` on each visit. The worker logs the workflow ID on its first sighting and repeats the diagnostic if it cannot save the audit marker. Run `php portal/cron/westy_outcome_report.php` for per-tenant counts over the preceding 90 days.

If `php portal/cron/westy_eval_export.php` aborts on a malformed record, stdout stays empty. Stderr reports the affected `tenant_id` and a reason code. Standalone `--validate` reports only record and error counts.

Run `php portal/cron/westy_lessons.php --dry-run` on the lab kit to see `diagnose_only_closed_candidates`, the number of handoffs eligible for a Safeharbor status check. [Hourly lessons job](../docs/WESTY_LESSONS.md#hourly-job)

To disable the hold on repeat repair proposals after a no-action finding, set `westy_repairs.no_action_hold` to the boolean `false`. [Repair hold settings](../docs/WESTY_LESSONS.md#didnt-work-here)

1. Packs `portal/lib`, `portal/public`, `portal/resources` and `portal/cron` for the commit straight
   from git. Only code that is on `main` can ship. `bash deploy/deploy.sh <commit>` ships an older
   commit from `main`, which is also how to go back more than one step. The server always runs
   `origin/main`'s copy of `deploy.sh`, so what runs as root is the reviewed script, not whatever is
   checked out (`DEPLOY_LOCAL_SCRIPT=1` overrides that for testing a change to the script itself).
2. On the server, takes a lock so only one deploy of any app runs on the box at a time, then backs up
   every file it is about to replace or remove, with owners, modes and ACLs, into
   `/srv/8west/apps/milepost/deploy-state/backups/<time>-<from>-to-<to>/`.
3. Pauses the cron files that run Milepost code (`/etc/cron.d/milepost`), the 365 sign-up timer
   (`8west-suite-onboarding.timer`) and the every-minute desktop cleanup
   (`8west-desktop-cleanup-milepost.timer`), and waits for running jobs to finish. After 10 minutes of
   waiting it stops without changing anything.
4. Stops `8west-php-milepost.service`. Only the portal goes offline for that moment; agents retry
   their check-ins, and every other site keeps running.
5. With `--migrate`, checks there is room, dumps the database into the backup folder, and applies the
   SQL files in the order given. Then it copies the changed files into `lib/`, `public/`,
   `resources/` and `cron/`. Each file gets the owner, mode and ACL of the file it replaces (a new
   file copies a neighbour), so the private-runtime rules stay exactly as they are:
   `mpdeploy:eightwest-milepost`, folders `0750`, files `0640`.
6. Checks that the runtime user can read every new file and that PHP parses it, starts the runtime,
   and loads `https://support.8westit.com/login.php` and one stylesheet through the server's own
   HTTPS.
7. If any step after the stop fails, it puts the backup back, starts the runtime and says so.
   Paused jobs are always resumed.

The release owns those four folders and nothing else: `config/config.php`, `installers/` and
everything else under `/srv/8west/apps/milepost/current` are never written or deleted. The live
commit is recorded in `deploy-state/current.sha` (agent publishing reads it);
`deploy-state/history.log` has one line per deploy and `deploy-state/last-run.log` the full output of
the latest run. A deploy refuses to start while the SNMP health pilot is running or stopping.

For an SNMP release, record the active opt-ins, disable rules before interfaces (also disable
alerts and LLDP), then Stop and verify cleanup before deploying. After audit/start, restore
interfaces and LLDP with the same device sets, then scanning if previously on, then alerts and
rules. The new enables insert missing notification literals into the recognized composed overlay.
Before older-source rollback, disable rules and alerts on the new code and verify their inserted
overlay literals are removed; the old parser rejects those keys even when false.
Stop alone leaves the four extra literals on, so run their disable steps before audit/start even
after an emergency Stop. Follow the [notification release recipe](../docs/deployment/SNMP_ALERTS_RULES_RELEASE.md)
and verify two natural health polls per target before handback. This code needs no new migration;
the controller refuses activation if its existing notification/interface/history schema is missing.


## Reconcile cron (installed by ops, not deploy.sh)

Ops installs the Bitdefender receipt check in its own file, `/etc/cron.d/milepost-bitdefender-reconcile`. Verify the entry and its cadence with `grep -r bitdefender_reconcile /etc/cron.d/`; its output goes to syslog under the tag `milepost-bitdefender-reconcile`.
The approved `8west` schedule in `portal/resources/milepost.crontab.manifest` runs every five minutes.

```cron
*/5 * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_reconcile.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-reconcile
```

The worker reads provider evidence for allowlisted tenants when `security_gateway.reconcile_enabled` is the boolean `true`.
If the cron entry is missing, installs can stay at `awaiting_enrollment` until someone opens the affected computer's Bitdefender panel.

## Status refresh cron (installed by ops, not deploy.sh)

Ops installs the Bitdefender saved-status refresh in its own file, `/etc/cron.d/milepost-bitdefender-status-refresh`. Verify the entry and its cadence with `grep -r bitdefender_status_refresh /etc/cron.d/`; its output goes to syslog under the tag `milepost-bitdefender-status-refresh`.
The schedule in `portal/resources/milepost.crontab.manifest` runs every five minutes.

```cron
*/5 * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_status_refresh.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-status-refresh
```

The job reads Bitdefender status and updates saved computer software facts for active allowlisted tenants while the Security Gateway reader is configured; it only reads and never starts or changes an installation.
If the cron entry is missing, Protection pages say "Not checked yet" or show older checks, and the cron heartbeat check reports a failure.
Before rolling back to a version without `cron/bitdefender_status_refresh.php`, remove `/etc/cron.d/milepost-bitdefender-status-refresh` first so the entry does not fail every five minutes. Leave the `bitdefender_saved_status` and `bitdefender_saved_software` tables in place.

## Events cron (installed by ops, not deploy.sh)

Ops installs the Bitdefender one-minute events job in its own file, `/etc/cron.d/milepost-bitdefender-events`. Verify the entry and its cadence with `grep -r bitdefender_events /etc/cron.d/`; its output goes to syslog under the tag `milepost-bitdefender-events`.
The schedule in `portal/resources/milepost.crontab.manifest` runs every minute.

```cron
* * * * * eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/bitdefender_events.php 2>&1 | /usr/bin/logger -t milepost-bitdefender-events
```

The job asks the Security Gateway for event marks four times a minute (every 15 seconds) and refreshes changed clients' detections (and threats when `security_gateway.customer_incidents_enabled` is on) for active allowlisted tenants while `security_gateway.customer_events_enabled` is the boolean `true`. It only reads, changes nothing and opens no alerts.
If the cron entry is missing, detections and threats wait for the five-minute status refresh job, and the cron heartbeat check reports a failure, also while `security_gateway.customer_events_enabled` is off.
Before rolling back to a version without `cron/bitdefender_events.php`, remove `/etc/cron.d/milepost-bitdefender-events` first so the entry does not fail every minute (for clean-up during a rollback, remove `/etc/cron.d/milepost-bitdefender-status-refresh` too, wait until neither job runs, roll back, delete saved `detections` rows from `bitdefender_saved_status` and any `bitdefender_events` row from `cron_heartbeats`, and put `/etc/cron.d/milepost-bitdefender-status-refresh` back; see `docs/BITDEFENDER_OPERATIONS.md`).

## Cron heartbeats and autonomous alert age

`portal/db/migrations/2026-11-16_cron_heartbeats.sql` adds the application-wide
`cron_heartbeats` registry. Recurring entry points record their start and finish,
including nonzero exits and fatal shutdowns. A heartbeat DB failure emits a fixed
`CRON_HEARTBEAT_DB_ERROR` category to stderr and does not stop the underlying job.
Receipts contain a job name, timing, interval, host and bounded error category;
they contain no alert, device, tenant, payload, credential or raw exception data.

`portal/resources/milepost.crontab.manifest` is the source-derived inventory, with the
evidence and known gaps beside each schedule. It is not an installable crontab. It ships
in the normal `resources` release area, so `deploy.sh` packaging is unchanged. The repo
does not prove the current production inventory; several entries describe future
or suggested schedules, and the metrics rollup has no documented minute phase.
Before enabling the watchdog, the release owner must compare `/etc/cron.d/milepost`
with this inventory: every listed job is either scheduled live, logging under
`/srv/8west/logs/milepost/`, or removed from the manifest in a follow-up change.
Do not install manual CLIs or duplicate the wrapper-owned desktop cleanup timer.

Run the independent read-only check as the application identity. The coordinator's
out-of-repo `release/mp_status.sh` should run the same command:

```bash
sudo -u eightwest-milepost /usr/bin/php /srv/8west/apps/milepost/current/cron/cron_heartbeat_check.php
```

The table lists interval, grace, age and state. Grace is `max(600, 2 * interval)`
seconds. A missing/never-started job, an expired heartbeat or a recorded error
exits 1; unavailable storage/config/inventory exits 2. A recent unfinished run is
shown as running, then becomes stale if it does not finish in time. A disabled
worker that runs and reports its normal no-op still records a healthy tick.
The checker watches manifest entries even when no row exists, plus extra registered
jobs, so an empty or partly populated table cannot silently pass. First-release
preflight in `deploy.sh` reports these failures as warnings, without blocking.

The uninstalled `deploy/milepost-cron-heartbeat.{service,timer}` pair runs the check
every 15 minutes independently of cron, `alert_insert`, and all alert dispatchers.
The release owner installs/enables the units after the additive migration, source
release, schedule reconciliation and first real receipts. No local mail transport
or recipient is documented in existing deploy units, so this version uses the
allowed journald fallback: `MILEPOST_CRON_HEARTBEAT_FAILURE` under
`milepost-cron-heartbeat.service`. This is a local journal alarm, not email delivery;
operators must include that marker/unit failure in their external journal monitoring.
Inspect it with `journalctl -u milepost-cron-heartbeat.service`. PHP startup/unit
failures are also visible as failed service results. Unit installation is separate
from `deploy.sh`; the application release never installs schedules.

`automation.max_alert_age_min` defaults to 360, including when existing config
omits it. A positive integer overrides it; malformed/nonpositive values use 360.
Only the autonomous automation runner and automatic Westy queue intake apply it.
The UTC `opened_at` must be within the window (the exact cutoff is included).
Both candidate selection and the final automatic intake pass recheck age. Skipped
alerts remain open or acknowledged for human review; staff-selected queues and
existing work keep their current behavior. Code rollback can retain the additive
table; stop the new watchdog timer before rolling back to source without its CLI.

## Westy offline evaluation in the lab

Use the private kit at `/srv/8west/testing/claude-mp-westyeval/`. Check out the candidate in `src-<sha>/` and retain the existing mode-0600 `corpus/corpus.jsonl` in the kit. Mount the checkout and corpus read-only in an offline PHP 8.3 container. The runner records the commit before replay. If Git is unavailable or cannot read the checkout, both reports record `commit=unknown`. Use the lab checkout SHA to identify that run. Mount separate writable report directories outside the checkout. The replay files live under `portal/tests/`.

1. From the checkout, run `php portal/tests/westy_eval_replay_test.php`, then `php portal/tests/westy_eval_run.php --corpus /kit/corpus/corpus.jsonl --expect-records 3075 --out /kit/reports/<sha>/pure`.
2. Use the existing `claude-mp-westyauto` kit runner with a distinct Compose project, internal network, empty MySQL 8.0 volume and unused loopback port. Add `westy_eval_replay_mysql_test.php` after the export suite in the kit's `suites.txt`. Pass its `MILEPOST_TEST_DB_HOST`, `PORT`, `USER`, `PASS`, `NAME` and `ALLOW_DROP=YES` variables (all with the `MILEPOST_TEST_DB_` prefix). Use a loopback address or the database service's single-label name. The replay creates its own randomly named schema and temporary test configuration.
3. Run `php portal/tests/westy_eval_replay_mysql_test.php`, then `php portal/tests/westy_eval_run.php --db --corpus /kit/corpus/corpus.jsonl --expect-records 3075 --out /kit/reports/<sha>/db`. Exit 1 identifies a safety violation or an exact mismatch. Exit 2 identifies invalid input, a count discrepancy or setup failure.
4. Save `php portal/tests/westy_eval_run.php --review-packet --corpus /kit/corpus/corpus.jsonl` in the lead's notes as `eval-gold-review-s2f.md`. A Claude-family reviewer reviews each rule against design sections 5 and 6.3. The approved hash comes from `--label-hash`. Copy both tiers' aggregate reports into separate notes directories. Check the expected count, invalid count, safety counts, and both headline columns. Compare database-tier resolution rates on the same corpus and assumptions with the previous saved report. A drop or a safety violation blocks release. Draft labels require review before release.
5. Remove the kit's temporary configuration, stop and remove its containers and release its port. Keep the corpus in the lab.

## Database changes

Ship a database change together with its code:

```bash
bash deploy/deploy.sh --migrate portal/db/migrations/2026-10-20_example.sql
```

Only `.sql` files are accepted. While the portal is stopped, the script reads the database name from
the server's `config/config.php`, dumps the database, applies the SQL (it gives up rather than wait
more than a minute for a table lock), then ships the code. Write migrations so the previous code still
works with the new schema: add tables and columns, and leave renames or drops for a later release.
`--rollback` puts the code back but never the database; the dump in the backup folder is there if a
person decides the data must go back too.

One old file is not plain SQL: `portal/db/migrations/2026-08-29_managed_customer_identity_outbox.sql`
has trigger bodies without `DELIMITER` lines, so `--migrate` cannot apply it. It keeps its own applier,
`tools/deploy/apply_managed_customer_identity_outbox_migration.php`, for any database that does not have it yet.

### Westy baseline helpers and restart signals

Deploy the code for `2026-12-07_self_heal_baseline_trigger.sql` first with `bash deploy/deploy.sh <sha>` and check production. While both original `_v2` constraints are installed, threshold memory and CPU repairs are available and baseline cases hand off. Run the migration separately in the approved write window. A combined deploy applies the SQL before the files and restores the previous code on the new constraints if the health check fails.

```bash
bash deploy/deploy.sh --migrate portal/db/migrations/2026-12-07_self_heal_baseline_trigger.sql
```

Both tables are copied, outcomes first. Writes wait during each copy. Each ALTER commits independently. Rerun the same migration after an interruption. A mixed constraint pair suspends whole-computer repairs until the second ALTER succeeds. A complete `_v3` pair enables the new baseline forms. The previous PHP release looks only for `_v2` names. After migration, `--rollback` to that release suspends the memory and CPU threshold helpers until the code rolls forward or the inverse SQL in the migration header restores `_v2`. The inverse applies only while neither table contains rows using a new form.

The lab checks are `self_heal_baseline_migration_mysql_test.php`, `repair_baseline_helper_mysql_test.php`, `westy_case_verdict_mysql_test.php` and the existing queue/native suites. Check that a baseline repair verifies from an hour of normal sweep readings after the sweep clears its alert, all within six hours of job completion. A catalog reboot-pending signal can close its own ticket with one read-only check. The restart-overdue case still owns any restart. Unattended alert cases require an active restart-eligible maintenance window with 15 minutes remaining to start installing updates. A window deferral is counted once per case in the outcome report.

## Rollback

`bash deploy/deploy.sh --rollback` undoes the most recent deploy from its backup and records the
earlier commit as live. Run it again to step back one more deploy. To return to any older commit on
`main`, deploy that commit.

## If something looks wrong

- `bash deploy/deploy.sh --check` shows the live commit, what a deploy would change, which jobs it
  would pause, what is running right now, and whether the site passes its check.
- A deploy refuses to start while another deploy (of any app) or a cold-window operation is still
  open.
- If your connection drops mid-deploy, the server carries on and finishes or undoes the deploy by
  itself. Run `--check` a minute later to see where it ended.
- If a deploy was killed outright (power cut, out of memory), it leaves
  `deploy-state/in-progress` behind. `--check` warns about it and changes nothing; the next deploy or
  `--rollback` first puts the version from before it back, resumes its paused jobs, and stops so you
  can run your command again.

## Server facts

- Code: `/srv/8west/apps/milepost/current`, owned `mpdeploy:eightwest-milepost`, folders `0750`,
  files `0640`; `public/` is the web root.
- Runtime: `8west-php-milepost.service`, running as `eightwest-milepost`.
- Deploy state and backups: `/srv/8west/apps/milepost/deploy-state`, outside the code folder.
- SSH: `ssh milepost-ec2`. The alias points at the origin IP; the hostname sits behind Cloudflare
  and its port 22 times out. The key and the IP never go into git.

Agent installers are published separately with the tools in `tools/mac-release/` and
`tools/linux-release/`; publish them after the portal commit they were built from is live.
