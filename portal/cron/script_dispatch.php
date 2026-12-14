<?php
/**
 * Milepost — Phase 4 (Automation), increment 2: scheduled-script dispatcher (CLI-only, every 1 min).
 *
 * Fires each enabled, DUE script_schedule → enqueues one job per in-scope agent from the APPROVED, LOCKED
 * script snapshot (mp_enqueue_locked_script, created_by NULL = system) and claims last_run_at, all inside one
 * transactional approval context per schedule (Phase 4A.4), so the exact approved revision is the one
 * dispatched. Reuses the existing agent job pipeline — no agent change. The manual "Run saved script" path
 * (script_run_on_agent) is separate and unchanged.
 *
 * cPanel cron (every minute):
 *   * * * * * /usr/local/bin/php /home/<acct>/public_html/8westit/webapp/portal/cron/script_dispatch.php >/dev/null 2>&1
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Forbidden: this maintenance script is CLI-only.\n");
}

$mpHeartbeat = null;
if (is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('script_dispatch', 1020);
}

require_once __DIR__ . '/../lib/scripts.php';
// Phase 7 / Slice B: the per-tenant loop (mp_active_tenants / tenant_scope / tenant_query) lives in
// tenancy.php, which this driver's require chain (scripts.php → bootstrap.php) does NOT pull in —
// unlike alerts.php's chain. Tolerant for the hermetic containment fixture, which copies a lib
// subset and whose unreachable-DB config stops execution at the database connect, before any tenancy function is
// reached. Production always ships tenancy.php. (Slice B shipped without this line; caught within
// one cron tick by the deploy's execution verification — internal_error=1 — because the fixture's
// connect failure had masked the undefined function.)
$mpTenancyLib = __DIR__ . '/../lib/tenancy.php';
if (is_file($mpTenancyLib)) require_once $mpTenancyLib;
// Phase 4A.4 — version-bound approval library (defense-in-depth for autonomous dispatch). Loaded with an
// is_file() guard so the hermetic containment tests, which copy this dispatcher WITHOUT the approval
// library, do not fail at include time; when it is absent every due schedule fails closed below.
$mpApprovalLib = __DIR__ . '/../lib/automation_approval.php';
if (is_file($mpApprovalLib)) require_once $mpApprovalLib;

$line  = static function (string $s): void { fwrite(STDOUT, '[' . gmdate('Y-m-d H:i:s') . "Z] $s\n"); };

// Phase 4A.2 MASTER GATE — scheduled dispatch is DEFAULT OFF and fails closed (missing/malformed/false all
// mean off). While it is off this dispatcher does NOTHING: it opens no database connection, queries no
// schedule, claims no row, stamps no last_run_at, and enqueues no job — even for a schedule marked On.
// Turning it on is a release requiring Mary + Frankie approval, not a Phase 4A sign-off.
if (!scheduled_scripts_enabled()) {
    $line('scheduled scripts are OFF (automation.scheduled_enabled) — no dispatch, no database access.');
    $mpHeartbeat?->finish(0); exit(0);
}

// SAFE AGGREGATE OUTPUT ONLY (Phase 4A.4 C6): bounded reason counts — never a name, id, agent id, rule key,
// fingerprint, note, payload, SQL/PDO error, or stack trace.
$counts = ['fired' => 0, 'approval_blocked' => 0, 'stale' => 0, 'missing_reference' => 0,
           'storage_unavailable' => 0, 'malformed' => 0, 'skipped' => 0, 'recipe_not_allowed' => 0, 'internal_error' => 0, 'held_devices' => 0,
           'offline_devices' => 0, 'expired_unpicked' => 0, 'unsent_refused' => 0];
$bump = static function (string $r) use (&$counts): void { if (!array_key_exists($r, $counts)) $r = 'internal_error'; $counts[$r]++; };
$hadError = false;

try {
    $pdo   = db();
    $nowTs = strtotime(gmdate('Y-m-d H:i:s') . ' UTC');
    // Phase 7 / Slice B: dispatch runs once per ACTIVE tenant, bound via tenant_scope(). The list
    // read and runnable targets are bounded to that tenant, including for a `global` schedule.
    $tenantRun = mp_run_active_tenants($pdo, function () use ($pdo, $nowTs, $bump, &$counts, &$hadError): void {
    $countedHeld = [];
    $offline = [];
    require_once __DIR__ . '/../lib/repair_execution.php';
    try {
        schedule_expire_unpicked_jobs($pdo, onExpired: static function (int $count) use (&$counts): void {
            $counts['expired_unpicked'] += $count;
        });
    } catch (Throwable $e) {
        // Each earlier device committed independently. Report the failure and continue with due schedules.
        $bump('internal_error');
        $hadError = true;
    }
    try {
        $unsent = repair_execution_unsent_tick($pdo);
        $counts['unsent_refused'] += $unsent['refused'];
        $counts['internal_error'] += $unsent['errors'];
        if ($unsent['errors']) $hadError = true;
    } catch (Throwable $e) {
        $bump('internal_error');
        $hadError = true;
    }
    // The list read is only a cheap pre-filter; the authoritative subject is re-fetched and LOCKED per schedule.
    $scheds = tenant_query($pdo, 'SELECT * FROM script_schedules WHERE is_enabled=1 AND tenant_id = ? ORDER BY id', [tenant_require()])->fetchAll();

    foreach ($scheds as $listRow) {
        if (!schedule_is_due($listRow, $nowTs)) continue;                 // cheap pre-filter (list row, non-authoritative)
        if (!function_exists('automation_approval_guarded')) { $bump('storage_unavailable'); continue; }

        // Phase 4A.4 ATOMICITY — one transactionally-stable approval context per due schedule. It re-fetches
        // and LOCKS the current schedule + referenced script + decisions, confirms BOTH approved UNDER LOCK,
        // and runs the claim + dispatch INSIDE the same transaction so the exact approved revision is the one
        // dispatched. On any refusal or failure the whole transaction rolls back — NO last_run_at claim, NO
        // job, NO run_count. The claim, all jobs, and run_count updates commit together.
        $held = [];
        $res = automation_approval_guarded('schedule', (int)$listRow['id'], static function (array $ctx) use ($nowTs, &$held, &$offline): array {
            $pdo = $ctx['pdo'];
            $s   = $ctx['subject'];                                       // locked current row
            $scheduleId = (int)$s['id'];
            if (empty($s['is_enabled']))      return ['ok' => false, 'reason' => 'skipped'];             // no longer enabled
            if (!scheduled_scripts_enabled()) return ['ok' => false, 'reason' => 'storage_unavailable']; // master gate flipped off
            if (!schedule_is_due($s, $nowTs)) return ['ok' => false, 'reason' => 'skipped'];             // no longer due (edited)
            $pre = mp_enqueue_precheck($ctx['script']);
            if (!$pre['ok']) return $pre;
            // Resolve the current in-scope, non-archived targets from the LOCKED schedule row BEFORE claiming.
            // A zero-target schedule must NOT claim last_run_at and must NOT be counted as fired: return skipped
            // so the whole transaction rolls back (no claim, no job, no run_count, last_run_at unchanged).
            // The targets are bounded to the workspace that owns the locked schedule row.
            $agents = schedule_scope_agents((string)$s['scope_type'], $s['scope_id'] !== null ? (int)$s['scope_id'] : null, (int)$s['tenant_id']);
            $agents = schedule_runnable_agents($pdo, $agents, $ctx['script'], $lastSeen);
            if (!$agents) return ['ok' => false, 'reason' => 'skipped'];                                   // no targets → nothing fires
            require_once __DIR__ . '/../lib/westy_recipe_allow.php';
            $agents = array_filter($agents, static fn(int $id): bool => !westy_recipe_allow_skip($pdo, $id, $ctx['script']['body']));
            if (!$agents) return ['ok'=>false, 'reason'=>'recipe_not_allowed'];
            require_once __DIR__ . '/../lib/alerts.php';
            foreach ($agents as $key => $id) {
                $hold = repair_execution_expired_hold($pdo, (int)$id);
                if ($hold !== null) {
                    $held[$id] = $hold['job_id'];
                    unset($agents[$key]);
                }
            }
            if (!$agents) return ['ok' => false, 'reason' => 'skipped'];
            $queue = westy_queue_active($pdo);
            if ($queue !== null) {
                $caseAgent = westy_queue_print_verify_agent($pdo, $queue, null);
                if ($caseAgent === null) return ['ok' => false, 'reason' => 'skipped'];
                if (in_array($caseAgent, $agents, true) && ($ctx['script']['language'] !== 'powershell'
                    || westy_queue_print_verify_agent($pdo, $queue, (string)$ctx['script']['body']) !== $caseAgent)) {
                    $agents = array_diff($agents, [$caseAgent]);
                }
            }
            $agents = array_filter($agents, static fn(int $id): bool =>
                ($queue === null && !repair_execution_required($pdo, $id)) || !repair_execution_schedule_busy($pdo, $id));
            if (!$agents) return ['ok' => false, 'reason' => 'skipped'];
            foreach ($agents as $key => $id) {
                if (alert_agent_offline($id, $lastSeen[$id], $nowTs)) {
                    $offline[$id] = true;
                    unset($agents[$key]);
                }
            }
            if ($agents) $agents = array_diff($agents, schedule_waiting_agents($pdo, $scheduleId));
            if (!$agents) return ['ok' => false, 'reason' => 'skipped'];
            // Claim last_run_at atomically INSIDE the transaction (row already held FOR UPDATE).
            $now  = gmdate('Y-m-d H:i:s', $nowTs);
            $prev = $s['last_run_at'];
            if ($prev === null) { $claim = tenant_prepare($pdo, 'UPDATE script_schedules SET last_run_at=? WHERE id=? AND last_run_at IS NULL AND tenant_id=?'); $claim->execute([$now, (int)$s['id'], tenant_require()]); }
            else                { $claim = tenant_prepare($pdo, 'UPDATE script_schedules SET last_run_at=? WHERE id=? AND last_run_at=? AND tenant_id=?');       $claim->execute([$now, (int)$s['id'], $prev, tenant_require()]); }
            if ($claim->rowCount() !== 1)     return ['ok' => false, 'reason' => 'skipped'];             // claimed by another tick
            // Attribution supports script-signal alerts. Only a pre-migration missing table is optional.
            $link = null;
            try {
                $link = $pdo->prepare('INSERT INTO script_dispatch_links (job_id, schedule_id, script_id, agent_id) VALUES (?,?,?,?)');
            } catch (PDOException $e) {
                if (($e->errorInfo[1] ?? null) !== 1146) throw $e;
            }
            // Dispatch to every target using the LOCKED script snapshot (no refetch), all inside this txn, and
            // COUNT the confirmed successful enqueues. Every enqueue must SUCCEED: a non-runnable locked snapshot
            // or any insert/run-count failure returns a failed protected result, so automation_approval_guarded
            // rolls the ENTIRE transaction back — the last_run_at claim, every job already inserted this tick, and
            // every run_count increment. Atomic all-or-nothing for a multi-agent schedule; the schedule is
            // reported fired ONLY when at least one autonomous job was actually created.
            $made = 0;
            foreach ($agents as $aid) {
                $enq = mp_enqueue_locked_script($ctx['pdo'], $ctx['script'], (int)$aid, ['kind'=>'schedule','subject_id'=>(int)$s['id'],'fingerprint'=>mp_locked_fingerprint('schedule',$s,$ctx['script'])]);
                if (empty($enq['ok'])) return ['ok' => false, 'reason' => (in_array($enq['reason'] ?? '', ['malformed','recipe_not_allowed'], true) ? $enq['reason'] : 'internal_error')];
                if ($link !== null) {
                    $link->execute([(int)$enq['job_id'], (int)$s['id'], (int)$ctx['script']['id'], (int)$aid]);
                } else {
                    // Before dispatch links are installed the poll still needs durable schedule provenance.
                    mp_audit_write($pdo, tenant_require(), null, (int)$aid, 'unattended_script_queued', 'job='.(int)$enq['job_id'].' schedule='.(int)$s['id'], '', true);
                }
                $made++;
            }
            if ($made < 1) return ['ok' => false, 'reason' => 'skipped'];                                  // no job created → never fired
            return ['ok' => true, 'reason' => 'fired'];
        }, true); // Tenant lock first, in the same order as cleanup Stop writes and job creation.
        $bump(!empty($res['ok']) ? 'fired' : (string)($res['reason'] ?? 'internal_error'));
        foreach ($held as $id => $job) {
            if (!isset($countedHeld[$id])) {
                $bump('held_devices');
                $countedHeld[$id] = true;
            }
            $detail = 'source=schedule schedule='.(int)$listRow['id'].' job='.$job;
            $tenantId = tenant_require();
            try {
                mp_active_tenant_write($pdo, $tenantId, static function () use ($pdo, $tenantId, $id, $detail): void {
                    $seen = $pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='execution_held'
                        AND detail=? AND created_at>=UTC_TIMESTAMP()-INTERVAL 24 HOUR LIMIT 1");
                    $seen->execute([$tenantId, $id, $detail]);
                    if ($seen->fetchColumn() === false) {
                        mp_audit_write($pdo, $tenantId, null, (int)$id, 'execution_held', $detail, '', true);
                    }
                });
            } catch (Throwable $e) { $bump('internal_error'); }
        }
    }
    $counts['offline_devices'] += count($offline);
    });
    if ($tenantRun['exit_code'] !== 0) {
        $counts['internal_error'] += $tenantRun['failed'];
        $hadError = true;
    }
} catch (Throwable $e) {
    $bump('internal_error');   // safe aggregate only — no driver/PDO message or stack trace is ever printed
    $hadError = true;
}

$parts = [];
foreach ($counts as $k => $v) { if ($v > 0) $parts[] = $k . '=' . $v; }
$line('done. ' . ($parts ? implode(', ', $parts) : 'nothing due'));
$mpHeartbeat?->finish($hadError ? 1 : 0); exit($hadError ? 1 : 0);   // a top-level failure (e.g. DB unreachable) exits non-zero, without leaking details
