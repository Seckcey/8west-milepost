<?php
/**
 * Milepost — Phase 3 increment 2b: patch ring-rollout driver (CLI-only, every 15 minutes).
 *
 * Drives each `running` patch_rollouts row through its ring order. Per current-ring device:
 *   pending -> installing when online with approved Windows updates or app upgrades inside a window
 *   installing -> installed for scan verification, pending for one retry, or failed
 *   installed -> verify the scans, waiting for a restart when Windows needs one
 * When the ring is complete + baked, advance to the next ring. Failures in a ring or across
 * the run can halt it. Reuses the 2a patch_install job, maintenance windows, and the patch policy.
 * PORTAL-ONLY — no agent change. Gated by config.php patch.enabled.
 *
 * cPanel cron (every 15 minutes):
 *   0,15,30,45 * * * * /usr/local/bin/php /home/<acct>/public_html/8westit/webapp/portal/cron/patch_rollout.php >/dev/null 2>&1
 */
declare(strict_types=1);
const PATCH_ROLLOUT_SCAN_TIMEOUT = 6 * 3600;
const PATCH_ROLLOUT_EVIDENCE_DELAY = 180;

$mpHeartbeat = null;
if (PHP_SAPI === 'cli' && is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('patch_rollout', 900);
}

require_once __DIR__ . '/../lib/feature_customer_scope.php';

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Forbidden: this maintenance script is CLI-only.\n");
}

require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/patch_restart_gate.php';
require_once __DIR__ . '/../lib/alerts.php';   // maintenance_active_for_agent() + mw_is_active_now()
require_once __DIR__ . '/../lib/jobs.php';     // mp_job_insert() — the canonical jobs-row mint
require_once __DIR__ . '/../lib/patch_health_gate.php';   // pure ring-promotion gate (DEFAULT OFF)

$line = static function (string $s): void { fwrite(STDOUT, '[' . gmdate('Y-m-d H:i:s') . "Z] $s\n"); };
if (!patch_enabled()) { $line('patch disabled — nothing to do.'); $mpHeartbeat?->finish(0); exit(0); }

try {
    $pdo = db();
} catch (Throwable $e) {
    $line('tenant fan-out FAILED: internal_error=1');
    $mpHeartbeat?->finish(1); exit(1);
}
$now   = gmdate('Y-m-d H:i:s');
$nowTs = strtotime($now . ' UTC');

/* Phase 7 / Slice B: rollouts advance once per ACTIVE tenant, bound via tenant_scope(). The
   driving read is bounded to that tenant's rollouts and patch_ring_agents() resolves only that
   tenant's devices, so one tenant's ring can never enroll, patch, or reboot another tenant's
   machine. One active tenant = today's rows, byte-identical. */
try {
$tenantRun = mp_run_active_tenants($pdo, function () use ($pdo, $now, $nowTs, $line): void {
        $tenantFailures = 0;
        $tenantId = tenant_require();

        // Expand due recurring templates into ordinary rollout runs. Each schedule row is locked
        // under the active-tenant lifecycle lock; the slot is re-evaluated under lock and the
        // (schedule_id, scheduled_for) unique key makes overlapping cron ticks idempotent.
        $schedSt = tenant_prepare($pdo,
            'SELECT id FROM patch_rollout_schedules WHERE tenant_id=? AND is_enabled=1',
            $tenantId
        );
        $schedSt->execute([$tenantId]);
        foreach ($schedSt->fetchAll() as $candidateSchedule) {
            try {
                mp_active_tenant_write($pdo, $tenantId,
                    static function (PDO $transactionPdo) use ($candidateSchedule, $tenantId, $nowTs): void {
                        $lock = tenant_prepare($transactionPdo,
                            'SELECT * FROM patch_rollout_schedules WHERE id=? AND tenant_id=? AND is_enabled=1 FOR UPDATE',
                            $tenantId
                        );
                        $lock->execute([(int)$candidateSchedule['id'], $tenantId]);
                        $schedule = $lock->fetch();
                        if (!is_array($schedule)) return;
                        patch_schedule_expand($transactionPdo, $schedule, $nowTs);
                    }
                );
            } catch (TenantLifecycleInvalid $e) { throw $e; }
            catch (Throwable $e) { if ($tenantFailures < 9999) $tenantFailures++; }
        }

        $rolloutsSt = tenant_prepare($pdo, "SELECT * FROM patch_rollouts WHERE status='running' AND tenant_id = ?");
        $rolloutsSt->execute([$tenantId]);
        $rollouts = $rolloutsSt->fetchAll();
        $line('running rollouts: ' . count($rollouts));
        foreach ($rollouts as $candidate) {
            $failedInstallAgents = [];
            try {
                // The initial list may be stale. Take the same active-tenant registry lock used by
                // suspend/close, then lock and re-read the exact running rollout before any target
                // mutation or job mint. Lifecycle-first refuses this tick; tick-first commits all
                // of its work before lifecycle expires the jobs, fails targets, and halts rollout.
                mp_active_tenant_write(
                    $pdo,
                    $tenantId,
                    static function (PDO $transactionPdo) use (
                        $candidate, $tenantId, $now, $nowTs, $line, &$tenantFailures, &$failedInstallAgents
                    ): void {
                        $lock = tenant_prepare(
                            $transactionPdo,
                            "SELECT * FROM patch_rollouts
                              WHERE id=? AND tenant_id=? AND status='running'
                              FOR UPDATE",
                            $tenantId
                        );
                        $lock->execute([(int)$candidate['id'], $tenantId]);
                        $rollout = $lock->fetch();
                        if (!is_array($rollout)) return;
                        // Fail the whole run before enrollment if the block list cannot be read.
                        $rollout['blocked_kbs'] = patch_tenant_stop($transactionPdo)['blocked_kbs'];
                        patch_rollout_tick(
                            $transactionPdo,
                            $rollout,
                            $now,
                            $nowTs,
                            $line,
                            $tenantFailures,
                            $failedInstallAgents
                        );
                    }
                );
                // Alert evaluation gets its own transaction. Its failure cannot roll back this tick.
                foreach (array_keys($failedInstallAgents) as $agentId) patch_alert_after_install_failure($pdo, $agentId);
            }
            catch (TenantLifecycleInvalid $e) { throw $e; }
            catch (Throwable $e) { if ($tenantFailures < 9999) $tenantFailures++; }
        }
        if ($tenantFailures > 0) {
            throw new RuntimeException('tenant work failed');
        }
});
} catch (Throwable $e) {
    $line('tenant fan-out FAILED: internal_error=1');
    $mpHeartbeat?->finish(1); exit(1);
}
if ($tenantRun['exit_code'] !== 0) {
    $line("tenant fan-out FAILED: attempted={$tenantRun['attempted']} failed={$tenantRun['failed']}");
    $mpHeartbeat?->finish($tenantRun['exit_code']); exit($tenantRun['exit_code']);
}
$line('done.');

/** Advance one locked, currently-running rollout by one tick. */
function patch_rollout_tick(PDO $pdo, array $ro, string $now, int $nowTs, callable $line, int &$tenantFailures,
                            array &$failedInstallAgents = []): void
{
    if (!$pdo->inTransaction()) {
        throw new TenantLifecycleInvalid('patch rollout tick requires an active-tenant transaction');
    }
    $roId  = (int)$ro['id'];
    $recurring = isset($ro['schedule_id']);
    $rings = json_decode((string)$ro['ring_order'], true);
    if (!is_array($rings) || !$rings) { $line("rollout $roId: no ring_order"); return; }
    $ro['is_default'] = $recurring && (bool)tenant_query($pdo,
        'SELECT is_default FROM patch_rollout_schedules WHERE tenant_id=? AND id=?', [tenant_require(), $ro['schedule_id']])->fetchColumn();

    // Initialize the current ring on first run.
    $setRing = static function (string $stage, ?string $started) use ($pdo, $roId): void {
        tenant_query($pdo, "UPDATE patch_rollouts SET current_ring=?, ring_started_at=? WHERE id=? AND tenant_id=? AND status='running'",
            [$stage, $started, $roId, tenant_require()]);
    };
    $ring = (string)$ro['current_ring'];
    if ($ring === '' || !in_array($ring, $rings, true)) {
        $ring = (string)$rings[0];
        $setRing($ring, $now);
        $ro['ring_started_at'] = $now;
    }

    // 1) Enroll this ring's devices as targets (once).
    $existing = [];
    $st = $pdo->prepare('SELECT agent_id FROM patch_rollout_targets WHERE rollout_id=? FOR UPDATE');
    $st->execute([$roId]);
    foreach ($st as $r) $existing[(int)$r['agent_id']] = true;
    foreach (patch_ring_agents($ro, $ring) as $aid) {
        if (!isset($existing[$aid])) {
            $pdo->prepare("INSERT INTO patch_rollout_targets (rollout_id, agent_id, ring, state) VALUES (?,?,?,'pending')")
                ->execute([$roId, $aid, $ring]);
        }
    }

    // 2) Only reached rings have targets. Recurring runs keep stepping unfinished computers after promotion.
    // Lock only the targets so an enrolled computer can report a heartbeat during the tick.
    $ts = tenant_query($pdo, "SELECT t.*, a.client_id FROM patch_rollout_targets t
        JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        WHERE r.tenant_id=? AND r.id=? AND (t.ring=? OR (? AND t.state IN ('pending','installing','installed')))
        FOR UPDATE OF t", [tenant_require(), $roId, $ring, (int)$recurring]);
    $blocks = [];
    $clientBlocked = static function (int $clientId) use ($pdo, $nowTs, &$blocks): ?array {
        if (!array_key_exists($clientId, $blocks)) $blocks[$clientId] = patch_client_block($pdo, $clientId, $nowTs);
        return $blocks[$clientId];
    };
    try { $latest = patch_rollout_hold_latest($pdo, $roId); }
    catch (Throwable $e) {
        patch_rollout_hold_error($pdo, $e);
        $latest = null; // Unknown history cannot establish a new episode or a release.
    }
    $stageStopped = false;
    foreach ($ts->fetchAll() as $t) {
        try {
            // A stopped stage is different from a baked stage with an offline computer.
            if ($recurring && !$stageStopped && $t['ring'] === $ring && !in_array($t['state'], ['verified','failed'], true)) {
                $stageStopped = $clientBlocked((int)$t['client_id']) !== null;
                if (!$stageStopped && !empty($ro['blocked_kbs'])) {
                    $numbers = $t['state'] === 'pending'
                        ? patch_auto_approve_kbs((int)$t['agent_id'], $ro['is_default'])
                        : patch_kb_sanitize($t['kb_list']);
                    $stageStopped = (bool)array_intersect($numbers, $ro['blocked_kbs']);
                }
            }
            patch_target_step($pdo, $ro, $t, $nowTs, $failedInstallAgents, $clientBlocked, $hold);
        } catch (PatchHoldObservationUnavailable $e) {
            patch_rollout_hold_error($pdo, $e->getPrevious() ?? $e);
            continue;
        } catch (Throwable $e) {
            if (!$pdo->inTransaction() || ($e instanceof PDOException && patch_restart_serialization_failure($e))) throw $e;
            if ($recurring && $t['ring'] === $ring) $stageStopped = true;
            if ($tenantFailures < 9999) $tenantFailures++;
            continue;
        }
        if ($latest !== null) patch_rollout_hold_observe($pdo, $ro, $t, $latest[(int)$t['agent_id']] ?? null, $hold, $now);
    }

    // 3) Check failures in each enrolled ring and across the run before advancing the baked ring.
    $cs = tenant_query($pdo, 'SELECT t.ring,t.state,COUNT(*) c FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
        WHERE r.tenant_id=? AND r.id=? GROUP BY t.ring,t.state', [tenant_require(), $roId]);
    $byRing = [];
    foreach ($cs as $r) $byRing[$r['ring']][$r['state']] = (int)$r['c'];
    $halt = patch_rollout_halt_verdict($byRing, (float)$ro['max_failure_pct']);
    if ($halt !== null) {
        tenant_query($pdo, "UPDATE patch_rollouts SET status='halted' WHERE id=? AND tenant_id=? AND status='running'", [$roId, tenant_require()]);
        $scope = $halt['scope'] === 'run' ? 'run' : "ring '{$halt['scope']}'";
        $line(sprintf('rollout %d %s HALTED: %d/%d failed (%.2f%% >= %s%%)', $roId, $scope,
            $halt['failed'], $halt['total'], $halt['pct'], $ro['max_failure_pct']));
        return;
    }
    $unfinished = 0;
    foreach ($byRing as $states) {
        $unfinished += ($states['pending'] ?? 0) + ($states['installing'] ?? 0) + ($states['installed'] ?? 0);
    }
    $by = ($byRing[$ring] ?? []) + ['verified'=>0, 'failed'=>0];
    $total = array_sum($by);
    if ($stageStopped) {
        if ($ro['ring_started_at'] !== null) $setRing($ring, null);
        return;
    }
    if ($recurring && empty($ro['ring_started_at']) && $total > 0) {
        $setRing($ring, $now);
        $ro['ring_started_at'] = $now;
    }
    $baked    = !empty($ro['ring_started_at']) && ($nowTs - strtotime($ro['ring_started_at'] . ' UTC')) >= ((int)$ro['advance_after_min'] * 60);
    if (patch_ring_may_advance($recurring, (int)$ro['advance_after_min'], $baked, $by)) {
        $idx = array_search($ring, $rings, true);
        if ($idx !== false && $idx + 1 < count($rings)) {
            // Health gate (DEFAULT OFF — absent config leaves promotion decisions unchanged):
            // HOLD the promotion while this ring's devices carry active alerts. Re-checked every
            // tick; never changes rollout state — max_failure_pct auto-halt is unchanged.
            $gcfg = mp_ring_gate_config(cfg('patch', []));
            if ($gcfg !== null) {
                $patchSettings = cfg('patch', []);
                $gateClients = mp_feature_scoped_clients($pdo, mp_feature_config_scope($patchSettings['rollout_health_gate']), tenant_require());
                // A shared rollout cannot be held on behalf of one enrolled client.
                // Existing-client activation therefore applies to client-scoped rollouts.
                if ($gateClients !== null && (($ro['scope_type'] ?? '') !== 'client'
                    || !in_array((int)($ro['scope_id'] ?? 0), $gateClients, true))) $gcfg = null;
            }
            if ($gcfg !== null && $total > 0) {
                $sv = $pdo->prepare(
                    "SELECT al.severity
                       FROM alerts al
                       JOIN patch_rollout_targets t ON t.agent_id = al.agent_id
                      WHERE t.rollout_id = ? AND t.ring = ? AND al.status IN ('open','acked')"
                );
                $sv->execute([$roId, $ring]);
                $verdict = mp_ring_gate_verdict($gcfg, array_column($sv->fetchAll(), 'severity'));
                if ($verdict['blocked']) {
                    patch_rollout_health_observe($pdo, $ro, $ring, $verdict, gmdate('Y-m-d H:i:s'));
                    $line("rollout $roId: ring '$ring' complete but promotion HELD by health gate: {$verdict['reason']}");
                    return;
                }
            }
            // Record release only when the existing advance path is actually reached. This
            // includes disabled/out-of-scope gates and empty rings; no new eligibility choice.
            patch_rollout_health_observe($pdo, $ro, $ring, ['blocked' => false, 'reason' => ''], gmdate('Y-m-d H:i:s'));
            $next = (string)$rings[$idx + 1];
            tenant_query($pdo, "UPDATE patch_rollouts SET current_ring=?, ring_started_at=? WHERE id=? AND tenant_id=? AND status='running'", [$next, $now, $roId, tenant_require()]);
            $line("rollout $roId: ring '$ring' done ({$by['verified']} ok / {$by['failed']} failed) → advance to '$next'");
        } else {
            // A recurring run finishes only after every enrolled ring has settled.
            if ($recurring && $unfinished > 0) return;
            tenant_query($pdo, "UPDATE patch_rollouts SET status='completed' WHERE id=? AND tenant_id=? AND status='running'", [$roId, tenant_require()]);
            $line("rollout $roId COMPLETED (last ring '$ring')");
        }
    }
}

function patch_target_step(PDO $pdo, array $ro, array $t, int $nowTs, array &$failedInstallAgents, callable $clientBlocked,
                           ?array &$hold = null): void
{
    $hold = null;
    $aid   = (int)$t['agent_id'];
    $tid   = (int)$t['id'];
    $state = (string)$t['state'];

    if ($state === 'pending') {
        // A client hold leaves the computer pending before either install track can start.
        if (($hold = $clientBlocked((int)$t['client_id'])) !== null) return;
        if (!rollout_online($pdo, $aid, $nowTs)) {
            $hold = patch_hold_make('offline');
            return;
        }
        // Wait for an open install without blocking the worker that claims or finishes it.
        $open = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND a.id=?
            AND j.job_type IN ('patch_install','winget_install') AND j.status IN ('queued','running') LIMIT 1");
        $open->execute([tenant_require(), $aid]);
        if ($open->fetchColumn() !== false) {
            $hold = patch_hold_make('install_open');
            return;
        }
        // Standard schedules install only the approved security and critical Windows updates.
        $appsKnown = true;
        $approved = patch_auto_approve_kbs($aid, $ro['is_default'], $windowsKnown);
        $kbs = array_slice(array_diff($approved, $ro['blocked_kbs']), 0, 100);
        $apps = $ro['is_default'] ? [] : array_slice(winget_auto_upgrade_ids($aid, $appsKnown), 0, 100);
        if ($approved && !$kbs && !$apps) {
            $hold = patch_hold_make('kb_blocked');
            return;
        }
        // A held computer can finish without a job when every applicable scan confirms no work.
        if ($kbs || $apps || !$windowsKnown || !$appsKnown) {
            $expired = repair_execution_expired_hold($pdo, $aid, null, null, false);
            if ($expired !== null) {
                $hold = ['reason'=>'earlier_command', 'until'=>$expired['releases_at']];
                return;
            }
        }
        if (!$kbs && !$apps) {   // nothing auto-approvable pending → this device is already compliant
            tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                SET state='verified', last_error='' WHERE t.id=? AND t.state='pending' AND t.agent_id=? AND r.tenant_id=?",
                [$tid, $aid, tenant_require()]);
            return;
        }
        if (patch_restart_busy($pdo, $aid, 0, $nowTs, restartsOnly: true)) {
            $hold = patch_hold_make('restart_busy');
            return;
        }
        // A vendor app installer can restart Windows. Outside a window, a mixed target leaves apps for the next plan.
        if ($apps && !rollout_in_window($pdo, $ro, $aid, $nowTs)) {
            if (!$kbs) {
                $hold = patch_hold_make('apps_window');
                return;
            }
            $apps = [];
        }
        if ($kbs && !patch_agent_supports_action($pdo, $aid, 'action_patch_install')) {
            rollout_install_failed($pdo, $t, 'Agent has not advertised safe Windows patch installation; update the Milepost agent first.', $failedInstallAgents);
            return;
        }
        if ($apps && !patch_agent_supports_action($pdo, $aid, 'action_winget_install')) {
            rollout_install_failed($pdo, $t, 'Agent has not advertised safe app patch installation; update the Milepost agent first.', $failedInstallAgents);
            return;
        }
        $kbPayload  = implode(',', $kbs);
        $appPayload = implode(',', $apps);
        $installJob = null; $wingetJob = null;
        if ($kbs) {
            $installJob = mp_job_insert($pdo, $aid, null, 'patch_install', $kbPayload);
        }
        if ($apps) {
            $wingetJob = mp_job_insert($pdo, $aid, null, 'winget_install', $appPayload);
        }
        tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.state='installing', t.install_job_id=?, t.winget_job_id=?, t.kb_list=?, t.app_list=?, t.attempts=t.attempts+1, t.last_error=''
            WHERE t.id=? AND t.state='pending' AND t.agent_id=? AND r.tenant_id=?",
            [$installJob, $wingetJob, $kbPayload, $appPayload, $tid, $aid, tenant_require()]);
        return;
    }

    if ($state === 'installing') {
        // Only a hard failure can finish the target while another install is still in flight.
        $err = null;
        $retry = null;
        $waiting = false;
        $cancelledWindows = false;
        $tracks = ['install_job_id'=>['patch_install','WU install'], 'winget_job_id'=>['winget_install','winget upgrade']];
        foreach ($tracks as $col => [$type,$label]) {
            $jid = (int)$t[$col];
            if ($jid === 0) continue;
            $job = tenant_query($pdo, 'SELECT j.status, j.output, j.picked_at FROM jobs j JOIN agents a ON a.id=j.agent_id
                JOIN patch_rollouts r ON r.tenant_id=a.tenant_id
                WHERE r.tenant_id=? AND r.id=? AND a.id=? AND j.id=? AND j.job_type=?',
                [tenant_require(), $ro['id'], $aid, $jid, $type])->fetch(PDO::FETCH_ASSOC);
            if (!$job) { $err = "$label job missing"; break; }
            if ($type === 'patch_install' && $t['winget_job_id'] && $job['status'] === 'expired'
                && (($job['picked_at'] === null && str_starts_with((string)$job['output'], PATCH_STOP_CANCELLED))
                    || str_starts_with((string)$job['output'], PATCH_STOP_REFUSED))) {
                $cancelledWindows = true;
                continue;
            }
            $verdict = patch_install_job_verdict($type, $job['status'], (string)$job['output'], (int)$t['attempts']);
            if ($verdict === 'wait') { $waiting = true; continue; }
            if ($verdict === 'done' || $verdict === 'scan_decides') continue;
            $reason = $label . ': ' . ($job['status'] === 'expired' ? 'job expired' : (string)$job['output']);
            if ($verdict === 'retry') { $retry ??= $reason; continue; }
            $err = mb_substr($reason, 0, 255);
            break;
        }
        if ($err !== null) {
            rollout_install_failed($pdo, $t, $err, $failedInstallAgents);
            return;
        }
        if ($waiting) return;
        if ($cancelledWindows) {
            // An app finishing cannot erase a block on its Windows sibling or trigger a restart through it.
            if (array_intersect(patch_kb_sanitize($t['kb_list']), $ro['blocked_kbs'])) {
                $hold = patch_hold_make('kb_blocked');
                return;
            }
            $retry ??= 'Windows install cancelled before pickup';
        }
        if ($retry !== null) {
            rollout_install_retry($pdo, $t, $retry, $cancelledWindows);
            return;
        }
        tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.state='installed' WHERE t.id=? AND t.state='installing' AND t.agent_id=? AND r.tenant_id=?",
            [$tid, $aid, tenant_require()]);
        return;
    }

    if ($state === 'installed') {
        // The agent self-rescans after installing. Before concluding anything, make sure the scan we
        // read actually POST-DATES the install job — a stale pre-install scan would falsely report the
        // pushed KBs/apps as "still pending" and fail a target that actually succeeded. Per track: wait
        // until a fresh scan lands, then decide verified vs failed. If no fresh scan arrives within ~6h
        // of the install completing, fail honestly with a clear reason.
        $kbList  = patch_kb_sanitize((string)$t['kb_list']);
        $appList = winget_id_sanitize((string)$t['app_list']);
        $wu  = $kbList ? rollout_job_times($pdo, $aid, (int)$t['install_job_id'], 'patch_install') : null;
        $app = $appList ? rollout_job_times($pdo, $aid, (int)$t['winget_job_id'], 'winget_install') : null;
        if (($kbList && !$wu) || ($appList && !$app)) {
            rollout_restart_failed($pdo, $t, 'install job missing');
            return;
        }
        $installDone = max((int)($wu['done'] ?? 0), (int)($app['done'] ?? 0));
        $status = patch_status($aid);
        $rebootPending = (int)($status['reboot_pending'] ?? 0) === 1;
        $wuVerdict = 'clear';
        $noMatch = str_starts_with((string)($wu['output'] ?? ''), 'Install found no matching updates');
        $scanTs = !empty($status['last_scan_at']) ? strtotime($status['last_scan_at'] . ' UTC') : null;
        $boot = $installDone > 0 ? patch_restart_install_boot($pdo, $aid, $installDone, $nowTs) : null;
        $buttonBoot = !empty($boot['personal']);
        $bootTs = $buttonBoot || ($boot['boot_ts'] ?? 0) > $installDone + PATCH_RESTART_BOOT_MARGIN ? $boot['boot_ts'] : null;
        $afterBoot = $bootTs !== null && $scanTs >= $bootTs;
        $linked = (int)$t['reboot_job_id'];
        $reboot = $linked ? rollout_job_times($pdo, $aid, $linked, 'restart') : null;
        if ($linked && !$reboot) {
            tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                SET t.state='failed', t.last_error='restart job missing'
                WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=? AND t.reboot_job_id=?",
                [$tid, $aid, tenant_require(), $linked]);
            return;
        }
        if ($linked && $reboot['status'] === 'queued') {
            if ($nowTs >= $reboot['created'] + PATCH_ROLLOUT_EVIDENCE_DELAY) {
                rollout_restart_evidence_scan($pdo, $ro, $t, $reboot['created'], $nowTs);
            }
            return;
        }
        if ($linked && $reboot['status'] === 'running') return;
        $restartError = $linked && in_array($reboot['status'], ['error','expired'], true);
        $scanId = (int)($t['reboot_scan_job_id'] ?? 0);
        $ps = patch_settings_for_agent($aid);
        if (!$ps['policy_readable']) {
            $hold = patch_hold_make('restart_policy');
            return;
        }

        // --- WU (OS patch) track ---
        if ($kbList) {
            // Fresh = the rescan STARTED after the install began. The agent rescans + self-reports BEFORE
            // it posts the job result, so last_scan_at can land after picked_at but before finished_at —
            // so compare against job START (picked_at), not completion, or a real success would wait to 6h.
            $fresh = $scanTs !== null && $wu !== null && $wu['start'] !== null && $scanTs > $wu['start'];
            // A changed classification or approval rule does not prove the requested KB disappeared.
            $raw = (string)($status['pending_json'] ?? '');
            $offers = $fresh ? json_decode($raw, true) : null;
            $known = is_array($offers) && str_starts_with(ltrim($raw), '[');
            $listed = $known ? patch_kb_sanitize(array_filter(array_column($offers, 'kb'), 'is_string'), PHP_INT_MAX) : [];
            $pending = array_intersect($kbList, $listed);
            $wuVerdict = patch_post_install_verdict($pending, $rebootPending, $wu['output']);
            $failedVerification = patch_verification_failed($wu['output']) && (!$known || $scanTs <= $wu['done']);
            // An install message can justify another scan, never a restart by itself.
            if (!$linked && !$noMatch && $bootTs === null && ($failedVerification || $wuVerdict === 'rescan' || $scanId)) {
                $check = rollout_confirm_scan($pdo, $t, $wu['done'], $known ? $scanTs : null, $nowTs);
                if ($check === 'wait') {
                    $hold = patch_hold_make('scan_wait', $wu['done'] + PATCH_ROLLOUT_SCAN_TIMEOUT);
                    return;
                }
                if ($check === 'failed') $known = false;
                if ($wuVerdict === 'rescan') $wuVerdict = 'failed';
            }
            if (!$known) {
                if (($check ?? null) === 'failed' || ($wu['done'] !== null && ($nowTs - $wu['done']) >= PATCH_ROLLOUT_SCAN_TIMEOUT)) {
                    rollout_install_failed($pdo, $t, 'no post-install scan received', $failedInstallAgents);
                } else {
                    $hold = patch_hold_make('scan_wait', isset($wu['done']) ? $wu['done'] + PATCH_ROLLOUT_SCAN_TIMEOUT : null);
                }
                return;   // keep waiting (bounded by the 6h-after-completion check above)
            }
            // A boot report may arrive before cron has queued the usual controlled-restart scan.
            if ($pending && !$noMatch && $afterBoot && (!$linked || $restartError || $scanId <= $linked)) {
                $check = rollout_confirm_scan($pdo, $t, $bootTs, $scanTs, $nowTs, $restartError ? 0 : $linked);
                if ($check === 'wait') {
                    $hold = patch_hold_make('scan_wait', $bootTs + PATCH_ROLLOUT_SCAN_TIMEOUT);
                    return;
                }
                rollout_restart_failed($pdo, $t, $check === 'failed' ? 'post-restart patch scan failed' : 'updates still pending after restart');
                return;
            }
            if (!$linked && $pending && !$noMatch && $bootTs !== null && !$afterBoot && !$rebootPending) {
                rollout_rescan_after_restart($pdo, $t, $bootTs, $nowTs);
                return;
            }
            if ($wuVerdict === 'failed' && (!$linked || $noMatch)) {
                rollout_install_failed($pdo, $t, 'updates still pending after install', $failedInstallAgents);
                return;
            }
        }

        // --- winget (third-party app) track ---
        if ($appList) {
            $ws     = winget_status($aid);
            $appScanTs = ($ws && !empty($ws['last_scan_at'])) ? strtotime($ws['last_scan_at'] . ' UTC') : null;
            $fresh  = $appScanTs !== null && $app !== null && $app['start'] !== null && $appScanTs > $app['start'];
            if (!$fresh) {
                if ($app !== null && $app['done'] !== null && ($nowTs - $app['done']) >= PATCH_ROLLOUT_SCAN_TIMEOUT) {
                    rollout_install_failed($pdo, $t, 'no post-install scan received', $failedInstallAgents);
                } else {
                    $hold = patch_hold_make('scan_wait', isset($app['done']) ? $app['done'] + PATCH_ROLLOUT_SCAN_TIMEOUT : null);
                }
                return;
            }
            if (array_intersect($appList, winget_auto_upgrade_ids($aid))) {
                rollout_install_failed($pdo, $t, 'updates still pending after install', $failedInstallAgents);
                return;
            }
            // The app report proves the upgrade, but it says nothing about the Windows restart flag.
            $freshPatch = $scanTs !== null && $app['start'] !== null && $scanTs > $app['start'];
            if (!$kbList && !$linked && !$freshPatch) {
                $until = $app['done'] + PATCH_ROLLOUT_SCAN_TIMEOUT;
                if ($nowTs < $until && patch_agent_supports_action($pdo, $aid, 'patch_scan')) {
                    if (!$scanId) rollout_link_scan($pdo, $t);
                    $hold = patch_hold_make('app_restart_scan', $until);
                    return;
                }
                $rebootPending = false;
            }
        }

        // A listed KB can require a restart even when policy leaves that step to a person.
        $policy   = (string)($ps['reboot']['policy'] ?? 'never');
        $graceMin = max(0, (int)($ps['reboot']['grace_min'] ?? 60));
        $automatic = in_array($policy, ['if_required', 'force'], true);
        $personalComplete = $afterBoot && $scanTs > $bootTs && $wuVerdict === 'clear'
            && ($buttonBoot || $ps['restart_requires_person'] || (!$linked && $rebootPending && rollout_restart_already_done($pdo, $aid, $installDone)));
        $needBoot = !$noMatch && !$personalComplete && $rebootPending && ($automatic || $ps['restart_requires_person'] || $wuVerdict === 'await_restart');
        if ($needBoot && (int)$t['reboot_job_id'] === 0) {
            // A hold prevents a new restart while results of a restart already sent still get collected.
            if (($hold = $clientBlocked((int)$t['client_id'])) !== null) return;
            if (array_intersect($kbList, $ro['blocked_kbs'])) {
                $hold = patch_hold_make('kb_blocked');
                return;
            }
            if (!rollout_online($pdo, $aid, $nowTs)) {
                $hold = patch_hold_make('offline');
                return;
            }
            if ($installDone > 0) {
                if ($buttonBoot || $boot['state'] === 'booted') {
                    rollout_rescan_after_restart($pdo, $t, $boot['boot_ts'], $nowTs);
                    return;
                }
                if ($automatic && patch_restart_wait_for_sample($boot, $installDone, $nowTs)) {
                    $hold = patch_hold_make('restart_boot_check', min($installDone, $boot['sample_ts']) + PATCH_RESTART_SAMPLE_WAIT);
                    return;
                }
            }
            if (!$automatic) {
                $hold = patch_hold_make('restart_person');
                return;
            }
            $blocked = patch_restart_mint($pdo, (int)$ro['id'], $tid, $aid, $policy, $installDone, $graceMin, $nowTs);
            if ($blocked !== null) {
                $hold = patch_hold_make($blocked);
                return;
            }
            // The mint also returns normally when it links a job or fails the target.
            try { $updated = patch_rollout_hold_target($pdo, (int)$ro['id'], $t); }
            catch (Throwable $e) {
                throw new PatchHoldObservationUnavailable('Could not observe the restart decision', 0, $e);
            }
            if ($updated !== null && $updated['state'] === 'installed' && (int)$updated['reboot_job_id'] === 0) {
                $earliest = $installDone + $graceMin * 60;
                $hold = $installDone > 0 && $nowTs < $earliest
                    ? patch_hold_make('restart_grace', $earliest) : patch_hold_make('restart_window');
            }
            return;
        }
        // A shutdown error can race a personal restart. Give the computer time to report that boot.
        $postBootClear = $personalComplete || ($afterBoot && $wuVerdict === 'clear' && !$rebootPending);
        if ($restartError && !$postBootClear) {
            if ($bootTs !== null && !$afterBoot) {
                rollout_rescan_after_restart($pdo, $t, $bootTs, $nowTs);
                return;
            }
            $deadline = (int)$reboot['done'] + PATCH_ROLLOUT_SCAN_TIMEOUT;
            if (!$afterBoot && $nowTs < $deadline) {
                $hold = patch_hold_make('scan_wait', $deadline);
                return;
            }
            tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                SET t.state='failed', t.last_error=? WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=? AND t.reboot_job_id=?",
                ['controlled restart ' . $reboot['status'], $tid, $aid, tenant_require(), $linked]);
            return;
        }
        if ($linked && !$restartError && !$postBootClear) {
            if ($reboot['status'] !== 'done' || $reboot['done'] === null) return;

            $returnAfter = $reboot['done'] + PATCH_RESTART_WARNING + 60;
            if ($scanId <= $linked) {
                if (!rollout_agent_seen_after($pdo, $aid, $returnAfter)) {
                    if ($nowTs >= $returnAfter + 30 * 60) {
                        rollout_restart_failed($pdo, $t, 'computer did not return after controlled restart');
                    }
                    return;
                }
                rollout_link_scan($pdo, $t);
                return;
            }

            $scan = rollout_job_times($pdo, $aid, $scanId, 'patch_scan');
            if ($scan === null || in_array($scan['status'], ['error', 'expired'], true)) {
                tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                    SET t.state='failed', t.last_error='post-restart patch scan failed'
                    WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=? AND t.reboot_scan_job_id=?",
                    [$tid, $aid, tenant_require(), $scanId]);
                return;
            }
            if ($scan['status'] !== 'done') return;
            if ($wuVerdict !== 'clear') {
                $check = rollout_confirm_scan($pdo, $t, $scan['done'], $scanTs, $nowTs, $scanId);
                if ($check === 'wait') {
                    $hold = patch_hold_make('scan_wait', $scan['done'] + PATCH_ROLLOUT_SCAN_TIMEOUT);
                    return;
                }
                rollout_restart_failed($pdo, $t, $check === 'failed' ? 'post-restart patch scan failed' : 'updates still pending after restart');
                return;
            }
            if (!$status || $rebootPending) {
                tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                    SET t.state='failed', t.last_error='restart is still pending after controlled restart'
                    WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=? AND t.reboot_job_id=?",
                    [$tid, $aid, tenant_require(), $linked]);
                return;
            }
        }
        tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.state='verified' WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=?",
            [$tid, $aid, tenant_require()]);
    }
}

/** The next tick must pick from the latest offers and recheck both install gates. */
function rollout_install_retry(PDO $pdo, array $target, string $reason, bool $refundAttempt = false): void
{
    tenant_query($pdo, "UPDATE patch_rollout_targets t
        JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        SET t.state='pending', t.install_job_id=NULL, t.winget_job_id=NULL, t.kb_list='', t.app_list='', t.last_error=?,
            t.attempts=t.attempts-IF(? AND t.attempts>0,1,0)
        WHERE t.id=? AND t.state=? AND t.agent_id=? AND r.tenant_id=?",
        [mb_substr('Will retry: ' . $reason, 0, 255), (int)$refundAttempt, $target['id'], $target['state'], $target['agent_id'], tenant_require()]);
}

/** The caller locked this target. Record an alert candidate only for a committed install transition. */
function rollout_install_failed(PDO $pdo, array $target, string $reason, array &$failedInstallAgents): void
{
    $update = tenant_query($pdo, "UPDATE patch_rollout_targets t
        JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        SET t.state='failed', t.last_error=? WHERE t.id=? AND t.state=? AND t.agent_id=? AND r.tenant_id=?",
        [$reason, $target['id'], $target['state'], $target['agent_id'], tenant_require()]);
    if ($update->rowCount() === 1) $failedInstallAgents[(int)$target['agent_id']] = true;
}

/** The installed target is locked while waiting for the computer or its post-boot scan. */
function rollout_restart_failed(PDO $pdo, array $target, string $reason): void
{
    tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
        SET t.state='failed', t.last_error=? WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=?",
        [$reason, $target['id'], $target['agent_id'], tenant_require()]);
}

function rollout_queue_patch_scan(PDO $pdo, int $agentId): int
{
    return mp_job_insert($pdo, $agentId, null, 'patch_scan', '');
}

/** A clean post-boot scan must not recreate a restart the claim already cancelled for this install. */
function rollout_restart_already_done(PDO $pdo, int $agentId, int $installDone): bool
{
    $q = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.job_type='restart' AND j.status='expired'
          AND j.created_at>=FROM_UNIXTIME(?) AND CAST(j.output AS BINARY)=? LIMIT 1");
    $q->execute([tenant_require(), $agentId, $installDone, PATCH_RESTART_ALREADY_DONE]);
    return $q->fetchColumn() !== false;
}

/** The restart keeps its queue time and link. This scan must never become its post-boot scan. */
function rollout_restart_evidence_scan(PDO $pdo, array $ro, array $target, int $created, int $now): void
{
    $agent = (int)$target['agent_id'];
    $restart = (int)$target['reboot_job_id'];
    if (patch_restart_claim_evidence($pdo, $agent, (int)$target['id'], $restart, $created, $now) !== 'wait') return;
    $scan = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.job_type='patch_scan'
          AND (j.id>? OR j.status IN ('queued','running')) LIMIT 1");
    $scan->execute([tenant_require(), $agent, $restart]);
    if ($scan->fetchColumn() !== false || !patch_agent_supports_action($pdo, $agent, 'patch_scan')) return;
    $window = $ro['window_id'] === null ? null : (int)$ro['window_id'];
    if (patch_restart_window_covers($pdo, $agent, $window, $now, patch_restart_through($now, PATCH_RESTART_WARNING), null)) {
        rollout_queue_patch_scan($pdo, $agent);
    }
}

/** A pre-restart confirmation can share the scan link until a newer restart needs it. */
function rollout_link_scan(PDO $pdo, array $target): void
{
    $pdo->exec('SAVEPOINT rollout_link_scan');
    try {
        $scan = rollout_queue_patch_scan($pdo, (int)$target['agent_id']);
        $update = tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.reboot_scan_job_id=? WHERE t.id=? AND t.state='installed' AND t.agent_id=? AND r.tenant_id=?
              AND COALESCE(t.reboot_scan_job_id,0)=?",
            [$scan, $target['id'], $target['agent_id'], tenant_require(), (int)$target['reboot_scan_job_id']]);
        if ($update->rowCount() !== 1) throw new RuntimeException('Patch scan target changed');
    } catch (Throwable $e) {
        $pdo->exec('ROLLBACK TO SAVEPOINT rollout_link_scan');
        throw $e;
    }
    $pdo->exec('RELEASE SAVEPOINT rollout_link_scan');
}

/** One confirmation per observation. The locked target serializes ticks even if the report precedes job completion. */
function rollout_confirm_scan(PDO $pdo, array $target, int $since, ?int $report, int $now, int $afterId = 0): string
{
    $aid = (int)$target['agent_id'];
    $id = (int)$target['reboot_scan_job_id'];
    if ($afterId) {
        // A controlled restart retains its original link. Reuse the first later scan, including a manual one.
        $q = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
            WHERE a.tenant_id=? AND j.agent_id=? AND j.job_type='patch_scan' AND j.id>? AND j.created_at>=FROM_UNIXTIME(?)
            ORDER BY j.id LIMIT 1 FOR UPDATE");
        $q->execute([tenant_require(), $aid, $afterId, $since]);
        $id = (int)$q->fetchColumn();
    }
    $scan = $id ? rollout_job_times($pdo, $aid, $id, 'patch_scan') : null;
    if ($id && !$scan) return 'failed';
    if ($scan && ($afterId || $scan['created'] >= $since)) {
        if ($scan['status'] === 'done' && $report !== null && $report >= $scan['created']) return 'done';
        // A later background report can still supply the evidence after this job failed.
        if (in_array($scan['status'], ['error','expired'], true) && $report !== null
            && $report > $scan['done'] && $report >= $scan['created']) return 'done';
    } else {
        if ($now >= $since + PATCH_ROLLOUT_SCAN_TIMEOUT) return 'failed';
        if ($afterId) rollout_queue_patch_scan($pdo, $aid);
        else rollout_link_scan($pdo, $target);
    }
    return $now >= $since + PATCH_ROLLOUT_SCAN_TIMEOUT ? 'failed' : 'wait';
}

/** The active-tenant transaction serializes the scan check with other job writers. */
function rollout_rescan_after_restart(PDO $pdo, array $target, int $bootTs, int $nowTs): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Restart rescan requires the rollout transaction');
    $agentId = (int)$target['agent_id'];
    // The result and the report can arrive separately. A finished scan still owns this wait.
    $st = $pdo->prepare("SELECT j.status FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND a.is_archived=0
          AND j.job_type='patch_scan' AND (j.status IN ('queued','running') OR
              (j.status IN ('done','error','expired') AND COALESCE(j.finished_at,j.picked_at,j.created_at) >= FROM_UNIXTIME(?)))
        ORDER BY (j.status IN ('error','expired')) DESC LIMIT 1");
    $st->execute([tenant_require(), $agentId, $bootTs]);
    $status = $st->fetchColumn();
    if (in_array($status, ['error','expired'], true)) {
        rollout_restart_failed($pdo, $target, 'patch scan after the restart did not complete');
        return;
    }
    if ($nowTs >= $bootTs + PATCH_ROLLOUT_SCAN_TIMEOUT) {
        rollout_restart_failed($pdo, $target, 'no patch scan received after the computer was restarted');
        return;
    }
    if ($status !== false || $bootTs > $nowTs) return;

    // The tick can commit other targets after an error, so keep this scan and its audit together.
    $pdo->exec('SAVEPOINT rollout_restart_rescan');
    try {
        $jobId = rollout_queue_patch_scan($pdo, $agentId);
        audit(null, $agentId, 'patch_scan', "Computer already restarted after updates. Queued patch scan job #$jobId.");
    } catch (Throwable $e) {
        $pdo->exec('ROLLBACK TO SAVEPOINT rollout_restart_rescan');
        throw $e;
    }
    $pdo->exec('RELEASE SAVEPOINT rollout_restart_rescan');
}

/** Read only the expected track on this computer. All timestamps are UTC epochs. */
function rollout_job_times(PDO $pdo, int $agentId, int $jobId, string $type): ?array
{
    $st = $pdo->prepare("SELECT j.status, IF(j.job_type='patch_install',COALESCE(j.output,''),'') AS output, UNIX_TIMESTAMP(j.created_at) AS created,
            UNIX_TIMESTAMP(COALESCE(j.picked_at,j.finished_at)) AS start,
            UNIX_TIMESTAMP(COALESCE(j.finished_at,j.picked_at,j.created_at)) AS done
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND j.agent_id=? AND j.id=? AND j.job_type=?");
    $st->execute([tenant_require(), $agentId, $jobId, $type]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!$row) return null;
    foreach (['start','done','created'] as $key) if ($row[$key] !== null) $row[$key] = (int)$row[$key];
    return $row;
}

/** The endpoint has checked in after the restart's warning/deadline elapsed. */
function rollout_agent_seen_after(PDO $pdo, int $agentId, int $afterTs): bool
{
    $st = $pdo->prepare('SELECT last_seen_at FROM agents WHERE id=? AND tenant_id=? AND is_archived=0');
    $st->execute([$agentId, tenant_require()]);
    $seen = $st->fetchColumn();
    return $seen !== false && $seen !== null && strtotime((string)$seen . ' UTC') > $afterTs;
}

/** Online if seen within 2.5× its heartbeat interval (mirrors render.php agent_is_online). */
function rollout_online(PDO $pdo, int $agentId, int $nowTs): bool
{
    $st = $pdo->prepare('SELECT last_seen_at, heartbeat_secs FROM agents WHERE id=? AND tenant_id=? AND is_archived=0');
    $st->execute([$agentId, tenant_require()]);
    $a = $st->fetch();
    if (!$a || empty($a['last_seen_at'])) return false;
    $hb = max(30, (int)($a['heartbeat_secs'] ?: 60));
    return ($nowTs - strtotime($a['last_seen_at'] . ' UTC')) <= $hb * 2.5;
}

/** WinGet uses the selected window, or any maintenance window that covers the computer. */
function rollout_in_window(PDO $pdo, array $ro, int $agentId, int $nowTs): bool
{
    $wid = $ro['window_id'] !== null ? (int)$ro['window_id'] : 0;
    if ($wid > 0) {
        $w = tenant_prepare($pdo, 'SELECT * FROM maintenance_windows WHERE id=? AND tenant_id=?');
        $w->execute([$wid, tenant_require()]);
        $win = $w->fetch();
        return $win && (int)$win['is_enabled'] === 1 && mw_is_active_now($win, $nowTs, null, 'restart');
    }
    return maintenance_active_for_agent($agentId, $nowTs, null, 'restart');
}
