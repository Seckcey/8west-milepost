<?php
/**
 * Bounded alert troubleshooting worker. Installed capability policy enables supported intake
 * by default; current access, signed integrations, sponsor and assistant approval still apply.
 * Suggested cadence (not installed by an application release):
 *   * * * * * php /srv/8west/apps/milepost/current/cron/westy_workflow.php
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$startedAt = microtime(true);
$mpHeartbeat = null;
if (is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('westy_workflow', 60);
}

require_once __DIR__ . '/../lib/westy_diag_driver.php';
require_once __DIR__ . '/../lib/westy_automatic_queue.php';
require_once __DIR__ . '/../lib/westy_hardware.php';
require_once __DIR__ . '/../lib/repair_settlement.php';
require_once __DIR__ . '/../lib/repair_execution.php';

/* Uses the same durable command/approval driver and Stop controls as the staff UI. */
// Keep reconciliation available after a feature switch is disabled. No switch releases a fence.
try {
    $pdo = db();
    $startFailures = 0;
    $heldSessions = 0;
    $intakeRefused = $intakeBlocked = $intakeReadFailures = 0;
    $settlement=['settled'=>0,'held'=>0,'unattributed'=>0,'errors'=>0];
    $holdLapsed = 0;
    $expiry = ['expired'=>0, 'skipped'=>0, 'errors'=>0];
    $result = mp_run_active_tenants($pdo, static function () use ($pdo, &$startFailures, &$heldSessions, &$intakeRefused, &$intakeBlocked, &$intakeReadFailures, &$settlement, &$holdLapsed, &$expiry): void {
        $tid = tenant_require();
        try {
            foreach(repair_settlement_tick($pdo) as $key=>$count)$settlement[$key]+=$count;
        } catch (Throwable $e) {
            ++$settlement['errors'];
            error_log('[milepost] Repair settlement unavailable for tenant '.$tid.' ('.get_class($e).')');
        }
        try { $holdLapsed += repair_execution_hold_lapse_tick($pdo); }
        catch (Throwable $e) { error_log('[milepost] Hold lapse audit unavailable for tenant '.$tid.' ('.get_class($e).')'); }
        try {
            $batch = repair_execution_expire_stale_queue_tick($pdo);
            foreach ($expiry as $key=>$count) $expiry[$key] += $batch[$key];
        }
        catch (Throwable $e) { error_log('[milepost] Queue expiry unavailable for tenant '.$tid.' ('.get_class($e).')'); }
        mp_hw_tick($pdo);
        $queueLock = diag_lock($pdo, 'queue');
        if ($queueLock === null) return;
        try {
        (static function () use ($pdo, $tid, &$startFailures, &$heldSessions, &$intakeRefused, &$intakeBlocked, &$intakeReadFailures): void {
        westy_workflow_seen_outbox($pdo);
        $tick=westy_workflow_schedule_tick($pdo);
        if ($tick['refused']) ++$intakeRefused;
        if ($tick['read_failed']) {
            ++$intakeReadFailures;
            fwrite(STDERR,'Westy alert intake: tenant='.$tid.' reason=blocker_read_failed'.PHP_EOL);
        }
        if ($tick['blocked']!==null) {
            ++$intakeBlocked;
            fwrite(STDERR,'Westy alert intake blocked: tenant='.$tid.' '.$tick['blocked'].PHP_EOL);
        }
        if (!$tick['drive']) return;
        $tenantPolicy=$tick['policy'];
        $cfg = westy_workflow_config();
        $policies = $tenantPolicy===null ? ($cfg['auto_start'] ?? []) : [];
        if (is_array($policies)) foreach ($policies as $policy) {
            if (!is_array($policy) || ($policy['enabled'] ?? false) !== true || (int)($policy['tenant_id'] ?? 0) !== $tid) continue;
            $uid = (int)($policy['sponsor_user_id'] ?? 0);
            $rules = $policy['rule_keys'] ?? [];
            if ($uid < 1 || !is_array($rules) || count($rules) < 1 || count($rules) > 20
                || count(array_filter($rules, static fn($r) => is_string($r) && $r !== '' && strlen($r) <= 190)) !== count($rules)) continue;
            $u = tenant_prepare($pdo, "SELECT id FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role IN ('admin','tech')");
            $u->execute([$uid, $tid]);
            if (!$u->fetchColumn()) continue;
            $started = 0;
            foreach (westy_workflow_auto_candidates($pdo, $rules, $policy) as $candidate) {
                if ($started >= 2) break;
                $aid = (int)$candidate['agent_id'];
                $lock = diag_lock($pdo, 'start-agent:' . $aid);
                if ($lock === null) continue;
                try {
                    $alert = westy_workflow_alert($pdo, (int)$candidate['id']);
                    $agent = diag_load_agent($pdo, $tid, $aid);
                    if (!$alert || !westy_workflow_allowed($alert, $pdo) || !$agent
                        || empty(mp_agent_job_decision($agent, 'powershell')['ok']) || !rt_agent_online($aid, $tid)
                        || !diag_rate_ok($uid)) continue;
                    require_once __DIR__.'/../lib/ai_staff.php';
                    // A stopped role, a missing roster or a zero rate limit is a decision, not a start failure.
                    if(!ai_staff_intake_allowed($pdo)) continue;
                    $created = ai_staff_driver_start_scope($pdo,$uid,$aid,static fn()=>mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid,$uid,$aid,$alert): bool {
                        $dup = tenant_prepare($pdo, 'SELECT id FROM westy_alert_workflows WHERE tenant_id=? AND alert_id=?');
                        $dup->execute([$tid, (int)$alert['id']]);
                        if ($dup->fetchColumn()) return false;
                        $sid = westy_diag_session_create($pdo, $tid, $uid, $aid,
                            mb_substr('Troubleshoot alert: ' . $alert['message'], 0, 2000), westy_autonomy_level($pdo,['user_id'=>$uid,'workflow_key'=>'automatic']));
                        westy_workflow_attach($pdo, $sid, $alert);
                        mp_audit_write($pdo, $tid, $uid, $aid, 'westy_workflow_start', 'session=' . $sid . ' source=approved_policy', '', true);
                        if(!ai_staff_intake_allowed($pdo,true))throw new AiStaffRefused('role_stopped');
                        return true;
                    }));
                    if ($created) $started++;
                } catch (Throwable $error) {
                    $startFailures++;
                    fwrite(STDERR, 'Westy could not start alert ' . (int)$candidate['id'] . '; operator review required.' . PHP_EOL);
                } finally { diag_unlock($pdo, $lock); }
            }
        }
        $q = tenant_prepare($pdo, "SELECT s.* FROM westy_alert_workflows w JOIN westy_diag_sessions s ON s.id=w.session_id AND s.tenant_id=w.tenant_id
            WHERE w.tenant_id=? AND s.tenant_id=? AND (w.remote_state IN ('unclaimed','working') OR w.pending_payload IS NOT NULL)
            AND w.attempts<10 ORDER BY w.updated_at,w.id LIMIT 5");
        $q->execute([$tid, $tid]);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $session) {
            $sid = (int)$session['id'];
            $uid = (int)$session['user_id'];
            $lock = diag_lock($pdo, 'session:' . $sid);
            if ($lock === null) continue;
            try {
                $u = tenant_prepare($pdo, "SELECT id FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role IN ('admin','tech')");
                $u->execute([$uid, $tid]);
                if (!$u->fetchColumn()) {
                    westy_diag_session_close($pdo, $tid, $sid, 'error', null);
                    westy_workflow_reconcile($pdo, westy_diag_session_get($pdo, $tid, $sid));
                    if(function_exists('westy_case_log_lost_retries'))westy_case_log_lost_retries($pdo,$sid,false);
                    continue;
                }
                $session = westy_diag_session_get($pdo, $tid, $sid);
                if (time() - strtotime($session['created_at'] . ' UTC') > 7200 && in_array($session['status'], ['active','awaiting_approval'], true)) {
                    westy_diag_session_close($pdo, $tid, $sid, 'error', null);
                    $session = westy_diag_session_get($pdo, $tid, $sid);
                }
                diag_poll_step($pdo, $tid, $uid, $session);
                westy_workflow_reconcile($pdo, westy_diag_session_get($pdo, $tid, $sid));
                // Rotate waiting sessions through the bounded queue so five approvals cannot starve later work.
                tenant_query($pdo, 'UPDATE westy_alert_workflows SET updated_at=? WHERE tenant_id=? AND session_id=?',
                    [gmdate('Y-m-d H:i:s'), $tid, $sid]);
                if(function_exists('westy_case_log_lost_retries'))westy_case_log_lost_retries($pdo,$sid,false);
            } catch (Throwable $error) {
                try {
                    if ($error instanceof WestyCaseLogTransactionLost) {
                        if ($pdo->inTransaction()) $pdo->rollBack();
                        if (!westy_case_log_hold_after_loss($pdo,$sid)) {
                            fwrite(STDERR, 'Westy will retry session ' . $sid . ' after a work-log lock conflict.' . PHP_EOL);
                            continue;
                        }
                    } else {
                        westy_workflow_hold($pdo, $sid);
                    }
                } catch (Throwable $holdError) {
                    fwrite(STDERR, 'Westy could not record the hold for session ' . $sid . '.' . PHP_EOL);
                }
                $heldSessions++;
                fwrite(STDERR, 'Westy stopped session ' . $sid . '; operator review required.' . PHP_EOL);
            } finally { diag_unlock($pdo, $lock); }
        }
        })();
        // All normal case-work returns reach the notice while the queue lock is still held.
        try {
            require_once __DIR__ . '/../lib/ai_assistant_notice.php';
            ai_assistant_notice_tick($pdo);
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable $e) { error_log('[milepost] assistant approval notice unavailable: ' . get_class($e)); }
        try {
            $claims=westy_claim_alarm($pdo);
            if ($claims['alarm'] && westy_intake_audit_once($pdo,'westy_claim_alarm','session='.$claims['latest_session'])) {
                $detail='refused='.$claims['refused'].' conflict='.$claims['conflict'].' unanswered='.$claims['unanswered'];
                fwrite(STDERR,'Westy ticket claims not accepted: tenant='.$tid.' '.$detail.PHP_EOL);
            }
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable $e) { error_log('[milepost] Westy claim alarm unavailable: ' . get_class($e)); }
        } finally { diag_unlock($pdo, $queueLock); }
    });
    if ($expiry['errors'] > 0) {
        error_log('[milepost] Queue expiry: expired='.$expiry['expired'].' skipped='.$expiry['skipped'].' errors='.$expiry['errors']);
    }
    // Recording delivery has its own pass, after real work, including terminal/held cases.
    // The five-batch budget is global to this cron invocation, not multiplied by tenant count.
    $logBatches=0;
    try {
        mp_run_active_tenants($pdo,static function()use($pdo,&$logBatches):void {
            if ($logBatches<5) $logBatches+=(int)westy_workflow_log($pdo,'tick',5-$logBatches);
        });
    } catch (Throwable $logError) { error_log('[milepost] case_log_cron_unavailable'); }
    if($intakeReadFailures>0)fwrite(STDERR,'Westy alert intake: failed_reads='.$intakeReadFailures.PHP_EOL);
    $takeback=westy_takeback_counts();
    fwrite(STDOUT, 'Westy workflow: settled='.$settlement['settled'].' settle_held='.$settlement['held']
        .' settle_unattributed='.$settlement['unattributed'].' settle_errors='.$settlement['errors']
        .($holdLapsed > 0 ? ' hold_lapsed='.$holdLapsed : '')
        .($expiry['expired'] > 0 ? ' queue_expired='.$expiry['expired'] : '')
        .($expiry['skipped'] > 0 ? ' queue_skipped='.$expiry['skipped'] : '')
        .' takeback_sent='.$takeback['sent'].' takeback_granted='.$takeback['granted'].' takeback_final='.$takeback['final']
        .' takeback_waiting='.$takeback['waiting'].' takeback_held='.$takeback['held']
        .' takeback_unbound='.$takeback['unbound'].' resume_expired='.$takeback['expired']
        . ' tenants=' . $result['attempted'] . ' failed=' . $result['failed'] . ' start_failed=' . $startFailures
        . ' held=' . $heldSessions . ' intake_refused=' . $intakeRefused . ' intake_blocked=' . $intakeBlocked."\n");
    // Memory tests that a person approved: read the result after the restart, or cancel after 7 days. Its errors change nothing above.
    $memory=['moved'=>0,'errors'=>0];
    if (is_file(__DIR__ . '/../lib/westy_memory_follow.php')) {
        try {
            mp_run_active_tenants($pdo,static function()use($pdo,&$memory):void {
                foreach (westy_memory_tick($pdo) as $key=>$count) $memory[$key]+=$count;
            });
        } catch (Throwable $e) {
            ++$memory['errors'];
            error_log('[milepost] Memory tests unavailable ('.get_class($e).')');
        }
    }
    if ($memory['errors']>0) fwrite(STDOUT,'Westy memory tests: moved='.$memory['moved'].' errors='.$memory['errors']."\n");
    // Investigations of Bitdefender threats come after all alert work and share this minute's last seconds, so that their
    // checks follow each other without waiting for the next minute. Nothing in here can change the outcome above.
    $threat=['passes'=>0,'errors'=>0];
    if (is_file(__DIR__ . '/../lib/westy_threat.php')) {
        try {
            require_once __DIR__ . '/../lib/westy_threat.php';
            require_once __DIR__ . '/../lib/bitdefender_threats.php';
            $gateway = cfg('security_gateway', []);
            $threat = westy_threat_run($pdo, is_array($gateway) ? $gateway : [], $startedAt + 50);
        } catch (Throwable $e) {
            ++$threat['errors'];
            error_log('[milepost] Westy threat work unavailable ('.get_class($e).')');
        }
        if ($threat['passes'] > 1 || $threat['errors'] > 0)
            fwrite(STDOUT, 'Westy threats: passes='.$threat['passes'].' errors='.$threat['errors']."\n");
    }
    $exitCode=$startFailures>0||$heldSessions>0||$intakeBlocked>0||$threat['errors']>0?1:$result['exit_code'];
    $mpHeartbeat?->finish($exitCode); exit($exitCode);
} catch (Throwable $e) {
    fwrite(STDERR, "Westy workflow stopped: prerequisites or delivery need operator review.\n");
    $mpHeartbeat?->finish(1); exit(1);
}
