<?php
/** Ordinary polling only. No create route, network side effect, or include-time database work. */
declare(strict_types=1);
require_once __DIR__ . '/script_run_lifecycle.php';
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/automation_approval.php';
require_once __DIR__ . '/endpoint_shell.php';
require_once __DIR__ . '/westy_cleanup_stop.php';

/** A partially installed delivery ledger must not break an otherwise ordinary no-job poll. */
function script_run_admission_storage_available(PDO $pdo): bool
{
    // The full column/index probe already has a connection/request-local WeakMap cache.
    if (!script_runs_storage_available($pdo)) return false;
    try {
        tenant_query($pdo, 'SELECT tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,subject_id,
            session_id,script_sha256,approval_fingerprint,expires_at,delivered_at,refused_at
            FROM repair_executions WHERE tenant_id=? LIMIT 0', [tenant_require()])->closeCursor();
        tenant_query($pdo, 'SELECT suite_customer_id FROM clients WHERE tenant_id=? LIMIT 0', [tenant_require()])->closeCursor();
    } catch (PDOException $error) {
        if (!script_runs_missing_schema($error)) throw $error;
        return false;
    }
    return true;
}

/** Match mp_job_insert's explicit agent projection, including for full-row heartbeat input.
 * The installed schema derives platform from os_name; an extra array key cannot change admission.
 */
function script_run_job_decision(array $agent, string $type): array
{
    return mp_agent_job_decision(array_intersect_key($agent, array_flip(
        ['id', 'os_name', 'capabilities_json', 'agent_version', 'client_id'])), $type);
}

/** Keep aligned with every Windows JobRunner.ExecGate branch, including realtime execution. */
function script_run_busy_types(): array
{
    return ['powershell', 'cmd', 'restart', 'message', 'wol_send', 'patch_scan', 'patch_install',
        'patch_rollback', 'winget_scan', 'winget_install', 'bitdefender_install', 'lan_scan',
        'lan_deploy', 'lan_install', 'rustdesk_refresh', 'rustdesk_update', 'host_isolate', 'host_isolate_lift'];
}

/** Indexed reads include slots/rate from closed and paused parents, and retained missing jobs. */
function script_run_budget(PDO $pdo, string $now, ?int $runId = null): array
{
    $tenant = tenant_require();
    $slots = tenant_query($pdo, "SELECT COUNT(*) FROM script_run_targets FORCE INDEX (idx_script_run_targets_tenant_slot)
        WHERE tenant_id=? AND state='sent' AND slot_expires_at>?", [$tenant, $now])->fetchColumn();
    $sent = tenant_query($pdo, 'SELECT COUNT(*) FROM script_run_targets FORCE INDEX (idx_script_run_targets_tenant_sent)
        WHERE tenant_id=? AND sent_at>DATE_SUB(?, INTERVAL 60 SECOND)', [$tenant, $now])->fetchColumn();
    $runSlots = $runId === null ? 0 : tenant_query($pdo, "SELECT COUNT(*) FROM script_run_targets FORCE INDEX (idx_script_run_targets_run_state)
        WHERE tenant_id=? AND run_id=? AND state='sent' AND slot_expires_at>?", [$tenant, $runId, $now])->fetchColumn();
    return ['tenant' => (int)$slots, 'minute' => (int)$sent, 'run' => (int)$runSlots];
}

/** Narrow keyset pages; no body, JSON, lock or mutation. NULL considered times sort first.
 * Hints filter compatibility; polls must reach the locked check to record fresh capability waits.
 */
function script_run_candidates(PDO $pdo, array $agent, ?array $cursor = null, bool $compatibleOnly = false): array
{
    $languages = ['powershell', 'cmd'];
    if ($compatibleOnly) $languages = array_values(array_filter($languages,
        static fn(string $type): bool => script_run_job_decision($agent, $type)['ok']));
    if (!$languages) return [];
    $marks = implode(',', array_fill(0, count($languages), '?'));
    $params = [tenant_require(), tenant_require(), (int)$agent['id'], ...$languages];
    $after = '';
    if ($cursor !== null) {
        if ($cursor['last_considered_at'] === null) {
            $after = ' AND ((st.last_considered_at IS NULL AND st.run_id>?) OR st.last_considered_at IS NOT NULL)';
            $params[] = (int)$cursor['run_id'];
        } else {
            $after = ' AND (st.last_considered_at>? OR (st.last_considered_at=? AND st.run_id>?))';
            array_push($params, $cursor['last_considered_at'], $cursor['last_considered_at'], (int)$cursor['run_id']);
        }
    }
    return tenant_query($pdo, "SELECT st.run_id, st.last_considered_at, r.concurrency_limit, r.revision
        FROM script_run_targets st FORCE INDEX (idx_script_run_targets_agent_state) JOIN script_runs r ON r.id=st.run_id AND r.tenant_id=st.tenant_id
        WHERE st.tenant_id=? AND r.tenant_id=? AND st.agent_id=? AND st.state='pending' AND st.job_id IS NULL
          AND st.sent_at IS NULL
          AND st.reason_code NOT IN ('script_review_required','script_version_changed','script_approval_unavailable',
              'admission_access_changed','stopped','execution_guard_deny','capability_changed')
          AND r.closed_at IS NULL AND r.paused_at IS NULL AND r.cancel_requested_at IS NULL
          AND r.expires_at>UTC_TIMESTAMP()
          AND (r.phase IN ('all','rest') OR (r.phase='pilot' AND r.pilot_agent_id=st.agent_id))
          AND r.script_language IN ($marks)" . $after . '
        ORDER BY st.last_considered_at, st.run_id LIMIT 32', $params)->fetchAll(PDO::FETCH_ASSOC);
}

/** An optional hint must never fail the heartbeat. Log at most once per connection/request. */
function script_run_heartbeat_hint(PDO $pdo, array $agent): int
{
    try { return script_run_heartbeat_hint_read($pdo, $agent); }
    catch (Throwable $error) {
        static $logged;
        $logged ??= new WeakMap();
        if (!isset($logged[$pdo])) {
            $logged[$pdo] = true;
            // Fixed vocabulary and integer IDs only; no SQL, payload, credential or exception text.
            try {
                error_log('script_run_hint_failed agent=' . (int)($agent['id'] ?? 0)
                    . ' db_code=' . (int)($error instanceof PDOException ? ($error->errorInfo[1] ?? 0) : 0));
            } catch (Throwable $loggingError) { /* Optional diagnostics cannot fail a heartbeat either. */ }
        }
        return 0;
    }
}

/** Advisory only, deliberately independent of the current actor/catalog and no fleet-wide read. */
function script_run_heartbeat_hint_read(PDO $pdo, array $agent): int
{
    if (!script_runs_enabled() || !script_run_admission_storage_available($pdo)
        || !empty($agent['isolated'])) return 0;
    $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
    $budget = script_run_budget($pdo, $now);
    if ($budget['tenant'] >= 25 || $budget['minute'] >= 60) return 0;
    $marks = implode(',', array_fill(0, count(script_run_busy_types()), '?'));
    $q = $pdo->prepare("SELECT 1 FROM jobs WHERE agent_id=? AND status IN ('queued','running')
        AND job_type IN ($marks) LIMIT 1");
    $q->execute([(int)$agent['id'], ...script_run_busy_types()]);
    if ($q->fetchColumn() !== false) return 0;
    $cursor = null;
    for ($page = 0; $page < 4; $page++) {
        $candidates = script_run_candidates($pdo, $agent, $cursor, true);
        foreach ($candidates as $candidate) {
            $runSlots = tenant_query($pdo, "SELECT COUNT(*) FROM script_run_targets FORCE INDEX (idx_script_run_targets_run_state)
                WHERE tenant_id=? AND run_id=? AND state='sent' AND slot_expires_at>?",
                [tenant_require(), (int)$candidate['run_id'], $now])->fetchColumn();
            if ((int)$runSlots < (int)$candidate['concurrency_limit']) return 1;
        }
        if (count($candidates) < 32) break;
        $cursor = end($candidates);
    }
    return 0;
}

/** Read current permitted catalog material; distinguish absent storage from withdrawal. */
function script_run_catalog(PDO $pdo, array $run, ?bool $shared = null): array
{
    try {
        $id = (int)($run['script_id'] ?? 0);
        if ($id < 1) return ['reason' => 'script_withdrawn'];
        if ($shared === null) {
            $row = tenant_query($pdo, 'SELECT tenant_id FROM scripts WHERE id=? AND (tenant_id=? OR tenant_id IS NULL)',
                [$id, tenant_require()])->fetch(PDO::FETCH_ASSOC);
            if (!$row) return ['reason' => 'script_withdrawn'];
            $shared = $row['tenant_id'] === null;
        }
        $script = $shared ? mp_lock_builtin_script_shared($pdo, $id) : (tenant_query($pdo,
            'SELECT * FROM scripts WHERE id=? AND tenant_id=? FOR UPDATE', [$id, tenant_require()])->fetch(PDO::FETCH_ASSOC) ?: null);
        if (!$script || ($shared !== ($script['tenant_id'] === null))) return ['reason' => 'script_withdrawn'];
        $decisions = $shared ? mp_lock_script_decisions_shared($pdo, $id) : mp_lock_decisions($pdo, 'script', $id);
        return ['reason' => script_run_catalog_reason($run, $script, $decisions), 'shared' => $shared, 'script' => $script];
    } catch (PDOException $error) {
        if (!script_runs_missing_schema($error)) throw $error;
        return ['reason' => 'script_approval_unavailable'];
    }
}

/** Same comparison for the advisory cron snapshot and the authoritative locked catalog. */
function script_run_catalog_reason(array $run, ?array $script, array $decisions): string
{
    if (!$script) return 'script_withdrawn';
    require_once __DIR__.'/script_catalog.php';
    if (!mp_catalog_update_service_owner_allowed((string)$run['script_sha256'],'operator',null)) return 'script_withdrawn';
    $state = automation_approval_script_state($script, $decisions);
    if ($state === MP_APPROVAL_REJECTED) return 'script_withdrawn';
    if (automation_approval_ai_blocked($script) || $state !== MP_APPROVAL_APPROVED) return 'script_review_required';
    if (!hash_equals((string)$run['script_sha256'], hash('sha256', (string)$script['body']))
        || !hash_equals((string)$run['approval_fingerprint'], automation_approval_script_fingerprint($script))
        || $script['language'] !== $run['script_language']
        || !hash_equals((string)$run['script_sha256'], hash('sha256', (string)$run['script_body']))) return 'script_version_changed';
    return '';
}

/** Record run-wide holds once; rotate only the considered target. Capacity never calls here. */
function script_run_admission_wait(PDO $pdo, array $run, array $target, string $reason, string $now): void
{
    $runWide = in_array($reason, ['script_review_required', 'script_version_changed',
        'script_approval_unavailable', 'admission_access_changed'], true);
    $where = $runWide ? '' : ' AND agent_id=?';
    $params = [$reason, tenant_require(), (int)$run['id'], $reason];
    if (!$runWide) $params[] = (int)$target['agent_id'];
    $changed = tenant_query($pdo, 'UPDATE script_run_targets SET reason_code=?
        WHERE tenant_id=? AND run_id=? AND state=\'pending\' AND job_id IS NULL AND sent_at IS NULL
          AND reason_code<>?' . $where, $params)->rowCount() > 0;
    tenant_query($pdo, 'UPDATE script_run_targets SET last_considered_at=?
        WHERE tenant_id=? AND run_id=? AND agent_id=? AND state=\'pending\' AND job_id IS NULL',
        [$now, tenant_require(), (int)$run['id'], (int)$target['agent_id']]);
    if ($changed) tenant_query($pdo,
        'UPDATE script_runs SET revision=revision+1 WHERE tenant_id=? AND id=?', [tenant_require(), (int)$run['id']]);
}

final class ScriptRunAdmissionWait extends RuntimeException {}

/**
 * A short-lived, private mint context proves entry through tenant -> run -> targets.
 * It cannot be supplied as an option or reconstructed from a request/job hint.
 * The persisted job is still re-read at reserve and claim; this is lock custody, not authority.
 */
final class ScriptRunAdmission
{
    private static ?WeakMap $active = null;
    private function __construct(public readonly array $run, public array $target,
        public readonly array $agent, public readonly array $actor, public readonly array $catalog,
        public readonly ?string $customer, public readonly bool $allow, public readonly array $shells,
        public readonly array $priorJobs, public readonly string $now) {}

    public static function current(PDO $pdo): ?self
    {
        return $pdo->inTransaction() && self::$active !== null ? (self::$active[$pdo] ?? null) : null;
    }

    public static function claim(PDO $pdo, array $authenticated, int $runId): array
    {
        return script_run_transaction($pdo, $runId, static function (array $run, array $targets, array $tenant, string $now)
            use ($pdo, $authenticated): array {
            if (!script_runs_enabled()) return ['job' => null];
            // A due-child repair lock may not precede a new job INSERT. Settle and commit,
            // then reconsider in a fresh ordered transaction, rechecking every boundary.
            $due = script_run_receipt_children($run, $targets, $tenant, $now, 0);
            if ($due || $tenant['status'] !== 'active' || $run['expires_at'] <= $now || $run['closed_at'] !== null) {
                [$jobs, $repairs] = script_run_lock_children($pdo, $due);
                $changed = script_run_fold_due($pdo, $run, $targets, $jobs, $repairs, $tenant, $now);
                script_run_finish($pdo, $run, $targets, $now, $changed);
                return ['job' => null, 'reconsider' => $changed];
            }
            if (script_run_finish($pdo, $run, $targets, $now, false)['changed']) return ['job' => null, 'reconsider' => true];
            $index = null;
            foreach ($targets as $i => $target) if ((int)$target['agent_id'] === (int)$authenticated['id']) $index = $i;
            if ($index === null) return ['job' => null];
            $target = $targets[$index];
            if ($target['state'] !== 'pending' || $target['job_id'] !== null || $target['sent_at'] !== null
                || $run['paused_at'] !== null || $run['cancel_requested_at'] !== null
                || !in_array($run['phase'], ['all', 'rest', 'pilot'], true)
                || ($run['phase'] === 'pilot' && (int)$run['pilot_agent_id'] !== (int)$target['agent_id'])) return ['job' => null];

            // All ancillary locks precede any job/repair lock: agent, users by ID,
            // client, personal preferences, native actions, Stop, catalog, decisions.
            $q = $pdo->prepare('SELECT id, os_name, capabilities_json, agent_version, client_id,
                agent_uid, auth_token_hash, is_archived, isolated FROM agents WHERE id=? AND tenant_id=? FOR UPDATE');
            $q->execute([(int)$authenticated['id'], tenant_require()]); $agent = $q->fetch(PDO::FETCH_ASSOC);
            if (!$agent || !empty($agent['is_archived'])) {
                script_run_close_target($pdo, $run, $targets[$index], null, null, 'access_changed', $now);
                script_run_finish($pdo, $run, $targets, $now, true);
                return ['job' => null, 'authentication_changed' => true];
            }
            $authenticationChanged = !hash_equals((string)$agent['auth_token_hash'], (string)$authenticated['auth_token_hash']);
            $reason = '';
            if (!hash_equals($target['credential_sha256'], script_run_credential_sha256($agent['agent_uid'], $agent['auth_token_hash']))) {
                $reason = 'credential_changed';
            } elseif ((int)$agent['client_id'] !== (int)$target['client_id_snapshot']) $reason = 'assignment_changed';
            if ($authenticationChanged) {
                // A stale request may settle its obsolete intent, never invalidate an intent
                // already frozen for the replacement credential or deliver another run.
                if ($reason !== '') {
                    script_run_close_target($pdo, $run, $targets[$index], null, null, $reason, $now);
                    script_run_finish($pdo, $run, $targets, $now, true);
                }
                return ['job' => null, 'authentication_changed' => true];
            }
            $users = [];
            $ids = array_unique([(int)$run['created_by'], (int)$run['admission_actor_id']]); sort($ids, SORT_NUMERIC);
            foreach ($ids as $id) $users[$id] = tenant_query($pdo,
                'SELECT * FROM users WHERE tenant_id=? AND id=? FOR UPDATE', [tenant_require(), $id])->fetch(PDO::FETCH_ASSOC) ?: [];
            $creator = $users[(int)$run['created_by']]; $actor = $users[(int)$run['admission_actor_id']];
            $frozenCreator = json_decode((string)$run['creator_snapshot_json'], true);
            $frozenActor = json_decode((string)$run['admission_actor_json'], true);
            if (!script_run_can_execute($creator, tenant_require()) || (int)($frozenCreator['id'] ?? 0) !== (int)$run['created_by']) {
                $reason = 'access_changed';
            }
            $actorValid = script_run_can_execute($actor, tenant_require())
                && (int)($frozenActor['id'] ?? 0) === (int)$run['admission_actor_id'];
            if ($reason !== '') {
                script_run_close_target($pdo, $run, $targets[$index], null, null, $reason, $now);
                script_run_finish($pdo, $run, $targets, $now, true);
                return ['job' => null];
            }
            if (!$actorValid) {
                script_run_admission_wait($pdo, $run, $target, 'admission_access_changed', $now);
                return ['job' => null];
            }
            $client = tenant_query($pdo, 'SELECT suite_customer_id FROM clients WHERE tenant_id=? AND id=? FOR UPDATE',
                [tenant_require(), (int)$agent['client_id']])->fetch(PDO::FETCH_ASSOC);
            if ((int)$agent['client_id'] > 0 && !$client) {
                script_run_close_target($pdo, $run, $targets[$index], null, null, 'assignment_changed', $now);
                script_run_finish($pdo, $run, $targets, $now, true);
                return ['job' => null];
            }
            $allow = true;
            foreach ($ids as $id) {
                $subject = (string)($users[$id]['suite_subject'] ?? '');
                if ($subject !== '' && (int)$agent['client_id'] > 0) {
                    $personal = endpoint_execution_guard_subject_allows($pdo, (int)$agent['client_id'], $subject);
                    $allow = $allow && $personal;
                }
            }
            $shells = endpoint_shell_installed($pdo) ? tenant_query($pdo, "SELECT action_id,state,mode FROM endpoint_shell_actions
                WHERE tenant_id=? AND agent_id=? AND state IN ('queued','claimed','running','unknown') ORDER BY action_id FOR UPDATE",
                [tenant_require(), (int)$agent['id']])->fetchAll(PDO::FETCH_ASSOC) : [];
            $stopped = mp_cleanup_payload_stopped($pdo, (int)$agent['id'], $run['script_body']);
            $catalog = script_run_catalog($pdo, $run);
            if ($catalog['reason'] === 'script_withdrawn') {
                $run['closed_at'] = $now; $run['close_reason'] = 'script_withdrawn'; $run['phase'] = 'closed';
                $pending = array_values(array_filter($targets, static fn(array $t): bool => $t['state'] === 'pending'));
                [$jobs, $repairs] = script_run_lock_children($pdo, $pending);
                script_run_fold_due($pdo, $run, $targets, $jobs, $repairs, $tenant, $now);
                script_run_finish($pdo, $run, $targets, $now, true);
                script_run_audit($pdo, null, null, 'withdrawn', ['run_id' => (int)$run['id'], 'reason' => 'script_withdrawn']);
                return ['job' => null];
            }
            $reason = $catalog['reason'];
            if ($reason === '' && ($stopped || !empty($agent['isolated']))) $reason = 'stopped';
            if ($reason === '' && (!in_array($run['script_language'], ['powershell', 'cmd'], true)
                || !script_run_job_decision($agent, $run['script_language'])['ok'])) $reason = 'capability_changed';
            if ($reason !== '') {
                script_run_admission_wait($pdo, $run, $target, $reason, $now);
                return ['job' => null];
            }
            $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
            if ($run['expires_at'] <= $now || script_run_receipt_children($run, $targets, $tenant, $now, 0)) {
                return ['job' => null, 'reconsider' => true];
            }
            $budget = script_run_budget($pdo, $now, (int)$run['id']);
            if ($budget['tenant'] >= 25 || $budget['minute'] >= 60) return ['job' => null, 'saturated' => true];
            if ($budget['run'] >= (int)$run['concurrency_limit']) return ['job' => null];

            // Only this computer's potentially active/unresolved jobs. Lock all of them
            // in ID order before inserting the new (highest ID) child and any repair lock.
            $q = $pdo->prepare("SELECT id,job_type,status,picked_at,exit_code FROM jobs WHERE agent_id=? AND
                (status IN ('queued','running') OR (picked_at IS NOT NULL AND exit_code IS NULL)) ORDER BY id FOR UPDATE");
            $q->execute([(int)$agent['id']]); $priorJobs = $q->fetchAll(PDO::FETCH_ASSOC);
            // Lock waits may have crossed a deadline or slot boundary. Reconsider
            // before mint, then calculate budgets and all delivery times from this clock.
            $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
            if ($run['expires_at'] <= $now || script_run_receipt_children($run, $targets, $tenant, $now, 0)) {
                return ['job' => null, 'reconsider' => true];
            }
            $budget = script_run_budget($pdo, $now, (int)$run['id']);
            if ($budget['tenant'] >= 25 || $budget['minute'] >= 60) return ['job' => null, 'saturated' => true];
            if ($budget['run'] >= (int)$run['concurrency_limit']) return ['job' => null];
            foreach ($priorJobs as $job) if (in_array($job['job_type'], script_run_busy_types(), true)
                && in_array($job['status'], ['queued', 'running'], true)) $reason = 'computer_busy';
            foreach ($shells as $shell) if ($shell['state'] !== 'unknown') $reason = 'computer_busy';
            if ($reason !== '') {
                script_run_admission_wait($pdo, $run, $target, $reason, $now);
                return ['job' => null];
            }
            $permit = new self($run, $target, $agent, $actor, $catalog,
                isset($client['suite_customer_id']) ? (string)$client['suite_customer_id'] : null, $allow, $shells, $priorJobs, $now);
            self::$active ??= new WeakMap(); self::$active[$pdo] = $permit;
            // A personal Deny can be discovered in repair history after mint. Discard
            // that tentative child/reservation, then persist only the waiting reason.
            // Contention errors escape to the fresh-transaction retry, never this savepoint.
            try {
                $pdo->exec('SAVEPOINT script_run_mint');
                require_once __DIR__ . '/jobs.php';
                $jobId = mp_job_insert($pdo, (int)$agent['id'], (int)$run['created_by'], $run['script_language'], $run['script_body'],
                    ['status' => 'queued', 'delivered_via' => 'poll', 'script_run_id' => (int)$run['id'],
                     'person_act' => ['user_id'=>(int)$run['created_by'], 'entry'=>'script_run_row', 'script_run_id'=>(int)$run['id']],
                     'execution' => ['kind' => 'operator', 'subject_id' => (int)$run['created_by']]]);
                $link = tenant_query($pdo, 'UPDATE script_run_targets SET job_id=? WHERE tenant_id=? AND run_id=?
                    AND agent_id=? AND state=\'pending\' AND job_id IS NULL AND sent_at IS NULL',
                    [$jobId, tenant_require(), (int)$run['id'], (int)$agent['id']]);
                if ($link->rowCount() !== 1) throw new ScriptRunRefused('Target already linked');
                $permit->target['job_id'] = $jobId;
                if (!repair_execution_claim($pdo, $jobId, (int)$agent['id'])) throw new ScriptRunRefused('Saved run claim refused');
                script_run_mark_dispatched($pdo, $permit, $jobId);
                // Reuse the already-held shared locks; never touch built-in run_count.
                if ($catalog['shared'] && script_run_catalog($pdo, $run, true)['reason'] !== '') throw new ScriptRunRefused('Catalog changed');
                $pdo->exec('RELEASE SAVEPOINT script_run_mint');
                return ['job' => ['id' => $jobId, 'job_type' => $run['script_language'], 'payload' => $run['script_body']]];
            } catch (ScriptRunAdmissionWait $wait) {
                $pdo->exec('ROLLBACK TO SAVEPOINT script_run_mint');
                $pdo->exec('RELEASE SAVEPOINT script_run_mint');
                script_run_admission_wait($pdo, $run, $target, $wait->getMessage(), $now);
                return ['job' => null];
            } catch (MpJobContractRefused $refused) {
                // Contract loss is a recoverable capability wait, never a poll failure
                // or a fabricated script outcome. Keep database/audit errors visible.
                $pdo->exec('ROLLBACK TO SAVEPOINT script_run_mint');
                $pdo->exec('RELEASE SAVEPOINT script_run_mint');
                script_run_admission_wait($pdo, $run, $target, 'capability_changed', $now);
                return ['job' => null];
            } catch (ScriptRunRefused $refused) {
                $pdo->exec('ROLLBACK TO SAVEPOINT script_run_mint');
                $pdo->exec('RELEASE SAVEPOINT script_run_mint');
                script_run_unavailable_target($pdo, $run, $targets[$index], 'delivery_inconsistent', $now);
                script_run_finish($pdo, $run, $targets, $now, true);
                return ['job' => null];
            } finally { unset(self::$active[$pdo]); }
        });
    }
}

/** Canonical mint option is usable only inside the current ordered claim, with frozen arguments. */
function script_run_mint_guard(PDO $pdo, int $agentId, ?int $creator, string $type, string $body, array $opts): void
{
    $p = ScriptRunAdmission::current($pdo);
    if (!$p || !script_runs_enabled() || (int)$opts['script_run_id'] !== (int)$p->run['id']
        || $agentId !== (int)$p->agent['id'] || $creator !== (int)$p->run['created_by']
        || $type !== $p->run['script_language'] || !hash_equals($p->run['script_body'], $body)
        || ($opts['status'] ?? '') !== 'queued' || ($opts['delivered_via'] ?? '') !== 'poll'
        || array_diff(array_keys($opts), ['status', 'delivered_via', 'script_run_id', 'execution', 'person_act'])
        || ($opts['execution'] ?? null) !== ['kind' => 'operator', 'subject_id' => $creator]
        || $p->target['job_id'] !== null) throw new ScriptRunRefused('Saved run mint requires ordered authority');
}

/** Already locked ancestors are re-read; never enter a run transaction from a job-first caller. */
function saved_script_command_authorized(PDO $pdo, array $repair, array $hint, array $agent, bool $mint = false): bool
{
    $p = ScriptRunAdmission::current($pdo);
    if (!$p || !script_runs_enabled()) return false;
    $q = $pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=? AND script_run_id=? FOR UPDATE');
    $q->execute([(int)$hint['id'], (int)$p->agent['id'], (int)$p->run['id']]); $job = $q->fetch(PDO::FETCH_ASSOC);
    $target = tenant_query($pdo, 'SELECT * FROM script_run_targets WHERE tenant_id=? AND run_id=? AND agent_id=?',
        [tenant_require(), (int)$p->run['id'], (int)$p->agent['id']])->fetch(PDO::FETCH_ASSOC);
    if (!$job || !$target || (int)$agent['id'] !== (int)$p->agent['id'] || $target['state'] !== 'pending'
        || $target['sent_at'] !== null || ($mint ? $target['job_id'] !== null : (int)$target['job_id'] !== (int)$job['id'])
        || $job['status'] !== 'queued' || $job['picked_at'] !== null || $job['delivered_via'] !== 'poll'
        || (int)$job['created_by'] !== (int)$p->run['created_by'] || $job['job_type'] !== $p->run['script_language']
        || !hash_equals($p->run['script_body'], $job['payload']) || !hash_equals($p->run['script_sha256'], hash('sha256', $job['payload']))
        || ($repair['owner_kind'] ?? '') !== 'operator' || (int)($repair['subject_id'] ?? 0) !== (int)$job['created_by']
        || ($repair['session_id'] ?? null) !== null || ($repair['approval_fingerprint'] ?? null) !== null
        || (int)($repair['job_id'] ?? 0) !== (int)$job['id']
        || (int)($repair['client_id'] ?? 0) !== (int)$p->agent['client_id']
        || ($repair['customer_id'] ?? null) !== $p->customer
        || !hash_equals($p->run['script_sha256'], (string)($repair['script_sha256'] ?? ''))
        || script_run_catalog($pdo, $p->run, $p->catalog['shared'])['reason'] !== '') return false;
    // Existing jobs, current actors/preferences, Stop and native actions are locked.
    // No caller can borrow an Allow setting or a run's original approval snapshot.
    foreach ($p->priorJobs as $prior) if (in_array($prior['job_type'], script_run_busy_types(), true)
        && in_array($prior['status'], ['queued', 'running'], true)) return false;
    if (script_run_guard_waiting($pdo, (int)$p->agent['id'], $p->allow, $p->shells, $p->priorJobs, true)) {
        throw new ScriptRunAdmissionWait('execution_guard_deny');
    }
    return true;
}

/** Shared guard semantics. Cron's advisory recheck uses snapshots, never job/repair locks. */
function script_run_guard_waiting(PDO $pdo, int $agentId, bool $allow, array $shells, array $priorJobs, bool $lock): bool
{
    if ($allow) return false;
    // Cron's advisory recheck has no owning transaction for historical closeouts.
    if (!$lock && !$pdo->inTransaction()) {
        $pdo->beginTransaction();
        try { return script_run_guard_waiting($pdo, $agentId, false, $shells, $priorJobs, false); }
        finally { $pdo->rollBack(); }
    }
    require_once __DIR__ . '/repair_reconciliation.php';
    require_once __DIR__ . '/repair_execution.php';
    require_once __DIR__ . '/execution_review.php';
    foreach ($shells as $shell) if ($shell['state'] === 'unknown' && $shell['mode'] === 'script'
        && !repair_execution_native_ended($pdo,$agentId,$shell['action_id'])
        && !endpoint_shell_closed_by_admin($pdo,$agentId,$shell['action_id'])) return true;
    foreach ($priorJobs as $prior) if (in_array($prior['job_type'], ['powershell', 'cmd'], true)
        && $prior['status'] === 'expired' && !repair_execution_ended($pdo,$agentId,(int)$prior['id'])
        && !repair_reconciliation_released($pdo, (int)$prior['id'], true)) return true;
    // Claim already holds all these jobs before any repair read. Cron takes neither lock.
    foreach ($priorJobs as $prior) {
        $r = tenant_query($pdo, 'SELECT * FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=?'
            . ($lock ? ' FOR UPDATE' : ''), [tenant_require(), $agentId, (int)$prior['id']])->fetch(PDO::FETCH_ASSOC);
        if ($r && repair_execution_unsettled($r + ['status' => $prior['status'], 'exit_code' => $prior['exit_code']],$pdo)) return true;
    }
    return false;
}

/** Linked reservation uses only already-locked agent/client material and the persisted canonical job. */
function script_run_reserve(PDO $pdo, int $agentId, int $jobId, string $payload, array $context): void
{
    $p = ScriptRunAdmission::current($pdo);
    if (!$p || $context !== ['kind' => 'operator', 'subject_id' => (int)$p->run['created_by']]) throw new ScriptRunRefused('Saved run reserve refused');
    $r = ['job_id' => $jobId, 'owner_kind' => 'operator', 'subject_id' => (int)$p->run['created_by'], 'session_id' => null,
        'approval_fingerprint' => null, 'client_id' => $p->agent['client_id'], 'customer_id' => $p->customer, 'script_sha256' => hash('sha256', $payload)];
    if ($agentId !== (int)$p->agent['id'] || !saved_script_command_authorized($pdo, $r, ['id' => $jobId], $p->agent, true)) {
        throw new ScriptRunRefused('Saved run reservation authority changed');
    }
    tenant_query($pdo, 'INSERT INTO repair_executions
        (tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,subject_id,session_id,script_sha256,approval_fingerprint,expires_at)
        VALUES (?,?,?,?,?,?,\'operator\',?,NULL,?,NULL,DATE_ADD(?, INTERVAL 300 SECOND))',
        [tenant_require(), $agentId, $p->agent['client_id'], $p->customer, $jobId, bin2hex(random_bytes(32)),
         (int)$p->run['created_by'], $p->run['script_sha256'], $p->now]);
}

function script_run_claim_repair(PDO $pdo, int $jobId, int $agentId): bool
{
    $p = ScriptRunAdmission::current($pdo);
    if (!$p || $agentId !== (int)$p->agent['id']) return false;
    $r = tenant_query($pdo, 'SELECT * FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',
        [tenant_require(), $agentId, $jobId])->fetch(PDO::FETCH_ASSOC);
    if (!$r || $r['delivered_at'] !== null || $r['refused_at'] !== null || $r['expires_at'] <= $p->now
        || !saved_script_command_authorized($pdo, $r, ['id' => $jobId], $p->agent)) return false;
    $write = tenant_query($pdo, 'UPDATE repair_executions SET delivered_at=? WHERE tenant_id=? AND agent_id=? AND job_id=?
        AND delivered_at IS NULL AND refused_at IS NULL AND expires_at>?', [$p->now, tenant_require(), $agentId, $jobId, $p->now]);
    return $write->rowCount() === 1;
}

/** One database timestamp supplies job, target, repair delivery and the exact six-minute slot. */
function script_run_mark_dispatched(PDO $pdo, ScriptRunAdmission $p, int $jobId): void
{
    if (ScriptRunAdmission::current($pdo) !== $p || (int)$p->target['job_id'] !== $jobId) {
        throw new ScriptRunRefused('Saved run delivery requires current ordered authority');
    }
    $write = $pdo->prepare("UPDATE jobs SET status='running', picked_at=?, delivered_via='poll'
        WHERE id=? AND agent_id=? AND script_run_id=? AND status='queued' AND picked_at IS NULL");
    $write->execute([$p->now, $jobId, (int)$p->agent['id'], (int)$p->run['id']]);
    if ($write->rowCount() !== 1) throw new ScriptRunRefused('Saved run job changed');
    $write = tenant_query($pdo, "UPDATE script_run_targets SET state='sent', reason_code='', job_status='running',
        sent_at=?, slot_expires_at=DATE_ADD(?, INTERVAL 360 SECOND), admission_actor_json=?, admission_revision=?,
        review_epoch=?, last_considered_at=? WHERE tenant_id=? AND run_id=? AND agent_id=? AND job_id=? AND state='pending' AND sent_at IS NULL",
        [$p->now, $p->now, script_run_canonical_json(script_run_actor_snapshot(tenant_require(), $p->actor)),
         (int)$p->run['admission_revision'], (int)$p->run['review_epoch'], $p->now,
         tenant_require(), (int)$p->run['id'], (int)$p->agent['id'], $jobId]);
    if ($write->rowCount() !== 1) throw new ScriptRunRefused('Saved run target changed');
    tenant_query($pdo, 'UPDATE script_runs SET revision=revision+1 WHERE tenant_id=? AND id=?', [tenant_require(), (int)$p->run['id']]);
    if (!$p->catalog['shared']) tenant_query($pdo, 'UPDATE scripts SET run_count=run_count+1 WHERE tenant_id=? AND id=?',
        [tenant_require(), (int)$p->run['script_id']]);
    script_run_audit($pdo, (int)$p->actor['id'], (int)$p->agent['id'], 'dispatched',
        ['run_id' => (int)$p->run['id'], 'job_id' => $jobId, 'creator_id' => (int)$p->run['created_by'],
         'actor_id' => (int)$p->actor['id'], 'admission_revision' => (int)$p->run['admission_revision'],
         'review_epoch' => (int)$p->run['review_epoch'], 'script_sha256' => $p->run['script_sha256']]);
}

/** Ordinary polling has already committed its no-job transaction before calling here. */
function script_run_claim(PDO $pdo, array $authenticated): ?array
{
    if ($pdo->inTransaction()) throw new LogicException('Lazy claim requires a fresh transaction');
    if (!script_runs_enabled() || !script_run_admission_storage_available($pdo)) return null;
    $cursor = null; $seen = [];
    for ($page = 0; $page < 4; $page++) {
        $rows = script_run_candidates($pdo, $authenticated, $cursor);
        foreach ($rows as $row) {
            $id = (int)$row['run_id'];
            if (isset($seen[$id])) continue;
            $seen[$id] = true;
            for ($attempt = 0; $attempt < 3; $attempt++) {
                try { $result = ScriptRunAdmission::claim($pdo, $authenticated, $id); }
                catch (ScriptRunRefused $refused) {
                    if ($refused->runRevision !== null) {
                        script_run_record_claim_refusal($pdo, $id, (int)$authenticated['id'], $refused->runRevision);
                    }
                    break;
                }
                if ($result['job'] !== null) return $result['job'];
                if (!empty($result['saturated']) || !empty($result['authentication_changed'])) return null;
                if (empty($result['reconsider'])) break;
            }
        }
        if (count($rows) < 32) break;
        $cursor = end($rows);
    }
    return null;
}

/** Quarantine a refused run after rollback, even if its target count cannot pass the normal root.
 * No child is touched and no outcome is invented for delivered work. Database/audit errors escape.
 */
function script_run_record_claim_refusal(PDO $pdo, int $runId, int $agentId, int $revision): void
{
    script_run_retry_transaction($pdo, static function () use ($pdo, $runId, $agentId, $revision): void {
        $tenantId = tenant_require();
        $q = $pdo->prepare('SELECT id FROM tenants WHERE id=? FOR UPDATE');
        $q->execute([$tenantId]);
        if (!$q->fetchColumn()) return;
        $run = tenant_query($pdo, 'SELECT * FROM script_runs WHERE tenant_id=? AND id=? FOR UPDATE',
            [$tenantId, $runId])->fetch(PDO::FETCH_ASSOC);
        // Another transition may have won the tenant mutex after the failed claim rolled back.
        // Compare with the failed attempt's locked revision, including earlier reconsider commits.
        // A newer delivery/review after that rollback must still be preserved.
        if (!$run || $run['closed_at'] !== null || $run['paused_at'] !== null || (int)$run['revision'] !== $revision) return;
        $target = tenant_query($pdo, 'SELECT * FROM script_run_targets WHERE tenant_id=? AND run_id=? AND agent_id=? FOR UPDATE',
            [$tenantId, $runId, $agentId])->fetch(PDO::FETCH_ASSOC);
        $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
        if ($target && $target['state'] === 'pending' && $target['job_id'] === null
            && $target['sent_at'] === null && $target['result_received_at'] === null) {
            script_run_unavailable_target($pdo, $run, $target, 'delivery_inconsistent', $now);
        }
        tenant_query($pdo, 'UPDATE script_runs SET paused_at=?, pause_reason=\'delivery_inconsistent\', revision=revision+1
            WHERE tenant_id=? AND id=?', [$now, $tenantId, $runId]);
        script_run_audit($pdo, null, null, 'paused', ['run_id' => $runId, 'reason' => 'delivery_inconsistent']);
    });
}
