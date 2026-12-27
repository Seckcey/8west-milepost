<?php
/**
 * Ordered settlement for installed script runs. No admission, mint, replay or UI.
 * All public mutations own a fresh transaction: tenant -> run -> targets ->
 * current receipt agent / cancelling user -> jobs (ascending) -> repair -> audit.
 * Lower helpers only change rows already locked by that transaction.
 */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';

final class ScriptRunUnavailable extends RuntimeException {}
final class ScriptRunRefused extends RuntimeException
{
    // Evidence from the failed locked attempt, never from the advisory candidate page.
    public ?int $runRevision = null;
}

/** PR T will change the admitted roles in its own review. */
function script_run_can_execute(array $user, int $tenantId): bool
{
    return (int)($user['tenant_id'] ?? 0) === $tenantId
        && (int)($user['id'] ?? 0) > 0 && (int)($user['is_active'] ?? 0) === 1
        && ($user['role'] ?? '') === 'admin';
}

function script_run_result_output(string $output, ?string $scriptSha256 = null): string
{
    $output = strlen($output) > 1_000_000 ? substr($output, 0, 1_000_000) . "\n...[truncated]" : $output;
    if ($scriptSha256 === null) return $output;
    require_once __DIR__ . '/repair_recipes.php';
    return westy_update_service_output($scriptSha256, $output) ?? $output;
}

/** Length-delimited output preserves NULL versus zero and arbitrary output bytes. */
function script_run_result_digest(string $status, ?int $exit, string $output): string
{
    script_run_result_state($status, $exit);
    return hash('sha256', $status . "\0" . ($exit === null ? 'null' : (string)$exit)
        . "\0" . script_run_result_output($output));
}

/** Count distinct targets; a late receipt replaces a category rather than adding one. */
function script_run_outcomes(array $run, array $targets): array
{
    $counts = ['pending' => 0, 'sent' => 0, 'succeeded' => 0, 'failed' => 0, 'unknown' => 0,
        'skipped' => 0, 'not_started' => 0, 'received' => 0];
    $epoch = ['succeeded' => 0, 'failed' => 0, 'unknown' => 0, 'received' => 0];
    foreach ($targets as $target) {
        $state = $target['state'];
        if ($state === 'unavailable') $state = empty($target['sent_at']) ? 'not_started' : 'unknown';
        if (!array_key_exists($state, $counts) || $state === 'received') throw new ScriptRunRefused('Invalid target state');
        $counts[$state]++;
        if ($target['result_received_at'] !== null) $counts['received']++;
        if ((int)$target['review_epoch'] !== (int)$run['review_epoch']) continue;
        if (array_key_exists($state, $epoch) && !empty($target['sent_at'])) $epoch[$state]++;
        if ($target['result_received_at'] !== null) $epoch['received']++;
    }
    return ['totals' => $counts, 'epoch' => $epoch];
}

/** Retry only known rolled-back database work, never an uncertain commit or an external effect. */
function script_run_retry_transaction(PDO $pdo, callable $body): mixed
{
    if ($pdo->inTransaction()) throw new LogicException('Script-run settlement requires a fresh transaction');
    for ($attempt = 1; $attempt <= 3; $attempt++) {
        $committing = false;
        try {
            if (!$pdo->beginTransaction()) throw new ScriptRunUnavailable('Script-run transaction unavailable');
            $result = $body();
            $committing = true;
            if (!$pdo->commit()) throw new ScriptRunUnavailable('Script-run commit unavailable');
            return $result;
        } catch (Throwable $error) {
            // 1213 normally rolls back the whole transaction; 1205 normally rolls
            // back only the statement. Explicitly discard any surviving transaction.
            if ($pdo->inTransaction() && !$pdo->rollBack()) {
                throw new ScriptRunUnavailable('Script-run rollback unavailable', 0, $error);
            }
            if ($committing || $attempt === 3 || !($error instanceof PDOException)
                || !in_array((int)($error->errorInfo[1] ?? 0), [1213, 1205], true)) throw $error;
            // Bounded backoff, outside all locks. Each attempt re-reads current rows/time.
            usleep($attempt * 20000);
        }
    }
    throw new LogicException('Script-run retry exhausted');
}

/** No implicit nesting: entering with a prior agent/job lock would invert L4. */
function script_run_transaction(PDO $pdo, int $runId, callable $body): mixed
{
    if ($pdo->inTransaction()) throw new LogicException('Script-run settlement requires a fresh transaction');
    $tenantId = tenant_require();
    script_run_id($runId);
    if (!script_runs_storage_available($pdo)) throw new ScriptRunUnavailable('Script-run storage unavailable');
    return script_run_retry_transaction($pdo, static function () use ($pdo, $tenantId, $runId, $body): mixed {
        $st = $pdo->prepare('SELECT id, status FROM tenants WHERE id=? FOR UPDATE');
        $st->execute([$tenantId]);
        $tenant = $st->fetch(PDO::FETCH_ASSOC);
        if (!$tenant) throw new ScriptRunRefused('Run unavailable');
        $run = tenant_query($pdo, 'SELECT * FROM script_runs WHERE tenant_id=? AND id=? FOR UPDATE',
            [$tenantId, $runId])->fetch(PDO::FETCH_ASSOC);
        if (!$run) throw new ScriptRunRefused('Run unavailable');
        try {
            $targets = tenant_query($pdo, 'SELECT * FROM script_run_targets
                WHERE tenant_id=? AND run_id=? ORDER BY agent_id FOR UPDATE', [$tenantId, $runId])->fetchAll(PDO::FETCH_ASSOC);
            if (count($targets) !== (int)$run['target_count'] || count($targets) > 500 || !$targets) {
                throw new ScriptRunRefused('Run target storage inconsistent');
            }
            $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
            return $body($run, $targets, $tenant, $now);
        } catch (ScriptRunRefused $refused) {
            $refused->runRevision = (int)$run['revision'];
            throw $refused;
        }
    });
}

/** Receipt locks its child and due siblings only; target summaries already supply all totals. */
function script_run_receipt_children(array $run, array $targets, array $tenant, string $now, int $jobId): array
{
    $closing = $run['closed_at'] !== null || $tenant['status'] !== 'active' || $run['expires_at'] <= $now;
    return array_values(array_filter($targets, static function (array $target) use ($closing, $now, $jobId): bool {
        if ($target['job_id'] === null) return false;
        if ((int)$target['job_id'] === $jobId) return true;
        if ($target['state'] === 'pending') return $closing;
        return $target['state'] === 'sent' && $target['result_received_at'] === null
            && ($target['slot_expires_at'] === null || $target['slot_expires_at'] <= $now);
    }));
}

/** Lock selected associated jobs before any repair row. Missing jobs retain target evidence. */
function script_run_lock_children(PDO $pdo, array $targets): array
{
    if (!$pdo->inTransaction()) throw new LogicException('Child locks require the ordered run transaction');
    $ordered = array_filter($targets, static fn(array $t): bool => $t['job_id'] !== null);
    usort($ordered, static fn(array $a, array $b): int => (int)$a['job_id'] <=> (int)$b['job_id']);
    $jobs = []; $repairs = [];
    foreach ($ordered as $target) {
        $st = $pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=? AND script_run_id=? FOR UPDATE');
        $st->execute([(int)$target['job_id'], (int)$target['agent_id'], (int)$target['run_id']]);
        $jobs[(int)$target['job_id']] = $st->fetch(PDO::FETCH_ASSOC) ?: null;
    }
    foreach ($ordered as $target) {
        // Installed delivery ownership cannot be substituted by an ordinary job receipt.
        try {
            $repairs[(int)$target['job_id']] = tenant_query($pdo, 'SELECT * FROM repair_executions
                WHERE tenant_id=? AND job_id=? AND agent_id=? FOR UPDATE',
                [tenant_require(), (int)$target['job_id'], (int)$target['agent_id']])->fetch(PDO::FETCH_ASSOC) ?: null;
        } catch (PDOException $error) {
            if (in_array((int)($error->errorInfo[1] ?? 0), [1146, 1054], true)) {
                throw new ScriptRunUnavailable('Script-run delivery storage unavailable', 0, $error);
            }
            throw $error;
        }
    }
    return [$jobs, $repairs];
}

/** Current client/credential/creator permissions are deliberately NOT receipt gates. */
function script_run_delivery_matches(array $run, array $target, ?array $job, ?array $repair): bool
{
    $creator = json_decode((string)$run['creator_snapshot_json'], true);
    $sent = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', (string)$target['sent_at'], new DateTimeZone('UTC'));
    if (!$sent || $sent->format('Y-m-d H:i:s') !== $target['sent_at']) return false;
    if (($target['state'] ?? '') === 'sent' && ($target['slot_expires_at'] ?? null) !== $sent->modify('+360 seconds')->format('Y-m-d H:i:s')) return false;
    return $job !== null && $repair !== null && $target['sent_at'] !== null
        && (int)$target['tenant_id'] === (int)$run['tenant_id'] && (int)$target['run_id'] === (int)$run['id']
        && $target['sent_at'] === $job['picked_at'] && $repair['delivered_at'] !== null
        && $repair['refused_at'] === null && $job['delivered_via'] === 'poll'
        && (int)$job['script_run_id'] === (int)$run['id']
        && (int)$target['job_id'] === (int)$job['id']
        && (int)$target['agent_id'] === (int)$job['agent_id']
        && (int)$repair['tenant_id'] === (int)$run['tenant_id']
        && (int)$repair['agent_id'] === (int)$target['agent_id']
        && (int)$repair['job_id'] === (int)$job['id']
        && $repair['owner_kind'] === 'operator' && $repair['session_id'] === null
        && (int)($creator['id'] ?? 0) > 0 && (int)$repair['subject_id'] === (int)$creator['id']
        && ($job['created_by'] === null || (int)$job['created_by'] === (int)$creator['id'])
        && $repair['approval_fingerprint'] === null
        && $job['job_type'] === $run['script_language']
        && hash_equals($run['script_sha256'], (string)$repair['script_sha256'])
        && hash_equals($run['script_sha256'], hash('sha256', (string)$job['payload']));
}

/** Only mutable evidence columns; membership, job link and dispatch attribution stay immutable. */
function script_run_store_target(PDO $pdo, array $target): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Target writes require the ordered run transaction');
    $write = tenant_query($pdo, 'UPDATE script_run_targets SET state=?, reason_code=?, job_status=?, exit_code=?,
        slot_expires_at=?, result_received_at=?, result_sha256=?, finished_at=?
        WHERE tenant_id=? AND run_id=? AND agent_id=?',
        [$target['state'], $target['reason_code'], $target['job_status'], $target['exit_code'],
         $target['slot_expires_at'], $target['result_received_at'], $target['result_sha256'], $target['finished_at'],
         tenant_require(), (int)$target['run_id'], (int)$target['agent_id']]);
    if ($write->rowCount() !== 1) throw new ScriptRunRefused('Target changed before evidence persistence');
}

function script_run_fold_result(PDO $pdo, array $run, array &$target, array $job, string $now, ?int $receiptAgent = null,
    ?string $receiptDigest = null): void
{
    $late = in_array($target['state'], ['unknown', 'unavailable'], true) || $run['closed_at'] !== null
        || ($target['slot_expires_at'] !== null && $target['slot_expires_at'] <= $now);
    $target['state'] = script_run_result_state($job['status'], $job['exit_code'] === null ? null : (int)$job['exit_code']);
    $target['reason_code'] = $target['state'] === 'unknown' ? 'missing_exit_code' : '';
    $target['job_status'] = $job['status'];
    $target['exit_code'] = $job['exit_code'] === null ? null : (int)$job['exit_code'];
    $target['slot_expires_at'] = null;
    $target['result_received_at'] = $now;
    $target['result_sha256'] = $receiptDigest ?? script_run_result_digest($job['status'], $target['exit_code'], (string)$job['output']);
    $target['finished_at'] = $now;
    script_run_store_target($pdo, $target);
    script_run_audit($pdo, null, $receiptAgent, $late ? 'late_result' : 'result',
        ['run_id' => (int)$run['id'], 'job_id' => (int)$job['id'], 'agent_id' => (int)$target['agent_id'],
         'job_status' => $job['status'], 'exit_code' => $target['exit_code'], 'review_epoch' => (int)$target['review_epoch']]);
}

/** Cancellation never changes a delivered job, even when its target row is corrupt. */
function script_run_close_target(PDO $pdo, array $run, array &$target, ?array $job, ?array $repair,
    string $reason, string $now): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Target closure requires the ordered run transaction');
    if ($target['state'] !== 'pending' || $target['sent_at'] !== null || $target['result_received_at'] !== null) throw new ScriptRunRefused('Target was delivered');
    if ($target['job_id'] !== null) {
        if (!$job || $job['picked_at'] !== null || !in_array($job['status'], ['queued', 'expired'], true)
            || ($repair && $repair['delivered_at'] !== null)) throw new ScriptRunRefused('Unclaimed child storage inconsistent');
        $expire = $pdo->prepare("UPDATE jobs SET status='expired', finished_at=COALESCE(finished_at,UTC_TIMESTAMP())
            WHERE id=? AND agent_id=? AND script_run_id=? AND status='queued' AND picked_at IS NULL");
        $expire->execute([(int)$job['id'], (int)$target['agent_id'], (int)$run['id']]);
        if ($job['status'] === 'queued' && $expire->rowCount() !== 1) throw new ScriptRunRefused('Unclaimed child changed');
        if ($repair) tenant_query($pdo, 'UPDATE repair_executions SET refused_at=COALESCE(refused_at,UTC_TIMESTAMP())
            WHERE tenant_id=? AND job_id=? AND agent_id=? AND delivered_at IS NULL',
            [tenant_require(), (int)$job['id'], (int)$target['agent_id']]);
        $target['job_status'] = 'expired';
    }
    $target['state'] = 'not_started';
    $target['reason_code'] = $reason;
    $target['slot_expires_at'] = null;
    $target['finished_at'] = $now;
    script_run_store_target($pdo, $target);
    script_run_audit($pdo, null, null, 'target_closed', ['run_id' => (int)$run['id'],
        'agent_id' => (int)$target['agent_id'], 'reason' => $reason]);
}

/** Untrustworthy child storage cannot veto other receipts or authorize writes to that child. */
function script_run_unavailable_target(PDO $pdo, array $run, array &$target, string $reason, string $now): void
{
    $target['state'] = 'unavailable';
    $target['reason_code'] = $reason;
    $target['slot_expires_at'] = null;
    $target['finished_at'] = $now;
    script_run_store_target($pdo, $target);
    script_run_audit($pdo, null, null, 'target_closed', ['run_id' => (int)$run['id'],
        'agent_id' => (int)$target['agent_id'], 'reason' => $reason]);
}

/** Finish due waits from already locked evidence. No new job and no receipt is invented. */
function script_run_fold_due(PDO $pdo, array &$run, array &$targets, array $jobs, array $repairs,
    array $tenant, string $now): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Reconciliation requires the ordered run transaction');
    $changed = false;
    $close = $run['closed_at'] !== null ? (string)$run['close_reason']
        : ($tenant['status'] !== 'active' ? 'tenant_access_changed' : ($run['expires_at'] <= $now ? 'deadline' : ''));
    if ($close !== '' && $run['closed_at'] === null) {
        $run['closed_at'] = $now; $run['close_reason'] = $close; $run['phase'] = 'closed'; $changed = true;
    }
    foreach ($targets as &$target) {
        // An omitted sibling is NOT a missing child. Receipts deliberately avoid
        // locking unrelated healthy/finished children while holding the tenant row.
        if ($target['job_id'] !== null && !array_key_exists((int)$target['job_id'], $jobs)) continue;
        $job = $jobs[(int)$target['job_id']] ?? null;
        $repair = $repairs[(int)$target['job_id']] ?? null;
        if ($target['state'] === 'pending' && $close !== '') {
            script_run_close_target($pdo, $run, $target, $job, $repair, $close, $now);
            $changed = true;
        } elseif ($target['sent_at'] !== null && $target['result_received_at'] === null) {
            if ($job && script_run_delivery_matches($run, $target, $job, $repair)
                && in_array($job['status'], ['done', 'error'], true)) {
                script_run_fold_result($pdo, $run, $target, $job, $now); $changed = true;
            } elseif ($target['state'] === 'sent' && (!$job || $target['slot_expires_at'] === null || $target['slot_expires_at'] <= $now)) {
                if (!$job || !script_run_delivery_matches($run, $target, $job, $repair)
                    || !in_array($job['status'], ['running', 'expired'], true)) {
                    script_run_unavailable_target($pdo, $run, $target,
                        $job ? 'delivery_inconsistent' : 'output_unavailable', $now);
                    $changed = true;
                    continue;
                }
                if ($job) {
                    $expire = $pdo->prepare("UPDATE jobs SET status='expired', finished_at=COALESCE(finished_at,UTC_TIMESTAMP())
                        WHERE id=? AND agent_id=? AND script_run_id=? AND status='running' AND picked_at=?");
                    $expire->execute([(int)$job['id'], (int)$target['agent_id'], (int)$run['id'], $target['sent_at']]);
                    if ($job['status'] === 'running' && $expire->rowCount() !== 1) throw new ScriptRunRefused('Delivered child changed');
                }
                $target['state'] = 'unknown';
                $target['reason_code'] = 'result_timeout';
                $target['job_status'] = 'expired';
                $target['slot_expires_at'] = null;
                $target['finished_at'] = $now;
                script_run_store_target($pdo, $target);
                script_run_audit($pdo, null, null, 'target_closed', ['run_id' => (int)$run['id'],
                    'agent_id' => (int)$target['agent_id'], 'reason' => $target['reason_code']]);
                $changed = true;
            }
        }
    }
    unset($target);
    return $changed;
}

/** Reuses parent/target locks; never clears a pause or reopens a closed run on late success. */
function script_run_finish(PDO $pdo, array $run, array $targets, string $now, bool $changed): array
{
    if (!$pdo->inTransaction()) throw new LogicException('Run writes require the ordered run transaction');
    $outcomes = script_run_outcomes($run, $targets);
    $total = $outcomes['totals']; $epoch = $outcomes['epoch'];
    if ($run['closed_at'] === null && $run['phase'] === 'pilot') {
        foreach ($targets as $target) {
            if ((int)$target['agent_id'] === (int)$run['pilot_agent_id'] && $target['sent_at'] !== null
                && !in_array($target['state'], ['pending', 'sent'], true)) {
                $run['phase'] = 'awaiting_release'; $changed = true;
            }
        }
    }
    if ($run['closed_at'] === null && $total['pending'] > 0 && $run['paused_at'] === null
        && script_run_should_pause($epoch['succeeded'], $epoch['failed'], $epoch['unknown'], (int)$run['resume_sample_floor'])) {
        $run['paused_at'] = $now; $run['pause_reason'] = 'outcome_threshold'; $changed = true;
        script_run_audit($pdo, null, null, 'paused', ['run_id' => (int)$run['id'],
            'failed' => $epoch['failed'], 'unknown' => $epoch['unknown'], 'received' => $epoch['received'],
            'evaluated' => $epoch['succeeded'] + $epoch['failed'] + $epoch['unknown'],
            'remaining' => $total['pending'], 'review_epoch' => (int)$run['review_epoch'], 'floor' => (int)$run['resume_sample_floor']]);
    }
    if ($total['pending'] === 0 && $run['closed_at'] === null) {
        $run['closed_at'] = $now; $run['close_reason'] = 'complete'; $run['phase'] = 'closed'; $changed = true;
    }
    if ($total['pending'] === 0 && $total['sent'] === 0 && $run['settled_at'] === null) {
        $run['settled_at'] = $now; $changed = true;
        script_run_audit($pdo, null, null, 'settled', ['run_id' => (int)$run['id'],
            'succeeded' => $total['succeeded'], 'failed' => $total['failed'], 'unknown' => $total['unknown'], 'received' => $total['received']]);
    }
    if ($changed) {
        $write = tenant_query($pdo, 'UPDATE script_runs SET phase=?, paused_at=?, pause_reason=?, closed_at=?,
            close_reason=?, settled_at=?, revision=revision+1 WHERE tenant_id=? AND id=?',
            [$run['phase'], $run['paused_at'], $run['pause_reason'], $run['closed_at'], $run['close_reason'],
             $run['settled_at'], tenant_require(), (int)$run['id']]);
        if ($write->rowCount() !== 1) throw new ScriptRunRefused('Run changed before evidence persistence');
    }
    return $outcomes + ['changed' => $changed];
}

/** Installed receipts remain usable with admission off. The API has authenticated this agent. */
function script_run_receive(PDO $pdo, array $authenticatedAgent, int $jobId, string $status, ?int $exit, string $output, ?string $launch = null): array
{
    $output = script_run_result_output($output);
    $digest = script_run_result_digest($status, $exit, $output);
    $agentId = script_run_id($authenticatedAgent['id'] ?? null);
    if (!script_runs_job_column($pdo)) throw new ScriptRunUnavailable('Script-run storage unavailable');
    // Discovery only; no authority and no lock before the tenant/run/target locks.
    $st = $pdo->prepare('SELECT script_run_id FROM jobs WHERE id=? AND agent_id=?');
    $st->execute([$jobId, $agentId]);
    $runId = (int)$st->fetchColumn();
    if ($runId < 1) throw new ScriptRunRefused('Run receipt unavailable');
    $receipt = script_run_transaction($pdo, $runId, static function (array $run, array $targets, array $tenant, string $now)
        use ($pdo, $authenticatedAgent, $agentId, $jobId, $status, $exit, $output, $digest): array {
        $st = $pdo->prepare('SELECT id, tenant_id, auth_token_hash, is_archived FROM agents WHERE id=? AND tenant_id=? FOR UPDATE');
        $st->execute([$agentId, tenant_require()]); $current = $st->fetch(PDO::FETCH_ASSOC);
        if (!$current || (int)$current['is_archived'] !== 0 || $tenant['status'] !== 'active'
            || !hash_equals((string)$current['auth_token_hash'], (string)($authenticatedAgent['auth_token_hash'] ?? ''))
            || (int)($authenticatedAgent['tenant_id'] ?? 0) !== tenant_require()) {
            throw new ScriptRunRefused('Receipt authentication changed');
        }
        $index = null;
        foreach ($targets as $i => $target) if ((int)$target['agent_id'] === $agentId && (int)$target['job_id'] === $jobId) $index = $i;
        if ($index === null) throw new ScriptRunRefused('Receipt has no committed delivery');
        $target = &$targets[$index];
        // A committed digest is durable receipt evidence. A lost-response retry
        // remains a no-write success even after repair/delivery storage changes.
        if ($target['result_sha256'] !== null) {
            if (!hash_equals($target['result_sha256'], $digest)) {
                script_run_audit($pdo, null, $agentId, 'result_conflict', ['run_id' => (int)$run['id'], 'job_id' => $jobId]);
                return ['ok' => true, 'conflict' => true];
            }
            return ['ok' => true];
        }
        [$jobs, $repairs] = script_run_lock_children($pdo,
            script_run_receipt_children($run, $targets, $tenant, $now, $jobId));
        if (!script_run_delivery_matches($run, $target, $jobs[$jobId] ?? null, $repairs[$jobId] ?? null)) {
            throw new ScriptRunRefused('Receipt has no committed delivery');
        }
        $job = $jobs[$jobId];
        if (!in_array($job['status'], ['running', 'expired', 'done', 'error'], true)) throw new ScriptRunRefused('Job was not delivered');
        // An already persisted terminal result is first evidence even if its summary was lost.
        $conflict = in_array($job['status'], ['done', 'error'], true)
            && !hash_equals(script_run_result_digest($job['status'], $job['exit_code'] === null ? null : (int)$job['exit_code'], (string)$job['output']), $digest);
        $receiptDigest = null;
        if (!in_array($job['status'], ['done', 'error'], true)) {
            // Keep exact wire identity for retries while storing only the reviewed service evidence.
            $receiptDigest = $digest;
            $output = script_run_result_output($output, $run['script_sha256']);
            $write = $pdo->prepare("UPDATE jobs SET status=?, exit_code=?, output=?, finished_at=UTC_TIMESTAMP()
                WHERE id=? AND agent_id=? AND script_run_id=? AND delivered_via='poll'
                  AND picked_at=? AND status IN ('running','expired')");
            $write->execute([$status, $exit, $output, $jobId, $agentId, (int)$run['id'], $target['sent_at']]);
            if ($write->rowCount() !== 1) throw new ScriptRunRefused('Delivery changed before result persistence');
            $job['status'] = $status; $job['exit_code'] = $exit; $job['output'] = $output;
        }
        script_run_fold_result($pdo, $run, $target, $job, $now, $agentId, $receiptDigest);
        unset($target);
        $jobs[$jobId] = $job;
        script_run_fold_due($pdo, $run, $targets, $jobs, $repairs, $tenant, $now);
        script_run_finish($pdo, $run, $targets, $now, true);
        if ($conflict) script_run_audit($pdo, null, $agentId, 'result_conflict', ['run_id' => (int)$run['id'], 'job_id' => $jobId]);
        return $conflict ? ['ok' => true, 'conflict' => true] : ['ok' => true];
    });
    // How the Agent started it, from mp_job_launch(). It says nothing about the result, which is kept by now, and never stands in its way.
    if ($launch !== null && !isset($receipt['conflict'])) try {
        if (script_runs_launch_column($pdo)) $pdo->prepare('UPDATE jobs SET launch=? WHERE id=? AND agent_id=? AND script_run_id=? AND launch IS NULL')
            ->execute([$launch, $jobId, $agentId, $runId]);
    } catch (Throwable $e) { error_log('job launch not saved: ' . $e::class); }
    return $receipt;
}

/** No HTTP route in this slice. The later controller supplies its authenticated operator and CSRF. */
function script_run_cancel(PDO $pdo, int $runId, int $actorId): array
{
    return script_run_transaction($pdo, $runId, static function (array $run, array $targets, array $tenant, string $now)
        use ($pdo, $actorId): array {
        $actor = tenant_query($pdo, 'SELECT id, tenant_id, role, is_active FROM users
            WHERE tenant_id=? AND id=? FOR UPDATE', [tenant_require(), $actorId])->fetch(PDO::FETCH_ASSOC);
        if (!$actor || !script_run_can_execute($actor, tenant_require()) || $tenant['status'] !== 'active') throw new ScriptRunRefused('Run access changed');
        [$jobs, $repairs] = script_run_lock_children($pdo, $targets);
        $changed = script_run_fold_due($pdo, $run, $targets, $jobs, $repairs, $tenant, $now);
        if ($run['closed_at'] === null) {
            $before = script_run_outcomes($run, $targets)['totals'];
            $run['closed_at'] = $now; $run['close_reason'] = 'cancelled'; $run['phase'] = 'closed'; $changed = true;
            tenant_query($pdo, 'UPDATE script_runs SET cancel_requested_by=?, cancel_requested_at=? WHERE tenant_id=? AND id=?',
                [$actorId, $now, tenant_require(), (int)$run['id']]);
            foreach ($targets as &$target) if ($target['state'] === 'pending') {
                script_run_close_target($pdo, $run, $target, $jobs[(int)$target['job_id']] ?? null,
                    $repairs[(int)$target['job_id']] ?? null, 'cancelled', $now);
            }
            unset($target);
            script_run_audit($pdo, $actorId, null, 'cancelled', ['run_id' => (int)$run['id'],
                'remaining' => $before['pending'], 'sent' => $before['sent']]);
        }
        return script_run_finish($pdo, $run, $targets, $now, $changed);
    });
}

function script_run_reconcile(PDO $pdo, int $runId): array
{
    require_once __DIR__ . '/script_run_controls.php';
    return script_run_transaction($pdo, $runId, static function (array $run, array $targets, array $tenant, string $now) use ($pdo): array {
        $reviews = $tenant['status'] === 'active' && $run['expires_at'] > $now
            ? script_run_pending_review($pdo, $run, $targets) : [];
        [$jobs, $repairs] = script_run_lock_children($pdo, $targets);
        $now = (string)$pdo->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
        $changed = script_run_fold_due($pdo, $run, $targets, $jobs, $repairs, $tenant, $now);
        $changed = script_run_apply_pending_review($pdo, $run, $targets, $reviews, $jobs, $repairs, $now) || $changed;
        return script_run_finish($pdo, $run, $targets, $now, $changed);
    });
}

/** Keyset pages avoid revisiting a run in one tick. Includes retained inactive-tenant work. */
function script_run_reconcile_tenant(PDO $pdo): array
{
    require_once __DIR__ . '/script_run_controls.php';
    $counts = ['examined' => 0, 'changed' => 0, 'storage_unavailable' => 0, 'internal_error' => 0];
    if (!script_runs_storage_available($pdo)) { $counts['storage_unavailable']++; return $counts; }
    $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id=?');
    $tenant->execute([tenant_require()]); $inactive = $tenant->fetchColumn() !== 'active';
    $after = 0;
    do {
        if ($inactive) {
            $ids = tenant_query($pdo, 'SELECT id FROM script_runs
                WHERE tenant_id=? AND id>? AND settled_at IS NULL ORDER BY id LIMIT 32',
                [tenant_require(), $after])->fetchAll(PDO::FETCH_COLUMN);
        } else {
            // Two index-backed streams: parent deadline and sent-target slot deadline.
            // Merge bounded ID pages, never load fleet bodies or a target JSON manifest.
            $deadlines = tenant_query($pdo, 'SELECT id FROM script_runs FORCE INDEX (idx_script_runs_due)
                WHERE tenant_id=? AND closed_at IS NULL AND expires_at<=UTC_TIMESTAMP() AND id>?
                ORDER BY id LIMIT 32', [tenant_require(), $after])->fetchAll(PDO::FETCH_COLUMN);
            $slots = tenant_query($pdo, "SELECT DISTINCT run_id FROM script_run_targets FORCE INDEX (idx_script_run_targets_tenant_slot)
                WHERE tenant_id=? AND state='sent' AND slot_expires_at<=UTC_TIMESTAMP() AND run_id>?
                ORDER BY run_id LIMIT 32", [tenant_require(), $after])->fetchAll(PDO::FETCH_COLUMN);
            // Discover offline intents too; the read-only preview below skips unchanged parents.
            $pending = tenant_query($pdo, 'SELECT id FROM script_runs FORCE INDEX (idx_script_runs_due)
                WHERE tenant_id=? AND closed_at IS NULL AND id>? ORDER BY id LIMIT 32',
                [tenant_require(), $after])->fetchAll(PDO::FETCH_COLUMN);
            $ids = array_values(array_unique(array_merge($deadlines, $slots, $pending), SORT_NUMERIC));
            sort($ids, SORT_NUMERIC); $ids = array_slice($ids, 0, 32);
        }
        foreach ($ids as $id) {
            $after = (int)$id;
            try {
                if (!script_run_reconcile_needed($pdo, (int)$id)) continue;
                $counts['examined']++;
                if (script_run_reconcile($pdo, (int)$id)['changed']) $counts['changed']++;
            }
            catch (Throwable) { $counts['internal_error']++; }
        }
    } while (count($ids) === 32);
    return $counts;
}
