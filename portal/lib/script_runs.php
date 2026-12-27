<?php
/**
 * Multi-computer scripts: storage contracts and schema-aware legacy exclusions.
 *
 * No include-time I/O, bootstrap, connection or schema probe.
 * No create/admission/claim transition or job writer lives in this foundation.
 * Installed settlement is explicitly loaded from script_run_lifecycle.php.
 * Snapshots are evidence, not authority: later callers must lock and verify current
 * catalog approval, roles, scope and guards before using them to admit work.
 * Explicit-PDO readers/audit expect the caller's existing bootstrap/tenancy seam.
 */
declare(strict_types=1);

/** Activation never changes the ownership of an already linked job. */
function script_runs_enabled(): bool
{
    $config = function_exists('cfg') ? cfg('script_runs', []) : [];
    return is_array($config) && ($config['enabled'] ?? null) === true;
}

function script_runs_missing_schema(PDOException $error): bool
{
    return in_array((int)($error->errorInfo[1] ?? 0), [1146, 1054], true)
        // The existing hermetic legacy-path tests also use SQLite, never production.
        || ((int)($error->errorInfo[1] ?? 0) === 1
            && preg_match('/no such (?:column: (?:jobs\.)?(?:script_run_id|launch)|table: (?:jobs|script_runs|script_run_targets))\b/i', $error->getMessage()) === 1);
}

/** Request-local, connection-specific cache; no bootstrap, connection or probe at include time. */
function script_runs_job_column(PDO $pdo): bool
{
    static $cache;
    $cache ??= new WeakMap();
    if (isset($cache[$pdo])) return $cache[$pdo];
    try {
        $statement = $pdo->query('SELECT script_run_id FROM jobs LIMIT 0');
        if (!$statement instanceof PDOStatement) throw new RuntimeException('Script-run column probe failed');
        $statement->closeCursor();
        return $cache[$pdo] = true;
    } catch (PDOException $error) {
        if (!script_runs_missing_schema($error)) throw $error;
        return $cache[$pdo] = false;
    }
}

/** Whether a job can keep how the Agent started it (2026-12-26_job_launch.sql). */
function script_runs_launch_column(PDO $pdo): bool
{
    static $cache;
    $cache ??= new WeakMap();
    if (isset($cache[$pdo])) return $cache[$pdo];
    try {
        $statement = $pdo->query('SELECT launch FROM jobs LIMIT 0');
        if (!$statement instanceof PDOStatement) throw new RuntimeException('Launch column probe failed');
        $statement->closeCursor();
        return $cache[$pdo] = true;
    } catch (PDOException $error) {
        if (!script_runs_missing_schema($error)) throw $error;
        return $cache[$pdo] = false;
    }
}

/**
 * A reviewed SQL slot, placed at the end of the outer WHERE before ORDER/LIMIT/FOR UPDATE.
 * Absent storage returns the original SQL byte for byte. The alias is a source-code constant.
 * This builder neither consults the switch nor queries parent storage.
 */
function script_runs_legacy_sql(PDO $pdo, string $sql, string $alias = 'jobs'): string
{
    if (substr_count($sql, '/*script_run_legacy*/') !== 1
        || preg_match('/^[a-z][a-z0-9_]*$/D', $alias) !== 1) {
        throw new InvalidArgumentException('Invalid script-run legacy query');
    }
    return str_replace('/*script_run_legacy*/', script_runs_job_column($pdo)
        ? ' AND ' . $alias . '.script_run_id IS NULL' : '', $sql);
}

function script_run_admin_body(PDO $pdo, int $id, int $uid): ?string
{
    // The signed-in admin who created the frozen row is the person authorizing this deferred job.
    $lock = $pdo->inTransaction() && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR SHARE' : '';
    $body = tenant_query($pdo, "SELECT r.script_body FROM script_runs r JOIN users u
        ON u.id=r.created_by AND u.tenant_id=r.tenant_id
        WHERE r.tenant_id=? AND r.id=? AND r.created_by=? AND u.is_active=1 AND u.role='admin'".$lock,
        [tenant_require(), $id, $uid])->fetchColumn();
    return is_string($body) ? $body : null;
}

/** Linkage is immutable after mint. Never trust caller-supplied job type/provenance. */
function script_runs_job_is_linked(PDO $pdo, int $jobId, ?int $agentId = null): bool
{
    if ($jobId <= 0 || !script_runs_job_column($pdo)) return false;
    $params = [$jobId];
    if ($agentId !== null) {
        $statement = $pdo->prepare('SELECT script_run_id FROM jobs WHERE id=? AND agent_id=?');
        $params[] = $agentId;
    } else {
        $statement = $pdo->prepare('SELECT script_run_id FROM jobs WHERE id=?');
    }
    $statement->execute($params);
    $link = $statement->fetchColumn();
    return $link !== false && $link !== null;
}

final class ScriptRunLinkedJob extends RuntimeException {}

function script_runs_assert_legacy_job(PDO $pdo, int $jobId, ?int $agentId = null): void
{
    if (script_runs_job_is_linked($pdo, $jobId, $agentId)) {
        throw new ScriptRunLinkedJob('Polling script-run handler required');
    }
}

/** Refuse unsettled linked work before reclaim; settled history does not block lifecycle operations. */
function script_runs_assert_legacy_tenant(PDO $pdo, int $tenantId): void
{
    if (!script_runs_job_column($pdo)) return;
    // Expired delivered work remains unknown; expiry before delivery and real
    // terminal receipts are settled. No parent-table dependency in partial schemas.
    $statement = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND j.script_run_id IS NOT NULL
          AND (j.status IN ('queued','running')
            OR (j.status IN ('done','error') AND j.exit_code IS NULL)
            OR (j.status='expired' AND j.picked_at IS NOT NULL)) LIMIT 1");
    $statement->execute([$tenantId]);
    if ($statement->fetchColumn() !== false) throw new ScriptRunLinkedJob('Script-run lifecycle handler required');
}

function script_run_id(mixed $value): int
{
    if ((!is_int($value) && !is_string($value))
        || preg_match('/^[1-9][0-9]{0,9}$/D', (string)$value) !== 1
        || (int)$value > 4294967295) {
        throw new InvalidArgumentException('Invalid script-run identity');
    }
    return (int)$value;
}

function script_run_hash(string $value): string
{
    if (preg_match('/^[a-f0-9]{64}$/D', $value) !== 1) {
        throw new InvalidArgumentException('Invalid script-run hash');
    }
    return $value;
}

/** Approval decisions use BIGINT UNSIGNED; retain their exact decimal ID without float conversion. */
function script_run_approval_id(mixed $value): string
{
    if ((!is_int($value) && !is_string($value))
        || preg_match('/^[1-9][0-9]{0,19}$/D', (string)$value) !== 1
        || (strlen((string)$value) === 20 && strcmp((string)$value, '18446744073709551615') > 0)) {
        throw new InvalidArgumentException('Invalid approval decision identity');
    }
    return (string)$value;
}

/** Reject over-limit input before deduplication; never silently truncate a selection. */
function script_run_target_ids(array $ids): array
{
    if (count($ids) < 1 || count($ids) > 500) {
        throw new InvalidArgumentException('Select between 1 and 500 computers');
    }
    $ids = array_values(array_unique(array_map('script_run_id', $ids), SORT_NUMERIC));
    sort($ids, SORT_NUMERIC);
    return $ids;
}

function script_run_text(mixed $value, int $limit, bool $emptyAllowed = false): string
{
    if (!is_string($value) || str_contains($value, "\0") || preg_match('//u', $value) !== 1
        || mb_strlen($value, 'UTF-8') > $limit || (!$emptyAllowed && trim($value) === '')) {
        throw new InvalidArgumentException('Invalid script-run text');
    }
    return $value;
}

/** Stable JSON for hashes and bounded snapshots; lists retain their explicit order. */
function script_run_canonical_json(array $value): string
{
    $normalize = static function (mixed $item, int $depth) use (&$normalize): mixed {
        if ($depth > 16) throw new InvalidArgumentException('Script-run material is too deeply nested');
        if (is_array($item)) {
            if (!array_is_list($item)) ksort($item, SORT_STRING);
            foreach ($item as $key => $child) $item[$key] = $normalize($child, $depth + 1);
            return $item;
        }
        if ($item === null || is_string($item) || is_int($item) || is_bool($item)) return $item;
        throw new InvalidArgumentException('Unsupported script-run material');
    };
    return json_encode($normalize($value, 0), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}

function script_run_options(array $options): array
{
    if (array_diff(array_keys($options), ['offline_policy', 'concurrency_limit', 'deadline_seconds', 'pilot_agent_id'])) {
        throw new InvalidArgumentException('Unknown script-run option');
    }
    $policy = array_key_exists('offline_policy', $options) ? $options['offline_policy'] : 'wait';
    $limit = array_key_exists('concurrency_limit', $options) ? $options['concurrency_limit'] : 10;
    $deadline = array_key_exists('deadline_seconds', $options) ? $options['deadline_seconds'] : 86400;
    if (!in_array($policy, ['wait', 'skip'], true) || !is_int($limit) || $limit < 1 || $limit > 25
        || !in_array($deadline, [3600, 14400, 86400, 604800], true)) {
        throw new InvalidArgumentException('Invalid script-run option');
    }
    return ['offline_policy' => $policy, 'concurrency_limit' => $limit, 'deadline_seconds' => $deadline,
        'pilot_agent_id' => isset($options['pilot_agent_id']) ? script_run_id($options['pilot_agent_id']) : null];
}

/** Whitelist identity fields: tokens, email/password hashes and preferences never enter the snapshot. */
function script_run_actor_snapshot(int $tenantId, array $user): array
{
    if (script_run_id($user['tenant_id'] ?? null) !== script_run_id($tenantId)
        || !in_array($user['role'] ?? null, ['admin', 'tech'], true)
        || !in_array($user['is_active'] ?? null, [1, '1', true], true)) {
        throw new InvalidArgumentException('Invalid script-run actor snapshot');
    }
    return ['id' => script_run_id($user['id'] ?? null), 'tenant_id' => $tenantId,
        'suite_subject' => script_run_text($user['suite_subject'] ?? '', 64, true),
        'display_name' => script_run_text($user['full_name'] ?? '', 128, true), 'role' => $user['role']];
}

/** The fingerprint comes from the canonical approval helper on locked current material, not a POST. */
function script_run_script_snapshot(int $tenantId, array $script, array $approval, string $currentFingerprint): array
{
    script_run_id($tenantId);
    $id = script_run_id($script['id'] ?? null);
    if (!array_key_exists('tenant_id', $script)
        || ($script['tenant_id'] !== null && script_run_id($script['tenant_id']) !== $tenantId)
        || script_run_id($approval['tenant_id'] ?? null) !== $tenantId
        || ($approval['subject_type'] ?? null) !== 'script'
        || script_run_id($approval['subject_id'] ?? null) !== $id
        || ($approval['decision'] ?? null) !== 'approved'
        || !hash_equals(script_run_hash($currentFingerprint), script_run_hash($approval['fingerprint'] ?? ''))
        || !in_array($script['language'] ?? null, ['powershell', 'cmd'], true)) {
        throw new InvalidArgumentException('Invalid script-run script/approval snapshot');
    }
    $body = $script['body'] ?? null;
    if (!is_string($body) || $body === '' || strlen($body) > 16777215 || preg_match('//u', $body) !== 1
        || str_contains($body, "\0")) {
        throw new InvalidArgumentException('Invalid script-run body');
    }
    $approvedAt = $approval['decided_at'] ?? '';
    if (!is_string($approvedAt)) throw new InvalidArgumentException('Invalid approval time');
    $date = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $approvedAt, new DateTimeZone('UTC'));
    if (!$date || $date->format('Y-m-d H:i:s') !== $approvedAt) {
        throw new InvalidArgumentException('Invalid approval time');
    }
    return ['script_id' => $id, 'script_name' => script_run_text($script['name'] ?? null, 160),
        'script_description' => script_run_text($script['description'] ?? '', 500, true),
        'script_version' => script_run_id($script['version'] ?? null), 'script_language' => $script['language'],
        'script_platform' => script_run_text($script['platform'] ?? $script['language'], 32),
        'script_risk' => script_run_text($script['risk_level'] ?? 'unknown', 16),
        'script_sha256' => hash('sha256', $body), 'script_body' => $body,
        'approval_fingerprint' => $currentFingerprint,
        'approval_snapshot_json' => script_run_canonical_json([
            'decision_id' => script_run_approval_id($approval['id'] ?? null), 'fingerprint' => $currentFingerprint,
            'approver_id' => isset($approval['decided_by']) ? script_run_id($approval['decided_by']) : null,
            'approver_name' => script_run_text($approval['approver_name'] ?? '', 128, true), 'approved_at' => $approvedAt,
        ])];
}

/** Server-only credential generation binding. Never store either raw token or auth_token_hash. */
function script_run_credential_sha256(string $agentUid, string $authTokenHash): string
{
    return hash('sha256', "milepost:script-run:credential:v1\0" . script_run_canonical_json([
        script_run_text($agentUid, 128), script_run_hash($authTokenHash),
    ]));
}

function script_run_target_snapshot(int $tenantId, array $agent, string $clientName): array
{
    if (script_run_id($agent['tenant_id'] ?? null) !== script_run_id($tenantId)) {
        throw new InvalidArgumentException('Unavailable computer');
    }
    return ['tenant_id' => $tenantId, 'agent_id' => script_run_id($agent['id'] ?? null),
        'client_id_snapshot' => isset($agent['client_id']) ? script_run_id($agent['client_id']) : null,
        'site_id_snapshot' => isset($agent['site_id']) ? script_run_id($agent['site_id']) : null,
        'group_id_snapshot' => isset($agent['group_id']) ? script_run_id($agent['group_id']) : null,
        'agent_uid_snapshot' => script_run_text($agent['agent_uid'] ?? null, 128),
        'computer_name' => script_run_text(($agent['display_name'] ?? '') ?: ($agent['hostname'] ?? ''), 255, true),
        'client_name' => script_run_text($clientName, 255, true),
        'credential_sha256' => script_run_credential_sha256($agent['agent_uid'], $agent['auth_token_hash'] ?? '')];
}

function script_run_request_key(string $key): string
{
    if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $key) !== 1) {
        throw new InvalidArgumentException('Invalid script-run request key');
    }
    return $key;
}

/** Hash server-frozen material; repeated IDs with contradictory snapshots are never collapsed. */
function script_run_request_sha256(array $script, array $targets, array $options, array $selection = []): string
{
    $ids = script_run_target_ids(array_column($targets, 'agent_id'));
    if (count($ids) !== count($targets)) throw new InvalidArgumentException('Duplicate or missing target snapshot');
    usort($targets, static fn(array $a, array $b): int => script_run_id($a['agent_id']) <=> script_run_id($b['agent_id']));
    foreach ($targets as &$target) $target['agent_id'] = script_run_id($target['agent_id']);
    unset($target);
    $options = script_run_options($options);
    if ($options['pilot_agent_id'] !== null && !in_array($options['pilot_agent_id'], $ids, true)) {
        throw new InvalidArgumentException('Pilot must be a selected computer');
    }
    return hash('sha256', script_run_canonical_json([
        'contract' => 1, 'script' => $script, 'targets' => $targets, 'options' => $options, 'selection' => $selection,
    ]));
}

function script_run_idempotency_matches(array $run, int $tenantId, int $actorId, string $key, string $hash): bool
{
    script_run_id($tenantId);
    script_run_id($actorId);
    script_run_request_key($key);
    script_run_hash($hash);
    return (string)($run['tenant_id'] ?? '') === (string)$tenantId
        && (string)($run['created_by'] ?? '') === (string)$actorId
        && hash_equals((string)($run['request_key'] ?? ''), $key)
        && hash_equals((string)($run['request_sha256'] ?? ''), $hash);
}

/** Terminal status alone cannot establish success or failure without an exit code. */
function script_run_result_state(string $status, ?int $exitCode): string
{
    if (!in_array($status, ['done', 'error'], true)) throw new InvalidArgumentException('Not a terminal result');
    if ($exitCode === null) return 'unknown';
    return $status === 'done' && $exitCode === 0 ? 'succeeded' : 'failed';
}

function script_run_resume_floor(int $remaining): int
{
    if ($remaining < 1 || $remaining > 500) throw new InvalidArgumentException('Invalid remaining target count');
    return max(5, intdiv($remaining + 49, 50));
}

/** Pure math only. Caller folds distinct epoch outcomes and checks pending targets under locks. */
function script_run_should_pause(int $succeeded, int $failed, int $unknown, int $floor = 0): bool
{
    $evaluated = $succeeded + $failed + $unknown;
    if (min($succeeded, $failed, $unknown) < 0 || $evaluated > 500
        || ($floor !== 0 && ($floor < 5 || $floor > 10))) {
        throw new InvalidArgumentException('Invalid script-run outcome counts');
    }
    $bad = $failed + $unknown;
    $threshold = $bad >= 3 || ($evaluated > 0 && $bad * 100 >= $evaluated * 20);
    return $unknown >= 3 || ($bad >= $floor && $threshold);
}

/** No snapshot/body projection or unscoped lookup; callable only after storage installation. */
function script_run_find_request(PDO $pdo, string $key): ?array
{
    $tenantId = tenant_require();
    $st = tenant_prepare($pdo, 'SELECT id, tenant_id, created_by, request_key, request_sha256, revision
        FROM script_runs WHERE tenant_id=? AND request_key=?');
    $st->execute([$tenantId, script_run_request_key($key)]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

function script_run_find_target(PDO $pdo, int $runId, int $agentId): ?array
{
    $tenantId = tenant_require();
    $st = tenant_prepare($pdo, 'SELECT st.* FROM script_run_targets st
        JOIN script_runs r ON r.id=st.run_id AND r.tenant_id=st.tenant_id
        WHERE st.tenant_id=? AND r.tenant_id=? AND st.run_id=? AND st.agent_id=?');
    $st->execute([$tenantId, $tenantId, script_run_id($runId), script_run_id($agentId)]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Required same-PDO audit: fails before any write without a transaction/scope or for unbounded detail. */
function script_run_audit(PDO $pdo, ?int $userId, ?int $agentId, string $event, array $facts): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Script-run audit requires the caller transaction');
    $tenantId = tenant_require();
    if (!in_array($event, ['created', 'dispatched', 'released', 'paused', 'resumed', 'withdrawn', 'superseded',
        'cancelled', 'target_closed', 'result', 'result_conflict', 'retried', 'exported', 'settled', 'late_result'], true)) {
        throw new InvalidArgumentException('Invalid script-run audit event');
    }
    // Structural allowlist: no script, output, credential, name or free-form data.
    $numeric = ['run_id', 'job_id', 'agent_id', 'script_id', 'source_run_id', 'successor_run_id', 'actor_id', 'creator_id', 'admission_revision',
        'selected', 'runnable', 'skipped', 'remaining', 'failed', 'unknown', 'succeeded', 'received',
        'evaluated', 'previous_epoch', 'review_epoch', 'floor', 'revision', 'rows', 'sent'];
    foreach ($facts as $key => $value) {
        if ($key === 'decision_id') {
            $facts[$key] = script_run_approval_id($value);
        } elseif (in_array($key, $numeric, true)) {
            if (!is_int($value) || $value < 0 || $value > 4294967295) throw new InvalidArgumentException('Invalid audit count');
        } elseif ($key === 'exit_code' && ($value === null || (is_int($value) && $value >= -2147483648 && $value <= 2147483647))) {
            // NULL is evidence of a missing exit, not success; Windows timeout exits can be negative.
        } elseif ($key === 'job_status' && in_array($value, ['done', 'error'], true)) {
        } elseif ($key === 'scope' && in_array($value, ['all','failed','unknown','waiting','succeeded','skipped','not_started'], true)) {
        } elseif ($key === 'generated_at' && is_string($value) && preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$/D', $value)) {
        } elseif ($key === 'reason' && in_array($value, ['cancelled', 'deadline', 'tenant_access_changed',
            'script_withdrawn', 'superseded', 'complete', 'result_timeout', 'output_unavailable', 'delivery_inconsistent',
            'credential_changed', 'assignment_changed', 'access_changed'], true)) {
            // Controlled lifecycle vocabulary only, never free-form output or a credential.
        } elseif (in_array($key, ['script_sha256', 'approval_fingerprint', 'search_sha256'], true) && is_string($value)) {
            script_run_hash($value);
        } else {
            throw new InvalidArgumentException('Unsupported script-run audit detail');
        }
    }
    script_run_id($facts['run_id'] ?? null);
    $detail = script_run_canonical_json($facts);
    if (strlen($detail) > 512) throw new InvalidArgumentException('Script-run audit detail exceeds 512 bytes');
    mp_audit_write($pdo, $tenantId, $userId, $agentId, 'script_run_' . $event, $detail, null, true);
}

/** All columns and required indexes, cached only for this connection/request. */
function script_runs_storage_available(PDO $pdo): bool
{
    static $cache;
    $cache ??= new WeakMap();
    if (isset($cache[$pdo])) return $cache[$pdo];
    if (!script_runs_job_column($pdo)) return $cache[$pdo] = false;
    try {
        tenant_query($pdo, 'SELECT id, tenant_id, created_by, creator_snapshot_json, request_key, request_sha256, retry_of_run_id, script_id, script_name, script_description, script_version, script_language, script_platform, script_risk, script_sha256, approval_fingerprint, approval_snapshot_json, script_body, selection_json, target_count, offline_policy, concurrency_limit, phase, pilot_agent_id, expires_at, released_by, released_at, paused_at, pause_reason, review_epoch, resume_sample_floor, admission_actor_id, admission_actor_json, admission_revision, resumed_by, resumed_at, cancel_requested_by, cancel_requested_at, closed_at, close_reason, settled_at, revision, created_at, updated_at FROM script_runs WHERE tenant_id=? LIMIT 0', [tenant_require()])->closeCursor();
        tenant_query($pdo, 'SELECT run_id, tenant_id, agent_id, client_id_snapshot, site_id_snapshot, group_id_snapshot, agent_uid_snapshot, computer_name, client_name, credential_sha256, state, reason_code, job_id, job_status, exit_code, sent_at, slot_expires_at, result_received_at, result_sha256, admission_actor_json, admission_revision, finished_at, review_epoch, last_considered_at, created_at, updated_at FROM script_run_targets WHERE tenant_id=? LIMIT 0', [tenant_require()])->closeCursor();
    } catch (PDOException $error) {
        if (!script_runs_missing_schema($error)) throw $error;
        return $cache[$pdo] = false;
    }
    $expected = [
        'script_runs.PRIMARY' => ['id', 0],
        'script_run_targets.PRIMARY' => ['run_id,agent_id', 0],
        'script_runs.uq_script_runs_id_tenant' => ['id,tenant_id', 0],
        'script_runs.uq_script_runs_request' => ['tenant_id,request_key', 0],
        'script_runs.idx_script_runs_due' => ['tenant_id,closed_at,expires_at,id', 1],
        'script_runs.idx_script_runs_history' => ['tenant_id,created_at,id', 1],
        'script_runs.idx_script_runs_retry' => ['retry_of_run_id', 1],
        'script_runs.idx_script_runs_catalog' => ['script_id,tenant_id,closed_at,id', 1],
        'script_run_targets.uq_script_run_targets_job' => ['job_id', 0],
        'script_run_targets.idx_script_run_targets_parent_tenant' => ['run_id,tenant_id', 1],
        'script_run_targets.idx_script_run_targets_agent_state' => ['agent_id,state,last_considered_at,run_id', 1],
        'script_run_targets.idx_script_run_targets_tenant_slot' => ['tenant_id,state,slot_expires_at,run_id', 1],
        'script_run_targets.idx_script_run_targets_tenant_sent' => ['tenant_id,sent_at,run_id', 1],
        'script_run_targets.idx_script_run_targets_run_state' => ['run_id,state,review_epoch', 1],
        'jobs.uq_jobs_script_run_agent' => ['script_run_id,agent_id', 0],
        'jobs.idx_jobs_script_run_status' => ['script_run_id,status,picked_at,id', 1],
    ];
    $rows = $pdo->query("SELECT TABLE_NAME, INDEX_NAME, COLUMN_NAME, NON_UNIQUE, SUB_PART, IS_VISIBLE
        FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()
          AND TABLE_NAME IN ('jobs','script_runs','script_run_targets') ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX")->fetchAll(PDO::FETCH_ASSOC);
    $actual = [];
    foreach ($rows as $row) {
        $row = array_change_key_case($row, CASE_LOWER);
        $key = $row['table_name'] . '.' . $row['index_name'];
        if (!isset($expected[$key])) continue;
        if ($row['sub_part'] !== null || $row['is_visible'] !== 'YES') return $cache[$pdo] = false;
        $actual[$key][0][] = $row['column_name'];
        $actual[$key][1] = (int)$row['non_unique'];
    }
    foreach ($expected as $key => [$columns, $nonUnique]) {
        if (!isset($actual[$key]) || implode(',', $actual[$key][0]) !== $columns
            || $actual[$key][1] !== $nonUnique) return $cache[$pdo] = false;
    }
    return $cache[$pdo] = true;
}

/** Current computer history cannot expose a previous tenant's linked output after reassignment. */
function script_runs_history_filter(PDO $pdo, string $alias = 'jobs'): array
{
    if (!in_array($alias, ['jobs', 'j'], true)) throw new InvalidArgumentException('Invalid job history alias');
    if (!script_runs_job_column($pdo)) return ['sql' => '1=1', 'params' => []];
    if (!script_runs_storage_available($pdo)) return ['sql' => $alias . '.script_run_id IS NULL', 'params' => []];
    $sql = '(jobs.script_run_id IS NULL OR EXISTS (SELECT 1 FROM script_run_targets st
        JOIN script_runs r ON r.id=st.run_id AND r.tenant_id=st.tenant_id
        WHERE st.tenant_id=? AND r.tenant_id=? AND st.run_id=jobs.script_run_id
          AND st.agent_id=jobs.agent_id AND st.job_id=jobs.id))';
    return ['sql' => str_replace('jobs.', $alias . '.', $sql), 'params' => [tenant_require(), tenant_require()]];
}

/** Match the admission phase and unsent target, regardless of the last reason.
 * A busy queue may clear before admission has even set a reason. */
function script_runs_waiting_on_execution(PDO $pdo, int $agentId, bool $lock): array
{
    return tenant_query($pdo,"SELECT r.id,r.script_name,r.creator_snapshot_json,r.created_at
        FROM script_run_targets t JOIN script_runs r ON r.id=t.run_id AND r.tenant_id=t.tenant_id
        JOIN agents a ON a.id=t.agent_id AND a.tenant_id=t.tenant_id
        WHERE t.tenant_id=? AND t.agent_id=? AND a.is_archived=0 AND t.client_id_snapshot<=>a.client_id
          AND t.state='pending' AND t.job_id IS NULL AND t.sent_at IS NULL
          AND r.closed_at IS NULL AND r.paused_at IS NULL AND r.cancel_requested_at IS NULL AND r.expires_at>UTC_TIMESTAMP()
          AND (r.phase IN ('all','rest') OR (r.phase='pilot' AND r.pilot_agent_id=t.agent_id))
        ORDER BY r.id".($lock?' FOR UPDATE':''),[tenant_require(),$agentId])->fetchAll(PDO::FETCH_ASSOC);
}
