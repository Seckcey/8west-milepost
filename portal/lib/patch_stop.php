<?php
/** Tenant-wide automatic update controls. The active tenant lock serializes changes with ticks and claims. */
declare(strict_types=1);

const PATCH_STOP_NOT_READY = 'Update controls need a database update. Nothing was changed.';
const PATCH_STOP_CANCELLED = 'Cancelled before pickup because ';
const PATCH_STOP_REFUSED = 'Install refused before delivery. ';

function patch_stop_parse_kb(string $input): ?string
{
    return preg_match('/^(?:KB)?([0-9]{4,10})$/iD', trim($input), $matches) ? 'KB' . $matches[1] : null;
}

function patch_stop_kb(string $input): string
{
    return patch_stop_parse_kb($input)
        ?? throw new DomainException('Enter 4 to 10 digits, with or without KB, such as KB123456.', 400);
}

/** Only absent columns mean the portal has shipped ahead of its migration. */
function patch_stop_settings(PDO $pdo): ?array
{
    try {
        $row = tenant_query($pdo, 'SELECT updates_stopped_at, updates_stopped_by, patch_blocked_kbs
            FROM tenant_settings WHERE tenant_id=?' . ($pdo->inTransaction() && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql' ? ' FOR UPDATE' : ''),
            [tenant_require()])->fetch(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if ($e->getCode() === '42S22') return null;
        throw $e;
    }
    $entries = json_decode($row['patch_blocked_kbs'] ?? '[]', false, 8, JSON_THROW_ON_ERROR);
    if (!is_array($entries) || count($entries) > 50) throw new UnexpectedValueException('Invalid update block list');
    $blocks = [];
    foreach ($entries as $entry) {
        $kb = is_string($entry->kb ?? null) ? patch_stop_parse_kb($entry->kb) : null;
        if ($kb === null || isset($blocks[$kb]) || !is_string($entry->at ?? null)
            || !is_int($entry->by ?? null) || !is_string($entry->note ?? null)) {
            throw new UnexpectedValueException('Invalid update block');
        }
        $blocks[$kb] = ['kb'=>$kb] + (array)$entry;
    }
    return ['stopped_at'=>$row['updates_stopped_at'] ?? null,
        'stopped_by'=>isset($row['updates_stopped_by']) ? (int)$row['updates_stopped_by'] : null, 'blocks'=>$blocks];
}

/** @return array{stopped_at:?string,stopped_by:?int,blocked_kbs:string[]} */
function patch_tenant_stop(PDO $pdo): array
{
    $state = patch_stop_settings($pdo);
    return ['stopped_at'=>$state['stopped_at'] ?? null, 'stopped_by'=>$state['stopped_by'] ?? null,
        'blocked_kbs'=>array_keys($state['blocks'] ?? [])];
}

/** The caller locked the current computer and the job or target. */
function patch_stop_automatic_reason(PDO $pdo, int $clientId, string $kbList, int $now, array $stop): ?string
{
    require_once __DIR__ . '/patch.php';
    $hold = patch_client_block($pdo, $clientId, $now, $stop);
    if ($hold !== null) return $hold['reason'];
    return array_intersect($stop['blocked_kbs'], patch_kb_sanitize($kbList, PHP_INT_MAX)) ? 'kb_blocked' : null;
}

/** An overdue restart could finish an update from either a scan or an installed rollout. */
function patch_stop_overdue_restart_allowed(PDO $pdo, int $agentId, int $clientId): bool
{
    try {
        $stop = patch_tenant_stop($pdo);
        if (patch_client_block($pdo, $clientId, time(), $stop) !== null) return false;
        if (!$stop['blocked_kbs']) return true;
        $status = $pdo->prepare('SELECT s.reboot_pending,s.pending_json FROM agent_patch_status s
            JOIN agents a ON a.id=s.agent_id WHERE a.tenant_id=? AND a.id=? FOR UPDATE');
        $status->execute([tenant_require(), $agentId]);
        $scan = $status->fetch(PDO::FETCH_ASSOC);
        if ($scan && (int)$scan['reboot_pending'] === 1) {
            $offers = json_decode($scan['pending_json'], true, 32, JSON_THROW_ON_ERROR);
            if (!is_array($offers) || !array_is_list($offers)) return false;
            foreach ($offers as $offer) {
                $kb = is_string($offer['kb'] ?? null) ? patch_stop_parse_kb($offer['kb']) : null;
                if (!$kb || in_array($kb, $stop['blocked_kbs'], true)) return false;
            }
        }
        $targets = tenant_query($pdo, "SELECT t.kb_list FROM patch_rollout_targets t
            JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
            WHERE r.tenant_id=? AND a.id=? AND t.state='installed' FOR UPDATE", [tenant_require(), $agentId]);
        foreach ($targets as $target) {
            if (array_intersect($stop['blocked_kbs'], patch_kb_sanitize($target['kb_list'], PHP_INT_MAX))) return false;
        }
        return true;
    } catch (Throwable $e) {
        require_once __DIR__.'/westy_stop.php';
        if (westy_stop_retryable_database_error($e)) throw $e;
        return false;
    }
}

/** Only the locked claim can refuse this reservation. Preserve its pickup stamp and never count it as cancelled. */
function patch_stop_refuse_realtime_install(PDO $pdo, int $agentId, int $jobId, string $reason): void
{
    $expired = $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs j JOIN agents a ON a.id=j.agent_id
        SET j.status='expired', j.finished_at=UTC_TIMESTAMP(), j.output=?
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.status='running' AND j.delivered_via='realtime' AND j.created_by IS NULL
          AND j.job_type IN ('patch_install','winget_install')/*script_run_legacy*/", 'j'));
    $expired->execute([$reason, tenant_require(), $agentId, $jobId]);
    if ($expired->rowCount() !== 1) throw new RuntimeException('Install refusal did not persist');
}

/** Both transports recheck the current computer and its current client under the claim locks. */
function patch_install_claim_allowed(PDO $pdo, int $agentId, array $job): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Install claim requires the job transaction');
    require_once __DIR__ . '/patch.php';
    $rows = tenant_query($pdo, "SELECT a.client_id, a.id AS agent_id, j.created_by, j.picked_at, j.status,
            t.id, t.state, t.kb_list, t.install_job_id, t.winget_job_id, r.id AS rollout_id
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        LEFT JOIN patch_rollout_targets t ON t.agent_id=a.id AND
            ((j.job_type='patch_install' AND t.install_job_id=j.id) OR (j.job_type='winget_install' AND t.winget_job_id=j.id))
        LEFT JOIN patch_rollouts r ON r.id=t.rollout_id AND r.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.job_type=? AND j.status IN ('queued','running') FOR UPDATE",
        [tenant_require(), $agentId, $job['id'], $job['job_type']])->fetchAll(PDO::FETCH_ASSOC);
    if (count($rows) !== 1) return false;
    $link = $rows[0];
    if ($link['status'] === 'queued' && $link['picked_at'] !== null) return false;
    if ($link['id'] !== null && $link['rollout_id'] === null) return false;
    $stop = patch_tenant_stop($pdo);
    $manual = $link['id'] === null && $link['created_by'] !== null;
    $numbers = $job['job_type'] === 'patch_install' ? $job['payload'] : '';
    $blocked = array_intersect($stop['blocked_kbs'], patch_kb_sanitize($numbers . ',' . $link['kb_list'], PHP_INT_MAX));
    $hold = $manual ? null : patch_client_block($pdo, (int)$link['client_id'], time(), $stop);
    if ($blocked) $hold ??= patch_hold_make('kb_blocked');
    if (!$manual && $link['id'] === null) $hold ??= patch_hold_make('restart_plan');
    if ($hold === null) return true;
    $why = $hold['reason'] === 'restart_plan' ? 'the update plan no longer exists.'
        : patch_hold_text($hold, ['blocked_kbs'=>array_values($blocked)])['reason'];
    $id = (int)$job['id'];
    require_once __DIR__ . '/repair_execution.php';
    if ($link['status'] === 'running') {
        if ($manual) return false;
        patch_stop_refuse_realtime_install($pdo, $agentId, $id, PATCH_STOP_REFUSED . $why);
    } elseif (!repair_execution_expire_unpicked_job($pdo, $agentId, $id, PATCH_STOP_CANCELLED . lcfirst($why), false)) {
        return false;
    }
    if ($link['id'] !== null && $link['state'] === 'installing') {
        $changed = [$id=>true];
        foreach ([$link['install_job_id'], $link['winget_job_id']] as $sibling) {
            if (!$sibling || (int)$sibling === $id) continue;
            if (repair_execution_expire_unpicked_job($pdo, $agentId, (int)$sibling, PATCH_STOP_CANCELLED . $why, false)) {
                $changed[(int)$sibling] = true;
            }
        }
        patch_stop_release_installs($pdo, $link, $changed, $hold['reason'] === 'kb_blocked');
        patch_rollout_hold_observe($pdo, ['id'=>$link['rollout_id'],'tenant_id'=>tenant_require()], $link, null, $hold, gmdate('Y-m-d H:i:s'));
    }
    return false;
}

/** Recheck the signed-in staff member after waiting for the tenant. */
function patch_stop_lock_settings(PDO $pdo, array $actor, bool $admin): array
{
    $tenant = tenant_require();
    if (!$pdo->inTransaction()) throw new LogicException('Update controls require a transaction');
    $role = tenant_query($pdo, 'SELECT role FROM users WHERE tenant_id=? AND id=? AND is_active=1 FOR UPDATE',
        [$tenant, $actor['id']])->fetchColumn();
    if ((int)($actor['tenant_id'] ?? 0) !== $tenant || !in_array($role, ['admin','tech'], true) || ($admin && $role !== 'admin')) {
        throw new DomainException('You do not have permission to change this update setting.', 403);
    }
    tenant_query($pdo, 'INSERT INTO tenant_settings (tenant_id) VALUES (?) ON DUPLICATE KEY UPDATE tenant_id=tenant_id', [$tenant]);
    return patch_stop_settings($pdo) ?? throw new DomainException(PATCH_STOP_NOT_READY, 409);
}

/** Keep a picked-up sibling and the KB scope needed to decide whether it may restart. */
function patch_stop_release_installs(PDO $pdo, array $row, array $changed, bool $showBlocked = false): void
{
    $wu = (int)$row['install_job_id'];
    $app = (int)$row['winget_job_id'];
    $keepWu = $wu && !isset($changed[$wu]);
    if ($app && !isset($changed[$app])) return;
    $reset = tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
        SET t.install_job_id=?, t.winget_job_id=NULL, t.kb_list=IF(?,t.kb_list,''), t.app_list='',
            t.state=?, t.attempts=t.attempts-IF(? AND t.attempts>0,1,0)
        WHERE r.tenant_id=? AND t.id=? AND t.agent_id=? AND t.state='installing'",
        [$keepWu ? $wu : null, (int)($keepWu || $showBlocked), $keepWu ? 'installing' : 'pending', (int)!$keepWu,
         tenant_require(), $row['id'], $row['agent_id']]);
    if ($reset->rowCount() !== 1) throw new RuntimeException('Install target changed');
}

/** Start with open jobs so a deleted target cannot hide an automatic install. */
function patch_stop_open_jobs(PDO $pdo, ?int $clientId, bool $includeManual, bool $lock): array
{
    require_once __DIR__ . '/script_runs.php';
    require_once __DIR__ . '/westy_stop.php';
    return tenant_query($pdo, script_runs_legacy_sql($pdo, "SELECT t.id, a.id AS agent_id, t.install_job_id, t.winget_job_id,
            t.kb_list, j.payload, j.job_type, j.id AS job_id, j.status, j.picked_at
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        LEFT JOIN patch_rollout_targets t ON t.agent_id=a.id AND (
            (j.job_type='patch_install' AND t.install_job_id=j.id) OR
            (j.job_type='winget_install' AND t.winget_job_id=j.id) OR
            (j.job_type='restart' AND t.reboot_job_id=j.id))
        LEFT JOIN patch_rollouts r ON r.id=t.rollout_id AND r.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND (? IS NULL OR a.client_id=?) AND (t.id IS NULL OR r.id IS NOT NULL)
          AND j.status IN ('queued','running') AND j.finished_at IS NULL AND (
            (j.job_type='restart' AND t.state='installed') OR
            (j.job_type IN ('patch_install','winget_install') AND (t.state='installing'
                OR (t.id IS NULL AND (j.created_by IS NULL OR (? AND j.job_type='patch_install'))))))
          /*script_run_legacy*/ ORDER BY a.id,j.id" . ($lock ? westy_stop_lock($pdo) : ''), 'j'),
        [tenant_require(),$clientId,$clientId,(int)$includeManual])->fetchAll(PDO::FETCH_ASSOC);
}

/** A native reservation is not a hand-out. Only count repairs with a delivery receipt and an open job. */
function patch_stop_running_repairs(PDO $pdo, ?int $clientId): array
{
    try {
        $jobs = tenant_query($pdo, "SELECT a.id AS agent_id,r.owner_kind,r.session_id,r.subject_id,j.id,j.payload
            FROM repair_executions r JOIN agents a ON a.id=r.agent_id AND a.tenant_id=r.tenant_id
            JOIN jobs j ON j.id=r.job_id AND j.agent_id=a.id
            WHERE r.tenant_id=? AND (? IS NULL OR a.client_id=?) AND r.delivered_at IS NOT NULL
              AND r.owner_kind IN ('westy','automation') AND j.status='running' AND j.finished_at IS NULL",
            [tenant_require(),$clientId,$clientId])->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if ($e->getCode()==='42S02') return []; // Older portals have no repair ledger.
        throw $e;
    }
    $active = [];
    foreach ($jobs as $job) {
        if ($job['owner_kind']==='westy') {
            $review = tenant_query($pdo, 'SELECT p.terminal_review_json FROM westy_diag_sessions s
                JOIN westy_diag_probes p ON p.session_id=s.id
                WHERE s.tenant_id=? AND s.agent_id=? AND s.id=? AND p.id=? AND p.job_id=?',
                [tenant_require(),$job['agent_id'],$job['session_id'],$job['subject_id'],$job['id']])->fetchColumn();
            if ((json_decode((string)$review,true)['stage']['name'] ?? null)!=='install_updates') continue;
            $kind = 'installs_running';
        } else {
            require_once __DIR__.'/script_catalog.php';
            if (!mp_catalog_window_restart('custom_restart_overdue_days:Windows', (string)$job['payload'])) continue;
            $kind = 'restarts_handed_off';
        }
        $active[] = ['kind'=>$kind,'agent_id'=>(int)$job['agent_id']];
    }
    return $active;
}

/** Current work only. Never derive a cancellation count from this read. */
function patch_stop_live_work(PDO $pdo): array
{
    $ids = ['installs_running'=>[], 'restarts_handed_off'=>[]];
    foreach (patch_stop_open_jobs($pdo, null, false, false) as $row) {
        if ($row['status'] === 'queued' && $row['picked_at'] === null) continue;
        $kind = $row['job_type'] === 'restart' ? 'restarts_handed_off' : 'installs_running';
        $ids[$kind][$row['agent_id']] = (int)$row['agent_id'];
    }
    foreach (patch_stop_running_repairs($pdo, null) as $job) {
        $ids[$job['kind']][$job['agent_id']] = $job['agent_id'];
    }
    return array_map('array_values', $ids);
}

/** Presentation data stays out of the saved block list and the delivery decision. */
function patch_stop_display_state(PDO $pdo, ?array $state): ?array
{
    if ($state === null) return null;
    $names = [];
    if ($state['stopped_by'] || $state['blocks']) {
        try {
            $names = tenant_query($pdo, "SELECT id, COALESCE(NULLIF(full_name,''),username)
                FROM users WHERE tenant_id=?", [tenant_require()])->fetchAll(PDO::FETCH_KEY_PAIR);
        } catch (Throwable $e) { error_log('Update control names unavailable. ' . get_class($e)); }
    }
    $name = static fn($id): string => ($names[$id] ?? '') ?: ($id ? 'Staff member #' . $id : 'staff');
    $state['stopped_name'] = $name($state['stopped_by']);
    foreach ($state['blocks'] as $kb=>$block) $state['blocks'][$kb]['by_name'] = $name($block['by']);
    if ($state['stopped_at'] !== null) {
        try { $state['live'] = patch_stop_live_work($pdo); }
        catch (Throwable $e) {
            error_log('Update work status unavailable. ' . get_class($e));
            $state['live'] = null;
        }
    }
    return $state;
}

function patch_stop_start_notice(PDO $pdo): array
{
    try {
        return patch_tenant_stop($pdo)['stopped_at'] === null ? []
            : ['warning'=>'Saved. This plan will not begin until an administrator has resumed updates.'];
    } catch (Throwable) {
        return ['warning'=>'Saved. The plan must wait until Milepost can check whether updates are stopped.'];
    }
}

/** Only the delivery transaction may close a running restart. Stop works on unpicked jobs. */
function patch_stop_cancel_queued(PDO $pdo, ?int $clientId, array $kbs, string $reason, string $restartHold = 'updates_stopped_all'): array
{
    if (!$pdo->inTransaction()) throw new LogicException('Update cancellation requires a transaction');
    if ($kbs) require_once __DIR__ . '/patch.php';
    $reason = PATCH_STOP_CANCELLED . $reason;
    $counts = ['installs'=>0, 'restarts'=>0, 'installs_running'=>0, 'restarts_handed_off'=>0];
    $computers = array_fill_keys(array_keys($counts), []);
    $cancelled = [];
    foreach (patch_stop_open_jobs($pdo, $clientId, (bool)$kbs, true) as $row) {
        if ($kbs) {
            $payload = $row['job_type'] === 'patch_install' ? $row['payload'] : '';
            if (!array_intersect($kbs, patch_kb_sanitize($row['kb_list'] . ',' . $payload, PHP_INT_MAX))) continue;
        }
        $agent = (int)$row['agent_id'];
        $job = (int)$row['job_id'];
        $restart = $row['job_type'] === 'restart';
        if ($row['status'] !== 'queued' || $row['picked_at'] !== null) {
            $kind = $restart ? 'restarts_handed_off' : 'installs_running';
        } elseif ($restart) {
            require_once __DIR__ . '/patch_restart_gate.php';
            patch_restart_expire($pdo, $agent, $job, PATCH_RESTART_STOP_OUTPUTS[$restartHold], true);
            $clear = tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                SET t.reboot_job_id=NULL WHERE r.tenant_id=? AND t.id=? AND t.agent_id=? AND t.state='installed'
                AND t.reboot_job_id=?", [tenant_require(),$row['id'],$agent,$job]);
            if ($clear->rowCount() !== 1) throw new RuntimeException('Restart target changed');
            $kind = 'restarts';
        } else {
            require_once __DIR__ . '/repair_execution.php';
            if (!repair_execution_expire_unpicked_job($pdo, $agent, $job, $reason, false)) continue;
            if ($row['id'] !== null) $cancelled[$row['id']][$job] = $row;
            $kind = 'installs';
        }
        ++$counts[$kind];
        $computers[$kind][$agent] = $agent;
    }
    foreach ($cancelled as $changed) patch_stop_release_installs($pdo, reset($changed), $changed);
    if (!$kbs) {
        foreach (patch_stop_running_repairs($pdo, $clientId) as $job) {
            ++$counts[$job['kind']];
            $computers[$job['kind']][$job['agent_id']] = $job['agent_id'];
        }
    }
    return $counts + ['computer_ids'=>array_map('array_values', $computers)];
}

function patch_stop_detail(array $result): string
{
    return sprintf('installs=%d restarts=%d installs_running=%d restarts_handed_off=%d',
        $result['installs'], $result['restarts'], $result['installs_running'], $result['restarts_handed_off']);
}

function patch_stop_client_audit(array $old, array $next, array $result): string
{
    $fields = array_flip(['revision','updates_paused_at','updates_paused_until','updates_stopped_at']);
    return json_encode(['client_id'=>(int)$old['client_id'], 'old'=>array_intersect_key($old,$fields),
        'new'=>array_intersect_key($next,$fields)] + array_diff_key($result,['computer_ids'=>true]), JSON_THROW_ON_ERROR);
}

function patch_stop_client_message(array $result): string
{
    $text = $result['installs'] . ($result['installs'] === 1 ? ' install' : ' installs') . ' cancelled. '
        . $result['restarts'] . ($result['restarts'] === 1 ? ' restart' : ' restarts') . ' cancelled.';
    foreach (['installs_running'=>'Already installing on', 'restarts_handed_off'=>'Restart already sent to'] as $key=>$label) {
        $ids = $result['computer_ids'][$key];
        if ($ids) $text .= " $label computer" . (count($ids)===1 ? '' : 's') . ' #' . implode(', #',$ids) . '.';
    }
    return $text;
}

function patch_tenant_stop_set(PDO $pdo, array $actor): array
{
    if ($pdo->inTransaction()) throw new LogicException('Stop must commit before cancellation');
    $saved = mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor): array {
        patch_stop_lock_settings($pdo, $actor, false);
        tenant_query($pdo, 'UPDATE tenant_settings SET updates_stopped_at=UTC_TIMESTAMP(), updates_stopped_by=?
            WHERE tenant_id=? AND updates_stopped_at IS NULL', [$actor['id'],tenant_require()]);
        mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_stop_all', 'Automatic updates stopped', '', true);
        return patch_stop_settings($pdo);
    });
    try {
        return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor): array {
            $state = patch_stop_settings($pdo);
            if ($state['stopped_at'] === null) return ['state'=>$state, 'warning'=>'Another administrator has already resumed updates.'];
            $result = patch_stop_cancel_queued($pdo, null, [], 'automatic updates were stopped.');
            mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_stop_cancellations', patch_stop_detail($result), '', true);
            return $result + ['state'=>$state];
        });
    } catch (Throwable $e) {
        return patch_stop_cancellation_failure($saved, 'Automatic updates are stopped.', $e);
    }
}

function patch_stop_cancellation_failure(array $state, string $message, Throwable $error): array
{
    error_log('Update cancellation failed after saving the setting. ' . get_class($error));
    return ['state'=>$state, 'cancellation_failed'=>true, 'warning'=>$message
        . ' Some queued work could not be cancelled. It will be refused at pickup while this setting is in effect. Retry cancellation.'];
}

function patch_tenant_stop_clear(PDO $pdo, array $actor): array
{
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor): array {
        patch_stop_lock_settings($pdo, $actor, true);
        tenant_query($pdo, 'UPDATE tenant_settings SET updates_stopped_at=NULL, updates_stopped_by=NULL WHERE tenant_id=?',
            [tenant_require()]);
        mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_resume_all', '', '', true);
        return ['state'=>patch_stop_settings($pdo)];
    });
}

function patch_kb_block(PDO $pdo, array $actor, string $kb, string $note): array
{
    if ($pdo->inTransaction()) throw new LogicException('Block must commit before cancellation');
    $kb = patch_stop_kb($kb);
    $saved = mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor,$kb,$note): array {
        $blocks = patch_stop_lock_settings($pdo, $actor, false)['blocks'];
        $note = trim($note);
        if (!mb_check_encoding($note, 'UTF-8') || mb_strlen($note) > 255 || preg_match('/[\x00-\x1f]/', $note)) {
            throw new DomainException('Use a short note of up to 255 characters on one line.', 400);
        }
        if (!isset($blocks[$kb]) && count($blocks) >= 50) {
            throw new DomainException('There are already 50 blocked updates. Unblock one before adding another.', 409);
        }
        $blocks[$kb] ??= ['kb'=>$kb, 'at'=>gmdate('Y-m-d H:i:s'), 'by'=>(int)$actor['id'], 'note'=>$note];
        tenant_query($pdo, 'UPDATE tenant_settings SET patch_blocked_kbs=? WHERE tenant_id=?',
            [json_encode(array_values($blocks), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), tenant_require()]);
        mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_kb_block', $kb, '', true);
        return patch_stop_settings($pdo);
    });
    try {
        return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor,$kb): array {
            $state = patch_stop_settings($pdo);
            if (!isset($state['blocks'][$kb])) return ['state'=>$state, 'warning'=>"$kb was already unblocked by an administrator."];
            $result = patch_stop_cancel_queued($pdo, null, [$kb], "$kb was blocked.", 'kb_blocked');
            mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_kb_cancellations', $kb . ' ' . patch_stop_detail($result), '', true);
            return $result + ['state'=>$state];
        });
    } catch (Throwable $e) {
        return patch_stop_cancellation_failure($saved, "$kb is blocked.", $e);
    }
}

function patch_kb_unblock(PDO $pdo, array $actor, string $kb): array
{
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor,$kb): array {
        $blocks = patch_stop_lock_settings($pdo, $actor, true)['blocks'];
        $kb = patch_stop_kb($kb);
        unset($blocks[$kb]);
        tenant_query($pdo, 'UPDATE tenant_settings SET patch_blocked_kbs=? WHERE tenant_id=?',
            [$blocks ? json_encode(array_values($blocks), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE) : null, tenant_require()]);
        mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_kb_unblock', $kb, '', true);
        return ['state'=>patch_stop_settings($pdo)];
    });
}
