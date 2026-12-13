<?php
/** Tenant-wide automatic update controls. The active tenant lock serializes changes with ticks and claims. */
declare(strict_types=1);

const PATCH_STOP_NOT_READY = 'Update controls need a database update. Nothing was changed.';
const PATCH_STOP_CANCELLED = 'Cancelled before pickup because ';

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
            FROM tenant_settings WHERE tenant_id=?' . ($pdo->inTransaction() ? ' FOR UPDATE' : ''),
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

/** A block can arrive after a manual install was queued. Never hand it out on either transport. */
function patch_install_claim_allowed(PDO $pdo, int $agentId, array $job): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Install claim requires the job transaction');
    require_once __DIR__ . '/patch.php';
    $rows = tenant_query($pdo, "SELECT a.client_id, j.created_by, j.picked_at, j.status, t.kb_list, t.id AS target_id, r.id AS rollout_id
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        LEFT JOIN patch_rollout_targets t ON t.agent_id=a.id AND
            ((j.job_type='patch_install' AND t.install_job_id=j.id) OR (j.job_type='winget_install' AND t.winget_job_id=j.id))
        LEFT JOIN patch_rollouts r ON r.id=t.rollout_id AND r.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.job_type=? FOR UPDATE",
        [tenant_require(), $agentId, $job['id'], $job['job_type']])->fetchAll(PDO::FETCH_ASSOC);
    if (count($rows) !== 1) return false;
    $link = $rows[0];
    if ($link['status'] === 'queued' && $link['picked_at'] !== null) return false;
    $stop = patch_tenant_stop($pdo);
    if ($job['job_type'] === 'patch_install') {
        $blocked = array_intersect($stop['blocked_kbs'], patch_kb_sanitize($job['payload'], PHP_INT_MAX));
        if ($blocked) {
            // Older blocks can still have a manual job in the polling queue.
            if ($link['target_id'] === null && $link['created_by'] !== null && $link['status'] === 'queued') {
                require_once __DIR__ . '/repair_execution.php';
                repair_execution_expire_unpicked_job($pdo, $agentId, (int)$job['id'],
                    PATCH_STOP_CANCELLED . reset($blocked) . ' was blocked.', false);
            }
            return false;
        }
    }
    if ($link['target_id'] === null && $link['created_by'] !== null) return true;
    if ($link['target_id'] !== null && $link['rollout_id'] === null) return false;
    return patch_stop_automatic_reason($pdo, (int)$link['client_id'], (string)$link['kb_list'], time(), $stop) === null;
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

/** Only the delivery transaction may close a running restart. Stop works on unpicked jobs. */
function patch_stop_cancel_queued(PDO $pdo, ?int $clientId, array $kbs, string $reason, string $restartHold = 'updates_stopped_all'): array
{
    if (!$pdo->inTransaction()) throw new LogicException('Update cancellation requires a transaction');
    if ($kbs) require_once __DIR__ . '/patch.php';
    require_once __DIR__ . '/script_runs.php';
    require_once __DIR__ . '/westy_stop.php';
    $reason = PATCH_STOP_CANCELLED . $reason;
    $tenant = tenant_require();
    $counts = ['installs'=>0, 'restarts'=>0, 'installs_running'=>0, 'restarts_handed_off'=>0];
    $computers = array_fill_keys(array_keys($counts), []);
    // The same tenant, computer and job locks as a claim. Include earlier runs and computers without a client.
    $rows = tenant_query($pdo, script_runs_legacy_sql($pdo, "SELECT t.id, t.agent_id, t.kb_list, t.install_job_id,
            t.winget_job_id, j.job_type, j.id AS job_id, j.status, j.picked_at
        FROM patch_rollouts r JOIN patch_rollout_targets t ON t.rollout_id=r.id
        JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        JOIN jobs j ON j.agent_id=a.id AND (
            (t.state='installing' AND j.status IN ('queued','running') AND (
                (j.id=t.install_job_id AND j.job_type='patch_install') OR
                (j.id=t.winget_job_id AND j.job_type='winget_install'))) OR
            (t.state='installed' AND j.id=t.reboot_job_id AND j.job_type='restart'
                AND (j.status IN ('queued','running') OR j.picked_at IS NOT NULL)))
        WHERE r.tenant_id=? AND (? IS NULL OR a.client_id=?)/*script_run_legacy*/
        ORDER BY a.id,j.id" . westy_stop_lock($pdo), 'j'), [$tenant, $clientId, $clientId]);
    $cancelled = [];
    foreach ($rows->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if ($kbs && !array_intersect($kbs, patch_kb_sanitize($row['kb_list'], PHP_INT_MAX))) continue;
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
                AND t.reboot_job_id=?", [$tenant,$row['id'],$agent,$job]);
            if ($clear->rowCount() !== 1) throw new RuntimeException('Restart target changed');
            $kind = 'restarts';
        } else {
            require_once __DIR__ . '/repair_execution.php';
            if (!repair_execution_expire_unpicked_job($pdo, $agent, $job, $reason, false)) continue;
            $cancelled[$row['id']][$job] = $row;
            $kind = 'installs';
        }
        ++$counts[$kind];
        $computers[$kind][$agent] = $agent;
    }
    foreach ($cancelled as $target => $changed) {
        $row = reset($changed);
        $wu = (int)$row['install_job_id'];
        $app = (int)$row['winget_job_id'];
        // A cancelled sibling is not a failed install. Keep any picked-up track and its verification evidence.
        $keepWu = $wu && !isset($changed[$wu]);
        // Keep the cancelled Windows job as evidence of the KB scope until its app sibling settles.
        if ($app && !isset($changed[$app])) continue;
        $reset = tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.install_job_id=?, t.winget_job_id=NULL, t.kb_list=IF(?,t.kb_list,''), t.app_list='',
                t.state=?, t.attempts=t.attempts-IF(? AND t.attempts>0,1,0)
            WHERE r.tenant_id=? AND t.id=? AND t.agent_id=? AND t.state='installing'",
            [$keepWu ? $wu : null, (int)$keepWu, $keepWu ? 'installing' : 'pending', (int)!$keepWu,
             $tenant, $target, $row['agent_id']]);
        if ($reset->rowCount() !== 1) throw new RuntimeException('Install target changed');
    }
    // A manual install has no rollout target. Only a matching KB block applies to it.
    if ($kbs) {
        require_once __DIR__ . '/repair_execution.php';
        $manual = tenant_query($pdo, script_runs_legacy_sql($pdo, "SELECT j.id, j.agent_id, j.payload, j.status, j.picked_at
            FROM jobs j JOIN agents a ON a.id=j.agent_id
            WHERE a.tenant_id=? AND (? IS NULL OR a.client_id=?) AND j.created_by IS NOT NULL
              AND j.job_type='patch_install' AND j.status IN ('queued','running')/*script_run_legacy*/
              AND NOT EXISTS (SELECT 1 FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
                  WHERE r.tenant_id=a.tenant_id AND t.agent_id=a.id AND t.install_job_id=j.id)
            ORDER BY a.id,j.id FOR UPDATE", 'j'), [$tenant,$clientId,$clientId]);
        foreach ($manual->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if (!array_intersect($kbs, patch_kb_sanitize($row['payload'], PHP_INT_MAX))) continue;
            $agent = (int)$row['agent_id'];
            if ($row['status'] !== 'queued' || $row['picked_at'] !== null) {
                $kind = 'installs_running';
            } else {
                if (!repair_execution_expire_unpicked_job($pdo, $agent, (int)$row['id'], $reason, false)) continue;
                $kind = 'installs';
            }
            ++$counts[$kind];
            $computers[$kind][$agent] = $agent;
        }
    }
    return $counts + ['computer_ids'=>array_map('array_values', $computers)];
}

function patch_stop_detail(array $result): string
{
    return sprintf('installs=%d restarts=%d installs_running=%d restarts_handed_off=%d',
        $result['installs'], $result['restarts'], $result['installs_running'], $result['restarts_handed_off']);
}

function patch_tenant_stop_set(PDO $pdo, array $actor): array
{
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor): array {
        patch_stop_lock_settings($pdo, $actor, false);
        tenant_query($pdo, 'UPDATE tenant_settings SET updates_stopped_at=UTC_TIMESTAMP(), updates_stopped_by=?
            WHERE tenant_id=? AND updates_stopped_at IS NULL', [$actor['id'],tenant_require()]);
        $result = patch_stop_cancel_queued($pdo, null, [], 'automatic updates were stopped.');
        mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_stop_all', patch_stop_detail($result), '', true);
        return $result + ['state'=>patch_stop_settings($pdo)];
    });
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
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($actor,$kb,$note): array {
        $blocks = patch_stop_lock_settings($pdo, $actor, false)['blocks'];
        $kb = patch_stop_kb($kb);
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
        $result = patch_stop_cancel_queued($pdo, null, [$kb], "$kb was blocked.", 'kb_blocked');
        mp_audit_write($pdo, tenant_require(), (int)$actor['id'], null, 'patch_kb_block', $kb . ' ' . patch_stop_detail($result), '', true);
        return $result + ['state'=>patch_stop_settings($pdo)];
    });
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
