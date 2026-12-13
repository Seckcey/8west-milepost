<?php
declare(strict_types=1);
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/patch_stop.php';

const PATCH_RESTART_COMMENT = 'Milepost is restarting this computer to finish approved updates. Save your work now.';
const PATCH_RESTART_HELD = 'Restart held: outside the maintenance window';
const PATCH_RESTART_PERSON = 'Restart held: a person must restart this computer';
const PATCH_RESTART_BUSY = 'Restart held: another job may still be running';
const PATCH_RESTART_WARNING_HELD = 'Restart held: the job did not include the required 5-minute warning';
const PATCH_RESTART_STOP = 'Restart held: automatic updates are stopped for all computers';
const PATCH_RESTART_PLAN = 'Restart held: the update plan is not running';
// Only exact pre-delivery outcomes can release a real-time reservation from the busy check.
const PATCH_RESTART_STOP_OUTPUTS = [
    'updates_stopped_all' => PATCH_RESTART_STOP,
    'client_stopped' => 'Restart held: Westy is stopped for this client',
    'updates_stopped' => 'Restart held: updates are stopped for this client',
    'updates_paused' => 'Restart held: updates are paused for this client',
    'kb_blocked' => 'Restart held: a Windows update is blocked',
    'restart_plan' => PATCH_RESTART_PLAN,
    'restart_policy' => 'Restart held: the restart rule could not be read',
];
const PATCH_RESTART_BUSY_LIMIT = 12 * 3600;
const PATCH_RESTART_WARNING = 300;
const PATCH_RESTART_BUTTON_WARNING = 30;
const PATCH_RESTART_BOOT_MARGIN = 120;
const PATCH_RESTART_SAMPLE_FRESH = 180;
const PATCH_RESTART_SAMPLE_WAIT = 900;
const PATCH_RESTART_ALREADY_DONE = 'Restart not sent: this computer was already restarted after the updates';

/** Only a complete, recognized workstation caption can authorize an automatic restart. */
function patch_restart_workstation_caption(mixed $caption): bool
{
    if (!is_string($caption)) return false;
    $caption = preg_replace('/\s+/u', ' ', str_replace(['®','™'], '', $caption));
    if ($caption === null || !preg_match('/\A(?:microsoft )?windows (?:10|11) (.+)\z/', strtolower(trim($caption, ' ')), $match)) {
        return false;
    }
    $edition = $match[1];
    return in_array($edition, [
        'home', 'home n', 'home single language', 'pro', 'pro n', 'pro for workstations',
        'pro education', 'education', 'education n', 'enterprise', 'enterprise n',
        'iot enterprise', 'iot enterprise ltsc', 'business', 'se',
    ], true) || preg_match('/\A(?:enterprise (?:ltsc|ltsb)|iot enterprise ltsc) [0-9]{4}\z/', $edition) === 1;
}

function patch_restart_requires_person(array $agent): bool
{
    return !patch_restart_workstation_caption($agent['os_name'] ?? null)
        || !patch_restart_workstation_caption($agent['inventory_os'] ?? null);
}

/** Inventory replaces one snapshot per computer under the same tenant and agent locks as delivery. */
function patch_restart_inventory_captions(PDO $pdo, ?int $agentId = null): array
{
    $params = [tenant_require()];
    if ($agentId !== null) $params[] = $agentId;
    try {
        $read = $pdo->prepare("SELECT a.id, CASE WHEN JSON_VALID(i.data_json)
                THEN JSON_UNQUOTE(JSON_EXTRACT(i.data_json, '$.system.os')) END AS caption
            FROM inventory i JOIN agents a ON a.id=i.agent_id
            WHERE a.tenant_id=? AND a.is_archived=0" . ($agentId === null ? '' : ' AND a.id=?'));
        $read->execute($params);
        return $read->fetchAll(PDO::FETCH_KEY_PAIR);
    } catch (PDOException $e) {
        patch_restart_lookup_failed($e, $agentId ?? 0);
        return [];
    }
}

/** Always read inventory again at the last gate, even after resolving a cached rule. */
function patch_restart_needs_person_now(PDO $pdo, int $agentId, array $agent): bool
{
    if (!patch_restart_workstation_caption($agent['os_name'] ?? null)) return true;
    $agent['inventory_os'] = patch_restart_inventory_captions($pdo, $agentId)[$agentId] ?? null;
    return patch_restart_requires_person($agent);
}

/** Compare the server's UTC sample with install completion and the last patch scan. */
function patch_restart_boot_evidence(?array $metric, ?int $lastScanTs, int $afterTs, int $nowTs): array
{
    $sampledAt = $metric['sampled_at'] ?? null;
    $sampleTs = is_string($sampledAt) && $sampledAt !== '' ? strtotime($sampledAt . ' UTC', $nowTs) : false;
    $uptime = $metric['uptime_secs'] ?? null;
    if ($sampleTs === false || $sampleTs > $nowTs + PATCH_RESTART_BOOT_MARGIN
        || !(is_int($uptime) || is_string($uptime)) || !ctype_digit((string)$uptime)) {
        return ['state' => 'unknown', 'boot_ts' => null, 'sample_ts' => $sampleTs === false ? null : $sampleTs];
    }

    $bootTs = $sampleTs - (int)$uptime;
    // Even an old sample can prove a boot. Only a fresh sample can rule one out.
    if ($bootTs > $afterTs + PATCH_RESTART_BOOT_MARGIN && ($lastScanTs === null || $bootTs > $lastScanTs)) {
        $state = 'booted';
    } else {
        $state = $nowTs - $sampleTs <= PATCH_RESTART_SAMPLE_FRESH ? 'not_booted' : 'unknown';
    }
    return ['state' => $state, 'boot_ts' => $bootTs, 'sample_ts' => $sampleTs];
}

/** Only a usable, recently stale measurement can delay minting, and only until the install deadline. */
function patch_restart_wait_for_sample(array $boot, int $installDone, int $nowTs): bool
{
    return $boot['state'] === 'unknown' && $boot['boot_ts'] !== null
        && $nowTs - $boot['sample_ts'] < PATCH_RESTART_SAMPLE_WAIT
        && $nowTs < $installDone + PATCH_RESTART_SAMPLE_WAIT;
}

/** A serialization failure invalidates the surrounding claim or rollout transaction. */
function patch_restart_serialization_failure(PDOException $e): bool
{
    return (string)$e->getCode() === '40001' || ($e->errorInfo[0] ?? null) === '40001';
}

function patch_restart_lookup_failed(PDOException $e, int $agentId): void
{
    if (patch_restart_serialization_failure($e)) throw $e;
    error_log("Update rollout could not read restart evidence for computer $agentId (SQLSTATE " . $e->getCode() . ').');
}

function patch_restart_boot_state(PDO $pdo, int $agentId, int $afterTs, int $nowTs, ?bool &$sampleReadable = null): array
{
    $tenantId = tenant_require();
    $sampleReadable = true;
    try {
        $st = $pdo->prepare('SELECT m.uptime_secs, m.sampled_at, UNIX_TIMESTAMP(s.last_scan_at) AS last_scan_ts
            FROM agent_metrics_latest m JOIN agents a ON a.id=m.agent_id
            LEFT JOIN agent_patch_status s ON s.agent_id=a.id
            WHERE a.id=? AND a.tenant_id=? AND a.is_archived=0');
        $st->execute([$agentId, $tenantId]);
        $metric = $st->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (PDOException $e) {
        patch_restart_lookup_failed($e, $agentId);
        $metric = null;
        $sampleReadable = false;
    }
    $lastScanTs = isset($metric['last_scan_ts']) ? (int)$metric['last_scan_ts'] : null;
    $boot = patch_restart_boot_evidence($metric, $lastScanTs, $afterTs, $nowTs);
    // A missing row permits independent scan evidence. A broken read or invalid measurement does not.
    if ($metric !== null && $boot['boot_ts'] === null) $sampleReadable = false;
    return $boot;
}

/** A completed button restart can explain a boot too close to the install for the usual clock margin. */
function patch_restart_install_boot(PDO $pdo, int $agentId, int $installDone, int $now, ?bool &$sampleReadable = null): array
{
    $boot = patch_restart_boot_state($pdo, $agentId, $installDone, $now, $sampleReadable);
    if ($installDone <= 0 || $boot['boot_ts'] === null || $boot['boot_ts'] <= $installDone || $boot['sample_ts'] > $now) return $boot;
    $button = $pdo->prepare("SELECT 1 FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.job_type='restart' AND j.created_by IS NOT NULL AND j.payload=''
          AND j.status='done' AND j.finished_at>FROM_UNIXTIME(?) AND j.finished_at<FROM_UNIXTIME(?) LIMIT 1");
    $button->execute([tenant_require(),$agentId,$installDone,$boot['boot_ts']]);
    $boot['personal'] = (bool)$button->fetchColumn();
    return $boot;
}

/** The agent's own scans can occupy its execution gate without a job row. */
function patch_restart_through(int $start, int $warningSeconds): int
{
    return $start + $warningSeconds + 600;
}

/** The tenant lock serializes job writers. An evidence scan can run ahead of the waiting restart. */
function patch_restart_busy(PDO $pdo, int $agentId, int $exceptId, int $now, bool $restartsOnly = false,
                            int $installDone = 0, ?bool &$scanFirst = null): bool
{
    $scanFirst = false;
    $limit = $now - PATCH_RESTART_BUSY_LIMIT;
    $st = $pdo->prepare("SELECT j.id, j.job_type, j.status, s.reboot_pending,
            (j.job_type='restart' AND j.created_by IS NOT NULL AND j.payload='') AS button,
            UNIX_TIMESTAMP(COALESCE(j.picked_at,j.created_at)) AS pickup, UNIX_TIMESTAMP(j.finished_at) AS finished,
            IF(j.job_type='restart',j.output,NULL) AS reason, UNIX_TIMESTAMP(s.last_scan_at) AS scan_ts
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        LEFT JOIN agent_patch_status s ON s.agent_id=a.id
        WHERE a.tenant_id=? AND a.id=? AND j.id<>? AND (?=0 OR j.job_type='restart') AND (
            (j.status='queued' AND (j.job_type='restart' OR j.created_at>FROM_UNIXTIME(?))) OR
            ((j.status='running' OR (j.status='expired' AND j.picked_at IS NOT NULL AND j.exit_code IS NULL)
                OR (j.job_type='restart' AND j.status IN ('done','error')))
              AND COALESCE(j.picked_at,j.created_at)>FROM_UNIXTIME(?)))");
    $st->execute([tenant_require(), $agentId, $exceptId, (int)$restartsOnly, $limit, $limit]);
    $boot = null;
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if ($row['job_type'] === 'restart' && $row['status'] === 'expired'
            && in_array($row['reason'], [PATCH_RESTART_HELD, PATCH_RESTART_BUSY, PATCH_RESTART_WARNING_HELD,
                PATCH_RESTART_PERSON, PATCH_RESTART_ALREADY_DONE, ...PATCH_RESTART_STOP_OUTPUTS], true)) continue;
        if ($row['status'] !== 'queued') {
            $pickup = (int)$row['pickup'];
            $finished = $row['finished'] !== null && in_array($row['status'], ['done','error'], true)
                ? max($pickup, (int)$row['finished']) : null;
            if ($finished !== null && $row['button'] && $finished <= $installDone) continue;
            $boot ??= patch_restart_boot_state($pdo, $agentId, $pickup, $now);
            if ($finished !== null && $row['button']) {
                // Only the button uses the short countdown. A report during shutdown cannot clear it.
                if ($now <= $finished + PATCH_RESTART_BUTTON_WARNING) return true;
                if ($boot['boot_ts'] > $finished && $boot['sample_ts'] <= $now) continue;
                if ($row['scan_ts'] > $finished + PATCH_RESTART_BUTTON_WARNING && $row['scan_ts'] <= $now) continue;
                return true;
            }
            if ($boot['boot_ts'] !== null && $boot['boot_ts'] > ($finished ?? $pickup) + PATCH_RESTART_BOOT_MARGIN) continue;
            if ($finished !== null) {
                // A still-pending scan during shutdown is not proof that Windows restarted.
                if ((int)$row['scan_ts'] > $finished && isset($row['reboot_pending']) && (int)$row['reboot_pending'] === 0
                    && (!$restartsOnly || $now > $finished + PATCH_RESTART_WARNING)) continue;
            }
        }
        if ($exceptId && (int)$row['id'] > $exceptId && $row['job_type'] === 'patch_scan'
            && in_array($row['status'], ['queued','running'], true)) {
            $scanFirst = true;
            continue;
        }
        return true;
    }
    return false;
}

function patch_restart_allowed(string $policy, int $installDone, int $graceMin, int $warningSeconds,
                               int $nowTs, callable $covers): bool
{
    return in_array($policy, ['if_required', 'force'], true)
        && ($installDone === 0 || $nowTs >= $installDone + $graceMin * 60)
        && $covers($nowTs, patch_restart_through($nowTs, $warningSeconds));
}

/** Both writers own the active tenant lock. Lock the computer before any maintenance window. */
function patch_restart_window_covers(PDO $pdo, int $agentId, ?int $windowId, int $nowTs, int $throughTs,
                                     ?callable $clock): bool
{
    require_once __DIR__ . '/alerts.php';
    if (!$pdo->inTransaction() || $pdo !== db()) throw new LogicException('Restart window requires the claim transaction');
    $tenantId = tenant_require();
    $agent = $pdo->prepare('SELECT id, client_id, site_id, group_id, os_name FROM agents
        WHERE id=? AND tenant_id=? AND is_archived=0 FOR UPDATE');
    $agent->execute([$agentId, $tenantId]);
    $chain = $agent->fetch(PDO::FETCH_ASSOC);
    if (!$chain || !patch_restart_workstation_caption($chain['os_name'])) return false;
    unset($chain['os_name']); // Compare only the scope columns with policy_agent_chain below.

    if ($windowId !== null) {
        $st = tenant_prepare($pdo, 'SELECT * FROM maintenance_windows
            WHERE id=? AND tenant_id=? AND is_enabled=1 FOR UPDATE', $tenantId);
        $st->execute([$windowId, $tenantId]);
        $window = $st->fetch(PDO::FETCH_ASSOC);
        if (!$window) return false;
        $covers = static fn(int $start, int $through): bool => mw_is_active_now($window, $start, $through, 'restart');
    } else {
        // The shared reader resolves scopes with an ordinary read. A transaction that already
        // has an older snapshot must wait for another tick rather than use the previous client.
        if (policy_agent_chain($agentId) != $chain) return false;
        $covers = static fn(int $start, int $through): bool => maintenance_active_for_agent($agentId, $start, $through, 'restart');
    }

    if (!$covers($nowTs, $throughTs)) return false;
    // A cron batch or a claim may have waited for its locks. Recheck the end under those locks.
    $checkedAt = $clock === null ? time() : $clock();
    return $checkedAt >= $nowTs && ($checkedAt === $nowTs || $covers($nowTs, $throughTs + ($checkedAt - $nowTs)));
}

/** Called only for an online, installed target whose fresh patch status requires a restart. */
function patch_restart_mint(PDO $pdo, int $rolloutId, int $targetId, int $agentId, string $policy,
                            int $installDone, int $graceMin, int $nowTs, ?callable $clock = null): ?string
{
    require_once __DIR__ . '/jobs.php';
    if (!$pdo->inTransaction()) throw new LogicException('Restart mint requires the rollout transaction');
    $tenantId = tenant_require();
    $row = tenant_prepare($pdo, "SELECT r.window_id, a.os_name, a.client_id, t.kb_list
        FROM patch_rollouts r JOIN patch_rollout_targets t ON t.rollout_id=r.id
        JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id AND a.is_archived=0
        WHERE r.tenant_id=? AND r.id=? AND r.status='running' AND t.id=? AND t.agent_id=? AND t.state='installed'
          AND (t.reboot_job_id IS NULL OR t.reboot_job_id=0) FOR UPDATE", $tenantId);
    $row->execute([$tenantId, $rolloutId, $targetId, $agentId]);
    $target = $row->fetch(PDO::FETCH_ASSOC);
    if (!$target) return null;
    $stop = patch_stop_automatic_reason($pdo, (int)$target['client_id'], $target['kb_list'], $nowTs, patch_tenant_stop($pdo));
    if ($stop !== null) return $stop;
    if (patch_restart_needs_person_now($pdo, $agentId, $target)) return 'restart_person';
    if (patch_restart_busy($pdo, $agentId, 0, $nowTs, installDone: $installDone)) return 'restart_busy';
    $windowId = $target['window_id'] === null ? null : (int)$target['window_id'];
    $warningSeconds = PATCH_RESTART_WARNING;
    if (!patch_restart_allowed($policy, $installDone, $graceMin, $warningSeconds, $nowTs,
        static fn(int $start, int $through): bool => patch_restart_window_covers($pdo, $agentId, $windowId, $start, $through, $clock))) return null;

    if (!patch_agent_supports_action($pdo, $agentId, 'action_patch_reboot')) {
        tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.state='failed', t.last_error=? WHERE r.tenant_id=? AND t.id=? AND t.agent_id=? AND t.state='installed'",
            ['The Milepost agent on this computer does not support a controlled restart after updates. Update the agent first.', $tenantId, $targetId, $agentId]);
        return null;
    }

    $payload = json_encode(['warning_seconds' => $warningSeconds, 'comment' => PATCH_RESTART_COMMENT,
        'patch_rollout_target_id' => $targetId], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    // The surrounding tick catches per-target errors. Never let it commit an unlinked restart.
    $pdo->exec('SAVEPOINT patch_restart_link');
    try {
        $job = mp_job_insert($pdo, $agentId, null, 'restart', $payload);
        $link = tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.reboot_job_id=? WHERE r.tenant_id=? AND t.id=? AND t.agent_id=? AND t.state='installed'
              AND (t.reboot_job_id IS NULL OR t.reboot_job_id=0)", [$job, $tenantId, $targetId, $agentId]);
        if ($link->rowCount() !== 1) throw new RuntimeException('Restart target changed');
    } catch (Throwable $e) {
        $pdo->exec('ROLLBACK TO SAVEPOINT patch_restart_link');
        throw $e;
    }
    $pdo->exec('RELEASE SAVEPOINT patch_restart_link');
    return null;
}

/** Read-only rollout progress uses the same coverage as the next eligible restart. */
function patch_restart_waiting_count(PDO $pdo, array $rollout, array $windows, int $now, ?array $captions = null): int
{
    // Recurring runs may have restart-waiting computers in any enrolled ring.
    $targets = tenant_query($pdo, "SELECT a.id, a.client_id, a.site_id, a.group_id, a.os_name, j.payload
        FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
        JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id AND a.is_archived=0
        JOIN agent_patch_status s ON s.agent_id=a.id AND s.reboot_pending=1
        LEFT JOIN jobs j ON j.id=t.reboot_job_id AND j.agent_id=a.id
        WHERE r.tenant_id=? AND r.id=? AND (t.ring=r.current_ring OR ?) AND t.state='installed'
          AND (t.reboot_job_id IS NULL OR t.reboot_job_id=0 OR j.status='queued')", [tenant_require(), $rollout['id'], (int)isset($rollout['schedule_id'])]);
    $waiting = 0;
    foreach ($targets->fetchAll(PDO::FETCH_ASSOC) as $agent) {
        $id = (int)$agent['id'];
        // The rules page already read the tenant's captions for this response.
        $person = $captions === null ? patch_restart_needs_person_now($pdo, $id, $agent)
            : patch_restart_requires_person($agent + ['inventory_os'=>$captions[$id] ?? null]);
        if ($person) continue;
        if ($agent['payload'] === null) {
            $reboot = patch_settings_for_agent($id)['reboot'];
            if (!in_array($reboot['policy'], ['force', 'if_required'], true)) continue;
        }
        $warning = PATCH_RESTART_WARNING;
        $scopes = ['global' => null, 'device' => $agent['id'], 'group' => $agent['group_id'],
            'site' => $agent['site_id'], 'client' => $agent['client_id']];
        foreach ($windows as $window) {
            if ($rollout['window_id'] !== null) {
                if ((int)$window['id'] !== (int)$rollout['window_id']) continue;
            } else {
                $scope = $window['scope_type'];
                if (!array_key_exists($scope, $scopes) || ($scope !== 'global' && $scopes[$scope] === null)
                    || $scopes[$scope] !== $window['scope_id']) continue;
            }
            if (mw_is_active_now($window, $now, patch_restart_through($now, $warning), 'restart')) continue 2;
        }
        ++$waiting;
    }
    return $waiting;
}

/** The caller has locked the exact rollout job and its active tenant. */
function patch_restart_expire(PDO $pdo, int $agentId, int $jobId, string $reason, bool $unpickedOnly = false): void
{
    if (!$pdo->inTransaction()) throw new RuntimeException('Restart hold lost its transaction');
    if ($unpickedOnly) {
        require_once __DIR__ . '/repair_execution.php';
        if (!repair_execution_expire_unpicked_job($pdo, $agentId, $jobId, $reason, false)) {
            throw new RuntimeException('Restart pickup changed');
        }
        return;
    }
    $close = $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired', finished_at=UTC_TIMESTAMP(), output=?
        WHERE id=? AND agent_id=? AND job_type='restart' AND status IN ('queued','running')
          AND EXISTS (SELECT 1 FROM agents a WHERE a.id=jobs.agent_id AND a.tenant_id=?)/*script_run_legacy*/"));
    $close->execute([$reason, $jobId, $agentId, tenant_require()]);
    if ($close->rowCount() !== 1) throw new RuntimeException('Restart hold did not persist');
}

/** Only evidence recorded after this queue entry can authorize hand-out. */
function patch_restart_evidence(?int $createdTs, int $installDone, array $boot, ?int $scanTs, ?int $flag, int $nowTs): string
{
    $newScan = $createdTs !== null && $scanTs !== null && $scanTs > $createdTs && $scanTs <= $nowTs;
    if ($newScan && $flag === 0) return 'done';
    if ($installDone <= 0 || $createdTs === null) return 'wait';
    if ($boot['boot_ts'] !== null && $boot['boot_ts'] > $installDone + PATCH_RESTART_BOOT_MARGIN) return 'done';
    if ($flag !== 1 || ($boot['boot_ts'] !== null && $boot['boot_ts'] > $installDone)) return 'wait';
    $newSample = $boot['boot_ts'] !== null && $boot['sample_ts'] > $createdTs && $boot['sample_ts'] <= $nowTs
        && $nowTs - $boot['sample_ts'] <= PATCH_RESTART_SAMPLE_FRESH;
    // An older positive scan may have preceded a disconnect and an unreported boot.
    return $newSample || ($newScan && $nowTs - $scanTs <= PATCH_RESTART_SAMPLE_FRESH) ? 'ready' : 'wait';
}

/** Tagged and legacy rollout jobs both require evidence from the linked computer. */
function patch_restart_claim_evidence(PDO $pdo, int $agentId, int $targetId, int $jobId, ?int $createdTs, int $nowTs,
                                      ?int &$installDone = null): string
{
    $installDone = 0;
    $tenantId = tenant_require();
    try {
        $row = tenant_query($pdo, "SELECT s.reboot_pending, UNIX_TIMESTAMP(s.last_scan_at) AS scan_ts,
                UNIX_TIMESTAMP(COALESCE(wu.finished_at,wu.picked_at)) AS wu_done,
                UNIX_TIMESTAMP(COALESCE(app.finished_at,app.picked_at)) AS app_done
            FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id AND a.is_archived=0
            LEFT JOIN agent_patch_status s ON s.agent_id=a.id
            LEFT JOIN jobs wu ON wu.id=t.install_job_id AND wu.agent_id=a.id AND wu.job_type='patch_install' AND t.kb_list<>''
            LEFT JOIN jobs app ON app.id=t.winget_job_id AND app.agent_id=a.id AND app.job_type='winget_install' AND t.app_list<>''
            WHERE r.tenant_id=? AND a.id=? AND t.id=? AND t.reboot_job_id=?",
            [$tenantId, $agentId, $targetId, $jobId])->fetch(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        patch_restart_lookup_failed($e, $agentId);
        return 'wait';
    }
    if (!$row) return 'wait';
    $installDone = max((int)$row['wu_done'], (int)$row['app_done']);
    $boot = patch_restart_install_boot($pdo, $agentId, $installDone, $nowTs, $sampleReadable);
    if (!empty($boot['personal'])) return 'done';
    $decision = patch_restart_evidence($createdTs, $installDone, $boot, isset($row['scan_ts']) ? (int)$row['scan_ts'] : null,
        isset($row['reboot_pending']) ? (int)$row['reboot_pending'] : null, $nowTs);
    return $decision === 'ready' && !$sampleReadable ? 'wait' : $decision;
}

/** The platform check runs before ordinary claim when the OS is missing. Manual jobs stay subject to that check. */
function patch_restart_hold_unclaimable(PDO $pdo, int $agentId): void
{
    $queued = $pdo->prepare(script_runs_legacy_sql($pdo, "SELECT j.id, j.payload FROM jobs j
        JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND a.id=? AND j.status='queued'
          AND j.job_type='restart'/*script_run_legacy*/ ORDER BY j.id FOR UPDATE", 'j'));
    $queued->execute([tenant_require(), $agentId]);
    foreach ($queued->fetchAll(PDO::FETCH_ASSOC) as $job) {
        patch_restart_claim_allowed($pdo, $agentId, $job);
    }
}

/** Called with the authenticated agent and candidate job locked, immediately before delivery. */
function patch_restart_claim_allowed(PDO $pdo, int $agentId, array $job, ?callable $clock = null): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Restart claim requires the job transaction');
    $tenantId = tenant_require();
    $jobId = (int)$job['id'];
    $lookup = tenant_prepare($pdo, "SELECT j.created_by, j.status, a.os_name, a.client_id, UNIX_TIMESTAMP(j.created_at) AS created_ts,
            t.id AS target_id, t.kb_list, t.state, r.id AS rollout_id, r.window_id, r.status AS rollout_status
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        LEFT JOIN patch_rollout_targets t ON t.agent_id=a.id AND t.reboot_job_id=j.id
        LEFT JOIN patch_rollouts r ON r.id=t.rollout_id AND r.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.job_type='restart' AND j.status IN ('queued','running') FOR UPDATE", $tenantId);
    $lookup->execute([$tenantId, $agentId, $jobId]);
    $rows = $lookup->fetchAll(PDO::FETCH_ASSOC);
    if (count($rows) !== 1) throw new RuntimeException('Restart job ownership is ambiguous');
    $link = $rows[0];
    $plan = json_decode((string)$job['payload'], true);
    $tagged = is_array($plan) && array_key_exists('patch_rollout_target_id', $plan);
    // A plan deletion cascades its targets. Older cron jobs have the exact controlled-restart
    // comment and no creating user. The admin Restart button has an empty payload.
    $legacyRollout = $link['created_by'] === null && ($plan['comment'] ?? null) === PATCH_RESTART_COMMENT;
    $stop = patch_tenant_stop($pdo);
    $standalone = $link['target_id'] === null && !$tagged && !$legacyRollout;
    if ($standalone && $link['created_by'] !== null) return true;
    $now = $clock === null ? time() : $clock();
    $owned = $link['rollout_id'] !== null;
    // Stop wins over a pending evidence scan, a short warning or any other reason to wait.
    $hold = patch_stop_automatic_reason($pdo, (int)$link['client_id'], (string)$link['kb_list'], $now, $stop);
    if ($standalone && $stop['blocked_kbs']) $hold ??= 'kb_blocked';
    if ($owned && ($link['rollout_status'] !== 'running' || $link['state'] !== 'installed')) $hold ??= 'restart_plan';
    $person = $hold === null && patch_restart_needs_person_now($pdo, $agentId, $link);
    if ($standalone && $hold === null && !$person) return true;
    if ($owned && $hold === null && !$person && !patch_settings_for_agent($agentId)['policy_readable']) {
        $hold = 'restart_policy';
    }
    $warning = $plan['warning_seconds'] ?? null;
    $reason = $person ? PATCH_RESTART_PERSON : PATCH_RESTART_HELD;
    if ($hold !== null) {
        $reason = PATCH_RESTART_STOP_OUTPUTS[$hold];
    } elseif ($owned && !$person && $warning !== PATCH_RESTART_WARNING) {
        $reason = PATCH_RESTART_WARNING_HELD;
    } elseif ($owned && !$person && (!$tagged || $plan['patch_rollout_target_id'] === (int)$link['target_id'])
        && $warning === PATCH_RESTART_WARNING) {
        $createdTs = $link['created_ts'] === null ? null : (int)$link['created_ts'];
        $evidence = patch_restart_claim_evidence($pdo, $agentId, (int)$link['target_id'], $jobId, $createdTs, $now, $installDone);
        if ($evidence === 'done') {
            $reason = PATCH_RESTART_ALREADY_DONE;
        } elseif (patch_restart_busy($pdo, $agentId, $jobId, $now, installDone: $installDone, scanFirst: $scanFirst)) {
            $reason = PATCH_RESTART_BUSY;
        } else {
            $windowId = $link['window_id'] === null ? null : (int)$link['window_id'];
            if (patch_restart_window_covers($pdo, $agentId, $windowId, $now, patch_restart_through($now, $warning), $clock)) {
                if (!$scanFirst && $evidence === 'ready') return true;
                // A real-time wake-up preclaims the row. Keep the original queue time for the next poll.
                if ($link['status'] === 'running') {
                    require_once __DIR__ . '/jobs.php';
                    mp_job_demote_to_poll($pdo, $jobId);
                }
                return false;
            }
        }
    }

    patch_restart_expire($pdo, $agentId, $jobId, $reason);
    if ($owned) {
        $clear = tenant_query($pdo, 'UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.reboot_job_id=NULL WHERE r.tenant_id=? AND t.id=? AND t.agent_id=? AND t.reboot_job_id=?',
            [$tenantId, (int)$link['target_id'], $agentId, $jobId]);
        if ($clear->rowCount() !== 1) throw new RuntimeException('Restart hold did not release the target');
    }
    return false;
}
