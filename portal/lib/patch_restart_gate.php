<?php
declare(strict_types=1);

const PATCH_RESTART_OFF = 'Restart cancelled. Updates finish the next time the computer is restarted.';
const PATCH_RESTART_BOOT_MARGIN = 120;
const PATCH_RESTART_SAMPLE_FRESH = 180;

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

function patch_restart_boot_state(PDO $pdo, int $agentId, int $afterTs, int $nowTs): array
{
    $tenantId = tenant_require();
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
    }
    $lastScanTs = isset($metric['last_scan_ts']) ? (int)$metric['last_scan_ts'] : null;
    return patch_restart_boot_evidence($metric, $lastScanTs, $afterTs, $nowTs);
}

/** A completed button restart can explain a boot too close to the install for the usual clock margin. */
function patch_restart_install_boot(PDO $pdo, int $agentId, int $installDone, int $now): array
{
    $boot = patch_restart_boot_state($pdo, $agentId, $installDone, $now);
    if ($installDone <= 0 || $boot['boot_ts'] === null || $boot['boot_ts'] <= $installDone || $boot['sample_ts'] > $now) return $boot;
    $button = $pdo->prepare("SELECT 1 FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.job_type='restart' AND j.created_by IS NOT NULL AND j.payload=''
          AND j.status='done' AND j.finished_at>FROM_UNIXTIME(?) AND j.finished_at<FROM_UNIXTIME(?) LIMIT 1");
    $button->execute([tenant_require(),$agentId,$installDone,$boot['boot_ts']]);
    $boot['personal'] = (bool)$button->fetchColumn();
    return $boot;
}

function patch_restart_expire(PDO $pdo, int $agentId, int $jobId, string $reason, string $type = 'restart'): void
{
    if (!$pdo->inTransaction()) throw new RuntimeException('Restart hold lost its transaction');
    $close = $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired', finished_at=UTC_TIMESTAMP(), output=?
        WHERE id=? AND agent_id=? AND job_type=? AND status IN ('queued','running')
          AND EXISTS (SELECT 1 FROM agents a WHERE a.id=jobs.agent_id AND a.tenant_id=?)/*script_run_legacy*/"));
    $close->execute([$reason, $jobId, $agentId, $type, tenant_require()]);
    if ($close->rowCount() !== 1) throw new RuntimeException('Restart hold did not persist');
    if (in_array($type, ['powershell','cmd'], true)) {
        require_once __DIR__ . '/repair_execution.php';
        require_once __DIR__ . '/self_healing.php';
        // An expired job cannot be delivered. Let the receipt owner record its usual refusal and audit.
        if (repair_execution_required($pdo) && tenant_query($pdo, 'SELECT 1 FROM repair_executions
            WHERE tenant_id=? AND agent_id=? AND job_id=? AND delivered_at IS NULL AND refused_at IS NULL',
            [tenant_require(), $agentId, $jobId])->fetchColumn()) {
            repair_execution_claim($pdo, $jobId, $agentId);
        }
        self_healing_v2_job_completion_update($pdo, $jobId, $agentId);
    }
}

/** Only a person's standalone restart may leave the portal, including on older queues. */
function patch_restart_claim_allowed(PDO $pdo, int $agentId, array $job): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Restart claim requires the job transaction');
    $tenantId = tenant_require();
    $jobId = (int)$job['id'];
    $type = $job['job_type'] ?? 'restart';
    $allowPersonal = $type === 'restart';
    if (in_array($type, ['powershell','cmd'], true)) {
        require_once __DIR__ . '/script_catalog.php';
        $script = mp_catalog_restart_restriction((string)$job['payload']);
        if ($script === null) return true;
        $allowPersonal = $script === 'fix_restart_deferred';
    }
    $lookup = tenant_prepare($pdo, "SELECT j.*, t.id AS target_id
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        LEFT JOIN patch_rollout_targets t ON t.agent_id=a.id AND t.reboot_job_id=j.id
        LEFT JOIN patch_rollouts r ON r.id=t.rollout_id AND r.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.job_type=? AND j.status IN ('queued','running') FOR UPDATE", $tenantId);
    $lookup->execute([$tenantId, $agentId, $jobId, $type]);
    $rows = $lookup->fetchAll(PDO::FETCH_ASSOC);
    if (!$rows) return false;
    $payload = json_decode((string)$rows[0]['payload'], true);
    $tagged = is_array($payload) && array_key_exists('patch_rollout_target_id', $payload);
    if ($allowPersonal && count($rows) === 1 && (int)$rows[0]['created_by'] > 0 && !isset($rows[0]['created_by_ai_staff_id'])
        && $rows[0]['target_id'] === null && !$tagged) return true;

    patch_restart_expire($pdo, $agentId, $jobId, PATCH_RESTART_OFF, $type);
    tenant_query($pdo, "UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
        SET t.reboot_job_id=NULL WHERE r.tenant_id=? AND t.agent_id=? AND t.reboot_job_id=?",
        [$tenantId, $agentId, $jobId]);
    return false;
}
