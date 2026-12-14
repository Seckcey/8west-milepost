<?php
/**
 * POST /api/svc/job_requeue.php   (service-signed; spec §3.4)
 *
 * Drops an RT-claimed job back to the polling path when WS delivery failed (agent offline),
 * so the next 60s poll claims it. Only affects rows still status='running' AND delivered_via='realtime':
 * a job the polling path has claimed is running on the agent and must never be handed out again.
 *
 * Request:  { agent_id, job_id, tenant_id? }
 * Response: { ok:true, requeued:bool, refused:bool }
 *
 * Phase 7 / T-5 (blocker 3): tenant derived from the portal's own agents row; the channel's claim
 * must match or the requeue refuses, audited. While awaiting a new key's heartbeat, return the
 * job to polling. Otherwise a platform/capability refusal terminalizes the row
 * as expired and closes any linked governed-tool invocation; it is never returned to polling.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../../lib/script_runs.php';
require_once __DIR__ . '/../../../lib/svc_auth.php';
require_once __DIR__ . '/../../../lib/tenancy.php';
require_once __DIR__ . '/../../../lib/capabilities.php';
require_once __DIR__ . '/../../../lib/rt_hello.php';
require_once __DIR__ . '/../../../lib/tools.php';
enforce_https();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
require_service();

$in      = read_json_body();
$agentId = (int)($in['agent_id'] ?? 0);
$jobId   = (int)($in['job_id'] ?? 0);
if ($agentId <= 0 || $jobId <= 0) json_err('agent_id and job_id required', 400);

// T-5: derive the tenant from OUR row for this agent, cross-check the channel's claim, bind.
$agSt = db()->prepare('SELECT a.id, a.tenant_id, t.status AS tenant_status FROM agents a LEFT JOIN tenants t ON t.id = a.tenant_id WHERE a.id = ?');
$agSt->execute([$agentId]);
$agRow = $agSt->fetch() ?: null;
$gate  = mp_svc_tenant_gate($agRow, $in['tenant_id'] ?? null, tenant_mode(), $agRow['tenant_status'] ?? null);
if (!$gate['ok']) {
    audit(null, $agentId, 'svc_tenant_deny', 'endpoint=job_requeue reason=' . $gate['reason'] . " job=$jobId");
    json_err('Not accepted', $gate['reason'] === 'agent_unknown' ? 404 : 403);
}
tenant_bind($gate['tenant_id']);

try { script_runs_assert_legacy_job(db(), $jobId, $agentId); }
catch (ScriptRunLinkedJob) { json_err('Polling result required', 409); }
catch (Throwable) { json_err('Job authority unavailable', 503); }

$pdo = db();
$requeued = false;
$refused = false;
$row = null;
try {
    if ($pdo->inTransaction() || !$pdo->beginTransaction() || !$pdo->inTransaction()) {
        throw new RuntimeException('job requeue transaction unavailable');
    }
    // Match lifecycle and mint lock order: tenant first, then agent/job. A suspension that wins
    // cannot be followed by a stale requeue onto the polling floor.
    $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id=? FOR UPDATE');
    $tenant->execute([$gate['tenant_id']]);
    if ($tenant->fetchColumn() !== 'active') {
        throw new RuntimeException('job requeue tenant is no longer active');
    }
    $lock = $pdo->prepare(
        script_runs_legacy_sql($pdo, "SELECT a.os_name, a.capabilities_json, a.agent_version, j.job_type
           FROM agents a JOIN jobs j ON j.agent_id = a.id
          WHERE a.id=? AND a.tenant_id=? AND a.is_archived=0
            AND j.id=? AND j.status='running' AND j.delivered_via='realtime'/*script_run_legacy*/ FOR UPDATE", 'j')
    );
    $lock->execute([$agentId, $gate['tenant_id'], $jobId]);
    $row = $lock->fetch();
    if (is_array($row) && !in_array($row['job_type'], ['file_push','file_pull'], true)) {
        $decision = mp_agent_job_decision($row, (string)$row['job_type']);
        if ($decision['ok'] || mp_key_changed_has($row['capabilities_json'] ?? null)) {
            $stmt = $pdo->prepare(
                script_runs_legacy_sql($pdo, "UPDATE jobs SET status='queued', picked_at=NULL, delivered_via='poll'
                  WHERE id=? AND agent_id=? AND status='running' AND delivered_via='realtime'/*script_run_legacy*/")
            );
            $stmt->execute([$jobId, $agentId]);
            $requeued = $stmt->rowCount() > 0;
        } else {
            $stmt = $pdo->prepare(
                script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired', finished_at=NOW(), output=?
                  WHERE id=? AND agent_id=? AND status='running' AND delivered_via='realtime'/*script_run_legacy*/")
            );
            $stmt->execute(['Refused by the agent platform and capability contract.', $jobId, $agentId]);
            $refused = $stmt->rowCount() > 0;
        }
    }
    if (!$pdo->commit()) throw new RuntimeException('job requeue commit failed');
} catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    json_err('Could not requeue job', 503);
}

// Close after releasing the job lock and target only this job. The late invocation-link seam locks
// invocation then job; if the link has not landed yet it will see the committed expiry itself.
if ($refused) {
    try { tool_invocation_expire_for_job($pdo, $jobId); }
    catch (Throwable $e) { /* optional tool tables must never break the requeue disposition */ }
}

if ($requeued) {
    audit(null, $agentId, 'job_requeue', "job=$jobId");
} elseif ($refused) {
    $platform = is_array($row) ? mp_agent_platform($row) : 'unknown';
    audit(null, $agentId, 'job_contract_refuse', "platform=$platform job=$jobId source=requeue");
}

json_out(['ok' => true, 'requeued' => $requeued, 'refused' => $refused]);
