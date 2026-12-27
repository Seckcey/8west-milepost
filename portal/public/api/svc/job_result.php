<?php
/**
 * POST /api/svc/job_result.php   (service-signed; spec §3.2)
 *
 * Durable persistence of a command result that flowed back over WS. Idempotent by job_id;
 * trusts agent_id from the verified backend. Mirrors the existing /api/jobs.php POST rules
 * (status normalized to done|error, output capped at 1,000,000 bytes).
 *
 * Request:  { agent_id, job_id, status, exit_code, output, launch?, tenant_id? }
 * Response: { ok:true, already:false }   // already:true when the row was already terminal
 *
 * Phase 7 / T-5 (blocker 3): the tenant is DERIVED from the agents row the portal fetches itself;
 * the request's tenant_id claim (echoed by the backend from verify_agent) must match or the write
 * refuses, audited. A refused result is NOT lost: the backend withholds its ack, and the agent's
 * on-disk outbox falls back to the bearer-token REST path, which binds correctly.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../../lib/script_runs.php';
require_once __DIR__ . '/../../../lib/svc_auth.php';
require_once __DIR__ . '/../../../lib/tenancy.php';
require_once __DIR__ . '/../../../lib/jobs.php';
$mpSelfHealingLib = __DIR__ . '/../../../lib/self_healing.php';
if (is_file($mpSelfHealingLib)) require_once $mpSelfHealingLib;
enforce_https();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
require_service();

$in      = read_json_body();
$agentId = (int)($in['agent_id'] ?? 0);
$jobId   = (int)($in['job_id'] ?? 0);
$result  = mp_job_result_normalize($in);
if ($result === null) json_err('status or exit_code is invalid', 400);
$status  = $result['status'];
$exit    = $result['exit_code'];
$output  = (string)($in['output'] ?? '');
if (strlen($output) > 1_000_000) $output = substr($output, 0, 1_000_000) . "\n...[truncated]";

if ($agentId <= 0 || $jobId <= 0) json_err('agent_id and job_id required', 400);

// T-5: derive the tenant from OUR row for this agent, cross-check the channel's claim, bind.
$agSt = db()->prepare('SELECT a.id, a.tenant_id, t.status AS tenant_status FROM agents a LEFT JOIN tenants t ON t.id = a.tenant_id WHERE a.id = ?');
$agSt->execute([$agentId]);
$agRow = $agSt->fetch() ?: null;
$gate  = mp_svc_tenant_gate($agRow, $in['tenant_id'] ?? null, tenant_mode(), $agRow['tenant_status'] ?? null);
if (!$gate['ok']) {
    audit(null, $agentId, 'svc_tenant_deny', 'endpoint=job_result reason=' . $gate['reason'] . " job=$jobId");
    json_err('Not accepted', $gate['reason'] === 'agent_unknown' ? 404 : 403);
}
tenant_bind($gate['tenant_id']);

try { script_runs_assert_legacy_job(db(), $jobId, $agentId); }
catch (ScriptRunLinkedJob) { json_err('Polling result required', 409); }
catch (Throwable) { json_err('Job authority unavailable', 503); }

// A customer installation is minted for authenticated polling only. Refuse the
// realtime channel so its outbox uses the closed native result handler.
require_once __DIR__.'/../../../lib/customer_security_installations.php';
try {
    if (mp_csi_for_job(db(),$agentId,$jobId)!==null) json_err('Polling result required',409);
} catch (Throwable) { json_err('Installation receipt unavailable',503); }

$stmt = db()->prepare(
    script_runs_legacy_sql(db(), 'UPDATE jobs
        SET status=?, exit_code=?, output=?, finished_at=NOW(), delivered_via=\'realtime\'
      WHERE id=? AND agent_id=? AND status IN (\'queued\',\'running\')/*script_run_legacy*/')
);
require_once __DIR__.'/../../../lib/endpoint_shell_alert.php';
try {
    endpoint_shell_background_result(db(),$agentId,$jobId,
        static function()use($stmt,$status,$exit,&$output,$jobId,$agentId):bool{
            require_once __DIR__.'/../../../lib/repair_recipes.php';
            $output=westy_update_service_job_output(db(),$agentId,$jobId,$output);
            $ok=$stmt->execute([$status,$exit,$output,$jobId,$agentId]);
            if($stmt->rowCount()>0)audit(null,$agentId,'job_result_rt',"job=$jobId status=$status exit=$exit");
            return $ok;
        }, viaRealtime: true);
} catch (DesktopRefused $error) {
    if ($error->reason === 'polling_result_required') json_err('Polling result required',409);
    json_err('Job receipt route refused',$error->status);
}
catch (Throwable) { json_err('Job receipt authority unavailable',503); }
$already = $stmt->rowCount() === 0; // 0 rows => already terminal (idempotent no-op)

if (!$already) {
    mp_job_launch_save(db(), $agentId, $jobId, $in['launch'] ?? null);

    // Advance any tool invocation linked to this job (governed-tool provenance, spec §4.3).
    try {
        $inv = db()->prepare(
            'UPDATE tool_invocations SET status=?, decided_at=COALESCE(decided_at, NOW())
              WHERE job_id=? AND status IN (\'dispatched\',\'approved\')'
        );
        $inv->execute([$status === 'error' ? 'error' : 'done', $jobId]);
    } catch (Throwable $e) { /* tool tables optional / not migrated */ }

    // Phase 6.0a — script-signal alerts (the poll result path does the same in api/jobs.php).
    // Defensive + idempotent — must never break the result write.
    try {
        $sigLib = __DIR__ . '/../../../lib/script_signal.php';
        if (is_file($sigLib)) { require_once $sigLib; script_signal_handle_completion(db(), $jobId, $agentId, $status, $output); }
    } catch (Throwable $e) { /* signal evaluation must never break the result write */ }

    // Smarter Alerts custom metrics (same post-write hook as the poll result path).
    try {
        $metricLib = __DIR__ . '/../../../lib/script_metric.php';
        if (is_file($metricLib)) { require_once $metricLib; script_metric_handle_completion(db(), $jobId, $agentId, $status, $output); }
    } catch (Throwable $e) { /* metric evaluation must never break the result write */ }
}

// Run even for an idempotent already-terminal delivery: it is a cheap chance to converge an outcome whose
// first hook was missed. The passive verifier remains the backstop, and this can never break the receipt.
try {
    if (function_exists('self_healing_v2_job_completion_update')) {
        self_healing_v2_job_completion_update(db(), $jobId, $agentId);
    }
} catch (Throwable $e) { /* outcome convergence must never break the job result write */ }

json_out(['ok' => true, 'already' => $already]);
