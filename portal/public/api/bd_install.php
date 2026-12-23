<?php
/**
 * Bitdefender deployment — agent channel   (Authorization: Bearer <token>)
 *
 *   POST /api/bd_install.php  {"job_id":N,"action":"link","ticket":"…"}
 *        -> { ok, installation_link }   EXACTLY ONCE per deployment
 *
 *   POST /api/bd_install.php  {"job_id":N,"action":"progress","outcome":"…",
 *                              "exit_code":N|null,"reboot_pending":bool}
 *        -> { ok, state }
 *
 * This is the only place a private GravityZone installation link crosses into an agent, and it
 * is deliberately the smallest surface that can do that job.
 *
 * What keeps it safe, in order:
 *  - the agent's own bearer token, and a tenant derived from the AUTHENTICATED device, never
 *    from anything in the request body;
 *  - the job must exist, belong to this agent, be of type bitdefender_install, and be running —
 *    so a link cannot be pulled for a job the agent never claimed;
 *  - one saved owner per exchange asks the Gateway (lib/bitdefender_link_exchange.php), and the
 *    one-shot ticket is consumed by an atomic UPDATE, so a replay updates zero rows;
 *  - the link is fetched, returned, and dropped. It is never written to the jobs row, the
 *    deployment row, the audit trail, or any log line. Nothing in this file logs a response.
 *
 * Agent-reported outcomes are collapsed to a closed vocabulary before they touch storage,
 * because agent output is untrusted text that can contain the installer URL.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/tenancy.php';
require_once __DIR__ . '/../../lib/security_gateway.php';
require_once __DIR__ . '/../../lib/bitdefender_deploy.php';
require_once __DIR__ . '/../../lib/bitdefender_deploy_store.php';
enforce_https();

$agent = require_agent();
// The tenant derives from the AUTHENTICATED device — never from the request body.
tenant_bind(tenant_of_agent($agent));

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    json_err('Method not allowed', 405);
}

$in = read_json_body();
if (!is_array($in)) json_err('Bad request', 400);

$jobId = $in['job_id'] ?? null;
$action = $in['action'] ?? null;
if (!is_int($jobId) || $jobId <= 0 || !is_string($action) || !in_array($action, ['link', 'progress'], true)) {
    json_err('Bad request', 400);
}

$pdo = db();
$agentId = (int)$agent['id'];
header('Cache-Control: no-store, private');

// The job must be one this agent actually holds. A deployment whose job is not running is not
// entitled to a link: the agent either has not claimed it or has already finished with it.
$jobStmt = $pdo->prepare(
    "SELECT id, status FROM jobs
      WHERE id = ? AND agent_id = ? AND job_type = 'bitdefender_install' LIMIT 1"
);
$jobStmt->execute([$jobId, $agentId]);
$job = $jobStmt->fetch();
if (!is_array($job)) json_err('Not found', 404);

require_once __DIR__ . '/../../lib/customer_security_installations.php';
try {
    $customerInstall = mp_csi_for_job($pdo, $agentId, $jobId);
    if ($customerInstall !== null) {
        json_out($action==='link' ? mp_csi_link($pdo,$customerInstall,$in) : mp_csi_report($pdo,$customerInstall,$in));
    }
} catch (CustomerPortalRefused $e) { json_err('Customer installation unavailable', $e->status); }
catch (Throwable) { json_err('Customer installation unavailable', 503); }

$deployment = bd_deploy_for_job($pdo, $agentId, $jobId);
if ($deployment === null) json_err('Not found', 404);
$deploymentId = (int)$deployment['id'];

if ($action === 'link') {
    if ((string)$job['status'] !== 'running') json_err('Not found', 404);

    $ticket = $in['ticket'] ?? null;
    if (!is_string($ticket) || strlen($ticket) < 24 || strlen($ticket) > 128) {
        json_err('Bad request', 400);
    }

    // Everything else, the gates included, is checked under locks around the one Gateway request.
    require_once __DIR__ . '/../../lib/bitdefender_link_exchange.php';
    $rawConfig = cfg('security_gateway', []);
    try {
        $link = bd_link_exchange($pdo, $agent, $jobId, $deployment, $ticket, is_array($rawConfig) ? $rawConfig : []);
    } catch (BdLinkRefused $refused) {
        json_err($refused->status === 404 ? 'Not found' : 'Deployment is unavailable', $refused->status);
    } catch (Throwable) {
        // Nothing may name the cause: an exception could carry the link.
        json_err('Deployment is unavailable', 503);
    }
    // The link is in this response and nowhere else. Do not log, audit, or store it.
    json_out(['ok' => true, 'installation_link' => $link]);
}

// ---- progress -------------------------------------------------------------------------------
$outcome = bd_deploy_outcome_code($in['outcome'] ?? null);
$exitCode = $in['exit_code'] ?? null;
if ($exitCode !== null && !is_int($exitCode)) json_err('Bad request', 400);
$stage = $in['stage'] ?? null;

// An agent may report an intermediate stage on its way through the install, or a final outcome.
// Either way the state it lands on comes from the pure contract, never from the request.
$stage = is_string($stage) && in_array($stage, ['downloading', 'verified', 'installing'], true) ? $stage : null;
require_once __DIR__ . '/../../lib/bitdefender_link_exchange.php';
$moved = $refusal = false;
$pdo->beginTransaction();
try {
    bd_link_lock_agent($pdo, $agent);
    $stored = bd_deploy_job_state($pdo, $deployment, true)['code'];
    $lost = bd_deploy_owner_lost($pdo, $deployment, true);
    $locked = bd_deploy_lock($pdo, $deploymentId);
    // The computer found Bitdefender on itself. No move to another client makes that untrue.
    $present = $stage === null && $outcome === 'already_installed';
    if ($locked !== null && $lost && $locked['link_delivered_at'] === null && !$present) {
        $found = bd_deploy_scope_lost($locked, 'customer_ownership_changed');
        if ($found !== null) bd_deploy_apply($pdo, $deploymentId, $found, 'agent');
        $refusal = true;
    } elseif ($locked !== null) {
        // The agent reports in its own order and timing: from `delivered` onward a report walks every
        // step it implies; a report that arrives before the link was delivered is still refused, because
        // moving the row early would break the one-shot link exchange that is about to happen.
        // What an outcome means depends on what this installation has recorded so far, a job result included.
        $found = $stage !== null ? [$stage, '']
            : bd_deploy_report_decision($locked, $outcome, bd_deploy_recorded($pdo, $deploymentId, $stored));
        $moved = $found !== null && bd_deploy_agent_steps((string)$locked['state'], $found[0]) !== []
            && bd_deploy_apply($pdo, $deploymentId, $found, 'agent');
        if ($moved && $exitCode !== null && $stage === null) bd_deploy_record_exit_code($pdo, $deploymentId, $exitCode);
    }
    $pdo->commit();
} catch (BdLinkRefused) { $pdo->rollBack(); json_err('Unauthorized', 401); }
catch (Throwable) {
    // The job result repeats this outcome, so a report that could not be saved is not lost.
    if ($pdo->inTransaction()) $pdo->rollBack();
    json_err('Report unavailable', 503);
}
if ($refusal) json_err('Deployment ownership changed', 409);

$current = bd_deploy_by_id($pdo, $deploymentId);
json_out([
    'ok' => true,
    'accepted' => $moved,
    'state' => is_array($current) ? (string)$current['state'] : 'unknown',
]);
