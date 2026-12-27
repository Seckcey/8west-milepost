<?php
/**
 * Agent job queue endpoint   (Authorization: Bearer <token>)
 *
 *   GET  /api/jobs.php           -> claim the next queued job (marks it running)
 *                                   returns { ok, job: {id, job_type, payload} } or { ok, job:null }
 *   GET  /api/jobs.php?job_id=N  -> the by-id claim after a realtime wake-up (lib/job_rt_claim.php):
 *                                   returns { ok, job: {id, job_type, payload, not_after}, reason:"ok" }
 *                                   or { ok, job:null, reason }. Old rollout restarts are expired. The realtime
 *                                   frame is only a wake-up; the agent runs what THIS returns.
 *   POST /api/jobs.php           -> report a result for a job
 *                                   body: { job_id, status:"done"|"error", exit_code, output }
 */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/script_runs.php';
require_once __DIR__ . '/../../lib/capabilities.php';
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../../lib/tools.php';
require_once __DIR__ . '/../../lib/lan_deploy.php';   // lan_deploy claim-time cred injection (GET)
// These are an execution-safety boundary, not an optional UI integration. A partial release must
// fail closed with no claimed payload instead of silently bypassing the v2 provenance/approval gates.
require_once __DIR__ . '/../../lib/self_healing.php';
require_once __DIR__ . '/../../lib/automation.php';
require_once __DIR__ . '/../../lib/automation_approval.php';
require_once __DIR__ . '/../../lib/native_management.php';
enforce_https();

$agent  = require_agent();
// The tenant derives from the AUTHENTICATED device — never from anything in the request body.
// Placed before any early return so every scoped read below this line is in scope.
tenant_bind(tenant_of_agent($agent));
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$pdo    = db();

if ($method === 'GET' && array_key_exists('job_id', $_GET)) {
    require_once __DIR__ . '/../../lib/job_rt_claim.php';
    if (is_file(__DIR__ . '/../../lib/westy_cleanup_stop.php')) require_once __DIR__ . '/../../lib/westy_cleanup_stop.php';
    try {
        $claim = mp_job_rt_claim($pdo, $agent, tenant_require(), mp_job_rt_claim_id($_GET['job_id']), time());
    } catch (Throwable $e) { json_err('Could not claim job', 503); }
    if ($claim['reason'] === 'unauthorized') json_err('Unauthorized', 401);
    json_out(['ok' => true, 'job' => $claim['job'], 'reason' => $claim['reason']]);
}

if ($method === 'GET') {
    // Expire jobs that have been running too long without a result. Long-running installs
    // (patch_install / patch_rollback / winget_install / rustdesk_update / lan_deploy / lan_install)
    // legitimately take much longer than a shell command — WUA download+install, a winget
    // upgrade, a hash-verified RustDesk reinstall, or an SMB push + remote MSI install can run
    // tens of minutes — so they get a 90-minute grace; everything else keeps the 15-minute
    // cutoff. A Bitdefender install may use its own link, download and installer limits in full, so it
    // gets 60 minutes. The transfer sweep owns both the inactivity timeout and the absolute retention deadline.
    // The existing install result path still accepts a late receipt after ordinary expiry.
    require_once __DIR__ . '/../../lib/bitdefender_install_recovery.php';
    $overdue = [
        $pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="expired", finished_at=NOW()
         WHERE agent_id=? AND status="running"
           AND job_type IN ("patch_install","patch_rollback","winget_install","rustdesk_update","lan_deploy","lan_install")
           AND picked_at < (NOW() - INTERVAL 90 MINUTE)/*script_run_legacy*/')),
        $pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="expired", finished_at=NOW()
         WHERE agent_id=? AND status="running"
           AND job_type NOT IN ("patch_install","patch_rollback","winget_install","rustdesk_update","lan_deploy","lan_install","file_push","file_pull","bitdefender_install")
           AND picked_at < (NOW() - INTERVAL ' . MP_SHORT_JOB_RUNNING_TIMEOUT_MINUTES . ' MINUTE)/*script_run_legacy*/')),
        $pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="expired", finished_at=NOW()
         WHERE agent_id=? AND status="running" AND job_type="bitdefender_install"
           AND picked_at < (NOW() - INTERVAL ' . BD_INSTALL_RUNNING_MINUTES . ' MINUTE)/*script_run_legacy*/')),
    ];
    // The agent is waiting, so this clean-up never waits long for a lock. The next poll repeats it.
    $pdo->exec('SET SESSION innodb_lock_wait_timeout = ' . BD_LOCK_WAIT_SECONDS);
    foreach ($overdue as $expire) {
        try { $expire->execute([$agent['id']]); }
        catch (PDOException $e) { if ((int)($e->errorInfo[1] ?? 0) !== 1205) throw $e; }
    }
    // The Gateway is asked here, before any lock. A slow or failed answer then holds back only that
    // installation: this poll goes on to the next job.
    $gatewayConfig = cfg('security_gateway', []);
    $gatewayConfig = is_array($gatewayConfig) ? $gatewayConfig : [];
    $installEvidence = bd_claim_evidence($pdo, (int)$agent['id'], $gatewayConfig);
    // Only a poll with an installation to check goes on with short lock waits.
    if ($installEvidence['job'] === null) $pdo->exec('SET SESSION innodb_lock_wait_timeout = DEFAULT');

    // Closed-world claim contract. Re-read and lock the active tenant + authenticated agent before
    // authorizing from platform/capabilities, then lock/claim the job in that same transaction.
    // Heartbeat, re-enrollment, lifecycle changes, and another poll therefore cannot invalidate the
    // snapshot between authorization and claim. No payload or LAN credential is exposed first.
    $claimAgent = null;
    $job = null;
    $customerInstall = null;
    $installRefused = false;
    $renameRefused = false;
    $renameCredential = null;
    $transferRefused = false;
    $refusedCount = 0;
    $selfHealingRefusal = null;
    try {
        if ($pdo->inTransaction() || !$pdo->beginTransaction() || !$pdo->inTransaction()) {
            throw new RuntimeException('job claim transaction unavailable');
        }
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id=? FOR UPDATE');
        $tenant->execute([tenant_require()]);
        if ($tenant->fetchColumn() !== 'active') {
            $pdo->rollBack();
            json_out(['ok' => true, 'job' => null]);
        }

        $current = $pdo->prepare(
            'SELECT id, os_name, capabilities_json, agent_version, client_id
               FROM agents
              WHERE id=? AND tenant_id=? AND is_archived=0 AND auth_token_hash=? FOR UPDATE'
        );
        $current->execute([(int)$agent['id'], tenant_require(), (string)$agent['auth_token_hash']]);
        $claimAgent = $current->fetch();
        if (!is_array($claimAgent)) {
            $pdo->rollBack();
            json_err('Unauthorized', 401);
        }

        // Reattachment cleared the old installation's claims. Wait for the new key's heartbeat.
        if (mp_key_changed_has($claimAgent['capabilities_json'] ?? null)) {
            $pdo->rollBack();
            json_out(['ok' => true, 'job' => null]);
        }
        $allowedJobTypes = mp_agent_allowed_job_types($claimAgent);
        if ($allowedJobTypes === []) {
            $refusedIds = $pdo->prepare(
                script_runs_legacy_sql($pdo, 'SELECT id FROM jobs WHERE agent_id=? AND status="queued"/*script_run_legacy*/ ORDER BY id FOR UPDATE')
            );
            $refusedIds->execute([$claimAgent['id']]);
            $refusedJobIds = array_map('intval', $refusedIds->fetchAll(PDO::FETCH_COLUMN));
            $refuse = $pdo->prepare(
                script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="expired", finished_at=NOW(), output=?
                  WHERE agent_id=? AND status="queued"/*script_run_legacy*/')
            );
            $refuse->execute(['Refused by the agent platform and capability contract.', $claimAgent['id']]);
        } else {
            $marks = implode(',', array_fill(0, count($allowedJobTypes), '?'));
            $refusedIds = $pdo->prepare(
                script_runs_legacy_sql($pdo, 'SELECT id FROM jobs
                  WHERE agent_id=? AND status="queued" AND job_type NOT IN (' . $marks . ')
                 /*script_run_legacy*/ ORDER BY id FOR UPDATE')
            );
            $refusedIds->execute(array_merge([$claimAgent['id']], $allowedJobTypes));
            $refusedJobIds = array_map('intval', $refusedIds->fetchAll(PDO::FETCH_COLUMN));
            $refuse = $pdo->prepare(
                script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="expired", finished_at=NOW(), output=?
                  WHERE agent_id=? AND status="queued" AND job_type NOT IN (' . $marks . ')/*script_run_legacy*/')
            );
            $refuse->execute(array_merge(
                ['Refused by the agent platform and capability contract.', $claimAgent['id']],
                $allowedJobTypes
            ));
        }
        $refusedCount = $refuse->rowCount();
        if ($refusedCount !== count($refusedJobIds)) {
            throw new RuntimeException('job contract refusal set changed while locked');
        }
        // A platform/capability refusal is also terminal evidence for a linked v2 run. Converge it in
        // this same tenant-first transaction; legacy/manual jobs simply return no_outcome.
        $unsentStorage = null;
        foreach ($refusedJobIds as $refusedJobId) {
            // A capability withdrawal is terminal too. Do not retain a password until the next sweep.
            $renameCheck ??= $pdo->prepare("SELECT id FROM jobs WHERE id=? AND agent_id=? AND job_type='computer_rename'");
            $renameCheck->execute([$refusedJobId, $claimAgent['id']]);
            if ($renameCheck->fetchColumn() !== false) {
                require_once __DIR__ . '/../../lib/computer_rename.php';
                cr_discard_secret($pdo, $refusedJobId);
            }
            require_once __DIR__ . '/../../lib/repair_execution.php';
            repair_execution_refuse_unsent($pdo, (int)$claimAgent['id'], $refusedJobId, storage: $unsentStorage);
            require_once __DIR__ . '/../../lib/file_transfer.php';
            if (ft_refuse_unsupported($pdo,(int)$claimAgent['id'],$refusedJobId)) {
                // A typed refusal is this poll's outcome. Return it without another claim so a retry
                // cannot strand unrelated work in running. The next ordinary poll can pick it up.
                $transferRefused = true;
                $refusedCount--;
            }
            self_healing_v2_job_completion_update(
                $pdo,
                $refusedJobId,
                (int)$claimAgent['id']
            );
        }

        if ($allowedJobTypes !== [] && !$transferRefused) {
            $marks = implode(',', array_fill(0, count($allowedJobTypes), '?'));
            $stmt = $pdo->prepare(
                script_runs_legacy_sql($pdo, 'SELECT id, job_type, payload FROM jobs
                 WHERE agent_id=? AND status="queued" AND job_type IN (' . $marks . ')
                /*script_run_legacy*/ ORDER BY id ASC FOR UPDATE')
            );
            $stmt->execute(array_merge([$claimAgent['id']], $allowedJobTypes));
            $candidate = false;
            $coordinateShell = null;
            $pollHold = null;
            while ($next = $stmt->fetch()) {
                if (native_update_claim_deferred($pdo, $claimAgent, $next)) continue;
                if ($next['job_type'] === 'bitdefender_install') {
                    $install = bd_claim_check($pdo, (int)$claimAgent['id'], (int)$next['id'], $installEvidence);
                    if ($install['refuse'] !== null) {
                        $refuse = $pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="error", output="Client installation authorization changed.", finished_at=NOW() WHERE id=? AND agent_id=? AND status="queued"/*script_run_legacy*/'));
                        $refuse->execute([(int)$next['id'], (int)$claimAgent['id']]);
                        bd_deploy_transition($pdo, $install['deployment'], 'failed', $install['refuse'], null, 'portal');
                    }
                    if (!$install['claim']) continue;
                }
                if (in_array($next['job_type'], ['patch_install','winget_install'], true)) {
                    require_once __DIR__ . '/../../lib/patch_stop.php';
                    if (!patch_install_claim_allowed($pdo, (int)$claimAgent['id'], $next)) continue;
                }
                if ($next['job_type'] === 'restart' || (in_array($next['job_type'], ['powershell','cmd'], true)
                    && str_contains((string)$next['payload'], 'shutdown.exe'))) {
                    require_once __DIR__ . '/../../lib/patch_restart_gate.php';
                    if (!patch_restart_claim_allowed($pdo, (int)$claimAgent['id'], $next)) continue;
                }
                if (in_array($next['job_type'], ['powershell','cmd'], true)) {
                    require_once __DIR__ . '/../../lib/endpoint_shell_alert.php';
                    // Native work has its own authenticated claimant. Preserve its
                    // original fence and let unrelated inventory reach this route.
                    if (endpoint_shell_job_is_native($pdo, (int)$claimAgent['id'], (int)$next['id'])) continue;
                    $coordinateShell ??= repair_execution_required($pdo, (int)$claimAgent['id']);
                    if (repair_execution_poll_deferred($pdo, (int)$claimAgent['id'], (int)$next['id'], $coordinateShell, $pollHold)) continue;
                }
                $candidate = $next; break;
            }
            if (is_array($candidate)) {
                $claimAllowed = true;
                if(in_array($candidate['job_type'],['powershell','cmd'],true)&&is_file(__DIR__.'/../../lib/westy_cleanup_stop.php')){
                    require_once __DIR__.'/../../lib/westy_cleanup_stop.php';
                    if(mp_cleanup_payload_stopped($pdo,(int)$claimAgent['id'],$candidate['payload'])){
                        $refuse=$pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="expired",finished_at=NOW(),output=? WHERE id=? AND agent_id=? AND status="queued"/*script_run_legacy*/'));
                        $refuse->execute(['Refused: the owner stopped known cleanup for this computer.',(int)$candidate['id'],(int)$claimAgent['id']]);
                        if ($refuse->rowCount() === 1) {
                            require_once __DIR__ . '/../../lib/repair_execution.php';
                            repair_execution_refuse_unsent($pdo, (int)$claimAgent['id'], (int)$candidate['id'], storage: $unsentStorage);
                        }
                        $claimAllowed=false;
                    }
                }
                $claimContext = self_healing_v2_claim_context_lock(
                    $pdo,
                    (int)$candidate['id'],
                    (int)$claimAgent['id']
                );
                if (($claimContext['job_present'] ?? null) !== true
                    || (int)($claimContext['job_id'] ?? 0) !== (int)$candidate['id']
                    || (int)($claimContext['agent_id'] ?? 0) !== (int)$claimAgent['id']
                    || !is_bool($claimContext['managed'] ?? null)) {
                    throw new UnexpectedValueException('job claim provenance is invalid');
                }
                if ($claimAllowed && $claimContext['managed'] === true) {
                    $approvalGates = automation_approval_claim_gates_locked(
                        $pdo,
                        (int)($claimContext['automation_id'] ?? 0),
                        (string)($claimContext['approval_fingerprint'] ?? '')
                    );
                    $claimNow = time();
                    $maintenanceActive = self_healing_v2_maintenance_active(
                        $pdo,
                        (int)($claimContext['automation_id'] ?? 0),
                        (int)$claimAgent['id'],
                        $claimNow
                    );
                    $claimDecision = self_healing_v2_claim_decision($claimContext, [
                        'master_enabled' => automation_enabled(),
                        'contract_current' => ($approvalGates['contract_current'] ?? null) === true,
                        'approval_current' => ($approvalGates['approval_current'] ?? null) === true,
                        'maintenance_active' => $maintenanceActive,
                    ], $claimNow, (string)$candidate['payload']);
                    if (($claimDecision['allow'] ?? null) !== true) {
                        $applied = self_healing_v2_claim_refusal_apply(
                            $pdo,
                            $claimContext,
                            $claimDecision,
                            $claimNow
                        );
                        if (($applied['applied'] ?? null) !== true
                            || ($applied['job_expired'] ?? null) !== true) {
                            throw new RuntimeException('self-healing claim refusal did not persist');
                        }
                        $selfHealingRefusal = [
                            'job_id' => (int)$candidate['id'],
                            'reason_code' => (string)($claimDecision['reason_code'] ?? 'claim_input_invalid'),
                        ];
                        $claimAllowed = false;
                    }
                }
                if ($claimAllowed && $candidate['job_type'] === 'bitdefender_install') {
                    require_once __DIR__ . '/../../lib/customer_security_installations.php';
                    $customerInstall = mp_csi_for_job($pdo, (int)$claimAgent['id'], (int)$candidate['id'], true);
                    if ($customerInstall !== null) $claimAllowed = mp_csi_claim($pdo, $customerInstall, $candidate);
                }
                if ($claimAllowed && mp_native_is_job((string)$candidate['job_type'])) {
                    $claimAllowed = mp_native_claim_or_expire($pdo, $claimAgent, $candidate);
                }
                if ($claimAllowed && !mp_native_is_job((string)$candidate['job_type'])
                    && ($coordinateShell ?? repair_execution_required($pdo,(int)$claimAgent['id']))) {
                    $claimAllowed=repair_execution_claim($pdo,(int)$candidate['id'],(int)$claimAgent['id']);
                }
                if ($claimAllowed && in_array($candidate['job_type'],['file_push','file_pull'],true)) {
                    require_once __DIR__ . '/../../lib/file_transfer.php';
                    $claimAllowed = ft_claim_locked($pdo,(int)$claimAgent['id'],(int)$candidate['id']);
                    $transferRefused = !$claimAllowed;
                }
                if (!$claimAllowed && $candidate['job_type'] === 'computer_rename') {
                    require_once __DIR__ . '/../../lib/computer_rename.php';
                    cr_discard_secret($pdo, (int)$candidate['id']);
                    $renameRefused = true;
                }
                if ($claimAllowed) {
                    $upd = $pdo->prepare(
                        script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="running", picked_at=NOW() WHERE id=? AND status="queued"/*script_run_legacy*/')
                    );
                    $upd->execute([$candidate['id']]);
                    if ($upd->rowCount() > 0) {
                        $job = $candidate;
                        if ($job['job_type'] === 'bitdefender_install' && $install['deployment'] !== null) bd_claim_done($pdo, $install['deployment']);
                        if (isset($approvalGates['standing_approval'])) {
                            automation_standing_audit_use($pdo, (int)$claimAgent['id'], $approvalGates['standing_approval']);
                        }
                    }
                }
            }
        }
        if (($job['job_type'] ?? null) === 'computer_rename') {
            require_once __DIR__ . '/../../lib/computer_rename.php';
            $pickup = cr_claim_secret($pdo, $job, time());
            if (!$pickup['ok']) {
                cr_refuse_job($pdo, (int)$job['id'], expired: $pickup['reason'] === CR_EXPIRED, pickedUp: true);
                $renameRefused = true;
            } else {
                $renameCredential = $pickup['credential'];
            }
            unset($pickup);
        }
        if (($job['job_type'] ?? null) === 'lan_install') {
            // Delivery commits the running pickup and any account deletion or stored-use stamp and audit before sending the payload.
            // Recorded refusal commits the job error, target closure, secret deletion and one failure audit, then returns job:null.
            // If both refusal attempts fail, rollback keeps the job queued, its targets and account intact, and the agent receives 503.
            require_once __DIR__ . '/../../lib/lan_install.php';
            $jobId = (int)$job['id'];
            $agentId = (int)$claimAgent['id'];
            try {
                $appSecret = cfg('app_secret', '');
                $fields = li_claim_secrets($pdo, $job, $claimAgent, is_string($appSecret) ? $appSecret : '');
                if ($fields !== null) {
                    $payload = json_decode($job['payload'], true, 16, JSON_THROW_ON_ERROR);
                    $job['payload'] = json_encode($payload + $fields, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
                }
                $installRefused = $fields === null;
            } catch (Throwable) { $installRefused = true; }

            if ($installRefused) {
                $expected = 'running';
                for ($attempt = 1; $attempt <= 2; $attempt++) {
                    try {
                        // An InnoDB deadlock can undo the pickup itself. Reacquire only the still-queued job.
                        if (!$pdo->inTransaction()) {
                            $pdo->beginTransaction();
                            $expected = 'queued';
                        }
                        if ($expected === 'queued') {
                            $tenant->execute([tenant_require()]);
                            if ($tenant->fetchColumn() !== 'active') break;
                            $current->execute([$agentId, tenant_require(), $agent['auth_token_hash']]);
                            $recovered = $current->fetch();
                            if (!$recovered || $recovered['client_id'] !== $claimAgent['client_id']) break;
                        }
                        li_transaction($pdo, static function () use ($pdo,$jobId,$agentId,$expected): void {
                            $fail = $pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="error", finished_at=NOW(), output=?
                                WHERE id=? AND agent_id=? AND job_type="lan_install" AND status=?/*script_run_legacy*/'));
                            $fail->execute(['The install could not start.', $jobId, $agentId, $expected]);
                            if ($fail->rowCount() !== 1) return;
                            li_close_unfinished($pdo, $jobId);
                            li_discard_secret($pdo, $jobId);
                            mp_audit_write($pdo, tenant_require(), null, $agentId, 'lan_install_claim_fail', 'job#'.$jobId, client_ip(), true);
                        });
                        break;
                    } catch (Throwable $e) {
                        if ($attempt === 2) throw $e;
                    }
                }
            }
        }
        // Last look at the clock: nothing is picked up for an agent that stopped waiting. It stays queued for
        // the next poll. A paid order keeps its own, longer time limit.
        if ($job !== null && $customerInstall === null && hrtime(true) > $installEvidence['until']) {
            $pdo->rollBack();
            json_out(['ok' => true, 'job' => null]);
        }
        if (!$pdo->commit()) throw new RuntimeException('job claim commit failed');
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        json_err('Could not claim job', 503);
    }

    if ($refusedCount > 0) {
        audit(null, (int)$claimAgent['id'], 'job_contract_refuse',
            'platform=' . mp_agent_platform($claimAgent) . ' count=' . $refusedCount);
    }
    if (is_array($selfHealingRefusal)) {
        audit(null, (int)$claimAgent['id'], 'self_healing_claim_refuse',
            'job#' . (int)$selfHealingRefusal['job_id']
            . ' reason=' . (string)$selfHealingRefusal['reason_code']);
    }

    // Close any governed-tool invocation whose linked job just expired (else it stays 'dispatched').
    tool_close_expired_invocations((int)$claimAgent['id']);
    // Both typed refusals finish this poll with an empty response and leave other jobs queued.
    if ($installRefused || $transferRefused) json_out(['ok' => true, 'job' => null]);
    if ($renameRefused) json_out(['ok' => true, 'job' => null]);
    if (!is_array($job)) {
        // Ordinary transaction and side effects have finished. A linked claim must
        // start from the tenant/run locks, never inherit the legacy agent/job locks.
        $runJob = null;
        try {
            if (hrtime(true) <= $installEvidence['until'] && script_runs_enabled() && script_runs_storage_available($pdo)) {
                require_once __DIR__ . '/../../lib/script_run_admission.php';
                $runJob = script_run_claim($pdo, $agent);
            }
        }
        catch (Throwable $error) { json_err('Could not claim script run', 503); }
        json_out(['ok' => true, 'job' => $runJob]);
    }
    $agent = $claimAgent;

    // lan_deploy (PR 2): decrypt the referenced deploy credential INTO the claim response —
    // in-memory only; the jobs row persists just the cred_ref id, never a password. The cred's
    // client must match the claiming agent's client or decryption refuses. If the job names a
    // cred we cannot deliver, error it honestly (operator re-queues) rather than send the agent
    // out with silently weaker auth than intended.
    if ($job['job_type'] === 'lan_deploy') {
        $p = json_decode((string)$job['payload'], true);
        if (is_array($p) && !empty($p['cred_ref'])) {
            $cred = ld_cred_decrypt_for($pdo, (int)$p['cred_ref'],
                $agent['client_id'] !== null ? (int)$agent['client_id'] : null);
            if ($cred === null) {
                $pdo->prepare(script_runs_legacy_sql($pdo, 'UPDATE jobs SET status="error", finished_at=NOW(), output=? WHERE id=? AND status="running"/*script_run_legacy*/'))
                    ->execute(['lan_deploy aborted: stored credential unavailable (deleted, rotated key, or client mismatch). Re-queue with valid credentials.', $job['id']]);
                audit(null, (int)$agent['id'], 'lan_deploy_cred_fail', 'job#' . (int)$job['id']);
                json_out(['ok' => true, 'job' => null]);
            }
            $p['creds'] = $cred;
            $job['payload'] = json_encode($p, JSON_UNESCAPED_SLASHES);
        }
    }

    $delivery = [
        'id'       => (int)$job['id'],
        'job_type' => $job['job_type'],
        'payload'  => $job['payload'],
    ];
    if ($renameCredential !== null) {
        header('Cache-Control: no-store');
        $delivery['credential'] = $renameCredential;
    }
    json_out(['ok' => true, 'job' => $delivery]);
}

if ($method === 'POST') {
    $in = read_json_body();
    $jobId  = (int)($in['job_id'] ?? 0);
    $result = mp_job_result_normalize($in);
    if ($result === null) json_err('status or exit_code is invalid', 400);
    $status = $result['status'];
    $exit   = $result['exit_code'];
    // Check the owned type even if its transfer row was lost. Raw receipts never reach a generic writer.
    try {
        $typed = $pdo->prepare('SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
            WHERE a.tenant_id=? AND j.agent_id=? AND j.id=? AND j.job_type IN ("file_push","file_pull")');
        $typed->execute([tenant_require(),$agent['id'],$jobId]);
        if ($typed->fetchColumn()!==false) {
            require_once __DIR__ . '/../../lib/file_transfer.php';
            ft_apply_result($pdo,$agent,$jobId,$status,$exit,$in['output'] ?? null);
            json_out(['ok'=>true]);
        }
    } catch (FtRefused $e) { json_err('Transfer unavailable', $e->getCode()); }
    catch (Throwable) { json_err('Job receipt authority unavailable', 503); }

    $output = (string)($in['output'] ?? '');
    if (strlen($output) > 1_000_000) $output = substr($output, 0, 1_000_000) . "\n...[truncated]";

    // Branch before any legacy job/agent lock or generic result/side-effect writer.
    try { script_runs_assert_legacy_job($pdo, $jobId, (int)$agent['id']); }
    catch (ScriptRunLinkedJob) {
        require_once __DIR__ . '/../../lib/script_run_lifecycle.php';
        try { json_out(script_run_receive($pdo, $agent, $jobId, $status, $exit, $output, mp_job_launch($in['launch'] ?? null))); }
        catch (ScriptRunRefused) { json_err('Script-run receipt did not match committed delivery', 409); }
        catch (Throwable) { json_err('Script-run result handler unavailable', 503); }
    }
    catch (Throwable) { json_err('Job receipt authority unavailable', 503); }

    // Intercept typed customer jobs before any generic output, audit or script hook.
    require_once __DIR__ . '/../../lib/customer_security_installations.php';
    try {
        $customerInstall = mp_csi_for_job($pdo, (int)$agent['id'], $jobId);
        if ($customerInstall !== null) json_out(mp_csi_job_result($pdo, $customerInstall, $result, $output));
    } catch (CustomerPortalRefused $e) { json_err('Customer installation result unavailable', $e->status); }
    catch (Throwable) { json_err('Customer installation result unavailable', 503); }

    if (in_array(mp_agent_platform($agent), ['linux', 'macos'], true)) {
        try {
            $receipt = mp_native_result($pdo, $agent, $jobId, $status, $exit, $output);
            if ($receipt === true) json_out(['ok' => true]);
            json_err('Native result did not match an executable job or prior receipt', 409);
        } catch (InvalidArgumentException $e) { json_err('Native result exceeds limits', 400); }
        catch (Throwable $e) { json_err('Native result unavailable', 503); }
    }

    // Accept a result for a job that is still running OR was already expired (a long install that
    // overran the running-job cutoff can still post its real outcome — record it rather than lose it).
    // A refreshed platform label cannot move native jobs into this legacy result path.
    $stmt = $pdo->prepare(
        script_runs_legacy_sql($pdo, 'UPDATE jobs SET status=?, exit_code=?, output=?, finished_at=NOW()
         WHERE id=? AND agent_id=? AND status IN ("running","expired")
           AND job_type NOT IN ("linux_operation","macos_operation")/*script_run_legacy*/')
    );
    // A computer may run one installation twice, and the run without the link can finish first.
    $late = $pdo->prepare(
        script_runs_legacy_sql($pdo, 'UPDATE jobs SET status=?, exit_code=?, output=?, finished_at=NOW()
         WHERE id=? AND agent_id=? AND status IN ("done","error") AND job_type="bitdefender_install"/*script_run_legacy*/')
    );
    require_once __DIR__.'/../../lib/endpoint_shell_alert.php';
    $installFinal = null;
    $superseded = false;
    try {
        endpoint_shell_background_result($pdo,(int)$agent['id'],$jobId,
            static function(string $jobType)use($pdo,$stmt,$late,$status,$exit,&$output,$jobId,$agent,&$installFinal,&$superseded):bool{
                // Repeat the routing check on the locked row before any generic output writer.
                if (in_array($jobType,['file_push','file_pull'],true)) throw new DesktopRefused('typed_receipt_required',409);
                if ($jobType === 'computer_rename') {
                    require_once __DIR__ . '/../../lib/computer_rename.php';
                    $output = cr_result_text($pdo, (int)$agent['id'], $jobId, $status, $exit);
                }
                if ($jobType === 'bitdefender_install') {
                    // The same rule as for the link and the progress report: after a new enrollment the
                    // computer's earlier key may not say how this installation ended.
                    require_once __DIR__ . '/../../lib/bitdefender_link_exchange.php';
                    try { bd_link_lock_agent($pdo, $agent); }
                    catch (BdLinkRefused $refused) { throw new DesktopRefused('credential_changed', $refused->status); }
                    // Agent text could repeat the private link, so only the outcome code is kept.
                    $output = bd_deploy_job_output($output);
                    if (bd_deploy_result_supersedes($pdo, (int)$agent['id'], $jobId, $output)) {
                        $superseded = $late->execute([$status, $exit, $output, $jobId, $agent['id']]) && $late->rowCount() > 0;
                        if ($superseded) audit(null, (int)$agent['id'], 'job_result', "job=$jobId status=$status exit=$exit replaces=earlier_run");
                        return $superseded;
                    }
                }
                if ($jobType === 'lan_install') {
                    require_once __DIR__ . '/../../lib/lan_install.php';
                    // Only the bounded, redacted result fields may enter jobs.output or downstream hooks.
                    $installFinal ??= $output;
                    $targets = li_parse_final($installFinal, true);
                    $output = json_encode(['targets'=>array_values($targets)], JSON_THROW_ON_ERROR);
                }
                require_once __DIR__.'/../../lib/repair_recipes.php';
                $output=westy_update_service_job_output($pdo,(int)$agent['id'],$jobId,$output);
                $ok=$stmt->execute([$status,$exit,$output,$jobId,$agent['id']]);
                if($stmt->rowCount()>0)audit(null,(int)$agent['id'],'job_result',"job=$jobId status=$status exit=$exit");
                return $ok;
            });
    } catch (DesktopRefused $error) { json_err('Job receipt route refused',$error->status); }
    catch (Throwable) { json_err('Job receipt authority unavailable',503); }
    // Everything that follows a finished job already ran for the first result.
    if ($superseded) json_out(['ok' => true]);
    if ($stmt->rowCount() === 0) json_err('Job not found or not running', 404);
    mp_job_launch_save($pdo, (int)$agent['id'], $jobId, $in['launch'] ?? null);

    if ($installFinal !== null) {
        try { li_finish($pdo, $jobId, $installFinal); }
        catch (Throwable) { /* The owner's result has already been recorded. */ }
    }

    // Advance any governed-tool invocation linked to this job (poll result path; the realtime path does
    // the same in svc/job_result.php). Defensive + idempotent — must never break the job result write.
    try {
        $pdo->prepare(
            'UPDATE tool_invocations SET status=?, decided_at=COALESCE(decided_at, NOW())
              WHERE job_id=? AND status IN (\'dispatched\',\'approved\')'
        )->execute([$status === 'error' ? 'error' : 'done', $jobId]);
    } catch (Throwable $e) { /* tool tables optional / not migrated */ }

    // Phase 6.0a — script-signal alerts: a scheduled-script run's output may open/resolve an alert
    // (and via Phase 8.1, a Safeharbor ticket). Defensive + idempotent — must never break the write.
    try {
        $sigLib = __DIR__ . '/../../lib/script_signal.php';
        if (is_file($sigLib)) { require_once $sigLib; script_signal_handle_completion($pdo, $jobId, (int)$agent['id'], $status, $output); }
    } catch (Throwable $e) { /* signal evaluation must never break the job result write */ }

    // Smarter Alerts custom metrics: successful attributed scheduled scripts may report bounded
    // custom_* numeric samples. Post-write and defensive, matching the script-signal hook above.
    try {
        $metricLib = __DIR__ . '/../../lib/script_metric.php';
        if (is_file($metricLib)) { require_once $metricLib; script_metric_handle_completion($pdo, $jobId, (int)$agent['id'], $status, $output); }
    } catch (Throwable $e) { /* metric evaluation must never break the job result write */ }

    // Self-Healing v2 outcome hook. Job persistence remains authoritative; the passive verifier catches a
    // missed convergence attempt, so outcome storage trouble cannot turn a real agent result into an HTTP error.
    try {
        self_healing_v2_job_completion_update($pdo, $jobId, (int)$agent['id']);
    } catch (Throwable $e) { /* outcome convergence must never break the job result write */ }

    json_out(['ok' => true]);
}

json_err('Method not allowed', 405);
