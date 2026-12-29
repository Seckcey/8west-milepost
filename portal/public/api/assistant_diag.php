<?php
/**
 * JSON: Westy Remote Diagnostics — THE LOOP DRIVER (Phase 6.3, spec docs/PHASE_6_3_WESTY_DIAGNOSTICS.md §4).
 * Session-authed, CSRF-checked, POST only. Actions: start / poll / approve / deny / abort.
 *
 * GATE ORDER IS LOAD-BEARING (same ordering as assistant_chat.php): session auth, POST+CSRF,
 * internal roles, ai_enabled(), then the Assistant's version-bound approval gate — ALL of it
 * BEFORE any device lookup, provider call, rate reservation, or audit row. An unapproved
 * assistant configuration never invokes a provider and never writes 'assistant_diag' evidence
 * (spec §0: if the old directives are reinstated, this endpoint fails closed through that gate).
 *
 * What lives where:
 *   - state + policy: portal/lib/westy_diag.php (sessions/probes persistence, the §3 permission
 *     matrix, schema/normalize, the 8 KB excerpt, the transcript fold);
 *   - script policy:  westy_probe_classify() (spec §2, parallel slice);
 *   - permissions:    westy_permission_level() re-read FRESH at every probe execution (spec §3,
 *     parallel slice) — the session's permission_snapshot is display/audit evidence, never a
 *     gate input;
 *   - execution:      mp_job_dispatch_rt(db(), agent, user, 'powershell', script) — a NORMAL
 *     powershell job (no new job_type, spec §9), RT-first with the poll fallback, re-validated
 *     against the platform/capability contract under the tenant lock by the jobs seam itself.
 *
 * Rate limiting (spec §7): PROVIDER TURNS count against the shared per-user assistant budget
 * exactly like chat turns, under the audit action 'assistant_diag'. Executions, approvals, and
 * aborts audit under their own actions and are NEVER rate-blocked — an approval or the kill
 * switch must work even when the provider budget is exhausted.
 *
 * Failure honesty: a provider/normalize failure closes the session 'error' with the detail in the
 * (bounded) audit row and a generic sentence to the browser — the provider-authored detail never
 * crosses to the browser, mirroring assistant_chat. Every session-scoped response is the uniform
 * snapshot the session UI renders (contract in portal/public/westy_diag.php's header); only
 * request-level failures (validation, gates, rate) use the plain {ok:false} shape.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';    // current_user()/csrf_check() live here (api/ is TWO levels below portal/)
require_once __DIR__ . '/../../lib/ai.php';
require_once __DIR__ . '/../../lib/tenancy.php';        // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../../lib/realtime.php';       // rt_agent_online — the §4 start-time online check
require_once __DIR__ . '/../../lib/job_dispatch.php';   // mp_job_dispatch_rt — the RT-first orchestration
require_once __DIR__ . '/../../lib/westy_failure.php';  // mp_westy_failure_scrub_detail — provider detail scrubbing
require_once __DIR__ . '/../../lib/westy_diag.php';
require_once __DIR__ . '/../../lib/westy_diag_driver.php';
enforce_https();

$user = current_user();
if (!$user) json_err('Unauthorized', 401);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
csrf_check();

$uid  = (int)$user['id'];
$role = (string)($user['role'] ?? '');
$readOnlySnapshot = ($_POST['action'] ?? '') === 'snapshot';
// Stop, and canceling a memory test, always work: also without an AI or its approval.
$takesBack = in_array($_POST['action'] ?? '', ['abort', 'memory_test_cancel'], true);

// Internal-only: deny anything that isn't a known internal role (mirrors assistant_chat.php).
if (!in_array($role, ['admin', 'tech'], true)) json_err('Your account cannot use Westy.', 403);
if (!$readOnlySnapshot && !$takesBack && !ai_enabled()) json_err('Westy is not set up on this Milepost installation.', 503);

// The approval gate runs BEFORE validation/rate-limit/audit: an unapproved assistant must never
// invoke the provider, consume budget, or write an assistant_diag audit row.
$gate = $readOnlySnapshot || $takesBack ? ['ok' => true]
    : ai_assistant_gate((string)(ai_assistant_approval_state()['state'] ?? ''));
if (!$takesBack && empty($gate['ok'])) json_err((string)$gate['error'], 403);

// The §2 classifier and §3 permission store are parallel slices; without both, every gate input
// would be a guess, so the whole endpoint refuses closed.
if (!westy_diag_dependencies_ready()) {
    json_err('Westy diagnostics are not available on this install yet.', 503);
}

$pdo = db();
$tid = tenant_require();
// The minute job drives the investigation of a threat. Looking at it changes nothing and needs no lock, so it also works while
// the job waits for an AI. No AI answers here while the queue lock keeps the alert work waiting.
$threatSession = in_array($_POST['action'] ?? '', ['poll', 'deny', 'followup'], true) && westy_threat_for_session($pdo, (int)($_POST['session_id'] ?? 0)) !== null;
if ($threatSession && $_POST['action'] === 'poll') {
    $session = diag_owned_session($pdo, $tid, (int)$_POST['session_id'], $uid, $role);
    diag_snapshot($pdo, $tid, $uid, (int)$session['id'], null);
}
// Canceling a memory test only takes back what a person approved, so it needs no lock of the queue and works while Westy is stopped.
if (($_POST['action'] ?? '') === 'memory_test_cancel') {
    $session = diag_owned_session($pdo, $tid, (int)($_POST['session_id'] ?? 0), $uid, $role);
    $why = westy_memory_cancel($pdo, (int)($_POST['memory_test_id'] ?? 0), (int)$session['id'], $uid);
    if ($why !== null) json_err($why, 409);
    diag_snapshot($pdo, $tid, $uid, (int)$session['id'], null, true);
}
// Same lock order as the background worker and queue API: tenant queue, then agent/session.
// The minute job holds the queue while it works. A click waits a moment for it; a check-in comes back by itself. 'busy' tells the
// page that nothing was refused, so it keeps checking in.
$queueLock = $readOnlySnapshot ? null : diag_lock($pdo, 'queue', ($_POST['action'] ?? '') === 'poll' ? 0 : 5);
if (!$readOnlySnapshot && $queueLock === null) {
    json_out(['ok' => false, 'reason' => 'busy', 'error' => 'Westy is busy right now. Nothing was changed. Try again in a moment.'], 409);
}
register_shutdown_function(static function () use ($pdo,$queueLock): void { diag_unlock($pdo,$queueLock); });
if (($_POST['action'] ?? '') === 'start') {
    try { westy_queue_assert_start_free($pdo); }
    catch (WestyQueueRefused $e) { json_err($e->getMessage(),409); }
} elseif (!$readOnlySnapshot && westy_queue_item_for_session($pdo,(int)($_POST['session_id']??0))) {
    json_err('This session belongs to an alert queue. Open the queue to approve, skip, pause, or stop it.',409);
}
if (($_POST['action'] ?? '') !== 'abort' && westy_workflow_enabled() && !westy_workflow_available($pdo)) {
    json_err('Westy ticket workflow storage is not ready. No command was sent.', 503);
}
$actionLock = $readOnlySnapshot ? null : diag_lock($pdo, (($_POST['action'] ?? '') === 'start')
    ? 'start-agent:' . (int)($_POST['agent_id'] ?? 0)
    : 'session:' . (int)($_POST['session_id'] ?? 0));
if (!$readOnlySnapshot && $actionLock === null) {
    json_out(['ok' => false, 'reason' => 'busy', 'error' => 'Westy is still working on this session. Nothing was changed. Try again in a moment.'], 409);
}
register_shutdown_function(static function () use ($pdo, $actionLock): void { diag_unlock($pdo, $actionLock); });
if ($threatSession) diag_unlock($pdo, $queueLock);
// Access or the assistant's approval can have been withdrawn while the click waited. Stop always works.
if (!in_array($_POST['action'] ?? '', ['snapshot', 'poll', 'abort'], true) && !diag_workflow_actor_allowed($pdo, $tid, $uid)) {
    json_err('The staff account or assistant approval changed. No command was sent.', 403);
}

/* ── Shared helpers ──────────────────────────────────────────────────────────────────────────── */

/** The session the caller may act on: tenant-scoped, then owner-or-admin. Exits with the refusal. */
function diag_owned_session(PDO $pdo, int $tid, int $sessionId, int $uid, string $role): array
{
    if ($sessionId <= 0) json_err('Pick a session.', 400);
    $s = westy_diag_session_get($pdo, $tid, $sessionId);
    if (!$s) json_err('Session not found.', 404);
    if ((int)$s['user_id'] !== $uid && $role !== 'admin') {
        json_err('That diagnostic session belongs to someone else.', 403);
    }
    return $s;
}

/** Honest device-validation messages for the §4 step-1 capability gate. */
function diag_device_reason(string $reason): string
{
    switch ($reason) {
        case 'platform_not_allowed':
        case 'unknown_platform':
            return 'Diagnostics need a Windows device (Linux and macOS agents are out of scope for this phase).';
        case 'capability_missing':
            return 'That device has not reported PowerShell job support yet — it cannot run probes.';
        case 'agent_version_unsupported':
            return 'The agent on that device is too old to run PowerShell probes.';
        default:
            return 'That device cannot run PowerShell probes.';
    }
}

/**
 * The uniform session snapshot (the session-UI contract): every action responds with it, so the
 * browser has ONE render path and a page refresh over ?session=NNN resumes cleanly. Ends the request.
 */
function diag_snapshot(PDO $pdo, int $tid, int $uid, int $sessionId, ?string $err, bool $readOnly = false): void
{
    $session = westy_diag_session_get($pdo, $tid, $sessionId);
    if (!$session) json_err('Session not found.', 404);
    $agentId = (int)$session['agent_id'];
    $name    = '';
    $agent   = diag_load_agent($pdo, $tid, $agentId);
    if ($agent) {
        $name = trim((string)$agent['display_name']);
        if ($name === '') $name = (string)$agent['hostname'];
    }
    $probes = westy_diag_public_probes($pdo, $tid, $sessionId, $agentId);
    $pending = westy_diag_probe_pending($pdo, $sessionId);
    $status  = (string)$session['status'];
    try {
        $workflow = $readOnly ? westy_workflow_snapshot($pdo,$sessionId)
            : westy_workflow_public(westy_workflow_reconcile($pdo,$session));
        if (!$readOnly && $status==='active' && in_array($workflow['state']??null,['ticket_handled','claim_conflict'],true)) {
            // Reconciliation can close a staff-started claim during this snapshot.
            $status=westy_diag_session_get($pdo,$tid,$sessionId)['status']??$status;
        }
    } catch (Throwable $e) {
        try { $history=westy_workflow_snapshot($pdo,$sessionId); } catch(Throwable $ignored) { $history=null; }
        // A completed local abort must remain usable when the remote integration/storage is down.
        if(in_array($history['state']??'', ['reset','continued'],true))$workflow=$history;
        elseif ($status !== 'aborted') throw $e;
        else $workflow = [
            'id' => $session['workflow_key'] ?? '', 'ticket_id' => null, 'ticket_url' => null,
            'state' => 'needs_human', 'handoff_pending' => true, 'needs_operator' => true,
            'approval_policy' => 'Session stopped. An administrator must reconcile the ticket handoff.',
        ];
    }
    $readOnly = $readOnly || in_array($workflow['state']??'', ['reset','continued'],true);
    // The Q&A ledger rides EVERY snapshot so a refresh over ?session=NNN re-renders it; while the
    // follow-ups migration is absent the list stays empty and the composer stays hidden.
    $followups = [];
    if (westy_diag_followups_available($pdo)) {
        foreach (westy_diag_followups_for($pdo, $sessionId) as $row) $followups[] = westy_diag_followup_public($row);
    }
    json_out([
        'ok'         => true,
        'session_id' => $sessionId,
        'workflow'   => $workflow,
        'status'     => $status,
        'diagnostic_outcome' => westy_diag_public_outcome($status, $probes),
        // The FRESH level, so a mid-session flip repaints the banner/labels on the next response.
        'permission' => westy_autonomy_level($pdo, $session),
        'agent'      => ['id' => $agentId, 'name' => $name],
        'probes'     => $probes,
        'pending'    => (!$readOnly && $status === 'awaiting_approval' && $pending) ? westy_diag_pending_card($pending) : null,
        'read_only'  => $readOnly,
        'memory_test' => westy_memory_public($pdo, $sessionId),
        'report'     => $status === 'done' ? (string)($session['report'] ?? '') : null,
        'followups'      => $followups,
        'followups_left' => max(0, WESTY_DIAG_MAX_FOLLOWUPS - count($followups)),
        'error'      => $err,
    ]);
}

/* ── Actions ─────────────────────────────────────────────────────────────────────────────────── */

$action = (string)($_POST['action'] ?? '');

switch ($action) {

case 'snapshot':
    $session = diag_owned_session($pdo,$tid,(int)($_POST['session_id']??0),$uid,$role);
    diag_snapshot($pdo,$tid,$uid,(int)$session['id'],null,true);
    break;

case 'start':
    $agentId = (int)($_POST['agent_id'] ?? 0);
    $problem = trim((string)($_POST['problem'] ?? ''));
    if ($agentId <= 0) json_err('Pick a computer.', 400);
    if ($problem === '') json_err('Describe the problem first.', 400);
    if (mb_strlen($problem) > 2000) json_err('Keep the problem under 2000 characters.', 400);

    // §4 step 1 device validation: tenant scope, Windows + the PowerShell capability (the jobs
    // contract's own check), and LIVE presence — the loop works a live device only.
    $agent = diag_load_agent($pdo, $tid, $agentId);
    if (!$agent) json_err('That device is not in your scope.', 404);
    $dec = mp_agent_job_decision($agent, 'powershell');
    if (empty($dec['ok'])) json_err(diag_device_reason((string)$dec['reason']), 422);
    if (!rt_agent_online($agentId, $tid)) {
        json_err('That device is offline — Westy can only work a live device.', 409);
    }

    // Budget check BEFORE the session row exists: a start always spends a provider turn, and a
    // 429 here leaves nothing behind — no orphaned 'active' session the UI never learned about.
    // diag_advance re-checks per attempt; checks never consume budget.
    if (!diag_rate_ok($uid)) {
        json_err('Westy needs a breather — the assistant rate limit is reached. Try again a little later.', 429);
    }

    $alertId = (int)($_POST['alert_id'] ?? 0);
    $level = westy_autonomy_level($pdo,['user_id'=>$uid,'workflow_key'=>$alertId>0?'alert':null]);
    $alert = null;
    if ($alertId > 0) {
        $alert = westy_workflow_alert($pdo, $alertId);
        if (!$alert || (int)$alert['agent_id'] !== $agentId) json_err('Alert not found for this computer.', 404);
        if (!westy_workflow_available($pdo) || !westy_workflow_allowed($alert, $pdo)) {
            json_err('The ticket workflow is not enabled for this client yet. Your administrator can finish its setup.', 409);
        }
        $existing = tenant_prepare($pdo, 'SELECT session_id FROM westy_alert_workflows WHERE tenant_id=? AND alert_id=?');
        $existing->execute([$tid, $alertId]);
        $existingSid = (int)$existing->fetchColumn();
        if ($existingSid > 0) {
            $history=diag_owned_session($pdo, $tid, $existingSid, $uid, $role);
            $workflow=westy_workflow_for_session($pdo,$existingSid);
            $blocker=$workflow?westy_workflow_start_blocker($workflow,$history):null;
            if($blocker!==null)json_out(['ok'=>false,'reason'=>$blocker,'historical_session_id'=>$existingSid,
                'error'=>$blocker==='historical_retired_handoff'
                    ?'This alert links to a historical handoff that an administrator retired. No new diagnosis or repair started. An operator must review the alert and its outstanding work before another handoff.'
                    :'This alert already has a closed historical handoff. No new diagnosis or repair started. Review its recorded outcome and the current alert before requesting new work.'],409);
            diag_snapshot($pdo, $tid, $uid, $existingSid, null);
        }
    }
    // The worker resumes by session ID, not by the start-agent lock. Acquire its
    // same lock before COMMIT makes this new session visible to another driver.
    $newSessionLock = null;
    register_shutdown_function(static function () use ($pdo, &$newSessionLock): void {
        diag_unlock($pdo, $newSessionLock);
    });
    $sid = mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid,$uid,$agentId,$problem,$level,$alert,&$newSessionLock): int {
        $sid = westy_diag_session_create($pdo, $tid, $uid, $agentId, $problem, $level);
        $newSessionLock = diag_lock($pdo, 'session:' . $sid);
        if ($newSessionLock === null) throw new RuntimeException('The new diagnostic session is already locked.');
        if ($alert) westy_workflow_attach($pdo, $sid, $alert);
        return $sid;
    });
    // §3: every session start records the level in force (the yolo row is the mandatory one).
    audit($uid, $agentId, 'assistant_diag_start', 'session=' . $sid . ' level=' . $level);

    $err = diag_advance($pdo, $tid, $uid,
        westy_diag_session_get($pdo, $tid, $sid) ?: ['id' => $sid, 'agent_id' => $agentId, 'problem' => $problem],
        $agent, null);
    diag_snapshot($pdo, $tid, $uid, $sid, $err);
    break;

case 'poll':
    $session = diag_owned_session($pdo, $tid, (int)($_POST['session_id'] ?? 0), $uid, $role);
    $err = diag_poll_step($pdo, $tid, $uid, $session);
    diag_snapshot($pdo, $tid, $uid, (int)$session['id'], $err);
    break;

case 'approve':
    $session = diag_owned_session($pdo, $tid, (int)($_POST['session_id'] ?? 0), $uid, $role);
    $sid     = (int)$session['id'];
    $agentId = (int)$session['agent_id'];
    $probeId = (int)($_POST['probe_id'] ?? 0);
    if (!westy_workflow_can_work($pdo, $sid)) {
        json_err('The ticket handoff is pending or a technician has taken over. No command was sent.', 409);
    }
    if (westy_workflow_for_session($pdo, $sid) && !diag_workflow_actor_allowed($pdo, $tid, $uid)) {
        json_err('The staff account or assistant approval changed. No command was sent.', 403);
    }
    // Ownership refresh may wait on a remote service. Do not approve using the
    // session status or computer that was loaded before that wait.
    if (!diag_session_matches_state($pdo, $tid, $sid, $agentId, 'awaiting_approval')) {
        json_err('This session stopped or changed while approval was checked. No command was sent.', 409);
    }
    $sha     = strtolower(trim((string)($_POST['script_sha256'] ?? '')));
    if ((string)$session['status'] !== 'awaiting_approval') {
        json_err('Nothing is waiting for approval in this session.', 409);
    }
    $probe = westy_diag_probe_pending($pdo, $sid);
    if (!$probe || (int)$probe['id'] !== $probeId) {
        json_err('That probe is no longer waiting for approval — reload the session.', 409);
    }
    // §4 step 4: the decision binds the EXACT script hash. The card's hash must match the stored
    // hash, and the stored hash must still be the hash of the stored body (tamper evidence) — a
    // mutated script matches nothing and cannot be approved.
    $stored = strtolower((string)$probe['script_sha256']);
    if (preg_match('/^[0-9a-f]{64}$/D', $sha) !== 1 || !hash_equals($stored, $sha)) {
        json_err('The script changed since this card was shown — reload the session and review the current script before approving.', 409);
    }
    if (!hash_equals($stored, hash('sha256', (string)$probe['script']))) {
        audit($uid, $agentId, 'assistant_diag', 'session=' . $sid . ' approve refused: stored script failed its hash check');
        json_err('The stored script failed its integrity check. Abort this session and start a new one.', 409);
    }
    // The investigation of a threat can have ended, or its computer moved, while the card was open.
    $threat = westy_threat_for_session($pdo, $sid) !== null;
    if ($threat && !westy_autonomy_probe_enabled($pdo, $session, $probe)) {
        json_err('This check is no longer allowed for the threat. No command was sent. Open the threat to see where it stands.', 409);
    }
    // Other work on the computer would refuse the check and end the case, so the question stays open instead. From the look at the
    // computer until the check is queued no other job can get in. Where that rule is not on, the check goes out as before.
    // The same for a memory test: a second one, or other work on the computer, leaves the question open.
    $memory = !$threat && westy_memory_identity((string)$probe['script']) === 'schedule';
    if ($memory && westy_memory_open($pdo, $agentId) !== null) {
        json_err('This computer already has a memory test that has not ended. No command was sent. Decline this one, or cancel the other one first.', 409);
    }
    $together = ($threat || $memory) && repair_execution_required($pdo, $agentId);
    $busy = 'Other work is waiting or running on this computer. No command was sent. Approve the check again in a few minutes.';
    if ($together) $pdo->beginTransaction();
    if ($together && diag_threat_busy($pdo, $tid, $agentId, $sid)) {
        $pdo->rollBack();
        json_err($busy, 409);
    }
    if (!westy_diag_probe_decide($pdo, $probeId, $sid, 'approved', $stored)) {
        if ($together) $pdo->rollBack();
        json_err('That probe was already decided — reload the session.', 409);
    }
    westy_diag_session_set_open($pdo, $tid, $sid, 'active');

    $level = westy_autonomy_level($pdo, $session); // Fresh at every probe execution.
    try {
        $d = mp_job_dispatch_rt($pdo, $agentId, $uid, 'powershell', (string)$probe['script'], ['timeout_secs' => 60, 'execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'session_id'=>$sid,'probe_id'=>(int)$probe['id']]]);
        if ($together) {
            westy_diag_probe_attach_job($pdo, $probeId, (int)$d['job_id']);
            $pdo->commit();
        }
    } catch (Throwable $e) {
        if ($together && $pdo->inTransaction()) $pdo->rollBack();
        if ($together && $e instanceof RepairExecutionStaffBusy) json_err($busy, 409);
        westy_diag_session_close($pdo, $tid, $sid, 'error', null);
        audit($uid, $agentId, 'assistant_diag', 'session=' . $sid . ' error: approved probe dispatch failed/refused (' . get_class($e) . ')');
        diag_snapshot($pdo, $tid, $uid, $sid, 'The device refused the approved probe (offline or changed hands). The session was closed.');
    }
    if (!$together) westy_diag_probe_attach_job($pdo, $probeId, (int)$d['job_id']);
    audit($uid, $agentId, 'assistant_diag_exec', 'session=' . $sid . ' probe=' . (int)$probe['seq']
        . ' job=' . (int)$d['job_id'] . ' class=' . (string)$probe['class'] . ' level=' . $level
        . ' approved=1 via=' . (string)$d['path'] . ' sha256=' . substr($stored, 0, 12));
    diag_snapshot($pdo, $tid, $uid, $sid, null);
    break;

case 'deny':
    $session = diag_owned_session($pdo, $tid, (int)($_POST['session_id'] ?? 0), $uid, $role);
    $sid     = (int)$session['id'];
    $agentId = (int)$session['agent_id'];
    $probeId = (int)($_POST['probe_id'] ?? 0);
    if ((string)$session['status'] !== 'awaiting_approval') {
        json_err('Nothing is waiting for approval in this session.', 409);
    }
    $probe = westy_diag_probe_pending($pdo, $sid);
    if (!$probe || (int)$probe['id'] !== $probeId) {
        json_err('That probe is no longer waiting for approval — reload the session.', 409);
    }
    // Deny re-validates the same integrity as approve (§4 step 4: each decision re-validates the
    // hash) — a decision must never be recorded against a body that failed its own hash.
    $stored = strtolower((string)$probe['script_sha256']);
    if (!hash_equals($stored, hash('sha256', (string)$probe['script']))) {
        audit($uid, $agentId, 'assistant_diag', 'session=' . $sid . ' deny refused: stored script failed its hash check');
        json_err('The stored script failed its integrity check. Abort this session and start a new one.', 409);
    }
    if (!westy_diag_probe_decide($pdo, $probeId, $sid, 'denied', $stored)) {
        json_err('That probe was already decided — reload the session.', 409);
    }
    westy_diag_session_set_open($pdo, $tid, $sid, 'active');
    // The probes table is the durable decision record (spec §1); the loop continues with the
    // denial narrated, so the model proposes something else or concludes. For a threat the minute job goes on, and the
    // saved decision tells the model. The provider turn is
    // the rate-counted row — deny itself never consumes budget before it.
    if ($threatSession) diag_snapshot($pdo, $tid, $uid, $sid, null);
    $agent = diag_load_agent($pdo, $tid, $agentId) ?: ['id' => $agentId];
    $err   = diag_advance($pdo, $tid, $uid, $session, $agent,
        'The technician DENIED that probe script — do not propose it again. Propose a different probe (read-only preferred), or finish with done=true and your report.');
    diag_snapshot($pdo, $tid, $uid, $sid, $err);
    break;

case 'abort':
    // §7: any participant can abort. It is the kill switch — never rate-limited, never gated on
    // the provider. Pending probes are cancelled; a running job finishes and is honestly ignored.
    $session = diag_owned_session($pdo, $tid, (int)($_POST['session_id'] ?? 0), $uid, $role);
    $sid     = (int)$session['id'];
    if (!in_array((string)$session['status'], ['active', 'awaiting_approval'], true)) {
        json_err('This session is already closed.', 409);
    }
    $inFlight  = westy_diag_probe_executing($pdo, $sid);
    $cancelled = westy_diag_probe_cancel_pending($pdo, $sid);
    westy_diag_session_close($pdo, $tid, $sid, 'aborted', null);
    audit($uid, (int)$session['agent_id'], 'assistant_diag_abort',
        'session=' . $sid . ' cancelled_pending=' . $cancelled . ' in_flight=' . ($inFlight ? 1 : 0));
    diag_snapshot($pdo, $tid, $uid, $sid,
        $inFlight ? 'Session aborted. A probe was already running on the device — it finished (or will finish) and its result is ignored.' : null);
    break;

case 'followup':
    // Follow-up Q&A on a CLOSED session (spec §10): an answer from the session's own evidence —
    // problem, probe transcript, report, prior Q&A — never a new probe (the follow-up schema has
    // no probe_script field). The session is never re-opened and a provider failure never scars
    // it: the error rides the snapshot and the session stays 'done'.
    $session = diag_owned_session($pdo, $tid, (int)($_POST['session_id'] ?? 0), $uid, $role);
    $sid     = (int)$session['id'];
    $agentId = (int)$session['agent_id'];
    if ((string)$session['status'] !== 'done') {
        json_err('Follow-ups open once the session finishes with its report.', 409);
    }
    if (!westy_diag_followups_available($pdo)) {
        json_err('Follow-ups are not enabled on this Milepost installation yet.', 503);
    }
    $question = trim((string)($_POST['question'] ?? ''));
    if ($question === '') json_err('Ask a question first.', 400);
    if (mb_strlen($question) > WESTY_DIAG_FOLLOWUP_QUESTION_CHARS) {
        json_err('Keep the question under ' . WESTY_DIAG_FOLLOWUP_QUESTION_CHARS . ' characters.', 400);
    }
    $prior = westy_diag_followups_for($pdo, $sid);
    if (count($prior) >= WESTY_DIAG_MAX_FOLLOWUPS) {
        json_err('This session has used its follow-up budget — start a new diagnostic session on the device instead.', 422);
    }
    // A follow-up is a PROVIDER TURN: it spends the shared per-user assistant budget exactly like
    // a chat or diag turn, and its rate-counted audit row is written only when the call happens.
    if (!diag_rate_ok($uid)) {
        json_err('Westy needs a breather — the assistant rate limit is reached. Try again a little later.', 429);
    }

    $agent = diag_load_agent($pdo, $tid, $agentId) ?: ['id' => $agentId];
    $turn  = westy_diag_followup_turn(
        $session, westy_diag_probes_for($pdo, $sid), $prior,
        westy_diag_device_context($agent, $threatSession ? null : diag_agent_alerts($pdo, $agentId)), $question);
    $r = ai_provider_complete(westy_diag_followup_system_prompt(), $turn, westy_diag_followup_schema(), ai_resolve_selection([]));
    if (empty($r['ok'])) {
        $why = mp_westy_failure_scrub_detail(trim((string)($r['error'] ?? '')) !== '' ? (string)$r['error'] : 'Provider call failed.');
        audit($uid, $agentId, 'assistant_diag', 'session=' . $sid . ' followup error: ' . mb_substr($why, 0, 300));
        diag_snapshot($pdo, $tid, $uid, $sid, 'Westy is unavailable right now — the session is untouched; ask again in a minute.');
    }
    $norm = westy_diag_followup_normalize($r['data'] ?? null);
    if (empty($norm['ok'])) {
        audit($uid, $agentId, 'assistant_diag', 'session=' . $sid . ' followup error: malformed answer (' . mb_substr((string)$norm['error'], 0, 200) . ')');
        diag_snapshot($pdo, $tid, $uid, $sid, 'Westy returned something unusable — the session is untouched; ask again in a minute.');
    }

    // The ledger insert is the point of no return. seq = count+1 under the UNIQUE(session_id, seq)
    // key: a double-submit races into a loud 409 here, never a doubled provider charge.
    try {
        $fid = westy_diag_followup_add($pdo, $sid, count($prior) + 1, $question, (string)$norm['answer']);
    } catch (Throwable $e) {
        json_err('That follow-up was already recorded by a parallel ask — reload the session.', 409);
    }
    audit($uid, $agentId, 'assistant_diag', 'session=' . $sid . ' followup=' . (count($prior) + 1)
        . ' id=' . $fid . ' q_len=' . mb_strlen($question) . ' a_len=' . mb_strlen((string)$norm['answer']));
    diag_snapshot($pdo, $tid, $uid, $sid, null);
    break;

default:
    json_err('Unknown action.', 400);
}
