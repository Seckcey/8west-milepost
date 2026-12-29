<?php
/**
 * Milepost — Phase 1.6 slice 2: the canonical jobs-row mint helper.
 *
 * `jobs.id` is the portal-minted, canonical end-to-end idempotency key, but the INSERT that mints it
 * was hand-inlined at ~14 call sites across five files, in four column shapes. This lib is the ONE
 * place a jobs row is minted. Under the tenant and agent locks it validates the job contract,
 * the target's ownership and the authority for guarded recipes. Callers supply their authenticated
 * action or execution context and retain their entry-point authorization, CSRF and audit checks.
 *
 * The four shapes (exactly the pre-existing inline variants — DB behaviour is unchanged):
 *   plain            (status omitted)      → DB defaults: status='queued', queued_at NULL,
 *                                            delivered_via='poll'. The classic polling enqueue.
 *   queued-explicit  (status='queued')     → status='queued', queued_at=NOW(). The svc poll mint.
 *   pre-claimed      (status='running')    → status='running', queued_at=NOW(), picked_at=NOW().
 *                                            The RT-first mint: born claimed so the 60s poller
 *                                            (which only claims status='queued') can never also
 *                                            grab it.
 *   each optionally + delivered_via ('poll'|'realtime') and/or + tool_action_id.
 *
 * Every product job mint, including scripts and live terminal dispatch, now reaches this helper.
 * That makes the active-tenant/agent ownership lock one enforceable boundary rather than a promise
 * each caller must remember.
 */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/isolation.php';
require_once __DIR__ . '/rustdesk.php';
require_once __DIR__ . '/repair_execution.php';
require_once __DIR__ . '/westy_recipe_allow.php';

/** The script file of one start of a job. Its name is never used again. */
const MP_JOB_SCRIPT_FILE = '~\A[A-Z]:\\\\ProgramData\\\\8WestIT\\\\Agent\\\\scripts\\\\job-[0-9a-f]{32}\.ps1\z~i';

/** Typed platform/capability refusal at mint or immediately before a real-time push. */
final class MpJobContractRefused extends RuntimeException {}

/** A prior isolation action must keep its place ahead of this realtime mint. */
final class MpJobQueueBehind extends RuntimeException {}

/** Typed refusal when the locked endpoint cannot run the verified RustDesk repair contract. */
final class MpRustDeskRepairRefused extends RuntimeException {}

/**
 * Validate the agent-supplied terminal result fields without coercion.  Unknown statuses and
 * non-integer exit codes are protocol errors; silently converting them to done/0 would invent a
 * successful execution and poison every downstream outcome/circuit decision.
 *
 * @return array{status:string,exit_code:?int}|null
 */
function mp_job_result_normalize(array $input): ?array
{
    $status = $input['status'] ?? null;
    if (!is_string($status) || !in_array($status, ['done', 'error'], true)) return null;

    $exit = null;
    if (array_key_exists('exit_code', $input) && $input['exit_code'] !== null) {
        if (!is_int($input['exit_code'])
            || $input['exit_code'] < -2147483648
            || $input['exit_code'] > 2147483647) return null;
        $exit = $input['exit_code'];
    }
    return ['status' => $status, 'exit_code' => $exit];
}

/**
 * How the Agent says it started a PowerShell job (ScriptFile.cs), as JSON for jobs.launch. Null when it says nothing, as older Agents
 * do, or something else: a result is never refused for this.
 */
function mp_job_launch(mixed $launch): ?string
{
    if (!is_array($launch)) return null;
    ['way' => $way, 'file' => $file, 'pid' => $pid, 'at' => $at, 'why' => $why] = $launch + ['way' => null, 'file' => null, 'pid' => null, 'at' => null, 'why' => null];
    if (!is_int($pid) || $pid < 0 || $pid > 4294967295 || !is_int($at) || $at < 0 || $at > 4294967295) return null;
    $known = match ($way) {
        'file' => $pid > 0 && $at > 0 && $why === '' && is_string($file) && preg_match(MP_JOB_SCRIPT_FILE, $file) === 1,
        'encoded' => $file === '' && in_array($why, ['policy', 'folder', 'disk'], true),
        default => false,
    };
    return $known ? json_encode(['way' => $way, 'file' => $file, 'pid' => $pid, 'at' => $at, 'why' => $why], JSON_THROW_ON_ERROR) : null;
}

/** Keeps it with a job that has its result. Only the first counts, and it never stands in the way of the result. */
function mp_job_launch_save(PDO $pdo, int $agentId, int $jobId, mixed $launch): void
{
    try {
        $launch = mp_job_launch($launch);
        if ($launch === null || !script_runs_launch_column($pdo)) return;
        $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET launch=? WHERE id=? AND agent_id=? AND job_type='powershell' AND launch IS NULL/*script_run_legacy*/"))
            ->execute([$launch, $jobId, $agentId]);
    } catch (Throwable $e) { error_log('job launch not saved: ' . $e::class); }
}

/**
 * Mint one jobs row and return its id (the canonical idempotency key). A rustdesk_refresh reuses
 * the existing queued/running id under the endpoint lock instead of minting a competing password
 * rotation. Fail-closed: an invalid target or an option outside the reviewed vocabulary throws —
 * it never silently mints a row in an unreviewed shape.
 *
 * $opts:
 *   status         null (default) | 'queued' | 'running'   — see the shape table above
 *   delivered_via  null (default; DB default 'poll') | 'poll' | 'realtime'
 *   execution      optional execution owner and its server-verified provenance
 *   person_act     optional signed-in manual action or saved-run creator proof
 *   tool_action_id null (default) | non-empty string        — links a Governed Quick Action
 */
function mp_job_insert(PDO $pdo, int $agentId, ?int $createdBy, string $jobType, string $payload, array $opts = []): int
{
    require_once __DIR__.'/ai_staff.php';
    $sid=$opts['execution']['session_id']??null;
    $reserve=static fn()=>ai_staff_defer_role_lock($pdo,static fn()=>ai_staff_job_scope($pdo,$sid===null?null:(int)$sid,
        static fn()=>mp_job_insert_scoped($pdo,$agentId,$createdBy,$jobType,$payload,$opts)));
    return $sid!==null&&ai_tenant_context_memo_scope()===null?ai_tenant_context_memo_scope($reserve):$reserve();
}

function mp_job_insert_scoped(PDO $pdo, int $agentId, ?int $createdBy, string $jobType, string $payload, array $opts = []): int
{
    if ($agentId <= 0) {
        throw new InvalidArgumentException('mp_job_insert: agent id must be positive');
    }
    if (!array_key_exists($jobType, mp_job_requirements())) {
        throw new InvalidArgumentException('mp_job_insert: unknown job type');
    }
    if ($jobType === 'restart' && ($createdBy ?? 0) < 1) {
        throw new InvalidArgumentException('mp_job_insert: a restart requires a creating user');
    }
    $unknown = array_diff(array_keys($opts), ['status', 'delivered_via', 'tool_action_id', 'execution', 'script_run_id', 'person_act']);
    if ($unknown) {
        throw new InvalidArgumentException('mp_job_insert: unknown option ' . implode(',', $unknown));
    }

    $cols   = ['agent_id', 'created_by', 'job_type', 'payload'];
    $vals   = ['?', '?', '?', '?'];
    $params = [$agentId, $createdBy, $jobType, $payload];
    // Outside an AI scope nothing changes: no stamp and no tenant requirement of its own.
    $staffId = ai_staff_current() === null ? null : ai_staff_stamp($pdo, tenant_require());
    if ($staffId !== null) {
        if ($jobType === 'macos_operation') {
            require_once __DIR__ . '/native_contract.php';
        }
        $macServices = $jobType === 'macos_operation' && $payload === MP_NATIVE_MAC_SERVICES_PAYLOAD
            && !array_key_exists('script_run_id', $opts);
        if ((!in_array($jobType, ['powershell', 'cmd'], true) && !$macServices) || isset($opts['script_run_id']))
            throw new AiStaffRefused('ai_job_type');
        if ($macServices) {
            require_once __DIR__ . '/westy_mac_services.php';
            if (!westy_mac_services_mint_receipt($pdo, $agentId, $createdBy, $opts)) {
                throw new AiStaffRefused('ai_job_type');
            }
        }
        $cols[]='created_by_ai_staff_id';$vals[]='?';$params[]=$staffId;
    }
    $linkedRun = array_key_exists('script_run_id', $opts);
    if (in_array($jobType, ['file_push','file_pull'], true)
        && (!class_exists('FtJobMint', false) || !FtJobMint::allows($pdo,$agentId,$createdBy,$jobType,$payload,$opts))) {
        throw new MpJobContractRefused('A file transfer requires its administrator-owned polling request.');
    }
    if ($linkedRun) {
        if (!class_exists('ScriptRunAdmission', false)) throw new ScriptRunLinkedJob('Saved run mint requires ordered admission');
        require_once __DIR__ . '/script_run_admission.php';
        script_run_mint_guard($pdo, $agentId, $createdBy, $jobType, $payload, $opts);
        $cols[] = 'script_run_id'; $vals[] = '?'; $params[] = script_run_id($opts['script_run_id']);
    }

    $status = $opts['status'] ?? null;
    if ($status === 'running') {
        // Pre-claimed RT mint: born status='running' + picked_at set, so the polling claim
        // (WHERE status='queued') can never double-grab a job the RT channel is delivering.
        array_push($cols, 'status', 'queued_at', 'picked_at');
        array_push($vals, "'running'", 'NOW()', 'NOW()');
    } elseif ($status === 'queued') {
        array_push($cols, 'status', 'queued_at');
        array_push($vals, "'queued'", 'NOW()');
    } elseif ($status !== null) {
        throw new InvalidArgumentException('mp_job_insert: status must be null, queued or running');
    }

    $via = $opts['delivered_via'] ?? null;
    if ($via !== null) {
        if (!in_array($via, ['poll', 'realtime'], true)) {
            throw new InvalidArgumentException('mp_job_insert: delivered_via must be null, poll or realtime');
        }
        $cols[] = 'delivered_via';
        $vals[] = "'" . $via . "'";
    }

    $tool = $opts['tool_action_id'] ?? null;
    if ($tool !== null) {
        if (!is_string($tool) || $tool === '') {
            throw new InvalidArgumentException('mp_job_insert: tool_action_id must be null or a non-empty string');
        }
        $cols[]   = 'tool_action_id';
        $vals[]   = '?';
        $params[] = $tool;
    }

    $tenantId = tenant_require();
    $ownTransaction = !$pdo->inTransaction();
    if ($ownTransaction && (!$pdo->beginTransaction() || !$pdo->inTransaction())) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw new RuntimeException('mp_job_insert: could not start ownership transaction');
    }

    try {
        // Lifecycle transitions take this same tenant lock before reclaiming agents. A stale page
        // either inserts first and the transition expires the job, or waits and sees inactive/
        // moved ownership. It can never enqueue after the endpoint has changed hands.
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
        if (!$tenant instanceof PDOStatement || $tenant->execute([$tenantId]) !== true
            || $tenant->fetchColumn() !== 'active') {
            throw new RuntimeException('mp_job_insert: tenant is not active');
        }
        $execution = $opts['execution'] ?? [];
        $customerExecution = array_key_exists('customer_operation', $execution);
        $sessionless = empty($execution['session_id']);
        $queue = null;
        $printItemId = null;
        if (!$customerExecution && in_array($execution['kind'] ?? '', ['automation','schedule','westy'], true)
            && ($sessionless || $execution['kind'] === 'schedule') && ($queue = westy_queue_active($pdo)) !== null) {
            if (!$sessionless || $execution['kind'] !== 'schedule' || !in_array($jobType, ['powershell','cmd'], true)
                || westy_queue_schedule_reserved($pdo, $queue, $agentId, $jobType === 'powershell' ? $payload : null, $printItemId)) {
                throw new RuntimeException('A staff-selected Westy queue reserves automatic execution for this tenant.');
            }
        }
        $agent = $pdo->prepare(
            'SELECT id, os_name, capabilities_json, agent_version, client_id
               FROM agents
              WHERE id = ? AND tenant_id = ? AND is_archived = 0 FOR UPDATE'
        );
        if (!$agent instanceof PDOStatement || $agent->execute([$agentId, $tenantId]) !== true) {
            throw new RuntimeException('mp_job_insert: agent is no longer owned by the active tenant');
        }
        $agentRow = $agent->fetch();
        if (!is_array($agentRow)) {
            throw new RuntimeException('mp_job_insert: agent is no longer owned by the active tenant');
        }
        westy_recipe_allow_guard($pdo, $agentId, $payload, $opts);
        if(is_file(__DIR__.'/westy_cleanup_stop.php')&&in_array($jobType,['powershell','cmd'],true)){
            require_once __DIR__.'/westy_cleanup_stop.php';
            if(mp_cleanup_payload_stopped($pdo,$agentId,$payload))throw new RuntimeException('Known cleanup is stopped for this computer.');
        }
        $customerInstallation = array_key_exists('customer_installation', $execution);
        if ($jobType==='bitdefender_install' && $createdBy===null && !$customerInstallation) {
            throw new RuntimeException('Customer installation provenance is required');
        }
        if ($customerInstallation && ($createdBy !== null || $jobType !== 'bitdefender_install'
            || ($opts['status'] ?? 'queued') !== 'queued' || ($opts['delivered_via'] ?? 'poll') !== 'poll'
            || !is_int($execution['customer_installation']) || $execution['customer_installation']<1)) {
            throw new RuntimeException('Customer installations require durable polling delivery');
        }
        if ($customerInstallation) {
            require_once __DIR__.'/customer_security_installations.php';
            mp_csi_mint_guard($pdo,$agentId,$execution['customer_installation'],$payload);
        }
        if ($customerExecution && ($createdBy !== null || $jobType !== 'powershell'
            || ($opts['status'] ?? 'queued') !== 'queued' || ($opts['delivered_via'] ?? 'poll') !== 'poll')) {
            throw new RuntimeException('Customer operations require durable polling delivery');
        }
        // Customer operations bind their separate signed ledger below in this same
        // transaction; they still reserve the shared same-device execution fence.
        $decision = mp_agent_job_decision($agentRow, $jobType);
        if (!$decision['ok']) {
            if ($jobType === 'rustdesk_refresh') {
                throw new MpRustDeskRepairRefused(
                    'mp_job_insert: RustDesk repair contract refused ' . $decision['reason']
                );
            }
            throw new MpJobContractRefused('mp_job_insert: agent job contract refused ' . $decision['reason']);
        }

        if (in_array($jobType, ['linux_operation', 'macos_operation'], true)) {
            require_once __DIR__ . '/native_management.php';
            if (($opts['status'] ?? 'queued') === 'running' || ($opts['delivered_via'] ?? 'poll') !== 'poll') {
                throw new RuntimeException('Native operations require durable polling delivery.');
            }
            mp_native_mint_guard($pdo, $agentRow, $createdBy, $jobType, $payload, $opts['execution'] ?? []);
        }

        if ($status === 'running' && isset(mp_isolation_actions()[$jobType])) {
            // The locked agent belongs to this tenant. Even an old running job can be requeued.
            $types = array_keys(mp_isolation_actions());
            $marks = implode(',', array_fill(0, count($types), '?'));
            $prior = $pdo->prepare(
                "SELECT id FROM jobs WHERE agent_id = ? AND job_type IN ($marks)
                    AND status IN ('queued','running') LIMIT 1 FOR UPDATE"
            );
            if (!$prior instanceof PDOStatement || !$prior->execute([$agentId, ...$types])) {
                throw new RuntimeException('mp_job_insert: isolation queue check failed');
            }
            if ($prior->fetchColumn() !== false) throw new MpJobQueueBehind();
        }

        if ($jobType === 'rustdesk_refresh') {
            // The agent row lock serializes every repair mint for this endpoint. Check the active
            // range under that lock and reuse its canonical id, so concurrent/repeated clicks can
            // never queue two password rotations that race each other.
            $activeRepair = $pdo->prepare(
                "SELECT id FROM jobs
                  WHERE agent_id = ? AND job_type = 'rustdesk_refresh'
                    AND status IN ('queued','running')
                  ORDER BY id ASC LIMIT 1 FOR UPDATE"
            );
            if (!$activeRepair instanceof PDOStatement || $activeRepair->execute([$agentId]) !== true) {
                throw new RuntimeException('mp_job_insert: active RustDesk repair check failed');
            }
            $activeRepairId = $activeRepair->fetchColumn();
            if ($activeRepairId !== false) {
                $jobId = (int)$activeRepairId;
                if ($jobId <= 0) {
                    throw new RuntimeException('mp_job_insert: invalid active RustDesk repair id');
                }
                if ($ownTransaction && !$pdo->commit()) {
                    throw new RuntimeException('mp_job_insert: commit failed');
                }
                return $jobId;
            }
        }

        // Every schedule admitted during a queue must be rechecked at delivery, including limited rollouts.
        $coordinateExecution = $linkedRun || in_array($jobType, ['powershell','cmd'], true)
            && ($customerExecution || $queue !== null || repair_execution_required($pdo,$agentId));
        $manualOperator=$createdBy!==null && $createdBy>0 && !$customerExecution && $sessionless
            && ($execution['kind']??'operator')==='operator' && ($opts['status']??'queued')==='queued'
            && ($opts['delivered_via']??'poll')==='poll';
        if (!$manualOperator && $jobType==='powershell' && str_contains($payload,'MP-CHECK-V1 ')) {
            require_once __DIR__.'/script_catalog.php';
            $checkKey=mp_catalog_first_case_check(hash('sha256',$payload));
            if ($checkKey!==null) {
                require_once __DIR__.'/westy_case_verdict.php';
                if (!$coordinateExecution || $linkedRun || $customerExecution || ($execution['kind']??null)!=='westy'
                    || ($opts['status']??'queued')!=='queued' || ($opts['delivered_via']??'poll')!=='poll'
                    || !westy_case_first_probe_owned($pdo,$agentId,(int)($execution['session_id']??0),(int)($execution['subject_id']??0),$checkKey))
                    throw new RuntimeException($checkKey==='diag_restart_signal_state' ? 'The restart signal check requires its server-selected case probe.'
                        : 'The System event-log check requires its server-selected case probe.');
            }
        }
        if ($jobType==='powershell' && str_contains($payload,'-StartupType Disabled')) {
            require_once __DIR__.'/script_catalog.php';
            $caseDelivery=$coordinateExecution && !$linkedRun && !$customerExecution && $createdBy===null
                && ($opts['status']??'queued')==='queued' && ($opts['delivered_via']??'poll')==='poll';
            $owner=$caseDelivery?($execution['kind']??'operator'):'operator';
            if (!mp_catalog_update_service_owner_allowed(hash('sha256',$payload),$owner,(int)($execution['session_id']??0)))
                throw new RuntimeException('This service change requires its approved case and polling receipt.');
        }
        // Library copies can bypass recipe discovery.
        if (in_array($jobType, ['powershell','cmd'], true) && str_contains($payload, 'shutdown.exe')) {
            require_once __DIR__.'/script_catalog.php';
            $restart = mp_catalog_restart_restriction($payload);
            if ($restart === 'fix_restart_overdue') {
                if ($linkedRun) throw new ScriptRunRefused('Retired restart script');
                throw new RuntimeException('This built-in fix is unavailable for this case.');
            }
            if ($restart === 'fix_restart_deferred' && (($createdBy ?? 0) < 1 || $staffId !== null))
                throw new RuntimeException('A person must create this restart job.');
        }
        if (($execution['kind']??null)==='rollback' && (!$coordinateExecution || $linkedRun || $customerExecution
            || $createdBy!==null || $jobType!=='powershell' || empty($execution['session_id'])
            || ($opts['delivered_via']??'poll')!=='poll' || ($opts['status']??'queued')!=='queued'))
            throw new RuntimeException('An undo requires a fenced session and polling delivery');
        if(in_array($jobType,['patch_install','patch_rollback'],true)){
            require_once __DIR__.'/westy_adaptive.php';
            if(westy_adaptive_active_update($pdo,$agentId)!==null)throw new WestyAdaptiveUpdateBusy('A Windows update is already queued or running.');
        }
        if ($coordinateExecution) {
            if (($opts['status']??'queued')==='running') throw new RuntimeException('Guarded execution requires durable polling delivery');
            if (!empty($opts['execution']['probe_id'])) {
                $existing=$pdo->prepare('SELECT j.id,j.payload FROM westy_diag_probes p JOIN jobs j ON j.id=p.job_id AND j.agent_id=? WHERE p.id=? AND p.session_id=? FOR UPDATE');
                $existing->execute([$agentId,$opts['execution']['probe_id'],$opts['execution']['session_id']]);
                $prior=$existing->fetch(PDO::FETCH_ASSOC);
                if ($prior) {
                    if (!hash_equals(hash('sha256',$payload),hash('sha256',$prior['payload']))) throw new RuntimeException('Probe payload changed');
                    if ($ownTransaction && !$pdo->commit()) throw new RuntimeException('Probe reconciliation commit failed');
                    return (int)$prior['id'];
                }
            }
            if ($linkedRun) {
                // The ordered run wrapper owns actor/catalog/busy locks. Reservation
                // below re-reads the inserted job through saved_script_command_authorized().
                script_run_mint_guard($pdo, $agentId, $createdBy, $jobType, $payload, $opts);
            } elseif (($execution['kind'] ?? null) === 'schedule') {
                if (repair_execution_schedule_busy($pdo, $agentId)) throw new RuntimeException('Device execution is active.');
            }elseif(($execution['kind']??null)==='operator'&&array_key_exists('subject_id',$execution)){
                require_once __DIR__.'/manual_admin_commands.php';
                // Only the explicit authenticated admin route supplies this operator provenance.
                // No posted preference or caller-provided customer actor can select Allow.
                if($createdBy===null||$createdBy<1||$execution['subject_id']!==$createdBy
                    ||array_diff(array_keys($execution),['kind','subject_id']))throw new MpManualCommandRefused('actor_changed');
                manual_admin_command_assert_idle($pdo,$agentId,$createdBy);
            }elseif(in_array($execution['kind']??null,['westy','automation','rollback'],true)&&!empty($execution['session_id'])&&!$customerExecution){
                // Resolve the current staff identity from the real session. The reservation
                // below still validates the exact probe/recipe and origin in this transaction.
                repair_execution_staff_session_idle($pdo,$agentId,(int)$execution['session_id']);
            }else{
                $customerActor=null;
                if($customerExecution){
                    require_once __DIR__.'/customer_device_operations.php';
                    $customerActor=mp_co_execution_actor($pdo,$execution,$agentId,$payload);
                }
                repair_execution_assert_idle($pdo,$agentId,true,null,null,$customerActor);
            }
        }

        $sql = 'INSERT INTO jobs (' . implode(', ', $cols) . ') VALUES (' . implode(',', $vals) . ')';
        $insert = $pdo->prepare($sql);
        if (!$insert instanceof PDOStatement || $insert->execute($params) !== true) {
            throw new RuntimeException('mp_job_insert: insert failed');
        }
        $jobId = (int)$pdo->lastInsertId();
        if ($jobId <= 0) throw new RuntimeException('mp_job_insert: no job id');
        if ($coordinateExecution) {
            if ($customerExecution) {
                require_once __DIR__.'/customer_device_operations.php';
                mp_co_bind_execution($pdo,$execution,$agentId,$jobId,$payload);
            }
            repair_execution_reserve($pdo,$agentId,$jobId,$payload,$execution,$jobType,$printItemId);
            if (!empty($opts['execution']['probe_id'])) {
                $link=$pdo->prepare('UPDATE westy_diag_probes SET job_id=? WHERE id=? AND session_id=? AND job_id IS NULL');
                $link->execute([$jobId,$opts['execution']['probe_id'],$opts['execution']['session_id']]);
                if ($link->rowCount()!==1) throw new RuntimeException('Probe already has a job');
            }
            if (!$customerExecution && ($execution['kind']??null)==='westy') {
                require_once __DIR__.'/endpoint_shell_alert.php';
                endpoint_shell_alert_reserve($pdo,$agentId,$jobId,$payload,$execution);
            }
        }
        if ($jobType==='powershell' && ($execution['kind']??null)==='westy' && str_contains($payload,"check='memory_test_schedule'")) {
            require_once __DIR__.'/westy_memory_follow.php';
            // Only a person's approval lets it out, and the follow-up of the test is saved together with its job.
            if (westy_memory_identity($payload)==='schedule') westy_memory_begin($pdo,$agentId,$jobId,$createdBy,$execution);
        }
        ai_staff_reservation_fence($pdo,isset($opts['execution']['session_id'])?(int)$opts['execution']['session_id']:null);
        if ($ownTransaction && !$pdo->commit()) {
            throw new RuntimeException('mp_job_insert: commit failed');
        }
        return $jobId;
    } catch (Throwable $e) {
        if ($ownTransaction && $pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/**
 * Run the RT delivery side effect only while the tenant, agent ownership, and pre-claimed job are
 * still current. The jobs row is already committed before this lock is taken, so an immediate
 * agent result can see it. Suspend/close either expires the job first (this helper refuses without
 * calling $effect), or waits until the push and its fallback decision have completed.
 *
 * @template T
 * @param callable(PDO):T $effect
 * @return T|array{delivered:false} A key change returns the pending delivery to polling.
 */
function mp_job_active_tenant_effect(
    PDO $pdo,
    int $agentId,
    int $jobId,
    callable $effect
): mixed {
    if ($agentId <= 0 || $jobId <= 0) {
        throw new InvalidArgumentException('mp_job_active_tenant_effect: invalid target');
    }
    script_runs_assert_legacy_job($pdo, $jobId, $agentId);
    if ($pdo->inTransaction()) {
        throw new RuntimeException('mp_job_active_tenant_effect: requires a standalone transaction');
    }
    if (!$pdo->beginTransaction() || !$pdo->inTransaction()) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw new RuntimeException('mp_job_active_tenant_effect: could not start transaction');
    }

    $tenantId = tenant_require();
    try {
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
        if (!$tenant instanceof PDOStatement || $tenant->execute([$tenantId]) !== true
            || $tenant->fetchColumn() !== 'active') {
            throw new RuntimeException('mp_job_active_tenant_effect: tenant is not active');
        }
        $agent = $pdo->prepare(
            'SELECT id, os_name, capabilities_json, agent_version
               FROM agents
              WHERE id = ? AND tenant_id = ? AND is_archived = 0 FOR UPDATE'
        );
        if (!$agent instanceof PDOStatement || $agent->execute([$agentId, $tenantId]) !== true) {
            throw new RuntimeException('mp_job_active_tenant_effect: agent ownership changed');
        }
        $agentRow = $agent->fetch();
        if (!is_array($agentRow)) {
            throw new RuntimeException('mp_job_active_tenant_effect: agent ownership changed');
        }
        $held = mp_key_changed_has($agentRow['capabilities_json'] ?? null);
        $job = $pdo->prepare(
            script_runs_legacy_sql($pdo, "SELECT id, job_type, payload FROM jobs WHERE id = ? AND agent_id = ?"
                . ($held ? " AND delivered_via='realtime'" : '') . " AND status = 'running'/*script_run_legacy*/ FOR UPDATE")
        );
        if (!$job instanceof PDOStatement || $job->execute([$jobId, $agentId]) !== true) {
            throw new RuntimeException('mp_job_active_tenant_effect: job is no longer deliverable');
        }
        $jobRow = $job->fetch();
        if (!is_array($jobRow)) {
            throw new RuntimeException('mp_job_active_tenant_effect: job is no longer deliverable');
        }
        if(is_file(__DIR__.'/westy_cleanup_stop.php')&&in_array($jobRow['job_type'],['powershell','cmd'],true)){
            require_once __DIR__.'/westy_cleanup_stop.php';
            if(mp_cleanup_payload_stopped($pdo,$agentId,$jobRow['payload']))throw new RuntimeException('Known cleanup is stopped for this computer.');
        }

        if ($held) {
            mp_job_demote_to_poll($pdo, $jobId);
            if (!$pdo->commit()) throw new RuntimeException('mp_job_active_tenant_effect: requeue commit failed');
            return ['delivered' => false];
        }

        // Capabilities and platform can change after the initial mint (for example a re-enrollment
        // racing the RT path). Re-check both under the same agent/job locks immediately before the
        // external side effect. A refusal is terminalized, never pushed and never put back on poll.
        $decision = mp_agent_job_decision($agentRow, (string)$jobRow['job_type']);
        if (!$decision['ok']) {
            $deny = $pdo->prepare(
                script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired', finished_at=NOW(), output=?
                  WHERE id=? AND agent_id=? AND status='running'/*script_run_legacy*/")
            );
            if (!$deny instanceof PDOStatement
                || $deny->execute(['Refused by the agent platform and capability contract.', $jobId, $agentId]) !== true) {
                throw new RuntimeException('mp_job_active_tenant_effect: refusal update failed');
            }
            if (!$pdo->commit()) throw new RuntimeException('mp_job_active_tenant_effect: refusal commit failed');
            throw new MpJobContractRefused(
                'mp_job_active_tenant_effect: agent job contract refused ' . $decision['reason']
            );
        }

        $result = $effect($pdo);
        if (!$pdo->commit()) throw new RuntimeException('mp_job_active_tenant_effect: commit failed');
        return $result;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/**
 * Demote a pre-claimed RT job back to the polling queue after the backend reported non-delivery
 * (agent socket dropped between the online check and the push). The `AND status='running'` guard is
 * LOAD-BEARING: a job that already completed between dispatch and fallback must never be reverted
 * to 'queued' — it would run twice. Never widen this WHERE clause.
 */
function mp_job_demote_to_poll(PDO $pdo, int $jobId): void
{
    script_runs_assert_legacy_job($pdo, $jobId);
    $pdo->prepare(
        script_runs_legacy_sql($pdo, "UPDATE jobs SET status='queued', picked_at=NULL, delivered_via='poll'
          WHERE id=? AND status='running'/*script_run_legacy*/")
    )->execute([$jobId]);
}
