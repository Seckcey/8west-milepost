<?php
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';
require_once __DIR__.'/westy_alert_queue.php';

const MP_SHORT_JOB_RUNNING_TIMEOUT_MINUTES = 15;
const REPAIR_EXECUTION_QUEUE_MAX_DAYS = 7;
const REPAIR_EXECUTION_HELD_TEXT = 'Held: an earlier command expired with no result';

/** Activation is separate from deployment and requires the additive migration first. */
function repair_execution_enabled(): bool
{
    return function_exists('cfg') && (cfg('repair_execution', [])['enabled'] ?? false) === true;
}

/** Once installed, durable ownership stays enforced even when the activation switch is turned off. */
function repair_execution_required(PDO $pdo, ?int $agentId = null): bool
{
    try { tenant_query($pdo,'SELECT generation FROM repair_executions WHERE tenant_id=? LIMIT 0',[tenant_require()]); }
    catch (PDOException $e) {
        if (!repair_execution_enabled() && ($e->errorInfo[1]??null)===1146) return false;
        throw $e;
    }
    if ($agentId === null) return true;
    require_once __DIR__.'/westy_capability_policy.php';
    if(westy_policy_read($pdo)!==null)return true;
    if (westy_queue_device_fenced($pdo,$agentId)) return true;
    $scope=cfg('repair_execution',[])['scope']??'all';
    if ($scope==='all') return true;
    if ($scope!=='internal_pilot') throw new RuntimeException('Unknown repair coordination scope');
    // This bounded rollout is anchored to the reviewed computer, not a model-editable allowlist.
    // Scope only chooses where coordination starts; it never grants execution authority.
    require_once __DIR__.'/repair_reconciliation.php';
    $pilot=repair_reconciliation_manifest();
    if (!is_int($pilot['agent_id']??null) || $pilot['agent_id']<=0) throw new RuntimeException('Repair pilot identity unavailable');
    if ($agentId===$pilot['agent_id']) return true;
    // A durable execution cannot lose its fence through a scope or tenant-binding change.
    return tenant_device_has_execution_fence($pdo,$agentId);
}

/** A native zero-frame settlement identifies its original tenant, device, job and generation.
 * The append-only AI ledger survives normal pruning of desktop history. Older installations
 * can use the original, independently recorded terminal event for the same native receipt. */
function repair_execution_not_started(PDO $pdo,int $agent,int $job):bool
{
    require_once __DIR__.'/westy_stop.php';
    $tid=tenant_require();
    try{
        $r=tenant_query($pdo,"SELECT r.* FROM repair_executions r JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
            WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=?
            AND j.status='expired' AND j.exit_code IS NULL",[$tid,$agent,$job])->fetch(PDO::FETCH_ASSOC);
        if(!$r||($r['owner_kind']??null)!=='westy'||!str_starts_with((string)($r['owner_token']??''),'native:'))return false;
        if(!empty($r['ai_staff_id'])){
            try{
                $settled=tenant_query($pdo,"SELECT outcome FROM ai_actions WHERE tenant_id=? AND agent_id=? AND session_id=? AND job_id=?
                    AND execution_generation=? AND script_sha256=? AND action='execution' AND phase='settled' ORDER BY id DESC LIMIT 1",
                    [$tid,$agent,$r['session_id'],$job,$r['generation'],$r['script_sha256']])->fetchColumn();
                if($settled!==false)return $settled==='not_started';
            }catch(PDOException $error){if(!westy_stop_missing_table($pdo,$error))throw $error;}
        }
        $event=tenant_query($pdo,"SELECT e.details_json FROM endpoint_shell_actions a JOIN desktop_interactive_events e
            ON e.tenant_id=a.tenant_id AND e.agent_id=a.agent_id AND e.action_id=a.action_id AND e.event='terminal_start_unacknowledged'
            WHERE a.tenant_id=? AND a.agent_id=? AND a.job_id=? AND a.execution_generation=? AND a.staff_session_id=?
            AND a.state='cancelled' AND a.origin_channel='alert' AND a.script_sha256=? LIMIT 1",
            [$tid,$agent,$job,$r['generation'],$r['session_id'],$r['script_sha256']])->fetchColumn();
        $detail=$event===false?null:json_decode($event,true);
        return ($detail['outcome']??null)==='not started'&&($detail['state']??null)==='cancelled'
            &&($detail['job_id']??null)===$job&&($detail['generation']??null)===(string)$r['generation'];
    }catch(PDOException $error){if(!westy_stop_missing_table($pdo,$error))throw $error;return false;}
}

/** Stored proof that an expired command cannot still be running. */
function repair_execution_ended(PDO $pdo,int $agent,int $job):bool
{
    if(repair_execution_not_started($pdo,$agent,$job))return true;
    require_once __DIR__.'/repair_settlement.php';
    require_once __DIR__.'/execution_review.php';
    return repair_settlement_recorded($pdo,$agent,$job) || execution_closed_by_admin($pdo,$agent,$job);
}

/** Only the historical alert action linked to this exact ended execution can clear Deny. */
function repair_execution_native_job(PDO $pdo,int $agentId,string $actionId):?int
{
    $job=tenant_query($pdo,"SELECT r.job_id FROM endpoint_shell_actions n JOIN repair_executions r
        ON r.tenant_id=n.tenant_id AND r.agent_id=n.agent_id AND r.client_id=n.client_id AND r.job_id=n.job_id
        AND r.generation=n.execution_generation AND r.session_id=n.staff_session_id AND r.script_sha256=n.script_sha256
        AND r.owner_kind='westy' AND r.owner_token LIKE 'native:%'
        WHERE n.tenant_id=? AND n.agent_id=? AND n.action_id=? AND n.origin_channel='alert' AND n.state='unknown' AND n.expires_at<=?",
        [tenant_require(),$agentId,$actionId,gmdate('Y-m-d H:i:s')])->fetchColumn();
    return $job===false ? null : (int)$job;
}

function repair_execution_native_ended(PDO $pdo,int $agentId,string $actionId):bool
{
    $job=repair_execution_native_job($pdo,$agentId,$actionId);
    return $job!==null && repair_execution_ended($pdo,$agentId,$job);
}

/** A real result or a bound end-of-execution receipt releases the device. */
function repair_execution_unsettled(array $row,?PDO $pdo=null): bool
{
    if (!empty($row['refused_at']) && empty($row['delivered_at'])) return false;
    if($pdo!==null&&($row['status']??null)==='expired'
        &&repair_execution_ended($pdo,(int)$row['agent_id'],(int)$row['job_id']))return false;
    return !in_array($row['status'] ?? '', ['done','error'], true) || $row['exit_code'] === null;
}

/** Probe ids, rather than script hashes: two separately requested identical checks are distinct. */
function repair_execution_not_started_probes(PDO $pdo,int $sid):array
{
    $rows=tenant_query($pdo,"SELECT p.id,p.job_id,s.agent_id FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
        JOIN jobs j ON j.agent_id=s.agent_id AND j.id=p.job_id WHERE s.tenant_id=? AND s.id=? AND j.status='expired'
        AND j.exit_code IS NULL AND p.decision IN ('auto','approved')",[tenant_require(),$sid])->fetchAll(PDO::FETCH_ASSOC);
    $ids=[];
    foreach($rows as $p)if(repair_execution_not_started($pdo,(int)$p['agent_id'],(int)$p['job_id']))$ids[]=(int)$p['id'];
    return $ids;
}

function repair_execution_hold_days(): int
{
    $days = cfg('repair_execution', [])['hold_days'] ?? null;
    return is_int($days) && $days >= 1 && $days <= 30 ? $days : 7;
}

/** Select current holds for one device, or recently lapsed deliveries for the tenant's audit pass. */
function repair_execution_hold_candidates(PDO $pdo, int $days, ?int $agentId, bool $lock, bool $lapsed = false, ?int $jobId = null): array
{
    $tid = tenant_require();
    $storage = true;
    try {
        tenant_query($pdo, 'SELECT generation FROM repair_executions WHERE tenant_id=? LIMIT 0', [$tid]);
    } catch (PDOException $e) {
        if (($e->errorInfo[1] ?? null) !== 1146) throw $e;
        $storage = false;
    }
    $join = $storage ? 'LEFT JOIN repair_executions r ON r.tenant_id=a.tenant_id AND r.agent_id=j.agent_id AND r.job_id=j.id' : '';
    $since = $storage ? 'COALESCE(j.finished_at,r.delivered_at,j.picked_at)' : 'COALESCE(j.finished_at,j.picked_at)';
    $delivery = $storage ? '(j.picked_at IS NOT NULL OR r.delivered_at IS NOT NULL)' : 'j.picked_at IS NOT NULL';
    $receipt = $storage ? 'r.generation,r.session_id,r.owner_kind,1 AS receipt_storage' : 'NULL AS generation,NULL AS session_id,NULL AS owner_kind,0 AS receipt_storage';
    $filter = '';
    $params = [$days, $tid];
    if ($agentId !== null) { $filter .= ' AND j.agent_id=?'; $params[] = $agentId; }
    if ($jobId !== null) { $filter .= ' AND j.id=?'; $params[] = $jobId; }
    if ($lapsed) {
        $filter .= " AND $since <= UTC_TIMESTAMP() - INTERVAL ? DAY AND $since > UTC_TIMESTAMP() - INTERVAL ? DAY - INTERVAL 1 DAY
            AND NOT EXISTS (SELECT 1 FROM audit_log l WHERE l.tenant_id=a.tenant_id AND l.agent_id=j.agent_id
                AND l.action='execution_hold_lapsed' AND BINARY l.detail LIKE CONCAT('job=',j.id,' %'))";
        $params[] = $days;
        $params[] = $days;
        // Rotate the bounded sweep so already-settled deliveries cannot starve later jobs.
        if ($jobId === null) $filter .= " ORDER BY CRC32(CONCAT(j.id,DATE_FORMAT(UTC_TIMESTAMP(),'%Y%m%d%H%i'))),j.id LIMIT 200";
    } else {
        $filter .= " AND $since > UTC_TIMESTAMP() - INTERVAL ? DAY ORDER BY since,j.id";
        $params[] = $days;
    }
    $query = $pdo->prepare("SELECT j.id AS job_id,j.agent_id,$since AS since,DATE_ADD($since, INTERVAL ? DAY) AS releases_at,$receipt
        FROM jobs j JOIN agents a ON a.id=j.agent_id AND a.tenant_id=? $join
        WHERE j.job_type IN ('powershell','cmd') AND j.status='expired' AND j.exit_code IS NULL AND $delivery $filter"
        . ($lock ? ' FOR UPDATE' : ''));
    foreach ($params as $index => $value) $query->bindValue($index + 1, $value, PDO::PARAM_INT);
    $query->execute();
    return $query->fetchAll(PDO::FETCH_ASSOC);
}

function repair_execution_hold_released(PDO $pdo, array $row, bool $snapshot): bool
{
    $jobId = (int)$row['job_id'];
    if ($row['generation'] !== null && repair_execution_ended($pdo, (int)$row['agent_id'], $jobId)) return true;
    require_once __DIR__.'/execution_review.php';
    if ($row['generation'] === null && execution_closed_by_admin($pdo, (int)$row['agent_id'], $jobId)) return true;
    // The historical validator requires execution storage when coordination is enabled.
    if (!$row['receipt_storage'] && repair_execution_enabled()) return false;
    require_once __DIR__.'/repair_reconciliation.php';
    return repair_reconciliation_released($pdo, $jobId, $snapshot);
}

/** Oldest delivered command still holding this device. Lock jobs before their receipts. */
function repair_execution_expired_hold(PDO $pdo, int $agentId, ?int $caseSessionId = null, ?int $ownJob = null, bool $lock = true): ?array
{
    if ($lock && !$pdo->inTransaction()) throw new LogicException('Device admission requires a transaction');
    // Historical reconciliation validates several rows in one snapshot, even on a staff page.
    if (!$lock && !$pdo->inTransaction()) {
        $pdo->beginTransaction();
        try { return repair_execution_expired_hold($pdo, $agentId, $caseSessionId, $ownJob, false); }
        finally { $pdo->rollBack(); }
    }
    $tid = tenant_require();
    $suffix = $lock ? ' FOR UPDATE' : '';
    foreach (repair_execution_hold_candidates($pdo, repair_execution_hold_days(), $agentId, $lock) as $job) {
        $jobId = (int)$job['job_id'];
        if ($jobId === $ownJob) continue;
        if ($caseSessionId !== null && isset($job['session_id']) && (int)$job['session_id'] === $caseSessionId) continue;
        if (repair_execution_hold_released($pdo, $job, !$lock)) continue;
        $receipt = $job['generation'] !== null;
        $restart = false;
        if ($receipt && $job['session_id'] === null) {
            $restart = $job['owner_kind'] !== 'westy';
        } elseif ($receipt) {
            require_once __DIR__.'/repair_settlement.php';
            [$joins, $closed] = repair_settlement_case_scope($pdo);
            $restart = (bool)tenant_query($pdo, "SELECT 1 FROM repair_executions r $joins
                WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=? AND $closed LIMIT 1" . $suffix,
                [$tid, $agentId, $jobId])->fetchColumn();
        }
        return ['job_id'=>$jobId, 'since'=>$job['since'], 'releases_at'=>$job['releases_at'], 'receipt'=>$receipt, 'restart_releases'=>$restart];
    }
    return null;
}

/** Plain, tenant-bound device-page notice. Reading it never takes an admission lock. */
function repair_execution_hold_notice(PDO $pdo, int $agentId): ?array
{
    $hold = repair_execution_expired_hold($pdo, $agentId, null, null, false);
    if ($hold === null) return null;
    if ($hold['restart_releases']) {
        $path = 'Automatic and scheduled work is paused on this computer. To release it, restart the computer. Milepost confirms the restart and releases it within a few minutes. You can still run a command yourself.';
        $owner = tenant_query($pdo, 'SELECT owner_kind FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=?',
            [tenant_require(), $agentId, $hold['job_id']])->fetchColumn();
        if ($owner === 'westy') $path .= ' A read-only check also releases by itself 24 hours after expiry.';
    } elseif ($hold['receipt']) {
        $path = 'Automatic and scheduled work is paused on this computer until its open Westy case is finished or handed off.';
    } else {
        $path = 'Automatic and scheduled work is paused on this computer. An administrator can review this older command under Old commands. Otherwise the hold ends by itself on '
            .$hold['releases_at'].'. You can still run a command yourself.';
    }
    return ['text'=>REPAIR_EXECUTION_HELD_TEXT, 'job_id'=>$hold['job_id'], 'since'=>$hold['since'], 'releases_at'=>$hold['releases_at'], 'path'=>$path];
}

/** The time limit applies at admission. This tick only records jobs whose hold has already ended. */
function repair_execution_hold_lapse_tick(PDO $pdo): int
{
    $tid = tenant_require();
    // An idle tenant needs no receipt or audit lookups.
    $expired = $pdo->prepare("SELECT 1 FROM jobs j JOIN agents a ON a.id=j.agent_id AND a.tenant_id=?
        WHERE j.status='expired' AND j.job_type IN ('powershell','cmd') AND j.exit_code IS NULL LIMIT 1");
    $expired->execute([$tid]);
    if ($expired->fetchColumn() === false) return 0;
    $days = repair_execution_hold_days();
    $written = $failures = 0;
    foreach (repair_execution_hold_candidates($pdo, $days, null, false, true) as $row) {
        $agentId = (int)$row['agent_id'];
        $jobId = (int)$row['job_id'];
        try {
            $written += mp_active_tenant_write($pdo, $tid, static function () use ($pdo, $tid, $days, $agentId, $jobId): int {
                // A concurrent tick, late result, settlement or tenant move can win before the write.
                $current = repair_execution_hold_candidates($pdo, $days, $agentId, true, true, $jobId);
                if (!$current || repair_execution_hold_released($pdo, $current[0], true)) return 0;
                $detail = 'job='.$jobId.' expired='.$current[0]['since'].' hold_days='.$days;
                mp_audit_write($pdo, $tid, null, $agentId, 'execution_hold_lapsed', $detail, '', true);
                return 1;
            });
        } catch (Throwable $e) { ++$failures; }
    }
    if ($failures > 0) error_log('[milepost] Hold lapse audit failures='.$failures.' tenant='.$tid);
    return $written;
}

/** Under the tenant lock, give an existing scheduled command time to finish before starting case work. */
function repair_execution_schedule_live(PDO $pdo, int $agentId): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Schedule check requires a transaction');
    $tid = tenant_require();
    $agent = $pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
    $agent->execute([$tid, $agentId]);
    if ($agent->fetchColumn() === false) return false;
    $jobs = $pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND job_type IN ('powershell','cmd')
        AND status IN ('queued','running') ORDER BY id FOR UPDATE");
    $jobs->execute([$agentId]);
    foreach ($jobs->fetchAll(PDO::FETCH_COLUMN) as $id) {
        $kind = tenant_query($pdo, 'SELECT owner_kind FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',
            [$tid, $agentId, $id])->fetchColumn();
        if ($kind === 'schedule' || ($kind === false && repair_execution_legacy_background_job($pdo, $agentId, (int)$id, $origin)
            && $origin['kind'] === 'schedule')) return true;
    }
    return false;
}

/** Scheduled jobs have no personal guard actor. Fence live work and unsettled expired deliveries. */
function repair_execution_schedule_busy(PDO $pdo, int $agentId): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Scheduled execution requires a transaction');
    if (tenant_device_has_foreign_live_execution($pdo, $agentId)) return true;

    $tenantId = tenant_require();
    $repair = tenant_query($pdo, "SELECT r.job_id,j.status FROM repair_executions r
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
        WHERE r.tenant_id=? AND r.agent_id=? AND r.expires_at>UTC_TIMESTAMP()
          AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
          AND (j.status NOT IN ('done','error') OR j.exit_code IS NULL) FOR UPDATE", [$tenantId, $agentId]);
    foreach($repair->fetchAll(PDO::FETCH_ASSOC) as $r)
        if($r['status']!=='expired'||!repair_execution_ended($pdo,$agentId,(int)$r['job_id']))return true;

    require_once __DIR__ . '/endpoint_shell.php';
    if (endpoint_shell_installed($pdo)) {
        if (tenant_device_has_foreign_active_native($pdo, $agentId)) return true;
        $native = tenant_query($pdo, "SELECT 1 FROM endpoint_shell_actions
            WHERE tenant_id=? AND agent_id=? AND state IN ('queued','claimed','running')
              AND expires_at>UTC_TIMESTAMP() LIMIT 1 FOR UPDATE", [$tenantId, $agentId]);
        if ($native->fetchColumn() !== false) return true;
    }

    // Keep the same boundary as normal polling. An old running label is not a live lease.
    $recent = $pdo->prepare("SELECT 1 FROM jobs WHERE agent_id=? AND job_type IN ('powershell','cmd')
        AND status='running' AND picked_at >= UTC_TIMESTAMP() - INTERVAL " . MP_SHORT_JOB_RUNNING_TIMEOUT_MINUTES . ' MINUTE LIMIT 1 FOR UPDATE');
    $recent->execute([$agentId]);
    return $recent->fetchColumn() !== false || repair_execution_expired_hold($pdo, $agentId) !== null;
}

final class RepairExecutionRefused extends RuntimeException
{
    public function __construct(public readonly string $state, string $message)
    {
        parent::__construct($message);
    }
}

function repair_execution_refusal_text(Throwable $e, string $what, bool $admin = true): ?string
{
    $contact = $admin ? 'contact 8 West' : 'ask an administrator to contact 8 West';
    $where = " under Old commands on this computer's page.";
    if ($e instanceof DesktopRefused && $e->reason === 'execution_unresolved') {
        return "Another command on this computer is still in progress or has no known result, so $what was not sent. Nothing new was queued or run. "
            . ($admin ? 'If it is an old command, you can review it' : 'If this keeps happening, ask an administrator to review it') . $where;
    }
    if (!$e instanceof RepairExecutionRefused) return null;
    $unknown = "An earlier command on this computer has no known result, so $what was not sent. Nothing new was queued or run. ";
    return match ($e->state) {
        'active' => "Another command is already queued or running on this computer, so $what was not sent. Nothing new was queued or run. Check its status, then try again. If it has been waiting for days, an administrator can cancel it under Old commands.",
        'unknown_receipt' => $unknown . "This can clear after the computer restarts and checks in. If it doesn't, $contact.",
        'unknown_legacy' => $unknown . ($admin ? 'You can review it' : 'Ask an administrator to review it') . $where,
        default => null,
    };
}

/** Caller owns tenant then device locks. Passing false checks eligibility without retiring history. */
function repair_execution_assert_idle(PDO $pdo, int $agentId, bool $retireExpired = true, ?string $shellAction = null, ?int $shellJob = null, ?array $independent = null): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Repair ownership requires a transaction');
    require_once __DIR__.'/endpoint_shell.php';
    endpoint_shell_assert_idle($pdo,$agentId,$shellAction,$independent);
    // Allow means old unresolved history does not deny this new customer request.
    // Nothing here retires, clears, replays or settles an earlier job.
    if(endpoint_execution_guard_allows($pdo,$independent))return;
    // Only an unclaimed, expired reservation can be safely retired automatically.
    if ($retireExpired) {
        require_once __DIR__.'/ai_staff.php';
        if(ai_staff_installed($pdo)){
            $expired=tenant_query($pdo,script_runs_legacy_sql($pdo,"SELECT r.* FROM repair_executions r JOIN jobs j ON j.id=r.job_id
                WHERE r.tenant_id=? AND r.agent_id=? AND r.delivered_at IS NULL AND r.refused_at IS NULL
                AND r.expires_at<=UTC_TIMESTAMP() AND j.status='queued'/*script_run_legacy*/ FOR UPDATE",'j'),[tenant_require(),$agentId])->fetchAll(PDO::FETCH_ASSOC);
            foreach($expired as $receipt)ai_staff_execution_event($pdo,$receipt,'refused','reservation_expired');
        }
        tenant_query($pdo, script_runs_legacy_sql($pdo, 'UPDATE repair_executions r JOIN jobs j ON j.id=r.job_id SET r.refused_at=UTC_TIMESTAMP(),j.status=\'expired\',j.finished_at=UTC_TIMESTAMP()
        WHERE r.tenant_id=? AND r.agent_id=? AND r.delivered_at IS NULL AND r.refused_at IS NULL AND r.expires_at<=UTC_TIMESTAMP() AND j.status=\'queued\'/*script_run_legacy*/', 'j'), [tenant_require(),$agentId]);
    }
    $q = tenant_query($pdo, 'SELECT r.*,j.status,j.exit_code,
        (r.expires_at>UTC_TIMESTAMP()) AS lease_live,
        (r.delivered_at IS NULL AND r.refused_at IS NULL AND r.expires_at<=UTC_TIMESTAMP() AND j.status=\'queued\') AS safely_retireable
        FROM repair_executions r
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
        WHERE r.tenant_id=? AND r.agent_id=?
          AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
          AND (j.status NOT IN (\'done\',\'error\') OR j.exit_code IS NULL) ORDER BY r.generation DESC FOR UPDATE', [tenant_require(),$agentId]);
    $retireable=[];
    foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
        if ($shellJob!==null && (int)$r['job_id']===$shellJob) continue;
        if (!$retireExpired && (int)$r['safely_retireable']===1) { $retireable[(int)$r['job_id']]=true; continue; }
        if (repair_execution_unsettled($r,$pdo)) {
            $active = $r['status'] === 'queued' || ($r['status'] === 'running' && (int)$r['lease_live'] === 1);
            $state = $active ? 'active' : 'unknown_receipt';
            throw new RepairExecutionRefused($state, 'Device execution requires reconciliation');
        }
    }
    // Pre-activation jobs are equally real. A timed-out delivered job still blocks new work.
    $q = $pdo->prepare("SELECT id,status FROM jobs WHERE agent_id=? AND job_type IN ('powershell','cmd')
        AND (status IN ('queued','running') OR (status='expired' AND picked_at IS NOT NULL AND exit_code IS NULL)) FOR UPDATE");
    $q->execute([$agentId]);
    require_once __DIR__.'/repair_reconciliation.php';
    foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $legacy) {
        if ($shellJob!==null && (int)$legacy['id']===$shellJob) continue;
        if (!$retireExpired && $legacy['status']==='queued' && isset($retireable[(int)$legacy['id']])) continue;
        if($legacy['status']==='expired'&&repair_execution_ended($pdo,$agentId,(int)$legacy['id']))continue;
        if ($legacy['status']!=='expired' || !repair_reconciliation_released($pdo,(int)$legacy['id'])) {
            $state = $legacy['status'] === 'expired' ? 'unknown_legacy' : 'active';
            throw new RepairExecutionRefused($state, 'Earlier device execution is unresolved');
        }
    }
}

class RepairExecutionStaffRefused extends RuntimeException {}

/** Other work is waiting or running on the computer and will end. The same request can work later. */
final class RepairExecutionStaffBusy extends RepairExecutionStaffRefused {}

/** Staff preferences come from the current account, never a customer actor or posted Allow flag.
 * Allow relaxes unresolved history for a technician's own attended session.
 * Admission never expires, retires or settles historical execution evidence.
 */
function repair_execution_staff_assert_idle(PDO $pdo,int $agentId,int $userId,?int $sessionId=null,?int $ownJob=null,?string $ownAction=null,?int $caseSessionId=null): void
{
    if(!$pdo->inTransaction())throw new LogicException('Staff admission requires tenant/device locks');
    require_once __DIR__.'/endpoint_shell.php';
    $tid=tenant_require();
    $tenant=$pdo->prepare('SELECT status FROM tenants WHERE id=? FOR UPDATE');$tenant->execute([$tid]);
    if($tenant->fetchColumn()!=='active')throw new RepairExecutionStaffRefused('Staff tenant authority changed');
    $q=$pdo->prepare('SELECT * FROM agents WHERE id=? AND tenant_id=? AND is_archived=0 FOR UPDATE');
    $q->execute([$agentId,$tid]);$agent=$q->fetch(PDO::FETCH_ASSOC);
    $user=tenant_query($pdo,"SELECT * FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role IN ('admin','tech') FOR UPDATE",[$userId,$tid])->fetch(PDO::FETCH_ASSOC);
    if(!$agent||!$user||!empty($agent['isolated']))throw new RepairExecutionStaffRefused('Staff execution authority changed');
    $customer=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE id=? AND tenant_id=? FOR UPDATE',[$agent['client_id']??0,$tid])->fetchColumn();
    if((int)($agent['client_id']??0)>0&&$customer===false)throw new RepairExecutionStaffRefused('Staff device assignment changed');
    if($sessionId!==null){
        $s=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE id=? AND tenant_id=? FOR UPDATE',[$sessionId,$tid])->fetch(PDO::FETCH_ASSOC);
        if(!$s||(int)$s['user_id']!==$userId||(int)$s['agent_id']!==$agentId
            ||!in_array($s['status'],['active','awaiting_approval'],true))throw new RepairExecutionStaffRefused('Staff session authority changed');
    }
    // Own-work exclusions require the actual immutable receipt and native binding.
    // An arbitrary job/action ID cannot suppress a different execution owner.
    if($ownJob!==null){
        $r=tenant_query($pdo,'SELECT * FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',[$tid,$agentId,$ownJob])->fetch(PDO::FETCH_ASSOC);
        $q=$pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=? FOR UPDATE');$q->execute([$ownJob,$agentId]);$job=$q->fetch(PDO::FETCH_ASSOC);
        if($sessionId===null||!$r||!$job||(int)$r['session_id']!==$sessionId
            ||!in_array($r['owner_kind'],['westy','automation','rollback'],true)||$job['status']!=='queued'
            ||$r['delivered_at']!==null||$r['refused_at']!==null||$r['expires_at']<=gmdate('Y-m-d H:i:s')
            ||!repair_execution_authorized($pdo,$r,$job,$agent))throw new RepairExecutionStaffRefused('Staff execution binding changed');
        require_once __DIR__.'/endpoint_shell_alert.php';
        $native=endpoint_shell_alert_for_job($pdo,$agentId,$ownJob,true);
        if($ownAction!==null){
            if(!$native||!hash_equals($native['action_id'],$ownAction)||$native['state']!=='claimed')throw new RepairExecutionStaffRefused('Staff native owner changed');
            endpoint_shell_alert_binding($pdo,$native);
        }elseif($native!==null||str_starts_with($r['owner_token'],'native:'))throw new RepairExecutionStaffRefused('Native execution owner required');
    }elseif($ownAction!==null)throw new RepairExecutionStaffRefused('Staff native receipt required');
    $subject=$user['suite_subject']??null;
    $allow=$subject===null||$subject===''||(int)($agent['client_id']??0)<1
        ?true:endpoint_execution_guard_subject_allows($pdo,(int)$agent['client_id'],(string)$subject);
    if(tenant_device_has_foreign_live_execution($pdo,$agentId))throw new RepairExecutionStaffRefused('Device execution lease is active');
    if(endpoint_shell_installed($pdo)){
        if(tenant_device_has_foreign_active_native($pdo,$agentId))throw new RepairExecutionStaffRefused('Device execution is active');
        $rows=tenant_query($pdo,"SELECT action_id,state,mode,expires_at FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=?
            AND state IN ('queued','claimed','running','unknown') FOR UPDATE",[$tid,$agentId])->fetchAll(PDO::FETCH_ASSOC);
        foreach($rows as $row){
            if($ownAction!==null&&hash_equals($row['action_id'],$ownAction))continue;
            if($row['state']!=='unknown'&&$row['expires_at']>gmdate('Y-m-d H:i:s'))throw new RepairExecutionStaffBusy('Device execution is active');
            // Match existing expiry semantics without changing the historical row:
            // expired running is uncertain; expired queued/claimed is unstarted.
            if(!$allow&&$row['mode']==='script'&&in_array($row['state'],['running','unknown'],true)){
                require_once __DIR__.'/execution_review.php';
                if($row['state']==='unknown' && (repair_execution_native_ended($pdo,$agentId,$row['action_id'])
                    || endpoint_shell_closed_by_admin($pdo,$agentId,$row['action_id'])))continue;
                throw new RepairExecutionStaffRefused('Execution guard Deny requires reconciliation');
            }
        }
    }
    $q=$pdo->prepare("SELECT id,status FROM jobs WHERE agent_id=? AND job_type IN ('powershell','cmd')
        AND (status IN ('queued','running') OR (status='expired' AND picked_at IS NOT NULL AND exit_code IS NULL)) FOR UPDATE");
    $q->execute([$agentId]);
    foreach($q->fetchAll(PDO::FETCH_ASSOC) as $job){
        if($ownJob!==null&&(int)$job['id']===$ownJob)continue;
        if($job['status']!=='expired')throw new RepairExecutionStaffBusy('Device execution is active');
        if(!$allow&&!repair_execution_ended($pdo,$agentId,(int)$job['id'])){
            require_once __DIR__.'/repair_reconciliation.php';
            if(!repair_reconciliation_released($pdo,(int)$job['id']))throw new RepairExecutionStaffRefused('Execution guard Deny requires reconciliation');
        }
    }
    $rows=tenant_query($pdo,"SELECT r.*,j.status,j.exit_code FROM repair_executions r
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id WHERE r.tenant_id=? AND r.agent_id=?
        AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
        AND (j.status NOT IN ('done','error') OR j.exit_code IS NULL) FOR UPDATE",[$tid,$agentId])->fetchAll(PDO::FETCH_ASSOC);
    foreach($rows as $row){
        if($ownJob!==null&&(int)$row['job_id']===$ownJob)continue;
        if(!repair_execution_unsettled($row,$pdo))continue;
        if($row['expires_at']>gmdate('Y-m-d H:i:s'))throw new RepairExecutionStaffBusy('Device execution lease is active');
        if(!$allow)throw new RepairExecutionStaffRefused('Execution guard Deny requires reconciliation');
    }
    require_once __DIR__.'/westy_autonomy.php';
    $interactive = $sessionId !== null && !westy_autonomy_unattended($pdo, $sessionId, false);
    if (!$interactive && repair_execution_expired_hold($pdo, $agentId, $sessionId ?? $caseSessionId, $ownJob) !== null) {
        throw new RepairExecutionStaffRefused(REPAIR_EXECUTION_HELD_TEXT);
    }
}

/** Resolve the sponsor from a current database session at mint, claim and native start. */
function repair_execution_staff_session_idle(PDO $pdo,int $agentId,int $sessionId,?int $ownJob=null,?string $ownAction=null): void
{
    if(!$pdo->inTransaction())throw new LogicException('Staff admission requires a transaction');
    $s=tenant_query($pdo,'SELECT user_id FROM westy_diag_sessions WHERE id=? AND tenant_id=? AND agent_id=? FOR UPDATE',[$sessionId,tenant_require(),$agentId])->fetch(PDO::FETCH_ASSOC);
    if(!$s)throw new RepairExecutionStaffRefused('Staff session authority changed');
    repair_execution_staff_assert_idle($pdo,$agentId,(int)$s['user_id'],$sessionId,$ownJob,$ownAction);
}

function repair_execution_reserve(PDO $pdo, int $agentId, int $jobId, string $payload, array $context, ?string $jobType = null, ?int $printItemId = null): void
{
    require_once __DIR__.'/ai_staff.php';
    if (script_runs_job_is_linked($pdo, $jobId, $agentId)) {
        if (!class_exists('ScriptRunAdmission', false) || ScriptRunAdmission::current($pdo) === null) {
            throw new ScriptRunLinkedJob('Linked job requires the ordered saved-run reservation');
        }
        require_once __DIR__ . '/script_run_admission.php';
        script_run_reserve($pdo, $agentId, $jobId, $payload, $context);
        return;
    }
    if(!empty($context['session_id'])){
        require_once __DIR__.'/westy_autonomy.php';
        $session=westy_diag_session_get($pdo,tenant_require(),(int)$context['session_id']);
        if(!$session)throw new RuntimeException('Execution session unavailable');
        westy_client_policy_context($pdo,$session);
    }
    $q=$pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=? FOR UPDATE');
    $q->execute([$agentId,tenant_require()]);
    $client=$q->fetchColumn();
    $customerQuery=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE id=? AND tenant_id=? FOR UPDATE',[$client?:0,tenant_require()]);
    $customer=$customerQuery->fetchColumn()?:null;
    $kind=$context['kind']??'operator';
    if (!in_array($kind,['automation','schedule','westy','operator','rollback'],true)) throw new InvalidArgumentException('Invalid execution owner');
    // Only the exact scheduled evidence check belongs to the selected item.
    $ownerToken = $kind === 'schedule' && $printItemId !== null
        ? 'print:'.$printItemId.':'.bin2hex(random_bytes(20))
        : bin2hex(random_bytes(32));
    $snapshot=['job_id'=>$jobId,'agent_id'=>$agentId,'owner_token'=>$ownerToken,'client_id'=>$client?:null,'customer_id'=>$customer,'script_sha256'=>hash('sha256',$payload),'owner_kind'=>$kind,'subject_id'=>$context['subject_id']??null,'session_id'=>$context['session_id']??null,'approval_fingerprint'=>$context['fingerprint']??null];
    // The run already exists in this transaction, but receives its job link only
    // after enqueue succeeds. This server-only hint is never stored or used at claim.
    $reservationRun=$context['automation_run_id']??null;
    if($reservationRun!==null&&(!is_int($reservationRun)||$reservationRun<1))throw new RuntimeException('Invalid automation origin');
    $agentQuery=$pdo->prepare('SELECT * FROM agents WHERE id=? AND tenant_id=? FOR UPDATE');
    $agentQuery->execute([$agentId,tenant_require()]);
    if (!repair_execution_check_authority($pdo,$snapshot,['id'=>$jobId,'agent_id'=>$agentId,'job_type'=>$jobType,'payload'=>$payload],$agentQuery->fetch(PDO::FETCH_ASSOC),$reservationRun,null,null,$standingUse,reserving:true)) throw new RuntimeException('Execution authority changed before queueing');
    ai_staff_insert($pdo, 'INSERT INTO repair_executions
        (tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,subject_id,session_id,script_sha256,approval_fingerprint,expires_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
        [tenant_require(),$agentId,$client?:null,$customer,$jobId,$ownerToken,$kind,
         $context['subject_id']??null,$context['session_id']??null,hash('sha256',$payload),
         $context['fingerprint']??null,gmdate('Y-m-d H:i:s',time()+300)]);
    $generation=(int)$pdo->lastInsertId();
    // The undo has its own mandatory catalog and automatic-session authority. It consumes no human card.
    if ($kind!=='rollback') westy_queue_bind_execution($pdo,$context,$jobId,$payload);
    ai_staff_execution_event($pdo,$snapshot+['tenant_id'=>tenant_require(),'agent_id'=>$agentId,'generation'=>$generation,
        'ai_staff_id'=>ai_staff_stamp($pdo,tenant_require())],'reserved');
    if ($standingUse !== null) automation_standing_audit_use($pdo, $agentId, $standingUse);
}

/** Current locking reads: a repeatable-read snapshot cannot preserve a revoked staff permission. */
function repair_execution_session_authorized(PDO $pdo, int $sid, int $agentId, bool $automatic, ?int $probeId=null): bool
{
    require_once __DIR__.'/westy_diag_driver.php';
    require_once __DIR__.'/westy_stop.php';
    if(!$pdo->inTransaction())return false;
    try{
    $device=$pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
    $device->execute([tenant_require(),$agentId]);if(!$device->fetchColumn())return false;
    $s=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE id=? AND tenant_id=? FOR UPDATE',[$sid,tenant_require()])->fetch(PDO::FETCH_ASSOC);
    if (!$s || (int)$s['agent_id']!==$agentId || !in_array($s['status'],['active','awaiting_approval'],true)) return false;
    $actor=tenant_query($pdo,"SELECT * FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role IN ('admin','tech') FOR UPDATE",[$s['user_id'],tenant_require()])->fetch(PDO::FETCH_ASSOC);
    if (!$actor || westy_stop_fence($pdo,$s)!==null) return false;
    if($probeId!==null){
        $probe=$pdo->prepare('SELECT * FROM westy_diag_probes WHERE id=? AND session_id=? FOR UPDATE');
        $probe->execute([$probeId,$sid]);$probeRow=$probe->fetch(PDO::FETCH_ASSOC);$decision=$probeRow['decision']??null;
        if(!in_array($decision,['auto','approved'],true))return false;
        if(!westy_autonomy_probe_enabled($pdo,$s,$probeRow))return false;
        $automatic=$automatic||$decision==='auto';
    }
    $level=westy_autonomy_level($pdo,$s); // Locks and rechecks the current sponsor, including at delivery.
    if (!westy_policy_allows($pdo,'diagnostics')||!ai_enabled() || ($automatic && $level!=='auto')) return false;
    $decisions=mp_lock_decisions($pdo,'assistant',MP_ASSISTANT_SUBJECT_ID);$fingerprint=ai_assistant_fingerprint(ai_assistant_material(),true);
    $state=function_exists('ai_assistant_resolve_decisions')?ai_assistant_resolve_decisions($decisions,$fingerprint):automation_approval_resolve($decisions,$fingerprint);
    if ($state!==MP_APPROVAL_APPROVED) return false;
    return westy_workflow_can_work($pdo,$sid);
    }catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return false;}
}

/** Only the actual originating case grants or withholds case authority.
 * Queue reservation and the exclusive device execution lease remain separate.
 */
function repair_execution_origin_authorized(PDO $pdo,array $r,array $job,array $agent,?int $reservationRun=null): bool
{
    $jobId=(int)($job['id']??$r['job_id']??0);
    if($jobId<1||isset($r['job_id'])&&(int)$r['job_id']!==$jobId)return false;
    $where=$reservationRun===null?'ar.job_id=?':'ar.id=? AND ar.job_id IS NULL';
    $rows=tenant_query($pdo,'SELECT ar.*,al.agent_id AS alert_agent
        FROM automation_runs ar JOIN automations a ON a.id=ar.automation_id
        JOIN alerts al ON al.id=ar.alert_id
        WHERE a.tenant_id=? AND '.$where.' ORDER BY ar.id LIMIT 2 FOR UPDATE',
        [tenant_require(),$reservationRun??$jobId])->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)!==1||(int)$rows[0]['automation_id']!==(int)$r['subject_id']
        ||(int)$rows[0]['agent_id']!==(int)$agent['id']||(int)$rows[0]['alert_agent']!==(int)$agent['id'])return false;
    require_once __DIR__.'/westy_workflow.php';
    $w=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND alert_id=? FOR UPDATE',
        [tenant_require(),$rows[0]['alert_id']])->fetch(PDO::FETCH_ASSOC);
    if(!empty($r['session_id'])&&(!$w||(int)$w['session_id']!==(int)$r['session_id']))return false;
    // A successor is authorized by its accepted current grant and exact parent,
    // including at delivery. The original empty-key identity stays compatible
    // with an absent/partial migration and never borrows a continuation grant.
    try{
        $successor=empty($r['session_id'])?null:westy_repair_successor_context($pdo,(int)$r['session_id']);
        $run=$rows[0];
        if($successor===null){
            if(($run['attempt_key']??'')!==''||($run['predecessor_run_id']??null)!==null)return false;
        }elseif(($run['attempt_key']??null)!==$successor['attempt_key']
            ||(int)($run['predecessor_run_id']??0)!==$successor['predecessor_run_id']
            ||(int)$run['automation_id']!==$successor['automation_id']
            ||(int)$run['id']===$successor['predecessor_run_id'])return false;
        if($successor!==null&&$reservationRun===null){
            $attempt=westy_repair_current_attempt($pdo,$w,true);
            if(!$attempt||(int)$attempt['automation_run_id']!==(int)$run['id']
                ||!hash_equals($attempt['script_sha256'],$r['script_sha256']))return false;
        }
    }catch(RuntimeException $e){
        // This runs before the session check loads the helper, so load it here.
        require_once __DIR__.'/westy_stop.php';
        if(westy_stop_retryable_database_error($e))throw $e;return false;
    }
    return !$w||((int)$w['agent_id']===(int)$agent['id']&&westy_workflow_can_work($pdo,(int)$w['session_id']));
}

/** Include the legacy pilot's separate intake Stop before acquiring policy or sponsor locks. */
function repair_execution_rollback_context(PDO $pdo,array $session): void
{
    $context=westy_client_policy_context($pdo,$session);
    tenant_query($pdo,'SELECT stopped FROM westy_automatic_intake WHERE tenant_id=? FOR UPDATE',[tenant_require()])->fetchColumn();
    westy_client_policy_row($pdo,$context['client_id']);
}

/** One locked source of truth for both rollback reservation and endpoint delivery.
 * A generation is assigned by the reservation INSERT, so only a delivery receipt can have one.
 * A successful result contains exclusively catalog bytes and the current tenant script fingerprint.
 * Every other result has a reason and no body. It also names a state only when nothing was refused
 * and the undo is simply no longer needed.
 */
function repair_execution_rollback_material(PDO $pdo,int $agentId,int $sid,int $run,?array $receipt=null): array
{
    $denied=['reason'=>'not_allowed_now'];
    $changed=['reason'=>'lineage_changed'];
    if (!$pdo->inTransaction() || !$sid || !$run || !repair_execution_enabled() || !westy_repair_enabled()
        || !ai_staff_enabled($pdo)) return $denied;
    $tid=tenant_require();
    $q=$pdo->prepare('SELECT * FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
    $q->execute([$tid,$agentId]); $agent=$q->fetch(PDO::FETCH_ASSOC);
    $s=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
    if (!$agent || !empty($agent['isolated']) || !empty($agent['is_archived']) || !$s || $s['status']!=='active'
        || $s['closed_at']!==null || (int)$s['agent_id']!==$agentId) return $denied;
    // Device -> session -> user -> client -> queue/origin -> intake -> client policy.
    repair_execution_rollback_context($pdo,$s);
    $w=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND session_id=? FOR UPDATE',[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
    if (!$w || $w['id']!==$s['workflow_key'] || (int)$w['agent_id']!==$agentId) return $changed;
    if ($w['remote_state']!=='working' || $w['pending_payload']!==null) return $denied;
    $r=westy_repair_current_attempt($pdo,$w,true);
    if (!$r || (int)$r['automation_run_id']!==$run || $r['state']!=='undoing' || $r['verified_at']!==null || $r['reason']==='none') return $changed;
    $delivery=isset($receipt['generation']);
    if ($delivery ? ($r['rollback_state']!=='dispatched' || (int)$r['rollback_job_id']!==(int)$receipt['job_id'])
        : ($r['rollback_state']!=='pending' || $r['rollback_job_id']!==null)) return $changed;
    $others=tenant_query($pdo,"SELECT job_id,generation,created_at>=UTC_TIMESTAMP()-INTERVAL 15 MINUTE AS timely
        FROM repair_executions WHERE tenant_id=? AND owner_kind='rollback'
        AND subject_id=? LIMIT 2 FOR UPDATE",[$tid,$run])->fetchAll(PDO::FETCH_ASSOC);
    if ($delivery ? (count($others)!==1 || (int)$others[0]['job_id']!==(int)$receipt['job_id']
        || (string)$others[0]['generation']!==(string)$receipt['generation']) : (bool)$others) return $changed;
    if ($delivery && ((int)$receipt['agent_id']!==$agentId || (int)$receipt['tenant_id']!==$tid)) return $changed;
    if ($delivery ? !(int)$others[0]['timely'] : !westy_repair_rollback_pending_timely($pdo,$w,$r)) return ['reason'=>'not_started_in_time'];

    $origin=tenant_query($pdo,"SELECT ar.automation_id,ar.job_id,j.finished_at,j.output,j.status,j.job_type,
        SHA2(j.payload,256) AS payload_sha256,ex.script_sha256,ex.approval_fingerprint,o.trigger_rule_key,
        st.last_val,st.last_eval_at FROM automation_runs ar
        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
        JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ar.agent_id
        JOIN repair_executions ex ON ex.tenant_id=? AND ex.job_id=j.id AND ex.agent_id=ar.agent_id
            AND ex.owner_kind='automation' AND ex.subject_id=ar.automation_id AND ex.session_id=?
            AND ex.client_id=? AND ex.customer_id=? AND ex.approval_fingerprint=o.approval_fingerprint
            AND ex.delivered_at IS NOT NULL AND ex.refused_at IS NULL
        JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ar.agent_id AND a.rule_key=o.trigger_rule_key
        JOIN clients c ON c.tenant_id=? AND c.id=ex.client_id AND c.suite_customer_id=ex.customer_id
        LEFT JOIN alert_state st ON st.agent_id=ar.agent_id AND st.rule_key=o.trigger_rule_key
        WHERE ar.id=? AND ar.agent_id=? AND ar.alert_id=? FOR UPDATE",
        [$tid,$sid,$agent['client_id'],$w['customer_id'],$tid,$run,$agentId,$w['alert_id']])->fetch(PDO::FETCH_ASSOC);
    if (!$origin || !in_array($origin['status'],['done','error','expired'],true) || $origin['job_type']!=='powershell'
        || $origin['finished_at']===null || !hash_equals($r['script_sha256'],$origin['script_sha256'])
        || !hash_equals($r['script_sha256'],$origin['payload_sha256'])) return $changed;
    $rule=$origin['trigger_rule_key'];
    $recipe=westy_repair_recipe($rule);
    $undo=$recipe?westy_repair_rollback_catalog($recipe):null;
    if (!$undo) return $changed;
    $decision=westy_repair_rollback_decision($recipe,$rule,$r,false,true,westy_repair_after_value($origin,time()));
    // A sample taken since the decision can show the service running again. That is an outcome,
    // not a refusal: the attempt must say the undo was not needed, not that Westy was not allowed.
    if ($decision===['state'=>'not_needed','reason'=>'service_running_after']) return $decision;
    if ($decision['state']!=='pending') return $decision['reason']==='prestate_not_recorded'?['reason'=>$decision['reason']]:$denied;
    $captured=westy_repair_prestate_parse($recipe,$rule,$origin['output']);
    if ($captured['state']!=='captured' || !hash_equals($captured['sha256'],$r['prestate_sha256'])) return ['reason'=>'prestate_not_recorded'];

    // Lock the originating subject before either script, like the normal approval gates.
    $automation=mp_lock_row($pdo,'automations',(int)$origin['automation_id']);
    $fix=$automation?mp_lock_row($pdo,'scripts',(int)$automation['script_id']):null;
    $scripts=tenant_query($pdo,'SELECT * FROM scripts WHERE tenant_id=? AND catalog_key=? ORDER BY id LIMIT 2 FOR UPDATE',
        [$tid,$undo['key']])->fetchAll(PDO::FETCH_ASSOC);
    $script=$scripts[0]??null;
    if (count($scripts)!==1 || $script['catalog_key']!==$undo['key'] || !hash_equals($script['body'],$undo['body'])
        || $script['language']!=='powershell' || $script['platform']!=='powershell')
        return ['reason'=>'undo_not_approved'];
    // Keep the original automation's approval, scope and switch. No fresh-alert, cooldown,
    // first-fix count, circuit or restart-window check applies to restoring the previous state.
    $itemDecisions = $automation ? mp_lock_decisions($pdo, 'automation', (int)$automation['id']) : null;
    $fixDecisions = $fix ? mp_lock_decisions($pdo, 'script', (int)$fix['id']) : null;
    $undoDecisions = mp_lock_decisions($pdo, 'script', (int)$script['id']);
    $standing = automation_standing_read($pdo, true);
    if (automation_approval_script_state($script, $undoDecisions, $standing, $undoSource) !== MP_APPROVAL_APPROVED) {
        return ['reason'=>'undo_not_approved'];
    }
    if (!$fix || $fix['catalog_key']!==$recipe['catalog_key'] || !hash_equals($origin['script_sha256'],hash('sha256',$fix['body']))) return $changed;
    $contract=automation_v2_contract($automation,$fix);
    if (empty($contract['ok']) || $contract['mode']!=='v2' || !is_array($contract['policy'])) return $changed;
    $states = automation_approval_material_states('automation', $automation, $fix, $itemDecisions, $fixDecisions, $standing);
    if (!automation_enabled() || empty($automation['is_enabled']) || !self_healing_v2_scope_matches($automation,$agent)
        || !hash_equals($origin['approval_fingerprint'],mp_locked_fingerprint('automation',$automation,$fix))
        || $states['subject_state'] !== MP_APPROVAL_APPROVED || $states['script_state'] !== MP_APPROVAL_APPROVED) return $denied;
    $windows=tenant_query($pdo,'SELECT * FROM maintenance_windows WHERE tenant_id=? AND is_enabled=1 FOR UPDATE',[$tid])->fetchAll(PDO::FETCH_ASSOC);
    $now=time();
    foreach ($windows as $window) if (self_healing_v2_scope_matches($window,$agent) && self_healing_v2_window_active($window,$now)) return $denied;
    if (empty(self_healing_v2_endpoint_eligibility($agent,$contract['policy'],mp_agent_job_decision($agent,'powershell'),false,$now)['ok'])) return $denied;
    $alert=westy_workflow_alert($pdo,(int)$w['alert_id']);
    if (!$alert || !westy_workflow_allowed($alert,$pdo) || !westy_repair_recipe_enabled($recipe,$pdo)
        || !westy_queue_session_can_dispatch($pdo,$sid,true,true)) return $denied;
    $item=westy_queue_item_for_session($pdo,$sid);
    if ($item && ((int)$item['alert_id']!==(int)$w['alert_id'] || (int)$item['agent_id']!==$agentId
        || (int)$item['client_id']!==(int)$agent['client_id'] || $item['customer_id']!==$w['customer_id']
        || $item['rule_key']!==$rule)) return $changed;
    if (westy_policy_read($pdo,true)!==null ? !$item : !westy_repair_pilot_allows($s,$rule)) return $denied;
    if ($item) {
        // In a queue, an undo needs the standing permission the fix itself needs to run with no card.
        // auto_notify alone is not that permission for this recipe: there the fix waits for a person.
        if (!westy_queue_recipe_automatic($pdo,$item,(int)$origin['automation_id'],$fix['body'])) return $denied;
        // A person who approved this fix on a card was told there is no automatic rollback. The card
        // may still be unbound if the client switched to automatic before dispatch.
        $card=tenant_query($pdo,"SELECT id FROM westy_queue_approvals WHERE tenant_id=? AND kind='recipe'
            AND (job_id=? OR (item_id=? AND subject_id=? AND status IN ('approved','consumed'))) LIMIT 1 FOR UPDATE",
            [$tid,$origin['job_id'],$item['id'],$origin['automation_id']])->fetchColumn();
        if ($card!==false) return $denied;
    }
    if (!in_array(westy_autonomy_effective($pdo,$s,$recipe['action_class'],$recipe)['level'],['auto_notify','auto'],true)
        || !repair_execution_session_authorized($pdo,$sid,$agentId,true)) return $denied;
    $actor=ai_staff_current();
    if (!$actor || $actor['role_key']!=='l1_tech' || (int)$s['ai_staff_id']!==(int)$actor['id']
        || ($delivery && (int)$receipt['ai_staff_id']!==(int)$actor['id'])) return $denied;
    $material = ['body'=>$undo['body'],'fingerprint'=>automation_approval_script_fingerprint($script)];
    if ($undoSource === 'standing' || ($states['standing_approval']['item'] ?? null) === 'standing') {
        $material['standing_approval'] = ['kind'=>'automation', 'subject_id'=>(int)$automation['id'], 'script_id'=>(int)$script['id'],
            'item'=>$states['standing_approval']['item'] ?? 'person', 'script'=>$undoSource, 'revision'=>(int)$standing['revision']];
    } elseif (isset($states['standing_approval'])) {
        // The only policy contribution is the original fix script. Identify the script whose approval was used.
        $material['standing_approval'] = $states['standing_approval'];
    }
    return $material;
}

/** Reload the subject and card from the same tenant and device that will receive these exact bytes. */
function repair_execution_recipe_card(PDO $pdo, int $agentId, string $payload, array $execution, ?int $jobId=null): bool
{
    $sid = filter_var($execution['session_id'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]]);
    $subject = filter_var($execution['subject_id'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]]);
    if (($execution['kind'] ?? null) !== 'automation' || $sid === false || $subject === false || $agentId < 1) return false;
    require_once __DIR__.'/westy_diag_driver.php';
    $item = westy_queue_item_for_session($pdo, $sid);
    if (!$item || (int)$item['agent_id'] !== $agentId) return false;
    $session = westy_diag_session_get($pdo, tenant_require(), $sid);
    if (!$session || (int)$session['agent_id'] !== $agentId) return false;
    $automation = mp_lock_row($pdo, 'automations', $subject);
    $script = $automation ? mp_lock_row($pdo, 'scripts', (int)$automation['script_id']) : null;
    return $script && hash_equals($script['body'], $payload)
        && westy_repair_exact_approval($pdo, $sid, $automation, $script, $jobId, requireBoundJob: $jobId !== null);
}

/** Current exact approval and scope; the saved body is never replaced by a newer script. */
function repair_execution_authorized(PDO $pdo, array $r, array $job, array $agent,?int $reservationRun=null,?int $printDeliveryAt=null,?array &$standingUse=null): bool
{
    return repair_execution_check_authority($pdo,$r,$job,$agent,$reservationRun,$printDeliveryAt,null,$standingUse);
}

/** Only the reconciler supplies a service run. Queue approval proves its completed job from storage. */
function repair_execution_check_authority(PDO $pdo,array $r,array $job,array $agent,?int $reservationRun,?int $printDeliveryAt,?int $serviceObservationRun,?array &$standingUse=null,bool $reserving=false): bool
{
    $standingUse = null;
    require_once __DIR__.'/script_catalog.php';
    if (!mp_catalog_update_service_owner_allowed((string)$r['script_sha256'],(string)$r['owner_kind'],(int)($r['session_id']??0))) return false;
    require_once __DIR__.'/westy_recipe_allow.php';
    // Reservation binds the approved card in this transaction. A later claim must prove its bound job.
    if (!westy_recipe_allow_delivery_ok($pdo, ['reserving'=>$reserving] + $r, $job, $agent)) return false;
    if ($r['owner_kind']==='westy' && ($checkKey=mp_catalog_first_case_check($r['script_sha256']))!==null) {
        require_once __DIR__.'/westy_case_verdict.php';
        $captionQuery=$pdo->prepare('SELECT os_name FROM agents WHERE tenant_id=? AND id=? AND is_archived=0 FOR UPDATE');
        $captionQuery->execute([tenant_require(),$agent['id']]);
        $caption=$captionQuery->fetchColumn();
        if (!is_string($caption) || trim($caption)==='' || mp_os_name_is_server($caption)
            || !westy_case_first_probe_owned($pdo,(int)$agent['id'],(int)$r['session_id'],(int)$r['subject_id'],$checkKey)) return false;
    }
    if (script_runs_job_is_linked($pdo, (int)($job['id'] ?? 0), (int)$agent['id'])) {
        if ($serviceObservationRun !== null) return false;
        if (!class_exists('ScriptRunAdmission', false) || ScriptRunAdmission::current($pdo) === null) return false;
        require_once __DIR__ . '/script_run_admission.php';
        return saved_script_command_authorized($pdo, $r, $job, $agent);
    }
    // A cold authenticated agent poll has not loaded the cron driver. Queue
    // approval already needs its staff/assistant/workflow authority helpers.
    if(!empty($r['session_id']))require_once __DIR__.'/westy_diag_driver.php';
    if(!empty($r['session_id'])){
        try{
            $session=westy_diag_session_get($pdo,tenant_require(),(int)$r['session_id']);
            if(!$session)return false;
            westy_client_policy_context($pdo,$session);
        }catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return false;}
    }
    if ($serviceObservationRun !== null) {
        if (!westy_queue_service_observation_approval($pdo,$r,$job,$agent,$serviceObservationRun,$printDeliveryAt)) return false;
    } elseif ($r['owner_kind']!=='rollback' && !westy_queue_execution_approval($pdo,$r,$job,$printDeliveryAt)) return false;
    if ((int)($agent['client_id']??0)!==(int)($r['client_id']??0) || !empty($agent['isolated'])) return false;
    $cq=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE id=? AND tenant_id=? FOR UPDATE',[$agent['client_id']??0,tenant_require()]);
    if (($cq->fetchColumn()?:null)!==($r['customer_id']??null)) return false;
    if (!hash_equals($r['script_sha256'],hash('sha256',(string)$job['payload']))) return false;
    if(is_file(__DIR__.'/westy_cleanup_stop.php')){
        require_once __DIR__.'/westy_cleanup_stop.php';
        if(mp_cleanup_payload_stopped($pdo,(int)$agent['id'],(string)$job['payload']))return false;
    }
    $kind=$r['owner_kind'];
    if ($kind==='rollback') {
        if (empty($r['session_id']) || (int)$r['job_id']!==(int)$job['id'] || ($job['job_type']??'powershell')!=='powershell') return false;
        try { $material=repair_execution_rollback_material($pdo,(int)$agent['id'],(int)$r['session_id'],(int)$r['subject_id'],$r); }
        catch (Throwable $e) {
            if (westy_stop_retryable_database_error($e) || automation_standing_transient_error($e)) throw $e;
            return false;
        }
        if (!isset($material['body']) || !hash_equals($material['body'], (string)$job['payload'])
            || !hash_equals($material['fingerprint'], (string)$r['approval_fingerprint'])) return false;
        $standingUse = $material['standing_approval'] ?? null;
        return true;
    }
    if($kind==='operator'&&($r['subject_id']??null)!==null){
        require_once __DIR__.'/manual_admin_commands.php';
        return manual_admin_command_authorized($pdo,$r,$job,$agent);
    }
    if (in_array($kind,['automation','schedule','westy'],true) && !repair_execution_enabled()) return false;
    // A customer receipt uses an impossible legacy automation identity. Older releases refuse it
    // as automation 0; the existing durable device fence still forces claim-time authorization.
    if ($kind==='automation' && array_key_exists('subject_id',$r) && $r['subject_id']===null
        && array_key_exists('session_id',$r) && $r['session_id']===null) {
        require_once __DIR__.'/customer_device_operations.php';
        return mp_co_execution_authorized($pdo,$r,$job,$agent);
    }
    if (in_array($kind,['automation','schedule'],true)) {
        require_once __DIR__.'/automation.php';
        require_once __DIR__.'/automation_approval.php';
        $subject=mp_lock_row($pdo,$kind==='automation'?'automations':'script_schedules',(int)$r['subject_id']);
        if (!$subject || empty($subject['is_enabled']) || !($kind==='automation'?automation_enabled():scheduled_scripts_enabled())) return false;
        $script=mp_lock_row($pdo,'scripts',(int)$subject['script_id']);
        if (!$script || !hash_equals($r['script_sha256'],hash('sha256',$script['body']))
            || !hash_equals((string)$r['approval_fingerprint'],mp_locked_fingerprint($kind,$subject,$script))) return false;
        $itemDecisions = mp_lock_decisions($pdo, $kind, (int)$subject['id']);
        $scriptDecisions = mp_lock_decisions($pdo, 'script', (int)$script['id']);
        $standing = automation_standing_read($pdo, true);
        $states = automation_approval_material_states($kind, $subject, $script, $itemDecisions, $scriptDecisions, $standing);
        if ($states['subject_state'] !== MP_APPROVAL_APPROVED || $states['script_state'] !== MP_APPROVAL_APPROVED
            || !self_healing_v2_scope_matches($subject, $agent)) return false;
        $windows=tenant_query($pdo,'SELECT * FROM maintenance_windows WHERE tenant_id=? AND is_enabled=1 FOR UPDATE',[tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
        $restart = $kind === 'automation' && !empty($r['session_id']) && ($script['catalog_key'] ?? null) === 'fix_restart_overdue'
            && mp_catalog_window_restart((string)$subject['match_rule'], (string)$job['payload']);
        foreach ($windows as $window) if (!$restart && self_healing_v2_scope_matches($window,$agent) && self_healing_v2_window_active($window,time())) return false;
        // A schedule has no originating alert. An automation has exactly one
        // durable run origin; unrelated historical cases cannot veto new work.
        if($kind==='automation'&&!repair_execution_origin_authorized($pdo,$r,$job,$agent,$reservationRun))return false;
    }
    if (!empty($r['session_id'])) {
        require_once __DIR__.'/westy_diag_driver.php';
        $s=westy_diag_session_get($pdo,tenant_require(),(int)$r['session_id']);
        $automatic=$kind==='automation'&&!westy_repair_exact_approval($pdo,(int)$r['session_id'],$subject,$script,(int)$job['id'],$printDeliveryAt);
        if (!$s || !repair_execution_session_authorized($pdo,(int)$s['id'],(int)$agent['id'],$automatic,$kind==='westy'?(int)$r['subject_id']:null)) return false;
        if ($kind==='westy') {
            $q=$pdo->prepare('SELECT * FROM westy_diag_probes WHERE id=? AND session_id=? FOR UPDATE');
            $q->execute([(int)$r['subject_id'],(int)$s['id']]); $probe=$q->fetch(PDO::FETCH_ASSOC);
            if (!$probe || !hash_equals($r['script_sha256'],hash('sha256',$probe['script']))
                || !hash_equals($probe['script_sha256'],hash('sha256',$probe['script']))
                || ($probe['job_id']!==null&&(int)$probe['job_id']!==(int)$job['id'])
                || !in_array($probe['decision'],['auto','approved'],true)) return false;
            if(($probe['terminal_review_json']??null)!==null){
                require_once __DIR__.'/endpoint_terminal_alert.php';
                try{
                    $saved=endpoint_terminal_alert_probe($pdo,$s,$probe);
                    // Reservation separately reports outside_window before inserting a native action.
                    if (!$reserving && ($r['delivered_at']??null)===null)
                        endpoint_terminal_alert_install_window($pdo,$s,$probe,$saved);
                }catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;return false;}
            }
            if($probe['decision']==='auto'&&!endpoint_terminal_alert_automatic($pdo,(int)$s['id'],(int)$probe['id'],$probe['script']))return false;
        }
        if ($kind==='automation' && !westy_repair_authority($pdo,(int)$s['id'],$subject,$script,false,(int)$job['id'],$printDeliveryAt)) return false;
    }
    $standingUse = $states['standing_approval'] ?? null;
    return true;
}

/** Per owner, true requires a non-NULL column and false requires NULL. Customer operations have no subject. */
const REPAIR_EXECUTION_BACKGROUND_OWNERS = [
    'schedule' => [],
    'automation' => ['subject_id' => true, 'session_id' => false],
];

function repair_execution_background_receipt(array $receipt): bool
{
    $columns = REPAIR_EXECUTION_BACKGROUND_OWNERS[$receipt['owner_kind']] ?? null;
    if ($columns === null) return false;
    foreach ($columns as $column => $nonNull) {
        if (isset($receipt[$column]) !== $nonNull) return false;
    }
    return true;
}

/** Apply the same receipt rules before the sweep's oldest-job limit. The receipt table is aliased r. */
function repair_execution_background_receipt_sql(): string
{
    $owners = [];
    foreach (REPAIR_EXECUTION_BACKGROUND_OWNERS as $kind => $columns) {
        // Match PHP's exact owner string even on a case-insensitive database.
        $conditions = ["r.owner_kind = CAST('$kind' AS BINARY)"];
        foreach ($columns as $column => $nonNull) {
            $conditions[] = "r.$column" . ($nonNull ? ' IS NOT NULL' : ' IS NULL');
        }
        $owners[] = '(' . implode(' AND ', $conditions) . ')';
    }
    return '(' . implode(' OR ', $owners) . ')';
}

const REPAIR_EXECUTION_UNSENT_JOB_SQL = "j.status='expired' AND j.picked_at IS NULL AND j.exit_code IS NULL
    AND j.job_type IN ('powershell','cmd') AND j.delivered_via='poll'";
const REPAIR_EXECUTION_UNSENT_RECEIPT_SQL = "r.delivered_at IS NULL AND r.refused_at IS NULL
    AND r.owner_token REGEXP '^[0-9a-f]{64}$'";
const REPAIR_EXECUTION_UNSENT_CASE_SQL = "r.owner_kind=CAST('automation' AS BINARY)
    AND r.subject_id IS NOT NULL AND r.session_id IS NOT NULL
    AND EXISTS (SELECT 1 FROM automation_runs ar JOIN automations au ON au.id=ar.automation_id
        WHERE au.tenant_id=r.tenant_id AND ar.agent_id=r.agent_id AND ar.job_id=r.job_id AND ar.automation_id=r.subject_id)";
const REPAIR_EXECUTION_CLOSED_CASE_SQL = "EXISTS (SELECT 1 FROM westy_diag_sessions s
        WHERE s.tenant_id=r.tenant_id AND s.agent_id=r.agent_id AND s.id=r.session_id AND s.closed_at IS NOT NULL)
    AND NOT EXISTS (SELECT 1 FROM westy_alert_queue_items i
        LEFT JOIN westy_queue_approvals p ON p.tenant_id=i.tenant_id AND p.item_id=i.id
            AND p.session_id=i.session_id AND p.status IN ('pending','approved')
        WHERE i.tenant_id=r.tenant_id AND i.session_id=r.session_id
            AND (i.status IN ('active','draining') OR p.id IS NOT NULL))";

/** The caller holds tenant and device locks. Share schema probes only within that transaction. */
function repair_execution_refuse_unsent(PDO $pdo, int $agentId, int $jobId, bool $sweep = false, ?array &$storage = null): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Unsent refusal requires a transaction');
    if (!$sweep && !($storage['receipts'] ??= repair_execution_required($pdo))) return false;
    $tid = tenant_require();
    $job = $pdo->prepare(script_runs_legacy_sql($pdo, 'SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND j.agent_id=? AND j.id=? AND ' . REPAIR_EXECUTION_UNSENT_JOB_SQL .
        '/*script_run_legacy*/ FOR UPDATE', 'j'));
    $job->execute([$tid, $agentId, $jobId]);
    if ($job->fetchColumn() === false) return false;

    $r = tenant_query($pdo, 'SELECT r.* FROM repair_executions r
        WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=? AND ' . REPAIR_EXECUTION_UNSENT_RECEIPT_SQL .
        ($sweep ? ' AND r.expires_at<=UTC_TIMESTAMP()' : '') . ' FOR UPDATE',
        [$tid, $agentId, $jobId])->fetch(PDO::FETCH_ASSOC);
    if (!$r) return false;
    if (!repair_execution_background_receipt($r)) {
        if ($r['owner_kind'] !== 'automation' || !isset($r['subject_id'], $r['session_id'])) return false;
        // Read without locking Westy after the receipt. A pending decision can return a finished item to draining.
        try {
            $case = tenant_query($pdo, 'SELECT 1 FROM repair_executions r
                WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=? AND r.generation=? AND r.subject_id=? AND r.session_id=? AND '
                . REPAIR_EXECUTION_UNSENT_CASE_SQL . ($sweep ? ' AND ' . REPAIR_EXECUTION_CLOSED_CASE_SQL : ''),
                [$tid, $agentId, $jobId, $r['generation'], $r['subject_id'], $r['session_id']]);
            if (!$case->fetchColumn()) return false;
        } catch (PDOException $e) {
            if (($e->errorInfo[1] ?? null) === 1146) return false;
            throw $e;
        }
    }
    require_once __DIR__ . '/endpoint_shell.php';
    if (($storage['shell'] ??= endpoint_shell_installed($pdo)) && tenant_query($pdo,
        'SELECT 1 FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',
        [$tid, $agentId, $jobId])->fetchColumn()) return false;
    $audit = $pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=?
        AND action='job_requeue' AND detail=? LIMIT 1");
    $audit->execute([$tid, $agentId, 'job=' . $jobId]);
    if ($audit->fetchColumn() !== false) return false;

    require_once __DIR__ . '/ai_staff.php';
    ai_staff_execution_event($pdo, $r, 'refused', 'never_delivered');
    $refused = tenant_query($pdo, 'UPDATE repair_executions SET refused_at=UTC_TIMESTAMP()
        WHERE tenant_id=? AND agent_id=? AND generation=? AND job_id=? AND delivered_at IS NULL AND refused_at IS NULL',
        [$tid, $agentId, $r['generation'], $jobId]);
    if ($refused->rowCount() !== 1) throw new RuntimeException('Unsent receipt changed during refusal');
    return true;
}

/** Unlocked discovery only. Review can check one exact job before the sweep's batch limit. */
function repair_execution_unsent_candidates(PDO $pdo, int $limit, ?int $jobId = null): array
{
    if ($limit <= 0 || !repair_execution_required($pdo)) return [];
    require_once __DIR__ . '/endpoint_shell.php';
    $owners = repair_execution_background_receipt_sql();
    $caseTables = $pdo->query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()
        AND table_name IN ('automation_runs','automations','westy_diag_sessions','westy_alert_queue_items','westy_queue_approvals')");
    if ((int)$caseTables->fetchColumn() === 5) {
        $owners = '(' . $owners . ' OR (' . REPAIR_EXECUTION_UNSENT_CASE_SQL . ' AND ' . REPAIR_EXECUTION_CLOSED_CASE_SQL . '))';
    }
    $native = endpoint_shell_installed($pdo) ? ' AND NOT EXISTS (SELECT 1 FROM endpoint_shell_actions n
        WHERE n.tenant_id=r.tenant_id AND n.agent_id=r.agent_id AND n.job_id=r.job_id)' : '';
    // Take one receipt per computer per round, oldest job first within each round.
    $q = tenant_prepare($pdo, script_runs_legacy_sql($pdo, 'SELECT r.job_id, r.agent_id FROM repair_executions r
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
        JOIN agents a ON a.id=j.agent_id AND a.tenant_id=r.tenant_id
        WHERE r.tenant_id=? AND r.expires_at<=UTC_TIMESTAMP() AND ' . REPAIR_EXECUTION_UNSENT_RECEIPT_SQL .
        ' AND ' . REPAIR_EXECUTION_UNSENT_JOB_SQL . '/*script_run_legacy*/ AND ' . $owners . $native . "
        AND NOT EXISTS (SELECT 1 FROM audit_log l
            WHERE l.tenant_id=r.tenant_id AND l.agent_id=r.agent_id AND l.action='job_requeue' AND l.detail=CONCAT('job=',j.id))"
        . ($jobId === null ? '' : ' AND j.id=?') . '
        ORDER BY ROW_NUMBER() OVER (PARTITION BY r.agent_id ORDER BY j.id), j.id LIMIT ?', 'j'));
    $q->bindValue(1, tenant_require(), PDO::PARAM_INT);
    if ($jobId !== null) $q->bindValue(2, $jobId, PDO::PARAM_INT);
    $q->bindValue($jobId === null ? 2 : 3, min(100, $limit), PDO::PARAM_INT);
    $q->execute();
    return $q->fetchAll(PDO::FETCH_ASSOC);
}

/** The refusal marks and one audit commit together for each computer. */
function repair_execution_unsent_tick(PDO $pdo, int $limit = 100): array
{
    $tid = tenant_require();
    $result = ['refused' => 0, 'computers' => 0, 'errors' => 0];
    $byAgent = [];
    foreach (repair_execution_unsent_candidates($pdo, $limit) as $row) {
        $byAgent[(int)$row['agent_id']][] = (int)$row['job_id'];
    }
    foreach ($byAgent as $agentId => $ids) {
        try {
            $count = mp_active_tenant_write($pdo, $tid, static function () use ($pdo, $tid, $agentId, $ids): int {
                $device = $pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
                $device->execute([$tid, $agentId]);
                if ($device->fetchColumn() === false) return 0;
                $marked = [];
                $storage = null;
                foreach ($ids as $id) {
                    if (repair_execution_refuse_unsent($pdo, $agentId, $id, true, $storage)) $marked[] = $id;
                }
                if (!$marked) return 0;
                $count = count($marked);
                mp_audit_write($pdo, $tid, null, $agentId, 'execution_unsent_refused',
                    'count=' . $count . ' first_job=' . $marked[0] . ' last_job=' . $marked[$count - 1], '', true);
                return $count;
            });
            $result['refused'] += $count;
            if ($count > 0) ++$result['computers'];
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) throw $e;
            ++$result['errors'];
        }
    }
    return $result;
}

/** Finish an unpicked job and its self-healing outcome in the caller's tenant/device transaction. */
function repair_execution_expire_unpicked_job(PDO $pdo, int $agentId, int $jobId, string $output, bool $hasOutcomes = true): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Unpicked job expiry requires a transaction');
    $refuse = $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs j JOIN agents a ON a.id=j.agent_id
        SET j.status='expired', j.finished_at=UTC_TIMESTAMP(), j.output=?
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.status='queued' AND j.picked_at IS NULL/*script_run_legacy*/", 'j'));
    $refuse->execute([$output, tenant_require(), $agentId, $jobId]);
    if ($refuse->rowCount() !== 1) return false;
    if ($hasOutcomes) {
        require_once __DIR__.'/self_healing.php';
        self_healing_v2_job_completion_update($pdo, $jobId, $agentId);
    }
    return true;
}

/** The caller owns the computer and its candidate jobs. Lock receipts before updating trackers. */
function repair_execution_expire_queue_batch(PDO $pdo, int $agentId, array $rows, array $tables): array
{
    $tid = tenant_require();
    $eligible = [];
    foreach ($rows as $row) {
        if ($row['skip_job']) continue;
        $id = (int)$row['id'];
        if (isset($tables['repair_executions']) && tenant_device_job_has_receipt($pdo, $agentId, $id, true, true)) {
            $receipt = tenant_query($pdo, 'SELECT * FROM repair_executions
                WHERE tenant_id=? AND agent_id=? AND job_id=? AND delivered_at IS NULL
                AND (refused_at IS NOT NULL OR expires_at<=UTC_TIMESTAMP()) FOR UPDATE',
                [$tid, $agentId, $id])->fetch(PDO::FETCH_ASSOC);
            if (!$receipt) continue;
            if ($receipt['refused_at'] === null) $row['receipt'] = $receipt;
        }
        $eligible[$id] = $row;
    }
    $unconfirmed = tenant_device_prior_claims($pdo, $agentId, array_keys($eligible));
    foreach ($eligible as $id => $row) {
        if (isset($row['receipt'])) {
            require_once __DIR__.'/ai_staff.php';
            ai_staff_execution_event($pdo, $row['receipt'], 'refused', 'reservation_expired');
            $refused = tenant_query($pdo, 'UPDATE repair_executions SET refused_at=UTC_TIMESTAMP()
                WHERE tenant_id=? AND agent_id=? AND generation=? AND job_id=? AND delivered_at IS NULL AND refused_at IS NULL',
                [$tid, $agentId, $row['receipt']['generation'], $id]);
            if ($refused->rowCount() !== 1) throw new RuntimeException('Queued receipt changed during expiry');
        }
        $output = isset($unconfirmed[$id])
            ? "Expired: this command waited 7 days. Milepost can't confirm whether this computer ran it. Check the computer before sending it again."
            : 'Expired: this command waited 7 days and this computer never picked it up. Nothing was run. You can send it again.';
        if (!repair_execution_expire_unpicked_job($pdo, $agentId, $id, $output, isset($tables['automation_run_outcomes']))) {
            throw new RuntimeException('Queued job changed during expiry');
        }
        if ($row['job_type'] === 'lan_install') {
            require_once __DIR__.'/lan_install.php';
            li_close_unfinished($pdo, $id);
            li_discard_secret($pdo, $id);
        } elseif ($row['job_type'] === 'bitdefender_install' && isset($tables['bitdefender_deployments'])) {
            require_once __DIR__.'/bitdefender_deploy_store.php';
            $deployment = bd_deploy_for_job($pdo, $agentId, $id);
            if ($deployment && !in_array($deployment['state'], bd_deploy_terminal_states(), true)
                && !bd_deploy_transition($pdo, (int)$deployment['id'], 'failed',
                    'Not picked up within 7 days. Nothing was installed.', null, 'portal')) {
                throw new RuntimeException('Installation changed during expiry');
            }
        }
    }
    if ($eligible) {
        mp_audit_write($pdo, $tid, null, $agentId, 'queue_jobs_expired',
            'count=' . count($eligible) . ' first_job=' . array_key_first($eligible) . ' last_job=' . array_key_last($eligible)
            . ' days=' . REPAIR_EXECUTION_QUEUE_MAX_DAYS . ' unconfirmed=' . count($unconfirmed), '', true);
    }
    return array_keys($eligible);
}

/** Read past retained jobs in id order. Each computer is attempted at most once in a pass. */
function repair_execution_queue_batches(PDO $pdo, array $tables, int $limit, array &$result): Generator
{
    $after = 0;
    $attempted = [];
    $byAgent = [];
    $pending = 0;
    do {
        $page = tenant_stale_queue_jobs($pdo, $tables, 100, after: $after);
        foreach ($page as $row) {
            $after = (int)$row['id'];
            $agentId = (int)$row['agent_id'];
            if ($row['skip_job']) {
                ++$result['skipped'];
                continue;
            }
            if (isset($attempted[$agentId])) continue;
            $byAgent[$agentId][] = $after;
            if (++$pending + $result['expired'] === $limit) {
                foreach ($byAgent as $computer => $ids) {
                    $attempted[$computer] = true;
                    yield $computer => $ids;
                }
                if ($result['expired'] >= $limit) return;
                $byAgent = [];
                $pending = 0;
            }
        }
    } while (count($page) === 100);
    yield from $byAgent;
}

/** One bounded pass per tenant, with a separate transaction for each computer. */
function repair_execution_expire_stale_queue_tick(PDO $pdo, int $limit = 100): array
{
    if ($pdo->inTransaction()) throw new LogicException('Queue expiry owns its transactions');
    $tid = tenant_require();
    $result = ['expired'=>0, 'computers'=>0, 'skipped'=>0, 'errors'=>0];
    if ($limit <= 0) return $result;
    $tables = array_flip($pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()
        AND table_name IN ('agent_auto_updates','customer_security_installations','endpoint_shell_actions',
            'customer_benefit_protection_intents','bitdefender_deployments','automation_run_outcomes','tool_invocations',
            'lan_install_targets')")
        ->fetchAll(PDO::FETCH_COLUMN));
    if (repair_execution_required($pdo)) $tables['repair_executions'] = true;
    foreach (repair_execution_queue_batches($pdo, $tables, min(100, $limit), $result) as $agentId => $ids) {
        try {
            $expired = mp_active_tenant_write($pdo, $tid, static function () use ($pdo, $tid, $agentId, $ids, $tables): array {
                $device = $pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE SKIP LOCKED');
                $device->execute([$tid, $agentId]);
                if ($device->fetchColumn() === false) return [];
                $rows = tenant_stale_queue_jobs($pdo, $tables, count($ids), $agentId, $ids);
                return repair_execution_expire_queue_batch($pdo, $agentId, $rows, $tables);
            });
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) throw $e;
            ++$result['errors'];
            $result['skipped'] += count($ids);
            error_log('[milepost] Queue expiry failed for tenant '.$tid.' computer '.$agentId.' ('.get_class($e).')');
            continue;
        }
        $result['skipped'] += count($ids) - count($expired);
        if (!$expired) continue;
        ++$result['computers'];
        $result['expired'] += count($expired);
        if (!isset($tables['tool_invocations'])) continue;
        foreach ($expired as $id) {
            try {
                require_once __DIR__.'/tools.php';
                tool_invocation_expire_for_job($pdo, $id);
            } catch (Throwable $e) {
                ++$result['errors'];
                error_log('[milepost] Invocation expiry failed for tenant '.$tid.' job '.$id.' ('.get_class($e).')');
            }
        }
    }
    return $result;
}

/** Select in poll order. With a locked device, recheck only its previously discovered jobs. */
function schedule_unpicked_candidates(PDO $pdo, bool $receipts, bool $links, int $limit, ?int $agentId = null, array $ids = []): array
{
    $params = [tenant_require()];
    $filter = $lock = '';
    if ($agentId !== null) {
        if (!$ids) return [];
        $marks = implode(',', array_fill(0, count($ids), '?'));
        $filter = " AND j.agent_id=? AND j.id IN ($marks)";
        $params = [...$params, $agentId, ...$ids];
        $lock = ' FOR UPDATE';
        // Poll locks jobs before receipts. A join's execution plan cannot guarantee that order.
        $jobs = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
            WHERE a.tenant_id=? $filter AND j.status='queued' AND j.picked_at IS NULL ORDER BY j.id FOR UPDATE");
        $jobs->execute($params);
        if (!$jobs->fetchAll(PDO::FETCH_COLUMN)) return [];
    }
    $params[] = $limit;
    $queries = [];
    if ($receipts) {
        $columns = $agentId === null ? 'r.job_id, r.agent_id' : 'r.*';
        $background = repair_execution_background_receipt_sql();
        $queries[] = tenant_prepare($pdo, script_runs_legacy_sql($pdo, "SELECT $columns FROM repair_executions r
            JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
            JOIN agents a ON a.id=j.agent_id AND a.tenant_id=r.tenant_id
            WHERE r.tenant_id=? AND $background AND r.delivered_at IS NULL
              AND r.refused_at IS NULL AND r.expires_at<=UTC_TIMESTAMP() AND j.status='queued' AND j.picked_at IS NULL
              $filter/*script_run_legacy*/ ORDER BY j.id LIMIT ? $lock", 'j'));
    }
    if ($links) {
        // Globally unique job receipts rule out legacy cleanup even if the computer later changed tenants.
        $receipt = $receipts ? 'LEFT JOIN repair_executions r ON r.job_id=j.id' : '';
        $noReceipt = $receipts ? 'AND r.tenant_id IS NULL' : '';
        $newerReceipt = $receipts ? 'LEFT JOIN repair_executions nr ON nr.job_id=n.job_id' : '';
        $noNewerReceipt = $receipts ? 'AND nr.tenant_id IS NULL' : '';
        $queries[] = tenant_prepare($pdo, script_runs_legacy_sql($pdo, "SELECT j.id AS job_id, j.agent_id
            FROM script_dispatch_links l JOIN jobs j ON j.id=l.job_id AND j.agent_id=l.agent_id
            JOIN agents a ON a.id=j.agent_id
            LEFT JOIN script_schedules s ON s.id=l.schedule_id
            $receipt
            WHERE a.tenant_id=? AND (s.id IS NULL OR s.tenant_id=a.tenant_id) AND j.status='queued' AND j.picked_at IS NULL
              $noReceipt AND EXISTS (SELECT 1 FROM script_dispatch_links n JOIN jobs newer ON newer.id=n.job_id AND newer.agent_id=n.agent_id
                $newerReceipt WHERE n.schedule_id=l.schedule_id AND n.agent_id=l.agent_id AND n.job_id>l.job_id
                AND newer.status='queued' AND newer.picked_at IS NULL $noNewerReceipt $lock)
              $filter/*script_run_legacy*/ ORDER BY j.id LIMIT ? $lock", 'j'));
    }
    $matches = [];
    foreach ($queries as $q) {
        foreach ($params as $i => $value) $q->bindValue($i + 1, $value, PDO::PARAM_INT);
        $q->execute();
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $row) $matches[(int)$row['job_id']] = $row;
    }
    ksort($matches, SORT_NUMERIC);
    return array_slice($matches, 0, $limit);
}

/** Drain at most one batch per tenant tick. Each computer's expirations and audit commit together. */
function schedule_expire_unpicked_jobs(PDO $pdo, int $limit = 500, ?callable $onExpired = null): array
{
    $tid = tenant_require();
    $result = ['expired' => 0, 'computers' => 0];
    $limit = min(500, $limit);
    if ($limit <= 0) return $result;
    $receipts = repair_execution_required($pdo);
    $tables = $pdo->query("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()
        AND table_name IN ('script_dispatch_links','automation_run_outcomes')")->fetchAll(PDO::FETCH_COLUMN);
    $links = in_array('script_dispatch_links', $tables, true);
    // Dispatch links predate self-healing outcomes. Receipted installations always require the completion hook.
    $hasOutcomes = $receipts || in_array('automation_run_outcomes', $tables, true);
    $byAgent = [];
    foreach (schedule_unpicked_candidates($pdo, $receipts, $links, $limit) as $row) {
        $byAgent[(int)$row['agent_id']][] = (int)$row['job_id'];
    }
    foreach ($byAgent as $agentId => $ids) {
        $count = mp_active_tenant_write($pdo, $tid, static function () use ($pdo, $tid, $agentId, $ids, $receipts, $links, $hasOutcomes): int {
            $device = $pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');
            $device->execute([$tid, $agentId]);
            if ($device->fetchColumn() === false) return 0;

            $rows = schedule_unpicked_candidates($pdo, $receipts, $links, count($ids), $agentId, $ids);
            if (!$rows) return 0;
            foreach ($rows as $row) {
                $id = (int)$row['job_id'];
                if (isset($row['generation'])) {
                    require_once __DIR__ . '/ai_staff.php';
                    ai_staff_execution_event($pdo, $row, 'refused', 'reservation_expired');
                    $refused = tenant_query($pdo, 'UPDATE repair_executions SET refused_at=UTC_TIMESTAMP()
                        WHERE tenant_id=? AND agent_id=? AND generation=? AND job_id=? AND delivered_at IS NULL AND refused_at IS NULL',
                        [$tid, $agentId, $row['generation'], $id]);
                    if ($refused->rowCount() !== 1) throw new RuntimeException('Unpicked receipt changed during expiry');
                }
                if (!repair_execution_expire_unpicked_job($pdo, $agentId, $id,
                    'Expired: this computer did not pick up the scheduled run in time. Nothing was run.', $hasOutcomes)) {
                    throw new RuntimeException('Unpicked job changed during expiry');
                }
            }
            $count = count($rows);
            mp_audit_write($pdo, $tid, null, $agentId, 'schedule_jobs_expired',
                'count=' . $count . ' first_job=' . $rows[0]['job_id'] . ' last_job=' . $rows[$count - 1]['job_id'], '', true);
            return $count;
        });
        $result['expired'] += $count;
        if ($count > 0) {
            ++$result['computers'];
            if ($onExpired !== null) $onExpired($count);
        }
    }
    return $result;
}

/** Before coordination, only the dispatcher can link a schedule or automation run to a job. */
function repair_execution_legacy_background_job(PDO $pdo, int $agentId, int $jobId, ?array &$origin = null): bool
{
    $origin = null;
    $tid = tenant_require();
    try {
        $link = $pdo->prepare('SELECT l.schedule_id, l.script_id FROM script_dispatch_links l JOIN agents a ON a.id=l.agent_id
            WHERE a.tenant_id=? AND a.id=? AND l.job_id=?');
        $link->execute([$tid, $agentId, $jobId]);
        $row = $link->fetch(PDO::FETCH_ASSOC);
        if ($row) {
            $origin = ['kind' => 'schedule', 'subject_id' => (int)$row['schedule_id'], 'script_id' => (int)$row['script_id']];
            return true;
        }
    } catch (PDOException $e) {
        if (($e->errorInfo[1] ?? null) !== 1146) throw $e;
    }
    // Session-bound recipes require coordination. A legacy automation run here is sessionless.
    $run = $pdo->prepare('SELECT ar.automation_id FROM automation_runs ar JOIN agents a ON a.id=ar.agent_id
        WHERE a.tenant_id=? AND a.id=? AND ar.job_id=? LIMIT 1');
    $run->execute([$tid, $agentId, $jobId]);
    $automationId = $run->fetchColumn();
    if ($automationId !== false) {
        $origin = ['kind' => 'automation', 'subject_id' => (int)$automationId, 'script_id' => null];
        return true;
    }
    $audit = $pdo->prepare("SELECT l.detail FROM audit_log l JOIN agents a ON a.id=l.agent_id
        WHERE a.tenant_id=? AND a.id=? AND l.tenant_id=a.tenant_id AND l.action='unattended_script_queued'
          AND (l.detail=? OR l.detail LIKE ?) ORDER BY l.id DESC LIMIT 1");
    $audit->execute([$tid, $agentId, 'job='.$jobId, 'job='.$jobId.' %']);
    $detail = $audit->fetchColumn();
    if ($detail === false) return false;
    if (preg_match('/^job=' . $jobId . ' (schedule|automation)=([1-9][0-9]*)$/D', (string)$detail, $match) === 1) {
        $origin = ['kind' => $match[1], 'subject_id' => (int)$match[2], 'script_id' => null];
    } else {
        $origin = ['kind' => 'unknown', 'subject_id' => null, 'script_id' => null];
    }
    return true;
}

/** Recheck current schedule/automation authority before delivering an uncoordinated background job. */
function repair_execution_legacy_background_authorized(PDO $pdo, int $agentId, int $jobId, ?array $origin, ?string &$reason = null): bool
{
    $reason = null;
    $tid = tenant_require();
    $kind = $origin['kind'] ?? '';
    $subjectId = (int)($origin['subject_id'] ?? 0);
    if (!in_array($kind, ['schedule', 'automation'], true) || $subjectId < 1) {
        $reason = 'origin_deleted_or_unknown';
        return false;
    }
    require_once __DIR__.'/automation.php';
    require_once __DIR__.'/automation_approval.php';
    if (!($kind === 'automation' ? automation_enabled() : scheduled_scripts_enabled())) {
        $reason = $kind.'_disabled';
        return false;
    }
    $jq = $pdo->prepare('SELECT j.job_type, j.payload, a.id, a.client_id, a.site_id, a.group_id, a.isolated
        FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND a.is_archived=0 FOR UPDATE');
    $jq->execute([$tid, $agentId, $jobId]);
    $job = $jq->fetch(PDO::FETCH_ASSOC);
    if (!$job || !empty($job['isolated'])) {
        $reason = 'device_unavailable';
        return false;
    }
    $table = $kind === 'automation' ? 'automations' : 'script_schedules';
    $subject = mp_lock_row($pdo, $table, $subjectId);
    if (!$subject) {
        $reason = $kind.'_deleted';
        return false;
    }
    if (empty($subject['is_enabled'])) {
        $reason = $kind.'_disabled';
        return false;
    }
    if (!self_healing_v2_scope_matches($subject, $job)) {
        $reason = 'scope_changed';
        return false;
    }
    $scriptId = (int)($subject['script_id'] ?? 0);
    if (($origin['script_id'] ?? null) !== null && $scriptId !== (int)$origin['script_id']) {
        $reason = 'script_changed';
        return false;
    }
    $script = $scriptId > 0 ? mp_lock_row($pdo, 'scripts', $scriptId) : null;
    if (!$script) {
        $reason = 'script_deleted';
        return false;
    }
    if ((string)($script['language'] ?? '') !== (string)$job['job_type']
        || !hash_equals((string)($script['body'] ?? ''), (string)$job['payload'])) {
        $reason = 'script_changed';
        return false;
    }
    $itemDecisions = mp_lock_decisions($pdo, $kind, (int)$subject['id']);
    $scriptDecisions = mp_lock_decisions($pdo, 'script', (int)$script['id']);
    $standing = function_exists('automation_standing_read') ? automation_standing_read($pdo, true) : null;
    $states = automation_approval_material_states($kind, $subject, $script, $itemDecisions, $scriptDecisions, $standing);
    if ($states['subject_state'] !== MP_APPROVAL_APPROVED || $states['script_state'] !== MP_APPROVAL_APPROVED) {
        $reason = 'approval_changed';
        return false;
    }
    return true;
}

/** The authenticated poll owns the tenant and device locks. Cache the hold only for this poll. */
function repair_execution_poll_deferred(PDO $pdo, int $agentId, int $jobId, bool $coordinated, ?array &$hold): bool
{
    $tid = tenant_require();
    $origin = null;
    if ($coordinated) {
        // An expired or refused lease must go through normal claim refusal even on a held device.
        $receipt = tenant_query($pdo, 'SELECT owner_kind,session_id,subject_id FROM repair_executions
            WHERE tenant_id=? AND agent_id=? AND job_id=? AND refused_at IS NULL AND delivered_at IS NULL
            AND expires_at>UTC_TIMESTAMP() FOR UPDATE', [$tid, $agentId, $jobId])->fetch(PDO::FETCH_ASSOC);
        if (!$receipt || !repair_execution_background_receipt($receipt)) return false;
    } elseif (!repair_execution_legacy_background_job($pdo, $agentId, $jobId, $origin)) {
        return false;
    }
    $hold ??= repair_execution_expired_hold($pdo, $agentId) ?? [];
    $refuseOutput = null;
    $refuseAudit = null;
    $refuseReason = null;
    if ($hold) {
        // The four historical closeouts require an empty queue. An unreceipted reservation has
        // no lease to clear it, so refuse this unsent job there and leave the closeout available.
        require_once __DIR__.'/repair_reconciliation.php';
        if (!$coordinated && repair_reconciliation_enabled()) {
            $manifest = repair_reconciliation_manifest();
            if ((int)$manifest['tenant_id'] === $tid && (int)$manifest['agent_id'] === $agentId && isset($manifest['jobs'][$hold['job_id']])) {
                $refuseOutput = REPAIR_EXECUTION_HELD_TEXT;
            }
        }
    } elseif (!$coordinated && !repair_execution_legacy_background_authorized($pdo, $agentId, $jobId, $origin, $refuseReason)) {
        $refuseOutput = match ($origin['kind'] ?? '') {
            'schedule' => 'Refused: the scheduled script was turned off, deleted, or changed before delivery.',
            'automation' => 'Refused: the automation was turned off, deleted, or changed before delivery.',
            default => 'Refused: the scheduled script or automation could not be verified before delivery.',
        };
        $refuseAudit = 'job='.$jobId.' reason='.($refuseReason ?? 'authority_expired_or_changed');
    } else {
        return false;
    }

    if ($refuseOutput !== null) {
        $expired = repair_execution_expire_unpicked_job($pdo, $agentId, $jobId, $refuseOutput);
        if ($expired && $refuseAudit !== null) mp_audit_write($pdo, $tid, null, $agentId, 'repair_refused', $refuseAudit, '', true);
    }
    return true;
}

/** Fence the immutable generation/token AND expiry before delivery. Never renew an old owner. */
function repair_execution_claim(PDO $pdo, int $jobId, int $agentId, ?array $owner = null, ?string $nativeAction = null): bool
{
    require_once __DIR__.'/ai_staff.php';
    return ai_staff_defer_role_lock($pdo,static fn()=>ai_staff_receipt_scope($pdo,$jobId,$agentId,
        static fn()=>repair_execution_claim_scoped($pdo,$jobId,$agentId,$owner,$nativeAction)));
}

function repair_execution_claim_scoped(PDO $pdo, int $jobId, int $agentId, ?array $owner = null, ?string $nativeAction = null): bool
{
    if (script_runs_job_is_linked($pdo, $jobId, $agentId)) {
        if ($owner !== null || $nativeAction !== null) return false;
        if (!class_exists('ScriptRunAdmission', false) || ScriptRunAdmission::current($pdo) === null) return false;
        require_once __DIR__ . '/script_run_admission.php';
        return script_run_claim_repair($pdo, $jobId, $agentId);
    }
    if (!$pdo->inTransaction()) throw new LogicException('Repair claim requires a transaction');
    $q=$pdo->prepare('SELECT j.*,a.client_id,a.site_id,a.group_id,a.isolated FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE j.id=? AND a.id=? AND a.tenant_id=? AND a.is_archived=0 FOR UPDATE');
    $q->execute([$jobId,$agentId,tenant_require()]); $job=$q->fetch(PDO::FETCH_ASSOC);
    if (!$job || !in_array($job['job_type'],['powershell','cmd'],true)) return (bool)$job;
    $r=tenant_query($pdo,'SELECT * FROM repair_executions WHERE job_id=? AND tenant_id=? FOR UPDATE',[$jobId,tenant_require()])->fetch(PDO::FETCH_ASSOC);
    require_once __DIR__.'/endpoint_shell_alert.php';
    $native=endpoint_shell_alert_for_job($pdo,$agentId,$jobId,true);
    if (($r && str_starts_with($r['owner_token'],'native:')) || $native!==null || $nativeAction!==null) {
        // Service polling may observe the job, but cannot cancel, claim or reroute it.
        if (!$native || $nativeAction===null || !hash_equals($native['action_id'],$nativeAction)
            || $native['state']!=='claimed' || !$r || (string)$native['execution_generation']!==(string)$r['generation']) return false;
    }
    // Unreceipted queued jobs must be reviewed after activation, never silently grandfathered.
    $ok=$r && $job['status']==='queued' && $r['refused_at']===null && $r['delivered_at']===null && $r['expires_at']>gmdate('Y-m-d H:i:s');
    if ($owner!==null && (!$r || (string)($owner['generation']??'')!==(string)$r['generation'] || !hash_equals($r['owner_token'],(string)($owner['owner_token']??'')))) return false;
    if ($ok) {
        $agent=$job; $agent['id']=$agentId;
        $ok=repair_execution_authorized($pdo,$r,$job,$agent);
        if($ok&&in_array($r['owner_kind'],['westy','automation','rollback'],true)&&!empty($r['session_id'])){
            try{repair_execution_staff_session_idle($pdo,$agentId,(int)$r['session_id'],$jobId,$nativeAction);}
            catch(RepairExecutionStaffRefused|DesktopRefused){$ok=false;}
        }
    }
    $aiReason=$ok?ai_staff_claim_check($pdo,$r):null;
    if($aiReason!==null)$ok=false;
    if (!$ok) {
        if (!$r) {
            $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=? AND status='queued'/*script_run_legacy*/"))->execute([$jobId,$agentId]);
        }
        if (!$r || $r['delivered_at']===null) {
            mp_audit_write($pdo,tenant_require(),null,$agentId,'repair_refused',
                'job='.$jobId.' reason='.($aiReason??'authority_expired_or_changed'),'',true);
        }
        if ($r && $r['delivered_at']===null) {
            if($r['refused_at']===null)ai_staff_execution_event($pdo,$r,'refused',$aiReason??'authority_expired_or_changed');
            tenant_query($pdo,'UPDATE repair_executions SET refused_at=UTC_TIMESTAMP() WHERE generation=? AND tenant_id=?',[$r['generation'],tenant_require()]);
            $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=? AND status IN ('queued','running')/*script_run_legacy*/"))->execute([$jobId,$agentId]);
        }
        return false;
    }
    if (repair_execution_background_receipt($r) && repair_execution_expired_hold($pdo, $agentId) !== null) return false;
    tenant_query($pdo,'UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE generation=? AND tenant_id=? AND delivered_at IS NULL',[$r['generation'],tenant_require()]);
    ai_staff_execution_event($pdo,$r,'delivered');
    return true;
}

/** Retain the original failure-stop policy, incorporating stricter sustained-recovery outcomes. */
function repair_execution_circuit_open(PDO $pdo, int $automationId, array $policy, int $now): bool
{
    $rows=self_healing_v2_recent_terminal_outcomes($pdo,$automationId,$policy,$now);
    foreach ($rows as &$row) {
        $state=tenant_query($pdo,'SELECT state FROM westy_repair_attempts WHERE automation_run_id=? AND tenant_id=? FOR UPDATE',
            [$row['automation_run_id'],tenant_require()])->fetchColumn();
        if (in_array($state,['failed','recurrence','undoing'],true)) $row['outcome_state']='failed';
    }
    unset($row);
    return self_healing_v2_circuit_decision($rows,$policy,$now)['open'];
}
