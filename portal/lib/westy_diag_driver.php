<?php
declare(strict_types=1);
require_once __DIR__ . '/ai.php';
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/realtime.php';
require_once __DIR__ . '/job_dispatch.php';
require_once __DIR__ . '/westy_failure.php';
require_once __DIR__ . '/westy_diag.php';
require_once __DIR__ . '/westy_workflow.php';
require_once __DIR__ . '/westy_repair.php';
require_once __DIR__ . '/westy_alert_queue.php';
require_once __DIR__ . '/endpoint_terminal_alert.php';
require_once __DIR__ . '/westy_adaptive.php';
require_once __DIR__ . '/westy_autonomy.php';
require_once __DIR__ . '/westy_untrusted.php';
require_once __DIR__ . '/westy_diag_lock.php';
require_once __DIR__ . '/westy_threat.php';
require_once __DIR__ . '/westy_crash_checks.php';
require_once __DIR__ . '/westy_memory_follow.php';

/** The answer of the planner in a threat investigation. The model names a check, and Milepost writes the script. */
function diag_threat_turn(mixed $data,array $files):array
{
    $script=null;
    if(is_array($data)&&($data['done']??null)===false&&is_string($asked=$data['probe_script']??null)){
        try{$script=westy_threat_check_compile($asked,$files);}
        catch(InvalidArgumentException){return ['ok'=>false,'error'=>'invalid threat check','turn'=>null];}
        // Its length is Milepost's own business, not one of the model.
        if($script!==null)$data['probe_script']='threat check';
    }
    $norm=westy_diag_turn_normalize($data);
    if($script!==null&&$norm['ok'])$norm['turn']['probe_script']=$script;
    return $norm;
}

/** The proposal of a threat investigation that Milepost doesn't allow. It is kept as a denied check, which uses up one of
 * the eight, and the case goes on. Nobody is asked: there is nothing a person could approve.
 */
function diag_threat_refuse(PDO $pdo,array $session,int $uid,array $turn,string $class,string $by,?array $review=null):void
{
    $tid=tenant_require();$sid=(int)$session['id'];
    mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$sid,$uid,$session,$turn,$class,$by,$review):void{
        $status=tenant_query($pdo,'SELECT status FROM westy_diag_sessions WHERE tenant_id=? AND id=?'.westy_stop_lock($pdo),[$tid,$sid])->fetchColumn();
        if($status!=='active')return;
        $p=westy_diag_probe_add($pdo,$sid,westy_diag_probe_count($pdo,$sid)+1,(string)$turn['hypothesis'],(string)$turn['explanation'],(string)$turn['probe_script'],$class,'pending',$review);
        if(!westy_diag_probe_decide($pdo,(int)$p['id'],$sid,'denied',$p['script_sha256']))throw new RuntimeException('Refused check could not be saved');
        westy_diag_probe_store_result($pdo,(int)$p['id'],match($by){
            'review'=>'Refused by the independent review. It never ran. Ask for another check from the list, or finish.',
            'antivirus'=>'Refused by Milepost. It never ran. The antivirus on this computer already stopped this check, so asking again would only make another alarm.',
            default=>'Refused by Milepost. It never ran. This investigation can only use the checks from the list.'});
        mp_audit_write($pdo,$tid,$uid,(int)$session['agent_id'],'assistant_diag_note','session='.$sid.' probe='.$p['id'].' refused by='.$by.' class='.$class.' sha256='.substr($p['script_sha256'],0,12),'',true);
    });
}

/** Said when a check of a threat has to wait. Its answer is booked, so the next pass goes on with the same check. */
const DIAG_THREAT_BUSY = 'Other work is waiting or running on this computer. Nothing was sent. Westy tries the same check again in a moment.';

/** Whether other work on the computer would refuse a check of a threat now. Any other refusal is met again when the check is sent, and ends the case there. */
function diag_threat_busy(PDO $pdo,int $tid,int $agentId,int $sid):bool
{
    if(!repair_execution_required($pdo,$agentId))return false;
    try{mp_active_tenant_write($pdo,$tid,static fn()=>repair_execution_staff_session_idle($pdo,$agentId,$sid));}
    catch(RepairExecutionStaffBusy){return true;}
    catch(RepairExecutionStaffRefused){}
    return false;
}

/** Shared browser/worker continuation. A completed report is not a verified repair. */
function diag_poll_step(PDO $pdo, int $tid, int $uid, array $session, bool $queueDriver = false): ?string
{
    require_once __DIR__.'/ai_staff.php';
    return ai_staff_session_scope($pdo,$session,static fn()=>diag_poll_step_scoped($pdo,$tid,$uid,$session,$queueDriver));
}

function diag_poll_step_scoped(PDO $pdo, int $tid, int $uid, array $session, bool $queueDriver = false): ?string
{
    $sid = (int)$session['id'];
    $aid = (int)$session['agent_id'];
    $queueItem=westy_queue_item_for_session($pdo,$sid);
    if (!$queueDriver && $queueItem) return 'Open the alert queue to continue this session.';
    westy_workflow_reconcile($pdo, $session);
    $agent=diag_load_agent($pdo,$tid,$aid);
    if (($queueItem['rule_key']??null)==='native_failed_services'
        && (westy_queue_mac_services($pdo,$queueItem) || mp_agent_platform($agent?:[])!=='windows')) return null;
    $linked=westy_workflow_for_session($pdo,$sid);
    if (isset($linked['alert_id'])) {
        require_once __DIR__.'/westy_case_verdict.php';
        if (westy_case_check_rule($pdo,$linked)!==null) {
            if ($session['status']!=='active' || !$agent) return null;
            return diag_advance_scoped($pdo,$tid,$uid,$session,$agent,null);
        }
        if ($agent && $session['status']==='active' && westy_restart_signal_server($pdo,$linked,$agent))
            return diag_advance_scoped($pdo,$tid,$uid,$session,$agent,null);
    }
    if($agent&&westy_adaptive_has_stages($pdo,$sid)&&!westy_adaptive_eligible($agent,[]))
        return 'This saved update-first case needs its supported SYSTEM runtime to continue. Its original commands remain in history.';
    $adaptiveOwns=false;
    $noAction=null;
    // The update-first plan starts with Windows updates. The investigation of a threat may only look.
    $threat=westy_threat_for_session($pdo,$sid);
    if($threat===null&&$agent&&version_compare((string)($agent['agent_version']??'0'),'1.26.9','>=')
        &&endpoint_terminal_alert_target($pdo,$agent)){
        $history=westy_adaptive_history($pdo,$session);
        $workflow=westy_workflow_for_session($pdo,$sid);
        $oldRepair=$workflow?westy_repair_current_attempt($pdo,$workflow):null;
        $selectedRecipe=tenant_prepare($pdo,"SELECT a.id FROM westy_queue_approvals a JOIN westy_alert_queue_items i ON i.id=a.item_id AND i.tenant_id=a.tenant_id WHERE a.tenant_id=? AND i.tenant_id=? AND i.session_id=? AND a.kind='recipe' LIMIT 1");
        $selectedRecipe->execute([$tid,$tid,$sid]);
        if (($oldRepair['state']??null)==='failed') $noAction=westy_repair_no_action($pdo,$workflow,$oldRepair);
        $adaptiveOwns=$noAction!==null || (!$oldRepair && !$selectedRecipe->fetchColumn() && westy_adaptive_eligible($agent,$history));
    }
    $queueItem=westy_queue_item_for_session($pdo,$sid);
    if($queueItem&&westy_queue_is_automatic($pdo,$queueItem['queue_id'])&&westy_diag_probe_count($pdo,$sid)===0
        &&(!$agent||!westy_adaptive_intake_ready($pdo,$agent)))return 'The supported SYSTEM runtime is unavailable. This automatic case will wait without using the legacy repair path.';
    if ($noAction!==null && mp_active_tenant_write($pdo,$tid,static fn()=>westy_stop_fence($pdo,$session))!==null)
        return 'The case is stopped. No new command was sent.';
    // A delivered helper that changed nothing leaves the case with its existing adaptive driver.
    // A new adaptive case has one first path: fresh OS/update assessment.
    $exec=$session['status']==='active'?westy_diag_probe_executing($pdo,$sid):null;
    $job=$exec?westy_diag_job_for_probe($pdo,(int)$exec['job_id'],$aid):null;
    $notStarted=($job['status']??null)==='expired'&&repair_execution_not_started($pdo,$aid,(int)$exec['job_id']);
    if ($notStarted && isset($linked['alert_id']) && str_contains($exec['script'],'MP-CHECK-V1 ')
        && hash_equals(mp_catalog_eventlog_body(),$exec['script']) && westy_case_eventlog_probe_owned($pdo,$aid,$sid,(int)$exec['id']))
        $notStarted=false;
    if (!$notStarted&&!$adaptiveOwns&&westy_repair_step($pdo,$session)) return null;
    if (in_array($session['status'], ['done', 'aborted', 'error', 'awaiting_approval'], true)) return null;
    if (!westy_workflow_can_work($pdo,$sid,$notStarted?'westy_workflow_send':null)) return 'Waiting for the ticket handoff or a technician. No new command was sent.';
    if ($exec) {
        if (!$job) {
            westy_diag_session_close($pdo, $tid, $sid, 'error', null);
            return 'The command record is unavailable. A technician must review this session.';
        }
        if (!westy_diag_terminal_status((string)$job['status'])) return null;
        if($notStarted){
            $stop=mp_active_tenant_write($pdo,$tid,static fn()=>westy_stop_fence($pdo,$session));
            if($stop!==null)return 'The case is stopped. No retry was reserved.';
            $prior=tenant_query($pdo,"SELECT 1 FROM westy_diag_sessions s JOIN audit_log l ON l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id
                WHERE s.tenant_id=? AND s.agent_id=? AND s.id=? AND l.action='westy_start_retry' AND l.detail LIKE ? LIMIT 1",
                [$tid,$aid,$sid,'session='.$sid.' retry_probe='.$exec['id'].' first_probe=%'])->fetchColumn();
            if($prior!==false){
                westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:start_failed');
                return 'The computer did not start the reviewed command on either delivery. A technician must review the case.';
            }
            $probe=tenant_query($pdo,'SELECT p.* FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
                WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? AND p.id=? AND p.job_id=?',
                [$tid,$sid,$aid,$exec['id'],$exec['job_id']])->fetch(PDO::FETCH_ASSOC);
            if(!$agent||!$probe||!endpoint_terminal_alert_target($pdo,$agent)||!hash_equals($probe['script_sha256'],hash('sha256',$probe['script']))){
                westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:start_unacknowledged');
                return 'The computer did not start this command. A technician must review its original delivery.';
            }
            return diag_advance_scoped($pdo,$tid,$uid,$session,$agent,null,$probe);
        }
        $body = (string)($job['output'] ?? '');
        // Stored as every AI and person may read it: the planner, the reviewer and the page all take it from there.
        if (westy_threat_for_session($pdo,$sid)!==null) { require_once __DIR__.'/westy_threat_checks.php'; $body=westy_threat_answer($body,substr((string)westy_threat_check_identity((string)$exec['script']),7),(string)$exec['script']); }
        elseif (westy_crash_check_ran((string)$exec['script'])) $body=westy_crash_answer($body,(string)$exec['script']);
        elseif (westy_memory_ran((string)$exec['script'])) $body=westy_memory_answer($body);
        if (endpoint_shell_found_nothing((string)$exec['script'], (string)$job['status'], $job['exit_code'], $body)) $body = ENDPOINT_SHELL_NOTHING;
        elseif ($job['status'] !== 'done' || $job['exit_code'] === null || (int)$job['exit_code'] !== 0) {
            $body = '[job status: ' . $job['status'] . ', exit code: ' . ($job['exit_code'] ?? 'unknown') . "]\n" . $body;
        }
        if(westy_diag_probe_store_result($pdo, (int)$exec['id'], westy_diag_excerpt($body))&&$adaptiveOwns){
            $currentWorkflow=westy_workflow_for_session($pdo,$sid);
            if($currentWorkflow&&$currentWorkflow['pending_payload']===null&&$currentWorkflow['remote_state']==='working'){
                $progress=westy_adaptive_ticket_note($pdo,$session);
                if($progress!=='')westy_workflow_enqueue($pdo,$currentWorkflow,'progress',$progress);
            }
        }
    } else {
        $probes = westy_diag_probes_for($pdo, $sid);
        $last = $probes ? $probes[count($probes) - 1] : null;
        if ($last && !(in_array($last['decision'], ['auto', 'approved', 'denied'], true)
            && ($last['decision'] === 'denied' || $last['result_excerpt'] !== null))) {
            westy_diag_session_close($pdo, $tid, $sid, 'error', null);
            return 'A command handoff was interrupted. A technician must review the device history before retrying.';
        }
    }
    if ($adaptiveOwns && $workflow && $queueItem && $noAction===null && $session['status'] === 'active' && westy_repair_enabled()
        && westy_queue_session_can_dispatch($pdo, $sid)) {
        $ready=westy_adaptive_recipe_ready(westy_adaptive_history($pdo,$session,true));
        if(!$exec||$ready){
            try{
                $choices=westy_repair_choices($pdo, $workflow, recordRefusals: false);
                if (!$exec && !$choices) {
                    require_once __DIR__.'/westy_case_setup.php';
                    if (westy_case_setup_before_repair($pdo, $session, $workflow)) return null;
                }
            } catch (PDOException $e) {
                if (westy_stop_retryable_database_error($e) || automation_standing_transient_error($e)) throw $e;
                // An unreadable fix list cannot justify setup. Continue the adaptive turn.
                $choices=[];
            }
            if($ready&&$choices&&westy_repair_first($pdo,$session,$workflow,$queueItem,$choices[0]))return null;
        }
    }
    $agent = diag_load_agent($pdo, $tid, $aid);
    if (!$agent) {
        westy_diag_session_close($pdo, $tid, $sid, 'error', null);
        return 'This computer is no longer available to this session.';
    }
    return diag_advance($pdo, $tid, $uid, $session, $agent, null);
}

function diag_rate_ok(int $uid): bool
{
    $c      = ai_config();
    $limit  = (int)($c['rate_limit'] ?? 20);
    $window = max(1, (int)($c['rate_window_min'] ?? 60));
    if ($limit <= 0) return true;
    $cutoff = gmdate('Y-m-d H:i:s', time() - $window * 60);
    $st = db()->prepare(
        "SELECT COUNT(*) FROM audit_log
          WHERE user_id = ? AND action IN ('ai_generate','ai_analyze','assistant_chat','assistant_diag') AND created_at >= ?"
    );
    $st->execute([$uid, $cutoff]);
    return (int)$st->fetchColumn() < $limit;
}

/**
 * Tenant-scoped agent fetch. agents carries its own tenant_id and is deliberately OUTSIDE the
 * seam registry (it inherits tenancy, T-0 §3.1 — the same raw-with-explicit-predicate pattern as
 * assistant_chat.php's device inventory).
 */
function diag_load_agent(PDO $pdo, int $tid, int $agentId): ?array
{
    $st = $pdo->prepare(
        'SELECT id, hostname, display_name, os_name, os_version, agent_version, last_user, capabilities_json
           FROM agents WHERE id = ? AND tenant_id = ? AND is_archived = 0'
    );
    $st->execute([$agentId, $tid]);
    $row = $st->fetch();
    if (is_array($row)) {
        // Inventory inherits the agent identity proven above; never query it for an unscoped ID.
        $inventory = $pdo->prepare('SELECT data_json, updated_at FROM inventory WHERE agent_id = ?');
        $inventory->execute([$agentId]);
        $sample = $inventory->fetch();
        $data = is_array($sample) ? json_decode((string)$sample['data_json'], true) : null;
        $row['computer_time'] = mp_computer_clock_projection(
            is_array($data) ? ($data['computer_clock'] ?? null) : null,
            is_array($sample) ? $sample['updated_at'] : null, time());
    }
    return is_array($row) ? $row : null;
}

/** Bounded recent-alert grounding, only while the computer belongs to this tenant: an old session can outlive that. A failure degrades to none, never to another tenant's rows. */
function diag_agent_alerts(PDO $pdo, int $agentId): array
{
    try {
        $st = $pdo->prepare(
            'SELECT l.severity, l.status, l.rule_key, l.message, l.opened_at
               FROM alerts l JOIN agents a ON a.id = l.agent_id WHERE l.agent_id = ? AND a.tenant_id = ? ORDER BY l.opened_at DESC LIMIT 10'
        );
        $st->execute([$agentId, tenant_require()]);
        return $st->fetchAll();
    } catch (Throwable $e) {
        return [];   // grounding degrades to the problem statement alone — the model never invents device facts
    }
}

/** Re-read staff authority after a remote ownership check or provider response. */
function diag_workflow_actor_allowed(PDO $pdo, int $tid, int $uid): bool
{
    $actor = tenant_prepare($pdo, "SELECT id FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role IN ('admin','tech')");
    $actor->execute([$uid, $tid]);
    return (bool)$actor->fetchColumn() && ai_enabled()
        && !empty(ai_assistant_gate((string)(ai_assistant_approval_state()['state'] ?? ''))['ok']);
}

/** Remote work must not reuse a stopped session or a changed computer. */
function diag_session_matches_state(PDO $pdo, int $tid, int $sid, int $agentId, string $state): bool
{
    $current = westy_diag_session_get($pdo, $tid, $sid);
    return $current !== null && ($current['status'] ?? '') === $state
        && (int)($current['agent_id'] ?? 0) === $agentId;
}

function diag_session_still_active(PDO $pdo, int $tid, int $sid, int $agentId): bool
{
    return diag_session_matches_state($pdo, $tid, $sid, $agentId, 'active');
}

/** The audit belongs to this session and device. Exact detail also distinguishes adjacent session IDs. */
function westy_diag_infra_retry_at(PDO $pdo,int $sid,int $aid):?string
{
    $at=tenant_query($pdo,"SELECT l.created_at FROM westy_diag_sessions s JOIN audit_log l ON l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id
        WHERE s.tenant_id=? AND s.agent_id=? AND s.id=? AND l.action='westy_infra_retry' AND l.detail IN (?,?) LIMIT 1",
        [tenant_require(),$aid,$sid,'session='.$sid.' kind=provider n=1','session='.$sid.' kind=malformed n=1'])->fetchColumn();
    return $at===false?null:(string)$at;
}

/** Fence even during backoff. An L1 role Stop holds the case for Resume. */
function westy_diag_infra_retry_status(PDO $pdo,array $s,string $at):?string
{
    $tid=tenant_require();
    try{
        $stop=mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$s):?string{
            $stop=westy_stop_fence($pdo,$s);
            if($stop!==null&&!in_array($stop,['stop_unavailable','role_stopped'],true))westy_diag_session_close($pdo,$tid,(int)$s['id'],'aborted',null,'escalation:stopped');
            return $stop;
        });
    }catch(PDOException $e){if(!westy_stop_retryable_database_error($e))throw $e;$stop='stop_unavailable';}
    if($stop!==null)return $stop;
    $stamp=strtotime($at.' UTC');
    return $stamp===false||time()-$stamp<60?'backoff':null;
}

function westy_diag_infra_retry_wait(PDO $pdo,array $s,string $at):?string
{
    return match(westy_diag_infra_retry_status($pdo,$s,$at)){
        null=>null,'backoff'=>'Waiting one minute before retrying the provider.',
        'stop_unavailable'=>'Waiting to verify the Stop controls before retrying.',
        'role_stopped'=>'Waiting for the L1 role to resume before retrying.',
        default=>'The case was stopped before Westy retried.',
    };
}

function westy_diag_provider_failure(PDO $pdo,array $s,int $uid,bool $automatic,string $kind):?string
{
    $tid=tenant_require();$sid=(int)$s['id'];$aid=(int)$s['agent_id'];
    if(!$automatic){westy_diag_session_close($pdo,$tid,$sid,'error',null);return null;}
    return mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$sid,$aid,$uid,$kind):?string{
        if(!diag_session_still_active($pdo,$tid,$sid,$aid))return null;
        if(westy_diag_infra_retry_at($pdo,$sid,$aid)!==null){
            westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:provider_failed');
            return null;
        }
        mp_audit_write($pdo,$tid,$uid,$aid,'westy_infra_retry','session='.$sid.' kind='.$kind.' n=1','',true);
        return 'Westy will retry this case after one minute.';
    });
}

/** The last turn of a case that has used its checks. */
const WESTY_DIAG_FINAL_NOTE = 'ADAPTIVE DIAGNOSIS BUDGET EXHAUSTED (8 of 8). Do NOT propose another probe — respond done=true with your best final report from the evidence already gathered.';

/** Why the answer at this step of the case could not be used, or null. The number of checks so far names the step. */
function westy_diag_correction(PDO $pdo,int $sid,int $aid,int $step):?string
{
    $mark='session='.$sid.' step='.$step.' reason=';
    $detail=tenant_query($pdo,"SELECT l.detail FROM westy_diag_sessions s JOIN audit_log l ON l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id
        WHERE s.tenant_id=? AND s.agent_id=? AND s.id=? AND l.action='westy_answer_correction' AND l.detail LIKE ? LIMIT 1",
        [tenant_require(),$aid,$sid,$mark.'%'])->fetchColumn();
    return $detail===false?null:substr((string)$detail,strlen($mark));
}

/** Saves the reason before another turn is asked for, so one step never gets more than one corrected try. */
function westy_diag_correction_save(PDO $pdo,int $sid,int $aid,int $uid,int $step,string $reason):bool
{
    $tid=tenant_require();
    return mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$sid,$aid,$uid,$step,$reason):bool{
        if(!diag_session_still_active($pdo,$tid,$sid,$aid))return false;
        mp_audit_write($pdo,$tid,$uid,$aid,'westy_answer_correction','session='.$sid.' step='.$step.' reason='.$reason,'',true);
        return true;
    });
}

function diag_advance(PDO $pdo, int $tid, int $uid, array $session, array $agentRow, ?string $note): ?string
{
    require_once __DIR__.'/ai_staff.php';
    return ai_staff_session_scope($pdo,$session,static fn()=>diag_advance_scoped($pdo,$tid,$uid,$session,$agentRow,$note));
}

function diag_advance_scoped(PDO $pdo, int $tid, int $uid, array $session, array $agentRow, ?string $note,?array $retry=null): ?string
{
    $sid     = (int)$session['id'];
    $agentId = (int)$session['agent_id'];
    $workflow = westy_workflow_for_session($pdo, $sid);
    // The native case has a single queue-owned polling entry. It never reaches a planner or shell.
    $item=westy_queue_item_for_session($pdo,$sid);
    if (($item['rule_key']??null)==='native_failed_services'
        && (westy_queue_mac_services($pdo,$item) || mp_agent_platform($agentRow)!=='windows')) return null;
    $rule=null;
    if (isset($workflow['alert_id'])) {
        require_once __DIR__.'/westy_case_verdict.php';
        $rule=westy_case_check_rule($pdo,$workflow,$record);
        // Known servers use the existing person handoff without reserving a workstation probe.
        if ($rule===null && westy_restart_signal_server($pdo,$workflow,$agentRow)) $rule='script_signal';
    }
    // A recorded undo has its own ownership, Stop and cleared-alert checks at reservation and delivery.
    if ($rule!==null && (westy_repair_current_attempt($pdo,$workflow)['state']??null)==='undoing') {
        westy_repair_step($pdo,$session);
        return null;
    }
    $threat=westy_threat_for_session($pdo,$sid);
    if($threat!==null&&!westy_threat_running($pdo,$threat))return 'This investigation has ended. No new command was sent.';
    // A registered check owns its case through disposition. Only a planner turn can consume a provider retry.
    $canRetryProvider=$threat!==null || ($rule===null && $item!==null && westy_queue_is_automatic($pdo,$item['queue_id']));
    $retryAt=$canRetryProvider?westy_diag_infra_retry_at($pdo,$sid,$agentId):null;
    if($retryAt!==null&&($wait=westy_diag_infra_retry_wait($pdo,$session,$retryAt))!==null)return $wait;
    if(!westy_policy_allows($pdo,'diagnostics'))return 'Computer checks are disabled in your Westy settings. No new command was sent.';
    if (!westy_queue_session_can_dispatch($pdo,$sid)) {
        // A cleared alert can settle an already delivered healthy check. This branch never dispatches work.
        if ($rule!==null && $session['status']==='active' && !mp_os_name_is_server((string)$agentRow['os_name'])
            && westy_queue_session_can_dispatch($pdo,$sid,true,true)) {
            $record=westy_case_check_record($pdo,$workflow,$rule);
            if ($record && !$record['pending'] && ($verdict=westy_case_verdict($rule,$record['parsed'],$record['context']))['verdict']==='seen_no_action'
                && westy_workflow_can_work($pdo,$sid)
                && westy_case_close_no_action($pdo,$session,$workflow,$verdict['reason'],$record['evidence'])) return null;
        }
        if ($rule===null && isset($workflow['alert_id'])) {
            require_once __DIR__.'/westy_self_recovery.php';
            if (westy_self_recovery_release($pdo,$session,$workflow)) return null;
        }
        return 'The alert queue is paused, reserved, or needs a technician. No new command was sent.';
    }
    // A staff-started diagnostic needs the same native review and execution
    // path whether or not it originated from an alert ticket. Saved pending
    // proposals retain their original review/route; this selects new turns only.
    $terminal=endpoint_terminal_alert_target($pdo,$agentRow);
    $knownServer=$rule!==null && mp_os_name_is_server((string)$agentRow['os_name']);
    if (!$knownServer && $terminal && !endpoint_terminal_alert_presence($pdo,$agentId)
        && ($rule===null || !westy_case_check_can_finish_offline($pdo,$workflow,$rule))) return 'The SYSTEM runtime is offline or unavailable. No command was sent; the saved session can continue when it reconnects.';
    $retrySender=$retry!==null?'westy_workflow_send':null;
    if ($workflow && !westy_workflow_can_work($pdo,$sid,$retrySender)) return 'Ticket handoff is pending or a technician has taken over. No new command was sent.';
    $check=null;
    if ($rule!==null) {
        if ($session['status']!=='active') return null;
        if (westy_repair_current_attempt($pdo,$workflow)!==null) { westy_repair_step($pdo,$session); return null; }
        $record??=westy_case_check_record($pdo,$workflow,$rule);
        $entry=westy_case_verdict_checks()[$rule];
        if ($knownServer) $reason='not_workstation';
        elseif ($record!==null) {
            if ($record['pending']) return null;
            $parsed=$record['parsed'];
            $verdict=westy_case_verdict($rule,$parsed,$record['context']);
            $excerpt=$parsed['state']==='captured'?'MP-CHECK-V1 '.$parsed['json']:westy_case_verdict_sentence('unreadable',$entry['kind']);
            if ($record['sentences']!=='') $excerpt.="\n".$record['sentences'];
            westy_diag_probe_store_result($pdo,$record['probe_id'],$excerpt);
            if ($verdict['verdict']==='seen_no_action') {
                westy_case_finish_seen($pdo,$session,$workflow,$verdict['reason'],$record['evidence']);
                return null;
            } elseif ($verdict['verdict']==='repair' && !westy_case_recent_repair($pdo,$agentId,$rule)) {
                if (westy_repair_step($pdo,$session)) return null;
                $reason='repair_unavailable';
            } else $reason=$verdict['verdict']==='repair'?'repair_repeated':$verdict['reason'];
        } elseif (!$terminal || !repair_execution_required($pdo,$agentId) || $retry!==null || westy_diag_probe_count($pdo,$sid)!==0) {
            $reason='unreadable';
        } else {
            $check=$entry['check'];
            $eventlog=$entry['kind']==='eventlog_services';
            $restartSignal=$entry['kind']==='restart_signal';
            $adaptive=['turn'=>['done'=>false,'report'=>null,'hypothesis'=>$restartSignal?'Check which Windows restart indicators are present.':($eventlog?'Check whether the System errors are explained by known service failures.':'Check the current service state and startup policy.'),
                'explanation'=>$restartSignal?'Read the pending restart indicators, workstation type and uptime.':($eventlog?'Count recent System errors and read the current service states.':'Read the service state, startup type, workstation type and management policy.'),
                'probe_script'=>mp_catalog_case_check_bodies()[$check]]];
        }
        if (isset($reason)) {
            westy_case_escalate_check($pdo,$session,$workflow,$reason);
            return null;
        }
    }
    if ($check===null) {
        $adaptive=$terminal&&$retry===null&&$threat===null?westy_adaptive_plan($pdo,$session,$agentRow):null;
        if ($adaptive!==null && $workflow && ($saved=westy_repair_current_attempt($pdo,$workflow))
            && ($reason=westy_repair_no_action($pdo,$workflow,$saved))!==null) {
            $adaptive=westy_adaptive_after_helper($adaptive,westy_repair_no_action_sentence($reason));
        }
    }
    if($retry!==null){
        try{$original=endpoint_terminal_alert_probe($pdo,$session,$retry);}
        catch(DesktopRefused){$original=null;}
        if(!$terminal||!$original){
            westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:start_unacknowledged');
            return 'The computer did not start the command and its saved review no longer matches this case.';
        }
        $adaptive=['stage'=>$original['stage']??null,'turn'=>['done'=>false,'report'=>null,'probe_script'=>$retry['script'],
            'hypothesis'=>$retry['hypothesis'],'explanation'=>$retry['explanation']]];
    }
    if(isset($adaptive['waiting']))return $adaptive['waiting'];
    $instructions=[];
    // Tell the model what westy_autonomy_effective() will enforce, so it does not spend the case
    // proposing changes that can only be parked. If the alert link cannot be read, say nothing:
    // the ceiling still applies there, and this line is guidance, not the control.
    try {
        if(westy_autonomy_session_diagnose_only($pdo,$session)){
            require_once __DIR__.'/westy_routes.php';
            $instructions[]=WESTY_DIAGNOSE_ONLY_INSTRUCTION;
        }
    } catch (Throwable $e) {
        if(westy_stop_retryable_database_error($e)||$e instanceof TenantScopeMissing||$e instanceof TenantNotScoped)throw $e;
    }
    if(is_file(__DIR__.'/westy_cleanup_stop.php')){
        require_once __DIR__.'/westy_cleanup_stop.php';
        if(mp_cleanup_stopped($pdo,$agentId))$instructions[]='The owner stopped disk cleanup, deletion, component-store and cache reclaim on this computer. Do not propose or run those actions. Other authorized diagnostics and repairs remain available. This instruction survives a new ticket.';
    }

    // An investigation of a threat has its own checks and no others (westy_autonomy_effective).
    if ($threat===null&&($terminal||$workflow||westy_policy_read($pdo)!==null)) {
        $instructions[]='Reviewed diagnostic scripts (use exact bytes for automatic checks): '.json_encode(westy_workflow_checks(),JSON_UNESCAPED_SLASHES);
        $instructions[]='You may put a JSON-encoded pipeline array in probe_script: each stage has command and parameters; each parameter has name and values (literal string array; switches use []). One source followed by up to five filters/sorts/projections. No arbitrary expressions. The server compiles and validates it. Values must be plain printable ASCII, at most 200 characters each; a count is 1 to 100; properties are plain names. For a name with other characters, send an ordinary script instead; a technician approves it. Catalog: '.json_encode(endpoint_shell_catalog(),JSON_UNESCAPED_SLASHES);
        $instructions[]=westy_crash_instruction();
        $memory=westy_memory_state($pdo,$agentId);
        if($memory!==null)$instructions[]=westy_memory_instruction($memory);
    }
    // Server-written planner guidance is an instruction; the device facts beside it stay data.
    foreach($adaptive['instructions']??[] as $line)$instructions[]=$line;
    $case=[];$corrected=false;
    if($threat!==null){
        require_once __DIR__.'/westy_threat_checks.php';
        require_once __DIR__.'/westy_threat_report.php';
        $case=json_decode((string)$threat['threat'],true,8,JSON_THROW_ON_ERROR);
        foreach(westy_threat_instructions() as $line)$instructions[]=$line;
    }
    $aiSelection = ai_resolve_selection([]);
    // In a threat investigation every planner call is booked together with its answer (westy_threat_book), and a pass goes on
    // from what is booked. So an answer that was paid for is used, and counted once, whatever ended the pass before.
    $asked=false;$booked=$threat===null||$retry!==null||$note!==null?null:westy_threat_booked($pdo,$sid);
    if($booked!==null)[$corrected,$note]=[$booked['corrected'],$booked['note']];
    // Only calls of an AI are counted for the budget. In a threat investigation the steps between them have their own name.
    $step=$threat===null?'assistant_diag':'assistant_diag_note';
    $checksSpent=static fn():bool=>!isset($adaptive['turn'])&&westy_diag_cap_reached($adaptive['reasoning_count']??westy_diag_probe_count($pdo,$sid,true));
    for ($attempt = $booked['attempt'] ?? 0; $attempt < 2; $attempt++) {
        if (!diag_session_still_active($pdo, $tid, $sid, $agentId)) {
            return 'This diagnostic session stopped or changed. No new command was sent.';
        }
        // The budget check rides each attempt (the forced final turn is a real provider call too).
        // A refused check leaves the session OPEN and untouched — a later poll resumes it.
        if (!diag_rate_ok($uid)) {
            return 'Westy reached the assistant rate limit. The session will resume after the budget resets.';
        }
        // Between two turns someone can stop Westy or his time can run out. Then the threat goes to no provider.
        if ($threat!==null && $asked && microtime(true)>=($session['ai_until']??INF)) return 'The next turn waits for the next minute. Nothing was sent.';
        if ($threat!==null && !westy_threat_may_ask($pdo,$sid,$uid)) return 'Westy may not work on this threat at the moment. Nothing was sent.';

        $norm=null;
        if($attempt===0&&isset($adaptive['turn'])){
            $r=['ok'=>true,'data'=>$adaptive['turn']];
        }elseif(isset($booked['turn'])){
            // It was read when it was booked, and the script in it is Milepost's.
            $r=['ok'=>true];$norm=['ok'=>true,'error'=>null,'turn'=>$booked['turn']];
            $booked=null;
        }else{
            $cases = [];
            // Older cases and alerts can quote what a command or a service is called, so a threat goes without them.
            $recall = $threat!==null ? '' : static function (int $bytes) use ($pdo,$session,&$cases): string {
                $result = westy_case_recall($pdo, $session, $bytes);
                $cases = $result['cases'];
                return $result['context'];
            };
            $device = westy_diag_device_context($agentRow, $threat!==null ? null : ($attempt === 0 ? diag_agent_alerts($pdo,$agentId) : []));
            require_once __DIR__.'/westy_alert_guides.php';
            $guide = westy_alert_guides_for_session($pdo,$session);
            $guideBlock = $guides = '';
            if ($guide['instruction'] !== null) {
                $guides = static function (int $bytes) use ($guide,&$guideBlock): string {
                    return $guideBlock = westy_alert_guide_block($guide['rule'],$bytes);
                };
            }
            $told=$note;
            if($threat===null){
                $answerStep=westy_diag_probe_count($pdo,$sid);
                $correction=westy_diag_correction($pdo,$sid,$agentId,$answerStep);
                // With no checks left, the corrected try is the final report.
                if($correction!==null&&$attempt===0&&$checksSpent()){$attempt=1;$note=WESTY_DIAG_FINAL_NOTE;}
                if($correction!==null)$told=trim(($note??'')."\nYour last answer could not be used, so nothing ran: ".$correction.'. Send a corrected answer.');
            }
            $turn = westy_autonomy_actor_turn($session, westy_diag_probes_for($pdo,$sid), $device, $told,
                $instructions, $recall, $adaptive['context'] ?? '', $guides, $guide['instruction'], $case);
            if($cases)audit($uid,$agentId,'assistant_diag_recall','session='.$sid.' cases='.json_encode(
                array_map(static fn(array $case):array=>['id'=>$case['case_id'],'sha256'=>$case['case_sha256']],$cases),JSON_THROW_ON_ERROR));
            $prompt=$terminal?WESTY_TERMINAL_ALERT_PROMPT:($workflow?WESTY_WORKFLOW_PROMPT:westy_diag_system_prompt());
            if($adaptive)$prompt.="\n".WESTY_ADAPTIVE_PROMPT;
            if($retryAt!==null&&($wait=westy_diag_infra_retry_wait($pdo,$session,$retryAt))!==null)return $wait;
            if ($guideBlock !== '') audit($uid,$agentId,'assistant_diag_guides','session='.$sid
                .' guides='.implode(',',westy_alert_guide_ids($guideBlock)).' catalog='.help_catalog_index('staff')['version']);
            $r = ai_staff_complete($pdo,'planner',$prompt,$turn,westy_diag_schema(),$aiSelection);
            $asked=true;
            if($threat!==null&&!isset($r['ai_staff_refusal'])){
                $norm=empty($r['ok'])?null:diag_threat_turn($r['data']??null,$case['files']??[]);
                $again=$norm!==null&&!$norm['ok']&&!$corrected;
                if($again){
                    $corrected=true;
                    $note=trim(($note??'')."\nYour last answer was not usable, so nothing ran. Ask for exactly one check in the given form, with only the allowed keys and for \"file\" the id of an entry whose path can be checked, or finish with done=true and the report.");
                }
                westy_threat_book($pdo,$sid,$uid,$agentId,$norm===null?'no answer':($norm['ok']?'answer':'unusable answer'),
                    $again||$norm===null||$norm['ok']?['attempt'=>$attempt,'corrected'=>$corrected,'note'=>$note,'turn'=>$norm['turn']??null]:null);
                if($again){$attempt--;continue;}
            }
        }
        if (!westy_queue_session_can_dispatch($pdo,$sid)) return 'The queue stopped or changed while Westy was responding. No command was sent.';
        if (!diag_session_still_active($pdo, $tid, $sid, $agentId)) {
            return 'This diagnostic session stopped or changed while Westy was responding. The response was discarded.';
        }
        if (empty($r['ok'])) {
            if(isset($r['ai_staff_refusal'])){
                if($retryAt!==null&&$r['ai_staff_refusal']==='role_stopped')return westy_diag_infra_retry_wait($pdo,$session,$retryAt);
                $cause=in_array($r['ai_staff_refusal'],['role_stopped','staff_stopped'],true)?'escalation:stopped':'escalation:ai_hold';
                westy_diag_session_close($pdo,$tid,$sid,'error',null,$cause);
                audit($uid,$agentId,'ai_staff_hold','session='.$sid.' reason='.$r['ai_staff_refusal']);
                return 'AI staff work is on hold ('.$r['ai_staff_refusal'].'). A technician must review this case.';
            }
            // The provider-authored reason is operator evidence only (scrubbed, length-bounded);
            // the browser gets the same generic sentence chat uses.
            // A provider can repeat what it was sent, and an attacker may have written the threat.
            $why = $threat !== null ? 'Provider call failed.' : mp_westy_failure_scrub_detail(trim((string)($r['error'] ?? '')) !== '' ? (string)$r['error'] : 'Provider call failed.');
            $wait=westy_diag_provider_failure($pdo,$session,$uid,$canRetryProvider,'provider');
            audit($uid, $agentId, $step, 'session=' . $sid . ' error: ' . mb_substr($why, 0, 300));
            if($wait!==null)return $wait;
            return 'Westy is unavailable right now — the session was closed. Start a new one in a minute.';
        }
        $norm ??= $threat !== null ? diag_threat_turn($r['data'] ?? null, $case['files'] ?? []) : westy_diag_turn_normalize($r['data'] ?? null);
        if($threat===null&&!empty($norm['ok'])&&westy_memory_identity((string)$norm['turn']['probe_script'])==='schedule'){
            if(westy_memory_state($pdo,$agentId)===null)$norm=['ok'=>false,'error'=>'the memory test is not available here','turn'=>null];
            elseif(westy_memory_open($pdo,$agentId)!==null)$norm=['ok'=>false,'error'=>'this computer already has a memory test that has not ended, so use another check or finish the report','turn'=>null];
            // The person who approves it reads what Milepost knows about it, not what the model thinks it does.
            else $norm['turn']['explanation']=WESTY_MEMORY_CARD;
        }
        if (empty($norm['ok'])) {
            // The next turn is told what was wrong. A person's own case goes on with the next check-in; an automatic one waits its minute.
            $again=$threat===null&&$asked&&$correction===null
                &&westy_diag_correction_save($pdo,$sid,$agentId,$uid,$answerStep,(string)$norm['error']);
            $wait=$again&&!$canRetryProvider?'Westy is correcting its last answer. Nothing was sent.'
                :westy_diag_provider_failure($pdo,$session,$uid,$canRetryProvider,'malformed');
            audit($uid, $agentId, $step, 'session=' . $sid . ' error: malformed turn (' . mb_substr((string)$norm['error'], 0, 300) . ')');
            if($wait!==null)return $wait;
            return 'Westy returned something unusable — the session was closed rather than guess. Start a new one.';
        }
        $t = $norm['turn'];
        if ($threat===null && $check===null && str_contains((string)$t['probe_script'],'MP-CHECK-V1 ') && hash_equals(mp_catalog_eventlog_body(),(string)$t['probe_script'])) {
            $message='The proposed command was refused. A technician must review the task.';
            if ($workflow) westy_case_escalate_check($pdo,$session,$workflow,'gate_refused',$message);
            else westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:gate_refused');
            return $message;
        }

        if (!empty($t['done'])) {
            if($workflow&&is_file(__DIR__.'/westy_hardware.php')){
                require_once __DIR__.'/westy_hardware.php';
                mp_hw_session_conclusion($pdo,$session);
            }
            westy_diag_session_close($pdo, $tid, $sid, 'done', (string)$t['report']);
            audit($uid, $agentId, $step, 'session=' . $sid . ' done probes=' . westy_diag_probe_count($pdo, $sid)
                . ' report_len=' . mb_strlen((string)$t['report']));
            return null;
        }

        $count = westy_diag_probe_count($pdo, $sid);
        if($retry!==null&&westy_diag_cap_reached(westy_diag_probe_count($pdo,$sid,true))
            &&!in_array($adaptive['stage']['name']??null,['assess','recheck_updates','install_updates'],true)){
            westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:start_unacknowledged');
            return 'The command did not start and the case has reached its diagnostic limit.';
        }
        if ($checksSpent()) {
            if ($attempt === 1) {
                // The forced final turn ALSO proposed a probe — the loop is over, honestly.
                westy_diag_session_close($pdo, $tid, $sid, 'error', null);
                audit($uid, $agentId, $step, 'session=' . $sid . ' error: probe budget exhausted without a final report');
                return 'Westy did not settle on a root cause within the 8-probe limit. The transcript stays above; a human can take it from here.';
            }
            $note = WESTY_DIAG_FINAL_NOTE;
            continue;
        }

        // §4 step 3/4: classify, then gate against the FRESH level (never the session snapshot).
        $cls   = westy_probe_classify((string)$t['probe_script']);
        $class = (string)($cls['class'] ?? 'unknown');
        if ($check!==null) {
            require_once __DIR__.'/script_catalog_pins.php';
            if (!hash_equals(MP_SCRIPT_CATALOG_PINS[$check],hash('sha256',(string)$t['probe_script']))) {
                westy_case_escalate_check($pdo,$session,$workflow,'unreadable');
                return null;
            }
            $class='read_only';
        } elseif (endpoint_shell_script_plan((string)$t['probe_script'])!==null||westy_crash_check_identity((string)$t['probe_script'])!==null) $class='read_only';
        elseif (westy_memory_identity((string)$t['probe_script'])==='schedule') $class='mutating';
        if (!in_array($class, ['read_only', 'mutating', 'unknown'], true)) $class = 'unknown';   // fail closed
        $seq   = $count + 1;
        // Decided here, before a reviewer or a person sees it. The gate, the reservation and the delivery decide it again.
        if ($threat!==null && $retry===null) {
            $by=westy_threat_check_identity((string)$t['probe_script'])===null?'server'
                :(westy_threat_check_blocked((string)$t['probe_script'],westy_diag_probes_for($pdo,$sid))?'antivirus':null);
            if($by!==null){diag_threat_refuse($pdo,$session,$uid,$t,$class,$by);return null;}
        }
        // What is left was written by Milepost and only reads. The approval card must not call it a change.
        if($threat!==null&&$retry===null)$class='read_only';
        // Asked before the reviewer, so that waiting costs no AI call.
        if($threat!==null&&diag_threat_busy($pdo,$tid,$agentId,$sid))return DIAG_THREAT_BUSY;
        // A provider request can take seconds. Recheck current ticket ownership after it returns.
        if ($workflow && !westy_workflow_can_work($pdo,$sid,$retrySender)) {
            return 'Ticket ownership changed or could not be verified. The proposed command was not sent.';
        }
        if (!diag_session_still_active($pdo, $tid, $sid, $agentId)) {
            return 'This diagnostic session stopped or changed while ticket ownership was checked. No new command was sent.';
        }
        if (($workflow || $terminal) && !diag_workflow_actor_allowed($pdo, $tid, $uid)) {
            return 'The staff account or assistant approval changed. No command was sent.';
        }
        $level = westy_autonomy_level($pdo, $session);

        if(!westy_policy_allows($pdo,'diagnostics'))return 'Computer checks were disabled while Westy was responding. No new command was sent.';
        $terminalReview=null;$retryProof=null;
        if($terminal){
            $rated=diag_rate_ok($uid);
            // The answer is booked, and the next minute goes on from it.
            if($threat!==null&&$asked&&microtime(true)>=($session['ai_until']??INF))return 'The review waits for the next minute. No command was sent.';
            if(!$rated)return 'Westy reached the assistant rate limit. The session will resume after the budget resets.';
            $history=westy_diag_probes_for($pdo,$sid);
            $evidence=array_slice($history,-2);
            $earlier=[];
            foreach(array_reverse($history) as $prior){
                if(!isset($prior['script'])||!in_array($prior['decision']??null,['auto','approved'],true))continue;
                $earlier[]=$prior['script'];
            }
            $stage=$adaptive['stage']??null;
            if($check===null&&$retry===null&&$adaptive!==null&&$stage===null)$stage=westy_adaptive_stage($class==='read_only'?'diagnose':'repair',60,
                json_encode(array_map(static fn(array $p):array=>['id'=>$p['id'],'result'=>$p['result_excerpt']],$evidence),JSON_THROW_ON_ERROR));
            if($retryAt!==null&&($wait=westy_diag_infra_retry_wait($pdo,$session,$retryAt))!==null)return $wait;
            // The reviewer is an AI too, and the planner may have taken a minute.
            if($threat!==null&&!westy_threat_may_ask($pdo,$sid,$uid))return 'Westy may not work on this threat at the moment. No command was sent.';
            $terminalReview=endpoint_terminal_alert_review($pdo,$session,(string)$t['probe_script'],(string)$t['explanation'],
                array_map(static fn(array $p):array=>['script_sha256'=>$p['script_sha256'],'result'=>mb_strcut($p['result_excerpt']??'',0,6000,'UTF-8')],$evidence),null,$stage,$reviewerAudit,$earlier);
            $asked=true;
            // A role Stop at spend reservation means the reviewer was never called. A real verdict still applies.
            if($retryAt!==null&&($terminalReview['review']['review_available']??null)===false&&$terminalReview['review']['reason']==='role_stopped')
                return westy_diag_infra_retry_wait($pdo,$session,$retryAt);
            audit($uid,$agentId,'assistant_diag','session='.$sid.' independent_review='.$terminalReview['review']['decision'].' sha256='.$terminalReview['review']['review_sha256'].' '.($reviewerAudit??'reviewer=unavailable')
                .(isset($terminalReview['review']['power'])?' power='.$terminalReview['review']['power']['answer']:''));
            $reviewSession=westy_diag_session_get($pdo,$tid,$sid);
            // A retry obtains its live receipt here, before either a review disposition or a locked reservation.
            if(!$reviewSession||!diag_session_still_active($pdo,$tid,$sid,$agentId)||!westy_queue_session_can_dispatch($pdo,$sid)
                ||($workflow&&!westy_workflow_can_work($pdo,$sid,$retrySender,$retryProof))||!diag_workflow_actor_allowed($pdo,$tid,$uid)
                ||!hash_equals($terminalReview['policy_sha256'],endpoint_terminal_alert_policy($pdo,$reviewSession)))return 'Task authority changed during review. No command was sent.';
            if($terminalReview['review']['decision']==='refuse'){
                $reason=$terminalReview['review']['reason'];
                if(in_array($reason,['ai_cap_case','ai_cap_client','ai_cap_tenant','ai_spend_unavailable','ai_rate_limit_required','role_stopped','staff_stopped'],true)){
                    audit($uid,$agentId,'ai_staff_hold','session='.$sid.' reviewer reason='.$reason);
                    westy_diag_session_close($pdo,$tid,$sid,'error',null,in_array($reason,['role_stopped','staff_stopped'],true)?'escalation:stopped':'escalation:ai_hold');
                    return 'AI staff work is on hold ('.$reason.'). A technician must review this case.';
                }
                if($threat!==null&&$retry===null){diag_threat_refuse($pdo,$session,$uid,$t,$class,'review',$terminalReview);return null;}
                westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:review_refused');
                return 'The proposed command was refused by the independent review. A technician must review the task.';
            }
        }
        $gate=westy_autonomy_gate($pdo,$session,(string)$t['probe_script'],$terminalReview,$terminal,$refusal,$effectiveLevel,$cardReason);
        if($gate==='refuse'){
            mp_audit_write($pdo,$tid,$uid,$agentId,'westy_gate_refused','session='.$sid.' class='.$refusal['class']
                .' level='.$refusal['level'].' reason='.$refusal['reason'],null,true);
            westy_diag_session_close($pdo,$tid,$sid,'error',null,'escalation:'.$refusal['reason']);
            return 'The proposed command was refused. A technician must review the task.';
        }
        // An older Agent has no independent review, so a person decides about every check of a threat there.
        if($threat!==null&&!$terminal&&$gate==='run')$gate='prompt';
        if($retry!==null&&($retry['decision']==='approved'||westy_autonomy_identity($retry['script'],$terminalReview['stage']??null)===null))$gate='prompt';
        $save=static function()use($pdo,$tid,$uid,$agentId,$sid,$retry,$gate,$seq,$t,$class,$level,$effectiveLevel,$cardReason,$terminalReview,$check,$step):?string{
            if ($check!==null) {
                $current=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND agent_id=? AND id=? FOR UPDATE',[$tid,$agentId,$sid])->fetch(PDO::FETCH_ASSOC);
                if (!$current || $current['status']!=='active' || (int)$current['user_id']!==$uid || westy_stop_fence($pdo,$current)!==null
                    || !diag_workflow_actor_allowed($pdo,$tid,$uid) || !westy_queue_session_can_dispatch($pdo,$sid)
                    || westy_diag_probe_count($pdo,$sid)!==0) return null;
            }
            if($retry!==null){
                // A second worker may have reviewed the same delivery. Only the current, still
                // unconsumed probe can create its successor. The result marker, audit and new
                // reservation (or exact approval card) commit in the same tenant transaction.
                $current=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND agent_id=? AND id=? FOR UPDATE',[$tid,$agentId,$sid])->fetch(PDO::FETCH_ASSOC);
                if(!$current||$current['status']!=='active'||(int)$current['user_id']!==$uid||westy_stop_fence($pdo,$current)!==null
                    ||!diag_workflow_actor_allowed($pdo,$tid,$uid)||!westy_queue_session_can_dispatch($pdo,$sid)||!westy_workflow_can_work($pdo,$sid))return 'Case authority changed before the retry.';
                $latest=tenant_query($pdo,'SELECT p.* FROM westy_diag_probes p JOIN westy_diag_sessions s ON s.id=p.session_id
                    WHERE s.tenant_id=? AND s.id=? ORDER BY p.seq DESC,p.id DESC LIMIT 1 FOR UPDATE',[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
                if(!$latest||(int)$latest['id']!==(int)$retry['id']||$latest['result_excerpt']!==null
                    ||(int)$latest['job_id']!==(int)$retry['job_id']||!hash_equals($latest['script_sha256'],hash('sha256',$t['probe_script']))
                    ||$latest['decision']!==$retry['decision']||$latest['terminal_review_json']!==$retry['terminal_review_json']
                    ||!repair_execution_not_started($pdo,$agentId,(int)$latest['job_id']))return null;
                if(!westy_diag_probe_store_result($pdo,(int)$latest['id'],WESTY_DIAG_NOT_STARTED))return null;
            }
            $p=westy_diag_probe_add($pdo,$sid,$seq,(string)$t['hypothesis'],(string)$t['explanation'],(string)$t['probe_script'],$class,$gate==='prompt'?'pending':'auto',$terminalReview);
            if ($check!==null) mp_audit_write($pdo,$tid,$uid,$agentId,'westy_case_check','session='.$sid.' probe='.$p['id'].' check='.$check,null,true);
            if($retry!==null)mp_audit_write($pdo,$tid,$uid,$agentId,'westy_start_retry','session='.$sid.' retry_probe='.$p['id'].' first_probe='.$retry['id'].' cause=escalation:start_unacknowledged',null,true);
            if ($gate === 'prompt') {
                westy_diag_session_set_open($pdo, $tid, $sid, 'awaiting_approval');
                $queueItem = westy_queue_item_for_session($pdo,$sid);
                if ($queueItem) {
                    $script=(string)$t['probe_script'];
                    $reason=$terminalReview['review']['reason']??(string)$t['explanation'];
                    if($cardReason!==null&&$retry===null)$reason=$cardReason;
                    elseif($effectiveLevel==='auto'&&westy_autonomy_identity($script,$terminalReview['stage']??null)===null)
                        $reason=westy_autonomy_hold_reason($terminalReview['review']??null,$script)??$reason;
                    westy_queue_propose($pdo,$queueItem,'probe',(int)$p['id'],$script,$reason);
                }
                audit($uid, $agentId, $step, 'session=' . $sid . ' probe=' . $seq . ' pending class=' . $class
                    . ' level=' . $level . ' sha256=' . substr($p['script_sha256'], 0, 12));
                return null;
            }
            if($retry!==null&&!repair_execution_required($pdo,$agentId))throw new DesktopRefused('staff_authority_changed');
            $d = mp_job_dispatch_rt($pdo, $agentId, $uid, 'powershell', (string)$t['probe_script'], ['timeout_secs' => 60, 'execution'=>['kind'=>'westy','subject_id'=>(int)$p['id'],'session_id'=>$sid,'probe_id'=>(int)$p['id']]]);
            if($retry!==null){
                $native=endpoint_shell_alert_for_job($pdo,$agentId,(int)$d['job_id'],true);
                if(!$native||(int)$native['staff_session_id']!==$sid||!hash_equals($native['script_sha256'],$p['script_sha256'])
                    ||endpoint_terminal_metadata($native)['authority_kind']!=='staff')throw new DesktopRefused('staff_authority_changed');
                // Check the new job's identity, spend and action caps last. The original delivery
                // still counts toward a daily cap; losing this race rolls the entire retry back.
                [$receipt]=endpoint_shell_alert_binding($pdo,$native);
                $reason=ai_staff_claim_check($pdo,$receipt);
                if($reason!==null)throw new AiStaffRefused($reason);
            }
            westy_diag_probe_attach_job($pdo,$p['id'],(int)$d['job_id']);
            audit($uid,$agentId,'assistant_diag_exec','session='.$sid.' probe='.$seq.' job='.(int)$d['job_id'].' class='.$class.' level='.$level.' via='.(string)$d['path'].' sha256='.substr($p['script_sha256'],0,12));
            return null;
        };
        $stageTransaction=$retry===null&&$gate!=='prompt'&&($terminalReview['version']??null)===3&&!$pdo->inTransaction();
        // A check of a threat and its job are saved together or not at all, so a computer that got busy meanwhile leaves nothing behind.
        $together=$threat!==null&&$retry===null&&$gate!=='prompt'&&repair_execution_required($pdo,$agentId);
        try{
            if($retry!==null)return ai_tenant_context_memo_scope(static function()use($pdo,$tid,$sid,$workflow,$retryProof,$save):?string{
                // The locked Stop/approval checks and the normal job reservation must all see the post-review version.
                if($workflow&&($retryProof['workflow_id']??null)!==$workflow['id'])return 'Case authority changed before the retry.';
                ai_assistant_approval_state();
                $memo=ai_tenant_context_memo_scope();
                $memo['terminal_workflows']=['pdo'=>$pdo,'tenant'=>$tid,'sessions'=>[$sid=>$workflow['id']??null],
                    'proofs'=>$retryProof===null?[]:[$retryProof['workflow_id']=>['ownership'=>$retryProof,'remote_state'=>'working']]];
                return mp_active_tenant_write($pdo,$tid,$save);
            });
            if ($check!==null||$together) return mp_active_tenant_write($pdo,$tid,$save);
            if($stageTransaction)$pdo->beginTransaction();
            $message=$save();
            if($stageTransaction)$pdo->commit();
            return $message;
        } catch (WestyAdaptiveUpdateBusy $e) {
            if($stageTransaction&&$pdo->inTransaction())$pdo->rollBack();
            return 'Another Windows update started while this action was reviewed. This case will continue after it returns a result.';
        } catch (Throwable $e) {
            if($stageTransaction&&$pdo->inTransaction())$pdo->rollBack();
            if($e instanceof RepairExecutionStaffBusy&&$threat!==null&&($together||$retry!==null))return DIAG_THREAT_BUSY;
            // The jobs seam re-validates tenant ownership + the platform/capability contract under
            // lock and throws on refusal — that must never become a silent retry here.
            if(($gate==='prompt'&&$retry===null)||($retry!==null&&westy_stop_retryable_database_error($e)))throw $e;
            if($retry!==null&&$e instanceof AiStaffRefused){
                $stopped=in_array($e->getMessage(),['role_stopped','staff_stopped'],true);
                westy_diag_session_close($pdo,$tid,$sid,'error',null,$stopped?'escalation:stopped':'escalation:ai_hold');
                return 'The retry is on hold under the current AI staff limits. A technician must review the case.';
            }
            westy_diag_session_close($pdo,$tid,$sid,'error',null,$retry===null?null:'escalation:start_unacknowledged');
            audit($uid, $agentId, $step, 'session=' . $sid . ' error: probe dispatch failed/refused (' . get_class($e) . ')');
            return 'The device refused the probe (it may have gone offline or changed hands). The session was closed.';
        }
    }

    // Unreachable by construction (both attempts return); if the loop is ever edited to fall
    // through, the session still fails closed instead of hanging 'active' forever.
    westy_diag_session_close($pdo, $tid, $sid, 'error', null);
    return 'The session hit an internal error and was closed.';
}
