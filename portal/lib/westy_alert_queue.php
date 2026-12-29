<?php
/** Persistent scheduling over the existing Westy driver. This is not a command executor. */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';
require_once __DIR__ . '/westy_queue_policy.php';

final class WestyQueueRefused extends RuntimeException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct(westy_queue_reason($reason));
    }
}

function westy_queue_enabled(): bool
{
    return function_exists('cfg') && (cfg('westy_queue', [])['enabled'] ?? false) === true;
}

/** Missing pre-rollout storage is supported; partial, broken or inaccessible storage fails closed. */
function westy_queue_installed(PDO $pdo): bool
{
    $present = 0;
    foreach (['westy_alert_queues','westy_alert_queue_items','westy_queue_approvals'] as $table) {
        try { $pdo->query('SELECT id FROM ' . $table . ' LIMIT 0'); $present++; }
        catch (PDOException $e) {
            // A deadlock or lock wait timeout goes to the transaction owner, never to a refusal.
            // Written out here (same rule as westy_stop_retryable_database_error) so this file,
            // which many callers load alone, takes no new dependency.
            if ((string)$e->getCode() === '40001' || ($e->errorInfo[0] ?? null) === '40001'
                || in_array((int)($e->errorInfo[1] ?? 0), [1213, 1205], true)) throw $e;
            $missing =($e->errorInfo[1] ?? null) === 1146
                || ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' && str_contains($e->getMessage(), 'no such table'));
            if (!$missing) throw new WestyQueueRefused('storage_unavailable');
        }
    }
    if ($present===0 && !westy_queue_enabled()) return false;
    if ($present!==3) throw new WestyQueueRefused('storage_unavailable');
    return true;
}

function westy_queue_lock_suffix(PDO $pdo): string
{
    return $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
}

function westy_queue_active(PDO $pdo): ?array
{
    if (!westy_queue_installed($pdo)) return null;
    return tenant_query($pdo, 'SELECT * FROM westy_alert_queues WHERE tenant_id=? AND active_tenant=?' . ($pdo->inTransaction()?westy_queue_lock_suffix($pdo):''),
        [tenant_require(), tenant_require()])->fetch(PDO::FETCH_ASSOC) ?: null;
}

function westy_queue_item_for_session(PDO $pdo, int $sid): ?array
{
    if (!westy_queue_installed($pdo)) return null;
    return tenant_query($pdo, 'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND session_id=?' . ($pdo->inTransaction()?westy_queue_lock_suffix($pdo):''),
        [tenant_require(), $sid])->fetch(PDO::FETCH_ASSOC) ?: null;
}

function westy_queue_get(PDO $pdo, string $id): ?array
{
    return tenant_query($pdo, 'SELECT * FROM westy_alert_queues WHERE tenant_id=? AND id=?' . ($pdo->inTransaction()?westy_queue_lock_suffix($pdo):''),
        [tenant_require(), $id])->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** A queue claim extends the existing fence only to this device; it survives later reassignment. */
function westy_queue_device_fenced(PDO $pdo, int $agentId): bool
{
    if (!westy_queue_installed($pdo)) return false;
    // Device IDs are globally unique. This boolean reveals no former tenant data and, like
    // tenant_device_has_execution_fence, must not lose a fence after a device changes tenant.
    return tenant_device_has_queue_fence($pdo,$agentId);
}

function westy_queue_assert_start_free(PDO $pdo): void
{
    if (westy_queue_active($pdo)) throw new WestyQueueRefused('queue_reserved');
}

/** The committed handoff is history, independent of the device's later owner or work. */
function westy_queue_unknown_completed(PDO $pdo,array $item):bool
{
    if((int)$item['tenant_id']!==tenant_require()||$item['status']!=='needs_human'||$item['reason']!=='execution_unknown'
        ||$item['started_at']===null||$item['finished_at']===null||$item['finished_at']<$item['started_at']
        ||$item['finished_at']>gmdate('Y-m-d H:i:s'))return false;
    $sid=(int)$item['session_id'];
    $s=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=? FOR UPDATE',[tenant_require(),$sid])->fetch(PDO::FETCH_ASSOC);
    $w=westy_workflow_for_session($pdo,$sid);
    // These snapshots were committed only after original execution validation and
    // the same-case receipt. Do not re-run current agent/client/lease admission here.
    return $s&&$w&&in_array($s['status'],['error','aborted'],true)&&$s['report']===null
        &&$s['closed_at']!==null&&$s['closed_at']<=$item['finished_at']
        &&westy_queue_workflow_settled($s,$w,$item);
}

/** The same case's ticket received a final hand-off or result. */
function westy_queue_workflow_settled(array $s,array $w,array $item):bool
{
    return (int)$s['agent_id']===(int)$item['agent_id']&&$s['workflow_key']===$w['id']
        &&(int)$w['agent_id']===(int)$item['agent_id']&&(int)$w['alert_id']===(int)$item['alert_id']
        &&$w['customer_id']===$item['customer_id']&&$w['pending_payload']===null
        &&(int)$w['attempts']===0&&$w['last_error']===null&&(int)$w['remote_version']>0&&(int)$w['ticket_id']>0
        &&$w['ticket_url']==='https://safeharbor.8westit.com/ticket.php?id='.$w['ticket_id']
        &&in_array($w['remote_state'],['needs_human','human_owned','resolved','closed_no_action','closed_self_recovered'],true);
}

function westy_queue_adaptive_unknown_settled(PDO $pdo,array $prior,?array $item):bool
{
    $tid=tenant_require(); $sid=(int)$prior['id']; $aid=(int)$prior['agent_id']; $job=(int)$prior['job_id'];
    if(!$item||(int)$item['tenant_id']!==$tid||(int)$item['session_id']!==$sid||(int)$item['agent_id']!==$aid)return false;
    require_once __DIR__.'/westy_diag.php';
    require_once __DIR__.'/westy_adaptive.php';
    $now=gmdate('Y-m-d H:i:s');
    // The picked job finished without a result on this session's device.
    if(!westy_diag_terminal_status($prior['status'])||!westy_adaptive_has_stages($pdo,$sid))return false;
    $rows=tenant_query($pdo,'SELECT s.agent_id,s.workflow_key,s.status,s.closed_at,p.decision,p.terminal_review_json,
        j.picked_at,j.exit_code,j.finished_at FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
        JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
        WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? AND j.id=? AND j.status=? LIMIT 2',
        [$tid,$sid,$aid,$job,$prior['status']])->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)!==1)return false;
    $s=$rows[0];
    if($s['picked_at']===null||$s['exit_code']!==null||$s['finished_at']===null||$s['finished_at']>$now)return false;
    // Only one approved or automatic probe with the saved update-install stage qualifies.
    if(!in_array($s['decision'],['auto','approved'],true)||(westy_adaptive_saved_stage($s)['name']??null)!=='install_updates')return false;
    // Both historical leases ended, with a delivered execution and exactly one finished UNKNOWN action.
    require_once __DIR__.'/endpoint_shell.php';
    try{if(!endpoint_shell_installed($pdo))return false;}catch(DesktopRefused){return false;}
    $native=tenant_query($pdo,'SELECT state,agent_id,staff_session_id,finished_at,expires_at FROM endpoint_shell_actions
        WHERE tenant_id=? AND job_id=? LIMIT 2',[$tid,$job])->fetchAll(PDO::FETCH_ASSOC);
    if(count($native)!==1)return false;
    $n=$native[0];
    if($n['state']!=='unknown'||(int)$n['agent_id']!==$aid||(int)$n['staff_session_id']!==$sid
        ||$n['finished_at']===null||$n['expires_at']===null||$n['expires_at']>=$now)return false;
    if(tenant_query($pdo,"SELECT job_id FROM repair_executions WHERE tenant_id=? AND job_id=? AND agent_id=? AND session_id=?
        AND owner_kind='westy' AND delivered_at IS NOT NULL AND refused_at IS NULL AND expires_at<?",
        [$tid,$job,$aid,$sid,$now])->fetchColumn()===false)return false;
    // The case itself is closed.
    if(!in_array($s['status'],['done','error','aborted'],true)||$s['closed_at']===null||$s['closed_at']>$now)return false;
    // The queue finished this item after the close and released its pointer.
    if(!in_array($item['status'],['needs_human','verified','seen','skipped'],true)
        ||$item['started_at']===null||$item['finished_at']===null||$item['started_at']>$item['finished_at']
        ||$s['closed_at']>$item['finished_at']||$item['finished_at']>$now)return false;
    $queue=westy_queue_get($pdo,$item['queue_id']);
    if(!$queue||(int)$queue['active_item_id']===(int)$item['id'])return false;
    // Read only the committed same-session receipt. Later device activity is irrelevant.
    $w=tenant_query($pdo,'SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?',[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
    return $w&&westy_queue_workflow_settled($s,$w,$item);
}

/** A completed command can wait for monitoring without reserving the MSP's next selection. */
function westy_queue_observing_only(PDO $pdo,array $queue): bool
{
    if ($queue['active_item_id']!==null || $queue['status']!=='running') return false;
    $items=tenant_query($pdo,"SELECT i.status,i.reason,EXISTS (
            SELECT 1 FROM westy_alert_queue_items held WHERE held.tenant_id=i.tenant_id AND held.agent_id=i.agent_id
              AND held.status='active' AND held.reason='observing_baseline') AS observing_device
        FROM westy_alert_queue_items i WHERE i.tenant_id=? AND i.queue_id=? AND i.status IN ('pending','active','draining')",
        [tenant_require(),$queue['id']])->fetchAll(PDO::FETCH_ASSOC);
    foreach ($items as $item) {
        if ($item['status']==='pending' && $item['observing_device']) continue;
        if ($item['status']!=='active' || $item['reason']!=='observing_baseline') return false;
    }
    return (bool)$items;
}

/** Check the original claim without retiring it or clearing the operator warning. */
function westy_queue_claim_never_started(PDO $pdo, array $w, ?array $s): bool
{
    $errors=['handoff_needs_operator',...array_map(static fn($code)=>'claim_refused:'.$code,WESTY_CLAIM_REFUSALS)];
    if (!in_array($w['last_error']??null,$errors,true) || !is_string($w['pending_payload']??null)
        || !array_key_exists('ticket_id',$w) || !array_key_exists('ticket_url',$w)
        || !westy_workflow_operator_retired(array_replace($w,['last_error'=>'operator_retired:'.hash('sha256',$w['pending_payload'])]))) return false;

    $now=time();
    $closed=westy_workflow_utc($s['closed_at']??null);
    if (!$s || $s['status']!=='error' || $closed===null || $closed>$now
        || $s['workflow_key']!==$w['id'] || (int)$s['agent_id']!==(int)$w['agent_id']) return false;

    $sid=(int)$w['session_id'];
    $item=westy_queue_item_for_session($pdo,$sid);
    if (!$item) {
        if ($w['last_error']==='handoff_needs_operator' || !tenant_session_without_queue_item($pdo,$sid)) return false;
    } else {
        if ($item['status']!=='needs_human' || (int)$item['tenant_id']!==(int)$w['tenant_id']
            || (int)$item['agent_id']!==(int)$w['agent_id'] || (int)$item['alert_id']!==(int)$w['alert_id']
            || $item['customer_id']!==$w['customer_id']) return false;
        $started=westy_workflow_utc($item['started_at']??null);
        $finished=westy_workflow_utc($item['finished_at']??null);
        if ($started===null || $finished===null || $started>$finished || $closed>$finished || $finished>$now) return false;

        $queue=westy_queue_get($pdo,$item['queue_id']);
        if (!$queue || !array_key_exists('active_item_id',$queue) || (int)$queue['active_item_id']===(int)$item['id']) return false;
    }
    $args=[tenant_require(),$sid];
    return tenant_query($pdo,'SELECT id FROM westy_queue_approvals WHERE tenant_id=? AND session_id=? LIMIT 1',$args)->fetchColumn()===false
        && tenant_query($pdo,'SELECT generation FROM repair_executions WHERE tenant_id=? AND session_id=? LIMIT 1',$args)->fetchColumn()===false;
}

/** Priority matches admission: open session, hand-off, then unresolved command. */
function westy_queue_session_blocker(PDO $pdo,array $observers=[]): ?array
{
    $marks=implode(',',array_fill(0,count($observers),'?'));
    $exclude=$observers?" AND id NOT IN ($marks)":'';
    $q = tenant_query($pdo, "SELECT id,created_at FROM westy_diag_sessions WHERE tenant_id=? AND status IN ('active','awaiting_approval')".$exclude." LIMIT 1",
        [tenant_require(),...$observers]);
    if ($s=$q->fetch(PDO::FETCH_ASSOC)) return ['reason'=>'existing_session','session_id'=>(int)$s['id'],'job_id'=>null,'since'=>$s['created_at'],'kind'=>'live'];
    $q = tenant_query($pdo, "SELECT * FROM westy_alert_workflows WHERE tenant_id=? AND (remote_state IN ('unclaimed','working') OR pending_payload IS NOT NULL)", [tenant_require()]);
    foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $w) {
        if (in_array((int)$w['session_id'],$observers,true)) continue;
        $s=tenant_query($pdo,'SELECT status,closed_at,created_at,workflow_key,agent_id FROM westy_diag_sessions WHERE tenant_id=? AND id=?',[tenant_require(),$w['session_id']])->fetch(PDO::FETCH_ASSOC) ?: null;
        $handoff=['session_id'=>(int)$w['session_id'],'job_id'=>null,'since'=>$s['closed_at']??$s['created_at']??$w['created_at'],'kind'=>'live'];
        $retired=westy_workflow_operator_retired($w) && $s && $s['status']==='aborted' && $s['closed_at']!==null
            && $s['workflow_key']===$w['id'] && (int)$s['agent_id']===(int)$w['agent_id'];
        if (!$retired && !westy_queue_claim_never_started($pdo,$w,$s)) return ['reason'=>'existing_session']+$handoff;
        $p=$pdo->prepare('SELECT id FROM westy_diag_probes WHERE session_id=? LIMIT 1');$p->execute([$w['session_id']]);
        $r=tenant_query($pdo,'SELECT workflow_id FROM westy_repair_attempts WHERE tenant_id=? AND workflow_id=? LIMIT 1',[tenant_require(),$w['id']]);
        if ($p->fetchColumn()!==false || $r->fetchColumn()!==false) return ['reason'=>'device_busy']+$handoff;
    }
    $q = tenant_query($pdo, "SELECT s.id,s.agent_id,s.created_at AS session_created_at,s.closed_at,
        j.id AS job_id,j.agent_id AS job_agent_id,j.status,j.created_at,j.picked_at,j.finished_at
        FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
        JOIN jobs j ON j.id=p.job_id WHERE s.tenant_id=? AND
        (j.status IN ('queued','running') OR (j.picked_at IS NOT NULL AND j.exit_code IS NULL))", [tenant_require()]);
    $priors=$q->fetchAll(PDO::FETCH_ASSOC);
    if(!$priors)return null;
    require_once __DIR__.'/repair_execution.php';
    foreach($priors as $prior){
        if($prior['status']==='expired'&&repair_execution_ended($pdo,(int)$prior['agent_id'],(int)$prior['job_id']))continue;
        $item=westy_queue_item_for_session($pdo,(int)$prior['id']);
        // A confirmed UNKNOWN handoff releases only the tenant's scheduling slot.
        // repair_execution_expired_hold() holds this device for new automatic and scheduled work
        // until settlement, reconciliation or the hold deadline. Allow still admits a technician's own attended request.
        if($item&&westy_queue_unknown_completed($pdo,$item))continue;
        if(westy_queue_adaptive_unknown_settled($pdo,$prior,$item))continue;
        // A mismatched job still blocks admission. Only the tenant's case can identify this blocker.
        if((int)$prior['job_agent_id']!==(int)$prior['agent_id']){
            return ['reason'=>'device_busy','session_id'=>(int)$prior['id'],'job_id'=>null,
                'since'=>$prior['closed_at']??$prior['session_created_at'],'kind'=>'stuck'];
        }
        $live=in_array($prior['status'],['queued','running'],true);
        $start=$prior['status']==='running'?($prior['picked_at']??$prior['created_at']):$prior['created_at'];
        return ['reason'=>'device_busy','session_id'=>(int)$prior['id'],'job_id'=>(int)$prior['job_id'],
            'since'=>$live?$start:(max($prior['closed_at'],$prior['finished_at'])??$start),'kind'=>$live?'live':'stuck'];
    }
    return null;
}

/** Only settled baseline observers with a live recovery window may yield their tenant slot. */
function westy_queue_observer_sessions(PDO $pdo): array
{
    $parked=tenant_query($pdo,"SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND status='active'
        AND reason='observing_baseline' AND session_id IS NOT NULL".($pdo->inTransaction()?westy_queue_lock_suffix($pdo):''),[tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
    $observers=[];
    foreach ($parked as $item) {
        if (westy_queue_baseline_waiting($pdo,$item) && !westy_queue_unsettled($pdo,$item)) $observers[]=(int)$item['session_id'];
    }
    return $observers;
}

/** Call while holding the tenant queue driver lock. A report alone does not settle a session. */
function westy_queue_assert_no_sessions(PDO $pdo,array $observers=[]): void
{
    $block=westy_queue_session_blocker($pdo,$observers);
    if($block!==null)throw new WestyQueueRefused($block['reason']);
}

function westy_intake_block(PDO $pdo,?int $now=null,array $observers=[]):?array
{
    $block=westy_queue_session_blocker($pdo,$observers);
    if($block===null)return null;
    $grace=$block['kind']==='stuck'?WESTY_QUEUE_STUCK_ALARM_SECONDS:WESTY_QUEUE_LIVE_ALARM_SECONDS;
    $since=strtotime($block['since'].' UTC');
    return $block+['alarm'=>$since!==false&&($now??time())>=$since+$grace];
}

function westy_claim_alarm(PDO $pdo, ?int $now=null): array
{
    $now??=time();
    $rows=tenant_query($pdo,"SELECT session_id,last_error,updated_at,pending_payload FROM westy_alert_workflows
        WHERE tenant_id=? AND remote_state='unclaimed' AND remote_version=0 AND ticket_id IS NULL
        AND attempts>=10 AND updated_at>? AND updated_at<=? ORDER BY updated_at DESC,session_id DESC",
        [tenant_require(),gmdate('Y-m-d H:i:s',$now-86400),gmdate('Y-m-d H:i:s',$now)]);
    $refusals=array_map(static fn($code)=>'claim_refused:'.$code,WESTY_CLAIM_REFUSALS);
    $refused=$conflict=$unanswered=0;
    $latestSession=$latestAt=null;
    while ($row=$rows->fetch(PDO::FETCH_ASSOC)) {
        if ($row['last_error']==='handoff_needs_operator') {
            $request=westy_continuation_json($row['pending_payload']??'');
            if (($request['action']??null)!=='claim') continue;
            $unanswered++;
        } elseif (in_array($row['last_error'],$refusals,true)) {
            $refused++;
            if ($row['last_error']!=='claim_refused:human_owns_ticket') $conflict++;
        } else continue;
        $latestSession??=(int)$row['session_id'];
        $latestAt??=$row['updated_at'];
    }
    return ['refused'=>$refused,'conflict'=>$conflict,'unanswered'=>$unanswered,
        'latest_session'=>$latestSession,'latest_at'=>$latestAt,'alarm'=>$conflict+$unanswered>=1 || $refused>=3];
}

function westy_queue_assert_sponsor(PDO $pdo, int $uid, ?array $queue=null, bool $automatic=false): void
{
    require_once __DIR__.'/westy_autonomy.php';
    $u = tenant_query($pdo, "SELECT id,westy_permission FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role IN ('admin','tech')" . westy_queue_lock_suffix($pdo), [tenant_require(), $uid])->fetch(PDO::FETCH_ASSOC);
    $decisions=mp_lock_decisions($pdo,'assistant',MP_ASSISTANT_SUBJECT_ID);$fingerprint=ai_assistant_fingerprint(ai_assistant_material(),true);
    $approval=function_exists('ai_assistant_resolve_decisions')?ai_assistant_resolve_decisions($decisions,$fingerprint):automation_approval_resolve($decisions,$fingerprint);
    $propose=$automatic||($queue!==null&&westy_queue_is_automatic($pdo,$queue['id']));
    $level=westy_autonomy_level($pdo,['user_id'=>$uid,'workflow_key'=>$automatic?'automatic':null],$queue);
    if (!$u || !westy_policy_allows($pdo,'diagnostics')||(!$propose&&$level!=='auto') || !ai_enabled() || $approval!==MP_APPROVAL_APPROVED) {
        throw new WestyQueueRefused('permission_changed');
    }
}

function westy_queue_alert(PDO $pdo, int $alertId): ?array
{
    $a = westy_workflow_alert($pdo, $alertId);
    if (!$a) return null;
    $agents=$pdo->prepare('SELECT * FROM agents WHERE tenant_id=? AND id=? AND is_archived=0'.($pdo->inTransaction()?westy_queue_lock_suffix($pdo):''));
    $agents->execute([tenant_require(),(int)$a['agent_id']]);
    $agent=$agents->fetch(PDO::FETCH_ASSOC);
    if (!$agent) return null;
    return ['alert' => $a, 'agent' => $agent];
}

function westy_queue_readiness(PDO $pdo, array $context, bool $live = false, ?callable $online = null, ?int $automaticOwner = null): array
{
    $a = $context['alert']; $agent = $context['agent'];
    $reasons = westy_workflow_current_readiness($pdo,$a);
    if (!in_array($a['status'], ['open','acked'], true)) $reasons[] = 'alert_resolved';
    $native=$automaticOwner!==null && $a['rule_key']==='native_failed_services';
    if ($native) {
        require_once __DIR__.'/westy_mac_services.php';
        $reason=westy_mac_services_readiness($pdo,$context,$automaticOwner);
        if ($reason!==null) $reasons[]=$reason;
    } elseif (empty(mp_agent_job_decision($agent, 'powershell')['ok'])) $reasons[] = 'unsupported_device';
    $fresh = westy_queue_heartbeat_fresh($agent);
    if (!$fresh || (!$native && $live && !($online ? $online((int)$a['agent_id']) : rt_agent_online((int)$a['agent_id'], tenant_require())))) $reasons[] = 'device_offline';
    return array_values(array_unique($reasons));
}

function westy_queue_heartbeat_fresh(array $agent): bool
{
    return !empty($agent['last_seen_at']) && time() - strtotime($agent['last_seen_at'] . ' UTC') <= max(30, (int)($agent['heartbeat_secs'] ?? 60)) * 2.5;
}

function westy_queue_mac_services(PDO $pdo,?array $item): bool
{
    return ($item['rule_key']??null)==='native_failed_services' && westy_queue_is_automatic($pdo,$item['queue_id']);
}

/** Persist the original monitoring rule. A relaxed threshold cannot manufacture queue success. */
function westy_queue_rule_hash(array $context): string
{
    require_once __DIR__ . '/alerts.php';
    $a = $context['alert'];
    $identity = alert_rule_identity($a);
    if ($identity !== null) return hash('sha256', json_encode($identity, JSON_THROW_ON_ERROR));
    $assignments = policy_load_assignments(true);
    if (!is_array($assignments)) throw new WestyQueueRefused('storage_unavailable');
    $policy = policy_resolve(policy_scope_chain($context['agent']), $assignments);
    $rule = alert_lookup_rule($policy['thresholds'] ?? [], (string)$a['metric_key'], (string)$a['instance']);
    if (!is_array($rule)) throw new WestyQueueRefused('alert_changed');
    return hash('sha256', json_encode([$a['rule_key'], $rule], JSON_THROW_ON_ERROR));
}

function westy_queue_context(PDO $pdo, array $item): array
{
    $ctx = westy_queue_alert($pdo, (int)$item['alert_id']);
    if (!$ctx || (int)$ctx['agent']['id'] !== (int)$item['agent_id']
        || (int)$ctx['agent']['client_id'] !== (int)$item['client_id']
        || ($ctx['alert']['suite_customer_id'] ?? null) !== $item['customer_id']
        || $ctx['alert']['rule_key'] !== $item['rule_key']
        || ($item['rule_sha256'] !== null && !hash_equals($item['rule_sha256'], westy_queue_rule_hash($ctx)))) {
        throw new WestyQueueRefused('alert_changed');
    }
    return $ctx;
}

function westy_queue_event(PDO $pdo, array $queue, string $event, string $reason = 'none', ?int $actor = null): void
{
    mp_audit_write($pdo, tenant_require(), $actor, null, 'westy_queue',
        'queue=' . $queue['id'] . ' event=' . $event . ' reason=' . $reason, '', true);
}

/** API and cron hold diag_lock(queue) BEFORE any agent/session lock. */
function westy_queue_start(PDO $pdo, int $uid, array $ids, string $request, bool $automatic=false): array
{
    $ids = westy_queue_selection($ids);
    if (!westy_workflow_uuid_valid($request)) throw new InvalidArgumentException('A valid start request is required.');
    if (!westy_queue_enabled()) throw new WestyQueueRefused('queue_disabled');
    if (!westy_queue_installed($pdo) || !repair_execution_enabled() || !repair_execution_required($pdo)) throw new WestyQueueRefused('storage_unavailable');
    $selection = hash('sha256', json_encode($ids, JSON_THROW_ON_ERROR));
    return mp_active_tenant_write($pdo, tenant_require(), static function () use ($pdo, $uid, $ids, $request, $selection, $automatic): array {
        westy_queue_assert_sponsor($pdo, $uid, null, $automatic);
        $prior = tenant_query($pdo, 'SELECT * FROM westy_alert_queues WHERE tenant_id=? AND user_id=? AND request_key=?', [tenant_require(), $uid, $request])->fetch(PDO::FETCH_ASSOC);
        if ($prior) {
            if (!hash_equals($prior['selection_sha256'], $selection)) throw new InvalidArgumentException('This start request was already used for a different selection.');
            return $prior;
        }
        $previous=westy_queue_active($pdo);
        if ($previous && !westy_queue_observing_only($pdo,$previous)) throw new WestyQueueRefused('queue_reserved');
        westy_queue_assert_no_sessions($pdo,westy_queue_observer_sessions($pdo));
        if ($previous) {
            // Keep approval fingerprints, case ownership and Stop on the original queue.
            tenant_query($pdo,"UPDATE westy_alert_queues SET active_tenant=NULL,reason='observing_baseline',updated_at=UTC_TIMESTAMP()
                WHERE tenant_id=? AND id=? AND active_tenant=?",[tenant_require(),$previous['id'],tenant_require()]);
        }
        $rows = [];
        foreach ($ids as $id) {
            $ctx = westy_queue_alert($pdo, $id);
            if (!$ctx) throw new WestyQueueRefused('device_unavailable');
            $rows[] = $ctx;
        }
        $id = westy_workflow_uuid();
        tenant_query($pdo, 'INSERT INTO westy_alert_queues (id,tenant_id,user_id,request_key,selection_sha256,active_tenant) VALUES (?,?,?,?,?,?)', [$id,tenant_require(),$uid,$request,$selection,tenant_require()]);
        foreach ($rows as $position => $ctx) {
            $a = $ctx['alert']; $agent = $ctx['agent'];
            tenant_query($pdo, 'INSERT INTO westy_alert_queue_items (tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,device_name,alert_message) VALUES (?,?,?,?,?,?,?,?,?,?)',
                [tenant_require(),$id,$position+1,$a['id'],$a['agent_id'],$agent['client_id'],$a['suite_customer_id'],$a['rule_key'],mb_substr((string)($agent['display_name'] ?: $agent['hostname']),0,255),mb_substr((string)$a['message'],0,2000)]);
        }
        $queue = westy_queue_get($pdo, $id);
        westy_queue_event($pdo, $queue, 'started','none',$uid);
        return $queue;
    });
}

function westy_queue_assert_owner(PDO $pdo, array $queue, int $uid, string $role): void
{
    $actor = tenant_query($pdo, "SELECT id,role FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role IN ('admin','tech')", [tenant_require(),$uid])->fetch(PDO::FETCH_ASSOC);
    if (!$actor || ((int)$queue['user_id'] !== $uid && $actor['role'] !== 'admin')) throw new WestyQueueRefused('permission_changed');
}

/**
 * The id of the running alert queue when this person may open it (its owner, or an administrator, as
 * westy_queue_assert_owner() has it), for the Alert queue tab on Westy's pages; otherwise null. A read
 * only. A missing tenant scope is a fault and is thrown; any other failure, or no storage, is no tab.
 */
function westy_queue_open_for(PDO $pdo, array $user): ?string
{
    try {
        if (!westy_queue_installed($pdo)) return null;
        $queue = westy_queue_active($pdo);
        if (!$queue) return null;
        westy_queue_assert_owner($pdo, $queue, (int)($user['id'] ?? 0), (string)($user['role'] ?? ''));
        return (string)$queue['id'];
    } catch (TenantScopeMissing|TenantNotScoped $refusal) {
        throw $refusal;
    } catch (Throwable) {
        return null;
    }
}

function westy_queue_control(PDO $pdo, string $id, int $uid, string $role, string $action, ?int $itemId = null): void
{
    // A Stop must never be refused. Inside a caller's transaction it still records the Stop there,
    // and the cancel sweep is left to cron: it needs its own transactions (ST-8) and cannot run
    // before the caller commits.
    // Test-only path: the one production caller, public/api/assistant_queue.php, never holds a
    // transaction here. Only westy_alert_queue_mysql_test.php presses Stop mid-tick on the same
    // connection. A new production caller that does hold one loses the immediate cancel and its
    // westy_stop_cancelled audit row until the next cron tick, so it must commit first instead.
    $nested=$pdo->inTransaction();
    mp_active_tenant_write($pdo, tenant_require(), static function () use ($pdo,$id,$uid,$role,$action,$itemId): void {
        $q = westy_queue_get($pdo,$id);
        if (!$q) throw new InvalidArgumentException('Queue not found.');
        westy_queue_assert_owner($pdo,$q,$uid,$role);
        if(in_array($action,['retry','resume'],true)&&!westy_automatic_queue_permitted($pdo,$id))throw new WestyQueueRefused('policy_restricted');
        if ($action === 'retry') {
            if (!westy_queue_enabled()) throw new WestyQueueRefused('queue_disabled');
            westy_queue_assert_sponsor($pdo,(int)$q['user_id'],$q);
            $active = westy_queue_active($pdo);
            if ($active && $active['id'] !== $id) throw new WestyQueueRefused('queue_reserved');
            if (!$active) westy_queue_assert_no_sessions($pdo);
            $i = tenant_query($pdo, "SELECT id FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND id=? AND status='deferred' AND session_id IS NULL", [tenant_require(),$id,$itemId])->fetchColumn();
            if (!$i || in_array($q['status'],['stopping','stopped'],true)) throw new InvalidArgumentException('Only an unstarted deferred item can be retried.');
            tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='pending',reason='none',finished_at=NULL WHERE tenant_id=? AND id=?",[tenant_require(),$i]);
            tenant_query($pdo,"UPDATE westy_alert_queues SET active_tenant=?,status=?,reason='none',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?",[tenant_require(),$q['status']==='completed'?'running':$q['status'],tenant_require(),$id]);
        } elseif ($action === 'skip') {
            $i = tenant_query($pdo,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND id=?',[tenant_require(),$id,$itemId])->fetch(PDO::FETCH_ASSOC);
            if (!$i || !in_array($i['status'],['active','pending','deferred'],true)) throw new InvalidArgumentException('This item cannot be skipped.');
            tenant_query($pdo,'UPDATE westy_alert_queue_items SET status=?,reason=? WHERE tenant_id=? AND id=?',[$i['session_id']?'draining':'skipped',$i['reason']==='observing_baseline'?'skipping_baseline':($i['session_id']?'skipping':'skipped'),tenant_require(),$i['id']]);
        } else {
            $status = match ($action) {
                'pause' => $q['status']==='running' ? 'paused' : null,
                'resume' => $q['status']==='paused' ? 'running' : null,
                'stop' => in_array($q['status'],['running','paused'],true) ? 'stopping' : null,
                default => null,
            };
            if ($status === null) throw new InvalidArgumentException('The queue changed. Refresh its current status.');
            if ($action === 'resume') {
                if (!westy_queue_enabled()) throw new WestyQueueRefused('queue_disabled');
                westy_queue_assert_sponsor($pdo,(int)$q['user_id'],$q);
            }
            $reason=$status==='running'?($q['active_tenant']===null?'observing_baseline':'none'):$status;
            tenant_query($pdo,'UPDATE westy_alert_queues SET status=?,reason=?,generation=generation+1,updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?',[$status,$reason,tenant_require(),$id]);
            if ($action === 'stop') {
                tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='skipped',reason='stopped',finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND queue_id=? AND session_id IS NULL AND status IN ('pending','deferred')",[tenant_require(),$id]);
                tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='draining',reason=IF(reason='observing_baseline',reason,'stopped') WHERE tenant_id=? AND queue_id=? AND session_id IS NOT NULL AND status='active'",[tenant_require(),$id]);
            }
            if($action==='stop'&&westy_queue_is_automatic($pdo,$id)){
                $intake=westy_intake_state($pdo,true);
                westy_intake_update($pdo,$intake['revision'],$intake['after_alert_id'],true,$uid);
            }
        }
        tenant_query($pdo,"UPDATE westy_queue_approvals a JOIN westy_alert_queue_items i ON i.id=a.item_id SET a.status='revoked' WHERE a.tenant_id=? AND i.tenant_id=? AND i.queue_id=? AND a.status IN ('pending','approved')" . ($action==='skip'?' AND i.id=?':''),$action==='skip'?[tenant_require(),tenant_require(),$id,$itemId]:[tenant_require(),tenant_require(),$id]);
        if ($q['active_tenant']===null && in_array($action,['stop','skip'],true)) westy_queue_finish_detached($pdo,$id);
        westy_queue_event($pdo,$q,$action,'none',$uid);
    });
    if($action==='stop'){
        if($nested)return; // westy_queue_tick retries the cancel for every stopping item.
        try{
            require_once __DIR__.'/westy_stop.php';
            westy_stop_cancel_queue($pdo,$id,$uid);
        }catch(Throwable){error_log('[milepost] Westy Stop cancellation deferred for queue '.$id);}
    }
}

/** Called at reservation AND delivery under the existing tenant/device transaction. */
function westy_queue_session_can_dispatch(PDO $pdo, int $sid, bool $selected = true, bool $undo = false): bool
{
    $i = westy_queue_item_for_session($pdo,$sid);
    if (!$i) return westy_queue_active($pdo) === null;
    $q = westy_queue_get($pdo,$i['queue_id']);
    if (!$q || (int)$q['active_tenant']!==tenant_require() || $i['reason']==='observing_baseline'
        || ($selected&&(int)$q['active_item_id']!==(int)$i['id'])) return false;
    return westy_queue_item_ready($pdo,$q,$i,$undo);
}

function westy_queue_item_ready(PDO $pdo,array $q,array $i,bool $undo): bool
{
    if (!westy_queue_enabled() || $q['status']!=='running' || $i['status']!=='active') return false;
    if(!westy_automatic_queue_permitted($pdo,$q['id']))return false;
    try {
        westy_queue_assert_sponsor($pdo,(int)$q['user_id'],$q);
        $ctx = westy_queue_context($pdo,$i);
        // Undo and observation of a proved, delivered repair can continue after alert resolution.
        // Every device, policy and identity reason still applies.
        $reasons=westy_queue_readiness($pdo,$ctx,automaticOwner:westy_queue_mac_services($pdo,$i)?(int)$q['user_id']:null);
        return ($undo?array_diff($reasons,['alert_resolved']):$reasons) === [];
    } catch (WestyQueueRefused) { return false; }
}

/** The caller holds the tenant and queue. Only a proved evidence check gets an item-bound receipt. */
function westy_queue_schedule_reserved(PDO $pdo, ?array $queue, int $agentId, ?string $checkBody = null, ?int &$printItemId = null): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Schedule reservation requires a transaction');
    $printItemId = null;
    if ($queue === null) return false;
    $tid = tenant_require();
    if ($agentId < 1 || empty($queue['id']) || (int)($queue['tenant_id'] ?? 0) !== $tid
        || (int)($queue['active_tenant'] ?? 0) !== $tid || !array_key_exists('active_item_id', $queue)) return true;
    $lock = westy_queue_lock_suffix($pdo);
    try {
        $items = tenant_query($pdo, 'SELECT id,status,reason,session_id FROM westy_alert_queue_items
            WHERE tenant_id=? AND queue_id=? AND agent_id=? ORDER BY id'.$lock,
            [$tid, $queue['id'], $agentId])->fetchAll(PDO::FETCH_ASSOC);
        $waiting = [];
        $selected = null;
        foreach ($items as $item) {
            $current = (int)$item['id'] === (int)$queue['active_item_id'];
            if (!$current && in_array($item['status'], ['pending','deferred','skipped','seen','verified','needs_human'], true)) continue;
            if (empty($item['session_id']) || !in_array($item['status'], ['active','draining'], true)) return true;
            if (!$current && in_array($item['reason'], ['observing_baseline','skipping_baseline'], true)) continue;
            if (($queue['status'] ?? null) !== 'running' || $item['status'] !== 'active') return true;
            if ($current) {
                if ($checkBody === null) return true;
                $selected = (int)$item['id'];
                continue;
            }
            if ($item['reason'] !== 'awaiting_approval') return true;
            $waiting[] = $item;
        }
        // Lock all matching sessions before any cards, including when a computer has several items.
        foreach ($waiting as $item) {
            $status = tenant_query($pdo, 'SELECT status FROM westy_diag_sessions WHERE tenant_id=? AND id=? AND agent_id=?'.$lock,
                [$tid, $item['session_id'], $agentId])->fetchColumn();
            if ($status !== 'awaiting_approval') return true;
        }
        foreach ($waiting as $item) {
            $card = tenant_query($pdo, 'SELECT status,session_id FROM westy_queue_approvals
                WHERE tenant_id=? AND item_id=? ORDER BY id DESC LIMIT 1'.$lock, [$tid, $item['id']])->fetch(PDO::FETCH_ASSOC);
            if (!$card || $card['status'] !== 'pending' || (int)$card['session_id'] !== (int)$item['session_id']) return true;
        }
        if ($selected !== null) {
            if (westy_queue_print_verify_agent($pdo, $queue, $checkBody) !== $agentId) return true;
            $printItemId = $selected;
        }
        return false;
    } catch (PDOException $e) {
        if (in_array($e->getCode(), ['42S02','42S22'], true)
            || ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
                && (str_contains($e->getMessage(), 'no such table') || str_contains($e->getMessage(), 'no such column')))) return true;
        throw $e;
    }
}

/** The selected computer waiting for scheduled evidence. A supplied body must be its exact check.
 * A named fix job is for reconciliation of an already delivered repair. */
function westy_queue_print_verify_agent(PDO $pdo, ?array $queue, ?string $scheduleBody, ?int $fixJobId = null): ?int
{
    if (!$pdo->inTransaction() || ($queue['status'] ?? null) !== 'running'
        || (int)($queue['active_tenant'] ?? 0) !== tenant_require() || empty($queue['active_item_id'])) return null;
    try {
        $w = tenant_query($pdo, "SELECT w.*, i.rule_key FROM westy_alert_queue_items i
            JOIN westy_diag_sessions s ON s.tenant_id=i.tenant_id AND s.id=i.session_id AND s.agent_id=i.agent_id
            JOIN westy_alert_workflows w ON w.tenant_id=i.tenant_id AND w.id=s.workflow_key AND w.session_id=s.id
                AND w.alert_id=i.alert_id AND w.agent_id=i.agent_id AND w.customer_id=i.customer_id
            WHERE i.tenant_id=? AND i.queue_id=? AND i.id=? AND i.status='active'
                AND s.status='active' AND w.remote_state='working' AND w.pending_payload IS NULL".westy_queue_lock_suffix($pdo),
            [tenant_require(), $queue['id'], $queue['active_item_id']])->fetch(PDO::FETCH_ASSOC);
        require_once __DIR__.'/repair_recipes.php';
        $evidence = westy_repair_evidence_checks()[$w['rule_key'] ?? ''] ?? null;
        if ($evidence === null) return null;
        require_once __DIR__.'/script_catalog.php';
        $catalog = array_column(mp_builtin_script_catalog(), null, 'key');
        if ($scheduleBody !== null && !hash_equals($catalog[$evidence['check']]['body'], $scheduleBody)) return null;
        // A cold scheduler or endpoint poll has not loaded the queue driver.
        require_once __DIR__.'/westy_diag_driver.php';
        require_once __DIR__.'/westy_stop.php';
        $attempt = westy_repair_current_attempt($pdo, $w, true);
        if (!isset($attempt['automation_run_id'], $attempt['state'], $attempt['script_sha256'])
            || ($attempt['state'] !== 'dispatched' && $attempt['state'] !== 'observing')) return null;
        $sid = (int)$w['session_id'];
        $fix = tenant_query($pdo, "SELECT j.id, j.payload, j.finished_at, ex.script_sha256
            FROM automation_runs ar JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ar.agent_id
            JOIN repair_executions ex ON ex.job_id=j.id AND ex.agent_id=j.agent_id AND ex.subject_id=ar.automation_id
            WHERE ex.tenant_id=? AND ex.session_id=? AND ex.owner_kind='automation'
                AND ex.delivered_at IS NOT NULL AND ex.refused_at IS NULL AND j.finished_at>=ex.delivered_at
                AND ar.id=? AND ar.alert_id=? AND ar.agent_id=? AND j.job_type='powershell' AND j.status='done' AND j.exit_code=0"
            .westy_queue_lock_suffix($pdo), [tenant_require(), $sid, $attempt['automation_run_id'], $w['alert_id'], $w['agent_id']])->fetch(PDO::FETCH_ASSOC);
        $clear = $catalog[$evidence['fix']];
        if (!$fix || !hash_equals($clear['body'], $fix['payload']) || !hash_equals($attempt['script_sha256'], $fix['script_sha256'])
            || !hash_equals($fix['script_sha256'], hash('sha256', $clear['body']))
            || ($fixJobId !== null && (int)$fix['id'] !== $fixJobId)) return null;
        $recipe = westy_repair_recipe($w['rule_key']);
        $finish = self_healing_v2_utc_parse($fix['finished_at']);
        if ($finish === null || $finish > time() || !$recipe || !westy_repair_enabled() || !westy_repair_recipe_enabled($recipe, $pdo)) return null;
        // New checks end at recovery's existing deadline. Reconcile can still judge evidence
        // that arrived by the deadline even if the worker reads it a little later.
        if ($fixJobId === null && time() > $finish + 2 * 60 * $clear['self_heal']['verification_timeout_min'] + $recipe['max_gap_seconds']) return null;
        $session = westy_diag_session_get($pdo, tenant_require(), $sid);
        if (!$session || westy_stop_fence($pdo, $session) !== null || !westy_queue_session_can_dispatch($pdo, $sid, true, true)
            || westy_autonomy_level($pdo, $session, $queue) !== 'auto'
            || westy_autonomy_effective($pdo, $session, $recipe['action_class'], $recipe)['level'] === 'off') return null;
        return (int)$w['agent_id'];
    } catch (PDOException $e) {
        // Pre-rollout or partially installed storage supplies no exception. Lock errors propagate.
        if (in_array($e->getCode(), ['42S02','42S22'], true)
            || ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
                && (str_contains($e->getMessage(), 'no such table') || str_contains($e->getMessage(), 'no such column')))) return null;
        throw $e;
    } catch (TenantScopeMissing $e) {
        throw $e;
    } catch (RuntimeException) {
        // Partial policy/continuation storage can also report a domain refusal. It cannot
        // grant this exception. PDO failures other than missing schema were rethrown above.
        return null;
    }
}

function westy_queue_policy_hash(PDO $pdo, array $item, string $fingerprint = ''): string
{
    $ctx = westy_queue_context($pdo,$item);
    $q = westy_queue_get($pdo,$item['queue_id']);
    $c = westy_workflow_config();
    return hash('sha256',json_encode([
        'version'=>1,'queue'=>$q['id'],'generation'=>(int)$q['generation'],'tenant'=>tenant_require(),'capability_policy'=>westy_policy_read($pdo,$pdo->inTransaction()),
        'client'=>(int)$item['client_id'],'customer'=>$item['customer_id'],'device'=>(int)$item['agent_id'],
        'alert'=>(int)$item['alert_id'],'rule'=>$item['rule_key'],'rule_hash'=>westy_queue_rule_hash($ctx),
        'workflow'=>array_intersect_key($c,array_flip(['enabled','tenant_slugs','customer_ids','agent_ids','auto_start','managed_providers_enabled'])),
        'repairs'=>cfg('westy_repairs',[]),'execution'=>cfg('repair_execution',[]),
        'assistant'=>ai_assistant_fingerprint(ai_assistant_material(),true),'recipe'=>$fingerprint,
        'permission'=>westy_autonomy_level($pdo,['id'=>$item['session_id']??0,'user_id'=>$q['user_id']],$q),
        'sponsor'=>westy_sponsor_active($pdo,$pdo->inTransaction()),
        'catalog'=>hash('sha256',json_encode(westy_workflow_checks(),JSON_THROW_ON_ERROR)),
    ],JSON_THROW_ON_ERROR));
}

function westy_queue_propose(PDO $pdo, array $item, string $kind, int $subject, string $script, string $reason, string $fingerprint = ''): array
{
    $hash = hash('sha256',$script);
    $policy = westy_queue_policy_hash($pdo,$item,$fingerprint);
    $old = tenant_query($pdo,'SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? AND kind=? AND subject_id=? ORDER BY id DESC LIMIT 1',[tenant_require(),$item['id'],$kind,$subject])->fetch(PDO::FETCH_ASSOC);
    if ($old && westy_queue_approval_matches($old,$hash,$policy)) return $old;
    if ($old && $old['status']==='consumed') return $old; // Never propose a second execution for a consumed subject.
    return mp_active_tenant_write($pdo,tenant_require(),static function () use($pdo,$item,$kind,$subject,$script,$reason,$fingerprint,$hash,$policy,$old): array {
        if ($old && in_array($old['status'],['pending','approved'],true)) tenant_query($pdo,"UPDATE westy_queue_approvals SET status='expired' WHERE tenant_id=? AND id=?",[tenant_require(),$old['id']]);
        $impact = westy_queue_impact($kind,(string)$item['rule_key'],$script);
        tenant_query($pdo,'INSERT INTO westy_queue_approvals (tenant_id,item_id,session_id,kind,subject_id,script,script_sha256,policy_sha256,approval_fingerprint,reason,impact,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
            [tenant_require(),$item['id'],$item['session_id'],$kind,$subject,$script,$hash,$policy,$fingerprint,mb_substr($reason,0,2000),$impact,gmdate('Y-m-d H:i:s',time()+WESTY_QUEUE_APPROVAL_SECONDS)]);
        $id=(int)$pdo->lastInsertId();
        westy_diag_session_set_open($pdo,tenant_require(),(int)$item['session_id'],'awaiting_approval');
        tenant_query($pdo,"UPDATE westy_alert_queue_items SET reason='awaiting_approval' WHERE tenant_id=? AND id=? AND status='active'",[tenant_require(),$item['id']]);
        tenant_query($pdo,"UPDATE westy_alert_queues SET reason='awaiting_approval',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?",[tenant_require(),$item['queue_id']]);
        return tenant_query($pdo,'SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND id=?',[tenant_require(),$id])->fetch(PDO::FETCH_ASSOC);
    });
}

function westy_queue_execution_approval(PDO $pdo, array $r, array $job, ?int $printDeliveryAt = null): bool
{
    $sid = (int)($r['session_id']??0);
    // A schedule cannot borrow the selected session's probe or recipe approval.
    if ($sid && ($r['owner_kind'] ?? '') === 'schedule' && westy_queue_active($pdo) !== null) return false;
    if (!$sid) {
        // Customer operations have independent signed authority and a same-device
        // execution fence. An unrelated queue cannot disable their diagnostics.
        if(($r['owner_kind']??'')==='automation'&&array_key_exists('subject_id',$r)&&$r['subject_id']===null)return true;
        // Background self-healing must not run around the selected queue's approval boundary.
        $kind = $r['owner_kind'] ?? '';
        if (!in_array($kind, ['automation','schedule','westy'], true)) return true;
        $queue = westy_queue_active($pdo);
        if ($kind !== 'schedule') return $queue === null;
        $owner = explode(':', (string)($r['owner_token'] ?? ''));
        // Only the case's own check expires with its item. Other computers resume ordinary scheduling.
        if ($queue === null) return $owner[0] !== 'print';
        if ((int)$job['agent_id'] !== (int)$r['agent_id']) return false;
        if ($owner[0] !== 'print') return !westy_queue_schedule_reserved($pdo, $queue, (int)$r['agent_id']);
        return ($job['job_type'] ?? '') === 'powershell'
            && ($owner[1] ?? '') === (string)($queue['active_item_id'] ?? '')
            && !westy_queue_schedule_reserved($pdo, $queue, (int)$r['agent_id'], (string)$job['payload'], $printItemId)
            && $printItemId !== null;
    }
    $i=westy_queue_item_for_session($pdo,$sid);
    if (!$i) return westy_queue_active($pdo)===null;
    if (!westy_queue_session_can_dispatch($pdo,$sid,true,$printDeliveryAt !== null)) return false;
    return westy_queue_item_execution_approval($pdo,$i,$r,$job,$printDeliveryAt);
}

/** The same automatic authority or exact action card is required for execution and observation. */
function westy_queue_item_execution_approval(PDO $pdo,array $i,array $r,array $job,?int $printDeliveryAt): bool
{
    $sid=(int)$i['session_id'];
    $kind=$r['owner_kind']==='automation'?'recipe':'probe';
    if ($kind==='probe' && westy_queue_probe_automatic($pdo,$sid,(int)$r['subject_id'],(string)$job['payload'])) return true;
    if($kind==='recipe'&&westy_queue_recipe_automatic($pdo,$i,(int)$r['subject_id'],(string)$job['payload']))return true;
    $a=tenant_query($pdo,'SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? AND kind=? AND subject_id=? ORDER BY id DESC LIMIT 1',[tenant_require(),$i['id'],$kind,$r['subject_id']])->fetch(PDO::FETCH_ASSOC);
    if (!$a || !in_array($a['status'],['approved','consumed'],true)) return false;
    return westy_queue_approval_matches($a,hash('sha256',$job['payload']),westy_queue_policy_hash($pdo,$i,(string)($r['approval_fingerprint']??'')),
        (int)($job['id']??0), $a['status'] === 'consumed' ? $printDeliveryAt : null);
}

/** Only the original completed job can use this readiness check. Service cards keep their
 * normal expiry. Overdue restart observation can use its independently proven delivery time. */
function westy_queue_service_observation_approval(PDO $pdo,array $r,array $job,array $agent,int $run,?int $deliveredAt=null): bool
{
    if (!$pdo->inTransaction() || $r['owner_kind'] !== 'automation' || empty($r['session_id'])) return false;
    $sid=(int)$r['session_id'];
    $item=westy_queue_item_for_session($pdo,$sid);
    if (!$item || !westy_queue_service_observation_matches($pdo,$item,$r,$job,$agent,$run)) return false;
    if ($item['reason']==='observing_baseline') {
        $q=westy_queue_get($pdo,$item['queue_id']);
        if (!$q || !westy_queue_item_ready($pdo,$q,$item,true)) return false;
    } elseif (!westy_queue_session_can_dispatch($pdo,$sid,true,true)) return false;
    return westy_queue_item_execution_approval($pdo,$item,$r,$job,
            mp_catalog_window_restart($item['rule_key'], $job['payload']) ? $deliveredAt : null);
}

/** Prove the historical job independently of today's queue and case authority. */
function westy_queue_service_observation_matches(PDO $pdo,array $item,array $r,array $job,array $agent,int $run): bool
{
    $sid=(int)$r['session_id'];
    $recipe=westy_repair_recipe($item['rule_key']);
    $deviceWide = mp_catalog_device_wide_helper($item['rule_key'], $job['payload']);
    if (($recipe['value_kind'] ?? null) !== 'service' && !mp_catalog_window_restart($item['rule_key'], $job['payload'])
        && !mp_catalog_update_service($item['rule_key'], $job['payload']) && !$deviceWide && !mp_catalog_data_drive_cleanup($item['rule_key'], $job['payload'])) return false;

    $w=westy_workflow_for_session($pdo,$sid);
    if (!$w || $w['remote_state'] !== 'working' || $w['pending_payload'] !== null
        || (int)$w['alert_id'] !== (int)$item['alert_id'] || $w['customer_id'] !== $item['customer_id']
        || (int)$w['agent_id'] !== (int)$agent['id'] || (int)$w['agent_id'] !== (int)$item['agent_id']) return false;
    $attempt=westy_repair_current_attempt($pdo,$w,true);
    if (!$attempt || (int)$attempt['automation_run_id'] !== $run || !in_array($attempt['state'],['dispatched','observing'],true)) return false;
    $alertState="BINARY a.rule_key=? AND a.status='resolved'";
    if ($item['reason']==='observing_baseline') {
        if (!$deviceWide || $recipe['value_kind']!=='baseline_band' || $attempt['state']!=='observing') return false;
        $alertState="BINARY a.rule_key=? AND a.status IN ('open','acked','resolved')";
    }
    $identity = $deviceWide
        ? "BINARY a.metric_key=? AND LENGTH(COALESCE(a.instance,''))=0 AND LENGTH(o.trigger_instance)=0"
        : "BINARY o.trigger_instance=BINARY a.instance AND BINARY a.rule_key=BINARY CONCAT(a.metric_key,':',a.instance)";
    $fix=tenant_query($pdo,"SELECT j.payload,ex.script_sha256 FROM automation_runs ar
        JOIN jobs j ON j.id=ar.job_id AND j.agent_id=ar.agent_id
        JOIN repair_executions ex ON ex.job_id=j.id AND ex.agent_id=j.agent_id AND ex.subject_id=ar.automation_id
        JOIN alerts a ON a.id=ar.alert_id AND a.agent_id=ar.agent_id
        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id AND BINARY o.trigger_rule_key=BINARY a.rule_key
          AND BINARY o.trigger_metric_key=BINARY a.metric_key
        WHERE ex.tenant_id=? AND ex.session_id=? AND ex.generation=? AND ex.owner_kind='automation'
          AND ar.id=? AND ar.alert_id=? AND ar.agent_id=? AND j.id=? AND ($alertState)
          AND ($identity)
          AND ex.delivered_at IS NOT NULL AND ex.refused_at IS NULL AND j.finished_at>=ex.delivered_at
          AND j.finished_at<=UTC_TIMESTAMP() AND j.job_type='powershell' AND j.status='done' AND j.exit_code=0 FOR UPDATE",
        [tenant_require(),$sid,$r['generation'],$run,$w['alert_id'],$w['agent_id'],$job['id'],$item['rule_key'],
         ...($deviceWide ? [mp_catalog_device_wide_metric($item['rule_key'])] : [])])->fetch(PDO::FETCH_ASSOC);
    require_once __DIR__.'/ai_staff.php';
    return $fix && hash_equals($attempt['script_sha256'],$fix['script_sha256'])
        && hash_equals($fix['payload'],$job['payload']) && ai_staff_execution_recipe($pdo,$r,$fix['payload']) === $recipe;
}

/** Consumption and the original receipt/job commit together. Uncertain retry finds this job. */
function westy_queue_bind_execution(PDO $pdo, array $context, int $jobId, string $script): void
{
    $i=westy_queue_item_for_session($pdo,(int)($context['session_id']??0));
    if (!$i || (($context['kind']??'')==='westy' && westy_queue_probe_automatic($pdo,(int)$context['session_id'],(int)$context['subject_id'],$script))) return;
    $kind=($context['kind']??'')==='automation'?'recipe':'probe';
    if($kind==='recipe'&&westy_queue_recipe_automatic($pdo,$i,(int)$context['subject_id'],$script))return;
    $s=tenant_query($pdo,"UPDATE westy_queue_approvals SET status='consumed',job_id=? WHERE tenant_id=? AND item_id=? AND kind=? AND subject_id=? AND status='approved' AND job_id IS NULL AND expires_at>UTC_TIMESTAMP()",[$jobId,tenant_require(),$i['id'],$kind,$context['subject_id']]);
    if ($s->rowCount()!==1) throw new WestyQueueRefused('approval_expired');
}

/** Refresh every approval fact before accepting the click. No device job is sent by this action. */
function westy_queue_decide(PDO $pdo, string $id, int $uid, string $role, int $approvalId, string $hash, bool $approve): void
{
    mp_active_tenant_write($pdo,tenant_require(),static function () use($pdo,$id,$uid,$role,$approvalId,$hash,$approve): void {
        $q=westy_queue_get($pdo,$id);
        if (!$q) throw new InvalidArgumentException('Queue not found.');
        westy_queue_assert_owner($pdo,$q,$uid,$role);
        $a=tenant_query($pdo,'SELECT a.* FROM westy_queue_approvals a JOIN westy_alert_queue_items i ON i.id=a.item_id WHERE a.tenant_id=? AND i.tenant_id=? AND i.queue_id=? AND a.id=?'.westy_queue_lock_suffix($pdo),[tenant_require(),tenant_require(),$id,$approvalId])->fetch(PDO::FETCH_ASSOC);
        if (!$a || $a['status']!=='pending') throw new WestyQueueRefused('approval_expired');
        $i=westy_queue_item_for_session($pdo,(int)$a['session_id']);
        if (!$i || !hash_equals($a['script_sha256'],$hash) || !hash_equals($hash,hash('sha256',$a['script']))) throw new WestyQueueRefused('approval_expired');
        // Declining grants no execution authority. Staff can decline while offline, paused,
        // expired, or after the sponsor's execution permission was revoked.
        if (!$approve) {
            tenant_query($pdo,"UPDATE westy_queue_approvals SET status='denied',decided_by=?,decided_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=? AND status='pending'",[$uid,tenant_require(),$approvalId]);
            tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='draining',reason='approval_denied' WHERE tenant_id=? AND id=?",[tenant_require(),$i['id']]);
            westy_queue_event($pdo,$q,'denied','none',$uid); return;
        }
        if (!$i || !westy_queue_session_can_dispatch($pdo,(int)$a['session_id'],false)
            || !westy_workflow_can_work($pdo,(int)$a['session_id'])
            || !rt_agent_online((int)$i['agent_id'],tenant_require())
            || !westy_queue_approval_matches($a,$hash,westy_queue_policy_hash($pdo,$i,$a['approval_fingerprint']))) throw new WestyQueueRefused('approval_expired');
        if ($a['kind']==='probe') {
            $p=westy_diag_probe_pending($pdo,(int)$a['session_id']);
            if (!$p || (int)$p['id']!==(int)$a['subject_id'] || !hash_equals($a['script_sha256'],hash('sha256',$p['script']))) throw new WestyQueueRefused('approval_expired');
            require_once __DIR__.'/westy_memory_follow.php';
            if (westy_memory_identity($p['script'])==='schedule' && westy_memory_open($pdo,(int)$i['agent_id'])!==null) throw new WestyQueueRefused('memory_test_open');
        } else {
            $automation=mp_lock_row($pdo,'automations',(int)$a['subject_id']);
            $script=$automation?mp_lock_row($pdo,'scripts',(int)$automation['script_id']):null;
            if (!$script || !hash_equals($a['script_sha256'],hash('sha256',$script['body']))
                || !hash_equals($a['approval_fingerprint'],mp_locked_fingerprint('automation',$automation,$script))) throw new WestyQueueRefused('approval_expired');
        }
        $s=tenant_query($pdo,'UPDATE westy_queue_approvals SET status=?,decided_by=?,decided_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=? AND status=\'pending\' AND expires_at>UTC_TIMESTAMP()',[$approve?'approved':'denied',$uid,tenant_require(),$approvalId]);
        if ($s->rowCount()!==1) throw new WestyQueueRefused('approval_expired');
        tenant_query($pdo,"UPDATE westy_alert_queue_items SET reason='approved' WHERE tenant_id=? AND id=? AND status='active'",[tenant_require(),$i['id']]);
        tenant_query($pdo,"UPDATE westy_alert_queues SET reason='approved',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?",[tenant_require(),$id]);
        westy_queue_event($pdo,$q,'approved','none',$uid);
    });
}

/** Never call the ordinary probe approval API for a queue session. The worker resumes it here. */
function westy_queue_approval_step(PDO $pdo, array $item, ?bool &$scheduleWait=null): bool
{
    $scheduleWait=false;
    $sid=(int)$item['session_id'];
    $a=tenant_query($pdo,'SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? ORDER BY id DESC LIMIT 1',[tenant_require(),$item['id']])->fetch(PDO::FETCH_ASSOC);
    if (!$a) {
        $probe=westy_diag_probe_pending($pdo,$sid);
        if (!$probe) return false;
        westy_queue_propose($pdo,$item,'probe',(int)$probe['id'],$probe['script'],$probe['explanation']);
        return true;
    }
    if ($a['status']==='consumed') {
        $probe=westy_diag_probe_pending($pdo,$sid);
        if (!$probe) return false;
        westy_queue_propose($pdo,$item,'probe',(int)$probe['id'],$probe['script'],$probe['explanation']);
        return true;
    }
    $fresh=westy_queue_propose($pdo,$item,$a['kind'],(int)$a['subject_id'],$a['script'],$a['reason'],$a['approval_fingerprint']);
    if ($fresh['status']!=='approved') return true;
    $scheduleWait=mp_active_tenant_write($pdo,tenant_require(),static function() use($pdo,$item): bool {
        $q=westy_queue_get($pdo,$item['queue_id']);
        $live=repair_execution_schedule_live($pdo,(int)$item['agent_id']);
        // The item and its card stay approved. Only the queue displays the wait.
        if ($q && $q['status']==='running' && (int)$q['active_item_id']===(int)$item['id']
            && ($q['reason']==='schedule_wait')!==$live) {
            tenant_query($pdo,'UPDATE westy_alert_queues SET reason=?,updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?',
                [$live?'schedule_wait':'approved',tenant_require(),$item['queue_id']]);
        }
        return $live;
    });
    if ($scheduleWait) return true;
    if (!westy_queue_session_can_dispatch($pdo,$sid) || !westy_workflow_can_work($pdo,$sid) || !rt_agent_online((int)$item['agent_id'],tenant_require())) return true;
    if ($a['kind']==='recipe') {
        westy_diag_session_set_open($pdo,tenant_require(),$sid,'active');
        $ctx=westy_queue_context($pdo,$item);
        $r=automation_dispatch_candidate((int)$a['subject_id'],$ctx['alert'],$sid);
        if (empty($r['ok'])) throw new WestyQueueRefused('needs_human');
    } else {
        // Decision and durable dispatch are one transaction. A crash cannot leave an approved,
        // unattached probe that a later worker mistakes for another command.
        ai_tenant_context_memo_scope(static fn()=>mp_active_tenant_write($pdo,tenant_require(),static function () use($pdo,$item,$sid,$a): void {
            if (!westy_diag_probe_decide($pdo,(int)$a['subject_id'],$sid,'approved',$a['script_sha256'])) throw new WestyQueueRefused('approval_expired');
            westy_diag_session_set_open($pdo,tenant_require(),$sid,'active');
            $s=westy_diag_session_get($pdo,tenant_require(),$sid);
            mp_job_dispatch_rt($pdo,(int)$item['agent_id'],(int)$s['user_id'],'powershell',$a['script'],['execution'=>['kind'=>'westy','subject_id'=>(int)$a['subject_id'],'session_id'=>$sid,'probe_id'=>(int)$a['subject_id']]]);
        }));
    }
    tenant_query($pdo,"UPDATE westy_alert_queues SET reason='working',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=? AND status='running'",[tenant_require(),$item['queue_id']]);
    tenant_query($pdo,"UPDATE westy_alert_queue_items SET reason='working' WHERE tenant_id=? AND id=? AND status='active'",[tenant_require(),$item['id']]);
    return true;
}

/** Stored auto permits the current reviewed recipe; auto_notify retains the original signature-only
 * automatic rule. Tenant/script approval, caps and ownership still run in the dispatcher. */
function westy_queue_recipe_automatic(PDO $pdo,array $item,int $automationId,string $body): bool
{
    if(!function_exists('westy_autonomy_effective'))require_once __DIR__.'/westy_autonomy.php';
    if(!function_exists('westy_repair_recipe'))require_once __DIR__.'/repair_recipes.php';
    $session=westy_diag_session_get($pdo,tenant_require(),(int)$item['session_id']);
    $recipe=westy_repair_recipe((string)$item['rule_key']);
    if(!$session||!$recipe)return false;
    $level=westy_autonomy_effective($pdo,$session,$recipe['action_class'],$recipe)['level'];
    if(!in_array($level,['auto_notify','auto'],true))return false;
    // A repair after a granted continuation requires its own fresh exact action approval.
    $workflow=westy_workflow_for_session($pdo,(int)$item['session_id']);
    if($workflow){$intent=westy_continuation_current($pdo,$workflow);if($intent&&isset($intent['history']['repair']))return false;}
    if(westy_policy_read($pdo)===null||!westy_repair_recipe_enabled($recipe,$pdo)
        ||!westy_policy_allows($pdo,'automatic_diagnostics')||!westy_policy_allows($pdo,'diagnostics')
        ||($level!=='auto'&&$item['rule_key']!=='av_signature_age_days:Microsoft Defender Antivirus'))return false;
    $automation=mp_lock_row($pdo,'automations',$automationId);
    $script=$automation?mp_lock_row($pdo,'scripts',(int)$automation['script_id']):null;
    if(!$script||$script['body']!==$body||($script['catalog_key']??'')!==$recipe['catalog_key'])return false;
    require_once __DIR__.'/script_catalog.php';
    foreach(mp_builtin_script_catalog() as $entry)if($entry['key']===$recipe['catalog_key'])return mp_catalog_entry_status($entry,$script)==='up_to_date';
    return false;
}

/** Existing recipe selection stays deterministic and keeps every original maintenance/approval gate. */
function westy_queue_recipe_proposal(PDO $pdo, array $workflow, array $choices,bool $automaticOnly=false): bool
{
    $i=westy_queue_item_for_session($pdo,(int)$workflow['session_id']);
    if (!$i) {
        if($automaticOnly)throw new WestyQueueRefused('policy_restricted');
        return false;
    }
    if (!$choices) return false;
    $a=mp_lock_row($pdo,'automations',(int)$choices[0]['automation_id']);
    $s=$a?mp_lock_row($pdo,'scripts',(int)$a['script_id']):null;
    if (!$s) throw new WestyQueueRefused('needs_human');
    if(westy_queue_recipe_automatic($pdo,$i,(int)$a['id'],$s['body']))return false;
    if($automaticOnly)throw new WestyQueueRefused('policy_restricted');
    westy_queue_propose($pdo,$i,'recipe',(int)$a['id'],$s['body'],(string)($s['description']??'Review the exact repair and its expected interruption.'),mp_locked_fingerprint('automation',$a,$s));
    return true;
}

/** Historical queue disposition only: null means unproven, true means another live owner holds it.
 * False permits the existing human-handoff completion, never another execution or repair attempt.
 */
function westy_queue_expired_repair_unsettled(PDO $pdo,array $item,array $r):?bool
{
    $tid=tenant_require();$aid=(int)$item['agent_id'];$sid=(int)$item['session_id'];$now=gmdate('Y-m-d H:i:s');
    if($r['owner_kind']!=='automation'||(int)$r['tenant_id']!==$tid||(int)$r['agent_id']!==$aid
        ||(int)$r['session_id']!==$sid||(int)$r['job_agent']!==$aid
        ||(int)$r['client_id']!==(int)$item['client_id']||$r['customer_id']!==$item['customer_id']||$r['status']!=='expired'
        ||$r['picked_at']!==null||$r['exit_code']!==null||$r['finished_at']===null||$r['finished_at']>$now
        ||$r['delivered_at']!==null||$r['refused_at']!==null||$r['expires_at']>$now
        ||str_starts_with($r['owner_token'],'native:')||!hash_equals($r['script_sha256'],$r['job_script_sha256']))return null;
    $proof=tenant_query($pdo,"SELECT wr.script_sha256,a.script_sha256 AS approved_sha,SHA2(a.script,256) AS approval_body_sha,a.approval_fingerprint
        FROM westy_alert_queue_items i JOIN westy_alert_queues q ON q.id=i.queue_id AND q.tenant_id=i.tenant_id AND q.active_item_id=i.id
        JOIN westy_diag_sessions s ON s.id=i.session_id AND s.tenant_id=i.tenant_id AND s.agent_id=i.agent_id AND s.user_id=q.user_id
        JOIN westy_alert_workflows w ON w.session_id=s.id AND w.id=s.workflow_key AND w.tenant_id=i.tenant_id
            AND w.agent_id=i.agent_id AND w.alert_id=i.alert_id AND w.customer_id=i.customer_id
        JOIN westy_repair_attempts wr ON wr.workflow_id=w.id AND wr.tenant_id=w.tenant_id
        JOIN automation_runs ar ON ar.id=wr.automation_run_id AND ar.alert_id=w.alert_id AND ar.agent_id=w.agent_id
        JOIN automations au ON au.id=ar.automation_id AND au.tenant_id=i.tenant_id
        JOIN westy_queue_approvals a ON a.tenant_id=i.tenant_id AND a.item_id=i.id AND a.session_id=s.id
            AND a.kind='recipe' AND a.subject_id=ar.automation_id AND a.job_id=ar.job_id AND a.status='consumed'
        JOIN agents ag ON ag.id=i.agent_id AND ag.tenant_id=i.tenant_id AND ag.client_id=i.client_id AND ag.is_archived=0
        JOIN clients c ON c.id=i.client_id AND c.tenant_id=i.tenant_id AND c.suite_customer_id=i.customer_id
        WHERE i.tenant_id=? AND i.id=? AND i.queue_id=? AND i.session_id=? AND ar.job_id=? AND ar.automation_id=?
            AND i.status IN ('active','draining') AND q.status IN ('running','paused','stopping')
            AND s.status='error' AND s.closed_at IS NOT NULL AND s.closed_at<=UTC_TIMESTAMP()
            AND wr.state='failed' AND wr.reason='authority_or_ownership_changed'
            AND w.pending_payload IS NULL AND w.remote_state IN ('needs_human','human_owned')
            AND w.ticket_id IS NOT NULL AND w.remote_version>0 LIMIT 2 FOR UPDATE",
        [$tid,$item['id'],$item['queue_id'],$sid,$r['job_id'],$r['subject_id']])->fetchAll(PDO::FETCH_ASSOC);
    if(count($proof)!==1||!hash_equals($r['script_sha256'],$proof[0]['script_sha256'])
        ||!hash_equals($r['script_sha256'],$proof[0]['approved_sha'])||!hash_equals($r['script_sha256'],$proof[0]['approval_body_sha'])
        ||!hash_equals((string)$r['approval_fingerprint'],$proof[0]['approval_fingerprint']))return null;
    require_once __DIR__.'/endpoint_shell.php';
    if(endpoint_shell_installed($pdo)){
        if(tenant_device_has_native_job($pdo,$aid,(int)$r['job_id']))return null;
        $native=tenant_query($pdo,"SELECT action_id FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=?
            AND state IN ('queued','claimed','running') AND expires_at>UTC_TIMESTAMP() LIMIT 1 FOR UPDATE",[$tid,$aid]);
        if($native->fetchColumn()!==false||tenant_device_has_foreign_active_native($pdo,$aid))return true;
    }
    if(tenant_device_has_foreign_live_execution($pdo,$aid))return true;
    $busy=$pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND status IN ('queued','running') LIMIT 1 FOR UPDATE");$busy->execute([$aid]);
    if($busy->fetchColumn()!==false)return true;
    $busy=tenant_query($pdo,"SELECT r.generation FROM repair_executions r JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
        WHERE r.tenant_id=? AND r.agent_id=? AND r.expires_at>UTC_TIMESTAMP() AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
        AND (j.status NOT IN ('done','error') OR j.exit_code IS NULL) LIMIT 1 FOR UPDATE",[$tid,$aid]);
    return $busy->fetchColumn()!==false;
}

/** Cancel only never-delivered work. Delivered/uncertain work is never released on a timer. */
function westy_queue_unsettled(PDO $pdo, array $item, bool $cancelUnsent = false): bool
{
    return mp_active_tenant_write($pdo,tenant_require(),static function () use($pdo,$item,$cancelUnsent): bool {
        $q=$pdo->prepare('SELECT id FROM agents WHERE id=? FOR UPDATE'); $q->execute([$item['agent_id']]);
        $rows=tenant_query($pdo,'SELECT r.*,j.agent_id AS job_agent,j.status,j.exit_code,j.picked_at,j.finished_at,SHA2(j.payload,256) AS job_script_sha256 FROM repair_executions r JOIN jobs j ON j.id=r.job_id WHERE r.tenant_id=? AND r.session_id=?'.westy_queue_lock_suffix($pdo),[tenant_require(),$item['session_id']])->fetchAll(PDO::FETCH_ASSOC);
        $unsettled=false; $linkedLogged=false;
        foreach ($rows as $r) {
            // Skip malformed linked rows before any reservation or job write, and
            // keep their evidence unsettled while processing the remaining rows.
            if (script_runs_job_is_linked($pdo, (int)$r['job_id'])) {
                $unsettled=true;
                if (!$linkedLogged) {
                    error_log('[milepost] Westy queue sweep skipped linked script-run jobs for tenant ' . tenant_require());
                    $linkedLogged=true;
                }
                continue;
            }
            $expired=westy_queue_expired_repair_unsettled($pdo,$item,$r);
            if($expired!==null){$unsettled=$unsettled||$expired;continue;}
            if ($cancelUnsent && $r['delivered_at']===null && $r['refused_at']===null) {
                require_once __DIR__.'/ai_staff.php';
                if($r['refused_at']===null)ai_staff_execution_event($pdo,$r,'refused','queue_stopped');
                tenant_query($pdo,'UPDATE repair_executions SET refused_at=UTC_TIMESTAMP() WHERE tenant_id=? AND generation=? AND delivered_at IS NULL',[tenant_require(),$r['generation']]);
                $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=? AND status='queued'/*script_run_legacy*/"))->execute([$r['job_id']]);
            } elseif (repair_execution_unsettled($r,$pdo)) $unsettled=true;
        }
        return $unsettled;
    });
}

/** Validate retained UNKNOWN evidence without changing or replaying a native result. */
function westy_queue_unknown_evidence(array $native): bool
{
    require_once __DIR__.'/endpoint_terminal.php';
    try{
        $meta=endpoint_terminal_metadata($native);
        if($meta['authority_kind']!=='staff')return false;
        if($native['terminal_progress_json']===null)
            return $native['result_json']===null&&$native['result_hash']===null&&!isset($meta['progress_sha256']);
        $progress=endpoint_terminal_progress(json_decode($native['terminal_progress_json'],true,16,JSON_THROW_ON_ERROR));
        if($progress['action_id']!==$native['action_id']||!hash_equals($meta['fingerprint'],$progress['fingerprint'])
            ||$progress['exit_code']!==null||!in_array($progress['state'],['running','unknown'],true))return false;
        $retained=json_encode($progress,JSON_THROW_ON_ERROR);
        $hash=hash('sha256',$retained);
        $recorded=$meta['progress_sha256']??$hash;
        $pruned=($meta['content_expired']??false)===true;
        // Normal retention removes output, preserving the original frame digest.
        // Its absence is never treated as an empty result or a completed process.
        if ($pruned) {
            if ($progress['stdout']!=='' || $progress['stderr']!=='') return false;
        } elseif (isset($meta['filtered_progress_sha256'])) {
            require_once __DIR__.'/repair_recipes.php';
            // Only catalog bodies whose output is filtered may use this receipt.
            $scriptHash=$native['script_sha256']??null;
            if (!is_string($scriptHash) || westy_update_service_output($scriptHash,'')===null
                || !hash_equals($meta['filtered_progress_sha256'],endpoint_terminal_filtered_progress_hash($scriptHash,$recorded,$retained))) return false;
        } elseif (!hash_equals($recorded,$hash)) return false;
        if($progress['state']==='running')return $native['result_hash']===null&&$native['result_json']===null;
        if(!is_string($native['result_hash'])||!hash_equals($recorded,$native['result_hash']))return false;
        if($native['result_json']===null)return $pruned;
        $result=json_decode($native['result_json'],true,16,JSON_THROW_ON_ERROR);
        $expected=array_intersect_key($progress,array_flip(['state','stdout','stderr','exit_code','duration_ms','truncated']));
        return is_array($result)&&endpoint_terminal_keys($result,array_keys($expected))&&array_replace($expected,$result)===$expected;
    }catch(JsonException|InvalidArgumentException|DesktopRefused){return false;}
}

/** Read-only disposition evidence, never execution release evidence. Caller owns tenant/device locks. */
function westy_queue_unknown_jobs(PDO $pdo,array $item): ?array
{
    if(!$pdo->inTransaction())throw new LogicException('UNKNOWN disposition requires a transaction');
    require_once __DIR__.'/endpoint_shell_alert.php';
    $tid=tenant_require();$sid=(int)$item['session_id'];$aid=(int)$item['agent_id'];
    $agent=$pdo->prepare('SELECT id,client_id FROM agents WHERE id=? AND tenant_id=? FOR UPDATE');$agent->execute([$aid,$tid]);
    $a=$agent->fetch(PDO::FETCH_ASSOC);
    if(!$a||(int)$a['client_id']!==(int)$item['client_id'])return null;
    $customer=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$item['client_id']])->fetchColumn();
    $session=tenant_query($pdo,'SELECT agent_id,user_id FROM westy_diag_sessions WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$sid])->fetch(PDO::FETCH_ASSOC);
    if($customer!==$item['customer_id']||!$session||(int)$session['agent_id']!==$aid)return null;
    if(!endpoint_shell_installed($pdo))return null;
    // Do not expire/retire anything here. A current process, reservation or native
    // claim is distinct from a finished UNKNOWN record, including on this device.
    $busy=$pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND status IN ('queued','running') LIMIT 1 FOR UPDATE");$busy->execute([$aid]);
    if($busy->fetchColumn()!==false)return null;
    $busy=tenant_query($pdo,"SELECT action_id FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=? AND state IN ('queued','claimed','running') LIMIT 1 FOR UPDATE",[$tid,$aid]);
    if($busy->fetchColumn()!==false)return null;
    $rows=tenant_query($pdo,'SELECT r.*,j.agent_id AS job_agent,j.status,j.exit_code,j.picked_at,j.finished_at,j.output,j.payload
        FROM repair_executions r JOIN jobs j ON j.id=r.job_id WHERE r.tenant_id=? AND r.agent_id=?
        AND (r.session_id=? OR (r.expires_at>UTC_TIMESTAMP() AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
            AND (j.status NOT IN (\'done\',\'error\') OR j.exit_code IS NULL))) ORDER BY r.generation FOR UPDATE',[$tid,$aid,$sid])->fetchAll(PDO::FETCH_ASSOC);
    $unknown=[];$covered=[];$now=gmdate('Y-m-d H:i:s');
    foreach($rows as $r){
        if((int)$r['job_agent']!==$aid)return null;
        if(!repair_execution_unsettled($r,$pdo)){$covered[]=(int)$r['job_id'];continue;}
        if($r['expires_at']>$now)return null;
        if((int)$r['session_id']!==$sid)continue; // Old history on this device keeps its own fence.
        if((int)$r['job_agent']!==$aid||(int)$r['client_id']!==(int)$item['client_id']||$r['customer_id']!==$item['customer_id']
            ||$r['owner_kind']!=='westy'||!westy_diag_terminal_status($r['status'])||$r['exit_code']!==null
            ||$r['delivered_at']===null||$r['refused_at']!==null||$r['picked_at']===null||$r['finished_at']===null
            ||$r['finished_at']>$now
            ||!hash_equals($r['script_sha256'],hash('sha256',$r['payload'])))return null;
        $probe=$pdo->prepare('SELECT * FROM westy_diag_probes WHERE session_id=? AND job_id=? FOR UPDATE');$probe->execute([$sid,$r['job_id']]);
        $probes=$probe->fetchAll(PDO::FETCH_ASSOC);
        if(count($probes)!==1||(int)$probes[0]['id']!==(int)$r['subject_id']
            ||!in_array($probes[0]['decision'],['auto','approved'],true)
            ||!hash_equals($r['script_sha256'],$probes[0]['script_sha256']))return null;
        $native=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND job_id=? FOR UPDATE',[$tid,$r['job_id']])->fetchAll(PDO::FETCH_ASSOC);
        if(count($native)!==1)return null;
        $n=$native[0];
        // The native owner token is opaque, not the action ID. Reuse the actual
        // late-result binding check, including the original probe request key.
        try{endpoint_shell_alert_binding($pdo,$n);}catch(DesktopRefused){return null;}
        if(!str_starts_with($r['owner_token'],'native:')||(string)$n['execution_generation']!==(string)$r['generation']
            ||(int)$n['agent_id']!==$aid||(int)$n['client_id']!==(int)$item['client_id']||(int)$n['staff_session_id']!==$sid
            ||(int)$n['staff_user_id']!==(int)$session['user_id']
            ||$n['origin_channel']!=='alert'||!hash_equals($r['script_sha256'],$n['script_sha256'])
            ||!array_key_exists('terminal_progress_json',$n)||!array_key_exists('terminal_dispatched_at',$n)
            ||$n['state']!=='unknown'||$n['claimed_at']===null||$n['started_at']===null||$n['terminal_dispatched_at']===null
            ||$n['finished_at']===null||$n['finished_at']>$now||$n['expires_at']>$now||!westy_queue_unknown_evidence($n))return null;
        $unknown[]=(int)$r['job_id'];
        $covered[]=(int)$r['job_id'];
    }
    // Every unresolved probe must have the exact durable execution/native record.
    $probes=$pdo->prepare("SELECT p.job_id FROM westy_diag_probes p LEFT JOIN jobs j ON j.id=p.job_id
        WHERE p.session_id=? AND p.decision IN ('auto','approved') AND (j.id IS NULL OR j.status NOT IN ('done','error') OR j.exit_code IS NULL) FOR UPDATE");
    $probes->execute([$sid]);
    foreach($probes->fetchAll(PDO::FETCH_COLUMN) as $job)if(!in_array((int)$job,$covered,true))return null;
    return $unknown;
}

/** Finished UNKNOWN can leave the tenant queue only through the existing case handoff.
 * The caller holds the queue/session mutexes. Original execution rows are read-only.
 */
function westy_queue_unknown_handoff(PDO $pdo,array $item): bool
{
    $tid=tenant_require();$sid=(int)$item['session_id'];
    $candidate=mp_active_tenant_write($pdo,$tid,static function()use($pdo,$item,$sid,$tid):?array{
        $q=westy_queue_get($pdo,$item['queue_id']);$i=westy_queue_item_for_session($pdo,$sid);
        if(!$q||!$i||(int)$q['active_item_id']!==(int)$i['id']||!in_array($i['status'],['active','draining'],true))return null;
        $marked=$i['reason']==='execution_unknown';$jobs=westy_queue_unknown_jobs($pdo,$i);
        if(!$marked&&($jobs===null||!$jobs)){
            // Missing/mismatched execution evidence cannot turn a known native
            // UNKNOWN into the normal diagnostic driver's completed-job path.
            if($jobs===null&&endpoint_shell_installed($pdo)){
                $native=tenant_query($pdo,"SELECT action_id FROM endpoint_shell_actions WHERE tenant_id=? AND staff_session_id=? AND state='unknown' LIMIT 1 FOR UPDATE",[$tid,$sid]);
                if($native->fetchColumn()!==false)return ['hold'=>true];
            }
            return null;
        }
        if($jobs===null)return ['hold'=>true];
        $w=westy_workflow_for_session($pdo,$sid);
        if(!$w||(int)$w['agent_id']!==(int)$i['agent_id']||(int)$w['alert_id']!==(int)$i['alert_id']
            ||$w['customer_id']!==$i['customer_id']||(int)$w['ticket_id']<1||!westy_workflow_enabled()||(int)$w['attempts']>=10)return ['hold'=>true];
        return ['item'=>$i,'workflow'=>$w,'marked'=>$marked];
    });
    if($candidate===null)return false;
    if(isset($candidate['hold']))return true;
    $w=$candidate['workflow'];$pending=$w['pending_payload']===null?null:json_decode($w['pending_payload'],true,32,JSON_THROW_ON_ERROR);
    if($pending!==null&&($pending['action']!=='status'&&(!$candidate['marked']||$pending['action']!=='escalate')))return true;
    if($pending===null){
        westy_workflow_enqueue($pdo,$w,'status','Check the original case before handing back an UNKNOWN command outcome.');
    }
    $w=westy_workflow_deliver($pdo,$sid);
    if(!$w||$w['pending_payload']!==null)return true; // Retry the frozen request, never mint another.
    $ready=mp_active_tenant_write($pdo,$tid,static function()use($pdo,$candidate,$w,$sid,$tid):bool{
        $q=westy_queue_get($pdo,$candidate['item']['queue_id']);$i=westy_queue_item_for_session($pdo,$sid);
        $current=westy_workflow_for_session($pdo,$sid);
        if(!$q||!$i||(int)$q['active_item_id']!==(int)$i['id']||!in_array($i['status'],['active','draining'],true)
            ||!$current||$current['id']!==$w['id']||(int)$current['ticket_id']!==(int)$w['ticket_id']
            ||(int)$current['remote_version']!==(int)$w['remote_version']||$current['pending_payload']!==null)return false;
        $jobs=westy_queue_unknown_jobs($pdo,$i);if($jobs===null)return false;
        if($i['reason']!=='execution_unknown'){
            if(!$jobs||!in_array($current['remote_state'],['working','needs_human','human_owned','resolved','closed_no_action','closed_self_recovered'],true))return false;
            westy_diag_session_close($pdo,$tid,$sid,$q['status']==='stopping'?'aborted':'error',null,'escalation:execution_unknown');
            tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='draining',reason='execution_unknown' WHERE tenant_id=? AND id=?",[$tid,$i['id']]);
            mp_audit_write($pdo,$tid,null,(int)$i['agent_id'],'westy_queue_unknown',
                'queue='.$q['id'].' item='.$i['id'].' workflow='.$w['id'].' session='.$sid.' jobs='.implode(',',$jobs),'',true);
            if($current['remote_state']==='working'){
                $unknownSummary='At '.gmdate('Y-m-d\TH:i:s\Z').', diagnostic job(s) '.implode(', ',$jobs)
                    .' were recorded as UNKNOWN by the native runtime, with no confirmed exit. Partial output and any UNKNOWN result remain in the original history. No completion or recovery is claimed. Review that history before more work on this device; do not replay these commands.';
                westy_workflow_enqueue($pdo,$current,'escalate',$unknownSummary);
            }
        }
        return true;
    });
    if(!$ready)return true;
    $w=westy_workflow_deliver($pdo,$sid);
    if(!$w||$w['pending_payload']!==null||!in_array($w['remote_state'],['needs_human','human_owned','resolved','closed_no_action','closed_self_recovered'],true))return true;
    mp_active_tenant_write($pdo,$tid,static function()use($pdo,$candidate,$w,$sid,$tid):void{
        $q=westy_queue_get($pdo,$candidate['item']['queue_id']);$i=westy_queue_item_for_session($pdo,$sid);
        $current=westy_workflow_for_session($pdo,$sid);
        if(!$q||!$i||(int)$q['active_item_id']!==(int)$i['id']||$i['status']!=='draining'||$i['reason']!=='execution_unknown'
            ||!$current||$current['id']!==$w['id']||(int)$current['ticket_id']!==(int)$w['ticket_id']
            ||(int)$current['remote_version']!==(int)$w['remote_version']||$current['pending_payload']!==null
            ||!in_array($current['remote_state'],['needs_human','human_owned','resolved','closed_no_action','closed_self_recovered'],true)||westy_queue_unknown_jobs($pdo,$i)===null)return;
        westy_queue_finish_item($pdo,$i,'needs_human','execution_unknown');
    });
    return true;
}

/** The caller commits the last item and its detached header together. */
function westy_queue_finish_detached(PDO $pdo,string $id): void
{
    tenant_query($pdo,"UPDATE westy_alert_queues q SET reason=IF(status='stopping','stopped','complete'),
        status=IF(status='stopping','stopped','completed'),updated_at=UTC_TIMESTAMP()
        WHERE q.tenant_id=? AND q.id=? AND q.active_tenant IS NULL AND q.status IN ('running','paused','stopping')
          AND NOT EXISTS (SELECT 1 FROM westy_alert_queue_items i WHERE i.tenant_id=q.tenant_id AND i.queue_id=q.id
              AND i.status IN ('pending','active','draining'))",[tenant_require(),$id]);
}

function westy_queue_finish_item(PDO $pdo, array $item, string $status, string $reason): void
{
    mp_active_tenant_write($pdo,tenant_require(),static function () use($pdo,$item,$status,$reason): void {
        $changed=tenant_query($pdo,'UPDATE westy_alert_queue_items SET status=?,reason=?,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=? AND status=?',[$status,$reason,tenant_require(),$item['id'],$item['status']]);
        if ($changed->rowCount()!==1) return; // A newer pause/stop/skip decision wins.
        tenant_query($pdo,"UPDATE westy_alert_queues SET active_item_id=NULL,reason='none',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=? AND active_item_id=?",[tenant_require(),$item['queue_id'],$item['id']]);
        if (in_array($item['reason']??null,['observing_baseline','skipping_baseline'],true))
            westy_queue_finish_detached($pdo,$item['queue_id']);
    });
}

/** Park a settled item. Its active status keeps its device and session fenced. */
function westy_queue_park(PDO $pdo,array $item,string $reason):void
{
    mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$item,$reason):void{
        $q=westy_queue_get($pdo,$item['queue_id']);
        if(!$q||$q['status']!=='running'||(int)$q['active_item_id']!==(int)$item['id']||westy_queue_unsettled($pdo,$item))return;
        $current=tenant_query($pdo,'SELECT status FROM westy_alert_queue_items WHERE tenant_id=? AND id=? FOR UPDATE',[tenant_require(),$item['id']])->fetchColumn();
        if($current!=='active')return;
        tenant_query($pdo,'UPDATE westy_alert_queue_items SET reason=? WHERE tenant_id=? AND id=?',[$reason,tenant_require(),$item['id']]);
        tenant_query($pdo,'UPDATE westy_alert_queues SET active_item_id=NULL,reason=?,updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?',[$reason,tenant_require(),$q['id']]);
    });
}

/** Reacquire one parked item under the queue lock, before any approval consumption or command. */
function westy_queue_select_parked(PDO $pdo,array $queue):?array
{
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$queue):?array{
        $q=westy_queue_get($pdo,$queue['id']);
        if(!$q||$q['active_item_id']!==null)return null;
        $rows=tenant_query($pdo,"SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND status IN ('active','draining') ORDER BY position FOR UPDATE",[tenant_require(),$q['id']])->fetchAll(PDO::FETCH_ASSOC);
        foreach($rows as $item){
            if (in_array($item['reason'],['observing_baseline','skipping_baseline'],true)) continue;
            $ready=$q['status']==='stopping'||!westy_queue_enabled()||$item['status']==='draining';
            if(!$ready&&$q['status']==='running'){
                if($item['reason']==='terminal_offline')$ready=endpoint_terminal_alert_presence($pdo,(int)$item['agent_id']);
                else{
                    $a=tenant_query($pdo,'SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? ORDER BY id DESC LIMIT 1 FOR UPDATE',[tenant_require(),$item['id']])->fetch(PDO::FETCH_ASSOC);
                    $ready=!$a||$a['status']!=='pending'||!westy_queue_approval_matches($a,$a['script_sha256'],westy_queue_policy_hash($pdo,$item,$a['approval_fingerprint']));
                }
                if(time()-strtotime($item['started_at'].' UTC')>WESTY_QUEUE_ITEM_SECONDS)$ready=true;
            }
            if(!$ready)continue;
            tenant_query($pdo,"UPDATE westy_alert_queues SET active_item_id=?,reason=IF(reason='schedule_wait','none',reason),updated_at=UTC_TIMESTAMP()
                WHERE tenant_id=? AND id=? AND active_item_id IS NULL",[$item['id'],tenant_require(),$q['id']]);
            return $item;
        }
        return null;
    });
}

/** Stop must still visit already-active siblings while an uncertain device stays held. */
function westy_queue_rotate_draining(PDO $pdo,array $item):void
{
    mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$item):void{
        $q=westy_queue_get($pdo,$item['queue_id']);$current=westy_queue_item_for_session($pdo,(int)$item['session_id']);
        if(!$q||!$current||(int)$q['active_item_id']!==(int)$current['id']||!in_array($current['status'],['active','draining'],true)
            ||($q['status']!=='stopping'&&$current['status']!=='draining'&&westy_queue_enabled()))return;
        $next=tenant_query($pdo,"SELECT id FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND status IN ('active','draining') AND session_id IS NOT NULL AND id<>?
            AND reason NOT IN ('observing_baseline','skipping_baseline') ORDER BY position>? DESC,position LIMIT 1 FOR UPDATE",
            [tenant_require(),$q['id'],$current['id'],$current['position']])->fetchColumn();
        if($next!==false)tenant_query($pdo,'UPDATE westy_alert_queues SET active_item_id=? WHERE tenant_id=? AND id=? AND active_item_id=?',
            [$next,tenant_require(),$q['id'],$current['id']]);
    });
}

/** Restore an earlier selection when a pending computer is free again. The tenant queue lock serializes selectors. */
function westy_queue_restore_pending(PDO $pdo,?array $current): ?array
{
    $tid=tenant_require();
    $id=tenant_query($pdo,"SELECT q.id FROM westy_alert_queues q
        JOIN westy_alert_queue_items i ON i.tenant_id=q.tenant_id AND i.queue_id=q.id AND i.status='pending'
        WHERE q.tenant_id=? AND q.status='running' AND q.reason='observing_baseline' AND q.active_tenant IS NULL AND q.active_item_id IS NULL
          AND NOT EXISTS (SELECT 1 FROM westy_alert_queue_items held WHERE held.tenant_id=i.tenant_id
              AND held.agent_id=i.agent_id AND held.status IN ('active','draining'))
        ORDER BY q.created_at,i.id LIMIT 1",[$tid])->fetchColumn();
    if ($id===false) return $current;
    return mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$id,$current): ?array {
        $active=westy_queue_active($pdo);
        if (($active['id']??null)!==($current['id']??null) || ($active && !westy_queue_observing_only($pdo,$active))) return $active;
        $prior=westy_queue_get($pdo,$id);
        if (!$prior || $prior['status']!=='running' || $prior['reason']!=='observing_baseline' || $prior['active_tenant']!==null) return $active;
        if ($active) tenant_query($pdo,"UPDATE westy_alert_queues SET active_tenant=NULL,reason='observing_baseline',updated_at=UTC_TIMESTAMP()
            WHERE tenant_id=? AND id=?",[$tid,$active['id']]);
        tenant_query($pdo,"UPDATE westy_alert_queues SET active_tenant=?,reason='none',updated_at=UTC_TIMESTAMP()
            WHERE tenant_id=? AND id=?",[$tid,$tid,$id]);
        return westy_queue_get($pdo,$id);
    });
}

/** Retry final ticket events for locally closed baseline items on their original session. */
function westy_queue_baseline_handoff_outbox(PDO $pdo): void
{
    require_once __DIR__.'/westy_repair.php';
    if (!westy_repair_prestate_columns($pdo)) return;
    $rows=tenant_query($pdo,"SELECT i.* FROM westy_alert_workflows w
        JOIN westy_diag_sessions s ON s.tenant_id=w.tenant_id AND s.agent_id=w.agent_id AND s.id=w.session_id AND s.workflow_key=w.id
        JOIN westy_alert_queue_items i ON i.tenant_id=s.tenant_id AND i.session_id=s.id AND i.agent_id=s.agent_id
            AND i.alert_id=w.alert_id AND i.customer_id=w.customer_id
        WHERE w.tenant_id=? AND i.status IN ('skipped','needs_human') AND i.rule_key LIKE 'baseline:%'
          AND ((w.remote_state='working' AND w.attempts<10 AND (w.pending_payload IS NULL OR w.next_attempt_at IS NULL OR w.next_attempt_at<=?))
              OR (w.remote_state IN ('needs_human','human_owned') AND EXISTS (SELECT 1 FROM westy_repair_attempts r
                  WHERE r.tenant_id=w.tenant_id AND r.workflow_id=w.id AND r.state='observing')))
          AND ((s.status='error' AND EXISTS (SELECT 1 FROM audit_log l WHERE l.tenant_id=s.tenant_id AND l.agent_id=s.agent_id
                  AND l.action='westy_session_closed' AND l.detail IN (CONCAT('session=',s.id,' cause=escalation:not_verified'),
                      CONCAT('session=',s.id,' cause=escalation:stopped'))))
              OR (s.status='done' AND w.remote_state='working'
                  AND CASE WHEN JSON_VALID(w.pending_payload) THEN JSON_UNQUOTE(JSON_EXTRACT(w.pending_payload,'$.action')) END IN ('resolve','escalate')
                  AND EXISTS (SELECT 1 FROM westy_repair_attempts r
                      WHERE r.tenant_id=w.tenant_id AND r.workflow_id=w.id AND r.verified_at IS NOT NULL)))
        ORDER BY (w.remote_state='working') DESC,w.updated_at,w.id LIMIT 5",[tenant_require(),gmdate('Y-m-d H:i:s')]);
    foreach ($rows->fetchAll(PDO::FETCH_ASSOC) as $item) {
        require_once __DIR__.'/baseline_repair.php';
        westy_repair_sweep_row($pdo,'baseline handoff',static fn()=>baseline_repair_deliver_handoff($pdo,$item));
    }
}

/** True while the tenant's work belongs to a queue, including a previous selection observing recovery. */
function westy_queue_tick(PDO $pdo,?bool &$observerSlot=null): bool
{
    $observerSlot=false;
    if (!westy_queue_installed($pdo)) return false;
    require_once __DIR__.'/ai_staff.php';
    ai_staff_retry_queue_stop($pdo);
    if (westy_workflow_enabled()) westy_queue_baseline_handoff_outbox($pdo);
    $observers=tenant_query($pdo,"SELECT i.* FROM westy_alert_queue_items i
        JOIN westy_alert_queues q ON q.tenant_id=i.tenant_id AND q.id=i.queue_id
        WHERE i.tenant_id=? AND i.status IN ('active','draining') AND i.reason IN ('observing_baseline','skipping_baseline')
          AND q.status IN ('running','paused','stopping') ORDER BY i.id",[tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
    foreach ($observers as $item) {
        require_once __DIR__.'/baseline_repair.php';
        baseline_repair_tick_parked($pdo,$item);
    }
    $q=westy_queue_active($pdo);
    if (!$q || ($observers && westy_queue_observing_only($pdo,$q))) {
        $restored=westy_queue_restore_pending($pdo,$q);
        if ($observers && ($restored['id']??null)===($q['id']??null)) {
            $observerSlot=true;
            return true;
        }
        $q=$restored;
    }
    if (!$q) return (bool)$observers;
    westy_queue_tick_foreground($pdo,$q);
    return true;
}

/** Run only the selected queue. The caller has already reconciled the tenant's parked items. */
function westy_queue_tick_foreground(PDO $pdo,array $q): void
{
    if(!ai_staff_installed($pdo)){westy_queue_tick_scoped($pdo);return;}
    $actor=ai_staff_member($pdo,'l1_tech');
    // No roster yet: tick unscoped. Each driver step refuses, so the item drains to needs_human
    // where a person can see it, instead of the queue sitting at running forever.
    if(!$actor){westy_queue_tick_scoped($pdo);return;}
    // L1 is stopped but the queue is not stopping (the Stop could not be pressed for that person):
    // hold the queue as it is. Nothing is planned, sent or marked attempted until Resume or a queue Stop.
    if($actor['status']!=='active'&&$q['status']!=='stopping')return;
    $actor['case_owner_user_id']=(int)$q['user_id'];
    ai_staff_scope($pdo,$actor,static fn()=>westy_queue_tick_scoped($pdo));
}

function westy_queue_tick_errors(PDO $pdo,array $item):array
{
    $q=$pdo->prepare("SELECT COUNT(*) AS failures,MAX(created_at) AS last_error FROM audit_log
        WHERE tenant_id=? AND agent_id=? AND action='westy_queue_tick_error' AND detail LIKE ?");
    $q->execute([tenant_require(),$item['agent_id'],'item='.(int)$item['id'].' class=%']);
    return $q->fetch(PDO::FETCH_ASSOC);
}

function westy_queue_tick_failure(PDO $pdo,array $item,Throwable $e):bool
{
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$item,$e):bool{
        $current=tenant_query($pdo,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND id=? AND agent_id=?'
            .westy_queue_lock_suffix($pdo),[tenant_require(),$item['id'],$item['agent_id']])->fetch(PDO::FETCH_ASSOC);
        if (!$current || !in_array($current['status'],['active','draining'],true)) return false;
        // Anonymous exception class names can contain their source path.
        $class=get_class($e);
        if(str_contains($class,"\0"))$class=get_parent_class($e)?:'Throwable';
        $observer=in_array($current['reason'],['observing_baseline','skipping_baseline'],true);
        $failures=$observer?(int)westy_queue_tick_errors($pdo,$item)['failures']:0;
        if (!$observer || $failures<3) {
            mp_audit_write($pdo,tenant_require(),null,(int)$item['agent_id'],'westy_queue_tick_error',
                'item='.(int)$item['id'].' class='.$class,'',true);
        }
        if ($observer) {
            if ($current['status']==='draining') return true;
            try {
                require_once __DIR__.'/baseline_repair.php';
                $w=westy_workflow_for_session($pdo,(int)$current['session_id']);
                if (!$w || !baseline_repair_item_matches($current,$w)) return true;
                if (baseline_repair_final_ticket($w,westy_repair_current_attempt($pdo,$w))) {
                    if ($w['pending_payload']===null) return false;
                    if ((int)$w['attempts']>=10) return true;
                    $now=gmdate('Y-m-d H:i:s');
                    if ($w['next_attempt_at']!==null && $w['next_attempt_at']>$now) return false;
                    // A local failure can lose a successful receipt. Keep the same event and its remaining sends.
                    tenant_query($pdo,"UPDATE westy_alert_workflows SET next_attempt_at=?,last_error='handoff_tick_retry',updated_at=?
                        WHERE tenant_id=? AND id=? AND pending_payload=?",
                        [gmdate('Y-m-d H:i:s',time()+60),$now,tenant_require(),$w['id'],$w['pending_payload']]);
                    // Repeated tick failures can release the device. Its terminal outbox still owns this event.
                    return $failures>=2 && $w['last_error']==='handoff_tick_retry';
                }
                return !baseline_repair_waiting($pdo,$w,time());
            } catch (TenantScopeMissing|TenantNotScoped|TenantBindInvalid|TenantModeInvalid|TenantLifecycleInvalid|TenantResolverInvalid $scopeError) { throw $scopeError; }
            catch (Throwable $readError) {
                if (!$pdo->inTransaction() || westy_stop_retryable_database_error($readError)) throw $readError;
                // Without a readable deadline, allow two retries before handing off.
                return $failures>=2;
            }
        }
        if ($current['status']!=='active') return false;
        if (!($e instanceof WestyQueueRefused) && westy_queue_baseline_waiting($pdo,$item)) return false;
        $timedOut=time()-strtotime($current['started_at'].' UTC')>=WESTY_QUEUE_ITEM_SECONDS;
        if (!($e instanceof WestyQueueRefused) && !$timedOut && (int)westy_queue_tick_errors($pdo,$item)['failures']<3) return false;
        $reason=$e instanceof WestyQueueRefused?$e->reason:($timedOut?'time_limit':'needs_human');
        tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='draining',reason=? WHERE tenant_id=? AND id=? AND status='active'",
            [$reason,tenant_require(),$item['id']]);
        return true;
    });
}

function westy_queue_baseline_waiting(PDO $pdo,array $item): bool
{
    if (!str_starts_with($item['rule_key']??'','baseline:')) return false;
    require_once __DIR__.'/baseline_repair.php';
    if (mp_baseline_alert_metric($item['rule_key'])===null) return false;
    $workflow=westy_workflow_for_session($pdo,(int)$item['session_id']);
    return $workflow && baseline_repair_waiting($pdo,$workflow,time());
}

function westy_queue_tick_scoped(PDO $pdo): void
{
    $q=westy_queue_active($pdo);
    if (!$q) return;
    $item=$q['active_item_id']?tenant_query($pdo,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND id=?',[tenant_require(),$q['active_item_id']])->fetch(PDO::FETCH_ASSOC):null;
    if(!$item){$item=westy_queue_select_parked($pdo,$q);$q=westy_queue_get($pdo,$q['id']);}
    if ($item) {
        $sid=(int)$item['session_id'];
        $lock=diag_lock($pdo,'session:'.$sid);
        if ($lock===null) return;
        try {
            $mac=westy_queue_mac_services($pdo,$item);
            if ($mac) {
                require_once __DIR__.'/westy_mac_services.php';
                // Probe before reconciliation can wait on another ticket delivery.
                mp_active_tenant_write($pdo,tenant_require(),static fn()=>westy_workflow_for_session($pdo,$sid,true));
            }
            if ($q['status']==='running' && $item['status']==='active' && westy_queue_enabled()
                && time()-strtotime($item['started_at'].' UTC')<WESTY_QUEUE_ITEM_SECONDS) {
                $errors=westy_queue_tick_errors($pdo,$item);
                if ($errors['last_error']!==null && time()-strtotime($errors['last_error'].' UTC')<((int)$errors['failures']===1?60:240)) return;
            }
            require_once __DIR__.'/westy_adaptive.php';
            $adaptiveUnknown=westy_adaptive_unknown_continuation($pdo,$item);
            if(!$adaptiveUnknown&&westy_queue_unknown_handoff($pdo,$item)){westy_queue_rotate_draining($pdo,$item);return;}
            $stop=$q['status']==='stopping' || $item['status']==='draining' || !westy_queue_enabled();
            if (!$stop) {
                try {
                    if(!westy_automatic_queue_permitted($pdo,$q['id']))throw new WestyQueueRefused('policy_restricted');
                    if ($mac && $q['status']==='running') mp_active_tenant_write($pdo,tenant_require(),static fn()=>westy_mac_services_assert_review($pdo,$item,$q));
                    else {
                        westy_queue_assert_sponsor($pdo,(int)$q['user_id'],$q);
                        westy_queue_context($pdo,$item);
                    }
                }
                catch (WestyQueueRefused $e) {
                    westy_queue_tick_failure($pdo,$item,$e);
                    $item['reason']=$e->reason;$item['status']='draining';$stop=true;
                }
            }
            if ($stop) {
                if($q['status']==='stopping'){
                    require_once __DIR__.'/westy_stop.php';
                    try{westy_stop_cancel($pdo,$item);}catch(Throwable){error_log('[milepost] Westy Stop cancellation retry deferred for item '.(int)$item['id']);}
                }
                if (westy_queue_unsettled($pdo,$item,true)) {
                    // A stopped unknown job keeps its own fence; it cannot prevent
                    // cancellation/handoff of every other parked device.
                    westy_queue_rotate_draining($pdo,$item);
                    return;
                }
                westy_diag_session_close($pdo,tenant_require(),$sid,'aborted',null,'escalation:stopped');
                $w=westy_workflow_reconcile($pdo,westy_diag_session_get($pdo,tenant_require(),$sid));
                if ($w && $w['pending_payload']!==null && (int)$w['attempts']<10) return;
                westy_queue_finish_item($pdo,$item,in_array($item['reason'],['skipping','skipped'],true)?'skipped':'needs_human',$item['reason']==='none'?'stopped':$item['reason']);
                return;
            }
            // Reconciliation may observe completion/takeover while paused, but never sends a command.
            $s=westy_diag_session_get($pdo,tenant_require(),$sid);
            $w=westy_workflow_reconcile($pdo,$s,null,$selfRecoveryHandled);
            if (!$adaptiveUnknown&&westy_queue_unsettled($pdo,$item)) return;
            if ($w && $w['pending_payload']===null && $w['remote_state']==='closed_no_action') {
                westy_queue_finish_item($pdo,$item,'seen','seen'); return;
            }
            if ($w && $w['pending_payload']===null && $w['remote_state']==='closed_self_recovered') {
                westy_queue_finish_item($pdo,$item,'seen','self_recovered'); return;
            }
            if ($w && $w['pending_payload']===null && $w['remote_state']==='resolved') {
                westy_queue_finish_item($pdo,$item,'verified','verified'); return;
            }
            if (!$w || (int)$w['attempts']>=10 || in_array($w['remote_state'],['human_owned','needs_human'],true)) {
                westy_diag_session_close($pdo,tenant_require(),$sid,'error',null);
                $reason=in_array($item['reason'],['mac_services','mac_services_error'],true)?$item['reason']:'needs_human';
                if (($w['last_error']??null)==='claim_refused:human_owns_ticket'
                    && (westy_workflow_alert($pdo,(int)$item['alert_id'])['status']??null)==='resolved') $reason='alert_resolved';
                westy_queue_finish_item($pdo,$item,'needs_human',$reason); return;
            }
            // A closed diagnostic waiting on monitoring or a fresh ownership read has no diagnostic turn to run.
            if ($selfRecoveryHandled) return;
            if (westy_queue_baseline_waiting($pdo,$item)) {
                westy_queue_park($pdo,$item,'observing_baseline');
                return;
            }
            if ($q['status']==='running' && $mac) {
                ai_staff_session_scope($pdo,$s,static fn()=>westy_mac_services_step($pdo,$sid));
                return;
            }
            // This item is already observing. Keep its slot for the next scheduled sample,
            // including a late clear, until the fix's existing bounded evidence window ends.
            require_once __DIR__.'/repair_recipes.php';
            if (isset(westy_repair_evidence_checks()[$item['rule_key'] ?? '']) && mp_active_tenant_write($pdo,tenant_require(),
                static fn() => westy_queue_print_verify_agent($pdo,westy_queue_active($pdo),null) === (int)$item['agent_id'])) return;
            if (time()-strtotime($item['started_at'].' UTC')>WESTY_QUEUE_ITEM_SECONDS) {
                tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='draining',reason='time_limit' WHERE tenant_id=? AND id=? AND status='active'",[tenant_require(),$item['id']]); return;
            }
            if ($q['status']!=='running') return;
            if (westy_queue_approval_step($pdo,$item,$scheduleWait)) {
                if ($scheduleWait) return;
                $pending=westy_diag_probe_pending($pdo,$sid);
                $approval=tenant_query($pdo,"SELECT id FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? AND status='pending' LIMIT 1",[tenant_require(),$item['id']])->fetchColumn();
                if($pending||$approval!==false)westy_queue_park($pdo,$item,'awaiting_approval');
                return;
            }
            $agent=diag_load_agent($pdo,tenant_require(),(int)$item['agent_id']);
            $terminalOffline=$agent && endpoint_terminal_alert_target($pdo,$agent) && !endpoint_terminal_alert_presence($pdo,(int)$item['agent_id']);
            require_once __DIR__.'/westy_case_verdict.php';
            if ($agent && $w && isset(westy_case_verdict_checks()[$item['rule_key']])
                && ((mp_os_name_is_server((string)$agent['os_name']) && (in_array($item['rule_key'],mp_catalog_update_service_rules(),true)
                        || ($item['rule_key']==='script_signal' && westy_restart_signal_server($pdo,$w,$agent))))
                    || ($terminalOffline && westy_case_check_can_finish_offline($pdo,$w,$item['rule_key'])))) {
                diag_poll_step($pdo,tenant_require(),(int)$q['user_id'],$s,true);
                return;
            }
            if(westy_queue_is_automatic($pdo,$q['id'])&&westy_diag_probe_count($pdo,$sid)===0
                &&(!$agent||!westy_adaptive_intake_ready($pdo,$agent))){
                westy_queue_park($pdo,$item,'terminal_offline');return;
            }
            if ($terminalOffline) {
                westy_queue_park($pdo,$item,'terminal_offline');return;
            }
            diag_poll_step($pdo,tenant_require(),(int)$q['user_id'],$s,true);
        } catch (Throwable $e) {
            if (($mac??false) && $e instanceof PDOException && (int)($e->errorInfo[1]??0)===3572) return;
            if(westy_stop_retryable_database_error($e))throw $e;
            if ($item['status']==='active') westy_queue_tick_failure($pdo,$item,$e);
        } finally { diag_unlock($pdo,$lock); }
        return;
    }
    if ($q['status']==='stopping' || !westy_queue_enabled()) {
        // Stop remains reachable if another process still owns a parked session's lock or its handoff is pending.
        tenant_query($pdo,"UPDATE westy_alert_queues q SET status='stopped',reason='stopped',active_tenant=NULL,updated_at=UTC_TIMESTAMP()
            WHERE q.tenant_id=? AND q.id=? AND NOT EXISTS (SELECT 1 FROM westy_alert_queue_items i
                WHERE i.tenant_id=q.tenant_id AND i.queue_id=q.id AND i.status IN ('active','draining')
                  AND i.reason IN ('observing_baseline','skipping_baseline'))",[tenant_require(),$q['id']]);
        return;
    }
    if ($q['status']!=='running') return;
    try {
        if(!westy_automatic_queue_permitted($pdo,$q['id']))throw new WestyQueueRefused('policy_restricted');
        westy_queue_assert_sponsor($pdo,(int)$q['user_id'],$q);
    }
    catch (WestyQueueRefused $e) {
        tenant_query($pdo,"UPDATE westy_alert_queues SET status='paused',reason=?,generation=generation+1 WHERE tenant_id=? AND id=? AND status='running'",[$e->reason,tenant_require(),$q['id']]); return;
    }
    $items=tenant_query($pdo,"SELECT i.* FROM westy_alert_queue_items i WHERE i.tenant_id=? AND i.queue_id=? AND i.status='pending'
        AND NOT EXISTS (SELECT 1 FROM westy_alert_queue_items held WHERE held.tenant_id=? AND held.agent_id=i.agent_id AND held.status IN ('active','draining'))
        ORDER BY i.position",[tenant_require(),$q['id'],tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
    if (!$items) {
        $held=tenant_query($pdo,"SELECT id FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND status IN ('pending','active','draining') LIMIT 1",[tenant_require(),$q['id']])->fetchColumn();
        if ($held===false) {
            tenant_query($pdo,"UPDATE westy_alert_queues SET status='completed',reason='complete',active_tenant=NULL,updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=? AND status='running'",[tenant_require(),$q['id']]);
            return;
        }
    }
    $blocked=$items[0]??null;
    foreach ($items as $item) {
        if (westy_queue_try_pending($pdo,$q,$item)) {
            $blocked=null;
            break;
        }
    }
    if (!$blocked && $q['reason']!=='schedule_wait') return;
    // Only consecutive ticks with every candidate busy count toward the start wait.
    mp_active_tenant_write($pdo,tenant_require(),static function() use($pdo,$q,$blocked): void {
        $current=$blocked ? westy_queue_lock_pending($pdo,$q,$blocked) : null;
        // A sibling may have finished since the card was parked and cleared the queue message.
        if ($current && ($current['reason']==='awaiting_approval' || tenant_query($pdo,
            "SELECT id FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND status='active' AND reason='awaiting_approval' LIMIT 1".westy_queue_lock_suffix($pdo),
            [tenant_require(),$q['id']])->fetchColumn()!==false)) return;
        if (!$current || !repair_execution_schedule_live($pdo,(int)$blocked['agent_id'])) {
            if ($q['reason']==='schedule_wait') {
                tenant_query($pdo,"UPDATE westy_alert_queues SET reason='none',updated_at=UTC_TIMESTAMP()
                    WHERE tenant_id=? AND id=? AND generation=? AND status='running' AND active_item_id IS NULL AND reason='schedule_wait'",
                    [tenant_require(),$q['id'],$q['generation']]);
            }
            return;
        }
        if ($current['reason']!=='schedule_wait') {
            tenant_query($pdo,"UPDATE westy_alert_queues SET reason='schedule_wait',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?",[tenant_require(),$q['id']]);
        } elseif (time()-strtotime($current['updated_at'].' UTC')>=WESTY_QUEUE_SCHEDULE_WAIT_SECONDS) {
            westy_queue_finish_item($pdo,$blocked,'deferred','device_busy');
            tenant_query($pdo,"UPDATE westy_alert_queues SET reason='none',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?",[tenant_require(),$q['id']]);
        }
    });
}

/** Under the tenant lock, recheck the same turn before starting or deferring an item. */
function westy_queue_lock_pending(PDO $pdo,array $q,array $item): ?array
{
    $current=westy_queue_get($pdo,$q['id']);
    if (!$current || $current['status']!=='running' || $current['active_item_id']!==null
        || (int)$current['active_tenant']!==tenant_require() || (int)$current['generation']!==(int)$q['generation']) return null;
    $status=tenant_query($pdo,'SELECT status FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND id=?'.westy_queue_lock_suffix($pdo),
        [tenant_require(),$q['id'],$item['id']])->fetchColumn();
    return $status==='pending' ? $current : null;
}

/** Return false only when a scheduled job lets the next computer take this turn. */
function westy_queue_try_pending(PDO $pdo,array $q,array $item): bool
{
    $lock=diag_lock($pdo,'start-agent:'.$item['agent_id']);
    if ($lock===null) return true;
    try {
        $ctx=westy_queue_context($pdo,$item);
        if(westy_queue_client_paused($pdo,(int)$item['client_id']))throw new WestyQueueRefused('client_stopped');
        $macOwner=westy_queue_mac_services($pdo,$item)?(int)$q['user_id']:null;
        $reasons=westy_queue_readiness($pdo,$ctx,true,null,$macOwner);
        if ($reasons) throw new WestyQueueRefused($reasons[0]);
        $existing=tenant_query($pdo,'SELECT session_id FROM westy_alert_workflows WHERE tenant_id=? AND alert_id=?',[tenant_require(),$item['alert_id']])->fetchColumn();
        if ($existing!==false) throw new WestyQueueRefused('existing_session');
        if (!diag_rate_ok((int)$q['user_id'])) return true;
        return ai_tenant_context_memo_scope(static fn()=>mp_active_tenant_write($pdo,tenant_require(),static function () use($pdo,$q,$item): bool {
            $current=westy_queue_lock_pending($pdo,$q,$item);
            if (!$current) return true;
            westy_queue_assert_sponsor($pdo,(int)$current['user_id'],$current);
            $ctx=westy_queue_context($pdo,$item);
            if(westy_queue_client_paused($pdo,(int)$item['client_id'],true))throw new WestyQueueRefused('client_stopped');
            $macOwner=westy_queue_mac_services($pdo,$item)?(int)$current['user_id']:null;
            $currentReasons=westy_queue_readiness($pdo,$ctx,false,null,$macOwner);
            if ($currentReasons) throw new WestyQueueRefused($currentReasons[0]);
            if (repair_execution_schedule_live($pdo,(int)$item['agent_id'])) return false;
            try { repair_execution_staff_assert_idle($pdo,(int)$item['agent_id'],(int)$current['user_id']); }
            catch (Throwable) { throw new WestyQueueRefused('device_busy'); }
            $sid=westy_diag_session_create($pdo,tenant_require(),(int)$q['user_id'],(int)$item['agent_id'],mb_substr('Troubleshoot this alert: '.$ctx['alert']['message'],0,2000),westy_autonomy_level($pdo,['user_id'=>$q['user_id']],$current));
            westy_workflow_attach($pdo,$sid,$ctx['alert']);
            tenant_query($pdo,"UPDATE westy_alert_queue_items SET status='active',session_id=?,rule_sha256=?,started_at=UTC_TIMESTAMP(),reason='none' WHERE tenant_id=? AND id=?",[$sid,westy_queue_rule_hash($ctx),tenant_require(),$item['id']]);
            tenant_query($pdo,"UPDATE westy_alert_queues SET active_item_id=?,reason='none',updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?",[$item['id'],tenant_require(),$q['id']]);
            return true;
        }));
    } catch (WestyQueueRefused $e) {
        westy_queue_finish_item($pdo,$item,'deferred',$e->reason);
        return true;
    }
    finally { diag_unlock($pdo,$lock); }
}

function westy_queue_snapshot(PDO $pdo, array $queue): array
{
    $items=tenant_query($pdo,'SELECT i.id,i.position,i.alert_id,i.agent_id,i.client_id,c.name AS client_name,i.device_name,i.alert_message,i.status,i.reason,i.session_id,i.started_at,i.finished_at FROM westy_alert_queue_items i LEFT JOIN clients c ON c.id=i.client_id AND c.tenant_id=? WHERE i.tenant_id=? AND i.queue_id=? ORDER BY i.position',[tenant_require(),tenant_require(),$queue['id']])->fetchAll(PDO::FETCH_ASSOC);
    foreach ($items as &$i) $i['message']=westy_queue_reason($i['reason']);
    unset($i);
    $approvals=tenant_query($pdo,"SELECT a.id,a.item_id,a.kind,a.script,a.script_sha256,a.reason,a.impact,a.status,a.expires_at FROM westy_queue_approvals a
        JOIN westy_alert_queue_items i ON i.id=a.item_id AND i.tenant_id=a.tenant_id WHERE a.tenant_id=? AND i.tenant_id=? AND i.queue_id=? AND i.status='active'
        AND a.status IN ('pending','approved') ORDER BY i.position,a.id",[tenant_require(),tenant_require(),$queue['id']])->fetchAll(PDO::FETCH_ASSOC);
    foreach($approvals as &$a)$a['expired']=strtotime($a['expires_at'].' UTC')<=time();unset($a);
    return ['ok'=>true,'queue'=>['id'=>$queue['id'],'status'=>$queue['status'],'reason'=>$queue['reason'],'message'=>westy_queue_reason($queue['reason']),'active_item_id'=>$queue['active_item_id'],'created_at'=>$queue['created_at'],'updated_at'=>$queue['updated_at']], 'items'=>$items,'approval'=>$approvals[0]??null,'approvals'=>$approvals];
}
