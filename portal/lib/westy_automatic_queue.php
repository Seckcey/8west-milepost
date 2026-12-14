<?php
/** Bounded automatic intake uses the same durable queue, approvals and Stop controls as staff. */
declare(strict_types=1);
require_once __DIR__.'/automation_alert_age.php';
require_once __DIR__.'/westy_queue_policy.php';

function westy_automatic_rule_supported(string $rule,string $platform='windows'): bool
{
    require_once __DIR__.'/westy_routes.php';
    return westy_route_mode($rule,$platform)!==null;
}

/** Only the first automatic admission starts the 24-hour clock. Later queues may continue it.
 * Inside the tenant write, current reads include any admission committed while acquiring the lock. */
function westy_automatic_route_counts(PDO $pdo):array
{
    $lock=$pdo->inTransaction()?ai_staff_share_lock($pdo):'';
    $q=tenant_query($pdo,"SELECT i.agent_id,i.client_id,i.rule_key FROM westy_automatic_queue_origins o
        JOIN westy_alert_queue_items i ON i.queue_id=o.queue_id AND i.tenant_id=o.tenant_id
        WHERE o.tenant_id=? AND o.created_at>=? AND NOT EXISTS (
            SELECT 1 FROM westy_alert_queue_items p JOIN westy_automatic_queue_origins po
                ON po.queue_id=p.queue_id AND po.tenant_id=p.tenant_id
            WHERE p.tenant_id=i.tenant_id AND p.alert_id=i.alert_id AND p.id<i.id".$lock.')'.$lock,
        [tenant_require(),gmdate('Y-m-d H:i:s',time()-86400)]);
    $counts=['tenant'=>0,'clients'=>[],'devices'=>[]];
    foreach($q as $row){
        // The automatic origin freezes admission. Only a Mac could have entered with this key.
        if(westy_route_diagnose_only($row['rule_key'],$row['rule_key']==='native_failed_services'?'macos':'windows')){
            westy_automatic_count_case($counts,(int)$row['client_id'],(int)$row['agent_id'],$row['rule_key']);
        }
    }
    return $counts;
}

function westy_automatic_count_case(array &$counts,int $client,int $agent,string $rule):void
{
    $rule=strtolower($rule); // Windows log names and the stored alert key are case-insensitive.
    ++$counts['tenant'];
    $counts['clients'][$client]=($counts['clients'][$client]??0)+1;
    $counts['devices'][$agent][$rule]=($counts['devices'][$agent][$rule]??0)+1;
}

/** The preview and the locked selection each build a fresh budget, including this tick's picks. */
function westy_automatic_route_admit(PDO $pdo,array $context,?bool $continuation,?array &$budget):bool
{
    $rule=(string)$context['alert']['rule_key'];
    if(!westy_route_diagnose_only($rule,$rule==='native_failed_services'?mp_agent_platform($context['agent']):'windows'))return true;
    $budget??=['caps'=>ai_staff_diagnose_only_caps(),'counts'=>null];
    $caps=$budget['caps'];
    if(in_array(0,$caps,true))return false;
    if($continuation===null){
        $continuation=tenant_query($pdo,'SELECT i.id FROM westy_alert_queue_items i
            JOIN westy_automatic_queue_origins o ON o.tenant_id=i.tenant_id AND o.queue_id=i.queue_id
            WHERE i.tenant_id=? AND i.agent_id=? AND i.alert_id=? LIMIT 1',
            [tenant_require(),$context['agent']['id'],$context['alert']['id']])->fetchColumn()!==false;
    }
    if($continuation)return true;
    $client=(int)$context['agent']['client_id'];
    $agent=(int)$context['agent']['id'];
    $budget['counts']??=westy_automatic_route_counts($pdo);
    $counts=&$budget['counts'];
    if($counts['tenant'] >= $caps['diagnose_only_tenant_day']
        || ($counts['clients'][$client]??0) >= $caps['diagnose_only_client_day']
        || ($counts['devices'][$agent][strtolower($rule)]??0) >= $caps['diagnose_only_device_rule_day'])return false;
    westy_automatic_count_case($counts,$client,$agent,$rule);
    return true;
}

/** 0 is a new alert; a positive id is an untouched, never-started predecessor.
 * false leaves manual, stopped, historical, reassigned or uncertain work alone.
 * The caller holds the tenant transaction as well as the shared queue mutex.
 */
function westy_automatic_queue_predecessor(PDO $pdo,array $context,int $userId): int|false
{
    if(!$pdo->inTransaction())throw new LogicException('Continuation requires the intake transaction');
    $tenant=tenant_require();$alert=$context['alert'];$agent=$context['agent'];
    if(tenant_query($pdo,'SELECT id FROM westy_alert_workflows WHERE tenant_id=? AND alert_id=? LIMIT 1 FOR UPDATE',
        [$tenant,$alert['id']])->fetchColumn()!==false)return false;
    $last=tenant_query($pdo,'SELECT id FROM westy_alert_queue_items WHERE tenant_id=? AND alert_id=? ORDER BY id DESC LIMIT 1 FOR UPDATE',
        [$tenant,$alert['id']])->fetchColumn();
    if($last===false)return 0;
    // Every previous item must have stopped before creating a session. Looking
    // only at the latest row could hide a prior human decision or execution.
    $blocked=tenant_query($pdo,"SELECT i.id FROM westy_alert_queue_items i
        JOIN westy_alert_queues q ON q.id=i.queue_id AND q.tenant_id=i.tenant_id
        LEFT JOIN westy_automatic_queue_origins o ON o.queue_id=q.id AND o.tenant_id=q.tenant_id
        WHERE i.tenant_id=? AND i.alert_id=? AND (i.status<>'deferred'
            OR i.reason NOT IN ('device_busy','device_offline') OR i.session_id IS NOT NULL
            OR i.started_at IS NOT NULL OR i.finished_at IS NULL OR q.status<>'completed'
            OR q.reason<>'complete' OR q.active_tenant IS NOT NULL OR o.queue_id IS NULL
            OR i.agent_id<>? OR i.client_id<>? OR NOT(i.customer_id<=>?) OR i.rule_key<>?)
        LIMIT 1 FOR UPDATE",[$tenant,$alert['id'],$agent['id'],$agent['client_id'],$alert['suite_customer_id'],$alert['rule_key']])->fetchColumn();
    if($blocked!==false)return false;
    // The staff check honors current native leases without expiring historical rows.
    try{repair_execution_staff_assert_idle($pdo,(int)$agent['id'],$userId);}
    catch(RuntimeException){return false;}
    return (int)$last;
}

/** Serialize the rolling 24-hour check and insert, using the tenant's existing write lock. */
function westy_intake_audit_once(PDO $pdo,string $action,string $detail):bool
{
    $tid=tenant_require();
    try{
        return mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$action,$detail):bool{
            $seen=$pdo->prepare('SELECT id FROM audit_log WHERE tenant_id=? AND created_at>=? AND action=? AND detail=? LIMIT 1');
            $seen->execute([$tid,gmdate('Y-m-d H:i:s',time()-86400),$action,$detail]);
            if($seen->fetchColumn()!==false)return false;
            match($action){
                'westy_intake_refused'=>mp_audit_write($pdo,$tid,null,null,'westy_intake_refused',$detail,'',true),
                'westy_intake_blocked'=>mp_audit_write($pdo,$tid,null,null,'westy_intake_blocked',$detail,'',true),
                'westy_claim_alarm'=>mp_audit_write($pdo,$tid,null,null,'westy_claim_alarm',$detail,'',true),
            };
            return true;
        });
    }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){error_log('[milepost] westy_intake_audit_unavailable');return false;}
}

/** Schedule one tenant under its queue mutex. The cron reports the admission outcome even when a queue owns the driver. */
function westy_workflow_schedule_tick(PDO $pdo): array
{
    $result=['drive'=>false,'policy'=>null,'refused'=>false,'blocked'=>null,'read_failed'=>false];
    $queue=westy_queue_tick($pdo,$observerSlot);
    // A queued case keeps its driver. A continuation checks its own current authority.
    $driveWorkflows=(!$queue || $observerSlot) && !westy_continuation_tick($pdo) && westy_workflow_enabled();
    if ($driveWorkflows) {
        if (!westy_workflow_available($pdo)) throw new RuntimeException('Workflow storage unavailable.');
        if (!$queue) westy_repair_recurrences($pdo);
    }
    // Terminal records must still converge when a stopped or closed case has lost its driver.
    require_once __DIR__.'/ai_staff.php';
    ai_staff_record_after($pdo,static fn()=>westy_repair_fact_sweep($pdo),'Repair fact sweep unavailable');
    ai_staff_record_after($pdo,static fn()=>westy_repair_rollback_outcomes($pdo),'Repair undo reconciliation unavailable');
    if (!$driveWorkflows) return $result;
    if (!ai_enabled() || empty(ai_assistant_gate((string)(ai_assistant_approval_state()['state'] ?? ''))['ok'])) return $result;
    /* Installed policies use current admission and supported rules. Before migration,
     * only the existing explicit pilot configuration may start unattended sessions. */
    $tenantPolicy=$result['policy']=westy_policy_read($pdo);
    if($tenantPolicy!==null){
        // Read before trying a candidate: a broken fence must leave the rest of the tenant's work runnable.
        $block=null;
        try{
            if(ai_staff_intake_allowed($pdo)&&westy_automatic_intake_state($pdo,$tenantPolicy)!==null){
                $block=westy_intake_block($pdo,null,$observerSlot?westy_queue_observer_sessions($pdo):[]);
            }
        }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
        catch(Throwable){
            $result['read_failed']=true;
        }
        if (!$result['read_failed'] && ($new=westy_automatic_queue_start($pdo,$refusal))!==null) {
            if ($observerSlot) westy_queue_tick_foreground($pdo,$new);
            return $result;
        }
        $result['refused']=($refusal??null)!==null;
        // An operator may have pressed Stop while candidates were being checked.
        if(($block['alarm']??false)&&ai_staff_intake_allowed($pdo)
            &&westy_automatic_intake_state($pdo,westy_policy_read($pdo))!==null){
            $detail='reason='.$block['reason'].' kind='.$block['kind'].' session='.$block['session_id']
                .' job='.($block['job_id']??'none');
            $result['blocked']=$detail.' since='.$block['since'];
            westy_intake_audit_once($pdo,'westy_intake_blocked',$detail);
        }
    }
    $result['drive']=!$observerSlot;
    return $result;
}

/** Caller owns the shared queue mutex. Continuations receive fresh identities;
 * existing sessions, human decisions and actual execution fences are never reset.
 */
function westy_automatic_queue_start(PDO $pdo,?array &$refusal=null): ?array
{
    require_once __DIR__.'/ai_staff.php';
    $refusal=null;
    try{
        if(!ai_staff_intake_allowed($pdo))return null;
        return westy_automatic_queue_start_scoped($pdo);
    }catch(AiStaffRefused|WestyQueueRefused $e){
        // AiStaffRefused stores its code in the message. Only known codes may leave this boundary.
        if($e instanceof WestyQueueRefused)$reason=westy_queue_reason($e->reason)!==westy_queue_reason('')?$e->reason:'queue_refused';
        else $reason=match($e->getMessage()){
            'role_stopped','staff_stopped','ai_actor_role','ai_actor_session','ai_actor_tenant','ai_actor_changed',
            'ai_spend_unavailable','ai_rate_limit_required','ai_cap_case','ai_cap_client','ai_cap_tenant',
            'ai_job_type','settings_class_unavailable'=>$e->getMessage(),
            default=>'staff_refused',
        };
        $refusal=['reason'=>$reason,'class'=>$e::class];
        error_log('[milepost] westy_intake_refused tenant='.tenant_require().' reason='.$reason.' class='.$refusal['class']);
        westy_intake_audit_once($pdo,'westy_intake_refused','reason='.$reason);
        return null;
    }
}

/** The protected pass takes a current read of every earlier admission's latest queue time. */
function westy_automatic_deferred_age(PDO $pdo,array $alert,bool $lock=false):bool
{
    $latest=tenant_query($pdo,'SELECT q.created_at FROM westy_alert_queue_items i
        JOIN westy_alert_queues q ON q.id=i.queue_id AND q.tenant_id=i.tenant_id
        WHERE i.tenant_id=? AND i.alert_id=? ORDER BY q.created_at DESC LIMIT 1'.($lock?' FOR UPDATE':''),
        [tenant_require(),$alert['id']])->fetchColumn();
    return automation_alert_age_deferred_eligible($alert,$latest===false?null:$latest,time(),automation_max_alert_age_min());
}

function westy_automatic_intake_state(PDO $pdo,?array $policy):?array
{
    if($policy===null||!$policy['capabilities']['alert_automation']||!$policy['capabilities']['diagnostics']
        ||!$policy['capabilities']['automatic_diagnostics']||!westy_queue_enabled())return null;
    $queue=westy_queue_active($pdo);
    if ($queue && !westy_queue_observing_only($pdo,$queue)) return null;
    $state=westy_intake_state($pdo);
    if($state['stopped'])return null;
    // The resolver owns signed tenant binding and setup state. No legacy global
    // credential fallback may create tickets for an unconfigured external MSP.
    $ai=function_exists('ai_tenant_readiness')?ai_tenant_readiness(tenant_require()):['ready'=>false];
    return ($ai['ready']??false)===true?['state'=>$state,'ai'=>$ai]:null;
}

/** The preview and locked selection use the same responsible person. */
function westy_automatic_owner(PDO $pdo,?array $sponsor): int
{
    if ($sponsor) return (int)$sponsor['user_id'];
    $lock=$pdo->inTransaction()?' FOR UPDATE':'';
    return (int)tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND is_active=1 AND role='admin' ORDER BY id LIMIT 1".$lock,[tenant_require()])->fetchColumn();
}

function westy_automatic_candidate_ready(PDO $pdo,array $context,bool $live,?int $owner=null): bool
{
    if ($context['alert']['rule_key']==='native_failed_services') {
        $platform=mp_agent_platform($context['agent']);
        if (!westy_automatic_rule_supported('native_failed_services',$platform)) return false;
        $owner??=westy_automatic_owner($pdo,westy_sponsor_active($pdo));
        return westy_queue_readiness($pdo,$context,$live,null,$owner)===[];
    }
    if (!westy_adaptive_intake_ready($pdo,$context['agent']) || !westy_automatic_rule_supported((string)$context['alert']['rule_key'])) return false;
    return westy_queue_readiness($pdo,$context,$live)===[];
}

function westy_automatic_queue_start_scoped(PDO $pdo): ?array
{
    require_once __DIR__.'/westy_adaptive.php';
    // The cron normally has this loaded through the driver; intake must not depend on that.
    if(!function_exists('westy_sponsor_active'))require_once __DIR__.'/westy_sponsor.php';
    $policy=westy_policy_read($pdo);
    $intake=westy_automatic_intake_state($pdo,$policy);
    if($intake===null)return null;
    ['state'=>$state,'ai'=>$ai]=$intake;
    // The OS-name prefilter bounds the scan. The native contract decides actual Mac eligibility.
    $cutoff=automation_alert_age_cutoff();
    $page=static fn(bool $behind,int $limit)=>tenant_query($pdo,"SELECT al.id FROM alerts al JOIN agents a ON a.id=al.agent_id
        JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
        WHERE a.tenant_id=? AND c.tenant_id=? AND al.id".($behind?'<=':'>')."? AND a.is_archived=0 AND a.isolated=0
        AND (a.os_name LIKE '%Windows%' OR (al.rule_key='native_failed_services'
            AND (a.os_name LIKE '%Mac%' OR a.os_name LIKE '%OS X%' OR a.os_name LIKE '%Darwin%')))
        AND a.last_seen_at>=UTC_TIMESTAMP()-INTERVAL 5 MINUTE
        AND al.status IN ('open','acked') AND c.suite_customer_id IS NOT NULL
        AND ((?=1 AND al.opened_at>=?) OR (al.opened_at<? AND EXISTS(
            SELECT 1 FROM westy_alert_queue_items i JOIN westy_automatic_queue_origins o ON o.queue_id=i.queue_id AND o.tenant_id=i.tenant_id
            WHERE i.tenant_id=a.tenant_id AND i.alert_id=al.id)
            AND NOT EXISTS(SELECT 1 FROM westy_alert_queue_items i JOIN westy_alert_queues q ON q.id=i.queue_id AND q.tenant_id=i.tenant_id
                WHERE i.tenant_id=a.tenant_id AND i.alert_id=al.id AND q.created_at>DATE_ADD(al.opened_at,INTERVAL ? MINUTE))))
        AND NOT EXISTS(SELECT 1 FROM westy_alert_queue_items held WHERE held.tenant_id=a.tenant_id AND held.agent_id=a.id
            AND held.status IN ('active','draining') AND held.reason IN ('observing_baseline','skipping_baseline'))
        AND NOT EXISTS(SELECT 1 FROM westy_alert_workflows w WHERE w.tenant_id=? AND w.alert_id=al.id)
        AND NOT EXISTS(SELECT 1 FROM westy_alert_queue_items q WHERE q.tenant_id=? AND q.alert_id=al.id
            AND (q.status<>'deferred' OR q.reason NOT IN ('device_busy','device_offline') OR q.session_id IS NOT NULL))
        ORDER BY al.id LIMIT ".$limit,[tenant_require(),tenant_require(),$state['after_alert_id'],(int)!$behind,
            $cutoff,$cutoff,automation_max_alert_age_min(),tenant_require(),tenant_require()])->fetchAll(PDO::FETCH_COLUMN);
    // Reserve room for both ranges even when either one is full. Inspect the first
    // forward candidate before older continuations so the ordinary cursor always advances.
    $older=$state['after_alert_id']>0?$page(true,20):[];
    $forward=$page(false,50-count($older));
    $candidates=array_merge(array_slice($forward,0,1),$older,array_slice($forward,1));
    $ids=[];
    $cursor=0;
    $budget=null;
    $pausedClients=[];
    foreach($candidates as $id){
        if((int)$id>$state['after_alert_id'])$cursor=(int)$id;
        $context=westy_queue_alert($pdo,(int)$id);
        if(!$context)continue;
        $clientId=(int)$context['agent']['client_id'];
        $pausedClients[$clientId]??=westy_queue_client_paused($pdo,$clientId);
        if($pausedClients[$clientId]
            ||(!automation_alert_age_eligible($context['alert'])&&!westy_automatic_deferred_age($pdo,$context['alert']))
            ||!westy_automatic_candidate_ready($pdo,$context,true)
            ||!westy_automatic_route_admit($pdo,$context,null,$budget))continue;
        $ids[]=(int)$id;if(count($ids)>=20)break;
    }
    // Persist forward progress even when this page has no ready items. At the end
    // wrap once on the next tick, never in an unbounded loop inside a cron run.
    return ai_tenant_context_memo_scope(static fn()=>mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$ids,$cursor,$state,$policy,$ai):?array{
        if(!westy_policy_allows($pdo,'alert_automation')||!westy_policy_allows($pdo,'automatic_diagnostics'))throw new WestyQueueRefused('policy_restricted');
        $fresh=westy_intake_state($pdo,true);
        if($fresh['stopped']||$fresh['revision']!==$state['revision'])throw new WestyQueueRefused('policy_restricted');
        if(westy_policy_read($pdo,true)['revision']!==$policy['revision'])throw new WestyQueueRefused('policy_restricted');
        $currentAI=ai_tenant_readiness(tenant_require());
        if(($currentAI['ready']??false)!==true||$currentAI!==$ai)return null;
        $sponsor=westy_sponsor_active($pdo,true);
        $uid=westy_automatic_owner($pdo,$sponsor);
        if($uid<1)return null;
        $mode=$sponsor?'sponsored':'propose';
        $ready=[];$predecessors=[];$budget=null;
        foreach($ids as $id){
            $context=westy_queue_alert($pdo,$id);
            if(!$context||westy_queue_client_paused($pdo,(int)$context['agent']['client_id'],true)
                ||!westy_automatic_candidate_ready($pdo,$context,false,$uid))continue;
            $previous=westy_automatic_queue_predecessor($pdo,$context,$uid);
            if($previous===false)continue;
            if(!automation_alert_age_eligible($context['alert'])
                &&(!$previous||!westy_automatic_deferred_age($pdo,$context['alert'],true)))continue;
            if(!westy_automatic_route_admit($pdo,$context,$previous>0,$budget))continue;
            $ready[]=$id;
            if($previous>0)$predecessors[$id]=['id'=>$previous,'opened_at'=>$context['alert']['opened_at']];
        }
        westy_intake_update($pdo,$state['revision'],$cursor,false);
        if(!$ready){if(!ai_staff_intake_allowed($pdo,true))throw new AiStaffRefused('role_stopped');return null;}
        $start=static function()use($pdo,$uid,$ready,$policy,$mode,$predecessors):array{
        $queue=westy_queue_start($pdo,$uid,$ready,westy_workflow_uuid(),true);
        tenant_query($pdo,'INSERT INTO westy_automatic_queue_origins(tenant_id,queue_id,policy_revision,created_at) VALUES(?,?,?,?)',[tenant_require(),$queue['id'],$policy['revision'],gmdate('Y-m-d H:i:s')]);
        westy_queue_event($pdo,$queue,'automatic_started',$mode,$uid);
        foreach($predecessors as $alertId=>$previous){
            $aged=!automation_alert_age_eligible($previous,automation_alert_utc_timestamp($queue['created_at']));
            $next=tenant_query($pdo,'SELECT id FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND alert_id=?',
                [tenant_require(),$queue['id'],$alertId])->fetchColumn();
            mp_audit_write($pdo,tenant_require(),$uid,null,'westy_queue_continued',
                'queue='.$queue['id'].' alert='.$alertId.' previous_item='.$previous['id'].' item='.(int)$next.($aged?' aged=1':''),'',true);
        }
        if(ai_staff_current())ai_staff_action($pdo,ai_staff_current(),'recorded','automatic_queue_start',['detail'=>['queue_id'=>$queue['id'],'mode'=>$mode]]);
        // Last locks: all queue/item/user writes precede the member/caps recheck.
        if(!ai_staff_intake_allowed($pdo,true))throw new AiStaffRefused('role_stopped');
        return $queue;
        };
        if(!ai_staff_installed($pdo))return $start();
        $actor=ai_staff_member($pdo,'dispatcher');
        if(!$actor)throw new AiStaffRefused('role_stopped');
        // The queue's owner is the case owner. Who it is on behalf of is read when each row is written.
        $actor['case_owner_user_id']=$uid;
        return ai_staff_scope($pdo,$actor,$start);
    }));
}
