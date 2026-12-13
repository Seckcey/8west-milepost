<?php
/** Deterministic review of resolved Milepost cases. All times are UTC. */
declare(strict_types=1);
require_once __DIR__.'/ai_staff.php';
require_once __DIR__.'/westy_case_log.php';
require_once __DIR__.'/client_autonomy.php';
require_once __DIR__.'/mailer.php';
require_once __DIR__.'/isolation.php';
require_once __DIR__.'/westy_intake_notice.php';

const AI_SUPERVISOR_SAMPLE_PERCENT = 10;
const AI_SUPERVISOR_L1_STAMP_SQL = "SELECT 1 FROM ai_staff_members m
    WHERE m.tenant_id=w.tenant_id AND m.id=w.ai_staff_id AND m.role_key='l1_tech'";

function ai_supervisor_config(?array $raw=null):array
{
    $raw??=cfg('westy_supervisor',[]);
    $config=['enabled'=>($raw['enabled']??true)!==false,
        'digest_recipients'=>is_array($raw['digest_recipients']??null)?$raw['digest_recipients']:[]];
    foreach(['digest_hour_utc'=>[0,23,15],'recurrence_hours'=>[24,168,24],
        'fault_lookback_hours'=>[1,168,24],'spike_agents'=>[2,50,3]] as $name=>[$min,$max,$default]){
        $v=$raw[$name]??null;
        $config[$name]=is_int($v)&&$v>=$min&&$v<=$max?$v:$default;
    }
    return $config;
}
function ai_supervisor_at(?int $now=null):string { return gmdate('Y-m-d H:i:s',$now); }
function ai_supervisor_due(string $resolved,int $hours,?int $now=null):bool
{
    return $resolved<=ai_supervisor_at(($now??time())-$hours*3600);
}
function ai_supervisor_proof(array $entries):?array
{
    foreach(array_reverse($entries) as $row){
        if($row['kind']==='verify' && str_starts_with($row['step_key'],'event:') && $row['evidence_sha256']!==null)return $row;
    }
    return null;
}
function ai_supervisor_in_window(?string $at,string $start,string $end):bool
{
    return $at!==null && $at>=$start && $at<=$end;
}
function ai_supervisor_job_reason(array $job):?string
{
    return match($job['job_type']){
        'restart'=>'own_reboot','patch_install','patch_rollback'=>'own_patch',
        'linux_operation','macos_operation'=>($job['operation']??null)==='reboot'?'own_reboot':'own_job',
        'winget_install','rustdesk_update','bitdefender_install','lan_deploy'=>'own_job',
        'powershell','cmd'=>(isset($job['script_run_id'])||!empty($job['automation_job'])||!empty($job['repair_job']))?'own_job':null,
        default=>mp_isolation_required_capability($job['job_type'])!==null?'own_job':null
    };
}
function ai_supervisor_rule_applies(array $rule,array $alert):bool
{
    if(!preg_match('/^policy#[1-9][0-9]* (client|group|site|device):([1-9][0-9]*)$/D',$rule['detail'],$m))return true;
    if(empty($rule['scope_exists']))return true;
    $column=$m[1]==='device'?'agent_id':$m[1].'_id';
    return !array_key_exists($column,$alert) || (string)$alert[$column]===$m[2];
}
function ai_supervisor_result(?string $verdict,string $reason,array $evidence=[]):array
{
    return ['verdict'=>$verdict,'reason_code'=>$reason,'evidence'=>$evidence];
}
function ai_supervisor_recurrence(array $alert,array $rows,int $hours):?array
{
    if($alert['resolved_at']!==null){
        $end=ai_supervisor_at(strtotime($alert['resolved_at'].' UTC')+$hours*3600);
        foreach($rows as $row){
            if($row['id']!=$alert['id'] && $row['agent_id']==$alert['agent_id'] && $row['rule_key']===$alert['rule_key']
                && $row['metric_key']===$alert['metric_key'] && $row['instance']===$alert['instance']
                && $row['opened_at']>$alert['resolved_at'] && $row['opened_at']<=$end)
                return ai_supervisor_result('void','recurrence',['alert_id'=>(int)$row['id'],'opened_at'=>$row['opened_at']]);
        }
    }
    if($alert['status']!=='resolved')return ai_supervisor_result('void','alert_open',['alert_id'=>(int)$alert['id']]);
    return null;
}
function ai_supervisor_job_fault(array $rows,string $start,string $end):?array
{
    foreach($rows as $job){
        $reason=ai_supervisor_job_reason($job);
        if($reason===null)continue;
        foreach(['created_at','picked_at','finished_at'] as $field){
            if(ai_supervisor_in_window($job[$field]??null,$start,$end))
                return ai_supervisor_result('fault_zero',$reason,['job_id'=>(int)$job['id'],$field=>$job[$field]]);
        }
    }
    return null;
}
function ai_supervisor_record_fault(string $kind,array $rows,array $alert,string $start,string $end):?array
{
    foreach($rows as $row){
        if(!ai_supervisor_in_window($row['created_at'],$start,$end))continue;
        $id=match($kind){
            'agent_update'=>$row['source']==='update'?'update_id':
                (in_array($row['action'],['agent_update','agent_update_automatic','update_agent_version'],true)?'audit_id':null),
            'ai_action'=>$row['phase']==='delivered' && $row['action_class']!=='C0'?'action_id':null,
            'rule_change'=>$row['action']==='alert_rule_save' && ai_supervisor_rule_applies($row,$alert)?'audit_id':null,
        };
        if($id!==null)return ai_supervisor_result('fault_zero',$kind,[$id=>(int)$row['id'],'created_at'=>$row['created_at']]);
    }
    return null;
}
function ai_supervisor_spike(array $rows,array $alert,string $start,string $end,int $threshold):?array
{
    $ids=[];
    foreach($rows as $row){
        if($row['agent_id']==$alert['agent_id'] || $row['rule_key']!==$alert['rule_key']
            || !ai_supervisor_in_window($row['opened_at'],$start,$end))continue;
        $ids[$row['agent_id']]=(int)$row['id'];
        if(count($ids)>=$threshold)return ai_supervisor_result('fault_zero','tenant_spike',['alert_ids'=>array_values($ids)]);
    }
    return null;
}
/** Lazy reads keep lower-priority failures from masking a decision already established. */
function ai_supervisor_decide(array $w,array $entries,array $config,callable $read):array
{
    $seq=(int)$w['log_sealed_seq'];
    if(!westy_case_log_verify($w['id'],$entries,$seq,$w['log_sha256']) || (int)end($entries)['seq']!==$seq)
        return ai_supervisor_result(null,'log_mismatch');
    $proof=ai_supervisor_proof($entries);
    if($proof===null)return ai_supervisor_result(null,'no_ai_resolution');
    $alert=$read('alert');
    if(!$alert || $alert['opened_at']===null || ($alert['status']==='resolved' && $alert['resolved_at']===null))
        throw new UnexpectedValueException('Case alert evidence unavailable.');
    $end=$alert['opened_at'];
    $start=ai_supervisor_at(strtotime($end.' UTC')-$config['fault_lookback_hours']*3600);
    $match=ai_supervisor_recurrence($alert,$read('recurrence',$alert),$config['recurrence_hours'])
        ??ai_supervisor_job_fault($read('jobs',$alert,$start,$end),$start,$end);
    if($match)return $match;
    foreach(['agent_update','ai_action','rule_change'] as $kind){
        $match=ai_supervisor_record_fault($kind,$read($kind,$alert,$start,$end),$alert,$start,$end);
        if($match)return $match;
    }
    $resolved=$proof['occurred_at'];
    return ai_supervisor_spike($read('tenant_spike',$alert,$start,$resolved),$alert,$start,$resolved,$config['spike_agents'])
        ??ai_supervisor_result('passed','checks_passed',['entry_id'=>(int)$proof['id'],'resolved_at'=>$resolved]);
}

function ai_supervisor_read(PDO $pdo,array $w,array $config,string $kind,array $alert=[],string $start='',string $end=''):array
{
    $tid=tenant_require();
    $agent=(int)$w['agent_id'];
    switch($kind){
        case 'alert':
            $q=$pdo->prepare('SELECT a.id,a.agent_id,a.rule_key,a.metric_key,a.instance,a.status,a.opened_at,a.resolved_at,
                g.client_id,g.site_id,g.group_id FROM alerts a JOIN agents g ON g.id=a.agent_id
                WHERE g.tenant_id=? AND g.id=? AND a.id=?');
            $q->execute([$tid,$agent,$w['alert_id']]);
            return $q->fetch(PDO::FETCH_ASSOC)?:[];
        case 'recurrence':
            if($alert['resolved_at']===null)return [];
            $until=ai_supervisor_at(strtotime($alert['resolved_at'].' UTC')+$config['recurrence_hours']*3600);
            $q=$pdo->prepare('SELECT a.id,a.agent_id,a.rule_key,a.metric_key,a.instance,a.opened_at
                FROM agents g JOIN alerts a ON a.agent_id=g.id WHERE g.tenant_id=? AND g.id=? AND a.id<>?
                AND a.rule_key=CAST(? AS BINARY) AND a.metric_key=CAST(? AS BINARY) AND a.instance=CAST(? AS BINARY)
                AND a.opened_at>? AND a.opened_at<=? ORDER BY a.opened_at,a.id LIMIT 1');
            $q->execute([$tid,$agent,$alert['id'],$alert['rule_key'],$alert['metric_key'],$alert['instance'],$alert['resolved_at'],$until]);
            return $q->fetchAll(PDO::FETCH_ASSOC);
        case 'jobs':
            return tenant_query($pdo,"SELECT j.id,j.job_type,j.script_run_id,j.created_at,j.picked_at,j.finished_at,
                CASE WHEN j.job_type IN ('linux_operation','macos_operation') AND JSON_VALID(j.payload)
                    THEN JSON_UNQUOTE(JSON_EXTRACT(j.payload,'$.operation')) END AS operation,
                EXISTS(SELECT 1 FROM automation_runs ar WHERE ar.job_id=j.id AND ar.agent_id=g.id) AS automation_job,
                EXISTS(SELECT 1 FROM repair_executions e WHERE e.tenant_id=g.tenant_id AND e.agent_id=g.id AND e.job_id=j.id) AS repair_job
                FROM agents g JOIN jobs j ON j.agent_id=g.id WHERE g.tenant_id=? AND g.id=?
                AND (j.created_at BETWEEN ? AND ? OR j.picked_at BETWEEN ? AND ? OR j.finished_at BETWEEN ? AND ?) ORDER BY j.id",
                [$tid,$agent,$start,$end,$start,$end,$start,$end])->fetchAll(PDO::FETCH_ASSOC);
        case 'agent_update':
            return tenant_query($pdo,"SELECT a.id,a.created_at,a.action,'audit' AS source FROM audit_log a
                WHERE a.tenant_id=? AND a.agent_id=? AND a.action IN ('agent_update','agent_update_automatic','update_agent_version')
                AND a.created_at BETWEEN ? AND ? UNION ALL SELECT u.id,u.created_at,NULL,'update' FROM agent_auto_updates u
                WHERE u.tenant_id=? AND u.agent_id=? AND u.created_at BETWEEN ? AND ? ORDER BY created_at,id,source",
                [$tid,$agent,$start,$end,$tid,$agent,$start,$end])->fetchAll(PDO::FETCH_ASSOC);
        case 'ai_action':
            return tenant_query($pdo,"SELECT id,phase,action_class,created_at FROM ai_actions WHERE tenant_id=? AND agent_id=?
                AND phase='delivered' AND action_class<>'C0' AND created_at BETWEEN ? AND ? ORDER BY created_at,id LIMIT 1",
                [$tid,$agent,$start,$end])->fetchAll(PDO::FETCH_ASSOC);
        case 'rule_change':
            return tenant_query($pdo,"SELECT a.id,a.created_at,a.action,a.detail,
                (EXISTS(SELECT 1 FROM clients c WHERE c.tenant_id=a.tenant_id AND SUBSTRING_INDEX(a.detail,' ',-1)=CONCAT('client:',c.id))
                OR EXISTS(SELECT 1 FROM agents d WHERE d.tenant_id=a.tenant_id AND SUBSTRING_INDEX(a.detail,' ',-1)=CONCAT('device:',d.id))
                OR EXISTS(SELECT 1 FROM device_groups g JOIN clients gc ON gc.id=g.client_id WHERE gc.tenant_id=a.tenant_id
                    AND SUBSTRING_INDEX(a.detail,' ',-1)=CONCAT('group:',g.id))
                OR EXISTS(SELECT 1 FROM sites s JOIN clients sc ON sc.id=s.client_id WHERE sc.tenant_id=a.tenant_id
                    AND SUBSTRING_INDEX(a.detail,' ',-1)=CONCAT('site:',s.id))) AS scope_exists
                FROM audit_log a WHERE a.tenant_id=? AND a.action='alert_rule_save' AND a.created_at BETWEEN ? AND ?
                ORDER BY a.created_at,a.id",[$tid,$start,$end])->fetchAll(PDO::FETCH_ASSOC);
        case 'tenant_spike':
            $q=$pdo->prepare('SELECT MIN(a.id) AS id,a.agent_id,a.rule_key,MIN(a.opened_at) AS opened_at FROM alerts a
                JOIN agents g ON g.id=a.agent_id WHERE g.tenant_id=? AND g.id<>? AND a.rule_key=CAST(? AS BINARY)
                AND a.opened_at BETWEEN ? AND ? GROUP BY a.agent_id,a.rule_key ORDER BY a.agent_id LIMIT 50');
            $q->execute([$tid,$agent,$alert['rule_key'],$start,$end]);
            return $q->fetchAll(PDO::FETCH_ASSOC);
        default: throw new LogicException('Unknown Supervisor check.');
    }
}

/** Without a proof timestamp, the seal dates the integrity check. Only a proof can qualify a verdict. */
function ai_supervisor_candidates(PDO $pdo,int $memberId,int $hours,?int $now=null):array
{
    $now??=time();
    $cutoff=ai_supervisor_at($now-$hours*3600);
    // Leave room for a final evidence check at 24 hours, even when an earlier cron run was delayed.
    $hourAgo=ai_supervisor_at($now-3600);
    $firstFailureAt23h=ai_supervisor_at($now-23*3600);
    $firstFailureAt24h=ai_supervisor_at($now-24*3600);
    return tenant_query($pdo,"SELECT due.* FROM (
        SELECT w.id,w.log_sealed_at,w.supervisor_check_failed_at,
            COALESCE(w.supervisor_check_last_failed_at,w.supervisor_check_failed_at) AS last_failure,
            (SELECT e.occurred_at FROM westy_case_log_entries e
            WHERE e.tenant_id=w.tenant_id AND e.case_id=CAST(w.id AS BINARY) AND e.kind='verify' AND e.step_key LIKE 'event:%'
            AND e.evidence_sha256 IS NOT NULL ORDER BY e.seq DESC LIMIT 1) AS resolved_at
        FROM westy_alert_workflows w WHERE w.tenant_id=? AND w.remote_state='resolved' AND w.ticket_id>0
        AND w.log_sealed_seq IS NOT NULL AND w.qa_state IS NULL
        AND (w.ai_staff_id IS NULL OR (w.ai_staff_id<>? AND EXISTS(".AI_SUPERVISOR_L1_STAMP_SQL.")))
        AND NOT EXISTS(SELECT 1 FROM ai_supervisor_reviews r WHERE r.tenant_id=w.tenant_id AND r.case_id=CAST(w.id AS BINARY))
        ) due WHERE (due.resolved_at<=? OR (due.resolved_at IS NULL AND (due.log_sealed_at IS NULL OR due.log_sealed_at<=?)))
        AND (due.supervisor_check_failed_at IS NULL OR (due.last_failure<=?
            AND (due.supervisor_check_failed_at>=? OR due.supervisor_check_failed_at<=?)))
        ORDER BY due.supervisor_check_failed_at IS NOT NULL,due.last_failure,COALESCE(due.resolved_at,due.log_sealed_at),due.id LIMIT 20",
        [tenant_require(),$memberId,$cutoff,$cutoff,$hourAgo,$firstFailureAt23h,$firstFailureAt24h])->fetchAll(PDO::FETCH_ASSOC);
}
function ai_supervisor_case_context(PDO $pdo,array $w,?array $proof):array
{
    // A transferred device cannot lower the new owner's policy for the old customer's case.
    $job=preg_match('/(?:^|;)job:([1-9][0-9]*)(?:;|$)/D',(string)($proof['milepost_ref']??''),$match)?(int)$match[1]:null;
    $row=tenant_query($pdo,"SELECT c.id AS client_id,(SELECT CASE
        WHEN COUNT(DISTINCT CASE WHEN a.job_id=? THEN a.action_class END)=1 THEN MIN(CASE WHEN a.job_id=? THEN a.action_class END)
        WHEN COUNT(DISTINCT a.action_class)=1 THEN MIN(a.action_class) END FROM ai_actions a
        JOIN westy_diag_sessions s ON s.tenant_id=a.tenant_id AND s.id=a.session_id AND s.agent_id=a.agent_id
        WHERE a.tenant_id=g.tenant_id AND a.agent_id=g.id AND a.client_id=c.id AND (s.workflow_key=? OR s.id=?)
        AND a.phase='delivered' AND a.action='execution' AND a.action_class<>'C0') AS action_class
        FROM agents g LEFT JOIN clients c ON c.id=g.client_id AND c.tenant_id=g.tenant_id AND c.suite_customer_id=?
        WHERE g.tenant_id=? AND g.id=?",[$job,$job,$w['id'],$w['session_id'],$w['customer_id'],tenant_require(),$w['agent_id']])->fetch(PDO::FETCH_ASSOC);
    return $row?:['client_id'=>null,'action_class'=>null];
}
function ai_supervisor_reviewable(PDO $pdo,array $w,array $member,bool $lock):bool
{
    if($w['remote_state']!=='resolved' || (int)$w['ticket_id']<=0 || $w['log_sealed_seq']===null
        || $w['qa_state']!==null || !array_key_exists('ai_staff_id',$w))return false;
    if($w['ai_staff_id']===null)return true;
    $tech=ai_staff_member($pdo,'l1_tech',$lock);
    return $tech && (int)$tech['tenant_id']===(int)$w['tenant_id']
        && (string)$tech['id']===(string)$w['ai_staff_id'] && (string)$tech['id']!==(string)$member['id'];
}
function ai_supervisor_member_active(PDO $pdo,array $member,bool $lock=false):bool
{
    if($lock)ai_staff_sponsor_now($pdo);
    $current=ai_staff_member($pdo,'supervisor',$lock);
    return $current && (int)$current['id']===(int)$member['id'] && $current['status']==='active'
        && ai_staff_enabled($pdo) && ai_supervisor_config()['enabled'];
}
function ai_supervisor_save_review(PDO $pdo,array $w,array $context,?string $resolved,array $decision,string $state,int $now):void
{
    $at=ai_supervisor_at($now);
    $outbox=null;
    if($state==='enqueued'){
        // The caller holds the workflow lock from before enqueue. Bind its exact immutable event.
        $outbox=tenant_query($pdo,"SELECT id FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? AND action='qa'
            ORDER BY id DESC LIMIT 1",[tenant_require(),$w['id']])->fetchColumn();
        if(!$outbox)throw new RuntimeException('QA event was not recorded.');
    }
    tenant_query($pdo,'INSERT INTO ai_supervisor_reviews(tenant_id,case_id,alert_id,agent_id,ticket_id,client_id,action_class,
        verdict,state,reason_code,verdict_reason_code,evidence,resolved_at,created_at,updated_at,qa_outbox_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        [tenant_require(),$w['id'],$w['alert_id'],$w['agent_id'],$w['ticket_id'],$context['client_id'],$context['action_class'],
            $decision['verdict'],$state,$decision['reason_code'],$decision['verdict']===null?null:$decision['reason_code'],
            json_encode((object)$decision['evidence'],JSON_THROW_ON_ERROR),$resolved,$at,$at,$outbox]);
    mp_audit_write($pdo,tenant_require(),null,(int)$w['agent_id'],$state==='held'?'ai_staff_supervisor_hold':'ai_staff_supervisor_qa',
        'case='.$w['id'].' reason='.$decision['reason_code'],'',true);
}

final class AiSupervisorCheckError extends RuntimeException {}

function ai_supervisor_log_error(string $id,Throwable $error):void
{
    $id=preg_replace('/[^A-Za-z0-9:,._-]/','?',substr($id,0,160));
    // PHP appends the source path after a NUL in anonymous class names.
    $class=explode("\0",$error::class,2)[0];
    fprintf(STDERR,"Supervisor %s %.160s\n",$id,$class);
}

function ai_supervisor_review(PDO $pdo,string $case,array $member,array $config,bool $dry,?int $now=null,bool $checkFailed=false):?array
{
    $now??=time();
    $tid=tenant_require();
    $sample=null;
    $work=static function()use($pdo,$case,$member,$config,$dry,$now,$tid,$checkFailed,&$sample):?array{
        $w=westy_case_log_case($pdo,$case,!$dry);
        if(!$w || tenant_query($pdo,
            'SELECT 1 FROM ai_supervisor_reviews WHERE tenant_id=? AND case_id=?',[$tid,$case])->fetchColumn())return null;
        if(!ai_supervisor_member_active($pdo,$member,!$dry) || !ai_supervisor_reviewable($pdo,$w,$member,!$dry))return null;
        $context=['client_id'=>null,'action_class'=>null];
        $resolved=null;
        $firstFailure=$w['supervisor_check_failed_at'];
        $lastFailure=$w['supervisor_check_last_failed_at']??$firstFailure;
        if(!$checkFailed && $lastFailure!==null && !ai_supervisor_due($lastFailure,1,$now))return null;
        if($checkFailed){
            if($firstFailure===null || !ai_supervisor_due($firstFailure,24,$now)){
                if(!$dry)tenant_query($pdo,'UPDATE westy_alert_workflows
                    SET supervisor_check_failed_at=COALESCE(supervisor_check_failed_at,?),supervisor_check_last_failed_at=?
                    WHERE tenant_id=? AND id=?',[ai_supervisor_at($now),ai_supervisor_at($now),$tid,$case]);
                return ['case_id'=>$case,'state'=>'retry','reason_code'=>'check_error'];
            }
            $decision=ai_supervisor_result(null,'check_error');
            // A failed reader cannot safely supply attribution. Keep the original case and proof date when available.
            $resolved=tenant_query($pdo,"SELECT occurred_at FROM westy_case_log_entries WHERE tenant_id=? AND case_id=?
                AND kind='verify' AND step_key LIKE 'event:%' AND evidence_sha256 IS NOT NULL ORDER BY seq DESC LIMIT 1",
                [$tid,$case])->fetchColumn()?:null;
        }else{
            try{
                if(!westy_case_log_available($pdo))throw new UnexpectedValueException('Case log storage unavailable.');
                $entries=westy_case_log_rows($pdo,$case);
                $proof=ai_supervisor_proof($entries);
                $resolved=$proof['occurred_at']??null;
                $ageFrom=$resolved??$w['log_sealed_at'];
                if($ageFrom!==null && !ai_supervisor_due($ageFrom,$config['recurrence_hours'],$now))return null;
                $decision=ai_supervisor_decide($w,$entries,$config,
                    static fn(...$args)=>ai_supervisor_read($pdo,$w,$config,...$args));
                if($decision['verdict']!==null)$context=ai_supervisor_case_context($pdo,$w,$proof);
            }catch(PDOException|UnexpectedValueException $error){
                throw new AiSupervisorCheckError('Supervisor evidence unavailable.',0,$error);
            }
        }
        $state=match(true){
            $decision['verdict']!==null=>'enqueued',
            $decision['reason_code']==='no_ai_resolution'=>'not_applicable',
            default=>'held',
        };
        if(!$dry){
            if($state==='enqueued' && westy_case_qa_enqueue($pdo,$w,$decision['verdict'],$decision['reason_code'])!==true){
                $current=westy_case_log_case($pdo,$case);
                $reason=match(true){
                    ($current['remote_state']??null)!=='resolved'=>'not_resolved',empty($current['ticket_id'])=>'no_ticket',
                    empty($current['log_sealed_seq'])=>'unsealed',default=>'enqueue_refused'};
                $decision=ai_supervisor_result(null,$reason,$decision['evidence']);
                $state='held';
            }
            ai_supervisor_save_review($pdo,$w,$context,$resolved,$decision,$state,$now);
            if($decision['verdict']==='passed' && hexdec(substr(hash('sha256',$tid.':'.$case),0,8))%100<AI_SUPERVISOR_SAMPLE_PERCENT)
                $sample=[$w,$entries];
        }
        return ['case_id'=>$case,'state'=>$state,'resolved_at'=>$resolved]+$context+$decision;
    };
    if($dry)return $work();
    $review=mp_active_tenant_write($pdo,$tid,$work);
    // The verdict and outbox commit before any ID or model call. Keep sample failures out of QA retries.
    if($sample!==null && !$pdo->inTransaction()){
        try{
            require_once __DIR__.'/ai_supervisor_sample.php';
            $base=ai_tenant_context();
            if(($base['status']??null)==='active' && in_array('supervisor',$base['role_overrides']??[],true)){
                $selection=ai_resolve_selection([],'supervisor');
                ai_supervisor_sample($pdo,$member,$sample[0],$sample[1],$selection,$base,$now);
            }
        }catch(Throwable $error){ai_supervisor_log_error($case,$error);}
    }
    return $review;
}

function ai_supervisor_reconcile(PDO $pdo,?array $member,bool $dry,?int $now=null):array
{
    $tid=tenant_require();
    $at=ai_supervisor_at($now);
    $rows=tenant_query($pdo,"SELECT r.case_id,r.agent_id,o.id,o.state,o.last_error FROM ai_supervisor_reviews r
        JOIN westy_case_log_outbox o ON o.tenant_id=r.tenant_id AND o.case_id=r.case_id AND o.id=r.qa_outbox_id AND o.action='qa'
        WHERE r.tenant_id=? AND ((r.state='enqueued' AND o.state IN ('sent','refused'))
        OR (?='yes' AND r.state='refused' AND r.refusal_audited_at IS NULL)) ORDER BY o.id",[$tid,$member?'yes':'no'])->fetchAll(PDO::FETCH_ASSOC);
    $events=[];
    foreach($rows as $row){
        $state=$row['state']==='sent'?'delivered':'refused';
        $code=$row['last_error']??'receipt_invalid';
        if(!preg_match('/^[a-z][a-z0-9_]{0,79}$/D',$code))$code='receipt_invalid';
        $changed=$dry || mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$row,$state,$code,$at,$member):bool{
            $q=tenant_query($pdo,"UPDATE ai_supervisor_reviews SET state=?,updated_at=?,
                reason_code=CASE WHEN ?='refused' THEN ? ELSE reason_code END WHERE tenant_id=? AND case_id=? AND state='enqueued'",
                [$state,$at,$state,$code,$tid,$row['case_id']]);
            $updated=$q->rowCount()===1;
            if($state!=='refused' || !$member)return $updated;
            $stamp=tenant_query($pdo,"UPDATE ai_supervisor_reviews SET refusal_audited_at=? WHERE tenant_id=?
                AND case_id=? AND state='refused' AND refusal_audited_at IS NULL",[$at,$tid,$row['case_id']]);
            if($stamp->rowCount()===1){
                mp_audit_write($pdo,$tid,null,(int)$row['agent_id'],'ai_staff_supervisor_hold',
                    'case='.$row['case_id'].' outbox='.(int)$row['id'].' reason='.$code,'',true);
                return true;
            }
            return $updated;
        });
        if($changed)$events[]=['case_id'=>$row['case_id'],'state'=>$state]+($state==='refused'?['reason_code'=>$code]:[]);
    }
    return $events;
}

/** Group distinct, unused evidence. A third observation never reuses either member of an earlier pair. */
function ai_supervisor_groups(array $rows,array $used,int $size,string $source,string $kind):array
{
    $buckets=[];
    $triggers=[];
    foreach($rows as $row){
        $id=(string)$row['source_id'];
        if(isset($used[$id]) || empty($row['client_id']))continue;
        $used[$id]=true;
        $client=(int)$row['client_id'];
        $class=$row['action_class']??null;
        $bucket=$client.'/'.($class??'');
        $buckets[$bucket][]=$id;
        if(count($buckets[$bucket])!==$size)continue;
        $ids=$buckets[$bucket];
        $buckets[$bucket]=[];
        sort($ids,$source==='outcomes'?SORT_NUMERIC:SORT_STRING);
        $triggers[]=['kind'=>$kind,'client_id'=>$client,'action_class'=>$class,
            'trigger_key'=>$source.':'.implode(',',$ids),'source'=>$source,'ids'=>$ids];
    }
    return $triggers;
}
function ai_supervisor_triggers(PDO $pdo,int $now,array $projected):array
{
    $tid=tenant_require();
    $at=ai_supervisor_at($now);
    $week=ai_supervisor_at($now-7*86400);
    $day=ai_supervisor_at($now-86400);
    $history=tenant_query($pdo,"SELECT detail FROM ai_supervisor_actions WHERE tenant_id=?
        AND kind IN ('demote','stop') AND created_at>=?",[$tid,$week])->fetchAll(PDO::FETCH_COLUMN);
    $used=[];
    foreach($history as $json){
        $detail=json_decode($json,true,32,JSON_THROW_ON_ERROR);
        foreach($detail['ids'] as $id)$used[$detail['source']][(string)$id]=true;
    }
    $recurrences=tenant_query($pdo,"SELECT r.case_id AS source_id,r.client_id,r.action_class,r.resolved_at FROM ai_supervisor_reviews r
        JOIN agents g ON g.tenant_id=r.tenant_id AND g.id=r.agent_id AND g.client_id=r.client_id
        WHERE r.tenant_id=? AND r.verdict='void' AND r.verdict_reason_code='recurrence' AND r.action_class<>'C0'
        AND r.resolved_at BETWEEN ? AND ? ORDER BY r.resolved_at,r.case_id",[$tid,$week,$at])->fetchAll(PDO::FETCH_ASSOC);
    foreach($projected as $r){
        if(($r['verdict']??null)==='void' && $r['reason_code']==='recurrence' && $r['action_class']!==null
            && $r['action_class']!=='C0' && ai_supervisor_in_window($r['resolved_at'],$week,$at))
            $recurrences[]=['source_id'=>$r['case_id']]+$r;
    }
    if($projected)usort($recurrences,static fn(array $a,array $b):int=>
        [$a['resolved_at'],$a['source_id']]<=>[$b['resolved_at'],$b['source_id']]);
    $outcomes=tenant_query($pdo,"SELECT o.automation_run_id AS source_id,d.client_id,MIN(d.action_class) AS action_class
        FROM automation_run_outcomes o JOIN automation_runs ar ON ar.id=o.automation_run_id
        JOIN agents g ON g.id=ar.agent_id JOIN ai_actions d ON d.tenant_id=g.tenant_id AND d.agent_id=g.id
            AND d.client_id=g.client_id AND d.job_id=ar.job_id AND d.phase='delivered' AND d.action='execution' AND d.action_class<>'C0'
        WHERE g.tenant_id=? AND o.outcome_state='not_healed' AND o.terminal_at BETWEEN ? AND ?
        GROUP BY o.automation_run_id,d.client_id,o.terminal_at HAVING COUNT(DISTINCT d.action_class)=1
        ORDER BY o.terminal_at,o.automation_run_id",[$tid,$week,$at])->fetchAll(PDO::FETCH_ASSOC);
    $unknown=tenant_query($pdo,"SELECT u.id AS source_id,u.client_id FROM (
        SELECT w.id,c.id AS client_id,w.created_at,
            (SELECT MIN(e.occurred_at) FROM westy_case_log_entries e WHERE e.tenant_id=w.tenant_id AND e.case_id=CAST(w.id AS BINARY)
              AND ((e.kind='escalate' AND e.step_key LIKE 'event:%') OR (e.kind='handoff' AND e.step_key LIKE 'handoff:%'))) AS escalated_at
        FROM westy_alert_workflows w JOIN agents g ON g.id=w.agent_id AND g.tenant_id=w.tenant_id
        JOIN clients c ON c.id=g.client_id AND c.tenant_id=w.tenant_id AND c.suite_customer_id=w.customer_id
        WHERE w.tenant_id=? AND w.remote_state IN ('needs_human','human_owned') AND (
            EXISTS(SELECT 1 FROM endpoint_shell_actions sh JOIN westy_diag_sessions s ON s.id=sh.staff_session_id AND s.tenant_id=sh.tenant_id
                JOIN ai_actions d ON d.tenant_id=sh.tenant_id AND d.agent_id=sh.agent_id AND d.client_id=sh.client_id
                    AND d.job_id=sh.job_id AND d.phase='delivered' AND d.action='execution' AND d.action_class<>'C0'
                WHERE sh.tenant_id=w.tenant_id AND sh.agent_id=w.agent_id AND sh.client_id=c.id AND s.agent_id=w.agent_id
                AND (s.workflow_key=w.id OR s.id=w.session_id) AND sh.origin_channel='alert' AND sh.state='unknown')
            OR EXISTS(SELECT 1 FROM automation_runs ar JOIN automation_run_outcomes o ON o.automation_run_id=ar.id
                JOIN ai_actions d ON d.agent_id=ar.agent_id AND d.job_id=ar.job_id
                    AND d.phase='delivered' AND d.action='execution' AND d.action_class<>'C0'
                WHERE d.tenant_id=w.tenant_id AND d.client_id=c.id AND ar.agent_id=w.agent_id
                    AND ar.alert_id=w.alert_id AND o.outcome_state='no_fresh_evidence'))
        ) u WHERE COALESCE(u.escalated_at,u.created_at) BETWEEN ? AND ? ORDER BY COALESCE(u.escalated_at,u.created_at),u.id",
        [$tid,$day,$at])->fetchAll(PDO::FETCH_ASSOC);
    return array_merge(ai_supervisor_groups($recurrences,$used['case']??[],1,'case','demote'),
        ai_supervisor_groups($outcomes,$used['outcomes']??[],2,'outcomes','demote'),
        ai_supervisor_groups($unknown,$used['escalations']??[],3,'escalations','stop'));
}

function ai_supervisor_preview_change(PDO $pdo,array &$policies,array $trigger,int $now):?array
{
    $client=$trigger['client_id'];
    if(!isset($policies[$client])){
        if(client_autonomy_find($pdo,$client)===null)throw new DomainException('Client unavailable.',404);
        $policy=westy_client_policy_row($pdo,$client);
        if(!$policy['installed'])throw new RuntimeException('Client policy unavailable.');
        $policies[$client]=$policy['row']??[];
    }
    if($trigger['kind']==='demote'){
        $class=$trigger['action_class'];
        $column=westy_autonomy_columns()[$class];
        $from=$policies[$client][$column]??westy_autonomy_defaults()[$class];
        $to=client_autonomy_lower_step($from);
        if($to===null)return null;
        $policies[$client][$column]=$to;
        return ['from'=>$from,'to'=>$to];
    }
    if(isset($policies[$client]['stopped_at']))return null;
    $policies[$client]['stopped_at']=ai_supervisor_at($now);
    return ['from'=>'running','to'=>'stopped'];
}

function ai_supervisor_tighten(PDO $pdo,array $member,bool $dry,array $projected=[],?int $now=null):array
{
    $now??=time();
    $tid=tenant_require();
    if(!ai_supervisor_member_active($pdo,$member))return [];
    $preview=[];
    $apply=static function(array $trigger)use($pdo,$member,$dry,$now,$tid,&$preview):?array{
        if(!ai_supervisor_member_active($pdo,$member,!$dry))return null;
        ['kind'=>$kind,'client_id'=>$client,'action_class'=>$class,'source'=>$source,'ids'=>$ids]=$trigger;
        $reason=match($source){
            'case'=>'Supervisor: recurrence on case '.$ids[0],
            'outcomes'=>'Supervisor: two repairs did not heal (runs '.implode(', ',$ids).')',
            'escalations'=>'Supervisor: three escalated cases have unknown repair results',
        };
        $detail=['source'=>$source,'ids'=>$ids];
        try{
            if($dry)$change=ai_supervisor_preview_change($pdo,$preview,$trigger,$now);
            elseif($kind==='demote')$change=client_autonomy_supervisor_demote($pdo,$client,$class,$reason,$now);
            else $change=client_autonomy_supervisor_stop($pdo,$client,$reason,$now);
        }catch(DomainException $error){
            // The live writer's locked client lookup returns 404 before touching any settings.
            if($error->getCode()!==404)throw $error;
            ai_supervisor_log_error($trigger['trigger_key'],$error);
            $change=null;
            $detail['skipped']='client_missing';
        }
        $detail+=['changed'=>$change!==null]+($change??[]);
        if(!$dry){
            // Consume missing clients, existing stops and levels at the floor. Later human choices stand.
            tenant_query($pdo,'INSERT INTO ai_supervisor_actions(tenant_id,kind,trigger_key,client_id,action_class,detail,created_at)
                VALUES(?,?,?,?,?,?,?)',[$tid,$kind,$trigger['trigger_key'],$client,$class,json_encode($detail,JSON_THROW_ON_ERROR),ai_supervisor_at($now)]);
            if($change!==null){
                ai_staff_action($pdo,$member,'recorded','supervisor_'.$kind,['client_id'=>$client,'action_class'=>$class??'C0',
                    'client_policy_rev'=>$change['revision'],'detail'=>$detail]);
                mp_audit_write($pdo,$tid,null,null,$kind==='stop'?'ai_staff_supervisor_stop':'ai_staff_supervisor_demote',
                    'client='.$client.' class='.($class??'all').' trigger='.$trigger['trigger_key'],'',true);
            }
        }
        return ['kind'=>$kind,'client_id'=>$client,'action_class'=>$class]+$detail;
    };
    $events=[];
    foreach(ai_supervisor_triggers($pdo,$now,$projected) as $trigger){
        try{
            $event=$dry?$apply($trigger):mp_active_tenant_write($pdo,$tid,static fn()=>$apply($trigger));
            if($event!==null)$events[]=$event;
        }catch(Throwable $error){
            ai_supervisor_log_error($trigger['trigger_key'],$error);
        }
    }
    return $events;
}

function ai_supervisor_digest_data(PDO $pdo,int $hours,?int $now=null):array
{
    $now??=time();
    $at=ai_supervisor_at($now);
    $day=ai_supervisor_at($now-86400);
    $tid=tenant_require();
    $data=[];
    // Keep the full counts even on a day with more than twenty examples in a section.
    $data['cases']=tenant_query($pdo,"WITH events AS (
        SELECT w.id AS case_id,w.ticket_id,'opened' AS kind,w.created_at AS event_at
        FROM westy_alert_workflows w WHERE w.tenant_id=? AND w.created_at>? AND w.created_at<=?
        UNION ALL
        SELECT w.id,w.ticket_id,CASE WHEN e.kind='verify' THEN 'resolved' ELSE 'escalated' END AS kind,
            MIN(e.occurred_at) AS event_at FROM westy_case_log_entries e JOIN westy_alert_workflows w
            ON w.tenant_id=e.tenant_id AND e.case_id=CAST(w.id AS BINARY) WHERE e.tenant_id=? AND (
                (e.kind IN ('verify','escalate') AND e.step_key LIKE 'event:%')
                OR (e.kind='handoff' AND e.step_key LIKE 'handoff:%'))
            GROUP BY w.id,w.ticket_id,CASE WHEN e.kind='verify' THEN 'resolved' ELSE 'escalated' END
            HAVING MIN(e.occurred_at)>? AND MIN(e.occurred_at)<=?),
        ranked AS (SELECT events.*,COUNT(*) OVER(PARTITION BY kind) AS total,
            ROW_NUMBER() OVER(PARTITION BY kind ORDER BY event_at DESC,case_id) AS rn FROM events)
        SELECT * FROM ranked WHERE rn<=20 ORDER BY kind,rn",[$tid,$day,$at,$tid,$day,$at])->fetchAll(PDO::FETCH_ASSOC);
    $data['verdicts']=tenant_query($pdo,'SELECT verdict,verdict_reason_code AS reason_code,COUNT(*) AS total FROM ai_supervisor_reviews
        WHERE tenant_id=? AND verdict IS NOT NULL AND created_at>? AND created_at<=? GROUP BY verdict,verdict_reason_code
        ORDER BY verdict,verdict_reason_code',[$tid,$day,$at])->fetchAll(PDO::FETCH_ASSOC);
    $data['cleared']=(int)tenant_query($pdo,"SELECT COUNT(*) FROM ai_supervisor_reviews WHERE tenant_id=?
        AND state='delivered' AND verdict='passed' AND updated_at>? AND updated_at<=?",[$tid,$day,$at])->fetchColumn();
    $data['not_applicable']=(int)tenant_query($pdo,"SELECT COUNT(*) FROM ai_supervisor_reviews WHERE tenant_id=?
        AND state='not_applicable' AND created_at>? AND created_at<=?",[$tid,$day,$at])->fetchColumn();
    $data['waiting']=tenant_query($pdo,"SELECT p.*,COUNT(*) OVER() AS total FROM (
        SELECT w.id AS case_id,w.ticket_id,(SELECT e.occurred_at FROM westy_case_log_entries e
            WHERE e.tenant_id=w.tenant_id AND e.case_id=CAST(w.id AS BINARY) AND e.kind='verify' AND e.step_key LIKE 'event:%'
            AND e.evidence_sha256 IS NOT NULL ORDER BY e.seq DESC LIMIT 1) AS proof_at
        FROM westy_alert_workflows w WHERE w.tenant_id=? AND w.remote_state='resolved' AND w.qa_state IS NULL
        AND w.ticket_id>0 AND w.log_sealed_seq IS NOT NULL AND (w.ai_staff_id IS NULL OR EXISTS(".AI_SUPERVISOR_L1_STAMP_SQL."))
        AND NOT EXISTS(
            SELECT 1 FROM ai_supervisor_reviews r WHERE r.tenant_id=w.tenant_id AND r.case_id=CAST(w.id AS BINARY))
        ) p WHERE p.proof_at>? AND p.proof_at<=? ORDER BY p.proof_at,p.case_id LIMIT 20",
        [$tid,ai_supervisor_at($now-$hours*3600),$at])->fetchAll(PDO::FETCH_ASSOC);
    $data['holds']=tenant_query($pdo,"WITH holds AS (
        SELECT r.case_id,r.ticket_id,r.reason_code,r.state,r.updated_at FROM ai_supervisor_reviews r
        WHERE r.tenant_id=? AND r.state IN ('held','refused') AND r.handled_at IS NULL
        UNION ALL
        SELECT w.id,w.ticket_id,'case_owner','held',w.updated_at FROM westy_alert_workflows w
        WHERE w.tenant_id=? AND w.remote_state='resolved' AND w.qa_state IS NULL AND w.ticket_id>0 AND w.log_sealed_seq IS NOT NULL
        AND w.ai_staff_id IS NOT NULL AND NOT EXISTS(".AI_SUPERVISOR_L1_STAMP_SQL.")
        AND NOT EXISTS(SELECT 1 FROM ai_supervisor_reviews r WHERE r.tenant_id=w.tenant_id AND r.case_id=CAST(w.id AS BINARY))
        ) SELECT h.* FROM (SELECT case_id,ticket_id,reason_code,state,
        COUNT(*) OVER(PARTITION BY state) AS total, ROW_NUMBER() OVER(PARTITION BY state ORDER BY updated_at,case_id) AS rn
        FROM holds) h WHERE h.rn<=20 ORDER BY h.state,h.rn",[$tid,$tid])->fetchAll(PDO::FETCH_ASSOC);
    try{
        $data['samples']=tenant_query($pdo,"SELECT s.id,s.case_id,r.ticket_id FROM ai_supervisor_samples s
            JOIN ai_supervisor_reviews r ON r.tenant_id=s.tenant_id AND r.case_id=s.case_id
            WHERE s.tenant_id=? AND s.finding='needs_person' AND s.digest_sent_at IS NULL AND s.created_at<=?
            ORDER BY s.created_at,s.case_id",[$tid,$at])->fetchAll(PDO::FETCH_ASSOC);
    }catch(PDOException $error){
        if(!westy_stop_missing_table($pdo,$error))throw $error;
        $data['samples']=[]; // A pre-S15 installation can still send its ordinary staff digest.
    }
    $data['changes']=tenant_query($pdo,"SELECT changeset.* FROM (SELECT a.kind,a.client_id,c.name,a.action_class,a.detail,
        COUNT(*) OVER(PARTITION BY a.kind) AS total,
        ROW_NUMBER() OVER(PARTITION BY a.kind ORDER BY a.created_at DESC,a.trigger_key) AS rn FROM ai_supervisor_actions a
        LEFT JOIN clients c ON c.tenant_id=a.tenant_id AND c.id=a.client_id WHERE a.tenant_id=?
        AND a.kind IN ('demote','stop') AND JSON_EXTRACT(a.detail,'$.to') IS NOT NULL AND a.created_at>? AND a.created_at<=?
        ) changeset WHERE changeset.rn<=20 ORDER BY changeset.kind,changeset.rn",[$tid,$day,$at])->fetchAll(PDO::FETCH_ASSOC);
    $month=gmdate('Y-m-01 00:00:00',$now);
    $data['spend']=tenant_query($pdo,'SELECT COALESCE(SUM(CASE WHEN created_at>? THEN COALESCE(cost_micro_usd,reserve_micro_usd) END),0) AS day_cost,
        COALESCE(SUM(CASE WHEN created_at>=? THEN COALESCE(cost_micro_usd,reserve_micro_usd) END),0) AS today_cost,
        COALESCE(SUM(CASE WHEN created_at>=? THEN COALESCE(cost_micro_usd,reserve_micro_usd) END),0) AS month_cost
        FROM ai_spend_ledger WHERE tenant_id=? AND created_at BETWEEN ? AND ?',
        [$day,gmdate('Y-m-d 00:00:00',$now),$month,$tid,min($day,$month),$at])->fetch(PDO::FETCH_ASSOC);
    $data['delivered']=(int)tenant_query($pdo,"SELECT COUNT(*) FROM ai_actions WHERE tenant_id=? AND phase='delivered'
        AND action_class<>'C0' AND created_at>? AND created_at<=?",[$tid,$day,$at])->fetchColumn();
    $data['roles']=tenant_query($pdo,'SELECT role_key,status FROM ai_staff_members WHERE tenant_id=? ORDER BY role_key',[$tid])->fetchAll(PDO::FETCH_KEY_PAIR);
    try{$data['paused']=westy_intake_paused_clients($pdo);}
    catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){$data['paused']=[];$data['paused_unavailable']=true;}
    try{$data['intake']=westy_intake_block($pdo,$now);}
    catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){$data['intake']=null;$data['intake_unavailable']=true;}
    try{$data['claims']=westy_claim_alarm($pdo,$now);}
    catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){$data['claims']=null;}
    return $data;
}

function ai_supervisor_reason_text(string $code):string
{
    $label=match($code){
        'checks_passed'=>'Checks passed','log_mismatch'=>'The sealed work log could not be verified',
        'no_ai_resolution'=>'The work log has no AI resolution proof',
        'case_owner'=>'A technician needs to check who worked on this case',
        'recurrence'=>'The same alert returned','alert_open'=>'The original alert is still open',
        'own_job'=>'An earlier job may have caused the alert','own_patch'=>'A software update or rollback preceded the alert',
        'own_reboot'=>'A restart preceded the alert','agent_update'=>'The device agent was updated',
        'ai_action'=>'An earlier AI action changed this device','rule_change'=>'A monitoring rule changed',
        'tenant_spike'=>'The same alert appeared on several other devices','check_error'=>'A check was unavailable for 24 hours',
        'enqueue_refused'=>'Milepost could not queue the verdict','not_resolved'=>'The case is no longer resolved',
        'no_ticket'=>'The case has no ticket','unsealed'=>'The work log has no seal','expired'=>'The delivery period expired',
        'qa_charge_already_dispatched'=>'Safeharbor already dispatched the charge',default=>'Safeharbor refused the review',
    };
    return $label.' ('.westy_case_log_summary($code).')';
}
function ai_supervisor_digest_text(array $data,bool $active,int $hours,?int $now=null):string
{
    $now??=time();
    $counts=array_fill_keys(['opened','resolved','escalated','waiting','held','refused','demote','stop'],0);
    $lists=[];
    foreach(array_merge($data['cases'],$data['waiting'],$data['holds']) as $r){
        $kind=$r['kind']??$r['state']??'waiting';
        $counts[$kind]=(int)$r['total'];
        $lists[$kind][]='Ticket '.($r['ticket_id']??'unassigned').', case '.$r['case_id']
            .(isset($r['reason_code'])?' — '.ai_supervisor_reason_text($r['reason_code']):'');
    }
    foreach($data['changes'] as $r){
        $d=json_decode($r['detail'],true,32,JSON_THROW_ON_ERROR);
        $kind=$r['kind'];
        $counts[$kind]=(int)$r['total'];
        $client=westy_case_log_summary((string)($r['name']??''));
        $levels=client_autonomy_level_labels()+['running'=>'Running','stopped'=>'Stopped'];
        $lists[$kind][]=($client===''?'Client '.$r['client_id']:$client).' ('.($r['action_class']??'all work').') — '
            .$levels[$d['from']].' → '.$levels[$d['to']];
    }
    $verdicts=['passed'=>0,'fault_zero'=>0,'void'=>0];
    $labels=['passed'=>'Passed','fault_zero'=>'Zero charge','void'=>'Voided'];
    foreach($data['verdicts'] as $r){
        $verdicts[$r['verdict']]+=(int)$r['total'];
        $lists['verdicts'][]=$r['total'].' '.$labels[$r['verdict']].' — '.ai_supervisor_reason_text($r['reason_code']);
    }
    $paused=$data['paused']??[];
    $intake=$data['intake']??null;
    $claims=$data['claims']??null;
    $intakeStatus='running';
    if(!empty($data['intake_unavailable']))$intakeStatus='status unavailable';
    elseif($intake['alarm']??false)$intakeStatus='blocked since '.$intake['since'].' UTC. '.westy_intake_block_sentence($intake);
    $lines=[
        'Cases opened: '.$counts['opened'].'   Resolved: '.$counts['resolved'].'   Escalated: '.$counts['escalated'],
        'Passed: '.$verdicts['passed'].'   Zero charge: '.$verdicts['fault_zero'].'   Voided: '.$verdicts['void'],
        'Cleared for billing: '.$data['cleared'],
        'Waiting for '.$hours.' hours: '.$counts['waiting'].'   Held: '.$counts['held'].'   Refused: '.$counts['refused'],
        'Cases without AI resolution proof: '.$data['not_applicable'],
        'Client levels lowered: '.$counts['demote'].'   Clients stopped: '.$counts['stop'],
        'Clients paused now: '.(empty($data['paused_unavailable'])?count($paused):'status unavailable'),
        'Alert intake: '.$intakeStatus,
        'Ticket claims not accepted (24 hours): '.($claims===null?'status unavailable':
            $claims['refused'].' refused'.($claims['refused']?' ('.$claims['conflict'].' of them conflicts)':'')
            .', '.$claims['unanswered'].' never answered'),
        'AI spend (including reservations with unknown cost): $'.number_format($data['spend']['day_cost']/1e6,2)
            .' in 24 hours, $'.number_format($data['spend']['today_cost']/1e6,2).' today UTC, $'
            .number_format($data['spend']['month_cost']/1e6,2).' this UTC month.',
        'Delivered actions above read-only: '.$data['delivered'],
        'Supervisor: '.($active?'on':'off — new reviews and client policy changes are paused.'),
        'Period: '.ai_supervisor_at($now-86400).' through '.ai_supervisor_at($now).' UTC.',
    ];
    foreach(['opened'=>'Opened cases','resolved'=>'Resolved cases','escalated'=>'Escalated cases','verdicts'=>'Review reasons',
        'waiting'=>'Waiting for review','held'=>'Held for staff','refused'=>'Refused by Safeharbor','demote'=>'Lowered levels','stop'=>'Client stops'] as $kind=>$title){
        if(empty($lists[$kind]))continue;
        $lines[]=''; $lines[]=$title;
        foreach(array_slice($lists[$kind],0,20) as $line)$lines[]='  '.$line;
    }
    if($paused){
        $lines[]=''; $lines[]='Paused clients';
        foreach($paused as $client){
            $client['name']=westy_case_log_summary($client['name']);
            $client['by']=westy_case_log_summary($client['by']);
            $lines[]='  '.westy_intake_paused_label($client);
        }
    }
    if(!empty($data['samples'])){
        $lines[]=''; $lines[]='Second AI check asks a person to look';
        foreach($data['samples'] as $row)$lines[]='  Ticket '.$row['ticket_id'].', case '.$row['case_id'];
    }
    $lines[]=''; $lines[]='Staff status';
    foreach(ai_staff_roles() as $key=>$label)$lines[]='  '.$label.' — '.($data['roles'][$key]??'not configured');
    return implode("\n",$lines)."\n";
}
function ai_supervisor_digest_due(int $hour,?array $row,?int $now=null):bool
{
    return (int)gmdate('G',$now)>=$hour && (!$row || ($row['state']==='failed' && (int)$row['attempts']<3));
}
function ai_supervisor_digest(PDO $pdo,array $config,bool $active,bool $dry,?int $now=null,?callable $mail=null):array
{
    $now??=time();
    $date=gmdate('Y-m-d',$now);
    $tid=tenant_require();
    if(!ai_staff_installed($pdo) || !ai_staff_member($pdo,'supervisor'))return ['digest'=>'no_supervisor'];
    $read=static fn()=>tenant_query($pdo,'SELECT state,attempts FROM ai_supervisor_digests WHERE tenant_id=? AND digest_date=?',
        [$tid,$date])->fetch(PDO::FETCH_ASSOC)?:null;
    if(!ai_supervisor_digest_due($config['digest_hour_utc'],$read(),$now))return ['digest'=>'not_due'];
    $recipients=$tid===1 && $config['digest_recipients']!==[]
        ?$config['digest_recipients']:mp_alert_recipients($pdo,$tid)['email_to'];
    $recipients=array_values(array_unique(array_filter($recipients,static fn($v)=>is_string($v)&&filter_var($v,FILTER_VALIDATE_EMAIL))));
    $data=ai_supervisor_digest_data($pdo,$config['recurrence_hours'],$now);
    $body=ai_supervisor_digest_text($data,$active,$config['recurrence_hours'],$now);
    $state=$recipients?'sending':'no_recipients';
    if($dry)return ['digest'=>$state==='sending'?'would_send':$state,'date'=>$date,'body'=>$body];
    if($pdo->inTransaction())throw new LogicException('Digest delivery needs its own committed claim.');
    $claimed=mp_active_tenant_write($pdo,$tid,static function()use($pdo,$tid,$date,$read,$state,$config,$now,$body):string{
        if(!ai_staff_member($pdo,'supervisor',true))return 'no_supervisor';
        $row=$read();
        if(!ai_supervisor_digest_due($config['digest_hour_utc'],$row,$now))return 'not_due';
        $attempts=(int)($row['attempts']??0)+($state==='sending'?1:0);
        $hash=hash('sha256',$body);
        if($row)tenant_query($pdo,'UPDATE ai_supervisor_digests SET state=?,attempts=?,body_sha256=? WHERE tenant_id=? AND digest_date=?',
            [$state,$attempts,$hash,$tid,$date]);
        else tenant_query($pdo,'INSERT INTO ai_supervisor_digests(tenant_id,digest_date,state,attempts,body_sha256) VALUES(?,?,?,?,?)',
            [$tid,$date,$state,$attempts,$hash]);
        return $state;
    });
    if($claimed!=='sending')return ['digest'=>$claimed];
    // An exception or process loss leaves the durable sending claim in place.
    $accepted=($mail??'mailer_send')($recipients,'8 West AI staff daily report — '.$date,$body);
    if(!is_bool($accepted))throw new UnexpectedValueException('Digest delivery result unknown.');
    $result=$accepted?'sent':'failed';
    $sentAt=$accepted?ai_supervisor_at($now):null;
    $sampleIds=$accepted?array_column($data['samples'],'id'):[];
    $finish=static function()use($pdo,$result,$sentAt,$tid,$date,$sampleIds):void{
        $updated=tenant_query($pdo,"UPDATE ai_supervisor_digests SET state=?,sent_at=? WHERE tenant_id=? AND digest_date=? AND state='sending'",
            [$result,$sentAt,$tid,$date]);
        if($updated->rowCount()!==1)return;
        // Mark precisely the findings present in the accepted body, including after delayed sends.
        foreach(array_chunk($sampleIds,250) as $ids){
            $marks=implode(',',array_fill(0,count($ids),'?'));
            tenant_query($pdo,"UPDATE ai_supervisor_samples SET digest_sent_at=? WHERE tenant_id=? AND id IN ($marks) AND digest_sent_at IS NULL",
                [$sentAt,$tid,...$ids]);
        }
    };
    if($sampleIds)mp_active_tenant_write($pdo,$tid,$finish); else $finish();
    return ['digest'=>$result];
}

/** The cron owns the tenant advisory lock. Each charge decision and each delivery claim commits independently. */
function ai_supervisor_run(PDO $pdo,bool $dry=false,?int $now=null,?callable $mail=null):array
{
    $now??=time();
    $config=ai_supervisor_config();
    $member=ai_staff_installed($pdo)?ai_staff_member($pdo,'supervisor'):null;
    $active=$member && $member['status']==='active' && $config['enabled'] && ai_staff_enabled($pdo);
    $work=static function()use($pdo,$member,$active,$dry,$now,$config):array{
        $receipts=ai_supervisor_reconcile($pdo,$member,$dry,$now);
        $reviews=[]; $actions=[];
        $errors=0;
        if($active){
            foreach(ai_supervisor_candidates($pdo,(int)$member['id'],$config['recurrence_hours'],$now) as $candidate){
                $case=$candidate['id'];
                try{
                    $review=ai_supervisor_review($pdo,$case,$member,$config,$dry,$now);
                }catch(Throwable $error){
                    if($pdo->inTransaction())$pdo->rollBack();
                    ai_supervisor_log_error($case,$error);
                    ++$errors;
                    // Start a fresh transaction. Failure to record the retry or hold must reach the tenant runner.
                    $review=ai_supervisor_review($pdo,$case,$member,$config,$dry,$now,checkFailed:true);
                }
                if($review!==null)$reviews[]=$review;
            }
            $actions=ai_supervisor_tighten($pdo,$member,$dry,$dry?$reviews:[],$now);
        }
        return ['active'=>(bool)$active,'receipts'=>$receipts,'reviews'=>$reviews,'actions'=>$actions,'errors'=>$errors];
    };
    try{
        $report=$member?ai_staff_scope($pdo,$member,$work):$work();
    }finally{
        // A failed policy check must still leave the daily report a chance to run.
        $active=$member!==null && ai_supervisor_member_active($pdo,$member);
        $digest=ai_supervisor_digest($pdo,$config,$active,$dry,$now,$mail);
    }
    $report['active']=$active;
    return $report+$digest;
}
