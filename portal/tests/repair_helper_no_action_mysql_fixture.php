<?php
/** Called by the CPU and memory suites, on the same disposable native queue fixture as recipe-first. */
declare(strict_types=1);
if (!in_array($helperRule??null,['cpu','mem'],true)) exit(2);
define('WESTY_S3_TEST_BOOTSTRAP',true);
define('WESTY_S4_TEST_BOOTSTRAP',true);
define('WESTY_CASE_LOG_TEST_BOOTSTRAP',true);
// Use the same signed admin standing-policy setup as the CPU and memory suites' other cases.
$argv[]='--standing';
require __DIR__.'/westy_s1_mysql_test.php';
$p->exec('ALTER TABLE clients ADD UNIQUE KEY fixture_client(tenant_id,id)');
foreach (['2026-11-19_client_autonomy.sql','2026-11-21_recipe_prestate.sql','2026-11-29_self_heal_device_wide_trigger.sql'] as $migration)
    mp_test_execute_sql_file($p,mp_test_migration($migration));
$sql=static function(string $query,array $params)use($p):PDOStatement {
    $q=$p->prepare($query); $q->execute($params); return $q;
};
$entry=array_column(mp_builtin_script_catalog(),null,'key')[westy_repair_recipe($helperRule)['catalog_key']];
$profile=$entry['self_heal'];
$sql('UPDATE scripts SET name=?,description=?,language=?,platform=?,body=?,risk_level=?,catalog_key=?,catalog_revision=?
    WHERE tenant_id=? AND id=?',[$entry['name'],$entry['description'],$entry['language'],$entry['language'],$entry['body'],
    $entry['risk_level'],$entry['key'],mp_catalog_revision($entry),1,1]);
$sql("UPDATE automations SET match_rule=?,scope_type='client',scope_id=1,cooldown_min=?,max_per_day=? WHERE tenant_id=? AND id=?",
    [$helperRule,$profile['cooldown_min'],$profile['max_per_day'],1,1]);
$policy=self_healing_v2_profile_bind(1,$entry,$helperRule,$p);
$p->beginTransaction(); check($policy['ok'] && self_healing_v2_policy_save($p,1,$policy['policy']),'save exact helper profile'); $p->commit();
approve('script',1); approve('automation',1);
check(automation_standing_ceiling(automation_standing_read($p))==='medium','whole-computer helpers have medium standing approval');
$base=$helperRule==='cpu'
    ? ['logical_processors'=>4,'total_cpu_pct'=>74,'top_category'=>'listed_helper','helper'=>'WmiPrvSE','helper_cpu_pct'=>30]
    : ['total_bytes'=>4294967296,'top_category'=>'listed_helper','helper'=>'WmiPrvSE','helper_bytes'=>1000];
$reason=$helperRule==='cpu'?'not_main_cause':'below_threshold';
$sentence=$helperRule==='cpu'?'The reviewed fix checked the computer and changed nothing: the helper was not the main cause.'
    :'The reviewed fix checked the computer and changed nothing: the helper was below its threshold.';
$automaticRead=$answerFor('ordinary','Reads device state');
$automaticInstall=$answerFor('ordinary','Installs the selected updates','yes');
$poll=static fn()=>$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
final class HelperReconcileStatement extends PDOStatement {
    public static array $writes=[];
    public function execute(?array $params=null):bool {
        if (preg_match('/^\s*(INSERT|UPDATE|DELETE|REPLACE)\b/i',$this->queryString)) self::$writes[]=$this->queryString;
        return parent::execute($params);
    }
}
foreach (['automatic','card','stop','done_one','timeout','launcher','expired','acted','not_workstation','service_unavailable',
    'measurement_failed','hash_mismatch','legacy'] as $case) {
    $resetS1(); $GLOBALS['CONFIG']['westy_repairs']['enabled']=true;
    $cap=westy_policy_read($p);
    $cap['capabilities']['automatic_updates']=$case==='done_one';
    westy_policy_save($p,1,$cap['revision'],$cap['capabilities']);
    $sql("UPDATE ai_staff_members SET status='active',stopped_by=NULL,stopped_at=NULL WHERE tenant_id=?",[1]);
    $sql('UPDATE client_autonomy_policies SET level_c1=?,stopped_at=NULL WHERE tenant_id=? AND client_id=?',
        [$case==='card'?'propose':'auto',1,1]);
    $sql("UPDATE users SET westy_permission='auto' WHERE tenant_id=? AND id=?",[1,1]);
    $sql("UPDATE agents SET agent_version='1.27.0' WHERE tenant_id=? AND id=?",[1,1]);
    $sql("UPDATE alerts a JOIN agents ag ON ag.id=a.agent_id SET a.status=IF(a.id=?,'open','resolved'),
        a.opened_at=UTC_TIMESTAMP() WHERE ag.tenant_id=?",[1,1]);
    $sql("UPDATE alerts a JOIN agents ag ON ag.id=a.agent_id SET a.rule_key=?,a.metric_key=?,a.instance='',
        a.compare_op='gt',a.threshold=97 WHERE ag.tenant_id=? AND a.agent_id=? AND a.id=?",[$helperRule,$helperRule,1,1,1]);
    $poll();
    check(westy_adaptive_intake_ready($p,diag_load_agent($p,1,1)),'SYSTEM runtime is present before helper intake');
    if ($case==='card') { $q=westy_queue_start($p,1,[1],westy_workflow_uuid()); westy_queue_tick($p); }
    else $q=$startS1();
    $item=queue_item($q); $sid=(int)$item['session_id']; $session=static fn()=>westy_diag_session_get($p,1,$sid);
    $workflow=static fn()=>westy_workflow_for_session($p,$sid);
    check($sid>0 && (int)$item['alert_id']===1 && $item['rule_key']===$helperRule && (int)$session()['agent_id']===1
        && westy_autonomy_effective($p,$session(),'C1',westy_repair_recipe($helperRule))['level']===($case==='card'?'propose':'auto'),
        'case owns the intended helper alert and client permission: '.$case);
    $GLOBALS['queue_provider_reply']=$case==='card'?$ordinary():$automaticRead();
    westy_queue_tick($p);
    $driver=['id'=>'12345678-1234-1234-1234-123456789abc','revision'=>2,'type'=>'Driver'];
    $updates=$case==='card'?[]:[$driver];
    $facts=['schema'=>1,'stage'=>'assess','observed_at'=>gmdate('c'),'os'=>['name'=>'Windows 11 Pro','build'=>26200,'product_type'=>1],
        'hardware'=>['memory_bytes'=>17179869184,'system_disk_bytes'=>512000000000,'disks'=>[]],'reboot_pending'=>false,
        'update_scan'=>['state'=>'complete','installer_busy'=>false,'total'=>count($updates),'remaining'=>0,'updates'=>$updates]];
    $first=westy_adaptive_history($p,$session(),true);
    check(count($first)===1 && $first[0]['decision']==='auto' && (int)$first[0]['job_id']>0
        && (westy_adaptive_saved_stage($first[0])['name']??null)==='assess'
        && hash_equals(hash('sha256',westy_adaptive_assessment_script()),$first[0]['script_sha256']),
        'Server assessment reserved before helper pickup: '.$case);
    $verdict=json_decode($first[0]['terminal_review_json'],true,16,JSON_THROW_ON_ERROR)['review'];
    $power=westy_autonomy_bound_power($verdict,westy_adaptive_assessment_script());
    $expectedPower=$case==='card'
        ? !isset($verdict['rules']) && !isset($verdict['power'])
        : ($power['answer']??null)==='no';
    check($verdict['review_available']===true && $verdict['decision']==='ordinary' && $expectedPower,
        'Saved assessment keeps the supplied verdict and power answer: '.$case);
    $id=$identity($poll()['terminal']);
    $system(1,'terminal_start',$id+['approved'=>false]);
    $system(1,'terminal_progress',$id+['progress'=>$id+['state'=>'completed','sequence'=>1,'input_sequence'=>0,'exit_code'=>0,
        'stdout'=>json_encode($facts,JSON_THROW_ON_ERROR),'stderr'=>'','duration_ms'=>10,'truncated'=>false]]);
    $history=westy_adaptive_history($p,$session(),true);
    check(count($history)===1 && westy_adaptive_saved_stage($history[0])['name']==='assess' && $history[0]['job_status']==='done'
        && westy_queue_recipe_automatic($p,$item,1,$entry['body'])===($case!=='card'),'original assessment and exact recipe policy: '.$case);
    westy_queue_tick($p);
    check(westy_adaptive_recipe_ready(westy_adaptive_history($p,$session(),true)),'server stored the completed assessment before the helper: '.$case);
    if ($case==='card') {
        $card=$sql("SELECT id,script_sha256 FROM westy_queue_approvals WHERE tenant_id=? AND session_id=? AND kind='recipe' AND status='pending'",[1,$sid])->fetch();
        check($card && $card['script_sha256']===hash('sha256',$entry['body']),'staff sees the exact helper card');
        westy_queue_decide($p,$q['id'],1,'admin',(int)$card['id'],$card['script_sha256'],true); westy_queue_tick($p);
    }
    $w=$workflow(); $attempt=static fn()=>westy_repair_current_attempt($p,$w);
    $runs=static fn()=>(int)$sql('SELECT COUNT(*) FROM automation_runs ar JOIN agents ag ON ag.id=ar.agent_id
        WHERE ag.tenant_id=? AND ar.agent_id=? AND ar.alert_id=?',[1,1,1])->fetchColumn();
    check($attempt() && $runs()===1,'one real case-owned repair: '.$case);
    $run=(int)$attempt()['automation_run_id'];
    $job=(int)$sql('SELECT ar.job_id FROM automation_runs ar JOIN agents ag ON ag.id=ar.agent_id
        WHERE ag.tenant_id=? AND ar.id=? AND ar.agent_id=?',[1,$run,1])->fetchColumn();
    $p->beginTransaction(); check(repair_execution_claim($p,$job,1),'delivered approved helper'); $p->commit();
    $status=match($case){'done_one','acted'=>'done','expired'=>'expired',default=>'error'};
    $exit=match($case){'timeout'=>-2,'launcher'=>-3,'acted'=>0,default=>1};
    $measured=$base;
    if ($case==='acted') {
        if ($helperRule==='cpu') $measured['total_cpu_pct']=82;
        else $measured['helper_bytes']=1073741824;
    }
    $prestate=json_encode($measured+['action'=>$case==='acted'?'end_process':'none',
        'reason'=>match($case){'acted'=>'acted','not_workstation','service_unavailable'=>$case,default=>$reason}],JSON_THROW_ON_ERROR);
    $sql("UPDATE jobs j JOIN agents ag ON ag.id=j.agent_id SET j.status=?,j.exit_code=?,j.picked_at=UTC_TIMESTAMP(),
        j.finished_at=UTC_TIMESTAMP(),j.output=? WHERE ag.tenant_id=? AND j.agent_id=? AND j.id=?",
        [$status,$exit,$case==='measurement_failed'?'The measurement failed.':'MP-PRESTATE-V1 '.$prestate,1,1,$job]);
    $completion=self_healing_v2_job_completion_update($p,$job,1);
    if ($case==='acted') {
        check($completion['state']==='job_done' && self_healing_v2_outcome_reconcile_one($p,$run)['state']==='verification_pending',
            'delivered helper acted and is awaiting fresh monitoring');
        $finished=(int)$sql('SELECT UNIX_TIMESTAMP(j.finished_at) FROM jobs j JOIN agents a ON a.id=j.agent_id
            WHERE a.tenant_id=? AND j.agent_id=? AND j.id=?',[1,1,$job])->fetchColumn();
        $sql("INSERT INTO alert_state(agent_id,rule_key,breach_level,last_val,last_eval_at)
            SELECT id,?,'critical',99,? FROM agents WHERE tenant_id=? AND id=?
            ON DUPLICATE KEY UPDATE breach_level='critical',last_val=99,last_eval_at=?",
            [$helperRule,gmdate('Y-m-d H:i:s',$finished+1),1,1,gmdate('Y-m-d H:i:s',$finished+1)]);
        $monitor=self_healing_v2_outcome_reconcile_one($p,$run,$finished+$profile['verification_timeout_min']*60);
        check($monitor['state']==='not_healed' && $monitor['reason_code']==='alert_still_open','original symptom remained in breach through the deadline');
    }
    if ($case==='legacy') $sql("UPDATE agents SET agent_version='1.24.0' WHERE tenant_id=? AND id=?",[1,1]);
    if ($case==='hash_mismatch') {
        $p->beginTransaction();
        westy_repair_record_facts($p,$w,$attempt(),westy_repair_evidence($p,$w,$attempt()),'observing');
        $p->commit();
        check($attempt()['prestate_sha256']===hash('sha256',$prestate),'captured real pre-state before corruption');
        $sql('UPDATE westy_repair_attempts SET prestate_sha256=? WHERE tenant_id=? AND workflow_id=? AND automation_run_id=?',
            [str_repeat('0',64),1,$w['id'],$run]);
    }
    self_healing_v2_outcome_reconcile_one($p,$run);
    $outcomes=static fn()=>array_values(array_filter(westy_case_log_rows($p,$w['id']),static fn($r)=>$r['step_key']==='outcome:'.$run));
    check(westy_case_log_sync($p,$w),'sync before repair reconciliation');
    $eligible=in_array($case,['automatic','card','stop','done_one'],true);
    if ($eligible) check(!$outcomes(),'an eligible refusal awaits its checked pre-state');
    else check(count($outcomes())===1 && $outcomes()[0]['summary']==='Repair monitoring did not record recovery.',
        'ordinary terminal outcome logged before repair reconcile: '.$case);
    $GLOBALS['queue_provider_requests']=[];
    $result=westy_repair_reconcile($p,$w);
    $pending=json_decode($workflow()['pending_payload']??'null',true,32,JSON_THROW_ON_ERROR);
    check($result['state']==='failed' && $attempt()['rollback_state']==='none_declared' && $attempt()['rollback_job_id']===null,
        'accounted as a failed helper with no undo: '.$case);
    if (!$eligible) {
        $note=match($case) {
            'acted'=>'Nothing was undone: the Windows helper starts again by itself.',
            'measurement_failed'=>'The computer did not report its state before the fix. Windows Search may be stopped and must be checked.',
            'hash_mismatch'=>'Windows Search may be stopped and must be checked.',
            default=>$helperRule==='cpu'?'No CPU helper was changed.':'No memory helper was changed.',
        };
        check($session()['status']==='error' && $pending['action']==='escalate' && empty($result['no_action'])
            && $pending['summary']==='The repair did not produce verified sustained recovery. Frankie must review the saved attempt. '.$note
            && !$GLOBALS['queue_provider_requests'],'ordinary escalation: '.$case);
        check(westy_case_log_sync($p,$w) && count($outcomes())===1,'one ordinary outcome after reconciliation');
        $actions=[];
        $GLOBALS['queue_handoff_receiver']=static function(string $body)use(&$actions):?array {
            $actions[]=json_decode($body,true,32,JSON_THROW_ON_ERROR)['action']; return null;
        };
        westy_workflow_deliver($p,$sid); westy_workflow_deliver($p,$sid);
        unset($GLOBALS['queue_handoff_receiver']);
        check(count(array_keys($actions,'escalate',true))===1,'one ordinary escalation: '.$case);
        continue;
    }
    $outcome=$sql('SELECT o.outcome_state,o.reason_code FROM automation_run_outcomes o JOIN automation_runs ar ON ar.id=o.automation_run_id
        JOIN agents a ON a.id=ar.agent_id WHERE a.tenant_id=? AND ar.agent_id=? AND ar.id=?',[1,1,$run])->fetch(PDO::FETCH_ASSOC);
    check($outcome===['outcome_state'=>'failed','reason_code'=>'job_error'] && $attempt()['reason']==='execution_not_successful'
        && $attempt()['prestate_state']==='captured' && $attempt()['prestate_json']===$prestate,'error/1 and done/1 preserve the same stored facts');
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[HelperReconcileStatement::class]);
    try {
        HelperReconcileStatement::$writes=[];
        check(westy_repair_reconcile($p,$w)===$result && !HelperReconcileStatement::$writes,'repeat reconcile returns the receipt without writing');
    } finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
    check($session()['status']==='active' && $pending===null && $result['no_action']===$reason,'eligible no-op returns the live case');
    check(westy_case_log_sync($p,$w) && westy_case_log_sync($p,$w),'idempotent case history');
    $rows=static fn()=>westy_case_log_rows($p,$w['id']);
    $findings=array_values(array_filter($rows(),static fn($r)=>$r['kind']==='finding' && $r['cause_code']===$helperRule));
    check(count($findings)===1 && $findings[0]['summary']===$sentence && $findings[0]['evidence_sha256']===hash('sha256',$prestate),
        'one server finding with the stored hash');
    $failedAudits=static fn()=>(int)$sql("SELECT COUNT(*) FROM audit_log WHERE tenant_id=? AND agent_id=?
        AND action='westy_repair' AND detail=?",[1,1,westy_repair_event_detail($w,'failed','execution_not_successful')])->fetchColumn();
    check($failedAudits()===1,'the failure audit survives hand-back exactly once');
    $noBill=static fn()=>!array_filter($rows(),static fn($r)=>str_contains((string)$r['milepost_ref'],';service:')
        || ($r['kind']==='verify' && ($r['cause_code']===$helperRule || $r['step_key']==='outcome:'.$run)));
    check($noBill(),'no verify or service from the helper');
    $intentCount=static fn()=>(int)$sql("SELECT COUNT(*) FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='westy_recipe_first' AND detail=?",
        [1,1,'session='.$sid.' workflow='.$w['id'].' automation=1 phase=intent'])->fetchColumn();
    check($intentCount()===1,'one intent for the selected helper');
    if ($case==='done_one') {
        $caseSession=$session();
        $agent=diag_load_agent($p,1,1);
        $deferred=westy_adaptive_plan($p,$caseSession,$agent);
        $deferrals=$sql("SELECT COUNT(*) FROM audit_log WHERE tenant_id=? AND agent_id=?
            AND action='westy_install_deferred' AND detail=?",[1,1,'session='.$sid.' reason=outside_window'])->fetchColumn();
        check(is_array($deferred) && !array_key_exists('stage',$deferred) && !array_key_exists('turn',$deferred) && (int)$deferrals===1,
            'unattended helper hand-back defers the pending driver outside the device restart window');

        s1_fixture_install_window($p,agentId:1);
        $ordinaryPlan=westy_adaptive_plan($p,$caseSession,$agent);
        check($ordinaryPlan['stage']['name']==='install_updates' && $ordinaryPlan['stage']['updates']===[$driver],
            'ordinary plan selects the exact pending driver');
        $poll(); $GLOBALS['queue_provider_reply']=$automaticInstall(); westy_queue_tick($p);
        $history=westy_adaptive_history($p,$session());
        $nextStage=westy_adaptive_saved_stage(end($history));
        check($nextStage!==null && endpoint_terminal_staff_stage_hash($nextStage)===endpoint_terminal_staff_stage_hash($ordinaryPlan['stage'])
            && $runs()===1 && $intentCount()===1 && $noBill(),
            'hand-back preserves the ordinary update stage and adds no recipe or charge');
        s1_fixture_install_window($p,open:false,agentId:1);
        continue;
    }
    if ($case==='stop') {
        westy_queue_control($p,$q['id'],1,'admin','stop'); westy_queue_tick($p);
        check(!$GLOBALS['queue_provider_requests'] && westy_diag_probe_count($p,$sid)===1 && $runs()===1,'Stop holds the hand-back');
        continue;
    }
    $poll(); $propose(westy_workflow_checks()['storage'],power:$case==='card'?null:'no'); westy_queue_tick($p);
    $history=westy_adaptive_history($p,$session());
    check(in_array($sentence,json_decode($GLOBALS['queue_provider_requests'][0]['user']??'{}',true,32,JSON_THROW_ON_ERROR)['instructions']??[],true)
        && westy_adaptive_saved_stage(end($history))['name']==='diagnose' && $intentCount()===1 && $runs()===1,
        'next real planner gets the server fact, including after card approval');
    $diagnostic=(int)end($history)['job_id'];
    $finish(1,$poll()['terminal']);
    $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'','explanation'=>'','probe_script'=>null,'done'=>true,
        'report'=>'The separate diagnostic completed.']];
    westy_queue_tick($p);
    $sql('UPDATE westy_diag_sessions SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE tenant_id=? AND id=?',[1,$sid]);
    $sql('UPDATE jobs j JOIN agents ag ON ag.id=j.agent_id SET j.finished_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE
        WHERE ag.tenant_id=? AND j.agent_id=? AND j.id=?',[1,1,$diagnostic]);
    $sql("UPDATE alerts a JOIN agents ag ON ag.id=a.agent_id SET a.status='resolved',a.resolved_at=UTC_TIMESTAMP()-INTERVAL 20 SECOND
        WHERE ag.tenant_id=? AND a.agent_id=? AND a.id=?",[1,1,1]);
    $sql("INSERT INTO alert_state(agent_id,rule_key,breach_level,last_val,last_eval_at)
        SELECT id,?,'none',25,UTC_TIMESTAMP()-INTERVAL 10 SECOND FROM agents WHERE tenant_id=? AND id=?
        ON DUPLICATE KEY UPDATE breach_level='none',last_val=25,last_eval_at=UTC_TIMESTAMP()-INTERVAL 10 SECOND",[$helperRule,1,1]);
    westy_queue_tick($p); westy_queue_tick($p);
    check(queue_item($q)['status']==='verified' && $attempt()['state']==='failed' && $attempt()['verified_at']===null
        && westy_case_log_sync($p,$workflow()) && $noBill() && $failedAudits()===1 && $intentCount()===1 && $runs()===1,
        'separate diagnostic and fresh monitoring resolve without promoting or billing the failed helper');
}
