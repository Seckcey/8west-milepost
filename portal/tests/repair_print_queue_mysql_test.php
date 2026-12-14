<?php
/** Real approved check, alert, repair card/claim and persisted evidence in a disposable MySQL schema. */
declare(strict_types=1);
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
define('WESTY_S4_TEST_BOOTSTRAP',true); // Share the restart clock already used by the autonomy fixture.
require __DIR__.'/repair_execution_mysql_test.php';
require_once __DIR__.'/repair_policy_queue_fixture.php';
require_once $root.'/lib/script_metric.php';
$automatic=in_array('--auto',$argv,true);
$cardVerify=in_array('--card-verify',$argv,true);
$verify=$automatic || $cardVerify;
$stopWhileObserving=in_array('--stop-while-observing',$argv,true);
$key='custom_print_jobs_stuck';
$rule=$key.':Spooler';
$catalog=array_column(mp_builtin_script_catalog(),null,'key');
$fix=$catalog['maint_clear_print_queue'];
$diagnostic=$catalog['diag_print_jobs_stuck'];

// Install S4 before naming the house tenant so this is the genuine no-row C2 default.
$p->exec('ALTER TABLE clients ADD UNIQUE KEY uq_clients_tenant_id(tenant_id,id)');
mp_test_execute_sql_file($p,mp_test_migration('2026-11-19_client_autonomy.sql'));
repair_test_queue_policy($p,$customer);
foreach (['2026-11-21_recipe_prestate.sql','2026-07-01_phase2_telemetry.sql','2026-07-29_phase6a_script_signal.sql',
    '2026-07-01_phase2_alerting.sql'] as $migration) mp_test_execute_sql_file($p,mp_test_migration($migration));
$p->exec('ALTER TABLE alert_deliveries ADD tenant_id INT UNSIGNED NOT NULL');
$GLOBALS['CONFIG']['alerts']=['enabled'=>true];
check((int)$p->query('SELECT COUNT(*) FROM client_autonomy_policies')->fetchColumn()===0,'the fixture starts with the actual default C2 policy');
foreach ([2=>$fix,3=>$diagnostic] as $id=>$entry) {
    $p->prepare('INSERT INTO scripts(id,tenant_id,name,description,language,platform,body,risk_level,review_required,catalog_key,catalog_revision,catalog_imported_at)
        VALUES(?,1,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP())')->execute([$id,$entry['name'],$entry['description'],$entry['language'],
        $entry['language'],$entry['body'],$entry['risk_level'],(int)($entry['risk_level']!=='low'),$entry['key'],mp_catalog_revision($entry)]);
    approve('script',$id);
}
// Two independently approved automations stress the rolling per-computer limit.
foreach ([2,3] as $aid) {
    $p->prepare("INSERT INTO automations VALUES(?,1,'Synthetic print repair',2,1,'device',1,?,'critical',1440,1)")->execute([$aid,$rule]);
    $bound=self_healing_v2_profile_bind($aid,mp_catalog_self_heal_profile($fix['key']),$rule);
    check($bound['ok'],'canonical queue profile binds to the exact rule');
    $p->beginTransaction(); self_healing_v2_policy_save($p,$aid,$bound['policy']); $p->commit();
    approve('automation',$aid);
}
// The shared repair fixture never ran the scheduler. Give it the real recurrence column names.
$p->exec('ALTER TABLE script_schedules RENAME COLUMN schedule_type TO recurrence, RENAME COLUMN time_of_day TO at_time, RENAME COLUMN days_of_week TO dow');
// Run the global evidence check last in the five-schedule tick so the other schedules see an idle case computer.
$p->exec("UPDATE script_schedules SET id=5,script_id=3,interval_min=15 WHERE id=1");
approve('schedule',5);
$jobs=static fn():int=>(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
mkdir($root.'/cron',0700);
copy(__DIR__.'/../cron/script_dispatch.php',$root.'/cron/script_dispatch.php');
file_put_contents($root.'/config/config.php','<?php return '.var_export($GLOBALS['CONFIG'],true).';');
$dispatch=static function(string $counts) use ($root):void {
    $process=proc_open([PHP_BINARY,$root.'/cron/script_dispatch.php'],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
    if (!is_resource($process)) throw new RuntimeException('Could not start the fixture dispatcher');
    $out=trim(stream_get_contents($pipes[1])); $err=stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    check(proc_close($process)===0 && $err==='' && str_ends_with($out,'] done. '.$counts),
        'real scheduler reports '.$counts.' (received '.$out.')');
};
$lastCheck=static fn():int=>(int)$p->query('SELECT MAX(job_id) FROM script_dispatch_links WHERE schedule_id=5 AND script_id=3 AND agent_id=1')->fetchColumn();
$countAlerts=static function() use ($p,$rule):int {
    $s=$p->prepare('SELECT COUNT(*) FROM alerts WHERE agent_id=1 AND rule_key=?');
    $s->execute([$rule]); return (int)$s->fetchColumn();
};
$evaluate=static function(int $value,int $time) use ($p,$key):void {
    alerts_evaluate($p,1,script_metric_eval('MP-METRIC: '.$key.'='.$value),gmdate('Y-m-d H:i:s',$time));
};
$now=time();
$evaluate(1,$now-4500);
check($countAlerts()===0,'one breach opens nothing');
$evaluate(1,$now-2700);
check($countAlerts()===0,'a missed 15-minute check breaks the built-in dwell');
$evaluate(0,$now-1800);
$evaluate(2,$now-900);
check($countAlerts()===0,'an intervening zero restarts the dwell');
$dispatch('fired=1');
$checkJob=$lastCheck();
$p->beginTransaction();
check(repair_execution_claim($p,$checkJob,1),'the scheduled diagnostic passes the real polling claim');
$p->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP(),output=?
    WHERE id=?")->execute(['MP-METRIC: '.$key.'=1',$checkJob]);
$p->commit();
script_metric_handle_completion($p,$checkJob,1,'done','MP-METRIC: '.$key.'=1');
$st=$p->prepare('SELECT * FROM alerts WHERE agent_id=1 AND rule_key=?'); $st->execute([$rule]); $alert=$st->fetch();
check($countAlerts()===1 && $alert['status']==='open' && $alert['severity']==='critical' && $alert['metric_key']===$key
    && $alert['instance']==='Spooler' && $alert['compare_op']==='gte' && (float)$alert['threshold']===1.0,
    'second scheduled count opens the exact critical alert');
$st=$p->prepare('SELECT instance,value FROM agent_metric_samples WHERE agent_id=1 AND metric_key=?'); $st->execute([$key]);
$sample=$st->fetch();
check($sample && $sample['instance']==='Spooler' && (float)$sample['value']===1.0,'the time series stores the server-assigned instance');
// An attributed different scheduled script keeps its own custom metric but cannot spoof this key.
$p->beginTransaction();
$p->prepare('UPDATE jobs SET payload=? WHERE id=?')->execute(['Write-Output 42',$checkJob]);
script_metric_handle_completion($p,$checkJob,1,'done',"MP-METRIC: custom_print_jobs_stuck=7\nMP-METRIC: custom_fixture=42");
check((int)$p->query("SELECT COUNT(*) FROM agent_metric_samples WHERE metric_key='custom_print_jobs_stuck' AND value=7")->fetchColumn()===0
    && (int)$p->query("SELECT COUNT(*) FROM agent_metric_samples WHERE metric_key='custom_fixture' AND instance='' AND value=42")->fetchColumn()===1,
    'another scheduled body cannot supply print evidence and still supplies unrelated metrics');
$p->rollBack();
$sessionless=automation_dispatch_candidate(2,$alert);
check(empty($sessionless['ok']) && ($sessionless['reason']??null)==='westy_only' && $jobs()===1,
    'sessionless automation cannot clear the queue ahead of C2');
$p->prepare('UPDATE westy_alert_workflows SET alert_id=? WHERE tenant_id=1 AND session_id=1')->execute([$alert['id']]);
$queue=repair_test_selected_queue($p,$customer,(int)$alert['id'],$rule,'Print jobs stuck');
$w=westy_workflow_for_session($p,1);
$session=static fn():array=>westy_diag_session_get($p,1,1);
$recipe=westy_repair_recipe($rule);
$changeC2=static function(string $level) use ($p):void {
    $p->prepare("INSERT INTO client_autonomy_policies(tenant_id,client_id,level_c0,level_c1,level_c2_updates,level_c2,level_c3,level_c4,revision,reason,updated_at)
        VALUES(1,1,'auto','auto_notify','propose',?,'propose','propose',1,'Synthetic class choice',UTC_TIMESTAMP())
        ON DUPLICATE KEY UPDATE level_c2=?,revision=revision+1")->execute([$level,$level]);
};
$cards=static fn():array=>tenant_query($p,"SELECT * FROM westy_queue_approvals WHERE tenant_id=? AND item_id=1 AND kind='recipe'",[1])->fetchAll();
check(westy_autonomy_effective($p,$session(),'C2',$recipe)['level']==='propose','installed policy without a client row asks for each run');
if ($automatic) {
    $changeC2('off');
    check(!westy_repair_step($p,$session()) && $jobs()===1 && !$cards(),'C2 Off offers no execution');
    $changeC2('auto_notify');
    check(!westy_queue_recipe_automatic($p,westy_queue_item_for_session($p,1),2,$fix['body']),
        'auto_notify cannot run the destructive recipe on standing authority');
    $changeC2('auto');
    check(westy_autonomy_effective($p,$session(),'C2',$recipe)['level']==='auto','only raising C2 enables the automatic queue path');
}
check(westy_repair_step($p,$session()),'the queue considers the exact recipe');
if (!$automatic) {
    $pending=$cards();
    check(count($pending)===1 && $pending[0]['status']==='pending' && $pending[0]['job_id']===null && $jobs()===1,
        'default C2 proposes one card and reserves no clear job');
    $card=$pending[0];
    $material=mp_lock_row($p,'automations',2);
    $script=mp_lock_row($p,'scripts',2);
    check(empty($card['decided_by']) && strtotime($card['expires_at'].' UTC')>time()
        && $card['approval_fingerprint']===mp_locked_fingerprint('automation',$material,$script)
        && !westy_repair_exact_approval($p,1,$material,$script), 'matching pending print card is not a human approval');
    check(empty(automation_dispatch_candidate(2,$alert,1)['ok']) && $jobs()===1,'Ask first refuses dispatch on the pending print card');
    check(str_contains($card['impact'],'every') && str_contains(strtolower($card['impact']),'cannot be undone')
        && str_contains(strtolower($card['impact']),'print again'),'the exact card explains permanent loss and reprinting');
    westy_queue_decide($p,$queue,1,'admin',(int)$card['id'],$card['script_sha256'],true);
    check($jobs()===1 && $cards()[0]['status']==='approved','a human decision alone does not deliver a job');
    westy_queue_approval_step($p,westy_queue_item_for_session($p,1));
}
$attempt=static fn():array=>westy_repair_current_attempt($p,$w);
$run=(int)$attempt()['automation_run_id'];
$st=$p->prepare('SELECT job_id FROM automation_runs WHERE id=?'); $st->execute([$run]); $job=(int)$st->fetchColumn();
check($job>0 && $jobs()===2 && ($automatic ? !$cards() : ($cards()[0]['status']==='consumed' && (int)$cards()[0]['job_id']===$job)),
    $automatic?'C2 auto reserves exactly one fix with no card':'the worker consumes the human-approved card for exactly one fix');
if ($automatic) {
    $retry=automation_dispatch_candidate(2,$alert,1,true);
    check(!empty($retry['ok']) && $retry['reason']==='reconciled' && (int)$retry['job_id']===$job && $jobs()===2,
        'retrying the same approved automation finds its existing run before the rolling limit');
    $duplicate=automation_dispatch_candidate(3,$alert,1,true);
    check(empty($duplicate['ok']) && $duplicate['reason']==='skipped','a second approved automation cannot clear the same computer twice in a rolling day');
}
if ($verify) {
    foreach ([3,4,5,6] as $otherAgent) {
        $p->prepare('INSERT INTO agents(id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence)
            SELECT ?,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence FROM agents WHERE id=1')->execute([$otherAgent]);
    }
    $p->exec('UPDATE agents SET group_id=10 WHERE id IN (1,4)');
    $p->exec("UPDATE script_schedules SET scope_type='global',scope_id=NULL,last_run_at=NULL WHERE id=5");
    approve('schedule',5);
    foreach ([4=>['powershell',$diagnostic['body'].' '],5=>['powershell','Write-Output 42'],6=>['cmd',$diagnostic['body']]] as $id=>[$language,$body]) {
        $p->prepare("INSERT INTO scripts(id,tenant_id,name,language,platform,body,risk_level,review_required)
            VALUES(?,1,'Synthetic read-only check',?,?,?,'low',0)")->execute([$id,$language,$language,$body]);
        approve('script',$id);
    }
    foreach ([1=>[6,'group',10],2=>[3,'device',3],3=>[5,'global',null],4=>[4,'device',1]] as $id=>[$scriptId,$scope,$scopeId]) {
        $p->prepare("INSERT INTO script_schedules(id,tenant_id,script_id,is_enabled,scope_type,scope_id,recurrence,interval_min)
            VALUES(?,1,?,1,?,?,'interval',15)")->execute([$id,$scriptId,$scope,$scopeId]);
        approve('schedule',$id);
    }
    $newDispatches=static function(int $after) use ($p):array {
        $q=$p->prepare('SELECT l.schedule_id,l.agent_id,l.job_id,j.job_type,r.owner_token,r.session_id FROM script_dispatch_links l
            JOIN jobs j ON j.id=l.job_id AND j.agent_id=l.agent_id JOIN repair_executions r ON r.job_id=j.id AND r.agent_id=j.agent_id
            WHERE l.job_id>? ORDER BY l.schedule_id,l.agent_id');
        $q->execute([$after]);
        return $q->fetchAll();
    };
    $lastRunSet=static fn():array=>array_map(static fn($at)=>$at!==null,
        $p->query('SELECT id,last_run_at FROM script_schedules WHERE tenant_id=1 ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR));
    $finishOtherJob=static function(array $row) use ($p):void {
        check(repair_execution_claim($p,(int)$row['job_id'],(int)$row['agent_id']),'ordinary schedule passes its real claim during the same wait');
        $p->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$row['job_id']]);
    };
    $otherOnly=static function(string $when) use ($p,$jobs,$dispatch,$lastRunSet,$newDispatches,$finishOtherJob):void {
        $before=$jobs();
        $lastJob=(int)$p->query('SELECT MAX(id) FROM jobs')->fetchColumn();
        $dispatch('fired=3, skipped=2');
        $rows=$newDispatches($lastJob);
        check($jobs()===$before+4 && $lastRunSet()===[1=>true,2=>true,3=>true,4=>false,5=>false]
            && array_map(static fn($r)=>[(int)$r['schedule_id'],(int)$r['agent_id']],$rows)===[[1,4],[2,3],[3,5],[3,6]],
            $when.' holds only computer 1 and leaves both remaining schedules due');
        $p->beginTransaction();
        foreach ($rows as $row) $finishOtherJob($row);
        $p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE tenant_id=1');
        $p->commit();
    };
    $otherOnly('An unfinished fix');
    check($jobs()===6 && $lastCheck()===$checkJob,'the global check is held on the case computer before the fix finishes');
}
$canonical='{"name":"Spooler","status":"Running","job_files":3}';
$p->beginTransaction();
check(repair_execution_claim($p,$job,1),'the endpoint can receive the approved print repair');
$st=tenant_query($p,"SELECT action_class FROM ai_actions WHERE tenant_id=? AND job_id=? AND phase='delivered'",[1,$job]);
check($st->fetchColumn()==='C2','the delivered job counts as C2 in the ordinary action ledger');
$finish=time()-($verify?900:60);
$at=static fn(int $ts):string=>gmdate('Y-m-d H:i:s',$ts);
// The outcome constraint requires creation before the terminal job time. Give the synthetic
// alert and run their chronological history before advancing the monitoring clock.
$p->prepare('UPDATE alerts SET opened_at=? WHERE id=?')->execute([$at($finish-900),$alert['id']]);
$p->prepare('UPDATE automation_run_outcomes SET created_at=? WHERE automation_run_id=?')->execute([$at($finish-60),$run]);
$p->prepare('UPDATE repair_executions SET created_at=?,delivered_at=?,expires_at=? WHERE job_id=?')
    ->execute([$at($finish-60),$at($finish-30),$at($finish+240),$job]);
$p->prepare('UPDATE jobs SET status=?,exit_code=?,picked_at=?,finished_at=?,output=? WHERE id=?')
    ->execute([$verify?'done':'error',$verify?0:1,$at($finish-30),$at($finish),'MP-PRESTATE-V1 '.$canonical,$job]);
if ($verify) {
    // A late but delivered clear: the fourth sample will land beyond two hours from item start.
    $p->prepare('UPDATE westy_alert_queue_items SET started_at=? WHERE id=1')->execute([$at($finish-4200)]);
    $p->prepare('UPDATE alert_state SET last_eval_at=?,breach_since=? WHERE agent_id=1 AND rule_key=?')
        ->execute([$at($finish-900),$at($finish-1800),$rule]);
    $p->prepare('UPDATE agent_metric_samples SET sampled_at=? WHERE agent_id=1 AND metric_key=?')->execute([$at($finish-900),$key]);
    if ($cardVerify) {
        $p->prepare("UPDATE westy_queue_approvals SET created_at=?,decided_at=?,expires_at=? WHERE status='consumed' AND job_id=?")
            ->execute([$at($finish-915),$at($finish-35),$at($finish-15),$job]);
    }
}
$p->commit();
if (!$verify) {
    check(westy_repair_reconcile($p,$w)['state']==='failed','a failed queue clear closes the attempt without entering undoing');
    $r=$attempt(); $note=json_decode(westy_workflow_for_session($p,1)['pending_payload'],true,16,JSON_THROW_ON_ERROR);
    check($r['prestate_state']==='captured' && $r['prestate_json']===$canonical && $r['prestate_sha256']===hash('sha256',$canonical)
        && $r['rollback_state']==='none_declared' && $r['rollback_reason']==='deleted_print_jobs_not_restorable'
        && $r['rollback_job_id']===null && $jobs()===2,'failure saves the captured pre-state, hash and irreversible decision without a new job');
    check($note['action']==='escalate' && str_ends_with($note['summary'],'Nothing was undone: deleted print jobs cannot be restored.'),
        'the escalation includes the fixed no-undo sentence');
    echo "PASS print queue default/card/failure ($pass checks)\n";
    return;
}

$waiting=static fn():?int=>westy_queue_print_verify_agent($p,westy_queue_active($p),$diagnostic['body']);
$item=static fn():array=>westy_queue_item_for_session($p,1);
$p->beginTransaction();
check($waiting()===1,'only the case computer qualifies with the delivered, completed catalog clear');
$p->rollBack();
// A connection-local shadow exercises a missing required column without changing the installed table.
$p->exec('CREATE TEMPORARY TABLE automation_runs (id INT PRIMARY KEY)');
$p->beginTransaction();
check($waiting()===null,'a missing run column with an otherwise eligible case holds the check without throwing');
$p->rollBack();
$p->exec('DROP TEMPORARY TABLE automation_runs');

// Call the mint directly so a later receipt refusal cannot satisfy a queue-gate assertion.
$mint=static function(string $kind,int $scheduleId,int $target,?int $sid) use ($p):int {
    $sc=mp_lock_row($p,'script_schedules',$scheduleId);
    $script=mp_lock_row($p,'scripts',(int)$sc['script_id']);
    return mp_job_insert($p,$target,null,$script['language'],$script['body'],['execution'=>[
        'kind'=>$kind,'session_id'=>$sid,'subject_id'=>$scheduleId,'fingerprint'=>mp_locked_fingerprint('schedule',$sc,$script)]]);
};
$expectMintRefused=static function(string $kind,int $scheduleId,int $target,?int $sid,string $when) use ($p,$mint):void {
    $p->beginTransaction();
    try {
        $mint($kind,$scheduleId,$target,$sid);
        $message='';
    } catch (RuntimeException $e) { $message=$e->getMessage(); }
    finally { $p->rollBack(); }
    $sessionLabel=$sid===null?'session-less':'session '.$sid;
    check($message==='A staff-selected Westy queue reserves automatic execution for this tenant.',
        "mint gate itself refuses $kind (schedule $scheduleId, computer $target, $sessionLabel) $when");
};
$expectMintAdmitted=static function() use ($p,$mint):void {
    $minted=$mint('schedule',3,3,null); // The approved global PowerShell script runs Write-Output 42.
    $receipt=tenant_query($p,'SELECT * FROM repair_executions WHERE tenant_id=? AND job_id=?',[1,$minted])->fetch();
    check($minted>0 && $receipt && $receipt['owner_kind']==='schedule' && $receipt['session_id']===null
        && (int)$receipt['agent_id']===3 && (int)$receipt['subject_id']===3 && preg_match('/^[a-f0-9]{64}$/D',$receipt['owner_token'])===1,
        'direct mint of the ordinary schedule on computer 3 creates an ordinary receipt');
};
$p->beginTransaction();
$expectMintAdmitted();
$p->rollBack(); // Leave the device free for the scheduler.
foreach ([
    ['automation',3,3,null],['westy',3,3,null],['schedule',3,3,1],['schedule',3,1,null],
    ['schedule',4,1,null],['schedule',1,1,null],['schedule',5,1,1],['schedule',2,3,1],
    ['automation',5,1,null],['automation',2,3,null],['westy',5,1,null],['westy',2,3,null],
] as [$kind,$scheduleId,$target,$sid]) {
    $expectMintRefused($kind,$scheduleId,$target,$sid,'during the wait');
}

// Keep every other piece of the successful fix intact so a weakened predicate is observable.
$refusals=[
    'exit code'=>["UPDATE jobs SET exit_code=1 WHERE id=?",[$job]],
    'unfinished job'=>["UPDATE jobs SET status='running' WHERE id=?",[$job]],
    'one-byte fix edit'=>["UPDATE jobs SET payload=CONCAT(payload,' ') WHERE id=?",[$job]],
    'undelivered fix'=>['UPDATE repair_executions SET delivered_at=NULL WHERE job_id=?',[$job]],
    'finish before delivery'=>['UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=?',[$job]],
    'different run alert'=>['UPDATE automation_runs SET alert_id=1 WHERE id=?',[$run]],
    'terminal attempt'=>["UPDATE westy_repair_attempts SET state='verified' WHERE automation_run_id=?",[$run]],
    'paused queue'=>["UPDATE westy_alert_queues SET status='paused' WHERE id=?",[$queue]],
    'parked item'=>['UPDATE westy_alert_queues SET active_item_id=NULL WHERE id=?',[$queue]],
    'withdrawn sponsor'=>['UPDATE westy_tenant_sponsors SET revoked_at=UTC_TIMESTAMP() WHERE tenant_id=?',[1]],
    'expired observation window'=>['UPDATE jobs j JOIN repair_executions ex ON ex.job_id=j.id
        SET j.finished_at=UTC_TIMESTAMP()-INTERVAL 8401 SECOND,ex.delivered_at=UTC_TIMESTAMP()-INTERVAL 8431 SECOND WHERE j.id=?',[$job]],
];
foreach ($refusals as $name=>[$sql,$params]) {
    $p->beginTransaction();
    $p->prepare($sql)->execute($params);
    check($waiting()===null,'waiting check refused for '.$name);
    $p->rollBack();
}
$p->beginTransaction();
$policy=westy_policy_read($p,true);
$limits=$policy['capabilities']; $limits['print_repair']=false;
westy_policy_save($p,1,$policy['revision'],$limits);
check($waiting()===null,'revoking print repair ends the exception');
$p->rollBack();
// The cron uses its own connection. Commit each refusal, run all five due rows, then restore the fixture.
$priorClientPolicy = westy_client_policy_row($p,1)['row'];
$changeC2('off');
$p->beginTransaction();
check($waiting()===null,'turning C2 Off while the clear is waiting ends the exception');
$p->commit();
$otherOnly('C2 Off');
$changeC2($priorClientPolicy['level_c2'] ?? 'propose');
$p->exec('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP(),stopped_by=1 WHERE tenant_id=1 AND client_id=1');
$otherOnly('Client Stop');
if ($priorClientPolicy === null) {
    $p->exec('DELETE FROM client_autonomy_policies WHERE tenant_id=1 AND client_id=1');
} else {
    $p->prepare('UPDATE client_autonomy_policies SET stopped_at=NULL,stopped_by=NULL,revision=? WHERE tenant_id=1 AND client_id=1')
        ->execute([$priorClientPolicy['revision']]);
}
[$sql,$params]=$refusals['expired observation window'];
$p->prepare($sql)->execute($params);
$otherOnly('An expired observation window');
$p->prepare('UPDATE jobs j JOIN repair_executions ex ON ex.job_id=j.id SET j.finished_at=?,ex.delivered_at=? WHERE j.id=?')
    ->execute([$at($finish),$at($finish-30),$job]);

// Use an internally matching Spooler item and alert. A mismatch in the ordinary queue
// context must not be what holds these due, approved schedules.
$setRule=static function(string $identity,string $metric) use ($p,$alert):void {
    $p->prepare('UPDATE westy_alert_queue_items SET rule_key=? WHERE id=1')->execute([$identity]);
    $p->prepare('UPDATE alerts SET rule_key=?,metric_key=? WHERE id=?')->execute([$identity,$metric,$alert['id']]);
};
$setRule('svc_running:Spooler','svc_running');
$otherOnly('An active Spooler restart item');
$setRule($rule,$key);
if ($cardVerify) {
    $GLOBALS['s4_restart_clock']=strtotime('2026-09-17 18:00:00 UTC');
    check(!westy_repair_window_open($GLOBALS['s4_restart_clock']),'the delivery window has closed before observing the approved clear');
    check(strtotime($cards()[0]['expires_at'].' UTC')<time(),'the consumed card has passed its original delivery deadline');
    $p->beginTransaction();
    $p->prepare('UPDATE westy_queue_approvals SET expires_at=? WHERE job_id=?')->execute([$at($finish-31),$job]);
    check(westy_repair_reconcile($p,$w)['reason']==='authority_or_ownership_changed',
        'observation still refuses a consumed card that had expired before the recorded delivery');
    $p->rollBack();
}

// Move only this case's existing timestamps back between real completions. Preserve all
// outcome constraints and the exact relationships between the alert, samples and receipt.
$ageQuarterHour=static function() use ($p,$job,$run,$key,$rule,$alert):void {
    $p->beginTransaction();
    $p->exec('UPDATE script_schedules SET last_run_at=last_run_at-INTERVAL 15 MINUTE WHERE tenant_id=1');
    $p->exec('UPDATE westy_alert_queue_items SET started_at=started_at-INTERVAL 15 MINUTE WHERE id=1');
    $p->prepare('UPDATE jobs SET picked_at=picked_at-INTERVAL 15 MINUTE,finished_at=finished_at-INTERVAL 15 MINUTE
        WHERE id=? OR id IN (SELECT job_id FROM script_dispatch_links)')->execute([$job]);
    $p->prepare('UPDATE repair_executions SET created_at=created_at-INTERVAL 15 MINUTE,delivered_at=delivered_at-INTERVAL 15 MINUTE,
        expires_at=expires_at-INTERVAL 15 MINUTE WHERE job_id=? OR job_id IN (SELECT job_id FROM script_dispatch_links)')->execute([$job]);
    $p->prepare('UPDATE westy_queue_approvals SET created_at=created_at-INTERVAL 15 MINUTE,decided_at=decided_at-INTERVAL 15 MINUTE,
        expires_at=expires_at-INTERVAL 15 MINUTE WHERE job_id=?')->execute([$job]);
    $p->prepare('UPDATE automation_run_outcomes SET created_at=created_at-INTERVAL 15 MINUTE,job_terminal_at=job_terminal_at-INTERVAL 15 MINUTE,
        verification_due_at=verification_due_at-INTERVAL 15 MINUTE,evidence_observed_at=evidence_observed_at-INTERVAL 15 MINUTE,
        terminal_at=terminal_at-INTERVAL 15 MINUTE WHERE automation_run_id=?')->execute([$run]);
    $p->prepare('UPDATE alerts SET opened_at=opened_at-INTERVAL 15 MINUTE,resolved_at=resolved_at-INTERVAL 15 MINUTE WHERE id=?')->execute([$alert['id']]);
    $p->prepare('UPDATE alert_state SET last_eval_at=last_eval_at-INTERVAL 15 MINUTE,clear_since=clear_since-INTERVAL 15 MINUTE,
        breach_since=breach_since-INTERVAL 15 MINUTE WHERE agent_id=1 AND rule_key=?')->execute([$rule]);
    $p->prepare('UPDATE agent_metric_samples SET sampled_at=sampled_at-INTERVAL 15 MINUTE WHERE agent_id=1 AND metric_key=?
        ORDER BY sampled_at')->execute([$key]);
    $p->prepare('UPDATE repair_observations SET observed_at=observed_at-INTERVAL 15 MINUTE
        WHERE generation=(SELECT generation FROM repair_executions WHERE job_id=?) ORDER BY observed_at')->execute([$job]);
    $p->commit();
};
$checks=[];
$sampleTicks=$stopWhileObserving?1:5;
for ($i=1;$i<=$sampleTicks;$i++) {
    if ($i>1) $ageQuarterHour();
    $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=1');
    $before=$jobs();
    $lastJob=(int)$p->query('SELECT MAX(id) FROM jobs')->fetchColumn();
    $dispatch('fired=4, skipped=1');
    $id=$lastCheck();
    $rows=$newDispatches($lastJob);
    check($jobs()===$before+5 && $id>$checkJob && !in_array($id,$checks,true)
        && array_map(static fn($r)=>[(int)$r['schedule_id'],(int)$r['agent_id'],$r['job_type']],$rows)
            === [[1,4,'cmd'],[2,3,'powershell'],[3,5,'powershell'],[3,6,'powershell'],[5,1,'powershell']],
        'CMD reaches 4, the device schedule reaches 3, the ordinary global reaches 5 and 6, and only the exact check reaches 1 on tick '.$i);
    $checks[]=$id;
    check($lastRunSet()===[1=>true,2=>true,3=>true,4=>false,5=>true],
        'schedules 1, 2, 3 and 5 have a last run and the case-only one-byte copy stays due on tick '.$i);
    foreach ($rows as $row) {
        check($row['session_id']===null && ((int)$row['agent_id']===1
            ? str_starts_with($row['owner_token'],'print:1:') : preg_match('/^[a-f0-9]{64}$/D',$row['owner_token'])===1),
            'only the evidence receipt binds the selected item');
    }
    if ($i===1) {
        $otherJob=(int)$rows[1]['job_id']; // Schedule 2 is scoped to computer 3.
        $p->beginTransaction();
        $cmdTargets=$p->prepare("SELECT agent_id FROM jobs WHERE id>? AND job_type='cmd' AND BINARY payload=?");
        $cmdTargets->execute([$lastJob,$diagnostic['body']]);
        check($waiting()===1 && array_map('intval',$cmdTargets->fetchAll(PDO::FETCH_COLUMN))===[4],
            'the CMD schedule with the exact evidence body is held on selected computer 1 and runs on 4');
        $r=tenant_query($p,'SELECT * FROM repair_executions WHERE tenant_id=? AND job_id=?',[1,$id])->fetch();
        $j=$p->query('SELECT * FROM jobs WHERE id='.$id)->fetch();
        check(westy_queue_execution_approval($p,$r,$j)
            && !westy_queue_execution_approval($p,$r,array_replace($j,['payload'=>$j['payload'].' ']))
            && !westy_queue_execution_approval($p,$r,array_replace($j,['job_type'=>'cmd']))
            && !westy_queue_execution_approval($p,array_replace($r,['session_id'=>1]),$j)
            && !westy_queue_execution_approval($p,array_replace($r,['owner_token'=>$rows[1]['owner_token']]),$j)
            && !westy_queue_execution_approval($p,array_replace($r,['agent_id'=>3]),array_replace($j,['agent_id'=>3])),
            'only the exact PowerShell check can use its print receipt, and the case computer cannot use an ordinary receipt');
        $otherReceipt=tenant_query($p,'SELECT * FROM repair_executions WHERE tenant_id=? AND job_id=?',[1,$otherJob])->fetch();
        $otherPayload=$p->query('SELECT * FROM jobs WHERE id='.$otherJob)->fetch();
        check(westy_queue_execution_approval($p,$otherReceipt,$otherPayload)
            && !westy_queue_execution_approval($p,$otherReceipt,array_replace($otherPayload,['agent_id'=>1]))
            && westy_queue_execution_approval($p,array_replace($otherReceipt,['owner_token'=>str_repeat('a',64)]),$otherPayload),
            'an ordinary receipt still requires the matching computer');
        $p->prepare("UPDATE repair_executions SET owner_token=REPLACE(owner_token,'print:','wait:') WHERE job_id=?")->execute([$id]);
        check(!repair_execution_claim($p,$id,1),'a wait token cannot deliver even the exact check to the case computer');
        $p->rollBack();
        $p->beginTransaction();
        // Give a different selected item the same eligible computer, session, alert and successful fix.
        // The original receipt must fail solely because its item changed.
        $p->exec("UPDATE westy_alert_queue_items SET session_id=NULL,alert_id=1,status='verified' WHERE id=1");
        $p->prepare("INSERT INTO westy_alert_queue_items(id,tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,
            rule_key,device_name,alert_message,status,session_id,started_at)
            SELECT 2,tenant_id,queue_id,2,?,agent_id,client_id,customer_id,rule_key,device_name,alert_message,'active',1,started_at
            FROM westy_alert_queue_items WHERE id=1")->execute([$alert['id']]);
        $p->prepare('UPDATE westy_alert_queues SET active_item_id=2 WHERE id=?')->execute([$queue]);
        check($waiting()===1 && repair_execution_claim($p,$otherJob,3) && !repair_execution_claim($p,$id,1)
            && $p->query('SELECT status FROM jobs WHERE id='.$id)->fetchColumn()==='expired'
            && $p->query('SELECT delivered_at FROM repair_executions WHERE job_id='.$otherJob)->fetchColumn()!==null,
            'selection preserves unrelated delivery and expires the previous evidence receipt');
        $p->rollBack();
        $p->beginTransaction();
        // Stop writes in the caller's transaction. Roll back this branch after claim so the
        // very same receipt is the positive control at delivery.
        westy_queue_control($p,$queue,1,'admin','stop');
        check(westy_queue_get($p,$queue)['status']==='stopping' && repair_execution_claim($p,$otherJob,3) && !repair_execution_claim($p,$id,1)
            && $p->query('SELECT status FROM jobs WHERE id='.$id)->fetchColumn()==='expired',
            'Stop expires the reserved check while unrelated delivery continues');
        $p->rollBack();
    }
    $p->beginTransaction();
    foreach ($rows as $row) {
        if ((int)$row['agent_id']===1) continue;
        $finishOtherJob($row);
    }
    $result='MP-METRIC: '.$key.'=0';
    check(repair_execution_claim($p,$id,1),'real polling claim accepts waiting check '.$i);
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP(),output=? WHERE id=?")
        ->execute([$result,$id]);
    $p->commit();
    script_metric_handle_completion($p,$id,1,'done',$result);
    $sampleCount=$p->prepare("SELECT COUNT(*) FROM agent_metric_samples WHERE agent_id=1 AND metric_key=? AND instance='Spooler' AND value=0");
    $sampleCount->execute([$key]);
    check((int)$sampleCount->fetchColumn()===$i,'the real completion hook stored zero number '.$i);
    if ($i===5) {
        // Exercise a due schedule racing the queue tick after the final result. The extra
        // reservation remains undelivered and contributes no monitoring sample.
        $p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE id=5');
        $dispatch('fired=1, skipped=1');
        $late=$lastCheck();
        $lastRows=$newDispatches($id);
        check($late>$id && array_map('intval',array_column($lastRows,'agent_id'))===[1,3,4,5,6],
            'the final global exact check is reserved on every free computer while the attempt is still observing');
        $lateOther=(int)$lastRows[1]['job_id'];
    }
    westy_queue_tick($p);
    $state=$attempt()['state'];
    check($state===($i<5?'observing':'verified') && $session()['status']===($i<5?'active':'done')
        && $item()['status']===($i<5?'active':'verified'),'queue tick records attempt, session and item after zero '.$i);
    if ($i===1) {
        $p->beginTransaction();
        $p->prepare('UPDATE alerts SET threshold=5 WHERE id=?')->execute([$alert['id']]);
        $sampleAt=$at($finish+60);
        repair_observation_record($p,1,$rule,'none',4.0,$sampleAt);
        $observation=$p->prepare('SELECT healthy FROM repair_observations WHERE generation=(SELECT generation FROM repair_executions WHERE job_id=?) AND observed_at=?');
        $observation->execute([$job,$sampleAt]);
        check((string)$observation->fetchColumn()==='0','an observing attempt records four stuck jobs as unhealthy even below a threshold of five');
        $p->rollBack();
    }
    if ($i===2) {
        check(westy_workflow_alert($p,(int)$alert['id'])['status']==='resolved' && !westy_queue_session_can_dispatch($p,1),
            'two zeros resolve the alert while normal fix dispatch is still refused');
    }
    if ($i===4) check(time()-strtotime($item()['started_at'].' UTC')>WESTY_QUEUE_ITEM_SECONDS && (int)westy_queue_get($p,$queue)['active_item_id']===1,
        'only the waiting clear retains its selected item beyond the ordinary two-hour limit');
}
if ($stopWhileObserving) {
    // The first real sample left this attempt observing and all five computers idle.
    $p->beginTransaction();
    check($attempt()['state']==='observing' && $waiting()===1,'the ordinary global tick starts in a live wait on computer 1');
    foreach ([1,3,4,5,6] as $agentId) {
        check(!repair_execution_schedule_busy($p,$agentId),'computer '.$agentId.' is free before the ordinary global tick');
    }
    $p->exec('UPDATE script_schedules SET last_run_at=CASE WHEN id=3 THEN NULL ELSE UTC_TIMESTAMP() END WHERE tenant_id=1');
    $p->commit();
    $before=$jobs();
    $lastJob=(int)$p->query('SELECT MAX(id) FROM jobs')->fetchColumn();
    $dispatch('fired=1');
    $globalRows=$newDispatches($lastJob);
    check($jobs()===$before+4 && array_map('intval',array_column($globalRows,'agent_id'))===[3,4,5,6],
        'one ordinary global schedule reaches exactly computers 3, 4, 5 and 6 in a single tick');
    $p->beginTransaction();
    foreach ($globalRows as $row) {
        check((int)$row['schedule_id']===3 && $row['job_type']==='powershell' && $row['session_id']===null
            && preg_match('/^[a-f0-9]{64}$/D',$row['owner_token'])===1,'schedule 3 creates an ordinary receipt for computer '.$row['agent_id']);
        $finishOtherJob($row);
    }
    $p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE tenant_id=1');
    $p->commit();

    $checkStop=static function(string $name,callable $stop) use ($p,$attempt,$waiting,$otherOnly,$expectMintAdmitted,$expectMintRefused):void {
        $p->beginTransaction();
        check($attempt()['state']==='observing' && $waiting()===1,'the wait holds on computer 1 immediately before '.$name);
        $expectMintAdmitted();
        $p->rollBack(); // The positive control must leave computer 3 idle for the stopped tick.
        $stop(); // The dispatcher uses a separate connection and must see the committed Stop.
        $otherOnly($name);
        $expectMintRefused('schedule',3,1,null,'after '.$name);
        $p->beginTransaction();
        $expectMintAdmitted();
        $p->rollBack();
    };
    require_once $root.'/lib/client_autonomy.php';
    $GLOBALS['s1_fixture_user']=$p->query('SELECT * FROM users WHERE id=1')->fetch();
    $_SERVER['REQUEST_METHOD']='POST';
    $_POST=['csrf'=>'synthetic-s1-csrf'];
    $checkStop('client Stop',static fn()=>client_autonomy_stop($p,1));
    client_autonomy_resume($p,1,(int)westy_client_policy_row($p,1)['row']['revision']);
    $checkStop('queue Stop',static fn()=>westy_queue_control($p,$queue,1,'admin','stop'));
    echo "PASS print queue ".($automatic?'automatic':'approved card')."/Stop while observing ($pass checks)\n";
    return;
}
$proof=westy_repair_evidence($p,$w,$attempt());
$st=$p->prepare('SELECT observed_at,healthy FROM repair_observations WHERE generation=? ORDER BY observed_at'); $st->execute([$proof['generation']]);
$samples=$st->fetchAll(); $times=array_map(static fn($row)=>strtotime($row['observed_at'].' UTC'),$samples);
$gaps=[];
for ($i=1;$i<count($times);$i++) $gaps[]=$times[$i]-$times[$i-1];
check(count($samples)===5 && array_sum(array_column($samples,'healthy'))===5 && $times[4]-$times[0]>=3600
    && min($gaps)>=900 && max($gaps)<=1200 && $times[4]<=strtotime($proof['finished_at'].' UTC')+8400
    && $proof['outcome_state']==='healed' && westy_workflow_for_session($p,1)['remote_state']==='resolved',
    'five attributed healthy observations span an hour and the ticket receiver acknowledged resolution');
$p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE tenant_id=1');
$dispatch('skipped=5');
if ($automatic) {
    westy_queue_control($p,$queue,1,'admin','stop');
    $dispatch('skipped=5');
}
westy_queue_tick($p);
check(westy_queue_active($p)===null && westy_queue_get($p,$queue)['status']===($automatic?'stopped':'completed'),
    'the stopped or normally completed queue released the tenant before the last claim');
// Preserve the original post-queue checks for receipts from an earlier dispatcher.
$p->prepare('UPDATE repair_executions SET owner_token=? WHERE job_id=?')->execute(['wait:1:'.bin2hex(random_bytes(20)),$lateOther]);
$p->beginTransaction();
$p->exec('UPDATE script_schedules SET is_enabled=0 WHERE id=5');
check(!repair_execution_claim($p,$lateOther,3),'after the queue ends a wait receipt still requires an enabled schedule');
$p->rollBack();
$p->beginTransaction();
check(!repair_execution_claim($p,$late,1) && $p->query('SELECT status FROM jobs WHERE id='.$late)->fetchColumn()==='expired',
    'a receipt reserved for the finished case cannot fall back to ordinary delivery after the slot is released');
check(repair_execution_claim($p,$lateOther,3),'a wait receipt is delivered as an ordinary approved schedule once the queue has ended');
$p->commit();
// A committed queue Stop ends its case. Exercise that ending in a fresh disposable schema in the same mode.
$process=proc_open([PHP_BINARY,__FILE__,$automatic?'--auto':'--card-verify','--stop-while-observing'],[1=>STDOUT,2=>STDERR],$pipes);
check(is_resource($process) && proc_close($process)===0,'the independent Stop-while-observing scenario passes in this mode');
echo "PASS print queue ".($automatic?'automatic':'approved card')."/verified ($pass checks)\n";
