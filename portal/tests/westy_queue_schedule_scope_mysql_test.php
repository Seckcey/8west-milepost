<?php
/** Real tenant locks, scheduled dispatch, claims and queue ticks in the disposable queue fixture. */
declare(strict_types=1);
define('WESTY_POLICY_TEST_BOOTSTRAP', true);
require __DIR__.'/westy_alert_queue_mysql_test.php';
queue_reset();
mp_test_execute_sql_file($p, mp_test_migration('2026-07-29_phase6a_script_signal.sql'));
$p->exec('ALTER TABLE script_schedules RENAME COLUMN schedule_type TO recurrence, RENAME COLUMN time_of_day TO at_time, RENAME COLUMN days_of_week TO dow');
$p->exec('UPDATE agents SET is_archived=1 WHERE id IN (4,5)');
$p->exec("INSERT INTO scripts(id,tenant_id,name,language,platform,body,risk_level,review_required)
    VALUES(2,1,'Synthetic inventory','powershell','powershell','Write-Output 42','low',0)");
$p->exec("UPDATE script_schedules SET script_id=2,scope_type='global',scope_id=NULL,recurrence='weekly',
    interval_min=NULL,at_time='00:00:00',dow=DAYOFWEEK(UTC_DATE())-1 WHERE id=1");
approve('script',2);
approve('schedule',1);
mkdir($root.'/cron',0700);
copy(__DIR__.'/../cron/script_dispatch.php',$root.'/cron/script_dispatch.php');
$weekly = static function(array $targets) use ($p,$root): array {
    $p->exec("UPDATE script_schedules SET last_run_at=NULL WHERE id=1");
    $last = (int)$p->query('SELECT MAX(id) FROM jobs')->fetchColumn();
    $process = proc_open([PHP_BINARY,$root.'/cron/script_dispatch.php'],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
    if (!is_resource($process)) throw new RuntimeException('Dispatcher did not start');
    $out = trim(stream_get_contents($pipes[1]));
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    check(proc_close($process)===0 && $err==='' && str_ends_with($out,'] done. fired=1'), 'weekly dispatcher fired once');
    $jobs = $p->query("SELECT l.agent_id,l.job_id FROM script_dispatch_links l JOIN repair_executions r
        ON r.job_id=l.job_id AND r.agent_id=l.agent_id WHERE l.schedule_id=1 AND l.job_id>$last
        AND r.tenant_id=1 AND r.owner_kind='schedule' AND r.session_id IS NULL ORDER BY l.agent_id")->fetchAll(PDO::FETCH_KEY_PAIR);
    check(array_keys($jobs)===$targets && (int)$p->query("SELECT COUNT(*) FROM jobs WHERE id>$last")->fetchColumn()===count($targets),
        'weekly schedule reaches exactly computers '.implode(',',$targets).' with receipts');
    return array_map('intval',$jobs);
};
$sc = mp_lock_row($p,'script_schedules',1);
$script = mp_lock_row($p,'scripts',2);
$execution = ['kind'=>'schedule','subject_id'=>1,'fingerprint'=>mp_locked_fingerprint('schedule',$sc,$script)];
$mint = static fn(PDO $db,int $agent): int => mp_job_insert($db,$agent,null,'powershell',$script['body'],['execution'=>$execution]);
$refused = static function(int $agent, string $kind='schedule') use ($p,$execution,$script): void {
    $reason = '';
    try { mp_job_insert($p,$agent,null,'powershell',$script['body'],['execution'=>['kind'=>$kind]+$execution]); }
    catch (RuntimeException $e) { $reason = $e->getMessage(); }
    check($reason==='A staff-selected Westy queue reserves automatic execution for this tenant.', "queue holds $kind on computer $agent");
};
$claim = static function(PDO $db,int $job,int $agent,bool $expected=true): void {
    mp_active_tenant_write($db,tenant_require(),static function() use ($db,$job,$agent,$expected): void {
        check(repair_execution_claim($db,$job,$agent)===$expected, 'claim '.($expected?'delivers':'refuses')." job $job on computer $agent");
        if ($expected) {
            $update=$db->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=? AND status='queued'");
            $update->execute([$job,$agent]);
            check($update->rowCount()===1, 'claim starts exactly one job');
        }
    });
};
$reserved = static fn(int $agent): bool => mp_active_tenant_write($p,tenant_require(),
    static fn()=>westy_queue_schedule_reserved($p,westy_queue_active($p),$agent));
$live = static fn(int $agent): array => $p->query("SELECT r.owner_kind FROM jobs j JOIN repair_executions r
    ON r.job_id=j.id AND r.agent_id=j.agent_id WHERE j.agent_id=$agent AND j.status IN ('queued','running') ORDER BY j.id")->fetchAll(PDO::FETCH_COLUMN);
$contended = static function(callable $attempt) use ($other): void {
    $timeout=false;
    try { $attempt(); }
    catch (PDOException $e) {
        if ((int)($e->errorInfo[1]??0)!==1205) throw $e;
        $timeout=true;
    } finally {
        if ($other->inTransaction()) $other->rollBack();
    }
    check($timeout,'second connection waits for the first transaction');
};

try { westy_queue_schedule_reserved($p,null,1); throw new RuntimeException('Expected a transaction check'); }
catch (LogicException) { check(true,'classification needs a transaction'); }
check(!$reserved(3),'no queue reserves no computer');
$snapshot=static fn(array $q):array=>westy_queue_snapshot($p,westy_queue_get($p,$q['id']));
$waitText='Waiting for a scheduled script to finish.';
$q=westy_queue_start($p,1,[100,1],westy_workflow_uuid());
$busy=$mint($p,3);
$claim($p,$busy,3);
westy_queue_tick($p);
[$firstItem,$later]=$snapshot($q)['items'];
check($firstItem['status']==='pending' && (int)$firstItem['position']===1 && $firstItem['session_id']===null
    && $later['status']==='active' && (int)$later['agent_id']===1 && $snapshot($q)['queue']['reason']==='none',
    'a later computer starts while the first keeps its place');
westy_diag_session_close($p,1,(int)$later['session_id'],'done','Synthetic check complete');
westy_queue_finish_item($p,$later+['queue_id'=>$q['id']],'seen','seen');
queue_finish_job($busy);
westy_queue_tick($p);
check(queue_item($q)['status']==='active' && (int)$snapshot($q)['queue']['active_item_id']===(int)$firstItem['id'],
    'the first computer starts on its next free turn');

queue_reset();
$q=westy_queue_start($p,1,[100,1],westy_workflow_uuid());
$secondBusy=$mint($p,1);
foreach ([0,120,300] as $elapsed) {
    $busy=$mint($p,3);
    if ($elapsed) $p->exec("UPDATE westy_alert_queues SET updated_at=UTC_TIMESTAMP()-INTERVAL $elapsed SECOND");
    $since=$snapshot($q)['queue']['updated_at'];
    westy_queue_tick($p);
    $view=$snapshot($q);
    if ($elapsed<300) {
        check($view['queue']['message']===$waitText && array_column($view['items'],'status')===['pending','pending']
            && ($elapsed===0 || $view['queue']['updated_at']===$since),'replacement jobs keep the original wait start');
    } else {
        check($view['items'][0]['status']==='deferred' && $view['items'][0]['reason']==='device_busy'
            && $view['items'][1]['status']==='pending' && $view['queue']['reason']==='none',
            'five minutes of continuous scheduled work defers only the first item and clears the wait');
    }
    queue_finish_job($busy);
}
queue_finish_job($secondBusy);
westy_queue_tick($p);
check($snapshot($q)['items'][1]['status']==='active','the remaining item starts after the bounded wait');

queue_reset();
$q=westy_queue_start($p,1,[100,1],westy_workflow_uuid());
westy_queue_tick($p);
$card=queue_probe($q,'Write-Output "Synthetic review"');
westy_queue_park($p,queue_item($q),'awaiting_approval');
$busy=$mint($p,1);
$p->exec("UPDATE westy_alert_queues SET updated_at=UTC_TIMESTAMP()-INTERVAL 6 MINUTE");
$parked=$snapshot($q)['queue'];
westy_queue_tick($p);
$view=$snapshot($q);
check($view['queue']===$parked && $parked['reason']==='awaiting_approval'
    && $parked['message']===westy_queue_reason('awaiting_approval') && $view['items'][1]['status']==='pending',
    'a parked card keeps its message and timestamp while every pending computer has scheduled work');
$p->exec("UPDATE westy_alert_queues SET reason='none'");
$afterSibling=$snapshot($q)['queue'];
westy_queue_tick($p);
check($snapshot($q)['queue']===$afterSibling,'a parked card still owns its wait after another case clears the queue message');
westy_queue_decide($p,$q['id'],1,'admin',(int)$card['id'],$card['script_sha256'],true);
westy_queue_tick($p);
check($snapshot($q)['queue']['reason']==='working' && $live(3)===['westy'] && $live(1)===['schedule'],
    'the approved case continues alongside scheduled work on another computer');

queue_reset();
$q=westy_queue_start($p,1,[100],westy_workflow_uuid());
$busy=$mint($p,3);
westy_queue_tick($p);
$p->exec("UPDATE westy_alert_queues SET updated_at=UTC_TIMESTAMP()-INTERVAL 6 MINUTE");
$old=$snapshot($q)['queue'];
$lock=diag_lock($other,'start-agent:3');
check($lock!==null && $old['reason']==='schedule_wait','second connection holds the start lock during an old wait');
try { westy_queue_tick($p); } finally { diag_unlock($other,$lock); }
$cleared=$snapshot($q)['queue'];
check($cleared['reason']==='none' && $cleared['updated_at']>$old['updated_at'],'a busy start lock clears the previous timer');
westy_queue_tick($p);
check($snapshot($q)['queue']['message']===$waitText && queue_item($q)['status']==='pending','the next busy tick starts a fresh wait');
$p->exec("UPDATE westy_alert_queues SET updated_at=UTC_TIMESTAMP()-INTERVAL 290 SECOND");
westy_queue_tick($p);
check(queue_item($q)['status']==='pending','the re-entered wait gets five full minutes');
$p->exec("UPDATE westy_alert_queues SET updated_at=UTC_TIMESTAMP()-INTERVAL 300 SECOND");
westy_queue_tick($p);
check(queue_item($q)['reason']==='device_busy' && queue_item($q)['status']==='deferred','the new wait ends at five minutes');

queue_reset();
$q=westy_queue_start($p,1,[100],westy_workflow_uuid());
$busy=$mint($p,3);
westy_queue_tick($p);
$ai=$GLOBALS['CONFIG']['ai'];
$GLOBALS['CONFIG']['ai']['rate_limit']=1;
mp_audit_write($p,1,1,3,'assistant_diag','Synthetic diagnostic budget sample.','',true);
try { westy_queue_tick($p); } finally { $GLOBALS['CONFIG']['ai']=$ai; }
check($snapshot($q)['queue']['reason']==='none' && queue_item($q)['status']==='pending','the rate limit clears a start wait');
westy_queue_tick($p);
check($snapshot($q)['queue']['reason']==='schedule_wait','the pending computer waits again when the budget returns');
$GLOBALS['queue_online']=false;
westy_queue_tick($p);
check($snapshot($q)['queue']['reason']==='none' && queue_item($q)['reason']==='device_offline','a refused start clears the wait');

queue_reset();
$GLOBALS['CONFIG']['repair_execution']['scope']='all';
$early=$mint($p,1);
$GLOBALS['CONFIG']['repair_execution']['scope']='internal_pilot';
$q=westy_queue_start($p,1,[100],westy_workflow_uuid());
$claim($p,$early,1);
queue_finish_job($early);
check(!$reserved(3),'pending item leaves scheduling open');
$first=$mint($p,3);
check($live(3)===['schedule'],'pending case computer receives a scheduled job even under a limited rollout');
westy_queue_tick($p);
check(queue_item($q)['status']==='pending' && queue_item($q)['session_id']===null,'item stays pending behind a queued schedule');
$claim($p,$first,3);
westy_queue_tick($p);
check(queue_item($q)['status']==='pending' && $live(3)===['schedule'],'running schedule still owns the computer');
check($snapshot($q)['queue']['message']===$waitText && !$reserved(3),'pending wait is visible and leaves scheduling open');
queue_finish_job($first);
westy_queue_tick($p);
$item=queue_item($q);
check($item['status']==='active' && $reserved(3) && !$reserved(1),'item starts after completion and holds only its own computer');
check($snapshot($q)['queue']['reason']==='none','starting the item clears the scheduled wait');
$refused(3);
$refused(1,'automation');
$refused(1,'westy');
$jobs=$weekly([1]);
$claim($p,$jobs[1],1);
queue_finish_job($jobs[1]);

$card=queue_probe($q,'Write-Output "Synthetic case check"');
check($reserved(3),'even a pending card holds its selected computer until parked');
westy_queue_park($p,queue_item($q),'awaiting_approval');
check(!$reserved(3) && !$reserved(1),'parked pending card releases both computers');
$refused(1,'automation');
$refused(3,'westy');
$iid=(int)$item['id'];
$cid=(int)$card['id'];
$change = static function(string $sql,bool $hold,string $label) use ($p,$reserved,$refused): void {
    $p->beginTransaction();
    try {
        $p->exec($sql);
        check($reserved(3)===$hold && !$reserved(1),$label);
        if ($hold) $refused(3);
    } finally { $p->rollBack(); }
};
foreach (['paused','stopping'] as $status) $change("UPDATE westy_alert_queues SET status='$status'",true,"$status holds the parked case only");
$change("UPDATE westy_alert_queue_items SET reason='terminal_offline'",true,'terminal wait holds the case');
$change("UPDATE westy_alert_queue_items SET status='draining'",true,'draining holds the case');
$change("UPDATE westy_alert_queue_items SET reason='observing_baseline'",false,'baseline observation allows scheduling');
foreach (['deferred','verified','seen','skipped','needs_human'] as $status)
    $change("UPDATE westy_alert_queue_items SET status='$status'",false,"$status leaves scheduling open");
$change("UPDATE westy_alert_queue_items SET status='synthetic_unknown'",true,'unknown status holds the case');
$change("UPDATE westy_alert_queue_items SET session_id=NULL",true,'an active item needs a session');
$change("UPDATE westy_diag_sessions SET status='active'",true,'the session must also be waiting');
$change("UPDATE westy_diag_sessions SET agent_id=1",true,'the session must match the computer');
$change("DELETE FROM westy_queue_approvals",true,'a missing card holds the case');
$change("UPDATE westy_queue_approvals SET session_id=session_id+1",true,'the card must match the session');
$change("UPDATE westy_queue_approvals SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR",false,'an expired pending card still waits for a person');
$change("INSERT INTO westy_queue_approvals(tenant_id,item_id,session_id,kind,subject_id,script,script_sha256,policy_sha256,
    approval_fingerprint,reason,impact,status,expires_at) SELECT tenant_id,item_id,session_id,kind,subject_id,script,script_sha256,
    policy_sha256,approval_fingerprint,reason,impact,'approved',expires_at FROM westy_queue_approvals WHERE id=$cid",
    true,'the latest card controls even when an older one is pending');
$p->exec('CREATE TEMPORARY TABLE westy_queue_approvals (id INT PRIMARY KEY)');
check($reserved(3) && !$reserved(1),'missing approval columns hold the case computer only');
$p->exec('DROP TEMPORARY TABLE westy_queue_approvals');
$p->beginTransaction();
try {
    $p->exec("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,status) VALUES(1,1,1,'active')");
    $second=(int)$p->lastInsertId();
    $p->exec("INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,rule_key,device_name,alert_message,status,session_id)
        SELECT tenant_id,queue_id,position+1,1,1,1,'cpu','Synthetic device','Synthetic check','active',$second
        FROM westy_alert_queue_items WHERE id=$iid");
    $selected=(int)$p->lastInsertId();
    $p->exec("UPDATE westy_alert_queues SET active_item_id=$selected");
    check($reserved(1) && !$reserved(3),'a working sibling leaves the waiting computer free');
    $p->exec("UPDATE westy_diag_sessions SET agent_id=3 WHERE id=$second");
    $p->exec("UPDATE westy_alert_queue_items SET agent_id=3 WHERE id=$selected");
    check(!$reserved(1) && $reserved(3),'one working item holds a computer shared with a waiting item');
} finally { $p->rollBack(); }

// Let the weekly tick run in a two-hour human wait, then return to the current card's clock.
$p->exec("UPDATE westy_alert_queue_items SET started_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=$iid");
$p->exec("UPDATE westy_queue_approvals SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,
    expires_at=UTC_TIMESTAMP()-INTERVAL 105 MINUTE WHERE id=$cid");
$jobs=$weekly([1,3]);
foreach ($jobs as $agent=>$job) {
    check(preg_match('/^[a-f0-9]{64}$/D',$p->query("SELECT owner_token FROM repair_executions WHERE job_id=$job")->fetchColumn())===1,
        'ordinary schedule has a random receipt');
    $claim($p,$job,$agent);
    queue_finish_job($job);
}
$p->exec("UPDATE westy_alert_queue_items SET started_at=UTC_TIMESTAMP() WHERE id=$iid");
$p->exec("UPDATE westy_queue_approvals SET created_at=UTC_TIMESTAMP(),expires_at=UTC_TIMESTAMP()+INTERVAL 15 MINUTE WHERE id=$cid");
$legacy=$mint($p,3);
$p->prepare('UPDATE repair_executions SET owner_token=? WHERE job_id=?')->execute(['wait:999:'.bin2hex(random_bytes(20)),$legacy]);
$claim($p,$legacy,3);
queue_finish_job($legacy);
$approve=static fn(PDO $db)=>westy_queue_decide($db,$q['id'],1,'admin',$cid,$card['script_sha256'],true);

// One connection mints while the second tries to approve. Retry only after the first commit.
$p->beginTransaction();
$unpicked=$mint($p,3);
$contended(static fn()=>$approve($other));
check($live(3)===['schedule'] && !$reserved(3),'only the schedule is live before the approval commit');
$p->commit();
$p->beginTransaction();
check($p->query("SELECT status FROM westy_queue_approvals WHERE id=$cid")->fetchColumn()==='pending','reader starts with the pending card');
$approve($other);
check($reserved(3) && !$reserved(1),'approval immediately holds the case even for an older transaction snapshot');
$claim($p,$unpicked,3,false);
$p->commit();
check($live(3)===[] && $p->query("SELECT status FROM jobs WHERE id=$unpicked")->fetchColumn()==='expired',
    'a job still queued when approval wins never starts');

// A running schedule keeps the approved action intact until completion.
$p->exec('DELETE FROM script_dispatch_links');
queue_reset();
$q=queue_start_one();
$card=queue_probe($q,'Write-Output "Synthetic approved check"');
westy_queue_park($p,queue_item($q),'awaiting_approval');
$running=$mint($p,3);
$claim($p,$running,3);
westy_queue_decide($p,$q['id'],1,'admin',(int)$card['id'],$card['script_sha256'],true);
$p->exec("UPDATE westy_alert_queues SET reason='schedule_wait',updated_at=UTC_TIMESTAMP()-INTERVAL 6 MINUTE");
$selected=westy_queue_select_parked($p,$q);
check($snapshot($q)['queue']['reason']==='none','selecting a parked item clears a previous start wait');
check($selected!==null && westy_queue_approval_step($p,$selected) && $live(3)===['schedule']
    && $p->query("SELECT status FROM westy_queue_approvals")->fetchColumn()==='approved'
    && $p->query("SELECT decision FROM westy_diag_probes")->fetchColumn()==='pending',
    'Westy waits behind a running schedule without consuming the card or deciding the probe');
westy_queue_tick($p);
$view=$snapshot($q);
check($view['queue']['message']===$waitText && $view['items'][0]['reason']==='approved' && $reserved(3)
    && $view['approval']['status']==='approved' && (int)$view['approval']['id']===(int)$card['id'],
    'the queue displays the wait while the same approved card holds its computer');
queue_finish_job($running);
$p->beginTransaction();
check(westy_queue_approval_step($p,$selected) && $live(3)===['westy'],'Westy runs alone after schedule completion');
check($snapshot($q)['queue']['reason']==='working','approved dispatch clears the scheduled wait');
$westy=(int)$p->query("SELECT job_id FROM westy_queue_approvals WHERE status='consumed'")->fetchColumn();
check($westy>0,'the same card binds the Westy job');
$contended(static fn()=>$mint($other,3));
$p->commit();
$refused(3);
$claim($p,$westy,3);
$refused(3);
check($live(3)===['westy'],'Westy first holds the computer at both queue and delivery');
$otherJob=$mint($p,1);
$claim($p,$otherJob,1);
queue_finish_job($otherJob);
queue_finish_job($westy);

// Two independent active queues. Exercise both directions with real approved schedules.
$p->exec("INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(3,2,'44444444-4444-4444-8444-444444444444')");
$p->exec('UPDATE agents SET client_id=3 WHERE id=2');
$p->exec("INSERT INTO agents(id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence)
    SELECT 6,2,3,os_name,capabilities_json,agent_version,last_seen_at,presence FROM agents WHERE id=2");
$p->exec("INSERT INTO scripts(id,tenant_id,name,language,platform,body,risk_level,review_required)
    SELECT 3,2,name,language,platform,body,risk_level,review_required FROM scripts WHERE id=2");
$p->exec("INSERT INTO script_schedules(id,tenant_id,script_id,is_enabled,scope_type,recurrence,interval_min)
    VALUES(2,2,3,1,'global','interval',15)");
$secondQueue=westy_workflow_uuid();
$p->prepare('INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,active_tenant)
    VALUES(?,2,3,?,?,2)')->execute([$secondQueue,westy_workflow_uuid(),hash('sha256','Synthetic second queue')]);
$p->exec("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,status) VALUES(2,3,2,'active')");
$secondSession=(int)$p->lastInsertId();
$p->prepare("INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,rule_key,device_name,
    alert_message,status,session_id) VALUES(2,?,1,200,2,3,'cpu','Synthetic computer','Synthetic alert','active',?)")
    ->execute([$secondQueue,$secondSession]);
$secondItem=(int)$p->lastInsertId();
$p->exec("UPDATE westy_alert_queues SET active_item_id=$secondItem WHERE tenant_id=2");
check($reserved(3) && !$reserved(1) && !$reserved(2),'first tenant sees only its own selected computer');
$job=$mint($p,1);
$claim($p,$job,1);
queue_finish_job($job);
tenant_unbind();
try {
    tenant_scope(2,static function() use ($p,$reserved,$claim): void {
        check($reserved(2) && !$reserved(6) && !$reserved(3),'second tenant sees only its own selected computer');
        $sc=mp_lock_row($p,'script_schedules',2);
        $script=mp_lock_row($p,'scripts',3);
        $fp=mp_locked_fingerprint('schedule',$sc,$script);
        $approve=$p->prepare("INSERT INTO automation_approval_decisions(tenant_id,subject_type,subject_id,fingerprint,decision)
            VALUES(2,?,?,?,'approved')");
        $approve->execute(['script',3,mp_locked_fingerprint('script',$script,null)]);
        $approve->execute(['schedule',2,$fp]);
        $job=mp_job_insert($p,6,null,'powershell',$script['body'],['execution'=>['kind'=>'schedule','subject_id'=>2,'fingerprint'=>$fp]]);
        $claim($p,$job,6);
        queue_finish_job($job);
    });
} finally { tenant_bind(1); }
echo "PASS queue schedule scope ($pass checks)\n";
