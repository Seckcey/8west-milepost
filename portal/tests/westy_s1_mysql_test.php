<?php
/** S1 T1-T22: production queue, reservation, delivery and native handlers; no endpoint executes. */
declare(strict_types=1);
define('WESTY_S0_TEST_BOOTSTRAP',true);
require __DIR__.'/endpoint_terminal_alert_mysql_test.php';
// The bootstrap loads the driver, not automatic intake; only the cron loads that in production.
// Load it from the fixture's own lib copy, as westy_adaptive_cases_test.php does.
require_once $root.'/lib/westy_automatic_queue.php';
$answerFor=static fn(string $decision,string $reason,string $power='no'):Closure=>
    static fn(string $prompt=ENDPOINT_TERMINAL_AUTO_REVIEW_PROMPT)=>['ok'=>true,'data'=>['decision'=>$decision,'reason'=>$reason]
        +($prompt===ENDPOINT_TERMINAL_AUTO_REVIEW_PROMPT?['what_it_does'=>'Synthetic action','can_restart_or_sign_out'=>$power,
            'power_reason'=>$power==='no'?'none':'Synthetic power reason']:[])];
$ordinary=static fn()=>['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Synthetic independent review']];
$resetS1=static function(bool $sponsored=true)use($p,$resetV2):void{
    $p->exec('DELETE FROM westy_automatic_queue_origins');$p->exec('DELETE FROM westy_automatic_intake');
    $resetV2();$GLOBALS['CONFIG']['ai']['rate_limit']=1000000;
    $p->exec("UPDATE users SET role='admin',is_active=1,westy_permission='ask' WHERE id IN (1,2)");
    $p->exec("UPDATE agents SET agent_version='1.26.9' WHERE id IN (1,3)");
    $p->exec("UPDATE alerts SET status='resolved' WHERE id IN (1,103)");
    s1_fixture_sponsor($p,1,$sponsored);
};
$startS1=static function()use($p):array{
    $lock=diag_lock($p,'queue');check($lock!==null,'S1 queue mutex');
    try{$queue=westy_automatic_queue_start($p);check($queue!==null,'S1 automatic intake starts');westy_queue_tick($p);return $queue;}
    finally{diag_unlock($p,$lock);}
};
$issueS1=static function(array $queue,bool $native=true,?array $stage=null)use($p,$ordinary):array{
    $item=queue_item($queue);$sid=(int)$item['session_id'];$session=westy_diag_session_get($p,1,$sid);
    if(!$native)$p->exec("UPDATE agents SET agent_version='1.24.0' WHERE id=3");
    $script=$stage===null?westy_workflow_checks()['storage']:westy_adaptive_install_script($stage['updates']);
    $review=$native?endpoint_terminal_alert_review($p,$session,$script,'Synthetic check',[],$ordinary,$stage):null;
    $probe=westy_diag_probe_add($p,$sid,1,'Synthetic check','Synthetic check',$script,'read_only','auto',$review);
    $job=(int)mp_job_dispatch_rt($p,3,(int)$session['user_id'],'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'probe_id'=>(int)$probe['id'],'session_id'=>$sid]])['job_id'];
    return [$job,$session,$probe];
};
$claimClassic=static function(int $job)use($p):bool{$p->beginTransaction();try{$ok=repair_execution_claim($p,$job,3);$p->commit();return $ok;}catch(Throwable $e){$p->rollBack();throw $e;}};
$identity=static fn(array $claim):array=>['action_id'=>json_decode($claim['payload_json'],true)['action_id'],'fingerprint'=>$claim['fingerprint']];
$failCancel=static function()use($p):void{
    $p->exec("CREATE TRIGGER s1_cancel_failure BEFORE UPDATE ON repair_executions FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic cancel failure'");
};
$unrefused=static function(int $job,string $label)use($p):void{
    $r=$p->query('SELECT * FROM repair_executions WHERE job_id='.$job)->fetch();
    check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='queued'&&$r['refused_at']===null&&$r['delivered_at']===null,$label);
};

// T1 required race: receipt exists; Stop commits before the device's next ordinary poll.
if(defined('WESTY_S3_TEST_BOOTSTRAP'))return;
$resetS1();$q=$startS1();[$job]=$issueS1($q,false);
$p->beginTransaction();check(repair_execution_claim($p,$job,3),'T8 absent future hook tables allow happy-path claim');$p->rollBack();
$failCancel();
westy_queue_control($p,$q['id'],1,'admin','stop');
$unrefused($job,'T1 failed cancellation leaves an unrefused queued receipt for the delivery check');
$p->exec('DROP TRIGGER s1_cancel_failure');
check(!$claimClassic($job),'T1 Stop between dispatch and poll refuses delivery');
$r=$p->query('SELECT * FROM repair_executions WHERE job_id='.$job)->fetch();
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='expired'&&$r['refused_at']!==null&&$r['delivered_at']===null,'T1 no running job or delivered receipt');

// Also cover the shorter cancel-first ordering.
$resetS1();$q=$startS1();[$job]=$issueS1($q,false);westy_queue_control($p,$q['id'],1,'admin','stop');
check($p->query('SELECT refused_at FROM repair_executions WHERE job_id='.$job)->fetchColumn()!==null&&!$claimClassic($job),'T1 successful cancellation also prevents delivery');

// T1 fence-only. A queue Stop is also refused by westy_queue_session_can_dispatch, which runs first, so
// the cases above still pass with westy_stop_fence removed from repair_execution_session_authorized.
// Here the queue stays running and only the ai_staff switch is off. Nothing but the fence reads it.
$resetS1();$q=$startS1();[$job,$s]=$issueS1($q,false);
$p->beginTransaction();check(repair_execution_claim($p,$job,3),'T1 fence-only fixture delivers before the stop');$p->rollBack();
$GLOBALS['CONFIG']['ai_staff']=['enabled'=>false];
try{
    $p->beginTransaction();
    check(westy_queue_get($p,$q['id'])['status']==='running'&&westy_queue_session_can_dispatch($p,(int)$s['id']),'T1 fence-only: the queue check alone would still deliver');
    check(westy_stop_fence($p,$s)==='staff_stopped','T1 fence-only: the fence names its own reason');
    $p->rollBack();
    $unrefused($job,'T1 fence-only receipt is unrefused before the poll');
    check(!$claimClassic($job),'T1 a stop only the fence can see refuses delivery at the next poll');
}finally{unset($GLOBALS['CONFIG']['ai_staff']);}
$r=$p->query('SELECT * FROM repair_executions WHERE job_id='.$job)->fetch();
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='expired'&&$r['refused_at']!==null&&$r['delivered_at']===null,'T1 fence-only: no running job or delivered receipt');

// T2: each checkpoint sees an unrefused receipt because cancellation failed first.
// Start uses a legitimately claimed action; claim/poll use queued actions and must withhold bytes.
foreach(['claim','start','poll'] as $checkpoint){
    $resetS1();$q=$startS1();[$job]=$issueS1($q);
    $row=endpoint_shell_alert_for_job($p,3,$job);$meta=endpoint_terminal_metadata($row);
    $request=['action_id'=>$row['action_id'],'fingerprint'=>$meta['fingerprint'],'approved'=>false];
    $p->beginTransaction();endpoint_terminal_authority($p,$row);$p->rollBack();
    if($checkpoint==='start')check(isset($system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'T2 pre-Stop native claim');
    $failCancel();
    westy_queue_control($p,$q['id'],1,'admin','stop');
    $unrefused($job,'T2 '.$checkpoint.' cancellation did not pre-refuse the receipt');
    check(endpoint_shell_alert_for_job($p,3,$job)['state']===($checkpoint==='start'?'claimed':'queued'),'T2 native action still awaits '.$checkpoint);
    $p->exec('DROP TRIGGER s1_cancel_failure');
    if($checkpoint==='start'){
        $refused=false;try{$system(3,'terminal_start',$request);}catch(DesktopRefused){$refused=true;}
        check($refused,'T2 start throws DesktopRefused after Stop');
    }else{
        if($checkpoint==='claim'){
            $p->beginTransaction();$reply=endpoint_terminal_claim($p,endpoint_shell_alert_for_job($p,3,$job,true));$p->commit();
        }else $reply=$system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
        check($reply['state']==='idle'&&!isset($reply['terminal'])&&!isset($reply['payload_json']),'T2 '.$checkpoint.' refuses without command bytes');
    }
    check($p->query('SELECT delivered_at FROM repair_executions WHERE job_id='.$job)->fetchColumn()===null
        &&$p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()!=='running','T2 '.$checkpoint.' never starts the job');
}
$resetS1();$q=$startS1();[$job]=$issueS1($q);
$request=$identity($system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']);
westy_queue_control($p,$q['id'],1,'admin','stop');
$refused=false;try{$system(3,'terminal_start',$request+['approved'=>false]);}catch(DesktopRefused){$refused=true;}
check($refused&&endpoint_shell_alert_for_job($p,3,$job)['state']==='cancelled'
    &&!isset($system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'T2 successful cancellation also prevents start and poll');

// T2 fence-only, same reason as T1: the queue stays running and only the ai_staff switch is off.
// The direct reserve call covers the fence in endpoint_terminal_alert_reserve; only it throws westy_stopped.
foreach(['claim','start','poll'] as $checkpoint){
    $resetS1();$q=$startS1();[$job,$s,$probe]=$issueS1($q);
    $row=endpoint_shell_alert_for_job($p,3,$job);$meta=endpoint_terminal_metadata($row);
    $request=['action_id'=>$row['action_id'],'fingerprint'=>$meta['fingerprint'],'approved'=>false];
    $p->beginTransaction();endpoint_terminal_authority($p,$row);$p->rollBack();
    if($checkpoint==='start')check(isset($system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'T2 fence-only pre-stop native claim');
    $GLOBALS['CONFIG']['ai_staff']=['enabled'=>false];
    try{
        $p->beginTransaction();
        check(westy_queue_get($p,$q['id'])['status']==='running'&&westy_queue_session_can_dispatch($p,(int)$s['id'])
            &&westy_stop_fence($p,$s)==='staff_stopped','T2 fence-only '.$checkpoint.': the queue check passes and only the fence stops');
        $reason=null;try{endpoint_terminal_alert_reserve($p,3,$job,westy_workflow_checks()['storage'],['probe_id'=>$probe['id'],'session_id'=>$s['id']]);}catch(DesktopRefused $e){$reason=$e->reason;}
        check($reason==='westy_stopped','T2 fence-only '.$checkpoint.': direct reserve is refused by the fence while the queue runs');
        $p->rollBack();
        $unrefused($job,'T2 fence-only '.$checkpoint.' receipt is unrefused before the device asks');
        if($checkpoint==='start'){
            $refused=false;try{$system(3,'terminal_start',$request);}catch(DesktopRefused){$refused=true;}
            check($refused,'T2 fence-only start throws DesktopRefused');
        }else{
            if($checkpoint==='claim'){
                $p->beginTransaction();$reply=endpoint_terminal_claim($p,endpoint_shell_alert_for_job($p,3,$job,true));$p->commit();
            }else $reply=$system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
            check($reply['state']==='idle'&&!isset($reply['terminal'])&&!isset($reply['payload_json']),'T2 fence-only '.$checkpoint.' refuses without command bytes');
        }
    }finally{if($p->inTransaction())$p->rollBack();unset($GLOBALS['CONFIG']['ai_staff']);}
    check($p->query('SELECT delivered_at FROM repair_executions WHERE job_id='.$job)->fetchColumn()===null
        &&$p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()!=='running','T2 fence-only '.$checkpoint.' never starts the job');
}

// T3: every item is cancelled before control returns, including an unselected item.
$resetS1();$q=$startS1();[$first]=$issueS1($q);
$system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
$p->exec("UPDATE alerts SET status='open' WHERE id=1");
$sid=westy_diag_session_create($p,1,1,1,'Synthetic second item','auto');westy_workflow_attach($p,$sid,westy_workflow_alert($p,1));
tenant_query($p,"INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,device_name,alert_message,status,session_id,started_at) VALUES(1,?,2,1,1,1,?,'svc_running:Spooler','Second device','Synthetic','active',?,UTC_TIMESTAMP())",[$q['id'],$customer,$sid]);
$secondItem=(int)$p->lastInsertId();tenant_query($p,'UPDATE westy_alert_queues SET active_item_id=? WHERE tenant_id=1 AND id=?',[$secondItem,$q['id']]);
$session=westy_diag_session_get($p,1,$sid);$script=westy_workflow_checks()['storage'];
$saved=endpoint_terminal_alert_review($p,$session,$script,'Synthetic second check',[],$ordinary);
$probe=westy_diag_probe_add($p,$sid,1,'Synthetic','Synthetic',$script,'read_only','auto',$saved);
$second=(int)mp_job_dispatch_rt($p,1,1,'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'probe_id'=>(int)$probe['id'],'session_id'=>$sid]])['job_id'];
westy_queue_control($p,$q['id'],1,'admin','stop');
check((int)$p->query("SELECT COUNT(*) FROM jobs WHERE status='expired'")->fetchColumn()===2&&(int)$p->query("SELECT COUNT(*) FROM endpoint_shell_actions WHERE state='cancelled'")->fetchColumn()===2,'T3 all queued/claimed actions and jobs cancelled without cron');
$audit=$p->query("SELECT detail FROM audit_log WHERE action='westy_stop_cancelled' ORDER BY id DESC LIMIT 1")->fetchColumn();
check(str_contains($audit,'"native_cancelled":2')&&str_contains($audit,'"items":2'),'T3 one Stop audit carries aggregate counts');

// T4: running installs stay unknown, never become a synthetic or late success.
foreach([[false,false],[true,false],[true,true]] as [$deferredCancel,$progressFirst]){
$resetS1();$caps=westy_policy_read($p);$caps['capabilities']['automatic_updates']=true;westy_policy_save($p,1,$caps['revision'],$caps['capabilities']);
s1_fixture_install_window($p);
$q=$startS1();$stage=westy_adaptive_stage('install_updates',3600,'Synthetic scan',[['id'=>'12345678-1234-1234-1234-123456789abc','revision'=>1,'type'=>'Driver']]);
[$job]=$issueS1($q,true,$stage);$claim=$system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];$request=$identity($claim);
$system(3,'terminal_start',$request+['approved'=>false]);
$firstFrame=$request+['state'=>'running','sequence'=>0,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>0,'truncated'=>false];
check($system(3,'terminal_progress',$request+['progress'=>$firstFrame])['state']==='running','T4 install receives its execution lease before the queue Stop');
if($deferredCancel)$p->exec("CREATE TRIGGER s1_late_cancel_failure BEFORE UPDATE ON jobs FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic delayed cancellation'");
westy_queue_control($p,$q['id'],1,'admin','stop');
check(endpoint_shell_alert_for_job($p,3,$job)['state']===($deferredCancel?'running':'unknown')&&queue_item($q)['status']==='draining','T4 running install held for human review despite delayed cancellation');
if($deferredCancel)$p->exec('DROP TRIGGER s1_late_cancel_failure');
$p->exec("DELETE FROM desktop_interactive_events WHERE event='shell_westy_stopped'"); // Retention cannot remove the Stop authority.
$progress=$request+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'intermediate synthetic output','stderr'=>'','duration_ms'=>5,'truncated'=>false];
if($progressFirst)check($system(3,'terminal_progress',$request+['progress'=>$progress])['state']==='unknown'
    &&endpoint_shell_alert_for_job($p,3,$job)['result_hash']===null,'T4 progress after Stop ends the action without storing a final result');
$progress=array_replace($progress,['state'=>'completed','sequence'=>2,'exit_code'=>0,'stdout'=>"late synthetic success\npassword=synthetic-fixture-value",'duration_ms'=>10]);
$late=$system(3,'terminal_progress',$request+['progress'=>$progress]);
$jobRow=$p->query('SELECT * FROM jobs WHERE id='.$job)->fetch();
$action=endpoint_shell_alert_for_job($p,3,$job);$result=json_decode($action['result_json'],true,16,JSON_THROW_ON_ERROR);
check($late['state']==='unknown'&&$action['state']==='unknown'&&$jobRow['status']==='expired'&&$jobRow['exit_code']===null,'T4 late result never rewrites Stop to success');
$progress['stdout']=endpoint_shell_scrub($progress['stdout']);
check($result['state']==='completed'&&$result['exit_code']===0&&$result['stdout']===$progress['stdout']
    &&str_contains($result['stdout'],'[redacted]')&&$action['result_hash']===hash('sha256',json_encode($progress,JSON_THROW_ON_ERROR)),'T4 scrubbed final evidence and result hash survive Stop');
$events=tenant_query($p,"SELECT details_json FROM desktop_interactive_events WHERE tenant_id=1 AND action_id=? AND event='terminal_result'",[$request['action_id']])->fetchAll(PDO::FETCH_COLUMN);
check(count($events)===1,'T4 late final result event is written once');$event=json_decode($events[0],true,16,JSON_THROW_ON_ERROR);
check($event['state']==='unknown'&&$event['exit_code']===0&&$event['output_sha256']===hash('sha256',$progress['stdout']."\n".$progress['stderr']),'T4 result event preserves held state, real exit code and scrubbed output hash');
check($system(3,'terminal_progress',$request+['progress'=>$progress])['state']==='unknown','T4 identical late result is idempotent');
}

$resetS1();$q=$startS1();$s=westy_diag_session_get($p,1,(int)queue_item($q)['session_id']);
foreach(['paused','stopping','intake'] as $stop){
    $p->beginTransaction();
    try{
        check(repair_execution_session_authorized($p,(int)$s['id'],3,false),'T5 direct session is authorized before '.$stop);
        if($stop==='intake')westy_intake_update($p,westy_intake_state($p)['revision'],0,true);
        else tenant_query($p,'UPDATE westy_alert_queues SET status=? WHERE tenant_id=1 AND id=?',[$stop,$q['id']]);
        check(!repair_execution_session_authorized($p,(int)$s['id'],3,false),'T5 direct session fence '.$stop);
    }finally{$p->rollBack();}
}
// A session with a workflow key and no ledger row is refused by westy_workflow_for_session whatever
// the intake state, so it cannot prove the fence. The unattended direct calls use the real orphan below.
$attended=westy_diag_session_create($p,1,1,1,'Attended standalone','ask');
$p->beginTransaction();
check(repair_execution_session_authorized($p,$attended,1,false),'T10 attended standalone is authorized before intake Stop');
westy_intake_update($p,westy_intake_state($p)['revision'],0,true);
check(repair_execution_session_authorized($p,$attended,1,false),'T10 attended standalone ignores intake Stop');$p->rollBack();

$resetS1();$q=$startS1();[$job,$orphan]=$issueS1($q,false);
$p->prepare('DELETE FROM westy_alert_queue_items WHERE tenant_id=1 AND session_id=?')->execute([$orphan['id']]);
tenant_query($p,"UPDATE westy_alert_queues SET active_tenant=NULL,active_item_id=NULL,status='completed' WHERE tenant_id=1 AND id=?",[$q['id']]);
$p->beginTransaction();
check(repair_execution_session_authorized($p,(int)$orphan['id'],3,false),'T6 no-queue unattended session is authorized before intake Stop');
westy_intake_update($p,westy_intake_state($p)['revision'],0,true);
check(!repair_execution_session_authorized($p,(int)$orphan['id'],3,false),'T6 no-queue unattended session refuses after intake Stop');$p->rollBack();
$p->beginTransaction();check(repair_execution_claim($p,$job,3),'T6 no-queue unattended fixture delivers before intake Stop');$p->rollBack();
westy_intake_update($p,westy_intake_state($p)['revision'],0,true);
check(!$claimClassic($job),'T6 no-queue unattended poll refuses after intake Stop');

// T7 direct reserve checks Stop even for an already approved probe.
$resetS1();$q=$startS1();[$job,$s,$probe]=$issueS1($q);
$p->beginTransaction();
$p->exec("UPDATE westy_alert_queues SET status='paused'");$p->prepare("UPDATE westy_diag_probes SET decision='approved' WHERE id=?")->execute([$probe['id']]);
$reason=null;try{endpoint_terminal_alert_reserve($p,3,$job,westy_workflow_checks()['storage'],['probe_id'=>$probe['id'],'session_id'=>$s['id']]);}catch(DesktopRefused $e){$reason=$e->reason;}
check($reason==='westy_stopped','T7 direct approved reserve refuses paused queue');$p->rollBack();

// T8 future hooks fail closed except a genuinely absent table.
foreach(['client','role','error','config'] as $hook){
    $p->beginTransaction();check(repair_execution_session_authorized($p,(int)$s['id'],3,false),'T8 authorized before '.$hook.' hook');$p->rollBack();
    if($hook==='client')$p->exec("CREATE TABLE client_autonomy_policies(tenant_id INT,client_id INT,stopped_at DATETIME);INSERT INTO client_autonomy_policies VALUES(1,1,UTC_TIMESTAMP())");
    if($hook==='role')$p->exec("UPDATE ai_staff_members SET status='stopped' WHERE tenant_id=1 AND role_key='l1_tech'");
    if($hook==='error')$p->exec('ALTER TABLE ai_staff_members RENAME COLUMN status TO hidden_status');
    if($hook==='config')$GLOBALS['CONFIG']['ai_staff']=['enabled'=>false];
    $p->beginTransaction();check(!repair_execution_session_authorized($p,(int)$s['id'],3,false),'T8 hook '.$hook);$p->rollBack();
    if($hook==='client')$p->exec('DROP TABLE client_autonomy_policies');
    if($hook==='role')$p->exec("UPDATE ai_staff_members SET status='active' WHERE tenant_id=1 AND role_key='l1_tech'");
    if($hook==='error')$p->exec('ALTER TABLE ai_staff_members RENAME COLUMN hidden_status TO status');
    unset($GLOBALS['CONFIG']['ai_staff']);
}

// T9 the Stop is committed before the deliberately failing cancel transaction.
$resetS1();$q=$startS1();[$job]=$issueS1($q,false);
$p->exec("CREATE TRIGGER s1_cancel_failure BEFORE UPDATE ON repair_executions FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic cancel failure'");
westy_queue_control($p,$q['id'],1,'admin','stop');
check(westy_queue_get($p,$q['id'])['status']==='stopping'&&westy_intake_state($p)['stopped'],'T9 failure cannot undo Stop');
$p->exec('DROP TRIGGER s1_cancel_failure');westy_queue_tick($p);
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='expired','T9 cron retries cancellation');

// T11/T12/T15/T17 propose mode is a real driver card and exact human delivery.
// The agent stays on a current version. An automatic item on an older agent parks as terminal_offline
// before the driver runs (westy_adaptive_cases_test.php proves that), so it would raise no card at all.
$resetS1(false);$q=$startS1();$item=queue_item($q);$sid=(int)$item['session_id'];$s=westy_diag_session_get($p,1,$sid);
check(westy_permission_level($p,1)==='ask','T11 seeded ask stays ask in MySQL');
$startAudit=$p->query("SELECT detail FROM audit_log WHERE action='westy_queue' AND detail LIKE '%event=automatic_started%' ORDER BY id DESC LIMIT 1")->fetchColumn();
check(str_contains($startAudit,'reason=propose'),'T12 start audit says propose');
foreach(['yolo','auto'] as $level){$p->prepare('UPDATE users SET westy_permission=? WHERE id=1')->execute([$level]);check(westy_autonomy_level($p,$s)==='ask','T15 personal '.$level.' never sponsors automatic-origin work');}
// Same driver step the sponsored adaptive cases use: the server plans its own read-only stage and the
// reviewer calls it ordinary. With a sponsor that runs. Without one it must wait for a person.
unset($GLOBALS['queue_provider_hook']);
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Requested update-first stage within the synthetic task.']];
westy_queue_tick($p);
$pending=westy_diag_probe_pending($p,$sid);$jobs=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
$native=(int)$p->query('SELECT COUNT(*) FROM endpoint_shell_actions')->fetchColumn();$state=queue_item($q);
check($pending!==null&&$jobs===0&&$native===0,'T12 a server-built check prompts and nothing dispatches (probe='.($pending===null?'none':'pending')
    .' jobs='.$jobs.' native='.$native.' item='.$state['status'].'/'.$state['reason'].')');
// The proven S0 fixture path for an exact human approval: propose the card, decide as admin 1, dispatch.
s0_fixture_approve_pending($p,$sid);
$a=$p->query('SELECT status,decided_by FROM westy_queue_approvals WHERE item_id='.(int)$item['id'].' ORDER BY id DESC LIMIT 1')->fetch();
check($a!==false&&(int)$a['decided_by']===1&&in_array($a['status'],['approved','consumed'],true),'T17 the approval names the person who approved it');
$claim=$system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']??null;
check(is_array($claim),'T17 the approved exact action reaches the native runtime');$finish(3,$claim);
check((int)$p->query("SELECT COUNT(*) FROM jobs WHERE status='done' AND exit_code=0")->fetchColumn()===1,'T17 exact human-approved probe delivers in propose mode');

foreach(['withdrawn','inactive','demoted','different'] as $change){
    $resetS1();$q=$startS1();[$job]=$issueS1($q,false);
    check((int)$q['user_id']===1,'T13 queue belongs to active sponsor');
    if($change==='withdrawn')s1_fixture_sponsor($p,1,false);
    if($change==='inactive')$p->exec('UPDATE users SET is_active=0 WHERE id=1');
    if($change==='demoted')$p->exec("UPDATE users SET role='tech' WHERE id=1");
    if($change==='different')s1_fixture_sponsor($p,2);
    check(!$claimClassic($job),'T14 claim refuses '.$change.' sponsor');
}
$resetS1();s1_fixture_sponsor($p,2);$q=$startS1();[$job]=$issueS1($q);$finish(3,$system(3,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']);
check((int)$q['user_id']===2&&$p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='done','T13 the active sponsor owns and runs the catalog check even when another admin sorts first');

$resetS1();$q=$startS1();[$job]=$issueS1($q,false);$p->beginTransaction();
$p->query('SELECT * FROM westy_tenant_sponsors')->fetchAll();
s1_fixture_sponsor($other,1,false);
check(!repair_execution_claim($p,$job,3),'T14 locking sponsor read defeats an older repeatable-read snapshot');$p->commit();

// A human-started queue still honors a fresh personal Ask first choice under an old snapshot.
$resetS1();$p->exec("UPDATE users SET westy_permission='auto' WHERE id=1");$q=queue_start_one();$s=westy_diag_session_get($p,1,(int)queue_item($q)['session_id']);
$p->beginTransaction();$p->query('SELECT westy_permission FROM users WHERE id=1')->fetchColumn();
$other->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
check(westy_autonomy_level($p,$s)==='ask','T11 human queue cannot preserve personal Auto through an old snapshot');$p->rollBack();

// T16 actual transaction attributes self, records the exact audit id, refuses wrong actors/CSRF.
$resetS1(false);$before=(int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='westy_sponsor_accepted'")->fetchColumn();s1_fixture_sponsor($p,2);
$sponsor=westy_sponsor_active($p);$audit=$p->query('SELECT * FROM audit_log WHERE id='.(int)$sponsor['audit_id'])->fetch();
check((int)$sponsor['user_id']===2&&(int)$sponsor['recorded_by']===2&&(int)$audit['user_id']===2&&$audit['action']==='westy_sponsor_accepted'&&(int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='westy_sponsor_accepted'")->fetchColumn()===$before+1,'T16 self acceptance and exactly one bound audit');
$p->exec("UPDATE users SET role='tech' WHERE id=1");check(denied(fn()=>s1_fixture_sponsor($p,1))&&denied(fn()=>s1_fixture_sponsor($p,3)),'T16 technician and other tenant refused');
$GLOBALS['s1_fixture_user']=['id'=>2,'tenant_id'=>1,'role'=>'admin'];$_SERVER['REQUEST_METHOD']='POST';$_POST=['action'=>'sponsor_accept','csrf'=>'wrong'];
check(denied(fn()=>westy_sponsor_settings_post($p)),'T16 CSRF refused');$_POST=['action'=>'sponsor_accept','csrf'=>'synthetic-s1-csrf','user_id'=>1];
check(denied(fn()=>westy_sponsor_settings_post($p)),'T16 cannot accept for someone else');unset($GLOBALS['s1_fixture_user']);

$resetS1(false);$q=$startS1();$item=queue_item($q);$a=queue_probe($q,westy_workflow_checks()['storage']);$hash=$a['policy_sha256'];
s1_fixture_sponsor($p,2);check(!hash_equals($hash,westy_queue_policy_hash($p,$item))&&denied(fn()=>westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true)),'T18 replacing sponsor stales pending exact approval');
s1_fixture_sponsor($p,2,false);tenant_unbind();tenant_bind(2);s1_fixture_sponsor($p,3);tenant_unbind();tenant_bind(1);
check(westy_sponsor_active($p)===null&&westy_autonomy_level($p,westy_diag_session_get($p,1,(int)$item['session_id']))==='ask','T19 other tenant sponsor cannot grant authority');
$resetS1(false);$p->exec("UPDATE users SET role='tech' WHERE tenant_id=1");
check(westy_automatic_queue_start($p)===null,'T12 without an active administrator there is no automatic queue');
echo "S1 MySQL T1-T19 passed; T20-T22 are pinned by repository guards.\n";
