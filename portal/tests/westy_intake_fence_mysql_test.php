<?php
/** Tenant scheduling and admission over durable history, with synthetic provider and ticket edges. */
declare(strict_types=1);
define('WESTY_POLICY_TEST_BOOTSTRAP',true);
define('WESTY_LEGACY_INTAKE_FIXTURE',true);
require __DIR__.'/westy_alert_queue_mysql_test.php';
require_once $root.'/lib/westy_automatic_queue.php';
require_once $root.'/lib/westy_adaptive.php';
require_once $root.'/lib/endpoint_shell.php';
require_once $root.'/lib/westy_intake_notice.php';
mp_test_execute_sql_file($p,mp_test_migration('2026-07-02_phase3_patch_rollout.sql'));
$p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL');
mp_test_execute_sql_file($p,mp_test_migration('2026-07-02_phase3_winget_rollout.sql'));

function intake_sql(PDO $p,string $sql,array $args=[]):PDOStatement
{
    $stmt=$p->prepare($sql);
    $stmt->execute($args);
    return $stmt;
}
function intake_review(string $name):string
{
    $updates=$name==='install_updates'?[['id'=>'12345678-1234-4234-8234-123456789abc','revision'=>2,'type'=>'Driver']]:[];
    $stage=westy_adaptive_stage($name,$updates?3600:180,'Synthetic assessment',$updates);
    return json_encode(['version'=>3,'stage'=>$stage,'stage_sha256'=>endpoint_terminal_staff_stage_hash($stage)],JSON_THROW_ON_ERROR);
}
function intake_refused_reason(PDO $p):?string
{
    try{westy_queue_assert_no_sessions($p);return null;}
    catch(WestyQueueRefused $e){return $e->reason;}
}

queue_reset();
foreach(['desktop_interactive_sessions_v1.sql','endpoint_shell_v1.sql','endpoint_terminal_v2.sql'] as $file)
    mp_test_execute_sql_file($p,mp_test_migration($file));
s3_fixture_shell($p);

// Session 94, with one successful assessment before the UNKNOWN install and one successful recheck after it.
$day=$fenceFixtureDay??'2026-11-30 ';
$owner='55555555-5555-4555-8555-555555555555';
$queue='66666666-6666-4666-8666-666666666666';
$workflow='77777777-7777-4777-8777-777777777777';
intake_sql($p,"INSERT INTO clients(id,tenant_id,suite_customer_id,name) VALUES(6,1,?,'Intake fixture')",[$owner]);
intake_sql($p,"INSERT INTO agents(id,tenant_id,client_id,os_name) VALUES(13,1,6,'Windows 11')");
intake_sql($p,"INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
    VALUES(3527,13,'cpu','cpu','','warning','open',?,'Synthetic alert')",[$day.'19:00:00']);
intake_sql($p,"INSERT INTO westy_diag_sessions(id,tenant_id,user_id,agent_id,status,problem,report,permission_snapshot,workflow_key,created_at,closed_at)
    VALUES(94,1,1,13,'done','Synthetic alert','Synthetic report','auto',?,?,?)",[$workflow,$day.'19:09:03',$day.'19:22:16']);
intake_sql($p,"INSERT INTO westy_alert_workflows(id,tenant_id,agent_id,session_id,alert_id,tenant_slug,customer_id,
    pending_payload,attempts,last_error,remote_version,ticket_id,ticket_url,remote_state,created_at)
    VALUES(?,1,13,94,3527,'test',?,NULL,0,NULL,9,10,'https://safeharbor.8westit.com/ticket.php?id=10','needs_human',?)",
    [$workflow,$owner,$day.'19:09:03']);
intake_sql($p,"INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,status,reason,active_tenant,active_item_id)
    VALUES(?,1,1,?,?,'completed','complete',NULL,NULL)",[$queue,westy_workflow_uuid(),hash('sha256','3527')]);
intake_sql($p,"INSERT INTO westy_alert_queue_items(id,tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,
    device_name,alert_message,status,reason,session_id,started_at,finished_at)
    VALUES(114,1,?,1,3527,13,6,?,'cpu','Synthetic computer','Synthetic alert','needs_human','execution_unknown',94,?,?)",
    [$queue,$owner,$day.'19:09:03',$day.'19:23:02']);
foreach([
    [116,30963,'assess','19:09:20','19:10:15','done',0],
    [117,30964,'install_updates','19:11:27','19:14:00','expired',null],
    [118,30965,'recheck_updates','19:17:00','19:18:00','done',0],
] as [$probe,$job,$stage,$picked,$finished,$status,$exit]){
    $script='Synthetic '.$stage;
    $sha=hash('sha256',$script);
    repair_test_seed_unknown_job($p,$job,13,$script);
    intake_sql($p,'UPDATE jobs SET status=?,exit_code=?,created_at=?,picked_at=?,finished_at=? WHERE agent_id=13 AND id=?',
        [$status,$exit,$day.($exit===null?'19:11:25':$picked),$day.$picked,$day.$finished,$job]);
    intake_sql($p,"INSERT INTO westy_diag_probes(id,session_id,seq,decision,job_id,script,script_sha256,terminal_review_json)
        VALUES(?,94,?,'auto',?,?,?,?)",[$probe,$probe-115,$job,$script,$sha,intake_review($stage)]);
    intake_sql($p,"INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,subject_id,
        session_id,script_sha256,expires_at,delivered_at,refused_at) VALUES(1,13,6,?,?,?,'westy',?,94,?,?,?,NULL)",
        [$owner,$job,'native:'.$probe,$probe,$sha,$day.($exit===null?'19:16:25':$finished),$day.$picked]);
    $generation=$p->lastInsertId();
    $key=md5($script);
    intake_sql($p,"INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
        conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,job_id,execution_generation,
        staff_session_id,staff_user_id,created_at,expires_at,claimed_at,started_at,terminal_dispatched_at,finished_at)
        VALUES(?,1,6,13,?,'synthetic','{}',?,?,'alert',?,?,?,'inspect','Synthetic stage',?,?,?,94,1,?,?,?,?,?,?)",
        [$key,$key,$key,$key,$key,$sha,$sha,$exit===null?'unknown':'completed',$job,$generation,
            $day.$picked,$day.($exit===null?'19:13:30':$finished),$day.$picked,$day.$picked,$day.$picked,$day.$finished]);
}
$item=westy_queue_item_for_session($p,94);
$prior=['id'=>94,'agent_id'=>13,'job_id'=>30964,'status'=>'expired'];
if(defined('WESTY_SETTLEMENT_TEST_FIXTURE'))return;
$p->exec('CREATE TABLE agent_metrics_latest(agent_id INT PRIMARY KEY,uptime_secs BIGINT,sampled_at DATETIME)');
check(!westy_queue_unknown_completed($p,$item),'session 94 does not match the legacy hand-off');
check(intake_refused_reason($p)===null,'the closed session 94 releases the tenant slot');
$p->beginTransaction();
try{
    repair_test_seed_unknown_job($p,30966,13,'Unrelated device check',1);
    intake_sql($p,"UPDATE jobs SET status='running',finished_at=NULL WHERE agent_id=13 AND id=30966");
    $next=westy_queue_start($p,1,[100],westy_workflow_uuid());
    check((int)queue_item($next)['agent_id']===3,'another device can start a queue after the historical install');
    $deviceBusy=false;
    try{repair_execution_staff_assert_idle($p,13,1);}catch(RepairExecutionStaffRefused){$deviceBusy=true;}
    check($deviceBusy,'current work on that device still fences its own execution');
}finally{$p->rollBack();}

foreach(['done','error'] as $closed)foreach(['verified'=>'resolved','seen'=>'closed_no_action','needs_human'=>'needs_human'] as $outcome=>$state){
    $p->beginTransaction();
    try{
        intake_sql($p,'UPDATE westy_diag_sessions SET status=? WHERE tenant_id=1 AND id=94',[$closed]);
        intake_sql($p,'UPDATE westy_alert_queue_items SET status=?,reason=? WHERE tenant_id=1 AND id=114',[$outcome,$outcome]);
        intake_sql($p,'UPDATE westy_alert_workflows SET remote_state=? WHERE tenant_id=1 AND session_id=94',[$state]);
        check(intake_refused_reason($p)===null,"ordinary adaptive close: $closed / $outcome");
    }finally{$p->rollBack();}
}

// A blocker reports the same priority/reason as admission, with a clock attached to that specific record.
foreach([
    'finished earlier than close'=>["UPDATE westy_diag_probes SET decision='denied' WHERE id=117",
        'device_busy','stuck',30964,'19:22:16',15],
    'finished later than close'=>["UPDATE jobs SET finished_at='2099-01-01 00:00:00' WHERE id=30964",
        'device_busy','stuck',30964,'2099-01-01 00:00:00',15],
    'open session first'=>["UPDATE westy_diag_sessions SET status='active' WHERE id=94",
        'existing_session','live',null,'19:09:03',180],
    'hand-off before job'=>["UPDATE westy_alert_workflows SET pending_payload='{}' WHERE session_id=94",
        'existing_session','live',null,'19:22:16',180],
    'picked job'=>["UPDATE jobs SET status='running' WHERE id=30964",
        'device_busy','live',30964,'19:11:27',180],
    'queued job'=>["UPDATE jobs SET status='queued' WHERE id=30964",
        'device_busy','live',30964,'19:11:25',180],
    'job linked to a foreign device'=>["UPDATE jobs SET agent_id=2 WHERE id=30964",
        'device_busy','stuck',null,'19:22:16',15],
] as $case=>[$sql,$reason,$kind,$job,$time,$minutes]){
    $p->beginTransaction();
    try{
        intake_sql($p,$sql);
        $since=strlen($time)===8?$day.$time:$time;
        $expected=['reason'=>$reason,'session_id'=>94,'job_id'=>$job,'since'=>$since,'kind'=>$kind];
        $boundary=strtotime($since.' UTC')+$minutes*60;
        check(westy_queue_session_blocker($p)===$expected,"$case identifies the blocking record");
        check(westy_intake_block($p,$boundary-1)===($expected+['alarm'=>false]),"$case is quiet before the threshold");
        check(westy_intake_block($p,$boundary)===($expected+['alarm'=>true]),"$case alarms at the threshold");
    }finally{$p->rollBack();}
}
check(westy_intake_block($p)===null,'settled history has no blocker or alarm');
// Roll back every single-fact mutation to the same passing history.
foreach([
    'different stage'=>["UPDATE westy_diag_probes SET terminal_review_json=? WHERE id=117",[intake_review('recheck_updates')]],
    'changed stage fingerprint'=>["UPDATE westy_diag_probes SET terminal_review_json=? WHERE id=117",
        [json_encode(array_replace(json_decode(intake_review('install_updates'),true),['stage_sha256'=>str_repeat('0',64)]),JSON_THROW_ON_ERROR)]],
    'unstaged session'=>["UPDATE westy_diag_probes SET terminal_review_json=NULL WHERE session_id=94"],
    'duplicate probe'=>["UPDATE westy_diag_probes SET job_id=30964 WHERE id=116"],
    'unapproved probe'=>["UPDATE westy_diag_probes SET decision='pending' WHERE id=117"],
    'queued job'=>["UPDATE jobs SET status='queued' WHERE id=30964"],
    'running job'=>["UPDATE jobs SET status='running' WHERE id=30964"],
    'unfinished job'=>["UPDATE jobs SET finished_at=NULL WHERE id=30964"],
    'future job finish'=>["UPDATE jobs SET finished_at='2099-01-01' WHERE id=30964"],
    'queued native'=>["UPDATE endpoint_shell_actions SET state='queued' WHERE job_id=30964"],
    'claimed native'=>["UPDATE endpoint_shell_actions SET state='claimed' WHERE job_id=30964"],
    'running native'=>["UPDATE endpoint_shell_actions SET state='running' WHERE job_id=30964"],
    'completed native'=>["UPDATE endpoint_shell_actions SET state='completed' WHERE job_id=30964"],
    'refused native'=>["UPDATE endpoint_shell_actions SET state='refused' WHERE job_id=30964"],
    'cancelled native'=>["UPDATE endpoint_shell_actions SET state='cancelled' WHERE job_id=30964"],
    'unexpired native'=>["UPDATE endpoint_shell_actions SET expires_at='2099-01-01' WHERE job_id=30964"],
    'unfinished native'=>["UPDATE endpoint_shell_actions SET finished_at=NULL WHERE job_id=30964"],
    'wrong native device'=>["UPDATE endpoint_shell_actions SET agent_id=3 WHERE job_id=30964"],
    'wrong native session'=>["UPDATE endpoint_shell_actions SET staff_session_id=93 WHERE job_id=30964"],
    'foreign native'=>["UPDATE endpoint_shell_actions SET tenant_id=2 WHERE job_id=30964"],
    'undelivered execution'=>["UPDATE repair_executions SET delivered_at=NULL WHERE job_id=30964"],
    'refused execution'=>["UPDATE repair_executions SET refused_at=delivered_at WHERE job_id=30964"],
    'unexpired execution'=>["UPDATE repair_executions SET expires_at='2099-01-01' WHERE job_id=30964"],
    'other owner'=>["UPDATE repair_executions SET owner_kind='operator' WHERE job_id=30964"],
    'wrong execution device'=>["UPDATE repair_executions SET agent_id=3 WHERE job_id=30964"],
    'wrong execution session'=>["UPDATE repair_executions SET session_id=93 WHERE job_id=30964"],
    'foreign execution'=>["UPDATE repair_executions SET tenant_id=2 WHERE job_id=30964"],
    'missing native evidence'=>["DELETE FROM endpoint_shell_actions WHERE job_id=30964"],
    'foreign parent queue'=>["UPDATE westy_alert_queues SET tenant_id=2 WHERE id=?",[$queue]],
    'missing close'=>["UPDATE westy_diag_sessions SET closed_at=NULL WHERE id=94"],
    'future close'=>["UPDATE westy_diag_sessions SET closed_at='2099-01-01' WHERE id=94"],
    'item finished before close'=>["UPDATE westy_diag_sessions SET closed_at=? WHERE id=94",[$day.'19:24:00']],
    'item unfinished'=>["UPDATE westy_alert_queue_items SET finished_at=NULL WHERE id=114"],
    'item start after finish'=>["UPDATE westy_alert_queue_items SET started_at=? WHERE id=114",[$day.'19:25:00']],
    'open item'=>["UPDATE westy_alert_queue_items SET status='active' WHERE id=114"],
    'draining item'=>["UPDATE westy_alert_queue_items SET status='draining' WHERE id=114"],
    'queue retains item'=>["UPDATE westy_alert_queues SET active_item_id=114 WHERE id=?",[$queue]],
    'missing item'=>["DELETE FROM westy_alert_queue_items WHERE id=114"],
    'foreign item'=>["UPDATE westy_alert_queue_items SET tenant_id=2 WHERE id=114"],
    'ticket URL changed'=>["UPDATE westy_alert_workflows SET ticket_url=NULL WHERE session_id=94"],
    'alert binding changed'=>["UPDATE westy_alert_workflows SET alert_id=3200 WHERE session_id=94"],
    'customer binding changed'=>["UPDATE westy_alert_workflows SET customer_id=? WHERE session_id=94",[$customer]],
    'delivery failed'=>["UPDATE westy_alert_workflows SET last_error='delivery_failed' WHERE session_id=94"],
    'ticket ID missing'=>["UPDATE westy_alert_workflows SET ticket_id=NULL WHERE session_id=94"],
    'remote attempts outstanding'=>["UPDATE westy_alert_workflows SET attempts=1 WHERE session_id=94"],
    'unconfirmed ticket'=>["UPDATE westy_alert_workflows SET remote_version=0 WHERE session_id=94"],
    'working ticket'=>["UPDATE westy_alert_workflows SET remote_state='working' WHERE session_id=94",[],'existing_session'],
    'pending hand-off'=>["UPDATE westy_alert_workflows SET pending_payload='{}' WHERE session_id=94",[],'existing_session'],
] as $clause=>$case){
    $p->beginTransaction();
    try{
        intake_sql($p,$case[0],$case[1]??[]);
        check(!westy_queue_adaptive_unknown_settled($p,$prior,westy_queue_item_for_session($p,94)),"adaptive rule rejects $clause");
        check(intake_refused_reason($p)===($case[2]??'device_busy'),"prior refusal preserved for $clause");
    }finally{$p->rollBack();}
}
foreach(['picked_at=NULL','exit_code=0'] as $fact){
    $p->beginTransaction();
    try{
        intake_sql($p,"UPDATE jobs SET $fact WHERE agent_id=13 AND id=30964");
        check(!westy_queue_adaptive_unknown_settled($p,$prior,$item),"the adaptive rule never accepts $fact as UNKNOWN");
    }finally{$p->rollBack();}
}
foreach(['error','aborted'] as $status){
    $p->beginTransaction();
    try{
        intake_sql($p,'UPDATE westy_diag_sessions SET status=?,report=NULL WHERE tenant_id=1 AND id=94',[$status]);
        intake_sql($p,'UPDATE westy_diag_probes SET terminal_review_json=NULL WHERE session_id=94');
        check(westy_queue_unknown_completed($p,$item)&&intake_refused_reason($p)===null,"legacy $status hand-off needs no adaptive evidence");
    }finally{$p->rollBack();}
}

// Automatic admission uses the fixture's real settings, sponsor, Dispatcher, thresholds and queue lock.
$p->exec('RENAME TABLE endpoint_shell_actions TO intake_hidden_actions,endpoint_shell_presence TO intake_hidden_presence,
    endpoint_shell_preferences TO intake_hidden_preferences');
try{
    check(intake_refused_reason($p)==='device_busy','absent native shell storage cannot release the scheduling slot');
}finally{
    $p->exec('RENAME TABLE intake_hidden_actions TO endpoint_shell_actions,intake_hidden_presence TO endpoint_shell_presence,
        intake_hidden_preferences TO endpoint_shell_preferences');
}
mp_test_execute_sql_file($p,mp_test_migration('2026-10-04_westy_tenant_policies.sql'));
intake_sql($p,"UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec('ALTER TABLE clients ADD suite_customer_version INT UNSIGNED NOT NULL DEFAULT 1, ADD UNIQUE KEY intake_client(tenant_id,id)');
$p->exec("ALTER TABLE users ADD full_name VARCHAR(100) DEFAULT '', ADD username VARCHAR(100) DEFAULT 'fixture-admin'");
$p->exec('CREATE TABLE managed_customer_identity_bindings(tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))');
foreach(['managed_customer_outbox','managed_customer_identity_outbox'] as $table){
    $p->exec('CREATE TABLE '.$table.'(tenant_id INT UNSIGNED,suite_customer_id CHAR(36),source_version INT UNSIGNED,status VARCHAR(16),delivered_at DATETIME)');
    intake_sql($p,"INSERT INTO $table SELECT tenant_id,suite_customer_id,1,'active',UTC_TIMESTAMP() FROM clients WHERE tenant_id=?",[1]);
}
intake_sql($p,"INSERT INTO managed_customer_identity_bindings SELECT tenant_id,suite_customer_id,CONCAT('fixture-',id) FROM clients WHERE tenant_id=?",[1]);
check(!westy_queue_client_paused($p,1),'missing pre-S4 storage permits admission');
mp_test_execute_sql_file($p,mp_test_migration('2026-11-19_client_autonomy.sql'));
intake_sql($p,"UPDATE alerts SET status='resolved' WHERE agent_id IN (1,3,4,5) AND id<>100");

// An exhausted first claim stays on the case page without holding intake.
$seedClaim=static function()use($p,$customer,$day):array{
    $key=westy_workflow_uuid();
    $queueId=westy_workflow_uuid();
    intake_sql($p,"INSERT INTO alerts(agent_id,rule_key,metric_key,opened_at,message)
        VALUES(4,'cpu','cpu',?,'Synthetic claim')",[$day.'10:00:00']);
    $alertId=(int)$p->lastInsertId();
    intake_sql($p,"INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,status,problem,permission_snapshot,workflow_key,created_at,closed_at)
        VALUES(1,1,4,'error','Synthetic claim','auto',?,?,?)",[$key,$day.'10:01:00',$day.'10:02:00']);
    $sid=(int)$p->lastInsertId();
    intake_sql($p,"INSERT INTO westy_alert_workflows(id,tenant_id,agent_id,session_id,alert_id,tenant_slug,customer_id,attempts,last_error,created_at)
        VALUES(?,1,4,?,?,'fixture',?,10,'handoff_needs_operator',?)",[$key,$sid,$alertId,$customer,$day.'10:01:00']);
    $payload=westy_workflow_payload(westy_workflow_for_session($p,$sid),'claim','Synthetic claim');
    intake_sql($p,'UPDATE westy_alert_workflows SET pending_payload=? WHERE id=?',[json_encode($payload,JSON_THROW_ON_ERROR),$key]);
    intake_sql($p,"INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,status,reason)
        VALUES(?,1,1,?,?,'completed','complete')",[$queueId,westy_workflow_uuid(),hash('sha256',json_encode([$alertId],JSON_THROW_ON_ERROR))]);
    intake_sql($p,"INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,
        device_name,alert_message,status,reason,session_id,started_at,finished_at)
        VALUES(1,?,1,?,4,1,?,'cpu','Synthetic computer','Synthetic claim','needs_human','handoff_needs_operator',?,?,?)",
        [$queueId,$alertId,$customer,$sid,$day.'10:01:00',$day.'10:03:00']);
    return [$sid,$key,$payload,$queueId,(int)$p->lastInsertId()];
};
$lock=diag_lock($p,'queue');
check($lock!==null,'claim fixture owns the tenant queue lock');
$p->beginTransaction();
try{
    [$sid,$key,$payload,$queueId,$itemId]=$seedClaim();
    $claim=westy_workflow_for_session($p,$sid);
    check(westy_queue_session_blocker($p)===null&&westy_intake_block($p)===null,'exhausted first claim releases intake without an alarm');
    $p->exec('SAVEPOINT unstarted_claim');
    $manual=westy_queue_start($p,1,[100],westy_workflow_uuid());
    check((int)queue_item($manual)['alert_id']===100,'manual intake starts after the exhausted claim');
    $p->exec('ROLLBACK TO SAVEPOINT unstarted_claim');
    $automatic=westy_automatic_queue_start($p,$refusal);
    check($automatic!==null&&$refusal===null&&(int)queue_item($automatic)['alert_id']===100,
        'automatic intake starts after the exhausted claim');
    $stored=westy_workflow_for_session($p,$sid);
    check($stored===$claim&&westy_workflow_public($stored)['needs_operator']===true,'the unchanged case still needs an operator');
    $p->exec('ROLLBACK TO SAVEPOINT unstarted_claim');

    $now=time();
    $at=gmdate('Y-m-d H:i:s',$now);
    intake_sql($p,'UPDATE westy_alert_workflows SET updated_at=? WHERE id=?',[$at,$key]);
    $alarm=westy_claim_alarm($p,$now);
    check($alarm['alarm']&&$alarm['unanswered']===1&&$alarm['refused']===0,'one unanswered claim raises the alarm');
    foreach(['{"action":"status"}','{',null] as $body){
        intake_sql($p,'UPDATE westy_alert_workflows SET pending_payload=? WHERE id=?',[$body,$key]);
        check(westy_claim_alarm($p,$now)['unanswered']===0,'only a frozen claim can be unanswered');
    }
    intake_sql($p,'UPDATE westy_alert_workflows SET pending_payload=? WHERE id=?',[$claim['pending_payload'],$key]);
    $notice=westy_intake_notices($p,$now)[0];
    check($notice['text']==="Safeharbor did not accept Westy's ticket claim for 1 alert in the last 24 hours (0 refused, 1 never answered). "
        ."Westy did not work on those alerts. Latest: session $sid at $at UTC. Check those tickets and the Safeharbor ticket link."
        &&$notice['links']===[['Open latest case','westy_diag.php?session='.$sid]],'singular notice links the latest case');
    intake_sql($p,"UPDATE westy_alert_workflows SET last_error='claim_refused:ticket_customer_conflict' WHERE id=?",[$key]);
    $alarm=westy_claim_alarm($p,$now);
    check($alarm['alarm']&&$alarm['refused']===1&&$alarm['conflict']===1&&$alarm['unanswered']===0,'one conflict counts as a refusal and alarms');
    foreach([1,2,3] as $count){
        [$latest,$id]=$count===1?[$sid,$key]:$seedClaim();
        intake_sql($p,"UPDATE westy_alert_workflows SET last_error='claim_refused:human_owns_ticket',updated_at=? WHERE id=?",
            [gmdate('Y-m-d H:i:s',$now-3+$count),$id]);
        $alarm=westy_claim_alarm($p,$now);
        check($alarm['refused']===$count&&$alarm['conflict']===0&&$alarm['alarm']===($count===3)
            &&$alarm['latest_session']===$latest,"quiet refusal threshold at $count");
    }
    check(str_contains(westy_intake_notices($p,$now)[0]['text'],"3 alerts in the last 24 hours (3 refused, 0 never answered)"),
        'plural notice counts each refusal once');
    intake_sql($p,'UPDATE westy_alert_workflows SET tenant_id=2 WHERE id=?',[$id]);
    $alarm=westy_claim_alarm($p,$now);
    check(!$alarm['alarm']&&$alarm['refused']===2,'another tenant cannot raise the alarm');
    check(westy_claim_alarm($p,$now+25*3600)['refused']===0,'old claims age out');
    $p->exec('ROLLBACK TO SAVEPOINT unstarted_claim');

    // Seed the foreign-key parents before adding either kind of repair evidence.
    $sha=hash('sha256','Synthetic check');
    repair_test_seed_unknown_job($p,40001,4,'Synthetic check');
    intake_sql($p,'INSERT INTO automation_runs(automation_id,alert_id,agent_id,job_id) VALUES(1,?,4,40001)',[$claim['alert_id']]);
    $runId=(int)$p->lastInsertId();
    check(westy_queue_session_blocker($p)===null,'unlinked job and run leave intake free');
    $p->exec('SAVEPOINT claim_history');
    $cases=[
        'attempts below ten'=>['UPDATE westy_alert_workflows SET attempts=9 WHERE id=?',[$key]],
        'working'=>["UPDATE westy_alert_workflows SET remote_state='working' WHERE id=?",[$key]],
        'remote version'=>['UPDATE westy_alert_workflows SET remote_version=1 WHERE id=?',[$key]],
        'ticket id'=>['UPDATE westy_alert_workflows SET ticket_id=1 WHERE id=?',[$key]],
        'ticket URL'=>["UPDATE westy_alert_workflows SET ticket_url='https://fixture.invalid/ticket' WHERE id=?",[$key]],
        'workflow error'=>["UPDATE westy_alert_workflows SET last_error='workflow_needs_operator' WHERE id=?",[$key]],
        'retry pending'=>["UPDATE westy_alert_workflows SET last_error='handoff_retry_pending' WHERE id=?",[$key]],
        'missing error'=>['UPDATE westy_alert_workflows SET last_error=NULL WHERE id=?',[$key]],
        'empty payload'=>["UPDATE westy_alert_workflows SET pending_payload='{}' WHERE id=?",[$key]],
        'missing payload'=>['UPDATE westy_alert_workflows SET pending_payload=NULL WHERE id=?',[$key]],
        'foreign session'=>['UPDATE westy_diag_sessions SET tenant_id=2 WHERE id=?',[$sid]],
        'missing close'=>['UPDATE westy_diag_sessions SET closed_at=NULL WHERE id=?',[$sid]],
        'future close'=>["UPDATE westy_diag_sessions SET closed_at='2099-01-01' WHERE id=?",[$sid]],
        'changed session key'=>['UPDATE westy_diag_sessions SET workflow_key=? WHERE id=?',[westy_workflow_uuid(),$sid]],
        'changed session agent'=>['UPDATE westy_diag_sessions SET agent_id=3 WHERE id=?',[$sid]],
        'missing item'=>['DELETE FROM westy_alert_queue_items WHERE id=?',[$itemId]],
        'foreign item'=>['UPDATE westy_alert_queue_items SET tenant_id=2 WHERE id=?',[$itemId]],
        'missing start'=>['UPDATE westy_alert_queue_items SET started_at=NULL WHERE id=?',[$itemId]],
        'missing finish'=>['UPDATE westy_alert_queue_items SET finished_at=NULL WHERE id=?',[$itemId]],
        'start after finish'=>['UPDATE westy_alert_queue_items SET started_at=? WHERE id=?',[$day.'10:04:00',$itemId]],
        'close after finish'=>['UPDATE westy_diag_sessions SET closed_at=? WHERE id=?',[$day.'10:04:00',$sid]],
        'future finish'=>["UPDATE westy_alert_queue_items SET finished_at='2099-01-01' WHERE id=?",[$itemId]],
        'changed item agent'=>['UPDATE westy_alert_queue_items SET agent_id=3 WHERE id=?',[$itemId]],
        'changed item alert'=>['UPDATE westy_alert_queue_items SET alert_id=100 WHERE id=?',[$itemId]],
        'changed item customer'=>['UPDATE westy_alert_queue_items SET customer_id=? WHERE id=?',[westy_workflow_uuid(),$itemId]],
        'queue retains item'=>['UPDATE westy_alert_queues SET active_item_id=? WHERE id=?',[$itemId,$queueId]],
        'foreign queue'=>['UPDATE westy_alert_queues SET tenant_id=2 WHERE id=?',[$queueId]],
        'approval'=>["INSERT INTO westy_queue_approvals(tenant_id,item_id,session_id,kind,subject_id,script,script_sha256,
            policy_sha256,approval_fingerprint,reason,impact,expires_at)
            VALUES(1,?,?,'probe',1,'Synthetic check',?,?,?,'Synthetic reason','Synthetic impact',UTC_TIMESTAMP())",[$itemId,$sid,$sha,$sha,$sha]],
        'execution'=>["INSERT INTO repair_executions(tenant_id,agent_id,job_id,owner_token,owner_kind,session_id,script_sha256,expires_at)
            VALUES(1,4,40001,?,'westy',?,?,UTC_TIMESTAMP())",[$sha,$sid,$sha]],
        'probe'=>["INSERT INTO westy_diag_probes(session_id,seq,script,script_sha256) VALUES(?,1,'Synthetic check',?)",[$sid,$sha],'device_busy'],
        'repair attempt'=>['INSERT INTO westy_repair_attempts(workflow_id,tenant_id,automation_run_id,script_sha256) VALUES(?,1,?,?)',
            [$key,$runId,$sha],'device_busy'],
    ];
    foreach(['action'=>'status','expected_version'=>1,'workflow_key'=>westy_workflow_uuid(),'alert_key'=>'alert:100',
        'customer_id'=>westy_workflow_uuid(),'tenant_slug'=>'other'] as $field=>$value){
        $changed=json_encode(array_replace($payload,[$field=>$value]),JSON_THROW_ON_ERROR);
        $cases["payload $field"]=['UPDATE westy_alert_workflows SET pending_payload=? WHERE id=?',[$changed,$key]];
    }
    foreach(['active','aborted','done'] as $status){
        $cases["session $status"]=['UPDATE westy_diag_sessions SET status=? WHERE id=?',[$status,$sid]];
    }
    foreach(['active','draining','deferred','verified','seen','skipped'] as $status){
        $cases["item $status"]=['UPDATE westy_alert_queue_items SET status=? WHERE id=?',[$status,$itemId]];
    }
    foreach($cases as $label=>$case){
        intake_sql($p,$case[0],$case[1]);
        $block=westy_queue_session_blocker($p);
        check(($block['reason']??null)===($case[2]??'existing_session')&&$block['session_id']===$sid,"claim blocks on $label");
        $p->exec('ROLLBACK TO SAVEPOINT claim_history');
    }
    foreach(['human_owns_ticket','ticket_customer_conflict','workflow_scope_conflict','workflow_already_claimed','event_key_conflict'] as $code){
        intake_sql($p,'UPDATE westy_alert_workflows SET last_error=? WHERE id=?',['claim_refused:'.$code,$key]);
        check(westy_queue_session_blocker($p)===null,"exact refusal releases intake for $code");
    }
    foreach(['claim_refused:other','claim_refused:active_customer_binding_required','Claim_refused:human_owns_ticket'] as $error){
        intake_sql($p,'UPDATE westy_alert_workflows SET last_error=? WHERE id=?',[$error,$key]);
        check(intake_refused_reason($p)==='existing_session',"unknown refusal still blocks for $error");
    }
    foreach(['attempts below ten','ticket id','session active','item verified','approval','foreign item','changed item agent','changed item alert'] as $label){
        intake_sql($p,"UPDATE westy_alert_workflows SET last_error='claim_refused:human_owns_ticket' WHERE id=?",[$key]);
        intake_sql($p,$cases[$label][0],$cases[$label][1]);
        check(intake_refused_reason($p)==='existing_session',"refused claim still blocks on $label");
        $p->exec('ROLLBACK TO SAVEPOINT claim_history');
    }
    // Keep the item as a foreign-key parent for the approval, detached from this session.
    intake_sql($p,'UPDATE westy_alert_queue_items SET session_id=NULL WHERE id=?',[$itemId]);
    check(intake_refused_reason($p)==='existing_session','an exhausted claim without an item still blocks');
    foreach(WESTY_CLAIM_REFUSALS as $code){
        intake_sql($p,'UPDATE westy_alert_workflows SET last_error=? WHERE id=?',['claim_refused:'.$code,$key]);
        check(westy_queue_session_blocker($p)===null,"staff refusal releases intake for $code");
    }
    $p->exec('SAVEPOINT staff_refusal');
    foreach(['probe','approval','execution','repair attempt','session active','attempts below ten'] as $label){
        intake_sql($p,$cases[$label][0],$cases[$label][1]);
        check(intake_refused_reason($p)===($cases[$label][2]??'existing_session'),"staff refusal still blocks on $label");
        $p->exec('ROLLBACK TO SAVEPOINT staff_refusal');
    }
    $p->exec('ROLLBACK TO SAVEPOINT claim_history');

    intake_sql($p,"UPDATE westy_alert_queues SET status='running' WHERE id=?",[$queueId]);
    check(westy_queue_session_blocker($p)===null,'the parent queue need not be completed');
    $p->exec('ROLLBACK TO SAVEPOINT claim_history');
    intake_sql($p,'UPDATE westy_alert_queue_items SET started_at=finished_at WHERE id=?',[$itemId]);
    intake_sql($p,'UPDATE westy_diag_sessions SET closed_at=? WHERE id=?',[$day.'10:03:00',$sid]);
    check(westy_queue_session_blocker($p)===null,'start, close and finish may share a second');
    $p->exec('ROLLBACK TO SAVEPOINT claim_history');

    intake_sql($p,'DELETE FROM westy_alert_queue_items WHERE id=?',[$itemId]);
    intake_sql($p,"UPDATE westy_diag_sessions SET status='aborted' WHERE id=?",[$sid]);
    intake_sql($p,'UPDATE westy_alert_workflows SET last_error=? WHERE id=?',['operator_retired:'.hash('sha256',$claim['pending_payload']),$key]);
    check(westy_queue_session_blocker($p)===null,'retired and aborted still releases without a queue item');
    foreach(['probe','repair attempt'] as $label){
        $p->exec('SAVEPOINT retired_claim');
        intake_sql($p,$cases[$label][0],$cases[$label][1]);
        check(intake_refused_reason($p)==='device_busy',"retired claim still checks for a $label");
        $p->exec('ROLLBACK TO SAVEPOINT retired_claim');
    }
    $p->exec('ROLLBACK TO SAVEPOINT claim_history');

    $seedClaim();
    check(westy_queue_session_blocker($p)===null,'two exhausted first claims release intake together');
    $p->exec('ROLLBACK TO SAVEPOINT claim_history');
    intake_sql($p,"INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,status,problem,permission_snapshot)
        VALUES(1,1,3,'active','Synthetic open session','auto')");
    $openSid=(int)$p->lastInsertId();
    $block=westy_queue_session_blocker($p);
    check(($block['reason']??null)==='existing_session'&&$block['session_id']===$openSid,'an open session still takes priority');
}finally{
    $p->rollBack();
    diag_unlock($p,$lock);
}

intake_sql($p,"UPDATE westy_diag_probes SET decision='pending' WHERE session_id=94 AND id=117");
$lock=diag_lock($p,'queue');
check($lock!==null,'fixture owns the tenant queue lock');
try{
    for($attempt=0;$attempt<2;$attempt++){
        $refusal=null;
        check(westy_automatic_queue_start($p,$refusal)===null&&$refusal===['reason'=>'device_busy','class'=>'WestyQueueRefused'],
            'automatic refusal returns its reason and class');
    }
    $audit=static fn(string $action)=>intake_sql($p,'SELECT detail FROM audit_log WHERE tenant_id=? AND action=? ORDER BY id',[1,$action])->fetchAll(PDO::FETCH_COLUMN);
    check($audit('westy_intake_refused')===['reason=device_busy'],'repeated refusals produce one reason-only audit');
    $other->exec('SET SESSION innodb_lock_wait_timeout=1');
    $p->beginTransaction();$other->beginTransaction();
    try{
        westy_intake_audit_once($p,'westy_intake_refused','reason=storage_unavailable');
        check(in_array('reason=storage_unavailable',$audit('westy_intake_refused'),true),'new reason recorded inside the tenant write');
        intake_sql($other,'INSERT INTO audit_log(tenant_id,action,detail) VALUES(?,?,?)',[1,'westy_queue','reason=none']);
        check($other->inTransaction(),'unrelated audit writer can insert while the deduplication transaction stays open');
    }finally{
        $other->rollBack();$p->rollBack();
        $other->exec('SET SESSION innodb_lock_wait_timeout=DEFAULT');
    }
    intake_sql($p,"UPDATE audit_log SET created_at=UTC_TIMESTAMP()-INTERVAL 25 HOUR WHERE tenant_id=? AND action='westy_intake_refused'",[1]);
    westy_automatic_queue_start($p,$refusal);
    check(count($audit('westy_intake_refused'))===2,'the same refusal is recorded again after 24 hours');
    foreach(['settings_class_unavailable'=>'settings_class_unavailable','synthetic private message'=>'staff_refused'] as $message=>$expected){
        $GLOBALS['queue_presence_hook']=static fn()=>throw new AiStaffRefused($message);
        check(westy_automatic_queue_start($p,$refusal)===null&&$refusal===['reason'=>$expected,'class'=>'AiStaffRefused']
            &&in_array('reason='.$expected,$audit('westy_intake_refused'),true),'only a known staff code is returned and audited: '.$expected);
    }
    $p->exec("CREATE TRIGGER intake_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW BEGIN
        IF NEW.action='westy_intake_refused' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic audit failure'; END IF; END");
    try{
        $GLOBALS['queue_presence_hook']=static fn()=>throw new AiStaffRefused('role_stopped');
        check(westy_automatic_queue_start($p,$refusal)===null&&$refusal===['reason'=>'role_stopped','class'=>'AiStaffRefused']
            &&!$p->inTransaction(),'failed audit preserves the typed staff refusal and releases its transaction');
    }finally{$p->exec('DROP TRIGGER intake_audit_failure');}
}finally{diag_unlock($p,$lock);}

// Run the cron as a separate worker, with synthetic AI, presence and ticket transport.
if(!is_dir($root.'/cron'))mkdir($root.'/cron',0700);
copy(__DIR__.'/../cron/westy_workflow.php',$root.'/cron/westy_workflow.php');
file_put_contents($root.'/intake-cron.php',<<<'PHP'
<?php
require __DIR__.'/lib/westy_diag_driver.php';
$GLOBALS['CONFIG']['westy_queue']['enabled']=true;
$GLOBALS['CONFIG']['ai']['rate_limit']=1000000;
if(($argv[1]??null)==='unconfigured')$GLOBALS['policy_ai_readiness']=['ready'=>false,'status'=>'missing'];
function repair_test_receiver(string $body):array{throw new LogicException('Unexpected fixture ticket delivery');}
require __DIR__.'/cron/westy_workflow.php';
PHP);
$cron=static function(string $mode='')use($root):array{
    $proc=proc_open([PHP_BINARY,'-d','allow_url_fopen=0','-d','disable_functions=curl_init',$root.'/intake-cron.php',$mode],
        [1=>['pipe','w'],2=>['pipe','w']],$pipes);
    $out=stream_get_contents($pipes[1]);$err=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);
    return [proc_close($proc),$out,$err];
};
[$exit,$out,$err]=$cron();
check($exit===1&&str_ends_with($out,"held=0 intake_refused=1 intake_blocked=1\n")
    &&str_contains($err,'tenant=1 reason=device_busy kind=stuck session=94 job=30964 since='.$day.'19:22:16'),
    'a stuck case reports the refusal and the blocking record and fails the heartbeat');
intake_sql($p,'UPDATE alerts SET opened_at=? WHERE agent_id=3 AND id=100',
    [gmdate('Y-m-d H:i:s',time()-(automation_max_alert_age_min()+1)*60)]);
[$exit,$out]=$cron();
check($exit===1&&str_ends_with($out,"intake_refused=0 intake_blocked=1\n")&&count($audit('westy_intake_blocked'))===1,
    'the same block alarms after the last open alert ages out and is audited only once');
[$exit,$out]=$cron('unconfigured');
check($exit===0&&str_ends_with($out,"intake_refused=0 intake_blocked=0\n"),'automatic intake waiting for AI setup does not alarm');
intake_sql($p,"UPDATE westy_diag_sessions SET closed_at=UTC_TIMESTAMP()-INTERVAL 5 MINUTE WHERE tenant_id=1 AND id=94");
[$exit,$out,$err]=$cron();
check($exit===0&&str_ends_with($out,"intake_refused=0 intake_blocked=0\n")&&!str_contains($err,'kind=stuck'),'young block is quiet');
intake_sql($p,"UPDATE westy_diag_sessions SET closed_at=UTC_TIMESTAMP()-INTERVAL 30 MINUTE WHERE tenant_id=1 AND id=94");
[$exit,$out]=$cron();
check($exit===1&&str_ends_with($out,"intake_blocked=1\n")&&count($audit('westy_intake_blocked'))===1,
    'the same blocking command has one audit even if its since time changes');
intake_sql($p,'UPDATE westy_diag_sessions SET closed_at=? WHERE tenant_id=1 AND id=94',[$day.'19:22:16']);
foreach(['intake','dispatcher','l1_tech'] as $stop){
    if($stop==='intake')intake_sql($p,'UPDATE westy_automatic_intake SET stopped=1 WHERE tenant_id=1');
    else intake_sql($p,"UPDATE ai_staff_members SET status='stopped' WHERE tenant_id=1 AND role_key=?",[$stop]);
    [$exit,$out,$err]=$cron();
    check($exit===0&&str_ends_with($out,"intake_refused=0 intake_blocked=0\n")&&!str_contains($err,'kind=stuck'),"$stop Stop never alarms");
    if($stop==='intake')intake_sql($p,'UPDATE westy_automatic_intake SET stopped=0 WHERE tenant_id=1');
    else intake_sql($p,"UPDATE ai_staff_members SET status='active' WHERE tenant_id=1 AND role_key=?",[$stop]);
}
intake_sql($p,"UPDATE westy_diag_probes SET decision='auto' WHERE session_id=94 AND id=117");
$p->exec('ALTER TABLE endpoint_shell_actions RENAME COLUMN finished_at TO fixture_hidden_finish');
try{
    [$exit,$out,$err]=$cron();
    check($exit===0&&str_contains($out,'failed=0 start_failed=0 held=0 intake_refused=0 intake_blocked=0')
        &&str_contains($err,'tenant=1 reason=blocker_read_failed')&&str_contains($err,'failed_reads=1')
        &&!str_contains($err,'fixture_hidden_finish')&&!str_contains($err,'SQLSTATE'),'one failed blocker read is counted without failing the tenant');
    intake_sql($p,'UPDATE alerts SET opened_at=UTC_TIMESTAMP() WHERE agent_id=3 AND id=100');
    [$exit,$out,$err]=$cron();
    check($exit===0&&str_contains($out,'failed=0 start_failed=0 held=0 intake_refused=0 intake_blocked=0')
        &&str_contains($err,'failed_reads=1')&&westy_queue_active($p)===null,
        'an unreadable blocker preserves the other tenant work even with a ready candidate');
    check(westy_intake_notices($p)===[],'an unreadable historical receipt cannot break a staff page');
}finally{$p->exec('ALTER TABLE endpoint_shell_actions RENAME COLUMN fixture_hidden_finish TO finished_at');}
intake_sql($p,"UPDATE westy_diag_probes SET decision='pending' WHERE session_id=94 AND id=117");
$p->beginTransaction();
try{
    intake_sql($p,"UPDATE users SET full_name='Local Administrator' WHERE tenant_id=1 AND id=1");
    intake_sql($p,"UPDATE users SET full_name='Foreign Staff Name' WHERE tenant_id=2 AND id=3");
    foreach(range(1,8) as $n){
        $tid=$n===8?2:1;
        intake_sql($p,'INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(?,?,?,?)',[30+$n,$tid,'Client '.$n,westy_workflow_uuid()]);
        intake_sql($p,"INSERT INTO client_autonomy_policies(tenant_id,client_id,level_c0,level_c1,level_c2_updates,level_c2,
            level_c3,level_c4,revision,stopped_by,stopped_at,reason,updated_at)
            VALUES(?,?,'auto','auto','auto','auto','auto','auto',1,?,?,'Synthetic Stop',?)",
            [$tid,30+$n,match($n){2=>1,3=>3,default=>null},$day.'00:00:00',$day.'00:00:00']);
    }
    $notices=westy_intake_notices($p);
    check(count($notices)===2&&$notices[0]['level']==='warn'&&str_contains($notices[0]['text'],'session 94')
        &&$notices[0]['links']===[['Open case history','westy_diag.php?session=94']],'alarmed historical command yields its staff notice');
    $pause=$notices[1];
    check(count($pause['links'])===5&&str_contains($pause['text'],'paused for 7 clients')
        &&str_contains($pause['text'],'the AI Supervisor')&&str_contains($pause['text'],'Local Administrator')
        &&str_contains($pause['text'],'and 2 more')&&!str_contains($pause['text'],'Client 6')&&!str_contains($pause['text'],'Foreign Staff Name')
        &&array_column($pause['links'],1)===array_map(static fn($id)=>'client_autonomy.php?id='.$id,range(31,35)),
        'pause notice caps its five named links, counts only this tenant and resolves only its staff');
}finally{$p->rollBack();}

[, $olderKey]=$seedClaim();
intake_sql($p,"UPDATE westy_alert_workflows SET updated_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=?",[$olderKey]);
[$alarmSid,$alarmKey]=$seedClaim();
intake_sql($p,"UPDATE westy_alert_workflows SET last_error='claim_refused:event_key_conflict',updated_at=UTC_TIMESTAMP() WHERE id=?",[$alarmKey]);
[$exit,$out,$err]=$cron('unconfigured');
check($exit===0&&substr_count($err,'Westy ticket claims not accepted: tenant=1 refused=1 conflict=1 unanswered=1')===1
    &&$audit('westy_claim_alarm')===['session='.$alarmSid],'first alarm reports once and records the latest session');
foreach(['same counts','older case aged out'] as $run){
    if($run==='older case aged out')intake_sql($p,"UPDATE westy_alert_workflows SET updated_at=UTC_TIMESTAMP()-INTERVAL 25 HOUR WHERE id=?",[$olderKey]);
    [$exit,$out,$err]=$cron('unconfigured');
    check($exit===0&&!str_contains($err,'Westy ticket claims not accepted:')&&count($audit('westy_claim_alarm'))===1,
        "same latest case stays quiet with $run");
}
[$newSid,$newKey]=$seedClaim();
intake_sql($p,"UPDATE westy_alert_workflows SET updated_at=UTC_TIMESTAMP() WHERE id=?",[$newKey]);
[$exit,$out,$err]=$cron('unconfigured');
check($exit===0&&substr_count($err,'Westy ticket claims not accepted: tenant=1 refused=1 conflict=1 unanswered=1')===1
    &&$audit('westy_claim_alarm')===['session='.$alarmSid,'session='.$newSid],'new latest session reports even with the same totals');

// No case, ticket, provider spend or queue item for the paused client, even for a Stop committed during preview.
intake_sql($p,'DELETE FROM endpoint_shell_actions WHERE tenant_id=1');
queue_reset();
intake_sql($p,"UPDATE alerts SET status='resolved' WHERE agent_id IN (1,3,4,5) AND id NOT IN (100,102)");
$GLOBALS['queue_presence_hook']=static function()use($other):void{
    intake_sql($other,'UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP(),stopped_by=NULL WHERE tenant_id=1 AND client_id=1');
};
$GLOBALS['queue_provider_requests']=[];
$lock=diag_lock($p,'queue');
check($lock!==null,'automatic Stop race owns the queue lock');
try{
    $q=westy_automatic_queue_start($p,$refusal);
    check($q!==null&&$refusal===null,'another client starts in the same tick as the Stop');
    check(array_map('intval',intake_sql($p,'SELECT alert_id FROM westy_alert_queue_items WHERE tenant_id=1 AND queue_id=?',[$q['id']])->fetchAll(PDO::FETCH_COLUMN))===[102],
        'the locked recheck excludes the client stopped during the preview');
    for($tick=0;$tick<5&&!$GLOBALS['queue_provider_requests'];$tick++)westy_queue_tick($p);
    check((int)queue_item($q)['session_id']>0&&count($GLOBALS['queue_provider_requests'])>0,'unpaused client starts a session and gets provider work');
    check((int)intake_sql($p,'SELECT COUNT(*) FROM westy_diag_sessions WHERE tenant_id=1 AND agent_id=3')->fetchColumn()===0
        &&(int)intake_sql($p,'SELECT COUNT(*) FROM westy_alert_workflows WHERE tenant_id=1 AND alert_id=100')->fetchColumn()===0
        &&(int)intake_sql($p,'SELECT COUNT(*) FROM ai_spend_ledger WHERE tenant_id=1 AND client_id=1')->fetchColumn()===0,
        'paused client has no session, ticket workflow or spend');
}finally{diag_unlock($p,$lock);}
intake_sql($p,'DELETE FROM westy_automatic_queue_origins WHERE tenant_id=1');
queue_reset();
intake_sql($p,"UPDATE alerts SET status='resolved' WHERE agent_id IN (1,3,4,5) AND id<>100");
$GLOBALS['queue_presence_hook']=static fn()=>throw new LogicException('Paused alert reached preview');
$lock=diag_lock($p,'queue');
check($lock!==null,'paused-only automatic preview owns the queue lock');
try{
    westy_intake_update($p,westy_intake_state($p)['revision'],0,false,1);
    check(westy_automatic_queue_start($p,$refusal)===null&&westy_intake_state($p)['after_alert_id']===100
        &&$refusal===null&&isset($GLOBALS['queue_presence_hook'])
        &&westy_queue_active($p)===null&&westy_intake_block($p)===null,
        'a client already stopped is skipped before live preview and never triggers a tenant alarm');
}finally{diag_unlock($p,$lock);unset($GLOBALS['queue_presence_hook']);}
$manual=westy_queue_start($p,1,[100],westy_workflow_uuid());
westy_queue_tick($p);$deferred=queue_item($manual);
check($deferred['status']==='deferred'&&$deferred['reason']==='client_stopped'&&$deferred['session_id']===null
    &&westy_queue_snapshot($p,westy_queue_get($p,$manual['id']))['items'][0]['message']===westy_queue_reason('client_stopped'),
    'a staff-selected item is deferred with the paused-client sentence');
westy_queue_tick($p);
$context=westy_queue_alert($p,100);
$w=['alert_id'=>100,'agent_id'=>3,'customer_id'=>$context['alert']['suite_customer_id'],'tenant_slug'=>$context['alert']['tenant_slug']];
$history=['session'=>['user_id'=>1],'client_id'=>1,'rule_key'=>$context['alert']['rule_key'],'rule_sha256'=>westy_queue_rule_hash($context)];
$p->beginTransaction();
try{
    $stopped=null;
    try{westy_continuation_ready($p,$w,$history);}catch(WestyQueueRefused $e){$stopped=$e->reason;}
    check($stopped==='client_stopped','a continuation checks the current client Stop inside its admission transaction');
}finally{$p->rollBack();}
require_once $root.'/lib/client_autonomy.php';
$_SERVER['REQUEST_METHOD']='POST';$_POST=['csrf'=>'synthetic-s1-csrf'];
$GLOBALS['s1_fixture_user']=['id'=>1,'tenant_id'=>1];
client_autonomy_resume($p,1,(int)westy_client_policy_row($p,1)['row']['revision']);
client_updates_stop($p,1);
$manual=westy_queue_start($p,1,[100],westy_workflow_uuid());westy_queue_tick($p);
check((int)queue_item($manual)['session_id']>0,'Resume admits a fresh staff-selected case even with an update-only Stop');
echo "$pass intake checks passed\n";
