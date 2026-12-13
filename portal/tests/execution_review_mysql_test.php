<?php
/** Actual receipt, device, admission and audit paths on the disposable repair database. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_SETTLEMENT_TEST_FIXTURE', true);
$fenceFixtureDay=gmdate('Y-m-d ',time()-2*86400);
require __DIR__.'/westy_intake_fence_mysql_test.php';
require_once $root.'/lib/execution_review.php';
require_once $root.'/lib/manual_admin_commands.php';
require_once $root.'/lib/script_run_admission.php';
require_once $root.'/lib/westy_workflow_continuation.php';
require_once __DIR__.'/repair_fence_fixture.php';
$p->exec('ALTER TABLE jobs ADD script_run_id INT UNSIGNED NULL');
$p->exec('ALTER TABLE users ADD suite_subject VARCHAR(64) NULL');
$p->exec("UPDATE users SET suite_subject='fence-staff' WHERE id=1");
$p->exec("INSERT INTO users(id,tenant_id,is_active,role) VALUES(501,1,1,'tech'),(502,1,0,'admin'),(503,2,1,'admin')");
$p->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,os_name,last_seen_at)
    VALUES(501,1,1,'Review <sample>','Windows 11',UTC_TIMESTAMP()),(502,2,NULL,'Other tenant','Windows 11',UTC_TIMESTAMP())");
$p->exec('CREATE TABLE agent_metrics_latest(agent_id INT PRIMARY KEY,uptime_secs BIGINT,sampled_at DATETIME)');
$p->exec('INSERT INTO agent_metrics_latest VALUES(501,60,UTC_TIMESTAMP())');
$p->exec('CREATE TABLE script_runs(id INT PRIMARY KEY,tenant_id INT,script_name VARCHAR(160),creator_snapshot_json JSON,
    created_at DATETIME,closed_at DATETIME,cancel_requested_at DATETIME,expires_at DATETIME)');
$p->exec('CREATE TABLE script_run_targets(run_id INT,tenant_id INT,agent_id INT,client_id_snapshot INT,state VARCHAR(24),
    reason_code VARCHAR(64),PRIMARY KEY(run_id,agent_id))');
fence_guard($p,1,'deny');
function review_seed_native(PDO $p): string
{
    $id=bin2hex(random_bytes(16));
    intake_sql($p,"INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
        conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,started_at,expires_at)
        VALUES(?,1,1,501,?,'fixture','{}',?,?,'companion',?,SHA2('request',256),SHA2('private script',256),'script',
        'private effect','unknown',UTC_TIMESTAMP()-INTERVAL 3 HOUR,UTC_TIMESTAMP()-INTERVAL 2 HOUR,UTC_TIMESTAMP()-INTERVAL 1 HOUR)",
        [$id,$id,$id,$id,$id]);
    return $id;
}
function review_selection(PDO $p, int $aid=501): array
{
    $view=execution_review_snapshot($p,$aid);
    return execution_review_selection($view,array_column($view['items'],'token'));
}
function review_blocked(PDO $p): bool
{
    $p->beginTransaction();
    try { repair_execution_assert_idle($p,501,false); return false; }
    catch (DesktopRefused|RepairExecutionRefused $e) { return true; }
    finally { $p->rollBack(); }
}
function review_audits(PDO $p): int
{
    return (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action IN ('execution_closed_unknown','execution_cancelled_unsent')")->fetchColumn();
}
function review_wait(PDO $p, int $run, int $tenant=1, int $aid=501): void
{
    intake_sql($p,"INSERT INTO script_runs VALUES(?,?,?,JSON_OBJECT('display_name','Sample operator'),
        '2026-01-03 11:30:00',NULL,NULL,UTC_TIMESTAMP()+INTERVAL 1 DAY)",[$run,$tenant,'Sample run '.$run]);
    intake_sql($p,"INSERT INTO script_run_targets VALUES(?,?,?,1,'pending','execution_guard_deny')",[$run,$tenant,$aid]);
}
repair_test_seed_unknown_job($p,51001,501,'private payload');
$p->exec("UPDATE jobs SET output='private output' WHERE id=51001");
$native=review_seed_native($p);
if (defined('EXECUTION_REVIEW_PAGE_FIXTURE')) return;
// An automatically settled native delivery is history, even in script mode.
intake_sql($p,"UPDATE endpoint_shell_actions SET mode='script',terminal_json=JSON_OBJECT('version',2) WHERE job_id=?",[$prior['job_id']]);
$receipt=intake_sql($p,'SELECT job_id,generation,script_sha256 FROM repair_executions WHERE job_id=?',[$prior['job_id']])->fetch();
mp_audit_write($p,1,null,$prior['agent_id'],'repair_auto_settled',repair_settlement_detail($receipt).'reboot_proven','',true);
check(execution_review_list($p,$prior['agent_id'])===[],'automatically settled linked native work stays off the page');
$job=$p->query('SELECT * FROM jobs WHERE id=51001')->fetch();
$shell=$p->query('SELECT * FROM endpoint_shell_actions WHERE agent_id=501')->fetch();
$detail='job=51001 generation=0 picked='.$job['picked_at'].' sha='.hash('sha256','private payload').' client=1 outcome=ended_unknown basis=reboot_proven_admin';
$nativeDetail='shell='.$native.' started='.$shell['expires_at'].' sha='.hash('sha256','private script').' client=1 outcome=ended_unknown basis=reboot_proven_admin';
$selection=review_selection($p);
check(array_keys($selection['items'])===[hash('sha256',$detail),hash('sha256',$nativeDetail)] && review_blocked($p),'exact delivery tokens and initial refusal');
foreach ([
    [1,501,1,'user',strtoupper($detail)], [1,501,1,'user',$detail.' '], [2,501,1,'user',$detail],
    [1,502,1,'user',$detail], [1,501,null,'user',$detail], [1,501,1,'system',$detail],
] as $args) {
    intake_sql($p,"INSERT INTO audit_log(tenant_id,agent_id,user_id,actor_type,detail,action,ip)
        VALUES(?,?,?,?,?,'execution_closed_unknown','')",$args);
    check(!execution_closed_by_admin($p,501,51001),'imprecise or non-human evidence never counts');
}
$p->exec("DELETE FROM audit_log WHERE action='execution_closed_unknown'");
intake_sql($p,"INSERT INTO audit_log(tenant_id,agent_id,user_id,actor_type,detail,action,ip)
    VALUES(1,501,1,'user',?,'EXECUTION_CLOSED_UNKNOWN','')",[$detail]);
check(!execution_closed_by_admin($p,501,51001),'case-insensitive action lookalikes are not evidence');
$p->exec("DELETE FROM audit_log WHERE BINARY action='EXECUTION_CLOSED_UNKNOWN'");
$refuse=static function(string $label,int $uid=1,int $aid=501,?array $request=null)use($p,$selection):void{
    $before=review_audits($p);
    $result=execution_review_apply($p,$aid,$uid,$request??$selection);
    check($result && !array_intersect(['closed','cancelled'],$result) && review_audits($p)===$before
        && review_blocked($p),$label);
};
foreach ([
    'DELETE FROM agent_metrics_latest',
    'UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP()-INTERVAL 121 SECOND',
    'UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 301 SECOND WHERE id=501',
    'UPDATE agent_metrics_latest SET uptime_secs=TIMESTAMPDIFF(SECOND,(SELECT picked_at FROM jobs WHERE id=51001),sampled_at)-100',
    'UPDATE agent_metrics_latest SET uptime_secs=86400',
    'UPDATE agent_metrics_latest SET uptime_secs=NULL',
    'UPDATE agents SET client_id=6 WHERE id=501',
    'UPDATE agents SET is_archived=1 WHERE id=501',
] as $change) {
    $p->exec($change);
    $refuse($change);
    $p->exec('REPLACE INTO agent_metrics_latest VALUES(501,60,UTC_TIMESTAMP())');
    $p->exec('UPDATE agents SET client_id=1,is_archived=0,last_seen_at=UTC_TIMESTAMP() WHERE id=501');
}
foreach ([501,502,503] as $uid) $refuse('inactive, technician or foreign actor',$uid);
$refuse('foreign computer',1,502);
$actor=$p->query("SELECT * FROM ai_staff_members WHERE tenant_id=1 AND role_key='l1_tech' LIMIT 1")->fetch();
ai_staff_scope($p,$actor,static fn()=>$refuse('AI cannot confirm'));
$GLOBALS['CONFIG']['repair_execution']['manual_close']=false;
$refuse('manual close disabled');
$GLOBALS['CONFIG']['repair_execution']['manual_close']=true;
$one=$selection;
array_pop($one['items']);
$swapped=$one;
$swapped['items']=[hash('sha256',$nativeDetail)=>reset($one['items'])];
$refuse('a different valid token cannot authorize the selected job',1,501,$swapped);
check($p->query("SELECT detail FROM audit_log WHERE action='execution_review_refused' ORDER BY id DESC LIMIT 1")->fetchColumn()
    ==='refused=1 reasons=changed','one refusal summary for changed selection');
foreach (["exit_code=0","status='running'","picked_at=picked_at-INTERVAL 1 SECOND","payload='different'",
    "delivered_via='realtime'","script_run_id=501"] as $change) {
    $p->exec("UPDATE jobs SET $change WHERE id=51001");
    $refuse('changed job '.$change,1,501,$one);
    check(!execution_closed_by_admin($p,501,51001),'no close evidence accepted for '.$change);
    intake_sql($p,"UPDATE jobs SET status='expired',exit_code=NULL,picked_at=?,payload='private payload',delivered_via='poll',script_run_id=NULL WHERE id=51001",[$job['picked_at']]);
}
$justNative=$selection;
array_shift($justNative['items']);
$p->exec("UPDATE endpoint_shell_actions SET mode='inspect' WHERE agent_id=501");
$refuse('inspect is never closed',1,501,$justNative);
$p->exec("UPDATE endpoint_shell_actions SET mode='script',client_id=6 WHERE agent_id=501");
$refuse('previous client action',1,501,$justNative);
$p->exec("UPDATE endpoint_shell_actions SET client_id=1,origin_channel='alert',job_id=51001,execution_generation=123,
    staff_session_id=551,staff_user_id=1,terminal_json=JSON_OBJECT('version',2) WHERE agent_id=501");
$refuse('native action with a job is excluded',1,501,$justNative);
$refuse('the same native job cannot be closed as a legacy delivery',1,501,$one);
$p->exec("UPDATE endpoint_shell_actions SET origin_channel='companion',job_id=NULL,execution_generation=NULL,
    staff_session_id=NULL,staff_user_id=NULL,terminal_json=NULL WHERE agent_id=501");
$p->exec("INSERT INTO westy_diag_sessions(id,tenant_id,agent_id,user_id,status) VALUES(551,1,501,1,'active')");
$p->exec("INSERT INTO westy_diag_probes(session_id,seq,decision,job_id,script,script_sha256)
    VALUES(551,1,'approved',51001,'private payload',SHA2('private payload',256))");
$refuse('open probe without receipt',1,501,$one);
check(execution_review_list($p,501)[0]['why']==='open_case','case owns the probe');
$p->exec("UPDATE westy_diag_sessions SET tenant_id=2 WHERE id=551");
$refuse('a probe bound to another tenant cannot fall through as unowned',1,501,$one);
$p->exec("UPDATE westy_diag_sessions SET tenant_id=1 WHERE id=551");
$p->exec("UPDATE westy_diag_sessions SET status='done',closed_at=UTC_TIMESTAMP() WHERE id=551");
$p->exec("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_kind,owner_token,script_sha256,expires_at,delivered_at)
    SELECT 1,501,1,suite_customer_id,51001,'operator','sample',SHA2('private payload',256),
    UTC_TIMESTAMP()-INTERVAL 30 MINUTE,UTC_TIMESTAMP()-INTERVAL 1 HOUR FROM clients WHERE id=1");
foreach (["session_id=551","owner_kind='westy'","owner_kind='automation'","owner_kind='rollback'",
    "owner_kind='operator'","client_id=6","customer_id=NULL","tenant_id=2"] as $change) {
    $p->exec("UPDATE repair_executions SET $change WHERE job_id=51001");
    $refuse('receipt is out of scope '.$change,1,501,$one);
    $p->exec("UPDATE repair_executions SET tenant_id=1,session_id=NULL,owner_kind='operator',client_id=1,
        customer_id=(SELECT suite_customer_id FROM clients WHERE id=1) WHERE job_id=51001");
}
$p->exec('UPDATE jobs SET script_run_id=501 WHERE id=51001');
check(execution_review_list($p,501)[0]['why']==='contact','linked receipt is read-only');
$p->exec('UPDATE jobs SET script_run_id=NULL WHERE id=51001');
$p->exec('DELETE FROM repair_executions WHERE job_id=51001');
review_wait($p,601,2);
review_wait($p,602,1,3);
review_wait($p,604);
$p->exec('UPDATE script_run_targets SET client_id_snapshot=6 WHERE run_id=604');
check(execution_review_waiting($p,501,false)===[],'no other tenant or computer appears');
review_wait($p,603);
$count=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
check(in_array('waiting',execution_review_apply($p,501,1,$selection),true)
    && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$count,'new waiting run stops all writes');
$selection=review_selection($p);
check(westy_queue_session_blocker($p)!==null,'closed case probe occupies scheduling slot');
check(array_values(execution_review_apply($p,501,1,$selection))===['closed','closed'],'both exact commands closed');
execution_review_apply($p,501,1,$selection);
check($p->query("SELECT detail FROM audit_log WHERE action='execution_closed_unknown' AND user_id=1 AND agent_id=501
    AND tenant_id=1 AND actor_type='user' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)===[$detail,$nativeDetail],'exact records once, even on replay');
check(!review_blocked($p) && execution_review_notice($p,501)===0 && westy_queue_session_blocker($p)===null,'device and prior-probe checks clear');
$p->beginTransaction();
try {
    repair_execution_staff_assert_idle($p,501,1);
    manual_admin_command_assert_idle($p,501,1);
    endpoint_shell_assert_idle($p,501);
    check(!script_run_guard_waiting($p,501,false,[$shell],[$job],true),'saved run guard clears');
    check(!repair_execution_schedule_busy($p,501) && repair_execution_expired_hold($p,501)===null,'schedule and hold clear');
    repair_execution_assert_idle($p,501,false,null,null,['tenant_id'=>1,'client_id'=>1,'subject'=>'fence-staff']);
} finally { $p->rollBack(); }
check(!westy_continuation_delivered($p,$job+['job_id'=>51001,'delivered_at'=>$job['picked_at'],'refused_at'=>null]),'no Westy predecessor proof');
repair_test_seed_unknown_job($p,50999,501,'Synthetic lapse check',repair_execution_hold_days()*86400+3600);
check(array_values(execution_review_apply($p,501,1,review_selection($p)))===['closed'],'older delivery closed before the lapse sweep');
check(count(repair_execution_hold_candidates($p,repair_execution_hold_days(),501,false,true,50999))===1,'lapse fixture is in the sweep window');
repair_execution_hold_lapse_tick($p);
check(!$p->query("SELECT 1 FROM audit_log WHERE agent_id=501 AND action='execution_hold_lapsed'")->fetchColumn(),'no lapse after close');
$GLOBALS['CONFIG']['repair_execution']['manual_close']=false;
check(!review_blocked($p),'switch leaves existing records valid');
$GLOBALS['CONFIG']['repair_execution']['manual_close']=true;
$p->exec('UPDATE jobs SET picked_at=picked_at-INTERVAL 1 SECOND WHERE id=51001');
check(!execution_closed_by_admin($p,501,51001) && review_blocked($p),'a different pickup invalidates the previous record');
intake_sql($p,'UPDATE jobs SET picked_at=? WHERE id=51001',[$job['picked_at']]);
$p->exec("UPDATE jobs SET payload='new bytes' WHERE id=51001");
check(!execution_closed_by_admin($p,501,51001) && review_blocked($p),'a changed payload invalidates the previous record');
$p->exec("UPDATE jobs SET payload='private payload',exit_code=0 WHERE id=51001");
check(!execution_closed_by_admin($p,501,51001),'a real exit code supersedes manual evidence');
$p->exec('UPDATE jobs SET exit_code=NULL WHERE id=51001');
$p->exec("UPDATE endpoint_shell_actions SET script_sha256=SHA2('changed bytes',256) WHERE agent_id=501");
check(!endpoint_shell_closed_by_admin($p,501,$native) && review_blocked($p),'a different native script still blocks');
$p->exec("UPDATE endpoint_shell_actions SET script_sha256=SHA2('private script',256) WHERE agent_id=501");
$p->exec('UPDATE agents SET client_id=6 WHERE id=501');
check(review_blocked($p) && !execution_closed_by_admin($p,501,51001) && !endpoint_shell_closed_by_admin($p,501,$native),'client move blocks again');
$p->exec('UPDATE agents SET client_id=1 WHERE id=501');
repair_test_seed_unknown_job($p,51002,501,'private payload');
$refuse('record and token for A never clear B',1,501,$selection);
$swapped['items']=[execution_review_list($p,501)[0]['token']=>reset($one['items'])];
$refuse('even a valid job B token cannot replace job A in a selection',1,501,$swapped);
check(!execution_closed_by_admin($p,501,51002),'job B still blocked');
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL WHERE id=51002");
foreach (range(51003,51006) as $id) {
    repair_test_seed_unknown_job($p,$id,501,'not sent');
    intake_sql($p,"UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL WHERE id=?",[$id]);
}
$cancel=review_selection($p);
$first=$cancel;
$first['items']=array_slice($first['items'],0,1,true);
mp_audit_write($p,1,null,501,'job_requeue','job=51002','',true);
$refuse('a former real-time claim is not proven unsent',1,501,$first);
check(execution_review_list($p,501)[0]['kind']==='other','ambiguous delivery must not be labelled never sent');
$p->exec("DELETE FROM audit_log WHERE agent_id=501 AND action='job_requeue'");
foreach (["script_run_id=501","delivered_via='realtime'","payload='changed'"] as $change) {
    $p->exec("UPDATE jobs SET $change WHERE id=51002");
    $refuse('cannot cancel '.$change,1,501,$first);
    $p->exec("UPDATE jobs SET script_run_id=NULL,delivered_via='poll',payload='private payload' WHERE id=51002");
}
$p->exec("INSERT INTO repair_executions(tenant_id,agent_id,client_id,job_id,owner_kind,owner_token,script_sha256,expires_at)
    VALUES(1,501,1,51002,'operator','queued',SHA2('private payload',256),UTC_TIMESTAMP()+INTERVAL 1 HOUR)");
$refuse('queued with receipt',1,501,$first);
$p->exec('DELETE FROM repair_executions WHERE job_id=51002');
$p->exec('DELETE FROM agent_metrics_latest');
$count=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
$p->exec("CREATE TRIGGER review_no_audit BEFORE INSERT ON audit_log FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='test only'");
try {
    execution_review_apply($p,501,1,$first);
    throw new RuntimeException('A cancellation must roll back when its audit fails');
} catch (PDOException $error) {
    check(($error->errorInfo[0]??null)==='45000' && !$p->inTransaction() &&
        $p->query('SELECT status FROM jobs WHERE id=51002')->fetchColumn()==='queued','failed audit rolls the cancellation back');
} finally { $p->exec('DROP TRIGGER review_no_audit'); }
check(array_values(execution_review_apply($p,501,1,$cancel))===array_fill(0,5,'cancelled') && !review_blocked($p),'five unsent cancellations');
check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$count
    && (int)$p->query("SELECT COUNT(*) FROM jobs WHERE agent_id=501 AND (status IN ('queued','running') OR (id>=51002 AND picked_at IS NOT NULL))")->fetchColumn()===0
    && (int)$p->query("SELECT COUNT(*) FROM jobs j JOIN audit_log l ON l.tenant_id=1 AND l.agent_id=j.agent_id AND l.action='execution_cancelled_unsent'
        AND BINARY l.detail=CONCAT('job=',j.id,' created=',j.created_at) WHERE j.agent_id=501 AND j.status='expired' AND j.exit_code IS NULL")->fetchColumn()===5,
    'only existing unpicked jobs expired, with exact cancellation records');
