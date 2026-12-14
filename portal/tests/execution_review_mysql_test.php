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
$p->exec("CREATE TABLE script_runs(id INT PRIMARY KEY,tenant_id INT,script_name VARCHAR(160),creator_snapshot_json JSON,
    created_at DATETIME,closed_at DATETIME,cancel_requested_at DATETIME,expires_at DATETIME,paused_at DATETIME,
    phase VARCHAR(24) DEFAULT 'all',pilot_agent_id INT)");
$p->exec('CREATE TABLE script_run_targets(run_id INT,tenant_id INT,agent_id INT,client_id_snapshot INT,state VARCHAR(24),
    reason_code VARCHAR(64),job_id INT,sent_at DATETIME,PRIMARY KEY(run_id,agent_id))');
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
function review_bar(PDO $p, bool $admin, int $aid=501): string
{
    ob_start();
    try { execution_review_bar($p,$aid,$admin); return (string)ob_get_contents(); }
    finally { ob_end_clean(); }
}
function review_wait(PDO $p, int $run, int $tenant=1, int $aid=501, string $reason='execution_guard_deny'): void
{
    intake_sql($p,"INSERT INTO script_runs(id,tenant_id,script_name,creator_snapshot_json,created_at,expires_at)
        VALUES(?,?,?,JSON_OBJECT('display_name','Sample operator'),'2026-01-03 11:30:00',UTC_TIMESTAMP()+INTERVAL 1 DAY)",
        [$run,$tenant,'Sample run '.$run]);
    intake_sql($p,"INSERT INTO script_run_targets(run_id,tenant_id,agent_id,client_id_snapshot,state,reason_code)
        VALUES(?,?,?,1,'pending',?)",[$run,$tenant,$aid,$reason]);
}
repair_test_seed_unknown_job($p,51001,501,'private payload');
$p->exec("UPDATE jobs SET output='private output' WHERE id=51001");
$native=review_seed_native($p);
if (defined('EXECUTION_REVIEW_PAGE_FIXTURE')) return;
// An automatically settled native delivery is history, even in script mode.
intake_sql($p,"UPDATE endpoint_shell_actions SET mode='script',terminal_json=JSON_OBJECT('version',2) WHERE job_id=?",[$prior['job_id']]);
$linkedItems=execution_review_list($p,$prior['agent_id']);
check(array_column($linkedItems,'why','kind')===['delivered'=>'automatic','native'=>'native_automatic']
    && array_column($linkedItems,'can')===[null,null],'Both linked commands describe automatic close after restart');
$receipt=intake_sql($p,'SELECT job_id,generation,script_sha256 FROM repair_executions WHERE job_id=?',[$prior['job_id']])->fetch();
mp_audit_write($p,1,null,$prior['agent_id'],'repair_auto_settled',repair_settlement_detail($receipt).'reboot_proven','',true);
check(execution_review_list($p,$prior['agent_id'])===[],'automatically settled linked native work stays off the page');
$job=$p->query('SELECT * FROM jobs WHERE id=51001')->fetch();
$shell=$p->query('SELECT * FROM endpoint_shell_actions WHERE agent_id=501')->fetch();
$detail='job=51001 generation=0 picked='.$job['picked_at'].' sha='.hash('sha256','private payload').' client=1 outcome=ended_unknown basis=reboot_proven_admin';
$nativeDetail='shell='.$native.' started='.$shell['expires_at'].' sha='.hash('sha256','private script').' client=1 outcome=ended_unknown basis=reboot_proven_admin';
$selection=review_selection($p);
check(array_keys($selection['items'])===[hash('sha256',$detail),hash('sha256',$nativeDetail)] && review_blocked($p),'exact delivery tokens and initial refusal');
$adminBar=review_bar($p,true);
$techBar=review_bar($p,false);
check(execution_review_notice($p,501)===2 && str_contains($adminBar,'execution_review.php?id=501')
    && preg_replace('/\s+/',' ',trim(strip_tags($adminBar)))==='This computer has old commands that stop new scripts. Review old commands','admin bar and link');
check(!str_contains($techBar,'<a ') && preg_replace('/\s+/',' ',trim(strip_tags($techBar)))===
    'This computer has old commands that stop new scripts. Ask an administrator to review them.','technician bar has advice only');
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
    $last=(int)$p->query('SELECT COALESCE(MAX(id),0) FROM audit_log')->fetchColumn();
    $result=execution_review_apply($p,$aid,$uid,$request??$selection);
    check($result && !array_intersect(['closed','cancelled'],$result) && review_audits($p)===$before
        && review_blocked($p),$label);
    if (in_array('access',$result,true)) {
        $rows=intake_sql($p,"SELECT tenant_id,agent_id,user_id,actor_type,detail FROM audit_log
            WHERE id>? AND action='execution_review_refused'",[$last])->fetchAll(PDO::FETCH_ASSOC);
        if ($aid!==501) {
            check(!$rows,'no audit is attached to a missing or foreign computer');
        } else {
            check(count($rows)===1 && (int)$rows[0]['tenant_id']===1 && (int)$rows[0]['agent_id']===501
                && $rows[0]['detail']==='refused='.count($result).' reasons=access','one scoped access refusal for '.$label);
            if (ai_staff_current()!==null) check($rows[0]['actor_type']==='ai_staff','AI refusal keeps AI attribution');
            elseif ($uid===503) check($rows[0]['user_id']===null,'no foreign user in the audit');
            else check((int)$rows[0]['user_id']===$uid,'refused person is identified within their own tenant');
        }
    }
};
foreach ([
    'DELETE FROM agent_metrics_latest',
    'UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP()-INTERVAL 121 SECOND',
    'UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP()+INTERVAL 300 SECOND',
    'UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 301 SECOND WHERE id=501',
    'UPDATE agents SET last_seen_at=UTC_TIMESTAMP()+INTERVAL 300 SECOND WHERE id=501',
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
$refuse('missing computer',1,599);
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
    "delivered_via='realtime'","delivered_via='invalid'","script_run_id=501"] as $change) {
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
check(array_column(execution_review_list($p,501),'why','kind')['native']==='contact','Other linked actions keep contact advice');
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
foreach ([610=>'paused_at=UTC_TIMESTAMP()',611=>'closed_at=UTC_TIMESTAMP()',612=>'cancel_requested_at=UTC_TIMESTAMP()',
    613=>'expires_at=UTC_TIMESTAMP()',614=>"phase='pilot',pilot_agent_id=3",615=>"phase='awaiting_release'"] as $id=>$change) {
    review_wait($p,$id);
    intake_sql($p,"UPDATE script_runs SET $change WHERE id=?",[$id]);
}
foreach ([616=>"state='cancelled'",617=>'job_id=51001',618=>'sent_at=UTC_TIMESTAMP()'] as $id=>$change) {
    review_wait($p,$id);
    intake_sql($p,"UPDATE script_run_targets SET $change WHERE run_id=?",[$id]);
}
check(execution_review_waiting($p,501,false)===[],'only pending unsent targets in an open, unpaused and released phase can start');
review_wait($p,603);
$count=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
check(in_array('waiting',execution_review_apply($p,501,1,$selection),true)
    && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$count,'new waiting run stops all writes');
review_wait($p,605,reason:'computer_busy');
review_wait($p,606,reason:'');
$p->exec("UPDATE script_runs SET phase='pilot',pilot_agent_id=501 WHERE id=605");
$p->exec("UPDATE script_runs SET phase='rest' WHERE id=606");
check(array_keys(execution_review_waiting($p,501,false))===[603,605,606],'guard, busy and unconsidered targets are all listed');
$selection=review_selection($p);
check(westy_queue_session_blocker($p)!==null,'closed case probe occupies scheduling slot');
check(array_values(execution_review_apply($p,501,1,$selection))===['closed','closed'],'both exact commands closed');
execution_review_apply($p,501,1,$selection);
check($p->query("SELECT detail FROM audit_log WHERE action='execution_closed_unknown' AND user_id=1 AND agent_id=501
    AND tenant_id=1 AND actor_type='user' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)===[$detail,$nativeDetail],'exact records once, even on replay');
check(!review_blocked($p) && execution_review_notice($p,501)===0 && westy_queue_session_blocker($p)===null,'device and prior-probe checks clear');
// Only the shared cleanup's own discovery decision may hide an unpicked receipt.
repair_test_seed_unknown_job($p,50997,501,'Synthetic expired reservation');
$p->exec('UPDATE jobs SET picked_at=NULL WHERE id=50997');
$p->exec("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_kind,owner_token,script_sha256,expires_at)
    SELECT 1,501,1,suite_customer_id,50997,'schedule',SHA2('fixture schedule',256),SHA2('Synthetic expired reservation',256),
    UTC_TIMESTAMP()-INTERVAL 2 HOUR FROM clients WHERE id=1");
check(execution_review_list($p,501)===[] && execution_review_notice($p,501)===0
    && $p->query('SELECT refused_at FROM repair_executions WHERE job_id=50997')->fetchColumn()===null,
    'review omits cleanup candidates without performing the cleanup');
$p->exec("UPDATE repair_executions SET owner_kind='operator' WHERE job_id=50997");
check(execution_review_list($p,501)[0]['why']==='contact','unpicked receipt outside the cleanup stays read-only');
$p->exec('DELETE FROM repair_executions WHERE job_id=50997');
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
repair_test_seed_unknown_job($p,50998,501,'Synthetic real-time delivery');
$p->exec("UPDATE jobs SET delivered_via='realtime' WHERE id=50998");
$rt=review_selection($p);
$p->exec('UPDATE agent_metrics_latest SET uptime_secs=7200 WHERE agent_id=501');
$refuse('real-time delivery still needs a restart',1,501,$rt);
$p->exec('UPDATE agent_metrics_latest SET uptime_secs=60,sampled_at=UTC_TIMESTAMP() WHERE agent_id=501');
check(array_values(execution_review_apply($p,501,1,$rt))===['closed'] && execution_closed_by_admin($p,501,50998)
    && !review_blocked($p) && $p->query("SELECT 1 FROM jobs WHERE id=50998 AND status='expired' AND exit_code IS NULL")->fetchColumn(),
    'freshly reviewed real-time delivery closes without supplying a result');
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
$p->exec("UPDATE jobs SET status='running',finished_at=NULL WHERE id=51002");
$active=review_seed_native($p);
intake_sql($p,"UPDATE endpoint_shell_actions SET state='running',expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE WHERE action_id=?",[$active]);
check(count(execution_review_list($p,501))===2 && execution_review_notice($p,501)===0 && review_bar($p,true)===''
    && review_bar($p,false)==='','live jobs and live Companion actions never show the old-command bar');
intake_sql($p,"UPDATE endpoint_shell_actions SET state='cancelled' WHERE action_id=?",[$active]);
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL,created_at=UTC_TIMESTAMP()-INTERVAL 24 HOUR WHERE id=51002");
$dayOld=review_selection($p);
check(execution_review_notice($p,501)===1 && reset($dayOld['items'])['can']==='cancel','at 24 hours an unsent job is reviewable');
$p->exec("UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 10 SECOND WHERE id=51002");
$young=execution_review_list($p,501)[0];
check($young['can']===null && $young['why']==='progress' && review_bar($p,true)==='' && review_bar($p,false)==='',
    'fresh queue is visible only as progress');
$refuse('a young job cannot be cancelled at confirmation',1,501,$dayOld);
$p->exec("UPDATE jobs SET delivered_via='realtime' WHERE id=51002");
$young=execution_review_list($p,501)[0];
check($young['kind']==='other' && $young['can']===null && $young['why']==='progress' && !$young['sent']
    && array_values(execution_review_apply($p,501,1,$dayOld))===['changed'],
    'a young real-time queue is neither cancellable nor evidence of pickup');
$p->exec("UPDATE jobs SET delivered_via='poll',created_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE id=51002");
foreach (range(51003,51006) as $id) {
    repair_test_seed_unknown_job($p,$id,501,'not sent');
    intake_sql($p,"UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL,created_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE id=?",[$id]);
}
$cancel=review_selection($p);
review_wait($p,620,reason:'computer_busy');
$before=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
check(array_values(execution_review_apply($p,501,1,$cancel))===array_fill(0,5,'waiting')
    && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$before
    && (int)$p->query("SELECT COUNT(*) FROM jobs WHERE agent_id=501 AND status='queued'")->fetchColumn()===5,
    'a new busy target aborts the whole cancellation without any writes');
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

// A fresh uptime sample cannot make these platforms eligible for a close.
foreach ([51101=>'macOS',51102=>'Linux'] as $id=>$os) {
    $p->exec("UPDATE agents SET os_name='Windows 11',last_seen_at=UTC_TIMESTAMP() WHERE id=501");
    $p->exec('REPLACE INTO agent_metrics_latest VALUES(501,30,UTC_TIMESTAMP())');
    repair_test_seed_unknown_job($p,$id,501,'Synthetic cross-platform test');
    $delivery=review_selection($p);
    intake_sql($p,'UPDATE agents SET os_name=? WHERE id=501',[$os]);
    check(array_values(execution_review_apply($p,501,1,$delivery))===['no_reading'] && review_blocked($p)
        && !execution_closed_by_admin($p,501,$id),$os.' refuses a close even with a fresh reading');
    intake_sql($p,"UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL,created_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE id=?",[$id]);
    check(array_values(execution_review_apply($p,501,1,review_selection($p)))===['cancelled'] && !review_blocked($p),
        $os.' can still cancel an old poll-only job');
}

$p->exec("UPDATE agents SET os_name='Windows 11',capabilities_json='[\"powershell_jobs\"]',agent_version='1.24.0' WHERE id=501");
repair_test_seed_unknown_job($p,51103,501,'Synthetic waiting script');
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL,created_at=UTC_TIMESTAMP()-INTERVAL 7 DAY WHERE id=51103");
check(execution_review_notice($p,501)===1 && review_blocked($p),'A waiting script appears before expiry');
check(repair_execution_expire_stale_queue_tick($p)['expired']===1 && execution_review_list($p,501)===[]
    && review_bar($p,true)==='' && !review_blocked($p),'Expiry clears the old command and the warning');
$next=mp_job_insert($p,501,1,'powershell','Synthetic new script');
check($next>51103 && intake_sql($p,'SELECT status FROM jobs WHERE id=?',[$next])->fetchColumn()==='queued',
    'The computer admits a new script');

// Use the real historical validator and its synthetic evidence in the disposable fixture.
function fence_transaction(PDO $pdo, callable $test): mixed
{
    $pdo->beginTransaction();
    try { return $test(); }
    finally { $pdo->rollBack(); }
}
fence_seed_closeout($p,$root,$customer);
$device=execution_review_agent($p,3,false);
require_once $root.'/lib/script_run_controls.php';
$cronWait=static fn()=>script_run_recheck_wait($p,['paused_at'=>null],['reason_code'=>'execution_guard_deny'],
    $device,[['suite_subject'=>'fence-staff']]);
check(array_column(execution_review_list($p,3),'ref')===[41001] && !$p->inTransaction(),
    'An expired delivery without closeout remains visible');
check($cronWait()==='execution_guard_deny' && !$p->inTransaction(),'Cron retains the unresolved hold before closeout');
fence_reconcile($p);
check($cronWait()==='' && !$p->inTransaction(),'Cron recognizes recorded closeout without leaving a transaction open');
try {
    repair_reconciliation_released($p,41001,false);
    check(false,'Locking receipt validation must require an existing transaction');
} catch (LogicException $e) {
    check($e->getMessage()==='Reconciliation requires an ownership transaction' && !$p->inTransaction(),
        'A recorded closeout never starts a transaction for a locking read');
}
foreach ([false,true] as $snapshot) {
    try {
        repair_reconciliation_context($p,41001,false,true,$snapshot);
        check(false,'Unowned reconciliation must throw');
    } catch (LogicException $e) {
        check($e->getMessage()==='Reconciliation requires an ownership transaction','Ownership required even for snapshots');
    }
}
check(execution_review_collect($p,$device,false)['items']===[] && !$p->inTransaction(),'Page excludes recorded closeout');
check(execution_review_list($p,3)===[] && !$p->inTransaction(),'List excludes recorded closeout');
check(execution_review_notice($p,3)===0 && review_bar($p,true,3)==='' && !$p->inTransaction(),'Closed delivery has no notice');
$history=execution_review_jobs($p,3,null,false);
check(!script_run_guard_waiting($p,3,false,[],$history,false) && !$p->inTransaction(),'Advisory recheck recognizes closeout');
$p->beginTransaction();
try {
    $p->exec('SAVEPOINT review_caller');
    check(execution_review_list($p,3)===[] && review_bar($p,true,3)===''
        && !script_run_guard_waiting($p,3,false,[],$history,false) && $p->inTransaction(),'Caller retains transaction');
    $p->exec('ROLLBACK TO SAVEPOINT review_caller');
} finally { $p->rollBack(); }

// A wrong-shaped manifest raises TypeError inside the receipt snapshot.
$manifestPath=$root.'/resources/repair_reconciliation_20260917.json';
$manifestBody=file_get_contents($manifestPath);
$noticeLog=$root.'/review-notice.log';
$previousLog=ini_set('error_log',$noticeLog);
try {
    // execution_review_notice calls execution_review_agent, whose first operation is prepare().
    $missingColumn=new PDOException('Synthetic missing column');
    $missingColumn->errorInfo=['42S22',1054,'Synthetic missing column'];
    foreach ([new TenantScopeMissing(),new TenantNotScoped(),new LogicException('Synthetic private detail'),$missingColumn] as $failure) {
        $reader=new class($failure) extends PDO {
            public bool $attempted=false;
            public function __construct(private Throwable $failure) {}
            public function prepare(string $query, array $options=[]): PDOStatement|false
            {
                $this->attempted=true;
                throw $this->failure;
            }
        };
        file_put_contents($noticeLog,'');
        $caught=null;
        ob_start();
        try { execution_review_bar($reader,3,true); }
        catch (Throwable $e) { $caught=$e; }
        finally { $output=ob_get_clean(); }
        $lines=file($noticeLog,FILE_IGNORE_NEW_LINES);
        check($reader->attempted && $output==='', $failure::class.' occurs during notice read with no output');
        if ($failure instanceof PDOException) {
            check($caught===null && $lines===[], 'PDOException suppresses the notice without logging');
        } elseif ($failure::class===LogicException::class) {
            $expected='Execution review notice failed: LogicException at '.basename(__FILE__).':'.$failure->getLine();
            check($caught===null && count($lines)===1 && preg_replace('/^\[[^\]]+\] /','',$lines[0])===$expected,
                'Plain LogicException is suppressed and logged once without its message');
        } else {
            check($caught===$failure && $lines===[], $failure::class.' propagates unchanged without logging');
        }
    }

    file_put_contents($noticeLog,'');
    file_put_contents($manifestPath,'null');
    check(review_bar($p,true,3)==='' && !$p->inTransaction(),'A failed notice leaves the page running with no output');
    $lines=file($noticeLog,FILE_IGNORE_NEW_LINES);
    check(count($lines)===1 && preg_match('/^(?:\\[[^\\]]+\\] )?Execution review notice failed: TypeError at repair_reconciliation[.]php:[1-9][0-9]*$/D',$lines[0])===1,
        'One notice log line contains only the exception class, file basename and line number');
} finally {
    ini_set('error_log',$previousLog);
    file_put_contents($manifestPath,$manifestBody);
    if (is_file($noticeLog)) unlink($noticeLog);
}
