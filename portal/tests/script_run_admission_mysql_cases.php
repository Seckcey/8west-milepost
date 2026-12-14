<?php
/** Included only by the guarded lifecycle suite, in its random disposable CI database. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || getenv('CI') !== 'true'
    || !in_array((string)getenv('MILEPOST_TEST_DB_HOST'), ['127.0.0.1', 'localhost'], true)
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES' || !isset($root, $schema, $p)
    || !preg_match('/^milepost_run_settlement_test_[a-f0-9]{12}$/D', $schema)) exit(2);
require_once $root . '/lib/script_run_admission.php';
require_once $root . '/lib/jobs.php';
// Only the additional source contracts reached by admission; no external service or agent.
$p->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) NULL');
$p->exec("ALTER TABLE scripts ADD platform VARCHAR(32) NOT NULL DEFAULT 'powershell', ADD risk_level VARCHAR(16) NOT NULL DEFAULT 'low',
    ADD generated_by_ai TINYINT NOT NULL DEFAULT 0, ADD review_required TINYINT NOT NULL DEFAULT 0,
    ADD ai_review_status VARCHAR(16) NOT NULL DEFAULT 'none'");
mp_test_execute_sql_file($p, mp_test_migration('2026-07-15_phase4a4_automation_approval_decisions.sql'));
$p->exec('ALTER TABLE automation_approval_decisions ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1,
    ADD INDEX idx_sra_tenant_subject(tenant_id,subject_type,subject_id,id)');
$p->exec('ALTER TABLE jobs MODIFY job_type VARCHAR(32) NOT NULL');
$p->exec('CREATE TABLE endpoint_shell_presence(tenant_id INT UNSIGNED NOT NULL) ENGINE=InnoDB');
$p->exec('CREATE TABLE endpoint_shell_preferences(tenant_id INT UNSIGNED NOT NULL,client_id INT UNSIGNED NOT NULL,
    subject VARCHAR(64) NOT NULL,tool_restrictions_json JSON NULL,PRIMARY KEY(tenant_id,client_id,subject)) ENGINE=InnoDB');
// Deny checks the native action's receipt binding, including its origin and expiry.
foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('endpoint_shell_v1.sql'))) as $sql) {
    if (str_starts_with($sql,'CREATE TABLE endpoint_shell_actions (')) $p->exec($sql);
}

function sra_switch(bool $enabled): void
{
    global $CONFIG, $config, $root;
    $CONFIG['script_runs'] = $config['script_runs'] = ['enabled' => $enabled];
    file_put_contents($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';');
}
function sra_reset(): void
{
    global $p;
    if ($p->inTransaction()) throw new LogicException('fixture leaked transaction');
    // Every row here belongs to this suite's disposable schema; the previous assertions completed.
    foreach (['script_run_targets','script_runs','repair_executions','jobs','audit_log','automation_approval_decisions',
        'endpoint_shell_preferences','endpoint_shell_actions'] as $table) $p->exec('DELETE FROM ' . $table);
    $p->exec("UPDATE users SET role='admin',is_active=1,suite_subject=CONCAT('synthetic-subject-',id)");
    $p->exec("UPDATE users SET role='tech' WHERE id=8");
    $p->exec("UPDATE agents SET client_id=IF(tenant_id=1,10,20),os_name='Windows 11',is_archived=0,isolated=0,
        capabilities_json='[\"powershell_jobs\"]',auth_token_hash=SHA2(CONCAT('synthetic-token-',id),256)");
    $p->exec("UPDATE scripts SET body='Write-Output fixture',version=1,generated_by_ai=0,review_required=0,
        ai_review_status='none',run_count=0");
    $p->exec("UPDATE scripts SET tenant_id=1 WHERE id=3");
    $p->exec("UPDATE tenants SET status='active'");
    sra_switch(true);
}
function sra_script(int $id=3): array
{
    global $p; $q=$p->prepare('SELECT * FROM scripts WHERE id=?');$q->execute([$id]);return $q->fetch();
}
function sra_approve(int $tenant=1, int $script=3, string $decision='approved'): void
{
    global $p;
    $row=sra_script($script);$fingerprint=automation_approval_script_fingerprint($row);
    srm_check(preg_match('/^[a-f0-9]{64}$/D',$fingerprint)===1,'approval fixture has a valid current fingerprint',
        ['script_id'=>$script,'tenant_id'=>$row['tenant_id'],'fingerprint'=>$fingerprint,
         'catalog_key'=>$row['catalog_key']??null,'catalog_revision'=>$row['catalog_revision']??null,
         'catalog_imported_at'=>$row['catalog_imported_at']??null]);
    $q=$p->prepare("INSERT INTO automation_approval_decisions(tenant_id,subject_type,subject_id,fingerprint,decision,decided_by)
        VALUES(?,'script',?,?,?,?)");
    $q->execute([$tenant,$script,$fingerprint,$decision,$tenant===1?7:9]);
}
function sra_seed(int $count=2, array $overrides=[]): int
{
    $overrides += ['approval_fingerprint'=>automation_approval_script_fingerprint(sra_script((int)($overrides['script_id']??3)))];
    return srm_seed($count,0,0,$overrides)[0];
}
function sra_claim(int $agent=1): ?array
{
    global $p;return script_run_claim($p,srm_row('agents',$agent));
}
function sra_native_action(string $origin,string $state): string
{
    global $p;
    $id=bin2hex(random_bytes(16));
    $q=$p->prepare("INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
        conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,expires_at)
        VALUES(?,1,10,1,?,'synthetic-subject-7',JSON_OBJECT('subject','synthetic-subject-7'),?,?,?,?,
        SHA2('synthetic request',256),SHA2('synthetic script',256),'script','Synthetic native work',?,
        UTC_TIMESTAMP()-INTERVAL 2 MINUTE,TIMESTAMPADD(MINUTE,?,UTC_TIMESTAMP()))");
    $q->execute([$id,$id,$id,$id,$origin,$id,$state,$state==='unknown'?-1:5]);
    return $id;
}
function sra_empty(int $run, string $label): void
{
    global $p;
    srm_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE script_run_id=' . $run)->fetchColumn()===0
        && (int)$p->query('SELECT COUNT(*) FROM repair_executions')->fetchColumn()===0
        && srm_events($run,'dispatched')===0,$label);
}

sra_reset(); sra_approve(); $run=sra_seed(); sra_switch(false);
$before=[srm_row('script_runs',$run),srm_targets($run)];
srm_check(sra_claim()===null && script_run_heartbeat_hint($p,srm_row('agents',1))===0
    && $before===[srm_row('script_runs',$run),srm_targets($run)],'off means no hint, admission or mutation');
sra_switch(true);
$p->exec('RENAME TABLE repair_executions TO sra_saved_repairs');
try {srm_check(sra_claim()===null && script_run_heartbeat_hint($p,srm_row('agents',1))===0,
    'partial delivery storage suppresses admission/hint without breaking ordinary polling');}
finally {$p->exec('RENAME TABLE sra_saved_repairs TO repair_executions');}
srm_refuses(static fn()=>mp_job_insert($p,1,7,'powershell','Write-Output fixture',
    ['status'=>'queued','delivered_via'=>'poll','script_run_id'=>$run,'execution'=>['kind'=>'operator','subject_id'=>7]]),
    'a linked mint option outside ordered admission has no authority');
srm_check(script_run_heartbeat_hint($p,srm_row('agents',1))===1
    && $before===[srm_row('script_runs',$run),srm_targets($run)],'hint is advisory and read only');
foreach ([
    'idx_script_run_targets_tenant_slot'=>"tenant_id=1 AND state='sent' AND slot_expires_at>UTC_TIMESTAMP()",
    'idx_script_run_targets_tenant_sent'=>'tenant_id=1 AND sent_at>UTC_TIMESTAMP()-INTERVAL 60 SECOND',
    'idx_script_run_targets_run_state'=>"tenant_id=1 AND run_id=$run AND state='sent' AND slot_expires_at>UTC_TIMESTAMP()",
] as $index=>$where) {
    $plan=$p->query("EXPLAIN SELECT COUNT(*) FROM script_run_targets FORCE INDEX ($index) WHERE $where")->fetch();
    srm_check($plan['key']===$index,'budget uses '.$index,$plan);
}
$plan=$p->query("EXPLAIN SELECT st.run_id FROM script_run_targets st FORCE INDEX (idx_script_run_targets_agent_state)
    JOIN script_runs r ON r.id=st.run_id AND r.tenant_id=st.tenant_id WHERE st.tenant_id=1 AND r.tenant_id=1 AND st.agent_id=1
    AND st.state='pending' AND st.job_id IS NULL AND r.closed_at IS NULL AND r.paused_at IS NULL AND r.expires_at>UTC_TIMESTAMP()
    ORDER BY st.last_considered_at,st.run_id LIMIT 32")->fetchAll();
$targetPlan=array_values(array_filter($plan,static fn(array $row):bool=>$row['table']==='st'));
srm_check(count($targetPlan)===1 && $targetPlan[0]['key']==='idx_script_run_targets_agent_state','candidate uses agent/state index',['plan'=>$plan]);
$job=sra_claim();
srm_check($job!==null,'approved saved run actually claims', ['run'=>srm_row('script_runs',$run),'targets'=>srm_targets($run)]);
$stored=srm_row('jobs',(int)$job['id']);$target=srm_targets($run)[0];
$repair=$p->query('SELECT * FROM repair_executions WHERE job_id='.(int)$job['id'])->fetch();
srm_check($job['payload']==='Write-Output fixture' && $stored['status']==='running' && $stored['delivered_via']==='poll'
    && (int)$stored['created_by']===7 && (int)$stored['script_run_id']===$run
    && $target['sent_at']===$stored['picked_at'] && $target['sent_at']===$repair['delivered_at']
    && $target['slot_expires_at']===gmdate('Y-m-d H:i:s',strtotime($target['sent_at'].' UTC')+360)
    && $repair['expires_at']===gmdate('Y-m-d H:i:s',strtotime($target['sent_at'].' UTC')+300)
    && script_run_delivery_matches(srm_row('script_runs',$run),$target,$stored,$repair),'claim persists exact common delivery clock and canonical links');
srm_check(sra_claim()===null && srm_events($run,'dispatched')===1 && (int)sra_script()['run_count']===1,
    'duplicate poll cannot adopt or replay linked delivery');
$p->beginTransaction();
srm_check(!repair_execution_claim($p,(int)$job['id'],1),'job-first repair helper cannot borrow run authority');
$p->rollBack();
script_run_receive($p,srm_row('agents',1),(int)$job['id'],'done',0,'synthetic receipt');
srm_check(srm_targets($run)[0]['state']==='succeeded','new claim satisfies actual settlement delivery validation');

// Every gated type and both queued/running states, including realtime work, prevents mint.
foreach (script_run_busy_types() as $type) foreach (['queued','running'] as $status) {
    sra_reset();sra_approve();$run=sra_seed();
    $q=$p->prepare("INSERT INTO jobs(agent_id,created_by,job_type,payload,status,delivered_via,picked_at)
        VALUES(1,7,?,'synthetic busy',?,'realtime',IF(?='running',UTC_TIMESTAMP(),NULL))");
    $q->execute([$type,$status,$status]);$busy=(int)$p->lastInsertId();$prior=srm_row('jobs',$busy);
    srm_check(sra_claim()===null && srm_targets($run)[0]['reason_code']==='computer_busy'
        && srm_row('jobs',$busy)===$prior && script_run_heartbeat_hint($p,srm_row('agents',1))===0,'busy '.$type.'/'.$status);
    if ($status==='queued') {
        $waiting=script_runs_waiting_on_execution($p,1,false);
        srm_check(count($waiting)===1 && (int)$waiting[0]['id']===$run,'review includes run held by queued '.$type);
    }
    sra_empty($run,'busy leaves no linked job or reservation '.$type.'/'.$status);
}
sra_reset();sra_approve();$run=sra_seed();
sra_native_action('portal','running');
srm_check(sra_claim()===null && srm_targets($run)[0]['reason_code']==='computer_busy','active native shell prevents delivery');
sra_empty($run,'native busy does not mint');

// Current approval and exact body bytes, not the original snapshot, authorize each child.
foreach (['unreviewed','rejected','edited','fingerprint','ai','missing_storage','deleted'] as $case) {
    sra_reset(); if ($case!=='unreviewed') sra_approve(); $run=sra_seed();
    if($case==='rejected')sra_approve(1,3,'rejected');
    if($case==='edited')$p->exec("UPDATE scripts SET body='Write-Output changed' WHERE id=3");
    if($case==='fingerprint'){$p->exec('UPDATE scripts SET version=2 WHERE id=3');sra_approve();}
    if($case==='ai')$p->exec("UPDATE scripts SET generated_by_ai=1,review_required=1,ai_review_status='pending' WHERE id=3");
    if($case==='missing_storage')$p->exec('RENAME TABLE automation_approval_decisions TO sra_saved_decisions');
    if($case==='deleted')$p->exec('UPDATE script_runs SET script_id=NULL WHERE id='.$run);
    try {
        srm_check(sra_claim()===null,'catalog refusal '.$case);sra_empty($run,'catalog refusal is atomic '.$case);
        $targets=srm_targets($run);
        srm_check(in_array($case,['deleted','rejected'],true)
            ? $targets[0]['reason_code']==='script_withdrawn' && $targets[1]['state']==='not_started'
            : $targets[0]['state']==='pending' && $targets[0]['reason_code']!=='' && srm_row('script_runs',$run)['closed_at']===null,
            'withdrawal versus review hold '.$case);
    } finally {if($case==='missing_storage')$p->exec('RENAME TABLE sra_saved_decisions TO automation_approval_decisions');}
}
// Approval fingerprints normalize line endings; the exact-body hash still must match.
sra_reset();$p->exec("UPDATE scripts SET body=CONCAT('Write-Output fixture',CHAR(10)) WHERE id=3");sra_approve();
$script=sra_script();$run=sra_seed(2,['script_body'=>$script['body'],'script_sha256'=>hash('sha256',$script['body'])]);
$p->exec("UPDATE scripts SET body=REPLACE(body,CHAR(10),CONCAT(CHAR(13),CHAR(10))) WHERE id=3");
srm_check(sra_claim()===null && srm_targets($run)[0]['reason_code']==='script_version_changed','same fingerprint does not allow different exact bytes');

foreach (['creator_tech','actor_tech','creator_inactive','credential','client','isolated','platform','pilot','paused','deadline'] as $case) {
    sra_reset();sra_approve();$run=sra_seed(2,['admission_actor_id'=>9,'admission_actor_json'=>'{"id":9}']);
    // Use a distinct current same-tenant actor; no cross-tenant actor is silently adopted.
    $p->exec('UPDATE script_runs SET admission_actor_id=7,admission_actor_json=\'{"id":7}\' WHERE id='.$run);
    if($case==='creator_tech')$p->exec("UPDATE users SET role='tech' WHERE id=7");
    if($case==='actor_tech')$p->exec('UPDATE script_runs SET admission_actor_id=8,admission_actor_json=\'{"id":8}\' WHERE id='.$run);
    if($case==='creator_inactive')$p->exec('UPDATE users SET is_active=0 WHERE id=7');
    if($case==='credential')$p->exec("UPDATE agents SET auth_token_hash=SHA2('replacement',256) WHERE id=1");
    if($case==='client')$p->exec('UPDATE agents SET client_id=11 WHERE id=1');
    if($case==='isolated')$p->exec('UPDATE agents SET isolated=1 WHERE id=1');
    if($case==='platform')$p->exec("UPDATE agents SET os_name='Linux' WHERE id=1");
    if($case==='pilot')$p->exec("UPDATE script_runs SET phase='pilot',pilot_agent_id=2 WHERE id=$run");
    if($case==='paused')$p->exec("UPDATE script_runs SET paused_at=UTC_TIMESTAMP() WHERE id=$run");
    if($case==='deadline')$p->exec("UPDATE script_runs SET expires_at='2000-01-01' WHERE id=$run");
    srm_check(sra_claim()===null,'current admission boundary '.$case);sra_empty($run,'no child for '.$case);
}

// Each person's Deny is independent. Allow still admits ordinary work despite unknown history.
foreach ([7,8] as $denier) {
    sra_reset();sra_approve();$p->exec("UPDATE users SET role='admin' WHERE id=8");
    $run=sra_seed(2,['admission_actor_id'=>8,'admission_actor_json'=>'{"id":8}','admission_revision'=>4]);
    $p->exec("INSERT INTO jobs(agent_id,created_by,job_type,payload,status,picked_at) VALUES(1,7,'powershell','unknown','expired',UTC_TIMESTAMP())");
    $p->prepare('INSERT INTO endpoint_shell_preferences VALUES(1,10,?,?)')->execute(['synthetic-subject-'.$denier,'{"execution_guard":"deny"}']);
    srm_check(sra_claim()===null && srm_targets($run)[0]['reason_code']==='execution_guard_deny','personal Deny '.$denier);
    sra_empty($run,'Deny rolls back tentative mint '.$denier);
    $p->prepare('UPDATE endpoint_shell_preferences SET tool_restrictions_json=? WHERE subject=?')->execute(['{"execution_guard":"allow"}','synthetic-subject-'.$denier]);
    script_run_reconcile($p,$run);
    $job=sra_claim();$target=srm_targets($run)[0];
    $detail=json_decode($p->query("SELECT detail FROM audit_log WHERE action='script_run_dispatched' ORDER BY id DESC LIMIT 1")->fetchColumn(),true);
    srm_check($job!==null && $detail['creator_id']===7 && $detail['actor_id']===8 && $detail['admission_revision']===4
        && (int)json_decode($target['admission_actor_json'],true)['id']===8,'Allow preserves creator and acting-person attribution');
}

// The review screen only links to Cancel remaining work. The ordinary
// reconciler owns recovery, including a target parked by a native command.
require_once $root.'/lib/execution_review.php';
$p->exec('CREATE TEMPORARY TABLE agent_metrics_latest(agent_id INT PRIMARY KEY,uptime_secs BIGINT,sampled_at DATETIME)');
foreach ([true,false] as $cancelBeforeClose) {
    sra_reset();sra_approve();$run=sra_seed(1);
    $p->exec("INSERT INTO endpoint_shell_preferences VALUES(1,10,'synthetic-subject-7','{\"execution_guard\":\"deny\"}')");
    $aid=sra_native_action('companion','unknown');
    $p->exec('UPDATE endpoint_shell_actions SET created_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR,
        started_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR');
    $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=1');
    $p->exec('REPLACE INTO agent_metrics_latest VALUES(1,30,UTC_TIMESTAMP())');
    srm_check(sra_claim()===null && srm_targets($run)[0]['reason_code']==='execution_guard_deny','unknown native command parks run');
    $view=execution_review_snapshot($p,1);
    srm_check(array_keys($view['waiting'])===[$run],'waiting target listed for this computer');
    $selection=execution_review_selection($view,[$view['items'][0]['token']]);
    if ($cancelBeforeClose) script_run_cancel($p,$run,7);
    srm_check(array_values(execution_review_apply($p,1,7,$selection))===['closed']
        && srm_targets($run)[0]['job_id']===null,'close never sends or re-arms a run');
    $p->exec('UPDATE endpoint_shell_actions SET expires_at=expires_at+INTERVAL 1 SECOND');
    $shells=$p->query('SELECT * FROM endpoint_shell_actions')->fetchAll();
    srm_check(script_run_guard_waiting($p,1,false,$shells,[],false),'changed native delivery still blocks');
    $p->exec('UPDATE endpoint_shell_actions SET expires_at=expires_at-INTERVAL 1 SECOND');
    srm_check(!script_run_guard_waiting($p,1,false,$shells,[],false),'exact native record clears the wait');
    script_run_reconcile($p,$run);
    $next=sra_claim();
    srm_check($cancelBeforeClose ? ($next===null && srm_targets($run)[0]['job_id']===null)
        : ($next!==null && srm_targets($run)[0]['state']==='sent'),'only an uncancelled run resumes at reconciliation and poll');
}
$p->exec('DROP TEMPORARY TABLE agent_metrics_latest');

// Saved runs consider expired jobs only if picked. Check that distinction with a single gap.
$seedGap=static function()use($p):int{
    $p->exec("INSERT INTO endpoint_shell_preferences VALUES(1,10,'synthetic-subject-7','{\"execution_guard\":\"deny\"}')");
    $p->exec("INSERT INTO jobs(agent_id,job_type,payload,status,delivered_via) VALUES(1,'powershell','gap','expired','poll')");
    $gap=(int)$p->lastInsertId();
    $p->prepare("INSERT INTO repair_executions(tenant_id,agent_id,job_id,owner_kind,owner_token,script_sha256,expires_at)
        VALUES(1,1,?,'schedule',SHA2('fixture',256),SHA2('gap',256),UTC_TIMESTAMP()-INTERVAL 1 MINUTE)")->execute([$gap]);
    return $gap;
};
sra_reset();sra_approve();$run=sra_seed();$gap=$seedGap();
$p->beginTransaction();
try {
    $p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE');
    $p->query('SELECT id FROM agents WHERE tenant_id=1 AND id=1 FOR UPDATE');
    $p->exec("UPDATE jobs SET script_run_id=$run WHERE id=$gap");
    srm_check(!repair_execution_refuse_unsent($p,1,$gap)
        && $p->query("SELECT refused_at FROM repair_executions WHERE job_id=$gap")->fetchColumn()===null,
        'a linked job cannot be refused at the source');
    try {
        repair_execution_assert_idle($p,1);
        srm_check(false,'linked gap must still block');
    } catch (RepairExecutionRefused $e) { srm_check($e->state==='unknown_receipt','linked gap remains unresolved'); }
} finally { $p->rollBack(); }
srm_check(sra_claim()!==null && $p->query("SELECT refused_at FROM repair_executions WHERE job_id=$gap")->fetchColumn()===null,
    'an unpicked expired gap alone cannot park a new saved target even under Deny');
foreach ([false,true] as $sweepGap) {
    sra_reset();sra_approve();$run=sra_seed();$gap=$seedGap();
    script_run_admission_wait($p,srm_row('script_runs',$run),srm_targets($run)[0],'execution_guard_deny',gmdate('Y-m-d H:i:s'));
    $parked=srm_targets($run);
    srm_check($parked[0]['reason_code']==='execution_guard_deny' && sra_claim()===null,'existing Deny wait excludes poll');
    if ($sweepGap) srm_check(repair_execution_unsent_tick($p)['refused']===1,'sweep marks the only gap');
    srm_check(sra_claim()===null && srm_targets($run)===$parked,'poll and sweep cannot re-arm a parked target');
    script_run_reconcile($p,$run);
    srm_check(srm_targets($run)[0]['reason_code']==='' && sra_claim()!==null
        && ($p->query("SELECT refused_at FROM repair_executions WHERE job_id=$gap")->fetchColumn()!==null)===$sweepGap,
        'reconciliation re-arms an existing wait with or without the gap mark');
}
sra_reset();sra_approve();$run=sra_seed();$seedGap();
srm_check(repair_execution_unsent_tick($p)['refused']===1 && sra_claim()!==null,
    'an already refused undelivered job does not prevent a new saved run');

// Capacity-only requests make no parent/target writes; skip a full parent for another candidate.
sra_reset();sra_approve();$run=sra_seed(2,['concurrency_limit'=>1]);$job=sra_claim();
$before=[srm_row('script_runs',$run),srm_targets($run)];
srm_check(sra_claim(2)===null && script_run_heartbeat_hint($p,srm_row('agents',2))===0
    && $before===[srm_row('script_runs',$run),srm_targets($run)],'run capacity refuses without rotation');
$other=sra_seed();$job2=sra_claim(2);
srm_check($job2!==null && (int)srm_row('jobs',(int)$job2['id'])['script_run_id']===$other,'full first run does not starve later candidate');
foreach (['slots','minute'] as $budget) {
    sra_reset();sra_approve();$run=sra_seed();
    // Retained summaries belong to closed runs and deliberately have no job rows.
    for($i=0;$i<($budget==='slots'?25:60);$i++) {
        $history=sra_seed(1,['phase'=>'closed','closed_at'=>'2020-01-01','close_reason'=>'cancelled']);
        $p->exec("UPDATE script_run_targets SET state='".($budget==='slots'?'sent':'unknown')."',sent_at=UTC_TIMESTAMP(),
            slot_expires_at=".($budget==='slots'?'UTC_TIMESTAMP()+INTERVAL 360 SECOND':'NULL')." WHERE run_id=$history");
    }
    $before=[srm_row('script_runs',$run),srm_targets($run)];
    srm_check(sra_claim()===null && script_run_heartbeat_hint($p,srm_row('agents',1))===0
        && $before===[srm_row('script_runs',$run),srm_targets($run)],'tenant '.$budget.' includes closed/missing-job history without writes');
}
sra_reset();sra_approve();$run=sra_seed();$job=sra_claim();
$due=(string)$p->query('SELECT UTC_TIMESTAMP()-INTERVAL 360 SECOND')->fetchColumn();
$p->prepare('UPDATE jobs SET picked_at=? WHERE id=?')->execute([$due,(int)$job['id']]);
$p->prepare('UPDATE script_run_targets SET sent_at=?,slot_expires_at=DATE_ADD(?,INTERVAL 360 SECOND) WHERE run_id=? AND agent_id=1')
    ->execute([$due,$due,$run]);
$p->prepare('UPDATE repair_executions SET delivered_at=? WHERE job_id=?')->execute([$due,(int)$job['id']]);
srm_check(sra_claim(2)===null && srm_targets($run)[0]['state']==='unknown'
    && srm_row('script_runs',$run)['pause_reason']==='outcome_threshold','claim settles due siblings and pauses before another mint');

// Audit failure after job/repair/target writes rolls everything back, including run_count.
sra_reset();sra_approve();$run=sra_seed();$before=[srm_row('script_runs',$run),srm_targets($run)];
$p->exec("CREATE TRIGGER sra_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW
    BEGIN IF NEW.action='script_run_dispatched' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic dispatch audit failure'; END IF; END");
try {sra_claim();throw new LogicException('audit failure accepted');}
catch(PDOException $error){srm_check(str_contains($error->getMessage(),'synthetic dispatch audit failure'),'required audit failure propagates');}
finally{$p->exec('DROP TRIGGER sra_fail_audit');}
sra_empty($run,'audit rollback removes child and repair');
srm_check($before===[srm_row('script_runs',$run),srm_targets($run)] && (int)sra_script()['run_count']===0
    && ScriptRunAdmission::current($p)===null && !$p->inTransaction(),'audit rollback clears all delivery state and private authority');

// Workers report exact sessions and use round-4 row-wait/exit diagnostics.
file_put_contents($root.'/admission-worker.php', <<<'PHP'
<?php
declare(strict_types=1);
require __DIR__.'/lib/tenancy.php';require __DIR__.'/lib/script_run_admission.php';
tenant_bind((int)$argv[1]);$p=db();$p->exec('SET SESSION innodb_lock_wait_timeout=60');
$s=$p->query('SELECT CONNECTION_ID() AS connection,@@autocommit AS autocommit,@@transaction_isolation AS isolation,
    @@innodb_lock_wait_timeout AS lock_wait_timeout')->fetch();
foreach(['connection','autocommit','lock_wait_timeout'] as $key)$s[$key]=(int)$s[$key];
echo json_encode($s,JSON_THROW_ON_ERROR)."\n";fflush(STDOUT);
try{
    $q=$p->prepare('SELECT * FROM agents WHERE id=?');$q->execute([(int)$argv[2]]);
    $job=script_run_claim($p,$q->fetch());echo json_encode(['job'=>$job],JSON_THROW_ON_ERROR)."\n";
}catch(Throwable $e){fwrite(STDERR,get_class($e).': '.$e->getMessage());exit(1);}
PHP);
function sra_worker_job(array &$worker): ?array
{
    srm_finish_worker($worker);$lines=explode("\n",trim($worker['out']));$result=json_decode(end($lines),true);
    srm_worker_check(is_array($result)&&array_key_exists('job',$result),'claim worker returns result',$worker);return $result['job'];
}
sra_reset();sra_approve();$run=sra_seed();
$p->beginTransaction();$p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
$workers=[];
for($i=0;$i<2;$i++) {
    $workers[$i]=srm_start_worker([PHP_BINARY,$root.'/admission-worker.php','1','1']);
    srm_wait_on_tenant($workers[$i],$owner,'duplicate claim waits first on tenant');
}
$p->commit();$first=sra_worker_job($workers[0]);$second=sra_worker_job($workers[1]);
srm_check(($first===null)!==($second===null) && srm_events($run,'dispatched')===1
    && (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,'two polls mint exactly one child');

// Simultaneous different computers compete for the final run/tenant/rate allowance.
foreach (['run','tenant','minute'] as $limit) {
    sra_reset();sra_approve();$run=sra_seed(2,['concurrency_limit'=>$limit==='run'?1:25]);
    if($limit!=='run')for($i=0;$i<($limit==='tenant'?24:59);$i++){
        $history=sra_seed(1,['phase'=>'closed','closed_at'=>'2020-01-01','close_reason'=>'cancelled']);
        $p->exec("UPDATE script_run_targets SET state='".($limit==='tenant'?'sent':'unknown')."',sent_at=UTC_TIMESTAMP(),
            slot_expires_at=".($limit==='tenant'?'UTC_TIMESTAMP()+INTERVAL 360 SECOND':'NULL')." WHERE run_id=$history");
    }
    $p->beginTransaction();$p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();$workers=[];
    for($i=0;$i<2;$i++){
        $workers[$i]=srm_start_worker([PHP_BINARY,$root.'/admission-worker.php','1',(string)($i+1)]);
        srm_wait_on_tenant($workers[$i],$owner,$limit.' budget contenders wait on tenant');
    }
    $p->commit();$first=sra_worker_job($workers[0]);$second=sra_worker_job($workers[1]);
    srm_check(($first===null)!==($second===null)&&srm_events($run,'dispatched')===1,'one final '.$limit.' allowance across two sessions');
    foreach(srm_targets($run) as $target)if($target['state']==='pending')srm_check($target['last_considered_at']===null
        && $target['reason_code']==='','capacity loser does not rotate or rewrite target');
}

// Another producer winning the tenant mutex can queue an ExecGate job before admission.
sra_reset();sra_approve();$run=sra_seed();$p->beginTransaction();
$p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
$worker=srm_start_worker([PHP_BINARY,$root.'/admission-worker.php','1','1']);
srm_wait_on_tenant($worker,$owner,'claim waits behind another job producer');
$p->exec("INSERT INTO jobs(agent_id,created_by,job_type,payload,status) VALUES(1,7,'patch_install','synthetic patch','queued')");
$p->commit();srm_check(sra_worker_job($worker)===null && srm_targets($run)[0]['reason_code']==='computer_busy','queued patch wins admission race');
sra_empty($run,'busy race consumes no linked allowance');

// The winning Cancel commits before the waiting claim re-reads the run.
sra_reset();sra_approve();$run=sra_seed();$worker=[];
script_run_transaction($p,$run,static function(array $r,array $targets,array $tenant,string $now)use($p,$owner,$root,&$worker):void{
    $worker=srm_start_worker([PHP_BINARY,$root.'/admission-worker.php','1','1']);
    srm_wait_on_tenant($worker,$owner,'claim waits on cancellation tenant');
    $r['closed_at']=$now;$r['close_reason']='cancelled';$r['phase']='closed';
    script_run_fold_due($p,$r,$targets,[],[],$tenant,$now);script_run_finish($p,$r,$targets,$now,true);
});
srm_check(sra_worker_job($worker)===null,'committed cancellation wins claim race');sra_empty($run,'cancel race mints nothing');

// Shared built-in locks coexist across tenants. An exclusive helper/counter upgrade would block B.
sra_reset();$p->exec('UPDATE scripts SET tenant_id=NULL WHERE id=3');sra_approve(1);sra_approve(2);
$run=sra_seed();$other=srm_tenant(2,fn()=>sra_seed(1,['tenant_id'=>2,'created_by'=>9,'creator_snapshot_json'=>'{"id":9}',
    'admission_actor_id'=>9,'admission_actor_json'=>'{"id":9}']));
$p->beginTransaction();$p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
tenant_query($p,'SELECT id FROM script_runs WHERE tenant_id=1 AND id=? FOR UPDATE',[$run])->fetchAll();
tenant_query($p,'SELECT agent_id FROM script_run_targets WHERE tenant_id=1 AND run_id=? ORDER BY agent_id FOR UPDATE',[$run])->fetchAll();
mp_lock_builtin_script_shared($p,3);mp_lock_script_decisions_shared($p,3);
$worker=srm_start_worker([PHP_BINARY,$root.'/admission-worker.php','2','13']);
srm_worker_session($worker,$owner,'built-in claim session');
try {$job=sra_worker_job($worker);srm_worker_check($job!==null,'second tenant commits under first tenant shared catalog lock',$worker);}
finally {if($p->inTransaction())$p->rollBack();}
srm_check((int)sra_script()['run_count']===0,'built-in claim never upgrades shared lock for a global counter');

// An edit committed while the claim waits on catalog is re-read, not the earlier snapshot.
sra_reset();sra_approve();$run=sra_seed();$p->beginTransaction();
$p->query('SELECT id FROM scripts WHERE id=3 FOR UPDATE')->fetchAll();
$worker=srm_start_worker([PHP_BINARY,$root.'/admission-worker.php','1','1']);
srm_wait_on_row($worker,$owner,'claim waits on current catalog row','scripts','3');
$p->exec("UPDATE scripts SET version=2 WHERE id=3");$p->commit();
srm_check(sra_worker_job($worker)===null,'catalog edit wins waiting claim');sra_empty($run,'catalog race leaves no child');

// The human-created saved row authorizes a single claimed target without granting client-wide permission.
sra_reset();
$cleanup=array_column(mp_builtin_script_catalog(),'body','key')['maint_clear_temp'];
$p->prepare('UPDATE scripts SET body=? WHERE id=3 AND tenant_id=1')->execute([$cleanup]);
sra_approve();
$run=sra_seed(1,['script_body'=>$cleanup,'script_sha256'=>hash('sha256',$cleanup)]);
$job=sra_claim();
srm_check($job!==null && srm_targets($run)[0]['state']==='sent' && (int)srm_row('jobs',(int)$job['id'])['script_run_id']===$run
    && !westy_recipe_allowed($p,10,'maint_clear_temp') && sra_claim()===null,
    'an active admin frozen saved run mints one matching job and leaves client allow false');

// A saved run mints its child only at pickup. A retired script must settle without a child.
sra_reset();
$retired=array_column(mp_builtin_script_catalog(),'body','key')['fix_restart_overdue']."\r\n ";
$p->prepare('UPDATE scripts SET body=? WHERE id=3 AND tenant_id=1')->execute([$retired]);
sra_approve();
$run=sra_seed(1,['script_body'=>$retired,'script_sha256'=>hash('sha256',$retired)]);
srm_check(sra_claim()===null && srm_targets($run)[0]['state']==='unavailable'
    && srm_row('script_runs',$run)['settled_at']!==null && (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===0,
    'retired restart settles the saved run at admission without a delivery');

// Restore the parent suite's admission-off contract; later partial-schema assertions use a fresh PDO.
sra_reset();sra_switch(false);
