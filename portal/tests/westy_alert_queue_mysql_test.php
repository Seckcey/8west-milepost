<?php
/** Real queue/driver/dispatcher/lease transactions. Only presence, AI and Safeharbor are synthetic. */
declare(strict_types=1);
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
require __DIR__.'/repair_execution_mysql_test.php';
$p->exec('ALTER TABLE automation_approval_decisions ADD note TEXT NULL,ADD decided_by INT NULL,ADD decided_at DATETIME NULL');
$p->exec("ALTER TABLE agents ADD hostname VARCHAR(255) DEFAULT 'Fixture computer',ADD display_name VARCHAR(255) DEFAULT '',ADD heartbeat_secs INT DEFAULT 60,ADD os_version VARCHAR(80) DEFAULT '',ADD last_user VARCHAR(80) DEFAULT ''");
$p->exec('DROP TABLE westy_diag_probes');
$sql=file_get_contents(__DIR__.'/../db/migrations/2026-09-02_westy_diagnostics.sql');
preg_match('/CREATE TABLE IF NOT EXISTS westy_diag_probes \([\s\S]*?\) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;/',$sql,$definition);
$p->exec($definition[0]);
require_once __DIR__.'/sql_file.php';
mp_test_execute_sql_file($p,mp_test_migration('2026-08-10_phase7_t6_tenant_settings.sql'));
check(!westy_queue_installed($p),'all three absent tables preserve legacy behavior with queue off');
mp_test_execute_sql_file($p,mp_test_migration('2026-10-02_westy_alert_queue.sql'));
check((int)$p->query('SELECT (SELECT COUNT(*) FROM westy_alert_queues)+(SELECT COUNT(*) FROM westy_alert_queue_items)+(SELECT COUNT(*) FROM westy_queue_approvals)')->fetchColumn()===0,'queue migration creates empty tables without application rows');
check(westy_queue_installed($p),'actual additive queue schema is detected');
mp_test_execute_sql_file($p,mp_test_migration('2026-11-17_westy_tenant_sponsors.sql'));
s1_fixture_sponsor($p);
if (defined('WESTY_CASE_LOG_TEST_BOOTSTRAP') || defined('WESTY_CASE_LOG_RESET_TEST') || defined('WESTY_CASE_LOG_FAILURE_TEST')) {
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-20_westy_case_log.sql'));
    if (defined('WESTY_CASE_LOG_FAILURE_TEST')) $p->exec("CREATE TRIGGER s5_log_failure BEFORE INSERT ON westy_case_log_entries FOR EACH ROW BEGIN SET @s5_insert_attempts=COALESCE(@s5_insert_attempts,0)+1; SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic log unavailable'; END");
}
$p->exec('RENAME TABLE westy_alert_queues TO hidden_queue');
check(denied(static fn()=>westy_queue_installed(db())),'missing first table with feature off cannot downgrade remaining queue fences');
$p->exec('RENAME TABLE hidden_queue TO westy_alert_queues');
$p->exec("INSERT INTO users VALUES (2,1,1,'admin','auto'),(3,2,1,'admin','auto')");
$p->prepare('INSERT INTO clients VALUES (2,1,?)')->execute(['33333333-3333-4333-8333-333333333333']);
$p->exec("INSERT INTO agents (id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence) VALUES
 (3,1,1,'Windows 11','[\"powershell_jobs\"]','1.24.0',UTC_TIMESTAMP(),'online'),
 (4,1,1,'Windows 11','[\"powershell_jobs\"]','1.24.0','2026-01-01 00:00:00','offline'),
 (5,1,2,'Windows 11','[\"powershell_jobs\"]','1.24.0',UTC_TIMESTAMP(),'online')");
$p->exec("ALTER TABLE clients ADD name VARCHAR(255) NOT NULL DEFAULT 'Synthetic client'");
if(!is_dir($root.'/resources'))mkdir($root.'/resources',0700,true);
copy(__DIR__.'/../resources/repair_reconciliation_20260917.json',$root.'/resources/repair_reconciliation_20260917.json');

function queue_reset(): void {
    global $p,$remote;
    foreach(['westy_queue_approvals','westy_alert_queue_items','westy_alert_queues','repair_observations','westy_repair_attempts','repair_executions','westy_diag_probes','westy_alert_workflows','westy_diag_sessions','automation_run_outcomes','automation_runs','jobs','alert_state'] as $table) $p->exec('DELETE FROM '.$table);
    $p->exec('DELETE FROM alerts WHERE id>1');
    $p->exec("UPDATE alerts SET status='open',resolved_at=NULL WHERE id=1");
    $p->exec("UPDATE users SET is_active=1,westy_permission='auto' WHERE tenant_id=1");
    $p->exec('UPDATE agents SET client_id=1,tenant_id=1,is_archived=0 WHERE id=3');
    $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id IN (1,3,5)');
    $GLOBALS['CONFIG']['westy_queue']=['enabled'=>true];
    $GLOBALS['CONFIG']['repair_execution']=['enabled'=>true,'scope'=>'internal_pilot'];
    $GLOBALS['CONFIG']['westy_repairs']=['enabled'=>false];
    $GLOBALS['CONFIG']['westy_workflow']['agent_ids']=[1,3,4];
    $GLOBALS['queue_online']=true; $remote='working';
    unset($GLOBALS['queue_presence_hook'],$GLOBALS['queue_provider_hook']);
    $p->exec("INSERT INTO alerts (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES
      (100,3,'disk_free_gb:E:','disk_free_gb','E:','critical','open',UTC_TIMESTAMP(),'E: needs review'),
      (101,4,'disk_free_gb:E:','disk_free_gb','E:','critical','open',UTC_TIMESTAMP(),'Offline example'),
      (102,5,'disk_free_gb:E:','disk_free_gb','E:','critical','open',UTC_TIMESTAMP(),'Setup example'),
      (103,3,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Second eligible alert')");
}
function queue_item(array $q): array { return tenant_query(db(),'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? ORDER BY position LIMIT 1',[1,$q['id']])->fetch(); }
function queue_held_banner(PDO $p,int $agent,int $job): bool {
    $notice=repair_execution_hold_notice($p,$agent);
    return $notice!==null && $notice['job_id']===$job && $notice['text']===REPAIR_EXECUTION_HELD_TEXT
        && $notice['releases_at']>$notice['since'];
}
function queue_probe(array $q,string $script): array {
    $i=queue_item($q); $sid=(int)$i['session_id'];
    $probe=westy_diag_probe_add(db(),$sid,westy_diag_probe_count(db(),$sid)+1,'Synthetic hypothesis','Synthetic rationale',$script,'unknown','pending');
    westy_diag_session_set_open(db(),1,$sid,'awaiting_approval');
    return westy_queue_propose(db(),$i,'probe',(int)$probe['id'],$script,'Synthetic rationale');
}
function queue_start_one(): array {
    $q=westy_queue_start(db(),1,[100],westy_workflow_uuid()); westy_queue_tick(db()); return $q;
}
function queue_finish_job(int $job): void { db()->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP(),output='Synthetic successful result' WHERE id=?")->execute([$job]); }
if(defined('WESTY_POLICY_TEST_BOOTSTRAP'))return;

// Inject at the same device read the active driver performs, after it has acquired the session lock.
$faultPdo=new class($dsn.';dbname='.$schema,$config['db']['user'],$config['db']['pass'],$options) extends PDO {
    public ?Throwable $fault=null;
    public int $hits=0;
    public function prepare(string $query,array $options=[]):PDOStatement|false {
        if($this->fault!==null && str_contains($query,'SELECT id,client_id FROM agents WHERE id=? AND tenant_id=? FOR UPDATE')){
            ++$this->hits;throw $this->fault;
        }
        return parent::prepare($query,$options);
    }
};
foreach(['recovery','exhaustion','refusal','contention'] as $case){
    queue_reset();$q=queue_start_one();$i=queue_item($q);
    $audit=$p->prepare("SELECT detail FROM audit_log WHERE tenant_id=1 AND agent_id=? AND action='westy_queue_tick_error' AND detail LIKE ? ORDER BY id");
    $errors=static function()use($audit,$i):array{$audit->execute([$i['agent_id'],'item='.$i['id'].' %']);return $audit->fetchAll(PDO::FETCH_COLUMN);};
    $age=$p->prepare("UPDATE audit_log SET created_at=TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP()) WHERE tenant_id=1 AND action='westy_queue_tick_error' AND detail LIKE ?");
    $faultPdo->hits=0;
    $faultPdo->fault=match($case){'refusal'=>new WestyQueueRefused('permission_changed'),
        'contention'=>new PDOException('synthetic deadlock',40001),default=>new RuntimeException('private diagnostic text')};
    if($case==='contention'){
        $caught=false;try{westy_queue_tick_scoped($faultPdo);}catch(PDOException $e){$caught=$e===$faultPdo->fault;}
        check($caught && !$errors() && queue_item($q)['status']==='active','retryable database error propagates without spending a retry');
        continue;
    }
    westy_queue_tick_scoped($faultPdo);
    if($case==='refusal'){
        check(queue_item($q)['status']==='draining' && queue_item($q)['reason']==='permission_changed' && count($errors())===1,'refusal drains immediately');
        continue;
    }
    check(queue_item($q)['status']==='active' && $errors()===['item='.$i['id'].' class=RuntimeException'],'first error only records its class');
    westy_queue_tick_scoped($faultPdo);
    check($faultPdo->hits===1,'first retry waits sixty seconds');
    $age->execute([-61,'item='.$i['id'].' %']);
    if($case==='recovery'){
        $faultPdo->fault=null;$remote='resolved';
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved',pending_payload=NULL WHERE tenant_id=1 AND session_id=?")->execute([$i['session_id']]);
        westy_queue_tick_scoped($faultPdo);
        check(queue_item($q)['status']==='verified' && count($errors())===1,'recovered case finishes after one failure');
    }else{
        westy_queue_tick_scoped($faultPdo);
        $age->execute([-65,'item='.$i['id'].' %']);westy_queue_tick_scoped($faultPdo);
        check($faultPdo->hits===2 && queue_item($q)['status']==='active','second retry waits four minutes');
        $age->execute([-241,'item='.$i['id'].' %']);westy_queue_tick_scoped($faultPdo);$faultPdo->fault=null;
        for($n=0;$n<4 && queue_item($q)['status']==='draining';$n++)westy_queue_tick($p);
        check(queue_item($q)['status']==='needs_human' && count($errors())===3,'three transient errors drain to a human once');
    }
}

foreach(['script_signal'=>'script#12','baseline:mem'=>'mem'] as $rule=>$metric){
    queue_reset();
    $p->prepare("UPDATE alerts SET rule_key=?,metric_key=?,instance='' WHERE id=100")->execute([$rule,$metric]);
    $row=queue_item(queue_start_one());
    check($row['status']==='active' && $row['session_id']!==null,$rule.' starts without alert_changed');
    $p->beginTransaction();
    try{
        $p->exec("INSERT INTO policies VALUES(12,1,'{\"thresholds\":{\"cpu\":{\"critical\":5}}}')");
        $p->exec("INSERT INTO policy_assignments VALUES(12,1,12,'device',3,100,1)");
        $ctx=westy_queue_context($p,$row);
        check($row['rule_sha256']===westy_queue_rule_hash($ctx),'threshold changes do not change '.$row['rule_key']);
        $ctx['alert']['instance']='changed';
        check($row['rule_sha256']!==westy_queue_rule_hash($ctx),'identity binds instance for '.$row['rule_key']);
    }finally{$p->rollBack();}
}

foreach (['open'=>'needs_human','resolved'=>'alert_resolved'] as $status=>$reason) {
    queue_reset();
    $q=queue_start_one();
    $sid=(int)queue_item($q)['session_id'];
    if ($status==='resolved') $p->exec("UPDATE alerts SET status='resolved',resolved_at=UTC_TIMESTAMP() WHERE id=100");
    $GLOBALS['queue_handoff_receiver']=static fn()=>['ok'=>false,'error'=>'claim_refused','code'=>'human_owns_ticket'];
    try { westy_queue_tick($p); } finally { unset($GLOBALS['queue_handoff_receiver']); }
    $item=queue_item($q);
    check(westy_workflow_for_session($p,$sid)['last_error']==='claim_refused:human_owns_ticket'
        && westy_diag_session_get($p,1,$sid)['status']==='error' && $item['status']==='needs_human' && $item['reason']===$reason,
        "refused claim for an $status alert ends with $reason");
}

queue_reset();
$retireSid=westy_diag_session_create($p,1,1,3,'Synthetic exhausted claim','auto');
westy_workflow_attach($p,$retireSid,westy_workflow_alert($p,100));
$p->prepare("UPDATE westy_alert_workflows SET attempts=10,last_error='handoff_needs_operator' WHERE session_id=?")->execute([$retireSid]);
$retireW=westy_workflow_for_session($p,$retireSid);$retireHash=hash('sha256',$retireW['pending_payload']);$absenceCalls=0;
$absent=static function(string $raw) use(&$absenceCalls,$retireW):array {
    $absenceCalls++;$request=json_decode($raw,true);
    check($request['action']==='status' && $request['workflow_key']===$retireW['id'] && $request['expected_version']===0,'retirement queries the exact workflow without sending its old claim');
    return ['ok'=>false,'error'=>'workflow_not_found'];
};
check(denied(static fn()=>westy_workflow_retire_unclaimed(db(),$retireSid,3,$retireW['id'],$retireHash,'fixture',$absent)),'another tenant administrator cannot retire the session');
check(denied(static fn()=>westy_workflow_retire_unclaimed(db(),$retireSid,1,$retireW['id'],str_repeat('0',64),'fixture',$absent)),'changed original request refuses retirement');
check(denied(static fn()=>westy_workflow_retire_unclaimed(db(),$retireSid,1,$retireW['id'],$retireHash,'fixture',static fn()=>['ok'=>false,'error'=>'handoff_http_503'])),'transport failure is not evidence of remote absence');
check(westy_diag_session_get($p,1,$retireSid)['status']==='active','failed absence check changes no session state');
$probe=westy_diag_probe_add($p,$retireSid,1,'Synthetic','Synthetic','Get-Process','read_only','pending');
check(denied(static fn()=>westy_workflow_retire_unclaimed(db(),$retireSid,1,$retireW['id'],$retireHash,'fixture',$absent)),'even an unexecuted proposed command requires separate reconciliation');
$p->prepare('DELETE FROM westy_diag_probes WHERE id=?')->execute([$probe['id']]);
$retired=westy_workflow_retire_unclaimed($p,$retireSid,1,$retireW['id'],$retireHash,'fixture',$absent);
check(westy_workflow_operator_retired($retired) && $retired['pending_payload']===$retireW['pending_payload']
    && $retired['remote_state']==='unclaimed' && (int)$retired['remote_version']===0 && (int)$retired['attempts']===10,'retirement preserves original payload attempts and remote facts');
check(westy_diag_session_get($p,1,$retireSid)['status']==='aborted' && (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===0,'retirement closes only the local session and creates no job');
check((int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='westy_workflow_retire'")->fetchColumn()===1,'retirement records one attributable operator audit');
westy_queue_assert_no_sessions($p);
check(true,'verified retired handoff no longer blocks a new queue');
westy_workflow_retire_unclaimed($p,$retireSid,1,$retireW['id'],$retireHash,'fixture',$absent);
check($absenceCalls===1,'retirement retry does not contact Safeharbor or rewrite evidence');
westy_workflow_hold($p,$retireSid);
check(westy_workflow_operator_retired(westy_workflow_for_session($p,$retireSid)),'routine hold cannot erase operator retirement');
$replayed=false;westy_workflow_deliver($p,$retireSid,static function()use(&$replayed):array{$replayed=true;return [];});
check(!$replayed && !westy_workflow_can_work($p,$retireSid),'retired original claim cannot replay or authorize a command');
$p->prepare('UPDATE westy_alert_workflows SET pending_payload=CONCAT(pending_payload,?) WHERE session_id=?')->execute([' ',$retireSid]);
check(denied(static fn()=>westy_queue_assert_no_sessions(db())),'modified retired evidence restores the queue fence');


/* Exact historical reset: existing queue history stays evidence, same alert may start anew. */
queue_reset();
mp_test_execute_sql_file($p,mp_test_migration('2026-08-27_westy_failure_outbox.sql'));
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$GLOBALS['CONFIG']['westy_workflow']['tenant_slugs']=['8west'];
$oldQueue=queue_start_one();$oldItem=queue_item($oldQueue);$oldSid=(int)$oldItem['session_id'];
$p->prepare('UPDATE westy_alert_workflows SET attempts=10 WHERE session_id=?')->execute([$oldSid]);
westy_diag_session_close($p,1,$oldSid,'error',null);
westy_queue_finish_item($p,$oldItem,'needs_human','needs_human');westy_queue_tick($p);
$original=westy_workflow_for_session($p,$oldSid);
$originalSession=westy_diag_session_get($p,1,$oldSid);
$originalItem=queue_item($oldQueue);
$body='{"fixture":"old provider failure"}';$event=westy_workflow_uuid();
$p->prepare('INSERT INTO westy_failure_outbox (tenant_id,event_id,payload_json,payload_sha256,next_attempt_at) VALUES (1,?,?,?,UTC_TIMESTAMP())')->execute([$event,$body,hash('sha256',$body)]);
$failureId=(int)$p->lastInsertId();
mp_test_execute_sql_file($p,mp_test_migration('2026-07-28_svc_outbox.sql'));
$p->exec('ALTER TABLE svc_outbox ADD tenant_id INT UNSIGNED NOT NULL, MODIFY last_error VARCHAR(255) NULL DEFAULT NULL');
$p->exec("INSERT INTO svc_outbox (tenant_id,alert_id,event,payload_json,next_attempt_at) VALUES (1,100,'opened','{}',UTC_TIMESTAMP())");
$svcId=(int)$p->lastInsertId();
$scopeSessions=[$oldSid];
for($i=0;$i<5;$i++){
    $wid=westy_workflow_uuid();
    $p->prepare("INSERT INTO westy_diag_sessions (tenant_id,user_id,agent_id,status,workflow_key,closed_at) VALUES (1,1,3,'aborted',?,UTC_TIMESTAMP())")->execute([$wid]);$sid=(int)$p->lastInsertId();$scopeSessions[]=$sid;
    $p->prepare("INSERT INTO westy_alert_workflows (id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id) VALUES (?,1,?,3,?,'8west',?)")->execute([$wid,150+$i,$sid,$customer]);
    $w=westy_workflow_for_session($p,$sid);westy_workflow_enqueue($p,$w,'claim','Synthetic original first claim');
    $p->prepare('UPDATE westy_alert_workflows SET attempts=10 WHERE id=?')->execute([$wid]);
}
$plan=westy_reset_plan($p,1,$scopeSessions,[$failureId],'01a1488a-276e-7842-82d8-82fd83d4264e:01a19ef9-e444-7bc3-ac62-9e5576506b9e',false,[$svcId],$svcId);$planHash=westy_reset_hash($plan);
$receipt=['schema'=>'westy-ticket-reset-safeharbor-v1','event'=>'WESTY-TICKET-RESET-20261102','tenant_id'=>1,'tenant_slug'=>'8west','actor_user_id'=>1,'actor_role'=>'owner',
    'authorization_ref'=>'01a1488a-276e-7842-82d8-82fd83d4264e:01a19ef9-e444-7bc3-ac62-9e5576506b9e','run_key'=>str_repeat('a',32),'captured_at_utc'=>gmdate('c'),'completed'=>true,'protected_invariants_match'=>true,
    'deleted_ticket_ids'=>array_values(array_diff(range(142,3095),[146, 205, 206, 208, 209, 392, 423, 424, 433, 434, 614, 618, 768, 769, 781, 787, 788, 796, 800, 802, 811, 812, 814, 819, 821])),'deleted_count'=>2929,'retained_ticket_ids'=>[141,433,434,614,618,768,769,781,787,788,796,800,802,811,812,814,819,821],
    'scope'=>'safeharbor_ticket_delete','stage'=>'ticket_delete_verified_intake_held','stock_delete_done'=>true,
    'scope_choice_ref'=>'01a19f05-27b8-74a0-8990-0049455c3545',
    'deleted_ids_sha256'=>'ff47076a38d14d92dc0e209a82f91079c4aec420d128a2b2126c80b4cc04b492',
    'retained_ids_sha256'=>'ababa2791bf29aeb0c2bfb9c79030dadde95df4748da0807827b7e6a6e90b09e','retained_count'=>18,
    'db_audit'=>['tenant_id'=>1,'run_key'=>str_repeat('a',32),'actor_matches'=>true,'approved_ids_equal_audit_ids'=>true,'approved_ids_remaining'=>0,'protected_ids_in_audit'=>0],
    'execution'=>['unresolved_unknown_outcomes'=>0],'window'=>['SH_intake_state'=>'held_for_MP_reset'],
    'old_six'=>[['workflow_key'=>$original['id'],'session_id'=>$oldSid,'pending_sha256_mp_attested'=>hash('sha256',$original['pending_payload']),
        'original_event_key'=>json_decode($original['pending_payload'],true)['event_key'],'old_ticket_id'=>268,
        'workflow_rows_after'=>0,'original_receipt_rows_after'=>0,'old_ticket_rows_after'=>0,'evidence_kind'=>'synthetic_post_deletion_db_snapshot','captured_at_utc'=>gmdate('c')]]];
$receipt['old_six']=[];
foreach($plan['workflows'] as $i=>$entry)$receipt['old_six'][]=['session_id'=>$entry['session_id'],'workflow_key'=>$entry['workflow_id'],'original_event_key'=>$entry['original_event_key'],'pending_sha256_mp_attested'=>$entry['pending_sha256'],'old_ticket_id'=>268+$i,'workflow_rows_after'=>0,'original_receipt_rows_after'=>0,'old_ticket_rows_after'=>0,'evidence_kind'=>'synthetic_post_deletion_db_snapshot','captured_at_utc'=>gmdate('c')];
$receipt['delete_started_at_utc']=$receipt['delete_completed_at_utc']=$receipt['captured_at_utc'];
$receipt['db_audit']+=['table'=>'ticket_deletions','before_count'=>0,'after_count'=>2929,'ordered_full_rows_sha256'=>hash('sha256','synthetic deletion audit'),'deleted_at_min_utc'=>$receipt['captured_at_utc'],'deleted_at_max_utc'=>$receipt['captured_at_utc']];
$receipt['effects']['expected']=$receipt['effects']['observed']=['messages_removed'=>3734,'retained_messages'=>72,'attachment_rows_removed'=>0,'attachment_files_removed'=>0,'csat_removed'=>1,'email_threads_removed'=>0,'unsent_mail_cancelled'=>0,'sent_mail_rows_preserved'=>2,'sent_mail_links_detached'=>1,'westy_report_pointers_cleared'=>1,'ticket_deletions_added'=>2929];
$receipt['source_commit']=$receipt['runtime_release']=str_repeat('a',40);
$fixtureRef=['path'=>'synthetic-evidence.json','sha256'=>hash('sha256','synthetic evidence')];
$receipt['protected_invariants_ref']=$fixtureRef;
$receipt['execution']+=['evidence_ref'=>$fixtureRef,'request_count'=>30,'retry_count'=>0,'files_failed'=>0];
foreach(['preflight','final_baseline','workflow_mapping','MP_pre_reset_inventory','MP_quiescence_receipt','accepted_recovery','scoped_POST'] as $field)$receipt['bindings'][$field]=$fixtureRef;
$receipt['window']+=['global_lock_owner'=>'01a19ec3-90ef-72a2-bff7-5fd933caae5d','cutoff_utc'=>gmdate('c'),'actual_owner_pid_and_lock_receipt_ref'=>$fixtureRef,'SH_writer_hold_receipt_ref'=>$fixtureRef];
$receipt['workflow_history']=[];
foreach(array_diff($receipt['retained_ticket_ids'],[141,433,434]) as $ticket)$receipt['workflow_history'][]=[
    'workflow_key'=>westy_workflow_uuid(),'ticket_id'=>$ticket,'alert_key'=>'alert:'.$ticket,'workflow_state'=>'human_owned','version'=>2,
    'ticket_status'=>'open','disposition'=>'retain_immutable_history','post_present'=>true,'unchanged'=>true];
$receiptRaw=json_encode($receipt,JSON_THROW_ON_ERROR);$receiptHash=hash('sha256',$receiptRaw);
$resetOutcome=null;$apply=static function()use($p,$plan,$planHash,$receiptRaw,$receiptHash,&$resetOutcome){return westy_reset_apply($p,$plan,$planHash,$receiptRaw,$receiptHash,$resetOutcome);};
if (defined('WESTY_CASE_LOG_RESET_TEST')) {
    require_once $root.'/lib/westy_case_log.php';
    westy_case_log_step($p,$original['id'],'reset:retention','note','Synthetic retained reset evidence.',['system'=>true]);
    $s5ResetRows=westy_case_log_rows($p,$original['id']);
    check(count($s5ResetRows)>0,'M9 positive retained log control before actual reset');
}
check(westy_workflow_for_session($p,$oldSid)===$original && queue_item($oldQueue)===$originalItem,'preview changes no workflow or queue history');
check(denied(static fn()=>westy_reset_plan($p,3,[$oldSid],[],'01a1488a-276e-7842-82d8-82fd83d4264e:01a19ef9-e444-7bc3-ac62-9e5576506b9e')),'other tenant admin cannot preview reset');
check(denied(static fn()=>westy_reset_apply($p,$plan,str_repeat('0',64),$receiptRaw,$receiptHash)),'wrong manifest hash refuses reset');
check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$receiptRaw,str_repeat('0',64))),'wrong receipt hash refuses reset');
$badReceipt=json_encode(array_replace($receipt,['completed'=>false]));
check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$badReceipt,hash('sha256',$badReceipt))),'preflight receipt cannot authorize completed reset');
$bad=$plan;$bad['tenant_id']=2;
check(denied(static fn()=>westy_reset_apply($p,$bad,westy_reset_hash($bad),$receiptRaw,$receiptHash)),'wrong manifest tenant refuses reset');
$p->prepare("UPDATE westy_diag_sessions SET status='active' WHERE id=?")->execute([$oldSid]);
check(denied($apply),'in-flight selected session refuses reset');
$p->prepare("UPDATE westy_diag_sessions SET status='error' WHERE id=?")->execute([$oldSid]);
$p->prepare("UPDATE westy_alert_queue_items SET status='active' WHERE id=?")->execute([$oldItem['id']]);
check(denied($apply),'in-flight selected queue item refuses reset');
$p->prepare("UPDATE westy_alert_queue_items SET status='needs_human' WHERE id=?")->execute([$oldItem['id']]);
$probe=westy_diag_probe_add($p,$oldSid,1,'Synthetic','Synthetic','Get-Process','read_only','pending');
check(denied($apply),'command evidence is retained rather than deleted to make reset eligible');
$p->prepare('DELETE FROM westy_diag_probes WHERE id=?')->execute([$probe['id']]);
$p->prepare('UPDATE westy_alert_workflows SET pending_payload=CONCAT(pending_payload,?) WHERE id=?')->execute([' ',$original['id']]);
check(denied($apply),'changed pending bytes refuse reviewed reset');
$p->prepare('UPDATE westy_alert_workflows SET pending_payload=? WHERE id=?')->execute([$original['pending_payload'],$original['id']]);
$other->query("SELECT GET_LOCK('westy:1:queue',0)");
check(denied($apply),'another queue owner excludes operator apply');
$other->query("SELECT RELEASE_LOCK('westy:1:queue')");
$badReceipt=json_encode(array_replace($receipt,['deleted_ticket_ids'=>[],'deleted_count'=>0]));
check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$badReceipt,hash('sha256',$badReceipt))),'self-consistent empty receipt cannot authorize approved ticket reset');
$beforeAudit=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
$p->exec("CREATE TRIGGER reset_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW BEGIN IF NEW.action='westy_ticket_reset' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic failure'; END IF; END");
$auditFailure=false;try{$apply();}catch(PDOException $e){$auditFailure=$e->getCode()==='45000';}
check($auditFailure && $resetOutcome['state']==='rolled_back','failed header rolls archive chunks and mutation back together with acknowledged rollback');
$p->exec('DROP TRIGGER reset_audit_failure');
check((int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$beforeAudit && westy_workflow_for_session($p,$oldSid)===$original,'failed reset preserves workflow and audit history exactly');
$p->exec('ALTER TABLE jobs AUTO_INCREMENT=4446');
$unknownId=mp_job_insert($p,5,1,'powershell','synthetic unrelated command',['status'=>'running']);
check($unknownId===4446,'unrelated UNKNOWN fixture uses the canonical job mint');
$unknown=$p->query('SELECT * FROM jobs WHERE id=4446')->fetch();
foreach(['workflow_rows_after'=>1,'pending_sha256_mp_attested'=>str_repeat('0',64),'old_ticket_id'=>141,'original_event_key'=>westy_workflow_uuid()] as $field=>$value){
    $badReceipt=$receipt;$badReceipt['old_six'][0][$field]=$value;$badRaw=json_encode($badReceipt);
    check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$badRaw,hash('sha256',$badRaw))),'changed exact receipt target refuses reset: '.$field);
}
foreach(['workflow_history','protected_invariants_ref','source_commit','runtime_release','bindings'] as $field){
    $bad=$receipt;unset($bad[$field]);$badRaw=json_encode($bad,JSON_THROW_ON_ERROR);
    check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$badRaw,hash('sha256',$badRaw))),'missing agreed receipt evidence refuses reset: '.$field);
}
foreach(['audit','effects','time','execution_ref'] as $invalid){
    $bad=$receipt;
    if($invalid==='audit')$bad['db_audit']['after_count']=2928;
    if($invalid==='effects')$bad['effects']['observed']['retained_messages']=0;
    if($invalid==='time')$bad['delete_completed_at_utc']='2099-01-01T00:00:00Z';
    if($invalid==='execution_ref')unset($bad['execution']['evidence_ref']);
    $badRaw=json_encode($bad,JSON_THROW_ON_ERROR);
    check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$badRaw,hash('sha256',$badRaw))),'incomplete or inconsistent completed receipt refuses reset: '.$invalid);
}
$bad=$receipt;$bad['old_six'][]=$bad['old_six'][0];$badRaw=json_encode($bad,JSON_THROW_ON_ERROR);
check(denied(static fn()=>westy_reset_apply($p,$plan,$planHash,$badRaw,hash('sha256',$badRaw))),'extra old target cannot pass receipt exactness');
$p->exec("CREATE TRIGGER reset_late_failure BEFORE UPDATE ON svc_outbox FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic late failure'");
$lateFailure=false;try{$apply();}catch(PDOException $e){$lateFailure=$e->getCode()==='45000';}
$p->exec('DROP TRIGGER reset_late_failure');
check($lateFailure && westy_workflow_for_session($p,$oldSid)===$original && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$beforeAudit,'late failure rolls ledger deletion outbox retirement and entire archive back');
$p->exec("CREATE TRIGGER reset_corrupt_chunk BEFORE INSERT ON audit_log FOR EACH ROW BEGIN IF NEW.action='westy_ticket_reset_data' THEN SET NEW.detail=LEFT(NEW.detail,100); END IF; END");
check(denied($apply),'archive readback refuses truncated durable chunk before deletion');
$p->exec('DROP TRIGGER reset_corrupt_chunk');
check(westy_workflow_for_session($p,$oldSid)===$original && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$beforeAudit,'corrupt archive rollback retains original workflow and prior audit');
$result=$apply();check($result['applied']===true,'exact completed receipt resets terminal queued claim');
if (defined('WESTY_CASE_LOG_RESET_TEST')) {
    check(westy_case_log_rows($p,$original['id'])===$s5ResetRows,'M9 westy_reset_apply retains every log byte');
    check(westy_case_log_timeline($p,$oldSid)['rows']===$s5ResetRows,'M9 archived session still reads retained history');
}
$archive=westy_reset_archive_read($p,$planHash);
check(westy_reset_json($archive['data']['workflows'][0])===westy_reset_json($original),'archive round trip preserves every original workflow field and exact pending bytes');
check(westy_diag_session_get($p,1,$oldSid)===$originalSession && queue_item($oldQueue)===$originalItem,'session status times report key and queue evidence remain unchanged');
check($p->query('SELECT * FROM jobs WHERE id=4446')->fetch()===$unknown,'unrelated UNKNOWN job remains byte-identical and does not deny reset');
$failure=$p->query('SELECT * FROM westy_failure_outbox WHERE id='.$failureId)->fetch();
check($failure['payload_json']===$body && $failure['event_id']===$event && (int)$failure['attempts']===0 && $failure['dead_lettered_at']!==null && $failure['last_error']==='operator_ticket_reset','old failure retirement preserves bytes identity attempts and marks truthful no-replay disposition');
check((int)$p->query("SELECT MAX(CHAR_LENGTH(detail)) FROM audit_log WHERE action IN ('westy_ticket_reset','westy_ticket_reset_data')")->fetchColumn()<=512,'all archived audit fragments fit real512 storage');
$count=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
check($apply()['already_applied']===true && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$count,'exact repeated reset is zero-write and never duplicates evidence');
check(denied(static fn()=>westy_workflow_for_session($p,$oldSid)),'old session retains missing-workflow guard instead of legacy fallback');
$sent=false;westy_workflow_deliver($p,$oldSid,static function()use(&$sent){$sent=true;return [];});
check(!$sent,'old pending claim cannot be resent after ledger reset');
require_once $root.'/lib/svc_notify.php';
$service=$p->query('SELECT * FROM svc_outbox WHERE id='.$svcId)->fetch();
check($service['last_error']==='operator_ticket_reset' && (int)$service['attempts']===0 && $service['delivered_at']===null,'svc retirement preserves actual attempts and delivery facts');
$sentSvc=0;svc_dispatch_due($p,10,static function()use(&$sentSvc){$sentSvc++;return true;});
check($sentSvc===0,'marked old service event never enters due dispatch');
$p->exec("INSERT INTO svc_outbox (tenant_id,alert_id,event,payload_json,next_attempt_at) VALUES (1,100,'resolved','{}',UTC_TIMESTAMP()),(1,100,'resolved','{}',UTC_TIMESTAMP())");
$newSvc=(int)$p->lastInsertId();
svc_dispatch_due($p,10,static function()use(&$sentSvc,$p,$newSvc){$sentSvc++;$p->exec("UPDATE svc_outbox SET last_error='operator_ticket_reset' WHERE id=".($newSvc+1));return true;});
check($sentSvc===1,'fresh same-alert event delivers while locked recheck excludes a newly retired already-selected event');
check($apply()['already_applied']===true && $p->query('SELECT delivered_at FROM svc_outbox WHERE id='.$newSvc)->fetchColumn()!==null,'reset replay preserves newer delivered event beyond exact cutoff');
$newQueue=queue_start_one();$newItem=queue_item($newQueue);
check((int)$newItem['session_id']!==$oldSid && westy_workflow_for_session($p,(int)$newItem['session_id'])['id']!==$original['id'],'same old active alert starts a new session and workflow with new identities');
check($apply()['already_applied']===true && westy_workflow_for_session($p,(int)$newItem['session_id'])!==null,'retry cannot delete successor workflow for same alert');

// One combined rehearsal of the production row shape, still entirely synthetic.
queue_reset();
$p->exec("INSERT INTO alerts (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES (104,3,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic fourth'),(105,3,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic fifth')");
$selected=range(19,24);$preserved=range(1,16);$preservedTickets=array_values(array_diff($receipt['retained_ticket_ids'],[141,433,434]));
foreach(array_merge($preserved,$selected,[40]) as $sid){
    $foreign=$sid===40;$tidFixture=$foreign?2:1;$aidFixture=$foreign?2:3;$uidFixture=$foreign?3:1;$wid=westy_workflow_uuid();
    $selectedRow=in_array($sid,$selected,true);$retiredRow=$sid===4;$alertFixture=$selectedRow?100+$sid-19:1000+$sid;
    $state=$retiredRow||($selectedRow&&$sid%2===0)?'aborted':'error';
    $p->prepare('INSERT INTO westy_diag_sessions (id,tenant_id,user_id,agent_id,status,workflow_key,problem,permission_snapshot,closed_at) VALUES (?,?,?,?,?,?,?,\'auto\',UTC_TIMESTAMP())')->execute([$sid,$tidFixture,$uidFixture,$aidFixture,$state,$wid,'Synthetic retained evidence']);
    $p->prepare('INSERT INTO westy_alert_workflows (id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id) VALUES (?,?,?,?,?,?,?)')->execute([$wid,$tidFixture,$alertFixture,$aidFixture,$sid,$foreign?'other':'8west',$customer]);
    $w=$p->query('SELECT * FROM westy_alert_workflows WHERE session_id='.$sid)->fetch();
    if($selectedRow||$retiredRow){
        $pending=westy_reset_json(westy_workflow_payload($w,'claim','Synthetic original first claim'));
        $p->prepare('UPDATE westy_alert_workflows SET pending_payload=?,attempts=10,last_error=? WHERE id=?')->execute([$pending,$retiredRow?'operator_retired:'.hash('sha256',$pending):'synthetic transport failure',$wid]);
    }else{
        $ticket=$foreign?999:array_shift($preservedTickets);
        $p->prepare("UPDATE westy_alert_workflows SET remote_version=2,remote_state='human_owned',ticket_id=? WHERE id=?")->execute([$ticket,$wid]);
    }
}
$combinedQueue=westy_workflow_uuid();
$p->prepare("INSERT INTO westy_alert_queues (id,tenant_id,user_id,request_key,selection_sha256,status) VALUES (?,1,1,?,?,'completed')")->execute([$combinedQueue,westy_workflow_uuid(),westy_reset_hash(range(100,105))]);
foreach($selected as $i=>$sid)$p->prepare("INSERT INTO westy_alert_queue_items (tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,device_name,alert_message,status,session_id,finished_at) VALUES (1,?,?,?,3,1,?,'synthetic','Synthetic computer','Synthetic old alert','needs_human',?,UTC_TIMESTAMP())")->execute([$combinedQueue,$i+1,100+$i,$customer,$sid]);
westy_diag_probe_add($p,1,1,'Retained hypothesis','Retained rationale','synthetic evidence','unknown','pending');
$p->exec('ALTER TABLE jobs AUTO_INCREMENT=4446');
check(mp_job_insert($p,5,1,'powershell','synthetic unrelated UNKNOWN',['status'=>'running'])===4446,'combined UNKNOWN fixture is exactly4446');
$failures=[];
foreach([1,1,2] as $tidFixture){
    $payload=westy_reset_json(['synthetic_failure'=>westy_workflow_uuid()]);
    $p->prepare('INSERT INTO westy_failure_outbox (tenant_id,event_id,payload_json,payload_sha256,next_attempt_at) VALUES (?,?,?,?,UTC_TIMESTAMP())')->execute([$tidFixture,westy_workflow_uuid(),$payload,hash('sha256',$payload)]);
    if($tidFixture===1)$failures[]=(int)$p->lastInsertId();
}
$services=[];
for($n=0;$n<191;$n++){
    $tidFixture=$n===190?2:1;
    $p->prepare('INSERT INTO svc_outbox (tenant_id,alert_id,event,payload_json,next_attempt_at) VALUES (?,?,?,?,UTC_TIMESTAMP())')->execute([$tidFixture,100+$n%6,$n%2?'resolved':'opened',westy_reset_json(['synthetic_event'=>$n])]);
    if($n<189)$services[]=(int)$p->lastInsertId();
}
$allBefore=[];
foreach(['westy_alert_workflows','westy_diag_sessions','westy_alert_queues','westy_alert_queue_items','westy_diag_probes','repair_executions','jobs','users','clients','agents','westy_failure_outbox','svc_outbox'] as $table)$allBefore[$table]=$p->query('SELECT * FROM '.$table.' ORDER BY '.($table==='repair_executions'?'generation':'id'))->fetchAll();
$plan6=westy_reset_plan($p,1,$selected,$failures,$plan['authorization'],false,$services,max($services));$hash6=westy_reset_hash($plan6);
mkdir($root.'/cron',0700);copy(__DIR__.'/../cron/westy_reset_handoffs.php',$root.'/cron/westy_reset_handoffs.php');
$process=proc_open([PHP_BINARY,$root.'/cron/westy_reset_handoffs.php','--tenant=1','--user=1','--sessions='.implode(',',$selected),'--failures='.implode(',',$failures),'--svc-ids='.implode(',',$services),'--svc-cutoff='.max($services),'--authorization='.$plan['authorization']],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
$previewOut=stream_get_contents($pipes[1]);$previewError=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);$previewExit=proc_close($process);$preview=json_decode($previewOut,true);
check($previewExit===0&&$previewError===''&&($preview['applied']??null)===false&&($preview['manifest_sha256']??null)===$hash6,'actual CLI read-only preview returns the exact combined manifest');
$receipt6=$receipt;$receipt6['old_six']=[];
foreach($plan6['workflows'] as $i=>$entry)$receipt6['old_six'][]=['session_id'=>$entry['session_id'],'workflow_key'=>$entry['workflow_id'],'original_event_key'=>$entry['original_event_key'],'pending_sha256_mp_attested'=>$entry['pending_sha256'],'old_ticket_id'=>268+$i,'workflow_rows_after'=>0,'original_receipt_rows_after'=>0,'old_ticket_rows_after'=>0,'evidence_kind'=>'synthetic_post_deletion_db_snapshot','captured_at_utc'=>gmdate('c')];
$raw6=json_encode($receipt6,JSON_THROW_ON_ERROR);$receiptHash6=hash('sha256',$raw6);
class ResetOutcomeFixturePDO extends PDO {
    public bool $loseCommitAck=false;
    public bool $failUnlock=false;
    public function commit():bool { $ok=parent::commit();if($this->loseCommitAck)throw new PDOException('synthetic lost commit acknowledgement');return $ok; }
    public function prepare(string $query,array $options=[]):PDOStatement|false { if($this->failUnlock&&str_contains($query,'RELEASE_LOCK'))throw new PDOException('synthetic release failure');return parent::prepare($query,$options); }
}
$uncertain=new ResetOutcomeFixturePDO($dsn.';dbname='.$schema,$config['db']['user'],$config['db']['pass'],$options);$uncertain->loseCommitAck=true;
$outcome=null;$lost=false;try{westy_reset_apply($uncertain,$plan6,$hash6,$raw6,$receiptHash6,$outcome);}catch(PDOException $e){$lost=true;}
check($lost&&$outcome['state']==='unknown','lost COMMIT acknowledgement reports unknown even when the database committed');
$uncertain=null;
$reconciled=westy_reset_apply($p,$plan6,$hash6,$raw6,$receiptHash6);
check($reconciled['already_applied']&&$reconciled['outcome']==='already_applied','same-manifest fresh-connection reconciliation detects completed six-row reset');
$archive6=westy_reset_archive_read($p,$hash6)['data'];
check(count($archive6['workflows'])===6&&count($archive6['outbox_before'])===2&&count($archive6['svc_before'])===189,'combined archive contains all6 workflows2 failures189 service rows');
$beforeSelected=array_values(array_filter($allBefore['westy_alert_workflows'],static fn($w)=>in_array((int)$w['session_id'],$selected,true)));
usort($beforeSelected,static fn($a,$b)=>(int)$a['session_id']<=>(int)$b['session_id']);
check(westy_reset_hash($archive6['workflows'])===westy_reset_hash($beforeSelected),'all six complete workflow rows and pending bytes survive archive readback');
$expectedWorkflows=array_values(array_filter($allBefore['westy_alert_workflows'],static fn($w)=>!in_array((int)$w['session_id'],$selected,true)));
check(count($expectedWorkflows)===17&&$p->query('SELECT * FROM westy_alert_workflows ORDER BY id')->fetchAll()===$expectedWorkflows,'all16 retained ledgers including old retired plus other tenant are byte-identical');
foreach(['westy_diag_sessions','westy_alert_queues','westy_alert_queue_items','westy_diag_probes','repair_executions','jobs','users','clients','agents'] as $table){
    $after=$p->query('SELECT * FROM '.$table.' ORDER BY '.($table==='repair_executions'?'generation':'id'))->fetchAll();
    check(westy_reset_hash($after)===westy_reset_hash($allBefore[$table]),'combined reset preserves exact '.$table.' history and identity');
}
foreach(['svc_outbox','westy_failure_outbox'] as $table){
    $after=$p->query('SELECT * FROM '.$table.' ORDER BY id')->fetchAll();$expected=$allBefore[$table];
    foreach($expected as &$row){
        if(in_array((int)$row['id'],$table==='svc_outbox'?$services:$failures,true)){
            $row['last_error']='operator_ticket_reset';
            if($table==='westy_failure_outbox')$row['dead_lettered_at']=$after[array_search($row['id'],array_column($after,'id'),true)]['dead_lettered_at'];
        }
    }unset($row);
    check($after===$expected,'combined reset changes only exact selected '.$table.' disposition fields');
}
// Exercise the actual snapshot body without its HTTP exit, then the page's exact history lookup.
$apiSource=str_replace("\r\n","\n",file_get_contents(__DIR__.'/../public/api/assistant_diag.php'));$begin=strpos($apiSource,'function diag_snapshot(');$end=strpos($apiSource,"\n}\n",$begin)+3;
$snapshotSource=substr($apiSource,$begin,$end-$begin);
$snapshotSource=str_replace(['function diag_snapshot(','): void','json_out(['],['function reset_fixture_snapshot(','): array','return ['],$snapshotSource);
$snapshotSource=preg_replace('/\]\);\s*\}$/',"];\n}",$snapshotSource);eval($snapshotSource);
$pageSource=file_get_contents(__DIR__.'/../public/westy_diag.php');$begin=strpos($pageSource,'$resumeWorkflow =');$end=strpos($pageSource,'$workflowReady =',$begin);
$pageLookup=substr($pageSource,$begin,$end-$begin);
foreach([19,20] as $sid){
    $snapshot=reset_fixture_snapshot($p,1,1,$sid,null,true);
    check($snapshot['ok']&&$snapshot['read_only']&&$snapshot['workflow']['state']==='reset'&&$snapshot['status']===($sid===19?'error':'aborted'),'actual API snapshot reads archived '.$snapshot['status'].' session truthfully');
    $pdo=$p;$resumeSession=$sid;$alertId=0;eval($pageLookup);
    check($workflowMode&&$resumeWorkflow['state']==='reset','page history lookup accepts archived session'.$sid);
    check(denied(static fn()=>westy_workflow_for_session($p,$sid))&&denied(static fn()=>westy_workflow_can_work($p,$sid)),'archived session'.$sid.' remains refused by execution seams');
}
foreach([1=>'error',2=>'aborted'] as $sid=>$terminal){
    $p->prepare("INSERT INTO alerts (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES (?,3,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic live ticket')")->execute([1000+$sid]);
    $p->prepare('UPDATE westy_diag_sessions SET status=? WHERE id=?')->execute([$terminal,$sid]);
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='working',attempts=0,pending_payload=NULL,next_attempt_at=NULL WHERE session_id=?")->execute([$sid]);$remote='working';
    // This retained-case fixture must return its actual ticket, not the receiver's
    // default new-case ticket 10. Production must never accept a different case.
    $ticket=(int)westy_workflow_for_session($p,$sid)['ticket_id'];
    $GLOBALS['queue_handoff_receiver']=static function(string $body)use($ticket):array{
        $r=json_decode($body,true);
        return ['ok'=>true]+array_intersect_key($r,array_flip(['event_key','tenant_slug','customer_id','alert_key','workflow_key','action']))
            +['receipt_id'=>$r['action']==='status'?null:$r['event_key'],'version'=>$r['expected_version']+($r['action']==='status'?0:1),
                'state'=>$r['action']==='escalate'?'needs_human':'working','ticket_id'=>$ticket,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id='.$ticket];
    };
    $normal=reset_fixture_snapshot($p,1,1,$sid,null,false);
    check(!$normal['read_only']&&westy_workflow_for_session($p,$sid)['remote_state']==='needs_human','normal live-ledger '.$terminal.' action still reconciles and escalates its ticket');
    unset($GLOBALS['queue_handoff_receiver']);
}
$cleanupFailure=new ResetOutcomeFixturePDO($dsn.';dbname='.$schema,$config['db']['user'],$config['db']['pass'],$options);$cleanupFailure->failUnlock=true;
$known=westy_reset_apply($cleanupFailure,$plan6,$hash6,$raw6,$receiptHash6,$outcome);
check($known['already_applied']&&$known['outcome']==='already_applied'&&!$known['lock_release_confirmed'],'postcommit release failure preserves known result and reports incomplete cleanup');
$cleanupFailure=null;
$newQueue=queue_start_one();$freshItem=queue_item($newQueue);
check(!in_array((int)$freshItem['session_id'],$selected,true)&&westy_workflow_for_session($p,(int)$freshItem['session_id'])!==null,'combined reset admits a fresh same-alert session through ordinary queue start');

$p->exec("UPDATE tenants SET slug='test' WHERE id=1");$GLOBALS['CONFIG']['westy_workflow']['tenant_slugs']=['test'];

foreach (['start','poll','snapshot'] as $path) {
    queue_reset();
    $queueLock=diag_lock($p,'queue');
    $sid=westy_diag_session_create($p,1,1,3,'Synthetic staff claim','auto');
    $sessionLock=diag_lock($p,'session:'.$sid);
    check($queueLock!==null && $sessionLock!==null,'staff case holds queue and session locks');
    $GLOBALS['queue_handoff_receiver']=static fn()=>['ok'=>false,'error'=>'claim_refused','code'=>'human_owns_ticket'];
    try {
        westy_workflow_attach($p,$sid,westy_workflow_alert($p,100));
        $session=westy_diag_session_get($p,1,$sid);
        if ($path==='start') diag_advance($p,1,1,$session,diag_load_agent($p,1,3),null);
        if ($path==='poll') diag_poll_step($p,1,1,$session);
        if ($path!=='snapshot') check(westy_diag_session_get($p,1,$sid)['status']==='error',"staff $path closes before the snapshot");
        $snapshot=reset_fixture_snapshot($p,1,1,$sid,null,false);
        check($snapshot['status']==='error' && $snapshot['workflow']['state']==='ticket_handled'
            && !$snapshot['workflow']['handoff_pending'] && westy_queue_session_blocker($p)===null,
            "staff $path refusal stops polling and releases intake in the same pass");
    } finally {
        unset($GLOBALS['queue_handoff_receiver']);
        diag_unlock($p,$sessionLock);
        diag_unlock($p,$queueLock);
    }
}

// Windows answers an event query that matches nothing with an error. The case keeps it as an answer, and every other error as an error.
foreach (['No events were found that match the specified selection criteria.'=>ENDPOINT_SHELL_NOTHING,'Access is denied.'=>"[job status: error, exit code: 1]\n\nAccess is denied.\r\n"] as $said=>$kept) {
    queue_reset();
    $sid=westy_diag_session_create($p,1,1,3,'Synthetic event query','auto');$sessionLock=diag_lock($p,'session:'.$sid);
    $script=endpoint_shell_compile([['command'=>'Get-WinEvent','parameters'=>[['name'=>'LogName','values'=>['System']],['name'=>'MaxEvents','values'=>['30']]]]]);
    $p->prepare("INSERT INTO jobs(agent_id,created_by,job_type,payload,status,exit_code,output,finished_at) VALUES(3,1,'powershell',?,'error',1,?,UTC_TIMESTAMP())")->execute([$script,"\n$said\r\n"]);
    $job=(int)$p->lastInsertId();$probe=westy_diag_probe_add($p,$sid,1,'Synthetic hypothesis','Synthetic rationale',$script,'read_only','auto');
    westy_diag_probe_attach_job($p,(int)$probe['id'],$job);
    try{diag_poll_step($p,1,1,westy_diag_session_get($p,1,$sid));}finally{diag_unlock($p,$sessionLock);}
    $row=westy_diag_public_probes($p,1,$sid,3)[0];
    check(westy_diag_probes_for($p,$sid)[0]['result_excerpt']===$kept&&$row['result_excerpt']===$kept&&isset($row['execution']['found_nothing'])===($kept===ENDPOINT_SHELL_NOTHING),'the case keeps what an event query answered: '.json_encode([$row['result_excerpt'],$row['execution']]));
}

queue_reset();
$key=westy_workflow_uuid(); $q=westy_queue_start($p,1,[101,102,100,103],$key);
check(westy_queue_start($p,1,[101,102,100,103],$key)['id']===$q['id'],'duplicate Start reconciles the same durable queue');
check(denied(static fn()=>westy_queue_start(db(),1,[100],$key)),'same idempotency key cannot change its selection');
check(denied(static fn()=>westy_queue_start(db(),1,[100],westy_workflow_uuid())),'another Start cannot overlap active batch');
westy_queue_tick($p); westy_queue_tick($p); westy_queue_tick($p);
$items=westy_queue_snapshot($p,westy_queue_get($p,$q['id']))['items'];
check(array_column($items,'status')===['deferred','deferred','active','pending'],'mixed offline/setup/E: selection advances in exact selected order');
check($items[0]['reason']==='device_offline' && $items[1]['reason']==='client_not_enabled','honest per-item reasons survive browser departure');
check(westy_repair_recipe('disk_free_gb:E:')['catalog_key']==='maint_recycle_cleanup_e' && westy_repair_recipe('disk_free_gb:I:')===null,
    'E: selects only its own Recycle Bin cleanup and an unlisted drive never selects a repair');
check(repair_execution_required($p,3),'queue claim fences a non-pilot device without widening global scope');
check(denied(static fn()=>westy_queue_assert_start_free(db())),'active batch blocks single-alert/policy admission');

foreach (['pause','stop','skip','rebind','archive','move','sponsor'] as $race) {
    queue_reset(); $q=westy_queue_start($p,1,[100],westy_workflow_uuid()); $i=queue_item($q);
    $GLOBALS['queue_presence_hook']=static function () use($other,$q,$i,$race): void {
        if (in_array($race,['pause','stop','skip'],true)) westy_queue_control($other,$q['id'],2,'admin',$race,(int)$i['id']);
        if ($race==='rebind') $other->exec('UPDATE agents SET client_id=2 WHERE id=3');
        if ($race==='archive') $other->exec('UPDATE agents SET is_archived=1 WHERE id=3');
        if ($race==='move') $other->exec('UPDATE agents SET tenant_id=2 WHERE id=3');
        if ($race==='sponsor') $other->exec('UPDATE users SET is_active=0 WHERE id=1');
    };
    westy_queue_tick($p);
    check((int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===0,"$race during readiness prevents stale session and Safeharbor claim");
    if ($race==='skip') check(queue_item($q)['status']==='skipped','a stale readiness result preserves the newer Skip decision');
}

queue_reset();
$p->exec("INSERT INTO westy_diag_sessions (tenant_id,user_id,agent_id,status) VALUES (1,1,3,'active')");
check(denied(static fn()=>westy_queue_start(db(),1,[100],westy_workflow_uuid())),'existing active session refuses batch admission');
$p->exec("UPDATE westy_diag_sessions SET status='done'");
$old=mp_job_insert($p,3,1,'powershell','synthetic pre-pilot command');
$p->exec("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP() WHERE id=$old");
$legacyBefore=$p->query('SELECT * FROM jobs WHERE id='.$old)->fetch();
$q=westy_queue_start($p,1,[100],westy_workflow_uuid()); westy_queue_tick($p);
// This picked-up legacy command expired without a finish timestamp; its recent pickup starts the window.
check(queue_item($q)['status']==='deferred' && queue_item($q)['reason']==='device_busy' && queue_item($q)['session_id']===null
    && queue_held_banner($p,3,$old) && $p->query('SELECT * FROM jobs WHERE id='.$old)->fetch()===$legacyBefore,
    'the new queue case defers on the displayed legacy job without rewriting it');

queue_reset(); $q=queue_start_one();
$script='Write-Output "synthetic outside reviewed catalog"';
$a=queue_probe($q,$script); $i=queue_item($q);
check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===0,'unknown script only creates an exact approval card');
check(denied(static fn()=>westy_queue_decide(db(),$q['id'],1,'admin',(int)$a['id'],str_repeat('0',64),true)),'changed approval hash refuses');
$GLOBALS['queue_online']=false;
check(denied(static fn()=>westy_queue_decide(db(),$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true)),'offline approval refuses');
$p->exec("UPDATE westy_queue_approvals SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND");
westy_queue_decide($p,$q['id'],2,'admin',(int)$a['id'],$a['script_sha256'],false);
check($p->query('SELECT status FROM westy_queue_approvals')->fetchColumn()==='denied','admin may safely decline an expired offline action');
check((int)$p->query("SELECT user_id FROM audit_log WHERE action='westy_queue' ORDER BY id DESC LIMIT 1")->fetchColumn()===2,'audit names the acting administrator, not the sponsor');

// A terminal item alone is not proof that a session can never drain again.
queue_reset(); $q=queue_start_one(); $a=queue_probe($q,$script); $i=queue_item($q);
westy_diag_session_close($p,1,(int)$i['session_id'],'error',null);
westy_queue_finish_item($p,$i,'needs_human','needs_human');
check(queue_item($q)['finished_at']!==null,'fixture has a finished case with a pending approval');
westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],false);
check(queue_item($q)['status']==='draining','a late denial can return a finished item to draining');

queue_reset(); $q=queue_start_one(); $a=queue_probe($q,$script); $i=queue_item($q);
westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true);
check(denied(static fn()=>westy_queue_decide(db(),$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true)),'approval cannot be replayed');
westy_queue_approval_step($p,$i);
$job=(int)$p->query('SELECT job_id FROM westy_queue_approvals')->fetchColumn();
check($job>0 && (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,'approval consumption and durable original job commit together');
check($p->query('SELECT status FROM westy_queue_approvals')->fetchColumn()==='consumed','single-use approval is tied to one canonical job');
westy_queue_approval_step($p,$i);
check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,'uncertain retry does not mint a duplicate job');
$other->beginTransaction(); $other->query('SELECT COUNT(*) FROM westy_alert_queues')->fetchColumn();
westy_queue_control($p,$q['id'],1,'admin','pause');
check(!westy_queue_session_can_dispatch($other,(int)$i['session_id']),'old repeatable-read snapshot cannot hide Pause at delivery'); $other->rollBack();
$p->beginTransaction(); check(!repair_execution_claim($p,$job,3),'paused queue refuses delivery of previously reserved command'); $p->commit();

queue_reset(); $q=queue_start_one(); $a=queue_probe($q,$script); $i=queue_item($q);
westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true); westy_queue_approval_step($p,$i);
$job=(int)$p->query('SELECT job_id FROM westy_queue_approvals')->fetchColumn();
$p->beginTransaction(); check(repair_execution_claim($p,$job,3),'fresh exact approval reaches existing delivery fence once'); $p->commit();
westy_queue_control($p,$q['id'],1,'admin','stop');
$p->exec("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP() WHERE id=$job");
$p->exec("UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 DAY");
westy_queue_tick($p);
check(westy_queue_get($p,$q['id'])['status']==='stopping' && westy_queue_active($p)!==null,'Stop retains delivered unknown ownership despite elapsed lease');
check(denied(static fn()=>mp_job_insert(db(),3,1,'cmd','takeover')),'delivered uncertainty still blocks manual successor');
queue_finish_job($job); westy_queue_tick($p); westy_queue_tick($p);
check(westy_queue_get($p,$q['id'])['status']==='stopped','confirmed delivered result allows honest stop and releases only batch reservation');

foreach (['permission','identity','policy','ticket','expiry'] as $change) {
    queue_reset(); $q=queue_start_one(); $a=queue_probe($q,$script); $i=queue_item($q);
    westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true); westy_queue_approval_step($p,$i);
    $job=(int)$p->query('SELECT job_id FROM westy_queue_approvals')->fetchColumn();
    if ($change==='permission') $p->exec('UPDATE users SET is_active=0 WHERE id=1');
    if ($change==='identity') $p->exec('UPDATE agents SET client_id=2 WHERE id=3');
    if ($change==='policy') $GLOBALS['CONFIG']['westy_workflow']['agent_ids']=[1,4];
    if ($change==='ticket') $remote='human_owned';
    if ($change==='expiry') $p->exec('UPDATE westy_queue_approvals SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND');
    $p->beginTransaction(); check(!repair_execution_claim($p,$job,3),"$change change after approval refuses delivery"); $p->commit();
}

queue_reset(); $GLOBALS['CONFIG']['repair_execution']['scope']='all'; $GLOBALS['CONFIG']['westy_repairs']['enabled']=true;
repair_test_seed_unknown_job($p,11506,1,'Synthetic expired historical uncertainty',8*86400);
$p->prepare("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,script_sha256,expires_at,delivered_at)
    VALUES(1,1,1,?,11506,?,'operator',?,UTC_TIMESTAMP()-INTERVAL 8 DAY,UTC_TIMESTAMP()-INTERVAL 8 DAY)")
    ->execute([$customer,hash('sha256','synthetic-old-owner'),hash('sha256','Synthetic expired historical uncertainty')]);
$recipeHistory=static fn():array=>[$p->query('SELECT * FROM jobs WHERE id=11506')->fetch(),$p->query('SELECT * FROM repair_executions WHERE job_id=11506')->fetch()];
$recipeBefore=$recipeHistory();
// The approval binds the whole execution policy. Stage the recipe after the operator hold lapses under the default policy.
check(repair_execution_hold_days()===7 && repair_execution_hold_notice($p,1)===null,'the operator job is outside the default hold at approval');
$q=westy_queue_start($p,1,[1],westy_workflow_uuid()); westy_queue_tick($p); $i=queue_item($q);
$s=westy_diag_session_get($p,1,(int)$i['session_id']);
check(westy_repair_step($p,$s),'existing automatic recipe controller yields to queue review');
check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE id<>11506')->fetchColumn()===0 && $p->query('SELECT kind FROM westy_queue_approvals')->fetchColumn()==='recipe','preapproved Spooler recipe still needs this queue action approval');
$a=$p->query('SELECT * FROM westy_queue_approvals')->fetch();
westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true);
westy_queue_approval_step($p,$i);
check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE id<>11506')->fetchColumn()===1 && (int)$p->query('SELECT COUNT(*) FROM westy_repair_attempts')->fetchColumn()===1,'approved recipe uses the original guarded dispatcher and repair observation ledger');
$recipeJob=(int)$p->query('SELECT job_id FROM westy_queue_approvals')->fetchColumn();
$remoteBeforeRefusal=$remote;
$p->beginTransaction();
try {
    $p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE');
    $p->query('SELECT id FROM agents WHERE tenant_id=1 AND id=1 FOR UPDATE');
    $p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=$recipeJob");
    $p->exec("UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE,
        ai_staff_id=(SELECT id FROM ai_staff_members WHERE tenant_id=1 AND role_key='l1_tech' LIMIT 1) WHERE job_id=$recipeJob");
    $historyIds=static fn():array=>[$p->query('SELECT id FROM jobs ORDER BY id')->fetchAll(PDO::FETCH_COLUMN),
        $p->query('SELECT id FROM westy_queue_approvals ORDER BY id')->fetchAll(PDO::FETCH_COLUMN),
        $p->query('SELECT id FROM westy_diag_sessions ORDER BY id')->fetchAll(PDO::FETCH_COLUMN)];
    $refusalLedger=static fn():array=>$p->query("SELECT phase,outcome FROM ai_actions WHERE tenant_id=1 AND job_id=$recipeJob
        AND phase IN ('refused','settled')")->fetchAll(PDO::FETCH_ASSOC);
    $oneRefusal=[['phase'=>'refused','outcome'=>'never_delivered']];
    $idsBefore=$historyIds();
    check(queue_item($q)['status']==='active' && repair_execution_unsent_tick($p)['refused']===0 && westy_queue_unsettled($p,$i),
        'an active session stays fenced after its automation lease expires');
    $p->exec('SAVEPOINT active_case');
    westy_queue_tick($p);
    check($historyIds()===$idsBefore,'the active queue cannot send a successor');
    $p->exec('ROLLBACK TO SAVEPOINT active_case');
    $remote=$remoteBeforeRefusal;
    check(westy_diag_session_close($p,1,(int)$i['session_id'],'error',null),'the recipe case closes before the item finishes');
    foreach (['active','draining'] as $status) {
        $p->prepare('UPDATE westy_alert_queue_items SET status=? WHERE tenant_id=1 AND id=?')->execute([$status,$i['id']]);
        check(repair_execution_unsent_candidates($p,100)===[] && !repair_execution_refuse_unsent($p,1,$recipeJob,true)
            && repair_execution_unsent_tick($p)['refused']===0
            && $p->query("SELECT refused_at FROM repair_executions WHERE job_id=$recipeJob")->fetchColumn()===null,
            'closed case with a live queue item stays outside the sweep: '.$status);
    }
    westy_queue_finish_item($p,queue_item($q),'needs_human','needs_human');
    check(queue_item($q)['status']==='needs_human' && repair_execution_unsent_tick($p)===['refused'=>1,'computers'=>1,'errors'=>0]
        && $refusalLedger()===$oneRefusal,'the same closed case qualifies when its item finishes and records only a refusal');
    check(repair_execution_unsent_tick($p)['refused']===0 && $refusalLedger()===$oneRefusal,'repeating the sweep writes no ledger event');
    westy_queue_tick($p);
    westy_workflow_reconcile($p,westy_diag_session_get($p,1,(int)$i['session_id']));
    check($historyIds()===$idsBefore,'the closed-case sweep creates no job, approval or successor through reconciliation');
    $p->exec('ROLLBACK TO SAVEPOINT active_case');
    $remote=$remoteBeforeRefusal;
    $p->exec('SAVEPOINT wrong_automation');
    $p->exec("UPDATE repair_executions SET subject_id=9999 WHERE job_id=$recipeJob");
    check(!repair_execution_refuse_unsent($p,1,$recipeJob),'a different automation cannot prove ownership');
    $p->exec('ROLLBACK TO SAVEPOINT wrong_automation');
    check(repair_execution_refuse_unsent($p,1,$recipeJob)
        && !repair_execution_refuse_unsent($p,1,$recipeJob),'the source refusal marks a matching case once');
    check(self_healing_v2_job_completion_update($p,$recipeJob,1)===['updated'=>true,'state'=>'failed','reason_code'=>'job_expired'],
        'the source refusal terminalizes the recipe outcome before the live queue tick');
    check(queue_item($q)['status']==='active' && westy_diag_session_get($p,1,(int)$i['session_id'])['closed_at']===null
        && !westy_queue_unsettled($p,$i),'the live recipe is no longer held after source refusal');
    westy_queue_tick($p);
    westy_workflow_reconcile($p,westy_diag_session_get($p,1,(int)$i['session_id']));
    if (queue_item($q)['status']==='active') westy_queue_tick($p);
    check($historyIds()===$idsBefore && queue_item($q)['status']==='needs_human',
        'the live case hands off without a job, approval or successor session');
    check($refusalLedger()===$oneRefusal,'one source refusal and no settlement are recorded');
} finally { $p->rollBack(); $remote=$remoteBeforeRefusal; }
$p->beginTransaction();
$recipeAutomation=mp_lock_row($p,'automations',(int)$a['subject_id']);$recipeScript=mp_lock_row($p,'scripts',(int)$recipeAutomation['script_id']);
check(westy_repair_exact_approval($p,(int)$s['id'],$recipeAutomation,$recipeScript,$recipeJob),'consumed recipe approval authorizes its own job A');
check(!westy_repair_exact_approval($p,(int)$s['id'],$recipeAutomation,$recipeScript,11506)
    &&!westy_repair_exact_approval($p,(int)$s['id'],$recipeAutomation,$recipeScript,null),'consumed recipe approval cannot authorize job B or a proposal without a job');
// Model a later timeout of that same delivery. Only its expiry moves inside the window for this transaction.
$p->prepare('UPDATE jobs j JOIN agents a ON a.id=j.agent_id AND a.tenant_id=? SET j.finished_at=UTC_TIMESTAMP()-INTERVAL 1 DAY
    WHERE j.id=? AND j.agent_id=?')->execute([1,11506,1]);
$inWindowBefore=$recipeHistory();
check(westy_repair_exact_approval($p,(int)$s['id'],$recipeAutomation,$recipeScript,$recipeJob) && queue_held_banner($p,1,11506),
    'the consumed card still authorizes its own job while the operator hold is visible');
try { repair_execution_staff_session_idle($p,1,(int)$s['id'],$recipeJob); $claimReason=null; }
catch (RepairExecutionStaffRefused $e) { $claimReason=$e->getMessage(); }
check($claimReason===REPAIR_EXECUTION_HELD_TEXT && !repair_execution_claim($p,$recipeJob,1) && queue_held_banner($p,1,11506)
    && $p->query('SELECT refused_at FROM repair_executions WHERE job_id='.$recipeJob)->fetchColumn()!==null
    && $recipeHistory()===$inWindowBefore,'the in-window operator delivery blocks the approved recipe at its durable claim');
$p->rollBack();
check($recipeHistory()===$recipeBefore && repair_execution_hold_notice($p,1)===null,'rolling back restores the lapsed operator delivery');
$p->beginTransaction();check(repair_execution_claim($p,$recipeJob,1),'the original approved recipe claims after the operator hold lapses');$p->commit();
check(repair_execution_hold_days()===7,'subsequent alerts use the default seven-day hold');
check($recipeHistory()===$recipeBefore,'approved repair admission, mint and claim preserve original UNKNOWN job and receipt bytes');
require_once __DIR__.'/repair_policy_queue_fixture.php';
$workflow=westy_workflow_for_session($p,(int)$s['id']);
// The same recently completed Spooler job can still be observed on its original live card.
// Change only expiry in the second transaction. Both start before Westy decides this attempt.
queue_finish_job($recipeJob);
$p->prepare('UPDATE jobs j JOIN repair_executions ex ON ex.job_id=j.id SET j.picked_at=ex.delivered_at WHERE j.id=?')->execute([$recipeJob]);
$p->prepare("UPDATE alerts SET status='resolved',resolved_at=UTC_TIMESTAMP() WHERE id=?")->execute([$workflow['alert_id']]);
foreach ([false,true] as $expireCard) {
    $p->beginTransaction();
    try {
        if ($expireCard) $p->prepare('UPDATE westy_queue_approvals SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE job_id=?')->execute([$recipeJob]);
        $result=westy_repair_reconcile($p,$workflow);
        if ($expireCard) {
            check($result['state']==='failed' && $result['reason']==='authority_or_ownership_changed','expiry alone removes authority to observe the original legacy job');
        } else {
            check($result['state']==='observing' && $result['verified_at']===null,'the original current legacy card permits observation while the recovery window is incomplete');
        }
    } finally {
        $p->rollBack();
    }
}
// After the full window, a card issued before actual delivery has naturally expired.
repair_test_recovered_job($p,$workflow,$recipeJob,'svc_running:Spooler',1.0,'Synthetic successful result');
$p->prepare("UPDATE westy_queue_approvals a JOIN jobs j ON j.id=a.job_id
    SET a.created_at=TIMESTAMPADD(SECOND,-50,j.picked_at),a.decided_at=TIMESTAMPADD(SECOND,-40,j.picked_at),
        a.expires_at=TIMESTAMPADD(SECOND,850,j.picked_at) WHERE a.job_id=?")->execute([$recipeJob]);
check(westy_repair_reconcile($p,$workflow)['state']==='failed' && $recipeHistory()===$recipeBefore,
    'a resolved service cannot use an expired approval or alter the unrelated historical job');

// The resolved-alert gap is closed for service starts and remains for disk cleanup and Defender.
// Use the real installed-policy fixture in its own disposable schema. The legacy queue tests
// below must retain their original schema and no-policy assumptions.
foreach (['Spooler'=>['verified','sustained_monitoring','resolve',true],
          'disk'=>['failed','authority_or_ownership_changed','escalate',false],
          'Defender'=>['failed','authority_or_ownership_changed','escalate',false]] as $case=>$expected) {
    $process=proc_open([PHP_BINARY,__DIR__.'/repair_service_restart_mysql_test.php',$case,'--queue-result'],[STDIN,['pipe','w'],STDERR],$pipes);
    if (!is_resource($process)) throw new RuntimeException('Could not start the installed queue regression');
    $lines=explode("\n",trim(stream_get_contents($pipes[1]))); fclose($pipes[1]);
    check(proc_close($process)===0,'installed queue fixture completed '.$case);
    $result=json_decode(end($lines),true,8,JSON_THROW_ON_ERROR);
    check([$result['state'],$result['reason'],$result['action'],$result['history_verified']]===$expected && $result['job_count']===1,
        'resolved alert after one successful job and a full window: '.$case.' '.$expected[0]);
}

foreach (['pause','stop'] as $control) {
    queue_reset(); $q=queue_start_one(); $i=queue_item($q);
    $GLOBALS['queue_provider_hook']=static function()use($other,$q,$control):void {westy_queue_control($other,$q['id'],2,'admin',$control);};
    $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Synthetic','explanation'=>'Synthetic','probe_script'=>westy_workflow_checks()['storage'],'done'=>false,'report'=>null]];
    diag_advance($p,1,1,westy_diag_session_get($p,1,(int)$i['session_id']),diag_load_agent($p,1,3),null);
    check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===0 && (int)$p->query('SELECT COUNT(*) FROM westy_diag_probes')->fetchColumn()===0,"$control preempts delayed provider result without commands or stale proposals");
}

queue_reset();
$q=westy_queue_start($p,1,[100,103],westy_workflow_uuid()); westy_queue_tick($p);
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Read the disk measurements','explanation'=>'Read-only storage evidence','probe_script'=>westy_workflow_checks()['storage'],'done'=>false,'report'=>null]];
westy_queue_tick($p); $i=queue_item($q); $sid=(int)$i['session_id'];
$job=(int)$p->query('SELECT id FROM jobs ORDER BY id DESC LIMIT 1')->fetchColumn();
check($job>0 && (int)$p->query('SELECT COUNT(*) FROM westy_queue_approvals')->fetchColumn()===0,'normal queue tick runs an exact reviewed check without human approval');
$p->beginTransaction(); check(repair_execution_claim($p,$job,3),'automatic reviewed check uses the same durable delivery claim'); $p->commit();
queue_finish_job($job);
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'','explanation'=>'','probe_script'=>null,'done'=>true,'report'=>'Measurements collected; monitoring must confirm recovery.']];
westy_queue_tick($p);
check(queue_item($q)['status']==='active' && (int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1,'a report and successful command cannot advance to the next alert');
$p->exec("INSERT INTO alert_state (agent_id,rule_key,breach_level,last_val,last_eval_at) VALUES (3,'disk_free_gb:C:','none',100,UTC_TIMESTAMP())");
westy_queue_tick($p); check(queue_item($q)['status']==='active','C: monitoring cannot verify the E: incident');
// Place a strictly ordered synthetic job/monitoring timeline in the past; no wall-clock sleep.
$p->exec("UPDATE westy_diag_sessions SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE id=$sid");
$p->exec("UPDATE jobs SET finished_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE id=$job");
$p->exec("UPDATE alerts SET status='resolved',resolved_at=UTC_TIMESTAMP()-INTERVAL 20 SECOND WHERE id=100");
$p->exec("INSERT INTO alert_state (agent_id,rule_key,breach_level,last_val,last_eval_at) VALUES (3,'disk_free_gb:E:','none',10,UTC_TIMESTAMP()-INTERVAL 1 HOUR)");
westy_queue_tick($p); check(queue_item($q)['status']==='active','stale original-drive monitoring cannot advance the queue');
$p->exec("UPDATE alert_state SET last_eval_at=UTC_TIMESTAMP()-INTERVAL 10 SECOND WHERE rule_key='disk_free_gb:E:'");
westy_queue_tick($p); check(queue_item($q)['status']==='verified','fresh E: recovery plus successful original job verifies the first item');
$remote='working'; westy_queue_tick($p);
check((int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===2,'only after first-item verification does the second session start');
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Read CPU evidence','explanation'=>'Reviewed check','probe_script'=>westy_workflow_checks()['storage'],'done'=>false,'report'=>null]];
westy_queue_tick($p);
$second=tenant_query($p,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND queue_id=? AND position=2',[1,$q['id']])->fetch();
$secondJob=(int)$p->query('SELECT id FROM jobs ORDER BY id DESC LIMIT 1')->fetchColumn();
check($second['status']==='active' && $secondJob>$job,'second alert starts its own reviewed check');
$p->beginTransaction(); check(repair_execution_claim($p,$secondJob,3),'second command is delivered through its own durable fence'); $p->commit();
queue_finish_job($secondJob);
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'','explanation'=>'','probe_script'=>null,'done'=>true,'report'=>'Second report awaits fresh monitoring.']];
westy_queue_tick($p);
check(westy_queue_get($p,$q['id'])['status']==='running','second report alone does not complete the queue');
$p->exec("UPDATE westy_diag_sessions SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE id=".(int)$second['session_id']);
$p->exec("UPDATE jobs SET finished_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE id=$secondJob");
$p->exec("UPDATE alerts SET status='resolved',resolved_at=UTC_TIMESTAMP()-INTERVAL 20 SECOND WHERE id=103");
$p->exec("INSERT INTO alert_state (agent_id,rule_key,breach_level,last_val,last_eval_at) VALUES (3,'cpu','none',10,UTC_TIMESTAMP()-INTERVAL 10 SECOND)");
westy_queue_tick($p); westy_queue_tick($p);
check(westy_queue_get($p,$q['id'])['status']==='completed' && array_column(westy_queue_snapshot($p,westy_queue_get($p,$q['id']))['items'],'status')===['verified','verified'],'two actual alert workflows verify in order and complete the finite queue');
tenant_unbind(); tenant_bind(2);
check(westy_queue_get($p,$q['id'])===null,'another tenant cannot read the queue');
tenant_unbind(); tenant_bind(1);
$p->exec("INSERT INTO users VALUES (4,1,1,'tech','auto')");
check(denied(static fn()=>westy_queue_assert_owner(db(),westy_queue_get(db(),$q['id']),4,'tech')),'another non-admin technician cannot control the sponsor queue');

// Release rehearsal against an independently extracted, pinned previous runtime. Never a production path.
$oldSource=getenv('MP_QUEUE_ROLLBACK_SOURCE');
if ($oldSource) {
    $legacy=$root.'/rollback';mkdir($legacy.'/lib',0700,true);mkdir($legacy.'/config',0700,true);mkdir($legacy.'/resources',0700,true);
    foreach(glob($oldSource.'/lib/*.php') as $file) copy($file,$legacy.'/lib/'.basename($file));
    copy($oldSource.'/resources/repair_reconciliation_20260917.json',$legacy.'/resources/repair_reconciliation_20260917.json');
    $oldConfig=$GLOBALS['CONFIG'];
    foreach(['westy_queue','westy_workflow','westy_repairs','repair_execution','ai'] as $gate) $oldConfig[$gate]['enabled']=false;
    file_put_contents($legacy.'/config/config.php','<?php return '.var_export($oldConfig,true).';');
    file_put_contents($legacy.'/probe.php', <<<'PHP'
<?php
require __DIR__.'/lib/westy_diag_driver.php';tenant_bind(1);$pdo=db();$pdo->beginTransaction();
if(!repair_execution_required($pdo,3)) exit(11);
if(repair_execution_claim($pdo,(int)$argv[1],3)) exit(12);
try { repair_execution_assert_idle($pdo,3); $blocked=false; } catch (RuntimeException) { $blocked=true; }
$pdo->commit();
if($blocked!==($argv[2]==='delivered')) exit(13);
if(ai_enabled()||westy_workflow_enabled()||repair_execution_enabled()) exit(14);
echo 'older runtime gates and retained execution fence verified';
PHP);
    foreach(['reserved','delivered'] as $case) {
        queue_reset();$q=queue_start_one();$a=queue_probe($q,$script);$i=queue_item($q);
        westy_queue_decide($p,$q['id'],1,'admin',(int)$a['id'],$a['script_sha256'],true);westy_queue_approval_step($p,$i);
        $job=(int)$p->query('SELECT job_id FROM westy_queue_approvals')->fetchColumn();
        if($case==='delivered'){$p->beginTransaction();check(repair_execution_claim($p,$job,3),'rollback fixture delivers exactly once before shutdown');$p->commit();}
        $proc=proc_open([PHP_BINARY,$legacy.'/probe.php',(string)$job,$case],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
        $out=stream_get_contents($pipes[1]);$err=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);$rc=proc_close($proc);
        check($rc===0 && $err==='',"pinned previous runtime refuses $case job and retains uncertainty: $rc $err");
        check((int)$p->query('SELECT COUNT(*) FROM westy_alert_queue_items')->fetchColumn()===1 && (int)$p->query('SELECT COUNT(*) FROM westy_queue_approvals')->fetchColumn()===1,'rollback retains queue/approval evidence');
    }
}

// Assignee handback: actual durable queue/session/receipt storage; only the
// remote Safeharbor receiver and endpoint presence are synthetic.
mp_test_execute_sql_file($p,mp_test_migration('2026-10-04_westy_tenant_policies.sql'));
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec('ALTER TABLE clients ADD suite_customer_version INT UNSIGNED NOT NULL DEFAULT 1');
$p->exec('CREATE TABLE managed_customer_identity_bindings(tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))');
foreach(['managed_customer_outbox','managed_customer_identity_outbox'] as $table){
    $p->exec('CREATE TABLE '.$table.'(tenant_id INT UNSIGNED,suite_customer_id CHAR(36),source_version INT UNSIGNED,status VARCHAR(16),delivered_at DATETIME)');
    $p->prepare('INSERT INTO '.$table." VALUES(1,?,1,'active',UTC_TIMESTAMP())")->execute([$customer]);
}
$p->prepare("INSERT INTO managed_customer_identity_bindings VALUES(1,?,'alpha')")->execute([$customer]);
foreach(['desktop_interactive_sessions_v1.sql','endpoint_shell_v1.sql','endpoint_terminal_v2.sql'] as $migration)
    mp_test_execute_sql_file($p,mp_test_migration($migration));
s3_fixture_shell($p);
$GLOBALS['CONFIG']['westy_workflow']['escalation_assignees']['8west']=7;
$p->exec("INSERT INTO policies VALUES(3,1,'{\"thresholds\":{\"disk_pct:C:\":{\"critical\":85,\"op\":\"gt\",\"clear_min\":3}}}')");
$p->exec("INSERT INTO policy_assignments VALUES(3,1,3,'device',3,100,1)");
foreach(mp_builtin_script_catalog() as $entry)if($entry['key']==='maint_clear_temp')$continuationTemp=$entry;
$p->prepare('INSERT INTO scripts(id,tenant_id,name,description,language,platform,body,risk_level,review_required,catalog_key,catalog_revision,catalog_imported_at) VALUES(3,1,?,?,?,?,?,?,1,?,?,UTC_TIMESTAMP())')
    ->execute([$continuationTemp['name'],$continuationTemp['description'],$continuationTemp['language'],$continuationTemp['language'],$continuationTemp['body'],$continuationTemp['risk_level'],$continuationTemp['key'],mp_catalog_revision($continuationTemp)]);
$cp=mp_catalog_self_heal_profile('maint_clear_temp');
$p->prepare("INSERT INTO automations VALUES(3,1,'Synthetic current cleanup',3,1,'device',3,'disk_pct:C:','critical',?,?)")->execute([$cp['cooldown_min'],$cp['max_per_day']]);
$bound=self_healing_v2_profile_bind(3,$cp,'disk_pct:C:');$p->beginTransaction();self_healing_v2_policy_save($p,3,$bound['policy']);$p->commit();approve('script',3);approve('automation',3);

$makeContinuation=static function(bool $native=false,string $terminal='done')use($p):array{
    unset($GLOBALS['continuation_receiver']);
    $p->exec('DELETE FROM endpoint_shell_actions');$p->exec('DELETE FROM westy_automatic_queue_origins');$p->exec('DELETE FROM westy_automatic_intake');
    queue_reset();$policy=westy_policy_read($p);westy_policy_save($p,1,$policy['revision'],westy_policy_defaults());
    $GLOBALS['CONFIG']['westy_workflow']['enabled']=true;$GLOBALS['CONFIG']['ai']['enabled']=true;
    $p->exec("UPDATE alerts SET rule_key='disk_pct:C:',metric_key='disk_pct',instance='C:' WHERE id=100");
    $q=queue_start_one();$item=queue_item($q);$sid=(int)$item['session_id'];
    check(westy_workflow_can_work($p,$sid),'synthetic predecessor first obtains ordinary v1 ownership');
    $script=westy_workflow_checks()['storage'];
    for($seq=1;$seq<=3;$seq++){
        $probe=westy_diag_probe_add($p,$sid,$seq,'Synthetic disk check','Read the original disk measurements',$script,'read_only','auto');
        $p->beginTransaction();
        $job=mp_job_insert($p,3,1,'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'session_id'=>$sid]]);
        westy_diag_probe_attach_job($p,(int)$probe['id'],$job);$p->commit();
        $p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=".$job);
        $p->exec('UPDATE repair_executions SET refused_at=UTC_TIMESTAMP(),expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        if($native){
            $action=bin2hex(random_bytes(16));$generation=$p->query('SELECT generation FROM repair_executions WHERE job_id='.$job)->fetchColumn();
            $p->prepare("UPDATE repair_executions SET owner_token=? WHERE job_id=?")->execute(['native:'.$action,$job]);
            $p->prepare("INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
                conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,expires_at,finished_at,
                job_id,execution_generation,staff_session_id,staff_user_id,terminal_json)
                VALUES(?,1,1,3,?,'synthetic','{}',?,?,'alert',?,?,?,'inspect','Synthetic never-sent disk check','cancelled',UTC_TIMESTAMP(),UTC_TIMESTAMP()-INTERVAL 1 MINUTE,UTC_TIMESTAMP(),?,?,?,1,?)")
                ->execute([$action,bin2hex(random_bytes(16)),bin2hex(random_bytes(16)),bin2hex(random_bytes(16)),bin2hex(random_bytes(16)),str_repeat('a',64),hash('sha256',$script),$job,$generation,$sid,'{"version":2}']);
        }
    }
    westy_diag_session_close($p,1,$sid,$terminal,$terminal==='done'?'The diagnostic commands expired before dispatch.':null);
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='needs_human',remote_version=2,pending_payload=NULL,attempts=0 WHERE session_id=?")->execute([$sid]);
    westy_queue_finish_item($p,$item,'needs_human','needs_human');westy_queue_tick($p);
    return westy_workflow_for_session($p,$sid);
};
$oldRows=static function(array $w)use($p):array{
    $sid=(int)$w['session_id'];$item=westy_queue_item_for_session($p,$sid);
    return ['session'=>$p->query('SELECT * FROM westy_diag_sessions WHERE id='.$sid)->fetch(),
        'probes'=>$p->query('SELECT * FROM westy_diag_probes WHERE session_id='.$sid.' ORDER BY id')->fetchAll(),
        'jobs'=>$p->query('SELECT j.* FROM jobs j JOIN westy_diag_probes p ON p.job_id=j.id WHERE p.session_id='.$sid.' ORDER BY j.id')->fetchAll(),
        'executions'=>$p->query('SELECT * FROM repair_executions WHERE session_id='.$sid.' ORDER BY generation')->fetchAll(),
        'native'=>$p->query('SELECT * FROM endpoint_shell_actions WHERE staff_session_id='.$sid.' ORDER BY action_id')->fetchAll(),
        'item'=>$item,'queue'=>westy_queue_get($p,$item['queue_id'])];
};
$makeReceiver=static function(array $w,array &$server)use($p):Closure{
    $server=['version'=>2,'state'=>'needs_human','grant'=>['grant_key'=>westy_workflow_uuid(),'assignee_id'=>7,'expected_version'=>2,'created_at'=>gmdate('Y-m-d\TH:i:s\Z')],
        'accepted'=>null,'receipts'=>[],'resume_calls'=>0,'escalate_calls'=>0,'bodies'=>[],'lose_resume'=>false,'fail_after_accept'=>false];
    return static function(string $body)use($w,&$server,$p):array{
        $request=westy_continuation_json($body);$server['bodies'][]=$body;
        if(($request['schema_version']??null)===1){
            check($request['action']==='escalate'&&$request['expected_version']===$server['version'],'stopped continuation uses exact-version existing v1 escalation');
            $server['escalate_calls']++;$server['version']++;$server['state']='needs_human';$server['assignee_id']=$request['assignee_id'];
            return ['ok'=>true]+array_intersect_key($request,array_flip(['event_key','tenant_slug','customer_id','alert_key','workflow_key','action']))
                +['receipt_id'=>$request['event_key'],'version'=>$server['version'],'state'=>'needs_human','ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url']];
        }
        check(is_array($request)&&westy_continuation_request_valid($request),'synthetic receiver requires the exact v2 request');
        if($request['action']==='resume'){
            $server['resume_calls']++;
            check(!$p->inTransaction()&&(int)$p->query("SELECT COUNT(*) FROM westy_diag_sessions WHERE status IN ('active','awaiting_approval')")->fetchColumn()===0,
                'no transaction or active session exists when resume is sent');
            $intent=westy_continuation_record($p,$w['id'],$request['continuation_key'],'intent');
            check($intent&&$intent['body']===$body&&$intent['request_sha256']===hash('sha256',$body),'exact frozen non-executing intent is durable before send');
            if(isset($server['receipts'][$request['event_key']])){
                $saved=$server['receipts'][$request['event_key']];
                check($body===$saved['body'],'resume retry never changes event/body/grant/continuation identity');
                return array_replace($saved['receipt'],['replayed'=>true]);
            }
            check($server['state']==='needs_human'&&$request['expected_version']===$server['version']&&$request['grant_key']===$server['grant']['grant_key'],'resume consumes the exact current assignee grant');
            $server['version']++;$server['state']='working';$server['original_body']=$body;
            $receipt=['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key','grant_key','continuation_key']))
                +['ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url'],'version'=>$server['version'],'state'=>'working','receipt_id'=>$request['event_key'],
                    'replayed'=>false,'accepted_at'=>gmdate('Y-m-d\TH:i:s\Z'),'request_sha256'=>hash('sha256',$body)];
            $server['accepted']=['grant_key'=>$request['grant_key'],'continuation_key'=>$request['continuation_key'],'event_key'=>$request['event_key'],
                'version'=>$server['version'],'accepted_at'=>$receipt['accepted_at'],'request_sha256'=>$receipt['request_sha256'],'original_receipt'=>$receipt];
            $server['receipts'][$request['event_key']]=['body'=>$body,'receipt'=>$receipt];
            // What happens next is another process racing this one, so it runs outside this process's AI staff scope.
            if(isset($server['after_resume']))fixture_other_process($server['after_resume']);
            return $server['lose_resume']?['ok'=>false]:$receipt;
        }
        if($server['accepted']&&$server['fail_after_accept'])return ['ok'=>false];
        if(isset($server['on_status'])){$hook=$server['on_status'];unset($server['on_status']);$hook();}
        return ['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key']))
            +['ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url'],'version'=>$server['version'],'state'=>$server['state'],'receipt_id'=>null,'replayed'=>false,
                'binding'=>['client_id'=>41,'status'=>'active'],'ticket'=>['client_id'=>41,'status'=>$server['state']==='working'?'in_progress':'open',
                    'assignee_id'=>$server['state']==='working'?null:($server['assignee_id']??7),'merged_into_id'=>null,'resolved_at'=>null],
                'pending_grant'=>$server['state']==='needs_human'&&$server['grant']!==null
                    &&($server['accepted']===null||$server['grant']['grant_key']!==$server['accepted']['grant_key'])?$server['grant']:null,
                'accepted_continuation'=>$server['accepted']];
    };
};
$intentRows=static function(array $intent)use($p):array{
    $q=$p->prepare("SELECT * FROM audit_log WHERE tenant_id=1 AND action IN ('westy_continue_data','westy_continue_record') AND detail LIKE ? ORDER BY id");
    $q->execute(['v1|'.$intent['workflow']['id'].'|'.$intent['continuation_key'].'|%']);return $q->fetchAll();
};
$server=[];$continuationLock=diag_lock($p,'queue');check($continuationLock!==null,'handback suite holds the actual queue mutex');
$p->exec('ALTER TABLE users ADD COLUMN suite_subject VARCHAR(64) NULL');
try{
    $w=$makeContinuation();
    $p->beginTransaction();
    try{
        $p->prepare('UPDATE repair_executions SET refused_at=NULL WHERE tenant_id=1 AND session_id=? ORDER BY generation LIMIT 1')
            ->execute([$w['session_id']]);
        $before=$oldRows($w);
        check(repair_execution_unsent_tick($p)['refused']===0 && $oldRows($w)===$before,'sweep never refuses a Westy probe');
        try {
            westy_continuation_history($p,$w);
            check(false,'an unsettled probe must refuse continuation');
        } catch (RuntimeException $e) {
            check($e->getMessage()==='continuation_unsettled_probe','unmarked probe keeps the continuation fence');
        }
    } finally { $p->rollBack(); }
    foreach(['finished','settled','native_pruned'] as $ending){
        $w=$makeContinuation($ending==='native_pruned');$receiver=$makeReceiver($w,$server);$sid=(int)$w['session_id'];
        $p->prepare("UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 2 DAY,refused_at=NULL,expires_at=UTC_TIMESTAMP()-INTERVAL 1 DAY
            WHERE tenant_id=1 AND session_id=?")->execute([$sid]);
        $p->prepare("UPDATE jobs j JOIN repair_executions r ON r.job_id=j.id SET j.status='done',j.exit_code=0,
            j.picked_at=r.delivered_at,j.finished_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE r.tenant_id=1 AND r.session_id=?")->execute([$sid]);
        $p->prepare("UPDATE westy_alert_queue_items SET reason=? WHERE tenant_id=1 AND session_id=?")->execute([$ending==='finished'?'time_limit':'execution_unknown',$sid]);
        if($ending==='native_pruned'){
            $p->prepare("UPDATE endpoint_shell_actions SET state='completed',claimed_at=UTC_TIMESTAMP()-INTERVAL 2 DAY,
                started_at=UTC_TIMESTAMP()-INTERVAL 2 DAY,terminal_dispatched_at=UTC_TIMESTAMP()-INTERVAL 2 DAY,
                finished_at=UTC_TIMESTAMP()-INTERVAL 1 DAY,result_json=NULL,result_hash=? WHERE tenant_id=1 AND staff_session_id=?")
                ->execute([hash('sha256','synthetic completed result'),$sid]);
        }
        if($ending==='settled'){
            $p->prepare("UPDATE jobs j JOIN repair_executions r ON r.job_id=j.id AND r.agent_id=j.agent_id
                SET j.status='expired',j.exit_code=NULL WHERE r.tenant_id=1 AND r.session_id=?")->execute([$sid]);
            check(westy_continuation_step($p,$w['id'],$receiver)['state']==='ineligible' && $server['resume_calls']===0,'unsettled probe prevents grant consumption');
            $p->exec('CREATE TABLE IF NOT EXISTS agent_metrics_latest(agent_id INT PRIMARY KEY,uptime_secs BIGINT,sampled_at DATETIME)');
            $p->exec('REPLACE INTO agent_metrics_latest(agent_id,uptime_secs,sampled_at) VALUES(3,60,UTC_TIMESTAMP())');
            require_once $root.'/lib/repair_settlement.php';
            check(repair_settlement_tick($p)['settled']===3,'all three prior delivered probes have settlement receipts');
        }
        $before=$oldRows($w);$grant=$server['grant'];$server['grant']=null;
        check(westy_continuation_step($p,$w['id'],$receiver)['state']==='ineligible' && $server['resume_calls']===0,'no grant cannot start a new case');
        $server['grant']=$grant;$continued=westy_continuation_step($p,$w['id'],$receiver);
        check($continued['state']==='active' && $continued['session_id']!==$sid && westy_queue_is_automatic($p,$continued['queue_id'])
            && $oldRows($w)===$before && str_contains(json_decode($server['original_body'],true)['summary'],'finished or were settled'),
            $ending.' probes start a fresh granted session and preserve all old bytes');
    }
    $w=$makeContinuation();$receiver=$makeReceiver($w,$server);$before=$oldRows($w);
    mp_active_tenant_write($p,1,static function()use($p,$w):void{
        foreach([51,52] as $priorSession)westy_continuation_record($p,$w['id'],westy_workflow_uuid(),'activated',['session_id'=>$priorSession],1,3);
    });
    require_once $root.'/lib/westy_automatic_retry.php';
    $item=westy_queue_item_for_session($p,(int)$w['session_id']);
    check(westy_retry_attempts($p,$w['id'])===0,'existing activations never charge the system retry budget');
    $grant=$server['grant'];$server['grant']=null;
    check(westy_continuation_step($p,$w['id'],$receiver)===['state'=>'ineligible'],'no automatic retry on a manually started case without a grant');
    $p->prepare("INSERT INTO westy_automatic_queue_origins(tenant_id,queue_id,policy_revision,created_at) VALUES(1,?,?,UTC_TIMESTAMP())")->execute([$item['queue_id'],westy_policy_read($p)['revision']]);
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='human_owned' WHERE tenant_id=1 AND id=?")->execute([$w['id']]);
    check(westy_continuation_step($p,$w['id'],$receiver)===['state'=>'ineligible'],'a ticket already taken by a person is never marked for automatic retry');
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='needs_human' WHERE tenant_id=1 AND id=?")->execute([$w['id']]);
    $finished=westy_workflow_utc($item['finished_at']);
    check(westy_retry_eligible($p,$w,$item,$finished,$retryAt)==='waiting' && $retryAt===$finished+360*60
        && westy_retry_eligible($p,$w,$item,$retryAt)===null,'the eligibility calculation ends the first wait at its deadline');
    $grantless=static function()use($p,$w,$receiver,&$server):void{
        check(westy_continuation_step($p,$w['id'],$receiver)===['state'=>'ineligible'] && $server['resume_calls']===0
            && westy_continuation_records($p,$w['id'],'intent')===[],'a grantless poll creates no intent and sends no resume');
        $snapshot=westy_workflow_snapshot($p,(int)$w['session_id']);
        $audit=$p->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='westy_retry_held' AND detail LIKE ?");
        $audit->execute([tenant_require(),$w['agent_id'],'workflow='.$w['id'].' %']);
        check($snapshot===westy_workflow_public($w) && $audit->fetchColumn()===false,
            'a grantless poll publishes no retry notice or audit event');
    };
    $grantless();
    $setFinished=$p->prepare('UPDATE westy_alert_queue_items SET finished_at=? WHERE tenant_id=? AND id=?');
    $setFinished->execute([gmdate('Y-m-d H:i:s',time()-7*3600),1,$item['id']]);
    try { $grantless(); } finally { $setFinished->execute([$item['finished_at'],1,$item['id']]); }
    mp_active_tenant_write($p,1,static function()use($p,$w):void{
        foreach([53,54] as $priorSession)westy_continuation_record($p,$w['id'],westy_workflow_uuid(),'activated',['session_id'=>$priorSession,'retry_source'=>'system'],1,3);
    });
    check(westy_retry_eligible($p,$w,$item,$finished)==='limit_reached','only explicitly system-tagged activations exhaust the dormant cap');
    $grantless();
    $server['grant']=$grant;
    check(westy_continuation_step($p,$w['id'],$receiver)['state']==='active' && $server['resume_calls']===1 && $oldRows($w)===$before,
        'a real assignee hand-back resumes promptly even after the automatic retry limit');
    foreach(['missing','deny','live_lease','stop','live_native','expired_native'] as $gate){
        $p->exec('DELETE FROM endpoint_shell_preferences');
        $p->exec("UPDATE users SET suite_subject='continuation-staff' WHERE id=1");
        $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
        repair_test_seed_unknown_job($p,11506,3,'Synthetic distinct unknown investigation');
        $p->prepare("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,script_sha256,expires_at,delivered_at)
            VALUES(1,3,1,?,11506,?,'operator',?,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()-INTERVAL 1 HOUR)")
            ->execute([$customer,hash('sha256','separate-unknown-owner'),hash('sha256','Synthetic distinct unknown investigation')]);
        if($gate==='live_lease')$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE WHERE job_id=11506');
        if($gate==='deny')$p->exec("INSERT INTO endpoint_shell_preferences(tenant_id,client_id,subject,tool_restrictions_json,updated_at)
            VALUES(1,1,'continuation-staff','{\"execution_guard\":\"deny\"}',UTC_TIMESTAMP())");
        if($gate==='stop'){$intake=westy_intake_state($p);westy_intake_update($p,$intake['revision'],$intake['after_alert_id'],true,1);}
        if(in_array($gate,['live_native','expired_native'],true)){
            $p->prepare("INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
                conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,expires_at,claimed_at,started_at)
                VALUES(?,1,1,3,?,'synthetic-staff','{}',?,?,'portal',?,?,?,'script','Synthetic distinct native work','running',
                    UTC_TIMESTAMP(),?,UTC_TIMESTAMP(),UTC_TIMESTAMP())")
                ->execute([str_repeat('e',32),str_repeat('b',32),str_repeat('c',32),str_repeat('d',32),str_repeat('e',32),str_repeat('f',64),str_repeat('1',64),
                    gmdate('Y-m-d H:i:s',time()+($gate==='live_native'?300:-3600))]);
        }
        $separate=static fn():array=>[$p->query('SELECT * FROM jobs WHERE id=11506')->fetch(),$p->query('SELECT * FROM repair_executions WHERE job_id=11506')->fetch(),
            $p->query("SELECT * FROM endpoint_shell_actions WHERE action_id='".str_repeat('e',32)."'")->fetchAll()];
        $unknownBefore=$separate();$result=westy_continuation_step($p,$w['id'],$receiver);
        // A grant for the unsent case cannot clear another command's one-hour-old expiry.
        check($result['state']==='ineligible' && $server['resume_calls']===0 && queue_held_banner($p,3,11506),
            'confirmed-unsent continuation preserves the grant and does not resume across '.$gate);
        if (in_array($gate,['missing','expired_native'],true)) {
            try { mp_active_tenant_write($p,1,static fn()=>westy_continuation_ready($p,$w,westy_continuation_history($p,$w))); $reason=null; }
            catch (RuntimeException $e) { $reason=[$e->getMessage(),$e->getPrevious()?->getMessage()]; }
            check($reason===['continuation_device_busy',REPAIR_EXECUTION_HELD_TEXT],'the separate job supplies the actual local continuation refusal');
        }
        check($oldRows($w)===$before&&$separate()===$unknownBefore,'continuation '.$gate.' preserves original unsent proof and separate unknown evidence');
    }
    $p->exec('DELETE FROM endpoint_shell_preferences');$p->exec('UPDATE users SET suite_subject=NULL WHERE id=1');
    // Match Safeharbor's committed return eligibility and canonical wire values.
    foreach(['open','in_progress','waiting','resolved','Open','In Progress','Waiting','Resolved','closed','Closed'] as $ticketStatus){
        $w=$makeContinuation();$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
        $status=westy_continuation_status($w,$receiver);$status['ticket']['status']=$ticketStatus;
        $eligible=in_array($ticketStatus,['open','in_progress','waiting'],true);
        $refused=denied(static fn()=>westy_continuation_prepare($p,$w['id'],$status));
        check($refused===!$eligible&&count(westy_continuation_records($p,$w['id'],'intent'))===($eligible?1:0),
            'handback preparation follows canonical Safeharbor ticket status '.$ticketStatus);
        check($server['resume_calls']===0&&$oldRows($w)===$before,'preparing or refusing '.$ticketStatus.' changes no old session or execution');
    }

    // Persist the actual accepted response and a historical stop, as at rollout.
    // The normal minute path may hand back this SAME case; it cannot revive it.
    $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
    $GLOBALS['CONFIG']['westy_workflow']['escalation_assignees']['8west']=1;
    $intent=westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver));
    $receipt=$receiver($intent['body']);
    $accepted=westy_continuation_save($p,$intent,'accepted',$receipt);
    $stopped=westy_continuation_save($p,$intent,'stopped',['reason'=>'ownership_changed','stopped_at'=>gmdate('Y-m-d\TH:i:s\Z')]);
    $savedArchive=$intentRows($intent);$GLOBALS['queue_handoff_receiver']=$receiver;
    check(westy_continuation_tick($p)===false&&$server['state']==='needs_human'&&$server['version']===4
        &&$server['escalate_calls']===1&&$server['resume_calls']===1,
        'normal minute discovery returns an already accepted and stopped canonical in_progress case to human review');
    $outbox=westy_continuation_record($p,$w['id'],$intent['continuation_key'],'escalation');
    $escalation=json_decode($outbox['body'],true);
    check($escalation['workflow_key']===$w['id']&&$escalation['alert_key']==='alert:'.$w['alert_id']
        &&$escalation['expected_version']===3&&$escalation['assignee_id']===1&&$server['assignee_id']===1
        &&westy_continuation_record($p,$w['id'],$intent['continuation_key'],'escalated')['ticket_id']===(int)$w['ticket_id'],
        'stopped recovery freezes one truthful same-case escalation at the current accepted ownership version');
    check(array_slice($intentRows($intent),0,count($savedArchive))===$savedArchive
        &&westy_continuation_record($p,$w['id'],$intent['continuation_key'],'stopped')===$stopped
        &&westy_continuation_record($p,$w['id'],$intent['continuation_key'],'accepted')===$accepted
        &&westy_continuation_record($p,$w['id'],$intent['continuation_key'],'activated')===null,
        'stopped recovery appends outcomes without rewriting intent, consumed receipt, stop reason or history');
    $current=westy_workflow_for_session($p,(int)$w['session_id']);
    check($current['session_id']===$w['session_id']&&$current['ticket_id']===$w['ticket_id']&&$current['remote_state']==='needs_human'
        &&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1
        &&(int)$p->query('SELECT COUNT(*) FROM westy_alert_queues')->fetchColumn()===1
        &&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===3
        &&(int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===0&&$oldRows($w)===$before,
        'stopped recovery preserves the original binding and all old rows without new session, queue, job or run');
    $recoveredArchive=$intentRows($intent);
    check(westy_continuation_tick($p)===false&&$server['resume_calls']===1&&$server['escalate_calls']===1
        &&$intentRows($intent)===$recoveredArchive&&$oldRows($w)===$before,
        'later minute discovery does not resend a consumed grant or completed stopped escalation');
    unset($GLOBALS['queue_handoff_receiver']);
    $GLOBALS['CONFIG']['westy_workflow']['escalation_assignees']['8west']=7;

    $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
    $oldIntent=westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver));
    $server['grant']=array_replace($server['grant'],['grant_key'=>westy_workflow_uuid()]);
    $result=westy_continuation_step($p,$w['id'],$receiver);
    check($result['state']==='active'&&$server['resume_calls']===1,
        'cancel A and explicitly grant B at the same version starts a fresh continuation');
    $intents=westy_continuation_records($p,$w['id'],'intent');
    check(count($intents)===2&&westy_reset_hash($intents[$oldIntent['continuation_key']])===westy_reset_hash($oldIntent)
        &&json_decode($server['original_body'],true)['grant_key']===$server['grant']['grant_key']&&$oldRows($w)===$before,
        'new grant B preserves old intent A and original command history without sending A');
    check(json_decode($server['original_body'],true)['event_key']!==json_decode($oldIntent['body'],true)['event_key']
        &&json_decode($server['original_body'],true)['continuation_key']!==$oldIntent['continuation_key'],
        'a genuinely different current grant has separate durable non-executing identities');

    $w=$makeContinuation();$before=$oldRows($w);$receiver=$makeReceiver($w,$server);$lostBodies=[];
    $dropResume=static function(string $body)use($receiver,&$lostBodies):array{
        if(json_decode($body,true)['action']==='resume'){$lostBodies[]=$body;return ['ok'=>false];}
        return $receiver($body);
    };
    check(westy_continuation_step($p,$w['id'],$dropResume)['state']==='unresolved'
        &&westy_continuation_step($p,$w['id'],$dropResume)['state']==='unresolved',
        'the same uncertain current grant remains unresolved on retry');
    $intents=westy_continuation_records($p,$w['id'],'intent');$oldIntent=reset($intents);$savedArchive=$intentRows($oldIntent);
    check(count($intents)===1&&count($lostBodies)===2&&$lostBodies[0]===$lostBodies[1]
        &&$lostBodies[0]===$oldIntent['body']&&$oldRows($w)===$before,
        'the same uncertain grant reuses its exact event, continuation, body and hash without reminting');
    $server['grant']['created_at']=gmdate('Y-m-d\TH:i:s\Z',time()+1);
    check(westy_continuation_step($p,$w['id'],$dropResume)['state']==='unresolved'
        &&count(westy_continuation_records($p,$w['id'],'intent'))===1&&count($lostBodies)===2
        &&$intentRows($oldIntent)===$savedArchive,'changed metadata for the same grant key cannot mint or send a replacement intent');
    $server['grant']=array_replace($server['grant'],['grant_key'=>westy_workflow_uuid()]);
    check(westy_continuation_step($p,$w['id'],$receiver)['state']==='active'&&$server['resume_calls']===1
        &&count(westy_continuation_records($p,$w['id'],'intent'))===2&&$intentRows($oldIntent)===$savedArchive,
        'a different authoritative grant permits new work without settling or resending the old unknown intent');

    $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
    $oldIntent=westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver));$savedArchive=$intentRows($oldIntent);
    $server['grant']=array_replace($server['grant'],['grant_key'=>westy_workflow_uuid()]);$staleBody=null;
    $cancelBeforeConsume=static function(string $body)use($receiver,&$server,&$staleBody):array{
        if(json_decode($body,true)['action']==='resume'){
            $staleBody=$body;
            // Supported cancellation/new-grant race at the receiver, before consume.
            $server['grant']=array_replace($server['grant'],['grant_key'=>westy_workflow_uuid()]);
            return ['ok'=>false];
        }
        return $receiver($body);
    };
    check(westy_continuation_step($p,$w['id'],$cancelBeforeConsume)['state']==='unresolved'
        &&$server['resume_calls']===0&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1,
        'grant B cancelled between discovery and consume cannot start a session');
    $intents=westy_continuation_records($p,$w['id'],'intent');$staleIntent=reset($intents);$staleArchive=$intentRows($staleIntent);
    check($staleIntent['body']===$staleBody&&$intentRows($oldIntent)===$savedArchive&&$oldRows($w)===$before,
        'the grant-consumption race retains both original non-executing intents and all command history');
    check(westy_continuation_step($p,$w['id'],$receiver)['state']==='active'&&$server['resume_calls']===1
        &&count(westy_continuation_records($p,$w['id'],'intent'))===3&&$intentRows($staleIntent)===$staleArchive
        &&$intentRows($oldIntent)===$savedArchive&&$oldRows($w)===$before,
        'the newly authoritative grant C proceeds without resending or settling cancelled A or uncertain B');

    foreach(['before_accept','after_accept_lost_escalation'] as $stopPhase){
        $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
        $oldIntent=westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver));
        $stop=static function()use($other):void{
            $state=westy_intake_state($other);westy_intake_update($other,$state['revision'],$state['after_alert_id'],true,1);
        };
        if($stopPhase==='before_accept')$stop();else $server['after_resume']=$stop;
        $transport=static function(string $body)use($receiver):array{
            $r=$receiver($body);return (json_decode($body,true)['schema_version']??null)===1?['ok'=>false]:$r;
        };
        check(westy_continuation_step($p,$w['id'],$transport)['state']==='stopped',$stopPhase.' saves the original stopped intent');
        $savedArchive=$intentRows($oldIntent);$originalAccepted=$server['accepted'];
        $state=westy_intake_state($other);westy_intake_resume($other,1,$state['revision']);unset($server['after_resume']);
        check(westy_continuation_step($p,$w['id'],$transport)['state']==='stopped'
            &&count(westy_continuation_records($p,$w['id'],'intent'))===1,'clearing Stop alone does not remint or reactivate the same stopped grant');
        $server['grant']=['grant_key'=>westy_workflow_uuid(),'assignee_id'=>7,'expected_version'=>$server['version'],'created_at'=>gmdate('Y-m-d\TH:i:s\Z')];
        if($originalAccepted!==null){
            $status=westy_continuation_status($w,$receiver);$request=westy_continuation_request($w);$request['event_key']=$status['event_key'];
            $bad=$status;$bad['pending_grant']['grant_key']=$originalAccepted['grant_key'];
            check(!westy_continuation_status_valid($request,$bad,(int)$w['ticket_id']),'a consumed grant cannot also be the current pending grant');
            $bad=$status;$bad['accepted_continuation']['version']=$bad['version'];$bad['accepted_continuation']['original_receipt']['version']=$bad['version'];
            check(!westy_continuation_status_valid($request,$bad,(int)$w['ticket_id']),'new pending handback must follow the accepted ownership version');
        }
        $result=westy_continuation_step($p,$w['id'],$receiver);
        check($result['state']==='active'&&count(westy_continuation_records($p,$w['id'],'intent'))===2
            &&$server['resume_calls']===($stopPhase==='before_accept'?1:2)
            &&$server['escalate_calls']===($stopPhase==='before_accept'?0:1),
            $stopPhase.' permits genuinely new current grant B after Stop is cleared without replaying A or its escalation');
        check($intentRows($oldIntent)===$savedArchive&&$oldRows($w)===$before,
            $stopPhase.' leaves every old intent phase and prior command byte-identical');
        if($originalAccepted!==null)check($server['receipts'][$originalAccepted['event_key']]['receipt']===$originalAccepted['original_receipt']
            &&westy_continuation_record($p,$w['id'],$oldIntent['continuation_key'],'escalated')===null,
            'new grant does not rewrite the original accepted receipt or fabricate an uncertain escalation outcome');
    }

    foreach(['customer','version','assignee','multiple'] as $badGrant){
        $w=$makeContinuation();$receiver=$makeReceiver($w,$server);
        $oldIntent=westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver));$savedArchive=$intentRows($oldIntent);
        $server['grant']=array_replace($server['grant'],['grant_key'=>westy_workflow_uuid()]);
        $malformed=static function(string $body)use($receiver,$badGrant):array{
            $r=$receiver($body);
            if($badGrant==='customer')$r['customer_id']=westy_workflow_uuid();
            if($badGrant==='version')$r['pending_grant']['expected_version']++;
            if($badGrant==='assignee')$r['pending_grant']['assignee_id']++;
            if($badGrant==='multiple')$r['pending_grant']=[$r['pending_grant'],$r['pending_grant']];
            return $r;
        };
        check(denied(static fn()=>westy_continuation_step($p,$w['id'],$malformed))&&$server['resume_calls']===0
            &&count(westy_continuation_records($p,$w['id'],'intent'))===1&&$intentRows($oldIntent)===$savedArchive,
            'new grant with invalid '.$badGrant.' authority cannot mint a continuation');
    }
    foreach([false,true] as $native){
        $w=$makeContinuation($native);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
        $result=westy_continuation_step($p,$w['id'],$receiver);
        check($result['state']==='active'&&$result['session_id']!==(int)$w['session_id']&&$server['resume_calls']===1,
            ($native?'native':'legacy').' confirmed-unsent handback starts one fresh session');
        check($oldRows($w)===$before,'continuation leaves old session, probes, jobs, native actions, queue and item byte-identical');
        $current=westy_workflow_for_session($p,$result['session_id']);$intent=westy_continuation_current($p,$current);
        check($intent['history']['client_id']===1&&$intent['remote_client_id']===41,'positive handback keeps different MP and SH local numeric client IDs separate');
        check($current['id']===$w['id']&&$current['ticket_id']===$w['ticket_id']&&westy_reset_hash($intent['workflow'])===westy_reset_hash($w),'same case/workflow retains the exact original binding archive');
        check(!str_contains(json_encode($intent),westy_workflow_checks()['storage'])&&!str_contains(json_encode($intent),'diagnostic commands expired'),
            'durable continuation archive contains no raw command or report body');
        check(denied(static fn()=>westy_workflow_for_session($p,(int)$w['session_id'])),'old session is refused by strict execution lookup');
        $snapshot=reset_fixture_snapshot($p,1,1,(int)$w['session_id'],null,true);
        check($snapshot['read_only']&&$snapshot['workflow']['state']==='continued'&&$snapshot['status']==='done','actual API exposes old done session through explicit read-only history');
        $again=westy_continuation_step($p,$w['id'],$receiver);
        check($again['session_id']===$result['session_id']&&$server['resume_calls']===1&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===2,
            'uncertain local success reconciles the same binding without another resume or session');
        $GLOBALS['continuation_receiver']=$receiver;$GLOBALS['CONFIG']['westy_repairs']['enabled']=true;
        westy_repair_step($p,westy_diag_session_get($p,1,$result['session_id']));
        $approval=$p->query("SELECT * FROM westy_queue_approvals WHERE kind='recipe' ORDER BY id DESC LIMIT 1")->fetch();
        check($approval&&$approval['script']===$continuationTemp['body'],'accepted current continuation offers the current exact cleanup material');
        westy_queue_decide($p,$result['queue_id'],1,'admin',(int)$approval['id'],$approval['script_sha256'],true);
        westy_queue_approval_step($p,westy_queue_item_for_session($p,$result['session_id']));
        $job=(int)$p->query('SELECT id FROM jobs ORDER BY id DESC LIMIT 1')->fetchColumn();
        $p->beginTransaction();check(repair_execution_claim($p,$job,3),'actual updated recipe claim accepts current matching continuation authority');$p->rollBack();
        $server['state']='human_owned';$server['version']++;
        $p->beginTransaction();check(!repair_execution_claim($p,$job,3),'historical resume receipt cannot override later human takeover at actual claim');$p->rollBack();
        check($oldRows($w)===$before,'new recipe and later refusal never rewrite any original command');
    }
    $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
    $server['lose_resume']=true;$server['fail_after_accept']=true;
    check(denied(static fn()=>westy_continuation_step($p,$w['id'],$receiver)),'lost resume and status replies remain unresolved');
    check((int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1&&$oldRows($w)===$before,'lost acceptance creates no active session and preserves all evidence');
    $savedBodies=array_values(array_filter($server['bodies'],static fn($raw)=>json_decode($raw,true)['action']==='resume'));
    $server['fail_after_accept']=false;
    $recovered=westy_continuation_step($p,$w['id'],$receiver);
    check($recovered['state']==='active'&&$server['resume_calls']===1&&$savedBodies[0]===$server['original_body'],'fresh status recovers original acceptance without replaying a command or resume');

    foreach(['accepted','missing','mismatched'] as $late){
        $w=$makeContinuation();$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
        $key=westy_workflow_uuid();$request=westy_continuation_request($w,$server['grant'],$key);
        $request['occurred_at']=gmdate('Y-m-d\TH:i:s\Z',time()-86401);
        $body=json_encode($request,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        // Model a previously committed immutable intent, not a rewrite of an existing record.
        mp_active_tenant_write($p,1,static function()use($p,$w,$server,$key,$body):void{
            $history=westy_continuation_history($p,$w);
            westy_continuation_record($p,$w['id'],$key,'intent',['workflow'=>$w,'history'=>$history,'history_sha256'=>westy_reset_hash($history),
                'continuation_key'=>$key,'body'=>$body,'request_sha256'=>hash('sha256',$body),'grant'=>$server['grant'],'remote_client_id'=>41,
                'intake_revision'=>westy_intake_state($p)['revision']],1,3);
        });
        if($late!=='missing'){
            $receipt=['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key','grant_key','continuation_key']))
                +['ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url'],'version'=>3,'state'=>'working','receipt_id'=>$request['event_key'],
                    'replayed'=>false,'accepted_at'=>$request['occurred_at'],'request_sha256'=>$late==='mismatched'?str_repeat('e',64):hash('sha256',$body)];
            $server['state']='working';$server['version']=3;
            $server['accepted']=['grant_key'=>$request['grant_key'],'continuation_key'=>$key,'event_key'=>$request['event_key'],
                'version'=>3,'accepted_at'=>$receipt['accepted_at'],'request_sha256'=>$receipt['request_sha256'],'original_receipt'=>$receipt];
        }
        $result=westy_continuation_step($p,$w['id'],$receiver);
        check($server['resume_calls']===0&&$result['state']===($late==='accepted'?'active':'unresolved'),
            'expired resume uses only fresh status with '.$late.' original acceptance');
        check($oldRows($w)===$before,'late '.$late.' recovery preserves every original command and session');
        if($late!=='accepted')check((int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1,'late '.$late.' evidence never creates active work');
    }

    $w=$makeContinuation();$receiver=$makeReceiver($w,$server);
    $p->exec("CREATE TRIGGER continuation_fail_session BEFORE INSERT ON westy_diag_sessions FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic activation failure'");
    try{check(denied(static fn()=>westy_continuation_step($p,$w['id'],$receiver)),'local finalization failure after remote acceptance surfaces uncertainty');}
    finally{$p->exec('DROP TRIGGER continuation_fail_session');}
    check((int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1&&westy_queue_active($p)===null,'failed finalization rolls back new session and queue together');
    $recovered=westy_continuation_step($p,$w['id'],$receiver);
    check($recovered['state']==='active'&&$server['resume_calls']===1,'same accepted intent recovers a failed local finalization exactly once');

    foreach(['stop','stop_resume','policy','binding','human','active_queue','unknown_lease'] as $race){
        $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
        $oldIntent=westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver));$savedArchive=$intentRows($oldIntent);
        $server['grant']=array_replace($server['grant'],['grant_key'=>westy_workflow_uuid()]);
        $unknownJob=null;$unknownBefore=null;
        $server['after_resume']=static function()use($other,$p,$race,&$server,&$unknownJob,&$unknownBefore):void{
            if($race==='stop'){$state=westy_intake_state($other);westy_intake_update($other,$state['revision'],$state['after_alert_id'],true,1);}
            if($race==='stop_resume'){$state=westy_intake_state($other);$stopped=westy_intake_update($other,$state['revision'],$state['after_alert_id'],true,1);westy_intake_resume($other,1,$stopped['revision']);}
            if($race==='policy'){$policy=westy_policy_read($other);$caps=$policy['capabilities'];$caps['diagnostics']=false;westy_policy_save($other,1,$policy['revision'],$caps);}
            if($race==='binding')$other->exec('UPDATE agents SET client_id=2 WHERE id=3');
            if($race==='human'){$server['state']='human_owned';$server['version']++;}
            if($race==='active_queue')westy_queue_start($other,1,[103],westy_workflow_uuid());
            if($race==='unknown_lease'){
                $unknownJob=mp_job_insert($other,3,1,'powershell','Synthetic unresolved independent work');
                $other->beginTransaction();check(repair_execution_claim($other,$unknownJob,3),'continuation race acquires a real independent delivered execution lease');$other->commit();
                $other->exec('UPDATE jobs SET status=\'expired\' WHERE id='.$unknownJob);
                $unknownBefore=[$other->query('SELECT * FROM jobs WHERE id='.$unknownJob)->fetch(),
                    $other->query('SELECT * FROM repair_executions WHERE job_id='.$unknownJob)->fetch()];
            }
        };
        $result=westy_continuation_step($p,$w['id'],$receiver);
        check($result['state']==='stopped'&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1,
            $race.' after receiver acceptance creates no fresh active session');
        check($oldRows($w)===$before,$race.' preserves every original closed-session and unsent-command field');
        check($server['escalate_calls']===($race==='human'?0:1),$race.' respects actual current owner before exact-v1 handback');
        check($intentRows($oldIntent)===$savedArchive&&count(westy_continuation_records($p,$w['id'],'intent'))===2
            &&$server['resume_calls']===1,$race.' on new grant B preserves old intent A without sending it');
        if($unknownJob!==null)check([$p->query('SELECT * FROM jobs WHERE id='.$unknownJob)->fetch(),
            $p->query('SELECT * FROM repair_executions WHERE job_id='.$unknownJob)->fetch()]===$unknownBefore,
            'continuation refusal preserves the actual independent unknown job and lease byte-identically');
    }
    foreach(['lost_before_accept','lost_after_accept','version_changed'] as $loss){
        $w=$makeContinuation(true);$before=$oldRows($w);$receiver=$makeReceiver($w,$server);$escalations=[];
        $server['after_resume']=static function()use($other):void{
            $state=westy_intake_state($other);westy_intake_update($other,$state['revision'],$state['after_alert_id'],true,1);
        };
        $transport=static function(string $body)use($receiver,$loss,&$escalations):array{
            $request=json_decode($body,true);
            if(($request['schema_version']??null)!==1)return $receiver($body);
            $escalations[]=$body;
            if(count($escalations)===1){
                if($loss==='lost_after_accept')$receiver($body);
                return ['ok'=>false];
            }
            return $receiver($body);
        };
        check(westy_continuation_step($p,$w['id'],$transport)['state']==='stopped',$loss.' preserves Stop after an uncertain handback reply');
        $intents=westy_continuation_records($p,$w['id'],'intent');$key=array_key_first($intents);
        $outbox=westy_continuation_record($p,$w['id'],$key,'escalation');
        if($loss==='version_changed')$server['version']++;
        $again=westy_continuation_step($p,$w['id'],$transport);
        check($again['state']==='stopped'&&$server['resume_calls']===1
            &&count($escalations)===($loss==='lost_before_accept'?2:1)
            &&count(array_unique($escalations))===1&&$escalations[0]===$outbox['body'],
            $loss.' never remints a resume or changes the frozen escalation event, body or expected version');
        check(count(westy_continuation_records($p,$w['id'],'intent'))===1
            &&westy_continuation_record($p,$w['id'],$key,'escalation')===$outbox
            &&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1&&$oldRows($w)===$before,
            $loss.' retains the original command history and one durable handback intent');
    }
    $w=$makeContinuation();$before=$oldRows($w);$receiver=$makeReceiver($w,$server);
    $p->exec('INSERT INTO automation_runs(automation_id,alert_id,agent_id) VALUES(3,100,3)');
    $priorRun=$p->query('SELECT * FROM automation_runs')->fetchAll();
    check(westy_continuation_step($p,$w['id'],$receiver)['state']==='ineligible'&&$server['resume_calls']===0,
        'a prior standalone run for the same alert cannot be rebound into a continuation');
    check($oldRows($w)===$before&&$p->query('SELECT * FROM automation_runs')->fetchAll()===$priorRun,
        'refusing an existing same-case run preserves the run and every prior command');
    foreach(['claimed','started','dispatched','delivered','output','unknown_native'] as $bad){
        $w=$makeContinuation(true);$receiver=$makeReceiver($w,$server);
        if($bad==='claimed')$p->exec('UPDATE endpoint_shell_actions SET claimed_at=UTC_TIMESTAMP() LIMIT 1');
        if($bad==='started')$p->exec('UPDATE endpoint_shell_actions SET started_at=UTC_TIMESTAMP() LIMIT 1');
        if($bad==='dispatched')$p->exec('UPDATE endpoint_shell_actions SET terminal_dispatched_at=UTC_TIMESTAMP() LIMIT 1');
        if($bad==='delivered')$p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() LIMIT 1');
        if($bad==='output')$p->exec("UPDATE jobs SET output='Synthetic real output' LIMIT 1");
        if($bad==='unknown_native')$p->exec("UPDATE endpoint_shell_actions SET state='unknown' LIMIT 1");
        $before=$oldRows($w);$result=westy_continuation_step($p,$w['id'],$receiver);
        check($result['state']==='ineligible'&&$server['resume_calls']===0&&$oldRows($w)===$before,$bad.' history cannot be called confirmed-unsent or modified to qualify');
    }
    $w=$makeContinuation();$before=$oldRows($w);$visited=[];
    for($n=0;$n<5;$n++){
        $aid=3000+$n;$p->prepare("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES(?,3,'disk_pct:C:','disk_pct','C:','critical','open',UTC_TIMESTAMP(),'Synthetic discovery case')")->execute([$aid]);
        $sid=westy_diag_session_create($p,1,1,3,'Synthetic discovery-only closed session','auto');
        mp_active_tenant_write($p,1,static function()use($p,$sid,$aid):void{westy_workflow_attach($p,$sid,westy_workflow_alert($p,$aid));});
        westy_diag_session_close($p,1,$sid,'error',null);
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='needs_human',remote_version=2,pending_payload=NULL,ticket_id=10,ticket_url='https://safeharbor.8westit.com/ticket.php?id=10' WHERE session_id=?")->execute([$sid]);
        $qid=westy_workflow_uuid();
        $p->prepare("INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,status,reason) VALUES(?,1,1,?,?,'completed','complete')")
            ->execute([$qid,westy_workflow_uuid(),hash('sha256','synthetic discovery '.$aid)]);
        $p->prepare("INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,device_name,alert_message,status,reason,session_id,finished_at)
            VALUES(1,?,1,?,3,1,?,'disk_pct:C:','Synthetic device','Synthetic case','needs_human','needs_human',?,UTC_TIMESTAMP())")->execute([$qid,$aid,$customer,$sid]);
    }
    $p->exec('UPDATE westy_alert_workflows SET updated_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR');
    $GLOBALS['continuation_receiver']=static function(string $raw)use(&$visited):array{
        $request=json_decode($raw,true);$visited[]=$request['workflow_key'];
        return ['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key']))
            +['ticket_id'=>10,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=10','version'=>2,'state'=>'needs_human','receipt_id'=>null,'replayed'=>false,
                'binding'=>['client_id'=>41,'status'=>'active'],'ticket'=>['client_id'=>41,'status'=>'open','assignee_id'=>7,'merged_into_id'=>null,'resolved_at'=>null],
                'pending_grant'=>null,'accepted_continuation'=>null];
    };
    check(!westy_continuation_tick($p)&&!westy_continuation_tick($p)&&count(array_unique($visited))===6,
        'bounded continuation discovery rotates beyond five cases without grants');
    check($oldRows($w)===$before,'discovery rotation leaves every old session and execution row unchanged');
    unset($GLOBALS['continuation_receiver']);

    $w=$makeContinuation();$receiver=$makeReceiver($w,$server);$beforeAudit=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
    $p->exec("CREATE TRIGGER continuation_fail_audit BEFORE INSERT ON audit_log FOR EACH ROW BEGIN IF NEW.action='westy_continue_record' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic archive failure'; END IF; END");
    try{check(denied(static fn()=>westy_continuation_step($p,$w['id'],$receiver)),'failed durable intent prevents resume transport');}
    finally{$p->exec('DROP TRIGGER continuation_fail_audit');}
    check($server['resume_calls']===0&&(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$beforeAudit,'failed intent rolls back every archive fragment before network action');
    $result=westy_continuation_step($p,$w['id'],$receiver);
    $p->exec("UPDATE audit_log SET detail=CONCAT(LEFT(detail,CHAR_LENGTH(detail)-1),'!') WHERE action='westy_continue_data' AND detail LIKE 'v1|".$w['id']."|%|activated|%' LIMIT 1");
    check(denied(static fn()=>westy_continuation_current($p,westy_workflow_for_session($p,$result['session_id']))),'corrupt activated archive cannot downgrade a multiple-binding session to v1 authority');
    check(denied(static fn()=>westy_workflow_snapshot($p,(int)$w['session_id'])),'corrupt history is not hidden behind a misleading historical projection');
}finally{unset($GLOBALS['continuation_receiver']);diag_unlock($p,$continuationLock);}

// A finished native UNKNOWN is not completion and keeps its immutable evidence,
// but after its recorded lease ends it can be handed to the same case's human.
$firstLeaseFrame=static fn(string $action,string $fingerprint):array=>endpoint_terminal_progress(['action_id'=>$action,'fingerprint'=>$fingerprint,
    'state'=>'running','sequence'=>0,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>0,'truncated'=>false]);
// Omit withFirstFrame for settled historical UNKNOWN rows. An explicit value builds a running lease.
$makeUnknownQueue=static function(bool $parkedFirst=false,?bool $withFirstFrame=null)use($p,$firstLeaseFrame):array{
    unset($GLOBALS['continuation_receiver'],$GLOBALS['queue_handoff_receiver'],$GLOBALS['queue_provider_reply']);
    $p->exec('DELETE FROM endpoint_shell_actions');$p->exec('DELETE FROM westy_automatic_queue_origins');$p->exec('DELETE FROM westy_automatic_intake');
    queue_reset();$policy=westy_policy_read($p);westy_policy_save($p,1,$policy['revision'],westy_policy_defaults());
    $GLOBALS['CONFIG']['westy_workflow']['enabled']=true;$GLOBALS['CONFIG']['ai']['enabled']=true;
    $q=westy_queue_start($p,1,$parkedFirst?[1,100]:[100,1],westy_workflow_uuid());westy_queue_tick($p);
    $parked=null;
    if($parkedFirst){
        $parked=queue_item($q);
        check(westy_workflow_can_work($p,(int)$parked['session_id']),'Stop fixture first owns the different-agent parked case');
        queue_probe($q,'Write-Output "Synthetic sibling awaiting review"');westy_queue_tick($p);
        check(westy_queue_get($p,$q['id'])['active_item_id']===null&&queue_item($q)['status']==='active','Stop fixture uses normal approval parking before the next device');
        westy_queue_tick($p);
    }
    $active=westy_queue_get($p,$q['id'])['active_item_id'];
    $item=tenant_query($p,'SELECT * FROM westy_alert_queue_items WHERE tenant_id=? AND id=?',[1,$active])->fetch();$sid=(int)$item['session_id'];
    check(westy_workflow_can_work($p,$sid),'UNKNOWN fixture obtains the original case through real v1 delivery');
    $script=westy_workflow_checks()['storage'];
    $probe=westy_diag_probe_add($p,$sid,1,'Synthetic original check','Synthetic original evidence',$script,'read_only','auto');
    $p->beginTransaction();
    $job=mp_job_insert($p,3,1,'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'session_id'=>$sid]]);
    westy_diag_probe_attach_job($p,(int)$probe['id'],$job);$p->commit();
    $action=bin2hex(random_bytes(16));$generation=$p->query('SELECT generation FROM repair_executions WHERE job_id='.$job)->fetchColumn();
    $meta=['version'=>2,'runtime'=>ENDPOINT_TERMINAL_RUNTIME,'execution_context'=>'system','tty'=>false,'fingerprint'=>hash('sha256','synthetic-native:'.$action),
        'review'=>['decision'=>'ordinary','reason'=>'Synthetic independently reviewed check','phase'=>'ready','review_available'=>true,'review_sha256'=>str_repeat('d',64)],'authority_kind'=>'staff'];
    $p->prepare('UPDATE repair_executions SET owner_token=? WHERE job_id=?')->execute(['native:'.substr(bin2hex(random_bytes(29)),0,57),$job]);
    $p->prepare("INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
        conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,expires_at,claimed_at,
        job_id,execution_generation,staff_session_id,staff_user_id,terminal_json)
        VALUES(?,1,1,3,?,'synthetic','{}',?,?,'alert',?,?,?,'script','Synthetic original check','claimed',UTC_TIMESTAMP(),UTC_TIMESTAMP()+INTERVAL 3 MINUTE,UTC_TIMESTAMP(),?,?,?,1,?)")
        ->execute([$action,bin2hex(random_bytes(16)),bin2hex(random_bytes(16)),bin2hex(random_bytes(16)),substr(hash('sha256','staff-probe:'.$probe['id']),0,32),hash('sha256',$job.':'.$generation.':'.hash('sha256',$script)),hash('sha256',$script),$job,$generation,$sid,json_encode($meta,JSON_THROW_ON_ERROR)]);
    $p->beginTransaction();check(repair_execution_claim($p,$job,3,null,$action),'UNKNOWN fixture uses the actual native-bound execution claim');$p->commit();
    if($withFirstFrame===null){
        $p->prepare("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$job]);
        $p->prepare("UPDATE endpoint_shell_actions SET state='unknown',started_at=UTC_TIMESTAMP(),terminal_dispatched_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP(),expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE action_id=?")->execute([$action]);
    }else{
        $wire=$withFirstFrame?json_encode($firstLeaseFrame($action,$meta['fingerprint']),JSON_THROW_ON_ERROR):null;
        if($wire!==null)$meta['progress_sha256']=hash('sha256',$wire);
        tenant_query($p,"UPDATE jobs j JOIN repair_executions r ON r.job_id=j.id AND r.agent_id=j.agent_id SET j.status='running',j.picked_at=UTC_TIMESTAMP()
            WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=?",[1,3,$job]);
        tenant_query($p,"UPDATE endpoint_shell_actions SET state='running',started_at=UTC_TIMESTAMP(),terminal_dispatched_at=UTC_TIMESTAMP(),
            terminal_progress_json=?,terminal_json=? WHERE tenant_id=? AND agent_id=? AND action_id=?",[$wire,json_encode($meta,JSON_THROW_ON_ERROR),1,3,$action]);
    }
    return [$q,$item,$job,$action,$parked];
};
$unknownReceiver=static function(array $item,array &$server)use($p):void{
    $w=westy_workflow_for_session($p,(int)$item['session_id']);
    $server=['state'=>'working','version'=>(int)$w['remote_version'],'bodies'=>[],'receipts'=>[],
        'accepted'=>0,'lose_escalate'=>false,'lose_status'=>false];
    $GLOBALS['queue_handoff_receiver']=static function(string $body)use($w,&$server):?array{
        $r=json_decode($body,true);
        if($r['workflow_key']!==$w['id'])return null;
        $server['bodies'][]=$body;
        check($r['schema_version']===1&&$r['tenant_slug']===$w['tenant_slug']&&$r['customer_id']===$w['customer_id']
            &&$r['alert_key']==='alert:'.$w['alert_id']&&in_array($r['action'],['status','escalate'],true),
            'UNKNOWN handoff uses only the exact original v1 case tuple and status/escalation');
        if($r['action']==='escalate'){
            if(isset($server['receipts'][$r['event_key']])){
                $old=$server['receipts'][$r['event_key']];check($body===$old['body'],'lost UNKNOWN escalation reply retries byte-identical request');
                return $old['receipt'];
            }
            if($server['state']!=='working'||$r['expected_version']!==$server['version'])return ['ok'=>false];
            $server['state']='needs_human';$server['version']++;$server['accepted']++;
        }
        $reply=['ok'=>true]+array_intersect_key($r,array_flip(['event_key','tenant_slug','customer_id','alert_key','workflow_key','action']))
            +['receipt_id'=>$r['action']==='status'?null:$r['event_key'],'version'=>$server['version'],'state'=>$server['state'],
                'ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url']];
        if($r['action']==='escalate')$server['receipts'][$r['event_key']]=['body'=>$body,'receipt'=>$reply];
        if(isset($server['after_'.$r['action']])){$hook=$server['after_'.$r['action']];unset($server['after_'.$r['action']]);fixture_other_process($hook);}
        if(isset($server['reply_override']))$reply=array_replace($reply,$server['reply_override']);
        if($server['lose_'.$r['action']])return ['ok'=>false];
        return $reply;
    };
};
$unknownRows=static function(int $job,string $action)use($p):array{
    $native=$p->prepare('SELECT * FROM endpoint_shell_actions WHERE action_id=?');$native->execute([$action]);
    return [$p->query('SELECT * FROM jobs WHERE id='.$job)->fetch(),
        $p->query('SELECT * FROM repair_executions WHERE job_id='.$job)->fetch(),$native->fetch(),
        $p->query('SELECT * FROM westy_diag_probes WHERE job_id='.$job)->fetch()];
};
$unknownLock=diag_lock($p,'queue');check($unknownLock!==null,'UNKNOWN handoff holds the actual tenant queue mutex');
try{
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$before=$unknownRows($job,$action);
    westy_queue_tick($p);
    check(queue_item($q)['status']==='active'&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1
        &&$unknownRows($job,$action)===$before,'finished UNKNOWN with an unexpired recorded lease retains the tenant reservation and every original row');
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
    $before=$unknownRows($job,$action);
    for($n=0;$n<2;$n++)westy_queue_tick($p);
    check(queue_item($q)['status']==='needs_human'&&(int)$p->query("SELECT COUNT(*) FROM westy_diag_sessions WHERE agent_id=1 AND status='active'")->fetchColumn()===1,
        'finished UNKNOWN after recorded lease expiry hands back its original case and advances to a different agent');
    check($unknownRows($job,$action)===$before,'UNKNOWN queue handoff leaves the original job, native action, repair lease and probe byte-identical');
    $w=westy_workflow_for_session($p,(int)$item['session_id']);$s=westy_diag_session_get($p,1,(int)$item['session_id']);
    $escalation=json_decode($server['receipts'][array_key_first($server['receipts'])]['body'],true);
    check($server['accepted']===1&&$w['remote_state']==='needs_human'&&(int)$w['remote_version']===2&&$w['pending_payload']===null
        &&$s['status']==='error'&&$s['report']===null&&str_contains($escalation['summary'],'UNKNOWN')
        &&str_contains($escalation['summary'],(string)$job)&&$escalation['expected_version']===1&&$escalation['job_id']===null,
        'UNKNOWN is attributed to its original job and exact-version case receipt, without report completion or recovery proof');
    check(denied(static fn()=>mp_active_tenant_write($p,1,static fn()=>repair_execution_assert_idle($p,3,false))),
        'normal handoff does not release the actual per-device UNKNOWN execution fence');
    check(!westy_queue_session_can_dispatch($p,(int)$item['session_id'])&&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,
        'handed-back UNKNOWN session cannot send another command or replay the original');
    $continuationServer=[];$receiver=$makeReceiver($w,$continuationServer);
    check(westy_continuation_step($p,$w['id'],$receiver)['state']==='ineligible'&&$continuationServer['resume_calls']===0,
        'finished delivered UNKNOWN remains ineligible for confirmed-unsent continuation');
    westy_queue_control($p,$q['id'],1,'admin','stop');westy_queue_tick($p);westy_queue_tick($p);
    check(westy_queue_get($p,$q['id'])['status']==='stopped','the independent next item can stop normally after UNKNOWN handoff');
    $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES(104,1,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic later batch')");
    $GLOBALS['remote']='working';
    $next=westy_queue_start($p,1,[103,104],westy_workflow_uuid());westy_queue_tick($p);westy_queue_tick($p);
    $nextItems=westy_queue_snapshot($p,westy_queue_get($p,$next['id']))['items'];
    // The handoff released the tenant slot; the new case on device 3 still sees the just-expired command.
    check(array_column($nextItems,'status')===['deferred','active'] && $nextItems[0]['reason']==='device_busy'
        && $nextItems[0]['session_id']===null && (int)$nextItems[1]['agent_id']===1 && queue_held_banner($p,3,$job)
        && $unknownRows($job,$action)===$before,'later work advances on the other computer while the original delivery remains held');

    foreach(['job_running','job_unfinished','native_claimed','native_running','native_unfinished','native_lease','result','progress','progress_schema','generation','owner','request_key','staff_user','staff_session','missing_native','missing_execution'] as $bad){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        if($bad==='job_running')$p->exec("UPDATE jobs SET status='running' WHERE id=".$job);
        if($bad==='job_unfinished')$p->exec('UPDATE jobs SET finished_at=NULL WHERE id='.$job);
        if($bad==='native_claimed'||$bad==='native_running')$p->prepare('UPDATE endpoint_shell_actions SET state=? WHERE action_id=?')->execute([substr($bad,7),$action]);
        if($bad==='native_unfinished')$p->prepare('UPDATE endpoint_shell_actions SET finished_at=NULL WHERE action_id=?')->execute([$action]);
        if($bad==='native_lease')$p->prepare('UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 MINUTE WHERE action_id=?')->execute([$action]);
        if($bad==='result')$p->prepare("UPDATE endpoint_shell_actions SET result_json='{}',result_hash=? WHERE action_id=?")->execute([str_repeat('b',64),$action]);
        if($bad==='progress')$p->prepare("UPDATE endpoint_shell_actions SET terminal_progress_json='{}' WHERE action_id=?")->execute([$action]);
        if($bad==='progress_schema')$p->exec('ALTER TABLE endpoint_shell_actions DROP COLUMN terminal_progress_json');
        if($bad==='generation')$p->prepare('UPDATE endpoint_shell_actions SET execution_generation=execution_generation+1 WHERE action_id=?')->execute([$action]);
        if($bad==='owner')$p->prepare('UPDATE repair_executions SET owner_token=? WHERE job_id=?')->execute([str_repeat('c',64),$job]);
        if($bad==='request_key')$p->prepare('UPDATE endpoint_shell_actions SET request_key=? WHERE action_id=?')->execute([bin2hex(random_bytes(16)),$action]);
        if($bad==='staff_user')$p->prepare('UPDATE endpoint_shell_actions SET staff_user_id=2 WHERE action_id=?')->execute([$action]);
        if($bad==='staff_session')$p->prepare('UPDATE endpoint_shell_actions SET staff_session_id=staff_session_id+1 WHERE action_id=?')->execute([$action]);
        if($bad==='missing_native')$p->prepare('DELETE FROM endpoint_shell_actions WHERE action_id=?')->execute([$action]);
        if($bad==='missing_execution')$p->exec('DELETE FROM repair_executions WHERE job_id='.$job);
        $before=$unknownRows($job,$action);westy_queue_tick($p);
        check(queue_item($q)['status']!=='needs_human'&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1
            &&$server['accepted']===0&&$unknownRows($job,$action)===$before,$bad.' cannot release the UNKNOWN queue item or modify original evidence');
        if($bad==='progress_schema')$p->exec('ALTER TABLE endpoint_shell_actions ADD COLUMN terminal_progress_json JSON NULL');
    }
    foreach(['pause','stop'] as $control){
        foreach(['before','during_status'] as $when){
            [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
            $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
            $before=$unknownRows($job,$action);
            $controlNow=static fn()=>westy_queue_control($p,$q['id'],1,'admin',$control);
            if($when==='before')$controlNow();else $server['after_status']=$controlNow;
            westy_queue_tick($p);westy_queue_tick($p);
            check(queue_item($q)['status']==='needs_human'&&westy_queue_get($p,$q['id'])['status']===($control==='pause'?'paused':'stopped')
                &&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1&&$unknownRows($job,$action)===$before,
                $control.' '.$when.' allows truthful handoff without starting the next item or changing original execution');
        }
    }
    foreach(['needs_human','human_owned'] as $state){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$server['state']=$state;$server['version']=2;
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);$before=$unknownRows($job,$action);
        westy_queue_tick($p);
        check(queue_item($q)['status']==='needs_human'&&$server['accepted']===0&&westy_workflow_for_session($p,(int)$item['session_id'])['remote_state']===$state
            &&$unknownRows($job,$action)===$before,'current '.$state.' ownership is preserved without an escalation or ownership claim');
    }
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$server['lose_escalate']=true;
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);$before=$unknownRows($job,$action);
    westy_queue_tick($p);$pending=westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload'];
    check(queue_item($q)['status']==='draining'&&queue_item($q)['reason']==='execution_unknown'&&is_string($pending)
        &&$server['accepted']===1&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1,
        'lost escalation receipt keeps the same item draining and its immutable pending request before advancement');
    $p->prepare('UPDATE westy_alert_workflows SET next_attempt_at=NULL WHERE session_id=?')->execute([$item['session_id']]);
    $server['lose_escalate']=false;westy_queue_tick($p);
    $sent=array_values(array_filter($server['bodies'],static fn($body)=>json_decode($body,true)['action']==='escalate'));
    check($sent===[$pending,$pending]&&$server['accepted']===1&&queue_item($q)['status']==='needs_human'&&$unknownRows($job,$action)===$before,
        'same original escalation receipt reconciles once without reminting, replaying commands or rewriting UNKNOWN history');

    // Real late-result persistence remains available during a pending handoff.
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$server['lose_escalate']=true;
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);westy_queue_tick($p);
    $pending=westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload'];$lease=$unknownRows($job,$action)[1];
    $result=['state'=>'completed','stdout'=>'Synthetic late original evidence','stderr'=>'','exit_code'=>0,'duration_ms'=>20,'truncated'=>false];
    $late=mp_active_tenant_write($p,1,static function()use($p,$action,$result):array{
        $native=tenant_query($p,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND action_id=? FOR UPDATE',[1,$action])->fetch();
        return endpoint_shell_finish($p,$native,$result);
    });
    $lateRows=$unknownRows($job,$action);
    check($late['state']==='completed'&&$lateRows[0]['status']==='done'&&(int)$lateRows[0]['exit_code']===0
        &&$lateRows[1]===$lease&&$lateRows[2]['result_hash']!==null,'actual late native result records original evidence without renewing or settling its repair lease');
    $p->prepare('UPDATE westy_alert_workflows SET next_attempt_at=NULL WHERE session_id=?')->execute([$item['session_id']]);
    $server['lose_escalate']=false;westy_queue_tick($p);
    check(queue_item($q)['status']==='needs_human'&&$unknownRows($job,$action)===$lateRows
        &&end($server['bodies'])===$pending&&$server['accepted']===1&&westy_diag_session_get($p,1,(int)$item['session_id'])['status']==='error',
        'late original result is preserved through the frozen UNKNOWN handoff without reopening the session or claiming recovery');

    foreach(['takeover','lease','running'] as $race){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        $raceRows=null;$server['after_status']=static function()use($p,$job,$action,$race,&$server,&$raceRows,$unknownRows):void{
            if($race==='takeover'){$server['state']='human_owned';$server['version']++;}
            if($race==='lease')$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 MINUTE WHERE job_id='.$job);
            if($race==='running')$p->prepare("UPDATE endpoint_shell_actions SET state='running',finished_at=NULL WHERE action_id=?")->execute([$action]);
            $raceRows=$unknownRows($job,$action);
        };
        westy_queue_tick($p);$w=westy_workflow_for_session($p,(int)$item['session_id']);
        check(queue_item($q)['status']!=='needs_human'&&$server['accepted']===0&&$unknownRows($job,$action)===$raceRows
            &&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1,
            $race.' after the status reply prevents stale handoff advancement and preserves current execution facts');
        if($race==='takeover'){
            $pending=$w['pending_payload'];$p->prepare('UPDATE westy_alert_workflows SET next_attempt_at=NULL WHERE session_id=?')->execute([$item['session_id']]);
            westy_queue_tick($p);
            check(westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload']===$pending
                &&$server['state']==='human_owned'&&$server['version']===2,'a takeover conflict retains the frozen original escalation and never claims ownership or remints against the human version');
        }
    }
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
    $w=westy_workflow_for_session($p,(int)$item['session_id']);westy_workflow_enqueue($p,$w,'progress','Synthetic already pending operation');
    $pending=westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload'];$before=$unknownRows($job,$action);
    westy_queue_tick($p);
    check(westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload']===$pending&&$server['bodies']===[]
        &&queue_item($q)['status']==='active'&&$unknownRows($job,$action)===$before,'UNKNOWN handoff never overwrites or sends a different pending workflow operation');
    tenant_unbind();tenant_bind(2);
    check(!westy_queue_unknown_handoff($p,$item),'a different tenant cannot advance or hand off this item');westy_queue_tick($p);
    tenant_unbind();tenant_bind(1);
    check($unknownRows($job,$action)===$before&&westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload']===$pending,
        'foreign tenant calls leave original UNKNOWN rows and frozen case request unchanged');

    // A failed local finalization may retry the accepted handoff; it may not
    // release the item early or send a second escalation under a fresh identity.
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);$before=$unknownRows($job,$action);
    $p->exec("CREATE TRIGGER unknown_fail_finish BEFORE UPDATE ON westy_alert_queue_items FOR EACH ROW BEGIN IF NEW.status='needs_human' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic finalization failure'; END IF; END");
    try{westy_queue_tick($p);}finally{$p->exec('DROP TRIGGER unknown_fail_finish');}
    check(queue_item($q)['status']==='draining'&&$server['accepted']===1&&westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload']===null,
        'failed local finalization retains the accepted same-case receipt and draining item');
    westy_queue_tick($p);$audit=$p->prepare("SELECT COUNT(*) FROM audit_log WHERE action='westy_queue_unknown' AND detail LIKE ?");$audit->execute(['% session='.$item['session_id'].' jobs=%']);
    check(queue_item($q)['status']==='needs_human'&&$server['accepted']===1&&(int)$audit->fetchColumn()===1&&$unknownRows($job,$action)===$before,
        'restart after accepted handoff finalizes once from current status without duplicate escalation or attribution');

    foreach(['ticket','receipt','tenant','customer','alert','version'] as $bad){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
        $server['reply_override']=match($bad){'ticket'=>['ticket_id'=>999,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=999'],
            'receipt'=>['receipt_id'=>westy_workflow_uuid()],'tenant'=>['tenant_slug'=>'foreign'],'customer'=>['customer_id'=>westy_workflow_uuid()],
            'alert'=>['alert_key'=>'alert:999'],'version'=>['version'=>'1']};
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);$before=$unknownRows($job,$action);
        westy_queue_tick($p);$w=westy_workflow_for_session($p,(int)$item['session_id']);
        check(queue_item($q)['status']==='active'&&$w['pending_payload']!==null&&(int)$w['ticket_id']===10&&$server['accepted']===0
            &&$unknownRows($job,$action)===$before,'invalid '.$bad.' status receipt cannot confirm UNKNOWN handoff or retarget its case');
    }
    // Stop still visits already-active parked siblings while this item remains held.
    $stopCases=[];
    foreach(['live_lease','exhausted_handoff','integration_disabled','missing_binding'] as $blocked){
        [$q,$item,$job,$action,$parked]=$makeUnknownQueue(true);$server=[];$unknownReceiver($item,$server);
        if($blocked!=='live_lease')$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        if($blocked==='exhausted_handoff')$p->prepare('UPDATE westy_alert_workflows SET attempts=10 WHERE session_id=?')->execute([$item['session_id']]);
        if($blocked==='integration_disabled')$GLOBALS['CONFIG']['westy_workflow']['enabled']=false;
        if($blocked==='missing_binding')$p->exec('DELETE FROM repair_executions WHERE job_id='.$job);
        $before=$unknownRows($job,$action);westy_queue_control($p,$q['id'],1,'admin','stop');
        westy_queue_tick($p);westy_queue_tick($p);westy_queue_tick($p);
        $sibling=westy_queue_item_for_session($p,(int)$parked['session_id']);
        $stopCases[$blocked]=$sibling['status'];
        echo 'UNKNOWN_STOP_REVIEW '.json_encode(['blocked'=>$blocked,'sibling_status'=>$sibling['status']])."\n";
        check($unknownRows($job,$action)===$before&&westy_queue_get($p,$q['id'])['status']==='stopping'
            &&westy_queue_active($p)!==null&&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,
            $blocked.' Stop preserves original uncertainty and the tenant reservation without sending another command');
    }
    check(count(array_filter($stopCases,static fn($state)=>$state==='needs_human'))===count($stopCases),
        'Stop still cancels and hands back other parked active devices while the UNKNOWN item remains held');

    // Exercise terminal persistence when a frame arrives after the native lease expired.
    $persistLateProgress=static function(int $job,string $action,string $kind)use($p,$firstLeaseFrame):void{
        mp_active_tenant_write($p,1,static function()use($p,$action,$kind,$firstLeaseFrame):void{
            tenant_query($p,"UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE tenant_id=? AND agent_id=? AND action_id=? AND state='running'",[1,3,$action]);
            $native=tenant_query($p,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND action_id=? FOR UPDATE',[1,$action])->fetch();
            $meta=endpoint_terminal_metadata($native);
            if($kind==='late_first'){
                check($native['terminal_progress_json']===null&&endpoint_terminal_exchange($p,$native,$firstLeaseFrame($action,$meta['fingerprint']))['state']==='cancelled',
                    'a late first frame cannot start an expired staff action');
                return;
            }
            $progress=['action_id'=>$action,'fingerprint'=>$meta['fingerprint'],'state'=>str_contains($kind,'final')?'unknown':'running',
                'sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'Synthetic partial native output','stderr'=>'Synthetic uncertainty',
                'duration_ms'=>250,'truncated'=>false];
            check($native['terminal_progress_json']!==null&&endpoint_terminal_exchange($p,$native,$progress)['state']==='unknown','canonical '.$kind.' persistence records a finished UNKNOWN without a fabricated exit');
        });
        if(str_contains($kind,'retained')){
            $p->prepare("UPDATE jobs SET output='Synthetic retained partial job output' WHERE id=?")->execute([$job]);
            $probe=(int)$p->query('SELECT id FROM westy_diag_probes WHERE job_id='.$job)->fetchColumn();
            westy_diag_probe_store_result($p,$probe,'[job status: expired, exit code: unknown] Synthetic retained partial evidence');
        }
        if(str_contains($kind,'pruned')){
            $p->prepare('UPDATE endpoint_shell_actions SET finished_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE action_id=?')->execute([$action]);
            endpoint_shell_prune($p,1,50);
        }
        if(str_contains($kind,'_error_marker'))$p->exec("UPDATE jobs SET status='error' WHERE id=".$job);
        if(str_contains($kind,'_done_marker'))$p->exec("UPDATE jobs SET status='done' WHERE id=".$job);
    };
    [$q,$item,$job,$action]=$makeUnknownQueue(withFirstFrame:false);$persistLateProgress($job,$action,'late_first');
    $lateFirst=endpoint_shell_alert_for_job($p,3,$job);
    check($lateFirst['state']==='cancelled'&&$lateFirst['terminal_progress_json']===null&&$lateFirst['result_json']===null
        &&repair_execution_not_started($p,3,$job),'a late first frame leaves the original job not_started with no invented progress or result');
    $progressCases=[];
    foreach(['partial','final_unknown','partial_retained','partial_pruned','final_unknown_pruned','final_unknown_error_marker','final_unknown_done_marker'] as $kind){
        [$q,$item,$job,$action]=$makeUnknownQueue(withFirstFrame:true);$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        $persistLateProgress($job,$action,$kind);$before=$unknownRows($job,$action);
        westy_queue_tick($p);westy_queue_tick($p);
        $progressCases[$kind]=['item'=>queue_item($q)['status'],'next_active'=>(int)$p->query("SELECT COUNT(*) FROM westy_diag_sessions WHERE agent_id=1 AND status='active'")->fetchColumn()];
        echo 'UNKNOWN_PROGRESS_REVIEW '.json_encode(['kind'=>$kind]+$progressCases[$kind])."\n";
        check($unknownRows($job,$action)===$before&&$before[0]['exit_code']===null&&$before[2]['state']==='unknown',
            $kind.' handoff preserves every original partial/result/job/probe/lease byte and keeps the outcome unknown');
        check(denied(static fn()=>mp_active_tenant_write($p,1,static fn()=>repair_execution_assert_idle($p,3,false))),
            $kind.' retains the actual automatic per-device execution fence');
    }
    check(count(array_filter($progressCases,static fn($case)=>$case['item']==='needs_human'&&$case['next_active']===1))===count($progressCases),
        'valid partial and final UNKNOWN history no longer retains the whole-tenant queue reservation');

    foreach(['frame_action','frame_fingerprint','frame_exit','frame_digest','result_digest','result_shape','metadata','repair_lease','native_lease','native_running','job_running'] as $bad){
        [$q,$item,$job,$action]=$makeUnknownQueue(withFirstFrame:true);$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        $persistLateProgress($job,$action,'final_unknown');
        $native=$unknownRows($job,$action)[2];$progress=json_decode($native['terminal_progress_json'],true);
        if($bad==='frame_action')$progress['action_id']=bin2hex(random_bytes(16));
        if($bad==='frame_fingerprint')$progress['fingerprint']=str_repeat('e',64);
        if($bad==='frame_exit')$progress['exit_code']=0;
        if($bad==='frame_digest')$progress['stdout']='Changed original frame';
        if(str_starts_with($bad,'frame_'))$p->prepare('UPDATE endpoint_shell_actions SET terminal_progress_json=? WHERE action_id=?')->execute([json_encode($progress),$action]);
        if($bad==='result_digest')$p->prepare('UPDATE endpoint_shell_actions SET result_hash=? WHERE action_id=?')->execute([str_repeat('f',64),$action]);
        if($bad==='result_shape')$p->prepare("UPDATE endpoint_shell_actions SET result_json=JSON_SET(result_json,'$.exit_code',0) WHERE action_id=?")->execute([$action]);
        if($bad==='metadata')$p->prepare("UPDATE endpoint_shell_actions SET terminal_json=JSON_SET(terminal_json,'$.authority_kind','customer') WHERE action_id=?")->execute([$action]);
        if($bad==='repair_lease')$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 MINUTE WHERE job_id='.$job);
        if($bad==='native_lease')$p->prepare('UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 MINUTE WHERE action_id=?')->execute([$action]);
        if($bad==='native_running')$p->prepare("UPDATE endpoint_shell_actions SET state='running',finished_at=NULL WHERE action_id=?")->execute([$action]);
        if($bad==='job_running')$p->exec("UPDATE jobs SET status='running' WHERE id=".$job);
        $before=$unknownRows($job,$action);westy_queue_tick($p);
        check(queue_item($q)['status']==='active'&&$server['accepted']===0&&$unknownRows($job,$action)===$before,
            $bad.' cannot turn partial/final UNKNOWN evidence into handoff authority or alter original records');
    }

    // Review regression: an authoritative closed case is not a recovered job.
    // Collect both paths before asserting so unchanged-source evidence covers both.
    $resolvedCases=[];
    foreach(['before_status','after_accepted_finalization_failure'] as $phase){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);$before=$unknownRows($job,$action);
        if($phase==='after_accepted_finalization_failure'){
            $p->exec("CREATE TRIGGER resolved_fail_finish BEFORE UPDATE ON westy_alert_queue_items FOR EACH ROW BEGIN IF NEW.status='needs_human' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic resolved finalization failure'; END IF; END");
            try{westy_queue_tick($p);}finally{$p->exec('DROP TRIGGER resolved_fail_finish');}
            check(queue_item($q)['status']==='draining'&&$server['accepted']===1,'resolved review fixture preserves a confirmed handoff with failed local finalization');
        }
        $server['state']='resolved';$server['version']++;
        $acceptedBefore=$server['accepted'];westy_queue_tick($p);westy_queue_tick($p);
        $current=westy_workflow_for_session($p,(int)$item['session_id']);
        $resolvedCases[$phase]=['item'=>queue_item($q)['status'],'workflow_state'=>$current['remote_state'],
            'next_active'=>(int)$p->query("SELECT COUNT(*) FROM westy_diag_sessions WHERE agent_id=1 AND status='active'")->fetchColumn()];
        echo 'RESOLVED_REVIEW '.json_encode(['phase'=>$phase]+$resolvedCases[$phase])."\n";
        check($current['remote_state']==='resolved'&&$server['state']==='resolved'&&$server['accepted']===$acceptedBefore&&$unknownRows($job,$action)===$before,
            $phase.' observes the same resolved case without remote mutation, success inference or execution-history changes');
        if($resolvedCases[$phase]['item']==='needs_human'){
            $s=westy_diag_session_get($p,1,(int)$item['session_id']);
            check($s['status']==='error'&&$s['report']===null&&queue_item($q)['reason']==='execution_unknown',
                $phase.' closes only the local UNKNOWN investigation for review, never as a successful repair');
            westy_queue_control($p,$q['id'],1,'admin','stop');westy_queue_tick($p);westy_queue_tick($p);
            $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES(104,1,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic after resolved case')");
            $next=westy_queue_start($p,1,[103,104],westy_workflow_uuid());westy_queue_tick($p);westy_queue_tick($p);
            $items=westy_queue_snapshot($p,westy_queue_get($p,$next['id']))['items'];
            // Resolving the ticket leaves this just-expired command without a result in both handoff phases.
            check(array_column($items,'status')===['deferred','active'] && $items[0]['reason']==='device_busy'
                && $items[0]['session_id']===null && (int)$items[1]['agent_id']===1 && queue_held_banner($p,3,$job)
                && $unknownRows($job,$action)===$before,$phase.' leaves the same-device case held and admits the other computer');
        }
    }
    check(count(array_filter($resolvedCases,static fn($case)=>$case['item']==='needs_human'&&$case['next_active']===1))===2,
        'both authoritative resolved-case paths release only the tenant scheduling slot and advance another agent');

    foreach(['live_lease','wrong_ticket'] as $bad){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$server['state']='resolved';$server['version']=2;
        if($bad==='wrong_ticket'){
            $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
            $server['reply_override']=['ticket_id'=>999,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=999'];
        }
        $before=$unknownRows($job,$action);westy_queue_tick($p);
        check(queue_item($q)['status']==='active'&&$server['accepted']===0&&(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===1
            &&$unknownRows($job,$action)===$before,'resolved status cannot bypass '.$bad.' or rewrite the original execution');
    }
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$server['lose_escalate']=true;
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);$before=$unknownRows($job,$action);
    westy_queue_tick($p);$pending=westy_workflow_for_session($p,(int)$item['session_id'])['pending_payload'];
    $server['state']='resolved';$server['version']=3;$server['lose_escalate']=false;
    $p->prepare('UPDATE westy_alert_workflows SET next_attempt_at=NULL WHERE session_id=?')->execute([$item['session_id']]);westy_queue_tick($p);
    check(queue_item($q)['status']==='needs_human'&&$server['state']==='resolved'&&$server['version']===3&&$server['accepted']===1
        &&end($server['bodies'])===$pending&&$unknownRows($job,$action)===$before,
        'later human resolution preserves the frozen lost escalation and reconciles its original receipt without reopening the case');
    // A completed historical handoff cannot borrow the old device's later ownership.
    $completedUnknown=static function()use($p,$makeUnknownQueue,$unknownReceiver):array{
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        westy_queue_tick($p);
        check(queue_item($q)['status']==='needs_human'&&$server['accepted']===1,'historical fixture completes the actual original case handoff');
        westy_queue_control($p,$q['id'],1,'admin','stop');westy_queue_tick($p);
        check(westy_queue_get($p,$q['id'])['status']==='stopped','historical fixture releases the completed original queue normally');
        return [$q,$item,$job,$action];
    };
    $historicalCases=[];
    foreach(['client_move','tenant_move','queued','running','native_claim','new_lease'] as $later){
        [$q,$item,$job,$action]=$completedUnknown();$before=$unknownRows($job,$action);$newJob=null;
        if($later==='client_move')$p->exec('UPDATE agents SET client_id=2 WHERE id=3');
        if($later==='tenant_move'){
            $p->exec("INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(99,2,'99999999-9999-4999-8999-999999999999') ON DUPLICATE KEY UPDATE tenant_id=2");
            $p->exec('UPDATE agents SET client_id=99,tenant_id=2 WHERE id=3');
        }
        if(in_array($later,['queued','running','new_lease'],true)){
            $newJob=mp_job_insert($p,3,1,'powershell','Write-Output "Synthetic independent admin work"',['execution'=>['kind'=>'operator','subject_id'=>1]]);
            if($later!=='queued'){
                check(mp_active_tenant_write($p,1,static fn()=>repair_execution_claim($p,$newJob,3)),'independent admin command uses its own actual delivery claim');
                $p->exec("UPDATE jobs SET status='".($later==='running'?'running':'expired')."',picked_at=UTC_TIMESTAMP(),finished_at=".($later==='running'?'NULL':'UTC_TIMESTAMP()').' WHERE id='.$newJob);
            }
        }
        if($later==='native_claim'){
            $otherAction=bin2hex(random_bytes(16));
            $p->prepare("INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,conversation_id,run_id,
                origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,expires_at,claimed_at)
                VALUES(?,1,1,3,?,'synthetic-independent','{}',?,?,'portal',?,?,?,'script','Synthetic independent claim','claimed',UTC_TIMESTAMP(),UTC_TIMESTAMP()+INTERVAL 3 MINUTE,UTC_TIMESTAMP())")
                ->execute([$otherAction,$otherAction,$otherAction,$otherAction,$otherAction,str_repeat('a',64),str_repeat('b',64)]);
        }
        $current=[$p->query('SELECT * FROM jobs WHERE id<>'.$job.' ORDER BY id')->fetchAll(),
            $p->query('SELECT * FROM repair_executions WHERE job_id<>'.$job.' ORDER BY generation')->fetchAll(),
            $p->query("SELECT * FROM endpoint_shell_actions WHERE action_id<>'".$action."' ORDER BY action_id")->fetchAll()];
        $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message) VALUES(104,1,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic independent later batch')");
        try{
            $next=westy_queue_start($p,1,[104],westy_workflow_uuid());westy_queue_tick($p);
            $historicalCases[$later]=queue_item($next)['status'];
        }catch(WestyQueueRefused $e){$historicalCases[$later]=$e->reason;}
        echo 'UNKNOWN_HISTORICAL_REVIEW '.json_encode(['later'=>$later,'next_item'=>$historicalCases[$later]])."\n";
        check($unknownRows($job,$action)===$before&&$current===[$p->query('SELECT * FROM jobs WHERE id<>'.$job.' ORDER BY id')->fetchAll(),
            $p->query('SELECT * FROM repair_executions WHERE job_id<>'.$job.' ORDER BY generation')->fetchAll(),
            $p->query("SELECT * FROM endpoint_shell_actions WHERE action_id<>'".$action."' ORDER BY action_id")->fetchAll()],
            $later.' later-batch admission preserves the original evidence and independent current work');
        if(in_array($later,['queued','running','native_claim'],true))
            check(denied(static fn()=>mp_active_tenant_write($p,1,static fn()=>manual_admin_command_assert_idle($p,3,1))),$later.' retains actual current-device admission checks');
        if($later==='new_lease')check($current[1][0]['expires_at']>gmdate('Y-m-d H:i:s')
            &&denied(static fn()=>mp_active_tenant_write($p,1,static fn()=>repair_execution_assert_idle($p,3,false))),
            'independent current lease remains live and the original device stays unavailable for automatic execution');
    }
    check(count(array_filter($historicalCases,static fn($status)=>$status==='active'))===count($historicalCases),
        'completed historical UNKNOWN handoffs do not veto later batches because the old device moved or has independent work');

    foreach(['item_status','item_reason','item_unfinished','session_active','session_unclosed','success_report','case_customer','case_alert',
        'case_ticket','case_url','case_version','case_working','case_pending','case_error','case_attempts'] as $bad){
        [$q,$item,$job,$action]=$completedUnknown();$sid=(int)$item['session_id'];
        if($bad==='item_status')$p->exec("UPDATE westy_alert_queue_items SET status='draining' WHERE id=".$item['id']);
        if($bad==='item_reason')$p->exec("UPDATE westy_alert_queue_items SET reason='needs_human' WHERE id=".$item['id']);
        if($bad==='item_unfinished')$p->exec('UPDATE westy_alert_queue_items SET finished_at=NULL WHERE id='.$item['id']);
        if($bad==='session_active')$p->exec("UPDATE westy_diag_sessions SET status='active' WHERE id=".$sid);
        if($bad==='session_unclosed')$p->exec('UPDATE westy_diag_sessions SET closed_at=NULL WHERE id='.$sid);
        if($bad==='success_report')$p->exec("UPDATE westy_diag_sessions SET report='Synthetic unproven success' WHERE id=".$sid);
        if($bad==='case_customer')$p->exec("UPDATE westy_alert_workflows SET customer_id='33333333-3333-4333-8333-333333333333' WHERE session_id=".$sid);
        if($bad==='case_alert')$p->exec('UPDATE westy_alert_workflows SET alert_id=103 WHERE session_id='.$sid);
        if($bad==='case_ticket')$p->exec('UPDATE westy_alert_workflows SET ticket_id=NULL WHERE session_id='.$sid);
        if($bad==='case_url')$p->exec("UPDATE westy_alert_workflows SET ticket_url='https://safeharbor.8westit.com/ticket.php?id=999' WHERE session_id=".$sid);
        if($bad==='case_version')$p->exec('UPDATE westy_alert_workflows SET remote_version=0 WHERE session_id='.$sid);
        if($bad==='case_working')$p->exec("UPDATE westy_alert_workflows SET remote_state='working' WHERE session_id=".$sid);
        if($bad==='case_pending')westy_workflow_enqueue($p,westy_workflow_for_session($p,$sid),'status','Synthetic unsettled original request');
        if($bad==='case_error')$p->exec("UPDATE westy_alert_workflows SET last_error='handoff_retry_pending' WHERE session_id=".$sid);
        if($bad==='case_attempts')$p->exec('UPDATE westy_alert_workflows SET attempts=1 WHERE session_id='.$sid);
        $before=$unknownRows($job,$action);$w=westy_workflow_for_session($p,$sid);
        check(denied(static fn()=>westy_queue_start($p,1,[1],westy_workflow_uuid()))&&$unknownRows($job,$action)===$before
            &&westy_workflow_for_session($p,$sid)===$w,$bad.' cannot impersonate a completed historical UNKNOWN disposition');
    }
    // An item marker alone cannot replace an unconfirmed, frozen case receipt.
    [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);$server['lose_escalate']=true;
    $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);westy_queue_tick($p);
    $w=westy_workflow_for_session($p,(int)$item['session_id']);$before=$unknownRows($job,$action);
    $p->exec("UPDATE westy_alert_queue_items SET status='needs_human',finished_at=UTC_TIMESTAMP() WHERE id=".$item['id']);
    $p->prepare("UPDATE westy_alert_queues SET status='stopped',active_tenant=NULL,active_item_id=NULL WHERE id=?")->execute([$q['id']]);
    check($w['pending_payload']!==null&&denied(static fn()=>westy_queue_start($p,1,[1],westy_workflow_uuid()))
        &&westy_workflow_for_session($p,(int)$item['session_id'])===$w&&$unknownRows($job,$action)===$before,
        'a forged finished item cannot replace the original lost receipt or clear its frozen request');

    foreach(['client_move','tenant_move'] as $changed){
        [$q,$item,$job,$action]=$makeUnknownQueue();$server=[];$unknownReceiver($item,$server);
        $p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id='.$job);
        $p->exec('UPDATE agents SET client_id='.($changed==='client_move'?'2':'99,tenant_id=2').' WHERE id=3');
        $before=$unknownRows($job,$action);westy_queue_tick($p);
        check(queue_item($q)['status']==='active'&&$server['accepted']===0&&$server['bodies']===[]&&$unknownRows($job,$action)===$before,
            $changed.' before handoff still requires current device and original case authority');
    }
}finally{unset($GLOBALS['queue_handoff_receiver']);diag_unlock($p,$unknownLock);}

// Complete the same automatic queue item from a fresh hardware status, not its stale working cache.
$p->exec('DELETE FROM endpoint_shell_actions');$p->exec('DELETE FROM westy_automatic_queue_origins');$p->exec('DELETE FROM westy_automatic_intake');
queue_reset();$policy=westy_policy_read($p);westy_policy_save($p,1,$policy['revision'],westy_policy_defaults());
unset($GLOBALS['queue_provider_reply']);
$p->exec("ALTER TABLE agents ADD agent_uid VARCHAR(36) DEFAULT '77777777-7777-4777-8777-777777777777',ADD target_version VARCHAR(32) NULL,ADD update_held INT DEFAULT 0");
mp_test_execute_sql_file($p,mp_test_migration('2026-11-04_westy_hardware_outcomes.sql'));
$hardwareReceipt=null;$hardwareCalls=0;$hardwareStatusCalls=0;$hardwareResolveCalls=0;$hardwareEscalateCalls=0;
$GLOBALS['queue_handoff_receiver']=$hardwareReceiver=static function(string $raw)use(&$hardwareReceipt,&$hardwareCalls,&$hardwareStatusCalls,&$hardwareResolveCalls,&$hardwareEscalateCalls):?array{
    $q=json_decode($raw,true,16,JSON_THROW_ON_ERROR);
    if($q['schema_version']===1){if($q['action']==='resolve')$hardwareResolveCalls++;if($q['action']==='escalate')$hardwareEscalateCalls++;return null;}
    if($q['action']==='hardware_outcome'){
        $hardwareCalls++;
        return $hardwareReceipt=['schema_version'=>3,'ok'=>true,'action'=>'hardware_outcome']+array_intersect_key($q,array_flip(['event_key','workflow_key','tenant_slug','customer_id','alert_key','finding_key','issue_key','decision_revision']))
            +['ticket_id'=>10,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=10','version'=>$q['expected_version']+1,'state'=>'needs_human','receipt_id'=>$q['event_key'],'outcome'=>'needs_hardware_upgrade','notice_id'=>1,'deduplicated'=>false,'request_sha256'=>hash('sha256',$raw),'replayed'=>false];
    }
    $hardwareStatusCalls++;
    if(!$hardwareReceipt)return ['ok'=>false,'error'=>'hardware_finding_not_found'];
    return ['schema_version'=>3,'ok'=>true,'action'=>'hardware_status']+array_intersect_key($q,array_flip(['event_key','workflow_key','tenant_slug','customer_id','alert_key','finding_key']))
        +['ticket_id'=>10,'outcome'=>'needs_hardware_upgrade','version'=>$hardwareReceipt['version'],'state'=>'needs_human','ticket'=>['status'=>'open','assignee_id'=>null,'client_id'=>1],'notice'=>['id'=>1,'state'=>'pending','detail_code'=>'recipient_verification_pending','mail_queue_id'=>null],'original_receipt'=>$hardwareReceipt];
};
try{
    $q=queue_start_one();$item=queue_item($q);$sid=(int)$item['session_id'];
    $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Read disk health','explanation'=>'Read-only hardware measurement','probe_script'=>westy_workflow_checks()['disk_hardware'],'done'=>false,'report'=>null]];
    westy_queue_tick($p);$job=(int)$p->query('SELECT id FROM jobs ORDER BY id DESC LIMIT 1')->fetchColumn();
    check($job>0&&westy_workflow_for_session($p,$sid)['remote_state']==='working','automatic hardware fixture starts with the actual queue and current working ownership');
    $p->beginTransaction();check(repair_execution_claim($p,$job,3),'hardware fixture uses the real immutable diagnostic delivery receipt');$p->commit();
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP(),output=? WHERE id=?")->execute(['{"Model":"Synthetic disk","Status":"Pred Fail"}',$job]);
    $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'','explanation'=>'','probe_script'=>null,'done'=>true,'report'=>'The measured disk needs hardware assessment; the incident remains unresolved.']];
    westy_queue_tick($p);
    check((int)$p->query('SELECT COUNT(*) FROM westy_hardware_findings')->fetchColumn()===1,'actual diagnostic completion records the automatic measured hardware finding');
    westy_queue_tick($p);
    check($hardwareCalls===1&&$hardwareStatusCalls>=1&&westy_workflow_for_session($p,$sid)['remote_state']==='needs_human','normal delivery performs fresh hardware status and replaces stale working ownership');
    check(queue_item($q)['status']==='needs_human'&&queue_item($q)['finished_at']!==null&&$hardwareResolveCalls===0,'the same actual queue item finishes unresolved with its human and never sends a repaired resolution');
    // Run the actual cron in a separate process: no browser reconciliation, AI start or outcome replay.
    $hardwareFinding=$p->query('SELECT * FROM westy_hardware_findings')->fetch();
    $cronStatus=json_decode($hardwareFinding['current_status_json'],true);
    check($cronStatus['notice']['state']==='pending'&&(int)$hardwareFinding['status_pending']===1&&westy_queue_active($p)!==null,
        'hardware acceptance remains scheduled while the actual queue is active and receiver notice is pending');
    $cronStatus['state']='human_owned';$cronStatus['version']++;
    $cronStatus['ticket']['assignee_id']=1;
    $cronStatus['notice']['state']=$cronStatus['notice']['detail_code']='no_device_contact';
    file_put_contents($root.'/hardware-cron-status.json',json_encode($cronStatus,JSON_THROW_ON_ERROR));
    copy(__DIR__.'/../cron/westy_workflow.php',$root.'/cron/westy_workflow.php');
    file_put_contents($root.'/hardware-cron.php', <<<'PHP'
<?php
require __DIR__.'/lib/westy_hardware.php';
function repair_test_receiver(string $body): array {
    $q=json_decode($body,true,16,JSON_THROW_ON_ERROR);
    file_put_contents(__DIR__.'/hardware-cron-calls.txt',$q['action']."\n",FILE_APPEND);
    if($q['action']!=='hardware_status')throw new RuntimeException('Unexpected hardware outcome or device work.');
    $r=json_decode(file_get_contents(__DIR__.'/hardware-cron-status.json'),true,16,JSON_THROW_ON_ERROR);
    return array_replace($r,array_intersect_key($q,array_flip(['event_key','workflow_key','tenant_slug','customer_id','alert_key','finding_key'])));
}
$GLOBALS['CONFIG']['ai']['enabled']=false;
$GLOBALS['CONFIG']['westy_workflow']['enabled']=false;
require __DIR__.'/cron/westy_workflow.php';
PHP
    );
    // Reproduce a legacy accepted row whose first successful status cleared the flag.
    $p->prepare("UPDATE westy_hardware_findings SET status_pending=0,next_status_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE finding_key=?")
        ->execute([$hardwareFinding['finding_key']]);
    $hardwareHistory=$p->query('SELECT * FROM westy_hardware_deliveries ORDER BY id')->fetchAll();
    $cronJobs=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
    $cronQueueLock=diag_lock($p,'queue');check($cronQueueLock!==null,'synthetic queue worker holds its ordinary lock during hardware cron');
    try{
        $process=proc_open([PHP_BINARY,$root.'/hardware-cron.php'],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
        $cronOut=stream_get_contents($pipes[1]);$cronError=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);$cronExit=proc_close($process);
    }finally{diag_unlock($p,$cronQueueLock);}
    if (defined('WESTY_CASE_LOG_FAILURE_TEST')) {
        $summary = "Westy workflow: settled=0 settle_held=0 settle_unattributed=0 settle_errors=0 takeback_sent=0 takeback_granted=0 takeback_final=0 takeback_waiting=0 takeback_held=0 takeback_unbound=0 resume_expired=0 tenants=2 failed=0 start_failed=0 held=0 intake_refused=0 intake_blocked=0\n";
        $logLines = '/\A(?:\[milepost\] case_log_(?:step|sync|seal|gap_receipt|schema|rollback|deliver|tick|hook|cron)_unavailable\r?\n)+\z/';
        check($cronExit === 0 && $cronOut === $summary && preg_match($logLines, $cronError) === 1,
            'actual cron completes the same work during the injected log outage: '.$cronOut.$cronError);
    } else {
        check($cronExit===0&&$cronError===''&&str_contains($cronOut,'failed=0'),
            'actual normal cron completes with queue contention, active queue and AI/workflow starts disabled: '.$cronOut.$cronError);
    }
    $cronFinding=mp_hw_finding($p,$hardwareFinding['finding_key']);$cronCurrent=json_decode($cronFinding['current_status_json'],true);
    check($cronCurrent['notice']['state']==='no_device_contact'&&$cronCurrent['notice']['mail_queue_id']===null
        &&(int)$cronFinding['status_pending']===0&&$cronFinding['next_status_at']===null&&westy_workflow_for_session($p,$sid)['remote_state']==='human_owned',
        'actual cron refreshes legacy accepted notice and current human ownership before the active queue lock or AI gate');
    check($cronFinding['receipt_json']===$hardwareFinding['receipt_json']&&$cronFinding['pending_payload']===$hardwareFinding['pending_payload']
        &&$cronFinding['attempts']===$hardwareFinding['attempts']&&$p->query('SELECT * FROM westy_hardware_deliveries ORDER BY id')->fetchAll()===$hardwareHistory
        &&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$cronJobs
        &&file_get_contents($root.'/hardware-cron-calls.txt')==="hardware_status\n",'actual cron only reads status, preserving acceptance, delivery ledger and device jobs');
}finally{unset($GLOBALS['queue_handoff_receiver'],$GLOBALS['queue_provider_reply']);}

// Existing approved cleanup and real monitoring can conclude capacity without a manual classification.
westy_queue_tick($p);$GLOBALS['queue_handoff_receiver']=$hardwareReceiver;
$p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message,compare_op,threshold) VALUES(200,3,'disk_pct:C:','disk_pct','C:','critical','open',UTC_TIMESTAMP(),'Synthetic persistent C: capacity','gt',85)");
try{
    $capacityQueue=westy_queue_start($p,1,[200],westy_workflow_uuid());westy_queue_tick($p);$capacityItem=queue_item($capacityQueue);$capacitySid=(int)$capacityItem['session_id'];
    $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Measure storage','explanation'=>'Read completed capacity facts','probe_script'=>westy_workflow_checks()['storage'],'done'=>false,'report'=>null]];
    westy_queue_tick($p);$checkJob=(int)$p->query('SELECT id FROM jobs ORDER BY id DESC LIMIT 1')->fetchColumn();
    $p->beginTransaction();check(repair_execution_claim($p,$checkJob,3),'capacity check uses real delivered diagnostic authority');$p->commit();
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE,output=? WHERE id=?")->execute(['{"DeviceID":"C:","Size":100000000000,"FreeSpace":1000000000}',$checkJob]);
    $p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 21 MINUTE WHERE job_id='.$checkJob);
    $GLOBALS['CONFIG']['westy_repairs']=['enabled'=>true,'recipes'=>['maint_clear_temp'=>true]];
    repair_fixture_allow_temp_dispatch($p,3,['id'=>200,'agent_id'=>3],$capacitySid);
    westy_queue_tick($p);$approval=$p->query("SELECT * FROM westy_queue_approvals WHERE session_id=$capacitySid ORDER BY id DESC LIMIT 1")->fetch();
    check($approval&&$approval['kind']==='recipe'&&$approval['status']==='pending','capacity fixture retains the existing exact per-action repair approval');
    westy_queue_decide($p,$capacityQueue['id'],1,'admin',(int)$approval['id'],$approval['script_sha256'],true);westy_queue_approval_step($p,$capacityItem);
    $repairJob=(int)$p->query('SELECT job_id FROM westy_queue_approvals WHERE id='.(int)$approval['id'])->fetchColumn();
    $p->beginTransaction();check(repair_execution_claim($p,$repairJob,3),'capacity repair uses the actual approved automation delivery receipt');$p->commit();
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP()-INTERVAL 18 MINUTE,finished_at=UTC_TIMESTAMP()-INTERVAL 17 MINUTE,output='Synthetic successful system temp cleanup.' WHERE id=?")->execute([$repairJob]);
    $p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 18 MINUTE WHERE job_id='.$repairJob);
    $p->exec('UPDATE automation_run_outcomes SET created_at=UTC_TIMESTAMP()-INTERVAL 18 MINUTE WHERE automation_run_id IN(SELECT automation_run_id FROM westy_repair_attempts WHERE workflow_id=(SELECT workflow_key FROM westy_diag_sessions WHERE id='.$capacitySid.'))');
    $at=time();$latest=gmdate('Y-m-d H:i:s',$at-5);
    $p->prepare("INSERT INTO alert_state(agent_id,rule_key,last_val,breach_level,last_eval_at) VALUES(3,'disk_pct:C:',93,'critical',?) ON DUPLICATE KEY UPDATE last_val=93,breach_level='critical',last_eval_at=VALUES(last_eval_at)")->execute([$latest]);
    repair_observation_record($p,3,'disk_pct:C:','critical',93,gmdate('Y-m-d H:i:s',$at-75));repair_observation_record($p,3,'disk_pct:C:','critical',93,$latest);
    $beforeJobs=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
    for($step=0;$step<4;$step++)westy_queue_tick($p);
    $capacityWorkflow=westy_workflow_for_session($p,$capacitySid);$finding=tenant_query($p,'SELECT * FROM westy_hardware_findings WHERE tenant_id=? AND workflow_id=?',[1,$capacityWorkflow['id']])->fetch();
    check($finding&&json_decode($finding['evidence_json'],true)['decision_basis']==='post_repair_capacity','actual terminal repair conclusion automatically creates its evidenced capacity outcome');
    check(queue_item($capacityQueue)['status']==='needs_human'&&$hardwareEscalateCalls===0&&$hardwareResolveCalls===0,'actual capacity queue hands off the hardware outcome on its original case without a manual classification or repaired claim');
    check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$beforeJobs,'capacity conclusion creates no new cleanup, probe or replay');
}finally{unset($GLOBALS['queue_handoff_receiver'],$GLOBALS['queue_provider_reply']);}

echo "$pass queue and migration checks passed\n";
