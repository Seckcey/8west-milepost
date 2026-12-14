<?php
/** Included by the normal repair MySQL suite. Synthetic device/history only; no endpoint/provider calls. */
declare(strict_types=1);
if(PHP_SAPI!=='cli'||!isset($schema,$p,$root)||getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES'
    ||!preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/',$schema))exit(2);
require_once $root.'/lib/job_dispatch.php';
$p->exec('ALTER TABLE users ADD COLUMN suite_subject VARCHAR(64) NULL');
$p->exec("INSERT INTO users VALUES (41,1,1,'admin','auto','t1u41'),(42,1,1,'tech','auto','t1u42'),
    (43,1,0,'admin','auto','t1u43'),(44,2,1,'admin','auto','t2u44'),(45,1,1,'admin','auto',NULL)");
$p->exec("INSERT INTO agents (id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence)
    VALUES (41,1,1,'Windows 11','[\"powershell_jobs\"]','1.26.15',UTC_TIMESTAMP(),'online')");
$p->exec(file_get_contents(__DIR__.'/../db/migrations/endpoint_shell_v1.sql'));s3_fixture_shell($p);
$p->exec('ALTER TABLE endpoint_shell_preferences ADD COLUMN tool_restrictions_json JSON NULL');
$shellId=str_repeat('4',32);
$p->prepare("INSERT INTO endpoint_shell_actions
    (action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,conversation_id,run_id,
     origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,expires_at)
    VALUES (?,1,1,41,?,'t1u41','{}',?,?,'portal',?,?,?,'script','Synthetic unknown command','unknown',
            UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()-INTERVAL 30 MINUTE)")
    ->execute([$shellId,$shellId,$shellId,$shellId,$shellId,str_repeat('a',64),str_repeat('b',64)]);
$p->exec("INSERT INTO jobs(id,agent_id,created_by,job_type,payload,status,picked_at) VALUES
    (4446,41,41,'powershell','Synthetic historical unknown result','expired',UTC_TIMESTAMP()-INTERVAL 1 DAY)");
$p->prepare("INSERT INTO repair_executions
    (tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,script_sha256,expires_at,delivered_at)
    VALUES(1,41,1,?,4446,?,'operator',?,UTC_TIMESTAMP()-INTERVAL 1 DAY,UTC_TIMESTAMP()-INTERVAL 1 DAY)")
    ->execute([$customer,str_repeat('c',64),hash('sha256','Synthetic historical unknown result')]);
$history=static fn():array=>[
    $p->query('SELECT * FROM jobs WHERE id=4446')->fetch(PDO::FETCH_ASSOC),
    $p->query('SELECT * FROM repair_executions WHERE job_id=4446')->fetch(PDO::FETCH_ASSOC),
    $p->query("SELECT * FROM endpoint_shell_actions WHERE action_id='$shellId'")->fetch(PDO::FETCH_ASSOC),
];
$beforeHistory=$history();
$dispatch=static fn(int $user=41,array $extra=[]):array=>mp_job_dispatch_rt($p,41,$user,'powershell','Write-Output synthetic-new-command',
    ['execution'=>array_replace(['kind'=>'operator','subject_id'=>$user],$extra)]);
$claim=static function(int $job)use($p):bool{
    $p->beginTransaction();
    try{$ok=repair_execution_claim($p,$job,41);$p->commit();return $ok;}
    catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}
};
$finish=static function(int $job)use($p):void{
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP() WHERE id=? AND id<>4446")->execute([$job]);
};
$setGuard=static function(?string $value)use($p):void{
    $p->prepare('INSERT INTO endpoint_shell_preferences(tenant_id,client_id,subject,updated_at,tool_restrictions_json)
        VALUES(1,1,\'t1u41\',UTC_TIMESTAMP(),?) ON DUPLICATE KEY UPDATE tool_restrictions_json=VALUES(tool_restrictions_json)')
        ->execute([$value===null?'{}':json_encode(['execution_guard'=>$value])]);
};
$expectRefused=static function(callable $call,string $reason)use($p):bool{
    $count=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
    try{$call();return false;}catch(MpManualCommandRefused $e){
        return $e->reason===$reason&&$count===(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
    }
};

$new=$dispatch();
check($new['path']==='poll'&&$new['job_id']!==4446,'manual admin default Allow queues independent work through the actual dispatcher');
check($history()===$beforeHistory,'default Allow does not rewrite unknown shell, legacy job4446 or its receipt');
$ledger=$p->query('SELECT * FROM repair_executions WHERE job_id='.$new['job_id'])->fetch(PDO::FETCH_ASSOC);
check($ledger['owner_kind']==='operator'&&(int)$ledger['subject_id']===41&&$ledger['session_id']===null,
    'manual admin provenance persists in existing operator ledger fields');
check($expectRefused($dispatch,'execution_busy'),'Allow still refuses another currently queued job and inserts nothing');
check($claim($new['job_id']),'authenticated admin job passes the real durable delivery claim despite old unknown history');
check(!$claim($new['job_id']),'a delivered generation cannot be claimed twice');
$p->exec("UPDATE jobs SET status='running' WHERE id=".$new['job_id']);
check($expectRefused($dispatch,'execution_busy'),'Allow still refuses a currently running service command');
$finish($new['job_id']);

foreach(['queued','claimed','running'] as $state){
    $p->prepare('UPDATE endpoint_shell_actions SET state=? WHERE action_id=?')->execute([$state,$shellId]);
    check($expectRefused($dispatch,'execution_busy'),'Allow preserves active native conflict: '.$state);
}
$p->prepare("UPDATE endpoint_shell_actions SET state='unknown' WHERE action_id=?")->execute([$shellId]);
$setGuard('deny');
check($expectRefused($dispatch,'execution_unresolved'),'explicit Deny refuses historical uncertainty with a typed user-facing reason');
check($history()===$beforeHistory,'Deny refusal also leaves all earlier execution evidence unchanged');
$setGuard(null);$new=$dispatch();$finish($new['job_id']);
check($new['path']==='poll','an unset field in older preferences defaults Allow');
$setGuard('allow');$new=$dispatch();$setGuard('deny');
check(!$claim($new['job_id']),'Deny selected after queueing is rechecked at claim and refuses only the new job');
check($history()===$beforeHistory,'claim-time Deny never settles or replays job4446');
$local=$dispatch(45);$finish($local['job_id']);
check($local['path']==='poll','a local admin defaults Allow without borrowing another subject preference');
$setGuard('allow');
foreach([42,43,44] as $user){
    check($expectRefused(static fn()=>$dispatch($user),'actor_changed'),'manual command rejects tech/inactive/foreign-tenant actor '.$user);
}
check($expectRefused(static fn()=>$dispatch(41,['subject_id'=>42]),'actor_changed'),'submitter ID cannot be replaced by an option');
check($expectRefused(static fn()=>$dispatch(41,['execution_guard'=>'allow']),'actor_changed'),'untrusted options cannot supply an Allow override');
foreach(['is_active=0','role=\'tech\''] as $change){
    $new=$dispatch();$p->exec('UPDATE users SET '.$change.' WHERE id=41');
    check(!$claim($new['job_id']),'claim rechecks current admin authority: '.$change);
    $p->exec("UPDATE users SET is_active=1,role='admin' WHERE id=41");
}
$new=$dispatch();$p->exec('UPDATE jobs SET created_by=42 WHERE id='.$new['job_id']);
check(!$claim($new['job_id']),'claim binds persisted submitter to the operator provenance');
$new=$dispatch();$p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=".$new['job_id']);
check(!$claim($new['job_id']),'stopped/expired new work cannot be claimed');
$new=$dispatch();$p->exec('UPDATE agents SET is_archived=1 WHERE id=41');
check(!$claim($new['job_id']),'an archived device cannot receive the command');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=41');$finish($new['job_id']);
check(denied(static fn()=>mp_job_dispatch_rt($p,41,null,'powershell','synthetic background command')),
    'background dispatch retains its existing unresolved-history policy');
check($history()===$beforeHistory,'all manual admission/claim cases preserve prior unknown evidence exactly');

// Isolate the native check from the receipt above. Roll back the entire synthetic case.
$p->beginTransaction();
try {
    $setGuard('deny');
    $p->exec("INSERT INTO agents(id,tenant_id,client_id,os_name) VALUES(504,1,1,'Windows 11')");
    $p->exec("UPDATE endpoint_shell_actions SET agent_id=504,started_at=created_at WHERE agent_id=41");
    $canAdmit=static function()use($p):bool{
        try { manual_admin_command_assert_idle($p,504,41); return true; }
        catch (MpManualCommandRefused $e) { if ($e->reason!=='execution_unresolved') throw $e; return false; }
    };
    $evidence='shell='.$shellId.' started='.$beforeHistory[2]['expires_at'].' sha='.str_repeat('b',64).' client=1 outcome=ended_unknown basis=reboot_proven_admin';
    mp_audit_write($p,1,41,504,'execution_closed_unknown',$evidence.'x','',true);
    check(!$canAdmit(),'manual Deny rejects an inexact native record');
    mp_audit_write($p,1,41,504,'execution_closed_unknown',$evidence,'',true);
    check($canAdmit(),'manual Deny honours the exact human record');
} finally { $p->rollBack(); }
