<?php
/** Real alert queue -> immutable job -> companion -> receipt -> fresh recovery. Hosted noswap tmpfs only. */
declare(strict_types=1);
define('WESTY_POLICY_TEST_BOOTSTRAP',true);
require __DIR__.'/westy_alert_queue_mysql_test.php';
require_once $root.'/lib/desktop_service.php';require $root.'/lib/desktop_native.php';require $root.'/lib/endpoint_shell_alert.php';
copy(__DIR__.'/../resources/endpoint-shell-policy.json',$root.'/resources/endpoint-shell-policy.json');
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-10-04_westy_tenant_policies.sql'));
$p->exec(file_get_contents(__DIR__.'/../db/migrations/desktop_interactive_sessions_v1.sql'));
$p->exec(file_get_contents(__DIR__.'/../db/migrations/endpoint_shell_v1.sql'));s3_fixture_shell($p);
check((int)$p->query('SELECT COUNT(*) FROM ai_staff_members WHERE tenant_id=1')->fetchColumn()===6,'S3 real roster is installed in the native fixture');
$p->exec('ALTER TABLE clients ADD notes TEXT NULL');
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec('CREATE TABLE managed_customer_identity_bindings(tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))');
$p->prepare('INSERT INTO managed_customer_identity_bindings VALUES(1,?,?)')->execute([$customer,'client-one']);
$p->exec('ALTER TABLE clients ADD suite_customer_version INT UNSIGNED NOT NULL DEFAULT 1');
foreach(['managed_customer_outbox','managed_customer_identity_outbox'] as $table){
 $p->exec('CREATE TABLE '.$table.'(tenant_id INT UNSIGNED,suite_customer_id CHAR(36),source_version INT UNSIGNED,status VARCHAR(16),delivered_at DATETIME)');
 $p->prepare('INSERT INTO '.$table." VALUES(1,?,1,'active',UTC_TIMESTAMP())")->execute([$customer]);
}
$GLOBALS['CONFIG']['app_secret']=str_repeat('d',64);
$GLOBALS['CONFIG']['desktop_companion']=['service_secret'=>str_repeat('a',64),'portal_origin'=>'https://safeharbor.8westit.com','native_origin'=>'https://support.8westit.com','volatile_directory'=>'/run/8west-westy-test'];
$GLOBALS['CONFIG']['customer_portal']=['enabled'=>true,'secret'=>str_repeat('e',64),'provider_slugs'=>['8west']];
$GLOBALS['CONFIG']['suite_sso']=['issuer'=>'https://identity.invalid','authorization_feed_secret'=>str_repeat('f',64),'revocation_url'=>'https://identity.invalid/suite-revocations.php','revocation_cache_path'=>$root.'/feed.json','session_version_mode'=>'strict'];
function alert_feed(string $version='1.1'):void{
 global $root;$body=json_encode(['generated_at'=>gmdate('Y-m-d\TH:i:s\Z'),'count'=>0,'revoked'=>[],
  'authorization_count'=>1,'authorizations'=>[['sub'=>'t10u12','session_version'=>$version]]]);
 if(!suite_revocation_write_cache($root.'/feed.json',time(),$body,hash_hmac('sha256',$body,str_repeat('f',64))))throw new RuntimeException('fixture feed failed');
}
alert_feed();queue_reset();
$nativeScope=['provider_slug'=>'8west','customer_id'=>$customer,'identity_tenant_slug'=>'client-one','subject'=>'t10u12','session_version'=>'1.1','role'=>'client_owner'];
$pair=desktop_pair($p,['id'=>3,'tenant_id'=>1],['contract'=>MP_DESKTOP_CONTRACT,'windows_sid'=>'S-1-5-21-1-2-3-1001','logon_sid'=>'S-1-5-5-1-2','windows_session'=>1,'companion_version'=>'0.1.0']);
desktop_service_dispatch($p,['action'=>'bind','scope'=>$nativeScope,'input'=>['session_id'=>$pair['pairing_id']]]);
$native=static fn(string $op,array $data=[]):array=>desktop_native_dispatch($p,$pair['native_capability'],['contract'=>MP_DESKTOP_CONTRACT,'pairing_id'=>$pair['pairing_id'],'operation'=>$op,'data'=>$data]);
$plan=[['command'=>'Get-Volume','parameters'=>[['name'=>'DriveLetter','values'=>['E']]]]];
$issue=static function()use($p,$native,$plan):array{
 $q=queue_start_one();
 $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Inspect current drive evidence','explanation'=>'Read-only synthetic drive check','probe_script'=>json_encode($plan),'done'=>false,'report'=>null]];
 westy_queue_tick($p);$job=(int)$p->query('SELECT id FROM jobs ORDER BY id DESC LIMIT 1')->fetchColumn();
 check($job>0,'model-selected compiled diagnostic creates one staff job');
 return [$q,$job,endpoint_shell_alert_for_job($p,3,$job)];
};
$reset=static function()use($p,$native):void{
 foreach($p->query('SELECT payload_id FROM endpoint_shell_actions')->fetchAll(PDO::FETCH_COLUMN) as $id)try{desktop_transient_forget($id);}catch(Throwable){}
 $p->exec('DELETE FROM endpoint_shell_actions');$p->exec('DELETE FROM endpoint_shell_preferences');queue_reset();alert_feed();
 $native('shell_poll',['policy_version'=>1]);
};
// S1 T4 legacy native result: preserve late endpoint evidence without settling stopped work.
$reset();[$q,$job]=$issue();
$command=$native('shell_poll',['policy_version'=>1])['shell'];$request=['action_id'=>$command['action_id'],'fingerprint'=>$command['fingerprint']];
check($native('shell_start',$request+['approved'=>false])['state']==='running','S1 legacy shell starts before Stop');
westy_queue_control($p,$q['id'],1,'admin','stop');
$result=['state'=>'completed','stdout'=>"late synthetic shell output\npassword=synthetic-fixture-value",'stderr'=>'','exit_code'=>0,'duration_ms'=>10,'truncated'=>false];
check($native('shell_finish',$request+['result'=>$result])['state']==='unknown','S1 legacy late result stays unknown');
$result['stdout']=endpoint_shell_scrub($result['stdout']);$action=endpoint_shell_alert_for_job($p,3,$job);
$saved=json_decode($action['result_json'],true,16,JSON_THROW_ON_ERROR);$jobRow=$p->query('SELECT * FROM jobs WHERE id='.$job)->fetch();
check($action['state']==='unknown'&&$saved==$result&&str_contains($saved['stdout'],'[redacted]')
    &&$action['result_hash']===hash('sha256',json_encode($result,JSON_THROW_ON_ERROR))
    &&$jobRow['status']==='expired'&&$jobRow['exit_code']===null,'S1 legacy evidence is scrubbed and hashed while the stopped job has no exit code');
check($native('shell_finish',$request+['result'=>$result])['state']==='unknown','S1 legacy late result is idempotent');
$events=tenant_query($p,"SELECT details_json FROM desktop_interactive_events WHERE tenant_id=1 AND action_id=? AND event='shell_result'",[$request['action_id']])->fetchAll(PDO::FETCH_COLUMN);
check(count($events)===1,'S1 legacy late evidence emits one result event');$event=json_decode($events[0],true,16,JSON_THROW_ON_ERROR);
check($event['state']==='unknown'&&$event['exit_code']===0&&$event['output_sha256']===hash('sha256',$result['stdout']."\n".$result['stderr']),'S1 legacy result event retains real exit code and output hash');
$reset();[$q,$job,$action]=$issue();check($action!==null,'eligible companion chosen before job commit');
$r=$p->query('SELECT * FROM repair_executions WHERE job_id='.$job)->fetch();
check(preg_match('/\Anative:[a-f0-9]{57}\z/D',$r['owner_token'])===1&&(int)$r['generation']===(int)$action['execution_generation'],'core fence retains immutable route and generation');
$p->beginTransaction();check(!repair_execution_claim($p,$job,3),'background cannot claim companion-bound job');$p->commit();
check($p->query('SELECT refused_at FROM repair_executions WHERE job_id='.$job)->fetchColumn()===null,'competing service poll does not retire native route');
$written=false;
check(denied(function()use($p,$job,&$written){endpoint_shell_background_result($p,3,$job,function()use(&$written){$written=true;});})&&!$written,'both generic result paths cannot overwrite native-bound job');
$command=$native('shell_poll',['policy_version'=>1])['shell'];$request=['action_id'=>$command['action_id'],'fingerprint'=>$command['fingerprint']];
check(!isset($native('shell_poll',['policy_version'=>1])['shell']),'lost delivery never redelivers payload');
$p->exec('UPDATE endpoint_shell_actions SET execution_generation=execution_generation+1');
check(denied(fn()=>$native('shell_start',$request+['approved'=>false])),'stale repair generation prevents native start');
$p->exec('UPDATE endpoint_shell_actions SET execution_generation=execution_generation-1');
$p->exec('UPDATE repair_executions SET subject_id=subject_id+1000 WHERE job_id='.$job);
check(denied(fn()=>$native('shell_start',$request+['approved'=>false])),'changed probe subject cannot authorize the same script or job');
$p->exec('UPDATE repair_executions SET subject_id=subject_id-1000 WHERE job_id='.$job);
$p->exec('UPDATE westy_diag_probes SET job_id=NULL WHERE job_id='.$job);
check(denied(fn()=>$native('shell_start',$request+['approved'=>false])),'missing canonical probe job binding prevents start');
$p->exec('UPDATE westy_diag_probes SET job_id='.$job.' WHERE id='.(int)$r['subject_id']);
check(denied(fn()=>endpoint_shell_background_result($p,2,$job,static fn()=>true)),'foreign tenant agent cannot write a native job result');
check(denied(fn()=>endpoint_shell_background_result($p,5,$job,static fn()=>true)),'same tenant different client agent cannot write a native job result');
alert_feed('2.1');check(denied(fn()=>$native('shell_start',$request+['approved'=>false])),'revoked native participant prevents start');alert_feed();
westy_permission_set($p,1,'ask',1);
check(denied(fn()=>$native('shell_start',$request+['approved'=>false])),'downgraded staff issuer prevents start');westy_permission_set($p,1,'auto',1);
check($native('shell_start',$request+['approved'=>false])['state']==='running','current dual authority claims same staff job once');
check(denied(fn()=>$native('shell_start',$request+['approved'=>false])),'lost start acknowledgement cannot execute twice');
$result=['state'=>'completed','stdout'=>'{"DriveLetter":"E","SizeRemaining":10000000000}','stderr'=>'','exit_code'=>0,'duration_ms'=>30,'truncated'=>false];
$native('shell_finish',$request+['result'=>$result]);$native('shell_finish',$request+['result'=>$result]);
$actual=$p->query('SELECT * FROM jobs WHERE id='.$job)->fetch();
check($actual['status']==='done'&&(int)$actual['exit_code']===0&&str_contains($actual['output'],'SizeRemaining'),'actual native receipt updates original job with exact output');
check(denied(fn()=>$native('shell_finish',$request+['result'=>array_replace($result,['exit_code'=>9])])),'conflicting duplicate cannot rewrite staff result');
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'','explanation'=>'','probe_script'=>null,'done'=>true,'report'=>'Observed drive evidence; monitoring must confirm recovery.']];
westy_queue_tick($p);check(queue_item($q)['status']==='active','successful command and model report do not close alert');
$sid=(int)queue_item($q)['session_id'];
$p->exec("UPDATE westy_diag_sessions SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE id=$sid");
$p->exec("UPDATE jobs SET finished_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE id=$job");
$p->exec("UPDATE alerts SET status='resolved',resolved_at=UTC_TIMESTAMP()-INTERVAL 20 SECOND WHERE id=100");
$p->exec("INSERT INTO alert_state(agent_id,rule_key,breach_level,last_val,last_eval_at) VALUES(3,'disk_free_gb:E:','none',10,UTC_TIMESTAMP()-INTERVAL 1 HOUR)");
westy_queue_tick($p);check(queue_item($q)['status']==='active','stale monitoring cannot claim recovery');
$p->exec("UPDATE alert_state SET last_eval_at=UTC_TIMESTAMP()-INTERVAL 10 SECOND WHERE rule_key='disk_free_gb:E:'");
westy_queue_tick($p);check(queue_item($q)['status']==='verified','fresh same-drive monitoring verifies original native job');

$reset();[$q,$job,$action]=$issue();
check($action['mode']==='inspect'&&(int)$action['job_id']===$job,'staff inspect action belongs to the queued job');
$payload=desktop_transient_take($action['payload_id']);
$payload['plan'][0]['parameters'][0]['values'][0]='F';
tenant_query($p,'UPDATE endpoint_shell_actions SET payload_id=? WHERE tenant_id=1 AND action_id=?',[desktop_transient_put($payload),$action['action_id']]);
check($native('shell_poll',['policy_version'=>1])===['ok'=>true,'state'=>'idle'],'changed staff plan returns idle without a command');
check(endpoint_shell_alert_for_job($p,3,$job)['state']==='refused','changed staff plan refuses the inspect action');
$events=tenant_query($p,"SELECT COUNT(*) FROM desktop_interactive_events WHERE tenant_id=1 AND action_id=? AND event='shell_policy_changed'",[$action['action_id']]);
check((int)$events->fetchColumn()===1,'staff refusal records the plan change once');
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='expired','refused staff check expires the job');
check((int)tenant_query($p,'SELECT refused_at IS NOT NULL FROM repair_executions WHERE tenant_id=1 AND job_id=?',[$job])->fetchColumn()===1,'staff execution records the refusal time');

$reset();$p->exec("UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE");
[$q,$job,$action]=$issue();check($action===null,'offline companion chooses existing background route before dispatch');
$p->beginTransaction();check(repair_execution_claim($p,$job,3),'existing background claim remains usable');$p->rollBack();

$reset();[$q,$job,$action]=$issue();$command=$native('shell_poll',['policy_version'=>1])['shell'];$request=['action_id'=>$command['action_id'],'fingerprint'=>$command['fingerprint']];
$native('shell_start',$request+['approved'=>false]);$native('shell_stop',$request);
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='expired'&&$p->query('SELECT exit_code FROM jobs WHERE id='.$job)->fetchColumn()===null,'Stop preserves ambiguous staff execution without success');
$p->beginTransaction();check(!repair_execution_claim($p,$job,3),'stopped delivered job cannot fall back to service');$p->commit();
check(denied(fn()=>mp_job_insert($p,3,1,'powershell',"'another command'")),'unknown staff job retains device fence');
$native('shell_finish',$request+['result'=>$result]);
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='done','late actual result reconciles original job without reroute');

$reset();[$q,$job,$action]=$issue();
foreach(['endpoint_shell_presence','endpoint_shell_actions','endpoint_shell_preferences'] as $table)$p->exec('RENAME TABLE '.$table.' TO hidden_'.$table);
check(denied(fn()=>endpoint_shell_background_result($p,3,$job,static fn()=>true)),'missing entire optional ledger cannot reopen result route');
$p->beginTransaction();check(!repair_execution_claim($p,$job,3),'missing optional ledger cannot reopen delivery');$p->commit();
foreach(['endpoint_shell_presence','endpoint_shell_actions','endpoint_shell_preferences'] as $table)$p->exec('RENAME TABLE hidden_'.$table.' TO '.$table);
$p->exec("UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND");
$native('shell_poll',['policy_version'=>1]);
check($p->query('SELECT refused_at FROM repair_executions WHERE job_id='.$job)->fetchColumn()!==null,'unstarted native expiry retires original undelivered reservation');

$reset();$p->prepare('INSERT INTO endpoint_shell_preferences VALUES(1,1,?,0,UTC_TIMESTAMP())')->execute(['t10u12']);
[$q,$job,$action]=$issue();$command=$native('shell_poll',['policy_version'=>1])['shell'];$request=['action_id'=>$command['action_id'],'fingerprint'=>$command['fingerprint']];
check($command['approval_required']&&denied(fn()=>$native('shell_start',$request+['approved'=>false])),'personal ask mode applies to native staff diagnostics');
check($native('shell_start',$request+['approved'=>true])['state']==='running','concrete local approval permits exact staff check');
westy_queue_control($p,$q['id'],1,'admin','pause');
check($native('shell_lease',$request)['state']==='unknown','staff pause revokes live native lease and preserves uncertainty');

$reset();$native('shell_pause');
[$q,$job,$action]=$issue();check($action===null,'explicit local Stop withdraws native presence before unattended service selection');
$reset();$p->exec("UPDATE desktop_interactive_sessions SET state='stopped'");
[$q,$job,$action]=$issue();check($action!==null,'stopped screen control with fresh resumed check presence permits diagnostics only');
$reset();$p->exec('UPDATE desktop_interactive_sessions SET client_id=2');
[$q,$job,$action]=$issue();check($action===null,'wrong-client pairing cannot become a native participant');
$p->exec('UPDATE desktop_interactive_sessions SET client_id=1');

// General exact-approved repairs keep unattended service execution and canonical audit.
$reset();$q=queue_start_one();$repair="Restart-Service -Name 'SyntheticService' -ErrorAction Stop";
$approval=queue_probe($q,$repair);$item=queue_item($q);
check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===0,'general repair outside recipes awaits exact dangerous-action approval');
westy_queue_decide($p,$q['id'],1,'admin',(int)$approval['id'],$approval['script_sha256'],true);westy_queue_approval_step($p,$item);
$job=(int)$p->query('SELECT job_id FROM westy_queue_approvals')->fetchColumn();
check($job>0&&endpoint_shell_alert_for_job($p,3,$job)===null,'general approved repair remains one canonical unattended service job');
$p->beginTransaction();check(repair_execution_claim($p,$job,3),'fresh exact general repair approval permits background delivery');$p->commit();
endpoint_shell_background_result($p,3,$job,static function()use($p,$job):void{$p->exec("UPDATE jobs SET status='error',exit_code=7,output='Synthetic repair failed',finished_at=UTC_TIMESTAMP() WHERE id=".$job);});
check((int)$p->query('SELECT exit_code FROM jobs WHERE id='.$job)->fetchColumn()===7,'general repair records actual nonzero result without fabricated success');

// A rollback may leave only a private expiring file. Neither delivery route can see a job.
$reset();$q=queue_start_one();$sid=(int)queue_item($q)['session_id'];$script=endpoint_shell_compile($plan);
$probe=westy_diag_probe_add($p,$sid,1,'Synthetic','Synthetic',$script,'read_only','auto');
$p->beginTransaction();
$job=mp_job_insert($p,3,1,'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'probe_id'=>(int)$probe['id'],'session_id'=>$sid]]);
$action=endpoint_shell_alert_for_job($p,3,$job);$payload=desktop_transient_directory().'/'.$action['payload_id'];
$p->rollBack();
check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE id='.$job)->fetchColumn()===0&&endpoint_shell_alert_for_job($p,3,$job)===null,'failed reservation exposes neither background job nor native action');
check(is_file($payload)&&(fileperms($payload)&0777)===0600,'rollback orphan remains private on the verified volatile mount');
touch($payload,time()-31);desktop_transient_prune();check(!is_file($payload),'normal thirty-second pruning removes orphan payload after rollback');

// Competing generic result waits on the same transaction, then sees the committed native marker.
$p->beginTransaction();
$job=mp_job_insert($p,3,1,'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'probe_id'=>(int)$probe['id'],'session_id'=>$sid]]);
$childCode='require '.var_export($root.'/lib/westy_diag_driver.php',true).'; require '.var_export($root.'/lib/endpoint_shell_alert.php',true).'; tenant_bind(1); echo "ready\n"; flush(); try { endpoint_shell_background_result(db(),3,'.(int)$job.',static function(){echo "WROTE";}); } catch (DesktopRefused $e) {echo $e->getMessage();}';
$child=proc_open([PHP_BINARY,'-r',$childCode],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
check(trim(fgets($pipes[1]))==='ready','independent generic-result writer starts during uncommitted reservation');
stream_set_blocking($pipes[1],false);usleep(100000);check(stream_get_contents($pipes[1])==='','generic-result writer cannot cross the uncommitted reservation fence');
$p->commit();stream_set_blocking($pipes[1],true);$output=stream_get_contents($pipes[1]);$errors=stream_get_contents($pipes[2]);foreach($pipes as $pipe)fclose($pipe);$exit=proc_close($child);
check($exit===0&&$errors===''&&!str_contains($output,'WROTE')&&str_contains($output,'native_receipt_required'),'writer resumes after commit and refuses the native result route');
check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='queued','simultaneous generic result did not change original queued job');

echo "PASS $pass alert companion route assertions\n";
