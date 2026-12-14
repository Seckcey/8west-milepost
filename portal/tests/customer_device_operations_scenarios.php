<?php
/** Executed by the customer-operation MySQL harness with its isolated schema. */
declare(strict_types=1);
if(!defined('WESTY_QUEUE_TEST_BOOTSTRAP'))exit(2);
function co_device():array{
    global $p,$customer,$config;
    static $next=10;$id=$next++;$token=bin2hex(random_bytes(32));
    $p->prepare("INSERT INTO agents (id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence,auth_token_hash) VALUES(?,1,1,'Windows 11','[\"powershell_jobs\"]','1.25.2',UTC_TIMESTAMP(),'online',?)")->execute([$id,hash('sha256',$token)]);
    return ['id'=>$id,'token'=>$token,'reference'=>$id.':'.hash_hmac('sha256','device:1:'.$customer.':'.$id,$config['secret'])];
}
function co_start_health(array $device):array{
    global $p,$config,$scope,$s;
    $started=mp_co_start($p,$config,$scope,['device_reference'=>$device['reference'],'request_key'=>bin2hex(random_bytes(16))],'health',time());
    tenant_bind(1);return mp_co_get($p,$s,$started['reference']);
}
function co_result(array $device,int $job,string $spooler='stopped'):void{
    $probe=['version'=>1,'observed_at'=>gmdate('Y-m-d\TH:i:s\Z'),'memory_used_percent'=>42,'system_disk_free_percent'=>55.5,'spooler'=>$spooler];
    check((co_poll($device['token'],null,['job_id'=>$job,'status'=>'done','exit_code'=>0,'output'=>json_encode($probe)])['ok']??false)===true,'actual agent result accepted');
}

// A delivered-but-unknown command remains fenced even after its UI deadline and agent timeout.
$unknown=co_device();$operation=co_start_health($unknown);co_poll($unknown['token']);
$p->prepare("UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE WHERE id=?")->execute([$operation['job_id']]);
$p->prepare("UPDATE customer_device_operations SET created_at=UTC_TIMESTAMP()-INTERVAL 30 MINUTE,expires_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE WHERE id=?")->execute([$operation['id']]);
co_poll($unknown['token']);tenant_bind(1);mp_co_reconcile_one($p,(int)$operation['id'],time());
check(mp_co_get($p,$s,$operation['reference'])['state']==='needs_help','unknown delivered work becomes an honest support-needed result');
check(denied(static fn()=>co_start_health($unknown)),'expired delivered work still fences a new customer request');
check(denied(static fn()=>mp_active_tenant_write($p,1,static fn()=>mp_job_insert($p,$unknown['id'],1,'powershell','Write-Output new'))),'expired customer delivery also fences staff dispatch');
tenant_bind(1);$fenced=mp_co_list($p,$s,time(),$unknown['reference']);
check($fenced['eligibility']===['can_check'=>false,'can_propose_repair'=>false,'reason'=>'execution_unresolved'],'current unsettled execution disables health and repair actions with an exact reason');
$preserved=$p->query('SELECT * FROM jobs WHERE id='.(int)$operation['job_id'])->fetch();
mp_co_list($p,$s,time(),$unknown['reference']);
check($p->query('SELECT * FROM jobs WHERE id='.(int)$operation['job_id'])->fetch()===$preserved,'eligibility read does not alter expired execution evidence');
co_result($unknown,(int)$operation['job_id'],'running');tenant_bind(1);
$resolved=mp_co_list($p,$s,time(),$unknown['reference']);
check($resolved['items'][0]['state']==='needs_help'&&$resolved['eligibility']['can_check'],'genuine late agent completion releases current hold without rewriting historical needs-help outcome');

// The customer sees the eligibility change only. No staff review data crosses the portal boundary.
$p->beginTransaction();
try {
    $key=bin2hex(random_bytes(16));
    $expires=gmdate('Y-m-d H:i:s',time()-3600);
    $p->prepare("INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
        conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,created_at,started_at,expires_at)
        VALUES(?,1,1,?,?,'fixture','{}',?,?,'companion',?,SHA2('request',256),SHA2('synthetic',256),'script',
        'Sample effect','unknown',UTC_TIMESTAMP()-INTERVAL 3 HOUR,UTC_TIMESTAMP()-INTERVAL 2 HOUR,?)")
        ->execute([$key,$unknown['id'],$key,$key,$key,$key,$expires]);
    check(mp_co_list($p,$s,time(),$unknown['reference'])['eligibility']['reason']==='execution_unresolved','native unknown blocks the customer');
    mp_audit_write($p,1,1,$unknown['id'],'execution_closed_unknown','shell='.$key.' started='.$expires.' sha='.hash('sha256','synthetic')
        .' client=1 outcome=ended_unknown basis=reboot_proven_admin','',true);
    $after=mp_co_list($p,$s,time(),$unknown['reference']);
    check($after['eligibility']['can_check'] && !str_contains(json_encode($after,JSON_THROW_ON_ERROR),$key),'manual evidence clears customer eligibility privately');
} finally { $p->rollBack(); }

// Read-only eligibility predicts ordinary safe retirement without doing it itself.
$neverDelivered=co_device();$waiting=co_start_health($neverDelivered);
$p->prepare('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE job_id=?')->execute([$waiting['job_id']]);
$waitingJob=$p->query('SELECT * FROM jobs WHERE id='.(int)$waiting['job_id'])->fetch();
$waitingReceipt=$p->query('SELECT * FROM repair_executions WHERE job_id='.(int)$waiting['job_id'])->fetch();
tenant_bind(1);$canRetry=mp_co_list($p,$s,time(),$neverDelivered['reference']);
check($canRetry['items'][0]['state']==='expired'&&$canRetry['eligibility']['can_check'],'expired never-delivered reservation permits another check in the current projection');
check($p->query('SELECT * FROM jobs WHERE id='.(int)$waiting['job_id'])->fetch()===$waitingJob
    &&$p->query('SELECT * FROM repair_executions WHERE job_id='.(int)$waiting['job_id'])->fetch()===$waitingReceipt,'safe-retirement prediction preserves original job and receipt');
$retry=co_start_health($neverDelivered);
check((int)$retry['job_id']!==(int)$waiting['job_id']&&$p->query('SELECT status FROM jobs WHERE id='.(int)$waiting['job_id'])->fetchColumn()==='expired','normal explicit submission retires only the never-delivered reservation and queues a new check');
tenant_bind(1);$afterRetry=mp_co_list($p,$s,time(),$neverDelivered['reference']);
check($afterRetry['items'][1]['state']==='expired'&&$afterRetry['eligibility']['reason']==='in_progress','already safely retired request remains expired while the new request is in progress');
// These two extra fixture requests must not consume the business rate window of later independent scenarios.
$p->prepare('UPDATE customer_device_operations SET created_at=created_at-INTERVAL 2 HOUR,expires_at=expires_at-INTERVAL 2 HOUR WHERE id IN (?,?)')->execute([$waiting['id'],$retry['id']]);

// Rollback proof uses the actual pre-feature runtime, not a rewritten authorization double.
$legacySource=getenv('MILEPOST_TEST_LEGACY_PORTAL');
if(!is_string($legacySource)||$legacySource==='')throw new RuntimeException('Pinned legacy runtime is required for customer execution rollback proof');
foreach(['lib/repair_execution.php'=>'b9c839deeb974c0af09063b0b5248eb778bd7df70a2754ec5fa10b3443677c84','public/api/jobs.php'=>'f32f96ff50ca47dc3fe13c8d27ed147afb35a2858539f54f74270987268a51c4'] as $path=>$hash){
    if(!hash_equals($hash,hash_file('sha256',$legacySource.'/'.$path)))throw new RuntimeException('Legacy boundary differs from d72fd0a');
}
$legacy=$root.'/legacy';mkdir($legacy.'/config',0700,true);mkdir($legacy.'/public/api',0700,true);
foreach(['lib','resources'] as $directory){
    $source=$legacySource.'/'.$directory;mkdir($legacy.'/'.$directory,0700,true);
    $iterator=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::SELF_FIRST);
    foreach($iterator as $file){$target=$legacy.'/'.$directory.'/'.substr($file->getPathname(),strlen($source)+1);$file->isDir()?mkdir($target,0700,true):copy($file->getPathname(),$target);}
}
copy($root.'/config/config.php',$legacy.'/config/config.php');copy($legacySource.'/public/api/jobs.php',$legacy.'/public/api/jobs.php');
$rollbackDevice=co_device();$rollbackOperation=co_start_health($rollbackDevice);
$oldClaim=co_poll($rollbackDevice['token'],$legacy);
check(($oldClaim['job']??null)===null,'actual d72fd0a agent poll refuses new customer authority during rollback');
$receipt=$p->query('SELECT delivered_at,refused_at FROM repair_executions WHERE job_id='.(int)$rollbackOperation['job_id'])->fetch();
check($receipt['delivered_at']===null&&$receipt['refused_at']!==null,'old runtime retains durable refusal instead of exposing the recipe');

// A successful repair needs a real result, then two separated observations of the service.
$verifiedDevice=co_device();$health=co_start_health($verifiedDevice);co_poll($verifiedDevice['token']);co_result($verifiedDevice,(int)$health['job_id']);
tenant_bind(1);mp_co_reconcile_one($p,(int)$health['id'],time());
$proposal=mp_co_start($p,$config,$scope,['device_reference'=>$verifiedDevice['reference'],'request_key'=>bin2hex(random_bytes(16)),'health_reference'=>$health['reference']],'spooler_restart',time());
$approval=['reference'=>$proposal['reference'],'approval_fingerprint'=>$proposal['approval_fingerprint']];
mp_co_approve($p,$config,$scope,$approval,time());tenant_bind(1);$repair=mp_co_get($p,$s,$proposal['reference']);
$job=co_poll($verifiedDevice['token'])['job'];check($job['payload']===mp_co_recipe('spooler_restart')['script'],'approved repair dispatches the exact reviewed print-service recipe');
check((co_poll($verifiedDevice['token'],null,['job_id'=>$job['id'],'status'=>'done','exit_code'=>0,'output'=>'Spooler restarted'])['ok']??false)===true,'actual repair completion receipt accepted');
tenant_bind(1);mp_co_reconcile_one($p,(int)$repair['id'],time());
check(mp_co_get($p,$s,$repair['reference'])['state']==='verifying','zero repair exit alone does not report recovery');
$p->prepare('UPDATE jobs SET finished_at=UTC_TIMESTAMP()-INTERVAL 31 SECOND WHERE id=?')->execute([$job['id']]);
mp_co_reconcile_one($p,(int)$repair['id'],time());
$first=$p->query('SELECT * FROM customer_device_operations WHERE parent_id='.(int)$repair['id'].' AND step=1')->fetch();
check(is_array($first)&&$first['state']==='queued','first verification is durably scheduled only after the delay');
co_poll($verifiedDevice['token']);co_result($verifiedDevice,(int)$first['job_id'],'running');
tenant_bind(1);mp_co_reconcile_one($p,(int)$repair['id'],time());
check(mp_co_get($p,$s,$repair['reference'])['state']==='verifying','one service observation does not report sustained recovery');
// Advance only this fixture's observation/receipt timestamps; production uses the wall clock.
$firstObserved=gmdate('Y-m-d\TH:i:s\Z',time()-65);
$p->prepare("UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 65 SECOND,finished_at=UTC_TIMESTAMP()-INTERVAL 65 SECOND,output=JSON_SET(output,'$.observed_at',?) WHERE id=?")->execute([$firstObserved,$first['job_id']]);
mp_co_reconcile_one($p,(int)$repair['id'],time());
$second=$p->query('SELECT * FROM customer_device_operations WHERE parent_id='.(int)$repair['id'].' AND step=2')->fetch();
check(is_array($second)&&$second['state']==='queued','second verification waits a separate sixty-second observation interval');
co_poll($verifiedDevice['token']);co_result($verifiedDevice,(int)$second['job_id'],'running');
tenant_bind(1);mp_co_reconcile_one($p,(int)$repair['id'],time());
check(mp_co_get($p,$s,$repair['reference'])['state']==='service_verified','two fresh separated observations establish service recovery only');
$verifiedProjection=mp_co_list($p,$s,time(),$verifiedDevice['reference']);
check($verifiedProjection['items'][0]['result']['spooler']==='running'&&$verifiedProjection['eligibility']===['can_check'=>true,'can_propose_repair'=>false,'reason'=>'ready','repair_reason'=>'repair_cooldown'],'verified service exposes latest running observation and only currently eligible actions');
$jobsBefore=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();mp_co_reconcile_one($p,(int)$repair['id'],time());
mp_co_approve($p,$config,$scope,$approval,time());
check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$jobsBefore,'duplicate approval and reconciliation never repeat repair or verification');

// Authority changes between a customer click and the real agent poll always refuse delivery.
foreach(['maintenance','malformed_maintenance','isolation','payload','identity_binding','feature_off','reservation_expiry'] as $change){
    $device=co_device();$operation=co_start_health($device);
    if(in_array($change,['maintenance','malformed_maintenance'],true)) {
        $p->prepare("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
            VALUES(99,1,'device',?,UTC_TIMESTAMP()-INTERVAL 1 MINUTE,UTC_TIMESTAMP()+INTERVAL 1 HOUR,?,1)")
            ->execute([$device['id'], $change==='maintenance'?'none':null]);
    }
    if($change==='isolation')$p->exec('UPDATE agents SET isolated=1 WHERE id='.$device['id']);
    if($change==='payload')$p->exec("UPDATE jobs SET payload='Write-Output substituted' WHERE id=".(int)$operation['job_id']);
    if($change==='identity_binding')$p->exec("UPDATE managed_customer_identity_bindings SET identity_tenant_slug='different' WHERE tenant_id=1");
    if($change==='feature_off'){
        $changedConfig=$GLOBALS['CONFIG'];$changedConfig['customer_portal']['diagnostics_enabled']=false;
        file_put_contents($root.'/config/config.php','<?php return '.var_export($changedConfig,true).';');
    }
    if($change==='reservation_expiry')$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE job_id='.(int)$operation['job_id']);
    check((co_poll($device['token'])['job']??null)===null,'actual polling refuses '.$change.' after customer authorization');
    $receipt=$p->query('SELECT delivered_at,refused_at FROM repair_executions WHERE job_id='.(int)$operation['job_id'])->fetch();
    check($receipt['delivered_at']===null&&$receipt['refused_at']!==null,'refusal has durable evidence for '.$change);
    if(in_array($change,['maintenance','malformed_maintenance'],true))$p->exec('DELETE FROM maintenance_windows WHERE id=99');
    if($change==='identity_binding')$p->exec("UPDATE managed_customer_identity_bindings SET identity_tenant_slug='alpha' WHERE tenant_id=1");
    if($change==='feature_off')file_put_contents($root.'/config/config.php','<?php return '.var_export($GLOBALS['CONFIG'],true).';');
}

// Agent strings cannot smuggle extra fields or stale/nonfinite measurements into the portal.
$staleDevice=co_device();$staleHealth=co_start_health($staleDevice);co_poll($staleDevice['token']);co_result($staleDevice,(int)$staleHealth['job_id']);
tenant_bind(1);mp_co_reconcile_one($p,(int)$staleHealth['id'],time());
$staleProposal=mp_co_start($p,$config,$scope,['device_reference'=>$staleDevice['reference'],'request_key'=>bin2hex(random_bytes(16)),'health_reference'=>$staleHealth['reference']],'spooler_restart',time());
$staleApproval=['reference'=>$staleProposal['reference'],'approval_fingerprint'=>$staleProposal['approval_fingerprint']];
$setObserved=$p->prepare("UPDATE customer_device_operations SET result_json=JSON_SET(result_json,'$.observed_at',?) WHERE id=?");
$setObserved->execute([gmdate('Y-m-d\TH:i:s\Z',time()-301),$staleHealth['id']]);
check(denied(static fn()=>mp_co_approve($p,$config,$scope,$staleApproval,time())),'recent completion cannot authorize repair from stale actual observation');
$setObserved->execute([gmdate('Y-m-d\TH:i:s\Z'),$staleHealth['id']]);
tenant_bind(1);$otherActor=$s;$otherActor['subject']='t10u13';
$projected=mp_co_list($p,$otherActor,time(),$staleDevice['reference']);
check(count($projected['items'])===2&&$projected['items'][0]['can_approve']===false&&$projected['items'][0]['approval_fingerprint']===null,'device history is scoped and another requester receives no approval control');
check(mp_co_list($p,$s,time(),$staleDevice['reference'])['items'][0]['can_approve']===true,'original current requester can review their exact approval');
mp_co_approve($p,$config,$scope,$staleApproval,time());tenant_bind(1);
$setObserved->execute([gmdate('Y-m-d\TH:i:s\Z',time()-301),$staleHealth['id']]);
check((co_poll($staleDevice['token'])['job']??null)===null,'diagnosis that becomes stale after approval refuses at actual agent delivery');

$valid=['status'=>'done','exit_code'=>0,'picked_at'=>gmdate('Y-m-d H:i:s'),'output'=>json_encode($probe)];
check(mp_co_probe_result($valid,time())!==null,'closed health projection accepts the bounded current result');
$capacity=array_replace($probe,['version'=>2,'memory_total_bytes'=>17179869184,'memory_available_bytes'=>8589934592]);
check(mp_co_probe_result(array_replace($valid,['output'=>json_encode($capacity)]),time())===$capacity,'version two reports usable and available RAM with the health observation');
foreach([['memory_total_bytes'=>0],['memory_available_bytes'=>17179869185],['memory_total_bytes'=>'17179869184'],['memory_available_bytes'=>-1]] as $invalid){
    check(mp_co_probe_result(array_replace($valid,['output'=>json_encode(array_replace($capacity,$invalid))]),time())===null,'invalid RAM capacity cannot become a device fact');
}
foreach(['extra','stale','future','numeric_string','out_of_range','oversize','exit_failure'] as $kind){
    $bad=$probe;$job=$valid;
    if($kind==='extra')$bad['files']=['private'];
    if($kind==='stale')$bad['observed_at']=gmdate('Y-m-d\TH:i:s\Z',time()-3600);
    if($kind==='future')$bad['observed_at']=gmdate('Y-m-d\TH:i:s\Z',time()+3600);
    if($kind==='numeric_string')$bad['memory_used_percent']='40';
    if($kind==='out_of_range')$bad['system_disk_free_percent']=101;
    $job['output']=$kind==='oversize'?str_repeat('x',2049):json_encode($bad);
    if($kind==='exit_failure')$job['exit_code']=1;
    check(mp_co_probe_result($job,time())===null,'health projection refuses '.$kind);
}
