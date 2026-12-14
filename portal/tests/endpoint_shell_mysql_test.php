<?php
/** Actual native/service authority, competing execution and immutable receipts on disposable MySQL. */
declare(strict_types=1);
require __DIR__.'/desktop_sessions_mysql_test.php';
mkdir($root.'/resources',0700);copy(__DIR__.'/../resources/endpoint-shell-policy.json',$root.'/resources/endpoint-shell-policy.json');
$p->exec(file_get_contents(__DIR__.'/../db/migrations/endpoint_shell_v1.sql'));
$p->exec('DELETE FROM jobs');$p->exec('DELETE FROM repair_executions');$p->exec('DELETE FROM westy_diag_sessions');$p->exec('DELETE FROM westy_alert_workflows');
$shellScope=['provider_slug'=>'8west','customer_id'=>$uuid(10),'identity_tenant_slug'=>'alpha','subject'=>'t10u12','session_version'=>'1.1','role'=>'client_owner'];
dx_feed();tenant_bind(1);
$pair=desktop_pair($p,['id'=>1,'tenant_id'=>1],['contract'=>MP_DESKTOP_CONTRACT,'windows_sid'=>'S-1-5-21-1-2-3-1001','logon_sid'=>'S-1-5-5-1-2','windows_session'=>1,'companion_version'=>'0.1.0']);
$shellSvc=static fn(string $action,array $input,?array $actor=null):array=>desktop_service_dispatch($p,['action'=>$action,'scope'=>$actor??$shellScope,'input'=>$input]);
// The normal synthetic Companion has healthy cleanup. Failure cases use the actual readiness check.
$shellNative=static fn(string $op,array $data=[]):array=>desktop_native_dispatch($p,$pair['native_capability'],['contract'=>MP_DESKTOP_CONTRACT,'pairing_id'=>$pair['pairing_id'],'operation'=>$op,'data'=>$data],null,true);
$shellSvc('bind',['session_id'=>$pair['pairing_id']]);
$policy=westy_policy_defaults();$policy['screen_read']=false;$policy['computer_use']=false;
$p->prepare('INSERT INTO westy_tenant_policies VALUES(1,1,?)')->execute([json_encode($policy)]);
dx_check($shellNative('shell_poll',['policy_version'=>1])['state']==='idle','diagnostic presence does not require screen policy or consent');
$newInput=static fn(string $mode='inspect'):array=>['run_id'=>bin2hex(random_bytes(16)),'request_key'=>bin2hex(random_bytes(16)),
    'conversation_id'=>bin2hex(random_bytes(16)),'origin_channel'=>'portal','device_reference'=>'1:'.hash_hmac('sha256','device:1:'.$uuid(10).':1',str_repeat('e',64)),
    'mode'=>$mode,'plan'=>$mode==='inspect'?[['command'=>'Get-Process','parameters'=>[]]]:null,
    'script'=>$mode==='script'?"'synthetic approved script'":null,'effect'=>'Inspect synthetic processes','session_id'=>null];
$common=static fn(array $input):array=>array_intersect_key($input,array_flip(['run_id','request_key','conversation_id','origin_channel']));
$inspect=$newInput();
$inspect['plan'][0]['parameters']=[['name'=>'Name','values'=>['Sample']]];
$plain=endpoint_shell_compile($inspect['plan']);
$value='Sample'.mb_chr(0x100);
$invalid=$inspect;
$invalid['plan'][0]['parameters'][0]['values'][0]=$value;
$before=(int)$p->query('SELECT COUNT(*) FROM endpoint_shell_actions')->fetchColumn();
$refusal=null;
try{$shellSvc('shell_queue',$invalid);}catch(DesktopRefused $e){$refusal=[$e->reason,$e->status];}
dx_check($refusal===['invalid_pipeline',400]&&(int)$p->query('SELECT COUNT(*) FROM endpoint_shell_actions')->fetchColumn()===$before,
    'values outside plain printable text are refused without queuing an action');
$ordinary=$newInput('script');
$ordinary['script']=str_replace('Sample',$value,$plain);
foreach([[$ordinary,true],[$inspect,false]] as [$request,$approval]){
    $receipt=$shellSvc('shell_queue',$request);
    $payload=$shellNative('shell_poll',['policy_version'=>1])['shell'];
    dx_check($payload['action_id']===$receipt['action_id']&&$payload['mode']===$request['mode']
        &&$payload['script']===($request['script']??$plain)&&$payload['approval_required']===$approval,'approval for '.$request['mode']);
    $shellSvc('shell_cancel',$common($request));
}
foreach(['unsupported command','different script','different digest'] as $case){
    $request=$newInput();$receipt=$shellSvc('shell_queue',$request);
    $query=$p->prepare('SELECT payload_id FROM endpoint_shell_actions WHERE tenant_id=1 AND action_id=?');
    $query->execute([$receipt['action_id']]);
    $payload=desktop_transient_take($query->fetchColumn());
    if($case==='unsupported command')$payload['plan'][0]['command']='Get-SyntheticSample';
    else{
        $payload['script']=$plain;
        if($case==='different digest')$payload['plan']=$inspect['plan'];
    }
    $id=desktop_transient_put($payload);
    $p->prepare('UPDATE endpoint_shell_actions SET payload_id=? WHERE tenant_id=1 AND action_id=?')->execute([$id,$receipt['action_id']]);
    $reply=$shellNative('shell_poll',['policy_version'=>1]);
    $result=$shellSvc('shell_result',$common($request));
    dx_check($reply===['ok'=>true,'state'=>'idle']&&$result['state']==='refused'&&$result['retry_allowed']===false
        &&$result['result']===null&&!is_file(desktop_transient_directory().'/'.$id),'inspect collection refuses '.$case);
    $events=$p->prepare('SELECT event FROM desktop_interactive_events WHERE tenant_id=1 AND action_id=?');
    $events->execute([$receipt['action_id']]);
    dx_check(in_array('shell_policy_changed',$events->fetchAll(PDO::FETCH_COLUMN),true),'inspect policy event for '.$case);
}
$intent=$newInput();$queued=$shellSvc('shell_queue',$intent);
dx_check($shellSvc('shell_queue',$intent)['action_id']===$queued['action_id'],'same request returns one immutable command');
dx_check(dx_denied(fn()=>$shellSvc('shell_queue',array_replace($intent,['effect'=>'Changed effect']))),'same request cannot change approved effect');
$foreign=$shellScope;$foreign['customer_id']=$uuid(11);$foreign['identity_tenant_slug']='beta';
dx_check(dx_denied(fn()=>$shellSvc('shell_result',$common($intent),$foreign)),'foreign customer cannot read receipt');
$foreign=$shellScope;$foreign['subject']='t10u13';
dx_check(dx_denied(fn()=>$shellSvc('shell_result',$common($intent),$foreign)),'foreign subject cannot read receipt');
$freshRequest=$newInput();$freshAction=$shellSvc('shell_queue',$freshRequest);
dx_check($freshAction['state']==='queued','default Allow accepts a new independent request while another command is queued');
$shellSvc('shell_cancel',$common($freshRequest));
dx_check(dx_denied(fn()=>desktop_transaction($p,static function()use($p):void{desktop_agent($p,1,1);repair_execution_assert_idle($p,1,false);})),'background execution shares companion fence');
$legacyReply=$shellNative('shell_poll',['policy_version'=>1]);$claimed=$legacyReply['shell'];
dx_check($legacyReply['state']==='claimed'&&$claimed['action_id']===$queued['action_id'],'matching inspect plan is claimed');
dx_check(array_keys($legacyReply)===['ok','state','shell'],'old companion receives unchanged response shape without timing fields');
dx_check(!$claimed['approval_required']&&$claimed['mode']==='inspect','validated routine check is automatic by default');
dx_check(!isset($shellNative('shell_poll',['policy_version'=>1])['shell']),'lost delivery cannot redeliver script');
$command=['action_id'=>$claimed['action_id'],'fingerprint'=>$claimed['fingerprint']];
dx_feed(['t10u12'=>'2.1','t10u13'=>'1.1']);
dx_check(dx_denied(fn()=>$shellNative('shell_start',$command+['approved'=>false])),'stale sign-in prevents actual execution');dx_feed();
$p->exec('UPDATE agents SET client_id=11 WHERE id=1');
dx_check(dx_denied(fn()=>$shellNative('shell_start',$command+['approved'=>false])),'device reassignment prevents actual execution');$p->exec('UPDATE agents SET client_id=10 WHERE id=1');
dx_check($shellNative('shell_start',$command+['approved'=>false])['state']==='running','current diagnostic authority starts exact claim');
dx_check(dx_denied(fn()=>$shellNative('shell_start',$command+['approved'=>false])),'start cannot replay after lost acknowledgement');
$result=['state'=>'completed','stdout'=>'synthetic observed result','stderr'=>'','exit_code'=>0,'duration_ms'=>40,'truncated'=>false];
dx_check($shellNative('shell_finish',$command+['result'=>$result])['state']==='completed','actual endpoint result settles command');
dx_check($shellNative('shell_finish',$command+['result'=>$result])['state']==='completed','identical receipt can be acknowledged without rerun');
dx_check(dx_denied(fn()=>$shellNative('shell_finish',$command+['result'=>array_replace($result,['stdout'=>'changed'])])),'result cannot be rewritten');
dx_check($shellSvc('shell_result',$common($intent))['result']['stdout']==='synthetic observed result','origin receives real bounded evidence');
$script=$newInput('script');$shellSvc('shell_queue',$script);$claimed=$shellNative('shell_poll',['policy_version'=>1])['shell'];$command=['action_id'=>$claimed['action_id'],'fingerprint'=>$claimed['fingerprint']];
dx_check($claimed['approval_required'],'arbitrary script always requires local approval');
dx_check(dx_denied(fn()=>$shellNative('shell_start',$command+['approved'=>false])),'model request cannot approve arbitrary script');
$shellNative('shell_start',$command+['approved'=>true]);$cancelled=$shellSvc('shell_cancel',$common($script));
dx_check($cancelled['state']==='unknown'&&$shellNative('shell_lease',$command)['state']==='unknown','Stop preserves ambiguous mutation and revokes lease');
// Earlier audit schemas predate actor_type. Use a temporary table so suites
// that include this fixture still install their own normal audit storage.
$p->exec('CREATE TEMPORARY TABLE audit_log(tenant_id INT,user_id INT,agent_id INT,action VARCHAR(64),detail VARCHAR(512))');
$p->beginTransaction();
try {
    $p->prepare('UPDATE endpoint_shell_actions SET started_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE action_id=?')
        ->execute([$command['action_id']]);
    // Build the expected bytes independently of MySQL's ASCII and UTF-8 collations.
    $evidence=$p->prepare('SELECT action_id,expires_at,script_sha256 FROM endpoint_shell_actions
        WHERE tenant_id=1 AND agent_id=1 AND action_id=?');
    $evidence->execute([$command['action_id']]);
    $row=$evidence->fetch(PDO::FETCH_ASSOC);
    dx_check($row!==false,'unknown native action exists for this computer');
    $detail=static fn(int $client):string=>'shell='.$row['action_id'].' started='.$row['expires_at']
        .' sha='.$row['script_sha256'].' client='.$client.' outcome=ended_unknown basis=reboot_proven_admin';
    $seed=$p->prepare("INSERT INTO audit_log(tenant_id,user_id,agent_id,action,detail)
        VALUES(1,501,1,'execution_closed_unknown',?)");
    $seed->execute([$detail(11)]);
    dx_check(dx_denied(fn()=>endpoint_shell_assert_idle($p,1)),'wrong client cannot clear unknown native work');
    $seed->execute([$detail(10)]);
    endpoint_shell_assert_idle($p,1);
    dx_check(endpoint_shell_closed_by_admin($p,1,$command['action_id']),'exact native evidence clears admission on older audit storage');
} finally {
    $p->rollBack();
    $p->exec('DROP TEMPORARY TABLE audit_log');
}
$followup=$newInput();$followupReceipt=$shellSvc('shell_queue',$followup);
dx_check($followupReceipt['state']==='queued'&&$shellSvc('shell_result',$common($script))['state']==='unknown','Allow keeps unknown history while accepting a new authorized request');
$shellSvc('shell_cancel',$common($followup));
$shellNative('shell_finish',$command+['result'=>$result]);
dx_check($shellSvc('shell_result',$common($script))['state']==='completed','late real result may reconcile without authorizing new work');
$intent=$newInput();$shellSvc('shell_queue',$intent);$cancelled=$shellSvc('shell_cancel',$common($intent));
dx_check($cancelled['state']==='cancelled'&&!isset($shellNative('shell_poll',['policy_version'=>1])['shell']),'queued cancellation prevents delivery');
$intent=$newInput();$shellSvc('shell_queue',$intent);
$p->exec("UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE state='queued'");
dx_check(!isset($shellNative('shell_poll',['policy_version'=>1])['shell'])&&$shellSvc('shell_result',$common($intent))['state']==='cancelled','expired intent cannot execute');
$intent=$newInput();$shellSvc('shell_queue',$intent);
$payload=$p->query("SELECT payload_id FROM endpoint_shell_actions WHERE state='queued'")->fetchColumn();desktop_transient_forget($payload);
dx_check(!isset($shellNative('shell_poll',['policy_version'=>1])['shell'])&&$shellSvc('shell_result',$common($intent))['state']==='refused','lost volatile payload commits final refusal');
$audit=json_encode($p->query('SELECT * FROM desktop_interactive_events')->fetchAll());
dx_check(!str_contains($audit,'synthetic observed result')&&!str_contains($audit,'synthetic approved script'),'audit contains metadata only');
// Clock negotiation is opt-in and never changes the original server expiry.
dx_check(dx_denied(fn()=>$shellNative('shell_poll',['policy_version'=>1,'clock_version'=>2])),'unknown native clock version refused');
$intent=$newInput();$clockQueue=$shellSvc('shell_queue',$intent);$before=(int)floor(microtime(true)*1000);
$clockReply=$shellNative('shell_poll',['policy_version'=>1,'clock_version'=>1]);$after=(int)ceil(microtime(true)*1000);
$sample=$clockReply['shell_clock'];$claimed=$clockReply['shell'];$command=['action_id'=>$claimed['action_id'],'fingerprint'=>$claimed['fingerprint']];
dx_check($sample['version']===1&&is_int($sample['server_unix_ms'])&&$sample['server_unix_ms']>=$before&&$sample['server_unix_ms']<=$after,'clock sample comes from this authenticated native dispatch');
$storedExpiry=$p->query("SELECT expires_at FROM endpoint_shell_actions WHERE action_id='".$claimed['action_id']."'")->fetchColumn();
dx_check($claimed['expires_at']===strtotime($storedExpiry.' UTC')&&$claimed['expires_at']*1000-$sample['server_unix_ms']<=180000,'clock negotiation does not extend recorded expiry');
dx_check(!isset($shellNative('shell_poll',['policy_version'=>1,'clock_version'=>1])['shell']),'clock negotiation never redelivers a claimed command');
dx_check(dx_denied(fn()=>$shellNative('shell_refuse',array_replace($command,['fingerprint'=>str_repeat('0',64),'reason'=>'native_invalid_wire']))),'wrong fingerprint cannot refuse a claim');
dx_check(dx_denied(fn()=>$shellNative('shell_refuse',$command+['reason'=>'PRIVATE_RAW_EXCEPTION'])),'raw exception text cannot become refusal metadata');
dx_check($shellNative('shell_refuse',$command+['reason'=>'native_clock_invalid'])['state']==='refused','exact unstarted native claim gets a named refusal');
$refusedReceipt=$shellSvc('shell_result',$common($intent));
dx_check($refusedReceipt['result']['stderr']==='native_clock_invalid'&&$refusedReceipt['result']['stdout']===''&&$refusedReceipt['retry_allowed']===false,'origin receives only fixed refusal reason and no replay permission');
dx_check($shellNative('shell_refuse',$command+['reason'=>'native_deadline_expired'])['state']==='refused'
    &&$shellSvc('shell_result',$common($intent))['result']===$refusedReceipt['result'],'later refusal cannot rewrite terminal evidence');
$intent=$newInput();$shellSvc('shell_queue',$intent);$claimed=$shellNative('shell_poll',['policy_version'=>1,'clock_version'=>1])['shell'];
$command=['action_id'=>$claimed['action_id'],'fingerprint'=>$claimed['fingerprint']];$shellNative('shell_start',$command+['approved'=>false]);
dx_check($shellNative('shell_refuse',$command+['reason'=>'native_invalid_command'])['state']==='running','refusal cannot mark dispatched work unexecuted');
$shellSvc('shell_cancel',$common($intent));
dx_check($shellNative('shell_refuse',$command+['reason'=>'native_invalid_command'])['state']==='unknown','refusal preserves unknown outcome and execution fence');
$shellNative('shell_finish',$command+['result'=>$result]);
dx_check($shellNative('shell_refuse',$command+['reason'=>'native_invalid_command'])['state']==='completed','refusal preserves completed execution evidence');
// HTTP cleanup gate: reading and cancellation remain available; new execution never does.
require_once $root.'/lib/desktop_http.php';
foreach(['shell_queue','shell_poll','shell_start'] as $op)dx_check(dx_denied(fn()=>desktop_http_cleanup_gate($op)),'cleanup failure blocks '.$op);
foreach(['shell_result','shell_cancel','shell_finish','shell_refuse','shell_stop','shell_lease'] as $op){desktop_http_cleanup_gate($op);dx_check(true,'cleanup failure preserves '.$op);}
echo "PASS $checks endpoint shell authority assertions\n";
