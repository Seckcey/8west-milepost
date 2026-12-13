<?php
/** Real MySQL authority/claims/Stop with a synthetic independent reviewer; no endpoint calls. */
declare(strict_types=1);
require __DIR__.'/endpoint_shell_mysql_test.php';
$p->exec('CREATE TABLE audit_log(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,tenant_id INT UNSIGNED,user_id INT UNSIGNED NULL,agent_id INT UNSIGNED NULL,action VARCHAR(64),detail VARCHAR(512),ip VARCHAR(45)) ENGINE=InnoDB');
$diagSql=file_get_contents(__DIR__.'/../db/migrations/2026-09-02_westy_diagnostics.sql');
$p->exec('ALTER TABLE westy_diag_sessions MODIFY id INT UNSIGNED NOT NULL');
preg_match('/CREATE TABLE IF NOT EXISTS westy_diag_probes \([\s\S]*?\) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;/',$diagSql,$probeDefinition);
$p->exec($probeDefinition[0]);
$p->exec(file_get_contents(__DIR__.'/../db/migrations/endpoint_terminal_v2.sql'));
dx_check(endpoint_terminal_installed($p),'v2 requires all columns and installed replacement constraint');
// S0b: the fixture command is an exact server catalog check, so ordinary user-context flows still
// run by themselves. General commands are exercised explicitly in the S0b block below.
$terminalInput=static function(string $context='user')use($newInput):array{
    $old=$newInput();return array_intersect_key($old,array_flip(['run_id','request_key','conversation_id','origin_channel','device_reference','session_id']))
        +['command'=>['command'=>westy_workflow_checks()['storage'],'working_directory'=>null,'execution_context'=>$context,'tty'=>false,'timeout_seconds'=>120,'effect'=>'Inspect synthetic state'],
          'authorized_task'=>'Read the requested synthetic computer state.','approved_fingerprint'=>null];
};
$terminalIdentity=static fn(array $i,?string $id=null):array=>array_intersect_key($i,array_flip(['run_id','conversation_id','origin_channel']))+['action_id'=>$id,'request_key'=>$id===null?$i['request_key']:null];
$binding=mp_cp_binding($p,mp_cp_config(cfg('customer_portal',[])),$shellScope);
// Exercise the actual preference setter: its locked identity lookup ends its
// own tenant scope, so subsequent writes must rebind only the verified identity.
$preferenceRows=static fn():array=>$p->query('SELECT tenant_id,client_id,subject,automatic_diagnostics FROM endpoint_shell_preferences ORDER BY tenant_id,client_id,subject')->fetchAll();
$originalAutomatic=$shellSvc('shell_preferences',[])['automatic_diagnostics'];
dx_check($shellSvc('shell_preferences',['automatic_diagnostics'=>false])['automatic_diagnostics']===false&&tenant_bound()===1,'preference setter binds the freshly verified tenant before writing');
dx_check($preferenceRows()===[['tenant_id'=>1,'client_id'=>10,'subject'=>'t10u12','automatic_diagnostics'=>0]],'preference write persists under the exact verified tenant client and actor');
$otherPreferenceActor=$shellScope;$otherPreferenceActor['subject']='t10u13';
dx_check($shellSvc('shell_preferences',['automatic_diagnostics'=>true],$otherPreferenceActor)['automatic_diagnostics']===true
    &&$shellSvc('shell_preferences',[])['automatic_diagnostics']===false,'another verified actor cannot overwrite the original actor preference');
$beforePreferences=$preferenceRows();
$viewerPreferenceActor=$shellScope;$viewerPreferenceActor['role']='client_viewer';
dx_check(dx_denied(fn()=>$shellSvc('shell_preferences',['automatic_diagnostics'=>true],$viewerPreferenceActor))
    &&$preferenceRows()===$beforePreferences,'read-only role refuses preference mutation without changing any actor');
$mismatchedBinding=array_replace($binding,['client_id'=>11]);
dx_check(dx_denied(fn()=>endpoint_shell_service($p,$shellScope,$mismatchedBinding,'shell_preferences',['automatic_diagnostics'=>true]))
    &&!$p->inTransaction()&&$preferenceRows()===$beforePreferences,'changed client binding refuses before write and rolls back its transaction');
// Simulate a conflicting ambient request, without silently replacing its tenant.
dx_check(tenant_bound()===null,'failed locked identity comparison leaves its ended scope unbound');
tenant_bind(2);$wrongTenantRefused=false;
try{$shellSvc('shell_preferences',['automatic_diagnostics'=>true]);}catch(TenantBindInvalid){$wrongTenantRefused=true;}
try{dx_check($wrongTenantRefused&&tenant_bound()===2&&$preferenceRows()===$beforePreferences,'preference dispatch cannot replace a conflicting tenant or write across it');}
finally{tenant_unbind();tenant_bind(1);}
$beforePreferenceAudit=(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
$p->exec("CREATE TRIGGER synthetic_preference_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic preference audit failure'");
$preferenceAuditRefused=false;
try{$shellSvc('shell_preferences',['automatic_diagnostics'=>true]);}
catch(PDOException $error){$preferenceAuditRefused=($error->errorInfo[0]??null)==='45000';}
finally{$p->exec('DROP TRIGGER synthetic_preference_audit_failure');}
dx_check($preferenceAuditRefused&&!$p->inTransaction()&&tenant_bound()===1&&$preferenceRows()===$beforePreferences
    &&(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()===$beforePreferenceAudit,'failure after preference write rolls back both setting and audit');
dx_check($shellSvc('shell_preferences',['automatic_diagnostics'=>$originalAutomatic])['automatic_diagnostics']===$originalAutomatic
    &&$shellSvc('shell_preferences',[])['automatic_diagnostics']===$originalAutomatic,'restoring the prior automatic preference persists through an independent read');
$review=static function(array $input,?callable $provider=null)use($p,$shellScope,$binding):array{
    $run=static function(array $input)use($p,$shellScope,$binding,$provider):array{
        $q=$p->prepare('SELECT * FROM endpoint_shell_actions WHERE tenant_id=1 AND run_id=? AND request_key=?');$q->execute([$input['run_id'],$input['request_key']]);$row=$q->fetch();
        $request=$input;unset($request['approved_fingerprint']);
        return endpoint_terminal_review_prepared($p,$shellScope,$binding,$input,$input['command'],hash('sha256',json_encode($request,JSON_THROW_ON_ERROR)),$row,
            $provider??static fn()=>['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Reads the requested synthetic state.']]);
    };
    $result=$run($input);
    // S0b: a customer SYSTEM command never runs by itself. With the default reviewer only, model the
    // customer approving that exact SYSTEM request. Explicit reviewers and user commands are unchanged.
    if($provider===null&&$input['command']['execution_context']==='system'&&($input['approved_fingerprint']??null)===null
        &&$result['state']==='awaiting_approval'){
        $input['approved_fingerprint']=$result['approval_fingerprint'];$result=$run($input);
    }
    return $result;
};
$system=static fn(string $op,array $data=[]):array=>endpoint_terminal_agent($p,['tenant_id'=>1,'id'=>1],['contract'=>ENDPOINT_TERMINAL_CONTRACT,'operation'=>$op,'data'=>$data]);
dx_check($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['state']==='idle','user runtime presence does not need screen consent');
dx_check($system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['state']==='idle','SYSTEM participant advertises independent presence');
// Personal YOLO uses the real service, locked preference revision, claim and start paths.
// S0b: the saved YOLO choice is still stored and returned, but it no longer unlocks anything.
$approvalReview=static fn()=>['ok'=>true,'data'=>['decision'=>'approval','reason'=>'Synthetic request requires a personal choice.']];
$setYolo=static function(bool $enabled,?string $guard=null)use($shellSvc):array{
    $saved=$shellSvc('terminal_preferences',[]);
    return $shellSvc('terminal_preferences',['revision'=>$saved['revision'],'restrictions'=>$saved['restrictions'],
        'execution_guard'=>$guard??$saved['execution_guard'],'yolo'=>$enabled]);
};
$settleYolo=static function(array $command,int $inputSequence=0)use($shellNative):void{
    $shellNative('terminal_progress',$command+['progress'=>$command+['state'=>'completed','sequence'=>100,'input_sequence'=>$inputSequence,
        'exit_code'=>0,'stdout'=>'','stderr'=>'','duration_ms'=>1,'truncated'=>false]]);
};
$defaultPrefs=$shellSvc('terminal_preferences',[]);
dx_check($defaultPrefs['yolo']===true,'preferences GET defaults YOLO to a bool true');
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);$waiting=$review($i,$approvalReview);
dx_check($waiting['state']==='awaiting_approval'&&$waiting['review']['review_available']===true&&$waiting['review']['decision']==='approval'
    &&!isset($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),
    'S0b: a completed approval review waits for the customer even with the default YOLO choice');
$i['approved_fingerprint']=$waiting['approval_fingerprint'];
dx_check($review($i)['state']==='queued','exact customer approval of the waiting request makes it ready');
$grant=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check($grant['approval_required']===false&&$shellNative('terminal_start',$command+['approved'=>false])['state']==='running','the exactly approved command claims and starts without a second native approval');
$settleYolo($command);

$materialized=$shellSvc('terminal_preferences',['revision'=>$defaultPrefs['revision'],'restrictions'=>$defaultPrefs['restrictions']]);
$featureStored=static fn():array=>json_decode($p->query("SELECT tool_restrictions_json FROM endpoint_shell_preferences WHERE tenant_id=1 AND client_id=10 AND subject='t10u12'")->fetchColumn(),true,8,JSON_THROW_ON_ERROR);
dx_check($materialized['yolo']===true&&$featureStored()['yolo']===true&&$materialized['revision']===$defaultPrefs['revision']+1,
    'feature-phase older-client save persists the effective default true; pinned predecessor separately leaves the key absent');
$defaultPrefs=$materialized;
$off=$setYolo(false,'deny');
dx_check($off['yolo']===false&&$off['revision']===$defaultPrefs['revision']+1&&$shellSvc('terminal_preferences',[])['yolo']===false,'explicit false persists across committed revision and fresh read');
foreach([false,true] as $withGuard){
    $old=['revision'=>$off['revision'],'restrictions'=>$off['restrictions']];
    if($withGuard)$old['execution_guard']='deny';
    $next=$shellSvc('terminal_preferences',$old);
    dx_check($next['yolo']===false&&$next['execution_guard']==='deny'&&$next['revision']===$off['revision']+1,'older client omission preserves false and Deny while advancing revision');
    $off=$next;
}
$snapshot=$shellSvc('terminal_preferences',[]);
foreach([null,'no','false',0,1,1.5,[],new stdClass()] as $invalid)foreach([$snapshot['revision'],$defaultPrefs['revision']] as $requestRevision){
    $refused=false;
    try{$shellSvc('terminal_preferences',['revision'=>$requestRevision,'restrictions'=>$snapshot['restrictions'],'execution_guard'=>'allow','yolo'=>$invalid]);}
    catch(DesktopRefused $error){$refused=$error->reason==='invalid_request'&&$error->status===400;}
    dx_check($refused&&$shellSvc('terminal_preferences',[])===$snapshot,'present non-bool YOLO is invalid_request 400 even with a stale revision, without writing: '.json_encode($invalid));
}
$staleRefused=false;
try{$shellSvc('terminal_preferences',['revision'=>$defaultPrefs['revision'],'restrictions'=>$snapshot['restrictions'],'execution_guard'=>'allow','yolo'=>true]);}
catch(DesktopRefused $error){$staleRefused=$error->reason==='preferences_changed';}
dx_check($staleRefused&&$shellSvc('terminal_preferences',[])===$snapshot,'stale CAS cannot overwrite the newer explicit false');
$otherPrefs=$shellSvc('terminal_preferences',[],$otherPreferenceActor);
dx_check($otherPrefs['yolo']===true,'YOLO choice is personal to the authenticated subject');
// Current API preserves the predecessor's identity, CAS and independent setting boundaries.
// Exact old-API/no-materialization/raw-null/approval behavior is exercised against
// the actual pinned dc726af4 predecessor in the separate historical receipt.
$allPreferenceRows=static fn():array=>$p->query('SELECT * FROM endpoint_shell_preferences ORDER BY tenant_id,client_id,subject')->fetchAll();
$preferenceBefore=$allPreferenceRows();
$currentPrefs=$shellSvc('terminal_preferences',[]);
foreach([
    ['role'=>'client_viewer'],['subject'=>'t10u999'],['session_version'=>'2.1'],
    ['provider_slug'=>'other'],['customer_id'=>$uuid(11)],['identity_tenant_slug'=>'beta'],
] as $changedScope){
    $actor=array_replace($shellScope,$changedScope);
    try{$refused=dx_denied(fn()=>$shellSvc('terminal_preferences',['revision'=>$currentPrefs['revision'],'restrictions'=>$currentPrefs['restrictions'],
        'execution_guard'=>'allow','yolo'=>true],$actor));}
    catch(TenantBindInvalid){
        // The fixture already owns tenant 1; a different provider must not rebind it.
        $refused=($changedScope['provider_slug']??'')==='other'&&tenant_bound()===1;
    }
    dx_check($refused&&!$p->inTransaction()&&$allPreferenceRows()===$preferenceBefore,
        'viewer, subject or realm mismatch cannot write any preference row: '.implode(',',array_keys($changedScope)));
}
$restricted=array_replace($currentPrefs['restrictions'],['browser'=>false,'desktop'=>false]);
$restrictedPrefs=$shellSvc('terminal_preferences',['revision'=>$currentPrefs['revision'],'restrictions'=>$restricted,'execution_guard'=>'deny','yolo'=>false]);
$shellSvc('shell_preferences',['automatic_diagnostics'=>false]);
foreach([false,true] as $withGuard){
    $oldInput=['revision'=>$restrictedPrefs['revision'],'restrictions'=>$restrictedPrefs['restrictions']];
    if($withGuard)$oldInput['execution_guard']='deny';
    $nextPrefs=$shellSvc('terminal_preferences',$oldInput);
    dx_check($nextPrefs['yolo']===false&&$featureStored()['yolo']===false&&$nextPrefs['execution_guard']==='deny'
        &&$nextPrefs['restrictions']==$restricted&&$nextPrefs['revision']===$restrictedPrefs['revision']+1
        &&$shellSvc('shell_preferences',[])['automatic_diagnostics']===false,'both feature-phase old save shapes preserve false, restrictions, Deny, automatic diagnostics and CAS');
    $restrictedPrefs=$nextPrefs;
}
$shellSvc('shell_preferences',['automatic_diagnostics'=>$originalAutomatic]);
$restored=$shellSvc('terminal_preferences',['revision'=>$restrictedPrefs['revision'],'restrictions'=>$currentPrefs['restrictions'],'execution_guard'=>'deny','yolo'=>false]);
$ownStored=$featureStored();
$otherWritten=$shellSvc('terminal_preferences',['revision'=>$otherPrefs['revision'],'restrictions'=>$otherPrefs['restrictions'],'execution_guard'=>'allow','yolo'=>true],$otherPreferenceActor);
dx_check($otherWritten['yolo']===true&&$featureStored()===$ownStored&&$shellSvc('terminal_preferences',[])['yolo']===false,
    'another authenticated subject saves its own boolean without changing the original actor');
// A stored-null fixture is not a null API write. Read does not repair it; a
// current valid save persists its effective bool, unlike the pinned predecessor.
$nullStored=$ownStored;$nullStored['yolo']=null;
$p->prepare("UPDATE endpoint_shell_preferences SET tool_restrictions_json=? WHERE tenant_id=1 AND client_id=10 AND subject='t10u12'")->execute([json_encode($nullStored)]);
$nullRead=$shellSvc('terminal_preferences',[]);
dx_check($nullRead['yolo']===true&&array_key_exists('yolo',$featureStored())&&$featureStored()['yolo']===null&&$nullRead['execution_guard']==='deny',
    'feature GET defaults stored null to true without rewriting raw null or the guard');
$nullSave=$shellSvc('terminal_preferences',['revision'=>$nullRead['revision'],'restrictions'=>$nullRead['restrictions']]);
dx_check($nullSave['yolo']===true&&$featureStored()['yolo']===true&&$nullSave['revision']===$nullRead['revision']+1,
    'feature old-client save persists the stored-null effective boolean while preserving CAS');
$setYolo(false,'allow');
$i=$terminalInput();$shellSvc('terminal_queue',$i);$waiting=$review($i,$approvalReview);
dx_check($waiting['state']==='awaiting_approval'&&!isset($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'explicit YOLO false preserves approval and prevents native claim');
$shellSvc('terminal_cancel',$terminalIdentity($i));
$on=$setYolo(true);
$old=$shellSvc('terminal_preferences',['revision'=>$on['revision'],'restrictions'=>$on['restrictions']]);
dx_check($old['yolo']===true,'older client omission also preserves explicit true');

foreach(['unavailable','refuse'] as $case){
    $i=$terminalInput();$shellSvc('terminal_queue',$i);
    $result=$review($i,$case==='unavailable'?static function():array{throw new RuntimeException('Synthetic provider failure');}:
        static fn()=>['ok'=>true,'data'=>['decision'=>'refuse','reason'=>'Synthetic request outside actor authority.']]);
    dx_check($result['state']===($case==='unavailable'?'awaiting_approval':'refused')
        &&$result['review']['review_available']===($case==='refuse')&&!isset($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),
        'YOLO preserves '.$case.' review outcome without execution');
    $shellSvc('terminal_cancel',$terminalIdentity($i));
}
foreach(['personal','tenant'] as $switch){
    if($switch==='personal')$shellSvc('shell_preferences',['automatic_diagnostics'=>false]);
    else{$disabled=$policy;$disabled['automatic_diagnostics']=false;$p->prepare('UPDATE westy_tenant_policies SET capabilities_json=?,revision=revision+1 WHERE tenant_id=1')->execute([json_encode($disabled)]);}
    foreach(['ordinary','approval'] as $decision){
        $i=$terminalInput();$shellSvc('terminal_queue',$i);
        $waiting=$review($i,static fn()=>['ok'=>true,'data'=>['decision'=>$decision,'reason'=>'Synthetic completed review.']]);
        dx_check($waiting['state']==='awaiting_approval'&&!isset($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),$switch.' automatic diagnostics off still prompts for '.$decision.' with YOLO on');
        $shellSvc('terminal_cancel',$terminalIdentity($i));
    }
    if($switch==='personal')$shellSvc('shell_preferences',['automatic_diagnostics'=>true]);
    else $p->prepare('UPDATE westy_tenant_policies SET capabilities_json=?,revision=revision+1 WHERE tenant_id=1')->execute([json_encode($policy)]);
}
// A changed personal choice is enforced again at native claim and start. S0b: YOLO no longer
// changes anything here, so the personal automatic diagnostics choice is toggled instead.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);
dx_check($review($i)['state']==='queued','ordinary-reviewed catalog check is ready with automatic diagnostics on');
$shellSvc('shell_preferences',['automatic_diagnostics'=>false]);
$grant=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check($grant['approval_required']===true&&dx_denied(fn()=>$shellNative('terminal_start',$command+['approved'=>false])),'turning automatic diagnostics off before claim prevents an unapproved native start');
$shellNative('terminal_start',$command+['approved'=>true]);$settleYolo($command);$shellSvc('shell_preferences',['automatic_diagnostics'=>true]);
// An already delivered grant does not freeze the person's saved choice.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);$review($i);
$grant=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check($grant['approval_required']===false,'automatic diagnostics on: the catalog check claim initially needs no approval');
$shellSvc('shell_preferences',['automatic_diagnostics'=>false]);
dx_check(dx_denied(fn()=>$shellNative('terminal_start',$command+['approved'=>false])),'turning automatic diagnostics off after claim still refuses unapproved native start');
dx_check($shellNative('terminal_start',$command+['approved'=>true])['state']==='running','genuine native approval permits start after the personal choice changes');
$settleYolo($command);$shellSvc('shell_preferences',['automatic_diagnostics'=>true]);

// The named run_powershell adapter is absent from this repository. Exercise the
// actual legacy script route, which must not inherit v2 command YOLO behavior.
$legacyScript=$newInput('script');$shellSvc('shell_queue',$legacyScript);
$legacyGrant=$shellNative('shell_poll',['policy_version'=>1])['shell'];
$legacyCommand=['action_id'=>$legacyGrant['action_id'],'fingerprint'=>$legacyGrant['fingerprint']];
dx_check($legacyGrant['approval_required']===true&&dx_denied(fn()=>$shellNative('shell_start',$legacyCommand+['approved'=>false])),'saved YOLO true does not bypass legacy script approval');
$shellSvc('shell_cancel',$common($legacyScript));
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);

// Only the disposable fixture's AI module is synthetic. The real service calls
// endpoint_terminal_review and executes its full input ownership/approval path.
dx_check(!function_exists('ai_provider_complete'),'input fixture installs before any AI module is loaded');
file_put_contents($root.'/lib/ai.php', <<<'PHP'
<?php
function ai_resolve_selection(array $input):array{return [];}
function ai_provider_complete(string $system,string $wire,array $schema,?array $selection=null,?int $tenant=null,?int $revision=null):array{
    if($GLOBALS['p']->inTransaction())throw new RuntimeException('Input review held execution locks');
    $GLOBALS['yolo_review_proposals'][]=json_decode($wire,true)['proposal'];
    $GLOBALS['yolo_review_wire']=json_decode($wire,true,32,JSON_THROW_ON_ERROR);
    if($GLOBALS['yolo_review_reply']===null)throw new RuntimeException('Synthetic unavailable reviewer');
    return $GLOBALS['yolo_review_reply'];
}
PHP);
$GLOBALS['yolo_review_proposals']=[];
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);$review($i);
$grant=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
// Exact human approval lets diagnostic changes exercise the input prompt itself.
$shellNative('terminal_start',$command+['approved'=>true]);
$inputProgress=$command+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>1,'truncated'=>false];
$promptLine='Type YES to erase the recovery partition:';
$inputProgress['stdout']=str_repeat('x',5800-strlen($promptLine)).$promptLine;
$shellNative('terminal_progress',$command+['progress'=>$inputProgress]);
$inputRequest=static fn():array=>array_intersect_key($i,array_flip(['run_id','conversation_id','origin_channel']))
    +['action_id'=>$prepared['action_id'],'request_key'=>bin2hex(random_bytes(16)),'chars'=>'synthetic input','authorized_task'=>'Respond to the synthetic terminal.','approved_fingerprint'=>null];
$GLOBALS['yolo_review_reply']=$approvalReview();$setYolo(false);
$stdin=$inputRequest();$waiting=$shellSvc('terminal_input',$stdin);
$inputEvidence=$GLOBALS['yolo_review_wire']['untrusted_data'];
dx_check(strlen($inputProgress['stdout'])===5800&&strlen($inputEvidence['fields']['evidence_stdout'])<WESTY_UNTRUSTED_FIELD_BYTES
    &&str_ends_with($inputEvidence['fields']['evidence_stdout'],$promptLine)&&!$inputEvidence['truncated'],
    'terminal input reviewer receives the final prompt from 5.8 KB of stdout intact');
dx_check($waiting['state']==='awaiting_approval','input completed approval review still prompts with YOLO off');
$stdin['approved_fingerprint']=$waiting['approval_fingerprint'];
dx_check($shellSvc('terminal_input',$stdin)['state']==='input_queued','YOLO off permits exact human-approved input');
$inputProgress['sequence']++;$inputProgress['input_sequence']=1;$shellNative('terminal_progress',$command+['progress'=>$inputProgress]);
$setYolo(true);$stdin=$inputRequest();$waiting=$shellSvc('terminal_input',$stdin);
dx_check($waiting['state']==='awaiting_approval','S0b: YOLO on no longer queues input without the exact customer approval');
$stdin['approved_fingerprint']=$waiting['approval_fingerprint'];$queued=$shellSvc('terminal_input',$stdin);
dx_check($queued['state']==='input_queued'&&$queued['input_sequence']===2,'exact approval queues the second input with YOLO on');
$delivered=$shellNative('terminal_progress',$command+['progress'=>$inputProgress]);
dx_check($delivered['input']['chars']===$stdin['chars']&&$delivered['input']['sequence']===2,'native exchange receives the exact approved input');
$inputProgress['sequence']++;$inputProgress['input_sequence']=2;$shellNative('terminal_progress',$command+['progress'=>$inputProgress]);
foreach(['unavailable','refuse'] as $case){
    $GLOBALS['yolo_review_reply']=$case==='unavailable'?null:['ok'=>true,'data'=>['decision'=>'refuse','reason'=>'Synthetic refused input.']];
    dx_check($shellSvc('terminal_input',$inputRequest())['state']===($case==='unavailable'?'awaiting_approval':'refused'),'input with YOLO on preserves '.$case.' review');
}
foreach(['personal','tenant'] as $switch){
    if($switch==='personal')$shellSvc('shell_preferences',['automatic_diagnostics'=>false]);
    else{$disabled=$policy;$disabled['automatic_diagnostics']=false;$p->prepare('UPDATE westy_tenant_policies SET capabilities_json=?,revision=revision+1 WHERE tenant_id=1')->execute([json_encode($disabled)]);}
    foreach(['ordinary','approval'] as $decision){
        $GLOBALS['yolo_review_reply']=['ok'=>true,'data'=>['decision'=>$decision,'reason'=>'Synthetic input review.']];
        dx_check($shellSvc('terminal_input',$inputRequest())['state']==='awaiting_approval',$switch.' automatic diagnostics off prompts for '.$decision.' input despite YOLO');
    }
    if($switch==='personal')$shellSvc('shell_preferences',['automatic_diagnostics'=>true]);
    else $p->prepare('UPDATE westy_tenant_policies SET capabilities_json=?,revision=revision+1 WHERE tenant_id=1')->execute([json_encode($policy)]);
}
dx_check(count($GLOBALS['yolo_review_proposals'])===10&&array_unique(array_column($GLOBALS['yolo_review_proposals'],'tool'))===['write_stdin'],'every input underwent its own independent synthetic review outside locks');
$settleYolo($command,2);
// A successful input review cannot waive the original command's failed review.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);
$waiting=$review($i,static fn()=>['ok'=>false]);$i['approved_fingerprint']=$waiting['approval_fingerprint'];$review($i);
$grant=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
$shellNative('terminal_start',$command+['approved'=>false]);
$inputProgress=$command+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>1,'truncated'=>false];
$shellNative('terminal_progress',$command+['progress'=>$inputProgress]);
$GLOBALS['yolo_review_reply']=$approvalReview();
$stdin=array_intersect_key($i,array_flip(['run_id','conversation_id','origin_channel']))
    +['action_id'=>$prepared['action_id'],'request_key'=>bin2hex(random_bytes(16)),'chars'=>'synthetic follow-up','authorized_task'=>'Continue the synthetic terminal.','approved_fingerprint'=>null];
dx_check($shellSvc('terminal_input',$stdin)['state']==='awaiting_approval','input after an approved unavailable-review command still awaits exact approval');
$settleYolo($command);$GLOBALS['yolo_review_reply']=null;

// S0b: a customer command runs without a person only when its exact bytes are a server identity
// in the user's own context. Everything below uses the real service, review, claim and start paths
// and leaves the device idle. YOLO is on and personal automatic diagnostics are on here.
$s0bPoll=static fn():array=>$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
$s0bSystemPoll=static fn():array=>$system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
$s0bRow=static function(string $id)use($p):array{$q=$p->prepare('SELECT * FROM endpoint_shell_actions WHERE action_id=?');$q->execute([$id]);return $q->fetch();};
$s0bOrdinary=static fn()=>['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Synthetic ordinary review.']];
$s0bGeneral="Write-Output 'synthetic general result'";
dx_check($shellSvc('terminal_preferences',[])['yolo']===true&&$shellSvc('shell_preferences',[])['automatic_diagnostics']===true,'S0b fixture starts with YOLO and automatic diagnostics on');
// 1. A general user command with an ordinary review waits for exact approval, with YOLO off or on.
foreach([false,true] as $yolo){
    $setYolo($yolo);
    $i=$terminalInput();$i['command']['command']=$s0bGeneral;$prepared=$shellSvc('terminal_queue',$i);
    $waiting=$review($i);
    dx_check($waiting['state']==='awaiting_approval'&&$waiting['review']['decision']==='ordinary'&&$waiting['review']['review_available']===true
        &&!isset($s0bPoll()['terminal']),'S0b: an ordinary review never runs a general user command by itself, YOLO '.($yolo?'on':'off'));
    if(!$yolo)$shellSvc('terminal_cancel',$terminalIdentity($i));
}
$i['approved_fingerprint']=$waiting['approval_fingerprint'];
dx_check($review($i)['state']==='queued','S0b: the exact customer approval makes the general user command ready');
$grant=$s0bPoll()['terminal'];
dx_check($grant['approval_required']===false&&json_decode($grant['payload_json'],true)['command']===$s0bGeneral,'S0b: the approved exact bytes are delivered without a second native prompt');
$shellSvc('terminal_cancel',$terminalIdentity($i));
dx_check($s0bRow($prepared['action_id'])['state']==='cancelled','S0b: the approved general command is cancelled before start');
// 2. A general SYSTEM command is refused at queue, with no row left behind.
$s0bSystemPoll();
$i=$terminalInput('system');$i['command']['command']=$s0bGeneral;$s0bReason=null;
try{$shellSvc('terminal_queue',$i);}catch(DesktopRefused $error){$s0bReason=$error->reason;}
$s0bLeft=$p->prepare('SELECT COUNT(*) FROM endpoint_shell_actions WHERE run_id=? AND request_key=?');$s0bLeft->execute([$i['run_id'],$i['request_key']]);
dx_check($s0bReason==='terminal_system_requires_server_identity'&&(int)$s0bLeft->fetchColumn()===0,'S0b: a general SYSTEM command is refused at queue and leaves no action');
// 3. A ready catalog row whose recorded identity is removed needs a person at claim and start.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);
dx_check($review($i)['state']==='queued','S0b: an ordinary-reviewed catalog check in the user context is ready by itself');
$p->prepare("UPDATE endpoint_shell_actions SET terminal_json=JSON_REMOVE(terminal_json,'$.server_identity') WHERE action_id=?")->execute([$prepared['action_id']]);
$grant=$s0bPoll()['terminal'];$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check($grant['approval_required']===true&&dx_denied(fn()=>$shellNative('terminal_start',$command+['approved'=>false])),'S0b: a stale row without its server identity needs a person at claim and start');
$shellSvc('terminal_cancel',$terminalIdentity($i));
// 4. A crafted identity label on general bytes is refused at claim and never delivered.
$i=$terminalInput();$i['command']['command']=$s0bGeneral;$prepared=$shellSvc('terminal_queue',$i);
$waiting=$review($i);$i['approved_fingerprint']=$waiting['approval_fingerprint'];
dx_check($review($i)['state']==='queued','S0b: the general command is approved to ready before its label is changed');
$p->prepare("UPDATE endpoint_shell_actions SET terminal_json=JSON_SET(terminal_json,'$.server_identity','check:storage') WHERE action_id=?")->execute([$prepared['action_id']]);
dx_check(!isset($s0bPoll()['terminal'])&&$s0bRow($prepared['action_id'])['state']==='refused','S0b: a crafted server identity that does not rebuild from the bytes is refused at claim');
// 5. A stale SYSTEM row without its identity is refused at the SYSTEM claim.
$s0bSystemPoll();
$i=$terminalInput('system');$prepared=$shellSvc('terminal_queue',$i);
$waiting=$review($i,$s0bOrdinary);
dx_check($waiting['state']==='awaiting_approval'&&!isset($s0bSystemPoll()['terminal']),'S0b: an ordinary review never runs a SYSTEM catalog check by itself');
$i['approved_fingerprint']=$waiting['approval_fingerprint'];
dx_check($review($i)['state']==='queued','S0b: the exact customer approval makes the SYSTEM catalog check ready');
$p->prepare("UPDATE endpoint_shell_actions SET terminal_json=JSON_REMOVE(terminal_json,'$.server_identity') WHERE action_id=?")->execute([$prepared['action_id']]);
dx_check(!isset($s0bSystemPoll()['terminal'])&&$s0bRow($prepared['action_id'])['state']==='refused','S0b: a stale SYSTEM row without a server identity is refused at claim');
// 6. Input to a running user action waits for exact approval even with an ordinary review and YOLO on.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);$review($i);
$grant=$s0bPoll()['terminal'];$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check($shellNative('terminal_start',$command+['approved'=>false])['state']==='running','S0b: the catalog check starts by itself in the user context');
$shellNative('terminal_progress',$command+['progress'=>$command+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>1,'truncated'=>false]]);
$GLOBALS['yolo_review_reply']=['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Synthetic ordinary input review.']];
$stdin=array_intersect_key($i,array_flip(['run_id','conversation_id','origin_channel']))
    +['action_id'=>$prepared['action_id'],'request_key'=>bin2hex(random_bytes(16)),'chars'=>'synthetic s0b input','authorized_task'=>'Respond to the synthetic terminal.','approved_fingerprint'=>null];
$waiting=$shellSvc('terminal_input',$stdin);
dx_check($waiting['state']==='awaiting_approval'&&is_string($waiting['approval_fingerprint'])&&$shellSvc('terminal_preferences',[])['yolo']===true,
    'S0b: input with an ordinary review and YOLO on still awaits exact approval');
$settleYolo($command);$GLOBALS['yolo_review_reply']=null;
echo "PASS $checks cumulative database assertions through personal YOLO preferences, commands and stdin\n";

$windowContract=file_get_contents(dirname(__DIR__,2).'/docs/contracts/terminal_capability_windows_v1.json');
// Safeharbor mirror app/tests/fixtures/milepost_terminal_capability_windows_v1.json
// change both repos together, Safeharbor widens first.
dx_check(is_string($windowContract)&&hash('sha256',$windowContract)===
    '329794bb14bdcdd2661254b4cf28643dac220e46913303f547dd5bffd4442fc1','terminal capability windows match the pinned SHA-256');
$windows=json_decode($windowContract,true,4,JSON_THROW_ON_ERROR)['terminal_capability_window_seconds'];
dx_check($windows===['user'=>ENDPOINT_TERMINAL_PEER_PRESENCE_SECONDS,'system'=>ENDPOINT_TERMINAL_SYSTEM_PRESENCE_SECONDS],
    'user and SYSTEM presence match the shared terminal capability windows');

$peer=$pair['pairing_id'];$marker=endpoint_terminal_tty_marker(1,1,$peer);
$capScope=$binding+$shellScope;
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
$cap=endpoint_terminal_capabilities($p,$capScope,1);
dx_check(!$cap['user']['tty_supported']&&!$cap['system']['tty_supported'],'ordinary v2 presence does not imply TTY support');
$ttyInput=$terminalInput();$ttyInput['command']['tty']=true;$beforeActions=(int)$p->query('SELECT COUNT(*) FROM endpoint_shell_actions')->fetchColumn();
try{$shellSvc('terminal_queue',$ttyInput);dx_check(false,'unsupported TTY was queued');}
catch(DesktopRefused $error){dx_check($error->reason==='terminal_tty_unsupported','unsupported TTY has an exact pre-execution queue refusal');}
dx_check((int)$p->query('SELECT COUNT(*) FROM endpoint_shell_actions')->fetchColumn()===$beforeActions,'unsupported TTY creates no action or paid review intent');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$cap=endpoint_terminal_capabilities($p,$capScope,1);
dx_check($cap['user']['tty_supported']&&!$cap['system']['tty_supported']&&strtotime($cap['user']['expires_at'])-strtotime($cap['user']['observed_at'])===15,'actual fresh user TTY support is separate from SYSTEM and expires in fifteen seconds');
$systemTty=$terminalInput('system');$systemTty['command']['tty']=true;
try{$shellSvc('terminal_queue',$systemTty);dx_check(false,'user TTY capability authorized SYSTEM');}
catch(DesktopRefused $error){dx_check($error->reason==='terminal_tty_unsupported','SYSTEM cannot borrow signed-in user TTY capability');}
dx_check(dx_denied(fn()=>$system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>'true'])),'native TTY advertisement requires a boolean');
$system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
dx_check(endpoint_terminal_capabilities($p,$capScope,1)['system']['tty_supported'],'authenticated SYSTEM reports its own actual capability');
$servicePeer=endpoint_terminal_presence(1,1,null);$serviceMarker=endpoint_terminal_tty_marker(1,1,$servicePeer);
$agePresence=static fn(string $row,int $age)=>tenant_query($p,'UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL ? SECOND WHERE tenant_id=? AND agent_id=? AND session_id=?',[$age,1,1,$row]);
// Keep the one-second boundary cases independent of lab load.
$p->exec('SET timestamp=UNIX_TIMESTAMP()');
try{
    $agePresence($servicePeer,34);$agePresence($serviceMarker,34);
    dx_check(endpoint_terminal_tty_observed($p,1,$servicePeer)!==null,'34-second SYSTEM peer and TTY marker still advertise support');
    $serviceCap=endpoint_terminal_capabilities($p,$capScope,1)['system'];
    dx_check($serviceCap['tty_supported']&&strtotime($serviceCap['expires_at'])-strtotime($serviceCap['observed_at'])===35,'SYSTEM TTY support expires 35 seconds after observation');
    foreach([$servicePeer,$serviceMarker] as $row){
        $agePresence($row,36);
        dx_check(endpoint_terminal_tty_observed($p,1,$servicePeer)===null,'each SYSTEM TTY row must independently be newer than 35 seconds');
        $agePresence($row,34);
    }

    $freshRequest=$terminalInput('system');
    $receipt=$shellSvc('terminal_queue',$freshRequest);
    $queuedState=tenant_query($p,'SELECT state FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=? AND action_id=?',[1,1,$receipt['action_id']])->fetchColumn();
    dx_check($receipt['state']==='review_pending'&&$queuedState==='queued','34-second SYSTEM presence admits a customer command to the queue for review');
    $shellSvc('terminal_cancel',$terminalIdentity($freshRequest));
    foreach(['system'=>[$servicePeer,36],'user'=>[$peer,16]] as $context=>[$row,$age]){
        $agePresence($row,$age);$request=$terminalInput($context);$reason=null;
        try{$shellSvc('terminal_queue',$request);}catch(DesktopRefused $error){$reason=$error->reason;}
        $count=tenant_query($p,'SELECT COUNT(*) FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=? AND run_id=? AND request_key=?',[1,1,$request['run_id'],$request['request_key']])->fetchColumn();
        dx_check($reason==='terminal_offline'&&(int)$count===0,"$context presence at $age seconds refuses a new command as terminal_offline");
        $agePresence($row,0);
    }
}finally{$p->exec('SET timestamp=0');}
$system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
dx_check(endpoint_terminal_capabilities($p,$capScope,1)['user']['tty_supported']&&!endpoint_terminal_capabilities($p,$capScope,1)['system']['tty_supported'],'SYSTEM downgrade leaves independent user capability intact');
$p->prepare('DELETE FROM endpoint_shell_presence WHERE session_id=?')->execute([$peer]);
dx_check(endpoint_terminal_tty_observed($p,1,$peer)===null,'a capability marker without actual peer presence cannot advertise support');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$p->prepare('UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 16 SECOND WHERE session_id=?')->execute([$marker]);
dx_check(endpoint_terminal_tty_observed($p,1,$peer)===null,'stale capability marker cannot borrow a fresh peer heartbeat');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$p->prepare('UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 16 SECOND WHERE session_id=?')->execute([$peer]);
dx_check(endpoint_terminal_tty_observed($p,1,$peer)===null,'fresh marker cannot revive stale actual peer presence');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
dx_check(endpoint_terminal_tty_observed($p,2,$peer)===null,'TTY marker cannot cross agent identity');
dx_check(tenant_bound()===1,'cross-tenant fixture releases only its own verified original binding');
tenant_unbind();
try{tenant_bind(2);dx_check(endpoint_terminal_tty_observed($p,1,$peer)===null,'TTY marker cannot cross tenant identity');}
finally{tenant_unbind();tenant_bind(1);}
$foreignCap=$capScope;$foreignCap['subject']='t10u999';
dx_check(!endpoint_terminal_capabilities($p,$foreignCap,1)['user']['tty_supported'],'TTY projection cannot borrow another signed-in actor pairing');
$pairState=$p->query("SELECT state FROM desktop_interactive_sessions WHERE session_id='".$peer."'")->fetchColumn();
$p->prepare("UPDATE desktop_interactive_sessions SET state='revoked' WHERE session_id=?")->execute([$peer]);
dx_check(!endpoint_terminal_capabilities($p,$capScope,1)['user']['tty_supported'],'revoked pairing cannot project a still-fresh TTY marker');
$p->prepare('UPDATE desktop_interactive_sessions SET state=? WHERE session_id=?')->execute([$pairState,$peer]);
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
dx_check(endpoint_terminal_tty_observed($p,1,$peer)===null&&(int)$p->query("SELECT COUNT(*) FROM endpoint_shell_presence WHERE session_id='".$marker."'")->fetchColumn()===0,'explicit native downgrade deletes capability while ordinary presence remains');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
dx_check(endpoint_terminal_tty_observed($p,1,$peer)===null,'missing legacy TTY capability clears any previous marker and keeps ordinary presence');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$ttyInput=$terminalInput();$ttyInput['command']['tty']=true;$ttyPrepared=$shellSvc('terminal_queue',$ttyInput);$ttyPaid=0;
$p->prepare('DELETE FROM endpoint_shell_presence WHERE session_id=?')->execute([$marker]);
try{$review($ttyInput,static function()use(&$ttyPaid):array{$ttyPaid++;return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Synthetic']];});dx_check(false,'unsupported prepared TTY reached review');}
catch(DesktopRefused $error){dx_check($error->reason==='terminal_tty_unsupported'&&$ttyPaid===0,'prepared TTY capability is rechecked before paid review');}
$shellSvc('terminal_cancel',$terminalIdentity($ttyInput));
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$ttyInput=$terminalInput();$ttyInput['command']['tty']=true;$ttyPrepared=$shellSvc('terminal_queue',$ttyInput);$review($ttyInput);
$ttyClaim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$p->prepare('DELETE FROM endpoint_shell_presence WHERE session_id=?')->execute([$marker]);
try{$shellNative('terminal_start',['action_id'=>$ttyPrepared['action_id'],'fingerprint'=>$ttyClaim['terminal']['fingerprint'],'approved'=>false]);dx_check(false,'unsupported claimed TTY started');}
catch(DesktopRefused $error){dx_check($error->reason==='terminal_tty_unsupported','current dispatch rechecks TTY capability without altering its approved payload');}
$shellSvc('terminal_cancel',$terminalIdentity($ttyInput));
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$ttyInput=$terminalInput();$ttyInput['command']['tty']=true;$ttyPrepared=$shellSvc('terminal_queue',$ttyInput);$review($ttyInput);
$ttyClaim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>true]);
$ttyCommand=['action_id'=>$ttyPrepared['action_id'],'fingerprint'=>$ttyClaim['terminal']['fingerprint']];
$ttyAutomatic=$shellSvc('shell_preferences',[])['automatic_diagnostics'];
dx_check($shellSvc('shell_preferences',['automatic_diagnostics'=>false])['automatic_diagnostics']===false&&tenant_bound()===1,'real preference write retains only its revalidated tenant and reads the committed ask mode');
$p->prepare('UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 16 SECOND WHERE session_id IN (?,?)')->execute([$peer,$marker]);
dx_check(dx_denied(fn()=>$shellNative('terminal_start',$ttyCommand+['approved'=>false,'tty_supported'=>true]))&&endpoint_terminal_tty_observed($p,1,$peer)===null,'fresh capability cannot bypass current human approval or refresh an unapproved claim');
foreach([[],['tty_supported'=>false],['tty_supported'=>'true']] as $unsupported){
    dx_check(dx_denied(fn()=>$shellNative('terminal_start',$ttyCommand+['approved'=>true]+$unsupported)),'missing, false or untyped start capability never admits a TTY');
}
dx_check(dx_denied(fn()=>$system('terminal_start',$ttyCommand+['approved'=>false,'tty_supported'=>true])),'wrong context cannot refresh another native peer capability');
$p->prepare("UPDATE desktop_interactive_sessions SET state='revoked' WHERE session_id=?")->execute([$peer]);
$revokedClaim=static function()use($p,$ttyPrepared):array{$q=$p->prepare('SELECT * FROM endpoint_shell_actions WHERE action_id=?');$q->execute([$ttyPrepared['action_id']]);return $q->fetch();};
$claimBeforeRevoked=$revokedClaim();$revokedRefused=false;
try{
    try{$shellNative('terminal_start',$ttyCommand+['approved'=>false,'tty_supported'=>true]);}
    catch(DesktopRefused $error){$revokedRefused=$error->reason==='unauthorized'&&$error->status===401;}
    dx_check($revokedRefused&&$claimBeforeRevoked['state']==='claimed'&&$claimBeforeRevoked['terminal_dispatched_at']===null
        &&$revokedClaim()===$claimBeforeRevoked&&endpoint_terminal_tty_observed($p,1,$peer)===null,
        'revoked native credential is rejected before dispatch without changing the claim or refreshing TTY capability');
}finally{$p->prepare('UPDATE desktop_interactive_sessions SET state=? WHERE session_id=?')->execute([$pairState,$peer]);}
$ttyExpiry=$p->query("SELECT expires_at FROM endpoint_shell_actions WHERE action_id='".$ttyPrepared['action_id']."'")->fetchColumn();
$p->prepare('UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE action_id=?')->execute([$ttyPrepared['action_id']]);
dx_check(dx_denied(fn()=>$shellNative('terminal_start',$ttyCommand+['approved'=>false,'tty_supported'=>true]))&&endpoint_terminal_tty_observed($p,1,$peer)===null,'fresh capability cannot resurrect an expired native grant');
$p->prepare('UPDATE endpoint_shell_actions SET expires_at=? WHERE action_id=?')->execute([$ttyExpiry,$ttyPrepared['action_id']]);
dx_check($shellNative('terminal_start',$ttyCommand+['approved'=>true,'tty_supported'=>true])['state']==='running'&&endpoint_terminal_tty_observed($p,1,$peer)!==null,'authenticated current capability permits an exact human-approved start after idle observation expiry');
$p->prepare('UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 16 SECOND WHERE session_id IN (?,?)')->execute([$peer,$marker]);
$ttyProgress=$ttyCommand+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>16000,'truncated'=>false];
dx_check($shellNative('terminal_progress',$ttyCommand+['progress'=>$ttyProgress])['state']==='running','idle capability expiry does not revoke a started TTY with current authenticated authority');
$ttyProgress['sequence']=2;$ttyProgress['state']='completed';$ttyProgress['exit_code']=0;
dx_check($shellNative('terminal_progress',$ttyCommand+['progress'=>$ttyProgress])['state']==='completed','started TTY settles with actual exit evidence after its idle marker expires');
dx_check($shellSvc('shell_preferences',['automatic_diagnostics'=>$ttyAutomatic])['automatic_diagnostics']===$ttyAutomatic&&tenant_bound()===1,'real preference restoration keeps its verified tenant and previous value');
echo "PASS $checks cumulative database assertions through TTY capability and preference persistence\n";
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);$identity=$terminalIdentity($i,$prepared['action_id']);
dx_check($prepared['state']==='review_pending','prepare cannot execute before independent review');
dx_check($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['state']==='idle','native poll cannot claim pending review');
dx_check(!isset($shellNative('shell_poll',['policy_version'=>1])['shell']),'legacy peer cannot consume a v2 action');
dx_check((int)$p->query("SELECT policy_version FROM endpoint_shell_presence WHERE session_id='".$pair['pairing_id']."'")->fetchColumn()===2,'legacy heartbeat never downgrades runtime presence');
$ready=$review($i);dx_check($ready['state']==='queued','ordinary reviewed command becomes available');
dx_check($system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['state']==='idle','SYSTEM cannot claim user-context command');
$claim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);$grant=$claim['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check(!$grant['approval_required']&&json_decode($grant['payload_json'],true)['execution_context']==='user','exact user command runs automatically under ordinary policy');
dx_check(!isset($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'lost claim never redelivers command');
dx_check(dx_denied(fn()=>$system('terminal_start',$command+['approved'=>false])),'other Windows context cannot start claimed action');
dx_check($shellNative('terminal_start',$command+['approved'=>false])['state']==='running','start records dispatch once');
dx_check(dx_denied(fn()=>$shellNative('terminal_start',$command+['approved'=>false])),'lost start acknowledgement cannot replay execution');
$progress=$command+['state'=>'running','sequence'=>0,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'','stderr'=>'','duration_ms'=>0,'truncated'=>false];
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='running','initial runtime exchange keeps actual execution lease');
$progress['sequence']=1;$progress['stdout']='synthetic output';
$shellNative('terminal_progress',$command+['progress'=>$progress]);
$receipt=$shellSvc('terminal_result',$identity);dx_check($receipt['progress']['stdout']==='synthetic output'&&$receipt['progress']['exit_code']===null,'origin receives running output without invented exit');
$foreign=$shellScope;$foreign['subject']='t10u13';dx_check(dx_denied(fn()=>$shellSvc('terminal_result',$identity,$foreign)),'other actor cannot read or control process');
$cancel=$shellSvc('terminal_cancel',$identity);dx_check($cancel['state']==='unknown','Stop preserves dispatched outcome as unknown');
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='unknown','Stop revokes running lease even during continued output');
$prefs=$shellSvc('terminal_preferences',[]);
dx_check($prefs['execution_guard']==='allow','missing execution preference defaults to Allow');
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$prefs['restrictions'],'execution_guard'=>'deny']);
dx_check(dx_denied(fn()=>$shellSvc('terminal_queue',$terminalInput())),'explicit Deny guards another command while its result is unknown');
$progress['sequence']=2;$progress['state']='completed';$progress['exit_code']=7;
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='completed','late actual exit may reconcile an unknown outcome');
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='completed','identical final progress is idempotent');
$changed=$progress;$changed['stdout']='changed';dx_check(dx_denied(fn()=>$shellNative('terminal_progress',$command+['progress'=>$changed])),'completed result cannot be rewritten');
// Stop during an external review releases the DB lock and prevents its late reply from resurrecting execution.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);
$late=$review($i,static function()use($shellSvc,$terminalIdentity,$i):array{
    $result=$shellSvc('terminal_cancel',$terminalIdentity($i));dx_check($result['state']==='cancelled','cancel by request key finds exact prepared action');
    return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Late provider response.']];
});
dx_check($late['state']==='cancelled'&&!isset($shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'late review cannot release cancelled command');
// Review requires exact approval, and approval cannot widen the original request.
$i=$terminalInput('system');$prepared=$shellSvc('terminal_queue',$i);
$approval=$review($i,static fn()=>['ok'=>true,'data'=>['decision'=>'approval','reason'=>'Synthetic service disruption.']]);
dx_check($approval['state']==='awaiting_approval'&&!isset($system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),'disruptive SYSTEM action waits for originating approval');
$bad=$i;$bad['approved_fingerprint']=str_repeat('0',64);dx_check(dx_denied(fn()=>$review($bad)),'wrong exact approval rejected');
$i['approved_fingerprint']=$approval['approval_fingerprint'];$ready=$review($i);
$grant=$system('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];
dx_check(!$grant['approval_required']&&json_decode($grant['payload_json'],true)['execution_context']==='system','approved SYSTEM grant binds actual execution context');
dx_check(dx_denied(fn()=>$system('terminal_start',$command+['approved'=>true])),'Session 0 cannot invent a local human approval');
$system('terminal_start',$command+['approved'=>false]);$progress=$command+['state'=>'completed','sequence'=>1,'input_sequence'=>0,'exit_code'=>0,'stdout'=>'system synthetic','stderr'=>'','duration_ms'=>1,'truncated'=>false];
$system('terminal_progress',$command+['progress'=>$progress]);
$completedCommand=$command;$completedProgress=$progress;
require __DIR__.'/endpoint_terminal_delivery_customer_mysql_cases.php';
$prefs=$shellSvc('terminal_preferences',[]);$restricted=$prefs['restrictions'];$restricted['system']=false;
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$restricted]);
dx_check(dx_denied(fn()=>$shellSvc('terminal_queue',$terminalInput('system'))),'current personal restriction blocks SYSTEM while preserving user tools');
$i=$terminalInput();$shellSvc('terminal_queue',$i);$shellSvc('terminal_cancel',$terminalIdentity($i));
dx_check(true,'user tools remain available with SYSTEM restricted');
// Prepare with an unknown/lost response stays unexecutable and has an exact cancellation receipt.
$i=$terminalInput();$shellSvc('terminal_queue',$i);
dx_check($shellSvc('terminal_result',$terminalIdentity($i))['state']==='review_pending','lost prepare is reconciled without resending');
dx_check($shellSvc('terminal_cancel',$terminalIdentity($i))['state']==='cancelled','lost prepare can be cancelled before any claim');
$audit=json_encode($p->query('SELECT * FROM desktop_interactive_events')->fetchAll());
// S0b: the fixture command is the storage catalog check; its distinctive class name must not be audited.
dx_check(!str_contains($audit,'synthetic output')&&!str_contains($audit,'Win32_LogicalDisk')&&!str_contains($audit,'synthetic general result'),'central audit retains identity/hash/outcome without raw command/output');
// Finished temporary content expires without losing receipts or admitting stale output.
$readTerminal=static function(string $id)use($p):array{$q=$p->prepare('SELECT * FROM endpoint_shell_actions WHERE action_id=?');$q->execute([$id]);return $q->fetch();};
$id=$completedCommand['action_id'];$before=$readTerminal($id);
$p->prepare('UPDATE endpoint_shell_actions SET finished_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE action_id=?')->execute([$id]);
$beforePrune=endpoint_terminal_receipt($readTerminal($id));
dx_check($beforePrune['content_expired']&&$beforePrune['progress']['stdout']==='','receipt hides expired output even before maintenance runs');
endpoint_shell_prune($p,1,100);$after=$readTerminal($id);$receipt=endpoint_terminal_receipt($after);
dx_check($receipt['content_expired']&&$receipt['progress']['stdout']===''&&$after['result_json']===null,'finished output is explicitly expired and removed');
dx_check($before['result_hash']===$after['result_hash']&&$receipt['progress']['sequence']===1&&$receipt['progress']['exit_code']===0
    &&$before['actor_scope_json']===$after['actor_scope_json'],'pruning preserves exact hash, sequence, actual exit and ownership');
dx_check($system('terminal_progress',$completedCommand+['progress'=>$completedProgress])['state']==='completed','exact final receipt stays idempotent after pruning');
dx_check($readTerminal($id)['terminal_progress_json']===$after['terminal_progress_json'],'final duplicate cannot repopulate pruned bytes');
// An unresolved Stop remains a device fence; a late actual result settles it with no restored content.
$i=$terminalInput();$prepared=$shellSvc('terminal_queue',$i);$review($i);
$grant=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$grant['fingerprint']];$identity=$terminalIdentity($i,$prepared['action_id']);
$shellNative('terminal_start',$command+['approved'=>false]);
$progress=$command+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'live synthetic output','stderr'=>'','duration_ms'=>1,'truncated'=>false];
$shellNative('terminal_progress',$command+['progress'=>$progress]);
$control=['sequence'=>1,'write_id'=>bin2hex(random_bytes(16)),'chars'=>'synthetic input','released'=>false,'request_hash'=>str_repeat('c',64),'review'=>[]];
$p->prepare('UPDATE endpoint_shell_actions SET terminal_control_json=?,finished_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE action_id=?')->execute([json_encode($control),$prepared['action_id']]);
endpoint_shell_prune($p,1,100);$active=$readTerminal($prepared['action_id']);
dx_check(json_decode($active['terminal_progress_json'],true)['stdout']==='live synthetic output'
    &&json_decode($active['terminal_control_json'],true)['chars']==='synthetic input'&&!endpoint_terminal_receipt($active)['content_expired'],'active execution and pending input remain intact');
$p->prepare('UPDATE endpoint_shell_actions SET finished_at=NULL WHERE action_id=?')->execute([$prepared['action_id']]);
$shellSvc('terminal_cancel',$identity);
$p->prepare('UPDATE endpoint_shell_actions SET finished_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE action_id=?')->execute([$prepared['action_id']]);
endpoint_shell_prune($p,1,100);$stopped=$readTerminal($prepared['action_id']);
dx_check($stopped['state']==='unknown'&&json_decode($stopped['terminal_control_json'],true)['chars']===''
    &&json_decode($stopped['terminal_control_json'],true)['write_id']===$control['write_id'],'unknown fence survives pruning with input identity intact');
$prefs=$shellSvc('terminal_preferences',[]);
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$prefs['restrictions'],'execution_guard'=>'deny']);
dx_check(dx_denied(fn()=>$shellSvc('terminal_queue',$terminalInput())),'explicit Deny still guards pruned unknown execution');
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='unknown','same running progress after Stop is reconciled by retained content hash');
$changed=$progress;$changed['stdout']='different';
dx_check(dx_denied(fn()=>$shellNative('terminal_progress',$command+['progress'=>$changed])),'same-sequence changed bytes are rejected after pruning');
$progress['sequence']=2;$progress['state']='completed';$progress['exit_code']=3;$progress['stdout']='late synthetic result';
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='completed','late actual exit can resolve pruned unknown work');
$late=$readTerminal($prepared['action_id']);$receipt=endpoint_terminal_receipt($late);
dx_check($receipt['content_expired']&&$receipt['progress']['stdout']===''&&$receipt['progress']['exit_code']===3
    &&$late['result_json']===null&&$late['finished_at']===$stopped['finished_at'],'late result preserves outcome and original content deadline without restoring bytes');
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='completed','late final hash remains replay-safe after expiry');
require __DIR__.'/endpoint_terminal_recovery_mysql_cases.php';
// Ordinary native JSON delivery uses its saved original-command identity for a later device Stop.
require_once __DIR__.'/sql_file.php';
mp_test_execute_sql_file($p,mp_test_migration('2026-11-04_westy_hardware_outcomes.sql'));
$p->exec("ALTER TABLE agents ADD agent_uid VARCHAR(36) DEFAULT '77777777-7777-4777-8777-777777777777'");
$p->exec('CREATE TABLE scripts(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,catalog_key VARCHAR(64),body TEXT)');
require_once $root.'/lib/script_catalog.php';$cleanup='';foreach(mp_builtin_script_catalog() as $entry)if($entry['key']==='maint_component_cleanup')$cleanup=$entry['body'];
$cleanup=str_replace("\n","\r\n",str_replace(["\r\n","\r"],"\n",$cleanup));
// S0b: these general commands need the customer's exact approval before they are ready to claim.
$approvedReview=static function(array $input)use($review):array{
    $waiting=$review($input);if($waiting['state']!=='awaiting_approval')return $waiting;
    $input['approved_fingerprint']=$waiting['approval_fingerprint'];return $review($input);
};
$i=$terminalInput();$i['command']['command']=$cleanup;$prepared=$shellSvc('terminal_queue',$i);
dx_check($approvedReview($i)['state']==='queued','S0b: the known cleanup command is approved to ready before the device Stop');
$before=$readTerminal($prepared['action_id']);$frozen=json_decode(file_get_contents(desktop_transient_directory().'/'.$before['payload_id']),true)['value'];
$mixedRequest=$terminalInput();$mixedRequest['command']['command']=preg_replace('/\r\n/',"\n",$cleanup,1);
$mixedQueued=$shellSvc('terminal_queue',$mixedRequest);
dx_check($approvedReview($mixedRequest)['state']==='queued','S0b: the mixed-newline cleanup command is approved to ready before the device Stop');
$mixedBefore=$readTerminal($mixedQueued['action_id']);
$p->prepare("INSERT INTO westy_device_cleanup_stops(tenant_id,agent_id,client_id,customer_id,agent_identity_sha256,stopped,revision,reason,authority_ref,updated_by,updated_at) VALUES(1,1,10,?,?,1,1,'Synthetic owner stopped cleanup.','synthetic-human',1,UTC_TIMESTAMP())")
    ->execute([$shellScope['customer_id'],hash('sha256','77777777-7777-4777-8777-777777777777')]);
$claim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);$after=$readTerminal($prepared['action_id']);
dx_check($claim['state']==='idle'&&!isset($claim['terminal'])&&$after['state']==='refused'&&$after['terminal_dispatched_at']===null,'actual ordinary native poll refuses known cleanup queued before device Stop without transmitting JSON');
dx_check($before['script_sha256']===$after['script_sha256']&&$before['terminal_json']===$after['terminal_json']&&json_decode($frozen['payload_json'],true)['command']===$cleanup
    &&endpoint_terminal_fingerprint($frozen['payload_json'])===json_decode($after['terminal_json'],true)['fingerprint'],'native Stop preserves exact original CRLF command and wire fingerprint history');
$claim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);$mixedAfter=$readTerminal($mixedQueued['action_id']);
dx_check($claim['state']==='idle'&&!isset($claim['terminal'])&&$mixedAfter['state']==='refused'&&$mixedAfter['terminal_json']===$mixedBefore['terminal_json'],'existing decoded native command also honors Stop for mixed newline encodings without rewriting its fingerprint');
$fresh=$terminalInput();$fresh['command']['command']=$cleanup;
dx_check(dx_denied(fn()=>$shellSvc('terminal_queue',$fresh)),'ordinary native admission also honors the same known-cleanup Stop');
$unrelated=$terminalInput();$unrelated['command']['command']='Get-Date';$allowed=$shellSvc('terminal_queue',$unrelated);$approvedReview($unrelated);
$claim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
dx_check($claim['state']==='claimed'&&json_decode($claim['terminal']['payload_json'],true)['command']==='Get-Date','device cleanup Stop permits unrelated native commands through the ordinary delivery path');
$shellSvc('terminal_cancel',$terminalIdentity($unrelated,$allowed['action_id']));
$p->exec('UPDATE westy_device_cleanup_stops SET stopped=0,revision=2 WHERE tenant_id=1 AND agent_id=1');
$allowed=$shellSvc('terminal_queue',$fresh);
dx_check($allowed['state']==='review_pending','explicit cleanup Allow restores ordinary native admission without replaying the refused task');
$shellSvc('terminal_cancel',$terminalIdentity($fresh,$allowed['action_id']));
echo "PASS $checks terminal v2 database assertions\n";
