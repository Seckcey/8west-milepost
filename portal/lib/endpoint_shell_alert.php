<?php
/** A native participant executes one existing staff-owned job, never a second workflow. */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';
require_once __DIR__.'/endpoint_shell.php';

function endpoint_shell_alert_for_job(PDO $pdo,int $agent,int $job,bool $lock=false):?array
{
    if(!endpoint_shell_installed($pdo))return null;
    $row=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=? AND job_id=?'.($lock?' FOR UPDATE':''),[tenant_require(),$agent,$job])->fetch(PDO::FETCH_ASSOC);
    return $row?:null;
}

/** Called inside job reservation, before either route has received a payload. */
function endpoint_shell_alert_reserve(PDO $pdo,int $agent,int $job,string $script,array $context):void
{
    script_runs_assert_legacy_job($pdo, $job, $agent);
    if(($context['kind']??null)!=='westy'||empty($context['probe_id'])||empty($context['session_id'])||!endpoint_shell_installed($pdo))return;
    require_once __DIR__.'/endpoint_terminal_alert.php';
    if(endpoint_terminal_alert_reserve($pdo,$agent,$job,$script,$context))return;
    $plan=endpoint_shell_script_plan($script);
    // Exact approved arbitrary scripts retain the existing staff service route.
    if($plan===null)return;
    if(!$pdo->inTransaction())throw new LogicException('Native routing requires the job reservation transaction');
    $q=tenant_query($pdo,"SELECT s.* FROM desktop_interactive_sessions s JOIN endpoint_shell_presence p ON p.tenant_id=s.tenant_id AND p.session_id=s.session_id AND p.agent_id=s.agent_id
        WHERE s.tenant_id=? AND s.agent_id=? AND s.state IN ('paired','stopped') AND s.expires_at>UTC_TIMESTAMP()
        AND p.policy_version=? AND p.last_seen_at>UTC_TIMESTAMP()-INTERVAL 15 SECOND FOR UPDATE",[tenant_require(),$agent,ENDPOINT_SHELL_POLICY]);
    $sessions=$q->fetchAll(PDO::FETCH_ASSOC);
    // No first-user choice on a shared workstation. Background remains the existing route.
    if(count($sessions)!==1)return;
    $session=$sessions[0];
    try{desktop_authority($pdo,$session,false,false);endpoint_shell_desktop_idle($pdo,$session);}
    catch(DesktopRefused|CustomerPortalRefused){return;}
    $r=tenant_query($pdo,'SELECT * FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',[tenant_require(),$agent,$job])->fetch(PDO::FETCH_ASSOC);
    $staff=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=? FOR UPDATE',[tenant_require(),$context['session_id']])->fetch(PDO::FETCH_ASSOC);
    if(!$r||!$staff||$r['owner_kind']!=='westy'||(int)$r['session_id']!==(int)$staff['id']
        ||(int)$r['subject_id']!==(int)$context['probe_id']||!hash_equals($r['script_sha256'],hash('sha256',$script)))throw new DesktopRefused('staff_authority_changed');
    $scope=json_decode($session['actor_scope_json'],true,16,JSON_THROW_ON_ERROR);
    $row=['action_id'=>bin2hex(random_bytes(16)),'tenant_id'=>tenant_require(),'client_id'=>(int)$session['client_id'],'agent_id'=>$agent,
        'session_id'=>$session['session_id'],'subject'=>$scope['subject'],'actor_scope_json'=>$session['actor_scope_json'],
        'conversation_id'=>substr(hash('sha256','staff-session:'.$staff['id']),0,32),'run_id'=>substr(hash('sha256','staff-session:'.$staff['id']),0,32),
        'origin_channel'=>'alert','request_key'=>substr(hash('sha256','staff-probe:'.$context['probe_id']),0,32),
        'request_hash'=>hash('sha256',$job.':'.$r['generation'].':'.$r['script_sha256']),'script_sha256'=>$r['script_sha256'],
        'mode'=>'inspect','effect'=>'Run a read-only computer check for your support team.','state'=>'queued',
        'job_id'=>$job,'execution_generation'=>$r['generation'],'staff_session_id'=>$staff['id'],'staff_user_id'=>$staff['user_id'],
        'created_at'=>gmdate('Y-m-d H:i:s'),'expires_at'=>gmdate('Y-m-d H:i:s',min(time()+180,strtotime($session['expires_at'].' UTC'))),
        'result_json'=>null,'finished_at'=>null,'approval_fingerprint'=>null];
    $payload=['policy_version'=>ENDPOINT_SHELL_POLICY,'action_id'=>$row['action_id'],'run_id'=>$row['run_id'],'session_id'=>$row['session_id'],
        'script'=>$script,'plan'=>$plan,'mode'=>'inspect','effect'=>$row['effect'],'fingerprint'=>$row['script_sha256'],
        'timeout_seconds'=>30,'output_limit'=>ENDPOINT_SHELL_LIMIT,'expires_at'=>strtotime($row['expires_at'].' UTC'),
        'approval_required'=>!westy_policy_allows($pdo,'automatic_diagnostics')||!endpoint_shell_preference($pdo,$row,$scope)];
    // Volatile storage availability is decided BEFORE the native route is committed.
    try{$row['payload_id']=desktop_transient_put($payload);}
    catch(DesktopRefused){return;}
    require_once __DIR__.'/ai_staff.php';
    ai_staff_insert($pdo,'INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
        conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,
        job_id,execution_generation,staff_session_id,staff_user_id,created_at,expires_at,result_json,finished_at,approval_fingerprint,payload_id)
        VALUES(:action_id,:tenant_id,:client_id,:agent_id,:session_id,:subject,:actor_scope_json,
        :conversation_id,:run_id,:origin_channel,:request_key,:request_hash,:script_sha256,:mode,:effect,:state,
        :job_id,:execution_generation,:staff_session_id,:staff_user_id,:created_at,:expires_at,:result_json,:finished_at,:approval_fingerprint,:payload_id)',$row);
    // The core execution fence remembers the route even if the optional shell
    // tables become unavailable. This is still a random, opaque 64-byte owner
    // token, minted before commit; neither endpoint can supply or change it.
    tenant_query($pdo,'UPDATE repair_executions SET owner_token=? WHERE tenant_id=? AND generation=? AND delivered_at IS NULL AND refused_at IS NULL',
        ['native:'.substr(bin2hex(random_bytes(29)),0,57),$row['tenant_id'],$r['generation']]);
    endpoint_shell_event($pdo,$row,'shell_alert_routed',['route'=>'companion']);
}

/** Immutable job/generation/issuer binding, also used for late evidence after authority is lost. */
function endpoint_shell_alert_binding(PDO $pdo,array $row):array
{
    script_runs_assert_legacy_job($pdo, (int)$row['job_id'], (int)$row['agent_id']);
    $r=tenant_query($pdo,'SELECT * FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',[$row['tenant_id'],$row['agent_id'],$row['job_id']])->fetch(PDO::FETCH_ASSOC);
    $q=$pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=? FOR UPDATE');$q->execute([$row['job_id'],$row['agent_id']]);$job=$q->fetch(PDO::FETCH_ASSOC);
    $staff=tenant_query($pdo,'SELECT * FROM westy_diag_sessions WHERE tenant_id=? AND id=? FOR UPDATE',[$row['tenant_id'],$row['staff_session_id']])->fetch(PDO::FETCH_ASSOC);
    $q=$pdo->prepare('SELECT * FROM westy_diag_probes WHERE id=? AND session_id=? AND job_id=? FOR UPDATE');
    $q->execute([$r['subject_id']??0,$row['staff_session_id'],$row['job_id']]);$probe=$q->fetch(PDO::FETCH_ASSOC);
    if(!$r||!$job||!$staff||$r['owner_kind']!=='westy'||!str_starts_with($r['owner_token'],'native:')||(string)$r['generation']!==(string)$row['execution_generation']
        ||!$probe||!hash_equals($row['request_key'],substr(hash('sha256','staff-probe:'.$probe['id']),0,32))
        ||!hash_equals($row['script_sha256'],hash('sha256',$probe['script']))
        ||(int)$r['session_id']!==(int)$row['staff_session_id']||(int)$staff['user_id']!==(int)$row['staff_user_id']
        ||(int)$r['client_id']!==(int)$row['client_id']||!hash_equals($r['script_sha256'],$row['script_sha256'])
        ||!hash_equals($row['script_sha256'],hash('sha256',$job['payload'])))throw new DesktopRefused('staff_authority_changed');
    return [$r,$job];
}

/** A missing optional ledger never reopens the route recorded by the core fence. */
function endpoint_shell_job_is_native(PDO $pdo,int $agent,int $job):bool
{
    try{$q=tenant_query($pdo,'SELECT owner_token FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',[tenant_require(),$agent,$job]);$token=$q->fetchColumn();}
    catch(PDOException $error){
        if(($error->errorInfo[1]??null)!==1146||repair_execution_enabled()||endpoint_shell_installed($pdo))throw $error;
        return false;
    }
    if(is_string($token)&&str_starts_with($token,'native:'))return true;
    return endpoint_shell_alert_for_job($pdo,$agent,$job,true)!==null;
}

/** Pass the locked job's type to the writer after checking its receipt route. */
function endpoint_shell_background_result(PDO $pdo,int $agent,int $job,callable $write,bool $viaRealtime=false):mixed
{
    script_runs_assert_legacy_job($pdo, $job, $agent);
    return desktop_transaction($pdo,static function()use($pdo,$agent,$job,$write,$viaRealtime):mixed{
        $q=$pdo->prepare('SELECT status FROM tenants WHERE id=? FOR UPDATE');$q->execute([tenant_require()]);
        if($q->fetchColumn()!=='active')throw new DesktopRefused('tenant_unavailable');
        $q=$pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');$q->execute([tenant_require(),$agent]);
        if($q->fetchColumn()===false)throw new DesktopRefused('device_unavailable');
        $q=$pdo->prepare('SELECT job_type FROM jobs WHERE agent_id=? AND id=? FOR UPDATE');$q->execute([$agent,$job]);
        $jobType=$q->fetchColumn();
        if($jobType===false)throw new DesktopRefused('job_unavailable',404);
        if($viaRealtime && $jobType==='lan_install')throw new DesktopRefused('polling_result_required',409);
        if($viaRealtime && $jobType==='bitdefender_install')throw new DesktopRefused('polling_result_required',409);
        if($viaRealtime && $jobType==='computer_rename')throw new DesktopRefused('polling_result_required',409);
        if ($viaRealtime && in_array($jobType,['file_push','file_pull'],true)) throw new DesktopRefused('polling_result_required',409);
        if(endpoint_shell_job_is_native($pdo,$agent,$job))throw new DesktopRefused('native_receipt_required');
        require_once __DIR__.'/ai_staff.php';
        // The device's result always commits. It is first written as AI staff work (its audit row
        // stamped, the action settled) inside a savepoint. If that record cannot be written, the
        // savepoint is undone and the same result is stored with a plain, unstamped audit row.
        $result=null;
        $recorded=ai_staff_record_after($pdo,static function()use($pdo,$job,$agent,$write,$jobType,&$result):void{
            $result=ai_staff_receipt_scope($pdo,$job,$agent,static function()use($pdo,$job,$agent,$write,$jobType):mixed{
                $stored=$write($jobType);
                $q=$pdo->prepare('SELECT status,exit_code FROM jobs WHERE id=? AND agent_id=?');$q->execute([$job,$agent]);$saved=$q->fetch(PDO::FETCH_ASSOC);
                if($saved&&in_array($saved['status'],['done','error'],true)&&$saved['exit_code']!==null)ai_staff_settle_job($pdo,$job,$agent,$saved['status']);
                return $stored;
            });
        });
        return $recorded?$result:$write($jobType);
    });
}
function endpoint_shell_alert_authority(PDO $pdo,array $row):void
{
    [$r,$job]=endpoint_shell_alert_binding($pdo,$row);
    $agent=desktop_agent($pdo,(int)$row['tenant_id'],(int)$row['agent_id']);
    if($r['refused_at']!==null||!repair_execution_authorized($pdo,$r,$job,$agent))throw new DesktopRefused('staff_authority_changed');
}
function endpoint_shell_alert_start(PDO $pdo,array $row):void
{
    require_once __DIR__.'/ai_staff.php';
    ai_staff_defer_role_lock($pdo,static fn()=>ai_staff_receipt_scope($pdo,(int)$row['job_id'],(int)$row['agent_id'],static fn()=>endpoint_shell_alert_start_scoped($pdo,$row)));
}

function endpoint_shell_alert_start_scoped(PDO $pdo,array $row):void
{
    endpoint_shell_alert_authority($pdo,$row);
    if(!repair_execution_claim($pdo,(int)$row['job_id'],(int)$row['agent_id'],null,$row['action_id']))throw new DesktopRefused('staff_authority_changed');
    $q=$pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=? AND status='queued'/*script_run_legacy*/"));
    $q->execute([$row['job_id'],$row['agent_id']]);
    if($q->rowCount()!==1)throw new DesktopRefused('staff_authority_changed');
}
/** No synthetic success or reroute on Stop, offline, expiry, decline or ambiguous delivery. */
function endpoint_shell_alert_settle(PDO $pdo,array $row,?array $result=null,bool $notStarted=false):void
{
    require_once __DIR__.'/ai_staff.php';
    if(empty($row['job_id']))return;
    [$r,$job]=endpoint_shell_alert_binding($pdo,$row);
    if($result!==null&&$result['state']==='completed'&&$row['started_at']!==null){
        $q=$pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status=?,exit_code=?,output=?,finished_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=? AND status IN ('running','expired') AND exit_code IS NULL/*script_run_legacy*/"));
        $q->execute([$result['exit_code']===0?'done':'error',$result['exit_code'],$result['stdout']."\n".$result['stderr'],$row['job_id'],$row['agent_id']]);
        if($q->rowCount()!==1)throw new DesktopRefused('job_result_already_recorded');
        // The result row above is stored whatever happens to the AI record of it.
        ai_staff_record_after($pdo,static fn()=>ai_staff_settle_job($pdo,(int)$row['job_id'],(int)$row['agent_id'],$result['exit_code']===0?'done':'error'));
        return;
    }
    if($r['delivered_at']===null){
        if(!$notStarted&&$r['refused_at']===null)ai_staff_record_after($pdo,static fn()=>ai_staff_execution_event($pdo,$r,'refused',$row['state']));
        tenant_query($pdo,'UPDATE repair_executions SET refused_at=COALESCE(refused_at,UTC_TIMESTAMP()) WHERE tenant_id=? AND generation=?',[$row['tenant_id'],$row['execution_generation']]);
    }
    if($notStarted||$r['delivered_at']!==null)
        ai_staff_record_after($pdo,static fn()=>ai_staff_settle_job($pdo,(int)$row['job_id'],(int)$row['agent_id'],$notStarted?'not_started':$row['state']));
    $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=? AND status IN ('queued','running') AND exit_code IS NULL/*script_run_legacy*/"))->execute([$row['job_id'],$row['agent_id']]);
}
