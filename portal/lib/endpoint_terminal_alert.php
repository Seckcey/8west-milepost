<?php
/** Staff alert commands use the same v2 runtime, without a customer pairing or desktop grant. */
declare(strict_types=1);
require_once __DIR__.'/endpoint_terminal.php';
require_once __DIR__.'/westy_autonomy.php';
require_once __DIR__.'/westy_stop.php';
require_once __DIR__.'/westy_untrusted.php';

function endpoint_terminal_alert_target(PDO $pdo,array $agent):bool
{
    return endpoint_terminal_installed($pdo)&&endpoint_terminal_alert_version($agent);
}
/** The same for many computers: ask endpoint_terminal_installed() once, and this for each. */
function endpoint_terminal_alert_version(array $agent):bool
{
    // A missing/offline runtime on an upgraded device must never fall back to the
    // generic script route. A legacy device retains its existing reviewed checks.
    return version_compare((string)($agent['agent_version']??'0'),'1.26.6','>=');
}
function endpoint_terminal_alert_presence(PDO $pdo,int $agent):bool
{
    $tenant=tenant_require();$session=endpoint_terminal_presence($tenant,$agent,null);
    $seconds=endpoint_terminal_presence_seconds($tenant,$agent,$session);
    return tenant_query($pdo,"SELECT session_id FROM endpoint_shell_presence WHERE tenant_id=? AND agent_id=? AND session_id=? AND policy_version=2 AND last_seen_at>UTC_TIMESTAMP()-INTERVAL {$seconds} SECOND".($pdo->inTransaction()?' FOR UPDATE':''),
        [$tenant,$agent,$session])->fetchColumn()!==false;
}
function endpoint_terminal_alert_policy(PDO $pdo,array $session):string
{
    $client=westy_client_policy_read($pdo,$session);$row=$client['row'];
    $policy=westy_policy_read($pdo,$pdo->inTransaction());
    $item=westy_queue_item_for_session($pdo,(int)$session['id']);
    $selection=ai_resolve_selection([]);
    return hash('sha256',json_encode(['tenant'=>tenant_require(),'session'=>(int)$session['id'],
        'agent'=>(int)$session['agent_id'],'user'=>(int)$session['user_id'],'task'=>hash('sha256',$session['problem']),
        'policy'=>$policy,'permission'=>westy_autonomy_level($pdo,$session),
        'sponsor'=>westy_sponsor_active($pdo,$pdo->inTransaction()),
        'assistant'=>ai_assistant_fingerprint(ai_assistant_material(),true),
        'tenant_ai_revision'=>$selection['_tenant_ai_revision']??null,
        'queue'=>$item===null?null:westy_queue_policy_hash($pdo,$item)]
        // No row retains the exact S0 hash as well as its decisions. Stored values only: an expired
        // pause does not change this hash every second and a save always changes the revision.
        +($row===null?[]:['client_policy'=>['client_id'=>$client['client_id'],'revision'=>$row['revision'],
            'stopped_at'=>$row['stopped_at'],'updates_stopped_at'=>$row['updates_stopped_at'],
            'updates_paused_at'=>$row['updates_paused_at'],'updates_paused_until'=>$row['updates_paused_until']]]),JSON_THROW_ON_ERROR));
}
/** Review only outside transactions. The saved context is rechecked before reservation and delivery. */
function endpoint_terminal_alert_review(PDO $pdo,array $session,string $script,string $effect,array $evidence=[],?callable $provider=null,?array $stage=null,?string &$reviewerAudit=null,array $earlier=[]):array
{
    if($pdo->inTransaction())throw new LogicException('Independent review cannot hold execution locks');
    if(endpoint_shell_scrub($script)!==$script)throw new DesktopRefused('sensitive_text');
    if($stage!==null&&!endpoint_terminal_staff_stage($stage))throw new InvalidArgumentException('Invalid adaptive stage');
    $policy=endpoint_terminal_alert_policy($pdo,$session);
    $command=endpoint_terminal_command(['command'=>$script,'working_directory'=>null,'execution_context'=>'system',
        'tty'=>false,'timeout_seconds'=>$stage['timeout_seconds']??60,'effect'=>mb_strcut($effect,0,600,'UTF-8')]);
    // Choose the review contract from current server policy for these exact command bytes.
    $class=westy_autonomy_class($script,$stage);
    $level=westy_autonomy_effective($pdo,$session,$class)['level'];
    $autoRules=$level==='auto';
    $identity=westy_autonomy_identity($script,$stage);
    if($autoRules){
        $scope=ENDPOINT_TERMINAL_AUTO_SCOPE;
    }else{
        $unattended=westy_autonomy_unattended($pdo,(int)$session['id']);
        $scope=$unattended?ENDPOINT_TERMINAL_ALERT_SCOPE:ENDPOINT_TERMINAL_ATTENDED_SCOPE;
        if($unattended&&$class==='C2-updates'&&$level==='auto_notify')$scope.=ENDPOINT_TERMINAL_AUTOMATIC_UPDATES_SCOPE;
    }
    $review=endpoint_terminal_review($scope,
        $command,['staff_task'=>$session['problem'],'observations'=>$evidence,'earlier_commands'=>$earlier,
            'server_identity'=>$identity===null?null:['class'=>$identity['class'],'key'=>$identity['key']]]
            +($stage===null?[]:['server_planned_stage'=>$stage]),$provider,true,autoRules:$autoRules,reviewerAudit:$reviewerAudit);
    $review['reason']=endpoint_shell_scrub($review['reason']);
    return ['version'=>$stage===null?2:3,'tenant_id'=>tenant_require(),'session_id'=>(int)$session['id'],'agent_id'=>(int)$session['agent_id'],
        'user_id'=>(int)$session['user_id'],'script_sha256'=>hash('sha256',$script),'policy_sha256'=>$policy,'review'=>$review]
        +($stage===null?[]:['stage'=>$stage,'stage_sha256'=>endpoint_terminal_staff_stage_hash($stage)]);
}
/** null means v1; malformed/stale v2 is a refusal, never a downgrade. */
function endpoint_terminal_alert_probe(PDO $pdo,array $session,array $probe):?array
{
    if(($probe['terminal_review_json']??null)===null)return null;
    if(!is_string($probe['terminal_review_json']))throw new DesktopRefused('staff_review_changed');
    try{$saved=json_decode($probe['terminal_review_json'],true,16,JSON_THROW_ON_ERROR);}
    catch(JsonException){throw new DesktopRefused('staff_review_changed');}
    $staged=($saved['version']??null)===3;
    $keys=['version','tenant_id','session_id','agent_id','user_id','script_sha256','policy_sha256','review'];
    if($staged)$keys=array_merge($keys,['stage','stage_sha256']);
    if(!is_array($saved)||!endpoint_terminal_keys($saved,$keys)
        ||!in_array($saved['version'],[2,3],true)||$saved['tenant_id']!==tenant_require()||$saved['session_id']!==(int)$session['id']
        ||$saved['agent_id']!==(int)$session['agent_id']||$saved['user_id']!==(int)$session['user_id']
        ||!is_string($saved['script_sha256'])||!hash_equals(hash('sha256',$probe['script']),$saved['script_sha256'])
        ||!is_string($saved['policy_sha256'])||!hash_equals(endpoint_terminal_alert_policy($pdo,$session),$saved['policy_sha256'])
        ||!endpoint_terminal_review_shape($saved['review'],true)||!is_string($saved['review']['reason'])
        ||!is_bool($saved['review']['review_available'])||!is_string($saved['review']['review_sha256'])
        ||!preg_match('/\A[a-f0-9]{64}\z/D',$saved['review']['review_sha256']))throw new DesktopRefused('staff_review_changed');
    if($staged&&(!endpoint_terminal_staff_stage($saved['stage'])||!is_string($saved['stage_sha256'])
        ||!hash_equals(endpoint_terminal_staff_stage_hash($saved['stage']),$saved['stage_sha256'])))throw new DesktopRefused('staff_review_changed');
    if($staged){
        $device=$pdo->prepare('SELECT agent_version FROM agents WHERE id=? AND tenant_id=? AND is_archived=0');
        $device->execute([$session['agent_id'],tenant_require()]);$version=$device->fetchColumn();
        if($version===false||version_compare((string)$version,'1.26.9','<'))throw new DesktopRefused('companion_update_required');
    }
    $policy=westy_policy_read($pdo,$pdo->inTransaction());
    if($policy===null||!endpoint_terminal_allowed($policy['capabilities'],endpoint_terminal_restriction_defaults(),'system')
        ||$saved['review']['decision']==='refuse')throw new DesktopRefused('tool_restriction');
    return $saved;
}
function endpoint_terminal_alert_install_window(PDO $pdo,array $session,array $probe,?array $saved): void
{
    if (($saved['stage']['name']??null)!=='install_updates' || $probe['decision']!=='auto') return;
    require_once __DIR__.'/westy_adaptive.php';
    if (westy_autonomy_unattended($pdo,(int)$session['id']) && !westy_adaptive_install_window($pdo,(int)$session['agent_id'],time()))
        throw new DesktopRefused('outside_window');
}

function endpoint_terminal_alert_automatic(PDO $pdo,int $sid,int $probeId,string $script):bool
{
    try{
        $session=westy_diag_session_get($pdo,tenant_require(),$sid);
        $q=tenant_prepare($pdo,'SELECT p.* FROM westy_diag_probes p JOIN westy_diag_sessions s ON s.id=p.session_id
            WHERE s.tenant_id=? AND p.id=? AND p.session_id=?'.($pdo->inTransaction()&&$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql'?' FOR UPDATE':''));
        $q->execute([tenant_require(),$probeId,$sid]);$probe=$q->fetch(PDO::FETCH_ASSOC);
        if(!$session||!$probe||$probe['decision']!=='auto'||!hash_equals(hash('sha256',$script),hash('sha256',$probe['script']))
            ||!hash_equals((string)$probe['script_sha256'],hash('sha256',$script)))return false;
        $device=$pdo->prepare('SELECT * FROM agents WHERE id=? AND tenant_id=? AND is_archived=0');
        $device->execute([$session['agent_id'],tenant_require()]);$agent=$device->fetch(PDO::FETCH_ASSOC);
        if(!$agent)return false;
        $saved=endpoint_terminal_alert_probe($pdo,$session,$probe);
        $terminal=$saved!==null||endpoint_terminal_alert_target($pdo,$agent);
        return westy_autonomy_gate($pdo,$session,$script,$saved,$terminal)==='run';
    }catch(PDOException $e){if(westy_stop_retryable_database_error($e))throw $e;return false;}catch(Throwable){return false;}
}
/** Inside the original reservation transaction, after the original probe/job link exists. */
function endpoint_terminal_alert_reserve(PDO $pdo,int $agent,int $job,string $script,array $context):bool
{
    require_once __DIR__.'/ai_staff.php';
    return ai_staff_defer_role_lock($pdo,static fn()=>ai_staff_job_scope($pdo,(int)$context['session_id'],static function()use($pdo,$agent,$job,$script,$context):bool{
        $reserved=endpoint_terminal_alert_reserve_scoped($pdo,$agent,$job,$script,$context);
        ai_staff_reservation_fence($pdo,(int)$context['session_id']);
        return $reserved;
    }));
}

function endpoint_terminal_alert_reserve_scoped(PDO $pdo,int $agent,int $job,string $script,array $context):bool
{
    $q=tenant_prepare($pdo,'SELECT p.* FROM westy_diag_probes p JOIN westy_diag_sessions s ON s.id=p.session_id
        WHERE s.tenant_id=? AND p.id=? AND p.session_id=? FOR UPDATE');
    $q->execute([tenant_require(),$context['probe_id'],$context['session_id']]);$probe=$q->fetch(PDO::FETCH_ASSOC);
    $staff=westy_diag_session_get($pdo,tenant_require(),(int)$context['session_id']);
    if(!$probe||!$staff||(int)$staff['agent_id']!==$agent||(int)$probe['job_id']!==$job||!hash_equals(hash('sha256',$script),hash('sha256',$probe['script'])))throw new DesktopRefused('staff_authority_changed');
    if(westy_stop_fence($pdo,$staff)!==null)throw new DesktopRefused('westy_stopped');
    // Exact human approval cannot override a client's Off, Stop updates or Pause updates.
    if(!westy_autonomy_probe_enabled($pdo,$staff,$probe))throw new DesktopRefused('client_action_off');
    if(!in_array($probe['decision'],['auto','approved'],true)||($probe['decision']==='auto'&&!endpoint_terminal_alert_automatic($pdo,(int)$staff['id'],(int)$probe['id'],$script)))throw new DesktopRefused('approval_required');
    // Only an already approved legacy proposal may retain its original route on an upgraded device.
    if(($probe['terminal_review_json']??null)===null)return false;
    if(!endpoint_terminal_installed($pdo)||!endpoint_terminal_alert_presence($pdo,$agent))throw new DesktopRefused('terminal_offline');
    $saved=endpoint_terminal_alert_probe($pdo,$staff,$probe);
    if(($saved['stage']['name']??null)==='install_updates'){
        endpoint_terminal_alert_install_window($pdo,$staff,$probe,$saved);
        require_once __DIR__.'/westy_adaptive.php';
        if(westy_adaptive_active_update($pdo,$agent,$job)!==null)throw new WestyAdaptiveUpdateBusy('A Windows update is already queued or running.');
    }
    $r=tenant_query($pdo,'SELECT * FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',[tenant_require(),$agent,$job])->fetch(PDO::FETCH_ASSOC);
    if(!$r||$r['owner_kind']!=='westy'||(int)$r['session_id']!==(int)$staff['id']||(int)$r['subject_id']!==(int)$probe['id']||!hash_equals($r['script_sha256'],hash('sha256',$script)))throw new DesktopRefused('staff_authority_changed');
    $scope=['subject'=>'staff:'.$staff['user_id'],'tenant_id'=>tenant_require(),'user_id'=>(int)$staff['user_id']];
    $run=substr(hash('sha256','staff-session:'.$staff['id']),0,32);
    $row=['action_id'=>bin2hex(random_bytes(16)),'tenant_id'=>tenant_require(),'client_id'=>(int)$r['client_id'],'agent_id'=>$agent,
        'session_id'=>substr(hash('sha256','terminal-service:'.tenant_require().':'.$agent),0,32),'subject'=>$scope['subject'],
        'actor_scope_json'=>json_encode($scope,JSON_THROW_ON_ERROR),'conversation_id'=>$run,'run_id'=>$run,'origin_channel'=>'alert',
        'request_key'=>substr(hash('sha256','staff-probe:'.$probe['id']),0,32),'request_hash'=>hash('sha256',$job.':'.$r['generation'].':'.$r['script_sha256']),
        'script_sha256'=>$r['script_sha256'],'mode'=>'script','effect'=>mb_strcut($probe['explanation'],0,600,'UTF-8'),'state'=>'queued',
        'job_id'=>$job,'execution_generation'=>$r['generation'],'staff_session_id'=>$staff['id'],'staff_user_id'=>$staff['user_id'],
        'created_at'=>gmdate('Y-m-d H:i:s'),'expires_at'=>gmdate('Y-m-d H:i:s',min(time()+180,strtotime($r['expires_at'].' UTC')))];
    $command=['command'=>$script,'working_directory'=>null,'execution_context'=>'system','tty'=>false,'timeout_seconds'=>$saved['stage']['timeout_seconds']??60,'effect'=>$row['effect']];
    $row=endpoint_terminal_insert($pdo,$row,$command,$saved['review']+['phase'=>'ready'],'staff');
    if($probe['decision']==='approved'){
        $row['approval_fingerprint']=endpoint_terminal_metadata($row)['fingerprint'];
        tenant_query($pdo,'UPDATE endpoint_shell_actions SET approval_fingerprint=? WHERE tenant_id=? AND action_id=?',[$row['approval_fingerprint'],tenant_require(),$row['action_id']]);
        endpoint_shell_event($pdo,$row,'terminal_staff_approved',['script_sha256'=>$row['script_sha256'],'fingerprint'=>$row['approval_fingerprint']]);
    }
    tenant_query($pdo,'UPDATE repair_executions SET owner_token=? WHERE tenant_id=? AND generation=? AND delivered_at IS NULL AND refused_at IS NULL',
        ['native:'.bin2hex(random_bytes(28)).'0',tenant_require(),$r['generation']]);
    endpoint_shell_event($pdo,$row,'shell_alert_routed',['route'=>'system','runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
    return true;
}
