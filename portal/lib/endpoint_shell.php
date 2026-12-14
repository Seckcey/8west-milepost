<?php
/** General shell transport over the existing companion identity and signed service channel. */
declare(strict_types=1);
require_once __DIR__.'/desktop_sessions.php';
require_once __DIR__.'/endpoint_shell_policy.php';
require_once __DIR__.'/endpoint_execution_preferences.php';

function endpoint_shell_installed(PDO $pdo): bool
{
    // No cached false/true: a partial migration must fail closed.
    $count=0;
    foreach([
        static fn()=>tenant_query($pdo,'SELECT tenant_id FROM endpoint_shell_presence WHERE tenant_id=? LIMIT 0',[tenant_require()]),
        static fn()=>tenant_query($pdo,'SELECT tenant_id FROM endpoint_shell_actions WHERE tenant_id=? LIMIT 0',[tenant_require()]),
        static fn()=>tenant_query($pdo,'SELECT tenant_id FROM endpoint_shell_preferences WHERE tenant_id=? LIMIT 0',[tenant_require()]),
    ] as $probe){
        try{$probe();$count++;}
        catch(PDOException $e){if(($e->errorInfo[1]??null)!==1146)throw $e;}
    }
    if($count!==0&&$count!==3)throw new DesktopRefused('shell_unavailable',503);
    return $count===3;
}
function endpoint_shell_preference(PDO $pdo,array $binding,array $scope): bool
{
    $q=tenant_query($pdo,'SELECT automatic_diagnostics FROM endpoint_shell_preferences WHERE tenant_id=? AND client_id=? AND subject=?',
        [$binding['tenant_id'],$binding['client_id'],$scope['subject']]);
    $value=$q->fetchColumn();return $value===false||(int)$value===1;
}
function endpoint_shell_event(PDO $pdo,array $row,string $event,array $details=[]): void
{
    // Use the same Milepost ledger as interactive desktop work; no script/output in audit.
    $row['task_id']=$row['run_id'];$row['actor_scope_json']=$row['actor_scope_json']??'{}';
    if(!empty($row['job_id']))$details+=['job_id'=>(int)$row['job_id'],'generation'=>(string)$row['execution_generation'],
        'staff_session_id'=>(int)$row['staff_session_id'],'staff_user_id'=>(int)$row['staff_user_id'],'participant_subject'=>$row['subject']];
    desktop_event($pdo,$row,$event,$details,$row['action_id']);
}
function endpoint_shell_receipt(array $row): array
{
    return ['action_id'=>$row['action_id'],'request_key'=>$row['request_key'],'run_id'=>$row['run_id'],
        'state'=>$row['state'],'mode'=>$row['mode'],'effect'=>$row['effect'],'script_sha256'=>$row['script_sha256'],
        'created_at'=>$row['created_at'],'finished_at'=>$row['finished_at'],
        'result'=>$row['result_json']===null?null:json_decode($row['result_json'],true,16,JSON_THROW_ON_ERROR),
        'retry_allowed'=>false];
}
function endpoint_shell_expire(PDO $pdo,array $row): array
{
    if(is_string($row['terminal_json']??null)&&!empty($row['job_id'])){
        require_once __DIR__.'/endpoint_terminal_policy.php';
        if(endpoint_terminal_pending_start_expired($row,time()))
            return endpoint_shell_terminate($pdo,$row,'cancelled','terminal_start_unacknowledged',['outcome'=>'not started']);
    }
    if(in_array($row['state'],['queued','claimed','running'],true)&&strtotime($row['expires_at'].' UTC')<=time()){
        $state=$row['state']==='running'?'unknown':'cancelled';
        $row=endpoint_shell_terminate($pdo,$row,$state,'shell_expired');
    }
    return $row;
}
function endpoint_shell_terminate(PDO $pdo,array $row,string $state,string $event,array $details=[]):array
{
    if(!in_array($state,['cancelled','refused','unknown'],true))throw new LogicException('Invalid shell termination');
    if(!empty($row['job_id'])){
        require_once __DIR__.'/endpoint_shell_alert.php';
        endpoint_shell_alert_settle($pdo,array_replace($row,['state'=>$state]),null,$event==='terminal_start_unacknowledged');
    }
    tenant_query($pdo,'UPDATE endpoint_shell_actions SET state=?,finished_at=UTC_TIMESTAMP(),payload_id=NULL WHERE tenant_id=? AND action_id=?',[$state,$row['tenant_id'],$row['action_id']]);
    try{desktop_transient_forget($row['payload_id']);}catch(Throwable){}
    $row['state']=$state;$row['finished_at']=gmdate('Y-m-d H:i:s');$row['payload_id']=null;
    endpoint_shell_event($pdo,$row,$event,['state'=>$state]+$details);return $row;
}
/** The optional customer guard never changes history or grants account/device access. */
function endpoint_shell_assert_idle(PDO $pdo,int $agentId,?string $except=null,?array $independent=null): void
{
    if(endpoint_execution_guard_allows($pdo,$independent))return;
    if(!endpoint_shell_installed($pdo))return;
    $q=tenant_query($pdo,"SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=? AND state IN ('queued','claimed','running','unknown') ORDER BY created_at FOR UPDATE",[tenant_require(),$agentId]);
    foreach($q->fetchAll(PDO::FETCH_ASSOC) as $row){
        if($row['action_id']===$except)continue;
        $row=endpoint_shell_expire($pdo,$row);
        if ($row['state']==='unknown' && $row['mode']==='script') {
            require_once __DIR__.'/repair_execution.php';
            require_once __DIR__.'/execution_review.php';
            if (endpoint_shell_closed_by_admin($pdo,$agentId,$row['action_id'])) continue;
            if (($row['origin_channel']??null)==='alert' && repair_execution_native_ended($pdo,$agentId,$row['action_id'])) continue;
        }
        if(in_array($row['state'],['queued','claimed','running'],true)||($row['state']==='unknown'&&$row['mode']==='script'))
            throw new DesktopRefused('execution_unresolved');
    }
}
function endpoint_shell_policy(PDO $pdo,array $row,bool $start=false): void
{
    if(!westy_policy_allows($pdo,'diagnostics')||($row['mode']==='script'&&!westy_policy_allows($pdo,'low_risk_actions')))
        throw new DesktopRefused('capability_disabled',403);
    // Personal ask mode narrows automatic diagnostics without enabling any mutation.
    $scope=json_decode($row['actor_scope_json'],true,16,JSON_THROW_ON_ERROR);
    if($start&&$row['mode']==='inspect'&&(!westy_policy_allows($pdo,'automatic_diagnostics')
        ||!endpoint_shell_preference($pdo,$row,$scope))&&$row['approval_fingerprint']===null)
        throw new DesktopRefused('approval_required');
}
function endpoint_shell_authority(PDO $pdo,array $row,array $session,bool $start=false): void
{
    if($row['session_id']!==$session['session_id']||(int)$row['agent_id']!==(int)$session['agent_id']
        ||(int)$row['client_id']!==(int)$session['client_id']||$row['actor_scope_json']!==$session['actor_scope_json'])
        throw new DesktopRefused('actor_unavailable',403);
    desktop_authority($pdo,$session,false,false);endpoint_shell_policy($pdo,$row,$start);
    if(!empty($row['job_id'])){
        require_once __DIR__.'/endpoint_shell_alert.php';endpoint_shell_alert_authority($pdo,$row);
    }
}
function endpoint_shell_service(PDO $pdo,array $scope,array $binding,string $action,array $input): array
{
    if(!endpoint_shell_installed($pdo))throw new DesktopRefused('shell_unavailable',503);
    if(!in_array($scope['role'],MP_CP_OPERATE_ROLES,true))throw new DesktopRefused('read_only',403);
    if($action==='shell_preferences'){
        if(!desktop_keys($input,[])&&!desktop_keys($input,['automatic_diagnostics']))throw new DesktopRefused('invalid_request',400);
        if($input!==[]){
            if(!is_bool($input['automatic_diagnostics']))throw new DesktopRefused('invalid_request',400);
            desktop_transaction($pdo,static function()use($pdo,$scope,$binding,$input):void{
                $current=mp_cp_binding($pdo,mp_cp_config(cfg('customer_portal',[])),desktop_scope($scope),true);
                if($current['tenant_id']!==$binding['tenant_id']||$current['client_id']!==$binding['client_id'])throw new DesktopRefused('actor_unavailable');
                tenant_bind($binding['tenant_id']); // Identity revalidation ends its own tenant scope.
                tenant_query($pdo,'INSERT INTO endpoint_shell_preferences(tenant_id,client_id,subject,automatic_diagnostics,updated_at) VALUES(?,?,?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE automatic_diagnostics=VALUES(automatic_diagnostics),updated_at=UTC_TIMESTAMP()',
                    [$binding['tenant_id'],$binding['client_id'],$scope['subject'],(int)$input['automatic_diagnostics']]);
                mp_cp_audit($pdo,$binding,'diagnostic_preference',$input['automatic_diagnostics']?'automatic':'ask');
            });
        }
        return ['automatic_diagnostics'=>endpoint_shell_preference($pdo,$binding,$scope)];
    }
    $common=['run_id','request_key','conversation_id','origin_channel'];
    $keys=match($action){'shell_queue'=>[...$common,'device_reference','mode','plan','script','effect','session_id'],
        'shell_result','shell_cancel'=>$common,default=>throw new DesktopRefused('unsupported_action',400)};
    if(!desktop_keys($input,$keys)||!desktop_id($input['run_id'])||!desktop_id($input['request_key'])
        ||!desktop_id($input['conversation_id'])||!in_array($input['origin_channel'],['portal','companion'],true))throw new DesktopRefused('invalid_request',400);
    return desktop_transaction($pdo,static function()use($pdo,$scope,$binding,$action,$input):array{
        // Resolve request identity with an unlocked read. Lock order is tenant -> agent -> session -> action.
        $old=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND client_id=? AND subject=? AND run_id=? AND request_key=?',
            [$binding['tenant_id'],$binding['client_id'],$scope['subject'],$input['run_id'],$input['request_key']])->fetch(PDO::FETCH_ASSOC);
        if($old){
            $agent=desktop_agent($pdo,$binding['tenant_id'],(int)$old['agent_id']);
            if((int)$agent['client_id']!==$binding['client_id']||!desktop_actor_matches(json_decode($old['actor_scope_json'],true),$scope)
                ||$old['conversation_id']!==$input['conversation_id']||$old['origin_channel']!==$input['origin_channel'])throw new DesktopRefused('actor_unavailable',403);
            $old=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND action_id=? FOR UPDATE',[$binding['tenant_id'],$old['action_id']])->fetch(PDO::FETCH_ASSOC);
            if($action==='shell_queue'&&!hash_equals($old['request_hash'],hash('sha256',json_encode($input,JSON_THROW_ON_ERROR))))throw new DesktopRefused('request_changed');
            $old=endpoint_shell_expire($pdo,$old);
            if($action==='shell_cancel'&&in_array($old['state'],['queued','claimed','running'],true)){
                $old=endpoint_shell_terminate($pdo,$old,$old['state']==='running'?'unknown':'cancelled','shell_cancelled');
            }
            return endpoint_shell_receipt($old);
        }
        if($action!=='shell_queue')throw new DesktopRefused('action_unavailable',404);
        if(!desktop_text($input['effect'],600)||!in_array($input['mode'],['inspect','script'],true)
            ||($input['session_id']!==null&&!desktop_id($input['session_id'])))throw new DesktopRefused('invalid_request',400);
        try{
            if($input['mode']==='inspect'){
                if($input['script']!==null)throw new InvalidArgumentException();
                $script=endpoint_shell_compile(endpoint_shell_plan($input['plan']));
            }else{
                if($input['plan']!==null||!desktop_text($input['script'],6000))throw new InvalidArgumentException();
                $script=$input['script'];
            }
        }catch(InvalidArgumentException){throw new DesktopRefused('invalid_pipeline',400);}
        if(endpoint_shell_scrub($script)!==$script||endpoint_shell_scrub($input['effect'])!==$input['effect'])throw new DesktopRefused('sensitive_text',400);
        $agent=mp_co_agent($pdo,$binding+$scope,$input['device_reference'],mp_cp_config(cfg('customer_portal',[]))['secret']);
        desktop_agent($pdo,$binding['tenant_id'],(int)$agent['id']);
        $q=tenant_query($pdo,"SELECT s.* FROM desktop_interactive_sessions s JOIN endpoint_shell_presence p ON p.tenant_id=s.tenant_id AND p.session_id=s.session_id AND p.agent_id=s.agent_id
            WHERE s.tenant_id=? AND s.client_id=? AND s.agent_id=? AND (s.state IN ('paired','stopped') OR (s.state='active' AND s.conversation_id=? AND s.origin_channel=? AND s.task_expires_at>UTC_TIMESTAMP())) AND s.expires_at>UTC_TIMESTAMP() AND p.policy_version>=? AND p.last_seen_at>UTC_TIMESTAMP()-INTERVAL 15 SECOND".($input['session_id']===null?'':' AND s.session_id=?').' FOR UPDATE',
            array_merge([$binding['tenant_id'],$binding['client_id'],$agent['id'],$input['conversation_id'],$input['origin_channel'],ENDPOINT_SHELL_POLICY],$input['session_id']===null?[]:[$input['session_id']]));
        $sessions=array_values(array_filter($q->fetchAll(PDO::FETCH_ASSOC),static fn(array $s):bool=>desktop_actor_matches(json_decode($s['actor_scope_json'],true),$scope)));
        if(count($sessions)!==1)throw new DesktopRefused(count($sessions)>1?'companion_ambiguous':'companion_offline');
        $session=$sessions[0];desktop_authority($pdo,$session,false,false);
        endpoint_shell_desktop_idle($pdo,$session);
        endpoint_shell_assert_idle($pdo,(int)$agent['id'],null,$session);
        // A background job and a companion mutation cannot acquire independent device claims.
        repair_execution_assert_idle($pdo,(int)$agent['id'],false,null,null,$session);
        if($input['mode']==='script')desktop_execution_clear($pdo,$session,['kind'=>'type']);
        $count=tenant_query($pdo,'SELECT COUNT(*) FROM endpoint_shell_actions WHERE tenant_id=? AND subject=? AND run_id=?',[$binding['tenant_id'],$scope['subject'],$input['run_id']]);
        if((int)$count->fetchColumn()>=20)throw new DesktopRefused('step_limit');
        $row=['action_id'=>bin2hex(random_bytes(16)),'tenant_id'=>$binding['tenant_id'],'client_id'=>$binding['client_id'],'agent_id'=>(int)$agent['id'],
            'session_id'=>$session['session_id'],'subject'=>$scope['subject'],'actor_scope_json'=>$session['actor_scope_json'],
            'conversation_id'=>$input['conversation_id'],'run_id'=>$input['run_id'],'origin_channel'=>$input['origin_channel'],
            'request_key'=>$input['request_key'],'request_hash'=>hash('sha256',json_encode($input,JSON_THROW_ON_ERROR)),
            'script_sha256'=>hash('sha256',$script),'mode'=>$input['mode'],'effect'=>$input['effect'],'state'=>'queued',
            'created_at'=>gmdate('Y-m-d H:i:s'),'expires_at'=>gmdate('Y-m-d H:i:s',min(time()+180,strtotime($session['expires_at'].' UTC'))),
            'result_json'=>null,'finished_at'=>null,'approval_fingerprint'=>null];
        endpoint_shell_policy($pdo,$row);
        $payload=['policy_version'=>ENDPOINT_SHELL_POLICY,'action_id'=>$row['action_id'],'run_id'=>$row['run_id'],'session_id'=>$row['session_id'],
            'script'=>$script,'plan'=>$input['plan'],'mode'=>$row['mode'],'effect'=>$row['effect'],'fingerprint'=>$row['script_sha256'],
            'timeout_seconds'=>30,'output_limit'=>ENDPOINT_SHELL_LIMIT,'expires_at'=>strtotime($row['expires_at'].' UTC'),
            'approval_required'=>$row['mode']==='script'||!westy_policy_allows($pdo,'automatic_diagnostics')||!endpoint_shell_preference($pdo,$binding,$scope)];
        $row['payload_id']=desktop_transient_put($payload);
        require_once __DIR__.'/ai_staff.php';
        ai_staff_insert($pdo,'INSERT INTO endpoint_shell_actions(action_id,tenant_id,client_id,agent_id,session_id,subject,actor_scope_json,
            conversation_id,run_id,origin_channel,request_key,request_hash,script_sha256,mode,effect,state,
            created_at,expires_at,result_json,finished_at,approval_fingerprint,payload_id)
            VALUES(:action_id,:tenant_id,:client_id,:agent_id,:session_id,:subject,:actor_scope_json,
            :conversation_id,:run_id,:origin_channel,:request_key,:request_hash,:script_sha256,:mode,:effect,:state,
            :created_at,:expires_at,:result_json,:finished_at,:approval_fingerprint,:payload_id)',$row);
        endpoint_shell_event($pdo,$row,'shell_queued',['mode'=>$row['mode'],'script_sha256'=>$row['script_sha256'],'policy'=>ENDPOINT_SHELL_POLICY]);
        return endpoint_shell_receipt($row);
    });
}

/** Called under native transaction, after pairing/agent checks, before any screen gate. */
function endpoint_shell_native(PDO $pdo,array $session,string $op,array $data): array
{
    require_once __DIR__.'/ai_staff.php';
    return ai_staff_defer_role_lock($pdo,static function()use($pdo,$session,$op,$data):array{
        $reply=endpoint_shell_native_scoped($pdo,$session,$op,$data);
        if(isset($reply['shell']['action_id'])&&ai_staff_installed($pdo)){
            $row=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND action_id=? AND agent_id=?',
                [tenant_require(),$reply['shell']['action_id'],$session['agent_id']])->fetch(PDO::FETCH_ASSOC);
            if($row&&!empty($row['job_id'])){
                $r=tenant_query($pdo,'SELECT * FROM repair_executions WHERE tenant_id=? AND job_id=? AND agent_id=?',
                    [tenant_require(),$row['job_id'],$row['agent_id']])->fetch(PDO::FETCH_ASSOC);
                if(!$r||ai_staff_claim_check($pdo,$r)!==null)throw new DesktopRefused('staff_authority_changed');
            }
        }
        return $reply;
    });
}

function endpoint_shell_native_scoped(PDO $pdo,array $session,string $op,array $data): array
{
    if(!endpoint_shell_installed($pdo))return ['ok'=>true,'state'=>'unsupported'];
    if($op==='shell_pause'){
        if(!desktop_keys($data,[]))throw new DesktopRefused('invalid_request',400);
        tenant_query($pdo,'DELETE FROM endpoint_shell_presence WHERE tenant_id=? AND session_id=?',[$session['tenant_id'],$session['session_id']]);
        $q=tenant_query($pdo,"SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND session_id=? AND state IN ('queued','claimed','running') FOR UPDATE",[$session['tenant_id'],$session['session_id']]);
        foreach($q->fetchAll(PDO::FETCH_ASSOC) as $row)endpoint_shell_terminate($pdo,$row,$row['state']==='running'?'unknown':'cancelled','shell_stopped');
        return ['ok'=>true,'state'=>'stopped'];
    }
    if($op==='shell_poll'){
        require_once __DIR__.'/endpoint_terminal.php';
        $terminalInstalled=endpoint_terminal_installed($pdo);
        $clock=array_key_exists('clock_version',$data);
        if(!desktop_keys($data,$clock?['policy_version','clock_version']:['policy_version'])||$data['policy_version']!==ENDPOINT_SHELL_POLICY
            ||($clock&&$data['clock_version']!==1))throw new DesktopRefused('invalid_request',400);
        if($session['state']==='pairing')return ['ok'=>true,'state'=>'pairing'];
        // A viewer's chat-only Companion still polls; answer idle after the sign-in checks instead of
        // a read_only refusal on every poll, and never advertise it as able to run anything.
        if(desktop_session_chat_only($session)){desktop_authority($pdo,$session,false,null);return ['ok'=>true,'state'=>'idle'];}
        desktop_authority($pdo,$session,false,false);
        tenant_query($pdo,'INSERT INTO endpoint_shell_presence(session_id,tenant_id,agent_id,policy_version,last_seen_at) VALUES(?,?,?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE policy_version=GREATEST(policy_version,VALUES(policy_version)),last_seen_at=UTC_TIMESTAMP()',[$session['session_id'],$session['tenant_id'],$session['agent_id'],ENDPOINT_SHELL_POLICY]);
        $q=tenant_query($pdo,"SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND session_id=? AND state IN ('queued','claimed','running')"
            .($terminalInstalled?' AND terminal_json IS NULL':'').' ORDER BY created_at,action_id LIMIT 1 FOR UPDATE',[$session['tenant_id'],$session['session_id']]);
        $row=$q->fetch(PDO::FETCH_ASSOC);if(!$row)return ['ok'=>true,'state'=>'idle'];$row=endpoint_shell_expire($pdo,$row);
        if($row['state']!=='queued')return ['ok'=>true,'state'=>'idle']; // No redelivery after claim, even if HTTP response was lost.
        try{endpoint_shell_authority($pdo,$row,$session);}
        catch(DesktopRefused|CustomerPortalRefused){endpoint_shell_terminate($pdo,$row,'refused','shell_authority_lost');return ['ok'=>true,'state'=>'idle'];}
        try{$payload=desktop_transient_take($row['payload_id']);}
        catch(Throwable){
            // Consumption or expiry is final. Commit a refusal instead of rolling back
            // to a queued command whose only payload has already disappeared.
            endpoint_shell_terminate($pdo,$row,'refused','shell_payload_unavailable');
            return ['ok'=>true,'state'=>'idle'];
        }
        if($row['mode']==='inspect'){
            try{
                $script=endpoint_shell_compile($payload['plan']??[]);
                $matches=$script===($payload['script']??null)&&hash_equals($row['script_sha256'],hash('sha256',$script));
            }catch(Throwable){$matches=false;}
            if(!$matches){
                endpoint_shell_terminate($pdo,$row,'refused','shell_policy_changed');
                return ['ok'=>true,'state'=>'idle'];
            }
        }
        tenant_query($pdo,"UPDATE endpoint_shell_actions SET state='claimed',claimed_at=UTC_TIMESTAMP(),payload_id=NULL WHERE tenant_id=? AND action_id=?",[$row['tenant_id'],$row['action_id']]);
        endpoint_shell_event($pdo,$row,'shell_claimed');
        $reply=['ok'=>true,'state'=>'claimed','shell'=>$payload];
        // Round upward so sub-millisecond quantization cannot lengthen authority.
        // Old companions receive the exact old response shape until they opt in.
        if($clock)$reply['shell_clock']=['version'=>1,'server_unix_ms'=>(int)ceil(microtime(true)*1000)];
        return $reply;
    }
    $expected=$op==='shell_finish'?['action_id','fingerprint','result']:($op==='shell_start'?['action_id','fingerprint','approved']:
        ($op==='shell_refuse'?['action_id','fingerprint','reason']:['action_id','fingerprint']));
    if(!desktop_keys($data,$expected)||!desktop_id($data['action_id'])||!is_string($data['fingerprint']))throw new DesktopRefused('invalid_request',400);
    $row=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND session_id=? AND action_id=? FOR UPDATE',[$session['tenant_id'],$session['session_id'],$data['action_id']])->fetch(PDO::FETCH_ASSOC);
    if(!$row||($row['terminal_json']??null)!==null||!hash_equals($row['script_sha256'],$data['fingerprint']))throw new DesktopRefused('action_unavailable');
    if($op==='shell_refuse'){
        if(!in_array($data['reason'],['native_invalid_wire','native_clock_invalid','native_deadline_expired','native_invalid_command'],true))
            throw new DesktopRefused('invalid_request',400);
        // A refusal proves only this exact delivered-but-unstarted command.
        // It cannot rewrite a running/unknown/completed/cancelled outcome.
        if($row['state']!=='claimed'||$row['started_at']!==null)return ['ok'=>true,'state'=>$row['state']];
        $reply=endpoint_shell_finish($pdo,$row,['state'=>'refused','stdout'=>'','stderr'=>$data['reason'],'exit_code'=>null,'duration_ms'=>0,'truncated'=>false]);
        endpoint_shell_event($pdo,$row,'shell_validation_refused',['reason'=>$data['reason']]);
        return $reply;
    }
    if($op==='shell_finish')return endpoint_shell_finish($pdo,$row,$data['result']);
    if($op==='shell_stop'){
        if(in_array($row['state'],['queued','claimed','running'],true)){
            $state=$row['state']==='running'?'unknown':'cancelled';
            endpoint_shell_terminate($pdo,$row,$state,'shell_stopped');
        }
        return ['ok'=>true,'state'=>'stopped'];
    }
    $row=endpoint_shell_expire($pdo,$row);
    if($op==='shell_lease'&&!in_array($row['state'],['claimed','running'],true))return ['ok'=>true,'state'=>$row['state']];
    if($op==='shell_lease'){
        try{endpoint_shell_authority($pdo,$row,$session);}
        catch(DesktopRefused|CustomerPortalRefused){$row=endpoint_shell_terminate($pdo,$row,$row['state']==='running'?'unknown':'refused','shell_authority_lost');}
    }else endpoint_shell_authority($pdo,$row,$session);
    if($op==='shell_lease')return ['ok'=>true,'state'=>$row['state']];
    if($op!=='shell_start'||!is_bool($data['approved'])||$row['state']!=='claimed')throw new DesktopRefused('action_unavailable');
    $requires=$row['mode']==='script'||!westy_policy_allows($pdo,'automatic_diagnostics')||!endpoint_shell_preference($pdo,$row,json_decode($row['actor_scope_json'],true));
    if($requires&&!$data['approved'])throw new DesktopRefused('approval_required');
    if($data['approved']){
        $row['approval_fingerprint']=$row['script_sha256'];
        endpoint_shell_event($pdo,$row,'shell_local_approval',['fingerprint'=>$row['script_sha256']]);
    }
    endpoint_shell_authority($pdo,$row,$session,true);
    endpoint_shell_desktop_idle($pdo,$session);
    // Exclude this exact command while holding the same agent lock as background dispatch.
    $customer=empty($row['job_id'])?$session:null;
    if(!empty($row['job_id'])){
        try{repair_execution_staff_session_idle($pdo,(int)$row['agent_id'],(int)$row['staff_session_id'],(int)$row['job_id'],$row['action_id']);}
        catch(RepairExecutionStaffRefused){throw new DesktopRefused('execution_unresolved');}
    }else{
        endpoint_shell_assert_idle($pdo,(int)$row['agent_id'],$row['action_id'],$customer);
        repair_execution_assert_idle($pdo,(int)$row['agent_id'],false,$row['action_id'],null,$customer);
    }
    if(!empty($row['job_id']))endpoint_shell_alert_start($pdo,$row);
    if($row['mode']==='script')desktop_execution_clear($pdo,$session,['kind'=>'type'],null,$row['action_id']);
    tenant_query($pdo,'UPDATE desktop_interactive_sessions SET last_observation_json=NULL WHERE tenant_id=? AND session_id=?',[$row['tenant_id'],$row['session_id']]);
    tenant_query($pdo,"UPDATE endpoint_shell_actions SET state='running',started_at=UTC_TIMESTAMP(),approval_fingerprint=? WHERE tenant_id=? AND action_id=? AND state='claimed'",[$row['approval_fingerprint'],$row['tenant_id'],$row['action_id']]);
    endpoint_shell_event($pdo,$row,'shell_started',['mode'=>$row['mode']]);
    return ['ok'=>true,'state'=>'running'];
}
function endpoint_shell_desktop_idle(PDO $pdo,array $session):void
{
    if(endpoint_execution_guard_allows($pdo,$session))return;
    if($session['observation_request_id']!==null)throw new DesktopRefused('observation_busy');
    $q=tenant_query($pdo,"SELECT action_id FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND state IN ('queued','claimed','unknown') LIMIT 1 FOR UPDATE",[$session['tenant_id'],$session['session_id']]);
    if($q->fetchColumn()!==false)throw new DesktopRefused('execution_unresolved');
}
function endpoint_shell_finish(PDO $pdo,array $row,mixed $result): array
{
    if(!is_array($result)||!desktop_keys($result,['state','stdout','stderr','exit_code','duration_ms','truncated'])
        ||!in_array($result['state'],['completed','refused','unknown'],true)||!is_string($result['stdout'])||!is_string($result['stderr'])
        ||strlen($result['stdout'])>ENDPOINT_SHELL_LIMIT||strlen($result['stderr'])>ENDPOINT_SHELL_LIMIT
        ||($result['exit_code']!==null&&!is_int($result['exit_code']))||!is_int($result['duration_ms'])||$result['duration_ms']<0||$result['duration_ms']>180000
        ||!is_bool($result['truncated'])||($result['state']==='completed'&&$result['exit_code']===null))throw new DesktopRefused('invalid_result',400);
    $result['stdout']=endpoint_shell_scrub($result['stdout']);$result['stderr']=endpoint_shell_scrub($result['stderr']);
    $wire=json_encode($result,JSON_THROW_ON_ERROR);$hash=hash('sha256',$wire);
    if($row['result_hash']!==null){
        if(!hash_equals($row['result_hash'],$hash))throw new DesktopRefused('result_already_recorded');
        return ['ok'=>true,'state'=>$row['state']];
    }
    require_once __DIR__.'/repair_recipes.php';
    $typed=westy_update_service_output($row['script_sha256'],$result['stdout']);
    if ($typed!==null) {
        $result['stdout']=$typed;
        $result['stderr']=westy_update_service_output($row['script_sha256'],'',$result['stderr']);
        $wire=json_encode($result,JSON_THROW_ON_ERROR);
    }
    // A queue Stop holds unknown work for review even if cancellation has not reached this device.
    require_once __DIR__.'/westy_stop.php';
    $stopped=westy_stop_native_marked($pdo,$row);
    if($stopped){
        if(in_array($row['state'],['queued','claimed','running'],true))
            $row=endpoint_shell_terminate($pdo,$row,$row['state']==='running'?'unknown':'cancelled','shell_westy_stopped');
    }
    if(!in_array($row['state'],['claimed','running','unknown','cancelled'],true)
        ||($result['state']==='completed'&&$row['started_at']===null))throw new DesktopRefused('invalid_result');
    $state=$stopped?$row['state']:($row['state']==='cancelled'?'cancelled':($row['started_at']!==null&&$result['state']!=='completed'?'unknown':$result['state']));
    if(!$stopped&&!empty($row['job_id'])){
        require_once __DIR__.'/endpoint_shell_alert.php';endpoint_shell_alert_settle($pdo,array_replace($row,['state'=>$state]),$result);
    }
    tenant_query($pdo,'UPDATE endpoint_shell_actions SET state=?,result_json=?,result_hash=?,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=?',[$state,$wire,$hash,$row['tenant_id'],$row['action_id']]);
    endpoint_shell_event($pdo,$row,'shell_result',['state'=>$state,'exit_code'=>$result['exit_code'],'duration_ms'=>$result['duration_ms'],'truncated'=>$result['truncated'],'output_sha256'=>hash('sha256',$result['stdout']."\n".$result['stderr'])]);
    return ['ok'=>true,'state'=>$state];
}

/** The existing desktop maintenance schedule also bounds shell content and presence. */
function endpoint_shell_prune(PDO $pdo,int $tenant,int $limit):void
{
    if(tenant_require()!==$tenant||$limit<1||$limit>100)throw new DesktopRefused('tenant_mismatch');
    if(!endpoint_shell_installed($pdo))return;
    require_once __DIR__.'/endpoint_terminal.php';
    $terminal=endpoint_terminal_installed($pdo);
    $claimed=$terminal?" OR (state='claimed' AND job_id IS NOT NULL AND origin_channel='alert' AND claimed_at<=UTC_TIMESTAMP()-INTERVAL 20 SECOND
        AND terminal_dispatched_at IS NULL AND terminal_progress_json IS NULL AND JSON_UNQUOTE(JSON_EXTRACT(terminal_json,'$.authority_kind'))='staff'
        AND JSON_UNQUOTE(JSON_EXTRACT(terminal_json,'$.execution_context'))='system')":'';
    $rows=tenant_query($pdo,"SELECT action_id,agent_id FROM endpoint_shell_actions WHERE tenant_id=? AND state IN ('queued','claimed','running')
        AND (expires_at<=UTC_TIMESTAMP()".$claimed.") ORDER BY expires_at,action_id LIMIT ".$limit,[$tenant])->fetchAll(PDO::FETCH_ASSOC);
    foreach($rows as $candidate)desktop_transaction($pdo,static function()use($pdo,$tenant,$candidate):void{
        // Cleanup grants no authority and also works for archived/reassigned devices.
        $q=$pdo->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');$q->execute([$tenant,$candidate['agent_id']]);$q->fetchColumn();
        $row=tenant_query($pdo,'SELECT * FROM endpoint_shell_actions WHERE tenant_id=? AND action_id=? FOR UPDATE',[$tenant,$candidate['action_id']])->fetch(PDO::FETCH_ASSOC);
        if($row)endpoint_shell_expire($pdo,$row);
    });
    tenant_query($pdo,'UPDATE endpoint_shell_actions SET result_json=NULL WHERE tenant_id=? AND finished_at<UTC_TIMESTAMP()-INTERVAL 1 DAY AND result_json IS NOT NULL ORDER BY finished_at LIMIT '.$limit,[$tenant]);
    if($terminal){
        // Keep receipt sequence/exit/ownership evidence and unknown-device fences,
        // while applying the same one-day content lifetime to v2 output and stdin.
        tenant_query($pdo,"UPDATE endpoint_shell_actions SET
            terminal_json=JSON_SET(terminal_json,'$.content_expired',CAST('true' AS JSON)),
            terminal_progress_json=IF(terminal_progress_json IS NULL,NULL,JSON_SET(terminal_progress_json,'$.stdout','','$.stderr','')),
            terminal_control_json=IF(terminal_control_json IS NULL,NULL,JSON_SET(terminal_control_json,'$.chars',''))
            WHERE tenant_id=? AND finished_at<UTC_TIMESTAMP()-INTERVAL 1 DAY AND terminal_json IS NOT NULL
            AND state IN ('completed','refused','cancelled','unknown')
            AND (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(terminal_json,'$.content_expired')),'false')<>'true'
                OR COALESCE(JSON_UNQUOTE(JSON_EXTRACT(terminal_progress_json,'$.stdout')),'')<>''
                OR COALESCE(JSON_UNQUOTE(JSON_EXTRACT(terminal_progress_json,'$.stderr')),'')<>''
                OR COALESCE(JSON_UNQUOTE(JSON_EXTRACT(terminal_control_json,'$.chars')),'')<>'') ORDER BY finished_at LIMIT ".$limit,[$tenant]);
    }
    // An unknown mutation remains a device fence. Retention never silently releases it.
    tenant_query($pdo,"DELETE FROM endpoint_shell_actions WHERE tenant_id=? AND finished_at<UTC_TIMESTAMP()-INTERVAL 90 DAY AND state IN ('completed','refused','cancelled') ORDER BY finished_at LIMIT ".$limit,[$tenant]);
    tenant_query($pdo,'DELETE FROM endpoint_shell_presence WHERE tenant_id=? AND last_seen_at<UTC_TIMESTAMP()-INTERVAL 1 DAY ORDER BY last_seen_at LIMIT '.$limit,[$tenant]);
}
