<?php
declare(strict_types=1);
require_once __DIR__.'/desktop_sessions.php';
require_once __DIR__.'/desktop_control_v2.php';
require_once __DIR__.'/desktop_cua.php';
require_once __DIR__.'/desktop_hold.php';

function desktop_actor_matches(array $stored,array $current): bool
{
    foreach(['provider_slug','customer_id','identity_tenant_slug','subject','session_version','role'] as $field)
        if(($stored[$field]??null)!==($current[$field]??null))return false;
    return mp_ca_json($stored)===mp_ca_json($current);
}
/** An unused, unexpired pairing of the same provider tenant that belongs to another company. */
function desktop_pairing_other_company(PDO $pdo,string $id,int $tenant,int $client): bool
{
    if(!desktop_id($id))return false;
    $q=tenant_prepare($pdo,"SELECT 1 FROM desktop_interactive_sessions WHERE session_id=? AND tenant_id=? AND client_id<>?
        AND state='pairing' AND expires_at>UTC_TIMESTAMP() LIMIT 1");
    $q->execute([$id,$tenant,$client]);return $q->fetchColumn()!==false;
}
function desktop_projection(array $row,?PDO $pdo=null,?array $verifiedBinding=null): array
{
    $result=['session_id'=>$row['session_id'],'device_name'=>$row['device_name'],'task_id'=>$row['task_id'],'conversation_id'=>$row['conversation_id'],
        'origin_channel'=>$row['origin_channel'],'state'=>$row['state'],
        'connected'=>strtotime($row['last_native_at'].' UTC')>time()-15,
        'expires_at'=>strtotime($row['expires_at'].' UTC')];
    // Bind/state pass the current customer binding only after actor, ownership and
    // employee device grants were re-proved. Stop and other callers keep their
    // existing behavior without projecting a selection hint from stored authority.
    if($verifiedBinding!==null)$result['device_reference']=mp_cp_device_reference(
        (int)$row['agent_id'],$verifiedBinding,mp_cp_config(cfg('customer_portal',[]))['secret']);
    if(desktop_control_v2($row))$result['control_version']=2;
    $engine=$pdo===null?null:desktop_cua_version($pdo,$row);
    if($engine!==null){
        $result['desktop_engine']=MP_CUA_CONTRACT;
        // What this server, and this pairing's Companion, can do beyond the first Cua contract:
        // wait for a receipt inside the request (unless the operator turned holds off), and
        // read the screen right after an action.
        $result['desktop_features']=array_values(array_filter([desktop_hold_slots()>0?'cua_wait':null,
            $engine===MP_CUA_CONTRACT_V2?'cua_observe':null]));
    }
    if($pdo!==null&&$row['state']==='stopped'){
        $event=tenant_query($pdo,"SELECT details_json FROM desktop_interactive_events WHERE tenant_id=? AND session_id=? AND task_id=? AND event='stopped' ORDER BY id DESC LIMIT 1",
            [$row['tenant_id'],$row['session_id'],$row['task_id']])->fetchColumn();
        $reason=is_string($event)?(json_decode($event,true)['reason']??null):null;
        if(in_array($reason,['user_took_over','native_stop','origin_stop','task_expired','desktop_locked','connection_lost','companion_closed','session_unavailable','chat_unavailable','consent_declined','action_expired'],true))$result['stop_reason']=$reason;
    }
    return $result;
}
function desktop_service_once(PDO $pdo,array $request,?callable $reviewProvider=null): array
{
    if(!desktop_keys($request,['action','scope','input'])||!is_string($request['action'])||!is_array($request['scope'])
        ||!is_array($request['input']))throw new DesktopRefused('invalid_request',400);
    $scope=desktop_scope($request['scope']);$config=mp_cp_config(cfg('customer_portal',[]));
    $binding=mp_cp_binding($pdo,$config,$scope);tenant_bind($binding['tenant_id']);
    $action=$request['action'];$input=$request['input'];
    // A viewer may sign in to Westy Companion and chat, never act on the computer. Every computer
    // action is refused here, before any review, queue or lock work. terminal_* and shell_* go on to
    // their own services, whose role checks refuse a viewer every run and every preference change.
    if(!in_array($scope['role'],MP_CP_OPERATE_ROLES,true)&&!str_starts_with($action,'terminal_')&&!str_starts_with($action,'shell_')
        &&!in_array($action,['preview','bind','state','renew','stop','sign_out'],true))throw new DesktopRefused('read_only',403);
    if(in_array($action,['control_start','control_activate','control_result','control_cancel'],true))return desktop_control_task($pdo,$scope,$binding,$action,$input);
    if(str_starts_with($action,'terminal_')){
        require_once __DIR__.'/endpoint_terminal_service.php';
        return endpoint_terminal_service($pdo,$scope,$binding,$action,$input);
    }
    if(str_starts_with($action,'shell_')){
        require_once __DIR__.'/endpoint_shell.php';
        return endpoint_shell_service($pdo,$scope,$binding,$action,$input);
    }
    $keys=match($action){
        'preview','bind','state','sign_out'=>['session_id'],
        'renew'=>['session_id','issued_at','authority_expires_at','authority_key'],
        'start','start_auto'=>['session_id','request_key','conversation_id','origin_channel','intent','display_name','allowed_origins'],
        'observe','windows'=>['session_id','task_id','request_key'],
        'select'=>['session_id','task_id','request_key','inventory_id','window','process_id'],
        'launch'=>['session_id','task_id','request_key','inventory_id','application','arguments'],
        'action'=>['session_id','task_id','request_key','action'],
        // observe is optional: the read to run right after the action, or null for none.
        'cua'=>['session_id','task_id','request_key','method','params_json',...(array_key_exists('observe',$input)?['observe']:[])],
        'cua_result'=>['session_id','task_id','action_id'],
        'result'=>['session_id','task_id','action_id'],
        'observation'=>['session_id','task_id','request_key'],
        'stop'=>['session_id','task_id'],
        default=>throw new DesktopRefused('unsupported_action',400),
    };
    if(!desktop_keys($input,$keys))throw new DesktopRefused('invalid_request',400);
    $review=match($action){
        'action'=>desktop_control_review($pdo,$scope,$binding,$input,$reviewProvider),
        'launch'=>desktop_control_launch_review($pdo,$scope,$binding,$input,$reviewProvider),
        default=>null,
    };
    return desktop_transaction($pdo,static function()use($pdo,$scope,$binding,$action,$input,$config,$review):array{
        // Service and native requests lock tenant -> agent -> session -> action.
        try{$unlocked=desktop_session($pdo,(string)$input['session_id'],$binding['tenant_id'],$binding['client_id'],false);}
        catch(DesktopRefused $missing){
            // Same provider, another company's computer: say so plainly. The other company is never
            // named, and a pairing under another provider stays indistinguishable from a missing one.
            if(in_array($action,['bind','preview'],true)&&$missing->reason==='session_unavailable'
                &&desktop_pairing_other_company($pdo,(string)$input['session_id'],$binding['tenant_id'],$binding['client_id']))
                throw new DesktopRefused('wrong_company',403);
            throw $missing;
        }
        $deviceAgent=desktop_agent($pdo,$binding['tenant_id'],(int)$unlocked['agent_id'],true,true);
        // A Mac pairing is chat-only: Safeharbor may bind, read, renew, stop or sign it out, never start work.
        if(mp_agent_platform($deviceAgent)==='macos'&&!in_array($action,['preview','bind','state','renew','stop','sign_out'],true))
            throw new DesktopRefused('unsupported_platform',409);
        $session=desktop_session($pdo,$unlocked['session_id'],$binding['tenant_id'],$binding['client_id']);
        // Only the sign-in exchange gets a seat. The shared projection also reaches the page.
        if($action==='preview'||$action==='bind'){
            $seat=desktop_seat($session,$deviceAgent);
            $seatFields=$seat===null?[]:['seat'=>$seat];
        }
        if($action==='preview'){
            // What the sign-in page shows before the person approves: which computer this pairing is on.
            // Only someone who could bind it learns that, and nothing about it changes.
            desktop_authority($pdo,array_replace($session,['actor_scope_json'=>json_encode($scope,JSON_THROW_ON_ERROR)]),false,null);
            if($session['state']!=='pairing'){
                $old=json_decode((string)$session['actor_scope_json'],true);
                if(!is_array($old)||!desktop_actor_matches($old,$scope))throw new DesktopRefused('pairing_already_used',403);
            }
            return ['session_id'=>$session['session_id'],'device_name'=>(string)$session['device_name'],'state'=>$session['state'],
                'expires_at'=>strtotime($session['expires_at'].' UTC')]+$seatFields;
        }
        if($action==='bind'){
            // Pairing also checks the current actor, customer assignment and policy
            // inside the transaction before attaching identity to native authority.
            desktop_authority($pdo,array_replace($session,['actor_scope_json'=>json_encode($scope,JSON_THROW_ON_ERROR)]),false,null);
            if(!in_array($scope['role'],MP_CP_ROLES,true))throw new DesktopRefused('read_only',403);
            if(strtotime($session['expires_at'].' UTC')<=time())throw new DesktopRefused('session_expired',403);
            if($session['state']!=='pairing'){
                $old=json_decode((string)$session['actor_scope_json'],true);
                if(!is_array($old)||!desktop_actor_matches($old,$scope))throw new DesktopRefused('pairing_already_used',403);
                return desktop_projection($session,$pdo,$binding)+$seatFields;
            }
            tenant_prepare($pdo,"UPDATE desktop_interactive_sessions SET actor_scope_json=?,state='paired' WHERE tenant_id=? AND session_id=? AND state='pairing'")
                ->execute([json_encode($scope,JSON_THROW_ON_ERROR),$binding['tenant_id'],$session['session_id']]);
            $session['actor_scope_json']=json_encode($scope,JSON_THROW_ON_ERROR);$session['state']='paired';
            desktop_event($pdo,$session,'paired');return desktop_projection($session,$pdo,$binding)+$seatFields;
        }
        $stored=json_decode((string)$session['actor_scope_json'],true);
        if(!is_array($stored)||!desktop_actor_matches($stored,$scope))throw new DesktopRefused('actor_unavailable',403);
        if($action==='stop'){
            if($input['task_id']!==$session['task_id'])throw new DesktopRefused('task_changed');
            desktop_stop($pdo,$session,'origin_stop');
            if(!in_array($session['state'],['revoked','expired'],true))$session['state']='stopped';
            return desktop_projection($session,$pdo);
        }
        // The person signed out of this Companion window, so the computer stops working for them now, not when the
        // lease runs out. The native capability stops resolving, and signing in again needs a new pairing.
        if($action==='sign_out'){
            if(!in_array($session['state'],['revoked','expired'],true)){
                desktop_stop($pdo,$session,'signed_out');
                tenant_prepare($pdo,"UPDATE desktop_interactive_sessions SET state='revoked' WHERE tenant_id=? AND session_id=?")
                    ->execute([$binding['tenant_id'],$session['session_id']]);
                desktop_event($pdo,$session,'signed_out');
                $session['state']='revoked';
            }
            return desktop_projection($session,$pdo);
        }
        // Queueing a Cua call and reading its result are steps of a running task: they rest on
        // one full proof for a few seconds. The sign-in and customer link of this request were
        // already read above, as on every request. Everything else proves in full every time.
        $recent=$session['state']==='active'&&in_array($action,['cua','cua_result'],true);
        desktop_authority($pdo,$session,in_array($action,['action','start','start_auto','select','launch'],true),in_array($action,['state','renew'],true)?null:true,$recent);
        if($action==='renew')return desktop_connection_renew($pdo,$session,$input);
        if($action==='state')return desktop_projection($session,$pdo,$binding);
        if(in_array($action,['start','start_auto'],true))return desktop_start($pdo,$session,$input,$action==='start_auto');
        if($input['task_id']!==$session['task_id'])throw new DesktopRefused('task_changed');
        if($action==='result')return desktop_result_receipt($pdo,$session,$input);
        if($action==='cua_result')return desktop_cua_receipt($pdo,$session,$input);
        if($session['state']!=='active'
            ||strtotime((string)$session['task_expires_at'].' UTC')<=time()
            ||strtotime($session['last_native_at'].' UTC')<time()-15)throw new DesktopRefused('desktop_unavailable');
        desktop_control_authority($pdo,$session,in_array($action,['windows','select','launch'],true)?null:(json_decode((string)($session['target_json']??'null'),true)['application']??null),$action==='cua');
        if($action==='cua')return desktop_cua_queue($pdo,$session,$input);
        if($action==='select')return desktop_control_select($pdo,$session,$input);
        if($action==='launch')return desktop_control_launch($pdo,$session,$input,$review);
        if(in_array($action,['observe','windows'],true)){
            require_once __DIR__.'/endpoint_shell.php';
            endpoint_shell_assert_idle($pdo,(int)$session['agent_id'],null,$session);
            if($action==='windows'&&!desktop_control_v2($session))throw new DesktopRefused('desktop_upgrade_required');
            if($action==='observe'&&$session['target_json']===null)throw new DesktopRefused('select_window_first');
            if(!desktop_id($input['request_key']))throw new DesktopRefused('invalid_request',400);
            if($session['observation_request_id']!==null && strtotime((string)$session['observation_expires_at'].' UTC')<=time()){
                desktop_transient_forget($session['observation_payload']);$session['observation_request_id']=null;
            }
            if($session['observation_request_id']!==null && $session['observation_request_id']!==$input['request_key'])
                throw new DesktopRefused('observation_busy');
            if($session['observation_request_id']===null){
                $oldMetadata=json_decode((string)($session['last_observation_json']??'null'),true);
                if($action==='windows')desktop_transient_forget($oldMetadata['review_payload']??null);
                tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET observation_request_id=?,observation_payload=NULL,observation_expires_at=? WHERE tenant_id=? AND session_id=?')
                    ->execute([$input['request_key'],gmdate('Y-m-d H:i:s',time()+30),$session['tenant_id'],$session['session_id']]);
                if($action==='windows')tenant_query($pdo,'UPDATE desktop_interactive_sessions SET last_observation_json=? WHERE tenant_id=? AND session_id=?',
                    [json_encode(['request_kind'=>'windows'],JSON_THROW_ON_ERROR),$session['tenant_id'],$session['session_id']]);
                // A windows request that ended without an inventory leaves only its request_kind marker
                // (real observations never carry one). Clear it so observe is not routed as windows.
                if($action==='observe'&&($oldMetadata['request_kind']??null)==='windows')tenant_query($pdo,'UPDATE desktop_interactive_sessions SET last_observation_json=NULL WHERE tenant_id=? AND session_id=?',
                    [$session['tenant_id'],$session['session_id']]);
                desktop_event($pdo,$session,'observation_requested',['request_key'=>$input['request_key']]);
            }
            return ['request_key'=>$input['request_key'],'state'=>'pending'];
        }
        if($action==='observation'){
            if(!desktop_id($input['request_key'])||$input['request_key']!==$session['observation_request_id'])throw new DesktopRefused('observation_unavailable');
            if($session['observation_payload']===null)return ['state'=>'pending'];
            if(strtotime((string)$session['observation_expires_at'].' UTC')<=time())throw new DesktopRefused('observation_expired');
            $observation=desktop_transient_take($session['observation_payload']);
            // One delivery only. Pixels are erased immediately after the provider-side
            // consumer claims them; audit never contains them.
            tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET observation_payload=NULL,observation_request_id=NULL,observation_expires_at=NULL WHERE tenant_id=? AND session_id=?')
                ->execute([$session['tenant_id'],$session['session_id']]);
            return ['state'=>'completed','observation'=>$observation];
        }
        if($action==='action')return desktop_queue_action($pdo,$session,$input,$review);
        throw new DesktopRefused('unsupported_action',400);
    });
}
/** The longest one signed request may wait for a receipt, in milliseconds. Short on purpose: a
 * waiting request keeps a PHP worker busy, and the caller asks again if the action is still running. */
const MP_DESKTOP_SERVICE_WAIT_MS = 3000;

function desktop_service_action_state(PDO $pdo,string $action): ?string
{
    $state=tenant_query($pdo,'SELECT state FROM desktop_interactive_actions WHERE tenant_id=? AND action_id=?',[tenant_require(),$action])->fetchColumn();
    return is_string($state)?$state:null;
}
/** One signed request may queue a Cua call and wait for its receipt, or wait on a receipt read,
 * so the caller does not ask again every 200 ms. The wait holds no transaction and no lock: it
 * only watches the action's state. Every answer still comes from the ordinary dispatch, which
 * proves the actor and the device again before it hands anything over. A request without wait_ms
 * is dispatched exactly as before. A wait needs a place (one per pairing, a fixed number across
 * the server); without one the request answers at once and the caller polls as it always has. */
function desktop_service_dispatch(PDO $pdo,array $request,?callable $reviewProvider=null,?callable $pause=null): array
{
    $action=$request['action']??null;$input=$request['input']??null;
    if(!in_array($action,['cua','cua_result'],true)||!is_array($input)||!array_key_exists('wait_ms',$input))
        return desktop_service_once($pdo,$request,$reviewProvider);
    if(!is_int($input['wait_ms'])||$input['wait_ms']<0||$input['wait_ms']>60000)throw new DesktopRefused('invalid_request',400);
    $deadline=microtime(true)+min($input['wait_ms'],MP_DESKTOP_SERVICE_WAIT_MS)/1000;
    unset($request['input']['wait_ms']);
    $pause??=static function(int $microseconds): void { usleep($microseconds); };
    $pending=static fn(mixed $state): bool=>in_array($state,['queued','claimed'],true);
    $result=desktop_service_once($pdo,$request);
    $id=$action==='cua'?($result['action_id']??null):$input['action_id'];
    $state=$result['state']??null;
    $place=$pending($state)&&desktop_id($id)&&microtime(true)<$deadline?desktop_hold_acquire('wait',(string)$input['session_id']):null;
    if($place!==null){
        try{
            while($pending($state)&&microtime(true)<$deadline){
                $pause(50000);
                $state=desktop_service_action_state($pdo,$id);
            }
        }finally{desktop_hold_release($place);}
    }
    if($action==='cua_result')return $pending($result['state']??null)&&!$pending($state)?desktop_service_once($pdo,$request):$result;
    // The call is queued whatever happens next, so nothing below may turn into a refusal of this
    // request: a refusal would tell the caller the action never ran. If the receipt cannot be
    // read here, the caller gets the action id and reads the receipt itself.
    if(!desktop_id($id))return $result;
    $queued=['action_id'=>$id,'state'=>$state];
    if($pending($state))return $queued;
    try{
        $receipt=desktop_service_once($pdo,['action'=>'cua_result','scope'=>$request['scope'],
            'input'=>['session_id'=>$input['session_id'],'task_id'=>$input['task_id'],'action_id'=>$id]]);
    }catch(DesktopRefused|CustomerPortalRefused){return $queued;}
    return ['action_id'=>$id,'state'=>$receipt['state'],'receipt'=>$receipt];
}
function desktop_result_receipt(PDO $pdo,array $session,array $input): array
{
        if(!desktop_id($input['action_id']))throw new DesktopRefused('invalid_request',400);
        $query=tenant_prepare($pdo,'SELECT action_id,state,result_json FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND action_id=?');
        $query->execute([$session['tenant_id'],$session['session_id'],$session['task_id'],$input['action_id']]);$row=$query->fetch(PDO::FETCH_ASSOC);
        if(!$row)throw new DesktopRefused('action_unavailable',404);
        return ['action_id'=>$row['action_id'],'state'=>$row['state'],'result'=>$row['result_json']===null?null:json_decode($row['result_json'],true,32,JSON_THROW_ON_ERROR)];
}
function desktop_start(PDO $pdo,array $session,array $input,bool $automatic=false,bool $prepareOnly=false): array
{
    require_once __DIR__.'/endpoint_shell.php';
    endpoint_shell_assert_idle($pdo,(int)$session['agent_id'],null,$session);
    if(!desktop_id($input['request_key'])||!desktop_id($input['conversation_id'])
        ||!in_array($input['origin_channel'],['portal','companion'],true)||!desktop_text($input['intent'],2000)
        ||!desktop_text($input['display_name'],200))throw new DesktopRefused('invalid_request',400);
    $origins=desktop_origins($input['allowed_origins']);$requestHash=hash('sha256',json_encode($automatic?['version'=>2,'input'=>$input]:$input,JSON_THROW_ON_ERROR));
    if($session['task_request_key']===$input['request_key']){
        if(!hash_equals((string)$session['task_request_hash'],$requestHash))throw new DesktopRefused('request_changed');
        return desktop_projection($session,$pdo); // Never restart stopped/unknown work on retry.
    }
    if(!in_array($session['state'],['paired','stopped'],true))throw new DesktopRefused('session_busy');
    if($session['state']==='paired'&&desktop_control_v2($session)&&$session['task_id']!==null
        &&strtotime((string)$session['task_expires_at'].' UTC')>time())throw new DesktopRefused('session_busy');
    if(strtotime($session['last_native_at'].' UTC')<time()-15)throw new DesktopRefused('desktop_offline');
    $installed=endpoint_terminal_installed($pdo);
    if($automatic){
        if(!$installed)throw new DesktopRefused('desktop_upgrade_required');
        $present=tenant_query($pdo,'SELECT policy_version FROM endpoint_shell_presence WHERE tenant_id=? AND agent_id=? AND session_id=? AND last_seen_at>UTC_TIMESTAMP()-INTERVAL 15 SECOND',
            [$session['tenant_id'],$session['agent_id'],$session['session_id']])->fetchColumn();
        if((int)$present!==2)throw new DesktopRefused('desktop_upgrade_required');
        desktop_control_authority($pdo,array_replace($session,['control_version'=>2]));
    }
    $task=bin2hex(random_bytes(16));$epoch=bin2hex(random_bytes(16));
    $expires=min(time()+900,strtotime($session['expires_at'].' UTC'));
    $nextState=$prepareOnly?'paired':'consent_pending';
    tenant_prepare($pdo,"UPDATE desktop_interactive_sessions SET state=?,task_id=?,task_request_key=?,task_request_hash=?,
        conversation_id=?,origin_channel=?,epoch=?,intent=?,display_name=?,allowed_origins_json=?,target_json=NULL,task_expires_at=?,
        consented_at=NULL,observation_payload=NULL,last_observation_json=NULL,observation_request_id=NULL,observation_expires_at=NULL WHERE tenant_id=? AND session_id=?")
        ->execute([$nextState,$task,$input['request_key'],$requestHash,$input['conversation_id'],$input['origin_channel'],$epoch,
            $input['intent'],$input['display_name'],json_encode($origins,JSON_THROW_ON_ERROR),gmdate('Y-m-d H:i:s',$expires),$session['tenant_id'],$session['session_id']]);
    $session=array_replace($session,['task_id'=>$task,'conversation_id'=>$input['conversation_id'],'origin_channel'=>$input['origin_channel'],
        'epoch'=>$epoch,'state'=>$nextState,'control_version'=>$automatic?2:1]);
    if($installed)tenant_query($pdo,'UPDATE desktop_interactive_sessions SET control_version=? WHERE tenant_id=? AND session_id=?',[$automatic?2:1,$session['tenant_id'],$session['session_id']]);
    desktop_event($pdo,$session,'task_requested',['request_key'=>$input['request_key']]);return desktop_projection($session);
}
function desktop_queue_action(PDO $pdo,array $session,array $input,?array $review=null): array
{
    require_once __DIR__.'/endpoint_shell.php';
    endpoint_shell_assert_idle($pdo,(int)$session['agent_id'],null,$session);
    if(!desktop_id($input['request_key'])||!is_array($input['action']))throw new DesktopRefused('invalid_request',400);
    $parameters=desktop_tool_action($input['action'],desktop_control_v2($session));$hash=hash('sha256',json_encode($parameters,JSON_THROW_ON_ERROR));
    $old=tenant_prepare($pdo,'SELECT action_id,state,request_hash FROM desktop_interactive_actions WHERE tenant_id=? AND task_id=? AND request_key=?');
    $old->execute([$session['tenant_id'],$session['task_id'],$input['request_key']]);$existing=$old->fetch(PDO::FETCH_ASSOC);
    if($existing){if(!hash_equals($existing['request_hash'],$hash))throw new DesktopRefused('request_changed');return ['action_id'=>$existing['action_id'],'state'=>$existing['state']];}
    if(desktop_control_v2($session)){
        if($review===null||!hash_equals($review['binding'],desktop_control_binding($session,$parameters))
            ||!is_int($review['reviewed_at']??null)||!is_int($review['valid_until']??null)
            ||$review['valid_until']<time()||$review['valid_until']>time()+10||$review['reviewed_at']>time()
            ||$review['reviewed_at']<time()-50)throw new DesktopRefused('review_changed');
        if($review['decision']==='refuse')throw new DesktopRefused('desktop_review_refused',403);
    }
    desktop_execution_clear($pdo,$session,$parameters);
    $observed=json_decode((string)$session['last_observation_json'],true);
    // V2 review started against fresh evidence. Native input still requires a NEW
    // fresh capture of the exact unchanged target; review never extends its age.
    $observedFor=desktop_control_v2($session)?$review['reviewed_at']:time();
    if(!is_array($observed)||($observed['observation_id']??null)!==$parameters['observation_id']||($observed['available']??false)!==true
        ||($observed['observed_at']??0)<$observedFor-15||($observed['observed_at']??0)>$observedFor)throw new DesktopRefused('observation_stale');
    if(in_array($parameters['kind'],['click','double_click','scroll'],true)
        &&($parameters['x']>=$observed['width']||$parameters['y']>=$observed['height']))throw new DesktopRefused('outside_target');
    $query=tenant_prepare($pdo,"SELECT COUNT(*) FROM desktop_interactive_actions WHERE tenant_id=? AND task_id=? AND state IN ('queued','claimed')");
    $query->execute([$session['tenant_id'],$session['task_id']]);if((int)$query->fetchColumn()>0)throw new DesktopRefused('action_busy');
    $query=tenant_prepare($pdo,'SELECT COUNT(*) FROM desktop_interactive_actions WHERE tenant_id=? AND task_id=?');
    $query->execute([$session['tenant_id'],$session['task_id']]);if((int)$query->fetchColumn()>=120)throw new DesktopRefused('step_limit');
    $target=json_decode((string)$session['target_json'],true,8,JSON_THROW_ON_ERROR);
    $action=['contract'=>desktop_control_contract($session),'action_id'=>bin2hex(random_bytes(16)),'session_id'=>$session['session_id'],
        'task_id'=>$session['task_id'],'epoch'=>$session['epoch'],'expires_at'=>time()+30,
        'window'=>$target['window'],'process_id'=>$target['process_id']]+$parameters+['approval_fingerprint'=>null];
    if(!desktop_control_v2($session)&&$action['kind']==='navigate'&&!in_array(desktop_origin($action['url']),json_decode($session['allowed_origins_json'],true),true))
        throw new DesktopRefused('navigation_not_allowed',403);
    if(desktop_control_v2($session))$action+=['review_decision'=>$review['decision'],'review_reason'=>$review['reason']];
    $actor=json_decode($session['actor_scope_json'],true);
    $payload=desktop_transient_put($action);
    $redacted=['kind'=>$action['kind'],'fingerprint'=>desktop_action_fingerprint($action)];
    if(desktop_control_v2($session))$redacted['review']=$review;
    tenant_prepare($pdo,"INSERT INTO desktop_interactive_actions(action_id,session_id,tenant_id,client_id,agent_id,task_id,subject,
        conversation_id,origin_channel,request_key,request_hash,state,action_json,action_payload,created_at,expires_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,'queued',?,?,UTC_TIMESTAMP(),?)")
        ->execute([$action['action_id'],$session['session_id'],$session['tenant_id'],$session['client_id'],$session['agent_id'],
            $session['task_id'],$actor['subject'],$session['conversation_id'],$session['origin_channel'],$input['request_key'],$hash,
            json_encode($redacted,JSON_THROW_ON_ERROR),$payload,gmdate('Y-m-d H:i:s',$action['expires_at'])]);
    desktop_event($pdo,$session,'action_queued',['kind'=>$action['kind'],'fingerprint'=>desktop_action_fingerprint($action)],$action['action_id']);
    return ['action_id'=>$action['action_id'],'state'=>'queued'];
}
