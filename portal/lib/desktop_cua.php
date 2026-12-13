<?php
/** Direct MCP relay on the existing actor/device-bound desktop queue. No new schema. */
declare(strict_types=1);
const MP_CUA_CONTRACT = 'westy-cua-v1';
/** A v2 Companion can run one read right after an action and return both together, and it can ask
 * the server to hold its poll until work arrives. A v1 Companion never receives either. */
const MP_CUA_CONTRACT_V2 = 'westy-cua-v2';
/** The only calls allowed as the read after an action. None of them changes the computer. */
const MP_CUA_OBSERVE_TOOLS = ['get_window_state','get_browser_state','list_windows'];

function desktop_cua_available(PDO $pdo,array $session):bool
{
    return tenant_query($pdo,"SELECT id FROM desktop_interactive_events WHERE tenant_id=? AND session_id=? AND event='cua_ready' LIMIT 1",
        [$session['tenant_id'],$session['session_id']])->fetchColumn()!==false;
}
/** The engine version this pairing's Companion advertised last, or null when it has no Cua engine. */
function desktop_cua_version(PDO $pdo,array $session):?string
{
    $details=tenant_query($pdo,"SELECT details_json FROM desktop_interactive_events WHERE tenant_id=? AND session_id=? AND event='cua_ready' ORDER BY id DESC LIMIT 1",
        [$session['tenant_id'],$session['session_id']])->fetchColumn();
    if($details===false)return null;
    $version=json_decode((string)$details,true)['version']??null;
    return $version===MP_CUA_CONTRACT_V2?MP_CUA_CONTRACT_V2:MP_CUA_CONTRACT;
}
/** The optional read after an action: one read-only tools/call and a short settle time before it. */
function desktop_cua_observe(mixed $observe):?array
{
    if($observe===null)return null;
    if(!is_array($observe)||!desktop_keys($observe,['params_json','settle_ms'])||!is_int($observe['settle_ms'])
        ||$observe['settle_ms']<0||$observe['settle_ms']>3000)throw new DesktopRefused('invalid_cua_request',400);
    $parameters=desktop_cua_parameters('tools/call',$observe['params_json']);
    if(!in_array($parameters['name'],MP_CUA_OBSERVE_TOOLS,true))throw new DesktopRefused('invalid_cua_request',400);
    return ['params_json'=>$observe['params_json'],'settle_ms'=>$observe['settle_ms'],'tool'=>$parameters['name']];
}

/** Validate only the transport envelope; upstream owns tool shapes and references. */
function desktop_cua_parameters(mixed $method,mixed $wire):array
{
    if(!is_string($method)||!in_array($method,['tools/list','tools/call','resources/list','resources/read'],true)
        ||!is_string($wire)||strlen($wire)>60000)throw new DesktopRefused('invalid_cua_request',400);
    try{$object=json_decode($wire,false,32,JSON_THROW_ON_ERROR);}catch(JsonException){throw new DesktopRefused('invalid_cua_request',400);}
    if(!$object instanceof stdClass)throw new DesktopRefused('invalid_cua_request',400);
    $parameters=(array)$object;
    if($method==='tools/call'){
        if(!desktop_keys($parameters,['name','arguments'])||!is_string($parameters['name'])
            ||!preg_match('/\A[a-z][a-z0-9_]{0,99}\z/D',$parameters['name'])||!$parameters['arguments'] instanceof stdClass)
            throw new DesktopRefused('invalid_cua_request',400);
        foreach((array)$parameters['arguments'] as $key=>$value)if(str_starts_with((string)$key,'_'))throw new DesktopRefused('invalid_cua_request',400);
    }elseif($method==='resources/read'){
        if(!desktop_keys($parameters,['uri'])||!is_string($parameters['uri'])||!str_starts_with($parameters['uri'],'skill://cua-driver/')
            ||strlen($parameters['uri'])>200)throw new DesktopRefused('invalid_cua_request',400);
    }elseif(!desktop_keys($parameters,[])&&!desktop_keys($parameters,['cursor']))throw new DesktopRefused('invalid_cua_request',400);
    return $parameters;
}

function desktop_cua_queue(PDO $pdo,array $session,array $input):array
{
    $version=desktop_control_v2($session)?desktop_cua_version($pdo,$session):null;
    if($version===null)throw new DesktopRefused('companion_update_required');
    if(!desktop_id($input['request_key']))throw new DesktopRefused('invalid_request',400);
    $parameters=desktop_cua_parameters($input['method'],$input['params_json']);
    // The read after an action is part of the request: the same key can never gain or lose one.
    $observe=desktop_cua_observe($input['observe']??null);
    if($observe!==null&&$input['method']!=='tools/call')throw new DesktopRefused('invalid_cua_request',400);
    $hash=hash('sha256',$input['method']."\n".$input['params_json'].($observe===null?'':"\n".$observe['settle_ms']."\n".$observe['params_json']));
    $old=tenant_query($pdo,'SELECT action_id,state,request_hash FROM desktop_interactive_actions WHERE tenant_id=? AND task_id=? AND request_key=?',
        [$session['tenant_id'],$session['task_id'],$input['request_key']])->fetch(PDO::FETCH_ASSOC);
    if($old){if(!hash_equals($old['request_hash'],$hash))throw new DesktopRefused('request_changed');return array_intersect_key($old,array_flip(['action_id','state']));}
    if($observe!==null&&$version!==MP_CUA_CONTRACT_V2)throw new DesktopRefused('companion_update_required');
    $metadata=['kind'=>'cua','method'=>$input['method'],'tool'=>$parameters['name']??null,'fingerprint'=>$hash,'permissions'=>desktop_cua_permissions($pdo,$session)];
    // A v1 command keeps its exact stored shape. Only a v2 command records its contract and its read.
    if($version===MP_CUA_CONTRACT_V2)$metadata+=['contract'=>MP_CUA_CONTRACT_V2,'observe_tool'=>$observe['tool']??null];
    desktop_cua_authority($pdo,$session,$metadata);
    desktop_execution_clear($pdo,$session,$metadata);
    $busy=tenant_query($pdo,"SELECT COUNT(*) FROM desktop_interactive_actions WHERE tenant_id=? AND task_id=? AND state IN ('queued','claimed')",[$session['tenant_id'],$session['task_id']])->fetchColumn();
    $steps=tenant_query($pdo,'SELECT COUNT(*) FROM desktop_interactive_actions WHERE tenant_id=? AND task_id=?',[$session['tenant_id'],$session['task_id']])->fetchColumn();
    if((int)$busy>0)throw new DesktopRefused('action_busy');if((int)$steps>=120)throw new DesktopRefused('step_limit');
    $action=['contract'=>$version,'action_id'=>bin2hex(random_bytes(16)),'session_id'=>$session['session_id'],
        'task_id'=>$session['task_id'],'epoch'=>$session['epoch'],'expires_at'=>min(time()+60,strtotime($session['task_expires_at'].' UTC')),
        'method'=>$input['method'],'params_json'=>$input['params_json'],'permissions'=>$metadata['permissions']];
    if($version===MP_CUA_CONTRACT_V2)$action['observe']=$observe===null?null:['params_json'=>$observe['params_json'],'settle_ms'=>$observe['settle_ms']];
    $actor=json_decode($session['actor_scope_json'],true,12,JSON_THROW_ON_ERROR);
    $payload=desktop_transient_put($action);
    tenant_query($pdo,"INSERT INTO desktop_interactive_actions(action_id,session_id,tenant_id,client_id,agent_id,task_id,subject,conversation_id,origin_channel,
        request_key,request_hash,state,action_json,action_payload,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'queued',?,?,UTC_TIMESTAMP(),?)",
        [$action['action_id'],$session['session_id'],$session['tenant_id'],$session['client_id'],$session['agent_id'],$session['task_id'],$actor['subject'],
            $session['conversation_id'],$session['origin_channel'],$input['request_key'],$hash,json_encode($metadata,JSON_THROW_ON_ERROR),$payload,gmdate('Y-m-d H:i:s',$action['expires_at'])]);
    desktop_event($pdo,$session,'cua_queued',$metadata,$action['action_id']);
    return ['action_id'=>$action['action_id'],'state'=>'queued'];
}

function desktop_cua_permissions(PDO $pdo,array $session):array
{
    $actor=json_decode($session['actor_scope_json'],true,12,JSON_THROW_ON_ERROR);
    $personal=endpoint_terminal_personal($pdo,$session+['subject'=>$actor['subject']]);
    $policy=westy_policy_read($pdo,true);
    return ['browser'=>$personal['browser'],'desktop'=>$personal['desktop'],
        'launch'=>$policy!==null&&endpoint_terminal_allowed($policy['capabilities'],$personal,'user')];
}
function desktop_cua_authority(PDO $pdo,array $session,array $metadata):void
{
    if(($metadata['kind']??null)!=='cua')return;
    $permissions=desktop_cua_permissions($pdo,$session);$tool=$metadata['tool']??null;
    // A live reduction of the policy stops an already claimed call on its next
    // existing lease. New native calls receive the actual current preferences.
    foreach($metadata['permissions']??[] as $key=>$allowed)
        if($allowed&&!($permissions[$key]??false))throw new DesktopRefused('tool_restriction',403);
    // The read after an action obeys the same browser preference as a read sent by itself.
    foreach([$tool,$metadata['observe_tool']??null] as $name)
        if($name!==null&&(str_starts_with($name,'browser_')||$name==='get_browser_state')&&!$permissions['browser'])throw new DesktopRefused('tool_restriction',403);
    if($tool==='launch_app'&&!$permissions['launch'])throw new DesktopRefused('tool_restriction',403);
}

function desktop_cua_result(PDO $pdo,array $session,array $data,bool $retainPayload):array
{
    // A v2 result carries one more field: what the read after the action returned, or null.
    $v2=($data['contract']??null)===MP_CUA_CONTRACT_V2;
    if(!desktop_keys($data,['contract','session_id','task_id','epoch','action_id','state','reason','finished_at','response',...($v2?['observation']:[])])
        ||!in_array($data['contract'],[MP_CUA_CONTRACT,MP_CUA_CONTRACT_V2],true)
        ||$data['session_id']!==$session['session_id']||$data['task_id']!==$session['task_id']||$data['epoch']!==$session['epoch']
        ||!desktop_id($data['action_id'])||!in_array($data['state'],['returned','refused','unknown'],true)
        ||!is_int($data['finished_at'])||$data['finished_at']>time()+5||$data['finished_at']<time()-60
        ||($data['reason']!==null&&!desktop_text($data['reason'],80))
        ||($data['state']==='returned'?!is_array($data['response']):$data['response']!==null)
        ||($v2&&$data['observation']!==null&&(!is_array($data['observation'])||$data['state']!=='returned')))throw new DesktopRefused('invalid_result',400);
    $action=tenant_query($pdo,'SELECT state,action_json FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND action_id=? FOR UPDATE',
        [$session['tenant_id'],$session['session_id'],$session['task_id'],$data['action_id']])->fetch(PDO::FETCH_ASSOC);
    $metadata=$action?json_decode($action['action_json'],true):null;
    if(!$action||$action['state']!=='claimed'||($metadata['kind']??null)!=='cua')throw new DesktopRefused('action_unavailable');
    // A result answers in the contract its command was sent in, and a read is accepted only for
    // a command that asked for one.
    if($data['contract']!==($metadata['contract']??MP_CUA_CONTRACT)
        ||($v2&&$data['observation']!==null&&($metadata['observe_tool']??null)===null))throw new DesktopRefused('invalid_result',400);
    // Screen, DOM and typed text remain in the existing private volatile store.
    // The durable receipt records that MCP returned, never an invented UI pass.
    $payload=$retainPayload&&$data['response']!==null?desktop_transient_put($data['response']):null;
    $receipt=$data;unset($receipt['response'],$receipt['observation']);$receipt['cua_payload']=$payload;
    // The service receipt keeps one contract name whichever native version carried it.
    $receipt['contract']=MP_CUA_CONTRACT;
    if($retainPayload&&$v2&&$data['observation']!==null)$receipt['cua_observation_payload']=desktop_transient_put($data['observation']);
    $receipt['driver_error']=($data['response']['isError']??false)===true;
    $state=$data['state']==='returned'?($receipt['driver_error']?'refused':'executed'):$data['state'];
    tenant_query($pdo,'UPDATE desktop_interactive_actions SET state=?,result_json=?,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=?',
        [$state,json_encode($receipt,JSON_THROW_ON_ERROR),$session['tenant_id'],$data['action_id']]);
    desktop_event($pdo,$session,'cua_result',['state'=>$data['state'],'driver_error'=>$receipt['driver_error'],'reason'=>$data['reason']],$data['action_id']);
    if($data['state']==='unknown')desktop_stop($pdo,$session,'result_unknown');
    return ['ok'=>true,'state'=>$data['state']==='unknown'?'stopped':'active'];
}

function desktop_cua_receipt(PDO $pdo,array $session,array $input):array
{
    $receipt=desktop_result_receipt($pdo,$session,$input);
    if(($receipt['result']['contract']??null)!==MP_CUA_CONTRACT)return $receipt;
    $payload=$receipt['result']['cua_payload']??null;$observed=$receipt['result']['cua_observation_payload']??null;
    unset($receipt['result']['cua_payload'],$receipt['result']['cua_observation_payload']);
    // A returned action always supplied a response. Cleanup can withhold it before storage.
    if($payload===null&&$receipt['result']['state']==='returned')$receipt['response_unavailable']='cleanup_unavailable';
    if($payload!==null){
        try{$receipt['response']=desktop_transient_take($payload);}
        catch(DesktopRefused $error){$receipt['response_unavailable']=$error->reason;}
    }
    // The read after the action travels once, like the response. Losing it loses only the read.
    if($observed!==null){
        try{$receipt['observation']=desktop_transient_take($observed);}
        catch(DesktopRefused $error){$receipt['observation_unavailable']=$error->reason;}
    }
    // A second receipt read can recover state, never repeat the action or claim
    // stale screenshots/tokens are still current after their single delivery.
    return $receipt;
}
