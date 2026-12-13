<?php
declare(strict_types=1);
require_once __DIR__.'/desktop_sessions.php';
require_once __DIR__.'/desktop_control_v2.php';
require_once __DIR__.'/desktop_cua.php';
require_once __DIR__.'/desktop_cleanup_readiness.php';
require_once __DIR__.'/desktop_hold.php';

function desktop_native_session(PDO $pdo,string $capability,string $pairing): array
{
    if(preg_match('/\A[a-f0-9]{64}\z/D',$capability)!==1||!desktop_id($pairing))throw new DesktopRefused('unauthorized',401);
    // Resolve only the presented random capability before a tenant is known.
    // The closed registry refuses ambiguous matches; pairing is then checked
    // independently before any tenant is bound or native authority is granted.
    try{$row=tenant_resolve_by('desktop_native_capability',hash('sha256',$capability),$pdo);}
    catch(RuntimeException){throw new DesktopRefused('unauthorized',401);}
    if(!$row||!hash_equals($row['session_id'],$pairing))throw new DesktopRefused('unauthorized',401);return $row;
}
/** The longest an idle poll of a running task may be held, in milliseconds: `poll_hold_ms` in the
 * desktop_companion config. It is 0 unless the operator sets it, because every held poll keeps a
 * PHP worker busy and the pool must be sized for that first. At 0 a waiting poll answers at once. */
function desktop_native_hold_limit(?array $config=null): int
{
    $limit=($config??cfg('desktop_companion',[]))['poll_hold_ms']??0;
    return is_int($limit)&&$limit>=0&&$limit<=20000?$limit:0;
}
/** A poll answer that carries nothing for the Companion to do right now. */
function desktop_native_quiet_reply(array $reply): bool
{
    return ($reply['state']??null)==='active'&&!isset($reply['cua'])&&!isset($reply['action'])&&!isset($reply['grant'])
        &&($reply['observe']??false)===false&&($reply['windows']??false)===false;
}
/** Two cheap reads for a held poll: is this task still running with nothing queued for the computer?
 * They decide only when to ask again. They hand nothing to the Companion and take no lock. */
function desktop_native_watch(PDO $pdo,string $session): ?array
{
    $tenant=tenant_require();
    $row=tenant_query($pdo,'SELECT state,task_id,epoch,expires_at>UTC_TIMESTAMP() AS session_live,task_expires_at>UTC_TIMESTAMP() AS task_live
        FROM desktop_interactive_sessions WHERE tenant_id=? AND session_id=?',[$tenant,$session])->fetch(PDO::FETCH_ASSOC);
    if(!$row)return null;
    $queued=tenant_query($pdo,"SELECT 1 FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND state='queued' LIMIT 1",
        [$tenant,$session])->fetchColumn();
    return ['task_id'=>$row['task_id'],'epoch'=>$row['epoch'],
        'quiet'=>$row['state']==='active'&&(int)$row['session_live']===1&&(int)$row['task_live']===1&&$queued===false];
}
/** A v2 Companion may ask the server to hold the idle poll of a running task until an action is
 * queued or the task changes (Stop, expiry), so the action starts at once and not on the next
 * one-second poll. An older Companion never sends wait_ms and is answered exactly as before.
 *
 * A held poll never hands out work. When something changes it answers `again`, and the Companion's
 * next poll claims the action in the ordinary way, on a fresh request. A connection that dropped
 * during the wait therefore loses nothing: no action is ever claimed onto a socket that sat idle.
 * A hold needs a place (one per pairing, a fixed number across the server). Without one, with
 * holds off, or with nothing to wait for, the poll answers at once. */
function desktop_native_dispatch(PDO $pdo,string $capability,array $request,?callable $pause=null,?bool $cleanupReady=null): array
{
    $started=microtime(true);$data=$request['data']??null;$hold=null;
    if(($request['operation']??null)==='poll'&&is_array($data)&&desktop_keys($data,['clock_version','wait_ms'])){
        if($data['clock_version']!==1||!is_int($data['wait_ms'])||$data['wait_ms']<0||$data['wait_ms']>60000)
            throw new DesktopRefused('invalid_request',400);
        $hold=min($data['wait_ms'],desktop_native_hold_limit());$request['data']=['clock_version'=>1];
    }
    $reply=desktop_native_once($pdo,$capability,$request,$cleanupReady);
    if($hold===null)return $reply;
    $place=$hold>0&&desktop_native_quiet_reply($reply)?desktop_hold_acquire('poll',$request['pairing_id']):null;
    if($place!==null){
        try{
            $pause??=static function(int $microseconds): void { usleep($microseconds); };
            $deadline=$started+$hold/1000;$first=null;
            while(microtime(true)<$deadline){
                $now=desktop_native_watch($pdo,$request['pairing_id']);$first??=$now;
                if($now===null||!$now['quiet']||$now['task_id']!==$first['task_id']||$now['epoch']!==$first['epoch']){$reply['again']=true;break;}
                $pause(100000);
            }
        }finally{desktop_hold_release($place);}
    }
    // The clock sample is taken as the answer leaves. held_ms tells the Companion how much of the
    // round trip was this wait, so it measures only the network and keeps its time bound exact.
    $now=microtime(true);
    $reply['desktop_clock']=['version'=>1,'server_unix_ms'=>(int)ceil($now*1000),'held_ms'=>max(0,(int)floor(($now-$started)*1000))];
    return $reply;
}
function desktop_native_once(PDO $pdo,string $capability,array $request,?bool $cleanupReady=null): array
{
    if(!desktop_keys($request,['contract','pairing_id','operation','data'])||$request['contract']!==MP_DESKTOP_CONTRACT
        ||!is_string($request['pairing_id'])||!is_string($request['operation'])||!is_array($request['data']))throw new DesktopRefused('invalid_request',400);
    $initial=desktop_native_session($pdo,$capability,$request['pairing_id']);tenant_bind((int)$initial['tenant_id']);
    $clockRequested=$request['operation']==='poll'&&desktop_keys($request['data'],['clock_version'])&&$request['data']['clock_version']===1;
    // Check before taking locks. The response is still needed to validate and classify the outcome.
    $retainCuaPayload=$request['operation']==='cua_result'&&($cleanupReady??desktop_cleanup_available());
    $reply=desktop_transaction($pdo,static function()use($pdo,$initial,$request,$clockRequested,$retainCuaPayload):array{
        $agent=desktop_agent($pdo,(int)$initial['tenant_id'],(int)$initial['agent_id'],true,true);
        $row=desktop_session($pdo,$initial['session_id'],(int)$initial['tenant_id'],(int)$initial['client_id']);
        if(!hash_equals($initial['native_capability_hash'],$row['native_capability_hash']))throw new DesktopRefused('unauthorized',401);
        if((int)$agent['client_id']!==(int)$row['client_id'])throw new DesktopRefused('device_reassigned',403);
        if(strtotime($row['expires_at'].' UTC')<=time()||in_array($row['state'],['revoked','expired'],true))
            return ['ok'=>true,'state'=>'revoked'];
        $op=$request['operation'];$data=$request['data'];
        // Westy Companion for Mac 0.1 is chat-only: presence is its only native operation.
        if(mp_agent_platform($agent)==='macos'&&$op!=='connection')throw new DesktopRefused('unsupported_platform',409);
        if($op==='cua_ready'){
            if(!desktop_keys($data,['version'])||!in_array($data['version'],[MP_CUA_CONTRACT,MP_CUA_CONTRACT_V2],true))throw new DesktopRefused('invalid_request',400);
            // Recorded once per version. A server that accepts v2 here also holds polls for it.
            if(desktop_cua_version($pdo,$row)!==$data['version'])desktop_event($pdo,$row,'cua_ready',['version'=>$data['version']]);
            return ['ok'=>true,'state'=>$row['state']];
        }
        if($op==='connection'){
            if(!desktop_keys($data,['version'])||$data['version']!==1)throw new DesktopRefused('invalid_request',400);
            if($row['state']!=='pairing')desktop_connection_presence($pdo,$row);
            if(strtotime($row['expires_at'].' UTC')<=time())return ['ok'=>true,'state'=>'revoked'];
            return ['ok'=>true,'state'=>$row['state'],'connection'=>['version'=>1,'pairing_id'=>$row['session_id'],
                'expires_at'=>strtotime($row['expires_at'].' UTC'),'server_unix_ms'=>(int)ceil(microtime(true)*1000)]];
        }
        if(str_starts_with($op,'terminal_')){
            require_once __DIR__.'/endpoint_terminal.php';
            return endpoint_terminal_peer($pdo,$agent,$row,$op,$data);
        }
        if(str_starts_with($op,'shell_')){
            require_once __DIR__.'/endpoint_shell.php';
            return endpoint_shell_native($pdo,$row,$op,$data);
        }
        if(in_array($op,['poll','lease'],true)&&!desktop_keys($data,[])&&!$clockRequested)throw new DesktopRefused('invalid_request',400);
        if($op==='stop'){
            if(!desktop_keys($data,['task_id','epoch','reason'])||$data['task_id']!==$row['task_id']||$data['epoch']!==$row['epoch'])
                throw new DesktopRefused('task_changed');
            $reason=in_array($data['reason'],['native_stop','user_took_over','desktop_locked','connection_lost','result_unknown',
                'companion_closed','session_unavailable','chat_unavailable'],true)?$data['reason']:'native_stop';
            desktop_stop($pdo,$row,$reason);return ['ok'=>true,'state'=>'stopped'];
        }
        // A paired-but-idle tray can report readiness with no AI setup. Screen
        // authority is checked only for an actual task, never inferred from presence.
        if($row['state']==='pairing')return ['ok'=>true,'state'=>'pairing'];
        if($row['state']==='paired'&&in_array($op,['poll','lease'],true)){
            tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET last_native_at=UTC_TIMESTAMP() WHERE tenant_id=? AND session_id=?')
                ->execute([$row['tenant_id'],$row['session_id']]);return ['ok'=>true,'state'=>'paired'];
        }
        if($row['state']==='stopped'){
            if(in_array($op,['poll','lease'],true))tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET last_native_at=UTC_TIMESTAMP() WHERE tenant_id=? AND session_id=?')
                ->execute([$row['tenant_id'],$row['session_id']]);
            return ['ok'=>true,'state'=>'stopped'];
        }
        // The steps of a running task rest on one full proof for a few seconds. Delivering,
        // accepting or declining a task, and everything else, proves in full every time.
        $recent=$row['state']==='active'&&in_array($op,['poll','lease','cua_result'],true);
        // A general-control pairing is proved at control level just below, which covers this
        // check: proving it here as well only ran the same proof twice in one request.
        if(!desktop_control_v2($row))desktop_authority($pdo,$row,$op!=='observation',true,$recent);
        desktop_control_authority($pdo,$row,in_array($op,['poll','lease'],true)?null:(json_decode((string)($row['target_json']??'null'),true)['application']??null),$recent);
        if($row['task_expires_at']===null||strtotime($row['task_expires_at'].' UTC')<=time()){
            desktop_stop($pdo,$row,'task_expired');return ['ok'=>true,'state'=>'stopped'];
        }
        if($row['observation_expires_at']!==null&&strtotime($row['observation_expires_at'].' UTC')<=time()){
            desktop_transient_forget($row['observation_payload']);
            tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET observation_payload=NULL,observation_request_id=NULL,observation_expires_at=NULL WHERE tenant_id=? AND session_id=?')
                ->execute([$row['tenant_id'],$row['session_id']]);
            $row['observation_payload']=null;$row['observation_request_id']=null;$row['observation_expires_at']=null;
        }
        tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET last_native_at=UTC_TIMESTAMP() WHERE tenant_id=? AND session_id=?')
            ->execute([$row['tenant_id'],$row['session_id']]);
        if($op==='lease'){
            $claimed=tenant_prepare($pdo,"SELECT action_json FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND state='claimed' LIMIT 1 FOR UPDATE");
            $claimed->execute([$row['tenant_id'],$row['session_id'],$row['task_id']]);$pending=$claimed->fetchColumn();
            if(is_string($pending)){
                try{$metadata=json_decode($pending,true,8,JSON_THROW_ON_ERROR);desktop_cua_authority($pdo,$row,$metadata);desktop_execution_clear($pdo,$row,$metadata);}
                catch(DesktopRefused|CustomerPortalRefused $error){desktop_stop($pdo,$row,$error->reason);return ['ok'=>true,'state'=>'stopped'];}
            }
            return ['ok'=>true,'state'=>$row['state'],'task_id'=>$row['task_id'],'epoch'=>$row['epoch']];
        }
        if($op==='poll')return desktop_native_poll($pdo,$row,$agent);
        if(!isset($data['task_id'],$data['epoch'])||$data['task_id']!==$row['task_id']||$data['epoch']!==$row['epoch'])
            throw new DesktopRefused('task_changed');
        if($op==='decline'){
            if(!desktop_keys($data,['task_id','epoch']))throw new DesktopRefused('invalid_request',400);
            desktop_stop($pdo,$row,'consent_declined');return ['ok'=>true,'state'=>'stopped'];
        }
        if($op==='activate'){
            if(!desktop_keys($data,['task_id','epoch'])||!desktop_control_v2($row)||$row['state']!=='consent_pending')throw new DesktopRefused('invalid_activation',400);
            tenant_query($pdo,"UPDATE desktop_interactive_sessions SET state='active',consented_at=UTC_TIMESTAMP() WHERE tenant_id=? AND session_id=?",[$row['tenant_id'],$row['session_id']]);
            desktop_event($pdo,$row,'authorized_task_started',['control_version'=>2]);return ['ok'=>true,'state'=>'active'];
        }
        if($op==='consent'){
            if(!desktop_keys($data,['task_id','epoch','window','process_id','application'])||$row['state']!=='consent_pending'
                ||!is_string($data['window'])||preg_match('/\A[1-9][0-9]{0,18}\z/D',$data['window'])!==1
                ||!is_int($data['process_id'])||$data['process_id']<1||!desktop_text($data['application'],80))throw new DesktopRefused('invalid_consent',400);
            $target=['window'=>$data['window'],'process_id'=>$data['process_id'],'application'=>$data['application']];
            tenant_prepare($pdo,"UPDATE desktop_interactive_sessions SET state='active',consented_at=UTC_TIMESTAMP(),target_json=? WHERE tenant_id=? AND session_id=?")
                ->execute([json_encode($target,JSON_THROW_ON_ERROR),$row['tenant_id'],$row['session_id']]);
            desktop_event($pdo,$row,'local_consent',['application'=>$data['application']]);return ['ok'=>true,'state'=>'active'];
        }
        if($row['state']!=='active')throw new DesktopRefused('inactive');
        if($op==='windows'){
            if(!desktop_control_v2($row)||!desktop_keys($data,['task_id','epoch','request_id','inventory'])||!is_array($data['inventory'])
                ||$data['request_id']!==$row['observation_request_id']||$row['observation_payload']!==null
                ||strtotime((string)$row['observation_expires_at'].' UTC')<=time())throw new DesktopRefused('inventory_unavailable');
            $metadata=json_decode((string)$row['last_observation_json'],true);
            if(($metadata['request_kind']??null)!=='windows')throw new DesktopRefused('inventory_unavailable');
            $inventory=desktop_window_inventory($data['inventory'],time());
            if(($inventory['available']??true)===false){
                // A read that could not run: consume this one request with the expiry
                // path's UPDATE, keeping its request_kind=windows metadata. Nothing is
                // stored or delivered as a window list, so no selection or launch binds.
                tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET observation_payload=NULL,observation_request_id=NULL,observation_expires_at=NULL WHERE tenant_id=? AND session_id=?')
                    ->execute([$row['tenant_id'],$row['session_id']]);
                desktop_event($pdo,$row,'windows_unavailable',['reason'=>$inventory['reason']]);return ['ok'=>true,'state'=>'active'];
            }
            $payload=desktop_transient_put($inventory);
            $metadata=$inventory;$metadata['windows']=array_map(static fn(array $window):array=>array_diff_key($window,['title'=>true]),$metadata['windows']);
            tenant_query($pdo,'UPDATE desktop_interactive_sessions SET observation_payload=?,last_observation_json=? WHERE tenant_id=? AND session_id=?',
                [$payload,json_encode($metadata,JSON_THROW_ON_ERROR),$row['tenant_id'],$row['session_id']]);
            desktop_event($pdo,$row,'windows_returned',['count'=>count($inventory['windows'])]);return ['ok'=>true,'state'=>'active'];
        }
        if($op==='observation'){
            if(!desktop_keys($data,['task_id','epoch','request_id','observation'])||!is_array($data['observation'])
                ||$data['request_id']!==$row['observation_request_id']||$row['observation_payload']!==null
                ||strtotime((string)$row['observation_expires_at'].' UTC')<=time())throw new DesktopRefused('observation_unavailable');
            $observation=desktop_observation($data['observation'],time(),desktop_control_v2($row));desktop_observation_target($row,$observation);
            desktop_store_observation($pdo,$row,$observation,$data['request_id']);
            desktop_event($pdo,$row,'observation_returned',['available'=>$observation['available'],'reason'=>$observation['reason']]);
            return ['ok'=>true,'state'=>'active'];
        }
        if($op==='approval'){
            if(!desktop_keys($data,['task_id','epoch','action_id','fingerprint'])||!desktop_id($data['action_id'])
                ||!is_string($data['fingerprint']))throw new DesktopRefused('invalid_approval',400);
            $q=tenant_prepare($pdo,"SELECT * FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND action_id=? AND state='claimed' FOR UPDATE");
            $q->execute([$row['tenant_id'],$row['session_id'],$row['task_id'],$data['action_id']]);$action=$q->fetch(PDO::FETCH_ASSOC);
            if(!$action||strtotime($action['expires_at'].' UTC')<=time()
                ||!hash_equals(json_decode($action['action_json'],true,16,JSON_THROW_ON_ERROR)['fingerprint'],$data['fingerprint']))
                throw new DesktopRefused('approval_changed');
            if($action['approval_fingerprint']===null){
                tenant_prepare($pdo,'UPDATE desktop_interactive_actions SET approval_fingerprint=?,approval_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=?')
                    ->execute([$data['fingerprint'],$row['tenant_id'],$data['action_id']]);
                desktop_event($pdo,$row,'local_approval',['fingerprint'=>$data['fingerprint']],$data['action_id']);
            }
            return ['ok'=>true,'state'=>'active'];
        }
        if($op==='result')return desktop_native_result($pdo,$row,$data);
        if($op==='cua_result')return desktop_cua_result($pdo,$row,$data,$retainCuaPayload);
        throw new DesktopRefused('unsupported_action',400);
    });
    if($clockRequested)$reply['desktop_clock']=['version'=>1,'server_unix_ms'=>(int)ceil(microtime(true)*1000)];
    return $reply;
}
function desktop_native_poll(PDO $pdo,array $row,array $agent): array
{
    if($row['state']==='consent_pending'){
        $scope=json_decode($row['actor_scope_json'],true);
        return ['ok'=>true,'state'=>'consent_pending','grant'=>['contract'=>desktop_control_contract($row),'session_id'=>$row['session_id'],
            'task_id'=>$row['task_id'],'conversation_id'=>$row['conversation_id'],'origin_channel'=>$row['origin_channel'],
            'subject'=>$scope['subject'],'display_name'=>$row['display_name'],
            'device_name'=>$agent['display_name']?:$agent['hostname'],'intent'=>$row['intent'],'epoch'=>$row['epoch'],
            'expires_at'=>strtotime($row['task_expires_at'].' UTC'),'allowed_origins'=>json_decode($row['allowed_origins_json'],true)]];
    }
    $q=tenant_prepare($pdo,"SELECT * FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND state IN ('queued','claimed') ORDER BY created_at,action_id LIMIT 1 FOR UPDATE");
    $q->execute([$row['tenant_id'],$row['session_id'],$row['task_id']]);$action=$q->fetch(PDO::FETCH_ASSOC);
    if($action){
        if(strtotime($action['expires_at'].' UTC')<=time()){
            $state=$action['state']==='claimed'?'unknown':'cancelled';
            desktop_transient_forget($action['action_payload']);
            tenant_prepare($pdo,'UPDATE desktop_interactive_actions SET state=?,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=?')->execute([$state,$row['tenant_id'],$action['action_id']]);
            desktop_event($pdo,$row,'action_expired',['state'=>$state],$action['action_id']);
            desktop_stop($pdo,$row,'action_expired');return ['ok'=>true,'state'=>'stopped'];
        }
        if($action['state']==='queued'){
            try{
                $metadata=json_decode($action['action_json'],true,8,JSON_THROW_ON_ERROR);
                desktop_cua_authority($pdo,$row,$metadata);
                desktop_control_authority($pdo,$row,$metadata['application']??(json_decode((string)($row['target_json']??'null'),true)['application']??null),true);
                desktop_execution_clear($pdo,$row,$metadata);
            }
            catch(DesktopRefused|CustomerPortalRefused $error){
                // Cleanup failure must not roll the refusal back into a queued
                // command that could dispatch after the conflict clears.
                $cleanupFailed=false;
                try{desktop_transient_forget($action['action_payload']);}catch(Throwable){$cleanupFailed=true;}
                tenant_prepare($pdo,"UPDATE desktop_interactive_actions SET state='refused',action_payload=NULL,result_json=?,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=? AND state='queued'")
                    ->execute([json_encode(['state'=>'refused','reason'=>$error->reason],JSON_THROW_ON_ERROR),$row['tenant_id'],$action['action_id']]);
                desktop_event($pdo,$row,'action_refused',['reason'=>$error->reason],$action['action_id']);
                if($cleanupFailed)desktop_event($pdo,$row,'transient_cleanup_required',[],$action['action_id']);
                return ['ok'=>true,'state'=>'active'];
            }
            try{$payload=desktop_transient_take((string)$action['action_payload']);}
            catch(DesktopRefused){desktop_stop($pdo,$row,'payload_unavailable');return ['ok'=>true,'state'=>'stopped'];}
            tenant_prepare($pdo,"UPDATE desktop_interactive_actions SET state='claimed',action_payload=NULL,claimed_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=? AND state='queued'")
                ->execute([$row['tenant_id'],$action['action_id']]);
            desktop_event($pdo,$row,'action_claimed',[],$action['action_id']);
            return ['ok'=>true,'state'=>'active',($metadata['kind']??null)==='cua'?'cua':'action'=>$payload];
        }
        // A claimed action is never redelivered, including after a lost HTTP response.
        return ['ok'=>true,'state'=>'active'];
    }
    $pending=$row['observation_request_id']!==null&&$row['observation_payload']===null&&strtotime((string)$row['observation_expires_at'].' UTC')>time();
    $metadata=json_decode((string)($row['last_observation_json']??'null'),true);
    $windows=desktop_control_v2($row)&&($metadata['request_kind']??null)==='windows';
    $reply=['ok'=>true,'state'=>'active','observe'=>$pending&&!$windows,'observation_request_id'=>$row['observation_request_id']];
    if(desktop_control_v2($row))$reply['windows']=$pending&&$windows;
    return $reply;
}
function desktop_observation_target(array $session,array $observation): void
{
    $target=json_decode((string)$session['target_json'],true);
    if($observation['window']!==($target['window']??null)||$observation['process_id']!==($target['process_id']??null)
        ||$observation['application']!==($target['application']??null))throw new DesktopRefused('target_changed');
    if(!desktop_control_v2($session)&&$observation['available']&&$observation['browser_origin']!==null
        &&!in_array($observation['browser_origin'],json_decode($session['allowed_origins_json'],true),true))throw new DesktopRefused('origin_changed');
}
function desktop_native_result(PDO $pdo,array $session,array $data): array
{
    if(!desktop_keys($data,['contract','session_id','task_id','epoch','action_id','state','reason','finished_at','observation'])
        ||$data['contract']!==desktop_control_contract($session)||$data['session_id']!==$session['session_id']||!desktop_id($data['action_id'])
        ||!in_array($data['state'],['executed','refused','unknown'],true)||!is_int($data['finished_at'])
        ||$data['finished_at']>time()+5||$data['finished_at']<time()-60
        ||($data['reason']!==null&&!desktop_text($data['reason'],80)))throw new DesktopRefused('invalid_result',400);
    $q=tenant_prepare($pdo,'SELECT * FROM desktop_interactive_actions WHERE tenant_id=? AND session_id=? AND task_id=? AND action_id=? FOR UPDATE');
    $q->execute([$session['tenant_id'],$session['session_id'],$session['task_id'],$data['action_id']]);$action=$q->fetch(PDO::FETCH_ASSOC);
    if(!$action)throw new DesktopRefused('action_unavailable');
    if($action['state']!=='claimed')throw new DesktopRefused('result_already_recorded');
    $observation=null;
    if($data['observation']!==null){
        if(!is_array($data['observation']))throw new DesktopRefused('invalid_observation',400);
        $observation=desktop_observation($data['observation'],time(),desktop_control_v2($session));desktop_observation_target($session,$observation);
    }
    $receipt=$data;$receipt['observation']=null;$receipt['observation_available']=($observation['available']??false)===true;
    $receipt['observation_reason']=$observation['reason']??null;
    // Dispatch text is needed only until the receipt. Retain the command's
    // fingerprint/description rather than raw typed values in the durable ledger.
    tenant_prepare($pdo,'UPDATE desktop_interactive_actions SET state=?,result_json=?,finished_at=UTC_TIMESTAMP() WHERE tenant_id=? AND action_id=?')
        ->execute([$data['state'],json_encode($receipt,JSON_THROW_ON_ERROR),$session['tenant_id'],$data['action_id']]);
    if($observation!==null){
        desktop_store_observation($pdo,$session,$observation,$data['action_id']);
    }
    desktop_event($pdo,$session,'action_result',['state'=>$data['state'],'reason'=>$data['reason']],$data['action_id']);
    if($data['state']==='unknown')desktop_stop($pdo,$session,'result_unknown');
    return ['ok'=>true,'state'=>$data['state']==='unknown'?'stopped':'active'];
}
function desktop_store_observation(PDO $pdo,array $session,array $observation,string $request): void
{
    desktop_transient_forget($session['observation_payload']);
    $payload=desktop_transient_put($observation);
    $metadata=array_intersect_key($observation,array_flip(['observation_id','observed_at','available','width','height']));
    if(desktop_control_v2($session)){
        $old=json_decode((string)($session['last_observation_json']??'null'),true);
        desktop_transient_forget($old['review_payload']??null);
        if($observation['available'])$metadata['review_payload']=desktop_transient_put(array_diff_key($observation,['image_png'=>true]));
    }
    tenant_prepare($pdo,'UPDATE desktop_interactive_sessions SET observation_payload=?,last_observation_json=?,observation_request_id=?,observation_expires_at=? WHERE tenant_id=? AND session_id=?')
        ->execute([$payload,json_encode($metadata,JSON_THROW_ON_ERROR),$request,gmdate('Y-m-d H:i:s',time()+30),$session['tenant_id'],$session['session_id']]);
}
