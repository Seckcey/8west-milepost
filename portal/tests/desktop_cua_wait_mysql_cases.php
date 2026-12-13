<?php
/** Runs after desktop_cua_mysql_cases.php in the same real-MySQL fixture. The previous case ended
 * with Stop, so every part here starts its own task. No endpoint, driver or network call. */
$waitRun=static fn(string $action,array $input,?callable $pause=null):array=>
    desktop_service_dispatch($p,['action'=>$action,'scope'=>$shellScope,'input'=>$input],null,$pause);
$waitNative=static fn(array $data,?callable $pause=null):array=>desktop_native_dispatch($p,$pair['native_capability'],
    ['contract'=>MP_DESKTOP_CONTRACT,'pairing_id'=>$pair['pairing_id'],'operation'=>'poll','data'=>$data],$pause);
$startTask=static function()use($controlInput,$shellSvc,$shellNative,$pair):array{
    $i=$controlInput();$shellSvc('control_start',$i);$shellSvc('control_activate',$i);
    $grant=$shellNative('poll',['clock_version'=>1])['grant'];$local=['task_id'=>$grant['task_id'],'epoch'=>$grant['epoch']];
    $shellNative('activate',$local);
    return [['session_id'=>$pair['pairing_id'],'task_id'=>$grant['task_id']],$local];
};
$noPause=static function(int $microseconds):void{throw new RuntimeException('FAIL a request that must answer at once waited');};
$response=static fn(string $marker):array=>['isError'=>false,'content'=>[['type'=>'text','text'=>$marker]]];
// The synthetic Companion: claim the queued call on its ordinary poll and answer it.
$companion=static function(array $local,array $response,?array $observation=null,string $contract=MP_CUA_CONTRACT)use($shellNative,$pair):?array{
    $command=$shellNative('poll',['clock_version'=>1])['cua']??null;
    if($command===null)return null;
    $shellNative('cua_result',['contract'=>$contract,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$command['action_id'],
        'state'=>'returned','reason'=>null,'finished_at'=>time(),'response'=>$response]+($contract===MP_CUA_CONTRACT_V2?['observation'=>$observation]:[]));
    return $command;
};

// 1. A v1 pairing: the wait works, the read after an action is not offered, and nothing a v1 Companion receives changes.
[$identity,$local]=$startTask();
$read='{"name":"get_window_state","arguments":{"pid":123}}';
$cua=static fn(array $identity,string $params,array $more=[]):array=>
    $identity+['request_key'=>bin2hex(random_bytes(16)),'method'=>'tools/call','params_json'=>$params]+$more;
$state=$shellSvc('state',['session_id'=>$pair['pairing_id']]);
dx_check($state['desktop_engine']===MP_CUA_CONTRACT&&$state['desktop_features']===['cua_wait'],'a v1 pairing offers the wait and not the read after an action');
dx_check(dx_denied(fn()=>$shellSvc('cua',$cua($identity,'{"name":"click","arguments":{"pid":123}}',['observe'=>['params_json'=>$read,'settle_ms'=>300]]))),
    'a v1 Companion is never sent a read after an action');
$shellSvc('cua',$cua($identity,$read,['observe'=>null]));
$command=$shellNative('poll',['clock_version'=>1])['cua'];
dx_check(array_keys($command)===['contract','action_id','session_id','task_id','epoch','expires_at','method','params_json','permissions']
    &&$command['contract']===MP_CUA_CONTRACT,'a v1 Companion receives the unchanged command shape');
$shellNative('cua_result',['contract'=>MP_CUA_CONTRACT,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$command['action_id'],
    'state'=>'returned','reason'=>null,'finished_at'=>time(),'response'=>$response('PRIVATE_FIRST')]);
$shellSvc('cua_result',$identity+['action_id'=>$command['action_id']]);

// 2. One signed request queues the call and returns its receipt.
$pauses=0;
$done=$waitRun('cua',$cua($identity,$read,['wait_ms'=>5000]),static function(int $microseconds)use(&$pauses,$companion,$local,$response,$p):void{
    $pauses++;dx_check(!$p->inTransaction(),'the wait holds no transaction');
    if($pauses===2)$companion($local,$response('PRIVATE_WAITED'));
});
dx_check(desktop_id($done['action_id'])&&$done['state']==='executed'&&$done['receipt']['state']==='executed'
    &&$done['receipt']['result']['contract']===MP_CUA_CONTRACT&&$done['receipt']['response']===$response('PRIVATE_WAITED')&&$pauses===2,
    'one request queues the call and returns its receipt as soon as the computer answers');
dx_check(isset($shellSvc('cua_result',$identity+['action_id'=>$done['action_id']])['response_unavailable']),'the waited receipt was delivered once');
dx_check($shellSvc('cua',$cua($identity,$read))['state']==='queued','a request without wait_ms answers at once, as before');
$companion($local,$response('PRIVATE_PLAIN'));

// 3. A wait that runs out returns the action id, and the receipt read can wait too.
$started=microtime(true);
$pending=$waitRun('cua',$cua($identity,$read,['wait_ms'=>150]));
dx_check($pending['state']==='queued'&&desktop_id($pending['action_id'])&&!isset($pending['receipt'])&&microtime(true)-$started<3,
    'a wait that runs out reports the queued call, never a refusal');
$pauses=0;
$receipt=$waitRun('cua_result',$identity+['action_id'=>$pending['action_id'],'wait_ms'=>5000],
    static function(int $microseconds)use(&$pauses,$companion,$local,$response):void{if(++$pauses===1)$companion($local,$response('PRIVATE_LATER'));});
dx_check($receipt['state']==='executed'&&$receipt['response']===$response('PRIVATE_LATER'),'a receipt read waits for the result');
dx_check(isset($waitRun('cua_result',$identity+['action_id'=>$pending['action_id'],'wait_ms'=>5000],$noPause)['response_unavailable']),
    'a finished receipt answers at once');
foreach([['cua',$cua($identity,$read,['wait_ms'=>-1])],['cua',$cua($identity,$read,['wait_ms'=>'5'])],['cua',$cua($identity,$read,['wait_ms'=>60001])],
    ['cua_result',$identity+['action_id'=>$pending['action_id'],'wait_ms'=>1.5]]] as [$action,$input])
    dx_check(dx_denied(fn()=>$waitRun($action,$input,$noPause)),'an invalid wait is refused before anything is queued');
dx_check(dx_denied(fn()=>$waitRun('state',['session_id'=>$pair['pairing_id'],'wait_ms'=>100],$noPause)),'only a Cua call or its receipt may wait');

// 4. A receipt that cannot be read is never reported as a refused call.
$pauses=0;
$kept=$waitRun('cua',$cua($identity,$read,['wait_ms'=>5000]),static function(int $microseconds)use(&$pauses,$companion,$local,$response):void{
    if(++$pauses!==1)return;
    $companion($local,$response('PRIVATE_REVOKED'));dx_feed(['t10u12'=>'2.1','t10u13'=>'1.1']);
});
dx_check(desktop_id($kept['action_id'])&&$kept['state']==='executed'&&!isset($kept['receipt']),
    'a sign-in that ends during the wait still reports that the call ran, without its private result');
dx_check(dx_denied(fn()=>$shellSvc('cua_result',$identity+['action_id'=>$kept['action_id']])),'the ended sign-in cannot read the receipt');
dx_feed();

// 5. Stop ends the wait.
$pauses=0;
$stopped=$waitRun('cua',$cua($identity,'{"name":"type_text","arguments":{"pid":123,"text":"PRIVATE_STOPPED"}}',['wait_ms'=>5000]),
    static function(int $microseconds)use(&$pauses,$shellSvc,$identity):void{if(++$pauses===1)$shellSvc('stop',$identity);});
dx_check($stopped['state']==='cancelled'&&$stopped['receipt']['state']==='cancelled'&&$pauses===1,'Stop ends the wait at once and the call never runs');

// 6. A held poll: nothing is held without a running task, and nothing a v1 poll receives changes.
dx_check($waitNative(['clock_version'=>1,'wait_ms'=>5000],$noPause)['state']==='stopped','a poll is never held when no task is running');
dx_check(array_keys($shellNative('poll',['clock_version'=>1])['desktop_clock'])===['version','server_unix_ms'],'an ordinary poll keeps its two-field clock');
foreach([['clock_version'=>1,'wait_ms'=>-1],['clock_version'=>1,'wait_ms'=>'8000'],['clock_version'=>1,'wait_ms'=>60001],['clock_version'=>2,'wait_ms'=>100],['wait_ms'=>100]] as $data)
    dx_check(dx_denied(fn()=>$waitNative($data,$noPause)),'an invalid held poll is refused');
[$identity,$local]=$startTask();
$started=microtime(true);$quiet=$waitNative(['clock_version'=>1,'wait_ms'=>400]);$elapsed=(microtime(true)-$started)*1000;
dx_check($quiet['state']==='active'&&!isset($quiet['cua'])&&!isset($quiet['again'])&&$elapsed>=380&&$elapsed<3000
    &&array_keys($quiet['desktop_clock'])===['version','server_unix_ms','held_ms']&&$quiet['desktop_clock']['held_ms']>=380
    &&$quiet['desktop_clock']['held_ms']<=(int)ceil($elapsed),'an idle poll of a running task is held and reports how long');
// A held poll never hands out work: it says when to ask, and the next poll claims on a fresh request.
$pauses=0;
$ready=$waitNative(['clock_version'=>1,'wait_ms'=>8000],static function(int $microseconds)use(&$pauses,$shellSvc,$cua,$identity,$read,$p):void{
    $pauses++;dx_check(!$p->inTransaction(),'a held poll holds no transaction');
    if($pauses===2)$shellSvc('cua',$cua($identity,$read));
});
dx_check($ready['again']===true&&!isset($ready['cua'])&&$ready['state']==='active'&&$pauses===2&&is_int($ready['desktop_clock']['held_ms'])
    &&$p->query("SELECT COUNT(*) FROM desktop_interactive_actions WHERE state='queued'")->fetchColumn()==1,
    'a held poll answers as soon as a call is queued and leaves the call unclaimed');
$delivered=$waitNative(['clock_version'=>1,'wait_ms'=>8000],$noPause);
dx_check($delivered['cua']['params_json']===$read&&!isset($delivered['again']),'the next poll finds the work and claims it without waiting');
dx_check(!isset($shellNative('poll',['clock_version'=>1])['cua']),'a claimed call is never delivered again');
$shellNative('cua_result',['contract'=>MP_CUA_CONTRACT,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$delivered['cua']['action_id'],
    'state'=>'returned','reason'=>null,'finished_at'=>time(),'response'=>$response('PRIVATE_HELD')]);

// Held requests are rationed: one per pairing, a fixed number across the server, and off by default.
dx_check(desktop_native_hold_limit([])===0&&desktop_native_hold_limit(['poll_hold_ms'=>8000])===8000&&desktop_native_hold_limit(['poll_hold_ms'=>20000])===20000
    &&desktop_native_hold_limit(['poll_hold_ms'=>20001])===0&&desktop_native_hold_limit(['poll_hold_ms'=>'8000'])===0&&desktop_native_hold_limit(['poll_hold_ms'=>-1])===0,
    'a poll is held only when the operator sets how long, and never on an unusable setting');
dx_check(desktop_hold_slots([])===2&&desktop_hold_slots(['hold_slots'=>0])===0&&desktop_hold_slots(['hold_slots'=>5])===5
    &&desktop_hold_slots(['hold_slots'=>33])===2&&desktop_hold_slots(['hold_slots'=>'4'])===2&&MP_DESKTOP_SERVICE_WAIT_MS===3000,
    'two requests may be held at once unless the operator says otherwise, and a service wait lasts 3 seconds at most');
$holdFile=static fn(string $name):string=>'/run/8west-westy-test/'.$name;
$mine=desktop_hold_acquire('poll',$pair['pairing_id']);
dx_check($mine!==null&&is_file($holdFile('hold-poll-'.$pair['pairing_id']))&&desktop_hold_acquire('poll',$pair['pairing_id'])===null,
    'a pairing holds one poll at a time');
$idle=$waitNative(['clock_version'=>1,'wait_ms'=>8000],$noPause);
dx_check($idle['state']==='active'&&!isset($idle['again'])&&$idle['desktop_clock']['held_ms']<1000,'a second waiting poll of the same pairing is answered at once');
$other=desktop_hold_acquire('wait',$pair['pairing_id']);
dx_check($other!==null,'the receipt wait of the same pairing has its own place');
desktop_hold_release($other);desktop_hold_release($mine);
dx_check(!is_file($holdFile('hold-poll-'.$pair['pairing_id']))&&!is_file($holdFile('hold-wait-'.$pair['pairing_id'])),'a finished hold leaves no marker behind');
$again=desktop_hold_acquire('poll',$pair['pairing_id']);dx_check($again!==null,'the place is free again once the hold ends');desktop_hold_release($again);
// Every place taken by other pairings: this pairing's poll and its receipt wait both answer at once.
$taken=[];for($i=0;$i<desktop_hold_slots();$i++)$taken[]=desktop_hold_acquire('poll',bin2hex(random_bytes(16)));
dx_check(!in_array(null,$taken,true)&&desktop_hold_acquire('poll',bin2hex(random_bytes(16)))===null&&desktop_hold_acquire('wait',bin2hex(random_bytes(16)))===null,
    'no more requests are held than there are places, whatever their kind');
$full=$waitNative(['clock_version'=>1,'wait_ms'=>8000],$noPause);
dx_check($full['state']==='active'&&!isset($full['again'])&&$full['desktop_clock']['held_ms']<1000,'with every place taken a waiting poll is answered at once');
$unheld=$waitRun('cua',$cua($identity,$read,['wait_ms'=>3000]),$noPause);
dx_check($unheld['state']==='queued'&&desktop_id($unheld['action_id'])&&!isset($unheld['receipt']),'with every place taken a waiting call is queued and answered at once');
dx_check($waitRun('cua_result',$identity+['action_id'=>$unheld['action_id'],'wait_ms'=>3000],$noPause)['state']==='queued','and so is a waiting receipt read');
foreach($taken as $place)desktop_hold_release($place);
dx_check(desktop_hold_acquire('poll',bin2hex(random_bytes(16)),0)===null&&desktop_hold_acquire('other',$pair['pairing_id'])===null
    &&desktop_hold_acquire('poll','not-a-session')===null,'no place exists when holds are off, for an unknown kind or for anything but a pairing id');
$pauses=0;
$freed=$waitRun('cua_result',$identity+['action_id'=>$unheld['action_id'],'wait_ms'=>3000],
    static function(int $microseconds)use(&$pauses,$companion,$local,$response):void{if(++$pauses===1)$companion($local,$response('PRIVATE_FREED'));});
dx_check($freed['state']==='executed'&&$freed['response']===$response('PRIVATE_FREED'),'once places are free the receipt read waits again');
// Stop during a held poll: the poll says to ask again, and the next poll reports the stop.
$pauses=0;
$halted=$waitNative(['clock_version'=>1,'wait_ms'=>8000],static function(int $microseconds)use(&$pauses,$shellSvc,$identity):void{if(++$pauses===1)$shellSvc('stop',$identity);});
dx_check($halted['again']===true&&$pauses===1&&$waitNative(['clock_version'=>1,'wait_ms'=>8000],$noPause)['state']==='stopped','Stop ends a held poll at once');

// 7. A v2 Companion: one read rides with the action and returns with it.
dx_check(dx_denied(fn()=>$shellNative('cua_ready',['version'=>'westy-cua-v3'])),'an unknown engine version is refused');
$shellNative('cua_ready',['version'=>MP_CUA_CONTRACT_V2]);$shellNative('cua_ready',['version'=>MP_CUA_CONTRACT_V2]);
dx_check((int)$p->query("SELECT COUNT(*) FROM desktop_interactive_events WHERE event='cua_ready' AND session_id='".$pair['pairing_id']."'")->fetchColumn()===2,
    'each engine version is recorded once');
$state=$shellSvc('state',['session_id'=>$pair['pairing_id']]);
dx_check($state['desktop_engine']===MP_CUA_CONTRACT&&$state['desktop_features']===['cua_wait','cua_observe'],
    'a v2 pairing offers the read after an action and keeps the engine name older callers know');
[$identity,$local]=$startTask();
$click='{"name":"click","arguments":{"pid":123,"x":10,"y":20}}';$observe=['params_json'=>$read,'settle_ms'=>350];
foreach([['params_json'=>$click,'settle_ms'=>350],['params_json'=>$read,'settle_ms'=>3001],['params_json'=>$read,'settle_ms'=>'350'],
    ['params_json'=>$read],['params_json'=>$read,'settle_ms'=>350,'method'=>'tools/call'],['params_json'=>'{"name":"get_window_state","arguments":{"_x":1}}','settle_ms'=>0]] as $bad)
    dx_check(dx_denied(fn()=>$shellSvc('cua',$cua($identity,$click,['observe'=>$bad]))),'the read after an action must be one valid read-only call');
dx_check(dx_denied(fn()=>$shellSvc('cua',$identity+['request_key'=>bin2hex(random_bytes(16)),'method'=>'tools/list','params_json'=>'{}','observe'=>$observe])),
    'only a tool call can carry a read');
$input=$cua($identity,$click,['observe'=>$observe]);$queued=$shellSvc('cua',$input);
dx_check($shellSvc('cua',$input)===$queued,'the same request with the same read returns its receipt');
dx_check(dx_denied(fn()=>$shellSvc('cua',array_replace($input,['observe'=>null])))
    &&dx_denied(fn()=>$shellSvc('cua',array_replace($input,['observe'=>['params_json'=>$read,'settle_ms'=>351]]))),'the same request cannot gain, lose or change its read');
$command=$shellNative('poll',['clock_version'=>1])['cua'];
dx_check($command['contract']===MP_CUA_CONTRACT_V2&&$command['observe']===$observe&&$command['params_json']===$click
    &&array_keys($command)===['contract','action_id','session_id','task_id','epoch','expires_at','method','params_json','permissions','observe'],
    'a v2 Companion receives the action and its read together');
$result=['contract'=>MP_CUA_CONTRACT_V2,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$command['action_id'],
    'state'=>'returned','reason'=>null,'finished_at'=>time(),'response'=>$response('PRIVATE_CLICKED'),'observation'=>$response('PRIVATE_SCREEN')];
$old=$result;$old['contract']=MP_CUA_CONTRACT;unset($old['observation']);
dx_check(dx_denied(fn()=>$shellNative('cua_result',$old)),'a v2 command cannot be answered in the v1 contract');
$unknown=$result;$unknown['state']='unknown';$unknown['response']=null;
dx_check(dx_denied(fn()=>$shellNative('cua_result',$unknown)),'an uncertain action cannot carry a read');
$shellNative('cua_result',$result);
$receipt=$shellSvc('cua_result',$identity+['action_id'=>$command['action_id']]);
dx_check($receipt['state']==='executed'&&$receipt['result']['contract']===MP_CUA_CONTRACT&&$receipt['response']===$response('PRIVATE_CLICKED')
    &&$receipt['observation']===$response('PRIVATE_SCREEN')&&!isset($receipt['result']['cua_observation_payload'])&&!isset($receipt['result']['observation']),
    'the action result and the screen read arrive in one receipt, in the contract older callers know');
$again=$shellSvc('cua_result',$identity+['action_id'=>$command['action_id']]);
dx_check(isset($again['response_unavailable'],$again['observation_unavailable'])&&!isset($again['response'])&&!isset($again['observation']),
    'neither the result nor the read is replayed');
// Exercise the HTTP cleanup policy with a writable store, then with a failed mount.
require_once $root.'/lib/desktop_http.php';
foreach([false,true] as $ready){
    $shellSvc('cua',$cua($identity,$click,['observe'=>$observe]));
    $claimed=$shellNative('poll',['clock_version'=>1])['cua'];
    $answer=array_replace($result,['action_id'=>$claimed['action_id'],'finished_at'=>time()]);
    $answer['response']['isError']=true;
    $lookup=$identity+['action_id'=>$claimed['action_id']];
    $directory=desktop_transient_directory();
    $before=scandir($directory);
    desktop_http_cleanup_gate('cua_result');
    desktop_native_dispatch($p,$pair['native_capability'],['contract'=>MP_DESKTOP_CONTRACT,'pairing_id'=>$pair['pairing_id'],
        'operation'=>'cua_result','data'=>$answer],null,$ready?true:null);
    if(!$ready)dx_check(scandir($directory)===$before,'closed cleanup gate stores neither response nor screen read');
    if(!$ready)$GLOBALS['CONFIG']['desktop_companion']['volatile_directory']=$root;
    try{
        desktop_http_cleanup_gate('cua_result');
        desktop_http_service_prune('cua_result');
        $outcome=$shellSvc('cua_result',$lookup);
    }finally{$GLOBALS['CONFIG']['desktop_companion']['volatile_directory']=$directory;}
    dx_check($outcome['state']==='refused'&&$outcome['result']['state']==='returned'&&$outcome['result']['driver_error']===true,
        'driver error survives cleanup and mount failure');
    if($ready)dx_check($outcome['response']===$answer['response']&&$outcome['observation']===$answer['observation'],
        'healthy cleanup preserves both one-time payloads');
    else dx_check($outcome['response_unavailable']==='cleanup_unavailable'&&!isset($outcome['response'])&&!isset($outcome['observation']),
        'the receipt survives a failed mount and reports the withheld response');
}
$shellSvc('cua',$cua($identity,$click,['observe'=>null]));$command=$shellNative('poll',['clock_version'=>1])['cua'];
dx_check($command['contract']===MP_CUA_CONTRACT_V2&&array_key_exists('observe',$command)&&$command['observe']===null,'a v2 command without a read says so');
$extra=['contract'=>MP_CUA_CONTRACT_V2,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$command['action_id'],
    'state'=>'returned','reason'=>null,'finished_at'=>time(),'response'=>$response('PRIVATE_NOREAD'),'observation'=>$response('PRIVATE_UNASKED')];
dx_check(dx_denied(fn()=>$shellNative('cua_result',$extra)),'a read is accepted only for a command that asked for one');
$extra['observation']=null;$shellNative('cua_result',$extra);
dx_check(!isset($shellSvc('cua_result',$identity+['action_id'=>$command['action_id']])['observation']),'no read was asked for and none is returned');
// One request: queue, wait, action result and screen read.
$pauses=0;
$whole=$waitRun('cua',$cua($identity,$click,['observe'=>$observe,'wait_ms'=>5000]),
    static function(int $microseconds)use(&$pauses,$companion,$local,$response):void{
        if(++$pauses===1)$companion($local,$response('PRIVATE_ACT'),$response('PRIVATE_SEEN'),MP_CUA_CONTRACT_V2);
    });
dx_check($whole['state']==='executed'&&$whole['receipt']['response']===$response('PRIVATE_ACT')&&$whole['receipt']['observation']===$response('PRIVATE_SEEN'),
    'one signed request returns the action result and the new screen');
// The person's browser Deny covers the read as well as the action.
$prefs=$shellSvc('terminal_preferences',[]);$restrictions=$prefs['restrictions'];$restrictions['browser']=false;
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$restrictions,'execution_guard'=>'allow']);
dx_check(dx_denied(fn()=>$shellSvc('cua',$cua($identity,$click,['observe'=>['params_json'=>'{"name":"get_browser_state","arguments":{}}','settle_ms'=>0]]))),
    'a browser Deny also refuses a browser read that rides with a desktop action');
$prefs=$shellSvc('terminal_preferences',[]);
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>endpoint_terminal_restriction_defaults(),'execution_guard'=>'allow']);
$shellSvc('stop',$identity);
dx_check(!str_contains(json_encode($p->query('SELECT action_json,result_json FROM desktop_interactive_actions')->fetchAll()),'PRIVATE_')
    &&!str_contains(json_encode($p->query('SELECT details_json FROM desktop_interactive_events')->fetchAll()),'PRIVATE_'),
    'results, reads and typed text never enter durable SQL history');
echo "PASS $checks desktop, Cua and wait database assertions\n";
