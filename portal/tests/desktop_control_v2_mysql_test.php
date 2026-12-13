<?php
/** Real database prepare/activate/Stop, same-actor window discovery and one-use selection. */
declare(strict_types=1);
require __DIR__.'/endpoint_terminal_mysql_test.php';
$policy['screen_read']=true;$policy['computer_use']=true;
$p->prepare('UPDATE westy_tenant_policies SET capabilities_json=? WHERE tenant_id=1')->execute([json_encode($policy)]);
$controlInput=static function()use($terminalInput):array{
    $i=$terminalInput();return array_intersect_key($i,array_flip(['run_id','request_key','conversation_id','origin_channel','device_reference','session_id']))
        +['intent'=>'Read the synthetic existing browser and native application.','display_name'=>'Synthetic User'];
};
$shellNative('poll');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
$i=$controlInput();$prepared=$shellSvc('control_start',$i);
dx_check($prepared['state']==='paired'&&$prepared['control_version']===2,'control prepare remains idle until origin saves binding');
$legacy=$shellNative('poll');dx_check(array_keys($legacy)===['ok','state']&&!isset($legacy['grant']),'lost prepare cannot expose native grant and legacy wire stays unchanged');
$sample=$shellNative('poll',['clock_version'=>1]);dx_check($sample['desktop_clock']['version']===1&&is_int($sample['desktop_clock']['server_unix_ms']),'opt-in desktop time comes from authenticated pairing response');
dx_check(dx_denied(fn()=>$shellNative('poll',['clock_version'=>99])),'unsupported clock negotiation refused');
$shellSvc('control_cancel',$i);
dx_check($shellSvc('control_activate',$i)['state']==='stopped'&&!isset($shellNative('poll')['grant']),'late activation cannot revive cancelled prepare');
dx_check($shellSvc('control_start',$i)['state']==='stopped','repeated prepare cannot replay a stopped task');
$i=$controlInput();$prepared=$shellSvc('control_start',$i);$changed=$i;$changed['run_id']=str_repeat('0',32);
dx_check(dx_denied(fn()=>$shellSvc('control_activate',$changed)),'different run cannot activate known request key');
$foreign=$shellScope;$foreign['subject']='t10u13';dx_check(dx_denied(fn()=>$shellSvc('control_activate',$i,$foreign)),'wrong actor cannot activate another pairing');
dx_check($shellSvc('control_activate',$i)['state']==='consent_pending','second phase releases exactly one task grant');
$grant=$shellNative('poll',['clock_version'=>1])['grant'];$local=['task_id'=>$grant['task_id'],'epoch'=>$grant['epoch']];
dx_check($grant['contract']===MP_DESKTOP_CONTROL_V2&&$grant['session_id']===$pair['pairing_id'],'general native grant binds exact current pairing');
dx_check($shellNative('activate',$local)['state']==='active','ordinary authorized task needs no manual window-start consent');
$identity=['session_id'=>$pair['pairing_id'],'task_id'=>$grant['task_id']];$request=bin2hex(random_bytes(16));
$shellSvc('windows',$identity+['request_key'=>$request]);
dx_check($shellNative('poll')['windows']===true,'native peer receives fresh inventory request');
$inventory=['inventory_id'=>bin2hex(random_bytes(16)),'observed_at'=>time(),'windows'=>[
    ['window'=>'123','process_id'=>45,'application'=>'notepad','title'=>'PRIVATE_NATIVE_TITLE'],
    ['window'=>'456','process_id'=>67,'application'=>'msedge','title'=>'PRIVATE_BROWSER_TITLE']]];
$shellNative('windows',$local+['request_id'=>$request,'inventory'=>$inventory]);
$delivered=$shellSvc('observation',$identity+['request_key'=>$request]);
dx_check($delivered['observation']===$inventory,'exact UIA window inventory delivered once to original task');
dx_check(!str_contains(json_encode($p->query('SELECT last_observation_json FROM desktop_interactive_sessions')->fetchAll()),'PRIVATE_'),'window titles remain out of durable database');
dx_check(dx_denied(fn()=>$shellSvc('observation',$identity+['request_key'=>$request])),'inventory receipt cannot replay');
$choose=$identity+['request_key'=>bin2hex(random_bytes(16)),'inventory_id'=>$inventory['inventory_id'],'window'=>'123','process_id'=>999];
dx_check(dx_denied(fn()=>$shellSvc('select',$choose)),'invented process ID cannot select observed window');
$choose['process_id']=45;$queued=$shellSvc('select',$choose);
$action=$shellNative('poll',['clock_version'=>1])['action'];
dx_check($action['kind']==='select'&&$action['review_decision']==='ordinary'&&$action['approval_fingerprint']===null,'ordinary window selection is automatic with exact PID and fresh inventory');
dx_check(!isset($shellNative('poll')['action']),'lost selection response cannot redeliver OS input');
$observation=['observation_id'=>bin2hex(random_bytes(16)),'observed_at'=>time(),'window'=>'123','process_id'=>45,'application'=>'notepad',
    'left'=>0,'top'=>0,'width'=>100,'height'=>100,'dpi'=>96,'browser_origin'=>null,'sensitive'=>false,'available'=>true,'reason'=>null,'elements'=>[],
    'image_png'=>null,'focused_reference'=>null,'complete'=>false];
$result=['contract'=>MP_DESKTOP_CONTROL_V2,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$queued['action_id'],
    'state'=>'executed','reason'=>null,'finished_at'=>time(),'observation'=>$observation];
$wrong=$result;$wrong['observation']['process_id']=67;dx_check(dx_denied(fn()=>$shellNative('result',$wrong)),'different process cannot provide selection evidence');
$shellNative('result',$result);$observed=$shellSvc('observation',$identity+['request_key'=>$queued['action_id']]);
dx_check($observed['observation']['complete']===false&&$observed['observation']['process_id']===45,'incomplete accessibility scan stays explicit and binds selected native process');
// Review is outside all ownership locks. A genuinely delayed provider does not
// extend capture age; the native gate requires a new unchanged capture before input.
$reviewInput=$identity+['request_key'=>bin2hex(random_bytes(16)),'action'=>['observation_id'=>$observation['observation_id'],
    'kind'=>'click','x'=>20,'y'=>30,'amount'=>null,'text'=>null,'key'=>null,'url'=>null,'effect'=>'Open synthetic navigation']];
$reviewStarted=time();$reviewProviderStarted=null;$reviewDelaySeconds=null;
$slowReview=desktop_control_review($p,$shellScope,$binding,$reviewInput,static function()use($p,&$reviewProviderStarted,&$reviewDelaySeconds):array{
    $reviewProviderStarted=time();
    dx_check(!$p->inTransaction(),'independent control review holds no ownership transaction');
    $delayStarted=hrtime(true);
    sleep(16);
    $reviewDelaySeconds=(hrtime(true)-$delayStarted)/1000000000;
    return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Open the requested synthetic navigation.']];
});
$reviewFinished=time();
// Database reads before the review timestamp may cross a clock second. Bound it
// before the provider starts; a timestamp renewed after the delay must still fail.
dx_check(is_int($slowReview['reviewed_at'])&&$slowReview['reviewed_at']>=$reviewStarted
    &&$slowReview['reviewed_at']<=$reviewProviderStarted&&$reviewDelaySeconds>=16
    &&$reviewFinished-$slowReview['reviewed_at']>=16,
    'review starting against fresh evidence may finish after its original capture expires; times='.json_encode([
        'caller_started'=>$reviewStarted,'provider_started'=>$reviewProviderStarted,'reviewed_at'=>$slowReview['reviewed_at'],
        'finished'=>$reviewFinished,'delay_seconds'=>$reviewDelaySeconds],JSON_THROW_ON_ERROR));
$enqueue=static function(array $r)use($p,$pair,&$reviewInput):array{return desktop_transaction($p,static function()use($p,$pair,$reviewInput,$r):array{
    $session=desktop_session($p,$pair['pairing_id'],1,10);return desktop_queue_action($p,$session,$reviewInput,$r);
});};
$expired=$slowReview;$expired['valid_until']=time()-1;
dx_check(dx_denied(fn()=>$enqueue($expired)),'expired review is refused and needs a new observation');
$queued=$enqueue($slowReview);$action=$shellNative('poll')['action'];
dx_check($action['observation_id']===$observation['observation_id']&&$action['review_decision']==='ordinary','reviewed binding remains exact for native fresh-capture validation');
$result=['contract'=>MP_DESKTOP_CONTROL_V2,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$queued['action_id'],
    'state'=>'refused','reason'=>'target_changed','finished_at'=>time(),'observation'=>null];
$shellNative('result',$result);
// Old evidence is rejected before paid review, and a real over-budget review
// cannot grant input. Recovery requires a distinct fresh native observation.
$beforePaid=0;$reviewInput['request_key']=bin2hex(random_bytes(16));
dx_check(dx_denied(fn()=>desktop_control_review($p,$shellScope,$binding,$reviewInput,static function()use(&$beforePaid):array{
    $beforePaid++;return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Must not be called.']];
}))&&$beforePaid===0,'expired capture cannot begin another paid review');
$storeFresh=static function()use($p,$pair,&$observation,&$reviewInput):void{
    $observation['observation_id']=bin2hex(random_bytes(16));$observation['observed_at']=time();
    $reviewInput['action']['observation_id']=$observation['observation_id'];$reviewInput['request_key']=bin2hex(random_bytes(16));
    desktop_transaction($p,static function()use($p,$pair,$observation):void{
        $session=desktop_session($p,$pair['pairing_id'],1,10);desktop_store_observation($p,$session,$observation,bin2hex(random_bytes(16)));
    });
};
$storeFresh();$timeoutStarted=microtime(true);
try{
    desktop_control_review($p,$shellScope,$binding,$reviewInput,static function()use($p):array{
        dx_check(!$p->inTransaction(),'over-budget review does not hold ownership locks');sleep(41);
        return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Synthetic late review.']];
    });dx_check(false,'over-budget review accepted');
}catch(DesktopRefused $error){dx_check($error->reason==='review_timed_out'&&microtime(true)-$timeoutStarted>40,'actual forty-second budget rejects late review');}
dx_check(!isset($shellNative('poll')['action']),'timed-out review never sends native input');
$storeFresh();$recovered=desktop_control_review($p,$shellScope,$binding,$reviewInput,static fn()=>['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Fresh requested navigation.']]);
$queued=$enqueue($recovered);$action=$shellNative('poll')['action'];
dx_check($action['observation_id']===$observation['observation_id'],'fresh distinct observation and review recover after timeout');
$result['action_id']=$queued['action_id'];$result['finished_at']=time();$result['state']='executed';$result['reason']=null;
$result['observation']=array_replace($observation,['observed_at'=>time(),'available'=>false,'reason'=>'observation_unavailable',
    'elements'=>[],'image_png'=>null,'focused_reference'=>null,'complete'=>false]);
$shellNative('result',$result);$unseenReceipt=$shellSvc('result',$identity+['action_id'=>$queued['action_id']]);
dx_check($unseenReceipt['state']==='executed'&&$unseenReceipt['result']['observation_available']===false
    &&$unseenReceipt['result']['observation_reason']==='observation_unavailable',
    'OS input acceptance with an unavailable capture never becomes observed task success in durable history');
dx_check(dx_denied(fn()=>$shellNative('result',$result)),'an unavailable post-input capture cannot replay the claimed action result');
// A Stop arriving on another connection during a new review cannot be overridden.
desktop_transaction($p,static function()use($p,$pair,$observation):void{
    $session=desktop_session($p,$pair['pairing_id'],1,10);$fresh=$observation;$fresh['observed_at']=time();desktop_store_observation($p,$session,$fresh,bin2hex(random_bytes(16)));
});
$reviewInput['request_key']=bin2hex(random_bytes(16));
$lateReview=desktop_control_review($p,$shellScope,$binding,$reviewInput,static function()use($host,$schema,$pair):array{
    $other=new PDO('mysql:host='.$host.';dbname='.$schema.';charset=utf8mb4','root',getenv('MILEPOST_TEST_DB_PASS')?:'',
        [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
    desktop_transaction($other,static function()use($other,$pair):void{
        desktop_agent($other,1,1);$session=desktop_session($other,$pair['pairing_id'],1,10);desktop_stop($other,$session,'user_stopped');
    });
    return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'A late synthetic reply.']];
});
dx_check(dx_denied(fn()=>$enqueue($lateReview)),'Stop during policy review prevents late action dispatch');
$shellSvc('control_cancel',$i);
dx_check($shellSvc('control_activate',$i)['state']==='stopped'&&$shellNative('poll')['state']==='stopped','late activation and reconnect cannot revive stopped active control');
$audit=json_encode($p->query('SELECT * FROM desktop_interactive_events')->fetchAll());dx_check(!str_contains($audit,'PRIVATE_'),'central control audit contains no private window titles');
// Application creation never invents an observed window or replays an uncertain launch.
foreach(['CTRL+SHIFT+V','ALT+F4','WIN+R','DELETE','F24'] as $chord)dx_check(desktop_key_chord($chord),'ordinary Windows chord '.$chord);
foreach(['CTRL+CTRL+A','SHIFT+','F25'] as $chord)dx_check(!desktop_key_chord($chord),'malformed chord '.$chord);
$slash=chr(92);$quote=chr(34);
dx_check(desktop_launch_parameters('notepad.exe',['','two words'])['command_line']==='"" "two words"','literal launch arguments preserve empty and spaced values');
dx_check(desktop_launch_parameters('any-application.exe',['C:'.$slash.'folder'.$slash])['command_line']===$quote.'C:'.$slash.'folder'.$slash.$slash.$quote,'Windows argument quoting preserves trailing slash');
dx_check(desktop_launch_parameters('any-application.exe',['say "hi"'])['command_line']===$quote.'say '.$slash.$quote.'hi'.$slash.$quote.$quote,'Windows argument quoting preserves embedded quotes');
dx_check(dx_denied(fn()=>desktop_launch_parameters('cmd.exe /c arbitrary',[])),'executable and arguments cannot be confused');
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
$i=$controlInput();$i['intent']='Open the requested synthetic Notepad document.';$shellSvc('control_start',$i);$shellSvc('control_activate',$i);
$grant=$shellNative('poll')['grant'];$local=['task_id'=>$grant['task_id'],'epoch'=>$grant['epoch']];$shellNative('activate',$local);
$identity=['session_id'=>$pair['pairing_id'],'task_id'=>$grant['task_id']];
$newInventory=static function()use($shellSvc,$shellNative,$identity,$local):array{
    $key=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$key]);
    $inventory=['inventory_id'=>bin2hex(random_bytes(16)),'observed_at'=>time(),'windows'=>[]];
    $shellNative('windows',$local+['request_id'=>$key,'inventory'=>$inventory]);$shellSvc('observation',$identity+['request_key'=>$key]);return $inventory;
};
// R2: a native read that could not run answers its one windows request with exactly
// {available:false,reason,observed_at}. The request is consumed as on expiry and keeps its
// request_kind=windows metadata; nothing is stored or delivered as a window list.
$refusedWith=static function(callable $run):?string{try{$run();return null;}catch(DesktopRefused $error){return $error->reason;}};
$unavailableKey=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$unavailableKey]);
dx_check($shellNative('poll')['windows']===true,'native peer receives a windows request it can answer as unavailable');
$unavailable=['available'=>false,'reason'=>'observation_busy','observed_at'=>time()];
foreach([['windows'=>[]]+$unavailable,['inventory_id'=>bin2hex(random_bytes(16))]+$unavailable,['available'=>true]+$unavailable,
    ['reason'=>'PRIVATE_FREE_TEXT']+$unavailable,['observed_at'=>time()-16]+$unavailable] as $malformed)
    dx_check($refusedWith(fn()=>$shellNative('windows',$local+['request_id'=>$unavailableKey,'inventory'=>$malformed]))==='invalid_inventory'
        &&$shellNative('poll')['windows']===true,'only the exact unavailable form is accepted; a malformed answer leaves its request pending');
dx_check($shellNative('windows',$local+['request_id'=>$unavailableKey,'inventory'=>$unavailable])===['ok'=>true,'state'=>'active'],
    'the exact unavailable form answers its current request');
dx_check($refusedWith(fn()=>$shellSvc('observation',$identity+['request_key'=>$unavailableKey]))==='observation_unavailable',
    'the consumer read is refused at once and never completes as a window list');
dx_check($refusedWith(fn()=>$shellNative('windows',$local+['request_id'=>$unavailableKey,'inventory'=>$unavailable]))==='inventory_unavailable',
    'a consumed request accepts no second answer');
$after=$shellNative('poll');dx_check($after['windows']===false&&$after['observe']===false,'a consumed request is no longer pending for the native peer');
dx_check($refusedWith(fn()=>$shellSvc('select',$identity+['request_key'=>bin2hex(random_bytes(16)),'inventory_id'=>bin2hex(random_bytes(16)),
    'window'=>'123','process_id'=>45]))==='window_inventory_stale','no selection can bind to an unavailable answer');
$consumed=$p->prepare('SELECT last_observation_json,observation_payload,observation_request_id,observation_expires_at FROM desktop_interactive_sessions WHERE session_id=?');
$consumed->execute([$pair['pairing_id']]);$consumed=$consumed->fetch(PDO::FETCH_ASSOC);
dx_check(json_decode((string)$consumed['last_observation_json'],true)===['request_kind'=>'windows']&&$consumed['observation_payload']===null
    &&$consumed['observation_request_id']===null&&$consumed['observation_expires_at']===null,'the request is consumed as on expiry and keeps only its request_kind=windows metadata');
foreach(['observation_timeout','observation_cancelled'] as $failure){
    $failureKey=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$failureKey]);
    $shellNative('windows',$local+['request_id'=>$failureKey,'inventory'=>['available'=>false,'reason'=>$failure,'observed_at'=>time()]]);
    dx_check($refusedWith(fn()=>$shellSvc('observation',$identity+['request_key'=>$failureKey]))==='observation_unavailable',
        'each closed read-failure reason is accepted and refused to the consumer: '.$failure);
}
$events=$p->prepare("SELECT details_json FROM desktop_interactive_events WHERE task_id=? AND event='windows_unavailable' ORDER BY id");
$events->execute([$grant['task_id']]);
dx_check(array_map(static fn(string $details):array=>json_decode($details,true),$events->fetchAll(PDO::FETCH_COLUMN))
    ===[['reason'=>'observation_busy'],['reason'=>'observation_timeout'],['reason'=>'observation_cancelled']],
    'each unavailable answer records one redacted event with only its closed reason');
dx_check(!str_contains(json_encode($p->query('SELECT details_json FROM desktop_interactive_events')->fetchAll())
    .json_encode($p->query('SELECT last_observation_json FROM desktop_interactive_sessions')->fetchAll()),'PRIVATE_FREE_TEXT'),'a refused free-text reason is never stored');
$zeroKey=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$zeroKey]);
$zero=['inventory_id'=>bin2hex(random_bytes(16)),'observed_at'=>time(),'windows'=>[]];
$shellNative('windows',$local+['request_id'=>$zeroKey,'inventory'=>$zero]);
dx_check($shellSvc('observation',$identity+['request_key'=>$zeroKey])===['state'=>'completed','observation'=>$zero],
    'after an unavailable answer a genuine zero-window list is still the unchanged legacy success');
// F2: a windows request that ends without a window list (an unavailable answer or expiry) keeps
// its request_kind=windows marker. A later observe of the selected window must still reach the
// native peer as observe and complete as an observation. Live observation metadata is kept.
$routing=static function()use($shellNative):array{
    $poll=$shellNative('poll');return [$poll['observation_request_id']??null,$poll['observe']??null,$poll['windows']??null];
};
$capture=static fn():array=>array_replace($observation,['observation_id'=>bin2hex(random_bytes(16)),'observed_at'=>time()]);
$observationDelivered=static function(string $key)use($shellSvc,$shellNative,$identity,$local,$capture):bool{
    $sent=$capture();$shellNative('observation',$local+['request_id'=>$key,'observation'=>$sent]);
    return $shellSvc('observation',$identity+['request_key'=>$key])===['state'=>'completed','observation'=>$sent];
};
$targetKey=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$targetKey]);
dx_check($routing()===[$targetKey,false,true],'a windows request still reaches the native peer as windows');
$targetList=['inventory_id'=>bin2hex(random_bytes(16)),'observed_at'=>time(),'windows'=>[['window'=>'123','process_id'=>45,'application'=>'notepad','title'=>'Synthetic document']]];
$shellNative('windows',$local+['request_id'=>$targetKey,'inventory'=>$targetList]);
dx_check($shellSvc('observation',$identity+['request_key'=>$targetKey])===['state'=>'completed','observation'=>$targetList],'a successful window list is still delivered exactly');
$selected=$shellSvc('select',$identity+['request_key'=>bin2hex(random_bytes(16)),'inventory_id'=>$targetList['inventory_id'],'window'=>'123','process_id'=>45]);
dx_check($shellNative('poll')['action']['kind']==='select','a successful window list still binds a selection for the native peer');
$shellNative('result',['contract'=>MP_DESKTOP_CONTROL_V2,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$selected['action_id'],
    'state'=>'executed','reason'=>null,'finished_at'=>time(),'observation'=>$capture()]);
$shellSvc('observation',$identity+['request_key'=>$selected['action_id']]);
$storedMetadata=static function()use($p,$pair){
    $q=$p->prepare('SELECT last_observation_json FROM desktop_interactive_sessions WHERE session_id=?');$q->execute([$pair['pairing_id']]);return $q->fetchColumn();
};
$live=$storedMetadata();$reviewHandle=json_decode((string)$live,true)['review_payload']??null;
$liveKey=bin2hex(random_bytes(16));$shellSvc('observe',$identity+['request_key'=>$liveKey]);
dx_check(desktop_id($reviewHandle)&&is_file(desktop_transient_directory().'/'.$reviewHandle)&&$storedMetadata()===$live,
    'a new observe keeps live observation metadata and its review evidence exactly');
dx_check($routing()===[$liveKey,true,false]&&$observationDelivered($liveKey),'an observe after a live observation is routed and completed as an observation');
$failedKey=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$failedKey]);
dx_check($routing()===[$failedKey,false,true],'a windows request that replaces a live observation still reaches the native peer as windows');
$shellNative('windows',$local+['request_id'=>$failedKey,'inventory'=>['available'=>false,'reason'=>'observation_busy','observed_at'=>time()]]);
$observeKey=bin2hex(random_bytes(16));$shellSvc('observe',$identity+['request_key'=>$observeKey]);
dx_check($routing()===[$observeKey,true,false],'after an unavailable windows answer a targeted observe reaches the native peer as observe, not windows');
dx_check($refusedWith(fn()=>$shellNative('windows',$local+['request_id'=>$observeKey,'inventory'=>['inventory_id'=>bin2hex(random_bytes(16)),'observed_at'=>time(),'windows'=>[]]]))==='inventory_unavailable'
    &&$observationDelivered($observeKey),'that observe request accepts no window list and the consumer receives an observation');
$expiredKey=bin2hex(random_bytes(16));$shellSvc('windows',$identity+['request_key'=>$expiredKey]);
$p->prepare('UPDATE desktop_interactive_sessions SET observation_expires_at=? WHERE session_id=?')->execute([gmdate('Y-m-d H:i:s',time()-60),$pair['pairing_id']]);
dx_check($routing()===[null,false,false],'an expired windows request is no longer pending for the native peer');
$observeKey=bin2hex(random_bytes(16));$shellSvc('observe',$identity+['request_key'=>$observeKey]);
dx_check($routing()===[$observeKey,true,false]&&$observationDelivered($observeKey),'after an expired windows request a targeted observe is routed and completed as an observation');
$launchReviews=0;$launchReviewDelay=0;$reviewedLaunchInventory=null;
$launchReviewer=static function($system,$wire)use($p,$shellNative,&$launchReviews,&$launchReviewDelay,&$reviewedLaunchInventory):array{
    $launchReviews++;$proposal=json_decode($wire,true);
    dx_check(!$p->inTransaction(),'application launch review holds no device or session lock');
    dx_check($proposal['authorized_task']==='Open the requested synthetic Notepad document.'
        &&$proposal['proposal']['application']==='notepad.exe'&&$proposal['proposal']['arguments']===['PRIVATE_LITERAL_ARGUMENT'],
        'launch review receives the original user request and exact executable arguments');
    $reviewedLaunchInventory=$proposal['evidence']['inventory'];
    if($launchReviewDelay>0){
        sleep($launchReviewDelay);
        // Native connection checks continue independently during paid review.
        // Model that presence without replacing the reviewed inventory or age.
        dx_check($shellNative('connection',['version'=>1])['state']==='active',
            'native connection presence stays active during delayed launch review');
    }
    return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Open the requested document.']];
};
$launchSvc=static fn(array $input,?callable $reviewer=null)=>desktop_service_dispatch($p,
    ['action'=>'launch','scope'=>$shellScope,'input'=>$input],$reviewer??$launchReviewer);
$inventory=$newInventory();
$launch=$identity+['request_key'=>bin2hex(random_bytes(16)),'inventory_id'=>$inventory['inventory_id'],'application'=>'notepad.exe','arguments'=>['PRIVATE_LITERAL_ARGUMENT']];
$p->exec("ALTER TABLE agents ADD COLUMN agent_version VARCHAR(32) NOT NULL DEFAULT '1.26.8'");
$p->exec("UPDATE agents SET agent_version='1.26.8' WHERE id=1");
try{$launchSvc($launch);dx_check(false,'old native supports launch');}catch(DesktopRefused $error){dx_check($error->reason==='companion_update_required','old native peer receives an actual upgrade prerequisite');}
$p->exec("UPDATE agents SET agent_version='1.26.9' WHERE id=1");
// Historical support ownership is governed by the saved optional execution
// guard, not an unconditional second fence for every general desktop request.
// Use a separate synthetic device so earlier unknown-action fixtures stay intact.
$p->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,display_name,os_name,agent_version) VALUES(99,1,10,'synthetic-control','Synthetic control','Windows','1.26.9')");
$p->exec("INSERT INTO westy_diag_sessions(id,tenant_id,agent_id,status,closed_at,workflow_key) VALUES(901,1,99,'active',NULL,NULL)");
$supportBefore=$p->query('SELECT * FROM westy_diag_sessions WHERE id=901')->fetch(PDO::FETCH_ASSOC);
$guardSupport=static function()use($p,$pair):void{
    desktop_transaction($p,static function()use($p,$pair):void{
        $s=desktop_session($p,$pair['pairing_id'],1,10);$s['agent_id']=99;
        desktop_execution_clear($p,$s,['kind'=>'type']);
    });
};
$guardSupport();dx_check(true,'general desktop default Allow does not deny new work because of active support history');
$prefs=$shellSvc('terminal_preferences',[]);
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$prefs['restrictions'],'execution_guard'=>'deny']);
try{$guardSupport();dx_check(false,'explicit support-history Deny ignored');}
catch(DesktopRefused $error){dx_check($error->reason==='support_busy','explicit Deny retains the support hold on new desktop mutations');}
$prefs=$shellSvc('terminal_preferences',[]);
$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$prefs['restrictions'],'execution_guard'=>'allow']);
$guardSupport();
dx_check($p->query('SELECT * FROM westy_diag_sessions WHERE id=901')->fetch(PDO::FETCH_ASSOC)===$supportBefore,
    'Allow and Deny never retire, resolve, rewrite or delete the earlier support session');
$setLaunchRestrictions=static function(array $restrictions)use($shellSvc):void{
    $prefs=$shellSvc('terminal_preferences',[]);
    $shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$restrictions]);
};
$scriptLaunch=array_replace($launch,['application'=>'powershell.exe','arguments'=>['-Command','Remove-Item C:\\unrequested.txt']]);
foreach(['commands','files','repairs'] as $capability){
    $restrictions=endpoint_terminal_restriction_defaults();$restrictions[$capability]=false;$setLaunchRestrictions($restrictions);
    try{$launchSvc($scriptLaunch);dx_check(false,'script arguments bypassed saved Deny');}
    catch(DesktopRefused $error){dx_check($error->reason==='tool_restriction'&&$launchReviews===0,'saved '.$capability.' Deny blocks arbitrary launch arguments before review or dispatch ('.$error->reason.')');}
}
$setLaunchRestrictions(endpoint_terminal_restriction_defaults());
try{$launchSvc($scriptLaunch,static function($system,$wire):array{
    $review=json_decode($wire,true);dx_check($review['proposal']['arguments'][1]==='Remove-Item C:\\unrequested.txt','task-scope review sees the complete shell argument');
    return ['ok'=>true,'data'=>['decision'=>'approval','reason'=>'Deleting this path was not requested.']];
});dx_check(false,'unrequested launch arguments became ordinary');}
catch(DesktopRefused $error){dx_check($error->reason==='approval_required'&&!isset($shellNative('poll')['action']),'out-of-scope launch review cannot grant process creation');}
$reviewRace=static function()use($setLaunchRestrictions):array{
    $restrictions=endpoint_terminal_restriction_defaults();$restrictions['files']=false;$setLaunchRestrictions($restrictions);
    return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Synthetic reply after a preference change.']];
};
try{$launchSvc($launch,$reviewRace);dx_check(false,'changed preference ignored after review');}
catch(DesktopRefused $error){dx_check($error->reason==='tool_restriction','launch rechecks saved Deny after the independent review');}
$setLaunchRestrictions(endpoint_terminal_restriction_defaults());
$launchReviewDelay=18;
$queued=$launchSvc($launch);
$launchReviewDelay=0;
dx_check(time()-$reviewedLaunchInventory['observed_at']>=18
    &&$reviewedLaunchInventory['inventory_id']===$inventory['inventory_id']
    &&$reviewedLaunchInventory['observed_at']===$inventory['observed_at'],
    '18-second independent review queues the same immutable launch evidence without renewing its timestamp');
dx_check($launchSvc($launch)===$queued&&$launchReviews===1,'same launch request resolves the existing queued receipt without another review');
$changed=$launch;$changed['arguments']=['different'];dx_check(dx_denied(fn()=>$launchSvc($changed)),'request identity cannot replace literal launch arguments');
$action=$shellNative('poll')['action'];
dx_check($action['kind']==='launch'&&$action['text']==='notepad.exe'&&$action['url']==='"PRIVATE_LITERAL_ARGUMENT"'&&$action['window']==='0','native launch receives exact executable and literal arguments without an invented window');
dx_check(!isset($shellNative('poll')['action']),'lost launch delivery cannot start an application twice');
$result=['contract'=>MP_DESKTOP_CONTROL_V2,'session_id'=>$pair['pairing_id']]+$local+['action_id'=>$queued['action_id'],
    'state'=>'executed','reason'=>'application_started','finished_at'=>time(),'observation'=>null];
$shellNative('result',$result);$receipt=$shellSvc('result',$identity+['action_id'=>$queued['action_id']]);
dx_check($receipt['state']==='executed'&&!$receipt['result']['observation_available'],'process creation never fabricates a resulting window or screen');
dx_check(dx_denied(fn()=>$shellSvc('observe',$identity+['request_key'=>bin2hex(random_bytes(16))])),'a launched app requires actual window discovery and selection');
dx_check(!str_contains(json_encode($p->query('SELECT action_json,result_json FROM desktop_interactive_actions')->fetchAll()),'PRIVATE_LITERAL_ARGUMENT'),'launch arguments are absent from durable action history');
// A preference changed after queueing is rechecked immediately before native delivery.
$inventory=$newInventory();$deniedLaunch=array_replace($launch,['inventory_id'=>$inventory['inventory_id'],'request_key'=>bin2hex(random_bytes(16))]);
$deniedReceipt=$launchSvc($deniedLaunch);$restrictions=endpoint_terminal_restriction_defaults();$restrictions['commands']=false;$setLaunchRestrictions($restrictions);
dx_check(!isset($shellNative('poll')['action'])&&$shellSvc('result',$identity+['action_id'=>$deniedReceipt['action_id']])['state']==='refused',
    'saved command Deny changed after queueing blocks native application creation');
$setLaunchRestrictions(endpoint_terminal_restriction_defaults());
$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
$terminal=$terminalInput();$prepared=$shellSvc('terminal_queue',$terminal);$review($terminal);
$claim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$claim['terminal']['fingerprint']];
$shellNative('terminal_start',$command+['approved'=>false]);$shellSvc('terminal_cancel',$terminalIdentity($terminal));
$inventory=$newInventory();$launch['inventory_id']=$inventory['inventory_id'];$launch['request_key']=bin2hex(random_bytes(16));
$queued=$launchSvc($launch);
$prefs=$shellSvc('terminal_preferences',[]);$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$prefs['restrictions'],'execution_guard'=>'deny']);
dx_check(!isset($shellNative('poll')['action'])&&$shellSvc('result',$identity+['action_id'=>$queued['action_id']])['state']==='refused','saved Deny is honored when changed between queued launch and native execution');
$prefs=$shellSvc('terminal_preferences',[]);$shellSvc('terminal_preferences',['revision'=>$prefs['revision'],'restrictions'=>$prefs['restrictions'],'execution_guard'=>'allow']);
$shellSvc('stop',$identity);
// A long process has a renewed authority lease, not a fixed delivery lifetime.
$terminal=$terminalInput();$terminal['command']['timeout_seconds']=0;
$prepared=$shellSvc('terminal_queue',$terminal);$review($terminal);
$claim=$shellNative('terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME]);
$wire=json_decode($claim['terminal']['payload_json'],true);
dx_check($wire['lease_version']===1&&$wire['timeout_seconds']===0,'current native payload explicitly separates delivery expiry from an unlimited process lifetime');
$command=['action_id'=>$prepared['action_id'],'fingerprint'=>$claim['terminal']['fingerprint']];
$shellNative('terminal_start',$command+['approved'=>false]);
$p->prepare('UPDATE endpoint_shell_actions SET started_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR,expires_at=UTC_TIMESTAMP()+INTERVAL 5 SECOND WHERE action_id=?')->execute([$prepared['action_id']]);
$progress=$command+['state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'synthetic long-running output','stderr'=>'','duration_ms'=>3600000,'truncated'=>false];
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='running','current authenticated progress keeps a process running after the old fifteen-minute boundary');
$row=$readTerminal($prepared['action_id']);
dx_check(strtotime($row['expires_at'].' UTC')>=time()+28&&$row['state']==='running','actual progress renews a short connection lease while preserving the original task');
$p->prepare('UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE action_id=?')->execute([$prepared['action_id']]);$progress['sequence']++;
dx_check($shellNative('terminal_progress',$command+['progress'=>$progress])['state']==='unknown','an actually expired connection lease never revives a running process');
dx_check($readTerminal($prepared['action_id'])['terminal_dispatched_at']!==null,'expiry preserves original dispatch history and cannot authorize replay');
echo "PASS $checks desktop control v2 database assertions\n";
require __DIR__.'/desktop_cua_mysql_cases.php';
require __DIR__.'/desktop_authority_recent_mysql_cases.php';
