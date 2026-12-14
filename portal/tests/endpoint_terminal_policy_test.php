<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/endpoint_terminal_policy.php';
require_once __DIR__.'/../lib/endpoint_execution_preferences.php';
require_once __DIR__.'/../lib/desktop_contract.php';
$checks=0;
function terminal_check(bool $ok,string $name):void{global $checks;if(!$ok)throw new RuntimeException($name);$checks++;echo "PASS $name\n";}
function terminal_reject(callable $run,string $name):void{try{$run();}catch(InvalidArgumentException){terminal_check(true,$name);return;}terminal_check(false,$name);}
foreach([ENDPOINT_TERMINAL_ALERT_SCOPE,ENDPOINT_TERMINAL_AUTO_SCOPE] as $scope){
    terminal_check(str_contains($scope,'This scope does not authorize a restart, shutdown, sleep, hibernation or sign-out.')
        &&!str_contains($scope,'Honor current restart policy'),'power actions excluded from staff scope');
}
terminal_check(str_contains(ENDPOINT_TERMINAL_AUTO_REVIEW_PROMPT,'schedules or causes any of these actions, whoever is signed in')
    &&!str_contains(ENDPOINT_TERMINAL_AUTO_REVIEW_PROMPT,'Judge a restart when it is proposed'),'reviewer holds indirect power actions too');
terminal_check(endpoint_terminal_start_ms(100.0,102.5)===2500,'staff start records integer milliseconds through the deadline');
try{endpoint_terminal_start_ms(100.0,102.5001);throw new RuntimeException('late start accepted');}
catch(DesktopRefused $late){terminal_check($late->getMessage()==='terminal_start_late','a sub-millisecond overrun refuses a staff start');}
terminal_check(endpoint_terminal_start_ms(100.0,103.0,false)===3000,'an in-process start can record three seconds without an HTTP deadline');
$staff=['job_id'=>41,'origin_channel'=>'alert','state'=>'claimed','claimed_at'=>'2026-11-29 00:00:00','expires_at'=>'2026-11-29 00:03:00',
    'terminal_progress_json'=>null,'terminal_dispatched_at'=>null,'terminal_json'=>'{"authority_kind":"staff","execution_context":"system"}'];
$at=strtotime('2026-11-29 00:00:00 UTC');
$proof=['workflow_id'=>'00000000-0000-4000-8000-000000000001','remote_version'=>4,'verified_unix'=>$at];
terminal_check(endpoint_terminal_ownership_valid($proof),'strict server ownership receipt accepted');
foreach([['remote_version'=>'4'],['verified_unix'=>false],['workflow_id'=>'foreign'],['extra'=>true]] as $bad)
    terminal_check(!endpoint_terminal_ownership_valid(array_replace($proof,$bad)),'partial, coerced or expanded ownership refused');
terminal_check(!endpoint_terminal_pending_start_expired($staff,$at+19)&&endpoint_terminal_pending_start_expired($staff,$at+20),'a staff claim expires exactly twenty seconds after claim');
terminal_check(!endpoint_terminal_pending_start_expired(array_replace($staff,['state'=>'queued']),$at+20)
    &&endpoint_terminal_pending_start_expired(array_replace($staff,['state'=>'queued']),$at+180),'an unclaimed staff ticket uses its delivery expiry');
foreach([['job_id'=>null],['origin_channel'=>'portal'],['terminal_dispatched_at'=>'2026-11-29 00:00:01'],['terminal_progress_json'=>'{}'],
    ['terminal_json'=>'{"authority_kind":"customer","execution_context":"system"}'],['terminal_json'=>'{"authority_kind":"staff","execution_context":"user"}']] as $other){
    terminal_check(!endpoint_terminal_pending_start_expired(array_replace($staff,$other),$at+181),'only undelivered native SYSTEM staff jobs use the shortened claim deadline');
}
$running=array_replace($staff,['state'=>'running','terminal_dispatched_at'=>'2026-11-29 00:00:01']);
terminal_check(!endpoint_terminal_pending_start_expired($running,$at+179)&&endpoint_terminal_pending_start_expired($running,$at+180),
    'a running staff job without a frame settles only once the lease expires');
terminal_check(endpoint_terminal_no_start_frame($running),'a legacy agent Stop before the first frame proves no process started');
foreach([['terminal_progress_json'=>'{}'],['job_id'=>null],['terminal_json'=>'{"authority_kind":"customer","execution_context":"system"}']] as $other)
    terminal_check(!endpoint_terminal_no_start_frame(array_replace($running,$other)),'a recorded frame or a different authority cannot prove a staff job never started');
$command=['command'=>'Get-ChildItem -LiteralPath $env:TEMP','working_directory'=>null,'execution_context'=>'user','tty'=>false,'timeout_seconds'=>300,'effect'=>'Inspect the requested temporary directory.'];
terminal_check(endpoint_terminal_command($command)===$command,'general command accepted without a catalog entry');
terminal_reject(fn()=>endpoint_terminal_command($command+['approved'=>true]),'model cannot add its own approval');
terminal_reject(fn()=>endpoint_terminal_command(array_replace($command,['execution_context'=>'administrator'])),'privilege context is exact');
terminal_reject(fn()=>endpoint_terminal_command(array_replace($command,['working_directory'=>'relative'])),'relative working directory refused');
terminal_check(endpoint_terminal_command(array_replace($command,['timeout_seconds'=>0]))['timeout_seconds']===0,'general commands can run without an arbitrary process lifetime');
terminal_check(endpoint_terminal_command(array_replace($command,['timeout_seconds'=>3600]))['timeout_seconds']===3600,'task-specific timeout can exceed fifteen minutes');
terminal_reject(fn()=>endpoint_terminal_command(array_replace($command,['timeout_seconds'=>-1])),'negative timeout is invalid');
$payload=endpoint_terminal_payload($command,str_repeat('a',32),str_repeat('b',32),str_repeat('c',32),2000000000);
$changed=endpoint_terminal_payload(array_replace($command,['execution_context'=>'system']),str_repeat('a',32),str_repeat('b',32),str_repeat('c',32),2000000000);
terminal_check(endpoint_terminal_fingerprint($payload)!==endpoint_terminal_fingerprint($changed),'privilege change invalidates exact grant fingerprint');
terminal_check(endpoint_terminal_fingerprint(endpoint_terminal_payload($command,str_repeat('a',32),str_repeat('b',32),str_repeat('c',32),2000000000,true))!==endpoint_terminal_fingerprint($payload),'renewable process lease version is fingerprint-bound');
$tenant=['diagnostics'=>true,'shell_commands'=>true,'file_access'=>true,'low_risk_actions'=>true,'system_tools'=>true];
$personal=endpoint_terminal_restriction_defaults();
terminal_check(endpoint_execution_preferences_decode(null)['yolo']===true,'missing stored preferences default YOLO on');
terminal_check(endpoint_execution_preferences_decode(json_encode($personal))['yolo']===true,'legacy stored preferences default YOLO on');
terminal_check(endpoint_execution_preferences_decode(json_encode($personal+['yolo'=>null]))['yolo']===true,'stored null follows the read default without authorizing null API writes');
foreach([false,true] as $yolo){
    terminal_check(endpoint_execution_preferences_decode(json_encode($personal+['execution_guard'=>'deny','yolo'=>$yolo]))
        ===['restrictions'=>$personal,'execution_guard'=>'deny','yolo'=>$yolo],'compatible decoder preserves the boolean, restrictions and Deny');
}
foreach(['false',0,1,1.5,[],new stdClass()] as $invalid){
    terminal_reject(fn()=>endpoint_execution_preferences_decode(json_encode($personal+['yolo'=>$invalid])),'non-boolean stored YOLO is rejected');
}
terminal_check(endpoint_terminal_allowed($tenant,$personal,'user')&&endpoint_terminal_allowed($tenant,$personal,'system'),'default grants allow ordinary user and system execution');
terminal_check(!endpoint_terminal_allowed($tenant,array_replace($personal,['files'=>false]),'user'),'file restriction also disables arbitrary shell');
terminal_check(!endpoint_terminal_allowed(array_replace($tenant,['low_risk_actions'=>false]),$personal,'user'),'repair restriction also disables arbitrary shell');
terminal_check(!endpoint_terminal_allowed($tenant,array_replace($personal,['system'=>false]),'system')&&endpoint_terminal_allowed($tenant,array_replace($personal,['system'=>false]),'user'),'system restriction leaves user tools available');
$review=endpoint_terminal_review('Inspect my temporary files.',$command,[],static fn()=>['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'The command reads the requested temporary directory.']]);
terminal_check($review['decision']==='ordinary'&&$review['review_available'],'independent ordinary review can proceed without human click');
$other=endpoint_terminal_review('Inspect my temporary files.',array_replace($command,['command'=>'Stop-Computer']),[],static fn()=>['ok'=>true,'data'=>['decision'=>'approval','reason'=>'This shuts down the device and interrupts work.']]);
terminal_check($review['review_sha256']!==$other['review_sha256']&&$other['decision']==='approval','review binds exact command and disruptive approval reason');
$missing=endpoint_terminal_review('Inspect my temporary files.',$command,[],static fn()=>['ok'=>false]);
terminal_check($missing['decision']==='approval'&&!$missing['review_available'],'unavailable review cannot silently grant execution');
$failed=endpoint_terminal_review('Inspect my temporary files.',$command,[],static function():array{throw new RuntimeException('Synthetic transport failure');});
terminal_check($failed['decision']==='approval'&&!$failed['review_available'],'provider exception requires exact approval without escaping review');
$self=endpoint_terminal_review('Inspect my temporary files.',$command,[],static fn()=>['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'safe','approved'=>true]]);
terminal_check($self['decision']==='approval','unexpected reviewer fields fail closed');
$read=array_replace($command,['command'=>'Get-Service -Name Spooler']);
$answer=['what_it_does'=>'Reads the service','can_restart_or_sign_out'=>'no','power_reason'=>'none','decision'=>'ordinary','reason'=>'Service status'];
$runReview=static function(callable $provider,bool $automatic=true,bool $staff=true)use($read):array{
    $earlier=['Get-Date',str_repeat('x',1499)."\u{00e9}",'Get-Service','Get-Disk','Get-Volume','Get-Process','Get-NetAdapter'];
    return endpoint_terminal_review(ENDPOINT_TERMINAL_AUTO_SCOPE,$read,['earlier_commands'=>$earlier,'observations'=>[['result'=>'status']]],
        $provider,$staff,false,$automatic);
};
$digest=hash('sha256',$read['command']);
foreach(['no','yes','unsure'] as $value){
    $result=$runReview(static function($prompt,$wire,$schema)use(&$sent,&$sentSchema,$answer,$value){
        $sentSchema=$schema;
        $sent=json_decode($wire,true,16,JSON_THROW_ON_ERROR);
        return ['ok'=>true,'data'=>['can_restart_or_sign_out'=>$value]+$answer];
    });
    terminal_check($result['review_available']===true&&$result['power']===['answer'=>$value,'reason'=>'none',
        'what'=>'Reads the service','script_sha256'=>$digest]&&endpoint_terminal_review_shape($result,true),'Bound answer '.$value);
    $bad=$result;$bad['power']['other']=true;
    terminal_check(!endpoint_terminal_review_shape($bad,true)&&!endpoint_terminal_review_shape($result,false),'Only exact staff power metadata is accepted');
}
terminal_check(!preg_match('/minLength|maxLength/',json_encode($sentSchema,JSON_THROW_ON_ERROR)),'Provider schema leaves byte limits to the parser');
$fields=$sent['untrusted_data']['fields'];
terminal_check($sent['proposal']['command']===$read['command']&&$sent['untrusted_data']['truncated']===true
    &&array_keys($fields)===['effect','staff_task','earlier_command_0','earlier_command_1','earlier_command_2','earlier_command_3',
        'earlier_command_4','earlier_command_5','observation_0']&&$fields['earlier_command_0']==='Get-Date'
    &&$fields['earlier_command_1']===str_repeat('x',1499)&&$fields['earlier_command_5']==='Get-Process','Bounded history precedes observations');
terminal_check($sent['earlier_commands_omitted']===1&&$sent['earlier_commands_cut_short']===['earlier_command_1'],
    'Only included short fields are named separately from omissions');
$shortened='Get-Date'.str_repeat(' ',1500);
foreach([
    [[],0,[]],
    [['Get-Date'],0,[]],
    [array_fill(0,7,'Get-Date'),1,[]],
    [array_fill(0,9,'Get-Date'),3,[]],
    [[$shortened],0,['earlier_command_0']],
] as [$commands,$omitted,$cut]){
    $result=endpoint_terminal_review(ENDPOINT_TERMINAL_AUTO_SCOPE,$read,['earlier_commands'=>$commands],
        static function($prompt,$wire)use(&$request,$answer){
            $request=json_decode($wire,true,16,JSON_THROW_ON_ERROR);
            return ['ok'=>true,'data'=>$answer];
        },true,false,true);
    terminal_check($request['earlier_commands_omitted']===$omitted&&$request['earlier_commands_cut_short']===$cut
        &&$request['untrusted_data']['truncated']===($omitted>0||$cut!==[])&&$result['decision']==='ordinary',
        'Server history facts match the included fields');
}
foreach([array_diff_key($answer,['power_reason'=>1]),$answer+['other'=>1],['can_restart_or_sign_out'=>'NO']+$answer,
    ['power_reason'=>str_repeat('x',301)]+$answer,['what_it_does'=>str_repeat("\u{00e9}",301)]+$answer,
    ['power_reason'=>[]]+$answer,['what_it_does'=>' ']+$answer] as $invalid){
    $result=$runReview(static fn()=>['ok'=>true,'data'=>$invalid]);
    terminal_check($result['decision']==='approval'&&$result['review_available']===false&&$result['power']['answer']==='unavailable'
        &&$result['power']['script_sha256']===$digest,'Malformed answer cannot clear power');
}
foreach([static fn()=>['ok'=>false],static fn()=>throw new RuntimeException('Timeout'),static fn()=>['ai_staff_refusal'=>'role_stopped'],static fn()=>new stdClass()] as $i=>$fault){
    $result=$runReview($fault);
    terminal_check($result['decision']===($i===2?'refuse':'approval')&&$result['review_available']===false&&$result['power']['answer']==='unavailable'
        &&$result['power']['script_sha256']===$digest&&endpoint_terminal_review_shape($result,true),'Unavailable reviewer '.$i);
}
$large=array_replace($read,['command'=>"Write-Output '".str_repeat("\u{00e9}",7990)."'"]);
$called=false;
$oversized=endpoint_terminal_review(ENDPOINT_TERMINAL_AUTO_SCOPE,$large,[],static function()use(&$called){
    $called=true;
    return ['ok'=>false];
},true,false,true);
terminal_check(!$called&&!$oversized['review_available']&&$oversized['power']['answer']==='unavailable','Oversized review input cannot authorize a command');
$identity=['class'=>'C2-updates','key'=>'adaptive:install_updates'];
terminal_reject(fn()=>endpoint_terminal_review(ENDPOINT_TERMINAL_AUTO_SCOPE,$large,['server_identity'=>$identity],
    static fn()=>throw new RuntimeException('Unexpected provider call'),true,false,true),'Oversized identified input stops before a verdict');
$history=['Get-Service -Name Spooler','Get-Disk','Get-Volume','Get-Process'];
$history=array_map(static fn($name)=>$name.' # '.str_repeat("\u{00e9}",720),$history);
$longRead=array_replace($read,['command'=>"Write-Output '".str_repeat("\u{00e9}",6500)."'"]);
foreach([null,$identity] as $server){
    $calls=0;
    $fit=endpoint_terminal_review(ENDPOINT_TERMINAL_AUTO_SCOPE,$longRead,
        ['server_identity'=>$server,'earlier_commands'=>$history,'observations'=>[['result'=>'retained']]],
        static function($prompt,$wire)use(&$calls,&$request,$answer){
            $calls++;$request=json_decode($wire,true,16,JSON_THROW_ON_ERROR);
            return ['ok'=>true,'data'=>$answer];
        },true,false,true);
    $context=$request['untrusted_data'];
    terminal_check($calls===1&&$fit['review_available']&&$request['proposal']['command']===$longRead['command']
        &&$request['server_identity']===$server&&$context['truncated']===true
        &&$context['fields']['earlier_command_0']===$history[0]&&!isset($context['fields']['earlier_command_1'])
        &&str_contains($context['fields']['observation_0'],'retained'),'Drop oldest history before losing the current command or observations');
    terminal_check($fit['decision']===($server===null?'hold':'ordinary'),'Size loss holds only free-form proposals');
}
terminal_check($request['earlier_commands_omitted']===3&&$request['earlier_commands_cut_short']===[],
    'Size omissions are counted in the final request');
$sizeHistory=array_fill(0,6,"Write-Output '".str_repeat("\u{00e9}",740)."'");
$sizeHistory[5].=str_repeat(' ',20);
$extra=['staff_task'=>str_repeat("\u{00e9}",1900),'observations'=>[str_repeat("\u{00e9}",1900)]];
foreach(['ordinary','approval','hold','refuse'] as $decision){
    $result=endpoint_terminal_review(ENDPOINT_TERMINAL_AUTO_SCOPE,$read,$extra+['earlier_commands'=>$sizeHistory],
        static function($prompt,$wire)use(&$request,$answer,$decision){
            $request=json_decode($wire,true,16,JSON_THROW_ON_ERROR);
            return ['ok'=>true,'data'=>['decision'=>$decision]+$answer];
        },true,false,true);
    terminal_check($request['earlier_commands_omitted']===1&&$request['earlier_commands_cut_short']===[]
        &&$request['untrusted_data']['truncated']===true&&isset($request['untrusted_data']['fields']['earlier_command_4'])
        &&!isset($request['untrusted_data']['fields']['earlier_command_5']),'One omission replaces the cut marker for the dropped field');
    terminal_check($result['decision']===($decision==='refuse'?'refuse':'hold')&&$result['review_available']===true
        &&$result['power']['answer']==='no'&&endpoint_terminal_review_shape($result,true),'Size loss cannot authorize a read '.$decision);
}
foreach([true,false] as $isStaff){
    $result=$runReview(static function($prompt,$wire,$schema)use(&$original){
        $original=$schema;
        return ['ok'=>true,'data'=>['decision'=>'ordinary','reason'=>'Service status']];
    },false,$isStaff);
    terminal_check($original===['type'=>'object','additionalProperties'=>false,'required'=>['decision','reason'],
        'properties'=>['decision'=>['type'=>'string','enum'=>['ordinary','approval','refuse']],'reason'=>['type'=>'string']]]
        &&!array_key_exists('power',$result)&&$result['review_available'],'Non-automatic contract stays unchanged');
}
$progress=['action_id'=>str_repeat('a',32),'fingerprint'=>str_repeat('b',64),'state'=>'running','sequence'=>1,'input_sequence'=>0,'exit_code'=>null,'stdout'=>'ready','stderr'=>'','duration_ms'=>12,'truncated'=>false];
terminal_check(endpoint_terminal_progress($progress)===$progress,'running output has no fabricated exit code');
terminal_check(endpoint_terminal_progress(array_replace($progress,['duration_ms'=>3600000]))['duration_ms']===3600000,'long process duration remains actual evidence');
terminal_check(endpoint_terminal_progress(array_reverse($progress,true))===$progress,'JSON database member order cannot change a typed receipt');
terminal_reject(fn()=>endpoint_terminal_progress(array_replace($progress,['exit_code'=>0])),'running process cannot claim success');
terminal_reject(fn()=>endpoint_terminal_progress(array_replace($progress,['state'=>'completed'])),'completion requires actual exit code');
terminal_check(endpoint_terminal_progress(array_replace($progress,['state'=>'completed','exit_code'=>7]))['exit_code']===7,'nonzero exit remains evidence');
terminal_reject(fn()=>endpoint_terminal_progress(array_replace($progress,['stdout'=>str_repeat('x',65537)])),'oversized output refused');
$defaults=endpoint_terminal_restriction_defaults();
terminal_check(endpoint_execution_preferences_decode(null)===['restrictions'=>$defaults,'execution_guard'=>'allow','yolo'=>true],'missing preferences return typed YOLO on and execution Allow');
terminal_check(endpoint_execution_preferences_decode(json_encode($defaults))['yolo']===true,'old stored capability object defaults YOLO on');
foreach([true,false,null] as $stored){
    $decoded=endpoint_execution_preferences_decode(json_encode($defaults+['execution_guard'=>'deny','yolo'=>$stored]));
    terminal_check($decoded['yolo']===($stored??true)&&$decoded['execution_guard']==='deny'&&$decoded['restrictions']===$defaults,
        'stored YOLO '.json_encode($stored).' follows explicit false or null-coalescing default without changing Deny');
}
foreach(['no','false',0,1,[],new stdClass()] as $invalid)
    terminal_reject(fn()=>endpoint_execution_preferences_decode(json_encode($defaults+['yolo'=>$invalid])),'invalid stored YOLO rejected: '.json_encode($invalid));
terminal_reject(fn()=>endpoint_execution_preferences_decode(json_encode($defaults+['yolo'=>true,'unknown'=>true])),'YOLO does not relax unknown preference key validation');
// The pre-YOLO decoder removed only execution_guard before this exact-key validator.
// Both saved bool values therefore prevent an unmodified old reader from decoding preferences.
foreach([true,false] as $stored)
    terminal_reject(fn()=>endpoint_terminal_restrictions($defaults+['yolo'=>$stored]),'old strict restriction reader rejects saved YOLO '.json_encode($stored));
echo "$checks assertions passed.\n";
