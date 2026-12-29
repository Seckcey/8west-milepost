<?php
/** Version 2 answers in the host: four labs, API key or subscription, runner configuration, receipts and
 * AI staff spend. Signed 8 West ID replies, lab replies and the runner are in-process fixtures. No network. */
declare(strict_types=1);
if(PHP_SAPI!=='cli')exit(2);
$lib=sys_get_temp_dir().'/milepost-ai-v2-'.bin2hex(random_bytes(8));
mkdir($lib.'/tenant_ai',0700,true);
$files=['ai.php','ai_assistant_routing.php','ai_staff.php','tenancy.php','automation_approval.php','westy_credentials.php','westy_autonomy.php','westy_threat.php','westy_threat_checks.php','westy_crash_checks.php','westy_memory_test.php','westy_memory_follow.php','westy_threat_describe.php',
    'westy_recipe_allow.php','script_catalog_pins.php','westy_workflow_policy.php','westy_probe_policy.php','westy_sponsor.php','westy_stop.php','westy_untrusted.php',
    'endpoint_terminal_policy.php','tenant_ai/tenant_ai_contract.php','tenant_ai/tenant_ai_client.php','tenant_ai/tenant_ai_provider.php','tenant_ai/tenant_ai_runner.php'];
register_shutdown_function(static function()use($lib,$files):void{
    foreach([...$files,'bootstrap.php'] as $file)if(is_file($lib.'/'.$file))unlink($lib.'/'.$file);
    rmdir($lib.'/tenant_ai');rmdir($lib);
});
foreach($files as $file)copy(__DIR__.'/../lib/'.$file,$lib.'/'.$file);
file_put_contents($lib.'/bootstrap.php','<?php');
// Only the three network boundaries are replaced in the private copy: 8 West ID, the lab and the runner.
foreach(['client'=>["'westy_tenant_ai_http'","'v2_id_http'"],'provider'=>["'westy_tenant_ai_provider_http'","'v2_lab_http'"],
    'runner'=>[':westy_tenant_ai_runner_http($config,$request)',':v2_runner_http($config,$request)']] as $file=>[$old,$new]){
    $path=$lib.'/tenant_ai/tenant_ai_'.$file.'.php';
    $source=str_replace($old,$new,file_get_contents($path),$count);
    if($count!==1)throw new LogicException('Missing synthetic transport boundary in '.$file);
    file_put_contents($path,$source);
}
function db():PDO{return $GLOBALS['fixturePdo'];}
function cfg(string $name,mixed $default=null):mixed{return $GLOBALS['CONFIG'][$name]??$default;}
function westy_policy_read(PDO $p,bool $lock=false):array{return [];}
function westy_queue_item_for_session(PDO $p,int $id):?array{return null;}
require $lib.'/ai.php';require $lib.'/ai_staff.php';require $lib.'/endpoint_terminal_policy.php';
$checks=0;
function v2_check(bool $ok,string $label):void{if(!$ok)throw new RuntimeException('FAIL '.$label);++$GLOBALS['checks'];echo "PASS $label\n";}

const V2_RATES=['input'=>2000000,'cached_input'=>500000,'cache_write'=>0,'cache_write_1h'=>0,'output'=>6000000];
const V2_CONNECTION='c_'.'synthetic-runner-connection-reference-000001';
const V2_RUNNER=['url'=>'unix:/run/8west-subscription-runner/runner.sock','app'=>'milepost','secret'=>
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'];
function v2_info(array $over=[]):array
{
    return $over+['label'=>'Synthetic model','efforts'=>['low','high'],'default_effort'=>'low','max_input_tokens'=>200000,
        'max_output_tokens'=>16000,'capabilities'=>['text','structured','tools','image'],'rates'=>V2_RATES,'rates_basis'=>'provider'];
}
/** The selections 8 West ID can answer with in this suite. */
function v2_answers():array
{
    $subscription=['rates'=>null,'rates_basis'=>'subscription','capabilities'=>['text','structured','tools']];
    return [
        'v1'=>['version'=>1,'provider'=>'openai','model'=>'gpt-6-luna','effort'=>'low','catalog'=>WESTY_TENANT_AI_CATALOG],
        'xai'=>['version'=>2,'provider'=>'xai','auth'=>'api_key','model'=>'grok-4-7','effort'=>'high',
            'model_info'=>v2_info(['label'=>'Grok 4.7']),'key'=>'xai-'.str_repeat('synthetic',4)],
        'no_structured'=>['version'=>2,'provider'=>'xai','auth'=>'api_key','model'=>'grok-text-only','effort'=>'low',
            'model_info'=>v2_info(['capabilities'=>['text','tools']]),'key'=>'xai-'.str_repeat('synthetic',4)],
        'google'=>['version'=>2,'provider'=>'google','auth'=>'api_key','model'=>'gemini-3-pro','effort'=>'low',
            'model_info'=>v2_info(['label'=>'Gemini 3 Pro','max_output_tokens'=>4000]),'key'=>'AIza'.str_repeat('Synthetic',4)],
        'unpriced'=>['version'=>2,'provider'=>'openai','auth'=>'api_key','model'=>'gpt-9-unlisted','effort'=>'low',
            'model_info'=>v2_info(['rates'=>null,'rates_basis'=>'unknown']),'key'=>'sk-'.str_repeat('synthetic',4)],
        'subscription'=>['version'=>2,'provider'=>'openai','auth'=>'subscription','model'=>'gpt-6.2-sol','effort'=>'low',
            'model_info'=>v2_info($subscription),'runner'=>['connection'=>V2_CONNECTION]],
        'claude_plan'=>['version'=>2,'provider'=>'anthropic','auth'=>'subscription','model'=>'claude-opus-5-5','effort'=>'low',
            'model_info'=>v2_info($subscription),'runner'=>['connection'=>V2_CONNECTION]],
        // Reviewed (frozen catalog) models, by version 1 and by version 2 on each auth mode.
        'v1_sol'=>['version'=>1,'provider'=>'openai','model'=>'gpt-6.1-sol','effort'=>'medium','catalog'=>WESTY_TENANT_AI_CATALOG],
        'v1_opus'=>['version'=>1,'provider'=>'anthropic','model'=>'claude-opus-5-5','effort'=>'low','catalog'=>WESTY_TENANT_AI_CATALOG],
        'sol_key'=>['version'=>2,'provider'=>'openai','auth'=>'api_key','model'=>'gpt-6.1-sol','effort'=>'high','model_info'=>v2_info()],
        'luna_key'=>['version'=>2,'provider'=>'openai','auth'=>'api_key','model'=>'gpt-6-luna','effort'=>'low','model_info'=>v2_info()],
        'luna_plan'=>['version'=>2,'provider'=>'openai','auth'=>'subscription','model'=>'gpt-6-luna','effort'=>'low',
            'model_info'=>v2_info($subscription),'runner'=>['connection'=>V2_CONNECTION]],
        'sonnet_key'=>['version'=>2,'provider'=>'anthropic','auth'=>'api_key','model'=>'claude-sonnet-5-5','effort'=>'high',
            'model_info'=>v2_info(['label'=>'Claude Sonnet 5.5'])],
        'sonnet_plan'=>['version'=>2,'provider'=>'anthropic','auth'=>'subscription','model'=>'claude-sonnet-5-5','effort'=>'high',
            'model_info'=>v2_info($subscription),'runner'=>['connection'=>V2_CONNECTION]],
        // Models outside the catalog, with the prices 8 West ID can sign for an API key.
        'xai_other'=>['version'=>2,'provider'=>'xai','auth'=>'api_key','model'=>'grok-4-7-fast','effort'=>'low',
            'model_info'=>v2_info(),'key'=>'xai-'.str_repeat('synthetic',4)],
        'estimated'=>['version'=>2,'provider'=>'google','auth'=>'api_key','model'=>'gemini-3-flash','effort'=>'low',
            'model_info'=>v2_info(['rates_basis'=>'estimate']),'key'=>'AIza'.str_repeat('Synthetic',4)],
        'free'=>['version'=>2,'provider'=>'openai','auth'=>'api_key','model'=>'gpt-9-free','effort'=>'low',
            'model_info'=>v2_info(['rates'=>array_fill_keys(array_keys(V2_RATES),0)]),'key'=>'sk-'.str_repeat('synthetic',4)],
        'cached_dearer'=>['version'=>2,'provider'=>'google','auth'=>'api_key','model'=>'gemini-3-cache','effort'=>'low',
            'model_info'=>v2_info(['rates'=>['cached_input'=>5000000]+V2_RATES]),'key'=>'AIza'.str_repeat('Synthetic',4)],
    ];
}
function v2_use(string $answer,?array $runner=null):void
{
    // `roles` maps a role to the answer its override uses, in the order of WESTY_TENANT_AI_ROLES.
    // `pinned` answers a base status request that names its expected revision (the re-check after a comparison).
    // `role_down` is a role 8 West ID cannot answer for, and `role_revision` the revision its role answers carry.
    // `role_fail` maps a role to how many of its next requests fail, and `bump_at` is the request (counted
    // from 1) from which every answer carries the next revision. `requests` lists every request as [action, role].
    $GLOBALS['v2']=['answer'=>$answer,'revision'=>($GLOBALS['v2']['revision']??10)+1,'lab'=>[],'runner'=>[],'usage'=>true,'resolve'=>null,'roles'=>[],
        'pinned'=>null,'role_down'=>null,'role_fail'=>[],'bump_at'=>null,'role_revision'=>null,'requests'=>[],'data'=>['decision'=>'ordinary'],
        'id_down'=>false,'lab_status'=>200];
    $GLOBALS['CONFIG']['tenant_ai']=['enabled'=>true,'service_secret'=>str_repeat('a',64)]+($runner===null?[]:['runner'=>$runner]);
    $GLOBALS['CONFIG']['ai']=['enabled'=>true,'max_tokens'=>8000,'rate_limit'=>20];
}
function v2_id_http(array $headers,string $body):array
{
    $f=&$GLOBALS['v2'];
    $request=json_decode($body,true,16,JSON_THROW_ON_ERROR);
    $headers=array_column(array_map(static fn($h)=>explode(': ',$h,2),$headers),1,0);
    $stamp=$headers['X-8W-AI-Timestamp'];$nonce=$headers['X-8W-AI-Nonce'];$secret=str_repeat('a',64);
    if(!westy_tenant_ai_valid_signature($headers['X-8W-AI-Signature'],'request',$stamp,$nonce,$body,$secret))throw new LogicException('Invalid fixture request');
    // The request is the same for both answer versions.
    if($request['version']!==1)throw new LogicException('The request format must not change');
    $role=$request['role']??null;$override=$role!==null&&isset($f['roles'][$role]);
    $f['requests'][]=[$request['action'],$role];
    if($role===null && $f['id_down'])return ['status'=>503,'body'=>'','signature'=>''];
    if($f['bump_at']!==null&&count($f['requests'])===$f['bump_at'])++$f['revision'];
    if($role!==null&&$role===$f['role_down'])return ['status'=>503,'body'=>'','signature'=>''];
    if($role!==null&&($f['role_fail'][$role]??0)>0){--$f['role_fail'][$role];return ['status'=>503,'body'=>'','signature'=>''];}
    $name=$override?$f['roles'][$role]:($request['action']==='resolve'&&$f['resolve']!==null?$f['resolve']:$f['answer']);
    if($role===null&&$request['action']==='status'&&$request['expected_revision']!==null&&$f['pinned']!==null)$name=$f['pinned'];
    $answer=v2_answers()[$name];$key=$answer['key']??null;$runner=$answer['runner']??null;unset($answer['key'],$answer['runner']);
    $reply=['version'=>$answer['version'],'app'=>'milepost','tenant_id'=>41,'tenant_slug'=>'synthetic','local_tenant_key'=>$f['reply_local_tenant_key']??$request['local_tenant_key'],
        'status'=>'active','revision'=>$f['revision'],'credential_version'=>1,'role_overrides'=>array_keys($f['roles'])]+$answer;
    if($role!==null)$reply+=['role'=>$role,'role_source'=>$override?'override':'base','base_provider'=>v2_answers()[$f['answer']]['provider']];
    if($role!==null&&$f['role_revision']!==null)$reply['revision']=$f['role_revision'];
    if($request['action']==='resolve'){
        if($runner!==null)$reply['runner']=$runner;
        else $reply['api_key']=$key??($answer['provider']==='anthropic'?'sk-ant-api-':'sk-').str_repeat('synthetic',4);
    }
    $raw=json_encode($reply,JSON_THROW_ON_ERROR);
    return ['status'=>200,'body'=>$raw,'signature'=>westy_tenant_ai_signature('response',$stamp,$nonce,$raw,$secret,200)];
}
function v2_lab_http(array $selection,array $body,bool $countOnly=false):array
{
    $f=&$GLOBALS['v2'];
    [$url,$headers]=westy_tenant_ai_endpoint(westy_tenant_ai_route($selection),$selection['api_key']??null);
    $f['lab'][]=['provider'=>$selection['provider'],'url'=>$url,'auth_header'=>explode(':',$headers[1])[0],'body'=>$body,'role'=>$selection['role']??null];
    if($f['lab_status']!==200)return ['status'=>$f['lab_status'],'body'=>'{}'];
    $text=json_encode($f['data'],JSON_THROW_ON_ERROR);
    if($selection['provider']==='google'){
        $reply=['modelVersion'=>$selection['model'],'candidates'=>[['finishReason'=>'STOP','content'=>['role'=>'model','parts'=>[['text'=>$text]]]]],
            'usageMetadata'=>['promptTokenCount'=>100,'candidatesTokenCount'=>10,'totalTokenCount'=>110]];
    }elseif($selection['provider']==='anthropic'){
        $reply=['model'=>$selection['model'],'stop_reason'=>'end_turn','content'=>[['type'=>'text','text'=>$text]],
            'usage'=>['input_tokens'=>100,'output_tokens'=>10]];
    }else{
        $reply=['model'=>$selection['model'],'status'=>'completed','output'=>[['type'=>'message','content'=>[['type'=>'output_text','text'=>$text]]]],
            'usage'=>['input_tokens'=>100,'output_tokens'=>10,'total_tokens'=>110,'input_tokens_details'=>['cached_tokens'=>0,'cache_write_tokens'=>0]]];
    }
    return ['status'=>200,'body'=>json_encode($reply,JSON_THROW_ON_ERROR)];
}
function v2_runner_http(array $config,array $request):array
{
    $f=&$GLOBALS['v2'];
    $f['runner'][]=['config'=>$config,'request'=>$request];
    return ['status'=>200,'body'=>json_encode(['ok'=>true,'model'=>$request['model'],'text'=>json_encode($f['data']),
        'tool_calls'=>[],'usage'=>$f['usage']?['input'=>5200,'cached_input'=>0,'output'=>40]:null],JSON_THROW_ON_ERROR)];
}

$p=$fixturePdo=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$p->exec("CREATE TABLE ai_staff_members(id INT,tenant_id INT,role_key TEXT,status TEXT); INSERT INTO ai_staff_members VALUES(1,1,'l1_tech','active'),(3,1,'supervisor','active');
    CREATE TABLE automation_approval_decisions(id INTEGER PRIMARY KEY,tenant_id INT,subject_type TEXT,subject_id INT,fingerprint TEXT,decision TEXT,
        note TEXT,decided_by INT,decided_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE ai_staff_caps(tenant_id INT,case_micro_usd INT,client_month_micro_usd INT,tenant_day_micro_usd INT,device_day_actions INT,client_day_actions INT,tenant_day_actions INT);
    INSERT INTO ai_staff_caps VALUES(1,5000000,20000000,10000000,3,10,30);
    CREATE TABLE agents(id INT,tenant_id INT,client_id INT); INSERT INTO agents VALUES(1,1,NULL);
    CREATE TABLE westy_diag_sessions(id INT,tenant_id INT,user_id INT,agent_id INT,workflow_key TEXT);
    INSERT INTO westy_diag_sessions VALUES(11,1,5,1,'case-one');
    CREATE TABLE westy_alert_workflows(tenant_id INT,session_id INT);
    CREATE TABLE ai_spend_ledger(id INTEGER PRIMARY KEY,tenant_id INT,ai_staff_id INT,on_behalf_of_user_id INT,case_owner_user_id INT,
        session_id INT,case_key TEXT,client_id INT,agent_id INT,purpose TEXT CHECK(purpose IN ('planner','reviewer','supervisor')),provider TEXT,
        model TEXT,ai_revision INT,reserve_micro_usd INT,cost_micro_usd INT,usage_json TEXT,settled_at TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
$schema=['type'=>'object','properties'=>['decision'=>['type'=>'string']],'required'=>['decision'],'additionalProperties'=>false];

tenant_scope(1,static function()use($p,$schema):void{
    $f=&$GLOBALS['v2'];
    $ask=static fn(?array $selection=null):array=>ai_provider_complete('Synthetic system','Synthetic question',$schema,$selection??ai_resolve_selection([]));
    $last=static fn():array=>$p->query('SELECT * FROM ai_spend_ledger ORDER BY id DESC LIMIT 1')->fetch();
    $actor=ai_staff_member($p,'l1_tech')+['session_id'=>11,'agent_id'=>1];
    $staff=static fn(array $selection):array=>ai_staff_scope($p,$actor,
        static fn()=>ai_staff_complete($p,'planner','Synthetic system','Synthetic question',$schema,$selection));

    // ── Version 1 is unchanged ──
    v2_use('v1');
    $v1=ai_resolve_selection([]);
    v2_check($v1===['provider'=>'openai','model'=>'gpt-6-luna','effort'=>'low','_tenant_ai_revision'=>$f['revision'],'_tenant_ai_status'=>'active'],
        'a version 1 selection has exactly the fields it always had');
    v2_check(ai_provider_catalog()===['openai'=>['label'=>'OpenAI','default_model'=>'gpt-6-luna',
        'models'=>[['id'=>'gpt-6-luna','label'=>'gpt-6-luna','efforts'=>['low']]]]],'the version 1 picker entry is unchanged');
    v2_check(ai_enabled() && ai_provider_ready('openai') && !ai_provider_ready('xai') && ai_tenant_readiness(1)['ready']===true
        && !array_key_exists('auth',ai_tenant_readiness(1)),'version 1 readiness is unchanged and names no auth mode');
    $r=$ask();
    v2_check($r===['ok'=>true,'data'=>['decision'=>'ordinary'],'usage'=>['input'=>100,'cached_input'=>0,'cache_write'=>0,'cache_write_1h'=>0,'output'=>10],
        'cost_micro_usd'=>15,'provider'=>'openai','model'=>'gpt-6-luna','ai_revision'=>$f['revision']],'a version 1 call returns the same result and receipt, with no auth field');
    v2_check(count($f['lab'])===1 && $f['lab'][0]['url']==='https://api.openai.com/v1/responses' && $f['lab'][0]['body']['max_output_tokens']===8000
        && $f['runner']===[],'a version 1 call goes to the OpenAI Responses route with the configured output allowance');
    v2_check(ai_staff_reserve_amount($v1,'system','user',['type'=>'object'],8000)===['amount'=>4132],'a version 1 hold is the same number, with no extra fields');
    $r=$staff($v1);$row=$last();
    v2_check($r['ok'] && (int)$row['reserve_micro_usd']>0 && (int)$row['cost_micro_usd']===15 && $row['settled_at']!==null,'a version 1 AI staff call reserves and settles as before');
    v2_check(array_keys($r)===['ok','data','usage','cost_micro_usd','provider','model','ai_revision'],'a version 1 AI staff receipt has exactly the fields it always had');
    $rows=static fn():int=>(int)$p->query('SELECT COUNT(*) FROM ai_spend_ledger')->fetchColumn();
    $bytes=strlen('Synthetic system')+strlen('Synthetic question')+strlen(json_encode($schema,JSON_THROW_ON_ERROR))+1024;
    $refusal=static function(array $selection)use($schema):?string{
        try{ai_staff_reserve_amount($selection,'Synthetic system','Synthetic question',$schema,8000);return null;}
        catch(AiStaffRefused $e){return $e->getMessage();}
    };

    // ── Version 2, API key: xAI ──
    v2_use('xai');
    $xai=ai_resolve_selection([]);
    v2_check($xai['provider']==='xai' && $xai['model']==='grok-4-7' && $xai['_tenant_ai_auth']==='api_key'
        && $xai['_tenant_ai_model_info']['label']==='Grok 4.7' && !isset($xai['api_key']),'a version 2 xAI answer is accepted and carries no key');
    v2_check(ai_provider_catalog()===['xai'=>['label'=>'Grok (xAI)','default_model'=>'grok-4-7',
        'models'=>[['id'=>'grok-4-7','label'=>'Grok 4.7','efforts'=>['high']]]]],'the picker names the third lab and the model label from 8 West ID');
    $public=ai_tenant_readiness(1);
    v2_check($public['ready']===true && $public['auth']==='api_key' && $public['model_label']==='Grok 4.7'
        && !isset($public['api_key']) && !isset($public['model_info']) && ai_provider_ready('xai') && ai_enabled(),'readiness exposes the auth mode and label only');
    $r=$ask();
    v2_check($r['ok'] && $r['data']===['decision'=>'ordinary'] && $r['provider']==='xai' && $r['auth']==='api_key' && $r['cost_micro_usd']===260,
        'the xAI call succeeds and is priced from the rates in the signed answer');
    v2_check(count($f['lab'])===1 && $f['lab'][0]['url']==='https://api.x.ai/v1/responses' && $f['lab'][0]['auth_header']==='Authorization'
        && $f['lab'][0]['body']['model']==='grok-4-7' && $f['lab'][0]['body']['reasoning']['effort']==='high' && $f['runner']===[],
        'the xAI call is dispatched to the xAI Responses route with its own key');
    $hold=ai_staff_reserve_amount($xai,'Synthetic system','Synthetic question',$schema,8000);
    v2_check($hold['amount']>0 && $hold['estimate']===true && $hold['estimate_reasons']===['xai_reasoning'] && $hold['no_charge']===false,
        'an xAI hold is marked as an estimate');
    $r=$staff($xai);$row=$last();
    v2_check($r['ok'] && $row['provider']==='xai' && (int)$row['reserve_micro_usd']===$hold['amount'] && (int)$row['cost_micro_usd']===260
        && $row['settled_at']!==null,'an AI staff xAI call holds the estimate and settles at the known cost');
    v2_check($r['spend_hold']===['micro_usd'=>$hold['amount'],'estimate'=>true,'estimate_reasons'=>['xai_reasoning']],
        'the receipt says the xAI hold was an estimate, and why');

    // ── Version 2, API key: Gemini ──
    v2_use('google');
    $google=ai_resolve_selection([]);
    $r=$ask($google);
    v2_check($r['ok'] && $r['provider']==='google' && $r['auth']==='api_key' && is_int($r['cost_micro_usd']),'a version 2 Gemini answer is accepted and the call succeeds');
    v2_check(count($f['lab'])===1 && $f['lab'][0]['url']==='https://generativelanguage.googleapis.com/v1beta/models/gemini-3-pro:generateContent'
        && $f['lab'][0]['auth_header']==='x-goog-api-key' && $f['lab'][0]['body']['generationConfig']['maxOutputTokens']===4000,
        'the Gemini call is dispatched to generateContent, with the output allowance cut to the model limit');
    v2_check(ai_provider_catalog()['google']['label']==='Gemini (Google)','the picker names the fourth lab');
    // This model allows 4,000 output tokens, fewer than the configured 8,000.
    $hold=ai_staff_reserve_amount($google,'Synthetic system','Synthetic question',$schema,4000);
    v2_check($hold===['amount'=>(int)ceil(($bytes*2000000+4000*6000000)/1000000),'no_charge'=>false,'estimate'=>false,'estimate_reasons'=>[]]
        && $refusal($google)==='ai_spend_unavailable','a hold is priced at the model’s own smaller output limit, and more output than that cannot be reserved');
    $r=$staff($google);$row=$last();
    v2_check($r['ok'] && $row['provider']==='google' && (int)$row['reserve_micro_usd']===$hold['amount'] && (int)$row['cost_micro_usd']===$r['cost_micro_usd']
        && $row['settled_at']!==null && end($f['lab'])['body']['generationConfig']['maxOutputTokens']===4000
        && $r['spend_hold']===['micro_usd'=>$hold['amount'],'estimate'=>false,'estimate_reasons'=>[]],
        'an AI staff call on that model holds the smaller limit, sends the same limit and settles');

    // ── Version 2, API key with no known price: AI staff does not call it ──
    v2_use('unpriced');
    $unpriced=ai_resolve_selection([]);
    v2_check($refusal($unpriced)==='ai_spend_unavailable','an API key model with no known price cannot be reserved');
    $before=$rows();$r=$staff($unpriced);
    v2_check($r===['ok'=>false,'ai_staff_refusal'=>'ai_spend_unavailable'] && $rows()===$before && $f['lab']===[] && $f['runner']===[],
        'AI staff work on a model with no known price is refused with no hold, no ledger row and no call');
    $r=$ask($unpriced);
    v2_check($r['ok'] && $r['usage']!==null && $r['cost_micro_usd']===null && count($f['lab'])===1,'a person’s own request on that model still runs, and its cost stays unknown');

    // ── Version 2, API key with an estimated price: 8 West ID signs a published ceiling, so it is held ──
    v2_use('estimated');
    $estimated=ai_resolve_selection([]);
    $hold=ai_staff_reserve_amount($estimated,'Synthetic system','Synthetic question',$schema,8000);
    v2_check($hold===['amount'=>(int)ceil(($bytes*2000000+8000*6000000)/1000000),'no_charge'=>false,'estimate'=>true,'estimate_reasons'=>['estimated_rates']],
        'an estimated price is held at the signed rates and marked as an estimate');
    $r=$staff($estimated);$row=$last();
    v2_check($r['ok'] && $row['model']==='gemini-3-flash' && (int)$row['reserve_micro_usd']===$hold['amount'] && (int)$row['cost_micro_usd']===260
        && $row['settled_at']!==null && $r['spend_hold']===['micro_usd'=>$hold['amount'],'estimate'=>true,'estimate_reasons'=>['estimated_rates']],
        'an AI staff call on an estimated price runs, settles at the known cost and says its hold was an estimate');

    // ── Version 2, API key whose signed rates are zero: not priceable, and never "no charge" ──
    v2_use('free');
    $free=ai_resolve_selection([]);
    v2_check($free['_tenant_ai_auth']==='api_key' && $refusal($free)==='ai_spend_unavailable','an API key model with zero rates cannot be reserved');
    foreach(['input','output'] as $kind){
        $partial=$free;$partial['_tenant_ai_model_info']['rates']=[$kind=>0]+V2_RATES;
        v2_check($refusal($partial)==='ai_spend_unavailable','a zero '.$kind.' rate alone cannot be reserved');
    }
    $before=$rows();$r=$staff($free);
    v2_check($r===['ok'=>false,'ai_staff_refusal'=>'ai_spend_unavailable'] && $rows()===$before && $f['lab']===[],
        'AI staff work on a zero-rate API key is refused before any call');
    $refused=null;
    try{ai_staff_scope($p,$actor,static fn()=>ai_staff_spend_reserve($p,$actor,$free,'planner',['amount'=>0,'no_charge'=>true]));}
    catch(AiStaffRefused $e){$refused=$e->getMessage();}
    v2_check($refused==='ai_spend_unavailable' && $rows()===$before,'a zero hold marked no charge is refused for an API key');
    $r=$ask($free);
    v2_check($r['ok'] && $r['auth']==='api_key' && $r['usage']!==null && $r['cost_micro_usd']===null,'a zero-rate API key call has an unknown cost, never 0');
    $id=ai_staff_scope($p,$actor,static fn()=>ai_staff_spend_reserve($p,$actor,$free,'planner',['amount'=>1000]));
    ai_staff_spend_settle($p,$id,['provider'=>'openai','model'=>'gpt-9-free','auth'=>'api_key','cost_micro_usd'=>0,
        'usage'=>['input'=>100,'cached_input'=>0,'cache_write'=>0,'cache_write_1h'=>0,'output'=>10]],$free);
    $row=$last();
    v2_check((int)$row['id']===$id && (int)$row['reserve_micro_usd']===1000 && $row['cost_micro_usd']===null && $row['settled_at']===null,
        'a zero-rate API key receipt never settles a hold at 0');

    // ── A cached-input rate above the input rate is input too ──
    v2_use('cached_dearer');
    $hold=ai_staff_reserve_amount(ai_resolve_selection([]),'Synthetic system','Synthetic question',$schema,8000);
    v2_check($hold===['amount'=>(int)ceil(($bytes*5000000+8000*6000000)/1000000),'no_charge'=>false,'estimate'=>false,'estimate_reasons'=>[]],
        'the hold prices input at the dearest signed input rate, cached reads included');

    // ── Subscription with no runner configured: needs setup, never a fallback ──
    v2_use('subscription');
    $plan=ai_resolve_selection([]);
    v2_check($plan['_tenant_ai_auth']==='subscription' && $plan['_tenant_ai_model_info']['rates']===null,'a subscription answer is accepted');
    $public=ai_tenant_readiness(1);
    v2_check(!ai_enabled() && !ai_provider_ready('openai') && $public['ready']===false && $public['status']==='active' && $public['auth']==='subscription'
        && !str_contains(json_encode($public),V2_CONNECTION),'with no runner configured a subscription selection is not ready');
    $r=$ask($plan);
    v2_check($r['ok']===false && $r['reason']==='needs_setup' && $r['rejected_before_inference']===true && $r['usage']===null
        && $r['cost_micro_usd']===null && !isset($r['data']),'the call reports needs_setup');
    v2_check($f['lab']===[] && $f['runner']===[],'nothing was sent to a lab, a house key or a runner');
    $r=$staff($plan);$row=$last();
    v2_check($r['ok']===false && $r['reason']==='needs_setup' && (int)$row['reserve_micro_usd']===0 && (int)$row['cost_micro_usd']===0
        && $row['settled_at']!==null && $row['usage_json']===null,'an AI staff call that needs setup is released at zero');
    foreach([['url'=>'https://runner.example/turn']+V2_RUNNER,['secret'=>'short']+V2_RUNNER,array_diff_key(V2_RUNNER,['app'=>1]),[]] as $bad){
        v2_use('subscription',$bad);
        $r=$ask();
        v2_check(!ai_enabled() && $r['ok']===false && ($r['reason']??null)==='needs_setup' && $f['runner']===[] && $f['lab']===[],
            'a malformed runner setting is the same as none');
    }

    // ── Subscription with this host's runner configured ──
    v2_use('subscription',V2_RUNNER);
    $plan=ai_resolve_selection([]);
    v2_check(ai_enabled() && ai_provider_ready('openai') && ai_tenant_readiness(1)['ready']===true,'with a runner configured the subscription selection is ready');
    $r=$ask($plan);
    v2_check($r['ok'] && $r['data']===['decision'=>'ordinary'] && $r['auth']==='subscription' && $r['cost_micro_usd']===0
        && $r['usage']===['input'=>5200,'cached_input'=>0,'cache_write'=>0,'cache_write_1h'=>0,'output'=>40],'a subscription turn costs 0 and records its tokens');
    v2_check(count($f['runner'])===1 && $f['lab']===[] && $f['runner'][0]['config']===V2_RUNNER
        && $f['runner'][0]['request']['connection']===V2_CONNECTION && $f['runner'][0]['request']['provider']==='openai'
        && $f['runner'][0]['request']['model']==='gpt-6.2-sol' && !isset($f['runner'][0]['request']['api_key']),
        'the turn went to the runner with this host’s own settings and the connection reference, not to a lab');
    v2_check(!str_contains(json_encode($r),V2_CONNECTION) && !str_contains(json_encode($plan),V2_CONNECTION)
        && !str_contains(json_encode($r),V2_RUNNER['secret']),'neither the connection reference nor the runner secret is in a selection or a result');
    $hold=ai_staff_reserve_amount($plan,'system','user',$schema,8000);
    v2_check($hold===['amount'=>0,'no_charge'=>true,'estimate'=>false,'estimate_reasons'=>[]],'a subscription holds nothing');
    $r=$staff($plan);$row=$last();
    v2_check($r['ok'] && (int)$row['reserve_micro_usd']===0 && (int)$row['cost_micro_usd']===0 && $row['settled_at']!==null
        && json_decode($row['usage_json'],true)['input']===5200,'an AI staff subscription turn is recorded at zero cost with its tokens');
    $f['usage']=false;
    $r=$staff($plan);$row=$last();
    v2_check($r['ok'] && $r['usage']===null && $r['cost_micro_usd']===null && $row['cost_micro_usd']===null && $row['usage_json']===null
        && (int)$row['reserve_micro_usd']===0,'a subscription turn with no reported usage stays unknown, never invented');
    $refused=null;
    try{ai_staff_scope($p,$actor,static fn()=>ai_staff_spend_reserve($p,$actor,$v1,'planner',['amount'=>0]));}
    catch(AiStaffRefused $e){$refused=$e->getMessage();}
    v2_check($refused==='ai_spend_unavailable','a zero hold is still refused unless the signed selection has no charge');
    foreach([[$plan,['amount'=>0]],[$plan,['amount'=>500,'no_charge'=>true]],[$v1,['amount'=>0,'no_charge'=>true]],[$v1,['amount'=>500,'no_charge'=>true]]] as [$selection,$forged]){
        $refused=null;$before=$rows();
        try{ai_staff_scope($p,$actor,static fn()=>ai_staff_spend_reserve($p,$actor,$selection,'planner',$forged));}
        catch(AiStaffRefused $e){$refused=$e->getMessage();}
        v2_check($refused==='ai_spend_unavailable' && $rows()===$before,'no charge means a signed subscription holding exactly zero, and nothing else');
    }

    // ── A Claude plan uses the runner too, never the Messages API ──
    v2_use('claude_plan',V2_RUNNER);
    $r=$ask();
    v2_check($r['ok'] && count($f['runner'])===1 && $f['lab']===[] && $f['runner'][0]['request']['provider']==='anthropic','a Claude plan is sent to the runner');

    // ── The auth mode is part of the selection ──
    v2_use('xai',V2_RUNNER);
    $selection=ai_resolve_selection([]);
    $r=$ask(array_replace($selection,['_tenant_ai_auth'=>'subscription']));
    v2_check($r['ok']===false && $r['rejected_before_inference']===true && $f['lab']===[] && $f['runner']===[],'a selection whose auth mode differs from the signed answer is refused before inference');
    $stripped=array_diff_key($selection,['_tenant_ai_auth'=>1,'_tenant_ai_model_info'=>1]);
    $refused=null;try{ai_staff_reserve_amount($stripped,'system','user',$schema,8000);}catch(AiStaffRefused $e){$refused=$e->getMessage();}
    v2_check($refused==='ai_spend_unavailable','a model outside the frozen catalog with no signed description cannot be reserved');
    $refused=null;try{ai_staff_reserve_amount(array_replace($selection,['_tenant_ai_model_info'=>['label'=>'x']]),'system','user',$schema,8000);}
    catch(AiStaffRefused $e){$refused=$e->getMessage();}
    v2_check($refused==='ai_spend_unavailable','a malformed model description cannot be reserved');

    // ── Reviewer and Supervisor overrides on the new labs ──
    $roleCall=static fn(array $who,string $purpose,array $selection):array=>ai_staff_scope($p,$who,
        static fn()=>ai_staff_complete($p,$purpose,'Synthetic system','Synthetic question',$schema,$selection));
    $supervisorActor=ai_staff_member($p,'supervisor')+['session_id'=>11,'agent_id'=>1,'case_key'=>'case-one'];
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'xai','supervisor'=>'google'];
    $base=ai_resolve_selection([]);$reviewer=ai_resolve_selection([],'reviewer');$supervisor=ai_resolve_selection([],'supervisor');
    v2_check($base['provider']==='openai' && !array_key_exists('_tenant_ai_auth',$base) && !isset($base['_tenant_ai_role']),'the base selection stays version 1 while roles are overridden');
    v2_check($reviewer['provider']==='xai' && $reviewer['model']==='grok-4-7' && $reviewer['_tenant_ai_auth']==='api_key' && $reviewer['_tenant_ai_role']==='reviewer'
        && $reviewer['_tenant_ai_role_source']==='override' && $reviewer['_tenant_ai_base_provider']==='openai','a reviewer override on xAI is accepted against an OpenAI base');
    v2_check($supervisor['provider']==='google' && $supervisor['model']==='gemini-3-pro' && $supervisor['_tenant_ai_role']==='supervisor'
        && $supervisor['_tenant_ai_role_source']==='override' && $supervisor['_tenant_ai_base_provider']==='openai','a Supervisor override on Gemini is accepted against an OpenAI base');
    $hold=ai_staff_reserve_amount($reviewer,'Synthetic system','Synthetic question',$schema,8000);
    $r=$roleCall($actor,'reviewer',$reviewer);$row=$last();
    v2_check($r['ok'] && $row['purpose']==='reviewer' && $row['provider']==='xai' && (int)$row['ai_staff_id']===1 && (int)$row['reserve_micro_usd']===$hold['amount']
        && (int)$row['cost_micro_usd']===260 && count($f['lab'])===1 && $f['lab'][0]['url']==='https://api.x.ai/v1/responses' && $f['lab'][0]['role']==='reviewer'
        && $r['spend_hold']['estimate_reasons']===['xai_reasoning'],'the reviewer’s xAI call is held, sent to xAI as the reviewer and settled');
    $hold=ai_staff_reserve_amount($supervisor,'Synthetic system','Synthetic question',$schema,4000);
    $r=$roleCall($supervisorActor,'supervisor',$supervisor);$row=$last();
    v2_check($r['ok'] && $row['purpose']==='supervisor' && $row['provider']==='google' && (int)$row['ai_staff_id']===3 && (int)$row['reserve_micro_usd']===$hold['amount']
        && $row['settled_at']!==null && count($f['lab'])===2 && $f['lab'][1]['role']==='supervisor'
        && str_ends_with($f['lab'][1]['url'],'/models/gemini-3-pro:generateContent') && $f['lab'][1]['body']['generationConfig']['maxOutputTokens']===4000,
        'the Supervisor’s Gemini call is held at its own output limit, sent to Gemini as the Supervisor and settled');
    $before=$rows();
    $r=$roleCall($actor,'supervisor',$supervisor);
    v2_check($r===['ok'=>false,'ai_staff_refusal'=>'ai_actor_role'] && $rows()===$before && count($f['lab'])===2,'the L1 technician cannot spend on the Supervisor’s model');

    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'claude_plan'];
    $reviewer=ai_resolve_selection([],'reviewer');
    v2_check($reviewer['provider']==='anthropic' && $reviewer['_tenant_ai_auth']==='subscription' && $reviewer['_tenant_ai_role_source']==='override'
        && $reviewer['_tenant_ai_base_provider']==='openai' && !str_contains(json_encode($reviewer),V2_CONNECTION),'a reviewer override on a subscription is accepted and carries no connection reference');
    $r=$roleCall($actor,'reviewer',$reviewer);$row=$last();
    v2_check($r['ok'] && $r['auth']==='subscription' && $row['purpose']==='reviewer' && $row['provider']==='anthropic' && (int)$row['reserve_micro_usd']===0
        && (int)$row['cost_micro_usd']===0 && $f['lab']===[] && count($f['runner'])===1 && $f['runner'][0]['request']['provider']==='anthropic'
        && $f['runner'][0]['request']['connection']===V2_CONNECTION && $r['spend_hold']===['micro_usd'=>0,'estimate'=>false,'estimate_reasons'=>[]],
        'the reviewer’s subscription turn goes to the runner, holds nothing and is recorded at no charge');
    v2_use('v1');$f['roles']=['reviewer'=>'claude_plan'];
    $r=ai_provider_complete('Synthetic system','Synthetic question',$schema,ai_resolve_selection([],'reviewer'));
    v2_check($r['ok']===false && $r['reason']==='needs_setup' && $r['rejected_before_inference']===true && $f['lab']===[] && $f['runner']===[],
        'with no runner configured the reviewer’s subscription needs setup and nothing is sent, not even on the base key');

    // The same lab cannot review itself, whichever auth mode or answer version either side uses.
    foreach([['xai','reviewer','xai_other'],['google','supervisor','estimated'],['subscription','reviewer','sol_key'],['v1','supervisor','luna_plan']] as [$baseAnswer,$role,$override]){
        v2_use($baseAnswer,V2_RUNNER);$f['roles']=[$role=>$override];
        $picked=ai_resolve_selection([],$role);
        // A hand-built selection that claims the override is refused by the same signed check.
        $answer=v2_answers()[$override];
        $forged=['provider'=>$answer['provider'],'model'=>$answer['model'],'effort'=>$answer['effort'],'_tenant_ai_revision'=>$f['revision'],'_tenant_ai_status'=>'active',
            '_tenant_ai_auth'=>$answer['auth'],'_tenant_ai_model_info'=>$answer['model_info'],'_tenant_ai_role'=>$role,'_tenant_ai_role_source'=>'override',
            '_tenant_ai_base_provider'=>$answer['provider']];
        $r=ai_provider_complete('Synthetic system','Synthetic question',$schema,$forged);
        v2_check($picked['_tenant_ai_status']==='unavailable' && $picked['provider']==='' && !isset($picked['_tenant_ai_role']) && $r['ok']===false
            && $r['rejected_before_inference']===true && $f['lab']===[] && $f['runner']===[],
            'a '.$role.' override on the base lab ('.$baseAnswer.' with '.$override.') is refused and nothing is sent');
    }

    // ── Assistant approval: version 1 fingerprints are the ones origin/main computes ──
    $pinned=['provider'=>'openai','model'=>'gpt-6-luna','tenant_ai_effort'=>'low','system_prompt'=>'Pinned system prompt',
        'diag_prompt'=>'Pinned diagnostic prompt','script_types'=>['powershell','bash']];
    $legacy=array_replace($pinned,['provider'=>'anthropic','model'=>'claude-opus-4-8']);unset($legacy['tenant_ai_effort']);
    // Computed with portal/lib/ai.php at origin/main 7d5ee532da899036f142b98dca6886110f5d149e.
    v2_check(ai_assistant_fingerprint($pinned)==='f4765c032e3189be10eb4db4499a5422aa435e5964ec5c3a3aaf2a313ea8d4cc'
        && ai_assistant_fingerprint($legacy)==='8b58068a4fd20bb0b654e9cf1afd5b429a2225aad7ec5c2c2a047106cc3117f7'
        && ai_assistant_fingerprint($pinned+['tenant_ai_role_revision'=>8])==='5f5d252ea2c3ec9b5c5f5857874c10a6353e6b652b41b69930303160bad8e9c1',
        'version 1, legacy and role-bound fingerprints are byte-identical to origin/main');
    $byKey=ai_assistant_fingerprint($pinned+['tenant_ai_auth'=>'api_key']);$byPlan=ai_assistant_fingerprint($pinned+['tenant_ai_auth'=>'subscription']);
    v2_check(preg_match('/\A[0-9a-f]{64}\z/D',$byKey)===1 && preg_match('/\A[0-9a-f]{64}\z/D',$byPlan)===1
        && count(array_unique([$byKey,$byPlan,ai_assistant_fingerprint($pinned)]))===3,'version 2 material binds its auth mode into the fingerprint');
    v2_check(ai_assistant_fingerprint($pinned+['tenant_ai_auth'=>'other'])==='' && ai_assistant_fingerprint($pinned+['tenant_ai_auth'=>null])==='',
        'an auth mode that is not an API key or a subscription has no fingerprint');
    v2_use('v1');
    v2_check(array_keys(ai_assistant_material())===['provider','model','system_prompt','diag_prompt','script_types','tenant_ai_effort'],
        'version 1 approval material has exactly the fields it always had');
    $v1Material=ai_assistant_material();
    v2_check(ai_assistant_role_material($v1Material)===$v1Material && ai_assistant_fingerprint($v1Material,true)===ai_assistant_fingerprint($v1Material)
        && ai_assistant_review_context()['subject']===$v1Material,'a version 1 answer adds no auth mode to the current material, its fingerprint or the reviewed subject');
    // The base material is the pinned S1 function; the current material adds the auth mode of a version 2 answer.
    v2_use('luna_key');$keyBase=ai_assistant_material();$keyMaterial=ai_assistant_role_material($keyBase);$keyFp=ai_assistant_fingerprint($keyBase,true);
    v2_use('luna_plan');$planBase=ai_assistant_material();$planMaterial=ai_assistant_role_material($planBase);$planFp=ai_assistant_fingerprint($planBase,true);
    v2_check($keyBase===$v1Material && $planBase===$v1Material && $keyMaterial===$v1Material+['tenant_ai_auth'=>'api_key']
        && $planMaterial===$v1Material+['tenant_ai_auth'=>'subscription'] && ai_assistant_review_context()['subject']===$planMaterial,
        'the same model by version 2 API key and by subscription differs only in its auth mode');
    v2_check($keyFp===ai_assistant_fingerprint($keyMaterial) && $planFp===ai_assistant_fingerprint($planMaterial)
        && count(array_unique([$keyFp,$planFp,ai_assistant_fingerprint($v1Material)]))===3 && ai_assistant_approval_state()['fingerprint']===$planFp,
        'every current fingerprint of a version 2 answer binds its auth mode');

    // Role routing is composed only with an answer that agrees with the material, auth mode included.
    $v1Status=['status'=>'active','revision'=>5,'provider'=>'openai','model'=>'gpt-6-luna','effort'=>'low','role_overrides'=>['reviewer']];
    $planStatus=$v1Status+['auth'=>'subscription','model_info'=>v2_info(['rates'=>null,'rates_basis'=>'subscription'])];
    $byKeyMaterial=$pinned+['tenant_ai_auth'=>'api_key'];
    v2_check(ai_assistant_role_material($pinned,$v1Status)===$pinned+['tenant_ai_role_revision'=>5]
        && ai_assistant_role_material($pinned,$planStatus)===$pinned+['tenant_ai_auth'=>'subscription','tenant_ai_role_revision'=>5]
        && ai_assistant_role_material($byKeyMaterial,array_replace($planStatus,['auth'=>'api_key']))===$byKeyMaterial+['tenant_ai_role_revision'=>5],
        'current material takes the auth mode of a version 2 answer, and the routing revision while roles are overridden');
    v2_check(ai_assistant_role_material($byKeyMaterial,$planStatus)===$byKeyMaterial+['tenant_ai_role_revision'=>null]
        && ai_assistant_fingerprint(ai_assistant_role_material($byKeyMaterial,$planStatus))===''
        && ai_assistant_role_material($byKeyMaterial,$v1Status)===$byKeyMaterial+['tenant_ai_role_revision'=>null]
        && ai_assistant_role_material($pinned,array_replace($planStatus,['model'=>'gpt-9-unlisted']))===$pinned+['tenant_ai_role_revision'=>null],
        'an answer on another auth mode, of another version or for another model cannot authorize the material');

    // The pure comparison alone: an approval of the pinned version 1 material, against version 2 material.
    $history=[['id'=>7,'fingerprint'=>ai_assistant_fingerprint($pinned),'decision'=>'approved']];
    $sol=array_replace($pinned,['model'=>'gpt-6.1-sol','tenant_ai_effort'=>'medium']);
    v2_check(ai_assistant_prior_approval_same_behavior($history,$sol) && ai_assistant_prior_approval_same_behavior($history,$sol+['tenant_ai_auth'=>'api_key'])
        && ai_assistant_prior_approval_same_behavior($history,array_replace($sol,['provider'=>'anthropic','model'=>'claude-opus-5-5'])+['tenant_ai_auth'=>'api_key']),
        'a version 1 approval is recognized for a reviewed model, by version 1 and by a version 2 API key, of any lab as on main');
    v2_check(!ai_assistant_prior_approval_same_behavior($history,$sol+['tenant_ai_auth'=>'subscription'])
        && !ai_assistant_prior_approval_same_behavior($history,array_replace($sol,['model'=>'gpt-9-unlisted'])+['tenant_ai_auth'=>'api_key'])
        && !ai_assistant_prior_approval_same_behavior($history,array_replace($sol,['provider'=>'google','model'=>'gemini-3-pro'])+['tenant_ai_auth'=>'api_key']),
        'it is not recognized for a subscription, nor for a version 2 model outside the catalog');
    // The two oldest fingerprint shapes name no effort and no auth mode: both were approved on an API key.
    $noEffort=$pinned;unset($noEffort['tenant_ai_effort']);
    foreach(['a reviewed model'=>$noEffort,'a house model'=>$legacy] as $kind=>$old){
        $history=[['id'=>9,'fingerprint'=>ai_assistant_fingerprint($old),'decision'=>'approved']];
        v2_check(ai_assistant_prior_approval_same_behavior($history,$sol) && ai_assistant_prior_approval_same_behavior($history,$sol+['tenant_ai_auth'=>'api_key'])
            && !ai_assistant_prior_approval_same_behavior($history,$sol+['tenant_ai_auth'=>'subscription']),
            'an approval with no effort in its fingerprint, on '.$kind.', carries to an API key and never to a subscription');
    }
    $history=[['id'=>8,'fingerprint'=>$byPlan,'decision'=>'approved']];
    v2_check(ai_assistant_prior_approval_same_behavior($history,$sol+['tenant_ai_auth'=>'subscription'])
        && !ai_assistant_prior_approval_same_behavior($history,$sol+['tenant_ai_auth'=>'api_key']) && !ai_assistant_prior_approval_same_behavior($history,$sol),
        'a subscription approval is recognized only for a subscription');
    v2_check(!ai_assistant_prior_approval_same_behavior($history,array_replace($sol,['provider'=>'anthropic','model'=>'claude-opus-5-5'])+['tenant_ai_auth'=>'subscription']),
        'a subscription approval made with one lab is not recognized for another lab’s subscription');

    // ── Assistant approval: activation and carry-forward need a reviewed model on both sides ──
    $decide=static function(string $fingerprint,string $decision='approved')use($p):void{
        $p->prepare("INSERT INTO automation_approval_decisions(tenant_id,subject_type,subject_id,fingerprint,decision,note,decided_by) VALUES(1,'assistant',1,?,?,'',5)")
            ->execute([$fingerprint,$decision]);
    };
    $decisions=static fn():int=>(int)$p->query('SELECT COUNT(*) FROM automation_approval_decisions')->fetchColumn();
    $on=static function(string $answer):array{v2_use($answer,V2_RUNNER);return ai_assistant_approval_state();};
    $is=static fn(array $s,string $state,string $source):bool=>$s['state']===$state && $s['source']===$source
        && ($s['ai_revision']!==null)===($source==='tenant_ai_activation') && ai_assistant_gate($s['state'])['ok']===($state==='approved');
    $review=static function(string $answer):array{v2_use($answer,V2_RUNNER);return ai_assistant_review_context();};

    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'sonnet_key'];
    foreach(['claim','start'] as $phase){
        $f['requests']=[];
        ai_tenant_context_memo_scope(static function()use(&$f,$is,$phase):void{
            $base=ai_tenant_context();
            $first=ai_assistant_approval_state();
            v2_check($is($first,'approved','tenant_ai_activation')&&ai_assistant_approval_state()===$first
                &&ai_tenant_context(2)['status']==='unavailable'
                &&ai_tenant_context(null,$base['revision'])===$base
                &&$f['requests']===[['status',null],['status','reviewer']],$phase.' scope reads one signed base and one override for its tenant');
        });
    }
    $f['requests']=[];ai_tenant_context();ai_tenant_context();
    v2_check($f['requests']===[['status',null],['status',null]],'status reads outside the transaction scope stay independent');
    $f['requests']=[];$f['role_fail']=['reviewer'=>1];
    try{ai_tenant_context_memo_scope(static function()use(&$f):void{
        $revision=$f['revision'];
        v2_check(ai_tenant_context(null,$revision,'status','reviewer')['status']==='unavailable'
            &&ai_tenant_context(null,$revision,'status','reviewer')['status']==='active','a failed signed status can recover in the same scope');
        foreach([1,2] as $i)ai_tenant_context(null,$revision,'resolve');
        v2_check($f['requests']===[['status','reviewer'],['status','reviewer'],['resolve',null],['resolve',null]],'credential resolutions always use the transport');
        throw new DomainException('fixture rollback');
    });}catch(DomainException $e){if($e->getMessage()!=='fixture rollback')throw $e;}
    ai_tenant_context(null,$f['revision'],'status','reviewer');
    v2_check(count($f['requests'])===5,'rollback discards every status answer');
    $f['requests']=[];$f['role_fail']=['reviewer'=>1];
    ai_tenant_context_memo_scope(static function()use(&$f):void{
        $memo=ai_tenant_context_memo_scope();$memo['terminal_send_deadline']=123;
        ai_tenant_context(null,$f['revision'],'status','reviewer');
        v2_check(($memo['terminal_send_deadline']??null)===123,'an ID failure preserves the terminal ownership transport budget');
        $base=ai_tenant_context();$before=$f['requests'];
        $memo['terminal_workflows']=['sessions'=>[],'proofs'=>[]];
        v2_check(ai_tenant_context()===$base&&ai_tenant_context(null,$f['revision'],'status','reviewer')['status']==='unavailable'
            &&$f['requests']===$before&&isset($memo['terminal_workflows']),'device transaction reads prefetched status and never calls ID on a missing role');
    });
    $p->beginTransaction();
    try{ai_tenant_context_memo_scope(static function()use($decide):void{
        $approval=ai_assistant_approval_state();$decide($approval['fingerprint'],'rejected');
        v2_check(ai_assistant_approval_state()['state']==='rejected','a new local rejection takes effect inside the same scope');
    });}finally{$p->rollBack();}

    // With no approval history, activation alone approves only a reviewed model reached with an API key.
    foreach(['v1','v1_sol','sol_key','luna_key'] as $answer)
        v2_check($is($on($answer),'approved','tenant_ai_activation'),'with no history, activation approves the reviewed model of '.$answer);
    v2_check($f['requests']===array_fill(0,3,['status',null]),'with no role override that read makes three status requests, as before');
    $context=$review('sol_key');
    v2_check(!array_key_exists('model_review_required',$context) && !array_key_exists('review_holds',$context) && !array_key_exists('roles',$context)
        && str_starts_with($context['explanation'],'Enabled by your MSP’s active AI connection.'),'a reviewed model asks for no model review, and its card says activation enabled it');
    // A subscription is never approved by activation alone, even on a reviewed model.
    foreach(['claude_plan','luna_plan','sonnet_plan'] as $answer){
        $s=$on($answer);$context=$review($answer);
        v2_check($is($s,'unreviewed','approval_history') && $context['effective_state']==='unreviewed' && $context['review_holds']===['subscription']
            && !array_key_exists('model_review_required',$context) && str_contains($context['explanation'],'with a subscription, which is never approved automatically')
            && str_contains(ai_assistant_gate($s['state'])['error'],'An administrator must approve'),
            'with no history, a subscription on a reviewed model ('.$answer.') is not approved by activation: one approval by an administrator is needed');
    }
    foreach(['unpriced','xai','google','subscription'] as $answer){
        $s=$on($answer);$context=$review($answer);
        v2_check($is($s,'unreviewed','approval_history') && $context['effective_state']==='unreviewed' && ($context['model_review_required']??null)===true
            && $context['review_holds']===($answer==='subscription'?['model','subscription']:['model'])
            && str_contains($context['explanation'],'has not been reviewed') && str_contains(ai_assistant_gate($s['state'])['error'],'An administrator must approve'),
            'with no history, a model outside the catalog ('.$answer.') is not approved by activation and waits for an administrator');
    }
    v2_check($decisions()===0,'activation and refusal fabricate no decision rows');

    // An administrator approved the Assistant on a reviewed model by API key (a version 1 fingerprint).
    $decide($on('v1')['fingerprint']);
    v2_check($is($on('v1'),'approved','approval_history'),'a recorded approval covers its exact configuration');
    v2_check($is($on('v1_sol'),'approved','tenant_ai_activation'),'between two version 1 answers the approval carries as it always did');
    foreach(['sol_key','luna_key'] as $answer)
        v2_check($is($on($answer),'approved','tenant_ai_activation'),'the approval carries to a reviewed model on a version 2 API key ('.$answer.')');
    foreach(['unpriced','google','xai','xai_other'] as $answer){
        $s=$on($answer);$context=$review($answer);
        v2_check($is($s,'stale','approval_history') && ($context['model_review_required']??null)===true && $context['review_holds']===['model']
            && str_contains($context['explanation'],'an approval of any other configuration does not carry over to it'),
            'the approval does not carry to a model outside the catalog ('.$answer.'): an administrator reviews it');
    }
    foreach(['luna_plan','claude_plan'] as $answer){
        $s=$on($answer);
        $context=$review($answer);
        v2_check($is($s,'stale','approval_history') && !array_key_exists('model_review_required',$context) && !array_key_exists('review_holds',$context)
            && $context['explanation']==='','an approval made on an API key does not carry to a subscription, even on a reviewed model ('.$answer.')');
    }
    v2_check($is($on('subscription'),'stale','approval_history'),'nor to a subscription model outside the catalog');

    // An administrator approved the Assistant on a model outside the catalog.
    $p->exec('DELETE FROM automation_approval_decisions');
    $decide($on('xai')['fingerprint']);
    v2_check($is($on('xai'),'approved','approval_history'),'an administrator can approve the Assistant on a model outside the catalog');
    foreach(['xai_other','google','sol_key','v1'] as $answer)
        v2_check($is($on($answer),'stale','approval_history'),'that approval never carries to another model ('.$answer.')');

    // An administrator approved the Assistant on a reviewed model by subscription.
    $p->exec('DELETE FROM automation_approval_decisions');
    $decide($on('claude_plan')['fingerprint']);
    v2_check($is($on('claude_plan'),'approved','approval_history') && $is($on('sonnet_plan'),'approved','tenant_ai_activation'),
        'one approval by an administrator covers a subscription, and it carries to another reviewed model on a subscription');
    v2_check($is($on('v1_opus'),'stale','approval_history') && $is($on('subscription'),'stale','approval_history'),
        'a subscription approval carries neither to the same model on an API key nor to a subscription model outside the catalog');
    v2_check($is($on('luna_plan'),'stale','approval_history'),
        'nor to a reviewed model on another lab’s subscription: an Anthropic plan approval does not cover an OpenAI plan');

    // An administrator approved the Assistant on a reviewed model by a version 2 API key.
    $p->exec('DELETE FROM automation_approval_decisions');
    $decide($on('luna_key')['fingerprint']);
    v2_check($is($on('sol_key'),'approved','tenant_ai_activation') && $is($on('luna_plan'),'stale','approval_history'),
        'on version 2 the approval carries to a reviewed model on the same auth mode, and moving the same model to a subscription makes it stale');
    $decide($on('luna_key')['fingerprint'],'rejected');
    v2_check(!$is($on('sol_key'),'approved','tenant_ai_activation') && $on('sol_key')['state']==='stale' && $decisions()===2,
        'a later rejection is never carried forward as an approval, and no decision row was fabricated');

    // ── A switch to a subscription while a carried approval is being compared ──
    $p->exec('DELETE FROM automation_approval_decisions');
    $decide($on('sol_key')['fingerprint']);
    v2_use('luna_key',V2_RUNNER);
    v2_check($is(ai_assistant_approval_state(),'approved','tenant_ai_activation') && $f['requests']===array_fill(0,5,['status',null]),
        'an approval on a version 2 API key carries to another reviewed model on an API key, in five status requests as before');
    $f['pinned']='luna_plan';
    v2_check($is(ai_assistant_approval_state(),'stale','approval_history'),
        'it does not carry when the re-check at the same revision finds that model on a subscription');

    // ── Role overrides: what each overridden role runs is part of what activation and a carried approval cover ──
    $p->exec('DELETE FROM automation_approval_decisions');
    $with=static function(string $answer,array $roles):array{v2_use($answer,V2_RUNNER);$GLOBALS['v2']['roles']=$roles;return ai_assistant_approval_state();};
    $card=static function(string $answer,array $roles):array{v2_use($answer,V2_RUNNER);$GLOBALS['v2']['roles']=$roles;return ai_assistant_review_context();};
    $reads=static fn(array $roles):array=>[...array_fill(0,3,['status',null]),...array_map(static fn(string $role):array=>['status',$role],array_keys($roles))];
    $names=static fn(array $roles):string=>implode(' and ',array_map(static fn(string $role,string $answer):string=>$role.' on '.$answer,array_keys($roles),$roles));
    // As on origin/main: a role on a reviewed model, reached with an API key, leaves activation as it was.
    foreach([['v1',['reviewer'=>'v1_opus']],['v1',['reviewer'=>'sonnet_key','supervisor'=>'v1_opus']],['luna_key',['supervisor'=>'sonnet_key']],
        ['v1_opus',['reviewer'=>'sol_key','scribe'=>'luna_key','patch_planner'=>'v1_sol']]] as [$base,$roles]){
        $s=$with($base,$roles);
        v2_check($is($s,'approved','tenant_ai_activation') && $s['ai_revision']===$f['revision'] && $f['requests']===$reads($roles),
            'with no history, activation still approves '.$base.' with '.$names($roles).', at one more status request for each overridden role');
    }
    $context=$card('v1',['reviewer'=>'sonnet_key','supervisor'=>'v1_opus']);
    v2_check($context['effective_state']==='approved' && $context['source']==='tenant_ai_activation' && !array_key_exists('review_holds',$context)
        && $context['roles']===[
            ['role'=>'reviewer','role_label'=>'Reviewer','provider'=>'anthropic','provider_label'=>'Anthropic','model'=>'claude-sonnet-5-5',
                'model_label'=>'Claude Sonnet 5.5','auth'=>'api_key','reviewed'=>true],
            ['role'=>'supervisor','role_label'=>'Supervisor','provider'=>'anthropic','provider_label'=>'Anthropic','model'=>'claude-opus-5-5',
                'model_label'=>'Claude Opus 5.5','auth'=>'api_key','reviewed'=>true]]
        && $f['requests']===$reads(['reviewer'=>1,'supervisor'=>1]),
        'the card lists each overridden role with its lab, model and auth mode, and reads each role once');

    // With no history, one role on a model outside the catalog keeps the Assistant unreviewed and its gate closed.
    foreach([['v1',['reviewer'=>'xai_other']],['luna_key',['reviewer'=>'xai']],['claude_plan',['reviewer'=>'google']],['v1',['supervisor'=>'google']],
        ['v1',['dispatcher'=>'unpriced']],['sol_key',['reviewer'=>'sonnet_key','scribe'=>'estimated']]] as [$base,$roles]){
        $s=$with($base,$roles);$context=$card($base,$roles);
        v2_check($is($s,'unreviewed','approval_history') && $s['ai_revision']===null && $context['effective_state']==='unreviewed'
            && $context['review_holds']===($base==='claude_plan'?['role_model','subscription']:['role_model']) && ($context['model_review_required']??null)===true
            && str_contains($context['explanation'],'An AI staff role uses a model that has not been reviewed for the Assistant.')
            && in_array(false,array_column($context['roles'],'reviewed'),true) && count($context['roles'])===count($roles),
            'with no history, '.$base.' with '.$names($roles).' is not approved by activation: a role is on a model outside the catalog');
    }
    v2_check($context['roles'][1]===['role'=>'scribe','role_label'=>'Scribe','provider'=>'google','provider_label'=>'Gemini (Google)','model'=>'gemini-3-flash',
        'model_label'=>'Synthetic model','auth'=>'api_key','reviewed'=>false] && $context['roles'][0]['reviewed']===true,
        'the card marks only the role whose model has not been reviewed');
    // A role on a subscription is never approved by activation alone, even on a reviewed model.
    foreach([['v1',['reviewer'=>'claude_plan'],'Reviewer'],['luna_key',['supervisor'=>'sonnet_plan'],'Supervisor']] as [$base,$roles,$label]){
        $s=$with($base,$roles);$context=$card($base,$roles);
        v2_check($is($s,'unreviewed','approval_history') && $context['review_holds']===['subscription'] && !array_key_exists('model_review_required',$context)
            && array_column($context['roles'],'auth')===['subscription'] && array_column($context['roles'],'reviewed')===[true]
            && str_contains($context['explanation'],'The '.$label.' role reaches its model with a subscription, which is never approved automatically.')
            && !str_contains($context['explanation'],'Your MSP’s AI connection reaches'),
            'with no history, '.$base.' with '.$names($roles).' is not approved by activation: the card names the role on a subscription, not the connection');
    }
    $context=$card('v1',['reviewer'=>'claude_plan','supervisor'=>'sonnet_plan']);
    v2_check(str_contains($context['explanation'],'The Reviewer and Supervisor roles reach their models with a subscription')
        && !str_contains($context['explanation'],'Your MSP’s AI connection reaches'),'two roles on a subscription are named together');
    $context=$card('claude_plan',['reviewer'=>'luna_plan']);
    v2_check($context['review_holds']===['subscription'] && str_contains($context['explanation'],'Your MSP’s AI connection reaches a model with a subscription')
        && str_contains($context['explanation'],'The Reviewer role reaches its model with a subscription'),'a subscription base and a role on a subscription are both named');
    // A role that cannot be read fails closed: 8 West ID is down for it, answers at another revision, or refuses the override.
    foreach([['role_down','reviewer'],['role_revision',999]] as [$fault,$value]){
        v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'v1_opus'];$f[$fault]=$value;
        $s=ai_assistant_approval_state();$context=ai_assistant_review_context();
        v2_check($is($s,'unreviewed','approval_history') && $context['review_holds']===['roles_unavailable'] && ($context['roles_unavailable']??null)===true
            && !array_key_exists('roles',$context) && str_contains($context['explanation'],'could not be read'),
            'with no history, a role that cannot be read ('.$fault.') keeps the Assistant unreviewed');
    }
    v2_check($is($with('v1',['reviewer'=>'unpriced']),'unreviewed','approval_history'),'so does a reviewer override on the base lab, which the resolver refuses');
    v2_check(ai_assistant_role_models(['status'=>'active','revision'=>5,'provider'=>'openai'])===[]
        && ai_assistant_role_models(['status'=>'active','revision'=>5,'provider'=>'openai','role_overrides'=>['l1_tech']])===null
        && ai_assistant_role_models(['status'=>'active','revision'=>5,'provider'=>'openai','role_overrides'=>['reviewer','reviewer']])===null
        && ai_assistant_role_models(['status'=>'disabled','revision'=>5,'role_overrides'=>[]])===null
        && ai_assistant_routing_holds(['status'=>'active'],null,false)===['roles_unavailable'],
        'no override reads nothing; an unknown or repeated role, or an answer that is not active, has no role models');
    v2_check($decisions()===0,'no decision row was fabricated for any role routing');

    // An administrator approves the Assistant with a role on a model outside the catalog.
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'xai_other'];
    $roleFp=ai_assistant_approval_state()['fingerprint'];$decide($roleFp);$f['requests']=[];
    $s=ai_assistant_approval_state();$made=$f['requests'];$context=ai_assistant_review_context();
    v2_check($is($s,'approved','approval_history') && $s['fingerprint']===$roleFp && $made===[['status',null],['status',null]]
        && $context['effective_state']==='approved' && !array_key_exists('review_holds',$context) && $context['explanation']===''
        && $context['roles']===[['role'=>'reviewer','role_label'=>'Reviewer','provider'=>'xai','provider_label'=>'Grok (xAI)','model'=>'grok-4-7-fast',
            'model_label'=>'Synthetic model','auth'=>'api_key','reviewed'=>false]],
        'an administrator can approve the Assistant with a role on a model outside the catalog; reading that approval makes two status requests and reads no role');
    $f['roles']=['reviewer'=>'xai'];++$f['revision'];
    $s=ai_assistant_approval_state();$context=ai_assistant_review_context();
    v2_check($is($s,'stale','approval_history') && $s['fingerprint']!==$roleFp && $context['review_holds']===['role_model'] && $context['roles'][0]['model']==='grok-4-7',
        'that approval does not carry when the role’s model changes');
    $f['roles']=['reviewer'=>'v1_opus'];++$f['revision'];
    v2_check($is(ai_assistant_approval_state(),'stale','approval_history') && !array_key_exists('review_holds',ai_assistant_review_context()),
        'nor when the role moves to a reviewed model: the routing revision is part of the approval, as on main');

    // A carried approval is held the same way. 8 West ID never repeats a revision; the fixture does, to reach the
    // comparison, so it also forgets the role models this process kept for that revision each time it changes them.
    $forget=static function():void{$memo=&ai_assistant_role_memo();$memo=[];};
    $p->exec('DELETE FROM automation_approval_decisions');
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'v1_opus'];$revision=$f['revision'];
    $decide(ai_assistant_approval_state()['fingerprint']);
    v2_use('v1_sol',V2_RUNNER);$f['revision']=$revision;$f['roles']=['reviewer'=>'v1_opus'];
    v2_check($is(ai_assistant_approval_state(),'approved','tenant_ai_activation'),
        'at one routing revision an approval carries between two reviewed base models while the role is on a reviewed model');
    foreach(['a model outside the catalog'=>'xai_other','a subscription'=>'claude_plan'] as $kind=>$answer){
        $f['roles']=['reviewer'=>$answer];$forget();
        v2_check($is(ai_assistant_approval_state(),'stale','approval_history'),'it does not carry while the role is on '.$kind);
    }
    $f['roles']=['reviewer'=>'v1_opus'];$f['role_down']='reviewer';$forget();
    v2_check($is(ai_assistant_approval_state(),'stale','approval_history'),'nor while the role cannot be read');

    // ── Role reads: a success is kept for this process at its revision, a failure is not, and a failure is retried once ──
    $p->exec('DELETE FROM automation_approval_decisions');
    $both=['reviewer'=>'v1_opus','supervisor'=>'sonnet_key'];
    v2_use('v1',V2_RUNNER);$f['roles']=$both;
    $first=ai_assistant_approval_state();$made=$f['requests'];$f['requests']=[];
    $second=ai_assistant_approval_state();
    v2_check($is($first,'approved','tenant_ai_activation') && $made===$reads($both) && $second===$first && $f['requests']===array_fill(0,3,['status',null]),
        'a second gate read at the same routing revision makes no role request and gives the same answer');
    ++$f['revision'];$f['requests']=[];
    $third=ai_assistant_approval_state();
    v2_check($is($third,'approved','tenant_ai_activation') && $third['ai_revision']===$f['revision'] && $f['requests']===$reads($both),
        'a new routing revision reads every role again');
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'v1_opus'];$f['role_down']='reviewer';
    $down=ai_assistant_approval_state();$made=$f['requests'];
    $f['role_down']=null;$f['requests']=[];
    $up=ai_assistant_approval_state();
    v2_check($is($down,'unreviewed','approval_history') && $made===[...array_fill(0,3,['status',null]),['status','reviewer'],['status','reviewer']]
        && $is($up,'approved','tenant_ai_activation') && $f['requests']===$reads(['reviewer'=>1]),
        'a failed role read is tried once more, is not kept, and the next gate read at the same revision asks again');
    v2_use('v1',V2_RUNNER);$f['roles']=$both;$f['role_fail']=['supervisor'=>1];
    $retried=ai_assistant_approval_state();
    v2_check($is($retried,'approved','tenant_ai_activation') && $retried['state']===$third['state'] && $retried['ai_revision']===$f['revision']
        && $f['requests']===[...array_fill(0,3,['status',null]),['status','reviewer'],['status','supervisor'],['status','supervisor']],
        'one transient role failure followed by a success gives the same answer as no failure');
    v2_use('v1',V2_RUNNER);$f['roles']=$both;$f['role_fail']=['reviewer'=>2];
    v2_check($is(ai_assistant_approval_state(),'unreviewed','approval_history')
        && $f['requests']===[...array_fill(0,3,['status',null]),['status','reviewer'],['status','reviewer']],
        'the retry is bounded: two failures in a row fail closed and read no further role');
    // The base provider named by the role answer must be the base answer's own.
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'v1_opus'];
    $roleContext=['status'=>'active','revision'=>$f['revision'],'provider'=>'openai','role_overrides'=>['reviewer']];
    v2_check(ai_assistant_role_models(['provider'=>'anthropic']+$roleContext)===null && ai_assistant_role_models(['provider'=>null]+$roleContext)===null
        && (ai_assistant_role_models($roleContext)['reviewer']['model']??null)==='claude-opus-5-5',
        'a role answer for another base provider has no role models');
    // The card reuses the gate's role models only at its own routing revision. Here the gate's read of the base
    // answer (the third request) already sees the next revision, so the card reads the roles at its own and fails closed.
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'v1_opus'];$f['bump_at']=3;
    $context=ai_assistant_review_context();
    v2_check(($context['roles_unavailable']??null)===true && !array_key_exists('roles',$context) && $context['ai_revision']===$f['revision']
        && $f['requests'][3]===['status','reviewer'] && count($f['requests'])===6,
        'the card does not reuse role models the gate read at another routing revision');

    // ── The terminal reviewer never reads the Assistant gate, so it checks the approval for a route that was not reviewed ──
    $p->exec('DELETE FROM automation_approval_decisions');
    $terminal=static function(?string &$audit=null):array{
        return endpoint_terminal_review('Verify the synthetic result.',['tool'=>'observe','effect'=>'Synthetic observation'],[],reviewerAudit:$audit);
    };
    $verdict=['decision'=>'ordinary','reason'=>'Synthetic verification.'];
    $held=static fn(array $r,?string $audit):bool=>$r['decision']==='approval' && $r['review_available']===false && $audit==='reviewer=unavailable'
        && $GLOBALS['v2']['lab']===[] && $GLOBALS['v2']['runner']===[];
    $ran=static fn(array $r):bool=>$r['decision']==='ordinary' && $r['review_available']===true;
    v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'v1_opus'];$f['data']=$verdict;
    $r=$terminal($audit);
    v2_check($ran($r) && $audit==='reviewer=anthropic/claude-opus-5-5 family=independent' && count($f['lab'])===1
        && $f['requests']===[['status','reviewer'],['resolve','reviewer'],['status','reviewer']],
        'a reviewer on a reviewed model by API key reviews as on main, and the approval is never read');
    foreach([['v1',['reviewer'=>'xai_other'],'reviewer=xai/grok-4-7-fast family=independent','lab','a model outside the catalog'],
        ['v1',['reviewer'=>'claude_plan'],'reviewer=anthropic/claude-opus-5-5 family=independent','runner','a subscription'],
        ['xai',[],'reviewer=xai/grok-4-7 family=same','lab','the base model, which is outside the catalog']] as [$base,$roles,$expected,$route,$kind]){
        $p->exec('DELETE FROM automation_approval_decisions');
        v2_use($base,V2_RUNNER);$f['roles']=$roles;$f['data']=$verdict;
        $r=$terminal($audit);
        v2_check($held($r,$audit) && $f['requests']===[['status','reviewer'],['status',null],['status',null]],
            'with no approval in force the terminal reviewer on '.$kind.' does not review, and nothing is sent');
        $fp=ai_assistant_approval_state()['fingerprint'];$decide($fp);$f['requests']=[];
        $r=$terminal($audit);
        v2_check($ran($r) && $audit===$expected && count($f[$route])===1 && $f[$route==='lab'?'runner':'lab']===[]
            && $f['requests']===[['status','reviewer'],['status',null],['status',null],['resolve','reviewer'],['status','reviewer']],
            'with an administrator’s approval in force it reviews on '.$kind);
        $decide($fp,'rejected');$f['lab']=[];$f['runner']=[];
        $r=$terminal($audit);
        v2_check($held($r,$audit),'a later rejection ends that on '.$kind);
        $decide($fp);
        if($roles)++$f['revision'];else $f['answer']='xai_other';
        $r=$terminal($audit);
        v2_check($held($r,$audit),'so does a change to the configuration the approval was given on ('.$kind.')');
    }
    // Activation alone, or an approval that only carries, never clears a route that was not reviewed.
    $p->exec('DELETE FROM automation_approval_decisions');
    v2_use('v1',V2_RUNNER);
    $unlisted=['provider'=>'xai','model'=>'grok-4-7-fast','_tenant_ai_status'=>'active','_tenant_ai_auth'=>'api_key'];
    $byPlanRoute=['provider'=>'openai','model'=>'gpt-6-luna','_tenant_ai_status'=>'active','_tenant_ai_auth'=>'subscription'];
    v2_check($is(ai_assistant_approval_state(),'approved','tenant_ai_activation') && !ai_assistant_selection_cleared($unlisted) && !ai_assistant_selection_cleared($byPlanRoute)
        && !ai_assistant_selection_cleared(['_tenant_ai_auth'=>null]+$byPlanRoute),'activation alone clears neither a model outside the catalog nor a subscription');
    $decide($on('v1_sol')['fingerprint']);v2_use('v1',V2_RUNNER);
    v2_check($is(ai_assistant_approval_state(),'approved','tenant_ai_activation') && !ai_assistant_selection_cleared($unlisted),'nor does an approval that only carries');
    $f['requests']=[];
    v2_check(ai_assistant_selection_cleared(['provider'=>'openai','model'=>'gpt-6-luna','_tenant_ai_status'=>'active'])
        && ai_assistant_selection_cleared(['provider'=>'anthropic','model'=>'claude-opus-5-5','_tenant_ai_status'=>'active','_tenant_ai_auth'=>'api_key'])
        && ai_assistant_selection_cleared(['provider'=>'anthropic','model'=>'claude-opus-4-8','_tenant_ai_status'=>'internal_legacy'])
        && ai_assistant_selection_cleared(['_tenant_ai_status'=>'unavailable']) && $f['requests']===[],
        'a reviewed model on an API key, the house route and a selection that is not active are left to their callers, with no request');
    // A refusal while the decisions are read never clears a route.
    $p->exec('DELETE FROM automation_approval_decisions');
    $decide($on('xai')['fingerprint']);
    $refusing=new class('sqlite::memory:') extends PDO{
        public function prepare(string $query,array $options=[]):PDOStatement|false{throw new TenantNotScoped('synthetic refusal');}
    };
    $xaiRoute=['provider'=>'xai','model'=>'grok-4-7','_tenant_ai_status'=>'active','_tenant_ai_auth'=>'api_key'];
    v2_check(ai_assistant_selection_cleared($xaiRoute) && !ai_assistant_selection_cleared($xaiRoute,$refusing),
        'an approval in force clears a route that was not reviewed, and an exception while reading the decisions does not');

    // ── Recording an approval: every role model it covers must be readable at that moment ──
    // SQLite has no FOR UPDATE; this connection drops it so the real recorder runs end to end.
    $locking=new class('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]) extends PDO{
        public function prepare(string $query,array $options=[]):PDOStatement|false{return parent::prepare(str_replace(' FOR UPDATE','',$query),$options);}
    };
    $locking->exec('CREATE TABLE automation_approval_decisions(id INTEGER PRIMARY KEY,tenant_id INT,subject_type TEXT,subject_id INT,fingerprint TEXT,decision TEXT,
        note TEXT,decided_by INT,decided_at TEXT DEFAULT CURRENT_TIMESTAMP)');
    $recorded=static fn():array=>$locking->query('SELECT decision FROM automation_approval_decisions ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
    $GLOBALS['fixturePdo']=$locking;
    try{
        v2_use('v1',V2_RUNNER);$f['roles']=['reviewer'=>'xai_other'];
        $fp=ai_assistant_review_context()['fingerprint'];
        $forget();$f['role_down']='reviewer';$f['requests']=[];
        $r=ai_assistant_record_decision('approved','',5,$fp);
        v2_check($r['ok']===false && str_contains($r['error'],'could not be read just now, so the Assistant was not approved') && $recorded()===[]
            && in_array(['status','reviewer'],$f['requests'],true),'an approval is refused while a role model it covers cannot be read, and nothing is recorded');
        $r=ai_assistant_record_decision('rejected','Synthetic reason',5,$fp);
        v2_check($r['ok']===true && $recorded()===['rejected'],'a rejection is still recorded while the role model cannot be read');
        $f['role_down']=null;$forget();
        $r=ai_assistant_record_decision('approved','',5,$fp);
        v2_check($r['ok']===true && $r['state']==='approved' && $recorded()===['rejected','approved'],'once the role model can be read the approval is recorded');
        v2_use('v1',V2_RUNNER);
        $fp=ai_assistant_review_context()['fingerprint'];$f['requests']=[];
        $r=ai_assistant_record_decision('approved','',5,$fp);
        v2_check($r['ok']===true && !in_array('reviewer',array_column($f['requests'],1),true),'with no role override an approval reads no role, as before');
    }finally{$GLOBALS['fixturePdo']=$p;}

    // MP-PRE-008: the host asks for structured output on every call.
    v2_use('no_structured',V2_RUNNER);
    $textOnly=ai_resolve_selection([]);
    v2_check(array_column(ai_provider_catalog()['xai']['models'],'id')===['grok-text-only']
        && !ai_provider_ready('xai') && !ai_enabled() && ai_tenant_readiness(1)['ready']===false,
        'the signed model is visible but cannot be offered for a structured reply');
    $r=$ask($textOnly);
    v2_check($r['ok']===false && ($r['reason']??null)==='model_unsupported' && ($r['rejected_before_inference']??null)===true
        && str_contains($r['error'],'needs setup') && $f['lab']===[] && $f['runner']===[],
        'a model without structured output is refused before sending anything');
    $before=$rows();
    $r=$staff($textOnly);$row=$last();
    v2_check($r['ok']===false && ($r['reason']??null)==='model_unsupported' && $rows()===$before+1
        && $row['model']===$textOnly['model'] && (int)$row['reserve_micro_usd']>0 && $row['cost_micro_usd']!==null
        && (int)$row['cost_micro_usd']===0 && $row['settled_at']!==null && $row['usage_json']===null
        && $f['lab']===[] && $f['runner']===[],'the AI staff hold is released at zero without inference');

    v2_use('v1',V2_RUNNER);
    $f['roles']=['reviewer'=>'no_structured'];
    $reviewer=ai_resolve_selection([],'reviewer');
    $r=$ask($reviewer);
    v2_check(ai_provider_ready('openai') && $reviewer['_tenant_ai_role_source']==='override' && $reviewer['model']==='grok-text-only'
        && $r['ok']===false && ($r['reason']??null)==='model_unsupported' && ($r['rejected_before_inference']??null)===true
        && $f['lab']===[] && $f['runner']===[],'a reviewer without structured output is refused before dispatch even when the base model is ready');

    v2_use('xai',V2_RUNNER);
    $selection=ai_resolve_selection([]);
    v2_check(!ai_tenant_answers(['status'=>'active']) && !ai_tenant_answers(['status'=>'disabled']+ai_tenant_context()),
        'an invalid route or an inactive selection cannot answer');
    $decide(ai_assistant_approval_state()['fingerprint']);
    $approval=ai_assistant_approval_state();$count=$decisions();
    v2_check($approval['state']==='approved','the signed selection has a recorded approval before the provider failure');
    $f['lab_status']=404;
    $r=$ask($selection);
    v2_check($r['ok']===false && ($r['rejected_before_inference']??null)===true
        && str_contains($r['error'],'no longer available from the provider') && str_contains($r['error'],'administrator')
        && str_contains($r['error'],'8 West ID AI settings'),'a retired model points the administrator to the ID model settings');
    v2_check(count($f['lab'])===1 && $f['lab'][0]['url']==='https://api.x.ai/v1/responses'
        && $f['lab'][0]['body']['model']===$selection['model'] && $f['runner']===[],
        'the provider receives just one request for the signed model, even when it is retired');
    v2_check(ai_resolve_selection([])===$selection && ai_assistant_approval_state()===$approval && $decisions()===$count,
        'retirement preserves the selection, approval and decision history');

    $f['lab_status']=200;$f['lab']=[];$f['id_down']=true;
    v2_check(ai_provider_catalog()===[] && !ai_enabled(),'an unreadable ID answer leaves the picker empty and AI unavailable');
    $r=$ask($selection);
    v2_check($r['ok']===false && ($r['rejected_before_inference']??null)===true && $f['lab']===[] && $f['runner']===[],
        'a previously selected model cannot be dispatched while ID is down');
    $f['id_down']=false;
    v2_check(ai_resolve_selection([])===$selection && ai_assistant_approval_state()===$approval && $decisions()===$count,
        'ID recovery restores the same selection and approval without creating a decision');
    $r=$ask($selection);
    v2_check($r['ok']===true && count($f['lab'])===1 && $f['lab'][0]['url']==='https://api.x.ai/v1/responses'
        && $f['lab'][0]['body']['model']===$selection['model'] && $f['runner']===[],'after recovery only the signed model answers');

    // MP-PRE-009: ID owns the selection. The reviewed-model approval loop above also checks the gate after a switch to xai_other.
    // ai_staff_settings_test.php renders the administrator and technician views of the ID settings link.
    v2_use('xai',V2_RUNNER);
    $signed=ai_resolve_selection([]);
    $fromBrowser=ai_resolve_selection(['provider'=>'anthropic','model'=>'claude-opus-5-5','effort'=>'high']);
    v2_check($fromBrowser===$signed && ai_resolve_selection(['effort'=>'low'])===$signed
        && $signed['provider']==='xai' && $signed['model']==='grok-4-7' && $signed['effort']==='high',
        'a constructed browser request still resolves to the signed xAI selection');
    $r=$ask($fromBrowser);
    v2_check($r['ok']===true && count($f['lab'])===1 && $f['lab'][0]['url']==='https://api.x.ai/v1/responses'
        && $f['lab'][0]['body']['model']==='grok-4-7' && $f['runner']===[],'only the signed model receives the browser request');

    v2_use('google',V2_RUNNER);
    $r=$ask($signed);
    v2_check(ai_tenant_context(1,$signed['_tenant_ai_revision'],'resolve')['status']==='revision_changed'
        && $r['ok']===false && str_contains($r['error'],'changed') && ($r['rejected_before_inference']??null)===true
        && $f['lab']===[] && $f['runner']===[],'an administrator changing the model invalidates a pending selection before inference');
    $fresh=ai_resolve_selection([]);
    $r=$ask($fresh);
    v2_check($fresh['provider']==='google' && $fresh['model']==='gemini-3-pro' && $fresh['_tenant_ai_revision']>$signed['_tenant_ai_revision']
        && $r['ok']===true && count($f['lab'])===1 && $f['lab'][0]['url']==='https://generativelanguage.googleapis.com/v1beta/models/gemini-3-pro:generateContent'
        && $f['runner']===[],'a fresh request uses the newly signed Gemini model and its Google endpoint');

    v2_use('xai',V2_RUNNER);
    $signed=ai_resolve_selection([]);
    $r=ai_provider_complete('s','u',$schema,null,2);
    v2_check(ai_tenant_context(2)['status']==='unavailable' && $r['ok']===false && ($r['rejected_before_inference']??null)===true
        && $f['lab']===[] && $f['runner']===[],'an explicit tenant outside the current scope cannot dispatch');
    $f['reply_local_tenant_key']='2';
    $r=$ask($signed);
    v2_check(ai_tenant_context(1)['status']==='unavailable' && $r['ok']===false && ($r['rejected_before_inference']??null)===true
        && $f['lab']===[] && $f['runner']===[],'a correctly signed ID response for a different local tenant cannot dispatch');
});
echo $checks." tenant AI version 2 host checks passed.\n";
