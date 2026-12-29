<?php
/** Signed role routing, real review gate and SQLite spend. Only the host DB and HTTP peers are fixtures. */
declare(strict_types=1);
if(PHP_SAPI!=='cli')exit(2);
require __DIR__.'/fixtures/ai_role_transports.php';
$lib=sys_get_temp_dir().'/milepost-s15-'.bin2hex(random_bytes(8));
mkdir($lib.'/tenant_ai',0700,true);
$files=['ai.php','ai_assistant_routing.php','ai_staff.php','tenancy.php','automation_approval.php','westy_credentials.php','endpoint_terminal_policy.php',
    'endpoint_terminal_alert.php','westy_autonomy.php','westy_threat.php','westy_threat_checks.php','westy_crash_checks.php','westy_memory_test.php','westy_memory_follow.php','westy_threat_describe.php','westy_recipe_allow.php','script_catalog_pins.php','westy_workflow_policy.php','westy_probe_policy.php','westy_adaptive.php',
    'endpoint_shell_policy.php','westy_sponsor.php','westy_stop.php','repair_execution.php','repair_settlement.php','execution_review.php','script_runs.php','westy_untrusted.php','tenant_ai/tenant_ai_contract.php',
    'tenant_ai/tenant_ai_client.php','tenant_ai/tenant_ai_provider.php','tenant_ai/tenant_ai_runner.php'];
$stubs=['bootstrap.php','endpoint_terminal.php','westy_alert_queue.php'];
register_shutdown_function(static function()use($lib,$files,$stubs):void{
    foreach([...$files,...$stubs] as $file)if(is_file($lib.'/'.$file))unlink($lib.'/'.$file);
    rmdir($lib.'/tenant_ai');rmdir($lib);
});
foreach($files as $file)copy(__DIR__.'/../lib/'.$file,$lib.'/'.$file);
foreach($stubs as $file)file_put_contents($lib.'/'.$file,'<?php');
s15_fixture_transports($lib);
function db():PDO{return $GLOBALS['fixturePdo'];}
function cfg(string $name,mixed $default=null):mixed{return $GLOBALS['CONFIG'][$name]??$default;}
function westy_policy_read(PDO $p,bool $lock=false):array{return [];}
function westy_queue_item_for_session(PDO $p,int $id):?array{return null;}
require $lib.'/ai.php';require $lib.'/ai_staff.php';require $lib.'/endpoint_terminal_policy.php';require $lib.'/endpoint_terminal_alert.php';
$checks=0;
function s15_check(bool $ok,string $label):void{if(!$ok)throw new RuntimeException('FAIL '.$label);++$GLOBALS['checks'];echo "PASS $label\n";}
$p=$fixturePdo=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$p->exec("CREATE TABLE ai_staff_members(id INT,tenant_id INT,role_key TEXT,status TEXT); INSERT INTO ai_staff_members VALUES(1,1,'l1_tech','active'),(3,1,'supervisor','active');
    CREATE TABLE ai_staff_caps(tenant_id INT,case_micro_usd INT,client_month_micro_usd INT,tenant_day_micro_usd INT,device_day_actions INT,client_day_actions INT,tenant_day_actions INT);
    INSERT INTO ai_staff_caps VALUES(1,1000000,20000000,10000000,3,10,30);
    CREATE TABLE agents(id INT,tenant_id INT,client_id INT); INSERT INTO agents VALUES(1,1,NULL);
    CREATE TABLE westy_diag_sessions(id INT,tenant_id INT,user_id INT,agent_id INT,workflow_key TEXT);
    INSERT INTO westy_diag_sessions VALUES(11,1,5,1,'case-one');
    CREATE TABLE westy_alert_workflows(tenant_id INT,session_id INT);
    CREATE TABLE ai_spend_ledger(id INTEGER PRIMARY KEY,tenant_id INT,ai_staff_id INT,on_behalf_of_user_id INT,case_owner_user_id INT,
        session_id INT,case_key TEXT,client_id INT,agent_id INT,purpose TEXT CHECK(purpose IN ('planner','reviewer','supervisor')),provider TEXT,
        model TEXT,ai_revision INT,reserve_micro_usd INT,cost_micro_usd INT,usage_json TEXT,settled_at TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP)");
tenant_scope(1,static function()use($p):void{
    s15_reset_ai();
    $f=&$GLOBALS['s15_ai'];
    $base=['provider'=>'openai','model'=>'gpt-6-luna','effort'=>'low','_tenant_ai_revision'=>7,'_tenant_ai_status'=>'active'];
    s15_check(ai_resolve_selection(['role'=>'reviewer','_tenant_ai_role'=>'reviewer'])===$base && $f['requests']===[['status',null]],'whole base selection ignores client role fields');
    $inherited=$base+['_tenant_ai_role'=>'reviewer','_tenant_ai_role_source'=>'base','_tenant_ai_base_provider'=>'openai'];
    s15_check(ai_resolve_selection([],'reviewer')===$inherited,'role inheriting the base selection');
    $material=ai_assistant_material();$fp=ai_assistant_fingerprint($material,true);
    s15_check(!isset($material['tenant_ai_role_revision']),'no role overrides preserve assistant material');
    $session=['id'=>11,'tenant_id'=>1,'agent_id'=>1,'user_id'=>5,'problem'=>'Synthetic task'];
    $policy=endpoint_terminal_alert_policy($p,$session);
    $proposal=['tool'=>'observe','effect'=>'Synthetic observation'];
    $review=static function(?string &$audit=null)use($proposal):array{return endpoint_terminal_review('Verify the synthetic result.',$proposal,[],reviewerAudit:$audit);};
    $ordinary=$review($audit);
    s15_check($ordinary['decision']==='ordinary' && $audit==='reviewer=openai/gpt-6-luna family=same','base review and audit');
    $f['roles']=['reviewer','supervisor'];++$f['revision'];
    $sel=ai_resolve_selection([],'reviewer');
    s15_check($sel===['provider'=>'anthropic','model'=>'claude-sonnet-5-5','effort'=>'medium','_tenant_ai_revision'=>8,
        '_tenant_ai_status'=>'active','_tenant_ai_role'=>'reviewer','_tenant_ai_role_source'=>'override','_tenant_ai_base_provider'=>'openai'],'whole independent role selection, no key');
    $roleFp=ai_assistant_fingerprint(ai_assistant_material(),true);$rolePolicy=endpoint_terminal_alert_policy($p,$session);
    s15_check($roleFp!==$fp && $rolePolicy!==$policy,'first role edit stales assistant and alert fingerprints');
    ++$f['revision'];
    s15_check(ai_assistant_fingerprint(ai_assistant_material(),true)!==$roleFp && endpoint_terminal_alert_policy($p,$session)!==$rolePolicy,'role credential change stales both with identical base model');
    $sel=ai_resolve_selection([],'reviewer');
    $actor=ai_staff_member($p,'l1_tech')+['session_id'=>11,'agent_id'=>1];
    $scopedReview=ai_staff_scope($p,$actor,static function()use($review,&$audit){return $review($audit);});
    $row=$p->query("SELECT * FROM ai_spend_ledger WHERE purpose='reviewer'")->fetch();
    s15_check($scopedReview===$ordinary && $audit==='reviewer=anthropic/claude-sonnet-5-5 family=independent'
        && $row['provider']==='anthropic' && $row['model']==='claude-sonnet-5-5' && (int)$row['ai_staff_id']===1
        && (int)$row['cost_micro_usd']===300,'independent ordinary keeps shape and prices its own model against L1');
    foreach(['run','prompt','refuse'] as $gate)s15_check(westy_autonomy_review_gate($gate,$scopedReview)===westy_autonomy_review_gate($gate,$ordinary),'ordinary preserves '.$gate);
    $f['data']['decision']='refuse';s15_check(westy_autonomy_review_gate('run',$review())==='refuse','independent refusal closes the gate');
    s15_check(end($f['calls'])===['role'=>'reviewer','provider'=>'anthropic','model'=>'claude-sonnet-5-5','correct_key'=>true],'reviewer uses only its own key');
    $sup=ai_staff_member($p,'supervisor')+['session_id'=>11,'agent_id'=>1,'case_key'=>'case-one'];
    $supSel=ai_resolve_selection([],'supervisor');
    $calls=count($f['calls']);
    $wrongPurpose=ai_staff_scope($p,$actor,static fn()=>ai_staff_complete($p,'planner','Synthetic','Synthetic',[],$sel));
    $wrongActor=ai_staff_scope($p,$actor,static fn()=>ai_staff_complete($p,'supervisor','Synthetic','Synthetic',[],$supSel));
    $unstamped=ai_staff_complete($p,'supervisor','Synthetic','Synthetic',[],$supSel);
    s15_check(!$wrongPurpose['ok'] && !$wrongActor['ok'] && !$unstamped['ok'] && count($f['calls'])===$calls,'model role cannot cross purposes or bypass the Supervisor scope');
    $writeDenied=false;
    try{ai_staff_scope($p,$sup,static fn()=>ai_staff_insert($p,'INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id) VALUES(?,?,?)',[1,5,1]));}
    catch(AiStaffRefused $e){$writeDenied=$e->getMessage()==='ai_actor_role';}
    s15_check($writeDenied,'Supervisor spend grants no L1 stamped writes');
    $baseCall=ai_provider_complete('Synthetic','Synthetic',['type'=>'object'],ai_resolve_selection([]));
    s15_check($baseCall['ok'] && end($f['calls'])===['role'=>null,'provider'=>'openai','model'=>'gpt-6-luna','correct_key'=>true],'base call still uses only the base key');
    $call=static fn()=>ai_provider_complete('Synthetic','Synthetic',['type'=>'object'],$sel);
    foreach(['provider'=>'openai','model'=>'claude-opus-5-5','effort'=>'high','_tenant_ai_role_source'=>'base','_tenant_ai_base_provider'=>'anthropic'] as $field=>$value){
        $before=count($f['calls']);
        $r=ai_provider_complete('Synthetic','Synthetic',[],array_replace($sel,[$field=>$value]));
        s15_check(!$r['ok'] && $r['rejected_before_inference'] && count($f['calls'])===$before,'valid signed resolve must match selected '.$field);
    }
    foreach(['provider'=>'openai','model'=>'claude-opus-5-5','effort'=>'high','role_source'=>'base','base_provider'=>'anthropic','role'=>'supervisor','status'=>'internal_legacy'] as $field=>$value){
        $n=count($f['calls']);
        $change=static fn($reply)=>array_replace($reply,[$field=>$value]);
        $f['change_reply']=$change;
        $before=$call();
        s15_check(!$before['ok'] && $before['rejected_before_inference'] && count($f['calls'])===$n,'refuses '.$field.' drift before inference');
        unset($f['change_reply']);
        $f['during_call']=static function()use(&$f,$change){$f['change_reply']=$change;};
        $after=$call();
        s15_check(!$after['ok'] && !isset($after['data']) && $after['cost_micro_usd']===300 && count($f['calls'])===$n+1,'drops data and retains receipt on '.$field.' drift during inference');
        unset($f['during_call'],$f['change_reply']);
    }
    $n=count($f['calls']);
    $f['change_reply']=static fn($r,$q)=>isset($q['role'])?array_replace($r,['provider'=>'openai','model'=>'gpt-6-astra']):$r;
    $same=ai_staff_scope($p,$actor,$review);
    s15_check(!isset($same['ai_staff_refusal']) && !$same['review_available'] && $same['decision']==='approval'
        && westy_autonomy_review_gate('run',$same)==='prompt' && count($f['calls'])===$n,'signed same-family override cannot dispatch or grant a run');
    unset($f['change_reply']);
    $f['roles']=[];++$f['revision'];
    s15_check(ai_assistant_fingerprint(ai_assistant_material(),true)===$fp && endpoint_terminal_alert_policy($p,$session)!==$policy,'last removal restores no-role material and invalidates the old action');
    $GLOBALS['CONFIG']['tenant_ai']+=['internal_tenant_id'=>41,'internal_local_tenant_key'=>'1'];
    $f['status']='internal_legacy';$f['requests']=[];
    $legacy=ai_resolve_selection([]);
    s15_check(ai_resolve_selection([],'reviewer')===$legacy && !isset($legacy['_tenant_ai_role']) && $f['requests']===[['status',null],['status',null]],'legacy never sends a role and keeps the complete legacy selection');
    $GLOBALS['CONFIG']['ai']+=['provider'=>'stub','allow_stub'=>true];
    $denied=$call();
    s15_check(!$denied['ok'] && $denied['rejected_before_inference'] && !isset($denied['data']),'a formerly active role cannot dispatch through a now-valid legacy binding');
    $legacyReview=$review($audit);
    s15_check(!$legacyReview['review_available'] && count($f['calls'])===$n && !array_filter(array_column($f['requests'],1)),'unchanged legacy stub review uses only unlabelled requests');
    $f['status']='active';
    $f['change_reply']=static fn($r,$q)=>isset($q['role'])?array_replace($r,['status'=>'internal_legacy']):$r;
    s15_check(ai_resolve_selection([],'reviewer')===ai_legacy_selection([])+['_tenant_ai_revision'=>$f['revision'],'_tenant_ai_status'=>'internal_legacy'],'signed role reply turning legacy returns exact legacy selection');
});
echo "$checks S15 routing and review checks passed.\n";
