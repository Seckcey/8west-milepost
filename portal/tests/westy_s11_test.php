<?php
/** Real route, session, autonomy, planner and sender code. Only local SQLite and synthetic data. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$root = sys_get_temp_dir().'/mp-s11-'.bin2hex(random_bytes(8));
mkdir($root.'/lib',0700,true);
mkdir($root.'/resources');
register_shutdown_function(static function () use ($root): void {
    foreach (['lib','resources'] as $part) {
        foreach (glob($root.'/'.$part.'/*') as $file) unlink($file);
        rmdir($root.'/'.$part);
    }
    rmdir($root);
});
foreach (['tenancy','westy_routes','westy_automatic_queue','automation_alert_age','westy_autonomy','westy_threat','westy_threat_checks','westy_crash_checks','westy_memory_test','westy_memory_follow','westy_threat_describe','westy_workflow_policy',
    'westy_probe_policy','westy_adaptive','repair_execution','repair_settlement','endpoint_terminal_policy','endpoint_shell_policy','westy_sponsor','westy_stop',
    'westy_alert_queue','westy_queue_policy','westy_workflow','westy_self_recovery','terminal_grant','westy_workflow_learning','westy_lesson_sources','westy_workflow_continuation','westy_automatic_retry',
    'westy_repair_continuation','westy_takeback','westy_capability_policy','westy_untrusted','ai_staff','script_catalog','repair_recipes','westy_case_check_parser','svc_notify',
    'svc_triage','alerts','alert_rule_keys','baseline_alerts','patch','patch_hold','patch_stop','patch_restart_gate','patch_outcome','policy','operator_language','script_metric','native_telemetry','native_contract','endpoint_terminal_fence',
    'baseline_repair','self_healing','repair_observation','script_catalog_pins','westy_recipe_allow','automation_approval'] as $name) {
    copy(__DIR__.'/../lib/'.$name.'.php',$root.'/lib/'.$name.'.php');
}
foreach (['bootstrap','winget','capabilities','patch_schedule','patch_health_gate','script_runs'] as $name) {
    file_put_contents($root.'/lib/'.$name.'.php','<?php');
}
copy(__DIR__.'/../resources/endpoint-shell-policy.json',$root.'/resources/endpoint-shell-policy.json');
foreach (['westy_automatic_queue','westy_autonomy','westy_alert_queue','westy_workflow','westy_untrusted','ai_staff',
    'repair_recipes','svc_triage','alerts','patch','operator_language','script_metric','native_telemetry','endpoint_terminal_fence'] as $name) {
    require_once $root.'/lib/'.$name.'.php';
}
function cfg(string $key,mixed $default=null):mixed { return $GLOBALS['s11config'][$key]??$default; }
function db():PDO { return $GLOBALS['p']; }
function westy_diag_fresh_level(PDO $pdo,int $uid):string { return 'auto'; }
function s11_check(bool $ok,string $name):void { if(!$ok)throw new RuntimeException($name); ++$GLOBALS['checks']; }
$checks=0;
tenant_bind(1);

$legacy=static function(string $rule):bool {
    return in_array($rule,['cpu','mem','av_signature_age_days:Microsoft Defender Antivirus'],true)
        ||preg_match('/^(disk_pct|disk_free_gb):[A-Za-z]:$/D',$rule)===1
        ||preg_match('/^(svc_running|proc_running):[A-Za-z0-9_.-]{1,128}$/D',$rule)===1;
};
$corpus=['cpu','CPU','mem','memory','av_signature_age_days:Microsoft Defender Antivirus','av_signature_age_days:Defender',
    'disk_pct:C:','disk_free_gb:z:','disk_pct:1:','disk_free_gb:C','svc_running:A.1-_','proc_running:'.str_repeat('x',128),
    'proc_running:'.str_repeat('x',129),'svc_running:A B','svc_running:',"cpu\n",'offline','win_updates_critical_pending_days',
    'win_reboot_pending_days','eventlog_error_count:','eventlog_error_count:'.str_repeat('A',65),"eventlog_error_count:System\n",
    'eventlog_error_count:System:X','eventlog_error_counts:System','eventlog_error_count:日本','agent_update_stalled:'];
foreach($corpus as $rule) s11_check(westy_automatic_rule_supported($rule)===$legacy($rule)
    && westy_route_mode($rule)===($legacy($rule)?'standard':null),'legacy corpus: '.json_encode($rule));
$new=['agent_update_stalled','win_patch_install_failed','eventlog_error_count:System','eventlog_error_count:'.str_repeat('A',64),'eventlog_error_count:App log.1-_'];
foreach($new as $rule)s11_check(westy_automatic_rule_supported($rule)&&westy_route_diagnose_only($rule),'new route: '.$rule);
foreach(['baseline:cpu','baseline:mem'] as $rule)
    s11_check(westy_automatic_rule_supported($rule) && westy_route_mode($rule)==='standard','baseline repair route: '.$rule);
foreach(['script_signal'] as $rule)
    s11_check(westy_automatic_rule_supported($rule)&&westy_route_diagnose_only($rule),'diagnosis only: '.$rule);
s11_check(westy_automatic_rule_supported('native_failed_services','macos')
    && westy_route_mode('native_failed_services','macos')==='diagnose_only','macOS service diagnosis');
foreach(['windows','linux','android','unknown',''] as $platform)
    s11_check(!westy_automatic_rule_supported('native_failed_services',$platform),'no service diagnosis on '.$platform);
foreach(['baseline:disk','baseline:','script_signal:x','Script_Signal'] as $rule)
    s11_check(!westy_automatic_rule_supported($rule),'unsupported: '.$rule);
$signal=['rule_key'=>'script_signal','metric_key'=>'script#12','instance'=>''];
s11_check(alert_rule_identity($signal)===['script_signal','script_signal','script#12',''],'script signal identity');
s11_check(alert_rule_identity(['rule_key'=>'baseline:mem','metric_key'=>'mem','instance'=>''])===['baseline','baseline:mem','mem',''],'baseline identity');
s11_check(alert_rule_identity(['rule_key'=>'cpu'])===null,'threshold identity remains policy based');
require_once $root.'/lib/baseline_alerts.php';
$future=MP_BASELINE_ALERT_PREFIX.'synthetic';
s11_check(alert_rule_identity(['rule_key'=>$future,'metric_key'=>'synthetic','instance'=>''])===['baseline',$future,'synthetic',''],'the identity follows the producer namespace even for unrouted metrics');
s11_check(westy_route_mode('custom_component_cleanup_due:C:')==='standard','exact component cleanup check');
foreach (['custom_component_cleanup_due','custom_component_cleanup_due:C','custom_component_cleanup_due:c:','custom_component_cleanup_due:D:'] as $otherRule)
    s11_check(!westy_automatic_rule_supported($otherRule),'no cleanup route for '.$otherRule);
s11_check(westy_route_mode('custom_restart_overdue_days:Windows')==='standard','exact restart check');
foreach (['custom_restart_overdue_days','custom_restart_overdue_days:Other','custom_restart_overdue_days:windows'] as $rule)
    s11_check(!westy_automatic_rule_supported($rule),'no restart route for '.$rule);
s11_check(westy_route_mode('custom_print_jobs_stuck:Spooler')==='standard','exact scheduled print check');
foreach(['custom_print_jobs_stuck','custom_print_jobs_stuck:Other','custom_x:Spooler','custom_print_jobs_stuck:spooler',
    "custom_print_jobs_stuck:Spooler\n"] as $rule)s11_check(!westy_automatic_rule_supported($rule),'unsupported print rule '.$rule);
foreach(array_keys(westy_repair_recipes()) as $rule)s11_check(!westy_route_diagnose_only($rule),'recipe rule '.$rule);

$p=new class('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]) extends PDO {
    public function prepare(string $query,array $options=[]):PDOStatement|false {
        // SQLite has no row-lock suffix. The window reader still has to hold a transaction.
        if ($this->inTransaction() && str_contains($query,'FROM maintenance_windows') && str_ends_with($query,' FOR UPDATE')) {
            $query=substr($query,0,-strlen(' FOR UPDATE'));
        }
        return parent::prepare($query,$options);
    }
};
$p->exec("CREATE TABLE agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,is_archived INTEGER);
    INSERT INTO agents VALUES(1,1,1,0),(2,2,2,0);
    CREATE TABLE tenant_settings(tenant_id INTEGER PRIMARY KEY,updates_stopped_at TEXT,updates_stopped_by INTEGER,patch_blocked_kbs TEXT);
    CREATE TABLE clients(id INTEGER PRIMARY KEY,tenant_id INTEGER,suite_customer_id TEXT); INSERT INTO clients VALUES(1,1,NULL),(2,2,NULL);
    CREATE TABLE users(id INTEGER,tenant_id INTEGER,role TEXT,is_active INTEGER); INSERT INTO users VALUES(1,1,'admin',1);
    CREATE TABLE westy_tenant_sponsors(tenant_id INTEGER,user_id INTEGER,accepted_at TEXT,revoked_at TEXT);
    INSERT INTO westy_tenant_sponsors VALUES(1,1,'2026-01-01',NULL);
    CREATE TABLE alerts(id INTEGER PRIMARY KEY,agent_id INTEGER,rule_key TEXT); INSERT INTO alerts VALUES(100,1,'cpu'),(200,2,'cpu');
    CREATE TABLE westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INTEGER,agent_id INTEGER,user_id INTEGER,workflow_key TEXT);
    INSERT INTO westy_diag_sessions VALUES(1,1,1,1,'auto'),(2,1,1,1,'staff'),(3,1,1,1,'chat'),(4,1,1,1,NULL),(5,1,1,1,NULL);
    CREATE TABLE westy_alert_workflows(id TEXT,tenant_id INTEGER,agent_id INTEGER,session_id INTEGER,alert_id INTEGER);
    INSERT INTO westy_alert_workflows VALUES('auto',1,1,1,100),('staff',1,1,2,100),('chat',1,1,3,100);
    CREATE TABLE westy_alert_queues(id TEXT,tenant_id INTEGER,user_id INTEGER); INSERT INTO westy_alert_queues VALUES('a',1,1),('s',1,1);
    CREATE TABLE westy_alert_queue_items(id INTEGER,queue_id TEXT,tenant_id INTEGER,session_id INTEGER,agent_id INTEGER,alert_id INTEGER,rule_key TEXT);
    INSERT INTO westy_alert_queue_items VALUES(1,'a',1,1,1,100,'cpu'),(2,'s',1,2,1,100,'cpu'),(5,'a',1,5,1,100,'cpu');
    CREATE TABLE westy_queue_approvals(id INTEGER);
    CREATE TABLE westy_automatic_intake(tenant_id INTEGER,revision INTEGER,after_alert_id INTEGER,stopped INTEGER);
    CREATE TABLE westy_automatic_queue_origins(tenant_id INTEGER,queue_id TEXT,policy_revision INTEGER);
    INSERT INTO westy_automatic_queue_origins VALUES(1,'a',1);
    CREATE TABLE westy_tenant_policies(tenant_id INTEGER,revision INTEGER,capabilities_json TEXT);
    CREATE TABLE client_autonomy_policies(tenant_id INTEGER,client_id INTEGER,level_c0 TEXT,level_c1 TEXT,level_c2_updates TEXT,
        level_c2 TEXT,level_c3 TEXT,level_c4 TEXT,revision INTEGER,stopped_at TEXT,stopped_by INTEGER,updates_paused_at TEXT,
        updates_paused_until TEXT,updates_paused_by INTEGER,updates_stopped_at TEXT,updates_stopped_by INTEGER,updated_by INTEGER,reason TEXT,updated_at TEXT);
    INSERT INTO client_autonomy_policies(tenant_id,client_id,revision) VALUES(1,1,1)");
$policy=westy_policy_defaults();$policy['automatic_updates']=true;
$p->prepare('INSERT INTO westy_tenant_policies VALUES(1,1,?)')->execute([json_encode($policy)]);
$setLevel=static function(string $level)use($p):void {
    $p->prepare('UPDATE client_autonomy_policies SET level_c0=?,level_c1=?,level_c2_updates=?,level_c2=?,level_c3=?,level_c4=?')
        ->execute(array_fill(0,6,$level));
};
$setRule=static function(string $rule)use($p):void {
    $p->prepare('UPDATE alerts SET rule_key=? WHERE id=100')->execute([$rule]);
    $p->prepare('UPDATE westy_alert_queue_items SET rule_key=?')->execute([$rule]);
};
$sessions=$p->query('SELECT * FROM westy_diag_sessions ORDER BY id')->fetchAll();
$review=['review'=>['rules'=>'auto','decision'=>'ordinary','review_available'=>true]];
$plant='Set-Variable -Name S11SyntheticFlag -Value 1';
$review['review']['power']=['answer'=>'no','reason'=>'none','what'=>'Sets a flag','script_sha256'=>hash('sha256',$plant)];
$check=westy_workflow_checks()['event_log_errors'];
$plan=endpoint_shell_compile([['command'=>'Get-Service','parameters'=>[]]]);
$update=['id'=>'12345678-1234-4234-8234-123456789abc','revision'=>1,'type'=>'Software'];
$install=westy_adaptive_install_script([$update]);
$stage=westy_adaptive_stage('install_updates',3600,'fixture',[$update]);
foreach(['event_log_errors','agent_update','pending_restart','stopped_auto_services'] as $key){
    $script=westy_workflow_checks()[$key];
    s11_check(westy_probe_classify($script)['class']==='read_only' && westy_autonomy_class($script)==='C0','read-only '.$key);
    s11_check(endpoint_terminal_fence_recorded(['authority_kind'=>'customer','server_identity'=>'check:'.$key],hash('sha256',$script))==='check:'.$key,'fence '.$key);
}
foreach(['cpu','agent_update_stalled','eventlog_error_count:System','win_patch_install_failed','baseline:cpu','baseline:mem','script_signal'] as $rule){
    $standard=in_array($rule,['cpu','baseline:cpu','baseline:mem'],true);
    $setRule($rule);
    foreach(westy_autonomy_levels() as $requested){
        $setLevel($requested);
        foreach($sessions as $s){
            $linked=(int)$s['id']!==4;
            $sourceMax=in_array((int)$s['id'],[1,5],true)?'auto':'auto_notify';
            foreach(westy_autonomy_classes() as $class){
                $clamped=$linked && !$standard && $class!=='C0';
                $eff=westy_autonomy_effective($p,$s+['rule_key'=>'forged'],$class);
                $expected=westy_autonomy_min([$requested,$sourceMax,$clamped?'propose':'auto']);
                s11_check($eff['level']===$expected && !isset($eff['limits']['unavailable'])
                    && ($eff['limits']['route']??null)===($clamped?'propose':null),"matrix $rule $requested $class session ".$s['id']);
                $body=match($class){'C0'=>$check,'C2-updates'=>$install,default=>$plant};
                $decision=westy_autonomy_decision($eff['level'],$body,['capabilities'=>$policy],true,$review['review'],$class==='C2-updates'?$stage:null);
                if($class==='C0')s11_check($decision===match($expected){'off'=>'refuse','propose'=>'prompt',default=>'run'},'reviewed check at each level');
                if($clamped)s11_check($decision===($requested==='off'?'refuse':'prompt'),'change requires a person');
            }
        }
    }
    $setLevel('auto');$s=$sessions[0];
    $turn=westy_autonomy_actor_turn($s,[],$plant,null);
    $wire=json_decode($turn,true,flags:JSON_THROW_ON_ERROR);
    $modelScript=$wire['untrusted_data']['fields']['device'];
    s11_check(!str_contains(implode(' ',$wire['instructions']),$plant) && $modelScript===$plant && substr_count($turn,$plant)===1,
        'planted output stays in untrusted device text for '.$rule);
    s11_check(westy_autonomy_gate($p,$s,$modelScript,$review,true)===($standard?'run':'prompt'),
        'ordinary reviewer with planted output for '.$rule);
    s11_check(westy_autonomy_gate($p,$s,$modelScript,null,true)==='prompt','planted output alone cannot authorize a run for '.$rule);
    foreach([$check,$plan] as $body)s11_check(westy_autonomy_gate($p,$s,$body,$review,true)==='run','C0 identity at auto');
    s11_check(westy_autonomy_gate($p,$s,$install,$review+['stage'=>$stage],true)===($standard?'run':'prompt'),'exact update for '.$rule);
    $p->exec("UPDATE client_autonomy_policies SET stopped_at='2026-01-01'");
    foreach(westy_autonomy_classes() as $class)s11_check(westy_autonomy_effective($p,$s,$class)['level']==='off','Stop for '.$class);
    s11_check(westy_autonomy_gate($p,$s,$check,$review,true)==='refuse','Stop refuses a reviewed check');
    $p->exec('UPDATE client_autonomy_policies SET stopped_at=NULL');
}
// Which sessions the ceiling reaches. Level is automatic, and alert 100 and every queue item
// carry the last diagnose-only rule from the loop above.
$held=static function(array $session,string $class='C4')use($p):bool {
    $eff=westy_autonomy_effective($p,$session,$class);
    if(isset($eff['limits']['unavailable']))throw new RuntimeException('the other limits were not read');
    return ($eff['limits']['route']??null)==='propose' && $eff['level']==='propose';
};
$free=static function(array $session,string $class,string $level)use($p):bool {
    $eff=westy_autonomy_effective($p,$session,$class);
    return !isset($eff['limits']['route']) && !isset($eff['limits']['unavailable']) && $eff['level']===$level;
};
// A workflow whose alert belongs to another computer is not readable as this session's alert.
$p->exec('UPDATE westy_alert_workflows SET alert_id=200 WHERE session_id=3');
s11_check($held($sessions[2]) && $free($sessions[2],'C0','auto_notify'),'unreadable alert link: changes held, reviewed checks untouched');
$p->exec('UPDATE westy_alert_workflows SET alert_id=100 WHERE session_id=3');
// One diagnose-only rule among the session's records is enough, whichever record holds it.
$p->exec("UPDATE westy_alert_queue_items SET rule_key='cpu' WHERE id=1");
s11_check($held($sessions[0]),'queue item says standard, workflow alert says diagnose-only');
$setRule('cpu');
$p->exec("UPDATE westy_alert_queue_items SET rule_key='agent_update_stalled' WHERE id=1");
s11_check($held($sessions[0]) && $free($sessions[1],'C4','auto_notify'),'queue item says diagnose-only, alert says standard; another session on that alert is untouched');
$p->exec("UPDATE westy_alert_queue_items SET rule_key='' WHERE id=1");
s11_check($held($sessions[0]) && $free($sessions[0],'C0','auto'),'queue item with no rule');
$setRule($new[1]);
// A continuation moves the workflow to a newer session. The older session still names it, the
// workflow reader refuses that link, and an unreadable link is held. The caller's copy of the
// session, which here says there is no key, is not what decides.
$p->exec("UPDATE westy_diag_sessions SET workflow_key='chat' WHERE id=4");
s11_check($held($sessions[3]+['workflow_key'=>null]) && $free($sessions[3],'C0','auto_notify'),'a session that names the workflow of another session is held');
$p->exec('UPDATE westy_diag_sessions SET workflow_key=NULL WHERE id=4');
s11_check($free($sessions[3],'C4','auto_notify'),'a session with no recorded alert has no ceiling');
// No workflow ledger: a queued session is still judged by its own item, in both directions.
$p->exec('ALTER TABLE westy_alert_workflows RENAME TO westy_alert_workflows_absent');
s11_check($held($sessions[4]),'no workflow ledger, diagnose-only item');
$setRule('cpu');
s11_check($free($sessions[4],'C4','auto'),'no workflow ledger, standard item');
$p->exec('ALTER TABLE westy_alert_workflows_absent RENAME TO westy_alert_workflows');
s11_check(!westy_autonomy_session_diagnose_only($p,[]) && !westy_autonomy_session_diagnose_only($p,['id'=>0]),'no session, no ceiling');

// A current native assessment with a pending update exercises the real planner on both routes.
$p->exec("CREATE TABLE tenants(id INTEGER PRIMARY KEY,status TEXT); INSERT INTO tenants VALUES(1,'active');
    CREATE TABLE maintenance_windows(tenant_id INTEGER,scope_type TEXT,scope_id INTEGER,is_enabled INTEGER,
        purpose TEXT,starts_at TEXT,ends_at TEXT,recurrence TEXT)");
$windowTime=time();
s11_check(!westy_adaptive_install_window($p,1,$windowTime),'unattended planner starts without a restart window');
$p->prepare("INSERT INTO maintenance_windows VALUES(1,'device',1,1,'restarts_only',?,?,'none')")
    ->execute([gmdate('Y-m-d H:i:s',$windowTime-3600),gmdate('Y-m-d H:i:s',$windowTime+7200)]);
s11_check(westy_adaptive_install_window($p,1,$windowTime),'the pending install has a device restart window');
$p->sqliteCreateFunction('JSON_UNQUOTE',static fn($v)=>$v,1);
$p->exec("CREATE TABLE westy_diag_probes(id INTEGER,session_id INTEGER,seq INTEGER,script_sha256 TEXT,terminal_review_json TEXT,decision TEXT,job_id INTEGER);
    CREATE TABLE repair_executions(job_id INTEGER,session_id INTEGER,tenant_id INTEGER,agent_id INTEGER,subject_id INTEGER,client_id INTEGER,customer_id TEXT,generation INTEGER,script_sha256 TEXT);
    CREATE TABLE endpoint_shell_actions(job_id INTEGER,staff_session_id INTEGER,tenant_id INTEGER,agent_id INTEGER,execution_generation INTEGER,
        script_sha256 TEXT,terminal_progress_json TEXT,result_json TEXT)");
$assess=westy_adaptive_stage('assess',300,'fixture');
$hash=hash('sha256',westy_adaptive_assessment_script());
$p->prepare("INSERT INTO westy_diag_probes VALUES(1,1,1,?,?,'auto',1)")->execute([$hash,json_encode(['version'=>3,'stage'=>$assess,'stage_sha256'=>endpoint_terminal_staff_stage_hash($assess)])]);
$now=gmdate('Y-m-d H:i:s');
$p->prepare("CREATE TABLE jobs AS SELECT 1 AS id,1 AS agent_id,'done' AS status,'powershell' AS job_type,
    0 AS exit_code,? AS created_at,? AS finished_at,'fixture' AS output")->execute([$now,$now]);
$p->prepare('INSERT INTO repair_executions VALUES(1,1,1,1,1,1,NULL,1,?)')->execute([$hash]);
$facts=['schema'=>1,'stage'=>'assess','observed_at'=>gmdate('c'),'os'=>['name'=>'Windows 11','build'=>26200,'product_type'=>1],
    'hardware'=>['disks'=>[]],'reboot_pending'=>false,'update_scan'=>['state'=>'complete','installer_busy'=>false,'total'=>1,'remaining'=>0,'updates'=>[$update]]];
$p->prepare('INSERT INTO endpoint_shell_actions VALUES(1,1,1,1,1,?,NULL,?)')->execute([$hash,json_encode([
    'state'=>'completed','truncated'=>false,'exit_code'=>0,'stderr'=>'','stdout'=>json_encode($facts)])]);
foreach(['cpu',$new[0],$new[1]] as $rule){
    $setRule($rule);
    $planned=westy_adaptive_plan($p,$sessions[0],['os_name'=>'Windows 11','agent_version'=>'1.27.0']);
    s11_check(isset($planned['opportunities']) && ($rule==='cpu'?($planned['stage']['name']??null)==='install_updates'
        :!isset($planned['stage']) && !isset($planned['turn'])),'planner '.$rule);
}

require __DIR__.'/westy_s11_alert_cases.php';
echo "S11 local cases: $checks passed.\n";
