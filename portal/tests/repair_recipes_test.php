<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
if (in_array('--temp-history', $argv, true)) {
    // The shared standing-approval fixture supplies the real tenant seam and payload hash.
    // It runs separately from the policy doubles used by the original database-free tests.
    require_once __DIR__.'/automation_standing_fixture.php';
    $history = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
    $root = standing_test_application($history);
    require_once $root.'/lib/repair_recipes.php';
    $temp = array_column(mp_builtin_script_catalog(), 'body', 'key')['maint_clear_temp'];
    $facts = westy_repair_prestate_parse(westy_repair_recipe('disk_pct:C:'), 'disk_pct:C:',
        'MP-PRESTATE-V1 {"free_bytes":1073741824,"size_bytes":10737418240,"candidate_files":2,"candidate_bytes":104857600}');
    $history->exec("CREATE TABLE agents(id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, is_archived INTEGER);
        INSERT INTO agents VALUES(1,1,1,0),(2,1,1,0),(3,2,2,0);
        CREATE TABLE clients(id INTEGER PRIMARY KEY, tenant_id INTEGER); INSERT INTO clients VALUES(1,1),(2,2);
        CREATE TABLE alerts(id INTEGER PRIMARY KEY, agent_id INTEGER, rule_key TEXT); INSERT INTO alerts VALUES(1,1,'disk_pct:C:');
        CREATE TABLE westy_alert_workflows(id TEXT, tenant_id INTEGER, agent_id INTEGER, session_id INTEGER, alert_id INTEGER);
        INSERT INTO westy_alert_workflows VALUES('temp-case',1,1,1,1);
        CREATE TABLE automation_runs(id INTEGER, agent_id INTEGER, automation_id INTEGER, alert_id INTEGER, job_id INTEGER);
        INSERT INTO automation_runs VALUES(1,1,1,1,9);
        CREATE TABLE repair_executions(generation INTEGER, tenant_id INTEGER, client_id INTEGER, agent_id INTEGER,
            job_id INTEGER, owner_kind TEXT, session_id INTEGER, script_sha256 TEXT, delivered_at TEXT, refused_at TEXT);
        CREATE TABLE westy_repair_attempts(workflow_id TEXT, tenant_id INTEGER, automation_run_id INTEGER,
            script_sha256 TEXT, prestate_state TEXT, prestate_json TEXT, prestate_sha256 TEXT);
        CREATE TABLE completed_run(payload TEXT, exit_code INTEGER, finished_at TEXT);
        CREATE VIEW jobs AS SELECT 9 AS id, 1 AS agent_id, 'powershell' AS job_type, 'done' AS status, * FROM completed_run");
    // Execution and attempt digests bind the delivered bytes; the allow pin normalizes newlines.
    $wireHash = hash('sha256',$temp);
    $at = gmdate('Y-m-d H:i:s', time()-600);
    $history->prepare('INSERT INTO completed_run VALUES(?,0,?)')->execute([$temp,$at]);
    $history->prepare("INSERT INTO repair_executions VALUES(7,1,1,1,9,'automation',1,?,?,NULL)")->execute([$wireHash,$at]);
    $history->prepare("INSERT INTO westy_repair_attempts VALUES('temp-case',1,1,?,'captured',?,?)")->execute([$wireHash,$facts['json'],$facts['sha256']]);
    $since = time()-7*86400;
    $tried = static fn(int $agent, int $cutoff) => westy_temp_cleanup_tried($history, $agent, $cutoff);
    $checks = ['captured temp fixture is valid'=>$facts['state'] === 'captured',
        'temp tried accepts delivered exit zero'=>$tried(1,$since)];
    $history->exec('UPDATE completed_run SET exit_code=1');
    $checks['temp tried accepts delivered exit one'] = $tried(1,$since);
    $checks['temp tried rejects a different agent'] = !$tried(2,$since);
    tenant_unbind();
    $checks['temp tried rejects a different tenant'] = tenant_scope(2, static fn()=>!$tried(1,$since));
    tenant_bind(1);
    $checks['temp tried rejects old evidence'] = !$tried(1,time()-60);
    $history->exec("UPDATE westy_repair_attempts SET prestate_state='missing'");
    $checks['temp tried rejects missing prestate'] = !$tried(1,$since);
    $history->exec("UPDATE westy_repair_attempts SET prestate_state='captured',prestate_sha256='damaged'");
    $checks['temp tried rejects a damaged prestate digest'] = !$tried(1,$since);
    $history->prepare('UPDATE westy_repair_attempts SET prestate_sha256=?')->execute([$facts['sha256']]);
    $setWire = static function(string $body) use($history): void {
        $digest=hash('sha256',$body);
        $history->prepare('UPDATE completed_run SET payload=?')->execute([$body]);
        $history->prepare('UPDATE repair_executions SET script_sha256=?')->execute([$digest]);
        $history->prepare('UPDATE westy_repair_attempts SET script_sha256=?')->execute([$digest]);
    };
    $setWire(file_get_contents(__DIR__.'/fixtures/maint_clear_temp_pre_disk.ps1'));
    $checks['temp tried rejects a retired body with authentic receipt and attempt digests'] = !$tried(1,$since);
    $setWire(str_replace("\n","\r\n",str_replace(["\r\n","\r"],"\n",$temp)));
    $checks['temp tried accepts the reviewed bytes on a CRLF wire'] = $tried(1,$since);
    $history->exec('UPDATE repair_executions SET delivered_at=NULL');
    $checks['temp tried rejects a job never delivered'] = !$tried(1,$since);
    foreach ($checks as $label=>$ok) echo ($ok ? 'PASS ' : 'FAIL ').$label."\n";
    exit(in_array(false,$checks,true) ? 1 : 0);
}
require_once __DIR__.'/../lib/repair_recipes.php';
$settings=[]; $n=0;
if (!function_exists('cfg')) {
    function cfg($key,$default=[]){global $settings;return $settings[$key]??$default;}
    function westy_policy_read(PDO $pdo):array{return ['capabilities'=>$GLOBALS['testCaps']];}
    function westy_policy_allows(PDO $pdo,string $capability):bool{return $GLOBALS['testCaps'][$capability];}
}
function rr_check(bool $ok,string $message):void{global $n;if(!$ok)throw new RuntimeException($message);$n++;}
rr_check(westy_repair_recipe_enabled(westy_repair_recipe('mem'),new PDO('sqlite::memory:'))===false,
    'loading only repair_recipes refuses memory recovery without its migration');
require_once __DIR__.'/../lib/self_healing.php'; // The remaining tests also bind v2 profiles directly.
foreach(westy_repair_recipes() as $rule=>$recipe){
    rr_check(westy_repair_recipe($rule)===$recipe,'exact rule lookup');
    rr_check(is_string($recipe['service_code']??null) && preg_match('/\A[a-z][a-z0-9_]{0,63}\z/D',$recipe['service_code'])===1,
        'valid case log service code for '.$rule);
    rr_check(westy_repair_recipe_enabled($recipe)===($recipe['catalog_key']==='fix_restart_spooler'),'new recipe is off by default');
    foreach([null,NAN,INF,-1] as $bad) rr_check(!westy_repair_sample_healthy($recipe,'none',$bad),'missing or impossible value refused');
    rr_check(!westy_repair_sample_healthy($recipe,'critical',1),'breaching value refused');
}
rr_check(westy_repair_recipe('disk_pct:I:')===null && westy_repair_recipe('svc_running:bits')===null,'unsupported symptom cannot select recipe');
$disk=westy_repair_recipe('disk_pct:C:'); $free=westy_repair_recipe('disk_free_gb:C:'); $defender=westy_repair_recipe('av_signature_age_days:Microsoft Defender Antivirus');
foreach (['mem','cpu'] as $metric) {
    $baseline=westy_repair_recipe('baseline:'.$metric);
    $original=westy_repair_recipe($metric);
    rr_check($baseline['prestate_probe']===$original['prestate_probe'] && $baseline['value_kind']==='baseline_band'
        && $baseline['max_gap_seconds']===1200 && $baseline['service_code']===$original['service_code']
        && $baseline['action_class']==='C1' && $baseline['rollback']===null && $baseline['restart']===false,
        'baseline helper contract '.$metric);
    rr_check(westy_repair_sample_healthy($baseline,'none',100) && !westy_repair_sample_healthy($baseline,'none',101)
        && westy_repair_original_threshold_clear($baseline,100,null,null),'baseline has no numeric alert threshold');
}
$memory=westy_repair_recipe('mem');
rr_check($memory['action_class']==='C1' && $memory['value_kind']==='mem_pct'
    && $memory['service_code']==='memory_helper_restart' && $memory['rollback']===null, 'whole-computer memory recipe');
rr_check(westy_repair_sample_healthy($memory,'none',100) && !westy_repair_sample_healthy($memory,'none',101)
    && !westy_repair_original_threshold_clear($memory,98,'gt',97), 'valid memory percentage below the original incident threshold');
$settings['westy_repairs']['recipes']['maint_memory_helper_restart']=true;
rr_check(!westy_repair_recipe_enabled($memory), 'legacy settings cannot grant a memory repair');
$cpu=westy_repair_recipe('cpu');
rr_check($cpu!==null && $cpu['value_kind']==='cpu_pct' && $cpu['service_code']==='cpu_helper_restart','whole-computer CPU recipe');
rr_check(westy_repair_sample_healthy($cpu,'none',0) && westy_repair_sample_healthy($cpu,'none',100)
    && !westy_repair_sample_healthy($cpu,'none',-1) && !westy_repair_sample_healthy($cpu,'none',101)
    && !westy_repair_sample_healthy($cpu,'warning',91), 'only physically valid clear CPU readings verify');
rr_check(westy_repair_original_threshold_clear($cpu,97,'gt',97) && !westy_repair_original_threshold_clear($cpu,97.1,'gt',97)
    && !westy_repair_original_threshold_clear($cpu,97,'gte',97),'CPU verification honors the incident comparison at equality');
$settings['westy_repairs']['recipes']['maint_cpu_helper_restart']=true;
rr_check(!westy_repair_recipe_enabled($cpu) && !westy_repair_recipe_enabled($cpu,new PDO('sqlite::memory:')),
    'neither legacy settings nor missing whole-computer storage grant a CPU repair');
rr_check(!westy_repair_sample_healthy($disk,'none',101),'invalid percentage refused');
rr_check(!westy_repair_sample_healthy($defender,'none',8),'relaxed Defender policy cannot certify old signatures');
rr_check(!westy_repair_original_threshold_clear($disk,96,'gt',95),'relaxed disk policy cannot erase original threshold');
rr_check(westy_repair_original_threshold_clear($free,6,'lt',5),'free-space recovery uses correct direction');
$cleanup = westy_repair_recipe('custom_component_cleanup_due:C:');
rr_check($cleanup === ['catalog_key'=>'fix_component_cleanup_low_disk','title'=>'Component store cleanup','action_class'=>'C2','max_level'=>'auto',
    'prestate_probe'=>'component_cleanup','rollback'=>null,'rollback_reason'=>'removed_components_not_restorable','service_code'=>'component_cleanup',
    'cause_code'=>'system_drive_low','max_gap_seconds'=>4500,'restart'=>false,'value_kind'=>'component_cleanup_due'],'exact component cleanup contract');
foreach (['custom_component_cleanup_due','custom_component_cleanup_due:C','custom_component_cleanup_due:D:'] as $other)
    rr_check(westy_repair_recipe($other)===null,'no cleanup recipe for '.$other);
foreach ([0,0.0,'0','0.0000'] as $zero) rr_check(westy_repair_sample_healthy($cleanup,'none',$zero),'database zero is healthy');
foreach ([1,2,null,NAN,INF,-INF,-1,'01','-0','1e-600','0e0','0 ','00'] as $bad)
    rr_check(!westy_repair_sample_healthy($cleanup,'none',$bad),'only a clear stored zero is healthy');
rr_check(!westy_repair_sample_healthy($cleanup,'critical',0),'a breach cannot be healthy');
$settings['westy_repairs']['recipes']['fix_component_cleanup_low_disk']=true;
rr_check(!westy_repair_recipe_enabled($cleanup),'legacy config cannot enable component cleanup');
$restart = westy_repair_recipe('custom_restart_overdue_days:Windows');
rr_check($restart === ['catalog_key'=>'fix_restart_overdue','title'=>'Overdue computer restart','action_class'=>'C2','max_level'=>'auto',
    'prestate_probe'=>'restart_pending','rollback'=>null,'rollback_reason'=>'restart_not_reversible','service_code'=>'pending_restart',
    'cause_code'=>'restart_overdue','max_gap_seconds'=>4500,'restart'=>false,'value_kind'=>'restart_overdue_days'],'exact computer restart contract');
rr_check(westy_repair_recipe('custom_restart_overdue_days:Other')===null && westy_repair_recipe('custom_restart_overdue_days')===null,'no other restart identity');
rr_check(westy_repair_sample_healthy($restart,'none',0) && westy_repair_sample_healthy($restart,'none','0.0000')
    && !westy_repair_sample_healthy($restart,'warning',0) && !westy_repair_sample_healthy($restart,'none',1)
    && !westy_repair_sample_healthy($restart,'none','1e-600'),'only a clear exact zero can sustain restart recovery');
$settings['westy_repairs']['recipes']['fix_restart_overdue']=true;
rr_check(!westy_repair_recipe_enabled($restart),'legacy config alone cannot grant computer restart');
foreach (['fix_restart_deferred', 'fix_restart_overdue'] as $key) {
    $body = str_replace("\r\n", "\n", array_column(mp_builtin_script_catalog(), 'body', 'key')[$key]);
    foreach ([$body, str_replace("\n", "\r\n", $body), str_replace("\n", " \t\r", $body)."\n \t"] as $copy) {
        rr_check(mp_catalog_restart_restriction($copy) === $key, 'saved copies keep the restart restriction');
    }
    foreach ([" ".$body, $body."\n# changed", str_replace(' /r ', '  /r ', $body)] as $other) {
        rr_check(mp_catalog_restart_restriction($other) === null, 'no match for other script content or internal spacing');
    }
}
$queue = westy_repair_recipe('custom_print_jobs_stuck:Spooler');
rr_check($queue['catalog_key']==='maint_clear_print_queue' && $queue['title']==='Print queue clear' && $queue['action_class']==='C2'
    && $queue['max_level']==='auto' && $queue['service_code']==='print_queue_clear' && $queue['value_kind']==='stuck_jobs'
    && $queue['max_gap_seconds']===1200 && $queue['restart']===true,'destructive print recipe and verification metadata');
foreach ([0,'0','0.0000'] as $value) rr_check(westy_repair_sample_healthy($queue,'none',$value),'zero stuck jobs is healthy');
foreach ([1,4,9999,'9999.0000',0.5,'10000',-1,'many',NAN,INF] as $value) rr_check(!westy_repair_sample_healthy($queue,'none',$value),'nonzero or invalid print count is unhealthy');
rr_check(!westy_repair_sample_healthy($queue,'warning',0),'a zero with a breaching level is unhealthy');
rr_check(westy_repair_original_threshold_clear($queue,4,'gte',5) && !westy_repair_sample_healthy($queue,'none',4),
    'four jobs below a raised alert threshold cannot establish recovery');
rr_check(westy_repair_original_threshold_clear($queue,0,'gte',1) && !westy_repair_original_threshold_clear($queue,1,'gte',1),
    'zero clears the original default threshold, even when the current alert is relaxed');
rr_check(westy_repair_recipe('custom_print_jobs_stuck:Other')===null && westy_repair_recipe('custom_print_jobs_stuck')===null,'exact print rule only');
rr_check(!westy_repair_original_threshold_clear($free,4,'lt',5),'insufficient free space refused');
rr_check(!westy_repair_original_threshold_clear($free,6,null,null),'missing original evidence refused');
$settings=['westy_repairs'=>['recipes'=>['maint_clear_temp'=>'true']]];
rr_check(!westy_repair_recipe_enabled($disk),'string flag does not activate');
$settings['westy_repairs']['recipes']['maint_clear_temp']=true;
rr_check(westy_repair_recipe_enabled($disk),'literal explicit opt-in recognized');
foreach (MP_RESTART_SERVICES as $name=>$entry) {
    $serviceRecipe=westy_repair_recipe('svc_running:'.$name);
    $settings['westy_repairs']['recipes'][$entry['catalog_key']]='true';
    rr_check(!westy_repair_recipe_enabled($serviceRecipe),'legacy string cannot opt in '.$name);
    $settings['westy_repairs']['recipes'][$entry['catalog_key']]=true;
    rr_check(westy_repair_recipe_enabled($serviceRecipe),'legacy exact-key boolean opt-in '.$name);
    unset($settings['westy_repairs']['recipes'][$entry['catalog_key']]);
}
foreach(mp_builtin_script_catalog() as $entry)if($entry['key']==='maint_clear_temp')$temp=$entry;
$script=$temp+['tenant_id'=>1,'catalog_key'=>$temp['key'],'catalog_revision'=>mp_catalog_revision($temp),
    'catalog_imported_at'=>'2026-11-03 12:00:00','platform'=>$temp['language'],'generated_by_ai'=>0,
    'ai_review_status'=>'none','review_required'=>1];
foreach(['disk_pct:C:','disk_free_gb:C:'] as $rule){
    $profile=mp_catalog_self_heal_profile('maint_clear_temp');
    $a=['id'=>10,'tenant_id'=>1,'match_rule'=>$rule,'cooldown_min'=>$profile['cooldown_min'],
        'max_per_day'=>$profile['max_per_day'],'v2_policy'=>self_healing_v2_profile_bind(10,$profile,$rule)['policy']];
    rr_check(westy_repair_cleanup_material($a,$script),'exact current cleanup material/profile accepted for '.$rule);
    foreach(['body'=>$script['body']."\nGet-ChildItem C:\\Users -Recurse",'catalog_revision'=>'f66a39c2b5399f0800aaf34e48ec19a3cbef869e480b0575f23576e3a4788e8f',
        'generated_by_ai'=>1,'community_publication_id'=>1,'catalog_key'=>'customer_system_temp'] as $key=>$value){
        rr_check(!westy_repair_cleanup_material($a,array_replace($script,[$key=>$value])),'changed or older cleanup material refused: '.$key);
    }
    rr_check(!westy_repair_cleanup_material(array_replace($a,['v2_policy'=>null]),$script),'legacy policy cannot gain cleanup authority');
    rr_check(!westy_repair_cleanup_material(array_replace($a,['tenant_id'=>2]),$script),'other tenant cannot borrow cleanup profile');
    $wrong=$a;$wrong['v2_policy']['match_rule_key']='disk_pct:D:';
    rr_check(!westy_repair_cleanup_material($wrong,$script),'changed cleanup profile refused');
}

$policyDb=new PDO('sqlite::memory:');
foreach ([false,true] as $allow) {
    $GLOBALS['testCaps']=['component_cleanup'=>$allow,'temporary_cleanup'=>!$allow,'computer_restart'=>!$allow];
    rr_check(westy_repair_recipe_enabled($cleanup,$policyDb)===$allow,'component cleanup requires its own capability');
    $GLOBALS['testCaps']=['computer_restart'=>$allow,'print_repair'=>!$allow,'low_risk_actions'=>!$allow];
    rr_check(!westy_repair_recipe_enabled($restart,$policyDb),'neither state of the restart capability can enable the recipe');
}
foreach ([false,true] as $lowRisk) foreach ([false,true] as $print) {
    $GLOBALS['testCaps']=['low_risk_actions'=>$lowRisk,'print_repair'=>$print];
    foreach (MP_RESTART_SERVICES as $name=>$entry)
        rr_check(westy_repair_recipe_enabled(westy_repair_recipe('svc_running:'.$name),$policyDb)===$lowRisk,'independent low-risk gate '.$name);
    rr_check(westy_repair_recipe_enabled(westy_repair_recipe('svc_running:Spooler'),$policyDb)===$print,'independent print gate');
}
$gib = 1073741824;
$pre = ['free_bytes'=>2*$gib, 'size_bytes'=>100*$gib, 'candidate_files'=>10, 'candidate_bytes'=>$gib];
$state = westy_repair_prestate_parse($free, 'disk_free_gb:C:', 'MP-PRESTATE-V1 '.json_encode($pre));
$attempt = ['prestate_state'=>$state['state'], 'prestate_json'=>$state['json'], 'prestate_sha256'=>$state['sha256']];
$expected = [
    'temp reclaimed bytes use the free-space delta'=>westy_repair_reclaimed_bytes($pre, 'disk_free_gb', 3) === $gib,
    'temp reclaimed bytes clamp a loss at zero'=>westy_repair_reclaimed_bytes($pre, 'disk_free_gb', 1) === 0,
    'temp sub-resolution free-space gain omitted'=>westy_repair_reclaimed_bytes($pre, 'disk_free_gb', 2.05) === null,
    'temp sub-resolution percentage gain omitted'=>westy_repair_reclaimed_bytes($pre, 'disk_pct', 97.5) === null,
    'temp exit one reports that nothing could be removed'=>trim(westy_repair_temp_failure_note('disk_free_gb:C:', $attempt, 'done', 1)) === 'No temporary file could be removed.',
    'temp exit zero has no failure note'=>westy_repair_temp_failure_note('disk_free_gb:C:', $attempt, 'done', 0) === '',
];
$command = escapeshellarg(PHP_BINARY).' '.escapeshellarg(__FILE__).' --temp-history';
passthru($command, $historyExit);
$failed = $historyExit === 0 ? 0 : 1;
foreach ($expected as $name=>$ok) {
    echo ($ok ? 'PASS ' : 'FAIL ').$name."\n";
    if (!$ok) $failed++;
}
if ($failed) exit(1);
echo "PASS repair recipe evidence: $n checks\n";
