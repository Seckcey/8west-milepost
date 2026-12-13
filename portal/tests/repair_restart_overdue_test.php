<?php
/** Exercise real recipe authority, card matching and the catalog contract without an OS, provider or MySQL. */
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
require_once __DIR__.'/fixtures/tenant_context_memo.php';
$root=sys_get_temp_dir().'/mp-restart-authority-'.bin2hex(random_bytes(8));
mkdir($root,0700);
register_shutdown_function(static function() use ($root):void {
    foreach (glob($root.'/*.php') as $file) unlink($file);
    rmdir($root);
});
foreach (['westy_repair','repair_recipes','westy_case_check_parser','script_catalog','self_healing','westy_queue_policy','westy_cleanup_stop','baseline_repair','baseline_alerts','alert_rule_keys','script_catalog_pins',
    'westy_lesson_sources','westy_routes','westy_workflow_learning','westy_workflow_policy','endpoint_shell_policy','westy_recipe_allow','automation_approval'] as $lib)
    copy(__DIR__.'/../lib/'.$lib.'.php',$root.'/'.$lib.'.php');
foreach (['bootstrap','script_runs','automation_dispatch','repair_execution','repair_observation','patch'] as $lib)
    file_put_contents($root.'/'.$lib.'.php','<?php');
require $root.'/repair_recipes.php';
require $root.'/self_healing.php';
require $root.'/westy_queue_policy.php';
require $root.'/westy_repair.php';
require_once $root.'/automation_approval.php';

function tenant_require():int { return 1; }
function tenant_query(PDO $pdo,string $sql,array $args):PDOStatement { $q=$pdo->prepare($sql); $q->execute($args); return $q; }
function cfg(string $key,mixed $default):mixed { return $key==='westy_repairs' ? ['enabled'=>true] : $default; }
function repair_execution_enabled():bool { return true; }
function repair_execution_required(PDO $pdo,int $agent):bool { return $agent===1; }
function westy_diag_session_get(PDO $pdo,int $tenant,int $id):array { return ['id'=>1,'status'=>'active','agent_id'=>1]; }
function westy_workflow_for_session(PDO $pdo,int $id):array { return ['alert_id'=>1,'customer_id'=>'fixture']; }
function westy_client_policy_context(PDO $pdo,array $s):void {}
function repair_execution_session_authorized(PDO $pdo,int $id,int $agent,bool $automatic):bool { return !$GLOBALS['inputs']['stopped']; }
function westy_workflow_can_work(PDO $pdo,int $sid):bool { return true; }
function westy_workflow_alert(PDO $pdo,int $id):array { return ['agent_id'=>1,'suite_customer_id'=>'fixture','rule_key'=>$GLOBALS['rule']]; }
function westy_workflow_allowed(array $alert,PDO $pdo):bool { return true; }
function westy_autonomy_effective(PDO $pdo,array $s,string $class,array $recipe):array {
    if ($class!=='C2') throw new RuntimeException('Expected the ordinary C2 autonomy reader');
    return ['level'=>$GLOBALS['inputs']['level']];
}
function ai_staff_installed(PDO $pdo):bool { return $GLOBALS['inputs']['staff']; }
function ai_staff_autonomy_columns(PDO $pdo):bool { return $GLOBALS['inputs']['columns']; }
function westy_policy_read(PDO $pdo):?array { return ($GLOBALS['inputs']['stored']??true) ? ['version'=>1] : null; }
function westy_policy_allows(PDO $pdo,string $key):bool { return $key===($GLOBALS['capability']??'computer_restart') && $GLOBALS['inputs']['cap']; }
function patch_allows_overdue_restart(PDO $pdo,int $agent):bool { return $agent===1 && $GLOBALS['inputs']['patch']; }
function maintenance_active_for_agent(int $agent,int $now,int $through,string $for='quiet'):bool {
    if ($for !== 'restart') throw new RuntimeException('The overdue restart must request restart permission');
    return $agent===1 && $through===$now+300 && $GLOBALS['inputs']['window'];
}
function westy_queue_item_for_session(PDO $pdo,int $sid):array { return ['id'=>1]; }
function westy_queue_policy_hash(PDO $pdo,array $item,string $fingerprint):string { return hash('sha256','fixture queue'); }
function rr_assert(bool $ok,string $label):void { if (!$ok) throw new RuntimeException($label); }

$p=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$p->exec('CREATE TABLE westy_queue_approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER,item_id INTEGER,kind TEXT,subject_id INTEGER,
    decided_by INTEGER,status TEXT,script TEXT,script_sha256 TEXT,approval_fingerprint TEXT,policy_sha256 TEXT,expires_at TEXT,job_id INTEGER)');
$rule='custom_restart_overdue_days:Windows';
$entry=array_column(mp_builtin_script_catalog(),null,'key')['fix_restart_overdue'];
$script=$entry+['id'=>2,'tenant_id'=>1,'catalog_key'=>$entry['key'],'catalog_revision'=>mp_catalog_revision($entry),
    'catalog_imported_at'=>'2026-11-19 01:00:00','platform'=>'powershell','generated_by_ai'=>0,'ai_review_status'=>'none','review_required'=>1];
$automation=['id'=>3,'tenant_id'=>1,'match_rule'=>$rule,'cooldown_min'=>1440,'max_per_day'=>1,
    'v2_policy'=>self_healing_v2_profile_bind(3,$entry,$rule)['policy']];
$good=['level'=>'auto','stopped'=>false,'cap'=>true,'staff'=>true,'columns'=>true,'patch'=>true,'window'=>true];
$inputs=$good;
rr_assert(!westy_repair_recipe_config_allows(westy_repair_recipe($rule),$p)
    && !westy_repair_recipe_config_allows(westy_repair_recipe($rule),null),'no policy can enable the overdue restart');
$authorize=static fn(bool $preview=false):bool=>westy_repair_authority($p,1,$automation,$script,$preview);
foreach (['off','propose','auto_notify','auto'] as $level) {
    foreach ([false,true] as $window) {
        $inputs=array_replace($good,['level'=>$level,'window'=>$window]);
        rr_assert(!$authorize(),"unattended restart denied $level window=$window");
        rr_assert(!$authorize(true),"restart preview denied $level window=$window");
    }
}
foreach (['cap'=>false,'staff'=>false,'columns'=>false,'patch'=>false,'stopped'=>true] as $gate=>$bad) {
    $inputs=array_replace($good,[$gate=>$bad]); rr_assert(!$authorize(),'in-window refusal for '.$gate);
    $inputs=$good; rr_assert(!$authorize(),'restart remains disabled after restoring '.$gate);
}
$inputs=array_replace($good,['level'=>'propose','window'=>false]);
rr_assert(preg_match('/^[0-9a-f]{64}$/D',mp_locked_fingerprint('automation',$automation,$script))===1,
    'the staged approval library fingerprints the actual restart contract');
$p->prepare("INSERT INTO westy_queue_approvals VALUES(1,1,1,'recipe',3,7,'approved',?,?,?,?,?,NULL)")
    ->execute([$script['body'],hash('sha256',$script['body']),mp_locked_fingerprint('automation',$automation,$script),
        westy_queue_policy_hash($p,[],'fixture'),gmdate('Y-m-d H:i:s',time()+600)]);
rr_assert(!$authorize(),'even exact current human approval cannot revive the overdue repair');
foreach (["status='pending'","decided_by=NULL","policy_sha256='stale'","script_sha256='stale'","expires_at='2000-01-01 00:00:00'"] as $change) {
    $p->beginTransaction();
    try { $p->exec('UPDATE westy_queue_approvals SET '.$change); rr_assert(!$authorize(),'card refusal for '.$change); }
    finally { $p->rollBack(); }
}
$inputs['patch']=false; rr_assert(!$authorize(),'never overrides an otherwise exact human approval');
$inputs['patch']=true; rr_assert(!$authorize(),'human approval and permitted patch policy cannot revive the overdue repair');
rr_assert(!westy_repair_authority($p,1,$automation,array_replace($script,['body'=>$script['body'].' '])), 'one changed script byte');
rr_assert(!westy_repair_authority($p,1,array_replace($automation,['v2_policy'=>null]),$script), 'legacy automation');
// Reuse the same authority harness with a different exact case and policy capability.
$rule='custom_component_cleanup_due:C:';
$capability='component_cleanup';
$entry=array_column(mp_builtin_script_catalog(),null,'key')['fix_component_cleanup_low_disk'];
$script=array_replace($script,$entry,['catalog_key'=>$entry['key'],'catalog_revision'=>mp_catalog_revision($entry)]);
$automation=array_replace($automation,['match_rule'=>$rule,'cooldown_min'=>10080,'v2_policy'=>self_healing_v2_profile_bind(3,$entry,$rule)['policy']]);
$p->exec("DELETE FROM westy_queue_approvals;
    CREATE TABLE agents(id INTEGER, tenant_id INTEGER, client_id INTEGER, agent_uid TEXT, is_archived INTEGER);
    CREATE TABLE clients(id INTEGER, tenant_id INTEGER, suite_customer_id TEXT);
    CREATE TABLE scripts(id INTEGER, tenant_id INTEGER, catalog_key TEXT, body TEXT);
    CREATE TABLE westy_device_cleanup_stops(tenant_id INTEGER, agent_id INTEGER, client_id INTEGER, customer_id TEXT, stopped INTEGER, agent_identity_sha256 TEXT);
    INSERT INTO agents VALUES(1,1,1,'cleanup-fixture',0); INSERT INTO clients VALUES(1,1,'fixture')");
$p->prepare("INSERT INTO westy_device_cleanup_stops VALUES(1,1,1,'fixture',0,?)")->execute([hash('sha256','cleanup-fixture')]);
$allowed=static fn(bool $preview=false):bool=>westy_repair_authority($p,1,$automation,$script,$preview);
// Restart's patch policy and mandatory window are both unavailable in the positive cleanup control.
$good=array_replace($good,['stored'=>true,'patch'=>false,'window'=>false]);
foreach (['off','propose','auto_notify','auto'] as $level) {
    $inputs=array_replace($good,['level'=>$level]);
    rr_assert($allowed()===($level==='auto') && $allowed(true)===($level!=='off'),'component cleanup C2 authority and card preview at '.$level);
}
foreach (['cap','staff','columns','stored'] as $gate) {
    $inputs=array_replace($good,[$gate=>false]);
    rr_assert(!$allowed() && !$allowed(true),'cleanup requires '.$gate.' even for selection');
}
$inputs=array_replace($good,['stopped'=>true]);
rr_assert(!$allowed(),'the ordinary Stop fence applies');
$inputs=$good;
rr_assert($allowed() && !mp_cleanup_payload_stopped($p,1,$script['body']),'exact component cleanup outside maintenance');
$p->exec('UPDATE westy_device_cleanup_stops SET stopped=1');
rr_assert(!$allowed() && mp_cleanup_catalog_stopped($p,1,$script) && mp_cleanup_payload_stopped($p,1,$script['body']),
    'the explicit device Stop blocks both dispatch material and the exact library payload');
rr_assert(!mp_cleanup_payload_stopped($p,1,array_column(mp_builtin_script_catalog(),'body','key')['diag_system_drive_cleanup_due']),
    'the read-only cleanup check remains available during Stop');
$oldBody="# Synthetic earlier imported cleanup\nexit 0";
$p->prepare("INSERT INTO scripts VALUES(4,1,'fix_component_cleanup_low_disk',?)")->execute([$oldBody]);
foreach (["\n","\r\n","\r"] as $separator) {
    $wire=str_replace("\n",$separator,$oldBody);
    rr_assert(mp_cleanup_payload_stopped($p,1,$wire) && mp_cleanup_script_hash_stopped($p,1,hash('sha256',$wire)),
        'the same device Stop covers retained library and native payloads in each ordinary line ending');
}
rr_assert(!mp_cleanup_script_hash_stopped($p,1,hash('sha256',$oldBody.' ')),'an unrelated native digest is separate from cleanup');
$p->exec('UPDATE westy_device_cleanup_stops SET stopped=0');
foreach ([['v2_policy'=>null],['match_rule'=>'component_cleanup'],['cooldown_min'=>1]] as $change)
    rr_assert(!westy_repair_authority($p,1,array_replace($automation,$change),$script),'exact cleanup v2 contract');
foreach ([['body'=>$script['body'].' '],['catalog_key'=>'maint_component_cleanup']] as $change)
    rr_assert(!westy_repair_authority($p,1,$automation,array_replace($script,$change)),'cleanup material drift');
rr_assert(mp_catalog_component_cleanup($rule,$script['body'])
    && !mp_catalog_component_cleanup($rule,$script['body'].' ') && !mp_catalog_component_cleanup('custom_component_cleanup_due:D:',$script['body'])
    && !mp_catalog_window_restart($rule,$script['body']),'cleanup identity is exact and never grants the restart window');
$inputs['level']='propose';
$p->prepare("INSERT INTO westy_queue_approvals VALUES(1,1,1,'recipe',3,7,'pending',?,?,?,?,?,NULL)")
    ->execute([$script['body'],hash('sha256',$script['body']),mp_locked_fingerprint('automation',$automation,$script),
        westy_queue_policy_hash($p,[],'fixture'),gmdate('Y-m-d H:i:s',time()+600)]);
rr_assert(!$allowed(),'a pending card cannot provide human approval even with an inconsistent decision owner');
$p->exec("UPDATE westy_queue_approvals SET status='approved'");
rr_assert($allowed(),'a real exact approved cleanup card at propose can authorize one delivery');
$inputs['cap']=false;
rr_assert(!$allowed(),'a card cannot override the disabled cleanup capability');
echo "PASS hermetic restart and component cleanup authority matrices\n";
