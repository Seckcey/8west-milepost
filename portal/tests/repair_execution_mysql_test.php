<?php
/** Actual MySQL transactions and production helpers; only the external Safeharbor transport is replaced. */
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
$host=getenv('MILEPOST_TEST_DB_HOST'); $base=getenv('MILEPOST_TEST_DB_NAME');
if (!$host || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/',(string)$base)
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES') exit(2);
$schema=$base.'_repair_'.bin2hex(random_bytes(3));
$root=sys_get_temp_dir().'/mp-repair-'.bin2hex(random_bytes(6));
mkdir($root.'/lib',0700,true); mkdir($root.'/config',0700,true);
mkdir($root.'/resources',0700);copy(__DIR__.'/../resources/endpoint-shell-policy.json',$root.'/resources/endpoint-shell-policy.json');
foreach (glob(__DIR__.'/../lib/*.php') as $file) copy($file,$root.'/lib/'.basename($file));
// Synthetic sign-in/CSRF boundary; the real sponsor POST, user locks, audit and writes run unchanged.
require_once __DIR__.'/westy_s1_fixture.php';
require_once __DIR__.'/repair_recipe_allow_fixture.php';
require_once __DIR__.'/westy_s3_fixture.php';
s1_fixture_stage_auth($root);
if(!defined('WESTY_QUEUE_TEST_BOOTSTRAP')){
    // This suite exercises the historical pre-capability pilot. S1 stop storage is
    // present, while capability availability remains the original synthetic absence.
    $policy=file_get_contents($root.'/lib/westy_capability_policy.php');
    $policy=str_replace('function westy_policy_installed(', 'function s1_unused_policy_installed(', $policy);
    file_put_contents($root.'/lib/westy_capability_policy.php',$policy."\nfunction westy_policy_installed(PDO \$pdo):bool{return false;}\n");
}
if(defined('WESTY_LEGACY_INTAKE_FIXTURE')){
    // Isolate existing policy/AI provisioning tests from the synthetic native
    // device transport. The real version/presence/automatic queue path is tested
    // without this substitution in endpoint_terminal_alert_mysql_test.php.
    $adaptiveSource=file_get_contents($root.'/lib/westy_adaptive.php');
    $begin=strpos($adaptiveSource,'function westy_adaptive_intake_ready(');
    $end=strpos($adaptiveSource,'function westy_adaptive_update_identity(',$begin);
    if($begin===false||$end===false)throw new RuntimeException('Native availability fixture boundary missing');
    $adaptiveSource=substr($adaptiveSource,0,$begin).'function westy_adaptive_intake_ready(PDO $pdo,array $agent):bool{return true;}'."\n\n".substr($adaptiveSource,$end);
    file_put_contents($root.'/lib/westy_adaptive.php',$adaptiveSource);
}
if(is_dir(__DIR__.'/../lib/tenant_ai')){
    mkdir($root.'/lib/tenant_ai',0700);
    foreach(glob(__DIR__.'/../lib/tenant_ai/*.php') as $file)copy($file,$root.'/lib/tenant_ai/'.basename($file));
}
if(!defined('WESTY_REAL_TENANT_AI_TEST')){
    $ai=file_get_contents($root.'/lib/ai.php');
    if(str_contains($ai,'function ai_tenant_context(')){
        $ai=str_replace('function ai_tenant_context(', 'function fixture_unused_ai_tenant_context(', $ai);
        $ai.="\nfunction ai_tenant_context(?int \$tenantId=null,?int \$revision=null,string \$action='status',?string \$role=null):array{return ['status'=>'internal_legacy','revision'=>0];}\n";
        file_put_contents($root.'/lib/ai.php',$ai);
    }
    // Pin a priced model only after ai_resolve_selection() reads the tenant's ID status.
    // The cold HTTP fixture restores that lookup so preflight can populate the request memo.
    $ai=str_replace('function ai_legacy_selection(', 'function fixture_unused_ai_legacy_selection(', $ai,$count);
    if($count!==1)throw new LogicException('Expected one legacy catalog selector in the repair fixture.');
    $ai.="\nfunction ai_legacy_selection(array \$in):array{return ['provider'=>'openai','model'=>'gpt-6-luna','effort'=>'low'];}\n";
    file_put_contents($root.'/lib/ai.php',$ai);
}
function fixture_other_process(callable $hook):void
{
    $scope=$GLOBALS['ai_staff_actor_stack']??[];$GLOBALS['ai_staff_actor_stack']=[];
    try{$hook();}finally{$GLOBALS['ai_staff_actor_stack']=$scope;}
}
if (defined('WESTY_QUEUE_TEST_BOOTSTRAP')) {
    // External presence/provider seams only; queue, transactions and dispatcher execute unchanged.
    // A hook stands in for something another PHP process does while this one waits (a person's Stop
    // on a second connection, a device going offline). That process is never inside this one's AI
    // staff scope, so fixture_other_process() runs the hook with the scope set aside.
    $rt=file_get_contents($root.'/lib/realtime.php');
    $rt=str_replace("\$p = rt_presence_one(\$agentId, \$tenantId);", "if (isset(\$GLOBALS['queue_presence_hook'])) { \$hook=\$GLOBALS['queue_presence_hook']; unset(\$GLOBALS['queue_presence_hook']); fixture_other_process(\$hook); } return \$GLOBALS['queue_online'] ?? true;\n    \$p = rt_presence_one(\$agentId, \$tenantId);",$rt);
    // One question about several computers: only a test that asks for it gets an answer without the server.
    $rt=str_replace("    \$res = rt_call('GET', '/internal/presence', [], \$query);","    if (isset(\$GLOBALS['queue_presence_all'])) { (\$GLOBALS['queue_presence_all'])(\$ids); return array_fill_keys(\$ids, ['online' => \$GLOBALS['queue_online'] ?? true]); }\n    \$res = rt_call('GET', '/internal/presence', [], \$query);",$rt);
    file_put_contents($root.'/lib/realtime.php',$rt);
    $ai=file_get_contents($root.'/lib/ai.php');
    $ai=str_replace('return ai_stub_complete($schema);',"if (isset(\$GLOBALS['queue_provider_requests'])) \$GLOBALS['queue_provider_requests'][]=['system'=>\$system,'user'=>\$user]; if (isset(\$GLOBALS['queue_provider_hook'])) { \$hook=\$GLOBALS['queue_provider_hook']; unset(\$GLOBALS['queue_provider_hook']); fixture_other_process(\$hook); } return \$GLOBALS['queue_provider_reply'] ?? ai_stub_complete(\$schema);",$ai);
    file_put_contents($root.'/lib/ai.php',$ai);
}
// Only signed remote availability is synthetic; the intake and all policy/queue
// transactions remain real. Missing/skipped/changed setup is exercised below.
if(defined('WESTY_POLICY_TEST_BOOTSTRAP')&&!defined('WESTY_REAL_TENANT_AI_TEST')){
    $ai=file_get_contents($root.'/lib/ai.php');
    $ai=str_replace('function ai_tenant_readiness(', 'function fixture_unused_ai_tenant_readiness(', $ai);
    $ai.="\nfunction ai_tenant_readiness(int \$tenantId): array { if(\$tenantId!==tenant_require())throw new RuntimeException('tenant mismatch'); return \$GLOBALS['policy_ai_readiness']??['ready'=>true,'status'=>'active','revision'=>1]; }\n";
    file_put_contents($root.'/lib/ai.php',$ai);
}
// Agent polling runs in another PHP process; its synthetic status is a fixture
// file, never a live support request. Production validates the same response.
$ownership=file_get_contents($root.'/lib/customer_device_ownership.php');
$start=strpos($ownership,'function mp_co_ownership_send(string $body): array');
$end=strpos($ownership,'function mp_co_ownership_clear',$start);
$ownership=substr($ownership,0,$start).<<<'PHP'
function mp_co_ownership_send(string $body): array {
    $fixture=json_decode((string)@file_get_contents(__DIR__.'/../ownership.json'),true);
    if(!is_array($fixture))return ['ok'=>false];
    $request=json_decode($body,true);$states=[];
    foreach($request['workflows'] as $w){
        $state=['workflow_key'=>$w['workflow_key'],'customer_id'=>$w['customer_id'],'alert_key'=>$w['alert_key'],
            'ticket_id'=>$w['ticket_id'],'version'=>$w['expected_version'],'state'=>'needs_human','ticket_status'=>'open'];
        $states[]=array_replace($state,$fixture['override']??[]);
    }
    return ['ok'=>true,'contract'=>'westy-device-ownership-v1','request_key'=>$request['request_key'],'states'=>$states];
}

PHP
.substr($ownership,$end);
file_put_contents($root.'/lib/customer_device_ownership.php',$ownership);
$workflow=file_get_contents($root.'/lib/westy_workflow.php');
$start=strpos($workflow,'function westy_workflow_send(string $body): array');
$end=strpos($workflow,'function westy_workflow_receipt_valid',$start);
$workflow=substr($workflow,0,$start)."function westy_workflow_send(string \$body): array { return repair_test_receiver(\$body); }\n\n".substr($workflow,$end);
file_put_contents($root.'/lib/westy_workflow.php',$workflow);
// The window itself is tested below. Make the integration scenario independent of CI wall-clock hour.
$repair=file_get_contents($root.'/lib/westy_repair.php');
$repair=str_replace('westy_repair_window_open()',defined('WESTY_S4_TEST_BOOTSTRAP')
    ?'westy_repair_window_open((int)($GLOBALS["s4_restart_clock"]??1789614000))':'westy_repair_window_open(1789614000)',$repair);
file_put_contents($root.'/lib/westy_repair.php',$repair);
$customer='11111111-1111-4111-8111-111111111111';
// Historical fixtures use a non-house slug to exercise the state without house-only migration seeds.
$repairFixtureTenantSlug ??= 'test';
$config=['db'=>['host'=>$host,'port'=>(int)(getenv('MILEPOST_TEST_DB_PORT')?:3306),'name'=>$schema,
    'user'=>getenv('MILEPOST_TEST_DB_USER'),'pass'=>getenv('MILEPOST_TEST_DB_PASS')?:'','charset'=>'utf8mb4'],
    'tenancy'=>['mode'=>'pool'],'repair_execution'=>['enabled'=>true],'westy_repairs'=>['enabled'=>true],
    'automation'=>['enabled'=>true,'scheduled_enabled'=>true],'ai'=>['enabled'=>true,'provider'=>'stub','allow_stub'=>true],
    'westy_workflow'=>['enabled'=>true,'tenant_slugs'=>[$repairFixtureTenantSlug],'customer_ids'=>[$customer],'agent_ids'=>[1],
        'escalation_assignees'=>[$repairFixtureTenantSlug=>1],'auto_start'=>[['enabled'=>true,'tenant_id'=>1,'sponsor_user_id'=>1,'rule_keys'=>['svc_running:Spooler']]]]];
if(defined('WESTY_REAL_TENANT_AI_TEST'))$config['tenant_ai']=['enabled'=>true,'service_secret'=>str_repeat('a',64)];
file_put_contents($root.'/config/config.php',"<?php\nreturn ".var_export($config,true).';');
$options=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false];
$dsn='mysql:host='.$host.';port='.$config['db']['port'];
$admin=new PDO($dsn,$config['db']['user'],$config['db']['pass'],$options);
$admin->exec("CREATE DATABASE `$schema` CHARACTER SET utf8mb4");
register_shutdown_function(static function()use($admin,$schema,$root):void {
    if (function_exists('db') && db()->inTransaction()) db()->rollBack();
    $admin->exec("DROP DATABASE IF EXISTS `$schema`");
    $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
    foreach($it as $f) { if($f->isDir()) rmdir($f->getPathname()); else unlink($f->getPathname()); } rmdir($root);
});
require $root.'/lib/westy_diag_driver.php';
tenant_bind(1); $p=db(); $other=new PDO($dsn.';dbname='.$schema,$config['db']['user'],$config['db']['pass'],$options);
$other->exec('SET innodb_lock_wait_timeout=1');
$ddl=[
"CREATE TABLE inventory (agent_id INT UNSIGNED PRIMARY KEY,data_json LONGTEXT,updated_at DATETIME)",
"CREATE TABLE tenants (id INT UNSIGNED PRIMARY KEY,status VARCHAR(20),slug VARCHAR(100))",
"CREATE TABLE users (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,is_active INT,role VARCHAR(20),westy_permission VARCHAR(10))",
"CREATE TABLE clients (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,suite_customer_id CHAR(36))",
"CREATE TABLE agents (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,client_id INT UNSIGNED,site_id INT UNSIGNED NULL,group_id INT UNSIGNED NULL,os_name VARCHAR(80),capabilities_json TEXT,agent_version VARCHAR(20),last_seen_at DATETIME,presence VARCHAR(20),is_archived INT DEFAULT 0,isolated INT DEFAULT 0)",
"CREATE TABLE jobs (id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,agent_id INT UNSIGNED,created_by INT UNSIGNED NULL,job_type VARCHAR(40),payload MEDIUMTEXT,status VARCHAR(20) DEFAULT 'queued',exit_code INT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,queued_at DATETIME DEFAULT CURRENT_TIMESTAMP,picked_at DATETIME NULL,finished_at DATETIME NULL,output TEXT,delivered_via VARCHAR(20) DEFAULT 'poll',tool_action_id VARCHAR(100) NULL)",
"CREATE TABLE scripts (id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED,name VARCHAR(160),description VARCHAR(500),language VARCHAR(20),platform VARCHAR(20),body TEXT,version INT DEFAULT 1,run_count INT DEFAULT 0,risk_level VARCHAR(20),generated_by_ai INT DEFAULT 0,review_required INT DEFAULT 1,ai_review_status VARCHAR(20) DEFAULT 'none',catalog_key VARCHAR(64),catalog_revision CHAR(64),catalog_imported_at DATETIME)",
"CREATE TABLE automations (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,name VARCHAR(160),script_id INT UNSIGNED,is_enabled INT,scope_type VARCHAR(20),scope_id INT NULL,match_rule VARCHAR(80),match_severity VARCHAR(20),cooldown_min INT,max_per_day INT)",
"CREATE TABLE script_schedules (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,script_id INT UNSIGNED,is_enabled INT,scope_type VARCHAR(20),scope_id INT NULL,schedule_type VARCHAR(20),interval_min INT,time_of_day VARCHAR(8),days_of_week VARCHAR(30),last_run_at DATETIME NULL)",
"CREATE TABLE automation_approval_decisions (id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED,subject_type VARCHAR(20),subject_id INT UNSIGNED,fingerprint CHAR(64),decision VARCHAR(20),KEY decision_range(tenant_id,subject_type,subject_id))",
"CREATE TABLE automation_runs (id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,automation_id INT UNSIGNED,alert_id BIGINT UNSIGNED,agent_id INT UNSIGNED,job_id INT UNSIGNED,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,UNIQUE KEY uq_autorun(automation_id,alert_id))",
"CREATE TABLE maintenance_windows (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,scope_type VARCHAR(20),scope_id INT NULL,starts_at DATETIME,ends_at DATETIME,recurrence VARCHAR(100),is_enabled INT)",
"CREATE TABLE policies (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,doc_json TEXT)",
"CREATE TABLE policy_assignments (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,policy_id INT,scope_type VARCHAR(20),scope_id INT NULL,priority INT,is_enabled INT)",
"CREATE TABLE westy_diag_sessions (id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED,user_id INT UNSIGNED,agent_id INT UNSIGNED,status VARCHAR(20),workflow_key CHAR(36),problem TEXT,report TEXT,permission_snapshot VARCHAR(10),created_at DATETIME DEFAULT CURRENT_TIMESTAMP,closed_at DATETIME NULL)",
"CREATE TABLE westy_diag_probes (id INT UNSIGNED PRIMARY KEY,session_id INT UNSIGNED,script TEXT,script_sha256 CHAR(64),decision VARCHAR(20),job_id INT NULL)",
"CREATE TABLE audit_log (id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED,user_id INT NULL,agent_id INT NULL,action VARCHAR(64),detail TEXT,ip VARCHAR(64),created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    KEY idx_audit_created(created_at),KEY idx_audit_agent_created(agent_id,created_at),KEY idx_audit_tenant_created(tenant_id,created_at))",
];
foreach($ddl as $sql) $p->exec($sql.' ENGINE=InnoDB');
// Execute the real alert schema so recovery tests cannot invent a comparator/evidence column.
$alertMigration=file_get_contents(__DIR__.'/../db/migrations/2026-07-01_phase2_alerting.sql');
foreach (['alerts','alert_state'] as $table) {
    if (!preg_match('/CREATE TABLE IF NOT EXISTS '.$table.' \([\s\S]*?\) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;/', $alertMigration, $definition)) {
        throw new RuntimeException('Actual alert table definition unavailable');
    }
    $p->exec($definition[0]);
}
foreach(['2026-08-21_self_healing_v2.sql','2026-09-07_westy_alert_workflows.sql'] as $file) {
    $sql=file_get_contents(__DIR__.'/../db/migrations/'.$file);
    $sql=str_replace('ALTER TABLE westy_diag_sessions ADD COLUMN workflow_key CHAR(36) NULL;','',$sql);
    $p->exec($sql);
}
require_once __DIR__.'/sql_file.php';
// Shared by the real customer-operation and Westy cron fixtures too.
if (!defined('MW_PURPOSE_TEST_FIXTURE')) {
    // The purpose suite starts from the older schema and applies this migration itself.
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-25_maintenance_window_purpose.sql'));
}
mp_test_execute_sql_file($p,mp_test_migration('2026-11-16_cron_heartbeats.sql'));
mp_test_execute_sql_file($p,mp_test_migration('2026-09-17_repair_execution.sql'));
if ((int)$p->query('SELECT (SELECT COUNT(*) FROM repair_executions)+(SELECT COUNT(*) FROM repair_observations)+(SELECT COUNT(*) FROM westy_repair_attempts)')->fetchColumn()!==0) throw new RuntimeException('Repair tables must start empty');
echo "PASS repair execution migration creates empty repair tables\n";
$p->prepare("INSERT INTO tenants (id,status,slug) VALUES (1,'active',?),(2,'active','other')")->execute([$repairFixtureTenantSlug]);
$p->exec("INSERT INTO users VALUES (1,1,1,'admin','auto')");
$p->prepare('INSERT INTO clients VALUES (1,1,?)')->execute([$customer]);
$p->exec("INSERT INTO agents (id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence) VALUES (1,1,1,'Windows 11','[\"powershell_jobs\"]','1.24.0',UTC_TIMESTAMP(),'online'),(2,2,NULL,'Windows 11','[\"powershell_jobs\"]','1.24.0',UTC_TIMESTAMP(),'online')");
$p->exec("INSERT INTO alerts (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at) VALUES (1,1,'svc_running:Spooler','svc_running','Spooler','critical','open',UTC_TIMESTAMP())");
foreach(mp_builtin_script_catalog() as $entry) if($entry['key']==='fix_restart_spooler') $recipe=$entry;
$p->prepare('INSERT INTO scripts (id,tenant_id,name,description,language,platform,body,risk_level,catalog_key,catalog_revision,catalog_imported_at) VALUES (1,1,?,?,?,?,?,?,?,?,UTC_TIMESTAMP())')->execute([$recipe['name'],$recipe['description'],$recipe['language'],$recipe['language'],$recipe['body'],$recipe['risk_level'],$recipe['key'],mp_catalog_revision($recipe)]);
$p->exec("INSERT INTO automations VALUES (1,1,'Synthetic Spooler',1,1,'device',1,'svc_running:Spooler','critical',60,3)");
$profile=self_healing_v2_profile_bind(1,mp_catalog_self_heal_profile('fix_restart_spooler'),'svc_running:Spooler');
$p->beginTransaction(); self_healing_v2_policy_save($p,1,$profile['policy']); $p->commit();
$p->exec("INSERT INTO script_schedules VALUES (1,1,1,1,'device',1,'interval',60,NULL,NULL,NULL)");
$p->exec("INSERT INTO policies VALUES (1,1,'{\"thresholds\":{\"svc_running:Spooler\":{\"critical\":0,\"op\":\"eq\",\"clear_min\":3}}}')");
$p->exec("INSERT INTO policy_assignments VALUES (1,1,1,'device',1,100,1)");
$wf='22222222-2222-4222-8222-222222222222';
$p->prepare("INSERT INTO westy_diag_sessions (id,tenant_id,user_id,agent_id,status,workflow_key) VALUES (1,1,1,1,'active',?)")->execute([$wf]);
$p->prepare("INSERT INTO westy_alert_workflows (id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id,remote_state,ticket_id) VALUES (?,1,1,1,1,?,?,'working',10)")->execute([$wf,$repairFixtureTenantSlug,$customer]);
$remote='working';
function repair_test_receiver(string $body): array {
    global $remote; $q=json_decode($body,true);
    if(isset($GLOBALS['queue_handoff_receiver'])&&is_array($reply=($GLOBALS['queue_handoff_receiver'])($body)))return $reply;
    if(($q['schema_version']??null)===2&&isset($GLOBALS['continuation_receiver']))return ($GLOBALS['continuation_receiver'])($body);
    if (defined('WESTY_QUEUE_TEST_BOOTSTRAP')) {
        if ($q['action']==='resolve') $remote='resolved';
        if ($q['action']==='escalate') $remote='needs_human';
    }
    return ['ok'=>true]+array_intersect_key($q,array_flip(['event_key','tenant_slug','customer_id','alert_key','workflow_key','action']))+
        ['receipt_id'=>$q['action']==='status'?null:$q['event_key'],'version'=>$q['expected_version']+($q['action']==='status'?0:1),'state'=>$remote,'ticket_id'=>10,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=10'];
}
$pass=0;
function check(bool $ok,string $name): void { global $pass; if(!$ok) throw new RuntimeException('FAIL '.$name); $pass++; echo "PASS $name\n"; }
function denied(callable $f): bool { try { $f(); return false; } catch(Throwable) { return true; } }
/** Historical evidence cannot use the live mint. Confine these seeds to this suite's disposable database. */
function repair_test_seed_unknown_job(PDO $pdo,int $jobId,int $agentId,string $payload,int $ageSeconds=3600,?int $createdBy=null): void
{
    global $p,$schema;
    if(PHP_SAPI!=='cli'||getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES'
        ||!isset($p,$schema)||$pdo!==$p||!preg_match('/\Amilepost_[a-z0-9_]*test[a-z0-9_]*\z/D',$schema)
        ||$pdo->query('SELECT DATABASE()')->fetchColumn()!==$schema)throw new LogicException('Historical seed requires this disposable repair fixture');
    if($jobId<1||$agentId<1||$ageSeconds<1)throw new InvalidArgumentException('Historical seed requires a past job');
    $pdo->prepare("INSERT INTO jobs(id,agent_id,created_by,job_type,payload,status,picked_at,finished_at)
        VALUES(?,?,?,'powershell',?,'expired',TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP()),TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP()))")
        ->execute([$jobId,$agentId,$createdBy,$payload,-$ageSeconds,-$ageSeconds]);
}
function approve(string $kind,int $id): void {
    $p=db(); $p->beginTransaction();
    if($kind==='assistant') $fp=ai_assistant_fingerprint(ai_assistant_material());
    else { $subject=mp_lock_row($p,$kind==='script'?'scripts':($kind==='automation'?'automations':'script_schedules'),$id); $script=$kind==='script'?null:mp_lock_row($p,'scripts',(int)$subject['script_id']); $fp=mp_locked_fingerprint($kind,$subject,$script); }
    $p->prepare("INSERT INTO automation_approval_decisions (tenant_id,subject_type,subject_id,fingerprint,decision) VALUES (1,?,?,?,'approved')")->execute([$kind,$id,$fp]); $p->commit();
}
s3_fixture_install($p);
mp_test_execute_sql_file($p,mp_test_migration('westy_2026-12-09_recipe_allow_audit_index.sql'));
// Unfenced internal-pilot readers need the pilot identity even in suites that stop at the bootstrap return.
file_put_contents($root.'/resources/repair_reconciliation_20260917.json',json_encode([
    'version'=>1,'tenant_id'=>1,'agent_id'=>1,'client_id'=>1,'customer_id'=>$customer,'hostname'=>'SYNTHETIC','jobs'=>[],
],JSON_THROW_ON_ERROR));
$standingOnly=in_array('--standing',$argv,true);
if ($standingOnly || in_array('--standing-off',$argv,true) || in_array('--standing-empty',$argv,true)) {
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-20_standing_script_approval.sql'));
    if (!in_array('--standing-empty',$argv,true)) {
        require_once __DIR__.'/repair_standing_fixture.php';
        repair_test_set_standing($p,$standingOnly?'medium':'off',0,$standingOnly?'a1':'');
    }
}
foreach(['script','automation','schedule','assistant'] as $kind){
    if ($standingOnly && $kind!=='assistant') continue;
    if($kind==='assistant'&&defined('WESTY_REAL_TENANT_AI_TEST'))continue;
    approve($kind,1);
}
if (defined('WESTY_QUEUE_TEST_BOOTSTRAP')) return;
// This historical pilot fixture now supplies the S1 stop and sponsor storage explicitly.
mp_test_execute_sql_file($p,mp_test_migration('2026-11-17_westy_tenant_sponsors.sql'));
mp_test_execute_sql_file($p,mp_test_migration('2026-10-02_westy_alert_queue.sql'));
$p->exec('CREATE TABLE westy_automatic_intake(tenant_id INT UNSIGNED PRIMARY KEY,stopped INT NOT NULL)');
s1_fixture_sponsor($p);
if (defined('WESTY_PRESTATE_TEST_BOOTSTRAP')) return;
check(repair_execution_required($p),'installed schema enforces shared ownership');
try {
    repair_execution_refuse_unsent($p,1,1);
    check(false,'receipt proof requires a transaction');
} catch (LogicException) { check(true,'receipt proof requires a transaction'); }
try {
    mp_job_insert($p,1,null,'powershell','fixture',['status'=>'running','delivered_via'=>'realtime']);
    check(false,'guarded jobs cannot start pre-claimed');
} catch (RuntimeException $e) {
    check($e->getMessage()==='Guarded execution requires durable polling delivery','guarded jobs cannot start pre-claimed');
}
$gap=mp_job_insert($p,1,null,'powershell','synthetic gap');
$p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=$gap");
$p->exec("UPDATE repair_executions SET owner_kind='automation',subject_id=1,expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id=$gap");
$mark=static fn(bool $sweep=false):bool=>repair_execution_refuse_unsent($p,1,$gap,$sweep);
$p->beginTransaction();
try {
    $p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE');
    $p->query('SELECT id FROM agents WHERE tenant_id=1 AND id=1 FOR UPDATE');
    foreach ([
        'other tenant'=>"UPDATE repair_executions SET tenant_id=2 WHERE job_id=$gap",
        'moved device'=>'UPDATE agents SET tenant_id=2 WHERE id=1',
        'delivered'=>"UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=$gap",
        'already refused'=>"UPDATE repair_executions SET refused_at=UTC_TIMESTAMP() WHERE job_id=$gap",
        'customer'=>"UPDATE repair_executions SET subject_id=NULL WHERE job_id=$gap",
        'missing run'=>"UPDATE repair_executions SET session_id=1 WHERE job_id=$gap",
        'operator'=>"UPDATE repair_executions SET owner_kind='operator' WHERE job_id=$gap",
        'westy'=>"UPDATE repair_executions SET owner_kind='westy',session_id=1 WHERE job_id=$gap",
        'rollback'=>"UPDATE repair_executions SET owner_kind='rollback' WHERE job_id=$gap",
        'native'=>"UPDATE repair_executions SET owner_token='native:1' WHERE job_id=$gap",
        'print'=>"UPDATE repair_executions SET owner_token='print:1' WHERE job_id=$gap",
        'wait token'=>"UPDATE repair_executions SET owner_token='wait:1' WHERE job_id=$gap",
        'unknown token'=>"UPDATE repair_executions SET owner_token=REPEAT('z',64) WHERE job_id=$gap",
        'picked'=>"UPDATE jobs SET picked_at=UTC_TIMESTAMP() WHERE id=$gap",
        'exit'=>"UPDATE jobs SET exit_code=0 WHERE id=$gap",
        'type'=>"UPDATE jobs SET job_type='restart' WHERE id=$gap",
        'realtime'=>"UPDATE jobs SET delivered_via='realtime' WHERE id=$gap",
        'queued'=>"UPDATE jobs SET status='queued' WHERE id=$gap",
        'running'=>"UPDATE jobs SET status='running' WHERE id=$gap",
        'requeued'=>"INSERT INTO audit_log(tenant_id,agent_id,action,detail) VALUES(1,1,'job_requeue','job=$gap')",
    ] as $case=>$change) {
        $p->exec('SAVEPOINT before_doubt');
        $p->exec($change);
        $before=$p->query("SELECT * FROM repair_executions WHERE job_id=$gap")->fetch();
        check(!$mark()&&!$mark(true)&&$before===$p->query("SELECT * FROM repair_executions WHERE job_id=$gap")->fetch(),
            'source and sweep leave uncertain evidence alone: '.$case);
        if (in_array($case,['westy','rollback','native','print'],true)) {
            try {
                repair_execution_assert_idle($p,1);
                check(false,'source exclusion must still block: '.$case);
            } catch (RepairExecutionRefused $e) { check($e->state==='unknown_receipt','source exclusion stays unknown: '.$case); }
        }
        $p->exec('ROLLBACK TO SAVEPOINT before_doubt');
    }
    $p->exec("UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE job_id=$gap");
    try {
        repair_execution_assert_idle($p,1);
        check(false,'doubt must still block');
    } catch (RepairExecutionRefused $e) { check($e->state==='unknown_receipt','doubt retains the unknown receipt message'); }
    check(!$mark(true)&&$mark()&&!$mark(),'only the source may refuse a live lease, exactly once');
    repair_execution_assert_idle($p,1);
} finally { $p->rollBack(); }
// A second writer cannot win after FOR UPDATE. Force a zero-row CAS at that boundary.
$p->exec('CREATE TRIGGER fixture_lost_mark BEFORE UPDATE ON repair_executions FOR EACH ROW SET NEW.refused_at=OLD.refused_at');
try {
    mp_active_tenant_write($p,1,static function()use($p,$mark):void{
        $p->exec("UPDATE agents SET is_archived=1 WHERE tenant_id=1 AND id=1");
        $mark(true);
    });
    check(false,'lost refusal must abort the device batch');
} catch (RuntimeException $e) {
    check($e->getMessage()==='Unsent receipt changed during refusal'&&!$p->inTransaction()
        &&(int)$other->query('SELECT is_archived FROM agents WHERE id=1')->fetchColumn()===0,'zero-row refusal rolls back the device batch');
} finally { $p->exec('DROP TRIGGER fixture_lost_mark'); }
// A real competing mark between discovery and the lock is a skip, even under an older snapshot.
$p->beginTransaction();
try {
    check((int)repair_execution_unsent_candidates($p,1)[0]['job_id']===$gap,'discovery sees the gap');
    mp_active_tenant_write($other,1,static function()use($other,$gap):void{
        $other->query('SELECT id FROM agents WHERE tenant_id=1 AND id=1 FOR UPDATE');
        check(repair_execution_refuse_unsent($other,1,$gap,true),'another transaction commits first');
    });
    check(repair_execution_unsent_tick($p)===['refused'=>0,'computers'=>0,'errors'=>0],
        'locking recheck skips the already committed refusal');
} finally { $p->rollBack(); }
$p->exec("DELETE FROM repair_executions WHERE job_id=$gap");
$p->exec("DELETE FROM jobs WHERE id=$gap");
check(denied(static fn()=>mp_job_insert(db(),2,null,'powershell','test')),'foreign tenant cannot queue');
$p->beginTransaction(); $id=mp_job_insert($p,1,null,'powershell','test');
check(denied(static fn()=>mp_job_insert($other,1,null,'powershell','competing')),'independent connection cannot pass ownership transaction');
$p->rollBack();
$childCode='require '.var_export($root.'/lib/westy_diag_driver.php',true).'; tenant_bind(1); echo mp_job_insert(db(),1,null,"powershell","after-crash"),PHP_EOL; sleep(60);';
$child=proc_open([PHP_BINARY,'-r',$childCode],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
$id=(int)fgets($pipes[1]); proc_terminate($child,9);
foreach($pipes as $pipe) fclose($pipe); proc_close($child);
check($id>0,'fresh process can reserve after rolled-back transaction');
check((int)$p->query('SELECT COUNT(*) FROM repair_executions WHERE job_id='.$id)->fetchColumn()===1,'committed ownership survives a killed worker process');
check(denied(static fn()=>mp_job_insert(db(),1,null,'powershell','duplicate')),'committed queued job blocks another worker');
$r=$p->query('SELECT * FROM repair_executions WHERE job_id='.$id)->fetch();
$p->beginTransaction(); check(repair_execution_claim($p,$id,1,$r),'current generation can claim once'); $p->commit();
$p->exec("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP() WHERE id=$id");
$p->exec("UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE job_id=$id");
check(denied(static fn()=>mp_job_insert(db(),1,null,'powershell','after-expiry')),'expired delivered job blocks takeover after worker crash');
$p->beginTransaction(); check(!repair_execution_claim($p,$id,1,$r),'expired worker cannot redeliver'); $p->commit();
$p->exec("UPDATE jobs SET status='done',exit_code=0 WHERE id=$id");
$id=mp_job_insert($p,1,null,'powershell','never-delivered');
$p->exec("UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE job_id=$id");
$replacement=mp_job_insert($p,1,null,'powershell','new-generation');
check($replacement!==$id,'only expired never-delivered reservations can be replaced');
$p->beginTransaction(); check(!repair_execution_claim($p,$replacement,1,$r),'old generation token cannot claim successor'); $p->commit();
check($p->query("SELECT refused_at FROM repair_executions WHERE job_id=$replacement")->fetchColumn()===null,'stale worker cannot cancel a newer owner');
$p->beginTransaction(); check(repair_execution_claim($p,$replacement,1),'new owner remains claimable after stale worker refusal'); $p->commit();
$p->exec("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP() WHERE id=$replacement");
$al=['id'=>1,'agent_id'=>1];
$preview=automation_dispatch_candidate(1,$al,1,true);
if (empty($preview['ok'])) echo json_encode($preview).PHP_EOL;
check(!empty($preview['ok']),'real guarded evaluator offers exact approved eligible Spooler recipe');
$result=automation_dispatch_candidate(1,$al,1);
check(!empty($result['ok']),'shared dispatcher commits repair, run, exact version and workflow atomically');
$job=(int)$result['job_id'];
check((int)$p->query('SELECT COUNT(*) FROM westy_repair_attempts')->fetchColumn()===1,'one durable attempt linked to case');
$again=automation_dispatch_candidate(1,$al,1);
check(!empty($again['ok']) && (int)$again['job_id']===$job && (int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===1,'uncertain dispatch cannot create a duplicate repair');
// Each refusal is rolled back so the same synthetic queue item can exercise independent gates.
$oldPolicy=$CONFIG['westy_workflow'];
$CONFIG['westy_workflow']['auto_start'][0]['rule_keys']=[];
$p->beginTransaction(); check(!repair_execution_claim($p,$job,1),'removing exact pilot symptom authority blocks delivery'); $p->rollBack();
$CONFIG['westy_workflow']=$oldPolicy;
$CONFIG['westy_repairs']['enabled']=false;
$p->beginTransaction(); check(!repair_execution_claim($p,$job,1),'repair kill switch blocks already queued delivery'); $p->rollBack();
$CONFIG['westy_repairs']['enabled']=true;
check(denied(static fn()=>mp_job_insert(db(),1,null,'cmd','competing command')),'command and PowerShell repairs share the durable exclusion');
$remote='human_owned';
$p->beginTransaction(); check(!repair_execution_claim($p,$job,1),'fresh human takeover refuses payload delivery'); $p->commit();
check((int)$p->query("SELECT COUNT(*) FROM repair_executions WHERE job_id=$job AND delivered_at IS NOT NULL")->fetchColumn()===0,'takeover never marks a command delivered');
$remote='working';
$p->exec("UPDATE westy_alert_workflows SET remote_state='working',pending_payload=NULL");
$script=script_get(1); $schedule=$p->query('SELECT * FROM script_schedules WHERE id=1')->fetch();
$ctx=['kind'=>'schedule','subject_id'=>1,'fingerprint'=>mp_locked_fingerprint('schedule',$schedule,$script)];
if ($standingOnly) {
    $before=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
    $reason=null;
    try { mp_job_insert($p,1,null,'powershell',$script['body'],['execution'=>$ctx]); }
    catch (RuntimeException $error) { $reason=$error->getMessage(); }
    check($reason==='Execution authority changed before queueing' && (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$before,
        'standing script and automation approval alone cannot authorize a scheduled spooler repair');
    approve('schedule',1);
}
$id=mp_job_insert($p,1,null,'powershell',$script['body'],['execution'=>$ctx]);
$p->prepare("INSERT INTO automation_approval_decisions (tenant_id,subject_type,subject_id,fingerprint,decision) VALUES (1,'script',1,?,'rejected')")->execute([automation_approval_script_fingerprint($script)]);
$p->beginTransaction(); check(!repair_execution_claim($p,$id,1),'revoked script approval stops scheduled delivery'); $p->commit();
check(denied(static fn()=>mp_job_insert(db(),1,null,'powershell',$script['body'],['execution'=>$ctx])),'revoked approval also stops queueing');
approve('script',1);
$id=mp_job_insert($p,1,null,'powershell',$script['body'],['execution'=>$ctx]);
$p->exec("UPDATE scripts SET body=CONCAT(body,' changed'),version=version+1 WHERE id=1");
$p->beginTransaction(); check(!repair_execution_claim($p,$id,1),'changed exact script version refuses delivery'); $p->commit();
$p->prepare('UPDATE scripts SET body=?,version=1 WHERE id=1')->execute([$script['body']]);
$id=mp_job_insert($p,1,null,'powershell','binding'); $p->exec('UPDATE agents SET client_id=99 WHERE id=1');
$p->beginTransaction(); check(!repair_execution_claim($p,$id,1),'changed customer binding refuses delivery'); $p->commit(); $p->exec('UPDATE agents SET client_id=1 WHERE id=1');
$probeScript=array_values(westy_workflow_checks())[0];
$p->prepare("INSERT INTO westy_diag_probes VALUES (1,1,?,?,'auto',NULL)")->execute([$probeScript,hash('sha256',$probeScript)]);
$id=mp_job_insert($p,1,1,'powershell',$probeScript,['execution'=>['kind'=>'westy','subject_id'=>1,'session_id'=>1,'probe_id'=>1]]);
s1_fixture_sponsor($p,1,false);
$p->beginTransaction(); check(!repair_execution_claim($p,$id,1),'sponsor withdrawal stops an already queued unattended Westy check'); $p->commit();
s1_fixture_sponsor($p);
$p->beginTransaction(); $p->query('SELECT * FROM users')->fetchAll();
$other->exec("UPDATE users SET is_active=0 WHERE id=1");
check(!repair_execution_session_authorized($p,1,1,true),'locking authorization rejects revocation newer than repeatable-read snapshot'); $p->rollBack();
$p->exec('UPDATE users SET is_active=1 WHERE id=1');
$p->exec("UPDATE automation_run_outcomes SET created_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE");
// Replay synthetic completion and real monitoring through production reconciliation helpers.
$p->exec("UPDATE westy_diag_sessions SET status='active',closed_at=NULL WHERE id=1");
$p->exec("UPDATE westy_alert_workflows SET remote_state='working',pending_payload=NULL,attempts=0");
$p->exec("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP()-INTERVAL 17 MINUTE,finished_at=UTC_TIMESTAMP()-INTERVAL 16 MINUTE WHERE id=$job");
$p->exec("UPDATE repair_executions SET refused_at=NULL,delivered_at=UTC_TIMESTAMP()-INTERVAL 17 MINUTE WHERE job_id=$job");
$p->exec("UPDATE alerts SET status='resolved',resolved_at=UTC_TIMESTAMP()-INTERVAL 12 MINUTE WHERE id=1");
$p->exec("INSERT INTO alert_state (agent_id,rule_key,breach_level,last_val,last_eval_at) VALUES (1,'svc_running:Spooler','none',1,UTC_TIMESTAMP()-INTERVAL 2 MINUTE)");
$stamp=time();
for($i=0;$i<=15;$i++) repair_observation_record($p,1,'svc_running:Spooler','none',1.0,gmdate('Y-m-d H:i:s',$stamp-900+$i*60));
$w=westy_workflow_for_session($p,1);
westy_repair_reconcile($p,$w); // job terminal -> original self-healing verifier
westy_repair_reconcile($p,$w); // job_done -> verification_pending
westy_repair_reconcile($p,$w); // original verifier observes timely recovery
$p->prepare('UPDATE alert_state SET last_eval_at=?')->execute([gmdate('Y-m-d H:i:s',$stamp)]);
$recovered=westy_repair_reconcile($p,$w); // fresh monitor -> sustained verifier
if ($recovered['state']!=='verified') echo json_encode([$recovered,$p->query('SELECT * FROM automation_run_outcomes')->fetch(),$p->query('SELECT * FROM westy_alert_workflows')->fetch()]).PHP_EOL;
check($recovered['state']==='verified','real stored job and telemetry resolve the repair ledger');
$payload=json_decode($p->query('SELECT pending_payload FROM westy_alert_workflows')->fetchColumn(),true);
check($payload['action']==='resolve' && $payload['job_id']===$job && $payload['verification_method']==='agent_job_and_alert_recovery','case resolution preserves covered-service evidence contract');
check($p->query('SELECT status FROM westy_diag_sessions WHERE id=1')->fetchColumn()==='done','verified repair closes diagnostic session');
$stablePayload=$p->query('SELECT pending_payload FROM westy_alert_workflows')->fetchColumn();
westy_repair_reconcile($p,$w);
check($p->query('SELECT pending_payload FROM westy_alert_workflows')->fetchColumn()===$stablePayload,'uncertain case delivery retains the identical event body');
// A later breached sample records recurrence without minting a repair or claiming message delivery.
// Bind both synthetic timestamps to the same clock; slow CI may cross a second during verification.
$p->prepare("UPDATE westy_repair_attempts SET verified_at=?")->execute([gmdate('Y-m-d H:i:s',$stamp-1)]);
repair_observation_record($p,1,'svc_running:Spooler','critical',0.0,gmdate('Y-m-d H:i:s',$stamp));
westy_repair_recurrences($p);
check($p->query('SELECT state FROM westy_repair_attempts')->fetchColumn()==='recurrence','passive telemetry records actual recurrence after verification');
check((int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===1,'recurrence cannot grant authority or queue a retry');
// Rewind only synthetic evidence to test the no-monitoring timeout path through storage.
$p->exec("DELETE FROM repair_observations");
$p->exec("UPDATE westy_repair_attempts SET state='observing',verified_at=NULL");
$p->exec("UPDATE jobs SET finished_at=UTC_TIMESTAMP()-INTERVAL 40 MINUTE WHERE id=$job");
$p->exec("UPDATE westy_diag_sessions SET status='active',closed_at=NULL WHERE id=1");
$p->exec("UPDATE westy_alert_workflows SET pending_payload=NULL,remote_state='working'");
$failed=westy_repair_reconcile($p,westy_workflow_for_session($p,1));
$payload=json_decode($p->query('SELECT pending_payload FROM westy_alert_workflows')->fetchColumn(),true);
check($failed['state']==='failed' && $payload['action']==='escalate','missing sustained recovery reaches Frankie through existing exception outbox');

$circuitPolicy=$profile['policy']; $circuitPolicy['circuit_failure_limit']=1;
$p->beginTransaction();
check(repair_execution_circuit_open($p,1,$circuitPolicy,time()),'sustained-recovery failure contributes to the existing failure stop');
$p->rollBack();
$now=1790035200; $r=['state'=>'observing','reason'=>'none','healthy_since'=>null,'last_evidence_at'=>null,'verified_at'=>null];
$e=['rule_key'=>'svc_running:Spooler','outcome_state'=>'healed','lineage_valid'=>true,'job_status'=>'done','exit_code'=>0,'finished_at'=>gmdate('Y-m-d H:i:s',$now-1000),'last_eval_at'=>gmdate('Y-m-d H:i:s',$now),'last_val'=>1,'breach_level'=>'none','active_same_rule_count'=>0,'alert_status'=>'resolved','verification_timeout_min'=>15,'samples'=>[]];
check(westy_repair_recovery($r,$e,$now)['state']!=='verified','successful job without recorded samples is not recovery');
for($i=0;$i<=15;$i++) $e['samples'][]=['observed_at'=>gmdate('Y-m-d H:i:s',$now-900+$i*60),'healthy'=>1];
check(westy_repair_recovery($r,$e,$now)['state']==='verified','full fresh symptom-specific recovery window verifies');
$e['samples'][8]['healthy']=0;
check(westy_repair_recovery($r,$e,$now)['state']!=='verified','temporary recovery followed by breach fails sustained window');
$e['samples'][8]['healthy']=1; unset($e['samples'][8],$e['samples'][9]);
check(westy_repair_recovery($r,$e,$now)['state']!=='verified','missing monitoring interval cannot count as recovery');
$e['job_status']='error'; check(westy_repair_recovery($r,$e,$now)['state']==='failed','execution failure retained even if monitoring looks healthy');
$e['job_status']='done'; $e['last_eval_at']=gmdate('Y-m-d H:i:s',$now-500);
check(westy_repair_recovery($r,$e,$now+2000)['state']==='failed','failed recovery reaches a bounded human-review outcome');
$r['state']='verified'; $e['samples']=[['observed_at'=>gmdate('Y-m-d H:i:s',$now),'healthy'=>0]];
check(westy_repair_recovery($r,$e,$now)['state']==='recurrence','later symptom recurrence retained without permission expansion');
check(!westy_repair_window_open(strtotime('2026-09-17 18:00:00 UTC')) && westy_repair_window_open(strtotime('2026-09-17 03:00:00 UTC')),'Pacific restart restriction is enforced');
/** Synthetic fixtures only, included by the isolated MySQL repair suite. */
require_once $root.'/lib/repair_reconciliation.php';
check(!repair_reconciliation_installed($p),'missing closeout schema preserves existing ownership behavior');
mp_test_execute_sql_file($p,mp_test_migration('2026-09-17_repair_reconciliation.sql'));
check(repair_reconciliation_installed($p)&&(int)$p->query('SELECT COUNT(*) FROM repair_reconciliations')->fetchColumn()===0,'closeout migration installs an empty closeout table');
$p->exec("UPDATE jobs SET status='done',exit_code=0"); // Existing synthetic scenarios are complete.
$p->exec("ALTER TABLE agents ADD COLUMN hostname VARCHAR(100) NOT NULL DEFAULT 'SYNTHETIC'");
$p->exec('CREATE TABLE agent_metrics_latest (agent_id INT UNSIGNED PRIMARY KEY,uptime_secs BIGINT UNSIGNED,sampled_at DATETIME) ENGINE=InnoDB');
$p->exec('INSERT INTO agent_metrics_latest VALUES (1,3600,UTC_TIMESTAMP())');
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()');
$now=time();
$proof=['schema'=>1,'hostname'=>'SYNTHETIC','boot_at_utc'=>gmdate('c',$now-3600),'collected_at_utc'=>gmdate('c',$now-120),
 'services'=>[['Name'=>'EightWestAgent','State'=>'Running','StartMode'=>'Auto','ProcessId'=>100],['Name'=>'Spooler','State'=>'Running','StartMode'=>'Auto','ProcessId'=>200]],
 'related_processes'=>[['name'=>'EightWestAgent.exe','pid'=>100,'parent_pid'=>1,'created_at_utc'=>gmdate('c',$now-3500),'contains_old_drill_marker'=>false],
 ['name'=>'powershell.exe','pid'=>300,'parent_pid'=>100,'created_at_utc'=>gmdate('c',$now-125),'contains_old_drill_marker'=>false]],
 'firewall_query_succeeded'=>true,'old_drill_firewall_rules'=>[],'state_file_exists'=>true,'old_job_results'=>[]];
$proofOutput=json_encode($proof,JSON_UNESCAPED_SLASHES);
$evidencePayload='synthetic diagnostic; not an executable production recipe';
$p->prepare("INSERT INTO jobs (id,agent_id,created_by,job_type,payload,status,exit_code,output,picked_at,finished_at) VALUES (20000,1,1,'powershell',?,'done',0,?,?,?)")
 ->execute([$evidencePayload,$proofOutput,gmdate('Y-m-d H:i:s',$now-125),gmdate('Y-m-d H:i:s',$now-110)]);
$m=['version'=>1,'tenant_id'=>1,'agent_id'=>1,'client_id'=>1,'customer_id'=>$customer,'hostname'=>'SYNTHETIC','evidence_job_id'=>20000,
 'evidence_payload_sha256'=>hash('sha256',$evidencePayload),'evidence_output_sha256'=>hash('sha256',$proofOutput),'jobs'=>[]];
for($i=20001;$i<=20004;$i++) {
 $payload='synthetic historical task '.$i; $picked=gmdate('Y-m-d H:i:s',$now-86400);
 $p->prepare("INSERT INTO jobs (id,agent_id,job_type,payload,status,picked_at,finished_at) VALUES (?,1,'powershell',?,'expired',?,?)")->execute([$i,$payload,$picked,$picked]);
 $m['jobs'][$i]=['sha256'=>hash('sha256',$payload),'picked_at'=>$picked,'description'=>'Synthetic reviewed task'];
}
if(!is_dir($root.'/resources'))mkdir($root.'/resources',0700,true);
file_put_contents($root.'/resources/repair_reconciliation_20260917.json',json_encode($m));
$GLOBALS['CONFIG']['repair_reconciliation']=['enabled'=>true];
function closeout_review(int $id): string {
 $p=db(); $p->beginTransaction(); try { $c=repair_reconciliation_context($p,$id,true); $p->commit(); return $c['fingerprint']; }
 catch(Throwable $e){$p->rollBack(); throw $e;}
}
function closeout_released(int $id): bool {
 $p=db(); $p->beginTransaction(); try {$yes=repair_reconciliation_released($p,$id);$p->commit();return $yes;}catch(Throwable $e){$p->rollBack();throw $e;}
}
$original=$p->query('SELECT * FROM jobs WHERE id BETWEEN 20001 AND 20004 ORDER BY id')->fetchAll();
$fp=closeout_review(20001);
check(denied(static fn()=>closeout_review(19999)),'unreviewed job IDs cannot use legacy reconciliation');
$GLOBALS['CONFIG']['repair_reconciliation']['enabled']=false;
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'dark write switch refuses closeout');
$GLOBALS['CONFIG']['repair_reconciliation']['enabled']=true;
$p->exec("UPDATE users SET role='tech' WHERE id=1");
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'revoked administrator role refuses a previously reviewed closeout');
$p->exec("UPDATE users SET role='admin',is_active=0 WHERE id=1");
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'inactive administrator cannot close a job');
$p->exec('UPDATE users SET is_active=1 WHERE id=1');
$p->exec("UPDATE clients SET suite_customer_id='changed' WHERE id=1");
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'changed customer binding refuses closeout');
$p->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer]);
$p->exec('UPDATE agents SET tenant_id=2 WHERE id=1');
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'changed tenant ownership refuses closeout');
$p->exec('UPDATE agents SET tenant_id=1 WHERE id=1');
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP()-INTERVAL 10 MINUTE');
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'stale continuity evidence refuses closeout');
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP(),uptime_secs=172800');
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'contradictory boot evidence refuses closeout');
$p->exec('UPDATE agent_metrics_latest SET uptime_secs=3600');
$p->exec("UPDATE jobs SET payload='tampered' WHERE id=20001");
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'changed original script refuses closeout');
$p->exec("UPDATE jobs SET payload='synthetic historical task 20001' WHERE id=20001");
$p->exec("UPDATE jobs SET output='AI says it is fixed' WHERE id=20000");
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'altered or AI-provided diagnostic evidence refuses closeout');
$p->prepare('UPDATE jobs SET output=? WHERE id=20000')->execute([$proofOutput]);
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,str_repeat('0',64))),'stale review fingerprint cannot approve a different decision');
$p->exec("INSERT INTO jobs (id,agent_id,job_type,payload,status) VALUES (20010,1,'cmd','synthetic active work','running')");
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'current device work blocks operator closeout');
$p->exec("UPDATE jobs SET status='done',exit_code=0 WHERE id=20010");
$other->beginTransaction(); $other->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE');
$p->exec('SET innodb_lock_wait_timeout=1');
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'another worker ownership transaction blocks reconciliation');
$other->rollBack();
// A fenced execution can never be reclassified as legacy, even with a matching manifest.
$p->prepare("INSERT INTO repair_executions (tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,script_sha256,expires_at,delivered_at) VALUES (1,1,1,?,20001,?,'operator',?,UTC_TIMESTAMP(),UTC_TIMESTAMP())")
 ->execute([$customer,str_repeat('a',64),$m['jobs'][20001]['sha256']]);
check(denied(static fn()=>repair_reconciliation_record(db(),20001,1,$fp)),'fenced worker cannot use historical job exception');
$p->exec('DELETE FROM repair_executions WHERE job_id=20001');
$first=repair_reconciliation_record($p,20001,1,$fp);
check(!$first['already_recorded'] && closeout_released(20001),'exact reviewed closeout records a valid cessation receipt');
$again=repair_reconciliation_record($other,20001,1,$fp);
check($again['already_recorded'] && (int)$p->query('SELECT COUNT(*) FROM repair_reconciliations')->fetchColumn()===1,'uncertain response reconciles one receipt across connections');
check((int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='repair_reconciled'")->fetchColumn()===1,'duplicate request does not duplicate the operator audit');
check(denied(static fn()=>mp_job_insert(db(),1,1,'powershell','successor')),'remaining unresolved jobs still prevent dispatch');
file_put_contents($root.'/config/config.php',"<?php\nreturn ".var_export($GLOBALS['CONFIG'],true).';');
$childReview=closeout_review(20002);
$childCode='require '.var_export($root.'/lib/westy_diag_driver.php',true).'; require '.var_export($root.'/lib/repair_reconciliation.php',true).'; tenant_bind(1); $r=repair_reconciliation_record(db(),20002,1,'.var_export($childReview,true).'); echo $r["job_id"],PHP_EOL; sleep(60);';
$child=proc_open([PHP_BINARY,'-r',$childCode],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
$recorded=(int)fgets($pipes[1]); proc_terminate($child,9);
foreach($pipes as $pipe) fclose($pipe); proc_close($child);
check($recorded===20002 && closeout_released(20002),'committed closeout survives a killed worker without rewriting the job');
foreach([20002,20003,20004] as $id) repair_reconciliation_record($p,$id,1,closeout_review($id));
check($original===$p->query('SELECT * FROM jobs WHERE id BETWEEN 20001 AND 20004 ORDER BY id')->fetchAll(),'closeout preserves original job rows including null exit and output');
$beforeOutcomes=$p->query('SELECT * FROM automation_run_outcomes')->fetchAll();
$beforeCases=$p->query('SELECT * FROM westy_alert_workflows')->fetchAll();
$GLOBALS['CONFIG']['repair_reconciliation']['enabled']=false;
check(closeout_released(20001),'recorded historical fact remains valid with write switch off');
require __DIR__.'/repair_assignment_continuity_scenarios.php';
$GLOBALS['CONFIG']['repair_execution']['enabled']=true;
$next=mp_job_insert($p,1,1,'powershell','synthetic successor');
check($next>20010,'all exact closeouts permit the normal guarded queue path');
check(denied(static fn()=>mp_job_insert(db(),1,1,'cmd','overlapping successor')),'successor immediately reestablishes exclusive device ownership');
$p->beginTransaction(); check(repair_execution_claim($p,$next,1),'new receipt uses the existing fenced claim'); $p->commit();
$p->exec("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP() WHERE id=$next");
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE job_id='.$next);
check(denied(static fn()=>mp_job_insert(db(),1,1,'powershell','after-crash')),'new delivered worker remains blocking after expiry');
check(denied(static fn()=>closeout_review($next)),'legacy closeout cannot retire a crashed successor');
$p->exec("UPDATE jobs SET status='done',exit_code=0 WHERE id=$next");
$p->exec("UPDATE jobs SET payload='changed' WHERE id=20003");
check(!closeout_released(20003) && denied(static fn()=>mp_job_insert(db(),1,1,'powershell','changed history')),'receipt cannot release a changed historical job');
$p->exec("UPDATE jobs SET payload='synthetic historical task 20003' WHERE id=20003");
$p->exec("UPDATE jobs SET status='error',exit_code=17,output='real late failure' WHERE id=20002");
check(!closeout_released(20002),'late real result supersedes the unknown-outcome receipt');
check((int)$p->query('SELECT exit_code FROM jobs WHERE id=20002')->fetchColumn()===17,'late failure is not rewritten as success');
check($beforeOutcomes===$p->query('SELECT * FROM automation_run_outcomes')->fetchAll() && $beforeCases===$p->query('SELECT * FROM westy_alert_workflows')->fetchAll(),'closeout never resolves a case or changes covered-service/failure outcomes');
// A one-computer rollout must preserve unrelated queues without releasing any durable owner.
$GLOBALS['CONFIG']['repair_execution']['scope']='internal_pilot';
check(repair_execution_required($p,1),'reviewed internal computer stays coordinated');
$p->exec("INSERT INTO agents (id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence) VALUES (3,1,1,'Windows 11','[\"powershell_jobs\"]','1.24.0',UTC_TIMESTAMP(),'online')");
check(!repair_execution_required($p,3),'untouched computer remains outside the bounded rollout');
$outsideA=mp_job_insert($p,3,1,'powershell','unrelated existing behavior');
$outsideB=mp_job_insert($p,3,1,'cmd','unrelated second queue');
$outsideBefore=$p->query('SELECT * FROM jobs WHERE agent_id=3 ORDER BY id')->fetchAll();
check((int)$p->query('SELECT COUNT(*) FROM repair_executions WHERE agent_id=3')->fetchColumn()===0,'unrelated queues do not acquire pilot receipts');
check(!repair_execution_required($p,3) && $outsideBefore===$p->query('SELECT * FROM jobs WHERE agent_id=3 ORDER BY id')->fetchAll(),'delivery scope check leaves unrelated queued rows unchanged');
$p->exec("UPDATE jobs SET status='done',exit_code=0 WHERE agent_id=3");
$other->beginTransaction();$other->query('SELECT COUNT(*) FROM repair_executions')->fetchColumn();
$GLOBALS['CONFIG']['repair_execution']['scope']='all';
$outsideFence=mp_job_insert($p,3,1,'powershell','previously coordinated computer');
$GLOBALS['CONFIG']['repair_execution']['scope']='internal_pilot';
check(repair_execution_required($other,3),'old transaction snapshot cannot hide a newly committed device fence');$other->rollBack();
$p->beginTransaction();check(repair_execution_claim($p,$outsideFence,3),'existing owner is still delivered through its fence');$p->commit();
$p->exec("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP() WHERE id=$outsideFence");
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE job_id='.$outsideFence);
$GLOBALS['CONFIG']['repair_execution']['enabled']=false;
check(repair_execution_required($p,3) && denied(static fn()=>mp_job_insert(db(),3,1,'cmd','scope removal takeover')),'narrowed scope and disabled switch cannot release a crashed device job');
$p->exec('UPDATE agents SET tenant_id=2 WHERE id=3');
check(!tenant_device_has_execution_fence($p,3),'previous tenant cannot inspect a reassigned computer fence');
tenant_unbind();tenant_bind(2);
check(repair_execution_required($p,3) && denied(static fn()=>mp_job_insert(db(),3,null,'cmd','tenant move takeover')),'tenant reassignment cannot bypass existing durable device ownership');
tenant_unbind();tenant_bind(1);$p->exec('UPDATE agents SET tenant_id=1 WHERE id=3');
tenant_unbind();check(denied(static fn()=>tenant_device_has_execution_fence(db(),3)),'fence metadata requires an explicit bound tenant');tenant_bind(1);
$GLOBALS['CONFIG']['repair_execution']['scope']='misspelled';
check(denied(static fn()=>repair_execution_required(db(),3)),'unknown rollout scope fails closed');
unset($GLOBALS['CONFIG']['repair_execution']['scope']);
check(repair_execution_required($p,3),'existing all-device mode stays compatible');
require __DIR__.'/repair_recipe_scenarios.php';
require __DIR__.'/manual_admin_command_mysql_cases.php';

// Current staff, including technicians, use their own persisted preference.
// These synthetic historical jobs never call an endpoint or record settlement.
foreach([11505,11506] as $historical){
    repair_test_seed_unknown_job($p,$historical,41,'Synthetic unknown '.$historical,86400,42);
    $p->prepare("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,script_sha256,expires_at,delivered_at)
        VALUES(1,41,1,?, ?,?,'operator',?,UTC_TIMESTAMP()-INTERVAL 1 DAY,UTC_TIMESTAMP()-INTERVAL 1 DAY)")
        ->execute([$customer,$historical,hash('sha256','owner'.$historical),hash('sha256','Synthetic unknown '.$historical)]);
}
$staffHistory=static fn():array=>[$p->query('SELECT * FROM jobs WHERE id IN (4446,11505,11506) ORDER BY id')->fetchAll(),
    $p->query('SELECT * FROM repair_executions WHERE job_id IN (4446,11505,11506) ORDER BY job_id')->fetchAll(),
    $p->query("SELECT * FROM endpoint_shell_actions WHERE action_id='$shellId'")->fetchAll()];
$staffBefore=$staffHistory();
$staffSessions=[];
foreach([42,45] as $uid){
    $p->prepare("INSERT INTO westy_diag_sessions(tenant_id,agent_id,user_id,status) VALUES(1,41,?,'active')")->execute([$uid]);
    $staffSessions[$uid]=(int)$p->lastInsertId();
}
$staffAdmission=static function(int $uid=42)use($p,$staffSessions):void{
    mp_active_tenant_write($p,1,static fn()=>repair_execution_staff_assert_idle($p,41,$uid,$staffSessions[$uid]??null));
};
$staffGuard=static function(?string $guard)use($p):void{
    $p->prepare("INSERT INTO endpoint_shell_preferences(tenant_id,client_id,subject,updated_at,tool_restrictions_json)
        VALUES(1,1,'t1u42',UTC_TIMESTAMP(),?) ON DUPLICATE KEY UPDATE tool_restrictions_json=VALUES(tool_restrictions_json)")
        ->execute([$guard===null?'{}':json_encode(['execution_guard'=>$guard])]);
};
$staffAdmission();check($staffHistory()===$staffBefore,'missing staff preference allows independent work without changing 4446/11505/11506');
$staffAdmission(45);check($staffHistory()===$staffBefore,'valid local staff without suite_subject defaults Allow without an SSO prerequisite');
$p->exec("UPDATE users SET suite_subject='' WHERE id=45");$staffAdmission(45);
check($staffHistory()===$staffBefore,'an empty local staff subject also defaults Allow without inventing a customer identity');
$p->exec('UPDATE users SET suite_subject=NULL WHERE id=45');
foreach([null,'allow','deny'] as $guard){
    $staffGuard($guard);
    check(denied($staffAdmission)===($guard==='deny'),'current staff execution guard '.($guard??'unset').' has its saved meaning');
    check($staffHistory()===$staffBefore,'staff preference checks preserve all unknown bytes: '.($guard??'unset'));
}
$staffGuard('allow');
foreach(['queued','claimed','running'] as $state){
    $p->beginTransaction();
    try{
        $p->prepare('UPDATE endpoint_shell_actions SET state=?,expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE,
            claimed_at=?,started_at=? WHERE action_id=?')
            ->execute([$state,$state==='queued'?null:gmdate('Y-m-d H:i:s'),$state==='running'?gmdate('Y-m-d H:i:s'):null,$shellId]);
        check(denied(static fn()=>repair_execution_staff_assert_idle($p,41,42,$staffSessions[42])),'staff Allow preserves genuinely unexpired native '.$state.' ownership');
        $p->prepare('UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE action_id=?')->execute([$shellId]);
        repair_execution_staff_assert_idle($p,41,42,$staffSessions[42]);
        check($p->query("SELECT state FROM endpoint_shell_actions WHERE action_id='$shellId'")->fetchColumn()===$state,
            'staff Allow ignores expired native '.$state.' history without relabeling it');
    }finally{$p->rollBack();}
}
foreach(['queued','running'] as $state){
    $p->prepare('UPDATE jobs SET status=? WHERE id=11506')->execute([$state]);
    check(denied($staffAdmission),'staff Allow preserves current '.$state.' job ownership');
}
$p->exec("UPDATE jobs SET status='expired' WHERE id=11506");
$expires=$p->query('SELECT expires_at FROM repair_executions WHERE job_id=11506')->fetchColumn();
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE WHERE job_id=11506');
check(denied($staffAdmission),'delivered UNKNOWN with an unexpired durable lease still blocks staff Allow');
$p->prepare('UPDATE repair_executions SET expires_at=? WHERE job_id=11506')->execute([$expires]);
foreach([43,44,999] as $uid)check(denied(static fn()=>$staffAdmission($uid)),'staff admission rejects inactive, foreign or absent user '.$uid);
$p->exec("UPDATE users SET role='viewer' WHERE id=42");check(denied($staffAdmission),'current staff role is rechecked');
$p->exec("UPDATE users SET role='tech' WHERE id=42");
$other->beginTransaction();$other->query("SELECT tool_restrictions_json FROM endpoint_shell_preferences WHERE subject='t1u42'")->fetchColumn();
$staffGuard('deny');
check(denied(static fn()=>repair_execution_staff_assert_idle($other,41,42,$staffSessions[42])),'locking staff preference read sees Deny after an older transaction snapshot');
$other->rollBack();$staffGuard('allow');
check(denied(static fn()=>mp_active_tenant_write($p,1,static fn()=>repair_execution_staff_assert_idle($p,41,42,null,11506,$shellId))),
    'caller-supplied own job/action cannot exclude an unrelated historical receipt');
check($staffHistory()===$staffBefore,'staff policy and conflict checks leave all original unknown evidence byte-identical');
$p->exec('UPDATE repair_executions SET tenant_id=2,expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE WHERE job_id=11506');
$p->beginTransaction();
try{
    $foreignLeaseHeld=denied(static fn()=>repair_execution_staff_assert_idle($p,41,42,$staffSessions[42]));
    check(tenant_device_has_foreign_live_execution($p,41)===true,'cross-tenant lease seam returns only boolean existence for the currently owned device');
    check(tenant_device_has_foreign_live_execution($p,2)===false,'cross-tenant lease seam reveals nothing for a device owned by another tenant');
    check(denied(static fn()=>$other->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP() WHERE job_id=11506')),
        'live ownership observation locks the actual prior-tenant receipt against a competing writer');
}finally{
    $p->rollBack();
    $p->prepare('UPDATE repair_executions SET tenant_id=1,expires_at=? WHERE job_id=11506')->execute([$expires]);
}
$p->beginTransaction();
try{
    $p->exec('UPDATE repair_executions SET tenant_id=2 WHERE job_id=11506');
    repair_execution_staff_assert_idle($p,41,42,$staffSessions[42]);
    check(!tenant_device_has_foreign_live_execution($p,41),'expired prior-tenant history does not become a blanket staff veto');
}finally{$p->rollBack();}
$foreignNativeHeld=true;
foreach(['queued','claimed','running'] as $state){
    $p->beginTransaction();
    try{
        $p->prepare('UPDATE endpoint_shell_actions SET tenant_id=2,state=?,expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE,
            claimed_at=?,started_at=? WHERE action_id=?')
            ->execute([$state,$state==='queued'?null:gmdate('Y-m-d H:i:s'),$state==='running'?gmdate('Y-m-d H:i:s'):null,$shellId]);
        $nativeBefore=$staffHistory();
        echo 'FOREIGN_NATIVE_FRESHNESS '.json_encode($p->query("SELECT state,expires_at,claimed_at,started_at,UTC_TIMESTAMP() AS observed_at FROM endpoint_shell_actions WHERE action_id='$shellId'")->fetch(PDO::FETCH_ASSOC)).PHP_EOL;
        $held=denied(static fn()=>repair_execution_staff_assert_idle($p,41,42,$staffSessions[42]));$foreignNativeHeld=$foreignNativeHeld&&$held;
        check($held&&tenant_device_has_foreign_active_native($p,41),'previous-tenant unexpired native '.$state.' owner remains exclusive');
        check(!tenant_device_has_foreign_active_native($p,3),'a different current device cannot inherit the foreign native owner');
        check(!tenant_device_has_foreign_active_native($p,2),'native existence reveals nothing for another tenant device');
        check($staffHistory()===$nativeBefore,'foreign native ownership observation preserves every receipt byte');
        if($state==='claimed'){
            $p->exec('UPDATE agents SET tenant_id=2 WHERE id=41');
            check(!tenant_device_has_foreign_active_native($p,41),'reassigned-away current device does not expose native ownership');
            $p->exec('UPDATE agents SET tenant_id=1,is_archived=1 WHERE id=41');
            check(!tenant_device_has_foreign_active_native($p,41),'archived device does not expose native ownership');
            $p->exec('UPDATE agents SET is_archived=0 WHERE id=41');
        }
        $p->prepare('UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE action_id=?')->execute([$shellId]);
        $expiredBefore=$staffHistory();
        check(!tenant_device_has_foreign_active_native($p,41),'expired foreign native '.$state.' is not current ownership');
        repair_execution_staff_assert_idle($p,41,42,$staffSessions[42]);
        check($staffHistory()===$expiredBefore,'Allow preserves expired foreign native '.$state.' history unchanged');
        $p->prepare("UPDATE endpoint_shell_actions SET state='unknown',expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE WHERE action_id=?")->execute([$shellId]);
        check(!tenant_device_has_foreign_active_native($p,41),'UNKNOWN is excluded from foreign native active ownership');
        repair_execution_staff_assert_idle($p,41,42,$staffSessions[42]);
    }finally{$p->rollBack();}
}
$p->prepare("UPDATE endpoint_shell_actions SET tenant_id=2,state='claimed',expires_at=UTC_TIMESTAMP()+INTERVAL 5 MINUTE,
    claimed_at=UTC_TIMESTAMP() WHERE action_id=?")->execute([$shellId]);
$p->beginTransaction();
try{
    check(tenant_device_has_foreign_active_native($p,41),'committed prior-tenant native lease is observed under the current device owner');
    check(denied(static fn()=>$other->exec("UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP() WHERE action_id='$shellId'")),
        'native observation itself locks the committed prior-tenant row against a competing writer');
}finally{
    $p->rollBack();$originalNative=$staffBefore[2][0];
    $p->prepare('UPDATE endpoint_shell_actions SET tenant_id=?,state=?,expires_at=?,claimed_at=? WHERE action_id=?')
        ->execute([$originalNative['tenant_id'],$originalNative['state'],$originalNative['expires_at'],$originalNative['claimed_at'],$shellId]);
}
echo 'FOREIGN_OWNER_NEGATIVES lease='.(int)$foreignLeaseHeld.' native='.(int)$foreignNativeHeld.PHP_EOL;
check($foreignLeaseHeld,'current device owner still honors an unexpired receipt retained under a previous tenant');
check($foreignNativeHeld,'current device owner honors unexpired native actions retained under a previous tenant');
check($staffHistory()===$staffBefore,'cross-tenant lease check never exposes or rewrites historical execution evidence');
echo "$pass checks passed\n";
