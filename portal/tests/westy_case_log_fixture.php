<?php
/** Hermetic S5 fixture. Only generated synthetic configuration is ever opened. */
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
$s5Root=sys_get_temp_dir().'/mp-s5-'.bin2hex(random_bytes(8));
mkdir($s5Root.'/lib',0700,true);mkdir($s5Root.'/config',0700,true);
$s5Files=['bootstrap.php','tenancy.php','westy_workflow.php','westy_workflow_continuation.php','westy_repair_continuation.php','westy_takeback.php',
    'endpoint_shell_policy.php','westy_workflow_policy.php','westy_workflow_learning.php','westy_lesson_sources.php','westy_routes.php','westy_automatic_retry.php','westy_queue_policy.php',
    'westy_alert_queue.php','westy_capability_policy.php','ai_staff.php','westy_stop.php','westy_self_recovery.php','terminal_grant.php','westy_case_log.php','repair_recipes.php','westy_case_check_parser.php',
    'jobs.php','isolation.php','script_runs.php','capabilities.php','rustdesk.php','repair_execution.php','repair_settlement.php','execution_review.php','script_catalog.php','baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','self_healing.php','repair_observation.php','script_catalog_pins.php',
    'westy_recipe_allow.php','automation_approval.php',...($s5ExtraFiles??[])];
foreach ($s5Files as $file) {
    $dir=dirname($s5Root.'/lib/'.$file);
    if (!is_dir($dir)) mkdir($dir,0700,true);
    copy(__DIR__.'/../lib/'.$file,$s5Root.'/lib/'.$file);
}
$s5Config=['tenancy'=>['mode'=>'pool'],'westy_workflow'=>['enabled'=>true,'hmac_secret'=>str_repeat('s',40),
    'tenant_slugs'=>['8west'],'customer_ids'=>['11111111-1111-4111-8111-111111111111'],'agent_ids'=>[1]]];
file_put_contents($s5Root.'/config/config.php','<?php return '.var_export($s5Config,true).';');
register_shutdown_function(static function()use($s5Root,$s5Files):void {
    $root=realpath($s5Root);$tmp=realpath(sys_get_temp_dir());
    if (!$root || !$tmp || !str_starts_with($root,$tmp.DIRECTORY_SEPARATOR) || !str_starts_with(basename($root),'mp-s5-')) return;
    foreach ($s5Files as $file) @unlink($root.'/lib/'.$file);
    foreach (array_unique(array_map('dirname',$s5Files)) as $dir) if ($dir!=='.') @rmdir($root.'/lib/'.$dir);
    @unlink($root.'/config/config.php');@rmdir($root.'/lib');@rmdir($root.'/config');@rmdir($root);
});
require $s5Root.'/lib/westy_case_log.php';
require $s5Root.'/lib/jobs.php';
/** SQLite lacks row-lock syntax; the same cases use unmodified PDO and real locks on MySQL. */
final class S5Sqlite extends PDO
{
    public function prepare(string $query,array $options=[]):PDOStatement|false
    {
        return parent::prepare(str_replace(' FOR UPDATE','',$query),$options);
    }
}
$s5Checks=0;
function s5_check(bool $ok,string $name):void
{
    if (!$ok) throw new RuntimeException('FAIL '.$name);
    $GLOBALS['s5Checks']++;echo 'PASS '.$name.PHP_EOL;
}
function s5_fixture(PDO $p,bool $log=true):void
{
    $mysql=$p->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql';
    $id=$mysql?'BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY':'INTEGER PRIMARY KEY AUTOINCREMENT';
    $p->exec("CREATE TABLE tenants(id INT PRIMARY KEY,slug VARCHAR(64),status VARCHAR(20));
        INSERT INTO tenants VALUES(1,'8west','active'),(2,'other','active');
        CREATE TABLE users(id INT PRIMARY KEY,tenant_id INT,is_active INT,role VARCHAR(20));
        INSERT INTO users VALUES(1,1,1,'admin'),(2,2,1,'admin');
        CREATE TABLE audit_log(id $id,tenant_id INT,user_id INT,agent_id INT,action VARCHAR(64),detail VARCHAR(512),ip VARCHAR(45),
            actor_type VARCHAR(20),ai_staff_id BIGINT,on_behalf_of_user_id INT,case_owner_user_id INT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE clients(id INT PRIMARY KEY,tenant_id INT,suite_customer_id CHAR(36));
        INSERT INTO clients VALUES(1,1,'11111111-1111-4111-8111-111111111111');
        CREATE TABLE agents(id INT PRIMARY KEY,tenant_id INT,client_id INT,is_archived INT,os_name VARCHAR(80),capabilities_json TEXT,agent_version VARCHAR(30));
        INSERT INTO agents VALUES(1,1,1,0,'Windows 11','[\"powershell_jobs\"]','1.24.0');
        CREATE TABLE alerts(id INT PRIMARY KEY,agent_id INT,status VARCHAR(20),rule_key VARCHAR(190));
        CREATE TABLE jobs(id $id,agent_id INT,created_by INT,job_type VARCHAR(40),payload TEXT,status VARCHAR(20) DEFAULT 'queued',output TEXT,exit_code INT,finished_at DATETIME);
        CREATE TABLE westy_diag_sessions(id INT PRIMARY KEY,tenant_id INT,workflow_key CHAR(36),agent_id INT,user_id INT,ai_staff_id BIGINT,status VARCHAR(20),created_at DATETIME,closed_at DATETIME);
        CREATE TABLE westy_diag_probes(id INT PRIMARY KEY,session_id INT,seq INT,hypothesis TEXT,decision VARCHAR(20),decided_at DATETIME,job_id INT,result_excerpt TEXT);
        CREATE TABLE westy_queue_approvals(id INT PRIMARY KEY,tenant_id INT,session_id INT,kind VARCHAR(16),subject_id INT,status VARCHAR(24),decided_by INT,decided_at DATETIME);
        CREATE TABLE westy_repair_attempts(workflow_id CHAR(36),tenant_id INT,automation_run_id INT,script_sha256 CHAR(64),created_at DATETIME,ai_staff_id BIGINT);
        CREATE TABLE automation_runs(id INT PRIMARY KEY,job_id INT,agent_id INT,alert_id INT);
        CREATE TABLE repair_executions(generation BIGINT PRIMARY KEY,job_id INT,tenant_id INT,agent_id INT);
        CREATE TABLE automation_run_outcomes(automation_run_id INT PRIMARY KEY,outcome_state VARCHAR(32),reason_code VARCHAR(64),terminal_at DATETIME,evidence_observed_at DATETIME);
        CREATE TABLE ai_staff_members(id BIGINT PRIMARY KEY,tenant_id INT,role_key VARCHAR(30),status VARCHAR(20),actor_key VARCHAR(255));
        INSERT INTO ai_staff_members VALUES(1,1,'scribe','active','ai-staff:8west:scribe:1'),(2,1,'l1_tech','active','ai-staff:8west:l1_tech:1');
        CREATE TABLE westy_alert_workflows(id CHAR(36) PRIMARY KEY,tenant_id INT,alert_id INT,agent_id INT,session_id INT,ai_staff_id BIGINT NULL,
            tenant_slug VARCHAR(64),customer_id CHAR(36),remote_state VARCHAR(20) DEFAULT 'working',remote_version INT DEFAULT 0,
            ticket_id INT NULL,ticket_url VARCHAR(255) NULL,pending_payload TEXT NULL,attempts INT DEFAULT 0,next_attempt_at DATETIME NULL,
            last_error VARCHAR(100) NULL,created_at DATETIME,updated_at DATETIME);");
    if (!$log) return;
    if ($mysql) {
        require_once __DIR__.'/sql_file.php';
        mp_test_execute_sql_file($p,mp_test_migration('2026-11-20_westy_case_log.sql'));
    } else {
        $p->exec("ALTER TABLE westy_alert_workflows ADD COLUMN log_sha256 TEXT;
            ALTER TABLE westy_alert_workflows ADD COLUMN log_sealed_seq INT;
            ALTER TABLE westy_alert_workflows ADD COLUMN log_sealed_at DATETIME;
            ALTER TABLE westy_alert_workflows ADD COLUMN qa_state TEXT;
            CREATE TABLE westy_case_log_entries(id $id,tenant_id INT,case_id TEXT,seq INT,step_key TEXT,occurred_at DATETIME,
                actor_type TEXT,ai_staff_id INT,user_id INT,actor_key TEXT,kind TEXT,summary TEXT,cause_code TEXT,evidence_ref TEXT,
                milepost_ref TEXT,evidence_sha256 TEXT,customer_visible INT,entry_sha256 TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(case_id,seq),UNIQUE(case_id,step_key));
            CREATE TABLE westy_case_log_outbox(id $id,tenant_id INT,case_id TEXT,event_key TEXT UNIQUE,action TEXT,first_seq INT,last_seq INT,
                payload TEXT,state TEXT DEFAULT 'pending',attempts INT DEFAULT 0,next_attempt_at DATETIME,last_error TEXT,receipt_json TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP);");
        $p->sqliteCreateFunction('CONCAT',static fn(...$parts)=>implode('',$parts));
    }
}
function s5_case(PDO $p,int $id=1,string $at='2026-11-17 11:00:00'):array
{
    $case=sprintf('22222222-2222-4222-8222-%012d',$id);
    $p->prepare("INSERT INTO alerts VALUES(?,1,'open','svc_running:Spooler')")->execute([$id]);
    $p->prepare("INSERT INTO westy_diag_sessions VALUES(?,1,?,1,1,NULL,'active',?,NULL)")->execute([$id,$case,$at]);
    $p->prepare("INSERT INTO westy_alert_workflows(id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id,ticket_id,ticket_url,created_at,updated_at)
        VALUES(?,1,?,1,?,'8west','11111111-1111-4111-8111-111111111111',30,'https://safeharbor.8westit.com/ticket.php?id=30',?,?)")->execute([$case,$id,$id,$at,$at]);
    return westy_case_log_case($p,$case);
}
/** Accepted replies for the real v1 delivery path, entirely in process. */
function s5_v1_receipt(string $raw): array
{
    $q = json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    $identity = array_intersect_key($q,array_flip(['event_key','workflow_key','action','tenant_slug','customer_id','alert_key']));
    $status = $q['action'] === 'status';
    return $identity + ['ok'=>true,'receipt_id'=>$status ? null : $q['event_key'],
        'version'=>$q['expected_version']+($status ? 3 : 1),
        'state'=>match ($q['action']) { 'resolve'=>'resolved','escalate'=>'needs_human',default=>'working' },
        'ticket_id'=>30,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=30'];
}
function s5_receipt(string $raw,?string $prior=null):array
{
    $q=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    $r=['schema_version'=>4,'ok'=>true,'action'=>$q['action'],'event_key'=>$q['event_key'],'workflow_key'=>$q['workflow_key'],
        'tenant_slug'=>$q['tenant_slug'],'customer_id'=>$q['customer_id'],'alert_key'=>$q['alert_key'],
        'ticket_id'=>30,'receipt_id'=>$q['event_key'],'replayed'=>false];
    if ($q['action']==='log') $r+=['stored_through'=>end($q['entries'])['seq'],'log_sha256'=>$q['log_sha256']??$prior];
    else $r+=['qa_state'=>$q['verdict']];
    return $r;
}
