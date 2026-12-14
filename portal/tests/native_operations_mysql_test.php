<?php
/** MySQL 8 proof for the native migration and customer-bound runtime receipts. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/sql_file.php';

$host=(string)(getenv('MILEPOST_TEST_DB_HOST')?:'');$port=(int)(getenv('MILEPOST_TEST_DB_PORT')?:3306);
$user=(string)(getenv('MILEPOST_TEST_DB_USER')?:'');$pass=(string)(getenv('MILEPOST_TEST_DB_PASS')?:'');
$base=(string)(getenv('MILEPOST_TEST_DB_NAME')?:'');$allow=(string)(getenv('MILEPOST_TEST_DB_ALLOW_DROP')?:'');
if($host===''||$user===''||$allow!=='YES'||preg_match('/^[A-Za-z0-9_]*test[A-Za-z0-9_]*$/D',$base)!==1){fwrite(STDERR,"Native operations MySQL test requires an explicit throwaway test database\n");exit(2);}
$suffix=bin2hex(random_bytes(3));$schema=$base.'_native_'.$suffix;
if(strlen($schema)>64||preg_match('/^[A-Za-z0-9_]+$/D',$schema)!==1)exit(2);
$opts=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_CASE=>PDO::CASE_LOWER,PDO::ATTR_EMULATE_PREPARES=>false];
$dsn="mysql:host=$host;port=$port;charset=utf8mb4";$admin=new PDO($dsn,$user,$pass,$opts);$root='';$checks=0;
function nmt_check(bool$ok,string$name):void{global$checks;if(!$ok)throw new RuntimeException('FAIL '.$name);$checks++;echo"ok   $name\n";}
function nmt_refuses(callable$fn):bool{try{$fn();return false;}catch(Throwable$e){return true;}}
function nmt_prerequisites(PDO$p):void{
    $enum="enum('powershell','cmd','restart','message','rustdesk_refresh','patch_scan','patch_install','patch_rollback','winget_scan','winget_install','rustdesk_update','lan_scan','wol_send','lan_deploy','host_isolate','host_isolate_lift','bitdefender_install')";
    $ddl=[
        "CREATE TABLE tenants(id INT UNSIGNED PRIMARY KEY,status VARCHAR(20) NOT NULL) ENGINE=InnoDB",
        "CREATE TABLE users(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED NOT NULL,is_active TINYINT NOT NULL,role VARCHAR(20) NOT NULL) ENGINE=InnoDB",
        "CREATE TABLE clients(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED NOT NULL,name VARCHAR(128) NOT NULL,UNIQUE KEY uq_clients_tenant_id(tenant_id,id)) ENGINE=InnoDB",
        "CREATE TABLE agents(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED NOT NULL,client_id INT UNSIGNED NULL,display_name VARCHAR(160) NOT NULL DEFAULT '',os_name VARCHAR(80) NOT NULL,agent_version VARCHAR(20) NOT NULL,capabilities_json TEXT,auth_token_hash VARCHAR(255) NOT NULL,is_archived TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
        "CREATE TABLE jobs(id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,agent_id INT UNSIGNED NOT NULL,created_by INT UNSIGNED NULL,job_type $enum NOT NULL DEFAULT 'powershell',payload MEDIUMTEXT NOT NULL,status VARCHAR(20) NOT NULL DEFAULT 'queued',exit_code INT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,queued_at DATETIME NULL,picked_at DATETIME NULL,finished_at DATETIME NULL,output MEDIUMTEXT NULL,delivered_via VARCHAR(20) NOT NULL DEFAULT 'poll',tool_action_id VARCHAR(100) NULL) ENGINE=InnoDB",
        "CREATE TABLE audit_log(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,tenant_id INT UNSIGNED NULL,user_id INT UNSIGNED NULL,agent_id INT UNSIGNED NULL,action VARCHAR(80) NOT NULL,detail TEXT,ip VARCHAR(64),created_at DATETIME DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB",
        "CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED NOT NULL,metric_key VARCHAR(64) NOT NULL,instance VARCHAR(64) NOT NULL,value DOUBLE NOT NULL,sampled_at DATETIME NOT NULL,PRIMARY KEY(agent_id,metric_key,instance,sampled_at)) ENGINE=InnoDB",
    ];foreach($ddl as$sql)$p->exec($sql);
}
function nmt_lock_claim(PDO$p,array$agent,array$job):bool{
    $p->beginTransaction();try{$p->query('SELECT status FROM tenants WHERE id=1 FOR UPDATE')->fetchColumn();$a=$p->prepare('SELECT id FROM agents WHERE tenant_id=1 AND id=? FOR UPDATE');$a->execute([(int)$agent['id']]);$j=$p->prepare('SELECT id FROM jobs WHERE agent_id=? AND id=? FOR UPDATE');$j->execute([(int)$agent['id'],(int)$job['id']]);$allowed=mp_native_claim_allowed($p,$agent,$job);$p->rollBack();return$allowed;}catch(Throwable$e){if($p->inTransaction())$p->rollBack();throw$e;}
}

try{
    $admin->exec("DROP DATABASE IF EXISTS `$schema`");$admin->exec("CREATE DATABASE `$schema` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
    $pdo=new PDO($dsn.';dbname='.$schema,$user,$pass,$opts);$pdo->exec("SET time_zone='+00:00'");nmt_prerequisites($pdo);
    mp_test_execute_sql_file($pdo,mp_test_migration('2026-09-24_native_agent_operations.sql'));
    $jobType=(string)$pdo->query("SELECT column_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='jobs' AND column_name='job_type'")->fetchColumn();nmt_check($jobType==="enum('powershell','cmd','restart','message','rustdesk_refresh','patch_scan','patch_install','patch_rollback','winget_scan','winget_install','rustdesk_update','lan_scan','wol_send','lan_deploy','host_isolate','host_isolate_lift','bitdefender_install','linux_operation','macos_operation')",'native migration appends the Linux and macOS job types');
    nmt_check((int)$pdo->query('SELECT (SELECT COUNT(*) FROM native_job_requests)+(SELECT COUNT(*) FROM native_telemetry_latest)')->fetchColumn()===0,'native migration creates empty tables');
    $fkCount=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.referential_constraints WHERE constraint_schema=".$pdo->quote($schema)." AND table_name IN ('native_job_requests','native_telemetry_latest')")->fetchColumn();nmt_check($fkCount===8,'native tables expose all tenant, customer, agent, user, and job ownership foreign keys');

    $root=sys_get_temp_dir().DIRECTORY_SEPARATOR.'mp-native-mysql-'.$suffix;mkdir($root.DIRECTORY_SEPARATOR.'lib',0700,true);mkdir($root.DIRECTORY_SEPARATOR.'config',0700,true);
    foreach(['bootstrap.php','tenancy.php','script_runs.php','capabilities.php','native_contract.php','native_management.php','native_auto_update.php','native_update.php','private_runtime_identity.php','update_policy.php','update.php','native_telemetry.php','native_view.php','jobs.php','isolation.php','rustdesk.php','repair_execution.php','repair_settlement.php','execution_review.php','westy_workflow_policy.php','endpoint_shell_policy.php','westy_alert_queue.php','westy_queue_policy.php','ai_staff.php','westy_stop.php',
    'baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','self_healing.php','repair_observation.php','repair_recipes.php','westy_case_check_parser.php','script_catalog.php','script_catalog_pins.php',
    'westy_recipe_allow.php','automation_approval.php']as$file)if(!copy(dirname(__DIR__).'/lib/'.$file,$root.'/lib/'.$file))throw new RuntimeException('Fixture copy failed.');
    $config=['db'=>['host'=>$host,'port'=>$port,'name'=>$schema,'user'=>$user,'pass'=>$pass,'charset'=>'utf8mb4'],'tenancy'=>['mode'=>'pool'],'repair_execution'=>['enabled'=>false],'native_agent_management'=>['pilot_customers'=>[['tenant_id'=>1,'client_id'=>2],['tenant_id'=>1,'client_id'=>3]]]];
    file_put_contents($root.'/config/config.php',"<?php return ".var_export($config,true).";\n");require_once $root.'/lib/native_telemetry.php';require_once $root.'/lib/native_view.php';tenant_bind(1);$p=db();
    $p->exec("INSERT INTO tenants VALUES(1,'active'),(2,'active');INSERT INTO users VALUES(7,1,1,'admin'),(8,2,1,'admin');INSERT INTO clients VALUES(2,1,'Original customer'),(3,1,'New customer'),(4,2,'Other tenant');INSERT INTO agents(id,tenant_id,client_id,display_name,os_name,agent_version,capabilities_json,auth_token_hash,is_archived) VALUES(11,1,2,'Fixture device','Ubuntu Linux','0.2.0','[\"native_jobs_linux\",\"native_telemetry_linux\",\"native_command_linux\"]','agent-hash',0),(12,1,NULL,'Unassigned Windows','Windows 11','1.17.0','[]','windows-hash',0),(13,1,2,'Telemetry-only device','Ubuntu Linux','0.2.0','[\"native_jobs_linux\",\"native_telemetry_linux\"]','telemetry-only-hash',0)");
    mp_native_save_metadata($p,12,'Renamed unassigned Windows',null);$windows=$p->query('SELECT client_id,display_name FROM agents WHERE id=12')->fetch();nmt_check($windows['client_id']===null&&$windows['display_name']==='Renamed unassigned Windows','Windows metadata save preserves an unassigned NULL client');
    $foreignRefused=nmt_refuses(static fn()=>mp_native_save_metadata(db(),12,'Foreign customer',4));$windows=$p->query('SELECT client_id,display_name FROM agents WHERE id=12')->fetch();nmt_check($foreignRefused&&$windows['client_id']===null&&$windows['display_name']==='Renamed unassigned Windows','metadata save refuses a foreign-tenant client and preserves NULL ownership');
    mp_native_save_metadata($p,12,'Assigned Windows',2);mp_native_save_metadata($p,12,'Moved Windows',3);mp_native_save_metadata($p,12,'Unassigned Windows again',null);$windows=$p->query('SELECT client_id,display_name FROM agents WHERE id=12')->fetch();nmt_check($windows['client_id']===null&&$windows['display_name']==='Unassigned Windows again','real Windows metadata retains nullable and same-tenant customer moves without native history');
    $input=['schema'=>'milepost.native_job.v1','operation'=>'diagnostics','args'=>[]];$key='0123456789abcdef0123456789abcdef';
    $jobId=mp_native_request($p,11,7,$key,$input,'');$same=mp_native_request($p,11,7,$key,$input,'');nmt_check($same===$jobId&&(int)$p->query('SELECT COUNT(*) FROM native_job_requests')->fetchColumn()===1,'native request replay returns one canonical job');
    $agent=$p->query('SELECT * FROM agents WHERE id=11')->fetch();$job=$p->query('SELECT * FROM jobs WHERE id='.$jobId)->fetch();nmt_check(nmt_lock_claim($p,$agent,$job),'current customer receipt permits claim');$p->exec("UPDATE jobs SET status='running',picked_at=NOW() WHERE id=$jobId");
    nmt_check(mp_native_result($p,$agent,$jobId,'done',0,'healthy')===true,'native result commits once');nmt_check(mp_native_result($p,$agent,$jobId,'done',0,'healthy')===true,'identical native result replay is idempotent');nmt_check(mp_native_result($p,$agent,$jobId,'error',1,'different')===false,'contradictory result replay is refused');
    $p->exec("UPDATE agents SET os_name='Windows 11' WHERE id=11");nmt_check(nmt_refuses(static fn()=>mp_native_save_metadata(db(),11,'Moved device',3))&&(int)$p->query('SELECT client_id FROM agents WHERE id=11')->fetchColumn()===2,'native receipt history refuses a customer move after mutable platform relabel');$p->exec("UPDATE agents SET os_name='Ubuntu Linux' WHERE id=11");

    $telemetryOnly=$p->query('SELECT * FROM agents WHERE id=13')->fetch();$telemetryOnlyData=['schema'=>'milepost.native_telemetry.v1','cpu'=>['logical_count'=>2,'utilization_pct'=>5.0],'collection_status'=>[]];mp_native_telemetry_store($p,$telemetryOnly,$telemetryOnlyData);$p->exec("UPDATE agents SET os_name='Windows 11' WHERE id=13");nmt_check(nmt_refuses(static fn()=>mp_native_save_metadata(db(),13,'Moved telemetry device',3))&&(int)$p->query('SELECT client_id FROM agents WHERE id=13')->fetchColumn()===2,'native telemetry history refuses a customer move after mutable platform relabel');

    $claimKey='1123456789abcdef0123456789abcdef';$claimId=mp_native_request($p,11,7,$claimKey,$input,'');$claimJob=$p->query('SELECT * FROM jobs WHERE id='.$claimId)->fetch();$p->exec('UPDATE agents SET client_id=3 WHERE id=11');$moved=$p->query('SELECT * FROM agents WHERE id=11')->fetch();nmt_check(!nmt_lock_claim($p,$moved,$claimJob),'customer move refuses queued native claim');nmt_check(nmt_refuses(static fn()=>mp_native_request(db(),11,7,$claimKey,$input,'')),'customer move refuses old request-key replay');
    $p->exec('UPDATE agents SET client_id=2 WHERE id=11');$resultKey='2123456789abcdef0123456789abcdef';$lateId=mp_native_request($p,11,7,$resultKey,$input,'');$p->exec("UPDATE jobs SET status='running',picked_at=NOW() WHERE id=$lateId");
    $genericResult=$p->prepare('UPDATE jobs SET status=?, exit_code=?, output=?, finished_at=NOW() WHERE id=? AND agent_id=? AND status IN ("running","expired") AND job_type NOT IN ("linux_operation","macos_operation")');$genericResult->execute(['done',0,'must stay fenced',$lateId,11]);nmt_check($genericResult->rowCount()===0&&(string)$p->query("SELECT status FROM jobs WHERE id=$lateId")->fetchColumn()==='running','generic Windows result path cannot update a native job type');
    $p->exec("INSERT INTO jobs(agent_id,created_by,job_type,payload,status,picked_at) VALUES(12,7,'powershell','{}','running',NOW())");$windowsJob=(int)$p->lastInsertId();$genericResult->execute(['done',0,'windows complete',$windowsJob,12]);nmt_check($genericResult->rowCount()===1&&(string)$p->query("SELECT status FROM jobs WHERE id=$windowsJob")->fetchColumn()==='done','generic result path still completes a real Windows job');
    $p->exec('UPDATE agents SET client_id=3 WHERE id=11');$moved=$p->query('SELECT * FROM agents WHERE id=11')->fetch();nmt_check(mp_native_result($p,$moved,$lateId,'done',0,'late prior-customer output')!==true&&(string)$p->query("SELECT status FROM jobs WHERE id=$lateId")->fetchColumn()==='running','customer move refuses a late result for prior customer job');

    $p->exec('UPDATE agents SET client_id=2 WHERE id=11');$original=$p->query('SELECT * FROM agents WHERE id=11')->fetch();$first=['schema'=>'milepost.native_telemetry.v1','hardware'=>['hostname'=>'original-host'],'cpu'=>['logical_count'=>4,'utilization_pct'=>10.0],'collection_status'=>[]];
    mp_native_telemetry_store($p,$original,$first);nmt_check((mp_native_snapshot($p,11)['data']['hardware']['hostname']??'')==='original-host','current customer can read its latest native telemetry');
    $p->exec("INSERT IGNORE INTO agent_metric_samples VALUES(11,'cpu','',99,UTC_TIMESTAMP()-INTERVAL 1 DAY)");$p->exec('UPDATE agents SET client_id=3 WHERE id=11');$moved=$p->query('SELECT * FROM agents WHERE id=11')->fetch();
    nmt_check(mp_native_snapshot($p,11)===null&&mp_native_history_since($p,$moved)===null,'customer move fences prior latest snapshot and history');
    $second=['schema'=>'milepost.native_telemetry.v1','hardware'=>['hostname'=>'new-host'],'cpu'=>['logical_count'=>4,'utilization_pct'=>20.0],'collection_status'=>[]];mp_native_telemetry_store($p,$moved,$second);$since=mp_native_history_since($p,$moved);$latest=$p->query('SELECT client_id,binding_since FROM native_telemetry_latest WHERE tenant_id=1 AND agent_id=11')->fetch();
    nmt_check((int)$latest['client_id']===3&&is_string($since)&&$since!==''&&hash_equals($since,(string)$latest['binding_since']),'new telemetry establishes a fresh customer binding marker');
    nmt_check((mp_native_snapshot($p,11)['data']['hardware']['hostname']??'')==='new-host','new customer reads only its post-move latest snapshot');
    $old=(int)$p->query("SELECT COUNT(*) FROM agent_metric_samples WHERE agent_id=11 AND value=99 AND sampled_at < ".$p->quote($since))->fetchColumn();$leaked=(int)$p->query("SELECT COUNT(*) FROM agent_metric_samples WHERE agent_id=11 AND value=99 AND sampled_at >= ".$p->quote($since))->fetchColumn();nmt_check($old===1&&$leaked===0,'history fence excludes the prior customer metric sample');
    $trendSql=<<<'SQL'
SELECT s.metric_key,FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(s.sampled_at)/600)*600) AS sampled_at,AVG(s.value) AS v FROM agent_metric_samples s JOIN agents a ON a.id=s.agent_id AND a.tenant_id=? JOIN native_telemetry_latest n ON n.agent_id=a.id AND n.tenant_id=a.tenant_id AND n.client_id=a.client_id WHERE s.agent_id=? AND s.metric_key IN ('cpu','mem') AND s.instance='' AND s.sampled_at>=n.binding_since AND s.sampled_at > DATE_SUB(NOW(),INTERVAL 24 HOUR) GROUP BY s.metric_key,FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(s.sampled_at)/600)*600) ORDER BY sampled_at LIMIT 288
SQL;
    $nativePage=file_get_contents(dirname(__DIR__).'/lib/native_page.php');nmt_check(is_string($nativePage)&&str_contains($nativePage,$trendSql),'native device page uses the MySQL-proven trend query');
    $p->exec("SET SESSION sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES'");
    $p->exec("UPDATE native_telemetry_latest SET binding_since=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE tenant_id=1 AND agent_id=11");
    $p->exec("DELETE FROM agent_metric_samples WHERE agent_id=11;INSERT INTO agent_metric_samples VALUES(11,'cpu','',10,UTC_TIMESTAMP()-INTERVAL 4 MINUTE),(11,'cpu','',30,UTC_TIMESTAMP()-INTERVAL 3 MINUTE),(11,'mem','',40,UTC_TIMESTAMP()-INTERVAL 2 MINUTE)");
    $trend=$p->prepare($trendSql);$trend->execute([1,11]);$trendRows=$trend->fetchAll();nmt_check(count($trendRows)>=2&&count(array_filter($trendRows,static fn(array$row):bool=>$row['metric_key']==='cpu'&&(float)$row['v']>=10.0&&(float)$row['v']<=30.0))>=1,'native trend read executes with ONLY_FULL_GROUP_BY and returns current-customer buckets');
    $trend->execute([2,11]);nmt_check($trend->fetchAll()===[],'native trend read refuses a cross-tenant device lookup');
} finally {
    if(function_exists('db')){try{if(db()->inTransaction())db()->rollBack();}catch(Throwable$ignored){}}
    try{$admin->exec("DROP DATABASE IF EXISTS `$schema`");}catch(Throwable$ignored){}
    if($root!==''&&is_dir($root)){$it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);foreach($it as$f){if($f->isDir())@rmdir($f->getPathname());else@unlink($f->getPathname());}@rmdir($root);}
}
echo"ALL $checks CHECKS PASSED\n";
