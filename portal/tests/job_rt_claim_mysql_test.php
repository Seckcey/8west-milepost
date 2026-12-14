<?php
/**
 * The by-id claim an agent makes after a realtime wake-up, against real MySQL: the REAL api/jobs.php
 * (GET ?job_id=N) and lib/job_rt_claim.php, with their real SQL and row locks. Synthetic data only.
 *
 *   php portal/tests/job_rt_claim_mysql_test.php      (MILEPOST_TEST_DB_* as for the other MySQL tests)
 *
 * The fixture (schema, config, endpoint runner) is the one agent_update_policy_mysql_test.php uses.
 * What matters:
 *   - only this agent's job, only while it is realtime-dispatched (running + delivered_via realtime),
 *     only within 300 s of the push, is handed out, with the portal's type, payload and deadline;
 *   - another tenant's agent, a queued or finished or polled job, an unknown or malformed id and a bad
 *     bearer all get nothing, and no claim ever changes a row;
 *   - the claim takes the job's row lock: it waits for a transaction that holds the row (the portal's
 *     own push) instead of reading around it.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/sql_file.php';
$host=(string)getenv('MILEPOST_TEST_DB_HOST');$user=(string)getenv('MILEPOST_TEST_DB_USER');
$pass=(string)getenv('MILEPOST_TEST_DB_PASS');$base=(string)getenv('MILEPOST_TEST_DB_NAME');
$port=(int)(getenv('MILEPOST_TEST_DB_PORT')?:3306);
if(getenv('CI')!=='true'||!in_array($host,['127.0.0.1','localhost'],true)||!$user||getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES'||!preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D',$base))exit(2);
$schema=$base.'_jrc_'.bin2hex(random_bytes(3));
$root=sys_get_temp_dir().'/mp-jrc-'.bin2hex(random_bytes(6));
$opts=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false,PDO::ATTR_CASE=>PDO::CASE_LOWER];
$admin=new PDO("mysql:host=$host;port=$port;charset=utf8mb4",$user,$pass,$opts);
$admin->exec("CREATE DATABASE `$schema` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
$p=new PDO("mysql:host=$host;port=$port;dbname=$schema;charset=utf8mb4",$user,$pass,$opts);
mkdir($root.'/lib',0700,true);mkdir($root.'/config',0700,true);mkdir($root.'/public/api',0700,true);mkdir($root.'/installers',0700,true);
register_shutdown_function(static function()use($admin,$schema,$root):void{
    $admin->exec("DROP DATABASE IF EXISTS `$schema`");
    if(is_file($root.'-key'))unlink($root.'-key');
    $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
    foreach($it as$f){if($f->isDir())rmdir($f->getPathname());else unlink($f->getPathname());}rmdir($root);
});
foreach(glob(__DIR__.'/../lib/*.php')as$f)copy($f,$root.'/lib/'.basename($f));
foreach(['enroll','heartbeat','agent_update','native_update','jobs']as$f)copy(__DIR__.'/../public/api/'.$f.'.php',$root.'/public/api/'.$f.'.php');
copy(__DIR__.'/../public/agent_update_policy.php',$root.'/public/agent_update_policy.php');
$ddl=[
"CREATE TABLE patch_rollouts(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,window_id INT UNSIGNED NULL,status VARCHAR(20),halted_at DATETIME) ENGINE=InnoDB",
"CREATE TABLE patch_rollout_targets(id INT UNSIGNED PRIMARY KEY,rollout_id INT UNSIGNED,agent_id INT UNSIGNED,reboot_job_id INT UNSIGNED NULL,state VARCHAR(20),last_error TEXT) ENGINE=InnoDB",
"CREATE TABLE tenants(id INT UNSIGNED PRIMARY KEY,slug VARCHAR(40),status VARCHAR(20))",
"CREATE TABLE users(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,is_active TINYINT,role VARCHAR(20),username VARCHAR(40),full_name VARCHAR(40),suite_subject VARCHAR(64) NULL)",
"CREATE TABLE clients(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED NOT NULL,name VARCHAR(128),notes TEXT,UNIQUE KEY uq_clients_tenant_id(tenant_id,id))",
"CREATE TABLE enrollment_keys(id INT UNSIGNED PRIMARY KEY,client_id INT UNSIGNED,key_value CHAR(64),is_active TINYINT DEFAULT 1,expires_at DATETIME NULL,site VARCHAR(128) DEFAULT '',tags VARCHAR(255) DEFAULT '',name_prefix VARCHAR(32) DEFAULT '',use_count INT DEFAULT 0)",
"CREATE TABLE agents(id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED NOT NULL,client_id INT UNSIGNED,agent_uid CHAR(36) UNIQUE,auth_token_hash CHAR(64),hostname VARCHAR(128),display_name VARCHAR(128) DEFAULT '',site VARCHAR(128) DEFAULT '',tags VARCHAR(255) DEFAULT '',os_name VARCHAR(128),os_version VARCHAR(64) DEFAULT '',agent_version VARCHAR(32),target_version VARCHAR(32) NULL,capabilities_json JSON NULL,rustdesk_status_json JSON NULL,is_archived TINYINT DEFAULT 0,last_seen_at DATETIME,heartbeat_secs INT DEFAULT 60,last_user VARCHAR(128) DEFAULT '',public_ip VARCHAR(45) DEFAULT '',local_ip VARCHAR(45) DEFAULT '',rustdesk_id VARCHAR(32) DEFAULT '',rustdesk_pass VARCHAR(128) DEFAULT '',rustdesk_version VARCHAR(32) DEFAULT '',isolated TINYINT DEFAULT 0)",
"CREATE TABLE jobs(id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,agent_id INT UNSIGNED NOT NULL,created_by INT UNSIGNED NULL,job_type VARCHAR(32) NOT NULL DEFAULT 'powershell',payload MEDIUMTEXT NOT NULL,status VARCHAR(20) NOT NULL DEFAULT 'queued',exit_code INT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,queued_at DATETIME NULL,picked_at DATETIME NULL,finished_at DATETIME NULL,output MEDIUMTEXT NULL,delivered_via VARCHAR(20) NOT NULL DEFAULT 'poll',tool_action_id VARCHAR(100) NULL)",
"CREATE TABLE audit_log(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,tenant_id INT UNSIGNED NULL,user_id INT UNSIGNED NULL,agent_id INT UNSIGNED NULL,action VARCHAR(64),detail TEXT,ip VARCHAR(45),created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
"CREATE TABLE inventory(agent_id INT UNSIGNED PRIMARY KEY,data_json LONGTEXT,updated_at DATETIME)",
"CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED NOT NULL,metric_key VARCHAR(64) NOT NULL,instance VARCHAR(64) NOT NULL,value DOUBLE NOT NULL,sampled_at DATETIME NOT NULL,PRIMARY KEY(agent_id,metric_key,instance,sampled_at))"
];foreach($ddl as$sql)$p->exec($sql.' ENGINE=InnoDB');
$checks=0;
function au_check(bool $ok,string $name):void{global$checks;if(!$ok)throw new RuntimeException('FAIL '.$name);$checks++;echo "ok $name\n";}
function au_refuses(callable $fn):bool{try{$fn();return false;}catch(Throwable$e){return true;}}
$p->exec("INSERT INTO tenants VALUES(1,'8west','active'),(2,'other','active');INSERT INTO users VALUES(7,1,1,'admin','admin','Admin',NULL),(8,1,1,'tech','tech','Tech',NULL),(10,1,0,'admin','inactive','Inactive',NULL);INSERT INTO clients VALUES(10,1,'Synthetic client',''),(20,2,'Other synthetic client','');INSERT INTO enrollment_keys(id,client_id,key_value) VALUES(1,10,REPEAT('a',64));");
$insert=$p->prepare('INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version) VALUES(?,?,?,?,?,?,?,?)');
foreach([[1,1,10,'Windows 11','1.24.0'],[4,1,10,'Windows 11','1.26.4'],[16,1,10,'Windows 11','1.24.0'],[17,1,10,'Ubuntu Linux','0.2.4'],[9,1,10,'macOS','0.2.4'],[20,2,20,'Windows 11','1.24.0']]as[$id,$tid,$cid,$os,$ver])$insert->execute([$id,$tid,$cid,sprintf('00000000-0000-4000-8000-%012d',$id),hash('sha256','synthetic-token-'.$id),'Synthetic-'.$id,$os,$ver]);
mp_test_execute_sql_file($p,mp_test_migration('2026-10-07_agent_update_policy.sql'));
au_check((int)$p->query('SELECT COUNT(*) FROM agent_auto_updates')->fetchColumn()===0,'update policy migration creates an empty receipt table');
au_check((int)$p->query('SELECT COUNT(*) FROM agents WHERE update_held=0 AND update_policy_revision=0')->fetchColumn()===6,'null targets remain unheld; no fleet-wide inferred exceptions');
// Existing native tables, including real request and ownership constraints.
mp_test_execute_sql_file($p,mp_test_migration('2026-09-24_native_agent_operations.sql'));
$bytes=str_repeat('synthetic-native-package-',80);file_put_contents($root.'/installers/native.pkg',$bytes);
$keys=sodium_crypto_sign_keypair();file_put_contents($root.'-key',base64_encode(sodium_crypto_sign_secretkey($keys)));chmod($root.'-key',0600);
$release=['version'=>'0.3.0','package_version'=>'0.3.0-1','sha256'=>hash('sha256',$bytes),'source_commit'=>str_repeat('a',40),'size_bytes'=>strlen($bytes),'artifact_file'=>$root.'/installers/native.pkg'];
$msi='synthetic-msi-bytes';file_put_contents($root.'/installers/agent-template-lite.msi',$msi);
$config=['db'=>['host'=>$host,'port'=>$port,'name'=>$schema,'user'=>$user,'pass'=>$pass,'charset'=>'utf8mb4'],
    'tenancy'=>['mode'=>'pool'],'force_https'=>false,'base_url'=>'https://test.local',
    'agent_update'=>['enabled'=>true,'target_version'=>'1.25.2','variant'=>'lite','expected_sha256'=>['lite'=>hash('sha256',$msi)]],
    'native_agent_management'=>['pilot_customers'=>[['tenant_id'=>1,'client_id'=>10]],'update_signing_key_file'=>$root.'-key','update_public_key'=>base64_encode(sodium_crypto_sign_publickey($keys)),'releases'=>['linux'=>['amd64'=>$release],'macos'=>['arm64'=>array_replace(array_diff_key($release,['package_version'=>1]),['version'=>'0.5.1'])]]]];
function au_config_save():void{global$config,$root;file_put_contents($root.'/config/config.php','<?php return '.var_export($config,true).';');}
au_config_save();require $root.'/lib/native_management.php';tenant_bind(1);$p=db();$p->setAttribute(PDO::ATTR_CASE,PDO::CASE_LOWER);
function au_agent(int $id):array{global$p;$q=$p->prepare('SELECT * FROM agents WHERE id=?');$q->execute([$id]);return$q->fetch();}
function au_page(string $page,array $env,array $body=[]):array|string{
    global$root;$proc=proc_open([PHP_BINARY,__DIR__.'/run_page.php',$root.'/public/'.$page,base64_encode(json_encode($env))],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    fwrite($pipes[0],json_encode($body));fclose($pipes[0]);$out=stream_get_contents($pipes[1]);fclose($pipes[1]);$err=stream_get_contents($pipes[2]);fclose($pipes[2]);$exit=proc_close($proc);
    if($exit!==0||$err!=='')throw new RuntimeException('Endpoint runtime error: '.$err);return json_decode($out,true)??$out;
}
function au_heartbeat(int $id,string $version,?array $caps=null):array{
    $body=['agent_version'=>$version];if($caps!==null)$body['capabilities']=$caps;
    $r=au_page('api/heartbeat.php',['method'=>'POST','auth'=>'synthetic-token-'.$id],$body);if(!is_array($r))throw new RuntimeException('Heartbeat not JSON');return$r;
}
function jrc_claim(string $token, $jobId): array {
    $r = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>$token, 'get'=>['job_id'=>$jobId]]);
    if (!is_array($r)) throw new RuntimeException('Claim not JSON: '.substr((string)$r, 0, 300));
    return $r;
}
function jrc_job(int $id): array { global $p; $q = $p->prepare('SELECT * FROM jobs WHERE id=?'); $q->execute([$id]); return $q->fetch(); }
function jrc_insert(int $agentId, string $type, string $payload, string $status, string $via, string $pickedSql): int {
    global $p;
    $p->prepare("INSERT INTO jobs(agent_id,job_type,payload,status,delivered_via,queued_at,picked_at,created_by) VALUES(?,?,?,?,?,NOW(),$pickedSql,?)")
      ->execute([$agentId, $type, $payload, $status, $via, $type === 'restart' ? 1 : null]);
    return (int)$p->lastInsertId();
}
$p->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\"]' WHERE id IN (1,16,20)");
$t1 = 'synthetic-token-1'; $t16 = 'synthetic-token-16'; $t20 = 'synthetic-token-20';

$p->exec("UPDATE agents SET os_name='Windows 11 Pro' WHERE tenant_id=1 AND id=1");
$p->exec("INSERT INTO inventory(agent_id,data_json,updated_at)
    SELECT id,JSON_OBJECT('system',JSON_OBJECT('os',os_name)),UTC_TIMESTAMP() FROM agents WHERE tenant_id=1 AND id=1");
$restart = jrc_insert(1, 'restart', '', 'running', 'realtime', 'NOW()');
$shell   = jrc_insert(1, 'powershell', 'Get-Service Spooler', 'running', 'realtime', 'NOW()');
$queued  = jrc_insert(1, 'powershell', 'Get-Date', 'queued', 'poll', 'NULL');
$polled  = jrc_insert(1, 'powershell', 'Get-Date', 'running', 'poll', 'NOW()');
$done    = jrc_insert(1, 'powershell', 'Get-Date', 'done', 'realtime', 'NOW()');
$late    = jrc_insert(1, 'powershell', 'Get-Date', 'running', 'realtime', 'NOW() - INTERVAL 301 SECOND');
$other   = jrc_insert(20, 'powershell', 'Get-Date', 'running', 'realtime', 'NOW()');
$before  = $p->query('SELECT id,status,delivered_via,picked_at,finished_at,output FROM jobs ORDER BY id')->fetchAll();

$deadline = static function (int $id) use ($p): int { $q = $p->prepare('SELECT UNIX_TIMESTAMP(picked_at) + 300 FROM jobs WHERE id=?'); $q->execute([$id]); return (int)$q->fetchColumn(); };

$r = jrc_claim($t1, (string)$restart);
au_check(($r['ok'] ?? null) === true && ($r['reason'] ?? null) === 'ok'
    && ($r['job'] ?? null) === ['id'=>$restart, 'job_type'=>'restart', 'payload'=>'', 'not_after'=>$deadline($restart)],
    'a realtime-dispatched job is handed out to its own agent with the portal type, payload and push-time deadline');
$r = jrc_claim($t1, (string)$shell);
au_check(($r['job']['payload'] ?? null) === 'Get-Service Spooler' && ($r['job']['job_type'] ?? null) === 'powershell'
    && $r['job']['not_after'] === $deadline($shell), 'a powershell job is handed out too (no cleanup stop in this fixture)');
au_check(jrc_claim($t1, (string)$restart)['reason'] === 'ok', 'the claim can be repeated: it changes nothing (the agent dedupes by job id)');

foreach ([[$t1, (string)$queued, 'a queued (polling) job'], [$t1, (string)$polled, 'a job the poller already claimed'],
          [$t1, (string)$done, 'a finished job'], [$t1, '999999', 'an unknown job id'],
          [$t16, (string)$restart, 'another agent of the same tenant'], [$t20, (string)$restart, 'an agent of another tenant'],
          [$t1, (string)$other, 'another tenant\'s job']] as [$token, $id, $what]) {
    $r = jrc_claim($token, $id);
    au_check(($r['ok'] ?? null) === true && array_key_exists('job', $r) && $r['job'] === null && $r['reason'] === 'not_claimable', "$what gets nothing");
}
$r = jrc_claim($t1, (string)$late);
au_check($r['job'] === null && $r['reason'] === 'expired', 'a job pushed more than 300 s ago gets nothing');
foreach (['abc', '-1', '5 OR 1=1', ''] as $bad) {
    $r = jrc_claim($t1, $bad);
    au_check($r['job'] === null && $r['reason'] === 'bad_id', 'a malformed job id is refused before any query: '.json_encode($bad));
}
$r = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>'not-a-real-token', 'get'=>['job_id'=>(string)$restart]]);
au_check(is_array($r) && empty($r['ok']) && !array_key_exists('job', $r), 'a bad bearer token gets no job');
$p->exec("UPDATE agents SET capabilities_json='[]' WHERE id=1");
au_check(jrc_claim($t1, (string)$restart)['reason'] === 'job_type_refused', 'an agent whose capability contract does not allow the type gets nothing');
$p->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\"]' WHERE id=1");
au_check($p->query('SELECT id,status,delivered_via,picked_at,finished_at,output FROM jobs ORDER BY id')->fetchAll() === $before,
    'after every claim above, no job row has changed');

/* ── the row lock: the claim waits for a transaction that holds the job row ── */
$holder = new PDO("mysql:host=$host;port=$port;dbname=$schema;charset=utf8mb4", $user, $pass, $opts);
$holder->beginTransaction();
$lock = $holder->prepare('SELECT id FROM jobs WHERE id=? FOR UPDATE'); $lock->execute([$restart]);
$child = proc_open([PHP_BINARY, __DIR__.'/run_page.php', $root.'/public/api/jobs.php',
    base64_encode(json_encode(['method'=>'GET', 'auth'=>$t1, 'get'=>['job_id'=>(string)$restart]]))],
    [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
fclose($pipes[0]);
usleep(2500000);
au_check(proc_get_status($child)['running'] === true, 'while another transaction holds the job row, the claim waits (it locks the row, it does not read around it)');
$holder->commit();
$out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]); proc_close($child);
$r = json_decode($out, true);
au_check($err === '' && is_array($r) && ($r['job']['id'] ?? null) === $restart && $r['reason'] === 'ok', 'and completes with the job once that transaction commits');

/* ── a claim that waited sees the committed state: a job requeued meanwhile is not handed out ── */
$holder->beginTransaction();
$holder->prepare('SELECT id FROM jobs WHERE id=? FOR UPDATE')->execute([$shell]);
$child = proc_open([PHP_BINARY, __DIR__.'/run_page.php', $root.'/public/api/jobs.php',
    base64_encode(json_encode(['method'=>'GET', 'auth'=>$t1, 'get'=>['job_id'=>(string)$shell]]))],
    [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
fclose($pipes[0]);
usleep(2500000);
$holder->prepare("UPDATE jobs SET status='queued', picked_at=NULL, delivered_via='poll' WHERE id=?")->execute([$shell]);
$holder->commit();
$out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]); proc_close($child);
$r = json_decode($out, true);
au_check($err === '' && is_array($r) && $r['job'] === null && $r['reason'] === 'not_claimable',
    'a job that was requeued to polling while the claim waited is not handed out');
require __DIR__ . '/script_runs_legacy_mysql_cases.php';

// An ordinary poll between rotation and the next heartbeat expires queued Linux work.
require_once $root . '/lib/rt_hello.php';
$linuxJob = jrc_insert(17, 'linux_operation', '{"schema":"milepost.native_job.v1","operation":"diagnostics","args":{},"timeout_seconds":30}', 'queued', 'poll', 'NULL');
$p->prepare("UPDATE agents SET agent_version='0.3.0', capabilities_json=? WHERE id=17")
    ->execute([mp_enroll_capabilities_json('0.3.0', 'linux')]);
$poll = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>'synthetic-token-17']);
$expired = jrc_job($linuxJob);
au_check(json_decode(au_agent(17)['capabilities_json'], true) === [MP_TOKEN_ROTATED_MARKER]
    && ($poll['ok'] ?? false) && $poll['job'] === null && $expired['status'] === 'expired'
    && $expired['output'] === 'Refused by the agent platform and capability contract.',
    'a marker-only Linux poll expires a queued linux_operation before delivery');
echo "Job realtime claim and script-run compatibility MySQL: $checks checks passed\n";
