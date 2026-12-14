<?php
/**
 * Realtime hello v2, the token-rotation marker and terminal key delivery, at the request level: the REAL
 * enroll.php and heartbeat.php run against a throwaway MySQL schema. Synthetic data only.
 *
 *   php portal/tests/rt_hello_mysql_test.php      (MILEPOST_TEST_DB_* as for the other MySQL tests)
 *
 * The fixture (schema, migrations, config, endpoint runner) is the one agent_update_policy_mysql_test.php
 * uses, so both exercise the same heartbeat. What matters here:
 *   - enroll.php records the marker for Windows 1.27.0+ and Linux 0.3.0+, replaces the token on a
 *     re-enrollment and audits it;
 *   - heartbeat.php never takes the marker from the agent, revokes it for an older version, sends the
 *     terminal key only to a rotated agent that can hold one and reports no (or a wrong) key id, stores
 *     terminal_v2 only with the current key id, always returns the integer agent_id, and tells a
 *     hello-v2 agent without the marker to rotate;
 *   - with no terminal.key_secret, no key is ever sent.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/require_nonroot_signer.php';
require_once __DIR__ . '/sql_file.php';
$host=(string)getenv('MILEPOST_TEST_DB_HOST');$user=(string)getenv('MILEPOST_TEST_DB_USER');
$pass=(string)getenv('MILEPOST_TEST_DB_PASS');$base=(string)getenv('MILEPOST_TEST_DB_NAME');
$port=(int)(getenv('MILEPOST_TEST_DB_PORT')?:3306);
if(!$host||!$user||getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES'||!preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D',$base))exit(2);
$schema=$base.'_rth_'.bin2hex(random_bytes(3));
$root=sys_get_temp_dir().'/mp-rth-'.bin2hex(random_bytes(6));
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
foreach(['enroll','heartbeat','agent_update','native_update']as$f)copy(__DIR__.'/../public/api/'.$f.'.php',$root.'/public/api/'.$f.'.php');
copy(__DIR__.'/../public/agent_update_policy.php',$root.'/public/agent_update_policy.php');
$ddl=[
"CREATE TABLE tenants(id INT UNSIGNED PRIMARY KEY,slug VARCHAR(40),status VARCHAR(20))",
"CREATE TABLE users(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,is_active TINYINT,role VARCHAR(20),username VARCHAR(40),full_name VARCHAR(40),suite_subject VARCHAR(64) NULL)",
"CREATE TABLE clients(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED NOT NULL,name VARCHAR(128),notes TEXT,UNIQUE KEY uq_clients_tenant_id(tenant_id,id))",
"CREATE TABLE enrollment_keys(id INT UNSIGNED PRIMARY KEY,client_id INT UNSIGNED,key_value CHAR(64),is_active TINYINT DEFAULT 1,expires_at DATETIME NULL,site VARCHAR(128) DEFAULT '',tags VARCHAR(255) DEFAULT '',name_prefix VARCHAR(32) DEFAULT '',use_count INT DEFAULT 0)",
"CREATE TABLE agents(id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED NOT NULL,client_id INT UNSIGNED,agent_uid CHAR(36) UNIQUE,auth_token_hash CHAR(64),hostname VARCHAR(128),display_name VARCHAR(128) DEFAULT '',site VARCHAR(128) DEFAULT '',tags VARCHAR(255) DEFAULT '',os_name VARCHAR(128),os_version VARCHAR(64) DEFAULT '',agent_version VARCHAR(32),target_version VARCHAR(32) NULL,capabilities_json JSON NULL,rustdesk_status_json JSON NULL,is_archived TINYINT DEFAULT 0,last_seen_at DATETIME,heartbeat_secs INT DEFAULT 60,last_user VARCHAR(128) DEFAULT '',public_ip VARCHAR(45) DEFAULT '',local_ip VARCHAR(45) DEFAULT '',rustdesk_id VARCHAR(32) DEFAULT '',rustdesk_pass VARCHAR(128) DEFAULT '',rustdesk_version VARCHAR(32) DEFAULT '',isolated TINYINT DEFAULT 0)",
"CREATE TABLE jobs(id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,agent_id INT UNSIGNED NOT NULL,created_by INT UNSIGNED NULL,job_type VARCHAR(32) NOT NULL DEFAULT 'powershell',payload MEDIUMTEXT NOT NULL,status VARCHAR(20) NOT NULL DEFAULT 'queued',exit_code INT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,queued_at DATETIME NULL,picked_at DATETIME NULL,finished_at DATETIME NULL,output MEDIUMTEXT NULL,delivered_via VARCHAR(20) NOT NULL DEFAULT 'poll',tool_action_id VARCHAR(100) NULL)",
"CREATE TABLE audit_log(id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,tenant_id INT UNSIGNED NULL,user_id INT UNSIGNED NULL,agent_id INT UNSIGNED NULL,action VARCHAR(64),detail TEXT,ip VARCHAR(45),created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
"CREATE TABLE inventory(agent_id INT UNSIGNED PRIMARY KEY,updated_at DATETIME)",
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
$termSeed=implode('-',['synthetic','terminal','seed','for','this','test','only','0002']);   // assembled: not a real value
$config=['db'=>['host'=>$host,'port'=>$port,'name'=>$schema,'user'=>$user,'pass'=>$pass,'charset'=>'utf8mb4'],
    'terminal'=>['key_secret'=>$termSeed],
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
require_once $root.'/lib/terminal_grant.php';
require_once $root.'/lib/rt_hello.php';
function rth_caps(int $id): array { $c = json_decode((string)(au_agent($id)['capabilities_json'] ?? ''), true); return is_array($c) ? $c : []; }
function rth_enroll(string $uid, string $version, string $os = 'Windows 11'): array {
    $r = au_page('api/enroll.php', ['method'=>'POST'], ['enrollment_key'=>str_repeat('a',64), 'agent_uid'=>$uid, 'hostname'=>'Synthetic '.$version,
        'os_name'=>$os, 'os_version'=>'test', 'agent_version'=>$version]);
    if (!is_array($r) || empty($r['ok']) || !is_string($r['token'] ?? null)) throw new RuntimeException('enroll did not return a token');
    return $r;
}
function rth_id(string $uid): int { global $p; $q = $p->prepare('SELECT id FROM agents WHERE agent_uid=?'); $q->execute([$uid]); return (int)$q->fetchColumn(); }
function rth_beat(string $token, array $body): array {
    $r = au_page('api/heartbeat.php', ['method'=>'POST', 'auth'=>$token], $body);
    if (!is_array($r)) throw new RuntimeException('Heartbeat not JSON');
    return $r;
}
function rth_audits(int $agentId, string $action): array {
    global $p; $q = $p->prepare('SELECT detail FROM audit_log WHERE agent_id=? AND action=? ORDER BY id'); $q->execute([$agentId, $action]);
    return $q->fetchAll(PDO::FETCH_COLUMN);
}
// Reuse only the disposable schema and real endpoint runners in the job hold suite.
if (defined('MP_KEY_CHANGE_JOB_HOLD_FIXTURE')) return;
$uidNew = '00000000-0000-4000-8000-000000000301'; $uidOld = '00000000-0000-4000-8000-000000000302';

/* ── enroll.php: the marker is written server-side, from the enrolling version only ── */
$new = rth_enroll($uidNew, '1.27.0'); $idNew = rth_id($uidNew);
au_check(rth_caps($idNew) === ['token_rotated_v2'], 'a first enrollment on 1.27.0 records the rotation marker');
$old = rth_enroll($uidOld, '1.26.24'); $idOld = rth_id($uidOld);
au_check(au_agent($idOld)['capabilities_json'] === null, 'a first enrollment on an older version records nothing');
au_check(rth_audits($idNew, 'enroll') === ['host=Synthetic 1.27.0'], 'a first enrollment keeps its plain audit row');

$hashBefore = au_agent(16)['auth_token_hash'];
$re = rth_enroll(au_agent(16)['agent_uid'], '1.27.0');
au_check(au_agent(16)['auth_token_hash'] === hash('sha256', $re['token']) && au_agent(16)['auth_token_hash'] !== $hashBefore,
    're-enrollment of an existing agent_uid replaces its token');
au_check(rth_caps(16) === ['token_rotated_v2', 'key_changed'], 'and records the rotation marker and hold for 1.27.0');
au_check(rth_audits(16, 'enroll_reattach') === ['host=Synthetic 1.27.0 version=1.27.0 rotated=yes'], 'and is audited with the version and the marker');
$stale = au_page('api/heartbeat.php', ['method'=>'POST','auth'=>'synthetic-token-16'], ['agent_version'=>'1.27.0']);
au_check(is_array($stale) && empty($stale['ok']) && !isset($stale['pending_jobs']), 'the token it had before the rotation no longer works');
$re4 = rth_enroll(au_agent(4)['agent_uid'], '1.26.24');
au_check(rth_caps(4) === ['key_changed'] && rth_audits(4, 'enroll_reattach') === ['host=Synthetic 1.26.24 version=1.26.24 rotated=no'],
    're-enrollment on an older version records only the hold and audits no rotation marker');

/* ── heartbeat.php: key delivery, the stored capability, agent_id, the rotate directive ── */
$key = mp_term_key_hex($termSeed, $idNew, hash('sha256', $new['token']));
$kid = mp_term_key_id($key);
au_check($key !== '' && $kid !== '', 'fixture: this agent has a terminal key under the test secret');
$r = rth_beat($new['token'], ['agent_version'=>'1.27.0', 'capabilities'=>['terminal','terminal_v2_capable']]);
au_check(($r['terminal_key'] ?? null) === $key, 'a rotated agent that can hold a key and reports no key id is sent its key');
au_check(($r['agent_id'] ?? null) === $idNew, 'the heartbeat response carries the integer agent id');
au_check(!isset($r['rotate_token']), 'a rotated agent is not told to rotate');
$stored = rth_caps($idNew);
au_check(in_array('token_rotated_v2', $stored, true) && in_array('terminal', $stored, true)
    && !in_array('terminal_v2', $stored, true) && !in_array('terminal_v2_capable', $stored, true),
    'until it reports the key id, nothing v2 is stored, and the marker stays');
$r = rth_beat($new['token'], ['agent_version'=>'1.27.0', 'terminal_key_id'=>$kid, 'capabilities'=>['terminal','terminal_v2_capable','terminal_v2']]);
au_check(!isset($r['terminal_key']), 'with the right key id the key is not sent again');
au_check(in_array('terminal_v2', rth_caps($idNew), true) && in_array('token_rotated_v2', rth_caps($idNew), true), 'and terminal_v2 is stored with the marker');
$r = rth_beat($new['token'], ['agent_version'=>'1.27.0', 'terminal_key_id'=>str_repeat('0',16), 'capabilities'=>['terminal','terminal_v2_capable','terminal_v2']]);
au_check(($r['terminal_key'] ?? null) === $key && !in_array('terminal_v2', rth_caps($idNew), true), 'a wrong key id strips terminal_v2 and resends the key');

$r = rth_beat($old['token'], ['agent_version'=>'1.27.0', 'capabilities'=>['terminal','terminal_v2_capable','terminal_v2','token_rotated_v2']]);
au_check(!isset($r['terminal_key']), 'an agent without the marker is never sent a key, whatever it claims');
au_check(!in_array('token_rotated_v2', rth_caps($idOld), true) && !in_array('terminal_v2', rth_caps($idOld), true)
    && !in_array('terminal_v2_capable', rth_caps($idOld), true), 'and its claim of the marker, terminal_v2 and terminal_v2_capable is not stored');
au_check(($r['rotate_token'] ?? null) === true && ($r['agent_id'] ?? null) === $idOld, 'a hello-v2 agent without the marker is told to rotate');

$r = au_heartbeat(1, '1.24.0');
au_check(!isset($r['rotate_token']) && !isset($r['terminal_key']) && ($r['agent_id'] ?? null) === 1, 'an older agent is told nothing new, and still gets its id');

/* ── heartbeat.php: an older version revokes the marker ── */
$r = rth_beat($re['token'], ['agent_version'=>'1.26.24']);
au_check(!in_array('token_rotated_v2', rth_caps(16), true), 'a heartbeat from a version below 1.27.0 revokes the stored marker, even with no capability list');
au_check(au_agent(16)['capabilities_json'] === null, 'the same downgrade releases the hold after removing the rotation marker');
au_check(rth_audits(16, 'token_rotation_revoked') === ['reason=older_version'], 'and the revocation is audited once');
au_check(!isset($r['terminal_key']) && !isset($r['rotate_token']), 'the older build is sent no key and no rotate directive');
rth_beat($re['token'], ['agent_version'=>'1.26.24']);
au_check(rth_audits(16, 'token_rotation_revoked') === ['reason=older_version'], 'a second heartbeat does not audit it again');
$r = rth_beat($re['token'], ['agent_version'=>'1.27.0', 'capabilities'=>['terminal','terminal_v2_capable']]);
au_check(($r['rotate_token'] ?? null) === true && !isset($r['terminal_key']), 'back on 1.27.0 it must rotate again before it can be sent a key');

/* ── a heartbeat with no version, or a pre-release one, drops the marker ── */
$uidPre = '00000000-0000-4000-8000-000000000303';
$pre = rth_enroll($uidPre, '1.27.0'); $idPre = rth_id($uidPre);
au_check(rth_caps($idPre) === ['token_rotated_v2'], 'fixture: a rotated agent');
rth_beat($pre['token'], ['agent_version'=>'1.27.0-beta', 'capabilities'=>['terminal','terminal_v2_capable']]);
au_check(!in_array('token_rotated_v2', rth_caps($idPre), true) && rth_audits($idPre, 'token_rotation_revoked') === ['reason=version_unknown'],
    'a pre-release version tag drops the marker and is audited');

$uidUnknown = '00000000-0000-4000-8000-000000000311';
$unknown = rth_enroll($uidUnknown, '1.27.0');
$idUnknown = rth_id($uidUnknown);
au_check(rth_caps($idUnknown) === ['token_rotated_v2'], 'the unrecognized-platform case starts with a stored marker');
$p->prepare('UPDATE agents SET os_name=? WHERE id=?')->execute(['Unclassified device', $idUnknown]);
$unknownReport = ['agent_version'=>'1.27.0', 'capabilities'=>['token_rotated_v2', 'terminal_v2_capable', 'linux_terminal_key']];
$r = rth_beat($unknown['token'], $unknownReport);
au_check(($r['ok'] ?? false) && !isset($r['terminal_key']) && !isset($r['rotate_token'])
    && !in_array('token_rotated_v2', rth_caps($idUnknown), true), 'an unrecognized os_name cannot keep the marker or receive a terminal key');
rth_beat($unknown['token'], $unknownReport);
au_check(rth_audits($idUnknown, 'token_rotation_revoked') === ['reason=platform_unknown'],
    'the stored unrecognized platform is audited once even when the reported version is current');

/* ── the data-folder report is recorded once a day ── */
rth_beat($new['token'], ['agent_version'=>'1.27.0', 'data_acl'=>'failed']);
rth_beat($new['token'], ['agent_version'=>'1.27.0', 'data_acl'=>'failed']);
au_check(rth_audits($idNew, 'data_folder_lock_failed') === ['reported=heartbeat'], 'a data-folder lock failure is recorded once, not on every heartbeat');
rth_beat($old['token'], ['agent_version'=>'1.27.0', 'data_acl'=>'ok']);
au_check(rth_audits($idOld, 'data_folder_lock_failed') === [], 'a healthy report records nothing');

/* ── the marker is decided again under the row lock ── */
$uidRace = '00000000-0000-4000-8000-000000000304';
$race = rth_enroll($uidRace, '1.27.0'); $idRace = rth_id($uidRace);
$raceKey = mp_term_key_hex($termSeed, $idRace, hash('sha256', $race['token']));
$holder = new PDO("mysql:host=$host;port=$port;dbname=$schema;charset=utf8mb4", $user, $pass, $opts);
$holder->beginTransaction();
$holder->prepare('SELECT id FROM agents WHERE id=? FOR UPDATE')->execute([$idRace]);
$child = proc_open([PHP_BINARY, __DIR__.'/run_page.php', $root.'/public/api/heartbeat.php', base64_encode(json_encode(['method'=>'POST', 'auth'=>$race['token']]))],
    [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
fwrite($pipes[0], json_encode(['agent_version'=>'1.27.0', 'capabilities'=>['terminal','terminal_v2_capable','terminal_v2'], 'terminal_key_id'=>mp_term_key_id($raceKey)]));
fclose($pipes[0]);
// Proof, not a sleep: wait until MySQL itself shows the heartbeat's connection sitting on its locked
// owner read (the SELECT ... FOR UPDATE on this agent's row, which this test is holding). By then
// the heartbeat has already made its first decision from the row as it was, marker present. The
// child connects as the same database user, so its thread is visible here.
$rthWaiting = static function () use ($holder): bool {
    foreach ($holder->query('SHOW FULL PROCESSLIST')->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $row = array_change_key_case($row, CASE_LOWER);
        $info = preg_replace('/\s+/', ' ', (string)($row['info'] ?? ''));
        if (str_contains($info, 'SELECT id, rustdesk_pass, capabilities_json FROM agents') && str_contains($info, 'FOR UPDATE')) return true;
    }
    return false;
};
$sawWaiting = false;
for ($deadline = microtime(true) + 40; microtime(true) < $deadline; usleep(100000)) {
    if ($rthWaiting()) { $sawWaiting = true; break; }
    if (!proc_get_status($child)['running']) break;   // it finished without ever waiting: the check below fails
}
au_check($sawWaiting, 'the heartbeat reached its locked read and was waiting on the row lock held here');
usleep(300000);
au_check($rthWaiting() && proc_get_status($child)['running'], 'and it is still waiting there: it cannot get past the lock');
$holder->prepare("UPDATE agents SET capabilities_json='[\"terminal\"]' WHERE id=?")->execute([$idRace]);   // what a raw-token hello's revocation writes
au_check(proc_get_status($child)['running'] && in_array('token_rotated_v2', rth_caps($idRace), true),
    'the revocation is written but not committed yet: the heartbeat is still held, and the committed row still carries the marker');
$holder->commit();
$out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]); proc_close($child);
$r = json_decode($out, true);
au_check($err === '' && is_array($r) && !empty($r['ok']), 'a heartbeat that waited behind a revocation still completes');
au_check(!$rthWaiting(), 'and nothing is left waiting on the lock');
au_check(!in_array('token_rotated_v2', rth_caps($idRace), true) && !in_array('terminal_v2', rth_caps($idRace), true)
    && !in_array('terminal_v2_capable', rth_caps($idRace), true) && in_array('terminal', rth_caps($idRace), true),
    'a heartbeat racing a revocation cannot put the marker (or a v2 capability) back');
au_check(!isset($r['terminal_key']) && ($r['rotate_token'] ?? null) === true, 'and it is sent no key and is told to rotate');

// The old heartbeat has already authenticated when the replacement key wins the agent lock.
$holder->beginTransaction();
$holder->prepare('SELECT id FROM agents WHERE id=? FOR UPDATE')->execute([$idRace]);
$child = proc_open([PHP_BINARY, __DIR__.'/run_page.php', $root.'/public/api/heartbeat.php',
    base64_encode(json_encode(['method'=>'POST', 'auth'=>$race['token']]))],
    [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
fwrite($pipes[0], json_encode(['agent_version'=>'1.27.0', 'capabilities'=>['powershell_jobs']]));
fclose($pipes[0]);
for ($deadline = microtime(true) + 40; microtime(true) < $deadline; usleep(100000)) {
    if ($rthWaiting() || !proc_get_status($child)['running']) break;
}
au_check($rthWaiting(), 'old heartbeat is waiting for the locked ownership check');
$holder->prepare('UPDATE agents SET auth_token_hash=?, capabilities_json=? WHERE id=?')
    ->execute([hash('sha256', 'synthetic-replacement'), '["token_rotated_v2","key_changed"]', $idRace]);
$holder->commit();
$out = stream_get_contents($pipes[1]); fclose($pipes[1]);
$err = stream_get_contents($pipes[2]); fclose($pipes[2]); proc_close($child);
au_check($err === '' && json_decode($out, true, 16, JSON_THROW_ON_ERROR) === ['ok'=>false, 'error'=>'Not accepted']
    && rth_caps($idRace) === ['token_rotated_v2', 'key_changed'], 'a stale heartbeat cannot clear the replacement key hold');

/* ── a rotation the portal refuses: recorded on the computer, not counted against the address ── */
$goodKey = str_repeat('a', 64); $deadKey = str_repeat('b', 64);
$rthEnrollAs = static function (?string $token, string $uid, string $key): array {
    $r = au_page('api/enroll.php', $token === null ? ['method'=>'POST'] : ['method'=>'POST', 'auth'=>$token],
        ['enrollment_key'=>$key, 'agent_uid'=>$uid, 'hostname'=>'Synthetic rotation', 'os_name'=>'Windows 11', 'os_version'=>'test', 'agent_version'=>'1.27.0']);
    if (!is_array($r)) throw new RuntimeException('enroll did not answer JSON');
    return $r;
};
$rthRejected = static fn(): int => (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='enroll' AND detail LIKE 'rejected%'")->fetchColumn();
$rthOwes = static function (int $id) use ($p): void { $p->prepare("UPDATE agents SET capabilities_json='[\"terminal\"]' WHERE id=?")->execute([$id]); };
$uidStuck = '00000000-0000-4000-8000-000000000305';
$stuck = rth_enroll($uidStuck, '1.27.0'); $idStuck = rth_id($uidStuck); $rthOwes($idStuck);
au_check((rth_beat($stuck['token'], ['agent_version'=>'1.27.0'])['rotate_token'] ?? null) === true, 'fixture: a computer without the marker is asked to rotate');
$rejectedBefore = $rthRejected();
$r = $rthEnrollAs($stuck['token'], $uidStuck, $deadKey);
au_check(empty($r['ok']) && !isset($r['token']), 'a rotation with a key the portal does not accept is refused');
au_check(rth_audits($idStuck, 'token_rotation_refused') === ['reason=bad_key'], 'the refusal is recorded on that computer, with its reason');
au_check($rthRejected() === $rejectedBefore, 'and it is not counted as a failed enrollment from this address');
au_check((rth_beat($stuck['token'], ['agent_version'=>'1.27.0'])['rotate_token'] ?? null) === true,
    'the heartbeat keeps asking a computer it has just refused: a refusal on record never silences the request');

// Without the computer's own token the same request is an ordinary enrollment: counted as before.
$r = $rthEnrollAs($new['token'], $uidStuck, $deadKey);
au_check(empty($r['ok']) && $rthRejected() === $rejectedBefore + 1 && count(rth_audits($idStuck, 'token_rotation_refused')) === 1,
    'another computer\'s token is not proof: the refusal is counted against the address, not recorded on the computer');
$r = $rthEnrollAs(null, $uidStuck, $deadKey);
au_check(empty($r['ok']) && $rthRejected() === $rejectedBefore + 2 && count(rth_audits($idStuck, 'token_rotation_refused')) === 1,
    'and so is a request with no token at all');

// A proven rotation with a good key works as before.
$r = $rthEnrollAs($stuck['token'], $uidStuck, $goodKey);
au_check(!empty($r['ok']) && is_string($r['token'] ?? null) && $r['token'] !== $stuck['token'] && in_array('token_rotated_v2', rth_caps($idStuck), true),
    'a rotation with a usable key succeeds and records the marker');
au_check(!isset(rth_beat($r['token'], ['agent_version'=>'1.27.0'])['rotate_token']), 'after which it is not asked again');

// A computer that keeps asking anyway is slowed down on its own account, and nobody else is.
$uidLoud = '00000000-0000-4000-8000-000000000306';
$loud = rth_enroll($uidLoud, '1.27.0'); $idLoud = rth_id($uidLoud); $rthOwes($idLoud);
for ($i = 0; $i < 6; $i++) $rthEnrollAs($loud['token'], $uidLoud, $deadKey);
au_check(count(rth_audits($idLoud, 'token_rotation_refused')) === 6, 'six refused rotations in ten minutes are each recorded');
$r = $rthEnrollAs($loud['token'], $uidLoud, $deadKey);
au_check(empty($r['ok']) && ($r['error'] ?? '') === 'Too many attempts' && count(rth_audits($idLoud, 'token_rotation_refused')) === 6,
    'the seventh refusal is answered "too many attempts" and adds no row');
$r = $rthEnrollAs($loud['token'], $uidLoud, $deadKey);
au_check(($r['error'] ?? '') === 'Too many attempts' && count(rth_audits($idLoud, 'token_rotation_refused')) === 6, 'and so is the eighth');
au_check($rthRejected() === $rejectedBefore + 2, 'none of this counted against the address');
// Someone holding a leaked token can fill that window with bad-key requests. It must not stop the
// real computer: a request whose key is accepted is never held back, burst or no burst.
$r = $rthEnrollAs($loud['token'], $uidLoud, $goodKey);
au_check(!empty($r['ok']) && is_string($r['token'] ?? null) && $r['token'] !== $loud['token'] && in_array('token_rotated_v2', rth_caps($idLoud), true),
    'a rotation with a good key gets through in the middle of a burst of refused ones');
au_check(count(rth_audits($idLoud, 'token_rotation_refused')) === 6, 'and it records no refusal');
$r = $rthEnrollAs($loud['token'], $uidLoud, $deadKey);
au_check(empty($r['ok']) && count(rth_audits($idLoud, 'token_rotation_refused')) === 6 && $rthRejected() === $rejectedBefore + 3,
    'the token it replaced is no longer proof: a later request with it is an ordinary, counted refusal');
$uidFresh = '00000000-0000-4000-8000-000000000307';
au_check(!empty(rth_enroll($uidFresh, '1.27.0')['ok']), 'so a new computer at the same address still enrolls');

// Linux enrollment, HTTPS-only key delivery, local withdrawal and loss of the rotation marker.
$linuxUid = '00000000-0000-4000-8000-000000000390';
$oldLinux = rth_enroll($linuxUid, '0.2.9', 'Linux');
$linuxId = rth_id($linuxUid);
$linuxCaps = ['linux_realtime_ws', 'linux_terminal_key', 'linux_terminal'];
$linuxBeat = ['agent_version'=>'0.3.0', 'capabilities'=>$linuxCaps];
$r = rth_beat($oldLinux['token'], $linuxBeat);
au_check(!empty($r['rotate_token']) && !isset($r['terminal_key']) && !in_array('linux_terminal', rth_caps($linuxId), true), 'an upgraded Linux agent must rotate before getting a key');
$linux = rth_enroll($linuxUid, '0.3.0', 'Linux');
$linuxToken = $linux['token'];
$linuxKey = mp_term_key_hex($termSeed, $linuxId, hash('sha256', $linuxToken));
$linuxKid = mp_term_key_id($linuxKey);
au_check($linuxToken !== $oldLinux['token'] && rth_caps($linuxId) === ['token_rotated_v2', 'key_changed'], 'Linux re-enrollment retires the old bearer and records the marker and hold');
$r = rth_beat($linuxToken, ['capabilities'=>['terminal_v2_capable','terminal_v2']] + $linuxBeat);
au_check(!isset($r['terminal_key']), 'Windows capability names cannot obtain a Linux terminal key');
$r = rth_beat($linuxToken, $linuxBeat);
au_check(($r['terminal_key'] ?? null) === $linuxKey && !in_array('linux_terminal', rth_caps($linuxId), true), 'the first Linux handshake sends a key and withholds readiness');
$r = rth_beat($linuxToken, ['terminal_key_id'=>$linuxKid] + $linuxBeat);
au_check(!isset($r['terminal_key']) && in_array('linux_terminal', rth_caps($linuxId), true), 'a Linux heartbeat with the current key ID can advertise its terminal');
$r = rth_beat($linuxToken, ['terminal_key_id'=>'wrong', 'capabilities'=>[...$linuxCaps, MP_LINUX_TERM_KEY_RECEIPT.$linuxKid]] + $linuxBeat);
au_check(($r['terminal_key'] ?? null) === $linuxKey && !in_array('linux_terminal', rth_caps($linuxId), true)
    && !in_array(MP_LINUX_TERM_KEY_RECEIPT.$linuxKid, rth_caps($linuxId), true), 'a stale Linux key ID withdraws readiness even with a caller-supplied receipt');
rth_beat($linuxToken, ['terminal_key_id'=>$linuxKid] + $linuxBeat);
rth_beat($linuxToken, ['agent_version'=>'0.3.0']);
au_check(!in_array('linux_terminal', rth_caps($linuxId), true) && in_array('token_rotated_v2', rth_caps($linuxId), true), 'a missing Linux capability report withdraws the shell while retaining rotation');
rth_beat($linuxToken, ['terminal_key_id'=>$linuxKid, 'capabilities'=>['linux_realtime_ws','linux_terminal_key']] + $linuxBeat);
au_check(!in_array('linux_terminal', rth_caps($linuxId), true), 'an agent with the policy off can hold a key without advertising a shell');
rth_beat($linuxToken, ['terminal_key_id'=>$linuxKid] + $linuxBeat);

/* ── no terminal.key_secret: no key, ever ── */
unset($config['terminal']); au_config_save();
$r = rth_beat($new['token'], ['agent_version'=>'1.27.0', 'capabilities'=>['terminal','terminal_v2_capable','terminal_v2'], 'terminal_key_id'=>$kid]);
au_check(!isset($r['terminal_key']) && !in_array('terminal_v2', rth_caps($idNew), true) && in_array('token_rotated_v2', rth_caps($idNew), true),
    'with no key secret configured, no key is sent and terminal_v2 is not stored');
require __DIR__ . '/linux_terminal_mysql_cases.php';
echo "RT hello MySQL: $checks checks passed\n";
