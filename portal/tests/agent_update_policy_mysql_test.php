<?php
/** Executed policy, migration, native admission and real enroll/heartbeat tests. Synthetic DB only. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/sql_file.php';
$host=(string)getenv('MILEPOST_TEST_DB_HOST');$user=(string)getenv('MILEPOST_TEST_DB_USER');
$pass=(string)getenv('MILEPOST_TEST_DB_PASS');$base=(string)getenv('MILEPOST_TEST_DB_NAME');
$port=(int)(getenv('MILEPOST_TEST_DB_PORT')?:3306);
if(!$host||!$user||getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES'||!preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D',$base))exit(2);
$schema=$base.'_aup_'.bin2hex(random_bytes(3));
$root=sys_get_temp_dir().DIRECTORY_SEPARATOR.'mp-aup-'.bin2hex(random_bytes(6));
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
au_check(isset(au_heartbeat(1,'1.24.0')['update']),'actual heartbeat offers automatic default to legacy Windows without target');
au_check(!isset(au_heartbeat(4,'1.26.4')['update']),'private newer Windows never downgraded');
agent_update_change($p,16,7,'0','hold','Wait for administrator');
$p->exec("UPDATE agents SET target_version='1.25.2' WHERE id=16");
au_check(!isset(au_heartbeat(16,'1.24.0')['update']),'explicit release selection cannot bypass hold');
au_check(!isset(au_heartbeat(16,'1.25.2')['update'])&&au_agent(16)['target_version']===''&&(int)au_agent(16)['update_held']===1,'flag consumption preserves hold');
$config['agent_update']['target_version']='1.25.3';au_config_save();
au_check(!isset(au_heartbeat(16,'1.25.2')['update']),'new process and published release preserve hold');
au_check(au_refuses(fn()=>agent_update_change($p,16,7,'0','resume')),'stale revision cannot resume a newer hold');
au_check(au_refuses(fn()=>agent_update_change($p,16,8,'1','resume')),'technician cannot change hold');
au_check(au_refuses(fn()=>agent_update_change($p,16,10,'1','resume')),'inactive administrator cannot change hold');
au_check(au_refuses(fn()=>agent_update_change($p,20,7,'0','hold')),'foreign tenant cannot change hold');
agent_update_change($p,16,7,'1','resume');
au_check(isset(au_heartbeat(16,'1.25.2')['update']),'resume follows latest published release on reconnect');
au_page('agent_update_policy.php',['method'=>'POST','session'=>['uid'=>7,'csrf'=>'expected'],'post'=>['agent_id'=>16,'revision'=>'2','action'=>'hold','csrf'=>'wrong']]);
au_check((int)au_agent(16)['update_held']===0,'actual policy endpoint refuses invalid CSRF');
au_page('agent_update_policy.php',['method'=>'POST','session'=>['uid'=>7,'csrf'=>'expected'],'post'=>['agent_id'=>16,'revision'=>'2','action'=>'hold','csrf'=>'expected','reason'=>'Maintenance']]);
au_check((int)au_agent(16)['update_held']===1,'actual policy endpoint saves authorized hold');
au_check(!isset(au_page('api/heartbeat.php',['method'=>'POST','auth'=>'invalid'],['agent_version'=>'1.0.0'])['update']),'invalid bearer cannot receive directive');
au_check(!isset(au_page('api/agent_update.php',['method'=>'GET','auth'=>'synthetic-token-16'])['sha256']),'held download refused');
$new=au_page('api/enroll.php',['method'=>'POST'],['enrollment_key'=>str_repeat('a',64),'agent_uid'=>'00000000-0000-4000-8000-000000000099','hostname'=>'New synthetic','os_name'=>'Windows 11','os_version'=>'test','agent_version'=>'1.24.0']);
au_check(is_array($new)&&isset($new['update']),'actual new enrollment follows automatic default');
$reenroll=au_page('api/enroll.php',['method'=>'POST'],['enrollment_key'=>str_repeat('a',64),'agent_uid'=>au_agent(16)['agent_uid'],'hostname'=>'Synthetic-16','os_name'=>'Windows 11','os_version'=>'test','agent_version'=>'1.24.0']);
au_check(is_array($reenroll)&&!isset($reenroll['update'])&&(int)au_agent(16)['update_held']===1,'reattachment preserves hold and returns no update');
$p->exec("INSERT INTO jobs(agent_id,job_type,payload,status,picked_at) VALUES(1,'cmd','synthetic unresolved','running',NOW())");
au_check(!isset(au_heartbeat(1,'1.24.0')['update']),'running job defers update without clearing job');
au_check((int)$p->query("SELECT COUNT(*) FROM jobs WHERE agent_id=1 AND status='running'")->fetchColumn()===1,'busy job remains untouched');
$caps=['native_jobs_linux','native_update_linux'];
au_heartbeat(17,'0.2.4',$caps);
$receipt=$p->query('SELECT * FROM agent_auto_updates WHERE agent_id=17')->fetch();
au_check(is_array($receipt)&&$receipt['job_id']!==null,'native capable heartbeat admits automatic upgrade');
$jobId=(int)$receipt['job_id'];
au_heartbeat(17,'0.2.4',$caps);au_heartbeat(17,'0.2.4',$caps);
au_check((int)$p->query('SELECT COUNT(*) FROM agent_auto_updates WHERE agent_id=17')->fetchColumn()===1&&(int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=17')->fetchColumn()===1,'repeated heartbeat creates one receipt and one job');
au_heartbeat(9,'0.2.4',[]);
au_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=9')->fetchColumn()===0,'old Mac requires bootstrap and receives no job');
$config['native_agent_management']['releases']['linux']['amd64']['version']='0.4.0';$config['native_agent_management']['releases']['linux']['amd64']['package_version']='0.4.0-1';au_config_save();
au_heartbeat(17,'0.2.4',$caps);
$rows=$p->query('SELECT * FROM agent_auto_updates WHERE agent_id=17 ORDER BY id')->fetchAll();
au_check(count($rows)===2&&$rows[0]['target_version']==='0.3.0'&&$rows[0]['superseded_at']!==null&&(int)$rows[0]['superseded_job_id']===$jobId&&$rows[1]['target_version']==='0.4.0'&&(int)$rows[1]['job_id']===$jobId,'offline unclaimed job advances with immutable superseded release lineage');
// Reload runtime config for direct guard calls; endpoints already reload it every request.
$CONFIG=$config;
$job=$p->query('SELECT * FROM jobs WHERE id='.$jobId)->fetch();
$p->beginTransaction();au_check(mp_native_claim_allowed($p,au_agent(17),$job),'current automatic receipt permits native claim');$p->rollBack();
agent_update_change($p,17,7,'0','hold');
$p->beginTransaction();au_check(native_update_claim_deferred($p,au_agent(17),$job),'hold defers unclaimed native work without expiring it');$p->rollBack();
$p->beginTransaction();au_check(!native_update_claim_deferred($p,au_agent(17),['job_type'=>'linux_operation','payload'=>'{"operation":"diagnostics"}']),'held upgrade does not defer diagnostics');$p->rollBack();
agent_update_change($p,17,7,'1','resume');
$p->exec("UPDATE jobs SET status='running',picked_at=NOW() WHERE id=$jobId");
$manifest=mp_native_release_manifest($config['native_agent_management']['releases']['linux']['amd64'],'linux','amd64',time());
au_check(native_update_download_allowed($p,au_agent(17),$manifest),'running exact automatic release may fetch signed artifact');
$signed=au_page('api/native_update.php',['method'=>'GET','auth'=>'synthetic-token-17','get'=>['arch'=>'amd64']]);
au_check(is_array($signed)&&sodium_crypto_sign_verify_detached(base64_decode($signed['signature_b64']),base64_decode($signed['manifest_b64']),sodium_crypto_sign_publickey($keys)),'actual native endpoint signs the release under the configured trust key');
$served=au_page('api/native_update.php',['method'=>'GET','auth'=>'synthetic-token-17','get'=>['arch'=>'amd64','artifact'=>'1','version'=>'0.4.0']]);
au_check($served===$bytes,'actual native artifact endpoint serves exact pinned bytes');
agent_update_change($p,17,7,'2','hold');
au_check(!native_update_download_allowed($p,au_agent(17),$manifest),'new hold blocks download after claim');
au_check(mp_native_result($p,au_agent(17),$jobId,'error',1,'Synthetic refused download')===true,'in-flight result remains accepted while held');
agent_update_change($p,17,7,'3','resume');au_heartbeat(17,'0.2.4',$caps);
au_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=17')->fetchColumn()===1,'failed automatic job is not replayed after resume');
// Tampered publication and audit failure cannot leave orphan jobs or receipts.
$config['native_agent_management']['releases']['linux']['amd64']['version']='0.5.0';
$config['native_agent_management']['releases']['linux']['amd64']['package_version']='0.5.0-1';au_config_save();$CONFIG=$config;
file_put_contents($root.'/installers/native.pkg',str_repeat('x',strlen($bytes)));native_auto_update_admit($p,au_agent(17));
au_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=17')->fetchColumn()===1,'untrusted native artifact creates no work');
file_put_contents($root.'/installers/native.pkg',$bytes);
$p->exec("CREATE TRIGGER aup_admission_refuse BEFORE INSERT ON audit_log FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic audit unavailable'");
native_auto_update_admit($p,au_agent(17));
au_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=17')->fetchColumn()===1&&(int)$p->query('SELECT COUNT(*) FROM agent_auto_updates WHERE agent_id=17')->fetchColumn()===2,'failed admission audit rolls back both job and receipt');$p->exec('DROP TRIGGER aup_admission_refuse');

// Independent PHP processes contend on real MySQL locks, not a mock PDO.
file_put_contents($root.'/admit.php', '<?php require __DIR__."/lib/native_management.php"; tenant_bind(1); $p=db(); $q=$p->prepare("SELECT * FROM agents WHERE tenant_id=1 AND id=?"); $q->execute([(int)$argv[1]]); native_auto_update_admit($p,$q->fetch()); echo "admitted-or-deferred";');
function au_spawn_admission(int $id):array{global$root;$proc=proc_open([PHP_BINARY,$root.'/admit.php',(string)$id],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);fclose($pipes[0]);return[$proc,$pipes];}
function au_finish_admission(array $child):void{[$proc,$pipes]=$child;$out=stream_get_contents($pipes[1]);fclose($pipes[1]);$err=stream_get_contents($pipes[2]);fclose($pipes[2]);$code=proc_close($proc);if($code!==0||$err!==''||$out!=='admitted-or-deferred')throw new RuntimeException('Concurrent admission process failed: '.$err);}
$p->exec("UPDATE agents SET agent_version='0.5.0',capabilities_json='[\"native_jobs_macos\",\"native_update_macos\"]' WHERE id=9");
$one=au_spawn_admission(9);$two=au_spawn_admission(9);au_finish_admission($one);au_finish_admission($two);
au_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=9')->fetchColumn()===1&&(int)$p->query('SELECT COUNT(*) FROM agent_auto_updates WHERE agent_id=9')->fetchColumn()===1,'concurrent Mac admission creates exactly one atomic job and receipt');
$macReceipt=$p->query('SELECT * FROM agent_auto_updates WHERE agent_id=9')->fetch();$macJob=(int)$macReceipt['job_id'];
$config['native_agent_management']['releases']['macos']['arm64']['version']='0.5.2';au_config_save();$CONFIG=$config;
$p->beginTransaction();$p->query('SELECT status FROM tenants WHERE id=1 FOR UPDATE');$p->query('SELECT id FROM agents WHERE id=9 AND tenant_id=1 FOR UPDATE');$p->query('SELECT id FROM jobs WHERE id='.$macJob.' FOR UPDATE');
$racing=au_spawn_admission(9);$p->exec("UPDATE jobs SET status='running',picked_at=NOW() WHERE id=$macJob");$p->commit();au_finish_admission($racing);
au_check((int)$p->query('SELECT COUNT(*) FROM agent_auto_updates WHERE agent_id=9')->fetchColumn()===1&&$p->query('SELECT target_version FROM agent_auto_updates WHERE agent_id=9')->fetchColumn()==='0.5.1','claim winning retarget race preserves the original release and running job');
$p->beginTransaction();$p->query('SELECT status FROM tenants WHERE id=1 FOR UPDATE');$p->query('SELECT id FROM agents WHERE id=17 AND tenant_id=1 FOR UPDATE');
$racing=au_spawn_admission(17);agent_update_change($p,17,7,'4','hold','Concurrent hold');$p->commit();au_finish_admission($racing);
au_check((int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=17')->fetchColumn()===1,'hold winning admission race creates no new work');
agent_update_change($p,17,7,'5','resume');
// An existing operator-owned request is never superseded by automatic admission.
$manual=mp_native_request($p,17,7,str_repeat('d',32),['schema'=>'milepost.native_job.v1','operation'=>'agent_update','args'=>[]],'RUN 17');
$manualBefore=$p->query('SELECT * FROM native_job_requests WHERE job_id='.$manual)->fetch();native_auto_update_admit($p,au_agent(17));
au_check($p->query('SELECT * FROM native_job_requests WHERE job_id='.$manual)->fetch()===$manualBefore&&(int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=17')->fetchColumn()===2,'manual update authority remains unchanged and blocks duplicate automatic admission');

require_once dirname(__DIR__,2).'/tools/deploy/seed_agent_update_hold.php';
$beforeTarget=au_agent(16)['target_version'];$beforeJobs=(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
au_check(aup_seed_hold($p,1,16,'Synthetic-16','3','Intentional exception',true)['changed']===false,'seed preserves an existing deliberate hold');
au_check(au_refuses(fn()=>aup_seed_hold($p,1,1,'Wrong identity','0','Intentional exception',true)),'seed rejects a mismatched device identity');
au_check(au_agent(16)['target_version']===$beforeTarget&&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$beforeJobs,'seed does not mutate target selections or jobs');
// Audit failure must roll back the policy mutation.
$p->exec("CREATE TRIGGER aup_audit_refuse BEFORE INSERT ON audit_log FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic audit unavailable'");
au_check(au_refuses(fn()=>agent_update_change($p,1,7,'0','hold'))&&(int)au_agent(1)['update_held']===0,'audit failure rolls back hold');$p->exec('DROP TRIGGER aup_audit_refuse');
// Missing update migration closes update eligibility while heartbeat is still available.
$p->exec('ALTER TABLE agents RENAME COLUMN update_held TO update_held_missing');
$r=au_heartbeat(4,'1.20.0');au_check(($r['ok']??false)&&!isset($r['update']),'missing policy storage affects updates only');
$p->exec('ALTER TABLE agents RENAME COLUMN update_held_missing TO update_held');

// Mac 0.6.0 managed unattended credential through the actual heartbeat endpoint.
$insert->execute([210,1,10,sprintf('00000000-0000-4000-8000-%012d',210),hash('sha256','synthetic-token-210'),'Synthetic-210','macOS','0.6.0']);
function au_mac_report(string $credential):array{
    return ['schema'=>'milepost.remote_endpoint.v1','provider'=>'rustdesk','observed_at'=>gmdate('Y-m-d\TH:i:s\Z'),
        'generation'=>str_repeat('c',32),
        'artifact'=>['installed'=>'present','architecture'=>'arm64','version'=>'match','bundle_id'=>'match','team_id'=>'match','signature'=>'valid','gatekeeper'=>'accepted'],
        'runtime'=>['machine_service'=>'running','session_kind'=>'console_user','session_server'=>'running'],
        'configuration'=>['serving_context'=>'console_user','relay'=>'match','stop_service'=>'clear','credential'=>$credential,'approval'=>'click_allowed','permanent_password'=>'allowed'],
        'identity'=>['device_id'=>'present','device_id_binding'=>hash('sha256','123456789')],
        'network'=>['rendezvous'=>'reachable','relay'=>'reachable']];
}
$macCaps=['heartbeat_presence','inventory','macos_rustdesk_remote_in','macos_rustdesk_managed_credential','macos_rustdesk_attended'];
$macHeartbeat=static function(string $pass,string $credential,?array $caps=null,string $version='0.6.0')use($macCaps):array{
    $r=au_page('api/heartbeat.php',['method'=>'POST','auth'=>'synthetic-token-210'],['agent_version'=>$version,
        'capabilities'=>$caps??$macCaps,'rustdesk_id'=>'123456789','rustdesk_pass'=>$pass,'rustdesk_version'=>'1.4.8',
        'rustdesk_status'=>['installed'=>true,'remote'=>au_mac_report($credential)]]);
    if(!is_array($r))throw new RuntimeException('Mac heartbeat not JSON');return$r;
};
$managedPass=str_repeat('Mp7',10);$macDigest=hash('sha256',"milepost.macos.rustdesk.credential.v1\0".$managedPass);
$rotations=static fn():int=>(int)$p->query("SELECT COUNT(*) FROM audit_log WHERE agent_id=210 AND action='remote_credential_rotated'")->fetchColumn();
$r=$macHeartbeat($managedPass,'configured_unbound');
au_check(au_agent(210)['rustdesk_pass']===''&&($r['rustdesk_credential']['digest']??null)==='','Mac password without a same-heartbeat agent_managed fact is discarded; the empty digest requests re-application');
$r=$macHeartbeat($managedPass,'agent_managed');
au_check(au_agent(210)['rustdesk_pass']===$managedPass&&($r['rustdesk_credential']['digest']??'')===$macDigest
    &&!str_contains((string)json_encode($r),$managedPass),'actual heartbeat stores an agent-applied credential and acknowledges only its digest');
au_check($rotations()===1&&!str_contains((string)$p->query("SELECT GROUP_CONCAT(detail) FROM audit_log WHERE agent_id=210")->fetchColumn(),$managedPass),'first managed credential writes one value-free rotation audit');
$r=$macHeartbeat('','agent_managed');
au_check(au_agent(210)['rustdesk_pass']===$managedPass&&($r['rustdesk_credential']['digest']??'')===$macDigest,'an empty follow-up keeps the stored credential and repeats its digest');
$macHeartbeat($managedPass,'agent_managed');
au_check($rotations()===1,'idempotent re-delivery writes no second rotation audit');
$macHeartbeat('Typed value with spaces!','agent_managed');
au_check(au_agent(210)['rustdesk_pass']===$managedPass,'a value outside the generated grammar is discarded');
$r=$macHeartbeat(str_repeat('Zz9',10),'agent_managed',array_values(array_diff($macCaps,['macos_rustdesk_managed_credential'])));
au_check(au_agent(210)['rustdesk_pass']===$managedPass&&!isset($r['rustdesk_credential']),'a build without the managed capability cannot deliver a credential or receive a digest');
$r=$macHeartbeat(str_repeat('Zz9',10),'agent_managed',null,'0.5.0');
au_check(au_agent(210)['rustdesk_pass']===$managedPass&&!isset($r['rustdesk_credential']),'an older Mac build advertising the capability cannot deliver a credential');
$p->exec("UPDATE agents SET rustdesk_pass='' WHERE id=210");
$r=$macHeartbeat('','agent_managed');
au_check(($r['rustdesk_credential']['digest']??null)==='','after an administrator reset the agent receives an empty digest and rotates');

// Exercise the authenticated heartbeat decoder and its storage replacement semantics with actual JSON object/list types.
require_once $root.'/lib/remote_readiness.php';
$watch = ['contract'=>'inbound_watch_v1','watch_age_secs'=>600,'truncated'=>false,'intervals'=>[]];
$watchBody = ['agent_version'=>MP_RUSTDESK_INBOUND_WATCH_MIN_VERSION,'capabilities'=>['inventory','rustdesk_inbound_watch_v1'],
    'rustdesk_status'=>['installed'=>true,'service'=>'running','inbound'=>$watch]];
$postWatch = static function (int $agent, array $body): array {
    au_page('api/heartbeat.php',['method'=>'POST','auth'=>'synthetic-token-'.$agent],$body);
    return json_decode(au_agent($agent)['rustdesk_status_json'], true, 512, JSON_THROW_ON_ERROR);
};
$status = $postWatch(4, $watchBody);
au_check(($status['inbound']['intervals'] ?? null) === [] && $status['inbound']['received_at'] === $status['status_received_at']
    && mp_agent_supports_capability(au_agent(4),'rustdesk_inbound_watch_v1'), 'Windows heartbeat stores a genuine empty watch and its advertisement');
foreach ([(object)[], (object)[['kind'=>'session','start_age_secs'=>1,'end_age_secs'=>0]]] as $object) {
    $bad = $watchBody;
    $bad['rustdesk_status']['inbound']['intervals'] = $object;
    $status = $postWatch(4, $bad);
    au_check(!array_key_exists('inbound',$status) && $status['service'] === 'running', 'a JSON object cannot impersonate an interval list');
}
foreach ([9,17] as $nonWindows) {
    $status = $postWatch($nonWindows,$watchBody);
    au_check(!array_key_exists('inbound',$status) && $status['service'] === 'running', 'the authenticated platform limits ingestion');
}
foreach ([null, (object)$watchBody['capabilities']] as $missingList) {
    $postWatch(4, $watchBody);
    $body = $watchBody;
    if ($missingList === null) unset($body['capabilities']);
    else $body['capabilities'] = $missingList;
    $status = $postWatch(4,$body);
    au_check(isset($status['inbound']) && !mp_agent_supports_capability(au_agent(4),'rustdesk_inbound_watch_v1')
        && mp_agent_has_capability(au_agent(4),'inventory'), 'a missing watch advertisement is cleared while existing inventory survives');
}
echo "Agent update policy MySQL: $checks checks passed\n";
