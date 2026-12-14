<?php
/** Exercise the real job poll/result and both bearer endpoints in a disposable two-tenant portal. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';
[$db,$dbConfig] = ft_test_database();
$root = core_test_root();
$app = "$root/app";
$storage = "$root/store";
mkdir($storage,0700);
mkdir("$app/lib",0700,true);
foreach (glob(__DIR__ . '/../lib/*.php') as $file) copy($file, "$app/lib/" . basename($file));
foreach (['jobs','file_transfer_upload','file_transfer_content'] as $api) {
    core_test_put("$app/public/api/$api.php",file_get_contents(__DIR__ . "/../public/api/$api.php"));
}
foreach (['job_status','agent_jobs'] as $page) {
    core_test_put("$app/public/$page.php",file_get_contents(__DIR__ . "/../public/$page.php"));
}
core_test_put("$app/cron/script_run_reconcile.php",file_get_contents(__DIR__.'/../cron/script_run_reconcile.php'));
$settings = ['db'=>$dbConfig,'tenancy'=>['mode'=>'pool'],'force_https'=>true,
    'file_transfer'=>['storage_dir'=>$storage],'app_secret'=>bin2hex(random_bytes(32))];
core_test_put("$app/config/config.php",'<?php $c=' . var_export($settings,true)
    . '; if (is_file(dirname(__DIR__)."/disabled")) $c["file_transfer"]["enabled"]=false;'
    . ' if (is_file(dirname(__DIR__)."/malformed")) $c["file_transfer"]["pilot_computers"][2]=["bad-id"]; return $c;');
require_once "$app/lib/auth.php";
require_once "$app/lib/tenancy.php";
require_once "$app/lib/jobs.php";
require_once "$app/lib/file_transfer.php";
mp_test_execute_sql_file($db,__DIR__ . '/../db/schema.sql');
$db->exec('DROP TABLE file_transfers');
li_test_apply_job_enum($db);
foreach (['2026-07-01_phase2_alerting.sql','2026-07-03_phase4_scripts_automations.sql','2026-07-29_phase6a_script_signal.sql',
    '2026-08-21_self_healing_v2.sql','2026-11-16_cron_heartbeats.sql'] as $migration) mp_test_execute_sql_file($db,mp_test_migration($migration));
foreach (['users','clients','automations','audit_log'] as $table) $db->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED DEFAULT 1");
$db->exec("ALTER TABLE agents ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1, ADD capabilities_json JSON,
    ADD site_id INT UNSIGNED, ADD group_id INT UNSIGNED, ADD isolated TINYINT DEFAULT 0");
$db->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
// Pool mode requires the reserved registry anchor. Take its seed from the shipped migration.
$registry=file_get_contents(mp_test_migration('2026-08-10_phase7_t2_tenancy.sql'));
$seeds=array_filter(mp_test_sql_statements($registry),static fn(string $sql): bool=>
    preg_match('/^INSERT IGNORE INTO tenants \(/im',$sql)===1);
ft_same(1,count($seeds),'unique reserved tenant seed');
$db->exec(reset($seeds));
$db->exec("UPDATE tenants SET name='One' WHERE id=1");
$db->exec("INSERT INTO tenants(id,slug,name) VALUES(2,'two','Two')");
$db->exec("INSERT INTO users(id,tenant_id,username,password_hash,role) VALUES(1,1,'a','','admin'),(2,2,'b','','admin'),
    (3,1,'c','','tech'),(4,1,'d','','admin')");
$tokens = [];
$agent = $db->prepare("INSERT INTO agents(id,tenant_id,agent_uid,auth_token_hash,os_name,agent_version,capabilities_json)
    VALUES(?,?,UUID(),?,'Windows','1.32.0','[\"file_transfer\"]')");
foreach ([1=>1,2=>2,3=>1,4=>1,5=>1,6=>1] as $id=>$tenant) {
    $tokens[$id] = bin2hex(random_bytes(32));
    $agent->execute([$id,$tenant,hash('sha256',$tokens[$id])]);
}
tenant_bind(1);
ft_same(false,$db->query("SHOW TABLES LIKE 'file_transfers'")->fetchColumn(),'old schema has no transfer table');
$jobEnum=$db->query("SHOW COLUMNS FROM jobs LIKE 'job_type'")->fetch()['Type'];
foreach (['file_push','file_pull'] as $type) ft_same(false,str_contains($jobEnum,"'$type'"),"old job enum excludes $type");
$preOrphanDir="$storage/23";
mkdir($preOrphanDir,0700);
$preOrphan=$preOrphanDir.'/'.bin2hex(random_bytes(16));
$orphanTime=time()-86401;
file_put_contents($preOrphan,'unreferenced'); touch($preOrphan,$orphanTime);
$address=ft_test_http_start($app);
$db->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\"]' WHERE id=1");
$ordinary=mp_job_insert($db,1,1,'message','ordinary');
[$status,$wire]=ft_test_http('jobs.php');
ft_same(200,$status,'old-schema ordinary poll HTTP status');
ft_same(['ok'=>true,'job'=>['id'=>$ordinary,'job_type'=>'message','payload'=>'ordinary']],
    json_decode($wire,true),'old-schema ordinary poll body');
ft_same('running',ft_job($ordinary)['status'],'old-schema ordinary claim stored status');
[$status,$wire]=ft_test_http('jobs.php',1,json_encode(['job_id'=>$ordinary,'status'=>'done','exit_code'=>0,'output'=>'ordinary result']),
    ['Content-Type: application/json']);
ft_same(200,$status,'old-schema ordinary result HTTP status');
ft_same('{"ok":true}',$wire,'old-schema ordinary result body');
$stored=ft_job($ordinary);
ft_same('done',$stored['status'],'old-schema ordinary result stored status');
ft_same('ordinary result',$stored['output'],'old-schema ordinary result stored output');
$refused=mp_job_insert($db,1,1,'message','ordinary');
$db->exec("UPDATE agents SET capabilities_json='[]' WHERE id=1");
[$status,$wire]=ft_test_http('jobs.php');
ft_same(200,$status,'old-schema refused poll HTTP status');
ft_same(['ok'=>true,'job'=>null],json_decode($wire,true),'old-schema refused poll body');
$stored=ft_job($refused);
ft_same('expired',$stored['status'],'old-schema refused job stored status');
ft_same('Refused by the agent platform and capability contract.',$stored['output'],'old-schema refused job stored output');
ft_same(['examined'=>0,'changed'=>0,'storage_unavailable'=>0,'internal_error'=>0],ft_test_tick($app),'old-schema reconcile counts');
ft_same('ok',$db->query("SELECT last_exit FROM cron_heartbeats WHERE job_name='script_run_reconcile'")->fetchColumn(),
    'old-schema reconcile heartbeat');
clearstatcache(true,$preOrphan);
ft_same(true,is_file($preOrphan),'old-schema sweep preserves orphan');
ft_same('unreferenced',file_get_contents($preOrphan),'old-schema orphan contents');
ft_same($orphanTime,filemtime($preOrphan),'old-schema orphan modification time');
ft_same([],ft_test_errors($app),'old-schema poll, result, refusal and cron emit no PHP errors');
$db->exec("UPDATE agents SET capabilities_json='[\"file_transfer\"]' WHERE id=1");
mp_test_execute_sql_file($db,mp_test_migration('2026-12-10_file_transfers.sql'));

function ft_record(int $id): array
{
    global $db;
    return li_test_row($db,'SELECT * FROM file_transfers WHERE id=?',[$id]);
}
function ft_job(int $id): array
{
    global $db;
    return li_test_row($db,'SELECT * FROM jobs WHERE id=?',[$id]);
}
function ft_claim_http(): ?array
{
    [$code,$wire] = ft_test_http('jobs.php');
    ft_same(200,$code,'job poll HTTP status');
    return json_decode($wire,true,8,JSON_THROW_ON_ERROR)['job'];
}
function ft_receipt(int $job, array $result, string $status='done', ?array &$reply=null): int
{
    [$code,$wire]=ft_test_http('jobs.php',1,json_encode(['job_id'=>$job,'status'=>$status,'exit_code'=>$status==='done'?0:1,
        'output'=>json_encode($result)]),['Content-Type: application/json']);
    $reply=json_decode($wire,true,8,JSON_THROW_ON_ERROR);
    return $code;
}
function ft_check_success_replay(int $id, int $job, array $result): void
{
    global $db;
    $transfer=ft_record($id);
    $stored=ft_job($job);
    $audits=$db->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
    ft_same(200,ft_receipt($job,array_reverse($result,true),'done',$reply),'identical parsed receipt can be retried');
    ft_same(['ok'=>true],$reply,'replay confirms delivery');
    foreach ([['done',null,200],['done',1,404],['error',0,404]] as [$status,$exit,$code]) {
        $wire=json_encode(['job_id'=>$job,'status'=>$status,'exit_code'=>$exit,'output'=>json_encode($result)]);
        ft_same($code,ft_test_http('jobs.php',1,$wire,['Content-Type: application/json'])[0],'replay status and exit');
    }
    foreach ([['bytes'=>0],['sha256'=>hash('sha256','other')],['extra'=>true]] as $change) {
        ft_same(404,ft_receipt($job,array_replace($result,$change)),'different receipt stays closed');
    }
    $other=li_test_row($db,'SELECT * FROM agents WHERE id=?',[3]);
    ft_refused(fn()=>ft_apply_result($db,$other,$job,'done',0,json_encode($result)),404);
    $wire=json_encode(['job_id'=>$job,'status'=>'done','exit_code'=>0,'output'=>json_encode($result)]);
    ft_same(404,ft_test_http('jobs.php',2,$wire,['Content-Type: application/json'])[0],'foreign tenant replay');
    tenant_unbind(); tenant_bind(2);
    $foreign=li_test_row($db,'SELECT * FROM agents WHERE id=?',[2]);
    ft_refused(fn()=>ft_apply_result($db,$foreign,$job,'done',0,json_encode($result)),404);
    tenant_unbind(); tenant_bind(1);
    ft_same($stored,ft_job($job),'replays leave the job unchanged');
    ft_same($transfer,ft_record($id),'replays leave the transfer unchanged');
    ft_same($audits,$db->query('SELECT COUNT(*) FROM audit_log')->fetchColumn(),'no second audit on replay');
}
function ft_check_technician_history(int $ordinary, int $push, int $pull): void
{
    global $db,$app;
    $db->exec('CREATE TABLE tool_actions (id VARCHAR(64) PRIMARY KEY, tenant_id INT, display_name VARCHAR(128))');
    $db->exec('CREATE TABLE native_job_requests (job_id INT, agent_id INT, tenant_id INT, client_id INT)');
    $db->exec("INSERT INTO clients(id,tenant_id,name) VALUES(1,1,'Fixture')");
    $db->exec('UPDATE agents SET client_id=1 WHERE id=1');
    session_save_path($app);
    session_start_secure();
    $_SESSION=['uid'=>3,'auth_origin'=>'local'];
    $cookie=['Cookie: '.session_name().'='.session_id()];
    session_write_close();
    foreach (['job_status.php?agent=1','agent_jobs.php?id=1'] as $route) {
        [$code,$wire]=ft_test_request($route,'GET',null,$cookie);
        ft_same(200,$code,"technician history $route");
        $rows=json_decode($wire,true,8,JSON_THROW_ON_ERROR)['jobs'];
        $ids=array_column($rows,'id');
        ft_check(in_array($ordinary,$ids,true),"ordinary job visible in $route");
        ft_same([],array_intersect([$push,$pull],$ids),"transfer jobs hidden in $route");
    }
    foreach ([$push,$pull] as $job) {
        ft_same(404,ft_test_request("agent_jobs.php?id=1&job=$job",'GET',null,$cookie)[0],'transfer detail hidden');
    }
    [$code,$wire]=ft_test_request("agent_jobs.php?id=1&job=$ordinary",'GET',null,$cookie);
    ft_same(200,$code,'technician can view ordinary job detail');
    ft_same('ordinary result',json_decode($wire,true,8,JSON_THROW_ON_ERROR)['job']['output'],'ordinary output visible');
    $db->exec('UPDATE agents SET client_id=NULL WHERE id=1');
}
function ft_refused(callable $work, int $code): FtRefused
{
    try { $work(); } catch (FtRefused $e) { ft_same($code,$e->getCode(),'library refusal status'); return $e; }
    throw new RuntimeException("library refusal: expected HTTP $code, actual success");
}
function ft_disk(int $id): string
{
    global $storage;
    $row=ft_record($id);
    return "$storage/{$row['tenant_id']}/{$row['storage_name']}";
}
function ft_push_fixture(string $body): array
{
    global $db;
    $id=ft_begin_push($db,1,1,'report.txt',strlen($body));
    if ($body!=='') ft_append_browser_chunk($db,1,$id,0,$body);
    return [$id,ft_complete_push($db,1,$id,hash('sha256',$body))];
}
function ft_pull_fixture(): array
{
    global $db;
    $id=ft_request_pull($db,1,1,'C:\\Reports\\report.txt');
    return [$id,(int)ft_record($id)['job_id']];
}
function ft_uploaded(string $url, int $offset, string $body, int $code, int $expected): void
{
    [$actual,$wire]=ft_test_http("$url&offset=$offset",1,$body,['Content-Type: application/octet-stream']);
    ft_same($code,$actual,"chunk at offset $offset HTTP status");
    ft_same($expected,json_decode($wire,true)['bytes']??null,"chunk at offset $offset committed bytes");
}

$body = random_bytes(73);
$size = strlen($body);
$hash = hash('sha256',$body);
$pushResult = ['ok'=>true,'bytes'=>$size,'sha256'=>$hash,'saved_as'=>FT_SEND_DIR.'\\report.txt'];
$pullResult = ['ok'=>true,'bytes'=>$size,'sha256'=>$hash,'name'=>'report.txt'];
$priorJobs=(int)$db->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
$CONFIG['file_transfer']['pilot_computers']=[1=>[2],2=>[1]];
ft_refused(fn()=>ft_begin_push($db,2,1,'test',1),404);
tenant_unbind(); tenant_bind(2);
ft_refused(fn()=>ft_begin_push($db,1,2,'test',1),404);
tenant_unbind(); tenant_bind(1);
unset($CONFIG['file_transfer']['pilot_computers']);
$CONFIG['file_transfer']['enabled']=false;
ft_refused(fn()=>ft_begin_push($db,1,1,'test',1),503);
ft_refused(fn()=>ft_request_pull($db,1,1,'C:\\report.txt'),503);
unset($CONFIG['file_transfer']['enabled']);
ft_same(0,(int)$db->query('SELECT COUNT(*) FROM file_transfers')->fetchColumn(),'refusals reserve nothing');
ft_same($priorJobs,(int)$db->query('SELECT COUNT(*) FROM jobs')->fetchColumn(),'refusals mint nothing');
ft_check(!is_dir("$storage/1") && !is_dir("$storage/2"),'refusals create no tenant directory');
touch("$app/malformed");
ft_same(0,ft_test_tick($app)['internal_error'],'obsolete setting does not interrupt the sweep');
ft_same([],ft_test_errors($app),'obsolete setting produces no warnings');
unlink("$app/malformed");
foreach ([str_repeat("\u{754C}",41),str_repeat('x',117).'.pdf'] as $longName) {
    ft_refused(fn()=>ft_begin_push($db,1,1,$longName,0),400);
    ft_refused(fn()=>ft_request_pull($db,1,1,'D:\\'.$longName),400);
}
ft_same(0,(int)$db->query('SELECT COUNT(*) FROM file_transfers')->fetchColumn(),'long names create no transfer');
ft_same($priorJobs,(int)$db->query('SELECT COUNT(*) FROM jobs')->fetchColumn(),'long names mint no job');
ft_same(false,is_dir("$storage/1"),'long names create no private directory');

foreach ([null,[],[1=>[3]],[1=>[1],2=>['2']],[1=>[2],2=>[1]]] as $legacy) {
    if ($legacy!==null) $CONFIG['file_transfer']['pilot_computers']=$legacy;
    [$id,$job]=ft_push_fixture($body);
    ft_same('file_push',ft_job($job)['job_type'],'send mints regardless of obsolete setting');
    ft_cancel($db,1,$id);
    [$id,$job]=ft_pull_fixture();
    ft_same('file_pull',ft_job($job)['job_type'],'get mints regardless of obsolete setting');
    ft_cancel($db,1,$id);
}
unset($CONFIG['file_transfer']['pilot_computers']);

$id=ft_begin_push($db,1,1,'report.txt',$size);
$CONFIG['file_transfer']['enabled']=false;
ft_refused(fn()=>ft_append_browser_chunk($db,1,$id,0,$body),503);
ft_same(0,(int)ft_record($id)['stored_bytes'],'switch stops browser writes');
unset($CONFIG['file_transfer']['enabled']);
ft_append_browser_chunk($db,1,$id,0,$body);
$beforeMint=$db->prepare('SELECT COUNT(*) FROM jobs');
$beforeMint->execute();
$jobCount=(int)$beforeMint->fetchColumn();
$changeAgent=$db->prepare('UPDATE agents SET os_name=?,agent_version=?,capabilities_json=? WHERE id=1');
$unsupported=[['Windows','1.31.0','["file_transfer"]'],['Linux','1.32.0','["file_transfer"]'],['Windows','1.32.0','[]']];
$original=['Windows','1.32.0','["file_transfer"]'];
foreach ($unsupported as $facts) {
    $changeAgent->execute($facts);
    ft_refused(fn()=>ft_complete_push($db,1,$id,$hash),409);
    ft_same(null,ft_record($id)['job_id'],'unsupported agent cannot finish a push');
    $beforeMint->execute();
    ft_same($jobCount,(int)$beforeMint->fetchColumn(),'no unlinked job minted');
}
$changeAgent->execute($original);
$CONFIG['file_transfer']['enabled']=false;
ft_refused(fn()=>ft_complete_push($db,1,$id,$hash),503);
$db->prepare('UPDATE file_transfers SET sha256=? WHERE id=?')->execute([$hash,$id]);
ft_refused(fn()=>ft_active($db,fn()=>FtJobMint::insert($db,$id)),409);
ft_same(null,ft_record($id)['job_id'],'an otherwise valid mint requires the switch');
ft_cancel($db,1,$id);
ft_same('cancelled',ft_record($id)['reason_code'],'switch still permits cancellation');
unset($CONFIG['file_transfer']['enabled']);

// Exercise the exact jobs.output consumed by the existing Mission Control failed-job signal.
foreach (['pull','push'] as $direction) {
    $name="receipt-$direction.txt";
    $path=($direction==='pull'?'D:\\Reports':FT_SEND_DIR).'\\'.$name;
    $marker="untrusted-receipt-content-$direction";
    $length=strlen($marker);
    $digest=hash('sha256',$marker);
    $beforeAudit=(int)$db->query('SELECT COALESCE(MAX(id),0) FROM audit_log')->fetchColumn();
    if ($direction==='pull') {
        $id=ft_request_pull($db,1,1,$path);
        $job=(int)ft_record($id)['job_id'];
        $requestDetail="outcome=queued path=$path";
        $resultMetadata="path=$path";
    } else {
        $id=ft_begin_push($db,1,1,$name,$length);
        ft_append_browser_chunk($db,1,$id,0,$marker);
        $job=ft_complete_push($db,1,$id,$digest);
        $requestDetail="outcome=uploading bytes=$length name=$name";
        $resultMetadata="bytes=$length sha256=$digest name=$name";
    }
    ft_same($job,ft_claim_http()['id']??null,"redaction fixture claims file_$direction");
    if ($direction==='pull') ft_uploaded("file_transfer_upload.php?job=$job",0,$marker,200,$length);
    $failure=['ok'=>false,'reason'=>'access_denied','path'=>$path,'name'=>$name,'content'=>$marker,
        'detail'=>"Could not transfer $path ($name). Received $marker."];
    ft_same(200,ft_receipt($job,$failure,'error',$reply),"file_$direction failed result HTTP status");
    ft_same(['ok'=>true],$reply,"file_$direction failed result response");
    $stored=ft_job($job);
    ft_same('error',$stored['status'],"file_$direction failed job status");
    ft_same('{"ok":false,"reason":"invalid_result"}',$stored['output'],
        "Mission Control failed file_$direction output contains only the fixed reason code");
    $leaks=$db->prepare('SELECT id FROM jobs WHERE INSTR(output,?)>0 OR INSTR(output,?)>0 OR INSTR(output,?)>0');
    $leaks->execute([$path,$name,$marker]);
    ft_same([],$leaks->fetchAll(PDO::FETCH_COLUMN),"file_$direction path, name and content are absent from all job output");
    $audit=$db->prepare("SELECT action,detail FROM audit_log WHERE id>? AND
        (action IN ('file_transfer_request','file_transfer_result') OR INSTR(detail,?)>0 OR INSTR(detail,?)>0 OR INSTR(detail,?)>0)
        ORDER BY id");
    $audit->execute([$beforeAudit,$path,$name,$marker]);
    $prefix="transfer=$id direction=$direction ";
    ft_same([
        ['action'=>'file_transfer_request','detail'=>$prefix.$requestDetail],
        ['action'=>'file_transfer_result','detail'=>$prefix.'outcome=failed reason=invalid_result '.$resultMetadata],
    ],$audit->fetchAll(PDO::FETCH_ASSOC),"file_$direction audit contains only the intended transfer metadata");
}

ft_refused(fn()=>ft_begin_push($db,1,3,'test',1),404);
ft_refused(fn()=>ft_begin_push($db,2,1,'test',1),404);
ft_refused(fn()=>ft_begin_push($db,1,1,'test',FT_MAX_BYTES+1),413);
ft_refused(fn()=>ft_request_pull($db,1,1,'C:\\Windows\\System32\\config\\SAM'),400);
foreach (['file_push','file_pull'] as $type) {
    try { mp_job_insert($db,1,1,$type,'{}'); throw new LogicException('generic mint succeeded'); }
    catch (MpJobContractRefused) {}
}
$id=ft_begin_push($db,1,1,'report.txt',$size);
ft_refused(fn()=>ft_append_browser_chunk($db,4,$id,0,$body),404);
tenant_unbind(); tenant_bind(2);
ft_refused(fn()=>ft_complete_push($db,2,$id,$hash),404);
tenant_unbind(); tenant_bind(1);
ft_same($size,ft_append_browser_chunk($db,1,$id,0,$body),'initial browser chunk committed bytes');
ft_same($size,ft_append_browser_chunk($db,1,$id,0,$body),'browser last-chunk replay committed bytes');
ft_refused(fn()=>ft_append_browser_chunk($db,1,$id,0,str_repeat('x',$size)),409);
ft_refused(fn()=>ft_complete_push($db,1,$id,hash('sha256','different')),410);
ft_same('failed',ft_record($id)['state'],'bad browser hash transfer state');
ft_same(null,ft_record($id)['job_id'],'bad browser hash never mints');
ft_same(false,is_file(ft_disk($id)),'bad browser hash removes the blob');
$id=ft_begin_push($db,1,1,'report.txt',$size);
ft_refused(fn()=>ft_complete_push($db,1,$id,$hash),409);
ft_same(3,ft_append_browser_chunk($db,1,$id,0,substr($body,0,3)),'resume empty early finish');
ft_refused(fn()=>ft_complete_push($db,1,$id,$hash),409);
ft_same('uploading',ft_record($id)['state'],'partial finish preserves reservation');
ft_same(null,ft_record($id)['job_id'],'partial finish leaves the job unminted');
ft_same(substr($body,0,3),file_get_contents(ft_disk($id)),'partial finish preserves the exact bytes');
ft_append_browser_chunk($db,1,$id,3,substr($body,3));
// The original 410 assertion covers a complete upload whose physical size has actually changed.
file_put_contents(ft_disk($id),'');
ft_refused(fn()=>ft_complete_push($db,1,$id,$hash),410);
[$emptyId,$emptyJob]=ft_push_fixture('');
ft_same($emptyJob,(int)ft_claim_http()['id'],'empty send poll');
$emptyUrl="file_transfer_content.php?job=$emptyJob";
$emptyProgress=ft_record($emptyId)['last_progress_at'];
[$code,$zero,$headers]=ft_test_http($emptyUrl);
ft_same(200,$code,'empty stream HTTP status');
ft_same('',$zero,'empty stream body');
ft_same('0',$headers['content-length']??null,'empty stream length header');
ft_same(416,ft_test_http($emptyUrl,1,null,['Range: bytes=0-'])[0],'empty stream unsatisfiable resume');
ft_same($emptyProgress,ft_record($emptyId)['last_progress_at'],'empty stream leaves the progress clock unchanged');
ft_same(200,ft_receipt($emptyJob,array_replace($pushResult,['bytes'=>0,'sha256'=>hash('sha256','')])),'empty send result HTTP status');
ft_same('done',ft_record($emptyId)['state'],'empty send completion');

// Exceed the loopback send buffer so closing the client interrupts a live response.
$length=8*FT_CHUNK_BYTES;
$streamId=ft_begin_push($db,1,1,'stream.bin',$length);
$chunk=str_repeat('x',FT_CHUNK_BYTES);
$digest=hash_init('sha256');
for ($offset=0;$offset<$length;$offset+=FT_CHUNK_BYTES) {
    ft_append_browser_chunk($db,1,$streamId,$offset,$chunk);
    hash_update($digest,$chunk);
}
$streamJob=ft_complete_push($db,1,$streamId,hash_final($digest));
ft_same($streamJob,ft_claim_http()['id'],'claim interrupted stream');
$url="file_transfer_content.php?job=$streamJob";
$db->exec('CREATE TABLE stream_progress (stamp DATETIME(6))');
$db->exec('CREATE TRIGGER count_progress AFTER UPDATE ON file_transfers FOR EACH ROW
    INSERT INTO stream_progress VALUES (NEW.last_progress_at)');
$writes=static function () use ($db): int {
    // The single-threaded server finishes the previous request before answering this one.
    ft_same(400,ft_test_http('file_transfer_content.php?job=0')[0],'stream request finished');
    return (int)$db->query('SELECT COUNT(*) FROM stream_progress')->fetchColumn();
};
ft_same(416,ft_test_http($url,1,null,["Range: bytes=$length-"])[0],'no file bytes sent');
ft_same(0,$writes(),'no progress without file bytes');
$socket=stream_socket_client("tcp://$address",$errno,$error,5);
ft_check(is_resource($socket),'open stream client');
stream_set_timeout($socket,10);
fwrite($socket,"GET /api/$url HTTP/1.0\r\nHost: $address\r\nX-Forwarded-Proto: https\r\nAuthorization: Bearer {$tokens[1]}\r\n\r\n");
ft_check(str_contains((string)fgets($socket),' 200 '),'interrupted stream starts');
while (($line=fgets($socket))!==false && $line!=="\r\n") {}
ft_check(stream_get_contents($socket,131072)===substr($chunk,0,131072),'first two flushes reached the client');
fclose($socket);
ft_same(1,$writes(),'short response records one progress update');
ft_same(206,ft_test_http($url,1,null,['Range: bytes='.($length-1).'-'])[0],'complete resumed response');
ft_same(2,$writes(),'normal last flush records only one more update');
$db->exec('DROP TRIGGER count_progress');
ft_cancel($db,1,$streamId);

[$id,$job]=ft_push_fixture($body);
$file=ft_disk($id);
ft_same('600',decoct(fileperms($file)&0777),'private file mode');
ft_same('700',decoct(fileperms(dirname($file))&0777),'private directory mode');
ft_refused(fn()=>ft_request_pull($db,1,1,'C:\\report.txt'),409);
$content="file_transfer_content.php?job=$job";
$upload="file_transfer_upload.php?job=$job";
ft_same(404,ft_test_http($content)[0],'queued content refusal');
ft_same(401,ft_test_http($content,0)[0],'unauthenticated content refusal');
ft_same(405,ft_test_http($content,1,'')[0],'content POST refusal');
ft_same(405,ft_test_http($upload.'&offset=0')[0],'upload GET refusal');
ft_same(400,ft_test_http('file_transfer_content.php?job[]=1')[0],'strict query shape');
ft_same(null,json_decode(ft_test_http("jobs.php?job_id=$job")[1],true)['job'],'by-id wake cannot deliver');
ft_same($job,(int)ft_claim_http()['id'],'poll claims push job');
ft_same('delivering',ft_record($id)['state'],'poll claims atomically');
$db->prepare("UPDATE jobs SET delivered_via='realtime' WHERE id=?")->execute([$job]);
$wake=json_decode(ft_test_http("jobs.php?job_id=$job")[1],true);
ft_same(null,$wake['job'],'realtime wake refuses delivery');
ft_same('polling_required',$wake['reason'],'realtime wake reason');
ft_same(404,ft_test_http($content)[0],'realtime row cannot read content');
ft_same(404,ft_receipt($job,$pushResult),'realtime row cannot settle');
$db->prepare("UPDATE jobs SET delivered_via='poll' WHERE id=?")->execute([$job]);
$db->prepare('UPDATE jobs SET script_run_id=? WHERE id=?')->execute([82,$job]);
ft_same(404,ft_receipt($job,$pushResult),'conflicting saved-run receipt refusal');
ft_same(null,ft_job($job)['output'],'a conflicting saved-run link cannot route raw output');
$db->prepare('UPDATE jobs SET script_run_id=NULL WHERE id=?')->execute([$job]);
[$code,$wire,$headers]=ft_test_http($content);
ft_same(200,$code,'complete stream HTTP status');
ft_same($body,$wire,'verified complete stream body');
ft_same((string)$size,$headers['content-length']??null,'stream Content-Length');
ft_same('application/octet-stream',$headers['content-type']??null,'stream Content-Type');
ft_check(str_contains($headers['cache-control']??'','no-store'),'stream Cache-Control contains no-store');
ft_same('nosniff',$headers['x-content-type-options']??null,'stream X-Content-Type-Options');
[$code,$wire,$headers]=ft_test_http($content,1,null,['Range: bytes=7-']);
ft_same(206,$code,'open range HTTP status');
ft_same(substr($body,7),$wire,'open range bytes');
ft_same('bytes 7-72/73',$headers['content-range']??null,'open range Content-Range');
foreach (['bytes=73-','bytes=1-2','bytes=1-,3-'] as $range) {
    ft_same(416,ft_test_http($content,1,null,["Range: $range"])[0],'unsupported range');
}
foreach ([2,3] as $other) {
    $foreign=ft_test_http($content,$other);
    $absent=ft_test_http('file_transfer_content.php?job=99999',$other);
    ft_same(404,$foreign[0],'foreign content refusal status');
    ft_same(array_slice($absent,0,2),array_slice($foreign,0,2),'indistinguishable content denial');
}
ft_same(404,ft_test_http($upload.'&offset=0',1,'x')[0],'wrong upload direction');
$db->exec("UPDATE users SET role='tech' WHERE id=1");
ft_same(404,ft_test_http($content)[0],'revoked requester cannot authorize content');
$db->exec("UPDATE users SET role='admin' WHERE id=1");
$hold=ft_hold($db,1,1);
ft_same(429,ft_test_http($content)[0],'per-agent cap');
touch("$app/disabled");
foreach ([ft_test_http($content),ft_test_http($upload.'&offset=0',1,'x')] as $response) {
    ft_same([503,'{"ok":false}'],array_slice($response,0,2),'switch refusal precedes the busy slot');
}
unlink("$app/disabled");
ft_release($db,$hold);
$holds=[ft_hold($db,1,3),ft_hold($db,1,4)];
ft_refused(fn()=>ft_hold($db,1,5),429);
tenant_unbind(); tenant_bind(2);
$otherTransfer=ft_begin_push($db,2,2,'share.txt',$size);
ft_append_browser_chunk($db,2,$otherTransfer,0,$body);
$otherJob=ft_complete_push($db,2,$otherTransfer,$hash);
ft_same($otherJob,(int)json_decode(ft_test_http('jobs.php',2)[1],true)['job']['id'],'tenant B claims independently');
[$otherCode,$otherBody]=ft_test_http("file_transfer_content.php?job=$otherJob",2);
ft_same(200,$otherCode,'real content endpoint serves B while A holds both slots');
ft_same($body,$otherBody,'tenant B receives its complete file');
ft_cancel($db,2,$otherTransfer);
// Wait for the single-threaded fixture to release B's stream slot before taking a synthetic hold.
ft_same(400,ft_test_http('file_transfer_content.php?job=0',2)[0],'B stream finished');
tenant_unbind(); tenant_bind(1);
$holds[]=ft_hold($db,2,2);
ft_same(3,count($holds),'tenant B gets a slot while tenant A is full');
$holds[]=ft_hold($db,2,7);
ft_refused(fn()=>ft_hold($db,3,8),429);
ft_same(429,ft_test_http($content)[0],'global cap');
foreach ($holds as $held) ft_release($db,$held);
// Simulate a PHP worker blocked in output: its SQL session stays completely idle during the wait.
foreach ([false,true] as $emulate) {
    $leaseDb=new PDO("mysql:host={$dbConfig['host']};port={$dbConfig['port']};dbname={$dbConfig['name']};charset=utf8mb4",
        $dbConfig['user'],$dbConfig['pass'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>$emulate]);
    $stuck=ft_hold($leaseDb,1,1);
    ft_same(FT_SLOT_IDLE_SECONDS,(int)$leaseDb->query('SELECT @@SESSION.wait_timeout')->fetchColumn(),'server owns the slot deadline');
    $leaseDb->exec('SET SESSION wait_timeout=1');
    ft_refused(fn()=>ft_hold($db,1,1),429);
    unset($replacement);
    $until=microtime(true)+6;
    do {
        usleep(100000);
        try { $replacement=ft_hold($db,1,1); break; }
        catch (FtRefused $e) { ft_same(429,$e->getCode(),'busy while stalled session lives'); }
    } while (microtime(true)<$until);
    ft_check(isset($replacement),'idle database session gives its slots back with the PHP worker still alive');
    $releaseLog="$root/release-errors";
    touch($releaseLog);
    $oldLog=ini_set('error_log',$releaseLog);
    $oldLogging=ini_set('log_errors','1');
    try { ft_release($leaseDb,$stuck); }
    finally {
        ini_set('error_log',$oldLog);
        ini_set('log_errors',$oldLogging);
    }
    ft_same('',file_get_contents($releaseLog),'release of a dropped connection emits no mysqlnd warning');
    ft_refused(fn()=>ft_hold($db,1,1),429);
    ft_release($db,$replacement);
}
$in=fopen('php://temp','w+b'); fwrite($in,$body); rewind($in);
$hold=ft_hold($db,1,1);
ft_same($body,ft_read_upload($db,$hold,$in,$size),'bounded reader preserves chunk bytes');
rewind($in);
ft_refused(fn()=>ft_read_upload($db,$hold,$in,$size+1),400);
fclose($in); ft_release($db,$hold);
touch("$app/disabled");
ft_same(503,ft_test_http($content)[0],'kill switch stops content');
$device=li_test_row($db,'SELECT * FROM agents WHERE id=?',[1]);
$CONFIG['file_transfer']['enabled']=false;
ft_refused(fn()=>ft_stream_progress($db,$device,$job,$id),503);
unset($CONFIG['file_transfer']['enabled']);
unlink("$app/disabled");
foreach ($unsupported as $facts) {
    $changeAgent->execute($facts);
    ft_same(404,ft_test_http($content)[0],'loss of agent support stops content');
    ft_refused(fn()=>ft_stream_progress($db,$device,$job,$id),404);
}
$changeAgent->execute($original);
touch("$app/disabled");
ft_same(200,ft_receipt($job,$pushResult),'push result while switched off');
ft_check_success_replay($id,$job,$pushResult);
unlink("$app/disabled");
ft_same(false,file_exists($file),'push result purges immediately');
ft_same('done',ft_record($id)['state'],'push result transfer state');
ft_same($pushResult,json_decode(ft_job($job)['output'],true),'only bounded push metadata');
ft_same(404,ft_test_http($content)[0],'terminal content refusal');
ft_same(404,ft_receipt($job,['ok'=>false,'reason'=>'timed_out'],'done',$reply),'terminal receipt refusal');
ft_same(['ok'=>false,'error'=>'Transfer unavailable'],$reply,'terminal refusal body');
ft_same(null,ft_record($id)['reason_code'],'terminal transfer reason');
ft_same('done',ft_job($job)['status'],'terminal job status');
ft_same($pushResult,json_decode(ft_job($job)['output'],true),'terminal receipt is immutable');
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
ft_same(200,ft_receipt($job,$pushResult),'completed push remains acknowledged past the byte deadline');
$finishedPush=$job;

[$id,$job]=ft_pull_fixture();
$upload="file_transfer_upload.php?job=$job";
ft_same(404,ft_test_http($upload.'&offset=0',1,'x')[0],'queued upload');
ft_same($job,(int)ft_claim_http()['id'],'poll claims pull job');
ft_same('receiving',ft_record($id)['state'],'receiving only after poll');
ft_same(400,ft_test_http($upload.'&offset=0&last_progress_at=1',1,'x')[0],'caller cannot set the progress clock');
ft_same(404,ft_test_http("file_transfer_content.php?job=$job")[0],'wrong content direction');
foreach ([2,3] as $other) {
    $foreign=ft_test_http($upload.'&offset=0',$other,'x');
    $absent=ft_test_http('file_transfer_upload.php?job=99999&offset=0',$other,'x');
    ft_same(404,$foreign[0],'foreign upload refusal status');
    ft_same(array_slice($absent,0,2),array_slice($foreign,0,2),'indistinguishable upload denial');
}
ft_same(413,ft_test_http($upload.'&offset=0',1,str_repeat('x',FT_CHUNK_BYTES+1))[0],'chunk cap');
touch("$app/disabled");
ft_same(503,ft_test_http($upload.'&offset=0',1,'x')[0],'kill switch stops upload');
ft_same(503,ft_test_http($upload.'&offset=0',1,str_repeat('x',FT_CHUNK_BYTES+1))[0],'switch precedes body checks');
ft_same(503,ft_test_http("$upload&offset=0&final=1&sha256=$hash&bytes=$size",1,$body)[0],'switch stops seal');
unlink("$app/disabled");
foreach ($unsupported as $facts) {
    $changeAgent->execute($facts);
    ft_same(404,ft_test_http($upload.'&offset=0',1,'x')[0],'loss of agent support stops upload');
    ft_same(404,ft_test_http("$upload&offset=0&final=1&sha256=$hash&bytes=$size",1,$body)[0],'loss of agent support stops seal');
    ft_same(0,(int)ft_record($id)['stored_bytes'],'refused uploads leave no bytes');
    ft_same(null,ft_record($id)['sha256'],'refused seal leaves no digest');
}
$changeAgent->execute($original);
ft_uploaded($upload,1,$body,409,0);
ft_uploaded($upload,0,substr($body,0,5),200,5);
ft_uploaded($upload,0,'wrong',409,5);
ft_uploaded($upload,0,substr($body,0,5),200,5);
file_put_contents(ft_disk($id),'uncommitted',FILE_APPEND);
ft_uploaded($upload,5,substr($body,5),200,$size);
ft_uploaded($upload,0,substr($body,0,5),409,$size);
$final="$upload&offset=$size&final=1&sha256=$hash&bytes=$size";
ft_same(200,ft_test_http($final,1,'')[0],'initial final verification');
ft_same(200,ft_test_http($final,1,'')[0],'idempotent final verification');
ft_same(200,ft_test_http("$upload&offset=5&final=1&sha256=$hash&bytes=$size",1,substr($body,5))[0],
    'sealed replay with the exact final data chunk');
ft_refused(fn()=>ft_open_download($db,1,$id),404);
ft_same(409,ft_test_http($upload."&offset=$size",1,'extra')[0],'sealed bytes are immutable');
ft_same(409,ft_test_http("$upload&offset=$size&final=1&sha256=".hash('sha256','different')."&bytes=$size",1,'')[0],
    'conflicting retry cannot replace an accepted seal');
ft_same(200,ft_receipt($job,$pullResult),'verified pull result HTTP status');
ft_same('ready',ft_record($id)['state'],'both receipts make a pull ready');
ft_check_technician_history($ordinary,$finishedPush,$job);
ft_check_success_replay($id,$job,$pullResult);
$CONFIG['file_transfer']['enabled']=false;
ft_refused(fn()=>ft_open_download($db,1,$id),503);
unset($CONFIG['file_transfer']['enabled']);
$db->prepare('UPDATE agents SET is_archived=? WHERE id=1')->execute([1]);
ft_refused(fn()=>ft_open_download($db,1,$id),404);
ft_same('ready',ft_record($id)['state'],'refused opens preserve ready state');
$db->prepare('UPDATE agents SET is_archived=? WHERE id=1')->execute([0]);
ft_refused(fn()=>ft_open_download($db,4,$id),404);
tenant_unbind(); tenant_bind(2);
ft_refused(fn()=>ft_open_download($db,2,$id),404);
ft_refused(fn()=>ft_append_browser_chunk($db,2,$id,0,'x'),404);
tenant_unbind(); tenant_bind(1);
foreach ([1,2] as $_) {
    $open=ft_open_download($db,1,$id);
    ft_same($body,stream_get_contents($open['handle']),'requester can repeat download');
    ft_same('downloaded',ft_record($id)['state'],'opened download state');
    fclose($open['handle']);
}
ft_check_success_replay($id,$job,$pullResult);
$file=ft_disk($id);
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
ft_same(404,ft_receipt($job,$pullResult),'download deadline also ends pull replay');
ft_refused(fn()=>ft_open_download($db,1,$id),404);
tenant_unbind(); tenant_bind(2);
ft_sweep($db);
ft_same(true,is_file($file),'tenant sweep preserves a foreign file');
ft_same('downloaded',ft_record($id)['state'],'tenant sweep cannot expire a foreign transfer');
tenant_unbind(); tenant_bind(1);
$old=dirname($file).'/'.bin2hex(random_bytes(16));
$young=dirname($file).'/'.bin2hex(random_bytes(16));
file_put_contents($old,'old'); touch($old,time()-86410); file_put_contents($young,'young');
$CONFIG['file_transfer']['enabled']=false;
ft_refused(fn()=>ft_request_pull($db,1,1,'C:\\report.txt'),503);
ft_sweep($db);
ft_same(false,is_file($old),'disabled sweep purges old orphan');
ft_same(true,is_file($young),'disabled sweep preserves young orphan');
ft_same(false,is_file($file),'disabled sweep purges expired file');
ft_same('expired',ft_record($id)['state'],'retention while disabled');
unset($CONFIG['file_transfer']['enabled']);
[$id,$job]=ft_pull_fixture();
ft_same($job,ft_claim_http()['id'],'claim pull for missing-content replay');
ft_same(200,ft_test_http("file_transfer_upload.php?job=$job&offset=0&final=1&sha256=$hash&bytes=$size",1,$body)[0],
    'seal pull before content loss');
ft_same(200,ft_receipt($job,$pullResult),'settle pull before content loss');
ft_same('ready',ft_record($id)['state'],'pull ready before content loss');
unlink(ft_disk($id));
ft_refused(fn()=>ft_open_download($db,1,$id),410);
$failed=ft_record($id);
$settled=ft_job($job);
ft_same('failed',$failed['state'],'verification closes the missing pull');
ft_same('done',$settled['status'],'original successful job stays closed');
$audits=$db->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
ft_same(404,ft_receipt($job,$pullResult),'lost content cannot be acknowledged again');
ft_same($failed,ft_record($id),'missing-content replay preserves transfer');
ft_same($settled,ft_job($job),'missing-content replay preserves job');
ft_same($audits,$db->query('SELECT COUNT(*) FROM audit_log')->fetchColumn(),'no missing-content replay audit');
$removedDir="$storage/19";
mkdir($removedDir,0700);
$orphan=$removedDir.'/'.bin2hex(random_bytes(16));
file_put_contents($orphan,'orphan'); touch($orphan,time()-FT_RETENTION_SECONDS-5);
ft_sweep($db);
ft_check(is_file($orphan),'single tenant sweep cannot inspect another storage directory');
tenant_unbind();
ft_sweep_removed_tenants($db);
ft_same(false,is_file($orphan),'cron removes old orphans left by a removed tenant');
ft_same(true,is_file($young),'cron preserves the retained young orphan');
tenant_bind(1);

foreach (['demotion','inactive','disabled','platform','expired','pin','disk','version','capability'] as $case) {
    [$id,$job]=ft_push_fixture($body);
    if ($case==='demotion') $db->exec("UPDATE users SET role='tech' WHERE id=1");
    if ($case==='inactive') $db->exec('UPDATE users SET is_active=0 WHERE id=1');
    if ($case==='disabled') touch("$app/disabled");
    if ($case==='platform') $changeAgent->execute(['Linux','1.32.0','["file_transfer"]']);
    if ($case==='expired') $db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
    if ($case==='pin') $db->prepare("UPDATE jobs SET payload=REPLACE(payload,'report.txt','other.txt') WHERE id=?")->execute([$job]);
    if ($case==='disk') file_put_contents(ft_disk($id),str_repeat('x',$size));
    if ($case==='version') $db->exec("UPDATE agents SET agent_version='1.31.0' WHERE id=1");
    if ($case==='capability') $db->exec("UPDATE agents SET capabilities_json='[]' WHERE id=1");
    ft_same(null,ft_claim_http(),"refused poll job for $case");
    ft_same(false,is_file(ft_disk($id)),"refused claim purges bytes for $case");
    $reason=match ($case) {
        'demotion','inactive'=>'requester_inactive','disabled'=>'disabled','expired'=>'expired',
        'pin'=>'invalid_payload','disk'=>'hash_mismatch','version','capability','platform'=>'unsupported_agent'
    };
    $stored=ft_job($job);
    $transfer=ft_record($id);
    ft_same(false,in_array($stored['status'],['queued','running'],true),"refused job is no longer active for $case");
    ft_same(true,in_array($transfer['state'],['failed','expired'],true),"refused transfer is terminal for $case");
    ft_same($case==='expired'?'expired':'error',$stored['status'],"claim refusal job status for $case");
    ft_same($case==='expired'?'expired':'failed',$transfer['state'],"claim refusal transfer state for $case");
    ft_same($reason,$transfer['reason_code'],"claim refusal transfer reason for $case");
    ft_same(['ok'=>false,'reason'=>$reason],json_decode($stored['output'],true),"claim refusal job output for $case");
    $audits=$db->prepare("SELECT COUNT(*) FROM audit_log WHERE action='file_transfer_refused' AND agent_id=1 AND detail LIKE ?");
    $audits->execute(["transfer=$id %"]);
    ft_same(1,(int)$audits->fetchColumn(),'exactly one typed refusal audit');
    $db->exec("UPDATE users SET role='admin',is_active=1 WHERE id=1");
    $changeAgent->execute($original);
    if ($case==='disabled') unlink("$app/disabled");
}
foreach (['truncated','corrupt','missing','payload','transfer','size','digest','symlink','hardlink'] as $case) {
    [$id,$job]=ft_push_fixture($body); ft_claim_http();
    if ($case==='missing') unlink(ft_disk($id));
    elseif ($case==='payload') $db->prepare("UPDATE jobs SET payload='{}' WHERE id=?")->execute([$job]);
    elseif (in_array($case,['transfer','size','digest'],true)) {
        $pin=json_decode(ft_job($job)['payload'],true,8,JSON_THROW_ON_ERROR);
        $pin=match ($case) {
            'transfer'=>array_replace($pin,['transfer'=>$id+1]), 'size'=>array_replace($pin,['bytes'=>$size+1]),
            'digest'=>array_replace($pin,['sha256'=>hash('sha256','different')])
        };
        $db->prepare('UPDATE jobs SET payload=? WHERE id=?')->execute([json_encode($pin),$job]);
    } elseif (in_array($case,['symlink','hardlink'],true)) {
        $outside="$root/independent";
        file_put_contents($outside,$body);
        chmod($outside,0600);
        unlink(ft_disk($id));
        ft_check($case==='symlink'?symlink($outside,ft_disk($id)):link($outside,ft_disk($id)),'link fixture');
    }
    else file_put_contents(ft_disk($id),$case==='corrupt'?str_repeat('x',$size):'short');
    ft_same(410,ft_test_http("file_transfer_content.php?job=$job")[0],"content integrity HTTP status for $case");
    ft_same('failed',ft_record($id)['state'],"content integrity transfer state for $case");
    if (in_array($case,['symlink','hardlink'],true)) ft_same($body,file_get_contents($outside),'link target preserved');
}
[$id,$job]=ft_pull_fixture();
$db->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\"]' WHERE id=1");
$ordinary=mp_job_insert($db,1,1,'message','fixture');
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
ft_same(null,ft_claim_http(),'expired unsupported transfer refuses the poll');
ft_same('queued',ft_job($ordinary)['status'],'refused poll leaves other work queued');
ft_same(['ok'=>false,'reason'=>'expired'],json_decode(ft_job($job)['output'],true),'expired unsupported transfer emits only the typed refusal');
$db->prepare("UPDATE jobs SET status='expired' WHERE id=?")->execute([$ordinary]);
$db->exec("UPDATE agents SET capabilities_json='[\"file_transfer\"]' WHERE id=1");
foreach (['unsealed','final_hash','final_size','result_hash','result_bytes','extra'] as $case) {
    [$id,$job]=ft_pull_fixture(); ft_claim_http();
    $url="file_transfer_upload.php?job=$job&offset=0";
    if ($case!=='unsealed') {
        $digest=$case==='final_hash'?str_repeat('a',64):$hash;
        $bytes=$case==='final_size'?$size+1:$size;
        $http=ft_test_http("$url&final=1&bytes=$bytes&sha256=$digest",1,$body)[0];
        ft_same((str_starts_with($case,'final_')?410:200),$http,'final call with body');
    }
    if (!str_starts_with($case,'final_')) {
        $result=match($case) {
            'result_hash'=>array_replace($pullResult,['sha256'=>str_repeat('a',64)]),
            'result_bytes'=>array_replace($pullResult,['bytes'=>$size+1]),
            'extra'=>$pullResult+['debug'=>'discard-fixture-content'], default=>$pullResult};
        ft_same(200,ft_receipt($job,$result),'typed failure receipt stored');
    }
    ft_same('failed',ft_record($id)['state'],"failed pull transfer state for $case");
    ft_same(false,is_file(ft_disk($id)),"failed pull file is unreachable for $case");
    ft_same('error',ft_job($job)['status'],"failed pull job status for $case");
    ft_same(['ok','reason'],array_keys(json_decode(ft_job($job)['output'],true)),'bounded job error');
}
[$id,$job]=ft_push_fixture($body); ft_claim_http();
ft_receipt($job,array_replace($pushResult,['bytes'=>1]));
ft_same('failed',ft_record($id)['state'],'mismatched push receipt state');
ft_same(false,is_file(ft_disk($id)),'mismatched push receipt purges bytes');
[$id,$job]=ft_pull_fixture(); ft_claim_http();
$final="file_transfer_upload.php?job=$job&offset=$size&final=1&bytes=$size&sha256=$hash";
ft_uploaded("file_transfer_upload.php?job=$job",0,$body,200,$size);
ft_same(200,ft_test_http($final,1,'')[0],'seal the verified pull before tampering');
file_put_contents(ft_disk($id),'tail',FILE_APPEND);
ft_same(410,ft_test_http($final,1,'')[0],'changed sealed file retry HTTP status');
ft_same('failed',ft_record($id)['state'],'changed sealed file retry state');
ft_same(false,is_file(ft_disk($id)),'seal retries cannot repair or silently alter a changed sealed file');
[$id,$job]=ft_push_fixture($body); ft_claim_http();
$file=ft_disk($id);
$db->prepare('DELETE FROM file_transfers WHERE id=?')->execute([$id]);
ft_same(404,ft_test_http("file_transfer_content.php?job=$job")[0],'missing running transfer content status');
ft_same(404,ft_receipt($job,$pushResult),'missing running transfer receipt status');
ft_same(['ok'=>false,'reason'=>'transfer_missing'],json_decode(ft_job($job)['output'],true),
    'a missing running transfer produces only a bounded refusal');
touch($file,time()-FT_RETENTION_SECONDS-5);
ft_sweep($db);
[$id,$job]=ft_push_fixture($body);
$file=ft_disk($id);
$db->prepare('DELETE FROM file_transfers WHERE id=?')->execute([$id]);
ft_same(null,ft_claim_http(),'missing transfer poll');
ft_same('error',ft_job($job)['status'],'missing transfer closes only its job');
ft_same('transfer_missing',json_decode(ft_job($job)['output'],true)['reason'],'missing transfer reason');
touch($file,time()-FT_RETENTION_SECONDS-5);
ft_sweep($db);
ft_check(!file_exists($file),'unreferenced job bytes removed');
[$id,$job]=ft_pull_fixture(); ft_claim_http();
$db->exec('UPDATE users SET is_active=0 WHERE id=1');
ft_same(404,ft_test_http("file_transfer_upload.php?job=$job&offset=0",1,$body)[0],'revoked requester cannot write');
$db->exec('UPDATE users SET is_active=1 WHERE id=1');
$db->prepare("UPDATE jobs SET status='expired' WHERE id=?")->execute([$job]);
ft_same(404,ft_test_http("file_transfer_upload.php?job=$job&offset=0",1,$body)[0],'cancelled job upload refusal status');
ft_same(404,ft_receipt($job,$pullResult,'done',$reply),'cancelled job result refusal status');
ft_same(['ok'=>false,'error'=>'Transfer unavailable'],$reply,'cancelled job cannot reopen');
ft_sweep($db);
ft_same('failed',ft_record($id)['state'],'externally closed job transfer state');
ft_same('job_closed',ft_record($id)['reason_code'],'externally closed job transfer reason');
ft_same(false,is_file(ft_disk($id)),'cancel cleanup purges bytes');
ft_same('expired',ft_job($job)['status'],'cancel cleanup preserves closed job status');
ft_same(null,ft_job($job)['output'],'cancel cleanup preserves closed job output');
tenant_unbind(); tenant_bind(2);
$id=ft_request_pull($db,2,2,'C:\\report.txt');
$job=(int)ft_record($id)['job_id'];
[$code,$wire]=ft_test_http('jobs.php',2);
ft_same(200,$code,'second tenant poll HTTP status');
ft_same($job,(int)json_decode($wire,true)['job']['id'],'second tenant claims its own transfer');
$file=ft_disk($id);
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
$db->exec("UPDATE tenants SET status='suspended' WHERE id=2");
ft_same(404,ft_test_http("file_transfer_upload.php?job=$job&offset=0",2,$body)[0],'suspended tenant cannot write');
$CONFIG['file_transfer']['storage_dir']="$root/missing";
ft_refused(fn()=>ft_sweep($db),503);
// Hold due work in two tenants on an unavailable volume. The independent sweep logs only once.
tenant_unbind(); tenant_bind(1);
$CONFIG['file_transfer']['storage_dir']=$storage;
$otherDue=ft_begin_push($db,1,1,'tick',0);
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$otherDue]);
tenant_unbind(); tenant_bind(2);
$beforeLog=count(ft_test_errors($app));
rename($storage,"$root/offline");
try {
    $tick=ft_test_tick($app);
    ft_same(0,$tick['internal_error'],'sweep failure preserves script-run error count');
    ft_same('ok',$db->query("SELECT last_exit FROM cron_heartbeats WHERE job_name='script_run_reconcile'")->fetchColumn(),
        'sweep failure preserves script-run heartbeat');
    ft_same(['File transfer cleanup pending.'],array_slice(ft_test_errors($app),$beforeLog),'one fixed warning for all tenants');
} finally { rename("$root/offline",$storage); }
tenant_unbind(); tenant_bind(1); ft_sweep($db); tenant_unbind(); tenant_bind(2);
ft_same('receiving',ft_record($id)['state'],'pending erasure transfer state');
ft_same(null,ft_record($id)['purged_at'],'unavailable storage preserves proof of pending erasure');
ft_same(true,is_file($file),'pending erasure retains the file');
$CONFIG['file_transfer']['storage_dir']=$storage;
ft_sweep($db);
ft_same('expired',ft_record($id)['state'],'suspended tenant cleanup retries successfully');
ft_same(false,is_file($file),'suspended tenant cleanup erases the file');
$db->exec("UPDATE tenants SET status='active' WHERE id=2");
tenant_unbind(); tenant_bind(1);
[$id,$job]=ft_pull_fixture(); ft_claim_http();
$file=ft_disk($id);
$sparse=fopen($file,'r+b'); ftruncate($sparse,FT_MAX_BYTES); fclose($sparse);
clearstatcache(true,$file);
$db->prepare('UPDATE file_transfers SET stored_bytes=? WHERE id=?')->execute([FT_MAX_BYTES,$id]);
ft_same(413,ft_test_http("file_transfer_upload.php?job=$job&offset=".FT_MAX_BYTES,1,'x')[0],'over-limit upload HTTP status');
ft_same(FT_MAX_BYTES,filesize($file),'total limit before writing');
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
ft_sweep($db);
ft_same('expired',ft_record($id)['state'],'expiry closes transfer');
ft_same('expired',ft_job($job)['status'],'expiry cancels unfinished job');
ft_same(false,file_exists($file),'expiry erases bytes');
$db->exec("SET time_zone='-07:00'");
$id=ft_begin_push($db,1,1,'sample',0);
$row=ft_record($id);
ft_same(FT_RETENTION_SECONDS,strtotime($row['expires_at'].' UTC')-strtotime($row['created_at'].' UTC'),
    'creation and expiry use the same UTC clock');
$db->exec("SET time_zone='+00:00'");
$db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
ft_sweep($db);
$ids=[];
$id=ft_begin_push($db,1,1,'cancel.txt',1);
ft_append_browser_chunk($db,1,$id,0,'x');
$db->exec("UPDATE users SET role='tech' WHERE id=1");
ft_refused(fn()=>ft_cancel($db,1,$id),404);
$db->exec("UPDATE users SET role='admin' WHERE id=1");
$CONFIG['file_transfer']['storage_dir']="$root/missing";
ft_refused(fn()=>ft_cancel($db,1,$id),503);
ft_same('failed',ft_record($id)['state'],'offline cancellation revokes access');
ft_same(null,ft_record($id)['purged_at'],'offline cancellation records incomplete erasure');
ft_same(true,file_exists(ft_disk($id)),'offline cancellation retains pending bytes');
$CONFIG['file_transfer']['storage_dir']=$storage;
ft_sweep($db); ft_cancel($db,1,$id);
ft_same(null,ft_record($id)['job_id'],'cancel an abandoned browser upload before mint');
ft_same('cancelled',ft_record($id)['reason_code'],'abandoned browser upload reason');
ft_same(false,is_file(ft_disk($id)),'abandoned upload erasure');
[$id,$job]=ft_push_fixture($body); ft_claim_http();
$device=li_test_row($db,'SELECT * FROM agents WHERE id=?',[1]);
$opened=ft_content($db,$device,$job);
ft_cancel($db,1,$id);
ft_same(0,fstat($opened['handle'])['nlink'],'cancellation unlinks an open send');
ft_same('error',ft_job($job)['status'],'cancellation closes open send job');
ft_same(404,ft_receipt($job,$pushResult),'a late success cannot undo cancellation');
ft_refused(fn()=>ft_stream_progress($db,$device,$job,$id),404);
fclose($opened['handle']);
$id=ft_begin_push($db,1,1,'resume.txt',$size);
ft_append_browser_chunk($db,1,$id,0,substr($body,0,3));
ft_refused(fn()=>ft_complete_push($db,1,$id,$hash),409);
ft_append_browser_chunk($db,1,$id,3,substr($body,3));
$job=ft_complete_push($db,1,$id,$hash);
ft_same('queued',ft_job($job)['status'],'resuming an early finish mints a normal push');
ft_same('queued',ft_record($id)['state'],'resumed transfer state');
ft_cancel($db,1,$id);
foreach (['uploading','queued','delivering','receiving'] as $state) {
    if ($state==='uploading') {
        $id=ft_begin_push($db,1,1,'report.txt',$size); $job=null;
    } elseif ($state==='delivering') {
        [$id,$job]=ft_push_fixture($body); ft_claim_http();
    } else {
        [$id,$job]=ft_pull_fixture();
        if ($state==='receiving') ft_claim_http();
    }
    $disk=ft_disk($id);
    ft_same($state,ft_record($id)['state'],'stall case starts in '.$state);
    $old=$db->prepare('UPDATE file_transfers SET created_at=TIMESTAMPADD(HOUR,-2,UTC_TIMESTAMP()),
        last_progress_at=TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP()) WHERE id=?');
    $old->execute([-(FT_IDLE_SECONDS-10),$id]);
    $before=ft_record($id)['last_progress_at'];
    if ($state==='uploading') ft_append_browser_chunk($db,1,$id,0,$body);
    if ($state==='receiving') ft_uploaded("file_transfer_upload.php?job=$job",0,$body,200,$size);
    if ($state==='delivering') {
        ft_same(416,ft_test_http("file_transfer_content.php?job=$job",1,null,['Range: bytes=999-'])[0],'invalid range status');
        ft_same($before,ft_record($id)['last_progress_at'],'invalid range produces no progress');
        ft_same(206,ft_test_http("file_transfer_content.php?job=$job",1,null,['Range: bytes=1-'])[0],'stream bytes');
        // The client can finish reading Content-Length before the server commits its final progress checkpoint.
        ft_same(400,ft_test_http('file_transfer_content.php?job=0')[0],'serial HTTP fixture completed the stream');
    }
    ft_sweep($db);
    $row=ft_record($id);
    ft_same($state,$row['state'],"active $state transfer stays open");
    if ($state!=='queued') ft_check($row['last_progress_at']>$before,
        "progress clock for $state advances beyond $before (observed {$row['last_progress_at']})");
    $old->execute([-(FT_IDLE_SECONDS-10),$id]);
    $before=ft_record($id)['last_progress_at'];
    if ($state==='uploading') ft_append_browser_chunk($db,1,$id,0,$body);
    if ($state==='receiving') ft_uploaded("file_transfer_upload.php?job=$job",0,$body,200,$size);
    ft_same($before,ft_record($id)['last_progress_at'],'retries do not renew the activity window');
    $old->execute([-FT_IDLE_SECONDS-1,$id]);
    ft_sweep($db); ft_sweep($db);
    ft_same('failed',ft_record($id)['state'],"stalled $state transfer state");
    ft_same('stalled',ft_record($id)['reason_code'],"stalled $state transfer reason");
    ft_same(false,is_file($disk),"stall purges $state bytes");
    if ($job!==null) {
        ft_same('error',ft_job($job)['status'],"stall closes $state job");
        ft_same(['ok'=>false,'reason'=>'stalled'],json_decode(ft_job($job)['output'],true),"stalled $state job output");
    }
    $count=$db->prepare("SELECT COUNT(*) FROM audit_log WHERE action='file_transfer_result' AND detail LIKE ?");
    $count->execute(["transfer=$id %reason=stalled%"]);
    ft_same(1,(int)$count->fetchColumn(),'one stall audit');
    // Each stalled state frees the same device immediately.
    [$id,$job]=ft_pull_fixture();
    $disk=ft_disk($id);
    $denied=ft_refused(fn()=>ft_cancel($db,4,$id),404);
    $missing=ft_refused(fn()=>ft_cancel($db,4,999999),404);
    ft_same($missing->getMessage(),$denied->getMessage(),'same-tenant refusal message matches missing');
    ft_same($missing->bytes,$denied->bytes,'same-tenant refusal byte count matches missing');
    tenant_unbind(); tenant_bind(2);
    $denied=ft_refused(fn()=>ft_cancel($db,2,$id),404);
    $missing=ft_refused(fn()=>ft_cancel($db,2,999999),404);
    ft_same($missing->getMessage(),$denied->getMessage(),'foreign-tenant refusal message matches missing');
    ft_same($missing->bytes,$denied->bytes,'foreign-tenant refusal byte count matches missing');
    tenant_unbind(); tenant_bind(1);
    if ($state==='receiving') ft_claim_http();
    ft_cancel($db,1,$id); ft_cancel($db,1,$id);
    ft_same('cancelled',ft_record($id)['reason_code'],'owner cancellation reason');
    ft_same('failed',ft_record($id)['state'],'owner cancellation transfer state');
    ft_same(false,is_file($disk),'owner cancellation erases bytes');
    ft_same('error',ft_job($job)['status'],'owner cancellation job status');
    ft_same(['ok'=>false,'reason'=>'cancelled'],json_decode(ft_job($job)['output'],true),'owner cancellation job output');
    $count->execute(["transfer=$id %reason=cancelled%"]);
    ft_same(1,(int)$count->fetchColumn(),'repeated cancellation records exactly one audit');
}
foreach ([1,3,4,5] as $agentId) $ids[]=ft_begin_push($db,$agentId,1,'sample',1);
ft_refused(fn()=>ft_begin_push($db,6,1,'sample',1),429);
foreach ($ids as $id) $db->prepare('UPDATE file_transfers SET expires_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
ft_sweep($db);
// Simulate retained full-size completed files. MySQL reservations determine the remaining capacity.
for ($n=0; $n<intdiv(FT_TENANT_BYTES,FT_MAX_BYTES); $n++) {
    [$id,$job]=ft_pull_fixture(); ft_claim_http();
    $empty=hash('sha256','');
    ft_test_http("file_transfer_upload.php?job=$job&offset=0&final=1&bytes=0&sha256=$empty",1,'');
    ft_same(200,ft_receipt($job,['ok'=>true,'bytes'=>0,'sha256'=>$empty,'name'=>'report.txt']),'zero-byte pull');
    $db->prepare('UPDATE file_transfers SET file_bytes=?,stored_bytes=? WHERE id=?')->execute([FT_MAX_BYTES,FT_MAX_BYTES,$id]);
}
ft_refused(fn()=>ft_request_pull($db,1,1,'C:\\report.txt'),429);
$CONFIG['file_transfer']['storage_dir']="$root/missing";
ft_refused(fn()=>ft_begin_push($db,1,1,'sample',0),503);
ft_check(!is_dir("$root/missing"),'never create the base');
foreach ([$app,"$app/public",$root] as $unsafe) {
    $CONFIG['file_transfer']['storage_dir']=$unsafe;
    ft_refused(fn()=>ft_begin_push($db,1,1,'sample',0),503);
}
$disclosures=$db->query('SELECT detail FROM audit_log UNION ALL SELECT payload FROM jobs UNION ALL SELECT output FROM jobs')->fetchAll(PDO::FETCH_COLUMN);
foreach ($disclosures as $text) {
    foreach ([$body,base64_encode($body),bin2hex($body),'discard-fixture-content'] as $forbidden) {
        ft_check(!str_contains((string)$text,$forbidden),'no bytes or free-form result in durable evidence');
    }
}
echo "File transfer MySQL and HTTP tests passed\n";
