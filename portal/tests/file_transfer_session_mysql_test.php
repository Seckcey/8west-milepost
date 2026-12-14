<?php
/** Real sessions, multipart uploads and attachment responses in a disposable two-tenant portal. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';
[$db,$dbConfig]=ft_test_database();
$root=core_test_root();
$app="$root/app";
$storage="$root/store";
mkdir($storage,0700);
mkdir("$root/sessions",0700);
foreach (glob(__DIR__.'/../lib/*.php') as $file) core_test_put("$app/lib/".basename($file),file_get_contents($file));
foreach (['file_transfer','file_transfer_api','job_status','agent_jobs'] as $page) {
    core_test_put("$app/public/$page.php",file_get_contents(__DIR__."/../public/$page.php"));
}
$settings=['db'=>$dbConfig,'tenancy'=>['mode'=>'pool'],'force_https'=>true,'app_secret'=>bin2hex(random_bytes(32)),
    'file_transfer'=>['storage_dir'=>$storage]];
core_test_put("$app/config/config.php",'<?php $c='.var_export($settings,true).';
    if (is_file(__DIR__."/disabled")) $c["file_transfer"]["enabled"]=false;
    if (is_file(__DIR__."/empty")) $c["file_transfer"]["pilot_computers"]=[];
    if (is_file(__DIR__."/removed")) $c["file_transfer"]["pilot_computers"][1]=[3];
    if (is_file(__DIR__."/malformed")) $c["file_transfer"]["pilot_computers"][2]=["2"];
    if (is_file(__DIR__."/unavailable")) $c["file_transfer"]["storage_dir"]="";
    return $c;');
require_once "$app/lib/auth.php";
require_once "$app/lib/tenancy.php";
require_once "$app/lib/file_transfer.php";
li_test_schema($db);
mp_test_execute_sql_file($db,mp_test_migration('2026-12-10_file_transfers.sql'));
foreach (['users','clients','audit_log'] as $table) $db->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED DEFAULT 1");
$db->exec("ALTER TABLE agents ADD tenant_id INT UNSIGNED DEFAULT 1, ADD capabilities_json JSON");
$db->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$db->exec("CREATE TABLE tool_actions(id VARCHAR(64), tenant_id INT, display_name VARCHAR(64))");
$db->exec("CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)");
foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-08-10_phase7_t2_tenancy.sql'))) as $sql) {
    if (preg_match('/^INSERT IGNORE INTO tenants \(/im',$sql)) $db->exec($sql);
}
$db->exec("INSERT INTO tenants(id,slug,name) VALUES(2,'two','Two')");
$db->exec("INSERT INTO users(id,tenant_id,username,password_hash,role,full_name) VALUES
    (1,1,'one','','admin','Alex'),(2,2,'two','','admin','Other'),(3,1,'three','','tech','Tech'),(4,1,'four','','admin','Sam')");
$db->exec("INSERT INTO clients(id,tenant_id,name) VALUES(1,1,'One'),(2,2,'Two')");
$insert=$db->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,display_name,os_name,
    agent_version,capabilities_json,last_seen_at) VALUES(?,?,?,UUID(),?,'Test computer','Windows','1.32.0','[\"file_transfer\"]',UTC_TIMESTAMP())");
foreach (range(1,8) as $id) {
    $tenant=$id===2?2:1;
    $insert->execute([$id,$tenant,$id===7?null:$tenant,bin2hex(random_bytes(32))]);
}
$setPlatform=$db->prepare('UPDATE agents SET os_name=? WHERE id=?');
$setPlatform->execute(['macOS',8]);
$insert->execute([9,1,1,bin2hex(random_bytes(32))]);
$setPlatform->execute(['Linux',9]);
$insert->execute([10,1,1,bin2hex(random_bytes(32))]);
$setPlatform->execute(['Unknown',10]);
$cookie=$csrf=[];
foreach ([1,3,4] as $uid) {
    $sid=bin2hex(random_bytes(16));
    $csrf[$uid]=bin2hex(random_bytes(32));
    $cookie[$uid]=['Cookie: EIGHTWEST_RMM='.$sid];
    core_test_put("$root/sessions/sess_$sid",'uid|'.serialize($uid).'auth_origin|'.serialize('local').'csrf|'.serialize($csrf[$uid]));
}
$address=ft_test_http_start($app,['-d',"session.save_path=$root/sessions",'-d','session.serialize_handler=php',
    '-d','output_buffering=4096','-d','upload_max_filesize=2M','-d','post_max_size=8M','-d','memory_limit=128M']);

function session_files_page(int $id): string
{
    global $cookie;
    [$code,$body]=ft_test_request("file_transfer.php?id=$id",'GET',null,$cookie[1]);
    ft_same(200,$code,'administrator Files page');
    ft_check(str_contains($body,'id="ft-history"'),'history available');
    return $body;
}

function session_call(int $expected, array $fields=[], int $user=1, ?string $chunk=null, array $extra=[]): array
{
    global $address,$cookie,$csrf;
    $headers=array_merge($cookie[$user] ?? [],$extra);
    $route='file_transfer_api.php';
    $action=$fields['action'] ?? null;
    $body=null;
    if ($action===null) {
        $route.='?'.http_build_query($fields+['agent'=>1]);
    } else {
        $fields+=['csrf'=>$csrf[$user] ?? ''];
        if ($chunk===null) {
            $headers[]='Content-Type: application/x-www-form-urlencoded';
            $body=http_build_query($fields);
        } else {
            $boundary=bin2hex(random_bytes(16));
            $headers[]='Content-Type: multipart/form-data; boundary='.$boundary;
            $body='';
            foreach ($fields as $key=>$value) {
                if ($value===null) continue;
                $body.="--$boundary\r\nContent-Disposition: form-data; name=\"$key\"\r\n\r\n$value\r\n";
            }
            $body.="--$boundary\r\nContent-Disposition: form-data; name=\"chunk\"; filename=\"part\"\r\n"
                ."Content-Type: application/octet-stream\r\n\r\n$chunk\r\n--$boundary--\r\n";
        }
    }
    if ($chunk!==null) {
        // Read an early refusal while sending, even if PHP closes before the last write.
        $request=curl_init("http://$address/$route");
        curl_setopt_array($request,[CURLOPT_POSTFIELDS=>$body,CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>30,
            CURLOPT_NOPROXY=>'*',CURLOPT_HTTPHEADER=>[...$headers,'X-Forwarded-Proto: https','Expect:']]);
        $wire=curl_exec($request);
        $status=curl_getinfo($request,CURLINFO_RESPONSE_CODE);
        ft_check(is_string($wire),'multipart response: '.curl_error($request));
        $reply=[];
    } else {
        [$status,$wire,$reply]=ft_test_request($route,$action===null?'GET':'POST',$body,$headers);
    }
    ft_same($expected,$status,($action ?? 'list')." status for user $user");
    if ($status===403) return [$wire,$reply,strlen($body)];
    if ($action==='download' && ($status===200 || isset($fields['frame']))) return [$wire,$reply];
    $data=json_decode($wire,true,16,JSON_THROW_ON_ERROR);
    ft_same($status===200,$data['ok'],$action.' result');
    return $data;
}

function session_transfer(int $id): array
{
    global $db;
    return li_test_row($db,'SELECT * FROM file_transfers WHERE id=?',[$id]);
}

function session_denied_page(int $uid, int $id): void
{
    global $cookie;
    [$code,$body]=ft_test_request("file_transfer.php?id=$id",'GET',null,$cookie[$uid] ?? []);
    ft_same([404,''],[$code,$body],'indistinguishable page refusal');
}

$begin=['action'=>'send_begin','agent'=>1,'confirm'=>'Test computer','name'=>'sample.bin','bytes'=>3];
$get=['action'=>'get_request','agent'=>1,'confirm'=>' TEST COMPUTER ','path'=>'C:\Reports\café.txt'];
foreach ([0=>401,3=>404,1=>405] as $uid=>$status) {
    ft_same($status,ft_test_request('file_transfer_api.php','PUT',null,$cookie[$uid] ?? [])[0],'auth before method');
}
foreach ([0=>401,3=>404] as $uid=>$status) {
    session_denied_page($uid,1);
    session_call($status,[],$uid);
    session_call($status,['csrf'=>'wrong']+$begin,$uid);
    session_call($status,$get,$uid);
}
foreach ([2,7,8,9,10] as $id) {
    session_denied_page(1,$id);
    session_call(404,['agent'=>$id]);
    session_call(404,['agent'=>$id]+$begin);
    session_call(404,['agent'=>$id]+$get);
}
foreach (['send_begin','send_chunk','send_finish','get_request','cancel','download'] as $action) {
    foreach ([null,'wrong'] as $token) session_call(403,['action'=>$action,'csrf'=>$token,'agent'=>2,'transfer'=>1]);
}
$db->exec('UPDATE agents SET is_archived=1 WHERE id=1');
session_denied_page(1,1);
session_call(404,$get);
$db->exec('UPDATE agents SET is_archived=0,client_id=2 WHERE id=1');
session_denied_page(1,1);
session_call(404);
session_call(404,$begin);
session_call(404,$get);
$db->exec('UPDATE agents SET client_id=1 WHERE id=1');
foreach ([$begin,$get] as $fields) {
    ft_same('confirm',session_call(400,['confirm'=>'wrong']+$fields)['problem'],'confirm on both requests');
}
foreach (['relative'=>'format','C:\Reports\private.key'=>'protected'] as $path=>$problem) {
    ft_same($problem,session_call(400,['path'=>$path]+$get)['problem'],'path problem');
}
session_call(400,['name'=>'CON']+$begin);
session_call(413,['bytes'=>FT_MAX_BYTES+1]+$begin);
session_call(400,['bytes'=>[]]+$begin);
session_call(400,['action'=>'unknown','agent'=>1]);
$db->prepare('UPDATE agents SET last_seen_at=NULL WHERE id=?')->execute([1]);
ft_same(false,session_call(200)['computer']['online'],'offline');
$offline=session_files_page(1);
ft_check(str_contains($offline,'This computer is offline. Try again when it is online.')
    && !str_contains($offline,'needs Milepost agent') && str_contains($offline,'<div class="ft-cards">'),'offline first paint');
session_call(409,$begin);
session_call(409,$get);
$version=$db->prepare('UPDATE agents SET agent_version=? WHERE id=1');
foreach (['1.31.0'=>'1.31.0',''=>'no version reported','1.32.bad'=>'no version reported'] as $reported=>$label) {
    $version->execute([$reported]);
    $computer=session_call(200)['computer'];
    ft_same('too_old',$computer['state'],'missing, malformed or old version');
    ft_same($label==='no version reported'?'':$label,$computer['agent_version'],'reported version for the notice');
    $oldPage=session_files_page(1);
    ft_check(str_contains($oldPage,"This computer needs Milepost agent 1.32.0 or newer. It has $label.")
        && !str_contains($oldPage,'This computer is offline.'),'upgrade notice wins over offline');
    $visible=preg_replace('~<template id="ft-forms">.*?</template>~s','',$oldPage);
    ft_check(!str_contains($visible,'id="ft-send"') && !str_contains($visible,'id="ft-get"'),'no active forms on first paint');
}
$version->execute(['1.31.0']);
$db->prepare('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=?')->execute([1]);
$oldComputer=session_call(200)['computer'];
ft_same(false,$oldComputer['ready'],'old agent');
ft_same('too_old',$oldComputer['state'],'old agent state');
session_call(409,$begin);
session_call(409,$get);
$version->execute(['1.32.0']);
$capabilities=$db->prepare('UPDATE agents SET capabilities_json=? WHERE id=1');
$capabilities->execute(['[]']);
ft_same('not_reported',session_call(200)['computer']['state'],'missing advertisement');
ft_check(str_contains(html_entity_decode(session_files_page(1)),"hasn't said it can transfer files yet"),'waiting first paint');
session_call(409,$begin);
session_call(409,$get);
$capabilities->execute(['["file_transfer"]']);
touch("$app/config/unavailable");
session_call(503,$begin);
session_call(503,$get);
unlink("$app/config/unavailable");
ft_same(0,(int)$db->query('SELECT COUNT(*) FROM file_transfers')->fetchColumn(),'no transfer created by refusals');
ft_same(0,(int)$db->query('SELECT COUNT(*) FROM jobs')->fetchColumn(),'no job created by refusals');
ft_same([],glob("$storage/*"),'no files or directories created by refusals');

$initial=session_call(200);
ft_same(['name'=>'Test computer','online'=>true,'agent_version'=>'1.32.0','ready'=>true,'state'=>'ready'],$initial['computer'],'computer');
ft_same(['max_bytes'=>FT_MAX_BYTES,'chunk_bytes'=>FT_CHUNK_BYTES,'send_dir'=>FT_SEND_DIR],$initial['limits'],'limits');
ft_same([],$initial['transfers'],'empty list');
// Enroll a new Windows computer after setup, without adding it to any configuration.
$insert->execute([11,1,1,bin2hex(random_bytes(32))]);
foreach ([1,11] as $computerId) {
    foreach ([null,'empty','removed','malformed'] as $flag) {
        if ($flag!==null) touch("$app/config/$flag");
        session_files_page($computerId);
        ft_same($initial['computer'],session_call(200,['agent'=>$computerId])['computer'],'unchanged support');
        foreach ([$begin,$get] as $request) {
            $created=session_call(200,['agent'=>$computerId]+$request)['transfer'];
            if ($request===$begin) {
                session_call(200,['action'=>'send_chunk','transfer'=>$created,'offset'=>0],1,'abc');
                session_call(200,['action'=>'send_finish','transfer'=>$created,'sha256'=>hash('sha256','abc')]);
            }
            $queued=session_transfer($created);
            ft_same($computerId,(int)$queued['agent_id'],'original computer');
            ft_same('queued',$queued['state'],'job queued');
            ft_check((int)$queued['job_id']>0,'job created');
            session_call(200,['action'=>'cancel','transfer'=>$created]);
        }
        if ($flag!==null) unlink("$app/config/$flag");
    }
}
$push=session_call(200,$begin)['transfer'];
$part=['action'=>'send_chunk','transfer'=>$push,'offset'=>0];
$finish=['action'=>'send_finish','transfer'=>$push,'sha256'=>hash('sha256','abc')];
$cancel=['action'=>'cancel','transfer'=>$push];
$before=session_transfer($push);
ft_same(200,ft_test_request("file_transfer_api.php?agent=1&action=cancel&transfer=$push",'GET',null,$cookie[1])[0],'GET lists only');
ft_same($before,session_transfer($push),'GET cannot cancel');
foreach ([null,'wrong'] as $token) session_call(403,['csrf'=>$token]+$part,1,'abc');
session_call(409,$get);
session_call(404,$cancel,4);
session_call(404,$part,4,'ab');
session_call(404,$finish,4);
session_call(400,$part);
session_call(413,$part,1,str_repeat('a',FT_CHUNK_BYTES+1));
session_call(413,$part,1,str_repeat('a',2*1024*1024+1));
ft_same($before,session_transfer($push),'rejected parts leave the upload untouched');
ft_same(0,session_call(409,['offset'=>1]+$part,1,'a')['bytes'],'gap');
ft_same(2,session_call(200,$part,1,'ab')['bytes'],'first chunk');
ft_same(2,session_call(200,$part,1,'ab')['bytes'],'replay');
ft_same(2,session_call(409,$part,1,'ax')['bytes'],'conflicting replay');
ft_same(2,session_call(409,$finish)['bytes'],'early finish');
ft_same(3,session_call(200,['offset'=>2]+$part,1,'c')['bytes'],'last chunk');
ft_same(['ok'=>true],session_call(200,$finish),'finish');
session_call(200,$finish);
$pushJob=session_transfer($push)['job_id'];
session_call(200,$cancel);
ft_same('cancelled',session_call(200)['transfers'][0]['reason'],'cancel before pickup');

$bad=session_call(200,$begin)['transfer'];
$disk="$storage/1/".session_transfer($bad)['storage_name'];
session_call(200,['transfer'=>$bad]+$part,1,'bad');
session_call(410,['transfer'=>$bad]+$finish);
ft_check(!file_exists($disk),'bad digest removes stored data');
$empty=session_call(200,['bytes'=>0]+$begin)['transfer'];
session_call(200,['transfer'=>$empty,'sha256'=>hash('sha256','')]+$finish);
$db->prepare('UPDATE jobs SET picked_at=UTC_TIMESTAMP(),status="running" WHERE id=?')->execute([session_transfer($empty)['job_id']]);
$db->prepare("UPDATE file_transfers SET state='delivering' WHERE id=?")->execute([$empty]);
session_call(200,['transfer'=>$empty]+$cancel);
ft_same('cancelled_after_pickup',session_call(200)['transfers'][0]['reason'],'cancel after pickup');

$pull=session_call(200,$get)['transfer'];
$download=['action'=>'download','transfer'=>$pull];
session_call(404,$download);
$job=(int)session_transfer($pull)['job_id'];
tenant_bind(1);
$agent=li_test_row($db,'SELECT * FROM agents WHERE id=?',[1]);
ft_active($db,static function () use ($db,$job): void {
    ft_check(ft_claim_locked($db,1,$job),'claim pull');
    $db->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$job]);
});
$bytes="fixture-content-only\0".random_bytes(131073);
$size=strlen($bytes);
$digest=hash('sha256',$bytes);
ft_upload($db,$agent,$job,0,$bytes,$size,$digest);
ft_apply_result($db,$agent,$job,'done',0,json_encode(['ok'=>true,'bytes'=>$size,'sha256'=>$digest,'name'=>'café.txt']));
session_call(409,['transfer'=>$pull]+$cancel);
session_call(404,$download,4);
session_call(404,$download,3);
session_call(401,$download,0);
foreach ([0=>401,3=>404] as $user=>$status) {
    [$text,$headers]=session_call($status,['frame'=>1]+$download,$user);
    ft_same((string)$status,$text,'frame receives only the refusal status');
    ft_same('SAMEORIGIN',$headers['x-frame-options'],'only the same origin can frame a refusal');
    ft_same("default-src 'none'; frame-ancestors 'self'",$headers['content-security-policy'],'inert refusal');
    ft_same('text/plain; charset=utf-8',$headers['content-type'],'plain text refusal');
}
session_call(403,['frame'=>1,'csrf'=>'wrong']+$download);
$mine=session_call(200)['transfers'][0];
ft_same($get['path'],$mine['path'],'requester sees path');
ft_same(true,$mine['mine'],'requester');
$other=session_call(200,[],4)['transfers'][0];
ft_same(false,$other['mine'],'same tenant admin');
ft_same('Alex',$other['requester_name'],'requester name');
ft_same('café.txt',$other['name'],'basename');
ft_same($size,$other['bytes'],'length');
ft_same(['id','direction','state','reason','name','bytes','stored_bytes','requester_name','mine','created_at','expires_at'],
    array_keys($other),'no path, job, digest or storage details');

$active=session_call(200,$begin)['transfer'];
// A supplied alternate agent cannot redirect a transfer away from its archived computer.
$archive=$db->prepare('UPDATE agents SET is_archived=? WHERE id=1');
$archive->execute([1]);
foreach ([$begin,$get,$download,['transfer'=>$active]+$finish,['transfer'=>$active]+$cancel] as $fields) {
    session_call(404,$fields+['agent'=>3]);
}
session_call(404,['transfer'=>$active,'agent'=>3]+$part,1,'abc');
$archive->execute([0]);
touch("$app/config/disabled");
session_denied_page(1,1);
session_call(404);
session_call(404,$get);
session_call(404,$begin);
session_call(404,$download);
session_call(404,['transfer'=>$active]+$part,1,'abc');
session_call(404,['transfer'=>$active]+$finish);
session_call(404,['transfer'=>$active]+$cancel,4);
session_call(200,['transfer'=>$active]+$cancel);
ft_same('cancelled',session_transfer($active)['reason_code'],'only requester can cancel while off');
unlink("$app/config/disabled");
ft_same('ready',session_transfer($pull)['state'],'refused opens leave ready state');
touch("$app/config/unavailable");
session_call(503,$download);
ft_same('503',session_call(503,['frame'=>1]+$download)[0],'storage refusal in frame');
unlink("$app/config/unavailable");
for ($i=0;$i<2;$i++) {
    [$body,$headers]=session_call(200,$i?['frame'=>1]+$download:$download,1,null,$i?['Range: bytes=1-']:[]);
    ft_same($bytes,$body,'byte-exact complete response');
    ft_same((string)$size,$headers['content-length'],'length');
    ft_same('application/octet-stream',$headers['content-type'],'octet-stream');
    ft_same('nosniff',$headers['x-content-type-options'],'nosniff');
    ft_same("sandbox; default-src 'none'",$headers['content-security-policy'],'sandbox');
    ft_check(str_contains($headers['cache-control'],'no-store'),'no caching');
    ft_check(preg_match('/^attachment; filename="[a-zA-Z0-9._-]+"; filename\*=UTF-8\'\'caf%C3%A9\.txt$/D',
        $headers['content-disposition'])===1,'ASCII fallback and UTF-8 attachment');
}
$audit=$db->prepare('SELECT action,detail FROM audit_log WHERE tenant_id=1 AND user_id=1 AND agent_id=1 AND detail LIKE ? ORDER BY id');
$audit->execute(["transfer=$pull %"]);
$events=$audit->fetchAll();
ft_same(['file_transfer_request','file_transfer_result','file_transfer_download','file_transfer_download'],
    array_column($events,'action'),'one audit per authorized open');
ft_check(!str_contains(json_encode($events),'fixture-content-only'),'content absent from audit');
file_put_contents("$storage/1/".session_transfer($pull)['storage_name'],'changed');
session_call(410,$download);
$missing=session_call(200,$begin)['transfer'];
unlink("$storage/1/".session_transfer($missing)['storage_name']);
session_call(410,['transfer'=>$missing]+$part,1,'abc');
$pending=session_call(200,$begin)['transfer'];
touch("$app/config/unavailable");
session_call(503,['transfer'=>$pending]+$cancel);
ft_same('cancelled',session_transfer($pending)['reason_code'],'storage failure does not restore access');
unlink("$app/config/unavailable");
ft_sweep($db);
session_call(200,['transfer'=>$pending]+$cancel);

foreach (['job_status.php?agent=1','agent_jobs.php?id=1'] as $url) {
    [$status,$wire]=ft_test_request($url,'GET',null,$cookie[3]);
    ft_same(200,$status,'technician command list');
    ft_same([],json_decode($wire,true)['jobs'],'neither direction appears in commands');
}
foreach ([$pushJob,$job] as $jobId) {
    ft_same(404,ft_test_request("agent_jobs.php?id=1&job=$jobId",'GET',null,$cookie[3])[0],'no command detail');
}
$ids=[];
foreach ([3,4,5,6] as $id) $ids[]=session_call(200,['agent'=>$id]+$begin)['transfer'];
session_call(429,$begin);
session_call(429,$get);
foreach ($ids as $id) session_call(200,['transfer'=>$id]+$cancel);
$recent=session_call(200)['transfers'];
ft_same($pending,$recent[0]['id'],'other computers excluded');
$old=session_call(200,$get)['transfer'];
$oldJob=(int)session_transfer($old)['job_id'];
ft_active($db,static function () use ($db,$oldJob): void {
    ft_check(ft_claim_locked($db,1,$oldJob),'claim second pull');
    $db->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$oldJob]);
});
ft_upload($db,$agent,$oldJob,0,$bytes,$size,$digest);
ft_apply_result($db,$agent,$oldJob,'done',0,json_encode(['ok'=>true,'bytes'=>$size,'sha256'=>$digest,'name'=>'café.txt']));
$oldFile="$storage/1/".session_transfer($old)['storage_name'];
ft_check(is_file($oldFile),'fetched file stored');
$db->prepare("UPDATE file_transfers SET created_at=UTC_TIMESTAMP()-INTERVAL 25 HOUR,expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=?")->execute([$old]);
ft_sweep($db);
ft_check(!file_exists($oldFile),'expired file removed');
ft_same('expired',array_column(session_call(200)['transfers'],'state','id')[$old],'deleted file remains in history');
$db->prepare("UPDATE file_transfers SET created_at=UTC_TIMESTAMP()-INTERVAL 49 HOUR WHERE id=?")->execute([$old]);
ft_check(!in_array($old,array_column(session_call(200)['transfers'],'id'),true),'only last 2 days');
$db->prepare('UPDATE file_transfers SET tenant_id=2 WHERE id=?')->execute([$bad]);
ft_check(!in_array($bad,array_column(session_call(200)['transfers'],'id'),true),'even a stale foreign row for this device is excluded');
tenant_unbind();
$foreign=tenant_scope(2,static fn()=>ft_begin_push($db,2,2,'other.txt',1));
tenant_bind(1);
session_call(404,['transfer'=>$foreign]+$cancel);
session_call(404,['transfer'=>$foreign]+$part,1,'a');
session_call(404,['transfer'=>$foreign]+$finish);
session_call(404,['transfer'=>$foreign]+$download);
for ($i=0;$i<21;$i++) {
    $id=ft_begin_push($db,1,1,'entry.txt',1);
    ft_cancel($db,1,$id);
}
$last=session_call(200)['transfers'];
ft_same(20,count($last),'list bound');
ft_same($id,$last[0]['id'],'newest first');
$large=session_call(200,$begin)['transfer'];
session_call(200,['transfer'=>$large]+$part,1,'a');
ft_same([],ft_test_errors($app),'no PHP errors');
[$refusal,,$length]=session_call(403,['transfer'=>$large,'offset'=>1]+$part,1,str_repeat('a',8*1024*1024+1));
ft_same('Invalid CSRF token. Go back and try again.',$refusal,'post_max_size discarded the valid token');
ft_same(1,(int)session_transfer($large)['stored_bytes'],'oversized POST cannot change stored bytes');
$warnings=ft_test_errors($app);
ft_same(1,count($warnings),'one post_max_size warning only');
ft_check(preg_match("/^PHP Warning:  (?:PHP Request Startup: )?POST Content-Length of $length bytes exceeds the limit of 8388608 bytes in Unknown on line 0$/D",$warnings[0])===1,
    'expected oversized POST warning');
echo "file transfer session MySQL tests passed\n";
