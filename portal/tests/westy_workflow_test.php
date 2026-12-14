<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../lib/westy_workflow_policy.php';
/* Execute actual storage and tenant seam in an isolated tree, never loading checkout config. */
$tmp = sys_get_temp_dir() . '/mp-westymsp-' . bin2hex(random_bytes(8));
mkdir($tmp.'/lib',0700,true); mkdir($tmp.'/config',0700,true);
$fixtureLibs = ['bootstrap.php','tenancy.php','westy_workflow.php','westy_workflow_continuation.php','westy_repair_continuation.php','westy_takeback.php','endpoint_shell_policy.php','westy_workflow_policy.php','westy_workflow_learning.php',
    'westy_queue_policy.php','westy_alert_queue.php','westy_automatic_retry.php','repair_execution.php','repair_settlement.php','execution_review.php','script_runs.php','westy_capability_policy.php','ai_staff.php','westy_stop.php','baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','self_healing.php','repair_observation.php','westy_lesson_sources.php','westy_routes.php','repair_recipes.php','westy_case_check_parser.php','script_catalog.php','script_catalog_pins.php','westy_self_recovery.php','terminal_grant.php'];
foreach ($fixtureLibs as $f) copy(__DIR__.'/../lib/'.$f,$tmp.'/lib/'.$f);
$customer = westy_workflow_uuid();
$config = ['tenancy'=>['mode'=>'pool'], 'westy_workflow'=>['enabled'=>true,'tenant_slugs'=>['fixture'],'customer_ids'=>[$customer],'agent_ids'=>[4]]];
file_put_contents($tmp.'/config/config.php','<?php return '.var_export($config,true).';');
register_shutdown_function(static function () use ($tmp,$fixtureLibs): void {
    $resolved=realpath($tmp); $base=realpath(sys_get_temp_dir());
    if (!$resolved || !$base || !str_starts_with($resolved,$base.DIRECTORY_SEPARATOR) || !str_starts_with(basename($resolved),'mp-westymsp-')) return;
    foreach ($fixtureLibs as $f) @unlink($tmp.'/lib/'.$f);
    @unlink($tmp.'/config/config.php'); @rmdir($tmp.'/config'); @rmdir($tmp.'/lib'); @rmdir($tmp);
});
/* The pure policy was loaded above; copy has identical declarations and is marked included. */
unlink($tmp.'/lib/westy_workflow_policy.php'); file_put_contents($tmp.'/lib/westy_workflow_policy.php','<?php');
file_put_contents($tmp.'/lib/endpoint_shell_policy.php','<?php'); // Already loaded with the pure policy above.
// Replace only the fixed HTTPS exchange in the isolated copy. Exercise send's actual HTTP mapping and deliver's outbox.
$transport=file_get_contents($tmp.'/lib/westy_workflow.php');
$start=strpos($transport,'    $c = westy_workflow_config();',strpos($transport,'function westy_workflow_send(string $body)'));
$end=strpos($transport,'    curl_close($ch);',$start)+strlen('    curl_close($ch);');
file_put_contents($tmp.'/lib/westy_workflow.php',substr_replace($transport,'    [$code,$response]=$GLOBALS["wf_http"];',$start,$end-$start));
require $tmp.'/lib/westy_workflow.php';
// The compatibility entry point uses the same resolver as delivery. These are attended checks.
function westy_diag_fresh_level(PDO $pdo,int $uid):string{return $GLOBALS['wf_level'];}
$wfPdo=new PDO('sqlite::memory:');$wfSession=['user_id'=>1,'agent_id'=>1];
// The gate reads the computer's client. There is deliberately no client_autonomy_policies table:
// this is the code-before-migration state, which must decide exactly as before.
$wfPdo->exec('CREATE TABLE agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER);INSERT INTO agents VALUES(1,1,5);
    CREATE TABLE clients(id INTEGER PRIMARY KEY,tenant_id INTEGER);INSERT INTO clients VALUES(5,1)');
$wfPdo->exec('CREATE TABLE westy_tenant_policies(tenant_id INTEGER,revision INTEGER,capabilities_json TEXT);
    CREATE TABLE westy_automatic_intake(tenant_id INTEGER,revision INTEGER,after_alert_id INTEGER,stopped INTEGER);
    CREATE TABLE westy_automatic_queue_origins(tenant_id INTEGER,queue_id TEXT,policy_revision INTEGER)');
function wf_gate(string $level,string $script):string{global $wfPdo,$wfSession;$GLOBALS['wf_level']=$level;return tenant_scope(1,static fn()=>westy_workflow_probe_gate($wfPdo,$wfSession,$script));}
$passed = 0;
function wf_check(bool $ok, string $name): void {
    global $passed;
    if (!$ok) { fwrite(STDERR, "FAIL: $name\n"); exit(1); }
    $passed++;
}
$contract=json_decode(file_get_contents(__DIR__.'/fixtures/westy_self_recovered_contract.json'),true,32,JSON_THROW_ON_ERROR);
$sr=$contract['request'];
$srWorkflow=['id'=>$sr['workflow_key'],'tenant_slug'=>'fixture','customer_id'=>$sr['customer_id'],'alert_id'=>6,
    'remote_state'=>'working','remote_version'=>4];
$srAge=strtotime($sr['occurred_at'])-strtotime($sr['alert_resolved_at']);
$srProof=array_intersect_key($sr,array_flip(['verification_method','job_id','job_completed_at','evidence_sha256','alert_resolved_at']));
$srProof['alert_resolved_at']=gmdate('Y-m-d\TH:i:s\Z',time()-$srAge);
$made=westy_workflow_payload($srWorkflow,$sr['action'],$sr['summary'],$srProof);
wf_check($srAge===1800 && count($made)===16 && array_replace($made,array_intersect_key($sr,array_flip(['event_key','occurred_at','alert_resolved_at'])))===$sr,
    'self-recovery preserves exact v1 envelope');
wf_check(westy_workflow_receipt_valid($sr,$contract['receipt']), 'self-recovery fixture receipt');
wf_check(!westy_workflow_receipt_valid($sr,array_replace($contract['receipt'],['state'=>'closed_no_action']))
    && !westy_workflow_receipt_valid(array_replace($sr,['action'=>'close_no_action']),array_replace($contract['receipt'],['action'=>'close_no_action'])),
    'two no-charge receipts cannot substitute for each other');
foreach ([[['remote_state'=>'needs_human'],[], 'summary'],[['remote_version'=>0],[], 'summary'],[['remote_version'=>'4x'],[], 'summary'],
    [['remote_version'=>1.5],[], 'summary'],[[],[], ' '],[[],[],str_repeat(' ',2000).'x'],
    [[],['verification_method'=>'agent_read_only_check'],'x'],[[],['job_id'=>1],'x'],[[],['job_completed_at'=>$sr['occurred_at']],'x'],
    [[],['evidence_sha256'=>str_repeat('Z',64)],'x'],[[],['alert_resolved_at'=>'2026-02-31T00:00:00Z'],'x'],
    [[],['alert_resolved_at'=>gmdate('Y-m-d\TH:i:s\Z',time()-895)],'x'],[[],['alert_resolved_at'=>gmdate('Y-m-d\TH:i:s\Z',time()+60)],'x'],
    [[],['alert_resolved_at'=>gmdate('Y-m-d\TH:i:s\Z',time()-86405)],'x']] as [$change,$bad,$summary]) {
    try { westy_workflow_payload(array_replace($srWorkflow,$change),$sr['action'],$summary,array_replace($srProof,$bad)); $threw=false; }
    catch (InvalidArgumentException) { $threw=true; }
    wf_check($threw,'bad self-recovered proof rejected');
}
foreach (['job_id','job_completed_at'] as $field) {
    $missing=$srProof; unset($missing[$field]);
    try { westy_workflow_payload($srWorkflow,$sr['action'],'summary',$missing); $threw=false; }
    catch (InvalidArgumentException) { $threw=true; }
    wf_check($threw,'self-recovery requires an explicit null '.$field);
}
foreach (['old_receiver','refusal','version_conflict'] as $example) {
    $http=$contract[$example];
    $GLOBALS['wf_http']=[$http['status'],json_encode($http['body'])];
    $expected=$example==='version_conflict'?'close_self_recovered_stale':'close_self_recovered_refused';
    wf_check(westy_workflow_send(json_encode($sr))===['ok'=>false,'error'=>$expected],'self-recovery response for '.$example);
    wf_check(westy_workflow_send(json_encode(array_replace($sr,['action'=>'resolve'])))===['ok'=>false,'error'=>'handoff_http_'.$http['status']],
        'unchanged resolve response '.$example);
}
foreach ([0,401,403,408,429,500] as $http) {
    $GLOBALS['wf_http']=[$http,$http===0?false:'{"ok":false,"error":"ticket_touched"}'];
    wf_check(westy_workflow_send(json_encode($sr))===['ok'=>false,'error'=>'handoff_http_'.$http],'retry HTTP '.$http);
    wf_check(westy_workflow_send(json_encode(array_replace($sr,['action'=>'resolve'])))===['ok'=>false,'error'=>'handoff_http_'.$http],
        'existing resolve transport unchanged for HTTP '.$http);
}
foreach ([[400,''],[404,'<html>Not found</html>'],[409,'{"ok":false,"error":"version_conflict","extra":1}'],
    [409,'{"ok":true,"ok":false,"error":"version_conflict"}'],[422,'{"ok":false,"error":"version_conflict"}'],
    [422,'{"ok":true,"ok":false,"error":"invalid_action"}'],[499,str_repeat('x',32769)]] as [$code,$body]) {
    $GLOBALS['wf_http']=[$code,$body];
    wf_check(westy_workflow_send(json_encode($sr))===['ok'=>false,'error'=>'close_self_recovered_refused'],'HTTP '.$code.' hands off regardless of body');
}
foreach (['<html>OK</html>','{"ok":false,"error":"close_self_recovered_refused"}','{"ok":true}'] as $body) {
    $GLOBALS['wf_http']=[200,$body];
    wf_check(westy_workflow_send(json_encode($sr))===['ok'=>false,'error'=>'handoff_http_200'],'missing or invalid receipt retries the frozen event');
}
$GLOBALS['wf_http']=[200,json_encode($contract['receipt'])];
wf_check(westy_workflow_send(json_encode($sr))===$contract['receipt'],'valid 200 close receipt');
$handoff=$contract['after_handoff'];
$hr=$handoff['request'];
$hw=array_replace($srWorkflow,['remote_state'=>'needs_human','remote_version'=>$hr['expected_version']]);
$hp=array_intersect_key($hr,$srProof);
$hp['alert_resolved_at']=$srProof['alert_resolved_at'];
$made=westy_workflow_payload($hw,$hr['action'],$hr['summary'],$hp);
wf_check(count($made)===16 && array_replace($made,array_intersect_key($hr,array_flip(['event_key','occurred_at','alert_resolved_at'])))===$hr,
    'after-handoff envelope freezes the escalation version and three JSON nulls');
foreach ([[$srWorkflow,$hp],[$hw,$srProof],[$hw,array_diff_key($hp,['verification_method'=>true])],
    [$hw,array_replace($hp,['alert_resolved_at'=>'2026-12-06T12:00:00.000Z'])]] as [$workflow,$proof]) {
    try { westy_workflow_payload($workflow,$hr['action'],$hr['summary'],$proof); $threw=false; }
    catch (InvalidArgumentException) { $threw=true; }
    wf_check($threw,'crossed state/method, missing method or fractional timestamp refused');
}
$hrBody=json_encode($hr,JSON_THROW_ON_ERROR);
$accepted=$handoff['receipt']+array_intersect_key($contract['receipt'],array_flip($handoff['receipt_inherits']));
foreach ([false,true] as $replayed) {
    $accepted['replayed']=$replayed;
    $GLOBALS['wf_http']=[200,json_encode($accepted)];
    wf_check(westy_workflow_send($hrBody)===$accepted,'accept exact after-handoff receipt or replay');
}
$GLOBALS['wf_http']=[200,json_encode(array_diff_key($accepted,['replayed'=>true]))];
wf_check(westy_workflow_send($hrBody)===['ok'=>false,'error'=>'handoff_http_200'],'an incomplete handoff receipt cannot settle a ticket');
foreach ($handoff['refusals'] as $example) {
    $code=$example['body']['error'];
    $GLOBALS['wf_http']=[$example['status'],json_encode($example['body'])];
    $want=$code==='version_conflict'?['error'=>'close_self_recovered_stale']:['error'=>'close_self_recovered_refused','code'=>$code];
    wf_check(westy_workflow_send($hrBody)===['ok'=>false]+$want,'after-handoff 409 '.$code);
}
foreach ([$handoff['older_receiver'],$contract['old_receiver']] as $older) {
    $GLOBALS['wf_http']=[$older['status'],json_encode($older['body'])];
    wf_check(westy_workflow_send($hrBody)===['ok'=>false,'error'=>'close_after_handoff_unsupported'],'older receiver holds the tenant');
}
foreach ([[409,'{"ok":false,"error":"not_working"}'],[404,'unknown'],[422,'{"ok":false,"error":"invalid_request","extra":1}'],
    [409,'{"ok":true,"ok":false,"error":"version_conflict"}']] as [$code,$body]) {
    $GLOBALS['wf_http']=[$code,$body];
    wf_check(westy_workflow_send($hrBody)===['ok'=>false,'error'=>'close_self_recovered_refused','code'=>'other'],'bounded refusal code');
}
foreach ([0,401,403,408,429,500,$handoff['unavailable']['status']] as $code) {
    $GLOBALS['wf_http']=[$code,$code===0?false:'{"ok":false,"error":"ticket_touched"}'];
    wf_check(westy_workflow_send($hrBody)===['ok'=>false,'error'=>'handoff_http_'.$code],'retry frozen handoff event for '.$code);
}
$checks = westy_workflow_checks();
foreach ($checks as $script) {
    wf_check(wf_gate('ask', $script) === 'prompt', 'ask requires each check');
    wf_check(wf_gate('auto', $script) === 'run', 'reviewed check can run');
    wf_check(wf_gate('yolo', $script . '; Remove-Item C:\\data') === 'prompt', 'modified reviewed check cannot bypass approval');
}
foreach (['Get-Item .; . .\\hidden.ps1', 'Get-Process; [IO.File]::Delete("x")', 'Restart-Service Spooler', 'Get-Process', '', 'garbage'] as $script) {
    foreach (['ask','auto','yolo','unknown'] as $level) wf_check(wf_gate($level, $script) === 'prompt', 'generated command always asks');
}
for ($i = 0; $i < 10; $i++) wf_check(westy_workflow_uuid_valid(westy_workflow_uuid()), 'request UUID is v4');
$now = strtotime('2026-09-07 12:10:00 UTC');
$e = ['lineage_valid' => true,'job_id' => 7,'job_status' => 'done','exit_code' => 0,
    'finished_at' => '2026-09-07 12:01:00','resolved_at' => '2026-09-07 12:08:00','last_eval_at' => '2026-09-07 12:09:00',
    'started_at' => '2026-09-07 12:00:00','alert_status' => 'resolved','breach_level' => 'none','active_same_rule_count' => 0,
    'metric_key' => 'disk_pct','tenant_id' => 1,'agent_id' => 4,'alert_id' => 6,'script_sha256' => str_repeat('a',64)];
wf_check(westy_workflow_recovery($e,$now) !== null, 'completed job plus fresh original recovery accepted');
foreach (['lineage_valid'=>false,'job_status'=>'error','exit_code'=>1,'alert_status'=>'open','breach_level'=>'warning',
    'active_same_rule_count'=>1,'last_eval_at'=>null,'resolved_at'=>'2026-09-07 12:00:59',
    'finished_at'=>null,'metric_key'=>'security_incident','started_at'=>'2026-09-07 12:02:00'] as $key=>$value) {
    wf_check(westy_workflow_recovery(array_replace($e,[$key=>$value]),$now) === null, 'refuse incomplete recovery: '.$key);
}
wf_check(westy_workflow_recovery($e,$now+301) === null, 'stale monitoring cannot close');
wf_check(westy_workflow_recovery(array_replace($e,['last_eval_at'=>'2026-09-07 12:24:00']),strtotime('2026-09-07 12:24:00 UTC')) === null, 'old alert resolution cannot mint a receiver-rejected proof even with fresh monitoring');
wf_check(westy_workflow_recovery(array_replace($e,['last_eval_at'=>'2026-09-07 12:20:00']),$now) === null, 'future telemetry cannot close');

$retiredBody=json_encode(['action'=>'claim','expected_version'=>0,'workflow_key'=>'fixture','tenant_slug'=>'fixture','customer_id'=>$customer,'alert_key'=>'alert:6']);
$retired=['id'=>'fixture','tenant_slug'=>'fixture','customer_id'=>$customer,'alert_id'=>6,'pending_payload'=>$retiredBody,
    'attempts'=>10,'remote_state'=>'unclaimed','remote_version'=>0,'ticket_id'=>null,'ticket_url'=>null,'last_error'=>'operator_retired:'.hash('sha256',$retiredBody)];
wf_check(westy_workflow_start_blocker($retired,['status'=>'aborted','closed_at'=>'2026-10-03 02:49:49'])==='historical_retired_handoff','start refuses retired history without reviving its frozen claim');
wf_check(westy_workflow_start_blocker([],['status'=>'done','closed_at'=>'2026-10-03 02:49:49'])==='historical_closed_handoff','closed history is not a fresh start');
wf_check(westy_workflow_start_blocker([],['status'=>'active','closed_at'=>null])===null,'existing live workflow remains idempotent');
wf_check(westy_workflow_start_blocker(array_replace($retired,['last_error'=>'other']),['status'=>'active','closed_at'=>null])===null,'unverified retirement text cannot invent retirement');
$pdo = new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$pdo->exec("CREATE TABLE tenants (id INTEGER PRIMARY KEY,slug TEXT,status TEXT); INSERT INTO tenants VALUES(1,'fixture','active'),(2,'other','active');
CREATE TABLE agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,is_archived INTEGER,last_seen_at TEXT);
CREATE TABLE clients(id INTEGER PRIMARY KEY,tenant_id INTEGER,suite_customer_id TEXT);
CREATE TABLE alerts(id INTEGER PRIMARY KEY,agent_id INTEGER,status TEXT,rule_key TEXT);
CREATE TABLE westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INTEGER,workflow_key TEXT,agent_id INTEGER);
CREATE TABLE audit_log(id INTEGER PRIMARY KEY,tenant_id INTEGER,user_id INTEGER,agent_id INTEGER,action TEXT,detail TEXT,ip TEXT);
CREATE TABLE westy_alert_workflows(id TEXT PRIMARY KEY,tenant_id INTEGER,alert_id INTEGER,agent_id INTEGER,session_id INTEGER,tenant_slug TEXT,customer_id TEXT,remote_version INTEGER DEFAULT 0,remote_state TEXT DEFAULT 'unclaimed',ticket_id INTEGER,ticket_url TEXT,pending_payload TEXT,attempts INTEGER DEFAULT 0,next_attempt_at TEXT,last_error TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP,UNIQUE(tenant_id,alert_id),UNIQUE(session_id));
INSERT INTO agents VALUES(4,1,3,0,'2026-09-07 12:00:00'),(5,2,4,0,'2026-09-07 12:00:00');");
$pdo->exec('INSERT INTO westy_diag_sessions VALUES(10,1,NULL,4)');
$pdo->prepare('INSERT INTO clients VALUES(3,1,?),(4,2,?)')->execute([$customer,westy_workflow_uuid()]);
$pdo->exec("INSERT INTO alerts VALUES(6,4,'open','disk'),(7,5,'open','disk')");
tenant_scope(1,static function () use ($pdo,$customer): void {
    wf_check(westy_workflow_available($pdo), 'schema available');
    $alert=westy_workflow_alert($pdo,6);
    wf_check($alert!==null && westy_workflow_allowed($alert), 'permanent scoped customer binding');
    wf_check(!westy_workflow_allowed(array_replace($alert,['agent_id'=>7])), 'same customer does not authorize another computer');
    wf_check(westy_workflow_alert($pdo,7)===null, 'other tenant alert invisible');
    $pdo->prepare('INSERT INTO clients VALUES(5,1,?)')->execute([westy_workflow_uuid()]);
    $pdo->exec("INSERT INTO agents VALUES(6,1,5,0,'2026-09-09 12:00:00')");
    for ($n=100;$n<160;$n++) $pdo->exec("INSERT INTO alerts VALUES($n,6,'open','disk')");
    $pdo->exec("INSERT INTO agents VALUES(7,1,3,0,'2026-09-10 12:00:00')");
    for ($n=200;$n<260;$n++) $pdo->exec("INSERT INTO alerts VALUES($n,7,'open','disk')");
    $candidates=westy_workflow_auto_candidates($pdo,['disk']);
    wf_check(count($candidates)===1 && (int)$candidates[0]['id']===6,'customer and computer authority are filtered before candidate limit so other work cannot starve the pilot');
    wf_check(westy_workflow_auto_candidates($pdo,['unknown'])===[],'automatic starts respect exact rule scope');
    global $CONFIG;
    $CONFIG['westy_workflow']['agent_ids']=[4,7];
    $policy=['customer_ids'=>[$customer],'agent_ids'=>[4]];
    wf_check(array_column(westy_workflow_auto_candidates($pdo,['disk'],$policy),'id')===[6], 'broad manual scope cannot widen the separate automatic-start policy');
    foreach ([[],['customer_ids'=>[$customer]],['customer_ids'=>[$customer],'agent_ids'=>['4']],['customer_ids'=>[westy_workflow_uuid()],'agent_ids'=>[4]]] as $badPolicy) {
        wf_check(westy_workflow_auto_candidates($pdo,['disk'],$badPolicy)===[], 'missing malformed or mismatched automatic scope grants no unattended starts');
    }
    $CONFIG['westy_workflow']['agent_ids']=[4];
    $w=westy_workflow_attach($pdo,10,$alert);
    $w=westy_workflow_for_session($pdo,10);
    wf_check($w['pending_payload']!==null,'claim durably queued');
    $request=json_decode($w['pending_payload'],true);
    $pdo->beginTransaction();
    try {
        $pdo->exec('CREATE TABLE westy_alert_queues(id INTEGER PRIMARY KEY);
            CREATE TABLE westy_queue_approvals(id INTEGER PRIMARY KEY);
            CREATE TABLE westy_alert_queue_items(id INTEGER PRIMARY KEY,tenant_id INTEGER,session_id INTEGER);
            INSERT INTO westy_alert_queue_items VALUES(1,1,10)');
        $pdo->exec('SAVEPOINT before_refusal');
        $sent=0;
        $refuse=static function(string $body) use (&$sent):array {
            $sent++;
            return ['ok'=>false,'error'=>'claim_refused','code'=>'human_owns_ticket'];
        };
        $ended=westy_workflow_deliver($pdo,10,$refuse);
        wf_check((int)$ended['attempts']===10 && $ended['last_error']==='claim_refused:human_owns_ticket'
            && $ended['pending_payload']===$w['pending_payload'],'first refusal closes the frozen claim immediately');
        westy_workflow_deliver($pdo,10,$refuse);
        wf_check($sent===1,'refused claim is not sent again');
        $audit=$pdo->query("SELECT detail FROM audit_log WHERE tenant_id=1 AND agent_id=4 AND action='westy_claim_refused'");
        wf_check($audit->fetchAll(PDO::FETCH_COLUMN)===['session=10 workflow='.$w['id'].' code=human_owns_ticket sent=1 alert=open'],
            'refusal records one actual send');
        $public=westy_workflow_public($ended);
        wf_check($public['state']==='ticket_handled' && !$public['handoff_pending'] && !$public['needs_operator'],'handled ticket ends quietly');
        $public=westy_workflow_public(array_replace($ended,['last_error'=>'claim_refused:event_key_conflict']));
        wf_check($public['state']==='claim_conflict' && !$public['handoff_pending'] && $public['needs_operator'],'conflict needs review without polling');
        $public=westy_workflow_public(array_replace($ended,['last_error'=>'handoff_needs_operator']));
        wf_check($public['state']==='unclaimed' && $public['needs_operator'],'exhausted claim keeps its operator warning');
        westy_workflow_hold($pdo,10);
        wf_check(westy_workflow_for_session($pdo,10)===$ended,'a later hold preserves the refused claim');
        $pdo->exec('ROLLBACK TO SAVEPOINT before_refusal');
        $pdo->exec("CREATE TRIGGER fail_claim_audit BEFORE INSERT ON audit_log
            BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END");
        $sent=0;
        westy_workflow_deliver($pdo,10,$refuse);
        $failedAudit=westy_workflow_deliver($pdo,10,$refuse);
        wf_check($sent===1 && (int)$failedAudit['attempts']===10 && $failedAudit['last_error']==='claim_refused:human_owns_ticket'
            && $failedAudit['pending_payload']===$w['pending_payload'] && !$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn(),
            'failed refusal audit cannot reopen the outbox or repeat the send');
    } finally { $pdo->rollBack(); }

    foreach (['human_owns_ticket','ticket_customer_conflict','workflow_scope_conflict','workflow_already_claimed','event_key_conflict'] as $reason) {
        $GLOBALS['wf_http']=[409,json_encode(['ok'=>false,'error'=>$reason])];
        wf_check(westy_workflow_send($w['pending_payload'])===['ok'=>false,'error'=>'claim_refused','code'=>$reason],'exact claim refusal '.$reason);
    }
    $raw='{"ok":false,"error":"human_owns_ticket"}';
    foreach ([false,'{',str_repeat(' ',32768).$raw,'{"ok":false,"error":"active_customer_binding_required"}',
        '{"ok":false,"error":"other"}','{"ok":false,"error":"human_owns_ticket","extra":1}',
        '{"ok":true,"ok":false,"error":"human_owns_ticket"}','{"ok":true,"error":"human_owns_ticket"}'] as $bad) {
        wf_check(westy_workflow_claim_refusal(409,$request,$bad)===null,'ambiguous or temporary claim refusal retries');
    }
    foreach ([0,200,401,403,404,405,408,422,429,500] as $http)
        wf_check(westy_workflow_claim_refusal($http,$request,$raw)===null,'no refusal on HTTP '.$http);
    foreach (['action'=>'progress','expected_version'=>1,'schema_version'=>2] as $key=>$value)
        wf_check(westy_workflow_claim_refusal(409,array_replace($request,[$key=>$value]),$raw)===null,'claim requires original '.$key);
    $GLOBALS['wf_http']=[200,'{"ok":false,"error":"claim_refused","code":"human_owns_ticket"}'];
    wf_check(westy_workflow_send($w['pending_payload'])['error']==='handoff_http_200','success body cannot forge a refusal');
    foreach (['other code','status','remote version','ticket id','working'] as $case) {
        $pdo->beginTransaction();
        try {
            $body=$case==='status'?json_encode(array_replace($request,['action'=>'status'])):$w['pending_payload'];
            $pdo->prepare('UPDATE westy_alert_workflows SET pending_payload=?,remote_version=?,ticket_id=?,remote_state=? WHERE session_id=10')
                ->execute([$body,$case==='remote version'?1:0,$case==='ticket id'?30:null,$case==='working'?'working':'unclaimed']);
            $retry=westy_workflow_deliver($pdo,10,static fn()=>['ok'=>false,'error'=>'claim_refused','code'=>$case==='other code'?'other':'human_owns_ticket']);
            wf_check((int)$retry['attempts']===1 && $retry['last_error']==='handoff_retry_pending' && $retry['pending_payload']===$body,
                'injected refusal still retries for '.$case);
        } finally { $pdo->rollBack(); }
    }

    $receipt=['ok'=>true,'action'=>'claim','event_key'=>$request['event_key'],'receipt_id'=>$request['event_key'],'workflow_key'=>$w['id'],'tenant_slug'=>'fixture','customer_id'=>$customer,'alert_key'=>'alert:6','version'=>1,'state'=>'working','ticket_id'=>30,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=30'];
    wf_check(westy_workflow_receipt_valid($request,$receipt),'scoped exact receipt accepted');
    foreach (['tenant_slug'=>'other','customer_id'=>westy_workflow_uuid(),'event_key'=>westy_workflow_uuid(),'alert_key'=>'alert:7','version'=>2,'ticket_url'=>'https://example.com/ticket.php?id=30'] as $key=>$value) {
        wf_check(!westy_workflow_receipt_valid($request,array_replace($receipt,[$key=>$value])),'wrong receipt rejected: '.$key);
    }
    $base = array_replace($w,['remote_state'=>'working','created_at'=>gmdate('Y-m-d H:i:s',time()-600)]);
    $summary = 'The service is available on demand. No repair was needed.';
    $facts = ['job_id'=>7,'job_completed_at'=>gmdate('Y-m-d\TH:i:s\Z',time()-30),
        'verification_method'=>'agent_read_only_check','evidence_sha256'=>hash('sha256','fixture check')];
    $close=westy_workflow_payload($base,'close_no_action',$summary,$facts);
    wf_check(array_keys($close)===array_keys($request) && $close['alert_resolved_at']===null && $close['assignee_id']===null
        && $close['summary']===$summary && $close['verification_method']==='agent_read_only_check','no-action exact v1 shape');
    $closed=array_replace($receipt,['action'=>'close_no_action','state'=>'closed_no_action','event_key'=>$close['event_key'],'receipt_id'=>$close['event_key']]);
    wf_check(westy_workflow_receipt_valid($close,$closed) && !westy_workflow_receipt_valid($close,array_replace($closed,['state'=>'resolved'])),
        'only the new terminal receipt closes a read-only case');
    $read=westy_workflow_payload($base,'status','Reading current ownership.');
    wf_check(westy_workflow_receipt_valid($read,array_replace($closed,['action'=>'status','event_key'=>$read['event_key'],'receipt_id'=>null])),
        'a read-only status observation can report a finished seen workflow');
    foreach (['status','claim','resolve','escalate','progress'] as $action) {
        $other=array_replace($closed,['action'=>$action,'receipt_id'=>$action==='status'?null:$close['event_key']]);
        wf_check(!westy_workflow_receipt_valid(array_replace($close,['action'=>$action]),$other),'closed_no_action is exclusive');
    }
    foreach ([['job_id'=>0],['job_id'=>'7'],['job_completed_at'=>gmdate('Y-m-d\TH:i:s\Z',time()+90)],
        ['job_completed_at'=>gmdate('Y-m-d\TH:i:s\Z',time()-601)],['job_completed_at'=>'2026-02-31T12:00:00Z'],
        ['verification_method'=>'agent_job_and_alert_recovery'],['alert_resolved_at'=>$close['occurred_at']],['evidence_sha256'=>str_repeat('A',64)]] as $bad) {
        $refused=false;
        try { westy_workflow_payload($base,'close_no_action',$summary,array_replace($facts,$bad)); }
        catch(InvalidArgumentException){$refused=true;}
        wf_check($refused,'invalid no-action evidence refused');
    }
    $bodies=[];
    $fail=static function(string $body) use (&$bodies): array {$bodies[]=$body;return ['ok'=>false];};
    westy_workflow_deliver($pdo,10,$fail);
    $pdo->exec('UPDATE westy_alert_workflows SET next_attempt_at=NULL');
    westy_workflow_deliver($pdo,10,$fail);
    wf_check(count($bodies)===2 && $bodies[0]===$bodies[1],'lost receipt retry keeps exact UUID/body/version');
    $pdo->exec('UPDATE westy_alert_workflows SET next_attempt_at=NULL');
    $w=westy_workflow_deliver($pdo,10,static fn(string $body):array=>$receipt);
    wf_check($w['pending_payload']===null && $w['remote_state']==='working' && (int)$w['remote_version']===1,'verified receipt completes claim');
    $pdo->exec("CREATE TABLE westy_alert_queue_items(tenant_id INTEGER,session_id INTEGER,agent_id INTEGER,status TEXT,reason TEXT);
        INSERT INTO westy_alert_queue_items VALUES(1,10,4,'seen','seen')");
    $invalidAction='{"ok":false,"error":"invalid_action"}';
    foreach ([
        [422,$invalidAction,true],
        [422,'{"ok":false,"error":"invalid_action","detail":"extra"}',false],
        [422,'{"ok":true,"ok":false,"error":"invalid_action"}',false],
        [422,'{"error":"invalid_action"}',false],
        [422,'{"ok":"false","error":"invalid_action"}',false],
        [400,$invalidAction,false],
        [422,'{"ok":false,"error":"ticket_not_in_progress"}',false],
        [409,'{"ok":false,"error":"version_conflict"}',false],
        [409,'{"ok":false,"error":"human_owns_ticket"}',false],
        [409,'{"ok":false,"error":"workflow_not_found"}',false],
        [401,'{"ok":false,"error":"unauthorized"}',false],
        [403,'{"ok":false,"error":"forbidden"}',false],
        [200,'{"ok":false,"error":"close_no_action_refused"}',false],
    ] as [$http,$wire,$shouldEscalate]) {
        $pdo->beginTransaction();
        try {
            westy_workflow_enqueue($pdo,$w,'close_no_action',$summary,array_replace($facts,['job_completed_at'=>gmdate('Y-m-d\TH:i:s\Z')]));
            $pending=westy_workflow_for_session($pdo,10)['pending_payload'];
            $retry=westy_workflow_deliver($pdo,10,static fn()=>['ok'=>false,'error'=>'handoff_http_503']);
            wf_check($retry['pending_payload']===$pending && (int)$retry['attempts']===1,'transport failure preserves the exact close event');
            $pdo->exec('UPDATE westy_alert_workflows SET next_attempt_at=NULL');
            $GLOBALS['wf_http']=[$http,$wire];
            $fallback=westy_workflow_deliver($pdo,10);
            $resolve=json_encode(array_replace(json_decode($pending,true),['action'=>'resolve']));
            if (!$shouldEscalate) {
                $expectedError=$http===409 && json_decode($wire,true)['error']==='workflow_not_found'?'workflow_not_found':'handoff_http_'.$http;
                wf_check(westy_workflow_send($pending)===['ok'=>false,'error'=>$expectedError]
                    && westy_workflow_send($pending)===westy_workflow_send($resolve) && $fallback['pending_payload']===$pending
                    && (int)$fallback['attempts']===2 && $fallback['last_error']==='handoff_retry_pending','same mapping and frozen event as resolve for '.$http.' '.$wire);
                continue;
            }
            wf_check(westy_workflow_send($resolve)===['ok'=>false,'error'=>'handoff_http_422'],'unknown-action fallback is exclusive to close_no_action');
            $hand=json_decode($fallback['pending_payload'],true);
            wf_check($hand['action']==='escalate' && $hand['job_id']===null && $hand['evidence_sha256']===null
                && (int)$fallback['attempts']===0 && $hand['event_key']!==json_decode($pending,true)['event_key'],'refusal replaces the event once');
            $sent=0;
            $receive=static function(string $body)use(&$sent,$receipt,$hand):array{
                $sent++;
                return array_replace($receipt,['event_key'=>$hand['event_key'],'receipt_id'=>$hand['event_key'],'action'=>'escalate','state'=>'needs_human','version'=>2]);
            };
            westy_workflow_deliver($pdo,10,$receive);
            $settled=westy_workflow_deliver($pdo,10,$receive);
            wf_check($sent===1 && $settled['pending_payload']===null && $settled['remote_state']==='needs_human','refused close converges without a loop');
        } finally { $pdo->rollBack(); }
    }
    ai_tenant_context_memo_scope(static function()use($pdo,$w,$receipt):void{
        $reads=0;$state='working';$version=1;
        $sender=static function(string $body)use($pdo,$receipt,&$reads,&$state,&$version):array{
            if($pdo->inTransaction())throw new LogicException('Live check held a database transaction');
            $reads++;$request=json_decode($body,true,32,JSON_THROW_ON_ERROR);
            return array_replace($receipt,['action'=>'status','event_key'=>$request['event_key'],'receipt_id'=>null,'state'=>$state,'version'=>$version]);
        };
        $proof=null;
        wf_check(westy_workflow_can_work($pdo,10,$sender,$proof)&&$reads===1&&$proof['workflow_id']===$w['id']
            &&$proof['remote_version']===1&&$proof['verified_unix']<=time(),'an unlocked live status receipt binds the workflow and its version');
        $scope=ai_tenant_context_memo_scope();
        $scope['terminal_send_deadline']=hrtime(true)+1500000000;
        wf_check(westy_workflow_send_budget()>0&&westy_workflow_send_budget()<=1500,'agent transport is bounded to the remaining poll budget');
        $scope['terminal_workflows']=['tenant'=>1,'pdo'=>$pdo,'sessions'=>[10=>$w['id']],'proofs'=>[$w['id']=>['ownership'=>$proof,'remote_state'=>'working']]];
        $pdo->beginTransaction();
        try{
            wf_check(westy_workflow_can_work($pdo,10)&&$reads===1,'the locked check accepts only the bound proof and does not send');
            $pdo->exec('UPDATE westy_alert_workflows SET remote_version=2');
            wf_check(!westy_workflow_can_work($pdo,10),'a version change between preflight and the device lock invalidates the grant');
            $pdo->exec("UPDATE westy_alert_workflows SET remote_version=1,pending_payload='{}'");
            wf_check(!westy_workflow_can_work($pdo,10),'a new pending delivery invalidates a verified grant');
        }finally{$pdo->rollBack();unset($scope['terminal_workflows']);}
        $state='human_owned';$version=2;
        wf_check(!westy_workflow_can_work($pdo,10,$sender,$proof)&&westy_workflow_for_session($pdo,10)['remote_state']==='human_owned','a live takeover is stored and refused');
        $pdo->exec("UPDATE westy_alert_workflows SET remote_version=1,remote_state='working'");
        $pdo->beginTransaction();
        try{
            westy_workflow_enqueue($pdo,$w,'status','Check ticket ownership.');
            $pending=westy_workflow_for_session($pdo,10);
            $pdo->commit();
            $outage=static fn(string $wire):array=>['ok'=>false,'error'=>'handoff_http_0'];
            wf_check(!westy_workflow_can_work($pdo,10,$outage,$proof),'unavailable pending ownership refresh refuses the poll');
            $saved=westy_workflow_for_session($pdo,10);
            wf_check($saved===$pending&&(int)$saved['attempts']===0&&$saved['next_attempt_at']<=gmdate('Y-m-d H:i:s'),
                'a short agent timeout preserves the frozen outbox and leaves the next poll eligible');
        }finally{
            if($pdo->inTransaction())$pdo->rollBack();
            $pdo->exec('UPDATE westy_alert_workflows SET pending_payload=NULL,attempts=0,next_attempt_at=NULL');
        }
        $at=time()-90;$now=$at+19;$clock=static function()use(&$now):int{return $now;};
        $saved=['workflow_id'=>$w['id'],'remote_version'=>1,'verified_unix'=>$at];$proof=null;
        $progress=static function(callable $send,?array &$proof)use($pdo,$saved,$clock):bool{
            return westy_workflow_verify_agent($pdo,westy_workflow_for_session($pdo,10),$send,$proof,$saved,$clock);
        };
        $state='working';$version=1;
        wf_check(westy_workflow_verify_agent($pdo,$w,$sender,$proof,null,$clock)&&$proof['verified_unix']===$now,
            'a fresh ownership receipt is stamped by the same clock that later ages it');
        $before=$reads;
        wf_check($progress($sender,$proof)&&$proof===$saved&&$reads===$before,
            'running progress reuses its 19-second proof at preflight');
        $now++; // The signed ID prefetch finishes after the 20-second boundary.
        $scope['terminal_workflows']=['tenant'=>1,'pdo'=>$pdo,'sessions'=>[10=>$w['id']],'proofs'=>[$w['id']=>['ownership'=>$proof,'remote_state'=>'working']],'running_progress'=>true];
        $pdo->beginTransaction();
        try{
            wf_check(westy_workflow_can_work($pdo,10),'the same request accepts the proof it verified before the clock tick');
            westy_workflow_enqueue($pdo,$w,'status','Cron refresh racing the locked read.');
            wf_check(westy_workflow_can_work($pdo,10),'a status enqueue between preflight and the locked read preserves the running job');
            $claimScope=$scope['terminal_workflows'];$claimScope['running_progress']=false;$scope['terminal_workflows']=$claimScope;
            wf_check(!westy_workflow_can_work($pdo,10),'a racing status enqueue still invalidates claim and start');
            $claimScope['running_progress']=true;$scope['terminal_workflows']=$claimScope;
            $pdo->exec('UPDATE westy_alert_workflows SET remote_version=2');
            wf_check(!westy_workflow_can_work($pdo,10),'a committed version change wins over a pending status');
            $st=$pdo->prepare('UPDATE westy_alert_workflows SET remote_version=1,pending_payload=?');
            $st->execute([json_encode(westy_workflow_payload($w,'escalate','Handoff.'))]);
            wf_check(!westy_workflow_can_work($pdo,10),'an escalation outbox entry never receives progress grace');
            $st->execute([json_encode(array_replace(westy_workflow_payload($w,'status','Refresh.'),['customer_id'=>westy_workflow_uuid()]))]);
            wf_check(!westy_workflow_can_work($pdo,10),'a pending status for another customer cannot preserve an execution lease');
        }finally{$pdo->rollBack();unset($scope['terminal_workflows']);}
        wf_check($progress($sender,$proof)&&$proof['verified_unix']===$now&&$reads===$before+1,'the next request at age 20 obtains a fresh live receipt');
        $before=$reads;
        westy_workflow_enqueue($pdo,$w,'status','Cron-owned ownership refresh.');
        $pending=westy_workflow_deliver($pdo,10,$outage);
        wf_check(!westy_workflow_can_work($pdo,10,$sender,$proof)&&$reads===$before,'claim and Start cannot borrow an existing running lease during cron backoff');
        $now=$at+59;
        wf_check((int)$pending['attempts']===1&&$progress($outage,$proof)&&$proof===$saved
            &&westy_workflow_for_session($pdo,10)===$pending,'cron-first outage preserves running progress and the frozen status through age 59');
        $now=$at+60;
        wf_check(!$progress($outage,$proof),'a pending cron status cannot extend outage grace to age 60');
        $now=$at+25;
        wf_check($progress($sender,$proof)&&$proof['verified_unix']===$now&&westy_workflow_for_session($pdo,10)===$pending,
            'a recovered receiver renews progress during cron backoff without consuming its status');
        $version=2;
        wf_check(!$progress($sender,$proof),'a live working receipt with a different version ends the original running lease during cron backoff');
        $state='human_owned';$version=1;
        wf_check(!$progress($sender,$proof),'a live non-working receipt wins over cron backoff');
        $pdo->exec("UPDATE westy_alert_workflows SET remote_version=1,remote_state='working',pending_payload=NULL,attempts=0,next_attempt_at=NULL");
    });
    wf_check(westy_workflow_send_budget()===12000,'cron transport retains its own timeout after the agent scope ends');
    // A handoff for an alert that cleared needs independent monitoring, including prior sessions of this case.
    $pdo->beginTransaction();
    try{
        $pdo->exec("ALTER TABLE alerts ADD COLUMN metric_key TEXT; ALTER TABLE alerts ADD COLUMN resolved_at TEXT;
            ALTER TABLE westy_diag_sessions ADD COLUMN created_at TEXT; ALTER TABLE westy_diag_sessions ADD COLUMN closed_at TEXT;
            ALTER TABLE westy_diag_sessions ADD COLUMN status TEXT;
            CREATE TABLE alert_state(agent_id INTEGER,rule_key TEXT,last_eval_at TEXT,breach_level TEXT);
            CREATE TABLE ai_actions(id INTEGER PRIMARY KEY,tenant_id INTEGER,agent_id INTEGER,session_id INTEGER,job_id INTEGER,phase TEXT,action TEXT,action_class TEXT,outcome TEXT);
            CREATE TABLE endpoint_shell_actions(tenant_id INTEGER,agent_id INTEGER,staff_session_id INTEGER,job_id INTEGER,state TEXT,terminal_progress_json TEXT);
            CREATE TABLE repair_executions(tenant_id INTEGER,agent_id INTEGER,session_id INTEGER,job_id INTEGER,delivered_at TEXT);
            UPDATE alerts SET status='resolved',resolved_at=datetime('now','-1 minute'),metric_key='disk_pct' WHERE id=6;
            UPDATE westy_diag_sessions SET status='error',created_at=datetime('now','-5 minutes'),closed_at=CURRENT_TIMESTAMP WHERE id=10;
            INSERT INTO alert_state VALUES(4,'disk',CURRENT_TIMESTAMP,'none');
            INSERT INTO ai_actions(tenant_id,agent_id,session_id,job_id,phase,action,action_class) VALUES(1,4,10,100,'delivered','execution','C0'),(2,4,10,101,'delivered','execution','C1'),
                (1,4,10,102,'reserved','execution','C1')");
        $cleared='The alert cleared on its own before Westy finished. No repair was made. Close the ticket if monitoring stays clear.';
        $ordinary='Westy stopped troubleshooting. A technician must review the saved command history and continue the ticket.';
        wf_check(westy_workflow_closed_summary($pdo,$w)===$cleared,'a freshly cleared C0-only case gives the exact unverified handoff');
        $pdo->exec("INSERT INTO endpoint_shell_actions VALUES(1,4,10,100,'unknown','{\"sequence\":0,\"state\":\"running\"}');
            INSERT INTO audit_log(id,tenant_id,agent_id,action,detail) VALUES(17,1,4,'westy_session_closed','session=10 cause=escalation:execution_unknown')");
        wf_check(westy_workflow_closed_summary($pdo,$w,'Preserve unknown history.')==='Preserve unknown history.','a framed C0 UNKNOWN closed as error keeps the UNKNOWN handoff even with fresh recovery');
        $pdo->exec("UPDATE westy_diag_sessions SET status='aborted' WHERE id=10");
        wf_check(westy_workflow_closed_summary($pdo,$w,'Preserve unknown history.')==='Preserve unknown history.','a queue stopped while a check was uncertain retains the UNKNOWN handoff');
        $pdo->exec("DELETE FROM audit_log WHERE id=17; UPDATE westy_diag_sessions SET status='error' WHERE id=10");
        wf_check(str_contains(westy_workflow_closed_summary($pdo,$w),'UNKNOWN'),'native uncertainty blocks a cleared handoff before its closing audit exists');
        $pdo->exec('DELETE FROM endpoint_shell_actions');
        $sent=[];
        $transport=static function(string $body)use(&$sent,$receipt):array{
            $q=json_decode($body,true,32,JSON_THROW_ON_ERROR);$sent[]=$q;$status=$q['action']==='status';
            return array_replace($receipt,['action'=>$q['action'],'event_key'=>$q['event_key'],'receipt_id'=>$status?null:$q['event_key'],
                'version'=>$q['expected_version']+($status?0:1),'state'=>$status?'working':'needs_human']);
        };
        $final=westy_workflow_reconcile($pdo,['id'=>10,'status'=>'error'],$transport);
        wf_check(array_column($sent,'action')===['status','escalate']&&$sent[1]['summary']===$cleared&&$sent[1]['job_id']===null
            &&$sent[1]['verification_method']===null&&$final['remote_state']==='needs_human','real reconciliation sends only ownership and an unverified technician handoff');
        $oldHold=$pdo->prepare("INSERT INTO audit_log(id,tenant_id,agent_id,action,detail) VALUES(?,1,4,'westy_retry_held',?)");
        foreach ([18=>'waiting '.(time()+3600),19=>'limit_reached'] as $id=>$detail) {
            $oldHold->execute([$id,'workflow='.$final['id'].' session=10 '.$detail]);
            wf_check(westy_workflow_snapshot($pdo,10)===westy_workflow_public($final),'an old retry check never changes the technician handoff');
        }
        $pdo->exec("UPDATE westy_diag_sessions SET status='aborted' WHERE id=10");
        wf_check(westy_workflow_closed_summary($pdo,$w)===$cleared,'an aborted session without a Stop may report monitoring recovery');
        $pdo->exec("INSERT INTO westy_diag_sessions(id,tenant_id,workflow_key,agent_id) SELECT 11,tenant_id,workflow_key,agent_id FROM westy_diag_sessions WHERE id=10;
            INSERT INTO ai_actions VALUES(NULL,1,4,11,103,'settled','execution','C0','unknown')");
        wf_check(str_contains(westy_workflow_closed_summary($pdo,$w),'UNKNOWN'),'a retained UNKNOWN in a prior session of this case blocks a cleared handoff');
        $pdo->exec("INSERT INTO ai_actions VALUES(NULL,1,4,11,103,'settled','execution','C0','done')");
        wf_check(westy_workflow_closed_summary($pdo,$w)===$cleared,'a later real settlement resolves prior ledger uncertainty without deleting history');
        $pdo->exec("DELETE FROM ai_actions WHERE session_id=11; INSERT INTO ai_actions VALUES(NULL,1,4,11,103,'delivered','execution','C1',NULL)");
        wf_check(westy_workflow_closed_summary($pdo,$w)===$ordinary,'a delivered change in a prior case session keeps the ordinary escalation');
        $pdo->exec("DELETE FROM ai_actions WHERE session_id=11; UPDATE alerts SET status='open' WHERE id=6");
        wf_check(westy_workflow_closed_summary($pdo,$w)===$ordinary,'an open original alert keeps the ordinary escalation');
        $pdo->exec("UPDATE alerts SET status='resolved' WHERE id=6; UPDATE alert_state SET last_eval_at=datetime('now','-301 seconds')");
        wf_check(westy_workflow_closed_summary($pdo,$w)===$ordinary,'stale monitoring cannot assert the alert cleared');
        $pdo->exec("UPDATE alert_state SET last_eval_at=CURRENT_TIMESTAMP; INSERT INTO audit_log(id,tenant_id,agent_id,action,detail) VALUES(1,1,4,'assistant_diag_abort','session=10 cancelled_pending=0')");
        wf_check(westy_workflow_closed_summary($pdo,$w)===$ordinary,'an operator Stop retains the ordinary escalation');
    }finally{$pdo->rollBack();}
    global $CONFIG;
    foreach ([[],['4'],[0],null] as $ids) {
        $CONFIG['westy_workflow']['agent_ids']=$ids;
        wf_check(!westy_workflow_allowed($alert) && westy_workflow_auto_candidates($pdo,['disk'])===[], 'invalid or removed computer scope grants no work');
        $sent=false; $refused=false;
        try {westy_workflow_deliver($pdo,10,static function()use(&$sent):array{$sent=true;return [];});} catch(RuntimeException $e) {$refused=true;}
        wf_check($refused && !$sent,'computer revocation stops an existing workflow before transport');
    }
    $CONFIG['westy_workflow']['agent_ids']=[4];
    $CONFIG['westy_workflow']['escalation_assignees']=['fixture'=>22,'other'=>'9'];
    wf_check(westy_workflow_payload($w,'escalate','Needs technician')['assignee_id']===22,'escalation uses the configured tenant technician');
    wf_check(westy_workflow_payload($w,'status','Status')['assignee_id']===null,'staff assignment only rides escalation');
    wf_check(westy_workflow_escalation_assignee('other')===null && westy_workflow_escalation_assignee('missing')===null,'invalid or absent staff mappings are not inferred');
    $pdo->exec('UPDATE westy_diag_sessions SET agent_id=5 WHERE id=10');
    $refused=false;
    try {westy_workflow_for_session($pdo,10);} catch(RuntimeException $e) {$refused=true;}
    wf_check($refused,'changed session computer cannot reuse a workflow authority');
    $pdo->exec('UPDATE westy_diag_sessions SET agent_id=4 WHERE id=10');
    westy_workflow_hold($pdo,10);
    $held=westy_workflow_for_session($pdo,10);
    wf_check((int)$held['attempts']===10 && $held['last_error']==='workflow_needs_operator','poisoned workflow is held durably outside the worker queue');
    wf_check(!westy_workflow_can_work($pdo,10) && westy_workflow_reconcile($pdo,['id'=>10,'status'=>'active'])['id']===$held['id'],'held workflow renders safely and cannot dispatch or deliver');
    $pdo->exec('UPDATE westy_alert_workflows SET attempts=0,last_error=NULL');
    $CONFIG['westy_workflow']['enabled']=false;
    wf_check(westy_workflow_for_session($pdo,10)!==null,'disabled workflow retains identity');
    wf_check(!westy_workflow_can_work($pdo,10),'kill switch cannot fall through to YOLO');
    wf_check(westy_workflow_reconcile($pdo,['id'=>10,'status'=>'aborted'])['remote_state']==='working','disabled integration allows abort snapshot without delivering or degrading identity');
    $CONFIG['westy_workflow']['enabled']=true;
});
tenant_scope(2,static function () use($pdo):void {wf_check(westy_workflow_for_session($pdo,10)===null,'session cannot cross tenant');});
tenant_scope(1,static function () use($pdo):void {
    global $CONFIG;
    $CONFIG['westy_workflow']['enabled']=false;
    $pdo->exec('DROP TABLE westy_alert_workflows');
    $refused=false;
    try {westy_workflow_can_work($pdo,10);} catch(RuntimeException $e) {$refused=true;}
    wf_check($refused,'missing ledger plus kill switch retains workflow command refusal');
});
$dynamic = ['enabled'=>true,'managed_providers_enabled'=>true,'tenant_slugs'=>['msp'],'customer_ids'=>[$customer],'agent_ids'=>[7]];
$dynamicAlert = ['tenant_slug'=>'msp','suite_customer_id'=>$customer,'agent_id'=>7];
wf_check(westy_workflow_readiness($dynamicAlert,$dynamic,true,true)===[],'current managed-provider authority grants readiness without per-device scope');
wf_check(westy_workflow_readiness($dynamicAlert,$dynamic,true,false)===['managed_access_unavailable'],'failed dynamic authority cannot fall back to old allowlist readiness');
wf_check(in_array('storage_unavailable',westy_workflow_readiness($dynamicAlert,$dynamic,false,true),true),'managed scope never bypasses missing storage');
/* Hub queries use the same real tenant seam, with separate synthetic storage. */
require_once __DIR__ . '/../lib/westy_hub.php';
$hub = new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$hub->exec("CREATE TABLE agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,is_archived INTEGER,
    hostname TEXT,display_name TEXT,os_name TEXT,capabilities_json TEXT,last_seen_at TEXT,heartbeat_secs INTEGER);
CREATE TABLE clients(id INTEGER PRIMARY KEY,tenant_id INTEGER,name TEXT);
CREATE TABLE westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INTEGER,user_id INTEGER,agent_id INTEGER,
    problem TEXT,status TEXT,created_at TEXT,closed_at TEXT);
INSERT INTO clients VALUES(3,1,'Demo client'),(4,2,'Other client');
INSERT INTO agents VALUES
    (4,1,3,0,'DESK','Front desk','Windows','{}',NULL,60),
    (5,2,4,0,'OTHER','Other computer','Windows','{}',NULL,60),
    (6,1,3,1,'RETIRED','Retired computer','Windows','{}',NULL,60),
    (7,1,4,0,'BROKEN','Broken customer binding','Windows','{}',NULL,60);
INSERT INTO westy_diag_sessions VALUES
    (10,1,9,4,'Own question','aborted','2026-10-10 12:00:00',NULL),
    (11,1,8,4,'Other operator question','error','2026-10-10 12:00:00',NULL),
    (12,2,9,5,'Other tenant question','done','2026-10-10 12:00:00',NULL),
    (13,1,9,6,'Retired question','done','2026-10-10 12:00:00',NULL),
    (14,1,9,7,'Broken binding question','done','2026-10-10 12:00:00',NULL);");
tenant_scope(1,static function () use ($hub): void {
    wf_check(array_column(mp_westy_hub_devices($hub,1,''),'id')===[4],'hub list excludes other tenants, retired devices and broken client bindings');
    wf_check(count(mp_westy_hub_devices($hub,1,'Demo client'))===1,'hub search uses the existing customer label');
    wf_check(mp_westy_hub_devices($hub,1,"' OR 1=1 --")===[],'hub search is a bound value');
    wf_check(mp_westy_hub_device($hub,1,4)['id']===4,'direct selection resolves current permitted computer');
    foreach ([5,6,7,999] as $id) wf_check(mp_westy_hub_device($hub,1,$id)===null,'direct selection excludes unavailable computer '.$id);
    $alerts=array_map(static fn(int $id): array=>['agent_id'=>$id],[4,5,6,7]);
    wf_check(array_column(mp_westy_hub_alerts($hub,1,$alerts,0),'agent_id')===[4],'existing alerts recheck the same current computer/client boundaries');
    wf_check(mp_westy_hub_alerts($hub,1,$alerts,5)===[],'direct selection cannot expose another tenant alert');
    $tech=['id'=>9,'role'=>'tech']; $admin=['id'=>9,'role'=>'admin'];
    wf_check(array_column(mp_westy_hub_sessions($hub,1,$tech,0),'id')===[10],'technician sees only own permitted sessions');
    wf_check(array_column(mp_westy_hub_sessions($hub,1,$admin,0),'id')===[11,10],'administrator sees permitted tenant sessions');
    wf_check(mp_westy_hub_sessions($hub,1,$admin,5)===[],'selected other-tenant computer cannot expose history');
    wf_check(mp_westy_hub_sessions($hub,1,$tech,4)[0]['status']==='aborted','stopped diagnostic state remains stored evidence');
});
$cw=['id'=>westy_workflow_uuid(),'tenant_slug'=>'fixture','customer_id'=>westy_workflow_uuid(),'alert_id'=>3096,'ticket_id'=>88];
$grant=['grant_key'=>westy_workflow_uuid(),'assignee_id'=>7,'expected_version'=>4,'created_at'=>'2026-11-03T18:00:00Z'];
$request=westy_continuation_request($cw,$grant,westy_workflow_uuid());$body=json_encode($request,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
$resume=['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key','grant_key','continuation_key']))
    +['ticket_id'=>88,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=88','version'=>5,'state'=>'working',
        'receipt_id'=>$request['event_key'],'replayed'=>false,'accepted_at'=>'2026-11-03T18:00:01Z','request_sha256'=>hash('sha256',$body)];
wf_check(count($request)===12&&westy_continuation_request_valid($request),'exact twelve-field v2 resume envelope');
$requestClock=strtotime($request['occurred_at']);
foreach([[-30,true],[-31,false],[86400,true],[86401,false]] as [$age,$valid])
    wf_check(westy_continuation_request_current($body,$requestClock+$age)===$valid,'existing receiver request age boundary '.$age);
wf_check(westy_continuation_receipt_valid($request,$resume,$body,88),'exact original resume receipt');
wf_check(westy_continuation_receipt_valid($request,array_replace($resume,['replayed'=>true]),$body,88),'exact resume replay is accepted evidence');
foreach(array_keys($resume) as $key){$bad=$resume;unset($bad[$key]);wf_check(!westy_continuation_receipt_valid($request,$bad,$body,88),'resume requires field '.$key);}
foreach(['schema_version'=>1,'version'=>6,'ticket_id'=>'88','replayed'=>1,'request_sha256'=>str_repeat('0',64),
    'grant_key'=>westy_workflow_uuid(),'continuation_key'=>westy_workflow_uuid(),'accepted_at'=>'2026-02-30T00:00:00Z','state'=>'human_owned','extra'=>true] as $key=>$value)
    wf_check(!westy_continuation_receipt_valid($request,array_replace($resume,[$key=>$value]),$body,88),'bad resume receipt refused: '.$key);
$statusRequest=westy_continuation_request($cw);
$status=['schema_version'=>2,'ok'=>true]+array_intersect_key($statusRequest,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key']))
    +['ticket_id'=>88,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=88','version'=>5,'state'=>'working','receipt_id'=>null,'replayed'=>false,
        'binding'=>['client_id'=>91,'status'=>'active'],'ticket'=>['client_id'=>91,'status'=>'in_progress','assignee_id'=>null,'merged_into_id'=>null,'resolved_at'=>null],
        'pending_grant'=>null,'accepted_continuation'=>['grant_key'=>$request['grant_key'],'continuation_key'=>$request['continuation_key'],
            'event_key'=>$request['event_key'],'version'=>5,'accepted_at'=>$resume['accepted_at'],'request_sha256'=>$resume['request_sha256'],'original_receipt'=>$resume]];
$intent=['body'=>$body,'workflow'=>$cw,'remote_client_id'=>91];
wf_check(westy_continuation_request_valid($statusRequest)&&$statusRequest['expected_version']===0&&$statusRequest['summary']===''
    &&$statusRequest['grant_key']===null&&$statusRequest['continuation_key']===null,'status request has exact null/read-only shape');
wf_check(westy_continuation_status_valid($statusRequest,$status,88)&&westy_continuation_owned($intent,$status),'fresh v2 ownership with exact accepted association');
$bad=$status;$bad['ticket']['client_id']=92;
wf_check(!westy_continuation_status_valid($statusRequest,$bad,88),'different remote binding and ticket client IDs cannot borrow authority');
$bad=$status;$bad['customer_id']=westy_workflow_uuid();
wf_check(!westy_continuation_status_valid($statusRequest,$bad,88),'different permanent customer UUID cannot borrow remote case authority');
$bad=$status;$bad['binding']['client_id']=92;$bad['ticket']['client_id']=92;
wf_check(westy_continuation_status_valid($statusRequest,$bad,88)&&!westy_continuation_owned($intent,$bad),'changed internally matching remote binding cannot override the accepted association');
foreach(array_keys($status) as $key){$bad=$status;unset($bad[$key]);wf_check(!westy_continuation_status_valid($statusRequest,$bad,88),'status requires field '.$key);}
foreach(['working','needs_human','human_owned','resolved','closed_no_action'] as $state){
    $later=$status;$later['version']=6;$later['state']=$state;
    if($state!=='working')$later['ticket']['assignee_id']=7;
    wf_check(westy_continuation_status_valid($statusRequest,$later,88),'original receipt survives later state '.$state);
    wf_check(westy_continuation_owned($intent,$later)===($state==='working'),'historical acceptance cannot override current '.$state);
}
foreach(['merged_into_id'=>9,'resolved_at'=>'2026-11-03T18:01:00Z','assignee_id'=>7,'status'=>'resolved'] as $key=>$value){
    $bad=$status;$bad['ticket'][$key]=$value;wf_check(!westy_continuation_owned($intent,$bad),'current ticket '.$key.' prevents authority');
}
foreach(['open','waiting','resolved','In Progress','Open','Waiting','Resolved','closed','Closed'] as $ticketStatus){
    $bad=$status;$bad['ticket']['status']=$ticketStatus;
    wf_check(!westy_continuation_owned($intent,$bad),'only canonical in_progress grants current ownership, not '.$ticketStatus);
}
foreach(['original_receipt'=>null,'request_sha256'=>str_repeat('1',64),'grant_key'=>westy_workflow_uuid(),'version'=>6] as $key=>$value){
    $bad=$status;$bad['accepted_continuation'][$key]=$value;wf_check(!westy_continuation_status_valid($statusRequest,$bad,88),'accepted association mismatch refused: '.$key);
}
$raw=json_encode($status,JSON_THROW_ON_ERROR);
wf_check(westy_continuation_json($raw)===$status,'strict nested status JSON round trip');
foreach([substr($raw,0,-1).',"ok":true}',str_replace('"client_id":91','"client_id":91,"client_id":91',$raw),
    substr($raw,0,-1).',"\\u006fk":true}'] as $bad)wf_check(westy_continuation_json($bad)===null,'duplicate or escaped duplicate JSON keys refused');
$grantStatus=$status;$grantStatus['state']='needs_human';$grantStatus['version']=4;$grantStatus['accepted_continuation']=null;
$grantStatus['ticket']['status']='open';$grantStatus['ticket']['assignee_id']=7;$grantStatus['pending_grant']=$grant;
wf_check(westy_continuation_status_valid($statusRequest,$grantStatus,88),'exact current assignee grant discoverable');
$grantStatus['ticket']['assignee_id']=8;
wf_check(!westy_continuation_status_valid($statusRequest,$grantStatus,88),'stale assignee grant cannot be discovered');
$contract=json_decode(file_get_contents(__DIR__.'/fixtures/westy_takeback_contract.json'),true,32,JSON_THROW_ON_ERROR);
$body=json_encode($contract['request'],JSON_THROW_ON_ERROR);
foreach (WESTY_TAKEBACK_REFUSALS as $reason) {
    $reply=['ok'=>false,'error'=>$reason];
    $GLOBALS['wf_http']=[409,json_encode($reply)];
    wf_check(westy_workflow_send($body)===$reply,'take-back signs and preserves the 409 refusal '.$reason);
}
foreach ([[422,$contract['refusal']],[409,$contract['refusal']+['extra'=>1]],[409,['ok'=>false,'error'=>'unexpected']],
    [200,$contract['refusal']],[201,$contract['granted']]] as [$code,$wire]) {
    $GLOBALS['wf_http']=[$code,json_encode($wire)];
    wf_check(westy_takeback_reply($contract['request'],westy_workflow_send($body),88)['result']==='unavailable','unrecognized wire response '.$code);
}
foreach ([false,true] as $replayed) {
    $GLOBALS['wf_http']=[200,json_encode(array_replace($contract['granted'],['replayed'=>$replayed]))];
    wf_check(westy_takeback_reply($contract['request'],westy_workflow_send($body),88)['result']==='granted','wire grant and exact replay');
}
echo "Westy workflow: $passed passed.\n";
