<?php
/** Real automatic intake, SYSTEM assessment and ordinary authenticated job poll on the disposable CI database. */
declare(strict_types=1);
if(($argv[1]??null)==='--job-request'){
    // Fresh agent request: only the external ticket responder is supplied by this process.
    function repair_test_receiver(string $body):array{
        $q=json_decode($body,true,32,JSON_THROW_ON_ERROR);
        if($q['action']!=='status')return ['ok'=>false];
        return ['ok'=>true]+array_intersect_key($q,array_flip(['event_key','tenant_slug','customer_id','alert_key','workflow_key','action']))
            +['receipt_id'=>null,'version'=>(int)$q['expected_version'],'state'=>'working','ticket_id'=>10,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=10'];
    }
    array_splice($argv,1,1);require __DIR__.'/run_page.php';return;
}
define('WESTY_S3_TEST_BOOTSTRAP',true);
require __DIR__.'/westy_s1_mysql_test.php';
$p->exec('ALTER TABLE clients ADD UNIQUE KEY uq_clients_tenant_id(tenant_id,id)');
mp_test_execute_sql_file($p,mp_test_migration('2026-11-19_client_autonomy.sql'));
$p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64)');
$token=bin2hex(random_bytes(32));
$p->prepare('UPDATE agents SET auth_token_hash=? WHERE id=1')->execute([hash('sha256',$token)]);

if(!is_dir($root.'/public/api'))mkdir($root.'/public/api',0700,true);
$endpoint=$root.'/public/api/jobs.php';
copy(__DIR__.'/../public/api/jobs.php',$endpoint);
$request=static function(?array $result=null)use($root,$endpoint,$token):array{
    file_put_contents($root.'/config/config.php','<?php return '.var_export($GLOBALS['CONFIG'],true).';');
    $env=base64_encode(json_encode(['method'=>$result===null?'GET':'POST','auth'=>$token],JSON_THROW_ON_ERROR));
    $proc=proc_open([PHP_BINARY,__FILE__,'--job-request',$endpoint,$env],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    if($result!==null)fwrite($pipes[0],json_encode($result,JSON_THROW_ON_ERROR));
    fclose($pipes[0]);$raw=stream_get_contents($pipes[1]);$err=stream_get_contents($pipes[2]);
    fclose($pipes[1]);fclose($pipes[2]);$exit=proc_close($proc);
    check($exit===0,'ordinary job request completed: '.$err);
    $reply=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    check(($reply['ok']??false)===true,'ordinary job response: '.($reply['error']??'missing'));
    return $reply;
};
$automaticRead=$answerFor('ordinary','Reads device state');
$begin=static function(bool $automatic=true,string $level='auto',bool $retryAssess=false,bool $matching=true)use($p,$resetS1,$startS1,$system,$finish,$ordinary,$automaticRead):array{
    $resetS1();$GLOBALS['CONFIG']['westy_repairs']['enabled']=true;
    $p->exec("UPDATE ai_staff_members SET status='active',stopped_by=NULL,stopped_at=NULL WHERE tenant_id=1");
    $p->prepare('UPDATE client_autonomy_policies SET level_c1=?,stopped_at=NULL WHERE tenant_id=1 AND client_id=1')->execute([$level]);
    $p->exec("UPDATE users SET westy_permission='auto' WHERE id=1");
    $p->exec("UPDATE agents SET agent_version='1.27.0' WHERE id=1");
    $p->exec("UPDATE alerts SET status=IF(id=1,'open','resolved'),opened_at=UTC_TIMESTAMP()");
    if(!$matching)$p->exec("UPDATE alerts SET rule_key='cpu',metric_key='cpu',instance='' WHERE id=1");
    else $p->exec("UPDATE alerts SET rule_key='svc_running:Spooler',metric_key='svc_running',instance='Spooler' WHERE id=1");
    $system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
    $device=diag_load_agent($p,1,1);
    check($device['agent_version']==='1.27.0' && westy_adaptive_intake_ready($p,$device),'1.27.0 SYSTEM runtime is present before intake');
    if($automatic)$q=$startS1();
    else{$q=westy_queue_start($p,1,[1],westy_workflow_uuid());westy_queue_tick($p);}
    $item=queue_item($q);$sid=(int)$item['session_id'];check($sid>0,'case admitted and attached');
    $GLOBALS['queue_provider_reply']=$automatic?$automaticRead():$ordinary();westy_queue_tick($p);
    $claim=$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
    if($retryAssess){
        $p->prepare("UPDATE endpoint_shell_actions SET claimed_at=UTC_TIMESTAMP()-INTERVAL 21 SECOND WHERE tenant_id=1 AND action_id=?")
            ->execute([json_decode($claim['payload_json'],true)['action_id']]);
        endpoint_shell_prune($p,1,20);westy_queue_tick($p);
        $claim=$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];
    }
    $finish(1,$claim); // The result ran but is incomplete. That still opens the recipe turn.
    $s=westy_diag_session_get($p,1,$sid);$w=westy_workflow_for_session($p,$sid);
    check(westy_adaptive_saved_stage(westy_adaptive_history($p,$s)[0])['name']==='assess','first job is the server assessment');
    $GLOBALS['queue_provider_requests']=[];
    return [$q,$s,$w];
};
$audits=static function(array $s,string $action)use($p):array{
    $q=$p->prepare('SELECT detail FROM audit_log WHERE tenant_id=? AND agent_id=? AND action=? AND detail LIKE ? ORDER BY id');
    $q->execute([$s['tenant_id'],$s['agent_id'],$action,'session='.$s['id'].' %']);return $q->fetchAll(PDO::FETCH_COLUMN);
};
$prefix=static fn(array $s,array $w):string=>'session='.$s['id'].' workflow='.$w['id'].' automation=1 phase=';
final class RecipeTestStatement extends PDOStatement {
    protected function __construct(private Closure $before){}
    public function execute(?array $params=null):bool{
        ($this->before)($this->queryString);
        return parent::execute($params);
    }
}
$observe=static function(Closure $before,Closure $run)use($p):mixed{
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[RecipeTestStatement::class,[$before]]);
    try{return $run();}finally{$p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]);}
};
$locksRecipeSession=static fn(string $sql):bool=>(bool)preg_match('/\bFROM\s+westy_diag_sessions\b.*\bworkflow_key\s*=\s*\?.*\bFOR\s+UPDATE\b/is',$sql);
$fenceFailure=static function(string $sql,string $fault,int &$hit):void{
    if(!preg_match('/\bSELECT\s+status\s+FROM\s+westy_alert_queues\b.*\bFOR\s+UPDATE\b/is',$sql))return;
    ++$hit;$e=new PDOException('Synthetic locked Stop read failure');
    $e->errorInfo=$fault==='lock_wait'?['HY000',1205,'lock timeout']:['HY000',1105,'unavailable'];throw $e;
};
$report=['ok'=>true,'data'=>['hypothesis'=>'','explanation'=>'','probe_script'=>null,'done'=>true,'report'=>'Synthetic assessment needs follow-up.']];
$cards=static fn(array $q):int=>(int)tenant_query($p,"SELECT COUNT(*) FROM westy_queue_approvals WHERE tenant_id=? AND item_id=? AND kind='recipe' AND status='pending'",[1,queue_item($q)['id']])->fetchColumn();
foreach(['completion','idle','replacement'] as $case){
    $retryAssess=$case==='replacement';
    [$q,$s,$w]=$begin(retryAssess:$retryAssess);
    $device=diag_load_agent($p,1,1);$item=queue_item($q);
    check($device['agent_version']==='1.27.0' && endpoint_terminal_alert_target($p,$device) && endpoint_terminal_alert_presence($p,1)
        && westy_queue_recipe_automatic($p,$item,1,$recipe['body']),'1.27.0 SYSTEM target and exact automatic catalog recipe are eligible');
    if($case==='idle'){
        $exec=westy_diag_probe_executing($p,(int)$s['id']);$job=westy_diag_job_for_probe($p,(int)$exec['job_id'],1);
        check(westy_diag_probe_store_result($p,(int)$exec['id'],westy_diag_excerpt($job['output'])),'prior tick already persisted the actual assessment');
    }
    $progress=0;$GLOBALS['queue_handoff_receiver']=static function(string $raw)use(&$progress){if(json_decode($raw,true)['action']==='progress')++$progress;return null;};
    try{westy_queue_tick($p);}finally{unset($GLOBALS['queue_handoff_receiver']);}
    if($case!=='idle')check($progress>0,'assessment progress reached the same ticket before recipe delivery');
    $marker=$prefix($s,$w);
    check($audits($s,'westy_recipe_first')===[$marker.'intent',$marker.'outcome outcome=dispatched'],'one intent and one committed dispatch outcome');
    $r=tenant_query($p,'SELECT wr.state,ar.job_id FROM westy_repair_attempts wr JOIN automation_runs ar ON ar.id=wr.automation_run_id
        WHERE wr.tenant_id=? AND wr.workflow_id=? AND ar.automation_id=?',[1,$w['id'],1])->fetch();
    $job=(int)$r['job_id'];check($job>0 && !$GLOBALS['queue_provider_requests'] && !$cards($q),'recipe runs before another stage or planner');
    $probes=westy_diag_probes_for($p,(int)$s['id']);
    check(count($probes)===($retryAssess?2:1) && !in_array(null,array_column($probes,'result_excerpt'),true),'each assessment has its own stored result');
    if($retryAssess)check(repair_execution_not_started($p,1,(int)$probes[0]['job_id']),'first assessment is a real PR 1 not-started receipt');
    check(!isset($system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']),
        'online SYSTEM poll leaves this recipe for the ordinary job poll');
    $offered=$request()['job'];
    check((int)$offered['id']===$job && $offered['job_type']==='powershell' && $offered['payload']===$recipe['body']
        && $p->query('SELECT delivered_at FROM repair_executions WHERE job_id='.$job)->fetchColumn()!==null,'ordinary authenticated poll offers the exact recipe and claims its receipt');
    $request(['job_id'=>$job,'status'=>'done','exit_code'=>0,'output'=>'Synthetic service completion']);
    $system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
    westy_queue_tick($p);
    check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='done' && $p->query('SELECT agent_version FROM agents WHERE id=1')->fetchColumn()==='1.27.0'
        && endpoint_terminal_alert_presence($p,1) && westy_repair_current_attempt($p,$w)['state']==='observing'
        && (int)$p->query('SELECT COUNT(*) FROM westy_repair_attempts')->fetchColumn()===1
        && !$GLOBALS['queue_provider_requests'],'first reconcile observes the same completed repair on the 1.27.0 device');
    if($case==='completion'){
        $outcome=null;
        check(westy_repair_step($p,$s,['automation_id'=>1],true,$outcome) && $outcome==='existing_attempt'
            && (int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===1,'reconciling the existing attempt reports its actual outcome');
    }
}
foreach([true,false] as $automatic){
    [$q,$s,$w]=$begin($automatic,'propose');$GLOBALS['queue_provider_reply']=$report;westy_queue_tick($p);
    if($automatic)check(!$cards($q) && !$audits($s,'westy_recipe_first') && count($GLOBALS['queue_provider_requests'])===1,'automatic propose continues adaptively without card or intent');
    else{
        $marker=$prefix($s,$w);westy_queue_tick($p);westy_queue_tick($p);
        check($cards($q)===1 && $audits($s,'westy_recipe_first')===[$marker.'intent',$marker.'outcome outcome=proposed']
            && !$GLOBALS['queue_provider_requests'] && westy_diag_probe_count($p,(int)$s['id'])===1,'staff proposal holds the next adaptive turn');
    }
}
[$q,$s,$w]=$begin(matching:false);$GLOBALS['queue_provider_reply']=$report;westy_queue_tick($p);
check(!$audits($s,'westy_recipe_first') && count($GLOBALS['queue_provider_requests'])===1,'no matching automation continues adaptively');
[$q,$s,$w]=$begin();$marker=$prefix($s,$w);
mp_active_tenant_write($p,1,static fn()=>mp_audit_write($p,1,1,1,'westy_recipe_first',$marker.'intent','',true));
$GLOBALS['queue_provider_reply']=$report;westy_queue_tick($p);
check($audits($s,'westy_recipe_first')===[$marker.'intent'] && count($GLOBALS['queue_provider_requests'])===1
    && !$cards($q) && !westy_repair_current_attempt($p,$w),'crash after intent consumes the turn, even without an outcome');
[$q,$s,$w]=$begin();$marker=$prefix($s,$w);
$exec=westy_diag_probe_executing($p,(int)$s['id']);$job=westy_diag_job_for_probe($p,(int)$exec['job_id'],1);
check(westy_diag_probe_store_result($p,(int)$exec['id'],westy_diag_excerpt($job['output']))
    && westy_queue_recipe_automatic($p,queue_item($q),1,$recipe['body']),'stored assessment and eligible automatic recipe before reservation');
$reserve=static fn()=>westy_repair_first($p,$s,$w,queue_item($q),['automation_id'=>1]);
foreach(['unavailable','lock_wait'] as $fault){
    $hit=0;
    $wait=$observe(static function($sql)use($fenceFailure,$fault,&$hit){$fenceFailure($sql,$fault,$hit);},$reserve);
    check($hit===1 && $wait && !$p->inTransaction() && !$audits($s,'westy_recipe_first') && !westy_repair_current_attempt($p,$w),
        'a failed Stop read defers the recipe without consuming its turn: '.$fault);
}
// Give the losing worker an older snapshot before either worker takes its tenant lock.
$isolation=$p->query('SELECT @@SESSION.transaction_isolation')->fetchColumn();
$p->exec('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ');
try{
    $won=false;$reads=[];
    $wait=$observe(static function(string $sql)use($p,$other,$s,$marker,$audits,$locksRecipeSession,&$won,&$reads){
        if(!$won && $p->inTransaction()){
            $won=true;
            check($audits($s,'westy_recipe_first')===[],'losing transaction already sees the empty intent snapshot');
            mp_active_tenant_write($other,1,static fn()=>mp_audit_write($other,1,(int)$s['user_id'],1,'westy_recipe_first',$marker.'intent','',true));
            check($audits($s,'westy_recipe_first')===[],'ordinary read still sees the old snapshot after the winner commits');
        }
        if($locksRecipeSession($sql))$reads[]='session';
        if(str_contains($sql,"'westy_recipe_first'"))$reads[]='intent';
    },$reserve);
}finally{
    $p->prepare('SET SESSION transaction_isolation = ?')->execute([$isolation]);
}
check($reads===['session','intent'] && !$p->inTransaction() && !$other->inTransaction(),'loser locks the session before reading its intent and both transactions end');
check($won && !$wait && $audits($s,'westy_recipe_first')===[$marker.'intent'] && !westy_repair_current_attempt($p,$w) && !$cards($q),
    'an intent committed on the other connection after this snapshot prevents a second turn');
westy_diag_session_close($p,1,(int)$s['id'],'aborted',null);
$outcome=null;
check(!westy_repair_step($p,westy_diag_session_get($p,1,(int)$s['id']),['automation_id'=>1],true,$outcome)
    && $outcome==='refused:session_closed','a closed session reports the reason for the early return');
[$q,$s,$w]=$begin();
// A competing permission change commits with the intent and invalidates the next guarded selection.
$p->exec("CREATE TRIGGER recipe_policy_race AFTER INSERT ON audit_log FOR EACH ROW BEGIN
    IF NEW.action='westy_recipe_first' AND NEW.detail LIKE '% phase=intent' THEN UPDATE client_autonomy_policies SET level_c1='propose' WHERE tenant_id=1 AND client_id=1; END IF; END");
try{westy_queue_tick($p);}finally{$p->exec('DROP TRIGGER recipe_policy_race');}
$rows=$audits($s,'westy_recipe_first');
check(count($rows)===2 && str_starts_with($rows[1],$prefix($s,$w).'outcome outcome=refused:') && !$cards($q) && !westy_repair_current_attempt($p,$w) && !$GLOBALS['queue_provider_requests'],'authority changed after intent refuses without opening an automatic card');
$p->exec("UPDATE client_autonomy_policies SET level_c1='auto' WHERE tenant_id=1 AND client_id=1");
$GLOBALS['queue_provider_reply']=$report;westy_queue_tick($p);
check($audits($s,'westy_recipe_first')===$rows && count($GLOBALS['queue_provider_requests'])===1,'later restoration never creates a second decision');
[$q,$s,$w]=$begin();
$p->exec("CREATE TRIGGER recipe_stop_after_intent AFTER INSERT ON audit_log FOR EACH ROW BEGIN
    IF NEW.action='westy_recipe_first' AND NEW.detail LIKE '% phase=intent' THEN UPDATE westy_automatic_intake SET stopped=1 WHERE tenant_id=NEW.tenant_id; END IF; END");
try{westy_queue_tick($p);}finally{$p->exec('DROP TRIGGER recipe_stop_after_intent');}
$marker=$prefix($s,$w);
check($audits($s,'westy_recipe_first')===[$marker.'intent',$marker.'outcome outcome=refused:cannot_dispatch']
    && !westy_repair_current_attempt($p,$w),'an intake Stop after intent records the dispatch refusal');
[$q,$s,$w]=$begin();$p->exec("CREATE TRIGGER recipe_reservation_loss BEFORE INSERT ON automation_runs FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic lost reservation'");
try{westy_queue_tick($p);}finally{$p->exec('DROP TRIGGER recipe_reservation_loss');}
$marker=$prefix($s,$w);$rows=$audits($s,'westy_recipe_first');
check($rows===[$marker.'intent',$marker.'outcome outcome=refused:skipped'] && !westy_repair_current_attempt($p,$w)
    && !$GLOBALS['queue_provider_requests'],'dispatch refusal after successful previews rolls back the job and records its reason');
$GLOBALS['queue_provider_reply']=$report;westy_queue_tick($p);
check($audits($s,'westy_recipe_first')===$rows && count($GLOBALS['queue_provider_requests'])===1,'a refused reservation resumes diagnosis on the next tick');
[$q,$s,$w]=$begin(level:'propose');$propose(westy_workflow_checks()['storage'],power:'no');westy_queue_tick($p);
$second=$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal'];$finish(1,$second);
$stages=westy_adaptive_history($p,$s);
check(westy_adaptive_saved_stage(end($stages))['name']==='diagnose','case has already dispatched a genuine later adaptive stage');
$p->exec("UPDATE client_autonomy_policies SET level_c1='auto' WHERE tenant_id=1 AND client_id=1");
$GLOBALS['queue_provider_reply']=$automaticRead();westy_queue_tick($p);
check(!$audits($s,'westy_recipe_first') && !westy_repair_current_attempt($p,$w),'a newly eligible recipe cannot interrupt a later stage');

$stop=static function(string $kind,array $q)use($p):void{
    if($kind==='intake'){$state=westy_intake_state($p);westy_intake_update($p,$state['revision'],$state['after_alert_id'],true);}
    if($kind==='queue')westy_queue_control($p,$q['id'],1,'admin','stop');
    if($kind==='role'){
        $p->exec("UPDATE users SET role='tech' WHERE id=2");
        s3_fixture_post($p,2,['action'=>'ai_staff_stop','ai_staff_id'=>ai_staff_member($p,'l1_tech')['id']]);
        check(westy_queue_get($p,$q['id'])['status']==='running','role-only stop leaves the queue running');
    }
    if($kind==='client')$p->exec('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1');
    if($kind==='takeover')$GLOBALS['remote']='human_owned';
};
foreach(['intake','queue','role','client','takeover'] as $kind){
    [$q,$s,$w]=$begin();$stop($kind,$q);westy_queue_tick($p);
    check(!$audits($s,'westy_recipe_first') && !$cards($q) && !westy_repair_current_attempt($p,$w),'no recipe after '.$kind);
}
foreach([[true,false],[true,true],[false,true]] as [$automatic,$matching]){
    [$q,$s,$w]=$begin($automatic,matching:$matching);$propose(westy_workflow_checks()['storage'],power:$automatic?'no':null);
    if(!$matching){$stop('client',$q);westy_queue_tick($p);}
    else{
        // The candidate passed preview. The client stops before the recipe's locked decision.
        $stopped=false;
        $observe(static function(string $sql)use($other,$locksRecipeSession,&$stopped){
            if(!$stopped && $locksRecipeSession($sql)){
                $other->exec('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1');
                $stopped=true;
            }
        },static fn()=>westy_queue_tick($p));
        check($stopped,'client Stop landed after the matching recipe passed preview');
    }
    check(westy_diag_session_get($p,1,(int)$s['id'])['status']==='error'
        && $audits($s,'westy_session_closed')===['session='.$s['id'].' cause=escalation:stopped']
        && !$audits($s,'westy_recipe_first') && !$cards($q) && (int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===0,
        'adaptive driver closes on client Stop in the assessment tick, matching recipe='.(int)$matching.' automatic='.(int)$automatic);
}

$ageRetry=static function(array $s)use($p):void{
    $p->prepare("UPDATE audit_log SET created_at=UTC_TIMESTAMP()-INTERVAL 61 SECOND WHERE tenant_id=? AND agent_id=? AND action='westy_infra_retry' AND detail LIKE ?")
        ->execute([$s['tenant_id'],$s['agent_id'],'session='.$s['id'].' %']);
};
$failed=static function(string $kind='provider')use($p,$begin,$audits):array{
    [$q,$s,$w]=$begin(matching:false);
    $GLOBALS['queue_provider_reply']=$kind==='provider'?['ok'=>false,'error'=>'synthetic outage']:['ok'=>true,'data'=>['done'=>'invalid']];
    westy_queue_tick($p);
    $current=westy_workflow_for_session($p,(int)$s['id']);
    check($audits($s,'westy_infra_retry')===['session='.$s['id'].' kind='.$kind.' n=1']
        && westy_diag_session_get($p,1,(int)$s['id'])['status']==='active' && $current['remote_state']==='working'
        && $current['pending_payload']===null && count($GLOBALS['queue_provider_requests'])===1,'first '.$kind.' failure leaves the case open on its ticket');
    return [$q,$s,$w];
};
[$q,$s,$w]=$failed();$held=queue_item($q);westy_queue_tick($p);
check(count($GLOBALS['queue_provider_requests'])===1 && queue_item($q)===$held && westy_diag_probe_count($p,(int)$s['id'])===1,'60 second backoff leaves item, command and provider count untouched');
$ageRetry($s);$propose(westy_workflow_checks()['storage'],power:'no');westy_queue_tick($p);
$grant=$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false])['terminal']??null;
check($grant && count($GLOBALS['queue_provider_requests'])===3 && westy_diag_probe_count($p,(int)$s['id'])===2,'ordinary retry runs both planner and independent reviewer and reserves a fresh command');
[$q,$s,$w]=$failed('malformed');$ageRetry($s);
check($audits($s,'westy_answer_correction')===['session='.$s['id'].' step=1 reason=done was missing or not a boolean'],'the automatic retry keeps the reason');
$GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['done'=>'invalid']];westy_queue_tick($p);
check(str_contains(json_encode($GLOBALS['queue_provider_requests'][1]),'could not be used, so nothing ran: done was missing or not a boolean')
    && count($audits($s,'westy_answer_correction'))===1 && $audits($s,'westy_session_closed')===['session='.$s['id'].' cause=escalation:provider_failed'],
    'the automatic retry is told the reason, and a second unusable answer closes it once');
[$q,$s,$w]=$failed('malformed');$ageRetry($s);
$GLOBALS['queue_provider_reply']=['ok'=>false,'error'=>'second synthetic outage'];westy_queue_tick($p);
check(count($audits($s,'westy_infra_retry'))===1 && $audits($s,'westy_session_closed')===['session='.$s['id'].' cause=escalation:provider_failed']
    && westy_diag_session_get($p,1,(int)$s['id'])['status']==='error','second failure closes once with the provider cause');
$escalations=0;$GLOBALS['queue_handoff_receiver']=static function(string $raw)use(&$escalations){if(json_decode($raw,true)['action']==='escalate')++$escalations;return null;};
try{westy_queue_tick($p);westy_queue_tick($p);}finally{unset($GLOBALS['queue_handoff_receiver']);}
check($escalations===1 && westy_workflow_for_session($p,(int)$s['id'])['remote_state']==='needs_human','one ticket escalation for both failures');
foreach(['intake','queue','client'] as $kind){
    [$q,$s,$w]=$failed();$ageRetry($s);$stop($kind,$q);$retryReads=0;
    $observe(static function(string $sql)use(&$retryReads){
        if(str_contains($sql,"'westy_infra_retry'"))++$retryReads;
    },static fn()=>westy_queue_tick($p));
    check(count($GLOBALS['queue_provider_requests'])===1 && westy_diag_probe_count($p,(int)$s['id'])===1
        && $audits($s,'westy_session_closed')===['session='.$s['id'].' cause=escalation:stopped']
        && westy_diag_session_get($p,1,(int)$s['id'])['status']==='aborted'
        && ($kind==='client'? $retryReads>0 : $retryReads===0),'retry closes after '.$kind.' Stop before another provider call');
    if($kind==='queue')check(queue_item($q)['status']==='needs_human','queue Stop drains the case in its own tick');
    westy_queue_tick($p);
    check(queue_item($q)['status']==='needs_human' && westy_workflow_for_session($p,(int)$s['id'])['remote_state']==='needs_human' && count($GLOBALS['queue_provider_requests'])===1,
        $kind.' Stop hands off the closed case');
}
[$q,$s,$w]=$failed();$ageRetry($s);$stop('role',$q);
$snapshot=static fn()=>[westy_queue_get($p,$q['id']),queue_item($q),westy_diag_session_get($p,1,(int)$s['id']),
    westy_workflow_for_session($p,(int)$s['id']),westy_diag_probes_for($p,(int)$s['id']),$audits($s,'westy_infra_retry')];
$held=$snapshot();$handoffs=0;
$GLOBALS['queue_handoff_receiver']=static function()use(&$handoffs){++$handoffs;return null;};
try{westy_queue_tick($p);westy_queue_tick($p);}finally{unset($GLOBALS['queue_handoff_receiver']);}
check($snapshot()===$held && !$handoffs && count($GLOBALS['queue_provider_requests'])===1 && !$audits($s,'westy_session_closed'),
    'L1 role Stop holds the entire waiting case across ticks without a provider call or ticket handoff');
s3_fixture_post($p,1,['action'=>'ai_staff_resume','ai_staff_id'=>ai_staff_member($p,'l1_tech')['id']]);
$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);
$propose(westy_workflow_checks()['storage'],power:'no');westy_queue_tick($p);
check(count($GLOBALS['queue_provider_requests'])===3 && westy_diag_probe_count($p,(int)$s['id'])===2
    && count($audits($s,'westy_infra_retry'))===1 && !$audits($s,'westy_session_closed'),'Resume runs the due retry with its independent review');

// These Stops commit after the tick's own admission check and before the retry's locking fence.
foreach(['intake','role'] as $kind){
    [$q,$s,$w]=$failed();$ageRetry($s);$stopped=false;
    $other->exec("UPDATE users SET role='tech' WHERE id=2");
    $observe(static function(string $sql)use($other,$kind,&$stopped){
        if($stopped||!str_contains($sql,"'westy_infra_retry'"))return;
        $stopped=true;
        fixture_other_process(static function()use($other,$kind){
            if($kind==='role')s3_fixture_post($other,2,['action'=>'ai_staff_stop','ai_staff_id'=>ai_staff_member($other,'l1_tech')['id']]);
            else{$state=westy_intake_state($other);westy_intake_update($other,$state['revision'],$state['after_alert_id'],true);}
        });
    },static fn()=>westy_queue_tick($p));
    $closed=$kind==='intake';
    check($stopped && count($GLOBALS['queue_provider_requests'])===1 && westy_diag_probe_count($p,(int)$s['id'])===1
        && $audits($s,'westy_session_closed')===($closed?['session='.$s['id'].' cause=escalation:stopped']:[])
        && westy_diag_session_get($p,1,(int)$s['id'])['status']===($closed?'aborted':'active'),
        'driver honors a newly committed '.$kind.' Stop before the retry planner');
}
[$q,$s,$w]=$failed();$ageRetry($s);$stop('client',$q);
tenant_query($p,'UPDATE endpoint_shell_presence SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 36 SECOND WHERE tenant_id=? AND agent_id=? AND session_id=?',[1,1,endpoint_terminal_presence(1,1,null)]);
westy_queue_tick($p);
check(queue_item($q)['reason']==='terminal_offline' && westy_queue_get($p,$q['id'])['active_item_id']===null
    && westy_diag_session_get($p,1,(int)$s['id'])['status']==='active' && count($GLOBALS['queue_provider_requests'])===1,
    'the ordinary offline path parks a waiting retry before the driver can see a client Stop');
$system(1,'terminal_poll',['runtime'=>ENDPOINT_TERMINAL_RUNTIME,'tty_supported'=>false]);westy_queue_tick($p);
check($audits($s,'westy_session_closed')===['session='.$s['id'].' cause=escalation:stopped'] && count($GLOBALS['queue_provider_requests'])===1
    && westy_diag_probe_count($p,(int)$s['id'])===1,'reconnection reaches the client Stop before any retry call or command');
[$q,$s,$w]=$failed();$ageRetry($s);$propose(westy_workflow_checks()['storage'],power:'no');
$GLOBALS['queue_provider_hook']=static fn()=>$stop('client',$q);
westy_queue_tick($p);westy_queue_tick($p);
check(count($GLOBALS['queue_provider_requests'])===2 && westy_diag_probe_count($p,(int)$s['id'])===1
    && $audits($s,'westy_session_closed')===['session='.$s['id'].' cause=escalation:stopped'],
    'Stop during the retry planner prevents the separate reviewer call and command');
[$q,$s,$w]=$failed();$ageRetry($s);$held=queue_item($q);
foreach(['unavailable','lock_wait'] as $fault){
    $hit=0;
    $observe(static function($sql)use($fenceFailure,$fault,&$hit){$fenceFailure($sql,$fault,$hit);},static fn()=>westy_queue_tick($p));
    check($hit===1 && count($GLOBALS['queue_provider_requests'])===1 && queue_item($q)===$held && !$audits($s,'westy_session_closed')
        && westy_diag_session_get($p,1,(int)$s['id'])['status']==='active','locking Stop read '.$fault.' defers without changing the case');
}
check(!$p->inTransaction() && !$other->inTransaction(),'queue, retry and Stop cases release both transactions');
echo "Recipe first and provider retry MySQL checks passed.\n";
