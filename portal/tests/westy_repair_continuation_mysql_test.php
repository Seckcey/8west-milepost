<?php
/** Actual B-shaped retained repair, v2 continuation, approval, dispatcher and migration; synthetic transport only. */
declare(strict_types=1);
require __DIR__.'/westy_capability_policy_mysql_test.php';
require_once $root.'/lib/westy_automatic_retry.php';
$systemFixture = in_array('--system', $argv, true);
// Observe the actual CLI writes around selected worker ticks and keep ordinary diagnostics visible.
final class ContinuationTestStderr extends php_user_filter
{
    public function filter($in, $out, &$consumed, $closing): int
    {
        while ($bucket = stream_bucket_make_writeable($in)) {
            $this->params->text .= $bucket->data;
            $consumed += $bucket->datalen;
            stream_bucket_append($out, $bucket);
        }
        return PSFS_PASS_ON;
    }
}
stream_filter_register('continuation.test.stderr', ContinuationTestStderr::class);
function continuation_test_stderr(callable $run): string
{
    $capture = (object)['text'=>''];
    $filter = stream_filter_append(STDERR, 'continuation.test.stderr', STREAM_FILTER_WRITE, $capture);
    if ($filter === false) throw new RuntimeException('Cannot capture continuation diagnostics');
    try { $run(); } finally { stream_filter_remove($filter); }
    return $capture->text;
}

function continuation_test_unbound_ticks(PDO $pdo, string $workflow, int $ticks): void
{
    $before=westy_takeback_counts();
    $firstLine='Westy continuation '.$workflow.' held: the grant does not match a saved take-back request.'.PHP_EOL;
    for ($visit=1;$visit<=$ticks;++$visit) {
        $log=continuation_test_stderr(static fn()=>check(!westy_continuation_tick($pdo),'an unbound grant cannot activate'));
        $after=westy_takeback_counts();
        check($log===($visit===1?$firstLine:'') && $after['unbound']===$before['unbound']+$visit && $after['sent']===$before['sent'],
            'unbound grants count each visit and print only on the first');
    }
    $rows=$pdo->prepare("SELECT tenant_id FROM audit_log WHERE tenant_id=? AND action='westy_takeback_unbound' AND detail=?");
    $rows->execute([tenant_require(),'workflow='.$workflow]);
    check(array_map('intval',$rows->fetchAll(PDO::FETCH_COLUMN))===[tenant_require()],'one audit row identifies this workflow and tenant');
}
$beforeMigration=$repairHistory();
$originalAttempt=$p->query('SELECT * FROM westy_repair_attempts')->fetch();$originalRun=(int)$originalAttempt['automation_run_id'];
$oldSid=(int)$i['session_id'];$oldJob=$job;$oldQueue=$q;$oldItem=$i;
$schemaState=westy_repair_continuation_schema($p);
check($schemaState['state']==='original'&&count($schemaState['migrations'])===2,'original exact schema selects both committed migration files in order');
$runStatements=mp_test_sql_statements((string)file_get_contents(mp_test_migration(basename($schemaState['migrations'][0]))));
$attemptStatements=mp_test_sql_statements((string)file_get_contents(mp_test_migration(basename($schemaState['migrations'][1]))));
check(count($runStatements)===3&&count($attemptStatements)===3,'each successor migration contains two session pins and one atomic MySQL ALTER');
$statements=array_merge($runStatements,$attemptStatements);
foreach($runStatements as $sql)$p->exec($sql);
$schemaState=westy_repair_continuation_schema($p);
check($schemaState['state']==='runs_only'&&$schemaState['migrations']===['portal/db/migrations/2026-11-04_westy_unsent_repair_attempts.sql'],
    'an interrupted first ALTER selects only the missing attempts file without a duplicate-column retry');
check(!westy_repair_continuation_installed($p),'half-applied successor schema cannot authorize a continuation');
$partial=null;try{westy_continuation_prepare($p,$w['id'],$statusReply);}catch(RuntimeException $e){$partial=$e->getMessage();}
check($partial==='continuation_existing_repair','partial schema preserves the existing repair hold without a new intent');
foreach($attemptStatements as $sql)$p->exec($sql);
check(westy_repair_continuation_installed($p),'complete actual MySQL migration is recognized');
for($n=0;$n<2;$n++)check(westy_repair_continuation_schema($p)===['state'=>'complete','migrations'=>[]],
    'preapplied and repeated complete classification selects no SQL '.$n);
$cli=[];$cliExit=0;
exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg(__DIR__.'/../../tools/deploy/westy_unsent_repair_schema.php')
    .' --portal-root '.escapeshellarg($root),$cli,$cliExit);
$cliResult=json_decode(implode("\n",$cli),true);
check($cliExit===0&&$cliResult['state']==='complete'&&$cliResult['migrations']===[]
    &&$cliResult['read_only']===true&&$cliResult['transaction_rolled_back']===true,
    'the actual metadata-only CLI selects no repeat SQL and rolls back its read-only transaction');
$p->exec('ALTER TABLE automation_runs ALTER CHECK ck_autorun_unsent_key NOT ENFORCED');
check(westy_repair_continuation_schema($p)===['state'=>'unexpected','migrations'=>[]],
    'a disabled lineage constraint holds rather than selecting a duplicate-column migration');
$p->exec('ALTER TABLE automation_runs ALTER CHECK ck_autorun_unsent_key ENFORCED');
foreach(['attempt_key(8)','created_at DESC'] as $extraPart){
    $p->exec('ALTER TABLE automation_runs DROP FOREIGN KEY fk_autorun_unsent_predecessor');
    $p->exec('ALTER TABLE automation_runs DROP INDEX uq_autorun_unsent_predecessor,ADD UNIQUE KEY uq_autorun_unsent_predecessor(predecessor_run_id,'.$extraPart.')');
    $p->exec('ALTER TABLE automation_runs ADD CONSTRAINT fk_autorun_unsent_predecessor FOREIGN KEY(predecessor_run_id) REFERENCES automation_runs(id) ON DELETE RESTRICT');
    $p->beginTransaction();
    try{
        $insert=$p->prepare('INSERT INTO automation_runs(automation_id,alert_id,agent_id,attempt_key,predecessor_run_id,created_at) VALUES(3,2001,3,?,?,?)');
        $insert->execute(['11111111-1111-4111-8111-111111111111',$originalRun,'2026-01-01 00:00:00']);
        $insert->execute(['22222222-2222-4222-8222-222222222222',$originalRun,'2026-01-01 00:00:01']);
        check((int)$p->query('SELECT COUNT(*) FROM automation_runs WHERE predecessor_run_id='.$originalRun)->fetchColumn()===2,
            'malformed extra index part really weakens parent uniqueness: '.$extraPart);
        check(westy_repair_continuation_schema($p)===['state'=>'unexpected','migrations'=>[]],
            'every selected index part must match, including prefix or descending additions: '.$extraPart);
    }finally{$p->rollBack();}
    $p->exec('ALTER TABLE automation_runs DROP FOREIGN KEY fk_autorun_unsent_predecessor');
    $p->exec('ALTER TABLE automation_runs DROP INDEX uq_autorun_unsent_predecessor,ADD UNIQUE KEY uq_autorun_unsent_predecessor(predecessor_run_id)');
    $p->exec('ALTER TABLE automation_runs ADD CONSTRAINT fk_autorun_unsent_predecessor FOREIGN KEY(predecessor_run_id) REFERENCES automation_runs(id) ON DELETE RESTRICT');
}
$stripColumns=static function(array $rows):array{
    foreach(['automation_runs','westy_repair_attempts'] as $table)foreach($rows[$table] as &$row){unset($row['attempt_key'],$row['predecessor_run_id']);}unset($row);
    return $rows;
};
check($stripColumns($repairHistory())===$beforeMigration,'migration preserves every pre-existing field and row');
check(denied(static fn()=>$p->exec('INSERT INTO automation_runs(automation_id,alert_id,agent_id) SELECT automation_id,alert_id,agent_id FROM automation_runs WHERE id='.$originalRun)),
    'empty-key original automation and alert uniqueness survives migration');
check(denied(static fn()=>$p->exec("INSERT INTO automation_runs(automation_id,alert_id,agent_id,attempt_key,predecessor_run_id) VALUES(3,2001,3,'11111111-1111-4111-8111-111111111111',999999)")),
    'successor cannot reference a missing predecessor run');
// The inverse is permitted only while the fixture has no successor identities.
check((int)$p->query("SELECT (SELECT COUNT(*) FROM automation_runs WHERE attempt_key<>'' OR predecessor_run_id IS NOT NULL)
    +(SELECT COUNT(*) FROM westy_repair_attempts WHERE attempt_key<>'')")->fetchColumn()===0,
    'pre-successor inverse proves no appended run identity exists');
$p->exec("ALTER TABLE westy_repair_attempts DROP CHECK ck_westy_repair_attempt_key,DROP PRIMARY KEY,ADD PRIMARY KEY(workflow_id),DROP COLUMN attempt_key");
$p->exec("ALTER TABLE automation_runs DROP FOREIGN KEY fk_autorun_unsent_predecessor,DROP CHECK ck_autorun_unsent_key,
    DROP INDEX uq_autorun,DROP INDEX uq_autorun_unsent_predecessor,ADD UNIQUE KEY uq_autorun(automation_id,alert_id),
    DROP COLUMN attempt_key,DROP COLUMN predecessor_run_id");
check(!westy_repair_continuation_installed($p)&&$repairHistory()===$beforeMigration,
    'pre-successor inverse restores the original schema without changing a historical value');
foreach($statements as $sql)$p->exec($sql);
check(westy_repair_continuation_installed($p)&&$stripColumns($repairHistory())===$beforeMigration,
    'reapplying the exact migration after its tested inverse still preserves originals');

$p->beginTransaction();
try {
    $p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE');
    $p->query('SELECT id FROM agents WHERE tenant_id=1 AND id=3 FOR UPDATE');
    $beforeProof=westy_repair_predecessor_proof($p,$w,$oldItem);
    $beforeSweep=$repairHistory();
    check(repair_execution_unsent_tick($p)===['refused'=>1,'computers'=>1,'errors'=>0],
        'a finished repair with consumed approval qualifies for the sweep');
    $afterProof=westy_repair_predecessor_proof($p,$w,$oldItem);
    check($beforeProof['execution']['refused_at']===null && $afterProof['execution']['refused_at']!==null,
        'the proof returns the new receipt timestamp');
    foreach ($beforeSweep['repair_executions'] as $index=>$priorReceipt) {
        if ((int)$priorReceipt['job_id']===$oldJob) $beforeSweep['repair_executions'][$index]['refused_at']=$afterProof['execution']['refused_at'];
    }
    check($repairHistory()===$beforeSweep,'the sweep preserves all other predecessor history');
    unset($beforeProof['execution']['refused_at'],$afterProof['execution']['refused_at']);
    check($beforeProof===$afterProof,'the unsent repair predecessor proof otherwise stays identical');
} finally { $p->rollBack(); }

$p->exec('UPDATE automations SET is_enabled=1 WHERE id=3');
$server=['state'=>'needs_human','version'=>(int)$w['remote_version'],'grant'=>westy_workflow_uuid(),'grant_created_at'=>gmdate('Y-m-d\TH:i:s\Z'),'accepted'=>null,'resume_calls'=>0,'bodies'=>[]];
$receiver=static function(string $body)use(&$server,$w):array{
    $request=westy_continuation_json($body);$server['bodies'][]=$body;
    check(is_array($request)&&westy_continuation_request_valid($request),'successor transport receives the exact v2 protocol');
    if($request['action']==='resume'){
        $server['resume_calls']++;
        check($request['grant_key']===$server['grant']&&$request['expected_version']===$server['version'],'resume consumes only the current assignee grant');
        $server['state']='working';$server['version']++;
        $r=['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key','grant_key','continuation_key']))
            +['ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url'],'version'=>$server['version'],'state'=>'working','receipt_id'=>$request['event_key'],
                'replayed'=>false,'accepted_at'=>gmdate('Y-m-d\TH:i:s\Z'),'request_sha256'=>hash('sha256',$body)];
        $server['accepted']=['grant_key'=>$request['grant_key'],'continuation_key'=>$request['continuation_key'],'event_key'=>$request['event_key'],
            'version'=>$r['version'],'accepted_at'=>$r['accepted_at'],'request_sha256'=>$r['request_sha256'],'original_receipt'=>$r];
        return $r;
    }
    return ['schema_version'=>2,'ok'=>true]+array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key']))
        +['ticket_id'=>(int)$w['ticket_id'],'ticket_url'=>$w['ticket_url'],'version'=>$server['version'],'state'=>$server['state'],'receipt_id'=>null,'replayed'=>false,
            'binding'=>['client_id'=>41,'status'=>'active'],'ticket'=>['client_id'=>41,'status'=>$server['state']==='working'?'in_progress':'open',
                'assignee_id'=>$server['state']==='working'?null:7,'merged_into_id'=>null,'resolved_at'=>null],
            'pending_grant'=>$server['accepted']===null?['grant_key'=>$server['grant'],'assignee_id'=>7,'expected_version'=>$server['version'],'created_at'=>$server['grant_created_at']]:null,
            'accepted_continuation'=>$server['accepted']];
};
$GLOBALS['continuation_receiver']=$receiver;
if ($systemFixture) {
    $assigneeReceiver = $receiver;
    $created = gmdate('Y-m-d\TH:i:s\Z');
    $receiver = static function (string $body) use ($assigneeReceiver,$created): array {
        $reply = $assigneeReceiver($body);
        if (isset($reply['pending_grant'])) {
            $reply['pending_grant']['issuer'] = 'system';
            $reply['pending_grant']['created_at'] = $created;
        }
        return $reply;
    };
    $GLOBALS['continuation_receiver'] = $receiver;
    $seedTakeback = static function (string $grant, int $session, int $version) use ($p,$w,$oldItem): void {
        $req=westy_takeback_request($w,$version,$grant,1);
        $body=json_encode($req, JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        mp_active_tenant_write($p,1,static fn()=>westy_continuation_record($p,$w['id'],$grant,'takeback',[
            'grant_key'=>$grant,'attempt'=>1,'session_id'=>$session,'item_id'=>(int)$oldItem['id'],'expected_version'=>$version,
            'body'=>$body,'request_sha256'=>hash('sha256',$body),'created_at'=>$req['occurred_at'],
        ]));
    };
    // Exercise the actual cooldown with a locally bound grant.
    $seedTakeback($server['grant'],$oldSid,$server['version']);
}
if(!westy_repair_prestate_columns($p))mp_test_execute_sql_file($p,mp_test_migration('2026-11-21_recipe_prestate.sql'));
$originalRows=static fn():array=>[
    $p->query('SELECT * FROM jobs WHERE id='.$oldJob)->fetch(),
    $p->query('SELECT * FROM repair_executions WHERE job_id='.$oldJob)->fetch(),
    $p->query('SELECT * FROM westy_queue_approvals WHERE job_id='.$oldJob)->fetch(),
    $p->query('SELECT * FROM automation_runs WHERE id='.$originalRun)->fetch(),
    $p->query('SELECT * FROM westy_repair_attempts WHERE automation_run_id='.$originalRun)->fetch(),
    $p->query('SELECT * FROM westy_diag_sessions WHERE id='.$oldSid)->fetch(),queue_item($oldQueue),westy_queue_get($p,$oldQueue['id']),
];
$lock=diag_lock($p,'queue');check($lock!==null,'successor fixture holds the ordinary queue mutex');
try{
    $before=$originalRows();$early=westy_continuation_step($p,$w['id'],$receiver);
    check($early['state']==='ineligible'&&$server['resume_calls']===0&&$originalRows()===$before,
        'actual B cooldown still counts its never-delivered reservation and sends no resume');
    // A disposable fixture represents the same retained attempt after its existing
    // 360-minute window. Application code never adjusts this recorded timestamp.
    $p->exec('UPDATE automation_runs SET created_at=UTC_TIMESTAMP()-INTERVAL 361 MINUTE WHERE id='.$originalRun);
    check(westy_retry_policy()===['max_attempts'=>2,'backoff_minutes'=>[360,1440]],'two default waits measured from handoff');
    $p->beginTransaction();
    try{
        foreach([1,2] as $count){
            westy_continuation_record($p,$w['id'],westy_workflow_uuid(),'activated',['session_id'=>12340+$count,'retry_source'=>'system'],1,3);
            $item=westy_queue_item_for_session($p,$oldSid);
            $reason=westy_retry_eligible($p,$w,$item,time());
            check(westy_retry_attempts($p,$w['id'])===$count && $reason===($count===1?'waiting':'limit_reached'),'second automatic wait and third automatic attempt ceiling');
        }
    }finally{$p->rollBack();}
    $before=$originalRows();
    foreach(['done','error','expired'] as $ended){
        $p->beginTransaction();
        try{
            $p->prepare("UPDATE jobs SET status=?,exit_code=?,picked_at=UTC_TIMESTAMP()-INTERVAL 4 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=?")
                ->execute([$ended,$ended==='expired'?null:($ended==='done'?0:1),$oldJob]);
            $p->prepare("UPDATE repair_executions SET refused_at=NULL,delivered_at=UTC_TIMESTAMP()-INTERVAL 4 HOUR WHERE tenant_id=1 AND job_id=?")->execute([$oldJob]);
            if($ended==='expired'){
                check(denied(static fn()=>westy_continuation_history($p,$w)),'a delivered recipe with an unknown result still holds');
                require_once $root.'/lib/repair_settlement.php';
                $r=tenant_query($p,'SELECT * FROM repair_executions WHERE tenant_id=? AND job_id=?',[1,$oldJob])->fetch();
                mp_audit_write($p,1,null,3,'repair_auto_settled',repair_settlement_detail($r).'reboot_proven','',true);
            }
            $original=$originalRows();$history=westy_continuation_history($p,$w);
            check($history['repair']['execution']['status']===$ended && $originalRows()===$original,'closed recipe history is immutable: '.$ended);
            if($ended==='done'){
                $p->prepare('DELETE FROM westy_queue_approvals WHERE tenant_id=1 AND session_id=? AND job_id=?')->execute([$oldSid,$oldJob]);
                $p->prepare('UPDATE repair_executions SET ai_staff_id=NULL WHERE tenant_id=1 AND job_id=?')->execute([$oldJob]);
                check(denied(static fn()=>westy_continuation_history($p,$w)),'a result alone cannot rebind an unattributed repair');
                $p->prepare("UPDATE repair_executions SET ai_staff_id=(SELECT MIN(id) FROM ai_staff_members WHERE tenant_id=1) WHERE tenant_id=1 AND job_id=?")->execute([$oldJob]);
                $delivery=$p->prepare("INSERT INTO ai_actions(tenant_id,ai_staff_id,actor_key,session_id,client_id,agent_id,job_id,execution_generation,script_sha256,phase,action_class,action)
                    SELECT tenant_id,ai_staff_id,'synthetic-role',session_id,?,agent_id,job_id,generation,script_sha256,'delivered','C1','execution'
                    FROM repair_executions WHERE tenant_id=1 AND job_id=?");
                $p->exec('SAVEPOINT before_delivery');
                $delivery->execute([null,$oldJob]);
                check(denied(static fn()=>westy_continuation_history($p,$w)),'a delivery without the original client binding cannot authorize a retry');
                $p->exec('ROLLBACK TO SAVEPOINT before_delivery');
                $delivery->execute([westy_queue_item_for_session($p,$oldSid)['client_id'],$oldJob]);
                check(isset(westy_continuation_history($p,$w)['repair']['delivery_action']),'an automatic recipe uses its original case delivery receipt');
                $p->prepare("UPDATE repair_executions SET approval_fingerprint=? WHERE tenant_id=1 AND job_id=?")->execute([str_repeat('9',64),$oldJob]);
                check(denied(static fn()=>westy_continuation_history($p,$w)),'the original run must acknowledge the same automation revision');
            }
            if($ended==='error'){
                $undoJob=41111;$undoScript='Synthetic prior undo';
                repair_test_seed_unknown_job($p,$undoJob,3,$undoScript,10000);
                $p->prepare("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,subject_id,session_id,script_sha256,expires_at,delivered_at)
                    VALUES(1,3,1,?,?,'synthetic-undo','rollback',?,?,?,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()-INTERVAL 3 HOUR)")
                    ->execute([$w['customer_id'],$undoJob,$originalRun,$oldSid,hash('sha256',$undoScript)]);
                $p->prepare("UPDATE westy_repair_attempts SET rollback_job_id=?,rollback_state='unavailable' WHERE tenant_id=1 AND automation_run_id=?")->execute([$undoJob,$originalRun]);
                check(denied(static fn()=>westy_continuation_history($p,$w)),'an unsettled undo holds a completed repair');
                $p->prepare("UPDATE repair_executions SET delivered_at=NULL,refused_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE tenant_id=1 AND job_id=?")->execute([$undoJob]);
                $p->prepare("UPDATE jobs SET picked_at=NULL WHERE agent_id=3 AND id=?")->execute([$undoJob]);
                check(count(westy_continuation_history($p,$w)['executions'])===2,'the bound refused and never dispatched undo is covered by the history');
                $p->prepare("UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR,refused_at=NULL WHERE tenant_id=1 AND job_id=?")->execute([$undoJob]);
                $p->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE agent_id=3 AND id=?")->execute([$undoJob]);
                check(count(westy_continuation_history($p,$w)['executions'])===2,'the bound terminal undo is covered by the history');
            }
        }finally{$p->rollBack();}
    }
    foreach(['picked job','delivered receipt','unexpired own lease','changed job material','changed approval material','another consumed job',
        'another receipt customer','another automation','bound native action','expired foreign native binding'] as $fault){
        $p->beginTransaction();
        try{$repairDispositionChanges[$fault]();check(denied(static fn()=>westy_continuation_history($p,$w)),
            $fault.' cannot become a confirmed-unsent predecessor');}finally{$p->rollBack();}
    }
    $p->beginTransaction();
    try{$p->exec("UPDATE jobs SET output='Synthetic execution evidence' WHERE id=".$oldJob);
        check(denied(static fn()=>westy_continuation_history($p,$w)),'nonempty execution output excludes a successor');}finally{$p->rollBack();}
    check($originalRows()===$before,'all predecessor proof inverses restore the retained fixture');
    $readyChanges=[
        'Stop'=>static function()use($p):void{$state=westy_intake_state($p);westy_intake_update($p,$state['revision'],$state['after_alert_id'],true,1);},
        'actual staff Deny'=>static function()use($p):void{
            $p->exec("UPDATE users SET suite_subject='successor-staff' WHERE id=1");
            $p->exec("INSERT INTO endpoint_shell_preferences(tenant_id,client_id,subject,tool_restrictions_json,updated_at)
                VALUES(1,1,'successor-staff','{\"execution_guard\":\"deny\"}',UTC_TIMESTAMP())");
        },
        'foreign live lease'=>static fn()=>$liveLease(2),
        'foreign native owner'=>static fn()=>$nativeOwner(2),
        'daily limit'=>static function()use($p):void{
            $count=$p->query("SELECT COUNT(*) FROM automation_runs WHERE automation_id=3 AND created_at>=UTC_DATE()")->fetchColumn();
            for($n=(int)$count;$n<2;$n++){
                $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
                    VALUES(".(900+$n).",5,'disk_pct:C:','disk_pct','C:','critical','open',UTC_TIMESTAMP(),'Synthetic other historical run')");
                $p->exec('INSERT INTO automation_runs(automation_id,alert_id,agent_id) VALUES(3,'.(900+$n).',5)');
            }
        },
    ];
    foreach($readyChanges as $name=>$change){
        $p->beginTransaction();
        try{$change();$history=westy_continuation_history($p,$w);
            check(denied(static fn()=>westy_continuation_ready($p,$w,$history)),$name.' holds the successor before a grant can be consumed');
            check($originalRows()===$before,$name.' preserves the original attempt without a counter or timestamp refund');
        }finally{$p->rollBack();}
    }
    $checkExpired=static function(array $intent) use ($p,$w,$receiver,&$server):void {
        $key=$intent['continuation_key'];
        // Age only the synthetic request, rebuilding its archive through the normal hash/chunk writer.
        $replace=static function(array $record) use ($p,$w,$key):void {
            mp_active_tenant_write($p,1,static function() use ($p,$w,$key,$record):void {
                $p->prepare("DELETE FROM audit_log WHERE tenant_id=? AND action IN ('westy_continue_record','westy_continue_data') AND detail LIKE ?")
                    ->execute([tenant_require(),'v1|'.$w['id'].'|'.$key.'|intent|%']);
                westy_continuation_record($p,$w['id'],$key,'intent',$record,(int)$record['history']['session']['user_id'],(int)$w['agent_id']);
            });
        };
        $aged=$intent;
        $request=westy_continuation_json($intent['body']);
        $request['occurred_at']=gmdate('Y-m-d\TH:i:s\Z',time()-86401);
        $aged['body']=json_encode($request,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        $aged['request_sha256']=hash('sha256',$aged['body']);
        $GLOBALS['CONFIG']['westy_queue']['retry']['takeback_enabled']=false;
        try {
            $replace($aged);
            if (isset($intent['grant']['issuer'])) {
                check(westy_continuation_step($p,$w['id'],$receiver,true)['state']==='held','expired system request stays held while paused');
            }
            unset($GLOBALS['CONFIG']['westy_queue']['retry']['takeback_enabled']);
            $before=westy_takeback_counts();
            $firstBody=count($server['bodies']);
            check(westy_continuation_step($p,$w['id'],$receiver,true)===['state'=>'unresolved','reason'=>'request_expired','continuation_key'=>$key],
                'the expired prepared request retains its continuation key');
            check(!westy_continuation_tick($p) && westy_takeback_counts()['expired']===$before['expired']+1
                && westy_takeback_counts()['sent']===$before['sent'] && $server['resume_calls']===0
                && array_column(array_map('westy_continuation_json',array_slice($server['bodies'],$firstBody)),'action')===['status','status']
                && westy_continuation_record($p,$w['id'],$key,'stopped')===null && westy_continuation_record($p,$w['id'],$key,'escalation')===null,
                'an expired intent counts on the minute tick and only polls status');
        } finally {
            unset($GLOBALS['CONFIG']['westy_queue']['retry']['takeback_enabled']);
            $replace($intent);
        }
    };
    if ($systemFixture) {
        $w=westy_workflow_for_session($p,$oldSid);
        $p->prepare('UPDATE westy_alert_queue_items SET finished_at=UTC_TIMESTAMP()-INTERVAL 361 MINUTE WHERE tenant_id=1 AND session_id=?')->execute([$oldSid]);
        $before=$originalRows();
        $free=westy_continuation_status($w,$receiver);
        $free['pending_grant']=null;
        $now=time();
        $attemptBodies=[];
        $answer='unavailable';
        $exchange=static function(string $body) use ($p,$w,$free,&$attemptBodies,&$answer): array {
            $req=westy_continuation_json($body);
            $record=westy_continuation_record($p,$w['id'],$req['grant_key'],'takeback');
            check(!$p->inTransaction() && $record['body']===$body && $record['request_sha256']===hash('sha256',$body),
                'request committed and hash checked before external send');
            $attemptBodies[]=$body;
            if ($answer==='granted') {
                return array_replace($free,['action'=>'takeback','event_key'=>$req['event_key'],'version'=>$req['expected_version'],
                    'pending_grant'=>['issuer'=>'system','grant_key'=>$req['grant_key'],'assignee_id'=>$free['ticket']['assignee_id'],
                        'expected_version'=>$req['expected_version'],'created_at'=>$req['occurred_at']]]);
            }
            return ['ok'=>false,'error'=>$answer];
        };
        $clearExchange=static function() use ($p,$w,&$attemptBodies): void {
            $p->prepare("DELETE FROM audit_log WHERE tenant_id=1 AND ((action IN ('westy_continue_record','westy_continue_data')
                AND detail LIKE ?) OR (action='westy_takeback' AND detail LIKE ?))")->execute(['v1|'.$w['id'].'|%|takeback|%','workflow='.$w['id'].' %']);
            $attemptBodies=[];
        };
        $clearExchange();
        foreach (['ticket_touched','limit_reached','binding_changed','too_soon','version_conflict','not_needs_human','unavailable','handoff_http_422'] as $answer) {
            westy_takeback_step($p,$w,$free,$exchange,$now);
            $req=westy_continuation_json($attemptBodies[0]);
            check($req['expected_version']===$free['version'] && $req['attempt']===1 && count(westy_continuation_records($p,$w['id'],'takeback'))===1,
                'first send carries the current version and one committed key');
            $at=westy_takeback_state($p,$w)['last_send_at'];
            if (in_array($answer,WESTY_TAKEBACK_FINAL,true)) {
                westy_takeback_step($p,$w,$free,$exchange,$at+2*86400);
                check(count($attemptBodies)===1,'final result persists: '.$answer);
            } elseif ($answer==='too_soon') {
                westy_takeback_step($p,$w,$free,$exchange,$at+3599);
                check(count($attemptBodies)===1,'too soon waits an hour');
                westy_takeback_step($p,$w,$free,$exchange,$at+3600);
                check(westy_continuation_json($attemptBodies[1])['grant_key']!==$req['grant_key'],'new key after too soon');
            } elseif (in_array($answer,['version_conflict','not_needs_human'],true)) {
                $newVersion=array_replace($free,['version'=>$free['version']+1]);
                check(westy_takeback_step($p,$w,$newVersion,$exchange,$at+3599)===['state'=>'waiting','reason'=>$answer]
                    && count($attemptBodies)===1,'fresh status still waits an hour after '.$answer);
                westy_takeback_step($p,$w,$newVersion,$exchange,$at+3600);
                $next=westy_continuation_json($attemptBodies[1]);
                check($next['expected_version']===$newVersion['version'] && $next['grant_key']!==$req['grant_key'],'fresh status after '.$answer);
            } else {
                $waitingBefore=westy_takeback_counts()['waiting'];
                westy_takeback_step($p,$w,$free,$exchange,$at+21599);
                check(count($attemptBodies)===1 && westy_takeback_counts()['waiting']===$waitingBefore+1,'uncertain outcome counts the wait before the six-hour resend');
                westy_takeback_step($p,$w,$free,$exchange,$at+21600);
                check($attemptBodies===[$attemptBodies[0],$attemptBodies[0]],'same bytes after '.$answer);
            }
            $clearExchange();
        }
        $notes=$p->prepare("SELECT detail FROM audit_log WHERE tenant_id=1 AND action='westy_takeback' AND detail LIKE ? ORDER BY id");
        foreach ([
            ['not_needs_human','not_needs_human','not_needs_human'],
            ['version_conflict','version_conflict','version_conflict'],
            ['version_conflict','not_needs_human','version_conflict'],
            ['version_conflict','not_needs_human','granted','version_conflict'],
        ] as $sequence) {
            $finalBefore=westy_takeback_counts()['final'];
            $sendAt=$now;
            $log=continuation_test_stderr(static function() use ($p,$w,$free,$exchange,$sequence,&$answer,&$sendAt):void {
                foreach ($sequence as $answer) {
                    check(westy_takeback_step($p,$w,$free,$exchange,$sendAt)===['state'=>'takeback','result'=>$answer],'record '.$answer);
                    $state=westy_takeback_state($p,$w);
                    if ($answer==='granted') check($state['conflicts']===0 && $state['granted']===1,'grant resets only the refusal count');
                    $sendAt=max($sendAt,$state['last_send_at'])+($answer==='granted'?86400:3600);
                }
            });
            $requests=array_map('westy_continuation_json',$attemptBodies);
            $keys=array_column($requests,'grant_key');
            $notes->execute(['workflow='.$w['id'].' %']);
            $expected=[];
            foreach ($requests as $iReq=>$req) {
                $expected[]=sprintf('workflow=%s session=%d grant=%s attempt=%d result=%s',
                    $w['id'],$oldSid,$req['grant_key'],$req['attempt'],$sequence[$iReq]);
            }
            check(count($keys)===count($sequence) && count(array_unique($keys))===count($keys)
                && $notes->fetchAll(PDO::FETCH_COLUMN)===$expected,'each send has a distinct key and exactly one matching note');
            $state=westy_takeback_state($p,$w);
            if (in_array('granted',$sequence,true)) {
                check($log==='' && $state['conflicts']===1 && westy_takeback_counts()['final']===$finalBefore,
                    'two refusals, a grant and a refusal leave the handoff eligible for a later retry');
            } else {
                check($log==='Westy take-back '.$w['id'].' stopped after repeated refusals: '.$answer.'.'.PHP_EOL,
                    'only the third contradictory reply prints a diagnostic');
                $later=continuation_test_stderr(static function() use ($p,$w,$free,$exchange,$sendAt):void {
                    check(westy_takeback_step($p,$w,$free,$exchange,$sendAt)===['state'=>'ineligible','reason'=>'refusal_limit'],'fourth tick stops');
                });
                check($later==='' && count($attemptBodies)===3 && $state['conflicts']===3 && westy_takeback_counts()['final']===$finalBefore+1,
                    'revisiting the stopped handoff sends, prints and counts nothing further');
            }
            $clearExchange();
        }
        $otherSession=array_replace($w,['session_id'=>$oldSid+1]);
        $otherGrant=westy_workflow_uuid();
        $seedTakeback($otherGrant,$oldSid+1,$free['version']);
        westy_takeback_note($p,$otherSession,$otherGrant,1,'version_conflict');
        $foreignDetail=sprintf('workflow=%s session=%d grant=%s attempt=1 result=not_needs_human',$w['id'],$oldSid,$otherGrant);
        tenant_unbind();
        try { tenant_scope(2,static fn()=>mp_active_tenant_write($p,2,static fn()=>mp_audit_write($p,2,null,null,'westy_takeback',$foreignDetail,'',true))); }
        finally { tenant_bind(1); }
        check(westy_takeback_state($p,$otherSession)['conflicts']===1 && westy_takeback_state($p,$w)['conflicts']===0,
            'only notes from the bound tenant and the current session contribute refusals');
        $clearExchange();
        $answer='unavailable';
        westy_takeback_step($p,$w,$free,$exchange,$now);
        $oldRequest=westy_continuation_json($attemptBodies[0]);
        $at=westy_takeback_state($p,$w)['last_send_at'];
        $newVersion=array_replace($free,['version'=>$free['version']+1]);
        westy_takeback_step($p,$w,$newVersion,$exchange,$at+21599);
        check(count($attemptBodies)===1,'a version change preserves the uncertain-send wait');
        westy_takeback_step($p,$w,$newVersion,$exchange,$at+21600);
        $freshRequest=westy_continuation_json($attemptBodies[1]);
        check(count($attemptBodies)===2 && $freshRequest['expected_version']===$newVersion['version']
            && $freshRequest['grant_key']!==$oldRequest['grant_key'] && $freshRequest['attempt']===$oldRequest['attempt']
            && westy_continuation_record($p,$w['id'],$oldRequest['grant_key'],'takeback')['body']===$attemptBodies[0],
            'a due resend with stale bytes spends its one send on a fresh key and version and preserves the old request');
        $clearExchange();
        $GLOBALS['CONFIG']['westy_queue']['retry']['takeback_enabled']=false;
        westy_takeback_step($p,$w,$free,$exchange);
        unset($GLOBALS['CONFIG']['westy_queue']['retry']);
        westy_takeback_step($p,$w,westy_continuation_status($w,$assigneeReceiver),$exchange);
        tenant_unbind();
        try { tenant_scope(2,static fn()=>westy_takeback_step($p,$w,$free,$exchange)); } finally { tenant_bind(1); }
        $liveLease(2);
        westy_takeback_step($p,$w,$free,$exchange);
        $p->exec('DELETE FROM repair_executions WHERE tenant_id=2 AND job_id=11510');
        $p->exec('DELETE FROM jobs WHERE id=11510');
        check(!$attemptBodies && westy_continuation_records($p,$w['id'],'takeback')===[], 'switch, pending assignee grant, scope and fence all prevent requests');
        $expectRefusal = static function (array $status, string $reason) use ($p,$w): void {
            $error = null;
            try { westy_continuation_prepare($p,$w['id'],$status); } catch (RuntimeException $e) { $error=$e->getMessage(); }
            check($error === $reason, 'prepare refuses '.$reason);
        };
        $status=westy_continuation_status($w,$receiver);
        $expectRefusal($status,'continuation_not_granted');
        $unbound=false;
        try {westy_continuation_step($p,$w['id'],$receiver,true);} catch (WestyTakebackUnbound $e) {$unbound=true;}
        check($unbound && $server['resume_calls']===0 && !westy_continuation_records($p,$w['id'],'intent'),
            'the worker surfaces an unbound system grant without preparing or sending a resume');
        $p->exec("CREATE TRIGGER synthetic_unbound_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW
            BEGIN IF NEW.action='westy_takeback_unbound' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic audit failure'; END IF; END");
        try {
            $unboundBefore=westy_takeback_counts()['unbound'];
            $line=continuation_test_stderr(static fn()=>westy_continuation_tick($p));
            check($line==='Westy continuation '.$w['id'].' held: the grant does not match a saved take-back request.'.PHP_EOL
                && westy_takeback_counts()['unbound']===$unboundBefore+1,'a failed audit write still counts and prints the unbound grant');
        } finally { $p->exec('DROP TRIGGER synthetic_unbound_audit_failure'); }
        continuation_test_unbound_ticks($p,$w['id'],3);
        $GLOBALS['CONFIG']['westy_queue']['retry']=['takeback_enabled'=>false];
        check(westy_continuation_step($p,$w['id'],$receiver,true)===['state'=>'held','reason'=>'takeback_disabled'],
            'the paused worker holds a pending system grant quietly');
        $counts=westy_takeback_counts();
        $firstBody=count($server['bodies']);
        foreach ([1,2] as $tick) {
            check(!westy_continuation_tick($p) && westy_takeback_counts()['held']===$counts['held']+$tick
                && westy_takeback_counts()['sent']===$counts['sent'] && $server['resume_calls']===0,'pending system grant counts once on each paused tick');
        }
        check(array_column(array_map('westy_continuation_json',array_slice($server['bodies'],$firstBody)),'action')===['status','status'],
            'paused ticks only poll ownership');
        unset($GLOBALS['CONFIG']['westy_queue']['retry']);
        foreach ([[$oldSid+1,$server['version']],[$oldSid,$server['version']+1]] as [$sid,$version]) {
            $status['pending_grant']['grant_key']=westy_workflow_uuid();
            $seedTakeback($status['pending_grant']['grant_key'],$sid,$version);
            $expectRefusal($status,'continuation_not_granted');
        }
        $status=westy_continuation_status($w,$receiver);
        $seedTakeback($server['grant'],$oldSid,$server['version']);
        $downgraded=$status; unset($downgraded['pending_grant']['issuer']);
        $expectRefusal($downgraded,'continuation_not_granted');
        $GLOBALS['CONFIG']['westy_queue']['retry']['takeback_enabled']=false;
        $expectRefusal($status,'takeback_disabled');
        $GLOBALS['CONFIG']['westy_queue']['retry']=['max_attempts'=>0];
        $expectRefusal($status,'continuation_retry_limit');
        unset($GLOBALS['CONFIG']['westy_queue']['retry']);
        $grantedBefore=westy_takeback_counts()['granted'];
        $changeRule=$p->prepare('UPDATE alerts SET rule_key=? WHERE id=? AND agent_id=?');
        $changeRule->execute(['cpu',$w['alert_id'],$w['agent_id']]);
        try {$expectRefusal($status,'continuation_binding_changed');}
        finally {$changeRule->execute([$oldItem['rule_key'],$w['alert_id'],$w['agent_id']]);}
        check(westy_takeback_counts()['granted']===$grantedBefore && westy_takeback_state($p,$w)['granted']===0,
            'a rolled-back preparation does not count a recovered grant');
        $intent=westy_continuation_prepare($p,$w['id'],$status);
        $sameIntent=westy_continuation_prepare($p,$w['id'],$status);
        check($sameIntent['continuation_key']===$intent['continuation_key'] && westy_takeback_counts()['granted']===$grantedBefore+1,
            'a lost reply recovered from repeated status counts exactly once');
        $checkExpired($intent);
        foreach (['version','issuer'] as $changed) {
            $changedGrant=static function(string $body) use ($receiver,$changed):array {
                check(westy_continuation_json($body)['action']==='status','a changed grant cannot send a resume');
                $reply=$receiver($body);
                if ($changed==='issuer') unset($reply['pending_grant']['issuer']);
                else $reply['pending_grant']['expected_version']=++$reply['version'];
                return $reply;
            };
            $unbound=false;
            try {westy_continuation_step($p,$w['id'],$changedGrant,true);} catch (WestyTakebackUnbound) {$unbound=true;}
            check($unbound && westy_continuation_record($p,$w['id'],$intent['continuation_key'],'stopped')===null,
                'a prepared grant with changed '.$changed.' reaches the operator without stopping the original intent');
        }
        $noGrant=static function(string $body) use ($receiver):array {
            check(westy_continuation_json($body)['action']==='status','no second take-back when a session already has an intent');
            return array_replace($receiver($body),['pending_grant'=>null]);
        };
        check(westy_continuation_step($p,$w['id'],$noGrant,true)['state']==='unresolved','an existing intent ends new automatic requests');
        $assertHeld=static function(callable $send) use ($p,$w,$intent):void {
            check(westy_continuation_step($p,$w['id'],$send,true)===['state'=>'held','reason'=>'takeback_disabled']
                && westy_continuation_record($p,$w['id'],$intent['continuation_key'],'stopped')===null
                && westy_continuation_record($p,$w['id'],$intent['continuation_key'],'escalation')===null
                && westy_continuation_record($p,$w['id'],$intent['continuation_key'],'activated')===null,
                'switch-off holds the same prepared intent without stopping, escalating or activating');
        };
        $GLOBALS['CONFIG']['westy_queue']['retry']=['takeback_enabled'=>false];
        $assertHeld($receiver);
        check($server['resume_calls']===0,'a held prepared grant sends no resume');
        unset($GLOBALS['CONFIG']['westy_queue']['retry']);
        $assertHeld(static function(string $body) use ($receiver,$intent):array {
            $reply=$receiver($body);
            if (westy_continuation_json($body)['action']==='resume') {
                check($body===$intent['body'],'re-enabling resumes the same frozen request');
                $GLOBALS['CONFIG']['westy_queue']['retry']=['takeback_enabled'=>false];
            }
            return $reply;
        });
        $assertHeld($receiver);
        check($server['resume_calls']===1 && westy_continuation_record($p,$w['id'],$intent['continuation_key'],'accepted')!==null,
            'a pause after remote acceptance retains the receipt without a second resume');
        $owned=westy_continuation_status($w,$receiver);
        $revision=$intent['intake_revision'];
        $expectActivation=static function(string $reason) use ($p,$intent,$owned,$revision):void {
            $error=null;
            try {westy_continuation_activate($p,$intent,$owned,$revision);} catch (RuntimeException $e) {$error=$e->getMessage();}
            check($error===$reason && westy_continuation_record($p,$intent['workflow']['id'],$intent['continuation_key'],'activated')===null,
                'late authority check prevents activation: '.$reason);
        };
        $GLOBALS['CONFIG']['westy_queue']['retry']=['takeback_enabled'=>false];
        $expectActivation('takeback_disabled');
        $GLOBALS['CONFIG']['westy_queue']['retry']=['max_attempts'=>0];
        $expectActivation('continuation_retry_limit');
        unset($GLOBALS['CONFIG']['westy_queue']['retry']);
        $finish=$p->prepare('UPDATE westy_alert_queue_items SET finished_at=? WHERE tenant_id=1 AND session_id=?');
        $finish->execute([gmdate('Y-m-d H:i:s'),$oldSid]);
        $expectActivation('continuation_retry_limit');
        $finish->execute([$before[6]['finished_at'],$oldSid]);
        $p->exec("CREATE TEMPORARY TABLE client_autonomy_policies AS SELECT 1 AS tenant_id,1 AS client_id,
            'auto' AS level_c0,'auto' AS level_c1,'auto' AS level_c2_updates,'auto' AS level_c2,'auto' AS level_c3,'auto' AS level_c4,
            1 AS revision,UTC_TIMESTAMP() AS stopped_at,1 AS stopped_by,NULL AS updates_paused_at,NULL AS updates_paused_until,
            NULL AS updates_paused_by,NULL AS updates_stopped_at,NULL AS updates_stopped_by,NULL AS updated_by,'Synthetic Stop' AS reason,UTC_TIMESTAMP() AS updated_at");
        try {$expectActivation('continuation_retry_limit');} finally {$p->exec('DROP TEMPORARY TABLE client_autonomy_policies');}
        $intake=westy_intake_state($p);
        westy_intake_update($p,$intake['revision'],$intake['after_alert_id'],true,1);
        $expectActivation('continuation_retry_limit');
        if ($intake['revision']===0) $p->exec('DELETE FROM westy_automatic_intake WHERE tenant_id=1');
        else $p->prepare('UPDATE westy_automatic_intake SET stopped=0,revision=? WHERE tenant_id=1')->execute([$revision]);
        $changeRule->execute(['cpu',$w['alert_id'],$w['agent_id']]);
        $expectActivation('continuation_binding_changed');
        $changeRule->execute([$oldItem['rule_key'],$w['alert_id'],$w['agent_id']]);
        $liveLease(2);
        $expectActivation('continuation_device_busy');
        $p->exec('DELETE FROM repair_executions WHERE tenant_id=2 AND job_id=11510');
        $p->exec('DELETE FROM jobs WHERE id=11510');

        // Pause the first real activation just before its commit. The second connection must wait on its locks.
        $winner=new class($dsn.';dbname='.$schema,$config['db']['user'],$config['db']['pass'],$options) extends PDO {
            public ?Closure $beforeCommit=null;
            public function commit():bool {
                if ($this->beforeCommit) { $hook=$this->beforeCommit;$this->beforeCommit=null;$hook(); }
                return parent::commit();
            }
        };
        $other->exec('SET SESSION innodb_lock_wait_timeout=1');
        $lockError=null;
        $winner->beforeCommit=static function() use ($other,$intent,$owned,$revision,&$lockError):void {
            try {westy_continuation_activate($other,$intent,$owned,$revision);} catch (PDOException $e) {$lockError=(int)$e->errorInfo[1];}
        };
        $first=westy_continuation_activate($winner,$intent,$owned,$revision);
        $second=westy_continuation_activate($other,$intent,$owned,$revision);
        $sessions=$p->prepare('SELECT COUNT(*) FROM westy_diag_sessions WHERE tenant_id=1 AND workflow_key=?');
        $sessions->execute([$w['id']]);
        check(in_array($lockError,[1205,1213],true) && westy_reset_hash($first)===westy_reset_hash($second) && (int)$sessions->fetchColumn()===2,
            'competing activations create one new session and the losing connection recovers the same result');
    } else {
        $checkExpired(westy_continuation_prepare($p,$w['id'],westy_continuation_status($w,$receiver)));
        $GLOBALS['CONFIG']['westy_queue']['retry']=['takeback_enabled'=>false,'max_attempts'=>0];
    }
    $continued=westy_continuation_step($p,$w['id'],$receiver);
    unset($GLOBALS['CONFIG']['westy_queue']['retry']);
    check($continued['state']==='active'&&$continued['session_id']!==$oldSid&&$continued['queue_id']!==$oldQueue['id']&&$server['resume_calls']===1,
        'fresh current assignee grant creates a distinct session and queue for the same case');
    $newSid=$continued['session_id'];$newQueue=westy_queue_get($p,$continued['queue_id']);$newItem=queue_item($newQueue);
    $activated=westy_continuation_record($p,$w['id'],$server['accepted']['continuation_key'],'activated');
    $keys=['session_id','previous_session_id','queue_id','item_id','history_sha256','request_sha256','grant_key','assignee_id','accepted_version','activated_at'];
    if ($systemFixture) $keys[]='retry_source';
    check(westy_continuation_keys($activated,$keys) && ($activated['retry_source']??null)===($systemFixture?'system':null)
        && westy_retry_attempts($p,$w['id'])===($systemFixture?1:0) && westy_queue_is_automatic($p,$newQueue['id']),
        'only a system activation carries a retry source and spends a retry');
    if ($systemFixture) check(westy_takeback_state($p,$w)['granted']===1,'pending status reconciles a lost grant reply exactly once');
    check($originalRows()===$before&&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,
        'grant and activation preserve B and create no endpoint command');
    $again=westy_continuation_step($p,$w['id'],$receiver);
    check($again['session_id']===$newSid&&$again['queue_id']===$newQueue['id']&&$server['resume_calls']===1,'repeated grant processing reuses the exact activation');
    repair_fixture_allow_temp_dispatch($p,3,['id'=>2001,'agent_id'=>3],$newSid);
    westy_repair_step($p,westy_diag_session_get($p,1,$newSid));
    $fresh=$p->query('SELECT * FROM westy_queue_approvals WHERE session_id='.$newSid)->fetch();
    check($fresh&&$fresh['status']==='pending'&&(int)$fresh['id']!==(int)$approval['id']
        &&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,'successor requires fresh exact action approval without borrowing B approval');
    $unapproved=automation_dispatch_candidate(3,westy_workflow_alert($p,2001),$newSid);
    check(empty($unapproved['ok'])&&(int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===1,
        'unapproved successor cannot leave a reserved run or command');
    westy_queue_decide($p,$newQueue['id'],1,'admin',(int)$fresh['id'],$fresh['script_sha256'],true);
    check((int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,'fresh action approval itself still creates no job');
    // The dispatcher owns its transaction. A fixture-only final-binding failure
    // proves that its earlier run, job, receipt and approval writes all roll back.
    $p->exec("CREATE TRIGGER synthetic_successor_bind_failure BEFORE INSERT ON westy_repair_attempts FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic final binding failure'");
    try{
        check(denied(static fn()=>westy_queue_approval_step($p,$newItem)),'the actual dispatcher reports a final-binding failure');
    }finally{$p->exec('DROP TRIGGER synthetic_successor_bind_failure');}
    check((int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn()===1
        &&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1&&$originalRows()===$before,
        'rollback removes the whole new run and job while preserving the consumed predecessor');
    westy_queue_approval_step($p,$newItem);
    $newRun=$p->query('SELECT * FROM automation_runs WHERE id<>'.$originalRun)->fetch();
    check($newRun&&(int)$newRun['predecessor_run_id']===$originalRun&&$newRun['attempt_key']===$server['accepted']['continuation_key']
        &&(int)$newRun['job_id']!==$oldJob&&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===2,
        'approved successor atomically appends one distinct run and job under the grant identity');
    $newJob=(int)$newRun['job_id'];$newWorkflow=westy_workflow_for_session($p,$newSid);
    $newAttempt=westy_repair_current_attempt($p,$newWorkflow);
    check($newAttempt&&(int)$newAttempt['automation_run_id']===(int)$newRun['id']&&$newAttempt['attempt_key']===$newRun['attempt_key']
        &&(int)$p->query('SELECT COUNT(*) FROM westy_repair_attempts')->fetchColumn()===2,'both immutable attempt identities remain recorded');
    $p->beginTransaction();
    try{
        $p->query('SELECT id FROM automation_runs WHERE id='.(int)$newRun['id'].' FOR UPDATE')->fetch();
        $other->exec('SET SESSION innodb_lock_wait_timeout=1');$conflict=null;
        try{$other->prepare('INSERT INTO automation_runs(automation_id,alert_id,agent_id,attempt_key,predecessor_run_id) VALUES(3,2001,3,?,?)')
            ->execute([$newRun['attempt_key'],$originalRun]);}catch(PDOException $e){$conflict=(int)($e->errorInfo[1]??0);}
        check(in_array($conflict,[1062,1205,1213],true),'a competing connection cannot insert a duplicate grant or predecessor reservation');
    }finally{$p->rollBack();}
    $repeated=automation_dispatch_candidate(3,westy_workflow_alert($p,2001),$newSid);
    check(!empty($repeated['ok'])&&(int)$repeated['job_id']===$newJob&&(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===2,
        'dispatch retry reconciles only its own new attempt without minting another');
    $deliveryChanges=[
        'changed successor run identity'=>static fn()=>$p->prepare('UPDATE automation_runs SET attempt_key=? WHERE id=?')->execute([westy_workflow_uuid(),$newRun['id']]),
        'self-referencing successor parent'=>static fn()=>$p->prepare('UPDATE automation_runs SET predecessor_run_id=id WHERE id=?')->execute([$newRun['id']]),
        'erased successor lineage'=>static fn()=>$p->prepare("UPDATE automation_runs SET attempt_key='',predecessor_run_id=NULL,alert_id=999999 WHERE id=?")->execute([$newRun['id']]),
        'changed attempt identity'=>static fn()=>$p->prepare('UPDATE westy_repair_attempts SET attempt_key=? WHERE automation_run_id=?')->execute([westy_workflow_uuid(),$newRun['id']]),
        'changed predecessor approval'=>static fn()=>$p->exec("UPDATE westy_queue_approvals SET approval_fingerprint=REPEAT('0',64) WHERE job_id=".$oldJob),
        'new evidence of predecessor delivery'=>static fn()=>$p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id='.$oldJob),
        'changed predecessor customer'=>static fn()=>$p->exec("UPDATE repair_executions SET customer_id='22222222-2222-4222-8222-222222222222' WHERE job_id=".$oldJob),
        'predecessor in another tenant'=>static fn()=>$p->exec('UPDATE repair_executions SET tenant_id=2 WHERE job_id='.$oldJob),
        'predecessor in another automation'=>static fn()=>$p->exec('UPDATE automation_runs SET automation_id=2 WHERE id='.$originalRun),
        'predecessor on another device'=>static fn()=>$p->exec('UPDATE automation_runs SET agent_id=5 WHERE id='.$originalRun),
        'predecessor for another alert'=>static fn()=>$p->exec('UPDATE automation_runs SET alert_id=999999 WHERE id='.$originalRun),
        'changed predecessor session'=>static fn()=>$p->exec("UPDATE westy_diag_sessions SET report='Synthetic changed old report' WHERE id=".$oldSid),
        'changed predecessor queue'=>static fn()=>$p->prepare("UPDATE westy_alert_queues SET reason='changed' WHERE id=?")->execute([$oldQueue['id']]),
    ];
    foreach($deliveryChanges as $name=>$change){
        $p->beginTransaction();
        try{$change();check(!repair_execution_claim($p,$newJob,3),$name.' cannot pass the actual delivery authority');}
        finally{$p->rollBack();}
    }
    foreach(['Stop','actual staff Deny','foreign live lease','foreign native owner'] as $name){
        $p->beginTransaction();
        try{
            $readyChanges[$name]();
            check(!repair_execution_claim($p,$newJob,3)&&$originalRows()===$before,
                $name.' after reservation still prevents delivery and preserves B');
        }finally{$p->rollBack();}
    }
    $p->beginTransaction();
    try{
        $p->exec('UPDATE automations SET is_enabled=0 WHERE id=3');
        check(!repair_execution_claim($p,$newJob,3),'existing recipe-off containment refuses the new job on the schema-compatible runtime');
        $contained=westy_repair_reconcile($p,$newWorkflow);
        check($contained['state']==='failed'&&$originalRows()===$before
            &&(int)$p->query('SELECT COUNT(*) FROM westy_repair_attempts')->fetchColumn()===2,
            'containment reconciles only the new attempt and retains both identities and the whole predecessor');
    }finally{$p->rollBack();}
    $p->beginTransaction();
    try{
        check(westy_repair_reconcile($p,$newWorkflow)['state']==='dispatched','new monitoring selects only the successor and preserves consumed approval authority');
        check(repair_execution_claim($p,$newJob,3),'new approved successor passes the actual delivery authority');
        check($originalRows()===$before,'successor reconciliation and delivery cannot rewrite B history');
    }finally{$p->rollBack();}
    check($originalRows()===$before,'full normal continuation approval and dispatch preserve every original B record');
    $limits=$p->query('SELECT cooldown_min,max_per_day FROM automations WHERE id=3')->fetch();
    check((int)$limits['cooldown_min']===360&&(int)$limits['max_per_day']===2,'successor never changes configured cooldown or daily limits');

    // Exercise the actual authenticated service route in fresh request contexts.
    // Only the external Safeharbor status seam is synthetic; includes, approval,
    // lineage, job claim and receipt delivery are the application's real code.
    $p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');$httpToken=str_repeat('7',64);
    $p->prepare('UPDATE agents SET auth_token_hash=? WHERE id=3')->execute([hash('sha256',$httpToken)]);
    mkdir($root.'/public/api',0700,true);copy(__DIR__.'/../public/api/jobs.php',$root.'/public/api/jobs.php');
    $GLOBALS['CONFIG']['force_https']=false;
    file_put_contents($root.'/config/config.php','<?php return '.var_export($GLOBALS['CONFIG'],true).';');
    file_put_contents($root.'/successor-http-status.json',json_encode(westy_continuation_status($newWorkflow,$receiver),JSON_THROW_ON_ERROR));
    $httpWorkflow=file_get_contents($root.'/lib/westy_workflow.php');
    $httpWorkflow=str_replace('return repair_test_receiver($body);','return fixture_successor_http_status($body);',$httpWorkflow);
    $httpWorkflow.=<<<'PHP'

function fixture_successor_http_status(string $body):array{
    $request=json_decode($body,true,32,JSON_THROW_ON_ERROR);
    if($request['action']!=='status')return ['ok'=>false];
    $status=json_decode((string)file_get_contents(__DIR__.'/../successor-http-status.json'),true,32,JSON_THROW_ON_ERROR);
    return array_replace($status,array_intersect_key($request,array_flip(['action','event_key','workflow_key','tenant_slug','customer_id','alert_key'])));
}

PHP;
    file_put_contents($root.'/lib/westy_workflow.php',$httpWorkflow);
    $socket=stream_socket_server('tcp://127.0.0.1:0',$errno,$error);
    if($socket===false)throw new RuntimeException('Synthetic HTTP port unavailable');
    $address=stream_socket_get_name($socket,false);fclose($socket);
    $httpServer=proc_open([PHP_BINARY,'-S',$address,'-t',$root.'/public'],
        [0=>['pipe','r'],1=>['file',$root.'/successor-http.stdout','a'],2=>['file',$root.'/successor-http.stderr','a']],$httpPipes);
    if(!is_resource($httpServer))throw new RuntimeException('Synthetic HTTP server unavailable');
    fclose($httpPipes[0]);
    $httpPoll=static function(string $credential)use($address):array{
        $curl=curl_init('http://'.$address.'/api/jobs.php');
        curl_setopt_array($curl,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>1,CURLOPT_TIMEOUT=>5,
            CURLOPT_HTTPHEADER=>['Authorization: Bearer '.$credential]]);
        $raw=curl_exec($curl);$status=(int)curl_getinfo($curl,CURLINFO_RESPONSE_CODE);curl_close($curl);
        return ['status'=>$status,'body'=>is_string($raw)?json_decode($raw,true):null];
    };
    try{
        for($n=0;$n<50;$n++){$reply=$httpPoll(str_repeat('8',64));if($reply['status']!==0)break;usleep(20000);}
        check($reply['status']===401,'cold successor HTTP route rejects a foreign credential');
        $reply=$httpPoll($httpToken);
        check($reply['status']===200&&($reply['body']['job']['id']??null)===$newJob,
            'cold authenticated HTTP route delivers the exact successor through its real include chain: '.json_encode($reply));
        check($p->query('SELECT status FROM jobs WHERE id='.$newJob)->fetchColumn()==='running'
            &&$p->query('SELECT delivered_at FROM repair_executions WHERE job_id='.$newJob)->fetchColumn()!==null,
            'cold service delivery records only the new job and receipt');
        $reply=$httpPoll($httpToken);
        check($reply['status']===200&&($reply['body']['job']??null)===null&&$originalRows()===$before,
            'another cold poll cannot replay the successor or change its predecessor');
    }finally{proc_terminate($httpServer);proc_close($httpServer);}

    // The real composite-key schema retains B while the current approved successor supplies capacity evidence.
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-04_westy_hardware_outcomes.sql'));
    $p->exec("ALTER TABLE agents ADD agent_uid VARCHAR(36) DEFAULT '77777777-7777-4777-8777-777777777777',ADD target_version VARCHAR(32) NULL,ADD update_held INT DEFAULT 0");
    $primary=$p->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='westy_repair_attempts' AND INDEX_NAME='PRIMARY' ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
    check($primary===['workflow_id','attempt_key']&&westy_repair_continuation_schema($p)['state']==='complete','capacity regression uses the actual complete composite-key repair schema');
    $historyBefore=[$originalRows(),$p->query('SELECT * FROM automation_run_outcomes WHERE automation_run_id='.$originalRun)->fetch()];
    $stamp=time();$finished=gmdate('Y-m-d H:i:s',$stamp-1100);$latest=gmdate('Y-m-d H:i:s',$stamp-5);
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=?,output='Synthetic successful bounded cleanup result.' WHERE id=?")->execute([$finished,$newJob]);
    $p->prepare('UPDATE repair_executions SET delivered_at=? WHERE job_id=?')->execute([gmdate('Y-m-d H:i:s',$stamp-1150),$newJob]);
    $p->prepare("UPDATE automation_run_outcomes SET outcome_state='not_healed',reason_code='alert_still_open',created_at=?,job_terminal_at=?,verification_due_at=?,evidence_observed_at=?,terminal_at=UTC_TIMESTAMP() WHERE automation_run_id=?")
        ->execute([gmdate('Y-m-d H:i:s',$stamp-1200),$finished,gmdate('Y-m-d H:i:s',$stamp-200),$latest,$newRun['id']]);
    $p->exec("UPDATE alerts SET compare_op='gt',threshold=85 WHERE id=2001");
    $p->prepare("INSERT INTO alert_state(agent_id,rule_key,last_val,breach_level,last_eval_at) VALUES(3,'disk_pct:C:',93,'critical',?) ON DUPLICATE KEY UPDATE last_val=93,breach_level='critical',last_eval_at=VALUES(last_eval_at)")->execute([$latest]);
    repair_observation_record($p,3,'disk_pct:C:','critical',93,gmdate('Y-m-d H:i:s',$stamp-75));repair_observation_record($p,3,'disk_pct:C:','critical',93,$latest);
    $measurement=['facts'=>[['drive'=>'C:','total_bytes'=>100000000000,'free_bytes'=>7000000000]],'measured_at'=>gmdate('Y-m-d\TH:i:s\Z',$stamp-5)];
    $proof=mp_hw_capacity_after_repair($p,$newWorkflow,$measurement);
    $generation=(int)$p->query('SELECT generation FROM repair_executions WHERE job_id='.$newJob)->fetchColumn();
    check($proof!==null&&$proof['automation_run_id']===(int)$newRun['id']&&$proof['execution_generation']===$generation
        &&$proof['attempt_key']===$newRun['attempt_key']&&$proof['session_id']===$newSid,
        'automatic capacity selects the exact current successor despite its retained failed unsent predecessor');
    check((int)$p->query('SELECT COUNT(*) FROM westy_repair_attempts')->fetchColumn()===2
        &&[$originalRows(),$p->query('SELECT * FROM automation_run_outcomes WHERE automation_run_id='.$originalRun)->fetch()]===$historyBefore,
        'current capacity evidence neither consumes nor rewrites any retained predecessor job receipt attempt or outcome');
    $p->beginTransaction();
    try{
        $p->exec('UPDATE jobs SET exit_code=1 WHERE id='.$newJob);
        check(mp_hw_capacity_after_repair($p,$newWorkflow,$measurement)===null,'failed current attempt cannot borrow capacity evidence from retained history');
    }finally{$p->rollBack();}
    echo 'CAPACITY_CURRENT_ATTEMPT_SCHEMA '.json_encode(['primary'=>$primary,'retained_run'=>$originalRun,'current_run'=>(int)$newRun['id'],
        'attempt_key'=>$proof['attempt_key'],'session_id'=>$newSid,'generation'=>$generation,'retained_history_unchanged'=>true],JSON_THROW_ON_ERROR)."\n";
}finally{diag_unlock($p,$lock);unset($GLOBALS['continuation_receiver']);}
if ($systemFixture) {
    // Close the preceding synthetic case normally. Retain its approvals, queues, jobs and run lineage.
    westy_diag_session_close($p,1,$newSid,'done','Synthetic case completed');
    westy_queue_finish_item($p,westy_queue_item_for_session($p,$newSid),'needs_human','needs_human');
    westy_queue_tick($p);
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='human_owned',pending_payload=NULL WHERE tenant_id=1 AND id=? AND session_id=?")
        ->execute([$newWorkflow['id'],$newSid]);
    check(westy_queue_active($p)===null,'the two-cycle fixture starts with no active queue');
    $remote='working';
    $GLOBALS['CONFIG']['westy_workflow']['enabled']=true;
    $GLOBALS['CONFIG']['ai']['enabled']=true;
    $GLOBALS['CONFIG']['westy_repairs']['enabled']=false;
    $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND id=3');
    $caseAlertIds=[30001,30002];
    $addAlert=$p->prepare("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
        VALUES(?,3,'disk_pct:C:','disk_pct','C:','critical','open',UTC_TIMESTAMP(),'Synthetic storage alert')");
    foreach ($caseAlertIds as $alertId) $addAlert->execute([$alertId]);
    $cases=[];$requests=[];
    $wire=json_decode(file_get_contents(__DIR__.'/fixtures/westy_takeback_contract.json'),true,32,JSON_THROW_ON_ERROR);
    $handoff=static function(array $q,int $age) use ($p,&$cases):array {
        $item=queue_item($q);$sid=(int)$item['session_id'];
        check(westy_workflow_can_work($p,$sid),'predecessor obtains its current ticket ownership');
        $w=westy_workflow_for_session($p,$sid);
        $script=westy_workflow_checks()['storage'];
        $probe=westy_diag_probe_add($p,$sid,1,'Synthetic inspection','Synthetic read-only evidence',$script,'read_only','auto');
        $p->beginTransaction();
        $job=mp_job_insert($p,3,1,'powershell',$script,['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'session_id'=>$sid]]);
        westy_diag_probe_attach_job($p,(int)$probe['id'],$job);$p->commit();
        $p->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE,finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$job]);
        $p->prepare('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE job_id=?')->execute([$job]);
        westy_diag_session_close($p,1,$sid,'done','Synthetic handoff');
        $version=(int)$w['remote_version']+1;
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='needs_human',remote_version=?,pending_payload=NULL,attempts=0 WHERE session_id=?")->execute([$version,$sid]);
        westy_queue_finish_item($p,$item,'needs_human','needs_human');
        westy_queue_tick($p);
        $p->prepare('UPDATE westy_alert_queue_items SET finished_at=? WHERE id=?')->execute([gmdate('Y-m-d H:i:s',time()-$age*60),$item['id']]);
        $cases[$w['id']]=['state'=>'needs_human','version'=>$version,'grant'=>null,'accepted'=>$cases[$w['id']]['accepted']??null];
        return westy_workflow_for_session($p,$sid);
    };
    $GLOBALS['continuation_receiver']=static function(string $body) use (&$cases,&$requests,$wire):array {
        $r=westy_continuation_json($body);$c=&$cases[$r['workflow_key']];
        $identity=array_intersect_key($r,array_flip(['action','event_key','workflow_key','customer_id','tenant_slug','alert_key']));
        if ($r['action']==='takeback') {
            check(westy_takeback_request_valid($r)&&$r['expected_version']===$c['version'],'worker sends current take-back version');
            $requests[]=$r;
            $c['grant']=array_replace($wire['granted']['pending_grant'],['grant_key'=>$r['grant_key'],'expected_version'=>$c['version'],'created_at'=>$r['occurred_at']]);
        } elseif ($r['action']==='resume') {
            check($c['grant']['grant_key']===$r['grant_key'],'resume binds the grant issued on the previous tick');
            $receipt=$identity+['schema_version'=>2,'ok'=>true,'ticket_id'=>10,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=10',
                'version'=>++$c['version'],'state'=>'working','receipt_id'=>$r['event_key'],'replayed'=>false,'grant_key'=>$r['grant_key'],
                'continuation_key'=>$r['continuation_key'],'accepted_at'=>$r['occurred_at'],'request_sha256'=>hash('sha256',$body)];
            $c['accepted']=array_intersect_key($receipt,array_flip(['grant_key','continuation_key','event_key','version','accepted_at','request_sha256']))
                +['original_receipt'=>$receipt];
            $c['state']='working';$c['grant']=null;
            return $receipt;
        }
        $status=array_replace($wire['granted'],$identity,['ticket_id'=>10,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=10',
            'version'=>$c['version'],'state'=>$c['state'],'pending_grant'=>$c['grant'],'accepted_continuation'=>$c['accepted']]);
        if ($c['state']==='working') {$status['ticket']['status']='in_progress';$status['ticket']['assignee_id']=null;}
        return $status;
    };
    $lock=diag_lock($p,'queue');
    try {
        foreach ($caseAlertIds as $alertId) {
            $q=westy_queue_start($p,1,[$alertId],westy_workflow_uuid());westy_queue_tick($p);
            $handoff($q,361);
        }
        check(!westy_continuation_tick($p)&&count($requests)===1&&$requests[0]['attempt']===1,'two eligible cases yield one send and no activation on this tick');
        $wid=$requests[0]['workflow_key'];
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='human_owned' WHERE tenant_id=1 AND alert_id IN (?,?) AND id<>?")->execute([...$caseAlertIds,$wid]);
        check(westy_continuation_tick($p)&&westy_retry_attempts($p,$wid)===1,'next tick activates the first system grant');
        $next=$handoff(westy_queue_active($p),1441);
        check(!westy_continuation_tick($p)&&count($requests)===1,'second grant waits from the actual prior grant as well as the handoff');
        $p->prepare("UPDATE audit_log SET created_at=UTC_TIMESTAMP()-INTERVAL 1441 MINUTE WHERE tenant_id=1 AND action='westy_takeback' AND detail LIKE ?")
            ->execute(['workflow='.$wid.' %result=granted']);
        check(!westy_continuation_tick($p)&&count($requests)===2&&$requests[1]['attempt']===2,'second request after the 24 hour wait');
        check(westy_continuation_tick($p)&&westy_retry_attempts($p,$wid)===2,'second system grant starts exactly one further session');
        $last=$handoff(westy_queue_active($p),2880);
        check(!westy_continuation_tick($p)&&count($requests)===2,'no third request after a settled second handoff');
        $third=westy_continuation_status($last,$GLOBALS['continuation_receiver']);
        $thirdKey=westy_workflow_uuid();
        $r=westy_takeback_request($last,$third['version'],$thirdKey,2);
        $body=json_encode($r,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        $item=westy_queue_item_for_session($p,(int)$last['session_id']);
        mp_active_tenant_write($p,1,static fn()=>westy_continuation_record($p,$wid,$thirdKey,'takeback',[
            'grant_key'=>$thirdKey,'attempt'=>2,'session_id'=>(int)$last['session_id'],'item_id'=>(int)$item['id'],'expected_version'=>$third['version'],
            'body'=>$body,'request_sha256'=>hash('sha256',$body),'created_at'=>$r['occurred_at']]));
        $third['pending_grant']=array_replace($wire['granted']['pending_grant'],['grant_key'=>$thirdKey,'expected_version'=>$third['version']]);
        $why=null;
        try { westy_continuation_prepare($p,$wid,$third); } catch (RuntimeException $e) { $why=$e->getMessage(); }
        check($why==='continuation_retry_limit'&&westy_queue_active($p)===null,'a bound third grant cannot start a session');
    } finally { diag_unlock($p,$lock);unset($GLOBALS['continuation_receiver']); }

    tenant_unbind();
    try {
        tenant_scope(2,static function() use ($p,$wire):void {
            s3_fixture_post($p,3,['action'=>'ai_staff_setup']);
            check((ai_staff_member($p,'l1_tech')['status']??null)==='active','second tenant has an active L1 technician for its unattended session');
            $workflow=westy_workflow_uuid();
            $customer=westy_workflow_uuid();
            $queue=westy_workflow_uuid();
            $p->prepare('INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(42002,2,?)')->execute([$customer]);
            $p->exec('UPDATE agents SET client_id=42002 WHERE tenant_id=2 AND id=2');
            $p->exec("INSERT INTO alerts(agent_id,rule_key,metric_key,instance,severity,status,opened_at) VALUES(2,'cpu','cpu','','critical','open',UTC_TIMESTAMP())");
            $alert=(int)$p->lastInsertId();
            $p->prepare("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,status,workflow_key,closed_at) VALUES(2,3,2,'done',?,UTC_TIMESTAMP())")
                ->execute([$workflow]);
            $sid=(int)$p->lastInsertId();
            $p->prepare("INSERT INTO westy_alert_workflows(id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id,remote_version,remote_state,ticket_id,ticket_url)
                VALUES(?,2,?,2,?,'other',?,4,'needs_human',88,'https://safeharbor.8westit.com/ticket.php?id=88')")->execute([$workflow,$alert,$sid,$customer]);
            $p->prepare("INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,status,reason) VALUES(?,2,3,?,?,'completed','complete')")
                ->execute([$queue,westy_workflow_uuid(),hash('sha256',(string)$alert)]);
            $p->prepare("INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,device_name,
                alert_message,status,reason,session_id,finished_at) VALUES(2,?,1,?,2,42002,?,'cpu','Fixture device','Synthetic alert','needs_human','needs_human',?,UTC_TIMESTAMP())")
                ->execute([$queue,$alert,$customer,$sid]);
            $GLOBALS['continuation_receiver']=static function(string $body) use ($wire):array {
                $req=westy_continuation_json($body);
                check($req['action']==='status' && $req['tenant_slug']==='other','second tenant only polls its own grant');
                return array_replace($wire['granted'],array_intersect_key($req,array_flip(['action','event_key','workflow_key','customer_id','tenant_slug','alert_key'])));
            };
            $lock=diag_lock($p,'queue');
            check($lock!==null,'second tenant owns its fixture queue lock');
            try { continuation_test_unbound_ticks($p,$workflow,2); } finally { diag_unlock($p,$lock); }
        });
    } finally { unset($GLOBALS['continuation_receiver']);tenant_bind(1); }
}
echo "$pass explicit unsent repair continuation checks passed\n";
if (!$systemFixture) {
    passthru(escapeshellarg(PHP_BINARY).' '.escapeshellarg(__FILE__).' --system',$systemExit);
    if ($systemExit !== 0) exit($systemExit);
}
