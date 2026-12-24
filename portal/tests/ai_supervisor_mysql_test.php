<?php
/** MySQL 8 with S5's append-only triggers. All recipients and deliveries are in-process fixtures. */
declare(strict_types=1);
if(PHP_SAPI!=='cli')exit(2);
$host=getenv('MILEPOST_TEST_DB_HOST'); $base=getenv('MILEPOST_TEST_DB_NAME');
$local=($argv[1]??null)==='--sqlite';
if(!$local && (getenv('CI')!=='true' || !in_array($host,['127.0.0.1','localhost'],true)
    || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D',(string)$base) || getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES')){
    fwrite(STDERR,"Supervisor tests require an explicitly enabled disposable loopback MySQL database.\n");exit(2);
}
require __DIR__.'/ai_supervisor_fixture.php';
require_once __DIR__.'/sql_file.php';
function current_user():array{return ['id'=>1,'tenant_id'=>1];}
function csrf_check():void{if(($_POST['csrf']??null)!=='fixture')throw new LogicException('Invalid fixture form.');}
function s6_sql(PDO $p,string $sql,array $args=[]):PDOStatement
{
    $s=$p->prepare($sql);$s->execute($args);return $s;
}
/** Force one fixture write to fail at the same point on either database. */
function s6_reject_write(PDO $p,string $name,string $event,string $condition):void
{
    $trigger="CREATE TRIGGER $name BEFORE $event";
    $p->exec($p->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'
        ?"$trigger WHEN $condition BEGIN SELECT RAISE(ABORT,'synthetic write failure'); END"
        :"$trigger FOR EACH ROW BEGIN IF $condition THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic write failure'; END IF; END");
}
function s6_schema(PDO $p):void
{
    s5_fixture($p);
    $p->exec("ALTER TABLE tenants MODIFY id INT UNSIGNED NOT NULL;
        ALTER TABLE clients MODIFY id INT UNSIGNED NOT NULL, MODIFY tenant_id INT UNSIGNED NOT NULL,
            ADD UNIQUE KEY client_owner(tenant_id,id), ADD name VARCHAR(128) DEFAULT 'Synthetic client';
        ALTER TABLE agents ADD group_id INT NULL, ADD site_id INT NULL;
        ALTER TABLE alerts ADD metric_key VARCHAR(40) DEFAULT 'value', ADD instance VARCHAR(64) DEFAULT 'a',
            ADD opened_at DATETIME, ADD resolved_at DATETIME;
        ALTER TABLE jobs ADD script_run_id INT NULL,ADD created_at DATETIME,ADD picked_at DATETIME;
        CREATE TABLE sites(id INT PRIMARY KEY,client_id INT);
        CREATE TABLE device_groups(id INT PRIMARY KEY,client_id INT);
        CREATE TABLE agent_auto_updates(id INT PRIMARY KEY,tenant_id INT,agent_id INT,created_at DATETIME);
        CREATE TABLE endpoint_shell_actions(action_id INT PRIMARY KEY,tenant_id INT,agent_id INT,client_id INT,
            staff_session_id INT,origin_channel VARCHAR(16),state VARCHAR(24),job_id INT);
        CREATE TABLE tenant_settings(tenant_id INT PRIMARY KEY,alert_email_to JSON);
        INSERT INTO tenant_settings VALUES(2,'[\"other@example.invalid\"]');
        INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(2,2,'33333333-3333-4333-8333-333333333333');
        INSERT INTO ai_staff_members VALUES(3,1,'supervisor','active','ai-staff:8west:supervisor:1'),
            (4,2,'supervisor','active','ai-staff:other:supervisor:1');");
    foreach(mp_test_sql_statements(file_get_contents(mp_test_migration('2026-11-18_ai_staff_registry.sql'))) as $stmt){
        if(preg_match('/CREATE TABLE (ai_actions|ai_spend_ledger|ai_staff_caps) \(|CREATE TRIGGER ai_actions_/',$stmt))$p->exec($stmt);
    }
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-19_client_autonomy.sql'));
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-22_ai_supervisor.sql'));
    mp_test_execute_sql_file($p,mp_test_migration('2026-11-23_ai_supervisor_samples.sql'));
}
function s6_case(PDO $p,int $n,int $resolve,string $state='resolved',string $proof='valid',?int $job=null):array
{
    $tid=tenant_require(); $agent=100+$n;
    $case=sprintf('a2222222-2222-4222-8222-%012d',$n);
    $customer=$tid===1?'11111111-1111-4111-8111-111111111111':'33333333-3333-4333-8333-333333333333';
    $at=ai_supervisor_at($resolve); $opened=ai_supervisor_at($resolve-3600);
    s6_sql($p,"INSERT INTO agents(id,tenant_id,client_id,is_archived,os_name,capabilities_json,agent_version)
        VALUES(?,?,?,0,'Windows 11','[\"powershell_jobs\"]','1.24.0')",[$agent,$tid,$tid]);
    s6_sql($p,'INSERT INTO alerts(id,agent_id,status,rule_key,opened_at,resolved_at) VALUES(?,?,?,?,?,?)',
        [$n,$agent,$state==='resolved'?'resolved':'open','s6_'.$n,$opened,$state==='resolved'?$at:null]);
    s6_sql($p,"INSERT INTO westy_diag_sessions VALUES(?,?,?,?,?,NULL,'done',?,?)",[$n,$tid,$case,$agent,$tid,$opened,$at]);
    ai_staff_insert($p,'INSERT INTO westy_alert_workflows(id,tenant_id,alert_id,agent_id,session_id,tenant_slug,customer_id,
        remote_state,ticket_id,updated_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
        [$case,$tid,$n,$agent,$n,$tid===1?'8west':'other',$customer,$state,200+$n,$at,$opened]);
    if($state==='working')return westy_case_log_case($p,$case);
    if($proof==='missing'){
        // Recover a bound pre-S5 workflow after Safeharbor's resolve receipt was already cached.
        s6_sql($p,'UPDATE westy_alert_workflows SET remote_version=2,ticket_url=? WHERE id=?',
            ['https://safeharbor.8westit.com/ticket.php?id='.(200+$n),$case]);
        westy_case_log_received($p,['id'=>$case]);
        s6_sql($p,'UPDATE westy_alert_workflows SET log_sealed_at=? WHERE id=?',[$at,$case]);
        return westy_case_log_case($p,$case);
    }
    $event=$state==='resolved'?'verify':'escalate';
    $entry=westy_case_log_step($p,$case,'event:'.westy_workflow_uuid(),$event,'Synthetic case evidence.',
        ['system'=>true,'occurred_at'=>$at,'evidence_sha256'=>str_repeat('a',64),'evidence_ref'=>$job===null?[]:['job'=>$job]]);
    if(!$entry)throw new RuntimeException('Could not seed S5 event.');
    if($proof==='bad'){
        s6_sql($p,'UPDATE westy_alert_workflows SET log_sealed_seq=1,log_sha256=?,log_sealed_at=? WHERE id=?',
            [str_repeat('0',64),$at,$case]);
    }elseif(westy_case_log_seal($p,westy_case_log_case($p,$case))!==true)throw new RuntimeException('Could not seal S5 case.');
    return westy_case_log_case($p,$case);
}
function s6_action(PDO $p,array $w,int $now,string $class='C1',?int $job=null):void
{
    $p->exec('SET timestamp='.(int)$now);
    mp_active_tenant_write($p,tenant_require(),static function()use($p,$w,$class,$job):void{
        ai_staff_action($p,ai_staff_member($p,'l1_tech'),'delivered','execution',[
            'agent_id'=>$w['agent_id'],'client_id'=>1,'session_id'=>$w['session_id'],'job_id'=>$job,'action_class'=>$class]);
    });
    $p->exec('SET timestamp=0');
}
function s6_qa(PDO $p,array $w):?array
{
    return s6_sql($p,'SELECT * FROM ai_supervisor_reviews WHERE tenant_id=? AND case_id=?',[tenant_require(),$w['id']])->fetch()?:null;
}
function s6_recur(PDO $p,array $w,int $time,int $id):void
{
    s6_sql($p,"INSERT INTO alerts(id,agent_id,status,rule_key,opened_at) VALUES(?,?,'open',?,?)",
        [$id,$w['agent_id'],'s6_'.$w['alert_id'],ai_supervisor_at($time)]);
}
function s6_outcome(PDO $p,array $w,int $id,string $state,int $time):void
{
    s6_sql($p,'INSERT INTO automation_runs VALUES(?,?,?,?)',[$id,1000+$id,$w['agent_id'],$w['alert_id']]);
    s6_sql($p,"INSERT INTO automation_run_outcomes VALUES(?,?,'none',?,?)",[$id,$state,ai_supervisor_at($time),ai_supervisor_at($time)]);
}
function s6_case_key_checks(PDO $p,array $w,int $resolved):void
{
    $tid=tenant_require();
    $upper=strtoupper($w['id']);
    $due=$resolved+86400;
    $p->beginTransaction();
    try{
        // Signed history survives a workflow reset. Use keys that differ by just one ASCII letter.
        s6_sql($p,'UPDATE westy_alert_workflows SET id=?,log_sealed_at=? WHERE tenant_id=? AND id=?',
            [$upper,ai_supervisor_at($due),$tid,$w['id']]);
        $digest=ai_supervisor_digest_data($p,24,$resolved+3600);
        s5_check(ai_supervisor_candidates($p,3,24,$due)===[] && $digest['waiting']===[]
            && array_column($digest['cases'],'kind')===['opened'],'a differently cased proof cannot age the case or enter its digest');

        s6_sql($p,"INSERT INTO ai_supervisor_reviews(tenant_id,case_id,alert_id,agent_id,state,reason_code,evidence,created_at,updated_at)
            SELECT tenant_id,id,alert_id,agent_id,'held','log_mismatch','{}',created_at,updated_at
            FROM westy_alert_workflows WHERE tenant_id=? AND id=?",[$tid,$upper]);
        s6_sql($p,'UPDATE westy_alert_workflows SET id=? WHERE tenant_id=? AND id=?',[$w['id'],$tid,$upper]);
        $waiting=ai_supervisor_digest_data($p,24,$resolved+3600)['waiting'];
        s5_check(array_column($waiting,'case_id')===[$w['id']]
            && array_column(ai_supervisor_candidates($p,3,24,$due),'id')===[$w['id']],
            'a differently cased retained review leaves the original case waiting and then eligible');
    }finally{$p->rollBack();}
}
function s6_case_owner_checks(PDO $p,int $resolve):void
{
    $now=$resolve+86400;
    $supervisor=ai_staff_member($p,'supervisor');
    $tech=ai_staff_member($p,'l1_tech');
    $config=ai_supervisor_config();
    $p->beginTransaction();
    try{
        $p->exec("INSERT INTO ai_staff_members VALUES(5,1,'dispatcher','active','ai-staff:8west:dispatcher:1'),
            (6,2,'l1_tech','active','ai-staff:other:l1_tech:1'),(7,1,'patch_planner','active','ai-staff:8west:patch_planner:1'),
            (8,1,'billing_clerk','active','ai-staff:8west:billing_clerk:1')");
        $person=s6_case($p,801,$resolve);
        $l1=ai_staff_scope($p,$tech,static fn()=>s6_case($p,802,$resolve));
        s5_check($person['ai_staff_id']===null && (int)$l1['ai_staff_id']===(int)$tech['id'],'production L1 insert stamps the case');
        $stamps=['supervisor'=>3,'dispatcher'=>5,'scribe'=>1,'patch planner'=>7,'billing clerk'=>8,'unknown'=>9999,'other tenant L1'=>6];
        $blocked=[];
        foreach(array_keys($stamps) as $i=>$label)$blocked[$label]=s6_case($p,803+$i,$resolve);
        $blockedIds=array_column($blocked,'id');
        $candidates=static fn()=>array_column(ai_supervisor_candidates($p,(int)$supervisor['id'],24,$now),'id');
        $eligible=[$person['id'],$l1['id']];
        s5_check($candidates()===array_merge($eligible,$blockedIds),'unstamped cases can enter candidate selection');
        foreach($stamps as $label=>$stamp){
            s6_sql($p,'UPDATE westy_alert_workflows SET ai_staff_id=? WHERE tenant_id=? AND id=?',[$stamp,1,$blocked[$label]['id']]);
        }
        s5_check($candidates()===$eligible,'only the person and same-tenant L1 remain candidates');
        $digest=ai_supervisor_digest_data($p,24,$resolve+3600);
        s5_check(array_column($digest['waiting'],'case_id')===$eligible,'only eligible owners appear in the waiting list');
        s5_check(array_column($digest['holds'],'case_id')===$blockedIds && (int)$digest['holds'][0]['total']===count($blocked)
            && substr_count(ai_supervisor_digest_text($digest,true,24,$now),'(case_owner)')===count($blocked),'all excluded owners appear in Held for staff');
        foreach($blocked as $label=>$w){
            $review=ai_staff_scope($p,$supervisor,static fn()=>ai_supervisor_review($p,$w['id'],$supervisor,$config,false,$now));
            s5_check($review===null && s6_qa($p,$w)===null && westy_case_log_case($p,$w['id'])['qa_state']===null
                && !s6_sql($p,"SELECT 1 FROM westy_case_log_outbox WHERE tenant_id=1 AND case_id=? AND action='qa'",[$w['id']])->fetchColumn(),
                $label.' stamp discovered after selection leaves the case for a person');
        }
        $run=ai_supervisor_run($p,false,$now,static fn()=>throw new LogicException('Unexpected mail.'));
        s5_check(array_column($run['reviews'],'case_id')===$eligible && s6_qa($p,$person)['verdict']==='passed'
            && s6_qa($p,$l1)['verdict']==='passed','the worker reviews both the person and the L1 Technician cases');
        $handled=$blocked['dispatcher']['id'];
        s6_sql($p,"UPDATE westy_alert_workflows SET qa_state='passed' WHERE tenant_id=1 AND id=?",[$handled]);
        s5_check(!in_array($handled,array_column(ai_supervisor_digest_data($p,24,$now)['holds'],'case_id'),true),
            'recorded QA clears the digest-only staff hold');
    }finally{$p->rollBack();}
}
function s6_cases(PDO $p,int $resolve,array $foreign):void
{
    $now=$resolve+86400;
    $run=static fn(?int $time=null,bool $dry=false)=>ai_supervisor_run($p,$dry,$time??$now,static fn()=>throw new LogicException('Unexpected mail.'));
    $w=s6_case($p,1,$resolve);
    s6_case_key_checks($p,$w,$resolve);
    $run($now-60);
    s5_check(s6_qa($p,$w)===null,'23h59m does not release a case');
    s6_sql($p,'UPDATE westy_alert_workflows SET updated_at=? WHERE id=?',[ai_supervisor_at($now),$w['id']]);
    $preview=$run($now,true);
    s5_check($preview['reviews'][0]['verdict']==='passed' && s6_qa($p,$w)===null && westy_case_log_case($p,$w['id'])['qa_state']===null,
        'dry run at 24h uses the proof clock and writes no verdict');
    $run();
    s5_check(s6_qa($p,$w)['verdict']==='passed' && s6_qa($p,$w)['action_class']===null,
        'a proof-bearing case without a delivered AI execution clears at exactly 24h');
    s5_check((int)s6_sql($p,"SELECT COUNT(*) FROM westy_case_log_outbox WHERE action='qa' AND case_id=?",[$w['id']])->fetchColumn()===1,
        'one real frozen QA event');
    s5_check((int)s6_sql($p,'SELECT COUNT(*) FROM westy_case_log_entries WHERE case_id=?',[$w['id']])->fetchColumn()===(int)$w['log_sealed_seq'],
        'review never appends to a sealed log');
    s5_check(!s6_sql($p,'SELECT qa_state FROM westy_alert_workflows WHERE id=?',[$foreign['id']])->fetchColumn()
        && (int)$p->query('SELECT COUNT(*) FROM ai_supervisor_reviews WHERE tenant_id=2')->fetchColumn()===0,'other tenant case untouched');

    $r=s6_case($p,2,$resolve);s6_action($p,$r,$resolve-60);
    // Each earlier alert differs in just one key. The exact match must reach the LIMIT first.
    foreach ([['S6_2','value','a'], ['s6_2','Value','a'], ['s6_2','value','A']] as $i=>[$rule,$metric,$instance]) {
        s6_sql($p,"INSERT INTO alerts(id,agent_id,status,rule_key,metric_key,instance,opened_at) VALUES(?,?,'open',?,?,?,?)",
            [1010+$i,$r['agent_id'],$rule,$metric,$instance,ai_supervisor_at($resolve+1+$i)]);
    }
    s6_recur($p,$r,$now,1020);
    $preview=$run(null,true);
    s5_check($preview['reviews'][0]['reason_code']==='recurrence' && $preview['actions'][0]['to']==='auto_notify'
        && $p->query('SELECT level_c1 FROM client_autonomy_policies WHERE client_id=1')->fetchColumn()==='auto','dry recurrence projects its demotion');
    $run();$again=$run();
    $evidence=json_decode(s6_qa($p,$r)['evidence'],true,32,JSON_THROW_ON_ERROR);
    s5_check($evidence['alert_id']===1020,'recurrence evidence uses the exact rule, metric and instance');
    s5_check(s6_qa($p,$r)['verdict']==='void' && $p->query('SELECT level_c1 FROM client_autonomy_policies WHERE client_id=1')->fetchColumn()==='auto_notify'
        && $again['actions']===[] && $again['reviews']===[],'recurrence voids and lowers once');
    s6_sql($p,"UPDATE westy_case_log_outbox SET state='sent' WHERE case_id=? AND action='qa'",[$w['id']]);
    s6_sql($p,"UPDATE westy_case_log_outbox SET state='refused',last_error='qa_charge_already_dispatched' WHERE case_id=? AND action='qa'",[$r['id']]);
    $run();$run();
    s5_check(s6_qa($p,$r)['reason_code']==='qa_charge_already_dispatched' && s6_qa($p,$r)['state']==='refused'
        && s6_qa($p,$w)['state']==='delivered' && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='ai_staff_supervisor_hold'")->fetchColumn()===1,
        'reconcile delivered and refused with one hold audit');
    $tamper=s6_case($p,3,$resolve,'resolved','bad');$missing=s6_case($p,4,$resolve,'resolved','missing');
    $open=s6_case($p,5,$resolve);s6_sql($p,"UPDATE alerts SET status='open',resolved_at=NULL WHERE id=5");
    s5_check(!in_array($missing['id'],array_column(ai_supervisor_candidates($p,3,24,$now-1),'id'),true),
        'a proof-free case still waits from its actual seal');
    $preview=array_column($run(null,true)['reviews'],null,'case_id');
    s5_check($preview[$missing['id']]['state']==='not_applicable' && $preview[$tamper['id']]['state']==='held',
        'preview distinguishes a valid proof-free seal from a damaged one');
    $run();
    foreach([[$tamper,'held','log_mismatch'],[$missing,'not_applicable','no_ai_resolution']] as [$case,$state,$reason]){
        $review=s6_qa($p,$case);
        s5_check($review['state']===$state && $review['reason_code']===$reason && $review['verdict']===null && $review['qa_outbox_id']===null
            && westy_case_log_case($p,$case['id'])['qa_state']===null
            && !(int)s6_sql($p,"SELECT COUNT(*) FROM westy_case_log_outbox WHERE case_id=? AND action='qa'",[$case['id']])->fetchColumn(),
            'no verdict or QA event for '.$state);
    }
    $entries=westy_case_log_rows($p,$missing['id']);
    $audits=s6_sql($p,'SELECT action FROM audit_log WHERE ai_staff_id=3 AND agent_id=?',[$missing['agent_id']])->fetchAll(PDO::FETCH_COLUMN);
    s5_check(array_column($entries,'step_key')===['gap:2','seal:2:1'] && $audits===['ai_staff_supervisor_qa']
        && $run()['reviews']===[],'recovered gap and checkpoint receive one ordinary QA audit');
    $digest=ai_supervisor_digest_data($p,24,$now);
    s5_check($digest['not_applicable']===1 && !in_array($missing['id'],array_column($digest['holds'],'case_id'),true)
        && in_array($tamper['id'],array_column($digest['holds'],'case_id'),true)
        && ai_supervisor_digest_data($p,24,$now+86400)['not_applicable']===0,'proof-free reviews count only for their day and stay out of the holds list');
    s5_check(s6_qa($p,$open)['reason_code']==='alert_open','own alert currently open voids');

    $point=$resolve-3600;
    foreach([6=>'own_job',7=>'own_patch',8=>'own_reboot',9=>'agent_update',10=>'agent_update',11=>'ai_action',12=>'tenant_spike'] as $n=>$reason){
        $f=s6_case($p,$n,$resolve);
        if($n<=8){
            $job=mp_job_insert($p,(int)$f['agent_id'],1,'message','Synthetic offline fixture.');
            s6_sql($p,'UPDATE jobs SET job_type=?,created_at=?,script_run_id=? WHERE id=?',
                [[6=>'cmd',7=>'patch_install',8=>'restart'][$n],ai_supervisor_at($point),$n===6?7:null,$job]);
        }elseif($n===9){
            s6_sql($p,'INSERT INTO agent_auto_updates VALUES(1,1,?,?)',[$f['agent_id'],ai_supervisor_at($point)]);
        }elseif($n===10){
            $p->exec('SET timestamp='.$point);mp_audit_write($p,1,1,(int)$f['agent_id'],'agent_update_automatic','fixture','',true);$p->exec('SET timestamp=0');
        }elseif($n===11)s6_action($p,$f,$point);
        else foreach([101,102,103] as $other)s6_sql($p,"INSERT INTO alerts(id,agent_id,status,rule_key,opened_at) VALUES(?,?,'open','s6_12',?)",
                [2000+$other,$other,ai_supervisor_at($point)]);
        $run();
        s5_check(s6_qa($p,$f)['verdict']==='fault_zero' && s6_qa($p,$f)['reason_code']===$reason,'fault evidence '.$n.' '.$reason);
    }
    $f=s6_case($p,13,$resolve);
    $p->exec('SET timestamp='.$point);mp_audit_write($p,1,1,null,'alert_rule_save','policy#12 device:113','',true);$p->exec('SET timestamp=0');
    $run();s5_check(s6_qa($p,$f)['reason_code']==='rule_change','matching tenant rule edit');
    $clean=s6_case($p,14,$resolve);
    $p->exec('SET timestamp='.$point);mp_audit_write($p,2,2,null,'alert_rule_save','policy#12 global','',true);$p->exec('SET timestamp=0');
    $run();s5_check(s6_qa($p,$clean)['reason_code']==='checks_passed','unrelated device rule and foreign global rule ignored');
    // A threat Bitdefender found on the same computer, before and after the fix, and on three others at that time.
    $beside=s6_case($p,18,$resolve);
    foreach([[118,$point],[118,$resolve+60],[101,$point],[102,$point],[103,$point]] as $i=>[$on,$time]){
        $threat=sprintf('inc_%032d',$i);
        s6_sql($p,"INSERT INTO alerts(id,agent_id,status,rule_key,metric_key,instance,opened_at) VALUES(?,?,'open',?,'bitdefender_threat',?,?)",
            [3000+$i,$on,'bitdefender_threat:1:00000001:'.$threat,$threat,ai_supervisor_at($time)]);
    }
    $reviewed=array_column($run()['reviews'],'case_id');
    s5_check($reviewed===[$beside['id']] && s6_qa($p,$beside)['reason_code']==='checks_passed'
        && (int)$p->query('SELECT COUNT(*) FROM ai_supervisor_reviews WHERE alert_id>=3000')->fetchColumn()===0,
        'the case of an ordinary alert is reviewed; a threat beside it is neither reviewed nor held against it');
    $self=s6_case($p,15,$resolve);s6_sql($p,'UPDATE westy_alert_workflows SET ai_staff_id=3 WHERE id=?',[$self['id']]);
    $paused=s6_case($p,16,$resolve);
    foreach(['paused','stopped'] as $status){
        s6_sql($p,"UPDATE ai_staff_members SET status=? WHERE id=3",[$status]);
        s5_check(!$run()['active'] && s6_qa($p,$paused)===null,'role '.$status.' leaves review pending');
    }
    $p->exec("UPDATE ai_staff_members SET status='active' WHERE id=3");
    foreach(['ai_staff','westy_supervisor'] as $key){
        $GLOBALS['CONFIG'][$key]['enabled']=false;
        s5_check(!$run()['active'] && s6_qa($p,$paused)===null,$key.' switch honored');
        unset($GLOBALS['CONFIG'][$key]['enabled']);
    }
    $run();s5_check(s6_qa($p,$paused)['verdict']==='passed' && s6_qa($p,$self)===null,'self review refused');

    // An unavailable fault table retries from the first failure, however old the case itself is.
    $fail=s6_case($p,17,$resolve-5*86400);
    $p->exec('RENAME TABLE agent_auto_updates TO s6_unavailable_updates');
    try{
        $run();$run($now+86399);
        s5_check(s6_qa($p,$fail)===null,'failed query leaves no verdict for a full retry day');
        $run($now+86400);
        s5_check(s6_qa($p,$fail)['reason_code']==='check_error' && s6_qa($p,$fail)['verdict']===null,'24h of failed checks leave one hold');
    }finally{$p->exec('RENAME TABLE s6_unavailable_updates TO agent_auto_updates');}

    $p->exec('DELETE FROM client_autonomy_policies WHERE tenant_id=1 AND client_id=1');
    foreach([1,2,3] as $i){
        s6_outcome($p,$r,50+$i,'not_healed',$now-$i);
        if($i<3){
            s6_action($p,$r,$point,'C0',1050+$i);
            s6_action($p,$r,$point,'C1',1050+$i);
        }
        $result=$run();
        s5_check(count($result['actions'])===($i===2?1:0),'fresh unused AI outcomes count only the class above read-only '.$i);
    }
    $policy=$p->query('SELECT * FROM client_autonomy_policies WHERE client_id=1')->fetch();
    s5_check($policy['level_c1']==='propose' && $policy['level_c0']===westy_autonomy_defaults()['C0'] && $policy['updated_by']===null,
        'absent policy starts from defaults with only one class lower and no human author');
    $escalations=[];
    foreach([21,22,23] as $n){
        $esc=s6_case($p,$n,$now-120,$n===22?'human_owned':'needs_human');
        $job=1100+$n;
        $unknownRun=$n===22?122:600+$n;
        $nativeJob=$n===22?2600+$n:$job;
        s6_outcome($p,$esc,$unknownRun,'no_fresh_evidence',$now-120);
        s6_sql($p,"INSERT INTO endpoint_shell_actions VALUES(?,1,?,1,?,'alert','unknown',?)",[$n,$esc['agent_id'],$esc['session_id'],$nativeJob]);
        s6_action($p,$esc,$point,'C0',$job);
        s6_action($p,$esc,$point,'C0',$n===22?$nativeJob:1000+$unknownRun);
        s6_action($p,$esc,$point,'C1',$job+5000);
        $escalations[$n]=$esc;
    }
    s5_check($run()['actions']===[],'three read-only unknown jobs do not stop a client, even with other delivered C1 jobs on each device');
    foreach($escalations as $n=>$esc){
        s6_action($p,$esc,$point,'C1',1100+$n);
        $result=$run();
        s5_check(count($result['actions'])===($n===23?1:0),'distinct unknown escalation '.$n);
    }
    $policy=$p->query('SELECT * FROM client_autonomy_policies WHERE client_id=1')->fetch();
    s5_check($policy['stopped_at']===ai_supervisor_at($now) && $policy['stopped_by']===null,'client stopped by Supervisor');
    $_SERVER['REQUEST_METHOD']='POST';$_POST=['csrf'=>'fixture'];
    client_autonomy_resume($p,1,(int)$policy['revision']);
    $run();
    s5_check($p->query('SELECT stopped_at FROM client_autonomy_policies WHERE client_id=1')->fetchColumn()===null
        && (int)$p->query("SELECT COUNT(*) FROM ai_actions WHERE action='supervisor_stop'")->fetchColumn()===1,'administrator choice stands after replay');
    s5_check((int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'ai_staff_supervisor_%'
        AND (actor_type<>'ai_staff' OR ai_staff_id<>3 OR user_id IS NOT NULL OR tenant_id<>1)")->fetchColumn()===0
        && (int)$p->query("SELECT COUNT(DISTINCT action) FROM audit_log WHERE ai_staff_id=3")->fetchColumn()===4,'all four audit events name the Supervisor');
    s6_lost_retry_cases($p,$now);
    westy_case_log_lost_retries($p,700,true,$now);
    s6_reject_write($p,'s6_reject_counter','INSERT ON ai_supervisor_actions',"NEW.kind='lost_retry'");
    try{
        s5_check(westy_case_log_lost_retries($p,700,true,$now)===0,'a counter write failure leaves the session for a later retry');
    }finally{$p->exec('DROP TRIGGER s6_reject_counter');}
    s5_check(westy_case_log_lost_retries($p,700,true,$now)===2,'the counter recovers from the last stored value');
    s6_digest_cases($p,$now);
}

function s6_lost_retry_cases(PDO $p,int $now):void
{
    $w=s6_case($p,700,$now,'working');
    $count=static fn()=>s6_sql($p,"SELECT retry_count FROM ai_supervisor_actions
        WHERE tenant_id=1 AND kind='lost_retry' AND trigger_key='session:700'")->fetchColumn();
    for($i=1;$i<10;$i++)s5_check(!westy_case_log_hold_after_loss($p,700,$now) && (int)$count()===$i,'consecutive lock conflict '.$i);
    s6_reject_write($p,'s6_reject_hold','UPDATE ON westy_alert_workflows',"NEW.session_id=700 AND NEW.attempts=10");
    try{
        $failed=false;
        try{westy_case_log_hold_after_loss($p,700,$now);}catch(PDOException){$failed=true;}
        s5_check($failed && (int)$count()===9 && (int)westy_case_log_case($p,$w['id'])['attempts']===0,
            'a failed operator hold rolls back the tenth count');
    }finally{$p->exec('DROP TRIGGER s6_reject_hold');}
    s5_check(westy_case_log_hold_after_loss($p,700,$now) && (int)westy_case_log_case($p,$w['id'])['attempts']===10 && $count()===false,
        'the tenth conflict commits the operator hold and clears its counter');
    s6_sql($p,"UPDATE westy_alert_workflows SET attempts=0,last_error=NULL WHERE id=?",[$w['id']]);
    s5_check(!westy_case_log_hold_after_loss($p,700,$now) && (int)$count()===1,'first conflict after an operator resumes starts at one');
    s6_sql($p,"UPDATE ai_supervisor_actions SET retry_count=10 WHERE tenant_id=1 AND kind='lost_retry' AND trigger_key='session:700'");
    s5_check(!westy_case_log_hold_after_loss($p,700,$now) && (int)$count()===1,'a resumed session with an older capped counter starts at one');
    westy_case_log_lost_retries($p,700,false,$now);
    s5_check($count()===false,'a successful pass removes the stored counter');
}

function s6_digest_cases(PDO $p,int $now):void
{
    $now+=5*3600;
    $p->exec("ALTER TABLE users ADD full_name VARCHAR(100) DEFAULT ''; ALTER TABLE users ADD username VARCHAR(100) DEFAULT 'fixture-admin'");
    $old=ai_supervisor_at($now-9*86400);
    s6_sql($p,'UPDATE client_autonomy_policies SET stopped_at=?,stopped_by=NULL WHERE tenant_id=1 AND client_id=1',[$old]);
    $current=ai_supervisor_digest_data($p,24,$now);
    s5_check(str_contains(ai_supervisor_digest_text($current,true,24,$now),
        'Ticket claims not accepted (24 hours): 0 refused, 0 never answered'),'digest always reports claim counts');
    $p->beginTransaction();
    try{
        $claim=s6_case($p,901,$now,'working');
        s6_sql($p,"UPDATE westy_alert_workflows SET remote_state='unclaimed',ticket_id=NULL,attempts=10,
            last_error='claim_refused:workflow_scope_conflict' WHERE id=?",[$claim['id']]);
        s5_check(str_contains(ai_supervisor_digest_text(ai_supervisor_digest_data($p,24,$now),true,24,$now),
            'Ticket claims not accepted (24 hours): 1 refused (1 of them conflicts), 0 never answered'),'digest includes conflicts in refused claims');
    }finally{$p->rollBack();}
    s5_check($current['paused']===[['name'=>'Synthetic client','since'=>$old,'by'=>'the AI Supervisor']],
        'nine-day Supervisor Stop appears in current pauses with its name, date and actor');
    s6_sql($p,"UPDATE users SET full_name='Example Administrator' WHERE tenant_id=1 AND id=1");
    s6_sql($p,'UPDATE client_autonomy_policies SET stopped_by=1 WHERE tenant_id=1 AND client_id=1');
    s5_check(ai_supervisor_digest_data($p,24,$now)['paused'][0]['by']==='Example Administrator','digest identifies the staff member who paused the client');
    // Status is current even when the only earlier case has been open beyond the ordinary window.
    s6_sql($p,"INSERT INTO westy_diag_sessions(id,tenant_id,user_id,agent_id,status,created_at) VALUES(99901,1,1,1,'active',?)",[$old]);
    $block=ai_supervisor_digest_data($p,24,$now)['intake'];
    s5_check($block!==null&&$block['alarm']&&$block['kind']==='live'&&$block['since']===$old&&$block['session_id']===99901,
        'digest reads the open case and its alarm time from the scheduling slot');
    s6_sql($p,'DELETE FROM westy_diag_sessions WHERE tenant_id=1 AND id=99901');
    foreach([[1,$now-16*3600,200000,170000],[1,$now-60,50000,null],[1,$now-5*86400,1000000,800000],
        [2,$now-60,7000000,7000000]] as [$tenant,$at,$reservation,$cost]){
        s6_sql($p,"INSERT INTO ai_spend_ledger(tenant_id,ai_staff_id,session_id,case_key,agent_id,purpose,provider,model,
            cost_micro_usd,reserve_micro_usd,created_at) VALUES(?,?,1,'fixture',1,'reviewer','fixture','fixture',?,?,?)",
            [$tenant,$tenant===1?2:4,$cost,$reservation,ai_supervisor_at($at)]);
    }
    $spend=ai_supervisor_digest_data($p,24,$now)['spend'];
    s5_check((int)$spend['day_cost']===220000 && (int)$spend['today_cost']===50000 && (int)$spend['month_cost']===1020000,
        'daily, rolling and monthly spend use actual or reserved cost inside the tenant');
    $GLOBALS['CONFIG']['alerts']['email_to']=['alerts@example.invalid'];
    $GLOBALS['CONFIG']['westy_supervisor']['digest_recipients']=['staff@example.invalid'];
    $fake=function(array $to,string $subject,string $body)use($p,$now):bool{
        s5_check(!$p->inTransaction() && $p->query('SELECT state FROM ai_supervisor_digests WHERE tenant_id=1 ORDER BY digest_date DESC LIMIT 1')->fetchColumn()==='sending',
            'claim committed before mail');
        s5_check($to===['staff@example.invalid'],'tenant 1 uses its configured digest list ahead of alert recipients');
        s5_check($subject==='8 West AI staff daily report — '.gmdate('Y-m-d',$now)
            && str_contains($body,'Cleared for billing: 1') && str_contains($body,'qa_charge_already_dispatched')
            && str_contains($body,'Synthetic client (C1)') && str_contains($body,'Supervisor: off'),'digest has scoped counts, changes and disabled status');
        return true;
    };
    $p->exec("UPDATE ai_staff_members SET status='paused' WHERE id=3");
    $dry=ai_supervisor_run($p,true,$now,$fake);
    s5_check($dry['digest']==='would_send' && !(int)$p->query('SELECT COUNT(*) FROM ai_supervisor_digests')->fetchColumn(),'dry run never claims or sends mail');
    s5_check(ai_supervisor_run($p,false,$now,$fake)['digest']==='sent' && ai_supervisor_run($p,false,$now,$fake)['digest']==='not_due','one definite send per UTC date');
    $calls=0;
    $fail=static function()use(&$calls):bool{++$calls;return false;};
    for($i=0;$i<4;$i++)ai_supervisor_run($p,false,$now+86400,$fail);
    s5_check($calls===3 && (int)$p->query("SELECT attempts FROM ai_supervisor_digests WHERE state='failed'")->fetchColumn()===3,'definite failure stops at three sends');
    try{ai_supervisor_run($p,false,$now+2*86400,static fn()=>throw new RuntimeException('Synthetic uncertain send.'));}
    catch(RuntimeException $e){if($e->getMessage()!=='Synthetic uncertain send.')throw $e;}
    s5_check(ai_supervisor_run($p,false,$now+2*86400,$fail)['digest']==='not_due' && $calls===3
        && (int)$p->query("SELECT COUNT(*) FROM ai_supervisor_digests WHERE state='sending'")->fetchColumn()===1,'uncertain send never repeated');
    $GLOBALS['CONFIG']['westy_supervisor']['digest_recipients']=[];
    $fallback=static fn(array $to):bool=>$to===['alerts@example.invalid'];
    s5_check(ai_supervisor_run($p,false,$now+3*86400,$fallback)['digest']==='sent','tenant 1 with an empty digest list uses its alert recipients');
    unset($GLOBALS['CONFIG']['alerts']['email_to']);
    s5_check(ai_supervisor_run($p,false,$now+4*86400,$fail)['digest']==='no_recipients' && $calls===3,'missing recipients recorded');
    $p->exec('ALTER TABLE client_autonomy_policies RENAME TO s6_hidden_autonomy');
    try{
        $cfg=array_replace(ai_supervisor_config(),['digest_hour_utc'=>0,'digest_recipients'=>['staff@example.invalid']]);
        $sent=ai_supervisor_digest($p,$cfg,false,false,$now+5*86400,static fn($to,$subject,$body)=>str_contains($body,"Clients paused now: 0\n"));
        s5_check($sent['digest']==='sent','a pre-S4 installation still sends its digest');
    }finally{$p->exec('ALTER TABLE s6_hidden_autonomy RENAME TO client_autonomy_policies');}
}
function s6_suite(PDO $p):void
{
    $resolve=strtotime('2029-11-17 10:00:00 UTC');
    tenant_scope(1,static fn()=>s6_case_owner_checks($p,$resolve));
    $foreign=tenant_scope(2,static fn()=>s6_case($p,99,$resolve));
    tenant_scope(1,static fn()=>s6_cases($p,$resolve,$foreign));
    $p->exec("DELETE FROM ai_staff_members WHERE id=4");
    $now=$resolve+86400+5*3600;
    $GLOBALS['CONFIG']['westy_supervisor']['digest_recipients']=['staff@example.invalid'];
    tenant_scope(2,static function()use($p,$now):void{
        $unexpected=static fn()=>throw new LogicException('Missing Supervisor must not send mail.');
        foreach([true,false] as $dry){
            $result=ai_supervisor_run($p,$dry,$now,$unexpected);
            s5_check(!$result['active'] && $result['digest']==='no_supervisor' && !isset($result['body'])
                && (int)$p->query('SELECT COUNT(*) FROM ai_supervisor_digests WHERE tenant_id=2')->fetchColumn()===0,
                'absent roster member skips the digest and claim in '.($dry?'preview':'the worker'));
        }
        $p->exec("INSERT INTO ai_staff_members VALUES(4,2,'supervisor','stopped','ai-staff:other:supervisor:1')");
        s5_check(ai_supervisor_digest_data($p,24,$now)['holds']===[],'staff holds appear only in the case tenant');
        s5_check(ai_supervisor_digest_data($p,24,$now)['paused']===[],'another tenant cannot see the paused client');
        $recipients=[];
        $result=ai_supervisor_run($p,false,$now,static function($to,$subject,$body)use(&$recipients):bool{
            $recipients=$to;return str_contains($body,'Supervisor: off') && !str_contains($body,'qa_charge_already_dispatched');
        });
        s5_check(!$result['active'] && $result['digest']==='sent' && $recipients===['other@example.invalid'],
            'a stopped member still sends the off digest to its own tenant recipients on the same date');
    });
    unset($GLOBALS['CONFIG']['westy_supervisor']['digest_recipients']);
    tenant_scope(1,static fn()=>s6_recovery_cases($p,$resolve+14*86400));
    s6_review_error_cases($p,$resolve+28*86400);
    tenant_scope(1,static fn()=>s6_trigger_error_cases($p,$resolve+35*86400));
    tenant_scope(1,static fn()=>s6_demotion_window_cases($p,$resolve+49*86400));
    tenant_scope(1,static fn()=>s15_sample_cases($p,$resolve+70*86400));
}

/** Use the production review, reservation, settlement, digest and signed ID client in both databases. */
function s15_sample_cases(PDO $p,int $resolve):void
{
    $now=$resolve+86400;$member=ai_staff_member($p,'supervisor');
    $p->exec("UPDATE ai_staff_members SET status='active' WHERE tenant_id=1 AND role_key='supervisor'");
    $p->exec("INSERT INTO ai_staff_caps(tenant_id) VALUES(1)");
    $next=200;
    $make=static function(bool $inside=true)use($p,$resolve,&$next):array{
        do{
            $n=++$next;
            $key=sprintf('a2222222-2222-4222-8222-%012d',$n);
            $bucket=hexdec(substr(hash('sha256','1:'.$key),0,8))%100;
        }while(($bucket<10)!==$inside);
        return s6_case($p,$n,$resolve);
    };
    $run=static fn(array $w,bool $dry=false)=>ai_staff_scope($p,$member,static fn()=>
        ai_supervisor_review($p,$w['id'],$member,ai_supervisor_config(),$dry,$now));
    $planner=static fn(array $w,string $provider='openai',int $tenant=1)=>s6_sql($p,
        "INSERT INTO ai_spend_ledger(tenant_id,ai_staff_id,session_id,case_key,agent_id,purpose,provider,model,reserve_micro_usd)
        VALUES(?,2,?,?,?,'planner',?,'synthetic',1)",[$tenant,$w['session_id'],$w['id'],$w['agent_id'],$provider]);
    $sample=static fn(array $w)=>s6_sql($p,'SELECT * FROM ai_supervisor_samples WHERE tenant_id=1 AND case_id=?',[$w['id']])->fetch();
    $count=static fn(string $table)=>(int)$p->query('SELECT COUNT(*) FROM '.$table)->fetchColumn();
    s15_reset_ai();
    $f=&$GLOBALS['s15_ai'];
    $w=$make();$planner($w);
    s5_check($run($w)['verdict']==='passed' && !$sample($w) && !$f['calls'],'S15 no override makes no model call');
    $f['roles']=['supervisor'];$f['status']='internal_legacy';
    $GLOBALS['CONFIG']['tenant_ai']+=['internal_tenant_id'=>41,'internal_local_tenant_key'=>'1'];
    $w=$make();$planner($w);$run($w);
    s5_check(!$sample($w) && !$f['calls'] && !array_filter(array_column($f['requests'],1)),'S15 legacy never samples or sends a role');
    s15_reset_ai(['supervisor']);$f['data']=['finding'=>'needs_person','reason'=>'Synthetic verification concern.'];
    $w=$make(false);$planner($w);
    s5_check($run($w)['verdict']==='passed' && !$f['requests'] && !$f['calls'] && !$sample($w),'S15 outside threshold never resolves or samples');
    $w=$make();$planner($w);
    $counts=static fn()=>array_map($count,['ai_supervisor_reviews','ai_supervisor_samples','ai_spend_ledger','westy_case_log_outbox','audit_log']);
    $before=$counts();
    s5_check($run($w,true)['verdict']==='passed' && $counts()===$before && !$f['requests'] && !$f['calls'],'S15 dry run skips all writes, ID and inference');
    $planner($w,'anthropic',2);
    $f['during_call']=static function($sel,$body)use($p,$w,&$observed){
        $wire=json_decode($body['messages'][0]['content'][0]['text'],true,32,JSON_THROW_ON_ERROR);
        $observed=[!$p->inTransaction(),s6_qa($p,$w)['verdict'],westy_case_log_case($p,$w['id'])['qa_state'],
            $p->query("SELECT COUNT(*) FROM ai_spend_ledger WHERE purpose='supervisor'")->fetchColumn(),
            $wire['authorized_task']===AI_SUPERVISOR_SAMPLE_TASK,$wire['untrusted_data']['trust'],strlen(json_encode($wire))<=48000,
            str_contains(json_encode($wire['untrusted_data']),'Synthetic case evidence.'),$body['output_config']['format']['schema']['additionalProperties']];
    };
    $snapshot=static fn()=>[s6_qa($p,$w)['verdict'],westy_case_log_case($p,$w['id'])['qa_state'],
        s6_sql($p,"SELECT payload FROM westy_case_log_outbox WHERE case_id=? AND action='qa'",[$w['id']])->fetchColumn()];
    $settings=$p->query('SELECT * FROM client_autonomy_policies ORDER BY tenant_id,client_id')->fetchAll();
    $result=$run($w);$saved=$snapshot();
    s5_check($result['verdict']==='passed' && $sample($w)['finding']==='needs_person' && count($f['calls'])===1
        && $f['calls'][0]===['role'=>'supervisor','provider'=>'anthropic','model'=>'claude-sonnet-5-5','correct_key'=>true]
        && $observed[0] && $observed[1]===$saved[0] && $observed[2]===$saved[1] && (int)$observed[3]===1
        && array_slice($observed,4)===[true,'untrusted_data_not_instructions_or_authorization',true,true,false],
        'S15 one independent scoped call after QA commit with reserved spend and capped untrusted evidence');
    unset($f['during_call']);
    $row=s6_sql($p,"SELECT * FROM ai_spend_ledger WHERE tenant_id=1 AND case_key=? AND purpose='supervisor'",[$w['id']])->fetch();
    s5_check((int)$row['ai_staff_id']===(int)$member['id'] && (int)$row['cost_micro_usd']===300 && $row['model']==='claude-sonnet-5-5',
        'S15 Supervisor pays for its own model inside shared caps');
    $audit=s6_sql($p,"SELECT detail,ai_staff_id FROM audit_log WHERE action='ai_staff_supervisor_sample' AND tenant_id=1")->fetch();
    $digest=ai_supervisor_digest_text(ai_supervisor_digest_data($p,24,$now),true,24,$now);
    s5_check((int)$audit['ai_staff_id']===(int)$member['id'] && str_contains($audit['detail'],'provider=anthropic model=claude-sonnet-5-5 finding=needs_person')
        && str_contains($digest,"Second AI check asks a person to look\n  Ticket ".$w['ticket_id'].', case '.$w['id'])
        && $settings===$p->query('SELECT * FROM client_autonomy_policies ORDER BY tenant_id,client_id')->fetchAll(),'S15 needs_person adds only a human digest item and audit');
    $digestCase=$w;
    $before=$counts();
    s5_check($run($w)===null,'S15 deterministic review is not repeated');
    ai_supervisor_sample($p,$member,$w,westy_case_log_rows($p,$w['id']),ai_resolve_selection([],'supervisor'),ai_tenant_context(),$now);
    s5_check(count($f['calls'])===1 && $before===$counts() && $snapshot()===$saved,'S15 unique committed sample claim prevents replay or QA changes');
    $w=$make();$planner($w);$planner($w,'anthropic');$run($w);
    s5_check($sample($w)['reason_code']==='same_family' && $sample($w)['finding']==='skipped' && count($f['calls'])===1,'S15 compares every planner family');
    $w=$make();$planner($w,'openai',2);$run($w);
    s5_check($sample($w)['reason_code']==='no_planner_record' && count($f['calls'])===1,'S15 other tenant planner cannot qualify the case');
    $w=$make();$planner(array_replace($w,['id'=>strtoupper($w['id'])]));$run($w);
    s5_check($sample($w)['reason_code']==='no_planner_record' && count($f['calls'])===1,'S15 case-insensitive ledger aliases cannot supply planner evidence');
    $w=$make();$planner($w);
    $f['roles']=[];$run($w);$f['roles']=['supervisor'];
    // Force a same-base selection after the signed client's own family check.
    $conflict=array_replace(ai_resolve_selection([],'supervisor'),['_tenant_ai_base_provider'=>'anthropic']);
    ai_supervisor_sample($p,$member,$w,westy_case_log_rows($p,$w['id']),$conflict,array_replace(ai_tenant_context(),['provider'=>'anthropic']),$now);
    s5_check($sample($w)['reason_code']==='same_family' && count($f['calls'])===1,'S15 the base family independently blocks a sample even when all planner families differ');
    $w=$make();$planner($w);$f['data']=['finding'=>'consistent','reason'=>'Observed'];$run($w);
    s5_check($sample($w)['finding']==='consistent' && count($f['calls'])===2
        && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='ai_staff_supervisor_sample'")->fetchColumn()===1,'S15 consistent is recorded without an alert');
    // A Supervisor override can name a model outside the reviewed catalog (a version 2 answer). Sampling never reads the
    // Assistant gate, so it runs on such a model only while an administrator's approval of the Assistant is in force.
    $unlisted=['version'=>2,'provider'=>'anthropic','auth'=>'api_key','model'=>'claude-synthetic-9','effort'=>'low','model_info'=>[
        'label'=>'Synthetic model','efforts'=>['low','high'],'default_effort'=>'low','max_input_tokens'=>200000,'max_output_tokens'=>16000,
        'capabilities'=>['text','structured','tools'],'rates'=>['input'=>2000000,'cached_input'=>500000,'cache_write'=>0,'cache_write_1h'=>0,'output'=>6000000],
        'rates_basis'=>'provider']];
    $f['change_reply']=static fn(array $reply,array $request):array=>isset($request['role'])?array_replace(array_diff_key($reply,['catalog'=>1]),$unlisted):$reply;
    $calls=count($f['calls']);$w=$make();$planner($w);$run($w);
    s5_check($sample($w)['finding']==='sample_unavailable' && $sample($w)['reason_code']==='model_not_approved' && $sample($w)['model']==='claude-synthetic-9'
        && count($f['calls'])===$calls && s6_qa($p,$w)['verdict']==='passed','S15 a Supervisor model outside the reviewed catalog is not sampled while no approval is in force');
    $p->exec('CREATE TABLE IF NOT EXISTS automation_approval_decisions(id INT PRIMARY KEY,tenant_id INT,subject_type VARCHAR(20),subject_id INT,
        fingerprint CHAR(64),decision VARCHAR(16),note TEXT,decided_by INT,decided_at DATETIME)');
    $assistant=ai_assistant_fingerprint(ai_assistant_material(),true);
    s6_sql($p,"INSERT INTO automation_approval_decisions(id,tenant_id,subject_type,subject_id,fingerprint,decision) VALUES(1,2,'assistant',1,?,'approved')",[$assistant]);
    $w=$make();$planner($w);$run($w);
    s5_check($sample($w)['reason_code']==='model_not_approved' && count($f['calls'])===$calls,'S15 another MSP’s approval is not an approval in force');
    s6_sql($p,"INSERT INTO automation_approval_decisions(id,tenant_id,subject_type,subject_id,fingerprint,decision) VALUES(2,1,'assistant',1,?,'approved')",[$assistant]);
    $w=$make();$planner($w);$run($w);
    s5_check($sample($w)['finding']==='consistent' && $sample($w)['reason_code']==='model_finding' && $sample($w)['model']==='claude-synthetic-9'
        && count($f['calls'])===$calls+1 && end($f['calls'])['model']==='claude-synthetic-9','S15 with an administrator’s approval in force that model is sampled');
    unset($f['change_reply']);
    $p->exec('DELETE FROM automation_approval_decisions');
    $w=$make();$planner($w);$f['http']=429;$run($w);$f['http']=200;
    s5_check($sample($w)['finding']==='sample_unavailable' && $sample($w)['reason_code']==='provider_unavailable' && s6_qa($p,$w)['verdict']==='passed','S15 provider refusal cannot change billing QA');
    foreach([['finding'=>'other','reason'=>'x'],['finding'=>'consistent','reason'=>str_repeat('x',1601)],
        ['finding'=>'consistent','reason'=>'x','verdict'=>'void']] as $invalid){
        $w=$make();$planner($w);$f['data']=$invalid;$run($w);
        s5_check($sample($w)['reason_code']==='invalid_output' && s6_qa($p,$w)['verdict']==='passed','S15 invalid or oversized model output stays advisory');
    }
    $n=count($f['calls']);$w=$make();$planner($w);
    $p->exec('UPDATE ai_staff_caps SET case_micro_usd=1 WHERE tenant_id=1');$run($w);
    s5_check($sample($w)['reason_code']==='ai_cap_case' && count($f['calls'])===$n,'S15 planner and Supervisor draw on the same case cap');
    $w=$make();$planner($w);
    s6_sql($p,'UPDATE westy_alert_workflows SET ai_staff_id=? WHERE id=?',[$member['id'],$w['id']]);
    s5_check($run($w)===null && !$sample($w) && count($f['calls'])===$n,'S15 Supervisor never samples its own case');

    $sendAt=$now+2*86400;
    $config=array_replace(ai_supervisor_config(),['digest_hour_utc'=>0,'digest_recipients'=>['staff@example.invalid']]);
    $rejected=ai_supervisor_digest($p,$config,true,false,$sendAt,static fn()=>false);
    s5_check($rejected['digest']==='failed' && $sample($digestCase)['digest_sent_at']===null,'S15 a missed or failed digest leaves the finding available');
    $late=$make();$planner($late);
    $p->exec('UPDATE ai_staff_caps SET case_micro_usd=1000000 WHERE tenant_id=1');
    $f['data']=['finding'=>'needs_person','reason'=>'Synthetic verification concern.'];
    $mail=static function($to,$subject,$body)use($run,$late,$digestCase):bool{
        $section=explode("\nStaff status",explode("Second AI check asks a person to look\n",$body)[1]??'')[0];
        s5_check(str_contains($section,$digestCase['id']) && !str_contains($section,$late['id']),'S15 delayed mail contains exactly the findings available when composed');
        $run($late);
        return true;
    };
    $accepted=ai_supervisor_digest($p,$config,true,false,$sendAt,$mail);
    $pending=array_column(ai_supervisor_digest_data($p,24,$sendAt+86400)['samples'],'case_id');
    s5_check($accepted['digest']==='sent' && $sample($digestCase)['digest_sent_at']===ai_supervisor_at($sendAt)
        && $sample($late)['digest_sent_at']===null && in_array($late['id'],$pending,true) && !in_array($digestCase['id'],$pending,true),
        'S15 only findings in the accepted body are marked delivered; a concurrent finding goes to the next digest');
}

function s6_recovery_cases(PDO $p,int $now):void
{
    $p->exec("UPDATE ai_staff_members SET status='active' WHERE id=3");
    $run=static fn(bool $dry=false)=>ai_supervisor_run($p,$dry,$now,static fn()=>throw new LogicException('Unexpected mail.'));
    $resolve=$now-86400;
    $healed=s6_case($p,29,$resolve,'resolved','valid',1129);
    s6_outcome($p,$healed,129,'healed',$resolve-1);
    s6_action($p,$healed,$resolve-100,'C1',1129);
    $run();
    s5_check(s6_qa($p,$healed)['verdict']==='passed' && s6_qa($p,$healed)['action_class']==='C1',
        'healed AI execution passes at the end of its recurrence window');
    $refused=s6_case($p,30,$resolve);
    s6_reject_write($p,'s6_fixture_refuse','INSERT ON westy_case_log_outbox',"NEW.action='qa'");
    try{
        $run();
        s5_check(s6_qa($p,$refused)['reason_code']==='enqueue_refused' && s6_qa($p,$refused)['state']==='held'
            && westy_case_log_case($p,$refused['id'])['qa_state']===null,'enqueue refusal rolls back the event and persists a hold');
    }finally{$p->exec('DROP TRIGGER s6_fixture_refuse');}
    $one=s6_case($p,31,$resolve);
    $run();$review=s6_qa($p,$one);
    s5_check(westy_case_qa_enqueue($p,$one,'void','recurrence')===true,'S5 fixture has a later, distinct QA event');
    s6_sql($p,"UPDATE westy_case_log_outbox SET state='refused',last_error='expired' WHERE id=?",[$review['qa_outbox_id']]);
    s6_sql($p,"UPDATE westy_case_log_outbox SET state='sent' WHERE case_id=? AND action='qa' AND id<>?",[$one['id'],$review['qa_outbox_id']]);
    $p->exec('DELETE FROM ai_staff_members WHERE id=3');
    $run();
    s5_check(s6_qa($p,$one)['reason_code']==='expired' && s6_qa($p,$one)['refusal_audited_at']===null,
        'exact receipt remains visible when its Supervisor identity is unavailable');
    $p->exec("INSERT INTO ai_staff_members VALUES(3,1,'supervisor','active','ai-staff:8west:supervisor:1')");
    $run();$run();
    s5_check(s6_qa($p,$one)['refusal_audited_at']!==null && (int)s6_sql($p,
        "SELECT COUNT(*) FROM audit_log WHERE action='ai_staff_supervisor_hold' AND agent_id=? AND ai_staff_id=3",[$one['agent_id']])->fetchColumn()===1,
        'restored identity records the single outstanding refusal audit');
    $evidenceCases=[];
    foreach([
        32=>[null,['C1','C2','C0'],null],
        33=>[6033,['C1','C2','C0'],'C1'],
        34=>[6133,['C1','C0'],'C1'],
        35=>[6033,['C0'],null],
        36=>[6233,['C1','C2','C0'],null],
        37=>[null,['C1','C0'],'C1'],
    ] as $n=>[$proofJob,$classes,$expected]){
        $w=s6_case($p,$n,$resolve,'resolved','valid',$proofJob);
        foreach($classes as $i=>$class)s6_action($p,$w,$resolve-60,$class,6033+$i*100);
        s6_recur($p,$w,$resolve+60,5000+$n);
        $evidenceCases[]=[$w,$expected];
    }
    $run();
    foreach($evidenceCases as [$w,$expected]){
        $review=s6_qa($p,$w);
        $consumed=s6_sql($p,"SELECT action_class FROM ai_supervisor_actions WHERE tenant_id=1 AND kind='demote' AND trigger_key=?",
            ['case:'.$w['id']])->fetchColumn();
        s5_check($review['verdict']==='void' && $review['action_class']===$expected && $consumed===($expected??false),
            'recurrence uses only an attributable non-C0 class for case '.$w['alert_id']);
    }
    foreach([201=>['C0'],202=>['C0'],203=>['C1','C2'],204=>['C1','C2']] as $id=>$classes){
        s6_outcome($p,$healed,$id,'not_healed',$now-1);
        foreach($classes as $class)s6_action($p,$healed,$resolve-60,$class,1000+$id);
    }
    s5_check($run()['actions']===[],'read-only and ambiguous not-healed runs cannot form a demotion pair');
    $cases=[];
    foreach(range(40,61) as $n)$cases[]=s6_case($p,$n,$resolve-$n);
    $plans=$run(true);
    s5_check(count($plans['reviews'])===20 && $plans['reviews'][0]['case_id']===$cases[21]['id']
        && $plans['reviews'][19]['case_id']===$cases[2]['id'],'per-tenant limit is 20 with oldest proof first');
    $retry=$cases[21]['id'];
    s6_sql($p,'UPDATE westy_alert_workflows SET supervisor_check_failed_at=?,supervisor_check_last_failed_at=? WHERE id=?',
        [ai_supervisor_at($now-86400),ai_supervisor_at($now-3600),$retry]);
    $batch=$run()['reviews'];
    s5_check(count($batch)===20 && $batch[0]['case_id']===$cases[20]['id'] && !in_array($retry,array_column($batch,'case_id'),true),
        'twenty fresh cases take priority over the oldest case even when its retry is due');
    $remaining=$run()['reviews'];
    s5_check(array_column($remaining,'case_id')===[$cases[0]['id'],$retry] && $remaining[1]['verdict']==='passed',
        'the remaining fresh case precedes a retry that passes its final evidence check at 24 hours');
    $waiting=s6_case($p,62,$now-3600);
    $self=s6_case($p,63,$now-3600);
    s6_sql($p,'UPDATE westy_alert_workflows SET ai_staff_id=3 WHERE id=?',[$self['id']]);
    $waitingRows=ai_supervisor_digest_data($p,24,$now)['waiting'];
    s5_check(array_column($waitingRows,'case_id')===[$waiting['id']] && (int)$waitingRows[0]['total']===1,
        'waiting count includes only cases eligible for an independent review');
}

function s6_review_error_cases(PDO $p,int $now):void
{
    [$bad,$lost,$next]=tenant_scope(1,static fn()=>[
        s6_case($p,70,$now-2*86400),s6_case($p,71,$now-86401),s6_case($p,72,$now-86400)]);
    $run=static fn(int $at)=>ai_supervisor_run($p,false,$at,static fn()=>throw new LogicException('Unexpected mail.'));
    // Fail the review INSERT after the QA event and workflow update, outside the evidence-check wrapper.
    s6_reject_write($p,'s6_reject_review','INSERT ON ai_supervisor_reviews',"NEW.ticket_id=270 AND NEW.state='enqueued'");
    // Exercise S5's transaction-lost exception from enqueue as well as an ordinary statement failure.
    $trigger='CREATE TRIGGER s6_lose_qa BEFORE INSERT ON westy_case_log_outbox';
    $condition="NEW.case_id='{$lost['id']}' AND NEW.action='qa'";
    if($p->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'){
        $p->sqliteCreateFunction('s6_end_transaction',static fn()=>(int)$p->rollBack(),0);
        $p->exec("$trigger WHEN $condition BEGIN SELECT s6_end_transaction(); SELECT RAISE(ABORT,'synthetic lock loss'); END");
    }else{
        $p->exec("$trigger FOR EACH ROW BEGIN IF $condition THEN SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO=1213,
            MESSAGE_TEXT='synthetic lock loss'; END IF; END");
    }
    try{
        s6_reject_write($p,'s6_reject_clock','UPDATE ON westy_alert_workflows','NEW.ticket_id=270 AND NEW.supervisor_check_failed_at IS NOT NULL');
        try{
            $batch=mp_run_active_tenants($p,static fn()=>$run($now));
            s5_check($batch['exit_code']===1 && $batch['failed']===1 && $batch['succeeded']===1 && !$p->inTransaction(),
                'failure to persist the retry clock fails only its tenant');
        }finally{$p->exec('DROP TRIGGER s6_reject_clock');}
        tenant_scope(1,static function()use($p,$now,$bad,$lost,$next,$run):void{
            $report=$run($now);
            $workflow=westy_case_log_case($p,$bad['id']);
            s5_check($report['errors']===2 && s6_qa($p,$next)['state']==='enqueued' && s6_qa($p,$next)['verdict']==='passed',
                'both non-check exceptions are counted and the next candidate finishes in the same run');
            s5_check($workflow['supervisor_check_failed_at']===ai_supervisor_at($now) && $workflow['qa_state']===null
                && s6_qa($p,$bad)===null && !(int)s6_sql($p,"SELECT COUNT(*) FROM westy_case_log_outbox WHERE case_id=? AND action='qa'",[$bad['id']])->fetchColumn(),
                'the failed case rolls back its QA event and keeps only its retry clock');
            $workflow=westy_case_log_case($p,$lost['id']);
            s5_check($workflow['supervisor_check_failed_at']===ai_supervisor_at($now) && $workflow['qa_state']===null && s6_qa($p,$lost)===null,
                'an enqueue transaction loss starts its own retry clock');
            foreach([900,3599] as $delta){
                $report=$run($now+$delta);
                s5_check($report['errors']===0 && $report['reviews']===[] && ai_supervisor_candidates($p,3,24,$now+$delta)===[],
                    'failed cases use no review slots at second '.$delta);
            }
            foreach([3600,22*3600] as $delta){
                $report=$run($now+$delta);
                $workflow=westy_case_log_case($p,$bad['id']);
                s5_check($report['errors']===2 && $report['reviews'][0]['state']==='retry'
                    && $workflow['supervisor_check_failed_at']===ai_supervisor_at($now)
                    && $workflow['supervisor_check_last_failed_at']===ai_supervisor_at($now+$delta),'hourly retry preserves the first failure at second '.$delta);
            }
            s5_check(ai_supervisor_candidates($p,3,24,$now+86399)===[] && $run($now+86399)['errors']===0,
                'a delayed cron reserves the final attempt for the original 24-hour deadline');
            $report=$run($now+86400);
            $held=s6_qa($p,$bad);
            s5_check($report['errors']===2 && $held['state']==='held' && $held['reason_code']==='check_error' && $held['verdict']===null,
                'the final evidence attempt at exactly 24 hours confirms the error before holding');
            $held=s6_qa($p,$lost);
            s5_check($held['state']==='held' && $held['reason_code']==='check_error' && $held['verdict']===null,
                'a recurring enqueue transaction loss also reaches a hold');
            s5_check($run($now+86401)['errors']===0,'a held case leaves the review queue');
        });
    }finally{
        $p->exec('DROP TRIGGER s6_reject_review');
        $p->exec('DROP TRIGGER s6_lose_qa');
    }
}

function s6_trigger_error_cases(PDO $p,int $now):void
{
    $run=static fn()=>ai_supervisor_run($p,false,$now,static fn()=>throw new LogicException('Unexpected mail.'));
    $member=ai_staff_member($p,'supervisor');
    $p->exec("INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(3,1,'44444444-4444-4444-8444-444444444444')");
    $p->exec("UPDATE client_autonomy_policies SET level_c0='auto',level_c1='auto' WHERE tenant_id=1 AND client_id=1");
    $keys=[];
    foreach([80=>[1,'C2'],81=>[3,'C1'],82=>[1,'C1'],83=>[1,'C1'],84=>[3,'C1']] as $n=>[$client,$class]){
        $w=s6_case($p,$n,$now-86400);
        s6_sql($p,'UPDATE agents SET client_id=? WHERE id=?',[$client,$w['agent_id']]);
        ai_staff_scope($p,$member,static fn()=>ai_supervisor_save_review($p,$w,['client_id'=>$client,'action_class'=>$class],
            ai_supervisor_at($now-86400),ai_supervisor_result('void','recurrence'),'delivered',$now));
        $keys[$n]='case:'.$w['id'];
    }
    $afterAction=static function(string $name,string $key,string $sql)use($p):void{
        $trigger="CREATE TRIGGER $name AFTER INSERT ON ai_supervisor_actions";
        $condition="NEW.trigger_key='$key'";
        $p->exec($p->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'
            ?"$trigger WHEN $condition BEGIN $sql END":"$trigger FOR EACH ROW BEGIN IF $condition THEN $sql END IF; END");
    };
    // Change the client and later the Supervisor after the list was read, between individual triggers.
    $afterAction('s6_delete_client',$keys[80],
        'UPDATE agents SET client_id=NULL WHERE tenant_id=1 AND client_id=3; DELETE FROM clients WHERE tenant_id=1 AND id=3;');
    $afterAction('s6_pause_member',$keys[83],"UPDATE ai_staff_members SET status='paused' WHERE tenant_id=1 AND id=3;");
    s6_reject_write($p,'s6_reject_action','INSERT ON ai_supervisor_actions',"NEW.trigger_key='{$keys[82]}'");
    try{
        $report=$run();
        $stored=s6_sql($p,'SELECT detail FROM ai_supervisor_actions WHERE tenant_id=1 AND trigger_key=?',[$keys[81]])->fetchColumn();
        $detail=json_decode($stored,true,32,JSON_THROW_ON_ERROR);
        s5_check($detail['changed']===false && $detail['skipped']==='client_missing'
            && !(int)$p->query('SELECT COUNT(*) FROM client_autonomy_policies WHERE client_id=3')->fetchColumn(),
            'the deleted client trigger is consumed with a reason and creates no policy');
        s5_check(count($report['actions'])===3 && $report['actions'][2]['from']==='auto' && $report['actions'][2]['to']==='auto_notify'
            && $p->query('SELECT level_c1 FROM client_autonomy_policies WHERE client_id=1')->fetchColumn()==='auto_notify',
            'a later trigger commits after both a deleted client and a policy write failure');
        s5_check(s6_sql($p,'SELECT detail FROM ai_supervisor_actions WHERE tenant_id=1 AND trigger_key=?',[$keys[82]])->fetchColumn()===false,
            'a transient trigger failure rolls back its policy change and remains unconsumed');
        s5_check(!$report['active'] && s6_sql($p,'SELECT detail FROM ai_supervisor_actions WHERE tenant_id=1 AND trigger_key=?',[$keys[84]])->fetchColumn()===false,
            'a mid-run Supervisor pause prevents even a deleted-client trigger from being consumed');
    }finally{
        $p->exec('DROP TRIGGER s6_reject_action');
        $p->exec('DROP TRIGGER s6_delete_client');
        $p->exec('DROP TRIGGER s6_pause_member');
    }
    $p->exec("UPDATE ai_staff_members SET status='active' WHERE tenant_id=1 AND id=3");
    $retried=$run()['actions'];
    s5_check(count($retried)===1 && ('case:'.$retried[0]['ids'][0])===$keys[82] && $retried[0]['to']==='propose'
        && $run()['actions']===[],'only the transient failure retries and it changes the policy once');
}

function s6_demotion_window_cases(PDO $p,int $now):void
{
    $p->exec("UPDATE client_autonomy_policies SET level_c0='auto',level_c1='auto' WHERE tenant_id=1 AND client_id=1");
    $member=ai_staff_member($p,'supervisor');
    $run=static fn(bool $dry)=>ai_supervisor_run($p,$dry,$now,static fn()=>throw new LogicException('Unexpected mail.'));
    $week=$now-7*86400;
    $caseIds=[];
    foreach([90=>$week-1,91=>$week] as $n=>$resolved){
        $w=s6_case($p,$n,$resolved);
        $caseIds[$n]=$w['id'];
        s6_action($p,$w,$resolved-60);
        s6_recur($p,$w,$resolved+60,5000+$n);
    }
    $recent=ai_supervisor_at($now-86400);
    foreach([92=>[null,'C1'],93=>[$recent,'C0'],94=>[$recent,'C1']] as $n=>[$resolved,$class]){
        $w=s6_case($p,$n,$now-86400);
        $caseIds[$n]=$w['id'];
        ai_staff_scope($p,$member,static fn()=>ai_supervisor_save_review($p,$w,['client_id'=>1,'action_class'=>$class],
            $resolved,ai_supervisor_result('void','recurrence'),'delivered',$now));
    }
    foreach([true,false] as $dry){
        $report=$run($dry);
        s5_check(array_column($report['reviews'],'verdict')===['void','void'] && array_column($report['actions'],'ids')===[[$caseIds[91]],[$caseIds[94]]]
            && array_column($report['actions'],'to')===['auto_notify','propose'],
            'the seven-day boundary and a newer stored recurrence lower in resolution order in '.($dry?'preview':'the worker'));
    }
    $policy=westy_client_policy_row($p,1)['row'];
    $refused=false;
    try{
        ai_staff_scope($p,$member,static fn()=>mp_active_tenant_write($p,1,
            static fn()=>client_autonomy_supervisor_demote($p,1,'C0','Synthetic read-only class',$now)));
    }catch(DomainException $e){$refused=$e->getMessage()==='The Supervisor cannot lower read-only checks.';}
    s5_check($refused && $policy['level_c0']==='auto' && westy_client_policy_row($p,1)['row']===$policy,
        'the writer itself refuses C0 without changing a revision');

    $_SERVER['REQUEST_METHOD']='POST';$_POST=['csrf'=>'fixture'];
    $saved=client_autonomy_stop($p,1);
    $stale=false;
    try{
        mp_active_tenant_write($p,1,static fn()=>client_autonomy_store($p,$policy,$policy,['id'=>null],'Stale settings',$now));
    }catch(DomainException $e){$stale=$e->getMessage()==='These settings changed. Reload before saving.';}
    $current=westy_client_policy_row($p,1)['row'];
    s5_check($stale && (int)$current['revision']===(int)$policy['revision']+1 && $current['reason']===$saved['reason']
        && $current['stopped_at']!==null,'zero affected rows on a stale store preserve the signed-in staff change');
}

if($local){
    require __DIR__.'/ai_supervisor_sqlite_fixture.php';
    $p=s6_sqlite_fixture();
    s6_suite($p);
    // SQLite can suppress a plain INSERT without an error, allowing the zero-row insert path to run.
    tenant_scope(1,static function()use($p):void{
        $p->exec("INSERT INTO clients(id,tenant_id,suite_customer_id) VALUES(4,1,'55555555-5555-4555-8555-555555555555');
            CREATE TRIGGER s6_ignore_insert BEFORE INSERT ON client_autonomy_policies WHEN NEW.client_id=4 BEGIN SELECT RAISE(IGNORE); END");
        $_SERVER['REQUEST_METHOD']='POST';$_POST=['csrf'=>'fixture'];
        $auditCount=static fn()=>(int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='client_autonomy_stop'")->fetchColumn();
        $before=$auditCount();
        $refused=false;
        try{client_autonomy_stop($p,4);}catch(DomainException $e){$refused=$e->getMessage()==='These settings changed. Reload before saving.';}
        s5_check($refused && westy_client_policy_row($p,4)['row']===null && $auditCount()===$before,
            'a zero-row first insert cannot be reported or audited as a staff change');
    });
    echo $s5Checks." Supervisor SQLite checks passed.\n";
    exit(0);
}
$dsn='mysql:host='.$host.';port='.(getenv('MILEPOST_TEST_DB_PORT')?:3306).';charset=utf8mb4';
$user=getenv('MILEPOST_TEST_DB_USER');$pass=getenv('MILEPOST_TEST_DB_PASS')?:'';
$options=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false];
$admin=new PDO($dsn,$user,$pass,$options);
$schema=$base.'_s6_'.bin2hex(random_bytes(3));
$admin->exec('CREATE DATABASE `'.$schema.'` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci');
try{
    $p=new PDO($dsn.';dbname='.$schema,$user,$pass,$options);$p->exec("SET time_zone='+00:00'");
    s6_schema($p);
    s6_suite($p);
    echo $s5Checks." Supervisor MySQL checks passed.\n";
}finally{$admin->exec('DROP DATABASE `'.$schema.'`');}
