<?php
/** Behaviour shared by SQLite and the real MySQL migration suite. No transport leaves this process. */
declare(strict_types=1);
function s5_cases(PDO $p):void
{
    $case=tenant_scope(1,static function()use($p):string {
        $w=s5_case($p);$case=$w['id'];
        $visible=['claim'=>'An alert came in for this computer and we started looking into it.',
            'resolve'=>'Monitoring confirmed the problem cleared.','escalate'=>'This needs a technician. We passed it to the team.'];
        foreach (['claim'=>'detect','progress'=>'finding','escalate'=>'escalate','resolve'=>'verify'] as $action=>$kind) {
            $before=count(westy_case_log_rows($p,$case));
            $p->prepare('UPDATE westy_alert_workflows SET pending_payload=NULL WHERE id=?')->execute([$case]);
            westy_workflow_enqueue($p,$w,$action,'Private synthetic detail.',['job_id'=>7,'evidence_sha256'=>str_repeat('b',64)]);
            $saved=westy_case_log_case($p,$case);$payload=$saved['pending_payload'];
            westy_workflow_enqueue($p,$w,$action,'A duplicate must not replace the frozen text.');
            $rows=westy_case_log_rows($p,$case);
            s5_check(count($rows)===$before+1 && end($rows)['kind']===$kind,'M2 '.$action.' push exactly once');
            $last=end($rows);
            s5_check((bool)$last['customer_visible']===isset($visible[$action]) && $last['summary']===($visible[$action]??'Private synthetic detail.'),
                'M6 only code-owned customer wording for '.$action);
            s5_check(westy_case_log_case($p,$case)['pending_payload']===$payload,'M12 log writer preserves frozen v1 bytes');
        }
        $before=count(westy_case_log_rows($p,$case));
        $p->prepare('UPDATE westy_alert_workflows SET pending_payload=NULL WHERE id=?')->execute([$case]);
        westy_workflow_enqueue($p,$w,'status','Synthetic status');
        s5_check(count(westy_case_log_rows($p,$case))===$before,'M2 status appends nothing');
        $p->prepare('UPDATE westy_alert_workflows SET pending_payload=NULL WHERE id=?')->execute([$case]);

        $pulled=s5_case($p,2);$pid=$pulled['id'];
        // Mint through the canonical helper even in this synthetic database. A non-executable
        // message supplies the terminal output fixture; no endpoint or dispatch transport exists.
        $job=mp_job_insert($p,1,1,'message','Synthetic fixture message.');
        $p->prepare("UPDATE jobs SET status='done',output='Synthetic result',exit_code=0,finished_at='2026-11-17 11:05:00' WHERE id=?")->execute([$job]);
        $p->prepare("INSERT INTO westy_diag_probes VALUES(10,2,1,'Synthetic hypothesis','approved','2026-11-17 11:01:00',?,'Synthetic result')")->execute([$job]);
        $p->prepare('INSERT INTO automation_runs VALUES(11,?,1,2)')->execute([$job]);
        $p->prepare('INSERT INTO repair_executions VALUES(12,?,1,1)')->execute([$job]);
        $p->exec("
            INSERT INTO westy_queue_approvals VALUES(10,1,2,'probe',10,'consumed',1,'2026-11-17 11:01:00'),(11,1,2,'recipe',11,'denied',1,'2026-11-17 11:02:00');
            INSERT INTO automation_run_outcomes VALUES(11,'healed','alert_resolved','2026-11-17 11:06:00','2026-11-17 11:05:30');");
        $p->prepare('INSERT INTO westy_repair_attempts VALUES(?,1,11,?,?,2)')->execute([$pid,str_repeat('a',64),'2026-11-17 11:03:00']);
        $outputReads=0;
        if ($p instanceof S5Sqlite) {
            $p->sqliteCreateFunction('s5_job_output',static function($output)use(&$outputReads){++$outputReads;return $output;},1);
            $p->exec('CREATE TEMP VIEW jobs AS SELECT id,agent_id,payload,status,finished_at,s5_job_output(output) AS output FROM main.jobs');
        }
        s5_check(westy_case_log_sync($p,$pulled)===true,'M2 source sync succeeds');
        if ($p instanceof S5Sqlite) {
            s5_check($outputReads===1,'M11b first sync reads the new probe output once');
            $changes=$p->query('SELECT total_changes()')->fetchColumn();
            $outputReads=0;
            s5_check(westy_case_log_sync($p,$pulled)===true && $outputReads===0 && $p->query('SELECT total_changes()')->fetchColumn()===$changes,
                'M11b unchanged sync reads no job output and writes nothing');
            $p->exec('DROP VIEW temp.jobs');
        }
        $rows=westy_case_log_rows($p,$pid);
        s5_check(array_column($rows,'step_key')===['decision:probe:10','decision:repair:11','repair_attempt:11','probe:10','outcome:11'],'M2/M11b every source kind oldest first');
        s5_check($rows[0]['actor_type']==='user' && (int)$rows[0]['user_id']===1 && $rows[0]['actor_key']==='milepost-user:1'
            && $rows[1]['actor_key']==='milepost-user:1' && $rows[2]['actor_key']==='ai-staff:8west:l1_tech:1','M2 roster and named decision identities');
        s5_check($rows[2]['cause_code']==='svc_running:Spooler' && str_contains($rows[2]['milepost_ref'],'repair_execution:12'),'M2 real run and generation keys, code recipe');
        s5_check($rows[3]['evidence_sha256']===hash('sha256','Synthetic result'),'M2 hashes stored output');
        $attemptRef='alert:2;job:'.$job.';repair_execution:12';
        $outcomeRef=$attemptRef.';outcome:11';
        $outcome=$rows[4];
        s5_check($rows[2]['kind']==='action' && $rows[2]['milepost_ref']===$attemptRef
            && !array_key_exists('service',json_decode($rows[2]['evidence_ref'],true,32,JSON_THROW_ON_ERROR)),'S9 attempt has no service code');
        s5_check($outcome['kind']==='verify' && $outcome['milepost_ref']===$outcomeRef.';service:print_spooler_recovery'
            && json_decode($outcome['evidence_ref'],true,32,JSON_THROW_ON_ERROR)['service']==='print_spooler_recovery','S9 healed outcome stores its recipe code in both references');
        s5_check(westy_case_log_verify($pid,$rows) && westy_case_log_hash($rows[3]['entry_sha256'],array_replace($outcome,['milepost_ref'=>$outcomeRef]))!==$outcome['entry_sha256'],
            'S9 the healed entry hash covers the service code');
        s5_check(westy_case_log_sync($p,$pulled)===true && westy_case_log_rows($p,$pid)===$rows,'S9 replay preserves the coded outcome and its chain');
        westy_workflow_enqueue($p,$pulled,'progress','A later finding.');westy_case_log_sync($p,$pulled);westy_case_log_sync($p,$pulled);
        s5_check(count(westy_case_log_rows($p,$pid))===6,'M11b interleaved pull and push remain idempotent');
        // Standalone decisions have no deciding-user column. Queue records may also lack a person.
        $p->exec("INSERT INTO westy_diag_probes VALUES(13,2,2,'Cancelled','denied','2026-11-17 11:07:00',NULL,NULL),
            (14,2,3,'Approved','approved','2026-11-17 11:08:00',NULL,NULL)");
        $p->exec("INSERT INTO westy_queue_approvals VALUES(12,1,2,'recipe',12,'denied',NULL,'2026-11-17 11:09:00')");
        westy_case_log_sync($p,$pulled);
        $rows=array_column(westy_case_log_rows($p,$pid),null,'step_key');
        foreach (['decision:probe:13','decision:probe:14','decision:repair:12'] as $key) {
            $row=$rows[$key];
            s5_check($row['kind']==='decision' && $row['actor_type']==='system' && $row['actor_key']==='system:milepost'
                && $row['user_id']===null && str_contains($row['summary'],'without a named person'),'M2/M6 unnamed decision '.$key);
        }
        $actors=s5_case($p,14);
        $other=westy_case_log_step($p,$actors['id'],'outcome:999','verify','Synthetic verification.',
            ['recipe_rule'=>'svc_running:Spooler','evidence_ref'=>['outcome'=>999,'service'=>'print_spooler_recovery']]);
        s5_check($other['milepost_ref']==='alert:14;outcome:999'
            && !array_key_exists('service',json_decode(westy_case_log_rows($p,$actors['id'])[0]['evidence_ref'],true,32,JSON_THROW_ON_ERROR)),
            'S9 ordinary append options cannot supply a service code');
        $member=ai_staff_member($p,'l1_tech');
        $member['actor_key']='ai-staff:stale:snapshot';
        $fromScope=ai_staff_scope($p,$member,static fn()=>westy_case_log_step($p,$actors['id'],'scope','note','Recorded in scope.'));
        s5_check($fromScope['actor_key']==='ai-staff:8west:l1_tech:1','M6 current scope resolves the actual tenant roster key');
        $p->exec("INSERT INTO ai_staff_members VALUES(3,1,'dispatcher','active','system:milepost'),(4,2,'scribe','active','ai-staff:other:scribe:1')");
        s5_degraded_evidence($p,$actors);

        $before=westy_case_log_case($p,$case);
        foreach (['resolved','needs_human','human_owned'] as $index=>$state) {
            $p->prepare('UPDATE westy_alert_workflows SET remote_state=?,remote_version=?,updated_at=? WHERE id=?')->execute([$state,2+$index,'2026-11-17 10:30:00',$case]);
            westy_case_log_received($p,$w);$sealed=westy_case_log_case($p,$case);
            s5_check($sealed['log_sealed_seq']!==null && westy_case_log_verify($case,westy_case_log_rows($p,$case),(int)$sealed['log_sealed_seq'],$sealed['log_sha256']),'M8 seal '.$state);
            $count=count(westy_case_log_rows($p,$case));westy_case_log_received($p,$w);
            s5_check(count(westy_case_log_rows($p,$case))===$count,'M8 repeated receipt does not reseal or duplicate '.$state);
        }
        $handoffs=array_filter(westy_case_log_rows($p,$case),static fn(array $r):bool=>$r['kind']==='handoff');
        s5_check(count($handoffs)===1 && reset($handoffs)['occurred_at']==='2026-11-17 10:30:00','M2 handoff exactly once at the workflow update time');
        $rows=westy_case_log_rows($p,$case);s5_check(end($rows)['actor_key']==='ai-staff:8west:scribe:1','M8 active Scribe signs checkpoint note');
        $p->exec("UPDATE ai_staff_members SET status='stopped' WHERE id=1");
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='working',remote_version=5 WHERE id=?")->execute([$case]);
        westy_case_log_step($p,$case,'resume:1','note','A resumed case appends.',['system'=>true]);
        s5_check(westy_case_log_seal($p,$w)===false,'M8 working case cannot acquire a new seal');
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved',remote_version=6 WHERE id=?")->execute([$case]);
        westy_case_log_seal($p,$w);$after=westy_case_log_case($p,$case);$rows=westy_case_log_rows($p,$case);
        s5_check((int)$after['log_sealed_seq']>$count && end($rows)['actor_key']==='system:milepost','M8 resumed case advances seal with stopped Scribe fallback');
        s5_check($after['pending_payload']===$before['pending_payload'],'M12 sealing leaves v1 slot unchanged');

        $view=westy_case_log_timeline($p,1);$view['rows'][0]['summary']='<script>alert(1)</script>';$view['matches']=false;
        $html=westy_case_log_render($view);
        s5_check(!str_contains($html,'<script>') && str_contains($html,'&lt;script&gt;') && str_contains($html,'does not match'),'M14 escaped timeline and explicit mismatch');
        $doc=new DOMDocument();
        $doc->loadHTML('<!doctype html><meta charset="utf-8">'.$html,LIBXML_NOERROR|LIBXML_NOWARNING);
        $xpath=new DOMXPath($doc);
        s5_check($xpath->evaluate('string(//section/h3)')==='Work log' && $xpath->query('//section/ol/li')->length===count($view['rows'])
            && $xpath->evaluate('string(//section/p[1])')==='Seal does not match'
            && str_contains($xpath->evaluate('string(//section/p[@class="muted small"])'),$view['log_sha256'])
            && substr_count($html,$view['log_sha256'])===1,'M14 ordered timeline, card heading and full seal only in muted detail');

        $openCase=s5_case($p,23);
        $session=(int)$openCase['session_id'];
        $summary='A step retained across reset.';
        westy_case_log_step($p,$openCase['id'],'note:open','note',$summary,['system'=>true]);
        $openMessage='Not sealed yet. The log is sealed when the case ends.';
        $resetMessage='No retained seal is available for this session.';
        $html=westy_case_log_render(westy_case_log_timeline($p,$session));
        s5_check(str_contains($html,$summary) && str_contains($html,$openMessage) && !str_contains($html,$resetMessage),
            'M14 open case explains when its log will be sealed');
        tenant_query($p,'DELETE FROM westy_alert_workflows WHERE tenant_id=? AND id=?',[tenant_require(),$openCase['id']]);
        $html=westy_case_log_render(westy_case_log_timeline($p,$session));
        s5_check(str_contains($html,$summary) && str_contains($html,$resetMessage) && !str_contains($html,$openMessage),
            'M14 reset session retains its step and reports the missing checkpoint');

        // Delivery captures every frozen byte without calling the network.
        $out=tenant_query($p,'SELECT * FROM westy_case_log_outbox WHERE tenant_id=? ORDER BY id',[1])->fetchAll(PDO::FETCH_ASSOC);
        s5_check(count($out)>=3,'M10 separate checkpoint batches');
        $bodies=[];$fail=static function(string $body)use(&$bodies):array{$bodies[]=$body;return ['ok'=>false,'error'=>'transport_failed'];};
        westy_case_log_deliver($p,$fail);
        $p->exec('UPDATE westy_case_log_outbox SET next_attempt_at=NULL');westy_case_log_deliver($p,$fail);
        s5_check(count($bodies)===2 && $bodies[0]===$bodies[1] && $bodies[0]===$out[0]['payload'],'M10 exact-byte retry');
        $p->exec('UPDATE westy_case_log_outbox SET next_attempt_at=NULL');
        westy_case_log_deliver($p,static fn()=>['ok'=>false,'error'=>'log_sequence_gap','http_status'=>409]);
        $o=tenant_query($p,'SELECT * FROM westy_case_log_outbox WHERE tenant_id=? AND id=?',[1,$out[0]['id']])->fetch(PDO::FETCH_ASSOC);
        s5_check($o['state']==='pending' && (int)$o['attempts']===3,'M10 sequence gap retries');
        $p->exec('UPDATE westy_case_log_outbox SET next_attempt_at=NULL');
        $seal=null;$accepted=[];
        $accept=static function(string $body)use(&$seal,&$accepted):array { $q=json_decode($body,true);$r=s5_receipt($body,$seal);$seal=$r['log_sha256']??$seal;$accepted[]=$q['first_seq']??0;return $r; };
        while (westy_case_log_deliver($p,$accept)===true) {}
        s5_check($accepted===array_column(array_map(static fn(array $o):array=>json_decode($o['payload'],true),$out),'first_seq'),'M10 per-case ordered delivery');
        s5_check(westy_case_log_case($p,$case)['remote_version']===$after['remote_version'],'M12 v4 delivery leaves remote version unchanged');
        s5_check(westy_case_qa_enqueue($p,$after,'passed','no_recurrence')===true,'QA queues matching v1 resolve proof');
        s5_check(westy_case_qa_enqueue($p,$after,'fault_zero','changed')===false,'QA cannot loosen a recorded verdict');
        s5_check(westy_case_qa_enqueue($p,$after,'void','review_failed')===true,'QA passed can tighten to void');
        while (westy_case_log_deliver($p,static fn(string $body):array=>s5_receipt($body))===true) {}

        $large=s5_case($p,3);
        for ($i=1;$i<=45;$i++) westy_case_log_step($p,$large['id'],'large:'.$i,'note',str_repeat('✓',1000),['system'=>true]);
        $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved' WHERE id=?")->execute([$large['id']]);
        westy_case_log_seal($p,$large);
        $batches=tenant_query($p,'SELECT payload FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? ORDER BY id',[1,$large['id']])->fetchAll(PDO::FETCH_COLUMN);
        $seq=1;
        foreach ($batches as $raw) {
            $q=json_decode($raw,true);
            s5_check(strlen($raw)<=16384 && count($q['entries'])<=20 && $q['first_seq']===$seq,'M10 byte and entry limits, no gap');
            $seq+=count($q['entries']);
        }
        s5_check($seq===47,'M10 all entries plus checkpoint frozen');
        $attempted=[];
        $offline=static function(string $body)use(&$attempted):array{$attempted[]=$body;throw new RuntimeException('Synthetic dead receiver');};
        $firstRequest=strtotime(json_decode($batches[0],true)['occurred_at']);
        $clock=$firstRequest;
        for ($i=1;$i<=11;$i++) {
            s5_check(westy_case_log_deliver($p,$offline,$clock)===true,'M10 retry at scheduled backoff '.$i);
            $clock+=min(900,60*$i);
        }
        $outbox=static fn()=>tenant_query($p,'SELECT id,state,attempts,next_attempt_at,last_error,payload FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? ORDER BY id LIMIT 1',[1,$large['id']])->fetch(PDO::FETCH_ASSOC);
        $retry=$outbox();
        s5_check($retry['state']==='pending' && (int)$retry['attempts']===11 && $retry['next_attempt_at']===gmdate('Y-m-d H:i:s',$clock)
            && $attempted===array_fill(0,11,$batches[0]),'M10 eleven transport failures keep the same frozen batch pending and in order');
        westy_case_log_deliver($p,$offline,$firstRequest+23*3600);
        s5_check($outbox()['state']==='pending','M10 request exactly 23 hours old still retries');
        westy_case_log_deliver($p,$offline,$firstRequest+24*3600);
        $expired=$outbox();
        s5_check($expired['id']===$retry['id'] && $expired['state']==='refused' && $expired['last_error']==='expired'
            && $expired['payload']===$retry['payload'] && $attempted===array_fill(0,13,$batches[0]),'M10 same row expires at request age 24 hours with frozen bytes');

        // Inject an actual statement failure inside the existing caller transaction.
        $fault=s5_case($p,4);$mysql=$p->getAttribute(PDO::ATTR_DRIVER_NAME)==='mysql';
        $legacy=s5_case($p,15);
        $p->prepare('UPDATE westy_alert_workflows SET remote_version=5 WHERE tenant_id=? AND id=?')->execute([1,$legacy['id']]);
        westy_case_log_sync($p,$legacy);
        $p->prepare('UPDATE westy_alert_workflows SET remote_version=6 WHERE tenant_id=? AND id=?')->execute([1,$legacy['id']]);
        westy_case_log_sync($p,$legacy);
        $legacyRows=westy_case_log_rows($p,$legacy['id']);
        s5_check(array_column($legacyRows,'step_key')===['gap:5'] && $legacyRows[0]['occurred_at']===$legacy['created_at'],
            'M11 bound pre-log v1 case shows its observed gap once at case creation');
        $unbound=s5_case($p,16);
        $p->prepare('UPDATE westy_alert_workflows SET remote_version=5,ticket_id=NULL,ticket_url=NULL WHERE tenant_id=? AND id=?')->execute([1,$unbound['id']]);
        westy_case_log_sync($p,$unbound);
        s5_check(westy_case_log_rows($p,$unbound['id'])===[],'M11 bare version cache is not evidence of a v1 push');
        $gap=s5_case($p,13,gmdate('Y-m-d H:i:s'));
        westy_workflow_enqueue($p,$gap,'claim','First recorded update.');
        $gap=westy_workflow_deliver($p,13,'s5_v1_receipt');
        westy_workflow_enqueue($p,$gap,'progress','A recorded update.');
        $gap=westy_workflow_deliver($p,13,'s5_v1_receipt');
        $healthy=westy_case_log_rows($p,$gap['id']);
        s5_check((int)$gap['remote_version']===2 && count($healthy)===2 && str_starts_with($healthy[1]['step_key'],'event:'),
            'M11 accepted v1 update has its matching event');
        $p->exec($mysql?"CREATE TRIGGER s5_fail_insert BEFORE INSERT ON westy_case_log_entries FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic log insert failure'":
            "CREATE TRIGGER s5_fail_insert BEFORE INSERT ON westy_case_log_entries BEGIN SELECT RAISE(ABORT,'synthetic log insert failure'); END");
        foreach (['claim','progress','escalate','resolve'] as $action) {
            $p->prepare('UPDATE westy_alert_workflows SET pending_payload=NULL WHERE id=?')->execute([$fault['id']]);
            $p->beginTransaction();westy_workflow_enqueue($p,$fault,$action,'Authoritative workflow work.');$p->commit();
            s5_check(json_decode(westy_case_log_case($p,$fault['id'])['pending_payload'],true)['action']===$action,'M11 failed log insert cannot roll back '.$action);
        }
        $p->exec('DROP TRIGGER s5_fail_insert');
        // Lose just the original event INSERT. A validated receipt can still append its private note.
        $p->exec($mysql?"CREATE TRIGGER s5_fail_insert BEFORE INSERT ON westy_case_log_entries FOR EACH ROW
            BEGIN IF NEW.step_key LIKE 'event:%' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic event insert failure'; END IF; END":
            "CREATE TRIGGER s5_fail_insert BEFORE INSERT ON westy_case_log_entries WHEN NEW.step_key LIKE 'event:%'
            BEGIN SELECT RAISE(ABORT,'synthetic event insert failure'); END");
        $expected=array_column($healthy,'step_key');
        foreach ([3,4] as $version) {
            westy_workflow_enqueue($p,$gap,'progress','Discarded progress detail.');
            $receipt=null;
            $gap=westy_workflow_deliver($p,13,static function(string $raw)use(&$receipt):array{return $receipt=s5_v1_receipt($raw);});
            $expected[]='gap:'.$version;
            s5_check((int)$gap['remote_version']===$version && $gap['pending_payload']===null
                && array_column(westy_case_log_rows($p,$gap['id']),'step_key')===$expected,'M11 missing mutating event is noted as its receipt clears v1');
            // Redelivery of this receipt must leave the already-indexed version alone.
            westy_case_log_received($p,$gap,$receipt);
            s5_check(array_column(westy_case_log_rows($p,$gap['id']),'step_key')===$expected,'M11 repeated version adds no second note');
        }
        westy_workflow_enqueue($p,$gap,'status','');
        $gap=westy_workflow_deliver($p,13,'s5_v1_receipt');
        s5_check((int)$gap['remote_version']===7 && $gap['pending_payload']===null
            && array_column(westy_case_log_rows($p,$gap['id']),'step_key')===$expected,'M11 status-only version jump leaves the log untouched');
        $p->exec('DROP TRIGGER s5_fail_insert');
        // Reload by case id alone, as a later worker would. The cleared payloads are gone.
        for ($repeat=0;$repeat<2;$repeat++) s5_check(westy_case_log_sync($p,['id'=>$gap['id']])===true,'M11 recovery sync');
        $recovered=westy_case_log_rows($p,$gap['id']);
        s5_check(array_column($recovered,'step_key')===[...array_column($healthy,'step_key'),'gap:3','gap:4'],
            'M11 one note per missing mutating receipt, none for a matching event or status jump');
        foreach (array_slice($recovered,count($healthy)) as $row) {
            s5_check($row['kind']==='note' && $row['actor_key']==='system:milepost' && !(bool)$row['customer_visible']
                && $row['summary']==='A workflow update was sent before the log could record it.','M11 exact private gap note');
        }
        s5_check(westy_case_log_verify($gap['id'],$recovered) && westy_case_log_case($p,$gap['id'])===$gap,
            'M11/M12 recovered chain leaves the v1 receipt and pending slot intact');
        s5_check((int)$p->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND action='westy_repair'")->fetchColumn()===0,
            'M11 missed workflow updates create no repair audit records');
        s5_check(westy_case_log_sync($p,$fault)===true && count(westy_case_log_rows($p,$fault['id']))===1,'M11 next sync retries retained pending event');
        $p->exec('ALTER TABLE westy_diag_probes RENAME TO s5_hidden_probes');
        $p->prepare('UPDATE westy_alert_workflows SET pending_payload=NULL WHERE id=?')->execute([$fault['id']]);
        westy_workflow_enqueue($p,$fault,'progress','Sync outage must not block work.');
        s5_check(westy_case_log_case($p,$fault['id'])['pending_payload']!==null,'M11 failing sync cannot block progress');
        $p->exec('ALTER TABLE s5_hidden_probes RENAME TO westy_diag_probes');
        s5_check(westy_case_log_sync($p,$fault)===true,'M11 sync retries after evidence table recovers');

        foreach (['log_chain_mismatch','log_seal_mismatch','workflow_scope_conflict','invalid_entry'] as $i=>$code) {
            $reject=s5_case($p,5+$i);
            westy_case_log_step($p,$reject['id'],'reject:control','note','Positive source control.');
            $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved' WHERE id=?")->execute([$reject['id']]);
            s5_check(westy_case_log_seal($p,$reject)===true,'M10 refusal control '.$code);
            westy_case_log_deliver($p,static fn()=>['ok'=>false,'error'=>$code,'http_status'=>$code==='invalid_entry'?422:409]);
            $refused=tenant_query($p,'SELECT state,attempts FROM westy_case_log_outbox WHERE tenant_id=? AND case_id=? ORDER BY id LIMIT 1',[1,$reject['id']])->fetch(PDO::FETCH_ASSOC);
            s5_check($refused['state']==='refused' && (int)$refused['attempts']===1,'M10 non-gap refusal stops '.$code);
        }
        $cap=s5_case($p,9);
        for ($i=1;$i<=503;$i++) westy_case_log_step($p,$cap['id'],'cap:'.$i,'note','Bounded synthetic row.');
        $rows=westy_case_log_rows($p,$cap['id']);
        s5_check(count($rows)===501 && end($rows)['step_key']==='log:full' && westy_case_log_verify($cap['id'],$rows),'M2/H14 five hundred entries then exactly one full note');
        foreach ([
            [10,'not_healed','svc_running:Spooler',null],
            [11,'no_fresh_evidence','svc_running:Spooler',null],
            [12,'failed','svc_running:Spooler',null],
            [17,'healed','print_spooler_recovery',null], // A service code is not a recipe rule.
            [18,'healed','av_signature_age_days:Microsoft Defender Antivirus','defender_signatures'],
            [19,'healed','svc_running:WSearch','service_restart'],
        ] as [$id,$state,$rule,$service]) {
            $repair=s5_case($p,$id);$run=100+$id;
            $p->prepare('UPDATE alerts SET rule_key=? WHERE id=?')->execute([$rule,$id]);
            $job=mp_job_insert($p,1,1,'message','Synthetic outcome fixture.');
            $p->prepare('INSERT INTO automation_runs VALUES(?,?,1,?)')->execute([$run,$job,$id]);
            $p->prepare('INSERT INTO westy_repair_attempts VALUES(?,1,?,?,?,NULL)')->execute([$repair['id'],$run,str_repeat('a',64),'2026-11-17 11:00:00']);
            $p->prepare("INSERT INTO automation_run_outcomes VALUES(?,?,?,'2026-11-17 11:01:00',?)")->execute([$run,$state,
                $state==='healed'?'alert_resolved':'no_fresh_evidence',$state==='healed'?'2026-11-17 11:00:30':null]);
            s5_check(westy_case_log_sync($p,$repair)===true,'M2 terminal outcome source '.$state);
            $outcomeRows=westy_case_log_rows($p,$repair['id']);
            $outcome=$outcomeRows[1];
            $evidence=json_decode($outcome['evidence_ref'],true,32,JSON_THROW_ON_ERROR);
            $ref="alert:$id;job:$job;outcome:$run";
            if ($service===null) {
                s5_check(!array_key_exists('service',$evidence),'S9 no service in stored evidence for '.$rule.' '.$state);
            } else {
                $ref.=';service:'.$service;
                s5_check($evidence['service']===$service,'S9 stored recipe code for '.$rule);
            }
            s5_check(count($outcomeRows)===2 && $outcome['kind']===($state==='healed'?'verify':'finding') && $outcome['milepost_ref']===$ref,
                'S9 outcome reference for '.$rule.' '.$state);
            if ($state==='healed' && $service===null) {
                // Replay a stored pre-service outcome with a rule that now has a registered code.
                $p->prepare("UPDATE alerts SET rule_key='svc_running:Spooler' WHERE id=?")->execute([$id]);
                s5_check(westy_case_log_sync($p,$repair)===true && westy_case_log_rows($p,$repair['id'])===$outcomeRows
                    && westy_case_log_verify($repair['id'],$outcomeRows),'S9 replay preserves the original uncoded rows and hashes');
            }
        }
        for ($i=30;$i<37;$i++) {
            $due=s5_case($p,$i);westy_case_log_step($p,$due['id'],'tick:control','note','Synthetic cron batch.');
            $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved' WHERE id=?")->execute([$due['id']]);
            s5_check(westy_case_log_seal($p,$due)===true,'M10 cron positive batch '.$i);
        }
        $sends=0;$tickSender=static function(string $body)use(&$sends):array{$sends++;return s5_receipt($body);};
        s5_check(westy_case_log_tick($p,999,$tickSender)===5 && $sends===5,'M10 cron clamps delivery to five batches');
        s5_check(westy_case_log_tick($p,5,$tickSender)===2 && $sends===7,'M10 remaining terminal cases deliver on a later tick');
        s5_recovery_window($p);
        $w=s5_case($p,911);
        foreach(['execution_unknown','start_unacknowledged','start_failed','review_refused','gate_refused','autonomy_off','ai_hold','not_verified','stopped'] as $reason){
            $cause='escalation:'.$reason;
            mp_audit_write($p,1,null,(int)$w['agent_id'],'westy_session_closed','session=911 cause='.$cause,'',true);
            $event=westy_workflow_payload($w,'escalate','Synthetic handoff.');
            westy_case_log_event($p,$w,$event);
            westy_case_log_event($p,$w,$event);
            $rows=westy_case_log_rows($p,$w['id']);$entry=end($rows);
            s5_check($entry['cause_code']===$cause&&westy_case_log_verify($w['id'],$rows),'local escalation survives replay: '.$reason);
            $wire=array_map('westy_case_log_wire_entry',$rows);
            s5_check(end($wire)['cause_code']==='unknown'&&!str_contains(westy_case_log_json($wire),'escalation:')
                &&westy_case_log_verify($w['id'],$wire),'v4 retains its original verifiable wire representation: '.$reason);
        }
        $rows[count($rows)-1]['cause_code']='escalation:gate_refused';
        s5_check(!westy_case_log_verify($w['id'],$rows),'changing a retained local reason invalidates its evidence');
        $unknown=westy_workflow_payload($w,'escalate',WESTY_WORKFLOW_UNKNOWN_SUMMARY);
        westy_case_log_event($p,$w,$unknown);$rows=westy_case_log_rows($p,$w['id']);$entry=end($rows);
        s5_check($entry['cause_code']==='escalation:execution_unknown'&&westy_case_log_verify($w['id'],$rows),
            'an execution with an unknown result keeps its frozen case-log cause even after an unrelated closure audit');
        $cleared='The alert cleared on its own before Westy finished. No repair was made. Close the ticket if monitoring stays clear.';
        $w=s5_case($p,912);westy_workflow_enqueue($p,$w,'escalate',$cleared);
        $request=json_decode(westy_case_log_case($p,$w['id'])['pending_payload'],true,32,JSON_THROW_ON_ERROR);
        westy_case_log_event($p,$w,$request);
        $rows=westy_case_log_rows($p,$w['id']);$entry=end($rows);
        s5_check($request['action']==='escalate'&&$request['summary']===$cleared&&$request['job_id']===null
            &&$request['evidence_sha256']===null&&$entry['cause_code']==='escalation:cleared_unverified'&&(bool)$entry['customer_visible']
            &&$entry['summary']==='The alert cleared on its own before we finished. No repair was needed.'
            &&westy_case_log_verify($w['id'],$rows)&&westy_case_log_wire_cause($entry)==='unknown','a cleared alert records neutral customer text and the exact technician handoff without repair or QA proof');
        return $case;
    });
    tenant_scope(2,static function()use($p,$case):void {
        s5_check(westy_case_log_timeline($p,1)===null,'M14 cross-tenant timeline invisible');
        s5_check(westy_case_log_step($p,$case,'other:tenant','note','Must not write.')===null,'M15 cross-tenant writer no-op');
    });
}

function s5_degraded_evidence(PDO $p,array $w):void
{
    $case=$w['id'];
    $sid=(int)$w['session_id'];
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved',ticket_id=NULL,ticket_url=NULL WHERE tenant_id=1 AND id=?")->execute([$case]);
    $approval=$p->prepare("INSERT INTO westy_queue_approvals VALUES(?,1,?,'recipe',?,'denied',?,'2026-11-17 11:11:00')");
    $p->exec("INSERT INTO users VALUES(141,1,1,'tech'),(142,1,1,'tech')");
    foreach ([141,142] as $id) $approval->execute([$id,$sid,$id,$id]);
    $p->exec('UPDATE users SET tenant_id=2 WHERE tenant_id=1 AND id=141');
    $p->exec('DELETE FROM users WHERE tenant_id=1 AND id=142');
    s5_check(westy_case_log_sync($p,$w)===true,'M2/M6 foreign and deleted deciding users do not stop sync');
    $rows=array_column(westy_case_log_rows($p,$case),null,'step_key');
    foreach ([141,142] as $id) {
        $row=$rows['decision:repair:'.$id];
        s5_check($row['actor_key']==='system:milepost' && $row['user_id']===null && $row['ai_staff_id']===null
            && $row['summary']==='Repair decision recorded as denied without a named person.','M6 unresolved deciding user '.$id.' recorded without attribution');
    }

    $probe=$p->prepare("INSERT INTO westy_diag_probes VALUES(?,?,?,'Synthetic observation',NULL,NULL,?,NULL)");
    $members=[143=>3,144=>4,145=>999];
    if ($p instanceof S5Sqlite) $members[146]=2;
    foreach ($members as $id=>$member) {
        // The last SQLite probe exercises a roster whose key column cannot be read.
        if ($id===146) $p->exec('CREATE TEMP VIEW ai_staff_members AS SELECT id,tenant_id,status FROM main.ai_staff_members');
        $p->prepare('UPDATE westy_diag_sessions SET ai_staff_id=? WHERE tenant_id=1 AND id=?')->execute([$member,$sid]);
        $job=mp_job_insert($p,1,1,'message','Synthetic observation.');
        $output=$id===146 ? "\xC3\x28" : 'Synthetic probe result.';
        $p->prepare("UPDATE jobs SET status='done',output=?,finished_at='2026-11-17 11:12:00' WHERE id=?")->execute([$output,$job]);
        $probe->execute([$id,$sid,$id,$job]);
        s5_check(westy_case_log_sync($p,$w)===true,'M2 unavailable member identity does not block probe sync '.$id);
        $rows=westy_case_log_rows($p,$case);
        $row=end($rows);
        s5_check($row['step_key']==='probe:'.$id && $row['actor_key']==='system:milepost' && $row['user_id']===null && $row['ai_staff_id']===null
            && $row['evidence_sha256']===hash('sha256',$output) && ($id!==146 || $row['summary']==='[details removed]'),
            'M5/M6 probe retains its evidence and uses system for unresolved actor '.$id);
    }
    // MySQL also exercises invalid bytes at the writer, before a UTF-8 column receives them.
    $bad=westy_case_log_step($p,$case,'bad:text','note',"\xC3\x28");
    s5_check($bad!==null && $bad['actor_key']==='system:milepost' && $bad['summary']==='[details removed]','M5 invalid text produces a valid private step');
    $input='```'.str_repeat('!',5000);
    $originalLimit=ini_set('pcre.backtrack_limit','1000');
    try {
        $failed=preg_replace('/```.*?(?:```|$)/s','[omitted code block]',$input)===null && preg_last_error()===PREG_BACKTRACK_LIMIT_ERROR;
        $bad=westy_case_log_step($p,$case,'bad:regex','note',$input);
    } finally {
        ini_set('pcre.backtrack_limit',$originalLimit);
    }
    s5_check($failed && $bad!==null && $bad['actor_key']==='system:milepost' && $bad['summary']==='[details removed]',
        'M5 actual scrubber PCRE failure still writes a valid system step');
    s5_check(westy_case_log_sync($p,$w)===true && westy_case_log_seal($p,$w)===true,'M8 case with degraded evidence finishes sync and seals');
    $sealed=westy_case_log_case($p,$case);
    $rows=westy_case_log_rows($p,$case);
    s5_check(westy_case_log_verify($case,$rows,(int)$sealed['log_sealed_seq'],$sealed['log_sha256']),'M8 degraded evidence is covered by the verified checkpoint');
    if ($p instanceof S5Sqlite) {
        s5_check(end($rows)['actor_key']==='system:milepost','M8 unreadable Scribe roster uses system at the seal');
        $p->exec('DROP VIEW temp.ai_staff_members');
    }
}

function s5_recovery_window(PDO $p):void
{
    $yesterday=gmdate('Y-m-d H:i:s',time()-86400);
    $prior=gmdate('Y-m-d H:i:s',time()-2*86400);
    $old=s5_case($p,40,gmdate('Y-m-d H:i:s',time()-8*86400));
    $polled=s5_case($p,41,$prior);
    $late=s5_case($p,42,$yesterday);
    $p->prepare("UPDATE westy_alert_workflows SET remote_state='resolved',ticket_id=NULL,ticket_url=NULL WHERE tenant_id=1 AND id IN (?,?,?)")
        ->execute([$old['id'],$polled['id'],$late['id']]);
    s5_check(westy_case_log_seal($p,$polled)===true && westy_case_log_seal($p,$late)===true,'M8 recovery starts with two sealed controls');
    // Reproduce a status poll after an earlier checkpoint. Only updated_at moves on the poll.
    $p->prepare('UPDATE westy_alert_workflows SET log_sealed_at=? WHERE tenant_id=1 AND id=?')->execute([$prior,$polled['id']]);
    $p->prepare('UPDATE westy_alert_workflows SET updated_at=? WHERE tenant_id=1 AND id=?')->execute([$yesterday,$polled['id']]);
    $job=mp_job_insert($p,1,1,'message','Late evidence.');
    $p->prepare("UPDATE jobs SET status='done',finished_at=?,output='Late result.' WHERE id=?")->execute([$yesterday,$job]);
    $p->prepare("INSERT INTO westy_diag_probes VALUES(420,42,1,'Late probe',NULL,NULL,?,NULL)")->execute([$job]);
    $picked=array_column(westy_case_log_recovery_cases($p),'id');
    s5_check(!in_array($old['id'],$picked,true),'M8 recovery excludes an unsealed terminal case last changed eight days ago');
    s5_check(!in_array($polled['id'],$picked,true),'M8 a status poll that only updates the timestamp does not consume a recovery slot');
    s5_check(in_array($late['id'],$picked,true),'M8 yesterday’s case with new evidence is selected for recovery');
    westy_case_log_tick($p,0);
    $rows=westy_case_log_rows($p,$late['id']);
    $sealed=westy_case_log_case($p,$late['id']);
    s5_check(in_array('probe:420',array_column($rows,'step_key'),true) && count($rows)===(int)$sealed['log_sealed_seq']
        && westy_case_log_verify($late['id'],$rows,(int)$sealed['log_sealed_seq'],$sealed['log_sha256']),
        'M8 recovery appends the late probe and seals its chain');
}
