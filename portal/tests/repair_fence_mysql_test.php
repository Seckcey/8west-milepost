<?php
/** Exercise device admission and release against the historical session-94 fixture. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$groups = ['admission','sessions','schedules','legacy','poll','legacy_poll','review_poll','rollouts','window','window_schedules','window_rollouts','lapse'];
// The production preflight travels separately from the repository. Exercise it whenever the lab kit includes it.
$probeFile=dirname(__DIR__,2).'/ops-staging/fence_count_probe.php';
if (is_file($probeFile)) $groups[]='probe';
$group = $argv[1] ?? null;
if ($group === null) {
    // Each scenario owns a disposable database, including its legacy schema and synthetic manifest.
    foreach ($groups as $scenario) {
        $child = proc_open([PHP_BINARY, __FILE__, $scenario], [STDIN, STDOUT, STDERR], $pipes);
        if (!is_resource($child) || proc_close($child) !== 0) throw new RuntimeException("Fence fixture failed: $scenario");
    }
    exit(0);
}
if (!in_array($group, $groups, true)) exit(2);
define('WESTY_SETTLEMENT_TEST_FIXTURE', true);
$fenceFixtureDay=gmdate('Y-m-d ', time()-2*86400);
require __DIR__.'/westy_intake_fence_mysql_test.php';
require_once $root.'/lib/repair_settlement.php';
require_once $root.'/lib/repair_reconciliation.php';
require_once $root.'/lib/manual_admin_commands.php';
require_once __DIR__.'/repair_fence_fixture.php';
$p->exec('CREATE TABLE agent_metrics_latest(agent_id INT PRIMARY KEY,uptime_secs BIGINT,sampled_at DATETIME)');
$p->exec("ALTER TABLE users ADD suite_subject VARCHAR(64) NULL");
$p->exec("UPDATE users SET suite_subject='fence-staff' WHERE tenant_id=1 AND id=1");
$GLOBALS['CONFIG']['repair_execution']['scope']='all';
$GLOBALS['CONFIG']['westy_workflow']['agent_ids'][]=13;
$GLOBALS['CONFIG']['westy_workflow']['customer_ids'][]=$owner;
$GLOBALS['CONFIG']['ai']['rate_limit']=1000000;
$p->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\",\"action_patch_install\"]',agent_version='1.26.24',
    last_seen_at=UTC_TIMESTAMP(),presence='online' WHERE tenant_id=1 AND id IN (3,13)");
fence_seed_closeout($p,$root,$customer,$group==='lapse'?7*86400+60:86400);

function fence_transaction(PDO $pdo, callable $test): mixed
{
    $pdo->beginTransaction();
    try { return $test(); }
    finally { $pdo->rollBack(); }
}

check(denied(static fn()=>repair_execution_expired_hold($p,13)), 'a locking hold read requires a transaction');
$deadline=gmdate('Y-m-d H:i:s',strtotime($day.'19:14:00 UTC')+7*86400);
$expected = ['job_id'=>30964,'since'=>$day.'19:14:00','releases_at'=>$deadline,'receipt'=>true,'restart_releases'=>true];
check(fence_transaction($p, static fn()=>repair_execution_expired_hold($p,13)) === $expected,
    'the oldest delivered unknown carries its finish time and closed receipt');
check(repair_execution_expired_hold($p,13,null,null,false) === $expected && !$p->inTransaction(),
    'the display read agrees and releases its snapshot');
check(repair_execution_expired_hold($p,13,94,null,false) === null
    && repair_execution_expired_hold($p,13,95,null,false) === $expected, 'only its own case skips the receipt');
check(repair_execution_expired_hold($p,13,null,30964,false) === null, 'claim may exclude its own job');

if ($group === 'admission') {
    fence_queue_policy($p);
    fence_transaction($p,static function () use ($p,$queue): void {
        $p->exec("UPDATE westy_diag_sessions SET status='active',closed_at=NULL WHERE id=94");
        $p->exec("UPDATE westy_alert_queue_items SET status='active',finished_at=NULL WHERE id=114");
        intake_sql($p,"UPDATE westy_alert_queues SET status='running',active_tenant=1,active_item_id=114 WHERE id=?",[$queue]);
        $review=['decision'=>'ordinary','reason'=>'Synthetic reviewed install','review_available'=>true,'review_sha256'=>hash('sha256','94')];
        intake_sql($p,'UPDATE endpoint_shell_actions SET request_key=?,terminal_json=? WHERE job_id=30964',
            [substr(hash('sha256','staff-probe:117'),0,32),fence_native_meta($review)]);
        check(westy_adaptive_unknown_continuation($p,westy_queue_item_for_session($p,94)),
            'session 94 can continue its own unknown install while its queue item is active');
    });
    $notice = repair_execution_hold_notice($p,13);
    check($notice === ['text'=>REPAIR_EXECUTION_HELD_TEXT,'job_id'=>30964,'since'=>$day.'19:14:00','releases_at'=>$deadline,
        'path'=>'Automatic and scheduled work is paused on this computer. To release it, restart the computer. Milepost confirms the restart and releases it within a few minutes. You can still run a command yourself. A read-only check also releases by itself 24 hours after expiry.'],
        'closed Westy case shows restart and read-only deadline');
    $legacy=repair_execution_hold_notice($p,3);
    check($legacy['releases_at']===gmdate('Y-m-d H:i:s',strtotime($legacy['since'].' UTC')+7*86400)
        && $legacy['path'] === 'Automatic and scheduled work is paused on this computer. An administrator can review this older command under Old commands. Otherwise the hold ends by itself on '
            .$legacy['releases_at'].'. You can still run a command yourself.', 'the older delivery displays its actual seven-day deadline');
    fence_transaction($p,static function () use ($p,$deadline): void {
        $p->exec("UPDATE westy_diag_sessions SET closed_at=NULL,status='active' WHERE id=94");
        $open=repair_execution_hold_notice($p,13);
        check($open['releases_at']===$deadline && $open['path'] === 'Automatic and scheduled work is paused on this computer until its open Westy case is finished or handed off.',
            'an open case has its own release instructions');
        $p->exec("UPDATE repair_executions SET session_id=NULL,owner_kind='operator' WHERE job_id=30964");
        check(!str_contains(repair_execution_hold_notice($p,13)['path'],'24 hours'),'an operator receipt has no read-only deadline');
    });
    fence_transaction($p,static function () use ($p): void {
        $p->exec('UPDATE jobs SET picked_at=NULL WHERE id=30964');
        check(repair_execution_expired_hold($p,13)['job_id'] === 30964,'a delivery receipt holds even without pickup');
        $p->exec('UPDATE repair_executions SET delivered_at=NULL WHERE job_id=30964');
        check(repair_execution_expired_hold($p,13) === null,'an undelivered expiry does not hold');
    });
    fence_transaction($p,static function () use ($p,$day): void {
        repair_test_seed_unknown_job($p,43010,13,'Synthetic console observation');
        intake_sql($p,"UPDATE jobs SET job_type='cmd',picked_at=?,finished_at=? WHERE id=43010",[$day.'19:00:00',$day.'19:01:00']);
        check(repair_execution_expired_hold($p,13,94)['job_id']===43010,'the oldest holding command can be an unreceipted cmd from outside the case');
        check(repair_execution_expired_hold($p,13,null,43010)['job_id']===30964,'excluding one command still finds the next holding delivery');
    });
    fence_transaction($p,static function () use ($p): void {
        $p->exec("UPDATE endpoint_shell_actions SET state='cancelled' WHERE job_id=30964");
        $p->exec("INSERT INTO desktop_interactive_events(tenant_id,client_id,agent_id,session_id,action_id,event,details_json,created_at)
            SELECT tenant_id,client_id,agent_id,session_id,action_id,'terminal_start_unacknowledged',
            JSON_OBJECT('outcome','not started','state','cancelled','job_id',job_id,'generation',CAST(execution_generation AS CHAR)),UTC_TIMESTAMP()
            FROM endpoint_shell_actions WHERE job_id=30964");
        check(repair_execution_not_started($p,13,30964) && repair_execution_hold_notice($p,13) === null,
            'a bound zero-frame receipt releases a picked-up command');
    });
    fence_transaction($p,static function () use ($p): void {
        $p->exec('UPDATE agents SET tenant_id=2 WHERE id=13');
        $p->exec('UPDATE repair_executions SET tenant_id=2 WHERE agent_id=13');
        check(repair_execution_hold_notice($p,13) === null && repair_execution_expired_hold($p,1) === null,
            'even a direct lookup cannot expose a foreign device or its holding job');
    });
    fence_transaction($p,static function () use ($p): void {
        intake_sql($p,"INSERT INTO westy_diag_sessions(tenant_id,agent_id,user_id,status) VALUES(1,13,1,'active')");
        $sid=(int)$p->lastInsertId();
        $actor=['tenant_id'=>1,'client_id'=>6,'subject'=>'fence-staff'];
        repair_execution_staff_session_idle($p,13,$sid);
        manual_admin_command_assert_idle($p,13,1);
        repair_execution_assert_idle($p,13,false,null,null,$actor);
        fence_guard($p,6,'deny');
        try { repair_execution_staff_session_idle($p,13,$sid); $staff=null; }
        catch (RepairExecutionStaffRefused $e) { $staff=$e->getMessage(); }
        try { manual_admin_command_assert_idle($p,13,1); $manual=null; }
        catch (MpManualCommandRefused $e) { $manual=$e->reason; }
        try { repair_execution_assert_idle($p,13,false,null,null,$actor); $customer=null; }
        catch (RuntimeException $e) { $customer=$e->getMessage(); }
        check($staff === 'Execution guard Deny requires reconciliation' && $manual === 'execution_unresolved'
            && $customer === 'Device execution requires reconciliation','attended staff, manual admin and customer retain their Deny reasons');
        fence_guard($p,6,'allow');
        $jid=mp_job_insert($p,13,1,'powershell','Synthetic attended check',['execution'=>['kind'=>'operator','subject_id'=>1]]);
        foreach (['queued','running','done'] as $state) {
            intake_sql($p,'UPDATE jobs SET status=?,exit_code=? WHERE id=?',[$state,$state==='done'?0:null,$jid]);
            $candidates=array_map('intval',array_column(repair_settlement_candidates($p),'job_id'));
            check(in_array(30964,$candidates,true) === ($state==='done'),"attended job $state has the expected effect on settlement");
        }
    });
    // New alerts can start a queue even though the historical alert already has its own workflow.
    foreach ([13,3] as $aid) {
        intake_sql($p,"INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message,compare_op,threshold)
            VALUES(?,?,'cpu','cpu','','critical','open',UTC_TIMESTAMP(),'Synthetic observation','gt',85)",[5000+$aid,$aid]);
    }
    fence_each_release($p,static function (int $aid,bool $free) use ($p): void {
        $alert=5000+$aid;
        fence_transaction($p,static function () use ($p,$aid,$alert,$free): void {
            $context=westy_queue_alert($p,$alert);
            $w=['agent_id'=>$aid,'alert_id'=>$alert,'customer_id'=>$context['alert']['suite_customer_id'],'tenant_slug'=>'8west'];
            $h=['session'=>['user_id'=>1],'client_id'=>(int)$context['agent']['client_id'],'rule_key'=>'cpu','rule_sha256'=>westy_queue_rule_hash($context)];
            try { $ready=westy_continuation_ready($p,$w,$h); $reason=null; }
            catch (RuntimeException $e) { $ready=null; $reason=$e->getMessage(); }
            check($free ? isset($ready['context']) : $reason==='continuation_device_busy',"continuation admission on $aid: ".($reason??'ready'));
            $q=westy_queue_start($p,1,[$alert],westy_workflow_uuid());
            $sessions=(int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn();
            westy_queue_tick_scoped($p);
            $i=queue_item($q);
            check($free ? ($i['status']==='active' && (int)$i['session_id']>0)
                : ($i['status']==='deferred' && $i['reason']==='device_busy' && $i['session_id']===null
                && (int)$p->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn()===$sessions),
                "queue dispatch on $aid: ".$i['reason']);
        });
        fence_transaction($p,static function () use ($p,$aid,$alert,$free): void {
            $q=westy_queue_start($p,1,[$alert],westy_workflow_uuid());
            $i=queue_item($q);
            intake_sql($p,"UPDATE westy_alert_queue_items SET status='deferred',reason='device_busy',finished_at=UTC_TIMESTAMP() WHERE id=?",[$i['id']]);
            intake_sql($p,"UPDATE westy_alert_queues SET status='completed',reason='complete',active_tenant=NULL WHERE id=?",[$q['id']]);
            intake_sql($p,'INSERT INTO westy_automatic_queue_origins(tenant_id,queue_id,policy_revision,created_at)
                VALUES(1,?,1,UTC_TIMESTAMP())',[$q['id']]);
            check(westy_automatic_queue_predecessor($p,westy_queue_alert($p,$alert),1) === ($free?(int)$i['id']:false),
                "automatic predecessor observes release on $aid");
        });
        fence_transaction($p,static fn()=>fence_adaptive_case($p,$aid,$alert,$free));
    });
}

if ($group === 'window') {
    foreach ([1,30,0,-1,31,'7',null] as $value) {
        $GLOBALS['CONFIG']['repair_execution']['hold_days']=$value;
        check(repair_execution_hold_days()===(in_array($value,[1,30],true)?$value:7),'only integers from 1 through 30 configure the deadline');
    }
    unset($GLOBALS['CONFIG']['repair_execution']['hold_days']);
    check(repair_execution_hold_days()===7,'a missing setting defaults to seven days');
    $GLOBALS['CONFIG']['repair_execution']['hold_days']=1;
    check(repair_execution_hold_notice($p,13)===null,'a one-day policy lets the two-day delivery lapse');
    $GLOBALS['CONFIG']['repair_execution']['hold_days']=30;
    check(repair_execution_hold_notice($p,13)['releases_at']===gmdate('Y-m-d H:i:s',strtotime($day.'19:14:00 UTC')+30*86400),'a thirty-day policy sets the actual deadline');
    unset($GLOBALS['CONFIG']['repair_execution']['hold_days']);
    fence_queue_policy($p);
    intake_sql($p,"INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message,compare_op,threshold)
        VALUES(9501,1,'cpu','cpu','','critical','open',UTC_TIMESTAMP(),'Synthetic window boundary','gt',85)");
    foreach ([true,false] as $receipt) foreach ([1,-1] as $minute) {
        fence_transaction($p,static function () use ($p,$customer,$receipt,$minute): void {
            $body='Synthetic window delivery';
            repair_test_seed_unknown_job($p,43040,1,$body,9*86400);
            if ($receipt) intake_sql($p,"INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_kind,owner_token,script_sha256,expires_at,delivered_at)
                VALUES(1,1,1,?,43040,'operator','boundary',?,UTC_TIMESTAMP()-INTERVAL 8 DAY,UTC_TIMESTAMP()-INTERVAL 9 DAY)",[$customer,hash('sha256',$body)]);
            fence_window_expiry($p,43040,$minute);
            $held=$minute===1;
            $before=fence_counts($p,1);
            $q=westy_queue_start($p,1,[9501],westy_workflow_uuid());westy_queue_tick_scoped($p);$item=queue_item($q);
            check($held ? ($item['status']==='deferred' && $item['reason']==='device_busy' && $item['session_id']===null)
                : ($item['status']==='active' && $item['session_id']!==null),'a new case observes the expiry boundary with or without a receipt');
            check((repair_execution_hold_notice($p,1)!==null)===$held && repair_execution_schedule_busy($p,1)===$held
                && fence_counts($p,1)===$before,'the banner and scheduled admission use the same window without changing the delivery');
        });
    }
    fence_transaction($p,static function () use ($p): void {
        $p->exec("UPDATE jobs SET finished_at=NULL,picked_at=UTC_TIMESTAMP()-INTERVAL 10 DAY WHERE id IN (30964,41001)");
        $p->exec("UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE job_id=30964");
        $hold=repair_execution_expired_hold($p,13);
        check($hold['since']===$p->query('SELECT delivered_at FROM repair_executions WHERE job_id=30964')->fetchColumn()
            && repair_execution_expired_hold($p,3)===null,'a missing finish uses receipt delivery before pickup, or pickup alone');
        $p->exec('UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=41001');
        check(repair_execution_expired_hold($p,3)['since']===$p->query('SELECT picked_at FROM jobs WHERE id=41001')->fetchColumn(),
            'a recent pickup supplies the exact banner time when neither finish nor receipt exists');
        $p->exec("UPDATE jobs SET status='running' WHERE id=30964");
        check(repair_execution_expired_hold($p,13)===null,'an in-flight job has no expiry hold');
        $p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE id=30964");
        $p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP()-INTERVAL 10 DAY WHERE job_id=30964');
        check(repair_execution_expired_hold($p,13)['since']===$p->query('SELECT finished_at FROM jobs WHERE id=30964')->fetchColumn(),
            'a recent finish takes precedence over an old delivery and pickup');
        fence_window_expiry($p,30964,-1);
        fence_guard($p,6,'deny');
        try { repair_execution_staff_assert_idle($p,13,1); $reason=null; }
        catch (RepairExecutionStaffRefused $e) { $reason=$e->getMessage(); }
        check(repair_execution_hold_notice($p,13)===null && $reason==='Execution guard Deny requires reconciliation',
            'the saved Deny keeps its original refusal after lapse');
    });
}

if ($group === 'sessions') {
    fence_queue_policy($p);
    $GLOBALS['CONFIG']['westy_repairs']['enabled']=true;
    // These scenarios exercise polling receipts. The historical native install keeps its original route.
    $p->exec("UPDATE agents SET agent_version='1.24.0' WHERE id IN (3,13)");
    $p->exec("UPDATE policy_assignments SET scope_type='global',scope_id=NULL WHERE id=1");
    fence_each_release($p,static function (int $aid,bool $free) use ($p): void {
        $GLOBALS['remote']='working';
        $alert=6000+$aid+($free?100:0);
        intake_sql($p,"INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
            VALUES(?,?,'svc_running:Spooler','svc_running','Spooler','critical','open',UTC_TIMESTAMP(),'Synthetic spooler alert')",[$alert,$aid]);
        $context=westy_queue_alert($p,$alert);
        $sid=westy_diag_session_create($p,1,1,$aid,'Synthetic case already in progress','auto');
        $wid=westy_workflow_uuid();
        intake_sql($p,'UPDATE westy_diag_sessions SET workflow_key=? WHERE id=?',[$wid,$sid]);
        intake_sql($p,"INSERT INTO westy_alert_workflows(id,tenant_id,agent_id,session_id,alert_id,tenant_slug,customer_id,remote_state,ticket_id,remote_version)
            VALUES(?,1,?,?,?,'8west',?,'working',10,1)",[$wid,$aid,$sid,$alert,$context['alert']['suite_customer_id']]);
        $qid=westy_workflow_uuid();
        intake_sql($p,"INSERT INTO westy_alert_queues(id,tenant_id,user_id,request_key,selection_sha256,active_tenant)
            VALUES(?,1,1,?,?,1)",[$qid,westy_workflow_uuid(),hash('sha256',(string)$alert)]);
        intake_sql($p,"INSERT INTO westy_alert_queue_items(tenant_id,queue_id,position,alert_id,agent_id,client_id,customer_id,rule_key,
            device_name,alert_message,status,session_id,started_at) VALUES(1,?,1,?,?,?,?,?,'Test computer','Synthetic alert','active',?,UTC_TIMESTAMP())",
            [$qid,$alert,$aid,$context['agent']['client_id'],$context['alert']['suite_customer_id'],$context['alert']['rule_key'],$sid]);
        $iid=(int)$p->lastInsertId();
        intake_sql($p,'UPDATE westy_alert_queues SET active_item_id=? WHERE id=?',[$iid,$qid]);

        fence_transaction($p,static function () use ($p,$aid,$sid,$free): void {
            $script=westy_workflow_checks()['storage'];
            $probe=westy_diag_probe_add($p,$sid,1,'Synthetic check','Test polling receipt',$script,'read_only','auto');
            $opts=['execution'=>['kind'=>'westy','subject_id'=>(int)$probe['id'],'session_id'=>$sid,'probe_id'=>(int)$probe['id']]];
            $mint=static fn()=>mp_job_insert($p,$aid,1,'powershell',$script,$opts);
            if (!$free) {
                try { $mint(); $reason=null; } catch (RepairExecutionStaffRefused $e) { $reason=$e->getMessage(); }
                check($reason === REPAIR_EXECUTION_HELD_TEXT,'an unattended mint refuses at the device fence');
            }
            // Seed a genuine previously queued job. Bring the older UNKNOWN into view only after its reservation.
            $prior=$aid===13?30964:41001;
            if (!$free) intake_sql($p,"UPDATE jobs SET status='done',exit_code=0 WHERE id=?",[$prior]);
            $jid=$mint();
            if (!$free) intake_sql($p,"UPDATE jobs SET status='expired',exit_code=NULL WHERE id=?",[$prior]);
            check(repair_execution_claim($p,$jid,$aid) === $free,"claim rechecks the fence on $aid");
            $r=intake_sql($p,'SELECT refused_at,delivered_at FROM repair_executions WHERE tenant_id=1 AND agent_id=? AND job_id=?',[$aid,$jid])->fetch();
            check(($r['delivered_at']!==null)===$free && ($r['refused_at']!==null)===!$free,'delivery records the actual refusal or claim');
        });

        intake_sql($p,'UPDATE automations SET scope_id=? WHERE id=1',[$aid]);
        approve('automation',1);
        $script=script_get(1);
        $fp=fence_transaction($p,static fn()=>mp_locked_fingerprint('automation',mp_lock_row($p,'automations',1),$script));
        $card=westy_queue_propose($p,westy_queue_item_for_session($p,$sid),'recipe',1,$script['body'],'Synthetic reviewed recipe',$fp);
        intake_sql($p,"UPDATE westy_queue_approvals SET status='approved',decided_by=1,decided_at=UTC_TIMESTAMP() WHERE id=?",[$card['id']]);
        westy_diag_session_set_open($p,1,$sid,'active');
        $runs=(int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn();
        $result=automation_dispatch_candidate(1,['id'=>$alert],$sid);
        check($free ? (!empty($result['ok']) && $result['reason']==='fired' && (int)$result['job_id']>0)
            : (empty($result['ok']) && $result['reason']==='safety_blocked'),"session automation on $aid: ".$result['reason']);
        check((int)$p->query('SELECT COUNT(*) FROM automation_runs')->fetchColumn() === $runs+(int)$free,'only an admitted automation reserves a run');
        if (!$free) {
            $GLOBALS['queue_provider_reply']=['ok'=>true,'data'=>['hypothesis'=>'Synthetic observation','explanation'=>'Read the device',
                'probe_script'=>westy_workflow_checks()['storage'],'done'=>false,'report'=>null]];
            $message=diag_advance($p,1,1,westy_diag_session_get($p,1,$sid),diag_load_agent($p,1,$aid),null);
            check(str_contains((string)$message,'refused the probe') && westy_diag_session_get($p,1,$sid)['status']==='error',
                'an unattended mint refusal closes the diagnostic session');
            for ($tick=0;$tick<4 && westy_queue_item_for_session($p,$sid)['status']==='active';++$tick) westy_queue_tick($p);
            check(westy_queue_item_for_session($p,$sid)['status']==='needs_human'
                && westy_workflow_for_session($p,$sid)['remote_state']==='needs_human','the refused case hands off through its original ticket contract');
        } else {
            queue_finish_job((int)$result['job_id']);
            westy_diag_session_close($p,1,$sid,'done','Synthetic result');
        }
        intake_sql($p,"UPDATE westy_alert_queues SET status='completed',active_item_id=NULL,active_tenant=NULL WHERE id=?",[$qid]);
    });
}

if ($group==='review_poll') {
    // An unreceipted command is claimable only outside coordination. The
    // authenticated child needs the same synthetic pilot scope as its parent.
    require_once $root.'/lib/execution_review.php';
    mp_test_execute_sql_file($p,mp_test_migration('2026-07-29_phase6a_script_signal.sql'));
    $p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
    $p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');
    $p->exec('ALTER TABLE jobs ADD script_run_id INT UNSIGNED NULL');
    $p->exec("CREATE TABLE script_runs(id INT PRIMARY KEY,tenant_id INT,script_name VARCHAR(160),creator_snapshot_json JSON,
        created_at DATETIME,closed_at DATETIME,cancel_requested_at DATETIME,expires_at DATETIME,paused_at DATETIME,
        phase VARCHAR(24) DEFAULT 'all',pilot_agent_id INT)");
    $p->exec('CREATE TABLE script_run_targets(run_id INT,tenant_id INT,agent_id INT,client_id_snapshot INT,state VARCHAR(24),
        reason_code VARCHAR(64),job_id INT,sent_at DATETIME,PRIMARY KEY(run_id,agent_id))');
    $GLOBALS['CONFIG']['repair_execution']['scope']='internal_pilot';
    file_put_contents($root.'/config/config.php','<?php return '.var_export($GLOBALS['CONFIG'],true).';');
    $token=bin2hex(random_bytes(32));
    intake_sql($p,"UPDATE agents SET auth_token_hash=?,capabilities_json=JSON_ARRAY('powershell_jobs'),last_seen_at=UTC_TIMESTAMP()
        WHERE tenant_id=1 AND id=1",[hash('sha256',$token)]);
    check(!repair_execution_required($p,1),'legacy polling device outside pilot');
    $review=static function()use($p):array{
        $view=execution_review_snapshot($p,1);
        return execution_review_selection($view,array_column($view['items'],'token'));
    };
    foreach ([52001,52002] as $id) {
        repair_test_seed_unknown_job($p,$id,1,'Synthetic polling command');
        intake_sql($p,"UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL,created_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE id=?",[$id]);
        $selection=$review();
        if ($id===52001) {
            check((int)(fence_agent_poll($root,$token)['id']??0)===$id,'poll claims first');
            check(array_values(execution_review_apply($p,1,1,$selection))===['picked']
                && $p->query("SELECT status FROM jobs WHERE id=52001")->fetchColumn()==='running','cancel cannot take back a claim');
            queue_finish_job($id);
        } else {
            check(array_values(execution_review_apply($p,1,1,$selection))===['cancelled']
                && fence_agent_poll($root,$token)===null,'cancel first leaves no polling delivery');
        }
    }
    repair_test_seed_unknown_job($p,52003,1,'Synthetic late delivery');
    $p->exec('INSERT INTO agent_metrics_latest VALUES(1,30,UTC_TIMESTAMP())');
    check(array_values(execution_review_apply($p,1,1,$review()))===['closed'] && execution_closed_by_admin($p,1,52003),
        'restart closes only the unknown delivery');
    $env=base64_encode(json_encode(['method'=>'POST','auth'=>$token],JSON_THROW_ON_ERROR));
    $child=proc_open([PHP_BINARY,'-d','auto_prepend_file='.__DIR__.'/westy_s1_fixture.php',
        __DIR__.'/run_page.php',$root.'/public/api/jobs.php',$env],
        [0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    fwrite($pipes[0],json_encode(['job_id'=>52003,'status'=>'done','exit_code'=>0,'output'=>'Synthetic late result']));
    fclose($pipes[0]);
    $late=json_decode(fence_cron_result([$child,$pipes]),true,flags:JSON_THROW_ON_ERROR);
    check(($late['ok']??false) && $p->query("SELECT 1 FROM jobs WHERE id=52003 AND status='done' AND exit_code=0")->fetchColumn()
        && !execution_closed_by_admin($p,1,52003),'only the actual late result supplies completion and exit code');
}

if (in_array($group,['schedules','legacy','poll','legacy_poll','window_schedules'],true)) {
    $p->exec('ALTER TABLE script_schedules RENAME COLUMN schedule_type TO recurrence,
        RENAME COLUMN time_of_day TO at_time, RENAME COLUMN days_of_week TO dow');
    mp_test_execute_sql_file($p,mp_test_migration('2026-07-29_phase6a_script_signal.sql'));
    $p->exec("INSERT INTO scripts(id,tenant_id,name,description,language,platform,body,risk_level)
        VALUES(2,1,'Fixture observation','Scheduled fixture','powershell','powershell','Write-Output 1','low')");
    approve('script',2);
    $p->exec("UPDATE script_schedules SET script_id=2,scope_type='device',scope_id=3 WHERE id=1");
    $dispatch=static fn():string=>fence_cron_result(fence_cron_start($root,'script_dispatch'));
    $links=static fn(int $aid):int=>(int)intake_sql($p,'SELECT COUNT(*) FROM script_dispatch_links WHERE agent_id=?',[$aid])->fetchColumn();
    $due=static fn(int $schedule):bool=>intake_sql($p,'SELECT last_run_at FROM script_schedules WHERE id=?',[$schedule])->fetchColumn()===null;
}

if ($group === 'poll' || $group === 'legacy_poll') {
    // The shared repair fixture calls tenant 1 "test". The real agent endpoint requires the 8west house row.
    $p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
    check(tenant_mode($p)==='pool', 'the authenticated poll fixture has a valid pool tenant registry');
    $coordinated = $group === 'poll';
    if (!$coordinated) {
        // Device 1 has no queue item or receipt. The manifest pilot is device 3.
        $GLOBALS['CONFIG']['repair_execution']['scope'] = 'internal_pilot';
    }
    check(repair_execution_required($p,1) === $coordinated, 'poll exercises the intended coordination mode');
    $p->exec('UPDATE script_schedules SET scope_id=1 WHERE id=1');
    approve('schedule',1);
    $p->exec("INSERT INTO automations VALUES(2,1,'Fixture poll observation',2,1,'device',1,'cpu','any',0,0)");
    approve('automation',2);
    $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
        VALUES(44001,1,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic polling alert')");
    $automate = static fn(): array => automation_dispatch_candidate(2,['id'=>44001]);
    $p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');
    $token = bin2hex(random_bytes(32));
    intake_sql($p,"UPDATE agents SET auth_token_hash=?,capabilities_json=JSON_ARRAY('powershell_jobs','winget_scan')
        WHERE tenant_id=1 AND id=1",[hash('sha256',$token)]);
    $job = static fn(int $id): array => intake_sql($p,'SELECT * FROM jobs WHERE id=? AND agent_id=1',[$id])->fetch();
    $receipt = static fn(int $id): array => intake_sql($p,'SELECT * FROM repair_executions WHERE tenant_id=1 AND agent_id=1 AND job_id=?',[$id])->fetch();
    $sources = $coordinated ? ['schedule','automation'] : ['schedule','automation','schedule_without_links'];
    foreach ($sources as $index => $source) {
        $isSchedule = $source !== 'automation';
        $oldType = $isSchedule ? 'powershell' : 'cmd';
        $old = 45000 + 100 * $index;
        repair_test_seed_unknown_job($p,$old,1,'Synthetic earlier delivery',16*60);
        intake_sql($p,"UPDATE jobs SET job_type=?,status='running',finished_at=NULL WHERE id=? AND agent_id=1",[$oldType,$old]);
        check(repair_execution_hold_notice($p,1) === null,'a running label alone does not establish the hold');
        if ($isSchedule) {
            $p->exec("UPDATE agents SET presence='offline',last_seen_at=UTC_TIMESTAMP()-INTERVAL 16 MINUTE WHERE tenant_id=1 AND id=1");
            $p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE id=1');
            if ($source === 'schedule_without_links') $p->exec('RENAME TABLE script_dispatch_links TO fence_fixture_hidden_links');
            check(str_contains($dispatch(),'fired=1'),'the due schedule mints while the earlier pickup still says running');
            $id = (int)$p->query("SELECT id FROM jobs WHERE agent_id=1 AND status='queued'")->fetchColumn();
            if ($coordinated) {
                $stale = $id;
                intake_sql($p, 'UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND
                    WHERE tenant_id=1 AND agent_id=1 AND job_id=?', [$stale]);
                $p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE tenant_id=1 AND id=1');
                $summary = $dispatch();
                $waiting = intake_sql($p,"SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
                    WHERE a.tenant_id=? AND a.id=? AND j.status='queued' AND j.picked_at IS NULL",[1,1])->fetchAll(PDO::FETCH_COLUMN);
                check(str_contains($summary,'fired=1') && str_contains($summary,'expired_unpicked=1')
                    && $job($stale)['status']==='expired' && $receipt($stale)['delivered_at']===null
                    && count($waiting)===1 && $waiting[0]>$stale, 'one fresh job replaces the unpicked lease before the authenticated poll');
                $id = (int)$waiting[0];
            }
            if ($source === 'schedule_without_links') {
                $p->exec('RENAME TABLE fence_fixture_hidden_links TO script_dispatch_links');
                check((bool)intake_sql($p,"SELECT 1 FROM audit_log WHERE tenant_id=1 AND agent_id=1 AND action='unattended_script_queued' AND detail=?",['job='.$id.' schedule=1'])->fetchColumn(),
                    'a schedule minted before dispatch links were installed retains its origin across installation');
            }
            $p->exec("UPDATE agents SET presence='online',last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND id=1");
        } else {
            if ($coordinated) {
                check($automate()['reason']==='safety_blocked','coordinated sessionless admission still refuses the in-flight predecessor');
                // Obtain a genuine lease, then expose an overdue delivery to the polling connection.
                queue_finish_job($old);
            }
            $run = $automate();
            check(!empty($run['ok']) && $run['reason']==='fired','the real dispatcher reserved the sessionless automation');
            $id = (int)$run['job_id'];
            if (!$coordinated) {
                check((bool)intake_sql($p,"SELECT 1 FROM audit_log WHERE tenant_id=1 AND agent_id=1 AND action='unattended_script_queued' AND detail=?",['job='.$id.' automation=2'])->fetchColumn(),
                    'the sessionless job keeps a tenant-bound origin independent of automation-run retention');
            }
            if ($coordinated) {
                intake_sql($p,"UPDATE jobs SET status='running',exit_code=NULL,finished_at=NULL,output=NULL WHERE id=? AND agent_id=1",[$old]);
            }
        }
        $before = $job($id);
        $lease = $coordinated ? $receipt($id) : null;
        check($before['status']==='queued' && $before['picked_at']===null && $job($old)['status']==='running'
            && (!$coordinated || ($lease['owner_kind']===$source && $lease['session_id']===null && $lease['delivered_at']===null)),
            'the queued job precedes the poll timeout and has its original authority');
        check(fence_agent_poll($root,$token) === null && $job($old)['status']==='expired' && $job($old)['finished_at']!==null
            && repair_execution_hold_notice($p,1)['job_id']===$old && $job($id)===$before
            && (!$coordinated || $receipt($id)===$lease), 'the timeout poll returns no payload and preserves the unsent job and lease');
        if (!$coordinated && $source==='schedule') {
            $manual = mp_job_insert($p,1,1,'powershell',$before['payload']);
            mp_audit_write($p,2,null,1,'unattended_script_queued','job='.$manual,'',true);
            check((int)(fence_agent_poll($root,$token)['id'] ?? 0)===$manual && $job($id)===$before,
                'identical script bytes and a different tenant’s origin record cannot defer a technician’s command');
            queue_finish_job($manual);
        }
        if (!$coordinated && $source==='automation') {
            fence_transaction($p,static function () use ($p,$id): void {
                intake_sql($p,'DELETE FROM automation_runs WHERE agent_id=1 AND job_id=?',[$id]);
                check(repair_execution_legacy_background_job($p,1,$id),'cascading away the run cannot remove the queued job’s origin');
            });
            fence_transaction($p,static function () use ($p,$id): void {
                intake_sql($p,"DELETE FROM audit_log WHERE tenant_id=1 AND agent_id=1 AND action='unattended_script_queued' AND detail=?",['job='.$id.' automation=2']);
                check(repair_execution_legacy_background_job($p,1,$id),'a run queued before origin auditing is recognized by its original job link');
            });
        }
        if ($coordinated) {
            fence_transaction($p,static function () use ($p,$id,$old,$receipt,$lease): void {
                check(!repair_execution_claim($p,$id,1) && $receipt($id)===$lease,'a direct claim also defers under the live hold');
                intake_sql($p,'UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE tenant_id=1 AND agent_id=1 AND job_id=?',[$id]);
                fence_window_expiry($p,$old,-1);
                check(!repair_execution_claim($p,$id,1) && $receipt($id)['refused_at']!==null && $receipt($id)['delivered_at']===null,
                    'even after lapse a deferred job cannot use an expired lease');
            });
        }
        $inventory = mp_job_insert($p,1,null,'winget_scan','{}');
        check((int)(fence_agent_poll($root,$token)['id'] ?? 0)===$inventory && $job($id)===$before,
            'a held script at the front of the queue lets unrelated inventory through');
        queue_finish_job($inventory);
        fence_window_expiry($p,$old,-1);
        if ($coordinated && $isSchedule) {
            // The sweep sees an ended lease in its snapshot. A poll that claimed while its lease
            // was live commits before the sweep takes the device lock. Only the sweep clock is advanced.
            intake_sql($p,'SET timestamp=UNIX_TIMESTAMP(?) + 1',[$lease['expires_at']]);
            $p->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
            $p->beginTransaction();
            try {
                $auditCount = static fn(): int => (int)$p->query("SELECT COUNT(*) FROM audit_log
                    WHERE tenant_id=1 AND agent_id=1 AND action='schedule_jobs_expired'")->fetchColumn();
                $prior = $auditCount();
                $candidates = schedule_unpicked_candidates($p,true,true,500);
                check(in_array($id,array_column($candidates,'job_id'),true),'discovery sees the unpicked job before the poll commits');
                $sent = fence_agent_poll($root,$token);
                schedule_expire_unpicked_jobs($p);
                check($auditCount()===$prior,'the locking recheck drops the job claimed by the competing poll');
            } finally {
                $p->rollBack();
                $p->exec('SET timestamp=DEFAULT');
            }
        } else {
            $sent = fence_agent_poll($root,$token);
        }
        check((int)($sent['id'] ?? 0)===$id && $sent['payload']===$before['payload'] && $job($id)['status']==='running'
            && (!$coordinated || ($receipt($id)['delivered_at']!==null && $receipt($id)['expires_at']===$lease['expires_at'])),
            'the first eligible poll delivers the same bytes and job once, on its original authority');
        check(fence_agent_poll($root,$token) === null,'a later poll cannot deliver the same job twice');
        queue_finish_job($id);
        queue_finish_job($old);
    }
    if ($coordinated) {
        $seedQueued = static function (int $id, string $kind, string $body, ?int $session = null) use ($p): void {
            repair_test_seed_unknown_job($p,$id,1,$body);
            intake_sql($p,"UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL WHERE id=?",[$id]);
            intake_sql($p,"INSERT INTO repair_executions(tenant_id,agent_id,job_id,owner_kind,owner_token,subject_id,session_id,script_sha256,expires_at)
                VALUES(1,1,?,?,?,1,?,?,UTC_TIMESTAMP()+INTERVAL 5 MINUTE)",
                [$id,$kind,hash('sha256','fixture-'.$id),$session,hash('sha256',$body)]);
        };
        $seedQueued(71001,'schedule','Synthetic scheduled command');
        $seedQueued(71002,'automation','Synthetic automation');
        $p->exec("UPDATE agents SET capabilities_json=JSON_ARRAY() WHERE tenant_id=1 AND id=1");
        check(fence_agent_poll($root,$token) === null,'empty capability poll returns no job');
        foreach ([71001,71002] as $id) {
            check($job($id)['status']==='expired' && $job($id)['picked_at']===null
                && $receipt($id)['refused_at']!==null && $receipt($id)['delivered_at']===null,
                'capability refusal expires each queued background job and marks its receipt');
        }
        fence_transaction($p,static fn()=>repair_execution_assert_idle($p,1));
        $p->exec("UPDATE agents SET capabilities_json=JSON_ARRAY('powershell_jobs') WHERE tenant_id=1 AND id=1");
        $env=base64_encode(json_encode(['method'=>'POST','auth'=>$token],JSON_THROW_ON_ERROR));
        $child=proc_open([PHP_BINARY,'-d','auto_prepend_file='.__DIR__.'/westy_s1_fixture.php',
            __DIR__.'/run_page.php',$root.'/public/api/jobs.php',$env],
            [0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
        fwrite($pipes[0],json_encode(['job_id'=>71001,'status'=>'done','exit_code'=>0,'output'=>'Synthetic late result']));
        fclose($pipes[0]);
        $late=json_decode(fence_cron_result([$child,$pipes]),true,flags:JSON_THROW_ON_ERROR);
        check(($late['ok']??false) && $job(71001)['status']==='done' && $job(71001)['exit_code']===0
            && $receipt(71001)['refused_at']!==null,'late result still records completion after a refusal');
        fence_transaction($p,static fn()=>repair_execution_assert_idle($p,1));

        $p->exec("ALTER TABLE agents ADD agent_uid VARCHAR(64) DEFAULT 'fixture-device'");
        $p->exec('CREATE TABLE westy_device_cleanup_stops(tenant_id INT,agent_id INT,client_id INT,customer_id CHAR(36),
            agent_identity_sha256 CHAR(64),stopped INT,revision INT)');
        $p->exec("INSERT INTO westy_device_cleanup_stops SELECT 1,1,1,suite_customer_id,SHA2('fixture-device',256),1,1 FROM clients WHERE id=1");
        foreach (mp_builtin_script_catalog() as $entry) if ($entry['key']==='maint_clear_temp') $cleanupBody=$entry['body'];
        $seedQueued(71003,'schedule',$cleanupBody);
        check(fence_agent_poll($root,$token)===null && $job(71003)['status']==='expired'
            && str_contains($job(71003)['output'],'owner stopped') && $receipt(71003)['refused_at']!==null,
            'cleanup Stop refuses the still-queued receipt');

        $seedQueued(71004,'schedule','Synthetic native command');
        $p->exec("UPDATE repair_executions SET owner_token='native:1' WHERE job_id=71004");
        $seedQueued(71005,'automation','Synthetic session without a matching run',700);
        $seedQueued(71007,'westy','Synthetic session probe',701);
        $p->exec("UPDATE agents SET capabilities_json=JSON_ARRAY() WHERE tenant_id=1 AND id=1");
        check(fence_agent_poll($root,$token)===null,'no capability poll leaves native and unproven ownership alone');
        foreach ([71004,71005,71007] as $id) {
            check($job($id)['status']==='expired' && $receipt($id)['refused_at']===null
                && repair_execution_unsettled($receipt($id)+$job($id),$p),'native, unproven session or Westy ownership stays blocking');
        }
        $p->exec("UPDATE agents SET capabilities_json=JSON_ARRAY('winget_scan') WHERE tenant_id=1 AND id=1");
        $seedQueued(71006,'schedule','Synthetic partial capability');
        check(fence_agent_poll($root,$token)===null && $receipt(71006)['refused_at']!==null,
            'partial capability refusal marks eligible receipts');
    }
    if (!$coordinated) {
        $refusedAudit = static fn(int $jobId, string $reason): int => (int)intake_sql($p,
            "SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND agent_id=1 AND action='repair_refused' AND detail=?",
            ['job='.$jobId.' reason='.$reason])->fetchColumn();
        $seedHeldSchedule = static function (int $oldJobId, int $scheduleId) use ($p, $root, $token, $dispatch, $job): int {
            repair_test_seed_unknown_job($p, $oldJobId, 1, 'Synthetic earlier delivery', 16 * 60);
            intake_sql($p, "UPDATE jobs SET job_type='powershell',status='running',finished_at=NULL WHERE id=? AND agent_id=1", [$oldJobId]);
            $p->exec("UPDATE agents SET presence='offline',last_seen_at=UTC_TIMESTAMP()-INTERVAL 16 MINUTE WHERE tenant_id=1 AND id=1");
            intake_sql($p, 'UPDATE script_schedules SET last_run_at=NULL WHERE id=?', [$scheduleId]);
            check(str_contains($dispatch(), 'fired=1'), "schedule $scheduleId queues while running job $oldJobId precedes the hold");
            $id = (int)$p->query("SELECT id FROM jobs WHERE agent_id=1 AND status='queued'")->fetchColumn();
            $p->exec("UPDATE agents SET presence='online',last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND id=1");
            check(fence_agent_poll($root, $token) === null && $job($id)['status'] === 'queued'
                && repair_execution_hold_notice($p, 1)['job_id'] === $oldJobId,
                "poll defers queued schedule job $id under hold $oldJobId");
            return $id;
        };

        // Control case: the schedule stays on and unchanged during the hold; after lapse the job is delivered.
        $controlId = $seedHeldSchedule(46000, 1);
        fence_window_expiry($p, 46000, -1);
        $controlSent = fence_agent_poll($root, $token);
        check((int)($controlSent['id'] ?? 0) === $controlId && $job($controlId)['status'] === 'running'
            && (int)intake_sql($p, "SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND agent_id=1 AND action='repair_refused' AND detail LIKE ?", ['job='.$controlId.' %'])->fetchColumn() === 0,
            'control: a deferred schedule that stays on and unchanged is delivered after the hold lapses');
        queue_finish_job($controlId);
        queue_finish_job(46000);

        // Schedule turned off during the hold: after lapse the job is refused, not delivered, and stays off.
        $offId = $seedHeldSchedule(46100, 1);
        $disabled = schedule_set_enabled(1, false);
        check(!empty($disabled['ok']) && !empty($disabled['changed']), 'schedule 1 is turned off during the hold');
        fence_window_expiry($p, 46100, -1);
        $offAfter = fence_agent_poll($root, $token);
        $offJob = $job($offId);
        check($offAfter === null && $offJob['status'] === 'expired' && $offJob['picked_at'] === null && $offJob['finished_at'] !== null
            && $offJob['output'] === 'Refused: the scheduled script was turned off, deleted, or changed before delivery.'
            && $refusedAudit($offId, 'schedule_disabled') === 1
            && (int)$p->query('SELECT is_enabled FROM script_schedules WHERE id=1')->fetchColumn() === 0,
            'a deferred schedule turned off during the hold is refused with output and audit after lapse');
        check(fence_agent_poll($root, $token) === null && $refusedAudit($offId, 'schedule_disabled') === 1,
            'a later poll leaves the refused schedule expired without duplicate audits');
        queue_finish_job(46100);

        // Schedule whose script changes during the hold: refused after lapse even if the new revision is approved.
        $p->exec("INSERT INTO scripts(id,tenant_id,name,description,language,platform,body,risk_level)
            VALUES(3,1,'Fixture changed observation','Changed script fixture','powershell','powershell','Write-Output 2','low')");
        approve('script', 3);
        $p->exec("INSERT INTO script_schedules(id,tenant_id,script_id,is_enabled,scope_type,scope_id,recurrence,interval_min)
            VALUES(4,1,3,1,'device',1,'interval',60)");
        approve('schedule', 4);
        $changedId = $seedHeldSchedule(46200, 4);
        $p->exec("UPDATE scripts SET body='Write-Output 2 changed',version=version+1 WHERE id=3 AND tenant_id=1");
        approve('script', 3);
        approve('schedule', 4);
        fence_window_expiry($p, 46200, -1);
        $changedJob = fence_agent_poll($root, $token) === null ? $job($changedId) : [];
        check(($changedJob['status'] ?? null) === 'expired'
            && array_key_exists('picked_at', $changedJob) && $changedJob['picked_at'] === null
            && ($changedJob['output'] ?? null) === 'Refused: the scheduled script was turned off, deleted, or changed before delivery.'
            && $refusedAudit($changedId, 'script_changed') === 1,
            'a deferred schedule whose script body changed during the hold is refused after lapse');
        check(!empty(schedule_set_enabled(4, false)['ok']), 'disable changed-script fixture schedule');
        queue_finish_job(46200);

        // Schedule deleted during the hold: refused after lapse.
        $p->exec("INSERT INTO scripts(id,tenant_id,name,description,language,platform,body,risk_level)
            VALUES(4,1,'Fixture deleted observation','Deleted schedule fixture','powershell','powershell','Write-Output 3','low')");
        approve('script', 4);
        $p->exec("INSERT INTO script_schedules(id,tenant_id,script_id,is_enabled,scope_type,scope_id,recurrence,interval_min)
            VALUES(5,1,4,1,'device',1,'interval',60)");
        approve('schedule', 5);
        $deletedId = $seedHeldSchedule(46300, 5);
        schedule_delete(5);
        fence_window_expiry($p, 46300, -1);
        $deletedJob = fence_agent_poll($root, $token) === null ? $job($deletedId) : [];
        check(($deletedJob['status'] ?? null) === 'expired'
            && array_key_exists('picked_at', $deletedJob) && $deletedJob['picked_at'] === null
            && ($deletedJob['output'] ?? null) === 'Refused: the scheduled script was turned off, deleted, or changed before delivery.'
            && $refusedAudit($deletedId, 'schedule_deleted') === 1,
            'a deferred schedule deleted during the hold is refused after lapse');
        queue_finish_job(46300);

        // Sessionless automation turned off during the hold: refused after lapse and stays off.
        $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
            VALUES(44002,1,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic disabled automation alert')");
        repair_test_seed_unknown_job($p, 46400, 1, 'Synthetic earlier delivery', 16 * 60);
        intake_sql($p, "UPDATE jobs SET job_type='cmd',status='running',finished_at=NULL WHERE id=46400 AND agent_id=1");
        $autoOffRun = automation_dispatch_candidate(2, ['id' => 44002]);
        check(!empty($autoOffRun['ok']) && $autoOffRun['reason'] === 'fired', 'sessionless automation 2 queues before hold');
        $autoOffId = (int)$autoOffRun['job_id'];
        check(fence_agent_poll($root, $token) === null && $job($autoOffId)['status'] === 'queued'
            && repair_execution_hold_notice($p, 1)['job_id'] === 46400,
            'poll defers queued sessionless automation under hold');
        $autoDisabled = automation_set_enabled(2, false);
        check(!empty($autoDisabled['ok']) && !empty($autoDisabled['changed']), 'automation 2 is turned off during the hold');
        fence_window_expiry($p, 46400, -1);
        $autoOffJob = fence_agent_poll($root, $token) === null ? $job($autoOffId) : [];
        check(($autoOffJob['status'] ?? null) === 'expired'
            && array_key_exists('picked_at', $autoOffJob) && $autoOffJob['picked_at'] === null
            && ($autoOffJob['output'] ?? null) === 'Refused: the automation was turned off, deleted, or changed before delivery.'
            && $refusedAudit($autoOffId, 'automation_disabled') === 1
            && (int)$p->query('SELECT is_enabled FROM automations WHERE id=2')->fetchColumn() === 0,
            'a deferred sessionless automation turned off during the hold is refused after lapse');
        queue_finish_job(46400);

        // Sessionless automation deleted during the hold (with cascaded automation_runs): refused after lapse.
        $p->exec("INSERT INTO automations VALUES(3,1,'Fixture deleted automation',4,1,'device',1,'cpu','any',0,0)");
        approve('automation', 3);
        $p->exec("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
            VALUES(44003,1,'cpu','cpu','','warning','open',UTC_TIMESTAMP(),'Synthetic deleted automation alert')");
        repair_test_seed_unknown_job($p, 46500, 1, 'Synthetic earlier delivery', 16 * 60);
        intake_sql($p, "UPDATE jobs SET job_type='cmd',status='running',finished_at=NULL WHERE id=46500 AND agent_id=1");
        $autoDelRun = automation_dispatch_candidate(3, ['id' => 44003]);
        check(!empty($autoDelRun['ok']) && $autoDelRun['reason'] === 'fired', 'sessionless automation 3 queues before hold');
        $autoDelId = (int)$autoDelRun['job_id'];
        check(fence_agent_poll($root, $token) === null && $job($autoDelId)['status'] === 'queued'
            && repair_execution_hold_notice($p, 1)['job_id'] === 46500,
            'poll defers queued sessionless automation 3 under hold');
        automation_delete(3);
        intake_sql($p, 'DELETE FROM automation_runs WHERE automation_id=3');
        fence_window_expiry($p, 46500, -1);
        $autoDelJob = fence_agent_poll($root, $token) === null ? $job($autoDelId) : [];
        check(($autoDelJob['status'] ?? null) === 'expired'
            && array_key_exists('picked_at', $autoDelJob) && $autoDelJob['picked_at'] === null
            && ($autoDelJob['output'] ?? null) === 'Refused: the automation was turned off, deleted, or changed before delivery.'
            && $refusedAudit($autoDelId, 'automation_deleted') === 1,
            'a deferred sessionless automation deleted during the hold is refused after lapse even after its run cascades');
        queue_finish_job(46500);
    }
}

if ($group === 'window_schedules') {
    $p->exec("INSERT INTO script_schedules(id,tenant_id,script_id,is_enabled,scope_type,scope_id,recurrence,interval_min)
        VALUES(2,1,2,1,'device',13,'interval',60),(3,1,2,0,'device',13,'interval',60)");
    foreach ([1,2] as $id) approve('schedule',$id);
    // Give the third schedule an approval as well. Its saved OFF state stands on its own.
    approve('schedule',3);
    $p->exec("INSERT INTO automations VALUES(2,1,'Disabled fixture automation',2,0,'device',3,'cpu','any',0,0)");
    approve('automation',2);
    foreach ([41001,30964] as $job) fence_window_expiry($p,$job,1);
    check(str_contains($dispatch(),'held_devices=2') && $due(1) && $due(2) && $links(3)===0 && $links(13)===0,
        'both receipt and no-receipt deliveries block the real scheduler one minute inside the deadline');
    foreach ([41001,30964] as $job) fence_window_expiry($p,$job,-1);
    $out=$dispatch();
    check(str_contains($out,'fired=2') && !str_contains($out,'held_devices') && $links(3)===1 && $links(13)===1,
        'both enabled schedules run on the first tick one minute outside the deadline');
    check($due(3) && (int)$p->query('SELECT is_enabled FROM script_schedules WHERE id=3')->fetchColumn()===0
        && (int)$p->query('SELECT COUNT(*) FROM script_dispatch_links WHERE schedule_id=3')->fetchColumn()===0,'a lapse leaves a saved OFF schedule off');
    $off=automation_dispatch_candidate(2,['id'=>103]);
    check(empty($off['ok']) && (int)$p->query('SELECT is_enabled FROM automations WHERE id=2')->fetchColumn()===0
        && (int)$p->query('SELECT COUNT(*) FROM automation_runs WHERE automation_id=2')->fetchColumn()===0,'a saved OFF automation also stays off after lapse');
}

if ($group === 'schedules') {
    fence_queue_policy($p);
    $p->exec('UPDATE agents SET group_id=77 WHERE tenant_id=1 AND id IN (1,3,13)');
    $p->exec("UPDATE script_schedules SET scope_type='group',scope_id=77 WHERE id=1");
    $p->exec("INSERT INTO script_schedules(id,tenant_id,script_id,is_enabled,scope_type,scope_id,recurrence,interval_min)
        VALUES(2,1,2,1,'device',13,'interval',60)");
    approve('schedule',1);
    approve('schedule',2);
    $audit=static fn(int $aid,int $schedule,int $job):int=>(int)intake_sql($p,"SELECT COUNT(*) FROM audit_log
        WHERE tenant_id=1 AND agent_id=? AND action='execution_held' AND detail=?",[$aid,"source=schedule schedule=$schedule job=$job"])->fetchColumn();
    $thirteen=fence_counts($p,13);
    $three=fence_counts($p,3);
    check(fence_transaction($p,static fn()=>repair_execution_schedule_busy($p,13)), 'schedules see the expired delivery under Allow');
    $output=$dispatch();
    check(str_contains($output,'fired=1') && str_contains($output,'skipped=1') && str_contains($output,'held_devices=2')
        && $links(1)===1 && $links(3)===0 && $links(13)===0 && !$due(1) && $due(2),
        'one mixed schedule fires only for the free computer and one all-held schedule remains due');
    check($audit(13,1,30964)===1 && $audit(3,1,41001)===1 && $audit(13,2,30964)===1,
        'partial success and full rollback each leave an audit for their exact device, schedule and job');
    fence_guard($p,6,'deny');
    check(fence_transaction($p,static fn()=>repair_execution_schedule_busy($p,13)), 'schedules see the same expired delivery under Deny');
    check(str_contains($dispatch(),'held_devices=1') && $audit(13,2,30964)===1 && $due(2),'a retry under Deny keeps one audit during its rolling day');
    $p->exec("UPDATE audit_log SET created_at=UTC_TIMESTAMP()-INTERVAL 25 HOUR WHERE action='execution_held' AND detail='source=schedule schedule=2 job=30964'");
    check(str_contains($dispatch(),'held_devices=1') && $audit(13,2,30964)===2,'an expired audit window permits one new notice');
    $p->exec("UPDATE audit_log SET created_at=UTC_TIMESTAMP()-INTERVAL 25 HOUR WHERE action='execution_held' AND detail='source=schedule schedule=2 job=30964'");
    $p->exec("CREATE TRIGGER fence_test_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW
        BEGIN IF NEW.action='execution_held' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='fixture audit failure'; END IF; END");
    try {
        $output=$dispatch();
        check(str_contains($output,'internal_error=1') && $links(13)===0 && $due(2),'audit failure is counted after the protected dispatch decision');
    } finally { $p->exec('DROP TRIGGER fence_test_audit_failure'); }
    fence_guard($p,6,'allow');
    intake_sql($p,"INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,message)
        VALUES(9013,13,'cpu','cpu','','critical','open',UTC_TIMESTAMP(),'Synthetic simultaneous observation')");
    $q=westy_queue_start($p,1,[9013],westy_workflow_uuid());
    // Observe the real cron waiting on this tenant's admission lock before the queue tries the same computer.
    $child=null;
    try {
        mp_active_tenant_write($p,1,static function () use ($p,$q,$root,&$child): void {
            $child=fence_cron_start($root,'script_dispatch');
            $wait=$p->prepare("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB=DATABASE() AND ID<>CONNECTION_ID()
                AND INFO LIKE 'SELECT status FROM tenants WHERE id=%FOR UPDATE'");
            $deadline=microtime(true)+10;
            do { $wait->execute(); $waiting=(bool)$wait->fetchColumn(); if (!$waiting) usleep(20000); }
            while (!$waiting && microtime(true)<$deadline);
            check($waiting,'the scheduler is contending for the same tenant lock');
            westy_queue_tick_scoped($p);
            check(queue_item($q)['reason']==='device_busy','the simultaneous queue tick defers the held device');
            westy_queue_tick_scoped($p);
        });
    } finally { if ($child!==null) $output=fence_cron_result($child); }
    check(str_contains($output,'held_devices=1') && !str_contains($output,'internal_error') && fence_counts($p,13)===$thirteen
        && fence_counts($p,3)===$three,'both workers finish without a deadlock or additional executions on the held computers');
    fence_settle($p);
    check(str_contains($dispatch(),'fired=1') && $links(13)===1 && !$due(2),'the first scheduler tick after settlement reaches the computer');
    fence_reconcile($p);
    $p->exec('UPDATE script_schedules SET last_run_at=NULL WHERE id=1');
    check(str_contains($dispatch(),'fired=1') && $links(3)===1,'the mixed scope reaches the previously held legacy computer after reconciliation');
}

if ($group === 'legacy') {
    $GLOBALS['CONFIG']['repair_execution']['enabled']=false;
    $p->exec('RENAME TABLE repair_executions TO fence_fixture_hidden_executions');
    $p->exec('RENAME TABLE repair_reconciliations TO fence_fixture_hidden_closeout');
    check(!repair_execution_required($p,3) && repair_execution_hold_notice($p,3)['job_id']===41001,
        'the picked-up legacy command holds with coordination off and neither optional table');
    $p->exec('RENAME TABLE fence_fixture_hidden_closeout TO repair_reconciliations');
    approve('schedule',1);
    $p->exec("INSERT INTO automations VALUES(2,1,'Fixture legacy observation',2,1,'device',3,'cpu','any',0,0)");
    approve('automation',2);
    $automate=static fn():array=>automation_dispatch_candidate(2,['id'=>103]);
    $rows=static fn():int=>(int)$p->query('SELECT COUNT(*) FROM automation_runs WHERE automation_id=2')->fetchColumn();
    $before=(int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=3')->fetchColumn();
    check(str_contains($dispatch(),'held_devices=1') && $due(1) && $links(3)===0,'an unfenced schedule still skips the historical delivery');
    check($automate()['reason']==='safety_blocked' && $rows()===0 && (int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id=3')->fetchColumn()===$before,
        'an unfenced sessionless automation refuses the same delivery without reserving anything');
    fence_transaction($p,static function () use ($p): void {
        // Reproduce a legacy schedule already queued when the poll creates the manifest job's hold.
        $p->exec("UPDATE jobs SET status='running',finished_at=NULL WHERE id=41001 AND agent_id=3");
        $id = mp_job_insert($p,3,null,'powershell','Synthetic legacy schedule',['execution'=>['kind'=>'schedule','subject_id'=>1]]);
        intake_sql($p,'INSERT INTO script_dispatch_links(job_id,schedule_id,script_id,agent_id) VALUES(?,1,2,3)',[$id]);
        $p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id=41001 AND agent_id=3");
        $hold = null;
        check(repair_execution_poll_deferred($p,3,$id,false,$hold),'legacy poll withholds the scheduled job');
        $row = intake_sql($p,'SELECT status,picked_at,output FROM jobs WHERE id=? AND agent_id=3',[$id])->fetch();
        check($row['status']==='expired' && $row['picked_at']===null && $row['output']===REPAIR_EXECUTION_HELD_TEXT
            && $hold['job_id']===41001,'the unsent schedule leaves the queue clear for the historical closeout');
    });
    fence_reconcile($p);
    check(str_contains($dispatch(),'fired=1') && !$due(1) && $links(3)===1,'the reconciled legacy device receives its schedule');
    $result=$automate();
    check(!empty($result['ok']) && $result['reason']==='fired' && $rows()===1,'the reconciled legacy device admits its sessionless automation');
    repair_test_seed_unknown_job($p,44008,1,'Synthetic uncoordinated lapse',7*86400+60);
    $GLOBALS['CONFIG']['repair_execution']['auto_settle']=false;
    $GLOBALS['CONFIG']['westy_workflow']['enabled']=false;
    $GLOBALS['CONFIG']['westy_queue']['enabled']=false;
    // Turning off workflows changes the assistant approval fingerprint. Its notice reads the admin email column.
    $p->exec("ALTER TABLE users ADD email VARCHAR(190) NOT NULL DEFAULT ''");
    $workflowTick=static fn():string=>fence_cron_result(fence_cron_start($root,'westy_workflow'));
    check(str_contains($workflowTick(),' hold_lapsed=1 ') && !str_contains($workflowTick(),'hold_lapsed='),
        'the real cron reports a new lapse once with execution storage absent and settlement and case starts disabled');
    check((int)intake_sql($p,"SELECT COUNT(*) FROM audit_log WHERE tenant_id=? AND agent_id=? AND user_id IS NULL
        AND action='execution_hold_lapsed' AND detail LIKE ?",[1,1,'job=44008 expired=% hold_days=7'])->fetchColumn()===1,
        'both cron ticks leave one lapse audit for the expired legacy job');
}

if ($group === 'rollouts' || $group === 'window_rollouts') {
    $GLOBALS['CONFIG']['patch']=['enabled'=>true];
    $p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
    mp_test_execute_sql_file($p,mp_test_migration('2026-07-02_phase3_patch_rollout.sql'));
    $p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1');
    foreach (['2026-07-02_phase3_patch.sql','2026-07-02_phase3_winget.sql','2026-07-02_phase3_winget_rollout.sql',
        '2026-08-12_phase3_recurring_patch_plans.sql','2026-12-01_patch_schedule_is_default.sql'] as $migration) {
        mp_test_execute_sql_file($p,mp_test_migration($migration));
    }
    foreach ([13,3] as $aid) {
        intake_sql($p,"INSERT INTO patch_rollout_schedules(id,tenant_id,scope_type,scope_id,ring_order,recurrence,is_default)
            VALUES(?,1,'device',?,'[\"broad\"]','weekly',1)",[$aid,$aid]);
        intake_sql($p,"INSERT INTO patch_rollouts(id,tenant_id,schedule_id,scheduled_for,scope_type,scope_id,ring_order,status,max_failure_pct)
            VALUES(?,1,?,UTC_TIMESTAMP(),'device',?,'[\"broad\"]','running',20)",[$aid,$aid,$aid]);
        intake_sql($p,"INSERT INTO agent_patch_status(agent_id,last_scan_at,pending_json) VALUES(?,UTC_TIMESTAMP(),?)",
            [$aid,json_encode([['kb'=>'KB5000001','classification'=>'SecurityUpdates']],JSON_THROW_ON_ERROR)]);
    }
    $p->exec("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state)
        VALUES(13,1,'broad','verified'),(13,3,'broad','verified'),(13,4,'broad','verified'),(13,5,'broad','verified')");
    $tick=static fn():string=>fence_cron_result(fence_cron_start($root,'patch_rollout'));
    $target = static fn(int $aid, ?int $rolloutId = null): array => intake_sql($p,
        'SELECT * FROM patch_rollout_targets WHERE rollout_id=? AND agent_id=?', [$rolloutId ?? $aid, $aid])->fetch();
    $state=static fn(int $id):string=>intake_sql($p,'SELECT status FROM patch_rollouts WHERE tenant_id=1 AND id=?',[$id])->fetchColumn();
    $jobs=static fn(int $aid):int=>(int)intake_sql($p,"SELECT COUNT(*) FROM jobs WHERE agent_id=? AND job_type='patch_install'",[$aid])->fetchColumn();
    if ($group==='window_rollouts') foreach ([30964,41001] as $job) fence_window_expiry($p,$job,1);
    $tick();
    $display=fence_plan_progress($root);
    foreach ([13,3] as $id) {
        $t=$target($id);
        check($t['state']==='pending' && $t['install_job_id']===null && (int)$t['attempts']===0 && $jobs($id)===0 && $state($id)==='running',
            "weekly plan leaves held computer $id pending and eligible for its next tick");
        check($display[$id]['progress']['held']===1 && $display[$id]['progress']['pending']===1 && $display[$id]['total']===($id===13?5:1),
            "the staff view includes the held computer in pending and counts it only once in the total");
    }
    check((int)$p->query('SELECT COUNT(*) FROM patch_rollout_targets WHERE rollout_id=13')->fetchColumn()===5,'the held computer and four verified targets make a five-computer ring');
    if ($group==='window_rollouts') {
        foreach ([30964,41001] as $job) fence_window_expiry($p,$job,-1);
        $tick(); $display=fence_plan_progress($root);
        foreach ([13,3] as $id) {
            check($target($id)['state']==='installing' && $jobs($id)===1 && $display[$id]['progress']['held']===0,
                'both types of delivery clear from the plan and admit installation on the first tick after lapse');
        }
        echo "Device fence MySQL checks passed ($group)\n";
        exit(0);
    }
    // The same ring has a receipted hold on computer 13 and a receiptless hold on computer 1.
    repair_test_seed_unknown_job($p,43004,1,'Synthetic delivery without a result');
    $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=1 AND tenant_id=1');
    $p->exec("UPDATE patch_rollout_targets SET state='pending' WHERE rollout_id=13 AND agent_id=1");
    $tick();
    check($target(1,13)['state']==='pending' && $jobs(1)===0,'missing scan data cannot verify a held computer');
    $p->exec("INSERT INTO agent_patch_status(agent_id,last_scan_at,pending_json) VALUES(1,UTC_TIMESTAMP(),JSON_ARRAY())");
    $tick();
    check($target(1,13)['state']==='verified' && (int)$target(1,13)['attempts']===0 && $jobs(1)===0
        && repair_execution_hold_notice($p,1)['job_id']===43004, 'a clean scan verifies the target while its command hold remains');
    $p->exec("UPDATE agent_patch_status SET pending_json=JSON_ARRAY(JSON_OBJECT('kb','KB5000001','classification','SecurityUpdates')) WHERE agent_id=1");
    $p->exec("UPDATE patch_rollout_targets SET state='pending' WHERE rollout_id=13 AND agent_id=1");
    $p->exec("UPDATE agents SET capabilities_json=JSON_ARRAY('powershell_jobs','action_patch_install') WHERE tenant_id=1 AND id IN (1,4,5)");
    // Break just the hold lookup. The ordinary state counts must still reach the staff page.
    $p->exec('ALTER TABLE repair_executions RENAME COLUMN delivered_at TO fixture_missing_delivery');
    try {
        $display = fence_plan_progress($root);
        check($display[13]['progress']['held']===0 && $display[13]['progress']['pending']===2 && $display[13]['total']===5,
            'a hold-storage error leaves the rollout, its pending state and its total visible');
    } finally {
        $p->exec('ALTER TABLE repair_executions RENAME COLUMN fixture_missing_delivery TO delivered_at');
    }
    $failInstall = static function (int $aid) use ($p): void {
        $job = mp_job_insert($p,$aid,null,'patch_install','KB5000001',['status'=>'running']);
        intake_sql($p,"UPDATE jobs SET status='error',exit_code=1,output='Fixture install failed',finished_at=UTC_TIMESTAMP()
            WHERE id=? AND agent_id=?",[$job,$aid]);
        intake_sql($p,"UPDATE patch_rollout_targets SET state='installing',install_job_id=?,attempts=1
            WHERE rollout_id=13 AND agent_id=?",[$job,$aid]);
    };
    $checkHalt = static function (int $threshold, int $failed, int $total, string $status) use ($p, $tick, $root, $target, $jobs): void {
        intake_sql($p,'UPDATE patch_rollouts SET max_failure_pct=? WHERE tenant_id=1 AND id=13',[$threshold]);
        $tick();
        $plan = fence_plan_progress($root)[13];
        $progress = $plan['progress'];
        check($plan['status']===$status && $plan['total']===$total && $progress['failed']===$failed
            && $progress['pending']===2 && $progress['held']===2,
            "$failed failed out of $total with two held at $threshold percent leaves the rollout $status");
        foreach ([1,13] as $aid) {
            $held = $target($aid,13);
            check($held['state']==='pending' && $held['install_job_id']===null && (int)$held['attempts']===0 && $jobs($aid)===0,
                "held computer $aid stays pending without an install at $failed failures");
        }
    };

    $failInstall(4);
    $checkHalt(21,1,5,'running');
    $checkHalt(20,1,5,'running'); // Exactly 20%, but only one real failure.

    // Two failures in ten reach exactly 20%. Both held computers count in the ten.
    foreach (range(61,65) as $aid) {
        intake_sql($p,"INSERT INTO agents(id,tenant_id,client_id,os_name) VALUES(?,1,6,'Windows 11')",[$aid]);
        intake_sql($p,"INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state) VALUES(13,?,'broad','verified')",[$aid]);
    }
    $checkHalt(20,1,10,'running');
    $failInstall(5);
    $checkHalt(21,2,10,'running');
    $checkHalt(20,2,10,'halted');

    // Keep both failed installs on record while the two original devices take their release paths.
    queue_finish_job(43004);
    $p->exec("UPDATE patch_rollouts SET status='running',max_failure_pct=21 WHERE tenant_id=1 AND id=13");
    foreach ([13,3] as $id) {
        if ($id===13) fence_settle($p); else fence_reconcile($p);
        $tick();
        $t=$target($id);
        check($t['state']==='installing' && (int)$t['install_job_id']>0 && (int)$t['attempts']===1 && $jobs($id)===1,
            "weekly plan installs exactly once on computer $id on the first tick after release");
        check(fence_plan_progress($root)[$id]['progress']['held']===0,'the staff count clears on the first eligible install');
    }
}

if ($group === 'lapse') {
    // The shared repair bootstrap leaves tenant 1 bound. This group switches tenants between calls.
    tenant_unbind();
    tenant_scope(1, static function () use ($p): void {
        fence_settle($p);
        fence_window_expiry($p,30964,-1);
        fence_reconcile($p);
    });
    $p->exec("INSERT INTO agents(id,tenant_id,client_id,os_name) VALUES(99,2,2,'Windows 11')");
    foreach ([44001=>7*86400+60,44002=>7*86400+120,44003=>7*86400-60,44004=>8*86400+60,44005=>7*86400+60] as $id=>$age) {
        repair_test_seed_unknown_job($p,$id,$id===44005?99:1,'Synthetic lapse '.$id,$age);
    }
    intake_sql($p,"INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_kind,owner_token,
        script_sha256,expires_at,delivered_at) SELECT 1,1,1,?,id,'operator','lapse-test',SHA2(payload,256),finished_at,picked_at FROM jobs WHERE id=44002",[$customer]);
    $p->exec('UPDATE jobs SET finished_at=NULL WHERE id IN (44001,44002)');
    $p->exec('UPDATE jobs SET picked_at=NULL WHERE id=44002');
    $holdNotice = static fn(int $tenantId, int $agentId): ?array =>
        tenant_scope($tenantId, static fn()=>repair_execution_hold_notice($p,$agentId));
    $inside=$holdNotice(1,1);
    check($inside['job_id']===44003 && $holdNotice(1,99)===null && $holdNotice(2,1)===null,
        'only the current tenant and current window can supply a displayed deadline');
    $lapseTick = static fn(int $tenantId): int =>
        tenant_scope($tenantId, static fn()=>repair_execution_hold_lapse_tick($p));
    $audits=static fn():array=>intake_sql($p,"SELECT tenant_id,agent_id,user_id,detail FROM audit_log WHERE action='execution_hold_lapsed' ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
    $p->exec("CREATE TRIGGER fence_lapse_error BEFORE INSERT ON audit_log FOR EACH ROW BEGIN
        IF NEW.action='execution_hold_lapsed' AND NEW.detail LIKE 'job=44001 %' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic failure'; END IF; END");
    $log=$root.'/lapse-errors.log';
    $previous=ini_set('error_log',$log);
    try {
        check($lapseTick(1)===1 && str_contains((string)file_get_contents($log),'Hold lapse audit failures=1 tenant=1'),
            'one failed audit is counted, the other commits, and admission remains independent');
    } finally { ini_set('error_log',(string)$previous); $p->exec('DROP TRIGGER fence_lapse_error'); }
    check($lapseTick(1)===1 && $lapseTick(1)===0,'retry records only the missed job and the next tick is idle');
    $rows=$audits();
    check(count($rows)===2 && array_column($rows,'tenant_id')===[1,1] && array_column($rows,'agent_id')===[1,1]
        && array_column($rows,'user_id')===[null,null],'only tenant one is audited during its tick');
    $times=$p->query("SELECT j.id,COALESCE(j.finished_at,r.delivered_at,j.picked_at) AS since FROM jobs j LEFT JOIN repair_executions r
        ON r.tenant_id=1 AND r.agent_id=j.agent_id AND r.job_id=j.id WHERE j.id IN (44001,44002)")->fetchAll(PDO::FETCH_KEY_PAIR);
    check(array_column($rows,'detail')===['job=44002 expired='.$times[44002].' hold_days=7','job=44001 expired='.$times[44001].' hold_days=7'],
        'lapses use the original UTC times and exclude settled, reconciled, still-held and over-24-hour history');
    $GLOBALS['CONFIG']['repair_execution']['hold_days']=8;
    fence_window_expiry($p,44001,-1);
    check($lapseTick(1)===1 && count(array_filter($audits(),static fn($r)=>str_starts_with($r['detail'],'job=44001 ')))===1,
        'changing the hold period never duplicates a job prefix; the previously too-old job now crosses the eight-day boundary');
    unset($GLOBALS['CONFIG']['repair_execution']['hold_days']);
    check($lapseTick(2)===1 && $lapseTick(2)===0,
        'the foreign delivery logs only when its tenant runs');
    $rows=$audits();$last=end($rows);
    check($last['tenant_id']===2 && $last['agent_id']===99 && str_starts_with($last['detail'],'job=44005 '),'the foreign audit carries only its own tenant and device');
    $p->beginTransaction();
    try {
        for ($id=45000;$id<=45200;++$id) repair_test_seed_unknown_job($p,$id,99,'Synthetic audit batch',7*86400+60);
        $p->commit();
    } finally { if ($p->inTransaction()) $p->rollBack(); }
    check($lapseTick(2)===200 && $lapseTick(2)===1 && $lapseTick(2)===0,'a busy tenant logs at most 200 per tick and drains the remainder exactly once');
    check(tenant_bound()===null,'the lapse fixture releases its final tenant scope');
}

if ($group === 'probe') {
    $script=westy_workflow_checks()['storage'];
    $sha=hash('sha256',$script);
    repair_test_seed_unknown_job($p,43001,13,$script,172800);
    intake_sql($p,"INSERT INTO westy_diag_probes(session_id,seq,decision,job_id,script,script_sha256)
        VALUES(94,4,'auto',43001,?,?)",[$script,$sha]);
    $probe=(int)$p->lastInsertId();
    intake_sql($p,"INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_kind,owner_token,
        session_id,subject_id,script_sha256,expires_at,delivered_at)
        VALUES(1,13,6,?,43001,'westy','fixture-probe',94,?,?,UTC_TIMESTAMP()-INTERVAL 47 HOUR,UTC_TIMESTAMP()-INTERVAL 48 HOUR)",
        [$owner,$probe,$sha]);
    repair_test_seed_unknown_job($p,43002,13,'Synthetic older receiptless pickup',9*86400);
    repair_test_seed_unknown_job($p,43003,1,'Synthetic older receiptless computer',9*86400);
    $p->exec('UPDATE jobs SET finished_at=NULL WHERE id=43003');
    $before=[fence_counts($p,13),fence_counts($p,3),(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()];
    file_put_contents($root.'/config/config.php','<?php return '.var_export($GLOBALS['CONFIG'],true).';');
    $read=static function () use ($probeFile,$root): array {
        $process=proc_open([PHP_BINARY,$probeFile,$root],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
        if (!is_resource($process)) throw new RuntimeException('Could not run the count probe');
        return json_decode(fence_cron_result([$process,$pipes]),true,flags:JSON_THROW_ON_ERROR);
    };
    check($read() === [
        ['tenant_id'=>1,'held_devices'=>2,'expired_c0_probe'=>1,'expired_change'=>1,'no_receipt'=>1,'restart_provable'=>1,
            'read_only_24h'=>1,'open_case'=>0,'restart_releases'=>1,'restart_insufficient'=>1,'outside_window_devices'=>2],
        ['tenant_id'=>2,'held_devices'=>0,'expired_c0_probe'=>0,'expired_change'=>0,'no_receipt'=>0,'restart_provable'=>0,
            'read_only_24h'=>0,'open_case'=>0,'restart_releases'=>0,'restart_insufficient'=>0,'outside_window_devices'=>0]],
        'the probe counts only in-window holds by reason, with a separate count for computers with older deliveries');
    check($before === [fence_counts($p,13),fence_counts($p,3),(int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn()],
        'the count probe leaves jobs, receipts, native actions and audits untouched');
    fence_reconcile($p);
    check($read()[0]['no_receipt']===0,'the probe excludes the reviewed legacy release');
}
echo "Device fence MySQL checks passed ($group)\n";
