<?php
/** A disposable selected case, real approvals, mint, claim and observation for each scenario. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$modes = ['auto','card','print','service'];
if ($argc === 1) {
    foreach ($modes as $mode) {
        $child = proc_open([PHP_BINARY,__FILE__,$mode], [STDIN,STDOUT,STDERR], $pipes);
        if (!is_resource($child) || proc_close($child) !== 0) exit(1);
    }
    exit(0);
}
$mode = $argv[1];
if ($argc !== 2 || !in_array($mode,$modes,true)) exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
define('WESTY_S4_TEST_BOOTSTRAP',true);
require __DIR__.'/repair_execution_mysql_test.php';
require_once __DIR__.'/repair_policy_queue_fixture.php';
require_once $root.'/lib/script_metric.php';
require_once $root.'/lib/patch.php';

$p->exec("UPDATE agents SET os_name='Windows 11 Pro' WHERE tenant_id=1 AND id=1");
$currentOs = '{"system":{"os":"Windows 11 Pro"}}';
$serverOs = '{"system":{"os":"Windows Server 2022 Standard"}}';
$inventory = $p->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) VALUES(1,?,UTC_TIMESTAMP())');
$inventory->execute([$currentOs]);
$p->exec('ALTER TABLE clients ADD UNIQUE KEY uq_clients_tenant_id(tenant_id,id)');
mp_test_execute_sql_file($p,mp_test_migration('2026-11-19_client_autonomy.sql'));
repair_test_queue_policy($p,$customer);
foreach (['2026-11-21_recipe_prestate.sql','2026-07-29_phase6a_script_signal.sql'] as $migration) {
    mp_test_execute_sql_file($p,mp_test_migration($migration));
}
if ($mode==='auto') {
    foreach (['2026-07-01_phase2_telemetry.sql','2026-07-01_phase2_alerting.sql'] as $migration) {
        mp_test_execute_sql_file($p,mp_test_migration($migration));
    }
    $p->exec('ALTER TABLE alert_deliveries ADD tenant_id INT UNSIGNED NOT NULL');
    $GLOBALS['CONFIG']['alerts']=['enabled'=>true];
}
$p->exec('ALTER TABLE scripts ADD created_by INT UNSIGNED NULL');
$catalog = mp_builtin_script_catalog();
$keys = ['fix_restart_overdue','diag_restart_overdue','maint_clear_print_queue'];
$plan = mp_catalog_import_plan($catalog,$keys,mp_catalog_owned_rows_index($p->query('SELECT * FROM scripts')->fetchAll(),1));
$import = mp_catalog_import($p,$plan,1,1);
check($import['ok'] && $import['created'] === count($keys),'ordinary import provides both reviewed restart scripts and the print control');
$scripts = array_column($p->query('SELECT * FROM scripts')->fetchAll(),null,'catalog_key');
$restart = in_array($mode,['auto','card'],true);
[$metric,$instance,$op,$threshold] = match ($mode) {
    'print' => ['custom_print_jobs_stuck','Spooler','gte',1],
    'service' => ['svc_running','Spooler','lt',1],
    default => ['custom_restart_overdue_days','Windows','gte',14],
};
$rule = $metric.':'.$instance;
$recipe = westy_repair_recipe($rule);
$fix = $scripts[$recipe['catalog_key']];
$diag = $scripts['diag_restart_overdue'];
$aid = $mode === 'service' ? 1 : 2;
if ($aid !== 1) {
    approve('script',(int)$fix['id']);
    $profile = mp_catalog_self_heal_profile($recipe['catalog_key']);
    foreach ([2,3] as $id) {
        $p->prepare("INSERT INTO automations VALUES(?,1,'Synthetic repair',?,1,'device',1,?,'critical',?,?)")
            ->execute([$id,$fix['id'],$rule,$profile['cooldown_min'],$profile['max_per_day']]);
        $bound = self_healing_v2_profile_bind($id,$profile,$rule);
        check($bound['ok'],'reviewed profile binds to the exact rule');
        $p->beginTransaction(); self_healing_v2_policy_save($p,$id,$bound['policy']); $p->commit();
        approve('automation',$id);
    }
}
approve('script',(int)$diag['id']);
$p->prepare('UPDATE script_schedules SET script_id=? WHERE id=1')->execute([$diag['id']]);
approve('schedule',1);
$p->prepare('UPDATE alerts SET metric_key=?,instance=?,rule_key=?,compare_op=?,threshold=? WHERE id=1')
    ->execute([$metric,$instance,$rule,$op,$threshold]);
$queue = repair_test_selected_queue($p,$customer,1,$rule,'Synthetic monitored condition');
$w = westy_workflow_for_session($p,1);
$session = static fn():array => westy_diag_session_get($p,1,1);
$item = static fn():array => westy_queue_item_for_session($p,1);
$jobs = static fn():int => (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
$cards = static fn():array => $p->query('SELECT * FROM westy_queue_approvals ORDER BY id')->fetchAll();
$attempt = static fn() => westy_repair_current_attempt($p,$w);
$event = static fn() => json_decode((string)westy_workflow_for_session($p,1)['pending_payload'],true);
$dispatch = static fn(bool $preview=false,?int $sid=1,?int $automation=null):array =>
    automation_dispatch_candidate($automation ?? $aid,['id'=>1,'agent_id'=>1],$sid,$preview);
$level = static function(string $c2) use ($p):void {
    $p->prepare("INSERT INTO client_autonomy_policies(tenant_id,client_id,level_c0,level_c1,level_c2_updates,level_c2,level_c3,level_c4,revision,reason,updated_at)
        VALUES(1,1,'auto','auto','propose',?,'propose','propose',1,'Fixture class selection',UTC_TIMESTAMP())
        ON DUPLICATE KEY UPDATE level_c2=VALUES(level_c2),revision=revision+1")->execute([$c2]);
};
$cap = static function(bool $enable) use ($p):void {
    $policy=westy_policy_read($p);
    $caps=$policy['capabilities']; $caps['computer_restart']=$enable;
    westy_policy_save($p,1,$policy['revision'],$caps);
};
$p->exec("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
    VALUES(1,1,'device',1,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()+INTERVAL 2 HOUR,'none',0)");
$window = static function(bool $on) use ($p):void {
    $p->prepare('UPDATE maintenance_windows SET is_enabled=? WHERE id=1')->execute([(int)$on]);
};
$p->exec("INSERT INTO policies VALUES(2,1,'{}')");
$p->exec("INSERT INTO policy_assignments VALUES(2,1,2,'client',1,100,1)");
$patch = static function(?string $value) use ($p):void {
    $p->prepare('UPDATE policies SET doc_json=? WHERE id=2')
        ->execute([json_encode(['patch_settings'=>['reboot'=>['policy'=>$value]]],JSON_THROW_ON_ERROR)]);
};
$trial = static function(callable $test) use ($p):void {
    $p->beginTransaction();
    try { $test(); } finally { $p->rollBack(); $GLOBALS['remote']='working'; }
};
$refused = static function(string $reason) use ($dispatch,$jobs,$attempt):void {
    $r=$dispatch();
    check(empty($r['ok']) && $jobs()===0 && $attempt()===null,$reason);
};
// Model an old reservation without reopening a production path to create one.
$seedRestart = static function() use ($p,$aid,$fix,$customer,$mode,$cards):void {
    $p->beginTransaction();
    try {
        $automation=mp_lock_row($p,'automations',$aid);
        $fp=mp_locked_fingerprint('automation',$automation,$fix);
        $job=7001;
        repair_test_seed_unknown_job($p,$job,1,$fix['body']);
        $p->prepare("UPDATE jobs SET status='queued',queued_at=UTC_TIMESTAMP(),picked_at=NULL,finished_at=NULL WHERE id=?")->execute([$job]);
        $p->prepare('INSERT INTO automation_runs (automation_id,alert_id,agent_id,job_id) VALUES (?,1,1,?)')->execute([$aid,$job]);
        $run=(int)$p->lastInsertId();
        $p->prepare("INSERT INTO repair_executions
            (tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,subject_id,session_id,script_sha256,approval_fingerprint,expires_at)
            VALUES (1,1,1,?,?,?,'automation',?,1,?,?,UTC_TIMESTAMP()+INTERVAL 5 MINUTE)")
            ->execute([$customer,$job,hash('sha256','historical restart'),$aid,hash('sha256',$fix['body']),$fp]);
        check(self_healing_v2_outcome_reserve($p,$run,['approval_fingerprint'=>$fp]),'historical reservation matches the approved automation');
        westy_repair_bind($p,1,$run,$fix);
        if ($mode==='card') {
            $p->prepare("UPDATE westy_queue_approvals SET status='consumed',job_id=? WHERE id=? AND status='approved'")
                ->execute([$job,$cards()[0]['id']]);
        }
        $p->commit();
    } catch (Throwable $e) {
        if ($p->inTransaction()) $p->rollBack();
        throw $e;
    }
};
if (defined('MW_PURPOSE_TEST_FIXTURE')) return;
if ($mode==='auto') {
    // Stored rules cannot restore the retired repair, regardless of assignment scope.
    $trial(static function() use ($p,$patch,$fix,$aid,$level,$cap,$window):void {
        $level('auto'); $cap(true); $window(true);
        $automation=mp_lock_row($p,'automations',$aid);
        $allows = static fn():bool => westy_repair_authority($p,1,$automation,$fix,true);
        $p->exec('UPDATE agents SET site_id=8 WHERE id=1');
        $patch('if_required');
        check(!$allows(),'if_required cannot enable the repair');
        $patch('never');
        check(!$allows(),'never cannot enable the repair');
        $patch('force');
        $p->exec('UPDATE agents SET client_id=NULL WHERE id=1');
        check(!$allows(),'a site and device without a client scope cannot authorize a restart');
        $p->exec('UPDATE agents SET client_id=1 WHERE id=1');
        check(!$allows(),'restoring the client scope cannot enable force');

        $p->exec("INSERT INTO policies VALUES(3,1,'{}'),(4,2,'{}')");
        $p->exec("INSERT INTO policy_assignments VALUES(3,1,3,'client',1,5,1)");
        $doc = $p->prepare('UPDATE policies SET doc_json=? WHERE id=3');
        foreach (['{', '[]', '{"patch_settings":null}', '{"patch_settings":{"reboot":[]}}',
                  '{"patch_settings":{"reboot":{"policy":"unknown"}}}'] as $bad) {
            $doc->execute([$bad]);
            check(!$allows(),'malformed policies cannot enable the repair: '.$bad);
        }
        foreach (['{}', '{"patch_settings":{}}', '{"patch_settings":{"reboot":{}}}'] as $inherit) {
            $doc->execute([$inherit]);
            check(!$allows(),'absent reboot modes cannot enable the repair: '.$inherit);
        }
        $p->exec("UPDATE policy_assignments SET policy_id=4,scope_type='site',scope_id=8 WHERE id=3");
        check(!$allows(),'an applicable assignment pointing to another tenant cannot supply a policy');
        $p->exec('UPDATE policy_assignments SET is_enabled=0 WHERE id=3');
        check(!$allows(),'a disabled assignment contributes no policy');
        $p->exec('UPDATE policy_assignments SET is_enabled=1,scope_id=9 WHERE id=3');
        check(!$allows(),'an assignment for another site contributes no policy');
        $p->exec("UPDATE policy_assignments SET policy_id=3,scope_type='global',scope_id=NULL WHERE id=3");
        $doc->execute(['{"patch_settings":{"reboot":{"policy":"never"}}}']);
        $p->exec("UPDATE policies SET doc_json='{}' WHERE id=2");
        check(!$allows(),'the client inherits global never when its own reboot mode is absent');
        $patch('if_required');
        check(!$allows(),'an explicit client policy cannot enable the repair');
        $p->exec("UPDATE policy_assignments SET scope_type='device',scope_id=1 WHERE id=3");
        check(!$allows(),'the effective device policy can still refuse a permitted client');
    });
    $trial(static function() use ($p,$diag,$rule,$metric):void {
        // Use distinct agents because the ordinary alert evaluator caches maintenance per agent per request.
        foreach ([3,4] as $target) {
            $p->prepare('INSERT INTO agents(id,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence)
                SELECT ?,tenant_id,client_id,os_name,capabilities_json,agent_version,last_seen_at,presence FROM agents WHERE id=1')->execute([$target]);
        }
        $p->exec("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
            VALUES(2,1,'device',4,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()+INTERVAL 1 HOUR,'none',1)");
        $wire='MP-METRIC: custom_restart_overdue_days=14';
        foreach ([3,4] as $target) {
            $job=70+$target;
            repair_test_seed_unknown_job($p,$job,$target,$diag['body']);
            $p->prepare("UPDATE jobs SET status='done',exit_code=0,output=? WHERE id=?")->execute([$wire,$job]);
            script_metric_handle_completion($p,$job,$target,'done',$wire);
            $sample=$p->prepare('SELECT value FROM agent_metric_samples WHERE agent_id=? AND metric_key=? AND instance=?');
            $sample->execute([$target,$metric,'Windows']);
            check($sample->fetchColumn()===false,'an ad-hoc exact diagnostic cannot inject restart days');
            $p->prepare('INSERT INTO script_dispatch_links(job_id,schedule_id,script_id,agent_id) VALUES(?,1,?,?)')
                ->execute([$job,$diag['id'],$target]);
            $p->prepare("UPDATE jobs SET payload=CONCAT(payload,' ') WHERE id=?")->execute([$job]);
            script_metric_handle_completion($p,$job,$target,'done',$wire);
            $sample->execute([$target,$metric,'Windows']);
            check($sample->fetchColumn()===false,'an attributed different body cannot inject restart days');
            $p->prepare('UPDATE jobs SET payload=? WHERE id=?')->execute([$diag['body'],$job]);
            script_metric_handle_completion($p,$job,$target,'done',$wire);
            $sample->execute([$target,$metric,'Windows']);
            check((float)$sample->fetchColumn()===14.0,'the exact attributed Windows check writes the protected series');
            $q=$p->prepare('SELECT severity,status FROM alerts WHERE agent_id=? AND rule_key=?');
            $q->execute([$target,$rule]); $alertRow=$q->fetch(PDO::FETCH_ASSOC);
            check($target===3 ? $alertRow===['severity'=>'critical','status'=>'open'] : $alertRow===false,
                'actual alert evaluation opens the critical restart rule only outside maintenance');
        }
    });
}
if ($restart) {
    $window(true);
    $level('auto');
    $refused('the default-off capability denies an otherwise eligible in-window restart');
    $cap(true);
    $p->exec("UPDATE client_autonomy_policies SET level_c2_updates='auto',level_c3='auto',level_c4='auto' WHERE tenant_id=1 AND client_id=1");
    check($dispatch(true)===['ok'=>false,'reason'=>'safety_blocked'],'the patch default cannot enable an overdue restart');
    $p->exec("UPDATE policies SET doc_json=JSON_SET(doc_json,'$.patch_settings',JSON_OBJECT('reboot',JSON_OBJECT('policy','force'))) WHERE id=1");
    foreach (['off','propose','auto_notify','auto'] as $choice) {
        $level($choice); $patch('never');
        $refused("client never denies $choice even with a more permissive device policy");
        check(empty($dispatch(true)['ok']),"client never also withholds a $choice preview");
        $patch('if_required');
        check(empty($dispatch(true)['ok']),"permitted patch policy cannot enable a $choice preview");
    }
    $level('auto');
    $p->exec('UPDATE policy_assignments SET policy_id=83 WHERE id=2');
    $refused('an applicable assignment with no readable policy row cannot supply the rollout default');
    $p->exec('UPDATE policy_assignments SET policy_id=2 WHERE id=2');
    $patch(null);
    $refused('explicitly unreadable client reboot policy cannot fall back to if_required');
    $patch('force');
    check(empty($dispatch(true)['ok']),'a valid force policy cannot enable the repair');
    $setOs = $p->prepare('UPDATE agents SET os_name=? WHERE tenant_id=? AND id=?');
    foreach (['Windows Server 2022', '  wINDOWs ', null, '', 'unrecognized', 'Windows 11 Enterprise multi-session', 'Windows 12 Pro'] as $os) {
        $setOs->execute([$os,tenant_require(),1]);
        check(!westy_repair_recipe_config_allows($recipe,$p),'force cannot enable the retired recipe');
        check(empty($dispatch(true)['ok']),'no overdue restart preview for a server or unreadable OS');
        $refused('no automatic overdue restart or attempt for a server or unreadable OS');
    }
    $setOs->execute(['Windows 11 Pro',tenant_require(),1]);
    foreach ([$serverOs, '{', '{}', null] as $badInventory) {
        $p->exec('DELETE FROM inventory WHERE agent_id=1');
        if ($badInventory !== null) $inventory->execute([$badInventory]);
        check(empty($dispatch(true)['ok']), 'overdue preview requires a workstation in inventory');
        $refused('no automatic overdue restart when inventory is unavailable or disagrees');
    }
    $inventory->execute([$currentOs]);
    check(empty($dispatch(true)['ok']),'a known workstation remains ineligible under force');
    $p->exec('CREATE TEMPORARY TABLE policy_assignments(id INT PRIMARY KEY)');
    check(empty($dispatch(true)['ok']),'missing assignment storage cannot enable an overdue restart');
    $p->exec('DROP TEMPORARY TABLE policy_assignments');
    $patch('if_required');
    $p->exec("UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP(),stopped_by=1 WHERE client_id=1");
    $refused('client Stop denies an in-window automatic restart');
    $p->exec('UPDATE client_autonomy_policies SET stopped_at=NULL,stopped_by=NULL WHERE client_id=1');
    check(empty($dispatch(true,null)['ok']) && $jobs()===0,'a session-less automation cannot claim the exact restart alert');
    $trial(static function() use ($p,$fix):void {
        $deferred=array_column(mp_builtin_script_catalog(),'body','key')['fix_restart_deferred'];
        foreach ([[1,$fix['body']],[null,$fix['body']],[null,$deferred],[0,$deferred]] as [$creator,$body]) {
            try { mp_job_insert($p,1,$creator,'powershell',$body); $error=''; }
            catch (RuntimeException $e) { $error=$e->getMessage(); }
            check($error===($body===$deferred?'A person must create this restart job.':'This built-in fix is unavailable for this case.'),
                'central mint rejects the overdue body for everyone and deferred restart without a person');
        }
        check(denied(fn()=>mp_job_insert($p,1,null,'cmd',$deferred)) && denied(fn()=>mp_job_insert($p,1,1,'cmd',$fix['body'])),
            'a different shell cannot bypass either catalog restriction');
        $saved = static fn(string $body): string => str_replace("\n", " \t\r\n", str_replace("\r\n", "\n", $body))."\r\n ";
        check(denied(fn()=>mp_job_insert($p,1,null,'powershell',$saved($deferred)))
            && denied(fn()=>mp_job_insert($p,1,1,'powershell',$saved($fix['body']))),
            'saving a copy cannot bypass either catalog restriction');
        check(mp_job_insert($p,1,1,'powershell',$deferred)>0,'a person can still use the deferred restart tool');
    });
    $window(false); $refused('auto outside the maintenance window mints no job');
    $window(true);
    $p->exec('UPDATE maintenance_windows SET ends_at=UTC_TIMESTAMP()+INTERVAL 2 MINUTE WHERE id=1');
    $refused('an active window ending before the five-minute warning expires cannot authorize the reboot');
    $p->exec('UPDATE maintenance_windows SET ends_at=UTC_TIMESTAMP()+INTERVAL 2 HOUR WHERE id=1');
    check(empty($dispatch(true,1,3)['ok']),'another approved automation cannot run the disabled repair');
    if ($mode==='card') {
        $level('propose'); $window(false);
        $refused('propose outside the window cannot dispatch directly without an exact approval');
        westy_repair_step($p,$session());
        check($jobs()===0 && !$cards() && $attempt()===null,'the disabled recipe offers no approval card or job');
        // Simulate an outstanding card from before the repair was retired.
        $fp=mp_locked_fingerprint('automation',mp_lock_row($p,'automations',$aid),$fix);
        westy_queue_propose($p,$item(),'recipe',$aid,$fix['body'],'Historical approval',$fp);
        $card=$cards()[0];
        check(str_contains($card['impact'],'A person must restart this computer.'),'the card leaves the restart to a person');
        westy_queue_decide($p,$queue,1,'admin',(int)$card['id'],$card['script_sha256'],true);
        $patch('never');
        try { westy_queue_approval_step($p,$item()); $denial=false; }
        catch (WestyQueueRefused $e) { $denial=$e->reason==='needs_human'; }
        check($denial && $jobs()===0 && $cards()[0]['status']==='approved','a real exact human approval cannot override client never');
        $patch('if_required');
        try { westy_queue_approval_step($p,$item()); $denial=false; }
        catch (WestyQueueRefused $e) { $denial=$e->reason==='needs_human'; }
        check($denial && $jobs()===0 && $cards()[0]['status']==='approved','even a permitted policy and exact approval cannot dispatch');
    } else {
        westy_repair_step($p,$session());
        check(!$cards() && $jobs()===0 && $attempt()===null,'auto in maintenance creates neither a card nor a job');
    }
    $seedRestart();
} else {
    $level('auto');
    check($dispatch(true)['ok'],'the independently approved '.$mode.' control is eligible outside a window');
    $window(true); $refused('a maintenance window still prevents dispatch for '.$mode);
    $window(false);
    check($dispatch()['ok'],'the same '.$mode.' control dispatches after the window closes');
}
$run=(int)$attempt()['automation_run_id'];
$q=$p->prepare('SELECT job_id FROM automation_runs WHERE id=?'); $q->execute([$run]); $job=(int)$q->fetchColumn();
check($job>0 && $jobs()===1 && ($mode!=='card' || ($cards()[0]['status']==='consumed' && (int)$cards()[0]['job_id']===$job)),
    'one exact fix is bound to this case and any consumed approval');
if ($mode==='auto') {
    $retry=$dispatch(true);
    check($retry===['ok'=>false,'reason'=>'safety_blocked'] && $jobs()===1,'retry cannot resume an old restart');
    $second=$dispatch(true,1,3);
    check($second===['ok'=>false,'reason'=>'safety_blocked'] && $jobs()===1,'another approved automation is blocked before rolling limits');
}
// The poll first checks the v2 decision and then checks the separate execution receipt.
$trial(static function() use ($p,$job,$aid,$fix,$window,$restart):void {
    $window(true);
    $c=self_healing_v2_claim_context_lock($p,$job,1);
    $gates=automation_approval_claim_gates_locked($p,$aid,$c['approval_fingerprint']);
    $now=time(); $gates['master_enabled']=automation_enabled();
    $gates['maintenance_active']=self_healing_v2_maintenance_active($p,$aid,1,$now);
    $v2=self_healing_v2_claim_decision($c,$gates,$now,$fix['body']);
    check($v2['allow']===$restart && $v2['reason_code']===($restart?'ok':'claim_maintenance'),
        'the independent poll gate sees real provenance and preserves maintenance for every control');
});
$trial(static function() use ($restart,$mode,$p,$job,$window,$patch):void {
    if ($mode==='card') $patch('never');
    else $window(!$restart);
    check(!repair_execution_claim($p,$job,1),'claim checks changed '.($mode==='card'?'patch policy':'maintenance').' before delivery for '.$mode);
});
if ($restart) {
    $window(true);
    $trial(static function() use ($p,$job,$setOs):void {
        $setOs->execute(['Windows Server 2022',tenant_require(),1]);
        check(!repair_execution_claim($p,$job,1),'a queued overdue repair cannot restart a newly identified server');
    });
    $trial(static function() use ($p,$job,$setOs):void {
        $setOs->execute(['Windows',tenant_require(),1]);
        check(!repair_execution_claim($p,$job,1),'a queued overdue repair cannot restart a computer reporting the fallback');
    });
    foreach ([$serverOs, '{', '{}', null] as $badInventory) {
        $trial(static function() use ($p,$job,$inventory,$badInventory):void {
            $p->exec('DELETE FROM inventory WHERE agent_id=1');
            if ($badInventory !== null) $inventory->execute([$badInventory]);
            check(!repair_execution_claim($p,$job,1),'a queued overdue repair rechecks current inventory');
        });
    }
}
$p->beginTransaction();
check(repair_execution_claim($p,$job,1)===!$restart,'only the non-restart controls can pass claim in an allowed window for '.$mode);
$q=tenant_query($p,"SELECT action_class FROM ai_actions WHERE tenant_id=? AND job_id=? AND phase='delivered'",[1,$job]);
check($q->fetchColumn()===($restart?false:$recipe['action_class']),'only a delivered job is charged to its actual class');
if ($restart) {
    check($p->query('SELECT status FROM jobs WHERE id='.$job)->fetchColumn()==='expired'
        && (int)$p->query("SELECT COUNT(*) FROM repair_executions WHERE refused_at IS NOT NULL AND delivered_at IS NULL AND job_id=".$job)->fetchColumn()===1
        && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='repair_refused'")->fetchColumn()>0,
        'old restart is expired and audited at pickup');
    $p->rollBack();
    // The remaining scenarios concern delivery that already happened before retirement.
    $p->prepare('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=?')->execute([$job]);
} else $p->commit();
$trial(static function() use ($p,$w,$window,$restart,$mode,$job):void {
    $window(true);
    $p->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$job]);
    $decision=westy_repair_reconcile($p,$w);
    check($decision['state']==='failed' && $decision['reason']==='authority_or_ownership_changed',
        'reconcile an undecided '.$mode.' attempt inside a still-open maintenance window');
});
if (!$restart) {
    $trial(static function() use ($p,$w,$job):void {
        $p->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$job]);
        check(westy_repair_reconcile($p,$w)['state']==='dispatched','outside maintenance the same control retains authority');
    });
    return;
}

$prestate='MP-PRESTATE-V1 {"kind":"restart_pending","cbs_pending":true,"wu_pending":false,"uptime_days":19,"active_sessions":0,"installer_busy":false}';
$stamp=static fn(int $time):string=>gmdate('Y-m-d H:i:s',$time);
$history=static function(int $hours,int $days) use ($p,$run,$job,$rule,$prestate,$stamp,$mode):void {
    $now=time();
    $finish=$now-$hours*3600;
    $resolved=$finish+3600;
    // Hour 25 is the last hourly check inside the 25h15m evidence bound. It is still fresh at hour 26.
    $last=min($now,$finish+25*3600);
    $p->prepare('UPDATE westy_diag_sessions SET created_at=? WHERE id=1')->execute([$stamp($finish-180)]);
    $p->prepare('UPDATE westy_alert_queue_items SET started_at=? WHERE id=1')->execute([$stamp($finish-180)]);
    foreach (['automation_runs'=>'id','automation_run_outcomes'=>'automation_run_id','westy_repair_attempts'=>'automation_run_id'] as $table=>$id) {
        $p->prepare("UPDATE $table SET created_at=? WHERE $id=?")->execute([$stamp($finish-60),$run]);
    }
    $p->prepare('UPDATE repair_executions SET created_at=?,delivered_at=?,expires_at=? WHERE job_id=? AND delivered_at IS NOT NULL')
        ->execute([$stamp($finish-60),$stamp($finish-30),$stamp($finish+240),$job]);
    if ($mode==='card') {
        $p->prepare("UPDATE westy_queue_approvals SET created_at=?,decided_at=?,expires_at=? WHERE job_id=? AND status='consumed'")
            ->execute([$stamp($finish-120),$stamp($finish-65),$stamp($finish+600),$job]);
    }
    $p->prepare("UPDATE jobs SET created_at=?,queued_at=?,picked_at=?,finished_at=?,status='done',exit_code=0,output=? WHERE id=?")
        ->execute([$stamp($finish-60),$stamp($finish-60),$stamp($finish-30),$stamp($finish),$prestate,$job]);
    $p->prepare("UPDATE alerts SET opened_at=?,status='resolved',resolved_at=? WHERE id=1")->execute([$stamp($finish-7200),$stamp($resolved)]);
    $p->prepare("INSERT INTO alert_state(agent_id,rule_key,breach_level,last_val,last_eval_at) VALUES(1,?,'none',?,?)")
        ->execute([$rule,$days,$stamp($resolved)]);
    foreach (['job_done','verification_pending','healed'] as $expected) {
        check(self_healing_v2_outcome_reconcile_one($p,$run,$resolved)['state']===$expected,'ordinary v2 history reaches '.$expected);
    }
    for ($time=$resolved; $time<=$last; $time+=3600) repair_observation_record($p,1,$rule,'none',(float)$days,$stamp($time));
    $p->prepare('UPDATE alert_state SET last_eval_at=? WHERE agent_id=1 AND rule_key=?')->execute([$stamp($last),$rule]);
};
$trial(static function() use ($p,$w,$run,$job,$event,$attempt,$jobs):void {
    $p->prepare('UPDATE automation_run_outcomes SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE automation_run_id=?')->execute([$run]);
    $p->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=?")->execute([$job]);
    $decision=westy_repair_reconcile($p,$w);
    check($decision['state']==='failed' && $decision['reason']==='authority_or_ownership_changed'
        && $event()['action']==='escalate' && $jobs()===1 && $attempt()['rollback_job_id']===null,
        'lost delivery result escalates without a retry or undo');
});
$trial(static function() use ($p,$w,$job,$run,$prestate,$event,$attempt,$jobs):void {
    $p->prepare('UPDATE automation_run_outcomes SET created_at=UTC_TIMESTAMP()-INTERVAL 3 MINUTE WHERE automation_run_id=?')->execute([$run]);
    $p->prepare("UPDATE jobs SET status='error',picked_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE,finished_at=UTC_TIMESTAMP(),exit_code=1,output=? WHERE id=?")
        ->execute([$prestate."\nUntrusted-device-explanation",$job]);
    $next=westy_repair_reconcile($p,$w);
    $note=$event(); $r=$attempt();
    check($next['state']==='failed' && $note['action']==='escalate' && $r['rollback_reason']==='restart_not_reversible'
        && $r['prestate_state']==='captured' && $r['rollback_job_id']===null && $jobs()===1
        && str_contains($note['summary'],'Windows did not confirm scheduling the restart.')
        && !str_contains($note['summary'],'Untrusted-device-explanation'),'exit one records closed facts and the fixed server explanation');
});
foreach ([
    ['healthy',13,0,null,'verified'],
    ['too few hours of healthy observations',12,0,null,'observing'],
    ['healthy at final reconciliation',26,0,null,'verified'],
    ['flag still pending',26,1,null,'failed'],
    ['missed hourly check',26,0,"DELETE FROM repair_observations WHERE observed_at=(
        SELECT last_eval_at - INTERVAL 6 HOUR FROM alert_state WHERE agent_id=1 AND rule_key='custom_restart_overdue_days:Windows')",'failed'],
    ['missing receipt',13,0,'UPDATE repair_executions SET delivered_at=NULL WHERE job_id='.$job,'failed'],
] as [$name,$elapsed,$days,$mutation,$state]) {
    $trial(static function() use ($p,$w,$window,$history,$name,$elapsed,$days,$mutation,$state,$attempt,$event,$fix,$diag):void {
        $window(false);
        $history($elapsed,$days);
        if ($mutation!==null) $p->exec($mutation);
        $current=$attempt();
        $e=westy_repair_evidence($p,$w,$current);
        $samples=$p->prepare('SELECT observed_at,healthy FROM repair_observations WHERE generation=? AND observed_at>? ORDER BY observed_at');
        $samples->execute([$e['generation'],$e['finished_at']]);
        $e['samples']=$samples->fetchAll(PDO::FETCH_ASSOC);
        $recovery=westy_repair_recovery($current,$e,time());
        check($recovery['state']===$state,$name.' historical monitoring still reaches '.$state);
        if ($name==='healthy') {
            foreach (['alert_status'=>'open','outcome_state'=>'verification_pending'] as $key=>$value) {
                check(westy_repair_recovery($current,array_replace($e,[$key=>$value]),time())['state']==='observing',
                    'a complete zero span still waits for '.$key);
            }
            $r=$p->query("SELECT * FROM repair_executions WHERE owner_kind='automation'")->fetch();
            $j=$p->query('SELECT id,payload FROM jobs WHERE id='.(int)$r['job_id'])->fetch();
            $a=$p->query('SELECT * FROM agents WHERE id=1')->fetch();
            $i=westy_queue_item_for_session($p,1);
            $run=(int)$attempt()['automation_run_id'];
            check(westy_queue_service_observation_matches($p,$i,$r,$j,$a,$run),'resolved alert admits its own delivered restart');
            foreach ([
                [array_replace($i,['rule_key'=>'custom_restart_overdue_days:Other']),$r,$j,$run],
                [array_replace($i,['alert_id'=>42]),$r,$j,$run],
                [$i,array_replace($r,['generation'=>(int)$r['generation']+1]),$j,$run],
                [$i,$r,array_replace($j,['id'=>77]),$run], [$i,$r,$j,$run+1],
            ] as [$otherItem,$otherReceipt,$otherJob,$otherRun]) {
                check(!westy_queue_service_observation_matches($p,$otherItem,$otherReceipt,$otherJob,$a,$otherRun),
                    'another rule, case, receipt generation, job or run cannot borrow the resolution');
            }
            check(westy_queue_print_verify_agent($p,westy_queue_active($p),$diag['body'])===null
                && westy_queue_print_verify_agent($p,westy_queue_active($p),$fix['body'])===null,
                'the retired recipe grants no scheduling exception during observation');
        }
        check($attempt()['state']==='dispatched','fresh undecided attempt for '.$name);
        $decision=westy_repair_reconcile($p,$w);
        $action=$event()['action'] ?? null;
        $reason=match ($name) {
            'flag still pending'=>'recovery_not_verified', 'missed hourly check'=>'recovery_window_incomplete', default=>null
        };
        check($decision['state']==='failed' && $decision['reason']==='authority_or_ownership_changed' && $action==='escalate',
            $name.' loses repair authority and escalates even with historical evidence');
        if ($reason!==null) check($recovery['reason']===$reason,$name.' retains the original monitoring evidence');
    });
}
if ($mode==='auto') {
    // No competing job, hourly charge, cooldown or per-automation history for automation 3.
    // Only the age of automation 2's reservation changes. Neither preview decides the original case.
    foreach ([86100,86700] as $age) {
        $reserved=time()-$age;
        $p->prepare('UPDATE automation_runs SET created_at=? WHERE id=?')->execute([$stamp($reserved),$run]);
        $p->prepare('UPDATE automation_run_outcomes SET created_at=? WHERE automation_run_id=?')->execute([$stamp($reserved),$run]);
        $p->prepare('UPDATE repair_executions SET created_at=?,delivered_at=?,expires_at=? WHERE job_id=?')
            ->execute([$stamp($reserved),$stamp($reserved+20),$stamp($reserved+300),$job]);
        $p->prepare("UPDATE jobs SET created_at=?,queued_at=?,picked_at=?,finished_at=?,status='done',exit_code=0,output=? WHERE id=?")
            ->execute([$stamp($reserved),$stamp($reserved),$stamp($reserved+20),$stamp($reserved+30),$prestate,$job]);
        $second=$dispatch(true,1,3);
        check($second===['ok'=>false,'reason'=>'safety_blocked'] && $jobs()===1 && $attempt()['state']==='dispatched',
            "independent approval remains blocked at age $age seconds without issuing another job");
    }
}
echo "PASS restart-overdue $mode ($pass checks)\n";
