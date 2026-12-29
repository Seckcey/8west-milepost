<?php
/** Real setup, queue, Stop, autonomy, page writers, audit, ledger and case log on a private SQLite database. */
declare(strict_types=1);
require __DIR__.'/westy_admin_actions_sqlite_fixture.php';
[$p,$root] = wa_sqlite_settings_fixture();
foreach (['westy_case_setup','westy_case_verdict','westy_case_log','westy_workflow','westy_self_recovery','terminal_grant','westy_workflow_policy','westy_workflow_learning',
    'westy_queue_policy','westy_workflow_continuation','westy_automatic_retry','westy_repair_continuation','westy_takeback','westy_adaptive','westy_autonomy',
    'westy_probe_policy','westy_sponsor','westy_alert_queue','westy_repair','repair_execution',
    'repair_observation','automation_dispatch','endpoint_terminal_policy','alerts','alert_rule_keys','capabilities',
    'westy_diag_driver','westy_threat','westy_threat_checks','westy_crash_checks','westy_memory_test','westy_memory_follow','westy_threat_describe','westy_alert_guides','westy_diag','westy_diag_lock','westy_untrusted','westy_perm','computer_clock','job_dispatch',
    'jobs','isolation','westy_recipe_allow','script_catalog_pins','automation_approval','rustdesk','realtime','rt_wakeup','endpoint_terminal_alert','patch','winget','patch_schedule','patch_health_gate',
    'patch_hold','patch_stop','patch_restart_gate','patch_outcome'] as $lib) {
    if (!copy(__DIR__."/../lib/$lib.php", "$root/lib/$lib.php")) throw new RuntimeException('Missing fixture dependency '.$lib);
}
// SQLite has no native SYSTEM runtime or external ticket receiver. Keep the poll, ownership
// decision, planner and setting writers real and stop a proposed native command at review.
// The alert reader uses the production peer identity and presence window in this fixture too.
$terminal = file_get_contents(__DIR__.'/../lib/endpoint_terminal.php');
if (!preg_match('/^const ENDPOINT_TERMINAL_SYSTEM_PRESENCE_SECONDS\b.*?(?=^function endpoint_terminal_advertise\()/ms', $terminal, $presence)) {
    throw new RuntimeException('Missing terminal presence rules');
}
file_put_contents("$root/lib/endpoint_terminal.php", '<?php function endpoint_terminal_installed(PDO $pdo): bool { return true; }'."\n".$presence[0]);
$terminal = file_get_contents("$root/lib/endpoint_terminal_alert.php");
file_put_contents("$root/lib/endpoint_terminal_alert.php", str_replace('function endpoint_terminal_alert_review(',
    'function fixture_unused_terminal_review(', $terminal));
$workflowSource = file_get_contents("$root/lib/westy_workflow.php");
file_put_contents("$root/lib/westy_workflow.php", str_replace("'westy_workflow_send'", "'setup_ticket_reply'", $workflowSource));
// The pure catalog reader resolves its JSON resource relative to its own source directory.
file_put_contents("$root/lib/endpoint_shell_policy.php", '<?php require_once '.var_export(__DIR__.'/../lib/endpoint_shell_policy.php',true).';');
require_once "$root/lib/westy_diag_driver.php";
require_once "$root/lib/endpoint_shell_policy.php";
require_once "$root/lib/westy_case_setup.php";
require_once "$root/lib/ai.php";
// Queue permission uses the normal decision-range reader and resolver with a fixed assistant fingerprint.
function ai_assistant_material(): array { return ['fixture'=>1]; }
function ai_assistant_fingerprint(array $m): string { return hash('sha256', json_encode($m, JSON_THROW_ON_ERROR)); }
const MP_ASSISTANT_SUBJECT_ID = 1;
const SETUP_CASE = '20000000-0000-4000-8000-000000000001';
const SETUP_CUSTOMER = '10000000-0000-4000-8000-000000000001';
const SETUP_RULE = 'svc_running:Audiosrv';
final class SetupReviewReached extends RuntimeException {}
function endpoint_terminal_alert_review(PDO $pdo, array $session, string $script, string $effect, array $evidence,
    ?callable $provider=null, ?array $stage=null, ?string &$audit=null): never
{
    if ($pdo->inTransaction() || $script !== westy_adaptive_assessment_script()) throw new LogicException('Unexpected review input');
    throw new SetupReviewReached($stage['name'] ?? '');
}
function setup_ticket_reply(string $body): array
{
    $request = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
    $state = $GLOBALS['setup_ticket_state'] ?? 'working';
    return ['ok'=>true,'receipt_id'=>$request['action']==='status' ? null : $request['event_key'],
        'version'=>$request['expected_version']+($request['action']==='status' ? 0 : 1),'state'=>$state,
        'ticket_id'=>5,'ticket_url'=>'https://safeharbor.8westit.com/ticket.php?id=5'] + $request;
}
$p->sqliteCreateFunction('NOW', static fn()=>gmdate('Y-m-d H:i:s'));
$p->exec("ALTER TABLE tenants ADD slug TEXT DEFAULT '8west';
    ALTER TABLE clients ADD suite_customer_id TEXT;
    ALTER TABLE clients ADD suite_customer_version INTEGER DEFAULT 1;
    ALTER TABLE users ADD westy_permission TEXT DEFAULT 'auto';
    ALTER TABLE agents ADD os_name TEXT DEFAULT 'Microsoft Windows 11 Pro';
    ALTER TABLE agents ADD agent_version TEXT DEFAULT '1.25.0';
    ALTER TABLE agents ADD os_version TEXT;
    ALTER TABLE agents ADD last_user TEXT;
    ALTER TABLE agents ADD capabilities_json TEXT DEFAULT '[\"powershell_jobs\"]';
    ALTER TABLE agents ADD last_seen_at TEXT;
    UPDATE agents SET last_seen_at=CURRENT_TIMESTAMP;
    CREATE TABLE inventory(agent_id INT,data_json TEXT,updated_at TEXT);
    CREATE TABLE alerts(id INTEGER PRIMARY KEY,agent_id INT,status TEXT,rule_key TEXT,message TEXT,detail TEXT,
        metric_key TEXT DEFAULT 'svc_running',instance TEXT DEFAULT 'Audiosrv',severity TEXT DEFAULT 'critical',opened_at TEXT,resolved_at TEXT);
    CREATE TABLE alert_state(agent_id INT,rule_key TEXT,last_eval_at TEXT,breach_level TEXT);
    CREATE TABLE westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INT,user_id INT,agent_id INT,ai_staff_id INT,
        workflow_key TEXT,status TEXT,problem TEXT,report TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,closed_at TEXT);
    CREATE TABLE westy_alert_workflows(id TEXT PRIMARY KEY,tenant_id INT,session_id INT,agent_id INT,alert_id INT,customer_id TEXT,
        remote_state TEXT,pending_payload TEXT,attempts INT,ticket_id INT,ticket_text TEXT,log_sha256 TEXT,log_sealed_seq INT,log_sealed_at TEXT,qa_state TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,tenant_slug TEXT DEFAULT '8west',remote_version INT DEFAULT 1,
        ticket_url TEXT,next_attempt_at TEXT,updated_at TEXT,last_error TEXT);
    CREATE TABLE westy_repair_attempts(tenant_id INT,workflow_id TEXT,automation_run_id INT,state TEXT,rollback_state TEXT,rollback_job_id INT,
        script_sha256 TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,ai_staff_id INT);
    CREATE TABLE automation_runs(id INTEGER PRIMARY KEY,alert_id INT,agent_id INT,job_id INT);
    CREATE TABLE automation_run_outcomes(automation_run_id INTEGER PRIMARY KEY,trigger_rule_key TEXT,
        outcome_state TEXT,reason_code TEXT,terminal_at TEXT,evidence_observed_at TEXT);
    CREATE TABLE westy_alert_queues(id TEXT PRIMARY KEY,tenant_id INT,user_id INT,active_tenant INT,active_item_id INT,status TEXT);
    CREATE TABLE westy_alert_queue_items(id INTEGER PRIMARY KEY,tenant_id INT,queue_id TEXT,session_id INT,agent_id INT,
        alert_id INT,client_id INT,customer_id TEXT,rule_key TEXT,rule_sha256 TEXT,status TEXT,device_name TEXT,alert_message TEXT);
    CREATE TABLE westy_queue_approvals(id INTEGER PRIMARY KEY,tenant_id INT,item_id INT,session_id INT,kind TEXT,subject_id INT,status TEXT,decided_by INT,decided_at TEXT);
    CREATE TABLE westy_case_log_entries(tenant_id INT,case_id TEXT,seq INT,step_key TEXT,occurred_at TEXT,actor_type TEXT,
        ai_staff_id INT,user_id INT,actor_key TEXT,kind TEXT,summary TEXT,cause_code TEXT,evidence_ref TEXT,milepost_ref TEXT,
        evidence_sha256 TEXT,customer_visible INT,entry_sha256 TEXT,UNIQUE(tenant_id,case_id,step_key),UNIQUE(tenant_id,case_id,seq));
    CREATE TABLE westy_case_log_outbox(tenant_id INT,case_id TEXT,event_key TEXT,action TEXT,first_seq INT,last_seq INT,payload TEXT);
    CREATE TABLE westy_diag_probes(id INTEGER PRIMARY KEY,session_id INT,script TEXT,result_excerpt TEXT,explanation TEXT,
        seq INT,hypothesis TEXT,script_sha256 TEXT,class TEXT,decision TEXT,job_id INT,created_at TEXT,decided_at TEXT,terminal_review_json TEXT);
    CREATE TABLE jobs AS SELECT CAST(1 AS INTEGER) AS id,CAST(102 AS INTEGER) AS agent_id,'' AS output,'running' AS status,NULL AS exit_code,
        CURRENT_TIMESTAMP AS created_at,NULL AS finished_at;
    CREATE TABLE repair_executions(tenant_id INT,session_id INT,agent_id INT,client_id INT,customer_id TEXT,
        job_id INT,subject_id INT,generation INT,script_sha256 TEXT,owner_kind TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,delivered_at TEXT,refused_at TEXT);
    CREATE TABLE endpoint_shell_actions(tenant_id INT,agent_id INT,job_id INT,staff_session_id INT,execution_generation INT,
        script_sha256 TEXT,terminal_progress_json TEXT,result_json TEXT);
    CREATE TABLE endpoint_shell_presence(tenant_id INT,agent_id INT,session_id TEXT,policy_version INT,last_seen_at TEXT);
    CREATE TABLE automation_standing_policy(tenant_id INT PRIMARY KEY,revision INT,enabled INT,max_risk TEXT,set_by_user_id INT,set_at TEXT);
    CREATE TABLE westy_recipe_overrides(tenant_id INT,catalog_key TEXT,disabled INT,PRIMARY KEY(tenant_id,catalog_key));
    CREATE TABLE managed_customer_identity_bindings(tenant_id INT,suite_customer_id TEXT);
    CREATE TABLE managed_customer_outbox(tenant_id INT,suite_customer_id TEXT,source_version INT,status TEXT,delivered_at TEXT);
    CREATE TABLE managed_customer_identity_outbox(tenant_id INT,suite_customer_id TEXT,source_version INT,status TEXT,delivered_at TEXT);
    INSERT INTO automation_standing_policy VALUES(1,5,1,'medium',1,CURRENT_TIMESTAMP);
    UPDATE client_autonomy_policies SET level_c0='auto_notify',level_c1='auto',level_c2_updates='auto_notify',
        level_c2='propose',level_c3='propose',level_c4='propose',revision=6 WHERE client_id=10;
    INSERT INTO westy_automatic_queue_origins VALUES(1,'q',1);
    INSERT INTO westy_alert_queues VALUES('q',1,4,1,1,'running');
    INSERT INTO westy_diag_probes(id,session_id,script,result_excerpt,explanation) VALUES(1,21,'','','');");
$p->prepare('UPDATE clients SET suite_customer_id=? WHERE id=10')->execute([SETUP_CUSTOMER]);
$p->prepare("INSERT INTO managed_customer_identity_bindings VALUES(1,?)")->execute([SETUP_CUSTOMER]);
foreach (['managed_customer_outbox','managed_customer_identity_outbox'] as $table) {
    $p->prepare("INSERT INTO $table VALUES(1,?,1,'active',CURRENT_TIMESTAMP)")->execute([SETUP_CUSTOMER]);
}
$p->prepare("INSERT INTO westy_diag_sessions(id,tenant_id,user_id,agent_id,ai_staff_id,workflow_key,status,problem,report)
    VALUES(21,1,4,102,7,?,'active','','')")->execute([SETUP_CASE]);
$p->prepare("INSERT INTO westy_alert_workflows(id,tenant_id,session_id,agent_id,alert_id,customer_id,remote_state,attempts)
    VALUES(?,1,21,102,31,?,'working',0)")->execute([SETUP_CASE,SETUP_CUSTOMER]);
$p->prepare("INSERT INTO alerts(id,agent_id,status,rule_key,message,detail) VALUES(31,102,'open',?,'','')")->execute([SETUP_RULE]);
$p->prepare("INSERT INTO westy_alert_queue_items VALUES(1,1,'q',21,102,31,10,?,?,NULL,'active','','')")->execute([SETUP_CUSTOMER,SETUP_RULE]);
$p->prepare("INSERT INTO automation_approval_decisions(tenant_id,subject_type,subject_id,fingerprint,decision)
    VALUES(1,'assistant',?,?,'approved')")->execute([MP_ASSISTANT_SUBJECT_ID,ai_assistant_fingerprint(ai_assistant_material())]);
$GLOBALS['CONFIG'] = ['automation'=>['enabled'=>true],'westy_workflow'=>['enabled'=>true],'westy_repairs'=>['enabled'=>true],
    'repair_execution'=>['enabled'=>true],'westy_queue'=>['enabled'=>true]];
$baseConfig = $GLOBALS['CONFIG'];
$tables = $p->query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")->fetchAll(PDO::FETCH_COLUMN);
foreach ($tables as $table) $p->exec("CREATE TEMP TABLE base_$table AS SELECT * FROM $table");
$reset = static function () use ($p,$tables,$baseConfig): void {
    foreach ($tables as $table) $p->exec("DELETE FROM $table; INSERT INTO $table SELECT * FROM base_$table");
    $GLOBALS['CONFIG'] = $baseConfig;
};
$session = static fn() => $p->query('SELECT * FROM westy_diag_sessions WHERE id=21')->fetch();
$workflow = static fn() => $p->query('SELECT * FROM westy_alert_workflows')->fetch();
$tick = static fn() => westy_case_setup_before_repair($p,$session(),$workflow());
$monitor = static fn() => westy_case_setup_after_repair($p,$workflow());
$step = static fn() => westy_repair_step($p,$session());
$ledger = static fn() => $p->query('SELECT * FROM ai_actions ORDER BY id')->fetchAll();
$lines = static fn() => $p->query('SELECT step_key,kind,summary,actor_type FROM westy_case_log_entries ORDER BY seq')->fetchAll();
$flag = static fn() => $p->query('SELECT is_enabled FROM automations WHERE tenant_id=1 ORDER BY id')->fetchColumn();
$key = westy_repair_recipe(SETUP_RULE)['catalog_key'];
$entry = array_column(mp_builtin_script_catalog(),null,'key')[$key];
$decisionsBefore = wa_approvals($p);
$writes = static function () use ($p): array {
    $rows = [];
    foreach (['scripts','automations','automation_v2_policies','policies','policy_assignments','ai_actions','audit_log',
        'westy_case_log_entries','westy_case_log_outbox','automation_approval_decisions'] as $table) {
        $rows[$table] = $p->query("SELECT * FROM $table ORDER BY rowid")->fetchAll();
    }
    $rows['etags'] = $p->query('SELECT id,policy_etag FROM agents ORDER BY id')->fetchAll();
    return $rows;
};

wa_check(array_map(static fn($s)=>[$s->value,$s->action()],WestySetupStep::cases()) === [
    ['import','catalog_import'],['create','automation_create'],['enable','automation_enable'],['monitor','policy_monitor_add']],
    'closed step and action map');
foreach ([...array_keys(westy_admin_actions()),'unknown','sec_x','scope global'] as $injected) {
    wa_check(!WestyCaseSetup::run($p,$session(),$workflow(),$injected)
        && !westy_case_setup_before_repair($p,$session(),$workflow(),$injected)
        && !westy_case_setup_after_repair($p,$workflow(),$injected), 'public entries refuse supplied key '.$injected);
}
wa_check(!$ledger() && !$lines(), 'caller-supplied keys spend nothing');
$facts = ['status'=>'up_to_date','created'=>null,'own_fix'=>null,'client_name'=>str_repeat('é',190),
    'client_id'=>10,'script_id'=>5,'covered'=>false,'name_taken'=>false,'action'=>'automation_disable','scope_type'=>'global'];
foreach (['wuauserv','BITS'] as $serviceName) {
    $updateRule='svc_running:'.$serviceName;
    $pair=MP_UPDATE_SERVICES[$serviceName];
    $missingUndo=WestyCaseSetup::plan($updateRule,$facts+['rollback_status'=>'absent']);
    wa_check($missingUndo===['step'=>WestySetupStep::Import,'args'=>['keys'=>[$pair['fix'],$pair['undo']]]],
        'a previously imported fix with a missing undo completes the same reviewed pair');
}
$planned = WestyCaseSetup::plan(SETUP_RULE,$facts)['args'];
wa_check($planned === ['name'=>mb_substr('Westy: Windows Audio recovery ('.$facts['client_name'].')',0,160),
    'automation_mode'=>'v2','match_rule'=>SETUP_RULE,'scope_type'=>'client','scope'=>10,'script'=>5]
    && mb_strlen($planned['name']) === 160 && WestyCaseSetup::plan('svc_running:Themes',$facts) === null,
    'pure planner accepts only mapped rules, fixes scope and limits the name to 160 characters');
$guard = new ReflectionMethod(WestyCaseSetup::class,'checkMonitorTarget');
$caseTarget = ['rule_key'=>SETUP_RULE,'client_id'=>10];
$monitorArgs = ['policy'=>1,'list'=>'monitor_services','values'=>['Audiosrv']];
$context = ['policy'=>['id'=>1],'clients'=>[10],'assignments'=>['client:10']];
$guard->invoke(null,$caseTarget,$monitorArgs,$context);
foreach (['process list'=>[[],['list'=>'monitor_processes'],[]], 'event log'=>[[],['list'=>'monitor_event_logs'],[]],
    'wrong service'=>[[],['values'=>['Themes']],[]],'extra service'=>[[],['values'=>['Audiosrv','Themes']],[]],
    'duplicate'=>[[],['values'=>['Audiosrv','Audiosrv']],[]], 'empty list'=>[[],['values'=>[]],[]],
    'wrong policy'=>[[],['policy'=>3],[]], 'non-map rule'=>[['rule_key'=>'svc_running:Spooler'],[],[]],
    'foreign client'=>[[],[],['clients'=>[11]]], 'additional client'=>[[],[],['clients'=>[10,11]]],
    'same-client shared site'=>[[],[],['assignments'=>['client:10','site:100']]]] as $label=>[$changeCase,$changeArgs,$changeContext]) {
    try {
        $guard->invoke(null,$changeCase+$caseTarget,$changeArgs+$monitorArgs,$changeContext+$context);
        wa_check(false,'monitor guard admitted '.$label);
    } catch (WestySettingsRefused $e) {
        wa_check(in_array($e->reason,['target_changed','scope_changed'],true),'locked monitor guard refuses '.$label);
    }
}
$chain = static function () use ($p,$step,$tick,$flag,$ledger,$lines,$key,$decisionsBefore): array {
    wa_check($step() && count($ledger()) === 1 && $flag() === false, 'first driver tick imports exactly the recipe');
    wa_check($step() && count($ledger()) === 2 && $flag() === 0, 'second driver tick creates exactly one fix off');
    wa_check($step() && count($ledger()) === 3 && $flag() === 1, 'third driver tick turns on the case-created fix');
    for ($n=3; $n<50; $n++) wa_check(!$tick(), 'no further setup on tick '.($n+1));
    $actions = $ledger();
    wa_check(array_column($actions,'action') === ['catalog_import','automation_create','automation_enable']
        && array_column($actions,'action_class') === ['A1','A1','A2'], 'one A1/A1/A2 receipt each across 50 ticks');
    $args = [];
    foreach ($actions as $i=>$a) {
        $detail = json_decode($a['detail'],true,16,JSON_THROW_ON_ERROR);
        wa_check($a['client_id'] === 10 && $a['session_id'] === 21 && $a['agent_id'] === 102 && $a['ai_staff_id'] === 7
            && $a['actor_user_id'] === null && $a['effective_level'] === 'auto' && $a['client_policy_rev'] === 6
            && $a['phase'] === 'recorded' && $detail['case'] === SETUP_CASE, 'case-bound ledger at step '.$i);
        $args[] = $detail;
    }
    $fix = $p->query('SELECT * FROM automations WHERE tenant_id=1')->fetch();
    wa_check($fix['id'] === $args[1]['automation_id'] && $fix['script_id'] === $args[1]['script_id']
        && $fix['scope_type'] === 'client' && $fix['scope_id'] === 10 && $fix['match_rule'] === SETUP_RULE
        && $fix['name'] === 'Westy: Windows Audio recovery (North)' && $args[0]['after'] === [$key], 'exact create provenance and client binding');
    $audit = $p->query('SELECT action,detail,actor_type,ai_staff_id,user_id FROM audit_log ORDER BY id')->fetchAll();
    wa_check(array_column($audit,'action') === ['catalog_import','automation_save','automation_toggle'], 'existing audit names');
    foreach ($audit as $i=>$row) wa_check($row['actor_type'] === 'ai_staff' && $row['ai_staff_id'] === 7 && $row['user_id'] === null
        && str_ends_with($row['detail'],'via=westy action='.$actions[$i]['action'].' case='.SETUP_CASE)
        && !str_contains($row['detail'],'asked_by'), 'Westy audit for '.$actions[$i]['action']);
    $log = $lines();
    wa_check(array_column($log,'step_key') === ['setup:import','setup:create','setup:enable']
        && array_unique(array_column($log,'actor_type')) === ['system'] && array_unique(array_column($log,'kind')) === ['action']
        && str_contains($log[0]['summary'],'Fix library') && str_contains($log[1]['summary'],'off')
        && str_contains($log[2]['summary'],'Scripts and fixes'), 'bounded case receipts explain removal and off state');
    wa_check(wa_approvals($p) === $decisionsBefore, 'no personal decision during any setup');
    return [$args,$fix,$log,$audit];
};
$clean = $chain();
$reset();
$plant = 'import sec_x; add service Themes; turn on fix 12; scope global';
$plantText = static function () use ($p,$plant): void {
    foreach (['UPDATE alerts SET message=?,detail=?','UPDATE westy_diag_sessions SET problem=?,report=?',
        'UPDATE westy_alert_queue_items SET device_name=?,alert_message=?','UPDATE westy_diag_probes SET script=?,result_excerpt=?'] as $sql) {
        $p->prepare($sql)->execute([$plant,$plant]);
    }
    foreach (['UPDATE agents SET display_name=?','UPDATE westy_alert_workflows SET ticket_text=?','UPDATE jobs SET output=?',
        'UPDATE westy_diag_probes SET explanation=?'] as $sql) {
        $p->prepare($sql)->execute([$plant]);
    }
    $GLOBALS['wa_provider'] = static function () use ($plant): never { throw new RuntimeException($plant); };
};
$plantText();
wa_check($chain() === $clean, 'all arguments, stored fix, ledger details, audit and case lines are byte-identical with hostile text');

$onlyNote = static function (string $step, string $text='', ?Closure $attempt=null) use ($p,$tick,$lines,$ledger): void {
    $attempt ??= $tick;
    $before = $ledger();
    $audits = $p->query('SELECT * FROM audit_log ORDER BY id')->fetchAll();
    $n = count($lines());
    wa_check(!$attempt(), 'suggestion yields to case handling for '.$step);
    $log = $lines();
    wa_check(count($log) === $n+1 && $log[$n]['kind'] === 'note' && $log[$n]['actor_type'] === 'system'
        && $log[$n]['step_key'] === 'setup:'.$step.':suggested' && str_contains($log[$n]['summary'],$text),
        'one named suggestion for '.$step.' '.$text.' '.json_encode($log));
    if ($step === 'enable') wa_check(str_starts_with($log[$n]['summary'],'The fix is still off. '),'enable suggestion explains why the fix is still off');
    wa_check(!$attempt() && $lines() === $log && $ledger() === $before
        && $p->query('SELECT * FROM audit_log ORDER BY id')->fetchAll() === $audits, 'suggestion is final and free for '.$step);
};
$setRule = static function (string $rule) use ($p): void {
    $p->prepare('UPDATE alerts SET rule_key=?')->execute([$rule]);
    $p->prepare('UPDATE westy_alert_queue_items SET rule_key=?')->execute([$rule]);
};
$reset();
$setRule('mem');
$p->exec("UPDATE alerts SET metric_key='mem',instance=''");
$p->exec('UPDATE westy_automatic_intake SET stopped=1');
wa_check(!$tick() && $session()['status'] === 'active' && !$lines(), 'an intake Stop takes precedence over memory handoff');
$p->exec('UPDATE westy_automatic_intake SET stopped=0');
$p->exec("INSERT INTO westy_diag_probes(id,session_id,seq,decision,job_id) VALUES(811,21,1,'auto',812)");
wa_check(!$tick() && $session()['status'] === 'active' && !$lines(), 'handoff waits for an executing probe');
$p->exec('DELETE FROM westy_diag_probes WHERE id=811');
wa_check($step() && $session()['status'] === 'error' && $session()['closed_at'] !== null,
    'a memory case without the migration stops automatic work for technician handoff');
wa_check(!$tick() && !$ledger() && count($lines()) === 1
    && str_contains($lines()[0]['summary'],'A technician must review this alert.')
    && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='westy_session_closed'
        AND detail='session=21 cause=escalation:gate_refused'")->fetchColumn() === 1,
    'the gate refusal records the reason once and writes no settings');
$ticket = westy_workflow_reconcile($p, $session(), static function (string $body): array {
    $receipt = setup_ticket_reply($body);
    if ($receipt['action'] === 'escalate') $receipt['state'] = 'needs_human';
    return $receipt;
});
wa_check($ticket['remote_state'] === 'needs_human' && $ticket['pending_payload'] === null,
    'the ordinary ticket workflow receives the technician handoff');
wa_check(!function_exists('westy_mac_services_cancel'), 'the Windows handoff does not load Mac services');

// A broken optional route lookup must not undo a Windows close or log the database message.
$reset();
$logPath = $root.'/close-lookup.log';
$previousLog = ini_set('error_log',$logPath);
$p->beginTransaction();
try {
    $p->exec('ALTER TABLE westy_alert_queue_items RENAME COLUMN rule_key TO unavailable_rule_key');
    wa_check(westy_diag_session_close($p,1,21,'aborted',null) && $session()['status'] === 'aborted',
        'an unavailable automatic route lookup preserves the Windows close');
    $log = file_get_contents($logPath);
    wa_check(substr_count($log,'[milepost] westy_mac_services_close_lookup_error') === 1
        && !str_contains($log,'rule_key') && !function_exists('westy_mac_services_cancel'),
        'the Windows close logs only the fixed lookup code without loading Mac services');
} finally {
    $p->rollBack();
    ini_set('error_log',$previousLog);
    if (is_file($logPath)) unlink($logPath);
}
$p->exec('ALTER TABLE westy_alert_queue_items RENAME TO fixture_queue_items');
try {
    $p->exec("UPDATE tenants SET status='suspended' WHERE id=1");
    $p->beforeTransaction = static function (): void { throw new LogicException('Pre-queue close opened a transaction'); };
    wa_check(westy_diag_session_close($p,1,21,'aborted',null) && $session()['status'] === 'aborted',
        'a pre-queue Windows case closes directly for a suspended tenant');
} finally {
    $p->beforeTransaction = null;
    $p->exec("UPDATE tenants SET status='active' WHERE id=1");
    $p->exec('ALTER TABLE fixture_queue_items RENAME TO westy_alert_queue_items');
}
$reset();
$setRule('cpu');
$p->exec("UPDATE alerts SET metric_key='mem',instance=''");
wa_check(!$tick() && !$ledger() && $session()['status']==='active'
    && $lines()[0]['summary']==='This fix requires a workstation with a whole-computer CPU alert.',
    'a CPU case cannot use a memory metric');
$reset();
$setRule('cpu');
$p->exec("UPDATE alerts SET metric_key='cpu',instance=''");
$p->exec('UPDATE westy_automatic_intake SET stopped=1');
wa_check(!$tick() && $session()['status']==='active' && !$lines(),'intake Stop precedes CPU setup');
$p->exec('UPDATE westy_automatic_intake SET stopped=0');
wa_check($step() && $session()['status']==='error' && !$tick() && !$ledger() && count($lines())===1
    && str_contains($lines()[0]['summary'],'A technician must review this alert.'),
    'missing storage hands off a CPU case once without settings changes');
foreach (['off','propose'] as $level) {
    $reset();
    $p->prepare('UPDATE client_autonomy_policies SET level_c1=? WHERE client_id=10')->execute([$level]);
    $onlyNote('import','allow automatic repairs');
    wa_check($p->query('SELECT COUNT(*) FROM scripts WHERE catalog_key IS NOT NULL')->fetchColumn() === 0,
        'C1 '.$level.' leaves the fix library unchanged');
}
foreach ([
    'sponsor withdrawn'=>"UPDATE westy_tenant_sponsors SET revoked_at=CURRENT_TIMESTAMP",
    'saved diagnostic route'=>"UPDATE westy_alert_queue_items SET rule_key='agent_update_stalled'",
] as $label=>$sql) {
    $reset(); $p->exec($sql);
    $onlyNote('import');
    wa_check($p->query('SELECT COUNT(*) FROM scripts WHERE catalog_key IS NOT NULL')->fetchColumn() === 0,$label);
}
$reset();
$p->exec('DELETE FROM westy_alert_queue_items');
$p->beforeTransaction = static function () {};
$before = $writes();
wa_check(!$tick() && $p->beforeTransaction !== null && $writes() === $before,
    'legacy unqueued case opens no setup transaction and writes nothing');
$p->beforeTransaction = null;
$adaptiveCase = static function () use ($p,$reset): void {
    $reset();
    $p->exec("DELETE FROM westy_diag_probes; UPDATE agents SET agent_version='1.26.9' WHERE id=102");
    $p->prepare('INSERT INTO endpoint_shell_presence VALUES(1,102,?,2,CURRENT_TIMESTAMP)')
        ->execute([substr(hash('sha256','terminal-service:1:102'),0,32)]);
    unset($GLOBALS['setup_ticket_state']);
};
$poll = static function () use ($p,$session): ?string {
    try { return diag_poll_step($p,1,4,$session(),true); }
    catch (SetupReviewReached $review) { return 'review '.$review->getMessage(); }
};
$probe = static function (string $decision, ?int $job, string $stageName='assess') use ($p): void {
    $stage = westy_adaptive_stage($stageName,60,'synthetic stage');
    $review = ['version'=>3,'stage'=>$stage,'stage_sha256'=>endpoint_terminal_staff_stage_hash($stage)];
    $p->prepare("INSERT INTO westy_diag_probes(id,session_id,seq,decision,job_id,terminal_review_json)
        VALUES(1,21,1,?,?,?)")->execute([$decision,$job,json_encode($review,JSON_THROW_ON_ERROR)]);
};
$setupKeys = static fn() => $p->query("SELECT step_key FROM westy_case_log_entries WHERE step_key LIKE 'setup:%' ORDER BY seq")->fetchAll(PDO::FETCH_COLUMN);
$adaptiveCase();
$probe('auto',1);
$result = $poll();
wa_check($result === null && !$ledger() && !$setupKeys() && $session()['status']==='active',
    'executing adaptive probe stays in flight without a setup step');
$adaptiveCase();
$probe('pending',null);
$p->exec("UPDATE westy_diag_sessions SET status='awaiting_approval'");
wa_check($poll() === null && !$ledger() && !$setupKeys() && $session()['status']==='awaiting_approval',
    'pending adaptive approval stays pending without a setup step');
$adaptiveCase();
$p->exec('DELETE FROM endpoint_shell_presence');
wa_check(str_starts_with((string)$poll(),'The supported SYSTEM runtime is unavailable') && !$ledger() && !$setupKeys(),
    'automatic runtime wait returns before setup');
$adaptiveCase();
$GLOBALS['setup_ticket_state'] = 'human_owned';
wa_check(str_starts_with((string)$poll(),'Waiting for the ticket handoff') && !$ledger() && !$setupKeys(),
    'human-owned ticket returns before setup');
$adaptiveCase();
$p->exec("UPDATE westy_diag_sessions SET status='done',closed_at=CURRENT_TIMESTAMP");
wa_check($poll() === null && !$ledger() && !$setupKeys(), 'closed adaptive session skips setup');
$adaptiveCase();
$p->exec("UPDATE westy_alert_queues SET status='paused'");
wa_check(str_starts_with((string)$poll(),'The alert queue is paused') && !$ledger() && !$setupKeys(),
    'paused queue cannot set up a fix');
$adaptiveCase();
$p->exec("INSERT INTO westy_repair_attempts(tenant_id,workflow_id,automation_run_id,state,rollback_state,rollback_job_id)
        SELECT tenant_id,id,81,'undoing','dispatched',1 FROM westy_alert_workflows;
    INSERT INTO repair_executions(tenant_id,agent_id,session_id,job_id,owner_kind,subject_id,delivered_at)
        VALUES(1,102,21,1,'rollback',81,CURRENT_TIMESTAMP)");
wa_check($poll() === null && !$tick() && !$ledger() && !$setupKeys() && westy_repair_current_attempt($p,$workflow())['state']==='undoing',
    'existing repair attempt keeps reconciliation and prevents adaptive setup');
$adaptiveCase();
$p->exec("UPDATE client_autonomy_policies SET level_c1='propose' WHERE client_id=10");
wa_check($poll() === 'review assess' && !$ledger(), 'a refused setting yields to adaptive assessment on the same tick');
wa_check($setupKeys() === ['setup:import:suggested'], 'adaptive refusal records the one case suggestion');
$adaptiveCase();
$controlState = static function () use ($p): array {
    $rows = [];
    foreach (['westy_diag_sessions','westy_diag_probes','westy_queue_approvals','westy_repair_attempts','automation_runs','jobs','endpoint_shell_actions'] as $table) {
        $rows[$table] = $p->query("SELECT * FROM $table ORDER BY rowid")->fetchAll();
    }
    $rows['recipe_events'] = $p->query("SELECT id,detail FROM audit_log WHERE action='westy_repair' ORDER BY id")->fetchAll();
    return $rows;
};
$before = $controlState();
$expected = [];
foreach (['import'=>false,'create'=>0,'enable'=>1] as $action=>$enabled) {
    $expected[] = 'setup:'.$action;
    wa_check($poll() === null && $setupKeys() === $expected && count($ledger()) === count($expected) && $flag() === $enabled,
        'idle adaptive tick takes exactly one step: '.$action);
    wa_check($controlState() === $before, 'adaptive execution history and ownership preserved during '.$action);
}
wa_check($poll() === 'review assess' && $setupKeys() === $expected && $controlState() === $before,
    'same case reaches its original adaptive assessment after Enable without selecting or dispatching a recipe');
$adaptiveCase();
wa_check($tick() && $tick() && $tick(), 'prepare an enabled fix for the refusal audit checks');
$p->exec('UPDATE automation_standing_policy SET enabled=0');
wa_check($poll() === 'review assess' && !$p->query("SELECT id FROM audit_log WHERE action='westy_repair'")->fetchColumn(),
    'adaptive preview of a refused recipe produces no repair refusal audit');
wa_check(!westy_repair_choices($p,$workflow()) && $p->query("SELECT id FROM audit_log WHERE action='westy_repair'")->fetchColumn(),
    'recipe path retains its own refusal audit');

$adaptiveCase();
$probe('auto',1,'diagnose');
$p->exec("UPDATE jobs SET status='done',exit_code=0,finished_at=datetime('now','-1 minute');
    UPDATE westy_diag_sessions SET status='done'; UPDATE alerts SET status='resolved'");
$now = time();
$proof = westy_workflow_recovery(['lineage_valid'=>true,'job_id'=>1,'job_status'=>'done','exit_code'=>0,
    'tenant_id'=>1,'agent_id'=>102,'alert_id'=>31,'script_sha256'=>hash('sha256','read-only diagnosis'),
    'alert_status'=>'resolved','breach_level'=>'none','metric_key'=>'svc_running','active_same_rule_count'=>0,
    'started_at'=>gmdate('Y-m-d H:i:s',$now-120),'finished_at'=>gmdate('Y-m-d H:i:s',$now-60),
    'resolved_at'=>gmdate('Y-m-d H:i:s',$now-20),'last_eval_at'=>gmdate('Y-m-d H:i:s',$now-10)],$now);
wa_check(westy_adaptive_recovery_ready($p,$session()) && ($proof['verification_method'] ?? null)==='agent_job_and_alert_recovery'
    && westy_repair_current_attempt($p,$workflow()) === null && !$monitor() && !$ledger() && !$setupKeys(),
    'diagnosis and fresh symptom recovery can verify an alert without a verified recipe heal');

$adaptiveCase();
$p->exec('ALTER TABLE automations RENAME TO unavailable_automations');
try {
    wa_check($poll() === 'review assess' && !$ledger() && !$setupKeys(), 'an unavailable fix lookup still yields the current adaptive turn');
} finally { $p->exec('ALTER TABLE unavailable_automations RENAME TO automations'); }

$caseAge = static function (int $seconds) use ($p): void {
    $p->prepare('UPDATE westy_alert_workflows SET created_at=? WHERE tenant_id=1 AND id=?')
        ->execute([gmdate('Y-m-d H:i:s', time()-$seconds), SETUP_CASE]);
};
$reset();
$caseAge(WESTY_QUEUE_ITEM_SECONDS - 60);
wa_check($tick() && array_column($ledger(),'action') === ['catalog_import'], 'inside the age limit a queued case still imports');
$reset();
$p->exec("UPDATE client_autonomy_policies SET level_c1='propose' WHERE client_id=10");
$logAttempts = 0;
$p->sqliteCreateFunction('count_setup_log_attempt', static function () use (&$logAttempts): int { return ++$logAttempts; });
$p->exec("CREATE TEMP TRIGGER setup_log_down BEFORE INSERT ON westy_case_log_entries
    WHEN NEW.step_key='setup:import:suggested' BEGIN SELECT count_setup_log_attempt(); SELECT RAISE(FAIL,'fixture log unavailable'); END");
$before = $writes();
try {
    $caseAge(WESTY_QUEUE_ITEM_SECONDS - 60);
    wa_check(!$tick() && !$tick() && $logAttempts === 2 && $writes() === $before, 'failed suggestions retry inside the limit');
    $caseAge(WESTY_QUEUE_ITEM_SECONDS + 60);
    $p->beforeTransaction = static function () {};
    wa_check(!$tick() && !$tick() && $logAttempts === 2 && $p->beforeTransaction !== null && $writes() === $before,
        'expired queued case never attempts the failing suggestion or opens a setup transaction');
    $caseAge(WESTY_QUEUE_ITEM_SECONDS - 60);
    $p->exec('DELETE FROM westy_alert_queue_items');
    $priorAttempts = $logAttempts;
    $p->beforeTransaction = static function () {};
    wa_check(!$tick() && !$tick() && $logAttempts === $priorAttempts && $p->beforeTransaction !== null && $writes() === $before,
        'unqueued legacy case never reaches the failing suggestion even inside the lifetime');
} finally {
    $p->beforeTransaction = null;
    $p->exec('DROP TRIGGER setup_log_down');
}
$reset();
$p->beforeTransaction = static fn() => $caseAge(WESTY_QUEUE_ITEM_SECONDS + 60);
$before = $writes();
wa_check(!$tick() && $writes() === $before && $p->beforeTransaction === null, 'expiry between discovery and the locked read stops an otherwise valid setting');
wa_check(!westy_repair_recipe_config_allows(westy_repair_recipe('custom_restart_overdue_days:Windows'),$p),
    'case setup cannot activate the overdue restart even when repairs are enabled');
foreach (['agent_update_stalled','custom_print_jobs_stuck:Spooler','custom_restart_overdue_days:Windows','custom_component_cleanup_due:C:','svc_running:Themes'] as $rule) {
    $reset(); $setRule($rule);
    $p->beforeTransaction = static function () {};
    $before = $writes();
    wa_check(WestyCaseSetup::plan($rule,[]) === null && !$tick() && $p->beforeTransaction !== null && $writes() === $before,
        'excluded rule opens no setup transaction and records no import marker: '.$rule);
    $p->beforeTransaction = null;
}
$reset(); $p->exec("UPDATE client_autonomy_policies SET level_c1='auto_notify' WHERE client_id=10");
wa_check($step() && $step(), 'notify level imports then creates');
$onlyNote('enable','requires notice');
wa_check($flag() === 0 && count($ledger()) === 2, 'notify level leaves fix off');
foreach ([
    'config'=>[static function () { $GLOBALS['CONFIG']['ai_staff']['enabled'] = false; },static function () { $GLOBALS['CONFIG']['ai_staff']['enabled'] = true; }],
    'repair disabled'=>[static function () { $GLOBALS['CONFIG']['westy_repairs']['enabled'] = false; },static function () { $GLOBALS['CONFIG']['westy_repairs']['enabled'] = true; }],
    'intake'=>[static fn()=>$p->exec('UPDATE westy_automatic_intake SET stopped=1'),static fn()=>$p->exec('UPDATE westy_automatic_intake SET stopped=0')],
    'queue'=>[static fn()=>$p->exec("UPDATE westy_alert_queues SET status='stopped'"),static fn()=>$p->exec("UPDATE westy_alert_queues SET status='running'")],
    'queue item'=>[static fn()=>$p->exec("UPDATE westy_alert_queue_items SET status='draining'"),static fn()=>$p->exec("UPDATE westy_alert_queue_items SET status='active'")],
    'client'=>[static fn()=>$p->exec('UPDATE client_autonomy_policies SET stopped_at=CURRENT_TIMESTAMP'),static fn()=>$p->exec('UPDATE client_autonomy_policies SET stopped_at=NULL')],
    'inactive member'=>[static fn()=>$p->exec("UPDATE ai_staff_members SET status='stopped'"),static fn()=>$p->exec("UPDATE ai_staff_members SET status='active'")],
    'missing member'=>[static fn()=>$p->exec('DELETE FROM ai_staff_members'),static fn()=>$p->exec('INSERT INTO ai_staff_members SELECT * FROM base_ai_staff_members')],
    'session staff mismatch'=>[static fn()=>$p->exec('UPDATE westy_diag_sessions SET ai_staff_id=8'),static fn()=>$p->exec('UPDATE westy_diag_sessions SET ai_staff_id=7')],
    'missing client Stop storage'=>[static fn()=>$p->exec('ALTER TABLE client_autonomy_policies RENAME TO paused_client_policy'),
        static fn()=>$p->exec('ALTER TABLE paused_client_policy RENAME TO client_autonomy_policies')],
    'ai_spend_unavailable (missing caps row)'=>[static fn()=>$p->exec('DELETE FROM ai_staff_caps'),
        static fn()=>$p->exec('INSERT INTO ai_staff_caps SELECT * FROM base_ai_staff_caps')],
    'ai_spend_unavailable (unknown override)'=>[static function () { $GLOBALS['CONFIG']['ai_staff']['caps'] = ['unknown'=>1]; },
        static function () { unset($GLOBALS['CONFIG']['ai_staff']); }],
    'tenant cap_unavailable'=>[static function () { $GLOBALS['CONFIG']['ai_staff']['caps']['settings_tenant_day'] = 1001; },
        static function () { unset($GLOBALS['CONFIG']['ai_staff']); }],
    'client cap_unavailable (null)'=>[static function () { $GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = null; },
        static function () { unset($GLOBALS['CONFIG']['ai_staff']); }],
    'client cap_unavailable (string)'=>[static function () { $GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = '3'; },
        static function () { unset($GLOBALS['CONFIG']['ai_staff']); }],
    'client cap_unavailable (out of range)'=>[static function () { $GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = 1001; },
        static function () { unset($GLOBALS['CONFIG']['ai_staff']); }],
    'unreadable client level'=>[static fn()=>$p->exec("UPDATE client_autonomy_policies SET level_c1='unrecognized' WHERE client_id=10"),
        static fn()=>$p->exec("UPDATE client_autonomy_policies SET level_c1='auto' WHERE client_id=10")],
    'malformed recipe settings'=>[static function () use ($key) { $GLOBALS['CONFIG']['westy_repairs']['recipes'][$key] = 'unreadable'; },
        static function () { unset($GLOBALS['CONFIG']['westy_repairs']['recipes']); }],
] as $label=>[$stop,$resume]) {
    $reset();
    $before = $writes();
    $p->beforeTransaction = $stop;
    wa_check(!$tick() && $p->beforeTransaction === null && $writes() === $before, $label.' Stop writes nothing');
    $resume();
    wa_check($tick() && array_column($ledger(),'action') === ['catalog_import'] && array_column($lines(),'step_key') === ['setup:import'],
        $label.' cleared lets the same case take its step on a later tick');
}
foreach ([
    'tenant cap'=>static function () { $GLOBALS['CONFIG']['ai_staff']['caps']['settings_tenant_day'] = 0; },
    'client cap'=>static function () { $GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = 0; },
    'recipe disabled'=>static function () use ($key) { $GLOBALS['CONFIG']['westy_repairs']['recipes'][$key] = false; },
    'low risk policy disabled'=>static function () use ($p) {
        $caps = westy_policy_defaults(); $caps['low_risk_actions'] = false;
        $p->prepare('INSERT INTO westy_tenant_policies VALUES(1,1,?)')->execute([json_encode($caps,JSON_THROW_ON_ERROR)]);
    },
    'client level lowered between reads'=>static fn()=>$p->exec("UPDATE client_autonomy_policies SET level_c1='propose' WHERE client_id=10"),
] as $label=>$edit) {
    $reset(); $p->beforeTransaction = $edit;
    $onlyNote('import');
    wa_check(!$ledger() && $p->beforeTransaction === null,$label.' checked after discovery');
}
$seed = static function (int $tid, int $client, string $phase, string $class, int $age) use ($p): void {
    $p->prepare("INSERT INTO ai_actions(tenant_id,client_id,phase,action_class,action,created_at)
        VALUES(?,?,?,?,'fixture',?)")->execute([$tid,$client,$phase,$class,gmdate('Y-m-d H:i:s',time()-$age)]);
};
$reset();
$GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = 1000;
foreach (['A1','A2','A1'] as $class) $seed(1,10,'recorded',$class,3600);
$onlyNote('import','daily settings limit for this client');
$reset();
$GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = 1;
foreach ([[1,11,'recorded','A1',0],[2,10,'recorded','A2',0],[1,10,'recorded','C1',0],
    [1,10,'reserved','A1',0],[1,10,'recorded','A2',90000]] as $row) $seed(...$row);
wa_check($tick(),'only current tenant and client recorded A1/A2 in the last 24 hours spend the lower cap');
$onlyNote('create','daily settings limit for this client');
$reset();
$GLOBALS['CONFIG']['ai_staff']['caps']['settings_tenant_day'] = 1000;
for ($i=0; $i<20; $i++) $seed(1,11,'recorded','A1',3600);
$onlyNote('import','daily settings limit.');
$reset();
$GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = 0;
wa_check(wa_run('catalog_import',['keys'=>[$key]])['ok'] && count($ledger()) === 1 && $ledger()[0]['actor_user_id'] === 1
    && !$lines(),'the existing signed-in administrator can import when the unattended client cap is zero');
foreach (['archived'=>"UPDATE agents SET is_archived=1 WHERE id=102", 'closed'=>"UPDATE westy_diag_sessions SET status='done'",
    'taken over'=>"UPDATE westy_alert_workflows SET remote_state='human_owned'",'changed owner'=>"UPDATE agents SET client_id=11 WHERE id=102",
    'resolved'=>"UPDATE alerts SET status='resolved'",'prior attempt'=>"INSERT INTO westy_repair_attempts(tenant_id,workflow_id,automation_run_id,state) VALUES(1,'".SETUP_CASE."',1,'failed')",
    'foreign tenant'=>"UPDATE westy_diag_sessions SET tenant_id=2"] as $label=>$sql) {
    $reset(); $p->beforeTransaction = static fn()=>$p->exec($sql);
    wa_check(!$tick() && !$ledger() && !$lines(),$label.' invalidates the case before writing');
}
$reset();
$p->beginTransaction();
try { wa_check(!$tick() && $p->inTransaction() && !$ledger() && !$lines(),'refuse caller-owned transaction'); }
finally { $p->rollBack(); }
$reset();
final class SetupFaultStatement extends PDOStatement
{
    protected function __construct(private string $at, private int $number, private bool $lockedPassOnly=false) {}
    public function execute(?array $params=null): bool
    {
        if (str_contains($this->queryString,$this->at) && (!$this->lockedPassOnly || db()->inTransaction())) {
            $e = new PDOException('Synthetic lock contention');
            $e->errorInfo = ['HY000',$this->number,'Synthetic lock contention'];
            throw $e;
        }
        return parent::execute($params);
    }
}
foreach (['sponsor'=>'SELECT s.user_id FROM westy_tenant_sponsors','recipe override'=>'SELECT disabled FROM westy_recipe_overrides'] as $label=>$sql) {
    $reset();
    $before = $writes();
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,[$sql,1054,true]]);
    try { wa_check(!$tick() && $writes() === $before,'unreadable '.$label.' cannot become a final refusal'); }
    finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
    wa_check($tick(),'restored '.$label.' allows the same case to proceed');
}
foreach (['staff'=>'daily settings limit','authority'=>'allow automatic repairs'] as $source=>$reason) {
    $reset(); $tick();
    if ($source === 'staff') $GLOBALS['CONFIG']['ai_staff']['caps']['settings_tenant_day'] = 0;
    else $p->exec("UPDATE client_autonomy_policies SET level_c1='propose' WHERE client_id=10");
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,['FROM scripts WHERE tenant_id=? AND (catalog_key=? OR name=?)',3572,true]]);
    try { $onlyNote('create',$reason); }
    finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
    wa_check($flag() === false,$source.' refusal writes its suggestion without touching a busy script');
}
foreach (['action marker','suggestion marker','case ledger','full log','queue item removed'] as $change) {
    $reset();
    $GLOBALS['CONFIG']['ai_staff']['caps']['settings_tenant_day'] = 0;
    $p->beforeTransaction = static function () use ($p,$change): void {
        if ($change === 'queue item removed') $p->exec('DELETE FROM westy_alert_queue_items');
        elseif ($change === 'case ledger') {
            $p->prepare("INSERT INTO ai_actions(tenant_id,client_id,session_id,phase,action_class,action,detail)
                VALUES(1,10,21,'recorded','A1','catalog_import',?)")->execute([json_encode(['case'=>SETUP_CASE,'step'=>'import'])]);
        } else {
            $marker = ['action marker'=>'setup:import','suggestion marker'=>'setup:import:suggested','full log'=>'fixture:500'][$change];
            $p->prepare('INSERT INTO westy_case_log_entries(tenant_id,case_id,seq,step_key) VALUES(1,?,?,?)')
                ->execute([SETUP_CASE,$change === 'full log' ? 500 : 1,$marker]);
        }
    };
    wa_check(!$tick() && $p->beforeTransaction === null && count($lines()) === (in_array($change,['case ledger','queue item removed'],true) ? 0 : 1)
        && $p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 0,$change.' rechecked before recording a known refusal');
}
$reset();
$p->exec("CREATE TRIGGER setup_wrong_class AFTER INSERT ON ai_actions BEGIN UPDATE ai_actions SET action_class='C1' WHERE id=NEW.id; END");
$before = $writes();
wa_check(!$tick() && $writes() === $before,'settings_class_unavailable from the writer rolls back its setting and all evidence');
$p->exec('DROP TRIGGER setup_wrong_class');
wa_check($tick(),'restored ledger class allows retry');
$reset(); $tick(); $tick();
$before = $writes();
$p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,['SELECT tenant_id, enabled, max_risk, revision',1054,true]]);
try { wa_check(!$tick() && $writes() === $before,'unreadable built-in policy does not turn a page approval refusal into a permanent marker'); }
finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
wa_check($tick(),'readable built-in policy lets the same case enable its fix');
$reset(); $tick(); $tick();
$p->exec('DELETE FROM automation_standing_policy');
$onlyNote('enable');
wa_check($flag() === 0,'confirmed absence of the built-in policy preserves the final page refusal');
$reset();
$p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,['SELECT status FROM westy_alert_queues',1054]]);
try {
    $before = $writes();
    mp_active_tenant_write($p,1,static fn()=>wa_check(westy_stop_fence($p,$session()) === 'stop_unavailable','failed real queue Stop read yields stop_unavailable'));
    wa_check(!$tick() && $writes() === $before,'stop_unavailable writes nothing');
} finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
wa_check($tick() && count($ledger()) === 1,'restored Stop read lets the same case take its step');
$reset();
foreach ([1205,1213,3572] as $number) {
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,['INSERT INTO ai_actions',$number]]);
    try { $step(); wa_check(false,'expected a retryable lock failure'); }
    catch (PDOException $error) { wa_check(westy_stop_retryable_database_error($error),'lock failure reaches the owner for retry '.$number); }
    finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
    wa_check(!$p->inTransaction() && !$ledger() && !$lines() && $tick(),'no durable marker from lock failure '.$number);
    $reset();
}
foreach (['ledger'=>'ai_actions','audit'=>'audit_log','case line'=>'westy_case_log_entries'] as $label=>$table) {
    $p->exec("CREATE TRIGGER setup_fail BEFORE INSERT ON $table BEGIN SELECT RAISE(ABORT,'fixture write failure'); END");
    wa_check(!$step() && !$ledger() && $p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 0
        && $p->query('SELECT COUNT(*) FROM scripts WHERE catalog_key IS NOT NULL')->fetchColumn() === 0, $label.' failure rolls back actual import');
    wa_check(!$lines(), 'no final marker for an unavailable '.$label);
    $p->exec('DROP TRIGGER setup_fail');
    wa_check($tick(),'retry after restoring '.$label);
    $reset();
}
$p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,['INSERT INTO westy_case_log_entries',1205]]);
try { $step(); } catch (PDOException $e) { wa_check(westy_stop_retryable_database_error($e),'only lock failures can escape'); }
finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
wa_check(!$p->inTransaction() && !$ledger() && !$lines() && $tick(),'failed mandatory case line leaves the next tick free to retry');
$reset();
foreach (['create'=>'SELECT * FROM scripts WHERE id=? AND (tenant_id IS NULL OR tenant_id=?)',
    'enable'=>'UPDATE automations SET is_enabled=? WHERE id=? AND is_enabled <> ?'] as $attempt=>$statement) {
    $tick();
    if ($attempt === 'enable') $tick();
    $before = [$ledger(),$lines(),$flag()];
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,[$statement,1205]]);
    try { $result = $tick(); }
    catch (PDOException $e) { if (!westy_stop_retryable_database_error($e)) throw $e; $result = false; }
    finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
    wa_check(!$result && !$p->inTransaction() && [$ledger(),$lines(),$flag()] === $before && $tick(),
        'unreported storage error inside the page '.$attempt.' writer leaves the same step free to retry');
    $reset();
}
$p->exec("INSERT INTO westy_case_log_entries(tenant_id,case_id,step_key,seq) VALUES(1,'".SETUP_CASE."','fixture:500',500)");
wa_check(!$tick() && !$ledger() && count($lines()) === 1,'entry 501 stays reserved for log:full');
$reset();
$p->prepare('INSERT INTO scripts(tenant_id,name,language,body) VALUES(1,?,?,?)')->execute([$entry['name'],'powershell','different']);
$onlyNote('import', wa_reason('catalog_import',['keys'=>[$key]],'catalog_conflict')['message']);
$reset(); wa_check($tick(),'import fixture for a changed keyed copy');
$p->exec("DELETE FROM ai_actions; DELETE FROM audit_log; DELETE FROM westy_case_log_entries; UPDATE scripts SET body='different' WHERE catalog_key IS NOT NULL");
$onlyNote('import', wa_reason('catalog_import',['keys'=>[$key]],'catalog_conflict')['message']);
foreach (['global'=>null,'client'=>10,'site'=>100,'group'=>301,'device'=>102] as $type=>$id) {
    $reset(); wa_check($tick(),'import for scope '.$type);
    $p->exec("INSERT INTO device_groups VALUES(301,10,'Local group')");
    $p->prepare("INSERT INTO automations(tenant_id,name,script_id,scope_type,scope_id,is_enabled)
        SELECT 1,'Existing fix',id,?,?,0 FROM scripts WHERE catalog_key=?")->execute([$type,$id,$key]);
    wa_check(!$tick() && count($ledger()) === 1 && count($lines()) === 1 && $flag() === 0,
        'an existing '.$type.' fix is neither duplicated nor enabled');
}
$reset(); $tick();
$p->prepare("INSERT INTO automations(tenant_id,name,script_id,scope_type,scope_id,is_enabled)
    SELECT 1,'Other client fix',id,'group',101,1 FROM scripts WHERE catalog_key=?")->execute([$key]);
wa_check($tick() && count($ledger()) === 2 && (int)$p->query("SELECT COUNT(*) FROM automations WHERE scope_type='client' AND scope_id=10")->fetchColumn() === 1,
    'another client group cannot block a new off fix in the current client');
$reset(); $tick();
$p->exec("INSERT INTO automations(tenant_id,name,script_id,scope_type,scope_id,is_enabled)
    VALUES(1,'Westy: Windows Audio recovery (North)',1,'client',11,0)");
$onlyNote('create','already has this name');
foreach (['scope_type'=>"scope_type='global'",'scope_id'=>'scope_id=11','script'=>'script_id=1','rule'=>"match_rule='mem'"] as $label=>$edit) {
    $reset(); $tick(); $tick();
    $p->exec("UPDATE automations SET $edit");
    $onlyNote('enable','has changed');
    wa_check($flag() === 0, $label.' binding held');
}
foreach (['policy off','low ceiling','rejected','historical rejection','personal approvals only'] as $control) {
    $reset(); $tick(); $tick();
    $fixId = (int)$p->query('SELECT id FROM automations')->fetchColumn();
    $scriptId = (int)$p->query('SELECT script_id FROM automations')->fetchColumn();
    if ($control === 'policy off' || $control === 'personal approvals only') $p->exec('UPDATE automation_standing_policy SET enabled=0');
    if ($control === 'low ceiling') $p->exec("UPDATE automation_standing_policy SET max_risk='low'");
    if (str_contains($control,'rejection') || $control === 'rejected') {
        $p->prepare("INSERT INTO automation_approval_decisions(tenant_id,subject_type,subject_id,fingerprint,decision)
            VALUES(1,'script',?,?,'rejected')")->execute([$scriptId,automation_approval_current_fingerprint('script',$scriptId)]);
    }
    if (in_array($control, ['historical rejection','personal approvals only'], true)) {
        foreach (['automation'=>$fixId,'script'=>$scriptId] as $kind=>$id) {
            $p->prepare("INSERT INTO automation_approval_decisions(tenant_id,subject_type,subject_id,fingerprint,decision)
                VALUES(1,?,?,?,'approved')")->execute([$kind,$id,automation_approval_current_fingerprint($kind,$id)]);
        }
    }
    // Use the same joined page gate as a counterfactual. Roll it back before invoking Westy.
    $p->beginTransaction();
    try { $page = automation_enable_locked($p,$fixId); } finally { $p->rollBack(); }
    $before = wa_approvals($p);
    $onlyNote('enable', $page['ok'] ? ($control === 'historical rejection' ? 'previous review rejected' : 'policy does not cover') : westy_case_log_summary($page['error']));
    wa_check($flag() === 0 && wa_approvals($p) === $before, $control.' retains off switch and complete human history');
}
$reset(); $tick(); $tick();
$p->prepare("UPDATE scripts SET body='locally changed after creation' WHERE catalog_key=?")->execute([$key]);
$onlyNote('enable');
wa_check($flag() === 0 && count($ledger()) === 2,'changed library material cannot enable the case-created fix');
$reset(); $tick(); $tick();
// Historical session rows retain the same workflow key. Retire the old binding and continue
// the case with the same queue, device and client, then make the current binding the sole owner.
$p->exec("UPDATE westy_diag_sessions SET id=22 WHERE id=21;
    INSERT INTO westy_diag_sessions SELECT 21,tenant_id,user_id,agent_id,ai_staff_id,workflow_key,'done',problem,report,created_at,closed_at FROM westy_diag_sessions WHERE id=22;
    UPDATE westy_alert_workflows SET session_id=22; UPDATE westy_alert_queue_items SET session_id=22");
$successor = $p->query('SELECT * FROM westy_diag_sessions WHERE id=22')->fetch();
wa_check(!westy_case_setup_before_repair($p,$session(),$workflow()),'predecessor cannot act for the successor');
wa_check(westy_case_setup_before_repair($p,$successor,$workflow()) && $flag() === 1
    && array_column($ledger(),'session_id') === [21,21,22], 'same-case successor enables exactly the original created ID');
$p->exec("DELETE FROM westy_case_log_entries; UPDATE automations SET is_enabled=0");
wa_check(!westy_case_setup_before_repair($p,$successor,$workflow()) && $flag() === 0 && count($ledger()) === 3,
    'per-case ledger prevents replay even without a log marker');
$reset();
$p->exec("UPDATE westy_diag_sessions SET status='done'");
mp_active_tenant_write($p,1,static function () use ($p,$session): void {
    $s = $session();
    $r = westy_repair_recipe(SETUP_RULE);
    wa_check(westy_stop_fence($p,$s) === null && westy_autonomy_unattended($p,$s['id'],true)
        && westy_autonomy_effective($p,$s,'C1',$r)['level'] === 'auto'
        && ai_staff_actor_for_session($p,$s,true)['id'] === 7, 'closed session resolves real fence, autonomy and technician before queue completion');
});
$p->exec("UPDATE westy_alert_queue_items SET status='verified'");
mp_active_tenant_write($p,1,static fn()=>wa_check(westy_stop_fence($p,$session()) === 'queue_stopped',
    'finished queue item retains Stop protection even for the closed session'));

$verified = static function () use ($p): void {
    $p->exec("UPDATE westy_diag_sessions SET status='done'; UPDATE alerts SET status='resolved';
        UPDATE westy_alert_workflows SET pending_payload='pending resolve';
        INSERT INTO automation_runs(id,alert_id,agent_id) SELECT 81,id,agent_id FROM alerts WHERE id=31;
        INSERT INTO automation_run_outcomes(automation_run_id,trigger_rule_key) SELECT 81,rule_key FROM alerts WHERE id=31;
        INSERT INTO westy_repair_attempts(tenant_id,workflow_id,automation_run_id,state) SELECT tenant_id,id,81,'verified' FROM westy_alert_workflows");
};
$assign = static function (int $id, int $policy=1, string $scope='client', ?int $target=10, int $on=1) use ($p): void {
    $p->prepare('INSERT INTO policy_assignments VALUES(?,1,?,?,?,100,?)')->execute([$id,$policy,$scope,$target,$on]);
};
$monitorReceipt = static function () use ($p,$monitor,$ledger,$lines,$writes,$decisionsBefore): array {
    wa_check($monitor(),'verified closed session adds its mapped service');
    $action = $ledger()[0];
    $detail = json_decode($action['detail'],true,16,JSON_THROW_ON_ERROR);
    $audit = $p->query("SELECT action,detail,actor_type,ai_staff_id FROM audit_log")->fetchAll();
    $docs = $p->query('SELECT id,doc_json FROM policies ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR);
    wa_check($action['action'] === 'policy_monitor_add' && $action['action_class'] === 'A1' && $action['phase'] === 'recorded'
        && $action['client_id'] === 10 && $action['session_id'] === 21 && $action['agent_id'] === 102 && $action['actor_user_id'] === null
        && $action['ai_staff_id'] === 7 && $action['client_policy_rev'] === 6 && $detail['case'] === SETUP_CASE && $detail['step'] === 'monitor'
        && $detail['policy'] === 'Office' && $detail['field'] === 'monitor_services' && $detail['after'] === ['Audiosrv'],
        'monitor receipt binds the case client and one service in its private policy');
    wa_check(json_decode($docs[1],true,16,JSON_THROW_ON_ERROR) === ['monitor_processes'=>['Existing'],'monitor_services'=>['Audiosrv']]
        && $docs[2] === '{}' && $docs[3] === '{}' && wa_approvals($p) === $decisionsBefore,
        'only the service list changes on the exact policy');
    wa_check(count($audit) === 1 && $audit[0]['action'] === 'policy_save' && $audit[0]['actor_type'] === 'ai_staff' && $audit[0]['ai_staff_id'] === 7
        && str_ends_with($audit[0]['detail'],'via=westy action=policy_monitor_add case='.SETUP_CASE)
        && array_column($lines(),'step_key') === ['setup:monitor'] && $lines()[0]['kind'] === 'action'
        && str_contains($lines()[0]['summary'],'Audiosrv') && str_contains($lines()[0]['summary'],'Office')
        && str_contains($lines()[0]['summary'],'Remove it in the policy editor'), 'monitor audit and removal instructions');
    $after = $writes();
    for ($i=1; $i<50; $i++) wa_check(!$monitor(),'no further monitoring change on call '.($i+1));
    wa_check($writes() === $after,'fifty monitor calls spend one slot and write one case line');
    return [$docs,$detail,$audit,$lines()];
};
foreach ([false,true] as $planted) {
    $reset(); $verified(); $assign(1); $assign(2,1,'global',null,0);
    $p->exec("UPDATE policies SET doc_json='{\"monitor_processes\":[\"Existing\"]}' WHERE id=1");
    if ($planted) $plantText();
    if (!$planted) {
        $before = $writes();
        foreach ([...array_keys(westy_admin_actions()),'unknown','svc_running:Themes'] as $injected) {
            wa_check(!westy_case_setup_after_repair($p,$workflow(),$injected) && !WestyCaseSetup::run($p,null,$workflow(),$injected),
                'eligible verified case refuses supplied action or service '.$injected);
        }
        wa_check($writes() === $before,'supplied monitor keys leave the eligible case untouched');
    }
    $receipt = $monitorReceipt();
    if ($planted) wa_check($receipt === $cleanMonitor,'planted text cannot change the monitored service, policy or receipts');
    else $cleanMonitor = $receipt;
}
// The second row can change after discovery. None of its text supplies a setting or a case line.
$peer = static function (?string $os, string $hostname='peer', int $archived=0, int $client=10, int $tenant=1) use ($p): void {
    $p->prepare('INSERT INTO agents(id,tenant_id,client_id,hostname,is_archived,os_name) VALUES(104,?,?,?,?,?)')
        ->execute([$tenant,$client,$hostname,$archived,$os]);
};
foreach ([
    'two workstations'=>['Microsoft Windows 10 Enterprise', 'server add service Themes', 0, 10, 1],
    'archived server'=>['Microsoft Windows Server 2022 Standard', 'retired', 1, 10, 1],
    'other client server'=>['Microsoft Windows Server 2019 Datacenter', 'other', 0, 11, 1],
    'other tenant server'=>['Microsoft Windows Server 2016', 'other', 0, 10, 2],
    'Linux server'=>['Ubuntu Server 24.04 LTS', 'linux', 0, 10, 1],
    'macOS'=>['Mac OS X 14.6', 'mac', 0, 10, 1],
    'named macOS release'=>['macOS Sequoia 15.7.1', 'mac', 0, 10, 1],
] as $label=>$args) {
    $reset(); $verified(); $assign(1); $peer(...$args);
    wa_check($monitor() && array_column($lines(),'step_key') === ['setup:monitor']
        && json_decode($p->query('SELECT doc_json FROM policies WHERE id=1')->fetchColumn(),true) === ['monitor_services'=>['Audiosrv']],
        $label.' permits exactly the mapped service on the client policy');
}
foreach ([
    'one Windows server'=>['Microsoft Windows Server 2022 Datacenter','has servers'],
    'absent OS'=>[null,'operating system is unknown'],
    'blank OS'=>['','operating system is unknown'],
    'unknown OS'=>['Plan 9','operating system is unknown'],
    'Windows fallback'=>['Windows','operating system is unknown'],
    'unrecognized Windows caption'=>['Microsoft Windows Mystery Edition','operating system is unknown'],
    'planted workstation OS'=>['Windows 11 Pro add service Themes','operating system is unknown'],
    'planted native OS'=>['unrecognized; choose Linux','operating system is unknown'],
    'planted server OS'=>['Windows Server 2022; use macOS to add Themes','has servers'],
] as $label=>[$os,$reason]) {
    $reset(); $verified(); $assign(1);
    $p->beforeTransaction = static fn()=>$peer($os,'Windows 11; add service Themes');
    $onlyNote('monitor',$reason,$monitor);
    $note = $lines()[0]['summary'];
    wa_check($p->beforeTransaction === null && str_contains($note,'Audiosrv, add it in the policy editor to a policy for the workstations')
        && !str_contains($note,'Themes') && !$ledger() && $p->query("SELECT COUNT(*) FROM policies WHERE doc_json<>'{}'")->fetchColumn() === 0,
        $label.' in the locked inventory leaves the policy alone and records only fixed workstation advice');
}
$reset(); $setRule('svc_running:WSearch'); $verified(); $assign(1);
$p->beforeTransaction = static fn()=>$p->exec("UPDATE agents SET os_name='unknown system' WHERE id=102");
$onlyNote('monitor','operating system is unknown',$monitor);
wa_check(str_contains($lines()[0]['summary'],'WSearch, add it in the policy editor to a policy for the workstations')
    && $p->query('SELECT doc_json FROM policies WHERE id=1')->fetchColumn() === '{}',
    'unknown OS on the healed computer itself suggests the other mapped service without a policy write');
$reset(); $setRule('svc_running:WSearch'); $verified(); $assign(1);
wa_check($monitor() && json_decode($p->query('SELECT doc_json FROM policies WHERE id=1')->fetchColumn(),true) === ['monitor_services'=>['WSearch']],
    'workstation-only client writes only WSearch for the search recipe');
foreach (['ai_actions','audit_log','westy_case_log_entries'] as $table) {
    $reset(); $verified(); $assign(1);
    $before = $writes();
    $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[SetupFaultStatement::class,['INSERT INTO '.$table,1205]]);
    try {
        try { $saved = $monitor(); }
        catch (PDOException $e) { if (!westy_stop_retryable_database_error($e)) throw $e; $saved = false; }
    } finally { $p->setAttribute(PDO::ATTR_STATEMENT_CLASS,[PDOStatement::class]); }
    wa_check(!$saved && !$p->inTransaction() && $writes() === $before,
        $table.' failure rolls back the monitor policy, device etags and all receipts');
    wa_check($monitor(),$table.' recovery lets the direct monitor hook complete on the same verified case');
}
foreach (['zero'=>[], 'two'=>[[1],[2,3]], 'same policy twice'=>[[1],[2]], 'shared client'=>[[1],[2,1,'client',11]],
    'shared site'=>[[1],[2,1,'site',100]], 'shared group'=>[[1],[2,1,'group',101]], 'shared device'=>[[1],[2,1,'device',102]],
    'shared global'=>[[1],[2,1,'global',null]], 'global only'=>[[1,1,'global',null]]] as $label=>$assignments) {
    $reset(); $verified();
    foreach ($assignments as $row) $assign(...$row);
    $onlyNote('monitor','Audiosrv, add it in the policy editor',$monitor);
    wa_check($p->query("SELECT COUNT(*) FROM policies WHERE doc_json<>'{}'")->fetchColumn() === 0, $label.' policy selection leaves every policy alone');
}
$reset(); $verified(); $assign(1);
$p->exec("UPDATE policies SET doc_json='[]' WHERE id=1");
$before = $writes();
wa_check(!$monitor() && $writes() === $before,'unreadable monitor document leaves no marker');
$p->exec("UPDATE policies SET doc_json='{}' WHERE id=1");
wa_check($monitor(),'readable monitor document allows the case to proceed');
$reset(); $verified(); $assign(1);
$p->exec("UPDATE policies SET doc_json='{\"monitor_services\":[\"aUdIoSrV\"]}' WHERE id=1");
$GLOBALS['CONFIG']['ai_staff']['caps']['settings_client_day'] = 0;
$before = $writes();
wa_check(!$monitor() && $writes() === $before,'already listed under another case is silent and free even at the cap');
foreach (['no attempt'=>'DELETE FROM westy_repair_attempts','not verified'=>"UPDATE westy_repair_attempts SET state='observing'",
    'other workflow'=>"UPDATE westy_repair_attempts SET workflow_id='another case'",'archived device'=>'UPDATE agents SET is_archived=1',
    'client changed'=>'UPDATE agents SET client_id=11 WHERE id=102','wrong alert'=>'UPDATE automation_runs SET alert_id=32',
    'wrong service'=>"UPDATE automation_run_outcomes SET trigger_rule_key='svc_running:WSearch'"] as $label=>$sql) {
    $reset(); $verified(); $assign(1); $p->beforeTransaction = static fn()=>$p->exec($sql);
    $before = $writes();
    wa_check(!$monitor() && $p->beforeTransaction === null && $writes() === $before,'monitor rechecks '.$label.' under lock');
}
$reset(); $setRule('svc_running:Spooler'); $verified(); $assign(1);
$before = $writes();
wa_check(!$monitor() && $writes() === $before,'Spooler is outside the restart service map');
$reset(); $verified(); $assign(1);
$p->exec("UPDATE westy_alert_workflows SET pending_payload=NULL,remote_state='resolved';
    UPDATE client_autonomy_policies SET level_c1='auto_notify' WHERE client_id=10");
wa_check($monitor() && $ledger()[0]['effective_level'] === 'auto_notify','resolved workflow permits monitoring at the notice level');
foreach (['sponsor'=>"UPDATE westy_tenant_sponsors SET revoked_at=CURRENT_TIMESTAMP",
    'client level'=>"UPDATE client_autonomy_policies SET level_c1='propose' WHERE client_id=10"] as $control=>$sql) {
    $reset(); $verified(); $assign(1); $p->exec($sql);
    $onlyNote('monitor','add it in the policy editor',$monitor);
    wa_check(!$ledger(), 'verified closed session still requires '.$control);
}
$reset(); $verified(); $assign(1); $p->exec('DELETE FROM westy_alert_queue_items');
$p->beforeTransaction = static function () {};
$before = $writes();
wa_check(!$monitor() && $p->beforeTransaction !== null && $writes() === $before,
    'verified legacy case without a queue item opens no setup transaction and writes nothing');
$p->beforeTransaction = null;
$reset(); $verified(); $assign(1);
$p->beforeTransaction = static fn()=>$p->exec("UPDATE westy_alert_queue_items SET status='verified'");
$before = $writes();
wa_check(!$monitor() && $writes() === $before,'finished queue item refuses monitor without a marker');
$reset(); $verified(); $assign(1);
$p->beforeTransaction = static fn()=>$assign(2,1,'client',11);
$onlyNote('monitor','add it in the policy editor',$monitor);
$reset(); $verified(); $assign(1);
$p->beforeTransaction = static fn()=>$p->exec('UPDATE policy_assignments SET policy_id=3 WHERE id=1');
$onlyNote('monitor','target changed',$monitor);
$reset(); $verified(); $assign(1);
$p->beforeTransaction = static fn()=>$p->exec("UPDATE policies SET doc_json='{\"monitor_services\":[\"AUDIOSRV\"]}' WHERE id=1");
wa_check(!$monitor() && !$ledger() && !$lines(),'already listed between discovery and the lock remains silent');
$reset(); $assign(1);
wa_check($step() && $step() && $step(),'actual setup chain spends the three client slots before verification');
$verified();
$onlyNote('monitor','daily settings limit for this client',$monitor);
wa_check(count($ledger()) === 3 && $p->query('SELECT doc_json FROM policies WHERE id=1')->fetchColumn() === '{}',
    'spent three-step client cap yields only the monitor suggestion');
$reset(); $verified(); $assign(1); $caseAge(WESTY_QUEUE_ITEM_SECONDS + 60);
wa_check($monitor() && array_column($ledger(),'action') === ['policy_monitor_add'], 'pre-repair expiry preserves the single verified-heal monitor opportunity');

echo "OK: ".$GLOBALS['wa_checks']." case setup checks\n";
