<?php
/** Real migrations, tenant transaction, rollout tick and scan handler on the disposable repair database. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP', true);
require __DIR__.'/repair_execution_mysql_test.php';
mp_test_execute_sql_file($p, mp_test_migration('2026-08-10_phase7_t6_tenant_settings.sql'));
require_once $root.'/lib/patch_planner.php';
require_once $root.'/lib/westy_routes.php';
require_once $root.'/lib/alerts.php';
require_once $root.'/lib/jobs.php';

$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec("ALTER TABLE clients ADD name VARCHAR(160) NOT NULL DEFAULT '', ADD UNIQUE KEY uq_fixture_client(tenant_id,id)");
$p->exec("UPDATE clients SET name='Harbor Dental' WHERE id=1");
foreach (['2026-11-17_westy_tenant_sponsors.sql','2026-11-19_client_autonomy.sql','2026-07-02_phase3_patch.sql',
          '2026-11-21_patch_pending_since.sql','2026-07-02_phase3_patch_rollout.sql','2026-07-02_phase3_winget_rollout.sql'] as $migration) {
    mp_test_execute_sql_file($p, mp_test_migration($migration));
}
$p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1');
mp_test_execute_sql_file($p, mp_test_migration('2026-08-12_phase3_recurring_patch_plans.sql'));
$p->exec("INSERT INTO patch_rollouts(tenant_id,scope_type,scope_id,ring_order) VALUES (1,'client',1,'[\"broad\"]'),(1,'client',1,'[\"broad\"]')");
for ($i=0; $i<2; ++$i) mp_test_execute_sql_file($p, mp_test_migration('2026-11-24_patch_planner.sql'));
check((int)$p->query('SELECT COUNT(*) FROM patch_rollouts WHERE planned_for IS NULL AND created_by_ai_staff_id IS NULL')->fetchColumn() === 2,
    'the real migration runs twice and preserves both pre-planner drafts');
$p->exec("INSERT INTO westy_tenant_sponsors(tenant_id,user_id,accepted_at,recorded_by,audit_id,updated_at) VALUES(1,1,UTC_TIMESTAMP(),1,1,UTC_TIMESTAMP())");
$p->exec("INSERT INTO clients(id,tenant_id,name) VALUES(2,2,'Other MSP'),(3,1,'Skipped machines'),(4,1,'No Windows computers')");
$p->exec("ALTER TABLE agents ADD heartbeat_secs INT DEFAULT 60, ADD auth_token_hash CHAR(64) NULL");
$p->exec("UPDATE agents SET client_id=2 WHERE id=2");
$p->exec("INSERT INTO agents(id,tenant_id,client_id,os_name,is_archived) VALUES
    (11,1,1,'Windows 11',0),(12,1,1,'Linux',0),(31,1,3,'Windows 11',0),(41,1,4,'Windows 11',1),(42,1,4,'macOS',0)");
$p->exec("INSERT INTO policies(id,tenant_id,doc_json) VALUES
    (11,1,'{\"patch_settings\":{\"ring\":\"early\",\"auto_approve\":[\"Drivers\"]}}'),
    (12,1,'{\"patch_settings\":{\"ring\":\"canary\"}}'),(31,1,'{\"patch_settings\":{\"ring\":\"exclude\"}}')");
$p->exec("INSERT INTO policy_assignments VALUES(11,1,11,'device',11,100,1),(12,1,12,'device',12,100,1),(31,1,31,'device',31,100,1)");
$p->exec("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,is_enabled,starts_at,ends_at,recurrence) VALUES
    (1,1,'client',1,1,'2000-01-01','2000-01-02','none'),(2,2,'client',1,1,'2000-01-01','2000-01-02','none'),
    (3,1,'device',1,1,'2000-01-01','2000-01-02','none'),(4,1,'client',1,0,'2000-01-01','2000-01-02','none')");
$p->exec("UPDATE maintenance_windows SET purpose='restarts_only' WHERE tenant_id=1 AND id=1");
$GLOBALS['CONFIG']['patch'] = ['enabled'=>true];
$GLOBALS['CONFIG']['ai_staff'] = ['enabled'=>true];
$member = ai_staff_member($p, 'patch_planner');
check($member !== null, 'repair harness has a tenant-1 planner');
$nov = strtotime('2026-11-03 12:00:00 UTC');
$dec = strtotime('2026-12-07 23:59:59 UTC');
$total = static fn(): int => (int)$p->query('SELECT COUNT(*) FROM patch_rollouts WHERE created_by_ai_staff_id IS NOT NULL')->fetchColumn();
$skip = static function (int $client, int $now, string $reason) use ($p, $total): void {
    $before = $total();
    $auditBefore = (int)$p->query('SELECT COALESCE(MAX(id),0) FROM audit_log')->fetchColumn();
    $id = patch_planner_draft($p, $client, $now);
    $audit = $p->prepare("SELECT detail FROM audit_log WHERE id>? AND tenant_id=? AND action='patch_plan_skip'");
    $audit->execute([$auditBefore, tenant_require()]);
    check($id === null && $total() === $before && $audit->fetchAll(PDO::FETCH_COLUMN) === [
        'client='.$client.' month='.patch_planner_month($now).' reason='.$reason], 'skip with audit: '.$reason);
};
$GLOBALS['CONFIG']['ai_staff']['enabled'] = false;
$skip(1, $nov, 'ai_staff_disabled');
$GLOBALS['CONFIG']['ai_staff']['enabled'] = true;
$setRole = $p->prepare("UPDATE ai_staff_members SET status=? WHERE tenant_id=1 AND role_key='patch_planner'");
foreach (['paused','stopped'] as $roleState) {
    $setRole->execute([$roleState]);
    $skip(1, $nov, 'planner_inactive');
    check(patch_planner_run($p, $nov) === 0 && $total() === 0, 'daily run respects role '.$roleState);
}
$setRole->execute(['active']);
$p->exec("UPDATE client_autonomy_policies SET stopped_at='2026-11-01' WHERE tenant_id=1 AND client_id=1");
$skip(1, $nov, 'client_stopped');
$p->exec("UPDATE client_autonomy_policies SET stopped_at=NULL,updates_stopped_at='2026-11-01' WHERE tenant_id=1 AND client_id=1");
$skip(1, $nov, 'updates_stopped');
$p->exec("UPDATE client_autonomy_policies SET updates_stopped_at=NULL,updates_paused_at='2026-11-01',updates_paused_until='2026-11-04' WHERE tenant_id=1 AND client_id=1");
$skip(1, $nov, 'updates_paused');
$p->exec('UPDATE client_autonomy_policies SET updates_paused_until=NULL WHERE tenant_id=1 AND client_id=1');
$skip(1, $nov, 'updates_paused');
$p->exec("UPDATE client_autonomy_policies SET updates_paused_until='2026-11-03 12:00:00' WHERE tenant_id=1 AND client_id=1");
$GLOBALS['CONFIG']['patch']['enabled'] = false;
$skip(1, $nov, 'patch_disabled');
$GLOBALS['CONFIG']['patch']['enabled'] = true;
$skip(4, $nov, 'no_windows_computers');
$skip(3, $nov, 'no_eligible_ring');
$skip(2, $nov, 'client_unavailable');
$late = strtotime('2026-11-08 00:00:00 UTC');
$skip(1, $late, 'outside_first_week');
check(patch_planner_run($p, $late) === 0 && $total() === 0, 'no late plan from the daily run');
// The harness keeps tenant 1 bound. Leave it, run as tenant 2, then bind tenant 1 again.
$asTenant2 = static function (callable $fn): void {
    $bound = tenant_bound();
    tenant_unbind();
    try { tenant_scope(2, $fn); } finally { if ($bound !== null) tenant_bind($bound); }
};
$asTenant2(static function () use ($skip, $nov): void { $skip(2, $nov, 'planner_inactive'); });

check(patch_planner_run($p, $nov) === 1 && patch_planner_run($p, $nov) === 0, 'first eligible run creates one plan and the next creates none');
$skip(1, $nov, 'already_drafted');
$row = $p->query('SELECT * FROM patch_rollouts WHERE created_by_ai_staff_id IS NOT NULL')->fetch();
check($row['status'] === 'draft' && $row['planned_for'] === '2026-11-01' && $row['name'] === 'Harbor Dental updates, Nov 2026'
    && $row['scope_type'] === 'client' && (int)$row['scope_id'] === 1 && (int)$row['tenant_id'] === 1
    && $row['created_by'] === null && (int)$row['created_by_ai_staff_id'] === (int)$member['id'], 'draft identity, tenant, client, name and month');
check(json_decode($row['ring_order'], true) === ['early','broad'] && (int)$row['window_id'] === 1 && (int)$row['advance_after_min'] === 1440
    && (float)$row['max_failure_pct'] === 20.0, 'only occupied Windows stages and exactly one enabled client window, with rollout defaults');
$action = $p->query("SELECT * FROM ai_actions WHERE action='patch_plan_draft'")->fetchAll();
check(count($action) === 1 && $action[0]['action_class'] === 'C0' && $action[0]['phase'] === 'recorded'
    && $action[0]['actor_key'] === $member['actor_key'] && (int)$action[0]['on_behalf_of_user_id'] === 1
    && (int)$action[0]['client_id'] === 1 && (int)json_decode($action[0]['detail'], true)['rollout_id'] === (int)$row['id'],
    'one C0 action belongs to the member, sponsor and draft');
$audits = $p->query("SELECT * FROM audit_log WHERE action='patch_rollout_create'")->fetchAll();
check(count($audits) === 1 && $audits[0]['actor_type'] === 'ai_staff' && (int)$audits[0]['ai_staff_id'] === (int)$member['id']
    && (int)$audits[0]['on_behalf_of_user_id'] === 1 && str_contains($audits[0]['detail'], 'no_canary'), 'creation audit identifies planner, sponsor and empty test stage');
$duplicate = false;
try {
    $p->exec('INSERT INTO patch_rollouts(tenant_id,created_by_ai_staff_id,scope_type,scope_id,planned_for,ring_order)
        SELECT tenant_id,created_by_ai_staff_id,scope_type,scope_id,planned_for,ring_order FROM patch_rollouts WHERE planned_for IS NOT NULL');
} catch (PDOException $e) { $duplicate = (int)$e->errorInfo[1] === 1062; }
check($duplicate && $total() === 1, 'database refuses a competing monthly insert');
$p->exec('UPDATE maintenance_windows SET is_enabled=1 WHERE id=4');
$next = patch_planner_draft($p, 1, $dec);
check($next !== null && patch_rollout_get($next)['window_id'] === null, 'two matching windows leave the December draft unpinned');
$p->exec('UPDATE maintenance_windows SET is_enabled=0 WHERE tenant_id=1');
$jan = patch_planner_draft($p, 1, strtotime('2027-01-01 UTC'));
check($jan !== null && patch_rollout_get($jan)['window_id'] === null, 'zero matching windows leave the January draft unpinned');
check((int)$p->query("SELECT COUNT(*) FROM patch_rollouts WHERE tenant_id=2 OR status<>'draft'")->fetchColumn() === 0
    && (int)$p->query('SELECT COUNT(*) FROM patch_rollout_targets')->fetchColumn() === 0
    && (int)$p->query('SELECT COUNT(*) FROM ai_spend_ledger')->fetchColumn() === 0, 'drafting made no targets, started no rollout, spent nothing and left the other tenant alone');
check(westy_route_diagnose_only('win_patch_install_failed') && westy_route_mode('win_patch_install_failed:KB1234567') === null,
    'only the exact failed-install rule routes to diagnosis');

// Exercise both producers through their real entry points. The report's HTTP input stream is
// replaced with CLI stdin in the temporary fixture only. Each request still authenticates the device.
mkdir($root.'/cron', 0700);
mkdir($root.'/public/api', 0700, true);
copy(__DIR__.'/../cron/patch_rollout.php', $root.'/cron/patch_rollout.php');
$api = str_replace('php://input', 'php://stdin', file_get_contents(__DIR__.'/../public/api/patch_report.php'), $replaced);
check($replaced === 1, 'only the scan transport changes in the fixture');
file_put_contents($root.'/public/api/patch_report.php', $api);
file_put_contents($root.'/patch_request.php', <<<'PHP'
<?php
require __DIR__.'/lib/bootstrap.php';
$GLOBALS['CONFIG']['patch'] = ['enabled'=>true];
$GLOBALS['CONFIG']['alerts'] = ['enabled'=>true];
if ($argv[1] === 'tick') require __DIR__.'/cron/patch_rollout.php';
else {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer s14-fixture';
    require __DIR__.'/public/api/patch_report.php';
}
PHP);
$request = static function (string $mode, array $body = []) use ($root): string {
    $proc = proc_open([PHP_BINARY, $root.'/patch_request.php', $mode], [['pipe','r'],['pipe','w'],STDERR], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Patch fixture request did not start');
    fwrite($pipes[0], json_encode($body, JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($proc) !== 0) throw new RuntimeException('Patch fixture request failed: '.$mode);
    return $output;
};
$p->prepare('UPDATE agents SET auth_token_hash=?,capabilities_json=? WHERE id=1')
    ->execute([hash('sha256', 's14-fixture'), json_encode(['powershell_jobs','action_patch_install'])]);
$p->exec("CREATE TABLE alert_deliveries(id BIGINT PRIMARY KEY AUTO_INCREMENT,tenant_id INT,alert_id BIGINT,event VARCHAR(20),
    channel VARCHAR(20),target VARCHAR(255),status VARCHAR(20),last_error VARCHAR(255),next_try_at DATETIME)");
$scan = ['pending'=>[['kb'=>'KB5001001'],['kb'=>'KB5001002']]];
check(json_decode($request('report', $scan), true) === ['ok'=>true], 'the original scan is accepted');
$p->exec("INSERT INTO patch_rollouts(tenant_id,scope_type,scope_id,ring_order,current_ring,ring_started_at,status)
    VALUES(1,'device',1,'[\"broad\"]','broad',UTC_TIMESTAMP(),'running')");
$manual = (int)$p->lastInsertId();
$job = mp_job_insert($p, 1, null, 'patch_install', 'KB5001001,KB5001002');
$p->prepare("UPDATE jobs SET status='error',exit_code=5,output='Install failed' WHERE id=?")->execute([$job]);
$p->prepare("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,kb_list,install_job_id)
    VALUES(?,1,'broad','installing','KB5001001,KB5001002',?)")->execute([$manual, $job]);
$alerts = static fn(): array => $p->query("SELECT id,severity,status,last_val FROM alerts WHERE agent_id=1 AND rule_key='win_patch_install_failed'")->fetchAll();
check($alerts() === [], 'no failure alert before the install fails');
$request('tick');
$opened = $alerts();
check(count($opened) === 1 && $opened[0]['status'] === 'open' && $opened[0]['severity'] === 'critical' && (float)$opened[0]['last_val'] === 1.0,
    'the committed failed target opens the alert before the next scan');
check(json_decode($request('report', ['pending'=>[['kb'=>'KB5001002']]]), true) === ['ok'=>true] && $alerts() === $opened,
    'one remaining KB keeps the same incident open without double counting the install');
// Losing the failure-history read must neither clear the open alert nor suppress the two existing metrics.
$p->exec('ALTER TABLE patch_rollout_targets RENAME COLUMN kb_list TO unavailable_fixture_kbs');
try {
    $p->exec('UPDATE agent_patch_status SET reboot_pending=1,reboot_pending_since=UTC_TIMESTAMP()-INTERVAL 8 DAY WHERE agent_id=1');
    $reply = json_decode($request('report', ['pending'=>[], 'reboot_pending'=>true]), true);
    check($reply === ['ok'=>true] && $alerts() === $opened
        && (int)$p->query("SELECT COUNT(*) FROM alerts WHERE agent_id=1 AND metric_key='win_reboot_pending_days' AND status='open'")->fetchColumn() === 1,
        'a broken failure metric still accepts the scan, preserves the incident and evaluates the age samples');
} finally { $p->exec('ALTER TABLE patch_rollout_targets RENAME COLUMN unavailable_fixture_kbs TO kb_list'); }
check(json_decode($request('report', ['pending'=>[['kb'=>'KB50010020']]]), true) === ['ok'=>true], 'a later scan is accepted');
$cleared = $alerts();
check(count($cleared) === 1 && $cleared[0]['id'] === $opened[0]['id'] && $cleared[0]['status'] === 'resolved'
    && (float)$cleared[0]['last_val'] === 0.0, 'scan resolves the original alert once its last matching KB is gone');

$at = time();
$pending = json_encode($scan['pending'], JSON_THROW_ON_ERROR);
$targetTime = $p->prepare('UPDATE patch_rollout_targets SET updated_at=? WHERE rollout_id=? AND agent_id=1');
$targetTime->execute([gmdate('Y-m-d H:i:s', $at-30*86400), $manual]);
check(patch_failed_install_metric($p, 1, $pending, $at) === 1, 'failure at the 30-day boundary counts');
$targetTime->execute([gmdate('Y-m-d H:i:s', $at-30*86400-1), $manual]);
check(patch_failed_install_metric($p, 1, $pending, $at) === 0, 'older failure does not count');
$p->prepare("UPDATE patch_rollout_targets SET state='verified',updated_at=? WHERE rollout_id=?")->execute([gmdate('Y-m-d H:i:s', $at), $manual]);
check(patch_failed_install_metric($p, 1, $pending, $at) === 0, 'a recent successful target does not count');
$p->prepare("UPDATE patch_rollout_targets SET state='failed',updated_at=? WHERE rollout_id=?")->execute([gmdate('Y-m-d H:i:s', $at), $manual]);
$asTenant2(static function () use ($p, $pending, $at): void {
    check(patch_failed_install_metric($p, 1, $pending, $at) === 0, 'another tenant cannot count the device or its rollout');
});
// An alert outage during a new install failure must not undo the target transition or fail the cron.
$p->prepare("UPDATE patch_rollouts SET status='running' WHERE id=?")->execute([$manual]);
$p->prepare("UPDATE patch_rollout_targets SET state='installing' WHERE rollout_id=? AND agent_id=1")->execute([$manual]);
$p->exec('RENAME TABLE alert_state TO s14_unavailable_alert_state');
try {
    $request('tick');
    $state = $p->prepare('SELECT state FROM patch_rollout_targets WHERE rollout_id=? AND agent_id=1');
    $state->execute([$manual]);
    check($state->fetchColumn() === 'failed', 'alert outage does not fail or roll back the rollout tick');
} finally { $p->exec('RENAME TABLE s14_unavailable_alert_state TO alert_state'); }
echo "Patch Planner MySQL checks passed\n";
