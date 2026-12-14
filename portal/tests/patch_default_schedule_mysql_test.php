<?php
/** Standard schedules through the real migrations, tenant transactions, admin actions and rollout cron. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP', true);
require __DIR__.'/repair_execution_mysql_test.php';
mp_test_execute_sql_file($p, mp_test_migration('2026-08-10_phase7_t6_tenant_settings.sql'));
require_once $root.'/lib/patch_planner.php';
require_once $root.'/lib/patch_restart_gate.php';
require_once $root.'/lib/jobs.php';

$q = static function (string $sql, array $params = []) use ($p): PDOStatement {
    $st = $p->prepare($sql);
    $st->execute($params);
    return $st;
};
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec("ALTER TABLE clients ADD name VARCHAR(128) NOT NULL DEFAULT '', ADD UNIQUE KEY uq_fixture_client(tenant_id,id)");
$p->exec('ALTER TABLE agents ADD heartbeat_secs INT NOT NULL DEFAULT 60, ADD display_name VARCHAR(128), ADD hostname VARCHAR(128)');
$p->exec('CREATE TABLE agent_metrics_latest (agent_id INT UNSIGNED PRIMARY KEY,uptime_secs BIGINT UNSIGNED,sampled_at DATETIME) ENGINE=InnoDB');
$p->exec("CREATE TABLE sites(id INT UNSIGNED PRIMARY KEY,client_id INT UNSIGNED NOT NULL,name VARCHAR(128) NOT NULL DEFAULT '')");
$p->exec("CREATE TABLE device_groups(id INT UNSIGNED PRIMARY KEY,client_id INT UNSIGNED NOT NULL,site_id INT UNSIGNED,name VARCHAR(128) NOT NULL DEFAULT '')");
$p->exec("ALTER TABLE maintenance_windows ADD name VARCHAR(128) NOT NULL DEFAULT ''");
$p->exec("ALTER TABLE policies ADD name VARCHAR(128) NOT NULL DEFAULT ''");
$q("INSERT INTO clients(id,tenant_id,name) VALUES(2,2,'Other MSP')");
foreach (range(3, 13) as $client) $q('INSERT INTO clients(id,tenant_id,name) VALUES(?,1,?)', [$client, "Client $client"]);
$q('UPDATE agents SET client_id=2 WHERE tenant_id=2 AND id=2');
check(patch_client_block_reason($p, 1, time()) === null, 'missing autonomy storage does not block patching');
foreach (['2026-11-17_westy_tenant_sponsors.sql','2026-11-19_client_autonomy.sql','2026-07-02_phase3_patch.sql',
          '2026-11-21_patch_pending_since.sql','2026-07-02_phase3_winget.sql','2026-07-02_phase3_patch_rollout.sql',
          '2026-07-02_phase3_winget_rollout.sql'] as $migration) {
    mp_test_execute_sql_file($p, mp_test_migration($migration));
}
$p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1');
foreach (['2026-08-12_phase3_recurring_patch_plans.sql','2026-11-24_patch_planner.sql'] as $migration) {
    mp_test_execute_sql_file($p, mp_test_migration($migration));
}
$q('INSERT INTO westy_tenant_sponsors(tenant_id,user_id,accepted_at,recorded_by,audit_id,updated_at) VALUES(1,1,UTC_TIMESTAMP(),1,1,UTC_TIMESTAMP())');
$caps = json_encode(['powershell_jobs','patch_scan','action_patch_install','action_patch_reboot','action_winget_install'], JSON_THROW_ON_ERROR);
$q("UPDATE agents SET os_name='Windows 11 Pro', capabilities_json=? WHERE tenant_id=1 AND id=1", [$caps]);
$q("INSERT INTO inventory VALUES(1,JSON_OBJECT('system',JSON_OBJECT('os','Windows 11 Pro')),UTC_TIMESTAMP())");
$addAgent = static function (int $id, int $client, string $os, int $archived = 0) use ($q, $caps): void {
    $q("INSERT INTO agents(id,tenant_id,client_id,os_name,is_archived,capabilities_json,agent_version,last_seen_at)
        VALUES(?,1,?,?,?,?, '1.24.0',UTC_TIMESTAMP())", [$id, $client, $os, $archived, $caps]);
    $q("INSERT INTO inventory VALUES(?,JSON_OBJECT('system',JSON_OBJECT('os',?)),UTC_TIMESTAMP())", [$id,$os]);
};
foreach ([3,5,7,8,9,10,11,12,13] as $client) $addAgent(10*$client, $client, 'Windows 11 Pro');
$addAgent(32, 3, 'Windows 11 Pro');            // Offline canary.
$addAgent(40, 4, 'Windows Server 2022');        // Server-only client.
$addAgent(60, 6, 'Windows 11 Pro', 1);
$addAgent(61, 6, 'Ubuntu Server');
$addAgent(101, 1, 'Windows Server 2025');       // Inherits explicit broad.
$addAgent(102, 1, 'Windows 11 Pro');            // Assigned to Servers by hand.
$addAgent(103, 1, 'macOS');
$addAgent(104, 1, 'Windows Server 2022');       // Explicitly excluded.
$setRing = static function (int $policy, string $scope, int $id, string $ring) use ($q): void {
    $q('INSERT INTO policies(id,tenant_id,doc_json) VALUES(?,1,?)', [$policy, json_encode(['patch_settings'=>['ring'=>$ring]])]);
    $q('INSERT INTO policy_assignments(id,tenant_id,policy_id,scope_type,scope_id,priority,is_enabled) VALUES(?,1,?,?,?,100,1)',
        [$policy, $policy, $scope, $id]);
};
$setRing(10, 'client', 1, 'broad');
$setRing(11, 'device', 102, 'server');
$setRing(12, 'device', 104, 'exclude');
$setRing(13, 'client', 5, 'exclude');
$setRing(14, 'device', 30, 'canary');
$setRing(15, 'device', 32, 'canary');
$q('UPDATE policies SET doc_json=? WHERE tenant_id=1 AND id=10', [json_encode(['patch_settings'=>[
    'ring'=>'broad', 'auto_approve'=>['SecurityUpdates','CriticalUpdates','Drivers','FeaturePacks'],
    'winget'=>['auto_upgrade'=>true],
]], JSON_THROW_ON_ERROR)]);
$q('INSERT INTO sites(id,client_id) VALUES(211,11)');
$q('INSERT INTO device_groups(id,client_id) VALUES(212,12)');
$q("UPDATE client_autonomy_policies SET updates_paused_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3");
$q("UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=7");
$q("UPDATE client_autonomy_policies SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=8");
$custom = static function (int $tenant, string $scope, ?int $id, int $on) use ($p, $q): int {
    $q("INSERT INTO patch_rollout_schedules(tenant_id,scope_type,scope_id,ring_order,is_enabled) VALUES(?,?,?,'[\"broad\"]',?)",
        [$tenant, $scope, $id, $on]);
    return (int)$p->lastInsertId();
};
$global = $custom(1, 'global', null, 1);
$custom(2, 'global', null, 1);
$custom(1, 'client', 9, 1);
$custom(1, 'client', 10, 0);
$custom(1, 'site', 211, 0);
$custom(1, 'group', 212, 0);
$custom(1, 'device', 130, 0);
$GLOBALS['CONFIG']['patch'] = ['enabled'=>true];
$GLOBALS['CONFIG']['ai_staff'] = ['enabled'=>false];
$now = strtotime('2026-11-30 15:30:00 UTC'); // Daily ensure is independent of the first-week draft.
check(patch_default_schedules_ensure($p, $now) === 0, 'old schema is accepted before the migration');
$migrate = static fn() => mp_test_execute_sql_file($p, mp_test_migration('2026-12-01_patch_schedule_is_default.sql'));
$migrate();
$migrate();
check((int)$q('SELECT COUNT(*) FROM patch_rollout_schedules WHERE tenant_id=1 AND is_default=0')->fetchColumn() === 6,
    'both migration passes preserve all six existing custom schedules');
$p->exec('ALTER TABLE patch_rollout_schedules ALTER COLUMN is_default SET DEFAULT 1');
try { $migrate(); throw new RuntimeException('Unexpected marker definition accepted'); }
catch (PDOException $e) { check($e->getCode() === '45000', 'unexpected marker default is refused on replay'); }
$p->exec('ALTER TABLE patch_rollout_schedules ALTER COLUMN is_default SET DEFAULT 0');
$migrate();
check(patch_default_schedules_ensure($p, $now) === 0, 'an enabled global schedule covers every client');
$q('UPDATE patch_rollout_schedules SET is_enabled=0 WHERE tenant_id=1 AND id=?', [$global]);
$GLOBALS['CONFIG']['patch']['enabled'] = false;
check(patch_default_schedules_ensure($p, $now) === 0, 'existing patch master switch is respected');
$GLOBALS['CONFIG']['patch']['enabled'] = true;
check(patch_default_schedules_ensure($p, $now) === 2 && patch_default_schedules_ensure($p, $now) === 0,
    'eligible and paused clients get one schedule each with AI staff off, on any day of the month');
$standards = $q('SELECT * FROM patch_rollout_schedules WHERE tenant_id=1 AND is_default=1 ORDER BY scope_id')->fetchAll();
check(array_map('intval', array_column($standards, 'scope_id')) === [1,3], 'custom scopes, excluded, stopped, server-only and non-Windows clients have no standard');
$audit = static function (string $action) use ($q): array {
    return $q('SELECT detail FROM audit_log WHERE tenant_id=1 AND action=? ORDER BY id', [$action])->fetchAll(PDO::FETCH_COLUMN);
};
$first = (int)$standards[0]['id'];
$paused = (int)$standards[1]['id'];
check($audit('patch_schedule_default_create') === ["schedule#$first client#1","schedule#$paused client#3"], 'creation audit identifies each schedule and client once');
foreach ($standards as $s) {
    check($s['name'] === 'Standard weekly updates' && $s['scope_type'] === 'client' && $s['window_id'] === null
        && json_decode($s['ring_order'], true) === ['canary','early','broad'] && $s['recurrence'] === 'weekly'
        && (int)$s['dow'] === 3 && $s['dom'] === null && $s['at_time'] === '18:00:00' && (int)$s['advance_after_min'] === 1440
        && (float)$s['max_failure_pct'] === 20.0 && (int)$s['is_enabled'] === 1 && $s['enabled_at'] === gmdate('Y-m-d H:i:s',$now)
        && $s['last_run_at'] === null && $s['created_by'] === null, 'all standard values reach the stored row');
}

// Real session action and cron, each in a new PHP process with the harness's disposable database.
mkdir($root.'/cron', 0700);
mkdir($root.'/public', 0700);
copy(__DIR__.'/../cron/patch_rollout.php', $root.'/cron/patch_rollout.php');
copy(__DIR__.'/../public/patches_action.php', $root.'/public/patches_action.php');
copy(__DIR__.'/../public/patches_data.php', $root.'/public/patches_data.php');
copy(__DIR__.'/../public/patch_rollout_holds.php', $root.'/public/patch_rollout_holds.php');
copy(__DIR__.'/westy_s1_fixture.php', $root.'/fixture_user.php');
file_put_contents($root.'/patch_request.php', <<<'PHP'
<?php
require __DIR__.'/fixture_user.php';
require __DIR__.'/lib/patch.php';
$GLOBALS['CONFIG']['patch'] = ['enabled'=>true];
$GLOBALS['CONFIG']['winget'] = ['enabled'=>true];
if (in_array($argv[1], ['tick','hold_tick'], true)) {
    $hold = $argv[1] === 'hold_tick';
    if ($hold) db()->beginTransaction();
    require __DIR__.'/cron/patch_rollout.php';
    if ($hold) {
        if (!db()->inTransaction()) throw new LogicException('The tick released the probe transaction');
        echo "Tick locks held\n";
        fflush(STDOUT);
        fgets(STDIN); // The parent closes this pipe after probing the locks.
        db()->rollBack();
    }
    return;
}
if (preg_match('/^holds-(guest|1|2)-(\d+)$/D', $argv[1], $request)) {
    if ($request[1] !== 'guest') {
        $tenant = (int)$request[1];
        tenant_bind($tenant);
        $GLOBALS['s1_fixture_user'] = ['id'=>$tenant, 'role'=>'tech', 'tenant_id'=>$tenant];
    }
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_GET = ['id'=>$request[2]];
    ob_start();
    register_shutdown_function(static function (): void {
        $body = ob_get_clean();
        echo json_encode([http_response_code() ?: 200, json_decode($body, true, 512, JSON_THROW_ON_ERROR)]);
    });
    require __DIR__.'/public/patch_rollout_holds.php';
    return;
}
$tenantId = $argv[1] === 'data-2' ? 2 : 1;
tenant_bind($tenantId);
$GLOBALS['s1_fixture_user'] = ['id'=>$tenantId,'role'=>'admin','tenant_id'=>$tenantId];
if (in_array($argv[1], ['data-1', 'data-2'], true)) {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    require __DIR__.'/public/patches_data.php';
    return;
}
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = ['csrf'=>'synthetic-s1-csrf'] + json_decode($argv[1], true, 512, JSON_THROW_ON_ERROR);
ob_start();
register_shutdown_function(static function (): void {
    $body = ob_get_clean();
    echo json_encode([http_response_code() ?: 200, json_decode($body, true)]);
});
require __DIR__.'/public/patches_action.php';
PHP);
$run = static function (string $arg, ?callable $whileLocked = null, ?string $errorLog = null) use ($root): string {
    $input = $whileLocked === null ? STDIN : ['pipe','r'];
    $options = $errorLog === null ? [] : ['-d','error_log='.$errorLog];
    $proc = proc_open([PHP_BINARY, ...$options, $root.'/patch_request.php', $arg], [$input,['pipe','w'],STDERR], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Patch fixture request unavailable');
    try {
        if ($whileLocked !== null) {
            try {
                while (($line = fgets($pipes[1])) !== false && trim($line) !== 'Tick locks held') {}
                if ($line === false) throw new RuntimeException('The tick exited before its locks could be checked');
                $whileLocked();
            } finally { fclose($pipes[0]); }
        }
        $body = stream_get_contents($pipes[1]);
    } finally {
        fclose($pipes[1]);
        $exit = proc_close($proc);
    }
    if ($exit !== 0) throw new RuntimeException('Patch fixture request failed: '.$body);
    return $body;
};
$post = static fn(array $fields): array => json_decode($run(json_encode($fields, JSON_THROW_ON_ERROR)), true, 512, JSON_THROW_ON_ERROR);
$tick = static fn() => $run('tick');
$schedule = static fn(int $id): array => $q('SELECT * FROM patch_rollout_schedules WHERE tenant_id=1 AND id=?', [$id])->fetch();

// Read the staff endpoint as each tenant. Both rollouts have a real failure to find.
$expectedFailures = [
    1 => ['name'=>'Office PC', 'ring'=>'canary', 'last_error'=>'Install returned <retry> & stopped'],
    2 => ['name'=>'Workshop PC', 'ring'=>'early', 'last_error'=>'Restart timed out'],
];
$failedRolloutIds = [];
foreach ($expectedFailures as $tenantId => $failure) {
    // The base fixture assigns agent 1 to tenant 1 and agent 2 to tenant 2.
    $q('UPDATE agents SET display_name=? WHERE id=? AND tenant_id=?', [$failure['name'], $tenantId, $tenantId]);
    $q("INSERT INTO patch_rollouts(tenant_id,ring_order,status) VALUES(?,?,'completed')",
        [$tenantId, json_encode([$failure['ring']], JSON_THROW_ON_ERROR)]);
    $failedRolloutIds[$tenantId] = (int)$p->lastInsertId();
    $q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,last_error) VALUES(?,?,?,'failed',?)",
        [$failedRolloutIds[$tenantId], $tenantId, $failure['ring'], $failure['last_error']]);
}
// A retained target whose device now belongs to tenant 2 must also be absent from tenant 1's details.
$q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,last_error) VALUES(?,2,'canary','failed','Reassigned device')",
    [$failedRolloutIds[1]]);
foreach ([1 => 2, 2 => 1] as $tenantId => $otherTenantId) {
    $reply = json_decode($run("data-$tenantId"), true, 512, JSON_THROW_ON_ERROR);
    check($reply['ok'] === true, "tenant $tenantId can read rollout data");
    check(count($reply['schedules']) > 0, "tenant $tenantId still sees its schedules before the time zone migration");
    foreach ($reply['schedules'] as $legacySchedule) {
        check($legacySchedule['time_zone'] === 'UTC' && array_key_exists('next_run_at', $legacySchedule),
            'before the time zone migration, schedule data still provides a UTC preview');
    }
    $rows = array_column($reply['rollouts'], null, 'id');
    check(($rows[$failedRolloutIds[$tenantId]]['failures'] ?? null) === [$expectedFailures[$tenantId]],
        "tenant $tenantId receives its failed computer's display name, ring and exact agent error");
    check(!isset($rows[$failedRolloutIds[$otherTenantId]]), "tenant $tenantId cannot see the other tenant's failed rollout");
}

check($post(['action'=>'schedule_delete','id'=>$first]) === [409,['ok'=>false,'error'=>'Turn the standard schedule off instead.']],
    'admin delete through the real action returns 409 with the off instruction');
check($post(['action'=>'schedule_toggle','id'=>$first,'enabled'=>0])[0] === 200
    && patch_default_schedules_ensure($p, $now) === 0 && (int)$schedule($first)['is_enabled'] === 0,
    'turning the standard off neither re-enables it nor creates a replacement');
[$code,$manual] = $post(['action'=>'rollout_create','scope_type'=>'client','scope_id'=>4,'ring_order'=>'server']);
check($code === 200 && json_decode(patch_rollout_get($manual['id'])['ring_order'], true) === ['server'], 'the admin can create a server rollout');
[$code,$template] = $post(['action'=>'schedule_create','scope_type'=>'client','scope_id'=>4,'ring_order'=>'server,early']);
check($code === 200 && json_decode($schedule($template['id'])['ring_order'], true) === ['early'], 'a saved recurring template cannot contain Servers');
check($post(['action'=>'schedule_delete','id'=>$template['id']]) === [200,['ok'=>true]], 'a custom schedule can still be deleted');
$q("UPDATE patch_rollout_schedules SET is_enabled=1,enabled_at=? WHERE tenant_id=1 AND id=?", [gmdate('Y-m-d H:i:s',$now), $first]);
$GLOBALS['CONFIG']['ai_staff']['enabled'] = true;
$month = strtotime('2026-12-01 12:00:00 UTC');
$monthly = patch_planner_draft($p, 1, $month);
check($monthly !== null && patch_rollout_get($monthly)['status'] === 'draft' && json_decode(patch_rollout_get($monthly)['ring_order'], true) === ['server'],
    'the monthly planner creates a server-only draft for a covered client');
check(patch_planner_draft($p, 9, $month) === null && in_array('client=9 month=2026-12-01 reason=covered_by_schedule', $audit('patch_plan_skip'), true),
    'a covered client without servers gets the exact skip reason');
$ordinaryDraft = patch_planner_draft($p, 10, $month);
check($ordinaryDraft !== null && json_decode(patch_rollout_get($ordinaryDraft)['ring_order'], true) === ['broad'], 'a disabled client schedule does not cover the monthly plan');
$q('UPDATE patch_rollout_schedules SET is_enabled=1 WHERE tenant_id=1 AND id=?', [$global]);
check(patch_planner_draft($p, 11, $month) === null && in_array('client=11 month=2026-12-01 reason=covered_by_schedule', $audit('patch_plan_skip'), true),
    'an enabled global also covers the monthly plan');
$q('UPDATE patch_rollout_schedules SET is_enabled=0 WHERE tenant_id=1 AND id=?', [$global]);

$expand = static function (int $scheduleId, string $when) use ($p): ?int {
    return mp_active_tenant_write($p, 1, static function (PDO $pdo) use ($scheduleId, $when): ?int {
        $row = tenant_query($pdo, 'SELECT * FROM patch_rollout_schedules WHERE tenant_id=? AND id=? AND is_enabled=1 FOR UPDATE',
            [tenant_require(), $scheduleId])->fetch();
        if (!$row) throw new LogicException('Expected an enabled schedule');
        return patch_schedule_expand($pdo, $row, strtotime($when.' UTC'));
    });
};
$runs = static fn(int $sid): int => (int)$q('SELECT COUNT(*) FROM patch_rollouts WHERE tenant_id=1 AND schedule_id=?', [$sid])->fetchColumn();
foreach ([['stopped_at','client_stopped','2026-12-02'], ['updates_stopped_at','updates_stopped','2026-12-09']] as [$column,$reason,$day]) {
    $q("UPDATE client_autonomy_policies SET $column=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1");
    $slot = "$day 18:00:00";
    $prior = $audit('patch_schedule_skip');
    check($expand($first, $slot) === null && $expand($first, $slot) === null && $runs($first) === 0
        && $schedule($first)['last_run_at'] === $slot && $audit('patch_schedule_skip') === [...$prior,"schedule#$first reason=$reason"],
        "$reason claims the slot exactly once and creates no rollout");
    $q("UPDATE client_autonomy_policies SET $column=NULL WHERE tenant_id=1 AND client_id=1");
}
foreach (['site'=>[211,11], 'group'=>[212,12], 'device'=>[130,13]] as $scope=>[$id,$client]) {
    $sid = (int)$q('SELECT id FROM patch_rollout_schedules WHERE tenant_id=1 AND scope_type=? AND scope_id=?',[$scope,$id])->fetchColumn();
    $q("UPDATE patch_rollout_schedules SET is_enabled=1,recurrence='daily',at_time='18:00:00',enabled_at='2026-12-01 00:00:00'
        WHERE tenant_id=1 AND id=?",[$sid]);
    $q('UPDATE client_autonomy_policies SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=?',[$client]);
    check($expand($sid,'2026-12-02 18:00:00') === null && $schedule($sid)['last_run_at']==='2026-12-02 18:00:00'
        && in_array("schedule#$sid reason=updates_stopped",$audit('patch_schedule_skip'),true), "$scope consumes the stopped client's slot");
    $q('UPDATE client_autonomy_policies SET updates_stopped_at=NULL WHERE tenant_id=1 AND client_id=?',[$client]);
    check($expand($sid,'2026-12-02 19:00:00') === null && $runs($sid)===0, "$scope does not catch up after resume");
    $q('UPDATE patch_rollout_schedules SET is_enabled=0 WHERE tenant_id=1 AND id=?',[$sid]);
}
$q('UPDATE patch_rollout_schedules SET ring_order=? WHERE tenant_id=1 AND id=?', ['["server","exclude"]', $first]);
check($expand($first, '2026-12-16 19:00:00') === null && $runs($first) === 0 && $schedule($first)['last_run_at'] === '2026-12-16 18:00:00'
    && in_array("schedule#$first reason=no_ring", $audit('patch_schedule_skip'), true), 'a legacy template with no workstation rings consumes its slot');
$q('UPDATE patch_rollout_schedules SET ring_order=? WHERE tenant_id=1 AND id=?', ['["server","broad","exclude"]', $first]);
$addRun = static function (?int $sid, string $state, ?string $slot = null) use ($p, $q): int {
    $q("INSERT INTO patch_rollouts(tenant_id,schedule_id,scheduled_for,scope_type,scope_id,ring_order,status)
        VALUES(1,?,?,'client',1,'[\"broad\"]',?)", [$sid, $slot, $state]);
    return (int)$p->lastInsertId();
};
$oldOne = $addRun($first, 'running');
$oldTwo = $addRun($first, 'running');
$held = $addRun($first, 'paused');
$halted = $addRun($first, 'halted');
$otherRun = $addRun($paused, 'running');
$oldJob = mp_job_insert($p, 1, null, 'patch_install', 'KB5001001');
$q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,install_job_id,kb_list) VALUES(?,1,'broad','installing',?,'KB5001001')", [$oldOne,$oldJob]);
$slot = '2026-12-23 18:00:00';
$collision = $addRun($first, 'paused', $slot);
try { $expand($first, $slot); throw new RuntimeException('Duplicate slot unexpectedly committed'); }
catch (PDOException $e) { check((int)$e->errorInfo[1] === 1062, 'the replacement insert hit the unique schedule slot'); }
check(patch_rollout_get($oldOne)['status'] === 'running' && patch_rollout_get($oldTwo)['status'] === 'running'
    && $audit('patch_rollout_superseded') === [] && $schedule($first)['last_run_at'] === '2026-12-16 18:00:00',
    'a failed insert rolls back the supersedes, their audits and the slot claim');
$q('DELETE FROM patch_rollouts WHERE tenant_id=1 AND id=?', [$collision]);
$workstations = $expand($first, $slot);
check($workstations !== null && $expand($first, $slot) === null && $schedule($first)['last_run_at'] === $slot
    && json_decode(patch_rollout_get($workstations)['ring_order'], true) === ['broad'], 'retry creates only one run with the permitted rings');
check(patch_rollout_get($oldOne)['status'] === 'completed' && patch_rollout_get($oldTwo)['status'] === 'completed'
    && patch_rollout_get($held)['status'] === 'paused' && patch_rollout_get($halted)['status'] === 'halted'
    && patch_rollout_get($otherRun)['status'] === 'running'
    && $audit('patch_rollout_superseded') === ["rollout#$oldOne schedule#$first","rollout#$oldTwo schedule#$first"],
    'only running predecessors of this exact schedule are completed and audited');
$weekly = $expand($paused, '2026-12-02 18:00:00');
check($weekly !== null && patch_rollout_get($weekly)['status'] === 'running', 'a paused client still gets its scheduled run');
// All required expansions are now explicit. Wall-clock cron ticks should exercise just these runs.
$q('UPDATE patch_rollout_schedules SET is_enabled=0 WHERE tenant_id IN (?,?)', [1,2]);
$target = static function (int $run, int $agent) use ($q): ?array {
    return $q('SELECT t.* FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
        WHERE r.tenant_id=1 AND r.id=? AND t.agent_id=?', [$run,$agent])->fetch() ?: null;
};
$enrolled = static fn(int $id): array => array_map('intval', $q('SELECT t.agent_id FROM patch_rollout_targets t
    JOIN patch_rollouts r ON r.id=t.rollout_id WHERE r.tenant_id=1 AND r.id=? ORDER BY t.agent_id', [$id])->fetchAll(PDO::FETCH_COLUMN));
$jobs = static fn(int $agent): array => $q('SELECT j.job_type FROM jobs j JOIN agents a ON a.id=j.agent_id
    WHERE a.tenant_id=1 AND a.id=? ORDER BY j.id', [$agent])->fetchAll(PDO::FETCH_COLUMN);
$offer = static function (int $agent, array $kbs, bool $restart = false) use ($q): void {
    $q('INSERT INTO agent_patch_status(agent_id,pending_json,reboot_pending,last_scan_at)
        SELECT id,?,?,UTC_TIMESTAMP() FROM agents WHERE tenant_id=1 AND id=?
        ON DUPLICATE KEY UPDATE pending_json=VALUES(pending_json),reboot_pending=VALUES(reboot_pending),last_scan_at=VALUES(last_scan_at)',
        [json_encode($kbs, JSON_THROW_ON_ERROR), (int)$restart, $agent]);
};
$online = static function (int $agent, bool $on) use ($q): void {
    $q('UPDATE agents SET last_seen_at=IF(?,UTC_TIMESTAMP(),UTC_TIMESTAMP()-INTERVAL 1 DAY) WHERE tenant_id=1 AND id=?', [(int)$on,$agent]);
};
$finish = static function (int $job) use ($q): void {
    $q("UPDATE jobs j JOIN agents a ON a.id=j.agent_id SET j.status='done',j.picked_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR,
        j.finished_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE a.tenant_id=1 AND j.id=?", [$job]);
};
$bake = static fn(int $id) => $q('UPDATE patch_rollouts SET ring_started_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE tenant_id=1 AND id=?', [$id]);
$kbs = [['kb'=>'KB5001001','classification'=>'SecurityUpdates']];
foreach ([1,30,32,40,101] as $agent) {
    $offer($agent, $kbs);
    $online($agent, $agent !== 32);
}
$offer(1, [...$kbs, ['kb'=>'KB5001002','classification'=>'.NET 8.0,Critical Updates'],
    ['kb'=>'KB5001003','classification'=>'Drivers','severity'=>'Critical'], ['kb'=>'KB5001004','classification'=>'Feature Packs'],
    ['kb'=>'KB5001005','classification'=>'Definition Updates']]);
$q("INSERT INTO agent_app_updates(agent_id,last_scan_at,apps_json)
    SELECT id,UTC_TIMESTAMP(),? FROM agents WHERE tenant_id=1 AND id=1", [json_encode([['id'=>'Example.App']])]);
$q("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,is_enabled,starts_at,ends_at,recurrence,purpose)
    VALUES(2,1,'client',1,1,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()+INTERVAL 1 HOUR,'none','restarts_only')");
$tick();
check($enrolled($workstations) === [1] && $enrolled($monthly) === [],
    'recurring broad enrolls only the workstation; server OS with broad, manually assigned Servers, excluded server and Mac stay out');
check($jobs(1) === ['patch_install'] && $target($workstations,1)['state'] === 'pending', 'the replacement waits for the superseded run’s queued install');
check($enrolled($weekly) === [30,32] && $target($weekly,30)['state'] === 'pending' && $jobs(30) === [],
    'client pause prevents a new install even for an online canary with a security update');

// Enrollment already committed. Keep the next real tick's locks while another connection writes.
$targetLock = $other->prepare('SELECT t.id FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
    WHERE r.tenant_id=? AND t.rollout_id=? AND t.agent_id=? FOR UPDATE OF t SKIP LOCKED');
$run('hold_tick', static function () use ($other, $targetLock, $weekly, $oldJob): void {
    $other->beginTransaction();
    try {
        $targetLock->execute([1,$weekly,30]);
        check($targetLock->fetchColumn() === false, 'the competing connection skips the locked rollout target');
        $heartbeat = $other->prepare('UPDATE agents SET last_seen_at=last_seen_at + INTERVAL 1 SECOND WHERE tenant_id=? AND id=?');
        $heartbeat->execute([1,30]);
        check($heartbeat->rowCount() === 1, 'an enrolled computer can heartbeat while the tick holds its target locks');
        $claim = $other->prepare("UPDATE jobs j JOIN agents a ON a.id=j.agent_id SET j.status='running'
            WHERE a.tenant_id=? AND j.agent_id=? AND j.id=? AND j.status='queued'");
        $claim->execute([1,1,$oldJob]);
        check($claim->rowCount() === 1, 'the open install can be claimed while the pending target waits');
    } finally { $other->rollBack(); }
});
$targetLock->execute([1,$weekly,30]);
check((int)$targetLock->fetchColumn() > 0, 'the target lock releases with the tick transaction');

$finish($oldJob);
$q('UPDATE agent_patch_status SET reboot_pending=1 WHERE agent_id=1');
$tick();
check($jobs(1) === ['patch_install'] && $target($workstations,1)['state'] === 'pending'
    && patch_rollout_hold_latest($p,$workstations)[1]['reason'] === 'restart_person',
    'the next weekly run defers both the earlier KB and a newer approved KB until a personal restart');
$q('UPDATE agent_patch_status SET reboot_pending=0,last_scan_at=UTC_TIMESTAMP() WHERE agent_id=1');
$q('UPDATE client_autonomy_policies SET updates_paused_at=NULL WHERE tenant_id=1 AND client_id=3');
$bake($weekly);
$tick();
check($jobs(1) === ['patch_install','patch_install'] && $target($workstations,1)['state'] === 'installing', 'replacement proceeds after the earlier install finishes');
$standardTarget = $target($workstations,1);
check($standardTarget['kb_list'] === 'KB5001001,KB5001002' && $standardTarget['app_list'] === '' && $standardTarget['winget_job_id'] === null,
    'standard installs only security and critical Windows updates even when a wider rule and an open window allow drivers, features and apps');
$install = (int)$target($weekly,30)['install_job_id'];
check($install > 0 && $jobs(30) === ['patch_install'] && patch_rollout_get($weekly)['current_ring'] === 'canary',
    'resume permits the install but an installing computer still holds a baked recurring ring');

// A client stop leaves the other stages on schedule.
$q("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,is_enabled,starts_at,ends_at,recurrence,purpose)
    VALUES(1,1,'client',3,1,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()+INTERVAL 1 HOUR,'none','restarts_only')");
$q('UPDATE client_autonomy_policies SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$finish($install);
$offer(30, [], true);
$tick();
check($target($weekly,30)['state'] === 'installed' && $target($weekly,32)['state'] === 'pending'
    && patch_rollout_get($weekly)['current_ring'] === 'early', 'the baked ring advances with one restart-waiting and one offline computer');
$online(32, true);
$tick();
$tick();
check($target($weekly,30)['reboot_job_id'] === null && $jobs(30) === ['patch_install'] && $jobs(32) === []
    && patch_rollout_get($weekly)['current_ring'] === 'broad' && patch_rollout_get($weekly)['status'] === 'running',
    'the client stop holds both new jobs while open earlier-ring targets keep the empty last ring running');
$q('UPDATE maintenance_windows SET is_enabled=0 WHERE tenant_id=1 AND id=1');
check(patch_rollout_restart_waiting($p, $weekly) === 1, 'the display includes an earlier ring waiting for a restart');
$offer(30, [], false);
$tick();
check($target($weekly,30)['state'] === 'verified' && $jobs(30) === ['patch_install'] && patch_rollout_get($weekly)['status'] === 'running',
    'a scan after a personal restart verifies the earlier ring even while stopped');
$q('UPDATE client_autonomy_policies SET updates_stopped_at=NULL WHERE tenant_id=1 AND client_id=3');
foreach (['patch_install'=>'KB5001001','winget_install'=>'Example.App'] as $kind=>$payload) {
    $open = mp_job_insert($p, 32, null, $kind, $payload);
    foreach (['queued','running'] as $status) {
        $q('UPDATE jobs j JOIN agents a ON a.id=j.agent_id SET j.status=? WHERE a.tenant_id=1 AND j.id=?', [$status,$open]);
        $before = $jobs(32);
        $tick();
        check($target($weekly,32)['state'] === 'pending' && $jobs(32) === $before, "an earlier-ring target waits for a $status $kind");
    }
    $finish($open);
}
$online(32, true);
$tick();
$lastInstall = (int)$target($weekly,32)['install_job_id'];
check($lastInstall > 0 && $jobs(32) === ['patch_install','winget_install','patch_install'], 'the former offline target installs once both tracks are clear');
$finish($lastInstall);
$offer(32, []);
$tick();
$tick();
check($target($weekly,32)['state'] === 'verified' && patch_rollout_get($weekly)['status'] === 'completed',
    'the empty last ring completes when the last earlier-ring computer verifies');

// A plan spanning clients uses the target's client. Both targets are online and offer the same KB.
$q('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1');
[$code,$allServers] = $post(['action'=>'rollout_create','scope_type'=>'global','ring_order'=>'server']);
check($code === 200 && $post(['action'=>'rollout_status','id'=>$allServers['id'],'to'=>'running'])[0] === 200, 'administrator started the global plan');
$online(101, true);
$online(40, true);
$tick();
check($target($allServers['id'],101)['state'] === 'pending' && $jobs(101) === []
    && $target($allServers['id'],40)['state'] === 'installing' && $jobs(40) === ['patch_install'], 'a global rollout holds only the stopped client’s server');
check($post(['action'=>'rollout_status','id'=>$allServers['id'],'to'=>'halted'])[0] === 200, 'global test plan stopped');
$q('UPDATE client_autonomy_policies SET stopped_at=NULL WHERE tenant_id=1 AND client_id=1');
check($enrolled($monthly) === [] && $post(['action'=>'rollout_status','id'=>$monthly,'to'=>'running']) === [200,['ok'=>true]], 'only the admin Start action releases the monthly draft');
$tick();
check($enrolled($monthly) === [101,102] && $jobs(101) === ['patch_install'], 'started monthly plan enrolls the broad-policy server and hand-assigned workstation only');

// Same canaries as the weekly run. A baked one-off plan must wait for every target to settle.
[$code,$created] = $post(['action'=>'rollout_create','scope_type'=>'client','scope_id'=>3,'ring_order'=>'canary,broad']);
$once = (int)$created['id'];
$online(32, false);
check($code === 200 && $post(['action'=>'rollout_status','id'=>$once,'to'=>'running'])[0] === 200, 'ordinary two-stage plan started');
$tick();
$bake($once);
$tick();
check($target($once,30)['state'] === 'verified' && $target($once,32)['state'] === 'pending'
    && patch_rollout_get($once)['current_ring'] === 'canary', 'an offline computer holds the ordinary baked ring');
$online(32, true);
$offer(32, $kbs);
$q('UPDATE client_autonomy_policies SET updates_paused_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$soak = patch_rollout_get($once)['ring_started_at'];
$tick();
check(patch_rollout_get($once)['current_ring']==='canary' && patch_rollout_get($once)['ring_started_at']===$soak
    && patch_rollout_hold_latest($p,$once)[32]['reason']==='updates_paused',
    'a one-time plan waits for a paused computer exactly as it waits for an offline one');
$q('UPDATE client_autonomy_policies SET updates_paused_at=NULL WHERE tenant_id=1 AND client_id=3');
$openApp = mp_job_insert($p, 32, null, 'winget_install', 'Example.App');
$before = $jobs(32);
$tick();
check($jobs(32) === $before && $target($once,32)['state'] === 'pending', 'ordinary targets also wait for an open install');
$finish($openApp);
$tick();
$finish((int)$target($once,32)['install_job_id']);
$offer(32, [], true);
$tick();
$tick();
check($target($once,32)['state'] === 'installed' && patch_rollout_get($once)['current_ring'] === 'canary',
    'a pending restart also holds the ordinary baked ring');
$q('UPDATE maintenance_windows SET is_enabled=1 WHERE tenant_id=1 AND id=1');
$q('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$tick();
check($target($once,32)['reboot_job_id'] === null && $target($once,32)['state'] === 'installed'
    && patch_rollout_get($once)['current_ring'] === 'canary' && patch_rollout_hold_latest($p,$once)[32]['reason'] === 'restart_person',
    'a client stop leaves the existing personal wait in the same one-time stage');
$q('UPDATE client_autonomy_policies SET stopped_at=NULL WHERE tenant_id=1 AND client_id=3');
$online(32, true);
$tick();
check($target($once,32)['reboot_job_id'] === null && $target($once,32)['state'] === 'installed'
    && patch_rollout_get($once)['current_ring'] === 'canary', 'resuming in a window leaves a one-time plan waiting for a person');
$q('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$tick();
check(patch_rollout_restart_waiting($p,$once) === 1, 'a stop preserves the restart wait');
$offer(32, []);
$tick();
check($target($once,32)['state'] === 'verified' && patch_rollout_get($once)['current_ring'] === 'broad',
    'the ordinary plan promotes only after the last computer verifies');
$tick();
check(patch_rollout_get($once)['status'] === 'completed', 'the ordinary final empty ring completes immediately');

tenant_unbind();
try {
    tenant_scope(2, static function () use ($p, $now): void {
        check(patch_client_block_reason($p, 3, $now) === null && patch_rollout_get(1) === null, 'foreign client holds and rollouts are invisible');
    });
} finally { tenant_bind(1); }
check(patch_client_block_reason($p, 3, $now) === 'client_stopped', 'the same client id still reads its stop in the owning tenant');

// A global run can serve the next client while keeping the stopped computers visible.
$setRing(41,'device',130,'early');
$online(130,true);
$offer(130,$kbs);
$q("INSERT INTO patch_rollouts(tenant_id,schedule_id,scope_type,ring_order,current_ring,ring_started_at,advance_after_min,status)
    VALUES(1,?,'global',JSON_ARRAY('canary','early'),'canary',UTC_TIMESTAMP()-INTERVAL 2 DAY,1440,'running')",[$global]);
$shared = (int)$p->lastInsertId();
$tick();
$tick();
check(patch_rollout_get($shared)['current_ring']==='early' && $target($shared,130)['state']==='installing'
    && $target($shared,30)['state']==='pending' && $target($shared,32)['state']==='pending',
    'a stopped client cannot freeze a global plan for another client');
$plans = array_column(json_decode($run('data-1'),true,512,JSON_THROW_ON_ERROR)['rollouts'],null,'id');
check($plans[$shared]['stage_holds']===[['ring'=>'canary','reason'=>'client_stopped','count'=>2]],
    'the plan row keeps the earlier stage and its two Westy holds visible');
$q("UPDATE patch_rollouts SET status='paused' WHERE id=? AND tenant_id=1",[$shared]);
$finish((int)$target($shared,130)['install_job_id']);
$q("UPDATE patch_rollout_targets SET state='installed' WHERE rollout_id=? AND agent_id=130",[$shared]);
$q("UPDATE patch_rollout_targets SET kb_list='KB5001002' WHERE rollout_id=? AND agent_id IN (30,32)",[$shared]);
$q("UPDATE patch_rollout_targets SET state='verified' WHERE rollout_id=? AND agent_id=32",[$shared]);
foreach (['canary',''] as $stage) {
    $q('UPDATE patch_rollouts SET current_ring=? WHERE tenant_id=1 AND id=?',[$stage,$shared]);
    [$code,$undo] = $post(['action'=>'rollout_rollback','id'=>$shared]);
    check($code===200 && $undo['targets']===($stage==='' ? 1 : 0)
        && !in_array('patch_rollback',$jobs(30),true) && !in_array('patch_rollback',$jobs(32),true),
        'rollback ignores a retained KB on a refused or already compliant target');
}
check($jobs(130)===['patch_install','patch_rollback'], 'rollback includes the completed install');

$q("INSERT INTO patch_rollouts(tenant_id,schedule_id,scope_type,scope_id,ring_order,current_ring,ring_started_at,advance_after_min,status)
    VALUES(1,?,'client',3,JSON_ARRAY('canary','early','broad'),'canary',UTC_TIMESTAMP()-INTERVAL 2 DAY,1440,'running')",[$paused]);
$pausedRun = (int)$p->lastInsertId();
$q('UPDATE client_autonomy_policies SET stopped_at=NULL,updates_paused_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$beforePause = $jobs(30);
$tick();
check(patch_rollout_get($pausedRun)['current_ring']==='early' && $enrolled($pausedRun)===[30,32]
    && $jobs(30)===$beforePause && patch_rollout_hold_latest($p,$pausedRun)[30]['reason']==='updates_paused',
    'a pause longer than the soak leaves the computer waiting and promotes the recurring stage');
$online(32,false);
$q('UPDATE client_autonomy_policies SET updates_paused_at=NULL WHERE tenant_id=1 AND client_id=3');
$tick();
check(patch_rollout_get($pausedRun)['current_ring']==='broad' && patch_rollout_hold_latest($p,$pausedRun)[32]['reason']==='offline',
    'the empty early stage advances while an earlier computer is offline');
$q("UPDATE patch_rollouts SET status='paused' WHERE id=? AND tenant_id=1",[$pausedRun]);
$q('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');

// One client's failure rolls back only that schedule. Other clients are still attempted.
foreach ([14,15] as $client) {
    $q('INSERT INTO clients(id,tenant_id,name) VALUES(?,1,?)', [$client,"Client $client"]);
    $addAgent($client*10, $client, 'Windows 11 Pro');
}
$p->exec("CREATE TRIGGER refuse_fixture_standard BEFORE INSERT ON patch_rollout_schedules FOR EACH ROW
    BEGIN IF NEW.tenant_id=1 AND NEW.scope_type='client' AND NEW.scope_id=14 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic client failure'; END IF; END");
$aggregate = null;
try { patch_default_schedules_ensure($p, $now); } catch (RuntimeException $e) { $aggregate = $e; }
check($aggregate !== null && get_class($aggregate) === RuntimeException::class
    && array_map('intval', $q('SELECT scope_id FROM patch_rollout_schedules WHERE tenant_id=1 AND is_default=1 AND scope_id IN (14,15)')->fetchAll(PDO::FETCH_COLUMN)) === [15],
    'ensure reports the failed client after the later eligible client commits');
$p->exec('DROP TRIGGER refuse_fixture_standard');
check(patch_default_schedules_ensure($p, $now) === 1, 'retry creates just the missing schedule');

// A recurring plan can promote immediately past a restart wait while continuing to check that computer.
$q("INSERT INTO patch_rollouts(tenant_id,schedule_id,scheduled_for,scope_type,scope_id,ring_order,current_ring,ring_started_at,advance_after_min,status)
    VALUES(1,?,'2027-01-06 18:00:00','client',3,'[\"canary\",\"broad\"]','canary',UTC_TIMESTAMP()-INTERVAL 1 HOUR,0,'running')", [$paused]);
$immediate = (int)$p->lastInsertId();
$q('UPDATE client_autonomy_policies SET stopped_at=NULL WHERE tenant_id=1 AND client_id=3');
$online(30,true);
$online(32,true);
$offer(30,[]);
$offer(32,$kbs,true);
$tick();
check($target($immediate,32)['state'] === 'pending' && patch_rollout_get($immediate)['current_ring'] === 'broad'
    && patch_rollout_restart_waiting($p,$immediate) === 1, 'a personal wait does not delay the next recurring stage even at zero minutes');
$tick();
check(patch_rollout_get($immediate)['status'] === 'running','promotion does not complete a recurring plan with a restart wait');
$offer(32,[]);
$tick();
check(patch_rollout_get($immediate)['status'] === 'completed','the earlier stage still finishes after the restart');

// Exercise the disclosure independently of the cron writer, including a retained foreign device.
$p->exec("ALTER TABLE users ADD full_name VARCHAR(128) DEFAULT '', ADD username VARCHAR(64) DEFAULT ''");
$q("UPDATE users SET full_name='Pat West' WHERE tenant_id=1 AND id=1");
$q("INSERT INTO clients(id,tenant_id,name) VALUES(16,1,'Hold test client')");
foreach ([201=>'Lab PC',202=>'Field PC',203=>'Later PC'] as $id=>$name) {
    $addAgent($id, 16, 'Windows 11 Pro');
    $q('UPDATE agents SET display_name=? WHERE tenant_id=1 AND id=?', [$name,$id]);
}
$setRing(51, 'device', 201, 'canary');
$setRing(52, 'device', 202, 'canary');
$q("INSERT INTO patch_rollouts(tenant_id,scope_type,scope_id,ring_order,current_ring,ring_started_at,advance_after_min,status)
    VALUES(1,'client',16,'[\"canary\",\"broad\"]','canary',UTC_TIMESTAMP()-INTERVAL 2 DAY,60,'running')");
$holdPlan = (int)$p->lastInsertId();
$observed = '2026-12-01 08:00:00';
$until = '2026-12-09 08:00:00';
$seedEvent = static function (int $tenant, int $agent, array $event) use ($p,$holdPlan): void {
    mp_audit_write($p, $tenant, null, $agent, 'patch_rollout_target_hold',
        "rollout#$holdPlan ".json_encode($event, JSON_THROW_ON_ERROR), '', true);
};
foreach ([201=>'offline',202=>'updates_paused'] as $id=>$reason) {
    $q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state) VALUES(?,?,'canary','pending')", [$holdPlan,$id]);
    $event = ['state'=>'held','target'=>(int)$p->lastInsertId(),'reason'=>$reason,'since'=>$observed,
        'until'=>$id === 202 ? $until : null,'observed_at'=>$observed,'result'=>''];
    $seedEvent(1, $id, $event);
}
$seedEvent(2, 202, ['reason'=>'install_open'] + $event);
$q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state) VALUES(?,2,'canary','pending')", [$holdPlan]);
$holds = static fn(string $actor, ?string $errorLog = null): array =>
    json_decode($run("holds-$actor-$holdPlan", errorLog:$errorLog), true, 512, JSON_THROW_ON_ERROR);
[$http,$foreign] = $holds('2');
check($http === 404 && $foreign['ok'] === false && !str_contains(json_encode($foreign), 'Lab PC'), 'a foreign rollout returns 404 without names');
[$http,$guest] = $holds('guest');
check($http === 401 && $guest['ok'] === false, 'no session returns 401');
[$http,$detail] = $holds('1');
$rows = array_column($detail['computers'], null, 'agent_id');
check($http === 200 && $detail['ok'] && $detail['more'] === 0 && count($rows) === 3 && !isset($rows[2])
    && $rows[201]['name'] === 'Lab PC' && $rows[201]['hold']['code'] === 'offline' && $rows[201]['hold']['since'] === $observed
    && $rows[201]['hold']['until'] === null && $rows[202]['hold']['code'] === 'updates_paused' && $rows[202]['hold']['until'] === $until
    && $rows[203]['hold']['code'] === 'stage_waiting' && $rows[203]['stage'] === 'broad', 'three owned computers include the later stage and actual deadlines');
foreach ($rows as $row) check($row['hold']['reason'] !== '' && $row['hold']['release'] !== '', 'every waiting computer has a reason and a release');
$p->beginTransaction();
try {
    foreach ([201,202,203] as $id) $offer($id, $kbs, true);
    $q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state) VALUES(?,203,'broad','pending')", [$holdPlan]);
    check(patch_rollout_restart_waiting($p,$holdPlan) === 0,
        'a later stage, an offline target and a paused target have no restart wait from this plan');
    $seedEvent(1,201,['target'=>(int)$target($holdPlan,201)['id'],'reason'=>'restart_person','until'=>null] + $event);
    check(patch_rollout_restart_waiting($p,$holdPlan) === 1, 'only the held target counts before a Windows install');
} finally { $p->rollBack(); }
$labTarget = (int)$q('SELECT id FROM patch_rollout_targets WHERE rollout_id=? AND agent_id=201', [$holdPlan])->fetchColumn();
$holdLog = $root.'/hold-evidence.log';
file_put_contents($holdLog, '');
$unreadable = 'synthetic-unreadable-detail';
foreach ([1,2] as $n) {
    mp_audit_write($p, 1, null, 201, PATCH_HOLD_ACTION, "rollout#$holdPlan $unreadable-$n", '', true);
}
$newestCorrupt = (int)$p->lastInsertId();
[, $fallback] = $holds('1', $holdLog);
$lines = file($holdLog, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
check($fallback === $detail && count($lines) === 1 && str_contains($lines[0], '[milepost] ')
    && str_contains($lines[0], "rollout=$holdPlan ") && str_contains($lines[0], 'rejected=2 ')
    && str_ends_with($lines[0], "newest_audit_id=$newestCorrupt") && !str_contains($lines[0], $unreadable),
    'two unreadable observations yield the older valid row and one diagnostic with the count and newest audit id');

file_put_contents($holdLog, '');
$before = $audit(PATCH_HOLD_ACTION);
$previousLog = ini_set('error_log', $holdLog);
try {
    patch_rollout_hold_observe($p, patch_rollout_get($holdPlan), $target($holdPlan, 201), null,
        ['reason'=>'earlier_command', 'until'=>$unreadable], $observed);
} finally { ini_set('error_log', $previousLog); }
$lines = file($holdLog, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
check($audit(PATCH_HOLD_ACTION) === $before && count($lines) === 1 && str_contains($lines[0], '[milepost] ')
    && str_ends_with($lines[0], "rollout=$holdPlan target=$labTarget") && !str_contains($lines[0], $unreadable),
    'an invalid observation is logged once with its rollout and target and writes no audit row');

require_once $root.'/lib/repair_execution.php';
repair_test_seed_unknown_job($p, 61000, 201, 'synthetic past delivery');
$fence = repair_execution_expired_hold($p, 201, null, null, false);
$fenceUntil = $fence['releases_at'] ?? null;
check(patch_hold_timestamp($fenceUntil), 'the expired command supplies its own UTC release time');
$labEvent = ['target'=>$labTarget,'reason'=>'earlier_command','until'=>$fenceUntil] + $event;
$seedEvent(1, 201, $labEvent);
[, $detail] = $holds('1');
$fenced = array_column($detail['computers'], null, 'agent_id')[201]['hold'];
check($fenced['code'] === 'earlier_command' && $fenced['until'] === $fenceUntil
    && str_contains($fenced['release'], 'Open the computer to see how to release it.')
    && str_contains($fenced['release'], "$fenceUntil UTC at the latest"), 'an earlier-command hold shows both the release action and its latest UTC time');

$graceJob = mp_job_insert($p, 201, null, 'patch_install', 'KB5000001');
$q("UPDATE jobs SET status='done',picked_at=?,finished_at=? WHERE id=?", ['2026-12-09 06:59:00','2026-12-09 07:00:01',$graceJob]);
$q("UPDATE patch_rollout_targets SET state='installed',kb_list='KB5000001',install_job_id=? WHERE id=?",
    [$graceJob, $labTarget]);
$graceEvent = ['reason'=>'restart_grace','until'=>$until] + $labEvent;
$seedEvent(1, 201, $graceEvent);
[, $detail] = $holds('1');
$grace = array_column($detail['computers'], null, 'agent_id')[201]['hold'];
check($grace['until'] === $until && $grace['reason'] === 'An earlier version of Milepost was waiting to restart this computer.'
    && !str_contains($grace['release'], 'window'), 'a historical grace wait retains its date without predicting a restart');
$seedEvent(1, 202, ['state'=>'resumed','observed_at'=>$until,'result'=>'install started'] + $event);
$q("UPDATE patch_rollout_targets SET state='installing' WHERE rollout_id=? AND agent_id=202", [$holdPlan]);
[, $detail] = $holds('1');
$released = array_column($detail['computers'], null, 'agent_id')[202];
check($released['hold'] === null && $released['resumed']['result'] === 'install started' && $released['resumed']['at'] === $until,
    'an installing computer retains the recorded resume result');
check(array_column($detail['computers'], 'agent_id') === [201,203,202], 'enrolled and future-stage waits both precede release history');

$seedEvent(1, 201, ['state'=>'resumed', 'observed_at'=>$until, 'result'=>'restart sent'] + $graceEvent);
[, $detail] = $holds('1');
$sent = array_column($detail['computers'], null, 'agent_id')[201];
check($sent['hold'] === null && $sent['resumed']['result'] === 'restart sent', 'a sent restart initially appears in history');
$seedEvent(1, 202, ['state'=>'resumed', 'observed_at'=>'2026-12-09 08:05:00', 'result'=>'install started'] + $event);
$setPlanStatus = 'UPDATE patch_rollouts SET status=? WHERE tenant_id=1 AND id=?';
foreach (['completed','draft'] as $inactiveStatus) {
    $q($setPlanStatus, [$inactiveStatus,$holdPlan]);
    [$http,$inactive] = $holds('1');
    check($http === 200 && $inactive['rollout']['status'] === $inactiveStatus
        && array_column($inactive['computers'], 'agent_id') === [202,201]
        && $inactive['computers'][1] === $sent,
        "a $inactiveStatus plan keeps its restart history without an active hold");
}
$q($setPlanStatus, ['running',$holdPlan]);
check($holds('2') === [404,$foreign], 'another tenant cannot read restart history');
check($post(['action'=>'rollout_status','id'=>$holdPlan,'to'=>'paused'])[0] === 200, 'staff pause accepted');
[, $detail] = $holds('1');
check($detail['plan_hold']['code'] === 'plan_paused' && str_contains($detail['plan_hold']['reason'], 'Pat West')
    && array_column(array_column($detail['computers'],'hold'),'code') === array_fill(0,3,'plan_paused'),
    'the named staff pause overrides stale waits, installing work and later stages');
// The cron commits promotion one tick before enrolling the new stage. A pause can land in that gap.
$q("UPDATE patch_rollouts SET current_ring='broad',ring_started_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND id=?", [$holdPlan]);
[, $detail] = $holds('1');
$promoted = array_column($detail['computers'], null, 'agent_id');
check(count($promoted) === 3 && $promoted[203]['state'] === 'not_started' && $promoted[203]['hold']['code'] === 'plan_paused',
    'a paused stage still lists its computers between promotion and first enrollment');
check($post(['action'=>'rollout_status','id'=>$holdPlan,'to'=>'halted'])[0] === 200, 'staff stop accepted');
[, $detail] = $holds('1');
check($detail['plan_hold']['code'] === 'plan_stopped' && count($detail['computers']) === 2
    && array_column(array_column($detail['computers'],'hold'),'code') === ['plan_stopped','plan_stopped'],
    'stopped plans explain the terminal state for unfinished targets');
$seedEvent(1, 201, ['state'=>'resumed','observed_at'=>$until,'result'=>'nothing left to install'] + $graceEvent);
$q("UPDATE patch_rollout_targets SET state='verified' WHERE rollout_id=? AND agent_id IN (201,202)", [$holdPlan]);
foreach (range(401,600) as $id) {
    $addAgent($id, 16, 'Windows 11 Pro');
    $q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state) VALUES(?,?,'canary','pending')", [$holdPlan,$id]);
}
[, $detail] = $holds('1');
check(count($detail['computers']) === 200 && $detail['more'] === 2 && array_column($detail['computers'], 'agent_id') === range(401,600),
    'all 200 waiting computers take precedence over the two earlier finished computers with release history');

$q("UPDATE patch_rollout_targets SET state='verified' WHERE rollout_id=? AND agent_id BETWEEN 401 AND 599", [$holdPlan]);
$q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state) VALUES(?,203,'broad','verified')", [$holdPlan]);
$historyTargets = $q('SELECT id,agent_id FROM patch_rollout_targets WHERE rollout_id=? AND (agent_id=203 OR agent_id BETWEEN 401 AND 599)', [$holdPlan]);
foreach ($historyTargets->fetchAll(PDO::FETCH_ASSOC) as $t) {
    $at = in_array((int)$t['agent_id'], [203,599], true) ? '2026-12-09 10:00:00' : '2026-12-09 09:00:00';
    $seedEvent(1, (int)$t['agent_id'], ['state'=>'resumed', 'target'=>(int)$t['id'], 'observed_at'=>$at,
        'result'=>'nothing left to install'] + $event);
}
[, $detail] = $holds('1');
check(array_column($detail['computers'], 'agent_id') === [600,599,203,...range(401,597)] && $detail['more'] === 3,
    'the wait comes first and the cap keeps the newest resumes, breaking ties by ascending target id');

$at = strtotime('2026-12-12 12:00:00 UTC');
foreach ([201,202,203] as $id) $offer($id, [], $id !== 203);
$q('UPDATE agent_patch_status SET reboot_pending_since=FROM_UNIXTIME(?) WHERE agent_id IN (201,203)', [$at-7*86400-1]);
$q('UPDATE agent_patch_status SET reboot_pending_since=FROM_UNIXTIME(?) WHERE agent_id=202', [$at-7*86400]);
$late = patch_restart_overdue($p,$at,7,16);
check(count($late) === 1 && (int)$late[0]['agent_id'] === 201 && $late[0]['name'] === 'Lab PC'
    && $late[0]['client'] === 'Hold test client' && $late[0]['since'] === '2026-12-05 11:59:59',
    'strictly more than seven days, measured from the Windows flag');
$q('UPDATE agent_patch_status SET reboot_pending_since=NULL WHERE agent_id=202');
$both = patch_restart_overdue($p,$at,7,16);
check(array_map('intval',array_column($both,'agent_id')) === [201,202] && $both[1]['since'] === null
    && $both[1]['client'] === 'Hold test client', 'an unknown start is listed separately after known overdue dates');
$q('UPDATE agent_patch_status SET reboot_pending=0 WHERE agent_id=201');
check(patch_restart_overdue($p,$at,7,16) === [$both[1]], 'unknown dates alone are visible');
$q('UPDATE agent_patch_status SET reboot_pending=1 WHERE agent_id=201');
$q('UPDATE agent_patch_status SET reboot_pending_since=FROM_UNIXTIME(?) WHERE agent_id=202', [$at-7*86400]);
$q("UPDATE agents SET client_id=NULL WHERE id=201");
check(in_array(201,array_map('intval',array_column(patch_restart_overdue($p,$at),'agent_id')),true),
    'a computer without a client still appears in the fleet list');
$q("UPDATE agents SET client_id=16 WHERE id=201");
check(patch_restart_overdue($p,$at,7,3) === [], 'another client cannot appear');
$q('UPDATE agents SET is_archived=1 WHERE id=201');
check(patch_restart_overdue($p,$at,7,16) === [], 'archived computers are omitted');
$q('UPDATE agents SET is_archived=0 WHERE id=201');
tenant_unbind();
try {
    tenant_scope(2, static function () use ($p,$at): void {
        check(patch_restart_overdue($p,$at,7,16) === [], 'a foreign client has no visible restart waits');
    });
} finally { tenant_bind(1); }

$q('UPDATE patch_rollout_schedules SET is_enabled=1 WHERE tenant_id=1 AND id=?', [$first]);
$legacySlot = '2027-03-03 18:00:00';
$legacyRun = $expand($first, $legacySlot);
check($legacyRun !== null && patch_rollout_get($legacyRun)['scheduled_for'] === $legacySlot,
    'before the zone migration the standard schedule still expands in UTC');
mp_test_execute_sql_file($p, mp_test_migration('2026-12-08_client_update_time_zone.sql'));
$q("UPDATE clients SET update_time_zone='America/New_York' WHERE tenant_id=1 AND id=1");
$q("UPDATE clients SET update_time_zone='Australia/Sydney' WHERE tenant_id=2 AND id=2");
$previewId = $custom(1,'device',1,1);
$q("UPDATE patch_rollout_schedules SET recurrence='weekly',dow=3,at_time='18:00:00' WHERE tenant_id=1 AND id=?", [$previewId]);
$previewRows = array_column(json_decode($run('data-1'),true,512,JSON_THROW_ON_ERROR)['schedules'],null,'id');
$display = $previewRows[$previewId];
$displayTs = strtotime($display['next_run_at'].' UTC');
check($display['time_zone'] === 'America/New_York' && $displayTs !== false
    && patch_schedule_due_slot($schedule($previewId), $displayTs, 'America/New_York') === $display['next_run_at']
    && $display['next_run_local'] === (new DateTimeImmutable('@'.$displayTs))->setTimezone(new DateTimeZone('America/New_York'))->format('Y-m-d H:i:s e')
    && $previewRows[$global]['time_zone'] === 'UTC', 'the actual staff endpoint reports the scheduler-verified device slot and keeps global schedules in UTC');
$pollLog = $root.'/zone-poll.log';
file_put_contents($pollLog, '');
$q('UPDATE patch_rollout_schedules SET enabled_at=UTC_TIMESTAMP() + INTERVAL 90 DAY WHERE tenant_id=1 AND id=?', [$previewId]);
$pollRows = json_decode($run('data-1', errorLog:$pollLog), true, 512, JSON_THROW_ON_ERROR)['schedules'];
$unavailable = array_column($pollRows, null, 'id')[$previewId];
check($unavailable['next_run_at'] === null && $unavailable['next_run_local'] === null && $unavailable['next_run_status'] === 'Next run unavailable'
    && !str_contains(file_get_contents($pollLog), '[milepost] Update schedule preview unavailable'),
    'the polling endpoint reports a slot beyond the preview horizon without logging the unavailable prediction');
$q('UPDATE patch_rollout_schedules SET enabled_at=NULL WHERE tenant_id=1 AND id=?', [$previewId]);
$q("UPDATE clients SET update_time_zone='US/Eastern' WHERE tenant_id=1 AND id=1");
$invalidDisplay = array_column(json_decode($run('data-1'),true,512,JSON_THROW_ON_ERROR)['schedules'],null,'id')[$previewId];
check($invalidDisplay['next_run_at'] === null && $invalidDisplay['next_run_status'] === 'Time zone not recognised'
    && $expand($previewId, '2027-03-10 23:00:00') === null, 'an unrecognised stored zone has no staff estimate and creates no rollout');
$q("UPDATE clients SET update_time_zone='America/New_York' WHERE tenant_id=1 AND id=1");
$q('INSERT INTO sites(id,client_id) VALUES(213,1),(214,2)');
$q('INSERT INTO device_groups(id,client_id) VALUES(215,1),(216,2)');
foreach (['client'=>1,'site'=>213,'group'=>215,'device'=>1] as $type=>$scopeId) {
    check(patch_schedule_zone($p, ['tenant_id'=>1,'scope_type'=>$type,'scope_id'=>$scopeId]) === 'America/New_York',
        "$type schedule inherits the owning client's zone");
}
foreach (['client'=>2,'site'=>214,'group'=>216,'device'=>2,'global'=>null] as $type=>$scopeId) {
    check(patch_schedule_zone($p, ['tenant_id'=>1,'scope_type'=>$type,'scope_id'=>$scopeId]) === null,
        "$type scope never inherits a foreign client's zone");
}
foreach (['2027-03-10 23:00:00','2027-03-17 22:00:00','2027-11-03 22:00:00','2027-11-10 23:00:00'] as $expected) {
    $before = gmdate('Y-m-d H:i:s', strtotime($expected.' UTC') - 1);
    check($expand($first, $before) === null, "the standard plan waits until $expected UTC");
    $zonedRun = $expand($first, $expected);
    check($zonedRun !== null && patch_rollout_get($zonedRun)['scheduled_for'] === $expected
        && $schedule($first)['last_run_at'] === $expected && $expand($first, $expected) === null, "one New York rollout at $expected UTC");
}
// The production primary key is globally unique. Shadow clients only on this connection
// so both tenants can have the exact same numeric id and the isolation check is observable.
$p->exec('CREATE TEMPORARY TABLE clients(id INT,tenant_id INT,update_time_zone VARCHAR(64),PRIMARY KEY(tenant_id,id))');
try {
    $q("INSERT INTO clients VALUES(1,2,'Australia/Sydney'),(1,1,'America/New_York')");
    tenant_unbind();
    try {
        tenant_scope(2, static function () use ($p): void {
            check(patch_schedule_zone($p, ['tenant_id'=>2,'scope_type'=>'client','scope_id'=>1]) === 'Australia/Sydney',
                'the colliding id resolves to the second tenant inside its own scope');
        });
    } finally { tenant_bind(1); }
    check($expand($first, '2027-11-17 07:00:00') === null, 'the other tenant cannot advance the New York schedule');
    $collisionRun = $expand($first, '2027-11-17 23:00:00');
    check($collisionRun !== null && patch_rollout_get($collisionRun)['scheduled_for'] === '2027-11-17 23:00:00',
        'same-id clients in different tenants produce the first tenant’s own UTC slot');
} finally { $p->exec('DROP TEMPORARY TABLE clients'); }

require_once $root.'/lib/client_autonomy.php';
$allSchedules = static fn() => $q('SELECT * FROM patch_rollout_schedules ORDER BY tenant_id,id')->fetchAll(PDO::FETCH_ASSOC);
$beforeZoneSave = $allSchedules();
$q("INSERT INTO users(id,tenant_id,is_active,role) VALUES(300,1,1,'tech')");
$saveZone = static function (int $uid, int $client, string $zone, string $csrf='synthetic-s1-csrf') use ($p): void {
    $previous = [$_SERVER['REQUEST_METHOD'] ?? null, $_POST, $GLOBALS['s1_fixture_user'] ?? null];
    try {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = ['csrf'=>$csrf];
        $GLOBALS['s1_fixture_user'] = ['id'=>$uid,'tenant_id'=>1,'role'=>'admin']; // The locked database role is authoritative.
        client_update_time_zone_set($p, $client, $zone);
    } finally { [$_SERVER['REQUEST_METHOD'], $_POST, $GLOBALS['s1_fixture_user']] = $previous; }
};
foreach ([
    [300,1,'UTC','Only a current MSP administrator can do that.'],
    [1,2,'UTC','Client unavailable.'],
    [1,1,'US/Eastern','Time zone not recognised.'],
] as [$uid,$client,$zone,$message]) {
    try { $saveZone($uid,$client,$zone); throw new RuntimeException('Expected a refused zone save'); }
    catch (DomainException $e) { check($e->getMessage() === $message, $message); }
}
try { $saveZone(1,1,'UTC','invalid'); throw new LogicException('A save without CSRF was accepted'); }
catch (RuntimeException $e) { check($e->getMessage() === 'Invalid CSRF token', 'zone save checks CSRF'); }
$savedZones = static fn() => $q('SELECT update_time_zone FROM clients WHERE id IN (1,2) ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
check($savedZones() === ['America/New_York','Australia/Sydney'] && $audit('client_update_time_zone') === [],
    'rejected saves preserve both clients and write no success audit');
$saveZone(1,1,'America/Los_Angeles');
check($savedZones() === ['America/Los_Angeles','Australia/Sydney'], 'an administrator updates only the named client');
$saveZone(1,1,'');
check($savedZones() === [null,'Australia/Sydney'] && $allSchedules() === $beforeZoneSave,
    'clearing the zone restores NULL and every schedule row is identical, including enable and last run fields');
$auditRows = $q("SELECT tenant_id,user_id,detail FROM audit_log WHERE action='client_update_time_zone' ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
check(count($auditRows) === 2, 'both successful saves have one audit record');
foreach ([['America/New_York','America/Los_Angeles'],['America/Los_Angeles',null]] as $index=>[$oldZone,$newZone]) {
    $entry = $auditRows[$index];
    check((int)$entry['tenant_id'] === 1 && (int)$entry['user_id'] === 1
        && json_decode($entry['detail'], true, 8, JSON_THROW_ON_ERROR) ===
            ['client_id'=>1,'old'=>['update_time_zone'=>$oldZone],'new'=>['update_time_zone'=>$newZone]],
        'audit identifies the tenant, administrator, client and zone change');
}
$q("UPDATE clients SET update_time_zone='UTC' WHERE tenant_id=1 AND id=1");
$saveZone(1,1,'UTC');
$zoneAudits = $audit('client_update_time_zone');
check($savedZones() === [null,'Australia/Sydney'] && $allSchedules() === $beforeZoneSave && count($zoneAudits) === 3
    && json_decode($zoneAudits[2], true, 8, JSON_THROW_ON_ERROR) ===
        ['client_id'=>1,'old'=>['update_time_zone'=>'UTC'],'new'=>['update_time_zone'=>null]],
    'saving explicit UTC on a legacy UTC row stores and audits NULL without changing any schedule or the other tenant');

$p->exec('ALTER TABLE policies MODIFY id INT UNSIGNED NOT NULL AUTO_INCREMENT, ADD description TEXT, ADD created_by INT');
$p->exec('ALTER TABLE policy_assignments MODIFY id INT UNSIGNED NOT NULL AUTO_INCREMENT');
$fields = ['action'=>'prule_save','scope_type'=>'device','scope_id'=>203,'ring'=>'early','reboot_policy'=>'force','grace_min'=>5];
[$code,$created] = $post($fields);
check($code === 200 && $created['ok'], 'a rule can be saved with an old editor');
$rule = $created['policy_id'];
$readRule = static fn() => json_decode($q('SELECT doc_json FROM policies WHERE tenant_id=1 AND id=?',[$rule])->fetchColumn(),true)['patch_settings'];
check(!array_key_exists('reboot',$readRule()), 'new rules ignore restart settings');
$original = ['policy'=>'never','grace_min'=>60,'prompt_user'=>false];
$q('UPDATE policies SET doc_json=? WHERE tenant_id=1 AND id=?',[json_encode(['patch_settings'=>['reboot'=>$original]]),$rule]);
check($post(['policy_id'=>$rule]+$fields)[0] === 200 && $readRule()['reboot'] === $original && $readRule()['ring'] === 'early',
    'a saved rule preserves the previous restart section unchanged');
$data = json_decode($run('data-1'),true,512,JSON_THROW_ON_ERROR);
check(in_array((int)$rule, array_column($data['rules'],'policy_id'), true)
    && !str_contains(json_encode($data['rules'],JSON_THROW_ON_ERROR),'"reboot"'), 'rules hide even stored restart sections');

// Windows may install some or all of a batch before the job reports an error.
$q("INSERT INTO patch_rollouts(tenant_id,ring_order,current_ring,status) VALUES(1,JSON_ARRAY('early'),'early','paused')");
$undoPlan = (int)$p->lastInsertId();
$undoCases = [
    // Target state, job result, pickup, output, eligible.
    901 => ['failed','error',true,'Install succeeded with errors for 2 update(s).',true],
    902 => ['verified','error',true,'Install verification failed',true],
    903 => ['installing','error',true,'Install timed out',true],
    904 => ['failed','expired',true,null,true],
    905 => ['failed','expired',false,PATCH_STOP_CANCELLED.'updates were stopped.',false],
    906 => ['failed','expired',true,PATCH_STOP_REFUSED.'An update is blocked.',false],
    907 => ['failed','expired',true,'Refused by the agent platform and capability contract.',false],
    908 => ['failed','error',false,'Not delivered',false],
    909 => ['installing','running',true,null,false],
    910 => ['installing','queued',false,null,false],
    911 => ['installed','removed',true,null,true],
    912 => ['verified','removed',true,null,true],
    913 => ['failed','removed',true,null,true],
    914 => ['pending','removed',false,null,false],
    915 => ['failed','missing',false,null,false],
];
foreach ($undoCases as $agentId=>[$state,$status,$picked,$output]) {
    $addAgent($agentId,1,'Windows 11 Pro');
    $job = null;
    if ($status !== 'missing') {
        $job = mp_job_insert($p,$agentId,null,'patch_install','KB5001001,KB5001002');
        $result = $status === 'removed' ? 'expired' : $status;
        $q("UPDATE jobs j JOIN agents a ON a.id=j.agent_id SET j.status=?,j.output=?,
            j.picked_at=IF(?,UTC_TIMESTAMP(),NULL),j.finished_at=IF(?,UTC_TIMESTAMP(),NULL)
            WHERE a.tenant_id=1 AND j.id=?",[$result,$output,(int)$picked,(int)in_array($result,['error','expired'],true),$job]);
    }
    $q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,kb_list,install_job_id)
        VALUES(?,?,'early',?,'KB5001001,KB5001002',?)",[$undoPlan,$agentId,$state,$job]);
    if ($status === 'removed') {
        $q('DELETE j FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=1 AND j.id=?',[$job]);
    }
}
[$code,$undo] = $post(['action'=>'rollout_rollback','id'=>$undoPlan]);
check($code===200 && $undo['targets']===7, 'rollback includes partial installs and ended jobs with a pickup');
foreach ($undoCases as $agentId=>[$state,$status,$picked,$output,$eligible]) {
    $payloads = $q("SELECT j.payload FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=1 AND j.agent_id=? AND j.job_type='patch_rollback'",[$agentId])->fetchAll(PDO::FETCH_COLUMN);
    check($payloads===($eligible ? ['KB5001001,KB5001002'] : []), "rollback eligibility for $state target $agentId with $status job");
}

$q("UPDATE tenants SET status='suspended' WHERE id=1");
try { patch_default_schedules_ensure($p, $now); throw new RuntimeException('Inactive tenant unexpectedly accepted'); }
catch (TenantLifecycleInvalid $e) { check(true, 'a lifecycle refusal propagates unchanged'); }
echo "Default patch schedule MySQL checks passed\n";
