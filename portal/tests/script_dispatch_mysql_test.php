<?php
/** Run the actual scheduled-script cron against a disposable InnoDB schema. No agent runs jobs. */
declare(strict_types=1);
require_once __DIR__ . '/sql_file.php';

$host = getenv('MILEPOST_TEST_DB_HOST');
$base = (string)getenv('MILEPOST_TEST_DB_NAME');
if (PHP_SAPI !== 'cli' || !$host || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D', $base)
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES') exit(2);

$suffix = bin2hex(random_bytes(6));
$schema = $base . '_schedule_' . $suffix;
$root = sys_get_temp_dir() . '/mp-schedule-' . $suffix;
$config = [
    'db' => ['host' => $host, 'port' => (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306), 'name' => $schema,
        'user' => getenv('MILEPOST_TEST_DB_USER'), 'pass' => getenv('MILEPOST_TEST_DB_PASS') ?: '', 'charset' => 'utf8mb4'],
    'tenancy' => ['mode' => 'pool'],
    'automation' => ['scheduled_enabled' => true],
    'alerts' => ['offline_after_min' => 30],
];
$admin = new PDO('mysql:host=' . $host . ';port=' . $config['db']['port'], $config['db']['user'], $config['db']['pass'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$admin->exec("CREATE DATABASE `$schema` CHARACTER SET utf8mb4");
register_shutdown_function(static fn() => $admin->exec("DROP DATABASE `$schema`"));
if (!mkdir($root, 0700)) throw new RuntimeException('Fixture root creation failed');
register_shutdown_function(static function () use ($root): void {
    foreach (['lib', 'cron', 'config'] as $dir) {
        $path = $root . '/' . $dir;
        if (!is_dir($path)) continue;
        foreach (glob($path . '/*.php') as $file) unlink($file);
        rmdir($path);
    }
    rmdir($root);
});
foreach (['lib', 'cron', 'config'] as $dir) {
    if (!mkdir($root . '/' . $dir, 0700)) throw new RuntimeException('Fixture directory creation failed');
}
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    if (!copy($file, $root . '/lib/' . basename($file))) throw new RuntimeException('Fixture library copy failed');
}
if (!copy(__DIR__ . '/../cron/script_dispatch.php', $root . '/cron/script_dispatch.php')
    || file_put_contents($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';') === false) {
    throw new RuntimeException('Dispatcher fixture setup failed');
}

require_once __DIR__.'/westy_s1_fixture.php';
require_once __DIR__.'/repair_recipe_allow_fixture.php';
s1_fixture_stage_auth($root);
require $root . '/lib/automation_approval.php';
require_once $root . '/lib/tenancy.php';
require_once $root . '/lib/jobs.php';
require_once $root . '/lib/repair_execution.php';
$pdo = db();
// The real cron now records operational receipts on its own independent connection.
mp_test_execute_sql_file($pdo, mp_test_migration('2026-11-16_cron_heartbeats.sql'));
foreach ([
    'users (id INT PRIMARY KEY, tenant_id INT, is_active INT, role VARCHAR(20))',
    'tenants (id INT UNSIGNED PRIMARY KEY, status VARCHAR(20))',
    'clients (id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, suite_customer_id CHAR(36))',
    'agents (id INT PRIMARY KEY, tenant_id INT, client_id INT, group_id INT, agent_uid VARCHAR(80),
        os_name VARCHAR(100), capabilities_json TEXT, agent_version VARCHAR(20), is_archived INT DEFAULT 0,
        last_seen_at DATETIME NULL DEFAULT CURRENT_TIMESTAMP)',
    "jobs (id INT PRIMARY KEY AUTO_INCREMENT, agent_id INT, created_by INT NULL, job_type VARCHAR(40),
        payload TEXT, status VARCHAR(20) DEFAULT 'queued', exit_code INT NULL, output TEXT,
        picked_at DATETIME NULL, finished_at DATETIME NULL, delivered_via VARCHAR(16) DEFAULT 'poll')",
    'scripts (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT NULL, language VARCHAR(20), platform VARCHAR(20) NULL,
        body TEXT, catalog_key VARCHAR(64) NULL, run_count INT DEFAULT 0)',
    "script_schedules (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT, script_id INT, name VARCHAR(80),
        scope_type VARCHAR(10), scope_id INT NULL, is_enabled INT, recurrence VARCHAR(10), at_time TIME,
        dow INT, last_run_at DATETIME DEFAULT '2001-01-01 00:00:00')",
    'automation_approval_decisions (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT, subject_type VARCHAR(20),
        subject_id INT, fingerprint CHAR(64), decision VARCHAR(20), KEY (tenant_id, subject_type, subject_id))',
    'script_dispatch_links (job_id INT PRIMARY KEY, schedule_id INT, script_id INT, agent_id INT)',
    'audit_log (id INT PRIMARY KEY AUTO_INCREMENT, tenant_id INT, user_id INT, agent_id INT,
        actor_type VARCHAR(20), ai_staff_id INT, on_behalf_of_user_id INT, case_owner_user_id INT, action VARCHAR(64), detail TEXT, ip VARCHAR(45), created_at DATETIME DEFAULT CURRENT_TIMESTAMP)',
    'westy_device_cleanup_stops (tenant_id INT, agent_id INT, client_id INT, customer_id CHAR(36),
        agent_identity_sha256 CHAR(64), stopped INT, revision INT, PRIMARY KEY (tenant_id, agent_id))',
] as $definition) {
    $pdo->exec('CREATE TABLE ' . $definition . ' ENGINE=InnoDB');
}

mp_test_execute_sql_file($pdo,mp_test_migration('westy_2026-12-09_recipe_allow_audit_index.sql'));
$pdo->exec("INSERT INTO users VALUES(1,1,1,'admin')");
$pdo->exec("INSERT INTO tenants VALUES (1, 'active'), (2, 'active')");
$customer = '11111111-1111-4111-8111-111111111111';
$pdo->prepare('INSERT INTO clients VALUES (1, 1, ?), (2, 2, ?)')->execute([$customer, $customer]);
$windows = '["powershell_jobs"]';
$agent = $pdo->prepare('INSERT INTO agents (id, tenant_id, client_id, group_id, agent_uid, os_name,
    capabilities_json, agent_version, is_archived) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
foreach ([
    [1, 1, 1, 80, 'device-1', 'Windows 11', $windows, '1.26.24', 0],
    [2, 1, 1, 80, 'device-2', 'Windows Server 2022', $windows, '1.26.24', 0],
    [3, 1, 1, 81, 'device-3', 'Ubuntu Linux', '["native_jobs_linux","powershell_jobs"]', '0.2.4', 0],
    [4, 1, 1, 81, 'device-4', 'macOS', '["native_jobs_macos","powershell_jobs"]', '0.6.0', 0],
    [5, 1, 1, 81, 'device-5', 'Windows 11', '[]', '1.26.24', 0],
    [6, 1, 1, 81, 'device-6', '', $windows, '1.26.24', 0],
    [7, 1, 1, 81, 'device-7', 'Windows 11', $windows, '1.26.24', 0],
    [8, 1, 1, 81, 'device-8', 'Windows 11', $windows, '1.26.24', 1],
    [9, 2, 2, 80, 'device-9', 'Windows 11', $windows, '1.26.24', 0],
] as $row) $agent->execute($row);
$pdo->prepare('INSERT INTO westy_device_cleanup_stops VALUES (1, 2, 1, ?, ?, 1, 1), (1, 7, 1, ?, ?, 1, 1)')
    ->execute([$customer, hash('sha256', 'device-2'), $customer, hash('sha256', 'former-device-7')]);
$historyId = tenant_scope(1, static fn(): int => mp_job_insert($pdo, 1, null, 'powershell', 'historical job'));
$history = $pdo->query('SELECT * FROM jobs WHERE id=' . $historyId)->fetch();

$schedule = static function (string $language, ?string $platform, string $body, string $scope = 'global', ?int $target = null,
    bool $keepEnabled = false) use ($pdo): int {
    if (!$keepEnabled) $pdo->exec('UPDATE script_schedules SET is_enabled=0');
    $pdo->prepare('INSERT INTO scripts (language, platform, body) VALUES (?,?,?)')->execute([$language, $platform, $body]);
    $scriptId = (int)$pdo->lastInsertId();
    $pdo->prepare("INSERT INTO script_schedules (tenant_id, script_id, name, scope_type, scope_id, is_enabled, recurrence, at_time, dow)
        VALUES (1, ?, 'Synthetic weekly', ?, ?, 1, 'weekly', '00:00:00', ?)")->execute([$scriptId, $scope, $target, (int)gmdate('w')]);
    $id = (int)$pdo->lastInsertId();
    $script = $pdo->query('SELECT * FROM scripts WHERE id=' . $scriptId)->fetch();
    $row = $pdo->query('SELECT * FROM script_schedules WHERE id=' . $id)->fetch();
    $fp = automation_approval_script_fingerprint($script);
    $pdo->prepare("INSERT INTO automation_approval_decisions (tenant_id, subject_type, subject_id, fingerprint, decision)
        VALUES (1, 'script', ?, ?, 'approved'), (1, 'schedule', ?, ?, 'approved')")
        ->execute([$scriptId, $fp, $id, automation_approval_schedule_fingerprint($row, $fp)]);
    return $id;
};

$dispatch = static function (string $expected, int $expectedExit = 0) use ($root): void {
    $proc = proc_open([PHP_BINARY, $root . '/cron/script_dispatch.php'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Could not start the test dispatcher');
    $out = trim(stream_get_contents($pipes[1]));
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    if ($rc !== $expectedExit || $err !== '' || !str_ends_with($out, '] done. ' . $expected)) {
        throw new RuntimeException("Expected dispatcher $expected (exit $expectedExit), got exit $rc / $out / $err");
    }
};

$jobsFor = static fn(int $id): array => $pdo->query('SELECT j.agent_id, j.job_type, j.payload, j.status, j.created_by
    FROM jobs j JOIN script_dispatch_links l ON j.id=l.job_id WHERE l.schedule_id=' . $id . ' ORDER BY j.agent_id')->fetchAll();
$progress = static fn(int $id): array => $pdo->query('SELECT sc.last_run_at, s.run_count
    FROM script_schedules sc JOIN scripts s ON s.id=sc.script_id WHERE sc.id=' . $id)->fetch();
$state = static fn(int $id): array => [$progress($id), $pdo->query('SELECT * FROM jobs ORDER BY id')->fetchAll(),
    $pdo->query('SELECT * FROM script_dispatch_links ORDER BY job_id')->fetchAll()];
$checks = 0;
$check = static function (bool $ok, string $label) use (&$checks): void {
    if (!$ok) throw new RuntimeException($label);
    ++$checks;
};
$cleanup = array_column(mp_builtin_script_catalog(), 'body', 'key')['maint_clear_temp'];

$mixed = $schedule('powershell', null, $cleanup);
$due = $progress($mixed);
$dispatch('recipe_not_allowed=1');
$check($jobsFor($mixed) === [] && $progress($mixed) === $due,
    'Missing client allow leaves the global schedule due with no jobs or run count');
require_once $root.'/lib/client_autonomy.php';
tenant_bind(1);
try {
    repair_fixture_install_temp_policy($pdo,1);
    repair_fixture_temp_decision($pdo,1,1,true);
    $check(westy_recipe_allowed($pdo,1,'maint_clear_temp'),'Administrator granted the scheduled cleanup for client 1');
} finally { tenant_unbind(); }
$pdo->prepare('INSERT INTO clients VALUES (12,1,?)')->execute([$customer]);
$pdo->exec('UPDATE agents SET client_id=12 WHERE tenant_id=1 AND id=7');
$job = static fn(int $id, string $language, string $body): array => [
    'agent_id' => $id, 'job_type' => $language, 'payload' => $body, 'status' => 'queued', 'created_by' => null,
];
$dispatch('fired=1');
$check($jobsFor($mixed) === [$job(1, 'powershell', $cleanup)] && $progress($mixed)['last_run_at'] !== null
    && $progress($mixed)['run_count'] === 1, 'Mixed client permissions claim the schedule and mint only for the allowed device');
$partial = $state($mixed);
$dispatch('nothing due');
$check($state($mixed) === $partial, 'Mixed client schedule is claimed only once');
$pdo->exec('UPDATE agents SET client_id=1 WHERE tenant_id=1 AND id=7');
$mixed = $schedule('powershell', null, $cleanup);
$dispatch('fired=1');
$check($jobsFor($mixed) === [$job(1, 'powershell', $cleanup), $job(7, 'powershell', $cleanup)],
    'Global dispatch queues the exact approved script only for current eligible tenant devices');
$check($progress($mixed)['last_run_at'] >= gmdate('Y-m-d 00:00:00') && $progress($mixed)['run_count'] === 2,
    'The schedule claims the run and increments the count once per queued job');
$before = $state($mixed);
$dispatch('nothing due');
$check($state($mixed) === $before, 'A second tick does not queue duplicate jobs');

$cmd = $schedule('cmd', 'cmd', 'echo scheduled', 'device', 2);
$dispatch('fired=1');
$check($jobsFor($cmd) === [$job(2, 'cmd', 'echo scheduled')], 'A cleanup Stop allows an unrelated CMD schedule');

foreach ([[$cleanup, 2], ['Write-Output hello', 3], ['Write-Output hello', 9]] as [$body, $target]) {
    $empty = $schedule('powershell', 'powershell', $body, 'device', $target);
    $before = $state($empty);
    $dispatch('skipped=1');
    $check($state($empty) === $before, 'A stopped, incompatible or foreign sole target leaves the schedule due');
}
foreach ([['bash', 'bash', 'echo scheduled'], ['powershell', 'terraform', 'Write-Output hello']] as [$language, $platform, $body]) {
    $invalid = $schedule($language, $platform, $body);
    $before = $state($invalid);
    $dispatch('malformed=1');
    $check($state($invalid) === $before, 'An approved library-only language or platform cannot claim a schedule');
}

// A fixture trigger deterministically changes Stop after selection and after the first insert.
// The marker is intentionally nontransactional so it proves where a rolled-back run reached.
$pdo->exec('CREATE TABLE test_dispatch_trace (agent_id INT) ENGINE=MyISAM');
$pdo->exec('UPDATE westy_device_cleanup_stops SET stopped=0 WHERE agent_id=2');
$race = $schedule('powershell', 'powershell', $cleanup, 'group', 80);
$pdo->exec('CREATE TRIGGER test_dispatch_stop AFTER INSERT ON jobs FOR EACH ROW BEGIN
    IF NEW.agent_id=1 THEN
        UPDATE westy_device_cleanup_stops SET stopped=1, revision=revision+1 WHERE tenant_id=1 AND agent_id=2;
        INSERT INTO test_dispatch_trace SELECT agent_id FROM westy_device_cleanup_stops WHERE agent_id=2 AND stopped=1;
    END IF;
END');
$before = $state($race);
$dispatch('internal_error=1');
$check($pdo->query('SELECT agent_id FROM test_dispatch_trace')->fetchAll(PDO::FETCH_COLUMN) === [2],
    'The test Stop became applicable after the first insert');
$check($state($race) === $before, 'A Stop discovered at enqueue rolls back the entire batch');
$pdo->exec('DROP TRIGGER test_dispatch_stop');
$pdo->exec('TRUNCATE test_dispatch_trace');
$pdo->exec("CREATE TRIGGER test_dispatch_error BEFORE INSERT ON jobs FOR EACH ROW BEGIN
    INSERT INTO test_dispatch_trace VALUES (NEW.agent_id);
    IF NEW.agent_id=2 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic second job refusal'; END IF;
END");
$dispatch('internal_error=1');
$check($pdo->query('SELECT agent_id FROM test_dispatch_trace ORDER BY agent_id')->fetchAll(PDO::FETCH_COLUMN) === [1, 2],
    'An unexpected insert failure occurs after one successful insert');
$check($state($race) === $before, 'An unexpected insert failure rolls back the claim, jobs, attribution and counters');
$pdo->exec('DROP TRIGGER test_dispatch_error');
$pdo->exec("CREATE TRIGGER test_dispatch_link BEFORE INSERT ON script_dispatch_links FOR EACH ROW BEGIN
    IF NEW.agent_id=2 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic attribution refusal'; END IF;
END");
$dispatch('internal_error=1');
$check($state($race) === $before, 'An attribution write failure also rolls back the claim and the full batch');
$pdo->exec('DROP TRIGGER test_dispatch_link');
$dispatch('fired=1');
$check($jobsFor($race) === [$job(1, 'powershell', $cleanup), $job(2, 'powershell', $cleanup)]
    && $progress($race)['run_count'] === 2, 'The next tick can dispatch the full eligible batch after recovery');
$check($pdo->query('SELECT * FROM jobs WHERE id=' . $historyId)->fetch() === $history, 'The historical job stays intact');

$pdo->exec('RENAME TABLE script_dispatch_links TO test_archived_dispatch_links');
$legacy = $schedule('cmd', 'cmd', 'echo legacy', 'device', 1);
$dispatch('fired=1');
$check($pdo->query("SELECT COUNT(*) FROM jobs WHERE agent_id=1 AND job_type='cmd' AND payload='echo legacy'")->fetchColumn() === 1
    && $progress($legacy)['run_count'] === 1, 'An older schema without the advisory attribution table still dispatches');
$pdo->exec('RENAME TABLE test_archived_dispatch_links TO script_dispatch_links');

// Both devices have the right capabilities. Only the per-device offline rule selects the target.
require_once $root . '/lib/alerts.php';
$nowTs = time();
$check(tenant_scope(1, static fn(): bool => alert_agent_offline(1, gmdate('Y-m-d H:i:s', $nowTs - 1800), $nowTs)
    && !alert_agent_offline(1, gmdate('Y-m-d H:i:s', $nowTs - 1799), $nowTs)),
    'The offline threshold includes its exact UTC boundary');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 31 MINUTE WHERE tenant_id=1 AND id=2');
$mixedPresence = $schedule('cmd', 'cmd', 'echo presence', 'group', 80);
$due = $progress($mixedPresence);
$dispatch('fired=1, offline_devices=1');
$check($jobsFor($mixedPresence) === [$job(1, 'cmd', 'echo presence')]
    && $progress($mixedPresence)['last_run_at'] !== $due['last_run_at'] && $progress($mixedPresence)['run_count'] === 1,
    'Only the online computer receives a job and the mixed schedule claims the run');
$pdo->prepare('UPDATE script_schedules SET last_run_at=? WHERE tenant_id=1 AND id=?')
    ->execute([$due['last_run_at'], $mixedPresence]);
$before = $state($mixedPresence);
$dispatch('skipped=1, offline_devices=1');
$check($state($mixedPresence) === $before, 'A waiting job from the same schedule prevents a second mint without a receipt');

$pdo->exec('UPDATE agents SET last_seen_at=NULL WHERE tenant_id=1 AND id=1');
$allOffline = $schedule('cmd', 'cmd', 'echo all offline', 'group', 80);
$alsoOffline = $schedule('cmd', 'cmd', 'echo offline again', 'device', 2, true);
$before = $state($allOffline);
$alsoDue = $progress($alsoOffline);
$dispatch('skipped=2, offline_devices=2');
$check($state($allOffline) === $before && $progress($alsoOffline) === $alsoDue,
    'Never-seen and offline devices stay due with no jobs, and each device counts once across schedules');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND id IN (1,2)');

// Install the execution tables after the pre-migration cases. Seed old jobs through the normal mint
// before coordination exists, then retain their original status, timestamps and payloads.
$seed = [];
foreach (range(10, 20) as $id) {
    $agent->execute([$id, 1, 1, $id < 19 ? 90 : 92, 'device-' . $id, 'Windows 11', $windows, '1.26.24', 0]);
    if ($id <= 17) {
        $seed[$id] = tenant_scope(1, static fn(): int => mp_job_insert($pdo, $id, null, 'powershell', 'Synthetic historical job'));
    }
}
foreach ([21, 22, 23, 24] as $id) {
    $agent->execute([$id, 1, 1, 93, 'device-' . $id, 'Windows 11', $windows, '1.26.24', 0]);
}
$historicalJob = static fn(int $device, int $tenant = 1): int => tenant_scope($tenant,
    static fn(): int => mp_job_insert($pdo, $device, null, 'cmd', 'echo fixture'));
$batches = [22 => [], 23 => []];
$ordered = [];
for ($i = 0; $i < 12; ++$i) {
    $ordered[] = $batches[22][] = $historicalJob(22);
    if ($i % 4 === 0) $ordered[] = $batches[23][] = $historicalJob(23);
}
$firstCleanup = $historicalJob(22);
$failedCleanup = $historicalJob(23);
$customerOperation = tenant_scope(1, static fn(): int => mp_job_insert($pdo, 24, null, 'powershell', 'Write-Output fixture'));
$sessionAutomation = $historicalJob(24);
$protectedKinds = ['running' => 'schedule', 'picked' => 'schedule', 'delivered' => 'automation',
    'refused' => 'schedule', 'operator' => 'operator', 'westy' => 'westy', 'rollback' => 'rollback'];
$protected = [];
foreach ($protectedKinds as $case => $kind) {
    $protected[$case] = $historicalJob(22);
}
$foreign = $historicalJob(9, 2);
$legacyQueue = $schedule('cmd', 'cmd', 'echo fixture', 'device', 21);
$legacyIds = [$historicalJob(21), $historicalJob(21), $historicalJob(21)];
// Seed through the legacy mint while the coordination tables are still absent.
$gaps = [];
foreach ([701, 702, 703] as $device) {
    $agent->execute([$device, 1, 1, 97, 'fixture-' . $device, 'Windows 11', $windows, '1.26.24', 0]);
}
$otherGap = $historicalJob(9, 2);
for ($n = 0; $n < 250; ++$n) $gaps[] = $historicalJob(701 + $n % 2);
$doubt = $historicalJob(703);
$pdo->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP() WHERE id BETWEEN $otherGap AND $doubt");
$linkLegacyJobs = static function () use ($pdo, $legacyIds, $legacyQueue): void {
    $link = $pdo->prepare('INSERT INTO script_dispatch_links (job_id, schedule_id, script_id, agent_id)
        SELECT ?, id, script_id, 21 FROM script_schedules WHERE tenant_id=1 AND id=?');
    foreach ($legacyIds as $id) $link->execute([$id, $legacyQueue]);
};
$pdo->beginTransaction();
try {
    $linkLegacyJobs();
    $check(tenant_scope(1, static fn(): array => schedule_expire_unpicked_jobs($pdo)) === ['expired' => 2, 'computers' => 1],
        'Legacy links drain even on the schema before receipt and outcome storage existed');
} finally { $pdo->rollBack(); }
$pdo->prepare("UPDATE jobs SET status='running',picked_at='2001-01-01 00:00:00' WHERE id=?")->execute([$seed[11]]);
$pdo->prepare("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=?")->execute([$seed[12]]);
$pdo->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$seed[17]]);
foreach ([
    'repair_executions (generation BIGINT PRIMARY KEY AUTO_INCREMENT, tenant_id INT, agent_id INT, client_id INT,
        customer_id CHAR(36), job_id INT UNIQUE, owner_token CHAR(64), owner_kind VARCHAR(24), subject_id INT,
        session_id INT, script_sha256 CHAR(64), approval_fingerprint CHAR(64), expires_at DATETIME,
        delivered_at DATETIME NULL, refused_at DATETIME NULL)',
    'endpoint_shell_presence (tenant_id INT)',
    'endpoint_shell_actions (tenant_id INT, agent_id INT, state VARCHAR(20), mode VARCHAR(20), expires_at DATETIME, job_id INT)',
    'endpoint_shell_preferences (tenant_id INT, client_id INT, subject VARCHAR(40), tool_restrictions_json TEXT)',
    'maintenance_windows (id INT PRIMARY KEY, tenant_id INT, is_enabled INT)',
    'westy_alert_queues (id INT PRIMARY KEY, tenant_id INT, active_tenant INT)',
    'westy_alert_queue_items (id INT PRIMARY KEY, tenant_id INT, agent_id INT, session_id INT)',
    'westy_queue_approvals (id INT PRIMARY KEY)',
] as $definition) {
    $pdo->exec('CREATE TABLE ' . $definition . ' ENGINE=InnoDB');
}
$config['repair_execution'] = ['enabled' => true];
$GLOBALS['CONFIG'] = $config;
if (file_put_contents($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';') === false) {
    throw new RuntimeException('Could not enable the disposable coordination fixture');
}
$pdo->prepare("INSERT INTO repair_executions (tenant_id,agent_id,job_id,owner_kind,expires_at,delivered_at) VALUES
    (1,12,?,'westy','2001-01-01 00:05:00','2001-01-01 00:00:00'),
    (1,13,?,'operator',UTC_TIMESTAMP() + INTERVAL 1 HOUR,NULL),
    (2,14,?,'operator',UTC_TIMESTAMP() + INTERVAL 1 HOUR,NULL)")->execute([$seed[12], $seed[13], $seed[14]]);
$pdo->exec("INSERT INTO endpoint_shell_actions (tenant_id,agent_id,state,mode,expires_at) VALUES
    (1,10,'unknown','script','2001-01-01 00:00:00'),
    (1,15,'running','script',UTC_TIMESTAMP() + INTERVAL 1 HOUR),
    (2,16,'claimed','script',UTC_TIMESTAMP() + INTERVAL 1 HOUR),
    (1,20,'running','script','2001-01-01 00:00:00')");
$pdo->prepare("INSERT INTO endpoint_shell_preferences VALUES (1,1,'synthetic-person',?)")
    ->execute(['{"execution_guard":"deny"}']);
// Device 12 is historical-only in the batch below once its late exit code arrives.
// Until then, the identical device and receipt must be skipped by the actual cron.
$unsettled = $schedule('powershell', 'powershell', 'Write-Output waiting', 'device', 12);
$beforeResult = $progress($unsettled);
$dispatch('skipped=1, held_devices=1');
$check($progress($unsettled) === $beforeResult && $jobsFor($unsettled) === [], 'An expired picked-up job waits for its result without claiming the schedule');
$pdo->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP()
    WHERE agent_id=12 AND id=? AND status='expired' AND exit_code IS NULL")->execute([$seed[12]]);
$retained = static fn(): array => [
    $pdo->query('SELECT * FROM jobs WHERE id IN (' . implode(',', $seed) . ') ORDER BY id')->fetchAll(),
    $pdo->query('SELECT * FROM repair_executions WHERE job_id IN (' . implode(',', $seed) . ') ORDER BY job_id')->fetchAll(),
    $pdo->query('SELECT * FROM endpoint_shell_actions ORDER BY agent_id')->fetchAll(),
    $pdo->query('SELECT * FROM endpoint_shell_preferences')->fetchAll(),
];
$old = $retained();
$single = $schedule('powershell', 'powershell', 'Write-Output first', 'device', 10);
$batch = $schedule('powershell', 'powershell', 'Write-Output group', 'group', 90, true);
$busy = $schedule('powershell', 'powershell', 'Write-Output busy', 'device', 13, true);
$busyBefore = $progress($busy);
$dispatch('fired=2, skipped=1');
$check($jobsFor($single) === [$job(10, 'powershell', 'Write-Output first')],
    'An unknown historical native action does not block a newly approved schedule');
$check($jobsFor($batch) === [$job(11, 'powershell', 'Write-Output group'), $job(12, 'powershell', 'Write-Output group'),
    $job(18, 'powershell', 'Write-Output group')],
    'A batch admits historical-only and idle devices while honoring current same-tenant and foreign owners and a recent legacy pickup');
$check($progress($busy) === $busyBefore && $jobsFor($busy) === [], 'A solely busy schedule stays due');
$check($pdo->query("SELECT agent_id FROM repair_executions WHERE owner_kind='schedule' ORDER BY agent_id")
    ->fetchAll(PDO::FETCH_COLUMN) === [10, 11, 12, 18], 'Two due schedules share the device fence and produce only one current owner per device');
$check($retained() === $old, 'Scheduled default Allow preserves historical rows and explicit personal Deny');

$lateOwner = $schedule('cmd', 'cmd', 'echo late owner', 'group', 92);
$pdo->exec('TRUNCATE test_dispatch_trace');
$pdo->exec("CREATE TRIGGER test_dispatch_late_owner AFTER INSERT ON jobs FOR EACH ROW BEGIN
    IF NEW.agent_id=19 THEN
        UPDATE endpoint_shell_actions SET expires_at=UTC_TIMESTAMP() + INTERVAL 1 HOUR WHERE agent_id=20;
        INSERT INTO test_dispatch_trace VALUES (NEW.agent_id);
    END IF;
END");
$before = $state($lateOwner);
$receiptCount = $pdo->query('SELECT COUNT(*) FROM repair_executions')->fetchColumn();
$dispatch('internal_error=1');
$check($pdo->query('SELECT agent_id FROM test_dispatch_trace')->fetchAll(PDO::FETCH_COLUMN) === [19]
    && $state($lateOwner) === $before && $retained() === $old
    && $pdo->query('SELECT COUNT(*) FROM repair_executions')->fetchColumn() === $receiptCount,
    'A new owner at mint rolls back the claim, prior job, execution receipt, attribution and counters');
$pdo->exec('DROP TRIGGER test_dispatch_late_owner');
$pdo->exec('INSERT INTO westy_alert_queues VALUES (1,1,1)');
$dispatch('skipped=1');
$check($state($lateOwner) === $before, 'A staff-selected queue takes precedence without claiming the schedule');
$pdo->exec('DELETE FROM westy_alert_queues WHERE id=1');
$dispatch('fired=1');
$check($jobsFor($lateOwner) === [$job(19, 'cmd', 'echo late owner'), $job(20, 'cmd', 'echo late owner')],
    'A later ordinary tick can dispatch when there is no current owner or staff queue');

$pdo->exec('CREATE TABLE automations (id INT UNSIGNED PRIMARY KEY, tenant_id INT) ENGINE=InnoDB');
$pdo->exec('CREATE TABLE automation_runs (id INT UNSIGNED PRIMARY KEY, automation_id INT, agent_id INT, job_id INT) ENGINE=InnoDB');
mp_test_execute_sql_file($pdo, mp_test_migration('2026-08-21_self_healing_v2.sql'));
$sql = static function (string $query, array $params) use ($pdo): PDOStatement {
    $st = $pdo->prepare($query);
    $st->execute($params);
    return $st;
};
$audit = static fn(int $device): array => $sql("SELECT detail FROM audit_log
    WHERE tenant_id=1 AND agent_id=? AND action='schedule_jobs_expired' ORDER BY id", [$device])->fetchAll(PDO::FETCH_COLUMN);
$waitingIds = static fn(int $scheduleId): array => $sql("SELECT j.id FROM script_dispatch_links l
    JOIN jobs j ON j.id=l.job_id AND j.agent_id=l.agent_id JOIN agents a ON a.id=j.agent_id
    WHERE a.tenant_id=1 AND l.schedule_id=? AND j.status='queued' AND j.picked_at IS NULL ORDER BY j.id",
    [$scheduleId])->fetchAll(PDO::FETCH_COLUMN);
$readJob = static fn(int $id, int $tenant = 1): array => $sql('SELECT j.*,r.expires_at,r.refused_at,r.delivered_at
    FROM jobs j JOIN agents a ON a.id=j.agent_id LEFT JOIN repair_executions r
      ON r.job_id=j.id AND r.agent_id=a.id AND r.tenant_id=a.tenant_id
    WHERE j.id=? AND a.tenant_id=?', [$id, $tenant])->fetch();
$expiredOutput = 'Expired: this computer did not pick up the scheduled run in time. Nothing was run.';

$pdo->exec('ALTER TABLE jobs ADD created_at DATETIME DEFAULT CURRENT_TIMESTAMP');
$retry = $schedule('cmd', 'cmd', 'echo retry', 'device', 21);
$dispatch('fired=1');
[$stale] = $waitingIds($retry);
$sql('UPDATE script_schedules SET last_run_at=NULL WHERE tenant_id=1 AND id=?', [$retry]);
$before = $state($retry);
$live = $readJob($stale);
$dispatch('skipped=1');
$check($state($retry) === $before && $readJob($stale) === $live, 'A live reservation stays queued without a second claim');
$sql('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE tenant_id=1 AND job_id=?', [$stale]);
$beforeQueueTick = $readJob($stale);
$queueTick = tenant_scope(1, static fn(): array => repair_execution_expire_stale_queue_tick($pdo));
$check($queueTick['expired'] === 0 && $queueTick['errors'] === 0 && $readJob($stale) === $beforeQueueTick,
    'The seven-day pass leaves a recent scheduled reservation to the schedule sweep');
$dispatch('fired=1, expired_unpicked=1');
$expired = $readJob($stale);
$fresh = $waitingIds($retry);
$check($expired['status'] === 'expired' && $expired['picked_at'] === null && $expired['finished_at'] !== null
    && $expired['output'] === $expiredOutput && $expired['refused_at'] !== null && $expired['delivered_at'] === null,
    'The sweep terminalizes the unpicked job and refuses its expired lease');
$check($audit(21) === ["count=1 first_job=$stale last_job=$stale"]
    && $sql("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND agent_id=? AND action='repair_refused'", [21])->fetchColumn() === 0,
    'The cron writes a single aggregate audit without a poll refusal');
$check(count($fresh) === 1 && $fresh[0] > $stale && $progress($retry)['run_count'] === 2,
    'The same due tick can queue one fresh job after retirement');

$endedLease = static function (int $jobId, string $kind, int $tenant = 1, ?int $subject = 1, ?int $session = null) use ($sql): void {
    $sql('INSERT INTO repair_executions (tenant_id, agent_id, job_id, owner_kind, subject_id, session_id, expires_at)
        SELECT a.tenant_id, a.id, j.id, ?, ?, ?, UTC_TIMESTAMP()-INTERVAL 1 MINUTE FROM jobs j
        JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND j.id=?', [$kind, $subject, $session, $tenant, $jobId]);
};
foreach ($batches[22] as $id) $endedLease($id, 'schedule');
foreach ($batches[23] as $id) $endedLease($id, 'automation');
$sweep = static fn(): array => tenant_scope(1, static fn(): array => schedule_expire_unpicked_jobs($pdo));
$pdo->beginTransaction();
try {
    $perDevice = [];
    $countDevice = static function (int $count) use (&$perDevice): void { $perDevice[] = $count; };
    $bounded = tenant_scope(1, static fn(): array => schedule_expire_unpicked_jobs($pdo, 5, $countDevice));
    sort($perDevice);
    $check($bounded === ['expired' => 5, 'computers' => 2] && $perDevice === [1, 4],
        'The limit applies across the entire tenant and the summary counts each computer batch');
    foreach ($ordered as $i => $id) {
        $row = $readJob($id);
        $check($i < 5 ? ($row['status'] === 'expired' && $row['refused_at'] !== null)
            : ($row['status'] === 'queued' && $row['refused_at'] === null), 'Only the five oldest jobs expired');
    }
} finally { $pdo->rollBack(); }

$pdo->exec('INSERT INTO automations VALUES (1,1)');
$sql('INSERT INTO automation_runs VALUES (1,1,23,?)', [$batches[23][0]]);
$sql("INSERT INTO automation_run_outcomes (automation_run_id, approval_fingerprint, trigger_rule_key,
    trigger_metric_key, trigger_instance, verification_timeout_min) VALUES (1,?,'test','test','synthetic',5)", [str_repeat('a', 64)]);
$check($sweep() === ['expired' => 15, 'computers' => 2], 'All fifteen ended leases retire in one tenant pass');
foreach ($batches as $device => $ids) {
    $check($audit($device) === ['count=' . count($ids) . ' first_job=' . $ids[0] . ' last_job=' . end($ids)],
        'Each computer has exactly one audit with its own count and job range');
}
$check($pdo->query('SELECT outcome_state,reason_code FROM automation_run_outcomes WHERE automation_run_id=1')->fetch()
    === ['outcome_state' => 'failed', 'reason_code' => 'job_expired'], 'Retirement reaches the real self-healing completion hook');

$endedLease($firstCleanup, 'schedule');
$endedLease($failedCleanup, 'schedule');
$dueDuringFailure = $schedule('cmd', 'cmd', 'echo scheduled', 'device', 22);
$failedAudit = $audit(23);
$pdo->exec("CREATE TRIGGER test_schedule_sweep_failure BEFORE INSERT ON audit_log FOR EACH ROW BEGIN
    IF NEW.action='schedule_jobs_expired' AND NEW.agent_id=23 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic sweep failure';
    END IF;
END");
try {
    $dispatch('fired=1, internal_error=1, expired_unpicked=1', 1);
} finally { $pdo->exec('DROP TRIGGER test_schedule_sweep_failure'); }
$check($jobsFor($dueDuringFailure) === [$job(22, 'cmd', 'echo scheduled')] && $progress($dueDuringFailure)['run_count'] === 1,
    'The due schedule fires even when cleanup fails for another computer in its tenant');
$check($readJob($firstCleanup)['status'] === 'expired' && in_array("count=1 first_job=$firstCleanup last_job=$firstCleanup", $audit(22), true)
    && $readJob($failedCleanup)['status'] === 'queued' && $readJob($failedCleanup)['refused_at'] === null && $audit(23) === $failedAudit,
    'The earlier computer commits and the failed computer rolls back its job, refusal and audit');
$check($sweep() === ['expired' => 1, 'computers' => 1], 'A later sweep can retry the rolled-back computer');

foreach ($protectedKinds as $case => $kind) $endedLease($protected[$case], $kind);
$sql("UPDATE jobs j JOIN agents a ON a.id=j.agent_id SET j.status='running',j.picked_at=UTC_TIMESTAMP()
    WHERE a.tenant_id=1 AND a.id=22 AND j.id=?", [$protected['running']]);
$sql('UPDATE jobs j JOIN agents a ON a.id=j.agent_id SET j.picked_at=UTC_TIMESTAMP()
    WHERE a.tenant_id=1 AND a.id=22 AND j.id=?', [$protected['picked']]);
$sql('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND job_id=?', [$protected['delivered']]);
$sql('UPDATE repair_executions SET refused_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND job_id=?', [$protected['refused']]);
$endedLease($foreign, 'schedule', 2);
$endedLease($customerOperation, 'automation', subject: null);
$endedLease($sessionAutomation, 'automation', session: 1);
$untouched = static fn(): array => [array_map($readJob, $protected), $readJob($foreign, 2)];
$before = $untouched();
$check($sweep() === ['expired' => 0, 'computers' => 0] && $untouched() === $before,
    'Picked jobs, other owners, delivered or refused receipts and another tenant stay intact');
foreach ([$customerOperation, $sessionAutomation] as $id) {
    $row = $readJob($id);
    $check($row['status'] === 'queued' && $row['picked_at'] === null && $row['refused_at'] === null && $row['finished_at'] === null,
        'A customer operation or session-owned automation keeps its queued job and unrefused lease');
}
$check($audit(24) === [], 'The sweep writes no expiry audit for customer or session-owned operations');

$linkLegacyJobs();
$check($sweep() === ['expired' => 2, 'computers' => 1] && $waitingIds($legacyQueue) === [$legacyIds[2]],
    'Only the newest of three receiptless jobs for one schedule and computer stays queued');
foreach (array_slice($legacyIds, 0, 2) as $id) {
    $row = $readJob($id);
    $check($row['output'] === $expiredOutput && $row['finished_at'] !== null && $row['picked_at'] === null,
        'An older duplicate has the same terminal output and was never picked');
}
$check($sweep() === ['expired' => 0, 'computers' => 0] && count($audit(21)) === 2, 'A repeat sweep writes no duplicate audit');

// Leave all earlier job history intact, with no due schedules during the receipt-only passes.
$pdo->exec('UPDATE script_schedules SET is_enabled=0');
$pdo->exec('ALTER TABLE jobs ADD script_run_id INT NULL');
$pdo->exec('ALTER TABLE endpoint_shell_actions ADD created_at DATETIME');
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=702');
foreach ($gaps as $n => $id) $endedLease($id, $n % 2 ? 'automation' : 'schedule');
$endedLease($otherGap, 'schedule', 2);
$endedLease($doubt, 'schedule');
$sql("UPDATE repair_executions SET owner_token=SHA2(job_id,256) WHERE job_id BETWEEN ? AND ?", [$otherGap, $gaps[249]]);
$tick = static fn(int $limit): array => tenant_scope(1, static fn(): array => repair_execution_unsent_tick($pdo, $limit));
$candidateIds = static fn(): array => tenant_scope(1, static fn(): array => array_column(repair_execution_unsent_candidates($pdo, 100), 'job_id'));
$markDoubt = static function (bool $sweep) use ($pdo, $doubt): bool {
    return tenant_scope(1, static fn(): bool => mp_active_tenant_write($pdo, 1, static function () use ($pdo, $doubt, $sweep): bool {
        $pdo->query('SELECT id FROM agents WHERE tenant_id=1 AND id=703 FOR UPDATE');
        return repair_execution_refuse_unsent($pdo, 703, $doubt, $sweep);
    }));
};
$gapAudit = static fn(): array => $pdo->query("SELECT detail FROM audit_log
    WHERE tenant_id=1 AND action='execution_unsent_refused' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
$assertIdle = static function (int $device) use ($pdo): void {
    tenant_scope(1, static fn() => mp_active_tenant_write($pdo, 1, static fn() => repair_execution_assert_idle($pdo, $device)));
};
$unchanged = static fn(): array => [$pdo->query('SELECT * FROM jobs ORDER BY id')->fetchAll(),
    $pdo->query('SELECT * FROM script_dispatch_links ORDER BY job_id')->fetchAll()];
$baseline = $unchanged();
$check($pdo->query("SELECT COUNT(*) FROM jobs WHERE id BETWEEN $otherGap AND $doubt
    AND (status IN ('queued','running') OR picked_at IS NOT NULL)")->fetchColumn() === 0,
    'Gap fixture starts without live or picked gap jobs');
$pdo->beginTransaction();
try {
    $check($tick(500) === ['refused'=>100, 'computers'=>2, 'errors'=>0] && $readJob($otherGap, 2)['refused_at'] === null,
        'Even a larger limit only drains 100 jobs for the current tenant');
} finally { $pdo->rollBack(); }
$pdo->exec("UPDATE tenants SET status='suspended' WHERE id=2");
$expectedAudit = [];
foreach ([100, 100, 50, 0] as $index => $count) {
    $dispatch($count ? 'unsent_refused=' . $count : 'nothing due');
    $offset = $index * 100;
    if ($count) foreach ([0, 1] as $parity) {
        $expectedAudit[] = 'count=' . ($count / 2) . ' first_job=' . $gaps[$offset + $parity]
            . ' last_job=' . $gaps[$offset + $count - 2 + $parity];
    }
    $marked = $sql('SELECT job_id FROM repair_executions WHERE tenant_id=1 AND agent_id IN (701,702)
        AND refused_at IS NOT NULL ORDER BY job_id', [])->fetchAll(PDO::FETCH_COLUMN);
    $check($marked === array_slice($gaps, 0, $offset + $count) && $gapAudit() === $expectedAudit && $unchanged() === $baseline,
        'Oldest first, one audit per changed computer, no job or dispatch link writes on pass ' . $index);
}
$assertIdle(701);
$assertIdle(702);

$sql("UPDATE repair_executions SET owner_token=SHA2(job_id,256) WHERE job_id=?", [$doubt]);
foreach ([
    'picked'=>"UPDATE jobs SET picked_at=UTC_TIMESTAMP() WHERE id=?",
    'exit'=>"UPDATE jobs SET exit_code=0 WHERE id=?",
    'running'=>"UPDATE jobs SET status='running' WHERE id=?",
    'queued'=>"UPDATE jobs SET status='queued' WHERE id=?",
    'realtime'=>"UPDATE jobs SET delivered_via='realtime' WHERE id=?",
    'delivered'=>"UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=?",
    'live'=>"UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE job_id=?",
    'native'=>"UPDATE repair_executions SET owner_token='native:1' WHERE job_id=?",
    'print'=>"UPDATE repair_executions SET owner_token='print:1' WHERE job_id=?",
    'shell'=>"INSERT INTO endpoint_shell_actions(tenant_id,agent_id,state,job_id) VALUES(1,703,'completed',?)",
    'requeued'=>"INSERT INTO audit_log(tenant_id,agent_id,action,detail) VALUES(1,703,'job_requeue',CONCAT('job=',?))",
    'session'=>"UPDATE repair_executions SET owner_kind='automation',session_id=700 WHERE job_id=?",
    'westy'=>"UPDATE repair_executions SET owner_kind='westy',session_id=700 WHERE job_id=?",
    'rollback'=>"UPDATE repair_executions SET owner_kind='rollback' WHERE job_id=?",
    'operator'=>"UPDATE repair_executions SET owner_kind='operator' WHERE job_id=?",
] as $case => $change) {
    $pdo->beginTransaction();
    try {
        $sql($change, [$doubt]);
        if ($case === 'queued') $sql('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE job_id=?', [$doubt]);
        $before = $readJob($doubt);
        if (in_array($case, ['shell','requeued'], true)) {
            $check(!$markDoubt(false) && !$markDoubt(true), "Source and locked sweep refuse to mark $case");
        }
        $check($tick(100) === ['refused'=>0, 'computers'=>0, 'errors'=>0] && $readJob($doubt) === $before,
            "Sweep leaves $case untouched");
        try {
            $assertIdle(703);
            $check(false, "$case still blocks");
        } catch (RepairExecutionRefused $e) {
            $check($e->state === ($case === 'queued' ? 'active' : 'unknown_receipt'), "$case keeps its refusal state");
        }
    } finally { $pdo->rollBack(); }
}
// The cron opens a new connection and discovers the newly installed script-run column.
$sql('UPDATE jobs SET script_run_id=9001 WHERE id=?', [$doubt]);
$dispatch('nothing due');
$check($readJob($doubt)['refused_at'] === null, 'Linked expired jobs stay with their own lifecycle');
$sql('UPDATE jobs SET script_run_id=NULL WHERE id=?', [$doubt]);
$sql('UPDATE repair_executions SET tenant_id=2 WHERE job_id=?', [$doubt]);
$dispatch('nothing due');
$sql('UPDATE repair_executions SET tenant_id=1 WHERE job_id=?', [$doubt]);
$pdo->exec('UPDATE agents SET tenant_id=2 WHERE id=703');
$dispatch('nothing due');
$pdo->exec('UPDATE agents SET tenant_id=1 WHERE id=703');
$check($readJob($doubt)['refused_at'] === null && $gapAudit() === $expectedAudit, 'Foreign and moved receipts stay untouched');

// Excluded rows cannot spend a batch slot, even on a computer with a long history.
$pdo->beginTransaction();
try {
    $sql('UPDATE repair_executions SET refused_at=NULL WHERE job_id BETWEEN ? AND ?', [$gaps[0], $gaps[99]]);
    $sql("INSERT INTO endpoint_shell_actions(tenant_id,agent_id,state,job_id)
        SELECT tenant_id,agent_id,'completed',job_id FROM repair_executions WHERE job_id BETWEEN ? AND ?", [$gaps[0], $gaps[49]]);
    $sql("INSERT INTO audit_log(tenant_id,agent_id,action,detail)
        SELECT tenant_id,agent_id,'job_requeue',CONCAT('job=',job_id) FROM repair_executions WHERE job_id BETWEEN ? AND ?", [$gaps[50], $gaps[99]]);
    $check($candidateIds() === [$doubt] && $tick(100) === ['refused'=>1, 'computers'=>1, 'errors'=>0]
        && $readJob($doubt)['refused_at'] !== null && $candidateIds() === [],
        'A hundred native or requeued jobs do not hide a clean receipt on the first tick');
} finally { $pdo->rollBack(); }

// A failed device rolls back its entire batch. The next device still commits.
$sql('UPDATE repair_executions SET refused_at=NULL WHERE job_id IN (?,?,?)', [$gaps[0], $gaps[2], $gaps[1]]);
$pdo->exec("CREATE TRIGGER fixture_unsent_failure BEFORE UPDATE ON repair_executions FOR EACH ROW BEGIN
    IF OLD.job_id={$gaps[2]} THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='fixture failure'; END IF;
END");
try {
    $dispatch('internal_error=1, unsent_refused=2', 1);
    $check($readJob($gaps[0])['refused_at'] === null && $readJob($gaps[2])['refused_at'] === null
        && $readJob($gaps[1])['refused_at'] !== null && $readJob($doubt)['refused_at'] !== null
        && count($gapAudit()) === count($expectedAudit) + 2 && $unchanged() === $baseline,
        'Cron counts only committed refusals and audits after a device failure');
    $pdo->exec('UPDATE repair_executions SET refused_at=NULL WHERE tenant_id=1 AND agent_id=701 AND refused_at IS NOT NULL');
    foreach ([$gaps[249], $doubt] as $later) {
        $sql('UPDATE repair_executions SET refused_at=NULL WHERE job_id=?', [$later]);
        $check(count($candidateIds()) === 100 && $tick(100) === ['refused'=>1, 'computers'=>1, 'errors'=>1]
            && $readJob($later)['refused_at'] !== null
            && (int)$pdo->query('SELECT COUNT(*) FROM repair_executions WHERE agent_id=701 AND refused_at IS NULL')->fetchColumn() === 125,
            'A persistent failure on 125 earlier receipts cannot starve another computer');
    }
    // Only the newest 50 receipts on the healthy computer are waiting, behind 76 older failures.
    $sql('UPDATE repair_executions SET refused_at=NULL WHERE tenant_id=1 AND agent_id=702 AND job_id>=?', [$gaps[151]]);
    $rounds = [];
    for ($n = 0; $n < 100; $n += 2) {
        $rounds[] = $gaps[$n];
        $rounds[] = $gaps[151 + $n];
    }
    $check($candidateIds() === $rounds && $tick(100) === ['refused'=>50, 'computers'=>1, 'errors'=>1]
        && (int)$pdo->query('SELECT COUNT(*) FROM repair_executions WHERE agent_id=702 AND refused_at IS NULL')->fetchColumn() === 0,
        'The healthy computer gets every second slot even when the older batch rolls back');
} finally { $pdo->exec('DROP TRIGGER fixture_unsent_failure'); }
$check($tick(100)['refused'] === 100 && $tick(100)['refused'] === 25 && $candidateIds() === [],
    'The failed computer drains in order once its write succeeds');

// Start with a qualifying closed automation case. Change just one fact at a time.
$pdo->exec('CREATE TABLE westy_diag_sessions(id INT PRIMARY KEY,tenant_id INT,agent_id INT,closed_at DATETIME)');
$pdo->exec('ALTER TABLE westy_alert_queue_items ADD status VARCHAR(20), ADD UNIQUE KEY uq_westy_queue_session(session_id)');
$pdo->exec('ALTER TABLE westy_queue_approvals ADD tenant_id INT, ADD item_id INT, ADD session_id INT, ADD status VARCHAR(20),
    ADD KEY idx_westy_queue_approval_item(tenant_id,item_id,id)');
$pdo->exec('INSERT INTO westy_diag_sessions VALUES(700,1,703,UTC_TIMESTAMP())');
$pdo->exec("INSERT INTO westy_alert_queue_items VALUES(712,1,703,700,'needs_human')");
$pdo->exec("INSERT INTO westy_queue_approvals VALUES(700,1,712,700,'consumed')");
$sql('INSERT INTO automation_runs VALUES(700,1,703,?)', [$doubt]);
$sql("UPDATE repair_executions SET refused_at=NULL,owner_kind='automation',session_id=700 WHERE job_id=?", [$doubt]);
$check($candidateIds() === [$doubt], 'The closed case with a matching run and consumed approval qualifies');
$checkCaseHeld = static function (string $case) use ($check, $candidateIds, $markDoubt, $tick, $readJob, $doubt, $assertIdle): void {
    $check($candidateIds() === [] && !$markDoubt(true) && $tick(100) === ['refused'=>0, 'computers'=>0, 'errors'=>0]
        && $readJob($doubt)['refused_at'] === null, "Discovery and locked check skip $case");
    try {
        $assertIdle(703);
        $check(false, "$case must still block");
    } catch (RepairExecutionRefused $e) {
        $check($e->state === 'unknown_receipt', "$case still blocks");
    }
};
foreach ([
    'open session'=>'UPDATE westy_diag_sessions SET closed_at=NULL WHERE id=700',
    'missing session'=>'DELETE FROM westy_diag_sessions WHERE id=700',
    'foreign session'=>'UPDATE westy_diag_sessions SET tenant_id=2 WHERE id=700',
    'different computer'=>'UPDATE westy_diag_sessions SET agent_id=701 WHERE id=700',
    'active item'=>"UPDATE westy_alert_queue_items SET status='active' WHERE id=712",
    'draining item'=>"UPDATE westy_alert_queue_items SET status='draining' WHERE id=712",
    'pending approval'=>"UPDATE westy_queue_approvals SET status='pending' WHERE id=700",
    'approved request'=>"UPDATE westy_queue_approvals SET status='approved' WHERE id=700",
    'pending beside consumed'=>"INSERT INTO westy_queue_approvals VALUES(701,1,712,700,'pending')",
    'missing run'=>'DELETE FROM automation_runs WHERE id=700',
    'wrong automation'=>"UPDATE repair_executions SET subject_id=2 WHERE job_id=$doubt",
    'wrong run device'=>'UPDATE automation_runs SET agent_id=701 WHERE id=700',
    'Westy probe'=>"UPDATE repair_executions SET owner_kind='westy' WHERE job_id=$doubt",
    'rollback receipt'=>"UPDATE repair_executions SET owner_kind='rollback' WHERE job_id=$doubt",
] as $case => $change) {
    $pdo->beginTransaction();
    try {
        $pdo->exec($change);
        if (in_array($case, ['Westy probe','rollback receipt','missing run','wrong automation','wrong run device'], true)) {
            $check(!$markDoubt(false), "Source rejects $case on the otherwise matching case");
        }
        $checkCaseHeld($case);
    } finally { $pdo->rollBack(); }
}
foreach (['westy_diag_sessions','westy_alert_queue_items','westy_queue_approvals'] as $table) {
    $pdo->exec("RENAME TABLE $table TO missing_case_table");
    try { $checkCaseHeld("missing $table"); }
    finally { $pdo->exec("RENAME TABLE missing_case_table TO $table"); }
}
$dispatch('unsent_refused=1');
$check($readJob($doubt)['refused_at'] !== null && $unchanged() === $baseline, 'Closed case clears without job or link changes');
$assertIdle(703);

echo "PASS $checks scheduled-script MySQL checks\n";
