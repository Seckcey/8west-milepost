<?php
/** jobs.launch: its migration, and what both result endpoints keep of what an Agent reports, against real MySQL. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

$key = bin2hex(random_bytes(32));
[$db, $app] = computer_test_portal(['api/jobs', 'api/svc/job_result'], ['service_secret' => $key]);
foreach (['2026-07-01_phase2_alerting.sql', '2026-07-01_phase2_telemetry.sql', '2026-07-03_phase4_scripts_automations.sql',
    '2026-07-29_phase6a_script_signal.sql', '2026-08-21_self_healing_v2.sql', '2026-12-10_file_transfers.sql'] as $file) mp_test_execute_sql_file($db, mp_test_migration($file));
foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-06-30_phase1_realtime.sql'))) as $sql) {
    if (preg_match('/^CREATE TABLE IF NOT EXISTS (agent_metrics_latest|service_nonces)\b/im', $sql)) $db->exec($sql);
}
$db->exec('CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)');
$db->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$db->exec('ALTER TABLE agents ADD site_id INT UNSIGNED, ADD group_id INT UNSIGNED, ADD isolated TINYINT DEFAULT 0');
$tokens = [1 => bin2hex(random_bytes(32)), 2 => bin2hex(random_bytes(32))];
foreach ($tokens as $id => $token) $db->prepare('UPDATE agents SET auth_token_hash=? WHERE id=?')->execute([hash('sha256', $token), $id]);
$address = ft_test_http_start($app);
require_once "$app/lib/tenancy.php";
require_once "$app/lib/jobs.php";

$job = static function (string $type = 'powershell', int $agent = 1) use ($db): int {
    $db->prepare("INSERT INTO jobs(agent_id,job_type,payload,status,picked_at) VALUES(?,?,'x','running',UTC_TIMESTAMP())")->execute([$agent, $type]);
    return (int)$db->lastInsertId();
};
$row = static fn(int $id): array => $db->query("SELECT * FROM jobs WHERE id=$id")->fetch();
$poll = static fn(int $id, array $over = []): int => ft_test_http('jobs.php', 1, json_encode($over + ['job_id' => $id, 'status' => 'done', 'exit_code' => 0, 'output' => 'ok'], JSON_THROW_ON_ERROR), ['Content-Type: application/json'])[0];
$live = static function (int $id, array $over = []) use ($key): int {
    $path = 'api/svc/job_result.php';
    $body = json_encode($over + ['agent_id' => 1, 'tenant_id' => 1, 'job_id' => $id, 'status' => 'done', 'exit_code' => 0, 'output' => 'ok'], JSON_THROW_ON_ERROR);
    [$now, $nonce] = [time(), bin2hex(random_bytes(18))];
    $sign = hash_hmac('sha256', "POST\n/$path\n$now\n$nonce\n" . hash('sha256', $body), $key);
    return ft_test_request($path, 'POST', $body, ['Content-Type: application/json', "X-Milepost-Service: $key", "X-Milepost-Timestamp: $now", "X-Milepost-Nonce: $nonce", "X-Milepost-Sign: $sign"])[0];
};
$file = ['way' => 'file', 'file' => 'C:\ProgramData\8WestIT\Agent\scripts\job-' . str_repeat('0a', 16) . '.ps1', 'pid' => 4711, 'at' => 1797843600, 'why' => ''];
$sent = [$poll, $live];

// New code before the migration: the result still arrives. schema.sql already has the column.
$fresh = $db->query('SHOW CREATE TABLE jobs')->fetch(PDO::FETCH_NUM)[1] ?? '';
ft_check(str_contains($fresh, '`launch` json DEFAULT NULL'), 'a new installation has the column');
$db->exec('ALTER TABLE jobs DROP COLUMN launch');
foreach ($sent as $send) {
    $id = $job();
    ft_same(200, $send($id, ['launch' => $file]), 'a result without the column');
    ft_same(['done', 'ok'], [$row($id)['status'], $row($id)['output']], 'is kept');
}
// The migration: one nullable column at the end, twice the same.
$column = static fn(): mixed => $db->query("SHOW COLUMNS FROM jobs LIKE 'launch'")->fetch();
$before = $db->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
mp_test_execute_sql_file($db, mp_test_migration('2026-12-26_job_launch.sql'));
$made = $column();
mp_test_execute_sql_file($db, mp_test_migration('2026-12-26_job_launch.sql'));
ft_same(['json', 'YES', null], [$made['type'] ?? $made['Type'], $made['null'] ?? $made['Null'], $made['default'] ?? $made['Default']], 'a nullable column');
ft_same($made, $column(), 'repeatable');
ft_same([$before, 0], [$db->query('SELECT COUNT(*) FROM jobs')->fetchColumn(), (int)$db->query('SELECT COUNT(*) FROM jobs WHERE launch IS NOT NULL')->fetchColumn()], 'no row changes');
$db->exec('ALTER TABLE jobs MODIFY launch TEXT NULL');
try { mp_test_execute_sql_file($db, mp_test_migration('2026-12-26_job_launch.sql')); $refused = false; } catch (PDOException) { $refused = true; }
ft_check($refused, 'another definition is refused');
$db->exec('DROP PROCEDURE IF EXISTS mp_add_job_launch');
$db->exec('ALTER TABLE jobs MODIFY launch JSON NULL');

foreach ($sent as $how => $send) {
    $way = ['the poll', 'the real-time server'][$how];
    ft_same(200, $send($id = $job(), ['launch' => $file]), "$way: a new Agent");
    ft_same($file, array_replace($file, json_decode($row($id)['launch'], true)), "$way: keeps the launch");
    $send($id, ['launch' => ['pid' => 4712] + $file]);
    ft_same(4711, json_decode($row($id)['launch'], true)['pid'], "$way: only the first counts");
    ft_same(200, $send($id = $job()), "$way: an older Agent");
    ft_same(['done', null], [$row($id)['status'], $row($id)['launch']], "$way: says nothing");
    ft_same(200, $send($id = $job(), ['launch' => ['file' => 'C:\Windows\x.ps1'] + $file]), "$way: a launch in another form never refuses the result");
    ft_same(['done', null], [$row($id)['status'], $row($id)['launch']], "$way: and is not kept");
    ft_same(200, $send($id = $job('cmd'), ['launch' => $file]), "$way: another kind of job");
    ft_same(null, $row($id)['launch'], "$way: has no launch");
}
$foreign = $job('powershell', 2);
$poll($foreign, ['launch' => $file]);
ft_same(['running', null], [$row($foreign)['status'], $row($foreign)['launch']], 'a computer reports only for its own jobs');

// What is kept, field by field.
ft_same($file, json_decode(mp_job_launch($file), true), 'as it was sent');
$command = ['way' => 'encoded', 'file' => '', 'pid' => 0, 'at' => 0, 'why' => 'disk'];
ft_same($command, json_decode(mp_job_launch($command), true), 'a command, also one that never started');
foreach ([null, 'x', [], ['way' => ''] + $file, ['way' => 'encoded'] + $file, ['why' => 'policy'] + $file, ['pid' => '4711'] + $file, ['pid' => -1] + $file, ['pid' => 0] + $file, ['at' => 0] + $file, ['at' => null] + $file, ['file' => ['x']] + $file,
    ['file' => $file['file'] . "\n"] + $file, ['file' => str_replace('job-', 'patch-', $file['file'])] + $file, ['why' => ''] + $command, ['why' => 'other'] + $command] as $other) ft_same(null, mp_job_launch($other), 'not known: ' . json_encode($other));
ft_same([], ft_test_errors($app), 'no errors in the log');
echo "Job launch tests passed\n";
