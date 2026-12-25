<?php
/** DB-free boundary, failure-containment, and real shutdown-process checks. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/cron_heartbeat.php';
$checks = 0;
function hb_check(bool $ok, string $name): void { global $checks; if (!$ok) throw new RuntimeException($name); $checks++; }

final class HeartbeatTestPDO extends PDO
{
    public array $writes = [];
    public function __construct(private ?string $file = null) {}
    public function prepare(string $query, array $options = []): PDOStatement|false { return new HeartbeatTestStatement($this, $query); }
    public function record(string $sql, ?array $params): void
    {
        $this->writes[] = [$sql, $params];
        if ($this->file !== null) file_put_contents($this->file, json_encode([$sql, $params], JSON_THROW_ON_ERROR) . "\n", FILE_APPEND);
    }
}
final class HeartbeatTestStatement extends PDOStatement
{
    public function __construct(private HeartbeatTestPDO $pdo, private string $sql) {}
    public function execute(?array $params = null): bool { $this->pdo->record($this->sql, $params); return true; }
}

// The same file doubles as a child so the real registered shutdown callback executes at process end.
if (($argv[1] ?? '') === '--child') {
    $pdo = new HeartbeatTestPDO($argv[3]);
    $hb = cron_heartbeat_start('shutdown_fixture', 60, static fn(): PDO => $pdo);
    if ($argv[2] === 'fatal') { ini_set('display_errors', '0'); ini_set('log_errors', '0'); trigger_error('synthetic private detail', E_USER_ERROR); }
    if ($argv[2] === 'nonzero') exit($hb->finish(7));
    exit(0);
}

$now = strtotime('2026-11-16 12:00:00 UTC');
$row = static fn(int $age, ?string $exit = 'ok', ?int $finishAge = null): array => [
    'job_name' => 'fixture', 'expected_interval_s' => 60,
    'last_started_at' => gmdate('Y-m-d H:i:s', $now - $age),
    'last_finished_at' => $finishAge === null ? null : gmdate('Y-m-d H:i:s', $now - $finishAge), 'last_exit' => $exit,
];
$status = static fn(array $rows, int $interval = 60): array => cron_heartbeat_statuses($rows, ['fixture' => $interval], $now)[0];
hb_check($status([])['state'] === 'missing' && $status([])['unhealthy'], 'empty registry cannot report healthy');
hb_check($status([$row(600, null)])['state'] === 'running', 'ten minute boundary is included');
hb_check($status([$row(601, null)])['state'] === 'stale', 'one second past minimum grace is stale');
hb_check($status([$row(1800)], 900)['state'] !== 'stale' && $status([$row(1801)], 900)['state'] === 'stale', 'larger interval uses twice its cadence');
hb_check($status([$row(9999, 'ok', 10)])['state'] === 'ok', 'recent finish is a heartbeat too');
hb_check($status([$row(10, 'error', 5)])['state'] === 'error' && $status([$row(10, 'error', 5)])['unhealthy'], 'recent failed invocation alarms independently of age');
hb_check($status([array_merge($row(0), ['last_started_at' => 'invalid'])])['state'] === 'missing', 'invalid timestamps cannot manufacture freshness');
hb_check(cron_heartbeat_timestamp('2026-02-30 01:00:00') === null, 'invalid calendar dates are rejected');
hb_check(cron_heartbeat_timestamp('2026-11-16 12:00:00.123456') === $now, 'microsecond UTC receipts are accepted');
hb_check(count(cron_heartbeat_statuses([$row(1)], ['another_job' => 60], $now)) === 2, 'registered jobs outside the manifest remain visible');

$pdo = new HeartbeatTestPDO();
$hb = new CronHeartbeat('fixture', 60, static fn(): PDO => $pdo);
hb_check($pdo->writes[0][1][0] === 'fixture' && $pdo->writes[0][1][1] === 60, 'start records identity and cadence');
hb_check($hb->finish(7) === 7 && count($pdo->writes) === 2 && $pdo->writes[1][1][0] === 'error', 'explicit nonzero exit is preserved and recorded');
$hb->shutdown(['type' => E_ERROR, 'message' => 'never store this']);
hb_check(count($pdo->writes) === 2, 'shutdown cannot overwrite an explicit finish');
hb_check(str_contains($pdo->writes[1][0], 'last_started_at=? AND host=?'), 'finish is bound to this exact invocation');

$logs = [];
$failed = new CronHeartbeat('unavailable', 60, static function (): PDO { throw new RuntimeException('private database detail'); },
    static function (string $message) use (&$logs): void { $logs[] = $message; });
hb_check($failed->finish(0) === 0 && count($logs) === 1, 'DB failure cannot change cron success, and a failed start skips the pointless finish');
$connects = 0; $missingLogs = [];
$missing = new CronHeartbeat('missing_table', 60, static function () use (&$connects): PDO {
    $connects++;
    return new class extends PDO {
        public function __construct() {}
        public function prepare(string $query, array $options = []): PDOStatement|false { throw new PDOException("SQLSTATE[42S02]: Base table or view not found: 1146 Table 'db.cron_heartbeats' doesn't exist"); }
    };
}, static function (string $message) use (&$missingLogs): void { $missingLogs[] = $message; });
hb_check($missing->finish(3) === 3 && $connects === 1 && $missingLogs === ['CRON_HEARTBEAT_DB_ERROR job=missing_table operation=start'],
    'missing table before the migration: one fixed stderr line, one connection, exit code unchanged');
$flaky = 0; $flakyPdo = new HeartbeatTestPDO();
$recovered = new CronHeartbeat('recovered', 60, static function () use (&$flaky, $flakyPdo): PDO {
    if (++$flaky === 1) throw new RuntimeException('down');
    return $flakyPdo;
}, static function (string $message): void {});
hb_check($recovered->finish(0) === 0 && $flakyPdo->writes === [], 'no finish is written for an invocation whose start was never recorded');
hb_check(cron_heartbeat_dsn(['host' => 'localhost', 'port' => '', 'name' => 'x']) === 'mysql:host=localhost;dbname=x;charset=utf8mb4'
    && cron_heartbeat_dsn(['host' => '10.0.0.5', 'port' => '3307', 'name' => 'x']) === 'mysql:host=10.0.0.5;port=3307;dbname=x;charset=utf8mb4',
    'DSN matches bootstrap db(): a blank sample port means the driver default, not port 0');
hb_check(!str_contains(implode('', $logs), 'private database detail') && str_contains($logs[0], 'CRON_HEARTBEAT_DB_ERROR'), 'stderr contains only safe fixed categories');
$failedLog = new CronHeartbeat('broken_stderr', 60, static function (): PDO { throw new RuntimeException('unavailable'); },
    static function (string $message): void { throw new RuntimeException('unavailable stderr'); });
hb_check($failedLog->finish(9) === 9, 'failed logger cannot break or change the cron exit');

$manifest = cron_heartbeat_manifest();
hb_check(count($manifest) === 24 && $manifest['bitdefender_events'] === 60 && $manifest['westy_lessons'] === 3600 && $manifest['patch_planner'] === 86400 && $manifest['ai_supervisor'] === 900 && $manifest['snmp_health_rollup'] === 900, 'inventory contains the required recurring cadences');
hb_check($manifest['bitdefender_reconcile'] === 300 && $manifest['patch_rollout'] === 900 && $manifest['script_dispatch'] === 1020,
    'inventory follows the production schedule, not the suggested every-minute cadence');
hb_check($manifest['managed_customer_identity_dispatch'] === 60, 'identity dispatch is monitored at its scheduled one-minute cadence');
hb_check(!isset($manifest['westy_failure_dispatch']),
    'jobs not scheduled on production are not checked, so they cannot raise false missing alarms');
hb_check(!isset($manifest['westy_retire_handoff']) && !isset($manifest['westy_reset_handoffs']), 'manual handoff tools are not monitored schedules');
foreach ($manifest as $job => $interval) {
    $source = file_get_contents(__DIR__ . '/../cron/' . $job . '.php');
    hb_check(str_contains($source, "cron_heartbeat_start('$job', $interval)"), $job . ' is wired at the documented interval');
}

$files = [];
try {
    foreach (['normal' => 0, 'nonzero' => 7, 'fatal' => 255] as $mode => $expectedExit) {
        $file = tempnam(sys_get_temp_dir(), 'mp-hb-');
        if ($file === false) throw new RuntimeException('Unable to create shutdown fixture');
        $files[] = $file;
        $process = proc_open([PHP_BINARY, __FILE__, '--child', $mode, $file],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('Unable to start shutdown fixture');
        fclose($pipes[0]); $out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]); fclose($pipes[2]); $exitCode = proc_close($process);
        $writes = array_map(static fn(string $line): array => json_decode($line, true, 512, JSON_THROW_ON_ERROR),
            file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
        hb_check($exitCode === $expectedExit && count($writes) === 2, $mode . ' process records its real shutdown');
        hb_check($writes[1][1][0] === ($mode === 'normal' ? 'ok' : 'error'), $mode . ' stores the right terminal state');
        hb_check($writes[1][1][1] === ($mode === 'fatal' ? 'fatal_error' : ($mode === 'normal' ? '' : 'exit_nonzero')), $mode . ' stores only a bounded category');
        hb_check(!str_contains(file_get_contents($file), 'synthetic private detail') && $out === '' && $err === '', $mode . ' receipt never contains raw failure details');
    }
} finally { foreach ($files as $file) unlink($file); }
echo "CRON HEARTBEAT TESTS PASSED: $checks checks\n";
