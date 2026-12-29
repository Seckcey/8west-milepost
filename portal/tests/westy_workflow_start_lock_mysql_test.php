<?php
/** Execute the real API start transaction and driver locks on two disposable MySQL connections. */
declare(strict_types=1);
function westy_repair_step(PDO $pdo, array $session): bool { return false; }
function westy_queue_item_for_session(PDO $pdo,int $sid): ?array { return null; }
function westy_queue_session_can_dispatch(PDO $pdo,int $sid): bool { return true; }
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$host = (string)(getenv('MILEPOST_TEST_DB_HOST') ?: '');
$port = (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306);
$user = (string)(getenv('MILEPOST_TEST_DB_USER') ?: '');
$password = (string)(getenv('MILEPOST_TEST_DB_PASS') ?: '');
$base = (string)(getenv('MILEPOST_TEST_DB_NAME') ?: '');
// The background job of the waiting proof below: a second process that holds a lock for a moment.
if (($argv[1] ?? '') === '--hold') {
    $holder = new PDO("mysql:host=$host;port=$port;charset=utf8mb4", $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $take = $holder->prepare('SELECT GET_LOCK(?,0)');
    $take->execute([$argv[2]]);
    echo $take->fetchColumn(), "\n";
    usleep(1000000);
    exit(0);
}
if ($host === '' || $user === '' || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES'
    || preg_match('/^[A-Za-z0-9_]*test[A-Za-z0-9_]*$/i', $base) !== 1 || strlen($base) > 35) {
    fwrite(STDERR, "Requires explicit disposable test database environment\n"); exit(2);
}
$schema = $base . '_westy_lock_' . bin2hex(random_bytes(4));
$options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false];
$dsn = "mysql:host=$host;port=$port;charset=utf8mb4";
$admin = new PDO($dsn, $user, $password, $options);
$fixtureRoot = sys_get_temp_dir() . '/mp-westy-lock-' . bin2hex(random_bytes(8));
mkdir($fixtureRoot, 0700);
copy(__DIR__ . '/../lib/westy_diag_driver.php', $fixtureRoot . '/westy_diag_driver.php');
copy(__DIR__ . '/../lib/westy_self_recovery.php', $fixtureRoot . '/westy_self_recovery.php');
copy(__DIR__ . '/../lib/terminal_grant.php', $fixtureRoot . '/terminal_grant.php');
copy(__DIR__ . '/../lib/westy_diag_lock.php', $fixtureRoot . '/westy_diag_lock.php');
copy(__DIR__.'/fixtures/tenant_context_memo.php',$fixtureRoot.'/tenancy.php');
foreach (['ai.php','realtime.php','job_dispatch.php','westy_failure.php','westy_diag.php','westy_workflow.php', 'westy_repair.php','westy_alert_queue.php','endpoint_terminal_alert.php','westy_adaptive.php','westy_autonomy.php','westy_threat.php','westy_threat_checks.php','westy_crash_checks.php','westy_memory_test.php','westy_memory_follow.php','westy_threat_describe.php','westy_untrusted.php'] as $dependency) {
    file_put_contents($fixtureRoot . '/' . $dependency, '<?php');
}
$created = false;
$writer = $reader = null;
$newSessionLock = $startLock = $readerLock = null;
$lockTestTenant = 7;
$passed = $failed = 0;

function lock_check(bool $ok, string $name): void {
    global $passed, $failed;
    if ($ok) { $passed++; echo "PASS $name\n"; }
    else { $failed++; echo "FAIL $name\n"; }
}
function tenant_require(): int { global $lockTestTenant; return $lockTestTenant; }
function westy_diag_session_create(PDO $pdo, int $tid, int $uid, int $aid, string $problem, string $level): int {
    $s = $pdo->prepare('INSERT INTO synthetic_sessions (tenant_id,agent_id) VALUES (?,?)');
    $s->execute([$tid, $aid]);
    return (int)$pdo->lastInsertId();
}
function westy_workflow_attach(PDO $pdo, int $sid, array $alert): void {
    throw new RuntimeException('This concurrency proof must not perform a ticket handoff.');
}
function mp_active_tenant_write(PDO $pdo, int $tid, callable $write): mixed {
    global $reader;
    $pdo->beginTransaction();
    try {
        $sid = $write($pdo);
        lock_check((int)$reader->query('SELECT COUNT(*) FROM synthetic_sessions')->fetchColumn() === 0,
            'uncommitted start is invisible to the competing connection');
        $competing = diag_lock($reader, 'session:' . $sid);
        lock_check($competing === null, 'real API start locks the session before its transaction commits');
        diag_unlock($reader, $competing);
        $pdo->commit();
        return $sid;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}
require $fixtureRoot . '/westy_diag_driver.php';
try {
    // Only a random, explicitly test-named schema is created; no existing database is reset.
    $admin->exec('CREATE DATABASE ' . $schema . ' CHARACTER SET utf8mb4');
    $created = true;
    $writer = new PDO($dsn . ';dbname=' . $schema, $user, $password, $options);
    $reader = new PDO($dsn . ';dbname=' . $schema, $user, $password, $options);
    $writer->exec('CREATE TABLE synthetic_sessions (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL, agent_id INT NOT NULL) ENGINE=InnoDB');
    // Keep advisory locks isolated from other test processes on the same daemon.
    $tid = $lockTestTenant = random_int(100000, 2000000000);
    $uid = 9; $agentId = 71; $problem = 'Synthetic lock proof'; $level = 'ask'; $alert = null;
    $pdo = $writer;
    $startLock = diag_lock($writer, 'start-agent:' . $agentId);
    lock_check($startLock !== null, 'initial browser owns the device start lock');
    $competing = diag_lock($reader, 'start-agent:' . $agentId);
    lock_check($competing === null, 'another start for the same device is refused');
    diag_unlock($reader, $competing);

    // Execute the production API's exact transaction, not a reimplemented lock sequence.
    $api = (string)file_get_contents(__DIR__ . '/../public/api/assistant_diag.php');
    $begin = strpos($api, '$sid = mp_active_tenant_write');
    $end = $begin === false ? false : strpos($api, "\n    });", $begin);
    if ($begin === false || $end === false) throw new RuntimeException('API start transaction could not be located.');
    eval(substr($api, $begin, $end + strlen("\n    });") - $begin));

    lock_check((int)$reader->query('SELECT COUNT(*) FROM synthetic_sessions')->fetchColumn() === 1,
        'worker can discover the committed session');
    $competing = diag_lock($reader, 'session:' . $sid);
    lock_check($competing === null, 'worker cannot advance the initial browser turn after commit');
    diag_unlock($reader, $competing);
    diag_unlock($writer, $startLock); $startLock = null;
    $competing = diag_lock($reader, 'session:' . $sid);
    lock_check($competing === null, 'session exclusion does not depend on the separate device start lock');
    diag_unlock($reader, $competing);
    $lockTestTenant = $tid + 1;
    $otherTenantLock = diag_lock($reader, 'session:' . $sid);
    lock_check($otherTenantLock !== null, 'same numeric session in a different tenant has an independent lock');
    diag_unlock($reader, $otherTenantLock); $lockTestTenant = $tid;
    diag_unlock($writer, $newSessionLock); $newSessionLock = null;
    $readerLock = diag_lock($reader, 'session:' . $sid);
    lock_check($readerLock !== null, 'worker acquires the session only after the initial driver releases it');

    // The minute job holds the queue for a moment. A person's click waits for it, other callers do not.
    $holder = proc_open([PHP_BINARY, __FILE__, '--hold', 'westy:' . $tid . ':queue'], [1 => ['pipe', 'w']], $pipes);
    lock_check(is_resource($holder) && trim((string)fgets($pipes[1])) === '1', 'the background job holds the queue');
    $began = microtime(true);
    lock_check(diag_lock($writer, 'queue') === null && microtime(true) - $began < 0.5, 'without a wait a busy queue is refused at once');
    $queueLock = diag_lock($writer, 'queue', 5);
    lock_check($queueLock !== null && microtime(true) - $began < 4, 'a short wait gets the queue as soon as the job lets go');
    fclose($pipes[1]);
    proc_close($holder);
    $began = microtime(true);
    $competing = diag_lock($reader, 'queue', 1);
    lock_check($competing === null && microtime(true) - $began >= 0.9, 'a queue that stays busy is still refused after the wait');
    diag_unlock($reader, $competing);
    diag_unlock($writer, $queueLock);

    // One technician, one sign-in, two clicks: Approve waits for the queue, and Stop must not wait behind it.
    mkdir($fixtureRoot . '/portal/public/api', 0700, true);
    mkdir($fixtureRoot . '/portal/lib', 0700);
    mkdir($fixtureRoot . '/sessions', 0700);
    copy(__DIR__ . '/../public/api/assistant_queue.php', $fixtureRoot . '/portal/public/api/assistant_queue.php');
    copy(__DIR__ . '/../lib/westy_diag_lock.php', $fixtureRoot . '/portal/lib/westy_diag_lock.php');
    foreach (['auth.php', 'westy_diag_driver.php'] as $dependency) file_put_contents($fixtureRoot . '/portal/lib/' . $dependency, '<?php');
    $click = static function (string $action) use ($fixtureRoot, $tid): array {
        $process = proc_open([PHP_BINARY, __DIR__ . '/fixtures/westy_queue_request.php', $fixtureRoot . '/portal', $fixtureRoot . '/sessions', $action, (string)$tid],
            [1 => ['pipe', 'w']], $pipes);
        return [$process, $pipes[1]];
    };
    $ended = static function (array $request, float $seconds): bool {
        for ($until = microtime(true) + $seconds; proc_get_status($request[0])['running']; usleep(20000)) if (microtime(true) >= $until) return false;
        return true;
    };
    $queueLock = diag_lock($reader, 'queue');
    $approve = $click('approve');
    for ($waiting = 0, $until = microtime(true) + 4; $waiting === 0 && microtime(true) < $until; usleep(20000)) {
        $waiting = (int)$writer->query("SELECT COUNT(*) FROM information_schema.processlist WHERE state='User lock' AND info LIKE '%westy:$tid:queue%'")->fetchColumn();
    }
    lock_check($waiting === 1, 'Approve waits for the busy queue');
    $stop = $click('stop');
    lock_check($ended($stop, 2) && !$ended($approve, 0), 'Stop with the same sign-in is answered while Approve still waits');
    diag_unlock($reader, $queueLock);
    lock_check(trim((string)stream_get_contents($approve[1])) === '400', 'Approve goes on as soon as the queue is free');
    lock_check(trim((string)stream_get_contents($stop[1])) === '400', 'Stop reached the queue controls');
    foreach ([$approve, $stop] as $request) { fclose($request[1]); proc_close($request[0]); }
} finally {
    if ($writer instanceof PDO) { diag_unlock($writer, $newSessionLock); diag_unlock($writer, $startLock); }
    if ($reader instanceof PDO) diag_unlock($reader, $readerLock);
    $writer = $reader = null;
    if ($created) $admin->exec('DROP DATABASE ' . $schema);
    $actual = realpath($fixtureRoot); $temp = realpath(sys_get_temp_dir());
    if ($actual && $temp && str_starts_with($actual, $temp . DIRECTORY_SEPARATOR)
        && str_starts_with(basename($actual), 'mp-westy-lock-')) {
        foreach (['/portal/public/api/*', '/portal/lib/*', '/sessions/*', '/*.php'] as $files) {
            foreach (glob($actual . $files) ?: [] as $file) unlink($file);
        }
        foreach (['/portal/public/api', '/portal/public', '/portal/lib', '/portal', '/sessions'] as $dir) if (is_dir($actual . $dir)) rmdir($actual . $dir);
        rmdir($actual);
    }
}
echo "Westy start concurrency: $passed passed, $failed failed.\n";
exit($failed === 0 ? 0 : 1);
