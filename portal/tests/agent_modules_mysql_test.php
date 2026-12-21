<?php
/** Actual heartbeats and concurrent HTTP downloads against the disposable two-tenant MySQL fixture. */
declare(strict_types=1);
define('MP_INSTALLER_ENROLLMENT_TEST_BOOTSTRAP', true);
require __DIR__ . '/customer_portal_mysql_test.php';
require_once __DIR__ . '/../lib/agent_modules.php';

// Use the shared disposable tenants, clients and audit trail, but build the actual predecessor
// agents table, including its keys, from shipped DDL. The base already includes June 29's site
// and tags columns. Only device DDL and its two missing parent tables belong in this fixture.
$p->exec('RENAME TABLE agents TO enrollment_fixture_agents');
$sources = [__DIR__ . '/../db/schema.sql'];
foreach (['2026-06-29_agent_target_version.sql', '2026-06-30_phase1_realtime.sql', '2026-07-09_rustdesk_reliability.sql',
    '2026-07-30_agent_capabilities.sql', '2026-07-31_phase6_1c_isolation.sql', '2026-08-10_phase7_t2_tenancy.sql',
    '2026-10-07_agent_update_policy.sql'] as $file) {
    $sources[] = mp_test_migration($file);
}
foreach ($sources as $source) {
    foreach (mp_test_sql_statements(file_get_contents($source)) as $statement) {
        $ddl = ltrim(preg_replace('~\A(?:\s+|--[^\n]*(?:\n|\z)|/\*(?!!)[\s\S]*?\*/)+~', '', $statement));
        if (preg_match('/\A(?:CREATE TABLE IF NOT EXISTS (?:agents|sites|device_groups)|ALTER TABLE agents)\b/i', $ddl)) $p->exec($ddl);
    }
}
mp_test_execute_sql_file($p, mp_test_migration('2026-07-06_phase5_workspace_timeline_index.sql'));
$p->exec('CREATE TABLE jobs(id INT PRIMARY KEY, agent_id INT NOT NULL, job_type VARCHAR(32), status VARCHAR(20)) ENGINE=InnoDB');
$tokens = [];
$insert = $p->prepare('INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version)
    VALUES (?,?,?,?,?,?,?,?)');
for ($id = 1; $id <= 5; $id++) {
    $tokens[$id] = bin2hex(random_bytes(32));
    $insert->execute([$id, $id === 1 ? 2 : 1, $id === 1 ? 20 : 10, $uuid($id), hash('sha256', $tokens[$id]),
        'Synthetic-' . $id, 'Windows 11', '1.27.0']);
}
foreach (['heartbeat', 'agent_module'] as $route) copy(__DIR__ . '/../public/api/' . $route . '.php', $root . '/public/api/' . $route . '.php');
// The copied bootstrap defines APP_ROOT as this test's private directory. Only the tmpfs locator
// is substituted in this copy. Every lock, file lookup, audit and byte comes from production code.
mkdir($root . '/locks', 0700);
file_put_contents($root . '/lib/desktop_transient.php', <<<'PHP'
<?php
require_once __DIR__ . '/desktop_contract.php';
function desktop_transient_directory(): string {
    $dir = dirname(__DIR__) . '/locks';
    if (!is_dir($dir)) throw new DesktopRefused('transient_unavailable', 503);
    return $dir;
}
PHP);
$data = "\x00\xff" . str_repeat("synthetic\r\nbytes\t", 5000) . "\x01";
$hash = hash('sha256', $data);
$moduleRoot = $root . '/installers/modules';
$publishDir = $moduleRoot . '/execution/' . $hash;
mkdir($publishDir, 0700, true);
file_put_contents($publishDir . '/codex.exe', $data);
$url = '/api/agent_module.php?name=execution&sha256=' . $hash;

// Only slow test clients ask their own PHP server to pause when it sends response headers.
// This holds real admitted requests at the first byte with a tiny file, independently of TCP buffers.
file_put_contents($root . '/pause.php', <<<'PHP'
<?php
if (($_SERVER['HTTP_X_TEST_PAUSE'] ?? '') === 'yes') {
    header_register_callback(static function (): void {
        if (http_response_code() !== 200) return;
        $marker = __DIR__ . '/response-' . (int)$_SERVER['SERVER_PORT'];
        file_put_contents($marker . '.ready', '');
        $deadline = microtime(true) + 30;
        while (!is_file($marker . '.release')) {
            if (microtime(true) >= $deadline) throw new RuntimeException('Timed out holding the test response');
            usleep(10000);
            clearstatcache();
        }
    });
}
PHP);
function module_server(string $root, array &$servers): string
{
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    if (!$listener) throw new RuntimeException('Could not reserve loopback port');
    $address = stream_socket_get_name($listener, false);
    fclose($listener);
    $process = proc_open([PHP_BINARY, '-d', 'opcache.enable_cli=0', '-d', 'auto_prepend_file=' . $root . '/pause.php',
        '-S', $address, '-t', $root . '/public'], [0 => ['pipe', 'r'],
        1 => ['file', $root . '/http.log', 'a'], 2 => ['file', $root . '/http.log', 'a']], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Could not start PHP test server');
    $servers[$address] = $process;
    fclose($pipes[0]);
    for ($i = 0; $i < 150; $i++) {
        $socket = @stream_socket_client('tcp://' . $address, $errno, $error, 0.1);
        if ($socket) { fclose($socket); return $address; }
        usleep(20000);
    }
    throw new RuntimeException('PHP test server did not become ready');
}
function module_request(string $address, string $url, string $token, ?string $range = null, ?array $post = null): array
{
    $headers = ['Authorization: Bearer ' . $token, 'Content-Type: application/json'];
    if ($range !== null) $headers[] = 'Range: ' . $range;
    $http = ['method' => $post === null ? 'GET' : 'POST', 'header' => $headers, 'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 6];
    if ($post !== null) $http['content'] = json_encode($post, JSON_THROW_ON_ERROR);
    $body = file_get_contents('http://' . $address . $url, false, stream_context_create(['http' => $http]));
    if ($body === false || !preg_match('~^HTTP/\S+ (\d+)~', $http_response_header[0] ?? '', $m)) throw new RuntimeException('Missing HTTP response');
    $fields = [];
    foreach (array_slice($http_response_header, 1) as $header) {
        [$name, $value] = explode(':', $header, 2);
        $fields[strtolower($name)] = trim($value);
    }
    return [(int)$m[1], $body, $fields];
}
function module_paused_response(string $root, string $address, string $url, string $token): array
{
    $socket = stream_socket_client('tcp://' . $address, $errno, $error, 3);
    if (!$socket) throw new RuntimeException('Could not start slow client');
    stream_set_timeout($socket, 6);
    fwrite($socket, "GET $url HTTP/1.0\r\nHost: $address\r\nAuthorization: Bearer $token\r\nX-Test-Pause: yes\r\nConnection: close\r\n\r\n");
    $marker = $root . '/response-' . explode(':', $address)[1];
    for ($i = 0; $i < 500; $i++) {
        clearstatcache();
        if (is_file($marker . '.ready')) return [$socket, $marker];
        usleep(10000);
    }
    fclose($socket);
    throw new RuntimeException('Download did not reach its first byte');
}
function module_finish_response(array $paused, string $data): void
{
    [$socket, $marker] = $paused;
    touch($marker . '.release');
    $response = stream_get_contents($socket);
    fclose($socket);
    $parts = explode("\r\n\r\n", $response, 2);
    cp_check(str_starts_with($parts[0], 'HTTP/') && str_contains($parts[0], ' 200 OK') && ($parts[1] ?? null) === $data,
        'released HTTP client received the exact entire file');
}
function module_held_locks(string $root): array
{
    $held = [];
    foreach (new FilesystemIterator($root . '/locks') as $marker) {
        $file = $marker->openFile('r+');
        if ($file->flock(LOCK_EX | LOCK_NB, $wouldBlock)) {
            $file->flock(LOCK_UN);
        } elseif ($wouldBlock) {
            $held[] = $marker->getFilename();
        } else {
            throw new RuntimeException('Could not probe ' . $marker->getFilename());
        }
    }
    sort($held);
    return $held;
}

$servers = [];
$paused = [];
$slowAddresses = [];
try {
    $address = module_server($root, $servers);
    $report = ['name' => 'execution', 'version' => '0.160.1', 'state' => 'downloading', 'error' => '', 'pct' => 40];
    $beat = static function (array $payload) use ($address, $tokens): void {
        [$status, $body] = module_request($address, '/api/heartbeat.php', $tokens[1], null, $payload);
        cp_check($status === 200 && (json_decode($body, true)['ok'] ?? null) === true, 'real heartbeat was accepted');
    };
    $legacy = ['agent_version' => '1.27.0', 'last_user' => 'old build'];
    $modern = ['agent_version' => '1.28.0', 'last_user' => 'new build', 'capabilities' => ['modules_v1'],
        'tenant_id' => 1, 'modules' => [$report, $report, $report + ['unexpected' => 'omit']]];
    $beat($legacy);
    $beat($modern);
    $prior = $p->query('SELECT tenant_id,last_user,capabilities_json FROM agents WHERE id=1')->fetch();
    cp_check((int)$prior['tenant_id'] === 2 && $prior['last_user'] === 'new build'
        && json_decode($prior['capabilities_json'], true) === ['modules_v1'], 'missing new column preserves the other heartbeat writes');
    $rowVersions = static fn() => $p->query("SELECT TOTAL_ROW_VERSIONS FROM information_schema.INNODB_TABLES
        WHERE NAME=CONCAT(DATABASE(),'/agents')")->fetchColumn();
    $before = $rowVersions();
    $columnCount = static fn(): int => (int)$p->query("SELECT COUNT(*) FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='agents'")->fetchColumn();
    $columnsBefore = $columnCount();
    mp_test_execute_sql_file($p, mp_test_migration('2026-12-01_agent_modules.sql'));
    $col = $p->query("SELECT COLUMN_NAME,DATA_TYPE,IS_NULLABLE FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='agents' ORDER BY ORDINAL_POSITION DESC LIMIT 1")->fetch(PDO::FETCH_NUM);
    cp_check($col === ['modules_json', 'text', 'YES'] && $columnCount() === $columnsBefore + 1
        && $before !== false && (int)$rowVersions() === (int)$before + 1,
        'MySQL 8.0.46 added one trailing nullable TEXT column with instant DDL');
    $stored = static fn() => $p->query('SELECT modules_json FROM agents WHERE id=1 AND tenant_id=2')->fetchColumn();
    $beat($legacy);
    cp_check($stored() === null, '1.27.0 leaves an unreported device at SQL NULL');
    $beat($modern);
    $canonical = $stored();
    cp_check(json_decode($canonical, true) === [$report]
        && (int)$p->query('SELECT COUNT(*) FROM agents WHERE tenant_id=1 AND modules_json IS NOT NULL')->fetchColumn() === 0,
        'validated reports stored only for the authenticated device');
    $beat($legacy);
    cp_check($stored() === $canonical, 'missing key preserves prior report byte-for-byte');
    $beat(array_replace($modern, ['modules' => [array_replace($report, ['state' => 'blocked', 'error' => 'store_acl', 'pct' => 0])]]));
    cp_check(mp_agent_modules_view(true, $stored()) === [
        'text' => 'Blocked: the Milepost folder on this computer is not protected.',
        'blocked' => true,
        'banner' => 'The Milepost folder on this computer is not protected, so Westy tools cannot be kept up to date there. They may stop working after a future update until that is fixed.',
    ], 'the stored blocked heartbeat explains the risk to future updates');
    $beat(array_replace($modern, ['modules' => []]));
    cp_check($stored() === '[]', 'explicit empty report clears the previous state');

    $get = static fn(string $route, int $id = 1, ?string $range = null) => module_request($address, $route, $tokens[$id], $range);
    $audits = static fn() => $p->query("SELECT id,tenant_id,agent_id,detail,created_at FROM audit_log WHERE action='agent_module_fetch' ORDER BY id")->fetchAll();
    [$status, $body, $headers] = $get($url, 1, 'bytes=7-');
    cp_check($status === 206 && $body === substr($data, 7) && $headers['content-length'] === (string)(strlen($data) - 7)
        && $headers['cache-control'] === 'no-store, no-transform'
        && $headers['content-range'] === 'bytes 7-' . (strlen($data) - 1) . '/' . strlen($data) && $audits() === [], 'byte-exact resume without an audit start');
    [$status, $body, $headers] = $get($url);
    cp_check($status === 200 && $body === $data && $headers['content-length'] === (string)strlen($data)
        && $headers['accept-ranges'] === 'bytes' && $headers['content-type'] === 'application/octet-stream'
        && $headers['cache-control'] === 'no-store, no-transform' && $headers['x-content-type-options'] === 'nosniff'
        && !isset($headers['set-cookie']) && !isset($headers['content-encoding']), 'byte-exact full file, binary headers and no session');
    cp_check($get($url, 1, 'bytes=0-')[0] === 206 && $get($url)[0] === 200, 'range at zero and repeated full start');
    $rows = $audits();
    cp_check(count($rows) === 1 && (int)$rows[0]['tenant_id'] === 2 && (int)$rows[0]['agent_id'] === 1
        && $rows[0]['detail'] === 'name=execution sha256=' . $hash, 'one tenant-stamped start for this agent, name and hash');
    $ageStart = $p->prepare('UPDATE audit_log SET created_at = UTC_TIMESTAMP() - INTERVAL ? HOUR WHERE id = ?');
    $ageStart->execute([23, $rows[0]['id']]);
    $recent = $audits();
    cp_check($get($url, 1, 'bytes=0-')[0] === 206 && $audits() === $recent, 'a byte-zero retry at 23 hours keeps the original audit time');
    $ageStart->execute([25, $rows[0]['id']]);
    $expired = $audits();
    cp_check($get($url, 1, 'bytes=7-')[0] === 206 && $audits() === $expired, 'a resume after 25 hours still writes no start');
    cp_check($get($url)[0] === 200 && count($audits()) === 2, 'a full start after 25 hours writes a second row');
    $renewedWindow = $audits();
    cp_check($renewedWindow[0] === $expired[0] && $get($url, 1, 'bytes=0-')[0] === 206 && $audits() === $renewedWindow,
        'the old row is retained and the new row suppresses the next byte-zero retry');
    [$status, , $headers] = $get($url, 1, 'bytes=' . strlen($data) . '-');
    cp_check($status === 416 && $headers['content-range'] === 'bytes */' . strlen($data) && $get($url, 1, 'bytes=0-3')[0] === 416, 'invalid ranges');
    $otherHash = str_repeat('a', 64);
    $otherUrl = str_replace($hash, $otherHash, $url);
    [$missing, $generic] = $get($otherUrl);
    cp_check($missing === 404, 'unpublished hash');
    foreach ([str_replace('execution', 'unknown', $url), str_replace('execution', '..%2fexecution', $url), $url . '&tenant_id=1'] as $badUrl) {
        cp_check(array_slice($get($badUrl), 0, 2) === [404, $generic], 'generic invalid module response');
    }
    $linkedDir = dirname($publishDir) . '/' . $otherHash;
    mkdir($linkedDir, 0700);
    symlink($publishDir . '/codex.exe', $linkedDir . '/codex.exe');
    cp_check(array_slice($get($otherUrl), 0, 2) === [404, $generic], 'linked file receives the same 404');
    unlink($linkedDir . '/codex.exe');
    cp_check(module_request($address, $url, $tokens[1], null, [])[0] === 405, 'method restricted to GET');
    $unauthorized = [401, json_encode(['ok' => false, 'error' => 'Unauthorized'])];
    cp_check(array_slice(module_request($address, $url, bin2hex(random_bytes(32))), 0, 2) === $unauthorized, 'unknown token');
    $p->exec('UPDATE agents SET is_archived=1 WHERE id=5');
    cp_check(array_slice($get($url, 5), 0, 2) === $unauthorized, 'archived device');
    $p->exec('UPDATE agents SET is_archived=0 WHERE id=5');
    rename($root . '/locks', $root . '/offline-locks');
    [$status, , $headers] = $get($url);
    cp_check($status === 503 && $headers['retry-after'] === '120', 'unavailable volatile directory');
    rename($root . '/offline-locks', $root . '/locks');

    // Agent 1 has never started this module. Deduplication cannot mask an audit written on refusal.
    $secondDir = $moduleRoot . '/computer_use/' . $hash;
    mkdir($secondDir, 0700, true);
    file_put_contents($secondDir . '/cua-driver.exe', $data);
    $secondUrl = str_replace('execution', 'computer_use', $url);
    $checkBusy = static function (string $route, int $id, int $active) use ($root, $audits, $get): void {
        $rowsBefore = $audits();
        $heldBefore = module_held_locks($root);
        [$status, , $headers] = $get($route, $id);
        cp_check($status === 503 && $headers['retry-after'] === '120', "device $id refused with $active downloads in progress");
        cp_check($audits() === $rowsBefore, "refusal for device $id writes no audit row");
        cp_check(count($heldBefore) === 2 * $active && module_held_locks($root) === $heldBefore,
            "refusal for device $id leaves exactly the original agent and global locks held");
    };
    // One loopback server per deliberately slow request, plus the independent refusal/probe server.
    for ($id = 1; $id <= 4; $id++) {
        $slowAddresses[$id] = module_server($root, $servers);
        $paused[$id] = module_paused_response($root, $slowAddresses[$id], $url, $tokens[$id]);
        if ($id === 1) {
            $checkBusy($secondUrl, 1, 1);
            $p->beginTransaction();
            $p->query('SELECT id FROM tenants WHERE id=2 FOR UPDATE NOWAIT')->fetch();
            $p->query('SELECT id FROM agents WHERE id=1 FOR UPDATE NOWAIT')->fetch();
            $p->rollBack();
        }
    }
    $checkBusy($url, 5, 4);
    module_finish_response($paused[2], $data);
    unset($paused[2]);
    cp_check($get($url, 5)[1] === $data, 'a fifth device reuses the finished request slot with three streams still open');
    // Worker four still holds both descriptors. SIGKILL skips PHP's shutdown cleanup.
    $killed = $slowAddresses[4];
    cp_check(proc_terminate($servers[$killed], 9), 'terminate the fourth disposable worker');
    proc_close($servers[$killed]);
    unset($servers[$killed]);
    fclose($paused[4][0]);
    unset($paused[4]);
    cp_check($get($url, 4)[1] === $data, 'the kernel freed both places after the worker died');
    foreach ($paused as $id => $response) { module_finish_response($response, $data); unset($paused[$id]); }
    cp_check($get($url, 1)[1] === $data && count($audits()) === 6, 'per-device places released, with five current starts and one expired start');
    $newData = 'second synthetic release';
    $newHash = hash('sha256', $newData);
    mkdir(dirname($publishDir) . '/' . $newHash, 0700);
    file_put_contents(dirname($publishDir) . '/' . $newHash . '/codex.exe', $newData);
    cp_check($get($secondUrl)[1] === $data
        && $get(str_replace($hash, $newHash, $url))[1] === $newData && count($audits()) === 8, 'distinct module names and hashes each have a start');
    $renewed = bin2hex(random_bytes(32));
    $p->prepare('UPDATE agents SET auth_token_hash=? WHERE id=5 AND tenant_id=1')->execute([hash('sha256', $renewed)]);
    cp_check(array_slice($get($url, 5), 0, 2) === $unauthorized
        && module_request($address, $url, $renewed)[1] === $data, 'rotation refuses the previous token and admits the current one');
    require_once __DIR__ . '/../lib/agent_modules.php';
    $rustDesk = str_replace('execution', 'rustdesk', $url);
    mp_publish_rustdesk($moduleRoot, $publishDir . '/codex.exe', $hash, strlen($data));
    cp_check($get($rustDesk, 1, 'bytes=7-')[1] === substr($data, 7), 'RustDesk resume');
    cp_check($get($rustDesk)[1] === $data && array_slice($get($rustDesk, 5), 0, 2) === $unauthorized, 'RustDesk requires current enrollment');
    $p->exec("UPDATE agents SET os_name='Linux' WHERE id=1");
    cp_check($get($rustDesk)[0] === 404, 'No Windows package for Linux');
} finally {
    foreach ($paused as [$socket, $marker]) {
        touch($marker . '.release');
        if (is_resource($socket)) fclose($socket);
    }
    foreach ($servers as $process) { proc_terminate($process); proc_close($process); }
}
echo "PASS agent module migration, heartbeats and HTTP downloads ($checks checks)\n";
