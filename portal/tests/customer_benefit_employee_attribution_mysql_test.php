<?php
/** Real MySQL SBE employee attribution (joint v2, MP component 2/3): the plain-SQL migration, the
    locked first write and its status readback, independent connections and processes, the Family
    namespace and the insert guard. ID is an authenticated fake of the b8f54869 wire; no live call. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

/** Opaque fake-ID token: three base64url-safe parts. Milepost never decodes it; only this fake does. */
function cbea_token(array $claims, string $key): string
{
    $payload = bin2hex(json_encode($claims, JSON_THROW_ON_ERROR));
    return 'eyJ' . $payload . '.c' . substr(hash('sha256', $payload), 0, 16) . '.' . substr(hash_hmac('sha256', $payload, $key), 0, 43);
}
function cbea_claims(mixed $token, string $key): ?array
{
    $parts = is_string($token) ? explode('.', $token) : [];
    if (count($parts) !== 3 || !str_starts_with($parts[0], 'eyJ')) return null;
    $payload = substr($parts[0], 3);
    if (preg_match('/^(?:[a-f0-9]{2})+$/D', $payload) !== 1 || !hash_equals(substr(hash_hmac('sha256', $payload, $key), 0, 43), $parts[2])) return null;
    $claims = json_decode((string)hex2bin($payload), true);
    return is_array($claims) ? $claims : null;
}
/** An authenticated fake of ID's private member-selection service, driven by a state file so independent
    processes see one directory. It verifies the 9-line request MAC and signs 8-line responses. */
function cbea_fake_id(string $stateFile, string $key): Closure
{
    return static function (string $url, array $headers, string $body) use ($stateFile, $key): array {
        $state = json_decode((string)file_get_contents($stateFile), true, 16, JSON_THROW_ON_ERROR);
        $h = [];
        foreach ($headers as $line) { [$name, $value] = explode(':', $line, 2); $h[strtolower($name)] = trim($value); }
        $expected = hash_hmac('sha256', implode("\n", ['8west-id-customer-member-selection-v1', 'POST', '/api/svc/customer-member-selection-v1.php',
            'milepost-customer-member-selection-v1', 'milepost-employee-selection', 'customer-employee-selection', $h['x-8w-timestamp'] ?? '',
            $h['x-8w-nonce'] ?? '', hash('sha256', $body)]), $key);
        if ($url !== 'https://id.example.invalid/api/svc/customer-member-selection-v1.php' || !hash_equals($expected, $h['x-8w-signature'] ?? '')) {
            return ['status' => 401, 'body' => '{"schema_version":1,"error":"unauthorized","request_nonce":null}', 'headers' => [], 'error' => ''];
        }
        $r = json_decode($body, true, 4, JSON_THROW_ON_ERROR);
        $answer = static function (int $status, array $payload) use ($r, $key): array {
            $raw = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            $ts = (string)time();
            return ['status' => $status, 'body' => $raw, 'error' => '', 'headers' => ['x-8w-response-timestamp' => $ts,
                'x-8w-response-signature' => hash_hmac('sha256', implode("\n", ['8west-id-customer-member-selection-v1-response',
                    'milepost-customer-member-selection-v1', 'milepost-employee-selection', 'customer-employee-selection', (string)$status, $ts,
                    $r['request_nonce'], hash('sha256', $raw)]), $key)]];
        };
        $refuse = static fn(int $status, string $code): array => $answer($status, ['schema_version' => 1, 'error' => $code, 'request_nonce' => $r['request_nonce']]);
        if (($state['down'] ?? false) === true) return $refuse(503, 'service_unavailable');
        // The actual current owner/admin with its exact USER.TENANT composite, as ID's row matcher requires.
        if (($state['actors'][$r['actor_subject']] ?? null) !== $r['actor_session_version']) return $refuse(404, 'binding_not_found');
        [$actorVersion, $tenantVersion] = explode('.', $r['actor_session_version']);
        $tenant = (string)strstr($r['actor_subject'], 'u', true);
        $now = time();
        $issued = $now + (int)($state['issued_offset'] ?? 0);
        $digest = hash('sha256', $r['device_reference']);
        $current = [];
        foreach ($state['members'] as $member) if ($member['active']) $current[(int)$member['id']] = $member;
        ksort($current);
        if ($r['operation'] === 'list') {
            $after = 0;
            if ($r['cursor'] !== null) {
                $c = cbea_claims($r['cursor'], $key);
                if ($c === null || $c['type'] !== 'cursor' || $c['actor'] !== $r['actor_subject'] || $c['device'] !== $digest || $now >= $c['exp']) {
                    return $refuse(409, 'selection_stale');
                }
                $after = (int)$c['after'];
            }
            $rows = array_slice(array_values(array_filter($current, static fn(array $m): bool => (int)$m['id'] > $after)), 0, 21);
            $employees = [];
            foreach (array_slice($rows, 0, 20) as $m) {
                $employees[] = ['display_name' => $m['name'], 'employee_reference' => cbea_token(['type' => 'employee', 'actor' => $r['actor_subject'],
                    'member' => $tenant . 'u' . $m['id'], 'version' => $m['version'], 'device' => $digest, 'exp' => $issued + 300,
                    'jti' => bin2hex(random_bytes(8))], $key)];
            }
            $cursor = count($rows) > 20 ? cbea_token(['type' => 'cursor', 'actor' => $r['actor_subject'], 'after' => (int)$rows[19]['id'],
                'device' => $digest, 'exp' => $issued + 300], $key) : null;
            return $answer(200, ['schema_version' => 1, 'aud' => 'milepost-employee-selection', 'purpose' => 'customer-employee-selection',
                'operation' => 'list', 'request_nonce' => $r['request_nonce'], 'issued_at' => $issued, 'expires_at' => $issued + 300,
                'employees' => $employees, 'next_cursor' => $cursor]);
        }
        $c = cbea_claims($r['employee_reference'], $key);
        $id = $c === null ? 0 : (int)substr((string)$c['member'], strlen($tenant) + 1);
        // ID re-resolves the actual signed target: revoked, re-versioned, foreign, forged or expired is stale.
        if ($c === null || $c['type'] !== 'employee' || $c['actor'] !== $r['actor_subject'] || $c['device'] !== $digest || $now >= $c['exp']
            || !str_starts_with((string)$c['member'], $tenant . 'u') || !isset($current[$id]) || $current[$id]['version'] !== $c['version']) {
            return $refuse(409, 'selection_stale');
        }
        return $answer(200, array_replace(['schema_version' => 1, 'aud' => 'milepost-employee-selection', 'purpose' => 'customer-employee-selection',
            'operation' => 'resolve', 'request_nonce' => $r['request_nonce'], 'provider' => '8west', 'customer_id' => $r['customer_id'],
            'identity_tenant' => $r['identity_tenant'], 'actor_subject' => $r['actor_subject'], 'actor_member_version' => $actorVersion,
            'member_subject' => (string)$c['member'], 'member_version' => (string)$c['version'], 'tenant_version' => $tenantVersion,
            'device_digest' => $digest, 'employee_reference_sha256' => hash('sha256', $r['employee_reference']),
            'reference_expires_at' => (int)$c['exp'], 'issued_at' => $issued, 'expires_at' => min($issued + 30, (int)$c['exp'])], $state['tamper'] ?? []));
    };
}
// Independent worker processes load only the fake above.
if (defined('CBEA_TEST_LIBRARY_ONLY')) return;

$host = getenv('MILEPOST_TEST_DB_HOST'); $base = getenv('MILEPOST_TEST_DB_NAME');
if (!$host || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D', (string)$base) || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES') exit(2);
$schema = $base . '_cbea_' . bin2hex(random_bytes(3));
$root = sys_get_temp_dir() . '/mp-employee-attribution-' . bin2hex(random_bytes(6));
foreach (['lib', 'config'] as $dir) mkdir($root . '/' . $dir, 0700, true);
foreach (glob(__DIR__ . '/../lib/*.php') as $file) copy($file, $root . '/lib/' . basename($file));
$config = ['db' => ['host' => $host, 'port' => (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306), 'name' => $schema, 'user' => getenv('MILEPOST_TEST_DB_USER'),
    'pass' => getenv('MILEPOST_TEST_DB_PASS') ?: '', 'charset' => 'utf8mb4'], 'tenancy' => ['mode' => 'pool'], 'force_https' => false,
    'customer_portal' => ['enabled' => true, 'secret' => str_repeat('e', 64), 'provider_slugs' => ['8west', 'other']],
    'customer_member_selection' => ['enabled' => true, 'origin' => 'https://id.example.invalid', 'hmac_secret' => str_repeat('cd', 32)]];
file_put_contents($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';');
$connect = static fn(): PDO => new PDO('mysql:host=' . $host . ';port=' . $config['db']['port'] . ';charset=utf8mb4', $config['db']['user'], $config['db']['pass'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]);
$p = $connect();
$p->exec('CREATE DATABASE `' . $schema . '`'); $p->exec('USE `' . $schema . '`'); $p->exec("SET time_zone = '+00:00'");
$other = $connect();
$other->exec('USE `' . $schema . '`'); $other->exec("SET time_zone = '+00:00'");
$children = [];
register_shutdown_function(static function () use ($p, $schema, $root, &$children): void {
    foreach ($children as $child) if (is_resource($child)) { proc_terminate($child); proc_close($child); }
    if ($p->inTransaction()) $p->rollBack();
    $p->exec('DROP DATABASE IF EXISTS `' . $schema . '`');
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($iterator as $item) $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
    rmdir($root);
});
foreach ([
    'CREATE TABLE tenants (id INT UNSIGNED PRIMARY KEY,slug VARCHAR(40),status VARCHAR(20))',
    'CREATE TABLE clients (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,name VARCHAR(128),notes TEXT,suite_customer_id CHAR(36))',
    'CREATE TABLE managed_customer_identity_bindings (tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))',
    'CREATE TABLE agents (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,client_id INT UNSIGNED NULL,agent_uid CHAR(36) UNIQUE,hostname VARCHAR(128),
        display_name VARCHAR(128) DEFAULT "",os_name VARCHAR(128),agent_version VARCHAR(32),enrolled_at DATETIME NULL,is_archived INT DEFAULT 0,last_seen_at DATETIME NULL)',
    'CREATE TABLE audit_log (id INT PRIMARY KEY AUTO_INCREMENT,tenant_id INT NULL,user_id INT NULL,agent_id INT NULL,
        action VARCHAR(64),detail TEXT,ip VARCHAR(45),created_at DATETIME DEFAULT CURRENT_TIMESTAMP)',
    'CREATE TABLE inventory (agent_id INT PRIMARY KEY,updated_at DATETIME,data_json JSON)',
    'CREATE TABLE service_nonces (nonce CHAR(32) PRIMARY KEY)',
    // Only the column shape the benefit ledger's FK and prerequisite need; no deployment is ever created here.
    'CREATE TABLE bitdefender_deployments (id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT)',
] as $sql) $p->exec($sql . ' ENGINE=InnoDB');
$uuid = static fn(int $n): string => sprintf('00000000-0000-4000-8000-%012d', $n);
$p->exec("INSERT INTO tenants VALUES(1,'8west','active'),(2,'other','active')");
foreach ([[10, 1, 'alpha'], [12, 1, 'delta'], [20, 2, 'gamma']] as [$id, $tenant, $slug]) {
    $p->prepare('INSERT INTO clients VALUES(?,?,?,?,?)')->execute([$id, $tenant, $slug, '', $uuid($id)]);
    $p->prepare('INSERT INTO managed_customer_identity_bindings VALUES(?,?,?)')->execute([$tenant, $uuid($id), $slug]);
}
$agentInsert = $p->prepare("INSERT INTO agents (id,tenant_id,client_id,agent_uid,hostname,os_name,agent_version,enrolled_at,last_seen_at)
    VALUES (?,?,?,?,?,?,'1.25.2',UTC_TIMESTAMP(),UTC_TIMESTAMP())");
foreach ([301 => 10, 302 => 10, 303 => 10, 304 => 10, 305 => 10, 306 => 10, 307 => 10, 308 => 12, 309 => 20, 310 => 10, 311 => 10, 312 => 10,
    313 => 10, 314 => 10] as $id => $client) {
    $agentInsert->execute([$id, $client === 20 ? 2 : 1, $client, $uuid($id), 'Synthetic computer ' . $id, $id === 307 ? 'macOS 14' : 'Windows 11']);
}
require $root . '/lib/tenancy.php'; require $root . '/lib/customer_portal.php';
require $root . '/lib/customer_device_operations.php'; require $root . '/lib/customer_benefit_protection.php';
require_once __DIR__ . '/sql_file.php';
$checks = 0;
function cbea_check(bool $ok, string $name): void { global $checks; if (!$ok) throw new RuntimeException('FAIL ' . $name); $checks++; }
function cbea_refused(callable $fn, string $reason): bool { try { $fn(); return false; } catch (CustomerPortalRefused $e) { return $e->reason === $reason; } }
function cbea_denied(callable $fn): bool { try { $fn(); return false; } catch (Throwable) { return true; } }
function cbea_spawn(string $runner, array $args): array
{
    global $children;
    $proc = proc_open([PHP_BINARY, $runner, base64_encode(json_encode($args, JSON_THROW_ON_ERROR))], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('fixture process');
    fclose($pipes[0]);
    $children[] = $proc;
    return [$proc, $pipes];
}
function cbea_finish(array $child): array
{
    [$proc, $pipes] = $child;
    $out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    if (proc_close($proc) !== 0 || $err !== '') throw new RuntimeException('fixture process failed: ' . substr($err . $out, 0, 500));
    return $out === '' ? [] : json_decode(trim($out), true, 32, JSON_THROW_ON_ERROR);
}
/** Deterministic readiness, then the exact contention, observed through an independent connection. The status child
    first reports its own CONNECTION_ID(); then EVERY lock wait in this schema must be that connection's WAITING record
    lock on a tenants row, blocked by the same row's lock GRANTED to the writer's connection (A166). An unrelated wait
    is never accepted, and the deadline only bounds the polling. On no observation the rest is a diagnostic only. */
function cbea_waiting(PDO $observer, string $schema, int $writer, array $child): array
{
    $seen = ['exact' => false, 'writer' => $writer, 'waiter' => null, 'ready' => null, 'waits' => [], 'running' => true];
    try {
        $seen['ready'] = fgets($child[1][1]);
        if (!is_string($seen['ready']) || preg_match('/^connection ([1-9][0-9]*)\n$/D', $seen['ready'], $m) !== 1 || (int)$m[1] === $writer) return $seen;
        $seen['waiter'] = (int)$m[1];
        $waits = $observer->prepare('SELECT waiter.PROCESSLIST_ID AS waiter, holder.PROCESSLIST_ID AS holder, requested.OBJECT_SCHEMA AS requested_schema,
            requested.OBJECT_NAME AS requested_table, requested.LOCK_TYPE AS requested_type, requested.LOCK_STATUS AS requested_status,
            requested.LOCK_DATA AS requested_row, granted.OBJECT_SCHEMA AS granted_schema, granted.OBJECT_NAME AS granted_table,
            granted.LOCK_STATUS AS granted_status, granted.LOCK_DATA AS granted_row
            FROM performance_schema.data_lock_waits w
            JOIN performance_schema.data_locks requested ON requested.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID
            JOIN performance_schema.data_locks granted ON granted.ENGINE_LOCK_ID = w.BLOCKING_ENGINE_LOCK_ID
            LEFT JOIN performance_schema.threads waiter ON waiter.THREAD_ID = w.REQUESTING_THREAD_ID
            LEFT JOIN performance_schema.threads holder ON holder.THREAD_ID = w.BLOCKING_THREAD_ID
            WHERE requested.OBJECT_SCHEMA = ? OR granted.OBJECT_SCHEMA = ?');
        $deadline = microtime(true) + 10;
        do {
            $waits->execute([$schema, $schema]);
            $seen['waits'] = $waits->fetchAll();
            $exact = $seen['waits'] !== [];
            foreach ($seen['waits'] as $w) {
                $exact = $exact && (int)$w['waiter'] === $seen['waiter'] && (int)$w['holder'] === $writer
                    && $w['requested_schema'] === $schema && $w['granted_schema'] === $schema && $w['requested_table'] === 'tenants'
                    && $w['granted_table'] === 'tenants' && $w['requested_type'] === 'RECORD' && $w['requested_status'] === 'WAITING'
                    && $w['granted_status'] === 'GRANTED' && $w['requested_row'] !== null && $w['requested_row'] === $w['granted_row'];
            }
            if ($exact) return ['exact' => true] + $seen;
            $process = proc_get_status($child[0]);
            $seen['running'] = $process['running'] ? true : $process['exitcode'];
            if (!$process['running']) break;
            usleep(20000);
        } while (microtime(true) < $deadline);
        $threads = $observer->prepare('SELECT PROCESSLIST_ID, PROCESSLIST_STATE, PROCESSLIST_INFO FROM performance_schema.threads WHERE PROCESSLIST_ID IN (?, ?)');
        $threads->execute([$seen['waiter'], $writer]);
        $seen['threads'] = $threads->fetchAll();
        $trx = $observer->prepare('SELECT trx_mysql_thread_id, trx_state FROM information_schema.INNODB_TRX WHERE trx_mysql_thread_id IN (?, ?)');
        $trx->execute([$seen['waiter'], $writer]);
        $seen['innodb_trx'] = $trx->fetchAll();
    } catch (Throwable $e) {
        $seen['error'] = $e->getMessage();
    }
    return $seen;
}

// 1. The attribution migration as plain SQL on the benefit ledger: one empty table, its three guards and tenant scope.
mp_test_execute_sql_file($p, mp_test_migration('2026-10-15_customer_benefit_protection.sql'));
mp_test_execute_sql_file($p, mp_test_migration('2026-10-20_customer_benefit_employee_attributions.sql'));
cbea_check((int)$p->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions')->fetchColumn() === 0, 'the attribution migration installs an empty table');
$found = $p->query("SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema = DATABASE() AND event_object_table = 'customer_benefit_employee_attributions'")->fetchAll(PDO::FETCH_COLUMN);
sort($found);
cbea_check($found === ['cbea_immutable', 'cbea_owner_request_equal', 'cbea_retained'], 'the attribution migration installs exactly its three guards');
$versions = preg_replace('/[\s`]+/', '', strtolower((string)$p->query("SELECT check_clause FROM information_schema.check_constraints WHERE constraint_schema = DATABASE() AND constraint_name = 'ck_cbea_versions'")->fetchColumn()));
cbea_check(str_contains($versions, 'actor_session_version=concat(actor_member_version,'), 'the version check binds the actor session to its member and tenant versions');
cbea_check(in_array('customer_benefit_employee_attributions', tenant_scoped_tables(), true)
    && cbea_denied(fn() => tenant_query($p, 'SELECT COUNT(*) FROM customer_benefit_employee_attributions', [])),
    'the attribution table is tenant scoped and an unscoped read is refused at the seam');

// 2. Fixtures: the actual owner and admin, 25 current members, an authenticated fake ID, worker processes.
$cfg = mp_cp_config($config['customer_portal']);
$scope = ['provider_slug' => '8west', 'customer_id' => $uuid(10), 'identity_tenant_slug' => 'alpha', 'subject' => 't10u12', 'session_version' => '7.3', 'role' => 'client_owner'];
$admin = ['subject' => 't10u13', 'session_version' => '11.3', 'role' => 'client_admin'] + $scope;
$s = mp_cp_binding($p, $cfg, $scope);
$ref = static fn(int $agentId): string => mp_cp_device_reference($agentId, $s, $cfg['secret']);
$fake = ['actors' => ['t10u12' => '7.3', 't10u13' => '11.3'], 'members' => [['id' => 12, 'name' => 'Owner Example', 'version' => '7', 'active' => true],
    ['id' => 13, 'name' => 'Admin Example', 'version' => '11', 'active' => true]], 'issued_offset' => 0, 'tamper' => [], 'down' => false];
for ($i = 31; $i <= 53; $i++) $fake['members'][] = ['id' => $i, 'name' => 'Employee ' . $i, 'version' => (string)(100 + $i), 'active' => true];
$setFake = static function (array $change) use ($root, &$fake): void {
    $fake = array_replace($fake, $change);
    file_put_contents($root . '/fake_id.json', json_encode($fake, JSON_THROW_ON_ERROR));
};
$setFake([]);
$idCalls = 0;
$fakeId = cbea_fake_id($root . '/fake_id.json', (string)hex2bin(str_repeat('cd', 32)));
$transport = static function (string $url, array $headers, string $body) use ($fakeId, &$idCalls): array { $idCalls++; return $fakeId($url, $headers, $body); };
$runner = $root . '/runner.php';
file_put_contents($runner, str_replace('@TEST@', var_export(__FILE__, true), <<<'PHP'
<?php
declare(strict_types=1);
define('CBEA_TEST_LIBRARY_ONLY', true);
require @TEST@;
require __DIR__ . '/lib/tenancy.php';
require __DIR__ . '/lib/customer_portal.php';
require __DIR__ . '/lib/customer_device_operations.php';
require __DIR__ . '/lib/customer_benefit_protection.php';
$a = json_decode(base64_decode($argv[1]), true, 32, JSON_THROW_ON_ERROR);
if ($a['mode'] === 'hold') {
    $pdo = db();
    $pdo->beginTransaction();
    if (isset($a['owner_request'])) {
        // Only one existing owner-request row by its primary key, never the tenant row: a later lock.
        $lock = $pdo->prepare('SELECT id FROM customer_benefit_owner_requests WHERE id = ? FOR UPDATE');
        $lock->execute([(int)$a['owner_request']]);
        $lock->fetchAll();
    } else {
        $pdo->query('SELECT id FROM tenants WHERE id = 1 FOR UPDATE')->fetchAll();
    }
    foreach ($a['sql'] as $statement) $pdo->exec($statement);
    echo "locked\n";
    fflush(STDOUT);
    sleep((int)$a['seconds']);
    $pdo->commit();
    exit(0);
}
$config = mp_cp_config(cfg('customer_portal'));
if ($a['mode'] === 'status') {
    // Readiness for the observer: this child's own connection, reported before its first lock.
    echo 'connection ' . db()->query('SELECT CONNECTION_ID()')->fetchColumn() . "\n";
    fflush(STDOUT);
}
try {
    $result = $a['mode'] === 'status' ? mp_cbea_status(db(), $config, $a['scope'], $a['input'])
        : mp_cbea_request(db(), $config, $a['scope'], $a['input'], time(),
            cbea_fake_id(__DIR__ . '/fake_id.json', (string)hex2bin(cfg('customer_member_selection')['hmac_secret'])));
    echo json_encode(['ok' => true, 'result' => $result]);
} catch (CustomerPortalRefused $e) {
    echo json_encode(['ok' => false, 'reason' => $e->reason]);
}
PHP));
$hold = static function (int $seconds, array $sql = [], ?int $ownerRequest = null) use ($runner): array {
    $child = cbea_spawn($runner, ['mode' => 'hold', 'seconds' => $seconds, 'sql' => $sql]
        + ($ownerRequest === null ? [] : ['owner_request' => $ownerRequest]));
    cbea_check(fgets($child[1][1]) === "locked\n", $ownerRequest === null ? 'an independent process holds the tenant row'
        : 'an independent process holds only an existing owner-request row');
    return $child;
};
$choices = static fn(int $agentId, ?string $cursor = null, array $actor = []): array => mp_cbea_choices($p, $cfg, $actor === [] ? $scope : $actor,
    ['device_reference' => $ref($agentId), 'cursor' => $cursor], time(), $transport);
$nameOf = static fn(int $member): string => $member === 12 ? 'Owner Example' : ($member === 13 ? 'Admin Example' : 'Employee ' . $member);
$pick = static function (int $agentId, int $member, array $actor = []) use ($choices, $nameOf): string {
    $cursor = null;
    do {
        $page = $choices($agentId, $cursor, $actor);
        foreach ($page['employees'] as $employee) if ($employee['display_name'] === $nameOf($member)) return $employee['employee_reference'];
        $cursor = $page['next_cursor'];
    } while ($cursor !== null);
    throw new RuntimeException('member not offered');
};
$five = static fn(int $agentId, string $key, string $employee, ?int $sameAs = null): array => ['device_reference' => $ref($agentId), 'request_key' => $key,
    'computer' => $sameAs === null ? 'new_computer' : 'same_computer', 'same_as_device_reference' => $sameAs === null ? null : $ref($sameAs),
    'employee_reference' => $employee];
$request = static fn(array $input, array $actor = [], ?callable $beforeCommit = null): array => mp_cbea_request($p, $cfg, $actor === [] ? $scope : $actor,
    $input, time(), $transport, null, $beforeCommit);
$status = static fn(array $input, array $actor = []): array => mp_cbea_status($p, $cfg, $actor === [] ? $scope : $actor, $input);
$family = static fn(int $agentId, string $key): array => mp_cbp_owner_request($p, $cfg, $scope, ['device_reference' => $ref($agentId), 'request_key' => $key,
    'computer' => 'new_computer', 'same_as_device_reference' => null], time());
// [owner requests, attributions, intents (never created here), attribution audit rows]
$effects = static fn(): array => [(int)$p->query('SELECT COUNT(*) FROM customer_benefit_owner_requests')->fetchColumn(),
    (int)$p->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions')->fetchColumn(),
    (int)$p->query('SELECT COUNT(*) FROM customer_benefit_protection_intents')->fetchColumn(),
    (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action = 'customer_portal_employee_protection_requested'")->fetchColumn()];
$plusOne = static fn(array $before): array => [$before[0] + 1, $before[1] + 1, $before[2], $before[3] + 1];
$attribution = static fn(array $receipt): array => $p->query("SELECT a.* FROM customer_benefit_employee_attributions a
    JOIN customer_benefit_owner_requests r ON r.id = a.owner_request_id WHERE r.reference = " . $p->quote($receipt['reference']))->fetch();

// 3. Choices: every current member is reachable across pages; nothing is written; a cursor is bound to its computer.
$first = $choices(301);
$second = $choices(301, $first['next_cursor']);
$expectedNames = array_map($nameOf, [12, 13, ...range(31, 53)]);
cbea_check(array_keys($first) === ['employees', 'next_cursor', 'issued_at', 'expires_at'] && count($first['employees']) === 20 && $first['next_cursor'] !== null
    && count($second['employees']) === 5 && $second['next_cursor'] === null
    && array_column([...$first['employees'], ...$second['employees']], 'display_name') === $expectedNames,
    'all 25 current members reach the owner across two pages, in ID order, with no roster cap or first-member default');
cbea_check(cbea_refused(fn() => $choices(302, $first['next_cursor']), 'employee_selection_stale'), 'a cursor of another computer is stale');
$calls = $idCalls;
cbea_check(cbea_refused(fn() => $choices(307), 'unsupported_platform') && $idCalls === $calls, 'a non-Windows computer is refused before ID is asked');
cbea_check($effects() === [0, 0, 0, 0], 'choices wrote nothing');

// 4. One owner selects TWO employees for TWO computers: two immutable receipts, one actual requester.
$aRef = $pick(301, 31);
$receiptA = $request($five(301, str_repeat('a', 32), $aRef));
$rowA = $attribution($receiptA);
$ownerA = $p->query('SELECT * FROM customer_benefit_owner_requests WHERE reference = ' . $p->quote($receiptA['reference']))->fetch();
cbea_check(array_keys($receiptA) === ['reference', 'computer', 'state'] && $receiptA['state'] === 'recorded' && $receiptA['computer'] === 'new_computer'
    && $effects() === [1, 1, 0, 1], 'one owner request, one attribution and one audit row; no intent, job or provider effect');
cbea_check($ownerA['member_subject'] === 't10u12' && $ownerA['member_role'] === 'client_owner' && $ownerA['member_session_version'] === '7.3'
    && $ownerA['request_hash'] === mp_cbea_request_hash($uuid(10), 't10u12', str_repeat('a', 32))
    && $rowA['actor_subject'] === 't10u12' && $rowA['actor_role'] === 'client_owner' && $rowA['actor_member_version'] === '7'
    && $rowA['beneficiary_subject'] === 't10u31' && $rowA['beneficiary_member_version'] === '131' && $rowA['tenant_version'] === '3'
    && (int)$rowA['agent_id'] === 301 && (int)$rowA['owner_request_id'] === (int)$ownerA['id'] && $rowA['request_hash'] === $ownerA['request_hash']
    && $rowA['employee_reference_sha256'] === hash('sha256', $aRef) && $rowA['device_reference_sha256'] === hash('sha256', $ref(301))
    && $rowA['same_as_device_reference_sha256'] === null && (int)$rowA['attribution_revision'] === 1,
    'the actual owner stays the actor of its unchanged owner request; the employee and its unequal versions are a separate snapshot');
$bRef = $pick(302, 32);
$receiptB = $request($five(302, str_repeat('b', 32), $bRef));
$rowB = $attribution($receiptB);
cbea_check($receiptB['state'] === 'recorded' && $receiptB['reference'] !== $receiptA['reference'] && $rowB['actor_subject'] === 't10u12'
    && $rowB['beneficiary_subject'] === 't10u32' && $rowB['beneficiary_member_version'] === '132' && $effects() === [2, 2, 0, 2],
    'a second employee on a second computer: a distinct beneficiary, the same actual requester');
$cRef = $pick(313, 47, $admin);
$receiptAdmin = $request($five(313, str_repeat('d', 32), $cRef), $admin);
$rowAdmin = $attribution($receiptAdmin);
cbea_check($rowAdmin['actor_subject'] === 't10u13' && $rowAdmin['actor_role'] === 'client_admin' && $rowAdmin['actor_member_version'] === '11'
    && $rowAdmin['beneficiary_subject'] === 't10u47', 'a current administrator is recorded as itself, never as the owner');

// 5. Replay, changed facts, status, the reader off: history needs no new ID redemption.
$before = $effects();
$calls = $idCalls;
cbea_check($request($five(301, str_repeat('a', 32), $aRef)) === $receiptA && $effects() === $before && $idCalls === $calls,
    'an exact replay returns the original receipt with NO ID call');
$setFake(['down' => true]);
cbea_check($request($five(301, str_repeat('a', 32), $aRef)) === $receiptA && cbea_refused(fn() => $request($five(301, str_repeat('8', 32), $aRef)),
    'employee_selection_unavailable') && $effects() === $before, 'with ID unavailable, history still replays and nothing new is attributed');
$setFake(['down' => false]);
$a2 = $pick(301, 32);
foreach (['another employee' => $five(301, str_repeat('a', 32), $a2), 'another computer' => $five(303, str_repeat('a', 32), $pick(303, 31))] as $name => $changed) {
    cbea_check(cbea_refused(fn() => $request($changed), 'owner_request_changed') && cbea_refused(fn() => $status($changed), 'owner_request_changed')
        && $effects() === $before, 'a changed fact under the original key is 409 for the request and the readback, never absence: ' . $name);
}
cbea_check($status($five(301, str_repeat('a', 32), $aRef)) === $receiptA
    && $status($five(301, str_repeat('9', 32), $aRef)) === ['reference' => null, 'computer' => 'new_computer', 'state' => 'absent'],
    'the readback returns the matched receipt, or authoritative absence with the original statement');
$GLOBALS['CONFIG']['customer_member_selection']['enabled'] = false;
cbea_check($status($five(301, str_repeat('a', 32), $aRef)) === $receiptA && cbea_refused(fn() => $choices(301), 'employee_selection_unavailable')
    && cbea_refused(fn() => $request($five(303, str_repeat('9', 32), $aRef)), 'employee_selection_unavailable') && $effects() === $before,
    'with the ID reader off, history stays readable and nothing new is selected or attributed');
$GLOBALS['CONFIG']['customer_member_selection']['enabled'] = true;
$receiptC = $request($five(301, str_repeat('c', 32), $pick(301, 33)));
cbea_check($receiptC['state'] === 'recorded'
    && $status($five(301, str_repeat('a', 32), $aRef)) === ['reference' => $receiptA['reference'], 'computer' => 'new_computer', 'state' => 'superseded'],
    'a newer request for the computer supersedes; the original receipt stays readable as superseded history');

// 6. Family <-> employee under the SAME key, both directions: separate namespaces, unchanged Family bytes.
$fam303 = $family(303, str_repeat('a', 32));
$famRow303 = $p->query('SELECT * FROM customer_benefit_owner_requests WHERE reference = ' . $p->quote($fam303['reference']))->fetch();
cbea_check(array_keys($fam303) === ['reference', 'computer', 'state'] && $fam303['reference'] !== $receiptA['reference']
    && $famRow303['request_hash'] === hash('sha256', '["' . $uuid(10) . '","t10u12","' . str_repeat('a', 32) . '"]')
    && (int)$p->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions WHERE owner_request_id = ' . (int)$famRow303['id'])->fetchColumn() === 0,
    'a Family request under an employee key is its own Family request: unchanged hash and result, no attribution');
cbea_check($status($five(301, str_repeat('a', 32), $aRef))['reference'] === $receiptA['reference'] && $family(303, str_repeat('a', 32)) === $fam303,
    'both originals still replay in their own namespace');
$fam304 = $family(304, str_repeat('f', 32));
$famRow304 = $p->query('SELECT * FROM customer_benefit_owner_requests WHERE reference = ' . $p->quote($fam304['reference']))->fetch();
$emp304 = $request($five(304, str_repeat('f', 32), $pick(304, 34)));
cbea_check($emp304['state'] === 'recorded' && $emp304['reference'] !== $fam304['reference']
    && $family(304, str_repeat('f', 32)) === ['reference' => $fam304['reference'], 'computer' => 'new_computer', 'state' => 'superseded'],
    'an employee request under a Family key is its own request; the Family original keeps its exact bytes and replays as superseded');

// 7. Durable history and the insert guard, from an independent connection.
$before = $effects();
$columns = ['attribution_id', 'tenant_id', 'client_id', 'customer_id', 'agent_id', 'owner_request_id', 'owner_request_reference', 'request_hash',
    'identity_tenant', 'actor_subject', 'actor_session_version', 'actor_role', 'actor_member_version', 'beneficiary_subject', 'beneficiary_member_version',
    'tenant_version', 'computer', 'device_reference_sha256', 'same_as_device_reference_sha256', 'employee_reference_sha256', 'reference_expires_at',
    'selection_issued_at', 'selection_expires_at', 'attribution_revision', 'created_at'];
$forge = static function (array $change) use ($other, $columns, $rowA): void {
    $select = implode(',', array_map(static fn(string $c): string => array_key_exists($c, $change) ? $other->quote((string)$change[$c]) : $c, $columns));
    $other->exec('INSERT INTO customer_benefit_employee_attributions (' . implode(',', $columns) . ') SELECT ' . $select
        . ' FROM customer_benefit_employee_attributions WHERE id = ' . (int)$rowA['id']);
};
$exact = ['owner_request_id' => (int)$famRow303['id'], 'owner_request_reference' => $famRow303['reference'], 'request_hash' => $famRow303['request_hash'], 'agent_id' => 303];
$other->beginTransaction();
$forge(['attribution_id' => bin2hex(random_bytes(16))] + $exact);
cbea_check((int)$other->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions WHERE owner_request_id = ' . (int)$famRow303['id'])->fetchColumn() === 1,
    'the control: a row exactly equal to a current owner request passes the guard');
$other->rollBack();
foreach (['another actor' => ['actor_subject' => 't10u13'], 'another actor role' => ['actor_role' => 'client_admin'],
    'another actor session' => ['actor_session_version' => '7.4', 'tenant_version' => '4'], 'another computer' => ['agent_id' => 304],
    'another customer' => ['client_id' => 12], 'a beneficiary of another ID tenant' => ['beneficiary_subject' => 't11u31'],
    'another statement' => ['computer' => 'same_computer', 'same_as_device_reference_sha256' => str_repeat('a', 64)]] as $name => $change) {
    cbea_check(cbea_denied(fn() => $forge(['attribution_id' => bin2hex(random_bytes(16))] + $change + $exact)), 'the insert guard refuses ' . $name);
}
cbea_check(cbea_denied(fn() => $forge(['attribution_id' => bin2hex(random_bytes(16)), 'owner_request_id' => (int)$famRow304['id'],
    'owner_request_reference' => $famRow304['reference'], 'request_hash' => $famRow304['request_hash'], 'agent_id' => 304])),
    'a superseded owner request can never gain an attribution');
cbea_check(cbea_denied(fn() => $forge(['attribution_id' => bin2hex(random_bytes(16))])), 'one owner request has at most one attribution');
foreach (["UPDATE customer_benefit_employee_attributions SET beneficiary_subject = 't10u99'", 'DELETE FROM customer_benefit_employee_attributions'] as $statement) {
    cbea_check(cbea_denied(fn() => $other->exec($statement)), 'retained attribution facts cannot change: ' . $statement);
}
cbea_check($effects() === $before && $attribution($receiptA) === $rowA, 'the original attribution and its history are unchanged');

// 8. Stale, revoked, forged, foreign and wrong-scope selections, and changed actors or computers: zero writes.
$dRef = $pick(305, 35);
$members = $fake['members'];
$refusals = [
    'a revoked employee' => [fn() => $setFake(['members' => array_map(static fn(array $m): array => $m['id'] === 35 ? ['active' => false] + $m : $m, $members)]),
        $five(305, str_repeat('1', 32), $dRef), $scope, 'employee_selection_stale'],
    'a re-versioned employee' => [fn() => $setFake(['members' => array_map(static fn(array $m): array => $m['id'] === 35 ? ['version' => '999'] + $m : $m, $members)]),
        $five(305, str_repeat('1', 32), $dRef), $scope, 'employee_selection_stale'],
    'a forged reference' => [null, $five(305, str_repeat('1', 32), substr($dRef, 0, -1) . (substr($dRef, -1) === 'a' ? 'b' : 'a')), $scope, 'employee_selection_stale'],
    'a reference for another computer' => [null, $five(306, str_repeat('1', 32), $dRef), $scope, 'employee_selection_stale'],
    'a resolution for another customer' => [fn() => $setFake(['tamper' => ['customer_id' => $uuid(12)]]), $five(305, str_repeat('1', 32), $dRef), $scope,
        'employee_selection_unavailable'],
    'a beneficiary of another ID tenant' => [fn() => $setFake(['tamper' => ['member_subject' => 't11u35']]), $five(305, str_repeat('1', 32), $dRef), $scope,
        'employee_selection_unavailable'],
    'a role DTO' => [fn() => $setFake(['tamper' => ['role' => 'client_staff']]), $five(305, str_repeat('1', 32), $dRef), $scope, 'employee_selection_unavailable'],
    'a changed actor session' => [null, $five(305, str_repeat('1', 32), $dRef), ['session_version' => '8.3'] + $scope, 'employee_selection_refused'],
    'a staff requester' => [null, $five(305, str_repeat('1', 32), $dRef), ['role' => 'client_staff'] + $scope, 'owner_request_refused'],
    'another customer\'s computer' => [null, $five(308, str_repeat('1', 32), $dRef), $scope, 'device_unavailable'],
    'an archived computer' => [fn() => $p->exec('UPDATE agents SET is_archived = 1 WHERE id = 305'), $five(305, str_repeat('1', 32), $dRef), $scope, 'device_unavailable'],
];
$before = $effects();
foreach ($refusals as $name => [$arrange, $input, $actor, $reason]) {
    if ($arrange !== null) $arrange();
    cbea_check(cbea_refused(fn() => $request($input, $actor), $reason) && $effects() === $before, 'refused with zero writes: ' . $name);
    $setFake(['members' => $members, 'tamper' => []]);
    $p->exec('UPDATE agents SET is_archived = 0 WHERE id = 305');
}

// 9. Post-wait expiry with its positive control: an independent process holds the tenant row past the window.
$setFake(['issued_offset' => -27]);
$holder = $hold(5);
$t0 = microtime(true);
cbea_check(cbea_refused(fn() => $request($five(305, str_repeat('2', 32), $dRef)), 'employee_selection_stale') && microtime(true) - $t0 >= 3.5
    && $effects() === $before, 'a resolution that ended while the request waited on the held tenant row attributes nothing');
cbea_finish($holder);
$setFake(['issued_offset' => -12]);
$holder = $hold(5);
$t0 = microtime(true);
$receiptE = $request($five(305, str_repeat('3', 32), $dRef));
cbea_check($receiptE['state'] === 'recorded' && microtime(true) - $t0 >= 3.5 && $effects() === $plusOne($before),
    'the control: the same real wait inside a still-open resolution attributes exactly once');
cbea_finish($holder);
$setFake(['issued_offset' => 0]);

// 10. The current scope is rechecked after the wait: a computer moved to another customer meanwhile is refused.
$gRef = $pick(306, 41);
$before = $effects();
$holder = $hold(3, ['UPDATE agents SET client_id = 12 WHERE id = 306']);
cbea_check(cbea_refused(fn() => $request($five(306, str_repeat('4', 32), $gRef)), 'device_unavailable') && $effects() === $before,
    'a computer moved to another customer while the request waited is refused after the wait, with zero writes');
cbea_finish($holder);
$p->exec('UPDATE agents SET client_id = 10 WHERE id = 306');

// 11. The status readback waits for an in-flight first write: commit gives its receipt, rollback gives absence.
//     The wait is observed by identity: the status child's own connection against the writer's ($p) connection.
$writer = (int)$p->query('SELECT CONNECTION_ID()')->fetchColumn();
$hInput = $five(310, str_repeat('5', 32), $pick(310, 42));
$waiter = null; $observed = ['exact' => false];
$receiptH = $request($hInput, [], static function () use (&$waiter, &$observed, $runner, $scope, $hInput, $other, $schema, $writer): void {
    $waiter = cbea_spawn($runner, ['mode' => 'status', 'scope' => $scope, 'input' => $hInput]);
    $observed = cbea_waiting($other, $schema, $writer, $waiter);
});
cbea_check($observed['exact'], 'the status child alone waits on a tenant row lock granted to the in-flight writer before its commit: '
    . json_encode($observed, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR));
cbea_check($observed['exact'] && cbea_finish($waiter) === ['ok' => true, 'result' => $receiptH] && $receiptH['state'] === 'recorded',
    'a readback observed waiting on the in-flight first write returns exactly its receipt after the commit');
$iInput = $five(311, str_repeat('6', 32), $pick(311, 43));
$before = $effects();
$waiter = null; $observed = ['exact' => false];
// Bound here, not inside the arrow function below: an arrow function captures by value, so a closure created inside
// it would bind its own copies and never hand the child or the observation back to this scope.
$failAfterWrites = static function () use (&$waiter, &$observed, $runner, $scope, $iInput, $other, $schema, $writer): void {
    $waiter = cbea_spawn($runner, ['mode' => 'status', 'scope' => $scope, 'input' => $iInput]);
    $observed = cbea_waiting($other, $schema, $writer, $waiter);
    throw new RuntimeException('synthetic failure after every write');
};
cbea_check(cbea_denied(fn() => $request($iInput, [], $failAfterWrites)), 'the first write fails after all of its writes');
cbea_check($observed['exact'], 'the status child alone waits on a tenant row lock granted to the in-flight writer before its rollback: '
    . json_encode($observed, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR));
cbea_check($observed['exact'] && cbea_finish($waiter) === ['ok' => true, 'result' => ['reference' => null, 'computer' => 'new_computer', 'state' => 'absent']]
    && $effects() === $before, 'a readback observed waiting on it proves authoritative absence after the rollback; nothing was written');

// 12. Independent processes contend on one first write: one attribution and one receipt, or one winner and a conflict.
$jInput = $five(312, str_repeat('7', 32), $pick(312, 44));
$before = $effects();
$outcomes = array_map('cbea_finish', [cbea_spawn($runner, ['mode' => 'request', 'scope' => $scope, 'input' => $jInput]),
    cbea_spawn($runner, ['mode' => 'request', 'scope' => $scope, 'input' => $jInput])]);
cbea_check($outcomes[0]['ok'] && $outcomes[1]['ok'] && $outcomes[0]['result'] === $outcomes[1]['result'] && $effects() === $plusOne($before),
    'two processes submitting the same first request create ONE attribution and return the same receipt');
$before = $effects();
$contending = array_map('cbea_finish', [cbea_spawn($runner, ['mode' => 'request', 'scope' => $scope, 'input' => $five(314, str_repeat('8', 32), $pick(314, 45))]),
    cbea_spawn($runner, ['mode' => 'request', 'scope' => $scope, 'input' => $five(314, str_repeat('8', 32), $pick(314, 46))])]);
$won = array_values(array_filter($contending, static fn(array $o): bool => $o['ok']));
$lost = array_values(array_filter($contending, static fn(array $o): bool => !$o['ok']));
cbea_check(count($won) === 1 && count($lost) === 1 && $lost[0]['reason'] === 'owner_request_changed' && $effects() === $plusOne($before),
    'two processes naming different employees under one key: exactly one attribution, the other a conflict');

// 13. Same-computer recovery keeps the earlier beneficiary: another employee never relabels that unit.
$owner304 = (int)$p->query('SELECT id FROM customer_benefit_owner_requests WHERE agent_id = 304 AND superseded_at IS NULL')->fetchColumn();
$binding = str_repeat('4', 32);
$p->prepare("INSERT INTO customer_physical_bindings (binding_id,tenant_id,client_id,customer_id,binding_sha256,evidence_kind,owner_request_id,created_by_user_id,
    created_by_role,created_at) VALUES (?,1,10,?,?,'owner_declared_new_computer',?,1,'admin',UTC_TIMESTAMP())")
    ->execute([$binding, $uuid(10), mp_cbp_binding_sha256($binding), $owner304]);
$p->prepare("INSERT INTO customer_physical_binding_aliases (tenant_id,binding_id,agent_id,agent_uid_sha256,evidence_kind,owner_request_id,attested_by_user_id,
    attested_by_role,created_at) VALUES (1,?,304,?,'owner_declared_new_computer',?,1,'admin',UTC_TIMESTAMP())")
    ->execute([$binding, hash('sha256', $uuid(304)), $owner304]);
$alias = (int)$p->lastInsertId();
// What the reviewed staff INSTALL records for that employee's computer (its own suites prove that path).
$p->prepare("INSERT INTO customer_benefit_protection_intents (intent_id,tenant_id,tenant_key,client_id,customer_id,identity_tenant,member_subject,
    allocation_request_key,request_sha256,physical_binding_id,physical_binding_revision,device_identity_sha256,agent_id,requested_by,requester_role,company_ref,
    mapping_revision,package_ref,package_facts_hash,package_facts,review_expires_at,confirmation_receipt_ref,correlation_id,owner_request_id,disposition,
    gateway_outcome,intent_revision,created_at,updated_at)
    VALUES (?,1,'8west',10,?,'alpha','t10u34',?,?,?,?,?,304,1,'admin',?,1,?,?,'{}',UTC_TIMESTAMP(),?,'corr-1',?,'recorded','pending',1,UTC_TIMESTAMP(),UTC_TIMESTAMP())")
    ->execute([str_repeat('5', 32), $uuid(10), str_repeat('6', 32), str_repeat('7', 64), $binding, $alias, mp_cbp_binding_sha256($binding),
        'cmp_' . str_repeat('a', 32), 'pkg_' . str_repeat('b', 32), str_repeat('c', 64), 'bdc-' . str_repeat('d', 32), $owner304]);
$p->exec('UPDATE agents SET is_archived = 1 WHERE id = 304');
$before = $effects();
cbea_check(cbea_refused(fn() => $request($five(311, str_repeat('9', 32), $pick(311, 35), 304)), 'beneficiary_changed') && $effects() === $before,
    'a same-computer statement naming another employee for an earlier employee\'s unit is refused with zero writes');
$receiptSame = $request($five(311, str_repeat('9', 32), $pick(311, 34), 304));
$rowSame = $attribution($receiptSame);
cbea_check($receiptSame === ['reference' => $receiptSame['reference'], 'computer' => 'same_computer', 'state' => 'recorded']
    && $rowSame['beneficiary_subject'] === 't10u34' && $rowSame['same_as_device_reference_sha256'] === hash('sha256', $ref(304))
    && $p->query('SELECT same_as_binding_id FROM customer_benefit_owner_requests WHERE reference = ' . $p->quote($receiptSame['reference']))->fetchColumn() === $binding
    && $effects() === $plusOne($before), 'the control: the same employee states the same computer once, bound to that binding');

// 14. A LATE wait after the initial locks (A149): an independent process holds only this computer's existing
//     current owner request, never the tenant row, so the new key passes its initial locks and its first clock
//     check, then blocks on the supersede UPDATE. The final clock before the commit decides.
$lRef = $pick(305, 36);
$current = (int)$p->query('SELECT id FROM customer_benefit_owner_requests WHERE agent_id = 305 AND superseded_at IS NULL')->fetchColumn();
cbea_check($current > 0 && $status($five(305, str_repeat('3', 32), $dRef)) === $receiptE, 'the computer\'s existing current owner request is the earlier receipt');
$onlyLater = static function () use ($other, $current): bool {
    $other->beginTransaction();
    try {
        return (int)$other->query('SELECT id FROM tenants WHERE id = 1 FOR UPDATE NOWAIT')->fetchColumn() === 1
            && cbea_denied(fn() => $other->query('SELECT id FROM customer_benefit_owner_requests WHERE id = ' . $current . ' FOR UPDATE NOWAIT')->fetchAll());
    } finally {
        $other->rollBack();
    }
};
$reads = [];
$recording = static function () use (&$reads): int { $reads[] = microtime(true); return time(); };
// The last clock read is the final pre-commit check; the one before it is the initial post-lock check.
$lateReads = static function (float $t0) use (&$reads): bool {
    $n = count($reads);
    return $n >= 2 && $reads[$n - 2] - $t0 < 2.0 && $reads[$n - 1] - $t0 >= 3.5;
};
$setFake(['issued_offset' => -27]);
$before = $effects();
$holder = $hold(5, [], $current);
cbea_check($onlyLater(), 'the holder has the owner-request row while the tenant row stays free');
$reads = [];
$t0 = microtime(true);
cbea_check(cbea_refused(fn() => mp_cbea_request($p, $cfg, $scope, $five(305, str_repeat('e', 32), $lRef), time(), $transport, $recording), 'employee_selection_stale')
    && microtime(true) - $t0 >= 3.5 && $lateReads($t0) && $effects() === $before,
    'a 3-second resolution that passed the initial locks but expired while the supersede UPDATE waited: 409 with zero new effects');
cbea_finish($holder);
cbea_check($status($five(305, str_repeat('3', 32), $dRef)) === $receiptE
    && $status($five(305, str_repeat('e', 32), $lRef)) === ['reference' => null, 'computer' => 'new_computer', 'state' => 'absent']
    && (int)$p->query('SELECT COUNT(*) FROM customer_benefit_owner_requests WHERE agent_id = 305 AND superseded_at IS NULL')->fetchColumn() === 1,
    'the rollback kept the original current and unsuperseded, and left no request, attribution or audit row under the key');
$setFake(['issued_offset' => -12]);
$before = $effects();
$holder = $hold(5, [], $current);
cbea_check($onlyLater(), 'the control: the same later-row hold with the tenant row free');
$reads = [];
$t0 = microtime(true);
$receiptL = mp_cbea_request($p, $cfg, $scope, $five(305, str_repeat('0', 32), $lRef), time(), $transport, $recording);
cbea_check($receiptL['state'] === 'recorded' && microtime(true) - $t0 >= 3.5 && $lateReads($t0) && $effects() === $plusOne($before),
    'the control: the same late wait inside a still-open resolution attributes exactly once');
cbea_finish($holder);
cbea_check($status($five(305, str_repeat('3', 32), $dRef)) === ['reference' => $receiptE['reference'], 'computer' => 'new_computer', 'state' => 'superseded']
    && $status($five(305, str_repeat('0', 32), $lRef)) === $receiptL && $attribution($receiptL)['beneficiary_subject'] === 't10u36',
    'the control superseded the held original once; both stay readable, the original as superseded history');
$setFake(['issued_offset' => 0]);

// 15. SBE -> Family (A151): the existing Family same-computer request never relabels a unit recorded for an
//     SBE-attributed employee to another person. Earlier history, the same person and household bindings are unchanged.
$sameFamily = static fn(array $actor, int $agentId, string $key, int $sameAs): array => mp_cbp_owner_request($p, $cfg, $actor,
    ['device_reference' => $ref($agentId), 'request_key' => $key, 'computer' => 'same_computer', 'same_as_device_reference' => $ref($sameAs)], time());
// What the owner-declared binding and the reviewed staff INSTALL record (as in section 13; their own suites prove those paths).
$bind = static function (int $agentId, string $binding) use ($p, $uuid): array {
    $request = (int)$p->query('SELECT id FROM customer_benefit_owner_requests WHERE agent_id = ' . $agentId . ' AND superseded_at IS NULL')->fetchColumn();
    $p->prepare("INSERT INTO customer_physical_bindings (binding_id,tenant_id,client_id,customer_id,binding_sha256,evidence_kind,owner_request_id,created_by_user_id,
        created_by_role,created_at) VALUES (?,1,10,?,?,'owner_declared_new_computer',?,1,'admin',UTC_TIMESTAMP())")
        ->execute([$binding, $uuid(10), mp_cbp_binding_sha256($binding), $request]);
    $p->prepare("INSERT INTO customer_physical_binding_aliases (tenant_id,binding_id,agent_id,agent_uid_sha256,evidence_kind,owner_request_id,attested_by_user_id,
        attested_by_role,created_at) VALUES (1,?,?,?,'owner_declared_new_computer',?,1,'admin',UTC_TIMESTAMP())")
        ->execute([$binding, $agentId, hash('sha256', $uuid($agentId)), $request]);
    return [(int)$p->lastInsertId(), $request];
};
$install = static function (int $agentId, string $binding, array $bound, string $member, string $n) use ($p, $uuid): void {
    $p->prepare("INSERT INTO customer_benefit_protection_intents (intent_id,tenant_id,tenant_key,client_id,customer_id,identity_tenant,member_subject,
        allocation_request_key,request_sha256,physical_binding_id,physical_binding_revision,device_identity_sha256,agent_id,requested_by,requester_role,company_ref,
        mapping_revision,package_ref,package_facts_hash,package_facts,review_expires_at,confirmation_receipt_ref,correlation_id,owner_request_id,disposition,
        gateway_outcome,intent_revision,created_at,updated_at)
        VALUES (?,1,'8west',10,?,'alpha',?,?,?,?,?,?,?,1,'admin',?,1,?,?,'{}',UTC_TIMESTAMP(),?,'corr-1',?,'recorded','pending',1,UTC_TIMESTAMP(),UTC_TIMESTAMP())")
        ->execute([str_repeat($n, 31) . '1', $uuid(10), $member, str_repeat($n, 31) . '2', str_repeat('7', 64), $binding, $bound[0],
            mp_cbp_binding_sha256($binding), $agentId, 'cmp_' . str_repeat('a', 32), 'pkg_' . str_repeat('b', 32), str_repeat('c', 64),
            'bdc-' . str_repeat($n, 31) . '3', $bound[1]]);
};
// [the attribution effects, every computer's current owner request]; the Family request audits even an exact replay.
$familyEffects = static fn(): array => [$effects(),
    $p->query('SELECT agent_id, reference FROM customer_benefit_owner_requests WHERE superseded_at IS NULL ORDER BY agent_id')->fetchAll(PDO::FETCH_KEY_PAIR)];
$familyAudit = static fn(): int => (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action = 'customer_portal_protection_requested'")->fetchColumn();
$sameAsOf = static fn(array $receipt): mixed => $p->query('SELECT same_as_binding_id FROM customer_benefit_owner_requests WHERE reference = '
    . $p->quote($receipt['reference']))->fetchColumn();
// Computer 312's current request attributes employee 44 (section 12). Its binding exists before any intent does.
$employeeBinding = str_repeat('9', 32);
$employeeBound = $bind(312, $employeeBinding);
cbea_check((int)$p->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions WHERE owner_request_id = ' . $employeeBound[1])->fetchColumn() === 1,
    'the binding\'s owner request carries an SBE employee attribution');
$early = $sameFamily($scope, 303, str_repeat('b', 32), 312);
cbea_check($early['computer'] === 'same_computer' && $early['state'] === 'recorded' && $sameAsOf($early) === $employeeBinding,
    'a Family same-computer request recorded before any intent exists on that binding');
$install(312, $employeeBinding, $employeeBound, 't10u44', 'a');
$before = $familyEffects();
cbea_check($sameFamily($scope, 303, str_repeat('b', 32), 312) === $early && $familyEffects() === $before,
    'the earlier Family request still replays exactly after the employee intent exists: original history is unchanged');
$audit = $familyAudit();
foreach (['the owner, on the new binding' => [$scope, str_repeat('c', 32), 312], 'an administrator, on the new binding' => [$admin, str_repeat('c', 32), 312],
    'the owner, on section 13\'s employee binding' => [$scope, str_repeat('d', 32), 304]] as $name => [$actor, $key, $sameAs]) {
    cbea_check(cbea_refused(fn() => $sameFamily($actor, 303, $key, $sameAs), 'beneficiary_changed') && $familyEffects() === $before && $familyAudit() === $audit,
        'a Family same-computer request for another person onto an SBE employee\'s unit is 409 with zero writes or supersession: ' . $name);
}
$employee44 = ['subject' => 't10u44', 'session_version' => '144.3', 'role' => 'client_admin'] + $scope;
$same = $sameFamily($employee44, 303, str_repeat('c', 32), 312);
cbea_check($same === ['reference' => $same['reference'], 'computer' => 'same_computer', 'state' => 'recorded'] && $sameAsOf($same) === $employeeBinding
    && $effects() === [$before[0][0] + 1, $before[0][1], $before[0][2], $before[0][3]]
    && $sameFamily($scope, 303, str_repeat('b', 32), 312) === ['reference' => $early['reference'], 'computer' => 'same_computer', 'state' => 'superseded']
    && $sameFamily($employee44, 303, str_repeat('c', 32), 312) === $same,
    'the control: the employee beneficiary itself states the same computer once; no attribution, and both requests replay');
// Pure Family: a household binding whose intent names the owner; the administrator's same-computer statement is unchanged.
$householdBinding = str_repeat('8', 32);
$fam306 = $family(306, str_repeat('1', 32));
$householdBound = $bind(306, $householdBinding);
$install(306, $householdBinding, $householdBound, 't10u12', 'b');
$before = $effects();
$household = $sameFamily($admin, 310, str_repeat('2', 32), 306);
cbea_check($fam306['state'] === 'recorded' && $household['computer'] === 'same_computer' && $household['state'] === 'recorded'
    && $sameAsOf($household) === $householdBinding && $effects() === [$before[0] + 1, $before[1], $before[2], $before[3]]
    && (int)$p->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions WHERE owner_request_id = ' . $householdBound[1])->fetchColumn() === 0,
    'pure Family: another member\'s same-computer request onto a household unit without an employee attribution is recorded as before');

// 16. The staff INSTALL rechecks the RESOLVED binding (A159): a Family same-computer request recorded BEFORE an SBE
//     employee's intent existed on that binding never installs that unit for another person. The same beneficiary and
//     household bindings still install, through the actual seams.
require_once $root . '/lib/bitdefender_deploy_store.php';
// Fixture-only shapes: one active staff technician, and only the columns the commercial-order predicate reads.
$p->exec('CREATE TABLE users (id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,role VARCHAR(16),is_active INT) ENGINE=InnoDB');
$p->exec('CREATE TABLE customer_security_orders (id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,tenant_id INT UNSIGNED,agent_id INT UNSIGNED,
    device_identity_sha256 CHAR(64),superseded_by_id BIGINT UNSIGNED NULL,state VARCHAR(16)) ENGINE=InnoDB');
$p->exec("INSERT INTO users VALUES (9,1,'tech',1)");
foreach ([315, 316, 317, 318, 319] as $id) $agentInsert->execute([$id, 1, 10, $uuid($id), 'Synthetic computer ' . $id, 'Windows 11']);
$GLOBALS['CONFIG']['customer_protection'] = ['enabled' => true, 'bridge_key' => str_repeat('ab', 32),
    'gateway' => ['origin' => 'https://gateway.example.invalid', 'key_id' => 'milepost-customer-allocations', 'secret' => str_repeat('k', 40)]];
$benefitCustomer = ['binding' => ['tenant' => '8west', 'customer_id' => $uuid(10), 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1],
    'client_id' => 10];
$package = ['package_ref' => 'pkg_' . str_repeat('b', 32), 'name' => '8 West protection', 'facts_hash' => str_repeat('c', 64)];
// The Gateway allocation route: every signed POST is counted and answered 202 (an observation; nothing starts here).
$posts = [];
$gateway = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$posts): array {
    $posts[] = json_decode($body, true);
    return ['status' => 202, 'error' => '', 'body' => json_encode(['allocation_request_key' => end($posts)['allocation_request_key'], 'retry_same_key' => true])];
};
$review = static fn(): array => ['expires' => time() + 900, 'idempotency_key' => 'bdc-' . bin2hex(random_bytes(16)), 'correlation_id' => mp_security_gateway_intent_id('corr')];
$agentRow = static fn(int $id): array => $p->query('SELECT * FROM agents WHERE id = ' . $id)->fetch();
$noRevocation = static function (array $principal): void {};
// These refusals stop before the catalogue read. Exercise the public install handler and its real audit writer.
$deployConfig = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'fixture-reader', 'hmac_secret' => str_repeat('r', 32), 'deploy_enabled' => true,
    'deploy_key_id' => 'fixture-deployer', 'deploy_hmac_secret' => str_repeat('d', 32)];
$newAudit = $p->prepare('SELECT tenant_id, user_id, agent_id, action, detail FROM audit_log WHERE id > ? ORDER BY id');
foreach ([
    [" \tINSTALL BITDEFENDER\r\n", 'unrecognized package ' . str_repeat('x', 43), 'package_ref_invalid', 'Choose an installation package.'],
    ['install bitdefender', $package['package_ref'], 'confirmation_mismatch', 'The installation was not confirmed. Open the page again and press the confirm button.'],
    [null, $package['package_ref'], 'confirmation_mismatch', 'The installation was not confirmed. Open the page again and press the confirm button.'],
] as [$confirm, $postedRef, $reason, $expectedMessage]) {
    $lastAudit = (int)$p->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
    $answer = tenant_scope(1, static fn(): array => bd_deploy_handle_request($p, $agentRow(316), ['id' => 9, 'role' => 'tech'],
        ['confirm' => $confirm, 'package_ref' => $postedRef], $deployConfig));
    $newAudit->execute([$lastAudit]);
    $rows = $newAudit->fetchAll();
    cbea_check($answer === ['err', $expectedMessage] && count($rows) === 1
        && (int)$rows[0]['tenant_id'] === 1 && (int)$rows[0]['user_id'] === 9 && (int)$rows[0]['agent_id'] === 316
        && $rows[0]['action'] === 'bitdefender_deploy_refused' && $rows[0]['detail'] === 'reason=' . $reason,
        "the install handler returns the $reason message and writes one tenant-owned, code-only refusal");
}
// The benefit branch of the staff INSTALL (bd_deploy_handle_request) in the bound tenant: context, intent, then one Gateway call.
$staffInstall = static fn(int $agentId, array $reviewed): array => tenant_scope(1, static fn(): array => mp_cbp_handle_request($p,
    mp_cbp_context($p, $agentRow($agentId), $benefitCustomer, $noRevocation), $agentRow($agentId), ['id' => 9], $benefitCustomer, $package, $reviewed, $gateway));
$intentOf = static fn(?string $id): mixed => $p->query('SELECT * FROM customer_benefit_protection_intents WHERE intent_id = ' . $p->quote((string)$id))->fetch();
// [the attribution effects, every alias with its supersession, every computer's current request, then the binding,
//  observation, intent-event, deployment and audit counts]
$installEffects = static fn(): array => [$effects(),
    $p->query('SELECT id, superseded_at FROM customer_physical_binding_aliases ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR),
    $p->query('SELECT agent_id, reference FROM customer_benefit_owner_requests WHERE superseded_at IS NULL ORDER BY agent_id')->fetchAll(PDO::FETCH_KEY_PAIR),
    array_map(static fn(string $table): int => (int)$p->query('SELECT COUNT(*) FROM ' . $table)->fetchColumn(), ['customer_physical_bindings',
        'customer_physical_observations', 'customer_benefit_protection_events', 'bitdefender_deployments', 'audit_log'])];
// Computer 315's current request attributes employee 48, and its binding exists with no intent yet.
$receipt48 = $request($five(315, str_repeat('a1', 16), $pick(315, 48)));
$sbeBinding = str_repeat('3', 32);
$sbeBound = $bind(315, $sbeBinding);
cbea_check($receipt48['state'] === 'recorded' && $attribution($receipt48)['beneficiary_subject'] === 't10u48'
    && (int)$attribution($receipt48)['owner_request_id'] === $sbeBound[1], 'computer 315\'s current request attributes employee 48; its binding has no intent yet');
// The historical Family request: the owner states 316 is the same computer as 315 BEFORE any intent exists there.
$historic = $sameFamily($scope, 316, str_repeat('a2', 16), 315);
cbea_check($historic['computer'] === 'same_computer' && $historic['state'] === 'recorded' && $sameAsOf($historic) === $sbeBinding,
    'a Family same-computer request recorded before any SBE intent exists on that binding');
// The LATER SBE intent, through the actual INSTALL of the employee's own computer (it keeps its existing alias).
[, , $intent48] = $staffInstall(315, $review());
cbea_check($intent48 !== null && $intentOf($intent48)['member_subject'] === 't10u48' && $intentOf($intent48)['physical_binding_id'] === $sbeBinding
    && count($posts) === 1 && $posts[0]['member_subject'] === 't10u48', 'the later SBE intent: the reviewed INSTALL of 315 names employee 48, one Gateway POST');
// The employee's earlier enrollment stops speaking for the computer, so only the beneficiary recheck can refuse the old statement.
$p->exec('UPDATE agents SET is_archived = 1 WHERE id = 315');
$before = $installEffects();
$sent = count($posts);
[$level, $message, $refused] = $staffInstall(316, $review());
cbea_check($level === 'err' && $refused === null && $message === mp_cbp_reason_text('beneficiary_changed') && $installEffects() === $before
    && count($posts) === $sent, 'staff INSTALL on the old Family request is refused beneficiary_changed: alias, current, supersession, observation, '
    . 'intent, event, job and audit unchanged, and no Gateway POST');
cbea_check($sameFamily($scope, 316, str_repeat('a2', 16), 315) === $historic && array_slice($installEffects(), 0, 3) === array_slice($before, 0, 3),
    'the old Family request itself still replays exactly as history');
// The same beneficiary: employee 48's own same-computer statement for 317 installs on that binding.
$employee48 = ['subject' => 't10u48', 'session_version' => '148.3', 'role' => 'client_admin'] + $scope;
$own = $sameFamily($employee48, 317, str_repeat('a3', 16), 315);
$ownReview = $review();
[, , $intent317] = $staffInstall(317, $ownReview);
cbea_check($own['state'] === 'recorded' && $intent317 !== null && $intentOf($intent317)['member_subject'] === 't10u48'
    && $intentOf($intent317)['physical_binding_id'] === $sbeBinding && count($posts) === $sent + 1 && end($posts)['member_subject'] === 't10u48'
    && (int)$p->query('SELECT agent_id FROM customer_physical_binding_aliases WHERE binding_id = ' . $p->quote($sbeBinding) . ' AND superseded_at IS NULL')->fetchColumn() === 317,
    'the control: the same beneficiary\'s same-computer request installs on the employee\'s binding, one Gateway POST');
$intents = (int)$p->query('SELECT COUNT(*) FROM customer_benefit_protection_intents')->fetchColumn();
$again = tenant_scope(1, static fn(): array => mp_cbp_record_intent($p, mp_cbp_context($p, $agentRow(317), $benefitCustomer, $noRevocation), $agentRow(317),
    ['id' => 9], $benefitCustomer, $package, $ownReview, time()));
cbea_check($again['intent_id'] === $intent317 && (int)$p->query('SELECT COUNT(*) FROM customer_benefit_protection_intents')->fetchColumn() === $intents
    && count($posts) === $sent + 1, 'the same review reads back its existing intent: no second intent and no Gateway call');
// Pure Family: a household binding whose only intent names the owner; the administrator's same-computer request installs.
$fam318 = $family(318, str_repeat('a4', 16));
$householdUnit = str_repeat('2', 32);
$householdUnitBound = $bind(318, $householdUnit);
[, , $intent318] = $staffInstall(318, $review());
$p->exec('UPDATE agents SET is_archived = 1 WHERE id = 318');
$shared = $sameFamily($admin, 319, str_repeat('a5', 16), 318);
$sent = count($posts);
[, , $intent319] = $staffInstall(319, $review());
cbea_check($fam318['state'] === 'recorded' && $intent318 !== null && $intentOf($intent318)['member_subject'] === 't10u12' && $shared['state'] === 'recorded'
    && $intent319 !== null && $intentOf($intent319)['member_subject'] === 't10u13' && $intentOf($intent319)['physical_binding_id'] === $householdUnit
    && count($posts) === $sent + 1
    && (int)$p->query('SELECT COUNT(*) FROM customer_benefit_employee_attributions WHERE owner_request_id = ' . $householdUnitBound[1])->fetchColumn() === 0,
    'pure Family: another household member\'s same-computer request installs on a binding with only a Family intent, as before');

// Staff notice: once per NEW employee request, after its commit; never for a replay; a throwing notice never fails it.
$agentInsert->execute([330, 1, 10, $uuid(330), 'Synthetic computer 330', 'Windows 11']);
$agentInsert->execute([331, 1, 10, $uuid(331), 'Synthetic computer 331', 'Windows 11']);
$notices = [];
$notify = static function (PDO $pdo, int $tenant, string $reference, string $kind) use (&$notices): void {
    $notices[] = [$tenant, $reference, $kind, $pdo->inTransaction()];
};
$noticeInput = $five(330, str_repeat('d1', 16), $pick(330, 40));
$noticed = mp_cbea_request($p, $cfg, $scope, $noticeInput, time(), $transport, null, null, $notify);
cbea_check($noticed['state'] === 'recorded' && $notices === [[1, $noticed['reference'], 'employee', false]],
    'a new employee request notifies staff once, after its commit');
cbea_check(mp_cbea_request($p, $cfg, $scope, $noticeInput, time(), $transport, null, null, $notify) === $noticed && count($notices) === 1,
    'a replayed employee request does not notify again');
$throwing = static function (): void { throw new RuntimeException('synthetic mail outage'); };
$after = mp_cbea_request($p, $cfg, $scope, $five(331, str_repeat('d2', 16), $pick(331, 41)), time(), $transport, null, null, $throwing);
cbea_check($after['state'] === 'recorded' && $attribution($after) !== false, 'a notice that throws never fails or undoes the committed employee request');

echo "PASS customer benefit employee attribution MySQL: $checks checks\n";
