<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

// Load the real libraries with a fixture bootstrap so the checkout config is never loaded.
$fixture = sys_get_temp_dir() . '/mp-frontera-access-' . bin2hex(random_bytes(8));
if (!mkdir($fixture, 0700)) {
    throw new RuntimeException('Could not create the fixture directory');
}
$libraries = ['frontera_access.php', 'tenancy.php', 'capabilities.php', 'frontera_bridge.php'];
register_shutdown_function(static function () use ($fixture, $libraries): void {
    foreach (array_merge($libraries, ['bootstrap.php']) as $file) {
        if (is_file($fixture . '/' . $file)) unlink($fixture . '/' . $file);
    }
    rmdir($fixture);
});
foreach ($libraries as $file) {
    if (!copy(__DIR__ . '/../lib/' . $file, $fixture . '/' . $file)) {
        throw new RuntimeException('Could not copy the fixture libraries');
    }
}
if (file_put_contents($fixture . '/bootstrap.php', <<<'PHP'
<?php
function cfg(string $key, mixed $default = null): mixed { return $default; }
PHP
) === false) {
    throw new RuntimeException('Could not write the fixture bootstrap');
}
require $fixture . '/frontera_access.php';
require $fixture . '/frontera_bridge.php';

$pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$pdo->exec(<<<'SQL'
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, status TEXT);
    CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER);
    CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER, role TEXT, is_active INTEGER, removed_at TEXT,
        email TEXT DEFAULT 'staff@example.invalid');
    CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER,
        is_archived INTEGER DEFAULT 0, isolated INTEGER DEFAULT 0, os_name TEXT DEFAULT 'Microsoft Windows 11 Pro',
        agent_uid TEXT, auth_token_hash TEXT, enrolled_at TEXT DEFAULT '2025-06-30 08:00:00',
        hostname TEXT DEFAULT 'fixture-computer', public_ip TEXT DEFAULT '192.0.2.1');
    INSERT INTO tenants VALUES (7, 'active'), (8, 'active');
    INSERT INTO clients VALUES (21, 7), (22, 7), (31, 8), (91, 9);
    INSERT INTO users (id, tenant_id, role, is_active, removed_at) VALUES
        (11, 7, 'admin', 1, NULL), (12, 7, 'tech', 1, NULL), (13, 7, 'wfh', 1, NULL),
        (14, 8, 'admin', 1, NULL), (15, 7, 'tech', 0, NULL), (16, 7, 'admin', 1, '2025-06-30 00:00:00'),
        (17, 9, 'admin', 1, NULL), (18, 7, 'ADMIN', 1, NULL);
    SQL);

$agentUid = static fn (int $id): string => sprintf('01234567-89ab-4cde-8fab-%012d', $id);
$agentHash = static fn (int $id): string => hash('sha256', 'fixture-agent-' . $id);
$agent = $pdo->prepare('INSERT INTO agents (id, tenant_id, client_id, agent_uid, auth_token_hash) VALUES (?, ?, ?, ?, ?)');
// Include inconsistent ownership rows that can only be refused if both sides of each join are scoped.
foreach ([[41, 7, 21], [42, 8, 31], [43, 7, 31], [44, 8, 21], [45, 7, 22], [46, 7, 89], [47, 9, 91]]
    as [$id, $tenant, $client]) {
    $agent->execute([$id, $tenant, $client, $agentUid($id), $agentHash($id)]);
}

$checks = 0;
$check = static function (mixed $actual, mixed $expected, string $label) use (&$checks): void {
    if ($actual !== $expected) {
        throw new RuntimeException($label);
    }
    $checks++;
};
$read = static function (mixed $userId = 11, mixed $tenantId = 7, mixed $clientId = 21, mixed $agentId = 41) use ($pdo): ?array {
    try {
        $row = mp_frontera_staff_enrollment($pdo, $userId, $tenantId, $agentId, $clientId);
    } catch (TypeError) {
        if (is_int($userId) && is_int($tenantId) && is_int($agentId) && is_int($clientId)) throw new RuntimeException('Unexpected enrollment type error');
        return null;
    }
    return $row === null ? null : ['tenant_id' => $tenantId, 'client_id' => $clientId, 'agent_id' => $agentId,
        'user_id' => $userId, 'role' => $row['staff_role']];
};
$admin = ['tenant_id' => 7, 'client_id' => 21, 'agent_id' => 41, 'user_id' => 11, 'role' => 'admin'];
$check($read(), null, 'An explicit tenant selector cannot substitute for authenticated scope');

tenant_scope(7, static function () use ($pdo, $read, $check, $admin, $agentUid, $agentHash): void {
    $check($read(), $admin, 'Admin result contains only the exact typed IDs and role');
    $check($read(userId: 12), array_replace($admin, ['user_id' => 12, 'role' => 'tech']), 'Active technician');
    foreach ([
        'Work-from-home role' => [13, 7, 21, 41],
        'Foreign actor' => [14, 7, 21, 41],
        'Inactive actor' => [15, 7, 21, 41],
        'Removed actor with an inconsistent active flag' => [16, 7, 21, 41],
        'Malformed role' => [18, 7, 21, 41],
        'Missing user' => [19, 7, 21, 41],
        'Foreign scope with matching foreign rows' => [14, 8, 31, 42],
        'Other customer in the same tenant' => [11, 7, 22, 41],
        'Other computer in the same tenant with a different customer' => [11, 7, 21, 45],
        'Foreign customer on a local computer row' => [11, 7, 31, 43],
        'Foreign computer with a local customer ID' => [11, 7, 21, 44],
        'Missing customer row' => [11, 7, 89, 46],
        'Missing computer row' => [11, 7, 21, 49],
        'String actor selector' => ['11', 7, 21, 41],
        'Float tenant selector' => [11, 7.0, 21, 41],
        'Nonpositive customer selector' => [11, 7, 0, 41],
        'Malformed computer selector' => [11, 7, 21, '41bad'],
    ] as $label => $ids) {
        $check($read(...$ids), null, $label);
    }

    foreach ([
        'is_archived' => [0, [1, null]],
        'isolated' => [0, [1, null]],
        'os_name' => ['Microsoft Windows 11 Pro', ['Ubuntu', 'macOS', 'Windows Subsystem for Linux', '', null]],
        'agent_uid' => [$agentUid(41), [null, '', str_repeat('-', 36), '00000000-0000-0000-0000-000000000000']],
        'auth_token_hash' => [$agentHash(41), [null, '', str_repeat('x', 64), str_repeat('0', 64)]],
        'enrolled_at' => ['2025-06-30 08:00:00', [null, '', '0000-00-00 00:00:00', '2025-02-30 00:00:00', '2999-01-01 00:00:00']],
    ] as $column => [$valid, $invalidValues]) {
        $update = $pdo->prepare("UPDATE agents SET $column = ? WHERE id = 41");
        foreach ($invalidValues as $index => $invalid) {
            $update->execute([$invalid]);
            $check($read(), null, "Invalid $column fixture $index");
        }
        $update->execute([$valid]);
        $check($read(), $admin, "Restored $column checked on the next read");
    }

    $pdo->beginTransaction();
    try {
        $check($read(), null, 'A caller transaction cannot supply a stale read view');
        $check($pdo->inTransaction(), true, 'The reader leaves ownership of the transaction to its caller');
    } finally {
        $pdo->rollBack();
    }
    $check($read(), $admin, 'A fresh read works after the caller finishes the transaction');

    $pdo->exec("UPDATE users SET role = 'wfh' WHERE id = 11");
    $check($read(), null, 'Role revocation applies without changing the user ID');
    $pdo->exec("UPDATE users SET role = 'tech' WHERE id = 11");
    $check($read(), array_replace($admin, ['role' => 'tech']), 'Current role replaces the previously read role');
    $pdo->exec('UPDATE users SET tenant_id = 8 WHERE id = 11');
    $check($read(), null, 'An unchanged request scope cannot outlive staff reassignment');
    $pdo->exec('UPDATE users SET tenant_id = 7 WHERE id = 11');

    $pdo->exec('UPDATE agents SET client_id = 22 WHERE id = 41');
    $check($read(), null, 'Reassignment invalidates the previous customer selection');
    $check($read(clientId: 22), array_replace($admin, ['client_id' => 22, 'role' => 'tech']), 'New customer selection matches');
    $pdo->exec('UPDATE agents SET client_id = NULL WHERE id = 41');
    $check($read(clientId: 22), null, 'Unassigned computer is ineligible');
    $pdo->exec('UPDATE agents SET client_id = 21 WHERE id = 41');

    $pdo->exec("UPDATE tenants SET status = 'suspended' WHERE id = 7");
    $check($read(), null, 'Suspended tenant with a stale bound scope');
    $pdo->exec("UPDATE tenants SET status = 'closed' WHERE id = 7");
    $check($read(), null, 'Closed tenant with a stale bound scope');
    $pdo->exec("UPDATE tenants SET status = 'active' WHERE id = 7");
    $check($read(), array_replace($admin, ['role' => 'tech']), 'Restored tenant is checked against current rows');
    $pdo->exec('DELETE FROM users WHERE id = 11');
    $check($read(), null, 'Hard-deleted staff row');
});

tenant_scope(8, static function () use ($read, $check): void {
    $check($read(14, 8, 31, 42), ['tenant_id' => 8, 'client_id' => 31, 'agent_id' => 42, 'user_id' => 14, 'role' => 'admin'],
        'Second tenant can read its own eligible computer');
    $check($read(14, 8, 21, 44), null, 'Second tenant cannot read a mismatched customer on its computer');
});
tenant_scope(9, static function () use ($read, $check): void {
    $check($read(17, 9, 91, 47), null, 'A missing tenant row cannot authorize matching staff and computer rows');
});
$check($read(userId: 12), null, 'Scope clears between requests');

echo "Frontera eligibility: $checks checks passed\n";

$eligibilityChecks = $checks;
$device = [
    'tenant_id' => 7, 'client_id' => 21, 'agent_id' => 41, 'generation' => 1152921504606846976,
    'public_key' => '04' . str_repeat('12', 32) . str_repeat('34', 32),
];
$sessionBytes = str_repeat("\x12", 16);
$session = rtrim(strtr(base64_encode($sessionBytes), '+/', '-_'), '=');
$nonce = str_repeat("\xab", 32);
$transcript = static function (int $operation, string $boundSession, string $nonce) use ($device): string {
    return bin2hex("frontera-managed-device-proof-v1\0" . chr($operation)
        . pack('J5', 11, 7, 21, 41, 1152921504606846976)
        . hash('sha256', hex2bin($device['public_key']), true) . $boundSession . $nonce);
};
$launch = $transcript(1, str_repeat("\0", 16), $nonce);
$renewal = $transcript(2, $sessionBytes, $nonce);
$check(mp_frontera_device_challenge($launch, 11, $device), true, 'Launch keeps its zero-session transcript');
$check(mp_frontera_device_challenge($renewal, 11, $device, $session), true, 'Renewal binds the active session transcript');
$check(mp_frontera_device_challenge($renewal, 11, $device), false, 'Renewal transcript cannot authorize launch');
$check(mp_frontera_device_challenge($launch, 11, $device, $session), false, 'Launch transcript cannot authorize renewal');
$check(mp_frontera_device_challenge($renewal, 12, $device, $session), false, 'Renewal checks the exact requesting staff member');
foreach (['tenant_id', 'client_id', 'agent_id', 'generation'] as $field) {
    $changed = array_replace($device, [$field => $device[$field] + 1]);
    $check(mp_frontera_device_challenge($renewal, 11, $changed, $session), false, "Renewal checks $field");
}
$changedKey = array_replace($device, ['public_key' => '04' . str_repeat('56', 64)]);
$check(mp_frontera_device_challenge($renewal, 11, $changedKey, $session), false, 'Renewal checks the enrolled key binding');
$check(mp_frontera_device_challenge($renewal, 11, $device, str_repeat('A', 22)), false, 'Renewal rejects a zero session');
$check(mp_frontera_device_challenge($renewal, 11, $device, substr($session, 0, -1) . 'h'), false, 'Renewal rejects noncanonical session tail bits');
$check(mp_frontera_device_challenge($renewal, 11, $device, $session . '='), false, 'Renewal rejects padded session text');
$wrongSession = rtrim(strtr(base64_encode(str_repeat("\x11", 16)), '+/', '-_'), '=');
$check(mp_frontera_device_challenge($renewal, 11, $device, $wrongSession), false, 'Renewal rejects a different canonical session');
$zeroNonce = $transcript(2, $sessionBytes, str_repeat("\0", 32));
$check(mp_frontera_device_challenge($zeroNonce, 11, $device, $session), false, 'Renewal requires a nonzero nonce');
$check(mp_frontera_device_challenge($renewal . '00', 11, $device, $session), false, 'Renewal rejects extra bytes');
$check(mp_frontera_device_challenge(substr($renewal, 0, -2), 11, $device, $session), false, 'Renewal rejects a truncated nonce');

echo 'Frontera challenge transcripts: ' . ($checks - $eligibilityChecks) . " checks passed\n";
