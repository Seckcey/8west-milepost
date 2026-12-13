<?php
/**
 * macOS Remote In M1 plus Windows current-readiness route/state-machine test (CLI only).
 *
 * This suite is intentionally destructive and requires a real THROWAWAY MySQL database. It copies
 * the actual remote.php route and its runtime dependencies into a private temporary portal tree,
 * writes a test-only config.php there, and executes each request through a copied run_page.php
 * child-process harness. The repository's real portal/config directory is never read or changed.
 *
 * Connection environment (all optional except the destructive opt-in):
 *   MILEPOST_TEST_DB_HOST       default 127.0.0.1
 *   MILEPOST_TEST_DB_PORT       default 3306
 *   MILEPOST_TEST_DB_USER       default root
 *   MILEPOST_TEST_DB_PASS       default empty
 *   MILEPOST_TEST_DB_NAME       default milepost_remote_m1_test
 *   MILEPOST_TEST_DB_ALLOW_DROP MUST be exactly YES
 *
 * The database name must also match milepost_*test*. The suite refuses before connecting unless
 * both gates pass, then DROPS AND RECREATES only that exact database. An unreachable database is a
 * failure, never a skip.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$dbHost = getenv('MILEPOST_TEST_DB_HOST') ?: '127.0.0.1';
$dbPort = getenv('MILEPOST_TEST_DB_PORT') ?: '3306';
$dbUser = getenv('MILEPOST_TEST_DB_USER') ?: 'root';
$dbPass = getenv('MILEPOST_TEST_DB_PASS');
$dbPass = $dbPass === false ? '' : $dbPass;
$dbName = getenv('MILEPOST_TEST_DB_NAME') ?: 'milepost_remote_m1_test';
$dropOptIn = getenv('MILEPOST_TEST_DB_ALLOW_DROP');

if (preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D', $dbName) !== 1 || $dropOptIn !== 'YES') {
    fwrite(STDERR, "REFUSING: destructive DB suite requires a safe milepost_*test* name and MILEPOST_TEST_DB_ALLOW_DROP=YES.\n");
    exit(2);
}
if (!in_array('mysql', PDO::getAvailableDrivers(), true) || !function_exists('mb_internal_encoding')) {
    fwrite(STDERR, "FAIL: this suite requires pdo_mysql and mbstring.\n");
    exit(2);
}

/* Private copied portal fixture. Cleanup refuses symlinks and anything outside this temp prefix. */
$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false || $tmpParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$fixturePrefix = 'mp-remote-m1-db-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $fixturePrefix . bin2hex(random_bytes(9));

$hermeticRmtree = static function (string $dir) use ($tmpParent, $fixturePrefix): void {
    if ($dir === '' || is_link($dir)) return;
    $real = realpath($dir);
    if ($real === false) return;
    $realN = str_replace('\\', '/', $real);
    $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0) return;
    if (strncmp(basename($realN), $fixturePrefix, strlen($fixturePrefix)) !== 0) return;
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($iterator as $pathInfo) {
        $path = $pathInfo->getPathname();
        if (is_link($path) || $pathInfo->isFile()) @unlink($path);
        elseif ($pathInfo->isDir()) @rmdir($path);
    }
    @rmdir($real);
};
register_shutdown_function(static function () use ($hermeticRmtree, $root): void {
    $hermeticRmtree($root);
});

foreach (['/portal/lib', '/portal/public', '/portal/config', '/portal/tests'] as $dir) {
    if (!@mkdir($root . $dir, 0700, true)) {
        fwrite(STDERR, "could not create the private fixture tree\n");
        exit(2);
    }
}

$portalDir = dirname(__DIR__);
// This outer orchestrator builds Windows status fixtures before copied routes run in child
// processes. Load the pure contract source here; copying it below does not define constants in
// this process, and duplicating the literal would let the fixture drift from production.
require_once $portalDir . '/lib/remote_readiness.php';
$libFiles = [
    'agent_presence.php',
    'alert_rule_keys.php',
    'alerts.php',
    'asset_version.php',
    'auth.php',
    'bootstrap.php',
    'capabilities.php',
    'client_dashboard.php',
    'policy.php',
    'private_file_cache.php',
    'remote_readiness.php',
    'render.php',
    'screens.php',   // render.php's one list of screens (the rail, its lit item, search's pages)
    'settings_access.php',
    'suite_managed_provider.php',
    'tenant_branding.php',
    'suite_apps.php',
    'suite_preferences.php',
    'suite_revocation.php',
    'tenancy.php',
    'trusted_jwks.php',
];
foreach ($libFiles as $file) {
    if (!@copy($portalDir . '/lib/' . $file, $root . '/portal/lib/' . $file)) {
        fwrite(STDERR, "copy failed: portal/lib/$file\n");
        exit(2);
    }
}
foreach ([
    $portalDir . '/public/remote.php' => $root . '/portal/public/remote.php',
    __DIR__ . '/run_page.php' => $root . '/portal/tests/run_page.php',
] as $source => $destination) {
    if (!@copy($source, $destination)) {
        fwrite(STDERR, 'copy failed: ' . basename($source) . "\n");
        exit(2);
    }
}

$config = "<?php\nreturn [\n"
    . "    'db' => ['host' => " . var_export($dbHost, true)
    . ", 'port' => " . var_export($dbPort, true)
    . ", 'name' => " . var_export($dbName, true)
    . ", 'user' => " . var_export($dbUser, true)
    . ", 'pass' => " . var_export($dbPass, true)
    . ", 'charset' => 'utf8mb4'],\n"
    . "    'force_https' => false,\n"
    . "    'tenancy' => ['mode' => 'pool'],\n"
    . "    'suite_sso' => ['enabled' => false],\n"
    . "    'workspace' => ['enabled' => false],\n"
    . "];\n";
$fixtureConfig = $root . '/portal/config/config.php';
if (file_put_contents($fixtureConfig, $config, LOCK_EX) === false || !@chmod($fixtureConfig, 0600)) {
    fwrite(STDERR, "could not write the private fixture config\n");
    exit(2);
}
$config = '';

/* Create the approved scratch database before any copied application code can call db(). */
try {
    $adminPdo = new PDO(
        "mysql:host=$dbHost;port=$dbPort;charset=utf8mb4",
        $dbUser,
        $dbPass,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]
    );
    $adminPdo->exec("DROP DATABASE IF EXISTS `$dbName`");
    $adminPdo->exec("CREATE DATABASE `$dbName` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    $adminPdo = null;
    $pdo = new PDO(
        "mysql:host=$dbHost;port=$dbPort;dbname=$dbName;charset=utf8mb4",
        $dbUser,
        $dbPass,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]
    );
    $pdo->exec("SET time_zone = '+00:00'");
} catch (Throwable $error) {
    fwrite(STDERR, "FAIL: no throwaway database server reachable at $dbHost:$dbPort ({$error->getMessage()})\n"
        . "This suite requires a disposable MySQL database; an unreachable server is a failure, never a skip.\n");
    exit(2);
}

$pass = 0;
$fail = 0;
function m1_db_ok(bool $condition, string $name): void
{
    global $pass, $fail;
    if ($condition) { $pass++; echo "  ok  $name\n"; }
    else { $fail++; echo "FAIL  $name\n"; }
}

/** Execute the copied route in an isolated child process; return [exit code, combined output]. */
function m1_db_run_page(string $runner, string $target, array $environment): array
{
    $phpArgs = getenv('MP_TEST_PHP_ARGS') ?: '';
    $command = escapeshellarg(PHP_BINARY) . ' ' . $phpArgs . ' '
        . escapeshellarg($runner) . ' '
        . escapeshellarg($target) . ' '
        . escapeshellarg(base64_encode((string)json_encode($environment)));
    $process = proc_open(
        $command,
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes
    );
    if (!is_resource($process)) return [-1, 'could not start child PHP process'];
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    return [$code, $stdout . ($stderr !== '' ? "\n[stderr] $stderr" : '')];
}

function m1_db_route(string $runner, string $target, array $environment, string $name): string
{
    [$code, $output] = m1_db_run_page($runner, $target, $environment);
    m1_db_ok($code === 0 && stripos($output, 'fatal error') === false, $name . ' executes without a PHP failure');
    return $output;
}

function m1_db_remote_status(string $rustDeskId, string $agentGeneration, string $observedAt): string
{
    $binding = hash('sha256', $rustDeskId);
    return (string)json_encode([
        'remote' => [
            'schema' => 'milepost.remote_endpoint.v1',
            'provider' => 'rustdesk',
            'observed_at' => $observedAt,
            'generation' => $agentGeneration,
            'artifact' => [
                'installed' => 'present',
                'architecture' => 'arm64',
                'version' => 'match',
                'bundle_id' => 'match',
                'team_id' => 'match',
                'signature' => 'valid',
                'gatekeeper' => 'accepted',
            ],
            'runtime' => [
                'machine_service' => 'running',
                'session_kind' => 'console_user',
                'session_server' => 'running',
            ],
            'configuration' => [
                'serving_context' => 'console_user',
                'relay' => 'match',
                'stop_service' => 'clear',
                'credential' => 'configured_unbound',
            ],
            'identity' => ['device_id' => 'present', 'device_id_binding' => $binding],
            'network' => ['rendezvous' => 'reachable', 'relay' => 'reachable'],
            'received_at' => $observedAt,
            'device_id_binding' => $binding,
        ],
    ], JSON_UNESCAPED_SLASHES);
}

function m1_db_windows_status(
    string $rustDeskId,
    string $receivedAt,
    string $service = 'running',
    string $provision = 'ok',
    ?string $bindingId = null,
    bool $idPresent = true,
    bool $currentHeartbeatCredential = true
): string {
    return (string)json_encode([
        'installed' => true,
        'exe_path' => 'C:\\Program Files\\RustDesk\\rustdesk.exe',
        'service' => $service,
        'readiness_contract' => MP_REMOTE_WINDOWS_READINESS_CONTRACT,
        'provision_status' => $provision,
        'provision_detail' => $provision === 'ok' ? 'ready' : 'retry scheduled',
        'provision_at' => $receivedAt,
        'update_status' => '',
        'update_detail' => '',
        'update_at' => '',
        'config_warnings' => [],
        'status_received_at' => $receivedAt,
        'id_present' => $idPresent,
        'device_id_binding' => hash('sha256', $bindingId ?? $rustDeskId),
        'credential_present_current_heartbeat' => $currentHeartbeatCredential,
    ], JSON_UNESCAPED_SLASHES);
}

function m1_db_authorization_generation(string $agentGeneration, string $rustDeskId): string
{
    return substr(hash('sha256', "milepost.remote.authorization.v1\0"
        . $agentGeneration . "\0" . hash('sha256', $rustDeskId)), 0, 32);
}

/* Minimal current-schema fixture for the actual route and layout code. */
$ddl = [
    "CREATE TABLE tenants (
        id INT UNSIGNED NOT NULL,
        slug VARCHAR(64) NOT NULL,
        name VARCHAR(128) NOT NULL,
        status ENUM('active','suspended','closed') NOT NULL DEFAULT 'active',
        PRIMARY KEY (id), UNIQUE KEY uq_remote_m1_tenant_slug (slug)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    "CREATE TABLE users (
        id INT UNSIGNED NOT NULL,
        tenant_id INT UNSIGNED NOT NULL,
        username VARCHAR(64) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        full_name VARCHAR(128) NOT NULL DEFAULT '',
        email VARCHAR(190) NULL,
        role ENUM('admin','tech') NOT NULL,
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        suite_subject VARCHAR(64) NULL,
        PRIMARY KEY (id), UNIQUE KEY uq_remote_m1_user_tenant_name (tenant_id, username)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    "CREATE TABLE clients (
        id INT UNSIGNED NOT NULL,
        tenant_id INT UNSIGNED NOT NULL,
        name VARCHAR(128) NOT NULL,
        PRIMARY KEY (id), UNIQUE KEY uq_remote_m1_client_tenant_name (tenant_id, name)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    "CREATE TABLE agents (
        id INT UNSIGNED NOT NULL,
        tenant_id INT UNSIGNED NOT NULL,
        client_id INT UNSIGNED NULL,
        agent_uid VARCHAR(64) NOT NULL,
        hostname VARCHAR(128) NOT NULL DEFAULT '',
        display_name VARCHAR(128) NOT NULL DEFAULT '',
        os_name VARCHAR(128) NOT NULL DEFAULT '',
        agent_version VARCHAR(32) NOT NULL DEFAULT '',
        capabilities_json TEXT NULL,
        rustdesk_id VARCHAR(32) NOT NULL DEFAULT '',
        rustdesk_pass VARCHAR(128) NOT NULL DEFAULT '',
        rustdesk_status_json TEXT NULL,
        last_seen_at DATETIME NULL,
        heartbeat_secs INT UNSIGNED NOT NULL DEFAULT 60,
        is_archived TINYINT(1) NOT NULL DEFAULT 0,
        PRIMARY KEY (id), UNIQUE KEY uq_remote_m1_agent_uid (agent_uid),
        KEY idx_remote_m1_agent_client (client_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    "CREATE TABLE alerts (
        id INT UNSIGNED NOT NULL AUTO_INCREMENT,
        agent_id INT UNSIGNED NOT NULL,
        status ENUM('open','acked','resolved') NOT NULL DEFAULT 'open',
        PRIMARY KEY (id), KEY idx_remote_m1_alert_agent (agent_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    "CREATE TABLE audit_log (
        id INT UNSIGNED NOT NULL AUTO_INCREMENT,
        tenant_id INT UNSIGNED NULL DEFAULT NULL,
        user_id INT UNSIGNED NULL,
        agent_id INT UNSIGNED NULL,
        action VARCHAR(64) NOT NULL,
        detail VARCHAR(512) NOT NULL DEFAULT '',
        ip VARCHAR(45) NOT NULL DEFAULT '',
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id), KEY idx_remote_m1_audit_receipt (tenant_id, agent_id, action, id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
];
foreach ($ddl as $statement) $pdo->exec($statement);

$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES
    (1,'8west','8 West IT','active'),
    (2,'other-msp','Other MSP','active')");
$userInsert = $pdo->prepare(
    'INSERT INTO users (id,tenant_id,username,password_hash,full_name,email,role,is_active) VALUES (?,?,?,?,?,?,?,1)'
);
$userInsert->execute([11, 1, 'm1_admin', password_hash('unused', PASSWORD_DEFAULT), 'M1 Admin', 'admin@example.test', 'admin']);
$userInsert->execute([12, 1, 'm1_tech', password_hash('unused', PASSWORD_DEFAULT), 'M1 Tech', 'tech@example.test', 'tech']);
$userInsert->execute([21, 2, 'other_admin', password_hash('unused', PASSWORD_DEFAULT), 'Other Admin', 'other@example.test', 'admin']);
$pdo->exec("INSERT INTO clients (id,tenant_id,name) VALUES
    (101,1,'House Client'),
    (201,2,'Other Tenant Client')");

$observedAt = gmdate('Y-m-d\\TH:i:s\\Z');
$lastSeenAt = gmdate('Y-m-d H:i:s');
$macId = 'MAC ID/9371';
$macAgentGeneration = '11111111111111111111111111111111';
$macGeneration = m1_db_authorization_generation($macAgentGeneration, $macId);
$initialPassword = implode('', ['M1-', 'First.', 'Secret!', '93']);
$replacementPassword = implode('', ['M1-', 'Replaced.', 'Secret!', '94']);
$crossId = 'CROSS-TENANT-ID-201';
$crossPassword = implode('', ['Cross', 'Tenant.', 'Secret!', '201']);
$archivedId = 'ARCHIVED-ID-102';
$archivedPassword = implode('', ['Archived.', 'Secret!', '102']);
$linuxId = 'LINUX-ID-103';
$linuxPassword = implode('', ['Linux.', 'Secret!', '103']);
$windowsId = 'WIN ID/104';
$windowsPassword = implode('', ['Windows.', 'Secret!', '104']);
$attemptedCrossPassword = implode('', ['Attempted.', 'Cross', 'Tenant!']);

$agentInsert = $pdo->prepare(
    'INSERT INTO agents
        (id,tenant_id,client_id,agent_uid,hostname,display_name,os_name,agent_version,
         capabilities_json,rustdesk_id,rustdesk_pass,rustdesk_status_json,last_seen_at,heartbeat_secs,is_archived)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,360,?)'
);
$agentInsert->execute([
    101, 1, 101, 'm1-mac-primary', 'MAC-M1', 'Primary Mac', 'macOS 15.6', '0.3.0',
    '["macos_rustdesk_remote_in"]', $macId, '',
    m1_db_remote_status($macId, $macAgentGeneration, $observedAt), $lastSeenAt, 0,
]);
$agentInsert->execute([
    102, 1, 101, 'm1-mac-archived', 'MAC-ARCHIVED', 'Archived Mac', 'macOS 15.6', '0.3.0',
    '["macos_rustdesk_remote_in"]', $archivedId, $archivedPassword,
    m1_db_remote_status($archivedId, '22222222222222222222222222222222', $observedAt), $lastSeenAt, 1,
]);
$agentInsert->execute([
    103, 1, 101, 'm1-linux', 'LINUX-M1', 'Linux Endpoint', 'Ubuntu 24.04 LTS', '0.1.0',
    '["heartbeat_presence","inventory"]', $linuxId, $linuxPassword, null, $lastSeenAt, 0,
]);
$agentInsert->execute([
    104, 1, 101, 'm1-windows', 'WIN-M1', 'Windows Endpoint', 'Microsoft Windows 11 Pro', '1.21.3',
    '["rustdesk_remote_in"]', $windowsId, $windowsPassword,
    m1_db_windows_status($windowsId, $observedAt), $lastSeenAt, 0,
]);
$agentInsert->execute([
    201, 2, 201, 'm1-cross-tenant', 'OTHER-MAC', 'Other Tenant Mac', 'macOS 15.6', '0.3.0',
    '["macos_rustdesk_remote_in"]', $crossId, $crossPassword,
    m1_db_remote_status($crossId, '33333333333333333333333333333333', $observedAt), $lastSeenAt, 0,
]);

$runner = $root . '/portal/tests/run_page.php';
$target = $root . '/portal/public/remote.php';
$adminSession = ['uid' => 11, 'csrf' => 'm1-csrf-token', 'auth_origin' => 'local'];
$techSession = ['uid' => 12, 'csrf' => 'm1-csrf-token', 'auth_origin' => 'local'];
$storedPassword = static function (int $agentId) use ($pdo): string {
    $statement = $pdo->prepare('SELECT rustdesk_pass FROM agents WHERE id = ?');
    $statement->execute([$agentId]);
    return (string)$statement->fetchColumn();
};
$auditCount = static function (string $action, ?int $agentId = null) use ($pdo): int {
    $sql = 'SELECT COUNT(*) FROM audit_log WHERE action = ?';
    $params = [$action];
    if ($agentId !== null) { $sql .= ' AND agent_id = ?'; $params[] = $agentId; }
    $statement = $pdo->prepare($sql);
    $statement->execute($params);
    return (int)$statement->fetchColumn();
};

echo "== macOS secret-free GET and administrator credential capture ==\n";
$html = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 101], 'session' => $adminSession,
], 'initial Mac GET');
m1_db_ok(strpos($html, 'Record the permanent unattended password') !== false,
    'eligible Mac GET offers administrator credential capture');
m1_db_ok(strpos($html, $macId) === false && strpos($html, 'rustdesk://') === false,
    'Mac GET does not expose the device ID or launch URI');

$techHtml = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 101], 'session' => $techSession,
], 'technician setup GET');
m1_db_ok(strpos($techHtml, 'Administrator setup required') !== false
    && strpos($techHtml, 'id="remote-password"') === false,
    'technician sees setup required and receives no credential-entry form');

$csrfOut = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => ['csrf' => 'wrong-token', 'action' => 'record_credential', 'password' => $initialPassword],
], 'invalid-CSRF credential POST');
m1_db_ok(strpos($csrfOut, 'Invalid CSRF token') !== false && $storedPassword(101) === '',
    'invalid CSRF is refused before the credential changes');

$techOut = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'record_credential', 'password' => $initialPassword],
], 'technician credential POST');
m1_db_ok(strpos($techOut, 'Only an administrator') !== false && $storedPassword(101) === ''
    && $auditCount('remote_credential_recorded', 101) === 0,
    'technician cannot record the Mac unattended credential');

$adminOut = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'record_credential', 'password' => $initialPassword],
], 'administrator credential POST');
m1_db_ok(strpos($adminOut, $initialPassword) === false && $storedPassword(101) === $initialPassword,
    'administrator records the exact credential without echoing it');
m1_db_ok($auditCount('remote_credential_recorded', 101) === 1,
    'credential capture creates one sanitized audit event');

$html = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 101], 'session' => $adminSession,
], 'post-capture Mac GET');
m1_db_ok(strpos($html, 'Start controlled test') !== false
    && strpos($html, $macId) === false
    && strpos($html, $initialPassword) === false
    && strpos($html, 'rustdesk://') === false,
    'post-capture Mac GET remains secret-free and requires controlled verification');

echo "== controlled launch and exact-generation success receipt ==\n";
$directReceipt = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => [
        'csrf' => 'm1-csrf-token', 'action' => 'record_verification',
        'generation' => $macGeneration, 'outcome' => 'success',
    ],
], 'receipt without controlled launch');
m1_db_ok(strpos($directReceipt, $initialPassword) === false
    && $auditCount('remote_verification_receipt', 101) === 0,
    'a direct receipt POST cannot mint success without a preceding controlled launch');

$techTest = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'test_launch'],
], 'technician controlled-test POST');
m1_db_ok(strpos($techTest, 'Only an administrator') !== false
    && $auditCount('remote_test_launch', 101) === 0,
    'technician cannot start the credential-bearing verification test');

$testHandoff = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'test_launch'],
], 'administrator controlled-test POST');
m1_db_ok(strpos($testHandoff, $macId) !== false
    && strpos($testHandoff, $initialPassword) !== false
    && strpos($testHandoff, 'rustdesk://' . rawurlencode($macId)) !== false,
    'controlled test handoff contains the expected ID, credential, and encoded launch URI');
m1_db_ok(strpos($testHandoff, 'name="generation" value="' . $macGeneration . '"') !== false,
    'controlled test form is pinned to the server-derived endpoint generation');
m1_db_ok(strpos($testHandoff, 'westy.8westit.com') === false
    && strpos($testHandoff, 'assets/vendor/driver/driver.js') === false,
    'credential-bearing handoff omits cross-origin and nonessential scripts');
m1_db_ok($auditCount('remote_test_launch', 101) === 1,
    'controlled launch creates exactly one audit event');

$wrongGeneration = $macGeneration;
$wrongGeneration[0] = $macGeneration[0] === 'a' ? 'b' : 'a';
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => [
        'csrf' => 'm1-csrf-token', 'action' => 'record_verification',
        'generation' => $wrongGeneration, 'outcome' => 'success',
    ],
], 'wrong-generation receipt POST');
m1_db_ok($auditCount('remote_verification_receipt', 101) === 0,
    'a mismatched endpoint generation cannot mint a success receipt');

m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => [
        'csrf' => 'm1-csrf-token', 'action' => 'record_verification',
        'generation' => $macGeneration, 'outcome' => 'success',
    ],
], 'exact-generation success receipt POST');
$receiptStatement = $pdo->prepare(
    "SELECT tenant_id,user_id,agent_id,detail FROM audit_log
      WHERE action='remote_verification_receipt' AND agent_id=? ORDER BY id DESC LIMIT 1"
);
$receiptStatement->execute([101]);
$receipt = $receiptStatement->fetch();
$expectedSuccessDetail = 'provider=rustdesk mode=unattended_user generation=' . $macGeneration
    . ' outcome=success source=operator';
m1_db_ok(is_array($receipt)
    && (int)$receipt['tenant_id'] === 1
    && (int)$receipt['user_id'] === 11
    && (int)$receipt['agent_id'] === 101
    && $receipt['detail'] === $expectedSuccessDetail,
    'success receipt stores the exact tenant, operator, device, and derived generation');

echo "== ready Mac launch for technicians and administrators ==\n";
foreach ([['technician', $techSession], ['administrator', $adminSession]] as [$label, $session]) {
    $readyGet = m1_db_route($runner, $target, [
        'method' => 'GET', 'get' => ['id' => 101], 'session' => $session,
    ], "$label ready GET");
    m1_db_ok(strpos($readyGet, 'Verified and ready') !== false
        && strpos($readyGet, $macId) === false
        && strpos($readyGet, $initialPassword) === false
        && strpos($readyGet, 'rustdesk://') === false,
        "$label ready GET is still a secret-free continuation form");

    $readyLaunch = m1_db_route($runner, $target, [
        'method' => 'POST', 'get' => ['id' => 101], 'session' => $session,
        'post' => ['csrf' => 'm1-csrf-token', 'action' => 'launch'],
    ], "$label ready launch POST");
    m1_db_ok(strpos($readyLaunch, $macId) !== false
        && strpos($readyLaunch, $initialPassword) !== false
        && strpos($readyLaunch, 'rustdesk://' . rawurlencode($macId)) !== false,
        "$label receives the ready credential handoff only after POST");
}
m1_db_ok($auditCount('remote_open', 101) === 2,
    'technician and administrator Mac launches are both audited');

echo "== failed receipt, administrator-only replacement, and recovery ==\n";
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'test_launch'],
], 'ready-generation retest launch');
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => [
        'csrf' => 'm1-csrf-token', 'action' => 'record_verification',
        'generation' => $macGeneration, 'outcome' => 'failed',
    ],
], 'failed verification receipt POST');
$latestDetail = (string)$pdo->query(
    "SELECT detail FROM audit_log WHERE action='remote_verification_receipt' AND agent_id=101 ORDER BY id DESC LIMIT 1"
)->fetchColumn();
m1_db_ok($latestDetail === 'provider=rustdesk mode=unattended_user generation=' . $macGeneration
    . ' outcome=failed source=operator',
    'failed result becomes the latest exact-generation receipt');

$failedAdminGet = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 101], 'session' => $adminSession,
], 'administrator failed-state GET');
m1_db_ok(strpos($failedAdminGet, 'Replace the unattended password') !== false
    && strpos($failedAdminGet, $initialPassword) === false
    && strpos($failedAdminGet, $macId) === false,
    'failed state exposes a secret-free replacement form only on the readiness page');
$failedTechGet = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 101], 'session' => $techSession,
], 'technician failed-state GET');
m1_db_ok(strpos($failedTechGet, 'Administrator verification required') !== false
    && strpos($failedTechGet, 'Replace the unattended password') === false,
    'technician cannot access the failed-test replacement control');

$techReplace = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'record_credential', 'password' => $replacementPassword],
], 'technician replacement POST');
m1_db_ok(strpos($techReplace, 'Only an administrator') !== false
    && $storedPassword(101) === $initialPassword
    && $auditCount('remote_credential_replaced', 101) === 0,
    'technician cannot replace a failed Mac credential');

m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'record_credential', 'password' => $replacementPassword],
], 'administrator replacement POST');
m1_db_ok($storedPassword(101) === $replacementPassword
    && $auditCount('remote_credential_replaced', 101) === 1,
    'administrator replaces the failed credential and the write is audited');

$receiptCountAfterReplacement = $auditCount('remote_verification_receipt', 101);
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => [
        'csrf' => 'm1-csrf-token', 'action' => 'record_verification',
        'generation' => $macGeneration, 'outcome' => 'success',
    ],
], 'post-replacement stale test receipt POST');
m1_db_ok($auditCount('remote_verification_receipt', 101) === $receiptCountAfterReplacement,
    'credential replacement invalidates the preceding controlled launch receipt path');

$replacementTest = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'test_launch'],
], 'replacement controlled-test POST');
m1_db_ok(strpos($replacementTest, $replacementPassword) !== false
    && strpos($replacementTest, $initialPassword) === false,
    'a new controlled test reveals only the replacement credential');
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 101], 'session' => $adminSession,
    'post' => [
        'csrf' => 'm1-csrf-token', 'action' => 'record_verification',
        'generation' => $macGeneration, 'outcome' => 'success',
    ],
], 'replacement success receipt POST');
$recoveredGet = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 101], 'session' => $techSession,
], 'recovered technician GET');
m1_db_ok(strpos($recoveredGet, 'Verified and ready') !== false
    && strpos($recoveredGet, $replacementPassword) === false,
    'a successful post-replacement test restores secret-free technician readiness');

echo "== tenant, archive, platform, and Windows compatibility boundaries ==\n";
$crossGet = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 201], 'session' => $adminSession,
], 'cross-tenant GET');
m1_db_ok(strpos($crossGet, 'Agent not found.') !== false
    && strpos($crossGet, $crossId) === false
    && strpos($crossGet, $crossPassword) === false,
    'cross-tenant Mac is indistinguishable from a missing device and leaks no secret');
$crossPost = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 201], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'record_credential', 'password' => $attemptedCrossPassword],
], 'cross-tenant POST');
m1_db_ok(strpos($crossPost, 'Agent not found.') !== false
    && $storedPassword(201) === $crossPassword
    && $auditCount('remote_credential_replaced', 201) === 0,
    'cross-tenant POST cannot alter or audit against the other tenant device');

$archivedGet = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 102], 'session' => $adminSession,
], 'archived Mac GET');
m1_db_ok(strpos($archivedGet, 'Agent not found.') !== false
    && strpos($archivedGet, $archivedId) === false
    && strpos($archivedGet, $archivedPassword) === false,
    'archived Mac is denied without identifier or credential disclosure');

$linuxGet = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 103], 'session' => $adminSession,
], 'Linux GET');
m1_db_ok(strpos($linuxGet, 'Remote access is not available for this computer.') !== false
    && strpos($linuxGet, $linuxId) === false
    && strpos($linuxGet, $linuxPassword) === false,
    'Linux cannot inherit the Mac or Windows Remote In surface');
$linuxPost = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 103], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'launch'],
], 'Linux POST');
m1_db_ok(strpos($linuxPost, 'only for supported macOS devices') !== false
    && $auditCount('remote_open', 103) === 0,
    'Linux POST cannot create a remote launch audit or handoff');

foreach ([['administrator', $adminSession], ['technician', $techSession]] as [$label, $session]) {
    $windowsGet = m1_db_route($runner, $target, [
        'method' => 'GET', 'get' => ['id' => 104], 'session' => $session,
    ], "$label ready Windows GET");
    m1_db_ok(strpos($windowsGet, $windowsId) !== false
        && strpos($windowsGet, $windowsPassword) !== false
        && strpos($windowsGet, 'rustdesk://' . rawurlencode($windowsId)) !== false
        && strpos($windowsGet, 'manually installed RustDesk viewer') !== false
        && strpos($windowsGet, 'public network by default') !== false,
        "$label receives the handoff only after current Windows readiness passes");
}
m1_db_ok($auditCount('remote_open', 104) === 2,
    'ready Windows handoffs remain audited for both support roles');

$setWindowsVersion = $pdo->prepare(
    'UPDATE agents SET agent_version = ? WHERE id = 104 AND tenant_id = 1'
);
$setWindowsVersion->execute(['1.21.2']);
$oldVersionWindows = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 104], 'session' => $adminSession,
], '1.21.2-v3 Windows GET');
m1_db_ok(strpos($oldVersionWindows, 'current supported Milepost agent build') !== false
    && strpos($oldVersionWindows, $windowsId) === false
    && strpos($oldVersionWindows, $windowsPassword) === false
    && strpos($oldVersionWindows, 'rustdesk://') === false
    && $auditCount('remote_open', 104) === 2,
    'a synthetic 1.21.2/v3 row is blocked without ID, credential, launch, or audit disclosure');
$setWindowsVersion->execute(['1.21.3']);

$setWindowsStatus = $pdo->prepare('UPDATE agents SET rustdesk_status_json = ? WHERE id = 104 AND tenant_id = 1');
$setWindowsStatus->execute([m1_db_windows_status($windowsId, $observedAt, 'stopped')]);
$blockedWindows = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 104], 'session' => $adminSession,
], 'stopped-service Windows GET');
m1_db_ok(strpos($blockedWindows, 'RustDesk Windows service is not running') !== false
    && strpos($blockedWindows, 'keeps the remote ID, the password and the launch link off this page') !== false
    && strpos($blockedWindows, $windowsId) === false
    && strpos($blockedWindows, $windowsPassword) === false
    && strpos($blockedWindows, 'rustdesk://') === false,
    'blocked Windows GET explains the stopped service without ID, credential, or launch disclosure');
m1_db_ok(strpos($blockedWindows, 'public network by default') !== false
    && strpos($blockedWindows, 'protected 8 West RustDesk viewer configuration') !== false,
    'blocked Windows GET still explains the protected private-relay viewer requirement');
m1_db_ok($auditCount('remote_open', 104) === 2,
    'blocked Windows GET creates no remote-open audit');

$setWindowsStatus->execute([
    m1_db_windows_status($windowsId, $observedAt, 'running', 'ok', 'PREVIOUS-WINDOWS-ID'),
]);
$staleIdWindows = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 104], 'session' => $techSession,
], 'stale-ID Windows GET');
m1_db_ok(strpos($staleIdWindows, 'was not confirmed by the same current status report') !== false
    && strpos($staleIdWindows, $windowsId) === false
    && strpos($staleIdWindows, $windowsPassword) === false
    && strpos($staleIdWindows, 'rustdesk://') === false
    && $auditCount('remote_open', 104) === 2,
    'a stale stored Windows ID cannot authorize the direct credential handoff');

$setWindowsStatus->execute([
    m1_db_windows_status($windowsId, $observedAt, 'running', 'ok', $windowsId, false),
]);
$absentCurrentIdWindows = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 104], 'session' => $adminSession,
], 'status-ID-absent Windows GET');
m1_db_ok(strpos($absentCurrentIdWindows, 'was not confirmed by the same current status report') !== false
    && strpos($absentCurrentIdWindows, 'RustDesk Windows service is not running') === false
    && strpos($absentCurrentIdWindows, 'has not reached verified ready') === false
    && strpos($absentCurrentIdWindows, $windowsId) === false
    && strpos($absentCurrentIdWindows, $windowsPassword) === false
    && strpos($absentCurrentIdWindows, 'rustdesk://') === false
    && $auditCount('remote_open', 104) === 2,
    'id_present=false blocks a stale DB ID despite service=running and provision_status=ok');

$setWindowsStatus->execute([
    m1_db_windows_status($windowsId, $observedAt, 'running', 'ok', $windowsId, true, false),
]);
$historicalCredentialWindows = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 104], 'session' => $adminSession,
], 'historical-credential-only Windows GET');
m1_db_ok(strpos($historicalCredentialWindows, 'did not confirm its unattended password in its latest report') !== false
    && strpos($historicalCredentialWindows, $windowsId) === false
    && strpos($historicalCredentialWindows, $windowsPassword) === false
    && strpos($historicalCredentialWindows, 'rustdesk://') === false
    && $auditCount('remote_open', 104) === 2,
    'a historical stored Windows password cannot authorize a heartbeat that reported no credential');

$setWindowsStatus->execute([
    m1_db_windows_status($windowsId, $observedAt, 'running', 'repair_required'),
]);
$repairRequiredWindows = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 104], 'session' => $adminSession,
], 'repair-required Windows GET');
m1_db_ok(strpos($repairRequiredWindows, 'administrator must use Repair remote access') !== false
    && strpos($repairRequiredWindows, $windowsId) === false
    && strpos($repairRequiredWindows, $windowsPassword) === false
    && strpos($repairRequiredWindows, 'rustdesk://') === false,
    'repair_required produces explicit administrator guidance without exposing the handoff');

echo "== Mac 0.6.0 attended launch and managed unattended credential ==\n";
$m2Status = static function (string $rustDeskId, string $agentGeneration, string $observed,
    string $credential = 'agent_managed', string $approval = 'click_allowed'): string {
    $status = json_decode(m1_db_remote_status($rustDeskId, $agentGeneration, $observed), true);
    $status['remote']['configuration']['credential'] = $credential;
    $status['remote']['configuration']['approval'] = $approval;
    $status['remote']['configuration']['permanent_password'] = 'allowed';
    return (string)json_encode($status, JSON_UNESCAPED_SLASHES);
};
$managedId = 'MAC ID/1050';
$managedPassword = implode('', ['Mgd', 'Rust', 'Desk', 'Pass', 'Word', '2026', 'Oct', '18']);
$agentInsert->execute([
    105, 1, 101, 'm2-mac-managed', 'MAC-M2', 'Managed Mac', 'macOS 26.1', '0.6.0',
    '["macos_rustdesk_remote_in","macos_rustdesk_managed_credential","macos_rustdesk_attended"]', $managedId, '',
    $m2Status($managedId, '55555555555555555555555555555555', $observedAt), $lastSeenAt, 0,
]);
$managedHtml = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 105], 'session' => $techSession,
], 'managed Mac technician GET');
m1_db_ok(strpos($managedHtml, 'Start attended connection') !== false
    && strpos($managedHtml, 'has not reported its automatically managed unattended password') !== false
    && strpos($managedHtml, 'id="remote-password"') === false
    && strpos($managedHtml, $managedId) === false && strpos($managedHtml, 'rustdesk://') === false,
    'managed Mac GET offers attended launch, waits for the agent credential, and stays secret-free');
$managedAdminHtml = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 105], 'session' => $adminSession,
], 'managed Mac administrator GET');
m1_db_ok(strpos($managedAdminHtml, 'id="remote-password"') === false
    && strpos($managedAdminHtml, 'Milepost sets this Mac’s RustDesk password automatically') !== false,
    'managed Mac never offers administrators a manual credential form');
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 105], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'record_credential', 'password' => $initialPassword],
], 'managed Mac manual credential POST');
m1_db_ok($storedPassword(105) === '' && $auditCount('remote_credential_recorded', 105) === 0,
    'a typed credential cannot replace the agent-managed one');
$badCsrfAttended = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 105], 'session' => $techSession,
    'post' => ['csrf' => 'wrong-token', 'action' => 'attended_launch'],
], 'invalid-CSRF attended POST');
m1_db_ok(strpos($badCsrfAttended, 'Invalid CSRF token') !== false && $auditCount('remote_open', 105) === 0,
    'invalid CSRF is refused before an attended launch is audited');
$attendedOut = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 105], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'attended_launch'],
], 'technician attended POST');
m1_db_ok(strpos($attendedOut, $managedId) !== false
    && strpos($attendedOut, 'rustdesk://' . rawurlencode($managedId)) !== false
    && strpos($attendedOut, 'click <b>Accept</b>') !== false
    && strpos($attendedOut, 'Password (unattended)') === false
    && strpos($attendedOut, $initialPassword) === false,
    'technician attended handoff carries only the device ID and launch link');
$attendedAudit = $pdo->query("SELECT detail FROM audit_log WHERE agent_id = 105 AND action = 'remote_open'")->fetchAll();
m1_db_ok(count($attendedAudit) === 1
    && (string)$attendedAudit[0]['detail'] === 'provider=rustdesk mode=attended_user source=operator',
    'attended launch writes one fixed attended audit event');
$setManagedStatus = $pdo->prepare('UPDATE agents SET rustdesk_status_json = ? WHERE id = 105');
$setManagedStatus->execute([$m2Status($managedId, '55555555555555555555555555555555', $observedAt,
    'agent_managed', 'password_only')]);
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 105], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'attended_launch'],
], 'password-only attended POST');
m1_db_ok($auditCount('remote_open', 105) === 1,
    'attended launch is refused when RustDesk on the Mac accepts only passwords');
$setManagedStatus->execute([$m2Status($managedId, '55555555555555555555555555555555', $observedAt)]);
$pdo->prepare('UPDATE agents SET rustdesk_pass = ? WHERE id = 105')->execute([$managedPassword]);
$crossAttended = m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 201], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'attended_launch'],
], 'cross-tenant attended POST');
m1_db_ok(strpos($crossAttended, $crossId) === false && strpos($crossAttended, 'rustdesk://') === false
    && $auditCount('remote_open', 201) === 0,
    'an attended launch cannot reach another tenant’s Mac');
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 105], 'session' => $techSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'reset_managed_credential'],
], 'technician managed reset POST');
m1_db_ok($storedPassword(105) === $managedPassword && $auditCount('remote_credential_reset', 105) === 0,
    'a technician cannot reset the managed credential');
$managedTestHtml = m1_db_route($runner, $target, [
    'method' => 'GET', 'get' => ['id' => 105], 'session' => $adminSession,
], 'managed Mac pending-verification GET');
m1_db_ok(strpos($managedTestHtml, 'Start controlled test') !== false
    && strpos($managedTestHtml, 'Reset unattended password') !== false
    && strpos($managedTestHtml, $managedPassword) === false,
    'a reported managed credential reaches controlled verification without being displayed');
m1_db_route($runner, $target, [
    'method' => 'POST', 'get' => ['id' => 105], 'session' => $adminSession,
    'post' => ['csrf' => 'm1-csrf-token', 'action' => 'reset_managed_credential'],
], 'administrator managed reset POST');
m1_db_ok($storedPassword(105) === '' && $auditCount('remote_credential_reset', 105) === 1,
    'an administrator reset clears only the stored copy so the agent rotates a fresh password');

echo "== audit secrecy and attribution ==\n";
$auditRows = $pdo->query('SELECT tenant_id,user_id,agent_id,action,detail FROM audit_log ORDER BY id')->fetchAll();
$auditDetails = implode("\n", array_map(static fn(array $row): string => (string)$row['detail'], $auditRows));
$secretNeedles = [
    $macId, $initialPassword, $replacementPassword, $managedId, $managedPassword, rawurlencode($managedId),
    $crossId, $crossPassword, $archivedId, $archivedPassword,
    $linuxId, $linuxPassword, $windowsId, $windowsPassword,
    rawurlencode($macId), rawurlencode($crossId), rawurlencode($archivedId),
    rawurlencode($linuxId), rawurlencode($windowsId),
    'rustdesk://',
];
$auditIsSecretFree = true;
foreach ($secretNeedles as $needle) {
    if ($needle !== '' && strpos($auditDetails, $needle) !== false) $auditIsSecretFree = false;
}
m1_db_ok($auditIsSecretFree, 'audit detail contains no endpoint ID, password, or launch URI');
$auditGrammarClean = true;
foreach ($auditRows as $row) {
    $action = (string)$row['action'];
    $detail = (string)$row['detail'];
    if (in_array($action, ['remote_credential_recorded', 'remote_credential_replaced', 'remote_credential_reset'], true)) {
        $valid = $detail === 'provider=rustdesk mode=unattended_user source=operator';
    } elseif ($action === 'remote_open') {
        $valid = in_array($detail, ['provider=rustdesk mode=unattended_user source=operator',
            'provider=rustdesk mode=attended_user source=operator'], true);
    } elseif ($action === 'remote_test_launch') {
        $valid = preg_match('/^provider=rustdesk mode=unattended_user generation=[a-f0-9]{32} source=operator$/D', $detail) === 1;
    } elseif ($action === 'remote_verification_receipt') {
        $valid = preg_match('/^provider=rustdesk mode=unattended_user generation=[a-f0-9]{32} outcome=(?:success|failed) source=operator$/D', $detail) === 1;
    } else {
        $valid = false;
    }
    if (!$valid) $auditGrammarClean = false;
}
m1_db_ok($auditGrammarClean, 'every route audit detail matches the fixed secret-free grammar');
m1_db_ok($auditRows !== [] && count(array_filter(
    $auditRows,
    static fn(array $row): bool => (int)($row['tenant_id'] ?? 0) !== 1
)) === 0, 'every successful route action is attributed to the acting house tenant');
m1_db_ok($auditCount('remote_credential_recorded', 201) === 0
    && $auditCount('remote_test_launch', 201) === 0
    && $auditCount('remote_verification_receipt', 201) === 0
    && $auditCount('remote_open', 201) === 0,
    'cross-tenant requests create no target-device audit trail');

echo "\n" . ($fail === 0
    ? "ALL $pass MACOS REMOTE M1 DB ASSERTIONS PASSED"
    : "$fail FAILED / $pass passed") . "\n";
exit($fail === 0 ? 0 : 1);
