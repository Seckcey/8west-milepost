<?php
/** Real enrollment and heartbeat on a disposable MySQL schema. Uses MILEPOST_TEST_DB_* opt-in. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') exit(2);
$host = (string)getenv('MILEPOST_TEST_DB_HOST');
$user = (string)getenv('MILEPOST_TEST_DB_USER');
$base = (string)getenv('MILEPOST_TEST_DB_NAME');
$port = (string)getenv('MILEPOST_TEST_DB_PORT');
if ($port === '') $port = '3306';
if ($argc !== 1 || PHP_INT_SIZE !== 8 || !extension_loaded('pdo_mysql') || !extension_loaded('mbstring')
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES' || $user === ''
    || preg_match('/\Amilepost_[a-z0-9_]*test[a-z0-9_]*\z/', $base) !== 1 || strlen($base) > 46
    || preg_match('/\A[a-zA-Z0-9.:-]{1,253}\z/', $host) !== 1
    || preg_match('/\A[1-9][0-9]{0,4}\z/', $port) !== 1 || (int)$port > 65535) {
    fwrite(STDERR, "Requires 64-bit PHP with pdo_mysql and mbstring, a synthetic MILEPOST_TEST_DB_NAME and MILEPOST_TEST_DB_ALLOW_DROP=YES.\n");
    exit(2);
}

ini_set('display_errors', '0');
ini_set('log_errors', '0');
require_once __DIR__ . '/sql_file.php';
require_once __DIR__ . '/frontera_launch_fixture.php';

final class FronteraHeartbeatMysqlFailure extends RuntimeException {}

function frhb_check(bool $ok, string $label): void
{
    if (!$ok) throw new FronteraHeartbeatMysqlFailure($label);
    echo "PASS  $label\n";
}

/** Run an unchanged copied endpoint. Capture its output without echoing errors or credentials. */
function frhb_post(string $root, string $endpoint, array $body, string $bearer = ''): array
{
    $stdout = $root . '/page-out';
    $stderr = $root . '/page-err';
    $input = json_encode($body, JSON_THROW_ON_ERROR);
    $request = base64_encode(json_encode(['method' => 'POST', 'auth' => $bearer], JSON_THROW_ON_ERROR));
    $child = proc_open([
        PHP_BINARY, '-d', 'allow_url_fopen=0',
        '-d', 'disable_functions=curl_init,curl_multi_init,stream_socket_client,fsockopen,pfsockopen',
        '-d', 'display_errors=stderr', '-d', 'log_errors=0', '-d', 'zend.exception_ignore_args=1',
        '-d', 'opcache.enable_cli=0', __DIR__ . '/run_page.php', $root . "/public/api/$endpoint.php", $request,
    ], [0 => ['pipe', 'r'], 1 => ['file', $stdout, 'w'], 2 => ['file', $stderr, 'w']], $pipes, $root);
    if (!is_resource($child)) throw new FronteraHeartbeatMysqlFailure("Could not start synthetic $endpoint");
    try {
        if (fwrite($pipes[0], $input) !== strlen($input)) {
            throw new FronteraHeartbeatMysqlFailure("Could not send synthetic $endpoint request");
        }
        fclose($pipes[0]);
        $deadline = hrtime(true) + 8_000_000_000;
        do {
            $status = proc_get_status($child);
            clearstatcache();
            if (filesize($stdout) > 8192 || filesize($stderr) !== 0) {
                throw new FronteraHeartbeatMysqlFailure("Unexpected synthetic $endpoint process output");
            }
            if (!$status['running']) {
                $out = file_get_contents($stdout, false, null, 0, 8193);
                $decoded = is_string($out) && strlen($out) <= 8192 ? json_decode($out, true, 16) : null;
                if ($status['exitcode'] !== 0 || !is_array($decoded) || array_is_list($decoded)) {
                    throw new FronteraHeartbeatMysqlFailure("Synthetic $endpoint did not finish with a JSON object");
                }
                return $decoded;
            }
            usleep(10_000);
        } while (hrtime(true) < $deadline);
        throw new FronteraHeartbeatMysqlFailure("Synthetic $endpoint timed out");
    } finally {
        if (is_resource($pipes[0])) fclose($pipes[0]);
        if (proc_get_status($child)['running']) proc_terminate($child, 9);
        proc_close($child);
    }
}

function frhb_install_schema(PDO $db): void
{
    mp_test_execute_sql_file($db, __DIR__ . '/../db/schema.sql');
    // Add the pool-tenant columns used by these routes. The synthetic role column also holds a
    // nonstaff value so a regression that removes the exact role check can be detected.
    mp_test_execute_sql($db, <<<'SQL'
ALTER TABLE users ADD COLUMN tenant_id INT UNSIGNED NOT NULL, MODIFY role VARCHAR(20) NOT NULL;
ALTER TABLE clients ADD COLUMN tenant_id INT UNSIGNED NOT NULL, ADD UNIQUE KEY uq_clients_tenant_id (tenant_id,id);
ALTER TABLE agents ADD COLUMN tenant_id INT UNSIGNED NOT NULL, ADD COLUMN isolated TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE audit_log ADD COLUMN tenant_id INT UNSIGNED NULL;
SQL);
    foreach ([
        '2026-06-29_agent_target_version.sql',
        '2026-07-09_rustdesk_reliability.sql',
        '2026-07-30_agent_capabilities.sql',
        '2026-10-07_agent_update_policy.sql',
        '2026-11-11_users_removed_at.sql',
    ] as $migration) {
        mp_test_execute_sql_file($db, mp_test_migration($migration));
    }
}

function frhb_cases(PDO $db, string $root, array $config): void
{
    mp_test_execute_sql($db, <<<'SQL'
INSERT INTO tenants (id,slug,name) VALUES (1,'8west','Test House'), (11,'synthetic-one','Test One'), (12,'synthetic-two','Test Two');
INSERT INTO clients (id,tenant_id,name) VALUES (23,11,'Test Client One'), (24,12,'Test Client Two');
INSERT INTO users (id,tenant_id,username,password_hash,role)
VALUES (42,11,'synthetic-staff','unusable','tech'), (43,12,'synthetic-other-staff','unusable','admin');
SQL);
    $configure = static function (array $frontera = []) use ($root, $config): void {
        $bytes = '<?php return ' . var_export($config + ['frontera' => $frontera], true) . ";\n";
        if (file_put_contents($root . '/config/config.php', $bytes) !== strlen($bytes)) {
            throw new FronteraHeartbeatMysqlFailure('Could not write disposable PHP configuration');
        }
    };
    $configure();
    global $CONFIG;
    require_once $root . '/lib/tenancy.php';
    require_once $root . '/lib/jobs.php';

    $previousVersion = '1.31.0';
    $upgradedVersion = '1.31.1';
    $olderVersion = '1.28.0';
    $enroll = static function (int $tenant, int $client, string $version) use ($db, $root, $config): array {
        $key = bin2hex(random_bytes(32));
        $db->prepare('INSERT INTO enrollment_keys (client_id,key_value) VALUES (?,?)')->execute([$client, $key]);
        $uid = sprintf('00000000-0000-4000-8000-%012d', $client);
        $enrolled = frhb_post($root, 'enroll', [
            'enrollment_key' => $key, 'agent_uid' => $uid, 'hostname' => "synthetic-windows-$client",
            'os_name' => 'Windows 11 Pro', 'os_version' => 'synthetic', 'agent_version' => $version,
        ]);
        $token = $enrolled['token'] ?? '';
        frhb_check(($enrolled['ok'] ?? null) === true && is_string($token)
            && preg_match('/\A[0-9a-f]{64}\z/', $token) === 1 && ($enrolled['heartbeat_secs'] ?? null) === 60
            && ($enrolled['rustdesk'] ?? null) === $config['rustdesk'], 'Real Windows enrollment and RustDesk settings');
        $stmt = $db->prepare('SELECT id, tenant_id, client_id, auth_token_hash, enrolled_at, agent_version
            FROM agents WHERE agent_uid=? AND tenant_id=? AND client_id=?');
        $stmt->execute([$uid, $tenant, $client]);
        $agent = $stmt->fetch();
        frhb_check(is_array($agent) && (int)$agent['id'] > 0 && is_string($agent['enrolled_at'])
            && $agent['agent_version'] === $version && $agent['auth_token_hash'] === hash('sha256', $token),
            'Enrollment persisted the correct tenant, client, Agent version and bearer hash');
        return [$agent, $token];
    };
    [$enrolled, $bearer] = $enroll(11, 23, $previousVersion);
    [$otherEnrolled, $otherBearer] = $enroll(12, 24, $olderVersion);
    $id = (int)$enrolled['id'];
    $otherId = (int)$otherEnrolled['id'];

    $rdPass = bin2hex(random_bytes(16));
    $input = [
        'agent_version' => $upgradedVersion, 'last_user' => 'synthetic-user', 'rustdesk_id' => '555000111',
        'rustdesk_pass' => $rdPass, 'rustdesk_version' => '1.4.6',
        'rustdesk_status' => ['installed' => true, 'service' => 'running', 'unknown' => 'discard'],
        'capabilities' => ['heartbeat_presence', 'inventory', 'rustdesk_remote_in'],
    ];
    $heartbeat = static fn(array $extra = []): array => frhb_post($root, 'heartbeat', $extra + $input, $bearer);
    // Report the repair capability through the real heartbeat before asking the job mint to validate it.
    $initial = $heartbeat(['agent_version' => $previousVersion]);
    frhb_check(($initial['ok'] ?? null) === true && ($initial['pending_jobs'] ?? null) === 0,
        'The enrolled agent reports its capabilities before any repair is queued');
    $jobId = tenant_scope((int)$enrolled['tenant_id'], static fn(): int => mp_job_insert($db, $id, 42, 'rustdesk_refresh', ''));
    frhb_check($jobId > 0, 'The scoped job mint queues a RustDesk repair');
    $baseline = $heartbeat(['agent_version' => $previousVersion]);
    frhb_check(($baseline['ok'] ?? null) === true && ($baseline['agent_id'] ?? null) === $id
        && ($baseline['pending_jobs'] ?? null) === 1 && ($baseline['rustdesk'] ?? null) === $config['rustdesk']
        && !array_key_exists('frontera', $baseline), 'The 1.31.0 heartbeat preserves agent identity, RustDesk and pending work');
    $state = $db->prepare('SELECT agent_version, auth_token_hash, enrolled_at, last_seen_at, last_user,
        rustdesk_id, rustdesk_pass, rustdesk_version, rustdesk_status_json, isolated
        FROM agents WHERE id=? AND tenant_id=? AND client_id=?');
    $readState = static function () use ($state, $enrolled, $id): array {
        $state->execute([$id, $enrolled['tenant_id'], $enrolled['client_id']]);
        $row = $state->fetch();
        if (!is_array($row)) throw new FronteraHeartbeatMysqlFailure('The original agent is missing from its enrolled tenant and client');
        return $row;
    };
    $stored = $readState();
    $rdStatus = json_decode((string)$stored['rustdesk_status_json'], true);
    frhb_check($stored['agent_version'] === $previousVersion && $stored['last_seen_at'] !== null
        && $stored['last_user'] === $input['last_user']
        && $stored['rustdesk_id'] === $input['rustdesk_id'] && $stored['rustdesk_pass'] === $rdPass
        && $stored['rustdesk_version'] === $input['rustdesk_version']
        && ($rdStatus['installed'] ?? null) === true && ($rdStatus['service'] ?? null) === 'running'
        && ($rdStatus['credential_present_current_heartbeat'] ?? null) === true
        && ($rdStatus['device_id_binding'] ?? null) === hash('sha256', $input['rustdesk_id'])
        && !array_key_exists('unknown', $rdStatus), 'Heartbeat writes the normal presence and sanitized RustDesk status');

    $pilot = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => $id, 'staff_user_id' => 42];
    $bridge = ['origin' => 'https://synthetic-frontera.invalid', 'secret' => bin2hex(random_bytes(32)), 'managed_preview' => true];
    $settings = $bridge + ['session_pilot' => $pilot];
    $generation = hexdec(substr(hash('sha256', implode("\n", [
        'milepost-frontera-generation-v1', 11, 23, $id, $enrolled['auth_token_hash'],
    ])), 0, 15)) + 1;
    $expected = ['contract' => 'frontera-session-v1', 'generation' => $generation, 'ttl_seconds' => 90, 'assigned_enabled' => false];
    $configure($settings);
    $offered = $heartbeat(['tenant_id' => 12, 'staff_user_id' => 43, 'frontera' => ['assigned_enabled' => true]]);
    frhb_check(($offered['frontera'] ?? null) === $expected && array_diff_key($offered, ['frontera' => true]) === $baseline,
        'The 1.31.1 heartbeat returns the exact staff-only offer and preserves the ordinary RustDesk and pending-work response');
    $upgraded = $readState();
    frhb_check($upgraded['agent_version'] === $upgradedVersion
        && $upgraded['auth_token_hash'] === $enrolled['auth_token_hash'] && $upgraded['enrolled_at'] === $enrolled['enrolled_at']
        && !array_key_exists('rotate_token', $offered), 'The upgrade persists on the original enrollment without requesting token rotation');
    frhb_check($upgraded['rustdesk_id'] === $stored['rustdesk_id'] && $upgraded['rustdesk_pass'] === $stored['rustdesk_pass']
        && $upgraded['rustdesk_version'] === $stored['rustdesk_version'], 'The upgrade retains the original stored RustDesk settings');
    $wire = json_encode($offered, JSON_THROW_ON_ERROR);
    frhb_check(!str_contains($wire, $bearer) && !str_contains($wire, hash('sha256', $bearer))
        && !str_contains($wire, $bridge['secret']) && !str_contains($wire, $rdPass),
        'Heartbeat exposes no bearer, token hash, bridge secret or RustDesk password');

    $other = frhb_post($root, 'heartbeat', ['agent_version' => $olderVersion, 'agent_id' => $id, 'tenant_id' => 11], $otherBearer);
    frhb_check(($other['ok'] ?? null) === true && ($other['agent_id'] ?? null) === $otherId
        && ($other['pending_jobs'] ?? null) === 0 && ($other['rustdesk'] ?? null) === $config['rustdesk']
        && !array_key_exists('frontera', $other), 'A second tenant cannot nominate itself through the heartbeat body');
    $unauthorized = ['ok' => false, 'error' => 'Unauthorized'];
    frhb_check(frhb_post($root, 'heartbeat', $input, bin2hex(random_bytes(32))) === $unauthorized,
        'Wrong bearer is refused by the real agent guard');

    foreach ([
        'Bridge alone supplies no nomination' => $bridge,
        'A string enable flag does not enable discovery' => ['managed_preview' => 'true'] + $settings,
        'An invalid bridge origin cannot enable discovery' => ['origin' => 'http://synthetic-frontera.invalid'] + $settings,
        'A string nomination ID does not match' => ['session_pilot' => ['agent_id' => (string)$id] + $pilot] + $settings,
        'A different nominated tenant cannot see the device' => ['session_pilot' => ['tenant_id' => 12] + $pilot] + $settings,
        'An invalid legacy proof nomination cannot fall through to sessions' => ['managed_pilot' => null] + $settings,
    ] as $label => $invalid) {
        $configure($invalid);
        frhb_check($heartbeat() === $baseline, $label);
    }
    $configure($settings + ['managed_pilot' => $pilot, 'wfh_sessions' => true]);
    $legacy = $heartbeat();
    frhb_check(($legacy['frontera'] ?? null) === [
        'contract' => 'frontera-managed-v1', 'generation' => $generation, 'ttl_seconds' => 90,
    ] && array_diff_key($legacy, ['frontera' => true]) === $baseline, 'Legacy proof mode takes precedence over session mode');

    $configure($settings);
    foreach ([
        'Disabled staff suppresses the optional offer' => "is_active=0, role='tech', removed_at=NULL",
        'Staff role loss suppresses the optional offer' => "is_active=1, role='viewer', removed_at=NULL",
        'Removed staff suppresses the optional offer' => "is_active=1, role='tech', removed_at=NOW()",
    ] as $label => $change) {
        $db->exec("UPDATE users SET $change WHERE id=42 AND tenant_id=11");
        frhb_check($heartbeat() === $baseline, $label);
    }
    $db->exec('UPDATE users SET removed_at=NULL WHERE id=42 AND tenant_id=11');
    $configure(['session_pilot' => ['staff_user_id' => 43] + $pilot] + $settings);
    frhb_check($heartbeat() === $baseline, 'Active staff from the other tenant cannot satisfy the pilot');
    $configure($settings);
    frhb_check(($heartbeat()['frontera'] ?? null) === $expected, 'Restoring eligible staff recovers the offer');

    $db->exec('ALTER TABLE users DROP COLUMN removed_at');
    frhb_check($heartbeat() === $baseline, 'MySQL optional eligibility read failure leaves ordinary heartbeat intact');
    mp_test_execute_sql_file($db, mp_test_migration('2026-11-11_users_removed_at.sql'));

    foreach ([['isolated' => true], [], ['isolated' => false]] as $report) {
        $reply = $heartbeat($report);
        frhb_check(($reply['ok'] ?? null) === true && ($reply['agent_id'] ?? null) === $id
            && ($reply['rustdesk'] ?? null) === $config['rustdesk'] && !array_key_exists('frontera', $reply)
            && (int)$readState()['isolated'] === (($report['isolated'] ?? true) ? 1 : 0),
            'Reporting, retaining or first clearing isolation keeps discovery absent');
    }
    frhb_check($heartbeat() === $offered, 'A fresh non-isolated heartbeat restores the same offer');
    $db->prepare('UPDATE agents SET is_archived=1 WHERE id=? AND tenant_id=11')->execute([$id]);
    frhb_check($heartbeat() === $unauthorized, 'Archived device is refused by the ordinary heartbeat');
}

$previousUmask = umask(0077);
$exitCode = 0;
$created = false;
$root = null;
$db = null;
$phase = 'opening disposable synthetic schema';
try {
    $schema = $base . '_frhb_' . bin2hex(random_bytes(6));
    $dbConfig = [
        'host' => $host, 'port' => (int)$port, 'name' => $schema, 'user' => $user,
        'pass' => (string)getenv('MILEPOST_TEST_DB_PASS'), 'charset' => 'utf8mb4',
    ];
    $opts = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_TIMEOUT => 5,
    ];
    $dsn = "mysql:host=$host;port=$port;charset=utf8mb4";
    $admin = new PDO($dsn, $user, $dbConfig['pass'], $opts);
    $created = $admin->exec("CREATE DATABASE $schema CHARACTER SET utf8mb4 COLLATE utf8mb4_bin") !== false;
    if (!$created) throw new RuntimeException();
    $db = new PDO("$dsn;dbname=$schema", $user, $dbConfig['pass'], $opts);
    if ($db->query('SELECT DATABASE()')->fetchColumn() !== $schema) throw new RuntimeException();

    $phase = 'installing fixture tables';
    frhb_install_schema($db);

    $phase = 'copying the unmodified portal routes and libraries';
    $tempParent = realpath(sys_get_temp_dir());
    if ($tempParent === false) throw new RuntimeException();
    $newRoot = $tempParent . DIRECTORY_SEPARATOR . 'mp-frontera-heartbeat-mysql-' . bin2hex(random_bytes(6));
    if (!mkdir($newRoot, 0700)) throw new RuntimeException();
    $root = $newRoot;
    foreach (['lib', 'config', 'public/api'] as $dir) {
        if (!mkdir("$root/$dir", 0700, true)) throw new RuntimeException();
    }
    foreach (glob(__DIR__ . '/../lib/*.php') ?: [] as $source) {
        if (!copy($source, $root . '/lib/' . basename($source))) throw new RuntimeException();
    }
    foreach (['enroll', 'heartbeat'] as $endpoint) {
        if (!copy(__DIR__ . "/../public/api/$endpoint.php", $root . "/public/api/$endpoint.php")) throw new RuntimeException();
    }

    $phase = 'exercising real enrollment and heartbeat';
    frhb_cases($db, $root, [
        'db' => $dbConfig,
        'tenancy' => ['mode' => 'pool'],
        'base_url' => 'https://synthetic-milepost.invalid',
        'rustdesk' => ['relay_host' => 'synthetic-rustdesk.invalid', 'relay_key' => base64_encode(random_bytes(32))],
    ]);
} catch (Throwable $error) {
    $label = $error instanceof FronteraHeartbeatMysqlFailure ? $error->getMessage() : $phase;
    fwrite(STDERR, "FAIL  $label\n");
    $exitCode = 1;
} finally {
    $db = null;
    if ($created) {
        try {
            if ($admin->exec("DROP DATABASE IF EXISTS $schema") === false) throw new RuntimeException();
        } catch (Throwable) {
            fwrite(STDERR, "FAIL  Could not remove the disposable synthetic schema\n");
            $exitCode = 1;
        }
    }
    if ($root !== null) {
        try {
            frontera_fixture_cleanup($root, $tempParent);
            if (file_exists($root)) throw new RuntimeException();
        } catch (Throwable) {
            fwrite(STDERR, "FAIL  Could not remove the disposable local fixture\n");
            $exitCode = 1;
        }
    }
    umask($previousUmask);
}
if ($exitCode === 0) echo "PASS  Frontera heartbeat MySQL fixture and cleanup\n";
exit($exitCode);
