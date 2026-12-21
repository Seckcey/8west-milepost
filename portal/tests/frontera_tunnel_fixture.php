<?php
/** Synthetic PHP/MySQL portal for the Frontera v2 integration tests. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once __DIR__ . '/sql_file.php';
require_once __DIR__ . '/frontera_launch_fixture.php';

const FRONTERA_TEST_SCOPE = ['tenant_id' => 1, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42];
const FRONTERA_TEST_PROTOCOL = 'frontera-staff-tunnel-v2';

final class FronteraTunnelFixtureFailure extends RuntimeException {}

function frt_check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new FronteraTunnelFixtureFailure($message);
    }
}

// Match the upgraded fleet database on both the fixture and staged HTTP connections.
const FRT_SESSION = "SET SESSION collation_connection='utf8mb4_general_ci', sql_mode='STRICT_TRANS_TABLES,ONLY_FULL_GROUP_BY'";

function frt_database(): array
{
    $base = (string)getenv('MILEPOST_TEST_DB_NAME');
    $port = (string)(getenv('MILEPOST_TEST_DB_PORT') ?: '3306');
    $user = (string)getenv('MILEPOST_TEST_DB_USER');
    frt_check(PHP_INT_SIZE === 8 && extension_loaded('pdo_mysql') && extension_loaded('mbstring')
        && extension_loaded('curl') && extension_loaded('openssl')
        && getenv('MILEPOST_TEST_DB_HOST') === '127.0.0.1' && getenv('MILEPOST_TEST_DB_ALLOW_DROP') === 'YES'
        && preg_match('/\Amilepost_[a-z0-9_]*test[a-z0-9_]*\z/', $base) === 1 && strlen($base) <= 46
        && preg_match('/\A[1-9][0-9]{0,4}\z/', $port) === 1 && (int)$port <= 65535 && $user !== '',
        'Use a designated loopback MILEPOST_TEST_DB_* MySQL instance and 64-bit PHP with pdo_mysql, mbstring, curl and openssl');
    $config = [
        'host' => '127.0.0.1', 'port' => (int)$port, 'name' => $base . '_v2_' . bin2hex(random_bytes(6)),
        'user' => $user, 'pass' => (string)getenv('MILEPOST_TEST_DB_PASS'), 'charset' => 'utf8mb4',
    ];
    $dsn = "mysql:host=127.0.0.1;port=$port;charset=utf8mb4";
    $options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 5,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false];
    $admin = new PDO($dsn, $user, $config['pass'], $options);
    // The admin connection must not wait for hours if another fixture connection holds metadata.
    $admin->exec('SET SESSION lock_wait_timeout=5');
    $schema = $config['name'];
    $admin->exec("CREATE DATABASE `$schema` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    $drop = static function () use ($admin, $schema): void {
        $admin->exec("DROP DATABASE `$schema`");
    };
    try {
        $pdo = new PDO("$dsn;dbname=$schema", $user, $config['pass'], $options);
        frt_check($pdo->query('SELECT DATABASE()')->fetchColumn() === $schema, 'Unexpected MySQL schema');
        frt_schema($pdo);
        $pdo->exec('ALTER TABLE agent_auto_updates DEFAULT COLLATE utf8mb4_0900_ai_ci');
        $pdo->exec(FRT_SESSION);
        return [$pdo, $config, $drop];
    } catch (Throwable $failure) {
        $drop();
        throw $failure;
    }
}

function frt_schema(PDO $pdo): void
{
    mp_test_execute_sql_file($pdo, __DIR__ . '/../db/schema.sql');
    mp_test_execute_sql($pdo, <<<'SQL'
ALTER TABLE users ADD COLUMN tenant_id INT UNSIGNED NOT NULL, MODIFY role VARCHAR(20) NOT NULL;
ALTER TABLE clients ADD COLUMN tenant_id INT UNSIGNED NOT NULL, ADD UNIQUE KEY uq_clients_tenant_id (tenant_id,id);
ALTER TABLE agents ADD COLUMN tenant_id INT UNSIGNED NOT NULL, ADD COLUMN isolated TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE audit_log ADD COLUMN tenant_id INT UNSIGNED NULL;
INSERT INTO tenants (id,slug,name) VALUES (1,'8west','Synthetic House'), (12,'synthetic-two','Synthetic Other');
INSERT INTO clients (id,tenant_id,name) VALUES (23,1,'Synthetic Client'), (24,12,'Synthetic Other Client');
INSERT INTO users (id,tenant_id,username,password_hash,role) VALUES
    (42,1,'synthetic-tech','unusable','tech'), (43,12,'synthetic-other','unusable','admin');
SQL);
    foreach ([
        '2026-06-29_agent_target_version.sql', '2026-07-09_rustdesk_reliability.sql',
        '2026-07-30_agent_capabilities.sql', '2026-10-07_agent_update_policy.sql', '2026-11-11_users_removed_at.sql',
    ] as $migration) {
        mp_test_execute_sql_file($pdo, mp_test_migration($migration));
    }
}

function frt_stage_portal(string $root): void
{
    foreach (['config', 'lib', 'public/api', 'sessions'] as $directory) {
        frt_check(mkdir("$root/$directory", 0700, true), 'Could not stage fixture directories');
    }
    foreach (glob(__DIR__ . '/../lib/*.php') ?: [] as $file) {
        frt_check(copy($file, "$root/lib/" . basename($file)), 'Could not stage the real portal libraries');
    }
    frt_check(file_put_contents("$root/lib/bootstrap.php", "\ndb()->exec(" . var_export(FRT_SESSION, true) . ");\n",
        FILE_APPEND) !== false, 'Stage fleet connection settings');
    foreach (['api/heartbeat.php', 'api/enroll.php', 'api/frontera-v2.php', 'frontera-policy.php', 'frontera-v2.php', 'frontera-v2-js.php', 'frontera-v2-css.php'] as $file) {
        frt_check(copy(__DIR__ . "/../public/$file", "$root/public/$file"), 'Could not stage an exact portal route');
    }
}

function frt_config(string $root, array $dbConfig, array $profile, bool $testSignIn = false): void
{
    $config = [
        'db' => $dbConfig, 'tenancy' => ['mode' => 'pool'], 'force_https' => true, 'base_url' => $profile['viewer_origin'],
        'rustdesk' => ['relay_host' => 'synthetic-rustdesk.invalid', 'relay_key' => base64_encode(str_repeat("\x41", 32))],
        'frontera' => ['staff_tunnel_v2' => $profile],
        ...($testSignIn ? ['suite_sso' => ['enabled' => true, 'issuer' => 'https://id.8westit.com']] : []),
    ];
    frontera_fixture_write("$root/config/config.php", '<?php return ' . var_export($config, true) . ";\n");
}

function frt_generation(int $tenant, int $client, int $agent, string $hash): int
{
    $marker = hash('sha256', implode("\n", ['milepost-frontera-generation-v1', $tenant, $client, $agent, $hash]));
    return hexdec(substr($marker, 0, 15)) + 1;
}

function frt_seed(PDO $pdo, ?string $externalHash = null): array
{
    $fixtureAgents = $externalHash === null ? [[31, 1, 23], [32, 12, 24]] : [[31, 1, 23]];
    $tokens = [];
    $insert = $pdo->prepare(<<<'SQL'
        INSERT INTO agents (id, tenant_id, client_id, agent_uid, auth_token_hash, os_name, hostname,
            display_name, os_version, agent_version, enrolled_at, last_seen_at)
        VALUES (?, ?, ?, ?, ?, 'Windows 11 Pro', 'SYNTHETIC-PC', 'Synthetic Frontera computer',
            'synthetic', '1.31.1', UTC_TIMESTAMP(), UTC_TIMESTAMP())
SQL);
    foreach ($fixtureAgents as [$agent, $tenant, $client]) {
        if ($externalHash !== null) {
            $hash = $externalHash;
            $generation = frt_generation($tenant, $client, $agent, $hash);
            frt_check($generation > 9_007_199_254_740_992 && (int)(float)$generation !== $generation,
                'The external synthetic enrollment must exercise exact generation');
        } else {
            // Choose a valid generation that would lose precision when converted to a JS Number.
            do {
                $bearer = bin2hex(random_bytes(32));
                $hash = hash('sha256', $bearer);
                $generation = frt_generation($tenant, $client, $agent, $hash);
            } while ($generation <= 9_007_199_254_740_992 || (int)(float)$generation === $generation);
            $tokens[$agent] = ['bearer' => $bearer, 'generation' => (string)$generation];
        }
        $insert->execute([$agent, $tenant, $client, sprintf('00000000-0000-4000-8000-%012d', $agent), $hash]);
    }
    return $tokens;
}

function frt_stop_portal($server): void
{
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
}

/** The CLI fixture accepts only these mutations in its private generated directory. */
function frt_control(string $root, PDO $pdo, ?string $binding): void
{
    $requestFile = "$root/control-request";
    if (!is_file($requestFile)) {
        return;
    }
    $command = file_get_contents($requestFile, false, null, 0, 32);
    frt_check(unlink($requestFile), 'Could not consume the local fixture command');
    frt_check(($binding === null) === ($command === 'broker-selection'), 'Unexpected fixture command for this mode');
    $result = ['ok' => true];
    switch ($command) {
        case 'broker-selection':
            $scope = FRONTERA_TEST_SCOPE;
            $status = mp_frontera_tunnel_staff_status($pdo, $scope['staff_user_id'], $scope['tenant_id'],
                $scope['client_id'], $scope['agent_id']);
            frt_check(($status['state'] ?? null) === 'ready', 'Synthetic broker registration must be ready for the staff actor');
            $result += ['target' => $status['target'], 'binding' => $status['binding']];
            break;
        case 'change-staff-role':
            $pdo->exec("UPDATE users SET role = 'admin' WHERE id = 42 AND tenant_id = 1");
            break;
        case 'mark-device-offline':
            $pdo->exec('UPDATE agents SET last_seen_at = UTC_TIMESTAMP() - INTERVAL 10 MINUTE WHERE id = 31 AND tenant_id = 1');
            break;
        case 'replace-config-revision':
            $configFile = "$root/portal/config/config.php";
            $bytes = file_get_contents($configFile);
            frt_check(is_string($bytes), 'Could not read the test-only portal config');
            $replacement = "$root/portal/config/config.php.next";
            frontera_fixture_write($replacement, $bytes . "\n// Synthetic on-disk revision for authorization tests.\n");
            frt_check(rename($replacement, $configFile), 'Could not replace the test-only portal config');
            break;
        case 'selection':
            $scope = FRONTERA_TEST_SCOPE;
            $snapshot = mp_frontera_tunnel_staff_snapshot($pdo, $scope['staff_user_id'], $scope['tenant_id'],
                $scope['client_id'], $scope['agent_id'], requireOnline: false);
            frt_check($snapshot !== null, 'Could not read the current synthetic enrollment');
            $target = mp_frontera_tunnel_staff_target($snapshot['staff'], $snapshot['config'], $binding);
            frt_check($target !== null, 'Could not build the current synthetic selection');
            $result += ['target' => $target, 'role' => $snapshot['staff']['role'], 'generation' => (string)$snapshot['staff']['generation']];
            break;
        default:
            $result = ['ok' => false];
    }
    frontera_fixture_write("$root/.control-result", json_encode($result, JSON_THROW_ON_ERROR));
    frt_check(rename("$root/.control-result", "$root/control-result"), 'Could not publish the fixture command outcome');
}

function frt_run_service(string $root): int
{
    global $CONFIG;
    $portal = "$root/portal";
    $drop = $server = null;
    $stage = 'validate disposable fixture input';
    $result = 0;
    try {
        $temp = realpath(sys_get_temp_dir());
        frt_check($temp !== false && realpath($root) === $root && dirname($root) === $temp
            && preg_match('/\Amp-frontera-tunnel-[A-Za-z0-9]+\z/', basename($root)) === 1 && !file_exists($portal),
            'Use a fresh synthetic fixture directory');
        $input = json_decode((string)file_get_contents("$root/fixture-input.json"), true, 16, JSON_THROW_ON_ERROR);
        foreach (['viewer_origin' => 'https', 'host_socket_target' => 'wss', 'admin_origin' => 'http'] as $key => $scheme) {
            frt_check(preg_match("~\A$scheme://127\\.0\\.0\\.1:[1-9][0-9]{3,4}\z~", $input[$key] ?? '') === 1,
                'Use only independently allocated loopback listeners');
        }

        $stage = 'create disposable MySQL schema';
        [$pdo, $config, $drop] = frt_database();
        $externalHash = $input['enrollment_hash'] ?? null;
        $negative = ($input['negative'] ?? false) === true;
        frt_check($externalHash === null || (!$negative && !array_key_exists('public_key', $input)
            && is_string($externalHash) && preg_match('/\A[a-f0-9]{64}\z/', $externalHash) === 1),
            'Use a single synthetic enrollment hash in broker mode');
        $tokens = frt_seed($pdo, $externalHash);
        $enrollmentKey = null;
        if ($negative) {
            $enrollmentKey = bin2hex(random_bytes(32));
            $pdo->prepare('INSERT INTO enrollment_keys (client_id,key_value) VALUES (23,?)')->execute([$enrollmentKey]);
        }
        $stage = 'stage exact portal routes and pinned viewer assets';
        frt_stage_portal($portal);
        $directory = "$portal/config/frontera-staff-tunnel";
        frt_check(mkdir($directory, 0700), 'Could not create the private asset directory');
        $source = realpath($input['asset_dir']);
        frt_check($source !== false, 'Could not read the viewer release');
        foreach (['manifest.json', 'viewer.js', 'viewer.css'] as $file) {
            frt_check(copy("$source/$file", "$directory/$file"), 'Could not stage the viewer release');
        }
        $profile = FRONTERA_TEST_SCOPE + [
            'enabled' => true, 'host_origin' => 'https://frontera-host.invalid',
            'secret' => trim((string)file_get_contents("$root/gateway-secret")),
            'asset_js_sha256' => hash_file('sha256', "$source/viewer.js"),
            'asset_css_sha256' => hash_file('sha256', "$source/viewer.css"),
        ] + array_intersect_key($input, ['viewer_origin' => true, 'admin_origin' => true, 'host_socket_target' => true]);
        frt_config($portal, $config, $profile);

        $stage = 'load the real portal bootstrap';
        require_once "$portal/lib/render.php";
        require_once "$portal/lib/frontera_tunnel_assets.php";
        frt_check(cfg('base_url') === $profile['viewer_origin'], 'Portal bootstrap did not load the disposable configuration');

        $stage = 'write the isolated PHP staff session';
        ini_set('session.save_path', "$portal/sessions");
        session_start_secure();
        $_SESSION = ['uid' => FRONTERA_TEST_SCOPE['staff_user_id'], 'auth_origin' => 'local', 'csrf' => bin2hex(random_bytes(32))];
        $session = ['name' => session_name(), 'id' => session_id(), 'csrf' => $_SESSION['csrf']];
        frt_check(session_write_close(), 'Could not save a synthetic user session');

        $stage = 'authenticate the isolated PHP staff session';
        $staff = mp_frontera_tunnel_staff_actor(current_user());
        frt_check(($staff['user_id'] ?? null) === FRONTERA_TEST_SCOPE['staff_user_id'], 'Could not authenticate the synthetic user');
        session_write_close();

        $stage = 'validate synthetic enrollment and the pinned viewer';
        $scope = FRONTERA_TEST_SCOPE;
        tenant_bind($scope['tenant_id']);
        $snapshot = mp_frontera_tunnel_staff_snapshot(db(), $scope['staff_user_id'], $scope['tenant_id'], $scope['client_id'], $scope['agent_id']);
        frt_check($snapshot !== null && mp_frontera_tunnel_assets($snapshot['config']) !== null,
            'Synthetic enrollment or reviewed release failed validation');
        $binding = null;
        $metadata = ['session' => $session];
        if ($externalHash === null) {
            $binding = mp_frontera_tunnel_public_key_binding($input['public_key']);
            frt_check($binding !== null && (string)$snapshot['staff']['generation'] === $tokens[$scope['agent_id']]['generation'],
                'Synthetic enrollment failed validation');
            $target = mp_frontera_tunnel_staff_target($snapshot['staff'], $snapshot['config'], $binding);
            frt_check($target !== null, 'Could not mint the synthetic selection');
            $metadata += ['target' => $target, 'tokens' => $tokens];
        }

        $stage = 'start real PHP routes';
        [$server, $upstream] = frontera_fixture_start($portal);
        $metadata['upstream'] = $upstream;
        if ($negative) {
            $metadata['enrollment_key'] = $enrollmentKey;
        }
        frontera_fixture_write("$root/.ready", json_encode($metadata, JSON_THROW_ON_ERROR));
        frt_check(rename("$root/.ready", "$root/ready.json"), 'Could not publish local readiness');

        $stage = 'wait for integration test';
        $deadline = hrtime(true) + ($negative ? 210_000_000_000 : 160_000_000_000);
        do {
            clearstatcache();
            if (is_file("$root/stop")) {
                break;
            }
            frt_check(proc_get_status($server)['running'], 'The synthetic portal stopped');
            if ($negative || $externalHash !== null) {
                frt_control($root, $pdo, $binding);
            }
            usleep(20_000);
        } while (hrtime(true) < $deadline);
        frt_check(is_file("$root/stop"), 'The synthetic portal timed out');
    } catch (Throwable $error) {
        $reason = match (true) {
            $error instanceof FronteraTunnelFixtureFailure => $error->getMessage(),
            $error instanceof PDOException => 'MySQL operation failed',
            $error instanceof JsonException => 'Fixture JSON failed validation',
            $error instanceof Error => 'PHP runtime error',
            default => 'Local fixture operation failed',
        };
        fwrite(STDERR, "FAIL synthetic portal could not $stage ($reason)\n");
        $result = 1;
    } finally {
        frt_stop_portal($server);
        if ($drop !== null) {
            try {
                $drop();
            } catch (Throwable) {
                fwrite(STDERR, "FAIL could not drop the generated synthetic schema\n");
                $result = 1;
            }
        }
    }
    return $result;
}

if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    umask(0077);
    ini_set('display_errors', '0');
    ini_set('log_errors', '0');
    exit(frt_run_service($argv[1] ?? ''));
}
