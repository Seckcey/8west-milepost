<?php
/** Exercise the core heartbeat against a disposable SQLite fixture using the real bearer and policy code. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli' || !extension_loaded('pdo_sqlite') || !extension_loaded('mbstring')) {
    fwrite(STDERR, "The Frontera heartbeat test needs PHP CLI with pdo_sqlite and mbstring.\n");
    exit(2);
}
$emitWindowsPilot = $argc === 2 && $argv[1] === '--emit-windows-pilot-stdio';
if (($argc !== 1 && !$emitWindowsPilot) || ($emitWindowsPilot && PHP_INT_SIZE !== 8)) {
    fwrite(STDERR, "The Windows pilot fixture requires 64-bit PHP and --emit-windows-pilot-stdio.\n");
    exit(2);
}
require_once __DIR__ . '/frontera_launch_fixture.php';

function frontera_heartbeat_check(bool $ok, string $label): void
{
    if (!$ok) {
        throw new RuntimeException($label);
    }
    echo "PASS  $label\n";
}

function frontera_heartbeat_request(
    string $root,
    string $bearer,
    bool $stale = false,
    array $input = [],
    array $env = [],
    bool $bounded = false
): array
{
    $php = [PHP_BINARY];
    if (PHP_OS_FAMILY === 'Windows' && php_ini_loaded_file() === false) {
        $php = [...$php, '-n', '-d', 'extension_dir=' . ini_get('extension_dir'), '-d', 'extension=pdo_sqlite', '-d', 'extension=mbstring'];
    }
    $request = [
        'method' => 'POST',
        'auth' => $bearer,
        'env' => ['MP_FRONTERA_FIXTURE_STALE_HEARTBEAT' => $stale ? '1' : '0'] + $env,
    ];
    $stdout = $root . '/heartbeat-stdout';
    $stderr = $root . '/heartbeat-stderr';
    $descriptors = $bounded
        ? [0 => ['pipe', 'r'], 1 => ['file', $stdout, 'w'], 2 => ['file', $stderr, 'w']]
        : [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $process = proc_open(
        [...$php, '-d', 'allow_url_fopen=0', '-d', 'disable_functions=curl_init,stream_socket_client,fsockopen,pfsockopen',
            __DIR__ . '/run_page.php', $root . '/public/api/heartbeat.php', base64_encode(json_encode($request, JSON_THROW_ON_ERROR))],
        $descriptors,
        $pipes,
        $root
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Could not run the core heartbeat fixture');
    }
    fwrite($pipes[0], json_encode($input + ['agent_version' => '1.28.0'], JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    if ($bounded) {
        return frontera_heartbeat_read_bounded($process, $stdout, $stderr);
    }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $err !== '') {
        throw new RuntimeException('Synthetic heartbeat process failed: ' . $err);
    }
    return json_decode($out, true, 8, JSON_THROW_ON_ERROR);
}

function frontera_heartbeat_read_bounded($process, string $stdout, string $stderr): array
{
    $deadline = hrtime(true) + 5_000_000_000;
    try {
        do {
            $status = proc_get_status($process);
            clearstatcache(true, $stdout);
            clearstatcache(true, $stderr);
            if (filesize($stdout) > 4096 || filesize($stderr) > 0) {
                throw new RuntimeException('Unexpected synthetic heartbeat process output');
            }
            if (!$status['running']) {
                if ($status['exitcode'] !== 0) {
                    throw new RuntimeException('Synthetic heartbeat process failed');
                }
                $output = file_get_contents($stdout, false, null, 0, 4097);
                if (!is_string($output) || strlen($output) > 4096) {
                    throw new RuntimeException('Synthetic heartbeat process output exceeded its limit');
                }
                return json_decode($output, true, 8, JSON_THROW_ON_ERROR);
            }
            usleep(10_000);
        } while (hrtime(true) < $deadline);
        throw new RuntimeException('Synthetic heartbeat process timed out');
    } finally {
        if (proc_get_status($process)['running']) {
            proc_terminate($process, 9);
        }
        proc_close($process);
    }
}

function frontera_heartbeat_windows_envelopes(string $root, PDO $pdo, array $bridge, array $pilot, int $generation): string
{
    $session = array_diff_key($bridge, ['managed_pilot' => true]) + ['session_pilot' => $pilot];
    $assigned = $session + ['wfh_sessions' => true];
    $sessionOffer = ['contract' => 'frontera-session-v1', 'generation' => $generation, 'ttl_seconds' => 90];
    $proofOnly = ['contract' => 'frontera-managed-v1', 'generation' => $generation, 'ttl_seconds' => 90];
    $lines = [];

    $append = static function (array $reply, ?array $offer) use (&$lines): void {
        if (($reply['ok'] ?? null) !== true || ($reply['agent_id'] ?? null) !== 31
            || ($offer === null ? array_key_exists('frontera', $reply) : ($reply['frontera'] ?? null) !== $offer)) {
            throw new RuntimeException('Synthetic heartbeat has an unexpected capability');
        }
        $envelope = array_intersect_key($reply, ['ok' => true, 'agent_id' => true, 'frontera' => true]);
        $lines[] = json_encode($envelope, JSON_THROW_ON_ERROR);
    };
    foreach ([
        [$session, $sessionOffer + ['assigned_enabled' => false]],
        [$assigned, $sessionOffer + ['assigned_enabled' => true]],
        [$assigned + ['managed_pilot' => $pilot], $proofOnly],
    ] as [$config, $offer]) {
        frontera_fixture_configure($root, $config);
        $append(frontera_heartbeat_request($root, FRONTERA_FIXTURE_BEARER, bounded: true), $offer);
    }

    frontera_fixture_configure($root, $assigned);
    $pdo->exec("UPDATE users SET role = 'viewer' WHERE id = 42");
    $append(frontera_heartbeat_request($root, FRONTERA_FIXTURE_BEARER, bounded: true), null);

    $frames = implode("\n", $lines) . "\n";
    if (strlen($frames) > 1024) {
        throw new RuntimeException('Synthetic heartbeat envelopes exceeded their limit');
    }
    return $frames;
}

$tempParent = realpath(sys_get_temp_dir());
if ($tempParent === false) {
    throw new RuntimeException('No temporary parent for the core heartbeat fixture');
}
$root = $tempParent . DIRECTORY_SEPARATOR . 'mp-frontera-heartbeat-' . bin2hex(random_bytes(9));
if (!mkdir($root, 0700)) {
    throw new RuntimeException('Could not create the core heartbeat fixture');
}
$pdo = null;
try {
    $source = dirname(__DIR__);
    foreach (['lib', 'config', 'public/api'] as $dir) {
        if (!mkdir($root . '/' . $dir, 0700, true)) {
            throw new RuntimeException('Could not create a heartbeat fixture directory');
        }
    }
    foreach (glob($source . '/lib/*.php') as $file) {
        if (!copy($file, $root . '/lib/' . basename($file))) {
            throw new RuntimeException('Could not stage a heartbeat fixture library');
        }
    }
    if (!copy($source . '/public/api/heartbeat.php', $root . '/public/api/heartbeat.php')) {
        throw new RuntimeException('Could not stage the actual heartbeat');
    }
    $testDb = <<<'PHP'
    // SQLite fixture compatibility. The real heartbeat retains its lock and clock on MySQL.
    final class FronteraHeartbeatTestPdo extends PDO
    {
        public function prepare(string $query, array $options = []): PDOStatement|false
        {
            if (str_contains($query, 'u.role AS staff_role')) {
                file_put_contents(APP_ROOT . '/eligibility-reads', "1\n", FILE_APPEND);
                if (getenv('MP_FRONTERA_FIXTURE_REPLACE_SETTINGS') === '1') {
                    file_put_contents(APP_ROOT . '/config/config.php', "\n// Changed during the optional read.\n", FILE_APPEND);
                }
            }
            if (str_ends_with($query, ' FOR UPDATE')) {
                $query = substr($query, 0, -11);
            }
            return parent::prepare($query, $options);
        }
    }

    function db(): PDO
    {
        static $pdo = null;
        if ($pdo === null) {
            $pdo = new FronteraHeartbeatTestPdo('sqlite:' . APP_ROOT . '/fixture.sqlite', null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]);
            $pdo->sqliteCreateFunction('NOW', static fn(): string =>
                gmdate('Y-m-d H:i:s', time() - (getenv('MP_FRONTERA_FIXTURE_STALE_HEARTBEAT') === '1' ? 1800 : 0)), 0);
        }
        return $pdo;
    }

    PHP;
    frontera_fixture_replace($source, $root, 'lib/bootstrap.php', 'function db(): PDO', 'function cfg(', $testDb);

    $pdo = frontera_fixture_db($root);
    frontera_fixture_seed($pdo);
    foreach (['agent_version', 'last_user', 'public_ip', 'rustdesk_version', 'rustdesk_status_json', 'capabilities_json', 'modules_json'] as $column) {
        $pdo->exec("ALTER TABLE agents ADD COLUMN $column TEXT");
    }
    $pdo->exec('CREATE TABLE jobs (agent_id INTEGER, status TEXT, job_type TEXT)');
    $send = static fn(bool $stale = false, array $input = []): array => frontera_heartbeat_request($root, FRONTERA_FIXTURE_BEARER, $stale, $input);

    $pilot = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42];
    $frontera = ['origin' => 'https://fixture.invalid', 'secret' => str_repeat('a', 64),
        'managed_preview' => true, 'managed_pilot' => $pilot];
    $generation = static fn(string $bearer): int => hexdec(substr(hash('sha256', implode("\n", [
        'milepost-frontera-generation-v1', 11, 23, 31, hash('sha256', $bearer),
    ])), 0, 15)) + 1;
    $exact = static fn(string $bearer): array => ['contract' => 'frontera-managed-v1', 'generation' => $generation($bearer), 'ttl_seconds' => 90];

    if ($emitWindowsPilot) {
        $frames = frontera_heartbeat_windows_envelopes($root, $pdo, $frontera, $pilot, $generation(FRONTERA_FIXTURE_BEARER));
        fwrite(STDOUT, $frames);
        return;
    }

    frontera_fixture_configure($root);
    $baseline = $send();
    frontera_heartbeat_check(($baseline['ok'] ?? null) === true && ($baseline['agent_id'] ?? null) === 31
        && !array_key_exists('frontera', $baseline), 'The unconfigured core heartbeat keeps its base response and integer agent ID');

    frontera_fixture_configure($root, $frontera);
    $offered = $send();
    frontera_heartbeat_check(($offered['frontera'] ?? null) === $exact(FRONTERA_FIXTURE_BEARER)
        && array_diff_key($offered, ['frontera' => true]) === $baseline,
        'The exact enrolled cohort adds only its generation and 90-second discovery contract');

    foreach ([
        'Missing cohort' => ['managed_pilot' => null],
        'Preview off' => ['managed_preview' => false],
        'Truthy string preview' => ['managed_preview' => 'true'],
        'Noninteger cohort' => ['managed_pilot' => array_replace($pilot, ['agent_id' => '31'])],
        'Invalid staff nomination' => ['managed_pilot' => array_replace($pilot, ['staff_user_id' => 0])],
        'Other agent' => ['managed_pilot' => array_replace($pilot, ['agent_id' => 32])],
        'Other tenant' => ['managed_pilot' => array_replace($pilot, ['tenant_id' => 12])],
        'Other client' => ['managed_pilot' => array_replace($pilot, ['client_id' => 24])],
        'Unrecognized cohort field' => ['managed_pilot' => $pilot + ['other' => 1]],
        'Invalid bridge configuration' => ['origin' => 'http://fixture.invalid'],
    ] as $label => $change) {
        frontera_fixture_configure($root, array_replace($frontera, $change));
        frontera_heartbeat_check($send() === $baseline, "$label leaves the base heartbeat intact");
    }

    frontera_fixture_configure($root, $frontera);
    frontera_heartbeat_check($send(stale: true) === $baseline, 'A stale stored heartbeat cannot advertise the pilot');
    frontera_heartbeat_check(!array_key_exists('frontera', $send(input: ['isolated' => true])),
        'A heartbeat reporting isolation receives no offer');
    frontera_heartbeat_check(!array_key_exists('frontera', $send()), 'An already isolated device receives no offer');
    frontera_heartbeat_check(!array_key_exists('frontera', $send(input: ['isolated' => false])),
        'The heartbeat authenticated while isolated cannot advertise the pilot');
    frontera_heartbeat_check(($send()['frontera'] ?? null) === $exact(FRONTERA_FIXTURE_BEARER),
        'A fresh heartbeat can advertise the pilot after isolation ends');

    $pdo->exec('UPDATE agents SET enrolled_at = NULL WHERE id = 31');
    frontera_heartbeat_check($send() === $baseline, 'A heartbeat without a valid enrollment cannot advertise the pilot');
    $pdo->exec("UPDATE agents SET enrolled_at = '2026-01-02 03:04:05' WHERE id = 31");
    $pdo->exec('UPDATE users SET is_active = 0 WHERE id = 42');
    frontera_heartbeat_check($send() === $baseline, 'An inactive nominated technician receives no offer');
    $pdo->exec("UPDATE users SET is_active = 1, role = 'viewer' WHERE id = 42");
    frontera_heartbeat_check($send() === $baseline, 'A nominated viewer cannot authorize the pilot');
    $pdo->exec("UPDATE users SET role = 'tech' WHERE id = 42");

    $pdo->exec('ALTER TABLE users RENAME TO unavailable_users');
    frontera_heartbeat_check($send() === $baseline, 'An unavailable eligibility lookup preserves the successful base heartbeat');
    $pdo->exec('ALTER TABLE unavailable_users RENAME TO users');
    $pdo->exec("UPDATE agents SET os_name = 'Ubuntu Linux' WHERE id = 31");
    frontera_heartbeat_check(!array_key_exists('frontera', $send()), 'A non-Windows computer receives no offer');
    $pdo->exec("UPDATE agents SET os_name = 'Windows 11 Pro' WHERE id = 31");

    $pdo->exec("UPDATE tenants SET status = 'suspended' WHERE id = 11");
    $blocked = $send();
    frontera_heartbeat_check(($blocked['ok'] ?? null) === false && !array_key_exists('frontera', $blocked),
        'A suspended tenant receives no offer with its refused heartbeat');
    $pdo->exec("UPDATE tenants SET status = 'active' WHERE id = 11");

    $rotated = 'synthetic-rotated-heartbeat';
    $rotatedHash = hash('sha256', $rotated);
    // Simulate a bearer change between authentication and the optional post-commit read.
    $pdo->exec("CREATE TRIGGER fixture_rotate_bearer AFTER UPDATE OF last_seen_at ON agents WHEN NEW.id = 31
        BEGIN UPDATE agents SET auth_token_hash = '$rotatedHash' WHERE id = NEW.id; END");
    frontera_heartbeat_check($send() === $baseline, 'The authenticated heartbeat cannot publish a concurrently replaced generation');
    $pdo->exec('DROP TRIGGER fixture_rotate_bearer');
    $previous = $send();
    frontera_heartbeat_check(($previous['ok'] ?? null) === false && !array_key_exists('frontera', $previous),
        'The old bearer is refused after rotation');
    $fresh = frontera_heartbeat_request($root, $rotated);
    frontera_heartbeat_check(($fresh['frontera'] ?? null) === $exact($rotated) && $fresh['frontera']['generation'] !== $offered['frontera']['generation'],
        'Only a heartbeat authenticated with the new bearer advertises the new generation');

    $pdo->prepare('UPDATE agents SET auth_token_hash = ? WHERE id = 31')->execute([hash('sha256', FRONTERA_FIXTURE_BEARER)]);
    $settings = array_diff_key($frontera, ['managed_pilot' => true]) + ['session_pilot' => $pilot];
    $assigned = $settings + ['wfh_sessions' => true];
    $sessionOffer = static fn(string $bearer, bool $enabled): array => [
        'contract' => 'frontera-session-v1',
        'generation' => $generation($bearer),
        'ttl_seconds' => 90,
        'assigned_enabled' => $enabled,
    ];
    $reads = static function () use ($root): int {
        clearstatcache(true, $root . '/eligibility-reads');
        return count(file($root . '/eligibility-reads', FILE_IGNORE_NEW_LINES));
    };

    frontera_fixture_configure($root, $settings);
    frontera_heartbeat_check($send(input: ['frontera' => ['assigned_enabled' => true], 'staff_user_id' => 44])
        === $baseline + ['frontera' => $sessionOffer(FRONTERA_FIXTURE_BEARER, false)],
        'The session capability reuses the enrollment generation and ignores agent-supplied assignment or staff data');
    frontera_fixture_configure($root, $assigned);
    frontera_heartbeat_check($send() === $baseline + ['frontera' => $sessionOffer(FRONTERA_FIXTURE_BEARER, true)],
        'Explicit WFH configuration adds the strict bool on the exact capability response without identity, credentials, or a grant');
    foreach ([false, null, 'true', 1, []] as $notOptedIn) {
        frontera_fixture_configure($root, $settings + ['wfh_sessions' => $notOptedIn]);
        frontera_heartbeat_check($send() === $baseline + ['frontera' => $sessionOffer(FRONTERA_FIXTURE_BEARER, false)],
            'The assigned flag requires literal true and cannot come from a ' . get_debug_type($notOptedIn));
    }

    frontera_fixture_configure($root, $assigned + ['managed_pilot' => $pilot]);
    frontera_heartbeat_check($send() === $baseline + ['frontera' => $exact(FRONTERA_FIXTURE_BEARER)],
        'Both valid keys preserve only the existing proof offer with no session or assignment flag');
    foreach ([
        'Only the WFH flag' => array_diff_key($assigned, ['session_pilot' => true]),
        'Preview off' => array_replace($assigned, ['managed_preview' => false]),
        'Truthy preview string' => array_replace($assigned, ['managed_preview' => 'true']),
        'Null session pilot' => array_replace($assigned, ['session_pilot' => null]),
        'Legacy key present with null' => $assigned + ['managed_pilot' => null],
        'Legacy key present with an invalid scope' => $assigned + ['managed_pilot' => ['agent_id' => 31]],
        'A session pilot for another agent' => array_replace($assigned, ['session_pilot' => array_replace($pilot, ['agent_id' => 32])]),
        'A session pilot for another tenant' => array_replace($assigned, ['session_pilot' => array_replace($pilot, ['tenant_id' => 12])]),
        'A session pilot for another client' => array_replace($assigned, ['session_pilot' => array_replace($pilot, ['client_id' => 24])]),
        'A session pilot missing staff' => array_replace($assigned, ['session_pilot' => array_diff_key($pilot, ['staff_user_id' => true])]),
        'A session pilot with an extra field' => array_replace($assigned, ['session_pilot' => $pilot + ['additional_agent' => 32]]),
        'An invalid session bridge address' => array_replace($assigned, ['origin' => 'http://fixture.invalid']),
        'An invalid session bridge credential' => array_replace($assigned, ['secret' => str_repeat('0', 64)]),
    ] as $label => $unavailable) {
        frontera_fixture_configure($root, $unavailable);
        $before = $reads();
        frontera_heartbeat_check($send() === $baseline && $reads() === $before, "$label adds nothing and makes no eligibility read");
    }
    foreach ($pilot as $field => $value) {
        frontera_fixture_configure($root, array_replace($assigned, ['session_pilot' => array_replace($pilot, [$field => (string)$value])]));
        $before = $reads();
        frontera_heartbeat_check($send() === $baseline && $reads() === $before, "A string $field cannot nominate the session pilot");
    }

    frontera_fixture_configure($root, $assigned);
    $unrelatedBearer = bin2hex(random_bytes(32));
    $pdo->prepare("INSERT INTO agents (id, tenant_id, client_id, os_name, agent_uid, auth_token_hash, enrolled_at,
        is_archived, isolated, heartbeat_secs, hostname, display_name, os_version, local_ip, rustdesk_id, rustdesk_pass)
        SELECT 32, tenant_id, client_id, os_name, '22222222-2222-4222-8222-222222222222', ?, enrolled_at,
        is_archived, isolated, heartbeat_secs, 'OTHER-PC', 'Other device', os_version, local_ip, '', ''
        FROM agents WHERE id = 31")->execute([hash('sha256', $unrelatedBearer)]);
    $before = $reads();
    $unrelated = frontera_heartbeat_request($root, $unrelatedBearer, input: ['agent_id' => 31]);
    frontera_heartbeat_check($unrelated === array_replace($baseline, ['agent_id' => 32]) && $reads() === $before,
        'A healthy second Windows heartbeat stays ordinary even when its request claims the nominated agent ID');

    $before = $reads();
    $changed = frontera_heartbeat_request($root, FRONTERA_FIXTURE_BEARER, env: ['MP_FRONTERA_FIXTURE_REPLACE_SETTINGS' => '1']);
    frontera_heartbeat_check($changed === $baseline && $reads() === $before + 1
        && $send() === $baseline + ['frontera' => $sessionOffer(FRONTERA_FIXTURE_BEARER, true)],
        'A config revision during the current enrollment read suppresses that session offer only');

    frontera_heartbeat_check($send(stale: true) === $baseline, 'A stale heartbeat cannot announce session support');
    $before = $reads();
    $pdo->exec("UPDATE agents SET os_name = 'Ubuntu Linux' WHERE id = 31");
    $otherPlatform = $send();
    frontera_heartbeat_check(($otherPlatform['ok'] ?? null) === true && !array_key_exists('frontera', $otherPlatform)
        && $reads() === $before, 'A non-Windows heartbeat skips the session eligibility read');
    $pdo->exec("UPDATE agents SET os_name = 'Windows 11 Pro' WHERE id = 31");
    frontera_heartbeat_check(!array_key_exists('frontera', $send(input: ['isolated' => true]))
        && !array_key_exists('frontera', $send(input: ['isolated' => false]))
        && $reads() === $before && $send() === $baseline + ['frontera' => $sessionOffer(FRONTERA_FIXTURE_BEARER, true)],
        'New isolation and a heartbeat authenticated while isolated suppress session discovery');
    foreach ([
        'Wrong nominated staff role' => ['users', "role = 'viewer'", "role = 'tech'", 'id = 42'],
        'Staff in another tenant' => ['users', 'tenant_id = 12', 'tenant_id = 11', 'id = 42'],
        'Removed nominated staff' => ['users', "removed_at = '2026-02-01 00:00:00'", 'removed_at = NULL', 'id = 42'],
        'Missing current enrollment' => ['agents', 'enrolled_at = NULL', "enrolled_at = '2026-01-02 03:04:05'", 'id = 31'],
    ] as $label => [$table, $change, $restore, $where]) {
        $pdo->exec("UPDATE $table SET $change WHERE $where");
        frontera_heartbeat_check($send() === $baseline, "$label preserves the successful heartbeat without a session offer");
        $pdo->exec("UPDATE $table SET $restore WHERE $where");
    }
    $pdo->exec('ALTER TABLE users RENAME TO unavailable_users');
    frontera_heartbeat_check($send() === $baseline, 'A failed optional session eligibility lookup leaves the core response intact');
    $pdo->exec('ALTER TABLE unavailable_users RENAME TO users');

    $denied = frontera_heartbeat_request($root, 'synthetic-invalid-heartbeat');
    frontera_heartbeat_check(($denied['ok'] ?? null) === false && !array_key_exists('frontera', $denied),
        'A wrong heartbeat bearer cannot receive session capability');
    $pdo->exec("CREATE TRIGGER fixture_rotate_bearer AFTER UPDATE OF last_seen_at ON agents WHEN NEW.id = 31
        BEGIN UPDATE agents SET auth_token_hash = '$rotatedHash' WHERE id = NEW.id; END");
    frontera_heartbeat_check($send() === $baseline, 'A concurrently rotated bearer cannot announce the new session generation');
    $pdo->exec('DROP TRIGGER fixture_rotate_bearer');
    frontera_heartbeat_check(frontera_heartbeat_request($root, $rotated)
        === $baseline + ['frontera' => $sessionOffer($rotated, true)], 'The new bearer receives precisely the current session generation');
    $pdo->prepare('UPDATE agents SET auth_token_hash = ? WHERE id = 31')->execute([hash('sha256', FRONTERA_FIXTURE_BEARER)]);

    // The core HTTPS redirect is disabled only in this synthetic fixture to exercise the extra endpoint guard.
    frontera_fixture_write($root . '/config/config.php', "<?php\n\$_SERVER['HTTPS'] = 'off';\n"
        . "\$_SERVER['HTTP_X_FORWARDED_PROTO'] = getenv('MP_FRONTERA_FIXTURE_PROTO') ?: '';\nreturn "
        . var_export(['tenancy' => ['mode' => 'pool'], 'force_https' => false, 'frontera' => $assigned], true) . ';');
    $before = $reads();
    frontera_heartbeat_check($send() === $baseline && $reads() === $before, 'An insecure successful core heartbeat cannot announce Frontera');
    frontera_heartbeat_check(frontera_heartbeat_request($root, FRONTERA_FIXTURE_BEARER,
        env: ['MP_FRONTERA_FIXTURE_PROTO' => 'https, http']) === $baseline && $reads() === $before,
        'A forwarded scheme list cannot satisfy the exact HTTPS predicate');
    frontera_heartbeat_check(frontera_heartbeat_request($root, FRONTERA_FIXTURE_BEARER, env: ['MP_FRONTERA_FIXTURE_PROTO' => 'https'])
        === $baseline + ['frontera' => $sessionOffer(FRONTERA_FIXTURE_BEARER, true)], 'An exact HTTPS proxy scheme qualifies under the existing predicate');
} catch (Throwable $error) {
    if (!$emitWindowsPilot) {
        throw $error;
    }
    fwrite(STDERR, "The synthetic Windows heartbeat fixture failed.\n");
    $exitCode = 1;
} finally {
    $pdo = null;
    frontera_fixture_cleanup($root, $tempParent);
}
if (isset($exitCode)) {
    exit($exitCode);
}
