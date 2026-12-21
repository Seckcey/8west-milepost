<?php
/** Disposable SQLite and loopback HTTP fixture for the Frontera launch tests. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

const FRONTERA_FIXTURE_BEARER = 'example-enrollment-bearer';

function frontera_fixture_db(string $root): PDO
{
    return new PDO('sqlite:' . $root . '/fixture.sqlite', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
}

function frontera_fixture_seed(PDO $pdo): void
{
    $pdo->exec(<<<'SQL'
        CREATE TABLE tenants (id INTEGER PRIMARY KEY, slug TEXT, status TEXT);
        INSERT INTO tenants VALUES (11, 'north', 'active'), (12, 'south', 'active');

        CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT);
        INSERT INTO clients VALUES (23, 11, 'Example client'), (24, 11, 'Second client'), (25, 12, 'Other tenant');

        CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER, role TEXT, is_active INTEGER, removed_at TEXT);
        INSERT INTO users VALUES (41, 11, 'admin', 1, NULL), (42, 11, 'tech', 1, NULL),
            (43, 11, 'viewer', 1, NULL), (44, 12, 'tech', 1, NULL);

        CREATE TABLE agents (
            id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, os_name TEXT, agent_uid TEXT,
            auth_token_hash TEXT, enrolled_at TEXT, is_archived INTEGER, isolated INTEGER, last_seen_at TEXT,
            heartbeat_secs INTEGER, hostname TEXT, display_name TEXT, os_version TEXT, local_ip TEXT,
            rustdesk_id TEXT, rustdesk_pass TEXT
        );

        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY, tenant_id INTEGER, user_id INTEGER, agent_id INTEGER, action TEXT,
            detail TEXT, ip TEXT
        );
        SQL
    );
    $agent = $pdo->prepare('INSERT INTO agents VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 60, ?, ?, ?, ?, ?, ?)');
    $agent->execute([
        31, 11, 23, 'Windows 11 Pro', '11111111-1111-4111-8111-111111111111',
        hash('sha256', FRONTERA_FIXTURE_BEARER), '2026-01-02 03:04:05', gmdate('Y-m-d H:i:s'),
        'EXAMPLE-PC', 'Front desk', '10.0.26100', '192.0.2.10', '444555666', 'sample-rustdesk-password',
    ]);
}

/** Copy the real handler and its dependencies, swapping the DB and current-user entry points. */
function frontera_fixture_install(string $root): void
{
    $source = dirname(__DIR__);
    $files = [
        'lib/tenancy.php', 'lib/capabilities.php', 'lib/frontera_access.php', 'lib/frontera_bridge.php',
        'lib/render.php', 'lib/alerts.php', 'lib/policy.php', 'lib/remote_readiness.php',
        'lib/suite_managed_provider.php', 'lib/tenant_branding.php', 'lib/settings_access.php',
        'lib/screens.php', 'lib/asset_version.php', 'lib/suite_apps.php', 'lib/client_dashboard.php', 'lib/suite_preferences.php',
        'lib/suite_revocation.php', 'lib/private_file_cache.php', 'lib/trusted_jwks.php',
        'lib/ai_staff.php', 'lib/westy_stop.php', 'lib/computer_head.php', 'lib/endpoint_view.php', 'lib/scripts.php',
        'public/frontera.php', 'public/api/frontera.php', 'public/assets/css/app.css',
        'public/assets/css/endpoint.css', 'public/assets/css/computer.css', 'public/assets/w365/w365.css',
        'public/assets/css/experience.css', 'public/assets/css/onboarding-tour.css', 'public/assets/vendor/driver/driver.css',
        'public/assets/js/confirm.js', 'public/assets/js/app.js', 'public/assets/w365/w365-launcher.js',
        'public/assets/img/favicon.ico', 'public/assets/img/apple-touch-icon.png',
        'public/assets/brand/milepost-logo-horizontal-transparent-20260909.png',
    ];

    foreach ($files as $path) {
        $dir = $root . '/' . dirname($path);
        if ((!is_dir($dir) && !mkdir($dir, 0700, true)) || !copy($source . '/' . $path, $root . '/' . $path)) {
            throw new RuntimeException("Could not copy $path into the test fixture");
        }
    }
    if (!mkdir($root . '/config', 0700) || !mkdir($root . '/sessions', 0700)) {
        throw new RuntimeException('Could not create the fixture config and session directories');
    }
    frontera_fixture_configure($root);
    if (!copy(__DIR__ . '/frontera_launch_view.php', $root . '/public/fixture-head.php')) {
        throw new RuntimeException('Could not stage the head preview');
    }

    $db = <<<'PHP'
    function db(): PDO
    {
        static $pdo;
        return $pdo ??= new PDO('sqlite:' . APP_ROOT . '/fixture.sqlite', null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }

    PHP;
    $user = <<<'PHP'
    function current_user(): ?array
    {
        session_start_secure();
        $_SESSION['csrf'] = 'frontera-fixture-csrf';
        return match ($_SERVER['HTTP_X_FIXTURE_USER'] ?? 'tech') {
            'tech' => ['id' => 42, 'tenant_id' => 11, 'role' => 'tech'],
            'admin' => ['id' => 41, 'tenant_id' => 11, 'role' => 'admin'],
            'viewer' => ['id' => 43, 'tenant_id' => 11, 'role' => 'viewer'],
            'foreign' => ['id' => 44, 'tenant_id' => 12, 'role' => 'tech'],
            default => null,
        };
    }

    PHP;
    // The unchanged bootstrap and auth functions hold the audit, transport and CSRF behavior under test.
    frontera_fixture_replace($source, $root, 'lib/bootstrap.php', 'function db(): PDO', 'function cfg(', $db);
    frontera_fixture_replace($source, $root, 'lib/auth.php', 'function current_user(): ?array', 'function suite_sso_claims(', $user);
}

function frontera_fixture_replace(string $source, string $root, string $path, string $from, string $to, string $replacement): void
{
    $text = file_get_contents($source . '/' . $path);
    $start = $text === false ? false : strpos($text, $from);
    $end = $start === false ? false : strpos($text, $to, $start);
    if ($start === false || $end === false || $start >= $end) {
        throw new RuntimeException("Could not locate the fixture seam in $path");
    }
    frontera_fixture_write($root . '/' . $path, substr_replace($text, $replacement, $start, $end - $start));
}

function frontera_fixture_write(string $path, string $text): void
{
    if (file_put_contents($path, $text) === false) {
        throw new RuntimeException('Could not write a fixture file');
    }
}

function frontera_fixture_configure(string $root, ?array $broker = null): void
{
    $config = ['tenancy' => ['mode' => 'pool'], 'force_https' => true];
    if ($broker !== null) {
        $config['frontera'] = $broker;
    }
    frontera_fixture_write($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';');
}

/** @return array{resource, string} */
function frontera_fixture_start(string $root): array
{
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    if ($listener === false) {
        throw new RuntimeException('Could not allocate a loopback port');
    }
    $address = stream_socket_get_name($listener, false);
    fclose($listener);
    if ($address === false) {
        throw new RuntimeException('Could not read the loopback address');
    }

    $php = [PHP_BINARY];
    if (PHP_OS_FAMILY === 'Windows' && php_ini_loaded_file() === false) {
        // Match the modules loaded by the Windows php -n test invocation.
        $php = [...$php, '-n', '-d', 'extension_dir=' . ini_get('extension_dir'),
            '-d', 'extension=pdo_sqlite', '-d', 'extension=mbstring'];
        if (extension_loaded('curl')) {
            $php = [...$php, '-d', 'extension=curl'];
        }
    }
    // Check the route's cache headers independently of PHP's automatic session cache limiter.
    $command = [...$php, '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', 'session.save_path=' . $root . '/sessions',
        '-d', 'session.cache_limiter=', '-d', 'opcache.enable=0', '-d', 'opcache.enable_cli=0',
        '-S', $address, '-t', $root . '/public'];
    $server = proc_open($command, [
        0 => ['pipe', 'r'],
        1 => ['file', $root . '/http.log', 'a'],
        2 => ['file', $root . '/http.log', 'a'],
    ], $pipes, $root);
    if (!is_resource($server)) {
        throw new RuntimeException('Could not start the Frontera HTTP fixture');
    }
    fclose($pipes[0]);
    for ($attempt = 0; $attempt < 50 && proc_get_status($server)['running']; ++$attempt) {
        $socket = @stream_socket_client('tcp://' . $address, $errno, $error, 0.1);
        if ($socket !== false) {
            fclose($socket);
            return [$server, 'http://' . $address];
        }
        usleep(20_000);
    }
    proc_terminate($server);
    proc_close($server);
    throw new RuntimeException('The Frontera HTTP fixture did not start: ' . file_get_contents($root . '/http.log'));
}

function frontera_fixture_cleanup(string $root, string $tempParent): void
{
    $real = realpath($root);
    if ($real === false || dirname($real) !== $tempParent || !str_starts_with(basename($real), 'mp-frontera-')) {
        throw new RuntimeException('Refusing to remove a path outside the fixture directory');
    }
    $paths = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($paths as $path) {
        if ($path->isDir() && !$path->isLink()) {
            rmdir($path->getPathname());
        } else {
            unlink($path->getPathname());
        }
    }
    rmdir($real);
}
