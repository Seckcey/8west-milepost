<?php
/** Disposable Safeharbor + Milepost + Frontera browser fixture, started by the opt-in WFH runner. */
declare(strict_types=1);

function frontera_wfh_browser_replace(string $file, string $needle, string $replacement): void
{
    $body = file_get_contents($file);
    if ($body === false || substr_count($body, $needle) !== 1) {
        throw new RuntimeException('A Safeharbor fixture injection point changed');
    }
    frontera_fixture_write($file, str_replace($needle, $replacement, $body));
}

function frontera_wfh_browser_stage_safeharbor(string $app, string $runtime, string $milepost, array $scope): void
{
    foreach (['lib', 'config', 'sessions', 'public/portal', 'public/assets/css', 'public/assets/js', 'public/assets/brand', 'public/assets/img'] as $dir) {
        if (!mkdir($runtime . '/' . $dir, 0700, true)) {
            throw new RuntimeException('Could not create the disposable Safeharbor app');
        }
    }
    $files = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($app . '/lib', FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST,
    );
    foreach ($files as $file) {
        if ($file->isLink()) throw new RuntimeException('Unexpected symlink in the Safeharbor lib fixture');
        $target = $runtime . '/lib/' . $files->getSubPathname();
        if (!($file->isDir() ? mkdir($target, 0700) : copy($file->getPathname(), $target))) {
            throw new RuntimeException('Could not copy the Safeharbor fixture library');
        }
    }
    foreach ([
        'portal/devices.php', 'portal/frontera.php',
        'assets/css/app.css', 'assets/css/portal.css', 'assets/css/portal-devices.css', 'assets/css/portal-workspace.css',
        'assets/js/portal-frontera.js', 'assets/js/portal-westy.js', 'assets/js/portal-computer-time.js', 'assets/js/portal-desktop.js',
        'assets/img/westy-avatar.png',
    ] as $file) {
        if (!copy($app . '/public/' . $file, $runtime . '/public/' . $file)) {
            throw new RuntimeException('Could not copy an original Safeharbor controller or asset');
        }
    }

    $config = [
        'app_env' => 'dev', 'force_https' => true,
        'portal' => [
            'enabled' => true, 'cookie_secure' => false, 'issuer' => 'https://identity.fixture.invalid',
            'client_id' => 'fixture', 'client_secret' => bin2hex(random_bytes(32)),
            'redirect_uri' => 'https://identity.fixture.invalid/portal/callback.php',
            'revocation_cache_dir' => $runtime . '/sessions',
        ],
        'portal_devices' => [
            'enabled' => true, 'wfh_preview_enabled' => true, 'wfh_sessions_enabled' => true,
            'endpoint' => 'https://support.8westit.com/api/svc/customer_portal.php', 'secret' => cfg('customer_portal')['secret'],
        ],
        'wfh_test' => ['milepost' => $milepost, 'subject' => $scope['subject'], 'version' => $scope['session_version']],
    ];
    frontera_fixture_write($runtime . '/config/config.php', '<?php return ' . var_export($config, true) . ';');

    // Substitute storage in the copied runtime. The normal binding and scope queries run on seeded SQLite rows.
    frontera_fixture_replace($app, $runtime, 'lib/bootstrap.php', 'function db(): PDO', '/** Config read with dot paths:', <<<'PHP'
        function db(): PDO
        {
            static $pdo;
            return $pdo ??= new PDO('sqlite:' . APP_ROOT . '/fixture.sqlite', null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]);
        }

        PHP);
    $db = new PDO('sqlite:' . $runtime . '/fixture.sqlite', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $db->exec(<<<'SQL'
        CREATE TABLE tenants (id INTEGER, slug TEXT);
        CREATE TABLE clients (id INTEGER, tenant_id INTEGER, name TEXT);
        CREATE TABLE customer_portal_bindings (
            id INTEGER, identity_tenant_slug TEXT, tenant_id INTEGER, client_id INTEGER, status TEXT,
            prepared_by_user_id INTEGER, prepared_at TEXT, last_changed_by_user_id INTEGER, status_changed_at TEXT, status_reason TEXT
        );
        CREATE TABLE suite_customer_sync_bindings (tenant_id INTEGER, client_id INTEGER, customer_id TEXT, status TEXT);
        INSERT INTO tenants VALUES (11, 'north');
        INSERT INTO clients VALUES (23, 11, 'Example customer');
        INSERT INTO customer_portal_bindings VALUES (1, 'alpha', 11, 23, 'active', NULL, NULL, NULL, NULL, NULL);
        SQL);
    $db->prepare("INSERT INTO suite_customer_sync_bindings VALUES (11, 23, ?, 'active')")->execute([$scope['customer_id']]);
    $db = null;

    // The original OIDC client validates the offline issuer feed. Any other issuer HTTP is refused locally.
    frontera_wfh_browser_replace($runtime . '/lib/portal_auth.php',
        "], new PhpSessionAttemptStore('_safeharbor_portal_oidc_attempts'));", <<<'PHP'
        ], new PhpSessionAttemptStore('_safeharbor_portal_oidc_attempts'), new class implements \EightWest\Id\HttpClient {
            public function send(string $method, string $url, array $headers = [], string $body = '',
                int $maxBytes = 1048576): \EightWest\Id\HttpResponse
            {
                if ($method !== 'POST' || $url !== 'https://identity.fixture.invalid/oauth/revocations.php') {
                    throw new \EightWest\Id\ProtocolException('The fixture provides only the offline authorization feed.');
                }
                return new \EightWest\Id\HttpResponse(200, json_encode([
                    'generated_at' => gmdate('Y-m-d\TH:i:s\Z'), 'count' => 0, 'revoked' => [],
                    'authorization_count' => 1, 'authorizations' => [[
                        'sub' => cfg('wfh_test.subject'), 'session_version' => cfg('wfh_test.version'),
                    ]],
                ], JSON_THROW_ON_ERROR));
            }
        }, new \EightWest\Id\MemoryRevocationCache());
        PHP);

    // Keep portal_devices_request and its signature generation intact. The test transport forwards exact bytes
    // to the disposable Milepost route, and cannot contact the configured production hostname.
    frontera_fixture_replace($app, $runtime, 'lib/portal_devices.php', 'function portal_devices_transport(',
        'function portal_devices_request(', <<<'PHP'
        function portal_devices_transport(string $endpoint, string $body, array $headers): array
        {
            $origin = cfg('wfh_test.milepost');
            if ($endpoint !== PORTAL_DEVICES_ENDPOINT || !is_string($origin)
                || preg_match('~\Ahttp://127\.0\.0\.1:[1-9][0-9]{0,4}\z~', $origin) !== 1) {
                throw new PortalDevicesException('service_unavailable');
            }
            $context = stream_context_create(['http' => [
                'method' => 'POST', 'header' => [...$headers, 'X-Forwarded-Proto: https'], 'content' => $body,
                'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 6,
            ]]);
            $response = @file_get_contents($origin . '/api/svc/customer_portal.php', false, $context, 0, 8193);
            if ($response === false || strlen($response) > 8192
                || preg_match('/\AHTTP\/\S+ (\d{3})/', $http_response_header[0] ?? '', $match) !== 1) {
                throw new PortalDevicesException('service_unavailable');
            }
            return ['status' => (int)$match[1], 'body' => $response];
        }

        PHP);

    frontera_fixture_write($runtime . '/public/portal/_wfh_fixture_signin.php', <<<'PHP'
        <?php
        require_once __DIR__ . '/../../lib/bootstrap.php';
        require_once __DIR__ . '/../../lib/portal_auth.php';
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
            http_response_code(404);
            exit;
        }
        portal_session_start();
        $_SESSION[PORTAL_SESSION_KEY] = [
            'subject' => cfg('wfh_test.subject'), 'session_version' => cfg('wfh_test.version'),
            'identity_tenant_slug' => 'alpha', 'role' => 'client_staff', 'display_name' => 'Example employee',
            'binding_id' => 1, 'tenant_id' => 11, 'client_id' => 23, 'issued_at' => time(), 'expires_at' => time() + 300,
        ];
        portal_csrf_token();
        session_write_close();
        header('Cache-Control: no-store');
        http_response_code(204);
        PHP);
}

/** @param list<string> $reserved @return array{staff:string,employee:string,host:string} */
function frontera_wfh_browser_relay_origins(string $root, array $reserved): array
{
    $path = $root . '/wfh-relay.json';
    $payload = is_file($path) && !is_link($path) ? file_get_contents($path, false, null, 0, 513) : false;
    if (!is_string($payload) || strlen($payload) > 512) {
        throw new RuntimeException('The WFH relay route record is missing or invalid');
    }
    $routes = json_decode($payload, true, 4, JSON_THROW_ON_ERROR);
    if (!is_array($routes) || count($routes) !== 3 || array_diff(['staff', 'employee', 'host'], array_keys($routes))) {
        throw new RuntimeException('The WFH relay route record has unexpected fields');
    }
    $origins = [...$reserved, ...array_values($routes)];
    foreach ($origins as $origin) {
        if (!is_string($origin) || preg_match('~\Ahttp://127\.0\.0\.1:([1-9][0-9]{0,4})\z~', $origin, $match) !== 1
            || (int) $match[1] > 65535) {
            throw new RuntimeException('Each WFH fixture origin must be canonical IPv4 loopback');
        }
    }
    if (count($origins) !== count(array_unique($origins))) {
        throw new RuntimeException('The WFH relay, admin and PHP listeners must have distinct origins');
    }
    return $routes;
}

function frontera_wfh_browser_fixture(string $root, PDO $pdo, Closure $configure, array $scope, array $grant,
    string $goDir, string $safeApp, string $control): void
{
    require_once __DIR__ . '/frontera_launch_managed_cases.php';
    $milepost = $safeharbor = $broker = null;
    $relay = getenv('MP_FRONTERA_TEST_RELAY') === '1';
    $stage = 'Milepost startup';
    try {
        [$milepost, $agentOrigin] = frontera_fixture_start($root);
        $stage = 'Safeharbor staging';
        $runtime = $root . '/safeharbor';
        frontera_wfh_browser_stage_safeharbor($safeApp, $runtime, $agentOrigin, $scope);
        $stage = 'Safeharbor startup';
        [$safeharbor, $portalOrigin] = frontera_fixture_start($runtime);
        putenv('GOPROXY=off');
        putenv('MP_FRONTERA_TEST_WFH=1');
        putenv($relay ? 'MP_FRONTERA_TEST_RELAY=1' : 'MP_FRONTERA_TEST_RELAY');
        $stage = 'Go startup';
        $broker = frontera_fixture_start_bridge($root, $goDir, [
            'portal_origin' => $portalOrigin, 'web_dir' => dirname($goDir) . '/web/dist',
        ]);
        $bridge = $broker['config'] + ['wfh_sessions' => true];
        $endpoints = ['browser' => $bridge['origin'], 'agent' => $agentOrigin];
        if ($relay) {
            $stage = 'Go relay routing';
            $routes = frontera_wfh_browser_relay_origins($root, [$agentOrigin, $portalOrigin, $bridge['origin']]);
            $endpoints = ['browser' => $routes['employee'], 'agent' => $agentOrigin,
                'host' => $routes['host'], 'staff' => $routes['staff']];
        }
        $configure([$grant], $bridge);
        $pdo->exec("UPDATE agents SET last_seen_at=datetime('now') WHERE id=31");
        echo json_encode($endpoints, JSON_THROW_ON_ERROR) . "\n";
        fflush(STDOUT);

        $stage = 'fixture lifetime';
        $deadline = microtime(true) + 100;
        $revoked = false;
        while (microtime(true) < $deadline) {
            clearstatcache();
            if (is_file($control . '/stop')) return;
            foreach ([$milepost, $safeharbor, $broker['process']] as $worker) {
                if (!proc_get_status($worker)['running']) {
                    throw new RuntimeException('A disposable WFH worker exited early');
                }
            }
            if (!$revoked && is_file($control . '/remove-assignment')) {
                $configure([], $bridge);
                $revoked = true;
            }
            usleep(50_000);
        }
        throw new RuntimeException('The WFH browser fixture expired');
    } catch (Throwable) {
        throw new RuntimeException('WFH browser worker failed during ' . $stage . '.');
    } finally {
        try {
            if ($broker !== null) frontera_fixture_stop_bridge($root, $broker['process']);
        } finally {
            foreach ([$safeharbor, $milepost] as $worker) {
                if (is_resource($worker)) {
                    proc_terminate($worker);
                    proc_close($worker);
                }
            }
        }
    }
}
