<?php
/**
 * Frontera's staff Connect menu and the real PHP handoff routes over loopback.
 *
 *   php portal/tests/frontera_launch_test.php
 *   php portal/tests/frontera_launch_test.php --go <Frontera server directory>
 *   php portal/tests/frontera_launch_test.php --serve [--go <Frontera server directory> [--foreground-status]]
 *
 * The fixture owns all data, network listeners and credentials. The optional Go test
 * exercises the real bridge with an enrolled synthetic Windows computer and an ephemeral P-256 key.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/frontera_launch_fixture.php';

function frontera_check(bool $ok, string $name): void
{
    if (!$ok) {
        throw new RuntimeException($name);
    }
    echo "PASS  $name\n";
}

/** @return array{status:int,headers:array<string,string>,body:string} */
function frontera_request(
    string $base,
    string $path,
    string $method = 'GET',
    array|string|null $fields = null,
    array $headers = [],
): array {
    $headers += ['X-Forwarded-Proto' => 'https'];
    if (is_array($fields)) {
        $headers['Content-Type'] = 'application/x-www-form-urlencoded';
        $fields = http_build_query($fields);
    }
    $lines = [];
    foreach ($headers as $key => $value) {
        $lines[] = "$key: $value";
    }
    $context = stream_context_create(['http' => [
        'method' => $method,
        'header' => implode("\r\n", $lines),
        'content' => $fields ?? '',
        'ignore_errors' => true,
        'follow_location' => 0,
        'timeout' => 5,
    ]]);
    $body = file_get_contents($base . $path, false, $context);
    if ($body === false || preg_match('/^HTTP\/\S+\s+(\d{3})/', $http_response_header[0] ?? '', $match) !== 1) {
        throw new RuntimeException("No fixture response for $method $path");
    }
    $responseHeaders = [];
    foreach (array_slice($http_response_header, 1) as $line) {
        if (str_contains($line, ':')) {
            [$key, $value] = explode(':', $line, 2);
            $responseHeaders[strtolower($key)] = trim($value);
        }
    }
    return ['status' => (int)$match[1], 'headers' => $responseHeaders, 'body' => $body];
}

function frontera_read_html(array $reply): DOMXPath
{
    $doc = new DOMDocument();
    if ($reply['status'] < 200 || $reply['status'] >= 300 || !$doc->loadHTML($reply['body'], LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING)) {
        throw new RuntimeException('Expected a successful fixture HTML response (received ' . $reply['status'] . ')');
    }
    return new DOMXPath($doc);
}

function frontera_is_private(array $reply): bool
{
    return str_contains($reply['headers']['cache-control'] ?? '', 'no-store')
        && ($reply['headers']['referrer-policy'] ?? '') === 'no-referrer'
        && !isset($reply['headers']['location']);
}

function frontera_check_unconfigured(string $base, string $root, PDO $pdo): void
{
    $html = frontera_request($base, '/fixture-head.php');
    $head = frontera_read_html($html);
    frontera_check(
        $head->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0
        && $head->evaluate('count(//form[@action="frontera.php"])') === 0.0,
        'An unconfigured service keeps the legacy RustDesk Connect link',
    );

    // A configured but invalid service exercises the disabled choice without reaching a network peer.
    frontera_fixture_configure($root, ['origin' => 'http://127.0.0.1:0/path', 'secret' => str_repeat('a', 64)]);
    $html = frontera_request($base, '/fixture-head.php');
    $head = frontera_read_html($html);
    $menu = '//details[.//*[@id="cp-frontera-state"]]';
    frontera_check(
        $head->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0
        && $head->evaluate('count(' . $menu . '//button[@disabled and contains(normalize-space(), "Frontera")])') === 1.0
        && str_contains($html['body'], 'Frontera is not available on this computer right now.'),
        'The unavailable Frontera choice leaves RustDesk as the Connect button',
    );
    foreach ([
        'Mac' => ['/fixture-head.php?platform=macos', []],
        'viewer' => ['/fixture-head.php', ['X-Fixture-User' => 'viewer']],
    ] as $name => [$path, $headers]) {
        $other = frontera_read_html(frontera_request($base, $path, headers: $headers));
        frontera_check($other->evaluate('count(' . $menu . ')') === 0.0
            && $other->evaluate('count(//a[@href="remote.php?id=31"])') >= 1.0,
            "$name retains the existing remote-access action");
    }
    frontera_check(!str_contains($html['body'], '127.0.0.1:0/path')
        && !str_contains($html['body'], 'sample-rustdesk-password') && !str_contains($html['body'], '444555666'),
        'The Connect menu keeps the service address and RustDesk credentials out of the markup');

    $fields = ['action' => 'connect', 'csrf' => 'frontera-fixture-csrf', 'id' => '31', 'target' => str_repeat('b', 64)];
    $viewerFields = array_replace($fields, ['action' => 'viewer', 'attempt' => str_repeat('c', 32)]);
    $invalid = [
        'GET' => ['GET', null, [], 405],
        'a viewer request without JSON Accept' => ['POST', $viewerFields, [], 406],
        'a viewer request without managed preview' => ['POST', $viewerFields, ['Accept' => 'application/json'], 503],
        'no CSRF token' => ['POST', array_diff_key($fields, ['csrf' => true]), [], 403],
        'array CSRF token' => ['POST', array_replace($fields, ['csrf' => ['wrong']]), [], 403],
        'non-staff user' => ['POST', $fields, ['X-Fixture-User' => 'viewer'], 403],
        'missing computer ID' => ['POST', array_diff_key($fields, ['id' => true]), [], 400],
        'array computer ID' => ['POST', array_replace($fields, ['id' => ['31']]), [], 400],
        'out-of-range computer ID' => ['POST', array_replace($fields, ['id' => (string)PHP_INT_MAX . '1']), [], 400],
        'partially numeric ID' => ['POST', array_replace($fields, ['id' => '31x']), [], 400],
        'missing target' => ['POST', array_diff_key($fields, ['target' => true]), [], 400],
        'agent ID in the query only' => ['POST', array_diff_key($fields, ['id' => true]), [], 400],
    ];
    foreach ($invalid as $label => [$method, $data, $headers, $status]) {
        $path = $label === 'agent ID in the query only' ? '/frontera.php?id=31' : '/frontera.php';
        $reply = frontera_request($base, $path, $method, $data, $headers);
        frontera_check($reply['status'] === $status && frontera_is_private($reply),
            "The staff route rejects $label privately (received {$reply['status']})");
    }

    $plain = frontera_request($base, '/frontera.php', 'POST', $fields, ['X-Forwarded-Proto' => 'http']);
    frontera_check($plain['status'] === 400 && frontera_is_private($plain), 'The staff POST over plain HTTP is refused');
    $anonymous = frontera_request($base, '/frontera.php', 'POST', $fields, ['X-Fixture-User' => 'anonymous']);
    frontera_check($anonymous['status'] === 401 || ($anonymous['status'] === 302
        && ($anonymous['headers']['location'] ?? '') === 'login.php'), 'The handoff requires a staff login');

    $api = frontera_request($base, '/api/frontera.php', 'POST', '{"op":"poll"}', ['Content-Type' => 'application/json']);
    frontera_check($api['status'] === 401, 'The agent route requires an existing enrollment bearer');
    $denied = frontera_request($base, '/frontera.php', 'POST', $fields);
    frontera_check($denied['status'] === 503 && frontera_is_private($denied)
        && (int)$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 0,
        'Invalid service configuration grants nothing and creates no Connect audit');
}

function frontera_check_preview_policy(string $base, string $root): void
{
    global $CONFIG;
    require_once $root . '/lib/bootstrap.php';
    require_once $root . '/lib/frontera_bridge.php';

    $previous = $CONFIG;
    $preview = ['origin' => 'http://127.0.0.1:1', 'secret' => str_repeat('a', 64), 'managed_preview' => true];
    $nomination = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42];
    try {
        $CONFIG['frontera'] = $preview;
        frontera_check(mp_frontera_bridge_config() === $preview, 'An explicit synthetic preview can still use media');
        $CONFIG['frontera']['managed_pilot'] = $nomination;
        frontera_check(mp_frontera_bridge_config() === array_replace($preview, ['managed_preview' => false]),
            'A nominated pilot keeps the verification bridge and disables media');
        $CONFIG['frontera']['managed_pilot'] = null;
        frontera_check((mp_frontera_bridge_config()['managed_preview'] ?? null) === false,
            'A malformed nomination cannot enable the synthetic media path');
    } finally {
        $CONFIG = $previous;
    }

    frontera_fixture_configure($root, $preview + ['managed_pilot' => $nomination]);
    $reply = frontera_request($base, '/frontera.php', 'POST', [
        'action' => 'viewer', 'csrf' => 'frontera-fixture-csrf', 'id' => '31',
        'target' => str_repeat('b', 64), 'attempt' => str_repeat('c', 32),
    ], ['Accept' => 'application/json']);
    frontera_check($reply['status'] === 503 && frontera_is_private($reply)
        && json_decode($reply['body'], true) === ['state' => 'unavailable'],
        'A staff viewer request cannot open media for a nominated Windows pilot');
}

function frontera_check_stop_replies(string $base, string $root, PDO $pdo): void
{
    // A separate disposable listener lets the actual PHP route/cURL client see malformed peer responses.
    $peerRoot = $root . '/stop-peer';
    if (!mkdir($peerRoot . '/public', 0700, true) || !mkdir($peerRoot . '/sessions', 0700)) {
        throw new RuntimeException('Could not create the Stop response fixture');
    }
    frontera_fixture_write($peerRoot . '/public/index.php', <<<'PHP'
        <?php
        $request = json_decode(file_get_contents('php://input', false, null, 0, 2048), true);
        if (($_SERVER['REQUEST_URI'] ?? null) !== '/v1/milepost'
            || ($_SERVER['HTTP_AUTHORIZATION'] ?? null) !== 'Bearer ' . str_repeat('a', 64)) {
            http_response_code(404);
            exit;
        }
        header('Content-Type: application/json');
        if (($request['op'] ?? null) === 'status') {
            echo json_encode(['state' => 'ready', 'binding' => str_repeat('b', 64)]);
            exit;
        }
        $reply = json_decode(file_get_contents(dirname(__DIR__) . '/reply.json'), true);
        usleep($reply['delay_ms'] * 1000);
        http_response_code($reply['status']);
        echo $reply['body'];
        PHP);
    [$peer, $origin] = frontera_fixture_start($peerRoot);
    $before = (int)$pdo->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
    try {
        frontera_fixture_configure($root, ['origin' => $origin, 'secret' => str_repeat('a', 64)]);
        $head = frontera_read_html(frontera_request($base, '/fixture-head.php'));
        $fields = ['action' => 'stop', 'attempt' => str_repeat('c', 32)];
        foreach (['id', 'csrf', 'target'] as $name) {
            $fields[$name] = $head->evaluate('string(//form[@action="frontera.php"]//input[@name="' . $name . '"]/@value)');
        }
        $configureReply = static function (string $body, int $status = 200, int $delayMs = 0) use ($peerRoot): void {
            frontera_fixture_write($peerRoot . '/reply.json', json_encode([
                'body' => $body, 'status' => $status, 'delay_ms' => $delayMs,
            ], JSON_THROW_ON_ERROR));
        };
        $confirmed = 'The remote computer confirmed that the session ended.';
        $uncertain = 'Milepost could not confirm that the session ended on the remote computer.';
        $lastAudit = $before;
        foreach ([
            'a definitive receipt beyond the normal cURL deadline' => ['{"state" : "stop_confirmed"}', 200, 1800, 200,
                'Frontera stop confirmed', $confirmed, 'frontera_stop_confirmed'],
            'legacy cancellation' => ['{"state":"stopped"}', 200, 0, 200,
                'Frontera stopped', 'The connection request was cancelled.', 'frontera_request_cancelled'],
            'an absent host receipt' => ['{"state":"stop_unconfirmed"}', 200, 0, 503,
                'Frontera stop unconfirmed', $uncertain, 'frontera_stop_unconfirmed'],
            'a reply with extra fields' => ['{"state":"stop_confirmed","session":"fixture-must-not-appear"}', 200, 0, 503,
                'Frontera stop unconfirmed', $uncertain, 'frontera_stop_unconfirmed'],
            'an ambiguous duplicate state' => ['{"state":"stop_unconfirmed","state":"stop_confirmed"}', 200, 0, 503,
                'Frontera stop unconfirmed', $uncertain, 'frontera_stop_unconfirmed'],
            'an unsuccessful bridge response' => ['{"state":"stop_confirmed"}', 503, 0, 503,
                'Frontera stop unconfirmed', $uncertain, 'frontera_stop_unconfirmed'],
        ] as $label => [$body, $upstream, $delayMs, $status, $title, $message, $event]) {
            $configureReply($body, $upstream, $delayMs);
            $reply = frontera_request($base, '/frontera.php', 'POST', $fields);
            $rows = $pdo->query('SELECT id, action, detail FROM audit_log WHERE id > ' . $lastAudit . ' ORDER BY id')->fetchAll();
            frontera_check(
                $reply['status'] === $status && frontera_is_private($reply) && str_contains($reply['body'], $title)
                && str_contains($reply['body'], $message)
                && str_contains($reply['body'], $confirmed) === ($event === 'frontera_stop_confirmed')
                && !str_contains($reply['body'], 'fixture-must-not-appear')
                && array_column($rows, 'action') === ['frontera_stop_requested', $event]
                && array_column($rows, 'detail') === ['', ''],
                "Stop reports and records $label accurately",
            );
            $lastAudit = (int)$rows[1]['id'];
        }

        $progress = array_replace($fields, ['action' => 'progress']);
        $configureReply('{"state":"stop_confirmed"}');
        $reply = frontera_request($base, '/frontera.php', 'POST', $progress, ['Accept' => 'application/json']);
        frontera_check($reply['status'] === 503 && json_decode($reply['body'], true) === ['state' => 'unavailable'],
            'An endpoint Stop receipt is invalid for other operations');
        $configureReply('{"state":"authorized"}', 200, 1800);
        $reply = frontera_request($base, '/frontera.php', 'POST', $progress, ['Accept' => 'application/json']);
        frontera_check($reply['status'] === 503 && json_decode($reply['body'], true) === ['state' => 'unavailable'],
            'Progress retains its shorter cURL deadline');
    } finally {
        proc_terminate($peer);
        proc_close($peer);
        // Keep the launch tests independent inside the same disposable database.
        $pdo->exec('DELETE FROM audit_log WHERE id > ' . $before);
    }
}

$goIndex = array_search('--go', $argv, true);
$goPath = $goIndex === false ? null : realpath($argv[$goIndex + 1] ?? '');
$serve = in_array('--serve', $argv, true);
$foreground = in_array('--foreground-status', $argv, true);
if ($foreground && (!$serve || $goIndex === false)) {
    fwrite(STDERR, "--foreground-status requires the disposable --serve --go fixture.\n");
    exit(2);
}
if ($foreground && !putenv('GOPROXY=off')) {
    throw new RuntimeException('Could not restrict the foreground fixture to cached Go tooling.');
}
if (($goIndex !== false && ($goPath === false || !is_file($goPath . '/go.mod')))
    || !extension_loaded('pdo_sqlite') || !extension_loaded('mbstring')
    || !class_exists(DOMDocument::class)
    || ($goPath !== null && (!extension_loaded('curl') || !extension_loaded('openssl')))) {
    fwrite(STDERR, "Requires pdo_sqlite, mbstring and DOM. Pass --go <Frontera server directory> with cURL and OpenSSL for the Go test.\n");
    exit(2);
}

$tempParent = realpath(sys_get_temp_dir());
if ($tempParent === false) {
    throw new RuntimeException('No usable temporary directory');
}
$root = $tempParent . DIRECTORY_SEPARATOR . 'mp-frontera-' . bin2hex(random_bytes(9));
if (!mkdir($root, 0700)) {
    throw new RuntimeException('Could not create the Frontera test directory');
}

$pdo = null;
$server = null;
$bridge = null;
$result = 0;
try {
    frontera_fixture_install($root);
    $pdo = frontera_fixture_db($root);
    frontera_fixture_seed($pdo);
    [$server, $base] = frontera_fixture_start($root);
    if (!$serve) {
        frontera_check_unconfigured($base, $root, $pdo);
        frontera_check_preview_policy($base, $root);
        if (extension_loaded('curl')) {
            require_once __DIR__ . '/frontera_staff_nomination_cases.php';
            frontera_check_staff_nomination($base, $root, $pdo);
            frontera_check_stop_replies($base, $root, $pdo);
        }
    }
    if ($goPath !== null) {
        require_once __DIR__ . '/frontera_launch_managed_cases.php';
        $bridge = frontera_fixture_start_bridge($root, $goPath);
        $config = $foreground ? $bridge['config'] + [
            'managed_preview' => true,
            'managed_pilot' => ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42],
        ] : $bridge['config'];
        frontera_fixture_configure($root, $config);
        if ($serve && !$foreground) {
            frontera_fixture_register_agent($base, $root);
        } elseif (!$serve) {
            frontera_check_managed($base, $root, $pdo, $config);
        }
    }
    if ($serve) {
        if ($goPath === null) {
            frontera_fixture_configure($root, ['origin' => 'http://127.0.0.1:0/path', 'secret' => str_repeat('a', 64)]);
        }
        echo "$base/fixture-head.php\n";
        echo "For form submits, add X-Forwarded-Proto: https to the local browser context. The preview closes after 50 seconds.\n";
        fflush(STDOUT);
        $stopFile = getenv('MP_FRONTERA_BROWSER_STOP_FILE');
        $closeAt = time() + 50;
        while (time() < $closeAt && proc_get_status($server)['running']) {
            if (is_string($stopFile) && $stopFile !== '') {
                clearstatcache(true, $stopFile);
                if (is_file($stopFile)) {
                    break;
                }
            }
            usleep(200_000);
        }
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'FAIL  ' . $e->getMessage() . "\n");
    if (is_file($root . '/http.log')) {
        fwrite(STDERR, implode('', array_slice(file($root . '/http.log'), -20)));
    }
    $result = 1;
    unset($e);  // The exception trace can keep a SQLite handle open on Windows.
} finally {
    if ($bridge !== null) {
        frontera_fixture_stop_bridge($root, $bridge['process']);
    }
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
    $pdo = null;
    frontera_fixture_cleanup($root, $tempParent);
}
exit($result);
