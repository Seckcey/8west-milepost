<?php
/** Exercise the signed customer route and its current reference lookup with a disposable database. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
if (!extension_loaded('pdo_sqlite') || !extension_loaded('mbstring') || PHP_INT_SIZE < 8) {
    fwrite(STDERR, "The Frontera WFH test needs 64-bit PHP CLI with pdo_sqlite and mbstring.\n");
    exit(2);
}
define('MP_AUTH_HERMETIC_TEST', true);
require_once __DIR__ . '/frontera_launch_fixture.php';

const FRONTERA_WFH_FEED_SECRET = 'Synthetic Frontera authorization feed signing key';

if (($argv[1] ?? null) === '--signed-route') {
    $root = realpath($argv[2] ?? '');
    if ($root === false || dirname($root) !== realpath(sys_get_temp_dir())
        || !str_starts_with(basename($root), 'mp-frontera-wfh-')) {
        exit(2);
    }
    $wire = json_decode(stream_get_contents(STDIN), true, 8, JSON_THROW_ON_ERROR);
    $GLOBALS['frontera_wfh_cli_body'] = $wire['body'];
    $_SERVER = $wire['server'];
    ob_start();
    register_shutdown_function(static function (): void {
        $body = json_decode(ob_get_clean(), true, 12, JSON_THROW_ON_ERROR);
        echo json_encode([http_response_code() ?: 200, $body], JSON_THROW_ON_ERROR);
    });
    require $root . '/public/api/svc/customer_portal.php';
    exit;
}

function frontera_wfh_check(bool $ok, string $label): void
{
    if (!$ok) {
        throw new RuntimeException($label);
    }
    echo "PASS  $label\n";
}

function frontera_wfh_route_test(string $root, array $scope, array $input = [], ?string $nonce = null, bool $tamper = false,
    string $action = 'wfh_devices', ?string $body = null): array
{
    $body ??= json_encode(['action' => $action, 'scope' => $scope, 'input' => $input], JSON_THROW_ON_ERROR);
    $time = (string)time();
    $nonce ??= bin2hex(random_bytes(16));
    $wire = ['body' => $tamper ? $body . ' ' : $body, 'server' => [
        'HTTPS' => 'on',
        'REQUEST_METHOD' => 'POST',
        'REQUEST_URI' => MP_CP_PATH,
        'HTTP_X_PORTAL_TIMESTAMP' => $time,
        'HTTP_X_PORTAL_NONCE' => $nonce,
        'HTTP_X_PORTAL_SIGNATURE' => hash_hmac('sha256', mp_cp_preimage($time, $nonce, $body), cfg('customer_portal')['secret']),
    ]];
    $php = [PHP_BINARY];
    if (PHP_OS_FAMILY === 'Windows' && php_ini_loaded_file() === false) {
        $php = [...$php, '-n', '-d', 'extension_dir=' . ini_get('extension_dir'), '-d', 'extension=pdo_sqlite', '-d', 'extension=mbstring'];
        if (extension_loaded('curl')) $php = [...$php, '-d', 'extension=curl'];
    }
    $proc = proc_open([...$php, __FILE__, '--signed-route', $root],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('Could not run the signed WFH route');
    }
    fwrite($pipes[0], json_encode($wire, JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($proc) !== 0 || $err !== '') {
        throw new RuntimeException('Signed WFH route fixture failed: ' . $err);
    }
    return json_decode($out, true, 12, JSON_THROW_ON_ERROR);
}

function frontera_wfh_test_feed(string $root, array $subjects, int $age = 0, ?string $revoked = null): void
{
    $now = time();
    $denials = $revoked === null ? [] : [
        ['sub' => $revoked, 'reason' => 'account_disabled', 'since' => gmdate('Y-m-d H:i:s', $now - $age)],
    ];
    $body = json_encode([
        'generated_at' => gmdate('Y-m-d\TH:i:s\Z', $now - $age),
        'count' => count($denials),
        'revoked' => $denials,
        'authorization_count' => count($subjects),
        'authorizations' => array_map(static fn(string $sub, string $version): array => ['sub' => $sub, 'session_version' => $version],
            array_keys($subjects), array_values($subjects)),
    ], JSON_THROW_ON_ERROR);
    if (!suite_revocation_write_cache($root . '/feed.json', $now, $body, hash_hmac('sha256', $body, FRONTERA_WFH_FEED_SECRET))) {
        throw new RuntimeException('Could not stage the signed authorization feed');
    }
}

function frontera_wfh_test_refused(callable $call, string $reason, int $status = 403): bool
{
    try {
        $call();
        return false;
    } catch (CustomerPortalRefused $e) {
        return $e->reason === $reason && $e->status === $status;
    }
}

function frontera_wfh_test_install(string $root, bool $cliBody = true): void
{
    $source = dirname(__DIR__);
    foreach (['lib', 'config', 'public/api/svc', 'sessions'] as $dir) {
        if (!mkdir($root . '/' . $dir, 0700, true)) {
            throw new RuntimeException('Could not create a WFH fixture directory');
        }
    }
    foreach (glob($source . '/lib/*.php') as $file) {
        if (!copy($file, $root . '/lib/' . basename($file))) {
            throw new RuntimeException('Could not stage a WFH fixture library');
        }
    }
    $route = '/public/api/svc/customer_portal.php';
    $entry = file_get_contents($source . $route);
    if ($entry === false) {
        throw new RuntimeException('Could not stage the real signed customer route');
    }
    if ($cliBody) {
        $bodyRead = "file_get_contents('php://input', false, null, 0, 4097)";
        $entry = str_replace($bodyRead, 'substr($GLOBALS["frontera_wfh_cli_body"], 0, 4097)', $entry, $count);
        if ($count !== 1) {
            throw new RuntimeException('Could not adapt the real customer route body stream for CLI');
        }
    }
    frontera_fixture_write($root . $route, $entry);
    if (!copy($source . '/public/api/frontera.php', $root . '/public/api/frontera.php')) {
        throw new RuntimeException('Could not stage the real enrolled-device route');
    }
    $testDb = <<<'PHP'
    final class FronteraWfhTestPdo extends PDO
    {
        public ?Closure $beforeDeviceQuery = null;

        public function prepare(string $query, array $options = []): PDOStatement|false
        {
            if ($this->beforeDeviceQuery !== null && str_contains($query, 'FROM agents a')) {
                $hook = $this->beforeDeviceQuery;
                $this->beforeDeviceQuery = null;
                $hook();
            }
            return parent::prepare($query, $options);
        }
    }

    function db(): PDO
    {
        return $GLOBALS['frontera_wfh_pdo'] ??= new FronteraWfhTestPdo('sqlite:' . APP_ROOT . '/fixture.sqlite', null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }

    PHP;
    frontera_fixture_replace($source, $root, 'lib/bootstrap.php', 'function db(): PDO', 'function cfg(', $testDb);
    if (!function_exists('posix_geteuid')) {
        // The real cache enforces Unix ownership. Keep the signed cache envelope and parser
        // on Windows, with file I/O restricted to the one disposable fixture cache.
        frontera_fixture_write($root . '/lib/private_file_cache.php', <<<'PHP'
        <?php
        namespace EightWest\Id\Security;

        final class PrivateFileCache
        {
            public static function read(string $path, int $max): ?string
            {
                $body = $path === APP_ROOT . '/feed.json' ? @file_get_contents($path, false, null, 0, $max + 1) : false;
                return is_string($body) && strlen($body) <= $max ? $body : null;
            }

            public static function write(string $path, string $body, int $max): bool
            {
                return $path === APP_ROOT . '/feed.json' && strlen($body) <= $max && file_put_contents($path, $body) === strlen($body);
            }
        }
        PHP);
    }
}

$goIndex = array_search('--go', $argv, true);
$goDir = $goIndex === false ? null : realpath($argv[$goIndex + 1] ?? '');
if ($goDir !== null && ($goDir === false || !is_file($goDir . '/go.mod')
    || !is_file(dirname($goDir) . '/web/dist/managed.js')
    || !extension_loaded('curl') || !extension_loaded('openssl'))) {
    fwrite(STDERR, "The optional WFH Go test needs the server module, built web assets, curl and OpenSSL.\n");
    exit(2);
}
$tempParent = realpath(sys_get_temp_dir());
if ($tempParent === false) {
    throw new RuntimeException('No temporary parent for the WFH fixture');
}
$browserIndex = array_search('--browser', $argv, true);
$safeApp = $browserIndex === false ? null : realpath($argv[$browserIndex + 1] ?? '');
$control = $browserIndex === false ? null : realpath($argv[$browserIndex + 2] ?? '');
if ($browserIndex !== false && ($goDir === null || $safeApp === false || !is_file($safeApp . '/public/portal/frontera.php')
    || $control === false || dirname($control) !== $tempParent || !str_starts_with(basename($control), 'mp-frontera-wfh-browser-'))) {
    fwrite(STDERR, "The browser fixture needs --go, the Safeharbor app directory and a disposable control directory.\n");
    exit(2);
}
$root = $tempParent . DIRECTORY_SEPARATOR . 'mp-frontera-wfh-' . bin2hex(random_bytes(9));
if (!mkdir($root, 0700)) {
    throw new RuntimeException('Could not create the WFH fixture');
}
$pdo = null;
$browserFailed = false;
try {
    if ($browserIndex !== false) {
        ini_set('display_errors', '0');
        frontera_fixture_write($control . '/runtime', (string)realpath($root));
    }
    frontera_wfh_test_install($root, cliBody: $browserIndex === false);
    $rawConfig = [
        'force_https' => true,
        'tenancy' => ['mode' => 'pool'],
        'customer_portal' => ['enabled' => true, 'secret' => bin2hex(random_bytes(32)), 'provider_slugs' => ['north', 'south']],
        'suite_sso' => [
            'issuer' => 'https://identity.fixture.invalid',
            'authorization_feed_secret' => FRONTERA_WFH_FEED_SECRET,
            'revocation_cache_path' => $root . '/feed.json',
            'session_version_mode' => 'strict',
        ],
    ];
    $configure = static function (?array $assignments = null, ?array $bridge = null) use ($root, $rawConfig): void {
        $config = $assignments === null ? $rawConfig : $rawConfig + ['frontera_wfh' => ['assignments' => $assignments]];
        if ($bridge !== null) $config['frontera'] = $bridge;
        frontera_fixture_write($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';');
        $GLOBALS['CONFIG'] = $config;
    };
    $configure();
    require $root . '/lib/bootstrap.php';
    require $root . '/lib/frontera_wfh.php';
    $config = mp_cp_config($rawConfig['customer_portal']);
    $pdo = db();
    frontera_fixture_seed($pdo);
    $pdo->exec(<<<'SQL'
        ALTER TABLE clients ADD COLUMN notes TEXT;
        ALTER TABLE clients ADD COLUMN suite_customer_id TEXT;
        CREATE TABLE managed_customer_identity_bindings (tenant_id INTEGER, suite_customer_id TEXT, identity_tenant_slug TEXT);
        CREATE TABLE service_nonces (nonce TEXT PRIMARY KEY);
        CREATE TABLE customer_subject_access (
            tenant_id INTEGER, client_id INTEGER, customer_id TEXT, reference TEXT, generation INTEGER,
            issuer_subject TEXT, identity_tenant_slug TEXT, identity_role TEXT, customer_role TEXT, status TEXT
        );
        INSERT INTO agents SELECT 32, tenant_id, client_id, os_name, agent_uid, auth_token_hash, enrolled_at, 0, 0,
            last_seen_at, heartbeat_secs, 'UNASSIGNED-PC', 'Other visible computer', os_version, local_ip, rustdesk_id, rustdesk_pass
            FROM agents WHERE id=31;
        SQL
    );
    $uuid = static fn(int $id): string => sprintf('00000000-0000-4000-8000-%012d', $id);
    foreach ([[23, 11, 'alpha'], [24, 11, 'beta'], [25, 12, 'gamma']] as [$client, $tenant, $slug]) {
        $pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=?')->execute([$uuid($client), $client]);
        $pdo->prepare('INSERT INTO managed_customer_identity_bindings VALUES (?,?,?)')->execute([$tenant, $uuid($client), $slug]);
    }
    $scope = [
        'provider_slug' => 'north', 'customer_id' => $uuid(23), 'identity_tenant_slug' => 'alpha',
        'subject' => 't9u21', 'session_version' => '1.1', 'role' => 'client_staff',
    ];
    $subjects = array_fill_keys(['t9u21', 't9u22', 't20u21', 't30u21', 't40u21', 't50u21'], '1.1');
    $read = static fn(array $s = []) => frontera_wfh_route_test($root, $s ?: $scope);
    $checkDevice = static fn(string $ref, array $s = []) => frontera_wfh_route_test(
        $root, $s ?: $scope, ['reference' => $ref], action: 'wfh_check');
    $lookup = static fn(string $reference, array $s = []) => mp_frontera_wfh_recheck($pdo, $config, $s ?: $scope, $reference);
    $ok = static fn(array $items): array => [200, ['contract' => MP_CP_CONTEXT, 'ok' => true, 'result' => ['items' => $items]]];
    $refused = static fn(int $status, string $reason): array => [$status, ['ok' => false, 'reason' => $reason]];
    $eligible = static fn(string $label): array =>
        [200, ['contract' => MP_CP_CONTEXT, 'ok' => true, 'result' => ['state' => 'eligible', 'label' => $label]]];
    $noCheck = $refused(404, 'device_unavailable');
    $empty = $ok([]);
    $unavailable = static fn(string $ref, array $s = []): bool =>
        frontera_wfh_test_refused(static fn() => $lookup($ref, $s), 'device_unavailable', 404);
    $generation = mp_frontera_device_identity($pdo->query('SELECT * FROM agents WHERE id=31')->fetch())['generation'];
    $grant = [
        'assignment_id' => str_repeat('a', 32),
        'provider_slug' => 'north', 'tenant_id' => 11, 'client_id' => 23, 'suite_customer_id' => $uuid(23),
        'agent_id' => 31, 'generation' => $generation, 'subject' => $scope['subject'],
        'actor_identity_tenant_slug' => 'alpha', 'customer_identity_tenant_slug' => 'alpha',
        'customer_role' => 'client_staff', 'membership' => null, 'expires_at' => time() + 300, 'revoked' => false,
    ];
    frontera_wfh_test_feed($root, $subjects);
    if ($browserIndex !== false) {
        require_once __DIR__ . '/frontera_wfh_browser_fixture.php';
        frontera_wfh_browser_fixture($root, $pdo, $configure, $scope, $grant, $goDir, $safeApp, $control);
        return;
    }
    frontera_wfh_check($read() === $empty && mp_da_all_devices($scope), 'Ordinary company device visibility does not create a WFH assignment');
    $configure([$grant]);
    $listed = $read();
    $ref = $listed[1]['result']['items'][0]['reference'] ?? '';
    frontera_wfh_check(preg_match('/\A[a-f0-9]{64}\z/', $ref) === 1
        && $listed === $ok([['reference' => $ref, 'label' => 'Front desk']]) && $read() === $listed,
        'Signed dispatch returns only one assigned computer, an opaque stable reference, and its label');
    $device = $lookup($ref);
    frontera_wfh_check($device['agent_id'] === 31 && $device['generation'] === $generation
        && $device['tenant_id'] === 11 && $device['client_id'] === 23 && !array_key_exists('auth_token_hash', $device),
        'Secondary server-side lookup resolves the same current assignment');
    frontera_wfh_check($checkDevice($ref) === $eligible('Front desk') && $checkDevice(str_repeat('5', 64)) === $noCheck,
        'Signed eligibility check projects only a current label and positive state, or a generic refusal');
    $pdo->prepare('UPDATE agents SET display_name=? WHERE id=31')->execute(["Front\u{202E}desk"]);
    frontera_wfh_check($read() === $ok([['reference' => $ref, 'label' => 'EXAMPLE-PC']]) && $checkDevice($ref) === $eligible('EXAMPLE-PC'),
        'A display label with a directional control falls back to the safe computer label');
    $pdo->prepare('UPDATE agents SET display_name=? WHERE id=31')->execute(['Desk a' . strtoupper($ref) . 'f']);
    frontera_wfh_check($checkDevice($ref) === $noCheck, 'Eligibility never echoes a device reference embedded in a display label');
    $pdo->exec("UPDATE agents SET display_name='Front desk' WHERE id=31");

    $nonce = bin2hex(random_bytes(16));
    frontera_wfh_check(frontera_wfh_route_test($root, $scope, nonce: $nonce, tamper: true) === $refused(401, 'service_authentication')
        && frontera_wfh_route_test($root, $scope, nonce: $nonce) === $listed
        && frontera_wfh_route_test($root, $scope, nonce: $nonce) === $refused(401, 'service_replay')
        && frontera_wfh_route_test($root, $scope, ['agent_id' => 31]) === $refused(400, 'invalid_request'),
        'The real service refuses signature tampering, nonce replay and caller-supplied selectors');
    $nonce = bin2hex(random_bytes(16));
    $signedCheck = static fn(array $input, ?string $nonce = null, bool $tamper = false): array =>
        frontera_wfh_route_test($root, $scope, $input, $nonce, $tamper, 'wfh_check');
    frontera_wfh_check($signedCheck(['reference' => $ref], $nonce, true) === $refused(401, 'service_authentication')
        && $signedCheck(['reference' => $ref], $nonce) === $eligible('Front desk')
        && $signedCheck(['reference' => $ref], $nonce) === $refused(401, 'service_replay'),
        'The eligibility check independently requires an authentic fresh signed POST');
    foreach ([
        'missing reference' => [],
        'extra device field' => ['reference' => $ref, 'agent_id' => 31],
        'extra role field' => ['reference' => $ref, 'role' => 'client_staff'],
        'ordinary device reference' => ['reference' => '31:' . $ref],
        'incorrect length' => ['reference' => substr($ref, 0, 32)],
        'noncanonical reference' => ['reference' => str_repeat('A', 64)],
        'all-zero reference' => ['reference' => str_repeat('0', 64)],
        'structured reference' => ['reference' => [$ref]],
    ] as $label => $input) {
        frontera_wfh_check($signedCheck($input) === $refused(400, 'invalid_request'), "Eligibility rejects $label");
    }

    foreach ([
        'Different employee' => ['subject' => 't9u22'],
        'Different customer of the same provider' => ['subject' => 't20u21', 'customer_id' => $uuid(24), 'identity_tenant_slug' => 'beta'],
        'Different provider' => ['subject' => 't30u21', 'provider_slug' => 'south', 'customer_id' => $uuid(25), 'identity_tenant_slug' => 'gamma'],
    ] as $label => $change) {
        $other = array_replace($scope, $change);
        frontera_wfh_check($read($other) === $empty && $unavailable($ref, $other) && $checkDevice($ref, $other) === $noCheck,
            "$label cannot list or check the reference");
    }
    foreach (['client_owner', 'client_admin'] as $role) {
        $changedRole = array_replace($scope, ['role' => $role]);
        $configure([$grant]);
        frontera_wfh_check($read($changedRole) === $empty && $unavailable($ref, $changedRole), "$role has no inherited assignment");
        $configure([array_replace($grant, ['customer_role' => $role])]);
        $roleRef = $read($changedRole)[1]['result']['items'][0]['reference'] ?? '';
        frontera_wfh_check($roleRef !== '' && $roleRef !== $ref && $lookup($roleRef, $changedRole)['agent_id'] === 31
            && $checkDevice($roleRef, $changedRole) === $eligible('Front desk') && $checkDevice($ref, $changedRole) === $noCheck,
            "$role can use an explicitly assigned computer for their exact role");
    }
    $configure([array_replace($grant, ['customer_role' => 'client_viewer'])]);
    $viewer = array_replace($scope, ['role' => 'client_viewer']);
    frontera_wfh_check($read($viewer) === $refused(403, 'customer_unavailable') && $checkDevice($ref, $viewer) === $noCheck,
        'A signed-in customer viewer remains read-only even with an apparent assignment');

    foreach ([
        'Revoked assignment' => [array_replace($grant, ['revoked' => true])],
        'Malformed assignment' => [array_replace($grant, ['agent_id' => '31', 'revoked' => 0])],
        'Duplicate active assignment' => [$grant, $grant],
        'Duplicate revoked assignment across scopes' => [$grant, array_replace($grant, ['revoked' => true, 'subject' => 't9u22'])],
        'Malformed uppercase ID alias' => [$grant, ['assignment_id' => strtoupper($grant['assignment_id'])]],
    ] as $label => $rows) {
        $configure($rows);
        frontera_wfh_check($read() === $empty && $unavailable($ref) && $checkDevice($ref) === $noCheck,
            "$label cannot produce or resurrect a reference");
    }
    $expires = time() + 3;
    $configure([array_replace($grant, ['expires_at' => $expires])]);
    $expiringRef = $read()[1]['result']['items'][0]['reference'] ?? '';
    frontera_wfh_check($expiringRef !== '' && !$unavailable($expiringRef), 'A bounded assignment works before expiry');
    if (time() < $expires) {
        time_sleep_until((float)$expires);
    }
    frontera_wfh_check($read() === $empty && $unavailable($expiringRef) && $checkDevice($expiringRef) === $noCheck,
        'The same assignment and reference expire without any configuration change');

    $configure([$grant]);
    $restore = $pdo->query('SELECT * FROM agents WHERE id=31')->fetch();
    foreach ([
        'Archive' => ['is_archived', 1],
        'Isolation' => ['isolated', 1],
        'Offline heartbeat' => ['last_seen_at', gmdate('Y-m-d H:i:s', time() - 3600)],
        'Non-Windows' => ['os_name', 'Ubuntu Linux'],
        'Missing enrollment' => ['agent_uid', null],
        'Same-agent enrollment token rotation' => ['auth_token_hash', hash('sha256', 'synthetic replacement bearer')],
        'Client reassignment' => ['client_id', 24],
    ] as $label => [$field, $value]) {
        $write = $pdo->prepare("UPDATE agents SET $field=? WHERE id=31");
        $write->execute([$value]);
        frontera_wfh_check($read() === $empty && $unavailable($ref) && $checkDevice($ref) === $noCheck,
            "$label makes the previously issued reference unusable");
        $write->execute([$restore[$field]]);
    }

    $access = ['reference' => str_repeat('b', 32), 'generation' => 2, 'identity_tenant_slug' => 'employee-id', 'identity_role' => 'client_staff'];
    $member = array_replace($scope, ['subject' => 't40u21', 'access' => $access]);
    $memberGrant = array_replace($grant, [
        'assignment_id' => str_repeat('c', 32), 'subject' => $member['subject'],
        'actor_identity_tenant_slug' => $access['identity_tenant_slug'],
        'membership' => ['generation' => $access['generation'], 'reference' => $access['reference']],
    ]);
    $insert = $pdo->prepare('INSERT INTO customer_subject_access VALUES (11,23,?,?,?,?,?,?,?,?)');
    $insert->execute([$uuid(23), $access['reference'], $access['generation'], $member['subject'],
        $access['identity_tenant_slug'], 'client_staff', 'client_staff', 'active']);
    $configure([$memberGrant]);
    $memberRef = $read($member)[1]['result']['items'][0]['reference'] ?? '';
    frontera_wfh_check($memberRef !== '' && $lookup($memberRef, $member)['agent_id'] === 31 && $unavailable($memberRef)
        && $checkDevice($memberRef, $member) === $eligible('Front desk') && $checkDevice($memberRef) === $noCheck,
        'An explicit employee membership binds its own reference to the actor, customer and membership version');
    $pdo->exec("UPDATE customer_subject_access SET generation=3 WHERE issuer_subject='t40u21'");
    $updated = $member;
    $updated['access']['generation'] = 3;
    frontera_wfh_check($read($member) === $refused(403, 'customer_access_changed')
        && frontera_wfh_test_refused(static fn() => $lookup($memberRef, $member), 'customer_access_changed')
        && $read($updated) === $empty && $unavailable($memberRef, $updated)
        && $checkDevice($memberRef, $member) === $noCheck && $checkDevice($memberRef, $updated) === $noCheck,
        'A changed membership invalidates the old scope and the new membership needs its own assignment');
    $pdo->exec("UPDATE customer_subject_access SET generation=2, status='revoked' WHERE issuer_subject='t40u21'");
    frontera_wfh_check($read($member) === $refused(403, 'customer_access_changed')
        && frontera_wfh_test_refused(static fn() => $lookup($memberRef, $member), 'customer_access_changed')
        && $checkDevice($memberRef, $member) === $noCheck,
        'A revoked customer membership takes effect on both signed dispatch and reference lookup');

    $provider = array_replace($scope, ['subject' => 't50u21', 'access' => [
        'reference' => mp_ca_auto_reference(11, $uuid(23), 't50u21', 'north', 'msp_tech'),
        'generation' => 1, 'identity_tenant_slug' => 'north', 'identity_role' => 'msp_tech',
    ]]);
    $configure([array_replace($grant, [
        'subject' => 't50u21', 'actor_identity_tenant_slug' => 'north',
        'membership' => ['reference' => $provider['access']['reference'], 'generation' => 1],
    ])]);
    frontera_wfh_check(mp_cp_binding($pdo, $config, $provider, auditUse: false)['client_id'] === 23
        && $read($provider) === $refused(403, 'customer_unavailable') && $checkDevice($ref, $provider) === $noCheck,
        'Provider automatic authority valid for company browsing is rejected for WFH');
    $insert->execute([$uuid(23), $provider['access']['reference'], 1, 't50u21', 'north', 'msp_tech', 'client_staff', 'active']);
    frontera_wfh_check($read($provider) === $refused(403, 'customer_unavailable') && $checkDevice($ref, $provider) === $noCheck,
        'An explicit provider staff membership cannot inherit an employee role for WFH');

    $configure([$grant]);
    frontera_wfh_test_feed($root, $subjects, 301);
    frontera_wfh_check($read() === $refused(403, 'identity_unavailable') && $checkDevice($ref) === $noCheck,
        'Stale signed identity state cannot list or check assigned computers');
    frontera_wfh_test_feed($root, array_replace($subjects, ['t9u21' => '2.1']));
    $newSession = array_replace($scope, ['session_version' => '2.1']);
    $newRef = $read($newSession)[1]['result']['items'][0]['reference'] ?? '';
    frontera_wfh_check($read() === $refused(403, 'identity_unavailable') && $newRef !== '' && $newRef !== $ref
        && $unavailable($ref, $newSession) && $lookup($newRef, $newSession)['agent_id'] === 31
        && $checkDevice($ref) === $noCheck && $checkDevice($ref, $newSession) === $noCheck
        && $checkDevice($newRef, $newSession) === $eligible('Front desk'),
        'A refreshed sign-in can list its valid assignment with a different reference');
    frontera_wfh_test_feed($root, $subjects);
    $pdo->beforeDeviceQuery = static function () use ($pdo): void {
        $pdo->exec("UPDATE managed_customer_identity_bindings SET identity_tenant_slug='moved' WHERE identity_tenant_slug='alpha'");
    };
    frontera_wfh_check(frontera_wfh_test_refused(static fn() => $lookup($ref), 'customer_unavailable') && $checkDevice($ref) === $noCheck,
        'A customer binding change during the device read discards the result');
    $pdo->exec("UPDATE managed_customer_identity_bindings SET identity_tenant_slug='alpha' WHERE identity_tenant_slug='moved'");
    $pdo->beforeDeviceQuery = static function () use ($root, $subjects): void {
        frontera_wfh_test_feed($root, array_diff_key($subjects, ['t9u21' => true]), revoked: 't9u21');
    };
    frontera_wfh_check(frontera_wfh_test_refused(static fn() => $lookup($ref), 'identity_unavailable')
        && $read() === $refused(403, 'identity_unavailable') && $checkDevice($ref) === $noCheck,
        'A principal revoked during the device read cannot use its result or list access');
    frontera_wfh_check((int)$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 0,
        'WFH reads do not claim a session or write audit records');

    if (extension_loaded('curl')) {
        require_once __DIR__ . '/frontera_wfh_session_cases.php';
        frontera_wfh_test_feed($root, $subjects);
        $grant['expires_at'] = time() + 300;
        frontera_wfh_session_cases($root, $pdo, $configure, $config, $scope, $grant, $goDir);
    }
} catch (Throwable $error) {
    if ($browserIndex === false) throw $error;
    fwrite(STDERR, $error instanceof RuntimeException && str_starts_with($error->getMessage(), 'WFH browser worker failed during ')
        ? $error->getMessage() . "\n" : "WFH browser fixture preparation failed.\n");
    unset($error);
    $browserFailed = true;
} finally {
    if ($pdo !== null) {
        $pdo->beforeDeviceQuery = null;
    }
    unset($GLOBALS['frontera_wfh_pdo'], $pdo, $write, $insert, $lookup, $unavailable);
    frontera_fixture_cleanup($root, $tempParent);
}
if ($browserFailed) exit(1);
