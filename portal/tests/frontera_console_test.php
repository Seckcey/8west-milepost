<?php
/**
 * Sessions that follow the Windows screen, on Milepost's side. The libraries and the routes are the real ones. The database is a
 * disposable SQLite file, and the broker is a loopback listener that writes down what it was asked. Everything runs once for each
 * supported payload, in a process of its own, with a different payload as the stranger.
 * Set FRONTERA_VIEWER_FIXTURE_ROOT to a private staged portal tree to check the real dual bundle.
 *
 *   php portal/tests/frontera_console_test.php [payload]
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/frontera_launch_fixture.php';

// What each payload has of its own: the first version that may report it, the one before, what a computer page says when the viewer on
// this server cannot speak it, and the fixed example for the Agent.
const CONSOLE_KINDS = [
    'frontera_console_v1' => ['1.33.8', '1.33.7', 'Frontera needs an update before it can connect to this computer.',
        'b45845e38fb357525b6d8fead1a76b06d3bf8ab77d2ac2f1d68d9954816c5cff', 812200848028022134],
    'frontera_console_v2' => ['1.33.10', '1.33.9', 'This computer needs an updated Frontera viewer. Refresh the page and try again.',
        '54d8f3a8a4eb0182bc07417fa516143ace5b1e9bcae62dae7b243450bc351982', 382119024987648025],
    'frontera_console_v3' => ['1.40.0', '1.39.9', 'This computer needs an updated Frontera viewer. Refresh the page and try again.',
        'b19ebaf4c435e5690a4ac701057a292f99c3d71b4ea11aaeb9b0084e459ea1fa', 799929546966261335],
];
const CONSOLE_CSRF = 'c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5';
const CONSOLE_PARTS = 'abababababababababababababababababababababababababababababababab';
const CONSOLE_KEY = '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    . '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5';
const CONSOLE_ORIGIN = 'https://portal.example.com';

$checks = 0;
function console_check(bool $ok, string $name): void
{
    global $checks;
    if (!$ok) {
        throw new RuntimeException($name);
    }
    ++$checks;
}

function console_b64(string $byte, int $length): string
{
    return rtrim(strtr(base64_encode(str_repeat($byte, $length)), '+/', '-_'), '=');
}

/** Use these Frontera settings in this process and in the served copy. */
function console_settings(string $root, array $profile): void
{
    global $CONFIG;
    $CONFIG = ['tenancy' => ['mode' => 'pool'], 'force_https' => true, 'base_url' => CONSOLE_ORIGIN,
        'frontera' => ['staff_tunnel_v2' => $profile]];
    $next = $root . '/config/next.php';
    frontera_fixture_write($next, '<?php return ' . var_export($CONFIG, true) . ';');
    rename($next, $root . '/config/config.php');
}

/** What the loopback broker answers to each operation from now on. Its notes start again. */
function console_broker(string $root, array $replies): void
{
    frontera_fixture_write($root . '/broker/replies.json', json_encode($replies, JSON_THROW_ON_ERROR));
    frontera_fixture_write($root . '/broker/asked.log', '');
}

/** @return list<array> Everything the broker was asked, without what never changes. */
function console_asked(string $root): array
{
    return array_map(static fn(string $line): array => json_decode($line, true, flags: JSON_THROW_ON_ERROR),
        file($root . '/broker/asked.log', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
}

/** @return array{int,string} */
function console_post(string $base, array $fields, ?string &$cookie): array
{
    $json = $fields['action'] !== 'open';
    $context = stream_context_create(['http' => ['method' => 'POST', 'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 15,
        'content' => http_build_query(['csrf' => CONSOLE_CSRF] + $fields),
        'header' => implode("\r\n", ['Host: portal.example.com', 'X-Forwarded-Proto: https', 'Origin: ' . CONSOLE_ORIGIN,
            'Content-Type: application/x-www-form-urlencoded', 'Accept: ' . ($json ? 'application/json' : 'text/html'),
            ...($cookie === null ? [] : ['Cookie: ' . $cookie])])]]);
    $body = file_get_contents($base . '/frontera-v2.php', false, $context);
    preg_match('/^HTTP\/\S+\s+(\d{3})/', $http_response_header[0] ?? '', $status);
    foreach ($http_response_header as $line) {
        if (preg_match('/^Set-Cookie:\s*([^;]+)/i', $line, $set) === 1) {
            $cookie = $set[1];
        }
    }
    return [(int)$status[1], (string)$body];
}

function console_run(string $root, string $kind): void
{
    [$version, $tooEarly, $noViewer, $exampleDigest, $exampleGeneration] = CONSOLE_KINDS[$kind];
    $stranger = $kind === 'frontera_console_v3' ? 'frontera_console_v2' : current(array_diff(array_keys(CONSOLE_KINDS), [$kind]));
    $strangerVersion = $kind === 'frontera_console_v3' ? '1.35.0' : '1.33.10';
    frontera_fixture_install($root);
    $source = dirname(__DIR__);
    foreach (['lib/frontera_tunnel.php', 'lib/frontera_tunnel_bridge.php', 'lib/frontera_tunnel_staff.php',
        'lib/frontera_tunnel_assets.php', 'public/frontera-v2.php'] as $file) {
        copy("$source/$file", "$root/$file");
    }
    $auth = file_get_contents("$root/lib/auth.php");
    $signedIn = str_replace("\$_SESSION['csrf'] = 'frontera-fixture-csrf';",
        "\$_SESSION = ['uid' => 42, 'auth_origin' => 'sso', 'csrf' => '" . CONSOLE_CSRF . "'] + \$_SESSION;", $auth);
    console_check($signedIn !== $auth, 'the signed-in technician of the fixture');
    frontera_fixture_write("$root/lib/auth.php", $signedIn);

    mkdir("$root/config/frontera-staff-tunnel", 0700);
    $viewer = static function (string $js) use ($root): array {
        $css = 'main { display: block; }';
        $pins = ['js_sha256' => hash('sha256', $js), 'css_sha256' => hash('sha256', $css)];
        frontera_fixture_write("$root/config/frontera-staff-tunnel/viewer.js", $js);
        frontera_fixture_write("$root/config/frontera-staff-tunnel/viewer.css", $css);
        frontera_fixture_write("$root/config/frontera-staff-tunnel/manifest.json", json_encode(['version' => 2] + $pins));
        return ['asset_js_sha256' => $pins['js_sha256'], 'asset_css_sha256' => $pins['css_sha256']];
    };

    $direct = $kind === 'frontera_console_v3';
    $bundle = "const payload = '$kind';" . ($direct ? "const older = 'frontera_console_v2';" : '');
    $pdo = frontera_fixture_db($root);
    frontera_fixture_seed($pdo);
    $pdo->exec("ALTER TABLE agents ADD COLUMN agent_version TEXT DEFAULT '$version'");
    $pdo->exec("ALTER TABLE agents ADD COLUMN capabilities_json TEXT DEFAULT '[]'");
    $otherToken = hash('sha256', 'synthetic-other');
    $pdo->exec("INSERT INTO agents SELECT 32, tenant_id, 24, os_name, '22222222-2222-4222-8222-222222222222', '$otherToken', enrolled_at,
        0, 0, last_seen_at, 60, 'OTHER-PC', 'Other', os_version, local_ip, rustdesk_id, rustdesk_pass, agent_version, capabilities_json
        FROM agents WHERE id = 31");
    $both = ['frontera_support_v1', $kind];
    $installed = static function (array $caps, ?string $as = null, int $id = 31) use ($pdo, $version): void {
        $pdo->prepare('UPDATE agents SET capabilities_json = ?, agent_version = ?, last_seen_at = ? WHERE id = ?')
            ->execute([json_encode($caps), $as ?? $version, gmdate('Y-m-d H:i:s'), $id]);
    };

    mkdir("$root/broker/public", 0700, true);
    mkdir("$root/broker/sessions", 0700);
    frontera_fixture_write("$root/broker/public/index.php", <<<'PHP'
        <?php
        $body = file_get_contents('php://input');
        $asked = json_decode($body, true);
        file_put_contents(dirname(__DIR__) . '/asked.log', $body . "\n", FILE_APPEND);
        $replies = json_decode(file_get_contents(dirname(__DIR__) . '/replies.json'), true);
        header('Content-Type: application/json');
        echo json_encode(['protocol' => 'frontera-staff-tunnel-v2'] + ($replies[$asked['op']] ?? ['state' => 'unavailable']));
        PHP);
    [$GLOBALS['consoleBroker'], $admin] = frontera_fixture_start("$root/broker");

    require_once "$root/lib/render.php";
    require_once "$root/lib/frontera_tunnel_assets.php";
    if ($direct) {
        $live = ['phase' => 'connected', 'console' => ['payload' => $kind], 'version' => 3,
            'operation' => null, 'retain_until' => 90000, 'attempt' => 'fixture'];
        $pending = mp_frontera_tunnel_staff_cancel($live, 1000);
        console_check($pending['phase'] === 'stopping' && $pending['version'] === 4
            && mp_frontera_tunnel_staff_cancel($pending, 8999) === $pending, 'duplicate Stop keeps the first reservation');
        $expired = mp_frontera_tunnel_staff_cancel($pending, 9000);
        console_check($expired['phase'] === 'stop_unconfirmed' && $expired['version'] === 5
            && $expired['attempt'] === $live['attempt'], 'a missing collector expires at the original boundary and preserves revocation scope');
        console_check(mp_frontera_tunnel_staff_cancel($expired, 9010) === $expired
            && mp_frontera_tunnel_staff_finish_stop($expired, 'stop_confirmed') === $expired, 'no late upgrade from a negative');
        $connecting = ['attempt' => null, 'operation' => 'connect', 'operation_expires' => 60000] + $live;
        $canceling = mp_frontera_tunnel_staff_cancel($connecting, 1000);
        console_check($canceling['operation'] === 'connect' && $canceling['operation_expires'] === 1000
            && mp_frontera_tunnel_staff_record_blocks_open($canceling, 8999)
            && !mp_frontera_tunnel_staff_record_blocks_open($canceling, 9000)
            && mp_frontera_tunnel_staff_cancel($canceling, 9000)['phase'] === 'stop_unconfirmed',
            'cancellation during Connect keeps the original Stop window instead of the Connect timeout');
        console_check(mp_frontera_tunnel_staff_stop_expired($pending, 999), 'clock reversal cannot open a fresh window');
        $positive = mp_frontera_tunnel_staff_finish_stop($pending, 'stop_confirmed');
        console_check(mp_frontera_tunnel_staff_cancel($positive, 9001) === $positive, 'an on-time resolution stays resolved');
    }
    $stored = static fn(array $claims, mixed $digest) => mp_frontera_candidate_stored(json_encode(
        mp_frontera_tunnel_heartbeat_inventory(mp_capabilities_sanitize($claims), $claims, $digest)));
    console_check($stored($both, CONSOLE_PARTS) === CONSOLE_PARTS, 'the exact claim and digest survive the heartbeat');
    console_check($stored($both, null) === null && $stored($both, str_repeat('0', 64)) === null, 'missing candidate withdrawn');
    $many = array_values(array_diff(array_keys(mp_capabilities_registry()), MP_FRONTERA_CONSOLE_PAYLOADS));
    foreach ([$stranger, $kind, 'frontera_console_v4', ' FRONTERA_CONSOLE_V2 '] as $conflict) {
        console_check($stored([...$both, ...$many, $conflict], CONSOLE_PARTS) === null, 'a truncated claim cannot earn a receipt');
    }
    $staged = getenv('FRONTERA_VIEWER_FIXTURE_ROOT');
    if ($direct && is_string($staged) && $staged !== '') {
        $manifest = json_decode(file_get_contents("$staged/config/frontera-staff-tunnel/manifest.json"), true, 4, JSON_THROW_ON_ERROR);
        $realPins = ['asset_js_sha256' => $manifest['js_sha256'], 'asset_css_sha256' => $manifest['css_sha256']];
        foreach (['frontera_console_v2', 'frontera_console_v3'] as $selected) {
            console_check(mp_frontera_tunnel_viewer($realPins, $selected, $staged) !== null, 'the staged viewer serves ' . $selected);
            foreach (array_keys($realPins) as $pin) {
                $wrong = [$pin => str_repeat('bc', 32)] + $realPins;
                console_check(mp_frontera_tunnel_viewer($wrong, $selected, $staged) === null, 'the staged viewer requires the matching ' . $pin);
            }
        }
    }
    tenant_bind(11);

    $token = hash('sha256', FRONTERA_FIXTURE_BEARER);
    $authenticated = ['id' => 31, 'tenant_id' => 11, 'client_id' => 23, 'isolated' => 0, 'auth_token_hash' => $token];
    $enrolled = mp_frontera_device_identity($authenticated)['generation'];
    $approval = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'enrollment_generation' => $enrolled, 'staff_user_id' => 42,
        'role' => 'tech', 'scope' => 'screen_and_control', 'approval_ref' => 'synthetic-console', 'valid_from' => time() - 60,
        'expires_at' => 'until_revoked'];
    $pilot = ['enabled' => true, 'client_id' => 23, 'agent_id' => 31, 'enrollment_generation' => $enrolled, 'candidate_sha256' => CONSOLE_PARTS];
    $plain = ['enabled' => true, 'tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42,
        'additional_devices' => [['client_id' => 24, 'agent_id' => 32]], 'viewer_origin' => CONSOLE_ORIGIN,
        'host_socket_target' => 'wss://relay.example.net', 'admin_origin' => $admin, 'secret' => str_repeat('7b', 32),
        'support_approvals' => [$approval]] + $viewer($bundle);
    $profile = $plain + ['console_pilot' => $pilot];
    $console = ['payload' => $kind, 'candidate_sha256' => CONSOLE_PARTS];

    // ── 1. The choice in the protected settings ──
    $read = static fn(mixed $pilot): array => mp_frontera_tunnel_validate_profile(['staff_tunnel_v2' => $plain + ['console_pilot' => $pilot]], CONSOLE_ORIGIN);
    $off = mp_frontera_tunnel_validate_profile(['staff_tunnel_v2' => $plain], CONSOLE_ORIGIN);
    console_check($off['status'] === 'enabled' && !isset($off['config']['console_pilot']), 'without the object it is off');
    console_check($read($pilot)['config'] === $off['config'] + ['console_pilot' => $pilot], 'a complete object names one computer');
    foreach ([null, true, [], 'on', [$pilot], ['enabled' => false] + $pilot, ['enabled' => 1] + $pilot, ['enabled' => 'true'] + $pilot,
        ['client_id' => 24] + $pilot, ['client_id' => '23'] + $pilot, ['agent_id' => 32] + $pilot, ['agent_id' => 99] + $pilot, ['agent_id' => [31, 32]] + $pilot,
        ['enrollment_generation' => 0] + $pilot, ['enrollment_generation' => (1 << 60) + 1] + $pilot, ['enrollment_generation' => (string)$enrolled] + $pilot,
        ['candidate_sha256' => strtoupper(CONSOLE_PARTS)] + $pilot, ['candidate_sha256' => str_repeat('0', 64)] + $pilot, ['candidate_sha256' => ''] + $pilot,
        $pilot + ['tenant_id' => 11], ...array_map(static fn(string $name): array => array_diff_key($pilot, [$name => true]), array_keys($pilot)),
    ] as $index => $wrong) {
        console_check($read($wrong) === $off, "wrong object $index is the same as no object");
    }
    $qualified = ['direct_browser' => 'Edge/120.0.1.2', 'direct_pair_sha256' => str_repeat('ad', 32)] + $pilot;
    console_check(($read($qualified)['config']['console_pilot'] ?? null) === $qualified, 'the pilot may name one exact qualified browser and pair');
    foreach ([['direct_browser' => 'Edge/*'] + $qualified, ['direct_pair_sha256' => 'wrong'] + $qualified,
        ['direct_browser' => 'Chrome/120.0.1.2'] + $pilot, ['direct_pair_sha256' => str_repeat('ad', 32)] + $pilot] as $wrong) {
        console_check($read($wrong) === $off, 'an incomplete or ambiguous pilot cannot qualify');
    }
    $second = ['client_id' => 24, 'agent_id' => 32] + $pilot;
    console_check(!isset(mp_frontera_tunnel_for_agent($read($second)['config'], 31)['console_pilot'])
        && mp_frontera_tunnel_for_agent($read($second)['config'], 32)['console_pilot'] === $second
        && !isset(mp_frontera_tunnel_for_agent($read($pilot)['config'], 32)['console_pilot']), 'only the named computer ever sees the object');

    // ── 2. The offer ──
    $offer = static fn(array $who = []): ?array => mp_frontera_tunnel_heartbeat_offer($pdo, $who + $authenticated);
    $ordinary = ['contract' => MP_FRONTERA_TUNNEL_PROTOCOL, 'generation' => mp_frontera_tunnel_policy_generation($approval), 'ttl_seconds' => 90];
    $attended = array_replace($ordinary, ['generation' => $enrolled]);
    $full = mp_frontera_candidate_add($both, CONSOLE_PARTS);
    $installed($full);
    console_settings($root, $plain);
    console_check($offer() === $ordinary, 'a capable computer that nobody chose keeps its ordinary offer');
    console_settings($root, $profile);
    $generation = mp_frontera_tunnel_policy_generation($approval, $console);
    console_check($offer() === ['contract' => MP_FRONTERA_TUNNEL_PROTOCOL, 'generation' => $generation, 'ttl_seconds' => 90] + $console
        && count(array_unique([$generation, $ordinary['generation'], $enrolled])) === 3, 'the chosen computer gets exactly the five fields, under a generation of its own');
    $installed($full, id: 32);
    $otherOffer = $offer(['id' => 32, 'client_id' => 24, 'auth_token_hash' => $otherToken]);
    console_check(array_keys((array)$otherOffer) === array_keys($ordinary), 'another computer of the profile keeps the ordinary offer');
    foreach ([
        'an older Agent' => [['frontera_support_v1'], $tooEarly, $ordinary],
        'an Agent that says it too early' => [$full, $tooEarly, $direct ? null : $ordinary],
        'a version that nobody can read' => [$full, "$version-test", $direct ? null : $attended],
        'an Agent that cannot check approvals' => [mp_frontera_candidate_add([$kind], CONSOLE_PARTS), $version, $attended],
        'other parts' => [mp_frontera_candidate_add($both, str_repeat('cd', 32)), $version, null],
        'unnamed parts' => [$both, $version, null],
        'the approved parts with both payloads' => [mp_frontera_candidate_add([...$both, $stranger], CONSOLE_PARTS), $strangerVersion, null],
        'both payloads in the other order' => [mp_frontera_candidate_add(['frontera_support_v1', $stranger, $kind], CONSOLE_PARTS), $strangerVersion, null],
    ] as $name => [$caps, $as, $expected]) {
        $installed($caps, $as);
        console_check($offer() === $expected, "$name: no offer of the new kind");
    }
    if ($direct) {
        foreach ([[], ['frontera_console_v2']] as $old) {
            $installed(mp_frontera_candidate_add(['frontera_support_v1', ...$old], CONSOLE_PARTS));
            console_check($offer() === null, 'the forward version alone cannot choose or downgrade its console');
        }
        $installed($full, '1.40.1');
        console_check($offer() === null, 'recovery cannot claim the forward capability');
        $installed([...$full, MP_FRONTERA_CANDIDATE_RECEIPT . str_repeat('cd', 32)]);
        console_check($offer() === null, 'a second receipt invalidates the approved inventory');
        foreach ([$kind, 'frontera_console_v4', ' FRONTERA_CONSOLE_V2 '] as $claim) {
            $installed([...$full, $claim]);
            console_check($offer() === null, 'ambiguous inventory cannot be reduced to a single known claim');
        }
        $ended = ['phase' => 'stop_unconfirmed', 'console' => $console];
        console_check(mp_frontera_tunnel_staff_finish_stop($ended, 'stop_confirmed') === $ended, 'late proof cannot repair uncertainty');
    }
    if ($kind === 'frontera_console_v2') {
        foreach (['1.33.10', '1.34.0', '1.35.0', '1.40.1'] as $legacy) {
            $installed($full, $legacy);
            console_check(($offer()['payload'] ?? null) === $kind, 'an approved older inventory retains its exact payload');
        }
    }
    $installed($full);
    foreach ([
        'no approval' => [['support_approvals' => []], $attended],
        'an approval that ends' => [['support_approvals' => [['expires_at' => time() + 3600] + $approval]], null],
        'an approval for another enrollment' => [['support_approvals' => [['enrollment_generation' => $enrolled + 1] + $approval]], $attended],
        'an approval that has not begun' => [['support_approvals' => [['valid_from' => time() + 600] + $approval]], $attended],
        'a choice for an earlier enrollment' => [['console_pilot' => ['enrollment_generation' => $enrolled + 1] + $pilot], $ordinary],
        'the choice taken back' => [['console_pilot' => ['enabled' => false] + $pilot], $ordinary],
    ] as $name => [$change, $expected]) {
        console_settings($root, $change + $profile);
        $got = $offer();
        console_check($expected === null ? array_keys((array)$got) === array_keys($ordinary) && $got['generation'] !== $generation : $got === $expected,
            "$name: the offer is what it was without the choice");
    }
    console_settings($root, $profile);

    // ── 3. What both ends compute for themselves ──
    $vector = ['tenant_id' => 7, 'client_id' => 19, 'agent_id' => 42, 'enrollment_generation' => 312141942454933788, 'staff_user_id' => 23, 'role' => 'tech',
        'scope' => 'screen_and_control', 'approval_ref' => 'synthetic-reference-42', 'valid_from' => 1797264000, 'expires_at' => 'until_revoked'];
    $transcript = "frontera-staff-policy-console-v1\n7\n19\n42\n312141942454933788\n23\ntech\nscreen_and_control\n" . hash('sha256', 'synthetic-reference-42')
        . "\n1797264000\n253402300799\n$kind\n" . CONSOLE_PARTS;
    console_check(mp_frontera_tunnel_policy_digest($vector, $console) === hash('sha256', $transcript), 'the transcript has its own name, the older fields in order, then payload and parts');
    console_check(mp_frontera_tunnel_policy_digest($vector, $console) === $exampleDigest && mp_frontera_tunnel_policy_generation($vector, $console) === $exampleGeneration,
        'the fixed example for the Agent: ' . mp_frontera_tunnel_policy_digest($vector, $console) . ' ' . mp_frontera_tunnel_policy_generation($vector, $console));

    // ── 4. Exact fields, both kinds ──
    $attempt = str_repeat('a5', 16);
    $lease = str_repeat('b3', 32);
    $nonce = str_repeat('c4', 32);
    $session = console_b64("\x11", 16);
    $binding = hash('sha256', hex2bin(CONSOLE_KEY));
    $pair = ['kx' => console_b64("\x33", 32), 'sign' => console_b64("\x44", 32)];
    $key = ['public_key' => CONSOLE_KEY];
    $one = ['attempt' => $attempt];
    $signature = ['signature' => str_repeat('5c', 64)];
    $device = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'generation' => $generation];
    $staff = $device + ['user_id' => 42, 'role' => 'tech'];
    $payload = ['payload' => $kind];
    $numbers = ['admission_revision' => 9007199254740993, 'report_seq' => 9007199254740995];
    $requests = [ // The older fields, and what is added.
        'registration_open' => [$device, $key + ['nonce' => $nonce], $console],
        'poll' => [$device, $key + ['lease' => $lease], $payload + ['console_state' => 'locked'] + $numbers],
        'prove' => [$staff, $key + $one + $signature, $payload],
        'register_host' => [$staff, $key + $one + ['session' => $session] + $pair + $signature, $payload],
        'challenge_media' => [$staff, $key + $one + ['session' => $session], $payload],
        'renew_media' => [$staff, $key + $one + ['session' => $session] + $signature, $payload],
        'connect' => [$staff, ['binding' => $binding], $payload + ['admission_revision' => 7]],
        'progress' => [$staff, ['binding' => $binding] + $one, $payload],
        'viewer' => [$staff, ['binding' => $binding] + $one + $pair, $payload],
    ];
    $build = static fn(string $op, array $fields): bool => mp_frontera_tunnel_build_request($op, $fields) !== null;
    $parse = static fn(string $op, array $fields): bool => mp_frontera_tunnel_parse_device_request(json_encode(
        ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => $op, 'generation' => $generation] + $fields)) !== null;
    $bad = ['payload' => 'frontera_console_v4', 'candidate_sha256' => str_repeat('0', 64), 'console_state' => 'open', 'admission_revision' => 0,
        'report_seq' => '3', 'attempt' => str_repeat('0', 32)];
    $largest = 0;
    foreach ($requests as $op => [$who, $fields, $added]) {
        $largest = max($largest, count($who + $fields + $added) + 2);
        $accepts = [static fn(array $sent): bool => $build($op, $who + $sent)];
        if (mp_frontera_tunnel_device_fields($op) !== null) {
            $accepts[] = static fn(array $sent): bool => $parse($op, $sent);
        }
        foreach ($accepts as $accept) {
            console_check($accept($fields) && $accept($fields + $added), "$op is accepted in both kinds");
            foreach (array_keys($added) as $name) {
                console_check($accept(array_diff_key($fields + $added, [$name => true])) === ($name === 'payload' && count($added) === 1), "$op needs $name");
                console_check(!$accept([$name => $bad[$name]] + $fields + $added), "$op refuses a wrong $name");
                console_check($name === 'payload' || !$accept($fields + [$name => $added[$name]]), "$op of the older kind never carries $name");
            }
            foreach ($bad as $name => $value) {
                console_check(isset(($fields + $added)[$name]) || !$accept($fields + $added + [$name => $value]), "$op refuses an extra $name");
            }
            console_check(!$accept($fields + $added + ['extra' => 1]), "$op refuses an unknown field");
        }
    }
    console_check($largest === MP_FRONTERA_TUNNEL_MAX_FIELDS, 'the limit is what the largest exact request needs');
    foreach (MP_FRONTERA_CONSOLE_STATES as $state) {
        $named = in_array($state, ['starting', 'active'], true);
        $sent = ['console_state' => $state] + $requests['poll'][1] + $requests['poll'][2];
        foreach ([static fn(array $f): bool => $parse('poll', $f), static fn(array $f): bool => $build('poll', $device + $f)] as $accept) {
            console_check($accept($sent) === !$named && $accept($sent + $one) === $named, "a poll that says $state names its session: " . ($named ? 'always' : 'never'));
            console_check(!$accept($sent + ['attempt' => strtoupper($attempt)]) && !$accept($sent + ['attempt' => str_repeat('0', 32)]), "a poll that says $state refuses a wrong name");
        }
    }
    foreach (['status' => $staff, 'stop' => $staff + ['binding' => $binding] + $one, 'console_locked' => $device,
        'registration_status' => $device + $key + ['nonce' => $nonce, 'lease' => $lease, 'retired_generation' => 3]] as $op => $fields) {
        console_check($build($op, $fields) && !$build($op, $fields + $payload), "$op is the same for both kinds and takes no payload");
    }

    $now = 1_765_000_000_000;
    $config = mp_frontera_tunnel_for_agent(mp_frontera_tunnel_config(), 31);
    $answer = static fn(string $op, array $sent, array $reply): ?array => mp_frontera_tunnel_validate_response($op,
        ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => $op] + $sent, json_encode(['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + $reply), $config, $now);
    $challenge = bin2hex("frontera-managed-device-proof-v1\0\x01" . pack('J5', 42, 11, 23, 31, $generation) . hash('sha256', hex2bin(CONSOLE_KEY), true)
        . str_repeat("\0", 16) . str_repeat("\x9a", 32));
    $registration = ['binding' => console_b64("\x55", 32), 'nonce' => console_b64("\x66", 32), 'registerByMs' => $now + 12_000, 'authorityPublicKey' => console_b64("\x77", 32),
        'hardExpiryMs' => $now + 1_000_000, 'viewerOrigin' => CONSOLE_ORIGIN, 'hostOrigin' => MP_FRONTERA_TUNNEL_HOST_ORIGIN, 'hostSocketTarget' => 'wss://relay.example.net'];
    $bootstrap = ['role' => 'viewer', 'sid' => $session, 'binding' => console_b64("\x55", 32), 'purpose' => 'staff', 'viewerOrigin' => CONSOLE_ORIGIN,
        'hostOrigin' => MP_FRONTERA_TUNNEL_HOST_ORIGIN, 'sourceOrigin' => CONSOLE_ORIGIN, 'socketTarget' => 'wss://portal.example.com', 'authorityPublicKey' => console_b64("\x77", 32),
        'hardExpiryMs' => $now + 900_000, 'tickets' => ['control' => console_b64("\x21", 32), 'media' => console_b64("\x22", 32)]];
    $hostBootstrap = ['role' => 'host', 'sourceOrigin' => MP_FRONTERA_TUNNEL_HOST_ORIGIN, 'socketTarget' => 'wss://relay.example.net'] + $bootstrap;
    $launch = ['state' => 'launch', 'attempt' => $attempt, 'user_id' => 42, 'role' => 'tech', 'challenge' => $challenge];
    $register = ['state' => 'register_required', 'attempt' => $attempt, 'session' => $session];
    $replies = [ // Operation, the older reply, and what is added to it or to the object inside it.
        ['registration_open', ['state' => 'opened', 'nonce' => $nonce, 'generation' => $generation, 'binding' => $binding, 'lease' => $lease], null, $console],
        ['poll', ['state' => 'registered'], null, $payload + $numbers],
        ['poll', $launch, null, $payload + $numbers],
        ['prove', $register + ['registration' => $registration], 'registration', $payload + ['admission_revision' => 7]],
        ['register_host', ['state' => 'connected', 'bootstrap' => $hostBootstrap], 'bootstrap', $payload],
        ['viewer', ['state' => 'connected', 'bootstrap' => $bootstrap], 'bootstrap', $payload],
    ];
    foreach ($replies as [$op, $older, $inside, $added]) {
        [$who, $fields, $asked] = $requests[$op];
        $with = static fn(array $more): array => $inside === null ? $more + $older : [$inside => $more + $older[$inside]] + $older;
        console_check($answer($op, $who + $fields, $older) !== null && $answer($op, $who + $fields, $with($added)) === null, "$op of the older kind takes only the older reply");
        console_check($answer($op, $who + $fields + $asked, $with($added)) == ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + $with($added)
            && $answer($op, $who + $fields + $asked, $older) === null, "$op of the new kind takes only the new reply");
        foreach (array_keys($added) as $name) {
            console_check($answer($op, $who + $fields + $asked, $with(array_diff_key($added, [$name => true]))) === null
                && $answer($op, $who + $fields + $asked, $with([$name => $bad[$name]] + $added)) === null, "$op refuses a reply without the right $name");
        }
        console_check($answer($op, $who + $fields + $asked, $with($added + ['extra' => 1])) === null, "$op refuses an unknown field in the reply");
        $foreign = ['payload' => $stranger];
        console_check($answer($op, $who + $fields + $asked, $with($foreign + $added)) === null
            && $answer($op, $who + $fields + $foreign + $asked, $with($foreign + $added)) !== null
            && $answer($op, $who + $fields + $foreign + $asked, $with($added)) === null, "$op never takes the reply of the other payload");
    }
    $older = $registration + $payload + ['admissionRevision' => 7];
    console_check($answer('prove', $staff + $requests['prove'][1] + $payload, $register + ['registration' => $older]) === null, 'the number has one spelling');
    foreach ([['candidate_sha256' => str_repeat('cd', 32)], ['payload' => 'other']] as $wrong) {
        console_check($answer('registration_open', $device + $requests['registration_open'][1] + $console, $wrong + $replies[0][1] + $console) === null, 'a registration repeats what was asked');
    }
    $starting = $device + $requests['poll'][1] + ['console_state' => 'starting'] + $requests['poll'][2] + $one;
    $starting['console_state'] = 'starting';
    console_check($answer('poll', $starting, $launch + $payload + $numbers) !== null
        && $answer('poll', $starting, ['attempt' => str_repeat('b6', 16)] + $launch + $payload + $numbers) === null, 'a repeated launch is for the session that the computer named');
    foreach (['report_seq', 'admission_revision'] as $name) {
        console_check($answer('poll', $device + $requests['poll'][1] + $requests['poll'][2], [$name => $numbers[$name] - 1] + $launch + $payload + $numbers) === null, "a launch under another $name is refused");
    }
    $said = static fn(string $state, string $screen): array => ['state' => $state, 'payload' => $kind, 'console_state' => $screen, 'admission_revision' => 7];
    foreach (MP_FRONTERA_CONSOLE_STATES as $screen) {
        $ready = in_array($screen, ['prelogon', 'locked', 'desktop'], true);
        console_check(($answer('status', $staff, $said('ready', $screen) + ['binding' => $binding]) !== null) === $ready
            && ($answer('status', $staff, $said('waiting', $screen)) !== null) === !$ready
            && $answer('status', $staff, $said('ready', $screen)) === null
            && $answer('status', $staff, $said('waiting', $screen) + ['binding' => $binding]) === null, "status $screen comes in exactly one shape");
    }
    foreach ([['console_state' => 'open'], ['payload' => 'other'], ['admission_revision' => 0], ['admission_revision' => '7'], ['report_seq' => 1]] as $index => $wrong) {
        console_check($answer('status', $staff, $wrong + $said('ready', 'locked') + ['binding' => $binding]) === null, "wrong status $index is refused");
    }

    // ── 5. The Agent's route ──
    $ask = static function (string $op, array $fields, array $reply, bool $support = true) use ($pdo, $authenticated, $generation): array {
        $sent = [];
        $got = mp_frontera_tunnel_device_call($pdo, $authenticated, $op, $fields + ['generation' => $generation],
            static function (array $config, string $body, string $asked) use (&$sent, $reply): string {
                $sent[] = json_decode($body, true);
                return json_encode(['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + ($asked === 'stop' ? ['state' => 'stopped'] : $reply));
            }, $support);
        return [$got, $sent];
    };
    $unavailable = mp_frontera_tunnel_unavailable();
    [$pollFields, $pollMore] = [$requests['poll'][1], $requests['poll'][2]];
    [$got, $sent] = $ask('poll', $pollFields + $pollMore, ['state' => 'registered'] + $payload + $numbers);
    console_check($got['state'] === 'registered' && $sent == [['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => 'poll'] + $device + $pollFields + $pollMore], 'a report goes on exactly as it came');
    $named = ['console_state' => 'active'] + $one + $pollFields + $pollMore;
    [$got, $sent] = $ask('poll', $named, ['state' => 'registered'] + $payload + $numbers);
    console_check($got['state'] === 'registered' && $sent[0]['attempt'] === $attempt, 'the name of a running session goes on too');
    [$got, $sent] = $ask('registration_open', $requests['registration_open'][1] + $console, $replies[0][1] + $console);
    console_check($got['state'] === 'opened' && count($sent) === 1, 'the approved parts can register');
    foreach ([
        'other parts' => ['registration_open', ['candidate_sha256' => str_repeat('cd', 32)] + $requests['registration_open'][1] + $console],
        'a registration of the older kind' => ['registration_open', $requests['registration_open'][1]],
        'a poll of the older kind' => ['poll', $pollFields],
        'a proof of the older kind' => ['prove', $requests['prove'][1]],
        'a renewal of the older kind' => ['renew_media', $requests['renew_media'][1]],
        'a poll that names a session it does not have' => ['poll', $pollFields + $pollMore + $one],
        'a poll that does not name its session' => ['poll', array_diff_key($named, $one)],
        'a registration for the other payload' => ['registration_open', ['payload' => $stranger] + $requests['registration_open'][1] + $console],
        'a poll for the other payload' => ['poll', ['payload' => $stranger] + $pollFields + $pollMore],
        'a proof for the other payload' => ['prove', $requests['prove'][1] + ['payload' => $stranger]],
        'the keys for the other payload' => ['register_host', $requests['register_host'][1] + ['payload' => $stranger]],
        'a renewal for the other payload' => ['renew_media', $requests['renew_media'][1] + ['payload' => $stranger]],
        'a cleanup with a payload' => ['registration_status', $key + ['nonce' => $nonce, 'lease' => $lease, 'retired_generation' => 3] + $payload],
    ] as $name => [$op, $fields]) {
        console_check($ask($op, $fields, []) === [$unavailable, []], "$name never reaches the broker");
    }
    $cleanup = $key + ['nonce' => $nonce, 'lease' => $lease, 'retired_generation' => $ordinary['generation']];
    [$got] = $ask('registration_status', $cleanup, ['state' => 'expired', 'generation' => $generation, 'binding' => $binding] + array_diff_key($cleanup, $key));
    console_check($got['state'] === 'expired', 'cleaning up after an earlier registration still works');

    [$got, $sent] = $ask('poll', $pollFields + $pollMore, $launch + $payload + $numbers);
    $support = $got['support'] ?? [];
    console_check(array_keys($support) === ['scope', 'enrollment_generation', 'reference_hash', 'valid_from', 'expires_at', 'binding', 'payload', 'candidate_sha256']
        && $got === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + $launch + $payload + $numbers + ['support' => $support] && count($sent) === 1
        && $support['enrollment_generation'] === $enrolled && $support['candidate_sha256'] === CONSOLE_PARTS && $support['payload'] === $kind
        && $support['binding'] === hash('sha256', "frontera-staff-launch-v1\n" . mp_frontera_tunnel_policy_digest($approval, $console) . "\n$attempt\n$challenge"),
        'a launch comes with the receipt for this payload and these parts');
    [$got, $sent] = $ask('poll', $pollFields + $pollMore, $launch + $payload + $numbers, support: false);
    console_check($got === $unavailable && array_column($sent, 'op') === ['poll', 'stop'] && $sent[1] == ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => 'stop', 'binding' => $binding] + $one + $staff,
        'an Agent that does not ask for the receipt gets no launch, and the session is ended');
    foreach (['support_approvals' => [], 'console_pilot' => null] as $name => $value) {
        $sent = [];
        $got = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $pollFields + $pollMore + ['generation' => $generation],
            static function (array $config, string $body, string $asked) use (&$sent, $root, $profile, $name, $value, $launch, $payload, $numbers): string {
                $sent[] = $asked;
                console_settings($root, [$name => $value] + $profile);
                return json_encode(['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + ($asked === 'stop' ? ['state' => 'stopped'] : $launch + $payload + $numbers));
            }, true);
        console_check($got === $unavailable && $sent === ['poll', 'stop'], "taking back $name during a launch ends that session");
        console_check($ask('poll', $pollFields + $pollMore, []) === [$unavailable, []] && $ask('renew_media', $requests['renew_media'][1] + $payload, []) === [$unavailable, []],
            "after taking back $name nothing goes on under the earlier generation");
        $later = ['generation' => $offer()['generation']];
        console_check($ask('poll', $later + $pollFields + $pollMore, []) === [$unavailable, []], "after taking back $name there are no requests of the new kind");
        console_check($ask('poll', $later + $pollFields, ['state' => 'registered'])[0]['state'] === 'registered', "after taking back $name the older kind works as ever");
        console_settings($root, $profile);
    }

    // The Agent changes to the other payload while one of its requests is on its way.
    $sent = [];
    $got = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $pollFields + $pollMore + ['generation' => $generation],
        static function (array $config, string $body, string $asked) use (&$sent, $installed, $stranger, $strangerVersion, $launch, $payload, $numbers): string {
            $sent[] = $asked;
            $installed(mp_frontera_candidate_add(['frontera_support_v1', $stranger], CONSOLE_PARTS), $strangerVersion);
            return json_encode(['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + ($asked === 'stop' ? ['state' => 'stopped'] : $launch + $payload + $numbers));
        }, true);
    console_check($got === $unavailable && $sent === ['poll', 'stop'], 'a launch for parts that speak something else by now is ended');
    $later = $offer();
    console_check($later['payload'] === $stranger && $later['generation'] !== $generation, 'the other payload has a generation of its own');
    console_check($ask('poll', $pollFields + $pollMore, []) === [$unavailable, []] && $ask('poll', ['generation' => $later['generation']] + $pollFields + $pollMore, []) === [$unavailable, []],
        'and no request for this one goes on');
    $installed($full);

    $snapshot = mp_frontera_tunnel_staff_snapshot($pdo, 42, 11, 23, 31);
    console_check(mp_frontera_tunnel_snapshots_match($snapshot, $snapshot)
        && !mp_frontera_tunnel_snapshots_match($snapshot, ['console' => ['payload' => $stranger] + $console] + $snapshot)
        && !mp_frontera_tunnel_snapshots_match($snapshot, array_diff_key($snapshot, ['console' => true])), 'two readings with different payloads never match, whatever else they share');

    // ── 6. The computer page ──
    $ask = static fn(?array $reply): ?array => mp_frontera_tunnel_staff_status($pdo, 42, 11, 23, 31,
        static fn(): ?string => $reply === null ? null : json_encode(['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + $reply));
    $page = static function (?array $reply, ?array $record = null) use ($ask, $root): array {
        return mp_frontera_tunnel_page_state($ask($reply), mp_frontera_tunnel_for_agent(mp_frontera_tunnel_config(), 31), 'sso', $record, 1_000_000, $root);
    };
    $clear = ' Refresh status in a minute. If this stays, report it.';
    $parts = 'The Frontera parts on this computer are not confirmed as the approved ones. After a start or an update that can take a few minutes. Refresh status. If this stays, report it.';
    $update = 'Frontera needs an update before it can connect to this computer.';
    $none = 'Frontera is not available on this computer right now.';
    $texts = [
        'checking' => 'Checking Windows session.', 'unverified' => 'Checking Windows session.', 'paused' => 'Frontera is paused on this computer. Resume it there, in the Westy menu.',
        'prelogon' => 'Windows is at the sign-in screen. You sign in to Windows in the viewer.', 'locked' => 'Windows is locked. You unlock it in the viewer.',
        'desktop' => 'Windows is unlocked. You go straight to the desktop.',
        'ordinary' => "Windows is unlocked, and this computer's approval settings don't allow Frontera on the open desktop.",
        'remote' => "Somebody is using this computer through Remote Desktop. Frontera shows only the computer's own screen.",
        'multiple' => 'Somebody is signed in to another Windows session on this computer, for example through Remote Desktop. Frontera has to wait until that session ends.',
        'unsupported' => "Frontera can't show this computer's display or its protected Windows screen.",
        'starting' => 'A Frontera session is already starting on this computer.', 'active' => 'A Frontera session is in progress on this computer. It ends with Stop in its viewer tab.',
        'cleanup' => 'The last Frontera session has not finished on this computer.' . $clear, 'unavailable' => $parts,
    ];
    console_check(array_diff(MP_FRONTERA_CONSOLE_STATES, array_keys($texts)) === [], 'every state has its words');
    foreach ($texts as $screen => $text) {
        $ready = in_array($screen, ['prelogon', 'locked', 'desktop'], true);
        $shown = $page($said($ready ? 'ready' : 'waiting', $screen) + ($ready ? ['binding' => $binding] : []));
        console_check($shown['notice'] === $text && $shown['state'] === ($ready ? 'ready' : 'waiting') && is_string($shown['target']) === $ready
            && !str_contains(json_encode($shown), 'revision') && !str_contains(json_encode($shown), CONSOLE_PARTS), "the page says $screen, and offers Connect only where it may");
    }
    $stopped = ['phase' => 'stop_unconfirmed', 'staff' => ['agent_id' => 31], 'retain_until' => 2_000_000];
    foreach ([
        ['Checking Windows session.', 'waiting', ['state' => 'waiting'], null],
        ['Checking Windows session.', 'waiting', ['state' => 'locked'], null], // A lock report of the older kind allows nothing.
        [$update, 'unavailable', ['state' => 'ready', 'binding' => $binding], null],
        [$update, 'unavailable', ['payload' => $stranger] + $said('ready', 'locked') + ['binding' => $binding], null], // Registered for the other payload.
        [$update, 'unavailable', ['payload' => $stranger] + $said('waiting', 'paused'), null],
        [$none, 'unavailable', ['state' => 'unavailable'], null],
        [$none, 'unavailable', null, null],
        ['Milepost could not confirm that your last Frontera session here ended. It is waiting for this computer to report again. Refresh status in a moment.', 'waiting', ['state' => 'waiting'], $stopped],
        ['Milepost could not confirm that your last Frontera session here ended, and this computer has not finished it.' . $clear, 'waiting', $said('waiting', 'cleanup'), $stopped],
        ['Checking Windows session.', 'waiting', $said('waiting', 'checking'), $stopped],
        [$texts['locked'], 'ready', $said('ready', 'locked') + ['binding' => $binding], $stopped],
        ['Checking Windows session.', 'waiting', ['state' => 'waiting'], ['staff' => ['agent_id' => 32]] + $stopped],
        ['Checking Windows session.', 'waiting', ['state' => 'waiting'], ['retain_until' => 1_000_000] + $stopped],
    ] as $index => [$text, $state, $reply, $record]) {
        $shown = $page($reply, $record);
        console_check($shown['notice'] === $text && $shown['state'] === $state && is_string($shown['target']) === ($state === 'ready'), "page state $index: $text");
    }
    $number = static fn(int $revision): ?string => $ask(['admission_revision' => $revision] + $said('ready', 'locked') + ['binding' => $binding])['target'];
    console_check($number(7) === $number(7) && $number(7) !== $number(8), 'a new number selects something else');

    $installed(mp_frontera_candidate_add($both, str_repeat('cd', 32)));
    $never = static function (): never { throw new RuntimeException('The broker was asked about other parts'); };
    $shown = mp_frontera_tunnel_staff_status($pdo, 42, 11, 23, 31, $never);
    console_check($shown === ['state' => 'unavailable', 'target' => null, 'binding' => null, 'console' => 'unavailable']
        && mp_frontera_tunnel_console_text('unavailable') === $parts && mp_frontera_tunnel_staff_snapshot($pdo, 42, 11, 23, 31) === null,
        'other parts than the approved ones: no session of any kind, and the page says why');
    $installed(mp_frontera_candidate_add([...$both, $stranger], CONSOLE_PARTS), $strangerVersion);
    console_check(mp_frontera_tunnel_staff_status($pdo, 42, 11, 23, 31, $never) === $shown && mp_frontera_tunnel_staff_snapshot($pdo, 42, 11, 23, 31) === null,
        'parts that claim both payloads are treated the same way');
    $installed(mp_frontera_candidate_add($both, str_repeat('cd', 32)));
    $pdo->exec("UPDATE agents SET last_seen_at = '2026-01-03 00:00:00' WHERE id = 31");
    $gone = ['state' => 'offline', 'target' => null, 'binding' => null];
    console_check(mp_frontera_tunnel_staff_status($pdo, 42, 11, 23, 31, $never) === $gone, 'an offline computer with other parts is offline');
    $installed($full);
    $pdo->exec("UPDATE agents SET last_seen_at = '2026-01-03 00:00:00' WHERE id = 31");
    console_check(mp_frontera_tunnel_staff_status($pdo, 42, 11, 23, 31, $never) === $gone && $offer() === null, 'an offline computer is offline');
    $installed($full);
    console_settings($root, ['support_approvals' => []] + $profile);
    console_check($page(['state' => 'unavailable'])['notice'] === $none && !isset($page(['state' => 'waiting'])['notice']), 'after the approval is withdrawn');
    foreach ([['console_pilot' => null] + $profile, $plain] as $index => $settings) {
        console_settings($root, $settings);
        foreach ([['waiting', ['state' => 'waiting']], ['locked', ['state' => 'locked']], ['ready', ['state' => 'ready', 'binding' => $binding]], ['unavailable', null],
            ['unavailable', $said('ready', 'locked') + ['binding' => $binding]]] as [$state, $reply]) {
            $status = $ask($reply);
            console_check(array_keys($status) === ['state', 'target', 'binding'] && $status['state'] === $state && !isset($page($reply)['notice']),
                "without the choice ($index) the page is what it was, and an answer of the new kind offers nothing: $state");
        }
    }
    foreach (["const payload = '$stranger';", 'const older = true;'] as $index => $js) {
        $older = $viewer($js);
        console_settings($root, $older + $profile);
        $shown = $page($said('ready', 'locked') + ['binding' => $binding]);
        console_check($shown['notice'] === $noViewer && $shown['target'] === null && $shown['state'] === 'unavailable', "a viewer that cannot speak it is never offered such a session ($index)");
    }
    console_settings($root, $older + $plain);
    console_check($page(['state' => 'ready', 'binding' => $binding])['state'] === 'ready', 'and it still opens the older kind');

    // ── 7. The launch page and its requests ──
    [$GLOBALS['consolePortal'], $base] = frontera_fixture_start($root);
    $cookie = null;
    $ready = $said('ready', 'locked') + ['binding' => $binding];
    $target = static function (array $reply) use ($ask): string { return $ask($reply)['target']; };
    $open = static function (string $selection) use ($base, &$cookie): array {
        $cookie = null;
        [$code, $html] = console_post($base, ['action' => 'open', 'id' => 31, 'target' => $selection], $cookie);
        preg_match('/name="handle" value="([0-9a-f]{64})"/', $html, $handle);
        return [$code, $html, $handle[1] ?? ''];
    };
    $act = static function (string $action, string $handle, array $more = []) use ($base, &$cookie): array {
        [$code, $body] = console_post($base, ['action' => $action, 'handle' => $handle] + $more, $cookie);
        return [$code, json_decode($body, true)];
    };
    $refused = ['state' => 'unavailable'];

    console_settings($root, $older + $profile);
    console_broker($root, ['status' => $ready]);
    console_check($open($target($ready))[0] === 503 && console_asked($root) === [], 'an older viewer is refused before the broker is asked');
    console_settings($root, $viewer("const payload = '$stranger';") + $profile);
    console_check($open($target($ready))[0] === 503 && console_asked($root) === [], 'and so is one that speaks the other payload');
    console_settings($root, $viewer($bundle) + $profile);
    $selection = $target($ready);
    [$code, $html, $handle] = $open($selection);
    console_check($code === 200 && str_contains($html, '<main id="ft-root" data-payload="' . ($direct ? $kind : 'console') . '">') && $handle !== ''
        && !str_contains($html, 'revision') && !str_contains($html, CONSOLE_PARTS), 'the page of such a session says so, and nothing about numbers or parts');
    console_check($act('connect', $handle) === [409, $refused] && array_column(console_asked($root), 'op') === ['status'], 'a viewer that does not say it can show this gets no session');
    console_check($act('connect', $handle, ['payload' => $stranger]) === [409, $refused] && array_column(console_asked($root), 'op') === ['status'],
        'a viewer that says the other payload gets no session');
    console_check($act('connect', $handle, ['payload' => 'frontera_console_v4'])[0] === 400 && $act('stop', $handle, $payload)[0] === 400, 'an unknown payload, or one on Stop, is refused');

    $live = ['hardExpiryMs' => mp_frontera_tunnel_now_ms() + 900_000] + $bootstrap;
    $whole = ['status' => $ready, 'connect' => ['state' => 'pending', 'attempt' => $attempt], 'progress' => ['state' => 'authorized'],
        'viewer' => ['state' => 'connected', 'bootstrap' => $live + $payload], 'stop' => ['state' => 'stop_confirmed']];
    console_broker($root, $whole);
    console_check($act('connect', $handle, $payload) === [202, ['state' => 'pending']], 'connect');
    $asked = console_asked($root);
    $envelope = static fn(string $op): array => ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => $op] + $staff;
    console_check(array_column($asked, 'op') === ['status', 'connect'] && $asked[1] == $envelope('connect') + ['binding' => $binding, 'admission_revision' => 7] + $payload,
        'connect asks again, and then names the number that was shown');
    console_check($act('progress', $handle) === [409, $refused] && $act('progress', $handle, $payload) === [200, ['state' => 'authorized']], 'progress needs the payload');
    console_check($act('progress', $handle, ['payload' => $stranger]) === [409, $refused] && $act('viewer', $handle, $pair + ['payload' => $stranger]) === [409, $refused],
        'nor does one that changes to it later');
    console_check($act('viewer', $handle, $pair) === [409, $refused], 'a claim without the payload is refused');
    [$code, $body] = $act('viewer', $handle, $pair + $payload);
    console_check($code === 200 && array_keys($body) === ['state', 'bootstrap'] && $body['bootstrap']['payload'] === $kind && !str_contains(json_encode($body), 'revision'),
        'the viewer gets its bootstrap with the payload');
    $asked = array_slice(console_asked($root), 2);
    $same = ['binding' => $binding] + $one;
    console_check($asked == [$envelope('progress') + $same + $payload, $envelope('viewer') + $same + $pair + $payload], 'both requests carry the payload and the session');
    console_broker($root, $whole);
    console_check($act('stop', $handle) === [200, ['state' => 'stop_confirmed']] && console_asked($root) == [$envelope('stop') + $same], 'Stop is the same request as ever');

    // Between the computer page and the launch, and between the launch and Connect.
    foreach ([['admission_revision' => 8] + $ready, ['binding' => str_repeat('9d', 32)] + $ready] as $index => $changed) {
        console_broker($root, ['status' => $changed]);
        [$code, $html, $handle] = $open($selection);
        console_check($code === 503 && $handle === '', "a page from before a change opens nothing ($index)");
        console_broker($root, $whole);
        [, , $handle] = $open($selection);
        console_broker($root, ['status' => $changed] + $whole);
        console_check($handle !== '' && $act('connect', $handle, $payload) === [503, $refused] && array_column(console_asked($root), 'op') === ['status'],
            "a prepared page never begins under a later number or key ($index)");
    }
    foreach (['paused', 'ordinary', 'starting', 'active', 'cleanup'] as $screen) {
        console_broker($root, ['status' => $said('waiting', $screen)] + $whole);
        [$code, $html, $handle] = $open($selection);
        console_check($code === 409 && $handle === '' && str_contains($html, '<p role="status">Frontera did not start. ' . e($texts[$screen]) . '</p>'), "the page of a refused start says $screen");
    }
    foreach (['registration of the older kind' => ['state' => 'ready', 'binding' => $binding], 'older lock report' => ['state' => 'locked']] as $name => $reply) {
        console_broker($root, ['status' => $reply] + $whole);
        [$code, $html, $handle] = $open($selection);
        console_check($handle === '' && str_contains($html, 'Frontera did not start. ') === ($code === 409), "$name: nothing opens");
    }
    foreach (['support_approvals' => [], 'console_pilot' => null] as $name => $value) {
        console_broker($root, $whole);
        [, , $handle] = $open($selection);
        $act('connect', $handle, $payload);
        console_settings($root, [$name => $value] + $profile + ($pins = $viewer($bundle)));
        console_broker($root, $whole);
        console_check($act('progress', $handle, $payload) === [503, $refused] && console_asked($root) == [$envelope('stop') + $same], "taking back $name ends the running session");
        console_settings($root, $pins + $profile);
    }
    console_broker($root, $whole);
    [, , $handle] = $open($selection);
    $act('connect', $handle, $payload);
    $act('progress', $handle, $payload);
    console_broker($root, ['viewer' => ['state' => 'connected', 'bootstrap' => $live]] + $whole);
    console_check($act('viewer', $handle, $pair + $payload) === [503, $refused] && array_column(console_asked($root), 'op') === ['viewer', 'stop'],
        'a bootstrap of the older kind is refused and the session is ended');
    console_broker($root, $whole);
    [, , $handle] = $open($selection);
    $act('connect', $handle, $payload);
    $act('progress', $handle, $payload);
    console_broker($root, ['viewer' => ['state' => 'connected', 'bootstrap' => $live + ['payload' => $stranger]]] + $whole);
    console_check($act('viewer', $handle, $pair + $payload) === [503, $refused] && array_column(console_asked($root), 'op') === ['viewer', 'stop'],
        'and so is a bootstrap for the other payload');

    // The computer gets other parts between the launch page and Connect, and during a session.
    $changed = mp_frontera_candidate_add(['frontera_support_v1', $stranger], CONSOLE_PARTS);
    console_broker($root, $whole);
    [, , $handle] = $open($selection);
    $installed($changed, $strangerVersion);
    console_broker($root, $whole);
    console_check($act('connect', $handle, $payload) === [503, $refused] && console_asked($root) === [], 'a prepared page never begins with parts that speak something else');
    $installed($full);
    console_broker($root, $whole);
    [, , $handle] = $open($selection);
    $act('connect', $handle, $payload);
    $installed($changed, $strangerVersion);
    console_broker($root, $whole);
    console_check($act('progress', $handle, $payload) === [503, $refused] && console_asked($root) == [$envelope('stop') + $same], 'and a session ends with them');
    $installed($full);

    // The older kind, on the same computer without the choice.
    console_settings($root, $plain);
    $before = ['state' => 'ready', 'binding' => $binding];
    console_broker($root, ['status' => $before, 'viewer' => ['state' => 'connected', 'bootstrap' => $live]] + $whole);
    [$code, $html, $handle] = $open($target($before));
    console_check($code === 200 && str_contains($html, '<main id="ft-root">') && !str_contains($html, 'payload'), 'the older page is what it was');
    console_check($act('connect', $handle, $payload) === [409, $refused] && $act('connect', $handle) === [202, ['state' => 'pending']] && $act('progress', $handle)[0] === 200
        && $act('viewer', $handle, $pair) == [200, ['state' => 'connected', 'bootstrap' => $live]] && $act('stop', $handle)[0] === 200, 'the older kind never takes the payload and works as ever');
    $own = ['generation' => $ordinary['generation']] + $staff;
    console_check(array_map(static fn(array $one): array => array_diff_key($one, ['protocol' => true, 'op' => true] + $own), console_asked($root))
        == [[], [], ['binding' => $binding], $same, $same + $pair, $same], 'its requests carry nothing new');
    console_broker($root, ['status' => ['state' => 'locked']]);
    [$code, $html] = $open($target($before));
    console_check($code === 409 && str_contains($html, 'Frontera did not start. Windows is locked. Frontera on this computer needs it unlocked first.'), 'its lock notice says the same reason');

    // Stop without the viewer's script answers with a page. It says the same as the viewer, and nothing about a start.
    $stopPage = static function (string $handle) use ($base, &$cookie): array {
        $context = stream_context_create(['http' => ['method' => 'POST', 'ignore_errors' => true, 'timeout' => 15,
            'content' => http_build_query(['csrf' => CONSOLE_CSRF, 'action' => 'stop', 'handle' => $handle]),
            'header' => implode("\r\n", ['Host: portal.example.com', 'X-Forwarded-Proto: https', 'Origin: ' . CONSOLE_ORIGIN,
                'Content-Type: application/x-www-form-urlencoded', 'Accept: text/html', 'Cookie: ' . $cookie])]]);
        $html = file_get_contents($base . '/frontera-v2.php', false, $context);
        preg_match('/<p role="status">(.*?)<\/p>/', (string)$html, $said);
        return [$said[1] ?? '', str_contains((string)$html, '<a href="/agent.php?id=31">Back to computer</a>')];
    };
    foreach ([['stop_confirmed', true, 'Session ended. The computer confirmed that it stopped.'],
        ['stop_unconfirmed', true, 'Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.'],
        ['stopped', true, 'Request canceled. No connection was opened.'], ['stop_confirmed', false, 'Request canceled. No connection was opened.']] as [$outcome, $connect, $text]) {
        console_broker($root, ['status' => $before, 'stop' => ['state' => $outcome]] + $whole);
        [, $html, $handle] = $open($target($before));
        console_check(str_contains($html, '<title>Front desk · Frontera · Milepost</title>'), 'the tab names its computer');
        if ($connect) $act('connect', $handle);
        console_check($stopPage($handle) === [$text, true], "the page after a Stop says: $text");
        console_check($stopPage($handle) === [$text, true], "and says it again: $text");
    }
    [$code, $html] = console_post($base, ['action' => 'open', 'id' => 32, 'target' => $selection], $cookie);
    console_check($code !== 200 && !str_contains($html, 'did not start'), 'a request that was not allowed at all says nothing about a start');
    console_check(!str_contains((string)json_encode($pdo->query('SELECT * FROM audit_log')->fetchAll()), CONSOLE_PARTS), 'the activity trail holds no parts');

    // ── 8. What a check-in leaves behind ──
    $named = ['console_pilot' => ['agent_id' => 31]];
    console_check(mp_frontera_tunnel_console_chosen($named, 31) && !mp_frontera_tunnel_console_chosen($named, 32) && !mp_frontera_tunnel_console_chosen($named, 0)
        && !mp_frontera_tunnel_console_chosen([], 31) && !mp_frontera_tunnel_console_chosen(null, 31), 'only the named computer is chosen');
    console_check(mp_frontera_candidate_stored(json_encode($full)) === CONSOLE_PARTS && mp_capabilities_from_stored(json_encode($full)) === $both, 'the parts are kept beside the capabilities and are not one');
    foreach ([null, '', strtoupper(CONSOLE_PARTS), str_repeat('0', 64), CONSOLE_PARTS . 'ab', 7, [CONSOLE_PARTS]] as $wrong) {
        console_check(mp_frontera_candidate_add($both, $wrong) === $both, 'a malformed report of the parts is dropped');
    }
    console_check(mp_frontera_candidate_add(['frontera_support_v1'], CONSOLE_PARTS) === ['frontera_support_v1']
        && mp_capabilities_sanitize([...$both, MP_FRONTERA_CANDIDATE_RECEIPT . CONSOLE_PARTS]) === $both, 'the parts count only with the capability, and no capability list can carry them');
    console_check(mp_frontera_console_withdraw(json_encode(['inventory', ...$full])) === '["inventory","frontera_support_v1"]'
        && mp_frontera_console_withdraw('["inventory"]') === null && mp_frontera_console_withdraw(null) === null, 'a check-in that lists nothing takes only these two away');
}

$kind = $argv[1] ?? null;
if ($kind === null) { // Each one loads the copied libraries afresh.
    foreach (array_keys(CONSOLE_KINDS) as $each) {
        passthru(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' ' . escapeshellarg($each), $failed);
        if ($failed !== 0) {
            exit($failed);
        }
    }
    exit;
}
$temp = realpath(sys_get_temp_dir());
$root = $temp . '/mp-frontera-console-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
$consoleBroker = $consolePortal = null;
try {
    console_run($root, $kind);
    echo "Frontera console sessions, $kind: $checks checks passed\n";
} finally {
    foreach ([$consoleBroker, $consolePortal] as $server) {
        if (is_resource($server)) {
            proc_terminate($server);
            proc_close($server);
        }
    }
    frontera_fixture_cleanup($root, $temp);
}
