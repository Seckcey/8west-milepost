<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

// Load the real libraries with a fixture bootstrap so the checkout config is never loaded.
$fixture = sys_get_temp_dir() . '/mp-frontera-tunnel-bridge-' . bin2hex(random_bytes(8));
if (!mkdir($fixture, 0700)) {
    throw new RuntimeException('Could not create the fixture directory');
}
$libraries = ['frontera_tunnel.php', 'frontera_fleet.php', 'frontera_tunnel_bridge.php', 'frontera_access.php',
    'tenancy.php', 'capabilities.php', 'frontera_bridge.php'];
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
require $fixture . '/frontera_tunnel.php';

final class MpFronteraTunnelFakeTransactionalPdo extends PDO
{
    public function __construct()
    {
    }

    public function inTransaction(): bool
    {
        return true;
    }
}

function mp_frontera_tunnel_test_assert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

$clock = new FronteraTunnelDiagnostic();
$clock->readHeader("X-Frontera-Time-Ms: 1797264000000\r\n");
mp_frontera_tunnel_test_assert($clock->relayMs === 1797264000000, 'the relay sample survives the bridge');
$clock->readHeader("x-frontera-time-ms: 1797264000000\r\n");
mp_frontera_tunnel_test_assert($clock->relayMs === null, 'duplicate clock');
foreach (['0', '01797264000000', '+1797264000000', '1797264000000, 1797264000000', '1797264000000x', '99999999999999999'] as $invalid) {
    $clock = new FronteraTunnelDiagnostic();
    $clock->readHeader("X-Frontera-Time-Ms: $invalid\r\n");
    mp_frontera_tunnel_test_assert($clock->relayMs === null, 'invalid clock');
}

function mp_frontera_tunnel_test_b64u(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

function mp_frontera_tunnel_test_challenge(
    int $userId,
    array $device,
    ?string $session = null,
    ?string $nonceHex = null
): string {
    $operation = $session === null ? "\x01" : "\x02";
    $sessionBytes = $session === null
        ? str_repeat("\0", 16)
        : (string)base64_decode(strtr($session, '-_', '+/'), true);
    $prefix = "frontera-managed-device-proof-v1\0" . $operation
        . pack(
            'J5',
            $userId,
            $device['tenant_id'],
            $device['client_id'],
            $device['agent_id'],
            $device['generation']
        )
        . hash('sha256', (string)hex2bin($device['public_key']), true)
        . $sessionBytes;
    return bin2hex($prefix) . ($nonceHex ?? str_repeat('9a', 32));
}

function mp_frontera_tunnel_test_valid_v2_block(): array
{
    return [
        'enabled' => true,
        'tenant_id' => 7,
        'client_id' => 19,
        'agent_id' => 42,
        'staff_user_id' => 105,
        'viewer_origin' => 'https://portal.example.com',
        'host_socket_target' => 'wss://host-tunnel.example.com',
        'admin_origin' => 'http://127.0.0.1:19450',
        'secret' => str_repeat('7b', 32),
    ];
}

function mp_frontera_tunnel_test_run(): void
{
    // Two distinct valid NIST P-256 uncompressed SEC1 points: G and -G.
    $pubKeyG = '04'
        . '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
        . '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5';
    $pubKeyNegG = '04'
        . '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
        . 'b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a';

    // 1. SEC1 P-256 validation & enrolled fingerprint vs ASCII-hex digest.
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_sec1_p256_public_key($pubKeyG),
        'NIST P-256 generator G must validate'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_sec1_p256_public_key($pubKeyNegG),
        'NIST P-256 -G must validate'
    );
    mp_frontera_tunnel_test_assert(
        !mp_frontera_tunnel_sec1_p256_public_key('04' . str_repeat('11', 64)),
        'Off-curve 65-byte point must be rejected'
    );
    mp_frontera_tunnel_test_assert(
        !mp_frontera_tunnel_sec1_p256_public_key('02' . substr($pubKeyG, 2, 64)),
        'Compressed 33-byte SEC1 key must be rejected'
    );
    mp_frontera_tunnel_test_assert(
        !mp_frontera_tunnel_sec1_p256_public_key(
            '04ffffffff00000001000000000000000000000000ffffffffffffffffffffffff' . substr($pubKeyG, 66)
        ),
        'Coordinate equal to field prime p must be rejected'
    );
    mp_frontera_tunnel_test_assert(
        !mp_frontera_tunnel_sec1_p256_public_key(strtoupper($pubKeyG)),
        'Uppercase SEC1 hex must be rejected'
    );

    $enrolledBinding = mp_frontera_tunnel_public_key_binding($pubKeyG);
    mp_frontera_tunnel_test_assert(
        $enrolledBinding === hash('sha256', (string)hex2bin($pubKeyG))
            && $enrolledBinding !== hash('sha256', $pubKeyG),
        'Enrolled fingerprint must hash decoded 65-byte SEC1 key, not hex text'
    );

    // 2. Profile preflight, default-off, legacy coexistence rejection, and selection gating.
    $defaultOff = mp_frontera_tunnel_validate_profile([], 'https://portal.example.com/');
    mp_frontera_tunnel_test_assert($defaultOff['status'] === 'disabled', 'Missing v2 must be default-off');

    $v1PilotOnly = mp_frontera_tunnel_validate_profile([
        'origin' => 'https://bridge.example.com',
        'secret' => str_repeat('aa', 32),
        'managed_preview' => true,
        'managed_pilot' => ['tenant_id' => 7, 'client_id' => 19, 'agent_id' => 42, 'staff_user_id' => 105],
    ], 'https://portal.example.com/');
    mp_frontera_tunnel_test_assert(
        $v1PilotOnly['status'] === 'disabled'
            && mp_frontera_tunnel_select_staff(105, 7, 19, 42, $v1PilotOnly)
                === ['selected' => false, 'blocked' => false, 'config' => null],
        'Pure v1 pilot profile must remain untouched when v2 is absent'
    );

    $v1WfhOnly = mp_frontera_tunnel_validate_profile([
        'origin' => 'https://bridge.example.com',
        'secret' => str_repeat('bb', 32),
        'managed_preview' => true,
        'wfh_sessions' => true,
    ], 'https://portal.example.com/');
    mp_frontera_tunnel_test_assert($v1WfhOnly['status'] === 'disabled', 'Pure v1 WFH profile must remain untouched');

    $explicitDisabled = mp_frontera_tunnel_validate_profile(
        ['staff_tunnel_v2' => ['enabled' => false]],
        'https://portal.example.com/'
    );
    mp_frontera_tunnel_test_assert($explicitDisabled['status'] === 'disabled', 'Explicit enabled=false must be disabled');

    $validV2 = mp_frontera_tunnel_test_valid_v2_block();
    $pinJs = str_repeat('1c', 32);
    $pinCss = str_repeat('2d', 32);
    $enabledProfile = mp_frontera_tunnel_validate_profile(
        ['staff_tunnel_v2' => $validV2 + ['asset_js_sha256' => $pinJs, 'asset_css_sha256' => $pinCss]],
        'https://portal.example.com/'
    );
    mp_frontera_tunnel_test_assert(
        $enabledProfile['status'] === 'enabled'
            && ($enabledProfile['config']['host_origin'] ?? null) === 'https://frontera-host.invalid'
            && ($enabledProfile['config']['asset_js_sha256'] ?? null) === $pinJs
            && ($enabledProfile['config']['asset_css_sha256'] ?? null) === $pinCss,
        'Valid v2 profile with trailing-slash HTTPS base_url and asset pins must pass'
    );
    $cfg = $enabledProfile['config'];
    $release = ['agent_version' => '8.1.2', 'helper_version' => '2.0.0', 'payload' => 'frontera_console_v2',
        'installer_sha256' => hash('sha256', 'msi'), 'candidate_sha256' => hash('sha256', 'components')];
    $fleet = ['approval_ref' => 'fixture', 'source' => 'owner', 'valid_from' => time() - 1, 'releases' => [$release]];
    $profile = mp_frontera_tunnel_validate_profile(['staff_tunnel_v2' => ['fleet' => $fleet] + $validV2], $validV2['viewer_origin']);
    foreach ([106, 107] as $uid) {
        $selected = mp_frontera_tunnel_select_staff($uid, 7, 20, 500, $profile);
        mp_frontera_tunnel_test_assert($selected['selected'] && $selected['config']['staff_user_id'] === $uid
            && $selected['config']['client_id'] === 20, 'Fleet route is per actor and PC');
    }
    mp_frontera_tunnel_test_assert(mp_frontera_tunnel_select_staff(106, 8, 20, 500, $profile)['blocked'], 'Wrong MSP');
    foreach ([['source' => 'agent'], ['valid_from' => 0], ['releases' => [$release, $release]],
        ['releases' => [['installer_sha256' => []] + $release]], ['releases' => [['payload' => 'unknown'] + $release]],
        ['releases' => [['agent_version' => '1.40.0'] + $release]]] as $invalid) {
        mp_frontera_tunnel_test_assert(!mp_fleet_valid_profile($invalid + $fleet), 'Reject malformed approval or release');
    }
    foreach ([['tenant_id' => 7], ['tenant_id' => 7, 'client_id' => 2], ['tenant_id' => 7, 'client_id' => 2, 'agent_id' => 3]] as $scope) {
        $wire = mp_frontera_tunnel_build_request('revoke', $scope);
        mp_frontera_tunnel_test_assert($wire !== null && mp_frontera_tunnel_parse_device_request(json_encode($wire)) === null,
            'No device-side shutdown authority');
        $reply = mp_frontera_tunnel_bridge_call($cfg, 'revoke', $scope, static fn() => json_encode([
            'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'revoked']));
        mp_frontera_tunnel_test_assert($reply['state'] === 'revoked', 'Scoped relay acknowledgment');
    }
    foreach ([['agent_id' => 3], ['tenant_id' => 7, 'agent_id' => 3], ['tenant_id' => 7, 'role' => 'admin'],
        ['tenant_id' => 7, 'client_id' => 0]] as $bad) {
        mp_frontera_tunnel_test_assert(mp_frontera_tunnel_build_request('revoke', $bad) === null, 'Reject ambiguous scope');
    }

    $explicitHostOriginProfile = mp_frontera_tunnel_validate_profile(
        ['staff_tunnel_v2' => $validV2 + ['host_origin' => 'https://frontera-host.invalid']],
        'https://portal.example.com'
    );
    mp_frontera_tunnel_test_assert(
        $explicitHostOriginProfile['status'] === 'enabled',
        'Explicit literal https://frontera-host.invalid host_origin must pass'
    );

    $syntheticProfile = mp_frontera_tunnel_validate_profile([
        'staff_tunnel_v2' => [
            'enabled' => true,
            'tenant_id' => 1,
            'client_id' => 2,
            'agent_id' => 3,
            'staff_user_id' => 4,
            'viewer_origin' => 'https://127.0.0.1:18443',
            'host_socket_target' => 'wss://127.0.0.1:18444',
            'admin_origin' => 'http://127.0.0.1:18445',
            'secret' => str_repeat('3e', 32),
        ],
    ], 'https://127.0.0.1:18443/');
    mp_frontera_tunnel_test_assert(
        $syntheticProfile['status'] === 'enabled',
        'Synthetic 127.0.0.1 profile with distinct unprivileged ports must pass'
    );

    // Mixed v1/v2 rejections.
    foreach ([
        ['origin' => 'http://127.0.0.1:19000', 'staff_tunnel_v2' => $validV2],
        ['secret' => str_repeat('aa', 32), 'staff_tunnel_v2' => $validV2],
        ['managed_preview' => true, 'staff_tunnel_v2' => $validV2],
        ['wfh_sessions' => true, 'staff_tunnel_v2' => ['enabled' => false]],
        ['managed_pilot' => ['tenant_id' => 7, 'client_id' => 19, 'agent_id' => 42, 'staff_user_id' => 105], 'staff_tunnel_v2' => $validV2],
    ] as $idx => $mixedFrontera) {
        $mixed = mp_frontera_tunnel_validate_profile($mixedFrontera, 'https://portal.example.com/');
        $sel = mp_frontera_tunnel_select_staff(105, 7, 19, 42, $mixed);
        mp_frontera_tunnel_test_assert(
            $mixed['status'] === 'mixed' && $sel['selected'] === true && $sel['blocked'] === true,
            "Mixed v1/v2 case #$idx must fail closed"
        );
    }

    // Misconfigured v2 fail-closed checks.
    $invalidVariants = [
        [array_diff_key($validV2, ['enabled' => true]), 'https://portal.example.com/'],
        [['enabled' => 1] + $validV2, 'https://portal.example.com/'],
        [['tenant_id' => 0] + $validV2, 'https://portal.example.com/'],
        [['staff_user_id' => '105'] + $validV2, 'https://portal.example.com/'],
        [$validV2, 'http://portal.example.com/'],
        [$validV2, 'https://portal.example.com/subpath'],
        [$validV2, 'https://portal.example.com//'],
        [$validV2, 'https://other.example.com/'],
        [['host_origin' => 'https://portal.example.com'] + $validV2, 'https://portal.example.com/'],
        [['host_origin' => 'https://frontera-host.invalid/'] + $validV2, 'https://portal.example.com/'],
        [['host_socket_target' => 'wss://portal.example.com'] + $validV2, 'https://portal.example.com/'],
        [['host_socket_target' => 'wss://portal.example.com:18443'] + $validV2, 'https://portal.example.com/'],
        [['host_socket_target' => 'wss://host-tunnel.example.com:19450'] + $validV2, 'https://portal.example.com/'],
        [[
            'viewer_origin' => 'https://portal.example.com:18443',
            'host_socket_target' => 'wss://127.0.0.1:18443',
        ] + $validV2, 'https://portal.example.com:18443/'],
        [['admin_origin' => 'https://127.0.0.1:19450'] + $validV2, 'https://portal.example.com/'],
        [['admin_origin' => 'http://127.0.0.1:1023'] + $validV2, 'https://portal.example.com/'],
        [['admin_origin' => 'http://localhost:19450'] + $validV2, 'https://portal.example.com/'],
        [['admin_origin' => 'http://admin.example.com:19450'] + $validV2, 'https://portal.example.com/'],
        [['secret' => str_repeat('00', 32)] + $validV2, 'https://portal.example.com/'],
        [['secret' => strtoupper(str_repeat('7b', 32))] + $validV2, 'https://portal.example.com/'],
        [['asset_js_sha256' => 'bad'] + $validV2, 'https://portal.example.com/'],
        [['asset_css_sha256' => str_repeat('0', 64)] + $validV2, 'https://portal.example.com/'],
        [['unexpected_field' => true] + $validV2, 'https://portal.example.com/'],
    ];
    foreach ($invalidVariants as $idx => [$badBlock, $testBaseUrl]) {
        $badProfile = mp_frontera_tunnel_validate_profile(['staff_tunnel_v2' => $badBlock], $testBaseUrl);
        $badSel = mp_frontera_tunnel_select_staff(105, 7, 19, 42, $badProfile);
        mp_frontera_tunnel_test_assert(
            $badProfile['status'] === 'invalid' && $badSel['selected'] === true && $badSel['blocked'] === true,
            "Invalid v2 variant #$idx must fail closed"
        );
    }

    // Selection checks for nominated vs non-nominated staff & devices.
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_select_staff(105, 7, 19, 42, $enabledProfile)
            === ['selected' => true, 'blocked' => false, 'config' => $cfg],
        'Exact nominated staff tuple must be selected'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_select_staff(999, 7, 19, 42, $enabledProfile)
            === ['selected' => false, 'blocked' => true, 'config' => null],
        'Non-nominated staff user must be blocked on v2 installation'
    );
    $tokenHash = hash('sha256', 'synthetic enrolled device');
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_select_device([
            'id' => 42,
            'tenant_id' => 7,
            'client_id' => 19,
            'isolated' => 0,
            'auth_token_hash' => $tokenHash,
        ], $enabledProfile) === ['selected' => true, 'blocked' => false, 'config' => $cfg],
        'Exact nominated non-isolated device must be selected'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_select_device([
            'id' => 42,
            'tenant_id' => 7,
            'client_id' => 19,
            'isolated' => 1,
            'auth_token_hash' => $tokenHash,
        ], $enabledProfile) === ['selected' => false, 'blocked' => true, 'config' => null],
        'Isolated device must be rejected'
    );

    // 3. Canonical DNS, origin, and WSS socket target rules.
    foreach ([
        'https://Portal.example.com',
        'https://portal.example.com:443',
        'https://portal.example.com/',
        'https://xn--bcher-kva.example.com',
        'https://portal.xn--p1ai',
        'https://frontera-host.invalid',
        'https://app.localhost',
        'https://localhost',
        'https://portal.a',
        'https://portal.123',
        'https://192.168.1.1:8443',
        'https://127.0.0.1',
        'https://127.0.0.1:443',
        'https://127.0.0.1:1023',
        'https://-bad.example.com',
        'https://portal.example.com.',
    ] as $badHttps) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_canonical_https_origin($badHttps) === null,
            "Bad HTTPS origin must be rejected: $badHttps"
        );
    }
    foreach ([
        'wss://host.example.com:443',
        'wss://host.example.com/',
        'wss://host.example.com/ws',
        'wss://host.example.com?ticket=1',
        'wss://frontera-host.invalid',
        'wss://host.localhost',
        'wss://127.0.0.1:1023',
    ] as $badWss) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_canonical_wss_target($badWss) === null,
            "Bad WSS target must be rejected: $badWss"
        );
    }
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_canonical_https_origin('https://portal.example.com:8443') === 'https://portal.example.com:8443'
            && mp_frontera_tunnel_canonical_wss_target('wss://relay.example.org:9443') === 'wss://relay.example.org:9443',
        'Non-default ports on canonical DNS endpoints must pass'
    );

    // 4. Exact int64 generation (> 2^53 JS MAX_SAFE_INTEGER) and strict JSON decoder checks.
    $enrollmentRow = [
        'id' => 42,
        'tenant_id' => 7,
        'client_id' => 19,
        'os_name' => 'Windows 11 Pro',
        'agent_uid' => 'a1b2c3d4-e5f6-4789-abcd-ef0123456789',
        'auth_token_hash' => $tokenHash,
        'enrolled_at' => '2025-01-15 09:30:00',
        'staff_role' => 'admin',
    ];
    $staffIdentity = mp_frontera_staff_identity($enrollmentRow, 105);
    mp_frontera_tunnel_test_assert(
        is_array($staffIdentity)
            && is_int($staffIdentity['generation'])
            && $staffIdentity['generation'] > 9007199254740992,
        'Generation must be an exact 64-bit integer above JS MAX_SAFE_INTEGER'
    );

    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_decode_json_object('{"ok":true,"msg":"hello.world:1e5","n":' . $staffIdentity['generation'] . '}')
            === ['ok' => true, 'msg' => 'hello.world:1e5', 'n' => $staffIdentity['generation']],
        'Strict JSON decoder must preserve exact int64 and punctuation inside strings'
    );
    foreach ([
        '[]',
        '{"a":1,"a":2}',
        '{"state":"waiting","\u0073tate":"waiting"}',
        '{"nested":{"k":1,"\u006b":2}}',
        '{"flt":1.0}',
        '{"exp":1e5}',
        '{"overflow":9223372036854775808}',
        '{"list":[]}',
        "{\"bad\":\"\xFF\"}",
        '{"pad":"' . str_repeat('x', MP_FRONTERA_TUNNEL_BODY_LIMIT) . '"}',
    ] as $idx => $badJson) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_decode_json_object($badJson) === null,
            "Strict JSON decoder must reject malformed input #$idx"
        );
    }

    // 5. Request and response validation across all 10 operations.
    $nowMs = 1_765_000_000_000;
    $attempt = str_repeat('a5', 16);
    $session = mp_frontera_tunnel_test_b64u(str_repeat("\x11", 16));
    $sid = mp_frontera_tunnel_test_b64u(str_repeat("\x22", 16));
    $kx = mp_frontera_tunnel_test_b64u(str_repeat("\x33", 32));
    $sign = mp_frontera_tunnel_test_b64u(str_repeat("\x44", 32));
    $scopeDigest = mp_frontera_tunnel_test_b64u(str_repeat("\x55", 32));
    $nonce = mp_frontera_tunnel_test_b64u(str_repeat("\x66", 32));
    $authorityPub = mp_frontera_tunnel_test_b64u(str_repeat("\x77", 32));
    $ticketControl = mp_frontera_tunnel_test_b64u(str_repeat("\x88", 32));
    $ticketMedia = mp_frontera_tunnel_test_b64u(str_repeat("\x99", 32));
    $signature = str_repeat('5c', 64);
    $enrolledScopeCollision = mp_frontera_tunnel_test_b64u((string)hex2bin($enrolledBinding));

    $deviceBase = [
        'tenant_id' => $staffIdentity['tenant_id'],
        'client_id' => $staffIdentity['client_id'],
        'agent_id' => $staffIdentity['agent_id'],
        'generation' => $staffIdentity['generation'],
    ];

    // poll (omits user_id and role on wire; validates registered + launch).
    $pollFields = ['public_key' => $pubKeyG, 'lease' => str_repeat('a4', 32)];
    $pollReq = mp_frontera_tunnel_build_request('poll', $deviceBase + $pollFields);
    mp_frontera_tunnel_test_assert($pollReq !== null && count($pollReq) === 8, 'leased poll request must have 8 fields');
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_build_request('poll', $staffIdentity + $pollFields) === null,
        'poll request must reject staff fields on wire'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'poll',
            $pollReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"registered"}',
            $cfg,
            $nowMs
        ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'registered'],
        'poll registered response must validate'
    );
    $echo = ['payload' => 'frontera_console_v2', 'admission_revision' => 5, 'report_seq' => 2];
    $consolePoll = $pollReq + $echo + ['console_state' => 'desktop'];
    $hinted = $consolePoll + ['wake_hint' => true];
    $registered = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'registered'] + $echo;
    $answer = static fn($request, $extra, $dynamic = true) => mp_frontera_tunnel_validate_response(
        'poll', $request, json_encode($registered + $extra), $cfg + ['fleet' => []], $nowMs, $dynamic);
    foreach ([true, false] as $pending) {
        $extra = ['wake_pending' => $pending];
        mp_frontera_tunnel_test_assert($answer($hinted, $extra) === $registered + $extra, 'fleet hint forwarded');
        mp_frontera_tunnel_test_assert($answer($consolePoll, $extra) === null && $answer($hinted, $extra, false) === null,
            'no unsolicited hint or pilot extension');
    }
    mp_frontera_tunnel_test_assert($answer($hinted, []) === $registered && $answer($consolePoll, [], false) === $registered
        && $answer($hinted, ['wake_pending' => 1]) === null && $answer($hinted, ['wake_pending' => null]) === null
        && mp_frontera_tunnel_validate_request(['wake_hint' => 1] + $consolePoll) === null
        && mp_frontera_tunnel_validate_request(['wake_hint' => true] + $pollReq) === null, 'exact old echo and strict opt-in');

    $launchChallenge = mp_frontera_tunnel_test_challenge(105, $pollReq);
    $launchJson = json_encode([
        'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
        'state' => 'launch',
        'attempt' => $attempt,
        'user_id' => 105,
        'role' => 'admin',
        'challenge' => $launchChallenge,
    ], JSON_UNESCAPED_SLASHES);
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response('poll', $pollReq, (string)$launchJson, $cfg, $nowMs) !== null,
        'poll launch response with valid Op-1 challenge must validate'
    );
    $wrongUserChallenge = mp_frontera_tunnel_test_challenge(999, $pollReq);
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response('poll', $pollReq, (string)json_encode([
            'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
            'state' => 'launch',
            'attempt' => $attempt,
            'user_id' => 999,
            'role' => 'admin',
            'challenge' => $wrongUserChallenge,
        ]), $cfg, $nowMs) === null,
        'poll launch for non-nominated staff_user_id must be rejected'
    );

    // An authenticated lock report can only suppress availability.
    $statusReq = mp_frontera_tunnel_build_request('status', $staffIdentity);
    $lockNotice = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => 'console_locked', 'generation' => $deviceBase['generation']];
    $lockReq = mp_frontera_tunnel_build_request('console_locked', $deviceBase);
    $locked = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'locked'];
    $lockBody = json_encode($locked, JSON_THROW_ON_ERROR);
    mp_frontera_tunnel_test_assert($lockReq !== null && count($lockReq) === 6
        && mp_frontera_tunnel_parse_device_request(json_encode($lockNotice, JSON_THROW_ON_ERROR)) === $lockNotice,
        'Lock report requires only protocol, operation and enrollment generation from the Agent');
    foreach (['user_id', 'role', 'lease', 'binding', 'public_key', 'agent_id', 'unlocked', 'password'] as $extra) {
        mp_frontera_tunnel_test_assert(mp_frontera_tunnel_parse_device_request(
            json_encode($lockNotice + [$extra => 'extra'], JSON_THROW_ON_ERROR)) === null,
            'Unexpected field in lock report must be rejected');
    }
    mp_frontera_tunnel_test_assert(mp_frontera_tunnel_build_request('console_locked', $staffIdentity) === null
        && mp_frontera_tunnel_build_request('console_unlocked', $deviceBase) === null,
        'Staff cannot impersonate a device and no unlock action exists');
    foreach (['console_locked' => $lockReq, 'status' => $statusReq] as $operation => $request) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_validate_response($operation, $request, $lockBody, $cfg, $nowMs) === $locked
            && mp_frontera_tunnel_validate_response($operation, $request,
                json_encode($locked + ['binding' => $enrolledBinding], JSON_THROW_ON_ERROR), $cfg, $nowMs) === null,
            'Locked response may never contain a target binding');
    }
    mp_frontera_tunnel_test_assert($statusReq !== null && count($statusReq) === 8, 'status request must have 8 fields');
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'status',
            $statusReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"waiting"}',
            $cfg,
            $nowMs
        ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'waiting'],
        'status waiting must validate'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'status',
            $statusReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"ready","binding":"' . $enrolledBinding . '"}',
            $cfg,
            $nowMs
        ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'ready', 'binding' => $enrolledBinding],
        'status ready must validate'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'status',
            $statusReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"ready","binding":"' . str_repeat('0', 64) . '"}',
            $cfg,
            $nowMs
        ) === null,
        'status ready with zero binding must be rejected'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'status',
            $statusReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"unavailable","extra":1}',
            $cfg,
            $nowMs
        ) === null,
        'unavailable with extra fields must be rejected'
    );

    // connect & progress.
    $connectReq = mp_frontera_tunnel_build_request('connect', $staffIdentity + ['binding' => $enrolledBinding]);
    mp_frontera_tunnel_test_assert($connectReq !== null, 'connect request must validate');
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'connect',
            $connectReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"pending","attempt":"' . $attempt . '"}',
            $cfg,
            $nowMs
        ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'pending', 'attempt' => $attempt],
        'connect pending must validate'
    );

    $progressReq = mp_frontera_tunnel_build_request(
        'progress',
        $staffIdentity + ['binding' => $enrolledBinding, 'attempt' => $attempt]
    );
    foreach (['pending', 'authorized'] as $progState) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_validate_response(
                'progress',
                (array)$progressReq,
                '{"protocol":"frontera-staff-tunnel-v2","state":"' . $progState . '"}',
                $cfg,
                $nowMs
            ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => $progState],
            "progress $progState must validate"
        );
    }
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'progress',
            (array)$progressReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"authorized","session":"' . $session . '"}',
            $cfg,
            $nowMs
        ) === null,
        'progress with extra secret fields must be rejected'
    );

    // prove -> register_required (12s registration window, 30m hard expiry, matching attempt, scope != enrolled).
    $proveReq = mp_frontera_tunnel_build_request('prove', $staffIdentity + [
        'public_key' => $pubKeyG,
        'attempt' => $attempt,
        'signature' => $signature,
    ]);
    $validReg = [
        'binding' => $scopeDigest,
        'nonce' => $nonce,
        'registerByMs' => $nowMs + MP_FRONTERA_TUNNEL_REGISTER_WINDOW_MS,
        'authorityPublicKey' => $authorityPub,
        'hardExpiryMs' => $nowMs + MP_FRONTERA_TUNNEL_MAX_LIFETIME_MS,
        'viewerOrigin' => 'https://portal.example.com',
        'hostOrigin' => 'https://frontera-host.invalid',
        'hostSocketTarget' => 'wss://host-tunnel.example.com',
    ];
    $kind = 'frontera_console_v2';
    $renewable = ['payload' => $kind, 'admission_revision' => 1, 'hardExpiryMs' => MP_FRONTERA_TUNNEL_RENEWABLE_MS] + $validReg;
    $wrongLifetime = ['hardExpiryMs' => MP_FRONTERA_TUNNEL_RENEWABLE_MS - 1] + $renewable;
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_registration($renewable, $cfg, $enrolledBinding, $nowMs, $kind, true) !== null
        && mp_frontera_tunnel_validate_registration($renewable, $cfg, $enrolledBinding, $nowMs, $kind, false) === null
        && mp_frontera_tunnel_validate_registration($wrongLifetime, $cfg, $enrolledBinding, $nowMs, $kind, true) === null,
        'Only the exact fleet console marker removes the fixed end'
    );
    $proveReply = [
        'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
        'state' => 'register_required',
        'attempt' => $attempt,
        'session' => $session,
        'registration' => $validReg,
    ];
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'prove',
            (array)$proveReq,
            (string)json_encode($proveReply, JSON_UNESCAPED_SLASHES),
            $cfg,
            $nowMs
        ) !== null,
        'prove register_required at exact 12s / 30m bounds must validate'
    );
    foreach ([
        array_replace($proveReply, ['attempt' => str_repeat('b6', 16)]),
        array_replace_recursive($proveReply, ['registration' => ['binding' => $enrolledScopeCollision]]),
        array_replace_recursive($proveReply, ['registration' => ['registerByMs' => $nowMs]]),
        array_replace_recursive($proveReply, ['registration' => ['registerByMs' => $nowMs + 12_001]]),
        array_replace_recursive($proveReply, ['registration' => ['hardExpiryMs' => $nowMs + 1_800_001]]),
        array_replace_recursive($proveReply, ['registration' => ['registerByMs' => $nowMs + 10_000, 'hardExpiryMs' => $nowMs + 9_999]]),
        array_replace_recursive($proveReply, ['registration' => ['viewerOrigin' => 'https://evil.example.com']]),
        array_replace_recursive($proveReply, ['registration' => ['hostOrigin' => 'https://portal.example.com']]),
        array_replace_recursive($proveReply, ['registration' => ['hostSocketTarget' => 'wss://evil.example.com']]),
    ] as $idx => $badProve) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_validate_response(
                'prove',
                (array)$proveReq,
                (string)json_encode($badProve, JSON_UNESCAPED_SLASHES),
                $cfg,
                $nowMs
            ) === null,
            "Invalid prove response variant #$idx must be rejected"
        );
    }

    // viewer & register_host -> connected(bootstrap alone of correct side).
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_build_request('viewer', $staffIdentity + [
            'binding' => $enrolledBinding,
            'attempt' => $attempt,
            'kx' => $kx,
            'sign' => $kx,
        ]) === null,
        'viewer request with identical kx and sign keys must be rejected'
    );
    $viewerReq = mp_frontera_tunnel_build_request('viewer', $staffIdentity + [
        'binding' => $enrolledBinding,
        'attempt' => $attempt,
        'kx' => $kx,
        'sign' => $sign,
    ]);
    $registerHostReq = mp_frontera_tunnel_build_request('register_host', $staffIdentity + [
        'public_key' => $pubKeyG,
        'attempt' => $attempt,
        'session' => $session,
        'kx' => $kx,
        'sign' => $sign,
        'signature' => $signature,
    ]);
    $viewerBootstrap = [
        'role' => 'viewer',
        'sid' => $sid,
        'binding' => $scopeDigest,
        'purpose' => 'staff',
        'viewerOrigin' => 'https://portal.example.com',
        'hostOrigin' => 'https://frontera-host.invalid',
        'sourceOrigin' => 'https://portal.example.com',
        'socketTarget' => 'wss://portal.example.com',
        'authorityPublicKey' => $authorityPub,
        'hardExpiryMs' => $nowMs + 900_000,
        'tickets' => ['control' => $ticketControl, 'media' => $ticketMedia],
    ];
    $hostBootstrap = array_replace($viewerBootstrap, [
        'role' => 'host',
        'sid' => $session,
        'sourceOrigin' => 'https://frontera-host.invalid',
        'socketTarget' => 'wss://host-tunnel.example.com',
    ]);
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'viewer',
            (array)$viewerReq,
            (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => $viewerBootstrap,
            ], JSON_UNESCAPED_SLASHES),
            $cfg,
            $nowMs
        ) !== null,
        'viewer connected bootstrap must validate'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'register_host',
            (array)$registerHostReq,
            (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => $hostBootstrap,
            ], JSON_UNESCAPED_SLASHES),
            $cfg,
            $nowMs
        ) !== null,
        'register_host connected bootstrap must validate'
    );

    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'register_host',
            (array)$registerHostReq,
            json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => array_replace($hostBootstrap, ['sid' => $sid]),
            ], JSON_THROW_ON_ERROR),
            $cfg,
            $nowMs
        ) === null,
        'register_host must reject a bootstrap for a different session'
    );

    // Reject a wrong side, purpose, target, duplicate tickets or a scope equal to the enrolled fingerprint.
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'viewer',
            (array)$viewerReq,
            (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => $hostBootstrap,
            ], JSON_UNESCAPED_SLASHES),
            $cfg,
            $nowMs
        ) === null,
        'viewer must reject host-side bootstrap'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'register_host',
            (array)$registerHostReq,
            (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => $viewerBootstrap,
            ], JSON_UNESCAPED_SLASHES),
            $cfg,
            $nowMs
        ) === null,
        'register_host must reject viewer-side bootstrap'
    );
    foreach ([
        array_replace($viewerBootstrap, ['purpose' => 'wfh']),
        array_replace($viewerBootstrap, ['sourceOrigin' => 'https://frontera-host.invalid']),
        array_replace($viewerBootstrap, ['socketTarget' => 'wss://host-tunnel.example.com']),
        array_replace($viewerBootstrap, ['socketTarget' => 'wss://127.0.0.1:19450']),
        array_replace($viewerBootstrap, ['socketTarget' => 'wss://unrelated.example.com']),
        array_replace($viewerBootstrap, ['socketTarget' => 'wss://portal.example.com:18443']),
        array_replace($viewerBootstrap, ['binding' => $enrolledScopeCollision]),
        array_replace($viewerBootstrap, ['hardExpiryMs' => $nowMs]),
        array_replace($viewerBootstrap, ['hardExpiryMs' => $nowMs + 1_800_001]),
        array_replace($viewerBootstrap, ['tickets' => ['control' => $ticketControl, 'media' => $ticketControl]]),
    ] as $idx => $badViewerBoot) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_validate_response(
                'viewer',
                (array)$viewerReq,
                (string)json_encode([
                    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                    'state' => 'connected',
                    'bootstrap' => $badViewerBoot,
                ], JSON_UNESCAPED_SLASHES),
                $cfg,
                $nowMs
            ) === null,
            "Invalid viewer bootstrap variant #$idx must be rejected"
        );
    }
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'viewer',
            (array)$viewerReq,
            (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'session' => $session,
                'bootstrap' => $viewerBootstrap,
            ], JSON_UNESCAPED_SLASHES),
            $cfg,
            $nowMs
        ) === null,
        'connected response with extra top-level fields alongside bootstrap must be rejected'
    );

    // challenge_media, renew_media, stop.
    $challengeMediaReq = mp_frontera_tunnel_build_request('challenge_media', $staffIdentity + [
        'public_key' => $pubKeyG,
        'attempt' => $attempt,
        'session' => $session,
    ]);
    $renewalChallenge = mp_frontera_tunnel_test_challenge(105, (array)$challengeMediaReq, $session);
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'challenge_media',
            (array)$challengeMediaReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"renewal","challenge":"' . $renewalChallenge . '"}',
            $cfg,
            $nowMs
        ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'renewal', 'challenge' => $renewalChallenge],
        'challenge_media renewal with valid Op-2 session-bound challenge must validate'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'challenge_media',
            (array)$challengeMediaReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"renewal","challenge":"' . $launchChallenge . '"}',
            $cfg,
            $nowMs
        ) === null,
        'challenge_media must reject Op-1 zero-session challenge'
    );

    $renewReq = mp_frontera_tunnel_build_request('renew_media', $staffIdentity + [
        'public_key' => $pubKeyG,
        'attempt' => $attempt,
        'session' => $session,
        'signature' => $signature,
    ]);
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_validate_response(
            'renew_media',
            (array)$renewReq,
            '{"protocol":"frontera-staff-tunnel-v2","state":"renewed"}',
            $cfg,
            $nowMs
        ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'renewed'],
        'renew_media renewed must validate'
    );

    $stopReq = mp_frontera_tunnel_build_request('stop', $staffIdentity + [
        'binding' => $enrolledBinding,
        'attempt' => $attempt,
    ]);
    foreach (['stopped', 'stop_confirmed', 'stop_unconfirmed'] as $stopState) {
        mp_frontera_tunnel_test_assert(
            mp_frontera_tunnel_validate_response(
                'stop',
                (array)$stopReq,
                '{"protocol":"frontera-staff-tunnel-v2","state":"' . $stopState . '"}',
                $cfg,
                $nowMs
            ) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => $stopState],
            "stop $stopState must validate"
        );
    }

    // 6. Guarded snapshot verification, transactional stale-read block, suppression, and best-effort revoke.
    $txPdo = new MpFronteraTunnelFakeTransactionalPdo();
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_staff_snapshot($txPdo, 105, 7, 19, 42) === null
            && mp_frontera_tunnel_device_snapshot($txPdo, [
                'id' => 42,
                'tenant_id' => 7,
                'client_id' => 19,
                'isolated' => 0,
                'auth_token_hash' => $tokenHash,
            ]) === null,
        'Snapshots inside an active caller transaction must be rejected'
    );

    $revisionA = str_repeat('e1', 32);
    $revisionB = str_repeat('e2', 32);
    $snapOnline = mp_frontera_tunnel_build_snapshot($cfg, $revisionA, $enrollmentRow, 105, true, true);
    $snapOfflineForStop = mp_frontera_tunnel_build_snapshot($cfg, $revisionA, $enrollmentRow, 105, false, false);
    $snapRevisionChanged = mp_frontera_tunnel_build_snapshot($cfg, $revisionB, $enrollmentRow, 105, true, true);
    $snapRoleChanged = mp_frontera_tunnel_build_snapshot(
        $cfg,
        $revisionA,
        array_replace($enrollmentRow, ['staff_role' => 'tech']),
        105,
        true,
        true
    );
    mp_frontera_tunnel_test_assert(
        $snapOnline !== null && $snapOfflineForStop !== null
            && mp_frontera_tunnel_build_snapshot($cfg, $revisionA, $enrollmentRow, 105, false, true) === null,
        'Snapshot builder must require online heartbeat unless requireOnline=false'
    );

    // Non-canonical base64url (padded, non-zero trailing slack bits, all-zero) must be rejected.
    $valid16B64 = mp_frontera_tunnel_test_b64u(str_repeat("\x01", 16)); // ends in 'AQ' ('Q' = index 16, low 4 bits 0000)
    $nonCanonicalSlack16 = substr($valid16B64, 0, 21) . 'R'; // 'R' = index 17, low 4 bits 0001 (non-zero slack bit)
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_base64url_nonzero($valid16B64, 16)
            && !mp_frontera_tunnel_base64url_nonzero($nonCanonicalSlack16, 16)
            && !mp_frontera_tunnel_base64url_nonzero($valid16B64 . '==', 16)
            && !mp_frontera_tunnel_base64url_nonzero(mp_frontera_tunnel_test_b64u(str_repeat("\0", 16)), 16),
        'Base64url helper must reject non-zero slack bits, padding, and all-zero payloads'
    );

    // 6a. Happy-path guarded calls succeed when pre/post snapshots remain identical.
    $viewerOk = mp_frontera_tunnel_guarded_call(
        static fn(bool $reqOnline): ?array => $reqOnline ? $snapOnline : null,
        'viewer',
        ['binding' => $enrolledBinding, 'attempt' => $attempt, 'kx' => $kx, 'sign' => $sign],
        deviceSide: false,
        transport: static fn(): array => [
            'status' => 200,
            'content_type' => 'application/json',
            'body' => (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'connected',
                'bootstrap' => $viewerBootstrap,
            ], JSON_UNESCAPED_SLASHES),
            'now_ms' => $nowMs,
        ]
    );
    mp_frontera_tunnel_test_assert(
        ($viewerOk['state'] ?? null) === 'connected'
            && ($viewerOk['bootstrap']['role'] ?? null) === 'viewer',
        'Guarded viewer call must succeed when pre and post snapshots match'
    );

    $lockTransport = static fn(): array => ['status' => 200, 'content_type' => 'application/json',
        'body' => $lockBody, 'now_ms' => $nowMs];
    $lockFields = ['generation' => $snapOnline['staff']['generation']];
    $reports = 0;
    foreach ([$snapOnline, $snapRevisionChanged, $snapOfflineForStop, null] as $afterReport) {
        $reads = 0;
        $reported = mp_frontera_tunnel_guarded_call(
            static function (bool $online) use (&$reads, $snapOnline, $afterReport): ?array {
                return $online && ++$reads === 1 ? $snapOnline : $afterReport;
            }, 'console_locked', $lockFields, deviceSide: true, transport: $lockTransport);
        mp_frontera_tunnel_test_assert($reads === 2
            && $reported['state'] === ($afterReport === $snapOnline ? 'locked' : 'unavailable'),
            'Only a matching live device before and after a lock notice receives the acknowledgment');
    }
    $stale = mp_frontera_tunnel_guarded_call(static fn(bool $online): ?array => $online ? $snapOnline : null,
        'console_locked', ['generation' => $lockFields['generation'] + 1], deviceSide: true,
        transport: static function () use (&$reports): array { $reports++; return []; });
    mp_frontera_tunnel_test_assert($reports === 0 && $stale['state'] === 'unavailable',
        'Stale enrollment cannot report a lock for a replacement');
    $pollOk = mp_frontera_tunnel_guarded_call(
        static fn(bool $reqOnline): ?array => $reqOnline ? $snapOnline : null,
        'poll',
        $pollFields,
        deviceSide: true,
        transport: static fn(): array => [
            'status' => 200,
            'content_type' => 'application/json',
            'body' => (string)json_encode([
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'launch',
                'attempt' => $attempt,
                'user_id' => 105,
                'role' => 'admin',
                'challenge' => $launchChallenge,
            ], JSON_UNESCAPED_SLASHES),
            'now_ms' => $nowMs,
        ]
    );
    mp_frontera_tunnel_test_assert(
        ($pollOk['state'] ?? null) === 'launch' && ($pollOk['attempt'] ?? null) === $attempt,
        'Guarded device poll launch must succeed when actor and snapshots match'
    );

    // 6b. Mid-call revision shift during connect suppresses pending reply and revokes newly minted attempt.
    $calls = [];
    $readCount = 0;
    $connectSuppressed = mp_frontera_tunnel_guarded_call(
        static function (bool $reqOnline) use (&$readCount, $snapOnline, $snapRevisionChanged): ?array {
            $readCount++;
            return $readCount === 1 ? $snapOnline : $snapRevisionChanged;
        },
        'connect',
        ['binding' => $enrolledBinding],
        deviceSide: false,
        transport: static function (array $pCfg, string $body, string $op) use (&$calls, $attempt, $nowMs): array {
            $calls[] = ['op' => $op, 'payload' => json_decode($body, true)];
            $wire = $op === 'connect'
                ? '{"protocol":"frontera-staff-tunnel-v2","state":"pending","attempt":"' . $attempt . '"}'
                : '{"protocol":"frontera-staff-tunnel-v2","state":"stopped"}';
            return ['status' => 200, 'content_type' => 'application/json', 'body' => $wire, 'now_ms' => $nowMs];
        }
    );
    mp_frontera_tunnel_test_assert(
        $connectSuppressed === mp_frontera_tunnel_unavailable()
            && count($calls) === 2
            && $calls[0]['op'] === 'connect'
            && $calls[1]['op'] === 'stop'
            && ($calls[1]['payload']['attempt'] ?? null) === $attempt
            && ($calls[1]['payload']['binding'] ?? null) === $enrolledBinding,
        'On-disk revision change after connect must suppress result and best-effort revoke attempt'
    );

    // 6b. Mid-call role change during viewer suppresses bootstrap and revokes known attempt.
    $calls = [];
    $readCount = 0;
    $viewerSuppressed = mp_frontera_tunnel_guarded_call(
        static function (bool $reqOnline) use (&$readCount, $snapOnline, $snapRoleChanged): ?array {
            $readCount++;
            return $readCount === 1 ? $snapOnline : $snapRoleChanged;
        },
        'viewer',
        ['binding' => $enrolledBinding, 'attempt' => $attempt, 'kx' => $kx, 'sign' => $sign],
        deviceSide: false,
        transport: static function (array $pCfg, string $body, string $op) use (
            &$calls,
            $viewerBootstrap,
            $nowMs
        ): array {
            $calls[] = ['op' => $op, 'payload' => json_decode($body, true)];
            $wire = $op === 'viewer'
                ? (string)json_encode([
                    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                    'state' => 'connected',
                    'bootstrap' => $viewerBootstrap,
                ], JSON_UNESCAPED_SLASHES)
                : '{"protocol":"frontera-staff-tunnel-v2","state":"stop_confirmed"}';
            return ['status' => 200, 'content_type' => 'application/json', 'body' => $wire, 'now_ms' => $nowMs];
        }
    );
    mp_frontera_tunnel_test_assert(
        $viewerSuppressed === mp_frontera_tunnel_unavailable()
            && count($calls) === 2
            && $calls[0]['op'] === 'viewer'
            && $calls[1]['op'] === 'stop'
            && ($calls[1]['payload']['role'] ?? null) === 'admin'
            && ($calls[1]['payload']['attempt'] ?? null) === $attempt,
        'Mid-call staff role change during viewer must suppress bootstrap and revoke attempt'
    );

    // 6c. An admin launch remains queued when the primary now authorizes the same actor as tech.
    $calls = [];
    $pendingAttempt = $attempt;
    $newAttempt = str_repeat('bc', 16);
    $transport = static function (array $pCfg, string $body, string $op) use (
        &$calls,
        &$pendingAttempt,
        $attempt,
        $newAttempt,
        $enrolledBinding,
        $launchChallenge,
        $snapOnline,
        $snapRoleChanged,
        $nowMs
    ): array {
        $payload = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
        $calls[] = ['op' => $op, 'payload' => $payload];
        $reply = mp_frontera_tunnel_unavailable();
        if ($op === 'poll' && $pendingAttempt === $attempt) {
            $reply = [
                'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
                'state' => 'launch',
                'attempt' => $attempt,
                'user_id' => 105,
                'role' => 'admin',
                'challenge' => $launchChallenge,
            ];
        } elseif ($op === 'stop' && $pendingAttempt === $attempt
            && array_diff_assoc($snapOnline['staff'] + ['binding' => $enrolledBinding, 'attempt' => $attempt], $payload) === []) {
            $pendingAttempt = null;
            $reply['state'] = 'stopped';
        } elseif ($op === 'connect' && $pendingAttempt === null
            && array_diff_assoc($snapRoleChanged['staff'] + ['binding' => $enrolledBinding], $payload) === []) {
            $pendingAttempt = $newAttempt;
            $reply['state'] = 'pending';
            $reply['attempt'] = $newAttempt;
        }
        return ['status' => 200, 'body' => json_encode($reply, JSON_THROW_ON_ERROR), 'now_ms' => $nowMs];
    };
    $readCurrentTech = static fn(bool $requireOnline): ?array => $snapRoleChanged;
    $pollRoleMismatch = mp_frontera_tunnel_guarded_call(
        $readCurrentTech,
        'poll',
        $pollFields,
        deviceSide: true,
        transport: $transport
    );
    mp_frontera_tunnel_test_assert(
        $pollRoleMismatch === mp_frontera_tunnel_unavailable()
            && count($calls) === 2
            && !array_key_exists('user_id', $calls[0]['payload'])
            && !array_key_exists('role', $calls[0]['payload'])
            && $calls[1]['op'] === 'stop'
            && $pendingAttempt === null,
        'Poll must suppress an outdated launch and use its exact original identity for cancellation'
    );
    $freshConnect = mp_frontera_tunnel_guarded_call(
        $readCurrentTech,
        'connect',
        ['binding' => $enrolledBinding],
        transport: $transport
    );
    mp_frontera_tunnel_test_assert(
        $freshConnect['state'] === 'pending' && $freshConnect['attempt'] === $newAttempt
            && $pendingAttempt === $newAttempt,
        'Cancellation frees the slot immediately for a connect using the current primary role'
    );

    // 6d. Stop proceeds cleanly even when agent heartbeat is stale (online=false).
    $stopWhenOffline = mp_frontera_tunnel_guarded_call(
        static fn(bool $reqOnline): ?array => $reqOnline ? null : $snapOfflineForStop,
        'stop',
        ['binding' => $enrolledBinding, 'attempt' => $attempt],
        deviceSide: false,
        transport: static fn(): string => '{"protocol":"frontera-staff-tunnel-v2","state":"stop_confirmed"}'
    );
    mp_frontera_tunnel_test_assert(
        $stopWhenOffline === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'stop_confirmed'],
        'Stop must succeed without fresh heartbeat or gateway readiness'
    );

    // 6e. Side separation and transport status/content-type enforcement.
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_guarded_call(
            static fn(): ?array => $snapOnline,
            'viewer',
            ['binding' => $enrolledBinding, 'attempt' => $attempt, 'kx' => $kx, 'sign' => $sign],
            deviceSide: true,
            transport: static fn(): string => '{}'
        ) === mp_frontera_tunnel_unavailable(),
        'Device side must never execute staff viewer operation'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_bridge_call(
            $cfg,
            'status',
            $staffIdentity,
            static fn(): array => ['status' => 502, 'content_type' => 'application/json', 'body' => '{"protocol":"frontera-staff-tunnel-v2","state":"waiting"}']
        ) === mp_frontera_tunnel_unavailable(),
        'Non-200 HTTP response must fail closed to unavailable'
    );
    mp_frontera_tunnel_test_assert(
        mp_frontera_tunnel_bridge_call(
            $cfg,
            'status',
            $staffIdentity,
            static fn(): array => ['status' => 200, 'content_type' => 'text/html', 'body' => '{"protocol":"frontera-staff-tunnel-v2","state":"waiting"}']
        ) === mp_frontera_tunnel_unavailable(),
        'Non-JSON Content-Type response must fail closed to unavailable'
    );
}

mp_frontera_tunnel_test_run();
echo "frontera_tunnel_bridge_test: OK\n";
