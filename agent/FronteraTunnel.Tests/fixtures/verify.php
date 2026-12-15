<?php
declare(strict_types=1);

// Use the real PHP device/bridge validators from the supplied source checkout.
if (($argc !== 2 && ($argc !== 3 || $argv[2] !== 'verify-requests'))
    || !is_file($argv[1] . '/portal/lib/frontera_tunnel_bridge.php')) {
    fwrite(STDERR, "Usage: php verify.php <Milepost portal checkout with the v2 contract> [verify-requests]\n");
    exit(2);
}
require_once $argv[1] . '/portal/lib/frontera_tunnel_bridge.php';

$vector = json_decode(file_get_contents(__DIR__ . '/wire.json'), true, 8, JSON_THROW_ON_ERROR);
function check_vector(bool $ok, string $label): void
{
    if (!$ok) {
        fwrite(STDERR, "Contract fixture rejected: $label\n");
        exit(1);
    }
}

$bearerHash = hash('sha256', $vector['bearer']);
$generation = hash('sha256', implode("\n", [
    'milepost-frontera-generation-v1', $vector['tenant'], $vector['client'], $vector['agent'], $bearerHash,
]));
check_vector(hexdec(substr($generation, 0, 15)) + 1 === $vector['generation'], 'bearer-derived generation');

$profile = [
    'viewer_origin' => $vector['viewer'],
    'host_origin' => $vector['host'],
    'host_socket_target' => $vector['socket'],
    'admin_origin' => 'http://127.0.0.1:9443',
    'staff_user_id' => $vector['staff'],
];
$base = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'generation' => $vector['generation'], 'public_key' => $vector['public_key']];
$actor = ['user_id' => $vector['staff'], 'role' => 'tech'];
$destination = ['tenant_id' => $vector['tenant'], 'client_id' => $vector['client'], 'agent_id' => $vector['agent']];
$attempt = ['attempt' => $vector['attempt']];
$session = ['session' => $vector['session']];
$signature = ['signature' => str_repeat('a', 128)];
$registration = [
    'binding' => $vector['binding'],
    'nonce' => $vector['registration_nonce'],
    'registerByMs' => $vector['register_by'],
    'authorityPublicKey' => $vector['authority'],
    'hardExpiryMs' => $vector['hard_expiry'],
    'viewerOrigin' => $vector['viewer'],
    'hostOrigin' => $vector['host'],
    'hostSocketTarget' => $vector['socket'],
];
$bootstrap = [
    'role' => 'host',
    'sid' => $vector['session'],
    'binding' => $vector['binding'],
    'purpose' => 'staff',
    'viewerOrigin' => $vector['viewer'],
    'hostOrigin' => $vector['host'],
    'sourceOrigin' => $vector['host'],
    'socketTarget' => $vector['socket'],
    'authorityPublicKey' => $vector['authority'],
    'hardExpiryMs' => $vector['hard_expiry'],
    'tickets' => ['control' => $vector['control'], 'media' => $vector['media']],
];
$cases = [
    'poll' => [
        [],
        ['state' => 'launch'] + $attempt + $actor + ['challenge' => $vector['launch']],
    ],
    'prove' => [
        $attempt + $signature,
        ['state' => 'register_required'] + $attempt + $session + ['registration' => $registration],
    ],
    'register_host' => [
        $attempt + $session + ['kx' => $vector['kx'], 'sign' => $vector['sign']] + $signature,
        ['state' => 'connected', 'bootstrap' => $bootstrap],
    ],
    'challenge_media' => [
        $attempt + $session,
        ['state' => 'renewal', 'challenge' => $vector['renew']],
    ],
    'renew_media' => [
        $attempt + $session + $signature,
        ['state' => 'renewed'],
    ],
];
$requests = $argc === 3 ? json_decode(stream_get_contents(STDIN), true, 8, JSON_THROW_ON_ERROR) : null;
if ($requests !== null) {
    check_vector(is_array($requests) && count($requests) === count($cases), 'all five C# request bodies');
}
foreach ($cases as $op => [$requestFields, $responseFields]) {
    $device = $base + ['op' => $op] + $requestFields;
    $body = $requests === null ? json_encode($device, JSON_THROW_ON_ERROR) : ($requests[$op] ?? '');
    check_vector(is_string($body) && mp_frontera_tunnel_parse_device_request($body) == $device, "$op request");
    $agentRequest = $device + $destination + ($op === 'poll' ? [] : $actor);
    $expected = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL] + $responseFields;
    $reply = mp_frontera_tunnel_validate_response($op, $agentRequest, json_encode($expected, JSON_THROW_ON_ERROR), $profile, $vector['now']);
    check_vector($reply == $expected, "$op response");
}
echo "PHP device contract verified for all five operations\n";
