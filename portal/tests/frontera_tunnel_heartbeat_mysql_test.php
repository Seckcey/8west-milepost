<?php
/** Exercise v2 discovery through a real Windows heartbeat against disposable MySQL. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once __DIR__ . '/frontera_tunnel_fixture.php';

function frt_heartbeat(string $upstream, string $bearer, bool $support = false): array
{
    $curl = curl_init($upstream . '/api/heartbeat.php');
    try {
        curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode(['agent_version' => $support ? '1.33.4' : '1.31.1', 'last_user' => 'synthetic-user',
                'capabilities' => ['heartbeat_presence', 'inventory', 'rustdesk_remote_in',
                    ...($support ? ['frontera_support_v1'] : [])]], JSON_THROW_ON_ERROR),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-Forwarded-Proto: https', 'Authorization: Bearer ' . $bearer],
            CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*', CURLOPT_CONNECTTIMEOUT_MS => 500, CURLOPT_TIMEOUT_MS => 5000,
            CURLOPT_RETURNTRANSFER => true,
        ]);
        $body = curl_exec($curl);
        frt_check(is_string($body) && strlen($body) <= 8192, 'Expected bounded heartbeat JSON');
        return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), json_decode($body, true, 16, JSON_THROW_ON_ERROR)];
    } finally {
        curl_close($curl);
    }
}

$root = $server = $drop = null;
$stage = 'create the isolated schema';
$result = 0;
$previousUmask = umask(0077);
try {
    [$pdo, $config, $drop] = frt_database();
    $tokens = frt_seed($pdo);
    $temp = realpath(sys_get_temp_dir());
    frt_check($temp !== false, 'Use a real temporary directory');
    $root = $temp . '/mp-frontera-tunnel-heartbeat-' . bin2hex(random_bytes(8));
    frt_stage_portal($root);
    $profile = FRONTERA_TEST_SCOPE + [
        'enabled' => true, 'viewer_origin' => 'https://127.0.0.1:10443', 'host_origin' => 'https://frontera-host.invalid',
        'host_socket_target' => 'wss://127.0.0.1:11443', 'admin_origin' => 'http://127.0.0.1:12443',
        'secret' => bin2hex(random_bytes(32)),
    ];
    frt_config($root, $config, $profile);
    $stage = 'start the exact heartbeat route';
    [$server, $upstream] = frontera_fixture_start($root);

    $stage = 'preserve the enrolled Windows generation and core heartbeat';
    [$status, $reply] = frt_heartbeat($upstream, $tokens[31]['bearer']);
    $offer = $reply['frontera'] ?? null;
    frt_check($status === 200 && ($reply['ok'] ?? false) === true && ($reply['agent_id'] ?? null) === 31
        && ($reply['pending_jobs'] ?? null) === 0 && ($reply['rustdesk']['relay_host'] ?? null) === 'synthetic-rustdesk.invalid'
        && $offer === ['contract' => FRONTERA_TEST_PROTOCOL, 'generation' => (int)$tokens[31]['generation'], 'ttl_seconds' => 90],
        'Expected exactly the v2 discovery offer and core fields');
    $generation = $offer['generation'];
    frt_check(is_int($generation) && $generation > 9_007_199_254_740_992 && (int)(float)$generation !== $generation,
        'Expected an opaque generation outside the safe JS integer range');
    echo "PASS exact v2 discovery, core heartbeat and RustDesk\n";

    $stage = 'preserve attended discovery and rotate only a capable approved enrollment';
    $approval = FRONTERA_TEST_SCOPE + ['role' => 'tech', 'scope' => 'screen_and_control',
        'enrollment_generation' => $generation, 'valid_from' => time() - 30, 'expires_at' => time() + 3600,
        'approval_ref' => 'synthetic-heartbeat'];
    frt_config($root, $config, ['support_approvals' => [$approval]] + $profile);
    [$status, $legacy] = frt_heartbeat($upstream, $tokens[31]['bearer']);
    frt_check($status === 200 && ($legacy['frontera'] ?? null) === $offer, 'Legacy host must remain attended');
    [$status, $capable] = frt_heartbeat($upstream, $tokens[31]['bearer'], true);
    $changed = $capable['frontera']['generation'] ?? null;
    frt_check($status === 200 && is_int($changed) && $changed !== $generation
        && $capable['frontera'] === array_replace($offer, ['generation' => $changed]),
        'Only the opaque registration generation may change on approval');
    $approval['expires_at'] = 'until_revoked';
    frt_config($root, $config, ['support_approvals' => [$approval]] + $profile);
    [$status, $standing] = frt_heartbeat($upstream, $tokens[31]['bearer'], true);
    $standingGeneration = $standing['frontera']['generation'] ?? null;
    frt_check($status === 200 && is_int($standingGeneration) && $standingGeneration !== $changed
        && $standingGeneration !== $generation, 'Standing approval has a distinct generation');
    frt_config($root, $config, $profile);
    [$status, $revoked] = frt_heartbeat($upstream, $tokens[31]['bearer'], true);
    frt_check($status === 200 && ($revoked['frontera'] ?? null) === $offer,
        'Removing the policy must restore attended discovery on the next heartbeat');
    echo "PASS authorized, legacy and revoked enrollment transitions\n";

    $stage = 'reject v2 discovery for the foreign enrolled device and invalid bearer';
    [$status, $other] = frt_heartbeat($upstream, $tokens[32]['bearer']);
    frt_check($status === 200 && ($other['ok'] ?? false) === true && ($other['agent_id'] ?? null) === 32
        && !array_key_exists('frontera', $other), 'Foreign enrollment should have only core heartbeat');
    [$status, $denied] = frt_heartbeat($upstream, str_repeat('a', 64));
    frt_check($status === 401 && !array_key_exists('frontera', $denied), 'Invalid bearer should not get discovery');
    echo "PASS foreign enrollment and invalid bearer\n";

    $stage = 'preserve core heartbeat when the nominated actor or profile is unavailable';
    $pdo->exec("UPDATE users SET role = 'wfh' WHERE id = 42");
    [$status, $role] = frt_heartbeat($upstream, $tokens[31]['bearer']);
    frt_check($status === 200 && ($role['ok'] ?? false) === true && !array_key_exists('frontera', $role), 'Nonstaff nomination should fail');
    $pdo->exec("UPDATE users SET role = 'tech' WHERE id = 42");
    frt_config($root, $config, ['enabled' => false] + $profile);
    [$status, $disabled] = frt_heartbeat($upstream, $tokens[31]['bearer']);
    frt_check($status === 200 && ($disabled['ok'] ?? false) === true && !array_key_exists('frontera', $disabled), 'Disabled v2 should stay absent');
    echo "PASS nonstaff nomination and disabled profile preserve heartbeat\n";
} catch (Throwable) {
    fwrite(STDERR, "FAIL could not $stage\n");
    $result = 1;
} finally {
    frt_stop_portal($server);
    try {
        if ($drop !== null) {
            $drop();
        }
        if ($root !== null && is_dir($root)) {
            frontera_fixture_cleanup($root, $temp);
        }
    } catch (Throwable) {
        fwrite(STDERR, "FAIL could not clean up the generated synthetic fixture\n");
        $result = 1;
    }
    umask($previousUmask);
}
exit($result);
