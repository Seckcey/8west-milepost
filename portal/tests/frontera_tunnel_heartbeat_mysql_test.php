<?php
/** Exercise v2 discovery through a real Windows heartbeat against disposable MySQL. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once __DIR__ . '/frontera_tunnel_fixture.php';

function frt_heartbeat(string $upstream, string $bearer, bool $support = false, ?array $fields = null): array
{
    $curl = curl_init($upstream . '/api/heartbeat.php');
    try {
        curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($fields ?? ['agent_version' => $support ? '1.33.4' : '1.31.1', 'last_user' => 'synthetic-user',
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

/** Issue only synthetic, same-origin requests to the disposable portal. Never follow the ID redirect. */
function frt_local_page(string $upstream, string $cookie, array $fields, bool $json = false, bool $policy = false): array
{
    $curl = curl_init($upstream . ($policy ? '/frontera-policy.php' : '/frontera-v2.php'));
    try {
        curl_setopt_array($curl, [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => http_build_query($fields), CURLOPT_COOKIE => $cookie,
            CURLOPT_HTTPHEADER => ['X-Forwarded-Proto: https', 'Host: 127.0.0.1:10443', 'Origin: https://127.0.0.1:10443',
                'Accept: ' . ($json ? 'application/json' : 'text/html')],
            CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*',
            CURLOPT_CONNECTTIMEOUT_MS => 500, CURLOPT_TIMEOUT_MS => 5000, CURLOPT_RETURNTRANSFER => true,
        ]);
        $body = curl_exec($curl);
        frt_check(is_string($body), 'Expected a local page response');
        return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body, curl_getinfo($curl, CURLINFO_REDIRECT_URL)];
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
                $body = str_replace('\\', '/', $path) === str_replace('\\', '/', APP_ROOT . '/feed.json') ? @file_get_contents($path, false, null, 0, $max + 1) : false;
                return is_string($body) && strlen($body) <= $max ? $body : null;
            }

            public static function write(string $path, string $body, int $max): bool
            {
                return str_replace('\\', '/', $path) === str_replace('\\', '/', APP_ROOT . '/feed.json') && strlen($body) <= $max && file_put_contents($path, $body) === strlen($body);
            }
        }
        PHP);
    }
    $profile = FRONTERA_TEST_SCOPE + [
        'enabled' => true, 'viewer_origin' => 'https://127.0.0.1:10443', 'host_origin' => 'https://frontera-host.invalid',
        'host_socket_target' => 'wss://127.0.0.1:11443', 'admin_origin' => 'http://127.0.0.1:12443',
        'secret' => bin2hex(random_bytes(32)),
    ];
    frt_config($root, $config, $profile);
    require_once "$root/lib/render.php";
    ini_set('session.save_path', "$root/sessions");
    session_start_secure();
    $csrf = bin2hex(random_bytes(32));
    $_SESSION = ['uid' => FRONTERA_TEST_SCOPE['staff_user_id'], 'auth_origin' => 'local', 'csrf' => $csrf];
    $cookie = session_name() . '=' . session_id();
    frt_check(session_write_close(), 'Isolated password sign-in');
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
    $stage = 'show the ID handoff to the selected password user';
    frt_config($root, $config, ['support_approvals' => [$approval]] + $profile, true);
    $switch = ['action' => 'sign_in', 'csrf' => $csrf, 'id' => 31];
    $open = ['action' => 'open', 'target' => str_repeat('a', 64)] + $switch;
    [$code, $html] = frt_local_page($upstream, $cookie, $open);
    frt_check($code === 200 && str_contains($html, 'Switch to 8 West ID')
        && str_contains($html, '/assets/css/app.css?v=') && str_contains($html, '/agent.php?id=31')
        && !str_contains($html, 'name="handle"') && !str_contains($html, '<script'), 'Styled switch page without a viewer');
    $stage = 'keep invalid sign-in requests out of the handoff';
    [$code, $body] = frt_local_page($upstream, $cookie, $switch, true);
    frt_check($code === 400 && json_decode($body, true) === ['state' => 'unavailable'], 'No JSON redirect');
    foreach ([['csrf' => str_repeat('b', 64)], ['id' => 32]] as $invalid) {
        [$code, $body] = frt_local_page($upstream, $cookie, $invalid + $switch);
        frt_check($code === 403 && !str_contains($body, 'Switch to 8 West ID'), 'No switch for unrelated requests');
    }
    $stage = 'switch only on explicit choice and leave the connection unopened';
    [$code, , $url] = frt_local_page($upstream, $cookie, $switch);
    frt_check($code === 303 && $url === 'https://id.8westit.com/launch.php?product=milepost&return=client.php%3Fid%3D23',
        'ID handoff retains only the selected client');
    frt_check(frt_local_page($upstream, $cookie, $open)[0] === 403, 'Old local sign-in ended');
    echo "PASS local sign-in guidance and explicit ID handoff\n";
    frt_config($root, $config, $profile);
    [$status, $revoked] = frt_heartbeat($upstream, $tokens[31]['bearer'], true);
    frt_check($status === 200 && ($revoked['frontera'] ?? null) === $offer,
        'Removing the policy must restore attended discovery on the next heartbeat');
    echo "PASS authorized, legacy and revoked enrollment transitions\n";

    $stage = 'offer sessions on the Windows screen only to the chosen computer with the approved parts';
    $parts = str_repeat('ab', 32);
    $pilot = ['enabled' => true, 'client_id' => 23, 'agent_id' => 31, 'enrollment_generation' => $generation, 'candidate_sha256' => $parts];
    $chosen = ['support_approvals' => [$approval], 'console_pilot' => $pilot] + $profile;
    $said = ['agent_version' => '1.33.10', 'last_user' => '', 'frontera_candidate_sha256' => $parts,
        'capabilities' => ['heartbeat_presence', 'inventory', 'frontera_support_v1', 'frontera_console_v2']];
    $beat = static function (array $change = [], array $without = []) use ($upstream, $tokens, $said, $pdo): array {
        [$status, $reply] = frt_heartbeat($upstream, $tokens[31]['bearer'], fields: array_diff_key($change + $said, array_flip($without)));
        frt_check($status === 200 && ($reply['ok'] ?? false) === true && ($reply['agent_id'] ?? null) === 31, 'Core heartbeat');
        return [$reply['frontera'] ?? null, (string)$pdo->query('SELECT capabilities_json FROM agents WHERE id = 31')->fetchColumn(), $reply['frontera_failure_ack'] ?? null];
    };
    frt_config($root, $config, ['support_approvals' => [$approval]] + $profile);
    [$ordinary, $stored] = $beat();
    frt_check(array_keys($ordinary) === ['contract', 'generation', 'ttl_seconds'] && str_contains($stored, 'frontera_candidate:' . $parts)
        && str_contains($stored, 'frontera_console_v2'), 'Inventory does not grant console access');
    $others = array_slice(array_values(array_diff(array_keys(mp_capabilities_registry()), MP_FRONTERA_CONSOLE_PAYLOADS)), 0, 32);
    $full = mp_capabilities_from_stored($beat(['capabilities' => $others])[1]);
    frt_check(count($full) > 20, 'Exercise a full list of ordinary capabilities');
    foreach ([['frontera_console_v1', ...$others], [...MP_FRONTERA_CONSOLE_PAYLOADS, ...$others],
              [...$others, 'frontera_console_v2']] as $input) {
        $storedCaps = $beat(['agent_version' => '1.33.10', 'capabilities' => $input])[1];
        $decoded = mp_capabilities_from_stored($storedCaps);
        frt_check(array_values(array_diff($decoded, MP_FRONTERA_CONSOLE_PAYLOADS)) === $full
            && array_values(array_intersect($decoded, MP_FRONTERA_CONSOLE_PAYLOADS)) === mp_frontera_console_inventory($input),
            'A full list loses nothing to an entry that does not count');
    }
    frt_config($root, $config, ['console_pilot' => ['agent_id' => 32] + $pilot] + $chosen);
    frt_check($beat()[0] === $ordinary && str_contains($beat()[1], 'frontera_candidate:'), 'A different nomination still grants nothing');
    frt_config($root, $config, $chosen);
    [$console] = $beat();
    frt_check(is_int($console['generation'] ?? null) && !in_array($console['generation'], [$generation, $ordinary['generation']], true)
        && $console === ['contract' => FRONTERA_TEST_PROTOCOL, 'generation' => $console['generation'], 'ttl_seconds' => 90,
            'payload' => 'frontera_console_v2', 'candidate_sha256' => $parts], 'Exactly the five fields, under its own generation');
    frt_check($beat()[0] === $console, 'The next check-in extends the same offer');
    frt_check($beat(['frontera_candidate_sha256' => str_repeat('cd', 32)])[0] === null && $beat([], ['frontera_candidate_sha256'])[0] === null,
        'Other or unnamed parts get no offer at all');
    frt_check($beat()[0] === $console, 'The approved parts again');
    [$silent, $stored] = $beat([], ['capabilities']);
    frt_check($silent === $ordinary && !str_contains($stored, 'frontera_console') && !str_contains($stored, 'frontera_candidate:')
        && str_contains($stored, 'frontera_support_v1') && str_contains($stored, 'inventory'), 'A check-in without its list no longer speaks for the parts');
    frt_check($beat(['agent_version' => '1.33.9'])[0] === $ordinary, 'An older version keeps the ordinary offer');
    frt_check($beat(['capabilities' => ['frontera_support_v1', 'frontera_candidate:' . $parts]])[0] === $ordinary, 'The list itself cannot name parts');
    $changed = str_repeat('cd', 32);
    frt_config($root, $config, ['console_pilot' => ['candidate_sha256' => $changed] + $pilot] + $chosen);
    frt_check($beat()[0] === null, 'An earlier candidate loses its offer');
    [$replacement, $stored] = $beat(['frontera_candidate_sha256' => $changed]);
    frt_check(is_int($replacement['generation'] ?? null) && $replacement['generation'] !== $console['generation']
        && $replacement === array_replace($console, ['candidate_sha256' => $changed, 'generation' => $replacement['generation']])
        && mp_frontera_candidate_stored($stored) === $changed, 'A changed candidate gets a new generation');
    frt_config($root, $config, $chosen);
    $current = $said['capabilities'];
    $old = 'frontera_console_v1';
    foreach ([['frontera_support_v1', $old], [$old, ...$current], [...$current, ' FRONTERA_CONSOLE_V1 '], [...$current, ...$others, $old]] as $invalid) {
        frt_check($beat()[0] === $console, 'A fresh FC02 report qualifies');
        [$bad, $stored] = $beat(['capabilities' => $invalid]);
        frt_check($bad === null && !str_contains($stored, 'frontera_console_v') && !str_contains($stored, 'frontera_candidate:')
            && in_array(MP_FRONTERA_CONSOLE_REJECTED, json_decode($stored, true), true), 'No offer, payload or parts after a mixed report or downgrade');
    }
    [$silent, $stored] = $beat([], ['capabilities']);
    frt_check($silent === $ordinary && !str_contains($stored, 'frontera_console'), 'Withdrawal clears the rejection');
    frt_check($beat()[0] === $console, 'Only the approved parts qualify again');
    frt_config($root, $config, ['console_pilot' => ['enabled' => false] + $pilot] + $chosen);
    frt_check($beat()[0] === $ordinary && $beat(['capabilities' => [...$current, $old]])[0] === $ordinary, 'Switching it off restores the ordinary offer');
    frt_config($root, $config, $profile);
    echo "PASS pilot offer stays nominated while all Windows computers can report inventory\n";
    $stage = 'verify additive fleet schema, switches, releases and update stops';
    require __DIR__ . '/frontera_fleet_mysql_cases.php';
    frt_config($root, $config, $profile);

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
} catch (Throwable $failure) {
    $reason = $failure instanceof FronteraTunnelFixtureFailure ? $failure->getMessage() : get_class($failure) . ' ' . $failure->getCode();
    fwrite(STDERR, "FAIL could not $stage ($reason at " . basename($failure->getFile()) . ':' . $failure->getLine() . ")\n");
    $result = 1;
} finally {
    frt_stop_portal($server);
    try {
        // $drop runs on a separate connection. An assertion inside the offer test
        // must release its transaction (including metadata locks) before DROP.
        if (isset($pdo) && $pdo->inTransaction()) $pdo->rollBack();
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
