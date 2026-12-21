<?php
/** Real routes, isolated PHP sessions, synthetic ID claims and a disposable loopback relay. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($root, $pdo, $refreshFeed, $normalized, $upstream, $binding, $csrf)) exit(1);

$stage = 'exercise protected switches and launch routes';
$now = time();
$session = ['suite_subject' => 't1u42', 'suite_session_version' => '1.2'];
$testClaims = ['sub' => 't1u42', '8west:session_version' => '1.2', 'exp' => $now + 60];
frt_check(mp_fleet_claims_bound(['auth_time' => $now - 900] + $testClaims, $session, $now, true)
    && !mp_fleet_claims_bound(['auth_time' => $now - 901] + $testClaims, $session, $now, true)
    && mp_fleet_claims_bound(['auth_time' => $now - 901] + $testClaims, $session, $now, false)
    && !mp_fleet_claims_bound(['exp' => $now] + $testClaims, $session, $now, false), 'Only On has the 900-second boundary');
frt_check(!mp_fleet_valid_profile(['require_mfa' => 'false'] + $fleet)
    && !mp_fleet_second_factor(['8west:mfa_authenticated' => true] + $testClaims), 'No string switches or incomplete claims');

$fixtureLogin = static function (int $uid, ?bool $factor, int $age = 60) use ($root, $csrf): string {
    global $CONFIG;
    $sso = $CONFIG['suite_sso'];
    $role = $uid === 44 ? 'admin' : 'tech';
    $sid = bin2hex(random_bytes(16));
    $session = ['uid' => $uid, 'csrf' => $csrf, 'auth_origin' => $factor === null ? 'local' : 'sso'];
    if ($factor !== null) $session += ['suite_subject' => "t1u$uid", 'suite_tenant_slug' => '8west',
        'suite_role' => $role, 'suite_session_version' => '1.2'];
    $encoded = '';
    foreach ($session as $key => $value) $encoded .= $key . '|' . serialize($value);
    frontera_fixture_write("$root/sessions/sess_$sid", $encoded);
    $cookie = "EIGHTWEST_RMM=$sid";
    if ($factor === null) return $cookie;
    $b64 = static fn(string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
    $jwt = ['iss' => $sso['issuer'], 'sub' => "t1u$uid", 'email' => "user$uid@fixture.invalid",
        '8west:products' => ['milepost'], '8west:tenant' => '8west', '8west:role' => $role, '8west:session_version' => '1.2',
        'auth_time' => time() - $age, 'exp' => time() + 600, 'amr' => $factor ? ['pwd', 'otp'] : ['pwd']];
    if ($factor) $jwt += ['8west:auth_policy' => SUITE_MFA_POLICY_VERSION, '8west:mfa_authenticated' => true,
        '8west:mfa_time' => time() - $age];
    $token = $b64('{"alg":"HS256","typ":"JWT"}') . '.' . $b64(json_encode($jwt, JSON_THROW_ON_ERROR));
    return "$cookie; ewid_token=$token." . $b64(hash_hmac('sha256', $token, $sso['sso_secret'], true));
};
$publishFixture = static function () use ($root): void {
    global $CONFIG;
    frontera_fixture_write("$root/config/config.php", '<?php return ' . var_export($CONFIG, true) . ";\n");
};
mkdir("$root/broker/public", 0700, true);
mkdir("$root/broker/sessions", 0700);
frontera_fixture_write("$root/broker/public/index.php", <<<'PHP'
    <?php
    $req = json_decode(file_get_contents('php://input'), true, 16, JSON_THROW_ON_ERROR);
    $dir = dirname(__DIR__);
    file_put_contents("$dir/operations", $req['op'] . ' ' . ($req['attempt'] ?? '-') . "\n", FILE_APPEND);
    if ($req['op'] === 'status') file_put_contents("$dir/preparing", ($req['prepare'] ?? false) === true ? 'yes' : 'no');
    $replies = json_decode(file_get_contents("$dir/replies.json"), true);
    header('Content-Type: application/json');
    echo json_encode(['protocol' => 'frontera-staff-tunnel-v2'] + ($replies[$req['op']] ?? ['state' => 'unavailable']));
    PHP);
$fixedAttempt = bin2hex(random_bytes(16));
frontera_fixture_write("$root/broker/replies.json", json_encode([
    'revoke' => ['state' => 'revoked'], 'status' => ['state' => 'ready', 'payload' => 'frontera_console_v2',
        'binding' => $binding, 'console_state' => 'locked', 'admission_revision' => 5],
    'progress' => ['state' => 'authorized'], 'connect' => ['state' => 'pending', 'attempt' => $fixedAttempt], 'stop' => ['state' => 'stopped'],
], JSON_THROW_ON_ERROR));
[$broker, $adminOrigin] = frontera_fixture_start("$root/broker");
try {
    $dir = "$root/config/frontera-staff-tunnel";
    mkdir($dir, 0700);
    $manifest = ['version' => 2];
    foreach (['js' => "const payload = 'frontera_console_v2';", 'css' => 'main { display: block; }'] as $ext => $content) {
        frontera_fixture_write("$dir/viewer.$ext", $content);
        $manifest[$ext . '_sha256'] = hash('sha256', $content);
        $settings["asset_{$ext}_sha256"] = $manifest[$ext . '_sha256'];
    }
    frontera_fixture_write("$dir/manifest.json", json_encode($manifest, JSON_THROW_ON_ERROR));
    $CONFIG['frontera']['staff_tunnel_v2'] = ['admin_origin' => $adminOrigin] + $settings;
    $publishFixture();
    $refreshFeed();
    $policy = static function (string $cookie, bool $off, ?string $token = null) use ($pdo, $upstream, $csrf): int {
        $revision = mp_fleet_switches($pdo, 1, 23, 31)['pc']['revision'];
        return frt_local_page($upstream, $cookie, ['csrf' => $token ?? $csrf, 'scope' => 'pc', 'agent_id' => 31,
            'client_id' => 23, 'disabled' => (int)$off] + ($off ? [] : ['revision' => $revision]), false, true)[0];
    };
    frt_check($policy($fixtureLogin(42, true), true) === 403 && $policy($fixtureLogin(44, true), true, 'wrong') === 403
        && !mp_fleet_switches($pdo, 1, 23, 31)['pc']['disabled'], 'Off requires admin and CSRF');
    foreach ([$fixtureLogin(44, null), $fixtureLogin(44, true, 901)] as $cookie) {
        frt_check($policy($cookie, true) === 303 && $policy($cookie, false) === 403
            && $policy($fixtureLogin(44, true), false) === 303, 'Password and old ID sign-in can withdraw but cannot enable');
    }
    $CONFIG['suite_sso']['enabled'] = false;
    $publishFixture();
    frt_check($policy($fixtureLogin(44, true), true) === 303 && mp_fleet_switches($pdo, 1, 23, 31)['pc']['disabled'],
        'Off succeeds with ID unavailable and no revision');
    $CONFIG['suite_sso']['enabled'] = true;
    $publishFixture();
    frt_check($policy($fixtureLogin(44, true), false) === 303, 'Restore only after verification');

    $openFleet = static function (int $user, string $cookie) use ($pdo, $upstream, $csrf, $binding): array {
        $s = mp_frontera_tunnel_staff_snapshot($pdo, $user, 1, 23, 31);
        frt_check(isset($s['fleet_policy']), 'Fleet snapshot available');
        $target = mp_frontera_tunnel_staff_target($s['staff'], $s['config'], $binding, $s['console'] + ['admission_revision' => 5]);
        return frt_local_page($upstream, $cookie, ['action' => 'open', 'csrf' => $csrf, 'id' => 31, 'target' => $target]);
    };
    $browser = $fixtureLogin(42, false);
    $savedReplies = file_get_contents("$root/broker/replies.json");
    $waiting = json_decode($savedReplies, true);
    $waiting['status']['state'] = 'waiting';
    $waiting['status']['console_state'] = 'checking';
    unset($waiting['status']['binding']);
    frontera_fixture_write("$root/broker/replies.json", json_encode($waiting));
    $stale = mp_frontera_tunnel_staff_status($pdo, 42, 1, 23, 31);
    frt_check(file_get_contents("$root/broker/preparing") === 'no', 'Page status does not prepare a viewer');
    frt_check(isset($stale['wait_target']) && $stale['target'] === null, 'Stale fleet page can request a check but has no launch target');
    require_once "$root/lib/frontera_tunnel_assets.php";
    require_once "$root/lib/computer_head.php";
    require_once "$root/lib/scripts.php";
    $computer = $pdo->query('SELECT * FROM agents WHERE id=31')->fetch();
    $targetConfig = mp_frontera_tunnel_staff_snapshot($pdo, 42, 1, 23, 31)['config'];
    $computer['frontera'] = mp_frontera_tunnel_page_state($stale, $targetConfig, 'sso', null, mp_frontera_tunnel_now_ms());
    ob_start();
    mp_computer_head(['agent' => $computer, 'platform' => 'windows', 'online' => true, 'isAdmin' => false,
        'remoteDecision' => ['launch_allowed' => true], 'csrf' => $csrf]);
    $head = ob_get_clean();
    frt_check(str_contains($head, 'id="cp-frontera-open"') && str_contains($head, $stale['wait_target'])
        && str_contains($head, 'Waiting for Frontera to check in'), 'Computer page offers one click while checking');
    $badAssets = ['asset_js_sha256' => str_repeat('0', 64)] + $targetConfig;
    frt_check(!isset(mp_frontera_tunnel_page_state($stale, $badAssets, 'sso', null, mp_frontera_tunnel_now_ms())['wait_target']),
        'A waiting computer still requires a verified viewer');
    $check = ['action' => 'check', 'id' => 31, 'csrf' => $csrf, 'target' => $stale['wait_target']];
    $busy = $fixtureLogin(42, false);
    for ($i = 0; $i < 96; $i++) {
        frt_check(frt_local_page($upstream, $busy, $check, true)[0] === 200, 'Allow a full waiting loop');
    }
    frt_check(file_get_contents("$root/broker/preparing") === 'yes', 'Check requests viewer preparation');
    $beforeLimit = file_get_contents("$root/broker/operations");
    frt_check(frt_local_page($upstream, $busy, $check, true)[0] === 429
        && file_get_contents("$root/broker/operations") === $beforeLimit, 'Limit repeated checks before relay demand');
    $pdo->prepare('UPDATE agents SET capabilities_json=? WHERE id=33')->execute([$computer['capabilities_json']]);
    $second = mp_frontera_tunnel_staff_status($pdo, 42, 1, 23, 33);
    $secondCheck = ['id' => 33, 'target' => $second['wait_target']] + $check;
    frt_check(frt_local_page($upstream, $busy, $secondCheck, true)[0] === 200,
        'Checking another computer has its own allowance');
    [$code, $body] = frt_local_page($upstream, $browser, $check, true);
    frt_check($code === 200 && json_decode($body, true) === ['state' => 'waiting'], 'Click waits while wake is blocked');
    frontera_fixture_write("$root/broker/replies.json", $savedReplies);
    frt_check(frt_local_page($upstream, $browser, ['target' => str_repeat('a', 64)] + $check, true)[0] === 409,
        'Wait cannot cross a changed selection');
    [$code, $body] = frt_local_page($upstream, $browser, $check, true);
    $fresh = json_decode($body, true);
    frt_check($code === 200 && $fresh['state'] === 'ready', 'Scheduled poll releases waiting page');
    unlink("$root/broker/preparing");
    [$code, $page] = frt_local_page($upstream, $browser, ['action' => 'open', 'target' => $fresh['target']] + $check);
    frt_check(file_get_contents("$root/broker/preparing") === 'yes', 'Open requests viewer preparation');
    frt_check($code === 200 && str_contains($page, 'name="handle"'), 'Waiting click opens a viewer after a fresh report');
    [$code, $page] = $openFleet(42, $fixtureLogin(42, false));
    frt_check($code === 200 && str_contains($page, 'name="handle"'), 'A current technician needs ID but no extra factor');
    [$code, $page] = $openFleet(44, $fixtureLogin(44, false));
    frt_check($code === 403 && str_contains($page, MP_FLEET_MFA_NOTICE), 'An administrator needs a completed factor');
    $CONFIG['suite_sso']['mfa_max_age'] = 600;
    $publishFixture();
    [$code, $page] = $openFleet(44, $fixtureLogin(44, true, 690));
    frt_check($code === 403 && str_contains($page, MP_FLEET_MFA_NOTICE), 'Honor the configured second factor age');
    unset($CONFIG['suite_sso']['mfa_max_age']);
    $CONFIG['frontera']['staff_tunnel_v2']['fleet']['require_mfa'] = true;
    $CONFIG['suite_sso']['mfa_policy_mode'] = 'enforce';
    $publishFixture();
    [$code, $page] = $openFleet(42, $fixtureLogin(42, false));
    frt_check($code === 403 && str_contains($page, MP_FLEET_MFA_NOTICE), 'Global ID refusal still gives the technician a next step');
    $CONFIG['suite_sso']['mfa_policy_mode'] = 'report';
    $publishFixture();
    [$code, $page] = $openFleet(42, $fixtureLogin(42, null));
    frt_check($code === 200 && str_contains($page, 'value="sign_in"') && !str_contains($page, 'name="handle"'),
        'No second factor on a local password login');
    $CONFIG['frontera']['staff_tunnel_v2']['fleet']['require_mfa'] = false;
    $publishFixture();
    [$code, $page] = $openFleet(42, $fixtureLogin(42, false, 3600));
    frt_check($code === 200 && str_contains($page, 'name="handle"'), 'Protected opt-out alone removes the fleet MFA check');
    [$code, $page] = $openFleet(44, $fixtureLogin(44, false));
    frt_check($code === 403, 'The technician setting cannot waive administrator MFA');
    unset($CONFIG['frontera']['staff_tunnel_v2']['fleet']['require_mfa']);
    $publishFixture();
    // The synthetic relay repeats the first attempt ID to force a real duplicate-key failure.
    foreach ([42 => 202, 44 => 503] as $uid => $expected) {
        $cookie = $fixtureLogin($uid, true, 3600);
        [$code, $page] = $openFleet($uid, $cookie);
        frt_check($code === 200 && preg_match('/name="handle" value="([0-9a-f]{64})"/', $page, $m) === 1, 'Older valid login opens viewer');
        [$code] = frt_local_page($upstream, $cookie, ['action' => 'connect', 'csrf' => $csrf, 'handle' => $m[1],
            'payload' => 'frontera_console_v2'], true);
        frt_check($code === $expected, 'A refused attempt record cannot start a session');
        if ($uid === 42) {
            $pdo->exec("UPDATE frontera_attempts SET last_verified_at=UTC_TIMESTAMP()-INTERVAL 90 SECOND");
            [$progress] = frt_local_page($upstream, $cookie, ['action' => 'progress', 'csrf' => $csrf, 'handle' => $m[1],
                'payload' => 'frontera_console_v2'], true);
            frt_check($progress === 200 && (int)$pdo->query("SELECT COUNT(*) FROM frontera_attempts
                WHERE last_verified_at>UTC_TIMESTAMP()-INTERVAL 10 SECOND")->fetchColumn() === 1, 'Progress renews only this attempt');
        }
    }
    $ops = file("$root/broker/operations", FILE_IGNORE_NEW_LINES);
    frt_check(end($ops) === "stop $fixedAttempt" && count(array_keys($ops, 'connect -', true)) === 2, 'Cancel the exact failed attempt');

    $stage = 'deliver the browser-bound launch through the device route and diagnose retries';
    $refreshFeed();
    $gen = mp_frontera_tunnel_staff_snapshot($pdo, 42, 1, 23, 31)['staff']['generation'];
    $echo = ['payload' => 'frontera_console_v2', 'admission_revision' => 5, 'report_seq' => 2];
    $response = ['state' => 'launch', 'user_id' => 42, 'role' => 'tech',
        'challenge' => bin2hex("frontera-managed-device-proof-v1\0\x01" . pack('J5', 42, 1, 23, 31, $gen)
            . hex2bin($binding) . str_repeat("\0", 16) . random_bytes(32))] + $echo;
    $curl = curl_init($upstream . '/api/frontera-v2.php');
    curl_setopt_array($curl, [
        CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '', CURLOPT_TIMEOUT_MS => 5000,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-Forwarded-Proto: https', 'X-Frontera-Support: v1',
            'Authorization: Bearer ' . $tokens[31]['bearer']],
        CURLOPT_POSTFIELDS => json_encode(['protocol' => FRONTERA_TEST_PROTOCOL, 'op' => 'poll', 'generation' => $gen,
            'public_key' => $publicKey, 'lease' => bin2hex(random_bytes(32)), 'console_state' => 'locked'] + $echo),
    ]);
    $attempts = [$fixedAttempt, bin2hex(random_bytes(16))];
    $markerDir = sys_get_temp_dir() . '/mp-frontera-refused-' . hash('sha256', realpath("$root/public/api"));
    $firstWindow = intdiv(time(), 150);
    $markerPath = static fn(int $window) => $markerDir . '/' . hash('sha256', "31/fleet_attempt_sql_1146/$window");
    $pdo->exec('RENAME TABLE frontera_attempts TO fixture_hidden_attempts');
    try {
        foreach ($attempts as $id) {
            frontera_fixture_write("$root/broker/replies.json", json_encode(['poll' => ['attempt' => $id] + $response]));
            for ($retry = 0; $retry < 3; ++$retry) {
                frt_check(curl_exec($curl) === json_encode(mp_frontera_tunnel_unavailable())
                    && curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 503, 'SQL failure keeps the generic 503');
            }
        }
        $markers = array_filter(array_map($markerPath, range($firstWindow, intdiv(time(), 150))), 'is_dir');
        frt_check($markers && count(glob($markerDir . '/*')) === count($markers), 'Only device/code/window markers');
        foreach ($markers as $marker) rmdir($marker);
        rmdir($markerDir);
        frontera_fixture_write($markerDir, 'blocked');
        for ($retry = 0; $retry < 2; ++$retry) {
            frt_check(curl_exec($curl) === json_encode(mp_frontera_tunnel_unavailable())
                && curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 503, 'Marker storage failure preserves refusal');
        }
        $log = file_get_contents("$root/http.log");
        preg_match_all('/Frontera device: ([^\r\n]+)/', $log, $matches);
        frt_check($matches[1] === array_fill(0, count($markers), 'fleet_attempt_sql_1146'),
            'One line per window across attempts, none without marker storage');
    } finally {
        $pdo->exec('RENAME TABLE fixture_hidden_attempts TO frontera_attempts');
        if (is_file($markerDir)) unlink($markerDir);
        foreach (range($firstWindow, intdiv(time(), 150)) as $window) @rmdir($markerPath($window));
        @rmdir($markerDir);
    }
    frontera_fixture_write("$root/broker/replies.json", json_encode(['poll' => ['attempt' => $fixedAttempt] + $response]));
    $delivered = json_decode(curl_exec($curl), true, 16, JSON_THROW_ON_ERROR);
    frt_check(curl_getinfo($curl, CURLINFO_RESPONSE_CODE) === 200 && $delivered['state'] === 'launch'
        && isset($delivered['support']['fleet_policy']), 'The bound launch succeeds after recovery');
    curl_close($curl);
} finally {
    frt_stop_portal($broker);
}
