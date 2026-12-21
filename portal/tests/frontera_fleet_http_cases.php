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
} finally {
    frt_stop_portal($broker);
}
