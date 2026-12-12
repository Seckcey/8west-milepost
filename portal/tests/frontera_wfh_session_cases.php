<?php
/** Signed WFH and enrolled-device checks using disposable loopback peers only. */
declare(strict_types=1);

function frontera_wfh_agent_call(string $origin, array|string $body, string $bearer = FRONTERA_FIXTURE_BEARER): array
{
    $context = stream_context_create(['http' => [
        'method' => 'POST', 'header' => [
            'Authorization: Bearer ' . $bearer, 'Content-Type: application/json', 'X-Forwarded-Proto: https',
        ],
        'content' => is_array($body) ? json_encode($body, JSON_THROW_ON_ERROR) : $body,
        'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 7,
    ]]);
    $reply = file_get_contents($origin . '/api/frontera.php', false, $context);
    if ($reply === false || preg_match('/\AHTTP\/\S+ (\d{3})/', $http_response_header[0] ?? '', $line) !== 1) {
        throw new RuntimeException('The disposable agent route did not return a response');
    }
    return [(int)$line[1], json_decode($reply, true, 8, JSON_THROW_ON_ERROR)];
}

function frontera_wfh_test_broker(string $root): array
{
    $peer = $root . '/wfh-peer';
    if (!mkdir($peer . '/public', 0700, true) || !mkdir($peer . '/sessions', 0700)) {
        throw new RuntimeException('Could not create a disposable WFH peer');
    }
    frontera_fixture_write($peer . '/public/index.php', <<<'PHP'
        <?php
        $expectedPath = dirname(__DIR__) . '/exchanges.json';
        $plan = json_decode(file_get_contents($expectedPath), true, 12, JSON_THROW_ON_ERROR);
        $plan['calls']++;
        $expected = $plan['pending'][0] ?? null;
        $actual = json_decode(file_get_contents('php://input', false, null, 0, 2048), true);
        if ($expected === null || !is_array($actual) || ($_SERVER['REQUEST_URI'] ?? null) !== '/v1/milepost'
            || ($_SERVER['HTTP_AUTHORIZATION'] ?? null) !== 'Bearer ' . str_repeat('a', 64)) {
            file_put_contents($expectedPath, json_encode($plan, JSON_THROW_ON_ERROR));
            http_response_code(400);
            exit;
        }
        [$fields, $reply, $mutation] = $expected;
        ksort($fields);
        ksort($actual);
        if ($fields !== $actual) {
            file_put_contents($expectedPath, json_encode($plan, JSON_THROW_ON_ERROR));
            http_response_code(409);
            exit;
        }
        array_shift($plan['pending']);
        file_put_contents($expectedPath, json_encode($plan, JSON_THROW_ON_ERROR));
        if ($mutation === 'isolate') {
            $pdo = new PDO('sqlite:' . dirname(__DIR__, 2) . '/fixture.sqlite');
            $pdo->exec('UPDATE agents SET isolated=1 WHERE id=31');
        } elseif ($mutation === 'revoke-assignment') {
            // Replace only the disposable config. Preserve size and mtime to exercise the content fence.
            $config = dirname(__DIR__, 2) . '/config/config.php';
            $next = $config . '.next';
            $changed = str_replace("'revoked' => false", "'revoked' => true ", file_get_contents($config), $count);
            $mtime = filemtime($config);
            if ($count !== 1 || $mtime === false || file_put_contents($next, $changed) !== strlen($changed)
                || !touch($next, $mtime) || !rename($next, $config)) {
                http_response_code(500);
                exit;
            }
        }
        header('Content-Type: application/json');
        echo is_string($reply) ? $reply : json_encode($reply, JSON_THROW_ON_ERROR);
        PHP);
    [$process, $origin] = frontera_fixture_start($peer);
    return [$process, $origin, $peer . '/exchanges.json'];
}

function frontera_wfh_session_cases(string $root, PDO $pdo, Closure $configure, array $config, array $scope, array $grant, ?string $goDir): void
{
    [$portal, $agentOrigin] = frontera_fixture_start($root);
    try {
        [$peer, $origin, $plan] = frontera_wfh_test_broker($root);
        try {
            frontera_wfh_scripted_sessions($root, $pdo, $configure, $config, $scope, $grant, $agentOrigin, $origin, $plan);
        } finally {
            proc_terminate($peer);
            proc_close($peer);
        }

        if ($goDir !== null) {
            require_once __DIR__ . '/frontera_launch_managed_cases.php';
            $previous = [];
            try {
                foreach (['GOPROXY' => 'off', 'MP_FRONTERA_TEST_WFH' => '1', 'MP_FRONTERA_TEST_RELAY' => null] as $name => $value) {
                    $previous[$name] = getenv($name);
                    if (!putenv($value === null ? $name : $name . '=' . $value)) {
                        throw new RuntimeException('Could not set the disposable direct WFH test environment');
                    }
                }
                $bridge = frontera_fixture_start_bridge($root, $goDir, [
                    'portal_origin' => $agentOrigin, 'web_dir' => dirname($goDir) . '/web/dist',
                ]);
                try {
                    $configure([$grant], $bridge['config'] + ['wfh_sessions' => true]);
                    $pdo->exec("UPDATE agents SET last_seen_at=datetime('now') WHERE id=31");
                    frontera_wfh_go_session($root, $scope, $agentOrigin);
                } finally {
                    frontera_fixture_stop_bridge($root, $bridge['process']);
                }
            } finally {
                foreach ($previous as $name => $value) {
                    putenv($value === false ? $name : $name . '=' . $value);
                }
            }
        }
    } finally {
        proc_terminate($portal);
        proc_close($portal);
    }
}

function frontera_wfh_scripted_sessions(string $root, PDO $pdo, Closure $configure, array $config, array $scope,
    array $grant, string $agentOrigin, string $origin, string $plan): void
{
    $pdo->exec("UPDATE agents SET last_seen_at=datetime('now') WHERE id=31");
    $bridge = ['origin' => $origin, 'secret' => str_repeat('a', 64), 'managed_preview' => true, 'wfh_sessions' => true];
    $configure([$grant], $bridge);
    $invoke = static fn(string $action, array $input, ?array $caller = null): array =>
        frontera_wfh_route_test($root, $caller ?? $scope, $input, action: $action);
    $reference = $invoke('wfh_devices', [])[1]['result']['items'][0]['reference'];
    $pick = ['reference' => $reference];
    $attempt = str_repeat('e', 32);
    $selection = $pick + ['attempt' => $attempt];
    $denied = [404, ['ok' => false, 'reason' => 'device_unavailable']];
    $invalid = [400, ['ok' => false, 'reason' => 'invalid_request']];
    $unavailable = [200, ['state' => 'unavailable']];
    $ok = static fn(array $result): array => [200, ['contract' => MP_CP_CONTEXT, 'ok' => true, 'result' => $result]];
    $agent = static fn(array|string $request): array => frontera_wfh_agent_call($agentOrigin, $request);
    $run = static function (array $expected, callable $request) use ($plan): array {
        frontera_fixture_write($plan, json_encode(['calls' => 0, 'pending' => $expected], JSON_THROW_ON_ERROR));
        $reply = $request();
        $seen = json_decode(file_get_contents($plan), true, 12, JSON_THROW_ON_ERROR);
        if ($seen !== ['calls' => count($expected), 'pending' => []]) {
            throw new RuntimeException('A WFH call crossed an unexpected broker boundary');
        }
        return $reply;
    };

    $current = mp_frontera_wfh_recheck($pdo, $config, $scope, $reference);
    $device = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'generation' => $grant['generation']];
    $authority = hash_hmac('sha256', "frontera-wfh-session-v1\n" . json_encode([
        $reference, $current['actor'], $scope['session_version'], $scope['role'], $device, $grant['expires_at'],
    ], JSON_THROW_ON_ERROR), $bridge['secret']);
    $binding = $device + ['authority' => $authority, 'expires_at' => $grant['expires_at']];
    $existing = $binding + ['attempt' => $attempt];
    $pubkey = '04' . str_repeat('b', 128);
    $poll = ['op' => 'wfh_poll', 'public_key' => $pubkey];
    $prove = ['op' => 'wfh_prove_media', 'public_key' => $pubkey, 'authority' => $authority, 'signature' => str_repeat('d', 128)];
    $session = rtrim(strtr(base64_encode(str_repeat('s', 16)), '+/', '-_'), '=');
    $host = ['state' => 'authorized', 'session' => $session, 'host_key' => rtrim(base64_encode(str_repeat('h', 32)), '=')];
    $viewer = ['state' => 'authorized', 'session' => $session, 'viewer_key' => rtrim(base64_encode(str_repeat('v', 32)), '=')];
    $pending = ['state' => 'pending', 'attempt' => $attempt];
    $challenge = static function (string $domain, int $op, string $owner, string $room, string $nonce) use ($device, $pubkey): string {
        return bin2hex($domain . "\0" . chr($op) . hex2bin($owner) . pack('J4', ...array_values($device))
            . hash('sha256', hex2bin($pubkey), true) . $room . $nonce);
    };
    $domain = 'frontera-employee-device-proof-v1';
    $nonce = str_repeat("\x37", 32);
    $emptyRoom = str_repeat("\0", 16);

    foreach ([
        'the session flag is truthy instead of bool' => ['wfh_sessions' => 'true'],
        'the preview flag is disabled' => ['managed_preview' => false],
        'a pilot key is present' => ['managed_pilot' => null],
    ] as $label => $change) {
        $configure([$grant], array_replace($bridge, $change));
        frontera_wfh_check($run([], static fn() => $invoke('wfh_connect', $pick)) === $denied
            && $run([], static fn() => $agent($poll)) === $unavailable
            && $invoke('wfh_check', $pick)[1]['result']['state'] === 'eligible', "Session operations stay disabled when $label");
    }
    $configure([$grant], $bridge);
    frontera_wfh_check($run([], static fn() => $invoke('wfh_connect', ['reference' => str_repeat('0', 64)])) === $invalid
        && $run([], static fn() => $invoke('wfh_connect', $selection)) === $invalid
        && $run([], static fn() => $invoke('wfh_progress', $pick)) === $invalid
        && $run([], static fn() => $invoke('wfh_stop', $pick + ['attempt' => str_repeat('0', 32)])) === $invalid
        && $run([], static fn() => $invoke('wfh_viewer', $selection + ['user_id' => 42])) === $invalid,
        'Signed WFH actions require exact input members and nonzero canonical references and attempts');
    $raw = json_encode(['action' => 'wfh_viewer', 'scope' => $scope], JSON_THROW_ON_ERROR);
    $raw = substr($raw, 0, -1) . ',"input":{"ref\u0065rence":"' . $reference . '","reference":"' . $reference
        . '","attempt":"' . $attempt . '"}}';
    frontera_wfh_check($run([], static fn() => frontera_wfh_route_test($root, $scope, action: 'wfh_viewer', body: $raw)) === $invalid
        && frontera_wfh_route_test($root, $scope, $pick, tamper: true, action: 'wfh_connect') === [401, ['ok' => false, 'reason' => 'service_authentication']],
        'Signature and duplicate-member checks precede WFH viewer and Connect dispatch');
    frontera_wfh_check($run([], static fn() => $invoke('wfh_progress', $selection, array_replace($scope, ['subject' => 't9u22']))) === $denied,
        'A different current employee cannot use the selected assignment or attempt');

    $challengeReply = ['state' => 'challenge', 'authority' => $authority,
        'challenge' => $challenge($domain, 1, $authority, $emptyRoom, $nonce)];
    $room = str_repeat('s', 16);
    $renew = ['op' => 'wfh_challenge_media', 'public_key' => $pubkey, 'authority' => $authority, 'session' => $session];
    $renewReply = ['state' => 'renewal', 'authority' => $authority,
        'challenge' => $challenge($domain, 2, $authority, $room, $nonce)];
    $renewProof = array_replace($renew, ['op' => 'wfh_renew_media', 'signature' => $prove['signature']]);
    $progress = ['state' => 'authorized'];
    foreach ([
        ['wfh_connect', $pick, $binding, $pending],
        ['wfh_progress', $selection, $existing, $progress],
        ['wfh_viewer', $selection, $existing, $viewer],
        ['wfh_stop', $selection, $existing, ['state' => 'stop_confirmed']],
    ] as [$op, $input, $wire, $reply]) {
        frontera_wfh_check($run([[['op' => $op] + $wire, $reply, null]], static fn() => $invoke($op, $input)) === $ok($reply),
            "$op uses only the exact employee authority and result fields");
    }
    foreach ([
        [$poll, ['state' => 'registered']], [$poll, $challengeReply], [$prove, $host],
        [$renew, $renewReply], [$renewProof, ['state' => 'renewed']],
    ] as [$input, $reply]) {
        frontera_wfh_check($run([[$input + $device, $reply, null]], static fn() => $agent($input)) === [200, $reply],
            'Enrolled WFH ' . $input['op'] . ' accepts the exact device envelope');
    }

    $bad = [
        array_replace($challengeReply, ['challenge' => $challenge(str_repeat('x', strlen($domain)), 1, $authority, $emptyRoom, $nonce)]),
        array_replace($challengeReply, ['challenge' => $challenge($domain, 1, $authority, $emptyRoom, str_repeat("\0", 32))]),
        array_replace($challengeReply, ['authority' => str_repeat('f', 64)]),
        $challengeReply + ['user_id' => 42],
    ];
    foreach ($bad as $reply) {
        frontera_wfh_check($run([[$poll + $device, $reply, null]], static fn() => $agent($poll)) === $unavailable,
            'The enrolled endpoint drops a malformed or cross-authority challenge');
    }
    $badRenewal = array_replace($renewReply, ['challenge' => $challenge($domain, 2, $authority, str_repeat('z', 16), $nonce)]);
    frontera_wfh_check($run([[$renew + $device, $badRenewal, null]], static fn() => $agent($renew)) === $unavailable
        && $run([], static fn() => $agent($prove + ['user_id' => 42])) === [400, ['state' => 'unavailable']]
        && $run([], static fn() => frontera_wfh_agent_call($agentOrigin, $poll, 'invalid-fixture-bearer'))[0] === 401,
        'Renewal is session-bound and a staff field or invalid bearer cannot enter the device flow');
    $duplicateViewer = json_encode($viewer, JSON_THROW_ON_ERROR);
    $duplicateViewer = '{"state":"pending",' . substr($duplicateViewer, 1);
    frontera_wfh_check($run([[['op' => 'wfh_viewer'] + $existing, $duplicateViewer, null]],
        static fn() => $invoke('wfh_viewer', $selection)) === $denied, 'Ambiguous broker viewer replies cannot expose a key');

    foreach (['wfh_connect' => $pending, 'wfh_viewer' => $viewer] as $op => $reply) {
        $wire = $op === 'wfh_connect' ? $binding : $existing;
        $input = $op === 'wfh_connect' ? $pick : $selection;
        frontera_wfh_check($run([
            [['op' => $op] + $wire, $reply, 'isolate'],
            [['op' => 'wfh_stop'] + $existing, ['state' => 'stop_unconfirmed'], null],
        ], static fn() => $invoke($op, $input)) === $denied,
            "$op discards a post-flight stale result and cancels only the original bound attempt");
        $pdo->exec('UPDATE agents SET isolated=0 WHERE id=31');
    }
    frontera_wfh_check($run([[['op' => 'wfh_stop'] + $existing, ['state' => 'stopped'], 'isolate']],
        static fn() => $invoke('wfh_stop', $selection)) === $denied, 'Stop rechecks the current enrollment after dispatch');
    $pdo->exec('UPDATE agents SET isolated=0 WHERE id=31');
    frontera_wfh_check($run([[$prove + $device, $host, 'isolate']], static fn() => $agent($prove)) === $unavailable,
        'A device isolated during proof receives no stale host credential');
    $pdo->exec('UPDATE agents SET isolated=0 WHERE id=31');

    frontera_wfh_check($run([
        [['op' => 'wfh_viewer'] + $existing, $viewer, 'revoke-assignment'],
        [['op' => 'wfh_stop'] + $existing, ['state' => 'stop_unconfirmed'], null],
    ], static fn() => $invoke('wfh_viewer', $selection)) === $denied,
        'Replacing the assignment config during viewer issuance suppresses the key and retires the original attempt');
    $configure([$grant], $bridge);
    frontera_wfh_check($run([[$prove + $device, $host, 'revoke-assignment']], static fn() => $agent($prove)) === $unavailable,
        'Replacing the assignment config during enrolled proof suppresses the host credential');
    $configure([$grant], $bridge);

    $second = array_replace($scope, ['subject' => 't9u22']);
    $configure([$grant, array_replace($grant, ['subject' => $second['subject'], 'assignment_id' => str_repeat('9', 32)])], $bridge);
    $secondRef = $invoke('wfh_devices', [], $second)[1]['result']['items'][0]['reference'];
    require_once $root . '/lib/frontera_wfh_session.php';
    $secondBinding = mp_frontera_wfh_session_binding($pdo, $config, $second, $secondRef, $bridge);
    frontera_wfh_check($authority !== $secondBinding['authority']
        && $run([[['op' => 'wfh_connect'] + $secondBinding, $pending, null]],
            static fn() => $invoke('wfh_connect', ['reference' => $secondRef], $second)) === $ok($pending),
        'Two assigned employees on the same device have distinct WFH authorities');
    $configure([$grant], $bridge);

    $audit = $pdo->query('SELECT user_id, agent_id, action, detail FROM audit_log ORDER BY id')->fetchAll();
    $customerAudit = array_filter($audit, static fn(array $entry): bool => $entry['action'] !== 'frontera_wfh_device_verified');
    $connect = array_filter($audit, static fn(array $entry): bool => $entry['action'] === 'frontera_wfh_connect_requested');
    $details = ['subject=t9u21 client=23', 'subject=t9u22 client=23'];
    frontera_wfh_check(in_array('frontera_wfh_stop_confirmed', array_column($audit, 'action'), true)
        && in_array('frontera_wfh_stop_unconfirmed', array_column($audit, 'action'), true)
        && array_column($audit, 'user_id') === array_fill(0, count($audit), null)
        && array_column($audit, 'agent_id') === array_fill(0, count($audit), 31)
        && array_diff(array_column($customerAudit, 'detail'), $details) === []
        && array_values(array_unique(array_column($connect, 'detail'))) === $details
        && array_diff(array_column($audit, 'detail'), ['', ...$details]) === [],
        'WFH audit distinguishes employees with subject and client while keeping staff and protocol fields private');
}

function frontera_wfh_go_session(string $root, array $scope, string $agentOrigin): void
{
    $openssl = $root . '/wfh-openssl.cnf';
    frontera_fixture_write($openssl, "# Disposable WFH P-256 signing fixture.\n");
    // PHP validates its generic key-length option even though the named curve fixes the EC key size.
    $signer = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_EC, 'private_key_bits' => 2048,
        'curve_name' => 'prime256v1', 'config' => $openssl,
    ]);
    $key = $signer === false ? false : openssl_pkey_get_details($signer);
    $details = $key['ec'] ?? [];
    if ($key === false || $key['type'] !== OPENSSL_KEYTYPE_EC || $key['bits'] !== 256
        || ($details['curve_oid'] ?? null) !== '1.2.840.10045.3.1.7'
        || !isset($details['x'], $details['y'])) {
        throw new RuntimeException('Could not generate the synthetic WFH P-256 device key');
    }
    $poll = ['op' => 'wfh_poll', 'public_key' => bin2hex("\x04" . str_pad($details['x'], 32, "\0", STR_PAD_LEFT)
        . str_pad($details['y'], 32, "\0", STR_PAD_LEFT))];
    $agent = static fn(array $input): array => frontera_wfh_agent_call($agentOrigin, $input);
    $employee = static fn(string $action, array $input = []): array => frontera_wfh_route_test($root, $scope, $input, action: $action);
    $read = $employee('wfh_devices');
    $reference = $read[1]['result']['items'][0]['reference'] ?? '';
    $registration = $agent($poll);
    $state = $registration[1]['state'] ?? null;
    $status = in_array($state, ['registered', 'challenge', 'unavailable'], true) ? $state : 'invalid';
    $listed = mp_frontera_wfh_authority($reference);
    frontera_wfh_check($listed && $registration === [200, ['state' => 'registered']], sprintf(
        'The real Go broker registers the WFH-capable synthetic enrolled device (list HTTP %d, assignment %s, poll HTTP %d, state %s)',
        $read[0], $listed ? 'present' : 'missing', $registration[0], $status,
    ));
    $pick = ['reference' => $reference];
    $issued = $employee('wfh_connect', $pick)[1]['result'] ?? [];
    frontera_wfh_check(($issued['state'] ?? null) === 'pending' && count($issued) === 2 && mp_frontera_attempt($issued['attempt'] ?? null),
        'The signed assigned employee can start a pending Go attempt');
    $selection = $pick + ['attempt' => $issued['attempt']];
    $challenge = $agent($poll)[1];
    frontera_wfh_check(($challenge['state'] ?? null) === 'challenge' && count($challenge) === 3
        && is_string($challenge['authority'] ?? null) && $challenge['authority'] !== $reference
        && mp_frontera_hex($challenge['challenge'] ?? null, 358), 'The enrolled route forwards the actual employee transcript without the reference');
    if (!openssl_sign(hex2bin($challenge['challenge']), $der, $signer, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('Synthetic WFH signing failed');
    }
    $raw = '';
    $offset = 2;
    for ($part = 0; $part < 2; ++$part) {
        $size = ord($der[$offset + 1]);
        $raw .= str_pad(ltrim(substr($der, $offset + 2, $size), "\0"), 32, "\0", STR_PAD_LEFT);
        $offset += $size + 2;
    }
    $proof = array_replace($poll, ['op' => 'wfh_prove_media', 'authority' => $challenge['authority'], 'signature' => bin2hex($raw)]);
    $host = $agent($proof)[1];
    frontera_wfh_check(($host['state'] ?? null) === 'authorized' && count($host) === 3
        && mp_frontera_media_value($host['host_key'] ?? null, 32)
        && $employee('wfh_progress', $selection)[1]['result'] === ['state' => 'authorized'],
        'A real signed device proof opens only the assigned Go attempt');
    $view = $employee('wfh_viewer', $selection)[1]['result'] ?? [];
    frontera_wfh_check(($view['state'] ?? null) === 'authorized' && count($view) === 3
        && ($view['session'] ?? null) === ($host['session'] ?? null) && mp_frontera_media_value($view['viewer_key'] ?? null, 32)
        && $employee('wfh_viewer', $selection) === [404, ['ok' => false, 'reason' => 'device_unavailable']],
        'The real broker issues a single viewer key after fresh employee authorization');
    frontera_wfh_check($employee('wfh_stop', $selection)[1]['result'] === ['state' => 'stop_unconfirmed']
        && $employee('wfh_progress', $selection) === [404, ['ok' => false, 'reason' => 'device_unavailable']],
        'Real WFH Stop revokes the media attempt without a false host receipt');
}
