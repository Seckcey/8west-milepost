<?php
/** Private staff pilot admission and in-flight replies through the real PHP routes. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/frontera_launch_managed_cases.php';

function frontera_check_staff_nomination(string $base, string $root, PDO $pdo): void
{
    $peerRoot = $root . '/nomination-peer';
    if (!mkdir($peerRoot . '/public', 0700, true) || !mkdir($peerRoot . '/sessions', 0700)) {
        throw new RuntimeException('Could not create the nomination response fixture');
    }
    frontera_fixture_write($peerRoot . '/public/index.php', <<<'PHP'
        <?php
        $request = json_decode(file_get_contents('php://input', false, null, 0, 2048), true);
        $op = $request['op'] ?? null;
        if (($_SERVER['REQUEST_URI'] ?? null) !== '/v1/milepost'
            || ($_SERVER['HTTP_AUTHORIZATION'] ?? null) !== 'Bearer ' . str_repeat('a', 64)
            || !in_array($op, ['status', 'connect', 'progress', 'viewer', 'stop', 'poll', 'prove', 'prove_media', 'challenge_media', 'renew_media'], true)) {
            http_response_code(404);
            exit;
        }
        $peer = dirname(__DIR__);
        $plan = json_decode(file_get_contents($peer . '/plan.json'), true);
        file_put_contents($peer . '/operations', $op . "\n", FILE_APPEND);
        if (($plan['during'] ?? null) === $op) {
            $root = dirname($peer);
            $mutation = $plan['mutation'];
            if ($mutation === 'config') {
                $config = $root . '/config/config.php';
                $next = $config . '.next';
                $changed = str_replace("'staff_user_id' => 42", "'staff_user_id' => 41", file_get_contents($config), $count);
                $mtime = filemtime($config);
                if ($count !== 1 || $mtime === false || file_put_contents($next, $changed) !== strlen($changed)
                    || !touch($next, $mtime) || !rename($next, $config)) {
                    http_response_code(500);
                    exit;
                }
            } else {
                $db = new PDO('sqlite:' . $root . '/fixture.sqlite', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
                $sql = match ($mutation) {
                    'staff' => 'UPDATE users SET is_active=0 WHERE id=42',
                    'role' => "UPDATE users SET role='admin' WHERE id=42",
                    'rotation' => "UPDATE agents SET auth_token_hash='" . hash('sha256', 'rotated-fixture-bearer') . "' WHERE id=31",
                    'offline' => "UPDATE agents SET last_seen_at='2026-01-02 03:04:05' WHERE id=31",
                    'client' => 'UPDATE agents SET client_id=24 WHERE id=31',
                };
                if ($db->exec($sql) !== 1) {
                    http_response_code(500);
                    exit;
                }
            }
            file_put_contents($peer . '/changed', $mutation);
        }

        $encoded = static fn(string $bytes): string => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
        $session = $encoded(str_repeat('s', 16));
        $reply = match ($op) {
            'status' => ($plan['waiting'] ?? false) ? ['state' => 'waiting']
                : ['state' => 'ready', 'binding' => $plan['binding'] ?? str_repeat('b', 64)],
            'connect' => ['state' => 'pending', 'attempt' => str_repeat('c', 32)],
            'viewer' => ['state' => 'authorized', 'session' => $session, 'viewer_key' => $encoded(str_repeat('v', 32))],
            'prove_media' => ['state' => 'authorized', 'session' => $session, 'host_key' => $encoded(str_repeat('h', 32))],
            'progress', 'prove' => ['state' => 'authorized'],
            'stop' => ['state' => 'stopped'],
            'renew_media' => ['state' => 'renewed'],
            'poll', 'challenge_media' => ['state' => 'registered'],
        };
        if ($op === 'poll' && (isset($request['user_id']) || isset($request['role']))) {
            http_response_code(400);
            exit;
        }
        if ($op === 'challenge_media' || ($op === 'poll' && isset($plan['actor']))) {
            $renewal = $op === 'challenge_media';
            $actor = $renewal ? $request['user_id'] : $plan['actor'];
            $transcript = "frontera-managed-device-proof-v1\0" . ($renewal ? "\x02" : "\x01")
                . pack('J5', $actor, $request['tenant_id'], $request['client_id'], $request['agent_id'], $request['generation'])
                . hash('sha256', hex2bin($request['public_key']), true)
                . ($renewal ? str_repeat('s', 16) : str_repeat("\0", 16)) . str_repeat("\x07", 32);
            $reply = ['state' => $renewal ? 'renewal' : 'challenge', 'user_id' => $actor, 'challenge' => bin2hex($transcript)];
        }
        header('Content-Type: application/json');
        echo json_encode($reply, JSON_THROW_ON_ERROR);
        PHP);
    [$peer, $origin] = frontera_fixture_start($peerRoot);
    $preview = ['origin' => $origin, 'secret' => str_repeat('a', 64), 'managed_preview' => true];
    $pilot = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42];
    $live = $preview + ['session_pilot' => $pilot];
    $before = (int)$pdo->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
    $originalAgent = $pdo->query('SELECT client_id, auth_token_hash, last_seen_at FROM agents WHERE id=31')->fetch();
    $restore = static function () use ($pdo, $originalAgent, $root, $live): void {
        $pdo->exec("UPDATE users SET is_active=1, role='tech' WHERE id=42");
        $pdo->prepare('UPDATE agents SET client_id=?, auth_token_hash=?, last_seen_at=? WHERE id=31')
            ->execute(array_values($originalAgent));
        frontera_fixture_configure($root, $live);
    };
    $exchange = static function (callable $request, array $expected, array $plan = []) use ($peerRoot): array {
        frontera_fixture_write($peerRoot . '/plan.json', json_encode($plan, JSON_THROW_ON_ERROR));
        frontera_fixture_write($peerRoot . '/operations', '');
        frontera_fixture_write($peerRoot . '/changed', '');
        $reply = $request();
        if (file($peerRoot . '/operations', FILE_IGNORE_NEW_LINES) !== $expected
            || file_get_contents($peerRoot . '/changed') !== ($plan['mutation'] ?? '')) {
            throw new RuntimeException('The nomination fixture did not complete the expected exchange: ' . implode(', ', $expected));
        }
        return $reply;
    };
    $read = static fn(array $headers = []) => frontera_request($base, '/fixture-head.php', headers: $headers);
    $browser = static fn(array $fields, array $headers = []) => frontera_request($base, '/frontera.php', 'POST', $fields, $headers);
    $device = static fn(array $fields, string $bearer = FRONTERA_FIXTURE_BEARER) => frontera_agent_request($base, $fields, $bearer);
    $poll = ['op' => 'poll', 'public_key' => '04' . str_repeat('1', 128)];
    $unavailable = ['state' => 'unavailable'];
    $json = static fn(array $reply): mixed => json_decode($reply['body'], true);
    $acceptJson = ['Accept' => 'application/json'];

    try {
        // A correctly nominated computer uses the ordinary live bridge and RustDesk remains usable.
        frontera_fixture_configure($root, $live);
        $head = $exchange($read, ['status']);
        $form = frontera_fixture_form($head);
        frontera_check(str_contains($head['body'], 'href="remote.php?id=31"'), 'The nominated computer keeps its RustDesk link');

        $menu = '//details[.//*[@id="cp-frontera-state"]]';
        $refresh = '//a[normalize-space()="Refresh status" and @aria-describedby="cp-frontera-state"]';
        $refreshPath = '/fixture-head.php?id=31&frontera_check=1';
        $refreshMenu = static fn(array $headers = []) => frontera_request($base, $refreshPath, headers: $headers);
        $waiting = frontera_read_html($exchange($read, ['status'], ['waiting' => true]));
        frontera_check($waiting->evaluate('count(' . $menu . '[@open])') === 0.0
            && $waiting->evaluate('string(' . $menu . $refresh . '/@href)') === 'agent.php?id=31&frontera_check=1'
            && $waiting->evaluate('count(' . $menu . '//button[@disabled and normalize-space()="Frontera"])') === 1.0
            && $waiting->evaluate('count(' . $menu . '//form)') === 0.0,
            'Waiting offers a same-device GET with no connection fields, while the Frontera action stays disabled');

        $waitingAgain = frontera_read_html($exchange($refreshMenu, ['status'], ['waiting' => true]));
        frontera_check($waitingAgain->evaluate('count(' . $menu . '[@open]' . $refresh . ')') === 1.0
            && $waitingAgain->evaluate('count(' . $menu . '//form)') === 0.0,
            'The explicit GET opens only the Frontera menu and lets staff check another time');
        $refreshed = $exchange($refreshMenu, ['status'], ['binding' => str_repeat('d', 64)]);
        $refreshedMenu = frontera_read_html($refreshed);
        $freshForm = frontera_fixture_form($refreshed);
        frontera_check($refreshedMenu->evaluate('count(//details[@open])') === 1.0
            && $refreshedMenu->evaluate('count(' . $menu . '[@open]//form[@action="frontera.php" and @method="post"])') === 1.0
            && $refreshedMenu->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0
            && $refreshedMenu->evaluate('count(' . $menu . $refresh . ')') === 0.0 && $freshForm['target'] !== $form['target'],
            'Readiness refresh shows a freshly bound Connect POST and the existing RustDesk option');
        foreach ([
            ['GET', 'id=32&frontera_check=1'], ['GET', 'id=031&frontera_check=1'],
            ['GET', 'id=31&frontera_check[]=1'], ['GET', 'id=31&frontera_check=0'],
            ['GET', 'id=31&frontera_check=1&action=connect'], ['POST', 'id=31&frontera_check=1'],
        ] as [$method, $query]) {
            $unopened = frontera_read_html($exchange(
                static fn() => frontera_request($base, '/fixture-head.php?' . $query, $method),
                ['status'], ['waiting' => true]
            ));
            frontera_check($unopened->evaluate('count(' . $menu . '[@open])') === 0.0,
                'Only a canonical same-computer status GET reopens the menu');
        }
        foreach (['admin', 'viewer', 'foreign'] as $otherUser) {
            $other = frontera_read_html($exchange(static fn() => $refreshMenu(['X-Fixture-User' => $otherUser]), []));
            frontera_check($other->evaluate('count(' . $menu . ' | //details[@open] | //form[@action="frontera.php"])') === 0.0
                && $other->evaluate('count(//a[@href="remote.php?id=31"])') === 1.0,
                'The refresh flag leaves the existing controls for users outside the pilot scope');
        }
        frontera_check((int)$pdo->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn() === $before,
            'Status refreshes never submit Connect or record a request');

        $attempt = str_repeat('c', 32);
        $follow = $form + ['attempt' => $attempt];
        $progress = array_replace($follow, ['action' => 'progress']);
        $viewer = array_replace($follow, ['action' => 'viewer']);
        $proof = array_replace($poll, ['op' => 'prove_media', 'user_id' => 42, 'signature' => str_repeat('1', 128)]);
        $session = rtrim(strtr(base64_encode(str_repeat('s', 16)), '+/', '-_'), '=');
        $renew = array_replace($proof, ['op' => 'renew_media', 'session' => $session]);
        $challenge = ['op' => 'challenge_media', 'public_key' => $poll['public_key'], 'user_id' => 42, 'session' => $session];

        $head = $exchange(static fn() => $read(['X-Fixture-User' => 'admin']), []);
        frontera_check(frontera_read_html($head)->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0
            && $exchange(static fn() => $browser($form, ['X-Fixture-User' => 'admin']), [])['status'] === 404,
            'An otherwise eligible administrator outside the nomination keeps the legacy link and cannot post Connect');
        frontera_check($exchange(static fn() => $browser($form, ['X-Fixture-User' => 'foreign']), [])['status'] === 404,
            'A technician in another tenant cannot launch the nominated computer');

        foreach ([
            'another computer' => $preview + ['session_pilot' => array_replace($pilot, ['agent_id' => 32])],
            'another tenant' => $preview + ['session_pilot' => array_replace($pilot, ['tenant_id' => 12])],
            'another client' => $preview + ['session_pilot' => array_replace($pilot, ['client_id' => 24])],
            'a string ID' => $preview + ['session_pilot' => array_replace($pilot, ['agent_id' => '31'])],
            'an extra field' => $preview + ['session_pilot' => $pilot + ['extra' => 1]],
            'a disabled pilot' => array_replace($live, ['managed_preview' => false]),
            'a malformed managed nomination shadowing the session pilot' => $live + ['managed_pilot' => null],
        ] as $label => $settings) {
            frontera_fixture_configure($root, $settings);
            $menu = frontera_read_html($exchange($read, []));
            $posted = $exchange(static fn() => $browser($form), []);
            $polled = $exchange(static fn() => $device($poll), []);
            frontera_check($menu->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0
                && $menu->evaluate('count(//form[@action="frontera.php"])') === 0.0
                && $posted['status'] === 404 && frontera_is_private($posted)
                && $polled['status'] === 200 && $json($polled) === $unavailable,
                "The menu, direct Connect and enrolled poll refuse $label before bridge traffic");
        }

        frontera_fixture_configure($root, array_replace($live, ['session_pilot' => array_replace($pilot, ['staff_user_id' => 41])]));
        $head = $exchange($read, []);
        $posted = $exchange(static fn() => $browser($form), []);
        $polled = $exchange(static fn() => $device($poll), ['poll']);
        $oldActor = $exchange(static fn() => $device($poll), ['poll'], ['actor' => 42]);
        $newActor = $exchange(static fn() => $device($poll), ['poll'], ['actor' => 41]);
        frontera_check(frontera_read_html($head)->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0
            && $posted['status'] === 404 && $json($polled) === ['state' => 'registered']
            && $json($oldActor) === $unavailable && ($json($newActor)['user_id'] ?? null) === 41,
            'Re-nominating staff hides the old menu and Connect while allowing device registration and the new actor challenge');

        frontera_fixture_configure($root, $live);
        $pending = $exchange(static fn() => $browser($form), ['status', 'connect']);
        frontera_check($pending['status'] === 202 && str_contains($pending['body'], 'Waiting for the computer to respond.'),
            'The nominated staff member can connect to the exact session pilot');
        $issued = $exchange(static fn() => $browser($viewer, $acceptJson), ['status', 'viewer']);
        frontera_check($issued['status'] === 200 && $json($issued)['session'] === $session,
            'A live nominated viewer can receive the scoped media grant');
        $registered = $exchange(static fn() => $device($poll), ['poll']);
        $nominatedChallenge = $exchange(static fn() => $device($poll), ['poll'], ['actor' => 42]);
        $crossedChallenge = $exchange(static fn() => $device($poll), ['poll'], ['actor' => 41]);
        $crossedProof = $exchange(static fn() => $device(array_replace($proof, ['user_id' => 41])), []);
        frontera_check($json($registered) === ['state' => 'registered'] && ($json($nominatedChallenge)['user_id'] ?? null) === 42
            && $json($crossedChallenge) === $unavailable && $json($crossedProof) === $unavailable,
            'Staff polling supplies no user field and releases only the current nominated actor challenge');
        $host = $exchange(static fn() => $device($proof), ['prove_media']);
        $lease = $exchange(static fn() => $device($renew), ['renew_media']);
        frontera_check(($json($host)['session'] ?? null) === $session && $json($lease) === ['state' => 'renewed'],
            'An enrolled session pilot can prove and renew the valid nominated request');

        // Stop uses the old bound selection and the actual authenticated staff, even after re-nomination.
        frontera_fixture_configure($root, array_replace($live, ['session_pilot' => array_replace($pilot, ['staff_user_id' => 41])]));
        $stopFields = array_replace($follow, ['action' => 'stop']);
        $lateStop = $exchange(static fn() => $browser($stopFields), ['status', 'stop']);
        $blockedProgress = $exchange(static fn() => $browser($progress, $acceptJson), []);
        $blockedViewer = $exchange(static fn() => $browser($viewer, $acceptJson), []);
        frontera_check($lateStop['status'] === 200 && str_contains($lateStop['body'], 'Frontera stopped')
            && $blockedProgress['status'] === 404 && $blockedViewer['status'] === 404,
            'Changing the nomination still allows prior bound Stop and blocks Progress and Viewer');

        frontera_fixture_configure($root, array_replace($live, ['managed_pilot' => $pilot,
            'session_pilot' => array_replace($pilot, ['staff_user_id' => 41])]));
        $proofOnlyMenu = $exchange($read, ['status']);
        $proofOnly = $exchange(static fn() => $device(array_replace($proof, ['op' => 'prove'])), ['prove']);
        $noMedia = $exchange(static fn() => $device($proof), []);
        frontera_check(str_contains($proofOnlyMenu['body'], 'action="frontera.php"')
            && $json($proofOnly) === ['state' => 'authorized'] && $json($noMedia) === $unavailable,
            'The managed nomination wins over the session nomination and remains proof-only');

        $restore();
        $head = $exchange($read, ['status'], ['during' => 'status', 'mutation' => 'config']);
        frontera_check(frontera_read_html($head)->evaluate('count(//a[@href="remote.php?id=31" and normalize-space()="Connect"])') === 1.0,
            'Replacing the config during readiness drops the late Connect selection');
        $restore();
        $lateConnect = $exchange(static fn() => $browser($form), ['status'], ['during' => 'status', 'mutation' => 'config']);
        frontera_check($lateConnect['status'] === 503 && frontera_is_private($lateConnect),
            'A config change during Status prevents the subsequent Connect dispatch');

        $checkpoint = (int)$pdo->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
        foreach ([
            'Connect pending attempt' => [static fn() => $browser($form), ['status', 'connect'], 'connect', 'staff', null],
            'Progress receipt' => [static fn() => $browser($progress, $acceptJson), ['status', 'progress'], 'progress', 'offline', $unavailable],
            'Viewer capability after a staff role change' => [static fn() => $browser($viewer, $acceptJson), ['status', 'viewer'], 'viewer', 'role', $unavailable],
            'Viewer capability after a config change' => [static fn() => $browser($viewer, $acceptJson), ['status', 'viewer'], 'viewer', 'config', $unavailable],
            'Poll challenge for a changed staff role' => [static fn() => $device($poll), ['poll'], 'poll', 'role', $unavailable],
            'Host capability after bearer rotation' => [static fn() => $device($proof), ['prove_media'], 'prove_media', 'rotation', $unavailable],
            'Host capability after client reassignment' => [static fn() => $device($proof), ['prove_media'], 'prove_media', 'client', $unavailable],
            'Renewal challenge after staff access loss' => [static fn() => $device($challenge), ['challenge_media'], 'challenge_media', 'staff', $unavailable],
            'Renewed lease after a config change' => [static fn() => $device($renew), ['renew_media'], 'renew_media', 'config', $unavailable],
        ] as $label => [$call, $ops, $during, $mutation, $expected]) {
            $restore();
            $late = $exchange($call, $ops, ['during' => $during, 'mutation' => $mutation, 'actor' => 42]);
            $status = $ops[0] === 'status' ? 503 : 200;
            frontera_check($late['status'] === $status && frontera_is_private($late)
                && ($expected === null ? !str_contains($late['body'], $attempt) : $json($late) === $expected),
                "An in-flight withdrawal suppresses the $label");
        }
        $audit = $pdo->query('SELECT action FROM audit_log WHERE id > ' . $checkpoint . ' ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
        frontera_check($audit === ['frontera_connect_requested'],
            'Late refusals record the dispatched Connect request without recording a successful viewer or verification');
    } finally {
        $restore();
        proc_terminate($peer);
        proc_close($peer);
        $pdo->exec('DELETE FROM audit_log WHERE id > ' . $before);
    }
}
