<?php
/** Opt-in tests against the real Frontera Go bridge. All requests stay on loopback. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

/**
 * @param array{portal_origin:string,web_dir:string,synthetic_relay?:bool}|null $media
 * @return array{process:resource,config:array{origin:string,secret:string,managed_preview?:bool}}
 */
function frontera_fixture_start_bridge(string $root, string $serverDir, ?array $media = null): array
{
    $secret = bin2hex(random_bytes(32));
    $environment = getenv();
    $environment['FRONTERA_MILEPOST_FIXTURE_DIR'] = $root;
    $environment['FRONTERA_MILEPOST_FIXTURE_SECRET'] = $secret;
    $args = ['go', 'test', './internal/managed', '-run', '^TestMilepostLoopbackFixture$', '-count=1', '-timeout=75s'];
    if ($media !== null) {
        $environment['FRONTERA_MANAGED_PORTAL_ORIGIN'] = $media['portal_origin'];
        $environment['FRONTERA_MANAGED_WEB_DIR'] = $media['web_dir'];
        if (($media['synthetic_relay'] ?? false) === true) {
            $environment['MP_FRONTERA_TEST_RELAY'] = '1';
        }
        $args = ['go', 'test', '.', '-run', '^TestManagedMediaLoopbackFixture$', '-count=1', '-timeout=150s'];
    }
    $process = proc_open(
        $args,
        [0 => ['pipe', 'r'], 1 => ['file', $root . '/go.log', 'a'], 2 => ['file', $root . '/go.log', 'a']],
        $pipes,
        $serverDir,
        $environment,
    );
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start the Frontera Go fixture');
    }
    fclose($pipes[0]);
    $deadline = microtime(true) + ($media === null ? 30 : 55);
    while (microtime(true) < $deadline && proc_get_status($process)['running']) {
        $ready = $root . '/ready';
        clearstatcache(true, $ready);
        if (is_file($ready)) {
            $origin = trim((string)file_get_contents($ready));
            if (preg_match('/\Ahttp:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\z/', $origin) === 1) {
                $config = ['origin' => $origin, 'secret' => $secret];
                if ($media !== null) {
                    $config['managed_preview'] = true;
                }
                return ['process' => $process, 'config' => $config];
            }
        }
        usleep(50_000);
    }
    frontera_fixture_stop_bridge($root, $process);
    throw new RuntimeException('The Frontera Go fixture did not start: ' . file_get_contents($root . '/go.log'));
}

/** @param resource $process */
function frontera_fixture_stop_bridge(string $root, $process): void
{
    frontera_fixture_write($root . '/stop', "stop\n");
    $deadline = microtime(true) + 3;
    while (proc_get_status($process)['running'] && microtime(true) < $deadline) {
        usleep(50_000);
    }
    if (proc_get_status($process)['running']) {
        proc_terminate($process);
    }
    proc_close($process);
}

function frontera_agent_request(string $base, array $fields, string $bearer = FRONTERA_FIXTURE_BEARER): array
{
    return frontera_request($base, '/api/frontera.php', 'POST', json_encode($fields, JSON_THROW_ON_ERROR), [
        'Content-Type' => 'application/json',
        'Authorization' => 'Bearer ' . $bearer,
    ]);
}

/** @return array{private:OpenSSLAsymmetricKey,poll:array{op:string,public_key:string}} */
function frontera_fixture_register_agent(string $base, string $root): array
{
    $config = $root . '/openssl.cnf';
    frontera_fixture_write($config, "# OpenSSL fixture accepts only the curve specified by the key request.\n");
    $private = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_EC,
        'curve_name' => 'prime256v1',
        'private_key_bits' => 2048,
        'config' => $config,
    ]);
    if ($private === false) {
        throw new RuntimeException('Could not generate the fixture P-256 key');
    }
    $point = openssl_pkey_get_details($private)['ec'] ?? [];
    if (!isset($point['x'], $point['y'])) {
        throw new RuntimeException('OpenSSL did not export the fixture public point');
    }
    $sec1 = "\x04" . str_pad($point['x'], 32, "\0", STR_PAD_LEFT) . str_pad($point['y'], 32, "\0", STR_PAD_LEFT);
    $poll = ['op' => 'poll', 'public_key' => bin2hex($sec1)];
    $reply = frontera_agent_request($base, $poll);
    frontera_check($reply['status'] === 200 && json_decode($reply['body'], true) === ['state' => 'registered'],
        'The existing enrollment bearer registers its P-256 agent key');
    return ['private' => $private, 'poll' => $poll];
}

function frontera_fixture_raw_signature(string $challenge, OpenSSLAsymmetricKey $private): string
{
    if (preg_match('/\A[0-9a-f]{308}\z/', $challenge) !== 1
        || !openssl_sign(hex2bin($challenge), $der, $private, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('Could not sign the v1 managed challenge');
    }
    // OpenSSL returns a DER SEQUENCE of two INTEGERs. The wire format uses two fixed-width coordinates.
    if ($der[0] !== "\x30" || ord($der[1]) !== strlen($der) - 2) {
        throw new RuntimeException('Unexpected P-256 DER signature');
    }
    $raw = '';
    $offset = 2;
    for ($part = 0; $part < 2; ++$part) {
        $length = ord($der[$offset + 1]);
        if ($der[$offset] !== "\x02" || $length < 1 || $length > 33) {
            throw new RuntimeException('Unexpected P-256 DER integer');
        }
        $integer = ltrim(substr($der, $offset + 2, $length), "\0");
        $offset += $length + 2;
        $raw .= str_pad($integer, 32, "\0", STR_PAD_LEFT);
    }
    if ($offset !== strlen($der) || strlen($raw) !== 64) {
        throw new RuntimeException('Invalid signature width');
    }
    return bin2hex($raw);
}

/** @return array{csrf:string,id:string,target:string,action:string} */
function frontera_fixture_form(array $reply): array
{
    $form = '//details[normalize-space(summary)="Connect"]//form[@action="frontera.php" and @method="post"]';
    $head = frontera_read_html($reply);
    frontera_check($head->evaluate('count(' . $form . ')') === 1.0,
        'The real Connect menu offers one same-origin Frontera POST');
    $fields = [];
    foreach (['csrf', 'id', 'target', 'action'] as $name) {
        $fields[$name] = $head->evaluate('string(' . $form . '//input[@name="' . $name . '"]/@value)');
    }
    frontera_check($fields['csrf'] === 'frontera-fixture-csrf' && $fields['id'] === '31'
        && preg_match('/\A[0-9a-f]{64}\z/', $fields['target']) === 1 && $fields['action'] === 'connect',
        'Connect submits the CSRF token, selected computer and opaque selection');
    return $fields;
}

function frontera_check_managed(string $base, string $root, PDO $pdo, array $broker): void
{
    $waiting = frontera_request($base, '/fixture-head.php');
    frontera_check(str_contains($waiting['body'], 'Waiting for Frontera to check in')
        && str_contains($waiting['body'], 'href="remote.php?id=31"')
        && !str_contains($waiting['body'], 'action="frontera.php"'), 'Frontera waits for its check-in and leaves RustDesk available');
    $agent = frontera_fixture_register_agent($base, $root);
    $head = frontera_request($base, '/fixture-head.php');
    $form = frontera_fixture_form($head);
    foreach ([$broker['origin'], $broker['secret'], FRONTERA_FIXTURE_BEARER, $agent['poll']['public_key']] as $secret) {
        if (str_contains($head['body'], $secret)) {
            throw new RuntimeException('The Connect menu disclosed private connection material');
        }
    }
    frontera_check(true, 'The Connect menu keeps the broker address, secret and enrollment material private');

    foreach ([
        'another tenant' => [['X-Fixture-User' => 'foreign'], null, null],
        'isolated computer' => [[], 'isolated = 1', 'isolated = 0'],
        'archived computer' => [[], 'is_archived = 1', 'is_archived = 0'],
        'offline computer' => [[], "last_seen_at = '2026-01-02 03:04:05'", "last_seen_at = datetime('now')"],
        'reassignment to a different client' => [[], 'client_id = 24', 'client_id = 23'],
    ] as $label => [$headers, $change, $undo]) {
        if ($change !== null) {
            $pdo->exec("UPDATE agents SET $change WHERE id = 31");
        }
        if ($label === 'offline computer') {
            $offline = frontera_request($base, '/fixture-head.php');
            frontera_check(str_contains($offline['body'], 'Computer offline')
                && str_contains($offline['body'], 'RustDesk setup') && !str_contains($offline['body'], 'action="frontera.php"'),
                'The offline option explains why Frontera is disabled and leaves RustDesk setup available');
        }
        $reply = frontera_request($base, '/frontera.php', 'POST', $form, $headers);
        if ($undo !== null) {
            $pdo->exec("UPDATE agents SET $undo WHERE id = 31");
        }
        frontera_check($reply['status'] >= 400 && frontera_is_private($reply), "Connect refuses $label");
    }
    $wrongTarget = frontera_request($base, '/frontera.php', 'POST', array_replace($form, ['target' => str_repeat('f', 64)]));
    frontera_check($wrongTarget['status'] === 409 && frontera_is_private($wrongTarget)
        && (int)$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === 0,
        'A stale selection is refused before a Connect request is recorded');

    $pdo->exec('ALTER TABLE audit_log RENAME TO audit_log_fixture_hidden');
    $unrecorded = frontera_request($base, '/frontera.php', 'POST', $form);
    $pdo->exec('ALTER TABLE audit_log_fixture_hidden RENAME TO audit_log');
    $idle = frontera_agent_request($base, $agent['poll']);
    frontera_check($unrecorded['status'] === 503 && json_decode($idle['body'], true) === ['state' => 'registered'],
        'An audit write failure leaves the agent without a Connect challenge');

    $pending = frontera_request($base, '/frontera.php', 'POST', $form);
    $pendingView = frontera_read_html($pending);
    $attempt = $pendingView->evaluate('string(//input[@name="attempt"]/@value)');
    frontera_check($pending['status'] === 202 && frontera_is_private($pending) && str_contains($pending['body'], 'Connecting with Frontera')
        && $pendingView->evaluate('string(//*[@aria-labelledby="frontera-title"]//*[@class="page-sub"])') === 'Front desk'
        && preg_match('/\A[0-9a-f]{32}\z/', $attempt) === 1
        && $pendingView->evaluate('count(//input[@name="code" or @name="password"])') === 0.0,
        'Connect waits on automatic verification without a code or approval prompt');
    $progress = array_replace($form, ['action' => 'progress', 'attempt' => $attempt]);
    $reply = frontera_request($base, '/frontera.php', 'POST', $progress);
    frontera_check($reply['status'] === 202 && str_contains($reply['body'], 'Connecting with Frontera'),
        'Manual Progress reports pending before an agent proves its key');
    $automatic = frontera_request($base, '/frontera.php', 'POST', $progress, ['Accept' => 'application/json']);
    frontera_check($automatic['status'] === 202 && frontera_is_private($automatic)
        && json_decode($automatic['body'], true) === ['state' => 'pending'], 'Automatic Progress reports a private pending state');

    $response = frontera_agent_request($base, $agent['poll']);
    $challenge = json_decode($response['body'], true);
    frontera_check($response['status'] === 200 && ($challenge['state'] ?? '') === 'challenge'
        && ($challenge['user_id'] ?? null) === 42 && is_string($challenge['challenge'] ?? null),
        'The enrolled agent receives a challenge bound to the requesting technician');

    $proof = ['op' => 'prove', 'public_key' => $agent['poll']['public_key'], 'user_id' => 42,
        'signature' => frontera_fixture_raw_signature($challenge['challenge'], $agent['private'])];
    $forged = frontera_agent_request($base, array_replace($proof, ['signature' => str_repeat('0', 128)]));
    frontera_check($forged['status'] === 200 && json_decode($forged['body'], true) === ['state' => 'unavailable'],
        'An invalid 64-byte signature cannot verify the agent');

    $pdo->exec('UPDATE users SET is_active = 0 WHERE id = 42');
    $reply = frontera_agent_request($base, $proof);
    frontera_check($reply['status'] === 200 && $reply['body'] === $forged['body'],
        'Valid proof from a disabled technician receives the same refusal as invalid proof');
    $pdo->exec('UPDATE users SET is_active = 1 WHERE id = 42');
    $signed = frontera_agent_request($base, $proof);
    frontera_check($signed['status'] === 200 && json_decode($signed['body'], true) === ['state' => 'authorized'],
        'The same enrolled agent can finish the valid proof while the technician is active');

    $verified = frontera_request($base, '/frontera.php', 'POST', $progress);
    frontera_check($verified['status'] === 200 && frontera_is_private($verified)
        && str_contains($verified['body'], 'Computer verified'), 'The requesting technician sees the verified state');
    $automatic = frontera_request($base, '/frontera.php', 'POST', $progress, ['Accept' => 'application/json']);
    $automaticResult = json_decode($automatic['body'], true);
    frontera_check($automatic['status'] === 200 && frontera_is_private($automatic)
        && ($automaticResult['state'] ?? null) === 'authorized' && ($automaticResult['title'] ?? null) === 'Computer verified',
        'Automatic Progress reports verified after the enrolled agent proves its key');
    $stop = frontera_request($base, '/frontera.php', 'POST', array_replace($progress, ['action' => 'stop']));
    frontera_check($stop['status'] === 200 && frontera_is_private($stop)
        && str_contains($stop['body'], 'Frontera stopped')
        && str_contains($stop['body'], 'The connection request was cancelled.')
        && !str_contains($stop['body'], 'The remote computer confirmed'), 'Stop cancels a proof-only attempt without a host receipt');
    $gone = frontera_request($base, '/frontera.php', 'POST', $progress);
    frontera_check($gone['status'] === 503 && !str_contains($gone['body'], 'Computer verified'),
        'A stopped attempt can no longer be reported as verified');

    $audit = $pdo->query('SELECT tenant_id, user_id, agent_id, action, detail FROM audit_log ORDER BY id')->fetchAll();
    frontera_check($audit === [
        ['tenant_id' => 11, 'user_id' => 42, 'agent_id' => 31, 'action' => 'frontera_connect_requested', 'detail' => ''],
        ['tenant_id' => 11, 'user_id' => null, 'agent_id' => 31, 'action' => 'frontera_device_verified', 'detail' => ''],
        ['tenant_id' => 11, 'user_id' => 42, 'agent_id' => 31, 'action' => 'frontera_stop_requested', 'detail' => ''],
        ['tenant_id' => 11, 'user_id' => 42, 'agent_id' => 31, 'action' => 'frontera_request_cancelled', 'detail' => ''],
    ], 'The audit distinguishes staff requests, device verification and broker cancellation without connection material');

    $next = frontera_read_html(frontera_request($base, '/frontera.php', 'POST', $form));
    $nextAttempt = $next->evaluate('string(//input[@name="attempt"]/@value)');
    $pdo->exec('ALTER TABLE audit_log RENAME TO audit_log_fixture_hidden');
    $stop = frontera_request($base, '/frontera.php', 'POST', array_replace($form, ['action' => 'stop', 'attempt' => $nextAttempt]));
    $pdo->exec('ALTER TABLE audit_log_fixture_hidden RENAME TO audit_log');
    $idle = frontera_agent_request($base, $agent['poll']);
    frontera_check($stop['status'] === 200 && str_contains($stop['body'], 'Frontera stopped')
        && str_contains($stop['body'], 'The connection request was cancelled.')
        && !str_contains($stop['body'], 'The remote computer confirmed')
        && json_decode($idle['body'], true) === ['state' => 'registered'], 'A Stop still cancels the pending attempt when audit storage is unavailable');

    $reEnroll = $pdo->prepare('UPDATE agents SET auth_token_hash = ? WHERE id = 31');
    $reEnroll->execute([hash('sha256', 'new-fixture-bearer')]);
    $stale = frontera_request($base, '/frontera.php', 'POST', $form);
    $oldAgent = frontera_agent_request($base, $agent['poll']);
    frontera_check($stale['status'] >= 400 && frontera_is_private($stale) && $oldAgent['status'] === 401,
        'Re-enrollment invalidates the prior Connect selection and bearer');
}
