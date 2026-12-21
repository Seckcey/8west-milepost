<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

// Use the checkout's exact libraries with a temporary bootstrap and enrollment database.
$fixture = sys_get_temp_dir() . '/mp-frontera-tunnel-device-' . bin2hex(random_bytes(8));
if (!mkdir($fixture, 0700)) {
    throw new RuntimeException('Could not create the device fixture');
}
$libraries = ['frontera_tunnel.php', 'frontera_fleet.php', 'frontera_tunnel_bridge.php', 'frontera_access.php',
    'frontera_bridge.php', 'tenancy.php', 'capabilities.php'];
$configPath = $fixture . '/config/config.php';
register_shutdown_function(static function () use ($fixture, $libraries, $configPath): void {
    foreach (array_merge(array_map(static fn (string $file): string => "$fixture/$file", $libraries),
        ["$fixture/bootstrap.php", $configPath]) as $path) {
        if (is_file($path)) unlink($path);
    }
    if (is_dir("$fixture/config")) rmdir("$fixture/config");
    rmdir($fixture);
});
foreach ($libraries as $file) {
    if (!copy(__DIR__ . '/../lib/' . $file, "$fixture/$file")) {
        throw new RuntimeException('Could not copy a device fixture library');
    }
}
if (!mkdir("$fixture/config", 0700)
    || file_put_contents($configPath, '<?php return [];') === false
    || file_put_contents("$fixture/bootstrap.php", <<<'PHP'
<?php
define('APP_ROOT', __DIR__);
function cfg(string $key, mixed $default = null): mixed
{
    return $GLOBALS['tunnelFixtureSettings'][$key] ?? $default;
}
function agent_is_online(array $row): bool
{
    $interval = max(30, (int)($row['heartbeat_secs'] ?: 60));
    return time() - strtotime($row['last_seen_at'] . ' UTC') <= $interval * 2.5;
}
PHP
) === false) {
    throw new RuntimeException('Could not write the device fixture configuration');
}
require $fixture . '/frontera_tunnel.php';

$check = static function (bool $condition, string $message): void {
    if (!$condition) throw new RuntimeException($message);
};
$deviceKey = '04'
    . '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    . '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5';
$b64u = static fn (string $value): string => rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
$attempt = str_repeat('0a', 16);
$signature = str_repeat('2c', 64);
$session = $b64u(str_repeat("\x44", 16));
$kx = $b64u(str_repeat("\x11", 32));
$sign = $b64u(str_repeat("\x22", 32));
$lease = str_repeat('b3', 32);
$nonce = str_repeat('c4', 32);
$deviceFields = [
    'poll' => ['lease' => $lease],
    'registration_open' => ['nonce' => $nonce],
    'registration_status' => ['lease' => $lease, 'nonce' => $nonce, 'retired_generation' => 1 << 59],
    'prove' => ['attempt' => $attempt, 'signature' => $signature],
    'register_host' => ['attempt' => $attempt, 'session' => $session, 'kx' => $kx, 'sign' => $sign,
        'signature' => $signature],
    'challenge_media' => ['attempt' => $attempt, 'session' => $session],
    'renew_media' => ['attempt' => $attempt, 'session' => $session, 'signature' => $signature],
];
$deviceRequest = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL,
    'public_key' => $deviceKey, 'generation' => 1 << 60];
$poll = $deviceRequest + ['op' => 'poll'] + $deviceFields['poll'];
$status = $deviceRequest + ['op' => 'registration_status'] + $deviceFields['registration_status'];
$encode = static fn (array $message): string => json_encode($message, JSON_THROW_ON_ERROR);
foreach ($deviceFields as $operation => $fields) {
    $message = $deviceRequest + ['op' => $operation] + $fields;
    $check(mp_frontera_tunnel_parse_device_request($encode($message)) === $message,
        "Expected valid $operation device request");
    foreach (array_keys($message) as $field) {
        $check(mp_frontera_tunnel_parse_device_request($encode(array_diff_key($message, [$field => true]))) === null,
            "Missing required $operation field $field");
    }
}
foreach ([
    $poll + ['user_id' => 105], $poll + ['role' => 'admin'], $poll + ['tenant_id' => 7],
    $poll + ['client_id' => 19], $poll + ['agent_id' => 42], $poll + ['binding' => 'any'],
    array_replace($poll, ['generation' => (string)(1 << 60)]),
    array_replace($poll, ['generation' => (1 << 60) + 1]),
    array_replace($poll, ['generation' => 0]),
    array_replace($poll, ['public_key' => strtolower('04' . str_repeat('44', 64))]),
    array_replace($poll, ['protocol' => 'frontera-managed-v1']),
    array_replace($poll, ['op' => 'viewer']),
    array_replace($poll, ['lease' => str_repeat('00', 32)]),
    array_replace($status, ['nonce' => strtoupper($nonce)]),
    array_replace($status, ['retired_generation' => (1 << 60) + 1]),
    array_replace($status, ['retired_generation' => '1']),
    $status + ['role' => 'admin'],
    $deviceRequest + ['op' => 'renew_media'] + array_replace($deviceFields['renew_media'], ['session' => $session . '=']),
    $deviceRequest + ['op' => 'register_host'] + array_replace($deviceFields['register_host'], ['sign' => $kx]),
] as $index => $bad) {
    $check(mp_frontera_tunnel_parse_device_request($encode($bad)) === null, "Rejected invalid request $index");
}
$check(mp_frontera_tunnel_parse_device_request('{"\u006fp":"poll",' . substr($encode($poll), 1)) === null,
    'Reject escaped duplicate operation');
$check(mp_frontera_tunnel_parse_device_request('{"n\u006fnce":"' . $nonce . '",' . substr($encode($status), 1)) === null,
    'Reject escaped duplicate status nonce');
$check(mp_frontera_tunnel_parse_device_request($encode($poll) . str_repeat(' ', MP_FRONTERA_TUNNEL_BODY_LIMIT)) === null,
    'Reject an oversized device body');

$pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$pdo->exec(<<<'SQL'
CREATE TABLE tenants (id INTEGER PRIMARY KEY, status TEXT);
CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER);
CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER, role TEXT, is_active INTEGER, removed_at TEXT);
CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, is_archived INTEGER,
    isolated INTEGER, os_name TEXT, agent_uid TEXT, auth_token_hash TEXT, enrolled_at TEXT, last_seen_at TEXT,
    heartbeat_secs INTEGER, display_name TEXT, hostname TEXT);
INSERT INTO tenants VALUES (7, 'active'), (8, 'active');
INSERT INTO clients VALUES (19, 7), (20, 8);
INSERT INTO users VALUES (105, 7, 'admin', 1, NULL);
SQL);
$tokenHash = hash('sha256', 'synthetic-device-bearer');
$authenticated = ['id' => 42, 'tenant_id' => 7, 'client_id' => 19, 'isolated' => 0, 'auth_token_hash' => $tokenHash];
$seen = gmdate('Y-m-d H:i:s');
$pdo->prepare("INSERT INTO agents VALUES (42, 7, 19, 0, 0, 'Microsoft Windows 11 Pro',
    '01234567-89ab-4cde-8fab-000000000042', ?, '2025-01-01 00:00:00', ?, 60, 'fixture', 'fixture')")
    ->execute([$tokenHash, $seen]);
$profile = ['staff_tunnel_v2' => [
    'enabled' => true, 'tenant_id' => 7, 'client_id' => 19, 'agent_id' => 42, 'staff_user_id' => 105,
    'viewer_origin' => 'https://portal.example.com', 'host_socket_target' => 'wss://host.example.com',
    'admin_origin' => 'http://127.0.0.1:19450', 'secret' => str_repeat('ab', 32),
]];
$tunnelFixtureSettings = ['base_url' => 'https://portal.example.com/', 'frontera' => $profile];
$noOffer = static fn (): ?array => mp_frontera_tunnel_heartbeat_offer($pdo, $authenticated);
$check($noOffer() === null, 'An unbound tenant cannot receive an offer');

tenant_bind(7);
$generation = hexdec(substr(hash('sha256', "milepost-frontera-generation-v1\n7\n19\n42\n$tokenHash"), 0, 15)) + 1;
$expectedOffer = ['contract' => MP_FRONTERA_TUNNEL_PROTOCOL, 'generation' => $generation, 'ttl_seconds' => 90];
$check($noOffer() === $expectedOffer && $generation > (1 << 53),
    'The discovery offer contains only the contract, the exact opaque generation and lifetime');
$check(mp_frontera_tunnel_heartbeat_offer($pdo, array_replace($authenticated, ['tenant_id' => 8])) === null,
    'A different authorized tenant cannot receive this nomination');
$second = ['agent_id' => 43, 'client_id' => 21];
$secondProfile = $profile;
$secondProfile['staff_tunnel_v2']['additional_devices'] = [$second];
$secondAuth = array_replace($authenticated, ['id' => 43, 'client_id' => 21, 'auth_token_hash' => hash('sha256', 'second')]);
$pdo->exec("INSERT INTO clients VALUES (21, 7)");
$pdo->prepare("INSERT INTO agents VALUES (43, 7, 21, 0, 0, 'Microsoft Windows 11 Pro',
    '01234567-89ab-4cde-8fab-000000000043', ?, '2025-01-01 00:00:00', ?, 60, 'second', 'second')")
    ->execute([$secondAuth['auth_token_hash'], $seen]);
$check(mp_frontera_tunnel_heartbeat_offer($pdo, $secondAuth) === null, 'Single-device scope stays unchanged');
$tunnelFixtureSettings['frontera'] = $secondProfile;
$secondOffer = mp_frontera_tunnel_heartbeat_offer($pdo, $secondAuth);
$check($secondOffer !== null && $secondOffer['generation'] !== $generation && $noOffer() === $expectedOffer,
    'Two distinct enrolled computers independently discover the gateway');
$secondary = mp_frontera_tunnel_staff_snapshot($pdo, 105, 7, 21, 43);
$check($secondary !== null && $secondary['config'] === mp_frontera_tunnel_for_agent(mp_frontera_tunnel_config(), 43)
    && $secondary['staff']['agent_id'] === 43 && $secondary['staff']['client_id'] === 21,
    'Viewer and device select the same secondary computer');
$viewer = ['user_id' => 105, 'tenant_id' => 7];
$record = ['staff' => $secondary['staff']];
$fleetConfig = mp_frontera_tunnel_config();
$check(mp_frontera_tunnel_record_config($fleetConfig, $viewer, $record) === $secondary['config'],
    'Viewer assets resolve the computer in the current session');
foreach ([null, [], ['staff' => ['client_id' => 19] + $secondary['staff']],
    ['staff' => ['tenant_id' => 8] + $secondary['staff']], ['staff' => ['user_id' => 106] + $secondary['staff']]] as $badRecord) {
    $check(mp_frontera_tunnel_record_config($fleetConfig, $viewer, $badRecord) === null, 'Reject an unrelated viewer record');
}
$check(mp_frontera_tunnel_record_config($fleetConfig, ['user_id' => 106] + $viewer, $record) === null,
    'Viewer assets cannot use another actor');
foreach ([[105, 8, 21, 43], [105, 7, 19, 43], [106, 7, 21, 43], [105, 7, 21, 44]] as $wrong) {
    $check(mp_frontera_tunnel_staff_snapshot($pdo, ...$wrong) === null, 'Wrong scope or staff cannot select a device');
}
foreach (['auth_token_hash' => $tokenHash, 'tenant_id' => 8, 'client_id' => 19, 'isolated' => 1] as $key => $value) {
    $check(mp_frontera_tunnel_heartbeat_offer($pdo, array_replace($secondAuth, [$key => $value])) === null,
        'Secondary device requires its own authenticated enrollment');
}
$pdo->exec('UPDATE agents SET is_archived = 1 WHERE id = 43');
$check(mp_frontera_tunnel_heartbeat_offer($pdo, $secondAuth) === null && $noOffer() === $expectedOffer,
    'Archiving one computer leaves the other computer eligible');
$pdo->exec('UPDATE agents SET is_archived = 0 WHERE id = 43');
$pdo->exec('UPDATE users SET is_active = 0 WHERE id = 105');
$check(mp_frontera_tunnel_heartbeat_offer($pdo, $secondAuth) === null && $noOffer() === null,
    'Revoked staff access affects every selected device');
$pdo->exec('UPDATE users SET is_active = 1 WHERE id = 105');
foreach ([null, 'all', [$second, $second], [['client_id' => 22, 'agent_id' => 42]], [$second + ['tenant_id' => 8]],
    [$second + ['staff_user_id' => 106]], [['client_id' => '21', 'agent_id' => 43]], [['agent_id' => 43]]] as $invalid) {
    $badProfile = $secondProfile;
    $badProfile['staff_tunnel_v2']['additional_devices'] = $invalid;
    $check(mp_frontera_tunnel_validate_profile($badProfile, $tunnelFixtureSettings['base_url'])['status'] === 'invalid',
        'Reject ambiguous or invalid additional device configuration');
}
$pdo->exec('DELETE FROM agents WHERE id = 43');
$pdo->exec('DELETE FROM clients WHERE id = 21');
$tunnelFixtureSettings['frontera'] = ['managed_preview' => true] + $profile;
$check($noOffer() === null, 'Mixed profiles cannot advertise v2');
$tunnelFixtureSettings['frontera'] = [];
$check($noOffer() === null, 'Legacy installations do not advertise v2');
$tunnelFixtureSettings['frontera'] = $profile;

$proof = ['generation' => $generation, 'public_key' => $deviceKey, 'attempt' => $attempt, 'signature' => $signature];
// The policy is an explicit approval record in protected server configuration.
// Simulate approval, rotation, revocation and expiry without any live grants.
$approval = [
    'approval_ref' => 'synthetic-reference-42', 'tenant_id' => 7, 'client_id' => 19,
    'agent_id' => 42, 'enrollment_generation' => $generation, 'staff_user_id' => 105,
    'role' => 'admin', 'scope' => 'screen_and_control',
    'valid_from' => time() - 60, 'expires_at' => time() + 3600,
];
$withApproval = static function (array $records) use ($profile, &$tunnelFixtureSettings): void {
    $tunnelFixtureSettings['frontera'] = $profile;
    $tunnelFixtureSettings['frontera']['staff_tunnel_v2']['support_approvals'] = $records;
};
$withApproval([$approval]);
$vector = array_replace($approval, ['staff_user_id' => 23, 'role' => 'tech',
    'enrollment_generation' => 312141942454933788, 'valid_from' => 1797264000, 'expires_at' => 1797264120]);
$check(mp_frontera_tunnel_policy_digest($vector) === '8fa73b3bb46dfbf675b95be337f1445d793cf02117942ad3c9bef6c1bdbae3fe'
    && mp_frontera_tunnel_policy_generation($vector) === 646956712259411904, 'Windows policy transcript fixture');
$pdo->exec("ALTER TABLE agents ADD COLUMN capabilities_json TEXT DEFAULT '[]'");
$pdo->exec("ALTER TABLE agents ADD COLUMN agent_version TEXT DEFAULT '1.33.3'");
$check($noOffer() === $expectedOffer, 'An attended-only host retains its original enrollment generation');
$pdo->exec("UPDATE agents SET capabilities_json = '[\"frontera_support_v1\"]' WHERE id=42");
$check($noOffer() === $expectedOffer, 'A stale agent cannot opt in with the capability alone');
$pdo->exec("UPDATE agents SET agent_version = '1.33.4' WHERE id=42");
$approvedOffer = $noOffer();
$check($approvedOffer !== null && $approvedOffer['generation'] !== $generation
    && array_keys($approvedOffer) === array_keys($expectedOffer), 'Approval rotates registration and leaves discovery opaque');
$approvedSnapshot = mp_frontera_tunnel_device_snapshot($pdo, $authenticated);
$policyPoll = ['generation' => $approvedOffer['generation'], 'public_key' => $deviceKey, 'lease' => $lease];
$makeLaunch = static function (int $gen) use ($attempt, $deviceKey): array {
    $challenge = "frontera-managed-device-proof-v1\0\x01" . pack('J5', 105, 7, 19, 42, $gen)
        . hash('sha256', hex2bin($deviceKey), true) . str_repeat("\0", 16) . str_repeat("\x9a", 32);
    return ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'launch', 'attempt' => $attempt,
        'user_id' => 105, 'role' => 'admin', 'challenge' => bin2hex($challenge)];
};
$launch = $makeLaunch($policyPoll['generation']);
$sendLaunch = static function (array $config, string $body, string $op) use ($launch, $encode, $check, $policyPoll): string {
    $check($op === 'poll' && json_decode($body, true) == $policyPoll + [
        'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => 'poll', 'tenant_id' => 7, 'client_id' => 19, 'agent_id' => 42,
    ], 'The private broker receives only the original poll contract');
    return $encode($launch);
};
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $policyPoll, $sendLaunch) === $launch,
    'The launch response never includes approval data without protocol negotiation');
$authorized = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $policyPoll, $sendLaunch, true);
$support = $authorized['support'] ?? [];
$check($support !== [] && $authorized === $launch + ['support' => $support]
    && $support['valid_from'] === $approval['valid_from'] && $support['expires_at'] === $approval['expires_at']
    && $support['scope'] === 'screen_and_control' && $support['enrollment_generation'] === $generation
    && $support['reference_hash'] === hash('sha256', $approval['approval_ref'])
    && !str_contains($encode($authorized), $approval['approval_ref']), 'Only a capable host gets the scoped launch receipt');
$other = array_replace($launch, ['attempt' => str_repeat('cd', 16)]);
$otherReceipt = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $policyPoll,
    static fn (): string => $encode($other), true);
$check($otherReceipt['support']['binding'] !== $support['binding'], 'An approval receipt is bound to one attempt');
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $policyPoll + ['support' => $support],
    $sendLaunch, true) === mp_frontera_tunnel_unavailable(), 'The host cannot supply an approval');
foreach (['relay_refused' => $encode(mp_frontera_tunnel_unavailable()), 'relay_invalid' => '{}'] as $code => $wire) {
    $diagnostic = new FronteraTunnelDiagnostic();
    $refused = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $policyPoll, static fn() => $wire, true, $diagnostic);
    $check($refused === mp_frontera_tunnel_unavailable() && $diagnostic->code === $code,
        'Distinguish relay refusal from invalid data without changing the device response');
}
foreach (['remove', 'replace', 'actor'] as $drift) {
    $calls = [];
    $diagnostic = new FronteraTunnelDiagnostic();
    $changed = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $policyPoll,
        static function (array $config, string $body, string $op) use (
            $check, $encode, $withApproval, $approval, $drift, $launch, $policyPoll, &$calls
        ): string {
            $calls[] = $op;
            if ($op === 'stop') {
                $stop = json_decode($body, true);
                $check($stop['generation'] === $policyPoll['generation'] && $stop['attempt'] === $launch['attempt']
                    && $stop['role'] === ($drift === 'actor' ? 'tech' : 'admin'), 'Revoke original actor and attempt');
                return $encode(['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'stopped']);
            }
            if ($drift === 'actor') return $encode(array_replace($launch, ['role' => 'tech']));
            $withApproval($drift === 'remove' ? [] : [array_replace($approval, ['approval_ref' => 'replacement'])]);
            return $encode($launch);
        }, true, $diagnostic);
    $check($diagnostic->attempt === $attempt && $diagnostic->code === ($drift === 'actor' ? 'launch_actor' : 'snapshot_changed'),
        'A rejected launch retains the exact attempt for log suppression');
    $check($changed === mp_frontera_tunnel_unavailable() && $calls === ['poll', 'stop'],
        "Policy drift ($drift) during a launch cancels the original attempt");
    $withApproval([$approval]);
}
$check($approvedSnapshot['staff'] === mp_frontera_tunnel_staff_snapshot($pdo, 105, 7, 19, 42)['staff'],
    'Staff and device must derive the same policy-bound generation');
$enrolledStaff = array_replace($approvedSnapshot['staff'], ['generation' => $generation]);
$check(mp_frontera_tunnel_support_approval($approvedSnapshot['config'], $enrolledStaff,
    $approval['valid_from']) === $approval, 'Exact enrollment and role match at start of policy');
$check(mp_frontera_tunnel_support_approval($approvedSnapshot['config'], $enrolledStaff,
    $approval['expires_at']) === null, 'Policy expires at its exclusive boundary');
$standing = array_replace($approval, ['expires_at' => 'until_revoked']);
$withApproval([$standing]);
$standingOffer = $noOffer();
$check($standingOffer !== null && $standingOffer !== $approvedOffer && $standingOffer !== $expectedOffer,
    'An explicit standing approval has its own registration');
$standingConfig = mp_frontera_tunnel_config();
$check(mp_frontera_tunnel_support_approval($standingConfig, $enrolledStaff, $approval['valid_from'] - 1) === null
    && mp_frontera_tunnel_support_approval($standingConfig, $enrolledStaff, time() + 366 * 86400) === $standing,
    'Standing approval respects its start and survives without renewal');
$standingPoll = array_replace($policyPoll, ['generation' => $standingOffer['generation']]);
$standingLaunch = $makeLaunch($standingOffer['generation']);
$standingResult = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $standingPoll,
    static fn (): string => $encode($standingLaunch), true);
$check(($standingResult['support']['expires_at'] ?? null) === 253402300799
    && $standingResult['support']['enrollment_generation'] === $generation
    && !str_contains($encode($standingResult), $standing['approval_ref']), 'Standing receipt uses the supported v1 time range');
$withApproval([]);
$check($noOffer() === $expectedOffer && mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll',
    $standingPoll, static function (): never { throw new RuntimeException('Revoked registration reached transport'); },
    true) === mp_frontera_tunnel_unavailable(), 'Revoking standing approval prevents the previous launch');
foreach ([null, false, 0, '', 'never', 'UNTIL_REVOKED', 'until_revoked '] as $invalidExpiry) {
    $withApproval([array_replace($approval, ['expires_at' => $invalidExpiry])]);
    $check($noOffer() === null, 'Missing or malformed expiry cannot authorize standing access');
}
$withApproval([array_diff_key($standing, ['expires_at' => true])]);
$check($noOffer() === null, 'Omitted expiry must not imply standing approval');
foreach (['tenant_id' => 8, 'client_id' => 88, 'agent_id' => 44, 'staff_user_id' => 99, 'role' => 'tech',
    'enrollment_generation' => $generation + 1, 'scope' => 'other', 'approval_ref' => '', 'valid_from' => time() + 20,
    'expires_at' => time() - 1] as $key => $wrongValue) {
    $withApproval([array_replace($approval, [$key => $wrongValue])]);
    $wrongOffer = $noOffer();
    $check($wrongOffer === null || $wrongOffer === $expectedOffer, "Invalid or out-of-scope $key cannot grant access");
}
$withApproval([$approval, $approval]);
$check($noOffer() === null, 'Duplicate approval is ambiguous');
$withApproval([$approval + ['unexpected' => true]]);
$check($noOffer() === null, 'Reject unknown policy keys');
$withApproval([$approval]);
$pdo->exec("UPDATE users SET role = 'tech' WHERE id=105");
$check($noOffer() === $expectedOffer, 'A different role returns to attended access');
$pdo->exec("UPDATE users SET role = 'admin' WHERE id=105");
$changedHash = hash('sha256', 'replacement-enrollment');
$pdo->prepare('UPDATE agents SET auth_token_hash=? WHERE id=42')->execute([$changedHash]);
$newAgent = array_replace($authenticated, ['auth_token_hash' => $changedHash]);
$changedOffer = mp_frontera_tunnel_heartbeat_offer($pdo, $newAgent);
$check($noOffer() === null && $changedOffer !== null && $changedOffer['generation'] !== $approvedOffer['generation'],
    'Re-enrollment removes the old authorization');
$pdo->prepare('UPDATE agents SET auth_token_hash=? WHERE id=42')->execute([$tokenHash]);
$tunnelFixtureSettings['frontera'] = $profile;
$check($noOffer() === $expectedOffer && !mp_frontera_tunnel_snapshots_match(
    $approvedSnapshot, mp_frontera_tunnel_device_snapshot($pdo, $authenticated)), 'Removing approval revokes in-flight policy');
$ordinary = $makeLaunch($generation);
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', array_replace($policyPoll, ['generation' => $generation]),
    static fn (): string => $encode($ordinary), true) === $ordinary, 'Capability alone never confers preauthorization');
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove',
    array_replace($proof, ['generation' => $approvedOffer['generation']]),
    static function (): never { throw new RuntimeException('Revoked policy reached the private bridge'); }
) === mp_frontera_tunnel_unavailable(), 'Removed policy cannot prove or renew under its previous generation');

$transportShouldNotRun = static function (): never { throw new RuntimeException('Ineligible device reached the bridge'); };
$unavailable = mp_frontera_tunnel_unavailable();
$notice = ['generation' => $generation];
$lockState = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'locked'];
$lockTransport = static fn (): string => json_encode($lockState, JSON_THROW_ON_ERROR);
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'console_locked', $notice, $lockTransport) === $lockState,
    'An enrolled Windows device may report its own console lock');
$check(mp_frontera_tunnel_staff_status($pdo, 105, 7, 19, 42, $lockTransport)
    === ['state' => 'locked', 'target' => null, 'binding' => null],
    'Locked computers have no connection target or binding');
$check(mp_frontera_tunnel_staff_status($pdo, 106, 7, 19, 42, $transportShouldNotRun) === null,
    'An unrelated technician cannot learn the lock state');
$check(mp_frontera_tunnel_device_call($pdo, array_replace($authenticated, ['tenant_id' => 8]),
    'console_locked', $notice, $transportShouldNotRun) === $unavailable, 'Wrong tenant cannot report a lock');
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'console_locked', ['generation' => $generation + 1],
    $transportShouldNotRun) === $unavailable, 'Wrong enrollment cannot report a lock');
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove', array_replace($proof, [
    'generation' => $generation - 1,
]), $transportShouldNotRun) === $unavailable, 'An echoed generation cannot overrule the primary generation');
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove', $proof + ['role' => 'admin'],
    $transportShouldNotRun) === $unavailable, 'Device calls cannot choose a role even if it matches the database');

foreach ([
    ["UPDATE users SET role = 'wfh'", "UPDATE users SET role = 'admin'"],
    ['UPDATE users SET is_active = 0', 'UPDATE users SET is_active = 1'],
    ['UPDATE agents SET isolated = 1', 'UPDATE agents SET isolated = 0'],
    ['UPDATE agents SET is_archived = 1', 'UPDATE agents SET is_archived = 0'],
    ["UPDATE agents SET os_name = 'Linux'", "UPDATE agents SET os_name = 'Microsoft Windows 11 Pro'"],
    ["UPDATE agents SET last_seen_at = '2025-01-01 00:00:00'", "UPDATE agents SET last_seen_at = '$seen'"],
    ["UPDATE agents SET auth_token_hash = '" . hash('sha256', 'synthetic replacement') . "'",
        "UPDATE agents SET auth_token_hash = '$tokenHash'"],
] as [$invalidate, $restore]) {
    $pdo->exec($invalidate);
    $check($noOffer() === null, 'A revoked enrollment or actor cannot receive the offer');
    $check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove', $proof, $transportShouldNotRun) === $unavailable,
        'A revoked enrollment or actor cannot reach the bridge');
    $pdo->exec($restore);
}
$pdo->beginTransaction();
$check($noOffer() === null && mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove', $proof,
    $transportShouldNotRun) === $unavailable, 'A caller transaction cannot supply device authority');
$pdo->rollBack();

$openFields = ['public_key' => $deviceKey, 'generation' => $generation, 'nonce' => $nonce];
$statusFields = $openFields + ['lease' => $lease, 'retired_generation' => $generation - 1];
$leaseEnvelope = [
    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'nonce' => $nonce, 'generation' => $generation,
    'binding' => hash('sha256', hex2bin($deviceKey)), 'lease' => $lease,
];
$receipt = $leaseEnvelope + ['state' => 'expired', 'retired_generation' => $statusFields['retired_generation']];
$scopeFields = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'tenant_id' => 7, 'client_id' => 19, 'agent_id' => 42];
$opened = $leaseEnvelope + ['state' => 'opened'];
$openTransport = static function (array $config, string $body, string $op) use ($check, $encode, $scopeFields, $openFields, $opened): string {
    $actual = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
    $check($op === 'registration_open' && $actual == $scopeFields + ['op' => $op] + $openFields,
        'Opening a registration forwards only current device scope, key and nonce');
    return $encode($opened);
};
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_open', $openFields, $openTransport) === $opened,
    'A current online device can obtain an exact lease envelope');
$pdo->exec("UPDATE agents SET last_seen_at = '2025-01-01 00:00:00'");
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_open', $openFields, $transportShouldNotRun) === $unavailable,
    'An offline device cannot open a registration');
$readReceipt = static function (array $config, string $body, string $op) use ($check, $encode, $scopeFields, $statusFields, $receipt): string {
    $actual = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
    $check($op === 'registration_status' && $actual == $scopeFields + ['op' => $op] + $statusFields,
        'Status verifies current device generation and forwards the separate retired generation');
    return $encode($receipt);
};
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_status', $statusFields, $readReceipt) === $receipt,
    'An authorized offline device can read a challenge-bound expiry receipt for the old generation');
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_status', array_replace($statusFields, [
    'generation' => $generation - 1,
]), $transportShouldNotRun) === $unavailable, 'A retired generation cannot authenticate a status request');
foreach ([['nonce' => str_repeat('b5', 32)], ['lease' => str_repeat('d6', 32)],
    ['binding' => str_repeat('e7', 32)], ['retired_generation' => $generation], ['generation' => $generation - 2],
    ['state' => 'stop_confirmed'], ['attempt' => $attempt]] as $mutation) {
    $check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_status', $statusFields,
        static fn (): string => $encode(array_replace($receipt, $mutation))) === $unavailable,
        'A mismatched status receipt stays unavailable');
}
$statusOperations = [];
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_status', $statusFields,
    static function (array $config, string $body, string $op) use ($pdo, $encode, $receipt, &$statusOperations): string {
        $statusOperations[] = $op;
        $pdo->exec('UPDATE agents SET isolated = 1');
        return $encode($receipt);
    }) === $unavailable && $statusOperations === ['registration_status'],
    'Eligibility must still match after the status exchange and no Stop should be sent');
$pdo->exec("UPDATE agents SET isolated = 0, last_seen_at = '$seen'");

$now = mp_frontera_tunnel_now_ms();
$registration = [
    'binding' => $b64u(str_repeat("\x55", 32)), 'nonce' => $b64u(str_repeat("\x66", 32)),
    'registerByMs' => $now + 11_000, 'authorityPublicKey' => $b64u(str_repeat("\x77", 32)),
    'hardExpiryMs' => $now + 1_000_000,
    'viewerOrigin' => $profile['staff_tunnel_v2']['viewer_origin'], 'hostOrigin' => MP_FRONTERA_TUNNEL_HOST_ORIGIN,
    'hostSocketTarget' => $profile['staff_tunnel_v2']['host_socket_target'],
];
$proofReply = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'register_required',
    'attempt' => $attempt, 'session' => $session, 'registration' => $registration];
$expectedForward = ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => 'prove', 'tenant_id' => 7, 'client_id' => 19,
    'agent_id' => 42, 'generation' => $generation, 'user_id' => 105, 'role' => 'admin'] + $proof;
$transport = static function (array $config, string $body, string $op) use ($check, $encode, $expectedForward, $proofReply, $now): array {
    $actual = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
    $check($op === 'prove' && $actual == $expectedForward, 'Proof forwards only trusted authority and exact device fields');
    return ['status' => 200, 'body' => $encode($proofReply), 'now_ms' => $now];
};
$check(mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove', $proof, $transport) === $proofReply,
    'A valid device proof receives registration context only');

foreach (['role', 'config'] as $change) {
    $operations = [];
    $result = mp_frontera_tunnel_device_call($pdo, $authenticated, 'prove', $proof,
        static function (array $config, string $body, string $op) use (
            $pdo, $check, $encode, $proofReply, $attempt, $deviceKey, $configPath, $change, $now, &$operations
        ): array {
            $operations[] = $op;
            if ($op === 'stop') {
                $stop = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
                $check($stop['role'] === 'admin' && $stop['attempt'] === $attempt
                    && $stop['binding'] === hash('sha256', hex2bin($deviceKey)), 'Revoke only the original attempt');
                return ['status' => 200, 'body' => $encode([
                    'protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'state' => 'stopped',
                ]), 'now_ms' => $now];
            }
            if ($change === 'role') {
                $pdo->exec("UPDATE users SET role = 'tech'");
            } else {
                $check(file_put_contents($configPath, '<?php return []; // revised') !== false, 'Change fixture revision');
            }
            return ['status' => 200, 'body' => $encode($proofReply), 'now_ms' => $now];
        });
    $check($result === $unavailable && $operations === ['prove', 'stop'],
        "A changed $change suppresses the registration reply and revokes the original attempt");
    $pdo->exec("UPDATE users SET role = 'admin'");
}

echo "frontera_tunnel_device_test: OK\n";
