<?php
/** Included by the disposable two-tenant heartbeat fixture only. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli' || !isset($pdo, $root, $beat, $chosen, $config, $tokens, $upstream)) exit(1);
require_once "$root/lib/frontera_switch.php";
require_once "$root/lib/frontera_offers.php";
require_once "$root/lib/frontera_tunnel_staff.php";
require_once "$root/lib/update_policy.php";

tenant_bind(1);
$migration = mp_test_migration('2026-12-20_frontera_fleet.sql');
mp_test_execute_sql_file($pdo, $migration);
mp_test_execute_sql_file($pdo, $migration);
$pdo->exec("INSERT INTO users (id,tenant_id,username,password_hash,role) VALUES (44,1,'fixture-admin','unusable','admin')");
$release = ['agent_version' => '8.2.1', 'helper_version' => '2.0.0', 'payload' => 'frontera_console_v2',
    'installer_sha256' => hash('sha256', 'synthetic-installer'), 'candidate_sha256' => hash('sha256', 'synthetic-components')];
$fleet = ['approval_ref' => 'fixture', 'source' => 'owner', 'valid_from' => time() - 30, 'releases' => [$release]];
$settings = ['fleet' => $fleet] + $chosen;
frt_config($root, $config, $settings);
$baselineConfig = $CONFIG;
$CONFIG['frontera']['staff_tunnel_v2'] = $settings;
$CONFIG['suite_sso'] = ['enabled' => true, 'issuer' => 'https://id.fixture.invalid',
    'sso_secret' => bin2hex(random_bytes(32)), 'authorization_feed_secret' => bin2hex(random_bytes(32)),
    'revocation_cache_path' => "$root/feed.json", 'session_version_mode' => 'strict', 'mfa_policy_mode' => 'report'];
$pdo->exec("UPDATE users SET suite_subject=CONCAT('t1u',id) WHERE id IN (42,44)");
$refreshFeed = static function () use ($root): void {
    global $CONFIG;
    $body = json_encode(['generated_at' => gmdate('Y-m-d\TH:i:s\Z'), 'count' => 0, 'revoked' => [],
        'authorization_count' => 2, 'authorizations' => [
            ['sub' => 't1u42', 'session_version' => '1.2'], ['sub' => 't1u44', 'session_version' => '1.2']]], JSON_THROW_ON_ERROR);
    frt_check(suite_revocation_write_cache("$root/feed.json", time(), $body,
        hash_hmac('sha256', $body, $CONFIG['suite_sso']['authorization_feed_secret'])), 'Isolated signed feed');
};
$refreshFeed();
$stage = 'start the original pilot on each retained version under the fleet profile';
$publicKey = '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    . '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5';
$binding = hash('sha256', hex2bin($publicKey));
$authenticated = $pdo->query('SELECT * FROM agents WHERE id=31')->fetch();
$register = static function (array $offer, bool $dynamic) use ($pdo, $authenticated, $publicKey, $binding): void {
    $echo = ['generation' => $offer['generation'], 'nonce' => bin2hex(random_bytes(32)),
        'payload' => $offer['payload'], 'candidate_sha256' => $offer['candidate_sha256']];
    $fields = ['public_key' => $publicKey] + $echo;
    $external = ['protocol' => FRONTERA_TEST_PROTOCOL, 'op' => 'registration_open'] + $fields;
    frt_check(mp_frontera_tunnel_parse_device_request(json_encode($external)) !== null
        && mp_frontera_tunnel_parse_device_request(json_encode(['fleet' => true] + $external)) === null,
        'An Agent cannot select a renewable lease');
    $wire = null;
    $transport = static function ($cfg, $body) use (&$wire, $binding, $echo): string {
        $wire = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        return json_encode(['protocol' => FRONTERA_TEST_PROTOCOL, 'state' => 'opened', 'binding' => $binding,
            'lease' => str_repeat('b3', 32)] + $echo, JSON_THROW_ON_ERROR);
    };
    $reply = mp_frontera_tunnel_device_call($pdo, $authenticated, 'registration_open', $fields, $transport, true);
    frt_check($reply['state'] === 'opened' && !isset($reply['fleet']) && ($wire['fleet'] ?? null) === ($dynamic ? true : null),
        'Only the private registration of a released device selects the fleet lease');
};
$poll = static function (array $offer, string $attempt, int $user = 42) use ($pdo, $authenticated, $publicKey): array {
    $challenge = bin2hex("frontera-managed-device-proof-v1\0\x01" . pack('J5', $user, 1, 23, 31, $offer['generation'])
        . hash('sha256', hex2bin($publicKey), true) . str_repeat("\0", 16) . str_repeat("\x9a", 32));
    $echo = ['payload' => $offer['payload'], 'admission_revision' => 5, 'report_seq' => 1];
    $launch = ['protocol' => FRONTERA_TEST_PROTOCOL, 'state' => 'launch', 'attempt' => $attempt,
        'user_id' => $user, 'role' => 'tech', 'challenge' => $challenge] + $echo;
    return mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $echo + [
        'public_key' => $publicKey, 'lease' => str_repeat('b3', 32), 'console_state' => 'locked', 'generation' => $offer['generation']],
        static fn() => json_encode($launch, JSON_THROW_ON_ERROR), true);
};
foreach (['1.33.10', '1.34.0', '1.35.0'] as $version) {
    $legacyOffer = $beat(['agent_version' => $version] + $second)[0];
    frt_check($legacyOffer === $newer, "Pilot $version retains five-field discovery");
    $legacyStaff = mp_frontera_tunnel_staff_snapshot($pdo, 42, 1, 23, 31);
    frt_check(isset($legacyStaff['console']) && !isset($legacyStaff['fleet_policy']), 'Pilot uses original binding');
    $register($legacyOffer, false);
    $legacyAttempt = bin2hex(random_bytes(16));
    frt_check($poll($legacyOffer, $legacyAttempt)['state'] === 'registered', 'Wait for attempt attribution');
    mp_fleet_bind_attempt($pdo, $legacyStaff['staff'], $legacyAttempt, ['sub' => 't1u42', '8west:session_version' => '1.2']);
    $launched = $poll($legacyOffer, $legacyAttempt);
    frt_check($launched['state'] === 'launch' && $launched['support']['candidate_sha256'] === $parts
        && $launched['support']['enrollment_generation'] === $generation && !isset($launched['support']['fleet_policy']),
        "Pilot $version gets original support receipt");
}

$report = ['agent_version' => $release['agent_version'], 'frontera_helper_version' => $release['helper_version'],
    'frontera_installer_sha256' => $release['installer_sha256'], 'frontera_candidate_sha256' => $release['candidate_sha256']] + $second;
foreach (['agent_version' => '8.2.2', 'frontera_helper_version' => '2.1.0',
          'frontera_installer_sha256' => $parts, 'frontera_candidate_sha256' => $parts,
          'capabilities' => ['frontera_support_v1', ...MP_FRONTERA_CONSOLE_PAYLOADS]] as $key => $wrong) {
    frt_check($beat([$key => $wrong] + $report)[0] === null, "Mismatched $key");
}
$discovery = $beat($report)[0];
frt_check(($discovery['idle_seconds'] ?? 0) === 60 && !isset($discovery['user_id'])
    && ($discovery['generation'] ?? 0) === hexdec(substr($discovery['fleet_policy'], 0, 15)) + 1, 'Actor-free fleet lease');
$register($discovery, true);
[$code, $foreign] = frt_heartbeat($upstream, $tokens[32]['bearer'], fields: $report);
frt_check($code === 200 && !isset($foreign['frontera']), 'Foreign tenant receives no offer');
$pdo->exec("INSERT INTO clients (id,tenant_id,name) VALUES (25,1,'Fixture two')");
$pdo->exec("UPDATE agents SET client_id=25 WHERE id=31");
$moved = $beat($report)[0];
frt_check(isset($moved['generation']) && $moved['generation'] !== $discovery['generation'], 'Client transfer changes the lease');
$pdo->exec('UPDATE agents SET client_id=23 WHERE id=31');
$normalized = mp_frontera_tunnel_validate_profile(['staff_tunnel_v2' => $settings], $settings['viewer_origin'])['config'];
$staffSnapshot = static function (int $uid) use ($pdo, $normalized): ?array {
    $row = mp_frontera_staff_enrollment($pdo, $uid, 1, 31, 23, true, true);
    return $row ? mp_fleet_snapshot($pdo, mp_fleet_target($normalized, 23, 31, $uid), str_repeat('a', 64), $row, true) : null;
};
$tech = $staffSnapshot(42);
$admin = $staffSnapshot(44);
frt_check(mp_frontera_tunnel_valid_snapshot($tech) && mp_frontera_tunnel_valid_snapshot($admin)
    && $tech['staff']['generation'] === $admin['staff']['generation'] && $admin['staff']['generation'] === $discovery['generation']
    && $tech['staff']['user_id'] !== $admin['staff']['user_id'] && $staffSnapshot(43) === null, 'Shared lease with distinct staff');
$adminActor = ['role' => 'admin', 'user_id' => 44, 'tenant_id' => 1];
$scopes = [];
$transport = static function ($cfg, $wire, $op) use (&$scopes): string {
    frt_check($op === 'revoke', 'Only revoke');
    $scopes[] = json_decode($wire, true);
    return json_encode(['protocol' => FRONTERA_TEST_PROTOCOL, 'state' => 'revoked']);
};
$change = static fn($actor, $scope, $rev, $off) => mp_fleet_change($pdo, $normalized, $actor, 23, 31, $scope, $rev, $off, $transport);
foreach (['pc', 'client', 'global'] as $scope) {
    frt_check($change($adminActor, $scope, 0, true) && $beat($report)[0] === null, "$scope closes admission");
    if ($scope === 'pc') {
        $pdo->exec('UPDATE agents SET client_id=25 WHERE id=31');
        frt_check($beat($report)[0] === null, 'A PC restriction survives transfer');
        $pdo->exec('UPDATE agents SET client_id=23 WHERE id=31');
    }
    $conflict = false;
    try { $change($adminActor, $scope, 0, false); } catch (RuntimeException) { $conflict = true; }
    frt_check($conflict, 'Stale operator cannot undo withdrawal');
}
frt_check(array_map('count', $scopes) === [5, 4, 3], 'Only the named scope reaches the relay');
frt_check($change($adminActor, 'pc', 1, false) && $change($adminActor, 'client', 1, false)
    && $staffSnapshot(42) === null && $change($adminActor, 'global', 1, false), 'A disabled parent wins');
frt_check($beat($report)[0]['generation'] !== $discovery['generation'], 'Reopening retires old authority');
$stage = 'attribute launches and check renewal authority';
$attempt = bin2hex(random_bytes(16));
$claims = ['sub' => 't1u42', '8west:session_version' => '1.2', 'exp' => time() + 600];
$active = static fn() => ['status' => 'ok', 'snapshot' => ['mode' => 'versioned', 'authorizations' => ['t1u42' => '1.2']]];
$revoked = static fn() => ['status' => 'ok', 'snapshot' => ['mode' => 'versioned', 'authorizations' => ['t1u42' => '1.3']]];
frt_check(!mp_fleet_session_current(['status' => 'ok', 'snapshot' => ['mode' => 'legacy']], 't1u42', '1.2')
    && !mp_fleet_session_current(['status' => 'unavailable'], 't1u42', '1.2')
    && mp_fleet_session_current($active(), 't1u42', '1.2'), 'Require a current, versioned authorization');
$staff = $staffSnapshot(42)['staff'];
mp_fleet_bind_attempt($pdo, $staff, $attempt, $claims);
$pdo->exec("UPDATE frontera_attempts SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,last_verified_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR");
$long = $poll(['generation' => $staff['generation']] + $discovery, $attempt);
frt_check(isset($long['support']['fleet_policy']) && $long['user_id'] === 42, 'Long-running attempt revalidated without login-expiry cap');
$pdo->exec("UPDATE users SET role='admin' WHERE id=42");
frt_check(mp_fleet_attempt_actor($pdo, $staff, $attempt, $active) === null, 'Role change cannot renew');
$pdo->exec("UPDATE users SET role='tech' WHERE id=42");
frt_check(mp_fleet_attempt_actor($pdo, $staff, $attempt, $active) === ['user_id' => 42, 'role' => 'tech']
    && mp_fleet_attempt_actor($pdo, $staff, $attempt, $revoked) === null
    && mp_fleet_attempt_actor($pdo, $tech['staff'], $attempt, $active) === null
    && mp_fleet_attempt_actor($pdo, $staff, bin2hex(random_bytes(16)), $active) === null, 'Version, generation and attempt binding');
$pdo->exec("UPDATE users SET removed_at=UTC_TIMESTAMP() WHERE id=42");
frt_check(mp_fleet_attempt_actor($pdo, $staff, $attempt, $active) === null, 'Removed staff cannot renew');
frt_check($staffSnapshot(42) === null && $staffSnapshot(44) !== null, 'Manual removal of one technician');
$pdo->exec('UPDATE users SET removed_at=NULL WHERE id=42');
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=31');
frt_check($staffSnapshot(44) === null, 'Manual PC removal');
$pdo->exec('UPDATE agents SET is_archived=0 WHERE id=31');
$pdo->exec("UPDATE tenants SET status='suspended' WHERE id=1");
frt_check($staffSnapshot(44) === null, 'Inactive tenant');
$pdo->exec("UPDATE tenants SET status='active' WHERE id=1");

$stage = 'exercise fleet update stops, recovery and isolation';
$recovery = ['installer_sha256' => hash('sha256', 'recovery')] + $release;
$row = $pdo->query('SELECT * FROM agents WHERE id=31')->fetch();
$pc = [31 => $row];
foreach ([33, 34, 35, 36] as $id) {
    $pdo->prepare("INSERT INTO agents (id,tenant_id,client_id,agent_uid,auth_token_hash,os_name,hostname,display_name,
        os_version,agent_version,enrolled_at,last_seen_at) VALUES (?,1,23,?,?,'Windows 11 Pro','TEST','Fixture',
        'test','8.2.1',UTC_TIMESTAMP(),UTC_TIMESTAMP())")
        ->execute([$id, sprintf('00000000-0000-4000-8000-%012d', $id), hash('sha256', "fixture-$id")]);
    $pc[$id] = $pdo->query("SELECT * FROM agents WHERE id=$id")->fetch();
}
$pdo->beginTransaction();
frt_check(mp_fleet_offer($pdo, $row, $release), 'No rollout wait');
$failed = ['state' => 'failed', 'installer_sha256' => $release['installer_sha256']];
mp_fleet_report($pdo, $row, $release, $fleet, $failed);
frt_check(!mp_fleet_offer($pdo, $pc[33], $release) && mp_fleet_offer($pdo, $row, $recovery), 'Immediate stop is digest-specific');
frt_check(mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'review-58')
    && !mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'review-58'), 'One audited clear');
$bad = static fn(int $id) => mp_fleet_report($pdo, $pc[$id], $release, $fleet, null);
foreach ([33, 34, 35, 36] as $id) {
    frt_check(mp_fleet_offer($pdo, $pc[$id], $release), 'PC offered');
    $bad($id);
}
frt_check(mp_fleet_offer($pdo, $row, $release), 'First incomplete heartbeat never votes alone');
$bad(33);
$bad(33);
$bad(33);
$bad(34);
$pdo->exec('UPDATE frontera_offers SET last_heartbeat=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE agent_id=33');
$pdo->exec("UPDATE agents SET auth_token_hash=SHA2('replacement',256) WHERE id=34");
$bad(35);
$bad(36);
frt_check(mp_fleet_offer($pdo, $row, $release), 'Sleeping, offline and reimaged PCs do not contribute');
$bad(33);
frt_check(mp_fleet_offer($pdo, $row, $release), 'Returning from sleep resets the prior observations');
mp_fleet_report($pdo, $pdo->query('SELECT * FROM agents WHERE id=34')->fetch(), $release, $fleet, $failed);
frt_check(mp_fleet_offer($pdo, $row, $release), 'Replacement cannot fail the prior enrollment');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE id=35');
$bad(33);
frt_check(mp_fleet_offer($pdo, $row, $release), 'An offline agent with a recent offer cannot vote');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=35');
$bad(35);
frt_check(!mp_fleet_offer($pdo, $row, $release), 'Three different current PCs pause offers');
frt_check(mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'review-59')
    && mp_fleet_offer($pdo, $row, $release), 'Old observations cannot immediately restop offers');
$pdo->exec('UPDATE frontera_offers SET observed_since=UTC_TIMESTAMP()-INTERVAL 1 HOUR');
foreach ([33, 35, 36] as $id) {
    $old = ['agent_version' => '8.2.0'] + $pc[$id];
    mp_fleet_report($pdo, $old, $release, $fleet, null);
    mp_fleet_report($pdo, $old, $release, $fleet, null);
}
frt_check(!mp_fleet_offer($pdo, $row, $release), 'Missed reports on continuing heartbeats also need three PCs');
frt_check((int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='frontera_offers_stopped'")->fetchColumn() === 3
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='frontera_offers_resumed'")->fetchColumn() === 2,
    'Each stop and real clear uses the ordinary tenant audit log');
$pdo->rollBack();

$stage = 'process a failed install at the actual heartbeat route';
$pdo->beginTransaction();
frt_check(mp_fleet_offer($pdo, $row, $release), 'Offer for the authenticated PC');
$pdo->commit();
$beat(['frontera_update' => $failed] + $report);
frt_check(mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'heartbeat-review'),
    'Authenticated failure stops its own installer even after the update target changes');

$stage = 'keep updates working across tenants and bad profiles';
mkdir("$root/installers", 0700);
$bytes = 'synthetic fixture only';
frontera_fixture_write("$root/installers/agent-template-lite.msi", $bytes);
$CONFIG['agent_update'] = ['enabled' => true, 'target_version' => '9.0.0', 'expected_sha256' => ['lite' => hash('sha256', $bytes)]];
$other = $pdo->query('SELECT * FROM agents WHERE id=32')->fetch();
tenant_unbind();
tenant_bind(12);
frt_check((agent_update_resolve_current($pdo, $other)['target_version'] ?? null) === '9.0.0', 'Other tenant updates normally');
tenant_unbind();
tenant_bind(1);
$CONFIG['frontera']['staff_tunnel_v2']['fleet'] = ['broken' => true];
frt_check((agent_update_resolve_current($pdo, $row)['target_version'] ?? null) === '9.0.0', 'Invalid profile leaves updates alone');
$CONFIG['frontera']['staff_tunnel_v2'] = $settings;
unset($CONFIG['agent_update']);
require __DIR__ . '/frontera_fleet_http_cases.php';
$CONFIG = $baselineConfig;
echo "PASS fleet pilot, protected launches, switches, renewal, update isolation and audited recovery\n";
