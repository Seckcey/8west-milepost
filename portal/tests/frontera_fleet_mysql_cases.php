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
// Older tables declare utf8mb4 (MySQL 8 default). Fleet tables inherit the database default.
try {
    $pdo->query('SELECT 1 FROM users u JOIN frontera_attempts f ON u.role=f.staff_role LIMIT 1');
    frt_check(false, 'The former actor join must reproduce the collation failure');
} catch (PDOException $e) {
    frt_check(($e->errorInfo[1] ?? null) === 1267, 'Expected incompatible role collations');
}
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
$checkEcho = static function (array $offer, bool $dynamic) use ($pdo, $authenticated, $publicKey): void {
    $echo = ['payload' => $offer['payload'], 'admission_revision' => 5, 'report_seq' => 1];
    $wire = [];
    $reply = mp_frontera_tunnel_device_call($pdo, $authenticated, 'poll', $echo + [
        'public_key' => $publicKey, 'lease' => str_repeat('b3', 32), 'console_state' => 'locked', 'generation' => $offer['generation']],
        static function ($cfg, $body) use (&$wire, $echo, $dynamic) {
            $wire = json_decode($body, true);
            return json_encode(['protocol' => FRONTERA_TEST_PROTOCOL, 'state' => 'registered'] + $echo
                + ($dynamic ? ['wake_pending' => true] : []));
        }, true);
    frt_check(($wire['wake_hint'] ?? null) === ($dynamic ? true : null)
        && $reply === ['protocol' => FRONTERA_TEST_PROTOCOL, 'state' => 'registered'] + $echo
            + ($dynamic ? ['wake_pending' => true] : []), 'Exact pilot or hinted fleet echo');
};
foreach (['1.33.10', '1.34.0', '1.35.0', '1.40.0'] as $version) {
    $legacyOffer = $beat(['agent_version' => $version] + $said)[0];
    frt_check($legacyOffer === $console, "Pilot $version retains five-field discovery");
    $legacyStaff = mp_frontera_tunnel_staff_snapshot($pdo, 42, 1, 23, 31);
    frt_check(isset($legacyStaff['console']) && !isset($legacyStaff['fleet_policy']), 'Pilot uses original binding');
    $register($legacyOffer, false);
    $checkEcho($legacyOffer, false);
    $legacyAttempt = bin2hex(random_bytes(16));
    frt_check($poll($legacyOffer, $legacyAttempt, 44)['state'] === 'unavailable', 'Pilot still requires its nominated actor');
    frt_check(mp_frontera_tunnel_device_snapshot($pdo, $authenticated, true, $legacyAttempt)['staff'] === $legacyStaff['staff'],
        'Pilot proof and renewal read the current nomination without the fleet actor lookup');
    $launched = $poll($legacyOffer, $legacyAttempt);
    frt_check($launched['state'] === 'launch' && $launched['support']['candidate_sha256'] === $parts
        && $launched['support']['enrollment_generation'] === $generation && !isset($launched['support']['fleet_policy']),
        "Pilot $version gets original support receipt");
}

$report = ['agent_version' => $release['agent_version'], 'frontera_helper_version' => $release['helper_version'],
    'frontera_installer_sha256' => $release['installer_sha256'], 'frontera_candidate_sha256' => $release['candidate_sha256']] + $said;
foreach (['agent_version' => '8.2.2', 'frontera_helper_version' => '2.1.0',
          'frontera_installer_sha256' => $parts, 'frontera_candidate_sha256' => $parts,
          'capabilities' => ['frontera_support_v1', 'frontera_console_v1', ...MP_FRONTERA_CONSOLE_PAYLOADS]] as $key => $wrong) {
    frt_check($beat([$key => $wrong] + $report)[0] === null, "Mismatched $key");
}
$discovery = $beat($report)[0];
$checkEcho($discovery, true);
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
frt_check($poll(['generation' => $staff['generation']] + $discovery, $attempt)['state'] === 'registered'
    && mp_frontera_tunnel_device_snapshot($pdo, $authenticated, true, $attempt) === null,
    'A renewable PC cannot use the pilot path even on the nominated enrollment');
mp_fleet_bind_attempt($pdo, $staff, $attempt, $claims);
frt_check(mp_fleet_attempt_actor($pdo, $staff, $attempt, $active) === ['user_id' => 42, 'role' => 'tech'],
    'Different role collations must not break launch or renewal');
$pdo->exec("UPDATE frontera_attempts SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,last_verified_at=UTC_TIMESTAMP()-INTERVAL 151 SECOND");
frt_check(mp_fleet_attempt_actor($pdo, $staff, $attempt, $active) === null
    && !mp_fleet_progress($pdo, $staff, $attempt, $claims), 'No renewal or revival without recent signed-in progress');
$pdo->exec("UPDATE frontera_attempts SET last_verified_at=UTC_TIMESTAMP()-INTERVAL 100 SECOND");
frt_check(!mp_fleet_progress($pdo, $staff, $attempt, ['8west:session_version' => '1.3'] + $claims)
    && mp_fleet_progress($pdo, $staff, $attempt, $claims) && mp_fleet_progress($pdo, $staff, $attempt, $claims),
    'Only the bound login refreshes progress, including in the same second');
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
$recovery = ['agent_version' => '1.40.3', 'installer_sha256' => hash('sha256', 'recovery'), 'recovery' => true];
$withRecovery = ['releases' => [$release, $recovery]] + $fleet;
frt_check(mp_fleet_valid_profile($withRecovery) && !mp_fleet_valid_profile(['releases' => [$release,
    ['installer_sha256' => $release['installer_sha256']] + $recovery]] + $fleet),
    'Recovery requires a separate installer and does not grant a console');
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
$pdo->exec('DELETE FROM frontera_attempts WHERE tenant_id=1');
$pdo->exec("DELETE FROM audit_log WHERE action IN ('frontera_fleet_launch','frontera_rapid_access')");
foreach ($pc as $id => $device) {
    mp_fleet_bind_attempt($pdo, ['agent_id' => $id] + $staff, bin2hex(random_bytes(16)), $claims);
}
frt_check((int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='frontera_fleet_launch'")->fetchColumn() === 5
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='frontera_rapid_access'")->fetchColumn() === 1,
    'The fifth computer records both the ordinary launch and rapid access');
frt_check(mp_fleet_offer($pdo, $row, $release), 'No rollout wait');
$failed = ['state' => 'failed', 'installer_sha256' => $release['installer_sha256']];
mp_fleet_report($pdo, $row, $release, $fleet, $failed);
frt_check(!mp_fleet_offer($pdo, $pc[33], $release) && mp_fleet_offer($pdo, $row, $recovery), 'Immediate stop is digest-specific');
frt_check(mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'review-58')
    && !mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'review-58'), 'One audited clear');
mp_fleet_report($pdo, $row, $release, $fleet, $failed);
frt_check(!mp_fleet_offer($pdo, $row, $release) && mp_fleet_offer($pdo, $pc[33], $release)
    && !mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'duplicate'),
    'A failure is counted once and its installer is never re-offered to that enrollment');
$bad = static fn(int $id) => mp_fleet_report($pdo, $pc[$id], $release, $fleet, null);
foreach ([33, 34, 35, 36] as $id) {
    frt_check(mp_fleet_offer($pdo, $pc[$id], $release), 'PC offered');
    $bad($id);
}
frt_check(mp_fleet_offer($pdo, $pc[36], $release), 'First incomplete heartbeat never votes alone');
$bad(33);
$bad(33);
$bad(33);
$bad(34);
$pdo->exec('UPDATE frontera_offers SET last_heartbeat=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE agent_id=33');
$pdo->exec("UPDATE agents SET auth_token_hash=SHA2('replacement',256) WHERE id=34");
$bad(35);
$bad(36);
frt_check(mp_fleet_offer($pdo, $pc[36], $release), 'Sleeping, offline and reimaged PCs do not contribute');
$bad(33);
frt_check(mp_fleet_offer($pdo, $pc[36], $release), 'Returning from sleep resets the prior observations');
mp_fleet_report($pdo, $pdo->query('SELECT * FROM agents WHERE id=34')->fetch(), $release, $fleet, $failed);
frt_check(mp_fleet_offer($pdo, $pc[36], $release), 'Replacement cannot fail the prior enrollment');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE id=35');
$bad(33);
frt_check(mp_fleet_offer($pdo, $pc[36], $release), 'An offline agent with a recent offer cannot vote');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=35');
$bad(35);
$pdo->exec('UPDATE agents SET update_held=1 WHERE id=36');
$bad(33); // The first report after a gap reset the count. Now 33 has two.
frt_check(mp_fleet_offer($pdo, $pc[33], $release), 'A held PC cannot cast the third vote');
$pdo->exec('UPDATE agents SET update_held=0 WHERE id=36');
$bad(36);
frt_check(!mp_fleet_offer($pdo, $pc[36], $release), 'Three different current PCs pause offers');
frt_check(mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'review-59')
    && mp_fleet_offer($pdo, $pc[36], $release), 'Old observations cannot immediately restop offers');
$pdo->exec('UPDATE frontera_offers SET observed_since=UTC_TIMESTAMP()-INTERVAL 1 HOUR');
foreach ([33, 35, 36] as $id) {
    $old = ['agent_version' => '8.2.0'] + $pc[$id];
    mp_fleet_report($pdo, $old, $release, $fleet, null);
    mp_fleet_report($pdo, $old, $release, $fleet, null);
}
frt_check(mp_fleet_offer($pdo, $pc[36], $release), 'Old-version heartbeats never vote');
mp_fleet_report($pdo, ['update_held' => 1] + $pc[33], $release, $fleet, $failed);
frt_check(mp_fleet_offer($pdo, $pc[33], $release), 'A held PC cannot fail the release');
frt_check((int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='frontera_offers_stopped'")->fetchColumn() === 2
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='frontera_offers_resumed'")->fetchColumn() === 2,
    'Each stop and real clear uses the ordinary tenant audit log');
$pdo->rollBack();

$stage = 'process a failed install at the actual heartbeat route';
$pdo->beginTransaction();
frt_check(mp_fleet_offer($pdo, $row, $release), 'Offer for the authenticated PC');
$pdo->commit();
$pdo->exec('UPDATE agents SET update_held=1 WHERE id=31');
frt_check($beat(['frontera_update' => $failed] + $report)[2] === null, 'Deferred observation has no acknowledgement');
$pdo->exec('UPDATE agents SET update_held=0 WHERE id=31');
frt_check($beat(['frontera_update' => $failed] + $report)[2] === $release['installer_sha256'],
    'Only a recorded failure returns the exact digest');
frt_check(mp_fleet_clear_stop($pdo, 1, $release['installer_sha256'], 'cli', 'heartbeat-review'),
    'Authenticated failure stops its own installer even after the update target changes');

frt_check($beat(['frontera_update' => $failed] + $report)[2] === $release['installer_sha256']
    && !(int)$pdo->query('SELECT COUNT(*) FROM frontera_offer_stops')->fetchColumn(), 'A lost reply neither re-stops nor loses the failure');
$stage = 'alert on lost support and missed check-ins without voting';
require_once "$root/lib/frontera_alerts.php";
mp_test_execute_sql_file($pdo, mp_test_migration('2026-07-01_phase2_alerting.sql'));
$pdo->exec(FRT_SESSION); // The alert migration runs SET NAMES.
foreach ($pdo->query('SELECT TABLE_NAME,TABLE_COLLATION FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()') as $table) {
    $expected = str_starts_with($table['TABLE_NAME'], 'frontera_') ? 'utf8mb4_unicode_ci' : 'utf8mb4_0900_ai_ci';
    frt_check($table['TABLE_COLLATION'] === $expected, 'Unexpected collation for ' . $table['TABLE_NAME']);
}
$pdo->exec('ALTER TABLE alert_deliveries ADD tenant_id INT UNSIGNED NOT NULL');
$CONFIG['alerts'] = ['enabled' => true, 'email_to' => []];
$sweep = static fn() => mp_fleet_alerts_sweep($pdo, gmdate('Y-m-d H:i:s'));
frt_check((int)$pdo->query('SELECT available FROM frontera_health WHERE agent_id=31')->fetchColumn() === 1,
    'A guarded ready poll records the current console');
$pdo->beginTransaction();
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id>=33');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP(),enrolled_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=31');
frt_check($sweep()['opened'] === 0, 'Frontera alone keeps an online PC reachable');
$pdo->prepare('UPDATE agents SET rustdesk_status_json=? WHERE id=31')
    ->execute([json_encode(['provision_detail' => 'installer_unconfirmed_repair_required'])]);
frt_check($sweep()['opened'] === 1 && $sweep()['opened'] === 0
    && (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE rule_key='rustdesk_repair' AND severity='warning' AND agent_id=31")->fetchColumn() === 1,
    'Unconfirmed RustDesk alerts even with working Frontera');
$pdo->exec("UPDATE agents SET rustdesk_status_json='{}' WHERE id=31");
frt_check($sweep()['resolved'] === 1, 'Cleared installer state resolves the repair incident');
foreach (['degraded', 'legacy'] as $state) {
    $pdo->prepare('UPDATE agents SET rustdesk_status_json=? WHERE id=31')
        ->execute([json_encode(['installed' => true, 'provision_status' => $state])]);
    frt_check($sweep()['opened'] === 0 && $sweep()['opened'] === 0, "Unverified RustDesk $state is inventory only");
    $pdo->prepare('UPDATE agents SET rustdesk_status_json=? WHERE id=31')
        ->execute([json_encode(['installed' => true, 'provision_status' => 'repair_required'])]);
    frt_check($sweep()['opened'] === 1 && $sweep()['opened'] === 0, 'Repair required warns once');
    frt_check(str_contains((string)$pdo->query("SELECT message FROM alerts WHERE rule_key='rustdesk_repair'
        AND agent_id=31 AND status='open'")->fetchColumn(), 'requires repair'), 'Warning describes required repair');
    $pdo->prepare('UPDATE agents SET rustdesk_status_json=? WHERE id=31')
        ->execute([json_encode(['installed' => true, 'provision_status' => $state])]);
    frt_check($sweep()['resolved'] === 1, 'Inventory alone does not keep a setup incident open');
}
// Moving the start of the wait back keeps every other timestamp fresh.
$waited = static fn(int $minutes) => $pdo->exec("UPDATE alert_state SET breach_since=breach_since-INTERVAL $minutes MINUTE
    WHERE rule_key='remote_access_lost'");
$waiting = static fn(): int => (int)$pdo->query("SELECT COUNT(*) FROM alert_state WHERE rule_key='remote_access_lost'")->fetchColumn();
$pdo->exec('UPDATE frontera_health SET generation=generation+1 WHERE agent_id=31');
frt_check($sweep()['opened'] === 0 && $waiting() === 1, 'A PC that just woke up gets time to report its remote tools');
$waited(14);
frt_check($sweep()['opened'] === 0, 'Fourteen minutes without a remote tool are not lost access yet');
$pdo->exec('UPDATE frontera_health SET generation=generation-1 WHERE agent_id=31');
frt_check($sweep() === ['opened' => 0, 'resolved' => 0] && $waiting() === 0, 'A tool that reports in time ends the wait without an alert');
$pdo->exec('UPDATE frontera_health SET generation=generation+1 WHERE agent_id=31');
$sweep();
$waited(15);
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 5 MINUTE WHERE id=31');
frt_check($sweep()['opened'] === 0 && $waiting() === 0, 'Going to sleep during the wait is not lost access');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=31');
frt_check($sweep()['opened'] === 0 && $waiting() === 1, 'The wait starts over when the PC returns');
$waited(15);
frt_check($sweep()['opened'] === 1, 'A different policy generation cannot prove access');
$pdo->exec('UPDATE frontera_health SET generation=generation-1 WHERE agent_id=31');
frt_check($sweep()['resolved'] === 1 && $waiting() === 0, 'A fresh guarded console resolves lost access');
$pdo->exec('UPDATE frontera_health SET polled_at=UTC_TIMESTAMP()-INTERVAL 5 MINUTE');
$sweep();
$waited(15);
frt_check($sweep()['opened'] === 1 && $waiting() === 0, 'The opened alert ends the wait');
frt_check($sweep()['opened'] === 0 && $waiting() === 0, 'Lost access opens one incident');
$lost = $pdo->query("SELECT id,severity,message FROM alerts WHERE rule_key='remote_access_lost' AND status='open'")->fetchAll(PDO::FETCH_ASSOC);
frt_check(count($lost) === 1 && $lost[0]['severity'] === 'critical' && str_contains($lost[0]['message'], 'for at least 15 minutes'),
    'The critical alert says how long access has been missing');
frt_check(alert_manual_resolve((int)$lost[0]['id'], $pdo) && $sweep()['opened'] === 0 && $waiting() === 1,
    'Closing the alert by hand starts a new wait');
$waited(15);
frt_check($sweep()['opened'] === 1, 'Access that stays lost alerts again');
$rd = ['status_received_at' => gmdate('Y-m-d H:i:s'), 'id_present' => true,
    'device_id_binding' => hash('sha256','100000000'), 'service' => 'running',
    'credential_present_current_heartbeat' => true, 'readiness_contract' => MP_REMOTE_WINDOWS_READINESS_CONTRACT,
    'provision_status' => 'ok'];
$pdo->prepare("UPDATE agents SET rustdesk_id='100000000',rustdesk_pass='synthetic',rustdesk_status_json=? WHERE id=31")
    ->execute([json_encode($rd)]);
frt_check($sweep()['resolved'] === 1, 'RustDesk alone resolves lost access');
$pdo->exec('SAVEPOINT fresh_install');
$pdo->exec('DELETE FROM frontera_offers WHERE agent_id=31');
$priorCaps = $pdo->query('SELECT capabilities_json FROM agents WHERE id=31')->fetchColumn();
$pdo->exec("UPDATE agents SET capabilities_json='[]' WHERE id=31");
frt_check($sweep()['opened'] === 1 && $sweep()['opened'] === 0
    && (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE rule_key='frontera_receipt' AND severity='warning' AND agent_id=31")->fetchColumn() === 1,
    'Fresh installation missing its release receipt alerts independently of offers and RustDesk');
$pdo->prepare('UPDATE agents SET capabilities_json=? WHERE id=31')->execute([$priorCaps]);
frt_check($sweep()['resolved'] === 1, 'Verified receipt clears the incident');
$pdo->exec('ROLLBACK TO SAVEPOINT fresh_install');
$pdo->exec("UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 5 MINUTE,update_held=1 WHERE id=31");
$pdo->exec('UPDATE frontera_offers SET last_heartbeat=UTC_TIMESTAMP()-INTERVAL 5 MINUTE,offered_at=UTC_TIMESTAMP()-INTERVAL 6 MINUTE');
frt_check($sweep()['opened'] === 0, 'No update alarm on hold');
$pdo->exec('UPDATE agents SET update_held=0 WHERE id=31');
$pdo->exec('UPDATE frontera_offers SET installed_at=NULL, reported_at=NULL WHERE agent_id=31');
frt_check($sweep()['opened'] === 0, 'A sleeping PC with only a pending offer waits for the normal offline policy');
$pdo->exec('SAVEPOINT pending_offer');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 61 MINUTE WHERE id=31');
$pdo->exec('UPDATE frontera_offers SET failed_at=NULL, last_heartbeat=UTC_TIMESTAMP()-INTERVAL 61 MINUTE,
    offered_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR WHERE agent_id=31');
frt_check($sweep()['opened'] === 0, 'Ordinary sleep long after delivery does not warn');
$pdo->exec('UPDATE frontera_offers SET offered_at=UTC_TIMESTAMP()-INTERVAL 62 MINUTE WHERE agent_id=31');
frt_check($sweep()['opened'] === 1 && $sweep()['opened'] === 0, 'Silent just after offer warns once after one hour');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=31');
frt_check($sweep()['resolved'] === 1, 'Pending silence clears on return');
$pdo->exec('UPDATE frontera_offers SET offered_at=UTC_TIMESTAMP()-INTERVAL 24 HOUR, last_heartbeat=UTC_TIMESTAMP() WHERE agent_id=31');
frt_check($sweep()['opened'] === 1 && $sweep()['opened'] === 0, 'Online without installation for a day warns once');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=31');
frt_check($sweep()['resolved'] === 0, 'Sleep cannot clear an overdue warning');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=31');
frt_check($sweep()['opened'] === 0, 'Waking without installing does not repeat the warning');
$pdo->exec('UPDATE frontera_offers SET installed_at=UTC_TIMESTAMP() WHERE agent_id=31');
frt_check($sweep()['resolved'] === 1, 'Installation resolves overdue offer');
$pdo->exec("INSERT INTO frontera_offers (tenant_id, installer_sha256, agent_id, enrollment_generation, offered_at, last_heartbeat, observed_since)
    SELECT tenant_id, UNHEX(REPEAT('0a',32)), agent_id, enrollment_generation, UTC_TIMESTAMP()-INTERVAL 2 DAY, last_heartbeat, observed_since
    FROM frontera_offers WHERE agent_id=31 LIMIT 1");
frt_check($sweep()['opened'] === 0, 'An older pending offer cannot outlive its replacement');
$pdo->exec('ROLLBACK TO SAVEPOINT pending_offer');
$pdo->exec('UPDATE frontera_offers SET installed_at=UTC_TIMESTAMP()-INTERVAL 5 MINUTE WHERE agent_id=31');
frt_check($sweep()['opened'] === 1 && $sweep()['opened'] === 0
    && (int)$pdo->query("SELECT COUNT(*) FROM alerts WHERE rule_key='update_silent' AND severity='warning' AND agent_id=31")->fetchColumn() === 1
    && !(int)$pdo->query('SELECT COUNT(*) FROM frontera_offer_stops')->fetchColumn(), 'Silence alerts once and never votes');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=31');
frt_check($sweep()['resolved'] === 1, 'Return resolves the missed check-in alarm');
$pdo->rollBack();
unset($CONFIG['alerts']);
echo "PASS lost access, fallback readiness and missing update heartbeat alerts\n";

$stage = 'count unverified RustDesk installations before offers';
$pdo->exec("UPDATE agents SET rustdesk_status_json=JSON_OBJECT('installed',1,'provision_status',
    IF(id=31, 'legacy', 'degraded')), rustdesk_pass=IF(id=31,'retained-fixture','') WHERE id IN (31,32)");
$proc = proc_open([PHP_BINARY, __DIR__ . '/../cron/agent_update_report.php', '--json', '--app-root=' . $root],
    [0 => ['pipe','r'], 1 => ['pipe','w'], 2 => ['file',"$root/report.log",'a']], $pipes);
fclose($pipes[0]);
$rawReport = stream_get_contents($pipes[1]);
fclose($pipes[1]);
$inventory = json_decode($rawReport, true);
frt_check(proc_close($proc) === 0 && ($inventory['totals']['rustdesk_review'] ?? []) === ['unknown' => 1, 'legacy' => 1]
    && array_column($inventory['offers'], 'rustdesk_review') === ['legacy', 'unknown']
    && !str_contains($rawReport, 'retained-fixture'), 'Preflight counts each affected PC once without credentials');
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
$priorLog = ini_set('error_log', "$root/fleet-errors.log");
foreach ([['fleet' => null], ['fleet' => ['broken' => true]], ['enabled' => false], ['fleet' => ['valid_from' => time()+3600] + $fleet]] as $invalid) {
    $CONFIG['frontera']['staff_tunnel_v2'] = $invalid + $settings;
    frt_check(agent_update_resolve_current($pdo, $row) === null, 'An unusable fleet profile cannot bypass offer tracking');
}
ini_set('error_log', $priorLog);
frt_check(is_file("$root/fleet-errors.log") && substr_count(file_get_contents("$root/fleet-errors.log"), 'Windows Agent updates are on hold') === 1,
    'Broken configuration logs once across repeated Windows update checks');
unset($CONFIG['frontera']['staff_tunnel_v2']['fleet']);
frt_check((agent_update_resolve_current($pdo, $row)['target_version'] ?? null) === '9.0.0', 'Omitting fleet preserves ordinary updates');
$CONFIG['frontera']['staff_tunnel_v2'] = ['fleet' => null] + $settings;
ini_set('error_log', "$root/fleet-errors.log");
frt_check(agent_update_resolve_current($pdo, $row) === null
    && substr_count(file_get_contents("$root/fleet-errors.log"), 'Windows Agent updates are on hold') === 2,
    'A later hold logs again');
$marker = sys_get_temp_dir() . '/mp-update-hold-' . hash('sha256', dirname((new ReflectionFunction('agent_update_resolve_current'))->getFileName()));
frt_check(rmdir($marker) && touch($marker), 'Simulate a blocked marker directory');
try {
    frt_check(agent_update_resolve_current($pdo, $row) === null
        && substr_count(file_get_contents("$root/fleet-errors.log"), 'Windows Agent updates are on hold') === 3,
        'A blocked marker directory cannot silence the hold');
} finally {
    unlink($marker);
}
ini_set('error_log', $priorLog);
$CONFIG['frontera']['staff_tunnel_v2'] = $settings;
unset($CONFIG['agent_update']);
require __DIR__ . '/frontera_fleet_http_cases.php';
$CONFIG = $baselineConfig;
require __DIR__ . '/frontera_fleet_update_cases.php';
$CONFIG = $baselineConfig;
echo "PASS fleet pilot, protected launches, switches, renewal, update isolation and audited recovery\n";
