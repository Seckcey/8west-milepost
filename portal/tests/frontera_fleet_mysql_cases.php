<?php
/** Included by the disposable two-tenant heartbeat fixture only. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli' || !isset($pdo, $root, $beat, $chosen, $config, $tokens, $upstream)) exit(1);
require_once "$root/lib/frontera_switch.php";
require_once "$root/lib/frontera_offers.php";
require_once "$root/lib/rustdesk_storage.php";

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
$original = ['agent_version' => '1.34.0'] + $second;
frt_check($beat($original)[0] === $newer && $beat($second)[0] === $newer, 'Both legacy readers retain the nominated five-field offer');
$report = ['agent_version' => $release['agent_version'], 'frontera_helper_version' => $release['helper_version'],
    'frontera_installer_sha256' => $release['installer_sha256'], 'frontera_candidate_sha256' => $release['candidate_sha256']] + $second;
foreach (['agent_version' => '8.2.2', 'frontera_helper_version' => '2.1.0',
          'frontera_installer_sha256' => $parts, 'frontera_candidate_sha256' => $parts,
          'capabilities' => ['frontera_support_v1', ...MP_FRONTERA_CONSOLE_PAYLOADS]] as $key => $wrong) {
    frt_check($beat([$key => $wrong] + $report)[0] === null, "Mismatched $key");
}
$discovery = $beat($report)[0];
frt_check(($discovery['idle_seconds'] ?? 0) === 20 && !isset($discovery['user_id'])
    && ($discovery['generation'] ?? 0) === hexdec(substr($discovery['fleet_policy'], 0, 15)) + 1, 'Actor-free fleet lease');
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
$pdo->exec("UPDATE users SET suite_subject='fixture-subject' WHERE id=42");
$attempt = bin2hex(random_bytes(16));
$claims = ['sub' => 'fixture-subject', '8west:session_version' => '1.2', 'exp' => time() + 600];
$active = static fn() => ['status' => 'ok', 'snapshot' => ['mode' => 'versioned', 'authorizations' => ['fixture-subject' => '1.2']]];
$revoked = static fn() => ['status' => 'ok', 'snapshot' => ['mode' => 'versioned', 'authorizations' => ['fixture-subject' => '1.3']]];
frt_check(!mp_fleet_session_current(['status' => 'ok', 'snapshot' => ['mode' => 'legacy']], 'fixture-subject', '1.2')
    && !mp_fleet_session_current(['status' => 'unavailable'], 'fixture-subject', '1.2')
    && mp_fleet_session_current($active(), 'fixture-subject', '1.2'), 'Require a current, versioned authorization');
$staff = $staffSnapshot(42)['staff'];
mp_fleet_bind_attempt($pdo, $staff, $attempt, $claims);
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

$stage = 'test offer failure and lost heartbeat stops';
$pdo->exec('CREATE TABLE agent_metric_samples (agent_id INT,metric_key VARCHAR(40),value DOUBLE,sampled_at DATETIME)');
$row = $pdo->query('SELECT * FROM agents WHERE id=31')->fetch();
$pdo->beginTransaction();
frt_check(mp_fleet_offer($pdo, $row, $release), 'No rollout wait');
mp_fleet_report($pdo, $row, $release, $fleet, ['state' => 'failed', 'installer_sha256' => $release['installer_sha256']]);
frt_check(!mp_fleet_offer($pdo, $row, $release), 'Failed update stops this installer');
$recovery = ['installer_sha256' => hash('sha256', 'recovery')] + $release;
frt_check(mp_fleet_offer($pdo, $row, $recovery), 'Independent recovery release');
$pdo->exec('UPDATE frontera_offers SET last_heartbeat=UTC_TIMESTAMP()-INTERVAL 1 DAY');
frt_check(!mp_fleet_offer($pdo, $row, $recovery), 'Missing heartbeat stops later offers');
$pdo->commit();
frt_check((int)$pdo->query("SELECT COUNT(*) FROM frontera_evidence WHERE action='frontera_offers_stopped'")->fetchColumn() === 2,
    'Durable stop audit');
$pdo->beginTransaction();
$key = bin2hex(random_bytes(32));
$value = bin2hex(random_bytes(32));
$ref = mp_rd_store($pdo, 1, 31, '', $value, $key);
frt_check(mp_rd_reference($ref) && mp_rd_read($pdo, 1, 31, $ref, $key) === $value
    && mp_rd_store($pdo, 1, 31, '', $ref, $key) === '', 'Preserve existing Windows credential on a silent check-in');
foreach ([[12, 31, $key], [1, 32, $key], [1, 31, bin2hex(random_bytes(32))]] as [$t, $id, $k]) {
    $failed = false;
    try { mp_rd_read($pdo, $t, $id, $ref, $k); } catch (RuntimeException) { $failed = true; }
    frt_check($failed, 'No cross-scope or wrong-key retrieval');
}
$pdo->rollBack();
echo "PASS fleet storage, access, update stops and Windows credential preservation\n";
