<?php
declare(strict_types=1);
require_once __DIR__ . '/frontera_tunnel.php';

// These functions share the existing tenant/agent update lock. A stop belongs
// to exactly one installer. Already downloaded bytes cannot be recalled.
function mp_fleet_freeze(PDO $pdo, int $tenant, string $hash, int $agent, string $reason): void
{
    $q = $pdo->prepare('INSERT INTO frontera_offer_stops (tenant_id,installer_sha256,agent_id,reason,stopped_at)
        VALUES (?,UNHEX(?),?,?,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE stopped_at=stopped_at');
    $q->execute([$tenant, $hash, $agent, $reason]);
    if ($q->rowCount() === 1) mp_audit_write($pdo, $tenant, null, $agent, 'frontera_offers_stopped',
        "installer=$hash reason=$reason", null, true);
}

function mp_fleet_report(PDO $pdo, array $row, array $release, array $fleet, mixed $report): void
{
    $d = mp_frontera_device_identity($row);
    if (!$d) return;
    $hash = $release['installer_sha256'];
    $key = [$d['tenant_id'], $hash, $d['agent_id'], $d['generation']];
    $where = 'tenant_id=? AND installer_sha256=UNHEX(?) AND agent_id=? AND enrollment_generation=?';
    $q = $pdo->prepare("SELECT installed_at,reported_at,last_heartbeat FROM frontera_offers WHERE $where FOR UPDATE");
    $q->execute($key);
    $offer = $q->fetch(PDO::FETCH_ASSOC);
    if (!$offer) return;
    $failure = null;
    if (is_array($report) && ($report['installer_sha256'] ?? null) === $hash && ($report['state'] ?? null) === 'failed') {
        $failure = 'update_failed';
    } elseif ($offer['reported_at'] === null) {
        if (time() - strtotime($offer['last_heartbeat'] . ' UTC') > max(30, (int)($row['heartbeat_secs'] ?: 60)) * 2.5) {
            $failure = 'missed_heartbeat';
        } elseif ($row['agent_version'] === $release['agent_version']) {
            if (mp_fleet_release($fleet, $row) !== $release) $failure = 'component_mismatch';
            else {
                // A second independent heartbeat confirms the replacement service survived.
                $column = $offer['installed_at'] === null ? 'installed_at' : 'reported_at';
                $pdo->prepare("UPDATE frontera_offers SET $column=UTC_TIMESTAMP() WHERE $where")->execute($key);
            }
        }
        $pdo->prepare("UPDATE frontera_offers SET last_heartbeat=UTC_TIMESTAMP() WHERE $where")->execute($key);
    }
    if ($failure !== null) mp_fleet_freeze($pdo, $d['tenant_id'], $hash, $d['agent_id'], $failure);
}

function mp_fleet_offer(PDO $pdo, array $row, array $release): bool
{
    $d = mp_frontera_device_identity($row);
    if (!$d || !$pdo->inTransaction()) return false;
    $tenant = $d['tenant_id'];
    $hash = $release['installer_sha256'];
    $q = $pdo->prepare('SELECT 1 FROM frontera_offer_stops WHERE tenant_id=? AND installer_sha256=UNHEX(?)');
    $q->execute([$tenant, $hash]);
    if ($q->fetchColumn()) return false;
    // last_seen_at may also be refreshed by realtime. Only actual heartbeat
    // receipts count here. Scope to the original enrollment, never its replacement.
    $q = $pdo->prepare("SELECT o.agent_id, a.auth_token_hash,a.id,a.tenant_id,a.client_id,o.enrollment_generation,
        TIMESTAMPDIFF(SECOND,o.last_heartbeat,UTC_TIMESTAMP()) > GREATEST(30,COALESCE(NULLIF(a.heartbeat_secs,0),60))*2.5 AS missing
        FROM frontera_offers o JOIN agents a ON a.id=o.agent_id AND a.tenant_id=o.tenant_id AND a.is_archived=0
        WHERE o.tenant_id=? AND o.installer_sha256=UNHEX(?) AND o.reported_at IS NULL
          AND (TIMESTAMPDIFF(SECOND,o.last_heartbeat,UTC_TIMESTAMP()) > GREATEST(30,COALESCE(NULLIF(a.heartbeat_secs,0),60))*2.5
               OR EXISTS (SELECT 1 FROM agent_metric_samples m WHERE m.agent_id=o.agent_id
               AND m.metric_key='agent_update_stalled' AND m.sampled_at>=o.offered_at AND m.value>=1))");
    $q->execute([$tenant, $hash]);
    foreach ($q as $o) {
        if (mp_frontera_device_identity($o)['generation'] !== (int)$o['enrollment_generation']) continue;
        mp_fleet_freeze($pdo, $tenant, $hash, (int)$o['agent_id'], $o['missing'] ? 'missed_heartbeat' : 'update_stalled');
        return false;
    }
    $pdo->prepare('INSERT INTO frontera_offers (tenant_id,installer_sha256,agent_id,enrollment_generation,offered_at,last_heartbeat)
        VALUES (?,UNHEX(?),?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE
        offered_at=IF(enrollment_generation=?,offered_at,UTC_TIMESTAMP()),
        last_heartbeat=IF(enrollment_generation=?,last_heartbeat,UTC_TIMESTAMP()),
        installed_at=IF(enrollment_generation=?,installed_at,NULL),reported_at=IF(enrollment_generation=?,reported_at,NULL),
        enrollment_generation=?')->execute([$tenant, $hash, $d['agent_id'], ...array_fill(0, 6, $d['generation'])]);
    return true;
}
