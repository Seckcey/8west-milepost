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

// Silence is never a vote. Require two consecutive bad *received* heartbeats,
// and three current, distinct enrollments still reporting them for this digest.
const MP_FLEET_STOP_PCS = 3;

function mp_fleet_report(PDO $pdo, array $row, array $release, array $fleet, mixed $report): void
{
    $d = mp_frontera_device_identity($row);
    if (!$d || !$pdo->inTransaction()) return;
    $tenant = $d['tenant_id'];
    $agent = $d['agent_id'];
    $hash = $release['installer_sha256'];
    $key = [$tenant, $hash, $agent, $d['generation']];
    $where = 'tenant_id=? AND installer_sha256=UNHEX(?) AND agent_id=? AND enrollment_generation=?';
    $q = $pdo->prepare("SELECT installed_at,reported_at,suspect_count,
        TIMESTAMPDIFF(SECOND,last_heartbeat,UTC_TIMESTAMP()) AS gap_seconds,
        TIMESTAMPDIFF(SECOND,observed_since,UTC_TIMESTAMP()) AS observed_seconds
        FROM frontera_offers WHERE $where LIMIT 1 FOR UPDATE");
    $q->execute($key);
    $offer = $q->fetch(PDO::FETCH_ASSOC);
    if (!$offer) return;
    if (is_array($report) && ($report['installer_sha256'] ?? null) === $hash && ($report['state'] ?? null) === 'failed') {
        mp_fleet_freeze($pdo, $tenant, $hash, $agent, 'update_failed');
        return;
    }
    if ($offer['reported_at'] !== null) return;

    $grace = max(30, (int)($row['heartbeat_secs'] ?: 60)) * 2.5;
    $resumed = $offer['gap_seconds'] > $grace;
    $matches = mp_fleet_release($fleet, $row) === $release;
    $complete = $matches && !$resumed && $offer['installed_at'] !== null;
    // Give a still-running old build time to update. A returning PC starts over.
    $bad = !$resumed && !$matches && ($row['agent_version'] === $release['agent_version']
        || $offer['observed_seconds'] > $grace);
    $votes = $bad ? min(2, (int)$offer['suspect_count'] + 1) : 0;
    $pdo->prepare("UPDATE frontera_offers SET last_heartbeat=UTC_TIMESTAMP(),
        observed_since=IF(?,UTC_TIMESTAMP(),observed_since),suspect_count=?,
        installed_at=IF(?,UTC_TIMESTAMP(),NULL),reported_at=IF(?,UTC_TIMESTAMP(),NULL) WHERE $where")
        ->execute([(int)$resumed, $votes, (int)$matches, (int)$complete, ...$key]);
    if ($votes < 2) return;

    // The PK gives one row per PC. Recompute the enrollment generation (see
    // mp_frontera_device_identity) before LIMIT so transfers and reimages cannot vote.
    $offset = MP_FLEET_STOP_PCS - 1;
    $q = $pdo->prepare("SELECT 1 FROM frontera_offers o
        JOIN agents a ON a.id=o.agent_id AND a.tenant_id=o.tenant_id AND a.is_archived=0
        WHERE o.tenant_id=? AND o.installer_sha256=UNHEX(?) AND o.suspect_count=2
          AND TIMESTAMPDIFF(SECOND,LEAST(o.last_heartbeat,a.last_seen_at),UTC_TIMESTAMP())
              BETWEEN 0 AND GREATEST(30,COALESCE(NULLIF(a.heartbeat_secs,0),60))*2.5
          AND o.enrollment_generation=1+CAST(CONV(LEFT(SHA2(CONCAT_WS(CHAR(10),
              'milepost-frontera-generation-v1',a.tenant_id,a.client_id,a.id,a.auth_token_hash),256),15),16,10) AS UNSIGNED)
        LIMIT 1 OFFSET $offset");
    $q->execute([$tenant, $hash]);
    if ($q->fetchColumn()) mp_fleet_freeze($pdo, $tenant, $hash, $agent, 'multiple_bad_reports');
}

function mp_fleet_offer(PDO $pdo, array $row, array $release): bool
{
    $d = mp_frontera_device_identity($row);
    if (!$d || !$pdo->inTransaction()) return false;
    $tenant = $d['tenant_id'];
    $hash = $release['installer_sha256'];
    $q = $pdo->prepare('SELECT 1 FROM frontera_offer_stops WHERE tenant_id=? AND installer_sha256=UNHEX(?) LIMIT 1');
    $q->execute([$tenant, $hash]);
    if ($q->fetchColumn()) return false;
    $pdo->prepare('INSERT INTO frontera_offers
        (tenant_id,installer_sha256,agent_id,enrollment_generation,offered_at,last_heartbeat,observed_since)
        VALUES (?,UNHEX(?),?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE
        offered_at=IF(enrollment_generation=?,offered_at,UTC_TIMESTAMP()),
        last_heartbeat=IF(enrollment_generation=?,last_heartbeat,UTC_TIMESTAMP()),
        observed_since=IF(enrollment_generation=?,observed_since,UTC_TIMESTAMP()),
        suspect_count=IF(enrollment_generation=?,suspect_count,0),
        installed_at=IF(enrollment_generation=?,installed_at,NULL),reported_at=IF(enrollment_generation=?,reported_at,NULL),
        enrollment_generation=?')->execute([$tenant, $hash, $d['agent_id'], ...array_fill(0, 8, $d['generation'])]);
    return true;
}

// Protected operator CLI only. Serialize with heartbeat/download and roll back
// the clear and counter reset together if the normal audit write fails.
function mp_fleet_clear_stop(PDO $pdo, int $tenant, string $hash, string $operator, string $reference): bool
{
    if ($tenant !== tenant_require() || !mp_frontera_tunnel_sha256_hex($hash)
        || !preg_match('/\A[A-Za-z0-9_.@-]{1,96}\z/', $operator)
        || !preg_match('/\A[A-Za-z0-9_.-]{1,96}\z/', $reference)) throw new InvalidArgumentException('Invalid stop.');
    return mp_active_tenant_write($pdo, $tenant, static function (PDO $p) use ($tenant, $hash, $operator, $reference): bool {
        $where = 'tenant_id=? AND installer_sha256=UNHEX(?)';
        $q = $p->prepare("DELETE FROM frontera_offer_stops WHERE $where");
        $q->execute([$tenant, $hash]);
        if ($q->rowCount() !== 1) return false;
        $p->prepare("UPDATE frontera_offers SET suspect_count=0,observed_since=UTC_TIMESTAMP(),installed_at=NULL
            WHERE $where AND reported_at IS NULL")->execute([$tenant, $hash]);
        mp_audit_write($p, $tenant, null, null, 'frontera_offers_resumed',
            "installer=$hash operator=$operator reference=$reference", null, true);
        return true;
    });
}
