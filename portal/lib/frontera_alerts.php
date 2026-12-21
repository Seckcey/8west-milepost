<?php
declare(strict_types=1);

require_once __DIR__ . '/alerts.php';
require_once __DIR__ . '/remote_readiness.php';
require_once __DIR__ . '/frontera_tunnel.php';

// Missing evidence is never an update failure vote. A silent PC cannot prove
// either route recovered. Only a fresh heartbeat can close its access incident.
function mp_fleet_alerts_sweep(PDO $pdo, string $now): array
{
    $totals = ['opened' => 0, 'resolved' => 0];
    $tenant = tenant_require();
    $config = mp_frontera_tunnel_config();
    $revision = mp_frontera_tunnel_config_revision();
    $at = strtotime($now . ' UTC');
    if (!alerts_enabled() || !isset($config['fleet']) || $tenant !== $config['tenant_id']
        || $revision === null || $at === false || $at < $config['fleet']['valid_from']) return $totals;

    // Match the existing offline sweep's lifecycle fence, in bounded batches.
    $cursor = 0;
    do {
        $count = mp_active_tenant_write($pdo, $tenant, static function (PDO $tx) use (
            $tenant, $config, $revision, $at, $now, &$cursor, &$totals
        ): int {
            $q = tenant_prepare($tx, "SELECT a.id,a.tenant_id,a.client_id,a.os_name,a.agent_uid,a.agent_version,
                a.auth_token_hash,a.enrolled_at,a.heartbeat_secs,a.last_seen_at,a.update_held,a.isolated,
                a.capabilities_json,a.rustdesk_id,a.rustdesk_status_json,(TRIM(a.rustdesk_pass)<>'') rustdesk_credential_present,
                h.available,h.generation,h.polled_at
                FROM agents a LEFT JOIN frontera_health h ON h.tenant_id=a.tenant_id AND h.agent_id=a.id
                WHERE a.tenant_id=? AND a.is_archived=0 AND a.id>? ORDER BY a.id LIMIT 100");
            $q->execute([$tenant, $cursor]);
            $rows = $q->fetchAll(PDO::FETCH_ASSOC);
            if (!$rows) return 0;
            $range = [$tenant, $cursor, (int)end($rows)['id']];
            $cursor = $range[2];
            $q = $tx->prepare("SELECT s.agent_id,s.rule_key,s.id FROM alerts s JOIN agents a ON a.id=s.agent_id
                WHERE a.tenant_id=? AND a.id>? AND a.id<=? AND s.status IN ('open','acked')
                AND s.rule_key IN ('remote_access_lost','update_silent')");
            $q->execute($range);
            $open = [];
            foreach ($q as $s) $open[$s['agent_id']][$s['rule_key']] = (int)$s['id'];
            $q = tenant_prepare($tx, 'SELECT agent_id,enrollment_generation,offered_at,last_heartbeat,reported_at
                FROM frontera_offers WHERE tenant_id=? AND agent_id>? AND agent_id<=?
                AND (reported_at IS NULL OR reported_at>=UTC_TIMESTAMP()-INTERVAL 30 MINUTE)');
            $q->execute($range);
            $offers = [];
            foreach ($q as $offer) $offers[$offer['agent_id']][$offer['enrollment_generation']][] = $offer;

            foreach ($rows as $row) {
                $id = (int)$row['id'];
                if (!mp_frontera_enrolled_windows($row) || !($device = mp_frontera_device_identity($row))) continue;
                $online = mp_remote_agent_online($row, $at);
                $ttl = mp_remote_heartbeat_ttl($row);
                $silent = false;
                foreach ($offers[$id][$device['generation']] ?? [] as $offer) {
                    // End the special watch after the initial observation window.
                    $last = strtotime(max($offer['offered_at'], $offer['last_heartbeat']) . ' UTC');
                    $seen = strtotime($row['last_seen_at'] . ' UTC');
                    if (!$online && !$row['update_held'] && $at - $last > $ttl
                        && $seen <= $last + $ttl + 1800) $silent = true;
                }
                $conditions = ['update_silent' => $online ? false : ($silent ? true : null)];
                if ($online) {
                    $ready = mp_remote_access_decision($row, null, true, $at)['launch_allowed'];
                    if (!$ready && !$row['isolated'] && $row['available'] && $at - strtotime($row['polled_at'] . ' UTC') <= 150) {
                        $target = mp_fleet_target($config, $device['client_id'], $id, null);
                        $snapshot = mp_fleet_snapshot($tx, $target, $revision, $row, false);
                        $ready = ($snapshot['staff']['generation'] ?? null) === (int)$row['generation'];
                    }
                    if ($ready || $at - strtotime($row['enrolled_at'] . ' UTC') > $ttl) {
                        $conditions['remote_access_lost'] = !$ready;
                    }
                }
                foreach ($conditions as $key => $alarm) {
                    $active = $open[$id][$key] ?? null;
                    if ($alarm === null || $alarm === (bool)$active || maintenance_active_for_agent($id, $at)) continue;
                    if ($alarm) {
                        if (function_exists('alert_ignore_blocks_open') && alert_ignore_blocks_open($tx, $id, $key, $key)) continue;
                        $message = $key === 'update_silent' ? 'No heartbeat after a Windows Agent update offer'
                            : 'Neither Frontera nor RustDesk reports ready on this online PC';
                        $active = alert_insert($tx, $id, $key, $key, '', 'critical', 'gt', 0, 1, $message, $now);
                        $totals['opened']++;
                    } else {
                        alert_resolve($tx, $active, null, $now);
                        $totals['resolved']++;
                    }
                    alert_enqueue($tx, $active, $alarm ? 'open' : 'resolve', [], alert_dependency_reason($tx, $id));
                    svc_notify_alert_event($tx, $active, $alarm ? 'opened' : 'resolved');
                }
            }
            return count($rows);
        });
    } while ($count === 100);
    return $totals;
}
