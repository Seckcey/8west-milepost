<?php
declare(strict_types=1);

require_once __DIR__ . '/alerts.php';
require_once __DIR__ . '/remote_readiness.php';
require_once __DIR__ . '/frontera_tunnel.php';

// Remote tools report a minute or two after a PC wakes up or restarts, and RustDesk setup tries
// once more after ten minutes. Only a PC that stays online longer without either has lost access.
const MP_REMOTE_ACCESS_WAIT_MINUTES = 15;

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
                AND s.rule_key IN ('remote_access_lost','update_silent','rustdesk_repair','frontera_receipt')");
            $q->execute($range);
            $open = [];
            foreach ($q as $s) $open[$s['agent_id']][$s['rule_key']] = (int)$s['id'];
            $q = $tx->prepare("SELECT s.agent_id,s.breach_since FROM alert_state s JOIN agents a ON a.id=s.agent_id
                WHERE a.tenant_id=? AND a.id>? AND a.id<=? AND s.rule_key='remote_access_lost'");
            $q->execute($range);
            $waits = $q->fetchAll(PDO::FETCH_KEY_PAIR);
            $q = tenant_prepare($tx, 'SELECT agent_id,enrollment_generation,offered_at,last_heartbeat,installed_at,reported_at,failed_at
                FROM frontera_offers WHERE tenant_id=? AND agent_id>? AND agent_id<=?
                ORDER BY offered_at DESC, installed_at DESC, last_heartbeat DESC');
            $q->execute($range);
            $offers = [];
            // A later recovery or replacement supersedes an unfinished offer.
            foreach ($q as $offer) $offers[$offer['agent_id']][$offer['enrollment_generation']] ??= $offer;

            foreach ($rows as $row) {
                $id = (int)$row['id'];
                if (!mp_frontera_enrolled_windows($row) || !($device = mp_frontera_device_identity($row))) continue;
                $online = mp_remote_agent_online($row, $at);
                $ttl = mp_remote_heartbeat_ttl($row);
                $silent = $overdue = false;
                $seen = strtotime($row['last_seen_at'] . ' UTC');
                $offer = $offers[$id][$device['generation']] ?? null;
                if ($offer !== null) {
                    $start = strtotime($offer['offered_at'] . ' UTC');
                    $last = max($start, strtotime($offer['last_heartbeat'] . ' UTC'), $seen);
                    if ($offer['installed_at'] === null && $offer['failed_at'] === null && $offer['reported_at'] === null) {
                        // Limit silence to the initial install window. A PC which
                        // continued checking in and slept later is not evidence.
                        if ($last - $start <= 600 && $at - $last >= 3600) $silent = true;
                        if ($online && $at - $start >= 86400) $overdue = true;
                    } elseif ($offer['installed_at'] !== null && !$online && $at - $last > $ttl
                        && ($offer['reported_at'] === null || strtotime($offer['reported_at'] . ' UTC') >= $at - 1800)
                        && $seen <= strtotime($offer['last_heartbeat'] . ' UTC') + $ttl + 1800) {
                        $silent = true;
                    }
                }
                // Sleep alone neither resolves an existing incident nor sends a new one.
                $conditions = ['update_silent' => $row['update_held'] ? false : ($online ? $overdue : ($silent ?: null))];
                $waiting = false;
                if ($online) {
                    $status = json_decode((string)$row['rustdesk_status_json'], true);
                    $conditions['rustdesk_repair'] = ($status['provision_status'] ?? '') === 'repair_required'
                        || ($status['provision_detail'] ?? '') === 'installer_unconfirmed_repair_required';
                    $conditions['frontera_receipt'] = false;
                    foreach ($config['fleet']['releases'] as $release) {
                        if (!empty($release['recovery']) || $release['agent_version'] !== $row['agent_version']) continue;
                        $marker = mp_frontera_release_marker($release['helper_version'], $release['installer_sha256']);
                        $caps = json_decode((string)$row['capabilities_json'], true);
                        $conditions['frontera_receipt'] = !is_array($caps) || !in_array($marker, $caps, true);
                        break;
                    }
                    $ready = mp_remote_access_decision($row, null, true, $at)['launch_allowed'];
                    if (!$ready && !$row['isolated'] && $row['available'] && $at - strtotime($row['polled_at'] . ' UTC') <= 150) {
                        $target = mp_fleet_target($config, $device['client_id'], $id, null);
                        $snapshot = mp_fleet_snapshot($tx, $target, $revision, $row, false);
                        $ready = ($snapshot['staff']['generation'] ?? null) === (int)$row['generation'];
                    }
                    if ($ready || isset($open[$id]['remote_access_lost'])) {
                        $conditions['remote_access_lost'] = !$ready;
                    } elseif ($at - strtotime($row['enrolled_at'] . ' UTC') > $ttl) {
                        $waiting = true;
                        $since = $waits[$id] ?? null;
                        if ($since === null) {
                            alert_state_upsert($tx, $id, 'remote_access_lost', 'critical', $now, null, null, $now);
                        } elseif ($at - strtotime($since . ' UTC') >= MP_REMOTE_ACCESS_WAIT_MINUTES * 60) {
                            $conditions['remote_access_lost'] = true;
                        }
                    }
                }
                foreach ($conditions as $key => $alarm) {
                    $active = $open[$id][$key] ?? null;
                    if ($alarm === null || $alarm === (bool)$active || maintenance_active_for_agent($id, $at)) continue;
                    if ($alarm) {
                        if (function_exists('alert_ignore_blocks_open') && alert_ignore_blocks_open($tx, $id, $key, $key)) continue;
                        $message = match ($key) {
                            'update_silent' => $overdue ? 'Windows Agent update still pending after 24 hours'
                                : 'Heartbeat stopped during a Windows Agent update',
                            'frontera_receipt' => 'No matching Frontera installation receipt. Check the signed local MSI source and helper.',
                            'rustdesk_repair' => 'RustDesk setup requires repair or is unconfirmed. Check the service and repair the installation.',
                            'remote_access_lost' => 'Neither Frontera nor RustDesk has reported ready for at least '
                                . MP_REMOTE_ACCESS_WAIT_MINUTES . ' minutes on this online PC',
                        };
                        $active = alert_insert($tx, $id, $key, $key, '', $key === 'remote_access_lost' ? 'critical' : 'warning', 'gt', 0, 1, $message, $now);
                        if ($key === 'remote_access_lost') $waiting = false;
                        $totals['opened']++;
                    } else {
                        alert_resolve($tx, $active, null, $now);
                        $totals['resolved']++;
                    }
                    alert_enqueue($tx, $active, $alarm ? 'open' : 'resolve', [], alert_dependency_reason($tx, $id));
                    svc_notify_alert_event($tx, $active, $alarm ? 'opened' : 'resolved');
                }
                // A ready tool, sleep and the opened alert each end the wait.
                if (!$waiting && array_key_exists($id, $waits)) {
                    $tx->prepare("DELETE FROM alert_state WHERE agent_id=? AND rule_key='remote_access_lost'")->execute([$id]);
                }
            }
            return count($rows);
        });
    } while ($count === 100);
    return $totals;
}
