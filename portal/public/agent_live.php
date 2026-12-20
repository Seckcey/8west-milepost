<?php
/** JSON: live presence + metrics for a single agent (session-authed, polled by app.js).
 *
 * Three-way source resolution, mirroring the agent.php Live card:
 *   realtime  — agent is connected to the RT backend right now (cpu/mem/disk/uptime from presence)
 *   snapshot  — fall back to the durable agent_metrics_latest row (last reported sample)
 *   none      — no snapshot yet; online via the last_seen heuristic, metrics null
 *
 * Degrades cleanly: with rt disabled and an empty agent_metrics_latest this still returns
 * ok:true with null metrics and makes ZERO backend calls (rt_enabled() gates every rt_* call).
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/realtime.php';
require_once __DIR__ . '/../lib/inventory.php';
require_once __DIR__ . '/../lib/capabilities.php';
require_once __DIR__ . '/../lib/agent_volumes.php';
enforce_https();
if (!current_user()) json_err('Unauthorized', 401);

$id = (int)($_GET['id'] ?? 0);

// Agent row (only non-archived; 404 otherwise — don't leak existence of archived/missing).
// Ownership, not existence — through the seam via `clients`, so T-2 scopes it unedited.
$st = tenant_prepare(db(), 'SELECT a.id, a.os_name, a.last_seen_at, a.heartbeat_secs, a.last_user FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ? WHERE a.id=? AND a.is_archived=0');
$st->execute([tenant_require(), $id]);
$a = $st->fetch();
if (!$a) json_err('Not found', 404);

// Durable snapshot (DECIMAL/BIGINT come back as STRINGS — cast below).
$ms = db()->prepare('SELECT cpu, mem, disk_c, uptime_secs, logged_user, sampled_at FROM agent_metrics_latest WHERE agent_id=?');
$ms->execute([$id]);
$snap = $ms->fetch();
[$volumes, $overflow] = mp_agent_volume_readings(db(), $id, mp_agent_platform($a));

// Live presence (self-guards; returns null when rt disabled / backend down / timeout).
$tab = (string)($_GET['viewer'] ?? '');
$viewer = preg_match('/^[a-f0-9]{32}$/D', $tab) === 1
    ? hash('sha256', session_id() . ':' . $id . ':' . $tab) : null;
$watch = ($_GET['watch'] ?? '') === '1';
// Release the PHP session lock before network I/O so this view never blocks another tab.
session_write_close();
$live = rt_enabled() ? rt_presence_one($id, tenant_effective(), $viewer, $watch) : null;
$stream = null;
if (($_GET['stream'] ?? '') === '1' && $watch && !empty($live['online']) && rt_metrics_ws_url() !== '') {
    $ticket = rt_call('POST', '/internal/viewer-open', ['agent_id'=>$id, 'tenant_id'=>tenant_require()]);
    if (!empty($ticket['ok']) && is_string($ticket['ticket'] ?? null))
        $stream = ['url'=>rt_metrics_ws_url(), 'ticket'=>$ticket['ticket']];
}
header('Cache-Control: no-store');

if ($live && !empty($live['online'])) {
    $source     = 'realtime';
    $online     = true;
    $cpu        = isset($live['cpu'])    ? (float)$live['cpu']    : null;
    $mem        = isset($live['mem'])    ? (float)$live['mem']    : null;
    $diskC      = isset($live['disk_c']) ? (float)$live['disk_c'] : null;
    $uptime     = isset($live['uptime_secs']) ? (int)$live['uptime_secs'] : null;
    $loggedUser = ($a['last_user'] !== '') ? $a['last_user'] : null;
} elseif ($snap) {
    $source     = 'snapshot';
    $online     = $live !== null ? !empty($live['online']) : agent_is_online($a);
    $cpu        = $snap['cpu']    !== null ? (float)$snap['cpu']    : null;
    $mem        = $snap['mem']    !== null ? (float)$snap['mem']    : null;
    $diskC      = $snap['disk_c'] !== null ? (float)$snap['disk_c'] : null;
    $uptime     = $snap['uptime_secs'] !== null ? (int)$snap['uptime_secs'] : null;
    $loggedUser = ($snap['logged_user'] !== '') ? $snap['logged_user'] : null;
} else {
    $source     = 'none';
    $online     = $live !== null ? !empty($live['online']) : agent_is_online($a);
    $cpu        = null;
    $mem        = null;
    $diskC      = null;
    $uptime     = null;
    $loggedUser = ($a['last_user'] !== '') ? $a['last_user'] : null;
}

$lastSeen = time_ago($a['last_seen_at']);

$receivedAt = $source === 'realtime' ? ($live['received_at'] ?? $live['last_metrics_ts'] ?? null)
    : (($snap && !empty($snap['sampled_at'])) ? strtotime($snap['sampled_at'] . ' UTC') : null);
$sampledAt = $source === 'realtime' ? ($live['sampled_at'] ?? null) : null;
$age = is_numeric($receivedAt) ? max(0, time() - (int)$receivedAt) : null;
if ($age !== null && $source === 'realtime') $age += max(0, (int)($live['sample_duration_ms'] ?? 0)) / 1000;
$interval = $source === 'realtime' ? max(2, (int)($live['metrics_interval'] ?? 60)) : null;
$stale = $age === null || $age > ($source === 'realtime' ? max(10, ($interval ?? 60) * 2.5) : max(60, (int)$a['heartbeat_secs']) * 2.5);
$rates = ['disk_read_bps'=>null,'disk_write_bps'=>null,'net_up_kbps'=>null,'net_down_kbps'=>null];
foreach (($source === 'realtime' ? ($live['series'] ?? []) : []) as $reading) {
    if (is_array($reading) && array_key_exists($reading['k'] ?? '', $rates)
        && ($reading['i'] ?? '') === '' && is_numeric($reading['v'] ?? null)) {
        $v = (float)$reading['v'];
        if (is_finite($v) && $v >= 0) $rates[$reading['k']] = $v;
    }
}

json_out([
    'ok'              => true,
    'id'              => $id,
    'online'          => $online,
    'source'          => $source,
    'cpu'             => $cpu,
    'mem'             => $mem,
    'disk_c'          => $diskC,
    'volumes'         => $volumes,
    'volumes_more'    => $overflow['more'],
    'uptime_secs'     => $uptime,
    'logged_user'     => $loggedUser,
    'last_seen'       => $lastSeen,
    'sampled_age_secs'=> $age,
    'sampled_at'      => $sampledAt,
    'received_at'     => $receivedAt,
    'server_time'     => time(),
    'metrics_interval'=> $interval,
    'stale'           => $stale,
    'rates'           => $rates,
    'stream'          => $stream,
    'companion_inventory' => $source === 'realtime' ? mp_companion_inventory_normalize($live['companion_inventory'] ?? null) : null,
]);
