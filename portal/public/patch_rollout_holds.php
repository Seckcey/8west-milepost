<?php
/** Staff disclosure for one rollout. Read plan status, targets and their observations in one snapshot. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/tenancy.php';
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/patch_hold.php';

enforce_https();
header('Cache-Control: private, no-store');
if (!current_user()) json_err('Unauthorized', 401);
$tenantId = tenant_require();
$id = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]]);
$pdo = db();
$pdo->beginTransaction();
try {
    $rollout = $id ? patch_rollout_get($id) : null;
    if ($rollout === null) {
        $pdo->rollBack();
        json_err('Not found', 404);
    }
    $reply = patch_rollout_hold_details($pdo, $tenantId, $rollout, time());
    $pdo->commit();
} catch (Throwable $error) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $error;
}
json_out($reply);

function patch_rollout_hold_details(PDO $pdo, int $tenantId, array $rollout, int $now): array
{
    $id = (int)$rollout['id'];
    $status = (string)$rollout['status'];
    $current = (string)$rollout['current_ring'];
    $override = in_array($status, ['paused','halted'], true);
    $latest = patch_rollout_hold_latest($pdo, $id);
    $targets = tenant_query($pdo, 'SELECT t.id, t.agent_id, t.ring, t.state, t.reboot_job_id,
            j.status AS restart_status, j.created_at AS restart_created FROM patch_rollout_targets t
        JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
        LEFT JOIN jobs j ON j.id=t.reboot_job_id AND j.agent_id=a.id AND j.job_type=?
        WHERE r.tenant_id=? AND r.id=? ORDER BY t.id', ['restart', $tenantId, $id])->fetchAll(PDO::FETCH_ASSOC);
    $candidates = [];
    foreach ($targets as $target) {
        $agentId = (int)$target['agent_id'];
        $event = $latest[$agentId] ?? null;
        if ($target['state'] === 'installed' && (int)$target['reboot_job_id'] === 0
            && ($event['target'] ?? null) === (int)$target['id'] && $event['state'] === 'resumed'
            && in_array($event['result'], ['restart queued','restart sent'], true)) {
            $candidates[] = ['target_id'=>(int)$target['id'], 'agent_id'=>$agentId, 'since'=>$event['observed_at']];
        }
    }
    $expiries = patch_rollout_restart_expiries($pdo, $id, $candidates);
    $enrolled = [];
    $rows = [];
    $history = [];
    $total = 0;
    $rollout['ring_target_count'] = 0;
    foreach ($targets as $target) {
        $agentId = (int)$target['agent_id'];
        $enrolled[$agentId] = true;
        if ($target['ring'] === $current) ++$rollout['ring_target_count'];
        $event = $latest[$agentId] ?? null;
        if (($event['target'] ?? null) !== (int)$target['id']) $event = null;
        $state = $target['state'];
        // The live job also covers older audit rows and restarts queued without a prior hold.
        if ($state === 'installed' && $target['restart_status'] === 'queued') {
            $event = patch_hold_make('restart_queued') + ['state'=>'held', 'since'=>$target['restart_created']];
        } elseif (($event['result'] ?? null) === 'restart queued' && in_array($target['restart_status'], ['running','done','error'], true)) {
            $event['result'] = 'restart sent';
        }
        $resumed = ($event['state'] ?? null) === 'resumed';
        $outcome = patch_hold_restart_outcome($event, $state, (int)$target['reboot_job_id'] > 0, $expiries[$agentId] ?? null);
        if ($outcome !== null) $event['result'] = $outcome['result'];
        $waitingForRestart = $status === 'running' && ($outcome['waiting'] ?? false);
        $waiting = ($override && in_array($state, ['pending','installing','installed'], true))
            || (!$resumed && in_array($state, ['pending','installed'], true)) || $waitingForRestart;
        if (!$waiting && !$resumed) continue;
        ++$total;
        $row = ['stage'=>$target['ring'], 'state'=>$state, 'event'=>$event, 'restart_hold'=>$waitingForRestart ? $outcome['hold'] : null];
        if ($waiting) {
            if (count($rows) < 200) $rows[$agentId] = $row;
        } else {
            $history[$agentId] = $row;
        }
    }

    $pause = null;
    if ($status === 'paused') {
        $pause = tenant_query($pdo, "SELECT l.created_at, COALESCE(NULLIF(u.full_name,''),u.username) AS name
            FROM audit_log l LEFT JOIN users u ON u.id=l.user_id AND u.tenant_id=?
            WHERE l.tenant_id=? AND l.action=? AND l.detail=? ORDER BY l.id DESC LIMIT 1",
            [$tenantId, $tenantId, 'patch_rollout_status', "rollout#$id running -> paused"])->fetch(PDO::FETCH_ASSOC) ?: null;
    }
    $health = $status === 'running' ? patch_rollout_health_view($pdo, $rollout, $now) : [];
    $plan = $status === 'halted' ? patch_hold_make('plan_stopped') : patch_hold_plan_reason($rollout, $health, $pause, $now);
    if (in_array($status, ['running','paused'], true)) {
        $rings = json_decode((string)$rollout['ring_order'], true);
        if (!is_array($rings)) $rings = [];
        $at = array_search($current, $rings, true);
        // Promotion and enrollment happen on separate ticks. Include the new current stage in that interval.
        $first = $at === false ? 0 : $at + ($rollout['ring_target_count'] > 0 ? 1 : 0);
        for ($i = $first; $i < count($rings); ++$i) {
            foreach (patch_ring_agents($rollout, $rings[$i]) as $agentId) {
                if (isset($enrolled[$agentId])) continue;
                $enrolled[$agentId] = true;
                ++$total;
                if (count($rows) < 200) $rows[$agentId] = ['stage'=>$rings[$i], 'state'=>'not_started',
                    'after'=>$i === $at ? '' : ($rings[$i - 1] ?? ''), 'event'=>null];
            }
        }
    }
    uasort($history, static fn(array $a, array $b): int =>
        strcmp($b['event']['observed_at'], $a['event']['observed_at']) ?: ($a['event']['target'] <=> $b['event']['target']));
    $rows += array_slice($history, 0, 200 - count($rows), true);

    $describe = static fn(array $h, array $ctx): array =>
        ['code'=>$h['reason']] + patch_hold_text($h, $ctx) + ['until'=>$h['until']];
    $computers = [];
    if ($rows) {
        // Only fetch display data for the rows that will actually be returned. The IN list contains placeholders only.
        $agents = $pdo->prepare('SELECT a.id, a.client_id, a.site_id, a.group_id, a.display_name, a.hostname,
            t.kb_list, t.app_list, COALESCE(w.finished_at,w.picked_at) AS wu_done, COALESCE(j.finished_at,j.picked_at) AS app_done
            FROM agents a LEFT JOIN patch_rollout_targets t ON t.agent_id=a.id AND t.rollout_id=?
            LEFT JOIN jobs w ON w.id=t.install_job_id AND w.agent_id=a.id
            LEFT JOIN jobs j ON j.id=t.winget_job_id AND j.agent_id=a.id
            WHERE a.tenant_id=? AND a.id IN (' . implode(',', array_fill(0, count($rows), '?')) . ')');
        $agents->execute([$id, $tenantId, ...array_keys($rows)]);
        $byId = array_column($agents->fetchAll(PDO::FETCH_ASSOC), null, 'id');
        $windows = null;
        $blocks = null;
        foreach ($rows as $agentId=>$row) {
            $agent = $byId[$agentId] ?? [];
            $ctx = $rollout;
            $event = $row['event'];
            $hold = $row['restart_hold'] ?? null;
            if (($hold['reason'] ?? $event['reason'] ?? null) === 'kb_blocked') {
                $blocks ??= patch_tenant_stop($pdo)['blocked_kbs'];
                $numbers = patch_kb_sanitize($agent['kb_list'] ?? '', PHP_INT_MAX);
                if ($blocks && !array_intersect($blocks, $numbers)) {
                    $offers = json_decode(patch_status((int)$agentId)['pending_json'] ?? '[]', true);
                    if (is_array($offers)) $numbers = patch_kb_sanitize(array_column($offers, 'kb'), PHP_INT_MAX);
                }
                $ctx['blocked_kbs'] = array_values(array_intersect($blocks, $numbers));
            }
            $resumed = null;
            if ($agent && ($event['reason'] ?? null) === 'restart_grace' && $event['until'] !== null) {
                // Use the same applicable tracks and UTC completion times as the restart decision.
                $done = max(patch_kb_sanitize((string)$agent['kb_list']) ? ($agent['wu_done'] ?? '') : '',
                    winget_id_sanitize((string)$agent['app_list']) ? ($agent['app_done'] ?? '') : '');
                if (patch_hold_timestamp($done)) {
                    $seconds = strtotime($event['until'].' UTC') - strtotime($done.' UTC');
                    if ($seconds >= 0 && $seconds % 60 === 0) $ctx['grace_min'] = intdiv($seconds, 60);
                }
            }
            if (($event['state'] ?? null) === 'resumed') {
                $resumed = ['at'=>$event['observed_at'], 'reason'=>patch_hold_text($event, $ctx)['reason'], 'result'=>$event['result']];
            }
            if ($override && !in_array($row['state'], ['verified','failed'], true)) {
                $hold = $plan;
            } elseif ($row['state'] === 'not_started') {
                $ctx['current_ring'] = $row['after'];
                $hold = $row['after'] === $current && $plan ? $plan : patch_hold_make('stage_waiting');
            } elseif ($status === 'running' && ($event['state'] ?? null) === 'held') {
                $hold = $event;
            }
            if ($agent && in_array($hold['reason'] ?? null, ['apps_window','restart_window'], true)) {
                $windows ??= tenant_query($pdo, 'SELECT * FROM maintenance_windows WHERE tenant_id=? AND is_enabled=1',
                    [$tenantId])->fetchAll(PDO::FETCH_ASSOC);
                $ctx += patch_hold_window_context($agent, $rollout['window_id'], $windows);
            }
            $computers[] = [
                'agent_id'=>$agentId, 'name'=>($agent['display_name'] ?? '') ?: (($agent['hostname'] ?? '') ?: "Computer #$agentId"),
                'stage'=>$row['stage'], 'state'=>$row['state'],
                'hold'=>$hold === null ? null : $describe($hold, $ctx) + ['since'=>$hold['since'] ?? null],
                'resumed'=>$resumed,
            ];
        }
    }
    return ['ok'=>true, 'rollout'=>['id'=>$id, 'status'=>$status, 'current_ring'=>$current],
        'plan_hold'=>$plan === null ? null : $describe($plan, $rollout), 'computers'=>$computers, 'more'=>$total - count($computers)];
}

/** A selected window is exclusive. Otherwise the same scope chain as the restart reader applies. */
function patch_hold_window_context(array $agent, mixed $windowId, array $windows): array
{
    $scopes = policy_scope_chain($agent);
    foreach ($windows as $window) {
        if (!in_array($window['purpose'] ?? 'quiet_hours', ['quiet_hours','restarts_only'], true)) continue;
        if ($windowId !== null) {
            if ((int)$window['id'] === (int)$windowId) return ['has_window'=>true, 'window_name'=>$window['name']];
        } elseif (in_array([$window['scope_type'], $window['scope_id'] === null ? null : (int)$window['scope_id']], $scopes, true)) {
            return ['has_window'=>true];
        }
    }
    return ['has_window'=>false];
}
