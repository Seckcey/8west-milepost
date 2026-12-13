<?php
/** JSON: patch rollouts (+ progress) + patch policy rules + scopes/windows (session-authed). */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/patch_planner.php';
require_once __DIR__ . '/../lib/patch_restart_gate.php';
require_once __DIR__ . '/../lib/repair_execution.php';
require_once __DIR__ . '/../lib/alerts.php';   // mw_is_active_now() for the per-rollout window flags
enforce_https();
if (!current_user()) json_err('Unauthorized', 401);

$pdo = db();
// T-7: each read is inline, seam-routed where it touches a scoped table, and tenant-bounded — the
// old $all closure took its SQL as a variable (invisible to every static guard, the pre-flight
// finding #5 hole) and read the scoped `clients` and `maintenance_windows` tables unscoped.
$clients = []; $sites = []; $groups = []; $agents = []; $windows = []; $enabledWindows = null;
try {
    $scTid = tenant_require();
    $clients = tenant_query($pdo, 'SELECT id, name FROM clients WHERE tenant_id = ? ORDER BY name', [$scTid])->fetchAll();
    $sSt = tenant_prepare($pdo, 'SELECT s.id, s.name, s.client_id FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? ORDER BY s.name');
    $sSt->execute([$scTid]);
    $sites = $sSt->fetchAll();
    $gSt = tenant_prepare($pdo, 'SELECT g.id, g.name, g.client_id, g.site_id FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? ORDER BY g.name');
    $gSt->execute([$scTid]);
    $groups = $gSt->fetchAll();
    $aSt = $pdo->prepare("SELECT id, client_id, site_id, group_id, os_name, COALESCE(NULLIF(display_name,''), NULLIF(hostname,''), CONCAT('agent#',id)) AS name
                            FROM agents WHERE is_archived=0 AND tenant_id = ? ORDER BY name");
    $aSt->execute([$scTid]);
    $captions = patch_restart_inventory_captions($pdo);
    foreach ($aSt->fetchAll(PDO::FETCH_ASSOC) as $agent) {
        $agent['windows'] = mp_agent_platform($agent) === 'windows';
        $agent['server_ring'] = patch_is_server_os($agent);
        $agent['inventory_os'] = $captions[(int)$agent['id']] ?? null;
        $agent['restart_requires_person'] = patch_restart_requires_person($agent);
        unset($agent['os_name'], $agent['inventory_os']);
        $agents[] = $agent;
    }
    $windowRows = tenant_query($pdo, 'SELECT * FROM maintenance_windows WHERE tenant_id = ? ORDER BY name', [$scTid])->fetchAll(PDO::FETCH_ASSOC);
    $enabledWindows = [];
    foreach ($windowRows as $w) {
        $windows[] = ['id' => $w['id'], 'name' => $w['name'], 'purpose' => $w['purpose'] ?? 'quiet_hours'];
        if ((int)$w['is_enabled'] === 1) $enabledWindows[] = $w;
    }
} catch (TenantScopeMissing|TenantNotScoped $e) {
    throw $e;   // a refusal must never render as empty scope pickers on a healthy page
} catch (Throwable $e) { /* pre-migration tolerance: empty lists */ }

// Keep the existing window status fields for callers of this endpoint.
$nowTs      = strtotime(gmdate('Y-m-d H:i:s') . ' UTC');
$anyEnabled = false; $anyActive = false; $winActiveById = [];
$enabledWindowScopes = [];
foreach ($enabledWindows ?? [] as $w) {
    $enabledWindowScopes[] = ['id' => $w['id'], 'scope_type' => $w['scope_type'], 'scope_id' => $w['scope_id']];
    $anyEnabled = true;
    $act = mw_is_active_now($w, $nowTs, null, 'restart');
    $winActiveById[(int)$w['id']] = $act;
    if ($act) $anyActive = true;
}

$cmap = []; foreach ($clients as $x) $cmap[(int)$x['id']] = $x['name'];
$smap = []; foreach ($sites   as $x) $smap[(int)$x['id']] = $x['name'];
$gmap = []; foreach ($groups  as $x) $gmap[(int)$x['id']] = $x['name'];
$amap = []; foreach ($agents  as $x) $amap[(int)$x['id']] = $x['name'];
$wmap = []; foreach ($windows as $x) $wmap[(int)$x['id']] = $x['name'];
$label = static function (string $t, ?int $id) use ($cmap, $smap, $gmap, $amap): string {
    // Display words only; the stored scope_type values are unchanged.
    if ($t === 'global') return 'All computers';
    $m = ['client' => $cmap, 'site' => $smap, 'group' => $gmap, 'device' => $amap][$t] ?? [];
    return ($t === 'device' ? 'Computer' : ucfirst($t)) . ': ' . ($m[$id] ?? "#$id");
};

// Rollouts with per-state progress.
$rollouts = [];
$heldByAgent = [];
$reviewScopes = null;
foreach (patch_rollouts_list() as $ro) {
    $roId = (int)$ro['id'];
    $by = ['pending' => 0, 'installing' => 0, 'installed' => 0, 'verified' => 0, 'failed' => 0];
    try {
        $st = tenant_query($pdo, 'SELECT t.state, COUNT(*) c FROM patch_rollout_targets t
            JOIN patch_rollouts r ON r.id=t.rollout_id
            WHERE r.tenant_id=? AND r.id=? GROUP BY t.state', [tenant_require(), $roId]);
        foreach ($st as $r) $by[$r['state']] = (int)$r['c'];
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (Throwable $e) { /* pre-migration */ }
    $held = 0;
    if ($by['pending'] > 0) {
        try {
            $targets = tenant_query($pdo, "SELECT t.agent_id FROM patch_rollout_targets t
                JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
                WHERE r.tenant_id=? AND r.id=? AND t.state='pending' AND EXISTS
                (SELECT 1 FROM jobs j WHERE j.agent_id=a.id AND j.status='expired' AND j.exit_code IS NULL
                 AND j.job_type IN ('powershell','cmd'))", [tenant_require(), $roId])->fetchAll(PDO::FETCH_COLUMN);
            $ownSnapshot = $targets !== [] && !$pdo->inTransaction();
            if ($ownSnapshot) $pdo->beginTransaction();
            try {
                foreach ($targets as $target) {
                    $agentId = (int)$target;
                    $heldByAgent[$agentId] ??= repair_execution_hold_notice($pdo, $agentId) !== null;
                    if ($heldByAgent[$agentId]) ++$held;
                }
            } finally {
                if ($ownSnapshot && $pdo->inTransaction()) $pdo->rollBack();
            }
        } catch (PDOException|WestyQueueRefused|JsonException $e) {
            $held = 0;
        }
    }
    $failures = [];
    if ($by['failed'] > 0) {
        $failedTargets = tenant_query($pdo, "SELECT t.agent_id, t.ring, t.last_error FROM patch_rollout_targets t
            JOIN patch_rollouts r ON r.id=t.rollout_id
            JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
            WHERE r.tenant_id=? AND r.id=? AND t.state='failed'
            ORDER BY t.updated_at DESC, t.id DESC LIMIT 25", [tenant_require(), $roId]);
        foreach ($failedTargets as $target) {
            $id = (int)$target['agent_id'];
            $failures[] = [
                'name' => $amap[$id] ?? "Computer #$id",
                'ring' => (string)$target['ring'],
                'last_error' => (string)$target['last_error'],
            ];
        }
    }
    // Window feasibility: a specific window must exist AND be enabled to be resolvable; "any active
    // window" (window_id null) is resolvable if any enabled window exists. window_active = right now.
    $wid = $ro['window_id'] !== null ? (int)$ro['window_id'] : 0;
    if ($wid > 0) {
        $winResolvable = array_key_exists($wid, $winActiveById);   // only enabled windows are in the map
        $winActive     = $winActiveById[$wid] ?? false;
    } else {
        $winResolvable = $anyEnabled;
        $winActive     = $anyActive;
    }
    $restartWaiting = null;
    if ($ro['status'] === 'running' && $by['installed'] > 0 && $enabledWindows !== null) {
        try { $restartWaiting = patch_restart_waiting_count($pdo, $ro, $enabledWindows, $nowTs, $captions); }
        catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (PDOException $e) { /* Older schemas can still show ordinary rollout progress. */ }
    }
    $reviewClasses = false;
    if (in_array($ro['status'], ['draft', 'paused'], true)) {
        $reviewScopes ??= patch_planner_review_scopes($agents, policy_load_assignments() ?? []);
        $key = policy_scope_key((string)$ro['scope_type'], $ro['scope_id'] === null ? null : (int)$ro['scope_id']);
        $reviewClasses = isset($reviewScopes[$key]);
    }
    $rollouts[] = [
        'ai_drafted'        => isset($ro['created_by_ai_staff_id'], $ro['planned_for']),
        'review_classes'    => $reviewClasses,
        'restart_waiting'   => $restartWaiting,
        'id'                => $roId,
        'name'              => (string)$ro['name'],
        'scope_label'       => $label((string)$ro['scope_type'], $ro['scope_id'] !== null ? (int)$ro['scope_id'] : null),
        'current_ring'      => (string)$ro['current_ring'],
        'status'            => (string)$ro['status'],
        'health_gate'       => patch_rollout_health_view($pdo, $ro, $nowTs),
        'ring_order'        => json_decode((string)$ro['ring_order'], true) ?: [],
        'window'            => $ro['window_id'] !== null ? ($wmap[(int)$ro['window_id']] ?? ('#' . $ro['window_id'])) : null,
        'window_resolvable' => $winResolvable,
        'window_active'     => $winActive,
        'advance_after_min' => (int)$ro['advance_after_min'],
        'max_failure_pct'   => (float)$ro['max_failure_pct'],
        'progress'          => $by + ['held' => $held],
        'failures'          => $failures,
        'total'             => array_sum($by),
    ];
}

$schedules = [];
foreach (patch_rollout_schedules_list() as $schedule) {
    $sid = $schedule['scope_id'] !== null ? (int)$schedule['scope_id'] : null;
    $schedules[] = [
        'id'                => (int)$schedule['id'],
        'name'              => (string)$schedule['name'],
        'scope_label'       => $label((string)$schedule['scope_type'], $sid),
        'recurrence'        => (string)$schedule['recurrence'],
        'at_time'           => substr((string)$schedule['at_time'], 0, 5),
        'dow'               => $schedule['dow'] !== null ? (int)$schedule['dow'] : null,
        'dom'               => $schedule['dom'] !== null ? (int)$schedule['dom'] : null,
        'is_enabled'        => (int)$schedule['is_enabled'],
        'is_default'        => (int)$schedule['is_default'],
        'last_run_at'       => $schedule['last_run_at'],
        'window'            => $schedule['window_id'] !== null ? ($wmap[(int)$schedule['window_id']] ?? ('#' . $schedule['window_id'])) : null,
        'ring_order'        => json_decode((string)$schedule['ring_order'], true) ?: [],
        'advance_after_min' => (int)$schedule['advance_after_min'],
        'max_failure_pct'   => (float)$schedule['max_failure_pct'],
    ] + patch_schedule_preview($schedule, $nowTs, $schedule['update_time_zone'] ?? null, logUnavailable: false);
}

// Patch policy rules (policies whose doc carries a patch_settings key).
$rules = [];
try {
    foreach (tenant_query($pdo, "SELECT p.id AS pid, p.name, p.doc_json, pa.scope_type, pa.scope_id, pa.is_enabled
           FROM policies p JOIN policy_assignments pa ON pa.policy_id = p.id AND pa.tenant_id = ?
          WHERE p.tenant_id = ?
          ORDER BY FIELD(pa.scope_type,'global','client','site','group','device'), p.name",
        [tenant_require(), tenant_require()]
    ) as $p) {
        $doc = json_decode((string)$p['doc_json'], true);
        if (!is_array($doc) || !isset($doc['patch_settings']) || !is_array($doc['patch_settings'])) continue;
        $sid = $p['scope_id'] !== null ? (int)$p['scope_id'] : null;
        $rules[] = [
            'policy_id'      => (int)$p['pid'],
            'name'           => (string)$p['name'],
            'scope_type'     => (string)$p['scope_type'],
            'scope_id'       => $sid,
            'scope_label'    => $label((string)$p['scope_type'], $sid),
            'is_enabled'     => (int)$p['is_enabled'],
            'patch_settings' => $doc['patch_settings'],
        ];
    }
} catch (TenantScopeMissing|TenantNotScoped $e) { throw $e;   // a refusal must never read as "no patch policies"
} catch (Throwable $e) { $rules = []; }

$controls = null;
if (in_array(current_user()['role'] ?? '', ['admin','tech'], true)) {
    try { $controls = patch_stop_display_state($pdo, patch_stop_settings($pdo)); }
    catch (Throwable $e) { error_log('Update control status unavailable. ' . get_class($e)); }
}
json_out([
    'ok'       => true,
    'update_controls' => $controls,
    'enabled'  => patch_enabled(),
    'rollouts' => $rollouts,
    'schedules'=> $schedules,
    'rules'    => $rules,
    'defaults' => patch_default_settings(),
    'scopes'   => ['clients' => $clients, 'sites' => $sites, 'groups' => $groups, 'agents' => $agents],
    'windows'  => $windows,
    'windows_any_enabled' => $anyEnabled,
    'enabled_window_scopes' => $enabledWindows === null ? null : $enabledWindowScopes,
]);
