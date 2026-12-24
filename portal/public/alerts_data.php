<?php
/**
 * JSON: alerts list + threshold rules + scope options (session-authed, polled by alerts.php).
 * Mirrors the agent_live.php convention: enforce_https, 401 if not logged in, json_out.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';    // current_user() lives here (alerts.php alone does NOT pull it in)
require_once __DIR__ . '/../lib/alerts.php';
require_once __DIR__ . '/../lib/snmp_network_alerts.php';
require_once __DIR__ . '/../lib/snmp_network_rules.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/alert_workflow.php';
require_once __DIR__ . '/../lib/operator_language.php';
enforce_https();
if (!current_user()) json_err('Unauthorized', 401);

$status = (string)($_GET['status'] ?? 'active');
if (!in_array($status, ['active', 'resolved', 'all'], true)) $status = 'active';

// ── Alerts ───────────────────────────────────────────────────────────────────────────────────
// Optional: one computer's alerts, for the "Open alerts on this computer" block on the computer page.
// A positive whole number. It narrows the same workspace-scoped list before the 300-row cap; who may call
// this endpoint does not change, and a computer in another workspace matches nothing.
$agentFilter = null;
if (isset($_GET['agent_id'])) {
    $agentFilter = filter_var($_GET['agent_id'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($agentFilter === false) json_err('agent_id must be a positive whole number', 400);
}
// Optional: one client's alerts, for the client filter on the Alerts page (audit D, D12). The page sends
// the client it shows; this endpoint never reads the remembered choice. A positive whole number, narrowing
// the same workspace-scoped lists inside their queries, before each cap and bound as a parameter (computers
// and network equipment alike), so another workspace's client matches nothing. Rules, quiet hours and every
// action are unaffected.
$clientFilter = null;
if (isset($_GET['client'])) {
    $clientFilter = filter_var($_GET['client'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
    if ($clientFilter === false) json_err('client must be a positive whole number', 400);
}
$now    = time();
$alerts = [];
foreach (alerts_list($status, 300, false, $agentFilter, $clientFilter) as $r) {
    $device = $r['display_name'] !== '' ? $r['display_name']
            : ($r['hostname'] !== '' ? $r['hostname'] : ('agent#' . $r['agent_id']));
    $opened = !empty($r['opened_at']) ? strtotime($r['opened_at'] . ' UTC') : null;
    $alerts[] = [
        'id'          => (int)$r['id'],
        'agent_id'    => (int)$r['agent_id'],
        'resource_kind' => 'agent',
        'resource_id' => (int)$r['agent_id'],
        'resource_url' => 'agent.php?id=' . (int)$r['agent_id'],
        'page_url'    => mp_operator_alert_page($r),   // what the alert found, when that has a page of its own
        'ack_action'  => 'ack',
        'can_resolve' => true,
        'device'      => $device,
        'hostname'    => (string)$r['hostname'],
        'rule_key'    => (string)$r['rule_key'],
        'metric_key'  => (string)$r['metric_key'],
        'instance'    => (string)$r['instance'],
        'severity'    => (string)$r['severity'],
        'status'      => (string)$r['status'],
        'is_ignored'  => !empty($r['is_ignored']),
        'ignore_scope' => $r['ignore_scope'] ?? null,
        'threshold'   => $r['threshold']  !== null ? (float)$r['threshold']  : null,
        'last_val'  => $r['last_val'] !== null ? (float)$r['last_val'] : null,
        'message'     => (string)$r['message'],
        'opened_at'   => (string)$r['opened_at'],
        'age_secs'    => $opened !== null ? max(0, $now - $opened) : null,
        'acked_at'    => $r['acked_at'],
        'acked_by'    => $r['acked_by_name'],
        'resolved_at' => $r['resolved_at'],
    ];
}

// Network equipment alerts do not belong to a computer: they are left out of one computer's list.
$networkAlertsReady = snmp_network_alerts_schema_available(db());
if ($networkAlertsReady && $agentFilter === null) {
    foreach (snmp_network_alerts_list($status, 300, $clientFilter) as $r) {
        $device = trim((string)($r['sys_name'] ?? ''));
        if ($device === '') $device = trim((string)($r['vendor'] ?? '') . ' ' . (string)($r['model'] ?? ''));
        if ($device === '') $device = 'network-device#' . (int)$r['device_id'];
        $opened = !empty($r['opened_at']) ? strtotime((string)$r['opened_at'] . ' UTC') : null;
        $alerts[] = [
            'id'          => (int)$r['id'],
            'agent_id'    => null,
            'resource_kind' => 'network_device',
            'resource_id' => (int)$r['device_id'],
            'resource_url' => 'network_integrations.php?id=' . (int)$r['client_id']
                . '#network-device-' . (int)$r['device_id'],
            'ack_action'  => 'network_ack',
            'can_resolve' => false,
            'device'      => $device,
            'hostname'    => (string)($r['ip_address'] ?? ''),
            'rule_key'    => (string)$r['rule_key'],
            'metric_key'  => 'snmp_availability',
            'instance'    => (string)($r['ip_address'] ?? ''),
            'severity'    => (string)$r['severity'],
            'status'      => (string)$r['status'],
            'threshold'   => 3.0,
            'last_val'    => (float)$r['last_consecutive_failures'],
            'message'     => (string)$r['message'],
            'opened_at'   => (string)$r['opened_at'],
            'age_secs'    => $opened !== null ? max(0, $now - $opened) : null,
            'acked_at'    => $r['acked_at'],
            'acked_by'    => $r['acked_by_name'],
            'resolved_at' => $r['resolved_at'],
        ];
    }
}
$networkRulesReady=snmp_network_rules_schema_available(db());
if($networkRulesReady&&$agentFilter===null){
    foreach(snmp_network_rule_alerts_list($status,300,$clientFilter)as$r){
        $device=trim((string)($r['sys_name']??''));
        if($device==='')$device=trim((string)($r['vendor']??'').' '.(string)($r['model']??''));
        if($device==='')$device='network-device#'.(int)$r['device_id'];
        $interface=trim((string)($r['if_name']??''));if($interface==='')$interface=trim((string)($r['if_alias']??''));
        if($interface==='')$interface='ifIndex '.(int)$r['if_index'];
        $opened=!empty($r['opened_at'])?strtotime((string)$r['opened_at'].' UTC'):null;
        $alerts[]=[
            'id'=>(int)$r['id'],'agent_id'=>null,'resource_kind'=>'network_interface',
            'resource_id'=>(int)$r['device_id'],
            'resource_url'=>'network_integrations.php?id='.(int)$r['client_id'].'#network-device-'.(int)$r['device_id'],
            'ack_action'=>'network_rule_ack','can_resolve'=>false,'device'=>$device.' / '.$interface,
            'hostname'=>(string)($r['ip_address']??''),'rule_key'=>'network_rule:'.(string)$r['rule_kind'],
            'metric_key'=>'snmp_'.(string)$r['rule_kind'],'instance'=>$interface,
            'severity'=>(string)$r['severity'],'status'=>(string)$r['status'],
            'threshold'=>$r['threshold_snapshot']!==null?(float)$r['threshold_snapshot']:null,
            'last_val'=>(float)$r['observed_value'],'message'=>(string)$r['message'],
            'opened_at'=>(string)$r['opened_at'],'age_secs'=>$opened!==null?max(0,$now-$opened):null,
            'acked_at'=>$r['acked_at'],'acked_by'=>null,'resolved_at'=>$r['resolved_at'],
        ];
    }
}
usort($alerts, static function (array $a, array $b): int {
    $activeRank = ['open'=>0,'acked'=>1,'resolved'=>2];
    $statusOrder = ($activeRank[(string)$a['status']] ?? 3) <=> ($activeRank[(string)$b['status']] ?? 3);
    if ($statusOrder !== 0) return $statusOrder;
    return strcmp((string)$b['opened_at'], (string)$a['opened_at']);
});
$alerts = array_slice($alerts, 0, 300);
$workflowReady = alert_workflow_schema_available(db());
$alerts = alert_workflow_attach($alerts, db(), $now);
// Presentation fields are additive. Original messages, readings and workflow states remain intact.
foreach ($alerts as &$alert) {
    $copy = mp_operator_alert_language($alert);
    $alert['display_title'] = $copy['title'];
    $alert['display_summary'] = $copy['summary'];
    $alert['technical_detail'] = $copy['technical_detail'];
}
unset($alert);
$workflowUsers = $workflowReady ? alert_workflow_users(db()) : [];

// ── Scope options (tenant-bounded; small lists) ────────────────────────────────────────────────
// T-7: each read is inline, seam-routed where it touches a scoped table, and tenant-bounded —
// the old $loadAll closure took its SQL as a variable, which is invisible to every static guard
// (the exact hole pre-flight finding #5 names), and it read the scoped `clients` table unscoped.
$clients = []; $sites = []; $groups = []; $agents = [];
try {
    $scTid = tenant_require();
    $clients = tenant_query(db(), 'SELECT id, name FROM clients WHERE tenant_id = ? ORDER BY name', [$scTid])->fetchAll();
    $sSt = tenant_prepare(db(), 'SELECT s.id, s.name, s.client_id FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? ORDER BY s.name');
    $sSt->execute([$scTid]);
    $sites = $sSt->fetchAll();
    $gSt = tenant_prepare(db(), 'SELECT g.id, g.name, g.client_id, g.site_id FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? ORDER BY g.name');
    $gSt->execute([$scTid]);
    $groups = $gSt->fetchAll();
    $aSt = db()->prepare("SELECT id, client_id, COALESCE(NULLIF(display_name,''), NULLIF(hostname,''), CONCAT('agent#',id)) AS name
                            FROM agents WHERE is_archived=0 AND tenant_id = ? ORDER BY name");
    $aSt->execute([$scTid]);
    $agents = $aSt->fetchAll();
} catch (TenantScopeMissing|TenantNotScoped $e) {
    throw $e;   // a refusal must never render as empty scope pickers on a healthy page
} catch (Throwable $e) { /* pre-migration tolerance: empty lists */ }

$cmap = []; foreach ($clients as $c) $cmap[(int)$c['id']] = $c['name'];
$smap = []; foreach ($sites   as $s) $smap[(int)$s['id']] = $s['name'];
$gmap = []; foreach ($groups  as $g) $gmap[(int)$g['id']] = $g['name'];
$amap = []; foreach ($agents  as $a) $amap[(int)$a['id']] = $a['name'];

// ── Threshold rules (policies whose doc carries a `thresholds` key) ─────────────────────────────
$rules = [];
try {
    $prows = tenant_query(db(), "SELECT p.id AS policy_id, p.name, p.doc_json,
                pa.id AS assignment_id, pa.scope_type, pa.scope_id, pa.is_enabled, pa.priority
           FROM policies p JOIN policy_assignments pa ON pa.policy_id = p.id AND pa.tenant_id = ?
          WHERE p.tenant_id = ?
          ORDER BY FIELD(pa.scope_type,'global','client','site','group','device'), p.name",
        [tenant_require(), tenant_require()]
    )->fetchAll();
    foreach ($prows as $p) {
        $doc = json_decode((string)$p['doc_json'], true);
        if (!is_array($doc) || !isset($doc['thresholds']) || !is_array($doc['thresholds'])) continue;
        $st  = (string)$p['scope_type'];
        $sid = $p['scope_id'] !== null ? (int)$p['scope_id'] : null;
        $target = $st === 'client' ? ($cmap[$sid] ?? "#$sid")
                : ($st === 'site'  ? ($smap[$sid] ?? "#$sid")
                : ($st === 'group' ? ($gmap[$sid] ?? "#$sid")
                : ($st === 'device'? ($amap[$sid] ?? "#$sid") : null)));
        $label = $st === 'global' ? 'Global' : (ucfirst($st) . ': ' . $target);
        $rules[] = [
            'policy_id'     => (int)$p['policy_id'],
            'assignment_id' => (int)$p['assignment_id'],
            'name'          => (string)$p['name'],
            'scope_type'    => $st,
            'scope_id'      => $sid,
            'scope_label'   => $label,
            'is_enabled'    => (int)$p['is_enabled'],
            'thresholds'    => $doc['thresholds'],
        ];
    }
} catch (TenantScopeMissing|TenantNotScoped $e) { throw $e;   // a refusal must never read as "no threshold rules"
} catch (Throwable $e) { $rules = []; }

// ── Maintenance windows (with a computed "active now" flag) ─────────────────────────────────────
$nowTs   = time();
$windows = [];
foreach (maintenance_windows_list() as $w) {
    $st  = (string)$w['scope_type'];
    $sid = $w['scope_id'] !== null ? (int)$w['scope_id'] : null;
    $target = $st === 'client' ? ($cmap[$sid] ?? "#$sid")
            : ($st === 'site'  ? ($smap[$sid] ?? "#$sid")
            : ($st === 'group' ? ($gmap[$sid] ?? "#$sid")
            : ($st === 'device'? ($amap[$sid] ?? "#$sid") : null)));
    $windows[] = [
        'id'          => (int)$w['id'],
        'name'        => (string)$w['name'],
        'purpose'     => $w['purpose'] ?? 'quiet_hours',
        'scope_type'  => $st,
        'scope_id'    => $sid,
        'scope_label' => $st === 'global' ? 'Global' : (ucfirst($st) . ': ' . $target),
        'starts_at'   => (string)$w['starts_at'],
        'ends_at'     => (string)$w['ends_at'],
        'recurrence'  => (string)$w['recurrence'],
        'is_enabled'  => (int)$w['is_enabled'],
        'active_now'  => ((int)$w['is_enabled'] === 1 && mw_is_active_now($w, $nowTs, null, 'restart')),
    ];
}

// ── Metric catalog + built-in defaults (for the rule editor) ───────────────────────────────────
$def     = alert_default_thresholds();
$metrics = [];
$metricKeys = ['cpu', 'mem', 'disk_pct', 'disk_free_gb', 'disk_health', 'net_up_kbps', 'net_down_kbps', 'temp_c', 'proc_running', 'eventlog_error_count'];
$customMetricKeys = ['custom_print_jobs_stuck'=>true,'custom_restart_overdue_days'=>true,'custom_component_cleanup_due'=>true]; // Built-in rules, configurable even before the first sample.
// Keep an already-authored custom rule editable even if its raw sample has aged out of retention.
// These rows came from the tenant-scoped policy read above.
foreach ($rules as $rule) {
    foreach (array_keys((array)($rule['thresholds'] ?? [])) as $mk) {
        $mk = (string)$mk;
        if (preg_match('/^custom_[a-z0-9][a-z0-9_]{0,32}$/', $mk)) $customMetricKeys[$mk] = true;
    }
}
try {
    // Other custom keys are discovered only after THIS tenant has observed them. agent_metric_samples
    // inherits ownership through agents, so the explicit parent join/predicate is the boundary.
    $metricTenantId = tenant_require();
    $cm = db()->prepare(
        "SELECT DISTINCT s.metric_key
           FROM agents a JOIN agent_metric_samples s ON s.agent_id = a.id
          WHERE a.tenant_id = ? AND a.is_archived = 0
            AND LEFT(s.metric_key, 7) = 'custom_'
          ORDER BY s.metric_key
          LIMIT 100"
    );
    $cm->execute([$metricTenantId]);
    foreach ($cm->fetchAll(PDO::FETCH_COLUMN) as $mk) {
        $mk = (string)$mk;
        if (preg_match('/^custom_[a-z0-9][a-z0-9_]{0,32}$/', $mk)) $customMetricKeys[$mk] = true;
    }
} catch (TenantScopeMissing|TenantNotScoped $e) {
    throw $e;
} catch (Throwable $e) { /* history table unavailable: built-in catalog remains usable */ }

ksort($customMetricKeys);
$metricKeys = array_merge($metricKeys, array_keys($customMetricKeys));

foreach ($metricKeys as $mk) {
    $metrics[] = [
        'key'     => $mk,
        'label'   => alert_metric_label($mk, ''),
        'unit'    => trim(alert_metric_unit($mk)),
        'default' => $def[$mk] ?? new stdClass(),
    ];
}

json_out([
    'ok'         => true,
    'status'     => $status,
    'open_count' => alerts_open_count(),
    'network_alerts_ready' => $networkAlertsReady,
    'network_rules_ready' => $networkRulesReady,
    'workflow_ready' => $workflowReady,
    'workflow_users' => $workflowUsers,
    // With agent_id: that computer's id and how many open or reviewed alerts it has in all, so the page can
    // say when it could not list every one.
    'agent_id' => $agentFilter,
    'agent_alert_total' => $agentFilter !== null ? alerts_active_count_for_agent($agentFilter) : null,
    'alerts'     => $alerts,
    'rules'      => $rules,
    'windows'    => $windows,
    'scopes'     => ['clients' => $clients, 'sites' => $sites, 'groups' => $groups, 'agents' => $agents],
    'metrics'    => $metrics,
]);
