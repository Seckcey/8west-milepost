<?php
/**
 * Milepost — Phase 1F.1: Effective-policy preview (ADMIN-ONLY, READ-ONLY).
 *
 * Shows, for one device, the final effective policy and — per value — which scope supplied it
 * (platform default / client / site / group / device) and whether it overrode an inherited
 * value. Server-only keys (`thresholds`, `patch_settings`) are shown to the admin but clearly
 * labeled: they are stripped from every agent payload and excluded from the policy etag.
 *
 * HARD BOUNDARIES (guard-pinned): GET only; no form element, no POST handling, no fetch/XHR, no
 * mutation of any row — this page cannot edit, activate, execute, enqueue, or deploy anything.
 * It renders no secrets or credentials (policy docs carry operational settings only; the same
 * material is already visible to staff via the Alerts/Updates pages).
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/policy.php';
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam

enforce_https();
$user = require_admin();

$agentId = (int)($_GET['agent_id'] ?? 0);

/** Friendly label for a provenance scope row. */
/**
 * Plain name for one setting. Display only: the stored key is unchanged and is listed under
 * "Technical details" on the page. A key this map does not know is shown as words, never as a path.
 */
function pv_setting_label(string $path): string
{
    static $names = [
        'metrics_interval_s' => 'How often the computer sends its readings',
        'allow_remote' => 'Remote control allowed',
        'allowed_tools' => 'Tools allowed on this computer',
        'deny' => 'Blocked tools',
        'auto_approve_tiers' => 'Actions approved automatically',
        'max_blast_radius' => 'Most computers one action may reach',
        'monitor_services' => 'Windows services watched',
        'services' => 'Windows services watched',
        'offline_after_min' => 'Offline alert after',
        'alert_dependency.gateway_device' => 'Gateway whose outage silences these alerts',
        'sensor_av_posture.enabled' => 'Antivirus state checks',
        'sensor_av_posture.interval_minutes' => 'Antivirus state checked every',
        'patch_settings.ring' => 'Update stage',
        'patch_settings.auto_approve' => 'Updates installed automatically',
        'patch_settings.reboot.policy' => 'Restart after updates',
        'patch_settings.reboot.grace_min' => 'Wait before a restart',
        'patch_settings.reboot.prompt_user' => 'Give a 5-minute warning before an automatic restart',
        'patch_settings.winget.auto_upgrade' => 'Update apps that are not from Microsoft',
    ];
    if (isset($names[$path])) return $names[$path];
    if (preg_match('/^thresholds\.(cpu|mem|disk)\.(warn|crit)$/', $path, $m) === 1) {
        return ['cpu' => 'Processor', 'mem' => 'Memory', 'disk' => 'Disk'][$m[1]] . ' alert: ' . ($m[2] === 'warn' ? 'warning at' : 'critical at');
    }
    // Other sensors: a readable name without listing each one here.
    if (preg_match('/^sensor_([a-z0-9_]+)\.(enabled|interval_minutes)$/', $path, $m) === 1) {
        return 'Sensor: ' . str_replace('_', ' ', $m[1]) . ($m[2] === 'enabled' ? '' : ', checked every');
    }
    return ucfirst(trim(str_replace(['.', '_'], [', ', ' '], $path)));
}

/** Plain words for one stored value: Yes and No, "None" for an empty list, units where the key has one. */
function pv_value_plain(string $path, string|int|float|bool|null $leaf): string
{
    if ($leaf === true) return 'Yes';
    if ($leaf === false) return 'No';
    if ($leaf === null) return 'Cleared';
    $text = policy_leaf_display($leaf);
    if (is_string($leaf) && strncmp($leaf, MP_POLICY_LIST_TAG, strlen(MP_POLICY_LIST_TAG)) === 0) {
        $items = json_decode($text, true);
        if (!is_array($items)) return $text;
        if ($items === []) return 'None';
        static $words = [
            'read' => 'Checks that change nothing', 'mutate' => 'Actions that change the computer',
            'SecurityUpdates' => 'Security', 'CriticalUpdates' => 'Critical', 'UpdateRollups' => 'Rollups',
            'Updates' => 'Updates', 'Drivers' => 'Drivers', 'FeaturePacks' => 'Feature packs',
        ];
        return implode(', ', array_map(
            static fn ($item): string => is_scalar($item) ? ($words[(string)$item] ?? (string)$item) : (string)json_encode($item),
            $items
        ));
    }
    if ($path === 'metrics_interval_s') return 'Every ' . $text . ' seconds';
    if (preg_match('/^thresholds\.(cpu|mem|disk)\./', $path) === 1) return $text . '%';
    if (preg_match('/(_min|interval_minutes)$/', $path) === 1) return $text . ' minutes';
    if ($path === 'max_blast_radius') return $text . ' at a time';
    if ($path === 'patch_settings.ring') {
        return ['canary' => 'Test computers', 'early' => 'Early group', 'broad' => 'Everyone', 'server' => 'Servers', 'exclude' => 'Skip'][$text] ?? $text;
    }
    if ($path === 'patch_settings.reboot.policy') {
        return ['if_required' => 'Only if needed', 'never' => 'Never', 'force' => 'Any time'][$text] ?? $text;
    }
    return $text;
}

/**
 * The group a setting is shown under, and the page that changes that group. Display only.
 *
 * A group is the settings ONE page writes, so its link can never lead to a page that cannot change them:
 *   updates     patch_settings, written by the update rules on the Updates page;
 *   alerts      thresholds, written by the computer alert rules on the Alerts page;
 *   monitoring  and remote: the keys a rule set may hold (policy_admin_authorable_keys() in lib/policy_admin.php),
 *               written on Policies. Sensor settings are known by their prefix and not by name: every
 *               sensor a rule set validates is one it may hold, and one sensor's name is kept to the files
 *               its own guard allows. A test keeps this page and that library in step;
 *   other       everything else. This page does not know a page that changes those, so the group has no link,
 *               and each setting shows its stored name so nothing is hidden.
 */
const PV_GROUPS = [
    'updates'    => ['Updates', 'patches.php', 'Change update rules'],
    'alerts'     => ['Alert levels', 'alerts.php', 'Change alert rules'],
    'monitoring' => ['Monitoring', 'policies.php?tab=assignments', 'Change rule sets'],
    'remote'     => ['Remote control and tools', 'policies.php?tab=assignments', 'Change rule sets'],
    'other'      => ['Other settings', '', ''],
];
const PV_RULE_SET_KEYS = [
    'monitoring' => ['metrics_interval_s', 'monitor_services', 'monitor_processes', 'monitor_event_logs', 'alert_dependency'],
    'remote'     => ['allow_remote', 'allowed_tools', 'deny', 'auto_approve_tiers', 'max_blast_radius'],
];

function pv_setting_group(string $path): string
{
    $top = explode('.', $path)[0];
    if ($top === 'patch_settings') return 'updates';
    if ($top === 'thresholds') return 'alerts';
    foreach (PV_RULE_SET_KEYS as $group => $keys) {
        if (in_array($top, $keys, true)) return $group;
    }
    if (strncmp($top, 'sensor_', 7) === 0) return 'monitoring';
    return 'other';
}

function pv_scope_label(string $scope, ?int $sid, array $names): string
{
    switch ($scope) {
        case 'default': return 'Milepost default';
        case 'server_os': return 'Windows Server or unknown Windows edition';
        case 'manual_restart': return 'Windows workstation not confirmed';
        case 'global':  return 'All computers';
        case 'client':  return 'Client' . (isset($names['client'][$sid]) ? ' — ' . $names['client'][$sid] : ($sid !== null ? " #$sid" : ''));
        case 'site':    return 'Site' . (isset($names['site'][$sid]) ? ' — ' . $names['site'][$sid] : ($sid !== null ? " #$sid" : ''));
        case 'group':   return 'Group' . (isset($names['group'][$sid]) ? ' — ' . $names['group'][$sid] : ($sid !== null ? " #$sid" : ''));
        case 'device':  return 'This computer';
    }
    return $scope;
}


// Resolve the target BEFORE any output so a missing/archived id can answer a real 404
// (the convention: 404, not 403, for missing/archived ids).
$agent = null;
if ($agentId > 0) {
    // Ownership, not existence — through the seam via `clients`, so T-2 scopes it unedited.
    $chk = tenant_prepare(db(), 'SELECT a.id, a.display_name, a.hostname, a.os_name FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ? WHERE a.tenant_id=c.tenant_id AND a.id = ? AND a.is_archived = 0');
    $chk->execute([tenant_require(), $agentId]);
    $agent = $chk->fetch() ?: null;
    if (!$agent) http_response_code(404);
}

layout_header('Rules for this computer', $user, false);
// Policies' row of tabs, on the picker and on one computer's rules alike: both are "Rules for a computer".
$policyTabs = mp_tabs('Policies', mp_tab_family('policies', $user), 'policy_preview.php');
?>
<link rel="stylesheet" href="assets/css/fleet-screens.css?v=<?= e(MP_ASSET_VER) ?>-fleet5">
<?php

if ($agentId <= 0) {
    // Picker: read-only list of devices to inspect.
    $rows = [];
    try {
        $rows = tenant_query(db(), 'SELECT a.id, a.display_name, a.hostname, c.name AS client_name
               FROM agents a LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
              WHERE a.is_archived = 0 AND a.tenant_id = ? ORDER BY c.name, a.display_name, a.hostname LIMIT 500',
            [tenant_require(), tenant_require()]
        )->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no devices"
    catch (Throwable $e) { $rows = []; }
    ?>
    <?php mp_page_head('Rules for a computer', [
        'crumbs' => [['Policies', 'policies.php']],
        'summary' => 'See which rules a computer gets, and whether each one comes from its client, its site, its group or the computer itself. Nothing can be changed on this page.',
    ]); ?>
    <?= $policyTabs ?>
    <section class="card">
      <h3>Pick a computer</h3>
      <?php if (!$rows): ?>
        <div class="mp-empty"><span class="mp-empty-ico" aria-hidden="true"><?= mp_nav_icon('computers') ?></span><b>No computers found</b><span>A computer appears here once it is added to Milepost.</span></div>
      <?php else: ?>
        <table class="grid mini"><thead><tr><th>Computer</th><th>Client</th><th></th></tr></thead><tbody>
        <?php foreach ($rows as $r): ?>
          <tr>
            <td><?= e($r['display_name'] ?: $r['hostname'] ?: ('#' . (int)$r['id'])) ?></td>
            <td class="muted"><?= e($r['client_name'] ?: '—') ?></td>
            <td><a class="btn-sm btn-ghost" href="policy_preview.php?agent_id=<?= (int)$r['id'] ?>">See rules</a></td>
          </tr>
        <?php endforeach; ?>
        </tbody></table>
      <?php endif; ?>
    </section>
    <?php
    layout_footer();
    exit;
}

// ── Single-device view ────────────────────────────────────────────────────────────────────────
if (!$agent) { echo '<div class="alert">Not found.</div>'; layout_footer(); exit; }

$chain  = policy_agent_chain($agentId) ?? ['id' => $agentId, 'client_id' => null, 'site_id' => null, 'group_id' => null];
$scopes = policy_scope_chain($chain);
$byScope = policy_load_assignments();
$migrated = $byScope !== null;
$res = policy_resolve_with_provenance($scopes, $byScope ?? []);
$effective = $res['effective'];
$sources   = $res['sources'];
$etag      = policy_agent_etag($effective);   // the one seam for the server-only exclusion

// Names for friendly scope labels (best effort; tolerant of missing rows).
$names = ['client' => [], 'site' => [], 'group' => []];
try {
    if (!empty($chain['client_id'])) {
        $q = tenant_prepare(db(), 'SELECT name FROM clients WHERE id = ? AND tenant_id = ?'); $q->execute([(int)$chain['client_id'], tenant_require()]);
        if ($n = $q->fetchColumn()) $names['client'][(int)$chain['client_id']] = (string)$n;
    }
    // T-SR remediation (2026-08-10, §10.4 lead — defense in depth): the chain ids are the OWN
    // device's, so these raw name reads were not reachable with a foreign id today; scoping them
    // through clients makes that a property of the statement instead of the caller.
    if (!empty($chain['site_id'])) {
        $q = tenant_prepare(db(), 'SELECT s.name FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? WHERE s.id = ?');
        $q->execute([tenant_require(), (int)$chain['site_id']]);
        if ($n = $q->fetchColumn()) $names['site'][(int)$chain['site_id']] = (string)$n;
    }
    if (!empty($chain['group_id'])) {
        $q = tenant_prepare(db(), 'SELECT g.name FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?');
        $q->execute([tenant_require(), (int)$chain['group_id']]);
        if ($n = $q->fetchColumn()) $names['group'][(int)$chain['group_id']] = (string)$n;
    }
} catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a seam refusal is a caller bug, never "ids only"
catch (Throwable $e) { /* pre-migration DB — ids only */ }

$SERVER_ONLY = ['thresholds', 'patch_settings'];
$leaves = policy_flatten_leaves($effective);
if (isset($leaves['patch_settings.reboot.prompt_user'])) {
    $leaves['patch_settings.reboot.prompt_user'] = true;
    $sources['patch_settings.reboot.prompt_user'] = ['scope'=>'default', 'scope_id'=>null, 'overridden'=>false];
}
if (patch_is_server_os($agent)) {
    $configured = $leaves['patch_settings.ring'] ?? null;
    $ring = patch_ring_for(is_string($configured) ? $configured : 'broad', is_string($configured), true);
    if ($ring !== $configured) {
        $leaves['patch_settings.ring'] = $ring;
        $sources['patch_settings.ring'] = ['scope'=>'server_os', 'scope_id'=>null, 'overridden'=>$configured !== null];
    }
}
$agent['inventory_os'] = patch_restart_inventory_captions(db(), $agentId)[$agentId] ?? null;
if (patch_restart_requires_person($agent)) {
    $configured = $leaves['patch_settings.reboot.policy'] ?? null;
    $leaves['patch_settings.reboot.policy'] = 'never';
    $sources['patch_settings.reboot.policy'] = ['scope'=>patch_is_server_os($agent) ? 'server_os' : 'manual_restart',
        'scope_id'=>null, 'overridden'=>$configured !== null && $configured !== 'never'];
    unset($leaves['patch_settings.reboot.grace_min'], $leaves['patch_settings.reboot.prompt_user']);
}
$deviceLabel = $agent['display_name'] ?: $agent['hostname'] ?: ('#' . (int)$agent['id']);
?>
<a class="back-link" href="agent.php?id=<?= (int)$agentId ?>">&larr; <?= e($deviceLabel) ?></a>
<?php mp_page_head('Rules for this computer', [
    'crumbs' => [['Policies', 'policies.php'], ['Rules for a computer', 'policy_preview.php']],
    'summary' => 'What ' . $deviceLabel . " gets. The rule set closest to the computer applies: its own, then its group's, its site's, its client's, then the one for all computers. Block lists add up on the way down. Where nothing is set, the Milepost default applies. Nothing can be changed on this page.",
]); ?>
<?= $policyTabs ?>

<?php if (!$migrated): ?>
  <div class="mp-panel is-warn"><span class="mp-panel-title">Rule sets could not be read</span>
  <div class="mp-panel-sub">Milepost could not read the rule sets just now, so every value below is the Milepost default and may not be what this computer gets. Try again in a moment.</div></div>
<?php endif; ?>

<?php
// Where this computer belongs, as one line: the levels it has, outermost first. A level it does not have is
// left out and said once after the line, because its rules then come from the level before it.
$trail = [];
$trail[] = ['Client', !empty($chain['client_id']) ? ($names['client'][(int)$chain['client_id']] ?? ('Client #' . (int)$chain['client_id'])) : 'Not linked to a client'];
if (!empty($chain['site_id']))  $trail[] = ['Site', $names['site'][(int)$chain['site_id']] ?? ('Site #' . (int)$chain['site_id'])];
if (!empty($chain['group_id'])) $trail[] = ['Group', $names['group'][(int)$chain['group_id']] ?? ('Group #' . (int)$chain['group_id'])];
$trail[] = ['Computer', $deviceLabel];
$missing = array_values(array_filter([empty($chain['site_id']) ? 'site' : '', empty($chain['group_id']) ? 'group' : '']));
?>
<p class="pv-path" aria-label="Where this computer belongs">
  <?php foreach ($trail as $i => [$level, $name]): ?><?php if ($i > 0): ?><span class="pv-sep" aria-hidden="true">&rsaquo;</span><?php endif; ?><span class="pv-level"><small><?= e($level) ?></small> <?= e($name) ?></span><?php endforeach; ?>
  <?php if ($missing): ?><span class="pv-missing muted small">No <?= e(implode(' or ', $missing)) ?>, so nothing is set at that level.</span><?php endif; ?>
</p>

<section class="card">
  <h3>Rules this computer gets</h3>
  <?php $anyReplaced = false; foreach ($sources as $srcRow) { if (!empty($srcRow['overridden'])) { $anyReplaced = true; break; } } ?>
  <?php
    $grouped = array_fill_keys(array_keys(PV_GROUPS), []);
    foreach ($leaves as $path => $val) $grouped[pv_setting_group((string)$path)][$path] = $val;
  ?>
  <?php foreach ($grouped as $groupKey => $groupLeaves): if ($groupLeaves === []) continue; [$groupName, $groupHref, $groupChange] = PV_GROUPS[$groupKey]; ?>
  <div class="pv-group" data-pv-group="<?= e($groupKey) ?>">
  <div class="pv-group-head"><h4><?= e($groupName) ?></h4><?php if ($groupHref !== ''): ?><a class="btn-sm btn-ghost" href="<?= e($groupHref) ?>"><?= e($groupChange) ?></a><?php else: ?><span class="muted small">Not changed on the Updates, Alerts or Policies page</span><?php endif; ?></div>
  <table class="grid mini pv-rules fleet-stack fs-pv">
    <thead><tr><th>Setting</th><th>Value</th><th>Set by</th></tr></thead>
    <tbody>
    <?php foreach ($groupLeaves as $path => $val): ?>
      <?php
        $top = explode('.', $path)[0];
        $src = $sources[$path] ?? ['scope' => 'default', 'scope_id' => null, 'overridden' => false];
        $isServerOnly = in_array($top, $SERVER_ONLY, true);
      ?>
      <tr>
        <td><?= e(pv_setting_label((string)$path)) ?><?php if ($isServerOnly): ?> <span class="tag" title="Milepost uses this setting itself. It is never sent to the computer, and changing it does not change the version of the rules the computer is sent.">Not sent to the computer</span><?php endif; ?><?php if ($groupKey === 'other'): ?>
          <div class="small muted">Stored as <code><?= e((string)$path) ?></code></div><?php endif; ?></td>
        <td><?= e(pv_value_plain((string)$path, $val)) ?></td>
        <td><span class="tag<?= (string)$src['scope'] === 'default' ? '' : ' tag-sev-info' ?>"><?= e(pv_scope_label((string)$src['scope'], $src['scope_id'] ?? null, $names)) ?></span><?php
          if ($path === 'deny' && !empty($src['contributors']) && count($src['contributors']) > 1): ?>
          <div class="small muted">Combined from: <?= e(implode(', ', array_map(static fn ($c): string => pv_scope_label((string)$c, null, $names), $src['contributors']))) ?></div>
        <?php endif; ?><?php if (!empty($src['overridden'])): ?>
          <div class="small muted">Replaces a rule from higher up</div>
        <?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
  <?php endforeach; ?>
  <p class="muted small">A level is named under "Set by" only when it changes a value. If it sets the same value it already receives, the level above keeps the credit.<?php if ($anyReplaced): ?> "Replaces a rule from higher up" means that level changed a value set above it.<?php endif; ?> Blocked tools only add up on the way down: a computer can never remove a block set above it.</p>
  <details class="mp-adv"><summary>Technical details</summary>
    <p class="muted small">Version of the rules this computer is sent: <code><?= e($etag) ?></code></p>
  </details>
  <details class="mp-adv"><summary>Technical details: stored setting names</summary>
    <dl class="kv pv-keys">
      <?php foreach ($leaves as $path => $val): ?><dt><?= e(pv_setting_label((string)$path)) ?></dt><dd><code><?= e((string)$path) ?></code> = <code><?= e(policy_leaf_display($val)) ?></code></dd><?php endforeach; ?>
    </dl>
  </details>
</section>
<?php layout_footer(); ?>
