<?php
/**
 * Phase 5.1 — Workspace completion: portal unit tests. CLI only. FULLY HERMETIC and DB-FREE.
 *
 *   php portal/tests/workspace_completion_test.php
 *
 * It builds a unique private portal tree beneath the OS temp dir, copies the ACTUAL current bootstrap.php /
 * tenancy.php / auth.php / alerts.php / capabilities.php / remote_readiness.php / render.php /
 * agent_workspace.php / work_queue.php into it, writes a test-only
 * config.php INSIDE that private tree (unreachable DB, and deliberately NO 'workspace' key — proving the
 * live default), and requires the COPIES. It never creates, modifies, requires, reads, or deletes the
 * checkout's real portal/config/config.php. The whole tree is torn down on shutdown.
 *
 * Load-bearing proofs:
 *   (a) workspace_enabled() defaults ON with no config key, and the kill-switch (enabled=false) is honored;
 *   (b) mp_workspace_summary() classifies alerts/updates/failed-jobs honestly, targets the right tabs, and
 *       never leaks a hostile field (alert message, job output/payload, RustDesk id) — sentinel-proven;
 *   (c) the Work Queue deep links land on the right Workspace tabs (alert→timeline, job→console,
 *       patch→software).
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false || $tmpParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$FIXTURE_PREFIX = 'mp-p51w-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $FIXTURE_PREFIX . bin2hex(random_bytes(9));

$hermetic_rmtree = static function (string $dir) use ($tmpParent, $FIXTURE_PREFIX): void {
    if ($dir === '') return;
    if (is_link($dir)) return;                                   // never delete through a symlinked root
    $real = realpath($dir);
    if ($real === false) return;
    $realN   = str_replace('\\', '/', $real);
    $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0) return;            // must be strictly BELOW the temp parent
    if (strlen($realN) <= strlen($parentN) + 1) return;
    if (strncmp(basename($realN), $FIXTURE_PREFIX, strlen($FIXTURE_PREFIX)) !== 0) return;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $p) {
        $path = $p->getPathname();
        if (is_link($path) || $p->isFile()) { @unlink($path); }
        elseif ($p->isDir()) { @rmdir($path); }
    }
    @rmdir($real);
};
register_shutdown_function(static function () use ($hermetic_rmtree, $root): void { $hermetic_rmtree($root); });

if (!@mkdir($root, 0700, true)
    || !@mkdir($root . '/portal/lib', 0700, true)
    || !@mkdir($root . '/portal/config', 0700, true)) {
    fwrite(STDERR, "could not create the private fixture tree\n"); exit(2);
}
echo "MP_TEMP_ROOT=$root\n";   // the repo guard asserts this path no longer exists after the process exits.

$portalDir = dirname(__DIR__);
foreach (['bootstrap.php', 'tenancy.php', 'auth.php', 'client_dashboard.php', 'policy.php', 'alerts.php', 'alert_rule_keys.php',
          'capabilities.php', 'remote_readiness.php', 'render.php', 'agent_presence.php', 'asset_version.php', 'suite_managed_provider.php', 'tenant_branding.php', 'suite_preferences.php', 'suite_revocation.php', 'activity_events.php',
          'agent_workspace.php', 'computer_activity.php', 'endpoint_view.php', 'operator_language.php', 'work_queue.php',
          'private_file_cache.php', 'trusted_jwks.php', 'settings_access.php', 'screens.php', 'westy_recipe_allow.php', 'script_catalog_pins.php', 'automation_approval.php'] as $f) {
    if (!@copy($portalDir . '/lib/' . $f, $root . '/portal/lib/' . $f)) { fwrite(STDERR, "copy failed: $f\n"); exit(2); }
}

// Private fixture config: unreachable DB; force_https off (CLI); deliberately NO 'workspace' key, so the
// live cfg() path exercises the Phase 5.1 DEFAULT-ON. Never a real credential.
$php = "<?php\nreturn " . var_export([
    'db' => ['host' => '127.0.0.1', 'port' => 1, 'name' => 'mp_p51w_unreachable', 'user' => 'mp_p51w_unreachable', 'pass' => '', 'charset' => 'utf8mb4'],
    'force_https' => false,
], true) . ";\n";
if (file_put_contents($root . '/portal/config/config.php', $php) === false) { fwrite(STDERR, "config write failed\n"); exit(2); }

if (!function_exists('mb_internal_encoding')) { function mb_internal_encoding($encoding = null) { return true; } }

require_once $root . '/portal/lib/bootstrap.php';        // the COPY (cfg/db helpers; DB is never reached)
require_once $root . '/portal/lib/render.php';           // the COPY (pulls copied auth/alerts)
require_once $root . '/portal/lib/activity_events.php';  // the COPY (R2: the shared event model)
require_once $root . '/portal/lib/agent_workspace.php';  // the COPY (mp_workspace_summary)
require_once $root . '/portal/lib/work_queue.php';       // the COPY (deep-link shapes)

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

$SENTINEL = 'FAKE_SECRET_MUST_NOT_LEAK';

/* ── A. workspace_enabled(): DEFAULT ON; the kill-switch is always honored. ───────────────────────── */
t('A: live default (no workspace key in config) => ON', workspace_enabled() === true);
t('A: empty block => ON', workspace_enabled([]) === true);
t('A: enabled=true => ON', workspace_enabled(['enabled' => true]) === true);
t('A: enabled=1 => ON', workspace_enabled(['enabled' => 1]) === true);
t('A: kill-switch enabled=false => OFF (classic layout)', workspace_enabled(['enabled' => false]) === false);
t('A: kill-switch enabled=0 => OFF', workspace_enabled(['enabled' => 0]) === false);
t('A: explicit empty value (enabled=null) => OFF (explicit key wins)', workspace_enabled(['enabled' => null]) === false);

/* ── B. mp_workspace_summary(): honest classification, right tabs, no leaks. ──────────────────────── */
$openAlerts = [
    ['severity' => 'critical', 'status' => 'open',  'message' => $SENTINEL, 'rule_key' => 'disk'],
    ['severity' => 'warning',  'status' => 'acked', 'message' => $SENTINEL],
    ['severity' => 'info',     'status' => 'resolved'],   // resolved must be ignored
];
$jobsMixed = [
    ['status' => 'done',    'output' => $SENTINEL, 'payload' => $SENTINEL],
    ['status' => 'error',   'output' => $SENTINEL],
    ['status' => 'expired'],
    ['status' => 'queued'],
];
$patchCrit = ['pending_count' => 5, 'critical_count' => 3, 'reboot_pending' => 0];

$chips = mp_workspace_summary(true, $openAlerts, $patchCrit, true, $jobsMixed);
$byKey = [];
foreach ($chips as $c) { $byKey[$c['key']] = $c; }

t('B: status chip Online/ok', $byKey['status']['label'] === 'Online' && $byKey['status']['severity'] === 'ok');
t('B: alerts chip counts open+acked only (2), worst critical', $byKey['alerts']['count'] === 2 && $byKey['alerts']['severity'] === 'critical');
t('B: alerts chip targets the Timeline tab', $byKey['alerts']['tab'] === 'timeline');
t('B: updates chip critical wins, targets Software tab', $byKey['updates']['severity'] === 'critical' && $byKey['updates']['tab'] === 'software' && $byKey['updates']['count'] === 3);
t('B: failed-jobs chip counts error+expired (2), targets Console tab', $byKey['jobs']['count'] === 2 && $byKey['jobs']['tab'] === 'console');
t('B: attention present => no quiet chip', !isset($byKey['quiet']));
$blob = json_encode($chips);
t('B: SAFETY — no sentinel (alert message / job output / payload) leaks', strpos($blob, $SENTINEL) === false);
t('B: no hostile keys leak', strpos($blob, 'output') === false && strpos($blob, 'payload') === false && strpos($blob, 'message') === false);

// Offline + quiet device.
$quiet = mp_workspace_summary(false, [], null, false, []);
$qk = [];
foreach ($quiet as $c) { $qk[$c['key']] = $c; }
t('B: offline status chip is warning', $qk['status']['label'] === 'Offline' && $qk['status']['severity'] === 'warning');
t('B: quiet chip present and honest ("found")', isset($qk['quiet']) && strpos($qk['quiet']['label'], 'found') !== false);
t('B: no updates chip when patch off + no data', !isset($qk['updates']));

/* ── B2. R2: the summary renders the SHARED EVENTS — identical chips from mapped events. ──────────── */
$alertEvents = array_map('mp_event_from_alert', $openAlerts);
$jobEvents = array_map('mp_event_from_job', $jobsMixed);
$evChips = mp_workspace_summary(true, $alertEvents, $patchCrit, true, $jobEvents);
t('B2: chips from shared events are byte-identical to chips from rows', json_encode($evChips) === json_encode($chips));
t('B2: alert events carry mapper-normalized severity + status', $alertEvents[0]['severity'] === 'critical' && $alertEvents[2]['status'] === 'resolved');
t('B2: job events pass the failed-status vocabulary through', $jobEvents[1]['status'] === 'error' && $jobEvents[2]['status'] === 'expired');
$evBlob = json_encode($evChips);
t('B2: SAFETY — shared-event chips are sentinel-free too', strpos($evBlob, $SENTINEL) === false);
$sparseEv = mp_workspace_summary(true, array_map('mp_event_from_alert', [['status' => 'open']]), null, false, []);
$sk = [];
foreach ($sparseEv as $c) { $sk[$c['key']] = $c; }
t('B2: a sparse alert row (no severity) still clamps to a warning chip via the shared mapper', isset($sk['alerts']) && $sk['alerts']['severity'] === 'warning');

// Update-state ladder.
$p = static fn (array $row) => mp_workspace_summary(true, [], $row, true, []);
$pk = static function (array $chips): array { $o = []; foreach ($chips as $c) { $o[$c['key']] = $c; } return $o; };
t('B: pending-only => warning pending chip', $pk($p(['pending_count' => 4, 'critical_count' => 0, 'reboot_pending' => 0]))['updates']['severity'] === 'warning');
t('B: reboot-only => restart chip', strpos($pk($p(['pending_count' => 0, 'critical_count' => 0, 'reboot_pending' => 1]))['updates']['label'], 'Restart') === 0);
t('B: clean => ok up-to-date chip (count 0)', $pk($p(['pending_count' => 0, 'critical_count' => 0, 'reboot_pending' => 0]))['updates']['count'] === 0);
$noScan = mp_workspace_summary(true, [], null, true, []);
$nk = $pk($noScan);
t('B: feature on + no scan => info no-scan chip', isset($nk['updates']) && $nk['updates']['severity'] === 'info');
t('B: quiet chip coexists with ok/info updates chips', isset($nk['quiet']));

/* ── C. Work Queue deep links land on the right Workspace tabs. ───────────────────────────────────── */
$agents = [['id' => 1, 'hostname' => 'WKS-01', 'display_name' => '', 'client_name' => 'Acme', '_online' => true, 'last_seen_at' => '2026-07-18 10:00:00']];
$snap = work_queue_snapshot(
    [['agent_id' => 1, 'severity' => 'critical', 'status' => 'open', 'rule_key' => 'disk', 'message' => 'Disk', 'opened_at' => '2026-07-18 09:00:00']],
    [1 => ['pending_count' => 2, 'critical_count' => 0, 'reboot_pending' => 0, 'last_scan_at' => '2026-07-18 08:00:00']],
    $agents,
    [['id' => 9, 'agent_id' => 1, 'job_type' => 'powershell', 'status' => 'error', 'created_at' => '2026-07-18 07:00:00', 'finished_at' => '2026-07-18 07:01:00']],
    true, 250, strtotime('2026-07-18 12:00:00 UTC')
);
$hrefByKind = [];
foreach ($snap['items'] as $it) { $hrefByKind[$it['kind']] = $it['href']; }
t('C: alert deep-links to the Timeline tab', strpos($hrefByKind['alert'], 'agent.php?id=1') === 0 && strpos($hrefByKind['alert'], '&tab=timeline') !== false);
t('C: failed job deep-links to the Console tab', strpos($hrefByKind['job'], '&tab=console') !== false);
t('C: updates deep-link to the Software tab (regression)', strpos($hrefByKind['patch'], '&tab=software') !== false);

/* ── D. Overview keeps navigation and attention without duplicating command history. ───────────── */
$noop = static function (): void {};
$ctx = array_fill_keys(['pagehead','flash','live','perf','patch','winget','system','quickactions',
    'runcmd','runscript','inventory','archive'], $noop);
$ctx += ['id' => 1, 'toolsOn' => false, 'csrf' => 'synthetic', 'activeTab' => 'overview',
    'heartbeat' => 60, 'windowsSurface' => true, 'summary' => $chips,
    // A stale caller passing the old projection must not resurrect the duplicate table.
    'recentJobs' => [['job_type' => 'powershell', 'status' => 'error']],
    'recent' => static function (): void { echo '<p>Retained command history</p>'; }];
foreach ([true, false] as $admin) {
    ob_start();
    render_agent_workspace($ctx + ['isAdmin' => $admin]);
    $html = ob_get_clean();
    $overview = explode('id="ws-panel-software"', explode('id="ws-panel-overview"', $html)[1])[0];
    $role = $admin ? 'admin' : 'tech';
    t("D: $role Overview has no duplicate job table", !str_contains($overview, '<table') && !str_contains($overview, 'Recent activity'));
    t("D: $role Overview retains the Activity deep link", str_contains($overview, 'href="agent.php?id=1&amp;tab=timeline" data-ep-tab="timeline">View all activity</a>'));
    t("D: $role failed-job attention still reaches Commands", str_contains($overview, '2 failed jobs recently') && str_contains($overview, 'tab=console') && str_contains($overview, 'View results'));
    t("D: $role retains alert and update attention", str_contains($overview, 'View alerts') && str_contains($overview, 'Review updates'));
    $attention = explode('</div></section>', explode('<div class="ep-attention">', $overview)[1])[0];
    preg_match_all('/href="([^"]+)"/', $attention, $attentionLinks);
    t("D: $role attention has only the three expected device tab links", $attentionLinks[1] === [
        'agent.php?id=1&amp;tab=timeline#open-alerts', 'agent.php?id=1&amp;tab=software', 'agent.php?id=1&amp;tab=console#recent-commands',
    ]);
    t("D: $role attention has no form or script", !preg_match('/<form|<script|onclick/i', $attention));
    t("D: $role command history remains rendered once", substr_count($html, 'Retained command history') === 1);
    t("D: $role Activity feed remains mounted", str_contains($html, 'data-timeline="1"'));
}

echo "\n";
if ($FAIL > 0) { echo "PHASE 5.1 WORKSPACE COMPLETION TESTS FAILED: $FAIL of " . ($PASS + $FAIL) . " failed.\n"; exit(1); }
echo "PHASE 5.1 WORKSPACE COMPLETION TESTS PASSED: all $PASS checks passed.\n";
exit(0);
