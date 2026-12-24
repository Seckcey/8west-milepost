<?php
/**
 * Milepost — Phase 8.2 slice: per-client executive report (READ-ONLY).
 *
 * Print-friendly period summary for ONE client — fleet/online, telemetry coverage, alert
 * statistics (incl. MTTR), patch compliance, and a per-device appendix. Reads existing tables
 * only (clients/agents, alerts, agent_patch_status via patch_fleet(), agent_metric_rollup);
 * writes nothing, triggers nothing, and exposes no raw internals — aggregates and device names
 * only. This is an OPERATOR page (staff session): it is NOT a customer portal, and it grants
 * Mission Control nothing.
 *
 * All numbers fold through the PURE mp_client_report() (lib/client_report.php), which the
 * hermetic suite proves — including the fail-closed cross-client row isolation.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/realtime.php';
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/client_dashboard.php';
require_once __DIR__ . '/../lib/client_report.php';
require_once __DIR__ . '/../lib/westy_hub.php';
require_once __DIR__ . '/../lib/westy_opportunities_render.php';

/**
 * The report's canonical ranges, in the order the pills advertise them. ONE source of truth: the
 * parser whitelists against this and the pills are rendered from it, so a range can never be
 * offered as a link that the parser then rejects (the 2026-08-06 dead-link bug).
 */
const MP_CLIENT_REPORT_RANGES = [7, 30, 90];

enforce_https();
$user = require_login();

/** Neutral 404 — same posture as client.php: invalid, unknown, and archived are identical. */
function report_unavailable(array $user): void
{
    http_response_code(404);
    layout_header('Report unavailable', $user, false);
    echo '<div class="mp-panel is-info"><div class="mp-panel-title">This report is unavailable.</div>'
       . '<div class="mp-panel-sub muted">The client does not exist or cannot be shown.</div></div>';
    layout_footer();
    exit;
}

// The id AND the range are parsed by one canonical-route helper: the raw query string must equal
// `id=N` or `id=N&range=R` exactly, so encoded, duplicated, reordered or extra fields are rejected
// before PHP's query parsing can collapse them. (Until 2026-08-06 this used
// client_dashboard_requested_id(), which enforces the DASHBOARD contract of exactly ONE parameter —
// so every range link below returned null and rendered the neutral panel. See the helper's docblock.)
$rawQuery = array_key_exists('QUERY_STRING', $_SERVER) ? (string)$_SERVER['QUERY_STRING'] : null;
$request = mp_client_report_request($_GET, $rawQuery, MP_CLIENT_REPORT_RANGES, 30);
if ($request === null) report_unavailable($user);
[$clientId, $days] = $request;
$client = client_dashboard_find_client(db(), $clientId);
if ($client === null) report_unavailable($user);
$now = time();
$fromUtc = gmdate('Y-m-d H:i:s', $now - $days * 86400);

// --- Gather (every query fails soft to [] — the lib reports honest ambiguity, not fake zeros). ---
$agents = [];
try {
    $st = db()->prepare(
        'SELECT id, hostname, display_name, site, last_seen_at, heartbeat_secs, agent_version
           FROM agents WHERE client_id = ? AND is_archived = 0 ORDER BY hostname'
    );
    $st->execute([$clientId]);
    $agents = $st->fetchAll();
} catch (Throwable $e) { $agents = []; }

$ids = array_map(static fn ($r) => (int)$r['id'], $agents);
$live = rt_enabled() ? rt_presence($ids, tenant_effective()) : [];
foreach ($agents as $i => $r) $agents[$i]['_online'] = agent_is_online_with_presence($r, $live);

$alerts = [];
$alertsRead = true;   // false when the read failed: "none" and "could not be read" are then told apart
$covRows = [];
if ($ids !== []) {
    $ph = implode(',', array_fill(0, count($ids), '?'));
    try {
        $st = db()->prepare(
            "SELECT agent_id, severity, status, rule_key, opened_at, resolved_at
               FROM alerts WHERE agent_id IN ($ph) AND opened_at >= ?"
        );
        $st->execute([...$ids, $fromUtc]);
        $alerts = $st->fetchAll();
    } catch (Throwable $e) { $alerts = []; $alertsRead = false; }
    try {
        /* bucket MUST be the enum value 'hour' and the metric key 'cpu' — the canonical literals the
           telemetry resolver, noc_data.php and metrics_history.php use (guard-pinned). */
        $st = db()->prepare(
            "SELECT agent_id, COUNT(DISTINCT bucket_at) AS hours
               FROM agent_metric_rollup
              WHERE bucket = 'hour' AND metric_key = 'cpu' AND agent_id IN ($ph) AND bucket_at >= ?
           GROUP BY agent_id"
        );
        $st->execute([...$ids, $fromUtc]);
        $covRows = $st->fetchAll();
    } catch (Throwable $e) { $covRows = []; }
}

$patchFleet = patch_fleet($clientId);
$report = mp_client_report(
    ['id' => $clientId, 'name' => (string)$client['name']],
    $agents, $alerts, $patchFleet, $covRows,
    ['now' => $now, 'days' => $days, 'patch_on' => patch_enabled()]
);

$f  = $report['fleet'];
$al = $report['alerts'];
$pt = $report['patch'];
$cv = $report['coverage'];
$fmtN = static fn ($v, string $suffix = '') => $v === null ? '—' : number_format((float)$v, 1) . $suffix;
$recommendations=[];$recommendationsUnavailable=false;
if(in_array($user['role']??'', ['admin','tech'],true)){
    try{$recommendations=mp_westy_hub_opportunities(db(),tenant_require(),$user,0,$clientId);}
    catch(TenantScopeMissing|TenantNotScoped $error){throw $error;}
    catch(PDOException $error){$recommendationsUnavailable=true;}
}

/**
 * Plain name for an alert rule in a report a client reads. Display only: the stored rule key
 * ("disk_pct:C:") is unchanged. A key this list does not know is shown as words, never as a key.
 */
function cr_rule_name(string $key): string
{
    [$metric, $what] = array_pad(explode(':', $key, 2), 2, '');
    $what = trim($what);
    $on = $what !== '' ? ' ' . $what : '';
    static $names = [
        'cpu' => 'Processor use too high', 'cpu_pct' => 'Processor use too high',
        'mem' => 'Memory use too high', 'mem_pct' => 'Memory use too high',
        'disk_health' => 'Disk health problem', 'temp_c' => 'Temperature too high',
        'offline' => 'Computer offline',
        'patch_reboot' => 'Restart needed to finish updates', 'patch_critical' => 'Critical updates waiting',
        'eventlog_error_count' => 'Errors in the Windows event log',
        'av_rtp_enabled' => 'Antivirus real-time protection off', 'av_tamper_protected' => 'Antivirus tamper protection off',
        'av_signature_age_days' => 'Antivirus definitions out of date',
        'agent_update_stalled' => 'Milepost agent update stalled', 'usb_storage_present' => 'USB storage plugged in',
        'net_up_kbps' => 'Upload speed problem', 'net_down_kbps' => 'Download speed problem',
    ];
    if (isset($names[$metric])) return $names[$metric] . ($what !== '' ? ' (' . $what . ')' : '');
    if ($metric === 'disk_pct') return 'Disk' . $on . ' almost full';
    if ($metric === 'disk_free_gb') return 'Disk' . $on . ' low on free space';
    if ($metric === 'svc_running') return $what !== '' ? 'Service stopped: ' . $what : 'A watched service stopped';
    if ($metric === 'proc_running') return $what !== '' ? 'Program not running: ' . $what : 'A watched program is not running';
    if ($metric === 'custom_restart_overdue_days') return 'Restart overdue';
    if ($metric === 'custom_component_cleanup_due') return 'System drive cleanup due';
    if ($metric === 'custom_print_jobs_stuck') return 'Print jobs stuck';
    if ($metric === 'bitdefender_threat') return 'Threat found by Bitdefender';
    if (preg_match('/^custom_(.+)$/', $metric, $m) === 1) return 'Custom check: ' . str_replace('_', ' ', $m[1]) . $on;
    // Anything else: the name the Alerts page already uses for this measure, when it has one.
    if (function_exists('alert_metric_label') && ($shared = alert_metric_label($metric, $what)) !== trim($metric . ' ' . $what)) return $shared;
    return ucfirst(str_replace('_', ' ', $metric)) . $on;
}

/** A length of time in the words a person would use: "42 minutes", "1.5 hours", "2 days". */
function cr_duration(float $minutes): string
{
    $trim = static fn (float $v): string => rtrim(rtrim(number_format($v, 1), '0'), '.');
    if ($minutes < 1) return 'under a minute';
    if ($minutes < 90) { $m = (int)round($minutes); return $m . ($m === 1 ? ' minute' : ' minutes'); }
    if ($minutes < 2880) return $trim(round($minutes / 60, 1)) . ' hours';
    return $trim(round($minutes / 1440, 1)) . ' days';
}

/**
 * The few sentences the report opens with, from the figures the report already holds. A clause is left out
 * when its figure is not available, so the summary never prints a zero that means "unknown": no computers
 * gives no summary, updates are mentioned only when computers reported them, and issues only when some were
 * opened (an empty list of alerts cannot be told apart from one that could not be read).
 *
 * Each claim is the size of its figure. "Sent monitoring data" counts the computers whose readings arrived in
 * the period ($cv), and is left out when that figure is not available: a computer in the list is not thereby
 * monitored. "Fully up to date" leaves out a computer that has installed everything but still owes a restart;
 * those are said separately.
 */
function cr_in_short(array $f, array $pt, array $al, array $cv = []): string
{
    $n = (int)($f['devices'] ?? 0);
    if ($n <= 0) return '';
    $s = ['This report covers ' . $n . ($n === 1 ? ' computer.' : ' computers.')];
    if (!empty($cv['available'])) {
        $sent = (int)($cv['devices_full'] ?? 0) + (int)($cv['devices_partial'] ?? 0);
        $s[] = $sent >= $n ? ($n === 1 ? 'It' : 'All of them') . ' sent monitoring data in this period.'
            : $sent . ' of them sent monitoring data in this period.';
    }
    $reporting = (int)($pt['reporting'] ?? 0);
    if (!empty($pt['enabled']) && $reporting > 0) {
        $restart = (int)($pt['installed_restart_pending'] ?? 0);
        $ok = max(0, (int)($pt['compliant'] ?? 0) - $restart);
        $s[] = $reporting === $n
            ? $ok . ($ok === 1 ? ' is' : ' are') . ' fully up to date.'
            : $ok . ' of the ' . $reporting . ' that reported ' . ($ok === 1 ? 'is' : 'are') . ' fully up to date.';
        if ($restart > 0) $s[] = $restart . ($restart === 1 ? ' more has its updates installed and needs' : ' more have their updates installed and need') . ' a restart.';
    }
    $opened = (int)($al['opened'] ?? 0);
    if ($opened > 0) {
        $resolved = (int)($al['resolved'] ?? 0);
        $line = $resolved . ' of ' . $opened . ($opened === 1 ? ' issue was' : ' issues were') . ' resolved';
        if ($resolved > 0 && ($al['mttr_minutes'] ?? null) !== null) $line .= ', in ' . cr_duration((float)$al['mttr_minutes']) . ' on average';
        $s[] = $line . '.';
        $open = (int)($al['still_open'] ?? 0);
        if ($open > 0) $s[] = $open . ($open === 1 ? ' issue is' : ' issues are') . ' still open.';
    }
    return implode(' ', $s);
}

layout_header('Report · ' . (string)$client['name'], $user, false);
$brand = mp_brand_descriptor($user);
$inShort = cr_in_short($f, $pt, $al, $cv);
$updatesKnown = !empty($pt['enabled']) && (int)$pt['reporting'] > 0;
// Up to date = nothing waiting to install AND no restart owed.
$restartOwed = $updatesKnown ? (int)($pt['installed_restart_pending'] ?? 0) : 0;
$upToDate = $updatesKnown ? max(0, (int)$pt['compliant'] - $restartOwed) : 0;
$upToDatePct = $updatesKnown ? (int)round(100 * $upToDate / (int)$pt['reporting']) : null;
$isStaff = in_array($user['role']??'', ['admin','tech'],true);
?>
<link rel="stylesheet" href="assets/css/client-report.css?v=<?= e(MP_ASSET_VER) ?>-report2">
<style media="print">
  .topbar, .foot, .no-print { display: none !important; }
  body { background: #fff; }
  .card { break-inside: avoid; }
</style>
<?= client_dashboard_lead($user, $client, 'client_report.php?id=' . (int)$clientId) ?>
<div class="cr-page">
<div class="cr-controls no-print">
  <span class="cr-controls-label">For staff</span>
  <div class="seg" role="group" aria-label="Report period">
  <?php foreach (MP_CLIENT_REPORT_RANGES as $d): $label = $d . ' days'; ?>
    <a class="seg-btn<?= $d === $days ? ' is-on' : '' ?>" href="client_report.php?id=<?= (int)$clientId ?>&amp;range=<?= (int)$d ?>"<?= $d === $days ? ' aria-current="true"' : '' ?>><?= e($label) ?></a>
  <?php endforeach; ?>
  </div>
  <button type="button" class="btn-sm btn-ghost" id="mp-print-btn">Print or save as PDF</button>
</div>

<header class="cr-hero">
  <img class="cr-logo" src="<?= e((string)$brand['src']) ?>" alt="<?= e((string)$brand['alt']) ?>">
  <div class="cr-hero-text">
    <h2><?= e((string)$client['name']) ?> report</h2>
    <p>IT report for the last <?= (int)$days ?> days</p>
    <?php /* The date is shown in the reader's own time zone and words by the script at the foot of the page;
              what the server prints is the same moment as a UTC date, for a reader with no script. */ ?>
    <p class="cr-prepared">Prepared <span data-cr-date="<?= e(gmdate('Y-m-d\TH:i:s\Z', $report['generated_ts'])) ?>"><?= e(gmdate('j F Y', $report['generated_ts'])) ?></span></p>
  </div>
</header>

<?php if ($f['devices'] === 0): ?>
  <div class="mp-panel is-info">
    <div class="mp-panel-title">No computers to report on.</div>
    <div class="mp-panel-sub muted">This client has no active computers, or their records could not be
      read just now. An empty report cannot tell those apart, and is never proof of health.</div>
  </div>
<?php else: ?>

<section class="cr-short" aria-labelledby="cr-short-title">
  <h3 id="cr-short-title">In short</h3>
  <p><?= e($inShort) ?></p>
</section>

<div class="mp-cards cr-tiles">
  <div class="mp-stat"><span class="mp-stat-label">Computers</span>
    <span class="mp-stat-val"><?= (int)$f['devices'] ?></span>
    <span class="cr-tile-note"><?= (int)$f['online'] ?> online now<?= $f['offline'] > 0 ? ', ' . (int)$f['offline'] . ' offline' : '' ?> · <?= (int)$f['sites'] ?> site<?= $f['sites'] === 1 ? '' : 's' ?></span></div>
  <div class="mp-stat"><span class="mp-stat-label">Up to date</span>
    <?php if ($upToDatePct !== null): ?>
      <span class="mp-stat-val"><?= $upToDatePct ?>%</span>
      <progress class="cr-meter" max="<?= (int)$pt['reporting'] ?>" value="<?= $upToDate ?>" aria-hidden="true"></progress>
      <span class="cr-tile-note"><?= $upToDate ?> of <?= (int)$pt['reporting'] ?> that reported<?= $restartOwed > 0 ? '; ' . $restartOwed . ' more ' . ($restartOwed === 1 ? 'needs' : 'need') . ' a restart' : '' ?></span>
    <?php else: ?>
      <span class="mp-stat-val cr-na">Not available</span><span class="cr-tile-note">no update report in this period</span>
    <?php endif; ?></div>
  <div class="mp-stat"><span class="mp-stat-label">Issues resolved</span>
    <?php if ($al['opened'] > 0): ?>
      <span class="mp-stat-val"><?= (int)$al['resolved'] ?> <small>of <?= (int)$al['opened'] ?></small></span>
      <span class="cr-tile-note"><?= (int)$al['critical'] ?> <?= (int)$al['critical'] === 1 ? 'was' : 'were' ?> critical</span>
    <?php elseif (!$alertsRead): ?>
      <span class="mp-stat-val cr-na">Not available</span><span class="cr-tile-note">Couldn't read issues for this period</span>
    <?php else: ?>
      <span class="mp-stat-val cr-na">None recorded</span><span class="cr-tile-note">No issues recorded in this period</span>
    <?php endif; ?></div>
  <div class="mp-stat"><span class="mp-stat-label">Average time to fix</span>
    <?php if ($al['mttr_minutes'] !== null): ?>
      <span class="mp-stat-val cr-words"><?= e(cr_duration((float)$al['mttr_minutes'])) ?></span><span class="cr-tile-note">for issues that were resolved</span>
    <?php else: ?>
      <span class="mp-stat-val cr-na">Not available</span><span class="cr-tile-note"><?= $alertsRead ? 'no resolved issue to measure in this period' : 'Couldn\'t read issues for this period' ?></span>
    <?php endif; ?></div>
</div>

<section class="card">
  <h3>What we watched for</h3>
  <?php if (!$alertsRead): ?>
    <p class="cr-line">Couldn't read issues for this period. That is not the same as none.</p>
  <?php elseif ($al['opened'] === 0): ?>
    <p class="cr-line">No issues recorded in this period.</p>
  <?php else: ?>
  <p class="cr-line"><b><?= (int)$al['opened'] ?></b> opened · <b><?= (int)$al['critical'] ?></b> critical · <b><?= (int)$al['warning'] ?></b> warning · <b><?= (int)$al['resolved'] ?></b> resolved · <b><?= (int)$al['still_open'] ?></b> still open</p>
  <?php endif; ?>
  <?php if ($al['top_rules'] !== []): ?>
    <table class="grid mini">
      <thead><tr><th>Most frequent alerts</th><th>Count</th></tr></thead>
      <tbody>
      <?php foreach ($al['top_rules'] as $tr): ?>
        <tr><td><?= e(cr_rule_name((string)$tr['rule_key'])) ?></td><td class="muted small"><?= (int)$tr['count'] ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  <?php endif; ?>
  <p class="muted small">The average time to fix counts only issues that were resolved and have both a start and an end time<?= $al['mttr_minutes'] === null ? '; there were none in this period' : '' ?>.</p>
</section>

<section class="card">
  <h3>Updates</h3>
  <?php if (empty($pt['enabled'])): ?>
    <p class="muted small">Update reporting is not switched on, so no update figures are available
      (unavailable is not the same as compliant).</p>
  <?php elseif ($pt['reporting'] === 0): ?>
    <p class="muted small">No computer reported its update status in this period. Reporting may be off, or
      the computers have not scanned yet. This cannot tell those apart and is never proof that they are up to date.</p>
  <?php else: ?>
    <p class="cr-line"><b><?= $upToDate ?></b> up to date<?php if ($restartOwed > 0): ?> · <b><?= $restartOwed ?></b> with updates installed, restart needed<?php endif; ?> · <b><?= (int)$pt['devices_pending'] ?></b> with updates waiting · <b><?= (int)$pt['devices_critical'] ?></b> with critical updates waiting · <b><?= (int)$pt['reboot_pending'] ?></b> waiting for a restart</p>
    <p class="muted small"><?= (int)$pt['reporting'] ?> of <?= (int)$f['devices'] ?> computers reported their updates. On average they have <b><?= e($fmtN($pt['avg_compliance'], '%')) ?></b> of their updates installed.</p>
  <?php endif; ?>
</section>

<section class="card">
  <h3>Your computers</h3>
  <table class="grid mini cr-computers">
    <thead><tr><th>Computer</th><th>Site</th><th>Status</th><th>Updates waiting</th></tr></thead>
    <tbody>
    <?php foreach ($agents as $a): $aid = (int)$a['id']; $p = $patchFleet[$aid] ?? null; ?>
      <tr>
        <td><a href="agent.php?id=<?= $aid ?>"><?= e((string)($a['display_name'] ?: $a['hostname'])) ?></a></td>
        <td class="muted small"><?= e(trim((string)($a['site'] ?? '')) !== '' ? (string)$a['site'] : '—') ?></td>
        <td><?php if (!empty($a['_online'])): ?><span class="tag tag-done">Online</span><?php else: ?><span class="tag">Offline</span><?php endif; ?></td>
        <td class="muted small"><?= $p !== null ? (int)($p['pending_count'] ?? 0) : '—' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</section>

<?php /* What follows is for the person preparing the report: it is on the screen, closed, and never printed. */ ?>
<details class="cr-staff no-print">
  <summary>For staff: monitoring data, agent versions<?= $isStaff ? ' and suggestions' : '' ?></summary>
  <section class="card">
    <h3>Monitoring data received</h3>
    <?php if (!$cv['available']): ?>
      <p class="muted small">This figure is not available for this period: hourly summaries may be off,
        the reporting job unavailable, or nothing reported yet. Absence of telemetry is not proof of
        downtime (and cannot tell those causes apart).</p>
    <?php else: ?>
      <p class="cr-line"><b><?= e($fmtN($cv['pct'], '%')) ?></b> of the expected hourly readings arrived · <b><?= (int)$cv['devices_full'] ?></b> computers sent all · <b><?= (int)$cv['devices_partial'] ?></b> sent some · <b><?= (int)$cv['devices_none'] ?></b> sent none</p>
      <p class="muted small">This counts the hours in which a computer sent its readings, out of the
        <?= (int)$cv['expected_hours'] ?> hours in this period. It is not uptime: a computer added part-way through
        shows a lower figure without having been down.</p>
    <?php endif; ?>
  </section>
  <section class="card">
    <h3>Agent versions</h3>
    <p class="muted small">
      <?php $parts = []; foreach ($f['versions'] as $ver => $n) { $parts[] = e($ver) . ' × ' . (int)$n; } ?>
      <?= $parts !== [] ? implode(' · ', $parts) : '—' ?><?= $f['version_unknown'] > 0 ? ' · ' . (int)$f['version_unknown'] . ' not reported' : '' ?>
    </p>
    <p class="muted small">Created <span data-utc="<?= e(gmdate('Y-m-d H:i', $report['generated_ts'])) ?>"><?= e(gmdate('j M Y, H:i', $report['generated_ts'])) ?> UTC</span>.</p>
  </section>
  <?php if(in_array($user['role']??'', ['admin','tech'],true))mp_westy_opportunities_render($recommendations,$recommendationsUnavailable); ?>
</details>

<?php endif; ?>
</div>
<script>
  (function () {
    var b = document.getElementById('mp-print-btn');
    if (b) b.addEventListener('click', function () { window.print(); });
    // "Prepared" in the reader's own time zone and words: a date, no clock.
    var when = document.querySelector('[data-cr-date]');
    var at = when ? new Date(when.getAttribute('data-cr-date')) : null;
    if (at && !isNaN(at.getTime())) when.textContent = at.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
  })();
</script>
<?php layout_footer();
