<?php
/**
 * Updates: which computers are behind on Windows updates, at which client, and the plans that install them.
 *
 * Read side only. Every figure comes from one query, patch_compliance_report_or_null() (one row per
 * client, with its sites, including how many computers need a critical update). null means the read
 * failed, which is shown as a failure with a retry and never as an empty workspace.
 * Plans and rules load from patches_data.php and post to patches_action.php.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/client_filter.php';
enforce_https();
$user = require_login();
$csrf = csrf_token();
$isAdmin = ($user['role'] ?? '') === 'admin';
// The same roles the top bar offers "Add computer" to (lib/render.php).
$canAddComputer = in_array((string)($user['role'] ?? ''), ['admin', 'tech'], true);
$patchOn = patch_enabled();
$stopState = null;
$stopError = null;
if ($canAddComputer) {
    try {
        $stopState = patch_stop_display_state(db(), patch_stop_settings(db()));
    } catch (Throwable $e) {
        $stopError = 'Could not check automatic updates or blocked updates. Reload this page to check their status.';
    }
}

$report     = patch_compliance_report_or_null();
$loadFailed = $report === null;   // the query could not run: unknown, not "no computers"
$compliance = $report ?? [];
// The client filter (audit D, D12) narrows what this page shows to one client: its row, its totals.
// Plans and rules stay as they are (they load from patches_data.php and apply wherever they are aimed).
$clientFilter = mp_client_filter();
if ($clientFilter['client'] !== null) {
    $filterId = $clientFilter['client']['id'];
    $compliance = array_values(array_filter($compliance, static fn (array $c): bool => (int)$c['client_id'] === $filterId));
}

// Fleet totals from the rows already loaded.
$fDevices = 0; $fReporting = 0; $fCompliant = 0; $fReboots = 0;
foreach ($compliance as $c) {
    $fDevices   += (int)$c['devices'];  $fReporting += (int)$c['reporting']; $fCompliant += (int)$c['compliant'];
    $fReboots   += (int)$c['reboots'];
}
$fNotReporting = max(0, $fDevices - $fReporting);   // no update report yet: unknown, never counted as up to date
$fWaiting      = max(0, $fReporting - $fCompliant); // reported, and at least one update is waiting
$pctUpToDate   = $fDevices > 0 ? (int)floor($fCompliant * 100 / $fDevices) : 0;

// One row per client, worst first. A client is "up to date" only when every one of its computers has
// reported, nothing is waiting and no restart is owed; anything else, including silence, needs a look.
$clientRows = [];
foreach ($compliance as $c) {
    $c['_not_reporting'] = max(0, (int)$c['devices'] - (int)$c['reporting']);
    $c['_behind']        = max(0, (int)$c['devices'] - (int)$c['compliant']);
    $c['_state']         = ($c['_behind'] === 0 && (int)$c['reboots'] === 0 && (int)$c['critical'] === 0) ? 'ok' : 'needs';
    $c['_linked']        = (int)$c['client_id'] > 0;
    $c['_name']          = $c['_linked'] ? (string)$c['name'] : 'Not linked to a client yet';
    $c['_sites']         = [];
    foreach ($c['sites'] as $s) {
        if (count($c['sites']) <= 1 && $s['site'] === '(no site)') continue;
        $s['_name'] = $s['site'] === '(no site)' ? 'No site' : (string)$s['site'];
        $c['_sites'][] = $s;
    }
    $search = $c['_name'];
    foreach ($c['_sites'] as $s) $search .= ' ' . $s['_name'];
    $c['_search'] = mb_strtolower($search);
    $clientRows[] = $c;
}
usort($clientRows, static fn (array $a, array $b): int =>
    [(int)$b['critical'], (int)$b['pending'], $b['_behind']] <=> [(int)$a['critical'], (int)$a['pending'], $a['_behind']]
        ?: strcasecmp($a['_name'], $b['_name']));

// Computers (not updates) that need a critical update, counted by the same query as everything else.
$critComputers = 0; $critClients = 0; $critUnlinked = 0; $worstClient = '';
foreach ($clientRows as $c) {
    $n = (int)($c['critical_devices'] ?? 0);
    if ($n <= 0) continue;
    $critComputers += $n;
    if (!$c['_linked']) { $critUnlinked = $n; continue; }
    $critClients++;
    if ($worstClient === '') $worstClient = $c['_name'];
}

// Filter and search work without JavaScript through the query string; the script below makes them instant.
$show = in_array($_GET['show'] ?? '', ['needs', 'ok'], true) ? (string)$_GET['show'] : 'all';
$q    = mb_substr(trim((string)($_GET['q'] ?? '')), 0, 80);
$qKey = mb_strtolower($q);
// Three parts, all in the page: every client's status, the update plans and the update rules. ?tab=
// chooses the one shown, so a tab is a link that Back and a bookmark keep; the script shows a part
// itself when a button opens that part's editor (the page head's New update plan, a client row).
$tab = in_array($_GET['tab'] ?? '', ['plans', 'rules'], true) ? (string)$_GET['tab'] : 'status';
$counts = ['all' => count($clientRows), 'needs' => 0, 'ok' => 0];
$visible = 0;
foreach ($clientRows as $i => $c) {
    $counts[$c['_state']]++;
    $clientRows[$i]['_visible'] = ($show === 'all' || $c['_state'] === $show)
        && ($qKey === '' || mb_strpos($c['_search'], $qKey) !== false);
    if ($clientRows[$i]['_visible']) $visible++;
}

$pct = static fn ($v): string => rtrim(rtrim(number_format((float)$v, 1), '0'), '.') . '%';
$plural = static fn (int $n, string $one, string $many): string => $n . ' ' . ($n === 1 ? $one : $many);
/** One number cell; a zero is quiet, and critical is the only red. */
$num = static function (int $n, string $label, string $class = '', bool $critical = false): string {
    $inner = ($critical && $n > 0) ? '<span class="tag tag-sev-critical">' . $n . '</span>' : (string)$n;
    return '<td class="upd-num' . ($class !== '' ? ' ' . $class : '') . ($n === 0 ? ' upd-zero' : '') . '" data-label="' . e($label) . '">' . $inner . '</td>';
};
/** Up to date as a meter with the count beside it, and the average installed share as text beneath. */
$meter = static function (array $r) use ($pct): string {
    $devices = max(1, (int)$r['devices']); $ok = min($devices, (int)$r['compliant']);
    $avg = ($r['avg_compliance'] ?? null) === null
        ? 'No average yet'
        : e($pct($r['avg_compliance'])) . ' of updates installed, on average';
    return '<td class="upd-cell-meter" data-label="Up to date">'
        . '<div class="upd-uptodate"><progress class="upd-meter" max="' . $devices . '" value="' . $ok . '" aria-hidden="true"></progress>'
        . '<span>' . $ok . ' of ' . (int)$r['devices'] . '</span></div>'
        . '<div class="upd-avg">' . $avg . '</div></td>';
};

layout_header('Updates', $user);
?>
<link rel="stylesheet" href="assets/css/updates.css?v=<?= e(MP_ASSET_VER) ?>-updates11">
<div class="updates-page">
<?php mp_page_head('Updates', [
    'summary' => 'See which computers are behind on updates and get them installed.',
    'class'   => 'upd-head',
    // The client filter (audit D, D12): which client the Status part shows, or a picker. Plans and rules
    // are not filtered (each applies wherever it is aimed), and the head says so.
    'note'    => static function () use ($clientFilter, $tab, $show, $q): void {
        // The chip, the address it writes and the picker keep the page's own choices: its tab, which rows
        // it shows and its search.
        echo mp_client_filter_chip($clientFilter, 'patches.php', ['tab' => $tab === 'status' ? '' : $tab, 'show' => $show === 'all' ? '' : $show, 'q' => $q]);
        if ($clientFilter['client'] !== null) {
            echo '<p class="muted small" data-client-filter-note>Plans and update rules are shown for every client: each applies wherever it is aimed.</p>';
        }
    },
    'actions' => static function () use ($isAdmin, $user): void { ?>
    <a class="btn-ghost" href="patches_export.php" title="Download these figures as a spreadsheet (CSV)">Export CSV</a>
    <?php if ($isAdmin): ?><button type="button" class="btn-primary" id="ro-add">New update plan</button><?php endif; ?>
    <?= mp_help_link($user, 'mp-updates-status') ?>
<?php },
]); ?>
<?= mp_tabs('Updates', mp_tab_family('updates', $user), $tab) ?>

<?php if ($stopError !== null): ?>
  <div class="upd-callout is-caution" role="alert"><div><?= e($stopError) ?></div></div>
<?php elseif ($stopState !== null): ?>
  <section class="upd-callout" id="upd-controls" aria-labelledby="upd-stop-title"
           data-state="<?= e(json_encode($stopState, JSON_THROW_ON_ERROR)) ?>">
    <div>
      <strong id="upd-stop-title">Automatic updates for all computers</strong>
      <p id="upd-stop-help">Stop covers Milepost update plans, Westy’s Windows update installs and the restarts that finish them.
        Nothing new starts until an administrator resumes updates.</p>
      <details class="mp-adv">
        <summary>What can still run?</summary>
        <p>Stop cancels queued work across all clients, including computers without a client. Work already sent can finish.
          Windows can still update itself. The manual Restart button still works. Administrators can still start a manual install
          of an unblocked update. Stop also leaves scripts and other software installs alone.</p>
      </details>
      <details class="mp-adv">
        <summary>Block a Windows update</summary>
        <p>Blocking a KB prevents Milepost from installing that number. A replacement with a new number is not blocked.
          Windows can still install the update itself.</p>
        <form id="upd-block-form" class="rule-editor-row" method="post" action="patch_stop_action.php">
          <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
          <input type="hidden" name="action" value="block">
          <label>Update number<input id="upd-block-kb" name="kb" required placeholder="KB1234567 or 1234567"></label>
          <label>Note (optional)<input id="upd-block-note" name="note" maxlength="255"></label>
          <button class="btn-sm btn-ghost" id="upd-block-submit" type="submit">Block update</button>
        </form>
      </details>
      <div id="upd-block-list"></div>
      <div id="upd-live-work"></div>
      <div id="upd-stop-result" role="status" aria-live="polite"></div>
    </div>
    <button id="upd-stop-toggle" class="btn-sm btn-danger" type="button" aria-describedby="upd-stop-help" hidden>Stop all updates</button>
  </section>
<?php endif; ?>

<?php if (!$patchOn): ?>
  <div class="upd-callout" data-upd-off>
    <div>
      <strong>Update management is turned off.</strong>
      <p>Nothing is scanned or installed.</p>
      <?php if ($isAdmin): ?>
      <details class="mp-adv"><summary>Administrator details</summary>
        <p>Turn on <code>patch.enabled</code> in <code>config.php</code> to scan computers and run update plans.</p>
      </details>
      <?php endif; ?>
    </div>
  </div>
<?php endif; ?>

<div class="upd-panel" data-tab-panel="status"<?= $tab === 'status' ? '' : ' hidden' ?>>
<?php if ($loadFailed): ?>
  <div class="upd-callout is-caution" role="alert" data-upd-report-failed>
    <div>
      <strong>Update figures could not be loaded.</strong>
      <p>Milepost could not read which computers are behind just now. Nothing here says they are up to date. Check your connection and try again.</p>
    </div>
    <a class="btn-sm btn-ghost" href="patches.php<?= e(($show !== 'all' || $q !== '') ? '?' . http_build_query(array_filter(['show' => $show !== 'all' ? $show : null, 'q' => $q !== '' ? $q : null], static fn ($v) => $v !== null)) : '') ?>">Try again</a>
  </div>
<?php elseif ($fDevices === 0): ?>
  <div class="mp-empty upd-empty" data-upd-empty>
    <span class="mp-empty-ico" aria-hidden="true"><?= mp_nav_icon('updates') ?></span>
    <strong>No computers yet</strong>
    <p>Updates appear here once a computer is connected.</p>
    <?php if ($canAddComputer): ?><a class="btn-ghost" href="deploy.php">Add computer</a><?php endif; ?>
  </div>
<?php else: ?>
  <div class="mp-cards upd-tiles" data-upd-tiles>
    <div class="mp-stat" data-upd-tile="up-to-date">
      <span class="mp-stat-label">Up to date</span>
      <span class="mp-stat-val"><?= $pctUpToDate ?>%</span>
      <progress class="upd-meter" max="<?= $fDevices ?>" value="<?= $fCompliant ?>" aria-hidden="true"></progress>
      <span class="upd-tile-note"><?= $fCompliant ?> of <?= e($plural($fDevices, 'computer', 'computers')) ?> have nothing waiting to install. A restart may still be owed.</span>
    </div>
    <div class="mp-stat" data-upd-tile="critical">
      <span class="mp-stat-label">Critical updates</span>
      <?php if ($critComputers === 0): ?>
        <span class="mp-stat-val">0</span>
        <span class="upd-tile-note"><?= $fReporting === 0 ? 'No update report yet' : 'None waiting on computers that have reported' ?></span>
      <?php else: ?>
        <span class="mp-stat-val"><?= $critComputers ?> <small><?= $critComputers === 1 ? 'computer' : 'computers' ?></small></span>
        <span class="upd-tile-note"><?php
          if ($critClients > 0) echo 'at ' . e($plural($critClients, 'client', 'clients')) . ($critUnlinked > 0 ? ', and ' . $critUnlinked . ' not linked to a client' : '');
          else echo 'not linked to a client';
        ?></span>
      <?php endif; ?>
    </div>
    <div class="mp-stat" data-upd-tile="restart">
      <span class="mp-stat-label">Waiting to restart</span>
      <span class="mp-stat-val"><?= $fReboots ?></span>
      <span class="upd-tile-note"><?= $fReboots > 0 ? 'A restart finishes their updates' : 'No restart is owed' ?></span>
    </div>
    <div class="mp-stat" data-upd-tile="not-reporting">
      <span class="mp-stat-label">Not reporting</span>
      <span class="mp-stat-val"><?= $fNotReporting ?></span>
      <span class="upd-tile-note"><?= $fNotReporting > 0 ? 'No update report yet, so their state is not known' : 'Every computer has sent an update report' ?></span>
    </div>
  </div>

  <?php
  // One line, and only when something needs saying. Critical keeps red; waiting is amber.
  $showThem = ($show !== 'needs' || $q !== '')
      ? '<a class="btn-sm btn-ghost" href="patches.php?show=needs" data-upd-filter="needs" data-upd-jump>Show them</a>' : '';
  if ($critComputers > 0): ?>
    <div class="upd-callout is-urgent" data-upd-callout="critical">
      <div>
        <strong><?= e($plural($critComputers, 'computer needs', 'computers need')) ?> critical security updates.</strong>
        <?php if ($worstClient !== ''): ?>
          <p>Start with <?= e($worstClient) ?>.</p>
        <?php else: ?>
          <p>They are not linked to a client. Link them so an update plan can reach them.</p>
        <?php endif; ?>
      </div>
      <?= $showThem ?>
    </div>
  <?php elseif ($fWaiting > 0): ?>
    <div class="upd-callout is-caution" data-upd-callout="waiting">
      <div>
        <strong><?= e($plural($fWaiting, 'computer has', 'computers have')) ?> updates waiting to install.</strong>
        <p>None of them is critical.</p>
      </div>
      <?= $showThem ?>
    </div>
  <?php elseif ($fReboots > 0): ?>
    <div class="upd-callout is-caution" data-upd-callout="restart">
      <div>
        <strong><?= e($plural($fReboots, 'computer needs', 'computers need')) ?> a restart to finish updating.</strong>
        <p>Nothing else is waiting.</p>
      </div>
      <?= $showThem ?>
    </div>
  <?php elseif ($fReporting === 0): ?>
    <div class="upd-callout" data-upd-callout="no-reports">
      <div>
        <strong>Waiting for the first update reports.</strong>
        <p>No computer has reported its update status yet, so nothing here is counted as up to date.</p>
      </div>
    </div>
  <?php endif; ?>

  <div class="upd-toolbar" id="upd-toolbar">
    <div class="seg" role="group" aria-label="Show clients">
      <?php foreach (['all' => 'All clients', 'needs' => 'Needs updates', 'ok' => 'Up to date'] as $key => $label): ?>
        <a class="seg-btn<?= $show === $key ? ' is-on' : '' ?>" href="patches.php<?= $key === 'all' ? '' : '?show=' . $key ?>" data-upd-filter="<?= $key ?>"<?= $show === $key ? ' aria-current="true"' : '' ?>><?= $label ?> <small><?= (int)$counts[$key] ?></small></a>
      <?php endforeach; ?>
    </div>
    <form class="upd-search" method="get" action="patches.php" role="search" id="upd-search">
      <?php if ($show !== 'all'): ?><input type="hidden" name="show" value="<?= e($show) ?>"><?php endif; ?>
      <input type="search" name="q" id="upd-q" value="<?= e($q) ?>" maxlength="80" placeholder="Search clients" aria-label="Search clients and sites">
    </form>
  </div>

  <div class="upd-fit">
  <div class="upd-table-wrap" id="upd-table-wrap"<?= $visible === 0 ? ' hidden' : '' ?>>
  <table class="grid upd-table" id="upd-clients">
    <thead><tr>
      <th scope="col">Client and site</th>
      <th scope="col" title="Computers with nothing waiting to install, out of all computers. A restart may still be owed.">Up to date</th>
      <th scope="col" class="upd-num" title="Urgent security updates waiting to install">Critical</th>
      <th scope="col" class="upd-num" title="All updates waiting to install">Waiting</th>
      <th scope="col" class="upd-num" title="Computers that need a restart to finish updating">Restart</th>
      <th scope="col" class="upd-num" title="Computers that have not sent an update report yet">Not reporting</th>
      <th scope="col" class="upd-num upd-col-apps" title="Updates waiting for apps that are not from Microsoft, such as Chrome and Zoom">App updates</th>
      <th scope="col"><span class="upd-sr">Next step</span></th>
    </tr></thead>
    <?php foreach ($clientRows as $c): $cid = (int)$c['client_id']; ?>
    <tbody data-upd-client data-state="<?= $c['_state'] ?>" data-search="<?= e($c['_search']) ?>"<?= $c['_visible'] ? '' : ' hidden' ?>>
      <tr>
        <th scope="row"><?php if ($c['_linked']): ?><a href="client.php?id=<?= $cid ?>" title="Open this client and its computers"><?= e($c['_name']) ?></a><?php else: ?><?= e($c['_name']) ?><?php endif; ?></th>
        <?= $meter($c) ?>
        <?= $num((int)$c['critical'], 'Critical', '', true) ?>
        <?= $num((int)$c['pending'], 'Waiting') ?>
        <?= $num((int)$c['reboots'], 'Restart') ?>
        <?= $num($c['_not_reporting'], 'Not reporting') ?>
        <?= $num((int)$c['app_updates'], 'App updates', 'upd-col-apps') ?>
        <td class="upd-act"><?php
          if ($c['_state'] === 'ok') {
              echo '<span class="tag tag-done">Up to date</span>';
          } elseif ($isAdmin && $c['_linked'] && (int)$c['pending'] > 0) {
              echo '<button type="button" class="btn-sm btn-ghost" data-upd-plan="' . $cid . '" data-upd-plan-name="' . e($c['_name']) . '">Update this client</button>';
          } elseif ((int)$c['pending'] > 0) {
              echo '<span class="tag tag-sev-warning">Needs updates</span>';
          } elseif ((int)$c['reboots'] > 0) {
              echo '<span class="tag tag-sev-warning">Restart needed</span>';
          } else {
              echo '<span class="tag">Not reporting</span>';
          }
        ?></td>
      </tr>
      <?php foreach ($c['_sites'] as $s): ?>
      <tr class="upd-site">
        <th scope="row"><?= e($s['_name']) ?></th>
        <?= $meter($s) ?>
        <?= $num((int)$s['critical'], 'Critical') ?>
        <?= $num((int)$s['pending'], 'Waiting') ?>
        <?= $num((int)$s['reboots'], 'Restart') ?>
        <?= $num(max(0, (int)$s['devices'] - (int)$s['reporting']), 'Not reporting') ?>
        <?= $num((int)$s['app_updates'], 'App updates', 'upd-col-apps') ?>
        <td class="upd-act"></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
    <?php endforeach; ?>
  </table>
  </div>
  </div>
  <p class="upd-none" id="upd-none"<?= $visible === 0 ? '' : ' hidden' ?>>No clients match. <a href="patches.php" data-upd-reset>Show all clients</a></p>
<?php endif; ?>
</div>

<div class="upd-panel" data-tab-panel="plans"<?= $tab === 'plans' ? '' : ' hidden' ?>>
<section class="card" id="deploy-plans">
  <div class="card-head"><h3>Update plans</h3></div>
  <p class="muted small upd-plans-intro">A plan runs the stages you include, starting with Test computers if selected.
     In each stage, Windows updates install as soon as each computer is online. App upgrades and restarts wait for a maintenance window.
     Only confirmed Windows workstations can restart automatically. A person restarts Windows Server computers.
     It moves on by itself when things look healthy and stops if too many computers fail. Each computer's stage is set in <a href="patches.php?tab=rules">Update rules</a>.</p>
  <div class="upd-callout is-caution" id="upd-load-error" role="alert" hidden>
    <div>
      <strong id="upd-load-error-title">Update plans could not be loaded.</strong>
      <p id="upd-load-error-text">Check your connection and try again.</p>
    </div>
    <button type="button" class="btn-sm btn-ghost" id="upd-retry">Try again</button>
  </div>
  <p class="alert" id="ro-result" role="status" hidden></p>
  <div id="ro-schedule-list"></div>
  <div id="ro-list"><div class="upd-skel-rows" aria-hidden="true"><span class="mp-skel"></span><span class="mp-skel"></span><span class="mp-skel"></span></div></div>

  <?php if ($isAdmin): ?>
  <form id="ro-editor" class="rule-editor" hidden>
    <h4 class="upd-form-title">New update plan</h4>
    <div class="upd-step" role="group" aria-labelledby="ro-step-1">
      <h5 class="upd-step-title" id="ro-step-1"><span class="upd-step-n" aria-hidden="true">1</span> Which computers</h5>
      <div class="rule-editor-row">
        <label>Name<input id="ro-name" placeholder="July security updates"></label>
        <label>Applies to
          <select id="ro-scope-type"><option value="global">All computers</option><option value="client">Client</option><option value="site">Site</option><option value="group">Group</option><option value="device">Computer</option></select>
        </label>
        <label id="ro-target-wrap" hidden>Target<select id="ro-scope-id"></select></label>
      </div>
    </div>
    <div class="upd-step" role="group" aria-labelledby="ro-step-2">
      <h5 class="upd-step-title" id="ro-step-2"><span class="upd-step-n" aria-hidden="true">2</span> When</h5>
      <div class="rule-editor-row">
        <label>Run<select id="ro-recurrence"><option value="once">One time</option><option value="monthly">Every month</option><option value="weekly">Every week</option><option value="daily">Every day</option></select></label>
        <label id="ro-at-wrap" hidden>Time in the client's update time zone<input type="time" id="ro-at" value="03:00"><span class="upd-local-hint" id="ro-at-local">Use UTC for clients without a time zone and for all-computer plans.</span></label>
        <label id="ro-dow-wrap" hidden>Day<select id="ro-dow"><option value="0">Sunday</option><option value="1">Monday</option><option value="2">Tuesday</option><option value="3">Wednesday</option><option value="4">Thursday</option><option value="5">Friday</option><option value="6">Saturday</option></select></label>
        <label id="ro-dom-wrap" hidden>Day of month<input type="number" id="ro-dom" value="1" min="1" max="28"></label>
        <label>Restart during<select id="ro-window"><option value="">Any maintenance window for the computer</option></select></label>
        <a class="upd-form-link" href="alerts.php">Set maintenance windows</a>
      </div>
      <div id="ro-window-warn" class="alert alert-info" hidden>Windows updates will install, but app upgrades and restarts wait until a maintenance window is set. A person must restart servers and unconfirmed workstations even in a window.</div>
    </div>
    <div class="upd-step" role="group" aria-labelledby="ro-step-3">
      <h5 class="upd-step-title" id="ro-step-3"><span class="upd-step-n" aria-hidden="true">3</span> How carefully</h5>
      <?php /* A stage reaches only the computers whose own stage is exactly that one (patch_ring_agents). Each
               choice therefore names the stages it runs and says which computers it leaves out. */ ?>
      <label class="chk upd-preset"><input type="radio" name="ro-preset" class="ro-preset" value="staged" checked> <span>Test computers, then Everyone<small>Computers set to Test computers go first. Computers set to Everyone follow once those look healthy. Computers set to Early group are not updated by this plan.</small></span></label>
      <label class="chk upd-preset"><input type="radio" name="ro-preset" class="ro-preset" value="full"> <span>Test computers, then Early group, then Everyone<small>All three stages in turn. Computers set to Servers or Skip are left out.</small></span></label>
      <label class="chk upd-preset"><input type="radio" name="ro-preset" class="ro-preset" value="all"> <span>The Everyone stage only<small>One stage, with no test first. Computers set to Test computers or Early group are not updated by this plan.</small></span></label>
      <p class="muted small upd-safety-line">By default, the plan waits 1 day between stages. It stops when two or more computers fail and they make up at least 20% of a stage or of the whole plan. One failed computer never stops it at this setting.</p>
      <details class="upd-safety">
        <summary>Show safety settings</summary>
        <div class="rule-editor-row">
          <label class="chk"><input type="checkbox" class="ro-ring" value="canary" checked> Test computers</label>
          <label class="chk"><input type="checkbox" class="ro-ring" value="early"> Early group</label>
          <label class="chk"><input type="checkbox" class="ro-ring" value="broad" checked> Everyone</label>
          <label class="chk" id="ro-server-wrap"><input type="checkbox" class="ro-ring" value="server" id="ro-server"> Servers</label>
          <label>Wait this long between stages<select id="ro-advance"><option value="60">1 hour</option><option value="240">4 hours</option><option value="1440" selected>1 day</option><option value="4320">3 days</option></select></label>
          <label>Stop the plan when two or more computers fail and they are at least this share of a stage or of the whole plan (%). Unless set to 0, one failed computer never stops the plan. 0 = stop on any failure.<input type="number" id="ro-maxfail" class="upd-narrow" value="20" step="1"></label>
        </div>
        <p class="muted small">A plan updates only the computers whose stage is one of the stages ticked here. Workstations start in Everyone. Windows Server computers use Servers unless set to Skip.</p>
      </details>
    </div>
    <div class="rule-editor-actions">
      <button type="submit" class="btn-sm btn-primary">Create plan</button>
      <button type="button" class="btn-sm btn-ghost" id="ro-cancel">Cancel</button>
      <span class="muted small" id="ro-msg"></span>
    </div>
  </form>
  <?php endif; ?>
</section>
</div>

<div class="upd-panel" data-tab-panel="rules"<?= $tab === 'rules' ? '' : ' hidden' ?>>
<section class="card" id="update-rules">
  <div class="card-head">
    <h3>Update rules</h3>
    <?php if ($isAdmin): ?><button type="button" class="btn-sm btn-ghost" id="pr-add">Add rule</button><?php endif; ?>
  </div>
  <p class="muted small">Set which stage each computer is in, which kinds of updates install automatically, and how restarts are handled.
     A rule for one computer beats a rule for its group, site or client. Without a rule, workstations use <b>Everyone</b>. Windows Server computers use <b>Servers</b> and wait for an admin to start their plan. A person restarts them.
     By default, workstations install <b>Security and Critical</b> updates and restart <b>only if needed, during a maintenance window</b>. Milepost restarts a computer by itself only when it is sure it is a Windows 10 or 11 workstation. Otherwise a person restarts it.</p>
  <div id="pr-list"><div class="upd-skel-rows" aria-hidden="true"><span class="mp-skel"></span><span class="mp-skel"></span><span class="mp-skel"></span></div></div>

  <?php if ($isAdmin): ?>
  <form id="pr-editor" class="rule-editor" hidden>
    <input type="hidden" id="pr-policy-id" value="">
    <div class="rule-editor-row">
      <label>Name<input id="pr-name" placeholder="optional"></label>
      <label>Applies to
        <select id="pr-scope-type"><option value="global">All computers</option><option value="client">Client</option><option value="site">Site</option><option value="group">Group</option><option value="device">Computer</option></select>
      </label>
      <label id="pr-target-wrap" hidden>Target<select id="pr-scope-id"></select></label>
      <label>Stage<select id="pr-ring"><option value="canary">Test computers</option><option value="early">Early group</option><option value="broad">Everyone</option><option value="server">Servers: monthly, an admin starts it</option><option value="exclude">Skip</option></select></label>
      <label class="chk"><input type="checkbox" id="pr-enabled" checked> Enabled</label>
    </div>
    <div class="rule-editor-row">
      <label>Which kinds of updates install automatically
        <span class="row-actions">
          <?php foreach (['SecurityUpdates'=>'Security','CriticalUpdates'=>'Critical','UpdateRollups'=>'Rollups','Updates'=>'Updates','Drivers'=>'Drivers','FeaturePacks'=>'Feature'] as $k=>$lbl): ?>
            <label class="chk"><input type="checkbox" class="pr-auto" value="<?= e($k) ?>"> <?= e($lbl) ?></label>
          <?php endforeach; ?>
        </span>
      </label>
    </div>
    <div class="rule-editor-row">
      <label>Workstation restart<select id="pr-reboot"><option value="if_required">Restart only if needed</option><option value="never">Never restart (just report)</option><option value="force">Restart in a maintenance window</option></select></label>
      <p class="muted small"><b>Windows Server or unconfirmed workstation</b> &mdash; Milepost installs; a person restarts.</p>
      <label>Wait before restart (min)<input type="number" id="pr-grace" class="upd-narrow" value="60" step="1"></label>
    </div>
    <p class="muted small">Milepost restarts a computer by itself only when it is sure it is a Windows 10 or 11 workstation. Otherwise a person restarts it. Restarts happen during a maintenance window, after the wait period. People always get a 5-minute warning.</p>
    <div class="rule-editor-row">
      <label class="chk"><input type="checkbox" id="pr-winget"> Also update non-Microsoft apps (Chrome, Zoom, etc.) during plans</label>
    </div>
    <div class="rule-editor-actions">
      <button type="submit" class="btn-sm btn-primary">Save rule</button>
      <button type="button" class="btn-sm btn-ghost" id="pr-cancel">Cancel</button>
      <span class="muted small" id="pr-msg"></span>
    </div>
  </form>
  <?php endif; ?>
</section>
</div>
</div>

<script>
(function () {
  const CSRF = <?= json_encode($csrf) ?>, ADMIN = <?= $isAdmin ? 'true' : 'false' ?>;
  let data = { rollouts: [], schedules: [], rules: [], scopes: {}, windows: [] };
  let loadedOnce = false;
  let curShow = <?= json_encode($show) ?>;
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const n = document.createElement(t); if (c) n.className = c; if (x !== undefined && x !== null) n.textContent = x; return n; };
  const btn = (l, c, f) => { const b = el('button', c, l); b.type = 'button'; b.addEventListener('click', f); return b; };
  // Asks in the shared in-page dialog (assets/js/confirm.js); runs then() only on its own yes button.
  const ask = (q, then) => window.mpConfirm(q).then((yes) => { if (yes) then(); });
  // What a finished action reports, in the page instead of a browser box.
  const report = (ok, text) => { const n = $('ro-result'); if (!n) return; n.className = 'alert ' + (ok ? 'alert-ok' : 'alert-warning'); n.textContent = text; n.hidden = false; };
  const calm = () => { const m = document.documentElement.getAttribute('data-motion'); return m === 'reduce' || m === 'reduced' || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches); };
  const reveal = (node) => node.scrollIntoView({ behavior: calm() ? 'auto' : 'smooth', block: 'center' });

  async function post(p) {
    p.csrf = CSRF;
    const r = await fetch('patches_action.php', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(p) });
    const reply = await r.json().catch(() => ({ ok: false }));
    if (reply.warning) report(false, reply.warning);
    return reply;
  }

  function updateControls(panel) {
    const toggle = $('upd-stop-toggle'), submit = $('upd-block-submit'), result = $('upd-stop-result');
    const list = $('upd-block-list'), kb = $('upd-block-kb'), note = $('upd-block-note');
    let stopped, lastSettings, saving = false, revision = 0;
    function line(container, message, computers) {
      const row = container.appendChild(el('p', '', message));
      for (const id of computers) {
        const link = row.appendChild(el('a', '', ' Computer #' + id));
        link.href = 'agent.php?id=' + id;
      }
    }
    function render(state) {
      const settings = JSON.stringify([state.stopped_at, state.stopped_by, state.blocks]);
      if (settings !== lastSettings) result.textContent = '';
      lastSettings = settings;
      stopped = state.stopped_at !== null;
      panel.classList.toggle('is-caution', stopped);
      $('upd-stop-title').textContent = stopped
        ? 'Automatic updates stopped by ' + state.stopped_name + ' on ' + state.stopped_at + ' UTC.' + (ADMIN ? '' : ' Only an administrator can resume them.')
        : 'Automatic updates for all computers';
      toggle.hidden = stopped && !ADMIN;
      toggle.className = stopped ? 'btn-sm btn-primary' : 'btn-sm btn-danger';
      toggle.textContent = stopped ? 'Resume updates' : 'Stop all updates';
      list.replaceChildren();
      const blocks = Object.values(state.blocks);
      list.appendChild(el('p', 'small', blocks.length ? 'Blocked updates (' + blocks.length + ')' : 'No blocked updates.'));
      for (const entry of blocks) {
        const row = list.appendChild(el('div', 'upd-head-actions'));
        row.appendChild(el('span', '', entry.kb + ' blocked by ' + entry.by_name + ' on ' + entry.at + ' UTC.' + (entry.note ? ' ' + entry.note : '')));
        if (ADMIN) row.appendChild(btn('Unblock ' + entry.kb, 'btn-sm btn-ghost', () => send({ action: 'unblock', kb: entry.kb })));
      }
      const live = $('upd-live-work');
      live.replaceChildren();
      if (!stopped) return;
      if (!state.live) {
        live.textContent = 'Milepost could not check which computers are still working.';
        return;
      }
      const { installs_running: installs, restarts_handed_off: restarts } = state.live;
      if (installs.length) line(live, 'Still installing. Milepost will not restart these computers for updates while stopped.', installs);
      if (restarts.length) line(live, 'Restart already sent and not yet finished.', restarts);
    }
    function reportJobs(reply, action) {
      const ids = reply.computer_ids;
      line(result, reply.installs + (reply.installs === 1 ? ' install' : ' installs') + ' cancelled.', ids.installs);
      line(result, reply.restarts + (reply.restarts === 1 ? ' restart' : ' restarts') + ' cancelled.', ids.restarts);
      if (action === 'stop' && stopped && reply.state.live) return;
      const n = ids.installs_running.length;
      if (n) line(result, n + (n === 1 ? ' computer had' : ' computers had') + ' already started installing. '
        + 'The work can finish. Milepost will not restart ' + (n === 1 ? 'it' : 'them') + ' for this work while the stop or block is in place.', ids.installs_running);
      if (reply.restarts_handed_off) line(result, reply.restarts_handed_off + (reply.restarts_handed_off === 1 ? ' restart was' : ' restarts were')
        + ' already sent and cannot be recalled.', ids.restarts_handed_off);
    }
    async function send(fields) {
      if (saving) return;
      revision++;
      saving = toggle.disabled = submit.disabled = true;
      result.textContent = 'Saving…';
      try {
        const response = await fetch('patch_stop_action.php', { method: 'POST', body: new URLSearchParams({ ...fields, csrf: CSRF }) });
        const reply = await response.json();
        if (!response.ok || !reply.ok) {
          result.textContent = reply.error || 'Change not confirmed. Reload to check the current settings.';
          return;
        }
        render(reply.state);
        result.textContent = reply.warning || {
          stop: 'Automatic updates stopped.', resume: 'Stop lifted. Eligible plans can continue on the next check.',
          block: 'Update blocked.', unblock: 'Update unblocked. Eligible plans can continue on the next check.'
        }[fields.action];
        if (reply.cancellation_failed) result.appendChild(btn('Retry cancellation', 'btn-sm btn-ghost', () => send(fields)));
        if (reply.computer_ids) reportJobs(reply, fields.action);
        if (fields.action === 'block') kb.value = note.value = '';
      } catch {
        result.textContent = 'Change not confirmed. Reload to check the current settings.';
      } finally {
        revision++;
        saving = toggle.disabled = submit.disabled = false;
      }
    }
    toggle.addEventListener('click', () => send({ action: stopped ? 'resume' : 'stop' }));
    $('upd-block-form').addEventListener('submit', event => {
      event.preventDefault();
      return send({ action: 'block', kb: kb.value, note: note.value });
    });
    render(JSON.parse(panel.getAttribute('data-state')));
    return (state, previous = revision) => {
      if (state === undefined) return revision;
      if (!saving && state && previous === revision) render(state);
    };
  }
  const refreshControls = $('upd-controls') ? updateControls($('upd-controls')) : () => {};

  // Loading rows are only ever a waiting state: a failed request replaces them with a message and a retry.
  function skeleton(id) {
    const w = $(id); if (!w) return; w.textContent = '';
    const box = el('div', 'upd-skel-rows'); box.setAttribute('aria-hidden', 'true');
    for (let i = 0; i < 3; i++) box.appendChild(el('span', 'mp-skel'));
    w.appendChild(box);
  }
  function showLoadError(on) {
    const box = $('upd-load-error'); if (!box) return;
    box.hidden = !on;
    if (!on) return;
    $('upd-load-error-title').textContent = loadedOnce ? 'Update plans could not be refreshed.' : 'Update plans could not be loaded.';
    $('upd-load-error-text').textContent = loadedOnce ? 'You are seeing the last list that loaded. Check your connection and try again.' : 'Check your connection and try again.';
    if (!loadedOnce) {
      $('ro-list').textContent = '';
      // The rules are a tab of their own, so they say so there too, with the same Try again.
      const pr = $('pr-list'); pr.textContent = '';
      const said = pr.appendChild(el('p', 'muted small', 'Update rules could not be loaded. Check your connection and try again. '));
      said.appendChild(btn('Try again', 'btn-sm btn-ghost', retry));
    }
  }
  async function load() {
    const controlsVersion = refreshControls();
    try {
      const r = await fetch('patches_data.php', { headers: { 'Accept': 'application/json' } });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const next = await r.json();
      if (!next || next.ok !== true || !Array.isArray(next.rollouts)) throw new Error('Unexpected reply');
      data = next; loadedOnce = true; showLoadError(false);
      refreshControls(next.update_controls, controlsVersion);
      renderSchedules(); renderRollouts(); renderRules(); fillScopeSelects();
    } catch (e) { showLoadError(true); }
  }
  function retry() {
    if (!loadedOnce) { skeleton('ro-list'); skeleton('pr-list'); }
    showLoadError(false);
    load();
  }
  $('upd-retry').addEventListener('click', retry);

  const RO_STATUS_TAG = { running: 'tag-sev-info', paused: 'tag-st-acked', halted: 'tag-sev-critical', completed: 'tag-st-resolved', draft: 'tag-st-acked' };
  // Display-only labels — the underlying stage/reboot/classification values sent to the server are unchanged.
  const STAGE = { canary: 'Test computers', early: 'Early group', broad: 'Everyone', server: 'Servers', exclude: 'Skip' };
  // a stage Milepost has no name for is shown by its own name and marked, so it never reads as a built-in one
  const stageLbl = (s) => STAGE[s] || (s ? String(s).charAt(0).toUpperCase() + String(s).slice(1).replace(/_/g, ' ') + ' (custom stage)' : '—');
  const REBOOT = { if_required: 'Restart only if needed', never: 'Never restart', force: 'Restart in a maintenance window' };
  const DOW = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const CLS = { SecurityUpdates: 'Security', CriticalUpdates: 'Critical', UpdateRollups: 'Rollups', Updates: 'Updates', Drivers: 'Drivers', FeaturePacks: 'Feature' };
  // Run history and verified occurrences arrive as UTC timestamps.
  const localStamp = (utc) => { if (!utc) return 'Never'; const d = new Date(String(utc).replace(' ', 'T') + 'Z'); return isNaN(d.getTime()) ? String(utc) : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }); };
  const onOff = (on) => el('span', on ? 'tag tag-done' : 'tag', on ? 'On' : 'Off');

  function renderRollouts() {
    // Display-only words for the stored plan status. "Held for health" is its own tag, below.
    const STATUS = { running: 'Running', draft: 'Not started', paused: 'Paused', halted: 'Stopped', completed: 'Finished' };
    const previousPanels = new Map(waitingPanels);
    waitingPanels.clear();
    const w = $('ro-list'); w.textContent = '';
    if (!data.rollouts.length) {
      const em = el('div', 'mp-empty');
      em.appendChild(el('b', null, 'No update plans yet.'));
      em.appendChild(el('span', 'muted small', ADMIN ? ' Use "New update plan" at the top of this page, or "Update this client" on a row, to install updates in stages.' : ' An administrator can create one to install updates in stages.'));
      w.appendChild(em); return;
    }
    const tb = el('table', 'grid mini upd-stack upd-t-plans'), th = el('thead'), htr = el('tr');
    ['Plan', 'Applies to', 'Stage', 'Status', 'Progress', ''].forEach(h => htr.appendChild(el('th', null, h)));
    th.appendChild(htr); tb.appendChild(th);
    const body = el('tbody');
    for (const ro of data.rollouts) {
      const tr = el('tr');
      const name = el('td', null, ro.name);
      if (ro.ai_drafted) {
        name.appendChild(el('div', 'muted small', ro.status === 'draft'
          ? 'Drafted by the Update Planner. Review it and press Start when ready.' : 'Drafted by the Update Planner.'));
        const rings = ro.ring_order || [];
        if (ro.status === 'draft' && rings.length === 1 && rings[0] === 'server') {
          name.appendChild(el('div', 'muted small', 'This plan updates servers only.'));
        } else if (ro.status === 'draft' && rings.length && !rings.includes('canary')) {
          const first = rings.length === 1 ? 'All computers in this plan update in the first stage.'
            : 'This plan updates ' + rings.map(stageLbl).join(', then ') + '.';
          name.appendChild(el('div', 'muted small', 'No test computer is set for this client. ' + first));
        }
      }
      if (ro.review_classes) name.appendChild(el('div', 'muted small', 'Includes driver or feature updates. Check these before starting.'));
      tr.appendChild(name);
      tr.appendChild(el('td', 'muted', ro.scope_label));
      const stage = el('td', null, stageLbl(ro.current_ring));
      stage.appendChild(el('div', 'muted small', 'Order: ' + (ro.ring_order || []).map(stageLbl).join(', then ')));
      tr.appendChild(stage);
      const gate = ro.health_gate || {};
      const st = el('td'); st.appendChild(el('span', 'tag ' + (gate.held ? 'tag-st-acked' : (RO_STATUS_TAG[ro.status] || 'tag-st-acked')), gate.held ? 'Held for health' : (STATUS[ro.status] || ro.status))); tr.appendChild(st);
      const p = ro.progress || {};
      const inprog = (p.pending || 0) + (p.installing || 0) + (p.installed || 0);
      const progTd = el('td', 'muted small upd-plan-progress');
      if ((ro.total || 0) > 0) {
        // How far the plan has got, as a bar; the sentence under it has the numbers.
        const meter = el('progress', 'upd-meter'); meter.max = ro.total; meter.value = Math.min(ro.total, p.verified || 0);
        meter.ariaHidden = 'true'; progTd.appendChild(meter);
      }
      progTd.appendChild(el('div', null, `${p.verified || 0} of ${ro.total} done, ${p.failed || 0} failed, ${inprog} in progress`));
      if (p.held > 0) progTd.appendChild(el('div', null, `${p.held} held: an earlier command expired with no result. Open the computer to see how to release it.`));
      const listedFailures = ro.failures || [];
      if (listedFailures.length) {
        const failures = el('ul');
        for (const failure of listedFailures) {
          failures.appendChild(el('li', null, `${stageLbl(failure.ring)} · ${failure.name}: ${failure.last_error || 'No reason recorded.'}`));
        }
        progTd.appendChild(failures);
      }
      const unlistedFailures = (p.failed || 0) - listedFailures.length;
      if (unlistedFailures > 0) progTd.appendChild(el('div', null, `and ${unlistedFailures} more`));
      if (gate.held) {
        progTd.appendChild(el('div', 'muted small', 'Held because computers in this stage have open or acknowledged alerts'));
        progTd.appendChild(el('div', null, gate.reason));
        const age = gate.age_seconds == null ? 'Age unknown' : `Observed for ${Math.floor(gate.age_seconds / 60)} min`;
        progTd.appendChild(el('div', 'muted small', `${age} · first observed ${gate.started_at || 'unknown'} UTC`));
        progTd.appendChild(el('div', 'muted small', gate.action));
        const alerts = el('a', null, 'Review alerts'); alerts.href = 'alerts.php'; progTd.appendChild(alerts);
      } else if (gate.state === 'unavailable') {
        progTd.appendChild(el('div', 'muted small', 'Health-gate history unavailable; current hold state is unknown.'));
      } else if (gate.state === 'not_recorded') {
        progTd.appendChild(el('div', 'muted small', 'No health check has been recorded for this plan, so any earlier hold start is unknown.'));
      }
      if ((gate.history || []).length) {
        const history = el('details'), summary = el('summary', null, 'Health-gate history (latest 20 records)');
        history.appendChild(summary);
        for (const event of gate.history) {
          history.appendChild(el('div', 'muted small', `${event.observed_at} UTC · ${stageLbl(event.ring)} · ${event.state === 'held' ? 'Hold observed' : 'Hold released'} · ${event.reason} · first observed ${event.started_at} UTC`));
        }
        progTd.appendChild(history);
      }
      if (ro.status === 'running' && !gate.held && ro.restart_waiting > 0) {
        const note = ro.restart_waiting + (ro.restart_waiting === 1 ? ' computer is' : ' computers are') + ' waiting for a maintenance window to restart.';
        progTd.appendChild(el('div', 'muted small', note));
      }
      const rings = ro.ring_order || [];
      // Even the last stage can be waiting for enrollment or its soak after all enrolled computers finish.
      const stagesLeft = rings.length > 0 && (ro.status !== 'halted' || rings.indexOf(ro.current_ring) < rings.length - 1);
      if (ro.id > 0 && ['running','paused','halted'].includes(ro.status) && (inprog > 0 || stagesLeft)) {
        const panel = previousPanels.get(ro.id) || rolloutWaitingPanel(ro.id);
        waitingPanels.set(ro.id, panel);
        progTd.appendChild(panel.details);
        if (previousPanels.has(ro.id)) panel.refresh();
      }
      tr.appendChild(progTd);
      const actTd = el('td'), act = el('div', 'row-actions upd-row-actions'); actTd.appendChild(act);
      if (ADMIN) {
        // One button for what this plan can do next. Stop, Roll back stage and Delete sit under "More", so a
        // row is one button high on a phone. A plan with nothing but Delete shows Delete.
        const more = [];
        if (ro.status === 'draft' || ro.status === 'paused') act.appendChild(btn('Start', 'btn-sm btn-primary', () => post({ action: 'rollout_status', id: ro.id, to: 'running' }).then(load)));
        if (ro.status === 'running') act.appendChild(btn('Pause', 'btn-sm btn-ghost', () => post({ action: 'rollout_status', id: ro.id, to: 'paused' }).then(load)));
        if (ro.status === 'running' || ro.status === 'paused') more.push(btn('Stop', 'btn-sm btn-ghost', () => ask({ title: 'Stop this plan?', body: 'It stops moving on to more computers.', ok: 'Stop plan' }, () => post({ action: 'rollout_status', id: ro.id, to: 'halted' }).then(load))));
        if (['halted', 'paused', 'completed'].indexOf(ro.status) !== -1 && ((p.verified || 0) + (p.installed || 0) + (p.failed || 0)) > 0) {
          more.push(btn('Roll back stage', 'btn-sm btn-ghost', () => ask({ title: 'Undo the updates Milepost installed for this stage?', body: 'Best-effort — some updates can\'t be removed — and it may require restarts.', ok: 'Roll back stage', danger: true }, () => post({ action: 'rollout_rollback', id: ro.id }).then(r => { report(Boolean(r && r.ok), r && r.ok ? (r.targets + ' computer(s) queued to roll back.') : ((r && r.error) || 'Roll back failed.')); load(); }))));
        }
        more.push(btn('Delete', 'btn-sm btn-danger', () => ask({ title: 'Delete this plan?', ok: 'Delete plan', danger: true }, () => post({ action: 'rollout_delete', id: ro.id }).then(load))));
        if (more.length === 1 && !act.children.length) act.appendChild(more[0]);
        else {
          // The menu opens as a second line of the row, not over it: the table clips what floats past its edge.
          const list = el('div', 'upd-more-menu'); list.hidden = true;
          const toggle = btn('More', 'btn-sm btn-ghost upd-more', () => { list.hidden = !list.hidden; toggle.ariaExpanded = list.hidden ? 'false' : 'true'; });
          toggle.ariaExpanded = 'false';
          more.forEach(b => list.appendChild(b)); act.appendChild(toggle); act.appendChild(list);
        }
      }
      tr.appendChild(actTd); body.appendChild(tr);
    }
    tb.appendChild(body); w.appendChild(tb);
  }

  // Keep an open disclosure through the page's regular progress refresh.
  const waitingPanels = new Map();
  function rolloutWaitingPanel(id) {
    const details = el('details', 'upd-safety');
    details.appendChild(el('summary', null, 'Waiting computers'));
    const content = details.appendChild(el('div'));
    const notice = details.appendChild(el('div'));
    notice.role = 'status';
    let busy = false, loaded = false;
    async function loadRows() {
      if (busy || loaded) return;
      busy = true;
      if (!content.children.length) notice.textContent = 'Loading waiting computers…';
      try {
        const r = await fetch('patch_rollout_holds.php?id=' + encodeURIComponent(id), {headers: {'Accept': 'application/json'}});
        if (!r.ok) throw new Error('Waiting computers unavailable');
        const reply = await r.json();
        if (reply.ok !== true || !Array.isArray(reply.computers)) throw new Error('Unexpected reply');
        const next = el('div');
        renderWaitingComputers(next, reply);
        content.textContent = '';
        content.appendChild(next);
        notice.textContent = '';
        loaded = true;
      } catch (e) {
        notice.textContent = content.children.length
          ? 'Refresh failed. Showing the last update. ' : 'Waiting computers could not be loaded. ';
        notice.appendChild(btn('Try again', 'btn-sm btn-ghost', loadRows));
      } finally { busy = false; }
    }
    details.ontoggle = () => { if (details.open) loadRows(); };
    return {details, refresh() { loaded = false; if (details.open) loadRows(); }};
  }

  function renderWaitingComputers(content, reply) {
    const stamp = utc => localStamp(utc) + ' (' + utc + ' UTC)';
    const times = text => text.replace(/\b(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC\b/g, (_, utc) => stamp(utc));
    content.textContent = '';
    if (reply.plan_hold) {
      content.appendChild(el('p', null, times(reply.plan_hold.reason + ' ' + reply.plan_hold.release)));
    }
    if (!reply.computers.length) {
      content.appendChild(el('p', 'muted small', 'No waiting computers or hold results to show.'));
      return;
    }
    const table = el('table', 'grid mini upd-stack upd-waiting-table');
    const header = table.appendChild(el('thead')).appendChild(el('tr'));
    const headings = ['Computer', 'Stage', 'Why it is waiting', 'What releases it'];
    for (const heading of headings) header.appendChild(el('th', null, heading)).scope = 'col';
    const body = table.appendChild(el('tbody'));
    const states = {pending: 'Pending', installing: 'Installing', installed: 'Installed', verified: 'Finished', failed: 'Failed'};
    for (const pc of reply.computers) {
      const row = body.appendChild(el('tr'));
      const [name, stage, why, release] = headings.map(heading => {
        const cell = row.appendChild(el('td'));
        cell.dataset.label = heading;
        return cell;
      });
      const link = name.appendChild(el('a', null, pc.name));
      link.href = 'agent.php?id=' + encodeURIComponent(pc.agent_id);
      stage.textContent = stageLbl(pc.stage);
      if (pc.state === 'not_started') stage.appendChild(el('div', 'muted small', 'Not started yet'));
      const h = pc.hold;
      if (h) {
        why.appendChild(el('div', null, times(h.reason)));
        if (h.since && !h.reason.includes(h.since)) why.appendChild(el('div', 'muted small', 'Since ' + stamp(h.since)));
        release.appendChild(el('div', null, times(h.release)));
        if (h.until && !h.release.includes(h.until)) release.appendChild(el('div', 'muted small', 'Due by ' + stamp(h.until)));
      }
      if (pc.resumed) {
        why.appendChild(el('div', 'muted small', 'Previous hold: ' + times(pc.resumed.reason)));
        release.appendChild(el('div', null, 'Hold ended ' + stamp(pc.resumed.at) + '. Resume result: ' + pc.resumed.result));
        release.appendChild(el('div', 'muted small', 'Current state: ' + (states[pc.state] || pc.state)));
      }
      if (!h && !pc.resumed) {
        why.textContent = 'No hold has been recorded for this computer.';
        release.textContent = '—';
      }
    }
    content.appendChild(table);
    if (reply.more > 0) content.appendChild(el('div', 'muted small', 'and ' + reply.more + ' more'));
  }

  function renderSchedules() {
    const w = $('ro-schedule-list'); if (!w) return; w.textContent = '';
    if (!(data.schedules || []).length) return;
    w.appendChild(el('h4', null, 'Recurring plans'));
    const tb = el('table', 'grid mini upd-stack upd-t-sched'), th = el('thead'), hr = el('tr');
    ['Plan', 'Applies to', 'Schedule', 'Last run', 'On', ''].forEach(x => hr.appendChild(el('th', null, x)));
    th.appendChild(hr); tb.appendChild(th); const body = el('tbody');
    for (const s of data.schedules) {
      const tr = el('tr');
      const name = tr.appendChild(el('td', null, s.name + ' '));
      if (s.is_default) name.appendChild(el('span', 'tag', 'Standard'));
      tr.appendChild(el('td', 'muted', s.scope_label));
      const zone = s.time_zone || 'UTC';
      const cadence = s.recurrence === 'daily' ? 'Every day'
        : s.recurrence === 'weekly' ? `Every week on ${DOW[s.dow] || 'an unknown day'}` : `Every month on day ${s.dom}`;
      const when = el('td', 'muted', `${cadence} at ${s.at_time} ${zone}`);
      if (s.next_run_at && s.next_run_local) {
        const label = s.is_enabled ? 'Next run' : 'If enabled';
        const utc = zone === 'UTC' ? '' : ` (${s.next_run_at} UTC)`;
        when.appendChild(el('div', 'muted small', `${label}: ${s.next_run_local}${utc}`));
        when.appendChild(el('div', 'muted small', localStamp(s.next_run_at) + ' your time'));
      } else {
        when.appendChild(el('div', 'muted small', s.next_run_status || 'Next run unavailable'));
      }
      tr.appendChild(when);
      tr.appendChild(el('td', 'muted small', localStamp(s.last_run_at)));
      const on = el('td'); on.appendChild(onOff(!!s.is_enabled)); tr.appendChild(on);
      const actTd = el('td'), act = el('div', 'row-actions upd-row-actions'); actTd.appendChild(act);
      if (ADMIN) {
        act.appendChild(btn(s.is_enabled ? 'Turn off' : 'Turn on', s.is_enabled ? 'btn-sm btn-ghost' : 'btn-sm btn-primary',
          () => post({ action: 'schedule_toggle', id: s.id, enabled: s.is_enabled ? 0 : 1 }).then(load)));
        if (!s.is_default) act.appendChild(btn('Delete', 'btn-sm btn-danger', () => ask({ title: 'Delete this recurring plan?', body: 'Existing run history stays.', ok: 'Delete plan', danger: true }, () => post({ action: 'schedule_delete', id: s.id }).then(load))));
      }
      tr.appendChild(actTd); body.appendChild(tr);
    }
    tb.appendChild(body); w.appendChild(tb);
  }

  function personalRestart(type, id) {
    if (type !== 'device') return false;
    const agent = optionsFor('device').find(a => String(a.id) === String(id));
    return !agent || agent.restart_requires_person !== false;
  }

  function renderRules() {
    const w = $('pr-list'); w.textContent = '';
    if (!data.rules.length) {
      const em = el('div', 'mp-empty');
      em.appendChild(el('b', null, 'No update rules of your own yet.'));
      em.appendChild(el('span', 'muted small', ' Workstations use Everyone. Windows Server computers use Servers and wait for an admin to start their plan.'));
      w.appendChild(em); return;
    }
    const tb = el('table', 'grid mini upd-stack upd-t-rules'), th = el('thead'), htr = el('tr');
    ['Rule', 'Applies to', 'Stage', 'Installs automatically', 'Restart', 'On', ''].forEach(h => htr.appendChild(el('th', null, h)));
    th.appendChild(htr); tb.appendChild(th);
    const body = el('tbody');
    for (const r of data.rules) {
      const ps = r.patch_settings || {};
      const tr = el('tr');
      tr.appendChild(el('td', null, r.name));
      const scope = el('td', 'muted', r.scope_label);
      // A rule for one computer links to every rule that computer gets (that page is for administrators).
      if (ADMIN && r.scope_type === 'device' && r.scope_id) {
        const all = el('a', 'upd-rule-link', 'See all rules for this computer'); all.href = 'policy_preview.php?agent_id=' + encodeURIComponent(r.scope_id); scope.appendChild(all);
      }
      tr.appendChild(scope);
      const device = r.scope_type === 'device' && optionsFor('device').find(a => String(a.id) === String(r.scope_id));
      const applies = r.scope_type !== 'device' || (device && device.windows === true);
      const stage = device && device.server_ring && ps.ring !== 'exclude' ? 'server' : ps.ring || 'broad';
      tr.appendChild(el('td', null, applies ? stageLbl(stage) : '—'));
      tr.appendChild(el('td', 'muted small', applies ? (((ps.auto_approve || []).map(a => CLS[a] || a).join(', ')) || '—') + (ps.winget && ps.winget.auto_upgrade ? ' + non-Microsoft apps' : '') : 'Windows only'));
      const restart = REBOOT[(ps.reboot && ps.reboot.policy) || 'if_required'] || 'Restart only if needed';
      const manual = 'Milepost installs; a person restarts.';
      const summary = r.scope_type === 'device' ? (personalRestart(r.scope_type, r.scope_id) ? manual : restart)
        : 'Confirmed workstations: ' + restart + '. Other Windows computers: ' + manual;
      tr.appendChild(el('td', 'muted small', applies ? summary : '—'));
      const on = el('td'); on.appendChild(onOff(!!r.is_enabled)); tr.appendChild(on);
      const actTd = el('td'), act = el('div', 'row-actions upd-row-actions'); actTd.appendChild(act);
      if (ADMIN) {
        act.appendChild(btn('Edit', 'btn-sm btn-ghost', () => openRule(r)));
        act.appendChild(btn('Delete', 'btn-sm btn-danger', () => ask({ title: 'Delete this update rule?', ok: 'Delete rule', danger: true }, () => post({ action: 'prule_delete', policy_id: r.policy_id }).then(load))));
      }
      tr.appendChild(actTd); body.appendChild(tr);
    }
    tb.appendChild(body); w.appendChild(tb);
  }

  function optionsFor(type) { return { client: data.scopes.clients, site: data.scopes.sites, group: data.scopes.groups, device: data.scopes.agents }[type] || []; }
  function fillScopeSelects() {
    if (!ADMIN) return;
    // Keep the selected maintenance window when the editor refreshes.
    const ws = $('ro-window');
    if (ws) {
      const keep = ws.value;
      ws.length = 1;
      for (const w of (data.windows || [])) {
        const kind = w.purpose === 'restarts_only' ? 'restarts only' : 'quiet hours';
        const option = el('option', null, w.name + ' (' + kind + ')');
        option.value = w.id;
        ws.appendChild(option);
      }
      ws.value = keep;
      if (ws.value !== keep) ws.value = '';
    }
    updateRoWindowWarn();
    if (!$('pr-editor').hidden) updateRuleRestart();
  }
  function planHasWindow() {
    const enabled = data.enabled_window_scopes;
    const picked = $('ro-window').value;
    if (picked) return enabled.some(w => String(w.id) === picked);
    const type = $('ro-scope-type').value, id = $('ro-scope-id').value;
    if (type === 'global') return enabled.length > 0;
    if (!id) return true; // Wait for the user to choose a target.
    const target = optionsFor(type).find(row => String(row.id) === id);
    const scopes = new Set(enabled.map(w => w.scope_type + ':' + (w.scope_id ?? '')));
    if (scopes.has('global:') || scopes.has(type + ':' + id)) return true;
    const levels = ['client', 'site', 'group'];
    const hasParentWindow = row => levels.some(level => row[level + '_id'] != null && scopes.has(level + ':' + row[level + '_id']));
    if (target && hasParentWindow(target)) return true;
    return data.scopes.agents.some(a => String(a[type === 'device' ? 'id' : type + '_id']) === id
      && (hasParentWindow(a) || scopes.has('device:' + a.id)));
  }
  function updateRoWindowWarn() {
    const warn = $('ro-window-warn'); if (!warn) return;
    warn.hidden = !loadedOnce || !Array.isArray(data.enabled_window_scopes) || planHasWindow();
  }
  function updateRoRecurrence() {
    const rec = $('ro-recurrence').value;
    $('ro-server-wrap').hidden = rec !== 'once';
    if (rec !== 'once' && $('ro-server').checked) {
      $('ro-server').checked = false;
      $('ro-server').dispatchEvent(new Event('change'));
    }
    $('ro-at-wrap').hidden = rec === 'once';
    $('ro-dow-wrap').hidden = rec !== 'weekly';
    $('ro-dom-wrap').hidden = rec !== 'monthly';
  }
  function fillTarget(typeSel, wrapId, idSel) {
    const type = $(typeSel).value, wrap = $(wrapId), sel = $(idSel);
    if (type === 'global') { wrap.hidden = true; return; }
    wrap.hidden = false; sel.textContent = '';
    for (const o of optionsFor(type)) { const opt = el('option', null, o.name); opt.value = o.id; sel.appendChild(opt); }
  }

  // Status, Update plans and Update rules are all in the page; ?tab= chooses the one shown. Opening an
  // editor shows its part first and marks that tab, with no reload. Display only: no state, no network.
  function showPart(name) {
    document.querySelectorAll('[data-tab-panel]').forEach((p) => { p.hidden = p.getAttribute('data-tab-panel') !== name; });
    document.querySelectorAll('.mp-tabs [data-tab]').forEach((a) => {
      const on = a.getAttribute('data-tab') === name;
      a.classList.toggle('is-on', on);
      if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
  }
  let workstationRestart;
  function updateRuleRestart() {
    const manual = personalRestart($('pr-scope-type').value, $('pr-scope-id').value);
    const reboot = $('pr-reboot');
    if (!reboot.disabled) workstationRestart = reboot.value;
    reboot.value = manual ? 'never' : workstationRestart;
    for (const field of [reboot, $('pr-grace')]) field.disabled = manual;
  }
  function openRule(r) {
    showPart('rules');
    $('pr-editor').hidden = false; $('pr-msg').textContent = '';
    $('pr-policy-id').value = r ? r.policy_id : '';
    $('pr-name').value = r ? r.name : '';
    $('pr-scope-type').value = r ? r.scope_type : 'global';
    $('pr-enabled').checked = r ? !!r.is_enabled : true;
    const ps = (r && r.patch_settings) || {};
    $('pr-ring').value = ps.ring || 'broad';
    const auto = ps.auto_approve || (r ? [] : ['SecurityUpdates', 'CriticalUpdates']);
    document.querySelectorAll('.pr-auto').forEach(c => { c.checked = auto.indexOf(c.value) !== -1; });
    $('pr-reboot').disabled = false;
    $('pr-reboot').value = (ps.reboot && ps.reboot.policy) || 'if_required';
    $('pr-grace').value = (ps.reboot && ps.reboot.grace_min != null) ? ps.reboot.grace_min : 60;
    $('pr-winget').checked = !!(ps.winget && ps.winget.auto_upgrade);
    fillTarget('pr-scope-type', 'pr-target-wrap', 'pr-scope-id');
    if (r && r.scope_id) $('pr-scope-id').value = r.scope_id;
    updateRuleRestart();
    $('pr-editor').scrollIntoView({ behavior: calm() ? 'auto' : 'smooth', block: 'nearest' });
  }

  // The plan editor opens from the page head, or from a client row with that client already chosen.
  // From the page head it always starts clean, so a client picked earlier on a row cannot linger.
  function newPlan() {
    $('ro-name').value = '';
    $('ro-scope-type').value = 'global';
    $('ro-scope-id').textContent = '';
    openPlanEditor();
  }
  function openPlanEditor() {
    showPart('plans');
    $('ro-editor').hidden = false; $('ro-msg').textContent = '';
    fillTarget('ro-scope-type', 'ro-target-wrap', 'ro-scope-id'); updateRoWindowWarn(); updateRoRecurrence();
    reveal($('ro-editor'));
  }
  function planForClient(id, name) {
    $('ro-scope-type').value = 'client';
    openPlanEditor();
    // The row itself names the client, so the choice is right even before the plan data has loaded.
    const sel = $('ro-scope-id');
    if (!Array.from(sel.options).some(o => o.value === String(id))) { const o = el('option', null, name); o.value = id; sel.appendChild(o); }
    sel.value = String(id);
    updateRoWindowWarn();
    $('ro-name').value = name + ' updates, ' + new Date().toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
    $('ro-name').focus({ preventScroll: true });
  }

  // Client list: the filter and the search work as plain links and a plain form; this makes them instant.
  function applyFilter() {
    const table = $('upd-clients'); if (!table) return;
    const q = ($('upd-q').value || '').trim().toLowerCase();
    let shown = 0;
    table.querySelectorAll('tbody[data-upd-client]').forEach(tb => {
      const ok = (curShow === 'all' || tb.getAttribute('data-state') === curShow) && (q === '' || tb.getAttribute('data-search').indexOf(q) !== -1);
      tb.hidden = !ok; if (ok) shown++;
    });
    $('upd-table-wrap').hidden = shown === 0;
    $('upd-none').hidden = shown !== 0;
    document.querySelectorAll('.seg [data-upd-filter]').forEach(a => {
      const on = a.getAttribute('data-upd-filter') === curShow;
      a.classList.toggle('is-on', on);
      if (on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
    });
    try {
      const u = new URL(window.location.href);
      if (curShow === 'all') u.searchParams.delete('show'); else u.searchParams.set('show', curShow);
      if (q === '') u.searchParams.delete('q'); else u.searchParams.set('q', q);
      window.history.replaceState(null, '', u);
    } catch (e) {}
  }
  document.addEventListener('click', (ev) => {
    const filter = ev.target.closest('[data-upd-filter]');
    if (filter && $('upd-clients')) {
      ev.preventDefault();
      curShow = filter.getAttribute('data-upd-filter');
      if (filter.hasAttribute('data-upd-jump')) $('upd-q').value = '';
      applyFilter();
      if (filter.hasAttribute('data-upd-jump')) $('upd-toolbar').scrollIntoView({ behavior: calm() ? 'auto' : 'smooth', block: 'start' });
      return;
    }
    if (ev.target.closest('[data-upd-reset]') && $('upd-clients')) { ev.preventDefault(); curShow = 'all'; $('upd-q').value = ''; applyFilter(); return; }
    const plan = ev.target.closest('[data-upd-plan]');
    if (plan && ADMIN) planForClient(plan.getAttribute('data-upd-plan'), plan.getAttribute('data-upd-plan-name'));
  });
  if ($('upd-search')) {
    $('upd-search').addEventListener('submit', (ev) => { ev.preventDefault(); applyFilter(); });
    $('upd-q').addEventListener('input', applyFilter);
  }

  if (ADMIN) {
    $('ro-add').addEventListener('click', newPlan);
    $('ro-cancel').addEventListener('click', () => { $('ro-editor').hidden = true; });
    $('ro-scope-type').addEventListener('change', () => {
      fillTarget('ro-scope-type', 'ro-target-wrap', 'ro-scope-id'); updateRoWindowWarn();
    });
    $('ro-scope-id').addEventListener('change', updateRoWindowWarn);
    $('ro-window').addEventListener('change', updateRoWindowWarn);
    $('ro-recurrence').addEventListener('change', updateRoRecurrence);
    // "How carefully": a preset ticks the stage boxes. Ticking a box by hand leaves the preset that matches
    // chosen, or neither. What is posted is still the boxes, as before.
    const PRESETS = { staged: 'canary,broad', full: 'canary,early,broad', all: 'broad' };
    const presets = Array.from(document.querySelectorAll('.ro-preset')), stageBoxes = Array.from(document.querySelectorAll('.ro-ring'));
    presets.forEach(r => r.addEventListener('change', () => {
      const want = (PRESETS[r.value] || '').split(',');
      if (r.checked) stageBoxes.forEach(c => { c.checked = want.indexOf(c.value) !== -1; });
    }));
    stageBoxes.forEach(c => c.addEventListener('change', () => {
      const on = stageBoxes.filter(x => x.checked).map(x => x.value).join(',');
      presets.forEach(r => { r.checked = PRESETS[r.value] === on; });
    }));
    $('ro-editor').addEventListener('submit', async (e) => {
      e.preventDefault();
      const rings = Array.from(document.querySelectorAll('.ro-ring')).filter(c => c.checked).map(c => c.value);
      const recurrence = $('ro-recurrence').value;
      if (recurrence !== 'once' && !rings.length) { $('ro-msg').textContent = 'Choose at least one stage.'; return; }
      const p = { action: recurrence === 'once' ? 'rollout_create' : 'schedule_create', name: $('ro-name').value, scope_type: $('ro-scope-type').value, window_id: $('ro-window').value, ring_order: rings.join(','), advance_after_min: $('ro-advance').value, max_failure_pct: $('ro-maxfail').value };
      if (recurrence !== 'once') { p.recurrence = recurrence; p.at_time = $('ro-at').value; p.dow = $('ro-dow').value; p.dom = $('ro-dom').value; }
      if (p.scope_type !== 'global') p.scope_id = $('ro-scope-id').value || '';
      const res = await post(p);
      if (res && res.ok) { $('ro-editor').hidden = true; if (window.mpToast) window.mpToast(recurrence === 'once' ? 'Plan saved. Press Start to begin.' : 'Recurring plan saved off — turn it on when ready'); await load(); reveal($('deploy-plans')); } else { $('ro-msg').textContent = (res && res.error) || 'The plan could not be saved. Try again.'; }
    });
    $('pr-add').addEventListener('click', () => openRule(null));
    $('pr-cancel').addEventListener('click', () => { $('pr-editor').hidden = true; });
    $('pr-scope-type').addEventListener('change', () => {
      fillTarget('pr-scope-type', 'pr-target-wrap', 'pr-scope-id');
      updateRuleRestart();
    });
    $('pr-scope-id').addEventListener('change', updateRuleRestart);
    $('pr-editor').addEventListener('submit', async (e) => {
      e.preventDefault();
      const p = { action: 'prule_save', policy_id: $('pr-policy-id').value || '', name: $('pr-name').value, scope_type: $('pr-scope-type').value, ring: $('pr-ring').value, reboot_policy: $('pr-reboot').value, grace_min: $('pr-grace').value, is_enabled: $('pr-enabled').checked ? 1 : 0, winget_auto_upgrade: $('pr-winget').checked ? 1 : 0 };
      if (p.scope_type !== 'global') p.scope_id = $('pr-scope-id').value || '';
      const auto = Array.from(document.querySelectorAll('.pr-auto')).filter(c => c.checked).map(c => c.value);
      const body = new URLSearchParams(p); auto.forEach(a => body.append('auto_approve[]', a)); body.append('csrf', CSRF);
      const res = await fetch('patches_action.php', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body }).then(r => r.json()).catch(() => ({ ok: false }));
      if (res && res.ok) { $('pr-editor').hidden = true; if (window.mpToast) window.mpToast('Rule saved'); load(); } else { $('pr-msg').textContent = (res && res.error) || 'The rule could not be saved. Try again.'; }
    });
  }

  load();
  setInterval(load, 30000);
})();
</script>
<?php layout_footer();
