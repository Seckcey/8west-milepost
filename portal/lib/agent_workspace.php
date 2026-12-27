<?php
/**
 * Milepost — Phase 5 (Tier B): Technician Workspace layout for the device page.
 *
 * Rendered ONLY when config.php workspace.enabled is true (agent.php picks classic vs. this). It is a
 * PRESENTATION shell over the SAME per-card render closures agent.php already built, and the SAME data
 * and server-side permission gates — no behavior/permission change, only a tabbed arrangement.
 *
 * HARD INVARIANTS (see the Fable review):
 *   - Every tab panel is SERVER-RENDERED and CSS-hidden (`.ws-panel`, shown via `.active`). Panels are
 *     NEVER injected or removed by JS, because app.js's device pollers (.jobs-table, [data-agent-live],
 *     [data-metric-history]) bind once at load and must find their elements even in a hidden tab.
 *   - The page header (with Remote In) sits OUTSIDE the tabs; the flash sits ABOVE the tabs.
 *   - The persistent job/output panel sits OUTSIDE the tab panels so it survives tab switches.
 *   - All JS-built text uses textContent/createElement — never innerHTML with server-derived strings.
 *   - The active tab lives in the URL (?tab=…, strict allowlist) so a reload restores it.
 *
 * Lives in lib/ (like lib/inventory_view.php) so it is not a directly-fetchable template under public/.
 *
 * Phase 1.6 R2: the failed-job status vocabulary comes from the SHARED event model
 * (lib/activity_events.php) — the summary no longer whitelists a source by hand.
 */
declare(strict_types=1);

require_once __DIR__ . '/activity_events.php';
require_once __DIR__ . '/endpoint_view.php';
require_once __DIR__ . '/computer_activity.php';

/**
 * PURE: build the device summary consumed by Overview's Needs attention section — what needs attention
 * on THIS device, each item deep-linking to the tab that handles it. No database, network, filesystem, or
 * logging I/O; every input is injected (the page gathers via its existing reads), so the tests exercise
 * the same code path. Output is whitelisted — label/severity/tab/count only; no alert message bodies, job
 * payload/output, RustDesk fields, tokens, or IPs can leave through it.
 *
 * R2: the page feeds SHARED EVENTS (mp_event_from_alert / mp_event_from_job) — the same events the
 * Timeline renders from the same rows. Only the event 'severity'/'status' fields are read, so legacy
 * rows carrying those two safe fields remain accepted (the hermetic fixtures prove both).
 *
 * @param bool   $online     the existing agent_is_online(_with_presence) verdict.
 * @param array  $openAlerts alert events (mp_event_from_alert) — severity + status are the only fields read.
 * @param ?array $patch      the device's patch_status() row (pending_count/critical_count/reboot_pending), or null.
 * @param bool   $patchOn    whether update reporting is enabled (patch_enabled()).
 * @param array  $recentJobs job events (mp_event_from_job) — status is the only field read.
 * @return array chips: ['key','label','severity'(ok|info|warning|critical),'tab'(?string),'count'(?int)].
 */
function mp_workspace_summary(bool $online, array $openAlerts, ?array $patch, bool $patchOn, array $recentJobs): array
{
    $chips = [];
    $chips[] = ['key' => 'status', 'label' => $online ? 'Online' : 'Offline',
                'severity' => $online ? 'ok' : 'warning', 'tab' => null, 'count' => null];

    // Open/acked alerts → the Timeline tab (where the device's alert events are shown).
    $n = 0; $worst = 'info';
    foreach ($openAlerts as $al) {
        $st = (string)($al['status'] ?? 'open');
        if ($st === 'resolved') continue;
        $n++;
        $sev = (string)($al['severity'] ?? 'warning');
        if ($sev === 'critical') $worst = 'critical';
        elseif ($sev === 'warning' && $worst !== 'critical') $worst = 'warning';
    }
    if ($n > 0) {
        $chips[] = ['key' => 'alerts', 'label' => $n . ' open alert' . ($n === 1 ? '' : 's'),
                    'severity' => $worst === 'info' ? 'warning' : $worst, 'tab' => 'timeline', 'count' => $n];
    }

    // Updates → the Software tab. Mirrors render_agent_patch_state()'s established language.
    if ($patch !== null) {
        $pending  = (int)($patch['pending_count'] ?? 0);
        $critical = (int)($patch['critical_count'] ?? 0);
        $reboot   = (int)($patch['reboot_pending'] ?? 0);
        if ($critical > 0)      { $chips[] = ['key' => 'updates', 'label' => $critical . ' critical update' . ($critical === 1 ? '' : 's'), 'severity' => 'critical', 'tab' => 'software', 'count' => $critical]; }
        elseif ($pending > 0)   { $chips[] = ['key' => 'updates', 'label' => $pending . ' update' . ($pending === 1 ? '' : 's') . ' pending', 'severity' => 'warning', 'tab' => 'software', 'count' => $pending]; }
        elseif ($reboot === 1)  { $chips[] = ['key' => 'updates', 'label' => 'Restart needed to finish updates', 'severity' => 'warning', 'tab' => 'software', 'count' => null]; }
        else                    { $chips[] = ['key' => 'updates', 'label' => 'Updates: up to date', 'severity' => 'ok', 'tab' => 'software', 'count' => 0]; }
    } elseif ($patchOn) {
        $chips[] = ['key' => 'updates', 'label' => 'No update scan yet', 'severity' => 'info', 'tab' => 'software', 'count' => null];
    }

    // Recently failed jobs (within the injected recent rows) → the Console tab.
    $failed = 0;
    foreach ($recentJobs as $j) {
        if (in_array((string)($j['status'] ?? ''), MP_EVENT_JOB_FAILED, true)) $failed++;   // shared event-model vocabulary
    }
    if ($failed > 0) {
        $chips[] = ['key' => 'jobs', 'label' => $failed . ' failed job' . ($failed === 1 ? '' : 's') . ' recently',
                    'severity' => 'warning', 'tab' => 'console', 'count' => $failed];
    }

    // Honest quiet state: "found" (within what was read), never a health verdict — a failed read
    // upstream yields empty inputs, which this cannot distinguish from a genuinely quiet device.
    // Only warning/critical chips are ATTENTION; ok/info chips (up-to-date, no-scan-yet) are not.
    $attention = false;
    foreach ($chips as $c) {
        if ($c['key'] !== 'status' && in_array($c['severity'], ['warning', 'critical'], true)) { $attention = true; break; }
    }
    if (!$attention) {
        $chips[] = ['key' => 'quiet', 'label' => 'No open alerts or failed jobs found', 'severity' => 'info', 'tab' => null, 'count' => null];
    }
    return $chips;
}

function render_agent_workspace(array $ctx): void
{
    $id        = (int)$ctx['id'];
    $isAdmin   = (bool)$ctx['isAdmin'];
    $toolsOn   = (bool)$ctx['toolsOn'];
    $csrf      = (string)$ctx['csrf'];
    $active    = (string)$ctx['activeTab'];
    $C         = $ctx;   // the render closures

    // Actions/Console/Software/Scripts are Windows-execution surfaces and are not rendered for
    // macOS, Linux, or unknown devices. agent.php's POST allowlist is the authoritative boundary;
    // its tab allowlist is narrowed to match, so ?tab= cannot resurrect a panel.
    $windowsSurface = !empty($ctx['windowsSurface']);

    // Visible tabs (order = display order): [label, the part of the label a phone leaves out, panels].
    // Each tab shows one or more of the panels below. The panel keys are agent.php's allowlist and do
    // not change; a tab is named by its first panel. A link to a panel that is not a tab's first one
    // (?tab=console, ?tab=scripts, ?tab=performance) opens its tab and scrolls to that panel.
    $tabs = $windowsSurface
        ? [
            'overview' => ['Overview', '', ['overview']],
            'software' => ['Updates', ' and software', ['software']],
            'actions'  => ['Run', '', ['actions', 'console', 'scripts']],
            'timeline' => ['Activity', '', ['timeline']],
            'details'  => ['Details', '', ['details', 'performance']],
        ]
        : ['overview' => ['Overview', '', ['overview']], 'timeline' => ['Timeline', '', ['timeline']]];
    $tabOf = [];
    foreach ($tabs as $key => $tabDef) foreach ($tabDef[2] as $panel) $tabOf[$panel] = $key;
    if (!isset($tabOf[$active])) $active = 'overview';
    $activeTab = $tabOf[$active];
    // A panel is shown when its tab is the selected one. Several panels can be shown at once.
    $shown = static fn(string $panel): string => (($tabOf[$panel] ?? '') === $activeTab) ? ' active' : '';

    // ── Page header (outside tabs) — reuses the exact page-head closure (Remote In stays here). ──
    echo '<div class="ep-workspace ep-windows" data-ep-workspace data-agent-id="' . $id . '">';
    $C['pagehead']();
    // ── Flash (above tabs) — reuses the exact flash closure. ──
    $C['flash']();
    // ── Phase 5.1: device work summary (what needs attention here, deep-linked to the right tab). ──
    ?>
<div class="run-layout" data-run-layout>
<div class="ws" data-ws>
  <div class="ws-tabs" role="tablist" aria-label="Computer sections">
    <?php foreach ($tabs as $key => [$label, $labelMore, $tabPanels]): $on = ($key === $activeTab); ?>
      <button type="button" class="ws-tab<?= $on ? ' active' : '' ?>" role="tab"
              id="ws-tab-<?= $key ?>" data-ws-tab="<?= $key ?>"
              tabindex="<?= $on ? '0' : '-1' ?>" aria-selected="<?= $on ? 'true' : 'false' ?>" aria-controls="<?= e(implode(' ', array_map(static fn(string $k): string => 'ws-panel-' . $k, $tabPanels))) ?>"><?= e($label) ?><?php if ($labelMore !== ''): ?><span class="cp-tab-more"><?= e($labelMore) ?></span><?php endif; ?></button>
    <?php endforeach; ?>
  </div>

  <?php // ── OVERVIEW ── ?>
  <div class="ws-panel<?= $shown('overview') ?>" id="ws-panel-overview"
       role="tabpanel" aria-labelledby="ws-tab-overview" data-ws-panel="overview" data-ws-in="overview">
    <section class="ep-section"><h2>Needs attention</h2><div class="ep-attention">
    <?php foreach (($ctx['summary'] ?? []) as $item):
        if (in_array($item['key'], ['status','quiet'], true)) continue;
        if (($item['severity'] ?? '') === 'ok') continue;
        $detail = ['alerts'=>'Review the readings and rules behind these monitoring alerts.', 'updates'=>'Check the update list before choosing what to install.', 'jobs'=>'Review the result before retrying an action.'][$item['key']] ?? '';
        $label = ['alerts'=>'View alerts','updates'=>'Review updates','jobs'=>'View results'][$item['key']] ?? 'View details';
        mp_endpoint_attention($item['key']==='updates'?'updates':($item['key']==='alerts'?'alerts':'warning'),$item['label'],$detail,$label,'agent.php?id='.$id.'&tab='.$item['tab'].(['alerts'=>'#open-alerts','jobs'=>'#recent-commands'][$item['key']] ?? ''));
    endforeach; ?>
    <?php foreach (($ctx['summary'] ?? []) as $item) if ($item['key']==='quiet'): ?><p class="ep-quiet"><?= mp_endpoint_icon('check') ?><?= e($item['label']) ?></p><?php endif; ?>
    </div></section>
    <?php $C['live'](); ?>
    <?php if ($windowsSurface): ?><p><a href="agent.php?id=<?= $id ?>&amp;tab=timeline" data-ep-tab="timeline">View all activity</a></p>
    <?php else: $C['system'](); $C['inventory'](); $C['archive'](); endif; ?>
  </div>

  <?php if ($windowsSurface): // Windows-only panels ?>
  <?php // ── SOFTWARE (Patch status + Third-party apps; render_inventory stays on Overview) ── ?>
  <div class="ws-panel<?= $shown('software') ?>" id="ws-panel-software"
       role="tabpanel" aria-labelledby="ws-tab-software" data-ws-panel="software" data-ws-in="software">
    <?php $C['patch'](); $C['winget'](); if (isset($C['softwareInventory'])) $C['softwareInventory'](); ?>
    <?php // Phase 6.2a: "Security posture" evidence section — DEFAULT-OFF (vuln.enabled); the
    // closure itself gates on cfg() and renders nothing while off. ?>
    <?php if (!empty($C['vuln']) && is_callable($C['vuln'])) { $C['vuln'](); } ?>
  </div>


  <?php // ── RUN: three panels under one tab. Tools (governed; same tools.enabled behavior), then the
        // administrator's command and saved-script forms, then what was run. ── ?>
  <div class="ws-panel<?= $shown('actions') ?>" id="ws-panel-actions"
       role="tabpanel" aria-labelledby="ws-tab-actions" data-ws-panel="actions" data-ws-in="actions">
    <?php if (empty($ctx['online'])): ?>
      <p class="cp-run-note" role="note">This computer is offline. Anything you run will wait until it checks in.</p>
    <?php endif; ?>
    <?php if ($toolsOn): $C['quickactions'](); else: ?>
      <section class="card"><h3>Tools</h3>
        <p class="muted small">Tools are turned off for your team. An administrator can turn them on.</p>
      </section>
    <?php endif; ?>
    <?php // Bitdefender deployment (Phase 2D): its own gates, independent of tools.enabled. ?>
    <?php if (isset($C['bitdefender'])) $C['bitdefender'](); ?>
  </div>

  <?php // ── CONSOLE (the raw command form is admin-only inside runcmd; technicians see why) ── ?>
  <div class="ws-panel<?= $shown('console') ?>" id="ws-panel-console"
       role="tabpanel" aria-labelledby="ws-tab-actions" data-ws-panel="console" data-ws-in="actions">
    <?php $C['runcmd'](); ?>
    <?php if (!$isAdmin): ?>
      <section class="card"><h3>Run a command</h3>
        <p class="muted small">An administrator is needed to run a command. Available checks and repairs are in <b>Tools</b>, above.</p>
      </section>
    <?php endif; ?>
  </div>

  <?php // ── SCRIPTS (saved-script run is admin-only; technicians see a notice) ── ?>
  <div class="ws-panel<?= $shown('scripts') ?>" id="ws-panel-scripts"
       role="tabpanel" aria-labelledby="ws-tab-actions" data-ws-panel="scripts" data-ws-in="actions">
    <?php if ($isAdmin): $C['runscript'](); else: ?>
      <section class="card"><h3>Run a saved script</h3>
        <p class="muted small">An administrator is needed to run a saved script on a computer.
          The library is under <a href="automation.php">Scripts and fixes</a>.</p>
      </section>
    <?php endif; ?>
  </div>

  <?php // ── What was run: last under Run, whichever of its three panels a link opened. Not a tab key. ── ?>
  <div class="ws-panel<?= $shown('console') ?>" id="recent-commands"
       role="tabpanel" aria-labelledby="ws-tab-actions" data-ws-panel="recent" data-ws-in="actions">
    <?php $C['recent'](); ?>
  </div>
  <?php endif; /* Windows-only panels */ ?>

  <?php // ── TIMELINE (read-only feed from agent_timeline.php; lazy-loads on first activation) ── ?>
  <div class="ws-panel<?= $shown('timeline') ?>" id="ws-panel-timeline"
       role="tabpanel" aria-labelledby="ws-tab-timeline" data-ws-panel="timeline" data-ws-in="timeline">
    <section class="card">
      <div class="card-head"><h3>Activity</h3>
        <button type="button" class="btn-sm btn-ghost" data-tl-refresh>Refresh</button></div>
      <p class="muted small">Checks, updates, alerts, repairs, and administrator actions for this computer.</p>
      <?php // Open alerts on this computer: filled by assets/js/computer_alerts.js the first time this panel opens,
            // and not shown at all while there is none. ?>
      <div class="oa-block" id="open-alerts" data-open-alerts data-agent-id="<?= $id ?>" data-csrf="<?= e($csrf) ?>" hidden>
        <h4 class="oa-heading">Open alerts on this computer</h4>
        <ol class="oa-list" data-oa-list></ol>
        <p class="oa-problem" data-oa-problem hidden>Open alerts could not be read just now. <a href="alerts.php">View alerts</a></p>
        <p class="oa-problem" data-oa-more hidden>Not every open alert could be listed. <a href="alerts.php">View alerts</a></p>
        <p class="oa-note">Resolving closes the alert after you have checked the computer. It does not change the computer.</p>
      </div>
      <?php // The heading of the feed below. Focus goes here when the last open alert is resolved and the block empties. ?>
      <h4 class="oa-heading oa-history" data-oa-after tabindex="-1">History</h4>
      <?php // The history, the same on the Mac and Linux page (lib/computer_activity.php, assets/js/computer_activity.js).
            mp_computer_activity_feed((int)$id); ?>
    </section>
  </div>
  <?php if ($windowsSurface): // Details: the computer's record, then how it has been running ?>
  <div class="ws-panel<?= $shown('details') ?>" id="ws-panel-details" role="tabpanel" aria-labelledby="ws-tab-details" data-ws-panel="details" data-ws-in="details">
    <?php $C['system'](); $C['inventory'](); ?><details class="ep-disclosure"><summary>Remove this computer</summary><?php $C['archive'](); ?></details>
  </div>
  <div class="ws-panel<?= $shown('performance') ?>" id="ws-panel-performance" role="tabpanel" aria-labelledby="ws-tab-details" data-ws-panel="performance" data-ws-in="details">
    <?php $C['perf'](); ?>
  </div>
  <?php endif; ?>
</div>

<?php // ── The result panel (OUTSIDE the tab panels; survives tab switches). Its bar says what ran and its
      // state in words beside a status dot; under it, when it started and how long it took, then what came
      // back. Beside the list on a wide screen while the Run tab is open; at the foot of the window
      // otherwise, raised above the page. The bar folds it to that one line, and the person's choice is
      // kept for them (assets/js/computer_status_tile.js), under the signed-in person's id from agent.php.
      // Without one, nothing is kept: the tile starts open and folds for this page only. ──
      $tileUid = (int)($ctx['userId'] ?? 0);
      $tileKey = $tileUid > 0 ? 'mp.computerTile.folded.' . $tileUid : ''; ?>
<section class="card qa-panel cp-tile" id="qa-output-card" aria-labelledby="qa-out-title" data-tile-key="<?= e($tileKey) ?>" data-tile-live="qa-out-live" hidden>
  <div class="cp-tile-bar">
    <h3 class="cp-tile-title"><button type="button" class="cp-tile-fold" id="qa-panel-fold" aria-expanded="true" aria-controls="qa-out-body" data-tile-fold><span class="cp-tile-dot" aria-hidden="true"></span><span class="cp-tile-sum"><span class="cp-tile-name" id="qa-out-title">Result</span><span class="tag tag-sev-info" id="qa-out-tag"></span><span class="cp-tile-more" data-tile-more hidden></span></span><span class="cp-tile-chev" aria-hidden="true"></span></button></h3>
    <span class="qa-panel-buttons">
      <button type="button" class="btn-sm btn-ghost" id="qa-panel-copy">Copy</button>
      <button type="button" class="btn-sm btn-ghost" id="qa-panel-hide">Close</button>
    </span>
  </div>
  <div class="cp-tile-body" id="qa-out-body" data-tile-body>
    <p class="qa-state"><span id="qa-out-when"></span></p>
    <p class="muted small" id="qa-out-launch" hidden></p>
    <div id="qa-out-cmd" hidden>
      <strong id="qa-out-cmd-head"></strong> · <span id="qa-out-cmd-label"></span><span id="qa-out-cmd-risk"></span>
      <details hidden>
        <summary>Command <span id="qa-out-cmd-note" class="muted small" hidden>Shortened</span></summary>
        <pre id="qa-out-cmd-text" class="mp-code" hidden></pre>
      </details>
    </div>
    <pre id="qa-output" class="mp-code"></pre>
    <p class="qa-late muted small" id="qa-out-late" hidden>This is taking longer than usual. The result will appear under <a href="agent.php?id=<?= $id ?>&amp;tab=timeline" data-ep-tab="timeline">Activity</a>.</p>
  </div>
</section>
<?php // Says a new state once ("Disk space: Finished"); outside the panel, so it is in the page before it speaks. ?>
<p class="sr-only" id="qa-out-live" aria-live="polite"></p>
</div>
<footer class="ep-footer"><span><?= trim((string)($ctx['agentVersion'] ?? '')) !== '' ? 'Milepost agent ' . e((string)$ctx['agentVersion']) : 'Milepost agent version not reported yet' ?></span></footer>
</div>
<script src="assets/js/endpoint.js?v=<?= MP_ASSET_VER ?>-ep3" defer></script>
<script src="assets/js/computer_alerts.js?v=<?= MP_ASSET_VER ?>-oa4" defer></script>
<?php // Not deferred: the script below tells its times with this file's clock as the page loads. ?>
<script src="assets/js/computer_activity.js?v=<?= MP_ASSET_VER ?>-ca2"></script>
<?php // Not deferred either: the script below wires its result panel with this file as the page loads. ?>
<script src="assets/js/computer_status_tile.js?v=<?= MP_ASSET_VER ?>-st2"></script>

<script>
/* Phase 5 Tier B — Technician Workspace controller (vanilla JS; textContent/createElement only). */
(function () {
  'use strict';
  var AGENT = <?= (int)$id ?>;
  var CSRF  = <?= json_encode($csrf) ?>;
  var TABS  = ['overview','actions','console','software','scripts','timeline','performance','details'];
  var START = <?= json_encode($active) ?>;   // the panel this page was opened on (allowlisted by agent.php)

  function el(tag, cls, txt) { var n = document.createElement(tag); if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = txt; return n; }
  // The clock times are told on, and the words for a job: assets/js/computer_activity.js, loaded just above.
  var ACT = window.mpComputerActivity || {};
  var tlClockPrefs = ACT.clockPrefs, tlParts = ACT.parts, tlClock = ACT.clock, tlFull = ACT.full, tlPlain = ACT.plain;

  /* ── Tabs. Five visible tabs over the eight panels: a tab shows every panel whose data-ws-in names it.
     `key` is a panel key from TABS (the page's allowlist). The address keeps that key (?tab=…), so a
     reload, an old link and a form's return all land on the same panel; a key that is not its tab's
     first panel (console, scripts, performance) also scrolls to that panel. ── */
  var wrap = document.querySelector('[data-ws]');
  var tabBtns = wrap ? wrap.querySelectorAll('[data-ws-tab]') : [];
  var panels  = wrap ? wrap.querySelectorAll('[data-ws-panel]') : [];
  function panelOf(key) { return wrap ? wrap.querySelector('[data-ws-panel="' + key + '"]') : null; }
  function tabOf(key) { var panel = panelOf(key); return panel ? panel.getAttribute('data-ws-in') : 'overview'; }
  /* Bring something on the shown tab into view. A closed disclosure around it is opened first. */
  function reveal(node) {
    if (!node) return;
    for (var up = node; up && up !== document.body; up = up.parentNode) {
      if (up.tagName === 'DETAILS') up.open = true;
    }
    try { node.scrollIntoView({ block: 'start' }); } catch (e) {}
  }
  function activate(key, push, targetId) {
    if (TABS.indexOf(key) === -1 || !panelOf(key)) key = 'overview';
    var tab = tabOf(key);
    for (var i = 0; i < tabBtns.length; i++) {
      var on = tabBtns[i].getAttribute('data-ws-tab') === tab;
      tabBtns[i].classList.toggle('active', on);
      tabBtns[i].setAttribute('aria-selected', on ? 'true' : 'false');
      tabBtns[i].tabIndex = on ? 0 : -1;
    }
    for (var j = 0; j < panels.length; j++) {
      panels[j].classList.toggle('active', panels[j].getAttribute('data-ws-in') === tab);
    }
    shownTab = tab; dock();
    if (push) {
      try { var u = new URL(window.location.href); u.searchParams.set('id', AGENT); u.searchParams.set('tab', key);
            u.hash = targetId ? '#' + targetId : '';
            window.history.replaceState(null, '', u.toString()); } catch (e) {}
    }
    if (tab === 'timeline') timelineInit();
    var target = targetId ? document.getElementById(targetId) : null;
    if (target && wrap.contains(target)) reveal(target);
    else if (key !== tab) reveal(panelOf(key));
  }
  for (var t = 0; t < tabBtns.length; t++) {
    tabBtns[t].addEventListener('click', function (ev) { activate(ev.currentTarget.getAttribute('data-ws-tab'), true); });
    tabBtns[t].addEventListener('keydown', function (ev) {
      var index = Array.prototype.indexOf.call(tabBtns, ev.currentTarget), next = index;
      if (ev.key === 'ArrowRight') next = (index + 1) % tabBtns.length;
      else if (ev.key === 'ArrowLeft') next = (index + tabBtns.length - 1) % tabBtns.length;
      else if (ev.key === 'Home') next = 0;
      else if (ev.key === 'End') next = tabBtns.length - 1;
      else return;
      ev.preventDefault(); tabBtns[next].focus(); activate(tabBtns[next].getAttribute('data-ws-tab'), true);
    });
  }
  /* Links on this page to one of its own panels switch without a page load. The fragment, when the link
     has one, is where it lands (the open alerts block, recent commands). */
  document.querySelectorAll('[data-ep-tab]').forEach(function(link) { link.addEventListener('click', function(ev) {
    ev.preventDefault();
    var hash = (link.getAttribute('href') || '').split('#')[1] || '';
    activate(link.dataset.epTab, true, hash);
  }); });

  /* ── Page head: the two menus and the buttons that open a panel. Nothing here runs anything: a tool is
     run from its own row on the Run tab, and Restart only chooses "Restart" in the command form. ── */
  var menus = document.querySelectorAll('[data-cp-menu]');
  function closeMenus(except) { for (var m = 0; m < menus.length; m++) if (menus[m] !== except) menus[m].open = false; }
  // One open at a time. The other closes at once, on the press that opens a menu (a mouse, Enter or Space):
  // "toggle" arrives later, so two quick presses would otherwise leave the first menu open and close the
  // second. "toggle" still covers any other way a menu opens.
  Array.prototype.forEach.call(menus, function (menu) {
    var summary = menu.querySelector('summary');
    if (summary) summary.addEventListener('click', function () { closeMenus(menu); });
    menu.addEventListener('toggle', function () { if (menu.open) closeMenus(menu); });
  });
  document.addEventListener('click', function (ev) {
    if (!(ev.target instanceof Element) || !ev.target.closest('[data-cp-menu]')) closeMenus(null);
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key !== 'Escape') return;
    for (var m = 0; m < menus.length; m++) {
      if (menus[m].open) { menus[m].open = false; var s = menus[m].querySelector('summary'); if (s) s.focus(); }
    }
  });
  document.querySelectorAll('[data-cp-go]').forEach(function (link) {
    link.addEventListener('click', function (ev) {
      var key = link.getAttribute('data-cp-go');
      if (!panelOf(key)) return;                       // not on this page: follow the link
      ev.preventDefault();
      closeMenus(null);
      activate(key, true, link.getAttribute('data-cp-target') || '');
      if (!link.hasAttribute('data-cp-target')) reveal(panelOf(key));
      if (link.hasAttribute('data-cp-restart')) {
        var type = document.getElementById('job_type');
        if (type) { type.value = 'restart'; type.dispatchEvent(new Event('change', { bubbles: true })); type.focus(); }
      } else {
        var first = link.hasAttribute('data-cp-target')
          ? document.querySelector('#' + link.getAttribute('data-cp-target') + ' input:not([type=hidden]), #' + link.getAttribute('data-cp-target') + ' button, #' + link.getAttribute('data-cp-target') + ' summary')
          : panelOf(key).querySelector('select, textarea, input:not([type=hidden]), summary, button');
        if (first) first.focus({ preventScroll: true });
      }
    });
  });
  /* When something happened, on the person's own clock (tlClockPrefs, above): "today, 9:12 am" or
     "Nov 6, 2:40 pm". Used for "Last seen", for Recent commands and for the result panel; app.js uses it
     for the rows it adds to Recent commands. */
  function whenWords(at) {
    var clock = tlClockPrefs(), then = tlParts(at, clock), today = tlParts(new Date(), clock);
    var time = tlClock(then, clock);
    var options = { timeZone: clock.zone, month: 'short', day: 'numeric' };
    if (then.year !== today.year) options.year = 'numeric';
    return (then.year === today.year && then.month === today.month && then.day === today.day)
      ? 'today, ' + time : new Intl.DateTimeFormat(clock.lang, options).format(at) + ', ' + time;
  }
  window.mpComputerWhen = whenWords;
  document.querySelectorAll('time[data-cp-when]').forEach(function (node) {
    var at = new Date(node.getAttribute('datetime'));
    if (isNaN(at.getTime())) return;
    node.textContent = whenWords(at);
    node.title = tlFull(at, tlClockPrefs());
  });

  /* Inject a hidden {tab} into every agent.php POST form so the PRG redirect returns to this tab.
     (Quick Actions use tools_action.php via fetch and are unaffected; archive redirects to index.php
     and ignores tab.) Keeps the frozen card closures untouched. */
  for (var p = 0; p < panels.length; p++) {
    var pk = panels[p].getAttribute('data-ws-panel');
    if (TABS.indexOf(pk) === -1) pk = panels[p].getAttribute('data-ws-in');
    var forms = panels[p].querySelectorAll('form');
    for (var f = 0; f < forms.length; f++) {
      if (forms[f].querySelector('input[name="tab"]')) continue;
      var hid = document.createElement('input'); hid.type = 'hidden'; hid.name = 'tab'; hid.value = pk;
      forms[f].appendChild(hid);
    }
  }

  /* ── The result panel (shared by the tools list, Recent commands and the history's "View result"). ── */
  var outCard = document.getElementById('qa-output-card');
  var outPre  = document.getElementById('qa-output');
  var outTitle= document.getElementById('qa-out-title');
  var outTag  = document.getElementById('qa-out-tag');
  var outWhen = document.getElementById('qa-out-when');
  var outLate = document.getElementById('qa-out-late');
  var outLaunch = document.getElementById('qa-out-launch');
  var outCmd = document.getElementById('qa-out-cmd');
  var cmdHead = document.getElementById('qa-out-cmd-head');
  var cmdLabel = document.getElementById('qa-out-cmd-label');
  var cmdRisk = document.getElementById('qa-out-cmd-risk');
  var cmdText = document.getElementById('qa-out-cmd-text');
  var cmdNote = document.getElementById('qa-out-cmd-note');
  var hideBtn = document.getElementById('qa-panel-hide');
  var copyBtn = document.getElementById('qa-panel-copy');
  var runLayout = document.querySelector('[data-run-layout]');
  var shownTab = tabOf(START);  // the visible tab; activate() keeps it
  var activeJob = null, timer = null, attempts = 0;
  var POLL_MAX = 80;            // hard cap: stop polling a stuck/queued job (~ a few minutes)
  // Folding, the look for each state, the words said once per state, "· 1 more running":
  // assets/js/computer_status_tile.js, loaded just above.
  var tile = window.mpStatusTile ? window.mpStatusTile.create(outCard) : null;
  var shownJob = null;          // the job the panel shows, kept after it ends; "1 more running" leaves it out
  // The panel sits beside the list while the Run tab is open and the panel has something to show.
  function dock() { if (runLayout) runLayout.classList.toggle('is-docked', shownTab === 'actions' && !!outCard && !outCard.hidden); }
  if (hideBtn) hideBtn.addEventListener('click', function () { if (outCard) outCard.hidden = true;
    showCommand(null, ''); outLaunch.hidden = true;
    if (timer) { clearTimeout(timer); timer = null; } activeJob = null; if (tile) tile.reset(); dock(); });
  /* The other jobs on this computer still waiting or running, as Recent commands shows them (app.js keeps its
     rows current; no read of its own). */
  var jobRows = document.querySelector('.jobs-table tbody');
  function countOthers() {
    if (!tile) return;
    var running = 0, waiting = 0, rows = jobRows ? jobRows.querySelectorAll('tr[data-job]') : [];
    for (var r = 0; r < rows.length; r++) {
      if (Number(rows[r].getAttribute('data-job')) === shownJob) continue;
      var state = rows[r].querySelector('.tag');
      if (!state) continue;
      if (state.classList.contains('tag-running')) running++;
      else if (state.classList.contains('tag-queued')) waiting++;
    }
    tile.more(running, waiting);
  }
  if (tile && jobRows && window.MutationObserver) {
    new MutationObserver(function () { if (outCard && !outCard.hidden) countOthers(); })
      .observe(jobRows, { childList: true, subtree: true, attributes: true, attributeFilter: ['class'] });
  }
  if (copyBtn) copyBtn.addEventListener('click', function () {
    if (!navigator.clipboard || !navigator.clipboard.writeText) return;
    navigator.clipboard.writeText(outPre.textContent).then(function () { if (typeof window.mpToast === 'function') window.mpToast('Copied'); }, function () {});
  });
  // The states a result can be in: the words on the tag, and the tag's colour.
  var RESULT = { sending: ['Sending', 'tag-sev-info'], loading: ['Loading', 'tag-sev-info'], queued: ['Waiting', 'tag-sev-info'],
                 running: ['Running', 'tag-sev-info'], done: ['Finished', 'tag-done'], error: ['Failed', 'tag-sev-critical'],
                 expired: ['Did not finish in time', 'tag-sev-critical'], late: ['Still running', 'tag-sev-warning'] };
  function jobTime(value) { var at = value ? new Date(String(value).replace(' ', 'T') + 'Z') : null; return at && !isNaN(at.getTime()) ? at : null; }
  /* "38 seconds", "2 minutes", "1 hour". */
  function tookWords(seconds) {
    seconds = Math.max(0, Math.round(seconds));
    if (seconds < 60) return seconds === 1 ? '1 second' : seconds + ' seconds';
    var minutes = Math.round(seconds / 60);
    if (minutes < 60) return minutes === 1 ? '1 minute' : minutes + ' minutes';
    var hours = Math.round(minutes / 60);
    return hours === 1 ? '1 hour' : hours + ' hours';
  }
  function showCommand(job, title) {
    var command = job && job.command;
    var details = cmdText.parentElement;
    outCmd.hidden = !command;
    if (!command) {
      details.hidden = cmdText.hidden = cmdNote.hidden = true;
      cmdHead.textContent = cmdLabel.textContent = cmdRisk.textContent = cmdText.textContent = '';
      return;
    }
    var hasText = typeof command.text === 'string';
    var pending = job.status === 'queued' || job.status === 'running';
    // Open on the first live read, preserve a manual fold on polls, and fold at completion.
    if (!pending || details.hidden) details.open = pending && hasText;
    details.hidden = cmdText.hidden = !hasText;
    var body = hasText ? command.text : '';
    if (cmdText.textContent !== body) cmdText.textContent = body;
    cmdNote.hidden = !hasText || !command.truncated;
    cmdHead.textContent = job.status === 'queued' ? 'Waiting to run' : pending ? 'Running' : 'What ran';
    cmdLabel.textContent = command.kind === 'command' && title ? title : command.label;
    cmdRisk.textContent = command.risk ? ' · Risk: ' + command.risk : '';
  }
  // Fills the panel: what ran, its state, when it started and how long it took, and what came back.
  // `state` is a key of RESULT; `job` is the job as agent_jobs.php sends it, when there is one.
  // Deliberately does NOT scroll: see revealOutput().
  function showResult(title, state, text, job) {
    if (!outCard) return;
    outCard.hidden = false;
    outTitle.textContent = title || 'Result';
    var look = RESULT[state] || RESULT.running;
    var failedWith = state === 'error' && job && job.exit_code !== null && job.exit_code !== undefined && Number(job.exit_code) !== 0;
    outTag.className = 'tag ' + look[1];
    outTag.textContent = failedWith ? 'Failed (exit code ' + Number(job.exit_code) + ')' : look[0];
    var started = job ? jobTime(job.created_at) : null, ended = job ? jobTime(job.finished_at) : null;
    outWhen.textContent = !started ? '' : whenWords(started) + (ended ? ', took ' + tookWords((ended - started) / 1000) : '');
    outLaunch.textContent = job && job.launch_note || '';
    outLaunch.hidden = !outLaunch.textContent;
    showCommand(job, title);
    outPre.textContent = text;
    outPre.className = 'mp-code' + (state === 'error' || state === 'expired' ? ' qa-err' : '');
    if (outLate) outLate.hidden = state !== 'late';
    if (tile) { tile.show(RESULT[state] ? state : 'running', outTag.textContent, outTitle.textContent); countOthers(); }
    dock();
  }
  // Scrolling the page belongs ONLY to a click the operator just made. showResult() runs on every poll
  // tick, and watchLatest() auto-opens an already-running job on page load, so scrolling inside
  // showResult() would drag the page to the panel on arrival and then again every 1.5 to 6 seconds for the
  // whole life of that job, fighting anyone trying to read the rest of the page. `reveal` is
  // therefore opt-in per call site: true for a Run or a "View result" click, false for the page-load
  // auto-resume. Never scroll from a poll update.
  function revealOutput() { try { if (outCard) outCard.scrollIntoView({ block: 'nearest' }); } catch (e) {} }
  // `first` is what the panel says until the first read comes back: a job just sent is waiting for the
  // computer; a result someone asked to see is being loaded.
  function watch(jobId, title, reveal, first) { activeJob = jobId; shownJob = Number(jobId); attempts = 0; if (timer) clearTimeout(timer);
    showResult(title, first || 'queued', first === 'loading' ? 'Loading the result…' : 'Waiting for this computer to check in…', null);
    if (reveal) revealOutput(); pollJob(title); }
  /* What to call a job when nobody gave a name: the tool's own name, else what Recent commands calls it. */
  function jobTitle(j) {
    if (j.action_name) return j.action_name;
    var cell = document.querySelector('.jobs-table tr[data-job="' + Number(j.id) + '"] td');
    return cell && cell.textContent.trim() ? cell.textContent.trim() : tlPlain({ type: 'command', title: j.job_type }).title;
  }
  function pollJob(title) {
    var jobId = activeJob;   // the job this poll belongs to; guards a late response after Close / a job switch
    if (!jobId) return;
    attempts++;
    fetch('agent_jobs.php?id=' + AGENT + '&job=' + jobId, { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (activeJob !== jobId) return;   // Closed, or the user switched watched jobs mid-flight: drop this response.
        if (d.ok && d.job) {
          var j = d.job, name = title || jobTitle(j);
          if (j.running) {
            if (attempts >= POLL_MAX) { showResult(name, 'late', j.output || 'No result yet.', j); activeJob = null; return; }
            showResult(name, j.status === 'queued' ? 'queued' : 'running',
              j.output || (j.status === 'queued' ? 'Waiting for this computer to check in…' : 'Running…'), j);
            var delay = Math.min(1500 + attempts * 250, 6000);   // backoff so a queued/offline job never hammers
            timer = setTimeout(function () { pollJob(title); }, delay); return;
          }
          showResult(name, RESULT[j.status] ? j.status : 'done', j.output || 'Nothing was printed.', j);
        }
        activeJob = null;
      })
      .catch(function () {
        if (activeJob !== jobId) return;   // stale poll for a closed/replaced job: leave the current watch alone
        if (attempts < POLL_MAX) { timer = setTimeout(function () { pollJob(title); }, 3000); }
        else activeJob = null;
      });
  }
  // "View result" in Recent commands (rows from the server and rows app.js adds) opens that job here.
  document.addEventListener('click', function (ev) {
    var button = ev.target instanceof Element ? ev.target.closest('[data-job-result]') : null;
    if (!button) return;
    var row = button.closest('tr');
    watch(Number(button.getAttribute('data-job-result')), row && row.cells[0] ? row.cells[0].textContent.trim() : '', true, 'loading');
  });

  /* ── Tools (the Run tab): one row per tool, with its Run button always in view. Same request as before;
     only present when tools are on. ── */
  var qaWrap = document.getElementById('qa-actions');
  var RISK = { read: 'tag-sev-info', standard: 'tag-sev-info', elevated: 'tag-sev-warning', destructive: 'tag-sev-critical' };
  var TIER_WORDS = { read: 'Checks only', standard: 'Changes this computer', elevated: 'Admin only', destructive: 'May interrupt work' };
  function loadCatalog() {
    if (!qaWrap) return;
    fetch('tools_data.php', { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        qaWrap.textContent = '';
        var menuTools = document.querySelector('[data-cp-tools]');
        if (menuTools) { menuTools.textContent = ''; menuTools.hidden = true; }
        if (!d.ok || !d.enabled || !(d.actions || []).length) {
          qaWrap.appendChild(el('p', 'muted small', d.enabled === false ? 'Tools are turned off for your team. An administrator can turn them on.' : 'No tools are available for your role.'));
          return;
        }
        for (var i = 0; i < d.actions.length; i++) {
          var toolRow = actionRow(d.actions[i]);
          qaWrap.appendChild(toolRow);
          if (menuTools) menuTools.appendChild(menuTool(d.actions[i], toolRow));
        }
        if (menuTools && menuTools.children.length) menuTools.hidden = false;
      }).catch(function () {
        qaWrap.textContent = '';
        var line = el('p', 'muted small', 'Tools could not be loaded. ');
        var again = el('button', 'btn-sm btn-ghost', 'Try again'); again.type = 'button';
        again.addEventListener('click', function () { qaWrap.textContent = 'Loading…'; loadCatalog(); });
        line.appendChild(again); qaWrap.appendChild(line);
      });
  }
  /* One entry in the head's "Run a tool" menu: it shows that tool's row on the Run tab, with focus on its
     Run button. That button, with its question where the tool has one, is what runs it. */
  function menuTool(a, toolRow) {
    var item = el('button', null, a.display_name);
    item.type = 'button';
    item.addEventListener('click', function () {
      closeMenus(null);
      activate('actions', true);
      reveal(toolRow);
      toolRow.classList.add('is-target');
      window.setTimeout(function () { toolRow.classList.remove('is-target'); }, 2000);
      var run = toolRow.querySelector('button'); if (run) run.focus({ preventScroll: true });
    });
    return item;
  }
  /* A tool that asks first (it has parameters, or it needs a confirmation) says so with "Run…". */
  function asksFirst(a) { return Boolean(a.requires_confirm) || (a.params || []).length > 0; }
  function actionRow(a) {
    var rowEl = el('div', 'qa-item tool-row');
    var copy = el('div', 'tool-copy');
    copy.appendChild(el('strong', 'tool-name', a.display_name));
    if (a.description) copy.appendChild(el('span', 'tool-desc', a.description));
    rowEl.appendChild(copy);
    rowEl.appendChild(el('span', 'tag ' + (RISK[a.tier] || 'tag-sev-info'), TIER_WORDS[a.tier] || 'Read before running'));
    var btn = el('button', 'btn-sm btn-ghost tool-run', asksFirst(a) ? 'Run…' : 'Run');
    btn.type = 'button';
    btn.setAttribute('aria-label', (asksFirst(a) ? 'Run… ' : 'Run ') + a.display_name);
    btn.addEventListener('click', function () { runAction(a, btn); });
    rowEl.appendChild(btn);
    return rowEl;
  }
  /* A tool with parameters or a required confirmation is asked about in the page's own dialog (agent.php),
     which also takes the parameters; then it is run. A plain check runs at once. */
  function runAction(a, btn) {
    if (!asksFirst(a)) { sendAction(a, {}, btn); return; }
    var fields = (a.params || []).map(function (pm) {
      return { name: pm.name, label: pm.label, options: pm.enum || null, number: pm.type === 'integer' || pm.type === 'number' };
    });
    window.mpComputerConfirm({ title: 'Run "' + a.display_name + '" on this computer now?', body: a.description || '',
      ok: 'Run on this computer', danger: a.tier === 'destructive', opener: btn, fields: fields })
      .then(function (answer) { if (answer) sendAction(a, answer === true ? {} : answer, btn); });
  }
  function sendAction(a, params, btn) {
    shownJob = null; btn.disabled = true; showResult(a.display_name, 'sending', 'Sending…', null); revealOutput();
    fetch('tools_action.php', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, credentials: 'same-origin',
      body: new URLSearchParams({ csrf: CSRF, action: 'run', action_id: a.id, agent_id: AGENT,
        confirm: a.requires_confirm ? '1' : '0', params: JSON.stringify(params) })
    }).then(function (r) { return r.json(); })
      .then(function (d) { btn.disabled = false;
        if (d && d.ok) watch(d.job_id, a.display_name, true, 'queued');   // operator clicked Run: bring it into view
        else showResult(a.display_name, 'error', (d && d.error) ? d.error : 'The tool could not be run.', null); })
      .catch(function () { btn.disabled = false; showResult(a.display_name, 'error', 'The request did not reach Milepost. Check your connection and try again.', null); });
  }
  function watchLatest() {
    fetch('agent_jobs.php?id=' + AGENT, { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d.ok && (d.jobs || []).length) {
          var j = d.jobs[0];
          // Page-load auto-resume: show the running job, but NEVER move the page under the operator.
          if (j.running) watch(j.id, jobTitle(j), false, 'loading');
        }
      })
      .catch(function () {});
  }
  loadCatalog();
  watchLatest();

  /* ── Activity: the history is assets/js/computer_activity.js, the same on the Mac and Linux page. It is read
     the first time this tab opens; its "View result" opens that job's result here, in the Run tab's panel. ── */
  var tlInited = false;
  function timelineInit() {
    if (tlInited) return; tlInited = true;
    var feed = document.querySelector('[data-timeline]');
    if (feed) feed.setAttribute('data-tl-wanted', '1');
    // The open alerts block above the history loads with it (assets/js/computer_alerts.js).
    var openAlerts = document.querySelector('[data-open-alerts]');
    if (openAlerts) openAlerts.setAttribute('data-oa-wanted', '1');
    document.dispatchEvent(new CustomEvent('mp:activity-open'));
  }
  document.addEventListener('mp:activity-result', function (ev) {
    if (ev.detail && ev.detail.job) watch(ev.detail.job, ev.detail.title || '', true, 'loading');
  });

  // If the page opens on the Activity tab (?tab=timeline), its history is read at once.
  var initActive = wrap ? (wrap.querySelector('.ws-tab.active') || {}) : {};
  if (initActive.getAttribute && initActive.getAttribute('data-ws-tab') === 'timeline') timelineInit();
  // A link that named a panel under its tab (?tab=console, scripts, performance), or a place on the shown
  // tab (#recent-commands, #rename), lands there. The open alerts block brings itself into view.
  var startHash = (window.location.hash || '').slice(1);
  var startTarget = /^[a-z][a-z0-9-]*$/.test(startHash) ? document.getElementById(startHash) : null;
  if (startTarget && wrap && wrap.contains(startTarget) && startTarget.closest('.ws-panel.active') && !startTarget.hasAttribute('data-open-alerts')) reveal(startTarget);
  else if (START !== tabOf(START)) reveal(panelOf(START));
})();
</script>
<?php
}
