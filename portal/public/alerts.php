<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/alert_reminders.php';   // pure parse — for the truthful escalation-status line
require_once __DIR__ . '/../lib/feature_customer_scope.php';
require_once __DIR__ . '/../lib/client_filter.php';
enforce_https();
$user = require_login();
// The client filter that stays across Alerts, Updates, Software and Network (audit D, D12): the page's own
// Client choice opens on it. Reads only: no action below, and nothing in alerts_action.php, looks at it.
$clientFilter = mp_client_filter();
$isAdmin = (($user['role'] ?? '') === 'admin');   // maintenance-window mutations are admin-only (mirrors the server gate)
$csrf = csrf_token();

// Escalation visibility (Phase 2.2): state the reminder chain's REAL configured state, from the
// same fail-closed parse the cron uses — never a hardcoded claim. Read-only.
$alertsCfg = cfg('alerts', []);
$rcfg = mp_reminder_config(is_array($alertsCfg) ? $alertsCfg : []);
$reminderClients = $rcfg === null ? [] : mp_feature_scoped_clients(db(), mp_feature_config_scope($alertsCfg['escalation']), tenant_require());
if ($reminderClients === []) $rcfg = null;

layout_header('Alerts', $user);
?>
<link rel="stylesheet" href="assets/css/attention.css?v=<?= e(MP_ASSET_VER) ?>-alerts7">
<div class="alerts-page alerts-triage">
<?php
$platformSettings = mp_settings_platform($user);
$helpLink = mp_help_link($user, 'mp-work-alert');
// The line under the title is rewritten by the script below as the list loads, so it keeps its id.
mp_page_head('Alerts', [
    'note' => function () use ($clientFilter): void { ?><p id="alert-triage-summary" class="page-sub">See what needs a look and who is reviewing it.</p><?php
        echo mp_client_filter_chip($clientFilter, 'alerts.php', [], false); },
    'actions' => ($isAdmin || $platformSettings || $helpLink !== '') ? function () use ($isAdmin, $platformSettings, $helpLink): void { ?>
  <div class="alerts-head-actions">
  <?php if ($isAdmin): ?><button type="button" id="alert-settings-open" class="btn btn-ghost">Rules and quiet hours</button><?php endif; ?>
  <?php if ($platformSettings): ?><a class="btn-sm btn-ghost" href="email_test.php">Email delivery</a><?php endif; ?>
  <?= $helpLink ?>
  </div>
<?php } : null]); ?>
<?php if ($isAdmin): ?>
  <div class="seg alerts-settings-tabs" id="section-tabs" role="group" aria-label="Alert settings views" hidden>
    <button type="button" class="seg-btn is-on" data-section="alerts" aria-pressed="true">Alerts</button>
    <button type="button" class="seg-btn" data-section="rules" aria-pressed="false">Alert rules</button>
    <button type="button" class="seg-btn" data-section="windows" aria-pressed="false">Quiet hours</button>
  </div>
<?php endif; ?>


<div class="seg-switched" data-section="alerts">
  <section class="card alerts-list-card">
    <div class="card-head">
      <h3 class="sr-only">Alert list</h3>
      <div class="seg" id="filter-tabs" role="group" aria-label="Filter alert status">
        <button type="button" class="seg-btn is-on" data-status="active" aria-pressed="true">Open</button>
        <button type="button" class="seg-btn" data-status="resolved" aria-pressed="false">Resolved</button>
        <button type="button" class="seg-btn" data-status="all" aria-pressed="false">All</button>
      </div>
    </div>
    <div class="alert-triage-filters" role="search" aria-label="Filter alerts">
      <label>Priority<select id="alert-priority"><option value="">Any priority</option><option value="critical">Urgent</option><option value="warning">Can wait</option><option value="info">For information</option></select></label>
      <label>Client<select id="alert-client"><option value="">All clients</option></select></label>
      <label>Assigned to<select id="alert-assignee"><option value="">Anyone</option><option value="0">Nobody</option></select></label>
      <label class="alert-search">Filter<input type="search" id="alert-search" placeholder="Computer or alert" autocomplete="off"></label>
      <button type="button" id="alert-filter-clear" class="btn-sm btn-ghost" hidden>Clear filters</button>
    </div>
    <p id="alert-filter-count" class="muted small" role="status"></p>
    <p id="alert-freshness" class="alert-freshness" role="status">Loading the latest alerts…</p>
    <div id="alert-load-error" class="alert-load-error" role="status" hidden><strong>Some reports didn't load.</strong> What you see may be incomplete: any rows below are from the last successful check. <button type="button" id="alert-retry" class="btn-sm btn-ghost">Try again</button></div>
    <div class="alert" id="network-alerts-unavailable" hidden>Network availability alerts are not ready yet; computer alerts below are still current.</div>
    <div class="alert" id="network-rules-unavailable" hidden>Interface alert rules are not ready yet; other alert sources below are still current.</div>
    <table class="grid alerts-table">
      <thead>
        <tr><th scope="col" class="alert-c-select"><label class="alert-select-label"><input type="checkbox" id="alert-select-all"><span class="sr-only">Select every alert shown</span></label></th><th scope="col" class="alert-c-priority">Priority</th><th scope="col" class="alert-c-device">Computer or network equipment</th><th scope="col" class="alert-c-problem">What needs a look</th><th scope="col" class="alert-c-owner">Assigned</th><th scope="col" class="alert-c-actions">Next step</th></tr>
      </thead>
      <tbody id="alerts-body">
        <tr><td class="alert-c-select"></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td></td></tr>
        <tr><td class="alert-c-select"></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td></td></tr>
        <tr><td class="alert-c-select"></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td><span class="mp-skel"></span></td><td></td></tr>
      </tbody>
    </table>
    <?php /* Ticked rows: one bar acts on all of them, through the same request a row's own button sends, one
             alert at a time, after a question in the page's own dialog. It sits after the list and stays in
             view at the foot of the window while the list scrolls, so ticking a row never moves the rows.
             What a screen reader hears lives outside the bar, which is hidden until the first tick. */ ?>
    <p id="alert-bulk-live" class="sr-only" role="status" aria-live="polite"></p>
    <div id="alert-bulk" class="alert-bulk" role="group" aria-label="Selected alerts" hidden>
      <span id="alert-bulk-count" class="alert-bulk-count"></span>
      <div class="alert-bulk-actions">
        <?php /* The controls are written in the order they are seen, so Tab follows the eye on every screen.
                 On a narrow screen the bar keeps to two rows: the count with More (the "…" button, as on each
                 row) and Clear, then the two main choices. Pause and "Select all" wait behind More there and
                 open under the main choices; wider, everything sits in one row after the count and Clear, and
                 More is not shown. */ ?>
        <button type="button" id="alert-bulk-more-toggle" class="btn-sm btn-ghost alert-bulk-more-toggle" aria-expanded="false" aria-controls="alert-bulk-more" aria-label="More choices for the selected alerts"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg></button>
        <button type="button" id="alert-bulk-clear" class="btn-sm btn-ghost alert-bulk-clear">Clear selection</button>
        <div class="alert-bulk-main">
          <button type="button" id="alert-bulk-ack" class="btn-sm btn-ghost">I'm on it</button>
          <button type="button" id="alert-bulk-resolve" class="btn-sm btn-ghost">Mark resolved</button>
        </div>
        <div id="alert-bulk-more" class="alert-bulk-more">
          <span id="alert-bulk-mute" class="alert-bulk-mute">
            <label for="alert-bulk-minutes">Pause notifications for</label>
            <select id="alert-bulk-minutes"><option value="15">15 minutes</option><option value="60" selected>1 hour</option><option value="240">4 hours</option><option value="1440">1 day</option></select>
            <button type="button" id="alert-bulk-pause" class="btn-sm btn-ghost">Pause</button>
          </span>
          <button type="button" id="alert-bulk-all" class="btn-sm btn-ghost"></button>
        </div>
      </div>
      <div id="alert-bulk-note" class="alert-bulk-note" hidden></div>
    </div>
    <dialog id="alert-confirm" class="alert-confirm" aria-labelledby="alert-confirm-title" aria-describedby="alert-confirm-body">
      <h2 id="alert-confirm-title"></h2>
      <p id="alert-confirm-body"></p>
      <ul id="alert-confirm-list" class="alert-confirm-list"></ul>
      <div class="alert-confirm-actions">
        <button type="button" id="alert-confirm-cancel" class="btn-ghost">Cancel</button>
        <button type="button" id="alert-confirm-ok" class="btn-primary"></button>
      </div>
    </dialog>
<details class="alerts-explainer"><summary>How alerts work</summary>
<p class="muted small alert-legend"><b>I'm on it</b> tells the team you are looking into an alert; it does not fix the computer. <b>Mark resolved</b> closes a computer alert after you have checked it. Network alerts close only when fresh readings show recovery.</p>
<p>
  <?php if ($rcfg === null): ?>
    Follow-up reminders are <b>off</b> for computer alerts. An open computer alert notifies once and then waits.
  <?php else: ?>
    Follow-up reminders are <b>on</b> for <?= $reminderClients === null ? 'computer alerts' : 'computer alerts for enrolled clients' ?>: first after <?= (int)$rcfg['after_min'] ?> min<?= $rcfg['repeat_min'] > 0 ? ', repeating every ' . (int)$rcfg['repeat_min'] . ' min' : ' (once only)' ?>,
    <?= $rcfg['severity'] === 'any' ? 'any severity' : 'critical alerts only' ?><?= count($rcfg['tiers']) > 0 ? ', escalating to ' . count($rcfg['tiers']) . ' additional recipient tier(s) as an alert ages' : '' ?>.
    “I'm on it” stops an alert's reminders.
  <?php endif; ?>
  <?php
    // Effective offline-alert window, and WHERE it comes from — stated so a config.php override can
    // never silently fight the built-in default (72 h, founder decision 2026-07-22). Read-only; a
    // policy 'offline' rule can still override per-scope.
    $offDef = (int)(alert_default_thresholds()['offline']['for_min'] ?? 4320);
    $offCfg = (int)($alertsCfg['offline_after_min'] ?? 0);
    $offEff = $offCfg > 0 ? $offCfg : $offDef;
    $offSrc = $offCfg > 0 ? ($isAdmin ? 'config.php override' : 'set for your team') : 'built-in default';
    $offHuman = $offEff % 1440 === 0 ? ((int)($offEff / 1440) . ' day' . ($offEff === 1440 ? '' : 's'))
              : ($offEff % 60 === 0 ? ((int)($offEff / 60) . ' h') : ($offEff . ' min'));
  ?>
  <br>An enrolled computer is alerted as offline after <b><?= e($offHuman) ?></b> unseen (<?= e($offSrc) ?>; a policy rule can override per scope).
</p>
</details>
  </section>
</div>

<div class="seg-switched" data-section="rules" hidden>
  <section class="card">
    <div class="card-head">
      <h3>Computer alert rules</h3>
      <?php if ($isAdmin): ?><button class="btn-sm btn-ghost" id="rule-add">+ Add rule</button><?php else: ?><span class="muted small">MSP administrators manage rules.</span><?php endif; ?>
    </div>
    <p class="muted small">These rules apply to computers, not to network equipment alerts. The most specific rule wins: <b>Global → Client → Site → Group → Computer</b>.
       Any measurement you don't set here falls back to Milepost's built-in defaults, so alerting
       works out of the box. Print jobs stuck is built in. Other custom measurements appear after a
       successful scheduled script prints a full line like <code>MP-METRIC: custom_backup_age_hours=2</code>.</p>
    <div id="rules-list"><p class="small"><span class="mp-skel"></span> <span class="mp-skel"></span></p></div>

    <?php if ($isAdmin): ?>
    <form id="rule-editor" class="rule-editor" hidden>
      <input type="hidden" id="r-policy-id" value="">
      <div class="rule-editor-row">
        <label>Name<input id="r-name" placeholder="optional"></label>
        <label>Scope
          <select id="r-scope-type">
            <option value="global">Global (all computers)</option>
            <option value="client">Client</option>
            <option value="site">Site</option>
            <option value="group">Group</option>
            <option value="device">Computer</option>
          </select>
        </label>
        <label id="r-target-wrap" hidden>Target<select id="r-scope-id"></select></label>
        <label class="chk"><input type="checkbox" id="r-enabled" checked> Enabled</label>
      </div>
      <table class="grid mini">
        <thead><tr><th>Metric</th><th>Test</th><th>Warning</th><th>Critical</th><th>For (min)</th></tr></thead>
        <tbody id="r-metrics"></tbody>
      </table>
      <div class="rule-editor-actions">
        <button type="submit" class="btn-sm btn-primary">Save rule</button>
        <button type="button" class="btn-sm btn-ghost" id="rule-cancel">Cancel</button>
        <span class="muted small" id="rule-msg"></span>
      </div>
    </form>
    <?php endif; ?>
  </section>
</div>

<div class="seg-switched" data-section="windows" hidden>
  <section class="card">
    <div class="card-head">
      <h3>Quiet hours</h3>
      <?php if ($isAdmin): ?><button class="btn-sm btn-ghost" id="mw-add">+ Add window</button><?php endif; ?>
    </div>
    <p class="muted small">Quiet hours pause computer alerts and automatic fixes. Choose App updates only to keep alerts and fixes running during app upgrades.
       The window applies to the computers you choose. Network equipment alerts keep running.
       Enter times in <b>your local time</b>. Milepost stores them in UTC.</p>
    <div id="mw-list"><p class="small"><span class="mp-skel"></span> <span class="mp-skel"></span></p></div>

    <?php if ($isAdmin): ?>
    <form id="mw-editor" class="rule-editor" hidden>
      <input type="hidden" id="mw-id" value="">
      <div class="rule-editor-row">
        <label>Name<input id="mw-name" placeholder="e.g. Sunday patching"></label>
        <label>Kind
          <select id="mw-purpose">
            <option value="quiet_hours">Quiet hours (pause alerts and fixes)</option>
            <option value="restarts_only">App updates only (alerts and fixes keep running)</option>
          </select>
        </label>
        <label>Scope
          <select id="mw-scope-type">
            <option value="global">Global (all computers)</option>
            <option value="client">Client</option>
            <option value="site">Site</option>
            <option value="group">Group</option>
            <option value="device">Computer</option>
          </select>
        </label>
        <label id="mw-target-wrap" hidden>Target<select id="mw-scope-id"></select></label>
        <label class="chk"><input type="checkbox" id="mw-enabled" checked> Enabled</label>
      </div>
      <div class="rule-editor-row">
        <label>Start (your local time)<input type="datetime-local" id="mw-start"></label>
        <label>End (your local time)<input type="datetime-local" id="mw-end"></label>
        <label>Repeat
          <select id="mw-recurrence">
            <option value="none">Once</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </select>
        </label>
      </div>
      <p class="muted small" id="mw-utc-hint"></p>
      <div class="rule-editor-actions">
        <button type="submit" class="btn-sm btn-primary">Save window</button>
        <button type="button" class="btn-sm btn-ghost" id="mw-cancel">Cancel</button>
        <span class="muted small" id="mw-msg"></span>
      </div>
    </form>
    <?php endif; ?>
  </section>
</div>

</div>
<script>
(function () {
  const CSRF = <?= json_encode($csrf) ?>;
  const ADMIN = <?= $isAdmin ? 'true' : 'false' ?>;   // gate maintenance-window add/edit/delete controls
  // The client the page opens on (the shared client filter, lib/client_filter.php), or '' for every client.
  const OPEN_CLIENT = <?= json_encode($clientFilter['client'] !== null ? (string)$clientFilter['client']['id'] : '') ?>;
  let clientsFilled = false;
  /* The client the list is asked for by (the one the page opened on, then each new Client choice), so that
     client's alerts are complete however busy the team is: the server narrows the list before its cap. */
  let narrowTo = OPEN_CLIENT;
  /* The client the Client choice shows: the choice once it is filled, the client the page opened on before. */
  const chosenClientId = () => (clientsFilled ? $('alert-client').value : OPEN_CLIENT);
  function askFor(id) { if (narrowTo !== id) { narrowTo = id; load(); } }
  /* A new Client choice is the shared filter's too: the address says it, and the other lists open on it.
     The page itself is asked again with ?client=, which is how the choice is remembered (a read, nothing more). */
  function rememberClient(id) {
    const url = 'alerts.php?client=' + encodeURIComponent(id || 'all');
    try { history.replaceState(history.state, '', id ? url : 'alerts.php'); } catch (e) { /* the address stays */ }
    fetch(url, { headers: { 'Accept': 'text/html' }, credentials: 'same-origin' }).catch(() => {});
    const chip = document.querySelector('.client-filter');
    if (chip && String(chip.getAttribute('data-client-filter')) !== String(id)) chip.remove();
  }
  const OPS = { gt: '>', lt: '<', gte: '≥', lte: '≤', eq: '=' };
  let state = 'active';
  let data = { alerts: [], rules: [], scopes: {}, metrics: [] };
  let loadSequence = 0;
  let loadedOnce = false;
  let editThresholds = {};   // the doc of the rule being edited — preserved across save (see collectThresholds)
  // Ticked rows, by kind and id: a computer alert and a network incident can have the same id.
  const picked = new Set();
  let shown = [];          // the rows the list shows now, in order
  let bulkBusy = false;    // the bar is sending; the list does not refresh under it
  const keyOf = (a) => String(a.resource_kind || 'agent') + ':' + Number(a.id);
  const canPick = (a) => a.status === 'open' || a.status === 'acked';

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  };

  function humanAge(secs) {
    if (secs === null || secs === undefined || !Number.isFinite(Number(secs))) return 'Time unavailable';
    secs = Math.max(0, Number(secs));
    if (secs < 60) return 'Less than a minute ago';
    const size = secs >= 86400 ? 86400 : (secs >= 3600 ? 3600 : 60);
    const unit = size === 86400 ? 'day' : (size === 3600 ? 'hour' : 'minute');
    const n = Math.floor(secs / size);
    return n + ' ' + unit + (n === 1 ? '' : 's') + ' ago';
  }

  async function post(params) {
    params.csrf = CSRF;
    const r = await fetch('alerts_action.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(params)
    });
    return r.json().catch(() => ({ ok: false }));
  }

  async function load() {
    const sequence = ++loadSequence;
    try {
      // The alerts of one client are asked for by client, so a busy team cannot crowd them out of the list.
      const client = narrowTo;
      const r = await fetch('alerts_data.php?status=' + encodeURIComponent(state) + (client ? '&client=' + encodeURIComponent(client) : ''), { headers: { 'Accept': 'application/json' } });
      if (!r.ok) throw new Error('Alerts unavailable');
      const next = await r.json();
      if (sequence !== loadSequence) return;
      if (!next || next.ok !== true || !Array.isArray(next.alerts)) throw new Error('Alerts unavailable');
      data = next;
      loadedOnce = true;
      $('alert-load-error').hidden = true;
      $('alert-freshness').textContent = 'Based on reports received by ' + personClock(new Date()) + '. The list refreshes while you are not using a control.';
      $('network-alerts-unavailable').hidden = data.network_alerts_ready !== false;
      $('network-rules-unavailable').hidden = data.network_rules_ready !== false;
      fillTriageFilters();
      renderAlerts();
      renderRules();
      renderWindows();
    } catch (e) {
      if (sequence !== loadSequence) return;
      $('alert-load-error').hidden = false;
      if (!loadedOnce) {
        $('alert-freshness').textContent = 'The current alert list is unavailable.';
        $('alerts-body').textContent = '';
      }
    }
  }

  /* The time of day on the signed-in person's own clock: their 8 West ID time zone and 12 or 24 hours,
     which the layout puts on <html>. The rules Audit trail uses. A zone that cannot be used reads as
     UTC, as lib/freshness.php does on the server, so a time told here and one told there never differ. */
  function personClock(at) {
    const prefs = document.documentElement.dataset;
    let zone = 'UTC';
    const named = prefs.timeZone || '';
    if (/^[A-Za-z0-9_+\/-]{1,64}$/.test(named)) {
      try { new Intl.DateTimeFormat('en-US', { timeZone: named }); zone = named; } catch (e) { zone = 'UTC'; }
    }
    const format = prefs.timeFormat || 'locale';
    const h24 = format === '24h' || (format === 'locale' && document.documentElement.lang === 'en-GB');
    const part = {};
    new Intl.DateTimeFormat('en-US', { timeZone: zone, hour: 'numeric', minute: 'numeric', hourCycle: 'h23' })
      .formatToParts(at).forEach((p) => { if (p.type !== 'literal') part[p.type] = parseInt(p.value, 10); });
    const minute = (part.minute < 10 ? '0' : '') + part.minute;
    return h24 ? (part.hour < 10 ? '0' : '') + part.hour + ':' + minute
               : (part.hour % 12 || 12) + ':' + minute + (part.hour < 12 ? ' am' : ' pm');
  }

  function emptyBox(icon, text) {
    const box = el('div', 'mp-empty');
    box.appendChild(el('span', 'mp-empty-ico', icon));
    box.appendChild(document.createTextNode(text));
    return box;
  }

  function fillTriageFilters() {
    const clients = $('alert-client'), chosenClient = chosenClientId();
    clients.textContent = '';
    for (const [value, name] of [['', 'All clients'], ...(data.scopes.clients || []).map((c) => [String(c.id), c.name])]) {
      const option = el('option', null, name); option.value = value; clients.appendChild(option);
    }
    clients.value = chosenClient;
    if (clients.selectedIndex < 0) clients.value = '';
    clientsFilled = true;
    const select = $('alert-assignee'), selected = select.value;
    select.textContent = '';
    for (const [value, name] of [['', 'Anyone'], ['0', 'Nobody'], ...(data.workflow_users || []).map((u) => [String(u.id), u.name])]) {
      const option = el('option', null, name); option.value = value; select.appendChild(option);
    }
    select.value = selected;
    if (select.selectedIndex < 0) select.value = '';
    select.disabled = !data.workflow_ready;
  }

  function alertClientId(alert) {
    if (alert.resource_kind === 'agent') {
      const computer = (data.scopes.agents || []).find((a) => Number(a.id) === Number(alert.agent_id));
      return computer ? String(Number(computer.client_id || 0)) : '';
    }
    // Network incident links already carry their client; no extra request or broader query.
    try { return new URL(alert.resource_url || '', window.location.href).searchParams.get('id') || ''; }
    catch (_) { return ''; }
  }

  function renderAlerts() {
    if (!loadedOnce) return;
    const body = $('alerts-body');
    body.textContent = '';
    const all = data.alerts || [];
    const priority = $('alert-priority').value, assignee = $('alert-assignee').value, client = $('alert-client').value;
    const search = $('alert-search').value.trim().toLocaleLowerCase();
    const filtered = priority !== '' || assignee !== '' || client !== '' || search !== '';
    const list = all.filter((a) => (!priority || a.severity === priority)
      && (!client || alertClientId(a) === client)
      && (assignee === '' || String(Number(a.assigned_user_id || 0)) === assignee)
      && (!search || [a.device, a.display_title, a.display_summary, a.message].join(' ').toLocaleLowerCase().includes(search)));
    $('alert-filter-clear').hidden = !filtered;
    $('alert-filter-count').textContent = filtered ? list.length + ' of ' + all.length + ' alerts shown.' : '';
    const open = all.filter((a) => a.status === 'open').length;
    const reviewing = all.filter((a) => a.status === 'acked').length;
    $('alert-triage-summary').textContent = state === 'resolved' ? all.length + ' resolved alerts.'
      : open + ' open, ' + reviewing + ' being reviewed.' + (state === 'all' ? ' ' + all.filter((a) => a.status === 'resolved').length + ' resolved.' : '');
    // A tick lasts only while its row is on screen: a filter or a refresh that hides a row unticks it, so
    // the bar never acts on an alert the person cannot see.
    shown = list;
    const onScreen = new Set(list.filter(canPick).map(keyOf));
    for (const key of Array.from(picked)) if (!onScreen.has(key)) picked.delete(key);
    body.closest('table').classList.toggle('has-select', onScreen.size > 0);
    updateBulk();
    if (!list.length) {
      const tr = el('tr'); const td0 = el('td');
      td0.colSpan = 6;
      td0.appendChild(emptyBox('—', filtered ? 'No alerts match these filters.' : state === 'active'
        ? 'No open alerts.'
        : 'No alerts in this view.'));
      tr.appendChild(td0); body.appendChild(tr);
      return;
    }
    // One filled next-step button; other rows keep the same action in a quiet button.
    let first = true;
    for (const a of list) {
      const tr = el('tr');
      const pick = el('td', 'alert-c-select');
      if (canPick(a)) {
        const label = el('label', 'alert-select-label');
        const box = el('input', 'alert-pick');
        box.type = 'checkbox'; box.value = keyOf(a); box.checked = picked.has(keyOf(a)); box.disabled = bulkBusy;
        box.setAttribute('aria-label', 'Select ' + (a.display_title || a.message || 'alert') + ' on ' + a.device);
        label.appendChild(box); pick.appendChild(label);
        tr.classList.toggle('is-selected', box.checked);
      }
      tr.appendChild(pick);
      tr.appendChild(td(sevTag(a.severity), 'alert-c-priority'));
      const dev = el('td', 'alert-c-device');
      const resourceHref = a.resource_kind === 'agent' ? ('agent.php?id=' + Number(a.agent_id) + '&tab=timeline#alert-' + Number(a.id)) : (a.resource_url || 'network.php');
      const link = el('a', null, a.device); link.href = resourceHref;
      dev.appendChild(link);
      const clientName = (data.scopes.clients || []).find((c) => String(c.id) === alertClientId(a));
      if (clientName) dev.appendChild(el('span', 'alert-client-name muted small', clientName.name));
      tr.appendChild(dev);
      const problem = el('td', 'alert-c-problem');
      const title = el('div', 'alert-review-title', a.page_url ? null : (a.display_title || a.message || 'A monitoring rule needs review'));
      if (a.page_url) { const page = el('a', null, a.display_title || a.message); page.href = a.page_url; title.appendChild(page); }
      problem.appendChild(title);
      if (a.display_summary) problem.appendChild(el('p', 'alert-review-summary', a.display_summary));
      const technical = el('details', 'attention-technical');
      technical.appendChild(el('summary', null, 'Technical details'));
      technical.appendChild(el('p', null, a.technical_detail || a.message || 'No original reading available.'));
      // Status and age sit under the description, so the description has the width of three columns.
      const meta = el('div', 'alert-review-meta');
      meta.appendChild(statusTag(a));
      const ageWords = humanAge(a.age_secs);
      const ageTime = el('time', 'alert-age', ageWords === 'Time unavailable'
        ? 'Opened: time unavailable' : 'Opened ' + ageWords.charAt(0).toLowerCase() + ageWords.slice(1));
      if (a.opened_at) ageTime.title = a.opened_at + ' UTC';
      meta.appendChild(ageTime);
      meta.appendChild(technical);
      problem.appendChild(meta);
      tr.appendChild(problem);
      const owner = el('td', 'muted small alert-c-owner');
      owner.textContent = data.workflow_ready ? (a.assigned_user_name || 'Nobody') : 'Unavailable';
      tr.appendChild(owner);
      const act = el('td', 'alert-c-actions');
      const actions = el('div', 'alert-actions');
      const primaryClass = first ? 'btn-sm btn-primary' : 'btn-sm btn-ghost';
      if (a.status === 'open') {
        actions.appendChild(btn("I'm on it", primaryClass, () => act1(a.ack_action || 'ack', a.id)));
        first = false;
      } else if (a.status === 'acked' && a.can_resolve) {
        actions.appendChild(btn('Mark resolved', primaryClass, () => act1('resolve', a.id)));
        first = false;
      } else if (a.status === 'acked' && !a.can_resolve) {
        actions.appendChild(el('span', 'muted small', 'Waiting for readings to recover'));
      }
      const more = [];
      const resourceLink = el('a', 'alert-menu-item', a.resource_kind === 'agent' ? 'Open computer' : 'Open network equipment');
      resourceLink.href = resourceHref;
      more.push(resourceLink);
      if (a.can_resolve && a.status === 'open') more.push(btn('Mark resolved', 'alert-menu-item', () => act1('resolve', a.id)));
      if (data.workflow_ready) {
        const assignment = el('label', 'alert-menu-assign', 'Assign to');
        const select = el('select');
        select.setAttribute('aria-label', 'Person reviewing ' + a.device);
        const none = el('option', null, 'Unassigned'); none.value = '0'; select.appendChild(none);
        for (const user of (data.workflow_users || [])) {
          const option = el('option', null, user.name); option.value = String(user.id);
          if (Number(a.assigned_user_id || 0) === Number(user.id)) option.selected = true;
          select.appendChild(option);
        }
        select.addEventListener('change', async () => {
          select.disabled = true;
          const result = await post({action:'workflow_assign', source:a.workflow_source, id:a.id, assignee_id:select.value});
          if (!result.ok) window.mpToast('Assignment failed'); else window.mpToast('Assignment saved');
          load();
        });
        assignment.appendChild(select); more.push(assignment);
      }
      if (data.workflow_ready && (a.status === 'open' || a.status === 'acked')) {
        if (a.is_muted) {
          const unmute = btn('Resume notifications', 'alert-menu-item', () => workflowMute(a, 0));
          unmute.title = a.muted_until ? ('Muted until ' + a.muted_until + ' UTC') : 'Muted';
          more.push(unmute);
        } else {
          const mute = el('div', 'alert-menu-mute');
          const choices = el('select', 'small');
          choices.setAttribute('aria-label', 'Pause notifications for ' + a.device);
          [['15','15 minutes'],['60','1 hour'],['240','4 hours'],['1440','1 day']].forEach(([v,l]) => { const o=el('option',null,l);o.value=v;choices.appendChild(o); });
          choices.value = '60';
          mute.appendChild(el('span', 'alert-menu-mute-label', 'Pause notifications for'));
          const controls = el('div', 'alert-menu-mute-controls');
          controls.appendChild(choices);
          controls.appendChild(btn('Pause', 'btn-sm btn-ghost alert-menu-mute-go', () => workflowMute(a, Number(choices.value))));
          mute.appendChild(controls);
          more.push(mute);
        }
      }
      if (more.length) actions.appendChild(rowMenu(a.device, more));
      act.appendChild(actions); tr.appendChild(act);
      body.appendChild(tr);
    }
  }

  function td(node, cls) { const c = el('td', cls || null); c.appendChild(node); return c; }
  function titleCase(s) { s = String(s || ''); return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }
  function sevTag(sev) { return el('span', 'tag tag-sev-' + sev, ({critical:'Urgent',warning:'Can wait',info:'For information'})[sev] || 'For information'); }
  function statusTag(a) {
    const lbl = a.is_ignored ? 'Ignored · ' + ({once:'this occurrence',device:'this computer',client:'this client'}[a.ignore_scope] || '') : ({ open: 'Open', acked: 'Being reviewed', resolved: 'Resolved' }[a.status] || titleCase(a.status));
    const s = el('span', 'tag tag-st-' + a.status, lbl);
    if (a.status === 'acked' && a.acked_by) s.title = 'by ' + a.acked_by;
    return s;
  }
  function btn(label, cls, onclick) { const b = el('button', cls, label); b.type = 'button'; b.addEventListener('click', onclick); return b; }
  /** The "…" menu of one row: a details element, as on Needs attention, holding the given controls. */
  function rowMenu(device, controls) {
    const menu = el('details', 'attention-menu alert-menu');
    const opener = el('summary');
    opener.setAttribute('aria-label', 'More actions for ' + device);
    const svgNs = 'http://www.w3.org/2000/svg';
    const icon = document.createElementNS(svgNs, 'svg');
    icon.setAttribute('viewBox', '0 0 24 24'); icon.setAttribute('fill', 'currentColor'); icon.setAttribute('aria-hidden', 'true');
    for (const cx of ['5', '12', '19']) {
      const dot = document.createElementNS(svgNs, 'circle');
      dot.setAttribute('cx', cx); dot.setAttribute('cy', '12'); dot.setAttribute('r', '1.8');
      icon.appendChild(dot);
    }
    opener.appendChild(icon);
    const panel = el('div', 'attention-menu-panel');
    for (const control of controls) panel.appendChild(control);
    menu.appendChild(opener); menu.appendChild(panel);
    return menu;
  }
  // Row menus: one open at a time. A click elsewhere, Escape, or focus moving out closes it. The rows
  // are rebuilt on every refresh, so these listen on the page, not on each menu. (The 20-second
  // refresh already waits while any details element on the page is open.)
  const openMenus = () => Array.from(document.querySelectorAll('#alerts-body .attention-menu[open]'));
  document.addEventListener('toggle', (ev) => {
    const menu = ev.target;
    if (!(menu instanceof HTMLDetailsElement) || !menu.open || !menu.matches('#alerts-body .attention-menu')) return;
    openMenus().forEach((other) => { if (other !== menu) other.open = false; });
  }, true);
  $('alerts-body').addEventListener('focusout', (ev) => {
    const menu = ev.target instanceof Element ? ev.target.closest('.attention-menu') : null;
    if (menu && menu.open && ev.relatedTarget && !menu.contains(ev.relatedTarget)) menu.open = false;
  });
  document.addEventListener('click', (ev) => {
    openMenus().forEach((menu) => { if (!menu.contains(ev.target)) menu.open = false; });
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape') return;
    openMenus().forEach((menu) => {
      const inside = menu.contains(document.activeElement);
      menu.open = false;
      const opener = menu.querySelector('summary');
      if (inside && opener) opener.focus();   // only when focus was in this menu: never pull a person back
    });
  });

  async function act1(action, id) {
    const res = await post({ action, id });
    if (res && res.ok) {
      window.mpToast(action === 'ack' || action === 'network_ack' || action === 'network_rule_ack'
        ? "Marked: you're on it" : 'Marked resolved');
      load();
    }
  }

  async function workflowMute(alert, minutes) {
    const result = await post({action:'workflow_mute', source:alert.workflow_source, id:alert.id, minutes});
    if (result && result.ok) window.mpToast(minutes === 0 ? 'Notifications unmuted' : 'Notifications muted');
    else window.mpToast('Mute change failed');
    load();
  }

  /* ── Ticked rows and the bar that acts on them ──────────────────────────────
     Each choice asks first, in the page's own dialog, then sends, for each ticked alert it applies to,
     exactly the request that alert's own row sends (the same fields and the page's CSRF token), one after
     another. The server checks each one as it does a single click. */
  const BULK = {
    ack:     { applies: (a) => a.status === 'open',
               request: (a) => ({ action: a.ack_action || 'ack', id: a.id }) },
    resolve: { applies: (a) => !!a.can_resolve && (a.status === 'open' || a.status === 'acked'),
               request: (a) => ({ action: 'resolve', id: a.id }) },
    // An alert that is already paused keeps the pause it has: a bulk pause never shortens one.
    pause:   { applies: (a) => !!data.workflow_ready && (a.status === 'open' || a.status === 'acked') && !a.is_muted,
               request: (a, minutes) => ({ action: 'workflow_mute', source: a.workflow_source, id: a.id, minutes }) },
  };
  const pickedAlerts = () => shown.filter((a) => canPick(a) && picked.has(keyOf(a)));
  const alertsWord = (n) => (n === 1 ? '1 alert' : n + ' alerts');
  const alertName = (a) => a.device + ' — ' + (a.display_title || a.message || 'Alert');
  const usable = (n) => n.offsetParent !== null && !n.disabled;
  let lastProblem = null;   // what the last choice could not change; listed under the bar until the next choice
  let heardCount = 0;       // the count a screen reader last heard

  /** What a screen reader hears. The live region is outside the bar, which is hidden until the first tick. */
  function say(text) { $('alert-bulk-live').textContent = text; }

  function syncPicks() {
    for (const box of document.querySelectorAll('#alerts-body .alert-pick')) {
      box.checked = picked.has(box.value);
      box.closest('tr').classList.toggle('is-selected', box.checked);
    }
  }

  /** Focus back on the list: the "select every alert" box, or the first row's box on a phone. */
  function focusList() {
    const target = [$('alert-select-all'), ...document.querySelectorAll('#alerts-body .alert-pick')].find(usable);
    if (target) target.focus({ preventScroll: true });
  }

  /** Open or close what waits behind More on a narrow screen. A wider screen shows it in the bar anyway. */
  function setMore(open) {
    $('alert-bulk').classList.toggle('is-more-open', open);
    $('alert-bulk-more-toggle').setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  function updateBulk() {
    const chosen = pickedAlerts(), pickable = shown.filter(canPick);
    const all = $('alert-select-all');
    all.checked = pickable.length > 0 && chosen.length === pickable.length;
    all.indeterminate = chosen.length > 0 && chosen.length < pickable.length;
    all.disabled = bulkBusy || pickable.length === 0;
    for (const box of document.querySelectorAll('#alerts-body .alert-pick')) box.disabled = bulkBusy;
    const bar = $('alert-bulk');
    const focused = bar.contains(document.activeElement) ? document.activeElement : null;
    // A list of what could not be changed keeps the bar open until the next choice or Dismiss, even when none
    // of those alerts is on screen any more.
    bar.hidden = chosen.length === 0 && !lastProblem;
    if (bar.hidden) setMore(false);
    if (!bulkBusy && chosen.length !== heardCount) {
      say(chosen.length ? chosen.length + ' selected' : 'No alerts selected');
      heardCount = chosen.length;
    }
    if (!bar.hidden) {
      if (!bulkBusy) $('alert-bulk-count').textContent = chosen.length + ' selected';
      // A choice that changes only some of the ticked alerts says how many.
      for (const [kind, id, words] of [['ack', 'alert-bulk-ack', "I'm on it"], ['resolve', 'alert-bulk-resolve', 'Mark resolved'], ['pause', 'alert-bulk-pause', 'Pause']]) {
        const n = chosen.filter(BULK[kind].applies).length;
        const button = $(id);
        button.textContent = n === chosen.length ? words : words + ' (' + n + ')';
        button.hidden = n === 0;
        button.disabled = bulkBusy;
      }
      $('alert-bulk-mute').hidden = !chosen.some(BULK.pause.applies);
      $('alert-bulk-minutes').disabled = bulkBusy;
      $('alert-bulk-all').hidden = chosen.length === pickable.length;
      $('alert-bulk-all').textContent = 'Select all ' + pickable.length + ' shown';
      $('alert-bulk-all').disabled = bulkBusy;
      // More (narrow screens only) is offered while it has something behind it.
      const more = !$('alert-bulk-mute').hidden || !$('alert-bulk-all').hidden;
      $('alert-bulk-more-toggle').hidden = !more;
      $('alert-bulk-more-toggle').disabled = bulkBusy;
      if (!more) setMore(false);
      $('alert-bulk-clear').disabled = bulkBusy;
      $('alert-bulk-clear').textContent = chosen.length ? 'Clear selection' : 'Dismiss';
      const note = $('alert-bulk-note');
      note.textContent = '';
      if (lastProblem) {
        note.appendChild(el('strong', 'alert-bulk-failed-title', alertsWord(lastProblem.length) + ' could not be changed:'));
        const list = el('ul', 'alert-bulk-failed');
        for (const item of lastProblem) list.appendChild(el('li', null, item.name + ' (' + item.why + ')'));
        note.appendChild(list);
      }
      const network = chosen.filter((a) => !a.can_resolve).length;
      if (network) note.appendChild(el('p', null, (network === 1 ? '1 network alert' : network + ' network alerts')
        + ' will stay open until readings recover.'));
      note.hidden = note.childNodes.length === 0;
    }
    // A control that just went away (the bar closed, or "Select all" did its job) hands focus on.
    if (focused && !bulkBusy && !usable(focused)) {
      const next = Array.from(bar.querySelectorAll('button, select')).find(usable);
      if (next) next.focus(); else focusList();
    }
  }

  /* The question before a bulk change, in the page's own dialog. Cancel or Escape says no, and focus goes
     back to the bar button that asked. One question at a time: a second click while it is open asks nothing. */
  const asking = { settle: null, opener: null };
  function askFirst(question, opener) {
    const box = $('alert-confirm');
    if (asking.settle) return Promise.resolve(false);
    if (typeof box.showModal !== 'function') {
      window.mpToast("This browser can't ask first, so nothing was changed. Use each alert's own button.");
      return Promise.resolve(false);
    }
    $('alert-confirm-title').textContent = question.title;
    $('alert-confirm-body').textContent = question.body;
    const list = $('alert-confirm-list');
    list.textContent = '';
    for (const a of question.alerts.slice(0, 5)) list.appendChild(el('li', null, alertName(a)));
    if (question.alerts.length > 5) list.appendChild(el('li', 'muted', 'and ' + (question.alerts.length - 5) + ' more'));
    $('alert-confirm-ok').textContent = question.ok;
    asking.opener = opener || null;
    return new Promise((resolve) => {
      asking.settle = resolve;
      box.showModal();
      // Resolving cannot be undone from this page, so that question starts on Cancel.
      (question.cautious ? $('alert-confirm-cancel') : $('alert-confirm-ok')).focus();
    });
  }
  function answer(yes) {
    const settle = asking.settle, opener = asking.opener;
    if (!settle) return;
    asking.settle = null; asking.opener = null;
    const box = $('alert-confirm');
    if (box.open) box.close();
    if (opener && opener.isConnected) opener.focus();
    settle(yes);
  }
  function question(kind, targets) {
    const n = targets.length, one = n === 1;
    if (kind === 'ack') return { alerts: targets, ok: "I'm on it",
      title: one ? "Tell the team you're on this alert?" : "Tell the team you're on " + n + ' alerts?',
      body: (one ? 'It shows' : 'They show') + ' as being reviewed by you, and reminders stop. Nothing changes on the computers or equipment.' };
    if (kind === 'resolve') return { alerts: targets, ok: 'Mark resolved', cautious: true,
      title: 'Mark ' + alertsWord(n) + ' resolved?',
      body: one ? 'Resolving closes the alert after you have checked the computer. It does not change the computer.'
                : 'Resolving closes each alert after you have checked its computer. It does not change the computers.' };
    const length = $('alert-bulk-minutes').selectedOptions[0].textContent;
    return { alerts: targets, ok: 'Pause for ' + length,
      title: 'Pause notifications for ' + alertsWord(n) + '?',
      body: 'No notifications are sent for ' + (one ? 'it' : 'them') + ' for ' + length + '. Pausing never hides or resolves an alert.' };
  }

  /** One alert's request, as its row sends it. When the server says why it failed, the answer says so too. */
  async function bulkPost(params) {
    params.csrf = CSRF;
    let r;
    try {
      r = await fetch('alerts_action.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(params)
      });
    } catch (e) { return { ok: false, why: 'Milepost could not be reached' }; }
    const reply = await r.json().catch(() => null);
    if (reply && reply.ok === true) return { ok: true };
    if (r.status === 401) return { ok: false, why: 'you are signed out' };
    if (r.status === 403) return { ok: false, why: 'Milepost refused it; reload the page and try again' };
    if (!r.ok || !reply) return { ok: false, why: 'Milepost could not save it' };
    return { ok: false, why: '' };   // a plain no: the fresh list says whether it was done already
  }

  async function runBulk(kind, opener) {
    if (bulkBusy || asking.settle) return;
    const minutes = kind === 'pause' ? Number($('alert-bulk-minutes').value) : null;
    const targets = pickedAlerts().filter(BULK[kind].applies);
    if (!targets.length) return;
    if (!(await askFirst(question(kind, targets), opener)) || bulkBusy) return;
    const bar = $('alert-bulk'), fromBar = bar.contains(document.activeElement);
    bulkBusy = true;
    lastProblem = null;
    updateBulk();
    say('Working on ' + alertsWord(targets.length) + '…');
    let changed = 0;
    const misses = [];
    for (const a of targets) {
      $('alert-bulk-count').textContent = 'Working on ' + (changed + misses.length + 1) + ' of ' + targets.length + '…';
      const result = await bulkPost(BULK[kind].request(a, minutes));
      if (result.ok) { changed++; picked.delete(keyOf(a)); } else misses.push({ alert: a, why: result.why });
    }
    // The fresh list settles each plain no: an alert that is already resolved (for "I'm on it", already being
    // reviewed; for a pause, already paused) counts as done, not as failed.
    const before = data;
    await load();
    const fresh = data !== before;
    const now = new Map(fresh ? data.alerts.map((a) => [keyOf(a), a]) : []);
    let already = 0;
    const failed = [];
    for (const miss of misses) {
      const a = now.get(keyOf(miss.alert));
      // An alert gone from the fresh list was closed: that is done only for Mark resolved.
      const settled = fresh && miss.why === '' && ((!a && kind === 'resolve') || (!!a && (a.status === 'resolved'
        || (kind === 'ack' && a.status === 'acked') || (kind === 'pause' && !!a.is_muted))));
      if (settled) { already++; picked.delete(keyOf(miss.alert)); }
      else failed.push({ name: alertName(miss.alert), why: miss.why || 'Milepost did not change it' });
    }
    bulkBusy = false;
    lastProblem = failed.length ? failed : null;
    const were = (k) => (k === 1 ? '1 was' : k + ' were');
    const parts = [];
    if (changed) parts.push(kind === 'ack' ? 'Marked ' + alertsWord(changed) + ": you're on it"
      : kind === 'resolve' ? alertsWord(changed) + ' marked resolved' : 'Notifications paused for ' + alertsWord(changed));
    if (already) parts.push(were(already) + (kind === 'ack' ? ' already being reviewed or resolved'
      : kind === 'resolve' ? ' already resolved' : ' already paused or resolved'));
    if (failed.length) parts.push(alertsWord(failed.length) + ' could not be changed. ' + (failed.length === 1 ? 'It is' : 'They are') + ' listed under the bar');
    window.mpToast(parts.join('. ') || 'Nothing changed');
    syncPicks();
    updateBulk();
    if (fromBar) {
      const next = Array.from(bar.querySelectorAll('button, select')).find(usable);
      if (next) next.focus(); else focusList();
    }
  }

  /* ── Rules list ─────────────────────────────────────────────────────────── */
  function metricByKey(key) {
    const exact = ['custom_print_jobs_stuck:Spooler', 'custom_restart_overdue_days:Windows', 'custom_component_cleanup_due:C:'].includes(key);
    const base = exact ? key.slice(0, key.indexOf(':')) : key;
    const instance = exact ? key.slice(base.length + 1) : '';
    const metric = (data.metrics || []).find(m => m.key === base);
    return metric && exact ? {...metric, key, label: metric.label + ' (' + instance + ')'} : metric || null;
  }

  // "Warn when CPU stays above 90% for 10 minutes" — one plain sentence per threshold.
  function ruleSentences(thresholds) {
    const out = [];
    for (const key of Object.keys(thresholds || {})) {
      const t = thresholds[key] || {};
      const m = metricByKey(key);
      const label = m ? m.label : key;
      const unit = (m && m.unit) ? (m.unit === '%' ? '%' : ' ' + m.unit) : '';
      const mins = parseInt(t.for_min, 10) || 0;
      const phrases = mins > 0
        ? {eq:'stays at', lt:'stays below', lte:'stays at or below', gte:'stays at or above', gt:'stays above'}
        : {eq:'is at', lt:'drops below', lte:'is at or below', gte:'is at or above', gt:'goes above'};
      const phrase = phrases[t.op] || phrases.gt;
      const amount = v => v + (unit === ' jobs' && Number(v) === 1 ? ' job' : unit);
      const dur = mins > 0 ? ' for ' + mins + ' minute' + (mins === 1 ? '' : 's') : '';
      if (t.warning !== undefined && t.warning !== null)
        out.push('Warn when ' + label + ' ' + phrase + ' ' + amount(t.warning) + dur);
      if (t.critical !== undefined && t.critical !== null)
        out.push('Critical when ' + label + ' ' + phrase + ' ' + amount(t.critical) + dur);
    }
    if (!out.length) out.push('No thresholds set');
    return out;
  }

  function renderRules() {
    const wrap = $('rules-list'); wrap.textContent = '';
    const rules = data.rules || [];
    if (!rules.length) {
      wrap.appendChild(emptyBox('🔔', 'No custom computer rules yet — Milepost’s built-in defaults are already watching every enrolled computer.'));
      return;
    }
    const tbl = el('table', 'grid mini');
    const thead = el('thead'); const htr = el('tr');
    ['Rule', 'Scope', 'When to warn', 'Active', ''].forEach(h => htr.appendChild(el('th', null, h)));
    thead.appendChild(htr); tbl.appendChild(thead);
    const tb = el('tbody');
    for (const rule of rules) {
      const tr = el('tr');
      tr.appendChild(el('td', null, rule.name));
      tr.appendChild(el('td', 'muted', rule.scope_label));
      const sen = el('td', 'small');
      for (const line of ruleSentences(rule.thresholds)) sen.appendChild(el('div', null, line));
      tr.appendChild(sen);
      tr.appendChild(el('td', null, rule.is_enabled ? 'On' : 'Off'));
      const act = el('td');
      if (ADMIN) {
      act.appendChild(btn('Edit', 'btn-sm btn-ghost', () => openEditor(rule)));
      act.appendChild(btn('Delete', 'btn-sm btn-danger', () => window.mpConfirm({ title: 'Delete this alert rule?', ok: 'Delete rule', danger: true })
        .then((yes) => { if (yes) post({ action: 'rule_delete', policy_id: rule.policy_id }).then(load); })));
      }
      tr.appendChild(act);
      ['Rule', 'Scope', 'When to warn', 'Active', 'Actions'].forEach((label, i) => { tr.children[i].dataset.label = label; });
      tb.appendChild(tr);
    }
    tbl.appendChild(tb); wrap.appendChild(tbl);
  }

  /* ── Rule editor ────────────────────────────────────────────────────────── */
  function fillTargets() {
    const type = $('r-scope-type').value;
    const wrap = $('r-target-wrap'), sel = $('r-scope-id');
    if (type === 'global') { wrap.hidden = true; return; }
    wrap.hidden = false; sel.textContent = '';
    const src = { client: data.scopes.clients, site: data.scopes.sites, group: data.scopes.groups, device: data.scopes.agents }[type] || [];
    for (const o of src) {
      const opt = el('option', null, o.name); opt.value = o.id; sel.appendChild(opt);
    }
  }

  function buildMetricRows(thresholds) {
    const tb = $('r-metrics'); tb.textContent = '';
    const metrics = (data.metrics || []).slice();
    for (const key of ['custom_print_jobs_stuck:Spooler', 'custom_restart_overdue_days:Windows', 'custom_component_cleanup_due:C:']) {
      if (!thresholds || !thresholds[key]) continue;
      const instance = metricByKey(key);
      if (instance) metrics.push(instance);
    }
    for (const m of metrics) {
      const cur = (thresholds && thresholds[m.key]) || {};
      const def = m.default || {};
      const tr = el('tr'); tr.dataset.key = m.key;
      tr.appendChild(el('td', null, m.label + (m.unit ? ' (' + m.unit + ')' : '')));
      // op
      const opTd = el('td'); const opSel = el('select', 'r-op');
      for (const k of Object.keys(OPS)) { const o = el('option', null, OPS[k]); o.value = k; opSel.appendChild(o); }
      opSel.value = cur.op || def.op || 'gt'; opTd.appendChild(opSel); tr.appendChild(opTd);
      // warning / critical / for
      tr.appendChild(numTd('r-warn', cur.warning, def.warning));
      tr.appendChild(numTd('r-crit', cur.critical, def.critical));
      tr.appendChild(numTd('r-for', cur.for_min, def.for_min, true));
      tb.appendChild(tr);
    }
  }
  function numTd(cls, val, placeholder, isInt) {
    const c = el('td'); const i = el('input', cls); i.type = 'number'; if (isInt) i.step = '1';
    if (val !== undefined && val !== null) i.value = val;
    if (placeholder !== undefined && placeholder !== null) i.placeholder = placeholder;
    c.appendChild(i); return c;
  }

  function openEditor(rule) {
    $('rule-editor').hidden = false;
    $('rule-msg').textContent = '';
    $('r-policy-id').value = rule ? rule.policy_id : '';
    $('r-name').value = rule ? rule.name : '';
    $('r-scope-type').value = rule ? rule.scope_type : 'global';
    $('r-enabled').checked = rule ? !!rule.is_enabled : true;
    editThresholds = (rule && rule.thresholds) ? JSON.parse(JSON.stringify(rule.thresholds)) : {};
    fillTargets();
    if (rule && rule.scope_id) $('r-scope-id').value = rule.scope_id;
    buildMetricRows(rule ? rule.thresholds : null);
    $('rule-editor').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function collectThresholds() {
    // Start from the edited rule's existing doc so per-instance keys (e.g. disk_pct:C:) and fields
    // the editor doesn't surface (clear_min, enabled) are PRESERVED, not silently dropped on save.
    const out = JSON.parse(JSON.stringify(editThresholds || {}));
    for (const tr of $('r-metrics').querySelectorAll('tr')) {
      const key = tr.dataset.key;
      const warn = tr.querySelector('.r-warn').value.trim();
      const crit = tr.querySelector('.r-crit').value.trim();
      if (warn === '' && crit === '') { delete out[key]; continue; }   // both cleared -> remove this catalog rule
      const entry = Object.assign({}, out[key] || {});                 // keep clear_min/enabled if already set
      entry.op = tr.querySelector('.r-op').value;
      entry.for_min = parseInt(tr.querySelector('.r-for').value || '0', 10) || 0;
      if (warn !== '') entry.warning = parseFloat(warn); else delete entry.warning;
      if (crit !== '') entry.critical = parseFloat(crit); else delete entry.critical;
      out[key] = entry;
    }
    return out;
  }

  async function saveRule(e) {
    e.preventDefault();
    const thresholds = collectThresholds();
    if (!Object.keys(thresholds).length) { $('rule-msg').textContent = 'Set a warning or critical value on at least one metric.'; return; }
    const params = {
      action: 'rule_save',
      policy_id: $('r-policy-id').value || '',
      name: $('r-name').value,
      scope_type: $('r-scope-type').value,
      is_enabled: $('r-enabled').checked ? 1 : 0,
      thresholds: JSON.stringify(thresholds)
    };
    if (params.scope_type !== 'global') params.scope_id = $('r-scope-id').value || '';
    const res = await post(params);
    if (res && res.ok) { $('rule-editor').hidden = true; window.mpToast('Saved'); load(); }
    else { $('rule-msg').textContent = (res && res.error) ? res.error : 'Save failed.'; }
  }

  /* ── Maintenance windows ────────────────────────────────────────────────── */
  // A datetime-local value ("YYYY-MM-DDTHH:MM", the viewer's LOCAL time) → the exact same
  // UTC string format the server already receives ("YYYY-MM-DDTHH:MM", interpreted as UTC).
  function localToUtc(v) {
    if (!v) return '';
    const d = new Date(v);   // datetime-local values parse as local time
    if (isNaN(d.getTime())) return '';
    return d.toISOString().slice(0, 16);
  }
  // Stored UTC "YYYY-MM-DD HH:MM[:SS]" → local "YYYY-MM-DDTHH:MM" for a datetime-local input.
  function utcToLocalInput(s) {
    if (!s) return '';
    const ms = Date.parse(s.replace(' ', 'T') + (s.length <= 16 ? ':00' : '') + 'Z');
    if (isNaN(ms)) return '';
    const d = new Date(ms);
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  // Display span for a stored UTC timestamp: carries data-utc (the storage convention marker)
  // and shows the viewer's local time with the UTC original in the title — display only.
  function utcSpan(s) {
    const short = (s || '').slice(0, 16);
    const sp = el('span', null, short);
    if (!short) return sp;
    sp.setAttribute('data-utc', short);
    const ms = Date.parse(short.replace(' ', 'T') + ':00Z');
    if (!isNaN(ms)) {
      const d = new Date(ms);
      sp.title = short + ' UTC';
      sp.textContent = d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    }
    return sp;
  }
  function updateUtcHint() {
    const hint = $('mw-utc-hint');
    if (!hint) return;
    const s = localToUtc($('mw-start').value), e = localToUtc($('mw-end').value);
    hint.textContent = (s || e)
      ? 'Stored as UTC: ' + (s ? s.replace('T', ' ') : '—') + ' → ' + (e ? e.replace('T', ' ') : '—')
      : '';
  }

  function renderWindows() {
    const wrap = $('mw-list'); wrap.textContent = '';
    const wins = data.windows || [];
    if (!wins.length) {
      wrap.appendChild(emptyBox('🌙', ADMIN
        ? 'No windows yet. Add a window to set quiet hours or schedule app upgrades.'
        : 'No windows are set.'));
      return;
    }
    const tbl = el('table', 'grid mini');
    const thead = el('thead'), htr = el('tr');
    const columns = ['Name', 'Kind', 'Scope', 'When', 'Repeat', 'Status', ''];
    columns.forEach(label => htr.appendChild(el('th', null, label)));
    thead.appendChild(htr); tbl.appendChild(thead);
    const tb = el('tbody');
    const repeatLbl = { none: 'Once', daily: 'Daily', weekly: 'Weekly' };
    for (const w of wins) {
      const tr = el('tr');
      tr.appendChild(el('td', null, w.name));
      tr.appendChild(el('td', null, w.purpose === 'restarts_only' ? 'App updates only' : 'Quiet hours'));
      tr.appendChild(el('td', 'muted', w.scope_label));
      const whenTd = el('td', 'muted small');
      whenTd.appendChild(utcSpan(w.starts_at));
      whenTd.appendChild(document.createTextNode(' → '));
      whenTd.appendChild(utcSpan(w.ends_at));
      tr.appendChild(whenTd);
      tr.appendChild(el('td', 'muted', repeatLbl[w.recurrence] || w.recurrence));
      const stTd = el('td');
      if (!w.is_enabled)     stTd.appendChild(el('span', 'tag tag-st-resolved', 'Off'));
      else if (w.active_now) stTd.appendChild(el('span', 'tag tag-sev-info', 'Active now'));
      else                   stTd.appendChild(el('span', 'tag tag-st-acked', 'Scheduled'));
      tr.appendChild(stTd);
      const act = el('td');
      if (ADMIN) {
        act.appendChild(btn('Edit', 'btn-sm btn-ghost', () => openWindowEditor(w)));
        act.appendChild(btn('Delete', 'btn-sm btn-danger', () => window.mpConfirm({ title: 'Delete this maintenance window?', ok: 'Delete window', danger: true })
          .then((yes) => { if (yes) post({ action: 'mw_delete', id: w.id }).then(load); })));
      }
      tr.appendChild(act);
      columns.forEach((label, i) => { tr.children[i].dataset.label = label || 'Actions'; });
      tb.appendChild(tr);
    }
    tbl.appendChild(tb); wrap.appendChild(tbl);
  }

  function fillWindowTargets() {
    const type = $('mw-scope-type').value;
    const wrap = $('mw-target-wrap'), sel = $('mw-scope-id');
    if (type === 'global') { wrap.hidden = true; return; }
    wrap.hidden = false; sel.textContent = '';
    const src = { client: data.scopes.clients, site: data.scopes.sites, group: data.scopes.groups, device: data.scopes.agents }[type] || [];
    for (const o of src) { const opt = el('option', null, o.name); opt.value = o.id; sel.appendChild(opt); }
  }

  function openWindowEditor(w) {
    $('mw-editor').hidden = false;
    $('mw-msg').textContent = '';
    $('mw-id').value = w ? w.id : '';
    $('mw-name').value = w ? w.name : '';
    $('mw-purpose').value = w ? (w.purpose || 'quiet_hours') : 'quiet_hours';
    $('mw-scope-type').value = w ? w.scope_type : 'global';
    $('mw-enabled').checked = w ? !!w.is_enabled : true;
    $('mw-recurrence').value = w ? w.recurrence : 'none';
    $('mw-start').value = w ? utcToLocalInput(w.starts_at) : '';
    $('mw-end').value = w ? utcToLocalInput(w.ends_at) : '';
    updateUtcHint();
    fillWindowTargets();
    if (w && w.scope_id) $('mw-scope-id').value = w.scope_id;
    $('mw-editor').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  async function saveWindow(e) {
    e.preventDefault();
    // Convert the LOCAL datetime-local values to UTC in the exact format the server already receives.
    const start = localToUtc($('mw-start').value), end = localToUtc($('mw-end').value);
    if (!start || !end) { $('mw-msg').textContent = 'Set a start and end time.'; return; }
    const params = {
      action: 'mw_save',
      id: $('mw-id').value || '',
      name: $('mw-name').value,
      purpose: $('mw-purpose').value,
      scope_type: $('mw-scope-type').value,
      is_enabled: $('mw-enabled').checked ? 1 : 0,
      starts_at: start,
      ends_at: end,
      recurrence: $('mw-recurrence').value
    };
    if (params.scope_type !== 'global') params.scope_id = $('mw-scope-id').value || '';
    const res = await post(params);
    if (res && res.ok) { $('mw-editor').hidden = true; window.mpToast('Saved'); load(); }
    else { $('mw-msg').textContent = (res && res.error) ? res.error : 'Save failed.'; }
  }

  // Wire up
  $('alert-retry').addEventListener('click', load);
  function showSection(section) {
    if (!ADMIN || !['alerts', 'rules', 'windows'].includes(section)) return;
    $('section-tabs').hidden = false;
    for (const x of $('section-tabs').children) { const selected = x.dataset.section === section; x.classList.toggle('is-on', selected); x.setAttribute('aria-pressed', String(selected)); }
    for (const s of document.querySelectorAll('.seg-switched')) s.hidden = (s.dataset.section !== section);
    $('alert-settings-open').hidden = section !== 'alerts';
  }
  if (ADMIN) {
    $('alert-settings-open').addEventListener('click', () => showSection('rules'));
    $('section-tabs').addEventListener('click', (e) => { const b = e.target.closest('.seg-btn'); if (b) showSection(b.dataset.section); });
  }
  $('alerts-body').addEventListener('change', (ev) => {
    const box = ev.target;
    if (!(box instanceof HTMLInputElement) || !box.classList.contains('alert-pick')) return;
    if (box.checked) picked.add(box.value); else picked.delete(box.value);
    box.closest('tr').classList.toggle('is-selected', box.checked);
    updateBulk();
  });
  $('alert-select-all').addEventListener('change', () => {
    const on = $('alert-select-all').checked;
    for (const a of shown.filter(canPick)) { if (on) picked.add(keyOf(a)); else picked.delete(keyOf(a)); }
    syncPicks(); updateBulk();
  });
  $('alert-bulk-all').addEventListener('click', () => { for (const a of shown.filter(canPick)) picked.add(keyOf(a)); syncPicks(); updateBulk(); });
  $('alert-bulk-clear').addEventListener('click', () => { picked.clear(); lastProblem = null; syncPicks(); updateBulk(); });
  $('alert-bulk-more-toggle').addEventListener('click', () => setMore(!$('alert-bulk').classList.contains('is-more-open')));
  // Escape closes More and puts focus back on it (the question dialog handles its own Escape).
  $('alert-bulk').addEventListener('keydown', (ev) => {
    const toggle = $('alert-bulk-more-toggle');
    if (ev.key !== 'Escape' || !$('alert-bulk').classList.contains('is-more-open') || !usable(toggle)) return;
    const inside = $('alert-bulk-more').contains(document.activeElement) || document.activeElement === toggle;
    setMore(false);
    if (inside) toggle.focus();
  });
  $('alert-bulk-ack').addEventListener('click', (ev) => runBulk('ack', ev.currentTarget));
  $('alert-bulk-resolve').addEventListener('click', (ev) => runBulk('resolve', ev.currentTarget));
  $('alert-bulk-pause').addEventListener('click', (ev) => runBulk('pause', ev.currentTarget));
  $('alert-confirm-ok').addEventListener('click', () => answer(true));
  $('alert-confirm-cancel').addEventListener('click', () => answer(false));
  $('alert-confirm').addEventListener('cancel', (ev) => { ev.preventDefault(); answer(false); });   // Escape
  $('alert-confirm').addEventListener('close', () => answer(false));   // closed any other way: a no
  for (const id of ['alert-priority', 'alert-client', 'alert-assignee', 'alert-search']) $(id).addEventListener('input', renderAlerts);
  // A new client is remembered for the other lists. The list is filtered here at once from what is loaded,
  // then asked for again by that client (or whole, for every client), so it is complete.
  $('alert-client').addEventListener('change', () => { rememberClient($('alert-client').value); askFor($('alert-client').value); });
  $('alert-filter-clear').addEventListener('click', () => {
    const hadClient = $('alert-client').value !== '';
    for (const id of ['alert-priority', 'alert-client', 'alert-assignee', 'alert-search']) $(id).value = '';
    if (hadClient) { rememberClient(''); askFor(''); }
    renderAlerts(); $('alert-search').focus();
  });
  $('filter-tabs').addEventListener('click', (e) => {
    const b = e.target.closest('.seg-btn'); if (!b) return;
    for (const x of $('filter-tabs').children) { x.classList.remove('is-on'); x.setAttribute('aria-pressed', 'false'); }
    b.classList.add('is-on'); b.setAttribute('aria-pressed', 'true'); state = b.dataset.status; load();
  });
  if (ADMIN) {
  $('rule-add').addEventListener('click', () => openEditor(null));
  $('rule-cancel').addEventListener('click', () => { $('rule-editor').hidden = true; });
  $('r-scope-type').addEventListener('change', fillTargets);
  $('rule-editor').addEventListener('submit', saveRule);
  }
  // Maintenance-window controls exist only for admins (see the $isAdmin gate in the markup).
  if (ADMIN) {
    $('mw-add').addEventListener('click', () => openWindowEditor(null));
    $('mw-cancel').addEventListener('click', () => { $('mw-editor').hidden = true; });
    $('mw-scope-type').addEventListener('change', fillWindowTargets);
    $('mw-editor').addEventListener('submit', saveWindow);
    $('mw-start').addEventListener('input', updateUtcHint);
    $('mw-end').addEventListener('input', updateUtcHint);
  }

  load();
  setInterval(() => {
    if (document.visibilityState !== 'visible' || document.querySelector('.alerts-page details[open]')) return;
    if (document.activeElement && document.activeElement.closest('.alerts-page button, .alerts-page a, .alerts-page input, .alerts-page select, .alerts-page textarea')) return;
    if (ADMIN && (!$('rule-editor').hidden || !$('mw-editor').hidden)) return;
    if (picked.size || bulkBusy) return;   // ticked rows stay as they are until the person acts or clears them
    load();
  }, 20000);
})();
</script>
<?php layout_footer();
