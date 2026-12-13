<?php
/**
 * Staff terminal picker for Windows and Linux (docs/TERMINAL_USER_SHELL_DESIGN.md and docs/LINUX_TERMINAL.md).
 *
 * A THIN SHELL. The authorization decision (role, tenant ownership, capability, RT-online), the
 * grant/ticket mint, the audit pair, and the backend open all live server-side in
 * terminal_open.php; the wire protocol lives in the backend and the agent. This page:
 *
 *   1. renders a tenant-scoped card grid of terminal-capable Windows and Linux agents with their live
 *      RT presence; offline devices are shown but disabled, and the endpoint re-checks everything.
 *      The grid has a filter, and terminal.php#computer-<id> (the link on that computer's page) shows
 *      that one card. Neither opens anything: a session starts only from the card's own button;
 *   2. hands a minted browser ticket to assets/js/terminal.js, which opens WSS …/term (subprotocol
 *      milepost.v1), sends term_hello, and attaches xterm.js;
 *   3. shows the session state plainly: connecting / live / closed with the real close reason, the
 *      15-minute idle clock, and the 2-hour hard cap;
 *   4. states honestly that sessions are NOT recorded (spec §3: term_in/term_out bytes never touch
 *      MySQL or backend logs — only the open/close audit pair is kept, user+agent+duration+reason).
 *
 * Windows runs PowerShell as SYSTEM. Linux uses a separately authorized root shell.
 * Frank's ruling (2026-11-15): only administrators open the admin shell. Technicians still reach the
 * page, and are told so; the modes each role may open come from mp_term_allowed_modes(), the same
 * list terminal_open.php enforces (docs/TERMINAL_USER_SHELL_DESIGN.md).
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam — mandatory on every tenant-bounded read
require_once __DIR__ . '/../lib/realtime.php';
require_once __DIR__ . '/../lib/terminal_grant.php';
require_once __DIR__ . '/../lib/rt_hello.php';
enforce_https();
$user = require_login();

// Internal roles only — mirrors the endpoint's own gate (spec §3: admin/tech only).
$role = (string)($user['role'] ?? '');
if (!in_array($role, ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('The terminal is available only to authorized support staff.');
}

$pdo      = db();
$tenantId = tenant_require();

// Linux needs a client in the acting tenant and a fresh terminal advertisement. Windows keeps its
// existing capability gate and picker copy when the fleet has no Linux realtime transport.
$modes   = mp_term_allowed_modes($role);
$devices = [];
$hasLinuxTransport = false;
$st = tenant_prepare($pdo,
    'SELECT a.id, a.hostname, a.display_name, a.os_name, a.agent_version, a.capabilities_json,
            a.last_seen_at, a.heartbeat_secs, c.id AS owned_client_id, c.name AS client_name
       FROM agents a LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
      WHERE a.is_archived = 0 AND a.tenant_id = ?
      ORDER BY c.name IS NULL, c.name, a.hostname');
$st->execute([$tenantId, $tenantId]);
foreach ($modes ? $st->fetchAll() : [] as $a) {
    if (!empty($a['owned_client_id']) && mp_agent_supports_capability($a, 'linux_realtime_ws') && mp_term_linux_enabled()) {
        $hasLinuxTransport = true;
    }
    if (!mp_agent_supports_capability($a, 'terminal') && (empty($a['owned_client_id']) || !mp_term_linux_ready($a))) continue;
    $devices[] = $a;
}

// RT presence (NOT the heartbeat rule): the terminal needs a live milepost.v1 socket. Fails
// gracefully to [] — every device then honestly shows offline and no button can be clicked.
$presence = rt_presence(array_map(static fn($d) => (int)$d['id'], $devices), $tenantId);
$anyOnline = false;
foreach ($devices as $i => $a) {
    $live = $presence[(int)$a['id']] ?? null;
    $devices[$i]['_rt_online'] = $live !== null && !empty($live['online']);
    if ($devices[$i]['_rt_online']) $anyOnline = true;
}

$rtOn     = rt_enabled();
$wsUrl    = mp_term_ws_url();
$wsOrigin = mp_term_ws_origin($wsUrl);
$csrf     = csrf_token();

// The WSS connect-src is the ONE cross-origin browser dependency this page has; the layout re-emits
// the baseline CSP with exactly this origin appended (validated to a bare wss origin there).
layout_header('Terminal', $user, true, false, $wsOrigin);
?>
<link rel="stylesheet" href="assets/vendor/xterm/xterm.css?v=5.5.0">
<link rel="stylesheet" href="assets/css/terminal.css?v=<?= e(MP_ASSET_VER) ?>-t1">
<div class="page-head"><h2>Terminal</h2><?= mp_help_link($user, 'mp-terminal') ?></div>
<?php if ($hasLinuxTransport): ?>
<p class="page-sub">Open an administrator terminal on a Windows or Linux computer. Commands have full system rights. A session
  closes after 15 minutes without typing, or after 2 hours.</p>
<?php else: ?>
<p class="page-sub">Type commands on a Windows computer as they run. Commands have full system rights. A session
  closes after 15 minutes without typing, or after 2 hours.</p>
<?php endif; ?>

<div class="mp-panel is-info" role="note">
  <div class="mp-panel-title">Sessions are not recorded</div>
  <div class="mp-panel-sub">Keystrokes and console output are relayed in memory only — they are never
    written to the database or to logs. Milepost records only who opened and closed the session, on
    which computer, how long it lasted, and why it ended.</div>
</div>

<?php if (!$modes): ?>
  <p class="alert alert-info" data-term-admin-only>Only administrators can open the admin shell on a computer.</p>
<?php elseif (!$rtOn || $wsUrl === ''): ?>
  <p class="alert alert-info">The terminal is not set up on this Milepost installation yet. Everything else
    keeps working.</p>
<?php endif; ?>

<div id="mp-term" data-csrf="<?= e($csrf) ?>" data-ws-url="<?= e($wsUrl) ?>"
     data-idle-secs="<?= MP_TERM_IDLE_SECS ?>" data-max-age-secs="<?= MP_TERM_MAX_AGE_SECS ?>">

  <?php if ($modes): ?>
  <section class="card" id="mp-term-picker">
    <div class="card-head"><h3>Choose a computer</h3></div>
    <?php if (!$devices): ?>
      <?php if ($hasLinuxTransport): ?>
      <p class="muted">No computers can open a terminal yet. A computer needs a supported agent with its terminal available.</p>
      <?php else: ?>
      <p class="muted">No computers can open a terminal yet. It needs a Windows computer with a current
        Milepost agent that is online.</p>
      <?php endif; ?>
    <?php else: ?>
      <?php if (!$anyOnline): ?>
        <p class="alert alert-info">Every computer that can open a terminal is offline right now.</p>
      <?php endif; ?>
      <?php // Shown by the script below when the address names a computer (terminal.php#computer-12, the
            // link on that computer's page): only its card is listed, with the way back to them all. ?>
      <p class="mp-term-only" data-term-only hidden><span data-term-only-text></span>
        <button type="button" class="btn-sm btn-ghost" data-term-all>Show all computers</button></p>
      <?php if (count($devices) > 1): ?>
        <label class="mp-term-filter" data-term-filter-field>Filter by computer or client
          <input type="search" autocomplete="off" spellcheck="false" aria-controls="mp-term-grid" data-term-filter></label>
      <?php endif; ?>
      <p class="muted mp-term-none" data-term-none aria-live="polite"></p>
      <div class="mp-term-grid" id="mp-term-grid">
        <?php $primaryGiven = false;   // one filled button on the page: the first computer that can open a terminal
        foreach ($devices as $a):
          $name    = (string)(($a['display_name'] ?? '') ?: ($a['hostname'] ?? 'Computer'));
          $client  = (string)($a['client_name'] ?? '') !== '' ? (string)$a['client_name'] : 'No client';
          $version = trim((string)($a['agent_version'] ?? ''));
          $online  = !empty($a['_rt_online']); ?>
          <div class="mp-term-device" id="computer-<?= (int)$a['id'] ?>" data-term-card
               data-term-text="<?= e(mb_strtolower($name . ' ' . $client)) ?>">
            <div class="mp-term-device-name">
              <span class="dot <?= $online ? 'dot-on' : 'dot-off' ?>"></span><?= e($name) ?>
            </div>
            <div class="muted small">
              <?= e($client) ?> · agent <?= e($version !== '' ? $version : 'not reported') ?>
            </div>
            <?php $filled = $online && $wsUrl !== '' && !$primaryGiven; if ($filled) $primaryGiven = true; ?>
            <button type="button" class="btn-sm <?= $filled ? 'btn-primary' : 'btn-ghost' ?>" data-term-open="<?= (int)$a['id'] ?>"
                    data-platform="<?= e(mp_agent_platform($a)) ?>" data-name="<?= e($name) ?>"<?= ($online && $wsUrl !== '') ? '' : ' disabled' ?>>
              Open terminal
            </button>
            <?php // Why the button is off, under it. (Where the terminal is not set up, the note above says so.) ?>
            <?php if (!$online): ?><span class="mp-term-why">Offline</span><?php endif; ?>
          </div>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  </section>
  <?php endif; ?>

  <section class="card" id="mp-term-session" hidden>
    <div class="card-head">
      <h3>Terminal · <span id="mp-term-device"></span> <span class="tag" id="mp-term-state">connecting</span></h3>
      <button type="button" class="btn-sm btn-ghost" id="mp-term-close">Close</button>
    </div>
    <p class="muted small mp-term-clocks">
      <span id="mp-term-idle"></span> · <span id="mp-term-life"></span>
    </p>
    <div class="mp-term-screen" id="mp-term-screen"></div>
    <p class="muted small" id="mp-term-status" role="status"></p>
  </section>
</div>

<!-- Vendored, version-pinned xterm.js (portal/public/assets/vendor/xterm/README.md records the
     upstream versions + SHA-256 of each file). No CDN, no build step. -->
<script src="assets/vendor/xterm/xterm.js?v=5.5.0"></script>
<script src="assets/vendor/xterm/xterm-addon-fit.js?v=0.10.0"></script>
<script src="assets/js/terminal.js?v=<?= MP_ASSET_VER ?>"></script>
<script>
/* The picker: a filter, and one computer on its own when the address names it (terminal.php#computer-12).
   It only shows and hides cards and moves focus. It never opens a session and makes no request: a session
   starts from the card's own button (terminal.js), which the server checks and audits. */
(function () {
  var picker = document.getElementById('mp-term-picker');
  if (!picker) return;
  var cards = Array.prototype.slice.call(picker.querySelectorAll('[data-term-card]'));
  if (!cards.length) return;
  var filter = picker.querySelector('[data-term-filter]');
  var filterField = picker.querySelector('[data-term-filter-field]');
  var none = picker.querySelector('[data-term-none]');
  var only = picker.querySelector('[data-term-only]');
  var onlyText = picker.querySelector('[data-term-only-text]');
  var chosen = null;   // the one card the address names, or null for the whole list

  function button(card) { return card.querySelector('[data-term-open]'); }

  function draw() {
    var words = filter && !chosen ? filter.value.trim().toLowerCase() : '';
    var shown = 0, first = null;
    cards.forEach(function (card) {
      var show = chosen ? card === chosen : (words === '' || (card.getAttribute('data-term-text') || '').indexOf(words) !== -1);
      card.hidden = !show;
      if (show) shown++;
      // One filled button among the cards on show: the first that can open a terminal.
      var b = button(card);
      b.classList.remove('btn-primary');
      b.classList.add('btn-ghost');
      if (show && !first && !b.disabled) first = b;
    });
    if (first) { first.classList.add('btn-primary'); first.classList.remove('btn-ghost'); }
    if (filterField) filterField.hidden = !!chosen;
    only.hidden = !chosen;
    onlyText.textContent = chosen ? 'Showing ' + (button(chosen).getAttribute('data-name') || 'this computer') + ' only.' : '';
    none.textContent = shown ? '' : 'No computer matches "' + filter.value.trim() + '".';
  }

  function fromAddress() {
    var named = /^#computer-(\d+)$/.exec(window.location.hash);
    var card = named ? document.getElementById('computer-' + named[1]) : null;
    chosen = card && cards.indexOf(card) !== -1 ? card : null;
    draw();
    focusChosen();
  }

  // Focus lands on the chosen computer's button, ready to press. A button that is off cannot take focus:
  // the card does, so the name and the reason are what is read.
  function focusChosen() {
    if (!chosen) return;
    var b = button(chosen);
    if (b.disabled) { chosen.setAttribute('tabindex', '-1'); chosen.focus(); } else b.focus();
  }

  only.querySelector('[data-term-all]').addEventListener('click', function () {
    chosen = null;
    if (window.history && window.history.replaceState) window.history.replaceState(null, '', window.location.pathname + window.location.search);
    draw();
    var next = filter || picker.querySelector('[data-term-open]:not([disabled])');
    if (next) next.focus();
  });
  if (filter) filter.addEventListener('input', draw);
  window.addEventListener('hashchange', fromAddress);
  // Once more when the page has loaded: going to an address with a # moves focus to the page as it finishes.
  window.addEventListener('load', function () { window.setTimeout(focusChosen, 0); });
  fromAddress();
})();
</script>
<?php layout_footer();
