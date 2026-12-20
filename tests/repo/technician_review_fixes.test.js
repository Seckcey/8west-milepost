'use strict';
/**
 * Screenshot-review fixes on the technician pages (Alerts, Health board, the computer page and its
 * relatives, All computers, the client page). Source checks only: each one pins a fix that a later
 * edit could quietly undo. Layout itself is looked at in the screens gallery.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..', '..');
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8').replace(/\r\n/g, '\n');

const alerts = read('portal/public/alerts.php');
const attentionCss = read('portal/public/assets/css/attention.css');
const noc = read('portal/public/noc.php');
const nocCss = read('portal/public/assets/css/noc.css');
const workspace = read('portal/lib/agent_workspace.php');
// the history on the Activity tab, shared by the Windows page and the Mac and Linux page (P16 slice 4)
const activity = read('portal/public/assets/js/computer_activity.js');
const activityLib = read('portal/lib/computer_activity.php');
const computerCss = read('portal/public/assets/css/computer.css');
const computers = read('portal/public/computers.php');
const computersCss = read('portal/public/assets/css/computers.css');
const terminal = read('portal/public/terminal.php');
const dashboard = read('portal/lib/client_dashboard.php');

test('Alerts: one filled next step, the description has room, and a narrow list is cards', () => {
  assert.match(alerts, /const primaryClass = first \? 'btn-sm btn-primary' : 'btn-sm btn-ghost';/, 'only the first next step is filled');
  assert.equal((alerts.match(/'btn-sm btn-primary'/g) || []).length, 1, 'no other filled button is built for a row');
  assert.match(alerts, /<table class="grid alerts-table">/);
  for (const col of ['priority', 'device', 'problem', 'owner', 'actions']) {
    assert.ok(alerts.includes(`class="alert-c-${col}"`), `the ${col} column head is named`);
  }
  assert.match(attentionCss, /\.alerts-page \.alerts-table th\.alert-c-priority\{width:1%\}/, 'Priority takes only the width of its label');
  assert.match(alerts, /meta\.appendChild\(statusTag\(a\)\);[\s\S]*'Opened ' \+ ageWords/, 'status and age sit under the description, not in columns of their own');
  assert.ok(!alerts.includes('>Opened</th>') && !alerts.includes('>Status</th><th scope="col" class="alert-c-owner"'), 'five columns, not seven');
  assert.match(attentionCss, /@container alertslist \(max-width:860px\)\{[\s\S]*\.alerts-page \.alerts-table tbody tr\{display:grid/, 'cards in a narrow list');
  assert.ok(alerts.includes("device:'this computer'") && !alerts.includes("device:'this device'"), 'an ignored alert says "this computer"');
});

test('Alerts: a row shows its next action and a menu, using the same requests', () => {
  assert.match(alerts, /if \(more\.length\) actions\.appendChild\(rowMenu\(a\.device, more\)\);/);
  assert.ok(!alerts.includes("'Review issue'"), 'the computer name opens the issue instead of a duplicate Review link');
  // every action a technician had is still there, sending what it sent before
  assert.ok(alerts.includes(`actions.appendChild(btn("I'm on it", primaryClass, () => act1(a.ack_action || 'ack', a.id)));`), "I'm on it (acknowledge)");
  assert.ok(alerts.includes("actions.appendChild(btn('Mark resolved', primaryClass, () => act1('resolve', a.id)));"), 'Mark resolved is the next step once reviewed');
  assert.ok(alerts.includes("more.push(btn('Mark resolved', 'alert-menu-item', () => act1('resolve', a.id)));"), 'Mark resolved');
  assert.ok(alerts.includes("btn('Resume notifications', 'alert-menu-item', () => workflowMute(a, 0));"), 'Resume notifications');
  assert.ok(alerts.includes("btn('Pause', 'btn-sm btn-ghost alert-menu-mute-go', () => workflowMute(a, Number(choices.value)))"), 'Pause, with the chosen time');
  // Mute reads as a label, a length and a button that applies it: never a label with no control
  assert.ok(alerts.includes("mute.appendChild(el('span', 'alert-menu-mute-label', 'Pause notifications for'));"), 'what the control does is said first');
  assert.match(attentionCss, /\.alerts-page \.attention-menu-panel \.alert-menu-mute-go\{[^}]*border:1px solid var\(--line-strong\)/, 'the Mute button looks like a button');
  assert.match(alerts, /\[\['15','15 minutes'\],\['60','1 hour'\],\['240','4 hours'\],\['1440','1 day'\]\]/, 'the same four mute lengths, in words');
  assert.ok(alerts.includes("if (a.status === 'open') {") && alerts.includes("if (a.status === 'acked' && a.can_resolve)") && alerts.includes("if (a.can_resolve && a.status === 'open') more.push("), 'acknowledge and resolve retain their existing state conditions');
  assert.ok(alerts.includes("post({action:'workflow_mute', source:alert.workflow_source, id:alert.id, minutes})") && alerts.includes("post({action:'workflow_assign', source:a.workflow_source, id:a.id, assignee_id:select.value})"), 'the requests are unchanged');
  // the menu is the Needs attention one, named for its row, and closes the same ways
  assert.match(alerts, /const menu = el\('details', 'attention-menu alert-menu'\);/);
  assert.match(alerts, /opener\.setAttribute\('aria-label', 'More actions for ' \+ device\);/);
  assert.match(alerts, /if \(ev\.key !== 'Escape'\) return;\s*openMenus\(\)/, 'Escape closes it');
  assert.match(alerts, /\$\('alerts-body'\)\.addEventListener\('focusout'/, 'so does focus moving out');
  assert.match(alerts, /document\.querySelector\('\.alerts-page details\[open\]'\)\) return;/, 'the list does not refresh under an open menu');
  // Owner shows its whole value
  assert.match(attentionCss, /\.alerts-page \.alerts-table th\.alert-c-owner\{width:196px\}/);
});

test('Alerts: ticked rows act together through the requests a row sends, one alert at a time', () => {
  // a tick is kept by kind and id (a computer alert and a network incident can share an id), only for open or
  // reviewed alerts, and only while its row is on screen
  assert.ok(alerts.includes("const keyOf = (a) => String(a.resource_kind || 'agent') + ':' + Number(a.id);"));
  assert.ok(alerts.includes("const canPick = (a) => a.status === 'open' || a.status === 'acked';"));
  assert.match(alerts, /for \(const key of Array\.from\(picked\)\) if \(!onScreen\.has\(key\)\) picked\.delete\(key\);/, 'a hidden row is unticked');
  // the same three requests the row's own controls send, and nothing else
  assert.ok(alerts.includes("request: (a) => ({ action: a.ack_action || 'ack', id: a.id }) },"));
  assert.ok(alerts.includes("request: (a) => ({ action: 'resolve', id: a.id }) },"));
  assert.ok(alerts.includes("request: (a, minutes) => ({ action: 'workflow_mute', source: a.workflow_source, id: a.id, minutes }) },"));
  assert.ok(alerts.includes("applies: (a) => !!a.can_resolve && (a.status === 'open' || a.status === 'acked'),"), 'a network incident is never resolved by hand');
  assert.ok(alerts.includes("pause:   { applies: (a) => !!data.workflow_ready && (a.status === 'open' || a.status === 'acked') && !a.is_muted,"), 'a bulk pause never shortens a pause');
  // each one goes to the same endpoint with the page's CSRF token, so the server checks it as a single click
  assert.match(alerts, /async function bulkPost\(params\) \{\s*params\.csrf = CSRF;[\s\S]{0,200}fetch\('alerts_action\.php', \{/);
  assert.match(alerts, /for \(const a of targets\) \{[\s\S]{0,200}const result = await bulkPost\(BULK\[kind\]\.request\(a, minutes\)\);/, 'one request at a time');
  // it asks first, in the page's own dialog: Escape or Cancel is a no, and one question at a time
  assert.ok(alerts.includes('<dialog id="alert-confirm" class="alert-confirm" aria-labelledby="alert-confirm-title" aria-describedby="alert-confirm-body">'));
  assert.match(alerts, /if \(!\(await askFirst\(question\(kind, targets\), opener\)\) \|\| bulkBusy\) return;/);
  assert.ok(alerts.includes("$('alert-confirm').addEventListener('cancel', (ev) => { ev.preventDefault(); answer(false); });"));
  assert.ok(alerts.includes("if (asking.settle) return Promise.resolve(false);"), 'a second click asks nothing');
  assert.ok(!/window\.confirm\(/.test(alerts), 'never the browser\'s box');
  assert.ok(alerts.includes("title: 'Mark ' + alertsWord(n) + ' resolved?',") && alerts.includes("ok: 'Mark resolved', cautious: true,"));
  // what failed is listed by name with a reason; an alert that is already done is not a failure
  assert.ok(alerts.includes("alertsWord(lastProblem.length) + ' could not be changed:'") && alerts.includes("list.appendChild(el('li', null, item.name + ' (' + item.why + ')'));"));
  assert.ok(alerts.includes("const settled = fresh && miss.why === '' && ((!a && kind === 'resolve') || (!!a && (a.status === 'resolved'"),
    'an alert gone from the list counts as done only for Mark resolved');
  assert.ok(alerts.includes('bar.hidden = chosen.length === 0 && !lastProblem;') && alerts.includes("$('alert-bulk-clear').textContent = chosen.length ? 'Clear selection' : 'Dismiss';"),
    'the list of what failed stays until the next choice or Dismiss');
  assert.ok(!alerts.includes('if (!chosen.length) lastProblem = null;'));
  assert.ok(alerts.includes("+ ' will stay open until readings recover.'));"));
  assert.match(alerts, /if \(picked\.size \|\| bulkBusy\) return;/, 'the list does not refresh under ticked rows');
  // a screen reader hears the count from outside the bar, which is hidden until the first tick
  assert.ok(alerts.indexOf('<p id="alert-bulk-live" class="sr-only" role="status" aria-live="polite"></p>') >= 0
    && alerts.indexOf('id="alert-bulk-live"') < alerts.indexOf('<div id="alert-bulk"'));
  assert.ok(alerts.includes('<span id="alert-bulk-count" class="alert-bulk-count"></span>'), 'the visible count is not a second live region');
  // the bar: after the list, quiet buttons only, and the four pause lengths the server accepts
  assert.ok(alerts.indexOf('<div id="alert-bulk"') > alerts.indexOf('</table>'), 'ticking a row never moves the rows');
  assert.ok(alerts.includes('<option value="15">15 minutes</option><option value="60" selected>1 hour</option><option value="240">4 hours</option><option value="1440">1 day</option>'));
  assert.ok(read('portal/lib/alert_workflow.php').includes('const MP_ALERT_MUTE_MINUTES = [15, 60, 240, 1440];'));
  assert.ok(!/id="alert-bulk-[a-z]+" class="btn-sm btn-primary"/.test(alerts));
  assert.ok(!/\.innerHTML\b/.test(alerts), 'rows and the bar are built with textContent');
  assert.match(attentionCss, /\.alerts-page \.alert-bulk\{position:sticky;bottom:12px;/);
  assert.match(attentionCss, /\.alerts-page \.alerts-table tbody tr\.is-selected\{background:var\(--mp-accent-soft\)\}/);
  assert.match(attentionCss, /\.alerts-page \.alerts-table th\.alert-c-select \.alert-select-label\{display:none\}/, 'no control hides in the clipped column heads');
  assert.ok(read('portal/tests/screens_gallery.mjs').includes("{ state: 'rows-ticked',"), 'the gallery photographs the bar');

  // the held bar covers the gap under it, so rows scrolling past do not show through it
  assert.match(attentionCss, /\.alerts-page \.alert-bulk::after\{content:'';position:absolute;left:-1px;right:-1px;top:calc\(100% \+ 1px\);height:13px;background:var\(--surface\);pointer-events:none\}/);
  // a phone keeps the bar to two rows: Pause and "Select all" wait behind More, which a wider screen does not show
  // More is the "…" button each row has, named for what it holds
  assert.ok(alerts.includes('<button type="button" id="alert-bulk-more-toggle" class="btn-sm btn-ghost alert-bulk-more-toggle" aria-expanded="false" aria-controls="alert-bulk-more" aria-label="More choices for the selected alerts"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false">'));
  // in a wide font the count gives way, so Clear never drops to a third row
  assert.match(attentionCss, /\.alerts-page \.alert-bulk-count\{flex:1 1 0;min-width:0;overflow:hidden;text-overflow:ellipsis\}/);
  const moreStart = alerts.indexOf('<div id="alert-bulk-more" class="alert-bulk-more">'), noteStart = alerts.indexOf('<div id="alert-bulk-note"');
  assert.ok(moreStart > 0 && noteStart > moreStart, 'More comes last in the bar, before the note');
  const moreBlock = alerts.slice(moreStart, noteStart);
  assert.ok(moreBlock.includes('id="alert-bulk-mute"') && moreBlock.includes('id="alert-bulk-all"') && !moreBlock.includes('id="alert-bulk-ack"') && !moreBlock.includes('id="alert-bulk-clear"'), 'More holds Pause and Select all only');
  assert.match(attentionCss, /\.alerts-page \.alert-bulk-more-toggle\{display:none\}\s*\.alerts-page \.alert-bulk-more\{display:contents\}\s*\.alerts-page \.alert-bulk-main\{display:contents\}/, 'wider, More is not shown and what it holds sits in the row');
  assert.match(attentionCss, /\.alerts-page \.alert-bulk-main\{display:flex;flex:1 1 100%;gap:8px\}/, 'on a phone the main choices start a row of their own');
  // Tab follows the eye: the controls are written in the order a phone shows them, and nothing reorders them
  const bar = alerts.slice(alerts.indexOf('<div id="alert-bulk"'), noteStart);
  assert.deepStrictEqual([...bar.matchAll(/<(?:button|select)\b[^>]*\bid="(alert-bulk-[a-z-]+)"/g)].map((m) => m[1]),
    ['alert-bulk-more-toggle', 'alert-bulk-clear', 'alert-bulk-ack', 'alert-bulk-resolve', 'alert-bulk-minutes', 'alert-bulk-pause', 'alert-bulk-all']);
  assert.doesNotMatch(attentionCss, /\.alert-bulk[^{]*\{(?:[^}]*[;\s])?order:/, 'no rule moves a control of the bar');
  assert.ok(alerts.includes('if (bar.hidden) setMore(false);') && alerts.includes('if (!more) setMore(false);'), 'More closes with the bar, and when it has nothing behind it');
});

test('Needs attention: every filter tab is in view on a phone', () => {
  assert.match(attentionCss, /\.attention-filter-row \.seg\{width:100%;flex-wrap:wrap\}/);
  assert.ok(!/\.attention-filter-row \.seg\{[^}]*overflow-x:auto/.test(attentionCss), 'the tabs do not scroll out of sight');
});

test('Health board: plain words, and each card has the width its content needs', () => {
  assert.ok(noc.includes('assets/css/noc.css?v=<?= e(MP_ASSET_VER) ?>-noc3">'), 'the page links its own stylesheet, with its own version suffix');
  // Open alerts on a phone: cards, so Condition (what is wrong) is read in full
  assert.ok(noc.includes('<table class="grid mini noc-alerts">'));
  for (const cell of ['na-severity', 'na-device', 'na-condition', 'na-age', 'na-owner', 'na-actions']) {
    assert.ok(noc.includes(cell + '"'), `the ${cell} cell is named`);
  }
  assert.ok(nocCss.includes('.noc-page .noc-alerts tbody tr{display:grid;grid-template-columns:auto minmax(0,1fr);'), 'each alert is a card on a phone');
  assert.ok(nocCss.includes('.noc-page .noc-alerts td.na-condition{grid-column:1/-1;grid-row:3;'), 'Condition has the full width of the card');
  assert.ok(noc.includes('data-owner data-source=') && noc.includes('data-ack="<?= (int)$al[\'id\'] ?>" data-ack-action=') && noc.includes('data-mute="60" data-source='), 'the controls keep the attributes their script reads');
  for (const raw of ['agent_update.target_version</code>', 'Phase 6.1', "textContent = 'acked'", '<th>Devices</th>', '<th>Device</th>', 'No devices to show']) {
    assert.ok(!noc.includes(raw), `"${raw}" is not shown`);
  }
  assert.ok(!/^\s*acked\s*$/m.test(noc), 'a reviewed alert does not say "acked"');
  assert.match(noc, /e\(\$capabilityLabel\(\(string\)\$row\['label'\]\)\)/, 'capability names are shown without their build-phase tag');
  assert.ok(noc.indexOf('noc-busiest') < noc.indexOf('noc-caps'), '"Busiest right now" sits beside "Agent versions", before the capability list');
  assert.match(nocCss, /\.noc-page \.noc-clients,\.noc-page \.noc-caps\{grid-column:1\/-1\}/, 'the two wide tables take the full width');
  assert.match(nocCss, /\.noc-page \.noc-cols\{align-items:start\}/, 'a short card is not stretched to its neighbour');
  assert.match(nocCss, /\.noc-page \.mp-chart svg\{width:640px;max-width:none\}/, 'the chart keeps a readable size on a phone');
  assert.ok(read('portal/public/noc_data.php').includes("'label' => 'Busiest computer CPU'"));
});

test('Computer page: computer wording, plain Activity names, tabs and commands that fit a phone', () => {
  assert.ok(workspace.includes("'details'  => ['Details', '', ['details', 'performance']],") && !workspace.includes('Device details'));
  assert.ok(read('portal/public/agent.php').includes('<h3>Computer details</h3>'), 'the section under the Details tab keeps its full name');
  assert.ok(!/inspect or manage this device/.test(workspace));
  assert.match(activity, /var TL_STATUS = \{ done: 'Finished', error: 'Failed'/, 'status keys get plain names');
  assert.match(activity, /if \(ev\.type === 'alert'\) return \{ title: 'Alert', detail: detail \};/, 'an alert is not titled with its rule key');
  assert.match(activity, /'Ended with error code ' \+ code\[1\]/, 'an exit code is said in words');
  assert.ok(workspace.includes("'Milepost agent version not reported yet'"), 'a missing agent version is said, not left blank');
  assert.ok(read('portal/public/agent.php').includes("assets/css/computer.css?v="), 'the page links its fixes');
  assert.match(computerCss, /\.ws-tabs\{display:flex;flex-wrap:wrap;/, 'section tabs wrap on a phone');
  assert.match(computerCss, /\.jobs-table tbody tr\{display:grid;/, 'a command is a card on a phone');
  assert.match(computerCss, /\.ep-windows \.mp-tile,[^{]*\{padding:0;border-left:0\}/, 'usage tiles share one left edge');
  // one word for "no reading", and a bar whose colour follows its level (run in phase1_4_telemetry.test.js)
  const agentPage = read('portal/public/agent.php');
  assert.ok(agentPage.includes('data-rate="<?= e($key) ?>">Not reported</div>') && !agentPage.includes('>Unavailable</div>'), 'a rate with no reading says "Not reported", as every other tile does');
  assert.match(agentPage, /class="mp-bar-fill<\?= \$val !== null && \$val >= 90 \? ' is-full' : \(\$val !== null && \$val >= 75 \? ' is-high' : ''\) \?>"/, 'the first paint uses the same levels as the live update');
  assert.match(computerCss, /\.ep-windows \.mp-bar-fill\[data-bar\]\.is-high\{background:var\(--amber\)\}/);
  assert.match(computerCss, /\.ep-windows \.mp-bar-fill\[data-bar\]\.is-full\{background:var\(--mp-urgent\)\}/);
});

test('Second look: client page cards on a phone, the Mac and Linux page, and tiles with no sparkline', () => {
  for (const cell of ['cd-status', 'cd-name', 'cd-user', 'cd-os', 'cd-updates', 'cd-action']) {
    assert.ok(dashboard.includes(`<td class="${cell}"`), `the ${cell} cell is named`);
  }
  assert.match(computersCss, /@media\(max-width:780px\)\{\s*\/\*[^*]*\*\/\s*\.experience-shell \.client-dashboard-site \.agents-grid,[^{]*\{display:block;/, 'a phone gets cards, not a table to scroll sideways');
  assert.match(computersCss, /\.client-dashboard-site \.agents-grid td\.cd-action \.btn-sm\{display:flex;width:100%;min-height:44px\}/, 'with the row button in view, 44px tall');
  const app = read('portal/public/assets/js/app.js');
  assert.match(app, /word\.textContent = a\.online \? ' Online' : ' Offline';/, 'the status word follows the dot when the status changes');
  const native = read('portal/lib/native_workspace.php');
  assert.ok(native.includes("'View computer details'") && !/[Dd]evice details/.test(native), 'the Mac and Linux page says "computer"');
  assert.ok(read('portal/public/native_device.php').includes('assets/css/computer.css?v='));
  assert.match(computerCss, /\.ep-windows \.mp-spark:empty\{display:none\}/, 'no empty band under a tile with no recent readings');
  assert.match(computerCss, /\.ep-table td\[colspan\]\{max-width:none;text-align:left\}/);
  const gallery = read('portal/tests/screens_gallery.mjs');
  assert.ok(gallery.includes("{ state: 'row-menu', click: '#alerts-body .attention-menu > summary' }") && gallery.includes("{ state: 'row-menu', click: '#wq-table .attention-menu > summary' }"),
    'the screens gallery opens a row menu on Alerts and Needs attention, so a review sees it');
});

test('Row menus: plain labels, a note under the choices, and an honest screenshot', () => {
  const queue = read('portal/public/work_queue.php');
  assert.ok(queue.includes('value="once">Ignore once</button>') && queue.includes('value="device">Ignore for this computer</button>') && queue.includes('>Ignore for this client</button>'), 'sentence case, and "computer"');
  assert.ok(!/Ignore Once|Ignore for this Device|Ignore for this Client/.test(queue));
  assert.ok(queue.includes('name="scope" value="once"') && queue.includes('name="scope" value="device"') && queue.includes('name="scope" value="client"'), 'the values the server reads are unchanged');
  assert.ok(queue.indexOf('>Ignore for this client</button>') < queue.indexOf('<p class="attention-menu-note">'), 'the note and its rule come after the choices, not before them');
  const policy = read('portal/lib/westy_queue_policy.php');
  assert.ok(policy.includes("'This computer is waiting for approval. Westy can continue on other computers.'") && !/This device is|other devices/.test(policy), 'the Westy queue says "computer"');
  const gallery = read('portal/tests/screens_gallery.mjs');
  assert.match(gallery, /await page\.click\(click, \{ timeout: 5000 \}\);[\s\S]{0,700}await page\.evaluate\(\(\) => window\.scrollTo\(0, 0\)\);/, 'the gallery returns to the top after a click, so the parked skip link is not drawn on the page');
  assert.ok(gallery.includes('skip_link_focused'), 'and records whether the skip link has focus');
  // Needs attention: the menu is anchored to its own "…" button, 6px under it, as the Alerts menu is
  assert.ok(attentionCss.includes('.attention-menu{position:relative;') && attentionCss.includes('.attention-menu-panel{position:absolute;z-index:20;right:0;top:calc(100% + 6px);'));
  assert.ok(!attentionCss.includes('.attention-list .attention-menu{position:static}') && !attentionCss.includes('top:calc(100% - 8px)'), 'not to the bottom of the row');
  assert.ok(attentionCss.includes('background:var(--surface);box-shadow:var(--shadow-pop)') , 'an opaque surface with a shadow');
  // the button it covers is not drawn while it is open, so no edge shows around the menu; it can still take focus
  assert.ok(attentionCss.includes('.attention-list td.attention-action:has(.attention-menu[open]:not(.opens-up)) .attention-westy-link{opacity:0;pointer-events:none}'));
  // on the last rows it opens upward when there is no room under the button inside the list
  assert.ok(attentionCss.includes('.attention-menu.opens-up .attention-menu-panel{top:auto;bottom:calc(100% + 6px)}'));
  assert.ok(queue.includes("if (box.bottom > frame.bottom && opener.top - box.height - 6 >= frame.top) menu.classList.add('opens-up');"));
  // and the gallery opens a menu on the last row of both lists, where a clipped panel would show
  assert.ok(gallery.includes("state: 'row-menu-last', click: '#alerts-body tr:last-child .attention-menu > summary'") && gallery.includes("state: 'row-menu-last', click: '#wq-table tbody tr:nth-last-child(1 of :has(.attention-menu)) .attention-menu > summary'"));
});

test('"Computer" where a computer is meant, in the sentences tests used to pin', () => {
  assert.ok(read('portal/public/remote.php').includes("exit('Remote access is not available for this computer.');"));
  assert.ok(read('portal/public/assets/js/westy_queue.js').includes("' (computer #' + item.agent_id + ')'"));
  assert.ok(read('portal/public/work_queue.php').includes(".' (computer #'.$aid.') · '"));
  assert.ok(alerts.includes('>Computer or network equipment</th>'), 'Alerts names both kinds of resource');
});

test('Activity: only the feed\'s own fixed labels are reworded; a name a person or a script gave is left as written', () => {
  // The display mapping is plain script in the history's own file, shared by both computer pages: run it as it is.
  const start = activity.indexOf('  var TL_STATUS = {');
  const end = activity.indexOf('  function tlRow(rawEvent) {');
  assert.ok(start > 0 && end > start, 'the mapping is where the test expects it');
  const tlPlain = new Function(activity.slice(start, end) + '\nreturn tlPlain;')();
  assert.ok(!workspace.includes('var TL_STATUS') && !workspace.includes('function tlPlain('), 'the Windows page keeps no copy of its own');

  // names given by a person: unchanged, whatever words they contain
  assert.deepEqual(tlPlain({ source: 'jobs', type: 'quick_action', title: 'Restart audio device', detail: 'Done · exit 0' }),
    { title: 'Restart audio device', detail: 'Completed without an error.' });
  assert.equal(tlPlain({ source: 'jobs', type: 'quick_action', title: 'Reset RustDesk device ID', detail: 'Error · exit 3' }).title, 'Reset RustDesk device ID');
  assert.equal(tlPlain({ source: 'jobs', type: 'quick_action', title: 'reboot_endpoint', detail: '' }).title, 'reboot_endpoint', 'a quick action named like a key keeps its name');
  assert.deepEqual(tlPlain({ source: 'automation', type: 'self_heal', title: 'Self-healing: Clear device cache on endpoint', detail: 'Automated self-heal script ran on this device.' }),
    { title: 'Self-healing: Clear device cache on endpoint', detail: 'Automated self-heal script ran on this computer.' });
  assert.equal(tlPlain({ source: 'audit', type: 'audit:enroll', title: 'Device enrolled', detail: 'Host FRONT-device-01' }).detail, 'Host FRONT-device-01', 'a host name is not reworded');
  assert.equal(tlPlain({ source: 'alerts', type: 'alert', title: 'Alert: usb_device', detail: 'USB device connected: endpoint reader' }).detail, 'USB device connected: endpoint reader', 'an alert reading is not reworded');
  assert.equal(tlPlain({ source: 'audit', type: 'audit:tool_action_denied', title: 'Quick action blocked', detail: 'Reason: device_offline' }).detail, 'Reason: device_offline');

  // the feed's own fixed labels: mapped one by one
  assert.equal(tlPlain({ source: 'audit', type: 'audit:enroll', title: 'Device enrolled', detail: '' }).title, 'Computer enrolled');
  assert.equal(tlPlain({ source: 'audit', type: 'audit:archive', title: 'Device archived', detail: '' }).title, 'Computer archived');
  assert.equal(tlPlain({ source: 'audit', type: 'audit:remote_verification_receipt', title: 'Remote access verified', detail: 'Current endpoint generation passed.' }).detail,
    'This computer passed verification as it is set up now.');
  assert.equal(tlPlain({ source: 'jobs', type: 'command', title: 'script', detail: 'Error · exit 1' }).title, 'Saved script');
  assert.equal(tlPlain({ source: 'jobs', type: 'command', title: 'script', detail: 'Error · exit 1' }).detail, 'Ended with error code 1.');
  // an updates job with no label: the words Recent commands uses, never its job type spelled out
  assert.equal(tlPlain({ source: 'jobs', type: 'command', title: 'patch_install', detail: '' }).title, 'Install updates');
  assert.equal(tlPlain({ source: 'jobs', type: 'command', title: 'patch_scan', detail: '' }).title, 'Windows Update scan');
  const jobLabelPhp = read('portal/lib/render.php');
  assert.ok(jobLabelPhp.includes("'patch_scan' => 'Windows Update scan', 'patch_install' => 'Install updates',"), 'the same words as mp_job_type_label()');
  assert.equal(tlPlain({ source: 'alerts', type: 'alert', title: 'Alert: cpu_pct', detail: 'CPU above 90% for 15 minutes (93%)' }).title, 'Alert');

  // On the Mac and Linux page the feed knows a check only by its job type: the page names the ones it knows,
  // by job id, and an older one is a Mac or Linux action. The Windows page (no names given) is unchanged.
  const mac = { platform: 'macos', jobs: { 9101: ['Health check', 'native_device.php?id=7&tab=activity&job=9101#result-9101', 'diagnostics'] } };
  const linux = { platform: 'linux', jobs: {} };
  assert.deepEqual(tlPlain({ source: 'jobs', type: 'command', title: 'macos_operation', detail: 'Done · exit 0', job_id: 9101 }, mac),
    { title: 'Health check', detail: 'Completed without an error.' });
  assert.equal(tlPlain({ source: 'jobs', type: 'command', title: 'macos_operation', detail: '', job_id: 9050 }, mac).title, 'Mac action');
  assert.equal(tlPlain({ source: 'jobs', type: 'command', title: 'linux_operation', detail: 'Error · exit 2', job_id: 8 }, linux).title, 'Linux action');
  assert.equal(tlPlain({ source: 'jobs', type: 'quick_action', title: 'Restart audio device', detail: '', job_id: 9050 }, mac).title, 'Restart audio device', 'a name a person gave is kept on a Mac too');
  assert.equal(tlPlain({ source: 'alerts', type: 'alert', title: 'Alert: cpu_pct', detail: 'x', job_id: null }, mac).title, 'Alert');

  // and there is no general word replacement left to do it by accident
  const mapping = activity.slice(start, end);
  assert.ok(!/\.replace\(/.test(mapping.replace(/title\.slice\(1\)\.replace\(\/_\/g, ' '\)/, '')), 'no general replace over titles or details');
  assert.ok(!/tlWords/.test(workspace) && !/tlWords/.test(activity));
  // every fixed sentence the mapping names is one the feed really sends
  const feed = read('portal/lib/activity_events.php');
  for (const fixed of ['Device enrolled', 'Device archived', 'Automated self-heal script ran on this device.', 'Current endpoint generation passed.']) {
    assert.ok(feed.includes("'" + fixed + "'"), `the feed sends "${fixed}"`);
  }
});

test('Terminal: one filled button on the page', () => {
  assert.match(terminal, /class="btn-sm <\?= \$filled \? 'btn-primary' : 'btn-ghost' \?>" data-term-open=/);
  assert.ok(terminal.includes('<h3>Choose a computer</h3>') && !terminal.includes('Pick a '));
});

test('Terminal: reachable from the computer, with a filter, and still opened only by its own button', () => {
  const agent = read('portal/public/agent.php');
  // the link: where the terminal page would offer this computer to this person, and nowhere else
  // offered only to a role that may open some shell (today: admins, the SYSTEM shell; Frank 2026-11-15)
  assert.ok(agent.includes("$canTerminal = $isWindows && $online && rt_enabled()\n    && mp_term_allowed_modes((string)($user['role'] ?? '')) !== []\n    && mp_agent_supports_capability($agent, 'terminal');"));
  assert.equal((agent.match(/terminal\.php/g) || []).length, 0, 'agent.php itself links nowhere: the head does');
  assert.ok(agent.includes("'canTerminal' => $canTerminal]);"), 'and it hands the head that decision');
  assert.equal((read('portal/lib/computer_head.php').match(/terminal\.php/g) || []).length, 2, 'the menu entry and the classic layout\'s plain link');
  assert.ok(read('portal/lib/computer_head.php').includes('<?php if ($canTerminal): ?><a href="terminal.php#computer-<?= $id ?>">Open terminal</a><?php endif; ?>'));
  assert.ok(!/['"]terminal_open\.php|data-term-open/.test(agent + read('portal/lib/computer_head.php')) && !read('portal/lib/agent_workspace.php').includes('terminal'), 'the computer page opens no session');
  // the page: its own gates are where they were
  assert.match(terminal, /if \(!in_array\(\$role, \['admin', 'tech'\], true\)\) \{\n    http_response_code\(403\);/);
  assert.ok(terminal.includes("if (!mp_agent_supports_capability($a, 'terminal') && (empty($a['owned_client_id']) || !mp_term_linux_ready($a))) continue;"));
  // each card can be named in the address, and says why its button is off
  assert.ok(terminal.includes('<div class="mp-term-device" id="computer-<?= (int)$a[\'id\'] ?>" data-term-card'));
  assert.ok(terminal.includes('data-term-text="<?= e(mb_strtolower($name . \' \' . $client)) ?>"'));
  assert.ok(terminal.includes('<?php if (!$online): ?><span class="mp-term-why">Offline</span><?php endif; ?>'));
  assert.ok(terminal.includes('>Filter by computer or client\n') && terminal.includes('data-term-all>Show all computers</button>'));
  // words
  assert.ok(terminal.includes('Type commands on a Windows computer as they run. Commands have full system rights. A session\n  closes after 15 minutes without typing, or after 2 hours.'));
  assert.ok(terminal.includes('No computers can open a terminal yet. It needs a Windows computer with a current\n        Milepost agent that is online.'));
  assert.ok(!/SYSTEM service account|real-time\s+channel|terminal-capable/.test(terminal.slice(terminal.indexOf('layout_header('))), 'no implementation words on the page');
  // the picker script shows, hides and moves focus. It makes no request and presses nothing.
  const script = terminal.slice(terminal.lastIndexOf('<script>'));
  assert.ok(script.includes("/^#computer-(\\d+)$/.exec(window.location.hash)") && script.includes("window.addEventListener('hashchange', fromAddress);"));
  assert.ok(!/fetch\(|XMLHttpRequest|innerHTML|insertAdjacentHTML|\.click\(\)|openSession|sendBeacon|terminal_open/.test(script), 'no request, no markup from strings, no session');
  const css = read('portal/public/assets/css/terminal.css');
  assert.ok(terminal.includes('<link rel="stylesheet" href="assets/css/terminal.css?v=<?= e(MP_ASSET_VER) ?>-t1">') && css.includes('.mp-term-why{'));
});

test('All computers and the client page: no second Add computer, quiet row buttons, whole values', () => {
  assert.equal((computers.match(/>Add computer<\/a>/g) || []).length, 1, 'only the empty state offers Add computer; the top bar has the other');
  assert.match(computersCss, /\.cl-list \.agents-grid td\.cl-c-system\{white-space:normal;overflow-wrap:anywhere\}/, 'System is not cut');
  assert.match(computersCss, /\.cl-list \.agents-grid td\.cl-c-user\{white-space:normal;overflow-wrap:normal;word-break:normal\}/, 'Signed in is not cut and never breaks inside a word');
  // a sign-in name may wrap after a dot and the like: the server marks the places, and the live update mirrors it
  assert.ok(computers.includes("mp_computer_list_breakable($v['person'])"), 'the page writes the sign-in name with its break places');
  const listJs = read('portal/public/assets/js/computers.js');
  const from = listJs.indexOf('  function setBreakable(cell, text) {'), to = listJs.indexOf('\n  }\n', from) + 5;
  const setBreakable = new Function(listJs.slice(from, to) + '\nreturn setBreakable;')();
  const written = (text) => {
    const cell = { parts: [], set textContent(v) { this.parts = v === '' ? [] : [v]; }, appendChild(node) { this.parts.push(node); } };
    const saved = global.document;
    global.document = { createTextNode: (v) => v, createElement: (tag) => '<' + tag + '>' };
    try { setBreakable(cell, text); } finally { global.document = saved; }
    return cell.parts.join('');
  };
  assert.equal(written('dana.whitfield'), 'dana.<wbr>whitfield', 'wraps after the dot, not inside "whitfield"');
  assert.equal(written('svc_backup'), 'svc_<wbr>backup');
  assert.equal(written('administrator'), 'administrator', 'a name with no such place is one piece');
  assert.equal(written('x@y.z'), 'x@<wbr>y.<wbr>z');
  // System has room for "Windows 11 Pro" on one line, also in a wider font; the room comes from Needs you,
  // which keeps just enough for its longest tag ("2 critical updates") on one line.
  assert.match(computersCss, /\.cl-list th\.cl-c-system\{width:146px\}/);
  assert.match(computersCss, /\.cl-list th\.cl-c-needs\{width:154px\}/);
  assert.ok(!/td\.cl-c-needs \.cl-tag[^{]*\{[^}]*white-space:normal/.test(computersCss), 'a tag stays on one line inside its pill');
  assert.ok(!/text-overflow:ellipsis/.test(computersCss.split('@media')[0].split('\n').filter((l) => l.includes('cl-c-system')).join('\n')));
  assert.match(computersCss, /\.cl-c-action \.btn-sm\.btn-primary\{background:var\(--surface\);border-color:var\(--line-strong\);color:var\(--ink\)/, 'Connect is the quiet row style');
  assert.ok(dashboard.includes('assets/css/computers.css?v='), 'the client page loads the same stylesheet');
  assert.match(computersCss, /\.client-dashboard-site \.agents-grid td:last-child \.btn-sm\.btn-primary\{background:var\(--surface\)/);
  assert.match(computersCss, /\.client-dashboard-site \.agents-grid th,[^{]*td\.cell-lastseen\{white-space:nowrap\}/, 'Status and Last seen stay on one line');
});

test('Release fixes: Mute keeps its length beside it, Owner fits, and a computer name stays on one line', () => {
  // Alerts: the mute length and Mute are one group, now inside the row menu
  assert.match(alerts, /const mute = el\('div', 'alert-menu-mute'\);/);
  assert.match(attentionCss, /\.alerts-page \.alert-menu-mute-controls\{display:flex;align-items:center;gap:8px\}/);
  // Owner: wide enough for "Unassigned" or a full name
  assert.match(attentionCss, /\.alerts-page \.alerts-table th\.alert-c-owner\{width:196px\}/);
  // "Technical details" shares the line of the status and the age
  assert.match(attentionCss, /\.alerts-page \.alert-review-meta \.attention-technical\{margin:0;/);
  // All computers at 1440: the list is 1116 wide; the fixed columns leave the name at least 200.
  const width = (col) => Number((computersCss.match(new RegExp('\\.cl-list th\\.cl-c-' + col + '\\{width:(\\d+)px\\}')) || [])[1]);
  const fixed = ['status', 'user', 'system', 'needs', 'seen', 'action'].reduce((sum, col) => sum + width(col), 0);
  assert.ok(Number.isFinite(fixed), 'every fixed column has a pixel width');
  assert.match(computersCss, /\.cl-list th\.cl-c-client\{width:17%\}/);
  const name = 1116 - fixed - Math.round(1116 * 0.17);
  assert.ok(name >= 200, 'the Computer column keeps at least 200px at 1440: ' + name);
  assert.ok(width('user') >= 116 && width('system') >= 140, 'Signed in and System keep room for their values');
  assert.ok(width('action') >= 128, 'the row button keeps its width');
  // the Mac and Linux page's button matches its tab
  const native = read('portal/lib/native_workspace.php');
  assert.ok(native.includes("'View computer details'") && !native.includes("'View device details'"));
  // changed stylesheets carry a new suffix
  assert.ok(alerts.includes('attention.css?v=<?= e(MP_ASSET_VER) ?>-alerts7">'));
  assert.ok(computers.includes('computers.css?v=<?= e(MP_ASSET_VER) ?>-cl4">') && dashboard.includes('-cl4">'));
});

test('Open alerts on this computer: the block, its words, and one vocabulary for the two actions', () => {
  const NOTE = 'Resolving closes the alert after you have checked the computer. It does not change the computer.';
  const script = read('portal/public/assets/js/computer_alerts.js');
  const nativePage = read('portal/lib/native_workspace.php');

  // the block sits at the top of the Activity panel on both computer pages, hidden until it has a row
  for (const [name, page] of [['the computer page', workspace], ['the Mac and Linux page', nativePage]]) {
    assert.match(page, /data-open-alerts[^>]* data-agent-id="<\?= \$id \?>" data-csrf="<\?= e\(\$csrf\) \?>" hidden>/, name + ' has the block, hidden while empty');
    assert.ok(page.includes('Open alerts on this computer') && page.includes(NOTE), name + ' says what the block is and what resolving does');
    assert.ok(page.includes('assets/js/computer_alerts.js?v=<?= MP_ASSET_VER ?>-oa3" defer'), name + ' loads the script with its own version suffix');
  }
  assert.ok(workspace.indexOf('data-open-alerts') > 0 && workspace.indexOf('data-open-alerts') < workspace.indexOf('mp_computer_activity_feed((int)$id);'), 'above the history on the computer page');
  assert.ok(nativePage.indexOf('data-open-alerts') < nativePage.indexOf('<h2 data-oa-after tabindex="-1">Activity</h2>'), 'above the activity list on the Mac and Linux page');
  assert.ok(!nativePage.includes('Monitoring alerts'), 'the old list with no actions is gone');

  // it reads the Alerts page's list, narrowed on the server to this computer, and posts the Alerts page's requests
  assert.ok(script.includes("fetch('alerts_data.php?status=active&agent_id=' + encodeURIComponent(String(agentId))") && script.includes("fetch('alerts_action.php'"));
  assert.ok(script.includes("{ action: alert.ack_action || 'ack', id: alert.id }") && script.includes("{ action: 'resolve', id: alert.id }"));
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write/.test(script), 'everything on screen is text, never markup from the server');
  assert.ok(script.includes("Number(a.agent_id) === agentId"), 'only this computer\'s alerts');
  // the words
  for (const words of ["\"I'm on it\"", "'Mark resolved'", "'Marked resolved'", "'Troubleshoot with Westy'", "'Open, nobody assigned'", "'Being reviewed by '"]) {
    assert.ok(script.includes(words), 'the block says ' + words);
  }
  assert.ok(script.includes("first ? 'btn-sm btn-primary' : 'btn-sm btn-ghost', 'Mark resolved'"), 'one filled button');
  assert.ok(script.includes("/^#alert-([0-9]+)$/") && script.includes("classList.add('is-target')") && script.includes('}, 2000);'), 'a link to an alert outlines its row for two seconds');
  // it loads when the Activity panel first opens, and the history is read again after an action
  assert.ok(workspace.includes("document.dispatchEvent(new CustomEvent('mp:activity-open'));") && activity.includes("document.addEventListener('mp:open-alerts-changed'"));

  // one vocabulary wherever the two actions are offered
  assert.ok(alerts.includes(`btn("I'm on it", primaryClass`) && alerts.includes("btn('Mark resolved', 'alert-menu-item'"));
  assert.ok(alerts.includes("<b>I'm on it</b>") && alerts.includes('<b>Mark resolved</b>') && !/<b>Acknowledge<\/b>|<b>Resolve<\/b>/.test(alerts));
  assert.ok(noc.includes(`">I'm on it</button>`) && !noc.includes('>Acknowledge</button>') && !noc.includes('Retry acknowledge'));
  assert.ok(alerts.includes("'&tab=timeline#alert-' + Number(a.id)"), 'Review issue on Alerts opens the computer at that alert');

  // must not change: the alert link the queue and Home build, and a Needs attention page that reads nothing
  assert.ok(read('portal/lib/work_queue.php').includes("'agent.php?id=' . $aid . '&tab=timeline'") || /agent\.php\?id=.*&tab=timeline/.test(read('portal/lib/work_queue.php')));
  const queuePage = read('portal/public/work_queue.php');
  assert.ok(!queuePage.includes('fetch(') && !queuePage.includes('computer_alerts.js'), 'Needs attention still makes no request');
});

test('Open alerts on this computer: one computer from the server, a press that fails, focus, and the links to the block', () => {
  const script = read('portal/public/assets/js/computer_alerts.js');
  const nativePage = read('portal/lib/native_workspace.php');
  const list = read('portal/lib/alerts.php');
  const endpoint = read('portal/public/alerts_data.php');

  // the server narrows the workspace's own list to one computer, before the cap; the id is a bound parameter
  assert.ok(list.includes("function alerts_list(string $status = 'active', int $limit = 200, bool $attentionOnly = false, ?int $agentId = null, ?int $clientId = null): array"));
  assert.ok(list.includes("if ($agentId !== null) { $narrow .= ' AND a.agent_id = ?'; $params[] = $agentId; }")
    && list.includes("if ($clientId !== null) { $narrow .= ' AND ag.client_id = ?'; $params[] = $clientId; }") && list.includes('$st->execute($params);'), 'a parameter, never the value');
  assert.match(list, /function alerts_active_count_for_agent\(int \$agentId\): int\s*\{[\s\S]{0,260}JOIN agents ag ON ag\.id = a\.agent_id AND ag\.tenant_id = \?/, 'the count carries the workspace join');
  assert.ok(endpoint.includes("filter_var($_GET['agent_id'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]])") && endpoint.includes("json_err('agent_id must be a positive whole number', 400)"));
  assert.ok(endpoint.indexOf("if (!current_user()) json_err('Unauthorized', 401);") < endpoint.indexOf("$_GET['agent_id']"), 'sign-in is checked first, as before');
  assert.ok(read('.github/workflows/ci.yml').includes('php portal/tests/alert_list_agent_filter_test.php'), 'its test runs in CI');

  // when the server counts more than the rows, the block says so
  for (const page of [workspace, nativePage]) {
    assert.ok(page.includes('<p class="oa-problem" data-oa-more hidden>Not every open alert could be listed. <a href="alerts.php">View alerts</a></p>'));
  }
  assert.ok(script.includes('var total = Number(data.agent_alert_total);') && script.includes('if (more) more.hidden = !missing;'));

  // a press that was not accepted reads the list again and says why
  assert.ok(script.includes("load({ after: true, failed: { id: Number(alert.id), status: alert.status }, focus:"), 'the list is read again after a failed press');
  assert.ok(script.includes("toast(!now || now.status !== plan.failed.status ? 'Someone else already handled this.' : 'That did not save. Try again.');"));

  // a read asked for while one is running keeps what it must still do
  assert.ok(script.includes('if (loading) { queued = merge(queued, plan); return; }') && script.includes('after: Boolean(a.after || b.after)'), 'the after-action flag survives the queue');
  assert.ok(!/queued = true|load\(false\)/.test(script), 'no queued read that forgets it');

  // focus after the list is rebuilt: the same row, the next row, or the heading under the block
  assert.ok(script.includes("var afterBlock = document.querySelector('[data-oa-after]');") && script.includes('target = target || afterBlock;') && script.includes('if (plan && plan.focus) focusAfter(plan.focus);'));
  assert.ok(workspace.includes('<h4 class="oa-heading oa-history" data-oa-after tabindex="-1">History</h4>'), 'the History heading can take focus');
  assert.ok(workspace.indexOf('data-oa-after') > workspace.indexOf('data-oa-more'), 'and sits outside the block, so it is there when the block is hidden');
  assert.match(read('portal/public/assets/js/app.js'), /mp-toast[\s\S]{0,400}setAttribute\('role', ?'status'\)|role="status"[^\n]*mp-toast|mp-toast[^\n]*role="status"/, 'the toast is a polite live region');

  // links to the block: the fragment is handled after the block renders, because it starts hidden
  assert.ok(workspace.includes('<div class="oa-block" id="open-alerts" data-open-alerts') && nativePage.includes('<section class="ep-section oa-block" id="device-alerts" data-open-alerts'));
  assert.ok(script.includes("if (!anchorShown && box.id && hash === '#' + box.id) { anchorShown = true; box.scrollIntoView({ block: 'start' }); }"));
  assert.ok(nativePage.includes("'View alerts', $url . '&tab=activity#device-alerts'"), 'the Mac and Linux Overview links to the block');
  assert.ok(workspace.includes("'agent.php?id='.$id.'&tab='.$item['tab'].(['alerts'=>'#open-alerts','jobs'=>'#recent-commands'][$item['key']] ?? '')"), 'the Overview attention row keeps &tab=timeline and adds the block');
  assert.match(computerCss, /\.oa-block\{scroll-margin-top:96px\}/);

  // one vocabulary in the update gate too
  const gate = read('portal/lib/patch_health_gate.php');
  assert.ok(gate.includes("“I\\'m on it” does not clear an alert.") && !gate.includes('Acknowledging an alert'), 'no old word for the action');
});

test('Computer page: an action bar by state, a facts strip, and five tabs over the same eight panels', () => {
  const page = read('portal/public/agent.php');
  // the head is the one computer head (P16 slice 2); agent.php hands it the page's facts
  const head = read('portal/lib/computer_head.php');
  assert.ok(page.slice(page.indexOf('$render_pagehead = function'), page.indexOf('$render_flash = function')).includes("mp_computer_head(['page' => 'agent', 'agent' => $agent, 'platform' => $agentPlatform,"));
  const app = read('portal/public/assets/js/app.js');

  // must not change: the allowlist, the classic layout, every handler and its role check
  assert.ok(page.includes("$WS_TAB_ALLOW = ['overview','actions','console','software','scripts','timeline','performance','details'];"));
  assert.ok(page.includes("in_array($_GET['tab'] ?? '', $WS_TAB_ALLOW, true)") && page.includes('if (workspace_enabled()) {'));
  assert.ok(workspace.includes("var TABS  = ['overview','actions','console','software','scripts','timeline','performance','details'];"), 'the page script keeps the same eight keys');
  for (const action of ['queue_job', 'run_script', 'wol_send', 'rustdesk_repair', 'rustdesk_update', 'update_agent', 'update_agent_version', 'reset_token', 'archive']) {
    assert.ok((page + head).includes('name="action" value="' + action + '"'), 'the ' + action + ' form is still on the page');
  }
  assert.ok(head.includes('name="action" value="wol_send"') && !page.includes('name="action" value="wol_send"'), 'the wake form is the head\'s own');

  // five visible tabs; each names the panels it shows; every panel says which tab it is under
  for (const tab of ["'overview' => ['Overview', '', ['overview']],", "'software' => ['Updates', ' and software', ['software']],", "'actions'  => ['Run', '', ['actions', 'console', 'scripts']],", "'timeline' => ['Activity', '', ['timeline']],", "'details'  => ['Details', '', ['details', 'performance']],"]) {
    assert.ok(workspace.includes(tab), 'tab: ' + tab);
  }
  for (const [panel, tab] of [['overview', 'overview'], ['software', 'software'], ['actions', 'actions'], ['console', 'actions'], ['scripts', 'actions'], ['recent', 'actions'], ['timeline', 'timeline'], ['details', 'details'], ['performance', 'details']]) {
    assert.ok(workspace.includes('data-ws-panel="' + panel + '" data-ws-in="' + tab + '"'), panel + ' is shown under ' + tab);
  }
  // Run reads: tools, a command, a saved script, recent commands; Details ends with the chart
  const order = ['id="ws-panel-overview"', 'id="ws-panel-software"', 'id="ws-panel-actions"', 'id="ws-panel-console"', 'id="ws-panel-scripts"', 'id="recent-commands"', 'id="ws-panel-timeline"', 'id="ws-panel-details"', 'id="ws-panel-performance"'].map((id) => workspace.indexOf(id));
  assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])), 'the panels are in reading order: ' + order.join(','));
  assert.ok(page.includes('<h3>Tools</h3>') && page.includes('<h3>Run a command</h3>') && page.includes('<h3>Run a saved script</h3>') && page.includes('<h3>Recent commands</h3>'));
  // an old link opens its tab and lands on its panel; the address keeps an allowlisted key
  assert.ok(workspace.includes("panels[j].classList.toggle('active', panels[j].getAttribute('data-ws-in') === tab);"));
  assert.ok(workspace.includes('else if (key !== tab) reveal(panelOf(key));') && workspace.includes('else if (START !== tabOf(START)) reveal(panelOf(START));'));
  assert.ok(workspace.includes("u.searchParams.set('tab', key);") && workspace.includes('var START = <?= json_encode($active) ?>;'));
  assert.ok(workspace.includes("if (TABS.indexOf(pk) === -1) pk = panels[p].getAttribute('data-ws-in');"), 'a form returns to a key the page allows');

  // the action bar: one filled button, and nothing in it acts by itself
  assert.ok(head.includes(`title="Connect to this computer's screen.">Connect</a>`) && !head.includes('Connect to computer'));
  assert.ok(head.includes("<?= $remoteCallout ? 'Set up remote access' : 'Remote access' ?>") && !page.includes('Review remote access'));
  assert.match(head, /<a class="ep-button" href="remote\.php\?id=<\?= \$id \?>"><\?= \$remoteCallout/, 'not ready: a quiet button, never the filled one');
  assert.ok(head.includes("$canRun      = $tabbed && $isWindows && $online && ($toolsOn || $isAdmin);"), 'Run a tool only where something can run, and only on the tabbed page, whose script opens the section');
  assert.ok(head.includes('$tabbed      = workspace_enabled();') && head.includes('<?php if ($tabbed): ?>\n    <details class="ep-actions-menu cp-menu" data-cp-menu>\n      <summary class="ep-button">More actions'), 'the classic layout has no menu that needs that script');
  assert.ok(head.includes('$hasSavedScripts = $canRun && $isAdmin && (bool)scripts_list();') && head.includes('<?php if ($hasSavedScripts): ?><a href="agent.php?id=<?= $id ?>&amp;tab=scripts" data-cp-go="scripts">Run a saved script</a><?php endif; ?>'), '"Run a saved script" only when there is one');
  assert.ok(head.includes("$recordTab   = $isWindows ? 'details' : 'overview';"), 'rename and remove point at a tab the computer has');
  assert.ok(head.includes('$remoteCallout = $isWindows && !$canConnect && !$neverSeen;'), 'the reasons are said online and offline');
  assert.ok(head.includes('<?php if ($tabbed && $isWindows && $online && $isAdmin): ?>') && head.includes('data-cp-go="console" data-cp-restart>Restart</a>'), 'Restart: administrators, a link to the command form');
  assert.ok(workspace.includes("if (type) { type.value = 'restart'; type.dispatchEvent(new Event('change', { bubbles: true })); type.focus(); }"), 'Restart chooses the option; the form is what sends it');
  const fronteraOpen = `<form id="cp-frontera-open"<?= $class !== '' ? ' class="cp-connect"' : '' ?> method="post" action="<?= $v2 ? '/frontera-v2.php' : 'frontera.php' ?>">`;
  assert.deepEqual(head.split('\n').map((line) => line.trim()).filter((line) => line.startsWith('<form')), [
    '<form method="post" action="/frontera-policy.php">',
    '<form method="post" class="inline-form cp-wake">',
    fronteraOpen,
  ], 'the head only offers Wake, the admin switch and Frontera launch');
  assert.match(head, /if \(\$isAdmin && isset\(\$frontera\['switches'\]\)\):[\s\S]{0,600}action="\/frontera-policy\.php">[\s\S]{0,120}name="csrf"/);
  const fronteraForm = head.match(/function mp_computer_head_frontera_form\([\s\S]*?\?>\s*(<form\b[\s\S]*?<\/form>)/)?.[1];
  assert.deepEqual(fronteraForm?.split('\n').map((line) => line.trim()), [
    fronteraOpen,
    '<input type="hidden" name="csrf" value="<?= e($csrf) ?>">',
    '<input type="hidden" name="id" value="<?= $id ?>">',
    '<input type="hidden" name="target" value="<?= e($target) ?>">',
    `<input type="hidden" name="action" value="<?= $v2 ? 'open' : 'connect' ?>">`,
    `<button type="submit"<?= $class !== '' ? ' class="' . e($class) . '"' : ' aria-describedby="cp-frontera-state"' ?>><?= e($label) ?></button>`,
    '</form>',
  ], 'Frontera only submits a same-origin CSRF-protected Connect');
  assert.equal(head.match(/mp_computer_head_frontera_form\(\$id/g)?.length, 2, 'one form, as the main button or inside the menu');
  assert.ok(head.includes('$fronteraFallback = !$canConnect && $canConnectFrontera && !$fronteraBusy;')
    && head.includes('<?php elseif ($canConnectFrontera): ?>\n            <?php mp_computer_head_frontera_form('), 'and only for a ready computer, with RustDesk first');
  assert.ok(head.includes('<input type="hidden" name="action" value="wol_send">') && head.includes('$canWakeNow  = $canWake && !$online && $wolMac !== \'\' && $wolSender;'), 'Wake stays one click, on its existing conditions');
  // the terminal is a link to its own page with this computer chosen (P12), offered only on $canTerminal
  assert.deepEqual(head.match(/[^\n]*terminal\.php[^\n]*/g).map((line) => line.trim()), [
    '<?php if ($canTerminal): ?><a href="terminal.php#computer-<?= $id ?>">Open terminal</a><?php endif; ?>',
    '<?php if ($canTerminal): ?><a class="ep-button" href="terminal.php#computer-<?= $id ?>">Open terminal</a><?php endif; ?>',
  ], 'the terminal is linked only where the page says this person may open one on this computer');
  assert.ok(head.includes("<?= $isAdmin ? 'Rename or move' : 'Rename' ?>") && head.includes('<?php if ($isAdmin): ?><a href="agent.php?id=<?= $id ?>&amp;tab=<?= $recordTab ?>#remove-computer" data-cp-go="<?= $recordTab ?>"'));
  assert.ok(page.includes('class="inline-form" id="rename"') && page.includes('<details class="card danger mp-adv mp-adv-danger" id="remove-computer">') && !workspace.includes('id="remove-computer"'), 'the two places are on the forms themselves, so they exist in either layout');
  // the menu's tools come from the list the Run tab shows, and open a row there; they do not run
  assert.ok(workspace.includes("if (menuTools) menuTools.appendChild(menuTool(d.actions[i], toolRow));"));
  const menuTool = workspace.slice(workspace.indexOf('function menuTool('), workspace.indexOf('function actionRow('));
  assert.ok(menuTool.includes("activate('actions', true);") && !/runAction|fetch\(/.test(menuTool), 'a menu entry opens the tool; it does not run it');

  // the facts strip, with the two hooks the live readings update
  for (const fact of ['<dt>Signed in</dt>', '<dt>Client</dt>', '<dt>System</dt>', '<dt>Address</dt>', '<dt>Up for</dt>', "<dt><?= $online ? 'Last report' : 'Last seen' ?></dt>", '<dt>Agent</dt>']) {
    assert.ok(head.includes(fact), 'fact: ' + fact);
  }
  assert.ok(head.includes('<span data-metric="user">') && head.includes('<?php if ($online): ?><div><dt>Up for</dt><dd><span data-metric="uptime">'));
  assert.ok(!/Last seen <\?= e\(time_ago/.test(head), 'no chain joined with a middle dot under the name');
  assert.ok(app.includes(`box.querySelector('[data-metric="uptime"]') || document.querySelector('[data-metric="uptime"]')`) && app.includes(`box.querySelector('[data-metric="user"]') || document.querySelector('[data-metric="user"]')`), 'app.js finds the two hooks page-wide');
  const live = page.slice(page.indexOf('$render_live = function'), page.indexOf('$render_perf = function'));
  assert.ok(live.includes('<h3>Right now') && live.includes('<summary>Disk and network activity</summary>') && !live.includes('data-metric="uptime"') && !live.includes('data-metric="user"'));
  assert.ok(live.includes('data-agent-live="<?= $id ?>"') && ['disk_read_bps', 'disk_write_bps', 'net_down_kbps', 'net_up_kbps'].every((k) => live.includes("'" + k + "'")), 'the readings keep their hooks');

  // remote access not ready: one callout under the head; the administrator's repair stays in Details
  assert.ok(head.includes(`<p class="cp-callout-title">Remote access isn't ready on this computer</p>`) && head.includes('>See how to fix it</a>'));
  assert.ok(head.includes('<li><?= e(mp_remote_reason_text($reasonCode)) ?></li>'), 'the reasons are the fixed texts, escaped');
  assert.ok(head.includes(`<?php if ($isAdmin && $rdRepairAgentOk): ?><a class="btn-sm btn-ghost" href="<?= $tabbed ? 'agent.php?id=' . $id . '&amp;tab=details' : '' ?>#remote-repair"`), 'the repair link shows only where a repair button exists');
  assert.ok(!page.includes('Windows Remote In is withheld') && page.includes('<div class="cp-remote-repair" id="remote-repair">'));
  assert.equal((page.match(/\$render_rd_repair\(\);/g) || []).length, 3, 'the repair form is offered in the same three places');

  // housekeeping: one style attribute left (the bar's width, a value), and the page's own stylesheet version
  assert.equal((page.match(/style="/g) || []).length, 1);
  assert.ok(page.includes("assets/css/computer.css?v=' . e(MP_ASSET_VER) . '-c13\">';"));
  assert.match(computerCss, /@media\(max-width:640px\)\{[\s\S]*\.cp-actions\{position:relative;display:grid;grid-template-columns:1fr 1fr;/, 'a phone gets two columns of buttons');
  assert.match(computerCss, /\.cp-tab-more\{display:none\}/, 'and the short tab label');
  assert.match(computerCss, /\.ep-windows \.ws-tabs\{flex-wrap:nowrap;width:100%\}\s*\.ep-windows \.ws-tabs \.ws-tab\{flex:1 1 auto;min-width:0;/, 'the five tabs share one row on a phone, whatever its font');
});

test('Computer page: one dialog asks before a form or a tool changes the computer', () => {
  const page = read('portal/public/agent.php');
  const formSources = [page, read('portal/lib/bitdefender_deploy_panel.php')];
  const markup = formSources.join('\n');
  // the dialog and its script are shared with the Mac and Linux page (P16 slice 1)
  const dialogLib = read('portal/lib/computer_confirm.php');
  const script = read('portal/public/assets/js/computer_confirm.js');

  // no browser confirm box is left on the page, in either layout; the one fallback is for a browser without <dialog>
  assert.doesNotMatch(markup, /on(?:submit|click)\s*=|\son[a-z]+\s*=/i, 'no inline handler in either renderer');
  assert.ok(!/confirm\s*\(/.test(markup) && !/confirm\(/.test(dialogLib), 'no confirm() call on the page itself');
  assert.equal((script.match(/confirm\(/g) || []).length, 2, 'the only confirm() calls are the fallback');
  assert.equal((script.match(/window\.confirm\(plain\(question\)\)/g) || []).length, 2);
  assert.ok(!/confirm\(/.test(workspace), 'none in the tabbed page');

  // every action that changes or removes the computer is asked about, and each form is marked itself
  const guarded = ['patch_install', 'patch_rollback', 'winget_install', 'rustdesk_repair', 'rustdesk_update', 'update_agent_version', 'bitdefender_deploy', 'run_script', 'reset_token', 'archive'];
  // each form's opening tag, and the action it posts: the first action field after that tag (the two token
  // forms, one per platform, share the field that follows their if/else)
  const forms = formSources.flatMap((source) => [...source.matchAll(/<form [^\n]*/g)].map((m) => ({
    tag: m[0],
    action: (/name="action" value="([a-z_]+)"/.exec(source.slice(m.index, m.index + 1200)) || [])[1] || '',
  })));
  for (const action of guarded) {
    const mine = forms.filter((f) => f.action === action);
    assert.ok(mine.length >= 1 && mine.every((f) => /data-cp-confirm="[^"]+\?"/.test(f.tag) && /data-cp-confirm-ok="[^"]+"/.test(f.tag)), action + ' asks first');
  }
  assert.equal(forms.filter((f) => f.action === 'reset_token').length, 2, 'both token forms');
  assert.equal((markup.match(/data-cp-confirm="/g) || []).length, 11, 'eleven forms ask');
  for (const f of forms.filter((x) => /data-cp-confirm=/.test(x.tag))) assert.ok(guarded.includes(f.action), 'only those ask: ' + f.action);
  // what cannot be undone is marked so: it opens on Cancel, with a red button
  for (const action of ['patch_rollback', 'reset_token', 'archive']) assert.ok(forms.filter((f) => f.action === action).every((f) => / data-cp-confirm-danger/.test(f.tag)), action + ' is marked as not undoable');
  for (const action of ['patch_install', 'winget_install', 'run_script', 'rustdesk_update']) assert.ok(forms.filter((f) => f.action === action).every((f) => !/data-cp-confirm-danger/.test(f.tag)));
  // the rename form and the wake form are not held: they never asked
  assert.ok(forms.filter((f) => ['update_agent', 'wol_send', 'queue_job'].includes(f.action)).every((f) => !/data-cp-confirm/.test(f.tag)));

  // the dialog and its script are on the page before any form, outside the layout choice
  const at = page.indexOf('mp_computer_confirm_dialog($agent);');
  assert.ok(at > 0 && at < page.indexOf('$render_pagehead = function') && at < page.indexOf('<form ') && at < page.indexOf('if (workspace_enabled()) {'), 'before the head, every form and the layout choice');
  assert.ok(page.indexOf("require_once __DIR__ . '/../lib/computer_confirm.php';") < at);
  assert.ok(dialogLib.includes('<dialog class="ep-drawer cp-confirm" id="cp-confirm" aria-labelledby="cp-confirm-title">'));
  // the script comes straight after the dialog and is not deferred, so it has run before any form exists
  assert.match(dialogLib, /<\/dialog>\n<script src="assets\/js\/computer_confirm\.js\?v=<\?= e\(MP_ASSET_VER\) \?>-cc\d+"><\/script>/);
  assert.ok(script.includes('window.mpComputerConfirm = ask;'));
  assert.ok(script.includes("document.addEventListener('submit', function (ev) {") && script.includes('}, true);'), 'forms are held in the capture phase');
  assert.ok(script.includes('if (answered.has(form)) { answered.delete(form); return; }') && script.includes("if (typeof form.requestSubmit === 'function') form.requestSubmit(button || undefined);"), 'a yes sends the form as it was, once');
  assert.match(script, /answered\.add\(form\);\s*if \(typeof form\.requestSubmit === 'function'\) form\.requestSubmit\(button \|\| undefined\);\s*else form\.submit\(\);\s*(?:\/\/[^\n]*\s*)*answered\.delete\(form\);/, 'and the yes does not outlive that one submission');
  assert.ok(script.includes('title.textContent = text;') && script.includes('body.textContent = more;') && script.includes('okButton.textContent = String(question.ok'), 'the dialog is filled with text, never markup');
  const block = dialogLib + '\n' + script;
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write/.test(block));
  assert.ok(block.includes("dialog.addEventListener('cancel', function (ev) { ev.preventDefault(); finish(false); });") && block.includes('if (outside(ev)) finish(false);')
    && /function outside\(ev\) \{\s*if \(ev\.target !== dialog\) return false;\s*var r = dialog\.getBoundingClientRect\(\);\s*return ev\.clientX < r\.left \|\| ev\.clientX > r\.right \|\| ev\.clientY < r\.top \|\| ev\.clientY > r\.bottom;/.test(block), 'Escape and the dimmed page (outside the drawer\'s own box) say no');
  assert.ok(/typeof HTMLFormElement\.prototype\.requestSubmit !== 'function'/.test(script), 'a browser without requestSubmit is asked in its own box, which keeps the pressed button');
  assert.ok(block.includes("(question.danger ? dialog.querySelector('.ep-drawer-actions [data-cp-confirm-cancel]') : (firstField || okButton)).focus();"), 'what cannot be undone starts on Cancel; fields, when there are any, come before the button');
  // a tool's parameters are asked for in the same dialog, built as text
  assert.ok(block.includes('<div class="cp-confirm-fields" id="cp-confirm-fields" hidden></div>') && block.includes('label.appendChild(document.createTextNode(String(field.label || field.name)));'));
  assert.ok(block.includes("okButton.addEventListener('click', function () { finish(yesAnswer()); });") && block.includes('if (!fieldInputs) return true;'), 'a yes carries the values typed, or true');
  assert.ok(block.includes('cautious = Boolean(question.danger);') && block.includes('if (!cautious) finish(yesAnswer());'), 'Enter in a field is never a yes for what cannot be undone');

  // tools: asked about in the same dialog, in both layouts; the request itself is unchanged
  assert.ok(workspace.includes("if (!asksFirst(a)) { sendAction(a, {}, btn); return; }") && workspace.includes('window.mpComputerConfirm({ title: \'Run "\' + a.display_name + \'" on this computer now?\''));
  assert.ok(workspace.includes("function asksFirst(a) { return Boolean(a.requires_confirm) || (a.params || []).length > 0; }"));
  assert.ok(page.includes('if (a.requires_confirm && !(await window.mpComputerConfirm({ title: \'Run "\' + a.display_name + \'" on this computer now?\''));
  assert.equal((workspace.match(/confirm: a\.requires_confirm \? '1' : '0'/g) || []).length, 1);
  assert.equal((page.match(/confirm: a\.requires_confirm \? '1' : '0'/g) || []).length, 1);
});

test('Mac and Linux page: the same dialog asks before removing or revoking, and endpoint.js no longer uses confirm()', () => {
  const nativePage = read('portal/lib/native_workspace.php');
  const endpointJs = read('portal/public/assets/js/endpoint.js');
  assert.ok(!/data-ep-confirm|epConfirm/.test(nativePage + endpointJs), 'the old browser-box marker is gone');
  assert.ok(!/confirm\(/.test(endpointJs) && !/confirm\(/.test(nativePage), 'no confirm() on the Mac and Linux page');
  assert.ok(nativePage.includes("require_once __DIR__ . '/computer_confirm.php';"));
  const at = nativePage.indexOf('mp_computer_confirm_dialog($agent);');
  // (the $formStart closure is defined above the call, but prints nothing until the page below calls it)
  assert.ok(at > 0 && at < nativePage.indexOf('<div class="ep-workspace" data-ep-workspace') && at < nativePage.indexOf("mp_computer_head(['page' => 'native'"), 'printed before the page and every form');
  // the two forms that cannot be undone ask, open on Cancel and carry a red button
  // each form's opening tag (up to its first field: a tag holds PHP's ?>), and the action it posts
  const forms = [...nativePage.matchAll(/<form [\s\S]*?(?=<input)/g)].map((m) => ({ tag: m[0], action: (/name="action" value="([a-z_]+)"/.exec(nativePage.slice(m.index, m.index + 400)) || [])[1] || '' }));
  for (const action of ['archive', 'reset_token']) {
    const mine = forms.filter((f) => f.action === action);
    assert.equal(mine.length, 1, action + ' has one form');
    assert.match(mine[0].tag, /data-cp-confirm="[^"]+\?" data-cp-confirm-body="[^"]+" data-cp-confirm-ok="[^"]+" data-cp-confirm-danger>/, action + ' asks first and is marked as not undoable');
  }
  assert.ok(nativePage.includes('data-cp-confirm="Remove this computer from Milepost?" data-cp-confirm-body="Milepost will stop showing and monitoring it here. Its history is kept." data-cp-confirm-ok="Remove computer"'), 'the same words as on the Windows page');
  assert.equal(forms.filter((f) => /data-cp-confirm/.test(f.tag)).length, 2, 'only those two ask: operations have their own review drawers');
});

test('Mac and Linux page: the same head as the Windows page, with its own actions (P16 slice 2)', () => {
  const nativePage = read('portal/lib/native_workspace.php');
  const nativeDevice = read('portal/public/native_device.php');
  const headLib = read('portal/lib/computer_head.php');
  const endpointJs = read('portal/public/assets/js/endpoint.js');
  // one head: the shared function, first in the workspace, and no heading of the page's own
  assert.ok(nativePage.includes("require_once __DIR__ . '/computer_head.php';") && nativePage.includes("mp_computer_head(['page' => 'native', 'agent' => $agent,"));
  assert.ok(nativePage.indexOf("mp_computer_head(['page' => 'native'") > nativePage.indexOf('<div class="ep-workspace" data-ep-workspace'), 'inside the workspace, where its buttons open the drawers');
  assert.ok(!nativePage.includes('ep-breadcrumb') && !nativePage.includes('<header class="ep-heading">') && !nativePage.includes('ep-heading-actions'), 'no second head');
  assert.ok(headLib.includes("echo mp_crumbs([['Clients & computers', 'clients.php'],"), 'the way back up is the shared trail');
  // its actions: review drawers and read-only checks the page prints; nothing that runs by itself
  const actions = headLib.slice(headLib.indexOf('function mp_computer_head_native_actions('), headLib.indexOf('function mp_computer_uptime('));
  assert.ok(!/<form /.test(actions) && !actions.includes('agent.php') && !actions.includes('data-cp-go'), 'no form of its own, and every link stays on that page');
  assert.ok(actions.includes("<?php if ($online && $isAdmin): ?>") && actions.includes('data-ep-open="reboot">Restart</button>'), 'Restart: an administrator, online, through its drawer');
  assert.ok(actions.includes("<?php if ($platform === 'linux'): ?><a href=\"<?= e($record) ?>#revoke-access\">Revoke access</a><?php endif; ?>"), 'Revoke access on Linux only');
  for (const id of ['rename', 'remove-computer', 'revoke-access']) assert.ok(nativePage.includes('<details class="ep-disclosure" id="' + id + '" data-ep-target>'), id + ' is a place the head links to');
  // the checks keep the page's own form and say why when the computer cannot run them
  assert.ok(nativePage.includes("$menuCheck = static function (string $op, string $label) use ($formStart, $decisions, &$menuWhySaid): void {") && nativePage.includes('<span class="cp-menu-why"><?= e($why) ?></span>'));
  assert.ok(nativePage.includes('$say = $why !== \'\' && !isset($menuWhySaid[$why]);'), 'a reason the checks share is said once');
  // Connect on a Mac: the central decision over the latest receipt, read within the tenant; Linux reads nothing
  const nativeReads = read('portal/lib/native_page.php');   // the page's reads, shared by agent.php and native_device.php (P16 slice 5)
  assert.ok(nativeReads.includes("if ($platform === 'macos') {\n        try { $remoteDecision = mp_remote_access_decision($agent, mp_remote_latest_receipt(db(), tenant_require(), $id), agent_is_online($agent)); }"));
  assert.ok(nativeReads.includes("$remoteDecision = ['launch_allowed' => false];"), 'a failed read offers no Connect');
  // endpoint.js: the menus close as on the Windows page, and a link opens only a section marked as a target
  assert.ok(endpointJs.includes("const menus = Array.from(root.querySelectorAll('[data-ep-menu]'));"));
  assert.ok(endpointJs.includes("if (!target || target.tagName !== 'DETAILS' || !target.hasAttribute('data-ep-target') || !root.contains(target)) return;"));
  assert.ok(nativePage.includes('assets/js/endpoint.js?v=<?= MP_ASSET_VER ?>-ep3"') && workspace.includes('assets/js/endpoint.js?v=<?= MP_ASSET_VER ?>-ep3"'), 'both pages load the changed script under a new version');
  assert.ok(nativeDevice.includes("assets/css/computer.css?v=' . e(MP_ASSET_VER) . '-c13\">';"));
  // the way back up above the name keeps its "/" with the crumb before it on a phone: the client's name gives way
  assert.ok(computerCss.includes('.mp-crumbs:has(+ .cp-head) ol{flex-wrap:nowrap}')
    && computerCss.includes('.mp-crumbs:has(+ .cp-head) li:last-child a{display:block;min-width:0;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;line-height:36px}'));
});

test('Activity: rows by day with the time they happened, a filter, and no icon column', () => {
  // must not change: the feed, its mappers and the hooks the page reads. The history is one file each for its
  // markup (lib/computer_activity.php) and its script (assets/js/computer_activity.js), on both computer pages.
  for (const hook of ['data-timeline="<?= $agentId ?>"', 'data-tl-list', 'data-tl-status', 'data-tl-more']) assert.ok(activityLib.includes(hook), hook + ' is still on the page');
  assert.ok(workspace.includes('mp_computer_activity_feed((int)$id);') && workspace.includes('data-tl-refresh'), 'the Windows page draws it, with its Refresh button');
  assert.ok(workspace.includes("require_once __DIR__ . '/computer_activity.php';"));
  assert.ok(activity.includes("'agent_timeline.php?id=' + AGENT + (!reset && tlNext ? '&before=' + encodeURIComponent(tlNext) : '')"), 'the feed is asked for as before');
  const feed = read('portal/lib/activity_events.php');
  assert.ok(feed.includes("'title' => 'Alert: ' . (string)($r['rule_key'] ?? ''),") && feed.includes("$title = 'Activity';"), 'the feed is unchanged');
  assert.ok(!workspace.includes("'agent_timeline.php?id='") && !workspace.includes('function timelineDraw('), 'the Windows page keeps no second copy of the history');

  // the filter, and the words
  assert.ok(activityLib.includes("['all' => 'All', 'alerts' => 'Alerts', 'run' => 'Commands and tools', 'updates' => 'Updates', 'remote' => 'Remote access', 'changes' => 'Changes']"));
  assert.ok(activityLib.includes('data-tl-more hidden>Show earlier</button>') && !activityLib.includes('>Load more<') && !activity.includes('Load more'));
  assert.ok(activity.includes("el('button', 'ws-tl-link', 'View result')") && !activity.includes("'view output'"));
  assert.ok(activity.includes("'Nothing has happened on this computer yet. Checks, updates, alerts and anything your team runs will appear here.'"));
  assert.ok(activity.includes("'No ' + TL_KIND_WORDS[tlKindShown] + ' in the history read so far.'"));
  // no emoji, no icon column, no age in place of a time
  assert.ok(!/var ICON = |ws-tl-icon|humanAge\(/.test(activity), 'no icon map and no age in the history');
  for (const [name, source] of [['the Windows page script', workspace], ['the history script', activity]]) {
    assert.ok(!/[⚙⚡⚠⬆⛔]|🩹|🖥|🗄/.test(source), 'no emoji in ' + name);
    assert.ok(!/toLocale(?:Time|Date)?String\(/.test(source), 'no time in ' + name + ' is told in the browser\'s zone by default');
  }
  assert.ok(!/toLocale(?:Time|Date)?String\(/.test(read('portal/public/assets/js/computer_alerts.js')), 'nor in the open alerts block');
  assert.ok(activity.includes("if (gone === 0) return 'Today';") && activity.includes("return gone === 1 ? 'Yesterday, ' + name : name;"));
  // the tag is a word the page knows, never a raw key
  assert.ok(activity.includes("if (ev.status && TL_STATUS[ev.status]) line.appendChild(el('span', 'tag ' + (SEV[ev.severity] || 'tag-sev-info'), TL_STATUS[ev.status]));"));
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write/.test(activity), 'rows are built with textContent');

  // which filter an event belongs to: run the page's own function
  const start = activity.indexOf('  var TL_UPDATE_JOBS = {'), end = activity.indexOf('  /* Draw what has been read');
  assert.ok(start > 0 && end > start);
  const tlKind = new Function(activity.slice(start, end) + '\nreturn tlKind;')();
  assert.equal(tlKind({ source: 'alerts', type: 'alert', icon: 'alert', title: 'Alert: cpu' }), 'alerts');
  assert.equal(tlKind({ source: 'jobs', type: 'quick_action', icon: 'action', title: 'Install updates' }), 'run', 'a tool keeps its kind whatever a person named it');
  assert.equal(tlKind({ source: 'jobs', type: 'command', icon: 'job', title: 'Install updates' }), 'updates');
  assert.equal(tlKind({ source: 'jobs', type: 'command', icon: 'job', title: 'PowerShell command' }), 'run');
  assert.equal(tlKind({ source: 'jobs', type: 'command', icon: 'job', title: 'constructor' }), 'run', 'a job type the page does not know is a command');
  assert.equal(tlKind({ source: 'automation', type: 'self_heal', icon: 'automation', title: 'Self-healing: x' }), 'run');
  assert.equal(tlKind({ source: 'audit', type: 'audit:tool_action_denied', icon: 'denied', title: 'Quick action blocked' }), 'run');
  assert.equal(tlKind({ source: 'audit', type: 'audit:remote_open', icon: 'remote', title: 'Remote session opened' }), 'remote');
  assert.equal(tlKind({ source: 'audit', type: 'audit:agent_update', icon: 'update', title: 'Agent self-update' }), 'updates');
  assert.equal(tlKind({ source: 'audit', type: 'audit:enroll', icon: 'enroll', title: 'Device enrolled' }), 'changes');
  assert.equal(tlKind({ source: 'audit', type: 'audit:archive', icon: 'archive', title: 'Device archived' }), 'changes');
  // every update job name the page knows is one the feed really sends, and every one the feed has is known
  for (const name of ['Windows Update scan', 'Install updates', 'Roll back updates', 'App-update scan', 'Upgrade apps', 'RustDesk client update']) {
    assert.ok(feed.includes("=> '" + name + "'") && activity.slice(start, end).includes("'" + name + "': 1"), 'update job: ' + name);
  }
  for (const icon of ['remote', 'update']) assert.ok(feed.includes("$icon = '" + icon + "';"), 'the feed marks ' + icon + ' events');
  assert.match(computerCss, /\.tl-row \.tl-time\{flex:0 0 66px;/);
});

test('Activity on a Mac or Linux computer: the same history as on Windows, its checks named and linked to their results', () => {
  const nativePage = read('portal/lib/native_workspace.php');
  const activityTab = nativePage.slice(nativePage.indexOf("<?php elseif ($tab === 'activity'): ?>"), nativePage.indexOf('<?php else: ?>', nativePage.indexOf("<?php elseif ($tab === 'activity'): ?>")));
  assert.ok(activityTab.includes("mp_computer_activity_feed($id, ['platform' => $platform, 'jobs' => mp_native_activity_jobs($history, $url)]);"), 'the shared history, with the page\'s names');
  assert.ok(activityTab.includes('<h2 data-oa-after tabindex="-1">Activity</h2><button type="button" class="ep-button" data-tl-refresh>Refresh</button>'));
  assert.ok(!activityTab.includes('mp_native_workspace_history('), 'the old table is gone from Activity');
  // Overview has no table of recent activity, as on the Windows page (P16 slice 3): "View all activity" in Needs attention
  assert.ok(!nativePage.includes('mp_native_workspace_history') && !nativePage.includes('<h2>Recent activity</h2>'), 'no recent table on Overview');
  assert.ok(nativePage.includes('<section class="ep-section"><div class="ep-section-head"><h2>Needs attention</h2><a href="<?= e($url . \'&tab=activity\') ?>">View all activity</a></div>'));
  assert.ok(nativePage.includes("require_once __DIR__ . '/computer_activity.php';") && nativePage.includes('assets/js/computer_activity.js?v=<?= MP_ASSET_VER ?>-ca2" defer>'));
  // a result still to come follows itself through endpoint.js, as the table's rows did
  assert.ok(activityTab.includes(`id="result-<?= (int)$job['id'] ?>"<?= $state[1] === 'pending' ? ' data-ep-job="' . (int)$job['id'] . '"' : '' ?>>`));
  assert.ok(activityTab.includes('<span class="ep-status ep-status-<?= e($state[1]) ?>" data-ep-job-status>'));
  // the names: the page's own titles for the checks it has read, each with the link to its result on this page
  assert.ok(nativePage.includes("$jobs[$jobId] = [mp_endpoint_result($job)['title'], $url . '&tab=activity&job=' . $jobId . '#result-' . $jobId, (string)($job['operation'] ?? '')];"));
  assert.ok(activityLib.includes(" data-tl-auto data-tl-platform=\"' . e((string)$native['platform']) . '\" data-tl-jobs=\"'") && activityLib.includes("e((string)json_encode((object)$native['jobs'], JSON_UNESCAPED_SLASHES))"));
  // the script keeps only an entry that links to a result on this page
  assert.ok(activity.includes('/^agent\\.php\\?id=[0-9]+&tab=activity&job=[0-9]+#result-[0-9]+$/.test(job[1])'), 'the page is at agent.php (P16 slice 5)');
  assert.ok(activity.includes("if (known) { result = el('a', 'ws-tl-link', 'View result'); result.href = known[1]; }"), 'a link on a Mac or Linux computer');
  // a known check is filed where its operation belongs
  const start = activity.indexOf('  var TL_UPDATE_JOBS = {'), end = activity.indexOf('  /* Draw what has been read');
  const nativeJob = activity.slice(activity.indexOf('  function tlNativeJob(native, ev) {'), activity.indexOf('  /* What a row says.'));
  const tlKind = new Function(nativeJob + activity.slice(start, end) + '\nreturn tlKind;')();
  const mac = { platform: 'macos', jobs: { 1: ['Mac updates checked', 'x', 'package_scan'], 2: ['Health check', 'x', 'diagnostics'], 3: ['Milepost agent update', 'x', 'agent_update'] } };
  assert.equal(tlKind({ source: 'jobs', type: 'command', title: 'macos_operation', job_id: 1 }, mac), 'updates');
  assert.equal(tlKind({ source: 'jobs', type: 'command', title: 'macos_operation', job_id: 2 }, mac), 'run');
  assert.equal(tlKind({ source: 'jobs', type: 'command', title: 'macos_operation', job_id: 3 }, mac), 'updates');
  assert.equal(tlKind({ source: 'jobs', type: 'command', title: 'macos_operation', job_id: 4 }, mac), 'run', 'an older one is a command');
  // a check that is waiting or running follows itself with a read of what was asked (a GET), and gets the
  // feed's own severities when it ends
  assert.ok(activity.includes("fetch('agent_jobs.php?id=' + AGENT + '&job=' + encodeURIComponent(ev.job_id)") && !/method:\s*'POST'/.test(activity), 'it only reads');
  assert.ok(activity.includes('tlFollowReads >= 60') && activity.includes('if (document.hidden)'), 'it stops, and waits while the page is out of sight');
  const sev = activity.match(/var TL_JOB_SEV = (\{[^}]*\});/);
  assert.ok(sev, 'the severities for a job');
  const php = read('portal/lib/activity_events.php').match(/const MP_EVENT_JOB_SEV = \[([^\]]*)\];/);
  const fromPhp = Object.fromEntries([...php[1].matchAll(/'([a-z]+)' => '([a-z]+)'/g)].map((m) => [m[1], m[2]]));
  assert.deepEqual(new Function('return ' + sev[1])(), fromPhp, 'the same as the feed sends');
  // the Windows page: its result opens in the Run tab's panel, and the history loads when the tab first opens
  assert.ok(workspace.includes("document.addEventListener('mp:activity-result', function (ev) {") && workspace.includes("watch(ev.detail.job, ev.detail.title || '', true, 'loading');"));
  assert.ok(workspace.includes("if (feed) feed.setAttribute('data-tl-wanted', '1');") && activity.includes("if (tlBox.hasAttribute('data-tl-auto') || tlBox.hasAttribute('data-tl-wanted')) timelineStart();"));
  // the clock and the job words are the history file's: loaded before the Windows page's own script, which uses them as it loads
  const sharedAt = workspace.indexOf('<script src="assets/js/computer_activity.js?v=<?= MP_ASSET_VER ?>-ca2"></script>'), inlineAt = workspace.indexOf('<script>\n/* Phase 5 Tier B');
  assert.ok(sharedAt > 0 && inlineAt > sharedAt, 'not deferred, and before the page script');
  assert.ok(workspace.includes('var tlClockPrefs = ACT.clockPrefs, tlParts = ACT.parts, tlClock = ACT.clock, tlFull = ACT.full, tlPlain = ACT.plain;'));
  assert.ok(activity.includes('window.mpComputerActivity = { clockPrefs: tlClockPrefs, parts: tlParts, clock: tlClock, full: tlFull, plain: tlPlain };'));
  assert.ok(activity.indexOf('window.mpComputerActivity =') < activity.indexOf('if (!tlBox) return;'), 'set even on a page without the history');

  // only a link to a result on this page is kept: a forged entry in data-tl-jobs is dropped
  const names = new Function(activity.slice(activity.indexOf('  function tlNativeNames('), activity.indexOf('  /* What a row says.')) + '\nreturn tlNativeNames;')();
  const given = {
    5: ['Health check', 'agent.php?id=7&tab=activity&job=5#result-5', 'diagnostics'],
    6: ['Forged', 'https://elsewhere.example/agent.php?id=7&tab=activity&job=6#result-6', 'diagnostics'],
    7: ['Forged', 'javascript:alert(1)//agent.php?id=7&tab=activity&job=7#result-7', 'logs'],
    8: ['Forged', 'agent.php?id=7&tab=activity&job=8#result-8&next=x', 'logs'],
    9: ['Forged', '/agent.php?id=7&tab=activity&job=9#result-9', 'logs'],
    12: ['Old address', 'native_device.php?id=7&tab=activity&job=12#result-12', 'logs'],
    10: ['Not a list'], 11: 'a string', x: ['Not a job id', 'agent.php?id=7&tab=activity&job=1#result-1', 'logs'],
  };
  assert.deepEqual(Object.keys(names('macos', JSON.stringify(given)).jobs), ['5'], 'only the real result link is kept');
  assert.equal(names('', JSON.stringify(given)), null, 'the Windows page has no native names');
  assert.deepEqual(names('linux', '{not json').jobs, {}, 'a broken attribute names nothing');
});

test('Activity: a waiting check is followed three at a time, newest first, one read after another; Refresh follows again', async () => {
  // run the history's own following code with a stand-in for fetch and for the timer
  const from = activity.indexOf('  var TL_JOB_SEV = {'), to = activity.indexOf('  window.mpComputerActivity =');
  assert.ok(from > 0 && to > from);
  const asked = [], answers = [], turns = [];
  const fetchStub = (url) => new Promise((resolve) => {
    asked.push(url);
    // each read waits for the test to answer it, so a second read started early would show
    answers.push(() => resolve({ ok: true, status: 200, json: async () => ({ ok: true, job: { id: Number(/&job=(\d+)$/.exec(url)[1]), status: 'queued', exit_code: null } }) }));
  });
  const job = (id, epoch) => ({ source: 'jobs', type: 'command', job_id: id, status: 'queued', epoch });
  // an offline computer with a queue: five waiting jobs, out of order, and an alert
  const events = [job(1, 100), job(2, 500), { source: 'alerts', type: 'alert', status: 'open', epoch: 900 }, job(3, 300), job(4, 400), job(5, 200)];
  const follow = new Function('tlEvents', 'AGENT', 'timelineDraw', 'document', 'fetch', 'setTimeout',
    activity.slice(from, to) + '\nreturn { follow: tlFollow, again: tlFollowAgain, turnsTaken: function () { return tlFollowReads; } };')(
    events, 7, () => {}, { hidden: false }, fetchStub, (fn) => { turns.push(fn); });
  const settle = () => new Promise((done) => setImmediate(done));
  const turn = async () => {
    const before = asked.length;
    turns.shift()();
    await settle();
    for (let i = 0; i < 3; i++) {
      assert.equal(asked.length, before + i + 1, 'one read at a time');
      answers.shift()();
      await settle();
    }
    return asked.slice(before);
  };
  follow.follow();
  assert.equal(turns.length, 1, 'one turn is set');
  assert.deepEqual(await turn(), ['agent_jobs.php?id=7&job=2', 'agent_jobs.php?id=7&job=4', 'agent_jobs.php?id=7&job=3'], 'the newest three, newest first');
  assert.equal(asked.length, 3, 'three reads a turn, however many wait');
  assert.equal(turns.length, 1, 'then the next turn is set');
  // it stops after 60 turns
  while (follow.turnsTaken() < 60) await turn();
  assert.equal(turns.length, 0, 'no turn after the sixtieth');
  follow.follow();
  assert.equal(turns.length, 0, 'and none when the history is drawn again');
  // Refresh starts the count again
  assert.ok(activity.includes("tlRefreshBtn.addEventListener('click', function () { tlFollowAgain(); tlNext = null; timelineLoad(true); });"), 'Refresh starts the count again');
  follow.again();
  follow.follow();
  assert.equal(turns.length, 1, 'after Refresh, what waits is followed again');
  assert.equal(follow.turnsTaken(), 0);
});

test('Times on the computer page are told on the person\'s own clock, as Audit trail tells them', () => {
  const layout = read('portal/lib/render.php');
  assert.ok(layout.includes(`data-time-zone="<?= e((string)$suitePreferences['time_zone']) ?>"`) && layout.includes(`data-time-format="<?= e((string)$suitePreferences['time_format']) ?>"`), 'the layout puts the preferences on the page');
  const audit = read('portal/public/audit_trail.php');
  assert.ok(audit.includes("($preferences['time_format'] ?? 'locale') === '24h'") && audit.includes("($preferences['locale'] ?? '') === 'en-GB'"), 'Audit trail: 24 hours when chosen, or by locale for en-GB');

  // run the page's own functions, for the history and for the open alerts block, over the same moments
  const page = (dataset, lang) => ({ documentElement: { dataset, lang } });
  const from = activity.indexOf('  function tlClockPrefs() {'), to = activity.indexOf('  /* Which filter an event belongs to.');
  assert.ok(from > 0 && to > from);
  const history = (doc) => new Function('document', activity.slice(from, to) + '\nreturn { prefs: tlClockPrefs, parts: tlParts, clock: tlClock, full: tlFull, day: tlDay };')(doc);
  const alertsJs = read('portal/public/assets/js/computer_alerts.js');
  const aFrom = alertsJs.indexOf('  function clockPrefs() {'), aTo = alertsJs.indexOf('  /** "Open, nobody assigned"');
  assert.ok(aFrom > 0 && aTo > aFrom);
  const block = (doc) => new Function('document', alertsJs.slice(aFrom, aTo) + '\nreturn { prefs: clockPrefs, opened: opened };')(doc);

  const moment = new Date('2026-11-10T22:41:00Z'), later = new Date('2026-11-11T20:00:00Z');
  const cases = [
    [{ timeZone: 'America/Los_Angeles', timeFormat: 'locale' }, 'en-US', '2:41 pm', 'Yesterday, Tuesday, Nov 10'],
    [{ timeZone: 'America/Los_Angeles', timeFormat: '24h' }, 'en-US', '14:41', 'Yesterday, Tuesday, Nov 10'],
    [{ timeZone: 'America/Los_Angeles', timeFormat: '12h' }, 'en-GB', '2:41 pm', null],
    [{ timeZone: 'Europe/London', timeFormat: 'locale' }, 'en-GB', '22:41', null],
    [{ timeZone: 'Asia/Tokyo', timeFormat: 'locale' }, 'en-US', '7:41 am', 'Yesterday, Wednesday, Nov 11'],   // the same moment is another calendar day there
    [{ timeZone: 'UTC', timeFormat: '24h' }, 'en-US', '22:41', 'Yesterday, Tuesday, Nov 10'],
  ];
  for (const [dataset, lang, time, day] of cases) {
    const h = history(page(dataset, lang)), clock = h.prefs();
    assert.equal(clock.zone, dataset.timeZone);
    assert.equal(h.clock(h.parts(moment, clock), clock), time, JSON.stringify(dataset) + ' ' + lang);
    if (day) assert.equal(h.day(moment, later, clock), day, 'the day is the person\'s calendar day');
    assert.match(h.full(moment, clock), /2026/);
    // the open alerts block above the history tells the same time
    assert.match(block(page(dataset, lang)).opened({ opened_at: '2026-11-10 22:41:00' }), new RegExp(', ' + time.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$'), 'the block agrees with the history');
  }
  assert.match(history(page({ timeZone: 'America/Los_Angeles', timeFormat: 'locale' }, 'en-US')).full(moment, { zone: 'America/Los_Angeles', lang: 'en-US', h24: false }), /P[SD]T$/, 'the hover names the zone');
  // midnight and noon read as a person writes them
  const la = history(page({ timeZone: 'America/Los_Angeles', timeFormat: '12h' }, 'en-US')), laClock = la.prefs();
  assert.equal(la.clock(la.parts(new Date('2026-11-11T08:00:00Z'), laClock), laClock), '12:00 am');
  assert.equal(la.clock(la.parts(new Date('2026-11-11T20:05:00Z'), laClock), laClock), '12:05 pm');
  assert.equal(la.clock(la.parts(new Date('2026-11-11T08:00:00Z'), { zone: 'America/Los_Angeles', h24: true }), { h24: true }), '00:00');
  // a zone the browser does not know, a value that is not a zone name, "system" or nothing: the browser's own zone
  for (const bad of ['Not/A_Zone', '<script>alert(1)</script>', 'system', '', 'x'.repeat(80)]) {
    for (const make of [history, block]) {
      const clock = make(page({ timeZone: bad, timeFormat: '12h' }, 'en-US')).prefs();
      assert.equal(clock.zone, undefined, 'unusable zone: ' + bad.slice(0, 20));
    }
    assert.match(history(page({ timeZone: bad }, 'en-US')).clock(history(page({ timeZone: bad }, 'en-US')).parts(moment, { zone: undefined }), { h24: false }), /^\d{1,2}:\d\d (am|pm)$/, 'a time is still shown');
  }
  // a language tag the browser does not know does not stop the page either
  assert.equal(history(page({ timeZone: 'UTC' }, 'not a language')).prefs().lang, undefined);
  // "Last seen" under the name uses the same clock
  assert.ok(workspace.includes('var clock = tlClockPrefs(), then = tlParts(at, clock), today = tlParts(new Date(), clock);') && workspace.includes('node.title = tlFull(at, tlClockPrefs());'));
  // the same words for the rows app.js adds to Recent commands
  assert.ok(workspace.includes('window.mpComputerWhen = whenWords;') && read('portal/public/assets/js/app.js').includes("typeof window.mpComputerWhen === 'function' ? window.mpComputerWhen(at)"));
});

test('Run tab: a Run button in view, a result panel with a state, and Recent commands in plain columns', () => {
  const page = read('portal/public/agent.php');
  const app = read('portal/public/assets/js/app.js');

  // must not change: the run request, the jobs endpoint, the ids other code reads
  assert.ok(workspace.includes("body: new URLSearchParams({ csrf: CSRF, action: 'run', action_id: a.id, agent_id: AGENT,") && workspace.includes("confirm: a.requires_confirm ? '1' : '0', params: JSON.stringify(params) })"), 'tools_action.php gets the same fields');
  assert.ok(workspace.includes("fetch('agent_jobs.php?id=' + AGENT + '&job=' + jobId,") && app.includes("fetch('agent_jobs.php?id=' + jobsAgentId,"));
  for (const id of ['id="qa-output-card"', 'id="qa-out-title"', 'id="qa-output"', 'id="qa-panel-hide"']) assert.ok(workspace.includes(id), id);
  assert.ok(page.includes('<div id="qa-actions" class="qa-actions">') && page.includes('<table class="grid jobs-table" data-agent="<?= $id ?>">'));

  // tools: a row each, the button always there; "Run…" when it asks first
  const row = workspace.slice(workspace.indexOf('  function actionRow(a) {'), workspace.indexOf('  /* A tool with parameters or a required confirmation'));
  assert.ok(row.includes("el('div', 'qa-item tool-row')") && !/details|summary|el\('input'\)|el\('select'\)/.test(row), 'a row, with no disclosure and no field');
  assert.ok(row.includes("el('button', 'btn-sm btn-ghost tool-run', asksFirst(a) ? 'Run…' : 'Run')") && row.includes("btn.addEventListener('click', function () { runAction(a, btn); });"));
  assert.ok(workspace.includes("var TIER_WORDS = { read: 'Checks only', standard: 'Changes this computer', elevated: 'Admin only', destructive: 'May interrupt work' };"));
  assert.ok(!workspace.includes('Run reviewed action') && !workspace.includes('Run check') && !workspace.includes('Administrator action'));
  assert.ok(workspace.includes("ok: 'Run on this computer', danger: a.tier === 'destructive', opener: btn, fields: fields })"));
  // the list's other states
  assert.ok(workspace.includes("'Tools could not be loaded. '") && workspace.includes("el('button', 'btn-sm btn-ghost', 'Try again')") && !workspace.includes('Refresh this page to try again'));
  assert.ok(workspace.includes("'Tools are turned off for your team. An administrator can turn them on.'") && workspace.includes('<p class="muted small">Tools are turned off for your team. An administrator can turn them on.</p>'));
  assert.ok(workspace.includes('<p class="cp-run-note" role="note">This computer is offline. Anything you run will wait until it checks in.</p>') && page.includes("'windowsSurface' => $isWindows, 'online' => $online,"));

  // the result panel: run the page's own words for a state and a duration
  const from = workspace.indexOf('  var RESULT = {'), to = workspace.indexOf('  // Fills the panel:');
  assert.ok(from > 0 && to > from);
  const words = new Function(workspace.slice(from, to) + '\nreturn { RESULT: RESULT, took: tookWords, time: jobTime };')();
  assert.deepEqual(Object.keys(words.RESULT).sort(), ['done', 'error', 'expired', 'late', 'loading', 'queued', 'running', 'sending']);
  assert.deepEqual([words.RESULT.sending[0], words.RESULT.queued[0], words.RESULT.running[0], words.RESULT.done[0], words.RESULT.error[0], words.RESULT.late[0]], ['Sending', 'Waiting', 'Running', 'Finished', 'Failed', 'Still running']);
  assert.deepEqual([0, 1, 38, 59, 60, 89, 125, 3599, 3600, 7300].map(words.took), ['0 seconds', '1 second', '38 seconds', '59 seconds', '1 minute', '1 minute', '2 minutes', '1 hour', '1 hour', '2 hours']);
  assert.equal(words.time('2026-11-11 10:00:00').toISOString(), '2026-11-11T10:00:00.000Z'); assert.equal(words.time(''), null); assert.equal(words.time('nonsense'), null);
  assert.ok(workspace.includes("outTag.textContent = failedWith ? 'Failed (exit code ' + Number(job.exit_code) + ')' : look[0];") && workspace.includes("outWhen.textContent = !started ? '' : whenWords(started) + (ended ? ', took ' + tookWords((ended - started) / 1000) : '');"));
  assert.ok(workspace.includes('outPre.textContent = text;') && workspace.includes('outTitle.textContent = title || '), 'the panel is filled with text');
  assert.ok(workspace.includes('This is taking longer than usual. The result will appear under <a href="agent.php?id=<?= $id ?>&amp;tab=timeline" data-ep-tab="timeline">Activity</a>.') && workspace.includes("if (attempts >= POLL_MAX) { showResult(name, 'late', j.output || 'No result yet.', j); activeJob = null; return; }"));
  // it never scrolls from a poll, only from a press
  const show = workspace.slice(workspace.indexOf('  function showResult('), workspace.indexOf('  // Scrolling the page belongs ONLY'));
  assert.ok(!/scrollIntoView|revealOutput/.test(show), 'filling the panel does not move the page');
  assert.ok(workspace.includes("if (j.running) watch(j.id, jobTitle(j), false, 'loading');"), 'a job found running on arrival is shown without moving the page');
  // beside the tools on a wide screen while the Run tab is open
  assert.ok(workspace.includes("function dock() { if (runLayout) runLayout.classList.toggle('is-docked', shownTab === 'actions' && !!outCard && !outCard.hidden); }") && workspace.includes('shownTab = tab; dock();'));
  assert.match(computerCss, /@media\(min-width:1100px\)\{\s*\.run-layout\.is-docked\{display:grid;grid-template-columns:minmax\(0,3fr\) minmax\(320px,2fr\);/);
  assert.match(computerCss, /\.run-layout>\.qa-panel:not\(\[hidden\]\)\{position:sticky;bottom:12px;/, 'in view at the foot of the window otherwise');

  // Recent commands: the server's rows and the rows app.js adds use the same columns and the same words
  assert.ok(page.includes('<thead><tr><th>What ran</th><th>Status</th><th>Result</th><th>When</th><th aria-label="Open the result"></th></tr></thead>'));
  assert.ok(page.includes('<td><button type="button" class="btn-sm btn-ghost" data-job-result="<?= (int)$j[\'id\'] ?>">View result</button></td>'));
  const recent = page.slice(page.indexOf('$render_recent = function'), page.indexOf('$render_software_inventory = function'));
  assert.ok(!/<details|<pre|\$j\['output'\]|<th>#<\/th>/.test(recent), 'the table holds no output and no id column');
  const statusPhp = /\$statusWords = \[([^\]]+)\];/.exec(recent)[1], statusJs = /var STATUS_LABELS = \{([^}]+)\};/.exec(app)[1];
  const pairsOf = (text, re) => Object.fromEntries([...text.matchAll(re)].map((m) => [m[1], m[2]]));
  assert.deepEqual(pairsOf(statusPhp, /'([a-z]+)' => '([^']+)'/g), pairsOf(statusJs, /([a-z]+): '([^']+)'/g), 'one set of status words');
  assert.deepEqual(pairsOf(statusPhp, /'([a-z]+)' => '([^']+)'/g), { queued: 'Waiting', running: 'Running', done: 'Finished', error: 'Failed', expired: 'Did not finish in time' });
  // the result words: run app.js's function, and check the page's has the same sentences
  const rw = new Function(app.slice(app.indexOf('    var resultWords = function (j) {'), app.indexOf('    // What ran: the tool')) + '\nreturn resultWords;')();
  const cases = [[{ status: 'queued', exit_code: null }, 'Not finished yet'], [{ status: 'running', exit_code: null }, 'Not finished yet'], [{ status: 'expired', exit_code: null }, 'No result came back'],
    [{ status: 'error', exit_code: null }, 'Failed'], [{ status: 'done', exit_code: null }, 'No error'], [{ status: 'done', exit_code: 0 }, 'No error'], [{ status: 'error', exit_code: 1 }, 'Failed (exit code 1)'], [{ status: 'done', exit_code: '3' }, 'Failed (exit code 3)']];
  for (const [job, text] of cases) assert.equal(rw(job), text, JSON.stringify(job));
  for (const sentence of ['Not finished yet', 'No result came back', "'Failed' : 'No error'", "'No error' : 'Failed (exit code '"]) assert.ok(recent.includes(sentence), 'the page says: ' + sentence);
  assert.ok(app.includes("view.setAttribute('data-job-result', String(j.id)); view.textContent = 'View result';") && app.includes("if (j.action_name) setText(tr.children[0], jobName(j));") && app.includes('setText(tr.children[2], resultWords(j));'));
  assert.ok(!/buildOutputCell|buildExitCell/.test(app), 'no output is kept in the table to churn');
  // "View result" opens the panel, in the tabbed page and in the classic layout
  assert.ok(workspace.includes("watch(Number(button.getAttribute('data-job-result')), row && row.cells[0] ? row.cells[0].textContent.trim() : '', true, 'loading');"));
  assert.ok(page.includes("const button = ev.target instanceof Element ? ev.target.closest('[data-job-result]') : null;") && page.includes('$render_outputcard = function (): void {') && page.includes('$render_qascript = function () use ($id, $csrf): void {'), 'the classic layout has the result card and its script for everyone');

  // the command form
  assert.ok(page.includes('<button class="btn-primary">Run command</button>') && !page.includes('Queue command') && !page.includes('Runs as SYSTEM'));
  assert.ok(page.includes("Runs with full system rights the next time this computer checks in, usually within <?= $checkInMinutes === 1 ? 'a minute' : $checkInMinutes . ' minutes' ?>."));
  // app.js changed, so the shared asset version moved with it. Its value is not pinned here: other changes move it too.
  assert.match(read('portal/lib/asset_version.php'), /define\('MP_ASSET_VER', '[0-9]{8}-[a-z0-9-]+'\);/);
});

test('Connect: the button first, which computer it is, and the viewer help behind one line', () => {
  const remote = read('portal/public/remote.php');
  const handoff = remote.slice(remote.indexOf('function mp_remote_page_render_handoff('), remote.indexOf("if ($method === 'POST') {"));
  const attended = remote.slice(remote.indexOf('function mp_remote_page_render_attended_handoff('), remote.indexOf('function mp_remote_page_redirect('));

  // must not change: who may get the credential, the locked snapshot and its audit, the private response
  assert.ok(handoff.includes("? (!empty($decision['test_launch_allowed']) && !empty($decision['credential_allowed']))") && handoff.includes(": (!empty($decision['launch_allowed']) && !empty($decision['credential_allowed']));"));
  assert.ok(handoff.includes("http_response_code(409);") && handoff.includes("exit('Remote access is no longer ready.');"));
  assert.match(handoff, /layout_header\(\s*\(\$verificationTest \? 'Test remote access' : 'Connect'\)[\s\S]{0,200}\$user,\s*true,\s*true\s*\);/, 'the sensitive-response flags are still set');
  assert.match(attended, /layout_header\(\s*'Connect \(attended\)[\s\S]{0,200}\$user,\s*true,\s*true\s*\);/);
  assert.ok(remote.includes("audit((int)$user['id'], $id, 'remote_open',") && remote.includes('mp_remote_page_render_handoff($user, $lockedAgent, $lockedDecision, false, true);'));
  for (const action of ['attended_launch', 'reset_managed_credential', 'record_credential', 'test_launch', 'launch', 'record_verification']) {
    assert.ok(remote.includes('name="action" value="' + action + '"'), 'the ' + action + ' form is still on the page');
  }
  for (const hook of ['data-copy="rd-id"', 'data-reveal="rd-pass"', 'data-copy="rd-pass-copy"', 'data-secret="<?= e($password) ?>"', '<label>Password (unattended)</label>']) assert.ok(handoff.includes(hook), hook);
  // the lookup is the same tenant-scoped, non-archived row; it also brings the client's name from the join already made
  assert.ok(remote.includes("'SELECT a.*, c.name AS client_name FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?") && remote.includes("WHERE a.id = ? AND a.is_archived = 0 AND a.tenant_id = ?' . ($forUpdate ? ' FOR UPDATE' : '')"));
  assert.equal((remote.match(/FROM agents a JOIN clients c/g) || []).length, 1, 'one lookup, not a second query for the name');

  // the button comes first; one filled button; the ID is called what the rest of the product calls it
  for (const part of [handoff, attended]) {
    assert.ok(part.indexOf('<p class="rc-open"><a class="btn-primary btn-lg" href="<?= e($launchUri) ?>">Open RustDesk</a></p>') > 0);
    assert.ok(part.indexOf('class="rc-open"') < part.indexOf('<div class="creds">'), 'Open RustDesk is above the ID and the password');
    assert.ok(part.includes('<label>Remote ID</label>') && !part.includes('RustDesk ID'));
    assert.ok(part.includes('<p class="page-sub rc-who"><?= e(mp_remote_page_who($agent)) ?></p>'), 'which computer this is');
    assert.ok(part.includes("mp_remote_page_render_viewer_guidance('First time connecting from this PC? Set up the viewer');"));
    assert.ok(!/style="/.test(part), 'no style written on an element');
  }
  assert.ok(handoff.includes("'Connect to ' . e(mp_remote_page_name($agent))") && !remote.includes('Connect to this computer'));
  assert.ok(handoff.includes('<a class="btn-ghost" href="agent.php?id=<?= $agentId ?>">&larr; <?= e(mp_remote_page_name($agent)) ?></a>'), 'a Windows computer goes back to its own page');
  assert.ok(attended.includes('click <b>Accept</b>') && !attended.includes('Password (unattended)') && !attended.includes('data-secret'), 'the attended handoff still carries no password');

  // the line that says which computer it is: run the page's own function
  const who = remote.slice(remote.indexOf('function mp_remote_page_who('), remote.indexOf('/**\n * How to set up the RustDesk viewer'));
  assert.ok(who.includes("$parts[] = $person !== '' ? 'Signed in: ' . $person : 'Nobody is signed in';") && who.includes("$parts[] = agent_is_online($agent) ? 'Online' : 'Offline';") && who.includes("return implode('. ', $parts) . '.';"));
  assert.ok(!/\becho\b|<\?=|\be\(/.test(who), 'it returns plain text; the page escapes it');

  // the viewer guidance: every word of it still on the page, inside one disclosure
  const guidance = remote.slice(remote.indexOf('function mp_remote_page_render_viewer_guidance('), remote.indexOf('/** Render the only response that may contain'));
  assert.ok(guidance.includes('<details class="mp-adv rc-viewer">') && guidance.includes('<summary><?= e($summary) ?></summary>'));
  for (const kept of ['Use the protected 8 West RustDesk viewer configuration', 'public network by default', 'incorrectly report', 'a healthy computer as “Offline.”', 'Settings → Network', 'Import the protected 8 West viewer profile (ID server, relay server, and public key) from approved operator storage', 'Milepost intentionally does not display or embed the protected server profile here.']) {
    assert.ok(guidance.includes(kept), 'the guidance still says: ' + kept);
  }
  assert.equal((remote.match(/mp_remote_page_render_viewer_guidance\('/g) || []).length, 3, 'on both handoffs and on the page that is not ready');

  // not ready: plain words, and still nothing that could open a session
  const blocked = remote.slice(remote.indexOf("layout_header('Remote access not ready', $user);"), remote.indexOf('// Defensive fail-closed guard'));
  assert.ok(blocked.includes('<h2>Remote access is not ready</h2>') && blocked.includes(`<div class="mp-panel-title">This computer can't be connected to yet</div>`));
  assert.ok(blocked.includes('Each item below has to pass first. Until then Milepost keeps the remote ID, the password and the launch link off this page.'));
  assert.ok(blocked.includes('<li><?= e(mp_remote_reason_text((string)$reasonCode)) ?></li>'));
  assert.ok(!/rustdesk_id|rustdesk_pass|launchUri|rustdesk:\/\//.test(blocked), 'the blocked page reads no ID, password or launch link');
  assert.ok(blocked.includes('Back to <?= e(mp_remote_page_name($agent)) ?></a>') && !remote.includes('Back to computer details'));
});

test('One freshness line in place of a hedge on every card; never a healthy verdict from missing data', () => {
  const home = read('portal/public/index.php');
  const queue = read('portal/public/work_queue.php');
  const alertsPage = read('portal/public/alerts.php');
  const board = read('portal/public/noc.php');
  const helper = read('portal/lib/freshness.php');
  const remote = read('portal/public/remote.php');

  // the helper tells the time by Audit trail's rules and reads nothing else
  assert.ok(helper.includes("$clock24 = $format === '24h' || ($format === 'locale' && ($preferences['locale'] ?? '') === 'en-GB');"));
  assert.ok(helper.includes('Based on reports received by <time datetime="<?= e(gmdate(') && helper.includes('string $title = "Some reports didn\'t load", string $sub = \'What you see may be incomplete.\'') && helper.includes('<div class="mp-panel-title"><?= e($title) ?></div>'));
  assert.ok(!/\bdb\(|tenant_|\$_GET|\$_POST/.test(helper));
  assert.ok(read('.github/workflows/ci.yml').includes('php portal/tests/freshness_test.php'), 'its test runs in CI');
  for (const [name, text] of [['Home', home], ['Needs attention', queue], ['Health board', board]]) {
    assert.ok(text.includes("require_once __DIR__ . '/../lib/freshness.php';"), name + ' loads the helper');
  }
  for (const [name, text] of [['Home', home], ['Needs attention', queue], ['Alerts', alertsPage], ['Health board', board]]) {
    assert.ok(!/available reports|Counts can read low|A report can be temporarily unavailable/.test(text), name + ' has no hedge left over');
    assert.ok(!/everything looks good|all clear|all healthy/i.test(text), name + ' gives no healthy verdict');
  }

  // Home knows which reports loaded: the plain quiet state only when all did
  assert.ok(home.includes("<h3><?= $home['can_show_empty'] ? 'Nothing needs you right now.' : 'No work in the reports that loaded.' ?></h3>"));
  assert.ok(home.includes("<?php if (!$home['can_show_empty']): ?>") && home.includes('<strong>Some reports didn\'t load</strong><p>What you see may be incomplete. <a href="index.php">Try again</a></p>'));
  assert.ok(home.includes('<div class="home-report-note">Based on reports received by <time datetime=') && home.includes('<?= e(mp_fresh_clock($homeReadAt)) ?></time>. <a href="index.php" aria-label="Refresh Home reports">Refresh</a>'));
  assert.ok(!/ · New alert checking| · Update reporting| · No update reports/.test(home), 'the notes after it are sentences, not a chain of dots');

  // Needs attention cannot know that a report did not load (its readers return an empty list), so its quiet
  // state keeps one honest sentence; the page still makes no network request
  assert.ok(queue.includes('<span class="attention-updated" data-fresh-line>Based on reports received by <time datetime=') && queue.includes('<?= e(mp_fresh_clock($queueReadAt)) ?></time>.</span>'), 'the stamp beside Refresh is the one line, on the person\'s clock');
  assert.ok(!queue.includes('>Updated <span data-utc=') && !queue.includes('mp_fresh_line('), 'and there is no second one');
  assert.ok(queue.includes("'If you are expecting an issue, check the computer or the Alerts page: a report may not have arrived yet.'"));
  assert.ok(!queue.includes('fetch('), 'Needs attention still makes no request');

  // Alerts knows when its read failed, and says the time on the person's clock
  assert.ok(alertsPage.includes("<strong>Some reports didn't load.</strong> What you see may be incomplete: any rows below are from the last successful check."));
  assert.ok(alertsPage.includes("'Based on reports received by ' + personClock(new Date()) + '. The list refreshes while you are not using a control.'") && !alertsPage.includes('toLocaleTimeString'));
  assert.ok(alertsPage.includes("? 'No open alerts.'") && alertsPage.includes("$('alert-freshness').textContent = 'The current alert list is unavailable.';"), 'a first read that fails does not say there are none');
  const clock = new Function('document', alertsPage.slice(alertsPage.indexOf('  function personClock(at) {'), alertsPage.indexOf('  function emptyBox(icon, text) {')) + '\nreturn personClock;');
  const at = new Date('2026-11-10T22:41:00Z');
  const doc = (dataset, lang) => ({ documentElement: { dataset, lang } });
  assert.equal(clock(doc({ timeZone: 'America/Los_Angeles', timeFormat: 'locale' }, 'en-US'))(at), '2:41 pm');
  assert.equal(clock(doc({ timeZone: 'America/Los_Angeles', timeFormat: '24h' }, 'en-US'))(at), '14:41');
  assert.equal(clock(doc({ timeZone: 'Europe/London', timeFormat: 'locale' }, 'en-GB'))(at), '22:41');
  assert.match(clock(doc({ timeZone: 'Not/A_Zone' }, 'en-US'))(at), /^\d{1,2}:\d\d (am|pm)$/, 'an unusable zone still gives a time');

  // Health board: its readers cannot tell an empty list from a report that did not load. It says so once.
  assert.ok(board.includes("<?php mp_fresh_line('', 'An empty section can also mean a report did not load: this board cannot tell the two apart.'); ?>"));
  const beforeDetails = board.slice(0, board.indexOf('<summary>Agent details</summary>'));
  assert.equal((beforeDetails.match(/cannot tell/g) || []).length, 1, 'once on the board itself');
  assert.match(board, /cannot tell/i);
  assert.ok(board.includes('<p class="muted small">No open alerts. Full history is on <a href="alerts.php">Alerts</a>.</p>') && board.includes('Capability storage is not ready yet'));
  assert.ok(board.includes('No recent samples. Computers may be offline, or performance readings may be turned off.') && !/reader was (temporarily )?unavailable/.test(beforeDetails), 'no "the reader was unavailable" left on the board itself');

  // Connect, not ready: the last set-up step is true on that page
  assert.ok(remote.includes('function mp_remote_page_render_viewer_guidance(string $summary, bool $canOpenHere = true): void'));
  assert.ok(remote.includes('<?php if ($canOpenHere): ?>Return here and select <b>Open RustDesk</b>.<?php else: ?>When this computer is ready, open Connect for it again and select <b>Open RustDesk</b>.<?php endif; ?>'));
  assert.ok(remote.includes("'Does the RustDesk viewer say this computer is offline? Set up the viewer', false);"));
  assert.equal((remote.match(/mp_remote_page_render_viewer_guidance\('First time connecting from this PC\? Set up the viewer'\);/g) || []).length, 2, 'the two pages that have the button keep the first wording');
});

test('Freshness follow-ups: a callout style that exists, a failed read of computers said, one clock on Alerts', () => {
  const fresh = read('portal/lib/freshness.php');
  const board = read('portal/public/noc.php');
  const connect = read('portal/public/remote.php');
  const css = read('portal/public/assets/css/app.css');
  // the caution panel style is .mp-panel.is-warn; "is-warning" was never one
  assert.ok(css.includes('.mp-panel.is-warn{') && !css.includes('.mp-panel.is-warning'));
  for (const [name, source] of [['freshness.php', fresh], ['noc.php', board], ['remote.php', connect]]) {
    assert.ok(!/mp-panel[^"']*is-warning|'is-warning'/.test(source), name + ' uses no panel style that does not exist');
  }
  assert.ok(fresh.includes('<div class="mp-panel is-warn mp-fresh-problem" role="status">'));
  assert.ok(connect.includes('<div class="mp-panel is-warn" role="status">') && connect.includes("=== 'blocked' ? 'is-warn' : 'is-info' ?>"));
  // Health board: a failed read of the computers is said. It is never "none added yet".
  assert.ok(board.includes('catch (Throwable $e) { $agents = []; $agentsFailed = true; }'));
  assert.match(board, /<\?php if \(\$agentsFailed\): \?>[\s\S]{0,400}mp_fresh_problem\('noc\.php', "Couldn't read computers", "The list of computers didn't load, so this board can't show them or count them\."\); \?>\n<\?php elseif \(\$snap\['empty'\]\): \?>/);
  assert.equal((board.match(/Computers appear here once they are added/g) || []).length, 1);
  // Alerts: the browser's last-resort zone stays UTC; server display times use the suite default.
  assert.ok(alerts.includes("let zone = 'UTC';") && alerts.includes("zone = named; } catch (e) { zone = 'UTC'; }"));
  assert.ok(!alerts.includes("named !== 'system'") && !alerts.includes('zone = undefined'));
  assert.ok(fresh.includes('new DateTimeZone(mp_display_time_zone($preferences))'));
});

test('Small fixes: "Not reported" on usage tiles, a head level with the title, tabs and bars', () => {
  const agentPage = read('portal/public/agent.php');
  assert.ok(read('portal/lib/computer_head.php').includes("if ($s === null) return 'Not reported';") && agentPage.includes("if ($v === null) return 'Not reported';"), 'the first paint says "Not reported"');
  const app = read('portal/public/assets/js/app.js');
  assert.ok(app.includes("span.textContent = has ? fmtPct(v) : 'Not reported';") && app.includes("d.logged_user ? d.logged_user : 'Not reported';"), 'and so does the live update');
  assert.match(computerCss, /\.ep-heading\{align-items:flex-start\}/, 'the head buttons sit level with the name');
  assert.match(computerCss, /@media\(max-width:780px\)\{[\s\S]*\.seg\.mp-tabs\.cp-tabs\{flex-wrap:wrap;width:auto;overflow:visible;/, 'the Mac and Linux tabs wrap on a phone');
  // the Mac and Linux page: the same five tabs as Windows, in the suite's row of tabs (P16 slice 3)
  const nativeTabs = read('portal/lib/native_workspace.php');
  assert.ok(nativeTabs.includes("$tabs = ['overview' => 'Overview', 'software' => 'Updates and software', 'run' => 'Run', 'activity' => 'Activity', 'details' => 'Details'];"));
  assert.ok(nativeTabs.includes("<?= mp_tabs('Computer sections', array_map(static fn(string $key): array => [$tabs[$key], $url . '&tab=' . $key, null, $key], array_keys($tabs)), $tab, 'cp-tabs') ?>") && !nativeTabs.includes('class="ep-tabs"'));
  assert.ok(nativeTabs.includes("$tab = ['services' => 'run', 'performance' => 'details'][(string)($tab ?? '')] ?? (string)($tab ?? '');"), 'the old keys open their tab');
  const nativeLib = read('portal/lib/native_page.php');
  assert.ok(nativeLib.includes("$part = ['services' => ['run', 'services'], 'performance' => ['details', 'performance']][$tab] ?? null;"), 'and an old link lands on its section');
  assert.ok(agentPage.includes("'actions' => 'run', 'console' => 'run', 'scripts' => 'run', 'run' => 'run',") && agentPage.includes("'services' => 'run#services', 'software' => 'software', 'performance' => 'details#performance', 'details' => 'details'"), 'the Windows keys open the matching section on a Mac or Linux computer');
  // both redirects are built from the integer id and a fixed map: no request input reaches Location
  // P16 slice 5: a GET of native_device.php goes to agent.php, built by mp_native_page_moved from the checked
  // computer's id, a known section, a positive job number and a fixed part (native_page_test.php runs it).
  assert.ok(read('portal/public/native_device.php').includes("header('Location: ' . mp_native_page_moved($id, $_GET));") && read('portal/public/native_device.php').includes("$id = (int)$agent['id'];"));
  assert.ok(nativeLib.includes("$url = 'agent.php?id=' . $id;") && nativeLib.includes("if (in_array($tab, MP_NATIVE_PAGE_TABS, true)) $url .= '&tab=' . $tab;") && nativeLib.includes("return $url . ($part !== null ? '#' . $part[1] : '');"));
  assert.ok(agentPage.includes("if (str_contains($nativeTab, '#')) { header('Location: agent.php?id=' . $id . '&tab=' . $nativeTab); exit; }") && /\]\[is_string\(\$_GET\['tab'\] \?\? null\) \? \$_GET\['tab'\] : ''\] \?\? 'overview';/.test(agentPage));
  // Run keeps exactly today's gates: the checks and the service list by their decision (role-aware), the service
  // action and the script for administrators alone, each in the drawer with its typed confirmation
  const runTab = nativeTabs.slice(nativeTabs.indexOf("<?php elseif ($tab === 'run'): ?>"), nativeTabs.indexOf("<?php elseif ($tab === 'activity'): ?>"));
  assert.ok(runTab.includes("$checkButton('diagnostics', 'Run');") && runTab.includes("$checkButton('services', 'Refresh service list');"));
  assert.ok(runTab.includes("$askButton('processes', 'Running processes');") && runTab.includes("$askButton('logs', 'Recent logs');"), 'the read-only checks open their drawers');
  // a check that asks first says why when this computer cannot run it, as $checkButton does
  assert.ok(nativeTabs.includes('data-ep-open="<?= e($op) ?>" aria-label="Run… <?= e($name) ?>"<?= $decision[\'ok\'] ? \'\' : \' disabled\' ?>>Run…</button><?php if (!$decision[\'ok\']): ?><p class="ep-muted ep-unavailable"><?= e($decision[\'reason\']) ?></p><?php endif; ?>'));
  // the section is named as its tab is
  assert.ok(!nativeTabs.includes('Software &amp; updates') && nativeTabs.includes('<h2>Updates and software</h2>') && nativeTabs.includes('Choose an available update from Updates and software.'));
  assert.ok(/<\?php if \(\$isAdmin\): \?><p><button type="button" class="ep-button" data-ep-open="service_control">/.test(runTab), 'a service action: administrators');
  assert.ok(/<\?php if \(\$isAdmin\): \?>\s*<section class="ep-section" id="run-script">/.test(runTab), 'a script: administrators');
  assert.equal((runTab.match(/data-ep-open="(command|service_control)"/g) || []).length, 2, 'nothing else opens a change');
  assert.ok(nativeTabs.includes("$decisions[$op] = mp_native_operation_decision($agent, $op, (string)$user['role'], $config);") && nativeTabs.includes('<?php if ($approval): ?><div class="ep-approval">'), 'the decisions and the typed confirmation are as they were');
  assert.match(computerCss, /html\[data-theme="dark"\] \.ep-windows \.mp-bar,[^{]*\{background:var\(--mp-control-border\)\}/, 'the empty part of a bar is visible in the dark theme');
});

test('Wording leftovers: update cards named for what they hold, no config.php for non-admins, one alert vocabulary on the Health board', () => {
  const page = read('portal/public/agent.php');
  // the computer page: card names, and the server switch's file name only behind Administrator details
  assert.ok(page.includes('<h3>Windows updates<?php if ($patch):') && page.includes('<h3>App updates<?php if ($wg):'));
  assert.ok(!page.includes('<h3>Patch status') && !page.includes('<h3>Third-party apps'));
  assert.ok(page.includes('<strong>Update management is turned off.</strong> Nothing is scanned or installed on this computer.'), 'the Updates page sentence');
  assert.ok(page.includes('<strong>App updates are turned off.</strong> Nothing is scanned or installed on this computer.'));
  for (const key of ['patch.enabled', 'winget.enabled']) {
    assert.ok(page.includes("<?php if (($user['role'] ?? '') === 'admin'): ?><details class=\"mp-adv\"><summary>Administrator details</summary><p>Turn on <code>" + key + '</code> in <code>config.php</code>'), key + ' is named to admins only');
  }
  assert.ok(!page.includes('Administrator: enable <code>'), 'no config.php line for everyone');
  assert.ok(!workspace.includes('Choose a section above'), 'the footer no longer explains the tabs');
  // the Health board's open alerts use the Alerts page's words
  assert.ok(noc.includes('<thead><tr><th>Priority</th><th>Computer or network equipment</th><th>What needs a look</th><th>Opened</th><th>Assigned</th>'));
  assert.ok(noc.includes("$sevWords = ['critical' => 'Urgent', 'warning' => 'Can wait', 'info' => 'For information'];") && !noc.includes("e(ucfirst($al['severity']))"));
  assert.ok(noc.includes('>Pause for 1 hour</button>') && noc.includes('>Resume notifications</button>') && !noc.includes('>Mute 1h<'));
  assert.ok(noc.includes('data-mute="60"') && noc.includes('data-mute="0"'), 'the same mute requests');
  assert.ok(noc.includes('Capability storage is not ready yet — this card') && !noc.includes('R3 migration'));
});

test("Audit D8 words on the technician pages: no Remote In, Native management, dashboard, issue or incident", () => {
  const page = read('portal/public/agent.php');
  const nativePage = read('portal/lib/native_workspace.php');
  const remote = read('portal/public/remote.php');
  const reasons = read('portal/lib/remote_readiness.php');
  const queueLib = read('portal/lib/work_queue.php');
  // "Remote In" goes: Connect is the button, remote access the noun (the feed's fixed sentence is reworded on the page)
  const code = (text) => text.split(/\r?\n/).filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line)).join('\n');   // comments may keep old names
  for (const [name, text] of [['agent.php', page], ['remote.php', remote], ['remote reasons', reasons]]) {
    assert.ok(!/Remote In\b/.test(code(text)), name + ' says Connect or remote access');
  }
  assert.ok(activity.includes("'Remote In remains withheld.': 'Remote access stays off.'"));
  const headLib = read('portal/lib/computer_head.php');
  assert.ok(!page.includes('>Native management<') && !headLib.includes('>Native management<'));
  // P16 slice 5: staff open a Mac or Linux computer at agent.php itself, so the Windows-layout page shows a Mac or a
  // Linux computer only to a viewer; it offers no way to manage one there, where the next page would refuse them.
  for (const [name, text] of [['the head', headLib], ['the summary', read('portal/lib/native_view.php')]]) {
    assert.ok(!text.includes('native_device.php?id=') && !/>[^<]*Manage this (Mac|Linux)/.test(text) && !/>Open [^<]* management</.test(text), name + ' has no link to manage it');
  }
  // a computer is removed from Milepost, not from a dashboard; the Mac and Linux page says computer, not device
  for (const [name, text] of [['agent.php', page], ['native page', nativePage]]) {
    assert.ok(!/dashboard/i.test(text.replace(/client_dashboard|dashboard\.php/g, '')), name + ' has no dashboard');
  }
  assert.ok(page.includes('<button class="btn-sm btn-danger">Remove from Milepost</button>') && nativePage.includes('<summary>Remove from Milepost</summary>'));
  assert.ok(!/Rename device|Device sections|'Device response'|by the device|on the device|the device's/.test(nativePage));
  // an alert is reviewed, not an issue; network equipment raises alerts, not incidents
  assert.ok(queueLib.includes("'review_label' => ['alert' => 'Review alert',") && !queueLib.includes('Review issue'));
  assert.ok(!read('portal/lib/operator_language.php').includes('Review issue'));
  assert.ok(!alerts.includes('network-device incidents') && !alerts.includes('Network incidents resolve') && !alerts.includes("'workspace setting'"));
  assert.ok(!noc.includes('No fleet performance history'), 'the empty chart says computers');
  assert.ok(!read('portal/public/work_queue.php').includes('workspace AI connection'));
});
