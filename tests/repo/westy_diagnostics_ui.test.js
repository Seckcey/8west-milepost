'use strict';

/**
 * PHASE 6.3 — WESTY REMOTE DIAGNOSTICS UI GUARD (test-only).
 *
 * Pins the slice-D session UI contract from docs/PHASE_6_3_WESTY_DIAGNOSTICS.md §3/§4 without a
 * server, provider, database, or browser:
 *
 *   1. the session page is session-authed, internal-roles-only, CSRF-checked on POST, and reads
 *      the device list ONLY through the tenant seam, offering only PowerShell-capable (Windows)
 *      devices with offline ones disabled;
 *   2. the driver JS calls ONLY api/assistant_diag.php with the closed action vocabulary
 *      (start/poll/approve/deny/abort); approve posts the displayed script's sha256 (a mutated
 *      script must be unapprovable, spec §4 step 4) without a redundant browser confirm;
 *      script bodies render via textContent — never innerHTML; nothing persists in
 *      browser storage (a stored approval card could approve a stale script);
 *   3. legacy yolo is labeled honestly: reviewed checks may run, changing/unknown commands
 *      require exact approval, and the existing banner remains visible;
 *   4. the settings control on My Account validates the closed level vocabulary, persists ONLY
 *      through westy_permission_set() (actor == self), and adds no second audit row — the setter's
 *      own tenant-stamped row is the record;
 *   5. both surfaces fail closed: unknown/absent level displays as 'ask', and the page degrades
 *      (never fatals) if the permission slice's lib is absent.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const { screens } = require('./_helpers');

const PAGE = read('portal/public/westy_diag.php');
const JS = read('portal/public/assets/js/westy_diag.js');

test('the service-check receipt has its own finished session message and clears approvals', () => {
  assert.match(JS, /closed_no_action: 'The read-only check found that the service is available on demand\. Safeharbor closed the ticket without a repair charge\.'/);
  assert.match(JS, /w\.state === 'closed_no_action'[^)]*\)\s*\{\s*approvalSlot\.textContent = '';/);
});
const ACCOUNT = read('portal/public/account.php');
const CSS = read('portal/public/assets/css/app.css');

test('Westy hub reuses operator authority, scoped reads and existing action destinations', () => {
  const hub = read('portal/public/westy.php');
  const service = read('portal/lib/westy_hub.php');
  // Westy stays an everyday rail item for administrators and technicians only (the one list of
  // screens, portal/lib/screens.php, is what the rail draws).
  const table = screens();
  const westyRow = table.byFile['westy.php'];
  assert.deepEqual([westyRow.place, westyRow.icon, westyRow.label, westyRow.offered], ['rail', 'assistant', 'Westy', ['house', 'admin', 'tech']]);
  const rail = table.rail.map((s) => s.file);
  assert.equal(rail.indexOf('bitdefender.php'), rail.indexOf('mobile_devices.php') + 1, 'Protection sits right after Phones & tablets');
  assert.deepEqual(table.byFile['bitdefender.php'].offered, table.byFile['mobile_devices.php'].offered,
    'Protection is offered to exactly the people Phones & tablets is');
  assert.equal(table.byFile['westy_diag.php'].lit, 'westy.php');
  assert.equal(table.byFile['westy_queue.php'].lit, 'westy.php');
  assert.match(hub, /require_login\(\)/);
  assert.match(hub, /\['admin','tech'\]/);
  assert.ok(hub.indexOf('http_response_code(403)') < hub.indexOf('$pdo = db()'));
  assert.match(hub, /REQUEST_METHOD.*!== 'GET'/);
  assert.match(hub, /mp_westy_hub_device\(\$pdo,\$tenantId,\$agentId\)/);
  assert.match(hub, /\$agentId && !\$selected/);
  assert.match(service, /a\.tenant_id=\? AND a\.id=\? AND a\.is_archived=0/);
  assert.match(service, /s\.tenant_id=\?/);
  assert.match(service, /\$owner = \(\$user\['role'\] \?\? ''\) === 'admin' \? '' : ' AND s\.user_id=\?'/);
  assert.match(service, /mp_native_job_visibility_sql\(\)/);
  assert.doesNotMatch(service, /j\.(?:payload|output)|\b(?:INSERT|UPDATE|DELETE)\b/);
  assert.match(hub, /alerts_list\('active',200,true\)/);
  assert.match(hub, /Saved diagnostics/);
  assert.match(hub, /Quick chat replies remain in the existing chat window/);
  assert.doesNotMatch(hub, /<script|method="post"|assistant_apply/);
});

test('one approval card: both pages use it, and nothing about what is approved changed', () => {
  const sheet = read('portal/public/assets/css/approval.css');
  const queuePage = read('portal/public/westy_queue.php');
  const queueJs = read('portal/public/assets/js/westy_queue.js');
  const sessionPage = read('portal/public/westy_diag.php');
  const sessionJs = read('portal/public/assets/js/westy_diag.js');
  // one stylesheet, loaded by both pages with the shared asset version
  for (const page of [queuePage, sessionPage]) assert.ok(page.includes('<link rel="stylesheet" href="assets/css/approval.css?v=<?= e(MP_ASSET_VER) ?>">'));
  assert.ok(queuePage.includes('<section class="card westy-queue-approval mp-approval" id="westy-queue-approval" aria-labelledby="westy-approval-title" hidden>'));
  assert.ok(sessionJs.includes("var card = el('div', 'card danger wd-approval-card mp-approval');"));
  // the script is readable in full: it wraps, and a long one scrolls inside its own box
  assert.match(sheet, /\.mp-approval pre,\.mp-approval pre code\{white-space:pre-wrap;overflow-wrap:anywhere\}/);
  assert.match(sheet, /\.mp-approval pre\{max-height:16rem;overflow:auto;/);
  assert.match(sheet, /\.mp-approval-actions button\{min-height:36px\}/);
  assert.match(sheet, /@media \(max-width:600px\)\{[\s\S]*\.mp-approval-actions button\{min-height:44px;/);
  // one name for the approving click, on both pages, and one filled button on each card
  assert.ok(queuePage.includes('<button class="btn-primary" data-command="approve">Approve and run</button><button class="btn-ghost" data-command="deny">Decline</button>'));
  assert.ok(sessionJs.includes("var approve = el('button', 'btn-primary', pend.memory_test ? 'Approve and schedule' : 'Approve and run');") && sessionJs.includes("var deny = el('button', 'btn-ghost', 'Decline');"));
  assert.doesNotMatch(queuePage + sessionJs, /Approve this action once|CHANGES this|covers these exact bytes|'Deny'/);
  assert.ok(sessionJs.includes("'Westy wants to run a script that changes this computer'"));
  // every id and command the scripts use is still there
  for (const id of ['westy-approval-title', 'westy-approval-target', 'westy-approval-reason', 'westy-approval-impact', 'westy-approval-script', 'westy-approval-expiry']) {
    assert.ok(queuePage.includes(`id="${id}"`), id);
    assert.ok(queueJs.includes(`field('${id}')`), id);
  }
  for (const command of ['approve', 'deny', 'skip-current', 'pause', 'resume', 'stop']) assert.ok(queuePage.includes(`data-command="${command}"`), command);
  // what is sent to approve is what it always was: the approval's id and the hash of the script shown
  assert.ok(queueJs.includes('extra.approval_id = approval.id; extra.script_sha256 = approval.script_sha256;'));
  assert.ok(sessionJs.includes('session_id: sessionId, probe_id: pend.probe_id, script_sha256: pend.script_sha256'));
  assert.ok(queueJs.includes("fetch('api/assistant_queue.php', { method: 'POST', credentials: 'same-origin', body: body, signal: controller.signal })"));
  // the card is filled with text, never with markup
  assert.doesNotMatch(queueJs, /innerHTML|insertAdjacentHTML|outerHTML|document\.write/);
  assert.ok(queueJs.includes("field('westy-approval-script').textContent = a.script;"));
  // two computers of the same name are still told apart on the target line
  assert.ok(queueJs.includes("' (computer #' + item.agent_id + ')'"));
  assert.ok(queueJs.includes("field('westy-approval-target').textContent = target ? targetName(target) : 'Target unavailable';"));
  // time left is words; the server still decides when an approval has expired
  // "Expired" is said only on the server's word; this browser's clock cannot make a live approval read as expired
  assert.ok(queueJs.includes("if (approval.expired) return 'Expired. Westy will ask again.';"));
  assert.strictEqual(queueJs.split("'Expired").length - 1, 2, 'the two places that say Expired');
  assert.match(queueJs, /state\.textContent = a\.status === 'approved' \? 'Approved' : a\.expired \? 'Expired'/);
  assert.match(queueJs, /a\.status === 'approved' && q\.status === 'running' && q\.reason !== 'schedule_wait' \? .* : q\.message;/);
  assert.ok(queueJs.includes("if (!(minutes >= 1)) return 'Expires in less than a minute';"));
  // the time left is worked out on the server's clock (the Date of its last answer)
  assert.ok(queueJs.includes("- (Date.now() + serverAhead);"));
  assert.ok(queueJs.includes("var answered = Date.parse(response.headers.get('Date') || '');") && queueJs.includes('if (answered) serverAhead = answered - Date.now();'));
  // a queue that is not running says so on the card, where Approve is disabled
  assert.ok(queueJs.includes("var held = waiting && q.status !== 'running';"));
  assert.match(queueJs, /: q\.status === 'paused' \? 'Queue paused' : q\.status !== 'running' \? 'Queue ' \+ String\(q\.status\)\.replaceAll\('_', ' '\) : 'Needs your approval';/);
  assert.ok(queueJs.includes("card.querySelector('[data-command=\"approve\"]').disabled = a.expired || a.status !== 'pending' || q.status !== 'running';"));
  assert.ok(queueJs.includes("expiry.title = a.expires_at + ' UTC';"));
});

test('every stylesheet closes every block it opens', () => {
  // A merge that keeps both sides of a stylesheet conflict can drop a closing brace without any test
  // noticing: the rules after it end up inside a media query. Count them.
  const fs = require('node:fs'), path = require('node:path');
  const dir = path.join(__dirname, '..', '..', 'portal', 'public', 'assets', 'css');
  const sheets = fs.readdirSync(dir).filter((f) => f.endsWith('.css'));
  assert.ok(sheets.includes('app.css') && sheets.includes('approval.css') && sheets.length >= 10, `found ${sheets.length} stylesheets`);
  for (const file of sheets) {
    const css = fs.readFileSync(path.join(dir, file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '""');
    let depth = 0, least = 0;
    for (const ch of css) { if (ch === '{') depth++; else if (ch === '}') { depth--; if (depth < least) least = depth; } }
    assert.strictEqual(depth, 0, `${file}: ${depth > 0 ? depth + ' block(s) never closed' : -depth + ' closing brace(s) too many'}`);
    assert.strictEqual(least, 0, `${file}: a closing brace comes before its block opens`);
  }
});

test('Westy home leads with the question, says states in plain words, and only reminds the right person', () => {
  const hub = read('portal/public/westy.php');
  const service = read('portal/lib/westy_hub.php');
  // the first card is the question, and holds the same search form as before
  assert.ok(hub.indexOf('<h3 id="westy-computers-title">What should Westy look into?</h3>') < hub.indexOf('<h3 id="westy-queries-title">Saved diagnostics</h3>'));
  assert.ok(hub.indexOf('id="westy-computers"') < hub.indexOf('class="westy-jump"'), 'the jumps come after the question');
  // a computer that is online and can run checks goes straight to asking; any other opens its own page
  assert.match(hub, /<\?php if \(\$online && \$capable\): \?><a class="btn-sm westy-ask-go" href="westy_diag\.php\?agent_id=<\?= \(int\)\$device\['id'\] \?>"/);
  assert.match(hub, /<\?php else: \?><a class="btn-sm btn-ghost westy-ask-go" href="agent\.php\?id=<\?= \(int\)\$device\['id'\] \?>"/);
  assert.ok(hub.includes("$capable = mp_agent_supports_capability($device,'powershell_jobs');"));
  // every section the old page had is still on the page, under the same id
  for (const id of ['westy-computers', 'westy-queries', 'westy-alerts', 'westy-tasks']) assert.ok(hub.includes(`id="${id}"`), id);
  assert.ok(hub.includes('mp_westy_opportunities_render($recommendations,$recommendationsUnavailable);') && hub.includes('mp_feedback_render($feedbackQuery,$feedbackData,$feedbackError);'));
  assert.ok(hub.includes('href="westy.php?fb_sort=date_desc#westy-feedback"'), 'feedback still loads only when asked for');
  // a jump is offered only to a place that is on the page: the two lists exist only with saved sessions
  const jumps = hub.slice(hub.indexOf('<nav class="westy-jump"'), hub.indexOf('</nav>', hub.indexOf('<nav class="westy-jump"')));
  assert.match(jumps, /<\?php if \(\$sessions\): \?>\s+<a class="btn-sm btn-ghost" href="#westy-progress">[^\n]*\n\s+<a class="btn-sm btn-ghost" href="#westy-finished">Finished<\/a>\s+<\?php else: \?>\s+<a class="btn-sm btn-ghost" href="#westy-queries">Saved diagnostics<\/a>\s+<\?php endif; \?>/);
  const sections = hub + read('portal/lib/westy_opportunities_render.php') + read('portal/lib/westy_help_health_render.php');
  for (const id of [...jumps.matchAll(/href="#([a-z-]+)"/g)].map((m) => m[1])) assert.ok(sections.includes(`id="${id}"`), id);
  assert.ok(read('portal/lib/westy_opportunities_render.php').includes('id="westy-recommendations"'));
  // states and times are for people; the stored time stays on the element
  assert.ok(hub.includes("$state = mp_westy_hub_session_state((string)$session['status']);"));
  assert.match(service, /'aborted'\s+=> \['label' => 'Stopped'/);
  assert.match(service, /'error'\s+=> \['label' => "Couldn't finish"/);
  assert.ok(hub.includes("title=\"' . e($utc) . ' UTC\">' . e(time_ago($utc)) . '</time>'"));
  assert.doesNotMatch(hub, /\$session\['created_at'\]\) \?> UTC|\$event\['ts'\]\) \?> UTC/, 'no raw UTC stamp in a row');
  // the reminder: asked through one helper, whose rule is the queue's own
  assert.ok(hub.includes('$waiting = mp_westy_hub_waiting($pdo,$user);'));
  // and the Alert queue tab, through one more helper that is the queue's own rule
  assert.ok(hub.includes('$queueOpen = mp_westy_hub_queue_open($pdo,$user);'));
  assert.match(service, /function mp_westy_hub_queue_open\(PDO \$pdo, array \$user\): \?string\s*\{\s*return function_exists\('westy_queue_open_for'\) \? westy_queue_open_for\(\$pdo, \$user\) : null;\s*\}/);
  assert.ok(hub.includes("require_once __DIR__ . '/../lib/westy_alert_queue.php';"));
  assert.doesNotMatch(hub, /westy_queue_\w+\(/, 'the page calls no queue function itself: it links to the queue page');
  assert.ok(hub.includes('href="westy_queue.php?id=<?= e(rawurlencode($waiting[\'queue_id\'])) ?>"'));
  const helper = service.slice(service.indexOf('function mp_westy_hub_waiting('));
  assert.ok(helper.indexOf('westy_queue_assert_owner(') > 0 && helper.indexOf('westy_queue_assert_owner(') < helper.indexOf('SELECT i.alert_message,i.device_name'));
  assert.doesNotMatch(helper, /\ba\.(script|script_sha256|reason|impact)\b/, 'the proposed operation is never read for a reminder');
  assert.match(helper, /\} catch \(Throwable\) \{\s+return null;/, 'any failure is no reminder');
  // every value the page prints is escaped or a whole number (mp_tabs() escapes every label and address it is given)
  for (const echo of hub.match(/<\?=[\s\S]*?\?>/g) || []) {
    assert.match(echo, /^<\?= (e\(|\(int\)|mp_tabs\(|\$agentId|\$when\(|agent_is_online\(\$selected\) \?|\$online \?|\$selected \?|\$waiting\['(count|own|device_name)'\] |\$inProgress \?|\$alerts \?|\$moreDevices \?|count\(\$devicesShown\)|\(\$user\['role'\] \?\? ''\) === 'admin' \?)/, echo);
  }
});

test('page discipline: auth, internal roles, CSRF, tenant seam, capability-filtered picker', () => {
  assert.match(PAGE, /require_login\(\)/, 'session auth required');
  assert.match(PAGE, /in_array\(\$role, \['admin', 'tech'\], true\)/, 'internal roles only');
  assert.match(PAGE, /csrf_check\(\)/, 'POST is CSRF-checked');
  assert.match(PAGE, /tenant_prepare\(\$pdo,/, 'device list goes through the tenancy seam');
  assert.match(PAGE, /a\.tenant_id = \?[\s\S]*c\.tenant_id = \?|c\.tenant_id = \?[\s\S]*a\.tenant_id = \?/,
    'both agents and clients carry an explicit tenant predicate');
  assert.match(PAGE, /mp_agent_supports_capability\(\$a, 'powershell_jobs'\)/,
    'only PowerShell-capable (Windows) devices are offered');
  assert.match(PAGE, /SELECT a\.id, a\.hostname, a\.display_name, a\.os_name, a\.capabilities_json/,
    'the picker selects capabilities_json — mp_agent_has_capability fails closed on an absent key');
  assert.match(PAGE, /\$a\['_online'\] \? '' : ' disabled'/, 'offline devices are disabled in the picker');
  assert.match(PAGE, /agent_is_online\(/, 'online state is shown via the shared heartbeat rule');
});

test('the driver JS speaks only to the diag endpoint, with the closed action vocabulary', () => {
  const fetches = [...JS.matchAll(/fetch\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(fetches)], ['api/assistant_diag.php'],
    'the session JS calls only the diagnostics endpoint');
  const actions = [...new Set([...JS.matchAll(/post\('([a-z_]+)'/g)].map((m) => m[1]))].sort();
  assert.deepEqual(actions, ['abort', 'approve', 'deny', 'followup', 'memory_test_cancel', 'poll', 'snapshot', 'start'],
    'actions stay inside start/poll/snapshot/approve/deny/abort/followup/memory_test_cancel');
  assert.match(JS, /readOnly \? post\('snapshot', params\) : post\('poll', params\)/,
    'saved queue evidence selects the read-only snapshot action');
});

test('approval integrity: the deliberate approve click sends the exact hash without a second dialog', () => {
  assert.match(JS, /script_sha256: pend\.script_sha256/, 'approve posts the displayed script hash');
  const approvalHandler = JS.slice(JS.indexOf("approve.addEventListener('click'"), JS.indexOf("deny.addEventListener('click'"));
  assert.doesNotMatch(approvalHandler, /window\.confirm/, 'the exact Approve and run button is sufficient');
  assert.doesNotMatch(JS, /window\.confirm/, 'explicit approval and Abort clicks need no second native dialog');
  assert.match(JS, /abortBtn\.addEventListener\('click'[\s\S]*post\('abort', \{ session_id: sessionId \}\)/,
    'the deliberate Abort click still uses the session-bound cancellation endpoint');
  assert.doesNotMatch(JS, /Westy only recommends/, 'standalone native maintenance is not misrepresented as recommendation-only');
  assert.match(JS, /probe_id: pend\.probe_id/, 'the decision is bound to the exact probe row');
});

test('script bodies never become markup, and nothing persists in the browser', () => {
  const assignments = [...JS.matchAll(/\.innerHTML\s*=\s*([^;]+);/g)].map((m) => m[1].trim());
  for (const a of assignments) {
    assert.equal(a, "''", `innerHTML may only ever be cleared, never assigned payload: ${a}`);
  }
  assert.doesNotMatch(JS, /sessionStorage|localStorage/, 'no browser-side transcript or card storage');
  assert.match(JS, /history\.replaceState/, 'refresh-resume uses the URL (?session=NNN), not storage');
  assert.match(PAGE, /data-session/, 'the page exposes the resume id to the JS');
});

test('reviewed automatic mode explains exact approval for changing and unknown commands', () => {
  assert.match(PAGE, /westy-yolo-banner/, 'the pre-session yolo banner renders');
  assert.match(PAGE, /Auto \(reviewed actions only\)/, 'the stored yolo value has an accurate label');
  assert.match(PAGE, /Changing or unknown commands\s+require exact approval/, 'the approval boundary is visible before a session');
  assert.doesNotMatch(PAGE, /runs mutating fixes without asking/, 'no dangerous automatic promise survives');
  assert.match(CSS, /\.westy-yolo-banner\{[^}]*var\(--alert-bg\)/, 'the banner uses the alert treatment');
});

test('settings control: closed vocabulary, persists only via westy_permission_set, self-scoped', () => {
  assert.match(ACCOUNT, /section'\] \?\? ''\) === 'westy_permission'/, 'the form is discriminated from the password form');
  assert.match(ACCOUNT, /in_array\(\$level, \['ask', 'auto', 'yolo'\], true\)/, 'the level vocabulary is closed');
  assert.match(ACCOUNT, /westy_permission_set\(db\(\), \(int\)\$user\['id'\], \$level, \(int\)\$user\['id'\]\)/,
    'persists through the permission slice, actor == self (admin edits of others stay a users.php concern)');
  assert.doesNotMatch(ACCOUNT, /'westy_permission_change'/,
    'no page-side audit row — the setter writes its own tenant-stamped row atomically with the change');
  assert.match(ACCOUNT, /catch \(Throwable \$e\)/, 'the void+throwing setter is wrapped');
  assert.match(ACCOUNT, /csrf_check\(\)/, 'the settings POST is CSRF-checked');
  assert.match(ACCOUNT, /same current approval rules as Auto/, 'legacy automatic is explained without promising extra authority');
});

test('fail-closed level handling on both surfaces', () => {
  for (const [name, src] of [['westy_diag.php', PAGE], ['account.php', ACCOUNT]]) {
    assert.match(src, /in_array\([^\n]*\['ask', 'auto', 'yolo'\], true\) \? [^\n]* : 'ask'|if \(!in_array\(\$westyLevel[^\n]*\) \$westyLevel = 'ask';/,
      `${name}: an unknown/absent level fails closed to 'ask'`);
    assert.match(src, /is_file\(\$__wp\)/, `${name}: the permission lib loads defensively (parallel-slice deploy order)`);
  }
});

test('abort + honest runaway reporting are visible in the session UI', () => {
  assert.match(PAGE, /id="wd-abort"/, 'the abort button exists');
  assert.match(JS, /A command already sent may finish; Westy will send no new commands/,
    'the aborted state honestly reports in-flight probes (spec §7)');
  assert.match(PAGE, /wd-report/, 'the final report card slot exists');
  assert.match(JS, /Completed commands alone do not prove that the problem is fixed/, 'the report distinguishes execution from recovery');
});

test('self-recovery explains the no-charge close and clears the approval slot', () => {
  assert.match(JS, /closed_self_recovered:\s*'The alert cleared on its own\. Westy changed nothing and Safeharbor closed the ticket without a repair charge\.'/);
  assert.match(JS, /if\s*\([^\n]+w\.state === 'closed_self_recovered'[^\n]*\)\s*\{\s*[^}]*approval/i);
});

test('follow-up Q&A (spec §10): server-flagged composer, evidence-only copy, textContent rendering', () => {
  assert.match(PAGE, /id="wd-followups" hidden/, 'the composer renders hidden until JS opens it');
  assert.match(PAGE, /data-followups="<\?= \$followupsReady \? '1' : '' \?>"/,
    'the migration-availability flag comes from the server, never a browser guess');
  assert.match(PAGE, /id="wd-followup-form"/, 'the composer form exists');
  assert.match(PAGE, /maxlength="2000"/, 'the question box carries the 2000-char bound');
  assert.match(PAGE, /cannot run new\s+checks here/,
    'the page says plainly that follow-ups never probe the device');
  assert.match(JS, /data-followups/, 'the JS reads the server flag');
  assert.match(JS, /post\('followup', \{ session_id: sessionId, question: q \}\)/,
    'the ask posts session_id + question only');
  assert.match(JS, /j\.status === 'done'/, 'the composer opens only on a done session');
  assert.match(JS, /followups_left/, 'the remaining-budget line renders from the snapshot');
  const qAssignments = [...JS.matchAll(/followupFeed\.innerHTML\s*=\s*([^;]+);/g)].map((m) => m[1].trim());
  for (const a of qAssignments) {
    assert.equal(a, "''", `the Q&A feed may only ever be cleared, never assigned payload: ${a}`);
  }
});

test('the memory test card shows the words of the server, cancels only by a click, and is followed after the case ended', () => {
  const card = JS.slice(JS.indexOf('function renderMemory(m)'), JS.indexOf('function renderReport('));
  assert.ok(card.length > 500);
  assert.match(PAGE, /<div id="wd-memory" aria-live="polite"><\/div>/);
  assert.match(card, /el\('h3', null, m\.title\)/);
  assert.match(card, /el\('p', null, m\.text\)/);
  assert.doesNotMatch(card, /innerHTML = (?!'';)/, 'nothing of the server is markup');
  assert.equal(card.split("post('memory_test_cancel'").length, 2);
  assert.match(card, /cancel\.addEventListener\('click'[\s\S]*post\('memory_test_cancel', \{ session_id: sessionId, memory_test_id: m\.id \}\)/);
  assert.match(card, /if \(!stopped \|\| !memoryOpen \|\| !sessionId\) return;[\s\S]*post\('snapshot'/, 'a finished case is only looked at');
  assert.match(JS, /pend\.memory_test \? 'Approve and schedule' : 'Approve and run'/);
  assert.match(read('portal/public/api/assistant_diag.php'), /\$takesBack = in_array\(\$_POST\['action'\] \?\? '', \['abort', 'memory_test_cancel'\], true\);/);
});
