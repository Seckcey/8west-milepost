'use strict';
/**
 * UPDATES PAGE — what the page script does, not what it says.
 *
 * Runs the real inline script of portal/public/patches.php in a small stand-in for the browser and
 * drives it the way a person would. These are the behaviours a string check cannot protect:
 *
 *   1. "Update this client" only fills the plan editor. It sends nothing by itself.
 *   2. Only submitting the editor posts, and what it posts is a draft (rollout_create). Nothing starts.
 *   3. "New update plan" always opens a clean editor, even after a client row had filled it.
 *   4. A failed load ends in a message, and "Try again" really loads again.
 *   5. A technician's page wires no plan controls at all.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const PAGE = fs.readFileSync(path.resolve(__dirname, '../../portal/public/patches.php'), 'utf8').replace(/\r\n/g, '\n');

/** The page's one inline script, with its three PHP values filled in. */
function pageScript(admin) {
  const start = PAGE.indexOf('<script>\n(function () {');
  const end = PAGE.indexOf('</script>', start);
  assert.ok(start > 0 && end > start, 'the page has its inline script');
  const values = ['"synthetic-csrf"', admin ? 'true' : 'false', '"all"'];
  let seen = 0;
  const js = PAGE.slice(start + '<script>'.length, end).replace(/<\?=[\s\S]*?\?>/g, () => values[seen++]);
  assert.strictEqual(seen, 3, 'the script takes exactly three values from PHP: the CSRF token, the admin flag, the filter');
  return js;
}

class El {
  constructor(tag, id) { this.tag = tag; this.id = id || ''; this.children = []; this.options = []; this.handlers = {}; this.attrs = {}; this.hidden = false; this.value = ''; this.className = ''; this._text = ''; this.checked = false; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this._text = String(v); this.children = []; this.options = []; }
  replaceChildren() { this.textContent = ''; }
  get length() { return this.options.length; }
  append(text) { this.children.push({ textContent: text }); }
  set length(n) { this.options.length = n; }
  appendChild(c) { this.children.push(c); if (c.tag === 'option') this.options.push(c); return c; }
  addEventListener(type, fn) { (this.handlers[type] = this.handlers[type] || []).push(fn); }
  dispatchEvent(event) { for (const fn of this.handlers[event.type] || []) fn(event); }
  async fire(type, ev = {}) { for (const fn of this.handlers[type] || []) await fn({ preventDefault() {}, target: this, ...ev }); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k); }
  removeAttribute(k) { delete this.attrs[k]; }
  querySelectorAll() { return []; }
  closest() { return null; }
  scrollIntoView() { this.scrolledTo = (this.scrolledTo || 0) + 1; }
  focus() { this.focused = true; }
  get classList() { return { toggle() {}, add() {}, remove() {} }; }
}

const EVERYONE = ['upd-load-error', 'upd-load-error-title', 'upd-load-error-text', 'upd-retry', 'ro-list', 'ro-schedule-list', 'pr-list', 'deploy-plans'];
const ADMIN_ONLY = ['ro-add', 'ro-editor', 'ro-msg', 'ro-name', 'ro-scope-type', 'ro-target-wrap', 'ro-scope-id', 'ro-window', 'ro-window-warn', 'ro-recurrence',
  'ro-at', 'ro-at-wrap', 'ro-at-local', 'ro-dow', 'ro-dow-wrap', 'ro-dom', 'ro-dom-wrap', 'ro-server', 'ro-server-wrap', 'ro-advance', 'ro-maxfail', 'ro-cancel',
  'pr-add', 'pr-editor', 'pr-msg', 'pr-policy-id', 'pr-name', 'pr-scope-type', 'pr-target-wrap', 'pr-scope-id', 'pr-ring', 'pr-enabled',
  'pr-winget', 'pr-cancel'];

const GOOD = () => ({
  ok: true, enabled: true,
  rollouts: [{ id: 3, name: 'Synthetic plan', scope_label: 'Client: Harbor Dental', current_ring: 'canary', status: 'draft', ring_order: ['canary', 'broad'],
    health_gate: { held: false, state: 'inactive', history: [] }, window_resolvable: true, window_active: true, progress: {}, total: 0 }],
  schedules: [], rules: [],
  scopes: { clients: [{ id: 5, name: 'Tanner Engineering' }, { id: 12, name: 'Harbor Dental' }], sites: [], groups: [], agents: [] },
  windows: [{ id: 1, name: 'Weeknights' }], windows_any_enabled: true,
  enabled_window_scopes: [{ id: 1, scope_type: 'global', scope_id: null }],
});

/** Runs the page script. `replies` is a queue of replies for fetch; the last one repeats. */
function open({ admin = true, replies = [GOOD()], controls = null, actions = [] } = {}) {
  const els = new Map();
  for (const id of [...EVERYONE, ...(admin ? ADMIN_ONLY : [])]) els.set(id, new El(id.includes('scope') || id === 'ro-window' ? 'select' : 'div', id));
  if (admin) { els.get('ro-recurrence').value = 'once'; els.get('ro-scope-type').value = 'global'; els.get('ro-at').value = '03:00'; els.get('ro-advance').value = '1440'; els.get('ro-maxfail').value = '20'; els.get('ro-editor').hidden = true; els.get('ro-window').appendChild(new El('option')); }
  els.get('upd-load-error').hidden = true;
  if (controls) {
    for (const id of ['upd-controls','upd-stop-title','upd-stop-toggle','upd-block-form','upd-block-kb','upd-block-note',
      'upd-block-submit','upd-block-list','upd-stop-result','upd-live-work']) els.set(id, new El('div', id));
    els.get('upd-controls').setAttribute('data-state', JSON.stringify(controls));
  }
  const calls = [];
  const docHandlers = [];
  let timer = null;
  const rings = [Object.assign(new El('input'), { checked: true, value: 'canary' }), Object.assign(new El('input'), { checked: true, value: 'broad' })];
  if (admin) rings.push(Object.assign(els.get('ro-server'), { value: 'server' }));
  // The page's three parts and their row of tabs, opening on Status as the server draws it without ?tab=.
  const parts = ['status', 'plans', 'rules'].map((name) => Object.assign(new El('div'), { attrs: { 'data-tab-panel': name }, hidden: name !== 'status' }));
  const tabs = ['status', 'plans', 'rules'].map((name) => Object.assign(new El('a'), { attrs: name === 'status' ? { 'data-tab': name, 'aria-current': 'page' } : { 'data-tab': name } }));
  const context = {
    document: {
      getElementById: (id) => els.get(id) || null,
      createElement: (tag) => new El(tag),
      querySelectorAll: (sel) => (sel === '.ro-ring' ? rings : sel === '[data-tab-panel]' ? parts : sel === '.mp-tabs [data-tab]' ? tabs : []),
      addEventListener: (type, fn) => { if (type === 'click') docHandlers.push(fn); },
      documentElement: { getAttribute: () => 'system' },
    },
    window: { mpToast: (m) => { context.toasts.push(m); }, matchMedia: () => ({ matches: true }), location: { href: 'https://portal.example.test/patches.php' }, history: { replaceState() {} } },
    toasts: [],
    fetch: async (url, opts = {}) => {
      calls.push({ url, method: (opts.method || 'GET').toUpperCase(), body: opts.body || null });
      if (url === 'patch_stop_action.php') {
        const reply = actions.shift();
        return { ok: reply.ok, json: async () => reply };
      }
      if ((opts.method || 'GET').toUpperCase() === 'POST') return { ok: true, status: 200, json: async () => ({ ok: true, id: 9 }) };
      const reply = replies.length > 1 ? replies.shift() : replies[0];
      if (reply === 'network') throw new Error('offline');
      if (reply === 'http500') return { ok: false, status: 500, json: async () => { throw new Error('not json'); } };
      return { ok: true, status: 200, json: async () => reply };
    },
    setInterval: (fn) => { timer = fn; return 1; },
    URLSearchParams, URL, Date, Event, console,
    confirm: () => { throw new Error('nothing in these tests should ask for confirmation'); },
    alert: () => { throw new Error('nothing in these tests should raise an alert'); },
  };
  vm.createContext(context);
  vm.runInContext(pageScript(admin), context);
  const settle = async () => { for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r)); };
  const click = async (attrs) => {
    const target = { closest: (sel) => { const key = sel.replace(/^\[|\]$/g, ''); return Object.prototype.hasOwnProperty.call(attrs, key) ? Object.assign(new El('button'), { attrs }) : null; } };
    for (const fn of docHandlers) await fn({ target, preventDefault() {} });
    await settle();
  };
  const shown = () => parts.filter((part) => !part.hidden).map((part) => part.getAttribute('data-tab-panel'));
  const marked = () => tabs.filter((a) => a.getAttribute('aria-current') === 'page').map((a) => a.getAttribute('data-tab'));
  return { $: (id) => els.get(id), calls, click, settle, tick: async () => { await timer(); await settle(); }, replies, toasts: context.toasts, shown, marked,
    gets: () => calls.filter((c) => c.method === 'GET'), posts: () => calls.filter((c) => c.method === 'POST') };
}

test('legacy forced rules have no restart controls or promises on any platform', async () => {
  const data = GOOD();
  data.scopes.agents = [
    { id: 31, name: 'Server', windows: true, server_ring: true },
    { id: 32, name: 'Workstation', windows: true },
    { id: 33, name: 'Mac', windows: false },
    { id: 34, name: 'Linux', windows: false },
    { id: 35, name: 'Windows', windows: true, server_ring: true },
    { id: 36, name: 'New edition', windows: true, server_ring: false },
  ];
  data.rules = data.scopes.agents.map(a => ({ id: a.id, name: 'Synthetic rule', scope_type: 'device',
    scope_id: a.id, scope_label: a.name, is_enabled: true, patch_settings: { ring: 'broad', reboot: { policy: 'force' } } }));
  const p = open({ replies: [data] });
  await p.settle();
  const [server, workstation, mac, linux, fallback, unlisted] = p.$('pr-list').children[0].children[1].children;
  assert.match(unlisted.textContent, /Everyone/);
  assert.doesNotMatch(unlisted.textContent, /Server|Restart in a maintenance window/);
  assert.match(server.textContent, /Servers/);
  for (const row of [mac, linux]) {
    assert.doesNotMatch(row.textContent, /Milepost installs|a person restarts|Restart in a maintenance window/);
    assert.match(row.textContent, /Windows only/);
  }
  for (const row of [fallback, server, workstation, unlisted]) assert.doesNotMatch(row.textContent, /restart/i);
  await p.$('pr-add').fire('click');
  for (const field of ['pr-reboot','pr-grace','pr-prompt']) assert.strictEqual(p.$(field), undefined);
});

test('opening an editor shows its own part of the page and marks its tab, with no request and no reload', async () => {
  const p = open();
  await p.settle();
  assert.deepStrictEqual([p.shown(), p.marked()], [['status'], ['status']], 'the page opens on Status');
  await p.click({ 'data-upd-plan': '12', 'data-upd-plan-name': 'Harbor Dental' });
  assert.deepStrictEqual([p.shown(), p.marked()], [['plans'], ['plans']], '"Update this client" on a Status row shows Update plans, with its editor open');
  assert.strictEqual(p.$('ro-editor').hidden, false);
  await p.$('pr-add').fire('click');
  assert.deepStrictEqual([p.shown(), p.marked()], [['rules'], ['rules']], 'Add rule shows Update rules');
  await p.$('ro-add').fire('click');
  assert.deepStrictEqual([p.shown(), p.marked()], [['plans'], ['plans']], 'the page head\'s New update plan shows Update plans from any part');
  assert.strictEqual(p.calls.length, 1, 'only the first plan-data read was made');
  assert.strictEqual(p.posts().length, 0, 'nothing is posted');
});

test('a technician\'s page shows the parts and changes nothing', async () => {
  const p = open({ admin: false });
  await p.settle();
  assert.deepStrictEqual([p.shown(), p.marked()], [['status'], ['status']]);
  assert.strictEqual(p.posts().length, 0);
});

test('a first load that fails says so on Update rules too, with its own Try again', async () => {
  const p = open({ replies: ['network', GOOD()] });
  await p.settle();
  const said = p.$('pr-list').children[0];
  assert.match(said.textContent, /^Update rules could not be loaded\. Check your connection and try again\. Try again$/);
  const again = said.children.find((c) => c.tag === 'button');
  assert.ok(again && again.handlers.click && again.handlers.click.length === 1, 'the rules part has its own Try again');
  await again.fire('click');
  await p.settle();
  assert.strictEqual(p.gets().length, 2, 'it is the same retry: one more plan-data read');
  assert.strictEqual(p.$('upd-load-error').hidden, true, 'and the failure is cleared once it loads');
});

test('planner attribution, stage order and policy warnings explain a draft without starting it', async () => {
  const data = GOOD();
  Object.assign(data.rollouts[0], { ai_drafted: true, ring_order: ['early','broad'], review_classes: true });
  const next = GOOD();
  Object.assign(next.rollouts[0], { ai_drafted: true, ring_order: ['broad'] });
  const started = GOOD();
  Object.assign(started.rollouts[0], { ai_drafted: true, status: 'running' });
  const p = open({ admin: false, replies: [data, next, started, GOOD()] });
  await p.settle();
  const text = () => p.$('ro-list').textContent;
  assert.match(text(), /Drafted by the Update Planner\. Review it and press Start when ready\./);
  assert.match(text(), /No test computer.*Early group.*Everyone/);
  assert.doesNotMatch(text(), /all computers.*first stage/);
  assert.match(text(), /Includes driver or feature updates\. Check these before starting\./);
  await p.tick();
  assert.match(text(), /No test computer.*first stage/);
  assert.doesNotMatch(text(), /Includes driver or feature updates/);
  await p.tick();
  assert.match(text(), /Drafted by the Update Planner\./);
  assert.doesNotMatch(text(), /press Start when ready|No test computer/);
  await p.tick();
  assert.doesNotMatch(text(), /Drafted by the Update Planner/);
  assert.equal(p.posts().length, 0);
});

test('a running plan groups waiting computers by stage and reason and clears the counts on refresh', async () => {
  const data = GOOD();
  Object.assign(data.rollouts[0], { status: 'running', current_ring: 'early', stage_holds: [
    { ring: 'canary', reason: 'updates_stopped', count: 2 },
    { ring: 'early', reason: 'kb_blocked', count: 1 },
    { ring: 'early', reason: 'updates_paused', count: 3 },
    { ring: 'early', reason: 'client_stopped', count: 4 },
  ] });
  const p = open({ replies: [data, GOOD()] });
  await p.settle();
  const text = p.$('ro-list').textContent;
  assert.match(text, /Test computers.*2 computers.*updates are stopped for their client/i);
  assert.match(text, /Early group.*1 computer is waiting.*update is blocked/i);
  assert.match(text, /3 computers.*updates are paused/i);
  assert.match(text, /4 computers.*Westy is stopped/i);
  await p.tick();
  assert.doesNotMatch(p.$('ro-list').textContent, /update is blocked|updates are paused|Westy is stopped/i);
});

test('running plans show the personal restart wait and clear it on refresh', async () => {
  const data = GOOD();
  Object.assign(data.rollouts[0], { status: 'running', total: 1, progress: { installed: 1 },
    window_resolvable: false, window_active: false, restart_waiting: 1 });
  const next = GOOD();
  Object.assign(next.rollouts[0], data.rollouts[0], { restart_waiting: 0 });
  const outside = GOOD();
  Object.assign(outside.rollouts[0], next.rollouts[0], { window_resolvable: true, progress: { pending: 1 } });
  const old = GOOD();
  Object.assign(old.rollouts[0], data.rollouts[0], { status: 'completed' });
  const p = open({ replies: [data, next, outside, old] });
  await p.settle();
  assert.match(p.$('ro-list').textContent, /1 computer is waiting for a restart\./);
  await p.tick();
  assert.doesNotMatch(p.$('ro-list').textContent, /waiting for a restart|waiting for a maintenance window|allowed install time/i);
  await p.tick();
  assert.doesNotMatch(p.$('ro-list').textContent, /maintenance window|allowed install time|app upgrades/i);
  await p.tick();
  assert.match(p.$('ro-list').textContent, /1 not finished when the next run started/);
});

const ROW = { 'data-upd-plan': '12', 'data-upd-plan-name': 'Harbor Dental' };

test('switching a one-time plan to weekly removes Servers from the stages it submits', async () => {
  const p = open();
  await p.settle();
  await p.click(ROW);
  assert.equal(p.$('ro-server-wrap').hidden, false);
  p.$('ro-server').checked = true;
  p.$('ro-recurrence').value = 'weekly';
  await p.$('ro-recurrence').fire('change');
  assert.equal(p.$('ro-server-wrap').hidden, true);
  assert.equal(p.$('ro-server').checked, false);
  await p.$('ro-editor').fire('submit');
  assert.equal(p.posts()[0].body.get('action'), 'schedule_create');
  assert.equal(p.posts()[0].body.get('ring_order'), 'canary,broad');
});

test('a standard schedule shows its tag, UTC time and toggle while custom schedules retain Delete', async () => {
  const data = GOOD();
  const standard = { id: 1, name: 'Standard weekly updates', is_default: 1, is_enabled: 1, recurrence: 'weekly', dow: 3, at_time: '18:00' };
  data.schedules = [standard, { ...standard, id: 2, is_default: 0, name: 'Custom schedule' }];
  const p = open({ replies: [data] });
  await p.settle();
  const table = p.$('ro-schedule-list').children.find(n => n.tag === 'table');
  const [first, second] = table.children.find(n => n.tag === 'tbody').children;
  assert.equal(first.children[0].children[0].textContent, 'Standard');
  assert.match(first.textContent, /Wednesday at 18:00 UTC/);
  assert.match(first.textContent, /Turn off/);
  assert.doesNotMatch(first.textContent, /Delete/);
  assert.match(second.textContent, /Delete/);
});

test('weekly update plans show the client clock and the verified UTC occurrence', async () => {
  const data = GOOD();
  const plan = { id: 1, name: 'Standard weekly updates', is_enabled: 1, is_default: 1, recurrence: 'weekly', dow: 3,
    at_time: '18:00', time_zone: 'America/New_York', next_run_at: '2027-03-17 22:00:00',
    next_run_local: '2027-03-17 18:00:00 America/New_York' };
  data.schedules = [plan, { ...plan, id: 2, time_zone: 'Mars/Olympus', next_run_at: null, next_run_local: null,
    next_run_status: 'Time zone not recognised' }];
  const p = open({ replies: [data] });
  await p.settle();
  const rows = p.$('ro-schedule-list').textContent;
  assert.match(rows, /Wednesday at 18:00 America\/New_York/);
  assert.match(rows, /2027-03-17 18:00:00 America\/New_York/);
  assert.match(rows, /2027-03-17 22:00:00 UTC/);
  assert.match(rows, /Time zone not recognised/);
  assert.doesNotMatch(rows, /Wednesday at 18:00 UTC/);
});

test('the plan editor explains the wait only when the selected scope has no enabled window', async () => {
  const data = GOOD();
  data.scopes.agents = [{ id: 20, name: 'Office PC', client_id: 5, site_id: null, group_id: null }];
  data.windows = [{ id: 1, name: 'Office PC only' }, { id: 2, name: 'Disabled' }];
  data.enabled_window_scopes = [{ id: 1, scope_type: 'device', scope_id: 20 }];
  const p = open({ replies: [data] });
  await p.settle();
  const warn = p.$('ro-window-warn');
  await p.click(ROW);
  assert.strictEqual(warn.hidden, false, 'another client owns the only enabled window');
  p.$('ro-scope-id').value = '5';
  await p.$('ro-scope-id').fire('change');
  assert.strictEqual(warn.hidden, true, 'a device window covers a computer in the selected client');
  p.$('ro-window').value = '2';
  await p.$('ro-window').fire('change');
  assert.strictEqual(warn.hidden, false, 'a disabled named window cannot be used');
  await p.click(ROW);
  p.$('ro-window').value = '1';
  await p.$('ro-window').fire('change');
  assert.strictEqual(warn.hidden, true, 'a named enabled window supplies the time for the plan');
  data.windows = [];
  data.windows_any_enabled = false;
  data.enabled_window_scopes = [];
  await p.tick();
  assert.strictEqual(warn.hidden, false, 'the editor refreshes when the last window is removed');
  data.enabled_window_scopes = null;
  await p.tick();
  assert.strictEqual(warn.hidden, true, 'an unavailable scope list does not claim that no window is set');
  assert.strictEqual(p.posts().length, 0);
});

test('"Update this client" fills the plan editor and sends nothing by itself', async () => {
  const p = open();
  await p.settle();
  assert.strictEqual(p.calls.length, 1, 'opening the page makes one request: the plan data');
  await p.click(ROW);
  assert.strictEqual(p.calls.length, 1, 'clicking "Update this client" makes no request of any kind');
  assert.strictEqual(p.posts().length, 0, 'nothing is posted');
  assert.strictEqual(p.$('ro-editor').hidden, false, 'the editor opens');
  assert.strictEqual(p.$('ro-scope-type').value, 'client');
  assert.strictEqual(p.$('ro-scope-id').value, '12', 'the target is the client on that row');
  assert.match(p.$('ro-name').value, /^Harbor Dental updates, /, 'the name starts with the client');
  assert.strictEqual(p.$('ro-target-wrap').hidden, false);
});

test('"Update this client" works before the plan data has loaded, and still sends nothing', async () => {
  const p = open({ replies: ['http500'] });
  await p.settle();
  await p.click(ROW);
  assert.strictEqual(p.posts().length, 0);
  assert.strictEqual(p.$('ro-scope-id').value, '12', 'the row itself supplies the client');
  assert.strictEqual(p.$('ro-scope-id').options.length, 1);
  assert.strictEqual(p.$('ro-window-warn').hidden, true, 'the window notice waits until the plan data has loaded');
});

test('only submitting the editor posts, and it posts a draft that nothing starts', async () => {
  const p = open();
  await p.settle();
  await p.click(ROW);
  await p.$('ro-editor').fire('submit');
  await p.settle();
  const posts = p.posts();
  assert.strictEqual(posts.length, 1, 'one post, made by the submit');
  assert.strictEqual(posts[0].url, 'patches_action.php');
  assert.strictEqual(posts[0].body.get('action'), 'rollout_create', 'the existing create action: a draft');
  assert.strictEqual(posts[0].body.get('scope_type'), 'client');
  assert.strictEqual(posts[0].body.get('scope_id'), '12');
  assert.strictEqual(posts[0].body.get('ring_order'), 'canary,broad');
  assert.strictEqual(posts[0].body.get('csrf'), 'synthetic-csrf');
  assert.ok(!p.calls.some((c) => c.body && c.body.get('action') === 'rollout_status'), 'the plan is not started: Start stays a separate press');
  assert.deepStrictEqual(p.toasts, ['Plan saved. Press Start to begin.']);
  assert.strictEqual(p.$('ro-editor').hidden, true);
});

test('"New update plan" always opens a clean editor', async () => {
  const p = open();
  await p.settle();
  await p.click(ROW);
  await p.$('ro-cancel').fire('click');
  assert.strictEqual(p.$('ro-editor').hidden, true, 'Cancel closes the editor');
  await p.$('ro-add').fire('click');
  assert.strictEqual(p.$('ro-editor').hidden, false);
  assert.strictEqual(p.$('ro-name').value, '', 'the name no longer names the client from the row');
  assert.strictEqual(p.$('ro-scope-type').value, 'global', 'Applies to is back to all computers');
  assert.strictEqual(p.$('ro-target-wrap').hidden, true, 'no target is offered for all computers');
  assert.strictEqual(p.$('ro-scope-id').options.length, 0, 'no stale target is left selected');
  assert.strictEqual(p.posts().length, 0);
  // and the other way round: a row after "New update plan" names its own client
  await p.click({ 'data-upd-plan': '5', 'data-upd-plan-name': 'Tanner Engineering' });
  assert.strictEqual(p.$('ro-scope-id').value, '5');
  assert.match(p.$('ro-name').value, /^Tanner Engineering updates, /);
});

for (const failure of ['http500', 'network', { ok: false }, { ok: true }]) {
  test(`a failed load (${typeof failure === 'string' ? failure : JSON.stringify(failure)}) ends in a message, and "Try again" loads again`, async () => {
    const p = open({ replies: [failure, GOOD()] });
    await p.settle();
    assert.strictEqual(p.$('upd-load-error').hidden, false, 'the failure is shown');
    assert.strictEqual(p.$('upd-load-error-title').textContent, 'Update plans could not be loaded.');
    assert.strictEqual(p.$('ro-list').children.length, 0, 'no loading rows are left behind');
    assert.match(p.$('pr-list').textContent, /could not be loaded/);
    const retry = p.$('upd-retry').fire('click');   // not awaited: look at the page while it is loading
    assert.strictEqual(p.$('upd-load-error').hidden, true, 'the message clears as the retry starts');
    assert.strictEqual(p.$('ro-list').children[0].className, 'upd-skel-rows', 'loading rows show while it loads');
    await retry; await p.settle();
    assert.strictEqual(p.gets().length, 2, '"Try again" made a second request');
    assert.strictEqual(p.$('upd-load-error').hidden, true);
    assert.strictEqual(p.$('ro-list').children[0].tag, 'table', 'the plans are on the page');
    assert.match(p.$('ro-list').textContent, /Synthetic plan/);
  });
}

test('a refresh that fails keeps the last list and says so', async () => {
  const p = open({ replies: [GOOD(), 'http500'] });
  await p.settle();
  assert.strictEqual(p.$('ro-list').children[0].tag, 'table');
  await p.tick();   // the 30 second refresh
  assert.strictEqual(p.$('upd-load-error').hidden, false);
  assert.strictEqual(p.$('upd-load-error-title').textContent, 'Update plans could not be refreshed.');
  assert.strictEqual(p.$('ro-list').children[0].tag, 'table', 'the last list stays on the page');
});

test('a technician page wires no plan controls', async () => {
  const p = open({ admin: false });
  await p.settle();
  await p.click(ROW);
  assert.strictEqual(p.calls.length, 1, 'a row click does nothing for a technician');
  assert.strictEqual(p.posts().length, 0);
  assert.match(p.$('ro-list').textContent, /Synthetic plan/, 'the plan list still shows');
});

test('Stop follows the introduction before the expandable help and block form', () => {
  const panel = PAGE.slice(PAGE.indexOf('id="upd-controls"'), PAGE.indexOf('</section>', PAGE.indexOf('id="upd-controls"')));
  assert.match(panel, /id="upd-stop-help"[\s\S]*?<\/p>\s*<button id="upd-stop-toggle"[^>]*aria-describedby="upd-stop-help"[^>]*>[\s\S]*?<\/button>\s*<div>\s*<details/);
  assert.ok(panel.indexOf('id="upd-stop-toggle"') < panel.indexOf('id="upd-block-form"'));
});

test('the Updates panel separates computer links and labels only nonempty notes', async () => {
  const controls = { stopped_at: '2026-12-01 12:30:00', stopped_name: 'Operator A',
    blocks: { KB7000001: { kb: 'KB7000001', by_name: 'Operator A', at: '2026-12-01 12:00:00', note: 'Check again tomorrow.' },
      KB7000002: { kb: 'KB7000002', by_name: 'Operator A', at: '2026-12-01 12:05:00', note: '' } },
    live: { installs_running: [7,8,9] } };
  const p = open({ controls });
  await p.settle();
  assert.match(p.$('upd-live-work').textContent, /Computer #7, Computer #8, Computer #9$/);
  assert.match(p.$('upd-block-list').textContent, /UTC\. Note: Check again tomorrow\./);
  assert.equal(p.$('upd-block-list').textContent.match(/Note: /g).length, 1);
});

test('a technician can stop from Updates and see cancellations separately from work already handed out', async () => {
  const controls = { stopped_at: null, blocks: {} };
  const state = { stopped_at: '2026-12-01 12:30:00', blocks: { KB7000001: { kb: 'KB7000001', note: '<review>' } } };
  const receipt = { ok: true, state, installs: 3, installs_running: 1,
    computer_ids: { installs: [7, 8, 9], installs_running: [12] } };
  const p = open({ admin: false, controls, actions: [receipt] });
  await p.settle();
  assert.equal(p.posts().length, 0);
  assert.equal(p.$('upd-stop-toggle').textContent, 'Stop all updates');
  assert.doesNotMatch(PAGE.slice(PAGE.indexOf('id="upd-stop-help"'), PAGE.indexOf('id="upd-block-form"')), /restart/i);
  await p.$('upd-stop-toggle').fire('click');
  const [sent] = p.posts();
  assert.equal(sent.url, 'patch_stop_action.php');
  assert.equal(sent.body.get('csrf'), 'synthetic-csrf');
  assert.equal(sent.body.get('action'), 'stop');
  const result = p.$('upd-stop-result').textContent;
  assert.match(result, /Computer #7, Computer #8, Computer #9/);
  for (const text of ['3 installs cancelled', '1 computer had already started installing', '#12']) assert.ok(result.includes(text), text);
  assert.doesNotMatch(result, /restart|reboot/i);
  assert.equal(p.$('upd-stop-toggle').hidden, true);
  assert.match(p.$('upd-block-list').textContent, /KB7000001.*<review>/);
  assert.doesNotMatch(p.$('upd-block-list').textContent, /Unblock/);
});

test('a saved stop with a failed sweep reports the hold, and a later resume clears the stale retry', async () => {
  const controls = { stopped_at: null, blocks: {} };
  const state = { stopped_at: '2026-12-01 12:30:00', stopped_name: 'Operator A', blocks: {},
    live: { installs_running: [5] } };
  const p = open({ admin: false, controls, replies: [GOOD(), { ...GOOD(), update_controls: controls }],
    actions: [{ ok: true, state, cancellation_failed: true, warning: 'Automatic updates are stopped. Work will be refused at pickup.' }] });
  await p.settle();
  await p.$('upd-stop-toggle').fire('click');
  assert.match(p.$('upd-stop-result').textContent, /stopped.*refused at pickup.*Retry cancellation/);
  assert.doesNotMatch(p.$('upd-stop-result').textContent, /installs cancelled/);
  assert.match(p.$('upd-live-work').textContent, /#5/);
  await p.tick();
  assert.equal(p.$('upd-stop-toggle').textContent, 'Stop all updates');
  assert.doesNotMatch(p.$('upd-stop-result').textContent, /Retry cancellation|are stopped/);
  assert.equal(p.$('upd-live-work').textContent, '');
});

test('a refused stop keeps the prior state and a block submits only the entered fields', async () => {
  const controls = { stopped_at: null, blocks: {} };
  const p = open({ controls, actions: [{ ok: false, error: 'Database update required' }, { ok: false, error: 'Invalid number' }] });
  await p.$('upd-stop-toggle').fire('click');
  assert.equal(p.$('upd-stop-result').textContent, 'Database update required');
  assert.equal(p.$('upd-stop-toggle').textContent, 'Stop all updates');
  p.$('upd-block-kb').value = 'bad';
  p.$('upd-block-note').value = 'review';
  await p.$('upd-block-form').fire('submit');
  assert.deepEqual(Object.fromEntries(p.posts()[1].body), { action: 'block', kb: 'bad', note: 'review', csrf: 'synthetic-csrf' });
  assert.equal(p.$('upd-stop-result').textContent, 'Invalid number');
});

test('the update number reaches validation without truncating an overlong paste into a different KB', () => {
  const input = PAGE.match(/<input id="upd-block-kb"[^>]*>/);
  assert.ok(input);
  assert.doesNotMatch(input[0], /maxlength/i);
});

test('an administrator can unblock without resuming, then lift the stop without creating a plan', async () => {
  const stopped_at = '2026-12-01 12:30:00';
  const controls = { stopped_at, blocks: { KB7000001: { kb: 'KB7000001', note: 'review' } } };
  const p = open({ controls, actions: [
    { ok: true, state: { stopped_at, blocks: [] } },
    { ok: true, state: { stopped_at: null, blocks: [] } },
  ] });
  await p.settle();
  const unblock = p.$('upd-block-list').children[1].children.find(c => c.tag === 'button');
  assert.equal(unblock.textContent, 'Unblock KB7000001');
  await unblock.fire('click');
  assert.match(p.$('upd-block-list').textContent, /No blocked updates/);
  assert.equal(p.$('upd-stop-toggle').textContent, 'Resume updates');
  await p.$('upd-stop-toggle').fire('click');
  assert.equal(p.$('upd-stop-toggle').textContent, 'Stop all updates');
  assert.match(p.$('upd-stop-result').textContent, /next check/);
  assert.deepEqual(p.posts().map(post => Object.fromEntries(post.body)), [
    { action: 'unblock', kb: 'KB7000001', csrf: 'synthetic-csrf' },
    { action: 'resume', csrf: 'synthetic-csrf' },
  ]);
});
