/** Item 33: real Alerts page and existing action endpoints over the gallery's disposable data.
 * No external services or real accounts. Only the failed-read case intercepts a response.
 * Run with Playwright on NODE_PATH; MP_ALERTS_TRIAGE_PORT may override the test's port.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const out = await mkdtemp(path.join(os.tmpdir(), 'mp-alerts-triage-'));
const port = Number(process.env.MP_ALERTS_TRIAGE_PORT || 18991), base = 'http://127.0.0.1:' + port;
let log = '', browser;
const gallery = spawn(process.execPath, [path.join(here, 'screens_gallery.mjs'), '--serve', '--out', out],
  { env: { ...process.env, MP_GALLERY_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
gallery.stdout.on('data', (v) => { log += v; }); gallery.stderr.on('data', (v) => { log += v; });
try {
  for (let i = 0; i < 900 && !/sign in:/.test(log); i++) await new Promise((r) => setTimeout(r, 200));
  assert.match(log, /sign in:/, 'gallery ready: ' + log.slice(-800));
  browser = await chromium.launch({ headless: true });
  const errors = [];
  for (const uid of [1, 2]) {
    const context = await browser.newContext({ viewport: { width: uid === 1 ? 1440 : 390, height: 900 } });
    const page = await context.newPage(), posts = [];
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('request', (r) => { if (r.method() === 'POST' && r.url().endsWith('/alerts_action.php')) posts.push(Object.fromEntries(new URLSearchParams(r.postData()))); });
    await page.goto(base + '/__gallery_signin.php?uid=' + uid);
    await page.goto(base + '/alerts.php');
    await page.locator('#alerts-body .alert-c-device a').first().waitFor();
    const data = await (await page.request.get(base + '/alerts_data.php?status=active')).json();
    const rows = page.locator('#alerts-body tr:has(.alert-c-device)');
    assert.equal(await rows.count(), data.alerts.length);
    assert.equal(await page.locator('#alert-settings-open').count(), uid === 1 ? 1 : 0);
    assert.equal(await page.locator('#section-tabs').count(), uid === 1 ? 1 : 0);
    assert.ok(await page.locator('#section-tabs').isVisible() === false);
    assert.ok(await page.locator('#alerts-body .btn-primary').count() <= 1);

    // Combine all four filters. Counts come from the actual response, including network clients.
    const chosen = data.alerts.find((a) => a.resource_kind === 'agent' && a.status === 'open' && !a.is_ignored);
    assert.ok(chosen, 'a computer alert is available');
    const client = String(data.scopes.agents.find((a) => Number(a.id) === Number(chosen.agent_id)).client_id);
    // A client choice asks the server for that client's alerts (the shared client filter, audit D D12), so
    // the list is complete for it; the counts below come from that same answer.
    const isList = (want) => (r) => r.url().includes('/alerts_data.php') && (want ? new URL(r.url()).searchParams.get('client') === want : !new URL(r.url()).searchParams.has('client'));
    const narrowedLoad = page.waitForResponse(isList(client));
    await page.locator('#alert-client').selectOption(client);
    await narrowedLoad;
    const narrowed = await (await page.request.get(base + '/alerts_data.php?status=active&client=' + encodeURIComponent(client))).json();
    assert.ok(narrowed.alerts.length > 0 && narrowed.alerts.length <= data.alerts.length, 'the server answers with that client\'s alerts');
    await page.locator('#alert-priority').selectOption(chosen.severity);
    await page.locator('#alert-assignee').selectOption(String(Number(chosen.assigned_user_id || 0)));
    await page.locator('#alert-search').fill(chosen.device);
    const expected = narrowed.alerts.filter((a) => a.resource_kind === 'agent' && a.device.includes(chosen.device)
      && a.severity === chosen.severity && Number(a.assigned_user_id || 0) === Number(chosen.assigned_user_id || 0)
      && String(data.scopes.agents.find((c) => Number(c.id) === Number(a.agent_id))?.client_id) === client);
    assert.equal(await rows.count(), expected.length);
    assert.equal(await page.locator('#alert-filter-count').textContent(), expected.length + ' of ' + narrowed.alerts.length + ' alerts shown.');
    await page.locator('#alert-search').fill('no-matching-computer-example');
    assert.equal(await rows.count(), 0);
    assert.match(await page.locator('#alerts-body').textContent(), /No alerts match these filters/);
    const wholeLoad = page.waitForResponse(isList(''));
    await page.locator('#alert-filter-clear').click();
    await wholeLoad;
    await page.waitForFunction((n) => document.querySelectorAll('#alerts-body tr .alert-c-device').length === n, data.alerts.length);
    assert.equal(await rows.count(), data.alerts.length);
    assert.ok(await page.locator('#alert-filter-clear').isHidden());

    const resource = 'agent.php?id=' + chosen.agent_id + '&tab=timeline#alert-' + chosen.id;
    const row = page.locator('#alerts-body tr').filter({ has: page.locator('a[href="' + resource + '"]') });
    const firstPost = async (action, click) => {
      const before = posts.length;
      const loaded = page.waitForResponse((r) => r.url().includes('/alerts_data.php') && r.request().method() === 'GET');
      await click(); await loaded;
      await page.waitForFunction((id) => !document.querySelector('#alerts-body .mp-skel'), chosen.id);
      assert.equal(posts.length, before + 1); assert.equal(posts[before].action, action);
      assert.equal(Number(posts[before].id), Number(chosen.id)); assert.ok(posts[before].csrf.length >= 16);
      return posts[before];
    };
    let sent = await firstPost('ack', () => row.locator('.alert-actions > button').click());
    assert.deepEqual(Object.keys(sent).sort(), ['action', 'csrf', 'id']);
    await row.getByText('Being reviewed', { exact: true }).waitFor();
    assert.equal(await row.locator('.alert-actions > button').textContent(), 'Mark resolved');
    await row.locator('.attention-menu > summary').click();
    await row.locator('.alert-menu-mute select').selectOption('15');
    sent = await firstPost('workflow_mute', () => row.getByRole('button', { name: 'Pause', exact: true }).click());
    assert.equal(sent.minutes, '15'); assert.equal(sent.source, chosen.workflow_source);
    await row.locator('.attention-menu > summary').click();
    await row.getByRole('button', { name: 'Resume notifications', exact: true }).waitFor();
    sent = await firstPost('workflow_mute', () => row.getByRole('button', { name: 'Resume notifications', exact: true }).click());
    assert.equal(sent.minutes, '0'); assert.equal(sent.source, chosen.workflow_source);
    await row.locator('.attention-menu > summary').click();
    const assignee = data.workflow_users.find((u) => Number(u.id) !== Number(chosen.assigned_user_id || 0));
    sent = await firstPost('workflow_assign', () => row.locator('.alert-menu-assign select').selectOption(String(assignee.id)));
    assert.equal(sent.assignee_id, String(assignee.id)); assert.equal(sent.source, chosen.workflow_source);
    await row.locator('.alert-actions > button').waitFor();
    sent = await firstPost('resolve', () => row.locator('.alert-actions > button').click());
    assert.deepEqual(Object.keys(sent).sort(), ['action', 'csrf', 'id']);
    await row.waitFor({ state: 'detached' });
    await page.locator('[data-status="resolved"]').click();
    await row.waitFor();
    assert.equal(await row.locator('.alert-actions > button').count(), 0);
    await page.locator('[data-status="active"]').click();
    await row.waitFor({ state: 'detached' });

    // Ticked rows: one bar, a question in the page's own dialog, the row's own request once per ticked alert,
    // a list of what failed, and network incidents left to readings.
    const fresh = await (await page.request.get(base + '/alerts_data.php?status=active')).json();
    const pair = fresh.alerts.filter((a) => a.resource_kind === 'agent' && a.status === 'open' && !a.is_ignored).slice(0, 2);
    assert.equal(pair.length, 2, 'two open computer alerts to tick');
    const nameOf = (a) => a.device + ' — ' + (a.display_title || a.message || 'Alert');
    const rowOf = (a) => page.locator('#alerts-body tr').filter({ has: page.locator('a[href="agent.php?id=' + a.agent_id + '&tab=timeline#alert-' + a.id + '"]') });
    const bar = page.locator('#alert-bulk'), dialog = page.locator('#alert-confirm');
    assert.ok(await bar.isHidden(), 'no bar until a row is ticked');
    for (const a of pair) await rowOf(a).locator('.alert-pick').check();
    await bar.waitFor();
    assert.equal(await page.locator('#alert-bulk-count').textContent(), '2 selected');
    assert.equal(await page.locator('#alert-bulk-live').textContent(), '2 selected', 'a screen reader hears the count');
    assert.equal(await page.locator('#alert-bulk #alert-bulk-live').count(), 0, 'from a live region outside the hidden bar');
    assert.equal(await page.locator('#alert-bulk-ack').textContent(), "I'm on it");
    assert.equal(await page.locator('#alert-bulk-resolve').textContent(), 'Mark resolved');
    assert.ok(await page.locator('#alert-bulk-note').isHidden(), 'no note without a network alert or a failure');
    assert.equal(await page.locator('#alerts-body tr.is-selected').count(), 2);
    assert.equal(await page.locator('#alert-bulk .btn-primary').count(), 0, 'the bar adds no filled button');
    const focusedId = () => page.evaluate(() => document.activeElement && document.activeElement.id);
    // Tab follows the eye: the bar's controls, in the order they are read (row by row, left to right), and the
    // order Tab visits them from the first. Nothing in the bar is moved by CSS, so the two match.
    const barOrder = async () => {
      const shown = await page.evaluate(() => [...document.querySelectorAll('#alert-bulk button, #alert-bulk select')]
        .filter((n) => n.getClientRects().length > 0 && !n.disabled)
        .map((n) => { const r = n.getBoundingClientRect(); return { id: n.id, x: Math.round(r.left), y: Math.round(r.top + r.height / 2) }; }));
      const read = shown.slice().sort((a, b) => (Math.abs(a.y - b.y) <= 4 ? a.x - b.x : a.y - b.y)).map((b) => b.id);
      await page.locator('#' + read[0]).focus();
      const tabbed = [await focusedId()];
      for (let i = 1; i < read.length; i++) { await page.keyboard.press('Tab'); tabbed.push(await focusedId()); }
      assert.deepEqual(tabbed, read, 'Tab visits the bar in the order it is read');
      return read;
    };
    // On a phone, Pause and "Select all" wait behind More.
    const more = page.locator('#alert-bulk-more-toggle');
    const openMore = async () => { if (await more.isVisible() && (await more.getAttribute('aria-expanded')) !== 'true') await more.click(); };
    if (uid === 1) {
      assert.ok(await more.isHidden(), 'a wide screen has no More: every choice is in the row');
      assert.ok(await page.locator('#alert-bulk-all').isVisible());
      const held = await bar.evaluate((b) => { const s = getComputedStyle(b, '::after'), own = getComputedStyle(b); return { height: s.height, colour: s.backgroundColor, own: own.backgroundColor, bottom: own.bottom }; });
      assert.equal(held.bottom, '12px');
      assert.equal(held.height, '13px', 'the gap under the held bar is covered, so rows do not show through it');
      assert.equal(held.colour, held.own, 'in the colour of the card');
      // the row reads: the count, Clear beside it, the two main choices, then Pause and "Select all"
      const wide = await barOrder();
      assert.deepEqual(wide.filter((id) => id !== 'alert-bulk-minutes' && id !== 'alert-bulk-pause'),
        ['alert-bulk-clear', 'alert-bulk-ack', 'alert-bulk-resolve', 'alert-bulk-all']);
      assert.ok(!wide.includes('alert-bulk-pause') || wide.indexOf('alert-bulk-pause') === wide.length - 2, 'Pause comes just before Select all');
      const left = async (selector) => (await page.locator(selector).boundingBox()).x;
      assert.ok(await left('#alert-bulk-count') < await left('#alert-bulk-clear'), 'the count comes first');
    } else {
      // two rows: the count with More and Clear, then the two main choices; no button wraps to a second line
      const box = await bar.boundingBox();
      assert.ok(box.height <= 120, 'the bar keeps to two rows on a phone: ' + box.height + 'px');
      const top = async (selector) => Math.round((await page.locator(selector).boundingBox()).y);
      assert.equal(await top('#alert-bulk-more-toggle'), await top('#alert-bulk-clear'), 'More and Clear share the first row');
      assert.equal(await top('#alert-bulk-ack'), await top('#alert-bulk-resolve'), 'the two main choices share the second');
      assert.ok(await top('#alert-bulk-ack') > await top('#alert-bulk-clear'));
      for (const b of await page.locator('#alert-bulk button:visible').all()) assert.ok((await b.boundingBox()).height < 50, 'one line: ' + await b.textContent());
      assert.ok(await page.locator('#alert-bulk-pause').isHidden() && await page.locator('#alert-bulk-all').isHidden(), 'Pause and Select all wait behind More');
      // Tab goes along the first row, then the second: More, Clear, then the two main choices
      assert.deepEqual(await barOrder(), ['alert-bulk-more-toggle', 'alert-bulk-clear', 'alert-bulk-ack', 'alert-bulk-resolve']);
      assert.equal(await more.getAttribute('aria-expanded'), 'false');
      await more.click();
      assert.equal(await more.getAttribute('aria-expanded'), 'true');
      assert.ok(await page.locator('#alert-bulk-all').isVisible(), 'More shows them');
      // what More opens sits under the main choices, and Tab reaches it after them
      const opened = await barOrder();
      assert.deepEqual(opened.slice(0, 4), ['alert-bulk-more-toggle', 'alert-bulk-clear', 'alert-bulk-ack', 'alert-bulk-resolve']);
      assert.equal(opened[opened.length - 1], 'alert-bulk-all');
      assert.ok(await top('#alert-bulk-all') > await top('#alert-bulk-ack'));
      assert.equal(await focusedId(), 'alert-bulk-all');
      await page.keyboard.press('Escape');
      assert.equal(await more.getAttribute('aria-expanded'), 'false', 'Escape closes More');
      assert.equal(await focusedId(), 'alert-bulk-more-toggle', 'and focus goes back to it');
      assert.ok(await page.locator('#alert-bulk-all').isHidden());
    }
    // Escape says no: nothing is sent and focus goes back to the button that asked.
    let before = posts.length;
    await page.locator('#alert-bulk-ack').click();
    await dialog.waitFor();
    assert.equal(await page.locator('#alert-confirm-title').textContent(), "Tell the team you're on 2 alerts?");
    assert.deepEqual(await page.locator('#alert-confirm-list li').allTextContents(), pair.map(nameOf));
    assert.equal(await focusedId(), 'alert-confirm-ok', 'focus moves into the dialog');
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    assert.equal(posts.length, before, 'Escape sends nothing');
    assert.equal(await focusedId(), 'alert-bulk-ack', 'focus is back on the bar');
    assert.equal(await page.locator('#alerts-body .alert-pick:checked').count(), 2, 'the ticks stay');
    const bulkPosts = async (action, start, count) => {
      const first = posts.length;
      const loaded = page.waitForResponse((r) => r.url().includes('/alerts_data.php') && r.request().method() === 'GET');
      await start(); await loaded;
      await page.waitForFunction(() => !document.querySelector('#alerts-body .mp-skel'));
      const sent = posts.slice(first);
      assert.equal(sent.length, count, action + ': one request per alert it applies to');
      for (const p of sent) assert.equal(p.action, action);
      return sent;
    };
    // A double click on the bar asks once; one yes sends exactly one request per alert.
    let sentMany = await bulkPosts('ack', async () => {
      await page.locator('#alert-bulk-ack').dblclick();
      await dialog.waitFor();
      assert.equal(await page.locator('dialog#alert-confirm[open]').count(), 1);
      await page.locator('#alert-confirm-ok').click();
    }, 2);
    assert.deepEqual(sentMany.map((p) => Number(p.id)).sort(), pair.map((a) => Number(a.id)).sort());
    for (const p of sentMany) assert.deepEqual(Object.keys(p).sort(), ['action', 'csrf', 'id'], 'the same fields a row sends');
    await page.locator('.mp-toast').filter({ hasText: "Marked 2 alerts: you're on it" }).waitFor();
    assert.ok(await bar.isHidden(), 'the bar closes once every ticked alert changed');
    for (const a of pair) await rowOf(a).getByText('Being reviewed', { exact: true }).waitFor();

    const networkPick = fresh.alerts.find((a) => a.resource_kind !== 'agent' && (a.status === 'open' || a.status === 'acked'));
    assert.ok(networkPick, 'an active network incident to tick');
    for (const a of pair) await rowOf(a).locator('.alert-pick').check();
    const networkBox = page.locator('#alerts-body .alert-pick[value="' + networkPick.resource_kind + ':' + networkPick.id + '"]');
    await networkBox.check();
    assert.equal(await page.locator('#alert-bulk-count').textContent(), '3 selected');
    assert.equal(await page.locator('#alert-bulk-resolve').textContent(), 'Mark resolved (2)', 'the button says how many it changes');
    assert.equal(await page.locator('#alert-bulk-note').textContent(), '1 network alert will stay open until readings recover.');
    assert.equal(await page.locator('#alert-bulk-ack').isVisible(), networkPick.status === 'open', "I'm on it only for an open alert");
    // Mark resolved asks first and starts on Cancel. Then: the server closes the first alert but answers no
    // (as when someone else resolved it a moment before), and refuses the second.
    await page.locator('#alert-bulk-resolve').click();
    await dialog.waitFor();
    assert.equal(await page.locator('#alert-confirm-title').textContent(), 'Mark 2 alerts resolved?');
    assert.equal(await focusedId(), 'alert-confirm-cancel', 'what cannot be undone starts on Cancel');
    await page.locator('#alert-confirm-cancel').click();
    await dialog.waitFor({ state: 'hidden' });
    assert.equal(await focusedId(), 'alert-bulk-resolve');
    await page.route('**/alerts_action.php', async (route) => {
      const sent = new URLSearchParams(route.request().postData() || '');
      if (sent.get('action') !== 'resolve') return route.continue();
      if (Number(sent.get('id')) === Number(pair[0].id)) { await route.fetch(); return route.fulfill({ json: { ok: false } }); }
      return route.fulfill({ json: { ok: false } });
    });
    sentMany = await bulkPosts('resolve', async () => {
      await page.locator('#alert-bulk-resolve').click();
      await dialog.waitFor();
      await page.locator('#alert-confirm-ok').click();
    }, 2);
    await page.unroute('**/alerts_action.php');
    assert.deepEqual(sentMany.map((p) => Number(p.id)).sort(), pair.map((a) => Number(a.id)).sort(), 'the network incident is not sent');
    for (const p of sentMany) assert.deepEqual(Object.keys(p).sort(), ['action', 'csrf', 'id']);
    await page.locator('.mp-toast').filter({ hasText: '1 was already resolved. 1 alert could not be changed. It is listed under the bar' }).waitFor();
    await rowOf(pair[0]).waitFor({ state: 'detached' });
    assert.ok(await rowOf(pair[1]).locator('.alert-pick').isChecked(), 'the alert that failed stays ticked');
    assert.equal(await page.locator('#alert-bulk-note .alert-bulk-failed-title').textContent(), '1 alert could not be changed:');
    assert.deepEqual(await page.locator('#alert-bulk-note .alert-bulk-failed li').allTextContents(), [nameOf(pair[1]) + ' (Milepost did not change it)']);
    assert.equal(await page.locator('#alert-bulk-count').textContent(), '2 selected');
    // The list stays until the next choice, which then sends only what is left.
    sentMany = await bulkPosts('resolve', async () => {
      await page.locator('#alert-bulk-resolve').click();
      await dialog.waitFor();
      assert.equal(await page.locator('#alert-confirm-title').textContent(), 'Mark 1 alert resolved?');
      await page.locator('#alert-confirm-ok').click();
    }, 1);
    assert.equal(Number(sentMany[0].id), Number(pair[1].id));
    await page.locator('.mp-toast').filter({ hasText: '1 alert marked resolved' }).waitFor();
    await rowOf(pair[1]).waitFor({ state: 'detached' });
    assert.equal(await page.locator('#alert-bulk-note .alert-bulk-failed').count(), 0, 'a new choice clears the old list');
    assert.equal(await page.locator('#alert-bulk-count').textContent(), '1 selected', 'the network incident stays ticked');
    assert.ok(await networkBox.isChecked());
    assert.ok(await page.locator('#alert-bulk-resolve').isHidden(), 'nothing left that Mark resolved can change');
    if (uid === 2 && await page.locator('#alert-bulk-ack').isHidden()) {
      assert.equal(await page.locator('#alert-bulk .alert-bulk-main').evaluate((n) => n.getBoundingClientRect().height), 0,
        'with both main choices hidden, their row takes no room');
    }

    // Pause: never sent to an alert that is already paused, so it cannot shorten a pause.
    if (fresh.workflow_ready && !networkPick.is_muted) {
      await openMore();
      await page.locator('#alert-bulk-minutes').selectOption('240');
      sentMany = await bulkPosts('workflow_mute', async () => {
        await page.locator('#alert-bulk-pause').click();
        await dialog.waitFor();
        assert.equal(await page.locator('#alert-confirm-title').textContent(), 'Pause notifications for 1 alert?');
        assert.equal(await page.locator('#alert-confirm-ok').textContent(), 'Pause for 4 hours');
        await page.locator('#alert-confirm-ok').click();
      }, 1);
      assert.equal(sentMany[0].minutes, '240'); assert.equal(sentMany[0].source, networkPick.workflow_source);
      assert.deepEqual(Object.keys(sentMany[0]).sort(), ['action', 'csrf', 'id', 'minutes', 'source']);
      await page.locator('.mp-toast').filter({ hasText: 'Notifications paused for 1 alert' }).waitFor();
    } else {
      assert.ok(await page.locator('#alert-bulk-mute').isHidden(), 'an alert already paused offers no pause');
      await page.locator('#alert-bulk-clear').click();
    }
    assert.ok(await bar.isHidden());
    assert.equal(await page.locator('#alerts-body .alert-pick:checked').count(), 0);
    assert.equal(await page.locator('#alert-bulk-live').textContent(), 'No alerts selected');

    // A plain no for an alert that then leaves the list is done only for Mark resolved. For "I'm on it" it is
    // listed as not changed, and the list stays under the bar although its row has gone, until Dismiss.
    const third = (await (await page.request.get(base + '/alerts_data.php?status=active')).json()).alerts
      .find((a) => a.resource_kind === 'agent' && a.status === 'open' && !a.is_ignored);
    assert.ok(third, 'a third open computer alert');
    await rowOf(third).locator('.alert-pick').check();
    await page.route('**/alerts_action.php', async (route) => {
      const sent = new URLSearchParams(route.request().postData() || '');
      if (sent.get('action') !== 'ack' || Number(sent.get('id')) !== Number(third.id)) return route.continue();
      sent.set('action', 'resolve');
      await route.fetch({ postData: sent.toString() });   // someone else closes it at that moment
      return route.fulfill({ json: { ok: false } });
    });
    sentMany = await bulkPosts('ack', async () => {
      await page.locator('#alert-bulk-ack').click();
      await dialog.waitFor();
      await page.locator('#alert-confirm-ok').click();
    }, 1);
    await page.unroute('**/alerts_action.php');
    assert.equal(Number(sentMany[0].id), Number(third.id));
    await page.locator('.mp-toast').filter({ hasText: '1 alert could not be changed. It is listed under the bar' }).waitFor();
    await rowOf(third).waitFor({ state: 'detached' });
    assert.ok(await bar.isVisible(), 'the list stays although its row is gone');
    assert.deepEqual(await page.locator('#alert-bulk-note .alert-bulk-failed li').allTextContents(), [nameOf(third) + ' (Milepost did not change it)']);
    assert.equal(await page.locator('#alert-bulk-count').textContent(), '0 selected');
    assert.equal(await page.locator('#alert-bulk-clear').textContent(), 'Dismiss');
    await page.locator('#alert-bulk-clear').click();
    assert.ok(await bar.isHidden(), 'Dismiss closes the list');

    // Select every row shown, then none: the header box on a wide screen, the bar's button on a phone.
    const pickable = await page.locator('#alerts-body .alert-pick').count();
    assert.ok(pickable > 2);
    if (uid === 1) {
      await page.locator('#alert-select-all').check();
    } else {
      assert.ok(await page.locator('#alert-select-all').isHidden(), 'the hidden column heads hold no hidden control');
      await page.locator('#alerts-body .alert-pick').first().check();
      assert.equal(await page.locator('#alert-bulk-all').textContent(), 'Select all ' + pickable + ' shown');
      await openMore();
      for (const control of await page.locator('#alert-bulk button:visible, #alert-bulk select:visible, #alerts-body .alert-select-label').all()) {
        const height = (await control.boundingBox()).height;
        assert.ok(height >= 44, 'phone bar control has a 44px target: ' + await control.evaluate((n) => n.outerHTML.slice(0, 120)) + ' is ' + height);
      }
      await page.locator('#alert-bulk-all').click();
    }
    assert.equal(await page.locator('#alerts-body .alert-pick:checked').count(), pickable);
    assert.equal(await page.locator('#alert-bulk-count').textContent(), pickable + ' selected');
    assert.ok(await page.locator('#alert-bulk-all').isHidden());
    // A filter unticks the rows it hides, so the bar never acts on an alert out of sight.
    await page.locator('#alert-search').fill('no-matching-computer-example');
    assert.ok(await bar.isHidden());
    await page.locator('#alert-filter-clear').click();
    assert.equal(await page.locator('#alerts-body .alert-pick:checked').count(), 0, 'cleared filters bring the rows back unticked');

    // Network incidents offer acknowledgement only; recovery remains determined by readings.
    const network = data.alerts.find((a) => a.resource_kind !== 'agent');
    assert.ok(network, 'network fixture exists');
    const networkRows = rows.filter({ has: page.locator('a[href="' + network.resource_url + '"]') });
    const networkRow = networkRows.first();
    await networkRow.locator('.attention-menu > summary').click();
    assert.equal(await networkRow.getByRole('button', { name: 'Mark resolved', exact: true }).count(), 0);
    await page.keyboard.press('Escape');
    assert.equal(await networkRow.locator('details.attention-menu[open]').count(), 0);
    const networkClient = new URL(network.resource_url, base).searchParams.get('id');
    const networkLoad = page.waitForResponse(isList(networkClient));
    await page.locator('#alert-client').selectOption(networkClient);
    await networkLoad;
    await networkRows.first().waitFor();
    assert.ok(await networkRows.count() > 0, 'the client filter retains this client network incident, from the server\'s list for that client');
    const backToAll = page.waitForResponse(isList(''));
    await page.locator('#alert-filter-clear').click();
    await backToAll;

    if (uid === 1) {
      await page.locator('#alert-settings-open').click();
      assert.ok(await page.locator('.seg-switched[data-section="rules"]').isVisible());
      await page.locator('#section-tabs [data-section="windows"]').click();
      assert.ok(await page.locator('#mw-list').isVisible());
      await page.locator('#section-tabs [data-section="alerts"]').click();
      assert.ok(await page.locator('#alerts-body').isVisible());
    } else {
      await page.locator('.alerts-explainer > summary').click();
      assert.ok(!(await page.locator('.alerts-explainer').textContent()).includes('config.php'));
      for (const control of await page.locator('.alert-triage-filters select, .alert-triage-filters input, .alert-actions > button').all()) {
        const height = (await control.boundingBox()).height;
        assert.ok(height >= 44, 'phone control has a 44px target: ' + await control.evaluate((n) => n.outerHTML) + ' is ' + height);
      }
    }
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling');
    await page.route('**/alerts_data.php?*', async (route) => {           // test: what one alert found has a page of its own
      const real = await route.fetch(); const data = await real.json();
      data.alerts[0].page_url = 'bitdefender_threat.php?client_id=1&incident=inc_1';
      await route.fulfill({ response: real, json: data });
    });
    await page.locator('[data-status="all"]').click();
    await page.locator('.alert-review-title a').first().waitFor();
    assert.deepEqual(await page.locator('.alert-review-title a').evaluateAll((all) => all.map((a) => a.getAttribute('href'))), ['bitdefender_threat.php?client_id=1&incident=inc_1'], 'its title leads there');
    await page.unroute('**/alerts_data.php?*');
    const beforeFailure = await rows.count();
    await page.route('**/alerts_data.php?*', (route) => route.fulfill({ status: 503, body: 'unavailable' }));
    await page.locator('[data-status="all"]').click();
    await page.locator('#alert-load-error').waitFor();
    assert.equal(await rows.count(), beforeFailure, 'a failed read keeps the previous rows with its warning');
    await page.unroute('**/alerts_data.php?*');
    await page.locator('#alert-retry').click();
    await page.locator('#alert-load-error').waitFor({ state: 'hidden' });
    await context.close();
  }
  assert.deepEqual(errors, []);
  console.log('PASS: Alerts filters, exact single-action payloads, ticked rows acting one request per alert, network recovery boundary, administrator settings, failure recovery, and phone layout.');
} finally {
  await browser?.close(); gallery.kill('SIGINT');
  await new Promise((r) => setTimeout(r, 800));
  try { gallery.kill(); } catch {}
}
