/**
 * Open alerts on this computer, in a real browser, against the real pages.
 *
 * The block at the top of the Activity panel (agent.php) and of the Activity tab on the Mac and Linux
 * page (native_device.php) lets a technician close an alert where the fix happens. This test drives it
 * end to end: the real agent.php, native_device.php, alerts_data.php and alerts_action.php, served by the
 * screens gallery's own server (portal/tests/screens_gallery.mjs --serve) over its seeded SQLite data.
 * Nothing is stubbed in the page; no outside host is contacted. Names in the data are made up. Where a
 * case needs an answer the server would not give by itself (a failure, markup in a title), the test
 * rewrites that one response on its way to the page and says so.
 *
 * What it proves:
 *   - a computer with two open alerts lists both, with plain titles, the status line and the right buttons;
 *   - the block asks the server for this computer's alerts only (agent_id), and a bad id is refused;
 *   - a link to one alert (#alert-<id>) brings that row into view and outlines it, for about two seconds;
 *     a link to the block (#open-alerts, #device-alerts) brings the block into view;
 *   - "I'm on it" records it and the row then says who is reviewing it; focus moves to the row's next button;
 *   - "Mark resolved" says "Marked resolved", the row leaves the block, the history shows it resolved, and
 *     focus moves to the next row, or to the heading under the block when the block empties;
 *   - a press the server does not accept reloads the list: "That did not save. Try again." when nothing
 *     changed, "Someone else already handled this." when the alert's state had changed;
 *   - a second read asked for while one is running still refreshes the history after a press;
 *   - when the alert list cannot be read the block says so, and recovers on Refresh;
 *   - a title or summary that contains markup is shown as text and runs nothing;
 *   - when the server counts more alerts than could be listed, the block says so;
 *   - with no open alert the block is not on the page at all, and the list is read only when Activity opens;
 *   - the Mac page shows the same block with the same words, and its buttons work the same way;
 *   - a phone gets 44px buttons and no sideways scrolling.
 *
 * Run: NODE_PATH=<dir>/node_modules node portal/tests/computer_alerts_browser_test.mjs
 * Port: MP_COMPUTER_ALERTS_PORT (default 18978).
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.MP_COMPUTER_ALERTS_PORT || 18978);
assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
const base = 'http://127.0.0.1:' + port;
const out = await mkdtemp(path.join(os.tmpdir(), 'mp-computer-alerts-'));
let browser, log = '';
const errors = [];

const gallery = spawn(process.execPath, [path.join(here, 'screens_gallery.mjs'), '--serve', '--out', out],
  { env: { ...process.env, MP_GALLERY_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
gallery.stdout.on('data', (v) => { log += v; });
gallery.stderr.on('data', (v) => { log += v; });

try {
  for (let i = 0; i < 600 && !/sign in:/.test(log); i++) await new Promise((r) => setTimeout(r, 200));
  assert.match(log, /sign in:/, 'the screens gallery server started: ' + log.slice(-800));
  browser = await chromium.launch({ headless: true });

  async function open(width) {
    const context = await browser.newContext({ viewport: { width, height: 900 } });
    const page = await context.newPage();
    page.on('pageerror', (e) => errors.push(width + ': ' + e.message));
    const posts = [];
    page.on('request', (r) => { if (r.method() === 'POST' && r.url().endsWith('/alerts_action.php')) posts.push(Object.fromEntries(new URLSearchParams(r.postData() || ''))); });
    await page.goto(base + '/__gallery_signin.php?uid=1');
    return { context, page, posts };
  }
  /** The computers the seed knows by name: read from All computers, so the test follows the data. */
  async function computerId(page, name) {
    await page.goto(base + '/computers.php');
    const href = await page.locator('a.cl-name').filter({ hasText: name }).first().getAttribute('href');
    return Number(/id=(\d+)/.exec(href)[1]);
  }
  const rows = (page) => page.locator('[data-open-alerts] .oa-row');
  const toastText = (page) => page.evaluate(() => [...document.querySelectorAll('.mp-toast')].map((n) => n.textContent.trim()).filter(Boolean).join(' | '));
  const focused = (page) => page.evaluate(() => { const a = document.activeElement; return a ? (a.textContent || '').trim() : ''; });
  const openActivity = async (page, id) => { await page.goto(base + '/agent.php?id=' + id + '&tab=timeline'); await page.locator('[data-tl-list] .ws-tl-item, [data-tl-status]').first().waitFor(); };

  // ---- a Windows computer with two open alerts: one open, one being reviewed
  {
    const { context, page, posts } = await open(1440);
    const server = await computerId(page, 'Practice server');
    const quiet = await computerId(page, 'Front desk 1');
    const asked = [];
    page.on('request', (r) => { if (r.url().includes('/alerts_data.php')) asked.push(r.url()); });

    await page.goto(base + '/agent.php?id=' + server + '&tab=timeline');
    await rows(page).first().waitFor();
    assert.equal(await rows(page).count(), 2, 'both open alerts are listed');
    assert.equal(await page.locator('[data-open-alerts] .oa-heading').first().textContent(), 'Open alerts on this computer');
    const first = rows(page).nth(0), second = rows(page).nth(1);
    assert.equal(await first.locator('.oa-title').textContent(), 'Storage space needs a check (C:)', 'a plain title, not the rule key');
    assert.equal(await first.locator('.oa-severity').textContent(), 'Urgent');
    assert.match(await first.locator('.oa-state').textContent(), /^Open, (nobody assigned|assigned to \S)/);
    assert.match(await first.locator('.oa-when').textContent(), /^Opened (today, |[A-Z][a-z]{2} \d)/);
    assert.deepEqual(await first.locator('.oa-actions > *').allTextContents(), ['Troubleshoot with Westy', "I'm on it", 'Mark resolved']);
    assert.equal(await second.locator('.oa-title').textContent(), 'Windows Update needs a check');
    assert.match(await second.locator('.oa-state').textContent(), /^Being reviewed/, 'an acknowledged alert says who is on it');
    assert.deepEqual(await second.locator('.oa-actions > *').allTextContents(), ['Troubleshoot with Westy', 'Mark resolved'], 'nothing to take on twice');
    assert.equal(await page.locator('[data-open-alerts] .btn-primary').count(), 1, 'one filled button in the block');
    assert.equal(await first.locator('.btn-primary').textContent(), 'Mark resolved', 'and it is Mark resolved on the first alert');
    assert.equal(await page.locator('.oa-note').textContent(), 'Resolving closes the alert after you have checked the computer. It does not change the computer.');
    assert.equal(await page.locator('[data-oa-more]').isVisible(), false, 'every alert is listed, so nothing says otherwise');
    const firstId = Number((await first.getAttribute('id')).replace('alert-', ''));
    assert.equal(await first.locator('.oa-actions a').getAttribute('href'), 'westy_diag.php?alert_id=' + firstId);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling at 1440');

    // the block asks for this computer's alerts only, and the server answers with only those
    assert.equal(asked.length, 1);
    assert.ok(asked[0].endsWith('/alerts_data.php?status=active&agent_id=' + server), 'the request names the computer: ' + asked[0]);
    const answer = await (await page.request.get(base + '/alerts_data.php?status=active&agent_id=' + server)).json();
    assert.equal(answer.agent_id, server);
    assert.equal(answer.alerts.length, 2); assert.ok(answer.alerts.every((a) => a.agent_id === server && a.resource_kind === 'agent'), 'only that computer, and no network alert');
    assert.equal(answer.agent_alert_total, 2, 'with how many it has in all');
    const everything = await (await page.request.get(base + '/alerts_data.php?status=active')).json();
    assert.ok(everything.alerts.length > 2 && everything.agent_id === null && everything.agent_alert_total === null, 'without agent_id the list is the whole workspace, as before');
    for (const bad of ['0', '-1', 'abc', '1.5', server + ' OR 1=1']) {
      assert.equal((await page.request.get(base + '/alerts_data.php?status=active&agent_id=' + encodeURIComponent(bad))).status(), 400, 'agent_id=' + bad + ' is refused');
    }
    assert.deepEqual((await (await page.request.get(base + '/alerts_data.php?status=active&agent_id=99999999')).json()).alerts, [], 'a computer that is not in this workspace has no alerts');

    // a link to one alert brings its row into view and outlines it, briefly
    await page.goto(base + '/computers.php');
    await page.goto(base + '/agent.php?id=' + server + '&tab=timeline#alert-' + firstId);
    await page.locator('#alert-' + firstId + '.is-target').waitFor();
    assert.ok(await page.locator('#alert-' + firstId).evaluate((el) => { const r = el.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }), 'the row is in view');
    await page.locator('#alert-' + firstId + ':not(.is-target)').waitFor({ timeout: 6000 });

    // "I'm on it": the Alerts page's own request; the row then says who is on it; focus goes to its next button
    await page.locator('#alert-' + firstId).getByRole('button', { name: "I'm on it", exact: true }).click();
    await page.locator('#alert-' + firstId + ' .oa-state', { hasText: 'Being reviewed' }).waitFor();
    assert.deepEqual(Object.keys(posts[0]).sort(), ['action', 'csrf', 'id']);
    assert.equal(posts[0].action, 'ack'); assert.equal(Number(posts[0].id), firstId); assert.ok(posts[0].csrf.length >= 16);
    assert.equal(await page.locator('#alert-' + firstId).getByRole('button', { name: "I'm on it", exact: true }).count(), 0);
    assert.match(await toastText(page), /you're on it/i);
    assert.equal(await page.locator('.mp-toast').getAttribute('role'), 'status', 'the toast is a polite live region');
    assert.equal(await focused(page), 'Mark resolved', 'focus is on the same row\'s next control');
    assert.ok(await page.evaluate((id) => document.getElementById('alert-' + id).contains(document.activeElement), firstId));

    // "Mark resolved": the toast, the row leaves the block, the history shows it resolved, focus goes to the next row
    await page.locator('#alert-' + firstId).getByRole('button', { name: 'Mark resolved', exact: true }).click();
    await page.locator('#alert-' + firstId).waitFor({ state: 'detached' });
    assert.equal(posts[1].action, 'resolve'); assert.equal(Number(posts[1].id), firstId);
    assert.match(await toastText(page), /Marked resolved/);
    assert.equal(await rows(page).count(), 1, 'one open alert is left');
    assert.equal(await rows(page).first().locator('.btn-primary').textContent(), 'Mark resolved', 'the filled button moves to the alert that is now first');
    assert.ok(await rows(page).first().evaluate((el) => el.contains(document.activeElement)), 'focus is in the row that took its place');
    assert.equal(await focused(page), 'Mark resolved');
    await page.locator('[data-tl-list] .ws-tl-item', { hasText: 'Resolved' }).first().waitFor();

    // the second one too: with none left the block is gone, focus is on the heading under it, and a reload agrees
    await rows(page).first().getByRole('button', { name: 'Mark resolved', exact: true }).click();
    await page.locator('[data-open-alerts]').waitFor({ state: 'hidden' });
    assert.equal(await focused(page), 'History', 'focus is on the History heading when the block empties');
    assert.equal(await page.locator('[data-oa-after]').getAttribute('tabindex'), '-1');
    await page.reload();
    await page.locator('[data-tl-list] .ws-tl-item').first().waitFor();
    assert.equal(await page.locator('[data-open-alerts]').isVisible(), false, 'no open alerts: no block');

    // a computer that never had an open alert: no block
    await page.goto(base + '/agent.php?id=' + quiet + '&tab=timeline');
    await page.locator('[data-tl-list] .ws-tl-item').first().waitFor();
    assert.equal(await page.locator('[data-open-alerts]').isVisible(), false);
    assert.equal(await page.getByText('Open alerts on this computer').isVisible(), false);

    // the Overview is not where the block lives, and the page does not ask for alerts until Activity opens
    asked.length = 0;
    await page.goto(base + '/agent.php?id=' + quiet);
    await page.waitForLoadState('networkidle');
    assert.equal(asked.length, 0, 'the alert list is read only when the Activity panel opens');
    await page.getByRole('tab', { name: 'Activity', exact: true }).click();
    await page.locator('[data-tl-list] .ws-tl-item').first().waitFor();
    assert.equal(asked.length, 1, 'and once when it does');
    await context.close();
  }

  // ---- when a press is not accepted, when the list cannot be read, and what is never trusted
  {
    const { context, page, posts } = await open(1440);
    const render = await computerId(page, 'Render node');
    const fileServer = await computerId(page, 'File server');
    const lab = await computerId(page, 'Lab analyzer PC');
    const cad = await computerId(page, 'CAD 4');
    const partner = await computerId(page, 'Partner — L. Brandt');

    // a press the server does not accept, with nothing changed: say so, read the list again, keep the button
    await openActivity(page, render);
    await rows(page).first().waitFor();
    const renderId = Number((await rows(page).first().getAttribute('id')).replace('alert-', ''));
    const reads = [];
    page.on('request', (r) => { if (r.url().includes('/alerts_data.php')) reads.push(r.url()); });
    await page.route('**/alerts_action.php', (route) => route.fulfill({ contentType: 'application/json', body: '{"ok":false}' }));   // test: the server declines
    await rows(page).first().getByRole('button', { name: "I'm on it", exact: true }).click();
    await page.locator('.mp-toast', { hasText: 'That did not save. Try again.' }).waitFor();
    assert.equal(reads.length, 1, 'the list is read again after a press that was not accepted');
    assert.equal(await rows(page).count(), 1);
    assert.equal(await rows(page).first().getByRole('button', { name: "I'm on it", exact: true }).isEnabled(), true, 'the button can be pressed again');
    assert.equal(await focused(page), "I'm on it", 'and focus is back on it');
    await page.unroute('**/alerts_action.php');

    // someone else got there first: the stale row is pressed, the server changes nothing, the block says why
    const csrf = await page.locator('[data-open-alerts]').getAttribute('data-csrf');
    const elsewhere = await page.request.post(base + '/alerts_action.php', { form: { action: 'resolve', id: String(renderId), csrf } });
    assert.equal((await elsewhere.json()).ok, true, 'another technician resolves it');
    await rows(page).first().getByRole('button', { name: "I'm on it", exact: true }).click();
    await page.locator('.mp-toast', { hasText: 'Someone else already handled this.' }).waitFor();
    await page.locator('[data-open-alerts]').waitFor({ state: 'hidden' });
    assert.equal(await focused(page), 'History', 'the row is gone, so focus goes to the heading under the block');
    assert.equal(posts.at(-1).action, 'ack', 'the press itself was the ordinary request');

    // the alert list cannot be read: the block says so, and Refresh brings it back
    await page.route('**/alerts_data.php*', (route) => route.fulfill({ status: 500, contentType: 'text/plain', body: 'unavailable' }));   // test: the list is down
    await openActivity(page, fileServer);
    await page.locator('[data-oa-problem]').waitFor();
    assert.equal((await page.locator('[data-oa-problem]').textContent()).trim(), 'Open alerts could not be read just now. View alerts');
    assert.equal(await page.locator('[data-oa-problem] a').getAttribute('href'), 'alerts.php');
    assert.equal(await rows(page).count(), 0);
    await page.unroute('**/alerts_data.php*');
    await page.locator('[data-tl-refresh]').click();
    await rows(page).first().waitFor();
    assert.equal(await page.locator('[data-oa-problem]').isVisible(), false, 'a good read takes the line away');

    // a title, summary or detail that contains markup is shown as text and runs nothing
    const nasty = '<img src=x onerror="window.__oaRan=1"><b>bold</b> <script>window.__oaRan=2</script>';
    await page.route('**/alerts_data.php*', async (route) => {            // test: the same answer with markup in its text
      const real = await route.fetch(); const data = await real.json();
      for (const a of data.alerts) { a.display_title = nasty; a.display_summary = nasty; a.technical_detail = nasty; a.acked_by = nasty; a.status = 'acked'; }
      data.alerts[0].page_url = 'bitdefender_threat.php?client_id=1&incident=inc_1';   // what this alert found has a page of its own
      data.agent_alert_total = data.alerts.length + 2;                    // and the server counting two more than it could list
      await route.fulfill({ response: real, json: data });
    });
    await openActivity(page, lab);
    await rows(page).first().waitFor();
    assert.equal(await rows(page).first().locator('.oa-title').textContent(), nasty, 'the title is the text as sent');
    assert.equal(await rows(page).first().locator('.oa-summary').textContent(), nasty);
    assert.equal(await rows(page).first().locator('.oa-state').textContent(), 'Being reviewed by ' + nasty);
    assert.equal(await page.locator('[data-open-alerts] img, [data-open-alerts] b, [data-open-alerts] script').count(), 0, 'no element was made from it');
    assert.equal(await page.evaluate(() => window.__oaRan), undefined, 'and nothing ran');
    assert.deepEqual(await page.locator('[data-open-alerts] a', { hasText: 'Open threat' }).evaluateAll((all) => all.map((a) => a.getAttribute('href'))),
      ['bitdefender_threat.php?client_id=1&incident=inc_1'], 'only the alert with a page of its own leads to it');
    // the server counts more than could be listed: the block says so
    assert.equal((await page.locator('[data-oa-more]').textContent()).trim(), 'Not every open alert could be listed. View alerts');
    assert.equal(await page.locator('[data-oa-more]').isVisible(), true);
    assert.equal(await page.locator('[data-oa-more] a').getAttribute('href'), 'alerts.php');
    await page.unroute('**/alerts_data.php*');

    // a press that lands while a read is still out: the history is read again all the same
    await openActivity(page, cad);
    await rows(page).first().waitFor();
    const feed = [];
    page.on('request', (r) => { if (r.url().includes('/agent_timeline.php')) feed.push(r.url()); });
    let release; const held = new Promise((r) => { release = r; });
    await page.route('**/alerts_data.php*', async (route) => { await held; await route.continue(); });   // test: a slow read
    await page.locator('[data-tl-refresh]').click();                                                       // one read is now out (and one history read)
    const action = page.waitForResponse((r) => r.url().endsWith('/alerts_action.php'));
    await rows(page).first().getByRole('button', { name: "I'm on it", exact: true }).click();
    await action;
    const before = feed.length;
    release();
    await rows(page).first().locator('.oa-state', { hasText: 'Being reviewed' }).waitFor();
    for (let i = 0; i < 50 && feed.length <= before; i++) await page.waitForTimeout(100);
    assert.ok(feed.length > before, 'the history was read again after the queued read: ' + before + ' then ' + feed.length);
    assert.equal(await focused(page), 'Mark resolved');
    await page.unroute('**/alerts_data.php*');

    // the Overview's attention row opens Activity at the block
    await page.goto(base + '/agent.php?id=' + partner);
    const link = page.locator('.ep-attention-row a.ep-button', { hasText: 'View alerts' });
    assert.equal(await link.getAttribute('href'), 'agent.php?id=' + partner + '&tab=timeline#open-alerts');
    await link.click();
    await rows(page).first().waitFor();
    assert.ok(await page.locator('#open-alerts').evaluate((el) => { const r = el.getBoundingClientRect(); return r.top >= 0 && r.top < innerHeight; }), 'the block is in view');
    await context.close();
  }

  // ---- the Mac page: the same block, words and actions; on a phone
  {
    const { context, page, posts } = await open(390);
    const mac = await computerId(page, "Dr. Patel's laptop");
    // the Overview's "View alerts" points at #device-alerts (pinned in tests/repo). The block is hidden until it
    // has a row, so the browser cannot go there by itself: it is brought into view after it renders.
    await page.goto(base + '/native_device.php?id=' + mac + '&tab=activity#device-alerts');
    await rows(page).first().waitFor();
    assert.ok(await page.locator('#device-alerts').evaluate((el) => { const r = el.getBoundingClientRect(); return r.top >= 0 && r.top < innerHeight; }), 'the block is in view on the Mac page');
    assert.equal(await page.locator('[data-open-alerts] h2').textContent(), 'Open alerts on this computer');
    assert.equal(await rows(page).count(), 1);
    assert.equal(await rows(page).first().locator('.oa-state').textContent(), 'Open, nobody assigned');
    assert.deepEqual(await rows(page).first().locator('.oa-actions > *').allTextContents(), ['Troubleshoot with Westy', "I'm on it", 'Mark resolved']);
    assert.equal(await page.locator('.oa-note').textContent(), 'Resolving closes the alert after you have checked the computer. It does not change the computer.');
    assert.equal(await page.getByText('Monitoring alerts').count(), 0, 'the old list without actions is gone');
    for (const b of await rows(page).first().locator('.oa-actions > *').all()) assert.ok((await b.boundingBox()).height >= 44, 'a 44px target on a phone');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling on a phone');
    const tabs = await page.locator('nav.cp-tabs a').evaluateAll((list) => list.map((a) => { const r = a.getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth + 1; }));
    assert.ok(tabs.length === 5 && tabs.every(Boolean), 'every section tab, the same five as on Windows, is inside the screen');
    // the history under the block is the Windows page's: the alert is in it, open
    const history = page.locator('[data-tl-list] .ws-tl-item');
    await history.first().waitFor();
    assert.ok(await page.locator('#device-alerts').evaluate((block) => Boolean(block.compareDocumentPosition(document.querySelector('[data-timeline]')) & Node.DOCUMENT_POSITION_FOLLOWING)), 'the history is under the block');
    await history.filter({ hasText: 'Open' }).filter({ has: page.locator('.ws-tl-name', { hasText: /^Alert$/ }) }).first().waitFor();
    const reread = page.waitForResponse((r) => r.url().includes('/agent_timeline.php'));
    await rows(page).first().getByRole('button', { name: 'Mark resolved', exact: true }).click();
    await page.locator('[data-open-alerts]').waitFor({ state: 'hidden' });
    assert.equal(posts[0].action, 'resolve');
    assert.equal(await focused(page), 'Activity', 'focus is on the heading under the block when it empties');
    await reread;
    await history.filter({ hasText: 'Resolved' }).first().waitFor();   // read again, it shows the alert resolved
    await context.close();
  }

  assert.deepEqual(errors, []);
  console.log('PASS: open alerts on the computer page and the Mac page: two alerts with plain titles and status lines; the server is asked for this computer only and refuses a bad id; links outline a row and bring the block into view; "I\'m on it" and "Mark resolved" post what the Alerts page posts; focus follows each press; a declined press reloads and says why; a queued read still refreshes the history; an unreadable list says so and recovers; markup in text is shown as text; a count above the rows is said; no block with no alert; 44px buttons and no sideways scroll on a phone.');
} finally {
  await browser?.close();
  gallery.kill('SIGINT');
  await new Promise((r) => setTimeout(r, 800));
  try { gallery.kill(); } catch {}
  await rm(out, { recursive: true, force: true }).catch(() => {});
}
