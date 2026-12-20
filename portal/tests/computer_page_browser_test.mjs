/**
 * The computer page (agent.php) in a real browser, against the real page: the action bar by state, the
 * facts under the name, and five tabs over the same eight panels.
 *
 * Served by the screens gallery's own server (portal/tests/screens_gallery.mjs --serve) over its seeded
 * SQLite data. Nothing is stubbed in the page; no outside host is contacted. Names in the data are made
 * up. Live response cases cover a known reading, a refused watch and the return of the empty disk
 * message after refresh.
 *
 * What it proves:
 *   - five tabs, named Overview, Updates and software, Run, Activity, Details; Run shows tools, a command,
 *     a saved script and recent commands, in that order; Details ends with the performance chart;
 *   - a link from before the five tabs (?tab=console, scripts, actions, performance) opens the right tab
 *     with its section in view, and a tab the page does not know falls back to Overview;
 *   - the bar by state: Connect is the only filled button when remote access is ready; when it is not,
 *     nothing is filled and one callout under the name says why, with the next step; offline shows Wake
 *     and neither Run a tool nor Restart; a computer that has not reported shows neither;
 *   - Restart opens the command form with Restart chosen and sends nothing; a menu entry opens a section
 *     and sends nothing; the menus close on Escape and on a click elsewhere;
 *   - a technician sees no Files, no Restart, no command or saved-script entry, no repair link, and "Rename" where
 *     an administrator sees "Rename or move" and "Remove this computer";
 *   - the facts under the name, and that a live reading updates "Up for" and "Signed in" there;
 *   - a form on a panel under Run or Details still returns to its own panel;
 *   - Connect (remote.php): the Open RustDesk button first, a line that says which computer it is, the ID and
 *     the covered password, and the viewer set-up help behind one line; a computer that is not ready gets the
 *     reasons and no ID, password or launch link;
 *   - one freshness line ("Based on reports received by 2:15 pm.") on Home, Needs attention, Alerts and the
 *     Health board, on the person's own clock, with no other hedge; a read that fails says so;
 *   - Activity: rows under a heading for each day, each with the clock time it happened and its state in
 *     words, with no icon column; a filter that narrows what has been read and what "Show earlier" reads
 *     next; a line that says so when nothing of a kind has been read yet, and when nothing has happened;
 *   - a phone gets two columns of 44px buttons, short tab names that all fit, and no sideways scrolling.
 *
 * Run: NODE_PATH=<dir>/node_modules node portal/tests/computer_page_browser_test.mjs
 * Port: MP_COMPUTER_PAGE_PORT (default 18979).
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.MP_COMPUTER_PAGE_PORT || 18979);
assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
const base = 'http://127.0.0.1:' + port;
const out = await mkdtemp(path.join(os.tmpdir(), 'mp-computer-page-'));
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

  async function open(width, uid, options = {}) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, ...options });
    const page = await context.newPage();
    page.on('pageerror', (e) => errors.push(width + ': ' + e.message));
    const posts = [];
    page.on('request', (r) => { if (r.method() === 'POST') posts.push(r.url()); });
    await page.goto(base + '/__gallery_signin.php?uid=' + uid);
    return { context, page, posts };
  }
  async function computerId(page, name) {
    await page.goto(base + '/computers.php');
    const href = await page.locator('a.cl-name').filter({ hasText: name }).first().getAttribute('href');
    return Number(/id=(\d+)/.exec(href)[1]);
  }
  const texts = (locator) => locator.evaluateAll((list) => list.map((n) => n.innerText.replace(/\s+/g, ' ').trim()));
  const tabs = (page) => texts(page.locator('.ws-tabs [role=tab]'));
  const selected = (page) => page.locator('.ws-tabs [role=tab][aria-selected=true]').innerText();
  const shownPanels = (page) => page.locator('.ws-panel.active').evaluateAll((list) => list.map((n) => n.getAttribute('data-ws-panel')));
  const bar = (page) => texts(page.locator('.cp-actions > a, .cp-actions > button, .cp-actions > form button, .cp-actions > details > summary'));
  const filled = (page) => texts(page.locator('.cp-actions .ep-button-primary, .cp-actions > .btn-primary'));
  const inView = (page, css) => page.locator(css).first().evaluate((el) => { const r = el.getBoundingClientRect(); return r.top >= -1 && r.top < innerHeight; });
  const facts = (page) => page.locator('.cp-facts > div').evaluateAll((list) => Object.fromEntries(list.map((d) => [d.querySelector('dt').textContent.trim(), d.querySelector('dd').innerText.trim()])));
  // a menu's entries, whether or not it is open (textContent: a closed menu has no rendered text)
  const menuItems = (page, label) => page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: label }) }).locator(':scope > div :is(a, button)')
    .evaluateAll((list) => list.map((n) => n.textContent.replace(/\s+/g, ' ').trim()));

  // ---- an administrator, a Windows computer that is online and whose remote access is not ready
  {
    const { context, page, posts } = await open(1440, 1);
    const front = await computerId(page, 'Front desk 1');
    const ready = await computerId(page, 'Office manager');
    const offline = await computerId(page, 'Operatory 2');
    const never = await computerId(page, 'Spare front-desk PC');
    const url = base + '/agent.php?id=' + front;

    await page.goto(url);
    assert.deepEqual(await tabs(page), ['Overview', 'Updates and software', 'Run', 'Activity', 'Details'], 'five tabs');
    assert.equal(await selected(page), 'Overview');
    assert.deepEqual(await shownPanels(page), ['overview']);
    assert.equal(await page.locator('[data-ws-panel]').count(), 9, 'the eight panels and recent commands are all on the page');

    // the facts under the name
    const f = await facts(page);
    assert.deepEqual(Object.keys(f), ['Signed in', 'Client', 'System', 'Address', 'Up for', 'Last report', 'Agent']);
    assert.equal(f['Signed in'], 'maria.lopez'); assert.equal(f['Client'], 'Cedar Ridge Dental');
    assert.match(f['System'], /^Microsoft Windows 11/); assert.match(f['Address'], /^\d+\.\d+\.\d+\.\d+$/); assert.match(f['Agent'], /^\d+\.\d+/);
    assert.equal(await page.locator('.cp-facts dd a').getAttribute('href'), await page.locator('.mp-crumbs a').nth(1).getAttribute('href'), 'the client fact links to the client');
    assert.equal(await page.locator('.cp-head p:not(.cp-head-note)').count(), 0, 'no line of facts joined by dots under the name');
    assert.equal(await page.locator('[data-metric="uptime"]').count(), 1); assert.equal(await page.locator('[data-metric="user"]').count(), 1);

    // the bar: nothing filled when remote access is not ready; the callout carries the next step
    assert.deepEqual(await bar(page), ['Set up remote access', 'Run a tool', 'Restart', 'More actions']);
    assert.deepEqual(await filled(page), [], 'nothing in the bar is filled');
    const callout = page.locator('.cp-callout');
    assert.equal(await callout.locator('.cp-callout-title').innerText(), "Remote access isn't ready on this computer");
    assert.ok(await callout.locator(':scope > div > ul > li').count() <= 3, 'at most three reasons in view');
    assert.equal(await callout.locator('a', { hasText: 'See how to fix it' }).getAttribute('href'), 'remote.php?id=' + front);
    if (await callout.locator('details').count()) {
      assert.match(await callout.locator('summary').innerText(), /^\d+ more reasons?$/);
      assert.equal(await callout.locator('details li').first().isVisible(), false);
      await callout.locator('summary').click();
      assert.equal(await callout.locator('details li').first().isVisible(), true, 'the rest of the reasons open in place');
    }
    assert.equal(await page.getByText('Windows Remote In is withheld').count(), 0);

    // Right now: three readings; rates behind one line
    assert.equal(await page.locator('.mp-live h3').evaluate((h) => h.firstChild.textContent.trim()), 'Right now');
    assert.deepEqual(await texts(page.locator('.cp-now .mp-tile-label')), ['Processor used', 'Memory used', 'Disks']);
    assert.equal(await page.locator('.cp-rates [data-rate]').first().isVisible(), false);
    await page.locator('.cp-rates > summary').click();
    assert.deepEqual(await texts(page.locator('.cp-rates .mp-tile-label')), ['Disk read', 'Disk write', 'Download', 'Upload']);

    // Run: tools, a command, a saved script, recent commands, in that order
    await page.getByRole('tab', { name: 'Run', exact: true }).click();
    assert.deepEqual(await shownPanels(page), ['actions', 'console', 'scripts', 'recent']);
    assert.match(page.url(), /[?&]tab=actions(&|$)/, 'the address keeps a key the page allows');
    const runHeads = await texts(page.locator('.ws-panel.active .card > h3, .ws-panel.active .card > .card-head > h3'));
    const order = ['Tools', 'Run a command', 'Run a saved script', 'Recent commands'].map((h) => runHeads.indexOf(h));
    assert.ok(order.every((at, i) => at >= 0 && (i === 0 || at > order[i - 1])), 'Run reads in order: ' + runHeads.join(' | '));
    assert.equal(await page.locator('#ws-panel-console form input[name=tab]').getAttribute('value'), 'console', 'the command form returns to its own panel');
    assert.equal(await page.locator('#ws-panel-scripts form input[name=tab]').getAttribute('value'), 'scripts');

    // Details: the record, then the chart
    await page.getByRole('tab', { name: 'Details', exact: true }).click();
    assert.deepEqual(await shownPanels(page), ['details', 'performance']);
    const detailHeads = await texts(page.locator('.ws-panel.active .card > h3'));
    assert.ok(detailHeads.indexOf('Computer details') === 0 && detailHeads.some((h) => /^Performance/.test(h)), 'Details: ' + detailHeads.join(' | '));
    assert.equal(await page.locator('#rename input[name=tab]').getAttribute('value'), 'details');
    assert.equal(await page.locator('#ws-panel-details .alert', { hasText: 'withheld.' }).count(), 0, 'the reasons are no longer repeated inside Computer details');

    // links from before the five tabs
    for (const [key, tab, target] of [['console', 'Run', '#ws-panel-console'], ['scripts', 'Run', '#ws-panel-scripts'], ['actions', 'Run', '#ws-panel-actions'], ['performance', 'Details', '#ws-panel-performance'], ['software', 'Updates and software', '#ws-panel-software'], ['timeline', 'Activity', '#ws-panel-timeline'], ['details', 'Details', '#ws-panel-details']]) {
      await page.goto(url + '&tab=' + key);
      assert.equal(await selected(page), tab, '?tab=' + key + ' opens ' + tab);
      assert.equal(await page.locator(target).isVisible(), true);
      if (['console', 'scripts', 'performance'].includes(key)) assert.ok(await inView(page, target), '?tab=' + key + ' lands on its section');
    }
    await page.goto(url + '&tab=nonsense%22%3E');
    assert.equal(await selected(page), 'Overview', 'a tab the page does not know is Overview');

    // Restart: opens the command form with Restart chosen; nothing is sent
    await page.goto(url);
    posts.length = 0;
    await page.locator('.cp-actions a', { hasText: 'Restart' }).click();
    assert.equal(await selected(page), 'Run');
    assert.equal(await page.locator('#job_type').inputValue(), 'restart');
    assert.equal(await page.locator('#payload_wrap').isVisible(), false, 'no command box for a restart');
    assert.ok(await inView(page, '#ws-panel-console'));
    assert.equal(await page.evaluate(() => document.activeElement.id), 'job_type', 'focus is on the choice');
    assert.deepEqual(posts, [], 'nothing was sent');

    // Run a tool: entries open a section; Escape and a click elsewhere close the menu
    await page.goto(url);
    const runMenu = page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: 'Run a tool' }) });
    await runMenu.locator('summary').click();
    assert.equal(await runMenu.evaluate((d) => d.open), true);
    await page.locator('[data-cp-tools] button').first().waitFor();
    const items = await menuItems(page, 'Run a tool');
    assert.deepEqual(items.slice(-2), ['Run a command', 'Run a saved script'], 'an administrator can open the two forms: ' + items.join(' | '));
    assert.ok(items.includes('Sign out the current person') && items.includes('Disk space') && items.includes('All tools'), 'and sees every tool, an administrator-only one among them');
    await page.keyboard.press('Escape');
    assert.equal(await runMenu.evaluate((d) => d.open), false, 'Escape closes it');
    assert.equal(await page.evaluate(() => document.activeElement.textContent.trim()), 'Run a tool', 'and focus is back on its button');
    await runMenu.locator('summary').click();
    await page.locator('.cp-facts').click();
    assert.equal(await runMenu.evaluate((d) => d.open), false, 'a click elsewhere closes it');
    // one menu open at a time, however quickly the second is pressed after the first: both presses land
    // before either menu's "toggle" event has run, which is when the old code closed the wrong one
    const moreMenu = page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: 'More actions' }) });
    await page.evaluate(() => {
      const summaries = [...document.querySelectorAll('.cp-actions > details > summary')];
      summaries.find((s) => s.textContent.includes('Run a tool')).click();
      summaries.find((s) => s.textContent.includes('More actions')).click();
    });
    await page.evaluate(() => new Promise((done) => setTimeout(done, 50)));   // the menus' own events have run
    assert.equal(await runMenu.evaluate((d) => d.open), false, 'one menu open at a time');
    assert.equal(await moreMenu.evaluate((d) => d.open), true, 'the one pressed last is open');
    await page.keyboard.press('Escape');
    assert.equal(await moreMenu.evaluate((d) => d.open), false, 'Escape closes it');
    await runMenu.locator('summary').click();
    await moreMenu.locator('summary').click();
    assert.equal(await runMenu.evaluate((d) => d.open), false, 'two clicks: the first menu closes');
    assert.equal(await moreMenu.evaluate((d) => d.open), true, 'and the second stays open');
    await page.keyboard.press('Escape');
    await runMenu.locator('summary').click();
    await runMenu.locator('a', { hasText: 'Run a saved script' }).click();
    assert.equal(await selected(page), 'Run'); assert.ok(await inView(page, '#ws-panel-scripts'));
    assert.equal(await runMenu.evaluate((d) => d.open), false);
    assert.match(page.url(), /[?&]tab=scripts(&|$)/);

    // Files comes before the two record actions on a Windows computer.
    const more = page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: 'More actions' }) });
    assert.deepEqual(await menuItems(page, 'More actions'), ['Files', 'Rename or move', 'Remove this computer']);
    await more.locator('summary').click();
    await more.locator('a', { hasText: 'Rename or move' }).click();
    assert.equal(await selected(page), 'Details');
    assert.equal(await page.locator('#rename input[name=display_name]').isVisible(), true, 'the form is open');
    assert.ok(await page.evaluate(() => document.getElementById('rename').contains(document.activeElement)), 'and has focus');
    await more.locator('summary').click();
    await more.locator('a', { hasText: 'Remove this computer' }).click();
    assert.equal(await page.locator('#remove-computer').evaluate((d) => d.open), true);
    assert.deepEqual(posts, [], 'no menu entry sent anything');

    // a live reading updates the facts under the name (test: one reading with a known uptime and name)
    await page.route('**/agent_live.php*', async (route) => {
      const real = await route.fetch(); let data;
      try { data = await real.json(); } catch { return route.fulfill({ response: real }); }
      data.uptime_secs = 90061; data.logged_user = 'test.person';
      const volume = { drive: 'C:', label: '<img id=volume-marker>', filesystem: 'NTFS', kind: 'fixed',
        used_pct: 100, free_gb: 0, size_gb: 128, live: true, as_of: '2026-12-19 12:00:00' };
      data.volumes = [volume, { ...volume, drive: '/Volumes/My Data é', label: '', filesystem: 'APFS',
        free_gb: 12, size_gb: null, used_pct: null, live: false },
        ...Array.from({ length: 30 }, (_, i) => ({ ...volume, drive: '/disk' + i, label: '', used_pct: 75, free_gb: 32 }))];
      data.volumes_more = 8;
      await route.fulfill({ response: real, json: data });
    });
    await page.goto(url);
    await page.locator('.cp-facts [data-metric="uptime"]', { hasText: '1d 1h' }).waitFor({ timeout: 30000 });
    assert.equal(await page.locator('.cp-facts [data-metric="user"]').innerText(), 'test.person');
    const disks = page.locator('[data-tile="disks"]');
    const volumes = disks.locator('.mp-vol');
    assert.equal(await volumes.count(), 32);
    assert.match(await disks.innerText(), /and 8 more/i);
    assert.match(await volumes.first().innerText(), /<img id=volume-marker>/);
    assert.equal(await disks.locator('img').count(), 0);
    assert.ok(await volumes.first().locator('.is-full').isVisible());
    assert.ok(await volumes.nth(2).locator('.is-high').isVisible());
    const partial = await volumes.nth(1).innerText();
    assert.match(partial, /\/Volumes\/My Data é/);
    assert.match(partial, /12(?:\.0+)? GB free/);
    assert.match(partial, /as of /i);
    assert.doesNotMatch(partial, /NaN|undefined|null|free of/);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'many disks fit the page');
    await page.unroute('**/agent_live.php*');

    // An unassigned computer has disk readings on the page but its first live watch returns 404.
    // Wait for that viewer's release so a pagehide from the previous visit cannot satisfy the check.
    let refusedViewer;
    await page.route('**/agent_live.php*', (route) => {
      const params = new URL(route.request().url()).searchParams;
      if (params.get('watch') === '1') refusedViewer = params.get('viewer');
      return route.fulfill({ status: 404, json: { ok: false, error: 'Not found' } });
    });
    const released = page.waitForRequest((req) => {
      const u = new URL(req.url());
      return refusedViewer && u.pathname.endsWith('/agent_live.php') && u.searchParams.get('watch') === '0'
        && u.searchParams.get('viewer') === refusedViewer && u.searchParams.get('id') === String(front);
    });
    const initialPage = await page.goto(url);
    await released;
    const renderedDisks = await page.evaluate((html) => new DOMParser().parseFromString(html, 'text/html')
      .querySelector('[data-tile="disks"]').textContent.trim(), await initialPage.text());
    assert.match(renderedDisks, /C:/);
    assert.equal((await disks.textContent()).trim(), renderedDisks, 'a refused watch keeps the server-rendered disks');
    await page.unroute('**/agent_live.php*');

    // remote access ready: Connect is the one filled button, and there is no callout
    await page.goto(base + '/agent.php?id=' + ready);
    assert.deepEqual(await filled(page), ['Connect']);
    assert.equal((await bar(page))[0], 'Connect');
    assert.equal(await page.locator('.cp-actions a', { hasText: 'Connect' }).getAttribute('href'), 'remote.php?id=' + ready);
    assert.equal(await page.locator('.cp-callout').count(), 0);

    // the RustDesk service stops and starts again: a refresh reads the latest report each time
    const service = (state) => {
      const copy = /serving (.+?) at http:\/\//.exec(log);
      assert.ok(copy, 'the gallery says where its copy is');
      const run = spawnSync('php', ['-r', `$p = new PDO('sqlite:' . $argv[1]); $p->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $s = json_decode($p->query('SELECT rustdesk_status_json FROM agents WHERE id = ' . (int)$argv[2])->fetchColumn(), true);
        $s['service'] = $argv[3];
        $p->prepare('UPDATE agents SET rustdesk_status_json = ? WHERE id = ?')->execute([json_encode($s), (int)$argv[2]]);`,
        '--', path.join(copy[1], 'data', 'full.sqlite'), String(ready), state], { encoding: 'utf8' });
      assert.equal(run.status, 0, 'gallery database: ' + run.stdout + run.stderr);
    };
    service('stopped');
    await page.reload();
    assert.deepEqual(await filled(page), [], 'RustDesk stopped: Connect is gone after a refresh');
    assert.match(await page.locator('.cp-callout').innerText(), /RustDesk Windows service is not running/);
    service('running');
    await page.reload();
    assert.deepEqual(await filled(page), ['Connect'], 'RustDesk running: Connect is back after a refresh');
    assert.equal(await page.locator('.cp-callout').count(), 0);

    // offline: Wake, as one click; nothing that needs the computer to be on; no callout; when it was last seen
    await page.goto(base + '/agent.php?id=' + offline);
    const offBar = await bar(page);
    assert.ok(offBar.includes('Wake') && offBar.includes('Set up remote access') && offBar.includes('More actions'), 'offline bar: ' + offBar.join(' | '));
    assert.ok(!offBar.includes('Run a tool') && !offBar.includes('Restart'));
    assert.deepEqual(await filled(page), ['Wake']);
    assert.equal(await page.locator('.cp-actions form input[name=action]').getAttribute('value'), 'wol_send');
    // offline, the reasons remote access is not ready still apply: they are said here too, not left for another page
    assert.equal(await page.locator('.cp-callout .cp-callout-title').innerText(), "Remote access isn't ready on this computer");
    assert.match(await page.locator('.cp-callout').evaluate((n) => n.textContent), /The device is not currently online\./, 'and being offline is one of them');
    assert.equal(await page.locator('.cp-callout a', { hasText: 'See how to fix it' }).getAttribute('href'), 'remote.php?id=' + offline);
    const off = await facts(page);
    assert.ok(!('Up for' in off) && 'Last seen' in off && !('Last report' in off));
    assert.match(off['Last seen'], /^(today, |[A-Z][a-z]{2} \d)/, 'a date and time, not an age: ' + off['Last seen']);
    // the failed-job row opens Run at what was run
    const results = page.locator('.ep-attention-row a.ep-button', { hasText: 'View results' });
    assert.equal(await results.getAttribute('href'), 'agent.php?id=' + offline + '&tab=console#recent-commands');
    await results.click();
    assert.equal(await selected(page), 'Run'); assert.ok(await inView(page, '#recent-commands'));

    // has not reported yet
    const spareUrl = base + '/agent.php?id=' + never;
    await page.route(spareUrl, async (route) => {
      const real = await route.fetch();
      // Clear the initial message so only a refresh can restore it.
      await route.fulfill({ response: real, body: (await real.text()).replace('No disk information yet.', 'Waiting') });
    });
    const serverPage = await page.request.get(spareUrl);
    const initialDiskText = await page.evaluate((html) => {
      const doc = new DOMParser().parseFromString(html, 'text/html');
      return doc.querySelector('[data-tile="disks"]').textContent.trim().replace(/^Disks\s*/, '');
    }, await serverPage.text());
    assert.equal(initialDiskText, 'No disk information yet.');
    await page.goto(spareUrl);
    await disks.getByText('No disk information yet.', { exact: true }).waitFor({ timeout: 30000 });
    assert.equal(await volumes.count(), 0);
    await page.unroute(spareUrl);
    assert.deepEqual(await bar(page), ['More actions']);
    assert.equal(await page.locator('.cp-head-note').first().innerText(), 'This computer has not reported yet.');
    assert.equal((await facts(page))['Last seen'], 'Never');
    assert.deepEqual(await menuItems(page, 'More actions'), ['Remote access', 'Files', 'Rename or move', 'Remove this computer']);
    assert.equal(await page.locator('.cp-callout').count(), 0);
    await context.close();
  }

  // ---- Connect (remote.php): the button first, who the computer is, the viewer set-up help behind one line
  {
    const { context, page } = await open(1440, 1);
    const ready = await computerId(page, 'Office manager');
    const notReady = await computerId(page, 'Front desk 1');

    const response = await page.goto(base + '/remote.php?id=' + ready);
    assert.match(response.headers()['cache-control'] || '', /no-store/, 'the page that carries the password is still never stored');
    assert.equal(await page.locator('.page-head h2').innerText(), 'Connect to Office manager');
    assert.equal(await page.locator('.page-sub.rc-who').innerText(), 'Cedar Ridge Dental. Signed in: CRD\\dana.whitfield. Online.', 'which computer this is, before a session opens (the sign-in name as the computer reports it)');
    assert.equal(await page.locator('.page-head a').innerText(), '\u2190 Office manager');
    assert.equal(await page.locator('.page-head a').getAttribute('href'), 'agent.php?id=' + ready, 'back goes to the computer, not round to this page');
    const card = page.locator('.remote-card');
    assert.equal(await card.evaluate((c) => c.firstElementChild.className), 'rc-open', 'the button is the first thing in the card');
    const openLink = card.locator('.rc-open a');
    assert.equal(await openLink.innerText(), 'Open RustDesk');
    assert.match(await openLink.getAttribute('href'), /^rustdesk:\/\/\d+$/);
    assert.ok((await openLink.boundingBox()).height >= 44, 'a large button');
    assert.ok((await openLink.boundingBox()).y < (await card.locator('.creds').boundingBox()).y, 'above the ID and the password');
    assert.equal(await card.locator('.btn-primary').count(), 1, 'one filled button');
    assert.deepEqual(await texts(card.locator('.cred label')), ['Remote ID', 'Password (unattended)']);
    assert.match(await card.locator('#rd-id').innerText(), /^\d+$/);
    assert.equal(await card.locator('#rd-pass').innerText(), '\u2022'.repeat(8), 'the password is covered until asked for');
    assert.deepEqual(await texts(card.locator('.cred button')), ['Copy', 'Reveal', 'Copy']);
    await card.locator('[data-reveal]').click();
    assert.match(await card.locator('#rd-pass').innerText(), /^gallery-[0-9a-f]+$/, 'Reveal shows it, as before');
    // the viewer set-up help: the same guidance, folded behind one line
    const help = card.locator('details.rc-viewer');
    assert.equal(await help.evaluate((d) => d.open), false);
    assert.equal(await help.locator('summary').innerText(), 'First time connecting from this PC? Set up the viewer');
    assert.equal(await help.locator('.mp-panel-title').isVisible(), false);
    await help.locator('summary').click();
    assert.equal(await help.locator('.mp-panel-title').innerText(), 'Use the protected 8 West RustDesk viewer configuration');
    assert.match(await help.innerText(), /public network by default[\s\S]*incorrectly report a healthy computer as .Offline/);
    assert.equal(await help.locator('ol li').count(), 3);

    // not ready: plain words, the reasons, and nothing that could open a session
    await page.goto(base + '/remote.php?id=' + notReady);
    assert.equal(await page.locator('.page-head h2').innerText(), 'Remote access is not ready');
    assert.equal(await page.locator('.page-sub.rc-who').innerText(), 'Cedar Ridge Dental. Signed in: CRD\\maria.lopez. Online.');
    assert.equal(await page.locator('.mp-panel.is-warn .mp-panel-title').innerText(), "This computer can't be connected to yet");
    assert.equal(await page.locator('.mp-panel.is-warn .mp-panel-sub').innerText(), 'Each item below has to pass first. Until then Milepost keeps the remote ID, the password and the launch link off this page.');
    assert.ok(await page.locator('.mp-panel.is-warn li').count() >= 1, 'the reasons are listed');
    assert.notEqual(await page.locator('.mp-panel.is-warn').evaluate((el) => getComputedStyle(el).borderLeftColor),
      await page.locator('.mp-panel.is-warn').evaluate((el) => getComputedStyle(el).borderTopColor), 'the callout has its caution edge');
    const html = await page.content();
    assert.ok(!html.includes('rustdesk://') && !html.includes('data-secret') && !html.includes('id="rd-id"') && !html.includes('Open RustDesk</a>'), 'no ID, password or launch link on a page that is not ready');
    assert.equal(await page.locator('.page-head a').innerText(), '\u2190 Front desk 1');
    assert.equal(await page.locator('.rc-back a').innerText(), 'Back to Front desk 1');
    assert.equal(await page.locator('.rc-back a').getAttribute('href'), 'agent.php?id=' + notReady);
    assert.equal(await page.locator('details.rc-viewer summary').innerText(), 'Does the RustDesk viewer say this computer is offline? Set up the viewer');
    assert.ok(html.includes('public network by default') && html.includes('protected 8 West RustDesk viewer configuration'), 'the viewer guidance is still on the page');
    await context.close();
  }
  {
    const { context, page } = await open(390, 2);
    const ready = await computerId(page, 'Office manager');
    await page.goto(base + '/remote.php?id=' + ready);
    const openBox = await page.locator('.rc-open a').boundingBox();
    assert.ok(openBox.height >= 48 && openBox.width >= 300, 'a full-width button on a phone');
    for (const b of await page.locator('.remote-card .cred button').all()) assert.ok((await b.boundingBox()).height >= 44, 'a 44px button');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling on Connect');
    await context.close();
  }

  // ---- The terminal, reachable from the computer: a link that chooses the computer and opens nothing
  {
    const { context, page, posts } = await open(1440, 1);
    let front = await computerId(page, 'Front desk 1');
    // where the live channel the terminal runs over is not set up, the link is not offered
    await page.goto(base + '/agent.php?id=' + front);
    assert.deepEqual(await menuItems(page, 'More actions'), ['Files', 'Rename or move', 'Remove this computer']);
    await context.addCookies([{ name: 'mp_gallery_setup', value: '1', url: base }]);   // test: the live channel stands in as set up
    front = await computerId(page, 'Front desk 1');
    const offline = await computerId(page, 'Operatory 2');
    await page.goto(base + '/agent.php?id=' + offline);
    assert.deepEqual(await menuItems(page, 'More actions'), ['Files', 'Rename or move', 'Remove this computer'],
      'an offline computer still offers Files and omits Open terminal');
    await page.goto(base + '/agent.php?id=' + front);
    assert.deepEqual(await menuItems(page, 'More actions'), ['Open terminal', 'Files', 'Rename or move', 'Remove this computer']);
    await page.locator('.cp-actions summary', { hasText: 'More actions' }).click();
    await page.locator('.cp-actions a', { hasText: 'Open terminal' }).click();
    await page.waitForURL(base + '/terminal.php#computer-' + front);

    // only that computer, its button filled and focused, and nothing opened
    const shown = () => texts(page.locator('[data-term-card]:visible .mp-term-device-name'));
    const filledButtons = () => page.locator('[data-term-open].btn-primary:visible').count();
    assert.deepEqual(await shown(), ['Front desk 1']);
    assert.deepEqual(await texts(page.locator('[data-term-only]')), ['Showing Front desk 1 only. Show all computers']);
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute('data-term-open')), String(front), 'focus is on its Open terminal button');
    assert.ok(await page.evaluate(() => document.activeElement.classList.contains('btn-primary')) && await filledButtons() === 1, 'which is the one filled button');
    assert.equal(await page.locator('[data-term-filter]').isVisible(), false);
    assert.equal(await page.locator('#mp-term-session').isVisible(), false, 'no session is open');
    assert.deepEqual(posts, [], 'and nothing was sent');
    assert.equal(await page.locator('h3', { hasText: 'Choose a computer' }).count(), 1);

    // back to them all: the filter has focus, the address no longer names a computer
    await page.locator('[data-term-all]').click();
    const all = (await shown()).length;
    assert.ok(all > 5, 'every computer that can open a terminal: ' + all);
    assert.equal(page.url(), base + '/terminal.php');
    assert.equal(await page.evaluate(() => document.activeElement.hasAttribute('data-term-filter')), true);
    assert.equal(await page.locator('[data-term-only]').isVisible(), false);
    assert.equal(await filledButtons(), 1);

    // the filter matches the computer or its client
    await page.locator('[data-term-filter]').fill('cedar');
    assert.ok((await shown()).length > 1 && (await shown()).length < all);
    assert.ok((await texts(page.locator('[data-term-card]:visible'))).every((t) => t.includes('Cedar Ridge Dental')));
    assert.equal(await filledButtons(), 1, 'one filled button among those on show');
    await page.locator('[data-term-filter]').fill('  OPERATORY 2 ');
    assert.deepEqual(await shown(), ['Operatory 2']);
    // an offline computer: its button is off and the reason is under it
    assert.equal(await page.locator('[data-term-card]:visible [data-term-open]').isDisabled(), true);
    assert.equal(await page.locator('[data-term-card]:visible .mp-term-why').innerText(), 'Offline');
    assert.equal(await filledButtons(), 0);
    await page.locator('[data-term-filter]').fill('zzz');
    assert.deepEqual(await shown(), []);
    assert.equal(await page.locator('[data-term-none]').innerText(), 'No computer matches "zzz".');
    await page.locator('[data-term-filter]').fill('');
    assert.equal((await shown()).length, all);
    assert.equal(await page.locator('[data-term-none]').isVisible(), false);

    // the address of an offline computer: its card takes focus, since a button that is off cannot
    await page.goto(base + '/terminal.php#computer-' + offline);
    assert.deepEqual(await shown(), ['Operatory 2']);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'computer-' + offline);
    // an address that names no computer here: the whole list
    await page.goto(base + '/terminal.php#computer-999999');
    await page.reload();
    assert.equal((await shown()).length, all);
    assert.deepEqual(posts, []);
    await context.close();

    // a technician is not offered it: the shell runs as SYSTEM, which only administrators may open
    // (Frank, 2026-11-15), and the terminal page tells them so instead of listing computers
    const tech = await open(1440, 2);
    await tech.context.addCookies([{ name: 'mp_gallery_setup', value: '1', url: base }]);
    const techFront = await computerId(tech.page, 'Front desk 1');
    await tech.page.goto(base + '/agent.php?id=' + techFront);
    assert.equal(await tech.page.locator('a[href^="terminal.php"]').count(), 0);
    await tech.page.goto(base + '/terminal.php');
    assert.equal(await tech.page.locator('[data-term-admin-only]').count(), 1);
    assert.equal(await tech.page.locator('[data-term-open]').count(), 0);
    await tech.context.close();
  }

  // ---- One freshness line on Home, Needs attention, Alerts and the Health board, in place of a hedge on every card
  {
    // the browser is in Tokyo; the person's zone comes from their preferences, and the line follows it
    const { context, page } = await open(1440, 1, { timezoneId: 'Asia/Tokyo' });
    const front = await computerId(page, 'Front desk 1');
    const zone = await page.evaluate(() => document.documentElement.dataset.timeZone);
    const clockIn = (date, z) => { const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: z, hour: 'numeric', minute: 'numeric', hourCycle: 'h23' }).formatToParts(date).filter((x) => x.type !== 'literal').map((x) => [x.type, Number(x.value)])); return (p.hour % 12 || 12) + ':' + String(p.minute).padStart(2, '0') + (p.hour < 12 ? ' am' : ' pm'); };
    // the minute the page was read, or the one before it (the test and the page do not read the clock at the same instant)
    const nowOrJustBefore = () => [clockIn(new Date(), zone), clockIn(new Date(Date.now() - 60000), zone)];
    const hedges = /available reports|temporarily unavailable|can read low/i;

    await page.goto(base + '/index.php');
    const homeNote = await page.locator('.home-work .home-report-note').innerText();
    assert.match(homeNote, /^Based on reports received by \d{1,2}:\d\d (am|pm)\. Refresh/, 'Home says once what it is based on: ' + homeNote);
    assert.ok(nowOrJustBefore().includes(await page.locator('.home-work .home-report-note time').innerText()), 'on the person\'s own clock, not the browser\'s');
    assert.ok(!hedges.test(await page.locator('main').innerText()), 'Home has no other hedge');

    await page.goto(base + '/work_queue.php');
    assert.equal(await page.locator('[data-fresh-line]').count(), 1);
    assert.match(await page.locator('[data-fresh-line]').innerText(), /^Based on reports received by \d{1,2}:\d\d (am|pm)\.$/);
    assert.equal(await page.locator('.attention-updated + #wq-refresh').innerText(), 'Refresh', 'beside the page\'s own Refresh button');
    assert.ok(!/\bUpdated\b/.test(await page.locator('.page-head').innerText()), 'there is no second stamp in another clock');
    assert.ok(nowOrJustBefore().includes(await page.locator('[data-fresh-time]').innerText()));
    assert.ok(!hedges.test(await page.locator('main').innerText()), 'Needs attention has no other hedge');

    await page.goto(base + '/alerts.php');
    await page.locator('#alert-freshness', { hasText: 'Based on reports received by' }).waitFor();
    const alertsLine = await page.locator('#alert-freshness').innerText();
    assert.match(alertsLine, /^Based on reports received by \d{1,2}:\d\d (am|pm)\. The list refreshes while you are not using a control\.$/, alertsLine);
    assert.ok(nowOrJustBefore().some((t) => alertsLine.includes('by ' + t + '.')), 'Alerts tells the time on the person\'s clock: ' + alertsLine);
    assert.equal(await page.locator('#alert-load-error').isVisible(), false);
    // a read that fails says so, says what it means and offers one way to try again
    await page.route('**/alerts_data.php*', (route) => route.fulfill({ status: 500, contentType: 'text/plain', body: 'unavailable' }));   // test: the list is down
    await page.goto(base + '/alerts.php');
    await page.locator('#alert-load-error').waitFor();
    assert.equal(await page.locator('#alert-load-error').innerText(), "Some reports didn't load. What you see may be incomplete: any rows below are from the last successful check. Try again");
    await page.unroute('**/alerts_data.php*');
    await page.locator('#alert-retry').click();
    await page.locator('#alert-freshness', { hasText: 'Based on reports received by' }).waitFor();
    assert.equal(await page.locator('#alert-load-error').isVisible(), false);
    // with nothing open the list says the plain thing (test: the list is answered as empty)
    await page.route('**/alerts_data.php*', async (route) => { const real = await route.fetch(), data = await real.json(); data.alerts = []; await route.fulfill({ response: real, json: data }); });
    await page.goto(base + '/alerts.php');
    await page.locator('#alerts-body .mp-empty').waitFor();
    assert.match(await page.locator('#alerts-body .mp-empty').innerText(), /No open alerts\.$/);
    await page.unroute('**/alerts_data.php*');
    // a zone that cannot be used reads as UTC, as the server's line does, not as the browser's zone
    // (test: the page's zone is made unusable before the list answers)
    await page.route('**/alerts_data.php*', async (route) => { await page.evaluate(() => { document.documentElement.dataset.timeZone = 'Not/A_Zone'; }); await route.continue(); });
    await page.goto(base + '/alerts.php');
    await page.locator('#alert-freshness', { hasText: 'Based on reports received by' }).waitFor();
    const utcLine = await page.locator('#alert-freshness').innerText();
    assert.ok([clockIn(new Date(), 'UTC'), clockIn(new Date(Date.now() - 60000), 'UTC')].some((t) => utcLine.includes('by ' + t + '.')), 'an unusable zone reads as UTC: ' + utcLine);
    await page.unroute('**/alerts_data.php*');

    await page.goto(base + '/noc.php');
    const board = await page.locator('[data-fresh-line]').innerText();
    assert.match(board, /^Based on reports received by \d{1,2}:\d\d (am|pm)\. An empty section can also mean a report did not load: this board cannot tell the two apart\.$/, board);
    assert.equal(await page.locator('[data-fresh-line] a').count(), 0, 'the board has its own Refresh button');
    const boardText = await page.locator('.noc-page').evaluate((n) => [...n.children].filter((c) => !c.matches('details')).map((c) => c.innerText).join('\n'));
    assert.equal((boardText.match(/cannot tell/g) || []).length, 1, 'the board says its one limit once');
    assert.ok(!hedges.test(boardText));

    // Connect, not ready: the last set-up step does not name a button that page does not have
    await page.goto(base + '/remote.php?id=' + front);
    await page.locator('details.rc-viewer summary').click();
    assert.equal(await page.locator('details.rc-viewer ol li').last().innerText(), 'When this computer is ready, open Connect for it again and select Open RustDesk.');
    assert.equal(await page.locator('a', { hasText: 'Open RustDesk' }).count(), 0, 'there is no such button on this page');
    const ready = await computerId(page, 'Office manager');
    await page.goto(base + '/remote.php?id=' + ready);
    await page.locator('details.rc-viewer summary').click();
    assert.equal(await page.locator('details.rc-viewer ol li').last().innerText(), 'Return here and select Open RustDesk.');
    await context.close();
  }

  // ---- Activity: what happened, by day, with the time it happened and a filter
  {
    // The browser is somewhere else (Tokyo) than the person's own time zone, which comes from their 8 West ID
    // preferences on <html>: the page must tell the time in the person's zone, as Audit trail does.
    const { context, page } = await open(1440, 1, { timezoneId: 'Asia/Tokyo' });
    const server = await computerId(page, 'Practice server');
    const list = page.locator('[data-tl-list]');
    const rowTexts = () => list.locator('.ws-tl-item .ws-tl-name').allInnerTexts();
    const days = () => list.locator('.ws-tl-day').allInnerTexts();
    const status = () => page.locator('[data-tl-status]').innerText();
    const pressed = () => page.locator('[data-tl-filter][aria-pressed=true]').allInnerTexts();

    // the real feed: rows under day headings, each with a clock time; no icon column
    await page.goto(base + '/agent.php?id=' + server + '&tab=timeline');
    await list.locator('.ws-tl-item').first().waitFor();
    assert.deepEqual(await texts(page.locator('[data-tl-filter]')), ['All', 'Alerts', 'Commands and tools', 'Updates', 'Remote access', 'Changes']);
    assert.deepEqual(await pressed(), ['All']);
    assert.equal(await list.locator(':scope > li').first().getAttribute('class'), 'ws-tl-day', 'the list starts with a day');
    for (const t of await list.locator('.tl-time').allInnerTexts()) assert.match(t, /^\d{1,2}:\d{2}\s?(am|pm)$/, 'a clock time, not an age: ' + t);
    assert.ok((await list.locator('.tl-time').first().getAttribute('title')).length > 10, 'the full date and time are on the time');
    assert.equal(await list.locator('.ws-tl-icon').count(), 0, 'no icon column');
    assert.equal(await page.locator('[data-tl-more]').evaluate((b) => b.textContent), 'Show earlier');

    // a known history (test: the feed's answer is replaced by six events over three days, in two pages)
    const zone = await page.evaluate(() => document.documentElement.dataset.timeZone);
    assert.ok(zone && zone !== 'Asia/Tokyo', 'the person\'s zone is on the page, and is not the browser\'s: ' + zone);
    assert.notEqual(await page.evaluate(() => document.documentElement.dataset.timeFormat), '24h');
    // the calendar day and clock time of a moment in a zone, worked out here the way a person would read it
    const inZone = (epoch, z) => Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: z, year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', hourCycle: 'h23' })
      .formatToParts(new Date(epoch * 1000)).filter((p) => p.type !== 'literal').map((p) => [p.type, Number(p.value)]));
    const clock12 = (epoch, z) => { const p = inZone(epoch, z); return (p.hour % 12 || 12) + ':' + String(p.minute).padStart(2, '0') + (p.hour < 12 ? ' am' : ' pm'); };
    const clock24 = (epoch, z) => { const p = inZone(epoch, z); return String(p.hour).padStart(2, '0') + ':' + String(p.minute).padStart(2, '0'); };
    const nowEpoch = Math.floor(Date.now() / 1000), nowThere = inZone(nowEpoch, zone);
    const midnight = nowEpoch - (nowThere.hour * 3600 + nowThere.minute * 60 + nowThere.second);   // the start of today, in the person's zone
    const at = (secondsFromMidnight) => Math.floor(midnight + secondsFromMidnight);
    const ev = (o) => ({ ts: '', severity: 'info', status: null, actor: null, job_id: null, alert_id: null, detail: '', ...o });
    const firstPage = [
      ev({ epoch: at(3), source: 'jobs', type: 'quick_action', title: 'Disk cleanup', detail: 'Done · exit 0', severity: 'ok', status: 'done', actor: 'Maya Reyes', icon: 'action', job_id: 5 }),
      ev({ epoch: at(2), source: 'audit', type: 'audit:remote_open', title: 'Remote session opened', icon: 'remote', actor: 'Maya Reyes' }),
      ev({ epoch: at(-12 * 3600), source: 'jobs', type: 'command', title: 'Install updates', detail: 'Error · exit 1', severity: 'critical', status: 'error', actor: 'System', icon: 'job', job_id: 4 }),
      ev({ epoch: at(-12 * 3600 - 60), source: 'alerts', type: 'alert', title: 'Alert: disk_pct:C:', detail: 'Drive C: is 96% full (threshold 90%)', severity: 'critical', status: 'open', icon: 'alert', alert_id: '9' }),
    ];
    const secondPage = [
      ev({ epoch: at(-5 * 86400 - 3600), source: 'audit', type: 'audit:update_agent_version', title: 'Agent update targeted', detail: 'Target version 1.26.0', icon: 'update', actor: 'Avery Quinn' }),
      ev({ epoch: at(-5 * 86400 - 7200), source: 'audit', type: 'audit:enroll', title: 'Device enrolled', detail: 'Host CRD-SERVER', icon: 'enroll', actor: 'System' }),
    ];
    const asked = [];
    await page.route('**/agent_timeline.php*', (route) => {
      const before = new URL(route.request().url()).searchParams.get('before');
      asked.push(before);
      route.fulfill({ contentType: 'application/json', body: JSON.stringify(before ? { ok: true, events: secondPage, has_more: false, next_before: null } : { ok: true, events: firstPage, has_more: true, next_before: 'cursor-1' }) });
    });
    await page.goto(base + '/agent.php?id=' + server + '&tab=timeline');
    await list.locator('.ws-tl-item').first().waitFor();
    assert.deepEqual(await rowTexts(), ['Disk cleanup', 'Remote session opened', 'Install updates', 'Alert']);
    const d = await days();
    assert.equal(d.length, 2); assert.equal(d[0], 'Today'); assert.match(d[1], /^Yesterday, [A-Z][a-z]+day, [A-Z][a-z]{2} \d{1,2}$/, 'yesterday is named: ' + d[1]);
    assert.deepEqual(await list.locator('.ws-tl-item .tag').allInnerTexts(), ['Finished', 'Failed', 'Open'], 'the tag says the state; an event with no state has none');
    assert.deepEqual(await list.locator('.ws-tl-item').nth(0).locator('.ws-tl-meta > *').allInnerTexts(), ['Maya Reyes', 'View result'], 'who did it, and its result');
    assert.equal(await list.locator('.ws-tl-item').nth(1).locator('.ws-tl-meta > *').count(), 1, 'no result link where there is no job');
    assert.equal(await list.locator('.ws-tl-item').nth(3).locator('.ws-tl-detail').innerText(), 'Drive C: is 96% full (threshold 90%)');
    assert.equal(await page.locator('[data-tl-more]').isVisible(), true);
    assert.equal(await page.locator('[data-tl-more]').innerText(), 'Show earlier');

    // the times are the person's, not the browser's: their zone, 12 hours, and the zone named on hover
    const shownTimes = () => list.locator('.tl-time').allInnerTexts();
    const epochs = firstPage.map((e) => e.epoch);
    assert.deepEqual(await shownTimes(), epochs.map((e) => clock12(e, zone)), 'each time is told in the person\'s zone');
    assert.notDeepEqual(epochs.map((e) => clock12(e, zone)), epochs.map((e) => clock12(e, 'Asia/Tokyo')), '(which is not what the browser\'s zone would give)');
    const hover = await list.locator('.tl-time').first().getAttribute('title');
    assert.match(hover, /\b20\d\d\b/, 'the hover has the full date: ' + hover);
    assert.match(hover, /(?:[A-Z]{2,5}|GMT[+-]\d{1,2}(?::\d\d)?)$/, 'and ends with the name of the zone: ' + hover);
    assert.equal(await list.locator('.tl-time').first().getAttribute('datetime'), new Date(epochs[0] * 1000).toISOString(), 'the exact moment is kept beside it');
    // a person who reads 24 hours
    const redraw = async (prefs) => { await page.evaluate((p) => { for (const k in p) document.documentElement.dataset[k] = p[k]; }, prefs); await pickAll(); };
    const pickAll = async () => { await page.locator('[data-tl-filter]', { hasText: 'Alerts' }).click(); await page.locator('[data-tl-filter]', { hasText: /^All$/ }).click(); };
    await redraw({ timeFormat: '24h' });
    assert.deepEqual(await shownTimes(), epochs.map((e) => clock24(e, zone)), '24 hours when that is the person\'s choice');
    await redraw({ timeFormat: '12h', timeZone: 'Europe/Berlin' });
    assert.deepEqual(await shownTimes(), epochs.map((e) => clock12(e, 'Europe/Berlin')), 'another zone, another clock time');
    // a zone the browser does not know, or none: the browser's own zone is used, so a time is always shown
    for (const bad of ['Not/A_Zone', '<script>', 'system', '']) {
      await redraw({ timeZone: bad });
      assert.deepEqual(await shownTimes(), epochs.map((e) => clock12(e, 'Asia/Tokyo')), 'an unusable zone falls back to the browser\'s: ' + JSON.stringify(bad));
    }
    await redraw({ timeFormat: 'locale', timeZone: zone });
    assert.deepEqual(await shownTimes(), epochs.map((e) => clock12(e, zone)));

    // the filter narrows what has been read
    const pick = (label) => page.locator('[data-tl-filter]', { hasText: label }).click();
    await pick('Remote access');
    assert.deepEqual(await rowTexts(), ['Remote session opened']); assert.deepEqual(await days(), ['Today']); assert.deepEqual(await pressed(), ['Remote access']);
    await pick('Updates');
    assert.deepEqual(await rowTexts(), ['Install updates'], 'an update job is an update, not a command');
    await pick('Commands and tools');
    assert.deepEqual(await rowTexts(), ['Disk cleanup']);
    await pick('Alerts');
    assert.deepEqual(await rowTexts(), ['Alert']);
    // nothing of a kind read so far: it says so, and where to look
    await pick('Changes');
    assert.deepEqual(await rowTexts(), []);
    assert.equal(await status(), 'No changes in the history read so far. Show earlier to look further back.');
    assert.equal(await page.locator('[data-tl-more]').isVisible(), true);
    // "Show earlier" reads the next page, and the filter still applies
    await page.locator('[data-tl-more]').click();
    await list.locator('.ws-tl-item').first().waitFor();
    assert.deepEqual(asked.slice(-1), ['cursor-1'], 'the next page is asked for by the cursor the feed gave');
    assert.deepEqual(await rowTexts(), ['Computer enrolled'], 'the enrollment is a change; the agent update is an update');
    assert.equal(await status(), '');
    assert.equal(await page.locator('[data-tl-more]').isVisible(), false, 'nothing earlier is left');
    await pick('All');
    assert.deepEqual(await rowTexts(), ['Disk cleanup', 'Remote session opened', 'Install updates', 'Alert', 'Agent update targeted', 'Computer enrolled']);
    assert.equal((await days()).length, 3);
    assert.match((await days())[2], /^[A-Z][a-z]+day, [A-Z][a-z]{2} \d{1,2}(, \d{4})?$/, 'an older day is named by its date: ' + (await days())[2]);
    // Refresh starts again from the newest page, and keeps the filter
    await pick('Updates');
    await Promise.all([page.waitForResponse((r) => r.url().includes('/agent_timeline.php')), page.locator('[data-tl-refresh]').click()]);
    await page.waitForFunction(() => document.querySelectorAll('[data-tl-list] .ws-tl-item').length === 1);
    assert.deepEqual(asked.slice(-1), [null], 'Refresh reads the newest page again');
    assert.deepEqual(await rowTexts(), ['Install updates']); assert.deepEqual(await pressed(), ['Updates']);

    // nothing at all yet
    await page.unroute('**/agent_timeline.php*');
    await page.route('**/agent_timeline.php*', (route) => route.fulfill({ contentType: 'application/json', body: '{"ok":true,"events":[],"has_more":false,"next_before":null}' }));
    await page.goto(base + '/agent.php?id=' + server + '&tab=timeline');
    await page.locator('[data-tl-status]', { hasText: 'Nothing has happened' }).waitFor();
    assert.equal(await status(), 'Nothing has happened on this computer yet. Checks, updates, alerts and anything your team runs will appear here.');
    assert.equal(await page.locator('[data-tl-more]').isVisible(), false);
    await page.unroute('**/agent_timeline.php*');

    // a phone: the filter wraps inside the screen, 44px targets
    await context.close();
  }
  {
    const { context, page } = await open(390, 1);
    const server = await computerId(page, 'Practice server');
    await page.goto(base + '/agent.php?id=' + server + '&tab=timeline');
    await page.locator('[data-tl-list] .ws-tl-item').first().waitFor();
    for (const b of await page.locator('[data-tl-filter]').all()) { const box = await b.boundingBox(); assert.ok(box.height >= 44 && box.x >= 0 && box.x + box.width <= 391, 'a 44px filter button on the screen'); }
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling on Activity');
    await context.close();
  }

  // ---- a technician: what an administrator alone may do is not offered
  {
    const { context, page } = await open(1440, 2);
    const front = await computerId(page, 'Front desk 1');
    await page.goto(base + '/agent.php?id=' + front);
    const techBar = await bar(page);
    assert.ok(!techBar.includes('Restart'), 'no Restart for a technician: ' + techBar.join(' | '));
    // tools are on in this workspace: the menu lists the governed tools a technician may run, and no more
    assert.ok(techBar.includes('Run a tool'), 'a technician with tools on has the menu: ' + techBar.join(' | '));
    await page.locator('[data-cp-tools] button').first().waitFor({ state: 'attached' });
    assert.deepEqual(await menuItems(page, 'Run a tool'), ['Disk space', 'Last boot time', 'Clear the DNS cache', 'Restart the print spooler', 'All tools'],
      'the tools a technician may run, then the full list; no administrator-only tool, command or saved script');
    const sent = []; page.on('request', (r) => { if (r.method() === 'POST') sent.push(r.url()); });
    const techMenu = page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: 'Run a tool' }) });
    await techMenu.locator('summary').click();
    await techMenu.locator('button', { hasText: 'Clear the DNS cache' }).click();
    assert.equal(await selected(page), 'Run');
    const toolRow = page.locator('#qa-actions .tool-row', { hasText: 'Clear the DNS cache' });
    assert.equal(await toolRow.evaluate((r) => r.classList.contains('is-target')), true, 'the tool is pointed out on the Run tab');
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute('aria-label')), 'Run Clear the DNS cache', 'with focus on its Run button');
    assert.equal(await techMenu.evaluate((d) => d.open), false);
    assert.deepEqual(sent, [], 'choosing a tool in the menu runs nothing');
    assert.deepEqual(await texts(page.locator('#qa-actions .tool-row .tool-name')), ['Disk space', 'Last boot time', 'Clear the DNS cache', 'Restart the print spooler'], 'the menu is the Run tab\'s own list');
    await page.goto(base + '/agent.php?id=' + front);
    assert.deepEqual(await menuItems(page, 'More actions'), ['Rename']);
    assert.equal(await page.locator('a[href^="file_transfer.php"]').count(), 0, 'no Files link for a technician');
    assert.equal(await page.locator('.cp-callout a', { hasText: 'Repair remote access' }).count(), 0);
    assert.equal(await page.locator('.cp-callout a', { hasText: 'See how to fix it' }).count(), 1);
    await page.getByRole('tab', { name: 'Run', exact: true }).click();
    assert.equal(await page.locator('#ws-panel-console form').count(), 0); assert.equal(await page.locator('#ws-panel-scripts form').count(), 0);
    assert.match(await page.locator('#ws-panel-console').innerText(), /An administrator is needed to run a command/);
    assert.match(await page.locator('#ws-panel-scripts').innerText(), /An administrator is needed to run a saved script/);
    await context.close();
  }

  // ---- the Mac and Linux page: the same head as the Windows page, with its own actions (P16 slice 2)
  {
    const { context, page, posts } = await open(1440, 1);
    const mac = await computerId(page, "Dr. Patel's laptop");
    const linux = await computerId(page, 'Backup appliance');
    const menuOf = (label) => page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: label }) });
    const focused = () => page.evaluate(() => (document.activeElement.textContent || '').replace(/\s+/g, ' ').trim());
    await page.goto(base + '/native_device.php?id=' + mac);
    assert.deepEqual(await texts(page.locator('.mp-crumbs a')), ['Clients & computers', 'Cedar Ridge Dental'], 'the same way back up');
    assert.equal(await page.locator('.cp-head h1').innerText(), "Dr. Patel's laptop");
    const f = await facts(page);
    assert.deepEqual(Object.keys(f).filter((k) => k !== 'Up for'), ['Signed in', 'Client', 'System', 'Address', 'Last report', 'Agent'], 'the same facts');
    assert.equal(f['Signed in'], 'apatel'); assert.equal(f['Client'], 'Cedar Ridge Dental'); assert.match(f['System'], /macOS/); assert.equal(f['Agent'], '0.6.0');
    assert.equal(await page.locator('.cp-facts dd a').getAttribute('href'), await page.locator('.mp-crumbs a').nth(1).getAttribute('href'), 'the client fact links to the client');
    const macBar = await bar(page);
    assert.ok(macBar.includes('Run a tool') && macBar.includes('Restart') && macBar.includes('More actions'), 'the same places: ' + macBar.join(' | '));
    assert.ok(macBar.some((b) => /^(Connect|Connect \(attended\)|Remote setup|Remote access)$/.test(b)), 'a Mac has its remote access button: ' + macBar.join(' | '));
    assert.ok((await filled(page)).length <= 1, 'at most one filled button');
    assert.deepEqual(await menuItems(page, 'Run a tool'), ['Run health check', 'Check for updates', 'Refresh service list', 'Collect recent logs', 'View running processes', 'Run a script', 'Manage a service', 'Update Milepost agent']);
    assert.deepEqual(await menuItems(page, 'More actions'), ['Rename', 'Remove this computer', 'Ask Westy']);
    // one menu open at a time; Escape closes it and puts focus back on its button
    await menuOf('Run a tool').locator('summary').click();
    await menuOf('More actions').locator('summary').click();
    assert.equal(await menuOf('Run a tool').evaluate((d) => d.open), false, 'one menu open at a time');
    await page.keyboard.press('Escape');
    assert.equal(await menuOf('More actions').evaluate((d) => d.open), false, 'Escape closes it');
    assert.equal(await focused(), 'More actions', 'and focus is back on its button');
    // a drawer from the menu: it opens, sends nothing, and focus comes back to the menu's button
    posts.length = 0;
    await menuOf('Run a tool').locator('summary').click();
    await menuOf('Run a tool').locator('button', { hasText: 'Collect recent logs' }).click();
    assert.equal(await page.locator('#ep-dialog-logs').evaluate((d) => d.open), true, 'the review drawer opens');
    assert.equal(await menuOf('Run a tool').evaluate((d) => d.open), false, 'and the menu closes');
    await page.keyboard.press('Escape');
    await page.locator('#ep-dialog-logs').waitFor({ state: 'hidden' });
    await page.waitForFunction(() => (document.activeElement.textContent || '').trim() === 'Run a tool', null, { timeout: 2000 }).catch(() => {});
    assert.equal(await focused(), 'Run a tool', 'focus comes back to the menu button');
    await page.locator('.cp-actions > button', { hasText: 'Restart' }).click();
    assert.equal(await page.locator('#ep-dialog-reboot').evaluate((d) => d.open), true, 'Restart opens its drawer');
    await page.keyboard.press('Escape');
    assert.deepEqual(posts, [], 'nothing is sent by opening a drawer');
    // More actions: Rename lands on its section on the Details tab, open, with focus in the name field
    await menuOf('More actions').locator('summary').click();
    await Promise.all([page.waitForURL(/tab=details#rename$/), menuOf('More actions').locator('a', { hasText: 'Rename' }).click()]);
    await page.waitForLoadState('load');
    assert.equal(await page.locator('#rename').evaluate((d) => d.open), true, 'Rename opens its section');
    assert.equal(await page.evaluate(() => document.activeElement.name), 'display_name', 'with focus in the name field');
    // Linux: no remote access, and Revoke access opens its section
    await page.goto(base + '/native_device.php?id=' + linux);
    assert.ok(!(await bar(page)).some((b) => /Connect|Remote/.test(b)), 'Linux has no remote access');
    assert.deepEqual(await menuItems(page, 'More actions'), ['Rename', 'Remove this computer', 'Revoke access', 'Ask Westy']);
    await menuOf('More actions').locator('summary').click();
    await Promise.all([page.waitForURL(/tab=details#revoke-access$/), menuOf('More actions').locator('a', { hasText: 'Revoke access' }).click()]);
    await page.waitForLoadState('load');
    assert.equal(await page.locator('#revoke-access').evaluate((d) => d.open), true, 'Revoke access opens its section');
    assert.equal(await focused(), 'Revoke access', 'with focus on its button, which asks before anything is sent');
    assert.deepEqual(posts, []);
    await context.close();
    // a technician: the checks and the drawers anyone may open; nothing an administrator alone may do
    const tech = await open(1440, 2);
    await tech.page.goto(base + '/native_device.php?id=' + mac);
    assert.ok(!(await bar(tech.page)).includes('Restart'), 'no Restart for a technician');
    assert.deepEqual(await menuItems(tech.page, 'Run a tool'), ['Run health check', 'Check for updates', 'Refresh service list', 'Collect recent logs', 'View running processes']);
    assert.deepEqual(await menuItems(tech.page, 'More actions'), ['Rename', 'Ask Westy']);
    await tech.context.close();
    // a phone: the same two columns of 44px buttons, a menu on the screen, no sideways scrolling
    const phone = await open(390, 1);
    await phone.page.goto(base + '/native_device.php?id=' + mac);
    for (const b of await phone.page.locator('.cp-actions > a, .cp-actions > button, .cp-actions > details > summary').all()) assert.ok((await b.boundingBox()).height >= 44, 'a 44px button');
    assert.equal(await phone.page.locator('.cp-actions > *').evaluateAll((list) => new Set(list.map((n) => Math.round(n.getBoundingClientRect().left))).size), 2, 'two columns of buttons');
    const phoneRun = phone.page.locator('.cp-actions > details', { has: phone.page.locator('summary', { hasText: 'Run a tool' }) });
    await phoneRun.locator('summary').click();
    const runPanel = await phoneRun.locator(':scope > div').boundingBox();
    assert.ok(runPanel.x >= 0 && runPanel.x + runPanel.width <= 391, 'the menu is on the screen');
    assert.ok(await phone.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling');
    await phone.context.close();
  }

  // ---- the same five tabs on a Mac and a Linux computer (P16 slice 3): Run holds the checks, Services and a script;
  //      Performance is part of Details; old links land on their section
  {
    const { context, page, posts } = await open(1440, 1);
    const mac = await computerId(page, "Dr. Patel's laptop");
    const linux = await computerId(page, 'Backup appliance');
    const tabRow = page.locator('nav.cp-tabs');
    await page.goto(base + '/native_device.php?id=' + mac);
    assert.deepEqual(await texts(tabRow.locator('a')), ['Overview', 'Updates and software', 'Run', 'Activity', 'Details'], 'the Windows page\'s five tabs');
    assert.equal(await tabRow.getAttribute('aria-label'), 'Computer sections');
    assert.equal(await tabRow.locator('a[aria-current="page"]').innerText(), 'Overview');
    assert.equal(await page.locator('.ep-tabs').count(), 0, 'the old row of six is gone');
    // Overview, as on Windows: no table of recent activity; the whole history is a link in Needs attention
    assert.equal(await page.locator('.ep-section h2', { hasText: 'Recent activity' }).count(), 0, 'no recent table');
    assert.equal(await page.locator('.ep-section', { has: page.locator('h2', { hasText: 'Needs attention' }) }).locator('a', { hasText: 'View all activity' }).getAttribute('href'), 'agent.php?id=' + mac + '&tab=activity');
    // Run: one row per check with its button in view, then Services, then a script for an administrator
    await Promise.all([page.waitForURL(/&tab=run$/), tabRow.locator('a', { hasText: /^Run$/ }).click()]);
    assert.equal(await tabRow.locator('a[aria-current="page"]').innerText(), 'Run');
    const checks = page.locator('#checks .tool-row');
    assert.deepEqual(await texts(checks.locator('.tool-name')), ['Health check', 'Running processes', 'Recent logs']);
    assert.deepEqual(await texts(checks.locator('button')), ['Run', 'Run…', 'Run…'], '"Run…" where a question comes first');
    assert.deepEqual(await texts(page.locator('#ws-run-heads, .ep-section > h2, .ep-section > .ep-section-head h2')), ['Checks', 'Services', 'Run a script']);
    posts.length = 0;
    // every check: one this computer can run is ready (a "Run…" opens its question); one it cannot is off and says why
    for (const [name, op] of [['Health check', null], ['Running processes', 'processes'], ['Recent logs', 'logs']]) {
      const row = checks.filter({ hasText: name });
      if (await row.locator('button[disabled]').count()) {
        assert.ok((await row.locator('.ep-unavailable').innerText()).trim().length > 0, name + ': off, and the row says why');
      } else {
        assert.equal(await row.locator('.ep-unavailable').count(), 0, name + ': ready, nothing to explain');
        if (op) {
          await row.locator('button').click();
          assert.equal(await page.locator('#ep-dialog-' + op).evaluate((d) => d.open), true, name + ': its question opens');
          await page.keyboard.press('Escape');
        }
      }
    }
    // an administrator: the service action and the script, each behind the same question and typed confirmation as before
    assert.equal(await page.locator('#services button[data-ep-open="service_control"]').count(), 1, 'an administrator may review a service action');
    // the drawer is the same as before: where this computer allows the action, it runs only once "RUN <id>" is typed;
    // where it does not, it says why and offers nothing to send
    const sameDrawer = async (op, what) => {
      const drawer = page.locator('#ep-dialog-' + op);
      assert.equal(await drawer.evaluate((d) => d.open), true, what + ' is reviewed in its drawer');
      if (await drawer.locator('form').count()) {
        assert.equal(await drawer.locator('[data-ep-approve-button]').isDisabled(), true, what + ' runs only once "RUN <id>" is typed');
        assert.equal(await drawer.locator('input[data-ep-approval]').getAttribute('data-ep-approval'), 'RUN ' + mac);
      } else {
        assert.ok((await drawer.locator('.ep-notice').innerText()).length > 0, what + ': this computer cannot, and the drawer says why');
      }
      await page.keyboard.press('Escape');
    };
    await page.locator('#run-script button').click();
    await sameDrawer('command', 'the script');
    await page.locator('#services button[data-ep-open="service_control"]').click();
    await sameDrawer('service_control', 'a service action');
    assert.deepEqual(posts, [], 'opening a question sends nothing');
    // Details: Computer details, then Performance with its readings, then Technical details
    await page.goto(base + '/native_device.php?id=' + mac + '&tab=details');
    const detailHeads = await texts(page.locator('.ep-section > h2'));
    for (const head of ['Computer details', 'Performance', 'Over the last 24 hours', 'Storage', 'Technical details']) assert.ok(detailHeads.includes(head), head + ' is in Details: ' + detailHeads.join(' | '));
    assert.ok(detailHeads.indexOf('Computer details') < detailHeads.indexOf('Performance') && detailHeads.indexOf('Performance') < detailHeads.indexOf('Technical details'));
    // old links land on their section: on this page, and from the Windows page's keys
    for (const [from, to, at] of [['tab=services', '&tab=run#services', 'services'], ['tab=performance', '&tab=details#performance', 'performance']]) {
      await page.goto(base + '/native_device.php?id=' + mac + '&' + from);
      assert.ok(page.url().endsWith('/agent.php?id=' + mac + to), from + ' lands on ' + to + ' at agent.php (P16 slice 5): ' + page.url());
      const box = await page.locator('#' + at).boundingBox();
      assert.ok(box && box.y >= 0 && box.y < 900, '#' + at + ' is in view');
    }
    for (const [key, to] of [['console', '&tab=run'], ['actions', '&tab=run'], ['scripts', '&tab=run'], ['services', '&tab=run#services'], ['performance', '&tab=details#performance'], ['timeline', '&tab=activity'], ['software', '&tab=software'], ['details', '&tab=details'], ['nonsense', '&tab=overview']]) {
      await page.goto(base + '/agent.php?id=' + mac + '&tab=' + key);
      // the page is printed at this address (P16 slice 5); only a part of a section is a move, so the address names it
      if (to.includes('#')) assert.ok(page.url().endsWith('/agent.php?id=' + mac + to), 'agent.php ?tab=' + key + ' opens ' + to + ': ' + page.url());
      else assert.ok(page.url().endsWith('/agent.php?id=' + mac + '&tab=' + key), 'agent.php ?tab=' + key + ' stays put: ' + page.url());
      assert.equal(await page.locator('.cp-tabs a[aria-current="page"]').getAttribute('data-tab'), to.replace(/^&tab=/, '').replace(/#.*$/, ''), 'agent.php ?tab=' + key + ' opens ' + to);
    }
    // Linux: the same tabs; its checks say why when this computer cannot run one
    await page.goto(base + '/native_device.php?id=' + linux + '&tab=run');
    assert.deepEqual(await texts(tabRow.locator('a')), ['Overview', 'Updates and software', 'Run', 'Activity', 'Details']);
    assert.equal(await page.locator('#checks .tool-row').count(), 3);
    for (const row of await page.locator('#checks .tool-row').all()) {
      const disabled = await row.locator('button[disabled]').count();
      if (disabled) assert.ok((await row.locator('.ep-unavailable').innerText()).length > 0, 'a check it cannot run says why');
    }
    assert.deepEqual(posts, []);
    await context.close();
    // a technician: the same checks and the service list as before; no service action and no script, which were
    // an administrator's alone before and still are
    const tech = await open(1440, 2);
    await tech.page.goto(base + '/native_device.php?id=' + mac + '&tab=run');
    assert.deepEqual(await texts(tech.page.locator('#checks .tool-row .tool-name')), ['Health check', 'Running processes', 'Recent logs']);
    assert.equal(await tech.page.locator('#services form[data-ep-operation="services"] button').count(), 1, 'the service list');
    assert.equal(await tech.page.locator('#run-script').count(), 0, 'a script is for an administrator');
    assert.equal(await tech.page.locator('#services [data-ep-open="service_control"]').count(), 0, 'a service action is for an administrator');
    assert.equal(await tech.page.locator('[data-ep-open="command"], [data-ep-open="service_control"]').count(), 0, 'nowhere on the page');
    await tech.context.close();
    // a phone: the five tabs on the screen in 44px targets, 44px Run buttons, nothing sideways
    const phone = await open(390, 1);
    await phone.page.goto(base + '/native_device.php?id=' + mac + '&tab=run');
    for (const a of await phone.page.locator('nav.cp-tabs a').all()) { const box = await a.boundingBox(); assert.ok(box.height >= 44 && box.x >= 0 && box.x + box.width <= 391, 'a 44px tab on the screen'); }
    for (const b of await phone.page.locator('#checks .tool-row button').all()) assert.ok((await b.boundingBox()).height >= 44, 'a 44px Run button');
    assert.ok(await phone.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling');
    await phone.context.close();
  }

  // ---- Activity on a Mac and on a Linux computer: the same history as on Windows (P16 slice 4). Its checks and
  //      actions are named as the page names them and link to their results; one still waiting follows itself.
  {
    const { context, page, posts } = await open(1440, 1);
    const mac = await computerId(page, "Dr. Patel's laptop");
    const linux = await computerId(page, 'Backup appliance');
    const list = page.locator('[data-tl-list]');
    const rowTexts = () => list.locator('.ws-tl-item .ws-tl-name').allInnerTexts();
    const rowOf = (name) => list.locator('.ws-tl-item', { has: page.locator('.ws-tl-name', { hasText: name }) });
    const jobOf = async (row) => Number(/[?&]job=(\d+)#/.exec(await row.locator('a.ws-tl-link').getAttribute('href'))[1]);
    // the check still waiting finishes while the page is open (test: its one read answers that it is done)
    let waitingJob = null;
    await page.route('**/agent_jobs.php*', (route) => {
      const asked = new URL(route.request().url()).searchParams.get('job');
      if (waitingJob === null || Number(asked) !== waitingJob) return route.continue();
      route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, job: { id: waitingJob, job_type: 'macos_operation', status: 'done', exit_code: 0, output: 'log lines', running: false } }) });
    });
    await page.goto(base + '/native_device.php?id=' + mac + '&tab=activity');
    await list.locator('.ws-tl-item').first().waitFor();
    assert.deepEqual(await texts(page.locator('[data-tl-filter]')), ['All', 'Alerts', 'Commands and tools', 'Updates', 'Remote access', 'Changes'], 'the same filter');
    assert.equal(await list.locator(':scope > li').first().getAttribute('class'), 'ws-tl-day', 'rows under a day');
    for (const t of await list.locator('.tl-time').allInnerTexts()) assert.match(t, /^\d{1,2}:\d{2}\s?(am|pm)$/, 'a clock time: ' + t);
    assert.equal(await page.locator('.ep-activity').count(), 0, 'the old table is gone from Activity');
    assert.ok(await page.locator('#device-alerts').evaluate((block) => Boolean(block.compareDocumentPosition(document.querySelector('[data-timeline]')) & Node.DOCUMENT_POSITION_FOLLOWING)), 'under the open alerts block');
    const names = await rowTexts();
    for (const name of ['Health check', 'Mac updates checked', 'Recent logs', 'Alert']) assert.ok(names.includes(name), name + ' is in the history: ' + names.join(' | '));
    assert.ok(!names.some((n) => /operation/i.test(n)), 'never the job type: ' + names.join(' | '));
    const health = rowOf('Health check');
    assert.equal(await health.locator('.tag').innerText(), 'Finished');
    assert.equal(await health.locator('.ws-tl-detail').innerText(), 'Completed without an error.');
    const healthJob = await jobOf(health);
    assert.equal(await health.locator('a.ws-tl-link').getAttribute('href'), 'agent.php?id=' + mac + '&tab=activity&job=' + healthJob + '#result-' + healthJob, 'a link to its result on this page');
    // the waiting one: its row follows it to the end, with the words the history would use
    const logs = rowOf('Recent logs');
    waitingJob = await jobOf(logs);
    await logs.locator('.tag', { hasText: 'Finished' }).waitFor({ timeout: 15000 });
    assert.equal(await logs.locator('.ws-tl-detail').innerText(), 'Completed without an error.');
    assert.equal(await health.locator('.tag').innerText(), 'Finished', 'the other rows are as they were');
    // the filter: a software check is an update, a health check a command
    const pick = (label) => page.locator('[data-tl-filter]', { hasText: label }).click();
    await pick('Updates');
    assert.ok((await rowTexts()).includes('Mac updates checked') && !(await rowTexts()).includes('Health check'), 'updates: ' + (await rowTexts()).join(' | '));
    await pick('Commands and tools');
    assert.ok((await rowTexts()).includes('Health check') && (await rowTexts()).includes('Recent logs') && !(await rowTexts()).includes('Mac updates checked'));
    await pick(/^All$/);
    // "View result" opens that result on this page
    await Promise.all([page.waitForURL(new RegExp('&job=' + healthJob + '#result-' + healthJob + '$')), health.locator('a.ws-tl-link').click()]);
    await page.locator('#result-' + healthJob).waitFor();
    assert.equal(await page.locator('#result-' + healthJob + ' h2').innerText(), 'Health check');
    assert.equal(await page.locator('#result-' + healthJob + ' [data-ep-job-status]').innerText(), 'Completed');
    // Refresh reads the history again
    await list.locator('.ws-tl-item').first().waitFor();
    await Promise.all([page.waitForResponse((r) => r.url().includes('/agent_timeline.php')), page.locator('[data-tl-refresh]').click()]);
    await list.locator('.ws-tl-item').first().waitFor();
    // Linux: its own checks by name; a failed one says so, with its exit code in words
    await page.goto(base + '/native_device.php?id=' + linux + '&tab=activity');
    await list.locator('.ws-tl-item').first().waitFor();
    assert.ok((await rowTexts()).includes('Service check'), 'Linux: ' + (await rowTexts()).join(' | '));
    const failed = rowOf('Script run');
    assert.equal(await failed.locator('.tag').innerText(), 'Failed');
    assert.equal(await failed.locator('.ws-tl-detail').innerText(), 'Ended with error code 1.');
    assert.equal(await page.locator('#device-alerts').isVisible(), false, 'no open alert, no block');
    assert.deepEqual(posts, [], 'reading the history sends nothing');
    await context.close();
    // a phone: the filter in 44px buttons on the screen, no sideways scrolling
    const phone = await open(390, 1);
    await phone.page.goto(base + '/native_device.php?id=' + mac + '&tab=activity');
    await phone.page.locator('[data-tl-list] .ws-tl-item').first().waitFor();
    for (const b of await phone.page.locator('[data-tl-filter]').all()) { const box = await b.boundingBox(); assert.ok(box.height >= 44 && box.x >= 0 && box.x + box.width <= 391, 'a 44px filter button on the screen'); }
    assert.ok(await phone.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling on Activity');
    // the way back up above the name stays on one line on a phone, so its "/" never starts a line: a long
    // client name gives way instead (Bayside Accounting Group, the Linux computer's client)
    await phone.page.goto(base + '/native_device.php?id=' + linux);
    // 390 wide, and 320 (the narrowest phone, where even Windows' fonts run out of room)
    for (const width of [390, 320]) {
      await phone.page.setViewportSize({ width, height: 900 });
      const crumbs = await phone.page.locator('.mp-crumbs li').evaluateAll((list) => list.map((li) => { const r = li.getBoundingClientRect(); return { top: Math.round(r.top), left: r.left, right: r.right }; }));
      assert.equal(crumbs.length, 2);
      assert.equal(crumbs[0].top, crumbs[1].top, width + 'px: the two crumbs share one line');
      const trail = await phone.page.locator('.mp-crumbs').boundingBox();
      assert.ok(crumbs[1].left > crumbs[0].right && crumbs[1].right <= trail.x + trail.width + 1 && trail.x + trail.width <= width + 1, width + 'px: the client crumb follows the first, inside the trail and the screen');
      assert.equal(await phone.page.locator('.mp-crumbs a').nth(1).innerText(), 'Bayside Accounting Group', 'the whole name is still the link\'s text');
    }
    await phone.context.close();
  }

  // ---- the status tile on a Mac and on a Linux computer: the same tile as on Windows (Frank, 2026-11-15: more visible
  //      and collapsable). The Mac has a check still waiting (Recent logs); the Linux computer has none, so no tile.
  //      Test: that check's reads are answered for the server, as above.
  {
    const parts = (c) => (/rgba?\(([^)]+)\)/.exec(c) || [null, '0,0,0'])[1].split(/[\s,/]+/).filter(Boolean).map(Number);
    const look = (page) => page.evaluate((source) => {
      const parts = new Function('return ' + source)();
      const lum = (c) => { const [r, g, b] = parts(c).slice(0, 3).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
      const ratio = (a, b) => { const x = lum(a), y = lum(b); return Math.round(((Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05)) * 100) / 100; };
      const cs = (sel) => getComputedStyle(document.querySelector(sel));
      const cardBg = cs('.ep-section').backgroundColor, tile = cs('#ep-tile'), bar = cs('#ep-tile .cp-tile-bar').backgroundColor, state = cs('#ep-tile [data-tile-state]');
      return { edge: ratio(tile.borderTopColor, cardBg), edgeWidth: tile.borderTopWidth, barDiffers: bar !== cardBg, lifted: /-14px/.test(tile.boxShadow),
        title: ratio(cs('#ep-tile-title').color, bar), state: ratio(state.color, state.backgroundColor), dot: ratio(cs('#ep-tile .cp-tile-dot').backgroundColor, bar) };
    }, parts.toString());
    const tile = (page) => page.locator('#ep-tile');
    const fold = (page) => page.locator('#ep-tile [data-tile-fold]');
    const stateWords = (page) => page.locator('#ep-tile [data-tile-state]');
    for (const [width, scheme] of [[1440, 'light'], [1440, 'dark'], [390, 'light'], [390, 'dark']]) {
      const label = 'Mac ' + width + ' ' + scheme + ': ';
      const { context, page, posts } = await open(width, 1, { colorScheme: scheme });
      const mac = await computerId(page, "Dr. Patel's laptop");
      let followed = null, progress = null;
      await page.route('**/agent_jobs.php*', (route) => {
        const asked = Number(new URL(route.request().url()).searchParams.get('job'));
        if (progress === null || asked !== followed) return route.continue();
        route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, job: { id: followed, job_type: 'macos_operation', output: '', ...progress } }) });
      });
      await page.goto(base + '/native_device.php?id=' + mac);
      await tile(page).waitFor();
      followed = Number(await tile(page).getAttribute('data-tile-job'));
      assert.equal(await page.locator('#ep-tile-title').innerText(), 'Recent logs', label + 'the check still waiting');
      assert.equal(await stateWords(page).innerText(), 'Waiting', label + 'in the Windows tile\'s words');
      assert.equal(await fold(page).getAttribute('aria-expanded'), 'true', label + 'open the first time');
      assert.equal(await page.locator('#ep-tile a').getAttribute('href'), 'agent.php?id=' + mac + '&tab=activity&job=' + followed + '#result-' + followed, label + 'its result on this page');
      const seen = await look(page);
      assert.ok(seen.edgeWidth === '4px' && seen.edge >= 3 && seen.barDiffers && seen.lifted, label + 'it stands out from the sections: ' + JSON.stringify(seen));
      assert.ok(seen.title >= 4.5 && seen.state >= 4.5 && seen.dot >= 3, label + 'its words and dot read: ' + JSON.stringify(seen));
      // at the foot of the window while there is page below it (a short window, so there is); above the footer
      // at the end of the page
      await page.setViewportSize({ width, height: 520 });
      await page.evaluate(() => window.scrollTo(0, 120));
      await page.waitForTimeout(150);
      let box = await tile(page).boundingBox();
      assert.ok(box.y + box.height <= 520 && box.y + box.height >= 520 - 40, label + 'at the foot of the window: ' + JSON.stringify(box));
      await page.setViewportSize({ width, height: 900 });
      // folded with the keyboard: a slim bar, kept for this person on every computer page
      await fold(page).focus();
      await page.keyboard.press('Enter');
      assert.equal(await fold(page).getAttribute('aria-expanded'), 'false', label + 'Enter folds it');
      box = await tile(page).boundingBox();
      assert.ok(box.height <= 90 && box.y + box.height <= 900, label + 'a slim bar, in view: ' + JSON.stringify(box));
      const ends = await page.evaluate(() => ['.cp-tile-dot', '.cp-tile-chev'].map((s) => { const r = document.querySelector('#ep-tile ' + s).getBoundingClientRect(); return r.top + r.height / 2; }));
      assert.ok(Math.abs(ends[0] - ends[1]) <= 3, label + 'the chevron is on the dot\'s line: ' + JSON.stringify(ends));
      assert.equal(await page.evaluate(() => localStorage.getItem('mp.computerTile.folded.1')), '1', label + 'the same choice as on Windows');
      // on a desktop Close stays in the folded bar; on a phone the folded bar is all one button that opens it
      assert.equal(await page.locator('#ep-tile [data-tile-close]').isVisible(), width !== 390, label + 'Close in the folded bar on a desktop only');
      if (width === 390) {
        const foldBox = await fold(page).boundingBox();
        assert.ok(foldBox.height >= 44 && foldBox.width >= 240, label + 'a 44px button the width of the bar: ' + JSON.stringify(foldBox));
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), label + 'no sideways scrolling');
        await page.keyboard.press('Enter');
        assert.ok((await page.locator('#ep-tile [data-tile-close]').boundingBox()).height >= 44, label + 'open, Close is back, 44px');
        await page.keyboard.press('Enter');
        assert.equal(await fold(page).getAttribute('aria-expanded'), 'false');
      }
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      await page.waitForTimeout(150);
      box = await tile(page).boundingBox();
      const foot = await page.locator('.ep-footer').boundingBox();
      assert.ok(box.y + box.height <= foot.y + 1, label + 'above the footer: ' + JSON.stringify({ box, foot }));
      // it follows the check through endpoint.js's reads: running, then finished, still folded
      progress = { status: 'running', exit_code: null, running: true };
      await stateWords(page).filter({ hasText: 'Running' }).waitFor({ timeout: 15000 });
      progress = { status: 'done', exit_code: 0, running: false };
      await stateWords(page).filter({ hasText: 'Finished' }).waitFor({ timeout: 15000 });
      assert.equal(await fold(page).getAttribute('aria-expanded'), 'false', label + 'finished: as the person left it');
      assert.equal(await page.locator('#ep-tile-live').textContent(), 'Recent logs: Finished', label + 'said once it finished');
      if (width === 1440 && scheme === 'light') {
        // the folded choice comes back on the next page; a failure opens it again without keeping that
        progress = { status: 'running', exit_code: null, running: true };
        await page.goto(base + '/native_device.php?id=' + mac + '&tab=software');
        await tile(page).waitFor();
        assert.equal(await fold(page).getAttribute('aria-expanded'), 'false', 'folded on the next page, another tab');
        progress = { status: 'error', exit_code: 1, running: false };
        await stateWords(page).filter({ hasText: 'Failed' }).waitFor({ timeout: 15000 });
        assert.equal(await fold(page).getAttribute('aria-expanded'), 'true', 'a failure never hides in the slim bar');
        assert.equal(await tile(page).getAttribute('data-tile-tone'), 'failed');
        assert.equal(await page.evaluate(() => localStorage.getItem('mp.computerTile.folded.1')), '1', 'still folded by choice');
        // Close hides it for this page
        await page.locator('#ep-tile [data-tile-close]').click();
        assert.equal(await tile(page).isVisible(), false);
        // what each tab reads: the tile adds its one job and nothing more (this Mac has one check waiting); the
        // others still waiting are only counted. The five tabs, and the two old keys that land inside them.
        const followedOn = (p) => p.evaluate(() => [...new Set([...document.querySelectorAll('[data-ep-job]')].map((n) => n.getAttribute('data-ep-job')))]);
        for (const [key, expected] of [['overview', 1], ['software', 1], ['run', 1], ['activity', 1], ['details', 1], ['services', 1], ['performance', 1]]) {
          await page.goto(base + '/native_device.php?id=' + mac + '&tab=' + key);
          await tile(page).waitFor();
          const ids = await followedOn(page);
          assert.equal(ids.length, expected, key + ': the jobs it reads: ' + ids.join(','));
          assert.equal(ids[0], String(followed), key + ': the tile\'s own');
          assert.equal(await page.locator('#ep-tile [data-ep-job]').count(), 1, key + ': the tile marks one job');
        }
        // the Linux computer has nothing waiting: no tile
        await page.goto(base + '/native_device.php?id=' + await computerId(page, 'Backup appliance'));
        await page.locator('.cp-head h1').waitFor();
        assert.equal(await page.locator('#ep-tile').count(), 0, 'nothing waiting, no tile');
      }
      assert.deepEqual(posts, [], label + 'the tile sends nothing');
      await context.close();
    }
  }

  // ---- a phone
  {
    const { context, page } = await open(390, 1);
    const front = await computerId(page, 'Front desk 1');
    await page.goto(base + '/agent.php?id=' + front);
    assert.deepEqual(await tabs(page), ['Overview', 'Updates', 'Run', 'Activity', 'Details'], 'short names on a phone');
    const inside = await page.locator('.ws-tabs [role=tab]').evaluateAll((list) => list.map((b) => { const r = b.getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth + 1; }));
    assert.ok(inside.every(Boolean), 'every tab is on the screen');
    const tops = await page.locator('.ws-tabs [role=tab]').evaluateAll((list) => list.map((b) => Math.round(b.getBoundingClientRect().top)));
    assert.equal(new Set(tops).size, 1, 'on one line');
    for (const b of await page.locator('.cp-actions > a, .cp-actions > details > summary').all()) assert.ok((await b.boundingBox()).height >= 44, 'a 44px button');
    const cols = await page.locator('.cp-actions > *').evaluateAll((list) => new Set(list.map((n) => Math.round(n.getBoundingClientRect().left))).size);
    assert.equal(cols, 2, 'two columns of buttons');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling');
    const more = page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: 'More actions' }) });
    await more.locator('summary').click();
    const panel = await more.locator(':scope > div').boundingBox();
    assert.ok(panel.x >= 0 && panel.x + panel.width <= 391, 'the menu is on the screen');
    for (const key of ['actions', 'details', 'software', 'timeline']) {
      await page.goto(base + '/agent.php?id=' + front + '&tab=' + key);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling on ' + key);
    }
    await context.close();
  }

  assert.deepEqual(errors, []);
  console.log('PASS: the computer page: five tabs over the same panels, Run and Details in reading order; old links land on their section; the bar by state (Connect the one filled button, nothing filled and a callout when remote access is not ready, Wake when offline, neither when it has not reported); Restart and the menus open a section and send nothing; a technician is offered nothing an administrator alone may do; the facts under the name follow a live reading; forms return to their own panel; a phone gets two columns of 44px buttons, short tab names on one line and no sideways scroll. On a Mac with a check still waiting, the status tile stands out at 1440 and 390, light and dark, floats at the foot of the window and above the footer, folds by keyboard with the same kept choice as on Windows, follows the check to Running and Finished in the Windows words, opens again on a failure, closes, and sends nothing; a Linux computer with nothing waiting has no tile. A Mac and a Linux computer have the five tabs of the Windows page (Overview without a recent table, Run with the checks, Services and a script under the same gates, Performance in Details), and old links land on their section.');
} finally {
  await browser?.close();
  gallery.kill('SIGINT');
  await new Promise((r) => setTimeout(r, 800));
  try { gallery.kill(); } catch {}
  await rm(out, { recursive: true, force: true }).catch(() => {});
}
