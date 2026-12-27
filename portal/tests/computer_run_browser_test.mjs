/**
 * The computer page's Run tab (agent.php) in a real browser, against the real page: tools with a Run
 * button that is always in view, a result panel that says what happened and stays in view, and Recent
 * commands in plain columns.
 *
 * Served by the screens gallery's own server (portal/tests/screens_gallery.mjs --serve) over its seeded
 * SQLite data. No outside host is contacted. Names in the data are made up, and nothing is ever sent to
 * a computer. The gallery's data cannot run a tool, so where a case needs a run the test answers for the
 * server and says so: the run request (tools_action.php) and the job's progress (agent_jobs.php?job=).
 *
 * What it proves:
 *   - each tool is one row with its name, what it does, what kind it is and a button in view: "Run" for a
 *     plain check, "Run…" for a tool that asks first;
 *   - a plain check runs at once and sends the request it always sent; a tool that asks first opens the
 *     page's dialog, which also takes its parameters, and then sends them; Cancel sends nothing; for a tool
 *     that may interrupt work the dialog opens on Cancel and Enter in a field does nothing;
 *   - the result panel shows what ran, its state in words (Waiting, Running, Finished, Failed with the
 *     exit code), when it started and how long it took, and what came back; Copy and Close work;
 *   - on a wide screen the panel sits beside the tools while the Run tab is open; on a narrower one, and on
 *     other tabs, it stays in view at the foot of the window;
 *   - Recent commands: What ran, Status, Result, When and "View result", which opens the result in the
 *     panel; a row the page adds later has the same words, and a tool's own name;
 *   - the words: "Run command", when it will run, tools that cannot be loaded (with "Try again"), and an
 *     offline computer;
 *   - a phone: 44px buttons and no sideways scrolling;
 *   - the status tile (the panel while it floats at the foot of the window), at 1440 and 390, light and dark:
 *     it stands out from the cards, folds to a slim bar by mouse and keyboard and keeps that per person,
 *     stays folded when a job finishes and opens again when one fails, says how many other jobs are
 *     running, speaks once per state, stays clear of Westy's button and the footer, and holds still when
 *     motion is reduced.
 *
 * Run: NODE_PATH=<dir>/node_modules node portal/tests/computer_run_browser_test.mjs
 * Port: MP_COMPUTER_RUN_PORT (default 18981).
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
const port = Number(process.env.MP_COMPUTER_RUN_PORT || 18981);
assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
const base = 'http://127.0.0.1:' + port;
const out = await mkdtemp(path.join(os.tmpdir(), 'mp-computer-run-'));
let browser, log = '';
const errors = [];

const gallery = spawn(process.execPath, [path.join(here, 'screens_gallery.mjs'), '--serve', '--out', out],
  { env: { ...process.env, MP_GALLERY_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
gallery.stdout.on('data', (v) => { log += v; });
gallery.stderr.on('data', (v) => { log += v; });

const utc = (date) => date.toISOString().slice(0, 19).replace('T', ' ');   // the way the server writes a time

try {
  for (let i = 0; i < 900 && !/sign in:/.test(log); i++) await new Promise((r) => setTimeout(r, 200));
  assert.match(log, /sign in:/, 'the screens gallery server started: ' + log.slice(-800));
  browser = await chromium.launch({ headless: true });

  async function open(width, uid, options = {}) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, ...options });
    const page = await context.newPage();
    page.on('pageerror', (e) => errors.push(width + ': ' + e.message));
    const posts = [];
    page.on('request', (r) => { if (r.method() === 'POST') posts.push({ url: r.url().replace(base, ''), body: Object.fromEntries(new URLSearchParams(r.postData() || '')) }); });
    await page.goto(base + '/__gallery_signin.php?uid=' + uid);
    return { context, page, posts };
  }
  async function computerId(page, name) {
    await page.goto(base + '/computers.php');
    const href = await page.locator('a.cl-name').filter({ hasText: name }).first().getAttribute('href');
    return Number(/id=(\d+)/.exec(href)[1]);
  }
  const texts = (locator) => locator.evaluateAll((list) => list.map((n) => n.innerText.replace(/\s+/g, ' ').trim()));
  const tool = (page, name) => page.locator('#qa-actions .tool-row', { hasText: name });
  const panel = (page) => page.locator('#qa-output-card');
  const tag = (page) => page.locator('#qa-out-tag').innerText();
  const dlg = (page) => page.locator('#cp-confirm');

  /** Test: answer for the server. The run request is accepted as job `jobId`; its progress is `steps`, one per read. */
  async function pretendRun(page, jobId, steps) {
    let read = 0;
    await page.route('**/tools_action.php', (route) => route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, job_id: jobId }) }));
    await page.route('**/agent_jobs.php?*job=' + jobId, (route) => {
      const step = steps[Math.min(read++, steps.length - 1)];
      route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, job: { id: jobId, job_type: 'powershell', action_name: null, ...step, running: ['queued', 'running'].includes(step.status) } }) });
    });
  }
  const stopPretending = async (page, jobId) => { await page.unroute('**/tools_action.php'); await page.unroute('**/agent_jobs.php?*job=' + jobId); };

  // ---- an administrator, a wide screen
  {
    const { context, page, posts } = await open(1440, 1, { permissions: ['clipboard-read', 'clipboard-write'] });
    const front = await computerId(page, 'Front desk 1');
    const files = await computerId(page, 'File server');
    const offline = await computerId(page, 'Operatory 2');
    const url = base + '/agent.php?id=' + front;

    // the tools: one row each, with a button in view
    await page.goto(url + '&tab=actions');
    await page.locator('#qa-actions .tool-row').first().waitFor();
    const rows = await page.locator('#qa-actions .tool-row').evaluateAll((list) => list.map((r) => ({
      name: r.querySelector('.tool-name').textContent, desc: (r.querySelector('.tool-desc') || {}).textContent || '',
      kind: r.querySelector('.tag').textContent, button: r.querySelector('button').textContent, label: r.querySelector('button').getAttribute('aria-label'),
      height: Math.round(r.getBoundingClientRect().height) })));
    const byName = Object.fromEntries(rows.map((r) => [r.name, r]));
    assert.deepEqual(Object.keys(byName).sort(), ['Clear the DNS cache', 'Disk space', 'Last boot time', 'Restart the print spooler', 'Sign out the current person']);
    assert.equal(byName['Disk space'].kind, 'Checks only'); assert.equal(byName['Clear the DNS cache'].kind, 'Changes this computer');
    assert.equal(byName['Sign out the current person'].kind, 'Admin only');
    assert.equal(byName['Disk space'].button, 'Run', 'a plain check runs at once'); assert.equal(byName['Disk space'].label, 'Run Disk space');
    assert.equal(byName['Restart the print spooler'].button, 'Run…', 'a tool that asks first says so'); assert.equal(byName['Sign out the current person'].button, 'Run…');
    assert.equal(byName['Disk space'].desc, 'List fixed drives with used and free space.');
    assert.ok(rows.every((r) => r.height >= 52), 'rows are at least 52px: ' + rows.map((r) => r.height).join(','));
    assert.equal(await page.locator('#qa-actions .tool-row button:visible').count(), rows.length, 'every Run button is in view, none behind a disclosure');
    assert.equal(await page.locator('#qa-actions details, #qa-actions input, #qa-actions select').count(), 0, 'no disclosure and no field in the list');
    assert.equal(await panel(page).isVisible(), false);

    // a plain check: runs at once, sends what it always sent; the panel follows it to the end
    const started = new Date(Date.now() - 2000), ended = new Date(started.getTime() + 38000);
    const command = { kind: 'action', label: 'Disk space', risk: null, truncated: false,
      text: 'Write-Output "<script id=command-marker>0</script>"\nGet-Volume' };
    await pretendRun(page, 990001, [
      { command, status: 'queued', exit_code: null, output: '', created_at: utc(started), finished_at: null },
      { command, status: 'running', exit_code: null, output: 'Checking C:', created_at: utc(started), finished_at: null },
      { command, status: 'done', exit_code: 0, output: 'C:  476 GB  185 GB free', created_at: utc(started), finished_at: utc(ended), launch_note: 'Started as an encoded command. <b>Note</b>' },
    ]);
    posts.length = 0;
    await tool(page, 'Disk space').locator('button').click();
    await panel(page).waitFor();
    assert.equal(await dlg(page).evaluate((d) => d.open), false, 'no question for a plain check');
    assert.equal(await page.locator('#qa-out-title').innerText(), 'Disk space');
    await page.locator('#qa-out-tag', { hasText: 'Waiting' }).waitFor();
    await page.locator('#qa-out-cmd-head', { hasText: 'Waiting to run' }).waitFor();
    assert.equal(await page.locator('#qa-out-cmd-head').innerText(), 'Waiting to run');
    const commandText = page.locator('#qa-out-cmd pre.mp-code#qa-out-cmd-text');
    assert.ok(await commandText.isVisible());
    assert.equal(await commandText.textContent(), command.text);
    assert.equal(await page.locator('#command-marker, #qa-out-cmd script').count(), 0);
    assert.equal(await page.locator('#qa-output').innerText(), 'Waiting for this computer to check in…');
    await page.locator('#qa-out-tag', { hasText: 'Running' }).waitFor();
    assert.equal(await page.locator('#qa-out-cmd-head').textContent(), 'Running');
    assert.equal(await page.locator('#qa-output').innerText(), 'Checking C:');
    assert.ok(await page.locator('#qa-out-launch').isHidden(), 'nothing about how it started');
    await page.locator('#qa-out-tag', { hasText: 'Finished' }).waitFor();
    assert.equal(await page.locator('#qa-out-launch').innerText(), 'Started as an encoded command. <b>Note</b>', 'one line, as text');
    assert.equal(await page.locator('#qa-out-cmd-head').textContent(), 'What ran');
    assert.ok(await commandText.isHidden(), 'the completed command starts collapsed');
    await page.locator('#qa-out-cmd summary').click();
    assert.ok(await commandText.isVisible());
    assert.equal(await commandText.textContent(), command.text);
    await page.locator('#qa-out-cmd summary').click();
    assert.equal(await page.locator('#qa-out-tag').getAttribute('class'), 'tag tag-done');
    assert.match(await page.locator('#qa-out-when').innerText(), /^today, \d{1,2}:\d{2} (am|pm), took 38 seconds$/, 'when it started, and how long it took');
    assert.equal(await page.locator('#qa-output').innerText(), 'C:  476 GB  185 GB free');
    assert.equal(await page.locator('#qa-out-late').isVisible(), false);
    const sent = posts.filter((p) => p.url === '/tools_action.php');
    assert.equal(sent.length, 1, 'one request');
    assert.deepEqual(Object.keys(sent[0].body).sort(), ['action', 'action_id', 'agent_id', 'confirm', 'csrf', 'params'], 'the same fields as before');
    assert.equal(sent[0].body.action, 'run'); assert.equal(sent[0].body.action_id, 'gallery-disk-space'); assert.equal(Number(sent[0].body.agent_id), front);
    assert.equal(sent[0].body.confirm, '0'); assert.equal(sent[0].body.params, '{}');
    // beside the tools on a wide screen, in view
    assert.equal(await page.locator('[data-run-layout]').getAttribute('class'), 'run-layout is-docked');
    const toolsBox = await page.locator('#ws-panel-actions').boundingBox(), panelBox = await panel(page).boundingBox();
    assert.ok(panelBox.x >= toolsBox.x + toolsBox.width, 'the panel is to the right of the tools');
    assert.ok(panelBox.y >= 0 && panelBox.y < 900, 'and in view');
    // Copy and Close
    await page.locator('#qa-panel-copy').click();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'C:  476 GB  185 GB free');
    await page.locator('.mp-toast', { hasText: 'Copied' }).waitFor();
    await page.locator('#qa-panel-hide').click();
    assert.equal(await panel(page).isVisible(), false);
    assert.equal(await page.locator('[data-run-layout]').getAttribute('class'), 'run-layout', 'closing gives the room back');
    await stopPretending(page, 990001);

    // a run that fails says so, with the exit code
    await pretendRun(page, 990002, [{ command: { ...command, label: 'Last boot time', text: null },
      status: 'error', exit_code: 3, output: 'Access is denied.', created_at: utc(started), finished_at: utc(new Date(started.getTime() + 125000)) }]);
    await tool(page, 'Last boot time').locator('button').click();
    await page.locator('#qa-out-tag', { hasText: 'Failed (exit code 3)' }).waitFor();
    assert.equal(await page.locator('#qa-out-cmd-label').textContent(), 'Last boot time');
    assert.ok(await page.locator('#qa-out-cmd-label').isVisible());
    assert.equal(await commandText.textContent(), '', 'no text remains from the previous job');
    assert.ok(await commandText.isHidden());
    assert.equal(await page.locator('#qa-out-tag').getAttribute('class'), 'tag tag-sev-critical');
    assert.match(await page.locator('#qa-out-when').innerText(), /, took 2 minutes$/);
    assert.equal(await page.locator('#qa-output').getAttribute('class'), 'mp-code qa-err');
    await stopPretending(page, 990002);
    // a request the server turns down is said as it is
    await page.route('**/tools_action.php', (route) => route.fulfill({ contentType: 'application/json', body: '{"ok":false,"error":"This computer cannot run that tool."}' }));
    await tool(page, 'Disk space').locator('button').click();
    await page.locator('#qa-output', { hasText: 'This computer cannot run that tool.' }).waitFor();
    assert.equal(await tag(page), 'Failed'); assert.equal(await page.locator('#qa-out-when').innerText(), '');
    await page.unroute('**/tools_action.php');
    await page.locator('#qa-panel-hide').click();

    // a tool that asks first: the page's dialog, then the same request with confirm=1; Cancel sends nothing
    await pretendRun(page, 990003, [{ status: 'done', exit_code: 0, output: '', created_at: utc(started), finished_at: utc(new Date(started.getTime() + 1000)) }]);
    posts.length = 0;
    await tool(page, 'Restart the print spooler').locator('button').click();
    assert.equal(await dlg(page).evaluate((d) => d.open), true);
    assert.equal(await dlg(page).locator('h2').innerText(), 'Run "Restart the print spooler" on this computer now?');
    assert.equal(await dlg(page).locator('[data-cp-confirm-ok]').innerText(), 'Run on this computer');
    assert.equal(await dlg(page).locator('#cp-confirm-fields').isVisible(), false, 'no fields for a tool without parameters');
    await dlg(page).locator('.ep-drawer-actions button', { hasText: 'Cancel' }).click();
    assert.deepEqual(posts, [], 'Cancel: nothing is sent');
    assert.equal(await panel(page).isVisible(), false);
    await tool(page, 'Restart the print spooler').locator('button').click();
    await dlg(page).locator('[data-cp-confirm-ok]').click();
    await page.locator('#qa-out-tag', { hasText: 'Finished' }).waitFor();
    assert.equal(await page.locator('#qa-output').innerText(), 'Nothing was printed.');
    assert.match(await page.locator('#qa-out-when').innerText(), /, took 1 second$/);
    const asked = posts.filter((p) => p.url === '/tools_action.php');
    assert.equal(asked.length, 1); assert.equal(asked[0].body.confirm, '1'); assert.equal(asked[0].body.params, '{}'); assert.equal(asked[0].body.action_id, 'gallery-restart-spooler');
    await stopPretending(page, 990003);
    await page.locator('#qa-panel-hide').click();

    // a tool with parameters: the dialog asks for them (test: the tools list is given a tool that takes three)
    await page.route('**/tools_data.php', async (route) => {
      const real = await route.fetch(), data = await real.json();
      for (const a of data.actions) if (a.id === 'gallery-flush-dns') a.params = [
        { name: 'host', label: 'Address', type: 'string', enum: null, required: true },
        { name: 'count', label: 'How many times', type: 'integer', enum: null, required: false },
        { name: 'mode', label: 'Mode <b>bold</b>', type: 'string', enum: ['quick', 'full'], required: false }];
      await route.fulfill({ response: real, json: data });
    });
    await page.goto(url + '&tab=actions');
    await tool(page, 'Clear the DNS cache').waitFor();
    assert.equal(await tool(page, 'Clear the DNS cache').locator('button').innerText(), 'Run…', 'a tool with parameters asks first');
    await pretendRun(page, 990004, [{ status: 'queued', exit_code: null, output: '', created_at: utc(new Date()), finished_at: null }]);
    posts.length = 0;
    await tool(page, 'Clear the DNS cache').locator('button').click();
    assert.equal(await dlg(page).evaluate((d) => d.open), true);
    assert.deepEqual(await dlg(page).locator('#cp-confirm-fields label').evaluateAll((list) => list.map((l) => l.firstChild.textContent)), ['Address', 'How many times', 'Mode <b>bold</b>'], 'a field for each parameter, its label as text');
    assert.equal(await dlg(page).locator('#cp-confirm-fields b').count(), 0, 'a label is never markup');
    assert.deepEqual(await dlg(page).locator('#cp-confirm-fields :is(input, select)').evaluateAll((list) => list.map((i) => i.tagName + ':' + (i.type || ''))), ['INPUT:text', 'INPUT:number', 'SELECT:select-one']);
    assert.equal(await page.evaluate(() => document.activeElement.name), 'host', 'focus starts on the first field');
    await dlg(page).locator('input[name=host]').fill('fileserver.example.test');
    await dlg(page).locator('input[name=count]').fill('3');
    await dlg(page).locator('select[name=mode]').selectOption('full');
    await dlg(page).locator('input[name=count]').press('Enter');                  // Enter in a field is a yes
    await page.locator('#qa-out-tag', { hasText: 'Waiting' }).waitFor();
    const withParams = posts.filter((p) => p.url === '/tools_action.php');
    assert.equal(withParams.length, 1);
    assert.deepEqual(JSON.parse(withParams[0].body.params), { host: 'fileserver.example.test', count: '3', mode: 'full' }, 'the parameters go as they always went');
    assert.equal(withParams[0].body.confirm, '0', 'confirm still says what the tool requires');
    await stopPretending(page, 990004);
    await page.unroute('**/tools_data.php');
    await page.locator('#qa-panel-hide').click();

    // a tool that may interrupt work, with a parameter: the dialog opens on Cancel, and Enter in its field
    // does nothing; its own button is the only yes (test: one tool is given that kind and a parameter)
    await page.route('**/tools_data.php', async (route) => {
      const real = await route.fetch(), data = await real.json();
      for (const a of data.actions) if (a.id === 'gallery-sign-out') { a.tier = 'destructive'; a.params = [{ name: 'reason', label: 'Reason', type: 'string', enum: null, required: true }]; }
      await route.fulfill({ response: real, json: data });
    });
    await page.goto(url + '&tab=actions');
    await tool(page, 'Sign out the current person').waitFor();
    assert.equal(await tool(page, 'Sign out the current person').locator('.tag').innerText(), 'May interrupt work');
    await pretendRun(page, 990005, [{ status: 'queued', exit_code: null, output: '', created_at: utc(new Date()), finished_at: null }]);
    posts.length = 0;
    await tool(page, 'Sign out the current person').locator('button').click();
    assert.equal(await dlg(page).evaluate((d) => d.open), true);
    assert.equal(await page.evaluate(() => document.activeElement.textContent.trim()), 'Cancel', 'it opens on Cancel, fields or not');
    assert.equal(await dlg(page).locator('[data-cp-confirm-ok]').getAttribute('class'), 'btn-danger');
    await dlg(page).locator('input[name=reason]').fill('Left signed in overnight');
    await dlg(page).locator('input[name=reason]').press('Enter');
    await page.waitForTimeout(300);
    assert.equal(await dlg(page).evaluate((d) => d.open), true, 'Enter in the field does not answer');
    assert.deepEqual(posts.filter((p) => p.url === '/tools_action.php'), [], 'and nothing is sent');
    assert.equal(await dlg(page).locator('input[name=reason]').inputValue(), 'Left signed in overnight', 'what was typed is kept');
    await dlg(page).locator('[data-cp-confirm-ok]').click();
    await page.locator('#qa-out-tag', { hasText: 'Waiting' }).waitFor();
    const careful = posts.filter((p) => p.url === '/tools_action.php');
    assert.equal(careful.length, 1, 'its own button is the yes');
    assert.deepEqual(JSON.parse(careful[0].body.params), { reason: 'Left signed in overnight' }); assert.equal(careful[0].body.confirm, '1');
    await stopPretending(page, 990005);
    await page.unroute('**/tools_data.php');
    await page.locator('#qa-panel-hide').click();

    // the list cannot be loaded: it says so, and "Try again" loads it
    await page.route('**/tools_data.php', (route) => route.fulfill({ status: 500, contentType: 'text/plain', body: 'unavailable' }));
    await page.goto(url + '&tab=actions');
    await page.locator('#qa-actions', { hasText: 'Tools could not be loaded.' }).waitFor();
    await page.unroute('**/tools_data.php');
    await page.locator('#qa-actions button', { hasText: 'Try again' }).click();
    await page.locator('#qa-actions .tool-row').first().waitFor();
    assert.equal(await page.locator('#qa-actions .tool-row').count(), 5);
    assert.equal(await page.locator('[data-cp-tools] button').count(), 5, 'and the head\'s menu has each tool once');

    // the head's menu shows a tool's row, with focus on its Run button; it runs nothing
    posts.length = 0;
    await page.locator('.cp-actions > details', { has: page.locator('summary', { hasText: 'Run a tool' }) }).locator('summary').click();
    await page.locator('[data-cp-tools] button', { hasText: 'Last boot time' }).click();
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute('aria-label')), 'Run Last boot time');
    assert.equal(await tool(page, 'Last boot time').evaluate((r) => r.classList.contains('is-target')), true, 'the row is pointed out');
    assert.deepEqual(posts, []);

    // the words around the command form
    assert.equal(await page.locator('#ws-panel-console form button').innerText(), 'Run command');
    assert.equal(await page.locator('#ws-panel-console form p').innerText(), 'Runs with full system rights the next time this computer checks in, usually within a minute.');

    // Recent commands: plain columns, and the result one press away, in the panel
    await page.goto(base + '/agent.php?id=' + files + '&tab=console');
    const table = page.locator('.jobs-table');
    assert.deepEqual(await texts(table.locator('thead th')), ['What ran', 'Status', 'Result', 'When', '']);
    assert.equal(await table.locator('thead th').last().getAttribute('aria-label'), 'Open the result');
    const first = table.locator('tbody tr').first();
    const cells = await texts(first.locator('td'));
    assert.equal(cells[0], 'Saved script'); assert.equal(cells[1], 'Failed'); assert.equal(cells[2], 'Failed (exit code 1)');
    assert.match(cells[3], /^(today, \d{1,2}:\d{2} (am|pm)|[A-Z][a-z]{2} \d{1,2}, \d{1,2}:\d{2} (am|pm))$/, 'when, on a clock: ' + cells[3]);
    assert.equal(cells[4], 'View result');
    assert.equal(await table.locator('details, pre').count(), 0, 'the table holds no output');
    await first.locator('[data-job-result]').click();
    await page.locator('#qa-out-tag', { hasText: 'Failed (exit code 1)' }).waitFor();
    assert.equal(await page.locator('#qa-out-title').innerText(), 'Saved script');
    assert.match(await page.locator('#qa-output').innerText(), /Print Spooler/);
    assert.match(await page.locator('#qa-out-when').innerText(), /, took \d+ (second|seconds|minute|minutes)$/);
    assert.equal(await page.locator('[data-run-layout]').getAttribute('class'), 'run-layout is-docked', 'Recent commands is on the Run tab: the panel is beside it');

    // a row the page adds later has the same words, and a tool's own name (test: the job list gains one job)
    const jobList = '**/agent_jobs.php?id=' + files;
    await page.route(jobList, async (route) => {
      const real = await route.fetch(), data = await real.json();
      data.jobs.unshift({ id: 990010, job_type: 'powershell', status: 'done', exit_code: 0, output: 'ok', action_name: 'Disk space', created_at: utc(new Date()), finished_at: utc(new Date()), running: false });
      if (data.jobs[1]) data.jobs[1].action_name = 'Restart the print spooler';
      await route.fulfill({ response: real, json: data });
    });
    await page.goto(base + '/agent.php?id=' + files + '&tab=console');
    await table.locator('tr[data-job="990010"]').waitFor({ timeout: 15000 });
    const added = await texts(table.locator('tr[data-job="990010"] td'));
    assert.equal(added[0], 'Disk space', 'a tool\'s own name'); assert.equal(added[1], 'Finished'); assert.equal(added[2], 'No error');
    assert.match(added[3], /^today, \d{1,2}:\d{2} (am|pm)$/); assert.equal(added[4], 'View result');
    assert.equal((await texts(table.locator('tbody tr').nth(1).locator('td')))[0], 'Restart the print spooler', 'a row already there takes the tool\'s name from the same read');
    await page.unroute(jobList);

    // on another tab the panel does not take half the page: it stays in view at the foot of the window
    await page.goto(base + '/agent.php?id=' + files + '&tab=timeline');
    await page.locator('[data-tl-list] .ws-tl-link', { hasText: 'View result' }).first().click();
    await page.locator('#qa-out-tag', { hasText: 'Failed (exit code 1)' }).waitFor();
    assert.equal(await page.locator('[data-run-layout]').getAttribute('class'), 'run-layout');
    const foot = await panel(page).boundingBox();
    assert.ok(foot.y + foot.height <= 901 && foot.y >= 0, 'the panel is in view');

    // an offline computer: what you run will wait
    await page.goto(base + '/agent.php?id=' + offline + '&tab=actions');
    assert.equal(await page.locator('.cp-run-note').innerText(), 'This computer is offline. Anything you run will wait until it checks in.');
    await page.goto(url + '&tab=actions');
    assert.equal(await page.locator('.cp-run-note').count(), 0);
    await page.goto(url);
    assert.deepEqual(await texts(page.locator('.cp-now .mp-tile-label')), ['Processor used', 'Memory used', 'Disks']);
    await context.close();
  }

  // ---- a narrower screen: the panel is under the page, in view; a phone: 44px, nothing sideways
  {
    const { context, page } = await open(1000, 1);
    const files = await computerId(page, 'File server');
    await page.goto(base + '/agent.php?id=' + files + '&tab=actions');
    await page.locator('#qa-actions .tool-row').first().waitFor();
    await page.locator('.jobs-table [data-job-result]').first().click();
    await page.locator('#qa-out-when:not(:empty)').waitFor();
    const toolsBox = await page.locator('#ws-panel-actions').boundingBox(), panelBox = await panel(page).boundingBox();
    assert.ok(panelBox.x < toolsBox.x + toolsBox.width, 'not beside the tools at this width');
    assert.ok(panelBox.y + panelBox.height <= 901, 'in view at the foot of the window');
    await context.close();
  }
  {
    const { context, page } = await open(390, 2);
    const files = await computerId(page, 'File server');
    await page.goto(base + '/agent.php?id=' + files + '&tab=actions');
    await page.locator('#qa-actions .tool-row').first().waitFor();
    assert.deepEqual(await texts(page.locator('#qa-actions .tool-row .tool-name')), ['Disk space', 'Last boot time', 'Clear the DNS cache', 'Restart the print spooler'], 'a technician\'s tools');
    for (const b of await page.locator('#qa-actions .tool-row button').all()) assert.ok((await b.boundingBox()).height >= 44, 'a 44px Run button');
    await page.locator('.jobs-table [data-job-result]').first().scrollIntoViewIfNeeded();
    const opens = await page.locator('.jobs-table [data-job-result]').first().boundingBox();
    assert.ok(opens.height >= 44 && opens.width >= 200, 'on a phone the button has a line of its own: ' + Math.round(opens.width) + ' wide');
    await page.locator('.jobs-table [data-job-result]').first().click();
    await page.locator('#qa-out-when:not(:empty)').waitFor();
    for (const b of await page.locator('#qa-output-card .qa-panel-buttons button').all()) assert.ok((await b.boundingBox()).height >= 44);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scrolling');
    const history = page.locator('.jobs-table [data-job-result]').first();
    const runJob = Number(await history.getAttribute('data-job-result'));
    const frozen = "Write-Output 'frozen script'\n";
    await pretendRun(page, runJob, [{
      status: 'queued', exit_code: null, output: '', created_at: utc(new Date()), finished_at: null,
      command: { kind: 'script', label: 'Drive report', risk: 'low', text: frozen, truncated: false },
    }]);
    await history.click();
    await page.locator('#qa-out-cmd-label', { hasText: 'Drive report' }).waitFor();
    assert.equal(await page.locator('#qa-out-cmd-head').textContent(), 'Waiting to run');
    assert.equal(await page.locator('#qa-out-cmd-risk').textContent(), ' · Risk: low');
    assert.ok(await page.locator('#qa-out-cmd-text').isVisible());
    assert.equal(await page.locator('#qa-out-cmd-text').textContent(), frozen, 'a technician sees the frozen script');
    await stopPretending(page, runJob);
    await context.close();
  }

  // ---- the status tile (Frank, 2026-11-15: "it blends in with the other tiles when scrolling … Can we make it
  // more visible and collapsable?"). Installing updates sends the page back with the job running, and the
  // page shows it in the panel. Test: the job list says an updates job and an app upgrade are running, and
  // the updates job's progress is answered for the server.
  /** How the tile looks against the page's cards: contrast ratios, worked out from the computed colours. */
  const tileLook = (page) => page.evaluate(() => {
    const parts = (c) => (/rgba?\(([^)]+)\)/.exec(c) || [null, '0,0,0'])[1].split(/[\s,/]+/).filter(Boolean).map(Number);
    const lum = (c) => { const [r, g, b] = parts(c).slice(0, 3).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
    const ratio = (a, b) => { const x = lum(a), y = lum(b); return Math.round(((Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05)) * 100) / 100; };
    const cs = (sel, pseudo) => getComputedStyle(document.querySelector(sel), pseudo || null);
    const cardBg = getComputedStyle(document.querySelector('.ws-panel.active .card:not(.cp-tile)')).backgroundColor;
    const tile = cs('#qa-output-card'), bar = cs('#qa-output-card .cp-tile-bar').backgroundColor, state = cs('#qa-out-tag');
    return { edge: ratio(tile.borderTopColor, cardBg), edgeWidth: tile.borderTopWidth, barDiffers: bar !== cardBg, lifted: /-14px/.test(tile.boxShadow),
      title: ratio(cs('#qa-out-title').color, bar), state: ratio(state.color, state.backgroundColor), more: ratio(cs('[data-tile-more]').color, bar),
      dot: ratio(cs('.cp-tile-dot').backgroundColor, bar), chevron: ratio(cs('.cp-tile-chev').borderRightColor, bar), pulse: cs('.cp-tile-dot', '::after').animationName };
  });
  /** Westy's button where it sits by default (app.css styles #westy-root). The gallery has no assistant configured. */
  const westy = (page) => page.evaluate(() => { const r = document.createElement('div'); r.id = 'westy-root'; const b = document.createElement('button'); b.type = 'button'; b.id = 'westy-bubble'; b.setAttribute('aria-label', 'Westy'); r.appendChild(b); document.body.appendChild(r); });
  const apart = (a, b) => a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y;
  const KEY1 = 'mp.computerTile.folded.1';
  for (const [width, scheme] of [[1440, 'light'], [1440, 'dark'], [390, 'light'], [390, 'dark']]) {
    const still = width === 390 && scheme === 'dark';   // this one also asks for reduced motion
    const { context, page } = await open(width, 1, { colorScheme: scheme, reducedMotion: still ? 'reduce' : 'no-preference' });
    const label = width + ' ' + scheme + ': ';
    const files = await computerId(page, 'File server');
    const now = utc(new Date());
    let progress = { status: 'running', exit_code: null, output: 'Downloading 2 updates…', created_at: now, finished_at: null }, reads = 0;
    await page.route('**/agent_jobs.php?id=' + files, async (route) => {
      const real = await route.fetch(), data = await real.json();
      data.jobs.unshift({ id: 990021, job_type: 'winget_upgrade', status: 'running', exit_code: null, output: '', action_name: null, created_at: now, finished_at: null, running: true });
      data.jobs.unshift({ id: 990020, job_type: 'patch_install', status: 'running', exit_code: null, output: '', action_name: null, created_at: now, finished_at: null, running: true });
      await route.fulfill({ response: real, json: data });
    });
    await page.route('**/agent_jobs.php?*job=990020', (route) => { reads++;
      route.fulfill({ contentType: 'application/json', body: JSON.stringify({ ok: true, job: { id: 990020, job_type: 'patch_install', action_name: null, ...progress, running: ['queued', 'running'].includes(progress.status) } }) }); });
    const url = base + '/agent.php?id=' + files + '&tab=software';
    await page.goto(url);
    await page.locator('#qa-out-tag', { hasText: 'Running' }).waitFor();
    const name = await page.locator('#qa-out-title').innerText();
    assert.ok(name.length > 0, label + 'the bar names the job');
    await page.locator('[data-tile-more]', { hasText: '1 more running' }).waitFor();
    assert.match(await page.locator('[data-tile-more]').innerText(), /^· 1 more running(, \d+ waiting)?$/, label + 'the other job still running, from Recent commands');
    assert.equal(await page.locator('#qa-panel-fold').getAttribute('aria-expanded'), 'true', label + 'open the first time');
    if (width === 1440 && scheme === 'light') {
      // said once per state, not on every read
      await page.evaluate(() => { window.__said = 0; new MutationObserver(() => { window.__said++; }).observe(document.getElementById('qa-out-live'), { childList: true, characterData: true, subtree: true }); });
      assert.equal(await page.locator('#qa-out-live').textContent(), name + ': Running');
      const before = reads;
      for (let i = 0; i < 150 && reads < before + 2; i++) await page.waitForTimeout(100);
      assert.ok(reads >= before + 2, 'two more reads came back');
      assert.equal(await page.evaluate(() => window.__said), 0, 'reads that changed nothing said nothing');
    }

    // it does not blend in: an edge in its state's colour, a bar of its own, a shadow above it; text that reads
    const look = await tileLook(page);
    assert.equal(look.edgeWidth, '4px', label + 'a 4px edge');
    assert.ok(look.edge >= 3, label + 'the edge stands out from the cards: ' + look.edge);
    assert.ok(look.barDiffers, label + 'the bar is not the colour of a card');
    assert.ok(look.lifted, label + 'a shadow above it');
    assert.ok(look.title >= 4.5 && look.state >= 4.5 && look.more >= 4.5, label + 'the bar\'s words read: ' + JSON.stringify(look));
    assert.ok(look.dot >= 3 && look.chevron >= 3, label + 'the dot and the chevron show: ' + JSON.stringify(look));
    assert.equal(look.pulse, still ? 'none' : 'cpTilePulse', label + (still ? 'no pulse when motion is reduced' : 'the dot pulses while it runs'));

    // while the page scrolls it stays at the foot of the window, and leaves Westy's corner clear
    await page.evaluate(() => window.scrollTo(0, 600));
    await page.waitForTimeout(150);
    let box = await panel(page).boundingBox();
    assert.ok(box.y + box.height <= 900 && box.y + box.height >= 900 - 40, label + 'at the foot of the window: ' + JSON.stringify(box));
    await westy(page);
    await page.waitForTimeout(100);
    box = await panel(page).boundingBox();
    const bubble = await page.locator('#westy-bubble').boundingBox();
    assert.ok(bubble.width >= 50 && apart(box, bubble), label + 'never under Westy\'s button: ' + JSON.stringify({ box, bubble }));

    // the bar folds it to one line, with the keyboard too; the bar keeps the name, the state and the others
    const fold = page.locator('#qa-panel-fold');
    await fold.focus();
    await page.keyboard.press('Enter');
    assert.equal(await fold.getAttribute('aria-expanded'), 'false', label + 'Enter folds it');
    assert.equal(await page.locator('#qa-out-body').isVisible(), false);
    box = await panel(page).boundingBox();
    assert.ok(box.height <= 90, label + 'a slim bar: ' + box.height);
    assert.ok(box.y + box.height <= 900, label + 'still in view');
    // the dot and the chevron hold the ends of the bar: only the words between them wrap, never the chevron
    const ends = await page.evaluate(() => ['.cp-tile-dot', '.cp-tile-chev'].map((s) => { const r = document.querySelector('#qa-output-card ' + s).getBoundingClientRect(); return r.top + r.height / 2; }));
    assert.ok(Math.abs(ends[0] - ends[1]) <= 3, label + 'the chevron is on the dot\'s line: ' + JSON.stringify(ends));
    assert.ok(apart(box, await page.locator('#westy-bubble').boundingBox()), label + 'folded, still clear of Westy');
    for (const sel of ['#qa-out-title', '#qa-out-tag', '[data-tile-more]']) assert.ok(await page.locator(sel).isVisible(), label + sel + ' stays in the bar');
    assert.equal(await page.locator('#qa-panel-copy').isVisible(), false, label + 'Copy goes with what it copies');
    // on a desktop Close stays in the folded bar; on a phone the folded bar is all one button that opens it
    assert.equal(await page.locator('#qa-panel-hide').isVisible(), width !== 390, label + (width === 390 ? 'folded on a phone: the bar is the button' : 'Close stays in the bar'));
    assert.equal(await page.evaluate((k) => localStorage.getItem(k), KEY1), '1', label + 'kept for this person');
    if (width === 390) {
      const foldBox = await fold.boundingBox();
      assert.ok(foldBox.height >= 44 && foldBox.width >= 240, label + 'a 44px button the width of the bar: ' + JSON.stringify(foldBox));
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), label + 'no sideways scrolling');
    }
    await page.keyboard.press('Space');
    assert.equal(await fold.getAttribute('aria-expanded'), 'true', label + 'Space opens it');
    assert.equal(await page.evaluate((k) => localStorage.getItem(k), KEY1), '0');
    if (width === 390) assert.ok(await page.locator('#qa-panel-hide').isVisible() && (await page.locator('#qa-panel-hide').boundingBox()).height >= 44, label + 'open again, Close is back, 44px');

    // it never covers the page's footer: at the end of the page it sits above it
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    await page.waitForTimeout(150);
    box = await panel(page).boundingBox();
    const foot = await page.locator('.ep-footer').boundingBox();
    assert.ok(box.y + box.height <= foot.y + 1, label + 'above the footer: ' + JSON.stringify({ box, foot }));

    if (width === 1440 && scheme === 'light') {
      // folded, the choice comes back after the page reloads (installing more updates reloads it)
      await fold.click();
      await page.goto(url);
      await page.locator('#qa-out-tag', { hasText: 'Running' }).waitFor();
      assert.equal(await fold.getAttribute('aria-expanded'), 'false', 'folded again on arrival');
      assert.equal(await page.locator('#qa-out-body').isVisible(), false);
      // a finished job leaves it as the person left it
      progress = { ...progress, status: 'done', exit_code: 0, output: '2 updates installed.', finished_at: utc(new Date()) };
      await page.locator('#qa-out-tag', { hasText: 'Finished' }).waitFor();
      assert.equal(await fold.getAttribute('aria-expanded'), 'false', 'finished: still folded');
      assert.equal(await panel(page).getAttribute('data-tile-tone'), 'done');
      assert.equal(await page.evaluate(() => document.getElementById('qa-output-card').classList.contains('is-busy')), false, 'the dot stops');
      assert.equal(await page.locator('#qa-out-live').textContent(), name + ': Finished');

      // another person on this browser keeps their own choice
      await page.goto(base + '/__gallery_signin.php?uid=2');
      await page.goto(url);
      await page.locator('#qa-out-tag', { hasText: 'Finished' }).waitFor();
      assert.equal(await fold.getAttribute('aria-expanded'), 'true', 'a technician who never folded it sees it open');
      await page.goto(base + '/__gallery_signin.php?uid=1');

      // a failure opens it again, even folded, and that is not kept as the person's choice
      progress = { ...progress, status: 'running', exit_code: null, output: 'Installing…', finished_at: null };
      await page.goto(url);
      await page.locator('#qa-out-tag', { hasText: 'Running' }).waitFor();
      assert.equal(await fold.getAttribute('aria-expanded'), 'false');
      progress = { ...progress, status: 'error', exit_code: 1, output: 'Windows Update could not install KB5068861.', finished_at: utc(new Date()) };
      await page.locator('#qa-out-tag', { hasText: 'Failed (exit code 1)' }).waitFor();
      assert.equal(await fold.getAttribute('aria-expanded'), 'true', 'a failure never hides in the slim bar');
      assert.equal(await page.locator('#qa-output').innerText(), 'Windows Update could not install KB5068861.');
      assert.equal(await panel(page).getAttribute('data-tile-tone'), 'failed');
      assert.equal(await page.evaluate((k) => localStorage.getItem(k), KEY1), '1', 'still folded by choice');
      const failed = await tileLook(page);
      assert.ok(failed.edge >= 3 && failed.dot >= 3 && failed.state >= 4.5, 'the failed look reads too: ' + JSON.stringify(failed));
    }
    await context.close();
  }

  assert.deepEqual(errors, []);
  console.log('PASS: the Run tab: one row per tool with a Run button in view; a plain check runs at once with the request it always sent; a tool that asks first opens the dialog, which takes its parameters; the result panel says Waiting, Running, Finished or Failed with the exit code, when and how long, beside the tools on a wide screen and in view elsewhere; Copy and Close; Recent commands in plain columns with View result; rows added later match; tools that cannot load say so; an offline computer says so; a phone gets 44px buttons and no sideways scroll. The status tile: at 1440 and 390, light and dark, it stands out from the cards (4px edge in its state\'s colour, its own bar, a shadow above it, readable words, dot and chevron), stays at the foot of the window while scrolling, clear of Westy and above the footer; it folds to a slim bar by mouse and keyboard, says "1 more running", keeps the choice per person across a reload, stays folded when a job finishes, opens again on a failure without keeping that, speaks once per state, and does not pulse when motion is reduced.');
} finally {
  await browser?.close();
  gallery.kill('SIGINT');
  await new Promise((r) => setTimeout(r, 800));
  try { gallery.kill(); } catch {}
  await rm(out, { recursive: true, force: true }).catch(() => {});
}
