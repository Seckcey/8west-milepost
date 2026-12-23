/** A real gallery window and a synthetic progress feed. No installation or provider request. */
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
const port = Number(process.env.MP_BITDEFENDER_PROGRESS_PORT || 18993);
assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
const base = 'http://127.0.0.1:' + port;
const out = await mkdtemp(path.join(os.tmpdir(), 'mp-bd-progress-'));
const errors = [];
let browser, log = '';
const gallery = spawn(process.execPath, [path.join(here, 'screens_gallery.mjs'), '--serve', '--out', out],
  { env: { ...process.env, MP_GALLERY_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
gallery.stdout.on('data', v => { log += v; });
gallery.stderr.on('data', v => { log += v; });

const labels = {
  requested: 'Requested', picked_up: 'Picked up by the computer', downloading: 'Downloading the installer',
  verified: 'Installer checked', installing: 'Installing', awaiting: 'Waiting for Bitdefender to confirm', protected: 'Protected',
};

function feed(state) {
  const at = '2026-12-19 12:00:00';
  const computer = { online: !['requested', 'downloading'].includes(state), last_seen_at: state === 'requested' ? null : at };
  if (!state) return { found: false, computer, deployment: null, steps: [], events: [], step_seconds: 0 };
  const failed = state === 'failed';
  const final = failed || state === 'succeeded';
  const current = { requested: 0, downloading: 2, installing: 4, failed: 4, succeeded: 6 }[state];
  const steps = Object.entries(labels).map(([key, label], i) => ({
    key, label, at: i <= current ? at : null,
    status: i < current || state === 'succeeded' ? 'done' : i > current ? 'pending' : failed ? 'failed' : 'current',
  }));
  const stateText = failed ? 'Installation failed' : steps[current].label;
  return { found: true, computer, steps, step_seconds: 3, events: [],
    deployment: { id: 41, state, state_text: stateText, reason_text: failed ? 'The installer stopped.' : '',
      package_name: 'Example', created_at: at, updated_at: at, final, failed } };
}

try {
  for (let i = 0; i < 900 && !/sign in:/.test(log); i++) await new Promise(r => setTimeout(r, 200));
  assert.match(log, /sign in:/, 'the screens gallery server started: ' + log.slice(-800));
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 520, height: 680 } });
  const index = await context.newPage();
  await index.goto(base + '/__gallery_signin.php?uid=2');
  await index.goto(base + '/computers.php');
  const href = await index.locator('a.cl-name').filter({ hasText: 'Front desk 1' }).first().getAttribute('href');
  const id = new URL(href, base).searchParams.get('id');
  assert.ok(id);
  await index.close();

  // Exercise the computer's real delegated confirmation with a local, inert POST target.
  for (const mode of ['opened', 'blocked', 'throws', 'missing', 'invalid']) {
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    await page.clock.setFixedTime(new Date(Date.now() + 3600000));
    const response = await page.goto(base + '/agent.php?id=' + id + '&tab=actions');
    const serverTime = Math.floor(Date.parse(response.headers().date) / 1000);
    assert.ok(Number.isSafeInteger(serverTime) && serverTime > 0);
    await page.route('**/__install_probe', route => route.fulfill({ status: 204 }));
    await page.evaluate(({ mode, id, serverTime }) => {
      window.calls = [];
      window.open = (...args) => {
        window.calls.push(args);
        if (mode === 'throws') throw new Error('Blocked');
        return mode === 'blocked' ? null : {};
      };
      const form = document.createElement('form');
      form.method = 'post';
      form.action = '__install_probe';
      form.dataset.bdInstallForm = id;
      if (mode !== 'missing') form.dataset.bdSince = mode === 'invalid' ? '123bad' : String(serverTime);
      form.dataset.cpConfirm = 'Install Bitdefender on this computer?';
      const button = document.createElement('button');
      button.textContent = 'Test installation';
      form.append(button);
      document.body.append(form);
    }, { mode, id, serverTime });
    await page.getByText('Test installation', { exact: true }).click();
    await page.locator('#cp-confirm[open]').waitFor();
    assert.deepEqual(await page.evaluate(() => window.calls), [], 'no popup before confirmation');
    const rendered = await page.locator('form[action="__install_probe"]').getAttribute('data-bd-since');
    const submitted = page.waitForRequest(r => r.url() === base + '/__install_probe' && r.method() === 'POST');
    await page.locator('#cp-confirm [data-cp-confirm-ok]').click();
    await submitted;
    const calls = await page.evaluate(() => window.calls);
    assert.equal(calls.length, 1, mode);
    const since = mode === 'missing' || mode === 'invalid' ? null : rendered;
    assert.equal(new URL(calls[0][0], base).searchParams.get('since'), since, 'server time wins over a fast browser clock');
    assert.deepEqual(calls[0], ['bitdefender_progress_view.php?id=' + id + (since === null ? '' : '&since=' + since),
      'mp-bd-progress-' + id, 'width=520,height=680']);
    await page.close();
  }

  async function open(states) {
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    let reads = 0;
    await page.route('**/bitdefender_progress.php?*', async route => {
      assert.equal(new URL(route.request().url()).searchParams.get('id'), id);
      await route.fulfill({ json: feed(states[Math.min(reads++, states.length - 1)]) });
    });
    const start = Date.now() + 60000;
    await page.clock.install({ time: start - 10000 });
    await page.clock.pauseAt(start);
    const response = await page.goto(base + '/bitdefender_progress_view.php?id=' + id);
    assert.equal(response.status(), 200, 'progress window loads');
    return { page, reads: () => reads, body: () => page.locator('body').innerText(),
      shows: text => page.getByText(text, { exact: false }).first().waitFor({ timeout: 5000 }) };
  }

  const live = await open(['requested', 'installing', 'succeeded']);
  await live.shows('This computer is offline. The installation starts when it checks in.');
  const layout = await live.page.evaluate(() => {
    const title = document.querySelector('header h1');
    const help = document.querySelector('header > a[href="help.php#mp-bitdefender-install"]');
    const status = document.querySelector('#bd-status');
    const box = help.getBoundingClientRect();
    const heading = title.getBoundingClientRect();
    const top = status.getBoundingClientRect().top;
    help.style.display = 'none';
    const withoutHelp = status.getBoundingClientRect().top;
    help.style.removeProperty('display');
    return {
      title: title.textContent, width: box.width, height: box.height,
      beside: box.left >= heading.right && box.right <= innerWidth && box.top >= heading.top && box.bottom <= heading.bottom,
      singleLine: Math.abs(heading.height - parseFloat(getComputedStyle(title).lineHeight)) < 1,
      stable: top === withoutHelp,
    };
  });
  assert.deepEqual(layout, { title: 'Bitdefender installation', width: 32, height: 32,
    beside: true, singleLine: true, stable: true }, 'help fits the 520px popup without shifting progress');
  assert.doesNotMatch(await live.body(), /\bProtected\b/);
  assert.equal(live.reads(), 1);
  await live.page.clock.runFor(2999);
  assert.equal(live.reads(), 1);
  await live.page.clock.runFor(1);
  await live.shows('Installing can take up to 30 minutes.');
  await live.shows('Time on this step: 3 seconds');
  assert.match(await live.body(), /Installer checked/);
  assert.doesNotMatch(await live.body(), /\bProtected\b|This computer is offline|Open this computer/);
  await live.page.clock.runFor(3000);
  await live.shows('Protected');
  assert.equal(live.reads(), 3);
  await live.page.clock.runFor(12000);
  assert.equal(live.reads(), 3, 'polling stops at success');
  await live.page.close();

  const away = await open(['downloading']);
  await away.shows('This computer is offline.');
  assert.doesNotMatch(await away.body(), /starts when it checks in/, 'an installation that already started');
  await away.page.close();

  const failed = await open(['failed']);
  await failed.shows('The installer stopped.');
  assert.equal(await failed.page.getByRole('link', { name: 'Open this computer' }).getAttribute('href'), 'agent.php?id=' + id + '&tab=actions#bitdefender-deploy');
  assert.doesNotMatch(await failed.body(), /\bProtected\b/);
  await failed.page.clock.runFor(9000);
  assert.equal(failed.reads(), 1, 'polling stops at failure');
  await failed.page.close();

  const empty = await open([null]);
  const message = 'No installation request has been saved yet. The page you came from says what happened.';
  await empty.page.clock.runFor(29000);
  assert.ok(!(await empty.body()).includes(message));
  await empty.page.clock.runFor(1000);
  await empty.shows(message);
  assert.doesNotMatch(await empty.body(), /\bProtected\b/);
  await empty.page.clock.runFor(275000);
  const last = empty.reads();
  await empty.page.clock.runFor(12000);
  assert.equal(empty.reads(), last, 'the window stops asking once the page behind it has given up');
  await empty.page.close();
  assert.deepEqual(errors, []);
  process.stdout.write('PASS  progress advances, explains offline and missing starts, and stops at final states\n');
} finally {
  await browser?.close();
  gallery.kill('SIGINT');
  await new Promise(r => setTimeout(r, 800));
  try { gallery.kill(); } catch {}
  await rm(out, { recursive: true, force: true }).catch(() => {});
}
