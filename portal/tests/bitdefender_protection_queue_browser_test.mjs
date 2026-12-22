/** Hold synthetic status replies in a real gallery list. Never submit an install. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.MP_BITDEFENDER_QUEUE_PORT || 18994);
assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
const base = 'http://127.0.0.1:' + port;
const out = await mkdtemp(path.join(os.tmpdir(), 'mp-bd-queue-'));
const errors = [];
let browser, log = '';
const gallery = spawn(process.execPath, [path.join(here, 'screens_gallery.mjs'), '--serve', '--out', out],
  { env: { ...process.env, MP_GALLERY_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
gallery.stdout.on('data', v => { log += v; });
gallery.stderr.on('data', v => { log += v; });

const failure = "Milepost could not read this client's Bitdefender report just now (14:25 UTC). Try again.";
const disconnected = 'This client is not connected to Bitdefender.';
function answer(client, ids, outcome) {
  const state = outcome === 'interrupted' ? 'unavailable' : outcome;
  const report = { state };
  if (outcome === 'interrupted') report.retry = true;
  const computers = ids.map(agent_id => {
    const install = state === 'ok' && agent_id === 1010;
    const key = install ? 'unprotected' : state === 'ok' ? 'protected' : 'unknown';
    const label = install ? 'No managed Bitdefender' : state === 'ok' ? 'Protected' : 'Cannot tell';
    const why = state === 'unavailable' ? failure : state === 'not_connected' ? disconnected : 'Checked.';
    return { agent_id, key, label, why, notes: [], next: {
      text: install ? 'Install protection' : 'Open client report',
      href: 'bitdefender.php?tab=computers&client_id=' + client + (install ? '&agent_id=' + agent_id : ''),
    } };
  });
  return { client_id: client, report, computers };
}

async function openList() {
  const page = await browser.newPage();
  page.on('pageerror', error => errors.push(error.message));
  await page.context().addCookies([{ name: 'mp_gallery_dataset', value: 'connected', url: base },
    { name: 'mp_gallery_setup', value: '1', url: base }]);
  await page.route('**/*', route => new URL(route.request().url()).origin === base ? route.continue() : route.abort());
  await page.goto(base + '/__gallery_signin.php?uid=2');
  const start = Date.now() + 60000;
  await page.clock.install({ time: start - 10000 });
  await page.clock.pauseAt(start);
  const calls = [], pending = [];
  let peak = 0;
  await page.route(base + '/bitdefender_status.php?*', route => {
    const client = Number(new URL(route.request().url()).searchParams.get('client_id'));
    calls.push(client);
    pending.push({ route, client });
    peak = Math.max(peak, pending.length);
  });
  assert.equal((await page.goto(base + '/bitdefender.php')).status(), 200);
  const rows = id => page.locator('[data-bd-client="' + id + '"]');
  const order = await page.locator('[data-bd-computer-row]').evaluateAll(nodes =>
    [...new Set(nodes.map(row => Number(row.dataset.bdClient)))]);
  assert.equal(order.length, 4);
  assert.equal(order[0], 20, 'the first gallery client includes eligible Windows computer 1010');
  async function held(client) {
    for (let i = 0; !pending.length && i < 250; i++) await wait(20);
    await wait(50); // Give any overlapping request time to reach the route.
    assert.equal(peak, 1, 'only one outstanding request');
    assert.equal(pending[0]?.client, client, 'requests follow queue order');
  }
  async function reply(client, outcome = 'ok') {
    await held(client);
    const ids = await rows(client).evaluateAll(nodes => nodes.map(row => Number(row.dataset.bdAgent)));
    const { route } = pending.shift();
    if (outcome === 'abort') return route.abort();
    if (outcome === 503) return route.fulfill({ status: 503 });
    await route.fulfill({ json: answer(client, ids, outcome) });
  }
  const progress = text => page.getByText(text, { exact: true }).waitFor({ timeout: 5000 });
  const retry = page.locator('[data-bd-retries] button:has-text("Try again")');
  return { page, rows, order, calls, held, reply, progress, retry };
}

try {
  for (let i = 0; i < 900 && !/sign in:/.test(log); i++) await wait(200);
  assert.match(log, /sign in:/, 'gallery started: ' + log.slice(-800));
  browser = await chromium.launch({ headless: true });

  // The delayed retry goes behind the remaining clients, even when it becomes due during a read.
  {
    const { page, rows, order, calls, held, reply, progress, retry } = await openList();
    await reply(20, 'interrupted');
    await held(order[1]);
    const tags = rows(20).locator('[data-bd-verdict] .tag');
    assert.deepEqual(await tags.allTextContents(), Array(await rows(20).count()).fill('Checking…'));
    assert.equal(await retry.count(), 0);
    await progress('Read 0 of 4 clients.');
    await page.clock.fastForward(5000);
    for (const id of order.slice(1)) await reply(id);
    await reply(20);
    await progress('Read 4 of 4 clients.');
    assert.deepEqual(calls, [...order, 20]);
    assert.equal(await page.locator('[data-bd-agent="1010"] [data-bd-next] a').textContent(), 'Install protection');
    assert.equal(await rows(20).locator('[data-bd-verdict] .tag:has-text("Checking")').count(), 0);
    assert.equal(await retry.count(), 0);
    await page.close();
  }
  {
    const { page, rows, order, calls, reply, progress, retry } = await openList();
    await reply(20, 'interrupted');
    for (const id of order.slice(1)) await reply(id);
    await progress('Read 3 of 4 clients.');
    await page.clock.fastForward(4999);
    await wait(50);
    assert.deepEqual(calls, order);
    await page.clock.fastForward(1);
    await reply(20, 'interrupted');
    await progress('Read 3 of 4 clients. 1 could not be read.');
    for (const text of await rows(20).allTextContents()) {
      assert.ok(text.includes('Cannot tell') && text.includes(failure));
      assert.ok(!text.includes('Install protection'));
    }
    assert.equal(await retry.count(), 1);
    await page.clock.fastForward(6000);
    await wait(50);
    assert.deepEqual(calls, [...order, 20]);
    await page.close();
  }
  // A manual retry waits behind a held read and does not reset the automatic allowance.
  {
    const { page, order, calls, held, reply, progress, retry } = await openList();
    await reply(20, 'interrupted');
    for (const id of order.slice(1)) await reply(id, 'unavailable');
    await progress('Read 0 of 4 clients. 3 could not be read.');
    await page.clock.fastForward(5000);
    await reply(20, 'interrupted');
    await progress('Read 0 of 4 clients. 4 could not be read.');
    await retry.first().click();
    await held(order[1]);
    await retry.last().click();
    await reply(order[1]);
    await reply(20, 'interrupted');
    await progress('Read 1 of 4 clients. 3 could not be read.');
    await page.clock.fastForward(6000);
    await wait(50);
    assert.deepEqual(calls, [...order, 20, order[1], 20]);
    await page.close();
  }
  {
    const { page, rows, order, calls, reply, progress, retry } = await openList();
    const outcomes = ['unavailable', 503, 'abort', 'not_connected'];
    for (const [i, id] of order.entries()) await reply(id, outcomes[i]);
    await progress('Read 1 of 4 clients. 3 could not be read.');
    assert.equal(await retry.count(), 3);
    for (const text of await rows(order[3]).allTextContents()) assert.ok(text.includes(disconnected));
    await page.clock.fastForward(6000);
    await wait(50);
    assert.deepEqual(calls, order);
    await page.close();
  }
  assert.deepEqual(errors, []);
  process.stdout.write('PASS  serial Protection reads, delayed and manual retries, and terminal failures\n');
} finally {
  await browser?.close();
  gallery.kill('SIGINT');
  await wait(800);
  try { gallery.kill(); } catch {}
  await rm(out, { recursive: true, force: true }).catch(() => {});
}
