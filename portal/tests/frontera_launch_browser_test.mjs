/**
 * Run from Milepost with Playwright installed.
 *
 * NODE_PATH=<modules> node portal/tests/frontera_launch_browser_test.mjs <Frontera server directory>
 * Set MP_FRONTERA_BROWSER_OUT to save synthetic screenshots.
 * On Windows, set MP_FRONTERA_FOREGROUND_HARNESS to an absolute build path to EightWestAgent.Tests.exe
 * to register and verify the service status lane using the cached Go toolchain and disposable fixture.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, realpath, rmdir, stat, unlink, writeFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = process.argv[2];
assert.ok(serverDir, 'Supply the Frontera Go server directory');
const { chromium } = createRequire(import.meta.url)('playwright');
let harnessPath = process.env.MP_FRONTERA_FOREGROUND_HARNESS;
if (harnessPath) {
  const localTestBuild = path => /^[a-z]:[\\/]/i.test(path) && basename(path).toLowerCase() === 'eightwestagent.tests.exe';
  assert.ok(process.platform === 'win32' && localTestBuild(harnessPath), 'Use an absolute local Windows test build path.');
  harnessPath = await realpath(harnessPath);
  assert.ok(localTestBuild(harnessPath) && (await stat(harnessPath)).isFile(), 'The test build must be a local file.');
}

const controlDir = await mkdtemp(join(tmpdir(), 'frontera-browser-'));
const stopFile = join(controlDir, 'stop');
const screenshots = process.env.MP_FRONTERA_BROWSER_OUT;
let browser;
let fixture;
let fixtureExit;
let fixtureLog = '';
let foreground;
let primaryFailure;

function exactState(reply, state) {
  return reply?.state === state && Object.keys(reply).length === 1;
}

function agentPost(port, payload) {
  return new Promise((done, fail) => {
    const unavailable = () => fail(new Error('The loopback agent fixture did not return a reply.'));
    const post = httpRequest({
      hostname: '127.0.0.1', port, path: '/api/frontera.php', method: 'POST', agent: false,
      signal: AbortSignal.timeout(4000),
      headers: { Authorization: 'Bearer example-enrollment-bearer', 'X-Forwarded-Proto': 'https',
        'Content-Type': 'application/json' },
    }, response => {
      let body = '';
      response.setEncoding('utf8');
      response.on('error', unavailable);
      response.on('data', chunk => {
        body += chunk;
        if (body.length > 2048) {
          unavailable();
          response.destroy();
        }
      });
      response.on('aborted', unavailable);
      response.on('end', () => {
        if (response.statusCode !== 200) return unavailable();
        try { done(JSON.parse(body)); } catch { unavailable(); }
      });
    });
    post.on('error', unavailable);
    post.end(JSON.stringify(payload));
  });
}

function startForeground(path, port) {
  const child = spawn(path, ['--frontera-foreground-portal-fixture'], {
    stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
  });
  const closed = new Promise(done => {
    child.once('error', () => done(-1));
    child.once('close', done);
  });
  child.stdin.on('error', () => {});
  const stdout = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const lines = stdout[Symbol.asyncIterator]();
  const timedOut = Symbol('foreground fixture timeout');
  const within = (task, ms) => Promise.race([task, delay(ms, timedOut, { ref: false })]);
  let publicKey;
  let proof;

  async function line() {
    const result = await within(lines.next(), 6000);
    assert.ok(result !== timedOut && !result.done && result.value.length <= 2048,
      'The foreground fixture omitted a protocol record.');
    return result.value;
  }

  async function exchange(op) {
    let payload;
    try { payload = JSON.parse(await line()); }
    catch { throw new Error('The foreground fixture omitted a valid request.'); }
    assert.ok(payload?.op === op && typeof payload.public_key === 'string' && /^04[a-f0-9]{128}$/.test(payload.public_key)
      && Object.keys(payload).length === (op === 'poll' ? 2 : 4)
      && (op === 'poll' || (payload.user_id === 42 && typeof payload.signature === 'string'
        && /^[a-f0-9]{128}$/.test(payload.signature))),
    'The foreground fixture emitted an unexpected operation or schema.');
    publicKey ??= payload.public_key;
    assert.ok(publicKey === payload.public_key, 'The foreground proof uses one enrollment key.');
    const reply = await agentPost(port, payload);
    if (op === 'prove') proof = payload;
    child.stdin.write(JSON.stringify(reply) + '\n');
    return reply;
  }

  return {
    async register() {
      assert.ok(exactState(await exchange('poll'), 'registered'), 'The Windows foreground lane registers the fresh key.');
    },
    async verify() {
      // The pending browser action and the ordinary service poll cadence can overlap.
      for (let poll = 0; poll < 7; poll++) {
        const reply = await exchange('poll');
        if (exactState(reply, 'registered')) continue;
        assert.ok(reply?.state === 'challenge' && Object.keys(reply).length === 3
          && reply.user_id === 42 && typeof reply.challenge === 'string' && /^[a-f0-9]{308}$/.test(reply.challenge),
        'The broker supplies a fresh proof-only challenge for the requesting technician.');
        assert.ok(exactState(await exchange('prove'), 'authorized'), 'The broker accepts the CNG proof without a media grant.');
        assert.ok(await line() === 'VERIFIED', 'The local status link receives the enrollment receipt.');
        return;
      }
      throw new Error('The broker did not challenge the synthetic foreground worker.');
    },
    async replayRefused() {
      assert.ok(proof && exactState(await agentPost(port, proof), 'unavailable'),
        'The broker refuses a replay of the accepted proof after staff Stop.');
    },
    async stop() {
      child.stdin.end('STOP\n');
      assert.ok(await line() === 'CLOSED', 'Local Stop closes and retires the foreground link independently.');
      assert.equal(await within(closed, 5000), 0, 'The foreground fixture exits successfully.');
      const tail = await within(lines.next(), 5000);
      assert.ok(tail !== timedOut && tail.done, 'The foreground fixture emitted no requests after local Stop.');
    },
    async dispose() {
      child.stdin.destroy();
      stdout.close();
      if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
      assert.notEqual(await within(closed, 5000), timedOut, 'The foreground fixture child stopped.');
    },
  };
}

try {
  if (screenshots) await mkdir(screenshots, { recursive: true });
  browser = await chromium.launch();
  fixture = spawn(process.env.MP_FRONTERA_PHP || 'php',
    [join(here, 'frontera_launch_test.php'), '--serve', '--go', resolve(serverDir),
      ...(harnessPath ? ['--foreground-status'] : [])], {
      env: { ...process.env, MP_FRONTERA_BROWSER_STOP_FILE: stopFile },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  fixture.stdout.on('data', chunk => { fixtureLog += chunk; });
  fixture.stderr.on('data', chunk => { fixtureLog += chunk; });
  fixture.on('error', error => { fixtureLog += String(error); });
  fixtureExit = new Promise(done => fixture.once('close', done));

  const deadline = Date.now() + 35_000;
  let headUrl;
  while (!headUrl && Date.now() < deadline && fixture.exitCode === null && fixture.pid) {
    headUrl = fixtureLog.match(/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/fixture-head\.php$/m)?.[0];
    if (!headUrl) await delay(100);
  }
  assert.ok(headUrl, 'The Frontera browser fixture reached ready state.\n' + fixtureLog.slice(-1200));

  const origin = new URL(headUrl).origin;
  let verification;
  if (harnessPath) {
    foreground = startForeground(harnessPath, new URL(headUrl).port);
    await foreground.register();
    verification = foreground.verify().then(() => null, error => error);
  }
  const posts = [];
  const pageErrors = [];
  const staffAction = request => request.method() === 'POST' && request.url() === origin + '/frontera.php'
    ? new URLSearchParams(request.postData()).get('action')
    : null;

  for (const [name, viewport] of [
    ['desktop', { width: 1440, height: 900 }],
    ['phone', { width: 390, height: 844 }],
  ]) {
    const context = await browser.newContext({
      viewport,
      isMobile: name === 'phone',
      hasTouch: name === 'phone',
      extraHTTPHeaders: { 'X-Forwarded-Proto': 'https' },
    });
    await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const page = await context.newPage();
    let progressBody;
    let mediaAssetRequested = false;
    page.setDefaultTimeout(12_000);
    page.on('pageerror', error => pageErrors.push(error.message));
    page.on('request', request => {
      const action = staffAction(request);
      if (action) posts.push(action);
      if (action === 'progress') progressBody = request.postData();
      if (request.url().startsWith(origin + '/frontera/managed')) mediaAssetRequested = true;
    });

    try {
      await page.goto(headUrl);
      await page.getByRole('heading', { name: 'Front desk', exact: true }).waitFor();
      const summary = page.locator('.cp-actions > details > summary').filter({ hasText: /^\s*Connect\s*$/ });
      const menu = summary.locator('xpath=..');
      const rustDesk = menu.getByRole('link', { name: 'RustDesk', exact: true });
      const frontera = menu.getByRole('button', { name: 'Frontera', exact: true });

      assert.equal(await rustDesk.isVisible(), false, 'The Connect options start closed');
      await summary.focus();
      await page.keyboard.press('Enter');
      await rustDesk.waitFor({ state: 'visible' });
      assert.equal(await rustDesk.getAttribute('href'), 'remote.php?id=31', 'RustDesk keeps its existing device link');

      const box = await menu.locator(':scope > div').boundingBox();
      assert.ok(box && box.x >= -1 && box.y >= 0
        && box.x + box.width <= viewport.width + 1 && box.y + box.height <= viewport.height,
        name + ' shows the entire provider menu');
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        name + ' keeps the page within the viewport');
      if (screenshots) await page.screenshot({ path: join(screenshots, 'frontera-connect-' + name + '.png') });

      if (name === 'desktop') {
        await page.keyboard.press('Tab');
        assert.equal(await rustDesk.evaluate(element => element === document.activeElement), true);
        await page.keyboard.press('Tab');
        assert.equal(await frontera.evaluate(element => element === document.activeElement), true);
        const [connect] = await Promise.all([
          page.waitForResponse(response => staffAction(response.request()) === 'connect'),
          page.keyboard.press('Enter'),
        ]);
        assert.equal(connect.status(), 202);
        if (foreground) {
          assert.ok((await connect.text()).includes('Connecting with Frontera'), 'The staff Connect request starts pending.');
        } else {
          await page.getByRole('heading', { name: 'Connecting with Frontera' }).waitFor();
          if (screenshots) await page.screenshot({ path: join(screenshots, 'frontera-pending.png') });
        }
        assert.equal(await page.locator('input[name="code"], input[type="password"]').count(), 0);

        if (foreground) {
          const proofError = await verification;
          if (proofError) throw proofError;
          await page.getByRole('heading', { name: 'Computer verified', exact: true }).waitFor();
          if (screenshots) await page.screenshot({ path: join(screenshots, 'frontera-verified.png') });
          assert.ok(progressBody && !mediaAssetRequested && await page.locator('#frontera-managed').count() === 0,
            'The ordinary status receipt is shown without loading a live viewer.');
        } else {
          const autoProgress = await page.waitForResponse(response => staffAction(response.request()) === 'progress');
          assert.equal(autoProgress.status(), 202);
          assert.deepEqual(await autoProgress.json(), { state: 'pending' });
        }

        const [stop] = await Promise.all([
          page.waitForResponse(response => staffAction(response.request()) === 'stop'),
          page.getByRole('button', { name: 'Stop', exact: true }).click(),
        ]);
        assert.equal(stop.status(), 200);
        await page.getByRole('heading', { name: 'Frontera stopped' }).waitFor();
        assert.equal(await page.locator('#frontera-message').textContent(), 'The connection request was cancelled.',
          'Pending or proof-only Stop reports broker cancellation.');
        if (foreground) {
          const stale = await context.request.post(origin + '/frontera.php', {
            data: progressBody, maxRedirects: 0, timeout: 4000,
            headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
          });
          assert.ok(stale.status() === 503 && exactState(await stale.json(), 'unavailable'),
            'The prior status receipt cannot be replayed after staff Stop.');
          await foreground.replayRefused();
          await foreground.stop();
        }
      }
      assert.equal(mediaAssetRequested, false, 'The proof-only menu does not probe or load the viewer.');
    } finally {
      await context.close();
    }
  }
  assert.deepEqual(posts.filter(action => action !== 'progress'), ['connect', 'stop'],
    'Only the explicit Connect and Stop actions submit');
  assert.deepEqual(pageErrors, [], 'The Connect and Stop path has no browser exceptions');
  console.log(foreground
    ? 'Frontera browser: Windows CNG enrollment, Computer verified, Stop replay refusal, and local close passed.'
    : 'Frontera browser: desktop and phone menus, keyboard Connect, and one Stop passed.');
} catch (error) {
  primaryFailure = error;
  throw error;
} finally {
  try {
    try {
      try {
        await foreground?.dispose();
      } finally {
        await browser?.close();
      }
    } finally {
      if (fixtureExit) {
        await writeFile(stopFile, 'stop\n');
        const exitCode = await Promise.race([fixtureExit, delay(5000, null, { ref: false })]);
        if (exitCode === null) fixture.kill();
        await unlink(stopFile);
        await rmdir(controlDir);
        assert.equal(exitCode, 0, 'The loopback fixture stopped cleanly');
      } else {
        await rmdir(controlDir);
      }
    }
  } catch (cleanupError) {
    if (primaryFailure) throw new AggregateError([primaryFailure, cleanupError], 'The test and fixture cleanup both failed.');
    throw cleanupError;
  }
}
