/**
 * Run with the built Frontera web/dist and Playwright Chromium installed.
 * NODE_PATH=<modules> node portal/tests/frontera_media_browser_test.mjs <Frontera server directory>
 * MP_FRONTERA_BROWSER_OUT can point at a directory for synthetic screenshots.
 * On Windows, MP_FRONTERA_PROOF_HARNESS can point at the absolute EightWestAgent.Tests.exe
 * path. That run covers the viewer-stop scenario with one fresh CNG device key.
 * MP_FRONTERA_TEST_STARTUP_ONLY=1 runs the waiting, import and pre-attachment Stop cases.
 * MP_FRONTERA_TEST_RENEW=1 runs the viewer-stop scenario with two signed renewals.
 * MP_FRONTERA_TEST_READINESS=1 requires the Windows harness, exercises a
 * readiness handle and broker repoll, and includes the two signed renewals.
 * MP_FRONTERA_TEST_RELAY=1 runs the Windows CNG two-renewal scenario over loopback TURN.
 * MP_FRONTERA_TEST_SYNTHETIC_RELAY=1 with MP_FRONTERA_TEST_RENEW=1 qualifies the packaged
 * loopback TURN viewer with an ephemeral Node device key in an isolated Linux lab.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rmdir, stat, unlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { checkManagedViewerPreflight } from './frontera_preflight_browser_cases.mjs';

const here = dirname(fileURLToPath(import.meta.url));
assert.ok(process.argv[2], 'Supply the Frontera server directory.');
const serverDir = resolve(process.argv[2]);
const webDir = join(dirname(serverDir), 'web');
const output = process.env.MP_FRONTERA_BROWSER_OUT;
const loopback = /^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/;
const windowsProof = process.env.MP_FRONTERA_PROOF_HARNESS;
const testReadiness = process.env.MP_FRONTERA_TEST_READINESS === '1';
const renewRequested = process.env.MP_FRONTERA_TEST_RENEW === '1';
const testRenewal = testReadiness || renewRequested;
const testWindowsRelay = process.env.MP_FRONTERA_TEST_RELAY === '1';
const testSyntheticRelay = process.env.MP_FRONTERA_TEST_SYNTHETIC_RELAY === '1';
const testRelay = testWindowsRelay || testSyntheticRelay;
const testStartup = process.env.MP_FRONTERA_TEST_STARTUP_ONLY === '1';
assert.ok(!testSyntheticRelay || (process.platform === 'linux' && renewRequested
  && !windowsProof && !testWindowsRelay && !testReadiness && !testStartup && process.env.MP_FRONTERA_TEST_WFH !== '1'),
  'The synthetic relay needs Linux, explicit signed renewals and the standalone staff fixture.');
assert.ok(!testStartup || (!windowsProof && !testRenewal && !testRelay),
  'Startup-only checks use the standalone synthetic proof flow.');
const relayHostOrigin = 'https://frontera-host.invalid';
if (windowsProof) {
  assert.ok(process.platform === 'win32' && isAbsolute(windowsProof)
    && basename(windowsProof).toLowerCase() === 'eightwestagent.tests.exe',
  'MP_FRONTERA_PROOF_HARNESS needs an absolute Windows EightWestAgent.Tests.exe path.');
  assert.ok(await stat(windowsProof).then(info => info.isFile()).catch(() => false),
    'The requested Windows proof harness does not exist.');
}
assert.ok(!testWindowsRelay || (windowsProof && testRenewal),
  'MP_FRONTERA_TEST_RELAY=1 needs the Windows proof harness and signed renewals.');
assert.ok(!testReadiness || windowsProof,
  'MP_FRONTERA_TEST_READINESS=1 needs MP_FRONTERA_PROOF_HARNESS.');
const { chromium, request } = createRequire(import.meta.url)('playwright');
const control = await mkdtemp(join(tmpdir(), 'mp-frontera-media-control-'));
let fixture;
let fixtureExit;
let browser;
let agent;
const stopAuditTrail = [];

async function expectStopAudit() {
  const deadline = Date.now() + 5000;
  const signal = AbortSignal.timeout(5000);
  const expected = stopAuditTrail.join('\n') + '\n';
  while (Date.now() < deadline && fixture.exitCode === null) {
    const log = await readFile(join(control, 'stop-audit'), { encoding: 'utf8', signal }).catch(error => {
      if (error.code === 'ENOENT') return '';
      throw new Error('Could not read the redacted Stop audit witness.');
    });
    if (log.length >= expected.length && log.endsWith('\n')) {
      assert.ok(log === expected, 'Only the expected Stop audit outcomes were recorded.');
      return;
    }
    await delay(50);
  }
  throw new Error('The fixture did not publish the expected Stop audit outcome.');
}

async function startFixture() {
  let stdout = '';
  let failedToSpawn = false;
  fixture = spawn(process.env.MP_FRONTERA_PHP || 'php',
    [join(here, 'frontera_media_fixture.php'), serverDir, control], { stdio: ['ignore', 'pipe', 'inherit'] });
  fixture.stdout.setEncoding('utf8');
  fixture.stdout.on('data', chunk => { stdout += chunk; });
  fixture.on('error', () => { failedToSpawn = true; });
  fixtureExit = new Promise(done => fixture.once('close', done));

  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline && !failedToSpawn && fixture.exitCode === null) {
    if (stdout.includes('\n')) {
      const ready = JSON.parse(stdout.slice(0, stdout.indexOf('\n')));
      assert.ok(loopback.test(ready.portal) && loopback.test(ready.browser) && ready.portal !== ready.browser,
        'The fixture reported distinct PHP and browser loopback origins.');
      return ready;
    }
    await delay(100);
  }
  throw new Error('The managed media fixture did not become ready.');
}

async function routeBrowserFixture(context, browserOrigin, relayHost) {
  if (testRelay) {
    await context.grantPermissions(['local-network-access'], { origin: relayHost ? relayHostOrigin : browserOrigin });
  }
  await context.route('**/*', route => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin === browserOrigin) return route.continue();
    if (!relayHost || url.origin !== relayHostOrigin || req.method() !== 'GET' || url.search || url.hash) return route.abort();
    switch (url.pathname) {
      case '/frontera/relay-lab-host':
        return route.fulfill({
          contentType: 'text/html',
          headers: { 'Content-Security-Policy':
            "default-src 'none'; script-src 'self'; style-src 'self'; media-src blob:; connect-src " +
              browserOrigin.replace(/^http:/, 'ws:') },
          body: '<!doctype html><html lang="en"><title>Frontera relay test host</title><body></body></html>',
        });
      case '/frontera/managed-relay-host.js':
        return route.fulfill({ contentType: 'text/javascript', path: join(webDir, 'dist', 'managed-relay-host.js') });
      case '/frontera/managed.css':
        return route.fulfill({ contentType: 'text/css', path: join(webDir, 'dist', 'managed.css') });
      default:
        return route.abort();
    }
  });
}

function timeLeft(deadline) {
  if (deadline === undefined) return 12_000;
  const remaining = deadline - Date.now();
  assert.ok(remaining > 0, 'The Windows proof exchange exceeded its five-second budget.');
  return remaining;
}

function within(deadline, task) {
  const timeout = Symbol('proof timeout');
  return Promise.race([task, delay(timeLeft(deadline), timeout, { ref: false })]).then(result => {
    assert.ok(result !== timeout, 'The Windows proof exchange timed out.');
    return result;
  });
}

function startWindowsProof(path, renewal) {
  const fixtureMode = testReadiness ? '--fixture-readiness-stdio' : renewal ? '--fixture-renew-stdio' : '--fixture-media-stdio';
  const child = spawn(path, [fixtureMode], {
    stdio: ['pipe', 'pipe', 'ignore'],
    windowsHide: true,
  });
  const closed = new Promise(done => {
    child.once('error', () => done(-1));
    child.once('close', done);
  });
  child.stdin.on('error', () => {});
  const stdout = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const lines = stdout[Symbol.asyncIterator]();
  async function receiveLine(deadline) {
    const { value, done } = await within(deadline, lines.next());
    assert.ok(!done && value.length <= 2048, 'The Windows proof fixture omitted a protocol record.');
    return value;
  }

  function sendLine(record, deadline) {
    return within(deadline, new Promise((done, fail) => {
      child.stdin.write(record + '\n', error => error ? fail(new Error('The Windows proof input closed early.')) : done());
    }));
  }

  return {
    async receive(op, deadline) {
      const value = await receiveLine(deadline);
      let row;
      try {
        row = JSON.parse(value);
      } catch {
        throw new Error('The Windows proof fixture emitted an invalid JSON record.');
      }
      assert.ok(row?.op === op && typeof row.public_key === 'string' && /^04[a-f0-9]{128}$/.test(row.public_key),
        'The Windows proof fixture emitted an unexpected operation.');
      const fields = { poll: 2, prove_media: 4, challenge_media: 4, renew_media: 5 }[op];
      const requiresSession = op === 'challenge_media' || op === 'renew_media';
      const signs = op === 'prove_media' || op === 'renew_media';
      assert.ok(Object.keys(row).length === fields && (op === 'poll' || row.user_id === 42)
        && (!requiresSession || mediaValue(row.session, 16))
        && (!signs || typeof row.signature === 'string' && /^[a-f0-9]{128}$/.test(row.signature)),
      'The Windows proof fixture emitted an invalid request schema.');
      return row;
    },
    reply(data, deadline) {
      return sendLine(JSON.stringify(data), deadline);
    },
    command(value, deadline) {
      return sendLine(value, deadline);
    },
    async expectMarker(expected, deadline) {
      assert.ok(await receiveLine(deadline) === expected, 'The Windows proof fixture omitted a result marker.');
    },
    async completed(deadline) {
      child.stdin.end();
      assert.equal(await within(deadline, closed), 0, 'The Windows proof fixture validated the final reply.');
      assert.ok((await within(deadline, lines.next())).done, 'The Windows proof fixture emitted an extra record.');
    },
    async close() {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      stdout.close();
      await Promise.race([closed, delay(2000, null, { ref: false })]);
    },
  };
}

async function agentCall(data, deadline) {
  const timeout = deadline === undefined ? 5000 : Math.min(5000, timeLeft(deadline));
  const response = await agent.post('/api/frontera.php', { data, maxRedirects: 0, timeout }).catch(() => {
    throw new Error('The synthetic enrolled-agent request failed.');
  });
  try {
    assert.equal(response.status(), 200, 'The synthetic enrolled-agent request was processed.');
    assert.ok(response.headers()['cache-control']?.includes('no-store'), 'The agent result is private.');
    return await response.json().catch(() => { throw new Error('The synthetic agent response was invalid.'); });
  } finally {
    await response.dispose();
  }
}

function mediaValue(encoded, bytes) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]+$/.test(encoded)) return false;
  const decoded = Buffer.from(encoded, 'base64url');
  return decoded.length === bytes && decoded.toString('base64url') === encoded && decoded.some(byte => byte !== 0);
}

function mediaReply(value, key) {
  return value && value.state === 'authorized' && Object.keys(value).length === 3
    && mediaValue(value.session, 16) && mediaValue(value[key], 32);
}

function signDeviceChallenge(privateKey, challenge) {
  return sign('sha256', Buffer.from(challenge, 'hex'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('hex');
}

function onlyState(value, state) {
  return value?.state === state && Object.keys(value).length === 1;
}

async function renewMedia(selection, privateKey, nativeProof) {
  const deadline = nativeProof ? Date.now() + 5000 : undefined;
  if (nativeProof) await nativeProof.command('RENEW', deadline);
  const challengeRequest = nativeProof ? await nativeProof.receive('challenge_media', deadline)
    : { op: 'challenge_media', ...selection };
  assert.ok(challengeRequest.session === selection.session && challengeRequest.public_key === selection.public_key
    && challengeRequest.user_id === selection.user_id, 'Renewal requests a challenge for the same session and enrolled key.');
  const renewal = await agentCall(challengeRequest, deadline);
  assert.ok(renewal?.state === 'renewal' && Object.keys(renewal).length === 3 && renewal.user_id === selection.user_id
    && typeof renewal.challenge === 'string' && /^[a-f0-9]{308}$/.test(renewal.challenge),
  'The broker returned an exact version 1 renewal challenge.');
  const transcript = Buffer.from(renewal.challenge, 'hex');
  const domain = Buffer.from('frontera-managed-device-proof-v1\0');
  assert.ok(transcript.subarray(0, domain.length).equals(domain) && transcript[domain.length] === 2
    && transcript.subarray(-48, -32).equals(Buffer.from(selection.session, 'base64url')),
  'The renewal challenge binds operation 2 and the existing session.');

  if (nativeProof) await nativeProof.reply(renewal, deadline);
  const proof = nativeProof ? await nativeProof.receive('renew_media', deadline)
    : { ...challengeRequest, op: 'renew_media', signature: signDeviceChallenge(privateKey, renewal.challenge) };
  assert.ok(proof.session === selection.session && proof.public_key === selection.public_key
    && proof.user_id === selection.user_id, 'The renewal proof preserves the active session and enrolled key.');
  const reply = await agentCall(proof, deadline);
  assert.ok(onlyState(reply, 'renewed'), 'Renewal returns only the renewed state without issuing media credentials again.');
  if (nativeProof) {
    await nativeProof.reply(reply, deadline);
    await nativeProof.expectMarker('RENEWED', deadline);
  }
  return proof;
}

async function waitForUpdatedPicture(video) {
  await video.evaluate(element => new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      element.cancelVideoFrameCallback(callback);
      reject(new Error('Updated viewer frames did not arrive.'));
    }, 5000);
    let shown = 0;
    let callback = element.requestVideoFrameCallback(function frame() {
      if (++shown < 2) {
        callback = element.requestVideoFrameCallback(frame);
      } else {
        clearTimeout(timeout);
        resolve();
      }
    });
  }));
}

async function observeEditedPicture(host, video) {
  // Match the synthetic canvas font and sample the newly appended "ra" at the end of "frontera".
  const sample = await host.locator('#test-document').evaluate(documentCanvas => {
    const context = document.createElement('canvas').getContext('2d');
    context.font = '18px Consolas, monospace';
    const left = Math.ceil(108 + context.measureText('Type a short note here:  fronte').width);
    const right = Math.floor(108 + context.measureText('Type a short note here:  frontera').width);
    return { x: left, y: 190, width: right - left, height: 19, sourceWidth: documentCanvas.width, sourceHeight: documentCanvas.height };
  });
  return video.evaluateHandle((element, bounds) => {
    const track = element.srcObject?.getVideoTracks()[0];
    const canvas = document.createElement('canvas');
    canvas.width = bounds.width;
    canvas.height = bounds.height;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!track || !context || !element.videoWidth) throw new Error('The current video frame could not be sampled.');
    function darkInk() {
      const sx = element.videoWidth / bounds.sourceWidth;
      const sy = element.videoHeight / bounds.sourceHeight;
      context.drawImage(element, bounds.x * sx, bounds.y * sy, bounds.width * sx, bounds.height * sy,
        0, 0, canvas.width, canvas.height);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height).data;
      let ink = 0;
      for (let i = 0; i < pixels.length; i += 4) {
        if (pixels[i] + pixels[i + 1] + pixels[i + 2] < 180) ink++;
      }
      return ink;
    }
    const baseline = darkInk();
    // Arm before input. A static manual capture may have no further frame once editing finishes.
    const rendered = new Promise(done => {
      const timer = setTimeout(() => {
        element.cancelVideoFrameCallback(callback);
        done(false);
      }, 5000);
      let callback = element.requestVideoFrameCallback(function frame() {
        if (element.srcObject?.getVideoTracks()[0] !== track) {
          clearTimeout(timer);
          done(false);
        } else if (darkInk() > baseline + 12) {
          clearTimeout(timer);
          done(true);
        } else {
          callback = element.requestVideoFrameCallback(frame);
        }
      });
    });
    return { rendered };
  }, sample);
}

async function waitText(page, id, expected, timeout = 12_000) {
  await page.waitForFunction(({ id, expected }) => document.getElementById(id)?.textContent?.trim() === expected,
    { id, expected }, { timeout });
}

async function checkReceiptLayout(page, expectedWidth) {
  const layout = await page.evaluate(() => {
    const card = document.getElementById('frontera-request-status')?.closest('.card');
    const receipt = document.getElementById('status-label');
    const back = Array.from(card?.querySelectorAll('a') ?? []).find(link => link.textContent.trim() === 'Back to computer');

    function midpoint(element) {
      if (!element) return { inViewport: false, unobstructed: false };
      const bounds = element.getBoundingClientRect();
      const x = bounds.left + bounds.width / 2;
      const y = bounds.top + bounds.height / 2;
      const inViewport = bounds.width > 0 && bounds.height > 0 && x >= 0 && x < innerWidth && y >= 0 && y < innerHeight;
      return { inViewport, unobstructed: inViewport && element.contains(document.elementFromPoint(x, y)) };
    }

    return {
      width: innerWidth,
      sameCard: Boolean(card && receipt && card.contains(receipt) && back),
      receipt: midpoint(receipt),
      back: midpoint(back),
    };
  });
  assert.deepEqual(layout, {
    width: expectedWidth,
    sameCard: true,
    receipt: { inViewport: true, unobstructed: true },
    back: { inViewport: true, unobstructed: true },
  }, 'The ended receipt and Back to computer are visible in the same portal card at ' + expectedWidth + 'px.');
}

async function checkPrivatePage(page, credentials) {
  const state = await page.evaluate(() => [location.href, document.documentElement.outerHTML,
    JSON.stringify(localStorage), JSON.stringify(sessionStorage)]);
  assert.ok(credentials.every(value => state.every(part => !part.includes(value))),
    'The page keeps the media credentials out of URLs, markup and browser storage.');
}

async function waitForSelectedRelay(page) {
  await page.waitForFunction(async () => {
    const peers = window.fronteraTestRelayPeers;
    if (!peers || peers.length !== 1 || peers[0].connectionState !== 'connected') return false;
    const stats = await peers[0].getStats();
    const rows = [...stats.values()];
    const transport = rows.find(row => row.type === 'transport' && typeof row.selectedCandidatePairId === 'string');
    const pair = transport ? stats.get(transport.selectedCandidatePairId)
      : rows.find(row => row.type === 'candidate-pair' && row.nominated && row.state === 'succeeded');
    return stats.get(pair?.localCandidateId)?.candidateType === 'relay'
      && stats.get(pair?.remoteCandidateId)?.candidateType === 'relay';
  }, undefined, { timeout: 12_000 });
}

async function checkPackagedRelayViewer(bootstrap, runtime, origin) {
  for (const response of [bootstrap, runtime]) {
    const headers = response.headers();
    assert.ok(response.status() === 200 && headers['content-type']?.startsWith('text/javascript')
      && headers['cache-control'] === 'no-store' && headers['referrer-policy'] === 'no-referrer'
      && headers['cross-origin-resource-policy'] === 'same-origin', 'The gateway served private viewer assets.');
  }
  const expected = "import { bindManagedRelayViewer } from '/frontera/managed-relay.js';\n"
    + 'export const startManagedViewer = bindManagedRelayViewer(...' + JSON.stringify([origin, '127.0.0.1']) + ');\n';
  assert.ok(await bootstrap.text() === expected, 'The browser imported the pilot handler bootstrap with its exact loopback binding.');
  assert.ok((await runtime.body()).equals(await readFile(join(webDir, 'dist', 'managed-relay.js'))),
    'The pilot bootstrap loaded the packaged relay bundle unchanged.');
}

try {
  if (output) await mkdir(output, { recursive: true });
  browser = await chromium.launch({ args: ['--allow-loopback-in-peer-connection'] });
  const { portal, browser: browserOrigin } = await startFixture();
  agent = await request.newContext({
    baseURL: portal,
    timeout: 5000,
    extraHTTPHeaders: { Authorization: 'Bearer example-enrollment-bearer', 'X-Forwarded-Proto': 'https' },
  });
  const keys = windowsProof ? null : generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const coordinates = keys?.publicKey.export({ format: 'jwk' });
  const poll = coordinates ? {
    op: 'poll',
    public_key: Buffer.concat([Buffer.from([4]), Buffer.from(coordinates.x, 'base64url'),
      Buffer.from(coordinates.y, 'base64url')]).toString('hex'),
  } : null;

  const actionOf = req => {
    if (req.method() !== 'POST' || req.url() !== browserOrigin + '/frontera.php') return null;
    const action = new URLSearchParams(req.postData()).get('action');
    return ['connect', 'progress', 'viewer', 'stop'].includes(action) ? action : null;
  };
  const responseFor = (page, action, status, timeout = 12_000) => page.waitForResponse(res =>
    actionOf(res.request()) === action && (status === undefined || res.status() === status), { timeout });
  const ended = 'Session ended \u00b7 confirmed';
  const stillWaiting = 'Still waiting for the computer. Check that its desktop is unlocked and the Frontera window is visible. '
    + 'Select Refresh status to check again, or Stop to cancel the request.';
  const startupFailures = ['module-timeout', 'waiting-stop', 'module-freeze', 'invalid-module', 'module-unavailable'];

  if (testStartup) {
    const registration = await agentCall(poll);
    assert.ok(onlyState(registration, 'registered'), 'Register the synthetic device for the managed Connect menu.');
    await checkManagedViewerPreflight(browser, browserOrigin);
  }

  const scenarios = testStartup ? startupFailures : ['viewer-stop', 'host-stop', 'missing-host-receipt', ...startupFailures, 'revocation'];
  for (const scenario of windowsProof || testRenewal ? ['viewer-stop'] : scenarios) {
    const viewerContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const hostContext = await browser.newContext({ viewport: { width: 1100, height: 760 } });
    let viewer;
    let host;
    let nativeProof;
    let runtimeErrors = 0;
    let unexpectedSockets = 0;
    let suppressedReceipts = 0;
    const actions = [];
    const started = [];
    const failed = [];
    const browserErrors = new Set();
    const assetStatuses = new Set();
    const failsAtStartup = startupFailures.includes(scenario);
    const heldModule = scenario === 'viewer-stop' || failsAtStartup ? Promise.withResolvers() : null;
    const delayedIntervals = [];
    const testCadence = scenario === 'viewer-stop' && !windowsProof && !testRenewal;
    let waitingPolicy;
    let moduleStarted = false;
    let checkpoint = 'pages';
    try {
      await routeBrowserFixture(viewerContext, browserOrigin, false);
      await routeBrowserFixture(hostContext, browserOrigin, testRelay);
      host = await hostContext.newPage();
      viewer = await viewerContext.newPage();
      if (scenario === 'waiting-stop') {
        // Exhaust the automatic pending checks without spending the broker's real request lifetime.
        await viewer.addInitScript(() => {
          const schedule = window.setTimeout.bind(window);
          window.setTimeout = (callback, milliseconds, ...args) =>
            schedule(callback, milliseconds === 3000 ? 25 : milliseconds, ...args);
        });
      }
      if (heldModule) {
        await viewer.route(browserOrigin + '/frontera/managed.js', async route => {
          if (route.request().method() !== 'GET') return route.fallback();
          moduleStarted = true;
          await heldModule.promise;
          if (scenario === 'invalid-module') {
            return route.fulfill({ contentType: 'text/javascript', body: 'export const startManagedViewer = null;' });
          }
          if (scenario === 'module-unavailable') return route.fulfill({ status: 503, body: '' });
          return route.fallback();
        });
      }
      if (testCadence) {
        let delayAction = 'viewer';
        let releasedAt;
        await viewer.route(browserOrigin + '/frontera.php', async route => {
          const action = actionOf(route.request());
          if (action === 'progress' && releasedAt !== undefined) {
            delayedIntervals.push(performance.now() - releasedAt);
            releasedAt = undefined;
          }
          if (action !== delayAction) return route.fallback();
          delayAction = action === 'viewer' ? 'progress' : undefined;
          const issued = await route.fetch({ maxRedirects: 0 });
          await delay(2300);
          releasedAt = performance.now();
          return route.fulfill({ response: issued });
        });
      }
      if (scenario === 'missing-host-receipt') {
        await host.routeWebSocket(browserOrigin.replace(/^http:/, 'ws:') + '/ws', hostSocket => {
          const brokerSocket = hostSocket.connectToServer();
          hostSocket.onMessage(message => {
            if (message === '{"type":"stopped"}') {
              suppressedReceipts++;
            } else {
              brokerSocket.send(message);
            }
          });
        });
      }
      for (const page of [viewer, host]) {
        const side = page === viewer ? 'viewer' : 'host';
        page.setDefaultTimeout(12_000);
        await page.addInitScript(checkRelay => {
          const csp = new Set();
          Object.defineProperty(window, 'fronteraTestCsp', { value: csp });
          document.addEventListener('securitypolicyviolation', event => {
            const directive = event.effectiveDirective;
            csp.add(['script-src', 'script-src-elem', 'connect-src', 'style-src', 'style-src-elem'].includes(directive)
              ? directive : 'other');
          });
          if (checkRelay) {
            const peers = [];
            Object.defineProperty(window, 'fronteraTestRelayPeers', { value: peers });
            window.RTCPeerConnection = class extends RTCPeerConnection {
              constructor(...args) {
                super(...args);
                peers.push(this);
              }
            };
          }
        }, testRelay);
        page.on('pageerror', error => {
          runtimeErrors++;
          browserErrors.add(side + ':' + (['AbortError', 'Error', 'ReferenceError', 'SecurityError', 'SyntaxError', 'TypeError'].includes(error.name)
            ? error.name : 'other'));
        });
        page.on('console', message => {
          if (message.type() !== 'error') return;
          const text = message.text();
          // Report failure classes only. Browser messages can contain full URLs.
          if (/content security policy/i.test(text)) browserErrors.add(side + ':csp');
          else if (/load.*module|module.*load/i.test(text)) browserErrors.add(side + ':module');
          else if (/websocket|peer connection/i.test(text)) browserErrors.add(side + ':transport');
        });
        page.on('response', res => {
          const kind = {
            '/frontera/managed.js': 'viewer-module',
            '/frontera/managed-relay.js': 'relay-viewer-module',
            '/frontera/managed-host.js': 'host-module',
            '/frontera/managed-relay-host.js': 'relay-host-module',
            '/frontera/managed.css': 'managed-style',
          }[new URL(res.url()).pathname];
          if (kind) assetStatuses.add(kind + ':' + res.status());
        });
        page.on('websocket', socket => {
          if (socket.url() !== browserOrigin.replace(/^http:/, 'ws:') + '/ws') unexpectedSockets++;
        });
      }
      viewer.on('request', req => {
        const action = actionOf(req);
        if (action) started.push(action);
      });
      viewer.on('requestfailed', req => {
        const action = actionOf(req);
        if (!action) return;
        const failure = req.failure()?.errorText;
        failed.push(action + ':' + (failure === 'net::ERR_ABORTED' ? 'aborted' : 'network'));
      });
      viewer.on('response', async res => {
        const action = actionOf(res.request());
        if (!action) return;
        const entry = { action, status: res.status() };
        actions.push(entry);
        if (action === 'progress' || action === 'viewer') {
          const state = await res.json().then(result => result.state).catch(() => 'non-json');
          entry.state = ['pending', 'authorized', 'unavailable', 'non-json'].includes(state) ? state : 'other';
        }
      });

      await host.goto(testRelay ? relayHostOrigin + '/frontera/relay-lab-host' : browserOrigin + '/frontera/lab-host');
      nativeProof = windowsProof ? startWindowsProof(windowsProof, testRenewal) : undefined;
      const registrationDeadline = nativeProof ? Date.now() + 5000 : undefined;
      const registrationPoll = nativeProof ? await nativeProof.receive('poll', registrationDeadline) : poll;
      const registration = await agentCall(registrationPoll, registrationDeadline);
      assert.ok(registration.state === 'registered' && Object.keys(registration).length === 1,
        'The synthetic enrolled agent registered its device key.');
      if (nativeProof) await nativeProof.reply(registration, registrationDeadline);
      if (testReadiness) await nativeProof.expectMarker('REGISTERED', registrationDeadline);
      const connectDeadline = nativeProof && !testReadiness ? Date.now() + 5000 : undefined;

      await viewer.goto(browserOrigin + '/fixture-head.php', { waitUntil: 'domcontentloaded', timeout: timeLeft(connectDeadline) });
      const menu = viewer.locator('.cp-actions > details > summary').filter({ hasText: "RustDesk didn't connect?" });
      await menu.click({ timeout: timeLeft(connectDeadline) });
      assert.equal(await viewer.locator('.cp-actions').getByRole('link', { name: 'Connect', exact: true })
        .getAttribute('href', { timeout: timeLeft(connectDeadline) }), 'remote.php?id=31');
      checkpoint = 'connect';
      const [pending] = await Promise.all([
        responseFor(viewer, 'connect', undefined, timeLeft(connectDeadline)),
        viewer.getByRole('button', { name: 'Frontera', exact: true }).click({ timeout: timeLeft(connectDeadline) }),
      ]);
      assert.equal(pending.status(), 202);
      const csp = pending.headers()['content-security-policy'] ?? '';
      waitingPolicy = {
        inline: /(?:^|;)\s*script-src [^;]*'unsafe-inline'/.test(csp),
        sameOrigin: /(?:^|;)\s*connect-src 'self'(?:;|$)/.test(csp),
      };
      await waitText(viewer, 'frontera-title', 'Connecting with Frontera', timeLeft(connectDeadline));
      if (scenario === 'waiting-stop') {
        await waitText(viewer, 'frontera-message', stillWaiting);
        assert.equal(started.filter(action => action === 'progress').length, 8, 'The automatic check budget is unchanged.');
        assert.equal(moduleStarted || started.includes('viewer'), false, 'Pending checks never load or claim a viewer.');
        const waitingForm = viewer.locator('#frontera-status');
        assert.equal(await waitingForm.getByRole('button', { name: 'Refresh status', exact: true }).isVisible(), true);
        assert.equal(await waitingForm.getByRole('button', { name: 'Stop', exact: true }).isVisible(), true);
      }

      checkpoint = 'device-proof';
      const proofDeadline = testReadiness ? Date.now() + 5000 : connectDeadline;
      if (testReadiness) await nativeProof.command('CLAIM', proofDeadline);
      const challengePoll = nativeProof ? await nativeProof.receive('poll', proofDeadline) : poll;
      assert.ok(challengePoll.public_key === registrationPoll.public_key, 'The challenge uses the registered device key.');
      const challenge = await agentCall(challengePoll, proofDeadline);
      assert.ok(challenge.state === 'challenge' && challenge.user_id === 42
        && /^[a-f0-9]{308}$/.test(challenge.challenge), 'The selected technician received a version 1 challenge.');
      let proof;
      if (nativeProof) {
        await nativeProof.reply(challenge, proofDeadline);
        if (testReadiness) {
          const claimPoll = await nativeProof.receive('poll', proofDeadline);
          assert.ok(claimPoll.public_key === registrationPoll.public_key,
            'The staff readiness claim repolls with the registered device key.');
          const rechecked = await agentCall(claimPoll, proofDeadline);
          assert.ok(rechecked?.state === 'challenge' && Object.keys(rechecked).length === 3
            && rechecked.user_id === challenge.user_id && rechecked.challenge === challenge.challenge,
          'The staff readiness claim repolls the same live broker challenge before proof.');
          await nativeProof.reply(rechecked, proofDeadline);
        }
        proof = await nativeProof.receive('prove_media', proofDeadline);
      } else {
        const signature = signDeviceChallenge(keys.privateKey, challenge.challenge);
        proof = { ...poll, op: 'prove_media', user_id: challenge.user_id, signature };
      }
      assert.ok(proof.public_key === registrationPoll.public_key, 'The proof uses the registered device key.');
      const viewerIssued = failsAtStartup ? null : responseFor(viewer, 'viewer');
      void viewerIssued?.catch(() => {});
      const moduleRequested = heldModule ? viewer.waitForRequest(req =>
        req.method() === 'GET' && req.url() === browserOrigin + '/frontera/managed.js') : null;
      void moduleRequested?.catch(() => {});
      const relayAssets = testRelay ? Promise.all(['/frontera/managed.js', '/frontera/managed-relay.js'].map(path =>
        viewer.waitForResponse(response => response.request().method() === 'GET' && response.url() === browserOrigin + path,
          { timeout: 12_000 }))) : null;
      void relayAssets?.catch(() => {});
      const hostTicket = await agentCall(proof, proofDeadline);
      assert.ok(mediaReply(hostTicket, 'host_key'), 'The enrolled agent received only its one-use host capability.');
      if (nativeProof) {
        await nativeProof.reply(hostTicket, proofDeadline);
        if (testRenewal) await nativeProof.expectMarker('READY', proofDeadline);
        else await nativeProof.completed(proofDeadline);
      }

      if (scenario === 'waiting-stop') {
        const [refreshed] = await Promise.all([
          responseFor(viewer, 'progress', 200),
          viewer.locator('#frontera-status').getByRole('button', { name: 'Refresh status', exact: true }).click(),
        ]);
        assert.equal((await refreshed.json()).state, 'authorized', 'Refresh status checks the current request.');
        assert.equal(started.filter(action => action === 'connect').length, 1, 'Refresh status never starts another request.');
      }
      if (heldModule) {
        await moduleRequested;
        assert.equal(started.includes('viewer'), false, 'No viewer capability was requested before the module loaded.');
      }
      if (failsAtStartup) {
        const receipt = responseFor(viewer, 'stop');
        void receipt.catch(() => {});
        const waitingForm = viewer.locator('#frontera-status');
        if (scenario === 'waiting-stop') {
          await waitingForm.getByRole('button', { name: 'Stop', exact: true }).click();
          await waitText(viewer, 'frontera-title', 'Frontera stop unconfirmed');
          heldModule.resolve();
        } else {
          const browserHint = 'Check that this browser can access Frontera on your private network.';
          const loadFailed = 'The Frontera viewer could not load. ' + browserHint;
          const expected = {
            'module-timeout': 'The Frontera viewer took too long to load. ' + browserHint,
            'module-freeze': 'The viewer page was closed.',
            'invalid-module': loadFailed,
            'module-unavailable': loadFailed,
          }[scenario];
          const rejectModule = scenario === 'invalid-module' || scenario === 'module-unavailable';
          if (scenario === 'module-freeze') {
            await viewer.evaluate(() => document.dispatchEvent(new Event('freeze')));
          }
          if (rejectModule) heldModule.resolve();
          await waitText(viewer, 'frontera-message', expected);
          assert.equal(await waitingForm.isHidden(), true, 'The terminal page hides the waiting form.');
          if (!rejectModule) {
            const lateModule = viewer.evaluate(async () => {
              const { startManagedViewer } = await import('/frontera/managed.js');
              return typeof startManagedViewer === 'function';
            });
            heldModule.resolve();
            assert.equal(await lateModule, true, 'The real module arrived after the attempt ended.');
          }
        }
        assert.equal((await receipt).status(), 503, 'A host receipt is unavailable before attachment.');
        stopAuditTrail.push('frontera_stop_unconfirmed');
        await expectStopAudit();
        assert.equal(started.filter(action => action === 'viewer').length, 0, 'The ended attempt never claimed a viewer capability.');
        assert.equal(started.filter(action => action === 'stop').length, 1, 'Ending startup sends one Stop.');
        assert.equal(await viewer.locator('#frontera-managed').count(), 0, 'The ended attempt never mounted a viewer.');
        assert.equal(runtimeErrors, 0, 'Ending startup caused no browser exceptions.');
        console.log('PASS managed viewer startup ' + scenario);
        continue;
      }
      heldModule?.resolve();

      checkpoint = 'viewer-attachment';
      await host.evaluate(async ({ ticket, relaySignal }) => {
        if (relaySignal) {
          if (navigator.mediaDevices) {
            Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
              value: () => { throw new Error('The relay fixture only uses its synthetic document.'); },
            });
          }
          const { startManagedRelayTestHost } = await import('/frontera/managed-relay-host.js');
          startManagedRelayTestHost(ticket, relaySignal);
        } else {
          const { startManagedTestHost } = await import('/frontera/managed-host.js');
          startManagedTestHost(ticket);
        }
      }, { ticket: { session: hostTicket.session, host_key: hostTicket.host_key }, relaySignal: testRelay ? browserOrigin : null });
      const viewerReply = await viewerIssued;
      assert.equal(viewerReply.status(), 200);
      assert.ok(viewerReply.headers()['cache-control']?.includes('no-store'));
      const viewerTicket = await viewerReply.json();
      assert.ok(mediaReply(viewerTicket, 'viewer_key') && viewerTicket.session === hostTicket.session,
        'The authenticated viewer received only its capability for the same media session.');
      if (relayAssets) {
        const [bootstrap, runtime] = await relayAssets;
        await checkPackagedRelayViewer(bootstrap, runtime, browserOrigin);
      }
      checkpoint = 'media-route';
      await waitText(viewer, 'status-label', 'Connected to the shared device');
      await waitText(host, 'status-label', 'Sharing is active');
      await viewer.waitForFunction(() => {
        const video = document.getElementById('remote-video');
        return video instanceof HTMLVideoElement && video.videoWidth > 0 && video.getVideoPlaybackQuality().totalVideoFrames > 1;
      });
      if (testRelay) await Promise.all([waitForSelectedRelay(viewer), waitForSelectedRelay(host)]);

      const pictureStarted = performance.now();
      const renewalSelection = testRenewal ? {
        session: hostTicket.session,
        public_key: registrationPoll.public_key,
        user_id: challenge.user_id,
      } : null;
      let lastRenewal;

      assert.equal(actions.filter(entry => entry.action === 'viewer').length, 1, 'The viewer opened automatically once.');
      await checkPrivatePage(viewer, [hostTicket.session, hostTicket.host_key, viewerTicket.viewer_key]);
      await checkPrivatePage(host, [hostTicket.session, hostTicket.host_key, viewerTicket.viewer_key]);

      if (scenario === 'viewer-stop') {
        const proofReplay = await agentCall(proof);
        assert.ok(proofReplay.state === 'unavailable' && Object.keys(proofReplay).length === 1, 'The same proof cannot issue a new host key.');
        const viewerReplay = await viewer.evaluate(async () => {
          const form = document.getElementById('frontera-status');
          const body = new URLSearchParams(new FormData(form));
          body.set('action', 'viewer');
          const reply = await fetch(form.getAttribute('action'), {
            method: 'POST', body, headers: { Accept: 'application/json' }, cache: 'no-store', redirect: 'error',
          });
          const result = await reply.json();
          return { status: reply.status, unavailable: result.state === 'unavailable' && Object.keys(result).length === 1 };
        });
        assert.ok(viewerReplay.status === 503 && viewerReplay.unavailable, 'The same viewer selection cannot claim another key.');

        const video = viewer.locator('#remote-video');
        const track = await video.evaluate(element => element.srcObject?.getVideoTracks()[0]?.id);
        const frames = await video.evaluate(element => element.getVideoPlaybackQuality().totalVideoFrames);
        const progress = actions.filter(entry => entry.action === 'progress' && entry.status === 200).length;
        if (renewalSelection) {
          const otherSession = Buffer.alloc(16, 1).toString('base64url');
          const wrongSession = otherSession === renewalSelection.session ? Buffer.alloc(16, 2).toString('base64url') : otherSession;
          const wrongChallenge = await agentCall({ op: 'challenge_media', ...renewalSelection, session: wrongSession });
          assert.ok(onlyState(wrongChallenge, 'unavailable'), 'A different session cannot obtain a renewal challenge.');

          for (const offset of [20_000, 40_000]) {
            checkpoint = offset === 20_000 ? 'first-renewal' : 'second-renewal';
            await delay(Math.max(0, pictureStarted + offset - performance.now()));
            lastRenewal = await renewMedia(renewalSelection, keys?.privateKey, nativeProof);
            assert.ok(onlyState(await agentCall(lastRenewal), 'unavailable'), 'A signed renewal can be applied only once.');
          }
          await delay(Math.max(0, pictureStarted + 62_000 - performance.now()));
          assert.ok(performance.now() - pictureStarted > 61_000, 'Media checks take place past the original session limit.');
          assert.equal(actions.filter(entry => entry.action === 'viewer' && entry.status === 200).length, 1,
            'Renewal does not restart the viewer exchange.');
        } else {
          await delay(9000);
        }
        if (testCadence) {
          assert.equal(delayedIntervals.length, 2, 'Observed the polls after the deliberately delayed viewer and progress replies.');
          assert.ok(delayedIntervals.every(ms => ms < 1250),
            'Both slow replies were followed by progress without another two-second wait (' +
              delayedIntervals.map(ms => Math.round(ms)).join(', ') + ' ms).');
        }
        checkpoint = 'continuing-media-route';
        await waitText(viewer, 'status-label', 'Connected to the shared device');
        if (testRelay) await Promise.all([waitForSelectedRelay(viewer), waitForSelectedRelay(host)]);
        checkpoint = 'updated-video-frames';
        await waitForUpdatedPicture(video);
        assert.ok(typeof track === 'string' && await video.evaluate(element => element.srcObject?.getVideoTracks()[0]?.id) === track,
          'The same video track continues past the initial freshness window.');
        assert.ok(await video.evaluate(element => element.getVideoPlaybackQuality().totalVideoFrames) > frames,
          'Video frames continue past the viewer freshness limit.');
        checkpoint = 'continuing-staff-authorization';
        assert.ok(actions.filter(entry => entry.action === 'progress' && entry.status === 200).length >= progress + (testRenewal ? 20 : 3),
          'Fresh staff progress checks kept the viewer authorized.');

        checkpoint = 'viewer-controls';
        const size = await video.boundingBox();
        assert.ok(size && size.width > 0 && size.height > 0);
        await video.click({ position: { x: size.width * .47, y: size.height * .34 } });
        await waitText(host, 'document-activity', 'Editing line 1');
        const edit = await observeEditedPicture(host, video);
        try {
          await viewer.keyboard.press('End');
          await viewer.keyboard.press('Space');
          await viewer.keyboard.type('frontera');
          await waitText(host, 'document-activity', 'Line 1 \u00b7 33 characters');
          assert.ok(await host.locator('#test-document').isVisible());
          assert.ok(await edit.evaluate(state => state.rendered), 'The same video track rendered the appended document text.');
        } finally {
          await edit.dispose();
        }

        await viewer.locator('#zoom-in').click();
        await waitText(viewer, 'zoom-level', '125%');
        await viewer.locator('#fit-view').click();
        await waitText(viewer, 'zoom-level', '100%');
        if (output) await viewer.screenshot({ path: join(output, 'frontera-managed-live.png') });
        await viewer.locator('#fullscreen-view').click();
        await waitText(viewer, 'fullscreen-view', 'Exit full screen');
        assert.ok(await viewer.evaluate(() => document.fullscreenElement?.id === 'frontera-managed'));
        if (output) await viewer.screenshot({ path: join(output, 'frontera-managed-full-screen.png') });
        await viewer.locator('#fullscreen-view').click();
        await waitText(viewer, 'fullscreen-view', 'Full screen');
      }

      checkpoint = 'stop-receipt';
      const stopReceipt = responseFor(viewer, 'stop');
      void stopReceipt.catch(() => {});
      if (scenario === 'revocation') {
        const denied = responseFor(viewer, 'progress', 404);
        await writeFile(join(control, 'revoke-tech'), '');
        await denied;
      } else {
        await (scenario === 'host-stop' ? host : viewer).locator('#stop-session').click();
      }
      const missingReceipt = scenario === 'missing-host-receipt';
      if (missingReceipt) {
        await viewer.locator('#frontera-managed[data-live]').waitFor({ state: 'detached', timeout: 1000 });
        assert.ok(await viewer.locator('#remote-video').isHidden(), 'Local Stop closes the picture while a host receipt is pending.');
      }
      const terminal = missingReceipt ? 'Session ended \u00b7 unconfirmed' : ended;
      const [, , stopReply] = await Promise.all([
        waitText(viewer, 'status-label', terminal), waitText(host, 'status-label', terminal), stopReceipt,
      ]);
      // Read status only. The viewer's background keepalive does not consume the HTML body.
      if (missingReceipt) {
        assert.ok(suppressedReceipts > 0, 'The synthetic host receipt was withheld from the broker.');
        assert.equal(stopReply.status(), 503, 'The portal reports the missing host receipt as unconfirmed.');
        stopAuditTrail.push('frontera_stop_unconfirmed');
      } else if (scenario === 'revocation') {
        assert.equal(stopReply.status(), 404, 'Revoked staff cannot submit a broker Stop.');
      } else {
        assert.equal(stopReply.status(), 200, 'The portal confirms the actual synthetic host receipt.');
        stopAuditTrail.push('frontera_stop_confirmed');
      }
      await expectStopAudit();
      if (renewalSelection) {
        assert.ok(lastRenewal, 'The fixture completed a signed renewal before Stop.');
        assert.ok(onlyState(await agentCall({ op: 'challenge_media', ...renewalSelection }), 'unavailable'),
          'A stopped session cannot obtain a renewal challenge.');
        assert.ok(onlyState(await agentCall(lastRenewal), 'unavailable'), 'Renewal stays unavailable after Stop.');
        if (nativeProof) {
          const finishDeadline = Date.now() + 5000;
          await nativeProof.command('FINISH', finishDeadline);
          await nativeProof.completed(finishDeadline);
        }
      }
      await viewer.getByRole('link', { name: 'Back to computer', exact: true }).waitFor();
      await checkReceiptLayout(viewer, 1440);
      assert.equal(await viewer.locator('#frontera-request-status').isVisible(), false);
      assert.equal(await viewer.locator('#frontera-managed[data-live]').count(), 0);
      assert.equal(await host.locator('#frontera-managed[data-live]').count(), 0);
      assert.equal(actions.filter(entry => entry.action === 'stop').length, 1, 'Only one portal Stop POST was submitted.');
      assert.equal(actions.filter(entry => entry.action === 'connect').length, 1, 'The session did not restart.');
      assert.equal(runtimeErrors, 0, 'The managed pages had no browser exceptions.');
      assert.equal(unexpectedSockets, 0, 'Managed sockets stayed on the fixture origin.');
      if (scenario === 'viewer-stop') {
        if (output) await viewer.screenshot({ path: join(output, 'frontera-managed-ended.png') });
        await viewer.setViewportSize({ width: 390, height: 844 });
        await checkReceiptLayout(viewer, 390);
        if (output) await viewer.screenshot({ path: join(output, 'frontera-managed-ended-mobile.png') });
      }
      console.log('PASS managed media ' + scenario + (testRenewal ? ' with two renewals' : '')
        + (nativeProof ? ' using Windows CNG' : '') + (testReadiness ? ' with a repolled staff readiness claim' : '')
        + (testSyntheticRelay ? ' using an ephemeral Linux test device key' : '')
        + (testRelay ? ' over loopback TURN with both peer candidates relayed' : ''));
    } catch (error) {
      const safePageState = async page => {
        if (!page || page.isClosed()) return { stage: 'unavailable' };
        return page.evaluate(() => {
          const label = document.getElementById('status-label')?.textContent?.trim();
          const message = document.getElementById('frontera-message')?.textContent?.trim();
          const detail = document.getElementById('status-detail')?.textContent?.trim() ?? '';
          const stopCause = [
            ['The technician could not prepare a network route.', 'viewer-ice'],
            ['The shared device could not prepare the connection.', 'host-ice'],
            ['A verified peer connection could not be established.', 'unverified-peer'],
            ['The selected network route did not match the requested test.', 'wrong-route'],
            ['The shared device did not deliver a picture.', 'no-picture'],
            ['The peer connection was interrupted.', 'peer-lost'],
            ['The signaling service rejected the connection.', 'signaling-rejected'],
            ['The connection was interrupted.', 'interrupted'],
            ['Session verification failed and access was stopped.', 'verification-failed'],
            ['The session grant expired.', 'lease-expired'],
            ['Access to this session ended in Milepost.', 'authorization-ended'],
          ].find(([prefix]) => detail.startsWith(prefix))?.[1] ?? 'unavailable';
          const stage = {
            'Waiting for the computer to respond.': 'waiting',
            'Opening the Frontera viewer.': 'opening',
            'Still waiting for the computer. Check that its desktop is unlocked and the Frontera window is visible. Select Refresh status to check again, or Stop to cancel the request.': 'pending-timeout',
            'The live view is unavailable. Return to the computer to try again.': 'closed-unavailable',
            'The Frontera viewer took too long to load. Check that this browser can access Frontera on your private network.': 'closed-start-timeout',
            'The Frontera viewer could not load. Check that this browser can access Frontera on your private network.': 'closed-module',
            'The viewer page was closed.': 'closed-lifecycle',
            'The connection could not be verified.': 'closed-verification',
          }[message] ?? 'unavailable';
          return {
            stage,
            stopCause,
            managedForm: Boolean(document.getElementById('frontera-request-status') && document.getElementById('frontera-status')),
            label: ['Connecting', 'Connected to the shared device', 'Sharing is active', 'Stopping session',
              'Session ended \u00b7 confirmed', 'Session ended \u00b7 unconfirmed', 'Session unavailable'].includes(label)
              ? label : 'unavailable',
            csp: [...(window.fronteraTestCsp ?? [])],
          };
        }).catch(() => ({ stage: 'unavailable' }));
      };
      const diagnostics = {
        scenario, checkpoint,
        failure: error?.message?.endsWith('Updated viewer frames did not arrive.') ? 'no-updated-frames'
          : ['AssertionError', 'TimeoutError'].includes(error?.name) ? error.name : 'error',
        viewer: await safePageState(viewer), host: await safePageState(host),
        waitingPolicy, actions: actions.slice(-24), started: started.slice(-24), failed: failed.slice(-24),
        browserErrors: [...browserErrors], assetStatuses: [...assetStatuses],
      };
      console.error('Frontera media diagnostics ' + JSON.stringify(diagnostics));
      if (testSyntheticRelay) throw new Error('Synthetic relay qualification failed at ' + checkpoint + '.');
      throw error;
    } finally {
      heldModule?.resolve();
      await Promise.all([viewerContext.close(), hostContext.close(), nativeProof?.close()]);
    }
  }
} finally {
  try {
    await Promise.all([browser?.close(), agent?.dispose()]);
  } finally {
    if (fixtureExit) {
      await writeFile(join(control, 'stop'), '');
      const exitCode = await Promise.race([fixtureExit, delay(6000, null, { ref: false })]);
      if (exitCode === null) fixture.kill();
      for (const marker of ['stop', 'revoke-tech', 'stop-audit']) {
        await unlink(join(control, marker)).catch(error => { if (error.code !== 'ENOENT') throw error; });
      }
      await rmdir(control);
      assert.equal(exitCode, 0, 'The managed media fixture stopped cleanly.');
    } else {
      await rmdir(control);
    }
  }
}
