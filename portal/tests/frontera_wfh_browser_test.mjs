/**
 * Worktree-only WFH browser proof, using cached Playwright/Chromium, Go and
 * PHP CLI with pdo_sqlite, mbstring, cURL and OpenSSL:
 * node portal/tests/frontera_wfh_browser_test.mjs <Frontera server directory> <Safeharbor app directory>
 * On Windows, set MP_FRONTERA_WFH_PROOF_HARNESS to the absolute path of the
 * opt-in EightWestAgent.Tests.exe to exercise the assigned-device CNG validator.
 * MP_FRONTERA_TEST_READINESS=1 requires that harness and verifies a repolled
 * assigned readiness claim before the live browser and renewal checks.
 * MP_FRONTERA_TEST_RELAY=1 runs the same scenarios on separate employee and host
 * routes using loopback TURN.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { lstat, mkdtemp, readFile, realpath, rmdir, unlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { configuredWindowsProof, startWindowsProof, WindowsProofError } from './frontera_wfh_windows_fixture.mjs';
import { checkAssignedRelayAssets, checkRelayBoundaries, checkRelayCredentialPrivacy, prepareRelayPeer,
  relayHostPage, startAssignedRelayHost, waitForRelayCandidates } from './frontera_wfh_relay_fixture.mjs';

assert.equal(process.argv.length, 4, 'Supply the Frontera server and Safeharbor app directories.');
const server = resolve(process.argv[2]);
const safeApp = resolve(process.argv[3]);
const webDist = join(dirname(server), 'web', 'dist');
const windowsHarness = await configuredWindowsProof(process.env.MP_FRONTERA_WFH_PROOF_HARNESS);
const testReadiness = process.env.MP_FRONTERA_TEST_READINESS === '1';
const testRelay = process.env.MP_FRONTERA_TEST_RELAY === '1';
assert.ok(!testReadiness || windowsHarness,
  'MP_FRONTERA_TEST_READINESS=1 needs MP_FRONTERA_WFH_PROOF_HARNESS.');
const { chromium, request } = createRequire(join(dirname(server), 'web', 'package.json'))('playwright');
const control = await mkdtemp(join(tmpdir(), 'mp-frontera-wfh-browser-'));
const loopback = /^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/;
const timeout = Symbol('timeout');
let fixture, fixtureExit, browser, agent, nativeProof, failure;
let stage = 'fixture startup';

async function bounded(task, milliseconds, message) {
  const value = await Promise.race([task, delay(milliseconds, timeout, { ref: false })]);
  assert.ok(value !== timeout, message);
  return value;
}

async function startFixture() {
  let ready = '';
  let safeError = '';
  let exited = false;
  const runner = join(dirname(fileURLToPath(import.meta.url)), 'frontera_wfh_test.php');
  fixture = spawn(process.env.MP_FRONTERA_PHP || 'php',
    [runner, '--go', server, '--browser', safeApp, control], {
      env: { ...process.env, GOPROXY: 'off' }, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
  fixtureExit = new Promise(done => {
    const finish = code => { exited = true; done(code); };
    fixture.once('error', () => finish(-1));
    fixture.once('close', finish);
  });
  fixture.stdout.setEncoding('utf8');
  fixture.stdout.on('data', chunk => { if (ready.length < 1024) ready += chunk; });
  fixture.stderr.setEncoding('utf8');
  fixture.stderr.on('data', chunk => {
    const match = chunk.match(/WFH browser (?:worker failed during (?:Milepost startup|Safeharbor staging|Safeharbor startup|Go startup|Go relay routing|fixture lifetime)|fixture preparation failed)\./);
    if (match) safeError = match[0];
  });
  const deadline = Date.now() + 60_000;
  while (!ready.includes('\n') && !exited && Date.now() < deadline) await delay(50);
  assert.ok(ready.includes('\n') && !exited, safeError || 'The disposable WFH fixture did not start.');
  let endpoints;
  try { endpoints = JSON.parse(ready.slice(0, ready.indexOf('\n'))); }
  catch { throw new Error('The WFH fixture returned an invalid ready record.'); }
  const keys = testRelay ? ['agent', 'browser', 'host', 'staff'] : ['agent', 'browser'];
  assert.ok(endpoints && typeof endpoints === 'object' && !Array.isArray(endpoints)
    && Object.keys(endpoints).length === keys.length
    && keys.every(key => Object.hasOwn(endpoints, key) && typeof endpoints[key] === 'string'
      && loopback.test(endpoints[key]) && Number(endpoints[key].split(':').at(-1)) <= 65535)
    && new Set(Object.values(endpoints)).size === keys.length,
  'Only distinct canonical fixture loopback origins are permitted.');
  return endpoints;
}

async function removeControl() {
  const runtime = await readFile(join(control, 'runtime'), { encoding: 'utf8', signal: AbortSignal.timeout(3000) })
    .catch(error => { if (error.code === 'ENOENT') return null; throw error; });
  for (const marker of ['stop', 'remove-assignment', 'runtime']) {
    await unlink(join(control, marker)).catch(error => { if (error.code !== 'ENOENT') throw error; });
  }
  await rmdir(control);
  if (runtime !== null) {
    const comparable = value => process.platform === 'win32' ? value.toLowerCase() : value;
    assert.ok(comparable(dirname(resolve(runtime))) === comparable(await realpath(tmpdir()))
      && /^mp-frontera-wfh-[0-9a-f]{18}$/.test(basename(runtime)), 'The disposable runtime must be inside the test temp directory.');
    const residue = await lstat(runtime).catch(error => { if (error.code === 'ENOENT') return null; throw error; });
    assert.ok(residue === null, 'The fixture owner removed its disposable PHP runtimes.');
  }
}

async function agentCall(body, timeout = 5000) {
  const response = await agent.post('/api/frontera.php', { data: body, timeout, maxRedirects: 0 });
  try {
    assert.equal(response.status(), 200, 'The enrolled fixture agent received an HTTP reply.');
    return await response.json().catch(() => { throw new Error('Invalid enrolled fixture reply.'); });
  } finally {
    await response.dispose();
  }
}

function nodeProof() {
  const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { x, y } = keys.publicKey.export({ format: 'jwk' });
  const poll = { op: 'wfh_poll', public_key: Buffer.concat([Buffer.from([4]), Buffer.from(x, 'base64url'),
    Buffer.from(y, 'base64url')]).toString('hex') };
  return {
    async register() {
      const registered = await agentCall(poll);
      assert.ok(registered.state === 'registered' && Object.keys(registered).length === 1,
        'The synthetic device enrolled through the real WFH route.');
    },
    async launch() {
      const challenge = await agentCall(poll);
      assert.ok(challenge.state === 'challenge' && Object.keys(challenge).length === 3
        && /^[a-f0-9]{358}$/.test(challenge.challenge) && /^[a-f0-9]{64}$/.test(challenge.authority),
      'The live Go broker issued a bound WFH challenge.');
      const signature = sign('sha256', Buffer.from(challenge.challenge, 'hex'), { key: keys.privateKey, dsaEncoding: 'ieee-p1363' });
      return agentCall({ ...poll, op: 'wfh_prove_media', authority: challenge.authority, signature: signature.toString('hex') });
    },
  };
}

function lifecycleAction(req, origin) {
  if (req.url() !== origin + '/portal/frontera.php' || req.method() !== 'POST'
    || !req.headers()['content-type']?.startsWith('application/json')) return null;
  try {
    const data = JSON.parse(req.postData());
    const exact = Object.keys(data).length === 2 && /^[0-9a-f]{32}$/.test(data.handle)
      && /^[0-9a-f]{64}$/.test(req.headers()['x-portal-csrf'] ?? '');
    return exact && ['wfh_connect', 'wfh_progress', 'wfh_viewer', 'wfh_stop'].includes(data.action)
      ? data.action : 'invalid';
  } catch {
    return 'invalid';
  }
}

async function receiveInk(host, video) {
  const sample = await host.locator('#test-document').evaluate(documentCanvas => {
    const context = document.createElement('canvas').getContext('2d');
    context.font = '18px Consolas, monospace';
    const x = Math.ceil(108 + context.measureText('Type a short note here:  fronte').width);
    const end = Math.floor(108 + context.measureText('Type a short note here:  frontera').width);
    return { x, width: end - x, sourceWidth: documentCanvas.width, sourceHeight: documentCanvas.height };
  });
  return video.evaluateHandle((element, region) => {
    const track = element.srcObject?.getVideoTracks()[0];
    const canvas = document.createElement('canvas');
    canvas.width = region.width;
    canvas.height = 19;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    const ink = () => {
      const sx = element.videoWidth / region.sourceWidth;
      const sy = element.videoHeight / region.sourceHeight;
      context.drawImage(element, region.x * sx, 190 * sy, region.width * sx, 19 * sy, 0, 0, canvas.width, 19);
      const pixels = context.getImageData(0, 0, canvas.width, 19).data;
      let dark = 0;
      for (let i = 0; i < pixels.length; i += 4) if (pixels[i] + pixels[i + 1] + pixels[i + 2] < 180) dark++;
      return dark;
    };
    const baseline = ink();
    const rendered = new Promise(done => {
      const timer = setTimeout(() => {
        element.cancelVideoFrameCallback(callback);
        done(false);
      }, 5000);
      let callback = element.requestVideoFrameCallback(function frame() {
        if (element.srcObject?.getVideoTracks()[0] !== track || ink() > baseline + 12) {
          clearTimeout(timer);
          done(element.srcObject?.getVideoTracks()[0] === track);
        } else {
          callback = element.requestVideoFrameCallback(frame);
        }
      });
    });
    return { rendered };
  }, sample);
}

function waitText(page, selector, expected, ms = 12_000) {
  return page.waitForFunction(({ selector, expected }) => document.querySelector(selector)?.textContent?.trim() === expected,
    { selector, expected }, { timeout: ms });
}

async function gotoFixturePage(page, url, name) {
  stage = 'loading the ' + name + ' page';
  try {
    const response = await page.goto(url);
    stage += ' HTTP ' + (response?.status() ?? 0);
    assert.ok(response?.ok(), 'The fixture page loaded successfully.');
  } catch (error) {
    const code = /\bnet::ERR_[A-Z0-9_]+\b/.exec(error?.message ?? '')?.[0];
    if (code) stage += ' (' + code + ')';
    throw error;
  }
}

async function portalPostStage(response, browserOrigin, action) {
  const headers = await response.request().allHeaders();
  const origin = headers.origin === undefined ? 'absent'
    : headers.origin === 'null' ? 'null' : headers.origin === browserOrigin ? 'same-origin' : 'other';
  const site = headers['sec-fetch-site'] === undefined ? 'absent'
    : ['same-origin', 'none'].includes(headers['sec-fetch-site']) ? headers['sec-fetch-site'] : 'other';
  return 'Safeharbor ' + action + ' HTTP ' + response.status() + ' (Origin ' + origin + ', Fetch-Site ' + site + ')';
}

async function scenario({ browser: origin, host: signal }, proof, removeAssignment) {
  const settings = testRelay ? { serviceWorkers: 'block' } : {};
  const employee = await browser.newContext({ ...settings, viewport: { width: 1440, height: 900 } });
  const device = await browser.newContext({ ...settings, viewport: { width: 1100, height: 760 } });
  let outsideOrigin = 0;
  try {
    let checkRelayPeers = [];
    if (testRelay) {
      stage = 'isolated relay peer routing';
      checkRelayPeers = await Promise.all([
        prepareRelayPeer(employee, origin, false, webDist),
        prepareRelayPeer(device, signal, true, webDist),
      ]);
    } else {
      for (const context of [employee, device]) {
        await context.route('**/*', route => {
          if (new URL(route.request().url()).origin === origin) return route.continue();
          outsideOrigin++;
          return route.abort();
        });
      }
    }
    const viewer = await employee.newPage();
    const host = await device.newPage();
    const actions = [];
    let healthyProgress = 0;
    let errors = 0;
    for (const page of [viewer, host]) {
      page.setDefaultTimeout(12_000);
      page.on('pageerror', () => { errors++; });
      if (!testRelay) page.on('websocket', socket => { if (socket.url() !== origin.replace(/^http:/, 'ws:') + '/ws') outsideOrigin++; });
    }
    viewer.on('request', req => {
      const action = lifecycleAction(req, origin);
      if (action) actions.push(action);
    });
    viewer.on('response', response => {
      if (lifecycleAction(response.request(), origin) === 'wfh_progress' && response.status() === 200) healthyProgress++;
    });
    const nextAction = action => viewer.waitForResponse(response => lifecycleAction(response.request(), origin) === action);

    stage = 'synthetic enrolled-device registration';
    await proof.register();
    stage = 'Safeharbor synthetic sign-in';
    const signedIn = await employee.request.post(origin + '/portal/_wfh_fixture_signin.php', { maxRedirects: 0, timeout: 4000 });
    const signInStatus = signedIn.status();
    await signedIn.dispose();
    stage = 'Safeharbor synthetic sign-in HTTP ' + signInStatus;
    assert.equal(signInStatus, 204, 'The disposable controller issued the synthetic PHP session.');
    await gotoFixturePage(host, testRelay ? relayHostPage : origin + '/frontera/lab-host', 'synthetic host');
    await gotoFixturePage(viewer, origin + '/portal/devices.php', 'assigned portal');
    stage = 'Safeharbor assigned Connect form';
    const choice = viewer.getByRole('button', { name: 'Connect', exact: true });
    await choice.waitFor();
    assert.equal(await choice.count(), 1, 'The real employee page exposes one assigned Connect action.');
    assert.ok(await choice.evaluate(button => {
      const form = button.form;
      const fields = new FormData(form);
      return form.getAttribute('action') === '/portal/frontera.php'
        && [...fields.keys()].sort().join(',') === 'action,choice,csrf'
        && fields.get('action') === 'wfh_connect' && /^[0-9a-f]{32}$/.test(fields.get('choice'))
        && /^[0-9a-f]{64}$/.test(fields.get('csrf'));
    }), 'The real Connect form carries only its action, opaque choice, and CSRF.');
    stage = 'Safeharbor Connect request';
    const submitted = testRelay ? viewer.waitForResponse(response => {
      const req = response.request();
      return req.url() === origin + '/portal/frontera.php' && req.method() === 'POST' && req.isNavigationRequest();
    }) : null;
    const starting = nextAction('wfh_connect');
    void submitted?.catch(() => {});
    void starting.catch(() => {});
    await choice.press('Enter');
    if (submitted) {
      const response = await submitted;
      stage = await portalPostStage(response, origin, 'form launch');
      assert.equal(response.status(), 200, 'The Safeharbor launch form opened the assigned viewer page.');
    }
    const startingResponse = await starting;
    stage = testRelay ? await portalPostStage(startingResponse, origin, 'Connect') : 'Safeharbor Connect HTTP ' + startingResponse.status();
    assert.equal(startingResponse.status(), 200, 'The real lifecycle script started the signed connection.');
    stage = 'Safeharbor waiting for the synthetic computer';
    await waitText(viewer, '[data-frontera-status]', 'Waiting for the computer.');

    stage = 'signed device proof and viewer claim';
    const assets = testRelay ? checkAssignedRelayAssets(viewer, origin, webDist) : null;
    const viewerIssued = testRelay ? nextAction('wfh_viewer') : null;
    void assets?.catch(() => {});
    void viewerIssued?.catch(() => {});
    const ticket = await proof.launch();
    assert.ok(ticket.state === 'authorized' && Object.keys(ticket).length === 3
      && /^[A-Za-z0-9_-]{22}$/.test(ticket.session) && /^[A-Za-z0-9_-]{43}$/.test(ticket.host_key),
    'Only the synthetic device received a host credential.');
    const mountHost = testRelay ? startAssignedRelayHost(host, ticket, signal) : host.evaluate(async ({ session, host_key }) => {
      const { startManagedTestHost } = await import('/frontera/managed-host.js');
      startManagedTestHost({ session, host_key });
    }, ticket);
    await bounded(mountHost, 6000, 'The synthetic host module did not mount.');
    await Promise.all([
      waitText(viewer, '#status-label', 'Connected to the shared device'),
      waitText(host, '#status-label', 'Sharing is active'),
    ]);
    if (testRelay) {
      stage = 'packaged assigned relay assets';
      await bounded(assets, 12_000, 'The assigned relay modules did not load.');
      stage = 'selected loopback TURN candidates';
      await Promise.all([waitForRelayCandidates(viewer), waitForRelayCandidates(host)]);
      stage = 'assigned relay credential isolation';
      const response = await viewerIssued;
      const envelope = await bounded(response.json(), 4000, 'The assigned viewer grant did not arrive.');
      const grant = envelope?.result;
      assert.ok(response.status() === 200 && envelope?.ok === true && Object.keys(envelope).length === 2
        && grant?.state === 'authorized' && Object.keys(grant).length === 3 && grant.session === ticket.session
        && typeof grant.viewer_key === 'string' && /^[A-Za-z0-9_-]{43}$/.test(grant.viewer_key) && grant.viewer_key !== ticket.host_key,
      'The assigned portal issued the exact success envelope and distinct viewer capability for the same session.');
      const credentials = [ticket.session, ticket.host_key, grant.viewer_key];
      await bounded(Promise.all([checkRelayCredentialPrivacy(viewer, credentials), checkRelayCredentialPrivacy(host, credentials)]),
        4000, 'Could not inspect the synthetic peer privacy boundaries.');
    }
    const video = viewer.locator('#remote-video');
    assert.ok(await video.evaluate(element => element.srcObject?.getVideoTracks().length === 1),
      'The real Safeharbor module mounted a Frontera viewer with a single remote track.');
    assert.ok(await viewer.evaluate(() => !document.querySelector('[data-frontera-handle], [data-frontera-csrf]')
      && location.pathname === '/portal/frontera.php' && !location.search && !location.hash),
    'The lifecycle module removed its startup handle and token from the DOM and kept a clean URL.');
    const document = await bounded(viewer.content(), 4000, 'Could not inspect the employee fixture markup.');
    assert.ok(!document.includes(ticket.host_key) && !viewer.url().includes(ticket.host_key),
      'Host credentials stay outside the employee page.');

    if (removeAssignment) {
      stage = 'assignment loss';
      const stopping = nextAction('wfh_stop');
      void stopping.catch(() => {});
      await writeFile(join(control, 'remove-assignment'), 'revoke\n');
      await viewer.locator('#frontera-managed[data-live]').waitFor({ state: 'detached', timeout: 5000 });
      assert.ok(await video.isHidden(), 'The local picture closes on lost assignment before the freshness watchdog.');
      assert.equal((await stopping).status(), 404, 'The removed assignment cannot authorize a new signed broker Stop.');
      await Promise.all([
        waitText(host, '#status-label', 'Session ended \u00b7 confirmed'),
        waitText(viewer, '[data-frontera-status]', 'This browser closed the connection. We couldn’t confirm that it ended on the computer.'),
      ]);
    } else {
      stage = 'freshness, input picture and fullscreen';
      const before = healthyProgress;
      await delay(9000);
      assert.ok(healthyProgress >= before + 3, 'Fresh signed Safeharbor progress kept the same viewer authorized beyond eight seconds.');
      if (proof.renew) {
        stage = 'Windows CNG renewal with an open viewer';
        const track = await video.evaluateHandle(element => element.srcObject?.getVideoTracks()[0]);
        try {
          await proof.renew();
          assert.ok(await video.evaluate((element, existing) => existing?.readyState === 'live'
            && element.srcObject?.getVideoTracks()[0] === existing, track),
          'The same WebRTC track stayed live through the signed renewal.');
        } finally {
          await track.dispose();
        }
        stage = 'freshness, input picture and fullscreen';
      }
      const size = await video.boundingBox();
      assert.ok(size && size.width > 0 && size.height > 0, 'The synthetic remote picture fills a visible stage.');
      await video.click({ position: { x: size.width * .47, y: size.height * .34 } });
      await waitText(host, '#document-activity', 'Editing line 1');
      const edit = await bounded(receiveInk(host, video), 5000, 'Could not sample the synthetic picture.');
      try {
        await viewer.keyboard.press('End');
        await viewer.keyboard.press('Space');
        await viewer.keyboard.type('frontera');
        await waitText(host, '#document-activity', 'Line 1 \u00b7 33 characters');
        assert.ok(await bounded(edit.evaluate(value => value.rendered), 6000, 'Edited picture did not arrive.'),
          'The same WebRTC track rendered the text typed into the synthetic document.');
      } finally {
        await edit.dispose();
      }
      await viewer.locator('#fullscreen-view').click();
      await waitText(viewer, '#fullscreen-view', 'Exit full screen');
      assert.ok(await viewer.evaluate(() => document.fullscreenElement?.id === 'frontera-managed'),
        'The real viewer entered browser fullscreen.');
      await viewer.locator('#fullscreen-view').click();
      await waitText(viewer, '#fullscreen-view', 'Full screen');

      stage = 'confirmed Stop';
      const stopping = nextAction('wfh_stop');
      void stopping.catch(() => {});
      await viewer.locator('#stop-session').click();
      assert.equal((await stopping).status(), 200, 'The portal received a Stop reply from the real broker.');
      await Promise.all([
        waitText(viewer, '#status-label', 'Session ended \u00b7 confirmed'),
        waitText(host, '#status-label', 'Session ended \u00b7 confirmed'),
        waitText(viewer, '[data-frontera-status]', 'Session ended.'),
      ]);
    }
    if (proof.verifyEnded) {
      stage = removeAssignment ? 'renewal denial after assignment removal' : 'renewal denial after confirmed Stop';
      await proof.verifyEnded();
    }
    stage = 'browser lifecycle checks';
    assert.ok(['wfh_connect', 'wfh_viewer', 'wfh_stop'].every(op => actions.filter(action => action === op).length === 1)
      && !actions.includes('invalid'), 'The real lifecycle used a single connect, viewer claim and stop with opaque browser inputs.');
    assert.ok(outsideOrigin === 0 && errors === 0, 'The browser peers stayed on loopback and raised no page exceptions.');
    assert.ok(checkRelayPeers.every(check => check()), 'Each relay peer used only its own fixture page and exact WebSocket route.');
  } finally {
    await bounded(Promise.all([employee.close(), device.close()]), 8000, 'The disposable browser peers did not close.');
  }
}

try {
  const endpoints = await startFixture();
  if (testRelay) {
    stage = 'relay route and origin isolation';
    await checkRelayBoundaries(request, endpoints);
  }
  agent = await request.newContext({
    baseURL: endpoints.agent, timeout: 5000,
    extraHTTPHeaders: { Authorization: 'Bearer example-enrollment-bearer', 'X-Forwarded-Proto': 'https' },
  });
  const args = ['--allow-loopback-in-peer-connection'];
  if (testRelay) args.push('--no-proxy-server', '--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1');
  browser = await chromium.launch({ args, timeout: 10_000 });
  if (windowsHarness) {
    stage = 'Windows staff registration with the shared device key';
    nativeProof = startWindowsProof(windowsHarness, agentCall, testReadiness);
    await nativeProof.registerStaff();
  }
  const proof = nativeProof ?? nodeProof();
  await scenario(endpoints, proof, false);
  console.log('PASS Safeharbor WFH live assignment, rendered input, fullscreen and host-confirmed Stop');
  await scenario(endpoints, proof, true);
  console.log('PASS Safeharbor WFH assignment loss closed the local viewer');
  if (testRelay) console.log('PASS Safeharbor assigned gateway used separate live routes and selected loopback TURN on both peers.');
  if (nativeProof) {
    stage = 'Windows proof exit';
    await nativeProof.finish();
    console.log('PASS Windows CNG shared one device key across staff and WFH'
      + (testReadiness ? ' with repolled assigned readiness claims' : '')
      + ', renewed the live session and refused renewal after Stop and assignment removal');
  }
} catch (cause) {
  // Playwright's underlying errors can contain the request headers or protocol
  // payload. Only the authored stage and explicit pipe diagnostics are safe.
  failure = new Error('Cross-application WFH test failed during ' + stage + '.'
    + (cause instanceof WindowsProofError ? ' ' + cause.message : ''));
  throw failure;
} finally {
  try {
    try {
      await bounded(Promise.all([browser?.close(), agent?.dispose(), nativeProof?.close()]), 8000, 'The fixture clients did not close.');
    } finally {
      if (fixtureExit) {
        await writeFile(join(control, 'stop'), '');
        const code = await Promise.race([fixtureExit, delay(8000, timeout, { ref: false })]);
        if (code === timeout) {
          fixture.kill();
          await bounded(fixtureExit, 4000, 'The disposable WFH supervisor did not exit.');
        }
        await removeControl();
        assert.equal(code, 0, 'All disposable WFH workers exited cleanly.');
      } else {
        await rmdir(control);
      }
    }
  } catch (cleanup) {
    const closed = new Error('The disposable WFH cleanup did not complete.'
      + (cleanup instanceof WindowsProofError ? ' ' + cleanup.message : ''));
    if (failure) throw new AggregateError([failure, closed], 'WFH test and cleanup failed.');
    throw closed;
  }
}
