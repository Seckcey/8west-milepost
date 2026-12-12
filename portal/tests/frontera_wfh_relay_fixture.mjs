/** Loopback-only relay helpers for the opt-in cross-application WFH browser test. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const nativeOrigin = 'https://frontera-host.invalid';
export const relayHostPage = nativeOrigin + '/frontera/relay-lab-host';

export async function checkRelayBoundaries(request, { browser, host, staff }) {
  const client = await request.newContext({ timeout: 4000 });
  const admin = { method: 'POST', data: {}, headers: { 'Content-Type': 'application/json' } };
  const upgrade = origin => ({ headers: {
    Origin: origin, Connection: 'Upgrade', Upgrade: 'websocket',
    'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
  } });
  try {
    for (const [target, options] of [
      [browser + '/v1/milepost', admin],
      [browser + '/api/frontera.php', admin],
      [browser + '/frontera.php', {}],
      [browser + '/frontera/managed-relay-host.js', {}],
      [staff + '/portal/frontera.php', {}],
      [host + '/frontera/managed.js', { headers: { Origin: nativeOrigin } }],
      [browser + '/ws', upgrade(staff)],
      [browser + '/ws', upgrade(nativeOrigin)],
      [staff + '/ws', upgrade(nativeOrigin)],
      [host + '/ws', upgrade(browser)],
    ]) {
      const reply = await client.fetch(target, { ...options, maxRedirects: 0 });
      try {
        assert.ok([403, 404].includes(reply.status()), 'The relay denied the crossed route or audience.');
      } finally {
        await reply.dispose();
      }
    }
  } finally {
    await client.dispose();
  }
}

export async function prepareRelayPeer(context, signalOrigin, host, dist) {
  const origin = host ? nativeOrigin : signalOrigin;
  const socketURL = signalOrigin.replace(/^http:/, 'ws:') + '/ws';
  let unexpected = 0;
  let connections = 0;
  await context.grantPermissions(['local-network-access'], { origin });
  await context.route(/.*/, route => {
    const req = route.request();
    const url = new URL(req.url());
    if (!host && url.origin === origin) return route.continue();
    if (host && url.origin === origin && req.method() === 'GET' && !url.search && !url.hash) {
      if (req.url() === relayHostPage) {
        return route.fulfill({
          contentType: 'text/html; charset=utf-8',
          headers: { 'Content-Security-Policy':
            "default-src 'none'; script-src 'self'; style-src 'self'; media-src blob:; img-src data:; connect-src " + socketURL },
          body: '<!doctype html><html lang="en"><meta charset="utf-8"><link rel="icon" href="data:,"><title>Synthetic Frontera host</title><body></body></html>',
        });
      }
      if (url.pathname === '/frontera/managed-relay-host.js' || url.pathname === '/frontera/managed.css') {
        const asset = url.pathname.split('/').at(-1);
        return route.fulfill({ path: join(dist, asset), contentType: asset.endsWith('.css') ? 'text/css' : 'text/javascript' });
      }
    }
    unexpected++;
    return route.abort();
  });
  await context.routeWebSocket(/.*/, socket => {
    if (socket.url() === socketURL) {
      connections++;
      socket.connectToServer();
    } else {
      unexpected++;
      void socket.close({ code: 1008 });
    }
  });
  await context.addInitScript(() => {
    for (const name of ['getDisplayMedia', 'getUserMedia', 'enumerateDevices']) {
      if (navigator.mediaDevices && name in navigator.mediaDevices) {
        Object.defineProperty(navigator.mediaDevices, name, { value: () => { throw new Error('Use only the test canvas.'); } });
      }
    }
    const peers = [];
    Object.defineProperty(window, 'fronteraWfhRelayPeers', { value: peers });
    const Peer = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends Peer {
      constructor(config) {
        const turn = config?.iceServers?.[0]?.urls;
        const match = typeof turn === 'string' && /^turn:127\.0\.0\.1:([1-9][0-9]{0,4})\?transport=udp$/.exec(turn);
        if (config?.iceTransportPolicy !== 'relay' || config.iceServers?.length !== 1 || !match || Number(match[1]) > 65535) {
          throw new Error('The relay fixture requires only its loopback TURN server.');
        }
        super(config);
        peers.push(this);
      }
    };
  });
  return () => connections === 1 && unexpected === 0;
}

export async function startAssignedRelayHost(page, ticket, signal) {
  await page.evaluate(async ({ credentials, signalOrigin }) => {
    const { startManagedEmployeeRelayTestHost } = await import('/frontera/managed-relay-host.js');
    startManagedEmployeeRelayTestHost(credentials, signalOrigin);
  }, { credentials: { session: ticket.session, host_key: ticket.host_key }, signalOrigin: signal });
}

export async function checkAssignedRelayAssets(page, origin, dist) {
  const [bootstrap, runtime] = await Promise.all(['/frontera/managed.js', '/frontera/managed-relay.js'].map(path =>
    page.waitForResponse(response => response.url() === origin + path, { timeout: 12_000 })));
  for (const response of [bootstrap, runtime]) {
    const headers = response.headers();
    assert.ok(response.status() === 200 && headers['content-type']?.startsWith('text/javascript')
      && headers['cache-control'] === 'no-store' && headers['referrer-policy'] === 'no-referrer'
      && headers['cross-origin-resource-policy'] === 'same-origin', 'The assigned gateway served its viewer modules with private headers.');
  }
  const expected = "import { bindManagedEmployeeViewer } from '/frontera/managed-relay.js';\n"
    + 'export const startManagedViewer = bindManagedEmployeeViewer(...' + JSON.stringify([origin, '127.0.0.1']) + ');\n';
  assert.ok(await bootstrap.text() === expected, 'The employee page loaded the exact assigned relay bootstrap.');
  assert.ok((await runtime.body()).equals(await readFile(join(dist, 'managed-relay.js'))),
    'The employee page loaded the packaged relay runtime byte for byte.');
}

export async function waitForRelayCandidates(page) {
  await page.waitForFunction(async () => {
    const peers = window.fronteraWfhRelayPeers;
    if (!peers || peers.length !== 1 || peers[0].connectionState !== 'connected') return false;
    const report = await peers[0].getStats();
    const rows = [...report.values()];
    const transport = rows.find(row => row.type === 'transport' && typeof row.selectedCandidatePairId === 'string');
    const pair = transport ? report.get(transport.selectedCandidatePairId)
      : rows.find(row => row.type === 'candidate-pair' && row.nominated && row.state === 'succeeded');
    return report.get(pair?.localCandidateId)?.candidateType === 'relay'
      && report.get(pair?.remoteCandidateId)?.candidateType === 'relay';
  }, undefined, { timeout: 12_000 });
}

export async function checkRelayCredentialPrivacy(page, credentials) {
  const privatePage = await page.evaluate(values => {
    const surfaces = [location.href, document.documentElement.outerHTML, JSON.stringify(localStorage), JSON.stringify(sessionStorage)];
    return values.every(value => surfaces.every(surface => !surface.includes(value)));
  }, credentials);
  assert.ok(privatePage, 'The fixture keeps session credentials out of page markup, URLs and storage.');
}
