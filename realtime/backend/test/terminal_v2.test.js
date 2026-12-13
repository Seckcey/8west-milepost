'use strict';

/**
 * Grant v2 and the agent's signed open answer (docs/TERMINAL_USER_SHELL_DESIGN.md §5–§6):
 * the cross-language reference values, parseGrant for v2, /svc-term-open relaying a valid
 * answer and refusing a missing or wrong-shaped one (and stopping the agent's shell), and
 * the portal's /svc-term-close.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const http = require('node:http');
const crypto = require('node:crypto');
const { bootBackend, MockAgent, signedRequest, termKey, termCredDigest, serviceSign, TEST_SECRET } = require('./helpers');
const terminal = require('../src/terminal');
const { testPreAttach } = require('./terminal_helpers');

const nowSec = () => Math.floor(Date.now() / 1000);
// The portal-only secret exists only in this test: the backend under test never receives it.
const SYNTH_SEED = 'synthetic-terminal-key-secret-0001';
const TK = terminal.termKeyHex(SYNTH_SEED, 42, termCredDigest().toString('hex'));
const IDENTITY = { ok: true, agent_id: 42, client_id: 7, site_id: 3, hostname: 'DESK-7', tenant_id: 1 };

async function bootAgentOnline(ctx) {
  const agent = new MockAgent(ctx.wsUrl);
  await agent.open();
  agent.send('hello', { token: 'tok', agent_version: '1.27.0', caps: ['exec', 'metrics', 'terminal', 'terminal_v2'] });
  await agent.waitFor('welcome');
  return agent;
}

function v2Tokens({ mode = 'user', role = 'tech', now = nowSec() } = {}) {
  const snonce = terminal.newSnonce();
  return {
    snonce,
    mode,
    grant: terminal.mintGrantV2(TK, { agentId: 42, userId: 1, tenantId: 1, mode, role, snonce, exp: now + 120 }),
    ticket: terminal.mintTicket(termKey(), { agentId: 42, tenantId: 1, snonce, iat: now, exp: now + 60 }),
  };
}

function signedAnswer(t, session, user, key = TK) {
  return {
    mode: t.mode, session, user,
    proof: terminal.ackProof(key, { snonce: t.snonce, mode: t.mode, session, user }),
  };
}

testPreAttach(2, fields => {
  const key = terminal.termKeyHex(SYNTH_SEED, fields.agentId, termCredDigest().toString('hex'));
  const args = { ...fields, mode: 'user', role: 'tech' };
  return { grant: terminal.mintGrantV2(key, args), answer: signedAnswer(args, 2, 'tester', key) };
});

test('cross-language reference values: term_key, grants and proofs', () => {
  // Pinned identically by portal/tests/terminal_grant_test.php (section I) and the agent's C# tests.
  const snonce = 'AAECAwQFBgcICQoLDA0ODw';
  assert.strictEqual(terminal.TERM_GRANT_V2_KEY_CONTEXT, 'milepost-term-v2|');
  assert.strictEqual(TK, '4626965fce1740b91e2990556e375e666a98f57ba824eed63dcbdc3216d68f42');
  const user = terminal.mintGrantV2(TK, { agentId: 42, userId: 7, tenantId: 3, mode: 'user', role: 'tech', snonce, exp: 1767225600 });
  assert.strictEqual(user,
    'v2.42.7.3.user.tech.AAECAwQFBgcICQoLDA0ODw.1767225600.58c8d1cea434da0fead2063cf05b1e10a924d7b6826f14f7d2f644465dd0683c');
  assert.strictEqual(terminal.mintGrantV2(TK, { agentId: 42, userId: 7, tenantId: 3, mode: 'system', role: 'admin', snonce, exp: 1767225600 }),
    'v2.42.7.3.system.admin.AAECAwQFBgcICQoLDA0ODw.1767225600.2e45264d709d572a31b8ee73cbf4f590d955b862521a35e3921074421bbfe6e9');
  assert.strictEqual(terminal.ackProof(TK, { snonce, mode: 'user', session: 2, user: 'CONTOSO\\bob' }),
    '3f1d6ada085e0075dc438668b0a9d96277ded27633359e8367da63daadefb4b4');
  assert.strictEqual(terminal.ackProof(TK, { snonce, mode: 'system', session: 0, user: '' }),
    '0bec032c839517a274a1503fefeb1b01d6b290e113a3dab13a21ca5e5a206fc3');
  const parsed = terminal.parseGrant(user, 1767225600 - 60);
  assert.deepStrictEqual(parsed, { ok: true, grant: {
    agent_id: 42, user_id: 7, tenant_id: 3, snonce, exp: 1767225600, version: 2, mode: 'user', role: 'tech',
  } });
});

test('the backend holds nothing that yields term_key: the token digest alone signs a different grant', () => {
  // What a backend that knows the agent token could compute: sha256(token)-rooted keys.
  const digest = termCredDigest();
  const tokenOnly = crypto.createHmac('sha256', digest).update('milepost-terminal-grant-v2', 'utf8').digest('hex');
  const snonce = 'AAECAwQFBgcICQoLDA0ODw';
  for (const k of [tokenOnly, digest.toString('hex')]) {
    const forged = terminal.mintGrantV2(k, { agentId: 42, userId: 7, tenantId: 3, mode: 'system', role: 'admin', snonce, exp: 1767225600 });
    const real = terminal.mintGrantV2(TK, { agentId: 42, userId: 7, tenantId: 3, mode: 'system', role: 'admin', snonce, exp: 1767225600 });
    assert.notStrictEqual(forged.split('.')[8], real.split('.')[8]);
  }
});

test('parseGrant v2: unknown mode or role, wrong part count and v1/v2 confusion are refused', () => {
  const now = nowSec();
  const good = v2Tokens({ now }).grant;
  assert.strictEqual(terminal.parseGrant(good, now).ok, true);
  assert.strictEqual(terminal.parseGrant(good.replace('.user.tech.', '.root.tech.'), now).ok, false);
  assert.strictEqual(terminal.parseGrant(good.replace('.user.tech.', '.user.owner.'), now).ok, false);
  assert.strictEqual(terminal.parseGrant(good.replace(/^v2\./, 'v1.'), now).ok, false, '9 parts with v1 is not a grant');
  assert.strictEqual(terminal.parseGrant(good.replace('.user.tech.', '.'), now).ok, false, '7 parts with v2 is not a grant');
  assert.strictEqual(terminal.parseGrant(good, now + 200).ok, false, 'expired');
});

test('parseAckProof: only the grant mode, with the right shape for it', () => {
  const p = 'a'.repeat(64);
  assert.ok(terminal.parseAckProof({ mode: 'user', session: 2, user: 'CONTOSO\\bob', proof: p }, 'user'));
  assert.ok(terminal.parseAckProof({ mode: 'system', session: 0, user: '', proof: p }, 'system'));
  assert.strictEqual(terminal.parseAckProof({ mode: 'system', session: 0, user: '', proof: p }, 'user'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'user', session: 0, user: 'bob', proof: p }, 'user'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'user', session: 2, user: 'bob\nx', proof: p }, 'user'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'user', session: 2, user: 'a'.repeat(65), proof: p }, 'user'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'user', session: '2', user: 'bob', proof: p }, 'user'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'user', session: 2, user: 'bob', proof: 'A'.repeat(64) }, 'user'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'system', session: 1, user: '', proof: p }, 'system'), null);
  assert.strictEqual(terminal.parseAckProof({ mode: 'user', session: 2, user: 'bob' }, 'user'), null);
});

test('a v2 open relays the agent\'s signed answer to the portal', async () => {
  const ctx = await bootBackend({ portalHandlers: { verify_agent: () => ({ ...IDENTITY }) } });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = v2Tokens();
    const openP = agent.waitFor('term_open');
    const resP = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', { agent_id: 42, grant: t.grant, cols: 80, rows: 24 });
    const open = await openP;
    const answer = signedAnswer(t, 2, 'CONTOSO\\bob');
    agent.send('term_open_ack', { sid: open.d.sid, accepted: true, ...answer }, { ref: open.id });
    const res = await resP;
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json, { ok: true, opened: true, sid: open.d.sid, ...answer });
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('a v2 open accepted without a valid answer is refused ack_invalid and the agent is told to close', async () => {
  const ctx = await bootBackend({ portalHandlers: { verify_agent: () => ({ ...IDENTITY }) } });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = v2Tokens();
    const openP = agent.waitFor('term_open');
    const resP = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', { agent_id: 42, grant: t.grant, cols: 80, rows: 24 });
    const open = await openP;
    const closeP = agent.waitFor('term_close');
    // Accepted, but the answer names the SYSTEM shell for a user-shell grant.
    agent.send('term_open_ack', { sid: open.d.sid, accepted: true, mode: 'system', session: 0, user: '', proof: 'a'.repeat(64) }, { ref: open.id });
    const res = await resP;
    assert.deepStrictEqual(res.json, { ok: false, reason: 'ack_invalid' });
    const close = await closeP;
    assert.strictEqual(close.d.sid, open.d.sid);
    assert.strictEqual(close.d.reason, 'ack_invalid');
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('svc-term-close requires the service signature', async () => {
  const ctx = await bootBackend();
  try {
    const res = await signedRequest(ctx.httpBase, 'POST', '/svc-term-close', { agent_id: 42, sid: 'x', reason: 'ack_invalid' }, 'wrong-secret');
    assert.strictEqual(res.status, 401);
  } finally {
    await ctx.close();
  }
});

test('svc-term-close closes only that agent\'s session, and only for an allowed reason', async () => {
  const ctx = await bootBackend({ portalHandlers: { verify_agent: () => ({ ...IDENTITY }) } });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = v2Tokens({ mode: 'system', role: 'admin' });
    const openP = agent.waitFor('term_open');
    const resP = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', { agent_id: 42, grant: t.grant, cols: 80, rows: 24 });
    const open = await openP;
    agent.send('term_open_ack', { sid: open.d.sid, accepted: true, ...signedAnswer(t, 0, '') }, { ref: open.id });
    assert.strictEqual((await resP).json.ok, true);

    const bad = await signedRequest(ctx.httpBase, 'POST', '/svc-term-close', { agent_id: 42, sid: open.d.sid, reason: 'user_close' });
    assert.strictEqual(bad.status, 400, 'only ack_invalid is a portal close reason');
    const foreign = await signedRequest(ctx.httpBase, 'POST', '/svc-term-close', { agent_id: 43, sid: open.d.sid, reason: 'ack_invalid' });
    assert.deepStrictEqual(foreign.json, { ok: true, closed: false }, 'another agent id closes nothing');

    const closeP = agent.waitFor('term_close');
    const ok = await signedRequest(ctx.httpBase, 'POST', '/svc-term-close', { agent_id: 42, sid: open.d.sid, reason: 'ack_invalid' });
    assert.deepStrictEqual(ok.json, { ok: true, closed: true });
    const close = await closeP;
    assert.strictEqual(close.d.reason, 'ack_invalid');
    const again = await signedRequest(ctx.httpBase, 'POST', '/svc-term-close', { agent_id: 42, sid: open.d.sid, reason: 'ack_invalid' });
    assert.deepStrictEqual(again.json, { ok: true, closed: false });
    agent.close();
  } finally {
    await ctx.close();
  }
});

/** A signed request with a chosen timestamp and nonce (stale-timestamp and replay cases). */
function signedWith(httpBase, pathOnly, bodyObj, { ts, nonce }) {
  const body = JSON.stringify(bodyObj);
  const url = new URL(pathOnly, httpBase);
  const sign = serviceSign.computeSign(TEST_SECRET, 'POST', url.pathname, ts, nonce, body);
  return new Promise((resolve, reject) => {
    const req = http.request({
      method: 'POST', hostname: url.hostname, port: url.port, path: url.pathname,
      headers: {
        'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body),
        'X-Milepost-Service': TEST_SECRET, 'X-Milepost-Timestamp': ts, 'X-Milepost-Nonce': nonce, 'X-Milepost-Sign': sign,
      },
    }, (res) => { let data = ''; res.on('data', (c) => { data += c; }); res.on('end', () => resolve({ status: res.statusCode, body: data })); });
    req.on('error', reject);
    req.end(body);
  });
}

test('svc-term-close refuses a stale timestamp and a reused nonce', async () => {
  const ctx = await bootBackend();
  try {
    const body = { agent_id: 42, sid: 'x', reason: 'ack_invalid' };
    const stale = await signedWith(ctx.httpBase, '/svc-term-close', body,
      { ts: String(nowSec() - 3600), nonce: crypto.randomUUID() });
    assert.strictEqual(stale.status, 401, 'an hour-old signature is refused');
    const nonce = crypto.randomUUID();
    const first = await signedWith(ctx.httpBase, '/svc-term-close', body, { ts: String(nowSec()), nonce });
    assert.strictEqual(first.status, 200);
    const replay = await signedWith(ctx.httpBase, '/svc-term-close', body, { ts: String(nowSec()), nonce });
    assert.strictEqual(replay.status, 401, 'the same nonce twice is refused');
  } finally {
    await ctx.close();
  }
});

test('an opened session no browser joins is closed on both sides after the attach window', async () => {
  const ctx = await bootBackend({
    cfg: { TERM_ATTACH_TIMEOUT_SECS: 1 },
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = v2Tokens({ mode: 'system', role: 'admin' });
    const openP = agent.waitFor('term_open');
    const resP = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', { agent_id: 42, grant: t.grant, cols: 80, rows: 24 });
    const open = await openP;
    const closeP = agent.waitFor('term_close');
    agent.send('term_open_ack', { sid: open.d.sid, accepted: true, ...signedAnswer(t, 0, '') }, { ref: open.id });
    assert.strictEqual((await resP).json.ok, true);
    const close = await closeP; // no browser ever presented the ticket
    assert.strictEqual(close.d.sid, open.d.sid);
    assert.strictEqual(close.d.reason, 'error');
    agent.close();
  } finally {
    await ctx.close();
  }
});
