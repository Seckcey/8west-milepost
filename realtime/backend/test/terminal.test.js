'use strict';

/**
 * Phase 6.4 terminal relay tests: grant/ticket HMAC (valid/tampered/expired),
 * the /svc-term-open service route, the /term browser route, open→in/out relay,
 * ownership enforcement, idle/max-age timers, the 2-session cap, and close
 * propagation in both directions.
 */

const { test } = require('node:test');
const { roundTrip, testPreAttach } = require('./terminal_helpers');
const assert = require('node:assert');

const {
  TEST_SECRET,
  bootBackend,
  MockAgent,
  signedRequest,
  makeTermTokens,
  termKey,
  termCredDigest,
} = require('./helpers');
const terminal = require('../src/terminal');

const nowSec = () => Math.floor(Date.now() / 1000);

const IDENTITY = {
  ok: true,
  agent_id: 42,
  client_id: 7,
  site_id: 3,
  hostname: 'DESK-7',
  tenant_id: 1,
};

function tamper(token) {
  // Flip one payload character (keeps b64url shape, breaks the HMAC).
  const i = 2;
  const flip = token[i] === 'A' ? 'B' : 'A';
  return token.slice(0, i) + flip + token.slice(i + 1);
}

async function bootAgentOnline(ctx) {
  const agent = new MockAgent(ctx.wsUrl);
  await agent.open();
  agent.send('hello', { token: 'tok', agent_version: '1.24.0', caps: ['exec', 'metrics', 'terminal'] });
  await agent.waitFor('welcome');
  return agent;
}

/** Open a session end-to-end: svc-term-open + accepted ack. Returns { sid, res }. */
async function openSession(ctx, agent, tokens) {
  const ackPromise = agent.waitFor('term_open');
  const resPromise = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
    agent_id: 42,
    grant: tokens.grant,
    cols: 80,
    rows: 24,
  });
  const open = await ackPromise;
  assert.strictEqual(open.d.sid.length, 36);
  assert.strictEqual(open.d.cols, 80);
  assert.strictEqual(open.d.rows, 24);
  assert.strictEqual(open.d.grant, tokens.grant);
  agent.send('term_open_ack', { sid: open.d.sid, accepted: true }, { ref: open.id });
  const res = await resPromise;
  assert.strictEqual(res.status, 200);
  assert.deepStrictEqual(res.json, { ok: true, opened: true, sid: open.d.sid });
  return open.d.sid;
}

/** Attach a browser for an already-open session. Returns the connected browser. */
async function attachBrowser(ctx, tokens, sid) {
  const browser = new MockAgent(ctx.termUrl);
  await browser.open();
  browser.send('term_hello', { ticket: tokens.ticket });
  const ready = await browser.waitFor('term_ready');
  assert.strictEqual(ready.d.sid, sid);
  assert.strictEqual(ready.d.cols, 80);
  assert.strictEqual(ready.d.rows, 24);
  return browser;
}

testPreAttach(1, fields => makeTermTokens(fields));

const marker = 'synthetic-prompt-marker';
const prompt = Buffer.from(marker).toString('base64');
const fullFrames = [1, 2, 3].map(n => Buffer.alloc(32768, n).toString('base64'));

for (const [name, before, expected] of [
  ['flushes in order before live output', ['AAE=', prompt], ['AAE=', prompt]],
  ['keeps the last two whole maximum frames', fullFrames, fullFrames.slice(1)],
  ['clears earlier output on an oversized frame', [prompt, 'A'.repeat(87388)], []],
]) {
  test('pre-attach output: ' + name, async t => {
    const ctx = await bootBackend({ portalHandlers: { verify_agent: () => ({ ...IDENTITY }) } });
    t.after(() => ctx.close());
    const lines = [];
    for (const level of ['debug', 'info', 'warn', 'error']) {
      ctx.app.log[level] = (...args) => lines.push(JSON.stringify(args));
    }
    const agent = await bootAgentOnline(ctx);
    const tokens = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, tokens);
    for (const data of before) agent.send('term_out', { sid, data });
    await roundTrip(agent);
    const browser = new MockAgent(ctx.termUrl);
    await browser.open();
    browser.send('term_hello', { ticket: tokens.ticket });
    await roundTrip(browser);
    assert.deepStrictEqual(browser.inbox.map(e => e.t), ['term_ready', ...expected.map(() => 'term_out')]);
    agent.send('term_out', { sid, data: 'AgM=' });
    agent.send('term_close', { sid, reason: 'exit' });
    await browser.waitFor('term_close');
    assert.deepStrictEqual(browser.inbox.slice(1).map(e => e.d.data), [...expected, 'AgM=']);
    assert.ok(lines.length > 0);
    assert.ok(lines.every(line => !line.includes(marker) && !line.includes(prompt)));
  });
}

test('early browser gets ready and live output once after ack', async t => {
  const ctx = await bootBackend({ portalHandlers: { verify_agent: () => ({ ...IDENTITY }) } });
  t.after(() => ctx.close());
  const agent = await bootAgentOnline(ctx);
  const tokens = makeTermTokens({ agentId: 42 });
  const response = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
    agent_id: 42, grant: tokens.grant, cols: 80, rows: 24,
  });
  const open = await agent.waitFor('term_open');
  const sid = open.d.sid;
  const browser = new MockAgent(ctx.termUrl);
  await browser.open();
  browser.send('term_hello', { ticket: tokens.ticket });
  await roundTrip(browser);
  agent.send('term_out', { sid, data: 'AAE=' });
  agent.send('term_open_ack', { sid, accepted: true }, { ref: open.id });
  assert.strictEqual((await response).json.opened, true);
  agent.send('term_out', { sid, data: prompt });
  agent.send('term_close', { sid, reason: 'exit' });
  await browser.waitFor('term_close');
  assert.deepStrictEqual(browser.inbox.map(e => e.t), ['term_ready', 'term_out']);
  assert.strictEqual(browser.inbox[1].d.data, prompt);
});

test('attach timeout discards pending output and closes the session', async t => {
  const ctx = await bootBackend({
    cfg: { TERM_ATTACH_TIMEOUT_SECS: 1 },
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  t.after(() => ctx.close());
  const agent = await bootAgentOnline(ctx);
  const sid = await openSession(ctx, agent, makeTermTokens({ agentId: 42 }));
  const session = ctx.app.terminal.sessions.get(sid);
  agent.send('term_out', { sid, data: prompt });
  await roundTrip(agent);
  assert.deepStrictEqual(session.pending, [prompt]);
  assert.strictEqual(session.pendingChars, prompt.length);
  assert.strictEqual(ctx.app.terminal.pendingChars, prompt.length);
  assert.strictEqual((await agent.waitFor('term_close', 3000)).d.sid, sid);
  assert.ok(!ctx.app.terminal.sessions.has(sid));
  assert.deepStrictEqual(session.pending, []);
  assert.strictEqual(session.pendingChars, 0);
  assert.strictEqual(ctx.app.terminal.pendingChars, 0);
});

/* ── Grant/ticket verification (pure seams; mirrors portal terminal_grant.php) ── */

test('cross-language known-answer: JS mint is byte-identical to the portal PHP mint', () => {
  // Vectors produced by portal/lib/terminal_grant.php (PHP 8.3) with the inputs below;
  // re-verified live against PHP during development. If either side's construction
  // drifts, this test or its PHP mirror fails.
  const key = termKey(); // secret 'a'×64 — the TICKET path (service_secret-rooted)
  const snonce = 'AAAAAAAAAAAAAAAAAAAAAA'; // 16 zero bytes
  const now = 1757000000;
  const ticket = terminal.mintTicket(key, { agentId: 42, tenantId: 3, snonce, iat: now, exp: now + 60 });
  assert.strictEqual(
    ticket,
    'eyJ2IjoxLCJwdXJwb3NlIjoidGVybV90aWNrZXQiLCJhZ2VudF9pZCI6NDIsInRlbmFudF9pZCI6Mywic25vbmNlIjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsImlhdCI6MTc1NzAwMDAwMCwiZXhwIjoxNzU3MDAwMDYwfQ.WFnMlly4N0q6v_GAgoninjD89q7A074Xwe6qgMIEpHk'
  );
  assert.strictEqual(terminal.verifyTicket(key, ticket, now).ok, true);

  // The GRANT is rooted in the agent's token digest, not service_secret. This golden
  // vector is pinned identically by the portal PHP harness and the agent C# harness —
  // all three must reproduce it byte-for-byte.
  const gSnonce = 'AAECAwQFBgcICQoLDA0ODw'; // b64url of bytes 0x00..0x0f
  const grant = terminal.mintGrant(termCredDigest(), {
    agentId: 42, userId: 7, tenantId: 3, snonce: gSnonce, exp: 1767225600,
  });
  assert.strictEqual(
    grant,
    'v1.42.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7'
  );
  const parsed = terminal.parseGrant(grant, 1767225600 - 60);
  assert.strictEqual(parsed.ok, true);
  assert.deepStrictEqual(parsed.grant, {
    agent_id: 42, user_id: 7, tenant_id: 3, snonce: gSnonce, exp: 1767225600,
  });
});

test('grant: valid parses; shape-broken, expired, and over-future grants rejected', () => {
  const now = nowSec();
  const t = makeTermTokens({ agentId: 42, now });
  const ok = terminal.parseGrant(t.grant, now);
  assert.strictEqual(ok.ok, true);
  assert.deepStrictEqual(ok.grant, {
    agent_id: 42,
    user_id: 1,
    tenant_id: 1,
    snonce: t.snonce,
    exp: now + 120,
  });

  // SHAPE ONLY by design: a grant signed under the WRONG digest still parses here —
  // the backend is a portal-only caller and the AGENT is the cryptographic verifier
  // (covered end-to-end below: a forged grant reaches the agent and is refused
  // grant_invalid). The backend rejects only what it can see: shape and expiry.
  const forged = makeTermTokens({ agentId: 42, now, digest: termCredDigest('a-different-credential') });
  assert.strictEqual(terminal.parseGrant(forged.grant, now).ok, true);
  // Tampering a payload character breaks the shape (non-decimal id).
  assert.strictEqual(terminal.parseGrant(tamper(t.grant), now).ok, false);
  // Expired (exclusive boundary: exp <= now).
  assert.strictEqual(
    terminal.parseGrant(makeTermTokens({ agentId: 42, grantExp: now }).grant, now).ok,
    false
  );
  // Absurd future (exp - now > 150 s; the portal mints ≤ 120 s). The same ceiling as the
  // portal (MP_TERM_GRANT_MAX_FUTURE) and the agent (MaxGrantFutureSecs).
  assert.strictEqual(terminal.GRANT_MAX_FUTURE_SECS, 150);
  assert.ok(terminal.GRANT_MAX_TTL_SECS <= 120 && terminal.GRANT_MAX_TTL_SECS < terminal.GRANT_MAX_FUTURE_SECS);
  const ahead = (secs) => terminal.parseGrant(makeTermTokens({ agentId: 42, grantExp: now + secs }).grant, now).ok;
  assert.strictEqual(ahead(150), true, 'a grant exactly 150 s ahead still parses');
  assert.strictEqual(ahead(151), false, 'one second more is refused');
  assert.strictEqual(ahead(300), false, 'the old 300 s ceiling is refused');
  assert.strictEqual(ahead(600), false);
  // The ceiling applies to a v2 grant in the same way.
  const v2Ahead = (secs) => terminal.parseGrant(
    'v2.42.7.3.system.admin.AAECAwQFBgcICQoLDA0ODw.' + (now + secs) + '.' + '0'.repeat(64), now).ok;
  assert.strictEqual(v2Ahead(150), true, 'a v2 grant exactly 150 s ahead still parses');
  assert.strictEqual(v2Ahead(151), false, 'a v2 grant further ahead is refused');
  // A ticket is not a grant (shape lock: 2 dot parts ≠ 7).
  assert.strictEqual(terminal.parseGrant(t.ticket, now).ok, false);
  // Garbage shapes.
  for (const bad of ['', 'x', 'a.b', 'a.b.c.d.e.f', 'v2.1.1.1.AAECAwQFBgcICQoLDA0ODw.1.' + '0'.repeat(64), null, 42]) {
    assert.strictEqual(terminal.parseGrant(bad, now).ok, false);
  }
});

test('ticket: valid verifies; tampered, expired, over-long, cross-purpose rejected', () => {
  const now = nowSec();
  const t = makeTermTokens({ now });
  const ok = terminal.verifyTicket(termKey(), t.ticket, now);
  assert.strictEqual(ok.ok, true);
  assert.deepStrictEqual(ok.ticket, {
    v: 1,
    purpose: 'term_ticket',
    agent_id: 42,
    tenant_id: 1,
    snonce: t.snonce,
    iat: now,
    exp: now + 60,
  });

  assert.strictEqual(terminal.verifyTicket(termKey(), tamper(t.ticket), now).ok, false);
  assert.strictEqual(
    terminal.verifyTicket(termKey(), makeTermTokens({ ticketIat: now - 70, ticketExp: now }).ticket, now).ok,
    false
  );
  assert.strictEqual(
    terminal.verifyTicket(termKey(), makeTermTokens({ ticketIat: now, ticketExp: now + 300 }).ticket, now).ok,
    false
  );
  // A grant is not a ticket (purpose lock).
  assert.strictEqual(terminal.verifyTicket(termKey(), t.grant, now).ok, false);
});

/* ── /svc-term-open service route ──────────────────────────────────────────── */

test('svc-term-open requires the service signature', async () => {
  const ctx = await bootBackend();
  try {
    const res = await signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {}, 'wrong-secret');
    assert.strictEqual(res.status, 401);
  } finally {
    await ctx.close();
  }
});

test('svc-term-open rejects shape-broken, expired, and mismatched grants (reason grant_invalid)', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });

    const r1 = await signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: tamper(t.grant), cols: 80, rows: 24,
    });
    assert.strictEqual(r1.status, 200);
    assert.deepStrictEqual(r1.json, { ok: false, reason: 'grant_invalid' });

    const expired = makeTermTokens({ agentId: 42, grantExp: nowSec() - 10 });
    const r2 = await signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: expired.grant, cols: 80, rows: 24,
    });
    assert.deepStrictEqual(r2.json, { ok: false, reason: 'grant_invalid' });

    // Grant bound to agent 43 presented for agent 42.
    const other = makeTermTokens({ agentId: 43 });
    const r3 = await signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: other.grant, cols: 80, rows: 24,
    });
    assert.deepStrictEqual(r3.json, { ok: false, reason: 'grant_invalid' });

    // None of the rejected opens reached the agent.
    assert.ok(!agent.inbox.some((e) => e.t === 'term_open'));
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('a well-formed FORGED grant parses at the backend and is refused by the agent', async () => {
  // The backend parses shape only (portal-only caller); the AGENT is the cryptographic
  // verifier. A grant signed under the wrong digest is well-formed, so it is forwarded —
  // and the agent refuses it grant_invalid before any ConPTY work, which maps straight
  // back to the portal.
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const forged = makeTermTokens({ agentId: 42, digest: termCredDigest('not-the-agents-credential') });

    const openP = agent.waitFor('term_open');
    const resP = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: forged.grant, cols: 80, rows: 24,
    });
    const open = await openP; // the forged grant DID reach the agent (shape is valid)
    assert.strictEqual(open.d.grant, forged.grant);
    agent.send('term_open_ack', { sid: open.d.sid, accepted: false, reason: 'grant_invalid' }, { ref: open.id });
    const res = await resP;
    assert.deepStrictEqual(res.json, { ok: false, reason: 'grant_invalid' });
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('svc-term-open for an offline agent answers reason agent_offline', async () => {
  const ctx = await bootBackend();
  try {
    const t = makeTermTokens({ agentId: 42 });
    const res = await signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: t.grant, cols: 80, rows: 24,
    });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json, { ok: false, reason: 'agent_offline' });
  } finally {
    await ctx.close();
  }
});

test('agent refusal and ack timeout are reported honestly (opened:false)', async () => {
  const ctx = await bootBackend({
    cfg: { TERM_OPEN_TIMEOUT_SECS: 1 },
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);

    // Refused open.
    const t1 = makeTermTokens({ agentId: 42 });
    const openP = agent.waitFor('term_open');
    const resP = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: t1.grant, cols: 80, rows: 24,
    });
    const open = await openP;
    agent.send('term_open_ack', { sid: open.d.sid, accepted: false, reason: 'unsupported' }, { ref: open.id });
    const res = await resP;
    assert.deepStrictEqual(res.json, { ok: false, reason: 'unsupported' });

    // Ack with the WRONG ref does not complete the open (must time out).
    const t2 = makeTermTokens({ agentId: 42 });
    const open2P = agent.waitFor('term_open');
    const res2P = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: t2.grant, cols: 80, rows: 24,
    });
    const open2 = await open2P;
    agent.send('term_open_ack', { sid: open2.d.sid, accepted: true }, { ref: 'not-the-open-id' });
    const res2 = await res2P;
    assert.deepStrictEqual(res2.json, { ok: false, reason: 'conpty_failed' });
    agent.close();
  } finally {
    await ctx.close();
  }
});

/* ── Happy-path relay ──────────────────────────────────────────────────────── */

test('open → ready → term_in/term_resize relayed to agent, term_out relayed to browser', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    // Browser keystrokes → agent (base64 carried verbatim, fire-and-forget).
    browser.send('term_in', { sid, data: Buffer.from('dir\r').toString('base64') }, { id: null });
    const inEnv = await agent.waitFor('term_in');
    assert.strictEqual(inEnv.id, null);
    assert.strictEqual(inEnv.d.sid, sid);
    assert.strictEqual(Buffer.from(inEnv.d.data, 'base64').toString(), 'dir\r');

    // Resize → agent.
    browser.send('term_resize', { sid, cols: 132, rows: 43 }, { id: null });
    const rs = await agent.waitFor('term_resize');
    assert.strictEqual(rs.d.cols, 132);
    assert.strictEqual(rs.d.rows, 43);

    // Agent output → browser.
    agent.send('term_out', { sid, data: Buffer.from('C:\\>').toString('base64') }, { id: null });
    const out = await browser.waitFor('term_out');
    assert.strictEqual(out.d.sid, sid);
    assert.strictEqual(Buffer.from(out.d.data, 'base64').toString(), 'C:\\>');

    browser.close();
    agent.close();
  } finally {
    await ctx.close();
  }
});

/* ── Browser auth failures ─────────────────────────────────────────────────── */

test('browser with a tampered/expired ticket closes 4401; valid ticket with no session closes 4404', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);

    // Tampered ticket.
    const b1 = new MockAgent(ctx.termUrl);
    await b1.open();
    b1.send('term_hello', { ticket: tamper(t.ticket) });
    assert.strictEqual((await b1.waitClose()).code, 4401);

    // Expired ticket.
    const b2 = new MockAgent(ctx.termUrl);
    await b2.open();
    b2.send('term_hello', { ticket: makeTermTokens({ ticketExp: nowSec() - 1 }).ticket });
    assert.strictEqual((await b2.waitClose()).code, 4401);

    // Valid ticket, but its nonce has no session → agent offline.
    const b3 = new MockAgent(ctx.termUrl);
    await b3.open();
    b3.send('term_hello', { ticket: makeTermTokens().ticket });
    assert.strictEqual((await b3.waitClose()).code, 4404);

    // The real browser still attaches fine afterwards.
    const browser = await attachBrowser(ctx, t, sid);
    browser.close();
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('browser misbehavior: second attach 4409, unknown sid 1002, binary 1003', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    // Second browser for the same session (single-attach, v1).
    const b2 = new MockAgent(ctx.termUrl);
    await b2.open();
    b2.send('term_hello', { ticket: t.ticket });
    assert.strictEqual((await b2.waitClose()).code, 4409);

    // Frame for a sid the browser doesn't own.
    browser.send('term_in', { sid: 'not-my-sid', data: 'ZA==' }, { id: null });
    assert.strictEqual((await browser.waitClose()).code, 1002);

    // Binary frame.
    const b3 = new MockAgent(ctx.termUrl);
    await b3.open();
    b3.ws.send(Buffer.from([1, 2, 3]));
    assert.strictEqual((await b3.waitClose()).code, 1003);

    agent.close();
  } finally {
    await ctx.close();
  }
});

/* ── Limits: session cap, idle timeout, max age ────────────────────────────── */

test('max 2 concurrent sessions per agent: third open answers reason busy', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    await openSession(ctx, agent, makeTermTokens({ agentId: 42 }));
    await openSession(ctx, agent, makeTermTokens({ agentId: 42 }));

    const t3 = makeTermTokens({ agentId: 42 });
    const res = await signedRequest(ctx.httpBase, 'POST', '/svc-term-open', {
      agent_id: 42, grant: t3.grant, cols: 80, rows: 24,
    });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json, { ok: false, reason: 'busy' });
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('a closed session frees its slot under the cap', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const sid1 = await openSession(ctx, agent, makeTermTokens({ agentId: 42 }));
    await openSession(ctx, agent, makeTermTokens({ agentId: 42 }));

    // Agent closes the first session; a new open must fit again.
    agent.send('term_close', { sid: sid1, reason: 'shell_exited', exit_code: 0 }, { id: null });
    const sid3 = await openSession(ctx, agent, makeTermTokens({ agentId: 42 }));
    assert.ok(sid3);
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('idle timeout (no term_in for TERM_IDLE_TIMEOUT_SECS) closes both sides with reason idle', async () => {
  const ctx = await bootBackend({
    cfg: { TERM_IDLE_TIMEOUT_SECS: 1 },
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    const agentClose = await agent.waitFor('term_close', 4000);
    assert.strictEqual(agentClose.d.sid, sid);
    assert.strictEqual(agentClose.d.reason, 'idle');
    const browserClose = await browser.waitFor('term_close', 4000);
    assert.strictEqual(browserClose.d.reason, 'idle');
    assert.strictEqual((await browser.waitClose(4000)).code, 1000);
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('term_in resets the idle timer (session survives continuous typing)', async () => {
  const ctx = await bootBackend({
    cfg: { TERM_IDLE_TIMEOUT_SECS: 2, PING_INTERVAL_SECS: 60 }, // mock agent never pongs
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    // Type every ~700 ms for ~2.8 s: well past one idle window, session must live.
    for (let i = 0; i < 4; i++) {
      await new Promise((r) => setTimeout(r, 700));
      browser.send('term_in', { sid, data: 'ZA==' }, { id: null });
      await agent.waitFor('term_in');
    }
    // Now stop typing: the idle close lands ~2 s after the last keystroke.
    const agentClose = await agent.waitFor('term_close', 5000);
    assert.strictEqual(agentClose.d.reason, 'idle');
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('max age cap closes the session with reason max_age', async () => {
  const ctx = await bootBackend({
    cfg: { TERM_MAX_SESSION_SECS: 1, TERM_IDLE_TIMEOUT_SECS: 900 },
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    const agentClose = await agent.waitFor('term_close', 4000);
    assert.strictEqual(agentClose.d.reason, 'max_age');
    const browserClose = await browser.waitFor('term_close', 4000);
    assert.strictEqual(browserClose.d.sid, sid);
    assert.strictEqual(browserClose.d.reason, 'max_age');
    agent.close();
  } finally {
    await ctx.close();
  }
});

/* ── Close propagation ─────────────────────────────────────────────────────── */

test('agent-initiated term_close reaches the browser (reason + exit_code) and closes it', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    agent.send('term_close', { sid, reason: 'shell_exited', exit_code: 1 }, { id: null });
    const close = await browser.waitFor('term_close');
    assert.strictEqual(close.d.sid, sid);
    assert.strictEqual(close.d.reason, 'shell_exited');
    assert.strictEqual(close.d.exit_code, 1);
    assert.strictEqual((await browser.waitClose()).code, 1000);
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('browser disconnect kills the session (agent gets term_close user_close)', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    browser.close();
    const close = await agent.waitFor('term_close');
    assert.strictEqual(close.d.sid, sid);
    assert.strictEqual(close.d.reason, 'user_close');
    agent.close();
  } finally {
    await ctx.close();
  }
});

test('agent socket teardown kills every session (browser gets term_close socket_lost)', async () => {
  const ctx = await bootBackend({
    portalHandlers: { verify_agent: () => ({ ...IDENTITY }) },
  });
  try {
    const agent = await bootAgentOnline(ctx);
    const t = makeTermTokens({ agentId: 42 });
    const sid = await openSession(ctx, agent, t);
    const browser = await attachBrowser(ctx, t, sid);

    agent.ws.terminate(); // ungraceful drop, not a clean close
    const close = await browser.waitFor('term_close');
    assert.strictEqual(close.d.sid, sid);
    assert.strictEqual(close.d.reason, 'socket_lost');
    assert.strictEqual((await browser.waitClose()).code, 1000);
  } finally {
    await ctx.close();
  }
});
