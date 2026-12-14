'use strict';

const { test } = require('node:test');
const { once } = require('node:events');
const assert = require('node:assert/strict');
const { bootBackend, MockAgent, makeTicket, signedRequest } = require('./helpers');
const terminal = require('../src/terminal');

const marker = 'synthetic-output';
const output = Buffer.from(marker).toString('base64');

// Wait until the server has processed earlier frames on this socket.
async function roundTrip(client) {
  client.ws.ping();
  await once(client.ws, 'pong', { signal: AbortSignal.timeout(2000) });
}

function checkTotal(manager, expected) {
  let sum = 0;
  for (const session of manager.sessions.values()) {
    const chars = session.pending.reduce((n, data) => n + data.length, 0);
    assert.equal(session.pendingChars, chars);
    sum += chars;
  }
  assert.equal(manager.pendingChars, sum);
  assert.equal(sum, expected);
  assert.ok(sum <= manager.maxPendingChars);
}

async function attach(ctx, { ticket, sid }, frames) {
  const browser = new MockAgent(ctx.termUrl);
  await browser.open();
  browser.send('term_hello', { ticket });
  await roundTrip(browser);
  assert.deepEqual(browser.inbox.map(e => [e.t, e.d.sid, e.d.data]), [
    ['term_ready', sid, undefined], ...frames.map(data => ['term_out', sid, data]),
  ]);
  return browser;
}

async function rejected(ctx, ticket, code) {
  const browser = new MockAgent(ctx.termUrl);
  await browser.open();
  browser.send('term_hello', { ticket });
  assert.equal((await browser.waitClose()).code, code);
  assert.ok(!browser.inbox.some(e => e.t === 'term_out'));
}

async function hold(target, data = output) {
  target.agent.send('term_out', { sid: target.sid, data });
  await roundTrip(target.agent);
  assert.deepEqual(target.session.pending, [data]);
  assert.equal(target.session.pendingChars, data.length);
}

function testPreAttach(version, issue) {
  const tenantId = version === 3 ? 3 : 1;
  const prefix = 'v' + version + ' pre-attach ';
  async function setup(t, cfg = {}) {
    const ctx = await bootBackend({ cfg, portalHandlers: {
      verify_agent: ({ token, agent_uid }) => ({
        ok: true, agent_id: Number(token || agent_uid), tenant_id: tenantId, client_id: 7, site_id: 3,
      }),
    } });
    const manager = ctx.app.terminal;
    const metrics = t.mock.method(ctx.app.store, 'recordMetrics');
    const results = t.mock.method(ctx.app.store, 'persistResult');
    const lines = [];
    for (const level of ['debug', 'info', 'warn', 'error']) {
      ctx.app.log[level] = (...args) => lines.push(JSON.stringify(args));
    }
    t.after(async () => {
      await ctx.close();
      assert.ok(lines.length);
      assert.ok(lines.every(line => !line.includes(marker) && !line.includes(output)));
      assert.equal(metrics.mock.callCount(), 0);
      assert.equal(results.mock.callCount(), 0);
    });

    async function connect(agentId) {
      const agent = new MockAgent(ctx.wsUrl);
      await agent.open();
      const auth = version === 3 ? { agent_uid: String(agentId), rt_cred: 'a'.repeat(64) } : { token: String(agentId) };
      agent.send('hello', { ...auth, agent_version: '1.27.0', caps: ['terminal'] });
      assert.equal((await agent.waitFor('welcome')).d.agent_id, agentId);
      return agent;
    }

    async function open({ agentId = 42, userId = 7, agent, pending = false } = {}) {
      agent = agent || await connect(agentId);
      const now = Math.floor(Date.now() / 1000);
      const snonce = terminal.newSnonce();
      const { grant, answer } = issue({ agentId, tenantId, userId, snonce, exp: now + 120 });
      const ticket = makeTicket({ agentId, tenantId, snonce, iat: now, exp: now + 60 });
      const response = signedRequest(ctx.httpBase, 'POST', '/svc-term-open', { agent_id: agentId, grant });
      const request = await agent.waitFor('term_open');
      const { sid } = request.d;
      const session = manager.sessions.get(sid);
      assert.equal(session.grantVersion, version);
      if (!pending) {
        agent.send('term_open_ack', { sid, accepted: true, ...answer }, { ref: request.id });
        assert.equal((await response).json.sid, sid);
      }
      return { agent, sid, ticket, session, response, request };
    }
    return { ctx, manager, open, lines };
  }

  test(prefix + 'ticket isolation and single delivery', async t => {
    const { ctx, manager, open } = await setup(t);
    const a = await open();
    const b = await open({ agent: a.agent, userId: 8 });
    assert.notEqual(a.session.userId, b.session.userId);
    await hold(a);
    await hold(b, 'AAE=');
    const now = Math.floor(Date.now() / 1000);
    const fields = { agentId: 42, tenantId, snonce: a.session.snonce, iat: now, exp: now + 60 };
    await rejected(ctx, makeTicket({ ...fields, agentId: 43 }), 4404);
    await rejected(ctx, makeTicket({ ...fields, tenantId: tenantId + 1 }), 4404);
    await rejected(ctx, makeTicket(fields, 'synthetic-other-key'), 4401);
    checkTotal(manager, output.length + 4);
    const other = await attach(ctx, b, ['AAE=']);
    assert.deepEqual(a.session.pending, [output]);
    checkTotal(manager, output.length);
    const first = await attach(ctx, a, [output]);
    checkTotal(manager, 0);
    await rejected(ctx, a.ticket, 4409);
    a.agent.send('term_out', { sid: a.sid, data: 'AgM=' });
    a.agent.send('term_close', { sid: a.sid, reason: 'shell_exited' });
    a.agent.send('term_close', { sid: b.sid, reason: 'shell_exited' });
    await first.waitFor('term_close');
    await other.waitFor('term_close');
    assert.deepEqual(first.inbox.slice(1).map(e => e.d.data), [output, 'AgM=']);
    assert.deepEqual(other.inbox.slice(1).map(e => e.d.data), ['AAE=']);
  });

  for (const reason of ['attach timeout', 'term_close', 'agent disconnect', 'portal close',
    'closeAll', 'browser disconnect', 'refused open', 'open timeout']) {
    test(prefix + 'discard on ' + reason, async t => {
      const { ctx, manager, open } = await setup(t, { TERM_ATTACH_TIMEOUT_SECS: 1, TERM_OPEN_TIMEOUT_SECS: 1 });
      const pending = reason === 'refused open' || reason === 'open timeout';
      const a = await open({ pending });
      const { agent, sid, session, ticket } = a;
      if (pending) {
        agent.send('term_out', { sid, data: output });
        await roundTrip(agent);
        assert.equal(session.state, 'pending');
        assert.deepEqual(session.pending, []);
        checkTotal(manager, 0);
        if (reason === 'refused open') {
          agent.send('term_open_ack', { sid, accepted: false, reason: 'busy' }, { ref: a.request.id });
        }
        assert.deepEqual((await a.response).json, {
          ok: false, reason: reason === 'refused open' ? 'busy' : 'conpty_failed',
        });
      } else {
        await hold(a);
        checkTotal(manager, output.length);
        switch (reason) {
          case 'attach timeout':
            assert.equal((await agent.waitFor('term_close', 3000)).d.sid, sid);
            break;
          case 'term_close':
            agent.send('term_close', { sid, reason: 'shell_exited' });
            await roundTrip(agent);
            break;
          case 'agent disconnect': {
            const closed = once(session.conn.ws, 'close', { signal: AbortSignal.timeout(2000) });
            agent.ws.terminate();
            await closed;
            break;
          }
          case 'portal close': {
            const res = await signedRequest(ctx.httpBase, 'POST', '/svc-term-close', {
              agent_id: 42, sid, reason: 'ack_invalid',
            });
            assert.deepEqual(res.json, { ok: true, closed: true });
            break;
          }
          case 'closeAll':
            manager.closeAll('server_shutdown');
            break;
          case 'browser disconnect': {
            const browser = await attach(ctx, a, [output]);
            checkTotal(manager, 0);
            browser.ws.terminate();
            assert.equal((await agent.waitFor('term_close')).d.sid, sid);
            break;
          }
        }
      }
      assert.equal(session.state, 'closed');
      assert.deepEqual(session.pending, []);
      assert.equal(session.pendingChars, 0);
      assert.equal(manager.sessions.size, 0);
      checkTotal(manager, 0);
      await rejected(ctx, ticket, 4404);
    });
  }

  test(prefix + 'two computers share the total cap', async t => {
    const { ctx, manager, open, lines } = await setup(t);
    assert.equal(manager.maxPendingChars, 4194304);
    assert.equal(terminal.PREATTACH_TOTAL_MAX_CHARS, 4194304);
    assert.equal(terminal.PREATTACH_MAX_CHARS, 87384);
    assert.equal(terminal.PREATTACH_MAX_FRAMES, 256);
    const a = await open();
    const b = await open({ agentId: 43 });
    const send = (target, data) => manager.onAgentMessage(target.session.conn, {
      t: 'term_out', d: { sid: target.sid, data },
    });
    manager.maxPendingChars = 87384 + output.length + 4;
    send(a, output);
    send(a, 'AAE=');
    checkTotal(manager, output.length + 4);
    const full = 'B'.repeat(87384);
    send(b, full);
    checkTotal(manager, manager.maxPendingChars);
    const beforeDrop = lines.length;
    send(b, output);
    assert.equal(lines.length, beforeDrop);
    assert.deepEqual(b.session.pending, [full]);
    assert.deepEqual(a.session.pending, [output, 'AAE=']);
    checkTotal(manager, manager.maxPendingChars);
    await attach(ctx, a, [output, 'AAE=']);
    assert.deepEqual(a.session.pending, []);
    checkTotal(manager, full.length);
    const beforeEviction = lines.length;
    send(b, output);
    assert.deepEqual(b.session.pending, [output]);
    checkTotal(manager, output.length);
    send(b, full);
    checkTotal(manager, full.length);
    send(b, output + full);
    checkTotal(manager, 0);
    assert.equal(lines.length, beforeEviction);
    send(b, output);
    await attach(ctx, b, [output]);
    checkTotal(manager, 0);
    manager.closeAll('server_shutdown');
    assert.equal(manager.sessions.size, 0);
    checkTotal(manager, 0);
  });

  test(prefix + 'full queues flush in order and close frees capacity', async t => {
    const { ctx, manager, open } = await setup(t);
    const a = await open();
    const b = await open({ agentId: 43 });
    const c = await open({ agent: a.agent, userId: 8 });
    manager.maxPendingChars = output.length * 2 + 4;
    await hold(a);
    await hold(b, 'AAE=');
    await hold(c);
    checkTotal(manager, manager.maxPendingChars);
    b.agent.send('term_out', { sid: b.sid, data: output });
    await roundTrip(b.agent);
    assert.deepEqual(b.session.pending, ['AAE=']);
    manager.closeSession(c.sid, 'user_close');
    checkTotal(manager, output.length + 4);
    b.agent.send('term_out', { sid: b.sid, data: output });
    await roundTrip(b.agent);
    checkTotal(manager, manager.maxPendingChars);
    await attach(ctx, a, [output]);
    await attach(ctx, b, ['AAE=', output]);
    checkTotal(manager, 0);
  });

  test(prefix + 'release before a failed send', async t => {
    const { manager, open } = await setup(t);
    const a = await open();
    for (const data of [output, 'AAE=']) a.agent.send('term_out', { sid: a.sid, data });
    await roundTrip(a.agent);
    const browser = new terminal.BrowserTermConnection({ readyState: 3 }, manager);
    browser.sendReady = () => checkTotal(manager, 0);
    let attempts = 0;
    browser.sendOut = () => {
      attempts++;
      assert.deepEqual(a.session.pending, []);
      checkTotal(manager, 0);
      throw new Error('synthetic send failure');
    };
    assert.throws(() => browser._onHello({ d: { ticket: a.ticket } }), /synthetic send failure/);
    assert.equal(attempts, 1);
    checkTotal(manager, 0);
    manager.closeSession(a.sid, 'user_close', { toBrowser: false });
    checkTotal(manager, 0);
  });

  test(prefix + 'frame limits and empty output', async t => {
    const { ctx, manager, open, lines } = await setup(t);
    const a = await open();
    const send = data => manager.onAgentMessage(a.session.conn, { t: 'term_out', d: { sid: a.sid, data } });
    const before = lines.length;
    for (let i = 0; i < 1000000; i++) send('');
    send(null);
    assert.equal(a.session.pending.length, 0);
    checkTotal(manager, 0);
    send(output);
    const frames = Array.from({ length: 300 }, (_, i) => String.fromCharCode(65 + i % 26));
    for (const data of frames) send(data);
    send('');
    assert.equal(lines.length, before);
    assert.deepEqual(a.session.pending, frames.slice(-256));
    checkTotal(manager, 256);
    await attach(ctx, a, frames.slice(-256));
    checkTotal(manager, 0);
  });
}

module.exports = { roundTrip, testPreAttach };
