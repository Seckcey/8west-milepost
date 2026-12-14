'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseGrant, TerminalManager } = require('../src/terminal');
const { testPreAttach } = require('./terminal_helpers');

const nonce = 'AAECAwQFBgcICQoLDA0ODw';
// Deliberately not real signatures. This service routes grants and never holds either signing key.
function grant(exp, agentId = 42, snonce = nonce, userId = 7) {
  return ['v3', agentId, userId, '3', 'system', 'admin', snonce, exp, 'a'.repeat(64), 'b'.repeat(128)].join('.');
}

testPreAttach(3, ({ exp, agentId, snonce, userId }) => ({
  grant: grant(exp, agentId, snonce, userId),
  answer: { mode: 'system', session: 0, user: '', proof: 'a'.repeat(64) },
}));

test('v3 checks the two signature shapes, identity, authority fields and exclusive lifetime', () => {
  const now = 1700000000;
  const good = grant(now + 150);
  assert.deepEqual(parseGrant(good, now), { ok: true, grant: {
    agent_id: 42, user_id: 7, tenant_id: 3, snonce: nonce, exp: now + 150, version: 3, mode: 'system', role: 'admin',
  } });
  for (const bad of [
    grant(now), grant(now + 151), good.slice(0, -1), good + '0', good + '.x',
    good.replace('system', 'user'), good.replace('admin', 'tech'), good.replace('42', '0'),
    good.replace('42', '9007199254740992'), good.replace('42', '042'), good.replace(nonce, nonce.slice(1)),
    good.replace(nonce, nonce.slice(0, -1) + 'x'), good.replace('v3.', 'v2.'),
    good.replace('.' + 'a'.repeat(64), '.bad'), good.replace(/b$/, 'Z'), good.split('.').slice(0, -1).join('.'),
  ]) assert.deepEqual(parseGrant(bad, now), { ok: false });
});

test('v3 forwards the whole grant and requires the system ack on the owning connection', async () => {
  for (const signed of [true, false]) {
    const frames = [];
    const conn = { state: 'online', helloVersion: 2, tenantId: 3, send(frame) { frames.push(frame); return true; } };
    const manager = new TerminalManager({
      cfg: { MILEPOST_SERVICE_SECRET: 'test-only' }, hub: { current: () => conn },
      log: { info() {}, warn() {}, debug() {} },
    });
    try {
      const token = grant(Math.floor(Date.now() / 1000) + 120);
      const result = manager.open(42, token, 80, 24);
      assert.equal(frames.length, 1);
      const open = frames[0];
      assert.equal(open.t, 'term_open');
      assert.equal(open.d.grant, token);
      const ack = { mode: 'system', session: 0, user: '', proof: 'a'.repeat(64) };
      const frame = { t: 'term_open_ack', ref: open.id, d: { sid: open.d.sid, accepted: true, ...(signed ? ack : {}) } };
      manager.onAgentMessage({}, frame);
      manager.onAgentMessage(conn, { ...frame, ref: 'wrong-request' });
      manager.onAgentMessage(conn, frame);
      if (signed) assert.deepEqual(await result, { status: 'opened', sid: open.d.sid, ack });
      else {
        assert.deepEqual(await result, { status: 'refused', reason: 'ack_invalid' });
        assert.equal(frames[1].t, 'term_close');
        assert.equal(frames[1].d.reason, 'ack_invalid');
      }
    } finally { manager.closeAll('user_close'); }
  }
});

test('a v3 open never forwards a grant to a legacy or differently owned socket', async () => {
  const token = grant(Math.floor(Date.now() / 1000) + 120);
  for (const [helloVersion, tenantId] of [[1, 3], [2, 4], [2, null]]) {
    const conn = { state: 'online', helloVersion, tenantId, send() { assert.fail('wrong socket received a grant'); } };
    const manager = new TerminalManager({ cfg: { MILEPOST_SERVICE_SECRET: 'test-only' },
      hub: { current: () => conn }, log: { warn() {} } });
    assert.deepEqual(await manager.open(42, token, 80, 24), { status: 'refused', reason: 'grant_invalid' });
  }
});

test('free text in v3 refusal and close frames never reaches a log or service response', async () => {
  for (const type of ['term_open_ack', 'term_close']) {
    const logs = [], frames = [];
    const record = (...args) => logs.push(args);
    const conn = { state: 'online', helloVersion: 2, tenantId: 3, send(frame) { frames.push(frame); return true; } };
    const manager = new TerminalManager({ cfg: { MILEPOST_SERVICE_SECRET: 'test-only' },
      hub: { current: () => conn }, log: { warn: record, info: record, debug: record } });
    const result = manager.open(42, grant(Math.floor(Date.now() / 1000) + 120), 80, 24);
    const open = frames[0];
    manager.onAgentMessage(conn, { t: type, ref: open.id, d: { sid: open.d.sid, accepted: false, reason: 'arbitrary terminal text' } });
    assert.deepEqual(await result, { status: 'refused', reason: 'error' });
    assert.doesNotMatch(JSON.stringify(logs), /arbitrary terminal text/);
  }
});

test('a lost v3 acknowledgment cancels a shell that may already have started', async () => {
  const frames = [];
  const conn = { state: 'online', helloVersion: 2, tenantId: 3, send(frame) { frames.push(frame); return true; } };
  const manager = new TerminalManager({ cfg: { MILEPOST_SERVICE_SECRET: 'test-only', TERM_OPEN_TIMEOUT_SECS: 0.005 },
    hub: { current: () => conn }, log: { warn() {}, info() {} } });
  const result = manager.open(42, grant(Math.floor(Date.now() / 1000) + 120), 80, 24);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.deepEqual(await result, { status: 'refused', reason: 'conpty_failed' });
  assert.equal(frames[1]?.t, 'term_close');
  assert.equal(frames[1].d.sid, frames[0].d.sid);
  assert.equal(manager.countForAgent(42), 0);
});
