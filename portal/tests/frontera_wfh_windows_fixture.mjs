import { spawn } from 'node:child_process';
import { lstat, realpath } from 'node:fs/promises';
import { win32 } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const maxRecord = 2048;
const exchangeTimeout = 5000;
const timeout = Symbol('Windows proof timeout');

export class WindowsProofError extends Error {}

function requireFixture(condition, message) {
  if (!condition) throw new WindowsProofError(message);
}

export async function configuredWindowsProof(value) {
  if (value === undefined) return null;
  const drivePath = path => /^[a-z]:[\\/]/i.test(path) && win32.isAbsolute(path);
  const fixtureName = path => win32.basename(path).toLowerCase() === 'eightwestagent.tests.exe';
  requireFixture(process.platform === 'win32' && drivePath(value) && fixtureName(value),
    'MP_FRONTERA_WFH_PROOF_HARNESS requires an absolute Windows EightWestAgent.Tests.exe path.');
  const file = await lstat(value).catch(() => null);
  const path = file?.isFile() ? await realpath(value).catch(() => null) : null;
  requireFixture(path && drivePath(path) && fixtureName(path), 'The explicit Windows proof harness is unavailable.');
  return path;
}

function timeLeft(deadline) {
  const remaining = Math.ceil(deadline - performance.now());
  requireFixture(remaining > 0, 'The Windows proof exchange exceeded its time budget.');
  return remaining;
}

async function within(deadline, task, message) {
  const remaining = timeLeft(deadline);
  const value = await Promise.race([task(), delay(remaining, timeout, { ref: false })]).catch(() => timeout);
  requireFixture(value !== timeout, message);
  return value;
}

function exact(row, fields) {
  return row && typeof row === 'object' && !Array.isArray(row) && Object.keys(row).length === fields.length
    && fields.every(field => Object.hasOwn(row, field));
}

function stateOnly(row, state) {
  return exact(row, ['state']) && row.state === state;
}

function nonzeroHex(value, length) {
  return typeof value === 'string' && value.length === length && /^[a-f0-9]+$/.test(value) && /[1-9a-f]/.test(value);
}

function mediaValue(value, bytes) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return false;
  const decoded = Buffer.from(value, 'base64url');
  return decoded.length === bytes && decoded.toString('base64url') === value && decoded.some(byte => byte !== 0);
}

export function startWindowsProof(path, agentCall, readiness = false) {
  const env = {};
  for (const name of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP']) {
    if (process.env[name]) env[name] = process.env[name];
  }
  const child = spawn(path, [readiness ? '--fixture-assigned-readiness-stdio' : '--fixture-assigned-stdio'], {
    cwd: win32.dirname(path), env, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
  });
  const closed = new Promise(done => {
    child.once('error', () => done(-1));
    child.once('close', done);
  });
  child.stdin.on('error', () => {});
  const output = child.stdout[Symbol.asyncIterator]();
  let signer, active;

  // Each fixture record follows a command or reply. An extra line or a partial
  // record beyond the cap is a protocol failure, even before JSON parsing.
  async function receive(deadline) {
    let line = '';
    for (;;) {
      const part = await within(deadline, () => output.next(), 'The Windows proof output timed out.');
      requireFixture(!part.done, 'The Windows proof fixture closed before replying.');
      const chunk = part.value.toString('latin1');
      const end = chunk.indexOf('\n');
      requireFixture(end === -1 || end === chunk.length - 1, 'The Windows proof fixture emitted extra records.');
      line += end === -1 ? chunk : chunk.slice(0, end);
      requireFixture(line.length <= maxRecord && /^[ -~]*$/.test(line), 'The Windows proof fixture emitted an invalid record.');
      if (end !== -1) return line;
    }
  }

  async function send(line, deadline) {
    requireFixture(line.length <= maxRecord && /^[ -~]+$/.test(line), 'The Windows proof reply exceeded its record bound.');
    await within(deadline, () => new Promise((done, fail) => {
      child.stdin.write(line + '\n', error => error ? fail(error) : done());
    }), 'The Windows proof input closed or timed out.');
  }

  async function marker(value, deadline) {
    requireFixture(await receive(deadline) === value, 'The Windows validator omitted the expected result marker.');
  }

  async function exchange(op, binding, deadline, registrationOnly = false) {
    const line = await receive(deadline);
    let row;
    try { row = JSON.parse(line); }
    catch { throw new WindowsProofError('The Windows proof request is malformed.'); }
    const signs = op === 'wfh_prove_media' || op === 'wfh_renew_media';
    const fields = ['op', 'public_key', ...Object.keys(binding)];
    if (signs) fields.push('signature');
    requireFixture(exact(row, fields) && row.op === op && typeof row.public_key === 'string' && /^04[a-f0-9]{128}$/.test(row.public_key)
      && (!signer || row.public_key === signer)
      && Object.entries(binding).every(([field, value]) => row[field] === value)
      && (!signs || nonzeroHex(row.signature, 128)), 'The Windows proof request did not match the current enrollment and operation.');
    signer = row.public_key;
    const result = await agentCall(row, timeLeft(deadline));
    requireFixture(!registrationOnly || stateOnly(result, 'registered'),
      'The registration-only poll did not return an idle enrolled device.');
    await send(JSON.stringify(result), deadline);
    return result;
  }

  return {
    async registerStaff() {
      const deadline = performance.now() + exchangeTimeout;
      await send('REGISTER_STAFF', deadline);
      await exchange('poll', {}, deadline, true);
      await marker('STAFF_REGISTERED', deadline);
    },
    async register() {
      const deadline = performance.now() + exchangeTimeout;
      await send('REGISTER', deadline);
      if (readiness) await exchange('poll', {}, deadline, true);
      await exchange('wfh_poll', {}, deadline, true);
      await marker('REGISTERED', deadline);
    },
    async launch() {
      const deadline = performance.now() + exchangeTimeout;
      await send(readiness ? 'CLAIM' : 'PROVE', deadline);
      if (readiness) await exchange('poll', {}, deadline, true);
      const challenge = await exchange('wfh_poll', {}, deadline);
      requireFixture(exact(challenge, ['state', 'authority', 'challenge']) && challenge.state === 'challenge'
        && nonzeroHex(challenge.authority, 64) && nonzeroHex(challenge.challenge, 358),
      'The enrolled Windows key did not receive a valid launch challenge.');
      const { authority } = challenge;
      if (readiness) {
        const rechecked = await exchange('wfh_poll', {}, deadline);
        requireFixture(exact(rechecked, ['state', 'authority', 'challenge']) && rechecked.state === 'challenge'
          && rechecked.authority === authority && rechecked.challenge === challenge.challenge,
        'The assigned readiness claim did not repoll the same live broker challenge before proof.');
      }
      const ticket = await exchange('wfh_prove_media', { authority }, deadline);
      requireFixture(exact(ticket, ['state', 'session', 'host_key']) && ticket.state === 'authorized'
        && mediaValue(ticket.session, 16) && mediaValue(ticket.host_key, 32), 'The broker did not issue an exact host ticket.');
      await marker('VALIDATED', deadline);
      active = { authority, session: ticket.session };
      return ticket;
    },
    async renew() {
      const deadline = performance.now() + exchangeTimeout;
      await send('RENEW', deadline);
      const challenge = await exchange('wfh_challenge_media', active, deadline);
      requireFixture(exact(challenge, ['state', 'authority', 'challenge']) && challenge.state === 'renewal'
        && challenge.authority === active.authority && nonzeroHex(challenge.challenge, 358),
      'The open session did not receive its exact renewal challenge.');
      requireFixture(stateOnly(await exchange('wfh_renew_media', active, deadline), 'renewed'),
        'The broker did not accept the signed Windows renewal.');
      await marker('RENEWED', deadline);
    },
    async verifyEnded() {
      const deadline = performance.now() + exchangeTimeout;
      await send('CHECK_ENDED', deadline);
      requireFixture(stateOnly(await exchange('wfh_challenge_media', active, deadline), 'unavailable'),
        'The ended session could still request a renewal challenge.');
      await marker('DENIED', deadline);
      active = null;
    },
    async finish() {
      const deadline = performance.now() + exchangeTimeout;
      await send('FINISH', deadline);
      child.stdin.end();
      requireFixture(await within(deadline, () => closed, 'The Windows validator did not finish.') === 0,
        'The Windows validator did not complete both scenarios.');
      requireFixture((await within(deadline, () => output.next(), 'The Windows proof output did not close.')).done,
        'The Windows validator emitted an extra record.');
    },
    async close() {
      child.stdin.destroy();
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await within(performance.now() + 4000, () => closed, 'The Windows proof process did not exit.');
      child.stdout.destroy();
    },
  };
}
