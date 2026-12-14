'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { spawnSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');

test('hermetic patch hold transitions and wording', t => {
  const run = spawnSync('php', ['portal/tests/patch_hold_test.php'], {cwd: REPO_ROOT, encoding: 'utf8'});
  if (run.error?.code === 'ENOENT' && process.env.GITHUB_ACTIONS !== 'true') return t.skip('No local PHP CLI');
  assert.equal(run.status, 0, String(run.error || '') + run.stdout + run.stderr);
  assert.match(run.stdout, /Patch hold tests passed/);
});

test('hold details use the authenticated rollout and prepared tenant reads', () => {
  const endpoint = read('portal/public/patch_rollout_holds.php');
  assert.match(endpoint, /enforce_https\(\);/);
  assert.match(endpoint, /if\s*\(!current_user\(\)\)\s*json_err\('Unauthorized', 401\)/);
  assert.ok(endpoint.indexOf('patch_rollout_get(') < endpoint.indexOf('patch_rollout_hold_latest('));
  assert.match(endpoint, /tenant_require\(\)/);
  assert.match(endpoint, /a\.tenant_id\s*=\s*r\.tenant_id/);
  assert.match(endpoint, /\$agent = \$byId\[\$agentId\] \?\? \[\];/);
  assert.match(endpoint, /'name'=>\(\$agent\['display_name'\] \?\? ''\) \?: \(\(\$agent\['hostname'\] \?\? ''\) \?: "Computer #\$agentId"\)/);
  assert.doesNotMatch(endpoint, /["']SELECT[^"']*\$|->query\s*\(/i);
  for (const file of ['portal/lib/patch_restart_gate.php', 'portal/lib/repair_execution.php']) {
    assert.doesNotMatch(read(file), /PATCH_HOLD_ACTION|patch_rollout_target_hold/);
  }
  assert.match(read('portal/lib/audit_trail.php'), /'patch_rollout_target_hold'\s*=>\s*'Recorded why a computer is waiting for updates'/);
});

test('target hold evidence cannot change a rollout decision', () => {
  const gate = read('portal/lib/patch_restart_gate.php');
  assert.doesNotMatch(gate, /\b(?:mp_audit_write|patch_hold_\w+|patch_rollout_hold_observe|patch_rollout_restart_expiries)\s*\(/);
  const cron = read('portal/cron/patch_rollout.php');
  const stepStart = cron.indexOf('function patch_target_step(');
  const tick = cron.slice(cron.indexOf('function patch_rollout_tick('), stepStart);
  const step = cron.slice(stepStart, cron.indexOf('\nfunction ', stepStart + 1));
  assert.doesNotMatch(step, /\b(?:mp_audit_write|patch_rollout_hold_observe)\s*\(/);
  assert.doesNotMatch(cron, /\b(?:patch_hold_restart_outcome|patch_rollout_restart_expiries)\s*\(/);
  assert.doesNotMatch(cron, /patch_hold_event_decode|patch_hold_text/);
  const clientReturn = /if \(\(\$hold = \$clientBlocked\(\(int\)\$t\['client_id'\]\)\) !== null\) return;/g;
  assert.equal((step.match(clientReturn) || []).length, 1);
  const remaining = step.replace('?array &$hold = null', '').replace(clientReturn, '');
  for (const line of remaining.split('\n').filter(line => /\$hold\b/.test(line))) {
    const assignment = line.trim().match(/^\$hold = (null|patch_hold_make\([^;]*\)|\[[^;]*\]);$/);
    assert.ok(assignment, 'hold must only receive the observation: ' + line);
    assert.doesNotMatch(assignment[1], /\$hold\b/);
  }

  const stepCall = tick.indexOf('patch_target_step(');
  const observe = tick.indexOf('patch_rollout_hold_observe(');
  const tally = tick.indexOf('GROUP BY t.ring,t.state');
  const verdict = tick.indexOf('patch_rollout_halt_verdict(');
  assert.ok(stepCall >= 0 && stepCall < observe && observe < tally && tally < verdict);
  assert.equal((tick.match(/\bpatch_rollout_hold_observe\s*\(/g) || []).length, 1);
  const decisions = tick
    .replace('patch_target_step($pdo, $ro, $t, $nowTs, $failedInstallAgents, $clientBlocked, $hold, $restartWait);', '')
    .replace("patch_rollout_hold_observe($pdo, $ro, $t, $latest[(int)$t['agent_id']] ?? null, $hold, $now);", '');
  assert.doesNotMatch(decisions, /\$hold\b/);
  assert.doesNotMatch(tick.slice(verdict), /\$(?:hold|latest)\b/);
});

test('restart waits use tenant-bound scan evidence, independent of old job payloads', () => {
  const lib = read('portal/lib/patch.php');
  const count = lib.split('function patch_rollout_restart_waiting(')[1].split('\n}')[0];
  assert.match(count, /tenant_query\(\$pdo,[\s\S]*?\[tenant_require\(\), \$rolloutId\]/);
  assert.match(count, /a\.tenant_id=r\.tenant_id[\s\S]*?r\.tenant_id=\? AND r\.id=\?/);
  assert.doesNotMatch(count, /payload|FROM jobs|JOIN jobs/);
  assert.match(count, /reboot_pending=1/);
  assert.match(count, /'pending','installed'/);
  assert.match(count, /patch_rollout_hold_latest\([\s\S]*?'held'[\s\S]*?'restart_person','restart_scan'/);
  assert.match(count, /\['target'\][\s\S]*?\['id'\]/);
  assert.doesNotMatch(read('portal/public/patch_rollout_holds.php'), /reboot_job_id|restart_grace/);
});

function element(tag) {
  return {
    tag, children: [], dataset: {}, text: '', open: false,
    get textContent() { return this.text; },
    set textContent(value) { this.text = String(value); this.children = []; },
    appendChild(child) { this.children.push(child); return child; },
    addEventListener(name, fn) { this['on' + name] = fn; },
  };
}
const nodes = node => [node, ...node.children.flatMap(nodes)];
const words = node => nodes(node).map(child => child.textContent).join(' ');
const settle = () => new Promise(resolve => setImmediate(resolve));

test('Waiting computers loads on demand, retries and renders the release, timestamps and actual result as text', async () => {
  const ui = read('portal/public/patches.php');
  const render = ui.slice(ui.indexOf('function renderRollouts()'), ui.indexOf('function renderSchedules()'));
  assert.doesNotMatch(render, /innerHTML/);
  const helpers = ui.slice(ui.indexOf('const el = '), ui.indexOf('// Asks in the shared')) +
    ui.slice(ui.indexOf('const STAGE = '), ui.indexOf('const onOff = '));
  const root = element('div'), requests = [];
  const until = '2026-12-07 19:00:00', since = '2026-12-07 18:00:00';
  const reply = {ok: true, plan_hold: null, computers: [
    {agent_id: 9, name: '<Lab PC>', stage: 'canary', state: 'pending', resumed: null,
      hold: {code: 'updates_paused', reason: 'Updates are paused for this client.', since, until,
        release: 'Expires at ' + until + ' UTC, or sooner if an administrator presses Resume updates.'}},
    {agent_id: 10, name: 'Field PC', stage: 'early', state: 'failed', hold: null,
      resumed: {at: since, reason: 'This computer is offline.', result: 'failed: <agent detail>'}},
    {agent_id: 11, name: 'Finished PC', stage: 'early', state: 'verified', hold: null,
      resumed: {at: since, reason: 'This computer is offline.', result: 'install started'}},
  ], more: 5};
  const ro = {id: 42, name: 'Weekly', status: 'running', current_ring: 'canary', ring_order: ['canary','early'],
    progress: {pending: 1}, total: 1};
  const ctx = { data: {rollouts: [ro]}, $: () => root, document: {createElement: element}, ADMIN: false, RO_STATUS_TAG: {},
    fetch: async url => { requests.push(url); return {ok: requests.length % 2 === 0, json: async () => reply}; } };
  vm.createContext(ctx);
  vm.runInContext(helpers + render, ctx);
  ctx.renderRollouts();
  const details = nodes(root).find(node => node.tag === 'details' && words(node).includes('Waiting computers'));
  assert.ok(details, 'unfinished plan offers the disclosure');
  assert.deepEqual(requests, []);
  details.open = true;
  details.ontoggle();
  await settle();
  assert.match(words(details), /try again/i);
  const retry = nodes(details).find(node => node.tag === 'button' && /try again/i.test(words(node)));
  assert.ok(retry, 'retry is actionable');
  retry.onclick();
  await settle();
  assert.deepEqual(requests, Array(2).fill('patch_rollout_holds.php?id=42'));
  const text = words(details);
  for (const label of ['Computer', 'Stage', 'Why it is waiting', 'What releases it', '<Lab PC>', 'Test computers',
    'Updates are paused for this client.', 'Resume updates', until + ' UTC', 'Hold ended', 'Resume result: failed: <agent detail>', '5 more']) {
    assert.ok(text.includes(label), label);
  }
  const local = new Date(until.replace(' ', 'T') + 'Z').toLocaleString(undefined, {month:'short', day:'numeric', hour:'numeric', minute:'2-digit'});
  assert.ok(text.includes(local), 'release shows the viewer’s local time alongside UTC');
  assert.ok(nodes(details).some(node => node.tag === 'a' && node.href === 'agent.php?id=9'));
  const releasedRow = name => nodes(details).find(node => node.tag === 'tr' && words(node).includes(name));
  assert.match(words(releasedRow('Field PC')), /Current state: Failed/);
  assert.match(words(releasedRow('Finished PC')), /Resume result: install started/);
  assert.match(words(releasedRow('Finished PC')), /Current state: Finished/);
  details.open = false; details.ontoggle();
  details.open = true; details.ontoggle();
  await settle();
  assert.equal(requests.length, 2, 'reopening a loaded disclosure reuses its data');
  ro.ring_order = ['canary']; ro.advance_after_min = 60; ro.progress = {verified: 1};
  ctx.renderRollouts();
  await settle();
  assert.match(words(root), /Waiting computers/, 'the last stage can still be soaking after every computer finishes');
  assert.equal(requests.length, 3, 'an open disclosure refreshes with the plan');
  assert.ok(releasedRow('Finished PC'), 'a failed refresh retains the last good rows');
  const refreshRetry = nodes(details).find(node => node.tag === 'button' && /try again/i.test(words(node)));
  assert.ok(refreshRetry, 'a failed refresh offers a retry alongside the rows');
  refreshRetry.onclick();
  await settle();
  assert.equal(requests.length, 4);
  assert.doesNotMatch(words(details), /try again/i);
  assert.equal(nodes(details).filter(node => node.tag === 'table').length, 1);
  ro.status = 'completed';
  ctx.renderRollouts();
  assert.doesNotMatch(words(root), /Waiting computers/, 'completed plans have no waiting disclosure');
});
