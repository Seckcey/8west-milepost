'use strict';
/**
 * Phase 3.2 slice — health-gated ring promotion guard.
 *
 * Runs the hermetic gate suite (pure decisions + synthetic SQLite audit/tick fixtures) in CI,
 * and statically pins the safety posture: DEFAULT OFF (gated on a fail-closed parsed config), the
 * gate can only HOLD a promotion at the single ring-advance point (never halt, never change rollout state,
 * never touch targets/jobs), the max_failure_pct auto-halt is untouched, and the sample config
 * ships the example commented out.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const vm = require('node:vm');
const { REPO_ROOT } = require('./_helpers');

const IN_CI = process.env.GITHUB_ACTIONS === 'true';
const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

const LIB = readN('portal/lib/patch_health_gate.php');
const CRON = readN('portal/cron/patch_rollout.php');
const SAMPLE = readN('portal/config/config.sample.php');

test('the hermetic health-gate suite passes', (t) => {
  let stdout;
  try {
    stdout = execFileSync('php', ['portal/tests/patch_health_gate_test.php'], { cwd: REPO_ROOT, encoding: 'utf8' });
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      if (IN_CI) assert.fail('php is unavailable in CI — the health-gate test must not skip');
      t.skip('php CLI not available locally');
      return;
    }
    assert.fail(`PHP health-gate test failed:\n${(e.stdout || '') + (e.stderr || '')}`);
  }
  assert.match(stdout, /PHASE 3\.2 HEALTH-GATE TESTS PASSED/, stdout);
});

test('weekly runs finish after one computer fails and halt at the failure threshold', (t) => {
  let stdout;
  try {
    stdout = execFileSync('php', ['portal/tests/patch_small_fleet_halt_test.php'], { cwd: REPO_ROOT, encoding: 'utf8' });
  } catch (e) {
    if (e.code === 'ENOENT' && !IN_CI) return t.skip('php CLI not available locally');
    assert.fail(`Small-fleet rollout test failed: ${e.message}\n${e.stdout || ''}${e.stderr || ''}`);
  }
  assert.match(stdout, /SMALL FLEET HALT TESTS PASSED/, stdout);
});

test('rollout failure details are bounded to the rollout and tenant', () => {
  const data = readN('portal/public/patches_data.php');
  const read = data.match(/tenant_query\(\$pdo,\s*"([^"]*?\bt\.last_error\b[^"]*)",\s*\[([^\]]+)\]\)/);
  assert.ok(read, 'read the recorded errors with a prepared tenant query');
  assert.match(read[1], /JOIN patch_rollouts r ON r\.id\s*=\s*t\.rollout_id/);
  assert.match(read[1], /r\.tenant_id\s*=\s*\? AND r\.id\s*=\s*\? AND t\.state\s*=\s*'failed'/);
  assert.match(read[1], /\bLIMIT 25\s*$/);
  assert.match(read[2], /^tenant_require\(\),\s*\$roId$/);
  assert.match(data, /'name'\s*=>\s*\$amap\[/);
  assert.match(data, /'failures'\s*=>\s*\$failures/);
});

test('the plan editor describes the minimum failure count and the strict setting', () => {
  const ui = readN('portal/public/patches.php');
  assert.ok(ui.includes('Stop the plan when two or more computers fail and they are at least this share of a stage or of the whole plan (%). Unless set to 0, one failed computer never stops the plan. 0 = stop on any failure.'));
});

test('lib/patch_health_gate.php is pure and decision-only', () => {
  const code = LIB.replace(/\/\*[\s\S]*?\*\//g, '');
  assert.ok(!/\bdb\(\)|\bcfg\(\)|require(_once)? /.test(code), 'the gate lib must stay pure');
  assert.ok(LIB.includes('function mp_ring_gate_config(array $patchCfg): ?array'), 'config parser present');
  assert.ok(LIB.includes('function mp_ring_gate_verdict(array $gcfg, array $severities): array'), 'verdict present');
  for (const forbidden of [/INSERT\s/i, /UPDATE\s/i, /DELETE\s/i, /mp_job_insert\(/]) {
    assert.doesNotMatch(LIB, forbidden, `the gate lib must not ${forbidden} — decisions only`);
  }
});

test('the cron gate is default-off, hold-only, and placed at the single advance point', () => {
  assert.match(CRON, /\$gcfg = mp_ring_gate_config\(cfg\('patch', \[\]\)\)/, 'the cron must parse config through the pure lib');
  assert.match(CRON, /if \(\$gcfg !== null && \$total > 0\) \{/, 'the gate must be config-gated (absent = byte-identical)');
  assert.match(CRON, /promotion HELD by health gate/, 'a held promotion must be logged honestly');
  // Hold-only: the gate records display evidence but cannot change rollout/target/job state.
  const gateBlock = CRON.slice(CRON.indexOf('mp_ring_gate_config'), CRON.indexOf('promotion HELD'));
  for (const forbidden of [/UPDATE\s/i, /INSERT\s/i, /DELETE\s/i, /status='halted'/]) {
    assert.doesNotMatch(gateBlock, forbidden, 'the gate may only HOLD — it must not write or halt');
  }
  // The existing auto-halt is untouched.
  assert.match(CRON, /SET status='halted' WHERE id=\?/, 'the max_failure_pct auto-halt must survive');
  assert.match(CRON, /al\.status IN \('open','acked'\)/, 'the gate must consider ACTIVE alerts (open + acked)');
});

test('observation is tenant-bound audit evidence and the UI cannot override promotion', () => {
  const patch = readN('portal/lib/patch.php');
  const data = readN('portal/public/patches_data.php');
  const ui = readN('portal/public/patches.php');
  assert.match(patch, /audit_log WHERE tenant_id=\? AND action='patch_rollout_health_gate' AND detail LIKE \? ORDER BY id DESC LIMIT 20/);
  assert.match(patch, /mp_audit_write\(\$pdo, tenant_require\(\), null, null, 'patch_rollout_health_gate', \$detail, '', true\)/);
  assert.match(CRON, /if \(\$verdict\['blocked'\]\) \{\s*patch_rollout_health_observe[\s\S]*?promotion HELD[\s\S]*?return;/);
  const release = CRON.indexOf("['blocked' => false, 'reason' => '']");
  assert.ok(release > CRON.indexOf('promotion HELD') && release < CRON.indexOf('$next = (string)$rings'), 'release evidence only at existing promotion');
  assert.match(data, /'health_gate'\s*=> patch_rollout_health_view/);
  assert.match(ui, /Held for health/);
  assert.match(ui, /first observed/);
  assert.match(ui, /Health-gate history unavailable; current hold state is unknown/);
  assert.match(ui, /if \(ro.status === 'running' && !gate.held && ro.restart_waiting > 0\)/, 'the restart wait must not obscure a health hold');
  assert.doesNotMatch(ui, /innerHTML/, 'audit reasons must render as text');
  assert.doesNotMatch(ui, /action: ['"](?:unhold|override|health_gate)/, 'no new health override action');
});

test('the sample config ships the gate OFF (commented example only)', () => {
  assert.match(SAMPLE, /'rollout_health_gate' =>/, 'the sample must document the gate');
  const line = SAMPLE.split('\n').find((l) => l.includes("'rollout_health_gate' =>"));
  assert.ok(line && /^\s*\/\//.test(line), 'the gate example must be COMMENTED OUT — absent = OFF is the shipped default');
});

test('actual rollout renderer shows held evidence, unknown state and retained history safely', () => {
  const ui = readN('portal/public/patches.php');
  const render = ui.slice(ui.indexOf('function renderRollouts()'), ui.indexOf('function renderSchedules()'));
  const elSource = ui.slice(ui.indexOf('const el = '), ui.indexOf('const btn = '));
  const stageSource = ui.slice(ui.indexOf('const STAGE = '), ui.indexOf('const DOW = '));
  const createElement = tag => ({tag, textContent: '', children: [], appendChild(child) { this.children.push(child); return child; }});
  const root = createElement('div');
  const ro = { name: 'Synthetic plan', status: 'running', scope_label: 'Synthetic tenant', current_ring: 'canary', ring_order: ['canary', 'early'], progress: {installed: 1}, total: 1, restart_waiting: 1 };
  const context = { document: { createElement }, $: () => root, ADMIN: false, RO_STATUS_TAG: {}, data: {rollouts: []} };
  vm.createContext(context); vm.runInContext(elSource + stageSource + render, context);
  const flatten = node => [node.textContent, ...node.children.flatMap(flatten)].join(' ');
  const draw = gate => { root.children = []; context.data.rollouts = [{...ro, health_gate: gate}]; context.renderRollouts(); return flatten(root); };
  const reason = '<img src=x onerror=alert(1)> 2 active critical alert(s)';
  const history = [{state: 'held', ring: 'canary', observed_at: '2026-10-10 12:00:00', started_at: '2026-10-10 12:00:00', reason}];
  let text = draw({held: true, state: 'held', reason, age_seconds: 300, started_at: '2026-10-10 12:00:00', action: 'Review active alerts.', history});
  assert.match(text, /Held for health/); assert.match(text, /Observed for 5 min/);
  assert.ok(text.includes(reason), 'reason is literal text, never interpreted HTML');
  assert.match(text, /Health-gate history/); assert.match(text, /Review alerts/);
  assert.doesNotMatch(text, /waiting for a restart/);
  text = draw({held: false, state: 'inactive', history});
  assert.doesNotMatch(text, /Held for health|Observed for/); assert.match(text, /Health-gate history/);
  assert.match(text, /1 computer is waiting for a restart/);
  text = draw({held: false, state: 'unavailable', history: []});
  assert.match(text, /current hold state is unknown/);
  text = draw({held: false, state: 'not_recorded', history: []});
  assert.match(text, /any earlier hold start is unknown/);

  const failure = {name: '<b>Office PC</b>', ring: 'early', last_error: 'Install returned <retry> & stopped'};
  ro.failures = [failure]; ro.progress.failed = 1; ro.total = 2;
  text = draw({});
  assert.ok(text.includes(`${failure.name}: ${failure.last_error}`), 'computer name and agent error render together as literal textContent');
  const progress = text.indexOf('1 failed');
  assert.ok(progress >= 0 && progress < text.indexOf(failure.name), 'failure details follow the progress line');
  assert.ok(text.includes(`Early group · ${failure.name}: ${failure.last_error}`), 'the failure shows its own stage next to the computer');
  assert.doesNotMatch(text, /and \d+ more/, 'all failures are listed');

  ro.failures = Array.from({length: 25}, (_, i) => ({...failure, name: `Office PC ${i + 1}`}));
  ro.progress.failed = 28; ro.total = 29;
  text = draw({});
  const lastListed = text.indexOf('Office PC 25:');
  assert.ok(lastListed >= 0 && text.indexOf('and 3 more') > lastListed, 'the remaining count follows the 25 listed computers');
  ro.failures = [];
  assert.match(draw({}), /and 28 more/, 'the count also covers a rollout with no available device details');
});
