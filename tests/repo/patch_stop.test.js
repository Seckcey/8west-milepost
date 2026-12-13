'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');

test('restart claims keep the independent scan path when the uptime lookup fails', () => {
  const gate = read('portal/lib/patch_restart_gate.php');
  const evidence = gate.slice(gate.indexOf('function patch_restart_claim_evidence('), gate.indexOf('function patch_restart_hold_unclaimable('));
  assert.match(evidence, /return patch_restart_evidence\(/);
  assert.doesNotMatch(gate.slice(gate.indexOf('function patch_restart_claim_allowed(')), /patch_settings_for_agent\(/);
  const claim = gate.slice(gate.indexOf('function patch_restart_claim_allowed('));
  assert.ok(claim.indexOf('$now = $clock') > claim.indexOf('patch_restart_needs_person_now('),
    'the delivery clock is still sampled after the locked stop and workstation checks');
});

test('Westy uses the KBs belonging to the exact update and revision', t => {
  const { spawnSync } = require('node:child_process');
  const result = spawnSync('php', ['-n', '-r', `
    require 'portal/lib/westy_adaptive.php';
    $id = ['id'=>'12345678-1234-1234-1234-123456789abc','revision'=>1,'type'=>'Driver'];
    foreach (['', '111111,KB123456', '111111,?', 'Kb111111', null] as $kb) {
        echo count(westy_adaptive_unblocked([$id], [$id + ['kb'=>$kb]], ['KB123456']));
    }
    echo count(westy_adaptive_unblocked([$id], [['revision'=>2,'kb'=>'111111'] + $id], ['KB123456']));
    echo count(westy_adaptive_unblocked([$id], [], []));
  `], { cwd: REPO_ROOT, encoding: 'utf8' });
  if (result.error?.code === 'ENOENT' && !process.env.GITHUB_ACTIONS) return t.skip('PHP CLI is unavailable locally');
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.equal(result.stdout, '0001001');
});

test('Westy checks the stop at planning, reservation and pickup including overdue repairs', () => {
  const autonomy = read('portal/lib/westy_autonomy.php');
  assert.match(read('portal/lib/westy_adaptive.php'), /function westy_adaptive_plan\([\s\S]*?patch_tenant_stop\(/);
  assert.match(autonomy.slice(autonomy.indexOf('function westy_autonomy_probe_enabled(')), /westy_adaptive_install_allowed\(/);
  const patch = read('portal/lib/patch.php');
  const start = patch.indexOf('function patch_allows_overdue_restart(');
  assert.match(patch.slice(start, patch.indexOf('\n}', start)), /patch_stop_overdue_restart_allowed\(/);
});

test('isolated patch fixtures stage the stop library before loading the restart gate', () => {
  for (const name of ['client_update_time_zone_page', 'patch_planner', 'westy_s11', 'westy_case_setup']) {
    const fixture = read('portal/tests/' + name + '_test.php');
    const staged = fixture.match(/foreach\s*\(\s*\[[^\]]*'patch'[^\]]*\]\s*as\s*\$\w+\)\s*\{?\s*(?:if\s*\(\s*!\s*)?copy\(/);
    assert.ok(staged && staged[0].includes("'patch_stop'"), name);
    if (name === 'patch_planner') assert.ok(staged[0].indexOf("'patch_stop'") < staged[0].indexOf("'patch_restart_gate'"));
  }
});

test('the KB box accepts the same number lengths as the update agent', t => {
  const { spawnSync } = require('node:child_process');
  const result = spawnSync('php', ['-n', '-r', `
    require 'portal/lib/patch_stop.php';
    foreach (['kb0123', ' Kb123456 ', '1234567', "KB12345678\\n", 'kB0123456789'] as $input) echo patch_stop_kb($input), "\\n";
    foreach (['123', 'KB12345678901', 'KB1234a', '12 34', 'KB1234,KB5678'] as $input) {
        try { patch_stop_kb($input); exit(1); }
        catch (DomainException $error) { if ($error->getCode() !== 400) exit(2); }
    }
  `], { cwd: REPO_ROOT, encoding: 'utf8' });
  if (result.error?.code === 'ENOENT' && !process.env.GITHUB_ACTIONS) return t.skip('PHP CLI is unavailable locally');
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.deepEqual(result.stdout.trim().split(/\r?\n/), ['KB0123', 'KB123456', 'KB1234567', 'KB12345678', 'KB0123456789']);
});

test('all four update controls write only under the active tenant lock', () => {
  const source = read('portal/lib/patch_stop.php').replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
  for (const name of ['patch_tenant_stop_set', 'patch_tenant_stop_clear', 'patch_kb_block', 'patch_kb_unblock']) {
    const start = source.indexOf('function ' + name + '(');
    assert.ok(start >= 0, name);
    const body = source.slice(start, source.indexOf('\n}', start));
    assert.match(body, /return mp_active_tenant_write\(\$pdo, tenant_require\(\), static function/, name);
  }
  assert.doesNotMatch(source, /mp_job_insert\(|SET is_enabled\s*=/i);
});

test('saving a hold commits before a separate cancellation attempt', () => {
  const source = read('portal/lib/patch_stop.php');
  for (const name of ['patch_tenant_stop_set', 'patch_kb_block']) {
    const start = source.indexOf('function ' + name + '(');
    const body = source.slice(start, source.indexOf('\n}', start));
    assert.equal((body.match(/mp_active_tenant_write\(/g) || []).length, 2, name);
    assert.match(body, /catch \(Throwable/);
  }
  assert.match(source, /cancellation_failed/);
});

test('manual install distinguishes a duplicate and logs unexpected failures without the exception text', () => {
  const source = read('portal/public/agent.php');
  const start = source.indexOf("$action === 'patch_install'");
  const action = source.slice(start, source.indexOf("$action === 'patch_rollback'", start));
  assert.match(action, /catch \(WestyAdaptiveUpdateBusy[^}]*already queued or running/);
  assert.match(action, /catch \(Throwable \$e\)[^}]*error_log\([^;]*get_class\(\$e\)/);
  assert.doesNotMatch(action, /getMessage\(/);
});

test('held installs are closed on both claims, with old targets and finished restarts excluded from live work', () => {
  const source = read('portal/lib/patch_stop.php');
  assert.match(source, /function patch_stop_release_installs\(/);
  assert.match(source, /function patch_stop_live_work\(/);
  assert.match(source, /j\.finished_at IS NULL/);
  assert.match(source, /j\.created_by IS NULL/);
  assert.match(read('portal/lib/job_rt_claim.php'), /!patch_install_claim_allowed\([^\n]*\{\s*if \(!\$pdo->commit\(\)/);
});

test('live work and client stop reports include delivered Westy installs and overdue repairs', () => {
  const source = read('portal/lib/patch_stop.php');
  assert.equal(source.match(/patch_stop_running_repairs\(/g)?.length, 3);
  assert.match(source, /r\.delivered_at IS NOT NULL/);
  assert.match(source, /mp_catalog_window_restart\(/);
  assert.match(source, /install_updates/);
});

test('client stop and pause audit actual cancellations and report the affected computers', () => {
  const code = read('portal/lib/client_autonomy.php');
  for (const name of ['client_updates_stop', 'client_updates_pause']) {
    const start = code.indexOf('function ' + name + '(');
    const body = code.slice(start, code.indexOf('\n}', start));
    assert.match(body, /patch_stop_cancel_queued\(/);
    assert.match(body, /patch_stop_client_audit\(/);
    assert.match(body, /'cancellations'/);
  }
  assert.match(read('portal/public/client_autonomy.php'), /patch_stop_client_message\(/);
});

test('a stage cannot use time spent stopped as its soak and a cancelled sibling gets its attempt back', () => {
  const cron = read('portal/cron/patch_rollout.php');
  const tick = cron.slice(cron.indexOf('function patch_rollout_tick('), cron.indexOf('function patch_target_step('));
  assert.match(tick, /if \(\$stageStopped\)[\s\S]*\$setRing\(\$ring, null\)[\s\S]*return;[\s\S]*\$setRing\(\$ring, \$now\)[\s\S]*patch_ring_may_advance\(/);
  assert.match(cron, /rollout_install_retry\(\$pdo, \$t, \$retry, \$cancelledWindows\)/);
  assert.match(cron.slice(cron.indexOf('function rollout_install_retry(')), /attempts=t\.attempts-IF/);
});

test('staff see the scope, exceptions and replacement KB limitation without a migration alert', () => {
  const source = read('portal/public/patches.php');
  const help = source.slice(source.indexOf('id="upd-stop-help"'), source.indexOf('id="upd-block-form"'));
  for (const term of ['Westy', 'update plans', 'administrator resumes', 'Restart button', 'manual install',
    'scripts', 'other software', 'Windows can still', 'replacement']) assert.ok(help.includes(term), term);
  assert.doesNotMatch(source, /\$stopError\s*=\s*PATCH_STOP_NOT_READY/);
  assert.match(source, /reply\.cancellation_failed[\s\S]*Retry cancellation/);
});

test('starting a plan and enabling a schedule report a stop without refusing the action', () => {
  const action = read('portal/public/patches_action.php');
  for (const [from,to] of [['rollout_status','schedule_create'],['schedule_toggle','schedule_delete']]) {
    const block = action.slice(action.indexOf("$action === '" + from + "'"),action.indexOf("$action === '" + to + "'"));
    assert.match(block, /patch_stop_start_notice\(/);
  }
  assert.match(read('portal/public/patches.php'), /report\(false, [a-z]+\.warning\)/);
});

test('reloading the Updates panel shows actors and unfinished computers, then clears finished work', () => {
  const source = read('portal/public/patches.php');
  assert.match(read('portal/public/patches_data.php'), /patch_stop_display_state\(/);
  const nodes = {};
  const el = (tag, cls, text='') => ({
    textContent: text, children: [], classList: { toggle() {} },
    appendChild(n) { this.children.push(n); return n; }, addEventListener() {},
    replaceChildren() { this.children = []; }
  });
  const $ = id => nodes[id] ??= el('div');
  const state = { stopped_at:'2026-01-01 01:00:00', stopped_name:'Operator A',
    blocks:{KB123456:{kb:'KB123456',by_name:'Operator B',at:'2026-01-02 02:00:00',note:''}},
    live:{installs_running:[7],restarts_handed_off:[9]} };
  const init = new Function('$','el','btn','ADMIN', source.slice(source.indexOf('function updateControls('),
    source.indexOf('\n  const refreshControls')) + '\nreturn updateControls;')($, el, el, true);
  const refresh = init({ ...el('section'), getAttribute: () => JSON.stringify(state) });
  const words = n => [n.textContent, ...n.children.map(words)].join(' ');
  assert.match(words($('upd-stop-title')), /Operator A.*2026-01-01/);
  assert.match(words($('upd-block-list')), /KB123456.*Operator B.*2026-01-02/);
  assert.match(words($('upd-live-work')), /#7.*#9/);
  refresh({...state,live:{installs_running:[],restarts_handed_off:[]}});
  assert.doesNotMatch(words($('upd-live-work')), /#7|#9/);
});

test('update controls add only nullable settings and start no work', () => {
  const sql = read('portal/db/migrations/2026-12-14_tenant_update_stop.sql');
  assert.deepEqual([...sql.matchAll(/ADD COLUMN\s+(\w+)\s+([A-Z ]+?) NULL,/g)].map(m => m.slice(1)), [
    ['updates_stopped_at', 'DATETIME'], ['updates_stopped_by', 'INT UNSIGNED'], ['patch_blocked_kbs', 'TEXT'],
  ]);
  assert.equal((sql.match(/ALGORITHM=INSTANT/g) || []).length, 3);
  assert.doesNotMatch(sql, /ADD COLUMN IF NOT EXISTS|CREATE TABLE|FOREIGN KEY|\b(?:INSERT|UPDATE|DELETE|REPLACE)\b/i);
});
