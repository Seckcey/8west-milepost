'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');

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

test('update controls add only nullable settings and start no work', () => {
  const sql = read('portal/db/migrations/2026-12-14_tenant_update_stop.sql');
  assert.deepEqual([...sql.matchAll(/ADD COLUMN\s+(\w+)\s+([A-Z ]+?) NULL,/g)].map(m => m.slice(1)), [
    ['updates_stopped_at', 'DATETIME'], ['updates_stopped_by', 'INT UNSIGNED'], ['patch_blocked_kbs', 'TEXT'],
  ]);
  assert.equal((sql.match(/ALGORITHM=INSTANT/g) || []).length, 3);
  assert.doesNotMatch(sql, /ADD COLUMN IF NOT EXISTS|CREATE TABLE|FOREIGN KEY|\b(?:INSERT|UPDATE|DELETE|REPLACE)\b/i);
});
