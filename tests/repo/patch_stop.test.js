'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');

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
