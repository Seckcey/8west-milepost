'use strict';
/**
 * Patch-rollout lifecycle serialization guard.
 *
 * Suspension/close fails nonterminal targets, halts active rollouts, expires their jobs, and moves
 * devices to the house tenant in one transaction. These pins keep both the cron tick and every
 * rollout action on the same active-tenant lock so a stale snapshot/request cannot undo that work.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

function readN(rel) {
  return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
}

function stripPhpComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/^\s*#[^\n]*/gm, '');
}

function actionBlock(source, name, nextName) {
  const start = source.indexOf(`if ($action === '${name}')`);
  const end = nextName === null ? source.length : source.indexOf(`if ($action === '${nextName}')`, start + 1);
  assert.ok(start >= 0 && end > start, `could not isolate ${name}`);
  return source.slice(start, end);
}

const CRON = stripPhpComments(readN('portal/cron/patch_rollout.php'));
const ACTIONS = stripPhpComments(readN('portal/public/patches_action.php'));
const DRIVER = CRON.slice(CRON.indexOf('$tenantRun = mp_run_active_tenants'), CRON.indexOf('function patch_rollout_tick'));
const TICK = CRON.slice(CRON.indexOf('function patch_rollout_tick'), CRON.indexOf('function patch_target_step'));
const TARGET = CRON.slice(CRON.indexOf('function patch_target_step'), CRON.indexOf('function rollout_job_times'));

test('each cron candidate re-locks the active tenant and exact running rollout before ticking', () => {
  const activeLock = DRIVER.indexOf('mp_active_tenant_write(');
  const rolloutLock = DRIVER.indexOf("WHERE id=? AND tenant_id=? AND status='running'");
  const forUpdate = DRIVER.indexOf('FOR UPDATE', rolloutLock);
  const tick = DRIVER.indexOf('patch_rollout_tick(', forUpdate);
  assert.ok(activeLock >= 0 && rolloutLock > activeLock && forUpdate > rolloutLock && tick > forUpdate,
    'required order is active-tenant lock, current running-rollout lock/recheck, then tick');
  assert.match(DRIVER, /catch \(TenantLifecycleInvalid \$e\) \{ throw \$e; \}/,
    'an inactive-tenant refusal must fail this tenant tick and reach the fan-out result');
  assert.match(TICK, /if \(!\$pdo->inTransaction\(\)\)[\s\S]*patch rollout tick requires an active-tenant transaction/,
    'the tick function itself must reject any future unlocked caller');
});

test('rollout and target transitions cannot overwrite lifecycle terminal states', () => {
  assert.equal((TICK.match(/UPDATE patch_rollouts/g) || []).length, 4,
    'the reviewed tick has four rollout-state writes');
  assert.equal((TICK.match(/AND status='running'/g) || []).length, 4,
    'every rollout-state write must still require running');
  assert.match(TICK, /SELECT agent_id FROM patch_rollout_targets WHERE rollout_id=\? FOR UPDATE/,
    'target enrollment must lock the existing target set');
  assert.match(TICK, /SELECT t\.\*, a\.client_id FROM patch_rollout_targets t\s+JOIN patch_rollouts r ON r\.id=t\.rollout_id JOIN agents a ON a\.id=t\.agent_id AND a\.tenant_id=r\.tenant_id\s+WHERE r\.tenant_id=\? AND r\.id=\? AND \(t\.ring=\? OR \(\? AND t\.state IN \('pending','installing','installed'\)\)\)\s+FOR UPDATE OF t", \[tenant_require\(\), \$roId, \$ring, \(int\)\$recurring\]/,
    'target stepping must lock current target rows only and read their client within the rollout tenant');

  assert.equal((TARGET.match(/UPDATE patch_rollout_targets/g) || []).length, 10,
    'seven install failure paths share one target transition');
  assert.equal((TARGET.match(/WHERE (?:t\.)?id=\? AND (?:t\.)?state=/g) || []).length, 10,
    'every target write must require its predecessor state');
  assert.equal((TARGET.match(/rollout_install_failed\(\$pdo, \$t,/g) || []).length, 7);
  assert.match(TARGET, /WHERE t\.id=\? AND t\.state=\? AND t\.agent_id=\? AND r\.tenant_id=\?[\s\S]*?\$target\['state'\]/);
  assert.match(TARGET, /rollout_release_restart\(\$pdo, \$t\)/);
  assert.doesNotMatch(TARGET, /SET t\.reboot_job_id=\?/);
  assert.match(TARGET, /SET t\.reboot_job_id=NULL, t\.reboot_scan_job_id=\?/, 'release the old first scan with its restart');
  assert.match(TARGET, /SET t\.reboot_job_id=NULL[\s\S]*?t\.reboot_job_id=\?/);
});

test('rollout and recurring schedule actions all use the active-tenant transaction', () => {
  assert.match(ACTIONS, /\$activeTenantWrite\s*=\s*static function[\s\S]*mp_active_tenant_write\(\$pdo, tenant_require\(\), \$write\)/,
    'the page must delegate rollout mutations to the central lifecycle lock');
  assert.match(ACTIONS, /catch \(TenantLifecycleInvalid \$e\)[\s\S]*json_err\('Not accepted', 409\)/,
    'a lifecycle winner must produce one bounded refusal');
  assert.doesNotMatch(ACTIONS, /\$e->getMessage\(\)/,
    'the refusal must not expose database or lifecycle detail');

  for (const [name, next] of [
    ['rollout_create', 'rollout_status'],
    ['rollout_status', 'schedule_create'],
    ['schedule_create', 'schedule_toggle'],
    ['schedule_toggle', 'schedule_delete'],
    ['schedule_delete', 'rollout_delete'],
    ['rollout_delete', 'rollout_rollback'],
    ['rollout_rollback', 'prule_save'],
  ]) {
    assert.match(actionBlock(ACTIONS, name, next), /\$activeTenantWrite\(/,
      `${name} must run under the active-tenant transaction`);
  }
});

test('actions recheck mutable authority and state only after taking the lifecycle lock', () => {
  const create = actionBlock(ACTIONS, 'rollout_create', 'rollout_status');
  const createLock = create.indexOf('$activeTenantWrite(');
  assert.ok(create.indexOf('$scopeOwned($transactionPdo', createLock) > createLock,
    'create must recheck scope ownership inside the active transaction');
  assert.ok(create.indexOf('INSERT INTO patch_rollouts', createLock) > createLock,
    'a rollout can only be created after the active lock');

  const status = actionBlock(ACTIONS, 'rollout_status', 'schedule_create');
  assert.match(status, /SELECT status FROM patch_rollouts WHERE id=\? AND tenant_id=\? FOR UPDATE/,
    'status actions must lock and re-read current state');
  assert.match(status, /UPDATE patch_rollouts SET status=\? WHERE id=\? AND tenant_id=\? AND status=\?/,
    'restart/pause/halt must retain a compare-and-set state predicate');

  const toggle = actionBlock(ACTIONS, 'schedule_toggle', 'schedule_delete');
  assert.match(toggle, /SELECT is_enabled FROM patch_rollout_schedules WHERE id=\? AND tenant_id=\? FOR UPDATE/,
    'schedule toggles must lock and re-read the tenant-owned schedule');
  assert.match(toggle, /UPDATE patch_rollout_schedules[\s\S]*SET is_enabled=\?, enabled_at=CASE WHEN \?=1 THEN UTC_TIMESTAMP\(\) ELSE NULL END[\s\S]*WHERE id=\? AND tenant_id=\?/,
    'schedule toggles must retain the tenant predicate and establish a no-catch-up activation boundary');

  const rollback = actionBlock(ACTIONS, 'rollout_rollback', 'prule_save');
  assert.match(rollback, /SELECT current_ring FROM patch_rollouts WHERE id=\? AND tenant_id=\? FOR UPDATE/,
    'rollback must lock and re-read the rollout');
  assert.match(rollback, /JOIN agents a ON a\.id=t\.agent_id AND a\.tenant_id=\? AND a\.is_archived=0/,
    'rollback jobs must be selected only from still-owned live agents');
  assert.match(rollback, /mp_job_insert\(\s*\$transactionPdo,/,
    'rollback jobs must be minted inside the lifecycle transaction');
});
