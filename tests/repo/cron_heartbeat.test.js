/* Source inventory/operations integration; runtime and DB behavior live in the PHP suites. */
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '../..');
const read = p => fs.readFileSync(path.join(root, p), 'utf8').replace(/\r\n/g, '\n');
const manifest = read('portal/resources/milepost.crontab.manifest');
const jobs = manifest.split('\n').filter(l => l && !l.startsWith('#')).map(l => l.split('|'));

test('every recurring source entry is wired and every other cron is explicitly accounted for', () => {
  assert.equal(jobs.length, 23);
  assert.deepEqual(jobs.find(([name]) => name === 'westy_lessons').slice(0, 3), ['westy_lessons', '3600', '17 * * * *']);
  assert.deepEqual(jobs.find(([name]) => name === 'patch_planner').slice(0, 3), ['patch_planner', '86400', '17 3 * * *']);
  assert.deepEqual(jobs.find(([name]) => name === 'managed_customer_identity_dispatch'),
    ['managed_customer_identity_dispatch', '60', '* * * * *', '/etc/cron.d/8west-ventures-workers; verified live 2026-11-17']);
  const names = new Set();
  for (const [name, seconds, schedule, evidence] of jobs) {
    assert.match(name, /^[a-z][a-z0-9_]{0,63}$/);
    assert.ok(!names.has(name)); names.add(name);
    assert.ok(Number(seconds) > 0 && schedule && evidence);
    const source = read(`portal/cron/${name}.php`);
    assert.ok(source.includes(`cron_heartbeat_start('${name}', ${seconds})`), name);
    // All explicit operational exits after the hook preserve and record their existing code.
    const after = source.slice(source.indexOf('cron_heartbeat_start('));
    const exits = after.match(/\bexit\((?!["'])/g) || [];
    const receipts = after.match(/\$mpHeartbeat\?->finish\((.*?)\); exit\(\1\);/g) || [];
    assert.equal(receipts.length, exits.length, name);
    assert.doesNotMatch(source, /\$mpHeartbeat\?->finish\(["']/);
    if (source.indexOf('cron_heartbeat_start(') < source.indexOf("PHP_SAPI !== 'cli'")) {
      assert.match(source.slice(0, source.indexOf('cron_heartbeat_start(')), /PHP_SAPI === 'cli'/);
    }
  }
  for (const file of fs.readdirSync(path.join(root, 'portal/cron'))) {
    if (!file.endsWith('.php')) continue;
    const name = file.slice(0, -4);
    if (!names.has(name)) assert.ok(manifest.includes(name), `${file} has an explicit non-scheduled reason`);
  }
  assert.match(read('portal/cron/snmp_health_rollup.php'), /if \(\$apply && is_file/);
});

test('the inventory ships in the existing resources area and deploy.sh only gains the warning preflight', () => {
  const deploy = read('deploy/deploy.sh');
  // Packaging is unchanged: portal/resources is already in the release archive.
  assert.match(deploy, /git_paths\(\) \{ echo portal\/lib portal\/public portal\/resources portal\/cron; \}/);
  assert.match(deploy, /prepare_release\(\) \{[^\n]*\n  NEW="\$1\/portal"\n\}/);
  assert.doesNotMatch(deploy, /milepost\.crontab\.manifest/);
  assert.match(deploy, /extra_checks\(\)[\s\S]*?cron_heartbeat_preflight/);
  assert.match(read('portal/lib/cron_heartbeat.php'), /__DIR__ \. '\/\.\.\/resources\/milepost\.crontab\.manifest'/);
  // The real status script is the out-of-repo release/mp_status.sh; no competing copy lives here.
  assert.ok(!fs.existsSync(path.join(root, 'deploy/mp_status.sh')));
});

test('release preflight warns and returns success for missing and failing checks', () => {
  const probe = spawnSync('bash', ['--version'], { encoding: 'utf8' });
  if (probe.error) throw probe.error;
  assert.equal(probe.status, 0);
  const fn = read('deploy/deploy.sh').match(/cron_heartbeat_preflight\(\) \{[\s\S]*?\n\}/)[0];
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'mp-hb-preflight-'));
  try {
    const posix = fixture.replace(/\\/g, '/');
    assert.doesNotMatch(posix, /'/);
    const prefix = `set -euo pipefail\nsay() { printf '%s\\n' "$*"; }\nrunuser() { printf 'synthetic failed status\\n'; return 42; }\nAPP_ROOT='${posix}'\nRUNTIME_USER=synthetic\n${fn}\ncron_heartbeat_preflight\nprintf 'PREFLIGHT_CONTINUED\\n'\n`;
    let result = spawnSync('bash', ['-c', prefix], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /WARNING: cron heartbeat preflight unavailable/);
    assert.match(result.stdout, /PREFLIGHT_CONTINUED/);
    fs.mkdirSync(path.join(fixture, 'cron'));
    fs.writeFileSync(path.join(fixture, 'cron/cron_heartbeat_check.php'), '<?php');
    result = spawnSync('bash', ['-c', prefix], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /WARNING: cron heartbeat preflight failed/);
    assert.match(result.stdout, /synthetic failed status/);
    assert.match(result.stdout, /PREFLIGHT_CONTINUED/);
  } finally {
    assert.equal(path.dirname(path.resolve(fixture)), path.resolve(os.tmpdir()));
    assert.ok(path.basename(fixture).startsWith('mp-hb-preflight-'));
    fs.rmSync(fixture, { recursive: true });
  }
});

test('independent timer logs an explicit alarm without using the watched alert delivery jobs', () => {
  const unit = read('deploy/milepost-cron-heartbeat.service');
  assert.match(unit, /User=eightwest-milepost/);
  assert.match(unit, /ExecStart=\/usr\/bin\/php .*\/cron\/cron_heartbeat_check\.php/);
  assert.match(unit, /StandardError=journal/);
  assert.match(unit, /MILEPOST_CRON_HEARTBEAT_FAILURE/);
  assert.match(read('deploy/milepost-cron-heartbeat.timer'), /OnCalendar=\*-\*-\* \*:00\/15:00/);
  const checker = read('portal/cron/cron_heartbeat_check.php');
  assert.doesNotMatch(checker, /alert_insert|alerts_dispatch\.php|svc_dispatch\.php/);
  for (const file of ['cron_heartbeat_test.php', 'automation_alert_age_test.php', 'cron_heartbeat_mysql_test.php', 'automation_alert_age_mysql_test.php']) {
    assert.ok(read('.github/workflows/ci.yml').includes(`php portal/tests/${file}`));
  }
});

test('age cutoff is confined to the runner and automatic intake and never closes alerts', () => {
  const queue = read('portal/lib/westy_automatic_queue.php');
  assert.match(queue, /al\.opened_at>=\?/);
  assert.equal((queue.match(/automation_alert_age_eligible\(\$context\['alert'\]\)/g) || []).length, 2);
  assert.doesNotMatch(queue, /(?:UPDATE|DELETE)\s+alerts\b/i);
  assert.doesNotMatch(read('portal/lib/westy_alert_queue.php'), /automation_alert_age_/);
  assert.doesNotMatch(read('portal/lib/automation_dispatch.php'), /automation_alert_age_/);
});
