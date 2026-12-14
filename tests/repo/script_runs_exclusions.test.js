'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8');
const allWriters = JSON.parse(read('portal/tests/script_run_writers.json'));
const manifest = allWriters.filter(r => r.handling === 'exclude');

test('the PHP scanner verifies the combined job writer inventory', t => {
  const { spawnSync } = require('node:child_process');
  // Linux can load the tokenizer as a shared extension.
  const options = process.platform === 'win32' ? ['-n'] : [];
  const result = spawnSync('php', [...options, 'portal/tests/script_run_writer_scan_test.php'],
    { cwd: REPO_ROOT, encoding: 'utf8' });
  if (result.error?.code === 'ENOENT' && !process.env.GITHUB_ACTIONS) return t.skip('PHP CLI is unavailable locally');
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /41 writers in 20 files/);
});

test('reviewed exclusions cover all 36 jobs updates and the joined repair receipt update', () => {
  assert.equal(manifest.length, 37);
  assert.equal(new Set(manifest.map(r => r.file)).size, 18);
  assert.equal(manifest.filter(r => /^update jobs\b/.test(r.sql)).length, 36);
  const refusal = manifest.find(r => r.context === 'patch_stop_refuse_realtime_install');
  assert.match(refusal.sql, /status='running' and j\.delivered_via='realtime' and j\.created_by is null/);
  assert.equal(manifest.filter(r => r.next_slice === 'delegate').length, 6);
  for (const row of manifest) {
    assert.equal(row.handling, 'exclude');
    assert.equal(row.signature, crypto.createHash('sha256').update(row.sql).digest('hex'));
    assert.ok(row.sql.endsWith('/*script_run_legacy*/'));
    assert.ok(read(row.file).includes('script_runs_legacy_sql('), row.file);
    assert.ok(row.context === 'route' || row.context.startsWith('route:') || read(row.file).includes(`function ${row.context}(`));
  }
});

test('canonical settlement and admission writers have individual reviewed signatures', () => {
  const canonical = allWriters.filter(r => r.handling === 'canonical_linked');
  assert.equal(canonical.length, 4);
  for (const row of canonical) {
    assert.ok(['portal/lib/script_run_lifecycle.php', 'portal/lib/script_run_admission.php'].includes(row.file));
    assert.equal(row.signature, crypto.createHash('sha256').update(row.sql).digest('hex'));
    assert.match(row.sql, /id=\? and agent_id=\? and script_run_id=\?/);
    assert.ok(read(row.file).includes(`function ${row.context}(`));
  }
});

test('activation is strict and independent of column ownership; sample ships on with the complete feature', () => {
  const lib = read('portal/lib/script_runs.php');
  assert.match(lib, /is_array\(\$config\) && \(\$config\['enabled'\] \?\? null\) === true/);
  const builder = lib.slice(lib.indexOf('function script_runs_legacy_sql'), lib.indexOf('function script_runs_job_is_linked'));
  assert.match(builder, /script_runs_job_column\(\$pdo\)/);
  assert.doesNotMatch(builder, /script_runs_enabled|script_runs_storage_available/);
  assert.match(read('portal/config/config.sample.php'), /'script_runs' => \['enabled' => true\]/);
});

test('token scanner, adversarial self-tests and MySQL compatibility cases are explicitly wired', () => {
  assert.match(read('portal/tests/script_run_writer_scan.php'), /token_get_all\(\$source\)/);
  const ci = read('.github/workflows/ci.yml');
  for (const file of ['script_run_writer_scan_test.php', 'script_runs_compatibility_test.php']) assert.ok(ci.includes(`php portal/tests/${file}`));
  assert.match(read('portal/tests/job_rt_claim_mysql_test.php'), /require __DIR__ \. '\/script_runs_legacy_mysql_cases\.php'/);
  const cases = read('portal/tests/script_runs_legacy_mysql_cases.php');
  assert.match(cases, /getenv\('CI'\) !== 'true'/);
  assert.match(cases, /\['127\.0\.0\.1', 'localhost'\]/);
  assert.match(cases, /script_run_writer_scan\.php/);
});

test('linked result refusals precede customer, native, repair and service callbacks', () => {
  for (const file of ['portal/public/api/jobs.php', 'portal/public/api/svc/job_result.php']) {
    const all = read(file);
    const source = file === 'portal/public/api/jobs.php' ? all.slice(all.indexOf("if ($method === 'POST')")) : all;
    assert.ok(source.indexOf('script_runs_assert_legacy_job(') < source.indexOf('mp_csi_for_job('), file);
    assert.ok(source.indexOf('script_runs_assert_legacy_job(') < source.indexOf('endpoint_shell_background_result('), file);
  }
  const claim = read('portal/lib/job_rt_claim.php');
  assert.ok(claim.indexOf('script_runs_job_is_linked(') < claim.indexOf('$pdo->beginTransaction()'));
  const tenant = read('portal/lib/tenancy.php').slice(read('portal/lib/tenancy.php').indexOf('function mp_tenant_lifecycle_atomic'));
  assert.ok(tenant.indexOf('script_run_lock_affected(') < tenant.indexOf('$houseClientId = mp_house_reclaim_client('));
});
