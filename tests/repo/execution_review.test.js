'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, 'portal', file), 'utf8');

test('only the human review writer can record a close or cancellation', () => {
  const actions = /\b(?:execution_closed_unknown|execution_cancelled_unsent)\b/;
  for (const dir of ['lib', 'public', 'cron']) {
    for (const name of fs.readdirSync(path.join(REPO_ROOT, 'portal', dir), {recursive:true})) {
      const file = dir + '/' + name.replaceAll('\\', '/');
      if (!file.endsWith('.php') || file === 'lib/execution_review.php') continue;
      const source = read(file);
      if (!actions.test(source)) continue;
      assert.ok(['lib/audit_trail.php', 'lib/activity_events.php'].includes(file), file);
      assert.doesNotMatch(source, /\b(?:audit|mp_audit_write)\s*\([^;]*\bexecution_(?:closed_unknown|cancelled_unsent)\b/, file);
    }
  }
  assert.doesNotMatch(read('lib/westy_admin_actions.php'), actions);
  const lib = read('lib/execution_review.php');
  for (const action of ['execution_closed_unknown','execution_cancelled_unsent','execution_review_refused']) {
    assert.equal((lib.match(new RegExp("mp_audit_write\\([^;]*'" + action + "'", 'g')) || []).length, 1);
    assert.ok(read('lib/audit_trail.php').includes(action));
  }
  assert.doesNotMatch(lib, /mp_job_insert|mp_job_dispatch|job_requeue|insert\s+into\s+jobs|update\s+script_run_targets/i);
  assert.doesNotMatch(lib, /from\s+audit_log[^;]*for\s+(?:share|update)/i);
  const prior = read('lib/tenancy.php').split('function tenant_device_job_has_prior_claim(')[1].split('\n}')[0];
  assert.doesNotMatch(prior, /for\s+(?:share|update)/i);
  assert.match(lib, /repair_settlement_restart_after\([\s\S]*?mp_audit_write\([^;]*'execution_closed_unknown'/);
  assert.match(lib, /ai_staff_current\(\)/);
  const continuation = read('lib/westy_workflow_continuation.php');
  assert.match(continuation, /repair_settlement_recorded\(/);
  assert.doesNotMatch(continuation, /execution_closed_by_admin\(/);
});

test('old commands needs administrator, CSRF and an explicit confirmation', () => {
  const page = read('public/execution_review.php');
  assert.match(page, /enforce_https\(\);[\s\S]*require_admin\(\);/);
  assert.match(page, /csrf_check\(\);[\s\S]*execution_review_apply\(/);
  assert.match(page, /name="confirm" value="1" required/);
  assert.doesNotMatch(page, /\b(?:payload|script_body|output|effect)\b/);
  for (const name of ['public/agent.php','lib/native_workspace.php']) assert.match(read(name), /execution_review_bar\(/);
});

test('old commands has a private shell, a screen entry, both review steps and CI coverage', () => {
  assert.match(read('public/execution_review.php'), /layout_header\(\$title, \$user, false, true\)/);
  assert.match(read('lib/screens.php'), /'execution_review\.php', '', 'agent\.php'/);
  const gallery = read('tests/screens_gallery.mjs');
  for (const name of ['confirm-close','confirm-cancel','mixed-and-waiting','new-wait']) assert.ok(gallery.includes(name));
  const ci = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8');
  for (const file of ['execution_review_mysql_test.php','execution_review_page_test.php',
    'queue_expiry_mysql_test.php','queue_expiry_cron_test.php','queue_expiry_wording_test.php']) {
    assert.ok(ci.includes('php portal/tests/' + file));
    assert.ok(read('tests/' + file).includes('PHP_SAPI'));
  }
});

test('the hold and review screens describe the available controls and use short headings', () => {
  const page = read('public/execution_review.php');
  assert.match(read('lib/repair_execution.php'), /An administrator can review this older command under Old commands\. Otherwise the hold ends by itself on /);
  assert.match(page, /<h2>Saved runs waiting<\/h2>\s*<p>These saved runs are waiting/);
  assert.match(page, /<h2><\?= e\(\$heading\(\$item\)\) \?><\/h2>\s*<p><\?= e\(\$line\) \?><\/p>/);
  assert.match(page, /\$item\['type'\]\.\(\$item\['kind'\]==='native'\?'':' #'\.\$item\['ref'\]\)/);
  assert.doesNotMatch(page, /<h2>.*\$line|substr\(\$item\['ref'\]|Stop the run to cancel it/);
  assert.match(page, /'saved'=>.*Open the run and choose Cancel remaining work/);
});

test('Recent commands distinguishes expiry before and after pickup on refresh', () => {
  const js = read('public/assets/js/app.js');
  const labels = js.slice(js.indexOf('var STATUS_LABELS ='), js.indexOf('// What ran: the tool'));
  const render = new Function('j', labels + '\nreturn [statusLabel(j.status, j), resultWords(j)];');
  const expired = { status: 'expired', exit_code: null, picked_at: null };
  assert.deepEqual(render(expired), ['Not sent', 'Nothing was run']);
  assert.deepEqual(render({ ...expired, prior_claim: true }), ['Expired', "Can't confirm whether it ran"]);
  assert.deepEqual(render({ ...expired, prior_claim: true, picked_at: '2026-01-02 10:00:00' }),
    ['Did not finish in time', 'No result came back']);
  assert.deepEqual(render({ ...expired, prior_claim: true, status: 'queued' }), ['Waiting', 'Not finished yet']);
  assert.deepEqual(render({ ...expired, picked_at: '2026-01-02 10:00:00' }),
    ['Did not finish in time', 'No result came back']);
  assert.deepEqual(render({ ...expired, status: 'queued' }), ['Waiting', 'Not finished yet']);
});
