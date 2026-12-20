'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');
const read = rel => fs.readFileSync(path.join(REPO_ROOT, 'portal', rel), 'utf8').replace(/\r\n/g, '\n');

// Follow simple aliases as well as direct POST and claim fields. Report locations, never arguments.
function unsafeLines(source) {
  const sensitive = /\$(?:\w*(?:password|passwd|credential)\w*|pw|pass|pwd)\b|\$(?:_POST|_REQUEST)\b(?!\s*\[)|\[\s*['"](?:password(?:_b64)?|credential)['"]\s*\]|\bcr_(?:open|claim_secret)\s*\(/i;
  const aliases = new Set();
  const unsafe = value => sensitive.test(value) ||
    [...value.matchAll(/\$\w+/g)].some(([name]) => aliases.has(name));
  const lines = [];
  const statements = /(?:\b(?:audit|error_log|mp_audit_write|header|trigger_error|syslog|var_dump|print_r|var_export)\s*\(|\b(?:echo|print)\b|<\?=|\$_SESSION\b[^;=]*=|\bnew\s+[\w\\]*(?:Exception|Error)\s*\()([^;]*?)(?=;|\?>|$)/gi;
  for (const [, name, rhs] of source.matchAll(/\$(\w+)\s*=(?!=|>)\s*([^;]+)/g)) {
    if (unsafe(rhs) && !/^\s*(?:cr_request|cr_seal)\s*\(/.test(rhs)) aliases.add('$' + name);
  }
  for (const match of source.matchAll(statements)) {
    if (unsafe(match[1])) {
      lines.push(source.slice(0, match.index).split('\n').length);
    }
  }
  return lines;
}

test('computer_rename guard recognizes aliases and multiline disclosure', () => {
  assert.deepEqual(unsafeLines("$x = $_POST['password'];\naudit(null, 1,\n 'rename', $x);"), [2]);
  assert.deepEqual(unsafeLines("$_SESSION['flash'] = $credential;\nerror_log($password);\nthrow new RuntimeException($pw);"), [1, 2, 3]);
  for (const sink of ['trigger_error($password)', 'syslog(3, $pw)', 'echo $password', 'print $credential',
    'var_dump($pw)', 'print_r($password)', 'var_export($password)', '<?= $password ?>']) {
    assert.deepEqual(unsafeLines(sink + ';'), [1], sink);
  }
});

for (const file of ['lib/computer_rename.php', 'public/agent.php', 'public/api/jobs.php']) {
  test('computer_rename keeps credentials out of diagnostics, redirects and sessions in ' + file, () => {
    assert.deepEqual(unsafeLines(read(file)), [], file);
  });
}

test('computer_rename secrets are outside staff history, network and service APIs', () => {
  const svc = 'public/api/svc';
  const api = fs.readdirSync(path.join(REPO_ROOT, 'portal', svc), { recursive: true })
    .filter(name => name.endsWith('.php')).map(name => path.join(svc, name));
  assert.ok(api.length > 0);
  for (const file of ['public/agent_jobs.php', 'public/network.php', ...api]) {
    assert.doesNotMatch(read(file), /\bcomputer_rename_secrets\b/i, file);
  }
});

test('computer_rename secrets are in the tenant-scoped registry', () => {
  const registry = read('lib/tenancy.php').split('function tenant_scoped_tables()')[1].split('\n}')[0];
  assert.ok(/^\s*['"]computer_rename_secrets['"]\s*,/m.test(registry), 'register computer_rename_secrets');
});

test('only the rename handoff may read credentials', () => {
  const files = pattern => execFileSync('git', ['grep', '-IilE', pattern, '--', '.', ':!portal/config/*', ':!**/.env*'],
    {cwd: REPO_ROOT, encoding: 'utf8'}).trim().split(/\r?\n/).filter(Boolean);
  const tests = ['tests/repo/computer_rename.test.js', 'portal/tests/computer_rename_test.php',
    'portal/tests/computer_rename_mysql_test.php', 'portal/tests/computer_rename_migration_mysql_test.php'];
  const table = files('computer_rename_secrets');
  const allowed = new Set([...tests, 'portal/db/schema.sql', 'portal/db/migrations/2026-12-22_computer_rename.sql',
    'portal/lib/tenancy.php', 'portal/lib/computer_rename.php', 'portal/tests/tenancy_db_test.php']);
  assert.ok(table.length && table.includes('portal/lib/computer_rename.php'), 'enumerate the actual secret store');
  for (const file of table) assert.ok(allowed.has(file), file);
  const calls = files('cr_(open|claim_secret)[[:space:]]*[(]').filter(file => !tests.includes(file));
  assert.deepEqual(calls.sort(), ['portal/lib/computer_rename.php', 'portal/public/api/jobs.php']);
});

test('one every-minute cron sweeps rename credentials', () => {
  const cron = fs.readdirSync(path.join(REPO_ROOT, 'portal/cron')).filter(file =>
    file.endsWith('.php') && /\bcr_sweep\s*\(/.test(read('cron/' + file)));
  assert.deepEqual(cron, ['script_run_reconcile.php']);
  assert.match(read('../deploy/script-runs.cron.example'), /^\* \* \* \* \* .+\/cron\/script_run_reconcile\.php$/m);
});

test('computer_rename confirmation names both PCs and a decline sends nothing', async () => {
  const script = read('lib/computer_rename_view.php').match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(script, 'rename form submission script');
  for (const accept of [false, true]) {
    let handler, question, sent = 0, prevented = false;
    const form = {
      dataset: { current: 'OLD' },
      elements: { new_name: { value: 'FRONT-2' }, domain: { checked: true, addEventListener() {} },
        account: {}, password: {} },
      querySelector: () => ({}),
      addEventListener(event, fn) { if (event === 'submit') handler = fn; },
      submit() { sent++; }
    };
    vm.runInNewContext(script[1], {document: {getElementById: id => id === 'computer-rename' ? form : null},
      window: {mpConfirm: async options => { question = options.title; return accept; }}});
    assert.equal(typeof handler, 'function');
    await handler({preventDefault() { prevented = true; }});
    assert.equal(question, 'Rename OLD to FRONT-2? It takes effect at the next restart. Milepost will not restart it.');
    assert.equal(prevented, true);
    assert.equal(sent, accept ? 1 : 0);
  }
});

test('computer_rename migration preserves the previous job types and default', () => {
  const types = file => read('db/migrations/' + file)
    .match(/MODIFY COLUMN job_type ENUM\(([^)]+)\)\s+NOT NULL DEFAULT 'powershell'/i)[1].match(/'\w+'/g);
  assert.deepEqual(types('2026-12-22_computer_rename.sql'),
    [...types('2026-12-10_file_transfers.sql'), "'computer_rename'"]);
});
