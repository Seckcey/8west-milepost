'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { REPO_ROOT } = require('./_helpers');
const read = rel => fs.readFileSync(path.join(REPO_ROOT, 'portal', rel), 'utf8').replace(/\r\n/g, '\n');

// Follow simple aliases as well as direct POST and claim fields. Report locations, never arguments.
function unsafeLines(source) {
  const sensitive = /\$(?:\w*(?:password|passwd|credential)\w*|pw|pass|pwd)\b|\$(?:_POST|_REQUEST)\b(?!\s*\[)|\[\s*['"](?:password(?:_b64)?|credential)['"]\s*\]|\bcr_(?:open|claim_secret)\s*\(/i;
  const aliases = new Set();
  const unsafe = value => sensitive.test(value) ||
    [...value.matchAll(/\$\w+/g)].some(([name]) => aliases.has(name));
  const lines = [];
  const statements = /(?:\b(?:audit|error_log|mp_audit_write|header)\s*\(|\$_SESSION\b[^;=]*=|\bnew\s+[\w\\]*(?:Exception|Error)\s*\()([^;]*)/gi;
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

test('computer_rename migration preserves the previous job types and default', () => {
  const types = file => read('db/migrations/' + file)
    .match(/MODIFY COLUMN job_type ENUM\(([^)]+)\)\s+NOT NULL DEFAULT 'powershell'/i)[1].match(/'\w+'/g);
  assert.deepEqual(types('2026-12-22_computer_rename.sql'),
    [...types('2026-12-10_file_transfers.sql'), "'computer_rename'"]);
});
