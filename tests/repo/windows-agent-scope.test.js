'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const workflowPath = '.github/workflows/windows-agent.yml';
const scopePath = 'tools/ci/windows-agent-scope.mjs';
const manifest = 'portal/resources/milepost.crontab.manifest';
const catalog = 'portal/lib/script_catalog.php';

test('changed paths select the Windows product jobs and assertion harness', async () => {
  const { classify } = await import('../../tools/ci/windows-agent-scope.mjs');
  for (const [files, product, harness] of [
    [[], false, false],
    [[manifest], false, false],
    [['portal/resources/help/staff/help-manifest.json'], false, false],
    [[catalog], false, true],
    [['portal/lib/file_transfer.php'], false, true],
    [['portal/tests/fixtures/file_transfer_paths.json'], false, true],
    [['portal/lib/script_catalog_pins.php'], false, true],
    [['portal/resources/endpoint-shell-policy.json'], true, true],
    [['portal/resources/views/setup_not_showing.php'], true, true],
    [['agent/installer/CorePackage.ps1'], true, true],
    [[workflowPath], true, true],
    [[scopePath], true, true],
    [[manifest, catalog], false, true],
    [[catalog, 'agent/.config/tool.json'], true, true],
    [['agent-linux/scripts/build.sh', catalog + '.bak'], false, false],
  ]) {
    assert.deepEqual(classify(files), { product, harness }, JSON.stringify(files));
  }
});

test('the scope CLI prints line-based results and appends Git results to GITHUB_OUTPUT', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'windows-agent-scope-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const output = path.join(dir, 'output');
  const script = path.join(REPO_ROOT, scopePath);
  const env = { ...process.env };
  delete env.GITHUB_OUTPUT;
  const stdout = execFileSync(process.execPath, [script], {
    env, input: [manifest, catalog, ''].join('\r\n'), encoding: 'utf8',
  });
  assert.equal(stdout, 'product=false\nharness=true\n');

  fs.writeFileSync(output, 'previous=value\n');
  const result = execFileSync(process.execPath, [script, '-z'], {
    env: { ...env, GITHUB_OUTPUT: output }, input: 'notes/odd\nagent/file\0', encoding: 'utf8',
  });
  assert.equal(result, '');
  assert.equal(fs.readFileSync(output, 'utf8'), 'previous=value\nproduct=false\nharness=false\n');
});

// The repository guards run without npm dependencies. Read direct YAML fields by indentation
// so a step's name or condition cannot satisfy an assertion about its job.
const workflow = fs.readFileSync(path.join(REPO_ROOT, workflowPath), 'utf8')
  .split(/\r?\n/).filter(line => line.trim() && !line.trimStart().startsWith('#'));

function field(lines, key) {
  const prefix = key + ':';
  const start = lines.findIndex(line => line === prefix || line.startsWith(prefix + ' '));
  assert.notEqual(start, -1, 'missing workflow field ' + key);
  let end = start + 1;
  while (end < lines.length && lines[end].startsWith('  ')) end++;
  return {
    value: lines[start].slice(prefix.length).trimStart(),
    children: lines.slice(start + 1, end).map(line => line.slice(2)),
  };
}

function list({ value, children }) {
  let entries = [value];
  if (!value) {
    entries = children.map(line => {
      assert.match(line, /^- /);
      return line.slice(2);
    });
  } else if (value.startsWith('[') && value.endsWith(']')) {
    entries = value.slice(1, -1).split(',');
  }
  return entries.map(entry => entry.trim().replace(/^(['"])(.*)\1$/, '$2'));
}

test('pull request and push paths each equal the exported Windows scope', async () => {
  const { productPaths, harnessOnlyPaths } = await import('../../tools/ci/windows-agent-scope.mjs');
  const expected = [...new Set([...productPaths, ...harnessOnlyPaths])].sort();
  const events = field(workflow, 'on').children;
  for (const event of ['pull_request', 'push']) {
    const paths = field(field(events, event).children, 'paths');
    assert.deepEqual(list(paths).sort(), expected, event);
  }
});

const jobs = field(workflow, 'jobs').children;

test('Windows job gates honor cancellation, scope failures and their assigned output', () => {
  assert.equal(jobs[0], 'changes:');
  assert.equal(field(field(jobs, 'changes').children, 'name').value, 'Windows agent scope');
  for (const header of jobs.filter(line => !line.startsWith(' '))) {
    assert.match(header, /^[\w-]+:$/);
    const id = header.slice(0, -1);
    if (id === 'changes') continue;
    const job = field(jobs, id).children;
    assert.ok(list(field(job, 'needs')).includes('changes'), id + ' needs changes');
    const condition = field(job, 'if');
    const expression = (condition.children.length ? condition.children.join(' ') : condition.value)
      .trim().replace(/\s+/g, ' ');
    assert.doesNotMatch(expression, /\balways\s*\(/i, id);
    const output = id === 'agent-windows' ? 'harness' : 'product';
    let expected = `!cancelled() && (needs.changes.result != 'success' || needs.changes.outputs.${output} == 'true')`;
    if (id === 'signed-predecessor') {
      expected += " && github.event_name == 'workflow_dispatch' && " +
        "((inputs.signing_run_id != '' && inputs.signing_artifact != '' && inputs.predecessor_file != '' && inputs.predecessor_sha256 != '') || " +
        "inputs.successor_run_id != '' || inputs.successor_artifact != '' || inputs.successor_commit != '' || " +
        "inputs.successor_sha256 != '' || inputs.successor_catalog_sha256 != '' || inputs.successor_thumbprint != '')";
    }
    assert.equal(expression, '${{ ' + expected + ' }}', id);
  }
});

test('Windows job names retain their original check labels', () => {
  const names = {
    'module-product': 'Installed Windows module fetcher',
    'core-product': 'Core MSI (${{ matrix.scenario }} on ${{ matrix.os }})',
    'agent-windows': 'Windows agent build + assertion harness',
    'windows-conpty': 'Windows 2025 ConPTY runtime lifecycle',
    'authenticode-readiness': 'Authenticode readiness',
    'signed-predecessor': "Signed 1.28.0 to ${{ inputs.successor_run_id != '' && 'signed successor' || 'core' }} (${{ matrix.scenario }})",
    'installed-updater': 'Installed Windows updater (${{ matrix.group }})',
    'direct-msi-product': 'Direct signed MSI download and enrollment',
    'lan-install-product': 'LAN install on the sending runner',
  };
  for (const [id, name] of Object.entries(names)) {
    assert.equal(field(field(jobs, id).children, 'name').value, name, id);
  }
});
