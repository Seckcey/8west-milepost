'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { REPO_ROOT } = require('./_helpers');

const read = file => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');
const folder = 'agent/EightWestAgent/FileTransfer/';
const rules = read(folder + 'FileTransferRules.cs');
const php = read('portal/lib/file_transfer.php');
const strings = text => [...text.matchAll(/'([^']*)'/g)].map(m => m[1]).sort();
const array = key => [...rules.match(new RegExp('string\\[\\] ' + key + ' = \\{([^}]+)\\};'))[1]
  .matchAll(/"([^"]*)"/g)].map(m => m[1]).sort();

test('actual SYSTEM transfer checks run inside the guarded disposable Windows 2025 task', () => {
  const workflow = read('.github/workflows/windows-agent.yml').split('\n  windows-conpty:')[1].split('\n  authenticode-readiness:')[0];
  assert.match(workflow, /runs-on: windows-2025[\s\S]*dotnet build agent\/EightWestAgent.Tests\/EightWestAgent.Tests.csproj[\s\S]*Invoke-StorageIdentityChecks.ps1 -RuntimePath/);
  const script = read('agent/EndpointRuntime.Tests/Invoke-StorageIdentityChecks.ps1');
  assert.match(script, /if \(\$guard.Values -contains \$false\)[\s\S]*throw [^\n]+[\s\S]*--file-transfer-system[\s\S]*Register-ScheduledTask/);
  assert.match(script, /ALL SYSTEM FILE TRANSFER CHECKS PASSED/);
  assert.match(read('agent/EightWestAgent.Tests/Program.cs'), /"--file-transfer-system"[\s\S]*FileTransferSystemTests\.Run/);
  assert.match(workflow, /timeout-minutes: 15\b/);
  assert.match(script, /ErrorActionPreference = 'Continue'[^}]*--file-transfer-system[^}]*\} finally \{ \$ErrorActionPreference = 'Stop'/);
  const checks = read('agent/EightWestAgent.Tests/FileTransferSystemTests.cs');
  assert.match(checks, /!user.IsSystem[\s\S]*MILEPOST_DISPOSABLE_TRANSFER_CI[\s\S]*FirstSend\(\);/);
  assert.match(checks, /RequireAbsent\(@"C:\\ProgramData\\Milepost"\)[\s\S]*FileTransferJob.RunPush[\s\S]*DeletePublished/);
  assert.doesNotMatch(checks, /Directory\.Delete|File\.Delete/);
});

test('only the typed jobs.php JSON refusal can authorize cleanup', () => {
  const refusal = read('portal/public/api/jobs.php').match(/catch \(FtRefused \$e\) \{ json_err\('([^']+)', \$e->getCode\(\)\);/)[1];
  assert.match(read('portal/lib/bootstrap.php'), /json_out\(\['ok' => false, 'error' => \$msg\], \$code\)/);
  assert.ok(read(folder + 'FileTransferApi.cs').includes(JSON.stringify(JSON.stringify({ ok: false, error: refusal }))));
});

test('transfer limits, destination and closed failure codes match the portal', () => {
  for (const [key, field] of [['FT_MAX_BYTES', 'MaxBytes'], ['FT_CHUNK_BYTES', 'ChunkBytes']]) {
    assert.equal(rules.match(new RegExp(field + ' = (\\d+);'))[1], php.match(new RegExp(key + ' = (\\d+);'))[1]);
  }
  assert.equal(rules.match(/SendDir = @"([^"]+)";/)[1], php.match(/FT_SEND_DIR = '([^']+)';/)[1].replaceAll('\\\\', '\\'));
  assert.deepEqual(array('Reasons'), strings(php.match(/FT_AGENT_REASONS = \[([^\]]+)\];/)[1]));
});

test('Windows and PHP have the same complete credential-store table', () => {
  const table = php.match(/FT_CREDENTIAL_STORES\s*=\s*\[([\s\S]*?)\n\];/)[1];
  const entries = [...table.matchAll(/'(\w+)'\s*=>\s*\[((?:\s*'[^']*'\s*,?)+)\]/g)];
  const names = { component: 'Component', subpath: 'Subpath', path_ending: 'PathEnding',
    basename: 'Basename', basename_pattern: 'BasenamePattern' };
  assert.deepEqual(entries.map(m => m[1]).sort(), Object.keys(names).sort());
  // Ordering simple alternatives does not change these anchored patterns.
  const normalize = patterns => patterns.map(p => p.replace(/^\/(.*)\/D$/, '$1')
    .replace(/\(\?:([a-z0-9|]+)\)/g, (_, group) => '(?:' + group.split('|').sort().join('|') + ')')).sort();
  for (const [, key, values] of entries) {
    const compare = key === 'basename_pattern' ? normalize : list => list;
    assert.deepEqual(compare(array(names[key])), compare(strings(values)), key);
  }
});

test('poll-only transfers never launch files, enable backup access or use the command outbox', () => {
  const sources = fs.readdirSync(path.join(REPO_ROOT, folder)).filter(f => f.endsWith('.cs')).map(f => read(folder + f)).join('\n');
  assert.doesNotMatch(sources, /Process\.Start|AdjustTokenPrivileges|SeBackupPrivilege|ExecGate|EnqueueResult|RealtimeClient/);
  for (const dir of ['agent/EightWestAgent', 'agent/EndpointRuntime']) {
    for (const file of fs.readdirSync(path.join(REPO_ROOT, dir), { recursive: true })) {
      if (file.endsWith('.cs') && !/^(?:bin|obj)[\\/]/.test(file))
        assert.doesNotMatch(read(path.join(dir, file)), /SeBackupPrivilege/i, file);
    }
  }
  assert.doesNotMatch(read(folder + 'FileTransferSource.cs'), /BACKUP_SEMANTICS|0x0?2000000\b/i);
  assert.doesNotMatch(read('agent/EightWestAgent/JobRunner.cs'), /"file_(?:push|pull)"/);
  assert.match(read('agent/EightWestAgent/Worker.cs'), /if \(type == "file_push" \|\| type == "file_pull"\)\s*\{[^}]*FileTransfers\.Begin\([^}]*continue;/);
});
