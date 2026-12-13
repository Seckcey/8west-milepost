'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { REPO_ROOT } = require('./_helpers');
const read = rel => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

test('portal and Windows path cases share one versioned fixture', () => {
  const cases = JSON.parse(read('portal/tests/fixtures/file_transfer_paths.json'));
  assert.equal(cases.v, 1);
  assert.deepEqual(new Set(cases.paths.map(c => c.verdict)), new Set(['ok', 'format', 'protected']));
  assert.deepEqual(new Set(cases.names.map(c => c.complete)), new Set([true, false]));
  for (const letter of ['\u017f', '\u212a']) {
    assert.ok(cases.final_paths.some(c => c.protected === true && c.path.includes(letter)));
  }
  assert.match(read('portal/tests/file_transfer_test.php'), /fixtures\/file_transfer_paths\.json/);
  assert.match(read('portal/lib/file_transfer.php'), /function ft_pull_path\([^}]+ft_pull_path_problem\(\$path\)===null/);
});

test('the pilot gates requests and bytes but leaves settlement and cleanup available', () => {
  const lib = read('portal/lib/file_transfer.php');
  const body = name => lib.split('function ' + name + '(')[1].split(/\n}/)[0];
  for (const name of ['ft_create', 'insert', 'ft_requester_row', 'ft_claim_locked', 'ft_running']) {
    assert.match(body(name), /ft_pilot_allows\(/, name);
  }
  for (const name of ['ft_append_browser_chunk', 'ft_complete_push', 'ft_open_download']) {
    assert.match(body(name), /ft_requester_row\(/, name);
  }
  for (const name of ['ft_content', 'ft_stream_progress', 'ft_upload']) {
    assert.match(body(name), /ft_running\(/, name);
  }
  for (const name of ['ft_cancel', 'ft_apply_result', 'ft_sweep', 'ft_sweep_orphans', 'ft_sweep_removed_tenants']) {
    assert.doesNotMatch(body(name), /ft_(?:pilot_allows|enabled|requester_row|running)\(/, name);
  }
  assert.match(read('portal/config/config.sample.php'), /^\s*\/\/ 'pilot_computers' => \[\],/m);
});

test('slot renewal stays independent of transfer progress and warnings are scoped to release', () => {
  const route = read('portal/public/api/file_transfer_content.php');
  assert.match(route, /ignore_user_abort\(true\)[\s\S]+while \(\$remaining>0 && !connection_aborted\(\)/);
  assert.match(route, /if \(\$remaining===0 \|\| \$now-\$lastSlot>=1_000_000_000\) \{\s+ft_check_slot\(/);
  assert.match(route, /if \(ft_stream_progress_due\(\$remaining,\$now-\$lastProgress\)\) \{\s+ft_stream_progress\(/);
  assert.doesNotMatch(route, /FT_CHUNK_BYTES/);
  const release = read('portal/lib/file_transfer.php').split('function ft_release(')[1].split(/\n}/)[0];
  assert.match(release, /set_error_handler\([^;]+E_WARNING\);[\s\S]+finally\s*\{\s*restore_error_handler\(\);/);
});

test('the file-transfer migration appends exactly two ordinals and preserves the fresh table', () => {
  const previous = read('portal/db/migrations/2026-12-04_lan_install_v2.sql');
  const migration = read('portal/db/migrations/2026-12-10_file_transfers.sql');
  const types = sql => [...sql.match(/MODIFY COLUMN job_type ENUM\(([^)]+)\)\s+NOT NULL DEFAULT 'powershell'/i)[1].matchAll(/'([^']+)'/g)].map(m => m[1]);
  assert.deepEqual(types(migration), [...types(previous), 'file_push', 'file_pull']);
  const table = migration.match(/CREATE TABLE IF NOT EXISTS file_transfers \([\s\S]+?ENGINE=InnoDB[^;]*;/)[0];
  assert.ok(read('portal/db/schema.sql').includes(table));
  const statements = migration.replace(/^--[^\n]*$/gm, '').split(';').map(s => s.trim()).filter(Boolean);
  assert.equal(statements.length, 4);
  assert.deepEqual(statements.slice(0, 2), ['SET NAMES utf8mb4', "SET time_zone = '+00:00'"]);
  assert.match(statements[2], /^ALTER TABLE jobs\s+MODIFY COLUMN job_type ENUM\((?:'[\w]+'[\s,]*)+\)\s+NOT NULL DEFAULT 'powershell',\s+ALGORITHM=INSTANT$/);
  assert.equal(statements[3] + ';', table);
  assert.match(read('portal/lib/tenancy.php'), /'file_transfers',/);
});

const excludeTransfers = 'job_type NOT IN ("file_push","file_pull")';
const displayOnly = {
  'public/job_status.php': ['FROM jobs WHERE agent_id=? AND ' + excludeTransfers],
  'public/agent.php': ['FROM jobs WHERE agent_id=? AND ' + excludeTransfers],
  'public/agent_jobs.php': ['WHERE j.id=? AND j.agent_id=? AND j.' + excludeTransfers,
    'WHERE j.agent_id=? AND j.' + excludeTransfers],
  'lib/render.php': ["'file_push' => 'Send a file', 'file_pull' => 'Get a file'"],
};

test('generic command lists and single-job output exclude transfers, timeline labels agree', () => {
  for (const [file, uses] of Object.entries(displayOnly)) {
    const source = read('portal/' + file);
    for (const use of uses) assert.ok(source.includes(use), file + ' must contain ' + use);
  }
  const js = read('portal/public/assets/js/app.js');
  assert.match(js, /var JOB_LABELS = \{[^}]+file_push: 'Send a file', file_pull: 'Get a file'/);
});

test('transfer actions stay out of Westy, quick actions, automation and customer registries', () => {
  for (const name of ['westy_capability_policy', 'westy_admin_actions', 'tools', 'automation',
    'automation_dispatch', 'customer_portal', 'customer_security_installations']) {
    assert.doesNotMatch(read('portal/lib/' + name + '.php'), /\bfile_(?:push|pull|transfers?)\b|\bft_\w+\(/, name);
  }
});

test('transfer creation belongs only to the transfer library and its canonical polling mint', () => {
  const lib = read('portal/lib/file_transfer.php');
  assert.match(lib, /mp_job_insert\(/);
  assert.doesNotMatch(lib, /\bINSERT\s+INTO\s+jobs\b/i);
  assert.match(read('portal/lib/jobs.php'), /FtJobMint::allows\(/);
  const allowed = new Set(['lib/file_transfer.php', 'lib/jobs.php', 'lib/capabilities.php',
    'lib/job_rt_claim.php', 'lib/realtime.php', 'lib/endpoint_shell_alert.php', 'public/api/jobs.php', 'public/api/svc/job_requeue.php']);
  function walk(dir) {
    for (const item of fs.readdirSync(path.join(REPO_ROOT, 'portal', dir), {withFileTypes: true})) {
      const rel = dir + '/' + item.name;
      if (item.isDirectory()) walk(rel);
      else if (item.name.endsWith('.php') && item.name !== 'config.php' && rel !== 'lib/file_transfer.php') {
        let source = read('portal/' + rel);
        assert.doesNotMatch(source, /\bFtJobMint::insert\s*\(|\bft_(begin_push|request_pull|complete_push|create)\s*\(/, rel);
        for (const use of displayOnly[rel] || []) source = source.replace(use, '');
        if (!allowed.has(rel)) assert.doesNotMatch(source, /\bfile_(push|pull)\b|\bFtJobMint::/, rel);
      }
    }
  }
  for (const dir of ['lib', 'public', 'cron']) walk(dir);
  assert.match(read('portal/lib/job_rt_claim.php'), /file_push[\s\S]{0,220}polling_required/);
  assert.match(read('portal/lib/realtime.php'), /file_push','file_pull'[\s\S]{0,70}'delivered'=>false/);
  assert.match(read('portal/lib/endpoint_shell_alert.php'), /\$viaRealtime[\s\S]{0,180}file_pull[\s\S]{0,130}polling_result_required/);
  const poll = read('portal/public/api/jobs.php');
  const writer = poll.slice(poll.indexOf('endpoint_shell_background_result('), poll.indexOf('$ok=$stmt->execute'));
  assert.match(writer, /in_array\(\$jobType,\['file_push','file_pull'\],true\)[\s\S]{0,100}throw new DesktopRefused/);
});

test('agent routes authenticate, bind tenancy and leave SQL and byte handling to the reviewed library', () => {
  for (const name of ['content', 'upload']) {
    const route = read('portal/public/api/file_transfer_' + name + '.php');
    assert.match(route, /require_agent\(\)/);
    assert.match(route, /tenant_bind\(tenant_of_agent\(/);
    assert.match(route, /ft_hold\(/);
    const pilot = route.indexOf("ft_pilot_allows(tenant_require(),(int)$agent['id'])");
    assert.ok(pilot > route.indexOf('tenant_bind(') && pilot < route.indexOf('ft_hold('), name);
    if (name === 'upload') assert.ok(pilot < route.indexOf('php://input'));
    assert.doesNotMatch(route, /->(?:exec|query|prepare)\s*\(|\b(?:audit|error_log|file_put_contents)\s*\(/);
  }
  const lib = read('portal/lib/file_transfer.php');
  assert.doesNotMatch(lib, /->(?:query|exec)\s*\(/);
  const audit = lib.slice(lib.indexOf('function ft_audit(')).split(/\n\}/)[0];
  assert.match(audit, /mp_audit_write\(/);
  assert.doesNotMatch(audit, /php:\/\/input|\$chunk|\$output|file_get_contents/);
  assert.match(lib, /ft_parse_result\(/);
  assert.match(read('portal/cron/script_run_reconcile.php'), /ft_sweep\(/);
  for (const file of ['file_transfer_test', 'file_transfer_migration_mysql_test', 'file_transfer_mysql_test']) {
    assert.match(read('.github/workflows/ci.yml'), new RegExp('php portal/tests/' + file + '\\.php'));
  }
});
