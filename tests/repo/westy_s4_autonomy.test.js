'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname, '../..');
const read = p => fs.readFileSync(path.join(root, p), 'utf8').replace(/\r\n/g, '\n');
const files = dir => fs.readdirSync(path.join(root, dir), { withFileTypes: true }).flatMap(entry =>
  entry.isDirectory() ? files(dir + '/' + entry.name) : [dir + '/' + entry.name]);
const body = (text, name) => text.slice(text.indexOf('function ' + name + '(')).split('\nfunction ')[0];
const autonomy = read('portal/lib/westy_autonomy.php');
const settings = read('portal/lib/client_autonomy.php');
const page = read('portal/public/client_autonomy.php');
const migration = read('portal/db/migrations/2026-11-19_client_autonomy.sql');

test('S4 G1 one decision, fresh effective levels at each execution boundary', () => {
  for (const [file, name] of [['westy_autonomy.php', 'westy_autonomy_gate'], ['westy_repair.php', 'westy_repair_authority'],
    ['automation_dispatch.php', 'automation_dispatch_candidate_scoped']]) {
    assert.match(body(read('portal/lib/' + file), name), /westy_autonomy_effective\(/, name);
  }
  const assignments = files('portal/lib').filter(p => p.endsWith('.php') && /\$base\s*=\s*['"]run['"]/.test(read(p)));
  assert.deepEqual(assignments, ['portal/lib/westy_autonomy.php']);
  assert.equal((autonomy.match(/\$base='run'/g) || []).length, 1);
  const stop = read('portal/lib/westy_stop.php');
  assert.match(body(stop, 'westy_stop_client'), /westy_client_policy_read\(/);
  assert.match(body(autonomy, 'westy_autonomy_effective'), /westy_client_policy_read\(/);
  const prefix = body(stop, 'westy_client_policy_context');
  assert.ok(prefix.indexOf('FROM agents') < prefix.indexOf('FROM westy_diag_sessions'));
  assert.ok(prefix.indexOf('FROM westy_diag_sessions') < prefix.indexOf('FROM users'));
  assert.match(prefix, /FROM users[\s\S]*westy_session_queue_source\([\s\S]*FROM westy_automatic_intake/);
  const reserve = body(read('portal/lib/endpoint_terminal_alert.php'), 'endpoint_terminal_alert_reserve_scoped');
  assert.ok(reserve.indexOf('westy_autonomy_probe_enabled(') < reserve.indexOf("$probe['decision']==='auto'"), 'approved probes also pass the hold check');
  assert.match(body(read('portal/lib/repair_execution.php'), 'repair_execution_session_authorized'), /westy_autonomy_probe_enabled\(\$pdo,\$s,\$probeRow\)/);
  assert.match(body(autonomy, 'westy_autonomy_effective'), /westy_stop_retryable_database_error\(\$e\)\)throw \$e/);
});

test('S4 G2 consent evidence never enters execution decisions', () => {
  const allowed = new Set(['portal/lib/client_autonomy.php', 'portal/public/client_autonomy.php',
    'portal/lib/tenancy.php', 'portal/db/migrations/2026-11-19_client_autonomy.sql']);
  // tenancy.php only registers the tenant-scoped table; it performs no evidence read.
  for (const dir of ['portal/lib', 'portal/public', 'portal/cron', 'portal/db/migrations']) {
    for (const file of files(dir).filter(p => /\.(php|sql)$/.test(p))) {
      if (!allowed.has(file)) assert.doesNotMatch(read(file), /client_autonomy_consents/, file);
    }
  }
  assert.doesNotMatch(read('portal/lib/tenancy.php'), /(?:FROM|JOIN|INTO|UPDATE)\s+client_autonomy_consents/i);
  assert.doesNotMatch(autonomy, /consent_id|client_autonomy_consents/);
});

test('S4 G3 uploads are fingerprinted in place and every mutation has authenticated guards', () => {
  assert.doesNotMatch(settings + page, /move_uploaded_file|innerHTML/);
  for (const literal of ['is_uploaded_file(', 'filesize(', "hash_file('sha256'", '20*1024*1024', 'csrf_check()', 'current_user()',
    'mp_active_tenant_write(', 'is_active=1', 'client_autonomy_revision(']) assert.ok(settings.includes(literal), literal);
  assert.match(body(settings, 'client_autonomy_save_levels'), /client_autonomy_write\(\$pdo,\$client,true/);
  assert.match(page, /e\(\$record\['signer_name'\]\)/);
  assert.match(page, /as SYSTEM/);
});

test('S4 G4 migration has scoped release seeds, additive history and safe MySQL names', () => {
  assert.match(migration, /WHERE t\.id=1 AND t\.slug='8west'/);
  assert.match(migration, /SELECT c\.tenant_id,c\.id,'auto','auto','auto','auto','auto','auto',1,NULL/);
  assert.match(migration, /Release seed: owner decision of 2026-11-18/);
  assert.doesNotMatch(migration, /westy_tenant_policies|westy_tenant_sponsors|IF NOT EXISTS|\bALGORITHM\b|\bLOCK\s*=/i);
  assert.match(migration, /ENUM\('C0','C1','C2-updates','C2','C3','C4'\)/);
  assert.equal((migration.match(/FOREIGN KEY\(tenant_id,client_id\) REFERENCES clients\(tenant_id,id\) ON DELETE RESTRICT/g) || []).length, 2);
  // Reuse the complete reserved-word vocabulary from the S3 guard as data, never eval its code.
  const vocabulary = read('tests/repo/westy_s3_registry.test.js').split('const MYSQL_RESERVED = new Set((')[1].split(".split(' ')")[0];
  const reserved = new Set([...vocabulary.matchAll(/'([^']*)'/g)].map(m => m[1]).join('').split(' '));
  assert.ok(reserved.has('USAGE') && reserved.has('SYSTEM') && reserved.size > 250);
  const names = [];
  const ddl = migration.replace(/--[^\n]*/g, '').split('-- Append')[0];
  for (const match of ddl.matchAll(/(?:CREATE TABLE|ADD COLUMN|MODIFY COLUMN|CONSTRAINT|KEY)\s+(\w+)/g)) names.push(match[1]);
  for (const match of ddl.matchAll(/(?:^|[,\n])\s*(\w+)\s+(?:INT|BIGINT|ENUM|DATETIME|VARCHAR|CHAR|JSON)\b/gm)) names.push(match[1]);
  for (const name of ['level_c4', 'effective_level', 'document_sha256', 'fk_client_autonomy_policies_client_id']) assert.ok(names.includes(name), name);
  assert.deepEqual(names.filter(n => reserved.has(n.toUpperCase())), []);
  assert.doesNotMatch(migration, /DROP TRIGGER|UPDATE ai_actions|DELETE FROM ai_actions/i);
});

test('S4 G5 execution class comes from exact server identity or recipe code', () => {
  assert.match(body(autonomy, 'westy_autonomy_class'), /westy_autonomy_identity\(\$script,\$stage\)/);
  assert.match(body(autonomy, 'westy_autonomy_class'), /\$identity===null\?'C4'/);
  const staff = read('portal/lib/ai_staff.php');
  const classify = body(staff, 'ai_staff_execution_class');
  assert.doesNotMatch(classify, /SELECT action_class|FROM ai_actions|\$_(?:POST|GET)|read_json_body/);
  assert.match(classify, /westy_autonomy_class\(/);
  assert.match(body(staff, 'ai_staff_execution_recipe'), /hash_equals\(\$entry\['body'\],\$payload\)/);
  for (const file of ['westy_autonomy.php', 'repair_recipes.php', 'westy_repair.php', 'endpoint_terminal_alert.php', 'automation_dispatch.php']) {
    assert.doesNotMatch(read('portal/lib/' + file), /\$_(?:POST|GET|REQUEST)\s*\[\s*['"](?:action_class|effective_level|automatic)['"]|\$(?:payload|reply|response|decoded)\s*\[\s*['"]action_class['"]/, file);
  }
  assert.match(body(staff, 'ai_staff_execution_event'), /\$r\['effective_level'\]=\$effective\['level'\];\$r\['client_policy_rev'\]=\$effective\['client_revision'\]/);
});

test('S4 G6 the existing isolation pin is unchanged and S4 scenarios are registered', () => {
  const pin = 'tests/repo/phase6_1c_isolation.test.js';
  // The isolation guard allows the lan_install and file transfer jobs ENUM migrations.
  // It pins all 30 Windows agent 1.33.10 baseline capabilities, including file_transfer and frontera_support_v1.
  // Also pins the exact queue exclusion and its two synthetic jobs.
<<<<<<< HEAD
  // Now allows the computer_rename ENUM migration and pins build 1.36.0 with 30 baseline capabilities.
  assert.equal(crypto.createHash('sha256').update(read(pin)).digest('hex'), '38c8073613333c08a7c12bb75093dab201fa0e1cf2f48e424bfe2db756479620');
=======
  assert.equal(crypto.createHash('sha256').update(read(pin)).digest('hex'), 'ebaed899277e7bec4a6665e1b7f189e28142d38a2a6ac44d0b8b2d18b836e108');
>>>>>>> claude/frontera-140s-agent-78442df3
  const ci = read('.github/workflows/ci.yml');
  assert.match(ci, /php portal\/tests\/westy_autonomy_s4_test\.php/);
  assert.match(ci, /for desktop_suite in [^\n]*westy_autonomy_s4_mysql_test/);
  const mysql = read('portal/tests/westy_autonomy_s4_mysql_test.php');
  assert.match(mysql, /require_once \$root\.'\/lib\/client_autonomy\.php'/);
  for (let n = 19; n <= 28; n++) assert.ok(mysql.includes('T' + n), 'T' + n);
  assert.match(read('portal/lib/ai_staff.php'), /phase='delivered' AND action_class<>'C0'/);
});

test('S4 G7 the owner approval binds both pinned unattended reviewer texts', () => {
  const policy = read('portal/lib/endpoint_terminal_policy.php');
  const material = body(read('portal/lib/ai.php'), 'ai_assistant_material');
  assert.match(material, /ENDPOINT_TERMINAL_REVIEW_PROMPT/);
  assert.match(material, /\bENDPOINT_TERMINAL_AUTO_REVIEW_PROMPT\b/);
  assert.match(material, /\bENDPOINT_TERMINAL_AUTO_SCOPE\b/);
  const prompt = /^const ENDPOINT_TERMINAL_AUTO_REVIEW_PROMPT=<<<'PROMPT'\n([\s\S]*?)\nPROMPT;$/m.exec(policy);
  const scope = /^const ENDPOINT_TERMINAL_AUTO_SCOPE=<<<'SCOPE'\n([^\n]+)\nSCOPE;$/m.exec(policy);
  assert.ok(prompt && scope, 'both complete literal values exist');
  const sha = value => crypto.createHash('sha256').update(value, 'utf8').digest('hex');
  assert.equal(sha(prompt[1]), '6208729e799139680e657e555c96db9558ca4c889d10b34443fc126ca2ab1f79');
  assert.equal(sha(scope[1]), 'eaccfc07da9dddd5d289ec586cf002fc73c0b7fdee388108ecfdbe34ab0e0cfe');
});

test('S4 G8 only automatic staff rules accept hold, and only the exact install can run on hold', () => {
  const policy = read('portal/lib/endpoint_terminal_policy.php');
  const review = body(policy, 'endpoint_terminal_review');
  const shape = body(policy, 'endpoint_terminal_review_shape');
  assert.match(body(policy, 'endpoint_terminal_review_decisions'),
    /return \$autoRules\?\['ordinary','approval','refuse','hold'\]:\['ordinary','approval','refuse'\];/);
  assert.match(review, /\$decisions=endpoint_terminal_review_decisions\(\$autoRules\)/);
  assert.match(review, /'enum'=>\$decisions/);
  assert.match(review, /!in_array\(\$data\['decision'\],\$decisions,true\)/);
  assert.match(shape, /\$autoRules=\$staff&&\(\$review\['rules'\]\?\?null\)==='auto';\s*if\(\$autoRules\)\$keys\[\]='rules';/);
  assert.match(shape, /endpoint_terminal_keys\(\$review,\$keys\)&&in_array\(\$review\['decision'\],endpoint_terminal_review_decisions\(\$autoRules\),true\)/);
  assert.match(body(read('portal/lib/endpoint_terminal_alert.php'), 'endpoint_terminal_alert_probe'), /!endpoint_terminal_review_shape\(\$saved\['review'\],true\)/);
  assert.match(body(read('portal/lib/endpoint_terminal.php'), 'endpoint_terminal_metadata'), /!endpoint_terminal_review_shape\(\$meta\['review'\],\$meta\['authority_kind'\]==='staff',true\)/);
  const decision = body(autonomy, 'westy_autonomy_decision');
  assert.match(decision, /if\(\$identity===null\)\{\s*\$allowed=\$autoRules&&\$available===true&&in_array\(\$verdict,\['ordinary','approval'\],true\);/);
  assert.match(decision, /if\(\$verdict==='refuse'\|\|\$level==='off'\)return 'refuse';[\s\S]*?elseif\(\$review===null\|\|\$identity\['class'\]==='C2-updates'\)\{\s*(?:\/\/[^\n]*\n\s*)?\$allowed=true;/);
  assert.match(decision, /elseif\(\$available===true\)\{\s*\$allowed=\$autoRules\?in_array\(\$verdict,\['ordinary','approval'\],true\)\s*:!array_key_exists\('rules',\$review\)&&\$verdict==='ordinary';/);
  assert.match(decision, /\$base='prompt';[\s\S]*?if\(\$allowed&&\$automaticDiagnostics[\s\S]*?\$base='run';/);
  assert.match(decision, /if\(\$level==='auto_notify'\)\$base=westy_autonomy_review_gate\(\$base,\$review\);/);
  assert.match(body(autonomy, 'westy_autonomy_review_gate'), /==='ordinary'&&[\s\S]*?\?'run':'prompt'/);
});

test('S4 G9 only a server-recorded automatic queue can raise the session base to auto', () => {
  const stop = read('portal/lib/westy_stop.php');
  const source = body(stop, 'westy_session_queue_source');
  assert.match(source, /\$item=westy_queue_item_for_session\(\$pdo,\$sid\);\s*if\(\$item\)\{\s*\$queue=westy_queue_get\(\$pdo,\$item\['queue_id'\]\)/);
  assert.match(source, /if\(\$queue===null\)return null;\s*if\(\(int\)\$queue\['tenant_id'\]!==tenant_require\(\)\)return 'unavailable';\s*\$source=westy_queue_is_automatic\(\$pdo,\$queue\['id'\]\)\?'automatic_queue':'personal';\s*return \(int\)\$queue\['user_id'\]===\(int\)\$session\['user_id'\]\?\$source:'unavailable';/);
  assert.equal((source.match(/'automatic_queue'/g) || []).length, 1);
  const prefix = body(stop, 'westy_client_policy_context');
  assert.match(prefix, /\$source=null;[\s\S]*\$source=westy_session_queue_source\(\$pdo,\$session\);/);
  assert.deepEqual([...prefix.matchAll(/\$source\s*=(?!=)\s*([^;]+);/g)].map(match => match[1]),
    ['null', 'westy_session_queue_source($pdo,$session)', 'westy_autonomy_unqueued_source($pdo,$session)', 'null']);
  assert.doesNotMatch(body(autonomy, 'westy_autonomy_unqueued_source'), /automatic_queue/);
  assert.match(prefix, /return \['client_id'=>\$client,'source'=>\$source\];/);
  assert.match(body(stop, 'westy_client_policy_read'), /\$context=westy_client_policy_context\([^)]+\);\s*return westy_client_policy_row\([^;]+\)\+\$context;/);
  const effective = body(autonomy, 'westy_autonomy_effective');
  assert.match(effective, /\$read=westy_client_policy_read\(\$pdo,\$session,true\)/);
  assert.match(effective, /if\(westy_autonomy_level_for_source\(\$pdo,\$session,\$read\['source'\]\)==='auto'\)\{\s*\$result\['limits'\]\['base'\]=\$read\['source'\]==='automatic_queue'\?'auto':'auto_notify';\s*\}/);
  assert.equal((effective.match(/\['base'\]\s*=/g) || []).length, 2);
  assert.match(effective, /\$result\['limits'\]\['base'\]='propose';/);
  assert.doesNotMatch(effective, /westy_(?:queue_|autonomy_unattended\(|session_queue_source\()/);

  const insertsOrigin = /\b(?:INSERT(?:\s+(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE))*|REPLACE)\s+(?:INTO\s+)?`?westy_automatic_queue_origins\b/i;
  const writers = files('portal').filter(file => /\.(?:php|sql)$/i.test(file)
    && !/^portal\/(?:tests|config)\//.test(file) && insertsOrigin.test(read(file)));
  assert.deepEqual(writers.sort(), ['portal/lib/westy_automatic_queue.php', 'portal/lib/westy_workflow_continuation.php']);
});
