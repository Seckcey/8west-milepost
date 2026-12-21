'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname, '../..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const staff = read('portal/lib/ai_staff.php');
const migration = read('portal/db/migrations/2026-11-18_ai_staff_registry.sql');
const targets = 'westy_alert_workflows|westy_diag_sessions|repair_executions|westy_repair_attempts|automation_runs|jobs|endpoint_shell_actions|audit_log';
function files(dir) {
  return fs.readdirSync(path.join(root, dir), { withFileTypes: true }).flatMap(e => {
    if (['tests', 'vendor', 'config', 'node_modules'].includes(e.name)) return [];
    const f = dir + '/' + e.name;
    return e.isDirectory() ? files(f) : f.endsWith('.php') ? [f] : [];
  });
}
function writers(sources) {
  const sites = {};
  for (const [file, source] of Object.entries(sources)) {
    for (const match of source.matchAll(new RegExp('INSERT\\s+INTO\\s+(' + targets + ')\\b', 'gi'))) {
      const key = file + ':' + match[1].toLowerCase(); sites[key] = (sites[key] || 0) + 1;
    }
  }
  return sites;
}
const decisions = {
  'portal/lib/automation_dispatch.php:automation_runs': 2,
  'portal/lib/bootstrap.php:audit_log': 3, // upgraded seam + two pre-migration compatibility shapes
  'portal/lib/endpoint_shell.php:endpoint_shell_actions': 1, // human outside scope
  'portal/lib/endpoint_shell_alert.php:endpoint_shell_actions': 1,
  'portal/lib/endpoint_terminal.php:endpoint_shell_actions': 1,
  'portal/lib/jobs.php:jobs': 1,
  'portal/lib/repair_execution.php:repair_executions': 1,
  'portal/lib/script_run_admission.php:repair_executions': 1, // saved-script human path; AI linked mint refused
  'portal/lib/westy_diag.php:westy_diag_sessions': 1,
  'portal/lib/westy_repair.php:westy_repair_attempts': 2,
  'portal/lib/westy_workflow.php:westy_alert_workflows': 1,
};
test('S3 T31 every INSERT site has an explicit stamp decision, including audit fallbacks', () => {
  const sources = Object.fromEntries(files('portal').map(f => [f, read(f)]));
  assert.deepEqual(writers(sources), decisions);
  assert.notDeepEqual(writers({ ...sources, 'portal/lib/new_writer.php': 'INSERT INTO jobs (id) VALUES (?)' }), decisions,
    'the inventory must detect an added writer');
  for (const [site, count] of Object.entries(decisions)) {
    const [file, table] = site.split(':');
    if (['audit_log', 'jobs'].includes(table) || file.endsWith('script_run_admission.php')) continue;
    const calls = read(file).match(new RegExp('ai_staff_insert\\(\\$pdo,\\s*[\'\"]INSERT INTO ' + table + '\\b', 'g')) || [];
    assert.equal(calls.length, count, site + ' all INSERTs use the seam');
  }
  assert.match(staff, /array_key_exists\('tenant_id',\$bindings\)/);
  assert.match(staff, /\$frame\['pdo'\]!==\$pdo/);
  assert.match(staff, /finally\{array_pop\(\$GLOBALS\['ai_staff_actor_stack'\]\);\}/);
});
test('S3 T24/T29 migration is additive, append-only, and never fabricates human approval', () => {
  assert.equal((migration.match(/CREATE TABLE ai_/g) || []).length, 5);
  assert.equal((migration.match(/CREATE TRIGGER .* SIGNAL SQLSTATE '45000'/g) || []).length, 4);
  // Eight additive column statements, no hard-coded algorithm or lock, and no backfill of a large table.
  assert.equal((migration.match(/^ALTER TABLE \w+ ADD COLUMN /gm) || []).length, 8);
  assert.doesNotMatch(migration, /ALGORITHM\s*=|LOCK\s*=|UPDATE\s+audit_log/i);
  assert.match(migration, /ADD COLUMN actor_type ENUM\('user','ai_staff','service','system'\) NULL,/);
  assert.doesNotMatch(migration, /DELIMITER|ADD COLUMN IF NOT EXISTS|westy_tenant_sponsors|UPDATE jobs|ALTER TABLE jobs[^;]*FOREIGN KEY/i);
  assert.match(migration, /WHERE t.id=1 AND t.slug='8west'/);
  assert.match(migration, /m.id,'created',NULL/);
  assert.match(migration, /r.role_key,':1'\),NULL/);
  for (const [file, hash] of Object.entries({
    // The isolation guard allows the lan_install and file transfer jobs ENUM migrations.
    // It pins all 30 Windows agent 1.33.10 baseline capabilities, including file_transfer and frontera_support_v1.
    // Also pins the exact queue exclusion and its two synthetic jobs.
<<<<<<< HEAD
    // Now allows the computer_rename ENUM migration and pins build 1.36.0 with 30 baseline capabilities.
    'tests/repo/phase6_1c_isolation.test.js': '38c8073613333c08a7c12bb75093dab201fa0e1cf2f48e424bfe2db756479620',
=======
    'tests/repo/phase6_1c_isolation.test.js': 'ebaed899277e7bec4a6665e1b7f189e28142d38a2a6ac44d0b8b2d18b836e108',
>>>>>>> claude/frontera-140s-agent-78442df3
    'tests/repo/phase6_1c_jobs_enum.test.js': 'cd5ade135e7104a376ccce636d6d89aed90ed1a3e6690fc6a96a090ad385f672',
    'tests/repo/westy_s0_fence.test.js': 'e896b040c757c320c9f174e26d82340b87391840c08022eb19238b8ff64e4a24',
    'tests/repo/westy_s1_fence.test.js': '2a99a3216641d3bb848132f3d60a0036f5c5eb421ac45376b3084d50138a53b9',
  // Hashed with LF line endings, as git stores them: a Windows checkout must not change the pin.
  })) assert.equal(crypto.createHash('sha256').update(read(file).replace(/\r\n/g, '\n')).digest('hex'), hash, file);
});
test('S3 T27/T28 fixtures use the migrated roster and every catch preserves retryable errors', () => {
  assert.match(read('portal/tests/repair_execution_mysql_test.php'), /s3_fixture_install\(\$p\)/);
  assert.match(read('portal/tests/westy_s3_fixture.php'), /2026-11-18_ai_staff_registry.sql/);
  for (const name of ['ai_staff_test', 'ai_staff_settings_test', 'ai_staff_mysql_test', 'ai_staff_migration_mysql_test']) assert.ok(read('.github/workflows/ci.yml').includes(name));
  const catches = [...staff.matchAll(/catch\((?:Throwable|PDOException) \$e\)\{/g)];
  assert.ok(catches.length >= 8);
  for (const match of catches) {
    const body = staff.slice(match.index, match.index + 350);
    assert.match(body, /westy_stop_retryable_database_error\(\$e\).*throw \$e|rollBack\(\);throw \$e;/s);
  }
  for (const name of ['westy_alert_queue.php', 'repair_execution.php', 'westy_automatic_queue.php']) {
    const source = read('portal/lib/' + name);
    assert.doesNotMatch(source.slice(0, source.indexOf('function ')), /require[^;]*ai_staff/);
  }
});
test('S3 T30 staff job allowlist pins the single argument-free Mac diagnostic', () => {
  const jobs = read('portal/lib/jobs.php');
  assert.match(jobs, /\$macServices\s*=\s*\$jobType\s*===\s*'macos_operation'\s*&&\s*\$payload\s*===\s*MP_NATIVE_MAC_SERVICES_PAYLOAD\s*&&\s*!array_key_exists\('script_run_id',\s*\$opts\);/);
  assert.match(read('portal/lib/native_contract.php'), /const MP_NATIVE_MAC_SERVICES_PAYLOAD = '\{"schema":"milepost\.native_job\.v1","operation":"services","args":\{\},"timeout_seconds":30\}';/);
  assert.match(jobs, /if\s*\(\(!in_array\(\$jobType,\s*\['powershell',\s*'cmd'\],\s*true\)\s*&&\s*!\$macServices\)\s*\|\|\s*isset\(\$opts\['script_run_id'\]\)\)\s*throw new AiStaffRefused\('ai_job_type'\)/);
  // The staff library names no isolation job at all; the closed allowlist above is the only way in.
  assert.doesNotMatch(staff, /isolat/i);
  assert.match(jobs, /\$cols\[\]='created_by_ai_staff_id'/);
  assert.match(read('portal/tests/ai_staff_mysql_test.php'), /T30 authorized human job type positive control/);
});
test('S3 T3/T9/T23 executable proof keeps unfiltered identities and escaped settings', () => {
  const suite = read('portal/tests/ai_staff_mysql_test.php');
  assert.match(suite, /T3 assertion is isolated from the queue Stop fence/);
  for (const proof of ['T32 no roster: the claim is refused, not thrown', 'T33 the intake Stop names the administrator who pressed Stop', 'T34 a held queue marks nothing attempted']) assert.ok(suite.includes(proof), proof);
  for (const name of targets.split('|').filter(n => n !== 'audit_log')) assert.ok(suite.includes("'" + name + "'"), name);
  assert.match(suite, /SELECT \* FROM audit_log WHERE id>/);
  assert.match(suite, /T9 every audit row identifies actor and responsible human/);
  const page = read('portal/public/westy_settings.php');
  assert.match(page, /e\(\$member\['display_name'\]\)/);
  assert.match(page, /e\(\(string\)\(\$member\['stopped_name'\]/);
  assert.match(page, /csrf_token\(\)/);
  assert.match(read('portal/tests/ai_staff_settings_test.php'), /T23 actual page escapes the member display name/);
  assert.ok(page.indexOf('ai_staff_settings_post(db())') < page.indexOf("diag_lock(db(),'queue')"),
    'role Stop commits independently of the queue advisory lock');
  assert.match(read('portal/lib/westy_diag_driver.php'), /ai_staff_complete\(\$pdo,'planner'/);
  assert.match(read('portal/lib/endpoint_terminal_policy.php'), /ai_staff_complete\(db\(\),'reviewer'/);
});
// MySQL 8.0 reserved words. SQLite accepts most of them, so the hermetic suites cannot catch one.
const MYSQL_RESERVED = new Set(('ACCESSIBLE ADD ALL ALTER ANALYZE AND AS ASC ASENSITIVE BEFORE BETWEEN BIGINT BINARY BLOB BOTH BY CALL CASCADE CASE CHANGE CHAR '
  + 'CHARACTER CHECK COLLATE COLUMN CONDITION CONSTRAINT CONTINUE CONVERT CREATE CROSS CUBE CUME_DIST CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP '
  + 'CURRENT_USER CURSOR DATABASE DATABASES DAY_HOUR DAY_MICROSECOND DAY_MINUTE DAY_SECOND DEC DECIMAL DECLARE DEFAULT DELAYED DELETE DENSE_RANK DESC '
  + 'DESCRIBE DETERMINISTIC DISTINCT DISTINCTROW DIV DOUBLE DROP DUAL EACH ELSE ELSEIF EMPTY ENCLOSED ESCAPED EXCEPT EXISTS EXIT EXPLAIN FALSE FETCH '
  + 'FIRST_VALUE FLOAT FLOAT4 FLOAT8 FOR FORCE FOREIGN FROM FULLTEXT FUNCTION GENERATED GET GRANT GROUP GROUPING GROUPS HAVING HIGH_PRIORITY '
  + 'HOUR_MICROSECOND HOUR_MINUTE HOUR_SECOND IF IGNORE IN INDEX INFILE INNER INOUT INSENSITIVE INSERT INT INT1 INT2 INT3 INT4 INT8 INTEGER INTERSECT '
  + 'INTERVAL INTO IO_AFTER_GTIDS IO_BEFORE_GTIDS IS ITERATE JOIN JSON_TABLE KEY KEYS KILL LAG LAST_VALUE LATERAL LEAD LEADING LEAVE LEFT LIKE LIMIT '
  + 'LINEAR LINES LOAD LOCALTIME LOCALTIMESTAMP LOCK LONG LONGBLOB LONGTEXT LOOP LOW_PRIORITY MASTER_BIND MASTER_SSL_VERIFY_SERVER_CERT MATCH MAXVALUE '
  + 'MEDIUMBLOB MEDIUMINT MEDIUMTEXT MIDDLEINT MINUTE_MICROSECOND MINUTE_SECOND MOD MODIFIES NATURAL NOT NO_WRITE_TO_BINLOG NTH_VALUE NTILE NULL NUMERIC '
  + 'OF ON OPTIMIZE OPTIMIZER_COSTS OPTION OPTIONALLY OR ORDER OUT OUTER OUTFILE OVER PARTITION PERCENT_RANK PRECISION PRIMARY PROCEDURE PURGE RANGE '
  + 'RANK READ READS READ_WRITE REAL RECURSIVE REFERENCES REGEXP RELEASE RENAME REPEAT REPLACE REQUIRE RESIGNAL RESTRICT RETURN REVOKE RIGHT RLIKE ROW '
  + 'ROWS ROW_NUMBER SCHEMA SCHEMAS SECOND_MICROSECOND SELECT SENSITIVE SEPARATOR SET SHOW SIGNAL SMALLINT SPATIAL SPECIFIC SQL SQLEXCEPTION SQLSTATE '
  + 'SQLWARNING SQL_BIG_RESULT SQL_CALC_FOUND_ROWS SQL_SMALL_RESULT SSL STARTING STORED STRAIGHT_JOIN SYSTEM TABLE TERMINATED THEN TINYBLOB TINYINT '
  + 'TINYTEXT TO TRAILING TRIGGER TRUE UNDO UNION UNIQUE UNLOCK UNSIGNED UPDATE USAGE USE USING UTC_DATE UTC_TIME UTC_TIMESTAMP VALUES VARBINARY VARCHAR '
  + 'VARCHARACTER VARYING VIRTUAL WHEN WHERE WHILE WINDOW WITH WRITE XOR YEAR_MONTH ZEROFILL').split(' '));
/** Every table, column, index and trigger name a migration creates. */
function migrationNames(sql) {
  const names = [];
  const clean = sql.replace(/--[^\n]*/g, '');
  for (const table of clean.matchAll(/CREATE TABLE (\w+)\s*\(([\s\S]*?)\)\s*ENGINE=/g)) {
    names.push(table[1]);
    let depth = 0, part = '';
    const parts = [];
    for (const ch of table[2]) {
      if (ch === '(') depth++;
      if (ch === ')') depth--;
      if (ch === ',' && depth === 0) { parts.push(part); part = ''; } else part += ch;
    }
    parts.push(part);
    for (const definition of parts) {
      const word = definition.trim().match(/^(?:(?:PRIMARY KEY|UNIQUE KEY|KEY|CONSTRAINT)\s*)?(\w+)?/i);
      if (/^PRIMARY KEY/i.test(definition.trim())) continue;
      if (word && word[1]) names.push(word[1]);
    }
  }
  for (const added of clean.matchAll(/ADD (?:COLUMN|INDEX) (\w+)/g)) names.push(added[1]);
  for (const trigger of clean.matchAll(/CREATE TRIGGER (\w+)/g)) names.push(trigger[1]);
  return names;
}
test('S3 migration names nothing after a MySQL 8.0 reserved word', () => {
  const names = migrationNames(migration);
  // Non-vacuous: the parser sees the tables, their columns, the added columns and the triggers.
  for (const expected of ['ai_spend_ledger', 'usage_json', 'reserve_micro_usd', 'role_key', 'phase', 'actor_type', 'created_by_ai_staff_id', 'ix_audit_actor', 'ai_actions_no_update', 'fk_ai_staff_caps_tenant_id']) {
    assert.ok(names.includes(expected), 'the parser must see ' + expected);
  }
  assert.ok(names.length >= 85, 'every created name is read, found ' + names.length);
  assert.deepEqual(names.filter(name => MYSQL_RESERVED.has(name.toUpperCase())), []);
  // The check catches the word that was there: `usage` parses on SQLite and fails on MySQL.
  const broken = migrationNames(migration.replace(' usage_json JSON NULL', ' usage JSON NULL'));
  assert.deepEqual(broken.filter(name => MYSQL_RESERVED.has(name.toUpperCase())), ['usage']);
  assert.doesNotMatch(staff, /[ ,(]usage\s*(=\?|IS NULL)/, 'the settlement writes usage_json');
});
test('S3 agent-facing receipt entry never throws for a missing roster or session', () => {
  const body = staff.slice(staff.indexOf('function ai_staff_receipt_scope('), staff.indexOf('function ai_staff_settle_job('));
  assert.doesNotMatch(body, /throw /, 'a claim or a result must reach its own refusal or record, not an exception');
  assert.match(body, /try\{\$actor=ai_staff_actor_for_session\(\$pdo,\$s\);\}catch\(AiStaffRefused\)\{\$actor=null;\}/);
  // The delivery refusal that makes running unscoped safe is still there, and still fails closed.
  const claim = staff.slice(staff.indexOf('function ai_staff_claim_check('), staff.indexOf('function ai_staff_usd_to_micro('));
  assert.match(claim, /\$actor=ai_staff_actor_for_session\(\$pdo,\$s,true\);/);
  assert.match(claim, /return \$e instanceof AiStaffRefused\?\$e->getMessage\(\):'ai_spend_unavailable';/);
  // A delivered receipt is never counted against its own recheck on the native route.
  assert.match(claim, /phase='delivered' AND action_class<>'C0' AND created_at>=\? AND \(job_id IS NULL OR job_id<>\?\)/);
  assert.doesNotMatch(claim, /created_at>=\? AND job_id<>\?/, 'a delivered row with no job id must still be counted');
  assert.match(claim, /\[tenant_require\(\),\$day,\(int\)\$r\['job_id'\]\]/);
});
test('S3 the queue Stop after a role Stop is recorded for the person who stopped the role', () => {
  const body = staff.slice(staff.indexOf('function ai_staff_retry_queue_stop('), staff.indexOf('function ai_staff_intake_allowed('));
  assert.match(body, /empty\(\$member\['stopped_by'\]\)\)return;/);
  assert.match(body, /westy_queue_control\(\$pdo,\$q\['id'\],\(int\)\$by\['id'\],\(string\)\$by\['role'\],'stop'\);/);
  assert.doesNotMatch(body, /\$q\['user_id'\]|'admin'|ai_staff_scope/, 'never the queue owner, a borrowed role, or an AI identity');
});
