'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = file => fs.readFileSync(path.join(__dirname, '../..', file), 'utf8')
  .replace(/\r/g, '').replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, '');
const enroll = read('portal/public/api/enroll.php');

test('refusals use the original bearer proof and proposals lock before the transaction', () => {
  assert.match(enroll, /\$rotation = null;\s*try \{\s*\$rotation = mp_enroll_rotation_agent\(db\(\), \$uid, bearer_token\(\)\);/);
  assert.match(enroll, /mp_audit_write\(db\(\), null, null, null, 'enroll', 'rejected ' \. \$code, \$ip\)/);
  const proof = enroll.indexOf('$rotation = mp_enroll_rotation_agent($pdo, $uid, $bearer, $tenantId)');
  const claim = enroll.indexOf("GET_LOCK(SHA2(CONCAT(DATABASE(), '/enroll-rotation/', ?), 256)");
  assert.ok(proof > enroll.indexOf("tenant_resolve_by('enrollment_key'") && claim > proof
    && claim < enroll.indexOf('$pdo->beginTransaction()'));
});

test('a rotation proposal cannot fall through to ordinary enrollment or the credential recorder', () => {
  const field = enroll.indexOf("array_key_exists('rotation_token_sha256', $in)");
  assert.ok(field > 0 && field < enroll.indexOf('tenant_mode()'));
  assert.match(enroll, /\$proposedHash = mp_enroll_preflight\(\$in\);/);
  assert.equal(enroll.match(/\$proposedHash\s*=(?!=)/g)?.length, 1);
  assert.match(read('portal/lib/enroll_exchange.php'), /property_exists\(\$object, 'rotation_token_sha256'\)[\s\S]*?'status'=>400/);
  const branch = enroll.indexOf('if ($proposedHash === null) {', enroll.indexOf('mp_cp_enrollment_guard('));
  const end = enroll.indexOf('if ($existing) {', branch);
  assert.ok(branch > 0 && end > branch);
  const gate = enroll.slice(branch, end);
  assert.match(gate, /mp_agent_uid_lock\(\$pdo, \$uid\)[\s\S]*?\n    \} else \{/);
  assert.match(gate, /if \(\$rotation === null\) throw [^;]+;[\s\S]*?WHERE agent_uid=\? AND id=\? AND tenant_id=\? AND client_id=\? AND is_archived=0 FOR UPDATE/);
  assert.match(gate, /mp_agent_platform\(\$row\) !== 'linux' \|\| !hash_equals\(\$stored, hash\('sha256', \$bearer\)\)\s+\|\| mp_agent_token_hash_in_use\(/);
  assert.match(gate, /mp_agent_token_hash_in_use\([\s\S]*?hash_equals\(\$stored, \$proposedHash\)[\s\S]*?\$pdo->commit\(\)[\s\S]*?json_out\(\[[^;]*'rotation' => \$result[^;]*\]\);\s*\}\s*$/);
  const writes = [...enroll.matchAll(/\b(?:INSERT\s+INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+agents\b/gi)];
  assert.equal(writes.length, 3);
  assert.ok(writes[0].index > branch && writes[0].index < end && writes[1].index > end && writes[2].index > end);
  assert.match(gate, /UPDATE agents SET auth_token_hash=\?, agent_version=\?, capabilities_json=\?\s+WHERE id=\? AND tenant_id=\? AND is_archived=0 AND auth_token_hash=\?'/);
  assert.doesNotMatch(gate, /mp_ec_record|mp_enroll_clear_refusal|mp_cp_enrollment_consume/);
});

test('the cross-tenant collision check returns only existence and includes archived rows', () => {
  const tenancy = read('portal/lib/tenancy.php');
  const check = tenancy.match(/function mp_agent_token_hash_in_use\([^]*?\n\}/)?.[0] ?? '';
  assert.match(check, /: bool\s*\{/);
  assert.match(check, /SELECT 1 FROM agents WHERE auth_token_hash = \? AND id <> \? LIMIT 1'/);
  assert.doesNotMatch(check, /is_archived|fetchAll|error_log|audit\(/);
});
