'use strict';
/**
 * Phase 7 pool-activation runtime guards.
 *
 * These source-connected checks pin the production seams that the hermetic PHP suites exercise in
 * isolation: authentication must validate mode/schema before session mutation, the retired manual
 * tenant doorway must stay absent, and signed provisioning must commit its permanent rollback
 * marker atomically with the registry row.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const between = (source, start, end) => {
  const a = source.indexOf(start);
  assert.ok(a >= 0, `missing start marker: ${start}`);
  const b = source.indexOf(end, a + start.length);
  assert.ok(b > a, `missing end marker after ${start}: ${end}`);
  return source.slice(a, b);
};
const ordered = (source, markers, label) => {
  let cursor = -1;
  for (const marker of markers) {
    const next = source.indexOf(marker, cursor + 1);
    assert.ok(next > cursor, `${label}: expected ${JSON.stringify(marker)} after offset ${cursor}`);
    cursor = next;
  }
};

const TENANCY = read('portal/lib/tenancy.php');
const AUTH = read('portal/lib/auth.php');
const ENROLL = read('portal/public/api/enroll.php');
const TENANTS = read('portal/public/tenants.php');
const SAMPLE = read('portal/config/config.sample.php');
const READINESS = read('portal/lib/tenancy_readiness.php');
const BOOTSTRAP = read('portal/lib/bootstrap.php');

const productionPhp = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
  const absolute = path.join(dir, entry.name);
  if (entry.isDirectory()) {
    if (entry.name === 'tests') return [];
    return productionPhp(absolute);
  }
  return entry.isFile() && entry.name.endsWith('.php') ? [absolute] : [];
});

test('the retired one-slug manual admission doorway cannot return', () => {
  assert.doesNotMatch(TENANCY, /function mp_tenant_admission_(?:slug|allows)\(/);
  assert.doesNotMatch(SAMPLE, /'admission'\s*=>|approved_slug/);
  assert.doesNotMatch(TENANTS, /tenant_create|mp_tenant_create_atomic|name=["']slug["']/);
  assert.match(TENANTS, /signed 8 West ID provisioning endpoint is the sole customer[\s\S]*tenant creation path/i);
});

test('session rehydrate, SSO, local login, and enrollment validate mode before authority changes', () => {
  const current = between(AUTH, 'function current_user()', 'function suite_sso_claims()');
  ordered(current, ['tenant_mode()', 'logout()', 'throw $e', "tenant_resolve_by('user_id'"], 'current_user');

  const sso = between(AUTH, 'function suite_sso_attempt()', 'function require_admin(?string $returnTo = null)');
  ordered(sso, ['$runtimeMode = tenant_mode(', "tenant_resolve_by('suite_subject'", 'session_start_secure()', "$_SESSION['uid']"], 'suite_sso_attempt');

  const local = between(AUTH, 'function login_attempt(', 'function logout()');
  ordered(local, ['$runtimeMode = tenant_mode()', 'tenant_resolve($u, $runtimeMode)', 'session_start_secure()', "$_SESSION['uid']"], 'login_attempt');
  assert.doesNotMatch(local, /TenantContextMissing/);

  const code = ENROLL.replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, '');
  const shape = between(code, 'function mp_enroll_preflight(array $in)', '\n}');
  ordered(shape, ["array_key_exists('rotation_token_sha256', $in)", "preg_match('/^[0-9a-f]{64}$/D', $proposal)",
    "mp_platform_from_os_name($os) !== 'linux'", "json_err('Invalid rotation request', 400)", 'return $proposal;'], 'proposal shape');
  assert.equal(shape.match(/\breturn\b/g)?.length, 1);
  const body = "$in = defined('MP_ENROLL_EXCHANGE_INPUT') ? MP_ENROLL_EXCHANGE_INPUT : read_json_body();";
  ordered(code, [body, '$proposedHash = mp_enroll_preflight($in);', 'tenant_mode()',
    "json_err('Enrollment unavailable', 503)", 'mp_enroll_rotation_agent(db()', "tenant_resolve_by('enrollment_key'"], 'enroll endpoint');
  assert.match(code.slice(code.indexOf(body) + body.length),
    /^\s*\$proposedHash = mp_enroll_preflight\(\$in\);\s*try \{\s*tenant_mode\(\);\s*\} catch \(TenantModeInvalid \$e\) \{\s*json_err\('Enrollment unavailable', 503\);\s*\}/);
  assert.doesNotMatch(code.slice(0, code.indexOf('tenant_mode()')),
    /\b(?:db|tenant_resolve_by|mp_enroll_rotation_agent|mp_rotation_refusals_since|mp_enroll_lock_refusal_address|mp_enroll_address_burst_count|mp_audit_write|audit)\s*\(|->(?:prepare|query|exec)\s*\(/);
});

test('signed provisioning atomically couples tenant creation to its durable receipt', () => {
  const atomic = between(TENANCY, 'function mp_tenant_create_atomic(', 'function mp_tenant_registry_exists(');
  ordered(atomic, [
    '$pdo->beginTransaction()',
    'INSERT INTO tenants',
    '$writeAdmissionMarker($newId, $pdo)',
    '$pdo->commit()',
  ], 'mp_tenant_create_atomic success');
  assert.match(atomic, /catch \(Throwable \$e\)[\s\S]*if \(\$pdo->inTransaction\(\)\) \$pdo->rollBack\(\);[\s\S]*throw \$e;/);

  const PROVISIONING = read('portal/lib/tenant_provisioning.php');
  const provisionStart = PROVISIONING.indexOf('function mp_tenant_provision(');
  assert.ok(provisionStart >= 0, 'signed tenant provisioning function is missing');
  const provision = PROVISIONING.slice(provisionStart);
  ordered(provision, ['mp_tenant_create_atomic(', 'INSERT INTO tenant_provision_requests', '$writeAdmissionAudit('],
    'signed tenant provisioning');
  assert.equal((TENANCY.match(/^function mp_tenant_create_atomic\(/gm) || []).length, 1);
  assert.equal((PROVISIONING.match(/^\s*mp_tenant_create_atomic\(/gm) || []).length, 1,
    'signed provisioning must be the sole runtime caller of atomic tenant creation');
  assert.doesNotMatch(TENANTS, /mp_tenant_create_atomic\(/);
  const runtimeCallers = productionPhp(path.join(REPO_ROOT, 'portal'))
    .filter((file) => /^\s*mp_tenant_create_atomic\(/m.test(fs.readFileSync(file, 'utf8')))
    .map((file) => path.relative(REPO_ROOT, file).replaceAll('\\', '/'));
  assert.deepEqual(runtimeCallers, ['portal/lib/tenant_provisioning.php'],
    'no other page, API, cron, or CLI may create a customer tenant');
});

test('rollback no longer depends on a removable config gate and still honors permanent history', () => {
  const decision = between(READINESS, 'function mp_pool_house_decide(', 'function mp_pool_preflight_decide(');
  assert.doesNotMatch(READINESS, /tenant_admission_disabled|mp_tenant_admission_slug/);
  assert.match(decision, /'no_prior_tenant_admission'\s*=> \(\$snapshot\['tenant_admission_events'\]/);
});

test('the exceptional cross-tenant safety audit is CLI-only, read-only, and has one caller', () => {
  const audit = between(TENANCY, 'function mp_tenant_preflight_global_counts(', 'function mp_tenant_registry_exists(');
  assert.match(audit, /PHP_SAPI !== 'cli'/);
  assert.match(audit, /mp_tenant_preflight_owner_tables\(\)/);
  assert.doesNotMatch(audit, /\b(?:INSERT|UPDATE|DELETE|ALTER|CREATE|DROP|REPLACE|TRUNCATE)\b/i);
  assert.match(READINESS, /\$globalCounts = mp_tenant_preflight_global_counts\(\$pdo\)/);

  const production = [TENANCY, AUTH, ENROLL, TENANTS, READINESS, BOOTSTRAP].join('\n');
  assert.equal((production.match(/mp_tenant_preflight_global_counts\(/g) || []).length, 2,
    'the global audit may appear only at its definition and the readiness collector');
});

test('preflight bootstrap converts check/include failures to fixed catchable output', () => {
  const preflight = between(BOOTSTRAP, 'if ($preflightBootstrap) {', '/** Open a shared PDO connection. */');
  ordered(preflight, ['ob_start()', '$loadedConfig = @include $configPath', 'ob_end_clean()', '$CONFIG = $loadedConfig'], 'preflight config load');
  assert.match(preflight, /catch \(Throwable \$e\)[\s\S]*throw new RuntimeException\('configuration unavailable'\)/);
  assert.match(preflight, /if \(!is_array\(\$loadedConfig\) \|\| \$configOutput !== ''\)[\s\S]*throw new RuntimeException\('configuration unavailable'\)/);
});
