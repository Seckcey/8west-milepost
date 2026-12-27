'use strict';

/**
 * Self-Healing v2 Slice 1 repository guard. Repository-only and test-only: no DB, agent, job, network,
 * migration, deployment, approval, or activation is performed here.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

function readN(rel) {
  return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
}

function phpFunction(src, name) {
  const start = src.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name}() must exist`);
  const end = src.indexOf('\n}\n', start);
  assert.ok(end > start, `${name}() must have a standalone closing brace`);
  return src.slice(start, end + 3);
}

function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/[^\n]*/g, '$1');
}

const LIB = readN('portal/lib/automation.php');
const APPROVAL_LIB = readN('portal/lib/automation_approval.php');
const RUNNER = readN('portal/cron/automation_run.php') + '\n' + readN('portal/lib/automation_dispatch.php');
assert.match(readN('portal/cron/automation_run.php'), /automation_dispatch_candidate\(\$aid, \$al\)/);
const VERIFIER = readN('portal/cron/automation_verify.php');
const HUB = readN('portal/public/automation.php');
const APPROVALS = readN('portal/public/automation_approvals.php');
const AGENT_RESULTS = readN('portal/public/api/jobs.php');
const REALTIME_RESULTS = readN('portal/public/api/svc/job_result.php');
const JOBS_LIB = readN('portal/lib/jobs.php');
const SCRIPTS_LIB = readN('portal/lib/scripts.php');
const MIGRATION = readN('portal/db/migrations/2026-08-21_self_healing_v2.sql');
const ALERT_ACTION = readN('portal/public/alerts_action.php');
const ALERT_LIB = readN('portal/lib/alerts.php');
const POLICY_LIB = readN('portal/lib/policy.php');
const POLICY_ADMIN = readN('portal/lib/policy_admin.php');
const POLICIES_PAGE = readN('portal/public/policies.php');
const PATCH_ACTION = readN('portal/public/patches_action.php');

test('v2 saves are forced Off and derive immutable limits from the locked catalog script', () => {
  const fn = phpFunction(LIB, 'automation_v2_save_locked');
  assert.match(phpFunction(LIB, 'automation_v2_save'), /automation_save_transaction\([^;]*automation_v2_save_locked/s);
  const parentLock = fn.indexOf('SELECT id, is_enabled FROM automations WHERE id=? AND tenant_id=? FOR UPDATE');
  const scriptLock = fn.indexOf('SELECT * FROM scripts WHERE id=? AND tenant_id=? FOR UPDATE');
  assert.ok(parentLock >= 0 && scriptLock > parentLock,
    'existing v2 saves must lock parent then an exact tenant-owned script copy before writing');
  assert.match(fn, /\$cooldown\s*=\s*\(int\)\$profile\['cooldown_min'\]/);
  assert.match(fn, /\$maxPerDay\s*=\s*\(int\)\$profile\['max_per_day'\]/);
  assert.ok(!/\$in\[['"](?:cooldown_min|max_per_day)['"]\]/.test(fn),
    'crafted POST safety limits must not drive a v2 save');
  assert.match(fn, /is_enabled,created_by\) VALUES \(\?,\?,\?,\?,\?,\?,\?,\?,\?,0,\?\)/,
    'new v2 rows must be inserted Off as a SQL literal');
  assert.match(fn, /self_healing_v2_profile_bind\(\$id, \$profile, \$rule\)/);
  assert.match(fn, /self_healing_v2_policy_save\(\$pdo, \$id, \$bound\['policy'\]\)/);
});

test('persisted mode routing is race-safe and never downgrades a v2 row', () => {
  const route = phpFunction(LIB, 'automation_save_routed');
  const fn = phpFunction(LIB, 'automation_legacy_edit_locked');
  const parentLock = fn.indexOf('SELECT id FROM automations WHERE id=? AND tenant_id=? FOR UPDATE');
  const policyRead = fn.indexOf('self_healing_v2_policy_fetch($pdo, $id)');
  const legacyWrite = fn.indexOf('automation_save($in, $uid)', policyRead);
  assert.match(route, /if \(\$requested === 'v2'\)[\s\S]*return automation_v2_save\(\$in, \$uid\);/);
  assert.ok(parentLock >= 0 && policyRead > parentLock && legacyWrite > policyRead,
    'legacy edit must lock the parent, check persisted policy, then use the unchanged writer in one transaction');
  assert.match(fn, /cannot be downgraded through the legacy editor/);
  assert.ok(!fn.includes('self_healing_v2_policy_delete'), 'the editor must not delete a v2 policy');
  assert.match(route, /automation_save_transaction\([^;]*automation_legacy_edit_locked/s);
  const owner = phpFunction(LIB, 'automation_save_transaction');
  assert.match(owner, /\$result = \$save\(\);[\s\S]*empty\(\$result\['ok'\]\)\) \$pdo->rollBack\(\);[\s\S]*\$pdo->commit\(\)/);
});

test('approval cannot bless catalog/profile drift', () => {
  const state = phpFunction(APPROVAL_LIB, 'automation_approval_subject_state');
  const locked = phpFunction(APPROVAL_LIB, 'mp_locked_fingerprint');
  const claim = phpFunction(APPROVAL_LIB, 'automation_approval_claim_gates_locked');
  assert.match(state, /automation_approval_v2_contract_valid\(\$kind, \$subject, \$script\).*MP_APPROVAL_MALFORMED/s);
  assert.match(locked, /automation_approval_v2_contract_valid\(\$kind, \$subject, \$script\).*return ''/s);
  assert.match(APPROVAL_LIB, /if \(\$table === 'automations'.*self_healing_v2_policy_attach\(\$pdo, \$row\)/s,
    'locked approval context must attach the policy from the same PDO transaction');
  const joined = phpFunction(APPROVAL_LIB, 'automation_approval_guarded_locked');
  assert.match(joined, /mp_lock_row\(\$pdo, \$subjTable, \$id, false\).*mp_lock_row\(\$pdo, 'scripts', \$scriptId\).*self_healing_v2_policy_attach\(\$pdo, \$subject, true\).*mp_lock_decisions/s,
    'joined approval reads the current v2 profile after locking its parent and script');
  assert.match(claim, /\$automation\s*=\s*mp_lock_row\(\$pdo, 'automations', \$automationId\)/);
  assert.match(claim, /\$script\s*=.*mp_lock_row\(\$pdo, 'scripts', \$scriptId\)/s);
  assert.match(claim, /mp_lock_decisions\(\$pdo, 'automation', \$automationId\)/);
  assert.match(claim, /mp_lock_decisions\(\$pdo, 'script', \$scriptId\)/);
  assert.match(claim, /hash_equals\(\$expectedFingerprint, \$currentFingerprint\)/,
    'claim-time contract must equal the exact retained dispatch fingerprint');
  assert.match(claim, /if \(!\$contractCurrent\) return \$closed;[^]*automation_standing_read\(\$pdo, true\)[^]*automation_approval_material_states\('automation', \$automation, \$script, \$automationDecisions, \$scriptDecisions, \$standing\)/);
  assert.match(claim, /\$states\['subject_state'\] === MP_APPROVAL_APPROVED && \$states\['script_state'\] === MP_APPROVAL_APPROVED/);
});

test('the editor never substitutes an ineligible script and recovers only after an explicit valid choice', () => {
  assert.ok(!/script\.value\s*=\s*first/.test(HUB), 'v2 guidance must never silently swap the script payload');
  assert.match(HUB, /id="au-v2-rule" onchange="auRuleChanged\(\)"/);
  assert.match(HUB, /function auRuleChanged\(\).*auModeChanged\(rule\.value\)/s);
  assert.match(HUB, /save\.disabled=v2&&\(!p\|\|!validRule\)/,
    'invalid script or trigger must disable Save');
  assert.match(HUB, /Milepost will not substitute one for you/);
  assert.match(HUB, /The saved trigger no longer matches this profile\. Choose an exact alert before saving\./);
});

test('operator status copy distinguishes valid v2, drift, unavailable evidence, and real legacy rows', () => {
  for (const phrase of [
    'Checks that the alert cleared (recommended)',
    'Its safety record could not be read.',
    "'Result unknown'",
    'A finished job does not prove the alert cleared.',
    "'Ran, result not checked'",
  ]) assert.ok(HUB.includes(phrase), `hub must render: ${phrase}`);
  assert.match(HUB, /\$runOutcomesAvailable\s*=\s*false/);
  assert.match(HUB, /self_healing_v2_recent_outcome_map_by_job/);
  assert.match(APPROVALS, /\$validV2\s*=.*automation_approval_v2_contract_valid/s);
  assert.match(HUB, /\[\$hard, \$wayOut\] = automation_broken_builtin_words\(/, 'a fix that no longer fits its built-in says why and what to do');
  assert.match(APPROVALS, /\$warn\[\] = implode\(' ', automation_broken_builtin_words\(/);
});

test('the hub retains exactly the standing nine POST actions', () => {
  const actions = [...HUB.matchAll(/name="action"\s+value="([a-z_]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(actions)].sort(), ['automation_delete', 'automation_save', 'automation_toggle',
    'playbook_add', 'schedule_delete', 'schedule_save', 'schedule_toggle', 'script_delete', 'script_save']);
});

test('runtime stays exact, Windows-only, outcome-bound, and retry-free', () => {
  assert.match(RUNNER, /self_healing_v2_trigger_matches/);
  assert.match(RUNNER, /mp_agent_job_decision\(\$agent, 'powershell'\)/);
  assert.match(RUNNER, /\['platform'\]\s*!==\s*'windows'|endpoint_eligibility/);
  assert.match(RUNNER, /self_healing_v2_outcome_reserve\(\$pdo, \$runId/);
  assert.match(RUNNER, /\$decisionTs\s*=\s*time\(\)/,
    'each protected candidate must sample a current decision clock');
  assert.match(RUNNER, /automation_approval_guarded\('automation', \$aid,[\s\S]*?\}, true\);/,
    'v2 dispatch must acquire the tenant lock before approval/automation/outcome locks');
  const guard = phpFunction(APPROVAL_LIB, 'automation_approval_guarded');
  assert.match(guard, /if \(\$lockTenantFirst\)[\s\S]*?SELECT status FROM tenants WHERE id=\? FOR UPDATE[\s\S]*?automation_approval_guarded_locked\(\$pdo, \$kind, \$id, \$protected\)/,
    'the owner locks the active tenant before handing control to the shared approval gate');
  assert.match(phpFunction(APPROVAL_LIB, 'automation_approval_guarded_locked'), /mp_lock_row\(\$pdo, \$subjTable, \$id, false\)/);
  assert.match(RUNNER, /automation_matches_agent_snapshot\(\$automation, \$alert, \$agent\)/,
    'v2 scope must be checked against the locked current endpoint snapshot');
  assert.match(RUNNER, /policy_load_assignments\(true\)/,
    'effective safety policy must use a current locking read');
  assert.match(RUNNER, /in_array\(\$reason, \['storage_unavailable', 'internal_error'\], true\).*\$hadError = true/s,
    'real candidate storage/runtime failures must make the cron exit nonzero');
  assert.equal((stripComments(RUNNER).match(/mp_enqueue_locked_script\(/g) || []).length, 1,
    'the event runner must contain one dispatch call and no retry loop');
  for (const resultPath of [AGENT_RESULTS, REALTIME_RESULTS]) {
    assert.match(resultPath, /self_healing_v2_job_completion_update/,
      'both job-result channels must offer idempotent outcome convergence');
  }
  const verifierCode = stripComments(VERIFIER);
  for (const forbidden of ['script_run_on_agent', 'mp_enqueue', 'automation_set_enabled', 'automation_approval_record']) {
    assert.ok(!verifierCode.includes(forbidden), `passive verifier must never call ${forbidden}`);
  }
});

test('polling claims re-prove every v2 safety gate before exposing a payload', () => {
  assert.match(AGENT_RESULTS, /require_once __DIR__ \. '\/\.\.\/\.\.\/lib\/self_healing\.php';/,
    'the claim safety runtime must be mandatory, not an optional partial-deploy integration');
  assert.ok(!/function_exists\('self_healing_v2_(?:claim_context_lock|claim_decision|claim_refusal_apply|job_completion_update)'\)/
      .test(AGENT_RESULTS),
    'missing v2 claim helpers must fail closed instead of bypassing the gate');
  const contractIdsAt = AGENT_RESULTS.indexOf('SELECT id FROM jobs WHERE agent_id=? AND status="queued"');
  const contractExpireAt = AGENT_RESULTS.indexOf('UPDATE jobs SET status="expired", finished_at=NOW(), output=?', contractIdsAt);
  const contractOutcomeAt = AGENT_RESULTS.indexOf('self_healing_v2_job_completion_update(', contractExpireAt);
  const candidateAt = AGENT_RESULTS.indexOf('$candidate = false;');
  const contextAt = AGENT_RESULTS.indexOf('self_healing_v2_claim_context_lock(', candidateAt);
  const approvalAt = AGENT_RESULTS.indexOf('automation_approval_claim_gates_locked(', contextAt);
  const maintenanceAt = AGENT_RESULTS.indexOf('self_healing_v2_maintenance_active(', approvalAt);
  const decisionAt = AGENT_RESULTS.indexOf('self_healing_v2_claim_decision(', maintenanceAt);
  const refusalAt = AGENT_RESULTS.indexOf('self_healing_v2_claim_refusal_apply(', decisionAt);
  const runningAt = AGENT_RESULTS.indexOf('UPDATE jobs SET status="running", picked_at=NOW()', refusalAt);
  assert.ok(contractIdsAt >= 0 && contractExpireAt > contractIdsAt && contractOutcomeAt > contractExpireAt
      && contractOutcomeAt < candidateAt,
    'platform/capability refusals must lock exact job ids and converge linked v2 outcomes atomically');
  assert.ok(candidateAt >= 0 && contextAt > candidateAt && approvalAt > contextAt
      && maintenanceAt > approvalAt && decisionAt > maintenanceAt && refusalAt > decisionAt
      && runningAt > refusalAt,
    'claim must lock provenance, approvals, and maintenance, decide, persist refusal, then—and only then—mark running');
  assert.match(AGENT_RESULTS, /'master_enabled'\s*=>\s*automation_enabled\(\)/);
  assert.match(AGENT_RESULTS, /'contract_current'\s*=>\s*\(\$approvalGates\['contract_current'\].*=== true/);
  assert.match(AGENT_RESULTS, /'approval_current'\s*=>\s*\(\$approvalGates\['approval_current'\].*=== true/);
  assert.match(AGENT_RESULTS, /\$claimContext\['job_present'\].*\$claimContext\['job_id'\].*\$claimContext\['agent_id'\]/s,
    'the selected queue row and locked provenance must be the same authenticated job');
  assert.match(AGENT_RESULTS, /\$applied\['job_expired'\].*!== true/s,
    'a managed refusal must be durably expired before the poll returns no job');
});

test('job-result channels reject malformed status and exit-code values before persistence', () => {
  const normalize = phpFunction(JOBS_LIB, 'mp_job_result_normalize');
  assert.match(normalize, /in_array\(\$status, \['done', 'error'\], true\)/);
  assert.match(normalize, /!is_int\(\$input\['exit_code'\]\)/);
  for (const resultPath of [AGENT_RESULTS, REALTIME_RESULTS]) {
    const validateAt = resultPath.indexOf('mp_job_result_normalize($in)');
    assert.ok(validateAt >= 0, 'each result endpoint must call the closed result validator');
    assert.match(resultPath.slice(validateAt), /UPDATE jobs\s+SET status=\?, exit_code=\?/,
      'each result endpoint must validate its closed protocol before persisting the terminal result');
    assert.ok(!/\$status\s*=\s*\([^\n]*=== 'error' \? 'error' : 'done'/.test(resultPath),
      'unknown status must never normalize to done');
  }
});

test('v2 outcome evidence is retained across parent delete attempts', () => {
  assert.match(MIGRATION,
    /FOREIGN KEY \(automation_run_id\)\s+REFERENCES automation_runs\(id\) ON DELETE RESTRICT/,
    'the database must block direct and transitive deletion of a run with v2 evidence');
  assert.match(LIB, /function automation_delete_routed\(/);
  assert.match(SCRIPTS_LIB, /function script_delete_routed\(/);
  assert.match(LIB, /self-healing run history must be retained/);
  assert.match(SCRIPTS_LIB, /self-healing run history must be retained/);
  assert.match(HUB, /\$r = script_delete_routed\(\$sid\).*\$r\['ok'\].*\$r\['changed'\].*audit/s);
  assert.match(HUB, /\$r = automation_delete_routed\(\$aid\).*\$r\['ok'\].*\$r\['changed'\].*audit/s);
});

test('maintenance and effective-policy mutations share the tenant serialization lock', () => {
  assert.match(ALERT_ACTION, /mw_save[\s\S]*mp_active_tenant_write\(db\(\), \$tid/);
  assert.match(ALERT_ACTION, /mw_delete[\s\S]*mp_active_tenant_write\(db\(\), \$tid/);
  assert.match(ALERT_LIB, /function alert_rule_save[\s\S]*mp_active_tenant_write\(\$pdo, \$tenantId/);
  assert.match(POLICY_LIB, /function policy_load_assignments\(bool \$forUpdate = false\)/);
  assert.match(POLICY_ADMIN, /function policy_admin_assign[\s\S]*mp_active_tenant_write/);
  assert.match(POLICIES_PAGE, /\$policyWrite\s*=\s*static function[\s\S]*mp_active_tenant_write/);
  assert.match(PATCH_ACTION, /\$policyId = \$activeTenantWrite\(static function/);
});

test('approval review remains decision-only and cannot activate or dispatch', () => {
  const code = stripComments(APPROVALS);
  for (const forbidden of ['automation_set_enabled', 'script_run_on_agent', 'mp_enqueue']) {
    assert.ok(!code.includes(forbidden), `approval page must not call ${forbidden}`);
  }
  assert.ok(!/<script\b/i.test(APPROVALS), 'approval review needs no client-side activation logic');
});
