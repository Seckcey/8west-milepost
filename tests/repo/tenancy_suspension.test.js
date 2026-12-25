'use strict';
/**
 * Tenant suspension/close source contract.
 *
 * Executable row-level effects and rollback are covered by portal/tests/tenancy_db_test.php. This
 * guard pins the production seams and, critically, the common tenant-first lock order shared by
 * enrollment and lifecycle transitions.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const SEAM = readN('portal/lib/tenancy.php');
const LIFECYCLE = SEAM.slice(
  SEAM.indexOf('function mp_tenant_lifecycle_atomic'),
  SEAM.indexOf('function mp_tenant_preflight_owner_tables')
);

test('login refuses a non-active tenant', () => {
  const auth = readN('portal/lib/auth.php');
  assert.match(auth, /!== 'active'/, 'auth must check registry lifecycle status');
  assert.match(auth, /tenant_not_active/, 'auth must retain the internal refusal reason');
});

test('enrollment candidate gate refuses a non-active tenant', () => {
  const gate = SEAM.slice(SEAM.indexOf('function mp_enroll_tenant_gate'), SEAM.indexOf('function mp_agent_tenant_gate'));
  assert.match(gate, /!== 'active'/, 'candidate discovery must reject non-active tenants cheaply');
  assert.match(gate, /'tenant_not_active'/, 'candidate discovery must classify the refusal');
});

test('cron only fans out to active tenants', () => {
  const start = SEAM.indexOf('function mp_active_tenants');
  const fn = SEAM.slice(start, SEAM.indexOf('function mp_run_active_tenants', start));
  assert.match(fn, /status = 'active'/, 'cron fan-out must select active tenants only');
});

test('svc writes and heartbeat refuse non-active pool tenants', () => {
  const svcStart = SEAM.indexOf('function mp_svc_tenant_gate');
  const gate = SEAM.slice(svcStart, SEAM.indexOf('function mp_agent_tenant_lineage', svcStart));
  assert.match(gate, /\$mode === 'pool' && \$tenantStatus !== 'active'/,
    'pool svc writes must refuse a non-active or absent lifecycle status');
  assert.match(gate, /'tenant_not_active'/);
  for (const rel of [
    'portal/public/api/svc/job_result.php',
    'portal/public/api/svc/job_requeue.php',
    'portal/public/api/svc/metrics_snapshot.php',
  ]) {
    assert.match(readN(rel), /t\.status AS tenant_status/,
      `${rel} must fetch lifecycle status in its authoritative row lookup`);
  }

  const snapshot = readN('portal/public/api/svc/metrics_snapshot.php');
  const item = snapshot.slice(snapshot.indexOf('foreach ($items as $it)'), snapshot.indexOf('$updOnline->execute'));
  assert.match(item, /\$agFetch->execute\(\[\$aid\]\);\s*\$agRow = \$agFetch->fetch\(\) \?: null;\s*\$gate\s*=\s*mp_svc_tenant_gate\([^;]*\$agRow\['tenant_status'\]/,
    'each replay must read the current tenant status and gate the agent before writing');

  const hb = readN('portal/public/api/heartbeat.php');
  const gateAt = hb.indexOf("tenant_mode() === 'pool'");
  const bindAt = hb.indexOf('tenant_bind(tenant_of_agent(');
  assert.ok(gateAt >= 0 && bindAt > gateAt, 'heartbeat refusal must happen before tenant binding');
  assert.match(hb.slice(gateAt, bindAt), /json_err\('Not accepted', 403\)/,
    'heartbeat response must remain generic');
  assert.match(hb, /agent_tenant_deny/);
  assert.match(hb, /tenant_not_active/);
});

test('late job results remain recordable after lifecycle expiration', () => {
  const jobs = readN('portal/public/api/jobs.php');
  assert.match(jobs, /status IN \("running","expired"\)/,
    'a device may report the real outcome of work that was already running at suspension');
  assert.match(LIFECYCLE, /j\.status IN \('queued','running'\)/,
    'suspend/close must expire both queued and running jobs');
});

test('the reclaim destination has two exact, code-owned identity markers', () => {
  assert.match(SEAM, /const MP_HOUSE_RECLAIM_CLIENT_NAME = '8 West Reclaimed Devices';/);
  assert.match(SEAM, /const MP_HOUSE_RECLAIM_CLIENT_NOTE = 'SYSTEM RESERVED: tenant lifecycle reclaim destination; do not rename or delete\.';/);
  const nameGuard = SEAM.slice(
    SEAM.indexOf('function mp_house_reclaim_client_name_reserved'),
    SEAM.indexOf('function mp_active_tenant_write')
  );
  assert.match(nameGuard, /strcasecmp\(MP_HOUSE_RECLAIM_CLIENT_NAME, \$name\) === 0/,
    'manual protection must match the case-insensitive client-name collation');
  assert.match(nameGuard, /function mp_house_reclaim_client_row_reserved[\s\S]*mp_house_reclaim_client_name_reserved/,
    'any house row claiming a case variant of the reserved name must be protected');
  const helper = SEAM.slice(
    SEAM.indexOf('function mp_house_reclaim_client(PDO'),
    SEAM.indexOf('function mp_tenant_lifecycle_atomic')
  );
  assert.match(helper, /WHERE tenant_id = \? AND name = \? FOR UPDATE/,
    'the reserved row must be found under a lock');
  assert.match(helper, /hash_equals\(MP_HOUSE_RECLAIM_CLIENT_NOTE/,
    'a same-name row with the wrong marker must be treated as a collision');
  assert.match(helper, /reserved house client name is already in ordinary use/);
  assert.match(helper, /INSERT INTO clients \(tenant_id, name, notes\) VALUES \(\?,\?,\?\)/,
    'the exact row is created inside the lifecycle transaction on first use');
});

test('lifecycle is one tenant-first transaction with audit before commit', () => {
  const begin = LIFECYCLE.indexOf('script_run_retry_transaction(');
  const retry = fs.readFileSync(path.join(REPO_ROOT, 'portal/lib/script_run_lifecycle.php'), 'utf8');
  const tenantLock = LIFECYCLE.indexOf('WHERE id IN (?, ?) ORDER BY id FOR UPDATE');
  const reclaimClient = LIFECYCLE.indexOf('mp_house_reclaim_client($pdo)');
  const agentLock = LIFECYCLE.indexOf('ORDER BY a.id FOR UPDATE');
  const statusWrite = LIFECYCLE.indexOf('UPDATE tenants SET status = ? WHERE id = ? AND status = ?');
  const audit = LIFECYCLE.indexOf('$writeAudit($tenant, $action, $counts, $pdo)');
  const commit = LIFECYCLE.lastIndexOf('});');
  assert.match(retry, /beginTransaction\(\)[\s\S]*\$result = \$body\(\)[\s\S]*commit\(\)/);
  assert.ok(begin >= 0 && tenantLock > begin && reclaimClient > tenantLock && agentLock > reclaimClient,
    'lifecycle must lock house+target tenants first, then reserved client, then endpoint set');
  assert.ok(statusWrite > agentLock && audit > statusWrite && commit > audit,
    'status and audit must be in the same transaction, with audit written before commit');
  assert.match(LIFECYCLE, /ORDER BY id FOR UPDATE/,
    'concurrent lifecycle calls must take registry locks in deterministic id order');
  assert.match(retry, /catch \(Throwable \$error\)[\s\S]*inTransaction\(\)[\s\S]*rollBack\(\)/,
    'any failure, including audit failure, must roll the transaction back');
  assert.match(LIFECYCLE, /tenant lifecycle requires a standalone transaction/,
    'lifecycle must never accidentally commit a caller-owned transaction');
});

test('optional lifecycle schema probes distinguish true absence from metadata failure or partial drift', () => {
  const probeStart = SEAM.indexOf('function mp_lifecycle_optional_tables_present');
  const probeEnd = SEAM.indexOf('function mp_network_alert_lifecycle_tables_present', probeStart);
  const probe = SEAM.slice(probeStart, probeEnd);
  assert.match(probe, /if \(\$present === 0\) return false;/,
    'only a genuinely absent optional table family may preserve mixed-deploy compatibility');
  assert.match(probe, /\$present !== \$expected[\s\S]*tenant lifecycle schema family is incomplete/,
    'a partially present family is drift, not absence');
  assert.match(probe, /catch \(Throwable \$e\)[\s\S]*tenant lifecycle schema probe failed/,
    'metadata/query failures must abort lifecycle and trigger its outer rollback');

  const families = SEAM.slice(probeEnd, SEAM.indexOf('function mp_tenant_lifecycle_atomic', probeEnd));
  for (const table of [
    'network_alert_policies', 'network_alerts', 'network_alert_deliveries',
    'network_rule_policies', 'network_rule_states', 'network_rule_alerts', 'network_rule_deliveries',
    'network_poll_runs', 'network_scan_runs', 'network_scan_profiles',
    'network_interface_runs', 'network_interfaces',
  ]) {
    assert.ok(families.includes(`'${table}'`), `optional lifecycle probe must name ${table}`);
  }
});

test('suspend/close effects are complete and reactivation cannot restore them implicitly', () => {
  assert.match(LIFECYCLE, /if \(\$action !== 'reactivate'\)/,
    'all reclaim/cancellation effects must be excluded from reactivation');
  assert.match(LIFECYCLE, /UPDATE enrollment_keys k[\s\S]*SET k\.is_active = 0[\s\S]*k\.is_active = 1/,
    'active enrollment keys must be disabled');
  assert.match(LIFECYCLE, /UPDATE alert_deliveries[\s\S]*SET status = 'skipped'[\s\S]*status = 'pending'/,
    'pending alert deliveries must be terminalized');
  assert.match(LIFECYCLE, /UPDATE svc_outbox[\s\S]*SET attempts = max_attempts[\s\S]*delivered_at IS NULL AND attempts < max_attempts/,
    'undelivered svc rows must be dead-lettered');
  assert.match(LIFECYCLE, /UPDATE westy_failure_outbox[\s\S]*last_error='tenant_lifecycle'[\s\S]*delivered_at IS NULL AND dead_lettered_at IS NULL/,
    'undelivered Westy failure rows must be dead-lettered without creating a recovery event');
  assert.match(LIFECYCLE, /UPDATE tool_invocations ti[\s\S]*ti\.status IN \('pending','approved','dispatched'\)/,
    'active tool invocations must expire');
  assert.match(LIFECYCLE, /UPDATE patch_rollout_targets pt[\s\S]*pt\.state IN \('pending','installing','installed'\)/,
    'nonterminal patch targets must fail');
  assert.match(LIFECYCLE, /UPDATE patch_rollouts[\s\S]*status IN \('running','paused'\)/,
    'active patch rollouts must halt');
  assert.match(LIFECYCLE, /UPDATE patch_rollout_schedules SET is_enabled=0[\s\S]*is_enabled=1/,
    'recurring patch plans must turn off');
  assert.match(LIFECYCLE, /UPDATE jobs j[\s\S]*j\.status IN \('queued','running'\)/,
    'queued and running jobs must expire');
  assert.match(LIFECYCLE, /UPDATE network_alert_deliveries[\s\S]*status = 'pending'/,
    'pending network-alert deliveries must be terminalized');
  assert.match(LIFECYCLE, /UPDATE network_alert_policies[\s\S]*is_enabled = 0[\s\S]*notifications_enabled = 0/,
    'network-alert policies must remain off after reactivation');
  assert.match(LIFECYCLE, /UPDATE network_rule_deliveries[\s\S]*status = 'skipped'[\s\S]*status = 'pending'/,
    'pending interface-rule deliveries must be terminalized');
  assert.match(LIFECYCLE, /UPDATE network_rule_alerts[\s\S]*status='resolved'[\s\S]*resolution_reason='policy_disabled'/,
    'active interface-rule incidents must resolve without a false recovery');
  assert.match(LIFECYCLE, /UPDATE network_rule_states[\s\S]*condition_state='unknown'[\s\S]*breach_streak=0[\s\S]*clear_streak=0/,
    'interface-rule streak state must become unknown');
  assert.match(LIFECYCLE, /UPDATE network_rule_policies[\s\S]*is_enabled=0[\s\S]*notifications_enabled=0/,
    'interface-rule policies must remain off after reactivation');
  const tenantLock = LIFECYCLE.indexOf('WHERE id IN (?, ?) ORDER BY id FOR UPDATE');
  const healthCancel = LIFECYCLE.indexOf('UPDATE network_poll_runs');
  const discoveryCancel = LIFECYCLE.indexOf('UPDATE network_scan_runs');
  const interfaceRatesQuiet = LIFECYCLE.indexOf('UPDATE network_interfaces i');
  const interfaceCancel = LIFECYCLE.indexOf('UPDATE network_interface_runs');
  const profileProbe = LIFECYCLE.indexOf('mp_network_profile_lifecycle_table_present($pdo)');
  const profileLeaseClear = LIFECYCLE.indexOf('UPDATE network_scan_profiles');
  assert.ok(tenantLock >= 0 && healthCancel > tenantLock && discoveryCancel > healthCancel
    && interfaceRatesQuiet > discoveryCancel && interfaceCancel > interfaceRatesQuiet
    && profileProbe > interfaceCancel
    && profileLeaseClear > profileProbe,
  'tenant-first locking and every run-family terminal transition must precede shared profile lease clearing');
  const healthShutdown = LIFECYCLE.slice(healthCancel, discoveryCancel);
  const discoveryShutdown = LIFECYCLE.slice(discoveryCancel, interfaceCancel);
  assert.match(healthShutdown, /run_status = 'cancelled'[\s\S]*failure_code = ''[\s\S]*targets_attempted = 0[\s\S]*targets_reachable = 0[\s\S]*targets_failed = 0[\s\S]*is_truncated = 0[\s\S]*finished_at = GREATEST\(COALESCE\(started_at, scheduled_at\), UTC_TIMESTAMP\(\)\)[\s\S]*tenant_id = \? AND run_status IN \('queued','running'\)/,
    'queued/running health work must satisfy its cancelled terminal and clock invariants');
  assert.match(discoveryShutdown, /run_status = 'cancelled'[\s\S]*failure_code = 'lease_released'[\s\S]*hosts_attempted = 0[\s\S]*hosts_reachable = 0[\s\S]*devices_identified = 0[\s\S]*is_truncated = 0[\s\S]*finished_at = GREATEST\(COALESCE\(started_at, queued_at\), UTC_TIMESTAMP\(\)\)[\s\S]*tenant_id = \? AND run_status IN \('queued','running'\)/,
    'queued/running discovery work must satisfy its existing release terminal and clock invariants');
  assert.match(LIFECYCLE, /UPDATE network_interface_runs[\s\S]*run_status = 'cancelled'[\s\S]*finished_at = GREATEST\(started_at, UTC_TIMESTAMP\(\)\)[\s\S]*run_status = 'running'/,
    'running interface work must be cancelled with a rollback-safe terminal clock');
  assert.match(LIFECYCLE, /UPDATE network_interfaces i[\s\S]*rate_state = 'unavailable'[\s\S]*in_bps = NULL[\s\S]*out_bps = NULL[\s\S]*r\.tenant_id = \? AND r\.run_status = 'running'/,
    'cancelling running interface work must invalidate retained current-rate presentation first');
  assert.match(LIFECYCLE, /UPDATE network_lldp_runs[\s\S]*run_status = 'cancelled'[\s\S]*neighbor_count = 0[\s\S]*finished_at = GREATEST\(started_at, UTC_TIMESTAMP\(\)\)[\s\S]*run_status = 'running'/,
    'running LLDP work must be cancelled with a rollback-safe terminal clock');
  assert.match(LIFECYCLE, /UPDATE network_scan_profiles[\s\S]*lease_owner_agent_id = NULL[\s\S]*lease_token_hash = NULL[\s\S]*lease_expires_at = NULL/,
    'all stale tenant profile lease authority must be cleared');
  assert.doesNotMatch(LIFECYCLE, /UPDATE network_scan_profiles[\s\S]{0,300}is_enabled\s*=\s*0/,
    'tenant lifecycle does not silently change SNMP profile enablement in this slice');
  assert.doesNotMatch(LIFECYCLE, /UPDATE network_collectors/,
    'tenant lifecycle does not silently change SNMP collector enablement in this slice');
  assert.match(LIFECYCLE, /origin_tenant_id = IF\(a\.reclaimed_at IS NULL, a\.tenant_id, a\.origin_tenant_id\)/,
    'first owner provenance must never be overwritten on a later reclaim');
  assert.match(LIFECYCLE, /origin_client_id = IF\(a\.reclaimed_at IS NULL, a\.client_id, a\.origin_client_id\)/);
  assert.match(LIFECYCLE, /origin_client_name = IF\(a\.reclaimed_at IS NULL, c\.name, a\.origin_client_name\)/);
  assert.match(LIFECYCLE, /a\.site = \\'\\'[\s\S]*a\.site_id = NULL, a\.group_id = NULL/,
    'all old hierarchy placement must be cleared');
  for (const key of [
    'agents_reclaimed', 'enrollment_keys_disabled', 'alert_deliveries_skipped',
    'network_alert_deliveries_skipped', 'network_alert_policies_disabled',
    'network_rule_deliveries_skipped', 'network_rule_alerts_resolved', 'network_rule_policies_disabled',
    'network_poll_runs_cancelled', 'network_scan_runs_cancelled',
    'network_interface_runs_cancelled', 'network_lldp_runs_cancelled', 'network_profile_leases_cleared',
    'svc_outbox_dead_lettered', 'westy_failure_outbox_dead_lettered', 'westy_threats_stopped', 'jobs_expired', 'tool_invocations_expired',
    'patch_targets_failed', 'patch_rollouts_halted', 'patch_schedules_disabled',
  ]) {
    assert.ok(LIFECYCLE.includes(`'${key}'`), `lifecycle result/audit must include ${key}`);
  }
});

test('enrollment takes the same tenant-first lock and rechecks every authority before writes', () => {
  const enroll = readN('portal/public/api/enroll.php');
  const transaction = enroll.slice(enroll.indexOf('$pdo = db();'), enroll.indexOf('$rd = cfg('));
  const begin = transaction.indexOf('beginTransaction()');
  const tenantLock = transaction.indexOf('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
  const activeCheck = transaction.indexOf("fetchColumn() !== 'active'");
  const keyLock = transaction.indexOf('WHERE k.key_value = ? AND c.tenant_id = ? FOR UPDATE');
  const keyActive = transaction.indexOf("['is_active'] ?? 0) !== 1");
  const agentLock = transaction.indexOf('mp_agent_uid_lock($pdo, $uid)');
  const updateAgent = transaction.indexOf('UPDATE agents SET');
  const insertAgent = transaction.indexOf('INSERT INTO agents');
  const keyUse = transaction.indexOf('UPDATE enrollment_keys SET use_count');
  const commit = transaction.indexOf('$pdo->commit()');
  assert.ok(begin >= 0 && tenantLock > begin && activeCheck > tenantLock && keyLock > activeCheck,
    'enrollment must start a transaction, lock tenant first, prove active, then lock key');
  assert.ok(keyActive > keyLock && agentLock > keyActive && updateAgent > agentLock
    && insertAgent > agentLock && keyUse > agentLock && commit > keyUse,
    'key/status/ownership must be rechecked before either agent mutation or key use');
  assert.match(transaction, /mp_enroll_tenant_gate\(\$ek\)/,
    'locked key/client/tenant facts must be gated again inside the transaction');
  assert.match(transaction, /mp_house_reclaim_client_row_reserved/,
    'the lifecycle holding client must never enroll');
  const uidLock = SEAM.slice(
    SEAM.indexOf('function mp_agent_uid_lock'),
    SEAM.indexOf('function mp_house_reclaim_client_name_reserved')
  );
  assert.match(uidLock, /SELECT id, tenant_id FROM agents WHERE agent_uid = \? FOR UPDATE/,
    'the cross-tenant GUID collision check must remain centralized and row-locked');
  // The refusal goes through enroll.php's one $refuse function (it records a refused token rotation
  // on the computer and every other refusal as before), which always answers 403 with the text given.
  assert.match(transaction, /catch \(TenantLifecycleInvalid \$e\)[\s\S]*rollBack\(\)[\s\S]*\$refuse\(\$transactionRefusal, 'rejected ' \. \$transactionRefusal \. ' host=' \. \$hostname, 'Enrollment key not accepted'\);/,
    'a lifecycle race must roll back and expose only the generic refusal');
  assert.match(enroll, /\$refuse = static function \(string \$reason, string \$enrollDetail, string \$message\) use \(\$rotation\): void \{[\s\S]*?json_err\(\$message, 403\);\s*\};/,
    'and that function always ends in a 403 with the generic text');
});

test('admin and client surfaces delegate to the protected lifecycle helpers', () => {
  const page = readN('portal/public/tenants.php');
  assert.match(page, /require_admin\(\)/);
  assert.match(page, /tenant_require\(\) !== MP_SINGLE_TENANT_ID/,
    'only the house tenant may operate the tenant registry');
  assert.match(page, /mp_tenant_lifecycle_atomic\(/,
    'suspend/reactivate/close must delegate to the atomic helper');
  assert.match(page, /network_interface_runs='\s*\.\s*\$counts\['network_interface_runs_cancelled'\]/,
    'the lifecycle audit must report cancelled interface work');
  assert.match(page, /network_lldp_runs='\s*\.\s*\$counts\['network_lldp_runs_cancelled'\]/,
    'the lifecycle audit must report cancelled LLDP work');
  assert.match(page, /network_rule_deliveries='\s*\.\s*\$counts\['network_rule_deliveries_skipped'\]/,
    'the lifecycle audit must report terminalized interface-rule deliveries');
  assert.match(page, /network_rule_alerts='\s*\.\s*\$counts\['network_rule_alerts_resolved'\]/,
    'the lifecycle audit must report terminalized interface-rule incidents');
  assert.match(page, /network_rule_policies='\s*\.\s*\$counts\['network_rule_policies_disabled'\]/,
    'the lifecycle audit must report disabled interface-rule policies');
  assert.match(page, /network_poll_runs='\s*\.\s*\$counts\['network_poll_runs_cancelled'\]/,
    'the lifecycle audit must report cancelled health work');
  assert.match(page, /network_scan_runs='\s*\.\s*\$counts\['network_scan_runs_cancelled'\]/,
    'the lifecycle audit must report cancelled discovery work');
  assert.match(page, /network_profile_leases='\s*\.\s*\$counts\['network_profile_leases_cleared'\]/,
    'the lifecycle audit must report cleared profile leases');
  assert.match(page, /SNMP stopped: [\s\S]*\$snmpRunSummary/,
    'suspend/close flash must surface health, discovery, interface, and LLDP cancellation counts');
  assert.match(page, /rules stopped: [\s\S]*\$networkRuleSummary/,
    'suspend/close flash must surface interface-rule cleanup counts');
  assert.doesNotMatch(page, /UPDATE tenants SET status/,
    'the page must not bypass lifecycle locking with a direct status write');
  assert.doesNotMatch(page, /DELETE FROM tenants/,
    'tenant rows and slugs are permanent history');

  const clients = readN('portal/public/clients.php');
  const managedCustomer = readN('portal/lib/managed_customer.php');
  const managedCustomerIdentity = readN('portal/lib/managed_customer_identity.php');
  const managedCustomerWebOnboarding = readN('portal/lib/managed_customer_web_onboarding.php');
  const managedCustomerOperator = readN('portal/lib/managed_customer_operator.php');
  assert.match(clients, /mp_managed_customer_web_onboarding_plan\(/,
    'manual create must delegate to the reviewed browser onboarding plan');
  assert.match(clients, /mp_managed_customer_web_onboarding_apply\(/,
    'manual create must delegate to the reviewed browser onboarding apply');
  assert.match(managedCustomerWebOnboarding, /mp_managed_customer_operator_create_identity\(/,
    'browser onboarding must retain the protected identity-aware operator boundary');
  assert.match(managedCustomerOperator,
    /mp_house_reclaim_client_name_reserved\(\$tenantId, \$displayName\)/,
    'the delegated identity-aware create must refuse the exact reserved name');
  assert.match(clients, /mp_managed_customer_identity_delete_client\(/,
    'manual delete must delegate to the atomic bound-identity lifecycle helper');
  assert.match(managedCustomerIdentity, /mp_managed_customer_delete_client\(/,
    'the bound-identity helper must retain the established guarded client deletion');
  assert.match(managedCustomer, /mp_house_reclaim_client_row_reserved\(\$client\)/,
    'the delegated manual delete must refuse the exact reserved row');
  assert.match(managedCustomer, /if \(\(int\)\$client\['agent_count'\] > 0\)/,
    'the delegated client deletion must refuse while any computer references it');
  assert.match(managedCustomer,
    /DELETE FROM enrollment_keys WHERE client_id IN\s*\(SELECT id FROM clients WHERE id = \? AND tenant_id = \?\)/,
    'enrollment key removal must prove client ownership in the current tenant');
  assert.match(managedCustomer,
    /DELETE FROM enrollment_keys[\s\S]*DELETE FROM clients WHERE id = \? AND tenant_id = \?/,
    'setup keys must be removed before the client can be deleted');

  const agent = readN('portal/public/agent.php');
  assert.match(agent, /if \(\$cid === null\)[\s\S]*Every computer must belong to a client/,
    'manual device editing must not create a clientless endpoint');
});

test('RT dispatch holds the lifecycle lock through the external push and fallback decision', () => {
  const jobs = readN('portal/lib/jobs.php');
  const effect = jobs.slice(
    jobs.indexOf('function mp_job_active_tenant_effect'),
    jobs.indexOf('function mp_job_demote_to_poll')
  );
  const tenantLock = effect.indexOf('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
  const agentLock = effect.indexOf('AND tenant_id = ? AND is_archived = 0 FOR UPDATE');
  const jobLock = effect.indexOf("status = 'running'/*script_run_legacy*/ FOR UPDATE");
  const invoke = effect.indexOf('$result = $effect($pdo)');
  const commit = effect.indexOf('$pdo->commit()', invoke);
  assert.ok(tenantLock >= 0 && agentLock > tenantLock && jobLock > agentLock
    && invoke > jobLock && commit > invoke,
  'the tenant, endpoint, and running job must remain locked through the external effect');
  const refusalUpdate = effect.indexOf("status='expired'");
  const refusalCommit = effect.indexOf('$pdo->commit()', refusalUpdate);
  const refusalThrow = effect.indexOf('throw new MpJobContractRefused', refusalCommit);
  assert.ok(refusalUpdate > jobLock && refusalCommit > refusalUpdate && refusalThrow > refusalCommit,
    'a platform/capability loss must commit terminal refusal before the typed exception leaves the gate');

  const dispatch = readN('portal/lib/job_dispatch.php');
  const mint = dispatch.indexOf('mp_job_insert($pdo');
  const guardedEffect = dispatch.indexOf('mp_job_active_tenant_effect(');
  const push = dispatch.indexOf('$rtDispatch($agentId');
  const demote = dispatch.indexOf('mp_job_demote_to_poll($transactionPdo');
  assert.ok(mint >= 0 && guardedEffect > mint && push > guardedEffect && demote > push,
    'the RT push and fallback update must both live inside the post-mint lifecycle gate');
});
