'use strict';
/** Phase 6.1d/2A — default-off Security Gateway evidence + one controlled action guard. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT, screens } = require('./_helpers');

const IN_CI = process.env.GITHUB_ACTIONS === 'true';
const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const LIB = read('portal/lib/security_gateway.php');
const PAGE = read('portal/public/security.php');
const CONFIG = read('portal/config/config.sample.php');
const RENDER = read('portal/lib/render.php');

test('the hermetic Security Gateway reader suite passes', (t) => {
  let stdout;
  try {
    stdout = execFileSync('php', ['portal/tests/security_gateway_test.php'], {
      cwd: REPO_ROOT, encoding: 'utf8',
    });
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      if (IN_CI) assert.fail('php is unavailable in CI — the Security Gateway test must not skip');
      t.skip('php CLI not available locally');
      return;
    }
    assert.fail(`PHP Security Gateway test failed:\n${(e.stdout || '') + (e.stderr || '')}`);
  }
  assert.match(stdout, /SECURITY GATEWAY TESTS PASSED/, stdout);
});

test('the release gate is literal-true, default-off, allowlisted, and separately keyed', () => {
  assert.match(CONFIG, /'security_gateway'\s*=>\s*\[\s*\n\s*'enabled'\s*=>\s*false,/);
  assert.match(CONFIG, /'tenant_slugs'\s*=>\s*\[\]/);
  assert.match(CONFIG, /'hmac_secret'\s*=>\s*''/);
  assert.match(CONFIG, /'actions_enabled'\s*=>\s*false/);
  assert.match(CONFIG, /'action_key_id'\s*=>\s*''/);
  assert.match(CONFIG, /'action_hmac_secret'\s*=>\s*''/);
  assert.match(LIB, /\(\$raw\['enabled'\]\s*\?\?\s*null\)\s*===\s*true/);
  assert.match(LIB, /in_array\(\$tenant,\s*\$config\['tenant_slugs'\]\s*\?\?\s*\[\],\s*true\)/);
  assert.match(RENDER, /in_array\(\(string\)\(\$u\['role'\]\s*\?\?\s*''\),\s*\['admin', 'tech'\],\s*true\)/);
  // The branded destination stays discoverable while disabled. Provider reads retain their
  // server-side configuration gate; navigation is not a provider permission boundary.
  const protection = screens().byFile['bitdefender.php'];
  assert.deepEqual([protection.place, protection.icon, protection.label, protection.offered], ['rail', 'security', 'Protection', ['house', 'admin', 'tech']]);
  assert.match(PAGE, /mp_security_gateway_config\(\$rawConfig\) === null/);
});

test('Milepost uses only closed signed gateway routes and never calls GravityZone', () => {
  for (const route of ['summary', 'endpoints', 'sync-runs', 'endpoint_detail', 'endpoint_action', 'actions', 'action_detail']) {
    assert.match(LIB, new RegExp(route.replace('-', '[-_]')));
  }
  assert.match(LIB, /X-8West-Key-Id:/);
  assert.match(LIB, /X-8West-Timestamp:/);
  assert.match(LIB, /X-8West-Nonce:/);
  assert.match(LIB, /X-8West-Signature:/);
  // The recursive response-key guard deliberately names `api_key`; forbid actual direct-provider
  // integrations and credential constants rather than the defensive vocabulary itself.
  assert.doesNotMatch(LIB + PAGE, /cloud\.gravityzone|BITDEFENDER_API_KEY|getEndpointsList|getLicenseInfo/i);
  assert.doesNotMatch(LIB + PAGE, /\/provider-account|\/sync\b|\/events\b/);
});

test('the browser surface exposes only tenant-scoped, CSRF-checked, audited Quick Scan', () => {
  const csrfAt = PAGE.indexOf('csrf_check();');
  const actionAt = PAGE.indexOf("$action = (string)($_POST['action']");
  const firstGatewayReadAt = PAGE.indexOf('mp_security_gateway_read_summary(');
  const requestAuditAt = PAGE.indexOf("'security_action_request'");
  const quickScanAt = PAGE.indexOf('mp_security_gateway_quick_scan(');
  assert.ok(csrfAt >= 0 && actionAt > csrfAt, 'CSRF must run before reading the requested action');
  assert.ok(firstGatewayReadAt > csrfAt, 'CSRF must run before any gateway transport on POST');
  assert.ok(requestAuditAt >= 0 && quickScanAt > requestAuditAt,
    'the durable tenant audit must precede the provider action transport');
  assert.match(PAGE, /tenant_require\(\)/);
  assert.match(PAGE, /SELECT slug, name FROM tenants WHERE id = \? AND status = \?/);
  assert.match(PAGE, /\$action !== 'quick_scan'/);
  assert.match(PAGE, /hash_equals\('QUICK SCAN', \$confirmation\)/);
  assert.match(PAGE, /isset\(\$endpointIndex\[\$endpointRef\]\)/);
  assert.match(PAGE, /mp_audit_write\([\s\S]*\$required\)/);
  assert.match(PAGE, /security_action_request/);
  assert.match(PAGE, /security_action_accepted/);
  assert.match(PAGE, /security_action_denied/);
  assert.match(PAGE, /if \(!\$acceptedAuditRecorded\)[\s\S]*Security Gateway accepted this Quick Scan request[\s\S]*Do not submit another scan/,
    'a failed local post-acceptance audit must warn without denying or inviting a duplicate');
  assert.match(PAGE, /\$flash\[0\] === 'warn' \? 'alert-warning'/);
  assert.match(PAGE, /mp_security_gateway_endpoint_actionable\(/);
  assert.match(PAGE, /mp_security_gateway_read_actions\([^;]+\);/);
  assert.match(PAGE, /action_history_unavailable/);
  assert.match(PAGE, /mp_security_gateway_read_summary\(/);
  assert.match(PAGE, /mp_security_gateway_read_endpoints\(/);
  assert.doesNotMatch(PAGE, /mp_job_insert\(|script_run_on_agent\(|rt_dispatch|external_company_id|external_id/);
  assert.doesNotMatch(PAGE, /name="tenant|\$_POST\['tenant/i);
});

test('Quick Scan has a separate default-off credential and exact signed body contract', () => {
  assert.match(LIB, /function mp_security_gateway_action_reader_config/);
  assert.match(LIB, /function mp_security_gateway_action_config/);
  assert.match(LIB, /\$keyId === \$read\['key_id'\]/);
  assert.match(LIB, /hash_equals\(\$read\['hmac_secret'\], \$secret\)/);
  assert.match(LIB, /'can_mutate'\s*=>\s*false/);
  assert.match(LIB, /\$config\['can_mutate'\][^\n]*!== true/);
  for (const field of ["'action' => 'quick_scan'", "'idempotency_key'", "'correlation_id'", "'actor'", "'confirmation' => 'QUICK SCAN'"]) {
    assert.ok(LIB.includes(field), `missing exact action body field ${field}`);
  }
  assert.match(LIB, /\/endpoints\/.*\/actions/);
  assert.match(PAGE, /\$actionsResult\s*=\s*\$actionHistoryConfigured/,
    'non-mutating history must remain readable independently of the mutation kill switch');
  assert.match(PAGE, /if \(!\$actionHistoryConfigured\):[\s\S]*Action history is unavailable/);
  assert.match(LIB, /hash_equals\(\$actionRef,\s*\(string\)\$action\['action_ref'\]\)/,
    'action detail must bind its normalized response to the opaque route reference');
  assert.match(LIB, /\$status === 202 && \$duplicate === false/);
  assert.match(LIB, /\$status === 200 && \$duplicate === true/);
});

test('strict transport and truthful state distinctions remain pinned', () => {
  assert.match(LIB, /strtolower\(\(string\)\(\$parts\['scheme'\]/);
  assert.match(LIB, /!== 'https'/);
  assert.match(LIB, /CURLOPT_FOLLOWLOCATION\s*=>\s*false/);
  assert.match(LIB, /CURLOPT_SSL_VERIFYPEER\s*=>\s*true/);
  assert.match(LIB, /MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES/);
  for (const state of ['complete', 'unavailable', 'stale', 'never_synced']) {
    assert.match(LIB, new RegExp(`'${state}'`));
  }
  assert.match(PAGE, /Test data only/);
  assert.match(PAGE, /Protection modules/);
  assert.match(LIB, /\['enabled', 'disabled', 'unknown'\]/);
  assert.match(PAGE, /A recent detection is not labeled as an active infection/);
});

test('provider identifiers are removed before presentation and mappings are never guessed', () => {
  assert.match(LIB, /Raw provider IDs are rejected/);
  assert.match(LIB, /mp_security_gateway_contains_forbidden_data/);
  assert.doesNotMatch(PAGE, /external_company_id|external_id/);
});

test('uncertain responses keep one intent and history blocks session-loss duplicates', () => {
  assert.match(LIB, /function mp_security_gateway_pending_intent/);
  assert.match(LIB, /function mp_security_gateway_pending_intent_mark_submitted/);
  assert.match(LIB, /function mp_security_gateway_unresolved_action/);
  assert.match(PAGE, /outcome_unknown/);
  assert.match(PAGE, /reuse the exact same request identity/i);
  assert.match(PAGE, /lost browser session|independent of session correlation/i);
  assert.match(LIB, /\['requested', 'running', 'unknown'\]/);
  assert.match(PAGE, /\['succeeded', 'failed'\]/);
});

test('license, MDR, stale, and unknown evidence remain truthful', () => {
  assert.match(LIB, /mdr_company_enrollment_state/);
  assert.doesNotMatch(LIB + PAGE, /mdr_enrollment_state/);
  assert.match(PAGE, /Company MDR enrollment/);
  assert.match(PAGE, /does not establish endpoint MDR telemetry or MDR dashboard monitoring/);
  assert.match(PAGE, /zero license-slot evidence/);
  assert.match(PAGE, /\$selected\['license_state'\]\s*!==\s*'active'/);
  assert.match(PAGE, /does not confirm current endpoint coverage/);
  assert.match(PAGE, /Stale, unavailable, offline, expired, none, or unknown evidence fails closed/);
  assert.match(PAGE, /did not assume failure or success/);
  assert.match(PAGE, /Current approved API boundary/);
  assert.match(PAGE, /Policy catalog, quarantine, incidents\/MDR findings, and Event Push are not exposed by this reader/);
  assert.match(PAGE, /does not present those unavailable read families as empty/);
});

test('guided security review keeps data limits visible while provider detail is collapsed', () => {
  const inventoryAt = PAGE.indexOf('<h3>Computers and security status</h3>');
  const syncAt = PAGE.indexOf('id="security-sync-details"');
  const licenseAt = PAGE.indexOf('id="security-license-details"');
  const providerAt = PAGE.indexOf('id="security-provider-details"');
  assert.ok(inventoryAt > 0 && syncAt > inventoryAt && licenseAt > inventoryAt && providerAt > inventoryAt,
    'provider setup and legal context must no longer bury the computer reports');
  for (const id of ['security-sync-details', 'security-license-details', 'security-provider-details']) {
    assert.match(PAGE, new RegExp(`<details class="card mp-adv security-technical" id="${id}">`),
      `${id} remains keyboard-accessible and closed on first load`);
  }
  const initialContext = PAGE.slice(PAGE.indexOf("layout_header('Detailed reports'"), inventoryAt);
  assert.doesNotMatch(initialContext, /<details\b/);
  for (const warning of ['Current software does not confirm a computer is threat-free',
    'Opening this page does not run a scan or change protection', 'Test data only',
    'Automatic report updates are off', 'retrying after a failure',
    'Current coverage cannot be confirmed', 'Ask the security team to review coverage',
    'provider reports zero license slots']) {
    assert.ok(initialContext.includes(warning), `important warning is initially visible: ${warning}`);
  }
  assert.match(PAGE, /<summary>Technical details: software versions and protection modules<\/summary>/);
  assert.ok(PAGE.indexOf('Endpoint currently reported infected:') < PAGE.indexOf('<summary>Technical details:'),
    'infection evidence must remain outside the closed technical fold');
  assert.match(PAGE, /#security-computer-detail/);
  assert.match(PAGE, /Through this connection Milepost cannot uninstall BEST, change policy, quarantine files, isolate devices, approve MDR responses, or alter licensing/);
  assert.match(PAGE, /not reported as successful until the gateway records a terminal provider result/);
});
