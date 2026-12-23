import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const page = readFileSync('portal/public/bitdefender.php', 'utf8');
const actions = readFileSync('portal/lib/bitdefender_setup_actions.php', 'utf8');
test('client connection executes its scoped contract and display tests', () => {
  assert.match(execFileSync('php', ['portal/tests/bitdefender_customers_test.php'], {encoding:'utf8'}), /BITDEFENDER CUSTOMER TESTS PASSED/);
});
test('client mapping uses the owned selected client and validates the session before anything is asked', () => {
  assert.match(page, /\$clients = mp_bd_workspace_clients\(db\(\)\)/);
  assert.match(page, /\$clientId > 0 && \$client === null/);
  assert.match(page, /\$installationPost \? \['admin', 'tech'\] : \['admin'\]/);
  const form = page.indexOf('mp_bd_customer_form_valid($_POST, $_SESSION)');
  assert.ok(form > 0 && form < page.indexOf('csrf_check();') && page.indexOf('csrf_check();') < page.indexOf('mp_bd_setup_submit('));
  assert.match(page, /mp_bd_setup_submit\(db\(\), \$slug, \$rawConfig, \$user, \$client, \$_POST\)/);
  // The connection is made in one place, for an administrator of an enabled tenant, and for the page's own client.
  assert.match(actions, /\$admin = \(\$user\['role'\] \?\? ''\) === 'admin';/);
  assert.match(actions, /'customerCanMap' => \$admin && \$on\(mp_bd_customer_config\(\$raw, true\)\)/);
  assert.match(actions, /'connect_client' => \$access\['customerCanMap'\] \? mp_bd_setup_connect\(/);
  assert.match(actions, /mp_bd_customer_connect\(\$slug, \$client, \$user,/);
  assert.doesNotMatch(page + actions, /mp_bd_customer_connect\([\s\S]*mp_bd_customer_connect\(/);
  assert.doesNotMatch(page + actions, /\$(?:_GET|_POST|post)\[['"](?:tenant|tenant_id|customer_id|suite_customer_id|actor|role)['"]\]/);
});
test('customer mode requires customer storage and both scoped catalogues before enabling installation', () => {
  const source = readFileSync('portal/lib/bitdefender_deploy_store.php','utf8');
  // The customer branch ends at its own closing brace, before the account-wide catalogue.
  const customerMode = source.match(/^([ \t]*)if \(mp_bd_customer_deployment_pending\b[\s\S]*?^\1\}/m)?.[0] ?? '';
  assert.match(customerMode, /mp_bd_customer_deployment_pending\(\$rawConfig, \$slug\)/);
  assert.match(customerMode, /bd_customer_storage_ready\(\$pdo\)/);
  const decision = [
    '$reason = bd_customer_evidence_reason($owner, $catalogue, $inventory, $clientBound);',
    'if ($reason !== null) {',
    "$eligibility = ['ok' => false, 'reason' => $reason];",
    '} else {',
    "$packages = $catalogue['data'];",
  ].join(' ');
  assert.ok(customerMode.replace(/\s+/g, ' ').includes(decision), 'only a null evidence reason opens the packages branch');
  assert.equal((customerMode.match(/\$packages\s*=(?!=)/g) ?? []).length, 1, 'no other customer branch can assign packages');

  const deployment = readFileSync('portal/lib/bitdefender_customer_deployment.php', 'utf8');
  const evidenceReason = deployment.match(/^function bd_customer_evidence_reason\b[\s\S]*?^\}/m)?.[0] ?? '';
  const body = evidenceReason.slice(evidenceReason.indexOf('{')).replace(/\s+/g, ' ');
  assert.equal(body, [
    '{',
    "if ($owner === null) return 'customer_evidence_unavailable';",
    '$failures = [];',
    'foreach ([$catalogue, $inventory] as $read) {',
    "if (($read['ok'] ?? false) !== true) $failures[] = bd_customer_read_failure_code($read, $bound);",
    '}',
    "foreach (['customer_company_not_linked', 'customer_mapping_changed', 'customer_package_changed', 'customer_gateway_busy',",
    "'customer_gateway_slow', 'customer_gateway_unavailable'] as $reason) {",
    'if (in_array($reason, $failures, true)) return $reason;',
    '}',
    "return bd_customer_binding_same($catalogue['binding'] ?? [], $inventory['binding'] ?? []) ? null : 'customer_mapping_changed';",
    '}',
  ].join(' '), 'a failed read always refuses, and only the binding check can end without a refusal');
  // Every code a failed read can have must be in that list, or the read would not refuse.
  const failureCode = deployment.match(/^function bd_customer_read_failure_code\b[\s\S]*?^\}/m)?.[0] ?? '';
  const codes = [...failureCode.matchAll(/'(customer_[a-z_]+)'/g)].map(([, code]) => code);
  const listed = [...(body.match(/foreach \(\[('customer_[^\]]*)\] as \$reason\)/)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map(([, code]) => code);
  assert.deepEqual([...new Set(codes)].sort(), [...listed].sort(), 'the refusal list holds every code a failed read can have');
  assert.match(failureCode, /default => 'customer_gateway_unavailable'/, 'an unknown failure is an outage, never a pass');
  assert.match(evidenceReason,
    /return bd_customer_binding_same\(\$catalogue\['binding'\] \?\? \[\], \$inventory\['binding'\] \?\? \[\]\)\s*\?\s*null\s*:\s*'customer_mapping_changed';/,
    'the evidence helper must refuse mismatched package and inventory bindings');
  assert.match(execFileSync('php', ['portal/tests/bitdefender_customer_deployment_test.php'], {encoding:'utf8'}), /BITDEFENDER CUSTOMER DEPLOYMENT TESTS PASSED/);
});
