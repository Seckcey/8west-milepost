<?php
declare(strict_types=1);
/* T04 A127 conserved-unit replacement preparation, DB-free plus an SQLite fixture of the read-only
   bridge reads. The recording, INSTALL, finishing and first-link paths, their locks, the protected
   migration and the independent connection run on MySQL in
   customer_protection_replacement_prepare_mysql_test.php. */
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
$CONFIG = ['tenancy' => ['mode' => 'pool']];
if (!defined('MP_SQL_NOT_AN_ALIAS')) {
    preg_match('/^const MP_SQL_NOT_AN_ALIAS = \[(.*?)\];/ms', (string)file_get_contents(__DIR__ . '/../lib/tenancy.php'), $match);
    preg_match_all("/'([A-Z_]+)'/", $match[1], $words); define('MP_SQL_NOT_AN_ALIAS', $words[1]);
}
require_once __DIR__ . '/../lib/bitdefender_reconcile_worker.php';
require_once __DIR__ . '/../lib/customer_protection_replacement_prepare.php';
function prepare_check(bool $ok, string $name): void { global $checks; if (!$ok) throw new RuntimeException($name); $checks++; }
function prepare_refused(callable $run, string $reason, string $name): void
{
    try { $run(); } catch (MpCbpRefused $e) { prepare_check($e->reason === $reason, $name . ': ' . $e->reason); return; }
    throw new RuntimeException($name . ': accepted');
}
$checks = 0;
// The PUBLIC documented vector key: the bytes 0x00..0x1f. Not a credential.
$key = implode('', array_map('chr', range(0, 31)));

// 1. The canonical grant: byte-identical to the Gateway's documented vector (domain grantVectorBody).
$grant = ['version' => 1, 'aud' => 'milepost-replacement-start', 'purpose' => 'customer-protection-replacement-prepare', 'tenant_key' => '8west',
    'customer_id' => '01234567-89ab-4def-8123-456789abcdef', 'identity_tenant' => 'client-example', 'member_subject' => 't5u1',
    'root_allocation_id' => str_repeat('1', 32), 'root_intent_id' => str_repeat('4', 32), 'root_request_key' => str_repeat('3', 32),
    'protection_resource_id' => str_repeat('2', 32), 'current_allocation_id' => str_repeat('1', 32), 'current_allocation_revision' => '3',
    'from_intent_id' => str_repeat('4', 32), 'old_device_identity_sha256' => str_repeat('b', 64), 'new_intent_id' => str_repeat('5', 32),
    'new_device_identity_sha256' => str_repeat('c', 64), 'relationship_ref' => str_repeat('6', 32), 'relationship_revision' => '1',
    'scope_sha256' => str_repeat('e', 64), 'package_ref' => 'pkg_' . str_repeat('c', 32), 'package_facts_sha256' => str_repeat('d', 64),
    'review_reference' => 'bdc-' . str_repeat('7', 32), 'requested_by' => 7, 'requester_role' => 'tech', 'authority_basis' => 'trial',
    'authority_reference' => str_repeat('a', 32), 'authority_revision' => '1', 'lease_expires_at' => 1700000060, 'old_evidence_revision' => '2',
    'old_evidence_sha256' => str_repeat('9', 64), 'observed_at' => 1700000010, 'expires_at' => 1700000040];
$vector = '{"version":1,"aud":"milepost-replacement-start","purpose":"customer-protection-replacement-prepare","tenant_key":"8west",'
    . '"customer_id":"01234567-89ab-4def-8123-456789abcdef","identity_tenant":"client-example","member_subject":"t5u1",'
    . '"root_allocation_id":"' . str_repeat('1', 32) . '","root_intent_id":"' . str_repeat('4', 32) . '","root_request_key":"'
    . str_repeat('3', 32) . '","protection_resource_id":"' . str_repeat('2', 32) . '","current_allocation_id":"' . str_repeat('1', 32)
    . '","current_allocation_revision":"3","from_intent_id":"' . str_repeat('4', 32) . '","old_device_identity_sha256":"' . str_repeat('b', 64)
    . '","new_intent_id":"' . str_repeat('5', 32) . '","new_device_identity_sha256":"' . str_repeat('c', 64) . '","relationship_ref":"'
    . str_repeat('6', 32) . '","relationship_revision":"1","scope_sha256":"' . str_repeat('e', 64) . '","package_ref":"pkg_' . str_repeat('c', 32)
    . '","package_facts_sha256":"' . str_repeat('d', 64) . '","review_reference":"bdc-' . str_repeat('7', 32)
    . '","requested_by":7,"requester_role":"tech","authority_basis":"trial","authority_reference":"' . str_repeat('a', 32)
    . '","authority_revision":"1","lease_expires_at":1700000060,"old_evidence_revision":"2","old_evidence_sha256":"' . str_repeat('9', 64)
    . '","observed_at":1700000010,"expires_at":1700000040}';
prepare_check(array_keys($grant) === MP_CPRP_GRANT_KEYS && json_encode($grant, JSON_UNESCAPED_SLASHES) === $vector && strlen($vector) === 1553,
    'the 33 grant fields in order encode to the exact 1553-byte Gateway vector');
$sign = static fn(string $body, string $context = MP_CPRP_PREPARE_CONTEXT): string => mp_cprp_mac($key, $context, $body);
prepare_check($sign($vector) === hash_hmac('sha256', "milepost-protection-replacement-prepare-v1\n" . hash('sha256', $vector), $key)
    && $sign($vector) !== $sign($vector, MP_CPRP_COMMIT_CONTEXT) && $sign($vector) !== hash_hmac('sha256', $vector, $key),
    'the grant MAC is the purpose context, one LF and the body digest, distinct from the commit purpose and from a raw-body MAC');
prepare_check(mp_cprp_grant($vector, $sign($vector), $key, 1700000020) === $grant, 'the authenticated exact grant decodes');

// 2. Authenticated first, then closed: every other byte string grants nothing.
prepare_refused(fn() => mp_cprp_grant($vector, str_repeat('0', 64), $key, 1700000020), 'replacement_grant_invalid', 'a wrong signature');
prepare_refused(fn() => mp_cprp_grant($vector, $sign($vector, MP_CPRP_COMMIT_CONTEXT), $key, 1700000020), 'replacement_grant_invalid',
    'a commit-purpose MAC over the grant');
prepare_refused(fn() => mp_cprp_grant($vector, strtoupper($sign($vector)), $key, 1700000020), 'replacement_grant_invalid', 'an uppercase signature');
prepare_refused(fn() => mp_cprp_grant($vector, null, $key, 1700000020), 'replacement_grant_invalid', 'a missing signature header');
prepare_refused(fn() => mp_cprp_grant($vector, $sign($vector), str_repeat('k', 32), 1700000020), 'replacement_grant_invalid', 'another key');
$backslash = chr(92); // a genuine JSON escape on disk
foreach ([
    'reordered' => str_replace('{"version":1,"aud":"milepost-replacement-start"', '{"aud":"milepost-replacement-start","version":1', $vector),
    'duplicate' => str_replace('"tenant_key":"8west",', '"tenant_key":"8west","tenant_key":"8west",', $vector),
    'escaped alias' => str_replace('"tenant_key":"8west",', '"tenant' . $backslash . 'u005fkey":"8west",', $vector),
    'unknown' => substr($vector, 0, -1) . ',"license_key":"x"}',
    'whitespace' => preg_replace('/,/', ', ', $vector, 1),
    'trailing newline' => $vector . "\n",
    'quoted integer' => str_replace('"requested_by":7', '"requested_by":"7"', $vector),
    'numeric revision' => str_replace('"relationship_revision":"1"', '"relationship_revision":1', $vector),
    're-encoded escape' => str_replace('"client-example"', '"client' . $backslash . 'u002dexample"', $vector),
    'null field' => str_replace('"scope_sha256":"' . str_repeat('e', 64) . '"', '"scope_sha256":null', $vector),
    'another audience' => str_replace('milepost-replacement-start', 'milepost-replacement-read', $vector),
    'another purpose' => str_replace('customer-protection-replacement-prepare', 'customer-protection-start', $vector),
    'uppercase digest' => str_replace(str_repeat('e', 64), str_repeat('E', 64), $vector),
    'leading zero revision' => str_replace('"current_allocation_revision":"3"', '"current_allocation_revision":"03"', $vector),
    'role outside the list' => str_replace('"requester_role":"tech"', '"requester_role":"viewer"', $vector),
    'window of 31 s' => str_replace(['"lease_expires_at":1700000060', '"expires_at":1700000040'], ['"lease_expires_at":1700000060', '"expires_at":1700000041'], $vector),
    'expires after the authority lease' => str_replace('"lease_expires_at":1700000060', '"lease_expires_at":1700000039', $vector),
    'expires at the read' => str_replace('"expires_at":1700000040', '"expires_at":1700000010', $vector),
    'none authority' => str_replace('"authority_basis":"trial"', '"authority_basis":"none"', $vector),
    'paid reference not decimal' => str_replace('"authority_basis":"trial"', '"authority_basis":"paid"', $vector),
    'same computer' => str_replace(str_repeat('c', 64), str_repeat('b', 64), $vector),
    'customer not a v4 uuid' => str_replace('01234567-89ab-4def', '01234567-89ab-1def', $vector),
    'oversized' => $vector . str_repeat(' ', MP_CPRP_GRANT_MAX),
] as $name => $raw) {
    prepare_refused(fn() => mp_cprp_grant($raw, $sign($raw), $key, 1700000020), 'replacement_grant_invalid', 'a correctly signed but non-canonical grant: ' . $name);
}
prepare_refused(fn() => mp_cprp_grant($vector, $sign($vector), $key, 1700000040), 'replacement_grant_expired', 'a grant is refused at its expiry on this clock');
$paid = str_replace(['"authority_basis":"trial","authority_reference":"' . str_repeat('a', 32) . '","authority_revision":"1"'],
    ['"authority_basis":"paid","authority_reference":"42","authority_revision":"0"'], $vector);
prepare_check(mp_cprp_grant($paid, $sign($paid), $key, 1700000020)['authority_revision'] === '0', 'a paid authority has a decimal reference and a revision from 0');

// 3. The grant must bind the exact step, its current leaf at the posted revision and its reviewed facts.
$step = ['step_id' => str_repeat('6', 32), 'step_request_key' => str_repeat('8', 32), 'tenant_id' => 7, 'client_id' => 21,
    'customer_id' => '01234567-89ab-4def-8123-456789abcdef', 'identity_tenant' => 'client-example', 'member_subject' => 't5u1', 'head_revision' => 1,
    'protection_resource_id' => str_repeat('2', 32), 'root_intent_id' => str_repeat('4', 32), 'root_request_key' => str_repeat('3', 32),
    'root_allocation_id' => str_repeat('1', 32), 'predecessor_step_id' => null, 'from_intent_id' => str_repeat('4', 32),
    'from_allocation_id' => str_repeat('1', 32), 'from_device_identity_sha256' => str_repeat('b', 64), 'from_agent_id' => 11,
    'new_intent_id' => str_repeat('5', 32), 'new_device_identity_sha256' => str_repeat('c', 64), 'new_agent_id' => 12,
    'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1, 'package_ref' => 'pkg_' . str_repeat('c', 32),
    'package_facts_hash' => str_repeat('d', 64), 'review_reference' => 'bdc-' . str_repeat('7', 32), 'review_expires_at' => gmdate('Y-m-d H:i:s', 1700000900),
    'requested_by' => 7, 'requester_role' => 'tech', 'scope_sha256' => str_repeat('e', 64), 'created_at' => gmdate('Y-m-d H:i:s', 1700000000)];
prepare_check(mp_cprp_grant_binds($grant, $step, '3'), 'the vector binds its step at the posted revision');
prepare_check(!mp_cprp_grant_binds($grant, $step, '4'), 'a grant for another revision of the current leaf binds nothing');
foreach (['step_id' => str_repeat('9', 32), 'from_allocation_id' => str_repeat('9', 32), 'root_request_key' => str_repeat('9', 32),
    'new_device_identity_sha256' => str_repeat('f', 64), 'scope_sha256' => str_repeat('f', 64), 'head_revision' => 2, 'requested_by' => 8,
    'review_expires_at' => gmdate('Y-m-d H:i:s', 1700000030), 'package_facts_hash' => str_repeat('f', 64)] as $field => $value) {
    prepare_check(!mp_cprp_grant_binds($grant, [$field => $value] + $step, '3'), 'a grant for another step fact binds nothing: ' . $field);
}
prepare_check(mp_cprp_scope_sha256($step) === mp_cprp_scope_sha256(['state' => 'x', 'head_revision' => 9] + $step)
    && mp_cprp_scope_sha256($step) !== mp_cprp_scope_sha256(['from_allocation_id' => str_repeat('9', 32)] + $step),
    'the step scope binds the root, current leaf and NEW intent, not its revision or derived state');

// 4. The signed commit result of the Gateway's finalization.
$view = static fn(string $id, string $state, string $revision, string $requestKey): array => ['allocation_id' => $id,
    'canonical_allocation_request_key' => $requestKey, 'allocation_revision' => $revision, 'state' => $state, 'allocation_unit' => 'household_device',
    'offer_key' => 'home_family_care_2', 'authority_basis' => 'trial', 'lease_expires_at' => 1700000060, 'protection_resource_id' => str_repeat('2', 32)];
$commit = json_encode(['replacement_request_key' => str_repeat('8', 32), 'old_allocation' => $view(str_repeat('1', 32), 'replaced', '4', str_repeat('3', 32)),
    'allocation' => $view(str_repeat('f', 32), 'active', '3', str_repeat('8', 32))], JSON_UNESCAPED_SLASHES);
prepare_check(mp_cprp_commit($commit, $sign($commit, MP_CPRP_COMMIT_CONTEXT), $key, $step)
    === ['allocation_id' => str_repeat('f', 32), 'allocation_revision' => '3', 'commit_sha256' => hash('sha256', $commit)],
    'the signed commit names the successor of the same unit');
prepare_refused(fn() => mp_cprp_commit($commit, $sign($commit), $key, $step), 'replacement_commit_invalid', 'a prepare-purpose MAC never verifies a commit');
foreach (['another request key' => str_replace('"replacement_request_key":"' . str_repeat('8', 32), '"replacement_request_key":"' . str_repeat('9', 32), $commit),
    'old not replaced' => str_replace('"state":"replaced"', '"state":"active"', $commit),
    'successor not active' => str_replace('"allocation_revision":"3","state":"active"', '"allocation_revision":"3","state":"started"', $commit),
    'another unit' => str_replace(str_repeat('2', 32), str_repeat('9', 32), $commit),
    'extra field' => substr($commit, 0, -1) . ',"note":"x"}'] as $name => $raw) {
    prepare_refused(fn() => mp_cprp_commit($raw, $sign($raw, MP_CPRP_COMMIT_CONTEXT), $key, $step), 'replacement_commit_invalid', 'a commit refuses ' . $name);
}

// 5. The three named staff forms: CSRF and exact fields before any read or Gateway call.
$csrf = str_repeat('a', 64);
$forms = ['replacement_propose' => ['csrf' => $csrf, 'action' => 'replacement_propose', 'review_token' => str_repeat('b', 48),
    'package_ref' => 'pkg_' . str_repeat('c', 32), 'confirm' => 'INSTALL BITDEFENDER', 'replaces_agent_id' => ''],
    'replacement_install' => ['csrf' => $csrf, 'action' => 'replacement_install', 'step_ref' => str_repeat('6', 32), 'confirm' => 'INSTALL BITDEFENDER'],
    'replacement_finalize' => ['csrf' => $csrf, 'action' => 'replacement_finalize', 'step_ref' => str_repeat('6', 32)]];
foreach ($forms as $action => $form) {
    prepare_check(mp_cprp_form_valid($form, ['csrf' => $csrf]), 'valid form: ' . $action);
    prepare_check(!mp_cprp_form_valid($form, ['csrf' => str_repeat('b', 64)]) && !mp_cprp_form_valid($form, []), 'CSRF mismatch refused: ' . $action);
    prepare_check(!mp_cprp_form_valid($form + ['customer_id' => '01234567-89ab-4def-8123-456789abcdef'], ['csrf' => $csrf]),
        'a browser-chosen customer is refused: ' . $action);
    $missing = $form; array_pop($missing);
    prepare_check(!mp_cprp_form_valid($missing, ['csrf' => $csrf]), 'a missing field is refused: ' . $action);
}
prepare_check(!mp_cprp_form_valid(['step_ref' => [str_repeat('6', 32)]] + $forms['replacement_finalize'], ['csrf' => $csrf])
    && !mp_cprp_form_valid(['step_ref' => 'abc'] + $forms['replacement_finalize'], ['csrf' => $csrf])
    && !mp_cprp_form_valid(['action' => 'install_computer'] + $forms['replacement_finalize'], ['csrf' => $csrf]),
    'only a 32-hex server reference names a step, and no other action borrows the forms');
prepare_check(MP_CPRP_ACTIONS === array_keys($forms), 'exactly three named replacement actions');
// The forms of the page itself, sent as a browser sends them without any button's own value.
require_once __DIR__ . '/../lib/bitdefender_customer_install_view.php';
require_once __DIR__ . '/bitdefender_form_fixture.php';
if (!function_exists('csrf_token')) { function csrf_token(): string { return $GLOBALS['csrf']; } }
foreach (['replacement_propose' => null, 'replacement_install' => ['step_ref' => str_repeat('6', 32), 'state' => 'proposed']] as $pageAction => $pageStep) {
    ob_start();
    bd_customer_replacement_render(['installationReview' => str_repeat('b', 48), 'installationReplacement' => ['enabled' => true, 'step' => $pageStep,
        'candidates' => [['agent_id' => 11, 'name' => 'Old computer']]]],
        ['may_request' => true, 'packages' => [['package_ref' => 'pkg_' . str_repeat('c', 32), 'name' => 'Sample AV']]]);
    $sent = bd_test_form((string)ob_get_clean(), $pageAction);
    prepare_check($sent['typed'] === [] && $sent['fields']['confirm'] === bd_deploy_confirmation() && mp_cprp_form_valid($sent['fields'], ['csrf' => $csrf]),
        'the server accepts the page\'s own form with nothing typed: ' . $pageAction);
}

// 6. State is derived only from the append-only history.
$history = static fn(string ...$kinds): array => array_map(static fn(string $k): array => ['event_kind' => $k], $kinds);
prepare_check(mp_cprp_state($history('proposed')) === 'proposed' && mp_cprp_state($history('proposed', 'prepared')) === 'prepared'
    && mp_cprp_state($history('proposed', 'prepared', 'job_created', 'link_prepared')) === 'job_created'
    && mp_cprp_state($history('proposed', 'prepared', 'job_created', 'completed')) === 'completed'
    && mp_cprp_state($history('proposed', 'withdrawn')) === 'withdrawn', 'each history derives exactly one state');

// 7. Default off: the replacement admission needs its own switch and benefit admission.
$gateway = ['origin' => 'https://gateway.example.invalid', 'key_id' => 'milepost-customer-allocations', 'secret' => str_repeat('g', 40)];
prepare_check(!mp_cprp_replacement_enabled(['enabled' => true, 'bridge_key' => str_repeat('ab', 32), 'gateway' => $gateway]),
    'admission alone admits no replacement');
prepare_check(!mp_cprp_replacement_enabled(['enabled' => false, 'bridge_key' => str_repeat('ab', 32), 'gateway' => $gateway, 'replacement_enabled' => true]),
    'the replacement switch alone admits nothing');
prepare_check(!mp_cprp_replacement_enabled(['enabled' => true, 'bridge_key' => str_repeat('ab', 32), 'gateway' => $gateway, 'replacement_enabled' => 'true']),
    'only exactly true admits');
prepare_check(mp_cprp_replacement_enabled(['enabled' => true, 'bridge_key' => str_repeat('ab', 32), 'gateway' => $gateway, 'replacement_enabled' => true]),
    'both switches with the keys admit replacement preparation');

// 8. The four routes are closed operations over Gateway-minted references only.
prepare_check(mp_security_gateway_protection_route('replacement_prepare', $step['customer_id'], str_repeat('1', 32))
    === ['method' => 'POST', 'path' => '/v1/tenants/8west/customers/' . $step['customer_id'] . '/allocations/' . str_repeat('1', 32) . '/replacement-prepare']
    && mp_security_gateway_protection_route('protection_resource', $step['customer_id'], str_repeat('2', 32))['method'] === 'GET'
    && mp_security_gateway_protection_route('release', $step['customer_id'], str_repeat('1', 32)) === null
    && mp_security_gateway_protection_route('replacement_finalize', $step['customer_id'], '../x') === null,
    'the protection routes are a closed operation list');

// 9. SQLite fixture of the read-only bridge reads: the closed projections, and not_found for anything else.
class PrepareFixturePDO extends PDO {
    public function prepare(string $query, array $options = []): PDOStatement|false {
        return parent::prepare(str_replace([' FOR UPDATE', ' FOR SHARE'], '', $query), $options);
    }
}
$pdo = new PrepareFixturePDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
foreach ([
    'CREATE TABLE bitdefender_deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, agent_id INTEGER, package_ref TEXT, package_name TEXT, removes_competitors TEXT, state TEXT, state_reason TEXT, job_id INTEGER, correlation_id TEXT, idempotency_key TEXT, requested_by INTEGER, ticket_hash TEXT, link_issued_at TEXT, link_delivered_at TEXT, installer_exit_code INTEGER, endpoint_ref TEXT, match_confidence TEXT, created_at TEXT, updated_at TEXT)',
    'CREATE TABLE customer_benefit_protection_intents (intent_id TEXT PRIMARY KEY, tenant_id INTEGER, tenant_key TEXT, client_id INTEGER, customer_id TEXT, identity_tenant TEXT, member_subject TEXT, allocation_request_key TEXT, request_sha256 TEXT, physical_binding_id TEXT, physical_binding_revision INTEGER, device_identity_sha256 TEXT, agent_id INTEGER, requested_by INTEGER, requester_role TEXT, company_ref TEXT, mapping_revision INTEGER, package_ref TEXT, package_facts_hash TEXT, package_facts TEXT, review_expires_at TEXT, confirmation_receipt_ref TEXT, correlation_id TEXT, owner_request_id INTEGER, allocation_id TEXT, protection_resource_id TEXT, deployment_id INTEGER, job_id INTEGER, disposition TEXT, gateway_outcome TEXT, intent_revision INTEGER, created_at TEXT, updated_at TEXT)',
    'CREATE TABLE customer_protection_replacement_steps (id INTEGER PRIMARY KEY AUTOINCREMENT, step_id TEXT UNIQUE, tenant_id INTEGER, tenant_key TEXT, client_id INTEGER, customer_id TEXT, identity_tenant TEXT, member_subject TEXT, step_request_key TEXT, head_revision INTEGER, protection_resource_id TEXT, root_intent_id TEXT, root_request_key TEXT, root_allocation_id TEXT, predecessor_step_id TEXT, from_intent_id TEXT, from_allocation_id TEXT, from_device_identity_sha256 TEXT, from_agent_id INTEGER, new_intent_id TEXT, new_device_identity_sha256 TEXT, new_agent_id INTEGER, company_ref TEXT, mapping_revision INTEGER, package_ref TEXT, package_facts_hash TEXT, review_reference TEXT, review_expires_at TEXT, requested_by INTEGER, requester_role TEXT, scope_sha256 TEXT, created_at TEXT)',
    'CREATE TABLE customer_protection_replacement_step_events (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, step_id TEXT, event_kind TEXT, current_allocation_revision TEXT, grant_sha256 TEXT, old_evidence_revision TEXT, old_evidence_sha256 TEXT, observed_at INTEGER, expires_at INTEGER, deployment_id INTEGER, allocation_id TEXT, allocation_revision TEXT, commit_sha256 TEXT, actor_user_id INTEGER, created_at TEXT)',
] as $ddl) $pdo->exec($ddl);
tenant_bind(7);
prepare_check(mp_cprp_storage_ready($pdo), 'the step history table is detected by an inline static metadata read');
$at = gmdate('Y-m-d H:i:s', 1700000000);
$pdo->exec("INSERT INTO bitdefender_deployments (id, tenant_id, agent_id, package_ref, package_name, removes_competitors, state, state_reason, job_id, correlation_id, idempotency_key, requested_by, ticket_hash, link_delivered_at, installer_exit_code, endpoint_ref, match_confidence, created_at, updated_at)
    VALUES (21, 7, 11, 'pkg_" . str_repeat('c', 32) . "', 'P', 'unknown', 'modules_active', '', 31, 'corr-1', 'bdc-" . str_repeat('1', 32) . "', 7, '', '$at', 0, 'ep_" . str_repeat('e', 32) . "', 'high', '$at', '$at')");
$intent = static fn(string $id, string $device, int $agent, ?int $deployment, string $key, string $disposition): array => ['intent_id' => $id, 'tenant_id' => 7,
    'tenant_key' => '8west', 'client_id' => 21, 'customer_id' => $step['customer_id'], 'identity_tenant' => 'client-example', 'member_subject' => 't5u1',
    'allocation_request_key' => $key, 'request_sha256' => str_repeat('d', 64), 'physical_binding_id' => substr($device, 0, 32), 'physical_binding_revision' => 5,
    'device_identity_sha256' => $device, 'agent_id' => $agent, 'requested_by' => 7, 'requester_role' => 'tech', 'company_ref' => 'cmp_' . str_repeat('a', 32),
    'mapping_revision' => 1, 'package_ref' => 'pkg_' . str_repeat('c', 32), 'package_facts_hash' => str_repeat('d', 64), 'package_facts' => '{}',
    'review_expires_at' => gmdate('Y-m-d H:i:s', 1700000900), 'confirmation_receipt_ref' => 'bdc-' . str_repeat($key[0], 32), 'correlation_id' => 'corr',
    'owner_request_id' => 1, 'allocation_id' => $deployment === null ? null : str_repeat('1', 32),
    'protection_resource_id' => $deployment === null ? null : str_repeat('2', 32), 'deployment_id' => $deployment, 'job_id' => $deployment === null ? null : 31,
    'disposition' => $disposition, 'gateway_outcome' => 'pending', 'intent_revision' => $deployment === null ? 1 : 2, 'created_at' => $at, 'updated_at' => $at];
foreach ([$intent(str_repeat('4', 32), str_repeat('b', 64), 11, 21, str_repeat('3', 32), 'job_created'),
    $intent(str_repeat('5', 32), str_repeat('c', 64), 12, null, str_repeat('7', 32), 'recorded')] as $row) {
    $pdo->prepare('INSERT INTO customer_benefit_protection_intents (' . implode(',', array_keys($row)) . ') VALUES (' . implode(',', array_fill(0, count($row), '?')) . ')')
        ->execute(array_values($row));
}
$stored = $step + ['tenant_key' => '8west'];
$pdo->prepare('INSERT INTO customer_protection_replacement_steps (' . implode(',', array_keys($stored)) . ') VALUES (' . implode(',', array_fill(0, count($stored), '?')) . ')')
    ->execute(array_values($stored));
mp_cprp_append($pdo, $stored, 'proposed', [], 7, 1700000000);
$root = $pdo->query("SELECT * FROM customer_benefit_protection_intents WHERE intent_id = '" . str_repeat('4', 32) . "'")->fetch();
$request = ['version' => 1, 'action' => 'replacement-prepare-read', 'tenant_key' => '8west', 'customer_id' => $step['customer_id'],
    'allocation_request_key' => str_repeat('3', 32), 'relationship_ref' => str_repeat('6', 32)];
$read = mp_cprp_bridge_read($pdo, $root, $request, false);
prepare_check(array_keys($read) === ['view', 'step', 'from_intent', 'new_intent'] && $read['view'] === 'replacement-prepare-read',
    'replacement-prepare-read has exactly its four keys in order');
prepare_check(array_keys($read['step']) === ['step_id', 'step_request_key', 'state', 'head_revision', 'identity_tenant', 'member_subject',
    'protection_resource_id', 'root_intent_id', 'root_request_key', 'root_allocation_id', 'predecessor_step_id', 'from_intent_id', 'from_allocation_id',
    'from_device_identity_sha256', 'new_intent_id', 'new_device_identity_sha256', 'company_ref', 'mapping_revision', 'package_ref', 'package_facts_hash',
    'review_reference', 'review_expires_at', 'requested_by', 'requester_role', 'scope_sha256', 'created_at'], 'the step projection has exactly its 26 keys');
prepare_check($read['step']['state'] === 'proposed' && $read['step']['head_revision'] === '1' && $read['step']['predecessor_step_id'] === null
    && $read['step']['review_expires_at'] === 1700000900 && $read['step']['created_at'] === 1700000000 && $read['step']['requested_by'] === 7
    && $read['from_intent']['deployment']['endpoint_ref'] === 'ep_' . str_repeat('e', 32) && $read['new_intent']['deployment'] === null
    && $read['new_intent']['disposition'] === 'recorded', 'the projection carries the derived state, typed epochs and both closed intents');
$v2 = mp_cprp_bridge_read($pdo, $root, ['action' => 'replacement-read-v2'] + $request, true);
prepare_check(array_keys($v2) === ['view', 'step', 'from_intent', 'new_intent', 'job', 'completion'] && $v2['job'] === null && $v2['completion'] === null,
    'replacement-read-v2 has no job or completion before INSTALL');
$pdo->exec("INSERT INTO bitdefender_deployments (id, tenant_id, agent_id, package_ref, package_name, removes_competitors, state, state_reason, job_id, correlation_id, idempotency_key, requested_by, ticket_hash, created_at, updated_at)
    VALUES (22, 7, 12, 'pkg_" . str_repeat('c', 32) . "', 'P', 'unknown', 'authorized', '', 32, 'corr-2', 'bdc-" . str_repeat('7', 32) . "', 7, '', '$at', '$at')");
$facts = ['current_allocation_revision' => '3', 'grant_sha256' => hash('sha256', $vector), 'old_evidence_revision' => '2',
    'old_evidence_sha256' => str_repeat('9', 64), 'observed_at' => 1700000010, 'expires_at' => 1700000040];
mp_cprp_append($pdo, $stored, 'prepared', $facts, 7, 1700000020);
mp_cprp_append($pdo, $stored, 'job_created', $facts + ['deployment_id' => 22], 7, 1700000020);
$v2 = mp_cprp_bridge_read($pdo, $root, ['action' => 'replacement-read-v2'] + $request, true);
prepare_check($v2['step']['state'] === 'job_created' && $v2['job'] === ['grant_sha256' => hash('sha256', $vector), 'old_evidence_revision' => '2',
    'old_evidence_sha256' => str_repeat('9', 64), 'observed_at' => 1700000010, 'expires_at' => 1700000040, 'created_at' => 1700000020]
    && $v2['completion'] === null, 'the consumed INSTALL grant is the job, from job_created on');
mp_cprp_append($pdo, $stored, 'completed', ['allocation_id' => str_repeat('f', 32), 'allocation_revision' => '3', 'commit_sha256' => hash('sha256', $commit)], 7, 1700000100);
$v2 = mp_cprp_bridge_read($pdo, $root, ['action' => 'replacement-read-v2'] + $request, true);
prepare_check($v2['step']['state'] === 'completed' && $v2['completion'] === ['allocation_id' => str_repeat('f', 32), 'allocation_revision' => '3',
    'commit_sha256' => hash('sha256', $commit), 'completed_at' => 1700000100], 'the completion is the signed commit digest');
prepare_check(strlen(json_encode(['contract' => MP_CBP_CONTEXT, 'ok' => true, 'result' => $v2], JSON_UNESCAPED_SLASHES)) <= 16384,
    'the read fits the Gateway response cap');
foreach (['another step' => ['relationship_ref' => str_repeat('9', 32)], 'another customer' => ['customer_id' => '11234567-89ab-4def-8123-456789abcdef'],
    'another root key' => ['allocation_request_key' => str_repeat('0', 32)]] as $name => $change) {
    prepare_refused(fn() => mp_cprp_bridge_read($pdo, $root, $change + $request, false), 'not_found', 'no step for ' . $name);
}
$newRow = $pdo->query("SELECT * FROM customer_benefit_protection_intents WHERE intent_id = '" . str_repeat('5', 32) . "'")->fetch();
prepare_refused(fn() => mp_cprp_bridge_read($pdo, $newRow, ['allocation_request_key' => str_repeat('7', 32)] + $request, true), 'not_found',
    'a NEW intent is never itself a root key');
prepare_check((int)$pdo->query('SELECT COUNT(*) FROM customer_protection_replacement_step_events')->fetchColumn() === 4, 'the reads wrote nothing');

// 9b. What Milepost knows by itself before a recorded step is installed. The page and the installation ask the same question.
$pending = ['review_expires_at' => gmdate('Y-m-d H:i:s', time() + 60)] + $step;
$offer = ['package_ref' => $step['package_ref'], 'facts_hash' => $step['package_facts_hash']];
foreach ([['in time, by the same person, with the same package', $pending, 7, [['package_ref' => 'pkg_' . str_repeat('0', 32)] + $offer, $offer], null],
    ['before anyone read the packages', $pending, 7, null, null],
    ['another person', $pending, 8, [$offer], 'replacement_other_requester'],
    ['its review is over', ['review_expires_at' => gmdate('Y-m-d H:i:s', time())] + $pending, 7, [$offer], 'replacement_expired'],
    ['its package changed', $pending, 7, [['facts_hash' => str_repeat('0', 64)] + $offer], 'customer_package_changed'],
    ['its package is gone', $pending, 7, [['package_ref' => 'pkg_' . str_repeat('0', 32)] + $offer], 'customer_package_changed'],
    ['no package at all', $pending, 7, [], 'customer_package_changed']] as [$label, $recorded, $person, $packages, $refusal]) {
    prepare_check(mp_cprp_step_refusal($recorded, $person, $packages) === $refusal, 'a recorded step: ' . $label);
}

// 10. Plain-language refusals; everything else falls back to the earlier texts.
foreach (['replacement_not_admitted', 'replacement_legacy_history', 'replacement_pending', 'replacement_not_pending', 'replacement_other_requester', 'replacement_expired', 'replacement_old_not_free',
    'replacement_grant_invalid', 'replacement_grant_expired', 'replacement_unproven', 'replacement_outcome_unknown', 'replacement_requires_preparation'] as $reason) {
    $text = mp_cprp_reason_text($reason);
    prepare_check(!str_contains($text, $reason) && (str_contains($text, 'Nothing') || str_contains($text, 'nothing')),
        'a replacement refusal is explained without its code: ' . $reason);
}
prepare_check(mp_cprp_reason_text('new_admission_off') === mp_cbp_reason_text('new_admission_off'), 'other refusals keep the benefit text');
echo "PASS customer protection replacement prepare: $checks checks\n";
