<?php
/** EDR subjects, provider contract and operator controls without a database or live gateway. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_auto_provision.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';
require_once __DIR__ . '/../lib/bitdefender_deploy.php';
require_once __DIR__ . '/../lib/audit_trail.php';

function edr_check(bool $ok, string $message): void {
    if (!$ok) throw new RuntimeException($message);
}
function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
function csrf_token(): string { return str_repeat('a', 64); }
// The real POST handler receives the same live offers as the UI. Isolate its DB and audit boundaries.
function bd_deploy_page_context(PDO $pdo, array $agent, array $user, array $raw, ...$more): array { return $GLOBALS['postContext']; }
function audit(?int $userId, ?int $agentId, string $action, string $detail): void {
    $GLOBALS['postAudit'] = [$userId, $agentId, $action, $detail];
}

$slug = 'tenant-a';
$customer = '01234567-89ab-4def-8123-456789abcdef';
$client = ['name' => 'Harbor', 'suite_customer_id' => $customer];
$admin = ['id' => 7, 'role' => 'admin'];
$old = 'Harbor - Windows';
$on = 'Harbor - Windows - EDR on (2)';
$off = 'Harbor - Windows - EDR off (3)';
edr_check(mp_bd_auto_package_name('Harbor') === $old && mp_bd_auto_package_name('Harbor', 0, false) === $old, 'unchanged first subject');
edr_check(mp_bd_auto_package_name('Harbor', 1, true) === $on && mp_bd_auto_package_name('Harbor', 2, false) === $off, 'successive generation subjects');
$row = $client + ['kind' => 'package', 'state' => 'submitted', 'operation_ref' => null, 'reason_code' => '',
    'edr_mode' => 'on', 'package_generation' => 1, 'attempts' => 1, 'edr_attempt' => 'edr_on',
    'retired_package_names' => json_encode([$old])];
edr_check(mp_bd_auto_row_package_name($row) === $on && mp_bd_auto_row_package_name($client) === $old, 'joined and legacy rows');
$long = ['name' => str_repeat('é', 119)] + $row;
edr_check(mp_bd_auto_client_issue(['package_generation' => 0] + $long, 'package') === null
    && mp_bd_auto_client_issue($long, 'package') === 'name_invalid', 'generation suffix counts toward the byte limit');
foreach ([[null, null, true], [null, 'mspSecureEssentials', false], ['off', null, false], ['off', 'mspSecurePlus', false],
    ['off', 'mspSecureEssentials', false], ['on', 'mspSecurePlus', true], ['on', null, true]] as [$mode, $model, $sensor]) {
    $payload = mp_bd_auto_package_payload($client, $admin, $model, $mode);
    edr_check($payload['modules']['edrSensor'] === $sensor && $payload['modules']['antimalware'], 'only the EDR module follows the choice');
}
edr_check(mp_bd_auto_package_payload($row, $admin, null, 'on')['name'] === $on, 'posted generation name');
$oldCatalogue = [['name' => $old], ['name' => 'Manually created']];
edr_check(mp_bd_auto_package_satisfied($oldCatalogue, $client) && !mp_bd_auto_package_satisfied([], $client), 'legacy catalogue availability');
edr_check(!mp_bd_auto_package_satisfied($oldCatalogue, $row) && !mp_bd_auto_package_satisfied([['name' => strtolower($on)]], $row)
    && mp_bd_auto_package_satisfied([['name' => $on]], $row), 'only an exact later-generation name satisfies its row');
edr_check(mp_bd_auto_package_name_exists([['name' => strtolower($on)]], $row)
    && !mp_bd_auto_package_name_exists($oldCatalogue, $row), 'conflict checks use the case-folded current subject');

$now = time();
$op = ['operation_ref' => 'op_' . str_repeat('a', 32), 'customer_id' => $customer, 'kind' => 'package', 'name' => $on,
    'state' => 'failed', 'rejection_code' => 'provider_rejected_parameters', 'created_at' => gmdate('c', $now), 'updated_at' => gmdate('c', $now)];
$pinned = ['operation_ref' => $op['operation_ref']] + $row;
$decide = static fn($r, $o) => mp_bd_auto_next($r, ['ok' => true, 'data' => ['operation' => $o]], null, $now);
$decision = $decide($pinned, $op);
edr_check(!mp_bd_auto_can_fallback($pinned, $op) && $decision['state'] === 'needs_admin'
    && $decision['reason_code'] === 'edr_not_licensed' && $decision['next_attempt_at'] === null, 'explicit on holds a definite EDR rejection');
$default = ['package_generation' => 0, 'edr_mode' => null] + $pinned;
$legacyOp = ['name' => $old] + $op;
edr_check(mp_bd_auto_can_fallback($default, $legacyOp) && $decide($default, $legacyOp)['state'] === 'queued', 'default retains its fallback');
edr_check(!mp_bd_auto_can_fallback(['edr_mode' => 'off'] + $default, $legacyOp), 'an explicit off never authorizes a fallback');
edr_check(mp_bd_edr_effective(null) && !mp_bd_edr_effective(['edr_mode' => 'off']), 'default and explicit choice');
edr_check(mp_bd_edr_current_package_edr(null, null) === true, 'a client with no choice or package history defaults to on');
foreach (['verified|fallback', 'verified|fallback_created'] as $marker) {
    edr_check(mp_bd_edr_current_package_edr(null, ['state' => 'done', 'reason_code' => $marker]) === false, 'legacy fallback marker ' . $marker);
}
edr_check(mp_bd_edr_current_package_edr(null, ['state' => 'done', 'reason_code' => 'verified', 'template_reason' => 'edr_off_essentials']) === false
    && mp_bd_edr_current_package_edr(null, ['state' => 'done', 'reason_code' => 'verified']) === true, 'legacy template evidence');

$post = ['action' => 'set_edr_choice', 'csrf' => csrf_token(), 'edr' => 'off'];
$session = ['csrf' => csrf_token()];
edr_check(mp_bd_edr_form_valid($post, $session), 'valid choice');
foreach ([$post + ['client_id' => 7], ['edr' => 'default'] + $post, ['edr' => []] + $post, ['csrf' => 'wrong'] + $post,
    ['action' => 'retry_provision'] + $post] as $bad) edr_check(!mp_bd_edr_form_valid($bad, $session), 'refuse malformed form');

$raw = ['enabled' => true, 'base_url' => 'https://gateway.example.test', 'tenant_slugs' => [$slug],
    'key_id' => 'reader', 'hmac_secret' => str_repeat('r', 32), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => [$slug], 'customer_provisioning_enabled' => true,
    'customer_provisioning_key_id' => 'creator', 'customer_provisioning_hmac_secret' => str_repeat('w', 32)];
$config = mp_bd_provision_config($raw);
$binding = ['tenant' => $slug, 'customer_id' => $customer, 'company_ref' => 'cmp_' . str_repeat('b', 32), 'mapping_revision' => 1];
$facts = ['protection_model' => 'mspSecureEssentials', 'expired' => false, 'observed_at' => gmdate('c', $now)];
$view = ['binding' => $binding, 'source_mode' => 'live', 'subscription' => $facts, 'changeable_to' => []];
$read = static function (array $reply, int $status = 200) use ($config, $slug, $customer, $now): array {
    $wire = [];
    $result = mp_bd_subscription_read($slug, $customer, $config,
        static function ($url, $headers, $timeout, $limit, $method, $body) use (&$wire, $reply, $status): array {
            $wire = [$method, $url, $body, $headers];
            return ['status' => $status, 'error' => '', 'body' => json_encode($reply, JSON_THROW_ON_ERROR)];
        }, $now);
    $path = "/v1/tenants/$slug/customers/$customer/subscription";
    edr_check($wire[0] === 'GET' && $wire[1] === $config['base_url'] . $path && $wire[2] === '', 'exact G1 method and bare path');
    $headers = [];
    foreach ($wire[3] as $header) { [$key, $value] = explode(': ', $header, 2); $headers[$key] = $value; }
    edr_check($headers['X-8West-Key-Id'] === 'creator' && $headers['X-8West-Signature'] === mp_security_gateway_sign(
        $config['hmac_secret'], 'GET', $path, (string)$now, $headers['X-8West-Nonce'], ''), 'provisioning signature');
    return $result;
};
edr_check($read($view)['data'] === $view && $read(['changeable_to' => ['mspSecurePlus']] + $view)['ok'], 'validated G1 facts and known targets');
foreach ([$view + ['provider_text' => 'private'], ['source_mode' => 'mock'] + $view,
    ['subscription' => $facts + ['extra' => 1]] + $view, ['subscription' => ['expired' => 0] + $facts] + $view,
    ['binding' => ['tenant' => 'other'] + $binding] + $view, ['binding' => ['customer_id' => '11234567-89ab-4def-8123-456789abcdef'] + $binding] + $view,
    ['subscription' => ['observed_at' => gmdate('c', $now - 901)] + $facts] + $view,
    ['subscription' => ['protection_model' => '<new>'] + $facts] + $view, ['changeable_to' => ['unknown']] + $view,
    ['changeable_to' => (object)[]] + $view, ['changeable_to' => (object)['0' => 'mspSecurePlus']] + $view] as $bad) {
    edr_check(!$read($bad)['ok'], 'invalid response or foreign plan treated as unknown');
}
edr_check(!$read([], 404)['ok'] && !$read(['error' => ['reason' => 'subscription_unavailable']], 502)['ok'], 'gateway outage and old route are unknown');
$foreignCompany = ['binding' => ['company_ref' => 'cmp_' . str_repeat('f', 32)] + $binding] + $view;
$sameClientDifferentCompany = mp_bd_edr_bound_subscription($binding, $config,
    static fn() => ['status' => 200, 'error' => '', 'body' => json_encode($foreignCompany)]);
edr_check($sameClientDifferentCompany === ['binding' => $binding, 'subscription' => null], 'another company under the same customer cannot supply an Essentials block');

$ledger = static fn(array $ops): Closure => static fn(): array =>
    ['status' => 200, 'error' => '', 'body' => json_encode(['operations' => $ops])];
edr_check(mp_bd_auto_receipt($slug, $row, $config, $ledger([$legacyOp])) === ['ok' => true, 'data' => ['operation' => null]],
    'retired receipt does not hold a generation with a reserved intent');
edr_check(mp_bd_auto_receipt($slug, $row, $config, $ledger([$legacyOp, $op]))['data']['operation'] === $op
    && !mp_bd_auto_receipt($slug, $row, $config, $ledger([['name' => 'Manual'] + $op]))['ok'], 'current receipt is selected, unrelated receipts still guard a lost send');

$settings = ['edr_mode' => 'on', 'package_generation' => 1, 'retired_package_names' => [$old], 'current_package_name' => $on, 'package_state' => 'queued'];
$items = array_map(static fn($name) => ['name' => $name, 'package_ref' => 'pkg_' . substr(hash('sha256', $name), 0, 32)],
    [$old, $on, 'Manual', '8 West Secure Plus - Harbor']);
$offers = mp_bd_edr_package_offers($items, $settings);
edr_check(array_column($offers['packages'], 'name') === [$on, 'Manual', '8 West Secure Plus - Harbor']
    && $offers['current_package_name'] === $on && !$offers['package_preparing'], 'filter keeps manual and customer-order packages');
$storeSource = file_get_contents(__DIR__ . '/../lib/bitdefender_deploy_store.php');
edr_check(preg_match('/^function bd_deploy_refuse\(.*?^function bd_deploy_handle_request\(.*?^\}/ms', $storeSource, $handler) === 1,
    'load the actual submission and refusal handlers');
eval($handler[0]);
function bd_request_still_allowed(): bool { return true; }
$postContext = ['eligibility' => ['ok' => true], 'packages' => $offers['packages'], 'customer' => ['binding' => $binding]];
$noDb = new class extends PDO { public function __construct() {} };
$deployConfig = $raw + ['deploy_enabled' => true, 'deploy_key_id' => 'deployer', 'deploy_hmac_secret' => str_repeat('d', 32)];
foreach (['install_computer', 'replacement_propose'] as $action) {
    $postAudit = null;
    $reply = bd_deploy_handle_request($noDb, ['id' => 5], $admin, ['action' => $action, 'confirm' => 'INSTALL BITDEFENDER',
        'package_ref' => $items[0]['package_ref']], $deployConfig);
    edr_check($reply[0] === 'err' && $postAudit === [7, 5, 'bitdefender_deploy_refused', 'reason=package_not_offered'],
        'POST refuses and audits a retired reference for ' . $action);
}
foreach ([null, 'Renamed elsewhere'] as $missing) {
    foreach (['queued', 'submitted'] as $state) {
        $offers = mp_bd_edr_package_offers($items, ['current_package_name' => $missing, 'package_state' => $state] + $settings);
        edr_check($offers['packages'] === $items && $offers['current_package_name'] === null && $offers['package_preparing'], 'keep earlier packages pending catalogue confirmation in ' . $state);
    }
}
edr_check(mp_bd_edr_package_offers($items, null)['packages'] === $items, 'client without a choice sees the original catalogue');
edr_check(!mp_bd_edr_package_offers($items, ['current_package_name' => null, 'package_generation' => 0] + $settings)['package_preparing'],
    'a first-generation package is never announced as a replacement');

// Which package a person gets without picking one.
$unrecorded = ['current_package_name' => null] + $settings;
foreach ([
    'recorded and offered' => [[$old, 'Manual', $on], $settings, [$on, 'recorded']],
    'recorded, gone, one other left' => [['Manual'], ['package_state' => 'done'] + $settings, ['Manual', 'only']],
    'recorded, gone, several others left' => [['Manual', 'Other'], ['package_state' => 'done'] + $settings, null],
    'one package, no choice made' => [['Manual'], null, ['Manual', 'only']],
    'several, one with the name Milepost gives' => [['Manual', $old], null, [$old, 'automatic']],
    'several without that name' => [['Manual', 'Other'], null, null],
    'none' => [[], null, null],
    'made, but not recorded yet' => [[$old, $on, 'Manual'], $unrecorded, [$on, 'automatic']],
    'still being made, the earlier one left' => [[$old], $unrecorded, null],
    'still being made, one other left' => [['Manual'], $unrecorded, null],
    'not made, the earlier one left' => [[$old], ['package_state' => 'needs_admin'] + $unrecorded, null],
    'the first one still being made, one by hand' => [['Manual'], ['package_state' => 'submitted'], null],
    'the first one waits its turn, one by hand' => [['Manual'], ['package_state' => 'queued'], null],
    'the first one just made, one by hand' => [['Manual', $old], ['package_state' => 'submitted'], [$old, 'automatic']],
    'the first one not made, one by hand' => [['Manual'], ['package_state' => 'needs_admin'], ['Manual', 'only']],
] as $label => [$names, $choice, $expected]) {
    $offered = array_map(static fn(string $name): array => ['name' => $name, 'package_ref' => 'ref of ' . $name], $names);
    if ($expected !== null) $expected = ['package_ref' => 'ref of ' . $expected[0], 'why' => $expected[1]];
    $offers = mp_bd_edr_package_offers($offered, $choice, mp_bd_auto_row_package_name($client + (array)$choice));
    edr_check($offers['standard_package'] === $expected, "standard package: $label");
    // What Milepost made for the client could not be read: then only the recorded package is sure.
    edr_check(mp_bd_edr_package_offers($offered, $choice)['standard_package'] === (($expected['why'] ?? null) === 'recorded' ? $expected : null),
        "standard package, client unread: $label");
}

$model = ['clientId' => 7, 'client' => $client, 'user' => $admin, 'autoVisible' => true, 'edrChoice' => null,
    'clientSubscription' => $view, 'autoRequests' => []];
$render = static function (array $m): string { ob_start(); mp_bd_edr_choice_render($m); return ob_get_clean(); };
$essentialsStatus = '<p>EDR: On by default. This plan has no EDR, so packages are made without it.</p>';
$html = $render($model);
edr_check(str_contains($html, 'Plan: Secure Essentials') && str_contains($html, $essentialsStatus)
    && !str_contains($html, '<p>EDR: On</p>') && str_contains($html, 'Save EDR choice')
    && preg_match('/<input[^>]*value="on"[^>]*disabled/', $html) === 1
    && str_contains($html, 'EDR needs the Secure Plus plan; change it in GravityZone.'), 'default on explains the Essentials package and keeps the plan block');
edr_check(str_contains($html, 'method="post" action="bitdefender.php?tab=setup&amp;client_id=7"'), 'the choice is saved in Client setup');
$html = $render(['edrChoice' => ['edr_mode' => 'on']] + $model);
edr_check(str_contains($html, 'Plan: Secure Essentials') && str_contains($html, '<p>EDR: On</p>') && str_contains($html, 'Save EDR choice')
    && preg_match('/<input[^>]*value="on"[^>]*disabled/', $html) === 1
    && str_contains($html, 'EDR needs the Secure Plus plan; change it in GravityZone.'), 'admin form blocks confirmed Essentials');
$html = $render(['clientSubscription' => ['subscription' => ['protection_model' => 'mspSecurePlus']]] + $model);
edr_check(str_contains($html, 'Plan: Secure Plus') && str_contains($html, '<p>EDR: On</p>')
    && preg_match('/<input[^>]*value="on"[^>]*checked/', $html) === 1 && !str_contains($html, ' disabled'), 'default on remains available on Secure Plus');
edr_check(!str_contains($html, 'expired') && !str_contains($render($model), 'expired'), 'a plan that runs is not called expired');
$ended = ['clientSubscription' => ['subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => true]]] + $model;
edr_check(str_contains($render($ended), '<p>Plan: Secure Plus. This plan has expired. Renew it in GravityZone.</p>')
    && !str_contains($render(['user' => ['role' => 'tech']] + $ended), 'expired'), 'an expired plan says so to an administrator');
$upgraded = ['autoRequests' => [['kind' => 'package', 'state' => 'done', 'template_reason' => 'edr_off_essentials']]];
$html = $render($upgraded + ['clientSubscription' => ['subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false]]] + $model);
$earlierPlan = '<p>EDR: On by default, but the last package was requested without it because the plan had no EDR then. An administrator can save EDR on here to make a package with it.</p>';
edr_check(str_contains($html, '<p>Plan: Secure Plus</p>') && !str_contains($html, 'This plan has no EDR') && str_contains($html, $earlierPlan)
    && !str_contains($html, ' disabled'), 'after an upgrade the earlier package only says how it was requested');
$refused = ['autoRequests' => [['kind' => 'package', 'state' => 'needs_admin', 'template_reason' => 'edr_off_essentials']],
    'clientSubscription' => ['subscription' => ['protection_model' => 'mspSecurePlus']]];
edr_check(str_contains($render($refused + $model), $earlierPlan) && !str_contains($render($refused + $model), 'package was made'), 'a request that failed made no package');
edr_check(str_contains($render($upgraded + $model), $essentialsStatus), 'the plan just read is still Essentials');
$html = $render(['user' => ['role' => 'tech'], 'edrChoice' => ['edr_mode' => 'off']] + $model);
edr_check(str_contains($html, 'EDR: Off') && str_contains($html, 'EDR is off for this client. An administrator chose this.')
    && str_contains($html, 'An administrator can change this.') && !str_contains($html, '<form'), 'technicians see the saved choice even before a package is queued');
edr_check(!str_contains($html, 'Plan:') && !str_contains($html, 'Plan could not be read'), 'even a known plan line is admin only');
$html = $render(['user' => ['role' => 'tech'], 'clientSubscription' => null, 'autoRequests' => [
    ['kind' => 'package', 'state' => 'done', 'template_reason' => 'edr_off_essentials']]] + $model);
edr_check(str_contains($html, $earlierPlan) && !str_contains($html, 'This plan has no EDR') && !str_contains($html, '<p>EDR: On</p>') && !str_contains($html, 'Plan could not be read')
    && !str_contains($html, 'Plan:') && !str_contains($html, '<form'), 'the last Essentials template explains default EDR to a technician without a plan read');
$html = $render(['clientSubscription' => null, 'client' => ['name' => '<script>'], 'autoRequests' => [
    ['kind' => 'package', 'state' => 'done', 'template_reason' => 'edr_off_license']]] + $model);
edr_check(str_contains($html, 'Plan could not be read from Bitdefender.')
    && str_contains(html_entity_decode($html, ENT_QUOTES, 'UTF-8'), "EDR: On by default, but the last package was requested without it because Bitdefender rejected EDR for this client's license. An administrator has to check the license in GravityZone. After that, saving EDR on here makes a package with it.")
    && !str_contains($html, ' disabled') && !str_contains($html, '<script>'), 'unknown plan still offers on; legacy fallback is explained safely');
edr_check(str_contains($render(['clientSubscription' => null, 'planNote' => 'Plan: not <checked> yet.'] + $model), '<p>Plan: not &lt;checked&gt; yet.</p>')
    && str_contains($render(['planNote' => 'Plan: not checked yet.'] + $model), 'Plan: Secure Essentials'), 'a plan nobody read says why; a known plan is shown');
edr_check(str_contains($render(['planFailed' => 'The last <try> failed.'] + $model), '<p class="bd-help" data-bd-plan-failed>The last &lt;try&gt; failed.</p>')
    && !str_contains($render(['planFailed' => ''] + $model), 'data-bd-plan-failed')
    && !str_contains($render(['planFailed' => 'The last <try> failed.', 'user' => ['role' => 'tech']] + $model), 'data-bd-plan-failed'), 'what went wrong with the plan stands beside it, for administrators');
$detail = 'client=7 edr=off previous=default generation=1 package=new';
edr_check(mp_audit_action_label('bitdefender_edr_choice', $detail) === 'Changed the EDR choice for a client'
    && mp_audit_subject('bitdefender_edr_choice', $detail, [7 => 'Harbor'], []) === 'Harbor', 'the audit trail names the EDR action and its client');
echo "BITDEFENDER EDR CHOICE TESTS PASSED\n";
