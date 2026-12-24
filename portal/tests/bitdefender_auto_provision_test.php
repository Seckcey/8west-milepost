<?php
/** Pure decisions, manual-form parity and public output. No live configuration or Gateway. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_auto_provision.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';

function auto_check(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException($label);
}
function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
function csrf_token(): string { return str_repeat('c', 64); }

$raw = ['enabled' => true, 'base_url' => 'https://gateway.example.test', 'tenant_slugs' => ['tenant-a'],
    'key_id' => 'reader', 'hmac_secret' => str_repeat('r', 32), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['tenant-a'], 'customer_provisioning_enabled' => true,
    'customer_provisioning_key_id' => 'creator', 'customer_provisioning_hmac_secret' => str_repeat('w', 32)];
auto_check(mp_bd_auto_config($raw) === null, 'absent automation switch is off');
$on = $raw + ['customer_auto_provision_enabled' => true];
auto_check(mp_bd_auto_config($on)['protection_model'] === 'mspSecurePlus', 'coordinator default');
foreach (['', 'other', false] as $invalid) {
    auto_check(mp_bd_auto_config($on + ['customer_auto_provision_protection_model' => $invalid]) === null, 'invalid model is inert');
}
foreach (['mspSecureEssentials', 'mspSecure', 'mspSecurePlus', 'mspSecureExtra'] as $model) {
    auto_check(mp_bd_auto_config($on + ['customer_auto_provision_protection_model' => $model])['protection_model'] === $model, 'supported model');
}
foreach ([['customer_tenant_slugs' => ['foreign']], ['customer_provisioning_enabled' => false],
          ['customer_auto_provision_enabled' => 'true'], ['customer_provisioning_hmac_secret' => $raw['hmac_secret']]] as $bad) {
    auto_check(mp_bd_auto_config(array_replace($on, $bad)) === null, 'all existing gates still apply');
}
$noDb = new class extends PDO { public function __construct() {} };
$calls = 0;
$transport = static function () use (&$calls): void { ++$calls; };
auto_check(array_sum(mp_bd_auto_run_tenant($noDb, 'tenant-a', $raw, 40, $transport)) === 0 && $calls === 0,
    'disabled worker touches neither database nor Gateway');
auto_check(mp_bd_auto_plan($noDb, 'other', $raw, $transport) === [] && $calls === 0, 'non-allowlisted plan makes no request');
auto_check(mp_bd_auto_backfill_options(['--tenant=tenant-a']) === ['slug' => 'tenant-a', 'apply' => false, 'admin' => null], 'CLI defaults to plan');
auto_check(mp_bd_auto_backfill_options(['--apply','--tenant=tenant-a','--admin-user-id=7'])['admin'] === 7, 'apply requires a positive integer admin');
foreach ([[], ['--apply','--tenant=tenant-a'], ['--plan','--apply','--tenant=tenant-a','--admin-user-id=7'],
    ['--tenant=tenant-a','--extra'], ['--tenant=tenant-a','--tenant=tenant-b'], ['--apply','--tenant=tenant-a','--admin-user-id=-1']] as $args) {
    auto_check(mp_bd_auto_backfill_options($args) === null, 'invalid CLI input');
}

$client = ['name' => 'Harbor', 'suite_customer_id' => '01234567-89ab-4def-8123-456789abcdef'];
$unread = mp_bd_auto_plan_client('tenant-a', ['name' => str_repeat('x', 65)] + $client,
    ['ok' => false, 'error' => 'gateway_unavailable'], $raw, mp_bd_provision_config($raw), $transport);
auto_check($unread[1] === 'blocked:catalogue_unavailable' && $calls === 0, 'an unread company catalogue cannot establish that a long-named client needs a company');
$admin = ['id' => 7, 'role' => 'admin'];
$company = mp_bd_auto_company_payload($client, $admin, 'mspSecurePlus');
auto_check($company['name'] === 'Harbor' && $company['actor'] === ['type' => 'milepost_user', 'id' => '7', 'role' => 'admin']
    && $company['protection_model'] === 'mspSecurePlus', 'real administrator and approved model');
$manual = mp_bd_provision_payload(['kind' => 'package', 'name' => 'Harbor - Windows', 'description' => '',
    'confirmation' => 'CREATE BITDEFENDER PACKAGE', 'modules' => [
        'antimalware', 'advancedThreatControl', 'advancedAntiExploit', 'networkAttackDefense', 'edrSensor']], $admin);
foreach ([['mspSecureEssentials', false], ['mspSecure', true], ['mspSecurePlus', true], ['mspSecureExtra', true],
          [null, true], ['unrecognized', true]] as [$model, $edr]) {
    $auto = mp_bd_auto_package_payload($client, $admin, $model);
    auto_check($auto !== null && $manual !== null && $auto['correlation_id'] !== $manual['correlation_id'], 'each request has its own correlation');
    $expected = $manual;
    $expected['modules']['edrSensor'] = $edr;
    unset($expected['correlation_id'], $auto['correlation_id']);
    auto_check($auto === $expected && !$auto['remove_competitors'] && !$auto['scan_before_install'],
        'same eight module flags and settings as the form, with EDR selected by model: ' . ($model ?? 'unknown'));
}
$legacyName = '  Harbor  ';
auto_check(mp_bd_auto_package_payload(['name' => $legacyName] + $client, $admin)['name'] === trim($legacyName . ' - Windows'),
    'a legacy display name produces the same subject as submitting the prefilled form');
auto_check(mp_bd_auto_company_payload(['name' => str_repeat('é', 64)] + $client, $admin, 'mspSecure') !== null
    && mp_bd_auto_company_payload(['name' => str_repeat('é', 65)] + $client, $admin, 'mspSecure') === null, '64 Unicode characters');
foreach ([['id' => 0, 'role' => 'admin'], ['id' => 7, 'role' => 'tech']] as $actor) {
    auto_check(mp_bd_auto_company_payload($client, $actor, 'mspSecure') === null && mp_bd_auto_package_payload($client, $actor) === null, 'payload needs an admin');
}

$now = 1800000000;
$row = $client + ['kind' => 'company', 'state' => 'submitted', 'operation_ref' => null, 'requested_by' => 7,
    'attempts' => 1, 'reason_code' => '', 'updated_at' => null, 'next_attempt_at' => null];
$op = ['operation_ref' => 'op_' . str_repeat('a', 32), 'customer_id' => $client['suite_customer_id'],
    'kind' => 'company', 'name' => 'Harbor', 'created_at' => gmdate('c', $now), 'updated_at' => gmdate('c', $now)];
$receipt = static fn(string $state, array $changes = []): array =>
    ['ok' => true, 'data' => ['operation' => $changes + ['state' => $state] + $op]];
$error = static fn(string $error): array => ['ok' => false, 'error' => $error];
$binding = ['bindings' => [$client['suite_customer_id'] => ['company_ref' => 'cmp_' . str_repeat('b', 32)]]];
foreach (['creating', 'created', 'succeeded', 'failed', 'unknown'] as $state) {
    $decision = mp_bd_auto_next($row, $receipt($state), $state === 'succeeded' ? $binding : null, $now);
    $expected = ['creating' => 'submitted', 'created' => 'submitted', 'succeeded' => 'done', 'failed' => 'queued', 'unknown' => 'needs_admin'];
    auto_check($decision['state'] === $expected[$state], 'receipt state ' . $state);
    auto_check(($decision['next_attempt_at'] === null) === in_array($state, ['succeeded', 'unknown'], true), 'only unfinished work is scheduled');
}
$unboundSuccess = mp_bd_auto_next($row, $receipt('succeeded'), ['bindings' => []], $now);
auto_check($unboundSuccess['state'] === 'needs_admin' && $unboundSuccess['reason_code'] === 'not_bound' && $unboundSuccess['next_attempt_at'] === null,
    'succeeded company receipt without verified binding needs admin');
$unreadSuccess = mp_bd_auto_next($row, $receipt('succeeded'), null, $now);
auto_check($unreadSuccess['state'] === 'submitted' && $unreadSuccess['reason_code'] === 'catalogue_unavailable' && $unreadSuccess['next_attempt_at'] !== null,
    'succeeded company receipt without catalogue read retries verification');
$pkgSuccess = mp_bd_auto_next(['kind' => 'package'] + $row, $receipt('succeeded', ['kind' => 'package']), null, $now);
auto_check($pkgSuccess['state'] === 'done' && $pkgSuccess['reason_code'] === 'verified' && $pkgSuccess['next_attempt_at'] === null,
    'succeeded package receipt completes without company bindings catalogue');
foreach (['created', 'creating'] as $pendingState) {
    $almost = mp_bd_auto_next($row, $receipt($pendingState, ['created_at' => gmdate('c', $now - 86399)]), null, $now);
    auto_check($almost['state'] === 'submitted' && $almost['reason_code'] === 'checking_receipt' && $almost['next_attempt_at'] !== null,
        $pendingState . ' under 24h keeps reconciling');
    $stuck = mp_bd_auto_next($row, $receipt($pendingState, ['created_at' => gmdate('c', $now - 86400)]), null, $now);
    auto_check($stuck['state'] === 'needs_admin' && $stuck['reason_code'] === 'receipt_unavailable'
        && $stuck['next_attempt_at'] === null && $stuck['operation_ref'] === $op['operation_ref'],
        $pendingState . ' stuck for 24h becomes needs_admin receipt_unavailable');
    $boundPending = mp_bd_auto_next($row, $receipt($pendingState, ['created_at' => gmdate('c', $now - 86400)]), $binding, $now);
    auto_check($boundPending['state'] === 'done' && $boundPending['reason_code'] === 'verified'
        && $boundPending['next_attempt_at'] === null && $boundPending['operation_ref'] === $op['operation_ref'],
        $pendingState . ' company op closes as done once bound');
}
auto_check(mp_bd_auto_next(['attempts' => 3] + $row, $receipt('failed'), null, $now)['reason_code'] === 'attempts_exhausted', 'three rejected submissions stop');
foreach (['transport_error', 'transport_unavailable', 'gateway_unavailable', 'rate_limited'] as $failure) {
    $r = $row;
    foreach ([300, 600, 1200, 2400, 3600, 3600] as $delay) {
        $d = mp_bd_auto_next($r, $error($failure), null, $now);
        auto_check($d['state'] === 'submitted' && $d['next_attempt_at'] === gmdate('Y-m-d H:i:s', $now + $delay), 'bounded read-back backoff ' . $failure);
        $r = array_replace($r, $d, ['updated_at' => gmdate('Y-m-d H:i:s', $now)]);
        $now += $delay;
    }
}
$guardedRetry = ['state' => 'queued', 'reason_code' => 'checking_receipt', 'operation_ref' => null] + $row;
$guardedOutage = mp_bd_auto_next($guardedRetry, $error('gateway_unavailable'), null, $now);
auto_check($guardedOutage['state'] === 'queued' && $guardedOutage['reason_code'] === 'checking_receipt' && $guardedOutage['next_attempt_at'] !== null,
    'transient outage preserves receipt-check guard when no operation ref is stored');
auto_check(mp_bd_auto_next($row, $error('conflict'), $binding, $now)['state'] === 'done', '409 and this client is bound');
auto_check(mp_bd_auto_next($row, $error('conflict'), ['bindings' => ['other' => []], 'companies' => [['display_name' => 'Harbor']]], $now)['reason_code'] === 'company_name_exists', 'foreign binding with matching name cannot complete company');
auto_check(mp_bd_auto_next($row, $error('conflict'), ['bindings' => ['other' => []], 'companies' => [['display_name' => 'Other']]], $now)['reason_code'] === 'gateway_refused', 'company 409 without matching name in catalogue is gateway_refused');
auto_check(mp_bd_auto_next($row, $error('conflict'), ['bindings' => [], 'companies' => []], $now)['reason_code'] === 'gateway_refused', 'company 409 with empty catalogue is gateway_refused');
auto_check(mp_bd_auto_next($row, $error('conflict'), null, $now)['next_attempt_at'] !== null, 'unread catalogue cannot establish a collision or a binding');
$pkgBindingOnly = mp_bd_auto_next(['kind' => 'package'] + $row, $error('conflict'), $binding, $now);
auto_check($pkgBindingOnly['state'] === 'needs_admin' && $pkgBindingOnly['reason_code'] === 'gateway_refused',
    'a company binding alone cannot prove the package succeeded or claim a name collision');
auto_check(mp_bd_auto_next(['kind' => 'package'] + $row, $error('conflict'), [['name' => 'Harbor - Windows']], $now)['reason_code'] === 'package_name_exists',
    'package 409 labels package_name_exists when re-read contains the name');
auto_check(mp_bd_auto_next(['kind' => 'package'] + $row, $error('conflict'), [['name' => 'HARBOR - WINDOWS']], $now)['reason_code'] === 'package_name_exists',
    'package 409 name match is case-insensitive');
auto_check(mp_bd_auto_next(['kind' => 'package'] + $row, $error('conflict'), [['name' => 'Other - Windows']], $now)['reason_code'] === 'gateway_refused',
    'package 409 with only a different package name is gateway_refused');
auto_check(mp_bd_auto_next(['kind' => 'package'] + $row, $error('conflict'), [], $now)['reason_code'] === 'gateway_refused',
    'package 409 with empty package list is gateway_refused');
auto_check(mp_bd_auto_next(['kind' => 'package'] + $row, $error('conflict'), null, $now)['reason_code'] === 'catalogue_unavailable',
    'package 409 without re-read retries catalogue');
foreach ([$receipt('succeeded', ['customer_id' => 'foreign']), $receipt('succeeded', ['kind' => 'package']),
          ['ok' => true, 'data' => []], $error('forbidden'), $error('private-provider-error')] as $bad) {
    $d = mp_bd_auto_next($row, $bad, null, $now);
    auto_check($d['state'] === 'needs_admin' && !str_contains($d['reason_code'], 'private'), 'unverified results have fixed reasons');
}
auto_check(mp_bd_auto_next($row, $error('admin_required'), null, $now)['reason_code'] === 'admin_required', 'revoked admin');
foreach (['missing_customer_id','company_name_too_long','name_invalid','client_changed','outcome_unknown','receipt_unavailable','not_bound'] as $reason) {
    auto_check(mp_bd_auto_next($row, $error($reason), null, $now)['reason_code'] === $reason, 'known hold ' . $reason);
}
auto_check(mp_bd_auto_next(['operation_ref' => 'op_' . str_repeat('f', 32)] + $row, $receipt('succeeded'), null, $now)['state'] === 'needs_admin', 'wrong receipt cannot complete a request');
foreach (['Visit www.example.test', "Name\nforged line", 'https://private.invalid/path', $op['operation_ref'],
    $client['suite_customer_id'], $raw['customer_provisioning_hmac_secret'], $raw['customer_provisioning_key_id']] as $privateName) {
    auto_check(mp_bd_auto_output_name($privateName, $raw) === '[name withheld]', 'only safe display names appear in operator output');
}
auto_check(mp_bd_auto_output_name('Harbor Dental', $raw) === 'Harbor Dental', 'ordinary client names remain visible');
$names = ['companies' => [['display_name' => 'Straße']]];
auto_check(mp_bd_auto_name_exists($names, 'STRAẞE') && !mp_bd_auto_name_exists($names, 'Strasse'),
    'company collision uses the simple Unicode fold used by the Gateway');
$emptyLedger = static fn() => ['status' => 200, 'error' => '', 'body' => '{"operations":[]}'];
$intentSecond = 1_800_000_000;
$intentAt = $intentSecond * 1_000_000 + 123456;
$stamp = gmdate('Y-m-d\TH:i:s', $intentSecond - 5);
foreach (['.123455999Z' => false, '.123456Z' => true, '.123456001Z' => true] as $fraction => $eligible) {
    auto_check(mp_bd_auto_receipt_since_intent(['created_at' => $stamp . $fraction], $intentAt) === $eligible,
        'receipt time respects the inclusive five-second clock tolerance: ' . $fraction);
}
$legacy = mp_bd_auto_unpack_request(['reason_code' => 'receipt_unavailable|fallback_intent', 'updated_at' => gmdate('Y-m-d H:i:s', $intentSecond)]);
auto_check(!mp_bd_auto_receipt_since_intent(['created_at' => $stamp . '.999999Z'], mp_bd_auto_fallback_intent_at($legacy))
    && mp_bd_auto_receipt_since_intent(['created_at' => gmdate('c', $intentSecond - 4)], mp_bd_auto_fallback_intent_at($legacy)),
    'whole-second legacy intents apply the tolerance from the start of the next second');
$unknown = ['kind' => 'package', 'reason_code' => 'outcome_unknown', 'operation_ref' => null, 'state' => 'queued', 'attempts' => 0] + $client;
auto_check(!mp_bd_auto_receipt('tenant-a', $unknown, mp_bd_provision_config($raw), $emptyLedger)['ok'], 'an unknown backfill receipt cannot become a fresh submission after a rename');
auto_check(!mp_bd_auto_receipt('tenant-a', ['reason_code' => 'checking_receipt'] + $unknown, mp_bd_provision_config($raw), $emptyLedger)['ok'],
    'retrying an unresolved receipt without a ref still refuses a fresh submission when the ledger is empty');
$renamed = ['kind' => 'package', 'state' => 'failed', 'name' => 'Former name - Windows'] + $op;
$oldLedger = static fn() => ['status' => 200, 'error' => '', 'body' => json_encode(['operations' => [$renamed]])];
auto_check(!mp_bd_auto_receipt('tenant-a', ['operation_ref' => $op['operation_ref']] + $unknown, mp_bd_provision_config($raw), $oldLedger)['ok'],
    'a rejection for a former package name cannot authorize a different package');
$dotted = ['name' => 'İzmir - Windows', 'state' => 'unknown'] + $renamed;
$knownLedger = static fn() => ['status' => 200, 'error' => '', 'body' => json_encode(['operations' => [$dotted]])];
$matching = mp_bd_auto_receipt('tenant-a', ['name' => 'izmir'] + $unknown, mp_bd_provision_config($raw), $knownLedger);
auto_check(($matching['data']['operation']['state'] ?? null) === 'unknown', 'match the Gateway’s Unicode lowercase package key before creating');
$csrf = csrf_token();
$post = ['action' => 'retry_provision', 'csrf' => $csrf, 'kind' => 'company'];
auto_check(mp_bd_auto_retry_form_valid($post, ['csrf' => $csrf]), 'retry form accepts only the selected kind and session token');
auto_check(mp_bd_auto_retry_form_valid(['action' => 'setup_provision'] + $post, ['csrf' => $csrf]), 'setup form accepts company setup');
foreach ([['csrf' => 'wrong'] + $post, ['kind' => 'other'] + $post, $post + ['requested_by' => 9],
    ['action' => 'setup_provision', 'kind' => 'package'] + $post] as $bad) {
    auto_check(!mp_bd_auto_retry_form_valid($bad, ['csrf' => $csrf]), 'tampered retry or setup form');
}
$rows = [['kind' => 'company', 'state' => 'needs_admin', 'reason_code' => 'company_name_exists', 'operation_ref' => $op['operation_ref']],
    ['kind' => 'package', 'state' => 'needs_admin', 'reason_code' => 'https://private.invalid/token']];
foreach ([true, false] as $canRetry) {
    ob_start(); mp_bd_auto_render_queue($rows, 7, $canRetry); $html = ob_get_clean();
    auto_check(str_contains($html, 'Protection') && str_contains($html, 'Retry now') === $canRetry, 'queue status and admin-only retry');
    auto_check(!str_contains($html, 'op_') && !str_contains($html, 'private.invalid'), 'renderer emits only fixed reasons');
}
$fallbackNotice = "Created without EDR: Bitdefender rejected the EDR setting for this client's license.";
$essentialsNotice = 'The package request leaves EDR off for Secure Essentials.';
foreach ([
    ['done', 'verified', null, 'Ready. Bitdefender confirmed setup.', null],
    ['done', 'verified', 'edr_off_essentials', 'Ready. Bitdefender confirmed setup.', $essentialsNotice],
    ['done', 'verified', 'edr_off_license', 'Ready. Bitdefender confirmed setup.', $fallbackNotice],
    ['submitted', 'checking_receipt', 'edr_off_license', 'Checking result. Checking the existing creation request.', $fallbackNotice],
    ['needs_admin', 'receipt_unavailable', null, 'Needs an administrator. The creation receipt could not be verified.', null],
    ['needs_admin', 'fallback_access_refused', null, 'Needs an administrator. The gateway refused three fallback requests.', null],
    ['submitted', 'checking_receipt', 'PRIVATE-PROVIDER-TEXT', 'Checking result. Checking the existing creation request.', null],
] as [$state, $reason, $templateReason, $status, $notice]) {
    ob_start();
    mp_bd_auto_render_queue([['kind' => 'package', 'state' => $state, 'reason_code' => $reason, 'template_reason' => $templateReason]], 7, true);
    $html = ob_get_clean();
    auto_check(str_contains($html, $status) && str_contains($html, 'Ready.') === ($state === 'done')
        && str_contains($html, 'Retry now') === ($state === 'needs_admin'), 'Protection preserves the receipt status and available action');
    auto_check(str_contains(html_entity_decode($html, ENT_QUOTES, 'UTF-8'), $fallbackNotice) === ($notice === $fallbackNotice)
        && str_contains($html, $essentialsNotice) === ($notice === $essentialsNotice)
        && !str_contains($html, 'PRIVATE-PROVIDER-TEXT'), 'Protection shows only the fixed explanation for the selected template');
}
ob_start(); mp_bd_auto_render_queue([], 7, true, false); $emptyHtml = ob_get_clean();
auto_check($emptyHtml === '', 'empty queue with discovery off renders nothing');
foreach ([true, false] as $canSetup) {
    ob_start(); mp_bd_auto_render_queue([], 7, $canSetup, true); $discHtml = ob_get_clean();
    auto_check(str_contains($discHtml, 'action="bitdefender.php?tab=setup&amp;client_id=7"') === $canSetup, 'the setup request goes to Client setup');
    auto_check(str_contains($discHtml, $canSetup ? 'Waiting for an administrator. Press Set up now to take it over.' : 'Needs an administrator. An active administrator on your team must take over this request.')
        && str_contains($discHtml, 'Needs an administrator') === !$canSetup, 'an administrator reads what to press, anyone else who can');
    auto_check(str_contains($discHtml, 'GravityZone company')
        && str_contains($discHtml, 'Set up now') === $canSetup
        && str_contains($discHtml, 'name="action" value="setup_provision"') === $canSetup
        && str_contains($discHtml, 'name="csrf"') === $canSetup
        && !str_contains($discHtml, 'op_'), 'unbound client discovery renders admin-only Set up now');
}
ob_start(); mp_bd_auto_render_queue([['kind' => 'package', 'state' => 'needs_admin', 'reason_code' => 'admin_required']], 7, true); $takeOver = ob_get_clean();
auto_check(str_contains($takeOver, 'Waiting for an administrator. Press Retry now to take it over.') && str_contains($takeOver, '>Retry now</button>'), 'a request that lost its administrator names the button beside it');
ob_start(); mp_bd_auto_render_queue($rows, 7, true, false); $withoutDiscoveryHtml = ob_get_clean();
ob_start(); mp_bd_auto_render_queue($rows, 7, true, true); $existingHtml = ob_get_clean();
auto_check($existingHtml === $withoutDiscoveryHtml
    && substr_count($existingHtml, '<strong>GravityZone company</strong>') === 1
    && substr_count($existingHtml, 'class="bd-provision-result"') === 2
    && !str_contains($existingHtml, 'Set up now'),
    'discovery does not duplicate an existing company row');
ob_start(); mp_bd_auto_render_queue([['kind' => 'company', 'state' => 'queued', 'reason_code' => '']], 7, true, true); $queuedHtml = ob_get_clean();
auto_check(substr_count($queuedHtml, 'GravityZone company') === 1 && !str_contains($queuedHtml, 'Set up now'),
    'queued company row renders GravityZone company once and no Set up now');
$portal = dirname(__DIR__);
foreach (['public/clients.php', 'lib/managed_customer_operator.php'] as $path) {
    $source = file_get_contents($portal . '/' . $path);
    auto_check(str_contains($source, 'mp_bd_auto_enqueue(') && !str_contains($source, 'mp_bd_auto_run_tenant('), 'client add only enqueues in ' . $path);
}
$signupSource = file_get_contents($portal . '/lib/customer_signup.php');
auto_check(!str_contains($signupSource, 'mp_bd_auto_enqueue') && !str_contains($signupSource, 'bitdefender_provision_requests'),
    'signup does not touch the provisioning queue or require a new DB grant');
$operatorSource = file_get_contents($portal . '/lib/managed_customer_operator.php');
auto_check(str_contains($operatorSource, "(int)(\$result['client_id'] ?? 0)"), 'operator enqueue guards missing client_id');
$cron = file_get_contents($portal . '/cron/bitdefender_reconcile.php');
auto_check(str_contains($cron, 'bd_worker_run_tenant(') && str_contains($cron, 'mp_bd_auto_run_tenant(')
    && str_contains($cron, 'bd_worker_confirm_included('), 'one cron drives all three workers');
$page = file_get_contents($portal . '/public/bitdefender.php');
$actions = file_get_contents($portal . '/lib/bitdefender_setup_actions.php');
$csrfCheck = strpos($page, 'csrf_check();');
$submit = strpos($page, 'mp_bd_setup_submit(');
foreach (['mp_bd_customer_form_valid', 'mp_bd_edr_form_valid', 'mp_bd_auto_retry_form_valid'] as $validator) {
    $valid = strpos($page, $validator . '($_POST, $_SESSION)');
    auto_check($valid !== false && $valid < $csrfCheck && $csrfCheck < $submit, "$validator and CSRF come before any change");
}
foreach (['mp_bd_customer_connect(', 'mp_bd_auto_setup(', 'mp_bd_auto_retry(', 'mp_bd_edr_choice_save('] as $change) {
    auto_check(!str_contains($page, $change) && substr_count($actions, $change) === 1, "$change) runs only behind the page's checks");
}
auto_check(str_contains($actions, "\$subscription = \$mapping === null || !\$access['canProvision'] ? null : mp_bd_edr_bound_subscription(")
    && substr_count($actions, 'mp_bd_edr_bound_subscription(') === 1, 'only a single bound client with a provisioning admin can trigger the plan read');
$gen = ['package_generation' => 1, 'edr_mode' => 'off', 'kind' => 'package'] + $row;
auto_check(mp_bd_auto_next($gen, $error('conflict'), [['name' => 'Harbor - Windows']], $now)['reason_code'] === 'gateway_refused'
    && mp_bd_auto_next($gen, $error('conflict'), [['name' => 'HARBOR - WINDOWS - EDR OFF (2)']], $now)['reason_code'] === 'package_name_exists',
    '409 conflict must identify the actual current generation');
auto_check(mp_bd_auto_next($gen, $receipt('succeeded', ['kind' => 'package', 'name' => 'Harbor - Windows']), null, $now)['reason_code'] === 'receipt_unavailable',
    'a retired success cannot complete a later generation during reconciliation');
auto_check(preg_match('/mp_bd_auto_close_bound_company\([^;]+;\s*\}\s*catch\s*\([^}]*Throwable\b/s', $actions) === 1,
    'manual connect closeout catches Throwable so a best-effort failure never fails connect');
echo "BITDEFENDER AUTO PROVISION TESTS PASSED\n";
