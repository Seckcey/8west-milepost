<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_customers.php';

/** The longest each step of one installation may wait for Bitdefender, in seconds, retries included. */
const BD_DEPLOY_SUBMIT_SECONDS = 40;   // the person who confirmed is waiting for the page
const BD_DEPLOY_CLAIM_SECONDS = 15;    // the agent's job request waits 30 seconds
const BD_DEPLOY_LINK_SECONDS = 15;     // the agent's one link request waits 30 seconds

function bd_customer_install_form_valid(array $post, array $session): bool
{
    return mp_security_gateway_keys_exact($post, ['csrf', 'action', 'review_token', 'package_ref', 'confirm'])
        && is_string($post['csrf']) && is_string($session['csrf'] ?? null)
        && preg_match('/^[a-f0-9]{64}$/D', $session['csrf']) === 1 && hash_equals($session['csrf'], $post['csrf'])
        && $post['action'] === 'install_computer' && is_string($post['review_token'])
        && preg_match('/^[a-f0-9]{48}$/D', $post['review_token']) === 1
        && mp_security_gateway_reference_valid($post['package_ref'], 'package') && is_string($post['confirm']);
}

function bd_customer_binding_valid(mixed $b): bool
{
    return is_array($b) && mp_security_gateway_keys_exact($b, ['tenant', 'customer_id', 'company_ref', 'mapping_revision'])
        && is_string($b['tenant']) && mp_security_gateway_tenant_valid($b['tenant'])
        && mp_bd_customer_uuid_valid($b['customer_id']) && mp_security_gateway_reference_valid($b['company_ref'], 'company')
        && $b['mapping_revision'] === 1;
}

function bd_customer_binding_same(array $a, array $b): bool
{
    return bd_customer_binding_valid($a) && bd_customer_binding_valid($b)
        && $a['tenant'] === $b['tenant'] && $a['customer_id'] === $b['customer_id']
        && $a['company_ref'] === $b['company_ref'] && $a['mapping_revision'] === $b['mapping_revision'];
}

/** The refusal code for a customer read that failed. The Gateway's reason decides, whatever HTTP status it came with. */
function bd_customer_read_failure_code(array $read, ?bool $bound = null): string
{
    return match (mp_bd_customer_failure($read, $bound)) {
        'not_mapped' => 'customer_company_not_linked',
        'changed' => ($read['reason'] ?? '') === 'package_changed' ? 'customer_package_changed' : 'customer_mapping_changed',
        'busy' => 'customer_gateway_busy',
        'slow' => 'customer_gateway_slow',
        default => 'customer_gateway_unavailable',
    };
}

/** Explain why the two customer-scoped reads cannot be used to offer an installation. */
function bd_customer_evidence_reason(?array $owner, array $catalogue, array $inventory, ?bool $bound = null): ?string
{
    if ($owner === null) return 'customer_evidence_unavailable';
    $failures = [];
    foreach ([$catalogue, $inventory] as $read) {
        if (($read['ok'] ?? false) !== true) $failures[] = bd_customer_read_failure_code($read, $bound);
    }
    foreach (['customer_company_not_linked', 'customer_mapping_changed', 'customer_package_changed', 'customer_gateway_busy',
        'customer_gateway_slow', 'customer_gateway_unavailable'] as $reason) {
        if (in_array($reason, $failures, true)) return $reason;
    }
    return bd_customer_binding_same($catalogue['binding'] ?? [], $inventory['binding'] ?? []) ? null : 'customer_mapping_changed';
}

function bd_customer_fresh(mixed $at, ?int $now = null): bool
{
    return mp_security_gateway_timestamp($at) !== null && strtotime($at) <= ($now ?? time()) + 5
        && strtotime($at) >= ($now ?? time()) - 900;
}

function bd_customer_package(array $raw, ?int $now = null): ?array
{
    $hash = $raw['facts_hash'] ?? null; unset($raw['facts_hash']);
    $package = mp_security_gateway_normalize_package($raw);
    if ($package === null || !is_string($hash) || preg_match('/^[a-f0-9]{64}$/D', $hash) !== 1
        || !bd_customer_fresh($package['observed_at'], $now)) return null;
    // MySQL JSON may reorder object keys. Semantic module identity must survive storage.
    ksort($package['modules']);
    return $package + ['facts_hash' => $hash];
}

/** Customer transport retains the reader/deploy identity separation and literal feature gates. */
function bd_customer_read(string $tenant, string $customer, string $kind, array $raw, ?callable $transport = null, ?int $now = null): array
{
    $customerConfig = mp_bd_customer_config($raw);
    $config = $kind === 'packages' ? mp_security_gateway_deploy_config($raw) : $customerConfig;
    if (!in_array($kind, ['packages', 'endpoints', 'status_computers'], true) || $config === null || $customerConfig === null
        || !mp_security_gateway_tenant_allowed($tenant, $customerConfig) || !mp_bd_customer_uuid_valid($customer)) return ['ok' => false, 'error' => 'customer_connection_unavailable'];
    $config['timeout_seconds'] = 15;
    $response = mp_security_gateway_request($tenant, 'customer_' . $kind, $config, $transport, $now, null, $customer);
    if (!$response['ok']) return $response;
    $data = $response['data'];
    if (!mp_security_gateway_keys_exact($data, ['binding', 'source_mode', 'observed_at', 'items'])
        || !bd_customer_binding_valid($data['binding']) || $data['binding']['tenant'] !== $tenant
        || $data['binding']['customer_id'] !== $customer || $data['source_mode'] !== 'live'
        || !bd_customer_fresh($data['observed_at'], $now) || !is_array($data['items']) || !array_is_list($data['items'])
        || count($data['items']) > ($kind === 'packages' ? 50 : 500)
        || mp_security_gateway_contains_installation_link($data) || mp_security_gateway_contains_forbidden_data($data)) return ['ok' => false, 'error' => 'invalid_response'];
    $items = []; $seen = [];
    foreach ($data['items'] as $item) {
        if (!is_array($item)) return ['ok' => false, 'error' => 'invalid_response'];
        $ref = $item[$kind === 'packages' ? 'package_ref' : 'endpoint_ref'] ?? '';
        if (!mp_security_gateway_reference_valid($ref, $kind === 'packages' ? 'package' : 'endpoint')) return ['ok' => false, 'error' => 'invalid_response'];
        $normalized = $kind === 'packages' ? bd_customer_package($item, $now)
            : mp_security_gateway_normalize_endpoint_detail(['endpoint' => $item], $tenant, $ref);
        if ($normalized === null || isset($seen[$ref]) || !bd_customer_fresh($normalized['observed_at'], $now)) return ['ok' => false, 'error' => 'invalid_response'];
        $seen[$ref] = true; $items[] = $normalized;
    }
    return ['ok' => true, 'data' => $items, 'binding' => $data['binding'], 'observed_at' => $data['observed_at']];
}

/** The same read. An older Gateway refuses without a reason. Then the company catalogue says whether the client has a company at all. */
function bd_customer_read_explained(string $tenant, string $customer, string $kind, array $raw, ?callable $transport = null): array
{
    $read = bd_customer_read($tenant, $customer, $kind, $raw, $transport);
    return mp_bd_customer_failure_ambiguous($read) && mp_bd_customer_bound($tenant, $customer, $raw, $transport) === false
        ? ['reason' => 'not_mapped'] + $read : $read;
}

/** Only the authenticated agent link endpoint may call this; never return its data to a browser. */
function bd_customer_installation_link(array $deployment, array $receipt, array $raw, array $actor, ?callable $transport = null, string $workflow = ''): array
{
    if ((int)($actor['id'] ?? 0) <= 0 || (int)$actor['id'] !== (int)$deployment['requested_by']
        || !in_array($actor['role'] ?? null, ['admin', 'tech'], true)) return ['ok' => false, 'error' => 'forbidden'];
    $binding = $receipt['binding'];
    $customerConfig = mp_bd_customer_config($raw); $config = mp_security_gateway_deploy_config($raw);
    if ($config === null || $customerConfig === null || !bd_customer_binding_valid($binding)
        || !mp_security_gateway_tenant_allowed($binding['tenant'], $customerConfig)) return ['ok' => false, 'error' => 'disabled'];
    $config['post_routes'] = ['customer_installation_link']; $config['timeout_seconds'] = 15;
    $payload = ['binding' => $binding, 'package_facts_hash' => $receipt['package']['facts_hash'],
        'agent_id' => (int)$deployment['agent_id'], 'job_id' => (int)$deployment['job_id'],
        'idempotency_key' => bd_deploy_gateway_idempotency((int)$deployment['id']),
        'correlation_id' => $deployment['correlation_id'], 'confirmation' => bd_deploy_confirmation(),
        'actor' => ['type' => 'milepost_user', 'id' => (string)$actor['id'], 'role' => $actor['role']]];
    // Older Gateways refuse a field they do not know, so it is sent only when the configuration says so.
    if ($workflow !== '') $payload['workflow'] = $workflow;
    $response = mp_security_gateway_request($binding['tenant'], 'customer_installation_link', $config, $transport, null, null,
        $binding['customer_id'] . '/' . $deployment['package_ref'], $payload);
    if (!$response['ok']) return $response;
    $data = $response['data'];
    if (!mp_security_gateway_keys_exact($data, ['binding', 'package', 'installation_link']) || !is_array($data['binding'])
        || !bd_customer_binding_same($binding, $data['binding']) || !is_array($data['package'])
        || ($package = bd_customer_package($data['package'])) === null || $package['package_ref'] !== $deployment['package_ref']
        || $package['facts_hash'] !== $receipt['package']['facts_hash'] || $package['name'] !== $deployment['package_name']
        || $package['modules'] !== $receipt['package']['modules'] || $package['removes_competitors'] !== $deployment['removes_competitors']
        || !mp_security_gateway_installer_url_valid($data['installation_link'])) return ['ok' => false, 'error' => 'invalid_response'];
    return ['ok' => true, 'data' => ['installation_link' => $data['installation_link']]];
}

/** Confirmed package requirements, not a fixed EDR predicate. This records installation only;
 * licensing, threats and MDR operation remain their separate provider facts. */
function bd_customer_evidence_ready(array $detail, array $package): bool
{
    if (($detail['detail_state'] ?? '') !== 'complete' || !bd_customer_fresh($detail['observed_at'] ?? null)
        || !in_array($detail['protection_state'] ?? '', ['agent_current', 'attention_required'], true)
        || ($detail['policy']['state'] ?? '') !== 'applied' || ($detail['security_agent']['product_version'] ?? '') === '') return false;
    $required = 0;
    foreach ($package['modules'] as $key => $state) {
        if ($state === 'enabled') { $required++; if (($detail['modules'][$key] ?? '') !== 'enabled') return false; }
    }
    // A package with entirely unknown/disabled module requirements cannot establish success.
    return $required > 0;
}
