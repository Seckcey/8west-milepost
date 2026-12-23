<?php
declare(strict_types=1);
require_once __DIR__ . '/security_gateway.php';

const MP_BD_CUSTOMER_CONFIRMATION = 'CONNECT BITDEFENDER CLIENT';

function mp_bd_customer_form_valid(array $input, array $session): bool
{
    return mp_security_gateway_keys_exact($input, ['csrf', 'action', 'company_ref', 'confirmation'])
        && is_string($input['csrf']) && is_string($session['csrf'] ?? null)
        && preg_match('/^[a-f0-9]{64}$/D', $session['csrf']) === 1
        && hash_equals($session['csrf'], $input['csrf']) && $input['action'] === 'connect_client';
}

function mp_bd_customer_uuid_valid(mixed $value): bool
{
    return is_string($value) && preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $value) === 1;
}

/** Mapping activation cannot silently route a customer's new install through the old account. */
function mp_bd_customer_deployment_pending(array $raw, string $tenant): bool
{
    return ($raw['customer_companies_enabled'] ?? null) === true
        && is_array($raw['customer_tenant_slugs'] ?? null)
        && in_array($tenant, $raw['customer_tenant_slugs'], true);
}

/** Separate, literal-true gate and tenant allowlist; a reader cannot authorize a mapping. */
function mp_bd_customer_config(array $raw, bool $mutate = false): ?array
{
    $read = mp_security_gateway_config($raw);
    if ($read === null || ($raw['customer_companies_enabled'] ?? null) !== true) return null;
    $tenants = $raw['customer_tenant_slugs'] ?? null;
    if (!is_array($tenants) || !array_is_list($tenants) || $tenants === [] || count($tenants) > 100
        || count(array_unique($tenants, SORT_REGULAR)) !== count($tenants)) return null;
    foreach ($tenants as $tenant) {
        if (!is_string($tenant) || !mp_security_gateway_tenant_allowed($tenant, $read)) return null;
    }
    $read['tenant_slugs'] = $tenants;
    // Hierarchy proof reads parent and child details. Give this bounded pilot the reader's
    // maximum request budget without slowing the normal cached security summary requests.
    $read['timeout_seconds'] = 15;
    if (!$mutate) return $read;
    if (($raw['customer_mapping_enabled'] ?? null) !== true) return null;
    $key = $raw['customer_mapping_key_id'] ?? null;
    $secret = $raw['customer_mapping_hmac_secret'] ?? null;
    if (!is_string($key) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D', $key) !== 1
        || !is_string($secret) || strlen($secret) < 32 || strlen($secret) > 256
        || preg_match('/[\x00-\x1F\x7F]/', $secret) === 1) return null;
    foreach (['', 'action_', 'deploy_'] as $prefix) {
        if ($key === ($raw[$prefix . 'key_id'] ?? '') || hash_equals((string)($raw[$prefix . 'hmac_secret'] ?? ''), $secret)) return null;
    }
    $read['key_id'] = $key;
    $read['hmac_secret'] = $secret;
    $read['can_mutate'] = false;
    $read['put_routes'] = ['customer_binding'];
    return $read;
}

function mp_bd_customer_binding(array $raw): ?array
{
    if (!mp_security_gateway_keys_exact($raw, ['customer_id', 'company_ref', 'mapping_revision', 'created_at'])
        || !mp_bd_customer_uuid_valid($raw['customer_id'])
        || !mp_security_gateway_reference_valid($raw['company_ref'], 'company')
        || $raw['mapping_revision'] !== 1 || mp_security_gateway_timestamp($raw['created_at']) === null) return null;
    return $raw;
}

/** Strict projection prevents unknown provider fields/links from reaching a rendered page. */
function mp_bd_customer_catalogue(array $raw, ?int $now = null): ?array
{
    $now ??= time();
    if (!mp_security_gateway_keys_exact($raw, ['source_mode', 'connection', 'companies', 'bindings'])
        || $raw['source_mode'] !== 'live' || !is_array($raw['connection'])
        || !mp_security_gateway_keys_exact($raw['connection'], ['display_name', 'verified_at'])
        || mp_security_gateway_safe_text($raw['connection']['display_name'], 255, false) === null
        || mp_security_gateway_timestamp($raw['connection']['verified_at']) === null
        || !is_array($raw['companies']) || !array_is_list($raw['companies']) || count($raw['companies']) > 1000
        || !is_array($raw['bindings']) || !array_is_list($raw['bindings']) || count($raw['bindings']) > 1000) return null;
    $companies = [];
    foreach ($raw['companies'] as $company) {
        if (!is_array($company) || !mp_security_gateway_keys_exact($company, ['company_ref', 'display_name', 'verified_at', 'available'])
            || !mp_security_gateway_reference_valid($company['company_ref'], 'company')
            || isset($companies[$company['company_ref']])
            || mp_security_gateway_safe_text($company['display_name'], 255, false) === null
            || mp_security_gateway_timestamp($company['verified_at']) === null || !is_bool($company['available'])) return null;
        $observed = strtotime($company['verified_at']);
        $company['current'] = $observed !== false && $observed <= $now + 5 && $observed >= $now - 900;
        $company['available'] = $company['available'] && $company['current'];
        $companies[$company['company_ref']] = $company;
    }
    $bindings = []; $assigned = [];
    foreach ($raw['bindings'] as $item) {
        $binding = is_array($item) ? mp_bd_customer_binding($item) : null;
        if ($binding === null || isset($bindings[$binding['customer_id']]) || isset($assigned[$binding['company_ref']])
            || !isset($companies[$binding['company_ref']])) return null;
        $bindings[$binding['customer_id']] = $binding;
        $assigned[$binding['company_ref']] = $binding['customer_id'];
    }
    return ['connection' => $raw['connection'], 'companies' => $companies, 'bindings' => $bindings, 'assigned' => $assigned];
}

function mp_bd_customer_read(string $tenant, array $raw, ?callable $transport = null, ?int $now = null): array
{
    $config = mp_bd_customer_config($raw);
    if ($config === null) return ['ok' => false, 'error' => 'disabled'];
    $result = mp_security_gateway_request($tenant, 'customer_companies', $config, $transport, $now);
    if (!$result['ok']) return $result;
    $data = mp_bd_customer_catalogue($result['data'], $now);
    return $data === null ? ['ok' => false, 'error' => 'invalid_response'] : ['ok' => true, 'data' => $data];
}

/** A missing catalogue leaves the link unknown. Only a validated catalogue can rule it out. */
function mp_bd_customer_bound_from(?array $catalogue, mixed $customerId): ?bool
{
    if (!mp_bd_customer_uuid_valid($customerId)) return false;
    return $catalogue === null ? null : isset($catalogue['bindings'][$customerId]);
}

function mp_bd_customer_bound(string $tenant, mixed $customerId, array $raw, ?callable $transport = null, ?int $now = null): ?bool
{
    $config = mp_bd_customer_config($raw);
    if (!mp_bd_customer_uuid_valid($customerId) || $config === null || !mp_security_gateway_tenant_allowed($tenant, $config)) return false;
    $read = mp_bd_customer_read($tenant, $raw, $transport, $now);
    return $read['ok'] ? mp_bd_customer_bound_from($read['data'], $customerId) : null;
}

/** A refusal an older Gateway sends without saying why. Only the company catalogue can explain it. */
function mp_bd_customer_failure_ambiguous(array $read): bool
{
    return ($read['error'] ?? null) === 'conflict' && !isset($read['reason']);
}

/**
 * What one failed customer request means: not_mapped, changed, busy, slow or unavailable.
 * Only not_mapped may ever be shown as "not connected". Without a reason it needs $bound === false,
 * which is a verified company catalogue that does not hold this client.
 */
function mp_bd_customer_failure(array $read, ?bool $bound = null): string
{
    return match ($read['reason'] ?? null) {
        null => match ($read['error'] ?? '') {
            'conflict', 'not_found' => $bound === false ? 'not_mapped' : 'unavailable',
            'rate_limited' => 'busy',
            default => 'unavailable',
        },
        'not_mapped' => 'not_mapped',
        'authorization_changed', 'package_changed' => 'changed',
        'busy' => 'busy',
        'provider_timeout' => 'slow',
        default => 'unavailable',
    };
}

/** Customer identity and actor are server-owned; the form supplies only a company ref. */
function mp_bd_customer_connect(string $tenant, array $client, array $user, array $input, array $raw, ?callable $transport = null): array
{
    $config = mp_bd_customer_config($raw, true);
    if ($config === null) return ['ok' => false, 'error' => 'disabled'];
    if (($user['role'] ?? '') !== 'admin' || (int)($user['id'] ?? 0) <= 0
        || !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)
        || !mp_security_gateway_keys_exact($input, ['company_ref', 'confirmation'])
        || !mp_security_gateway_reference_valid($input['company_ref'], 'company')
        || $input['confirmation'] !== MP_BD_CUSTOMER_CONFIRMATION) return ['ok' => false, 'error' => 'invalid_request'];
    $payload = ['company_ref' => $input['company_ref'], 'actor' => ['type' => 'milepost_user', 'id' => (string)(int)$user['id'], 'role' => 'admin'],
        'correlation_id' => 'bd-client-' . bin2hex(random_bytes(16)), 'confirmation' => MP_BD_CUSTOMER_CONFIRMATION];
    $result = mp_security_gateway_request($tenant, 'customer_binding', $config, $transport, null, null, $client['suite_customer_id'], $payload);
    if (!$result['ok']) return $result;
    $data = $result['data'];
    if (!mp_security_gateway_keys_exact($data, ['binding', 'duplicate']) || !is_bool($data['duplicate'])
        || !is_array($data['binding']) || ($binding = mp_bd_customer_binding($data['binding'])) === null
        || !hash_equals($client['suite_customer_id'], $binding['customer_id'])
        || !hash_equals($input['company_ref'], $binding['company_ref'])) return ['ok' => false, 'error' => 'invalid_response'];
    return ['ok' => true, 'duplicate' => $data['duplicate']];
}
