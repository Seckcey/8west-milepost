<?php
/**
 * Narrow Milepost client for the separate 8 West Security Gateway.
 *
 * The default surface reads normalized provider evidence. Its only mutation is the independently
 * gated quick_scan request: the gateway remains the task owner and provider boundary. This client
 * cannot provision accounts, synchronize them, ingest events, install software, change policy,
 * quarantine, isolate, license, or submit an arbitrary provider action. Provider credentials,
 * provider identifiers, provider task IDs, and raw GravityZone payloads never enter Milepost.
 */
declare(strict_types=1);

const MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES = 1048576;
// The one list that can be longer: up to 1,000 rules, each with the clients it is for.
const MP_SECURITY_GATEWAY_MAX_EXCLUSIONS_BYTES = 8388608;
const MP_SECURITY_GATEWAY_MAX_ENDPOINTS = 500;
const MP_SECURITY_GATEWAY_MAX_SYNC_RUNS = 100;
const MP_SECURITY_GATEWAY_MAX_ACTIONS = 100;

const MP_SECURITY_GATEWAY_REVIEW_REFUSALS = [
    'package_not_found' => 'Bitdefender did not find a package with the requested name.',
    'package_name_ambiguous' => 'More than one package has the requested name.',
    'package_settings_mismatch' => 'The package settings could not be matched to the original request.',
    'package_modules_mismatch' => 'The package protection modules could not be matched to the original request.',
    'package_catalogue_mismatch' => 'The package details do not match the client catalogue.',
    'account_changed' => 'The GravityZone account or company connection has changed.',
    'operation_not_reviewable' => 'This creation request is no longer available for review.',
];

/** Why the Gateway refused a customer request. Any other text is dropped, never shown or stored. */
const MP_SECURITY_GATEWAY_CUSTOMER_REASONS = ['not_mapped', 'authorization_changed', 'package_changed', 'evidence_stale',
    'connection_required', 'busy', 'conflict', 'provider_timeout', 'service_failure', 'incidents_refused', 'incident_not_listed'];
const MP_SECURITY_GATEWAY_CUSTOMER_REASON_ROUTES = ['customer_packages', 'customer_endpoints', 'customer_status_computers', 'customer_installation_link',
    'customer_companies', 'customer_subscription', 'customer_binding', 'customer_incidents', 'customer_incident', 'customer_detections'];
/** The same for a change of a client's computer and for exclusion rules (bitdefender_actions_wire.php). */
const MP_SECURITY_GATEWAY_ACTION_REASONS = ['invalid_request', 'disabled', 'computer_not_listed', 'action_not_found', 'exclusion_not_listed', 'not_mapped', 'authorization_changed',
    'connection_required', 'evidence_stale', 'computer_changed', 'already_so', 'in_progress', 'key_reused', 'state_unreadable', 'modules_unreadable', 'module_not_changeable',
    'server_not_allowed', 'not_windows', 'computer_offline', 'exclusion_not_ours', 'refused_right', 'refused_by_bitdefender', 'busy', 'provider_timeout', 'service_failure'];
const MP_SECURITY_GATEWAY_ACTION_ROUTES = ['customer_control', 'customer_action', 'customer_action_detail', 'customer_action_by_key',
    'exclusions', 'exclusion_add', 'exclusion_remove'];

/** Literal-true, default-off release gate. */
function mp_security_gateway_enabled(?array $raw = null): bool
{
    if ($raw === null) {
        $configured = cfg('security_gateway', []);
        $raw = is_array($configured) ? $configured : [];
    }
    return ($raw['enabled'] ?? null) === true;
}

/**
 * Validate the complete server-side reader configuration. Enabling the switch alone is inert:
 * HTTPS origin, dedicated identity, dedicated secret, and a non-empty tenant allowlist are all
 * required before a request can be made.
 *
 * @return array{base_url:string,key_id:string,hmac_secret:string,tenant_slugs:list<string>,timeout_seconds:int,actions_enabled:bool,can_mutate:bool}|null
 */
function mp_security_gateway_config(?array $raw = null): ?array
{
    if ($raw === null) {
        $configured = cfg('security_gateway', []);
        $raw = is_array($configured) ? $configured : [];
    }
    if (!mp_security_gateway_enabled($raw)) return null;

    $baseUrl = rtrim((string)($raw['base_url'] ?? ''), '/');
    $parts = $baseUrl === '' ? false : parse_url($baseUrl);
    $host = is_array($parts) ? (string)($parts['host'] ?? '') : '';
    $hostForIP = trim($host, '[]');
    $hostValid = filter_var($hostForIP, FILTER_VALIDATE_IP) !== false
        || filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false;
    if (strlen($baseUrl) > 2048 || preg_match('/[\x00-\x20\x7F]/', $baseUrl) === 1
        || !is_array($parts)
        || strtolower((string)($parts['scheme'] ?? '')) !== 'https'
        || $host === '' || !$hostValid
        || array_key_exists('user', $parts)
        || array_key_exists('pass', $parts)
        || array_key_exists('query', $parts)
        || array_key_exists('fragment', $parts)
        || (isset($parts['path']) && $parts['path'] !== '' && $parts['path'] !== '/')) {
        return null;
    }
    if (isset($parts['port']) && ((int)$parts['port'] < 1 || (int)$parts['port'] > 65535)) return null;

    $keyId = (string)($raw['key_id'] ?? '');
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D', $keyId) !== 1) return null;

    $secret = (string)($raw['hmac_secret'] ?? '');
    if (strlen($secret) < 32 || strlen($secret) > 256 || preg_match('/[\x00-\x1F\x7F]/', $secret) === 1) {
        return null;
    }

    $tenantSlugs = $raw['tenant_slugs'] ?? null;
    if (!is_array($tenantSlugs) || !array_is_list($tenantSlugs)
        || $tenantSlugs === [] || count($tenantSlugs) > 100) {
        return null;
    }
    $seen = [];
    foreach ($tenantSlugs as $slug) {
        if (!is_string($slug) || !mp_security_gateway_tenant_valid($slug) || isset($seen[$slug])) return null;
        $seen[$slug] = true;
    }

    $timeout = $raw['timeout_seconds'] ?? 5;
    if (!is_int($timeout) || $timeout < 1 || $timeout > 15) return null;

    return [
        'base_url' => $baseUrl,
        'key_id' => $keyId,
        'hmac_secret' => $secret,
        'tenant_slugs' => array_values($tenantSlugs),
        'timeout_seconds' => $timeout,
        // A portal deploy cannot expose a provider mutation. Runtime activation is a separate release.
        'actions_enabled' => ($raw['actions_enabled'] ?? null) === true,
        'can_mutate' => false,
    ];
}

/**
 * Validate the separately keyed action-history channel without enabling mutations. Keeping this
 * reader usable while the action kill switch is off lets operators reconcile an already accepted
 * request without reopening provider dispatch.
 *
 * @return array{base_url:string,key_id:string,hmac_secret:string,tenant_slugs:list<string>,timeout_seconds:int,actions_enabled:bool,can_mutate:bool}|null
 */
function mp_security_gateway_action_reader_config(?array $raw = null): ?array
{
    if ($raw === null) {
        $configured = cfg('security_gateway', []);
        $raw = is_array($configured) ? $configured : [];
    }
    $read = mp_security_gateway_config($raw);
    if ($read === null) return null;

    $keyId = (string)($raw['action_key_id'] ?? '');
    $secret = (string)($raw['action_hmac_secret'] ?? '');
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D', $keyId) !== 1
        || $keyId === $read['key_id']
        || strlen($secret) < 32 || strlen($secret) > 256
        || preg_match('/[\x00-\x1F\x7F]/', $secret) === 1
        || hash_equals($read['hmac_secret'], $secret)) {
        return null;
    }
    $read['key_id'] = $keyId;
    $read['hmac_secret'] = $secret;
    $read['can_mutate'] = false;
    return $read;
}

/**
 * Validate the separately keyed mutation channel. A read credential can never become an action
 * credential merely because a browser or deploy turns on a boolean.
 *
 * @return array{base_url:string,key_id:string,hmac_secret:string,tenant_slugs:list<string>,timeout_seconds:int,actions_enabled:bool,can_mutate:bool}|null
 */
function mp_security_gateway_action_config(?array $raw = null): ?array
{
    $config = mp_security_gateway_action_reader_config($raw);
    if ($config === null || $config['actions_enabled'] !== true) return null;
    $config['can_mutate'] = true;
    return $config;
}

/** Literal-true, separately keyed, independently default-off action gate. */
function mp_security_gateway_actions_enabled(?array $raw = null): bool
{
    return mp_security_gateway_action_config($raw) !== null;
}

/** The action-to-role map is deliberately closed. */
function mp_security_gateway_action_allowed(array $user, string $action, ?array $raw = null): bool
{
    if (!mp_security_gateway_actions_enabled($raw)) return false;
    $roles = ['quick_scan' => ['admin', 'tech']];
    return isset($roles[$action])
        && in_array((string)($user['role'] ?? ''), $roles[$action], true);
}

/**
 * Validate the separately keyed DEPLOYMENT channel.
 *
 * This is the third credential, distinct from both the read identity and the action identity.
 * It exists because the deployment routes obtain a private installer link: a key that can read
 * evidence, and a key that can start a scan, must not also be able to obtain software that can
 * uninstall a customer's security product. Reusing either key id or either secret is refused.
 *
 * @return array{base_url:string,key_id:string,hmac_secret:string,tenant_slugs:list<string>,timeout_seconds:int,actions_enabled:bool,can_mutate:bool}|null
 */
function mp_security_gateway_deploy_config(?array $raw = null): ?array
{
    if ($raw === null) {
        $configured = cfg('security_gateway', []);
        $raw = is_array($configured) ? $configured : [];
    }
    $read = mp_security_gateway_config($raw);
    if ($read === null || ($raw['deploy_enabled'] ?? null) !== true) return null;

    $actionKeyId = (string)($raw['action_key_id'] ?? '');
    $actionSecret = (string)($raw['action_hmac_secret'] ?? '');
    $keyId = (string)($raw['deploy_key_id'] ?? '');
    $secret = (string)($raw['deploy_hmac_secret'] ?? '');
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D', $keyId) !== 1
        || $keyId === $read['key_id']
        || ($actionKeyId !== '' && $keyId === $actionKeyId)
        || strlen($secret) < 32 || strlen($secret) > 256
        || preg_match('/[ -]/', $secret) === 1
        || hash_equals($read['hmac_secret'], $secret)
        || ($actionSecret !== '' && hash_equals($actionSecret, $secret))) {
        return null;
    }
    $read['key_id'] = $keyId;
    $read['hmac_secret'] = $secret;
    // Not a general mutation identity: it may POST exactly one route, the installation link.
    // The first canary (2026-09-13) found this identity refused its own link request because
    // it carried only can_mutate=false; post_routes is the narrow allowance, checked by name.
    $read['can_mutate'] = false;
    $read['post_routes'] = ['installation_link'];
    return $read;
}

/** Literal-true, separately keyed, independently default-off deployment gate. */
function mp_security_gateway_deploy_enabled(?array $raw = null): bool
{
    return mp_security_gateway_deploy_config($raw) !== null;
}

function mp_security_gateway_tenant_valid(string $tenant): bool
{
    return preg_match('/^[a-z0-9][a-z0-9-]{0,63}$/D', $tenant) === 1;
}

function mp_security_gateway_tenant_allowed(string $tenant, array $config): bool
{
    return mp_security_gateway_tenant_valid($tenant)
        && in_array($tenant, $config['tenant_slugs'] ?? [], true);
}

/** Exact Security Gateway HMAC contract. */
function mp_security_gateway_sign(
    string $secret,
    string $method,
    string $escapedPath,
    string $timestamp,
    string $nonce,
    string $body = ''
): string {
    $canonical = strtoupper($method) . "\n" . $escapedPath . "\n" . $timestamp . "\n" . $nonce
        . "\n" . hash('sha256', $body);
    return hash_hmac('sha256', $canonical, $secret);
}

function mp_security_gateway_nonce(): string
{
    return bin2hex(random_bytes(16));
}

/**
 * Default HTTPS transport. It refuses redirects, verifies TLS, and aborts once the bounded response
 * ceiling is crossed. Returned errors are closed vocabulary; cURL/provider text is never exposed.
 *
 * @return array{status:int,body:string,error:string}
 */
function mp_security_gateway_transport(
    string $url,
    array $headers,
    int $timeout,
    int $maxBytes,
    string $method = 'GET',
    string $requestBody = ''
): array
{
    if (!function_exists('curl_init')) return ['status' => 0, 'body' => '', 'error' => 'transport_unavailable'];

    $responseBody = '';
    $tooLarge = false;
    $ch = curl_init($url);
    if ($ch === false) return ['status' => 0, 'body' => '', 'error' => 'transport_unavailable'];

    $options = [
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_MAXREDIRS => 0,
        CURLOPT_NOSIGNAL => true,
        CURLOPT_USERAGENT => 'Milepost-Security-Gateway/2.0',
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$responseBody, &$tooLarge, $maxBytes): int {
            if (strlen($responseBody) + strlen($chunk) > $maxBytes) {
                $tooLarge = true;
                return 0;
            }
            $responseBody .= $chunk;
            return strlen($chunk);
        },
    ];
    if ($method === 'GET') {
        $options[CURLOPT_HTTPGET] = true;
    } else {
        $options[CURLOPT_CUSTOMREQUEST] = $method;
        $options[CURLOPT_POSTFIELDS] = $requestBody;
    }
    if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
        $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
    }
    curl_setopt_array($ch, $options);
    $ok = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($tooLarge) return ['status' => $status, 'body' => '', 'error' => 'response_too_large'];
    if ($ok === false) return ['status' => $status, 'body' => '', 'error' => 'transport_error'];
    return ['status' => $status, 'body' => $responseBody, 'error' => ''];
}

/** When a budget of whole seconds that starts now runs out, on the clock mp_security_gateway_within() reads. */
function mp_security_gateway_deadline(int $seconds): int
{
    return hrtime(true) + $seconds * 1_000_000_000;
}

/** One time limit shared by every request made through the returned transport. */
function mp_security_gateway_within(int $deadline, ?callable $transport = null): callable
{
    return static function (string $url, array $headers, int $timeout, int $maxBytes, string $method = 'GET', string $requestBody = '') use ($deadline, $transport): array {
        $left = $deadline - hrtime(true);
        if ($left <= 0) return ['status' => 0, 'body' => '', 'error' => 'transport_error'];
        return ($transport ?? 'mp_security_gateway_transport')($url, $headers, min($timeout, (int)ceil($left / 1_000_000_000)), $maxBytes, $method, $requestBody);
    };
}

/** The only response headers the customer protection replacement calls read: the two purpose-bound MACs. */
const MP_SECURITY_GATEWAY_PROTECTION_HEADERS = ['x-8w-replacement-prepare-signature', 'x-8w-replacement-commit-signature'];

/**
 * The default transport for Milepost's customer-allocations identity calls that return a signed body:
 * the same TLS, redirect, timeout and size rules as mp_security_gateway_transport, plus exactly the
 * two allowlisted signature headers (a repeated header is dropped, so it can never verify).
 *
 * @return array{status:int,body:string,error:string,headers:array<string,string>}
 */
function mp_security_gateway_protection_transport(
    string $url,
    array $headers,
    int $timeout,
    int $maxBytes,
    string $method = 'GET',
    string $requestBody = ''
): array
{
    if (!function_exists('curl_init')) return ['status' => 0, 'body' => '', 'error' => 'transport_unavailable', 'headers' => []];
    $responseBody = '';
    $tooLarge = false;
    $seen = [];
    $ch = curl_init($url);
    if ($ch === false) return ['status' => 0, 'body' => '', 'error' => 'transport_unavailable', 'headers' => []];
    $options = [
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_MAXREDIRS => 0,
        CURLOPT_NOSIGNAL => true,
        CURLOPT_USERAGENT => 'Milepost-Security-Gateway/2.0',
        CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$seen): int {
            $parts = explode(':', $line, 2);
            $name = strtolower(trim($parts[0]));
            if (count($parts) === 2 && in_array($name, MP_SECURITY_GATEWAY_PROTECTION_HEADERS, true)) $seen[$name][] = trim($parts[1]);
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$responseBody, &$tooLarge, $maxBytes): int {
            if (strlen($responseBody) + strlen($chunk) > $maxBytes) {
                $tooLarge = true;
                return 0;
            }
            $responseBody .= $chunk;
            return strlen($chunk);
        },
    ];
    if ($method === 'GET') {
        $options[CURLOPT_HTTPGET] = true;
    } else {
        $options[CURLOPT_CUSTOMREQUEST] = $method;
        $options[CURLOPT_POSTFIELDS] = $requestBody;
    }
    if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
        $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
    }
    curl_setopt_array($ch, $options);
    $ok = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $captured = [];
    foreach ($seen as $name => $values) if (count($values) === 1) $captured[$name] = $values[0];
    if ($tooLarge) return ['status' => $status, 'body' => '', 'error' => 'response_too_large', 'headers' => []];
    if ($ok === false) return ['status' => $status, 'body' => '', 'error' => 'transport_error', 'headers' => []];
    return ['status' => $status, 'body' => $responseBody, 'error' => '', 'headers' => $captured];
}

/**
 * The four customer protection routes of Milepost's customer-allocations identity, from a closed
 * operation name and Gateway-minted references only. Neither paths nor methods come from a browser.
 *
 * @return array{method:string,path:string}|null
 */
function mp_security_gateway_protection_route(string $operation, mixed $customerId, mixed $reference): ?array
{
    if (!mp_security_gateway_reference_valid($customerId, 'customer') || !is_string($reference)
        || preg_match('/^[a-f0-9]{32}$/D', $reference) !== 1) return null;
    $root = '/v1/tenants/8west/customers/' . $customerId;
    return match ($operation) {
        'allocation_reconcile' => ['method' => 'POST', 'path' => $root . '/allocations/' . $reference . '/reconcile'],
        'replacement_prepare' => ['method' => 'POST', 'path' => $root . '/allocations/' . $reference . '/replacement-prepare'],
        'replacement_finalize' => ['method' => 'POST', 'path' => $root . '/allocations/' . $reference . '/replacements'],
        'protection_resource' => ['method' => 'GET', 'path' => $root . '/protection-resources/' . $reference],
        default => null,
    };
}

/**
 * Build one route from a closed operation name. Neither path segments nor methods are accepted
 * directly from a browser request.
 *
 * @return array{method:string,path:string,success_statuses:list<int>}|null
 */
function mp_security_gateway_route(string $tenant, string $operation, ?string $reference = null): ?array
{
    $root = '/v1/tenants/' . rawurlencode($tenant);
    if ($operation === 'customer_subscription' && mp_security_gateway_reference_valid($reference, 'customer')) {
        return ['method' => 'GET', 'path' => $root . '/customers/' . rawurlencode($reference) . '/subscription', 'success_statuses' => [200]];
    }
    if (in_array($operation,['customer_provision_reconcile','customer_provision_review','customer_provision_adopt'],true) && is_string($reference)) {
        $parts=explode('/',$reference);
        if (count($parts)!==2 || !mp_security_gateway_reference_valid($parts[0],'customer') || preg_match('/^op_[a-f0-9]{32}$/D',$parts[1])!==1) return null;
        $action=['customer_provision_reconcile'=>'reconcile','customer_provision_review'=>'review','customer_provision_adopt'=>'adopt'][$operation];
        return ['method'=>'POST','path'=>$root.'/customers/'.rawurlencode($parts[0]).'/provisions/'.$parts[1].'/'.$action,'success_statuses'=>[200]];
    }
    if (in_array($operation,['customer_create','customer_package_create','customer_provisions'],true)) {
        if (!mp_security_gateway_reference_valid($reference,'customer')) return null;
        $suffix=['customer_create'=>'company','customer_package_create'=>'packages','customer_provisions'=>'provisions'][$operation];
        return ['method'=>$operation==='customer_provisions'?'GET':'POST','path'=>$root.'/customers/'.rawurlencode($reference).'/'.$suffix,'success_statuses'=>[200]];
    }
    if ($operation === 'customer_installation_link' && is_string($reference)) {
        $parts = explode('/', $reference);
        if (count($parts) !== 2 || !mp_security_gateway_reference_valid($parts[0], 'customer')
            || !mp_security_gateway_reference_valid($parts[1], 'package')) return null;
        return ['method' => 'POST', 'path' => $root . '/customers/' . rawurlencode($parts[0])
            . '/packages/' . rawurlencode($parts[1]) . '/installation-link', 'success_statuses' => [200]];
    }
    if ($operation === 'customer_incident' && is_string($reference)) {
        $parts = explode('/', $reference);
        if (count($parts) !== 2 || !mp_security_gateway_reference_valid($parts[0], 'customer') || !mp_security_gateway_reference_valid($parts[1], 'incident')) return null;
        return ['method' => 'GET', 'path' => $root . '/customers/' . $parts[0] . '/incidents/' . $parts[1], 'success_statuses' => [200]];
    }
    if (in_array($operation, ['customer_control', 'customer_action', 'customer_action_detail', 'customer_action_by_key'], true) && is_string($reference)) {
        $parts = explode('/', $reference);
        if (count($parts) !== 2 || !mp_security_gateway_reference_valid($parts[0], 'customer')) return null;
        $base = $root . '/customers/' . $parts[0];
        return match (true) {
            $operation === 'customer_control' && mp_security_gateway_reference_valid($parts[1], 'endpoint')
                => ['method' => 'GET', 'path' => $base . '/endpoints/' . $parts[1] . '/control', 'success_statuses' => [200]],
            $operation === 'customer_action' && mp_security_gateway_reference_valid($parts[1], 'endpoint')
                => ['method' => 'POST', 'path' => $base . '/endpoints/' . $parts[1] . '/client-actions', 'success_statuses' => [200, 202]],
            $operation === 'customer_action_detail' && mp_security_gateway_reference_valid($parts[1], 'client_action')
                => ['method' => 'GET', 'path' => $base . '/client-actions/' . $parts[1], 'success_statuses' => [200]],
            $operation === 'customer_action_by_key' && preg_match('/^mpa_[a-f0-9]{32}$/D', $parts[1]) === 1
                => ['method' => 'GET', 'path' => $base . '/client-actions/by-key/' . $parts[1], 'success_statuses' => [200]],
            default => null,
        };
    }
    if ($operation === 'exclusions' && $reference === null) return ['method' => 'GET', 'path' => $root . '/exclusions', 'success_statuses' => [200]];
    if ($operation === 'exclusion_add' && $reference === null) return ['method' => 'POST', 'path' => $root . '/exclusions', 'success_statuses' => [200, 201, 202]];
    if ($operation === 'exclusion_remove') {
        return mp_security_gateway_reference_valid($reference, 'exclusion')
            ? ['method' => 'POST', 'path' => $root . '/exclusions/' . $reference . '/remove', 'success_statuses' => [200, 202]] : null;
    }
    $aboutCustomer = ['customer_packages' => '/packages', 'customer_endpoints' => '/endpoints', 'customer_status_computers' => '/status-computers',
        'customer_incidents' => '/incidents', 'customer_detections' => '/detections'];
    if (isset($aboutCustomer[$operation])) {
        if (!mp_security_gateway_reference_valid($reference, 'customer')) return null;
        return ['method' => 'GET', 'path' => $root . '/customers/' . rawurlencode($reference) . $aboutCustomer[$operation], 'success_statuses' => [200]];
    }
    $simple = [
        'summary' => 'summary',
        'endpoints' => 'endpoints',
        'incidents' => 'incidents',
        'sync_runs' => 'sync-runs',
        'actions' => 'actions',
        'packages' => 'packages',
        'customer_companies' => 'customer-companies',
        'event_marks' => 'event-marks',
    ];
    if (isset($simple[$operation]) && $reference === null) {
        return ['method' => 'GET', 'path' => $root . '/' . $simple[$operation], 'success_statuses' => [200]];
    }
    $referenceKind = match ($operation) {
        'action_detail' => 'action',
        'installation_link' => 'package',
        'customer_binding' => 'customer',
        default => 'endpoint',
    };
    if ($reference === null || !mp_security_gateway_reference_valid($reference, $referenceKind)) return null;
    $escaped = rawurlencode($reference);
    return match ($operation) {
        'endpoint_detail' => ['method' => 'GET', 'path' => $root . '/endpoints/' . $escaped, 'success_statuses' => [200]],
        'endpoint_action' => ['method' => 'POST', 'path' => $root . '/endpoints/' . $escaped . '/actions', 'success_statuses' => [200, 202]],
        'action_detail' => ['method' => 'GET', 'path' => $root . '/actions/' . $escaped, 'success_statuses' => [200]],
        'installation_link' => ['method' => 'POST', 'path' => $root . '/packages/' . $escaped . '/installation-link', 'success_statuses' => [200]],
        'customer_binding' => ['method' => 'PUT', 'path' => $root . '/customers/' . $escaped . '/company', 'success_statuses' => [200]],
        default => null,
    };
}

function mp_security_gateway_reference_valid(mixed $value, string $kind): bool
{
    if (!is_string($value)) return false;
    $pattern = match ($kind) {
        'endpoint' => '/^ep_[a-f0-9]{32}$/D',
        'action' => '/^act_[a-f0-9]{32}$/D',
        'sync_run' => '/^sync_[a-f0-9]{32}$/D',
        'package' => '/^pkg_[a-f0-9]{32}$/D',
        'incident' => '/^inc_[a-f0-9]{32}$/D',
        'detection' => '/^det_[a-f0-9]{32}$/D',
        'client_action' => '/^cac_[a-f0-9]{32}$/D',
        'exclusion' => '/^xr_[a-f0-9]{32}$/D',
        'company' => '/^cmp_[a-f0-9]{32}$/D',
        'customer' => '/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D',
        default => null,
    };
    return $pattern !== null && preg_match($pattern, $value) === 1;
}

/**
 * Sign a request against the closed gateway routes. Older gateways reject the detail query before authentication.
 *
 * @param callable|null $transport fn(string,array,int,int,string,string):array{status:int,body:string,error:string}
 * @param array<string,mixed>|null $payload
 * @return array{ok:bool,data?:array<string,mixed>,error?:string,reason?:string}
 */
function mp_security_gateway_request(
    string $tenant,
    string $resource,
    array $config,
    ?callable $transport = null,
    ?int $now = null,
    ?string $nonce = null,
    ?string $reference = null,
    ?array $payload = null
): array {
    if (!mp_security_gateway_tenant_allowed($tenant, $config)) {
        return ['ok' => false, 'error' => 'tenant_not_allowed'];
    }
    $route = mp_security_gateway_route($tenant, $resource, $reference);
    if ($route === null) return ['ok' => false, 'error' => 'route_not_allowed'];
    if ($route['method'] === 'PUT' && !in_array($resource, $config['put_routes'] ?? [], true)) {
        return ['ok' => false, 'error' => 'route_not_allowed'];
    }
    if ($route['method'] === 'POST' && ($config['can_mutate'] ?? false) !== true
        && !in_array($resource, $config['post_routes'] ?? [], true)) {
        return ['ok' => false, 'error' => 'route_not_allowed'];
    }
    if (($route['method'] === 'GET' && $payload !== null)
        || ($route['method'] !== 'GET' && $payload === null)) {
        return ['ok' => false, 'error' => 'invalid_request'];
    }

    $timestamp = (string)($now ?? time());
    $nonce = $nonce ?? mp_security_gateway_nonce();
    if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/D', $nonce) !== 1) {
        return ['ok' => false, 'error' => 'request_identity_invalid'];
    }
    static $legacyGateways = [];
    $withDetail = in_array($resource, ['customer_provisions', 'customer_package_create'], true)
        && !isset($legacyGateways[$config['base_url']]);
    $path = $route['path'] . ($withDetail ? '?rejection_detail=1' : '');
    try {
        $requestBody = $payload === null
            ? ''
            : json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    } catch (JsonException $e) {
        return ['ok' => false, 'error' => 'invalid_request'];
    }
    $signature = mp_security_gateway_sign(
        (string)$config['hmac_secret'],
        $route['method'],
        $path,
        $timestamp,
        $nonce,
        $requestBody
    );
    $headers = [
        'Accept: application/json',
        'X-8West-Key-Id: ' . (string)$config['key_id'],
        'X-8West-Timestamp: ' . $timestamp,
        'X-8West-Nonce: ' . $nonce,
        'X-8West-Signature: ' . $signature,
    ];
    if ($route['method'] !== 'GET') $headers[] = 'Content-Type: application/json';

    $sender = $transport ?? 'mp_security_gateway_transport';
    $limit = $resource === 'exclusions' ? MP_SECURITY_GATEWAY_MAX_EXCLUSIONS_BYTES : MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES;
    try {
        $response = $sender(
            (string)$config['base_url'] . $path,
            $headers,
            (int)$config['timeout_seconds'],
            $limit,
            $route['method'],
            $requestBody
        );
    } catch (Throwable $e) {
        return ['ok' => false, 'error' => 'transport_error'];
    }
    if (!is_array($response) || !is_int($response['status'] ?? null)
        || !is_string($response['body'] ?? null) || !is_string($response['error'] ?? null)) {
        return ['ok' => false, 'error' => 'transport_error'];
    }
    if ($response['error'] !== '') return ['ok' => false, 'error' => $response['error']];
    // The legacy refusal contains no commas. Reject extra or duplicate members before json_decode can collapse them.
    if ($withDetail && $response['status'] === 400 && strlen($response['body']) <= MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES
        && !str_contains($response['body'], ',')
        && json_decode($response['body'], true, 4) === ['error' => ['message' => 'query strings are not accepted']]) {
        $legacyGateways[$config['base_url']] = true;
        // Keep the original payload and correlation ID. Sign the bare path with a fresh nonce.
        return mp_security_gateway_request($tenant, $resource, $config, $transport, $now, null, $reference, $payload);
    }
    if (!in_array($response['status'], $route['success_statuses'], true)) {
        $error = match ($response['status']) {
            400 => 'invalid_request',
            401 => 'unauthorized',
            403 => 'forbidden',
            404 => 'not_found',
            409 => 'conflict',
            422 => 'rejected',
            429 => 'rate_limited',
            default => 'gateway_unavailable',
        };
        $failure = ['ok' => false, 'error' => $error];
        $known = match (true) {
            in_array($resource, ['customer_provision_review','customer_provision_adopt'], true) => array_keys(MP_SECURITY_GATEWAY_REVIEW_REFUSALS),
            in_array($resource, MP_SECURITY_GATEWAY_CUSTOMER_REASON_ROUTES, true) => MP_SECURITY_GATEWAY_CUSTOMER_REASONS,
            in_array($resource, MP_SECURITY_GATEWAY_ACTION_ROUTES, true) => MP_SECURITY_GATEWAY_ACTION_REASONS,
            default => [],
        };
        if ($known !== [] && strlen($response['body']) <= MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES) {
            $reason = json_decode($response['body'], true, 8)['error']['reason'] ?? null;
            if (is_string($reason) && in_array($reason, $known, true)) $failure['reason'] = $reason;
            // A newer Gateway may give a reason this version does not know. For a client that is not the same as giving none.
            elseif ($reason !== null && in_array($known, [MP_SECURITY_GATEWAY_CUSTOMER_REASONS, MP_SECURITY_GATEWAY_ACTION_REASONS], true)) $failure['reason'] = 'unrecognized';
        }
        return $failure;
    }
    if ($response['body'] === '' || strlen($response['body']) > $limit) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    try {
        if ($resource === 'customer_subscription') {
            // Associative decoding alone would accept {} and {"0":"..."} as lists.
            $view = json_decode($response['body'], false, 64, JSON_THROW_ON_ERROR);
            if (!$view instanceof stdClass || !is_array($view->changeable_to ?? null)) {
                return ['ok' => false, 'error' => 'invalid_response'];
            }
        }
        if ($resource === 'customer_provision_review') {
            // Associative decoding turns {} and {"0":"description"} into PHP lists.
            $review = json_decode($response['body'], false, 64, JSON_THROW_ON_ERROR)->review ?? null;
            if (!$review instanceof stdClass || !is_array($review->unknown_modules ?? null)
                || (property_exists($review, 'unknown_settings') && !is_array($review->unknown_settings))) {
                return ['ok' => false, 'error' => 'invalid_response'];
            }
        }
        $decoded = json_decode($response['body'], true, 64, JSON_THROW_ON_ERROR);
    } catch (JsonException $e) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    if (!is_array($decoded) || array_is_list($decoded)) return ['ok' => false, 'error' => 'invalid_response'];
    return ['ok' => true, 'data' => $decoded, 'status' => $response['status']];
}

/** @return array{state:string,reason:string}|null */
function mp_security_gateway_component(mixed $raw): ?array
{
    if (!is_array($raw) || !mp_security_gateway_keys_exact($raw, ['state'], ['reason'])) return null;
    $state = $raw['state'] ?? null;
    $reason = $raw['reason'] ?? '';
    if (!is_string($state) || !in_array($state, ['complete', 'unavailable', 'stale', 'never_synced'], true)
        || !is_string($reason) || strlen($reason) > 255
        || preg_match('/[\x00-\x1F\x7F]/', $reason) === 1) {
        return null;
    }
    return ['state' => $state, 'reason' => $reason];
}

function mp_security_gateway_timestamp(mixed $value, bool $nullable = false): ?string
{
    if ($nullable && $value === null) return null;
    if (!is_string($value) || $value === '' || strlen($value) > 64
        || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
        || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/D', $value) !== 1
        || strtotime($value) === false) {
        return null;
    }
    return $value;
}

function mp_security_gateway_nonnegative_int(mixed $value): ?int
{
    return is_int($value) && $value >= 0 ? $value : null;
}

function mp_security_gateway_safe_text(mixed $value, int $max, bool $allowEmpty = true): ?string
{
    if (!is_string($value) || strlen($value) > $max
        || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
        || (!$allowEmpty && trim($value) === '')) return null;
    return $value;
}

function mp_security_gateway_safe_code(mixed $value, bool $nullable = false): ?string
{
    if ($nullable && $value === null) return null;
    return is_string($value) && preg_match('/^[a-z0-9][a-z0-9_.-]{0,79}$/D', $value) === 1
        ? $value : null;
}

/** Closed-world object key validation; optional fields may be omitted but no extra field is ignored. */
function mp_security_gateway_keys_exact(array $value, array $required, array $optional = []): bool
{
    if (array_is_list($value)) return false;
    $keys = array_keys($value);
    foreach ($keys as $key) {
        if (!is_string($key)) return false;
    }
    $allowed = array_merge($required, $optional);
    return array_diff($required, $keys) === [] && array_diff($keys, $allowed) === [];
}

/** Refuse raw provider identifiers/payloads recursively before any normalized response is exposed. */
function mp_security_gateway_contains_forbidden_data(mixed $value): bool
{
    if (!is_array($value)) return false;
    foreach ($value as $key => $child) {
        $canonical = is_string($key)
            ? strtolower((string)preg_replace('/(?<!^)[A-Z]/', '_$0', str_replace('-', '_', $key)))
            : '';
        $compact = is_string($key) ? strtolower((string)preg_replace('/[^A-Za-z0-9]/', '', $key)) : '';
        if (is_string($key) && (preg_match('/^(?:external|raw)(?:_|$)/', $canonical) === 1
            || preg_match('/^provider_.*(?:_id|_key|_token|_payload|_response)$/', $canonical) === 1
            || preg_match('/(?:^|_)(?:credential|secret|token|api_key|license_key|password|authorization|cookie|private_key|access_key)(?:_|$)/', $canonical) === 1
            || preg_match('/(?:credential|secret|token|apikey|licensekey|password|authorization|cookie|privatekey|accesskey)/', $compact) === 1
            || in_array($canonical, [
                'task_id', 'sync_run_id', 'idempotency_key', 'mac', 'macs', 'mac_address',
                'mac_addresses', 'payload', 'response', 'headers', 'set_cookie',
            ], true))) {
            return true;
        }
        if (mp_security_gateway_contains_forbidden_data($child)) return true;
    }
    return false;
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_sync_health(mixed $raw): ?array
{
    if (!is_array($raw) || !mp_security_gateway_keys_exact($raw, [
            'scheduler_enabled', 'in_progress', 'consecutive_failures', 'stale_after_seconds',
        ], ['last_attempt_at', 'last_success_at', 'last_error_code', 'next_attempt_at'])
        || !is_bool($raw['scheduler_enabled'] ?? null)
        || !is_bool($raw['in_progress'] ?? null)) return null;

    $failures = mp_security_gateway_nonnegative_int($raw['consecutive_failures'] ?? null);
    $staleAfter = mp_security_gateway_nonnegative_int($raw['stale_after_seconds'] ?? null);
    if ($failures === null || $failures > 1000000 || $staleAfter === null
        || $staleAfter < 60 || $staleAfter > 31536000) return null;

    $timestamps = [];
    foreach (['last_attempt_at', 'last_success_at', 'next_attempt_at'] as $field) {
        $value = $raw[$field] ?? null;
        if ($value !== null && mp_security_gateway_timestamp($value, true) === null) return null;
        $timestamps[$field] = $value;
    }
    $lastError = $raw['last_error_code'] ?? null;
    if ($lastError !== null && mp_security_gateway_safe_code($lastError, true) === null) return null;

    return array_merge([
        'scheduler_enabled' => $raw['scheduler_enabled'],
        'in_progress' => $raw['in_progress'],
        'last_error_code' => $lastError,
        'consecutive_failures' => $failures,
        'stale_after_seconds' => $staleAfter,
    ], $timestamps);
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_license_evidence(mixed $raw): ?array
{
    if (!is_array($raw) || !mp_security_gateway_keys_exact($raw, [
            'state', 'edr_available', 'mdr_service_state', 'mdr_company_enrollment_state',
        ], ['used_slots', 'total_slots', 'observed_at'])
        || !in_array($raw['state'] ?? null, ['current', 'stale', 'unavailable', 'unknown'], true)
        || !in_array($raw['edr_available'] ?? null, ['yes', 'no', 'unknown'], true)
        || !in_array($raw['mdr_service_state'] ?? null, ['active', 'inactive', 'onboarding', 'switching', 'disabling', 'unknown'], true)
        || !in_array($raw['mdr_company_enrollment_state'] ?? null, ['active', 'inactive', 'enrolling', 'disabling', 'unknown'], true)) {
        return null;
    }
    $slots = [];
    foreach (['used_slots', 'total_slots'] as $field) {
        $value = array_key_exists($field, $raw) ? $raw[$field] : null;
        if ($value !== null && mp_security_gateway_nonnegative_int($value) === null) return null;
        $slots[$field] = $value;
    }
    if ($slots['used_slots'] !== null && $slots['total_slots'] !== null
        && $slots['used_slots'] > $slots['total_slots']) return null;
    $observedAt = $raw['observed_at'] ?? null;
    if ($observedAt !== null && mp_security_gateway_timestamp($observedAt, true) === null) return null;
    // Current or stale evidence is an observation, not a default. Without its observation time the
    // portal cannot judge freshness and must not present it as provider evidence.
    if (in_array($raw['state'], ['current', 'stale'], true) && $observedAt === null) return null;
    return [
        'state' => $raw['state'],
        'edr_available' => $raw['edr_available'],
        'mdr_service_state' => $raw['mdr_service_state'],
        'mdr_company_enrollment_state' => $raw['mdr_company_enrollment_state'],
        'used_slots' => $slots['used_slots'],
        'total_slots' => $slots['total_slots'],
        'observed_at' => $observedAt,
    ];
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_summary(array $raw, string $tenant): ?array
{
    if (!mp_security_gateway_keys_exact($raw, [
            'tenant_id', 'provider', 'configured', 'enabled', 'endpoint_status', 'incident_status',
            'usage_status', 'endpoint_count', 'agent_current_count', 'attention_count', 'stale_count',
            'active_incident_count', 'secure_plan_usage', 'usage_by_product',
            'minimum_endpoint_commitment', 'usage_month', 'sync_health', 'license_evidence',
        ], ['last_sync_at', 'last_source_mode'])
        || mp_security_gateway_contains_forbidden_data($raw)
        || ($raw['tenant_id'] ?? null) !== $tenant || ($raw['provider'] ?? null) !== 'bitdefender'
        || !is_bool($raw['configured'] ?? null) || !is_bool($raw['enabled'] ?? null)) {
        return null;
    }
    $endpointStatus = mp_security_gateway_component($raw['endpoint_status'] ?? null);
    $incidentStatus = mp_security_gateway_component($raw['incident_status'] ?? null);
    $usageStatus = mp_security_gateway_component($raw['usage_status'] ?? null);
    $syncHealth = mp_security_gateway_normalize_sync_health($raw['sync_health'] ?? null);
    $licenseEvidence = mp_security_gateway_normalize_license_evidence($raw['license_evidence'] ?? null);
    if ($endpointStatus === null || $incidentStatus === null || $usageStatus === null
        || $syncHealth === null || $licenseEvidence === null) return null;

    $counts = [];
    foreach ([
        'endpoint_count', 'agent_current_count', 'attention_count', 'stale_count',
        'active_incident_count', 'secure_plan_usage', 'minimum_endpoint_commitment',
    ] as $field) {
        $value = mp_security_gateway_nonnegative_int($raw[$field] ?? null);
        if ($value === null) return null;
        $counts[$field] = $value;
    }
    if ($counts['agent_current_count'] + $counts['attention_count'] + $counts['stale_count']
        > $counts['endpoint_count']) return null;

    $sourceMode = $raw['last_source_mode'] ?? '';
    if (!is_string($sourceMode) || !in_array($sourceMode, ['', 'mock', 'live'], true)) return null;
    $lastSync = $raw['last_sync_at'] ?? null;
    if ($lastSync !== null && mp_security_gateway_timestamp($lastSync, true) === null) return null;
    $usageMonth = $raw['usage_month'] ?? '';
    if (!is_string($usageMonth)
        || ($usageMonth !== '' && preg_match('/^\d{4}-(?:0[1-9]|1[0-2])$/D', $usageMonth) !== 1)) {
        return null;
    }

    $usage = $raw['usage_by_product'] ?? [];
    // json_decode() represents both an empty JSON object and an empty JSON array as []; accept that
    // one empty value, but require every non-empty usage map to remain an object/associative array.
    if (!is_array($usage) || ($usage !== [] && array_is_list($usage)) || count($usage) > 32) return null;
    $normalizedUsage = [];
    foreach ($usage as $code => $quantity) {
        if (!is_string($code) || preg_match('/^[a-z0-9][a-z0-9_]{0,95}$/D', $code) !== 1
            || mp_security_gateway_nonnegative_int($quantity) === null) return null;
        $normalizedUsage[$code] = $quantity;
    }

    return array_merge([
        'tenant_id' => $tenant,
        'provider' => 'bitdefender',
        'configured' => $raw['configured'],
        'enabled' => $raw['enabled'],
        'last_sync_at' => $lastSync,
        'last_source_mode' => $sourceMode,
        'endpoint_status' => $endpointStatus,
        'incident_status' => $incidentStatus,
        'usage_status' => $usageStatus,
        'usage_by_product' => $normalizedUsage,
        'usage_month' => $usageMonth,
        'sync_health' => $syncHealth,
        'license_evidence' => $licenseEvidence,
    ], $counts);
}

/** @return array{ok:bool,data?:array<string,mixed>,error?:string} */
function mp_security_gateway_read_summary(
    string $tenant,
    ?array $rawConfig = null,
    ?callable $transport = null,
    ?int $now = null,
    ?string $nonce = null
): array {
    $config = mp_security_gateway_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'integration_unavailable'];
    $response = mp_security_gateway_request($tenant, 'summary', $config, $transport, $now, $nonce);
    if (!$response['ok']) return $response;
    $summary = mp_security_gateway_normalize_summary($response['data'], $tenant);
    return $summary === null
        ? ['ok' => false, 'error' => 'invalid_response']
        : ['ok' => true, 'data' => $summary];
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_endpoint(array $raw, string $tenant, bool $detail = false): ?array
{
    $required = [
        'tenant_id', 'provider', 'endpoint_ref', 'milepost_linked', 'name', 'machine_type',
        'protection_state', 'product_outdated', 'observed_at',
    ];
    $optional = ['milepost_agent_id', 'fqdn', 'operating_system', 'last_seen_at'];
    if ($detail) {
        $required = array_merge($required, [
            'detail_state', 'online_state', 'policy', 'security_agent', 'modules', 'license_state', 'malware',
        ]);
        $optional[] = 'detail_reason';
    }
    if (!mp_security_gateway_keys_exact($raw, $required, $optional)
        || mp_security_gateway_contains_forbidden_data($raw)
        || ($raw['tenant_id'] ?? null) !== $tenant || ($raw['provider'] ?? null) !== 'bitdefender') return null;
    $endpointRef = $raw['endpoint_ref'] ?? null;
    $name = mp_security_gateway_safe_text($raw['name'] ?? null, 255, false);
    if (!mp_security_gateway_reference_valid($endpointRef, 'endpoint') || $name === null) return null;

    $fqdnRaw = $raw['fqdn'] ?? null;
    $osRaw = $raw['operating_system'] ?? null;
    $fqdn = $fqdnRaw === null ? '' : mp_security_gateway_safe_text($fqdnRaw, 255);
    $os = $osRaw === null ? '' : mp_security_gateway_safe_text($osRaw, 255);
    if ($fqdn === null || $os === null) return null;

    $machineType = $raw['machine_type'] ?? null;
    $protection = $raw['protection_state'] ?? null;
    if (!is_string($machineType)
        || !in_array($machineType, ['computer', 'server', 'virtual_machine', 'cloud_instance', 'other'], true)
        || !is_string($protection)
        || !in_array($protection, ['unknown', 'agent_current', 'attention_required', 'not_enrolled', 'stale'], true)
        || !is_bool($raw['product_outdated'] ?? null)) return null;

    $observedAt = mp_security_gateway_timestamp($raw['observed_at'] ?? null);
    if ($observedAt === null) return null;
    $lastSeenAt = $raw['last_seen_at'] ?? null;
    if ($lastSeenAt !== null && mp_security_gateway_timestamp($lastSeenAt, true) === null) return null;
    $agentId = $raw['milepost_agent_id'] ?? null;
    $linked = $raw['milepost_linked'] ?? null;
    if (!is_bool($linked) || ($agentId !== null && (!is_int($agentId) || $agentId <= 0))
        || ($linked && $agentId === null) || (!$linked && $agentId !== null)) return null;

    // Only gateway-minted opaque references cross the presentation boundary. Raw provider IDs are rejected.
    return [
        'endpoint_ref' => $endpointRef,
        'milepost_agent_id' => $agentId,
        'milepost_linked' => $linked,
        'name' => $name,
        'fqdn' => $fqdn,
        'operating_system' => $os,
        'machine_type' => $machineType,
        'protection_state' => $protection,
        'product_outdated' => $raw['product_outdated'],
        'last_seen_at' => $lastSeenAt,
        'observed_at' => $observedAt,
    ];
}

/** When Bitdefender last heard from a computer. It keeps the last details of one that is off, so a fresh read alone is no contact. */
function mp_security_gateway_endpoint_contact(array $endpoint): ?string
{
    return ($endpoint['online_state'] ?? null) === 'online' ? $endpoint['observed_at'] ?? null : $endpoint['last_seen_at'] ?? null;
}

/** @return array{ok:bool,data?:list<array<string,mixed>>,error?:string} */
function mp_security_gateway_read_endpoints(
    string $tenant,
    ?array $rawConfig = null,
    ?callable $transport = null,
    ?int $now = null,
    ?string $nonce = null
): array {
    $config = mp_security_gateway_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'integration_unavailable'];
    $response = mp_security_gateway_request($tenant, 'endpoints', $config, $transport, $now, $nonce);
    if (!$response['ok']) return $response;
    $raw = $response['data'];
    if (!mp_security_gateway_keys_exact($raw, ['items', 'count', 'limit'])
        || mp_security_gateway_contains_forbidden_data($raw)) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $items = $raw['items'] ?? null;
    $count = $raw['count'] ?? null;
    $limit = $raw['limit'] ?? null;
    if (!is_array($items) || !array_is_list($items) || count($items) > MP_SECURITY_GATEWAY_MAX_ENDPOINTS
        || !is_int($count) || $count !== count($items)
        || !is_int($limit) || $limit !== MP_SECURITY_GATEWAY_MAX_ENDPOINTS) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $normalized = [];
    $endpointRefs = [];
    foreach ($items as $item) {
        if (!is_array($item) || array_is_list($item)) return ['ok' => false, 'error' => 'invalid_response'];
        $endpointRef = $item['endpoint_ref'] ?? null;
        if (!is_string($endpointRef) || isset($endpointRefs[$endpointRef])) {
            return ['ok' => false, 'error' => 'invalid_response'];
        }
        $endpointRefs[$endpointRef] = true;
        $endpoint = mp_security_gateway_normalize_endpoint($item, $tenant);
        if ($endpoint === null) return ['ok' => false, 'error' => 'invalid_response'];
        $normalized[] = $endpoint;
    }
    return ['ok' => true, 'data' => $normalized];
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_action(array $raw, string $tenant, ?string $endpointRef = null): ?array
{
    if (!mp_security_gateway_keys_exact($raw, [
            'tenant_id', 'provider', 'action_ref', 'endpoint_ref', 'action', 'state', 'actor',
            'correlation_id', 'requested_at', 'updated_at', 'provider_receipt',
        ], ['completed_at', 'error_code'])
        || mp_security_gateway_contains_forbidden_data($raw)) return null;
    $actionRef = $raw['action_ref'] ?? null;
    $actualEndpoint = $raw['endpoint_ref'] ?? null;
    $actor = $raw['actor'] ?? null;
    $receipt = $raw['provider_receipt'] ?? null;
    if (($raw['tenant_id'] ?? null) !== $tenant || ($raw['provider'] ?? null) !== 'bitdefender'
        || !mp_security_gateway_reference_valid($actionRef, 'action')
        || !mp_security_gateway_reference_valid($actualEndpoint, 'endpoint')
        || ($endpointRef !== null && !hash_equals($endpointRef, $actualEndpoint))
        || ($raw['action'] ?? null) !== 'quick_scan'
        || !in_array($raw['state'] ?? null, ['requested', 'running', 'succeeded', 'failed', 'unknown'], true)
        || !is_array($actor) || !mp_security_gateway_keys_exact($actor, ['type', 'id', 'role'])
        || ($actor['type'] ?? null) !== 'milepost_user'
        || !is_string($actor['id'] ?? null) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/D', $actor['id']) !== 1
        || !in_array($actor['role'] ?? null, ['admin', 'tech'], true)
        || !is_array($receipt) || !mp_security_gateway_keys_exact($receipt, ['accepted'])
        || !is_bool($receipt['accepted'] ?? null)) {
        return null;
    }
    $correlation = $raw['correlation_id'] ?? null;
    if (!is_string($correlation) || strlen($correlation) < 8 || strlen($correlation) > 80
        || preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]*$/D', $correlation) !== 1) return null;
    $requestedAt = mp_security_gateway_timestamp($raw['requested_at'] ?? null);
    $updatedAt = mp_security_gateway_timestamp($raw['updated_at'] ?? null);
    if ($requestedAt === null || $updatedAt === null) return null;
    $completedAt = $raw['completed_at'] ?? null;
    if ($completedAt !== null && mp_security_gateway_timestamp($completedAt, true) === null) return null;
    $errorCode = $raw['error_code'] ?? null;
    if ($errorCode !== null && mp_security_gateway_safe_code($errorCode, true) === null) return null;

    $requestedEpoch = strtotime($requestedAt);
    $updatedEpoch = strtotime($updatedAt);
    $completedEpoch = $completedAt === null ? null : strtotime($completedAt);
    $state = $raw['state'];
    $accepted = $receipt['accepted'];
    if ($requestedEpoch === false || $updatedEpoch === false || $updatedEpoch < $requestedEpoch
        || ($completedEpoch !== null && ($completedEpoch === false || $completedEpoch < $requestedEpoch || $completedEpoch < $updatedEpoch))
        || (in_array($state, ['succeeded', 'failed', 'unknown'], true) && $completedAt === null)
        || (in_array($state, ['requested', 'running'], true) && $completedAt !== null)
        || ($state === 'requested' && ($accepted || $errorCode !== null))
        || ($state === 'running' && (!$accepted || $errorCode !== null))
        || ($state === 'succeeded' && (!$accepted || $errorCode !== null))
        || (in_array($state, ['failed', 'unknown'], true) && $errorCode === null)) return null;

    return [
        'action_ref' => $actionRef,
        'endpoint_ref' => $actualEndpoint,
        'action' => 'quick_scan',
        'state' => $state,
        'actor' => ['type' => 'milepost_user', 'id' => $actor['id'], 'role' => $actor['role']],
        'correlation_id' => $correlation,
        'requested_at' => $requestedAt,
        'updated_at' => $updatedAt,
        'completed_at' => $completedAt,
        'error_code' => $errorCode,
        'provider_receipt' => ['accepted' => $accepted],
    ];
}

/** @return list<array<string,mixed>>|null */
function mp_security_gateway_normalize_actions(mixed $items, string $tenant, ?string $endpointRef = null): ?array
{
    if (!is_array($items) || !array_is_list($items) || count($items) > MP_SECURITY_GATEWAY_MAX_ACTIONS) return null;
    $normalized = [];
    $seen = [];
    foreach ($items as $item) {
        if (!is_array($item) || array_is_list($item)) return null;
        $action = mp_security_gateway_normalize_action($item, $tenant, $endpointRef);
        if ($action === null || isset($seen[$action['action_ref']])) return null;
        $seen[$action['action_ref']] = true;
        $normalized[] = $action;
    }
    return $normalized;
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_endpoint_detail(array $raw, string $tenant, string $expectedRef): ?array
{
    // The reader-scoped envelope is exact; action history cannot hitchhike on endpoint detail.
    if (array_is_list($raw) || array_diff(array_keys($raw), ['endpoint']) !== []
        || array_diff(['endpoint'], array_keys($raw)) !== []) return null;
    $item = $raw['endpoint'] ?? null;
    if (!is_array($item) || array_is_list($item)) return null;
    $endpoint = mp_security_gateway_normalize_endpoint($item, $tenant, true);
    if ($endpoint === null || !hash_equals($expectedRef, $endpoint['endpoint_ref'])) return null;

    $detailState = $item['detail_state'] ?? null;
    $detailReason = $item['detail_reason'] ?? null;
    $online = $item['online_state'] ?? null;
    $policy = $item['policy'] ?? null;
    $agent = $item['security_agent'] ?? null;
    $modules = $item['modules'] ?? null;
    $license = $item['license_state'] ?? null;
    $malware = $item['malware'] ?? null;
    if (!in_array($detailState, ['complete', 'unavailable', 'stale'], true)
        || !in_array($online, ['online', 'offline', 'unknown'], true)
        || ($detailReason !== null && mp_security_gateway_safe_code($detailReason, true) === null)
        || !is_array($policy) || !mp_security_gateway_keys_exact($policy, ['state'], ['name'])
        || !in_array($policy['state'] ?? null, ['applied', 'not_applied', 'unknown'], true)
        || !is_array($agent) || !mp_security_gateway_keys_exact(
            $agent, ['signatures_outdated'], ['product_version', 'engine_version', 'last_update_at']
        )
        || !in_array($agent['signatures_outdated'] ?? null, ['yes', 'no', 'unknown'], true)
        || !is_array($modules) || array_is_list($modules)
        || !in_array($license, ['pending_authentication', 'active', 'expired', 'none_or_not_applicable', 'unknown'], true)
        || !is_array($malware) || !mp_security_gateway_keys_exact($malware, ['detected_last_24h', 'infected'])
        || !in_array($malware['detected_last_24h'] ?? null, ['yes', 'no', 'unknown'], true)
        || !in_array($malware['infected'] ?? null, ['yes', 'no', 'unknown'], true)) return null;

    $policyName = $policy['name'] ?? null;
    if ($policyName !== null && mp_security_gateway_safe_text($policyName, 255, false) === null) return null;
    $agentValues = [];
    foreach (['product_version', 'engine_version'] as $field) {
        $value = $agent[$field] ?? null;
        if ($value !== null && mp_security_gateway_safe_text($value, 96, false) === null) return null;
        $agentValues[$field] = $value;
    }
    $lastUpdate = $agent['last_update_at'] ?? null;
    if ($lastUpdate !== null && mp_security_gateway_timestamp($lastUpdate, true) === null) return null;

    $moduleNames = [
        'antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense',
        'firewall', 'content_control', 'device_control', 'edr_sensor',
    ];
    if (array_diff(array_keys($modules), $moduleNames) !== [] || array_diff($moduleNames, array_keys($modules)) !== []) return null;
    $normalizedModules = [];
    foreach ($moduleNames as $name) {
        if (!in_array($modules[$name], ['enabled', 'disabled', 'unknown'], true)) return null;
        $normalizedModules[$name] = $modules[$name];
    }
    return array_merge($endpoint, [
        'detail_state' => $detailState,
        'detail_reason' => $detailReason,
        'online_state' => $online,
        'policy' => ['name' => $policyName, 'state' => $policy['state']],
        'security_agent' => [
            'product_version' => $agentValues['product_version'],
            'engine_version' => $agentValues['engine_version'],
            'last_update_at' => $lastUpdate,
            'signatures_outdated' => $agent['signatures_outdated'],
        ],
        'modules' => $normalizedModules,
        'license_state' => $license,
        'malware' => [
            'detected_last_24h' => $malware['detected_last_24h'],
            'infected' => $malware['infected'],
        ],
    ]);
}

/** @return array<string,mixed>|null */
function mp_security_gateway_normalize_sync_run(array $raw): ?array
{
    if (!mp_security_gateway_keys_exact($raw, [
            'sync_run_ref', 'kind', 'status', 'source_mode', 'started_at',
        ], ['completed_at', 'error_code'])
        || mp_security_gateway_contains_forbidden_data($raw)) return null;
    $ref = $raw['sync_run_ref'] ?? null;
    $kind = $raw['kind'] ?? null;
    $status = $raw['status'] ?? null;
    $source = $raw['source_mode'] ?? null;
    if (!mp_security_gateway_reference_valid($ref, 'sync_run')
        || !in_array($kind, ['full', 'scheduled'], true)
        || !in_array($status, ['running', 'succeeded', 'failed', 'discarded'], true)
        || !in_array($source, ['mock', 'live', 'unknown'], true)) return null;
    $startedAt = mp_security_gateway_timestamp($raw['started_at'] ?? null);
    if ($startedAt === null) return null;
    $completedAt = $raw['completed_at'] ?? null;
    if ($completedAt !== null && mp_security_gateway_timestamp($completedAt, true) === null) return null;
    $errorCode = $raw['error_code'] ?? null;
    if ($errorCode !== null && mp_security_gateway_safe_code($errorCode, true) === null) return null;
    return [
        'sync_run_ref' => $ref, 'kind' => $kind, 'status' => $status, 'source_mode' => $source,
        'started_at' => $startedAt, 'completed_at' => $completedAt, 'error_code' => $errorCode,
    ];
}

/** @return array{ok:bool,data?:list<array<string,mixed>>,error?:string} */
function mp_security_gateway_read_sync_runs(
    string $tenant, ?array $rawConfig = null, ?callable $transport = null,
    ?int $now = null, ?string $nonce = null
): array {
    $config = mp_security_gateway_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'integration_unavailable'];
    $response = mp_security_gateway_request($tenant, 'sync_runs', $config, $transport, $now, $nonce);
    if (!$response['ok']) return $response;
    $raw = $response['data'];
    if (!mp_security_gateway_keys_exact($raw, ['items', 'count', 'limit'])
        || mp_security_gateway_contains_forbidden_data($raw)) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $items = $raw['items'] ?? null;
    if (!is_array($items) || !array_is_list($items) || count($items) > MP_SECURITY_GATEWAY_MAX_SYNC_RUNS
        || ($raw['count'] ?? null) !== count($items) || ($raw['limit'] ?? null) !== MP_SECURITY_GATEWAY_MAX_SYNC_RUNS) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $normalized = [];
    $seen = [];
    foreach ($items as $item) {
        if (!is_array($item) || array_is_list($item)) return ['ok' => false, 'error' => 'invalid_response'];
        $run = mp_security_gateway_normalize_sync_run($item);
        if ($run === null || isset($seen[$run['sync_run_ref']])) return ['ok' => false, 'error' => 'invalid_response'];
        $seen[$run['sync_run_ref']] = true;
        $normalized[] = $run;
    }
    return ['ok' => true, 'data' => $normalized];
}

/** @return array{ok:bool,data?:array<string,mixed>,error?:string} */
function mp_security_gateway_read_endpoint(
    string $tenant, string $endpointRef, ?array $rawConfig = null, ?callable $transport = null,
    ?int $now = null, ?string $nonce = null
): array {
    if (!mp_security_gateway_reference_valid($endpointRef, 'endpoint')) return ['ok' => false, 'error' => 'invalid_reference'];
    $config = mp_security_gateway_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'integration_unavailable'];
    $response = mp_security_gateway_request($tenant, 'endpoint_detail', $config, $transport, $now, $nonce, $endpointRef);
    if (!$response['ok']) return $response;
    if (mp_security_gateway_contains_forbidden_data($response['data'])) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $endpoint = mp_security_gateway_normalize_endpoint_detail($response['data'], $tenant, $endpointRef);
    return $endpoint === null ? ['ok' => false, 'error' => 'invalid_response'] : ['ok' => true, 'data' => $endpoint];
}

/** @return array{ok:bool,data?:list<array<string,mixed>>,error?:string} */
function mp_security_gateway_read_actions(
    string $tenant, ?array $rawConfig = null, ?callable $transport = null,
    ?int $now = null, ?string $nonce = null
): array {
    $config = mp_security_gateway_action_reader_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'action_unavailable'];
    $response = mp_security_gateway_request($tenant, 'actions', $config, $transport, $now, $nonce);
    if (!$response['ok']) return $response;
    $raw = $response['data'];
    if (!mp_security_gateway_keys_exact($raw, ['items', 'count', 'limit'])
        || mp_security_gateway_contains_forbidden_data($raw)) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $items = $raw['items'] ?? null;
    if (!is_array($items) || !array_is_list($items) || count($items) > MP_SECURITY_GATEWAY_MAX_ACTIONS
        || ($raw['count'] ?? null) !== count($items) || ($raw['limit'] ?? null) !== MP_SECURITY_GATEWAY_MAX_ACTIONS) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $actions = mp_security_gateway_normalize_actions($items, $tenant);
    return $actions === null ? ['ok' => false, 'error' => 'invalid_response'] : ['ok' => true, 'data' => $actions];
}

/** @return array{ok:bool,data?:array<string,mixed>,error?:string} */
function mp_security_gateway_read_action(
    string $tenant, string $actionRef, ?array $rawConfig = null, ?callable $transport = null,
    ?int $now = null, ?string $nonce = null
): array {
    if (!mp_security_gateway_reference_valid($actionRef, 'action')) return ['ok' => false, 'error' => 'invalid_reference'];
    $config = mp_security_gateway_action_reader_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'action_unavailable'];
    $response = mp_security_gateway_request($tenant, 'action_detail', $config, $transport, $now, $nonce, $actionRef);
    if (!$response['ok']) return $response;
    if (!mp_security_gateway_keys_exact($response['data'], ['action'])
        || mp_security_gateway_contains_forbidden_data($response['data'])) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $rawAction = $response['data']['action'] ?? null;
    if (!is_array($rawAction) || array_is_list($rawAction)) return ['ok' => false, 'error' => 'invalid_response'];
    $action = mp_security_gateway_normalize_action($rawAction, $tenant);
    return $action === null || !hash_equals($actionRef, (string)$action['action_ref'])
        ? ['ok' => false, 'error' => 'invalid_response']
        : ['ok' => true, 'data' => $action];
}

function mp_security_gateway_intent_id(string $prefix): string
{
    if (!in_array($prefix, ['idem', 'corr'], true)) throw new InvalidArgumentException('invalid intent prefix');
    return $prefix . '-' . bin2hex(random_bytes(16));
}

function mp_security_gateway_intent_id_valid(mixed $value, int $minimum): bool
{
    return is_string($value) && strlen($value) >= $minimum && strlen($value) <= 80
        && preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]*$/D', $value) === 1;
}

/**
 * Return the one stable browser intent for tenant + endpoint + quick_scan. Ambiguous transport
 * results keep this identity, so a retry cannot silently create a second provider scan.
 *
 * @return array{idempotency_key:string,correlation_id:string,created_at:int,expires_at:int,submitted_at:?int,action_ref:?string}
 */
function mp_security_gateway_pending_intent(array &$session, string $tenant, string $endpointRef, int $now): array
{
    if ($now <= 0 || !mp_security_gateway_tenant_valid($tenant)
        || !mp_security_gateway_reference_valid($endpointRef, 'endpoint')) {
        throw new InvalidArgumentException('invalid action intent scope');
    }
    $bucket = $session['mp_security_gateway_intents'] ?? [];
    if (!is_array($bucket)) $bucket = [];
    foreach ($bucket as $key => $item) {
        $submitted = is_array($item) ? ($item['submitted_at'] ?? null) : null;
        $attached = is_array($item) ? ($item['action_ref'] ?? null) : null;
        if (!is_string($key) || !is_array($item) || !is_int($item['expires_at'] ?? null)
            || ($item['expires_at'] < $now && $submitted === null && $attached === null)) unset($bucket[$key]);
    }
    if (count($bucket) > 8) {
        uasort($bucket, static fn (mixed $a, mixed $b): int => (int)($a['created_at'] ?? 0) <=> (int)($b['created_at'] ?? 0));
        foreach (array_keys($bucket) as $key) {
            if (count($bucket) <= 8) break;
            $item = $bucket[$key];
            if (($item['submitted_at'] ?? null) === null && ($item['action_ref'] ?? null) === null) unset($bucket[$key]);
        }
    }
    $scope = hash('sha256', $tenant . "\0" . $endpointRef . "\0quick_scan");
    $intent = $bucket[$scope] ?? null;
    $valid = is_array($intent)
        && mp_security_gateway_intent_id_valid($intent['idempotency_key'] ?? null, 16)
        && mp_security_gateway_intent_id_valid($intent['correlation_id'] ?? null, 8)
        && is_int($intent['created_at'] ?? null) && $intent['created_at'] > 0 && $intent['created_at'] <= $now
        && is_int($intent['expires_at'] ?? null) && $intent['expires_at'] >= $intent['created_at']
        && (($intent['expires_at'] >= $now) || ($intent['submitted_at'] ?? null) !== null
            || ($intent['action_ref'] ?? null) !== null)
        && (($intent['submitted_at'] ?? null) === null
            || (is_int($intent['submitted_at']) && $intent['submitted_at'] >= $intent['created_at']))
        && (($intent['action_ref'] ?? null) === null
            || mp_security_gateway_reference_valid($intent['action_ref'], 'action'));
    if (!$valid) {
        $intent = [
            'idempotency_key' => mp_security_gateway_intent_id('idem'),
            'correlation_id' => mp_security_gateway_intent_id('corr'),
            'created_at' => $now,
            'expires_at' => $now + 86400,
            'submitted_at' => null,
            'action_ref' => null,
        ];
        $bucket[$scope] = $intent;
    }
    $session['mp_security_gateway_intents'] = $bucket;
    return $intent;
}

function mp_security_gateway_pending_intent_mark_submitted(
    array &$session, string $tenant, string $endpointRef, int $now
): void {
    $intent = mp_security_gateway_pending_intent($session, $tenant, $endpointRef, $now);
    $scope = hash('sha256', $tenant . "\0" . $endpointRef . "\0quick_scan");
    $intent['submitted_at'] = $intent['submitted_at'] ?? $now;
    $session['mp_security_gateway_intents'][$scope] = $intent;
}

function mp_security_gateway_pending_intent_matches(
    array $intent, string $idempotencyKey, string $correlationId
): bool {
    return is_string($intent['idempotency_key'] ?? null)
        && is_string($intent['correlation_id'] ?? null)
        && hash_equals($intent['idempotency_key'], $idempotencyKey)
        && hash_equals($intent['correlation_id'], $correlationId);
}

function mp_security_gateway_pending_intent_attach(
    array &$session, string $tenant, string $endpointRef, string $actionRef, int $now
): void {
    $intent = mp_security_gateway_pending_intent($session, $tenant, $endpointRef, $now);
    if (!mp_security_gateway_reference_valid($actionRef, 'action')) {
        throw new InvalidArgumentException('invalid action reference');
    }
    $scope = hash('sha256', $tenant . "\0" . $endpointRef . "\0quick_scan");
    $intent['submitted_at'] = $intent['submitted_at'] ?? $now;
    $intent['action_ref'] = $actionRef;
    $session['mp_security_gateway_intents'][$scope] = $intent;
}

/** Return the newest unresolved action for an endpoint, independent of browser session state. */
function mp_security_gateway_unresolved_action(array $actions, string $endpointRef): ?array
{
    if (!mp_security_gateway_reference_valid($endpointRef, 'endpoint')) return null;
    $found = null;
    foreach ($actions as $action) {
        if (!is_array($action) || ($action['endpoint_ref'] ?? null) !== $endpointRef
            || !in_array($action['state'] ?? null, ['requested', 'running', 'unknown'], true)) continue;
        if ($found === null || strcmp((string)$action['requested_at'], (string)$found['requested_at']) > 0) {
            $found = $action;
        }
    }
    return $found;
}

function mp_security_gateway_pending_intent_clear(array &$session, string $tenant, string $endpointRef): void
{
    if (!mp_security_gateway_tenant_valid($tenant)
        || !mp_security_gateway_reference_valid($endpointRef, 'endpoint')) return;
    $scope = hash('sha256', $tenant . "\0" . $endpointRef . "\0quick_scan");
    if (isset($session['mp_security_gateway_intents']) && is_array($session['mp_security_gateway_intents'])) {
        unset($session['mp_security_gateway_intents'][$scope]);
    }
}

/** @return array{ok:bool,data?:array<string,mixed>,error?:string} */
function mp_security_gateway_quick_scan(
    string $tenant,
    string $endpointRef,
    array $user,
    string $idempotencyKey,
    string $correlationId,
    string $confirmation,
    ?array $rawConfig = null,
    ?callable $transport = null,
    ?int $now = null,
    ?string $nonce = null
): array {
    if (!mp_security_gateway_reference_valid($endpointRef, 'endpoint')
        || !mp_security_gateway_intent_id_valid($idempotencyKey, 16)
        || !mp_security_gateway_intent_id_valid($correlationId, 8)
        || !hash_equals('QUICK SCAN', $confirmation)) {
        return ['ok' => false, 'error' => 'invalid_request'];
    }
    $uid = (int)($user['id'] ?? 0);
    $role = (string)($user['role'] ?? '');
    if ($uid <= 0 || !mp_security_gateway_action_allowed($user, 'quick_scan', $rawConfig)) {
        return ['ok' => false, 'error' => 'forbidden'];
    }
    $config = mp_security_gateway_action_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'action_unavailable'];
    $payload = [
        'action' => 'quick_scan',
        'idempotency_key' => $idempotencyKey,
        'correlation_id' => $correlationId,
        'actor' => ['type' => 'milepost_user', 'id' => (string)$uid, 'role' => $role],
        'confirmation' => 'QUICK SCAN',
    ];
    $response = mp_security_gateway_request(
        $tenant, 'endpoint_action', $config, $transport, $now, $nonce, $endpointRef, $payload
    );
    if (!$response['ok']) return $response;
    if (!mp_security_gateway_keys_exact($response['data'], ['action', 'duplicate'])
        || mp_security_gateway_contains_forbidden_data($response['data'])) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $rawAction = $response['data']['action'] ?? null;
    $duplicate = $response['data']['duplicate'] ?? null;
    $status = $response['status'] ?? null;
    $statusMatchesReceipt = ($status === 202 && $duplicate === false)
        || ($status === 200 && $duplicate === true);
    if (!is_array($rawAction) || array_is_list($rawAction) || !is_bool($duplicate)
        || !$statusMatchesReceipt) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $action = mp_security_gateway_normalize_action($rawAction, $tenant, $endpointRef);
    if ($action === null || !hash_equals($correlationId, $action['correlation_id'])
        || $action['actor']['id'] !== (string)$uid || $action['actor']['role'] !== $role) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    return ['ok' => true, 'data' => ['action' => $action, 'duplicate' => $duplicate]];
}

/**
 * The closed package-warning vocabulary Milepost is willing to render. It mirrors the gateway's
 * own vocabulary; a code outside it is a contract break, not a warning to display as-is.
 *
 * @return list<string>
 */
function mp_security_gateway_package_warnings(): array
{
    return [
        'removes_competing_software',
        'competitor_removal_unknown',
        'edr_sensor_not_included',
        'edr_sensor_unknown',
        'scans_before_install',
    ];
}

/**
 * True when any key anywhere in the structure looks like an installation link.
 *
 * The catalogue must never carry one. This is separate from the provider-identifier guard
 * because the link is legitimate on exactly one route, so it cannot simply join the global
 * forbidden list.
 */
function mp_security_gateway_contains_installation_link(mixed $value): bool
{
    if (!is_array($value)) return false;
    foreach ($value as $key => $child) {
        if (is_string($key)) {
            $compact = strtolower((string)preg_replace('/[^A-Za-z0-9]/', '', $key));
            foreach (['installlink', 'installationlink', 'installerurl', 'installurl', 'fullkit', 'downloadurl'] as $needle) {
                if (str_contains($compact, $needle)) return true;
            }
        }
        if (mp_security_gateway_contains_installation_link($child)) return true;
    }
    return false;
}

/**
 * Normalize one gateway deployment package. Closed-world: an extra field, an unmodelled module,
 * an unknown warning code, a non-Windows platform or any smuggled provider identifier or link
 * is a refusal rather than a partially-trusted row.
 *
 * @return array<string,mixed>|null
 */
function mp_security_gateway_normalize_package(array $raw): ?array
{
    if (!mp_security_gateway_keys_exact(
            $raw,
            ['package_ref', 'name', 'platform', 'modules', 'removes_competitors', 'warnings', 'observed_at'],
            ['description']
        )
        || mp_security_gateway_contains_forbidden_data($raw)
        || mp_security_gateway_contains_installation_link($raw)) {
        return null;
    }
    $ref = $raw['package_ref'] ?? null;
    if (!mp_security_gateway_reference_valid($ref, 'package')) return null;

    $name = mp_security_gateway_safe_text($raw['name'] ?? null, 255, false);
    $description = array_key_exists('description', $raw)
        ? mp_security_gateway_safe_text($raw['description'], 255)
        : '';
    if ($name === null || $description === null) return null;

    // Phase 2D deploys to Windows endpoints running the Milepost agent, and nothing else.
    if (($raw['platform'] ?? null) !== 'windows') return null;

    $modules = $raw['modules'] ?? null;
    $moduleKeys = [
        'antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense',
        'firewall', 'content_control', 'device_control', 'edr_sensor',
    ];
    if (!is_array($modules) || !mp_security_gateway_keys_exact($modules, $moduleKeys)) return null;
    foreach ($moduleKeys as $key) {
        if (!in_array($modules[$key] ?? null, ['enabled', 'disabled', 'unknown'], true)) return null;
    }

    // "The provider did not say" stays unknown. It never renders as "will not remove".
    if (!in_array($raw['removes_competitors'] ?? null, ['yes', 'no', 'unknown'], true)) return null;

    $warnings = $raw['warnings'] ?? null;
    if (!is_array($warnings) || !array_is_list($warnings) || count($warnings) > 8) return null;
    $known = mp_security_gateway_package_warnings();
    $seen = [];
    foreach ($warnings as $warning) {
        if (!is_string($warning) || !in_array($warning, $known, true) || isset($seen[$warning])) return null;
        $seen[$warning] = true;
    }

    $observedAt = mp_security_gateway_timestamp($raw['observed_at'] ?? null);
    if ($observedAt === null) return null;

    return [
        'package_ref' => $ref,
        'name' => $name,
        'description' => $description,
        'platform' => 'windows',
        'modules' => array_intersect_key($modules, array_flip($moduleKeys)),
        'removes_competitors' => $raw['removes_competitors'],
        'warnings' => array_values($warnings),
        'observed_at' => $observedAt,
    ];
}

/**
 * Shape gate for a private installer URL before it is handed to an agent.
 *
 * Deliberately does not pin a hostname: GravityZone serves package downloads from
 * tenant-specific hosts and a wrong pin would fail closed in production for the wrong reason.
 * The agent performs the authoritative check — Authenticode signature and publisher.
 */
function mp_security_gateway_installer_url_valid(mixed $value): bool
{
    if (!is_string($value) || $value === '' || strlen($value) > 2048
        || preg_match('/[\x00-\x20\x7F]/', $value) === 1) {
        return false;
    }
    $parts = parse_url($value);
    if (!is_array($parts)
        || strtolower((string)($parts['scheme'] ?? '')) !== 'https'
        || ($parts['host'] ?? '') === ''
        || array_key_exists('user', $parts)
        || array_key_exists('pass', $parts)) {
        return false;
    }
    $path = (string)($parts['path'] ?? '');
    return $path !== '' && $path !== '/';
}

/**
 * Read the tenant's deployment package catalogue through the deploy identity.
 *
 * @return array{ok:bool,data?:list<array<string,mixed>>,error?:string}
 */
function mp_security_gateway_read_packages(
    string $tenant,
    ?array $rawConfig = null,
    ?callable $transport = null,
    ?int $now = null,
    ?string $nonce = null
): array {
    $config = mp_security_gateway_deploy_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'deploy_unavailable'];
    $response = mp_security_gateway_request($tenant, 'packages', $config, $transport, $now, $nonce);
    if (!$response['ok']) return $response;
    if (!mp_security_gateway_keys_exact($response['data'], ['items'])
        || mp_security_gateway_contains_installation_link($response['data'])) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $items = $response['data']['items'] ?? null;
    if (!is_array($items) || !array_is_list($items) || count($items) > 50) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $packages = [];
    $seen = [];
    foreach ($items as $item) {
        if (!is_array($item)) return ['ok' => false, 'error' => 'invalid_response'];
        $normalized = mp_security_gateway_normalize_package($item);
        if ($normalized === null || isset($seen[$normalized['package_ref']])) {
            return ['ok' => false, 'error' => 'invalid_response'];
        }
        $seen[$normalized['package_ref']] = true;
        $packages[] = $normalized;
    }
    return ['ok' => true, 'data' => $packages];
}

/**
 * Obtain one private installation link for one package.
 *
 * THE RETURNED LINK IS NOT PERSISTED BY ANY CALLER. It travels from this function to the
 * authenticated agent that already holds the matching job, in one response, and nowhere else:
 * not into the jobs payload, not into the session, not into audit detail, not into HTML, not
 * into a log line. Callers that need to record that an issuance happened record the package
 * reference and the correlation id, never the link.
 *
 * @return array{ok:bool,data?:array{package:array<string,mixed>,installation_link:string},error?:string}
 */
function mp_security_gateway_installation_link(
    string $tenant,
    string $packageRef,
    array $user,
    string $idempotencyKey,
    string $correlationId,
    string $confirmation,
    ?array $rawConfig = null,
    ?callable $transport = null,
    ?int $now = null,
    ?string $nonce = null
): array {
    if (!mp_security_gateway_reference_valid($packageRef, 'package')
        || !mp_security_gateway_intent_id_valid($idempotencyKey, 16)
        || !mp_security_gateway_intent_id_valid($correlationId, 8)
        || !hash_equals('INSTALL BITDEFENDER', $confirmation)) {
        return ['ok' => false, 'error' => 'invalid_request'];
    }
    $uid = (int)($user['id'] ?? 0);
    $role = (string)($user['role'] ?? '');
    // Admin or tech. This mirrors the gateway's own rule so a role slip fails on both sides.
    if ($uid <= 0 || !in_array($role, ['admin', 'tech'], true)) return ['ok' => false, 'error' => 'forbidden'];

    $config = mp_security_gateway_deploy_config($rawConfig);
    if ($config === null) return ['ok' => false, 'error' => 'deploy_unavailable'];

    $payload = [
        'idempotency_key' => $idempotencyKey,
        'correlation_id' => $correlationId,
        'actor' => ['type' => 'milepost_user', 'id' => (string)$uid, 'role' => $role],
        'confirmation' => 'INSTALL BITDEFENDER',
    ];
    $response = mp_security_gateway_request(
        $tenant, 'installation_link', $config, $transport, $now, $nonce, $packageRef, $payload
    );
    if (!$response['ok']) return $response;
    if (!mp_security_gateway_keys_exact($response['data'], ['package', 'installation_link'])) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $rawPackage = $response['data']['package'] ?? null;
    if (!is_array($rawPackage) || array_is_list($rawPackage)) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    $package = mp_security_gateway_normalize_package($rawPackage);
    $link = $response['data']['installation_link'] ?? null;
    if ($package === null || $package['package_ref'] !== $packageRef
        || !mp_security_gateway_installer_url_valid($link)) {
        return ['ok' => false, 'error' => 'invalid_response'];
    }
    return ['ok' => true, 'data' => ['package' => $package, 'installation_link' => $link]];
}

/** @return list<array<string,mixed>> */
function mp_security_gateway_filter_endpoints(array $endpoints, string $query, string $filter): array
{
    $query = mb_strtolower(mb_substr(trim($query), 0, 100));
    $filters = ['all', 'current', 'attention', 'not_enrolled', 'stale', 'unknown', 'linked', 'unlinked', 'outdated'];
    if (!in_array($filter, $filters, true)) $filter = 'all';
    $result = array_values(array_filter($endpoints, static function (array $endpoint) use ($query, $filter): bool {
        if ($query !== '') {
            $haystack = mb_strtolower(implode(' ', [
                (string)($endpoint['name'] ?? ''), (string)($endpoint['fqdn'] ?? ''),
                (string)($endpoint['operating_system'] ?? ''),
            ]));
            if (!str_contains($haystack, $query)) return false;
        }
        return match ($filter) {
            'current' => ($endpoint['protection_state'] ?? '') === 'agent_current',
            'attention' => ($endpoint['protection_state'] ?? '') === 'attention_required',
            'not_enrolled' => ($endpoint['protection_state'] ?? '') === 'not_enrolled',
            'stale' => ($endpoint['protection_state'] ?? '') === 'stale',
            'unknown' => ($endpoint['protection_state'] ?? '') === 'unknown',
            'linked' => ($endpoint['milepost_linked'] ?? false) === true,
            'unlinked' => ($endpoint['milepost_linked'] ?? true) === false,
            'outdated' => ($endpoint['product_outdated'] ?? false) === true,
            default => true,
        };
    }));
    usort($result, static fn (array $a, array $b): int => strnatcasecmp((string)$a['name'], (string)$b['name']));
    return $result;
}

/** Provider actions require fresh complete evidence; missing or future-skewed timestamps fail closed. */
function mp_security_gateway_endpoint_actionable(array $summary, array $endpoint, int $now): bool
{
    if ($now <= 0 || ($summary['configured'] ?? null) !== true || ($summary['enabled'] ?? null) !== true
        || ($summary['endpoint_status']['state'] ?? null) !== 'complete'
        || ($endpoint['detail_state'] ?? null) !== 'complete'
        || ($endpoint['online_state'] ?? null) !== 'online'
        || !in_array($endpoint['license_state'] ?? null, ['active', 'pending_authentication'], true)) return false;
    $staleAfter = $summary['sync_health']['stale_after_seconds'] ?? null;
    $lastSuccess = $summary['sync_health']['last_success_at'] ?? null;
    $observedAt = $endpoint['observed_at'] ?? null;
    if (!is_int($staleAfter) || $staleAfter < 60 || !is_string($lastSuccess) || !is_string($observedAt)) return false;
    $successEpoch = strtotime($lastSuccess);
    $observedEpoch = strtotime($observedAt);
    if ($successEpoch === false || $observedEpoch === false
        || $successEpoch > $now + 300 || $observedEpoch > $now + 300) return false;
    return $now - $successEpoch <= $staleAfter && $now - $observedEpoch <= $staleAfter;
}

function mp_security_gateway_component_label(string $state): string
{
    return match ($state) {
        'complete' => 'Current',
        'stale' => 'Stale',
        'unavailable' => 'Unavailable',
        default => 'Never synchronized',
    };
}

function mp_security_gateway_protection_label(string $state): string
{
    return match ($state) {
        'agent_current' => 'Security software current',
        'attention_required' => 'Needs review',
        'not_enrolled' => 'Not enrolled',
        'stale' => 'Report is out of date',
        default => 'Status unknown',
    };
}

function mp_security_gateway_fact_label(string $state): string
{
    return match ($state) {
        'yes' => 'Yes', 'no' => 'No',
        'enabled' => 'Enabled', 'disabled' => 'Disabled',
        'online' => 'Online', 'offline' => 'Offline',
        'active' => 'Active', 'inactive' => 'Inactive',
        'pending_authentication' => 'Pending authentication', 'expired' => 'Expired — needs review',
        'none_or_not_applicable' => 'None or not applicable',
        'onboarding' => 'Onboarding', 'switching' => 'Switching',
        'enrolling' => 'Enrolling', 'disabling' => 'Disabling',
        'applied' => 'Applied', 'not_applied' => 'Not applied',
        'unavailable' => 'Unavailable',
        default => 'Not reported',
    };
}

function mp_security_gateway_action_label(string $state): string
{
    return match ($state) {
        'requested' => 'Requested', 'running' => 'Running', 'succeeded' => 'Succeeded',
        'failed' => 'Failed', default => 'Outcome unknown',
    };
}
