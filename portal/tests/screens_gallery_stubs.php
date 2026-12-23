<?php
/**
 * Screens gallery — stand-ins for the outside services a few screens depend on. TEST TOOLING ONLY.
 *
 * screens_gallery.mjs copies this file into the disposable portal copy and renames each function
 * listed in MP_GALLERY_STUBS inside that copy (name → mp_gallery_real_<name>), so the definitions below
 * take their place. Production files are never edited. Every stand-in answers locally; none of them
 * opens a socket.
 *
 * Two kinds:
 *  - "connected" stand-ins act only when the browser carries the gallery cookie mp_gallery_setup=1, and
 *    show a screen in its set-up state (Westy's AI context, the real-time channel, the Bitdefender
 *    Security Gateway, Microsoft Intune). Without the cookie they call the real function, so the
 *    gallery also keeps every screen's "not set up" state.
 *  - The 8 West ID authorization feed always answers "nobody revoked", because the only suite tokens
 *    the copy ever sees are the ones the gallery itself signs for its made-up people.
 *
 * The stand-ins return data in the exact shapes the real code validates (the Security Gateway answers
 * pass the same closed-world normalizers as in security_gateway_test.php), so the pages' own parsing,
 * filtering and rendering still run.
 */
declare(strict_types=1);

/** Functions this file replaces, by the lib file that defines them. Read by screens_gallery.mjs. */
const MP_GALLERY_STUBS = [
    'lib/ai.php' => ['ai_tenant_context'],
    'lib/realtime.php' => ['rt_enabled', 'rt_presence'],
    'lib/terminal_grant.php' => ['mp_term_ws_url'],
    'lib/security_gateway.php' => ['mp_security_gateway_transport'],
    'lib/intune_management.php' => ['mp_intune_binding'],
    'lib/mobile_devices.php' => ['mp_mobile_tech_inventory'],
    'lib/suite_revocation.php' => ['suite_revocation_current'],
    'lib/automation.php' => ['automation_enabled'],
    'lib/scripts.php' => ['scheduled_scripts_enabled'],
];

/**
 * The two server switches for alert-triggered fixes and scheduled tasks. With the gallery cookie
 * mp_gallery_paused=1 both read off, so Scripts and fixes can be seen "paused by server setting"; without
 * it the copy's own config answers, as everywhere else.
 */
function mp_gallery_paused(): bool
{
    return ($_COOKIE['mp_gallery_paused'] ?? '') === '1';
}
function automation_enabled(): bool
{
    return mp_gallery_paused() ? false : mp_gallery_real_automation_enabled();
}
function scheduled_scripts_enabled($section = null): bool
{
    if (mp_gallery_paused()) return false;
    // the real function reads the live config only when it is called with no argument at all
    return func_num_args() === 0 ? mp_gallery_real_scheduled_scripts_enabled() : mp_gallery_real_scheduled_scripts_enabled($section);
}

function mp_gallery_connected(): bool
{
    return ($_COOKIE['mp_gallery_setup'] ?? '') === '1';
}

/**
 * Westy / script assistant: 8 West ID reports the house tenant's AI connection as active, using the
 * first model in the portal's own catalog. An active connection is also what approves the assistant
 * for its current configuration. No credential is ever returned, so nothing can call a model.
 */
function ai_tenant_context(?int $tenantId = null, ?int $revision = null, string $action = 'status'): array
{
    if (!mp_gallery_connected()) return mp_gallery_real_ai_tenant_context($tenantId, $revision, $action);
    if ($tenantId !== null && $tenantId !== 1) return ['status' => 'unavailable'];
    $catalog = westy_tenant_ai_catalog();
    $provider = isset($catalog['anthropic']) ? 'anthropic' : (string)array_key_first($catalog);
    foreach ($catalog[$provider]['models'] as $model => $entry) {
        if (($entry['efforts'] ?? []) === []) continue;
        return ['version' => 1, 'app' => 'milepost', 'local_tenant_key' => '1', 'tenant_id' => 1,
            'tenant_slug' => '8west', 'status' => 'active', 'revision' => 1, 'credential_version' => 1]
            + westy_tenant_ai_selection($provider, (string)$model, (string)$entry['efforts'][0]);
    }
    return ['status' => 'unavailable'];
}

/** Real-time channel: on, and every computer that checked in recently holds a live socket. */
function rt_enabled(): bool
{
    return mp_gallery_connected() ? true : mp_gallery_real_rt_enabled();
}

function rt_presence(array $agentIds, ?int $tenantId = null, ?string $viewer = null, bool $watch = false): array
{
    if (!mp_gallery_connected()) return mp_gallery_real_rt_presence($agentIds, $tenantId, $viewer, $watch);
    $ids = array_values(array_filter(array_map('intval', $agentIds), static fn ($i) => $i > 0));
    if ($ids === []) return [];
    $in = implode(',', $ids);
    $out = [];
    foreach (db()->query("SELECT agent_id FROM gallery_fresh WHERE agent_id IN ($in)")->fetchAll(PDO::FETCH_COLUMN) as $id) {
        $out[(int)$id] = ['online' => true, 'since' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600)];
    }
    return $out;
}

function mp_term_ws_url(): string
{
    return mp_gallery_connected() ? 'wss://gallery-blocked.invalid/term' : mp_gallery_real_mp_term_ws_url();
}

/** Security Gateway: answers the read routes with made-up Bitdefender data; everything else is 404. */
function mp_security_gateway_transport(
    string $url,
    array $headers,
    int $timeout,
    int $maxBytes,
    string $method = 'GET',
    string $requestBody = ''
): array {
    if (!mp_gallery_connected()) {
        return mp_gallery_real_mp_security_gateway_transport($url, $headers, $timeout, $maxBytes, $method, $requestBody);
    }
    $path = (string)parse_url($url, PHP_URL_PATH);
    if (preg_match('~^/v1/tenants/([a-z0-9-]+)/(.+)$~', $path, $m) !== 1) return ['status' => 404, 'body' => '', 'error' => ''];
    [$tenant, $resource] = [$m[1], $m[2]];
    $now = time();
    $iso = static fn (int $ago): string => gmdate('Y-m-d\TH:i:s\Z', $now - $ago);
    if ($method === 'GET' && ($resource === 'customer-companies' || str_starts_with($resource, 'customers/'))) {
        return mp_gallery_bitdefender_company($tenant, $resource, $iso);
    }
    $endpoints = mp_gallery_bitdefender_endpoints($tenant, $iso);
    $body = match (true) {
        $resource === 'summary' => [
            'tenant_id' => $tenant, 'provider' => 'bitdefender', 'configured' => true, 'enabled' => true,
            'last_sync_at' => $iso(600), 'last_source_mode' => 'live',
            'endpoint_status' => ['state' => 'complete'],
            'incident_status' => ['state' => 'unavailable', 'reason' => 'permission_not_enabled'],
            'usage_status' => ['state' => 'complete'],
            'endpoint_count' => count($endpoints),
            'agent_current_count' => count(array_filter($endpoints, static fn ($e) => $e['protection_state'] === 'agent_current')),
            'attention_count' => count(array_filter($endpoints, static fn ($e) => $e['protection_state'] === 'attention_required')),
            'stale_count' => count(array_filter($endpoints, static fn ($e) => $e['protection_state'] === 'stale')),
            'active_incident_count' => 0, 'secure_plan_usage' => count($endpoints),
            'usage_by_product' => [], 'minimum_endpoint_commitment' => 0, 'usage_month' => gmdate('Y-m', $now),
            'sync_health' => [
                'scheduler_enabled' => true, 'in_progress' => false,
                'last_attempt_at' => $iso(600), 'last_success_at' => $iso(600),
                'consecutive_failures' => 0, 'next_attempt_at' => gmdate('Y-m-d\TH:i:s\Z', $now + 300),
                'stale_after_seconds' => 3600,
            ],
            'license_evidence' => [
                'state' => 'current', 'edr_available' => 'yes', 'mdr_service_state' => 'active',
                'mdr_company_enrollment_state' => 'unknown', 'used_slots' => count($endpoints), 'observed_at' => $iso(600),
            ],
        ],
        $resource === 'endpoints' => ['items' => $endpoints, 'count' => count($endpoints), 'limit' => 500],
        $resource === 'packages' => ['items' => [mp_gallery_bitdefender_package($iso)]],
        $resource === 'sync-runs' => ['items' => [
            ['sync_run_ref' => 'sync_' . str_repeat('1', 32), 'kind' => 'scheduled', 'status' => 'succeeded', 'source_mode' => 'live', 'started_at' => $iso(600), 'completed_at' => $iso(597)],
            ['sync_run_ref' => 'sync_' . str_repeat('2', 32), 'kind' => 'scheduled', 'status' => 'succeeded', 'source_mode' => 'live', 'started_at' => $iso(1500), 'completed_at' => $iso(1496)],
        ], 'count' => 2, 'limit' => 100],
        $resource === 'actions' => ['items' => [], 'count' => 0, 'limit' => 100],
        default => null,
    };
    if ($body === null) return ['status' => 404, 'body' => '', 'error' => ''];
    return ['status' => 200, 'body' => json_encode($body, JSON_UNESCAPED_SLASHES), 'error' => ''];
}

/** One deliberately disconnected company, plus an optional single-client transport failure. */
function mp_gallery_bitdefender_company(string $tenant, string $resource, callable $iso): array
{
    require_once __DIR__ . '/../lib/bitdefender_workspace.php';   // the module names; not every page has them loaded
    $reply = static fn(array $body, int $status = 200): array => ['status' => $status, 'body' => json_encode($body), 'error' => ''];
    $st = tenant_prepare(db(), 'SELECT id, suite_customer_id FROM clients WHERE tenant_id = :tenant ORDER BY id');
    $st->execute(['tenant' => tenant_require()]);
    $companies = $bindings = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $client) {
        $id = (int)$client['id'];
        if ($id === 40) continue;
        $uuid = $client['suite_customer_id'];
        $ref = 'cmp_' . substr(hash('sha256', 'gallery-company-' . $id), 0, 32);
        $companies[] = ['company_ref' => $ref, 'display_name' => 'Sample company ' . $id, 'available' => true, 'verified_at' => $iso(60)];
        $binding = ['customer_id' => $uuid, 'company_ref' => $ref, 'mapping_revision' => 1];
        $bindings[] = $binding + ['created_at' => $iso(86400)];
        if ($resource === "customers/$uuid/subscription") {
            if ($id === 20 && ($_COOKIE['mp_gallery_dataset'] ?? '') === 'progress') return $reply([], 503);
            return $reply(['binding' => $binding + ['tenant' => $tenant], 'source_mode' => 'live', 'changeable_to' => [],
                'subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => $iso(60)]]);
        }
        if (!in_array($resource, ["customers/$uuid/endpoints", "customers/$uuid/status-computers", "customers/$uuid/packages"], true)) continue;
        $modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'enabled');
        if (str_ends_with($resource, '/packages')) {
            $items = [mp_gallery_bitdefender_package($iso) + ['facts_hash' => str_repeat('a', 64)]];
        } else {
            if (($_COOKIE['mp_gallery_bd_fail'] ?? '') === (string)$id) return $reply([], 503);
            $items = [];
            $sameName = (int)($_COOKIE['mp_gallery_bd_same_name'] ?? 0);
            foreach (mp_gallery_bitdefender_endpoints($tenant, $iso, $id) as $row) {
                // Bitdefender lists this computer's name, but nothing proves that it is this computer.
                if ($row['milepost_agent_id'] === $sameName) $row = ['milepost_agent_id' => null, 'milepost_linked' => false] + $row;
                if (in_array($row['milepost_agent_id'], [1002, 1003, 1004, 1005, 1007], true)) continue;
                $offline = $row['protection_state'] === 'stale';
                if ($offline) $row['protection_state'] = 'attention_required';
                $items[] = $row + ['detail_state' => 'complete', 'online_state' => 'unknown',
                    'policy' => ['state' => 'applied'], 'modules' => $modules, 'license_state' => 'active',
                    'security_agent' => ['signatures_outdated' => $offline ? 'yes' : 'no',
                        'last_update_at' => $offline ? $row['last_seen_at'] : $iso(3600)],
                    'malware' => ['detected_last_24h' => 'no', 'infected' => 'no']];
            }
        }
        return $reply(['binding' => $binding + ['tenant' => $tenant], 'source_mode' => 'live', 'observed_at' => $iso(60), 'items' => $items]);
    }
    if (preg_match('~^customers/([^/]+)/provisions$~', $resource, $m) === 1) {
        $made = static fn(string $kind, string $state): array => ['operation_ref' => 'op_' . substr(hash('sha256', $m[1] . $kind), 0, 32), 'customer_id' => $m[1],
            'kind' => $kind, 'name' => $kind === 'company' ? 'Sample company' : 'Sample Windows protection', 'state' => $state, 'created_at' => $iso(7200), 'updated_at' => $iso(3600)];
        return $reply(['operations' => in_array($m[1], array_column($bindings, 'customer_id'), true) ? [$made('company', 'succeeded'), $made('package', 'unknown')] : []]);
    }
    if ($resource !== 'customer-companies') return $reply([], 409);
    return $reply(['source_mode' => 'live', 'connection' => ['display_name' => 'Sample account', 'verified_at' => $iso(60)],
        'companies' => $companies, 'bindings' => $bindings]);
}

function mp_gallery_bitdefender_package(callable $iso): array
{
    return ['package_ref' => 'pkg_' . str_repeat('1', 32), 'name' => 'Sample Windows protection', 'platform' => 'windows',
        'modules' => array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'enabled'), 'removes_competitors' => 'no', 'warnings' => [], 'observed_at' => $iso(60)];
}

/** Bitdefender's view of the gallery's Windows computers, linked by Milepost agent id. */
function mp_gallery_bitdefender_endpoints(string $tenant, callable $iso, ?int $clientId = null): array
{
    $st = db()->prepare("SELECT a.id, a.hostname, a.os_name, a.last_seen_at,
        EXISTS (SELECT 1 FROM agent_metric_samples m WHERE m.agent_id = a.id AND m.metric_key = 'av_rtp_enabled' AND m.value = 0) AS av_off
        FROM agents a WHERE a.tenant_id = :tenant AND a.is_archived = 0 AND a.os_name LIKE 'Microsoft Windows%'
        AND a.last_seen_at IS NOT NULL AND a.client_id <> 40"
        . ($clientId !== null ? ' AND a.client_id = :client' : '') . ' ORDER BY a.id');
    $params = ['tenant' => tenant_require()];
    if ($clientId !== null) $params['client'] = $clientId;
    $st->execute($params);
    $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    $out = [];
    foreach ($rows as $i => $r) {
        $seenAgo = max(60, time() - (int)strtotime((string)$r['last_seen_at'] . ' UTC'));
        $state = $r['av_off'] ? 'attention_required' : ($seenAgo > 86400 ? 'stale' : 'agent_current');
        $out[] = [
            'tenant_id' => $tenant, 'provider' => 'bitdefender', 'endpoint_ref' => 'ep_' . substr(hash('sha256', 'gallery-ep-' . $r['id']), 0, 32),
            'milepost_agent_id' => (int)$r['id'], 'milepost_linked' => true, 'name' => (string)$r['hostname'],
            'fqdn' => strtolower((string)$r['hostname']), 'operating_system' => preg_replace('/^Microsoft /', '', (string)$r['os_name']),
            'machine_type' => str_contains((string)$r['os_name'], 'Server') ? 'server' : 'computer', 'protection_state' => $state, 'product_outdated' => $i % 7 === 3,
            'last_seen_at' => $iso($seenAgo), 'observed_at' => $iso(600),
        ];
    }
    return $out;
}

/** Microsoft Intune: Cedar Ridge Dental and Pinecrest Animal Clinic each have their own Entra tenant. */
function mp_intune_binding(array $scope, mixed $root): ?array
{
    if (!mp_gallery_connected()) return mp_gallery_real_mp_intune_binding($scope, $root);
    $bound = [
        '6a1b000a-0d1e-4a5b-9c2d-5ca1ab1e000a' => 'a1c3e5f7-0b1d-4e2f-8a3b-5c6d7e8f9a0b',
        '6a1b0028-0d1e-4a5b-9c2d-5ca1ab1e0028' => 'b2d4f6a8-1c2e-4f3a-9b4c-6d7e8f9a0b1c',
    ];
    $entra = $bound[$scope['customer_id'] ?? ''] ?? null;
    if ($entra === null || ($scope['provider_slug'] ?? '') !== '8west') return null;
    return ['provider_slug' => '8west', 'suite_customer_id' => $scope['customer_id'], 'entra_tenant_id' => $entra,
        'credential_file' => '/gallery/no-credential.json'];
}

function mp_mobile_tech_inventory(array $binding, string $sourceRoot, ?callable $transport = null): array
{
    if (!mp_gallery_connected()) return mp_gallery_real_mp_mobile_tech_inventory($binding, $sourceRoot, $transport);
    $now = time();
    $graph = [
        ['Reception iPad', 'iPadOS', '18.6.2', 'Apple', 'iPad (10th generation)', 'company', 'compliant', 1800, true],
        ['Dr. Patel iPhone', 'iOS', '18.6.2', 'Apple', 'iPhone 16 Pro', 'company', 'compliant', 5400, true],
        ['Hygiene tablet 1', 'Android', '15', 'samsung', 'SM-X306B', 'company', 'compliant', 3600, false],
        ['Hygiene tablet 2', 'Android', '15', 'samsung', 'SM-X306B', 'company', 'noncompliant', 86400 * 3, false],
        ['Office manager MacBook', 'macOS', '15.7.1', 'Apple', 'MacBook Air (M3)', 'company', 'compliant', 7200, false],
        ['Staff phone (BYOD)', 'iOS', '18.5', 'Apple', 'iPhone 14', 'personal', 'unknown', 86400, false],
    ];
    $items = [];
    foreach ($graph as $i => [$name, $os, $version, $maker, $model, $owner, $compliance, $ago, $supervised]) {
        $items[] = mp_intune_device([
            'id' => sprintf('%08x-%04x-4%03x-a%03x-%012x', crc32($binding['entra_tenant_id'] . $i), $i, $i, $i, $i + 1),
            'deviceName' => $name, 'operatingSystem' => $os, 'osVersion' => $version, 'manufacturer' => $maker, 'model' => $model,
            'managedDeviceOwnerType' => $owner, 'complianceState' => $compliance,
            'lastSyncDateTime' => gmdate('Y-m-d\TH:i:s\Z', $now - $ago), 'deviceEnrollmentType' => 'appleBulkWithUser', 'isSupervised' => $supervised,
        ]);
    }
    $items = array_values(array_filter($items));
    usort($items, static fn (array $a, array $b): int => [$a['platform'], mb_strtolower($a['label'])] <=> [$b['platform'], mb_strtolower($b['label'])]);
    return ['state' => 'connected', 'items' => $items];
}

/** 8 West ID authorization feed: the gallery's own made-up people are never revoked. */
function suite_revocation_current(array $sso, ?callable $fetcher = null, ?int $now = null): array
{
    return ['status' => 'ok', 'snapshot' => ['generated_at' => $now ?? time(), 'mode' => 'legacy', 'revoked' => [], 'authorizations' => []]];
}
