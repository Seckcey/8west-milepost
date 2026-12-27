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
    if ($method === 'GET' && (in_array($resource, ['customer-companies', 'exclusions'], true) || str_starts_with($resource, 'customers/'))) {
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
        // Client 30's company is suspended at Bitdefender.
        $companies[] = ['company_ref' => $ref, 'display_name' => 'Sample company ' . $id, 'available' => $id !== 30, 'verified_at' => $iso(60)];
        $binding = ['customer_id' => $uuid, 'company_ref' => $ref, 'mapping_revision' => 1];
        $bindings[] = $binding + ['created_at' => $iso(86400)];
        if ($resource === "customers/$uuid/subscription") {
            if ($id === 20 && ($_COOKIE['mp_gallery_dataset'] ?? '') === 'progress') return $reply([], 503);
            return $reply(['binding' => $binding + ['tenant' => $tenant], 'source_mode' => 'live', 'changeable_to' => [],
                'subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => $iso(60)]]);
        }
        if (str_starts_with($resource, "customers/$uuid/incidents")) {
            if ($id === 30) return $reply(['error' => ['message' => 'refused', 'reason' => 'incidents_refused']], 409);
            $items = $id === 10 ? mp_gallery_bitdefender_incidents($tenant, $iso) : [];
            $answer = ['binding' => $binding + ['tenant' => $tenant], 'source_mode' => 'live', 'observed_at' => $iso(60)];
            if ($resource === "customers/$uuid/incidents") return $reply($answer + ['open_total' => count(array_filter($items, static fn(array $item): bool => $item['closed_at'] === null)), 'total' => count($items), 'items' => $items]);
            $found = array_column($items, null, 'incident_ref')[basename($resource)] ?? null;
            return $found === null ? $reply(['error' => ['message' => 'refused', 'reason' => 'incident_not_listed']], 409)
                : $reply($answer + ['incident' => $found] + mp_gallery_bitdefender_story($iso, in_array($found['number'], [4106, 4107], true), $found['number'] === 4107));
        }
        if (preg_match("~^customers/$uuid/(?:endpoints/(ep_[a-f0-9]{32})/control|client-actions/cac_[a-f0-9]{32})$~", $resource, $asked) === 1) {
            return mp_gallery_bitdefender_control($binding + ['tenant' => $tenant], $asked[1] ?? '', basename($resource), mp_gallery_bitdefender_endpoints($tenant, $iso, $id), $reply);
        }
        if ($resource === "customers/$uuid/detections") {
            $items = $id === 10 ? mp_gallery_bitdefender_detections($tenant, $iso) : [];
            $sending = ($_COOKIE['mp_gallery_dataset'] ?? '') !== 'progress';
            return $reply(['binding' => $binding + ['tenant' => $tenant], 'source_mode' => 'live', 'observed_at' => $iso(60), 'kept_days' => 30, 'total' => count($items), 'items' => $items,
                'delivery' => ['state' => $sending ? 'on' : 'off', 'checked_at' => $iso(900), 'since' => $sending ? $iso(86400 * 9) : null]]);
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
                    'policy' => ['state' => 'applied'] + ($row['name'] === 'CRD-FRONT-01' ? ['name' => 'Default policy'] : []), 'modules' => $modules, 'license_state' => 'active',
                    'security_agent' => ['signatures_outdated' => $offline ? 'yes' : 'no',
                        'last_update_at' => $offline ? $row['last_seen_at'] : $iso(3600), 'product_version' => '7.9.sample'],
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
    if ($resource === 'exclusions') return mp_gallery_bitdefender_rules(array_column($bindings, 'customer_id'), $reply);
    if ($resource !== 'customer-companies') return $reply([], 409);
    return $reply(['source_mode' => 'live', 'connection' => ['display_name' => 'Sample account', 'verified_at' => $iso(60)],
        'companies' => $companies, 'bindings' => $bindings]);
}

/**
 * One computer as it is now: cut off when the last change the seed asked for did that. Or the receipt of a change ($ref),
 * which the computer has not picked up yet.
 */
function mp_gallery_bitdefender_control(array $binding, string $endpoint, string $ref, array $endpoints, callable $reply): array
{
    require_once __DIR__ . '/bitdefender_action_fixture.php';
    $st = tenant_prepare(db(), 'SELECT * FROM bitdefender_actions WHERE tenant_id = :tenant AND customer_id = :customer ORDER BY id DESC');
    $st->execute(['tenant' => tenant_require(), 'customer' => $binding['customer_id']]);
    $changes = $st->fetchAll(PDO::FETCH_ASSOC);
    if ($endpoint === '') {
        $change = array_column($changes, null, 'action_ref')[$ref] ?? null;
        return $change === null ? $reply(['error' => ['message' => 'refused', 'reason' => 'action_not_found']], 404)
            : $reply(['action' => bd_test_action($binding['customer_id'], $change['target_ref'], ['action_ref' => $ref, 'correlation_id' => $change['idempotency_key']])]);
    }
    $computer = array_column($endpoints, null, 'endpoint_ref')[$endpoint] ?? null;
    if ($computer === null) return $reply(['error' => ['message' => 'refused', 'reason' => 'computer_not_listed']], 404);
    $last = array_column(array_reverse($changes), null, 'target_ref')[$endpoint] ?? null;
    return $reply(bd_test_control($binding, $endpoint, ['name' => $computer['name'], 'operating_system' => $computer['operating_system'], 'server' => $computer['machine_type'] === 'server',
        'last_seen_at' => $computer['last_seen_at'], 'isolated' => $last !== null && $last['kind'] === 'isolate' && $last['state'] === 'done']));
}

/** The exclusions at Bitdefender: made in Milepost and by hand. The cookie mp_gallery_bd_rules empties the list ("none") or gives no answer ("fail"). */
function mp_gallery_bitdefender_rules(array $customers, callable $reply): array
{
    require_once __DIR__ . '/bitdefender_action_fixture.php';
    $which = $_COOKIE['mp_gallery_bd_rules'] ?? '';
    if ($which === 'fail') return $reply(['error' => ['message' => 'refused', 'reason' => 'provider_timeout']], 504);
    $byHand = static fn(int $n, array $set): array => bd_test_rule($n, '', [], $set + ['ours' => false, 'description' => '']);
    return $reply(bd_test_rules($which === 'none' ? [] : [
        bd_test_rule(1, 'Suspicious script started by a service', $customers),
        bd_test_rule(2, 'Sample.Alert.With.A.Very.Long.Detection.Name.That.Has.To.Wrap.On.A.Phone', [$customers[0]], ['other_companies' => 2]),
        bd_test_rule(3, 'Sample inventory tool', [$customers[1], '6a1bffff-0d1e-4a5b-9c2d-5ca1ab1effff'], ['active' => false]),   // one that Milepost does not know
        bd_test_rule(6, 'Suspicious script started by a service', [$customers[0]]),   // the first one covers it too
        bd_test_rule(7, 'Illusion.Sample.01@0A0A0A0A.16.1', $customers),   // an alert of the antivirus
        $byHand(4, ['name' => 'Sample backup tool', 'description' => 'Backs up the sample file server every night. Added after a call with support.', 'alert' => 'Many files changed', 'customers' => [$customers[1]],
            'criteria' => [['field' => 'Alert.Name', 'relation' => 'is', 'values' => ['Many files changed']],
                ['field' => 'Process.FullPathName', 'relation' => 'contains', 'values' => ['C:\Program Files\Sample Backup\backup-service.exe', 'C:\Program Files (x86)\Sample Backup\backup-service.exe']]]]),
        $byHand(5, ['name' => '<b>text from a person stays text</b>', 'applies_to' => 'tags', 'active' => false, 'criteria' => [['field' => 'File.Name', 'relation' => 'is', 'values' => ['sample.exe']]]]),
    ]));
}

/** Client 10's incidents, the latest change first. */
function mp_gallery_bitdefender_incidents(string $tenant, callable $iso): array
{
    $computers = array_values(array_filter(mp_gallery_bitdefender_endpoints($tenant, $iso, 10),
        static fn(array $row): bool => !in_array($row['milepost_agent_id'], [1002, 1003, 1004, 1005, 1007], true)));
    $on = static fn(int $n): array => array_intersect_key($computers[$n % count($computers)], ['endpoint_ref' => 1, 'name' => 1]);
    $ref = static fn(int $n): string => 'inc_' . sprintf('%032x', $n);
    $incident = static fn(int $n, int $ago, array $facts): array => $facts + ['incident_ref' => $ref($n), 'number' => 4100 + $n, 'kind' => 'endpoint', 'status' => 'open', 'action' => 'reported',
        'score' => 60, 'priority' => 'unknown', 'name' => '', 'attack_types' => ['Malware'], 'created_at' => $iso($ago + 600), 'changed_at' => $iso($ago), 'closed_at' => null,
        'computer' => $on($n), 'computer_count' => 1, 'part_of' => []];
    return [
        $incident(1, 900, ['score' => 92, 'action' => 'partially_blocked', 'status' => 'in_progress', 'priority' => 'high', 'name' => 'Sample.Ransom.Demo',
            'attack_types' => ['Ransomware', 'Lateral movement'], 'part_of' => [$ref(2)]]),
        $incident(2, 1800, ['kind' => 'extended', 'score' => 78, 'attack_types' => ['Lateral movement'], 'computer' => null, 'computer_count' => 3]),
        $incident(6, 3600, ['score' => 55, 'name' => 'Sample.Script.Started.By.Milepost', 'attack_types' => ['Suspicious script'], 'computer' => $on(0)]),
        $incident(7, 5400, ['score' => 48, 'name' => 'Illusion.Sample.01@0A0A0A0A.16.1', 'attack_types' => ['Suspicious script'], 'computer' => $on(0)]),
        $incident(3, 7200, ['action' => 'blocked', 'name' => 'Sample.Phishing.Document.With.A.Very.Long.Detection.Name.That.Has.To.Wrap', 'attack_types' => ['Phishing']]),
        $incident(4, 86400, ['score' => null, 'attack_types' => [], 'computer' => ['endpoint_ref' => 'ep_' . str_repeat('f', 32), 'name' => 'OLD-LAPTOP']]),
        $incident(5, 172800, ['score' => 35, 'status' => 'false_positive', 'closed_at' => $iso(172800), 'name' => 'Sample.Tool.Admin']),
    ];
}

/** What Bitdefender's events said about client 10, the newest first. */
function mp_gallery_bitdefender_detections(string $tenant, callable $iso): array
{
    $computers = array_values(array_filter(mp_gallery_bitdefender_endpoints($tenant, $iso, 10),
        static fn(array $row): bool => !in_array($row['milepost_agent_id'], [1002, 1003, 1004, 1005, 1007], true)));
    $detection = static fn(int $n, int $ago, array $facts): array => $facts + ['detection_ref' => 'det_' . sprintf('%032x', $n), 'kind' => 'malware', 'at' => $iso($ago),
        'computer' => ['name' => $computers[$n % count($computers)]['name'], 'endpoint_refs' => [$computers[$n % count($computers)]['endpoint_ref']]],
        'name' => '', 'object' => '', 'outcome' => 'blocked', 'amount' => null];
    return [
        $detection(1, 600, ['name' => 'Sample.Trojan.Demo', 'object' => 'invoice-december.exe', 'outcome' => 'quarantined']),
        $detection(2, 2400, ['kind' => 'phishing', 'name' => 'phishing', 'object' => 'login.sample-bank.example', 'amount' => 3]),
        $detection(3, 9000, ['kind' => 'ransomware', 'name' => 'remote', 'outcome' => 'reported', 'amount' => 1284]),
        $detection(4, 90000, ['name' => 'Sample.Generic.Script.With.A.Very.Long.Detection.Name.That.Has.To.Wrap', 'object' => '<b>text-from-an-attacker-stays-text</b>-0123456789abcdef0123456789abcdef.js', 'outcome' => 'present']),
        $detection(5, 180000, ['kind' => 'phishing', 'name' => 'untrusted', 'object' => 'downloads.example', 'computer' => ['name' => 'OLD-LAPTOP', 'endpoint_refs' => []]]),
        $detection(6, 400000, ['name' => 'Sample.Adware.Demo', 'object' => 'toolbar-setup.exe', 'outcome' => 'deleted']),
    ];
}

/** How a made-up incident unfolded. $ours: a script of our own started it, and nothing else. $antivirus: which the antivirus found too. */
function mp_gallery_bitdefender_story(callable $iso, bool $ours = false, bool $antivirus = false): array
{
    $node = static fn(int $n, string $kind, string $what, string $name, array $facts = []): array => $facts + ['id' => "n$n", 'kind' => $kind, 'what' => $what, 'name' => $name, 'trigger' => false,
        'at' => $iso(1500 - $n * 10), 'path' => '', 'parent' => '', 'command' => '', 'user' => '', 'pid' => null, 'size' => null, 'port' => null, 'sha256' => '', 'address' => '',
        'registry_path' => '', 'registry_value' => '', 'registry_data' => '', 'done' => []];
    $link = static fn(int $from, int $to): array => ['from' => "n$from", 'to' => "n$to", 'at' => null];
    if ($ours) {
        $system = 'NT AUTHORITY\SYSTEM';
        return ['summary' => ['A service started a script that reads which programs start with Windows.'], 'cause' => [],
            'techniques' => [['tactic' => 'Execution', 'code' => 'T1059.001', 'name' => 'PowerShell']],
            'nodes' => [$node(1, 'process', 'process', 'eightwestagent.exe', ['path' => strtolower(MP_BD_AGENT_PATH), 'parent' => 'services.exe', 'user' => $system, 'pid' => 3180]),
                $node(2, 'process', 'process', 'powershell.exe', ['trigger' => true, 'parent' => 'eightwestagent.exe', 'user' => $system, 'pid' => 7212,
                    'command' => 'powershell.exe -NoProfile -NonInteractive -File C:\ProgramData\Sample\list-startup-programs.ps1'])],
            'links' => [$link(1, 2)],
            'detections' => [['name' => 'Suspicious script started by a service', 'by' => 'EDR Detection', 'at' => $iso(1480), 'nodes' => ['n2']],
                ...($antivirus ? [['name' => 'Illusion.Sample.01@0A0A0A0A.16.1', 'by' => 'Hyper Detect Report', 'at' => $iso(1475), 'nodes' => ['n2']]] : [])], 'cut' => []];
    }
    $user = 'EXAMPLE\sample.user';
    $folder = 'C:\Users\sample.user';
    return ['summary' => ['A document started a script. The script downloaded a program that tried to encrypt files. Bitdefender stopped the script and moved the program to quarantine.'],
        'cause' => ['The program changed many files in a short time.'],
        'techniques' => [['tactic' => 'Execution', 'code' => 'T1059.001', 'name' => 'PowerShell'], ['tactic' => 'Impact', 'code' => 'T1486', 'name' => 'Data Encrypted for Impact']],
        'nodes' => [$node(1, 'process', 'process', 'winword.exe', ['path' => 'C:\Program Files\Microsoft Office\winword.exe', 'user' => $user, 'pid' => 4120]),
            $node(2, 'process', 'process', 'powershell.exe', ['trigger' => true, 'parent' => 'winword.exe', 'user' => $user, 'pid' => 5884, 'done' => ['stopped'],
                'command' => 'powershell.exe -NoProfile -Command "Get-Item https://files.example.invalid/sample/update.bin" # <b>text from an attacker stays text</b> ' . str_repeat('0123456789abcdef', 12)]),
            $node(3, 'address', 'domain', 'files.example.invalid', ['address' => '192.0.2.44', 'port' => 443]),
            $node(4, 'process', 'process', 'update.exe', ['parent' => 'powershell.exe', 'path' => $folder . '\AppData\Local\Temp\update.exe', 'user' => $user, 'pid' => 6012, 'size' => 482304,
                'sha256' => str_repeat('0a1b2c3d', 8), 'done' => ['quarantined', 'stop_failed']]),
            $node(5, 'registry', 'registry', 'Run', ['registry_path' => 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run', 'registry_value' => 'Updater', 'registry_data' => $folder . '\AppData\Local\Temp\update.exe']),
            $node(6, 'file', 'file', 'invoice-december.docm', ['path' => $folder . '\Downloads\invoice-december.docm', 'size' => 91240, 'at' => null])],
        'links' => [$link(1, 2), $link(2, 3), $link(2, 4), $link(4, 5)],
        'detections' => [['name' => 'Suspicious script started by a document', 'by' => 'Advanced Threat Control', 'at' => $iso(1480), 'nodes' => ['n2']],
            ['name' => 'Many files changed', 'by' => 'Ransomware mitigation', 'at' => $iso(1450), 'nodes' => ['n4']]],
        'cut' => ['nodes']];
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
