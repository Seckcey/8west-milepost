<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_protection_status.php';
require_once __DIR__ . '/bitdefender_customer_deployment.php';
require_once __DIR__ . '/capabilities.php';

/** Client zero is the unassigned group, never a wildcard. Only scoped agents can supply local facts. */
function mp_bd_protection_local(PDO $pdo, int $clientId, ?int $agentId = null): array
{
    $tenant = tenant_require();
    $params = ['tenant' => $tenant];
    $where = 'a.tenant_id = :tenant AND a.is_archived = 0 AND '
        . ($clientId === 0 ? 'a.client_id IS NULL' : 'a.client_id = :client');
    if ($clientId !== 0) $params['client'] = $clientId;
    if ($agentId !== null) {
        $where .= ' AND a.id = :agent';
        $params['agent'] = $agentId;
    }
    $st = $pdo->prepare("SELECT a.id, a.tenant_id, a.client_id, a.is_archived, a.hostname, a.display_name,
            a.os_name, a.agent_version, a.capabilities_json, a.last_seen_at, a.heartbeat_secs,
            i.data_json, i.updated_at, m.value AS rtp, m.sampled_at
        FROM agents a LEFT JOIN inventory i ON i.agent_id = a.id
        LEFT JOIN agent_metric_samples m ON m.agent_id = a.id AND m.metric_key = 'av_rtp_enabled' AND m.instance = ''
          AND m.sampled_at = (SELECT MAX(s.sampled_at) FROM agent_metric_samples s
              WHERE s.agent_id = a.id AND s.metric_key = 'av_rtp_enabled' AND s.instance = '')
        WHERE $where ORDER BY a.id LIMIT 1000");
    $st->execute($params);
    $agents = $evidence = [];
    while ($row = $st->fetch(PDO::FETCH_ASSOC)) {
        $id = (int)$row['id'];
        $list = json_decode((string)$row['data_json'], true)['software'] ?? null;
        $hasList = is_array($list) && array_is_list($list);
        // Discard the rest of the inventory before reading the next computer.
        $products = mp_bd_protection_software($hasList ? $list : []);
        $evidence[$id] = ['software' => array_filter([$products['managed'], $products['consumer'], ...$products['other']]),
            'software_at' => $hasList ? $row['updated_at'] : null,
            'defender' => ['rtp' => $row['rtp'], 'sampled_at' => $row['sampled_at']]];
        unset($row['data_json'], $row['updated_at'], $row['rtp'], $row['sampled_at']);
        $agents[$id] = $row;
    }
    // Keep competing claims when projecting just one computer. They can veto a link, never add an agent.
    $links = [];
    $receipt = null;
    if ($agents) {
        $st = tenant_prepare($pdo, 'SELECT d.agent_id, d.endpoint_ref, d.state, d.created_at
            FROM bitdefender_deployments d JOIN agents a ON a.id = d.agent_id AND a.tenant_id = :agent_tenant
            WHERE d.tenant_id = :tenant AND (d.endpoint_ref IS NOT NULL OR d.agent_id = :selected)
            ORDER BY d.id DESC');
        $st->execute(['tenant' => $tenant, 'agent_tenant' => $tenant, 'selected' => $agentId ?? 0]);
        while ($row = $st->fetch(PDO::FETCH_ASSOC)) {
            if ((int)$row['agent_id'] === $agentId && $receipt === null) {
                $receipt = ['state' => $row['state'], 'created_at' => $row['created_at']];
            }
            if ($row['endpoint_ref'] !== null) $links[] = ['agent_id' => (int)$row['agent_id'], 'endpoint_ref' => $row['endpoint_ref']];
        }
    }
    return ['client_id' => $clientId, 'agents' => $agents, 'evidence' => $evidence, 'links' => $links, 'receipt' => $receipt];
}

/** Accept the same validated customer read used by the installation view. Keep errors out of display text. */
function mp_bd_protection_from_read(?array $client, array $read, ?int $now = null): array
{
    $code = $read['error'] ?? null;
    $state = match (true) {
        $client === null => 'no_client',
        !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null), $code === 'conflict' => 'not_connected',
        ($read['ok'] ?? false) === true && ($read['binding']['customer_id'] ?? null) === $client['suite_customer_id'] => 'ok',
        default => 'unavailable',
    };
    return ['state' => $state, 'client_id' => (int)($client['client_id'] ?? $client['id'] ?? 0),
        'code' => mp_security_gateway_safe_code($code, true), 'checked_at' => gmdate('c', $now ?? time()),
        'endpoints' => $state === 'ok' ? $read['data'] : []];
}

function mp_bd_protection_report(string $slug, ?array $client, array $raw, ?callable $transport = null, ?int $now = null): array
{
    $read = mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)
        ? bd_customer_read($slug, $client['suite_customer_id'], 'endpoints', $raw, $transport, $now) : [];
    return mp_bd_protection_from_read($client, $read, $now);
}

/** An account receipt absent from the client's report can supply a historical date, never a current link. */
function mp_bd_protection_old_links(array $local, array $report): array
{
    $current = array_column($report['endpoints'] ?? [], null, 'endpoint_ref');
    $owned = array_fill_keys(array_column($local['agents'], 'id'), true);
    $old = [];
    foreach ($local['links'] ?? [] as $link) {
        $ref = $link['endpoint_ref'];
        if (isset($owned[$link['agent_id']]) && !isset($current[$ref])) $old[$ref][] = (int)$link['agent_id'];
    }
    return $old;
}

/** Use cached account evidence only for disconnected clients or the date of an old receipt. */
function mp_bd_protection_account(array $local, array &$report, string $slug, array $raw, ?callable $transport = null): ?array
{
    if ($report['state'] === 'no_client' || $slug === '') return null;
    if ($report['state'] === 'ok' && !mp_bd_protection_old_links($local, $report)) return null;
    if ($report['state'] === 'unavailable' && $report['code'] !== 'invalid_response') return null;
    $summary = mp_security_gateway_read_summary($slug, $raw, $transport)['data'] ?? null;
    if (($summary['last_source_mode'] ?? '') === 'mock') {
        $report['state'] = 'mock';
        return null;
    }
    if (!mp_bd_workspace_report_fresh($summary) || $report['state'] === 'unavailable') return null;
    return mp_security_gateway_read_endpoints($slug, $raw, $transport)['data'] ?? null;
}

/** A single bounded projection for the directory, one client, and the computer fragment. */
function mp_bd_protection_client(array $local, array $report, ?array $accountEndpoints, int $tenantId, ?int $now = null): array
{
    $now ??= time();
    $clientId = (int)$local['client_id'];
    $agents = array_filter($local['agents'], static fn(array $a): bool => $tenantId > 0
        && (int)($a['tenant_id'] ?? 0) === $tenantId && (int)($a['client_id'] ?? 0) === $clientId
        && (int)($a['is_archived'] ?? 1) === 0 && (int)($a['id'] ?? 0) > 0);
    if (isset($report['client_id']) && $report['client_id'] !== $clientId) {
        $report = ['state' => 'unavailable', 'checked_at' => gmdate('c', $now)];
    }
    $connected = $report['state'] === 'ok';
    $items = $connected ? $report['endpoints'] : [];
    if ($report['state'] === 'not_connected') {
        // Discard expired rows before resolving competing claims, not just after choosing a link.
        $items = array_filter($accountEndpoints ?? [], static fn(array $row): bool => mp_bd_protection_account_current($row, $now));
    }
    $links = $local['links'] ?? [];
    $old = [];
    if ($accountEndpoints && ($connected || $report['state'] === 'not_connected')) {
        $missing = mp_bd_protection_old_links($local, ['endpoints' => $items]);
        foreach ($accountEndpoints ?? [] as $row) {
            $ids = array_unique($missing[$row['endpoint_ref']] ?? []);
            $seen = mp_bd_protection_time($row['last_seen_at'] ?? null);
            if (count($ids) === 1 && $seen !== null && $seen < $now && !mp_bd_protection_account_current($row, $now)) {
                $old[$ids[0]] = max($old[$ids[0]] ?? 0, $seen);
            }
        }
    }
    // A historic receipt outside this inventory cannot conflict with this company's live endpoint.
    $refs = array_column($items, null, 'endpoint_ref');
    $links = array_filter($links, static fn(array $link): bool => isset($refs[$link['endpoint_ref']]));
    $claimed = array_column($links, 'agent_id', 'endpoint_ref');
    $linked = $loose = [];
    foreach (mp_bd_workspace_links($items, $links, $agents, $tenantId) as $item) {
        if ($item['milepost_linked']) {
            $linked[$item['milepost_agent_id']] = $item;
        } elseif ($connected) {
            // The panel selects one agent. A different agent's link outside that selection is not a loose name.
            $ref = $item['endpoint_ref'];
            if ($item['mapping_state'] !== 'needs_review' && (isset($claimed[$ref]) || !empty($refs[$ref]['milepost_linked']))) continue;
            foreach (mp_bd_workspace_match_names($item['name'] ?? '', $item['fqdn'] ?? '') as $name) $loose[$name] = true;
        }
    }
    $counts = array_fill_keys(array_keys(MP_BD_COMPUTER_STATES), 0);
    $computers = [];
    foreach ($agents as $agent) {
        $id = (int)$agent['id'];
        $names = mp_bd_workspace_match_names($agent['hostname'] ?? '', $agent['display_name'] ?? '');
        $status = mp_bd_protection_status(['platform' => mp_agent_platform($agent),
            'agent_last_seen_at' => $agent['last_seen_at'] ?? null, 'heartbeat_secs' => $agent['heartbeat_secs'] ?? 60,
            'report' => $report, 'endpoint' => $connected ? ($linked[$id] ?? null) : null,
            'account_endpoint' => !$connected ? ($linked[$id] ?? null) : null,
            'possible_match' => (bool)array_intersect_key($loose, array_flip($names)),
            'stale_link_seen_at' => isset($old[$id]) ? gmdate('c', $old[$id]) : null] + ($local['evidence'][$id] ?? []), $now);
        $computers[$id] = $status;
        $counts[$status['key']]++;
    }
    return compact('report', 'computers', 'counts');
}

/** The existing capability/version decision is pure. Nothing is queued by reading it. */
function mp_bd_protection_install_step(array $agent, ?array $status): ?string
{
    if (empty($status['may_install']) || empty($agent['client_id']) || mp_agent_platform($agent) !== 'windows') return null;
    return mp_agent_job_decision($agent, 'bitdefender_install')['ok'] ? 'install' : 'update_agent';
}

/** Server-owned destinations for both the initial table and each asynchronous response. */
function mp_bd_protection_next(array $agent, ?array $status): array
{
    $id = (int)$agent['id'];
    $clientId = (int)($agent['client_id'] ?? 0);
    if (!$clientId) return ['text' => 'Review computer', 'href' => 'agent.php?id=' . $id];
    $review = bd_customer_install_url($clientId, $id);
    if (mp_agent_platform($agent) !== 'windows' || ($status['key'] ?? '') === 'unknown') {
        return ['text' => 'Open client report', 'href' => mp_bd_workspace_url('computers', $clientId)];
    }
    if ($status === null) return ['text' => 'Open client report', 'href' => $review];
    return match (mp_bd_protection_install_step($agent, $status)) {
        'install' => ['text' => 'Install protection', 'href' => $review],
        'update_agent' => ['text' => 'Update Milepost agent', 'href' => 'agent.php?id=' . $id . '&tab=details#agent-update'],
        default => ['text' => 'Review protection', 'href' => 'agent.php?id=' . $id . '&tab=actions#bitdefender-deploy'],
    };
}
