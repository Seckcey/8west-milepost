<?php
declare(strict_types=1);
/** Read-only, credential-free presentation rules for the Bitdefender workspace. */
require_once __DIR__ . '/security_gateway.php';

// The list of computers is the landing view. The keys are the URLs other pages link to: they do not change.
const MP_BD_WORKSPACE_TABS = [
    'computers' => 'Computers', 'threats' => 'Threats', 'detections' => 'Detections', 'products' => 'Packages',
    'deployments' => 'Install history', 'billing' => 'Licenses', 'setup' => 'Client setup',
];

/** On so many computers of one client one confirmation may install. */
const BD_GROUP_MAX_COMPUTERS = 10;

/** A report's four answers to "is this computer protected". The list of computers adds "Installing" (MP_BD_COMPUTER_STATUSES). */
const MP_BD_COMPUTER_STATES = [
    'unprotected' => 'No 8 West Bitdefender', 'look' => 'Needs attention', 'protected' => 'Protected', 'unknown' => "Can't tell",
];

/** state, q and page belong to the list of computers; mp_bd_saved_list_query() reads them, and Detections has kind for state. fragment asks for a tab's results alone. */
function mp_bd_workspace_query(array $query): ?array
{
    $tab = $query['tab'] ?? 'computers';
    if (!is_string($tab) || !isset(MP_BD_WORKSPACE_TABS[$tab])) return null;
    $list = $tab === 'threats' || ($tab === 'computers' && !isset($query['agent_id'])) ? ['state', 'q', 'page'] : ($tab === 'detections' ? ['kind', 'q', 'page'] : []);
    if (array_diff(array_keys($query), ['client_id', 'tab', 'agent_id', 'fragment', ...$list]) !== []) return null;
    $value = $query['client_id'] ?? '0';
    if (!is_string($value) || preg_match('/^(?:0|[1-9][0-9]{0,9})$/D', $value) !== 1) return null;
    $out = ['tab' => $tab, 'client_id' => (int)$value];
    if (isset($query['agent_id'])) {
        if (!in_array($tab, ['computers', 'threats', 'detections'], true) || (int)$value <= 0 || !is_string($query['agent_id'])
            || preg_match('/^[1-9][0-9]{0,9}$/D', $query['agent_id']) !== 1) return null;
        $out['agent_id'] = (int)$query['agent_id'];
    }
    if (isset($query['fragment'])) {
        // Install history is Milepost's own data: it has no saved answers that could get newer.
        if ($query['fragment'] !== $tab || $tab === 'deployments' || ($tab === 'computers' && isset($query['agent_id']))) return null;
        $out['fragment'] = $tab;
    }
    return $out;
}

function bd_customer_install_url(int $client, int $agent): string
{
    return mp_bd_workspace_url('computers', $client) . '&agent_id=' . $agent . '#client-installation';
}

function mp_bd_workspace_url(string $tab = 'computers', int $clientId = 0): string
{
    if (!isset(MP_BD_WORKSPACE_TABS[$tab]) || $clientId < 0) throw new InvalidArgumentException('Invalid workspace destination');
    return 'bitdefender.php?' . http_build_query(['tab' => $tab, 'client_id' => $clientId]);
}

/**
 * Conflicting links stay unlinked. A display link neither changes mappings nor authorizes actions.
 *
 * One computer can have several records of its own: Bitdefender keeps the earlier one after a new installation.
 * Then the record that was in contact last speaks for the computer.
 */
function mp_bd_workspace_links(array $endpoints, array $links, array $agents, int $tenantId): array
{
    $owned = [];
    foreach ($agents as $agent) {
        if ((int)($agent['tenant_id'] ?? 0) === $tenantId && $tenantId > 0
            && (int)($agent['id'] ?? 0) > 0 && (int)($agent['is_archived'] ?? 1) === 0) {
            $owned[(int)$agent['id']] = $agent;
        }
    }
    $byEndpoint = [];
    $byAgent = [];
    $record = static function (string $ref, int $agentId) use (&$byEndpoint, &$byAgent): void {
        if (!mp_security_gateway_reference_valid($ref, 'endpoint') || $agentId <= 0) return;
        $byEndpoint[$ref][$agentId] = true;
        $byAgent[$agentId][$ref] = true;
    };
    foreach ($endpoints as $endpoint) {
        if (($endpoint['milepost_linked'] ?? false) === true) {
            $record((string)($endpoint['endpoint_ref'] ?? ''), (int)($endpoint['milepost_agent_id'] ?? 0));
        }
    }
    foreach ($links as $link) $record((string)($link['endpoint_ref'] ?? ''), (int)($link['agent_id'] ?? 0));
    $contact = [];
    foreach ($endpoints as $endpoint) $contact[(string)($endpoint['endpoint_ref'] ?? '')] = (int)strtotime((string)mp_security_gateway_endpoint_contact($endpoint));
    $speaks = static function (int $agentId) use (&$byEndpoint, &$byAgent, $contact): ?string {
        foreach ($byAgent[$agentId] as $ref => $claimed) if (count($byEndpoint[$ref]) > 1) return null;
        $times = array_intersect_key($contact, $byAgent[$agentId]);
        $latest = $times === [] ? [] : array_keys($times, max($times), true);
        return count($latest) === 1 ? $latest[0] : null;
    };
    $result = [];
    foreach ($endpoints as $endpoint) {
        $ref = (string)($endpoint['endpoint_ref'] ?? '');
        $candidates = array_keys($byEndpoint[$ref] ?? []);
        $agentId = count($candidates) === 1 ? $candidates[0] : null;
        $conflict = count($candidates) > 1 || ($agentId !== null && $speaks($agentId) !== $ref);
        if ($conflict || !isset($owned[$agentId])) $agentId = null;
        $endpoint['milepost_linked'] = $agentId !== null;
        $endpoint['milepost_agent_id'] = $agentId;
        $endpoint['client_id'] = $agentId !== null ? (int)$owned[$agentId]['client_id'] : null;
        $endpoint['mapping_state'] = $conflict ? 'needs_review' : ($agentId !== null ? 'linked' : 'unlinked');
        $result[] = $endpoint;
    }
    return $result;
}

/**
 * On whose computer a threat is: the records on this client's list that belong to one of its computers for certain, by a
 * finished installation or an answer from staff. A shared name alone says nothing here, unlike in mp_bd_saved_links().
 * A computer can have several: Bitdefender keeps the earlier record after a new installation, and a threat on that one
 * was on this computer too.
 *
 * @return array<string,int> endpoint_ref => the computer
 */
function mp_bd_threat_links(array $endpoints, array $installations, array $decisions, array $agents, int $tenant): array
{
    $claims = array_fill_keys(array_column($endpoints, 'endpoint_ref'), []);
    foreach (bd_deploy_links_from($installations, $decisions, null) as $link) {
        if ($link['proven'] && isset($claims[$link['endpoint_ref']])) $claims[$link['endpoint_ref']][$link['agent_id']] = true;
    }
    $own = array_column(array_filter($agents, static fn(array $agent): bool => (int)$agent['tenant_id'] === $tenant && (int)$agent['is_archived'] === 0), 'id', 'id');
    $links = [];
    foreach ($claims as $ref => $by) if (count($by) === 1 && isset($own[key($by)])) $links[$ref] = key($by);
    return $links;
}

function mp_bd_workspace_protection_text(array $endpoint): string
{
    return match ($endpoint['detail_state'] ?? '') {
        'complete' => mp_security_gateway_protection_label($endpoint['protection_state'] ?? 'unknown'),
        'stale' => 'Report is out of date',
        default => 'Protection evidence unavailable',
    };
}

/** Never derive this device's license from a finished installer or a company entitlement. */
function mp_bd_workspace_license(?array $endpoint): string
{
    if ($endpoint === null || ($endpoint['detail_state'] ?? '') === 'unavailable') return 'Unavailable';
    $label = match ($endpoint['license_state'] ?? 'unknown') {
        'active' => 'Active', 'expired' => 'Expired', 'pending_authentication' => 'Pending activation',
        'none_or_not_applicable' => 'None or not applicable', default => 'Not reported',
    };
    if (($endpoint['detail_state'] ?? '') !== 'complete') return 'Stale — last reported: ' . $label;
    return $label;
}

/**
 * The account report can speak for a computer only while it is live and recent. A test connection, a
 * report older than the gateway's own limit, or one dated in the future, cannot.
 */
function mp_bd_workspace_report_fresh(?array $summary, ?int $now = null): bool
{
    if ($summary === null || ($summary['last_source_mode'] ?? '') !== 'live') return false;
    $now ??= time();
    $last = strtotime((string)($summary['sync_health']['last_success_at'] ?? ''));
    $staleAfter = (int)($summary['sync_health']['stale_after_seconds'] ?? 0);
    return $last !== false && $staleAfter > 0 && $last <= $now + 300 && $now - $last <= $staleAfter;
}

/**
 * The names a provider computer or a managed computer answers to, lower-cased: its name and, for a full
 * domain name, the part before the first dot. Only ever used to ask for a check, never to make a link.
 *
 * @return list<string>
 */
function mp_bd_workspace_match_names(string ...$names): array
{
    $out = [];
    foreach ($names as $name) {
        $name = strtolower(trim($name));
        if ($name === '') continue;
        $out[$name] = true;
        $short = strstr($name, '.', true);
        if ($short !== false && $short !== '') $out[$short] = true;
    }
    return array_keys($out);
}

function mp_bd_workspace_module_labels(): array
{
    return [
        'antimalware' => 'Antimalware', 'edr_sensor' => 'EDR sensor',
        'advanced_threat_control' => 'Advanced threat control', 'advanced_anti_exploit' => 'Anti-exploit protection',
        'network_attack_defense' => 'Network attack defense', 'firewall' => 'Firewall',
        'content_control' => 'Content control', 'device_control' => 'Device control',
    ];
}

function mp_bd_workspace_connection(?array $summary): string
{
    if ($summary === null) return 'Connection unavailable';
    if (($summary['configured'] ?? false) !== true) return 'Provider setup incomplete';
    if (($summary['enabled'] ?? false) !== true) return 'Provider connection disabled';
    if (($summary['last_source_mode'] ?? '') === 'mock') return 'Test connection';
    return 'Connected account';
}

function mp_bd_workspace_receipt_reason(string $reason): string
{
    return match ($reason) {
        'provider_confirmed' => 'Protection confirmed by the provider at completion.',
        'provider_enrolled' => 'The provider has reported this computer.',
        'provider_policy_applied' => 'The assigned policy is applied.',
        'provider_edr_active' => 'Antimalware and EDR are active.',
        'endpoint_matched', 'match_confirmed' => 'The provider computer is linked.',
        default => '',
    };
}

/** A provider count is evidence, not a price or an invoice line. */
function mp_bd_workspace_usage(?array $summary, ?int $now = null): array
{
    if ($summary === null) return ['available' => false, 'rows' => [], 'month' => '', 'source' => 'unavailable'];
    $status = $summary['usage_status']['state'] ?? 'unavailable';
    $source = $summary['last_source_mode'] ?? '';
    $now ??= time();
    $lastSuccess = strtotime((string)($summary['sync_health']['last_success_at'] ?? ''));
    $staleAfter = (int)($summary['sync_health']['stale_after_seconds'] ?? 0);
    $fresh = $lastSuccess !== false && $staleAfter > 0 && $lastSuccess <= $now + 300
        && $now - $lastSuccess <= $staleAfter;
    $available = $status === 'complete' && $source === 'live' && $fresh && ($summary['usage_month'] ?? '') !== '';
    $labels = [
        'gravityzone_endpoint_total' => 'All protected endpoints (control total)',
        'gravityzone_a_la_carte' => 'Endpoint protection', 'gravityzone_msp_secure' => 'Secure',
        'gravityzone_msp_secure_plus' => 'Secure Plus', 'gravityzone_msp_secure_extra' => 'Secure Extra',
        'gravityzone_edr_addon' => 'EDR add-on', 'gravityzone_mdr_foundations' => 'MDR Foundations',
        'gravityzone_edr_standalone' => 'Standalone EDR',
        'gravityzone_edr_standalone_mdr_foundations' => 'Standalone EDR with MDR Foundations',
    ];
    $rows = [];
    foreach (($summary['usage_by_product'] ?? []) as $code => $quantity) {
        $rows[] = ['code' => $code, 'label' => $labels[$code] ?? 'Unmapped product (' . $code . ')',
            'quantity' => $quantity, 'current' => $available, 'control_total' => $code === 'gravityzone_endpoint_total'];
    }
    return ['available' => $available, 'rows' => $rows, 'month' => $summary['usage_month'] ?? '',
        'source' => $source === 'mock' ? 'test' : ($available ? 'live' : 'unavailable')];
}

function mp_bd_workspace_time(?string $value): string
{
    $timestamp = $value === null ? false : strtotime($value);
    return $timestamp === false ? 'Not reported' : gmdate('M j, Y H:i', $timestamp) . ' UTC';
}
