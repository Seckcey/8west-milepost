<?php
declare(strict_types=1);
/**
 * What Bitdefender's EDR found at one client, read through the Security Gateway, and the words for it.
 *
 * Only reads. Every key of an answer is expected and every value is checked: one bad item refuses the whole answer.
 * Names, commands and paths come from an attacker, so they are only ever shown as escaped text. The list may be saved
 * (bitdefender_saved_status.php); the details of one incident are never stored, cached or logged.
 */
require_once __DIR__ . '/bitdefender_customer_deployment.php';

/** 300 open ones and the 100 that changed last. */
const MP_BD_INCIDENTS_MAX = 400;
/** The Gateway answers within 45 seconds: mostly in one or two, but after its restart it has to read the client's list first. */
const MP_BD_INCIDENT_SECONDS = 50;
const MP_BD_INCIDENT_FIELDS = ['incident_ref', 'number', 'kind', 'status', 'action', 'score', 'priority', 'name', 'attack_types',
    'created_at', 'changed_at', 'closed_at', 'computer', 'computer_count', 'part_of'];
const MP_BD_INCIDENT_STATUSES = ['open', 'in_progress', 'closed', 'false_positive', 'closed_mdr_reviewed', 'unknown'];
const MP_BD_INCIDENT_NODE_KINDS = ['computer', 'process', 'file', 'address', 'registry', 'user', 'email', 'group', 'other'];
const MP_BD_INCIDENT_CUTS = ['nodes', 'links', 'detections', 'techniques', 'text'];

/** The configuration for reading incidents, or null while it is switched off for this tenant. */
function mp_bd_incidents_config(string $slug, array $raw): ?array
{
    $config = ($raw['customer_incidents_enabled'] ?? null) === true ? mp_bd_customer_config($raw) : null;
    return $config !== null && mp_security_gateway_tenant_allowed($slug, $config) ? $config : null;
}

/** One line of at most $max bytes. Characters that hide or reverse text must have been written out. */
function mp_bd_incident_text(mixed $value, int $max): bool
{
    return mp_security_gateway_safe_text($value, $max) !== null
        && preg_match('/[\x{061C}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]/u', $value) === 0;
}

/** A list of at most $max entries that all fit. */
function mp_bd_incident_all(mixed $list, int $max, callable $fits): bool
{
    if (!is_array($list) || !array_is_list($list) || count($list) > $max) return false;
    foreach ($list as $entry) if (!$fits($entry)) return false;
    return true;
}

function mp_bd_incident_time(mixed $value): bool
{
    return $value === null || mp_security_gateway_timestamp($value) !== null;
}

function mp_bd_incident_count(mixed $value): bool
{
    return $value === null || mp_security_gateway_nonnegative_int($value) !== null;
}

function mp_bd_incident_valid(mixed $item): bool
{
    if (!is_array($item) || !mp_security_gateway_keys_exact($item, MP_BD_INCIDENT_FIELDS)) return false;
    $computer = $item['computer'];
    return mp_security_gateway_reference_valid($item['incident_ref'], 'incident')
        && mp_security_gateway_nonnegative_int($item['number']) !== null
        && in_array($item['kind'], ['endpoint', 'extended'], true)
        && in_array($item['status'], MP_BD_INCIDENT_STATUSES, true)
        && in_array($item['action'], ['reported', 'blocked', 'partially_blocked', 'unknown'], true)
        && ($item['score'] === null || (is_int($item['score']) && $item['score'] >= 1 && $item['score'] <= 100))
        && in_array($item['priority'], ['unknown', 'low', 'medium', 'high', 'critical'], true)
        && mp_bd_incident_text($item['name'], 200)
        && mp_bd_incident_all($item['attack_types'], 5, static fn(mixed $type): bool => mp_bd_incident_text($type, 60))
        && $item['created_at'] !== null && mp_bd_incident_time($item['created_at'])
        && $item['changed_at'] !== null && mp_bd_incident_time($item['changed_at'])
        && mp_bd_incident_time($item['closed_at'])
        // Bitdefender does not always name the computer.
        && ($computer === null || ($item['kind'] === 'endpoint' && is_array($computer) && mp_security_gateway_keys_exact($computer, ['endpoint_ref', 'name'])
            && mp_security_gateway_reference_valid($computer['endpoint_ref'], 'endpoint') && mp_bd_incident_text($computer['name'], 255)))
        && mp_bd_incident_count($item['computer_count'])
        && mp_bd_incident_all($item['part_of'], 5, static fn(mixed $ref): bool => mp_security_gateway_reference_valid($ref, 'incident'));
}

function mp_bd_incident_node_valid(mixed $node): bool
{
    $texts = ['name' => 255, 'path' => 1024, 'parent' => 1024, 'command' => 2000, 'user' => 255, 'address' => 1000,
        'registry_path' => 1024, 'registry_value' => 255, 'registry_data' => 1000];
    if (!is_array($node) || !mp_security_gateway_keys_exact($node, ['id', 'kind', 'what', 'trigger', 'at', 'pid', 'size', 'port', 'sha256', 'done', ...array_keys($texts)])) return false;
    foreach ($texts as $key => $max) if (!mp_bd_incident_text($node[$key], $max)) return false;
    return mp_bd_incident_node_id($node['id'])
        && in_array($node['kind'], MP_BD_INCIDENT_NODE_KINDS, true)
        && is_string($node['what']) && preg_match('/^[a-z0-9_]{1,40}$/D', $node['what']) === 1
        && is_bool($node['trigger']) && mp_bd_incident_time($node['at'])
        && mp_bd_incident_count($node['pid']) && mp_bd_incident_count($node['size']) && mp_bd_incident_count($node['port'])
        && is_string($node['sha256']) && preg_match('/^(?:[a-f0-9]{64})?$/D', $node['sha256']) === 1
        && mp_bd_incident_all($node['done'], 3, static fn(mixed $done): bool => in_array($done, ['quarantined', 'stopped', 'stop_failed'], true));
}

function mp_bd_incident_node_id(mixed $id): bool
{
    return is_string($id) && preg_match('/^n[1-9][0-9]{0,8}$/D', $id) === 1;
}

/** Everything about one incident beside the incident itself. */
function mp_bd_incident_details_valid(array $data): bool
{
    $story = static fn(mixed $text): bool => mp_bd_incident_text($text, 1000);
    $technique = static fn(mixed $t): bool => is_array($t) && mp_security_gateway_keys_exact($t, ['tactic', 'code', 'name'])
        && mp_bd_incident_text($t['tactic'], 80) && mp_bd_incident_text($t['code'], 20) && mp_bd_incident_text($t['name'], 120);
    // A link may name an entry that was cut.
    $link = static fn(mixed $l): bool => is_array($l) && mp_security_gateway_keys_exact($l, ['from', 'to', 'at'])
        && mp_bd_incident_node_id($l['from']) && mp_bd_incident_node_id($l['to']) && mp_bd_incident_time($l['at']);
    $detection = static fn(mixed $d): bool => is_array($d) && mp_security_gateway_keys_exact($d, ['name', 'by', 'at', 'nodes'])
        && mp_bd_incident_text($d['name'], 200) && mp_bd_incident_text($d['by'], 80) && mp_bd_incident_time($d['at'])
        && mp_bd_incident_all($d['nodes'], 20, 'mp_bd_incident_node_id');
    return mp_bd_incident_all($data['summary'], 20, $story) && mp_bd_incident_all($data['cause'], 20, $story)
        && mp_bd_incident_all($data['techniques'], 60, $technique)
        && mp_bd_incident_all($data['nodes'], 200, 'mp_bd_incident_node_valid')
        && count(array_unique(array_column($data['nodes'], 'id'))) === count($data['nodes'])
        && mp_bd_incident_all($data['links'], 400, $link)
        && mp_bd_incident_all($data['detections'], 200, $detection)
        && mp_bd_incident_all($data['cut'], count(MP_BD_INCIDENT_CUTS), static fn(mixed $cut): bool => in_array($cut, MP_BD_INCIDENT_CUTS, true))
        && count(array_unique($data['cut'])) === count($data['cut']);
}

/** One GET about one client. The answer must be live, of just now, and about this tenant's own client. */
function mp_bd_incidents_ask(string $slug, string $customer, string $operation, string $reference, array $keys, array $raw, ?callable $transport, ?int $now): array
{
    $config = mp_bd_incidents_config($slug, $raw);
    if ($config === null || !mp_bd_customer_uuid_valid($customer)) return ['ok' => false, 'error' => 'customer_connection_unavailable'];
    $read = mp_security_gateway_request($slug, $operation, ['timeout_seconds' => MP_BD_INCIDENT_SECONDS] + $config, $transport, $now, null, $reference);
    if (!$read['ok']) return $read;
    $data = $read['data'];
    if (!mp_security_gateway_keys_exact($data, ['binding', 'source_mode', 'observed_at', ...$keys])
        || !bd_customer_binding_valid($data['binding']) || $data['binding']['tenant'] !== $slug || $data['binding']['customer_id'] !== $customer
        || $data['source_mode'] !== 'live' || !bd_customer_fresh($data['observed_at'], $now)) return ['ok' => false, 'error' => 'invalid_response'];
    return ['ok' => true, 'data' => array_intersect_key($data, array_flip($keys)), 'binding' => $data['binding'], 'observed_at' => $data['observed_at']];
}

/** Every open incident of one client and the ones that changed last. data: open_total, total, items */
function mp_bd_incidents_read(string $slug, string $customer, array $raw, ?callable $transport = null, ?int $now = null): array
{
    $read = mp_bd_incidents_ask($slug, $customer, 'customer_incidents', $customer, ['open_total', 'total', 'items'], $raw, $transport, $now);
    if (!$read['ok']) return $read;
    $data = $read['data'];
    return mp_security_gateway_nonnegative_int($data['open_total']) !== null && mp_security_gateway_nonnegative_int($data['total']) !== null
        && mp_bd_incident_all($data['items'], MP_BD_INCIDENTS_MAX, 'mp_bd_incident_valid')
        && count(array_unique(array_column($data['items'], 'incident_ref'))) === count($data['items']) ? $read : ['ok' => false, 'error' => 'invalid_response'];
}

/** One incident with its details. They hold command lines and names of people: show them, keep them nowhere. */
function mp_bd_incident_read(string $slug, string $customer, string $ref, array $raw, ?callable $transport = null, ?int $now = null): array
{
    $read = mp_bd_incidents_ask($slug, $customer, 'customer_incident', "$customer/$ref",
        ['incident', 'summary', 'cause', 'techniques', 'nodes', 'links', 'detections', 'cut'], $raw, $transport, $now);
    if (!$read['ok']) return $read;
    return mp_bd_incident_valid($read['data']['incident']) && $read['data']['incident']['incident_ref'] === $ref
        && mp_bd_incident_details_valid($read['data']) ? $read : ['ok' => false, 'error' => 'invalid_response'];
}

/** [open at Bitdefender, of these in the list] when a client's list does not hold every open one, else null. */
function mp_bd_incidents_cut(array $list): ?array
{
    $listed = count(array_filter($list['items'], static fn(array $item): bool => in_array($item['status'], ['open', 'in_progress'], true)));
    return $list['open_total'] > $listed ? [$list['open_total'], $listed] : null;
}

/** Whether someone still has to look at it. One whose status is not known counts as open: nobody said it is done. */
function mp_bd_incident_is_open(array $incident): bool
{
    return in_array($incident['status'], ['open', 'in_progress', 'unknown'], true);
}

/** Bitdefender's own bands for its score from 1 to 100. */
function mp_bd_incident_severity(?int $score): string
{
    return match (true) {
        $score === null => 'Not rated',
        $score <= 50 => 'Low',
        $score <= 75 => 'Medium',
        default => 'High',
    };
}

function mp_bd_incident_status(string $status): string
{
    return match ($status) {
        'open' => 'Open', 'in_progress' => 'In progress', 'closed' => 'Closed', 'false_positive' => 'False alarm',
        'closed_mdr_reviewed' => 'Closed by Bitdefender', default => 'Not known',
    };
}

function mp_bd_incident_action(string $action): string
{
    return match ($action) {
        'blocked' => 'Blocked', 'partially_blocked' => 'Partly blocked', 'reported' => 'Only reported', default => 'Not known',
    };
}

/** The parts of Bitdefender that are its antivirus, by the names it gives them in a threat, and what we call them. */
const MP_BD_ANTIVIRUS = ['Hyper Detect Report' => 'Antivirus (HyperDetect)', 'AntiMalware' => 'Antivirus', 'Antimalware Scan Interface' => 'Antivirus (script check)'];

/** What it was. Bitdefender's own text: escape it, and never put it into a page title, an address, a log or a message. */
function mp_bd_incident_title(array $incident): string
{
    if (trim($incident['name']) !== '') return $incident['name'];
    return implode(', ', array_filter(array_map('trim', $incident['attack_types']), static fn(string $type): bool => $type !== '')) ?: 'Suspicious activity';
}
