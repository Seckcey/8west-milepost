<?php
declare(strict_types=1);
/**
 * The Gateway's side of a change at Bitdefender: what is sent, what may come back, and a sentence for each refusal.
 *
 * Questions use the read key, changes a key of their own that can do nothing else. Every key of an answer is expected and
 * every value is checked: anything else is no answer. An answer to a change that is not understood never means "nothing
 * happened".
 */
require_once __DIR__ . '/bitdefender_customer_deployment.php';
require_once __DIR__ . '/bitdefender_incidents.php';

/** Changes of one computer go through the same route; each has a receipt at the Gateway. Exclusion rules have none: the list is the truth. */
const MP_BD_COMPUTER_ACTIONS = ['isolate', 'reconnect', 'set_module', 'uninstall', 'collect_logs'];
/** Bitdefender's modules in the Gateway's order. */
const MP_BD_CONTROL_MODULES = ['antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense', 'firewall', 'content_control',
    'antiphishing', 'traffic_scan', 'user_control', 'device_control', 'edr_sensor', 'power_user', 'encryption', 'patch_management', 'integrity_monitoring', 'container_protection'];
/** The program whose alerts can be excluded, and no other: Milepost's Agent on Windows. */
const MP_BD_AGENT_PATH = 'C:\Program Files\8 West IT\Agent\EightWestAgent.exe';
const MP_BD_AGENT_FILE = 'EightWestAgent.exe';
/** The Gateway needs up to 45 seconds for one computer, 80 for the rules and 90 for a change. */
const MP_BD_CONTROL_SECONDS = 50;
const MP_BD_EXCLUSIONS_SECONDS = 85;
const MP_BD_CHANGE_SECONDS = 90;
/** By our key, "no such receipt" proves that nothing was sent only this long after we began to send. */
const MP_BD_ACTION_SENDING_SECONDS = 120;

/** Why nothing was done, for the person who asked. A reason that is not here gets a general sentence. */
/** in_progress for a module: one that nobody knows the outcome of may still come, and another module would undo it. */
const MP_BD_ACTION_MODULE_WAITS = 'Another change of this computer is still open at Bitdefender, or an earlier change of a module may still be carried out. If Milepost could not find out what came of that one, ask for the same change again. If that is not accepted either, it is still waiting for the computer: try again later, or stop it in GravityZone.';
const MP_BD_ACTION_REASONS = [
    'disabled' => 'It is switched off at the Security Gateway for your company.',
    'computer_not_listed' => "Bitdefender doesn't list this computer for this client any more.",
    'exclusion_not_listed' => 'Bitdefender no longer has this exclusion.',
    'not_mapped' => 'This client is not connected to a Bitdefender company.',
    'authorization_changed' => "The client's connection to Bitdefender changed. Open the page again.",
    'connection_required' => 'The Security Gateway is not connected to Bitdefender.',
    'evidence_stale' => 'What the Security Gateway knows about this client is too old. Try again in a few minutes.',
    'computer_changed' => 'The computer has another name at Bitdefender by now. Open the page again and check that it is the right one.',
    'already_so' => 'Bitdefender says it is so already.',
    'in_progress' => 'Another change of this computer is still open at Bitdefender, or may still be carried out. Try again later.',
    'state_unreadable' => "Bitdefender doesn't say whether this computer is cut off.",
    'modules_unreadable' => "Milepost can't change this safely: it can't tell which modules are installed on this computer, so changing one could remove another. To change a module, use Reconfigure agent in GravityZone: it can add or remove single modules.",
    'module_not_changeable' => "This module can't be changed here.",
    'server_not_allowed' => "This is not possible on a server, or while Bitdefender doesn't name the computer's system.",
    'not_windows' => 'This is only possible on a Windows computer.',
    'computer_offline' => 'The computer is offline. Try again when it is on.',
    'exclusion_not_ours' => 'This exclusion was not made in the way Milepost makes them. Remove it in GravityZone.',
    'refused_right' => "Bitdefender doesn't allow it. Milepost's key at Bitdefender may not do this, or the client's plan doesn't include it.",
    'refused_busy' => 'Too much was going on at that moment, so it was not done. Try again in a minute.',
    'refused_by_bitdefender' => 'Bitdefender refused it.',
    'busy' => 'The Security Gateway is busy. Try again in a minute.',
    'provider_timeout' => 'Bitdefender did not answer in time. Try again in a minute.',
    'service_failure' => 'The Security Gateway has a problem. Try again in a few minutes.',
    'not_sent' => 'It never reached the Security Gateway.',
    'task_failed' => 'Bitdefender says that it failed on the computer.',
    'task_stopped' => 'Someone stopped it in GravityZone.',
    'other_modules_changed' => 'Other modules changed too. Compare what was on before and after.',
    'not_confirmed' => 'Bitdefender did not confirm it in time.',
    'superseded' => 'Someone asked for the opposite before it was done.',
    'connection_changed' => "The client's connection to Bitdefender changed before it was confirmed.",
    'not_listed' => 'The exclusion does not show in the list at Bitdefender.',
    'still_listed' => 'The exclusion is still in the list at Bitdefender.',
];

/** The read key's configuration for a question about one client's computers or the rules. */
function mp_bd_actions_reader(string $slug, array $raw, int $seconds): ?array
{
    $config = mp_bd_customer_config($raw);
    return $config !== null && mp_security_gateway_tenant_allowed($slug, $config) ? ['timeout_seconds' => $seconds] + $config : null;
}

function mp_bd_action_ref_valid(mixed $ref): bool
{
    return mp_security_gateway_reference_valid($ref, 'client_action');
}

/** What was read of a computer before or after a change. */
function mp_bd_action_seen_valid(mixed $seen, bool $modules): bool
{
    if (!is_array($seen) || !mp_security_gateway_keys_exact($seen, ['isolated', 'modules'])
        || !in_array($seen['isolated'], [true, false, null], true) || !is_array($seen['modules'])) return false;
    if (!$modules) return $seen['modules'] === [];
    if (!mp_security_gateway_keys_exact($seen['modules'], MP_BD_CONTROL_MODULES)) return false;
    foreach ($seen['modules'] as $state) if (!in_array($state, ['enabled', 'disabled', 'unknown'], true)) return false;
    return true;
}

/** One receipt of a change of a computer, as the Gateway writes it. */
function mp_bd_action_receipt_valid(mixed $a): bool
{
    if (!is_array($a) || !mp_security_gateway_keys_exact($a, ['action_ref', 'customer_id', 'endpoint_ref', 'action', 'module', 'enabled', 'state', 'progress', 'reason',
        'final', 'actor', 'correlation_id', 'requested_at', 'sent_at', 'updated_at', 'completed_at', 'before', 'after'])) return false;
    $module = $a['action'] === 'set_module';
    $time = static fn(mixed $at): bool => mp_security_gateway_timestamp($at) !== null;
    return mp_bd_action_ref_valid($a['action_ref']) && mp_bd_customer_uuid_valid($a['customer_id'])
        && mp_security_gateway_reference_valid($a['endpoint_ref'], 'endpoint') && in_array($a['action'], MP_BD_COMPUTER_ACTIONS, true)
        && ($module ? in_array($a['module'], MP_BD_CONTROL_MODULES, true) && is_bool($a['enabled']) : $a['module'] === '' && $a['enabled'] === null)
        && in_array($a['state'], ['requested', 'running', 'succeeded', 'failed', 'unknown'], true)
        && in_array($a['progress'], ['', 'queued', 'working'], true) && ($a['progress'] === '' || $a['state'] === 'running')
        && is_bool($a['final']) && ($a['state'] === 'unknown' || $a['final'] === in_array($a['state'], ['succeeded', 'failed'], true))
        && is_string($a['reason']) && preg_match('/^(?:[a-z][a-z0-9_]{0,39})?$/D', $a['reason']) === 1
        && is_array($a['actor']) && is_string($a['correlation_id'])
        && $time($a['requested_at']) && $time($a['updated_at']) && ($a['sent_at'] === null || $time($a['sent_at']))
        && ($a['final'] ? $time($a['completed_at']) : $a['completed_at'] === null)
        && mp_bd_action_seen_valid($a['before'], $module) && ($a['after'] === null || mp_bd_action_seen_valid($a['after'], $module));
}

/**
 * One computer as Bitdefender describes it now. data: computer, modules, can, actions. See the contract, section 2.
 * isolated is null when Bitdefender did not say: that is never "not cut off".
 */
function mp_bd_control_read(string $slug, string $customer, string $endpoint, array $raw, ?callable $transport = null, ?int $now = null, int $seconds = MP_BD_CONTROL_SECONDS): array
{
    $config = mp_bd_actions_reader($slug, $raw, min($seconds, MP_BD_CONTROL_SECONDS));
    if ($config === null) return ['ok' => false, 'error' => 'disabled'];
    $read = mp_security_gateway_request($slug, 'customer_control', $config, $transport, $now, null, "$customer/$endpoint");
    if (!$read['ok']) return $read;
    $d = $read['data'];
    $bad = ['ok' => false, 'error' => 'invalid_response'];
    if (!mp_security_gateway_keys_exact($d, ['binding', 'source_mode', 'observed_at', 'computer', 'modules', 'can', 'actions'])
        || !bd_customer_binding_valid($d['binding']) || $d['binding']['tenant'] !== $slug || $d['binding']['customer_id'] !== $customer
        || $d['source_mode'] !== 'live' || !bd_customer_fresh($d['observed_at'], $now)) return $bad;
    $c = $d['computer'];
    if (!is_array($c) || !mp_security_gateway_keys_exact($c, ['endpoint_ref', 'name', 'operating_system', 'windows', 'server', 'online', 'last_seen_at', 'isolated'])
        || $c['endpoint_ref'] !== $endpoint || !mp_bd_incident_text($c['name'], 255) || !mp_bd_incident_text($c['operating_system'], 255)
        || !is_bool($c['windows']) || !is_bool($c['server']) || !in_array($c['online'], ['online', 'offline', 'unknown'], true)
        || !mp_bd_incident_time($c['last_seen_at']) || !in_array($c['isolated'], [true, false, null], true)) return $bad;
    if (!is_array($d['modules']) || !array_is_list($d['modules'])) return $bad;
    foreach ($d['modules'] as $module) {
        if (!is_array($module) || !mp_security_gateway_keys_exact($module, ['name', 'state', 'can_change'])
            || !in_array($module['state'], ['enabled', 'disabled', 'unknown'], true) || !is_bool($module['can_change'])) return $bad;
    }
    if (array_column($d['modules'], 'name') !== MP_BD_CONTROL_MODULES
        || !is_array($d['can']) || !mp_security_gateway_keys_exact($d['can'], MP_BD_COMPUTER_ACTIONS)) return $bad;
    foreach ($d['can'] as $reason) if (!is_string($reason) || preg_match('/^(?:[a-z][a-z0-9_]{0,39})?$/D', $reason) !== 1) return $bad;
    if (!mp_bd_incident_all($d['actions'], 20, static fn(mixed $a): bool => mp_bd_action_receipt_valid($a)
        && $a['customer_id'] === $customer && $a['endpoint_ref'] === $endpoint)) return $bad;
    return ['ok' => true, 'data' => ['computer' => $c, 'modules' => $d['modules'], 'can' => $d['can'], 'actions' => $d['actions']], 'observed_at' => $d['observed_at']];
}

function mp_bd_exclusion_valid(mixed $r): bool
{
    if (!is_array($r) || !mp_security_gateway_keys_exact($r, ['rule_ref', 'ours', 'name', 'description', 'active', 'alert', 'target', 'criteria', 'applies_to',
        'customers', 'other_companies', 'owner', 'owner_customer_id'])) return false;
    $criterion = static fn(mixed $c): bool => is_array($c) && mp_security_gateway_keys_exact($c, ['field', 'relation', 'values'])
        && mp_bd_incident_text($c['field'], 1024) && mp_bd_incident_text($c['relation'], 1024)
        && mp_bd_incident_all($c['values'], 20, static fn(mixed $v): bool => mp_bd_incident_text($v, 1030));
    // One character may take four bytes, and a cut text ends with a character of three.
    return mp_security_gateway_reference_valid($r['rule_ref'], 'exclusion') && is_bool($r['ours']) && is_bool($r['active'])
        && mp_bd_incident_text($r['name'], 520) && mp_bd_incident_text($r['description'], 4100) && mp_bd_incident_text($r['alert'], 1030)
        && mp_bd_incident_text($r['target'], 80) && mp_bd_incident_all($r['criteria'], 20, $criterion)
        && in_array($r['applies_to'], ['clients', 'tags', 'unknown'], true)
        && mp_bd_incident_all($r['customers'], 1000, 'mp_bd_customer_uuid_valid') && count(array_unique($r['customers'])) === count($r['customers'])
        && mp_security_gateway_nonnegative_int($r['other_companies']) !== null
        && in_array($r['owner'], ['partner', 'client', 'other'], true)
        && ($r['owner'] === 'client' ? mp_bd_customer_uuid_valid($r['owner_customer_id']) : $r['owner_customer_id'] === null);
}

/** Every exclusion rule at Bitdefender, read now. A list that can't be read completely is no list. data: the rules */
function mp_bd_exclusions_read(string $slug, array $raw, ?callable $transport = null, ?int $now = null, int $seconds = MP_BD_EXCLUSIONS_SECONDS): array
{
    $config = mp_bd_actions_reader($slug, $raw, min($seconds, MP_BD_EXCLUSIONS_SECONDS));
    if ($config === null) return ['ok' => false, 'error' => 'disabled'];
    $read = mp_security_gateway_request($slug, 'exclusions', $config, $transport, $now);
    if (!$read['ok']) return $read;
    $d = $read['data'];
    return mp_security_gateway_keys_exact($d, ['source_mode', 'observed_at', 'agent_path', 'items']) && $d['source_mode'] === 'live'
        && bd_customer_fresh($d['observed_at'], $now) && $d['agent_path'] === MP_BD_AGENT_PATH
        && mp_bd_incident_all($d['items'], 1000, 'mp_bd_exclusion_valid')
        && count(array_unique(array_column($d['items'], 'rule_ref'))) === count($d['items'])
        ? ['ok' => true, 'data' => $d['items'], 'observed_at' => $d['observed_at']] : ['ok' => false, 'error' => 'invalid_response'];
}

/** An alert name the Gateway makes a rule for. A name that was cut short can't be used. */
function mp_bd_exclusion_alert_valid(mixed $alert): bool
{
    return mp_bd_incident_text($alert, 200) && $alert !== '' && trim($alert) === $alert && preg_match('/[<>\'"*?…]/u', $alert) === 0;
}

/** Whether the rules hold an active one of ours for this alert at all these clients. */
function mp_bd_exclusion_covers(array $rules, string $alert, array $customers): bool
{
    foreach ($rules as $rule) {
        if ($rule['ours'] && $rule['active'] && $rule['alert'] === $alert && $rule['applies_to'] === 'clients'
            && array_diff($customers, $rule['customers']) === []) return true;
    }
    return false;
}

/**
 * Send one saved change once.
 *
 * @return array{outcome:string,state?:string,final?:bool,reason?:string,action_ref?:string,result?:array} outcome:
 *   answered: what the Gateway says about it; refused: nothing was sent, reason says why; lost: nobody knows
 */
function mp_bd_action_send(string $slug, array $config, array $row, ?callable $transport = null): array
{
    $request = json_decode($row['request_json'], true, 16, JSON_THROW_ON_ERROR);
    $who = ['correlation_id' => $row['idempotency_key'], 'actor' => ['type' => 'milepost_user', 'id' => (string)(int)$row['requested_by'], 'role' => 'admin']];
    if (in_array($row['kind'], MP_BD_COMPUTER_ACTIONS, true)) {
        [$route, $reference] = ['customer_action', $row['customer_id'] . '/' . $row['target_ref']];
        $payload = ['action' => $row['kind'], 'computer_name' => $request['computer_name'], 'idempotency_key' => $row['idempotency_key']] + $who
            + ['module' => $request['module'] ?? '', 'enabled' => $request['enabled'] ?? null];
    } elseif ($row['kind'] === 'exclusion_add') {
        [$route, $reference] = ['exclusion_add', null];
        $payload = ['alert' => $request['alert'], 'customers' => $request['customers']] + $who;
    } else {
        [$route, $reference] = ['exclusion_remove', $row['target_ref']];
        $payload = $who;
    }
    $read = mp_security_gateway_request($slug, $route, ['post_routes' => [$route], 'timeout_seconds' => MP_BD_CHANGE_SECONDS] + $config, $transport, null, null, $reference, $payload);
    if (!$read['ok']) return mp_bd_action_not_answered($read);
    $d = $read['data'];
    if ($route === 'customer_action') {
        return mp_security_gateway_keys_exact($d, ['action', 'duplicate']) && is_bool($d['duplicate']) ? mp_bd_action_answered($row, $d['action']) : ['outcome' => 'lost'];
    }
    $done = $route === 'exclusion_add' ? 'rule' : null;
    $fits = $done !== null
        ? mp_security_gateway_keys_exact($d, ['state', 'created', 'rule']) && is_bool($d['created'])
            && ($d['state'] === 'succeeded' ? mp_bd_exclusion_valid($d['rule']) && mp_bd_exclusion_covers([$d['rule']], $request['alert'], $request['customers'])
                : $d['state'] === 'unknown' && $d['rule'] === null)
        : mp_security_gateway_keys_exact($d, ['state', 'removed']) && $d['removed'] === ($d['state'] === 'succeeded') && in_array($d['state'], ['succeeded', 'unknown'], true);
    if (!$fits) return ['outcome' => 'lost'];
    return ['outcome' => 'answered', 'state' => $d['state'], 'final' => $d['state'] === 'succeeded',
        'reason' => $d['state'] === 'succeeded' && ($d['created'] ?? true) === false ? MP_BD_ACTION_ALREADY : '',
        'action_ref' => $d['rule']['rule_ref'] ?? '', 'result' => isset($d['created']) ? ['created' => $d['created']] : []];
}

/** What came of a saved change. It only asks: nothing is ever sent again. $seconds: how long it may take at most.
 * $rules: the answer of mp_bd_exclusions_read(), when there is one already. */
function mp_bd_action_ask_again(string $slug, array $raw, array $row, ?callable $transport = null, ?int $now = null, ?int $seconds = null, ?array $rules = null): array
{
    $seconds ??= MP_BD_EXCLUSIONS_SECONDS;
    if (in_array($row['kind'], MP_BD_COMPUTER_ACTIONS, true)) {
        $config = mp_bd_actions_reader($slug, $raw, min($seconds, 15));
        if ($config === null) return ['outcome' => 'lost'];
        $known = $row['action_ref'] !== '';
        $read = mp_security_gateway_request($slug, $known ? 'customer_action_detail' : 'customer_action_by_key', $config, $transport, $now, null,
            $row['customer_id'] . '/' . ($known ? $row['action_ref'] : $row['idempotency_key']));
        if ($read['ok']) return mp_security_gateway_keys_exact($read['data'], ['action']) ? mp_bd_action_answered($row, $read['data']['action']) : ['outcome' => 'lost'];
        return !$known && ($read['reason'] ?? '') === 'action_not_found' && strtotime($row['created_at'] . ' UTC') <= ($now ?? time()) - MP_BD_ACTION_SENDING_SECONDS
            ? ['outcome' => 'refused', 'reason' => 'not_sent'] : ['outcome' => 'lost'];
    }
    $read = $rules ?? mp_bd_exclusions_read($slug, $raw, $transport, $now, $seconds);
    if (!$read['ok']) return ['outcome' => 'lost'];
    $request = json_decode($row['request_json'], true, 16, JSON_THROW_ON_ERROR);
    $add = $row['kind'] === 'exclusion_add';
    $so = $add ? mp_bd_exclusion_covers($read['data'], $request['alert'], $request['customers'])
        : !in_array($row['target_ref'], array_column($read['data'], 'rule_ref'), true);
    return ['outcome' => 'answered', 'state' => $so ? 'succeeded' : 'unknown', 'final' => $so, 'reason' => $so ? '' : ($add ? 'not_listed' : 'still_listed')];
}

/** The receipt must be about this very change. */
function mp_bd_action_answered(array $row, mixed $receipt): array
{
    $request = json_decode($row['request_json'], true, 16, JSON_THROW_ON_ERROR);
    if (!mp_bd_action_receipt_valid($receipt) || $receipt['customer_id'] !== $row['customer_id'] || $receipt['endpoint_ref'] !== $row['target_ref']
        || $receipt['action'] !== $row['kind'] || $receipt['correlation_id'] !== $row['idempotency_key'] || $receipt['module'] !== ($request['module'] ?? '')
        || $receipt['enabled'] !== ($request['enabled'] ?? null) || ($row['action_ref'] !== '' && $receipt['action_ref'] !== $row['action_ref'])) return ['outcome' => 'lost'];
    return ['outcome' => 'answered', 'state' => $receipt['state'], 'final' => $receipt['final'], 'reason' => $receipt['reason'], 'action_ref' => $receipt['action_ref'],
        'result' => array_intersect_key($receipt, array_flip(['progress', 'before', 'after', 'sent_at', 'completed_at']))];
}

/** A status with a meaning says that nothing was sent. Without one, a change may have been made. */
function mp_bd_action_not_answered(array $read): array
{
    $reason = $read['reason'] ?? '';
    $refused = $reason !== '' || in_array($read['error'], ['invalid_request', 'unauthorized', 'forbidden', 'not_found', 'conflict', 'rejected', 'rate_limited',
        'tenant_not_allowed', 'route_not_allowed', 'request_identity_invalid'], true);
    return $refused ? ['outcome' => 'refused', 'reason' => $reason === 'unrecognized' || $reason === '' ? 'not_accepted' : $reason] : ['outcome' => 'lost'];
}
