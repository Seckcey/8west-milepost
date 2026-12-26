<?php
declare(strict_types=1);
/** What the Gateway answers about changes at Bitdefender, by its contract, and a Gateway that keeps receipts and rules. */

function bd_test_time(int $ago = 0): string
{
    return gmdate('Y-m-d\TH:i:s\Z', time() - $ago);
}

/** A computer on which a module can be changed: all are on but the extras. Bitdefender never reports the last three, so nobody knows whether they are on. */
function bd_test_module_states(): array
{
    return array_replace(array_fill_keys(MP_BD_CONTROL_MODULES, 'enabled'), ['encryption' => 'disabled'],
        array_fill_keys(['patch_management', 'integrity_monitoring', 'container_protection'], 'unknown'));
}

/** A receipt. $set replaces keys of it. */
function bd_test_action(string $customer, string $endpoint, array $set = []): array
{
    $module = ($set['action'] ?? 'isolate') === 'set_module';
    $modules = bd_test_module_states();
    return $set + ['action_ref' => 'cac_' . str_repeat('a', 32), 'customer_id' => $customer, 'endpoint_ref' => $endpoint, 'action' => 'isolate', 'module' => '', 'enabled' => null,
        'state' => 'running', 'progress' => 'queued', 'reason' => '', 'final' => false, 'actor' => ['type' => 'milepost_user', 'id' => '1', 'role' => 'admin'], 'correlation_id' => '',
        'requested_at' => bd_test_time(5), 'sent_at' => bd_test_time(4), 'updated_at' => gmdate('Y-m-d\TH:i:s', time() - 1) . '.123456Z', 'completed_at' => null,
        'before' => ['isolated' => false, 'modules' => $module ? $modules : (object)[]], 'after' => null];
}

/** The same receipt after Bitdefender said what came of it. */
function bd_test_action_ended(array $action, string $state, string $reason = '', bool $isolated = true): array
{
    return ['state' => $state, 'progress' => '', 'reason' => $reason, 'final' => true, 'completed_at' => bd_test_time(),
        'after' => $state === 'succeeded' ? ['isolated' => $isolated, 'modules' => (object)[]] : null] + $action;
}

function bd_test_control(array $binding, string $endpoint, array $computer = [], array $can = []): array
{
    $computer += ['endpoint_ref' => $endpoint, 'name' => 'PC-10', 'operating_system' => 'Windows 11 Pro', 'windows' => true, 'server' => false, 'online' => 'online',
        'last_seen_at' => bd_test_time(120), 'isolated' => false];
    $can += ['isolate' => $computer['isolated'] === true ? 'already_so' : '', 'reconnect' => $computer['isolated'] === false ? 'already_so' : '',
        'set_module' => '', 'uninstall' => '', 'collect_logs' => ''];
    return ['binding' => $binding, 'source_mode' => 'live', 'observed_at' => bd_test_time(), 'computer' => $computer,
        'modules' => array_map(static fn(string $name): array => ['name' => $name, 'state' => bd_test_module_states()[$name], 'can_change' => !in_array($name, ['antimalware', 'content_control', 'antiphishing', 'traffic_scan', 'user_control', 'encryption',
            'patch_management', 'integrity_monitoring', 'container_protection'], true)], MP_BD_CONTROL_MODULES),
        'can' => $can, 'actions' => []];
}

/** A rule as Milepost makes them. $set replaces keys of it. */
function bd_test_rule(int $n, string $alert, array $customers, array $set = []): array
{
    return $set + ['rule_ref' => 'xr_' . sprintf('%032d', $n), 'ours' => true, 'name' => "Milepost: $alert", 'description' => 'Made by Milepost', 'active' => true, 'alert' => $alert,
        'target' => 'process', 'criteria' => [['field' => 'Alert.Name', 'relation' => 'is', 'values' => [$alert]],
            ['field' => 'Process.Parent.FullPathName', 'relation' => 'is', 'values' => [MP_BD_AGENT_PATH]]],
        'applies_to' => 'clients', 'customers' => $customers, 'other_companies' => 0, 'owner' => 'partner', 'owner_customer_id' => null];
}

function bd_test_rules(array $rules): array
{
    return ['source_mode' => 'live', 'observed_at' => bd_test_time(), 'agent_path' => MP_BD_AGENT_PATH, 'items' => $rules];
}

/** The configuration that switches all of it on. */
function bd_test_actions_config(): array
{
    return ['customer_actions_key_id' => 'changer', 'customer_actions_hmac_secret' => bin2hex(random_bytes(32)), 'customer_isolation_enabled' => true, 'customer_exclusions_enabled' => true];
}

/**
 * A Gateway for tests. $g is its state: computers [endpoint_ref => set for bd_test_control], actions [key => receipt], rules, asked, sent (the
 * bodies of changes), and what goes wrong: fail [route => [status, reason or null]], lose (the change happens, its answer gets lost).
 */
function bd_test_action_gateway(object $g): callable
{
    return static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($g): array {
        $path = (string)parse_url($url, PHP_URL_PATH);
        $key = '';
        foreach ($headers as $header) if (str_starts_with($header, 'X-8West-Key-Id: ')) $key = substr($header, 16);
        $refuse = static fn(int $status, ?string $reason): array => ['status' => $status, 'error' => '', 'body' => json_encode(['error' => ['message' => 'private text'] + ($reason === null ? [] : ['reason' => $reason])])];
        $ok = static fn(array $data, int $status = 200): array => ['status' => $status, 'error' => '', 'body' => json_encode($data)];
        $customer = preg_match('~/customers/([a-f0-9-]{36})/~', $path, $m) ? $m[1] : '';
        $route = match (true) {
            str_ends_with($path, '/control') => 'control', str_ends_with($path, '/client-actions') => 'act', str_contains($path, '/by-key/') => 'by-key',
            str_contains($path, '/client-actions/') => 'receipt', str_ends_with($path, '/remove') => 'remove',
            str_ends_with($path, '/exclusions') => $method === 'POST' ? 'add' : 'rules', default => 'other',
        };
        $g->asked[] = "$method $route";
        // Changes with their own key, questions with the read key.
        if ($route !== 'other' && $key !== ($method === 'POST' ? 'changer' : 'reader')) return $refuse(403, null);
        if (isset($g->fail[$route])) return $refuse(...$g->fail[$route]);
        $sent = $body === '' ? [] : json_decode($body, true);
        if ($method === 'POST') $g->sent[] = [$route => $sent];
        $lost = static fn(array $answer): array => ($g->lose ?? false) ? ['status' => 0, 'error' => 'timeout', 'body' => ''] : $answer;
        $binding = ['tenant' => '8west', 'customer_id' => $customer, 'company_ref' => 'cmp_' . sprintf('%032d', (int)substr($customer, 0, 8)), 'mapping_revision' => 1];
        $endpoint = preg_match('~/endpoints/(ep_[a-f0-9]{32})/~', $path, $m) ? $m[1] : '';
        // The opposite of one that is still open is always allowed, and ends it.
        $open = array_filter($g->actions, static fn(array $a): bool => $a['endpoint_ref'] === $endpoint && !$a['final']);
        $can = in_array('isolate', array_column($open, 'action'), true) ? ['reconnect' => '', 'isolate' => 'in_progress'] : [];
        if ($route === 'control') return isset($g->computers[$endpoint]) ? $ok(bd_test_control($binding, $endpoint, $g->computers[$endpoint], $can)) : $refuse(404, 'computer_not_listed');
        if ($route === 'act') {
            foreach ($open as $key => $other) if ([$other['action'], $sent['action']] === ['isolate', 'reconnect'] || [$other['action'], $sent['action']] === ['reconnect', 'isolate']) {
                $g->actions[$key] = bd_test_action_ended($other, 'unknown', 'superseded');
            }
            $receipt = bd_test_action($customer, $endpoint, ['action_ref' => 'cac_' . sprintf('%032d', count($g->actions) + 1), 'action' => $sent['action'], 'module' => $sent['module'],
                'enabled' => $sent['enabled'], 'correlation_id' => $sent['correlation_id'], 'actor' => $sent['actor']] + ($g->next ?? []));
            $g->actions[$sent['idempotency_key']] = $receipt;
            return $lost($ok(['action' => $receipt, 'duplicate' => false], 202));
        }
        if ($route === 'by-key') return isset($g->actions[basename($path)]) ? $ok(['action' => $g->actions[basename($path)]]) : $refuse(404, 'action_not_found');
        if ($route === 'receipt') {
            foreach ($g->actions as $receipt) if ($receipt['action_ref'] === basename($path)) return $ok(['action' => $receipt]);
            return $refuse(404, 'action_not_found');
        }
        if ($route === 'rules') return $ok(bd_test_rules(array_values($g->rules)));
        if ($route === 'add') {
            $rule = bd_test_rule(count($g->rules) + 1, $sent['alert'], $sent['customers']);
            if ($g->hidden ?? false) return $lost($ok(['state' => 'unknown', 'created' => false, 'rule' => null], 202));
            if (!($g->created ?? true)) return $ok(['state' => 'succeeded', 'created' => false, 'rule' => $rule]);
            $g->rules[$rule['rule_ref']] = $rule;
            return $lost($ok(['state' => 'succeeded', 'created' => true, 'rule' => $rule], 201));
        }
        if ($route === 'remove') {
            $ref = basename(dirname($path));
            if (!isset($g->rules[$ref])) return $refuse(404, 'exclusion_not_listed');
            unset($g->rules[$ref]);
            return $lost($ok(['state' => 'succeeded', 'removed' => true]));
        }
        return $refuse(404, null);
    };
}
