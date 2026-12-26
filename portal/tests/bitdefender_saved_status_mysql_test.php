<?php
/** Saved Bitdefender answers: what is stored, when it still counts, who may refresh it, and the list built from it. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['8west'], 'deploy_enabled' => true, 'deploy_key_id' => 'deployer', 'deploy_hmac_secret' => bin2hex(random_bytes(32)),
    'customer_provisioning_enabled' => true, 'customer_provisioning_key_id' => 'maker', 'customer_provisioning_hmac_secret' => bin2hex(random_bytes(32)),
    'customer_auto_provision_enabled' => true];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql'] as $migration) {
    mp_test_execute_sql_file($pdo, mp_test_migration($migration));
}
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');   // as in production
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$ref = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(1)]);
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=2')->execute([$customer(2)]);
$pdo->prepare("INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(3,1,'Three',?),(4,1,'Four',NULL)")->execute([$customer(3)]);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_saved_status.php";
$raw = cfg('security_gateway');
$source = mp_bd_saved_source('8west', $raw);
tenant_bind(1);
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);

/* ── Before the migration ran ── */
ft_same([], mp_bd_saved_read($pdo, $source, null, ['computers']), 'without the tables nothing is saved');
mp_bd_saved_forget($pdo, 1);
mp_bd_saved_ask_again($pdo, 1, ['packages']);
require_once "$app/lib/bitdefender_saved_refresh.php";
$never = static function (): array { throw new LogicException('Bitdefender was asked'); };
ft_same('off', mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'computers', 0, $never)['result'], 'without the tables nothing is refreshed');

$migration = mp_test_migration('2026-12-23_bitdefender_saved_status.sql');
mp_test_execute_sql_file($pdo, $migration);
mp_test_execute_sql_file($pdo, $migration);
$keys = $pdo->query("SELECT CONSTRAINT_NAME, DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=DATABASE()
    AND TABLE_NAME LIKE 'bitdefender_saved_%' ORDER BY CONSTRAINT_NAME")->fetchAll(PDO::FETCH_KEY_PAIR);
ft_same(['fk_bd_saved_software_agent' => 'CASCADE', 'fk_bd_saved_software_tenant' => 'CASCADE', 'fk_bd_saved_status_client' => 'CASCADE',
    'fk_bd_saved_status_tenant' => 'CASCADE'], $keys, 'the migration runs twice; everything saved goes with its owner');

/* ── A Gateway that answers from this state and counts what it is asked ── */
$modules = array_fill_keys(['antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense', 'firewall', 'content_control', 'device_control', 'edr_sensor'], 'enabled');
$computer = static fn(int $n, string $name, array $over = []): array => array_replace(['tenant_id' => '8west', 'provider' => 'bitdefender',
    'endpoint_ref' => $ref($n), 'name' => $name, 'fqdn' => strtolower($name) . '.example.invalid', 'machine_type' => 'computer',
    'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current',
    'policy' => ['state' => 'applied', 'name' => 'Private policy name'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => $modules,
    'license_state' => 'active', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no']], $over);
$g = (object)['computers' => [1 => [$computer(1, 'PC-1')], 3 => []], 'mapped' => [1 => 1, 3 => 3], 'fail' => [], 'mode' => 'live', 'account' => [], 'asked' => [], 'during' => null, 'old' => false, 'direct' => true, 'synced' => null];
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($g, $customer, $company, $modules): array {
    $route = basename($url);
    $about = preg_match('~/customers/0*(\d+)-~', $url, $m) ? (int)$m[1] : 0;
    $g->asked[] = "$method $about $route";
    $g->timeout = $timeout;
    if ($g->during !== null) { $during = $g->during; $g->during = null; $during(); }
    $refuse = static fn(int $status, ?string $reason): array => ['status' => $status, 'error' => '',
        'body' => json_encode(['error' => ['message' => 'refused'] + ($reason === null || $g->old ? [] : ['reason' => $reason])])];
    if (isset($g->fail[$route])) return is_array($g->fail[$route]) ? $refuse(...$g->fail[$route]) : ['status' => 200, 'error' => '', 'body' => $g->fail[$route]];
    $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data)];
    $now = gmdate('Y-m-d\TH:i:s\Z');
    if ($route === 'summary') {
        $complete = ['state' => 'complete'];
        return $ok(['tenant_id' => '8west', 'provider' => 'bitdefender', 'configured' => true, 'enabled' => true, 'endpoint_status' => $complete, 'incident_status' => $complete,
            'usage_status' => $complete, 'last_source_mode' => $g->mode, 'sync_health' => ['scheduler_enabled' => true, 'in_progress' => false, 'consecutive_failures' => 0,
                'stale_after_seconds' => 3600, 'last_success_at' => $g->synced ?? $now], 'license_evidence' => ['state' => 'unknown', 'edr_available' => 'unknown', 'mdr_service_state' => 'unknown',
                'mdr_company_enrollment_state' => 'unknown'], 'usage_by_product' => (object)[], 'usage_month' => '', 'endpoint_count' => 0, 'agent_current_count' => 0,
            'attention_count' => 0, 'stale_count' => 0, 'active_incident_count' => 0, 'secure_plan_usage' => 0, 'minimum_endpoint_commitment' => 0]);
    }
    if ($route === 'endpoints' && $about === 0) return $ok(['items' => $g->account, 'count' => count($g->account), 'limit' => 500]);
    if ($route === 'customer-companies') {
        $companies = $bindings = [];
        foreach ($g->mapped as $client => $n) {
            $companies[] = ['company_ref' => $company($n), 'display_name' => "Company $n", 'verified_at' => $now, 'available' => true];
            $bindings[] = ['customer_id' => $customer($client), 'company_ref' => $company($n), 'mapping_revision' => 1, 'created_at' => $now];
        }
        return $ok(['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => $now], 'companies' => $companies, 'bindings' => $bindings]);
    }
    if ($route === 'provisions' || str_starts_with($route, 'provisions?')) return $ok(['operations' => [['operation_ref' => 'op_' . str_repeat('b', 32), 'customer_id' => $customer($about),
        'kind' => 'package', 'name' => 'Made', 'state' => 'succeeded', 'created_at' => $now, 'updated_at' => $now]]]);
    if ($route === 'status-computers' && ($g->old || !$g->direct)) return $refuse(404, null);
    if (!isset($g->mapped[$about])) return $refuse(409, 'not_mapped');
    $binding = ['tenant' => '8west', 'customer_id' => $customer($about), 'company_ref' => $company($g->mapped[$about]), 'mapping_revision' => 1];
    $package = ['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Sample', 'description' => 'Fixture', 'platform' => 'windows', 'modules' => $modules,
        'removes_competitors' => 'unknown', 'warnings' => [], 'facts_hash' => str_repeat('c', 64), 'observed_at' => $now];
    return match ($route) {
        'endpoints', 'status-computers' => $ok(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => $now, 'items' => array_map(static fn(array $c): array => $c + ['observed_at' => $now], $g->computers[$about] ?? [])]),
        'packages' => $ok(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => $now, 'items' => [$package]]),
        'subscription' => $ok(['binding' => $binding, 'source_mode' => 'live', 'subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => $now], 'changeable_to' => ['mspSecure']]),
    };
};
$refresh = static fn(int $scope, string $kind, int $minAge = 0): string => mp_bd_saved_refresh($pdo, '8west', $raw, $scope, $kind, $minAge, $transport)['result'];
$background = static fn(int $scope, string $kind): string => mp_bd_saved_refresh($pdo, '8west', $raw, $scope, $kind, null, $transport)['result'];
$read = static fn(int $scope, string $kind, ?int $now = null): ?array => mp_bd_saved_read($pdo, $source, $scope > 0 ? [$scope] : [], [$kind], $now)[$scope][$kind] ?? null;
$age = static function (int $seconds) use ($pdo): void { $pdo->exec("UPDATE bitdefender_saved_status SET checked_at = checked_at - INTERVAL $seconds SECOND, attempted_at = attempted_at - INTERVAL $seconds SECOND, due_at = due_at - INTERVAL $seconds SECOND"); };

/* ── Every kind: what is kept, and what is not ── */
foreach (MP_BD_SAVED_KINDS as $kind => [$aboutClient]) {
    if (in_array($kind, ['account_packages', 'incidents', 'detections'], true)) continue;   // the last two: bitdefender_threats_mysql_test.php, bitdefender_events_mysql_test.php
    ft_same('saved', $refresh($aboutClient ? 1 : 0, $kind), "$kind is saved");
    $answer = $read($aboutClient ? 1 : 0, $kind);
    ft_same(['ok', 'current'], [$answer['state'], $answer['level']], "$kind can be read again");
    ft_check(is_array($answer['payload']) && $answer['payload'] !== [] || $kind === 'account_computers', "$kind has its answer");
}
$stored = implode("\n", $pdo->query('SELECT payload FROM bitdefender_saved_status')->fetchAll(PDO::FETCH_COLUMN));
foreach (['Private policy name', str_repeat('c', 64), 'facts_hash', 'http'] as $private) ft_check(!str_contains($stored, $private), "$private is not stored");
ft_same(['8.test', $modules], [$read(1, 'computers')['payload'][0]['security_agent']['product_version'], $read(1, 'computers')['payload'][0]['modules']], 'what names a part that is still off');
ft_same($company(1), $read(1, 'computers')['company_ref'], 'an answer remembers whose company it is about');
ft_same('PC-1', $read(1, 'computers')['payload'][0]['name'], 'the computer is there');
ft_same(['GET'], array_values(array_unique(array_map(static fn(string $asked): string => strtok($asked, ' '), $g->asked))), 'a refresh only ever reads');
ft_same(90, $g->timeout, 'background work may wait as long as the Gateway');
try { mp_bd_saved_begin($pdo, $source, 0, 'computers'); ft_check(false, 'a client question about the account'); } catch (InvalidArgumentException) {}
$link = mp_bd_saved_begin($pdo, $source, 1, 'packages');
mp_bd_saved_finish($pdo, $link, ['state' => 'ok', 'data' => [['name' => 'x', 'installation_link' => 'https://private.example.invalid/']]]);
ft_same(['ok', 'unavailable'], [$read(1, 'packages')['state'], $read(1, 'packages')['failure_code']], 'an answer that carries a link is refused whole, and the earlier one stays');

/* ── The cheaper question about one client's computers, and a Gateway that does not know it ── */
$names = static fn(): array => array_column($read(1, 'computers')['payload'], 'name');
$counted = static function () use ($pdo, $raw, $transport, $g): array {
    $g->asked = [];
    return [mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'computers', 0, $transport, companies: ['payload' => ['companies' => range(1, 9), 'bindings' => array_fill_keys([$GLOBALS['customer'](1)], [])]]), $g->asked];
};
ft_same([['result' => 'saved', 'calls' => 3], ['GET 1 status-computers']], $counted(), 'the company\'s own record, the list and one computer');
ft_same(['PC-1'], $names(), 'the computer is saved');
foreach ([[false, false], [true, true]] as [$g->old, $g->direct]) {
    $pdo->exec("UPDATE bitdefender_saved_status SET payload = NULL WHERE kind='computers'");
    ft_same([['result' => 'saved', 'calls' => 14], ['GET 1 status-computers', 'GET 1 endpoints']], $counted(), 'an older Gateway is asked the way it knows, and that costs the whole company list');
    ft_same(['PC-1'], $names(), 'with the same answer');
}
[$g->old, $g->direct] = [false, true];
$g->fail = ['status-computers' => [409, 'busy']];
ft_same([['result' => 'failed', 'calls' => 2], ['GET 1 status-computers']], $counted(), 'a refusal is not asked again the dearer way');
$g->fail = ['status-computers' => [404, 'not_mapped']];
ft_same([['result' => 'saved', 'calls' => 2], ['GET 1 status-computers']], $counted(), 'nor is an answer');
ft_same('not_connected', $read(1, 'computers')['state'], 'which here says not connected');
$g->fail = [];
$refresh(1, 'computers');

/* ── A failure never touches the answer or its time ── */
$before = $read(1, 'computers');
$waits = [];
foreach ([[409, 'busy'], [502, 'provider_timeout'], [500, null], [409, 'authorization_changed']] as $n => $failure) {
    $g->fail = ['status-computers' => $failure];
    $pdo->exec("UPDATE bitdefender_saved_status SET due_at = NULL WHERE scope_id=1 AND kind='computers'");
    ft_same('failed', $background(1, 'computers'), 'a refused read is a failure');
    $after = $read(1, 'computers');
    ft_same([$before['payload'], $before['checked_at'], 'ok'], [$after['payload'], $after['checked_at'], $after['state']], 'the answer and its time stay');
    ft_same(['busy', 'slow', 'unavailable', 'changed'][$n], $after['failure_code'], 'the failure is told apart');
    $waits[] = (int)$one('SELECT TIMESTAMPDIFF(SECOND, attempted_at, due_at) FROM bitdefender_saved_status WHERE scope_id=1 AND kind=\'computers\'');
}
ft_check(max(array_map(static fn(int $a, int $b): int => abs($a - $b), $waits, [300, 600, 1200, 1800])) <= 2, 'the wait after a failure grows to half an hour: ' . implode(' ', $waits));
$g->fail = ['status-computers' => '{"not":"an answer"}'];
ft_same('failed', $refresh(1, 'computers'), 'a body that is no answer is a failure');
$g->fail = [];
ft_same('saved', $refresh(1, 'computers'), 'it recovers');
ft_same([null, ''], [$read(1, 'computers')['failed_at'], $read(1, 'computers')['failure_code']], 'an answer ends the failure');
// A new client with many computers: nobody knows yet that a visit is too short for it.
$turn = static fn(): ?string => $one("SELECT due_at FROM bitdefender_saved_status WHERE scope_id=1 AND kind='computers'");
$open = static function () use ($pdo, $raw, $transport): array {
    $told = mp_bd_saved_visit($pdo, '8west', $raw, 'computers', 1, false, $transport);
    return [$told['result'], $told['failure']];
};
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE scope_id=1 AND kind='computers'");
$g->fail = ['status-computers' => [502, 'provider_timeout']];
foreach (['the first visit', 'the next one'] as $visit) {
    ft_same(['failed', 'slow'], $open(), "$visit runs out of time");
    ft_same([null, [1, 'computers']], [$turn(), mp_bd_saved_due($pdo, '8west', $raw, time())[0]], 'the background check, which has more time, takes it first');
    $age(200);
}
ft_same('failed', $background(1, 'computers'), 'should that fail as well');
$next = strtotime($turn() . ' UTC') - time();
ft_check($next > 290 && $next <= 300, "it waits for the first time only: $next");
$later = $turn();
foreach ([[502, 'provider_timeout'], [409, 'busy']] as $g->fail['status-computers']) {
    $pdo->exec("UPDATE bitdefender_saved_status SET attempted_at = attempted_at - INTERVAL 200 SECOND WHERE kind='computers'");
    ft_same(['failed', $later], [$open()[0], $turn()], 'and people who open the page meanwhile do not put it off');
}
$g->fail = [];
ft_same('recent', $background(1, 'computers'), 'nor does it come before its time');
ft_same('saved', $refresh(1, 'computers'), 'a visit that gets an answer ends all that');

/* ── Not connected is an answer ── */
unset($g->mapped[3]);
ft_same('saved', $refresh(3, 'computers'), 'not connected is saved');
ft_same(['not_connected', null], [$read(3, 'computers')['state'], $read(3, 'computers')['payload']], 'as such');
$g->old = true;
ft_same('saved', $refresh(3, 'computers'), 'an older Gateway gives no reason: the company list decides');
ft_same('not_connected', $read(3, 'computers')['state'], 'and says not connected');
$g->fail = ['endpoints' => [409, null], 'customer-companies' => [500, null]];
ft_same('failed', $refresh(1, 'computers'), 'without the list an unexplained refusal is only a failure');
[$g->fail, $g->old, $g->mapped] = [[], false, [1 => 1, 3 => 3]];
ft_same('saved', $refresh(1, 'computers'), 'client 1 again');

/* ── When a saved answer no longer counts ── */
$checked = $read(1, 'computers')['checked_at'];
foreach ([[3540, 'current'], [3660, 'late'], [86400, 'late'], [90000, 'expired'], [-60, 'expired']] as [$later, $level]) {
    ft_same($level, $read(1, 'computers', $checked + $later)['level'], "after $later seconds");
}
$checked = $read(1, 'plan')['checked_at'];
foreach ([[43200, 'current'], [43260, 'late'], [90000, 'expired']] as [$later, $level]) {
    ft_same($level, $read(1, 'plan', $checked + $later)['level'], "asked every six hours: $later seconds are $level");
}
ft_same('none', mp_bd_saved_read($pdo, mp_bd_saved_source('8west', ['base_url' => 'https://other.example.invalid']), [1], ['computers'])[1]['computers']['level'], 'another Gateway');
$pdo->exec("UPDATE bitdefender_saved_status SET payload = REPLACE(payload, '\"v\":1', '\"v\":0') WHERE kind='packages'");
ft_same('none', $read(1, 'packages')['level'], 'another stored shape');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(9)]);
$answer = $read(1, 'computers');
ft_same(['none', null, null], [$answer['level'], $answer['payload'], $answer['checked_at']], 'the client got another customer identity');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(1)]);
$age(120);
$g->mapped[1] = 7;
$refresh(0, 'companies');
ft_same('none', $read(1, 'computers')['level'], 'a newer company list names another company');
unset($g->mapped[1]);
$refresh(0, 'companies');
ft_same('none', $read(1, 'computers')['level'], 'a newer company list names none');
$g->mapped[1] = 1;
$refresh(0, 'companies');
ft_same('current', $read(1, 'computers')['level'], 'the same company: it counts');
tenant_unbind();
tenant_scope(2, static function () use ($pdo, $source): void {
    ft_same([], mp_bd_saved_read($pdo, $source, null, ['computers', 'summary']), 'another tenant sees nothing');
    ft_same([], mp_bd_saved_read($pdo, $source, [1], ['computers']), 'nor by asking for the client');
    ft_same(['skip' => 'no_client'], mp_bd_saved_begin($pdo, $source, 1, 'computers'), 'nor may it refresh the client');
    mp_bd_saved_forget($pdo, 1);
    mp_bd_saved_ask_again($pdo, 1, ['computers']);
});
tenant_bind(1);
ft_same('current', $read(1, 'computers')['level'], 'nor can it delete anything');
ft_same('recent', $refresh(1, 'computers', 3600), 'nor have it asked again');

/* ── One refresh at a time ── */
$g->asked = [];
$g->during = static function () use ($refresh): void { ft_same('running', $refresh(1, 'computers'), 'a second visit joins the running refresh'); };
ft_same('saved', $refresh(1, 'computers'), 'the first one finishes');
ft_same(1, count($g->asked), 'the Gateway was asked once');
ft_same('recent', $refresh(1, 'computers', 120), 'a new answer is not asked again');
ft_same('no_client', $refresh(4, 'computers'), 'a client without a customer identity has nothing to ask');
ft_same('no_client', $refresh(2, 'computers'), 'another tenant\'s client is not ours');
$g->during = static function () use ($pdo, $customer): void { $pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(8)]); };
ft_same('dropped', $refresh(1, 'computers'), 'the customer identity changed during the read');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(1)]);
ft_same('none', $read(1, 'computers')['level'], 'nothing of either answer is left');
$g->during = static function () use ($pdo): void { mp_bd_saved_forget($pdo, 1); };
ft_same('dropped', $refresh(1, 'computers'), 'the connection changed during the read');
ft_same(null, $read(1, 'computers'), 'nothing is saved');
// Something was created or changed for the client: its answers stay, but nobody waits before asking again.
$refresh(1, 'packages');
$answer = $read(1, 'packages');
ft_same('recent', $refresh(1, 'packages', 120), 'asked a moment ago');
$g->during = static function () use ($pdo): void { mp_bd_saved_ask_again($pdo, 1, ['creations', 'packages']); };
ft_same('dropped', $refresh(1, 'packages'), 'an answer from before the change is not kept');
ft_same($answer, $read(1, 'packages'), 'the earlier one stays, with its time');
ft_same('saved', $refresh(1, 'packages', 120), 'and it is asked again at once');
$dead = mp_bd_saved_begin($pdo, $source, 1, 'computers');
ft_same('running', $refresh(1, 'computers'), 'a refresh whose process died still holds its question');
$pdo->exec("UPDATE bitdefender_saved_status SET refresh_started_at = refresh_started_at - INTERVAL 121 SECOND WHERE scope_id=1");
ft_same('saved', $refresh(1, 'computers'), 'for two minutes');
ft_same(false, mp_bd_saved_finish($pdo, $dead, ['failure' => 'busy']), 'the first owner comes too late');
ft_same('', $read(1, 'computers')['failure_code'], 'and changes nothing');

/* ── The background pass ── */
$pdo->exec('DELETE FROM bitdefender_saved_status');
$g->mapped = [1 => 1];
$g->asked = [];
[$clock, $slept] = [0, 0];
$tick = static function () use (&$clock): int { return $clock; };
$sleep = static function (int $ns) use (&$clock, &$slept): void { $clock += $ns; $slept += $ns; };
$total = mp_bd_saved_pass($pdo, '8west', $raw, 3600 * 1_000_000_000, $transport, $tick, $sleep);
ft_same(0, $total['left'], 'everything was asked');
ft_same(['not_connected', 'not_connected', 'not_connected'], array_map(static fn(string $kind): string => $read(3, $kind)['state'], ['computers', 'packages', 'plan']), 'client 3 is not connected');
ft_same([], array_values(array_filter($g->asked, static fn(string $asked): bool => preg_match('/ 3 (status-computers|endpoints|packages|subscription)$/', $asked) === 1)), 'the company list had said so already');
ft_same($read(0, 'companies')['checked_at'], $read(3, 'computers')['checked_at'], 'and gives the time');
ft_check($total['calls'] > 0 && $slept / 1e9 >= ($total['calls'] - 12) / 3, "{$total['calls']} calls were spread over " . round($slept / 1e9) . ' seconds');
$g->asked = [];
ft_same(0, mp_bd_saved_pass($pdo, '8west', $raw, 3600 * 1_000_000_000, $transport, $tick, $sleep)['calls'], 'nothing is due yet');
ft_same([], $g->asked, 'nothing was asked');
// While it reads one client, someone opens the page of another that is due as well.
$g->mapped[3] = 3;
$refresh(0, 'companies');
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL 5 MINUTE WHERE kind='computers'");
$g->asked = [];
$g->during = static function () use ($refresh): void { ft_same('saved', $refresh(3, 'computers'), 'a visit reads client 3'); };
$total = mp_bd_saved_pass($pdo, '8west', $raw, $clock + 3600 * 1_000_000_000, $transport, $tick, $sleep);
ft_same(['GET 1 status-computers', 'GET 3 status-computers'], $g->asked, 'the pass does not ask that again');
ft_same([1, 1], [$total['saved'], $total['skipped']], 'and says so');
unset($g->mapped[3]);
$refresh(0, 'companies');
$refresh(3, 'computers');
$g->asked = [];
// A question that ran out of time may have cost as many calls as fit into that time.
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL IF(scope_id=1, 9, 5) MINUTE WHERE kind='computers' OR (scope_id=0 AND kind='companies')");
$g->fail = ['status-computers' => [502, 'provider_timeout']];
$g->during = static function () use (&$clock): void { $clock += 84 * 1_000_000_000; };
$slept = 0;
$total = mp_bd_saved_pass($pdo, '8west', $raw, $clock + 3600 * 1_000_000_000, $transport, $tick, $sleep);
ft_check($total['failed'] === 1 && $total['calls'] >= 467 && $total['calls'] <= 475, "84 seconds without an answer count as the most calls that fit: {$total['calls']}");
ft_check($slept / 1e9 >= 71, 'so the next question waits: ' . round($slept / 1e9) . ' seconds');
// One that is refused at once cannot have cost more than that moment allows, whatever it asks for when it works.
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL 5 MINUTE WHERE scope_id=1 AND kind='packages'");
$g->fail = ['packages' => [502, 'provider_unavailable']];
$g->during = static function () use (&$clock): void { $clock += 300_000_000; };
ft_same(['failed' => 1, 'calls' => 2], array_intersect_key(mp_bd_saved_pass($pdo, '8west', $raw, $clock + 3600 * 1_000_000_000, $transport, $tick, $sleep), ['failed' => 1, 'calls' => 1]), 'refused after 0.3 seconds');
$g->fail = [];
$refresh(1, 'packages');
$refresh(1, 'computers');
$g->asked = [];
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL 5 MINUTE WHERE scope_id=1 AND kind='packages'");
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL 9 MINUTE WHERE scope_id=1 AND kind='computers'");
ft_same([[1, 'computers'], [1, 'packages']], mp_bd_saved_due($pdo, '8west', $raw, time()), 'the longest overdue comes first');
ft_same(['saved' => 0, 'left' => 2], array_intersect_key(mp_bd_saved_pass($pdo, '8west', $raw, $clock + 20 * 1_000_000_000, $transport, $tick, $sleep), ['left' => 1, 'saved' => 1]), 'too little time is left for a question');
ft_same([], $g->asked, 'so it is not begun');
// What nobody asked yet does not push aside what is long overdue; what someone waits for does.
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE scope_id=1 AND kind='plan'");
$due = static fn(int $overdue): array => (static function () use ($pdo, $raw, $overdue): array {
    $pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL $overdue SECOND WHERE scope_id=1 AND kind='computers'");
    return array_column(mp_bd_saved_due($pdo, '8west', $raw, time()), 1);
})();
ft_same([['plan', 'computers', 'packages'], ['computers', 'plan', 'packages']], [$due(600), $due(1200)], 'a plan nobody asked for yet waits behind computers that are 15 minutes overdue');
$refresh(1, 'plan');
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL IF(kind='plan', 90, 30) MINUTE WHERE scope_id=1 AND kind IN ('plan', 'packages')");
ft_same([['plan', 'packages', 'computers'], ['computers', 'plan', 'packages']], [$due(600), $due(1200)], 'so does one that was asked before, however long it is overdue');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE scope_id=1 AND kind IN ('plan', 'packages', 'creations')");
ft_same(['creations', 'packages', 'plan', 'computers'], $due(0), 'of a new client, what costs no call comes first');
foreach (['packages', 'creations'] as $kind) $refresh(1, $kind);
mp_bd_saved_ask_again($pdo, 1, ['packages']);
ft_same(['packages', 'computers', 'plan'], $due(1200), 'something that just changed comes first');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE scope_id=1 AND kind='computers'");
ft_same(['computers', 'packages', 'plan'], $due(0), 'as do computers nobody asked about yet');
$refresh(1, 'plan');
$refresh(1, 'packages');

/* ── A question that takes longer than a person waits ── */
$few = $g->computers[1];
$g->computers[1] = array_map(static fn(int $n): array => $computer($n, "PC-$n"), range(100, 199));
ft_same('saved', $refresh(1, 'computers'), 'a client with 100 computers');
$visit = static function (bool $now = false) use ($pdo, $raw, $transport, $g): array {
    $g->asked = [];
    return [mp_bd_saved_visit($pdo, '8west', $raw, 'computers', 1, $now, $transport)['result'], array_values(array_filter($g->asked, static fn(string $asked): bool => !str_contains($asked, ' 0 ')))];
};
ft_same(['recent', []], $visit(true), 'was read a moment ago');
$age(200);
$before = $read(1, 'computers');
ft_same(['queued', []], $visit(), 'a visit leaves it to the background check');
ft_same(['queued', []], $visit(true), 'Check now too');
ft_same([$before, [1, 'computers']], [$read(1, 'computers'), mp_bd_saved_due($pdo, '8west', $raw, time())[0]], 'which takes it first; the answer and its time stay');
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() + INTERVAL 1 HOUR WHERE NOT (scope_id=1 AND kind='computers')");
$pass = static fn(int $seconds): array => array_intersect_key(mp_bd_saved_pass($pdo, '8west', $raw, $clock + $seconds * 1_000_000_000, $transport, $tick, $sleep), ['saved' => 1, 'left' => 1]);
ft_same(['saved' => 0, 'left' => 1], $pass(30), 'and does not begin it when it could not finish');
$g->during = static function () use ($visit): void { ft_same(['running', []], $visit(true), 'while it runs, a visit waits for it'); };
ft_same(['saved' => 1, 'left' => 0], $pass(40), 'but when it can');
$g->computers[1] = $few;
$refresh(1, 'computers');
$age(200);
ft_same(['saved', ['GET 1 status-computers']], $visit(), 'a client with one computer is read at once');
$age(200);
$g->fail = ['status-computers' => [409, 'busy']];
ft_same('failed', $visit()[0], 'what the visit was about failed, whatever the account answered');
ft_same(['failed', []], $visit(), 'whoever comes a moment later hears the same, not that the results are new');
$g->fail = [];
$refresh(1, 'computers');
// Which failures a tab tells: those of the answers it shows.
$tell = static function (string $tab, int $client) use ($pdo, $raw, $transport, $age): array {
    $age(200);
    $told = mp_bd_saved_visit($pdo, '8west', $raw, $tab, $client, false, $transport);
    return [$told['result'], $told['failure']];
};
$g->fail = ['endpoints' => [500, null], 'customer-companies' => [409, 'busy']];
ft_same(['saved', ''], $tell('computers', 1), 'a connected client has its own list');
ft_same(['failed', 'unavailable'], $tell('computers', 3), 'one that is not connected is shown from the account\'s list');
ft_same(['failed', 'busy'], $tell('setup', 1), 'Client setup shows the company list beside the plan and the creations');
$g->fail = [];
ft_same(['saved', ''], $tell('setup', 1), 'and says so when all three are there');
ft_same(['saved', ''], $tell('computers', 3), 'as here');
$age(200);
$told = mp_bd_saved_visit($pdo, '8west', ['customer_companies_enabled' => false] + $raw, 'computers', 1, false, $transport);
ft_same('saved', $told['result'], 'while client connections are switched off the account\'s list is what the page shows');
$g->during = static function () use ($pdo): void { mp_bd_saved_ask_again($pdo, 1, ['packages']); };
ft_same(['queued', ''], $tell('products', 1), 'an answer that something changed under: the background check takes it first');
ft_same(['no_client', ''], $tell('products', 4), 'a client that Bitdefender cannot know yet');
$refresh(1, 'packages');
$pdo->exec('UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() + INTERVAL 1 HOUR');
// A package question walks the whole company list. With 100 companies that is too much to wait for as well.
$mapped = $g->mapped;
$g->mapped = array_combine(range(1, 100), range(1, 100));
$refresh(0, 'companies');
$age(200);
$g->asked = [];
ft_same(['queued', []], [mp_bd_saved_visit($pdo, '8west', $raw, 'products', 1, true, $transport)['result'], $g->asked], 'packages with 100 companies');
// The background check had no answer for them either and waits for its next try. A visit does not hurry it, and promises nothing.
$g->fail = ['packages' => [502, 'provider_timeout']];
ft_same('failed', $background(1, 'packages'), 'the background check runs out of time as well');
$g->fail = [];
$age(200);
$next = $one("SELECT due_at FROM bitdefender_saved_status WHERE scope_id=1 AND kind='packages'");
$g->asked = [];
$told = mp_bd_saved_visit($pdo, '8west', $raw, 'products', 1, true, $transport);
ft_same(['failed', 'slow', []], [$told['result'], $told['failure'], $g->asked], 'so a visit tells the failure');
ft_same($next, $one("SELECT due_at FROM bitdefender_saved_status WHERE scope_id=1 AND kind='packages'"), 'and the next try stays where it is');
// On Client setup the plan and the company list take as long. What was created is known at once.
ft_same(['partly', ['GET 1 provisions?rejection_detail=1']], [mp_bd_saved_visit($pdo, '8west', $raw, 'setup', 1, false, $transport)['result'], $g->asked], 'one part is new, the rest is left to the background check');
$g->mapped = $mapped;
$refresh(0, 'companies');
ft_same('saved', mp_bd_saved_visit($pdo, '8west', $raw, 'products', 1, true, $transport)['result'], 'and with two');
// Milepost's own time limit can end a question before the Gateway does. That is no lost connection: it takes longer than a visit may.
$cut = static function (int $milliseconds) use ($pdo, $raw, $refresh, $read, $one): array {
    $refresh(1, 'packages');
    $lost = static function () use ($milliseconds): array { usleep($milliseconds * 1000); return ['status' => 0, 'body' => '', 'error' => 'transport_error']; };
    ft_same('failed', mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'packages', 0, $lost, 1)['result'], 'no answer');
    return [$read(1, 'packages')['failure_code'], $one("SELECT due_at FROM bitdefender_saved_status WHERE scope_id=1 AND kind='packages'") === null];
};
ft_same([['slow', true], ['unavailable', false]], [$cut(1050), $cut(0)], 'only what took too long is what the background check takes first');
foreach (['packages', 'plan'] as $kind) $refresh(1, $kind);
// A company list that is no longer current says nothing about who is connected, but still what a question costs.
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at = checked_at - INTERVAL 1 HOUR WHERE kind='companies'");
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE scope_id=3 AND kind='packages'");
$g->asked = [];
$total = mp_bd_saved_pass($pdo, '8west', $raw, $clock + 3600 * 1_000_000_000, $transport, $tick, $sleep);
ft_same([mp_bd_saved_calls('packages', count($read(0, 'companies')['payload']['companies']), 0), true], [$total['calls'], in_array('GET 3 packages', $g->asked, true)], 'an old company list');
$refresh(0, 'companies');

$off = ['deploy_enabled' => false, 'customer_provisioning_enabled' => false] + $raw;
ft_same(['off', 'off', 'off'], array_map(static fn(string $kind): string => mp_bd_saved_refresh($pdo, '8west', $off, 1, $kind, 0, $never)['result'], ['packages', 'plan', 'creations']), 'what is switched off is not asked');
ft_same('off', mp_bd_saved_refresh($pdo, 'stranger', $raw, 1, 'computers', 0, $never)['result'], 'nor for a tenant that is not on the list');

/* ── Software facts: the same as reading every whole inventory ── */
require_once "$app/lib/bitdefender_saved_computers.php";
$pdo->exec('DELETE FROM agents WHERE id=1');
$put = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at)
    VALUES(?,?,?,UUID(),?,?,'Windows 11','1.32.0',JSON_ARRAY('bitdefender_install','powershell_jobs'),UTC_TIMESTAMP())");
$agent = static function (int $id, ?int $client, string $name, ?string $inventory = null) use ($pdo, $put): void {
    $put->execute([$id, $client === 2 ? 2 : 1, $client, hash('sha256', "$id"), $name]);
    if ($inventory !== null) $pdo->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) VALUES(?,?,UTC_TIMESTAMP() - INTERVAL 1 HOUR)')->execute([$id, $inventory]);
};
$software = static fn(string ...$names): string => json_encode(['software' => array_map(static fn(string $n): array => ['name' => $n], $names), 'private' => 'Secret licence text']);
$agent(10, 1, 'PC-1', $software('Bitdefender Endpoint Security Tools', 'Private Tool'));
$agent(11, 1, 'PC-2', $software('Sophos Endpoint Agent', 'Bitdefender Total Security'));
$agent(12, 1, 'PC-3', $software());
$agent(13, 1, 'PC-4', '{"private":"no list"}');
$agent(14, 1, 'PC-5');
$agent(15, 1, 'PC-6', $software('Private Tool'));
$agent(16, null, 'LOOSE', $software('Private Tool'));
$agent(17, 2, 'FOREIGN', $software('Sophos Endpoint Agent'));
$pdo->exec("INSERT INTO agent_metric_samples VALUES (12,'av_rtp_enabled','',0,UTC_TIMESTAMP() - INTERVAL 2 HOUR),(12,'av_rtp_enabled','',1,UTC_TIMESTAMP() - INTERVAL 1 HOUR)");
$whole = array_map(static fn(array $e): array => ['software' => array_values($e['software'])] + $e, mp_bd_protection_local($pdo, 1)['evidence']);
$plain = static function (array $facts, array $whole): void {
    foreach ($whole as $id => $e) {
        $fact = $facts[$id] ?? ['software' => [], 'software_at' => null, 'has_software' => false];
        foreach (['software', 'software_at', 'has_software'] as $key) ft_same($e[$key], $fact[$key], "computer $id: $key");
    }
};
$plain(mp_bd_software_facts($pdo, 1), $whole);
ft_same(0, count(mp_bd_software_facts($pdo, 1, 0)), 'with no reading in the page nothing is known yet');
ft_same(2, mp_bd_software_refresh($pdo, 2), 'the background check is bounded');
ft_same(4, mp_bd_software_refresh($pdo, 100), 'and reads the rest');
ft_same(0, mp_bd_software_refresh($pdo, 100), 'once');
$plain(mp_bd_software_facts($pdo, 1, 0), $whole);
ft_same(0, (int)$one('SELECT COUNT(*) FROM bitdefender_saved_software WHERE agent_id=17'), 'another tenant\'s computers are not read');
$kept = implode("\n", $pdo->query('SELECT products FROM bitdefender_saved_software')->fetchAll(PDO::FETCH_COLUMN));
ft_check(!str_contains($kept, 'Private') && !str_contains($kept, 'Secret'), 'nothing else of a software list is kept');
$pdo->prepare('UPDATE inventory SET data_json=?, updated_at=UTC_TIMESTAMP() WHERE agent_id=15')->execute([$software('Norton 360')]);
ft_same(0, mp_bd_software_refresh($pdo, 100), 'a list of this very second waits');
ft_same(['Norton 360'], mp_bd_software_facts($pdo, 1)[15]['software'], 'but the page reads it');
$pdo->exec('UPDATE inventory SET updated_at=UTC_TIMESTAMP() - INTERVAL 5 SECOND WHERE agent_id=15');
ft_same(1, mp_bd_software_refresh($pdo, 100), 'then it is saved');
$pdo->exec("UPDATE bitdefender_saved_software SET rules=REPEAT('0',32)");
ft_same(6, mp_bd_software_refresh($pdo, 100), 'new matching rules read every list again');

/* ── The list of computers ── */
$g->computers = [1 => [$computer(1, 'PC-1'), $computer(2, 'PC-2', ['malware' => ['detected_last_24h' => 'yes', 'infected' => 'yes']]), $computer(3, 'NOT-OURS')], 3 => []];
$g->mapped = [1 => 1, 3 => 3];
$pdo->exec('DELETE FROM bitdefender_saved_status');
mp_bd_saved_pass($pdo, '8west', $raw, PHP_INT_MAX, $transport, $tick, $sleep);
$pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,10,1,?,?,'same_computer'),(1,11,1,?,?,'same_computer')")
    ->execute([$company(1), $ref(1), $company(1), $ref(2)]);
$clients = $pdo->query('SELECT id,name,suite_customer_id FROM clients WHERE tenant_id=1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
$list = static fn(int $client, array $view = [], ?int $now = null): array => mp_bd_saved_computers($pdo, $source, $clients, $client, true, $view, $now);
$now = time();
$saved = $list(1, [], $now);
$live = bd_customer_read('8west', $customer(1), 'endpoints', $raw, $transport);
$report = ['checked_at' => gmdate('c', $read(1, 'computers')['checked_at'])] + mp_bd_protection_from_read($clients[array_search(1, array_column($clients, 'id'))], $live);
$expected = mp_bd_protection_client(mp_bd_protection_local($pdo, 1), $report, null, 1, $now);
// A saved record keeps fewer fields than a live one.
$said = static fn(array $state): array => ['record' => $state['record']['endpoint_ref'] ?? null] + $state;
foreach ($saved['rows'] as $row) ft_same($said($expected['computers'][(int)$row['agent']['id']]), $said($row['state']), 'the same verdict as the live page for ' . $row['name']);
$steps = static fn(array $list): array => array_map(static fn(array $status): array => [$status['key'], $status['button']], array_column($list['rows'], 'status', 'name'));
ft_same(['PC-3' => ['unprotected', 'install'], 'PC-4' => ['unprotected', 'install'], 'PC-5' => ['unprotected', 'install'], 'PC-6' => ['unprotected', 'install'],
    'PC-2' => ['look', 'open_report'], 'PC-1' => ['protected', 'open_report']], $steps($saved), 'each computer with its status and its button, what needs someone first');
ft_same(['unprotected' => 4, 'look' => 1, 'installing' => 0, 'protected' => 1, 'unknown' => 0], $saved['counts'], 'counted by status');
ft_same(['Other antivirus: Norton 360'], array_column($saved['rows'], 'status', 'name')['PC-6']['notes'], 'with what else protects it');
$pdo->exec("INSERT INTO agent_metric_samples VALUES (15,'av_rtp_enabled','',1,UTC_TIMESTAMP() - INTERVAL 1 HOUR)");
$both = array_column($list(1, [], $now)['rows'], null, 'name')['PC-6'];
ft_same([['Norton 360', 'Microsoft Defender'], ['Other antivirus: Norton 360']], [$both['state']['other_av'], $both['status']['notes']], 'but without Microsoft Defender, as on the review of that computer');
$pdo->exec("DELETE FROM agent_metric_samples WHERE agent_id=15");
ft_same([6, 6, 1, 3, 3], [$saved['total'], $saved['covered'], $saved['counts']['protected'], $saved['reported'], $saved['active_licenses']], 'the totals of one client');
ft_same(['NOT-OURS'], array_column($saved['unlinked'], 'name'), 'a Bitdefender computer Milepost does not know');
ft_same(['ok', 'live', null], [$saved['report'], $saved['account']['payload']['last_source_mode'], $saved['chosen']], 'where the client and the account stand');
$chosen = $list(1, ['agent' => 12, 'q' => 'pc-1'])['chosen'];
ft_same([12, $said($expected['computers'][12])], [(int)$chosen['agent']['id'], $said($chosen['state'])], 'one chosen computer, whatever the list is filtered by');
ft_same(null, $list(3, ['agent' => 12])['chosen'], 'but none of another client');
// An archived computer's link and a record someone called an old one count as little here as on the computer's own page.
$agent(18, 1, 'GONE');
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=18');
$install = $pdo->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,endpoint_ref,match_confidence)
    VALUES(1,?,?,'Package','succeeded',UUID(),UUID(),1,SHA2(UUID(),256),?,'confirmed')");
$install->execute([18, 'pkg_' . str_repeat('1', 32), $ref(1)]);
$install->execute([10, 'pkg_' . str_repeat('1', 32), $ref(3)]);
$pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,10,1,?,?,'old_record')")->execute([$company(1), $ref(3)]);
$expected = mp_bd_protection_client(mp_bd_protection_local($pdo, 1), $report, null, 1, $now);
$again = $list(1, [], $now);
ft_same('protected', $expected['computers'][10]['key'], 'the live verdict');
ft_same($said($expected['computers'][10]), $said(array_column($again['rows'], 'state', 'name')['PC-1']), 'the same verdict from saved status');
ft_same([['NOT-OURS', 'unlinked']], array_map(static fn(array $e): array => [$e['name'], $e['mapping_state']], $again['unlinked']), 'and only the unknown computer is not linked');
// After a reinstall Bitdefender can list one computer twice. The record that is online speaks for it, else the one seen last.
$pdo->exec("DELETE FROM bitdefender_match_decisions WHERE decision='old_record'");
$g->computers[1][2] = $computer(3, 'PC-1', ['online_state' => 'offline', 'last_seen_at' => gmdate('Y-m-d\TH:i:s\Z', $now - 86400), 'product_outdated' => true]);
$refresh(1, 'computers');
$live = bd_customer_read('8west', $customer(1), 'endpoints', $raw, $transport);
$report = ['checked_at' => gmdate('c', $read(1, 'computers')['checked_at'])] + mp_bd_protection_from_read($clients[array_search(1, array_column($clients, 'id'))], $live);
$twice = mp_bd_protection_client(mp_bd_protection_local($pdo, 1), $report, null, 1)['computers'][10];
ft_same('protected', $twice['key'], 'two records of one computer: the live verdict');
ft_same($said($twice), $said(array_column($list(1)['rows'], 'state', 'name')['PC-1']), 'and the same verdict from saved status');
// Bitdefender's plain policy is told in the list, before the others with the same status. The name of any other policy is not kept.
$g->computers[1] = [$computer(1, 'PC-1', ['policy' => ['state' => 'applied', 'name' => 'Default policy']]), $computer(2, 'PC-2')];
$refresh(1, 'computers');
ft_same([['state' => 'applied', 'name' => 'Default policy'], null], array_map(static fn(int $n): ?array => $read(1, 'computers')['payload'][$n]['policy'] ?? null, [0, 1]), 'only the plain policy is kept');
$plainOnes = static fn(array $list): array => array_map(static fn(array $row): array => [$row['name'], $row['status']['key'], mp_bd_plain_policy($row['state']['record'] ?? null)],
    array_values(array_filter($list['rows'], static fn(array $row): bool => $row['status']['key'] === 'protected')));
ft_same([['PC-1', 'protected', true], ['PC-2', 'protected', false]], $plainOnes($list(1)), 'the list knows whose policy is the plain one, and the verdict stays');
$g->computers[1] = [$computer(1, 'PC-1'), $computer(2, 'PC-2', ['policy' => ['state' => 'applied', 'name' => 'Default policy']])];
$refresh(1, 'computers');
ft_same([['PC-2', 'protected', true], ['PC-1', 'protected', false]], $plainOnes($list(1)), 'and it comes first');
$g->computers[1] = [$computer(1, 'PC-1'), $computer(2, 'PC-2', ['malware' => ['detected_last_24h' => 'yes', 'infected' => 'yes']])];
$g->computers[1][2] = $computer(3, 'NOT-OURS');
$refresh(1, 'computers');
$pdo->exec('DELETE FROM bitdefender_deployments');
$pdo->exec("DELETE FROM bitdefender_match_decisions WHERE decision='old_record'");
$pdo->exec('DELETE FROM agents WHERE id=18');

/* ── An installation comes before the report ── */
$insertInstallation = $pdo->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,state_reason,correlation_id,idempotency_key,requested_by,ticket_hash,endpoint_ref,
    match_confidence,created_at,updated_at) VALUES(1,?,?,'Package',?,?,UUID(),UUID(),1,SHA2(UUID(),256),?,'none',UTC_TIMESTAMP() - INTERVAL 1 HOUR,UTC_TIMESTAMP() - INTERVAL ? SECOND)");
$installation = static function (int $agent, string $state, int $age = 1800, string $reason = '', ?string $endpoint = null) use ($pdo, $insertInstallation): int {
    $insertInstallation->execute([$agent, 'pkg_' . str_repeat('1', 32), $state, $reason, $endpoint, $age]);
    return (int)$pdo->lastInsertId();
};
$status = static fn(string $name, int $client = 1, ?int $now = null): array => array_column($list($client, [], $now)['rows'], 'status', 'name')[$name];
$short = static fn(array $status): array => [$status['key'], $status['button'], $status['sentence'], $status['notes']];
$waits = ['installing', 'watch_progress', 'Waiting for the computer to check in.', []];
$open = $installation(12, 'requested');
ft_same($waits, $short($status('PC-3')), 'an installation that waits');
$installation(12, 'failed', 60, 'download_failed');
ft_same($waits, $short($status('PC-3')), 'the open one counts, not the newest');
$busy = $list(1);
ft_same([['unprotected' => 3, 'look' => 1, 'installing' => 1, 'protected' => 1, 'unknown' => 0], ['PC-4', 'PC-5', 'PC-6', 'PC-2', 'PC-3', 'PC-1']],
    [$busy['counts'], array_column($busy['rows'], 'name')], 'it is counted once, behind what needs someone');
ft_same(['PC-3'], array_column($list(0, ['state' => 'installing'])['rows'], 'name'), 'and can be shown alone');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() - INTERVAL 1 DAY WHERE id=12');
ft_same('This computer is offline. The installation starts when it is back.', $status('PC-3')['sentence'], 'what an offline computer waits for');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=12');
$pdo->exec("DELETE FROM bitdefender_deployments WHERE id=$open");
$failed = $status('PC-3');
ft_same(['unprotected', 'install', true], [$failed['key'], $failed['button'], str_starts_with($failed['notes'][0], 'The last installation did not finish: ')], 'a failed one is told next to the report');
$installation(12, 'succeeded', 3000);
ft_check(!str_contains(implode(' ', $status('PC-3')['notes']), 'did not finish'), 'until a later one worked');
// This one ended after the last check. That check says nothing about it.
$installation(12, 'succeeded', 0);
ft_same(['installing', 'check_now', 'Installed. The next check shows whether it is protected.', []], $short($status('PC-3')), 'installed, and not checked since');
$pdo->exec('UPDATE bitdefender_deployments SET updated_at=UTC_TIMESTAMP() - INTERVAL 5 SECOND WHERE updated_at > UTC_TIMESTAMP() - INTERVAL 5 SECOND');
$refresh(1, 'computers');
ft_same(['unprotected', 'install'], $steps($list(1))['PC-3'], 'after the next check that check decides');
$pdo->exec('DELETE FROM bitdefender_deployments');
// The part of the package that keeps an installation open, from the saved report.
$job = mp_job_insert($pdo, 10, 1, 'bitdefender_install', '{}');
$pdo->exec("UPDATE jobs SET status='done' WHERE id=$job");
$parts = $installation(10, 'policy_applied', 600, '', $ref(1));
$receipt = $pdo->prepare("INSERT INTO bitdefender_customer_deployments(deployment_id,tenant_id,client_id,job_id,tenant_slug,customer_id,company_ref,mapping_revision,package_facts) VALUES(?,1,1,?,'8west',?,?,1,?)");
$receipt->execute([$parts, $job, $customer(1), $company(1), json_encode(['name' => 'Package', 'modules' => $modules])]);
$confirming = 'Installed. Waiting for Bitdefender to confirm it.';
ft_same(['installing', 'watch_progress', $confirming, []], $short($status('PC-1')), 'every part is on, and Bitdefender has not confirmed the installation');
$g->computers[1][0] = $computer(1, 'PC-1', ['last_seen_at' => gmdate('Y-m-d\TH:i:s\Z'), 'modules' => ['edr_sensor' => 'disabled'] + $modules]);
$refresh(1, 'computers');
$off = 'Bitdefender is on this computer, but these parts of the package are still off: EDR sensor.';
ft_check(str_starts_with($status('PC-1')['sentence'], $off), 'the part that is off');
ft_check(str_starts_with($status('PC-1', now: $read(1, 'computers')['checked_at'] + 3000)['sentence'], $off), 'as long as that check is shown');
// A first installation is linked to no record yet. Like the computer's own page, the list then goes by its name, and names nothing where Milepost would ask.
$pdo->exec('UPDATE bitdefender_deployments SET endpoint_ref=NULL');
$pdo->exec('DELETE FROM bitdefender_match_decisions WHERE agent_id=10');
ft_check(str_starts_with($status('PC-1')['sentence'], $off), 'the part that is off, before the record is linked');
$g->computers[1][2] = $computer(3, 'PC-1');
$refresh(1, 'computers');
ft_same($confirming, $status('PC-1')['sentence'], 'two records with this name: nobody knows which one it is');
$g->computers[1][2] = $computer(3, 'NOT-OURS');
$refresh(1, 'computers');
$sentence = static fn(int $agent): string => array_values(array_filter($list(1)['rows'], static fn(array $row): bool => (int)$row['agent']['id'] === $agent))[0]['status']['sentence'];
$pdo->exec("UPDATE agents SET hostname='pc-1' WHERE id=12");
ft_same($confirming, $sentence(10), 'nor when another computer here has the name too');
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=12');
ft_same($confirming, $sentence(10), 'an archived one counts as well');
$pdo->exec("UPDATE agents SET hostname='PC-3', is_archived=0 WHERE id=12");
$pdo->exec("INSERT INTO bitdefender_match_reviews(tenant_id,review_key,evidence) SELECT 1, idempotency_key, '{\"hostname\":\"PC-OLD\"}' FROM bitdefender_deployments");
ft_same($confirming, $sentence(10), 'nor when this computer had another name when it was approved');
$pdo->exec("UPDATE bitdefender_match_reviews SET evidence='{\"hostname\":\"pc-1\"}'");
ft_check(str_starts_with($sentence(10), $off), 'large and small letters are the same name');
$answer = $pdo->prepare('INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,?,1,?,?,?)');
foreach ([[10, 'old_record', 'nor when someone called that record an old one'], [12, 'same_computer', 'or another computer']] as [$agentId, $said, $why]) {
    $answer->execute([$agentId, $company(1), $ref(1), $said]);
    ft_same($confirming, $sentence(10), $why);
    $pdo->exec("DELETE FROM bitdefender_match_decisions WHERE agent_id=$agentId AND endpoint_ref='" . $ref(1) . "'");
}
ft_check(str_starts_with($sentence(10), $off), 'without those answers it is this computer again');
// The package belongs to the client and the company it was approved for. After a move nothing of it is even read.
$approved = static fn(int $client): array => array_intersect_key(mp_bd_saved_installations($pdo, $client)[10], ['state' => 1, 'company_ref' => 1]) + ['parts' => isset(mp_bd_saved_installations($pdo, $client)[10]['modules'])];
$known = ['state' => 'policy_applied', 'company_ref' => $company(1), 'parts' => true];
$nothing = ['company_ref' => null, 'parts' => false] + $known;
ft_same($known, array_replace($known, $approved(1)), 'the approved package, for its own client');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=10');
ft_same($nothing, array_replace($nothing, $approved(3)), 'the installation goes along to another client, its package does not');
ft_same(['installing', 'watch_progress', $confirming, []], $short($status('PC-1', 3)), 'and the row there says only what is known');
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=10');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(8)]);
ft_same($nothing, array_replace($nothing, $approved(1)), 'the same when this client is another customer by now');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(1)]);
$pdo->prepare('UPDATE bitdefender_customer_deployments SET company_ref=?')->execute([$company(8)]);
ft_same($confirming, $status('PC-1')['sentence'], 'or was connected to another company when it was approved');
$pdo->prepare('UPDATE bitdefender_customer_deployments SET company_ref=?')->execute([$company(1)]);
$pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,10,1,?,?,'same_computer')")->execute([$company(1), $ref(1)]);
$pdo->prepare('UPDATE bitdefender_deployments SET endpoint_ref=?')->execute([$ref(1)]);
$pdo->exec("UPDATE bitdefender_saved_status SET payload=JSON_REMOVE(payload,'$.d[0].security_agent.product_version','$.d[0].modules') WHERE kind='computers' AND scope_id=1");
ft_same($confirming, $status('PC-1')['sentence'], 'an answer saved before names were kept names none');
$pdo->exec('DELETE FROM bitdefender_customer_deployments');
$refresh(1, 'computers');
ft_same($confirming, $status('PC-1')['sentence'], 'nor does an installation whose package nobody knows');
$pdo->exec('DELETE FROM bitdefender_deployments');
$g->computers[1][0] = $computer(1, 'PC-1');
// What keeps Milepost from installing.
$g->computers[1][] = $computer(5, 'PC-5');
$refresh(1, 'computers');
$pdo->exec("UPDATE agents SET agent_version='1.0.0' WHERE id=13");
$pdo->exec("UPDATE agents SET os_name='macOS 15' WHERE id=15");
ft_same(['PC-3' => ['unprotected', 'install'], 'PC-4' => ['unprotected', 'update_agent'], 'PC-6' => ['unprotected', null], 'PC-2' => ['look', 'open_report'], 'PC-5' => ['look', 'answer'],
    'PC-1' => ['protected', 'open_report']], $steps($list(1)), 'an old agent, a Mac, and a record with this computer\'s name');
$pdo->exec("UPDATE agents SET agent_version='1.32.0', os_name='Windows 11' WHERE id IN (13,15)");
array_pop($g->computers[1]);
$refresh(1, 'computers');
// "No antivirus seen" counts where nothing is being done about it.
$pdo->prepare('UPDATE inventory SET data_json=?, updated_at=UTC_TIMESTAMP() - INTERVAL 20 SECOND WHERE agent_id=15')->execute([$software('Private Tool')]);
ft_same([1, 'PC-6'], [($bare = $list(1))['no_av'], $bare['rows'][0]['name']], 'a computer without any antivirus comes first');
$installation(15, 'installing');
ft_same([0, 'installing'], [($bare = $list(1))['no_av'], array_column($bare['rows'], 'status', 'name')['PC-6']['key']], 'but not while Bitdefender is being installed there');
$pdo->exec('DELETE FROM bitdefender_deployments');
$pdo->prepare('UPDATE inventory SET data_json=? WHERE agent_id=15')->execute([$software('Norton 360')]);
$pdo->exec('DELETE FROM bitdefender_saved_software WHERE agent_id=15');

$all = $list(0);
ft_same([7, 6, null, null], [$all['total'], $all['covered'], $all['unlinked'], $all['report']], 'all clients: the computer without a client is listed and not covered');
ft_same('Unassigned', array_column($all['rows'], 'client', 'name')['LOOSE'], 'and named so');
ft_same(['unknown', 'open_computer'], $steps($all)['LOOSE'], 'nobody can tell before it has a client');
ft_same(1, $list(0, ['q' => 'pc-3'])['matches'], 'search by computer');
ft_same(6, $list(0, ['q' => ' ONE '])['matches'], 'search by client');
foreach (['%', '_', "'", '\\', '<b>'] as $odd) ft_same(0, $list(0, ['q' => $odd])['matches'], "$odd is plain text");
ft_same(7, $list(0, ['q' => '%'])['total'], 'a search does not change the totals');
ft_same(['PC-1'], array_column($list(0, ['state' => 'protected'])['rows'], 'name'), 'one state');

// A computer that moved to another client since the check.
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=10');
$moved = array_column($list(0)['rows'], null, 'name')['PC-1'];
ft_same(['Three', 'look', 'open_computer'], [$moved['client'], $moved['status']['key'], $moved['status']['button']], 'it is listed under its client of today and takes nothing from the old one');
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=10');

// Failures, old answers and no answers.
$g->fail = ['status-computers' => [409, 'busy']];
$refresh(1, 'computers');
$g->fail = [];
$failing = $list(1);
ft_same([$saved['counts'], 'busy', true], [$failing['counts'], $failing['failed'][1]['code'], $failing['failed'][1]['shown']], 'after a failed refresh the last answer stays, and the failure is told');
$refresh(1, 'computers');
$g->fail = ['summary' => [409, 'busy'], 'endpoints' => [409, 'busy']];
foreach (['summary', 'account_computers'] as $kind) ft_same('failed', $refresh(0, $kind), "the account's $kind fails");
$g->fail = [];
ft_same([], $list(1)['failed'], 'a connected client needs nothing from the account');
foreach (['summary', 'account_computers'] as $kind) $refresh(0, $kind);
$late = $list(1, [], $read(1, 'computers')['checked_at'] + 7200);
ft_same([1, 1], [$late['late'], $late['counts']['protected']], 'two hours old: shown, and marked');
$expired = $list(1, [], $read(1, 'computers')['checked_at'] + 90000);
ft_same([6, 0, null, $read(1, 'computers')['checked_at']], [$expired['counts']['unknown'], $expired['covered'], $expired['oldest'], $expired['expired']], 'older than a day: cannot tell');
ft_check(str_starts_with($expired['rows'][0]['state']['why'], 'Last checked ') && !$expired['rows'][0]['state']['may_install'], 'with the time of the last check, and nothing to install');
$pdo->exec('DELETE FROM bitdefender_saved_status WHERE scope_id=1');
$none = $list(1);
ft_same([6, 0, null, 'check_now'], [$none['counts']['unknown'], $none['covered'], $none['reported'], $none['rows'][0]['status']['button']], 'never checked: cannot tell');
ft_check(str_starts_with($none['rows'][0]['state']['why'], 'Not checked yet.'), 'and says so');

// Not connected clients, and a test connection.
unset($g->mapped[3], $g->mapped[1]);
foreach (['summary', 'companies', 'account_computers'] as $kind) $refresh(0, $kind);
$refresh(1, 'computers');
ft_check(str_contains($list(1, ['q' => 'pc-6'])['rows'][0]['state']['why'], 'not connected'), 'a client that is not connected');
ft_same('not_connected', $list(1)['report'], 'is told apart from one that was not read');
ft_same(['unprotected', 'set_up_client'], $steps($list(1))['PC-6'], 'and connecting it comes first');
// For its computers the account's own list can speak. Then the time of that list counts, not the time of the page.
$agent(19, 4, 'PC-7');
$seen = gmdate('Y-m-d\TH:i:s\Z', time() - 60);
foreach ([12 => 'PC-3', 19 => 'PC-7'] as $id => $name) {
    $g->account[] = ['tenant_id' => '8west', 'provider' => 'bitdefender', 'endpoint_ref' => $ref($id), 'milepost_linked' => true, 'milepost_agent_id' => $id, 'name' => $name,
        'machine_type' => 'computer', 'protection_state' => 'agent_current', 'product_outdated' => false, 'last_seen_at' => $seen, 'observed_at' => $seen];
}
$refresh(0, 'account_computers');
// When Bitdefender said that client 1 is not connected is not when its computers were checked.
$new = $read(0, 'account_computers')['checked_at'];
$told_so = static fn(int $ago): int|false => $pdo->exec("UPDATE bitdefender_saved_status SET checked_at=UTC_TIMESTAMP() - INTERVAL $ago SECOND WHERE scope_id=1 AND kind='computers'");
$told_so(7200);
foreach ([1 => 'the client', 0 => 'all clients'] as $id => $where) {
    ft_same([$new, $new, 0], [$list($id)['oldest'], $list($id)['newest'], $list($id)['late']], "$where: not connected for two hours, its computers checked just now");
}
$told_so(90000);
$told = $list(1);
ft_same([null, null, 0], [$told['oldest'], $told['expired'], $told['covered']], 'after a day nobody knows whether it still is not connected, and its computers were never checked');
ft_check(str_starts_with($told['rows'][0]['state']['why'], "This client's connection was last checked " . gmdate('M j, H:i', $read(1, 'computers')['checked_at']) . ' UTC. '), 'and each computer says so');
$told_so(0);
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL 2 HOUR WHERE kind='account_computers'");
$at = $read(0, 'account_computers')['checked_at'];
foreach ([1 => 'PC-3', 4 => 'PC-7'] as $id => $name) {
    $told = $list($id);
    $state = array_column($told['rows'], 'state', 'name')[$name];
    ft_same(['protected', true], [$state['key'], str_contains($state['why'], '(checked ' . gmdate('H:i', $at) . ' UTC)')], "$name: the account's list with its own time");
    ft_same([$at, $at, 1, 0], [$told['oldest'], $told['newest'], $told['late'], count($told['failed'])], 'and the page says how old it is');
}
ft_same([$at, $at], [$list(0)['oldest'], $list(0)['newest']], 'also for all clients: a connection that was checked just now makes no list newer');
$pdo->exec('UPDATE clients SET suite_customer_id=NULL WHERE id=1');
$gone = mp_bd_saved_computers($pdo, $source, array_map(static fn(array $c): array => array_replace($c, ['suite_customer_id' => null]), $clients), 1, true);
ft_same([$at, 6], [$gone['oldest'], $gone['covered']], 'the same once its connection is taken away: what was saved about it before counts no more');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer(1)]);
$g->fail = ['endpoints' => [409, 'busy']];
$refresh(0, 'account_computers');
$g->fail = [];
foreach ([$list(1)['failed'][1], $list(0)['failed'][4]] as $failure) ft_same(['unavailable', true], [$failure['code'], $failure['shown']], 'and that it could not be read again');
// Client 1 has a customer identity that Bitdefender does not know, client 4 has none. The page looks the same for both.
$off = static fn(int $client = 1): array => mp_bd_saved_computers($pdo, $source, $clients, $client, false);
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL 1 DAY WHERE kind='account_computers'");
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at=UTC_TIMESTAMP() - INTERVAL 25 HOUR WHERE kind='summary'");
ft_same('unknown', $list(4)['rows'][0]['state']['key'], 'a list older than a day says nothing');
foreach ([1, 4] as $id) {
    foreach (['' => $list($id), ', also without company connections' => $off($id)] as $how => $told) {
        ft_same([null, 0, 0], [$told['oldest'], $told['late'], $told['covered']], "client $id: then nothing was checked$how");
        ft_same($at - 86400, $told['expired'], "the page can say when it was, not when the account itself answered last$how");
        ft_same(['unavailable', false], [$told['failed'][$id]['code'] ?? null, $told['failed'][$id]['shown'] ?? null], "and that it cannot be read$how");
    }
}
// The Gateway answers, but has not heard from Bitdefender for two hours. Its list says nothing about now.
$g->synced = gmdate('Y-m-d\TH:i:s\Z', time() - 7200);
foreach (['account_computers', 'summary'] as $kind) $refresh(0, $kind);
foreach ([1, 4] as $id) {
    foreach (['' => $list($id), ', also without company connections' => $off($id)] as $how => $told) {
        ft_same([null, null, 0], [$told['oldest'], $told['expired'], $told['covered']], "client $id: a list from before that is no check$how");
    }
}
$g->fail = ['endpoints' => [409, 'busy']];
$refresh(0, 'account_computers');
$g->fail = [];
foreach ([1, 4] as $id) {
    foreach (['' => $list($id), ', also without company connections' => $off($id)] as $how => $told) {
        ft_same(['unavailable', false], [$told['failed'][$id]['code'] ?? null, $told['failed'][$id]['shown'] ?? null], "client $id: and when it fails then, no earlier list is called shown$how");
    }
}
$g->synced = null;
$refresh(0, 'account_computers');
$g->fail = ['summary' => [409, 'busy']];
$refresh(0, 'summary');
$g->fail = [];
ft_same([1, 4], array_keys(array_intersect_key($list(0)['failed'], [1 => 1, 4 => 1])), 'a failing account report counts for whoever depends on it');
$refresh(0, 'summary');
$g->account = [];
$pdo->exec('DELETE FROM agents WHERE id=19');
$refresh(0, 'account_computers');
// Without company connections the account's own list is the only check there is, whatever was saved about a client before.
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL 600 SECOND WHERE kind='account_computers'");
ft_same([null, $read(0, 'account_computers')['checked_at'], 6], [$off()['report'], $off()['oldest'], $off()['covered']], 'without company connections there is nothing to connect, and the time is the account list\'s');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='account_computers'");
ft_same([null, 0, 6], [$off()['oldest'], $off()['covered'], $off()['counts']['unknown']], 'without that list nothing was checked');
ft_check(str_starts_with($off()['rows'][0]['state']['why'], 'Not checked yet.'), 'and every computer says so');
$refresh(0, 'account_computers');
$g->mode = 'mock';
$refresh(0, 'summary');
ft_same('This connection returns test data, not a real report.', $list(1)['rows'][0]['status']['sentence'], 'a test connection is no report');
ft_same([0, 0], [$list(1)['covered'], $off()['covered']], 'and no check');

/* ── Another job holds the tenant and wants the client that this one holds ── */
$process = proc_open([PHP_BINARY, '-r', <<<'PHP'
    [, $app, $first] = $argv;
    $db = (require "$app/config/config.php")['db'];
    $pdo = new PDO("mysql:host={$db['host']};port={$db['port']};dbname={$db['name']};charset=utf8mb4", $db['user'], $db['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pdo->beginTransaction();
    $pdo->exec("UPDATE clients SET name = CONCAT(name, '.') WHERE id <> 1");   // more to undo than the other one has, so MySQL undoes the other
    $pdo->query('SELECT id FROM tenants WHERE id = 1 FOR UPDATE')->fetchAll();
    echo "holds the tenant\n";
    for ($n = $i = 0; $n === 0 && $i < 50; $i++) {
        usleep(200000);   // MySQL refreshes this table only when nobody read it for a tenth of a second
        $n = (int)$pdo->query("SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state = 'LOCK WAIT' AND trx_mysql_thread_id = " . (int)$first)->fetchColumn();
    }
    $pdo->query('SELECT id FROM clients WHERE id = 1 FOR UPDATE')->fetchAll();
    $pdo->rollBack();
    echo $n === 1 ? 'had both' : 'nobody waited';
    PHP, '--', $app, (string)$one('SELECT CONNECTION_ID()')], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['redirect', 1]], $pipes);
ft_same("holds the tenant\n", fgets($pipes[1]), 'the other job has begun');
$deadlocks = static fn(): int => (int)$one("SELECT COUNT FROM information_schema.INNODB_METRICS WHERE NAME = 'lock_deadlocks'");
$before = $deadlocks();
$ticket = mp_bd_saved_begin($pdo, $source, 1, 'packages');
ft_same(['had both', 0], [stream_get_contents($pipes[1]), proc_close($process)], 'the other job goes on');
ft_same([1, true], [$deadlocks() - $before, isset($ticket['owner'])], 'MySQL undid this one, and it took its question on the next try');
$tries = 0;
foreach ([1213 => 3, 1205 => 1] as $code => $most) {
    $tries = 0;
    $error = new PDOException('from the database');
    $error->errorInfo = ['40001', $code, 'from the database'];
    try {
        mp_bd_saved_transaction($pdo, static function () use (&$tries, $error): void { $tries++; throw $error; });
    } catch (PDOException $e) {
        ft_same([$most, true, false], [$tries, $e === $error, $pdo->inTransaction()], "error $code goes on after $most");
        $tries = -1;
    }
    ft_same(-1, $tries, "error $code is not hidden");
}

$pdo->exec('DELETE FROM clients WHERE id=3');
ft_same(0, (int)$one('SELECT COUNT(*) FROM bitdefender_saved_status WHERE scope_id=3'), 'a deleted client leaves nothing');
echo "PASS bitdefender saved status\n";
