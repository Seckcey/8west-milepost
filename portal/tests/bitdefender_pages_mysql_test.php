<?php
/**
 * The Protection pages as people open them: every tab comes from saved status and asks Bitdefender nothing,
 * a change made in Client setup is checked live, and one computer's live review has an address of its own.
 */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
require_once __DIR__ . '/bitdefender_detection_fixture.php';
$secret = static fn(): string => bin2hex(random_bytes(32));
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => $secret(),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'],
    'customer_mapping_enabled' => true, 'customer_mapping_key_id' => 'mapper', 'customer_mapping_hmac_secret' => $secret(),
    'deploy_enabled' => true, 'deploy_key_id' => 'deployer', 'deploy_hmac_secret' => $secret(),
    'customer_provisioning_enabled' => true, 'customer_provisioning_key_id' => 'maker', 'customer_provisioning_hmac_secret' => $secret(),
    'customer_auto_provision_enabled' => true];
[$pdo, $app] = computer_test_portal(['bitdefender', 'bitdefender_refresh', 'bitdefender_review', 'bitdefender_threat', 'bitdefender_provision', 'bitdefender_provision_review', 'security', 'westy_threat'], ['security_gateway' => $gateway]);
foreach (glob(__DIR__ . '/../lib/tenant_ai/*.php') as $file) core_test_put("$app/lib/tenant_ai/" . basename($file), file_get_contents($file));
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-10-15_customer_benefit_protection.sql',
    '2026-12-07_bitdefender_provision_requests.sql', '2026-12-08_bitdefender_client_protection.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$pdo->prepare("UPDATE clients SET name='Client <One>', suite_customer_id=? WHERE id=1")->execute([$customer(1)]);
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=2')->execute([$customer(2)]);
$pdo->prepare("INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(3,1,'Client Three',?),(4,1,'Client Four',NULL)")->execute([$customer(3)]);

$agent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
    VALUES(?,1,?,UUID(),?,?,'Windows 11','1.32.0',JSON_ARRAY('bitdefender_install','powershell_jobs'),UTC_TIMESTAMP(),?)");
foreach ([[10, 1, 0], [11, 1, 0], [12, 1, 1], [30, 3, 0]] as [$id, $client, $archived]) $agent->execute([$id, $client, bin2hex(random_bytes(32)), "PC-$id", $archived]);
$pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,11,1,?,?,'same_computer')")
    ->execute([$company(1), 'ep_' . sprintf('%032d', 11)]);
$csrf = $secret();
$cookies = $sessions = [];
foreach ([1, 3] as $uid) {
    $sid = bin2hex(random_bytes(16));
    $cookies[$uid] = ['Cookie: EIGHTWEST_RMM=' . $sid];
    $sessions[$uid] = "$app/sess_$sid";
    core_test_put($sessions[$uid], serialize(['uid' => $uid, 'auth_origin' => 'local', 'csrf' => $csrf]));
}

/* ── A stand-in for the Gateway, shared by this process and the pages ── */
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
core_test_put("$app/fake_gateway.php", <<<'PHP_FAKE'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    $route = basename((string)parse_url($url, PHP_URL_PATH));
    $client = preg_match('~/customers/0*(\d+)-~', $url, $m) ? (int)$m[1] : 0;
    file_put_contents(__DIR__ . '/gateway.log', "$method $client $route\n", FILE_APPEND);
    if (is_file(__DIR__ . '/slow')) sleep(3);
    if (is_file(__DIR__ . '/down')) return ['status' => 0, 'error' => 'timeout', 'body' => ''];
    $refuse = static fn(int $status, string $reason): array => ['status' => $status, 'error' => '', 'body' => json_encode(['error' => ['message' => 'private text', 'reason' => $reason]])];
    if (is_file(__DIR__ . "/refuse-$route")) return $refuse(409, 'busy');
    $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data)];
    $now = gmdate('Y-m-d\TH:i:s\Z');
    $bound = json_decode((string)file_get_contents(__DIR__ . '/bound.json'), true);
    $customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
    $company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
    $row = static fn(int $n): array => ['customer_id' => $customer($n), 'company_ref' => $company($n), 'mapping_revision' => 1, 'created_at' => $now];
    if ($method === 'PUT') {
        file_put_contents(__DIR__ . '/bound.json', json_encode([...$bound, $client]));
        return $ok(['binding' => $row($client), 'duplicate' => false]);
    }
    $complete = ['state' => 'complete'];
    if ($route === 'summary') return $ok(['tenant_id' => '8west', 'provider' => 'bitdefender', 'configured' => true, 'enabled' => true, 'endpoint_status' => $complete,
        'incident_status' => $complete, 'usage_status' => $complete, 'last_source_mode' => 'live', 'sync_health' => ['scheduler_enabled' => true, 'in_progress' => false,
        'consecutive_failures' => 0, 'stale_after_seconds' => 3600, 'last_success_at' => $now], 'license_evidence' => ['state' => 'unknown', 'edr_available' => 'unknown',
        'mdr_service_state' => 'unknown', 'mdr_company_enrollment_state' => 'unknown'], 'usage_by_product' => (object)[], 'usage_month' => '', 'endpoint_count' => 0,
        'agent_current_count' => 0, 'attention_count' => 0, 'stale_count' => 0, 'active_incident_count' => 0, 'secure_plan_usage' => 0, 'minimum_endpoint_commitment' => 0]);
    if ($route === 'customer-companies') return $ok(['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => $now],
        'companies' => array_map(static fn(int $n): array => ['company_ref' => $company($n), 'display_name' => "Company <$n>", 'verified_at' => $now, 'available' => true], [1, 3]),
        'bindings' => array_map($row, $bound)]);
    if ($client === 0) return $ok($route === 'endpoints' ? ['items' => [], 'count' => 0, 'limit' => 500] : ['items' => []]);
    $operation = (is_file(__DIR__ . '/operation.json') ? json_decode((string)file_get_contents(__DIR__ . '/operation.json'), true) : [])
        + ['operation_ref' => 'op_' . str_repeat('b', 32), 'customer_id' => $customer($client), 'kind' => 'package', 'name' => 'Made <here>', 'state' => 'created', 'created_at' => $now, 'updated_at' => $now];
    if ($route === 'provisions') return $ok(['operations' => [$operation]]);
    if (in_array($route, ['reconcile', 'adopt'], true) || ($method === 'POST' && $route === 'packages')) return $ok(['operation' => $operation]);
    if ($route === 'review') return $ok(['review' => ['operation_ref' => $operation['operation_ref'], 'package_ref' => 'pkg_' . str_repeat('a', 32), 'facts_hash' => str_repeat('d', 64),
        'binding' => ['tenant' => '8west', 'customer_id' => $customer($client), 'company_ref' => $company($client), 'mapping_revision' => 1],
        'evidence' => ['name' => 'Found <here>', 'description' => 'Fixture', 'product_type' => 0, 'modules' => array_fill_keys(array_keys(MP_BD_PROVISION_MODULES), true),
            'remove_competitors' => false, 'scan_before_install' => false], 'unknown_modules' => [], 'reviewed_at' => $now, 'expires_at' => gmdate('Y-m-d\TH:i:s\Z', strtotime($now) + 300)]]);
    if (!in_array($client, $bound, true)) return $refuse(409, 'not_mapped');
    $binding = ['tenant' => '8west', 'customer_id' => $customer($client), 'company_ref' => $company($client), 'mapping_revision' => 1];
    if ($route === 'subscription') return $ok(['binding' => $binding, 'source_mode' => 'live', 'subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => $now], 'changeable_to' => []]);
    if ($route === 'detections') {
        if (!function_exists('bd_test_detection')) require __DIR__ . '/bitdefender_detection_fixture.php';
        return $ok(bd_test_detection_list($binding, json_decode((string)file_get_contents(__DIR__ . '/detections.json'), true)));
    }
    if ($route === 'incidents' || str_starts_with($route, 'inc_')) {
        if (!function_exists('bd_test_incident')) require __DIR__ . '/bitdefender_incident_fixture.php';
        $incident = json_decode((string)file_get_contents(__DIR__ . '/incidents.json'), true)[$client];
        if ($route === 'incidents') return $ok(bd_test_incident_list($binding, [$incident]));
        if ($route !== $incident['incident_ref']) return $refuse(404, 'incident_not_listed');
        return $ok(bd_test_incident_detail($binding, $incident, ['nodes' => [bd_test_incident_node(1, ['name' => 'start.exe']), bd_test_incident_node(2, ['trigger' => true, 'command' => 'PRIVATE-COMMAND <b>', 'user' => 'EXAMPLE\\private'])],
            'links' => [['from' => 'n1', 'to' => 'n2', 'at' => null]]]));
    }
    $modules = array_fill_keys(['antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense', 'firewall', 'content_control', 'device_control', 'edr_sensor'], 'enabled');
    return $ok(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => $now, 'items' => $route === 'packages'
        ? [['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Package <A>', 'description' => 'Fixture', 'platform' => 'windows', 'modules' => $modules,
            'removes_competitors' => 'unknown', 'warnings' => [], 'facts_hash' => str_repeat('c', 64), 'observed_at' => $now]]
        : ($client === 1 ? [['tenant_id' => '8west', 'provider' => 'bitdefender', 'endpoint_ref' => 'ep_' . sprintf('%032d', 11), 'name' => 'PC-11', 'fqdn' => 'pc-11.example.invalid',
            'machine_type' => 'computer', 'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current',
            'policy' => ['state' => 'applied', 'name' => 'Policy'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => $modules,
            'license_state' => 'active', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no'], 'observed_at' => $now]] : [])]);
}
PHP_FAKE);
/* Which computers are connected now, and a workspace that may use Westy: westy_threat_mysql_test.php tests that part. */
$path = "$app/lib/realtime.php";
core_test_put($path, str_replace('function rt_call(', "function rt_call(string \$method): ?array
{
    return ['ok' => true, 'agents' => array_fill_keys(json_decode((string)file_get_contents(__DIR__ . '/../online.json'), true), ['online' => true])];
}
function unused_rt_call(", file_get_contents($path), $count));
ft_same(1, $count, 'the real-time server replaced');
$path = "$app/lib/westy_threat.php";
core_test_put($path, preg_replace('/(function westy_threat_allowed\([^{]*\{)/', '$1 return true;', file_get_contents($path), 1, $count));
ft_same(1, $count, 'Westy\'s settings replaced');
core_test_put("$app/online.json", '[10,11]');
core_test_put("$app/bitdefender_incident_fixture.php", file_get_contents(__DIR__ . '/bitdefender_incident_fixture.php'));
$incident = bd_test_incident(501, ['name' => 'Bad <script>.Name', 'computer' => ['endpoint_ref' => 'ep_' . sprintf('%032d', 11), 'name' => 'PC-11']]);
// Client 3 has one with the same number, on a computer Bitdefender does not name.
$other = bd_test_incident(501, ['incident_ref' => bd_test_incident_ref(777), 'name' => 'Other.Detection', 'computer' => null]);
core_test_put("$app/incidents.json", json_encode([1 => $incident, 3 => $other]));
core_test_put("$app/bitdefender_detection_fixture.php", file_get_contents(__DIR__ . '/bitdefender_detection_fixture.php'));
core_test_put("$app/detections.json", json_encode([bd_test_detection(11, ['name' => 'Bad <script>.Sample', 'object' => 'javascript:alert(1)', 'computer' => ['name' => 'PC-11', 'endpoint_refs' => ['ep_' . sprintf('%032d', 99), 'ep_' . sprintf('%032d', 11)]]]),
    bd_test_detection(77, ['kind' => 'phishing', 'name' => 'phishing', 'object' => 'login.bad.example', 'computer' => ['name' => 'Unknown "PC"', 'endpoint_refs' => ['ep_' . sprintf('%032d', 77)]]])]));
core_test_put("$app/bound.json", '[1]');
require_once "$app/fake_gateway.php";
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_saved_refresh.php";
require_once "$app/lib/bitdefender_group_view.php";
tenant_bind(1);
$raw = cfg('security_gateway');
$asked = static function () use ($app): array {
    $log = is_file("$app/gateway.log") ? file("$app/gateway.log", FILE_IGNORE_NEW_LINES) : [];
    @unlink("$app/gateway.log");
    return $log;
};
/** What the background job does, without waiting between its questions. */
$job = static function () use ($pdo, &$raw, $asked): void {
    $pdo->exec('UPDATE bitdefender_saved_status SET due_at=NULL');
    $total = mp_bd_saved_pass($pdo, '8west', $raw, PHP_INT_MAX, null, static fn(): int => 0, static function (): void {});
    ft_same([0, 0], [$total['failed'], $total['left']], 'the background job read everything');
    $pdo->exec('UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL 380 SECOND');
    $asked();
};
putenv('PHP_CLI_SERVER_WORKERS=4');
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'session.serialize_handler=php_serialize']);
// The pages read their settings from a file that a case can change.
$settings = ['base_url' => "https://$address"] + require "$app/config/config.php";
$with = static fn(array $change) => core_test_put("$app/config/settings.json", json_encode(['security_gateway' => $change + $gateway] + $settings, JSON_THROW_ON_ERROR));
$with([]);
core_test_put("$app/config/config.php", '<?php return json_decode((string)file_get_contents(__DIR__ . "/settings.json"), true);');
$send = static function (?int $uid, string $route, ?array $post = null) use ($app, $cookies): array {
    $answer = ft_test_request($route, $post === null ? 'GET' : 'POST', $post === null ? null : http_build_query($post),
        [...($uid === null ? [] : $cookies[$uid]), 'Content-Type: application/x-www-form-urlencoded']);
    $problems = trim((string)@file_get_contents("$app/php-errors"));
    if ($answer[0] >= 500 || $problems !== '') throw new RuntimeException("$route: $answer[0] " . substr($answer[1], 0, 300) . "\n" . substr($problems, 0, 3000));
    return $answer;
};
$tabs = ['computers' => 'Computers', 'products' => 'Available installation packages', 'deployments' => 'Install history', 'billing' => 'Licenses &', 'setup' => 'Bitdefender'];
$sections = static fn(string $html): int => substr_count($html, 'data-bd-saved-results');

/* ── Before anything was checked, and while Bitdefender is down ── */
core_test_put("$app/down", '1');
foreach ([1, 3] as $uid) foreach ($tabs as $tab => $heading) foreach ([0, 1, 3, 4] as $client) {
    [$status, $html, $headers] = $send($uid, "bitdefender.php?tab=$tab&client_id=$client");
    ft_same([200, true], [$status, str_ends_with(trim($html), '</html>')], "$tab of client $client opens for user $uid");
    ft_check(str_contains($html, $heading) && substr_count($html, 'aria-current="page"') >= 1, "$tab shows what it is about");
    ft_check(str_starts_with($headers['cache-control'] ?? '', 'no-store'), 'never cached');
}
ft_check(str_contains($send(3, 'bitdefender.php?client_id=1')[1], 'Computers for Client &lt;One&gt;'), 'the list comes first');
$pdo->exec("UPDATE tenants SET name='North <Lake>' WHERE id=1");
ft_check(str_contains($send(3, 'bitdefender.php?client_id=1')[1], 'href="security.php">North &lt;Lake&gt;&#039;s own account</a>'), 'the detailed reports say whose account they cover');
ft_check(str_contains($send(3, 'bitdefender.php?tab=products&client_id=1')[1], 'Not checked yet. Milepost checks this in the background.'), 'what nobody knows yet says so');
ft_same([], $asked(), 'no page asked Bitdefender anything');
unlink("$app/down");

/* ── With saved answers ── */
$job();
$shown = [];
foreach ([1, 3] as $uid) foreach ($tabs as $tab => $heading) foreach ([0, 1, 3, 4] as $client) $shown[$uid][$tab][$client] = $send($uid, "bitdefender.php?tab=$tab&client_id=$client")[1];
ft_same([], $asked(), 'still nothing');
ft_check(preg_match('~href="agent\.php\?id=11&amp;[^"]*">PC-11</a>(?:(?!</tr>).)*<span class="tag[^"]*">Protected</span>~s', $shown[3]['computers'][1]) === 1, 'the saved verdict');
ft_check(str_contains($shown[3]['computers'][1], 'Checked 6 minutes ago ('), 'and when it was read');
ft_check(str_contains($shown[3]['computers'][3], 'is not connected to a Bitdefender company yet.') && str_contains($shown[3]['computers'][4], 'is not connected to a Bitdefender company yet.'), 'a client that is not connected');
ft_check(str_contains($shown[3]['products'][1], 'Package &lt;A&gt;') && str_contains($shown[3]['products'][3], 'Client installation packages are not connected yet.'), 'a client\'s packages');
ft_check(str_contains($shown[3]['products'][0], 'No eligible Windows packages were reported.'), 'the account\'s packages');
ft_check(str_contains($shown[3]['billing'][0], 'Account report: Connected account'), 'licenses');
ft_check(str_contains($shown[1]['setup'][0], 'Company &lt;1&gt;') && str_contains($shown[1]['setup'][0], '<strong>1</strong> connected'), 'which clients are connected');
ft_check(str_contains($shown[1]['setup'][1], 'Connected and verified') && str_contains($shown[1]['setup'][1], 'Plan: Secure Plus') && str_contains($shown[1]['setup'][1], 'Made &lt;here&gt;'), 'one client: the company, the plan and what was created');
ft_check(str_contains($shown[1]['setup'][3], 'name="company_ref"') && str_contains($shown[1]['setup'][3], 'Company &lt;3&gt;'), 'a free company can be chosen');
ft_check(!str_contains($shown[3]['setup'][3], 'name="company_ref"') && !str_contains($shown[3]['setup'][1], 'Made &lt;here&gt;'), 'by an administrator only');
foreach ($tabs as $tab => $heading) ft_same($tab === 'deployments' ? 0 : 1, $sections($shown[1][$tab][0]), "$tab: one part that newer answers replace");

/* ── That part alone ── */
foreach (['computers', 'products', 'billing', 'setup'] as $tab) foreach ($tab === 'billing' ? [0] : [0, 1, 3] as $client) {
    [$status, $part, $headers] = $send(1, "bitdefender.php?tab=$tab&client_id=$client&fragment=$tab");
    ft_same([200, "bitdefender-$tab", 'text/html; charset=utf-8'], [$status, $headers['x-milepost-fragment'] ?? '', strtolower($headers['content-type'] ?? '')], "$tab part of client $client");
    ft_check(str_contains($shown[1][$tab][$client], trim($part)) && str_starts_with(trim($part), '<div data-bd-saved-results>'), 'is exactly what the page shows');
    ft_check(str_starts_with($headers['cache-control'] ?? '', 'no-store') && isset($headers['content-security-policy']), 'under the same rules');
}
ft_check(str_contains($send(3, 'bitdefender.php?tab=computers&client_id=1&q=pc-10&fragment=computers')[1], 'PC-10') && !str_contains($send(3, 'bitdefender.php?tab=computers&client_id=1&q=pc-10')[1], 'PC-11'), 'a search');
ft_same([], $asked(), 'the parts ask nothing either');

/* ── Bitdefender answers everything about a client except its plan ── */
$check = static function (int $uid) use ($pdo, $send, $csrf, $asked): array {
    $pdo->exec('UPDATE bitdefender_saved_status SET attempted_at=NULL');
    return [json_decode($send($uid, 'bitdefender_refresh.php', ['csrf' => $csrf, 'tab' => 'setup', 'client_id' => '1', 'now' => '1'])[1], true)['result'], $asked()];
};
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='plan'");
core_test_put("$app/refuse-subscription", '1');
ft_same(['saved', ['GET 0 customer-companies']], $check(3), 'a technician checks what a technician sees there');
ft_same(['failed', ['GET 1 subscription', 'GET 1 provisions', 'GET 0 customer-companies']], $check(1), 'an administrator checks the plan and the creations too');
$html = $send(1, 'bitdefender.php?tab=setup&client_id=1')[1];
ft_check(str_contains($html, 'Connected and verified') && str_contains($html, 'Made &lt;here&gt;') && str_contains($html, 'Checked less than a minute ago ('), 'the rest is shown with its time');
ft_check(str_contains($html, 'Plan: not known yet. You can save the EDR choice without it.') && preg_match('~data-bd-plan-failed>The last try, less than a minute ago \(~', $html) === 1 && !str_contains($html, 'data-bd-failed'), 'and the plan is what is missing');
$with(['customer_auto_provision_enabled' => false]);
ft_same(['saved', ['GET 1 provisions', 'GET 0 customer-companies']], $check(1), 'without automatic setup nobody sees the plan, so nobody asks for it');
ft_check(!str_contains($send(1, 'bitdefender.php?tab=setup&client_id=1')[1], 'The last try'), 'nor does the page say that it is missing');
$with([]);
unlink("$app/refuse-subscription");
$job();

/* ── Who may open what ── */
foreach (['tab=computers&client_id=2', 'tab=computers&client_id=999', 'tab=other', 'client_id=01', 'tab=setup&state=look', 'tab=deployments&client_id=1&fragment=deployments', 'tab=setup&client_id=1&fragment=products',
    'tab=computers&client_id=1&state=other', 'tab=computers&client_id=1&page=0', 'tab=computers&client_id=1&agent_id=2', 'tab=computers&client_id=1&agent_id=30', 'tab=computers&client_id=1&agent_id=12',
    'tab=computers&client_id=1&agent_id=10&fragment=computers', 'tab=setup&client_id=1&agent_id=10', 'tab=computers&client_id=1&extra=1'] as $bad) {
    ft_same(404, $send(1, "bitdefender.php?$bad")[0], $bad);
}
foreach (['bitdefender.php?client_id=1', 'bitdefender_review.php?client_id=1&agent_id=10'] as $route) ft_same(302, $send(null, $route)[0], "$route: nobody signed in");
ft_same([], $asked(), 'Bitdefender heard of none of it');

/* ── One computer: the page at once, its live review from its own address ── */
$one = 'bitdefender.php?tab=computers&client_id=1&agent_id=10';
$live = 'bitdefender_review.php?client_id=1&agent_id=10';
[$status, $html, $headers] = $send(3, $one);
ft_same([200, []], [$status, $asked()], 'the page of one computer asks nothing');
ft_check(str_contains($html, 'data-bd-panel-src="bitdefender_review.php?client_id=1&amp;agent_id=10&amp;fragment=1"') && preg_match('~<strong>From the last check, [^<]+ ago \((?:[A-Z][a-z]{2} \d{1,2}, )?\d\d:\d\d UTC\):</strong>~', $html) === 1 && !str_contains($html, 'review_token'), 'it knows the last check and offers no installation');
preg_match('/connect-src ([^;]+)/', $headers['content-security-policy'] ?? '', $connect);
ft_check(str_ends_with($connect[1] ?? '', '/bitdefender_review.php') && !str_contains($connect[1], ' '), 'its script may ask for the review and nothing else: ' . ($connect[1] ?? ''));
ft_check(!str_contains($headers['content-security-policy'], 'westy.8westit.com') && !str_contains($html, 'name="q" type="search" placeholder="Search Milepost'), 'in the shell for pages with secrets');
[$status, $part, $headers] = $send(3, "$live&fragment=1");
ft_same([200, 'bitdefender-review'], [$status, $headers['x-milepost-fragment'] ?? ''], 'the live review');
ft_same(['GET 1 packages', 'GET 1 endpoints'], $asked(), 'reads the client now');
ft_check(str_starts_with(trim($part), '<section id="client-installation"') && str_ends_with(trim($part), '</section>') && !str_contains($part, '<html'), 'one section');
ft_check(preg_match('~<form method="post" action="bitdefender\.php\?tab=computers&amp;client_id=1&amp;agent_id=10"[^>]*data-bd-install-form="10"~', $part) === 1, 'whose form goes to the page');
ft_check(preg_match('/name="review_token" value="([a-f0-9]{48})"/', $part, $token) === 1, 'with this review');
[$status, $whole, $headers] = $send(3, $live);
ft_check($status === 200 && str_ends_with(trim($whole), '</html>') && str_contains($whole, 'name="review_token"') && str_contains($whole, 'assets/js/bitdefender-panel.js') && str_contains($headers['content-security-policy'], "connect-src 'none'"),
    'without a script it is a page of its own, and that page connects to nothing');
$asked();
foreach (['client_id=1&agent_id=2', 'client_id=1&agent_id=30', 'client_id=1&agent_id=12', 'client_id=2&agent_id=2', 'client_id=3&agent_id=10', 'client_id=1', 'client_id=1&agent_id=10&extra=1', 'client_id=1&agent_id=010', 'client_id=1&agent_id=10&fragment=2'] as $bad) {
    ft_same(404, $send(1, "bitdefender_review.php?$bad")[0], "review: $bad");
}
[$status, , $headers] = $send(1, $live, ['csrf' => $csrf]);
ft_same([405, 'GET', []], [$status, $headers['allow'] ?? '', $asked()], 'the review only reads');

/* ── Threats: nothing of them while the switch is off ── */
$threats = 'bitdefender.php?tab=threats&client_id=1';
$threat = 'bitdefender_threat.php?client_id=1&incident=' . $incident['incident_ref'];
foreach ([$threats, "$threats&fragment=threats", $threat, "$threat&fragment=1"] as $route) ft_same(404, $send(1, $route)[0], "$route: switched off");
$html = $send(3, 'bitdefender.php?client_id=1')[1];
ft_check(!str_contains($html, 'tab=threats') && !str_contains($html, 'open threat') && str_contains($html, 'show the details of an incident'), 'no tab, no count, no promise');
ft_same([], $asked(), 'and nobody is asked');
$with(['customer_incidents_enabled' => true]);
$raw['customer_incidents_enabled'] = true;
ft_check(str_contains($send(3, $threats)[1], 'This client&#039;s threats have not been read yet.'), 'before the first check');
$job();

/* ── The list and one threat, for an administrator and a technician ── */
foreach ([1, 3] as $uid) {
    foreach ([0, 1, 3, 4] as $client) {
        [$status, $html, $headers] = $send($uid, "bitdefender.php?tab=threats&client_id=$client");
        ft_check($status === 200 && str_ends_with(trim($html), '</html>') && str_contains($html, 'data-tab="threats" aria-current="page"') && str_starts_with($headers['cache-control'] ?? '', 'no-store'), "threats of client $client for user $uid");
        ft_same($client <= 1, str_contains($html, 'Bad &lt;script&gt;.<wbr>Name'), "the threat where it belongs: $client");
        ft_check(!str_contains($html, 'No open threats.'), 'not every client is known');
        [, $part, $headers] = $send($uid, "bitdefender.php?tab=threats&client_id=$client&fragment=threats");
        ft_check(($headers['x-milepost-fragment'] ?? '') === 'bitdefender-threats' && str_contains($html, trim($part)), 'the part alone is what the page shows');
    }
}
$html = $send(3, 'bitdefender.php?client_id=1')[1];
ft_check(str_contains($html, 'href="bitdefender.php?tab=threats&amp;client_id=1&amp;agent_id=11">1 open threat</a>') && str_contains($html, 'Show the threats Bitdefender found') && !str_contains($html, 'show the details of an incident'),
    'the computer\'s row leads to its threats, and the page says what it can do');
$html = $send(3, "$threats&agent_id=11")[1];
ft_check(str_contains($html, 'Only threats on <strong>PC-11</strong>.') && str_contains($html, 'Bad &lt;script&gt;') && !str_contains($html, 'id="client-installation"'), 'one computer\'s threats');
ft_check(str_contains($html, 'data-mp-palette-open'), 'are an ordinary page: ' . substr($html, 0, 200));
$html = $send(3, "$threats&agent_id=10")[1];
ft_check(str_contains($html, 'Milepost doesn&#039;t know which Bitdefender record belongs to PC-10, so it can&#039;t say which threats are on it.') && !str_contains($html, 'No open threats')
    && !str_contains($html, 'Bad &lt;script') && str_contains($html, '>Show all threats of this client</a>'), 'of another computer nobody knows the record, so nothing is said about it');
foreach (["$threats&agent_id=30", "$threats&agent_id=12", "$threats&state=look", 'bitdefender.php?tab=threats&agent_id=11', 'bitdefender.php?tab=threats&client_id=2'] as $bad) ft_same(404, $send(1, $bad)[0], $bad);
ft_same(403, $send(1, $threats, ['csrf' => $csrf])[0], 'nothing can be sent to it');
[$status, $html, $headers] = $send(3, $threat);
ft_same([200, []], [$status, $asked()], 'a threat opens without asking Bitdefender');
preg_match('/connect-src ([^;]+)/', $headers['content-security-policy'] ?? '', $connect);
ft_check(str_contains($html, 'Bad &lt;script&gt;.Name') && str_contains($html, 'From the last check, 6 minutes ago') && str_contains($html, 'href="agent.php?id=11"') && preg_match('~<title>[^<]*Bad~', $html) === 0
    && str_starts_with($headers['cache-control'] ?? '', 'no-store'), 'with what the last check knew, and no attacker\'s text in the title');
ft_check(str_ends_with($connect[1] ?? '', '/bitdefender_threat.php') && !str_contains($connect[1], ' ') && !str_contains($html, 'westy.8westit.com'), 'its scripts may ask this one page and nothing else, and no script from Westy\'s own address is there');
ft_check(!str_contains($html, 'westy-threat'), 'nor is Westy\'s card while it is switched off');
$viewed = static fn(): array => $pdo->query("SELECT CONCAT_WS('|', user_id, agent_id, detail) FROM audit_log WHERE action='bitdefender_threat_viewed'")->fetchAll(PDO::FETCH_COLUMN);
ft_same([], $viewed(), 'not a view yet');
$before = $pdo->query("SELECT payload FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=1")->fetchColumn();
[$status, $part, $headers] = $send(3, "$threat&fragment=1");
ft_same([200, 'bitdefender-threat', ['GET 1 ' . $incident['incident_ref']]], [$status, $headers['x-milepost-fragment'] ?? '', $asked()], 'the details: one question');
ft_same(["default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", 'no-referrer'], [$headers['content-security-policy'] ?? '', $headers['referrer-policy'] ?? ''],
    'opened by itself it runs, loads, sends and frames nothing, and tells nobody its address');
ft_check(str_starts_with(trim($part), '<section id="bd-threat"') && str_ends_with(trim($part), '</section>') && str_contains($part, 'PRIVATE-COMMAND &lt;b&gt;') && preg_match('~Read from Bitdefender at \d\d:\d\d UTC:~', $part) === 1 && str_starts_with($headers['cache-control'] ?? '', 'no-store'), 'one section with the time it was read, never cached');
ft_same(['3|client=1 incident=501'], $viewed(), 'one line in the audit log, without what it said');
ft_same([$before, false], [$pdo->query("SELECT payload FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=1")->fetchColumn(), str_contains($before, 'PRIVATE')], 'and nothing is kept');
$whole = $send(1, "$threat&live=1");
ft_check($whole[0] === 200 && str_ends_with(trim($whole[1]), '</html>') && str_contains($whole[1], 'PRIVATE-COMMAND') && !str_contains($whole[1], 'data-bd-panel-src'), 'without a script it is a page of its own');
$asked();
[$status, $part] = $send(3, 'bitdefender_threat.php?client_id=1&fragment=1&incident=' . bd_test_incident_ref(9));
ft_check($status === 200 && str_contains($part, 'Bitdefender no longer lists this threat for this client.'), 'one that is gone');
[$status, $part] = $send(3, 'bitdefender_threat.php?client_id=4&incident=' . $incident['incident_ref']);
ft_check($status === 200 && str_contains($part, 'not connected to a Bitdefender company') && !str_contains($part, 'Bad &lt;'), 'another client learns nothing of it');
$asked();
core_test_put("$app/refuse-" . $incident['incident_ref'], '1');
$answer = ft_test_request("$threat&fragment=1", 'GET', null, $cookies[3]);
ft_same([503, 'bitdefender-threat'], [$answer[0], $answer[2]['x-milepost-fragment'] ?? ''], 'while Bitdefender is busy the page may try again');
unlink("$app/refuse-" . $incident['incident_ref']);
ft_same(2, count($viewed()), 'nobody saw anything of those');
$asked();

/* ── Two connected clients: neither opens the other's threat, whatever its number ── */
core_test_put("$app/bound.json", '[1,3]');
$job();
$before = $viewed();
foreach ([[1, $other], [3, $incident]] as [$client, $foreign]) foreach (['fragment', 'live'] as $way) {
    [$status, $html] = $send(3, "bitdefender_threat.php?client_id=$client&$way=1&incident=" . $foreign['incident_ref']);
    ft_same([200, ["GET $client " . $foreign['incident_ref']]], [$status, $asked()], "client $client is the one that is asked about ($way)");
    ft_check(str_contains($html, 'Bitdefender no longer lists this threat for this client.') && !str_contains($html, 'PRIVATE-COMMAND') && !str_contains($html, '.Detection') && !str_contains($html, 'Bad &lt;')
        && !str_contains($html, 'Incident 501'), "and learns nothing of the other one's threat ($way)");
}
ft_same($before, $viewed(), 'which is no view');
[$status, $html] = $send(3, 'bitdefender_threat.php?client_id=3&fragment=1&incident=' . $other['incident_ref']);
ft_check($status === 200 && str_contains($html, 'Other.Detection') && str_contains($html, 'PRIVATE-COMMAND') && $asked() === ['GET 3 ' . $other['incident_ref']], 'its own client opens it');
ft_same([...$before, '3|client=3 incident=501'], $viewed(), 'and that is a view of client 3');
core_test_put("$app/bound.json", '[1]');
$job();
foreach (['client_id=2', 'client_id=999', 'client_id=01', 'client_id=1&extra=1', 'client_id=1&live=2', 'client_id=1&fragment=2'] as $bad) ft_same(404, $send(1, "bitdefender_threat.php?$bad&incident=" . $incident['incident_ref'])[0], "threat: $bad");
foreach (['', '&incident=501', '&incident[]=x'] as $bad) ft_same(404, $send(1, "bitdefender_threat.php?client_id=1$bad")[0], "threat: $bad");
ft_same([302, 302], [$send(null, $threat)[0], $send(null, $threats)[0]], 'nobody signed in');
ft_same([405, 'GET'], [($no = $send(1, $threat, ['csrf' => $csrf]))[0], $no[2]['allow'] ?? ''], 'it only reads');
ft_same([], $asked(), 'Bitdefender heard of none of it');

/* ── Westy's diagnosis: only with its own switch and its table ── */
$card = "$threat&fragment=diagnosis";
$ask = ['csrf' => $csrf, 'action' => 'start', 'client_id' => '1', 'incident' => $incident['incident_ref'], 'agent_id' => '11'];
$rows = static fn(): array => $pdo->query("SELECT CONCAT_WS('|', client_id, agent_id, user_id, incident_number, state, reason) FROM westy_threat_diagnoses ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
ft_same([404, 404], [$send(3, $card)[0], $send(3, 'westy_threat.php', $ask)[0]], 'switched off');
$pdo->exec('DROP TABLE IF EXISTS westy_threat_diagnoses');
$with(['customer_incidents_enabled' => true, 'threat_diagnosis_enabled' => true]);
[$status, $html] = $send(3, $threat);
ft_check($status === 200 && !str_contains($html, 'westy-threat') && $send(3, $card)[0] === 404 && $send(3, 'westy_threat.php', $ask)[0] === 404, 'before its table is there the page is as it was');
mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-24_westy_threat_diagnoses.sql'));
$views = $viewed();
[$status, $html, $headers] = $send(3, $threat);
preg_match('/connect-src ([^;]+)/', $headers['content-security-policy'] ?? '', $connect);
ft_check($status === 200 && str_contains($html, '>Ask Westy to investigate</button>') && str_contains($html, 'Computer: <strong>PC-11</strong>') && str_contains($html, 'Westy permission is Ask first') && strpos($html, 'id="westy-threat"') < strpos($html, 'id="bd-threat"'), 'the card stands above the threat and knows its computer');
ft_check(str_ends_with($connect[1] ?? '', '/bitdefender_threat.php') && !str_contains($connect[1], ' ') && !str_contains($html, 'westy.8westit.com') && str_contains($html, 'assets/js/westy-threat.js'), 'its script asks this one page, and still no script from Westy\'s own address is there');
preg_match('~<section id="westy-threat".*?</section>~s', $html, $section);
ft_check(!str_contains($section[0], 'Bad ') && !str_contains(str_replace($csrf, '', $section[0]), '501'), 'nothing Bitdefender wrote is in the card');
[$status, $part, $headers] = $send(3, $card);
ft_same([200, 'westy-threat', $section[0], []], [$status, $headers['x-milepost-fragment'] ?? '', trim($part), $asked()], 'the card alone is what the page shows, and Bitdefender is not asked');
ft_same(["default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", 'no-referrer', $views], [$headers['content-security-policy'] ?? '', $headers['referrer-policy'] ?? '', $viewed()], 'under the strictest rules, and it is no view of the threat');
ft_check(str_starts_with($headers['cache-control'] ?? '', 'no-store'), 'never cached');
foreach (["$card&extra=1", str_replace('client_id=1', 'client_id=2', $card), str_replace('client_id=1', 'client_id=4', $card), "$threat&fragment=other", "$threat&fragment[]=1"] as $bad) ft_same(404, $send(1, $bad)[0], $bad);
ft_same([$part, []], [$send(3, "$card&live=1")[1], $asked()], 'whatever stands beside it, nobody asks Bitdefender');
// What the live answers said is in the person's session.
$forget = static fn() => core_test_put($sessions[3], serialize(array_diff_key(unserialize((string)file_get_contents($sessions[3])), ['westy_threat_live' => 0])));
$forget();
ft_check(str_contains($html = $send(3, 'bitdefender_threat.php?client_id=3&incident=' . $other['incident_ref'])[1], 'not connected to a Bitdefender company. Connect it') && !str_contains($html, 'action="westy_threat.php"'), 'the last answer said that this client is not connected');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=3");
$html = $send(3, 'bitdefender_threat.php?client_id=3&incident=' . $other['incident_ref'])[1];
ft_check(str_contains($html, 'None of this client&#039;s Windows computers is online now.'), 'another client has its own computers');
core_test_put("$app/online.json", '[10]');
$html = $send(3, $threat)[1];
ft_check(str_contains($html, 'PC-11 is offline now.') && !str_contains($html, 'action="westy_threat.php"'), 'its computer is offline: no button, and no other computer');
core_test_put("$app/online.json", '[10,11,2,30]');
$forget();
$kept = $pdo->query("SELECT payload FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=1")->fetchColumn();
$pdo->exec("UPDATE bitdefender_saved_status SET payload=JSON_OBJECT('v', JSON_EXTRACT(payload, '$.v'), 'd', JSON_OBJECT('refused', CAST('true' AS JSON))) WHERE kind='incidents' AND scope_id=1");
$html = $send(3, $threat)[1];
ft_check(str_contains($html, 'doesn&#039;t let Milepost read this client&#039;s threats. Check the client') && !str_contains($html, 'action="westy_threat.php"') && $asked() === [], 'Bitdefender lets nobody read it: that is said, and no button');
ft_check($send(3, "$threat&fragment=1")[0] === 200 && count($asked()) === 1 && str_contains($send(3, $card)[1], 'action="westy_threat.php"') && str_contains($send(3, $threat)[1], 'action="westy_threat.php"'), 'a live answer counts more than the saved one: it can be read again');
$pdo->prepare("UPDATE bitdefender_saved_status SET payload=? WHERE kind='incidents' AND scope_id=1")->execute([$kept]);
$forget();
core_test_put("$app/incidents.json", json_encode([1 => $other, 3 => $other]));
ft_check(str_contains($send(3, $card)[1], 'action="westy_threat.php"') && str_contains($send(3, "$threat&fragment=1")[1], 'no longer lists this threat'), 'saved as there, but gone when the page asks');
foreach ([$card, $card, $threat] as $n => $page) ft_check(str_contains($html = $send(3, $page)[1], 'no longer has this threat') && !str_contains($html, 'action="westy_threat.php"'), "then the card offers nothing, now and later: $n");
ft_same([303, 0], [$send(3, 'westy_threat.php', $ask)[0], (int)$pdo->query('SELECT COUNT(*) FROM westy_threat_diagnoses')->fetchColumn()], 'and a button drawn before that starts nothing');
ft_check(str_contains($send(3, $threat)[1], '<p class="alert" role="alert">Bitdefender no longer has this threat.</p>'), 'which is said');
$asked();
core_test_put("$app/incidents.json", json_encode([1 => $incident, 3 => $other]));
$forget();

/* ── Asking, and stopping ── */
ft_same([302, 405, 'POST'], [$send(null, 'westy_threat.php', $ask)[0], ($no = $send(1, 'westy_threat.php'))[0], $no[2]['allow'] ?? ''], 'only someone signed in, and only by sending');
ft_same(403, $send(3, 'westy_threat.php', ['csrf' => 'x'] + $ask)[0], 'not from another page');
foreach ([['action' => 'other'], ['action' => ['start']], ['client_id' => '01'], ['incident' => '501'], ['incident' => ['x']], ['extra' => '1'], ['action' => 'stop'], ['return' => 'https://bad.example.invalid']] as $bad) ft_same(400, $send(3, 'westy_threat.php', $bad + $ask)[0], json_encode($bad));
foreach (['2', '4', '999'] as $client) ft_same(404, $send(3, 'westy_threat.php', ['client_id' => $client] + $ask)[0], "client $client");
ft_same([], $rows(), 'nothing of it was saved');
foreach (['2', '30', '12', 'x'] as $foreign) {
    ft_same([303, "$threat#westy-threat"], [($answer = $send(3, 'westy_threat.php', ['agent_id' => $foreign] + $ask))[0], $answer[2]['location'] ?? ''], "computer $foreign leads back to the threat");
    ft_check(preg_match('~<p class="alert" role="alert">Westy can&#039;t look at that computer~', $send(3, $threat)[1]) === 1, 'which says why not');
}
ft_same([], $rows(), 'and still nothing');
$answer = $send(3, 'westy_threat.php', $ask);
ft_same([303, "$threat#westy-threat", ['1|11|3|501|waiting|'], []], [$answer[0], $answer[2]['location'] ?? '', $rows(), $asked()], 'a request is saved and nobody waits for Bitdefender');
ft_check(!str_contains($send(3, $card)[1], 'Westy is on it.') && !str_contains($send(3, 'bitdefender_threat.php?client_id=3&incident=' . $other['incident_ref'])[1], 'Westy is on it.'), 'neither the card alone nor another threat takes the notice');
$html = $send(3, $threat)[1];
ft_check(str_contains($html, '<p class="alert alert-ok" role="status">Westy is on it.</p>') && str_contains($html, 'data-westy-src="bitdefender_threat.php?client_id=1&amp;incident=' . $incident['incident_ref'] . '&amp;fragment=diagnosis" data-westy-poll>') && str_contains($html, 'Westy is starting.') && !str_contains($html, 'value="start"'), 'the page says so and follows it');
ft_check(!str_contains($send(3, $threat)[1], 'Westy is on it.'), 'once');
$send(1, 'westy_threat.php', $ask);
ft_check(str_contains($send(1, $threat)[1], 'Westy is already looking at this threat.') && count($rows()) === 1, 'one at a time');
$asking = (int)$pdo->query('SELECT MAX(id) FROM westy_threat_diagnoses')->fetchColumn();
$stop = ['csrf' => $csrf, 'action' => 'stop', 'client_id' => '1', 'incident' => $incident['incident_ref'], 'id' => (string)$asking];
$send(3, 'westy_threat.php', ['client_id' => '3', 'incident' => $other['incident_ref']] + $stop);
ft_check(str_contains($send(3, 'bitdefender_threat.php?client_id=3&incident=' . $other['incident_ref'])[1], 'Westy was not stopped.') && $rows() === ['1|11|3|501|waiting|'], 'not through another threat');
$pdo->exec("UPDATE westy_threat_diagnoses SET user_id=1 WHERE id=$asking");
$html = $send(3, $threat)[1];
$send(3, 'westy_threat.php', $stop);
ft_check(!str_contains($html, 'value="stop"') && $rows() === ['1|11|1|501|waiting|'], 'nor by someone who did not ask for it');
$pdo->exec("UPDATE westy_threat_diagnoses SET user_id=3 WHERE id=$asking");
$answer = $send(1, 'westy_threat.php', $stop);
ft_same([303, "$threat#westy-threat", ['1|11|3|501|stopped|stopped']], [$answer[0], $answer[2]['location'] ?? '', $rows()], 'an administrator can stop it');
$html = $send(3, $threat)[1];
ft_check(str_contains($html, '>Ask Westy again</button>') && !str_contains($html, 'data-westy-poll'), 'and it can be asked again');

/* ── What Westy wrote ── */
$pdo->prepare("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,problem,status,permission_snapshot,report) VALUES(1,3,11,'Investigate','done','ask',?)")
    ->execute(["Verdict: suspicious\nIn short: Look at <img src=x onerror=alert(1)>.\nNext step: Read https://bad.example.invalid first.\n\nMore <b>words</b>."]);
$pdo->prepare("UPDATE westy_threat_diagnoses SET state='done',reason='',session_id=?,mail_state='sent',started_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP(),mail_at=UTC_TIMESTAMP() WHERE id=?")->execute([(int)$pdo->lastInsertId(), $asking]);
$html = $send(3, $card)[1];
ft_check(str_contains($html, 'Needs a closer look') && str_contains($html, 'Look at &lt;img src=x onerror=alert(1)&gt;.') && str_contains($html, 'More &lt;b&gt;words&lt;/b&gt;.') && !str_contains($html, '<img') && !str_contains($html, 'href="https'), 'is text: no markup, no link');
ft_check(str_contains($html, 'href="westy_diag.php?session=') && preg_match('~<dt>Email</dt><dd>Sent at \d\d:\d\d UTC\.</dd>~', $html) === 1, 'with the way to its checks and what became of the email');
$with(['customer_incidents_enabled' => true]);
ft_check(!str_contains($send(3, $threat)[1], 'westy-threat') && $send(3, $card)[0] === 404 && $send(3, 'westy_threat.php', $ask)[0] === 404, 'switched off again, all of it is gone');
ft_same([], $asked(), 'and Bitdefender was never asked');
$with([]);
unset($raw['customer_incidents_enabled']);
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='incidents'");

/* ── Detections: nothing of them while the switch is off ── */
$detections = 'bitdefender.php?tab=detections&client_id=1';
foreach ([$detections, "$detections&fragment=detections", 'bitdefender.php?tab=detections'] as $route) foreach ([1, 3] as $uid) ft_same(404, $send($uid, $route)[0], "$route: switched off");
$tabOf = static fn(int $uid): array => array_map(static fn(string $route): bool => str_contains($send($uid, $route)[1], 'tab=detections'), ['bitdefender.php?client_id=1', 'security.php']);
$reports = $send(3, 'security.php');
ft_check($reports[0] === 200 && str_contains($reports[1], 'aria-label="Protection sections"'), 'the detailed reports open');
ft_same([[false, false], [false, false]], [$tabOf(1), $tabOf(3)], 'no tab, there or here');
$computer = static fn(int $uid, string $route = 'bitdefender.php?tab=computers&client_id=1'): string => preg_match('~<tr data-bd-computer-row(?:(?!</tr>).)*>PC-11</a>(?:(?!</tr>).)*~s', $send($uid, $route)[1], $m) === 1 ? $m[0] : '';
$with(['customer_events_enabled' => 'true']);
ft_same([404, [false, false]], [$send(1, $detections)[0], $tabOf(1)], 'nor with a switch that is not exactly true');
$both = ['customer_events_enabled' => true, 'customer_incidents_enabled' => true];
$with($both);
$raw = $both + $raw;
ft_same([[true, true], [true, true]], [$tabOf(1), $tabOf(3)], 'with it an administrator and a technician have the tab');
ft_check(preg_match('~data-tab="threats"[^>]*>Threats</a><a [^>]*data-tab="detections"~', $send(3, 'security.php')[1]) === 1, 'right after Threats');
ft_check(str_contains($send(3, $detections)[1], 'This client&#039;s detections have not been read yet.'), 'before the first check');
$job();
$asked();
foreach ([1, 3] as $uid) {
    foreach ([0, 1, 3, 4] as $client) {
        [$status, $html, $headers] = $send($uid, "bitdefender.php?tab=detections&client_id=$client");
        ft_check($status === 200 && str_ends_with(trim($html), '</html>') && str_contains($html, 'data-tab="detections" aria-current="page"') && str_starts_with($headers['cache-control'] ?? '', 'no-store'), "detections of client $client for user $uid");
        ft_same($client <= 1, str_contains($html, '<bdi>Bad &lt;script&gt;.<wbr>Sample</bdi>'), "where they belong: $client");
        [, $part, $headers] = $send($uid, "bitdefender.php?tab=detections&client_id=$client&fragment=detections");
        ft_check(($headers['x-milepost-fragment'] ?? '') === 'bitdefender-detections' && str_contains($html, trim($part)) && str_starts_with(trim($part), '<div data-bd-saved-results>'), 'the part alone is what the page shows');
    }
}
$html = $send(3, $detections)[1];
preg_match_all('/href="([^"]*)"/', substr($html, strpos($html, 'data-bd-saved-results')), $links);
ft_check(in_array('agent.php?id=11', $links[1], true) && str_contains($html, 'Unknown &quot;PC&quot; <small>No matching computer known in Milepost</small>'), 'a computer Milepost knows is a link, by its second reference too, and another one is not');
ft_check(preg_grep('/javascript|bad\.example/i', $links[1]) === [] && str_contains($html, '<bdi>javascript:alert(1)</bdi>') && preg_match('~<title>[^<]*Bad~', $html) === 0, 'what an attacker wrote is no link and no title');
ft_check(str_contains($html, 'Bitdefender has been set up to send them since '), 'with the time since when that is all');
// The way to one computer's detections begins at that computer, in the list of one client and of all.
foreach (['bitdefender.php?tab=computers&client_id=1', 'bitdefender.php?tab=computers', 'bitdefender.php?tab=computers&client_id=1&fragment=computers'] as $route) {
    ft_same(1, preg_match('~<a class="bd-row-threats" href="([^"]*tab=detections[^"]*)">1 detection in the last 30 days</a>~', $computer(3, $route), $way), "a link beside the computer: $route");
    [$status, $html] = $send(3, html_entity_decode($way[1]));
    ft_same([200, 1, true, true], [$status, substr_count($html, '<tr data-bd-detection-row>'), str_contains($html, 'Bad &lt;script&gt;.<wbr>Sample'), str_contains($html, 'Only detections on <strong>PC-11</strong>.')], 'opens as many as it says');
}
$with(['customer_incidents_enabled' => true]);
ft_same([true, false], [str_contains($computer(3), 'open threat'), str_contains($computer(3), 'tab=detections')], 'with events off, only the threats have one');
$with($both);
$html = $send(3, "$detections&kind=phishing&q=login&agent_id=11")[1];
ft_check(str_contains($html, 'Only detections on <strong>PC-11</strong>.') && str_contains($html, 'No phishing detections match your search.') && str_contains($html, 'data-bd-src="bitdefender.php?tab=detections&amp;client_id=1&amp;agent_id=11&amp;kind=phishing&amp;q=login&amp;fragment=detections"'),
    'newer results are asked for with the same filter, search and computer');
foreach (["$detections&agent_id=30", "$detections&agent_id=12", "$detections&kind=other", "$detections&state=all", 'bitdefender.php?tab=detections&agent_id=11', 'bitdefender.php?tab=detections&client_id=2', "$threats&kind=malware"] as $bad) ft_same(404, $send(1, $bad)[0], $bad);
ft_same([403, 302], [$send(1, $detections, ['csrf' => $csrf])[0], $send(null, $detections)[0]], 'nothing can be sent to it, and nobody signed in');
ft_same([], $asked(), 'and opening it asked nobody');
$pdo->exec("UPDATE bitdefender_saved_status SET attempted_at=NULL WHERE kind='detections'");
$check = json_decode($send(3, 'bitdefender_refresh.php', ['csrf' => $csrf, 'tab' => 'detections', 'client_id' => '1', 'now' => '1'])[1], true);
ft_same(['saved', ['GET 1 detections']], [$check['result'], $asked()], 'Check now asks one question about this client');
$html = $send(3, $threats)[1];
ft_check(str_contains($html, 'Bad &lt;script&gt;.<wbr>Name') && str_contains($html, 'Open <small>1</small>') && !str_contains($html, 'javascript:alert(1)'), 'Threats shows its own as before');
// Another tenant has one too, saved under the same Gateway name: only the tenant keeps them apart.
tenant_unbind();
tenant_scope(2, static function () use ($pdo, $raw): void {
    $ticket = mp_bd_saved_begin($pdo, mp_bd_saved_source('8west', $raw), 2, 'detections');
    ft_same(true, mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'data' => ['delivery' => bd_test_delivery(), 'total' => 1, 'items' => [bd_test_detection(5, ['name' => 'Foreign.Sample'])]]]), 'theirs is saved');
});
tenant_bind(1);
$own = $send(1, 'bitdefender.php?tab=detections')[1];
ft_same([true, false], [str_contains($own, 'Bad &lt;script&gt;'), str_contains($own, 'Foreign')], 'it is not among all clients');
ft_same(404, $send(1, 'bitdefender.php?tab=detections&client_id=2')[0], 'nor does its client open');
// A tenant without a client.
$pdo->exec('SET FOREIGN_KEY_CHECKS=0');
$pdo->exec('UPDATE clients SET tenant_id=9 WHERE tenant_id=1');
$html = $send(1, 'bitdefender.php?tab=detections')[1];
ft_same([true, false, true], [str_contains($html, 'There are no clients to show yet.'), str_contains($html, 'Open a client'), str_contains($send(1, 'bitdefender.php?tab=threats')[1], 'Open a client')], 'is told so, on this tab');
$pdo->exec('UPDATE clients SET tenant_id=1 WHERE tenant_id=9');
$pdo->exec('SET FOREIGN_KEY_CHECKS=1');
ft_check(str_contains($send(1, 'bitdefender.php?tab=detections')[1], 'Open a client to check it now.'), 'everybody else gets the hint');
// Whoever is neither an administrator nor a technician.
$pdo->exec('ALTER TABLE users MODIFY role VARCHAR(20) NOT NULL');
$pdo->exec("UPDATE users SET role='viewer' WHERE id=3");
ft_same([403, false], [($no = $send(3, $detections))[0], str_contains($no[1], 'Sample')], 'nobody else sees it');
$pdo->exec("UPDATE users SET role='tech' WHERE id=3");
$with([]);
unset($raw['customer_events_enabled'], $raw['customer_incidents_enabled']);
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind IN ('incidents', 'detections')");
$asked();

/* ── Installing from it ── */
$install = ['csrf' => $csrf, 'action' => 'install_computer', 'review_token' => $token[1], 'package_ref' => 'pkg_' . str_repeat('a', 32), 'confirm' => 'install'];
[$status, , $headers] = $send(3, $one, $install);
ft_same([303, "$one#client-installation"], [$status, $headers['location'] ?? ''], 'a refused installation returns to the computer');
$asked();
$html = $send(3, $one)[1];
ft_check(preg_match('~<section id="client-installation"[^>]*>\s*<div data-bd-notice><p role="alert" class="alert">[^<]+</p></div>~', $html) === 1, 'and says why, at the top');
ft_check(!str_contains($send(3, $one)[1], 'role="alert"'), 'once');
$ours = 'bitdefender.php?tab=computers&client_id=1';
[$status, , $headers] = $send(3, $one, ['confirm' => 'INSTALL BITDEFENDER'] + $install);
ft_same([303, $ours, 1, 'bitdefender_install'], [$status, $headers['location'] ?? '', (int)$pdo->query('SELECT COUNT(*) FROM jobs WHERE agent_id=10')->fetchColumn(), $pdo->query('SELECT job_type FROM jobs WHERE agent_id=10')->fetchColumn()],
    'a confirmed one is queued, and goes on in the client\'s list');
$asked();
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=10');
$html = $send(3, $ours)[1];
ft_check(preg_match('~<strong>Installation started on PC-10\.</strong>~', $html) === 1 && strpos($html, 'Installation started on PC-10.') < strpos($html, 'data-bd-saved-results'), 'which says so above the computers');
ft_check(!str_contains($send(3, $ours)[1], 'Installation started'), 'once');
ft_same([], $asked(), 'without asking Bitdefender');
$row = static fn(string $html, string $name): string => preg_match('~<tr data-bd-computer-row(?:(?!</tr>).)*>' . $name . '</a>(?:(?!</tr>).)*~s', $html, $m) === 1 ? $m[0] : '';
$list = $row($html, 'PC-10');
ft_check(str_contains($list, 'data-bd-state="installing"') && str_contains($list, 'Waiting for the computer to check in.') && str_contains($list, '>Watch progress</a>') && !str_contains($list, '>Install</a>'),
    'and its row follows the installation, before Bitdefender knows anything: ' . $list);
ft_same([303, $ours, 1], [($again = $send(3, $one, ['confirm' => 'INSTALL BITDEFENDER'] + $install))[0], $again[2]['location'] ?? '', (int)$pdo->query('SELECT COUNT(*) FROM jobs WHERE agent_id=10')->fetchColumn()], 'the same confirmation sent again installs nothing twice');
ft_check(str_contains($send(3, $ours)[1], '<strong>PC-10</strong>: ' . BD_DEPLOY_ALREADY_RECORDED), 'and says that it was recorded before');
$asked();
$send(3, $one, ['csrf' => 'wrong'] + $install);
ft_same([403, 404], [$send(3, 'bitdefender.php?tab=setup&client_id=1', $install)[0], $send(3, "$one&fragment=computers", $install)[0]], 'not from another address');
$gone = 'bitdefender.php?tab=computers&client_id=1&agent_id=12';
ft_same(303, $send(3, $gone, $install)[0], 'a computer that is gone');
$html = $send(3, $gone)[1];
ft_check(str_contains($html, 'This computer is unavailable.') && !str_contains($html, 'data-bd-panel-src') && str_contains($html, 'PC-11'), 'the reason, and the client\'s list');
ft_same(404, $send(3, $gone)[0], 'once');
$asked();

/* ── What came of installing on several computers waits for the client's own list ── */
$session = unserialize(file_get_contents($sessions[3]));
bd_group_keep_result($session, 1, 1, ['error' => null, 'computers' => [['agent_id' => 10, 'name' => 'PC <10>', 'ok' => true, 'outcome' => 'started', 'message' => 'Queued.'], ['agent_id' => 11, 'name' => 'PC-11', 'ok' => false, 'outcome' => null, 'message' => 'Not now.']]]);
core_test_put($sessions[3], serialize($session));
$started = 'Installation started on 1 of 2 computers.';
foreach (['tab=products&client_id=1', 'tab=computers&client_id=3', 'tab=computers&client_id=0', 'tab=computers&client_id=1&fragment=computers'] as $other) ft_check(!str_contains($send(3, "bitdefender.php?$other")[1], $started), "not shown on $other");
$html = $send(3, 'bitdefender.php?tab=computers&client_id=1')[1];
ft_check(str_contains($html, $started) && str_contains($html, '<strong>PC &lt;10&gt;</strong>: Started.') && strpos($html, $started) < strpos($html, 'data-bd-saved-results'), 'above the list');
ft_check(!str_contains($send(3, 'bitdefender.php?tab=computers&client_id=1')[1], $started), 'once');
ft_same([], $asked(), 'without asking Bitdefender');

/* ── Client setup: every change is checked live, and the page shows the result once ── */
$setup = 'bitdefender.php?tab=setup&client_id=3';
$notice = static fn(string $html): ?array => preg_match('~<p class="bd-notice" role="(status|alert)">([^<]*)</p>~', $html, $m) === 1 ? [$m[1], html_entity_decode($m[2], ENT_QUOTES)] : null;
$connect = ['csrf' => $csrf, 'action' => 'connect_client', 'company_ref' => $company(3), 'confirmation' => 'CONNECT BITDEFENDER CLIENT'];
foreach ([[3, $setup, $connect], [1, 'bitdefender.php?tab=computers&client_id=3', $connect], [1, 'bitdefender.php?tab=products&client_id=3', $connect], [1, 'bitdefender.php?tab=setup&client_id=0', $connect],
    [1, "$setup&fragment=setup", $connect], [1, $setup, ['csrf' => 'wrong'] + $connect], [1, $setup, ['extra' => '1'] + $connect], [1, $setup, ['action' => 'other'] + $connect],
    [1, $setup, ['csrf' => $csrf, 'action' => 'retry_provision', 'kind' => 'company']], [1, $setup, ['csrf' => $csrf, 'action' => 'set_edr_choice', 'edr' => 'maybe']]] as $n => [$uid, $route, $fields]) {
    ft_same(403, $send($uid, $route, $fields)[0], "refused change $n");
}
ft_same([], $asked(), 'none of these reached Bitdefender');
[$status, , $headers] = $send(1, $setup, ['csrf' => $csrf, 'action' => 'setup_provision', 'kind' => 'company']);
ft_same([303, $setup, []], [$status, $headers['location'] ?? '', $asked()], 'automatic setup is queued');
$send(1, "$setup&fragment=setup");
ft_same(['status', 'Bitdefender setup is queued.'], $notice($send(1, $setup)[1]), 'the page says so, whatever the script read first');
ft_same(null, $notice($send(1, $setup)[1]), 'once');
core_test_put("$app/refuse-company", '1');
ft_same([303, ['PUT 3 company']], [$send(1, $setup, $connect)[0], $asked()], 'a connection that Bitdefender refuses');
unlink("$app/refuse-company");
ft_same(null, $pdo->query("SELECT attempted_at FROM bitdefender_saved_status WHERE scope_id=0 AND kind='companies'")->fetchColumn(), 'the company list is asked again at the next visit');
ft_same(['alert', 'This company or client already has an assignment, or its verification changed. Refresh and review the connection.'], $notice($send(1, $setup)[1]), 'is told as a problem');
[$status, , $headers] = $send(1, $setup, $connect);
ft_same([303, $setup, ['PUT 3 company']], [$status, $headers['location'] ?? '', $asked()], 'a connection: one call');
$html = $send(1, $setup)[1];
ft_same(['status', 'Client connection saved. Deployment and licensing are checked separately.'], $notice($html), 'and its result');
ft_check(str_contains($html, 'Not checked yet.') && !str_contains($html, 'name="company_ref"'), 'what was saved before no longer counts');
$job();
ft_check(str_contains($send(1, $setup)[1], 'Connected and verified'), 'the next check knows it');
[$status, , $headers] = $send(1, $setup, ['csrf' => $csrf, 'action' => 'set_edr_choice', 'edr' => 'off']);
ft_same([303, $setup, ['GET 0 customer-companies', 'GET 3 subscription']], [$status, $headers['location'] ?? '', $asked()], 'an EDR choice checks the company and the plan now');
ft_check(str_starts_with($notice($send(1, $setup)[1])[1] ?? '', 'EDR choice saved.') && $pdo->query('SELECT edr_mode FROM bitdefender_client_protection WHERE client_id=3')->fetchColumn() === 'off', 'and is saved');
$setup = 'bitdefender.php?tab=setup&client_id=1';
$check = ['csrf' => $csrf, 'client_id' => '1', 'kind' => 'package', 'operation_ref' => 'op_' . str_repeat('b', 32)];
[$status, , $headers] = $send(1, 'bitdefender_provision.php', $check);
ft_same([303, $setup, ['POST 1 reconcile']], [$status, $headers['location'] ?? '', $asked()], 'checking a creation returns to Client setup');
ft_same(['creations', 'packages'], $pdo->query("SELECT kind FROM bitdefender_saved_status WHERE scope_id=1 AND attempted_at IS NULL ORDER BY kind")->fetchAll(PDO::FETCH_COLUMN), 'where the next visit asks again');
ft_check(str_contains($send(1, $setup)[1], 'Made &lt;here&gt;'), 'and the earlier list stays until then');
// Only a company that is verified changes the client's connection. Anything else must not cost the others their results.
$job();
$left = static fn(): array => $pdo->query("SELECT CONCAT(scope_id, ' ', kind) FROM bitdefender_saved_status WHERE scope_id IN (0,1) AND state<>'none' ORDER BY scope_id, kind")->fetchAll(PDO::FETCH_COLUMN);
$next = static fn(): array => $pdo->query("SELECT CONCAT(scope_id, ' ', kind) FROM bitdefender_saved_status WHERE scope_id IN (0,1) AND attempted_at IS NULL ORDER BY scope_id, kind")->fetchAll(PDO::FETCH_COLUMN);
$all = $left();
ft_check(count($all) === 8 && $next() === [], 'everything about client 1 and the account is saved: ' . implode(', ', $all));
foreach (['creating', 'created', 'failed', 'unknown'] as $state) {
    core_test_put("$app/operation.json", json_encode(['kind' => 'company', 'state' => $state]));
    ft_same(303, $send(1, 'bitdefender_provision.php', ['kind' => 'company'] + $check)[0], "checking a company that is $state");
    ft_same([$all, ['0 companies', '1 creations', '1 packages']], [$left(), $next()], 'the results stay, and what it may have changed is asked again');
    $job();
}
core_test_put("$app/operation.json", json_encode(['kind' => 'company', 'state' => 'succeeded']));
$send(1, 'bitdefender_provision.php', ['kind' => 'company'] + $check);
ft_same(['0 account_computers', '0 account_packages', '0 summary'], $left(), 'a verified one: what was saved for the client no longer counts, nor who is connected');
unlink("$app/operation.json");
$job();

/* ── Linking an existing package: the review is asked now and counts once ── */
$review = 'bitdefender_provision_review.php?client_id=1&operation_ref=' . $check['operation_ref'];
[$status, $html] = $send(1, $review);
ft_check($status === 200 && $asked() === ['POST 1 review'] && str_contains($html, 'Found &lt;here&gt;') && preg_match('/name="review_token" value="([a-f0-9]{64})"/', $html, $token) === 1, 'the review of an existing package');
$link = $check + ['review_token' => $token[1], 'confirmation' => 'LINK EXISTING BITDEFENDER PACKAGE'];
[$status, , $headers] = $send(1, 'bitdefender_provision.php', $link);
ft_same([303, $setup, ['POST 1 adopt']], [$status, $headers['location'] ?? '', $asked()], 'is confirmed with one call');
ft_same(['status', 'Created in Bitdefender; verification or connection still pending'], $notice($send(1, $setup)[1]), 'whose result the page tells');
ft_same([409, []], [$send(1, 'bitdefender_provision.php', $link)[0], $asked()], 'the same form again asks nothing');

/* ── Nobody waits for Bitdefender in another window ── */
core_test_put("$app/slow", '1');
$slowly = static function (int $uid, string $route, ?array $post, callable $meanwhile) use ($app, $address, $cookies, $asked): string {
    $asked();
    $wait = stream_socket_client("tcp://$address");
    $body = $post === null ? '' : http_build_query($post);
    fwrite($wait, ($post === null ? 'GET' : 'POST') . " /$route HTTP/1.1\r\nHost: test\r\nX-Forwarded-Proto: https\r\n{$cookies[$uid][0]}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " . strlen($body) . "\r\nConnection: close\r\n\r\n$body");
    for ($i = 0; $i < 200 && !is_file("$app/gateway.log"); $i++) { usleep(20000); clearstatcache(); }
    $meanwhile();
    $answer = (string)stream_get_contents($wait);
    fclose($wait);
    return $answer;
};
foreach (['the live review' => [3, "$live&fragment=1", null], 'a change' => [1, 'bitdefender.php?tab=setup&client_id=1', ['csrf' => $csrf, 'action' => 'set_edr_choice', 'edr' => 'off']],
    'checking a creation' => [1, 'bitdefender_provision.php', $check], 'the review of an existing package' => [1, $review, null]] as $what => [$uid, $route, $post]) {
    $answer = $slowly($uid, $route, $post, static function () use ($send, $uid, $what): void {
        $started = hrtime(true);
        ft_same(200, $send($uid, 'bitdefender.php?tab=deployments&client_id=1')[0], "$what: the same person's next page");
        ft_check((hrtime(true) - $started) / 1e9 < 2.5, "$what: it does not wait");
    });
    ft_check(preg_match('~^HTTP/\S+ (200|303)~', $answer) === 1, "$what: the slow one ends too");
}
$answer = $slowly(1, $review, null, static fn() => $pdo->exec("UPDATE users SET role='tech' WHERE id=1"));
$pdo->exec("UPDATE users SET role='admin' WHERE id=1");
ft_check(preg_match('~^HTTP/\S+ 403~', $answer) === 1 && !str_contains($answer, 'review_token'), 'who is no longer an administrator when Bitdefender answers gets no form');
unlink("$app/slow");
$asked();

/* ── What is switched off ── */
$with(['enabled' => false]);
foreach ($tabs as $tab => $heading) foreach ([0, 1] as $client) ft_same(200, $send(1, "bitdefender.php?tab=$tab&client_id=$client")[0], "$tab without the Gateway");
$html = $send(1, 'bitdefender.php?tab=computers&client_id=1')[1];
ft_check(str_contains($html, 'Bitdefender reports are unavailable.') && str_contains($html, 'PC-10') && preg_match('~<span class="tag[^"]*">Protected</span>~', $html) === 0, 'the computers stay, their old verdicts do not');
ft_check(str_contains($send(1, 'bitdefender.php?tab=setup')[1], 'Company connections are not enabled.'), 'setup says so');
$with(['customer_mapping_enabled' => false]);
ft_same(403, $send(1, 'bitdefender.php?tab=setup&client_id=3', $connect)[0], 'a connection while connecting is switched off');
$with([]);
ft_same([], $asked(), 'nothing was asked');
echo "PASS bitdefender pages\n";
