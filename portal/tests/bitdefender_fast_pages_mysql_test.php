<?php
/**
 * The size the Protection pages are made for: 100 clients and 2,000 computers with software lists of about 40 KB.
 * Every computer can be found, the totals are right, the background check keeps up, and every tab opens within a
 * second while Bitdefender answers nobody. MP_BD_VISITS=100 measures each page 100 times instead of 10.
 */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
$secret = static fn(): string => bin2hex(random_bytes(32));
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => $secret(),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'],
    'customer_mapping_enabled' => true, 'customer_mapping_key_id' => 'mapper', 'customer_mapping_hmac_secret' => $secret(),
    'deploy_enabled' => true, 'deploy_key_id' => 'deployer', 'deploy_hmac_secret' => $secret(),
    'customer_provisioning_enabled' => true, 'customer_provisioning_key_id' => 'maker', 'customer_provisioning_hmac_secret' => $secret(),
    'customer_auto_provision_enabled' => true, 'customer_incidents_enabled' => true];
[$pdo, $app, $cookies] = computer_test_portal(['bitdefender'], ['security_gateway' => $gateway]);
foreach (glob(__DIR__ . '/../lib/tenant_ai/*.php') as $file) core_test_put("$app/lib/tenant_ai/" . basename($file), file_get_contents($file));
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-10-15_customer_benefit_protection.sql',
    '2026-12-07_bitdefender_provision_requests.sql', '2026-12-08_bitdefender_client_protection.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_saved_refresh.php";
require_once "$app/lib/bitdefender_threats.php";
$raw = cfg('security_gateway');
$source = mp_bd_saved_source('8west', $raw);
$ref = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);

/* ── 100 clients: the first has 300 computers, the last none, nine others are not connected ── */
$pdo->exec('DELETE FROM agents');
$pdo->exec('DELETE FROM clients WHERE tenant_id=1');
$pdo->beginTransaction();
$insertClient = $pdo->prepare('INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(?,1,?,?)');
$insertAgent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at)
    VALUES(?,1,?,UUID(),?,?,'Windows 11','1.32.0',JSON_ARRAY('bitdefender_install','powershell_jobs'),UTC_TIMESTAMP())");
$insertLink = $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,?,?,?,?,'same_computer')");
$connected = array_values(array_diff(range(100, 199), range(190, 198)));
$modules = array_fill_keys(['antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense', 'firewall', 'content_control', 'device_control', 'edr_sensor'], 'enabled');
$truth = $owner = [];
$listed = array_fill_keys($connected, []);
for ($c = 100; $c < 200; $c++) {
    $insertClient->execute([$c, sprintf('Client %03d', $c), $customer($c)]);
    for ($i = match (true) { $c === 100 => 300, $c === 199 => 0, $c < 135 => 18, default => 17 }; $i > 0; $i--) {
        $id = 1000 + count($owner);
        $owner[$id] = $c;
        $insertAgent->execute([$id, $c, hash('sha256', (string)$id), "PC-$id"]);
        // Bitdefender lists four of five computers of a connected client. Every other software list names Bitdefender.
        $truth[$id] = $id % 2 === 0 ? 'look' : 'unprotected';
        if ($id % 5 === 0 || !isset($listed[$c])) continue;
        $truth[$id] = 'protected';
        $insertLink->execute([$id, $c, $company($c), $ref($id)]);
        $listed[$c][] = ['tenant_id' => '8west', 'provider' => 'bitdefender', 'endpoint_ref' => $ref($id), 'name' => "PC-$id", 'fqdn' => "pc-$id.example.invalid",
            'machine_type' => 'computer', 'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current',
            'policy' => ['state' => 'applied', 'name' => 'Policy'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => $modules,
            'license_state' => 'active', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no'], 'observed_at' => '@now'];
    }
}
ft_same([2000, 300, 91], [count($owner), count(array_keys($owner, 100, true)), count($connected)], 'the size of the test');
$programs = [];
for ($i = 0; $i < 400; $i++) $programs[] = ['name' => "Sample program $i", 'version' => "1.$i", 'publisher' => 'Example publisher name ' . $i, 'installed' => '2026-01-01'];
$inventory = $pdo->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) SELECT id, ?, UTC_TIMESTAMP() - INTERVAL 1 HOUR FROM agents WHERE tenant_id=1 AND id % 2 = ?');
$inventory->execute([json_encode(['software' => $programs]), 1]);
$inventory->execute([json_encode(['software' => [...$programs, ['name' => 'Bitdefender Endpoint Security Tools']]]), 0]);
ft_check(strlen(json_encode(['software' => $programs])) > 38000, 'realistic software lists');
$digits = implode(' UNION ALL ', array_map(static fn(int $d): string => "SELECT $d d", range(0, 9)));
$pdo->exec("INSERT INTO agent_metric_samples SELECT a.id,'av_rtp_enabled','',1,UTC_TIMESTAMP() - INTERVAL n.n HOUR FROM agents a JOIN (SELECT d.d * 10 + e.d + 1 n FROM ($digits) d JOIN ($digits) e) n");
// Twice in the past an installation ended on every computer, and three of client 150 are being installed on right now.
$insertInstallations = static fn(string $states, string $where): int => $pdo->exec("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,created_at,updated_at)
    SELECT 1,a.id,'pkg_" . str_repeat('a', 32) . "','Sample',s.state,UUID(),UUID(),1,SHA2(UUID(),256),UTC_TIMESTAMP() - INTERVAL 30 DAY,UTC_TIMESTAMP() - INTERVAL 30 DAY FROM agents a JOIN ($states) s WHERE a.tenant_id=1 AND $where");
ft_same(4000, $insertInstallations("SELECT 'failed' state UNION ALL SELECT 'succeeded'", '1=1'), 'earlier installations');
$installing = array_slice(array_keys($owner, 150, true), 0, 3);
ft_same(3, $insertInstallations("SELECT 'installing' state", 'a.id IN (' . implode(',', $installing) . ')'), 'open installations');
foreach ($installing as $id) $truth[$id] = 'installing';
$pdo->commit();
tenant_bind(1);
$started = hrtime(true);
ft_same(2000, mp_bd_software_refresh($pdo, 5000), 'every software list is read once');
printf("software lists: %d in %.1f s\n", 2000, (hrtime(true) - $started) / 1e9);

/* ── The background check, five minutes at a time. Each Bitdefender call takes as long as the slowest ones do. ── */
$items = [];
foreach ($listed as $c => $computers) $items["$c status-computers"] = [json_encode($computers), 2 + count($computers)];
$package = ['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Sample', 'description' => 'Fixture', 'platform' => 'windows', 'modules' => $modules,
    'removes_competitors' => 'unknown', 'warnings' => [], 'facts_hash' => str_repeat('c', 64), 'observed_at' => '@now'];
foreach ($connected as $c) $items["$c packages"] = [json_encode([$package, ['package_ref' => 'pkg_' . str_repeat('b', 32), 'name' => 'Second'] + $package]), 6 + count($connected)];
// Each connected client has 20 incidents, the largest as many as one list holds.
$incidents = [];
foreach ($listed as $c => $computers) {
    $incidents[$c] = [];
    for ($i = 1; $i <= ($c === 100 ? 400 : ($computers === [] ? 0 : 20)); $i++) $incidents[$c][] = bd_test_incident($c * 1000 + $i, ['computer' => ['endpoint_ref' => $computers[$i % count($computers)]['endpoint_ref'], 'name' => 'Sample']]);
}
$clock = $nextList = 0;
$calls = 0;
$plansFail = false;
$transport = static function (string $url) use (&$clock, &$nextList, &$calls, &$plansFail, $items, $incidents, $connected, $customer, $company): array {
    $route = basename((string)parse_url($url, PHP_URL_PATH));
    $c = preg_match('~/customers/0*(\d+)-~', $url, $m) === 1 ? (int)$m[1] : 0;
    // The Gateway knows itself who is not connected.
    if ($c > 0 && $route !== 'provisions' && !in_array($c, $connected, true)) return ['status' => 409, 'error' => '', 'body' => '{"error":{"message":"refused","reason":"not_mapped"}}'];
    $now = gmdate('Y-m-d\TH:i:s\Z');
    $complete = ['state' => 'complete'];
    [$body, $made] = match (true) {
        isset($items["$c $route"]) => ['{"binding":' . json_encode(['tenant' => '8west', 'customer_id' => $customer($c), 'company_ref' => $company($c), 'mapping_revision' => 1])
            . ',"source_mode":"live","observed_at":"' . $now . '","items":' . str_replace('@now', $now, $items["$c $route"][0]) . '}', $items["$c $route"][1]],
        $route === 'incidents' => [json_encode(bd_test_incident_list(['tenant' => '8west', 'customer_id' => $customer($c), 'company_ref' => $company($c), 'mapping_revision' => 1], $incidents[$c])), 2],
        $route === 'subscription' => [json_encode(['binding' => ['tenant' => '8west', 'customer_id' => $customer($c), 'company_ref' => $company($c), 'mapping_revision' => 1], 'source_mode' => 'live',
            'subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => $now], 'changeable_to' => []]), 4 + count($connected)],
        $route === 'provisions' => ['{"operations":[]}', 0],
        $route === 'customer-companies' => [json_encode(['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => $now],
            'companies' => array_map(static fn(int $n): array => ['company_ref' => $company($n), 'display_name' => "Company $n", 'verified_at' => $now, 'available' => true], $connected),
            'bindings' => array_map(static fn(int $n): array => ['customer_id' => $customer($n), 'company_ref' => $company($n), 'mapping_revision' => 1, 'created_at' => $now], $connected)]), 3 + count($connected)],
        $route === 'summary' => [json_encode(['tenant_id' => '8west', 'provider' => 'bitdefender', 'configured' => true, 'enabled' => true, 'endpoint_status' => $complete, 'incident_status' => $complete,
            'usage_status' => $complete, 'last_source_mode' => 'live', 'sync_health' => ['scheduler_enabled' => true, 'in_progress' => false, 'consecutive_failures' => 0, 'stale_after_seconds' => 3600,
            'last_success_at' => $now], 'license_evidence' => ['state' => 'unknown', 'edr_available' => 'unknown', 'mdr_service_state' => 'unknown', 'mdr_company_enrollment_state' => 'unknown'],
            'usage_by_product' => (object)[], 'usage_month' => '', 'endpoint_count' => 0, 'agent_current_count' => 0, 'attention_count' => 0, 'stale_count' => 0, 'active_incident_count' => 0,
            'secure_plan_usage' => 0, 'minimum_endpoint_commitment' => 0]), 0],
        $route === 'packages' => ['{"items":[]}', 1],
        default => ['{"items":[],"count":0,"limit":500}', 0],
    };
    $clock += (int)($made * MP_BD_SAVED_SECONDS_PER_CALL * 1e9);
    $calls += $made;
    // Bitdefender gives one list of incidents every so many seconds, and the Gateway waits for the next one.
    if ($route === 'incidents') $nextList = ($clock = max($clock, $nextList)) + MP_BD_SAVED_INCIDENT_PACE_SECONDS * 1_000_000_000;
    if ($plansFail && $route === 'subscription') return ['status' => 502, 'error' => '', 'body' => '{"error":{"message":"refused"}}'];
    return ['status' => 200, 'error' => '', 'body' => $body];
};
$later = static fn(int $seconds) => $pdo->exec("UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL $seconds SECOND, attempted_at=attempted_at - INTERVAL $seconds SECOND, due_at=due_at - INTERVAL $seconds SECOND");
$oldest = [];
$pass = static function () use ($pdo, $raw, $transport, &$clock, &$nextList): array {
    $clock = $nextList = 0;
    return mp_bd_saved_pass($pdo, '8west', $raw, 240 * 1_000_000_000, $transport, static function () use (&$clock): int { return $clock; }, static function (int $ns) use (&$clock): void { $clock += $ns; });
};
$computers = static fn(string $kind = 'computers'): array => array_map('intval', $pdo->query("SELECT COUNT(checked_at), MAX(TIMESTAMPDIFF(SECOND, checked_at, UTC_TIMESTAMP())) FROM bitdefender_saved_status WHERE kind='$kind'")->fetch(PDO::FETCH_NUM));
$started = hrtime(true);
for ($round = 1; $round <= 36; $round++) {
    $before = $calls;
    $total = $pass();
    ft_same(0, $total['failed'], "round $round: nothing failed");
    ft_check($clock <= 240 * 1_000_000_000 && $total['calls'] >= $calls - $before && $total['calls'] <= 3 * 240 + 302, "round $round: in time and within the allowance, {$total['calls']} calls counted, " . ($calls - $before) . ' made in ' . intdiv($clock, 1_000_000_000) . ' s');
    $later(300);
    [$read, $age] = $computers();
    if ($read === 100) $oldest[$round] = $age;
    [$read, $age] = $computers('incidents');
    if ($read === 100) $threatAge = max($threatAge ?? 0, $age);
}
$known = $pdo->query("SELECT kind, COUNT(checked_at) FROM bitdefender_saved_status GROUP BY kind")->fetchAll(PDO::FETCH_KEY_PAIR);
printf("background: %d calls in three hours (simulated in %.0f s); every client's computers read after round %d, never older than %d minutes; packages of %d and plans of %d clients\n",
    $calls, (hrtime(true) - $started) / 1e9, array_key_first($oldest), max($oldest) / 60, $known['packages'], $known['plan'] ?? 0);
ft_check(array_key_first($oldest) <= 4, 'the first round about every computer');
ft_check(max($oldest) < MP_BD_SAVED_LATE_SECONDS, 'no client\'s computers are ever older than usual');
ft_check(isset($threatAge), 'every client\'s threats were read');
printf("every client's threats never older than %d minutes\n", $threatAge / 60);
// So many clients at 7 or 8 a run, beside everything else, take an hour and two or three runs. Each one's turn still comes.
ft_check($threatAge < (intdiv(count($connected), MP_BD_SAVED_INCIDENT_CLIENTS) + 4) * MP_BD_SAVED_RUN_SECONDS, 'every client\'s threats have their turn');
// For hours no question about a plan was answered. Each is asked again every half hour and costs as much as the computers of five clients.
$plansFail = true;
$pdo->exec("INSERT INTO bitdefender_saved_status(tenant_id,scope_id,kind,client_id,customer_id,source_hash,failures,due_at)
    SELECT 1,id,'plan',id,suite_customer_id,'$source',4,UTC_TIMESTAMP() - INTERVAL 1 HOUR FROM clients WHERE tenant_id=1 ON DUPLICATE KEY UPDATE failures=4,due_at=VALUES(due_at)");
$oldest = $failed = [];
for ($round = 1; $round <= 18; $round++) {
    $failed[] = $pass()['failed'];
    $later(300);
    $oldest[] = $computers()[1];
}
printf("no plan is answered: %d tries in 90 minutes, every client's computers never older than %d minutes\n", array_sum($failed), max($oldest) / 60);
ft_check(array_sum($failed) > 18 && max($oldest) < MP_BD_SAVED_LATE_SECONDS, 'plans that keep failing do not push the computers aside');
$plansFail = false;
$pdo->exec("UPDATE bitdefender_saved_status SET due_at=NULL WHERE kind='plan'");
mp_bd_saved_pass($pdo, '8west', $raw, PHP_INT_MAX, $transport, static fn(): int => 0, static function (): void {});
$pdo->exec('UPDATE bitdefender_saved_status SET checked_at=UTC_TIMESTAMP() - INTERVAL 380 SECOND, attempted_at=UTC_TIMESTAMP() - INTERVAL 380 SECOND');
$largest = (int)$pdo->query('SELECT MAX(LENGTH(payload)) FROM bitdefender_saved_status')->fetchColumn();
ft_check($largest * 500 / 240 < 1048576, "500 computers of one client fit in 1 MiB: 240 take $largest bytes");
$pdo->query('ANALYZE TABLE agents, inventory, agent_metric_samples, bitdefender_saved_status, bitdefender_saved_software, bitdefender_match_decisions, bitdefender_deployments')->fetchAll();

/* ── The pages, while Bitdefender answers nobody ── */
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
core_test_put("$app/slow_gateway.php", '<?php function mp_security_gateway_transport(string $url): array { file_put_contents(__DIR__ . "/gateway.log", "$url\n", FILE_APPEND); sleep(20); return ["status" => 0, "error" => "timeout", "body" => ""]; }');
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/slow_gateway.php"]);
core_test_put("$app/config/config.php", '<?php return ' . var_export(['base_url' => "https://$address"] + require "$app/config/config.php", true) . ';');
$get = static function (string $query) use ($cookies, $app): array {
    $started = hrtime(true);
    [$status, $html] = ft_test_request("bitdefender.php?$query", 'GET', null, $cookies[1]);
    $ms = (hrtime(true) - $started) / 1e6;
    $problems = trim((string)@file_get_contents("$app/php-errors"));
    if ($status !== 200 || $problems !== '') throw new RuntimeException("$query: $status " . substr($html, 0, 300) . "\n" . substr($problems, 0, 2000));
    return [$html, $ms];
};
$rows = static fn(string $html): array => preg_match_all('~<a class="bd-device-name" href="agent\.php\?id=(\d+)~', $html, $m) ? array_map('intval', $m[1]) : [];
$counts = static function (array $ids) use ($truth): array {
    $found = array_count_values(array_intersect_key($truth, array_flip($ids)));
    return array_map(static fn(string $state): int => $found[$state] ?? 0, array_combine($states = array_keys(MP_BD_COMPUTER_STATUSES), $states));
};
$tiles = static function (string $html): array {
    $found = [];
    foreach (MP_BD_COMPUTER_STATUSES as $key => $label) $found[$key] = preg_match('~aria-label="' . preg_quote(e($label), '~') . ': (\d+)\. Show these computers"~', $html, $m) === 1 ? (int)$m[1] : null;
    return $found;
};

/* ── Every computer, once, and the right totals on every page ── */
$seen = [];
for ($page = 1; $page <= 20; $page++) {
    $html = $get("tab=computers&client_id=0&page=$page")[0];
    ft_same($counts(array_keys($owner)), $tiles($html), "the totals on page $page");
    ft_check(str_contains($html, "Page $page of 20") && str_contains($html, 'of 2000 checked') && str_contains($html, 'Checked 6 minutes ago'), "page $page says how many and when");
    array_push($seen, ...$rows($html));
}
sort($seen);
ft_same(array_keys($owner), $seen, 'every computer is on exactly one page');
foreach ([1000, 1299, 1300, 2999] as $id) ft_same([$id], $rows($get("tab=computers&client_id=0&q=pc-$id")[0]), "PC-$id can be found");
foreach ([100, 150, 195, 199] as $c) {
    $ids = array_keys($owner, $c, true);
    $html = $get("tab=computers&client_id=$c")[0];
    ft_same([min(100, count($ids)), $ids === [] ? array_fill_keys(array_keys(MP_BD_COMPUTER_STATUSES), null) : $counts($ids)], [count($rows($html)), $tiles($html)], "the computers of client $c");
}

/* ── How long a page takes until everything is in it ── */
$visits = max(1, (int)(getenv('MP_BD_VISITS') ?: 10));
$unjudged = 0;
$pages = [];
foreach (['computers', 'threats', 'products', 'deployments', 'billing', 'setup'] as $tab) foreach (['all clients' => 0, 'the largest client' => 100] as $who => $c) $pages["$tab, $who"] = "tab=$tab&client_id=$c";
$pages += ['the last page' => 'tab=computers&client_id=0&page=20', 'a search' => 'tab=computers&client_id=0&q=client+150', 'one state' => 'tab=computers&client_id=0&state=look',
    'one computer' => 'tab=computers&client_id=100&agent_id=1005', 'newer results' => 'tab=computers&client_id=0&fragment=computers'];
foreach ($pages as $name => $query) {
    $times = [];
    for ($i = 0; $i < $visits; $i++) [$html, $times[]] = $get($query);
    $first = $times[0];
    sort($times);
    $most = $times[(int)ceil(count($times) * 0.95) - 1];
    printf("%s: %d visits, the first %.0f ms, median %.0f ms, 95%% within %.0f ms, %.0f KB\n", $name, $visits, $first, $times[intdiv(count($times), 2)], $most, strlen($html) / 1024);
    ft_check(strlen($html) < 1048576, "$name is under 1 MiB");
    // Waiting for a busy computer says nothing about the page, so the time counts only on a free one.
    if (sys_getloadavg()[0] < 8) ft_check($most < 1000, "$name takes too long");
    else $unjudged++;
}
echo $unjudged === 0 ? "Every page stayed under a second.\n" : "This computer was busy: the times of $unjudged of " . count($pages) . " pages were NOT judged.\n";
ft_check(!is_file("$app/gateway.log"), 'and no page asked Bitdefender anything');

/* ── The list's own work, which a busy computer does not hide ── */
$clients = $pdo->query('SELECT id,name,suite_customer_id FROM clients WHERE tenant_id=1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
foreach (['computers of all clients' => [0, false], 'computers of the largest client' => [100, false], 'threats of all clients' => [0, true], 'threats of the largest client' => [100, true]] as $name => [$c, $threats]) {
    $work = [];
    for ($i = 0; $i < 10; $i++) {
        $before = getrusage();
        $threats ? mp_bd_threats($pdo, $source, $clients, $c, ['state' => '', 'q' => '', 'page' => 1]) : mp_bd_saved_computers($pdo, $source, $clients, $c, true, [], null, true);
        $after = getrusage();
        $work[] = ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) * 1e3 + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e3;
    }
    sort($work);
    printf("%s: own processor time %.0f ms\n", $name, $work[5]);
    ft_check($work[5] < 400, "$name costs too much processor time");
}

/* ── Ten first installations that wait for Bitdefender, each found by its name, cost no more database reads than one ── */
$payload = json_decode((string)$pdo->query("SELECT payload FROM bitdefender_saved_status WHERE kind='computers' AND scope_id=100")->fetchColumn(), true, 32, JSON_THROW_ON_ERROR);
$seen = gmdate('Y-m-d\TH:i:s\Z');
foreach ($payload['d'] as &$record) $record = ['observed_at' => $seen, 'last_seen_at' => $seen, 'modules' => ['edr_sensor' => 'disabled'] + $record['modules']] + $record;
unset($record);
$pdo->prepare("UPDATE bitdefender_saved_status SET payload=?, checked_at=UTC_TIMESTAMP() WHERE kind='computers' AND scope_id=100")->execute([json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)]);
$wait = static function (int $id) use ($pdo, $customer, $company, $modules): void {
    $pdo->exec("DELETE FROM bitdefender_match_decisions WHERE agent_id=$id");
    $job = mp_job_insert($pdo, $id, 1, 'bitdefender_install', '{}');
    $pdo->exec("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,created_at)
        VALUES(1,$id,'pkg_" . str_repeat('a', 32) . "','Sample','policy_applied',UUID(),UUID(),1,SHA2(UUID(),256),UTC_TIMESTAMP() - INTERVAL 1 HOUR)");
    $pdo->prepare("INSERT INTO bitdefender_customer_deployments(deployment_id,tenant_id,client_id,job_id,tenant_slug,customer_id,company_ref,mapping_revision,package_facts) VALUES(?,1,100,?,'8west',?,?,1,?)")
        ->execute([$pdo->lastInsertId(), $job, $customer(100), $company(100), json_encode(['name' => 'Sample', 'modules' => $modules])]);
};
$cost = static function () use ($pdo, $source, $clients): array {
    $asked = static fn(): int => (int)$pdo->query("SHOW SESSION STATUS LIKE 'Questions'")->fetch(PDO::FETCH_NUM)[1];
    $before = $asked();
    $rows = mp_bd_saved_computers($pdo, $source, $clients, 100, true)['rows'];
    return [$asked() - $before, count(array_filter($rows, static fn(array $row): bool => str_contains($row['status']['sentence'], 'these parts of the package are still off: EDR sensor')))];
};
$waiting = array_slice(array_filter(array_keys($owner, 100, true), static fn(int $id): bool => $id % 5 !== 0), 0, 10);
$wait(array_shift($waiting));
[$reads, $found] = $cost();
ft_same(1, $found, 'the part that is off, before the record is linked');
array_walk($waiting, $wait);
ft_same([$reads, 10], $cost(), 'the same for ten, and not one database read more');
printf("database reads for the list of one client: %d\n", $reads - 1);
printf("memory: %.0f MB\n", memory_get_peak_usage(true) / 1048576);
echo "PASS bitdefender fast pages\n";
