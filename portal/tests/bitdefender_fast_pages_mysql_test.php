<?php
/** 100 clients, 2,000 computers, software lists of about 40 KB: every computer can be found, the totals are right, and it is fast. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west']];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_saved_refresh.php";
require_once "$app/lib/bitdefender_saved_computers.php";
$source = mp_bd_saved_source('8west', cfg('security_gateway'));
$ref = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);

/* ── 100 clients; the first has 218 computers, each other one 18 ── */
$pdo->exec('DELETE FROM agents');
$pdo->exec('DELETE FROM clients WHERE tenant_id=1');
$pdo->beginTransaction();
$client = $pdo->prepare('INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(?,1,?,?)');
$agent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at)
    VALUES(?,1,?,UUID(),?,?,'Windows 11','1.32.0',JSON_ARRAY('bitdefender_install','powershell_jobs'),UTC_TIMESTAMP())");
$link = $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,?,?,?,?,'same_computer')");
$owner = [];
for ($c = 100; $c < 200; $c++) {
    $client->execute([$c, sprintf('Client %03d', $c), sprintf('%08d-89ab-4def-8123-456789abcdef', $c)]);
    for ($i = $c === 100 ? 218 : 18; $i > 0; $i--) $owner[1000 + count($owner)] = $c;
}
ft_same(2000, count($owner), 'the size of the test');
$modules = array_fill_keys(['antimalware', 'advanced_threat_control', 'advanced_anti_exploit', 'network_attack_defense', 'firewall', 'content_control', 'device_control', 'edr_sensor'], 'enabled');
$answers = [];
foreach ($owner as $id => $c) {
    $agent->execute([$id, $c, hash('sha256', (string)$id), "PC-$id"]);
    // Four of five are linked and protected, the others are unknown to Bitdefender.
    if ($id % 5 === 0) continue;
    $link->execute([$id, $c, $company($c), $ref($id)]);
    $answers[$c][] = ['tenant_id' => '8west', 'provider' => 'bitdefender', 'endpoint_ref' => $ref($id), 'name' => "PC-$id", 'fqdn' => "pc-$id.example.invalid",
        'machine_type' => 'computer', 'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current',
        'policy' => ['state' => 'applied', 'name' => 'Policy'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => $modules,
        'license_state' => 'active', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no'], 'observed_at' => gmdate('Y-m-d\TH:i:s\Z')];
}
$software = [];
for ($i = 0; $i < 400; $i++) $software[] = ['name' => "Sample program $i", 'version' => "1.$i", 'publisher' => 'Example publisher name ' . $i, 'installed' => '2026-01-01'];
$software[] = ['name' => 'Bitdefender Endpoint Security Tools'];
$pdo->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) SELECT id, ?, UTC_TIMESTAMP() - INTERVAL 1 HOUR FROM agents WHERE tenant_id=1')->execute([json_encode(['software' => $software])]);
$digits = implode(' UNION ALL ', array_map(static fn(int $d): string => "SELECT $d d", range(0, 9)));
$pdo->exec("INSERT INTO agent_metric_samples SELECT a.id,'av_rtp_enabled','',1,UTC_TIMESTAMP() - INTERVAL n.n HOUR FROM agents a JOIN (SELECT d.d * 10 + e.d + 1 n FROM ($digits) d JOIN ($digits) e) n");
$pdo->commit();
ft_check(strlen(json_encode(['software' => $software])) > 38000, 'realistic software lists');

tenant_bind(1);
foreach ($answers as $c => $items) {
    $ticket = mp_bd_saved_begin($pdo, $source, $c, 'computers');
    ft_same(true, mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'data' => $items, 'company_ref' => $company($c)]), "client $c is saved");
}
$largest = (int)$pdo->query('SELECT MAX(LENGTH(payload)) FROM bitdefender_saved_status')->fetchColumn();
ft_check($largest * 500 / 175 < 1048576, "500 computers of one client fit in 1 MiB: 175 take $largest bytes");
$started = hrtime(true);
ft_same(2000, mp_bd_software_refresh($pdo, 5000), 'every software list is read once');
printf("software lists: %d in %.1f s\n", 2000, (hrtime(true) - $started) / 1e9);
$pdo->query('ANALYZE TABLE agents, inventory, agent_metric_samples, bitdefender_saved_status, bitdefender_saved_software, bitdefender_match_decisions')->fetchAll();
$clients = $pdo->query('SELECT id,name,suite_customer_id FROM clients WHERE tenant_id=1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
$list = static fn(int $client, array $view = []): array => mp_bd_saved_computers($pdo, $source, $clients, $client, true, $view);

/* ── Every computer, once, and the right totals on every page ── */
$seen = [];
$page = 0;
do {
    $result = $list(0, ['page' => ++$page]);
    ft_same([2000, 2000, 1600, 20], [$result['total'], $result['covered'], $result['counts']['protected'], $result['pages']], "the totals on page $page");
    foreach ($result['rows'] as $row) $seen[] = (int)$row['agent']['id'];
} while ($page < $result['pages']);
sort($seen);
ft_same(array_keys($owner), $seen, 'every computer is on exactly one page');
foreach ([1000, 1217, 1218, 2999] as $id) {
    $found = $list(0, ['q' => "pc-$id"]);
    ft_same([1, $id], [$found['matches'], (int)$found['rows'][0]['agent']['id']], "PC-$id can be found");
}
ft_same([218, 3], [$list(100)['total'], $list(100)['pages']], 'the largest client');

/* ── Speed ── */
foreach (['all clients' => [0, []], 'last page' => [0, ['page' => 20]], 'a search' => [0, ['q' => 'client 150']], 'one state' => [0, ['state' => 'look']], 'the largest client' => [100, []]] as $name => [$id, $view]) {
    $times = $work = [];
    for ($i = 0; $i < 20; $i++) {
        [$started, $before] = [hrtime(true), getrusage()];
        $list($id, $view);
        $times[] = (hrtime(true) - $started) / 1e6;
        $after = getrusage();
        $work[] = ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) * 1e3 + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e3;
    }
    sort($times);
    sort($work);
    printf("%s: median %.0f ms, 19 of 20 within %.0f ms, own processor time %.0f ms\n", $name, $times[10], $times[18], $work[10]);
    ft_check($work[10] < 400, "$name costs too much processor time");
    // Waiting for a busy computer says nothing about the page, so the elapsed time counts only on a free one.
    if (sys_getloadavg()[0] < 8) ft_check($times[10] < 400, "$name takes too long");
    else echo "  busy computer: elapsed time not judged\n";
}
printf("memory: %.0f MB\n", memory_get_peak_usage(true) / 1048576);
echo "PASS bitdefender fast pages\n";
