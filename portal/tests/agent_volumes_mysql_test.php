<?php
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

[$db, $app, $cookies] = computer_test_portal(['agent_live']);
require_once "$app/lib/tenancy.php";
require_once "$app/lib/agent_volumes.php";
mp_test_execute_sql_file($db, mp_test_migration('2026-07-01_phase2_telemetry.sql'));
tenant_bind(1);
$now = time();
$insert = $db->prepare('INSERT INTO agent_metric_samples(agent_id,metric_key,instance,value,sampled_at) VALUES(?,?,?,?,?)');
foreach ([
    [1, 'disk_pct', 'C:', 10, 120], [1, 'disk_pct', 'C:', 80, 10],
    [1, 'disk_free_gb', 'C:', 45, 60], [1, 'disk_free_gb', 'C:', 20, 20],
    [1, 'disk_size_gb', 'C:', 100, 900], [1, 'disk_pct', 'D:', 42, 30],
    [1, 'disk_free_gb', 'D:', 75, 901], [1, 'disk_size_gb', 'E:', 50, 901],
    [1, 'disk_health', 'F:', 1, 1], [2, 'disk_pct', 'C:', 99, 1],
] as [$agent, $metric, $drive, $value, $age]) {
    $insert->execute([$agent, $metric, $drive, $value, gmdate('Y-m-d H:i:s', $now - $age)]);
}
$rows = mp_agent_volume_samples($db, 1, $now);
ft_same(2, count($rows), 'stale and unrelated instances omitted');
ft_same(80.0, $rows['C:']['disk_pct'], 'latest percentage');
ft_same(20.0, $rows['C:']['disk_free_gb'], 'latest free value independently');
ft_same(100.0, $rows['C:']['disk_size_gb'], 'exactly fifteen minutes is fresh');
ft_same(gmdate('Y-m-d H:i:s', $now - 10), $rows['C:']['sampled_at'], 'newest sample time');
ft_same(42.0, $rows['D:']['disk_pct'], 'independent second drive');
ft_same(null, $rows['D:']['disk_free_gb'], 'stale metric ignored on a fresh drive');
ft_same(null, $rows['D:']['disk_size_gb'], 'missing size');
ft_same([], mp_agent_volume_samples($db, 2, $now), 'other tenant agent has no visible samples');
echo "PASS  volume samples are fresh, newest per metric and tenant scoped\n";

foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-06-30_phase1_realtime.sql'))) as $sql) {
    if (preg_match('/^CREATE TABLE IF NOT EXISTS agent_metrics_latest\b/im', $sql)) $db->exec($sql);
}
$db->exec('INSERT INTO agent_metrics_latest(agent_id,disk_c) VALUES(1,77)');
$address = ft_test_http_start($app, ['-d', 'session.serialize_handler=php']);
[$status, $wire] = ft_test_request('agent_live.php?id=1', 'GET', null, $cookies[3]);
ft_same(200, $status, 'technician reads live metrics');
$data = json_decode($wire, true, 512, JSON_THROW_ON_ERROR);
ft_same(['C:', 'D:'], array_column($data['volumes'], 'drive'), 'fresh volumes on wire');
ft_same([80, 42], array_column($data['volumes'], 'used_pct'), 'latest percentages on wire');
ft_same(0, $data['volumes_more'], 'no overflow');
ft_same(77, $data['disk_c'], 'legacy disk reading preserved');
[$status] = ft_test_request('agent_live.php?id=2', 'GET', null, $cookies[3]);
ft_same(404, $status, 'other tenant computer is hidden');
echo "PASS  live endpoint returns volumes and preserves tenant isolation\n";

$inventory = $db->prepare('INSERT INTO inventory(agent_id,data_json) VALUES(?,?)');
foreach ([1, 2] as $agentId) {
    $inventory->execute([$agentId, json_encode(['disks' => [['drive' => 'E:', 'label' => 'Backup']]], JSON_THROW_ON_ERROR)]);
}
$db->exec('UPDATE agents SET client_id = NULL WHERE id IN (1, 2)');
[$status, $wire] = ft_test_request('agent_live.php?id=1&watch=1&stream=1', 'GET', null, $cookies[3]);
ft_same(404, $status, 'a live watch needs a client even when the page has disk readings');
ft_check(!array_key_exists('volumes', json_decode($wire, true, 16, JSON_THROW_ON_ERROR)), 'no replacement readings on 404');
ft_same($rows, mp_agent_volume_samples($db, 1, $now), 'unassigned computer retains fresh samples');
[$volumes] = mp_agent_volume_readings($db, 1, 'windows');
ft_same(['C:', 'D:', 'E:'], array_column($volumes, 'drive'), 'unassigned computer retains samples and inventory');
ft_same('Backup', $volumes[2]['label'], 'inventory metadata on unassigned computer');
ft_same([], mp_agent_volume_samples($db, 2, $now), 'foreign unassigned computer has no visible samples');
ft_same([], mp_agent_volume_readings($db, 2, 'windows')[0], 'foreign unassigned inventory stays hidden');
$db->exec('UPDATE agents SET client_id = 2 WHERE id = 1');
$db->exec('UPDATE agents SET client_id = 1 WHERE id = 2');
foreach ([1, 2] as $agentId) {
    ft_same([], mp_agent_volume_readings($db, $agentId, 'windows')[0], 'mismatched computer and client tenants hide both sources');
}
echo "PASS  disk ownership follows the computer and checks any assigned client\n";
