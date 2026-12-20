<?php
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

[$db, $app] = computer_test_portal([]);
require_once "$app/lib/tenancy.php";
require_once "$app/lib/agent_volumes.php";
mp_test_execute_sql_file($db, mp_test_migration('2026-07-01_phase2_telemetry.sql'));
tenant_bind(1);
$now = 1797700000;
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
