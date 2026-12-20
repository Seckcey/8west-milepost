<?php
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

[$db, $app, $cookies] = computer_test_portal(['agent_jobs']);
$db->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$db->exec('CREATE TABLE tool_actions(id VARCHAR(64), tenant_id INT, display_name VARCHAR(64))');
$db->exec('CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)');
require_once "$app/lib/tenancy.php";
require_once "$app/lib/jobs.php";
$db->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\",\"bitdefender_install\"]'");
tenant_bind(1);
$local = mp_job_insert($db, 1, 1, 'powershell', 'Write-Output sample');
tenant_unbind();
tenant_bind(2);
$foreign = mp_job_insert($db, 2, 2, 'powershell', 'Write-Output other');
tenant_unbind();
$address = ft_test_http_start($app, ['-d', 'session.serialize_handler=php']);
foreach ([1 => 'admin', 3 => 'tech'] as $uid => $role) {
    $read = static fn(string $query) => ft_test_request("agent_jobs.php?$query", 'GET', null, $cookies[$uid]);
    [$status, $wire, $headers] = $read("id=1&job=$local");
    ft_same(200, $status, "$role detail");
    $job = json_decode($wire, true, 16, JSON_THROW_ON_ERROR)['job'];
    ft_check(isset($job['command']['label']) && array_key_exists('text', $job['command']), "$role detail has command");
    ft_same($uid === 1 ? 'Write-Output sample' : null, $job['command']['text'], "$role command visibility");
    ft_check(str_contains($headers['cache-control'] ?? '', 'no-store'), "$role detail is not cached");
    [$status, $wire] = $read('id=1');
    ft_same(200, $status, "$role job list");
    $jobs = json_decode($wire, true, 16, JSON_THROW_ON_ERROR)['jobs'];
    ft_same([$local], array_column($jobs, 'id'), "$role list contains the local job");
    foreach ($jobs as $row) ft_check(!array_key_exists('command', $row), "$role list omits command");
    ft_same(404, $read("id=2&job=$foreign")[0], "$role foreign computer");
    ft_same(404, $read("id=1&job=$foreign")[0], "$role foreign job on local computer");
}
tenant_bind(1);
$marker = 'private-install-marker-672';
$install = mp_job_insert($db, 1, 1, 'bitdefender_install', json_encode(['ticket' => $marker], JSON_THROW_ON_ERROR));
tenant_unbind();
[$status, $wire] = ft_test_request("agent_jobs.php?id=1&job=$install", 'GET', null, $cookies[1]);
ft_same(200, $status, 'admin installation detail');
ft_check(!str_contains($wire, $marker), 'no installation ticket anywhere in the admin response');
$command = json_decode($wire, true, 16, JSON_THROW_ON_ERROR)['job']['command'];
ft_same('other', $command['kind'], 'installation is not a text command');
ft_check(array_key_exists('text', $command), 'installation command has an explicit text field');
ft_same(null, $command['text'], 'admin cannot read the installation payload');
echo "PASS  job commands are scoped to the detail response and viewer\n";
