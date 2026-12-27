<?php
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

[$db, $app, $cookies] = computer_test_portal(['agent_jobs']);
$db->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$db->exec('CREATE TABLE tool_actions(id VARCHAR(64), tenant_id INT, display_name VARCHAR(64))');
$db->exec('CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)');
$db->exec('ALTER TABLE jobs DROP COLUMN launch');   // as before its migration, which runs below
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
    if ($role === 'tech') {
        ft_check(!str_contains($wire, 'Write-Output') && !str_contains($wire, 'sample'), 'no raw command in technician response');
    }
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
// How the Agent started it: one line for everyone, only when it was not from a file. Without the column nothing breaks (read above).
mp_test_execute_sql_file($db, mp_test_migration('2026-12-26_job_launch.sql'));
$db->prepare('UPDATE jobs SET launch=? WHERE id=?')->execute([mp_job_launch(['way' => 'encoded', 'file' => '', 'pid' => 5, 'at' => 6, 'why' => 'policy']), $local]);
foreach ([1, 3] as $uid) ft_same('Started as an encoded command because Group Policy on this computer blocks script files. Bitdefender may flag this. That is expected.',
    json_decode(ft_test_request("agent_jobs.php?id=1&job=$local", 'GET', null, $cookies[$uid])[1], true, 16, JSON_THROW_ON_ERROR)['job']['launch_note'], 'why it was no file');
$db->exec("UPDATE jobs SET launch=NULL WHERE id=$local");
ft_same(null, json_decode(ft_test_request("agent_jobs.php?id=1&job=$local", 'GET', null, $cookies[1])[1], true, 16, JSON_THROW_ON_ERROR)['job']['launch_note'], 'and nothing for an older Agent');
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

tenant_bind(1);
$db->exec("INSERT INTO tool_actions(id,tenant_id,display_name) VALUES('disk-space',1,'Disk space')");
$tool = mp_job_insert($db, 1, 1, 'powershell', 'Write-Output tool-marker-831', ['tool_action_id' => 'disk-space']);
// A Westy repair is stored as PowerShell with no creating user, tool action or saved run.
$repair = mp_job_insert($db, 1, null, 'powershell', 'Write-Output repair-marker-472');
$saved = mp_job_insert($db, 1, 1, 'powershell', 'Write-Output job-marker-593');
$long = mp_job_insert($db, 1, 1, 'powershell', 'Write-Output job-marker-594');
tenant_unbind();
foreach ([[$tool, 'Disk space', 'tool-marker-831'], [$repair, 'PowerShell command', 'repair-marker-472']] as [$id, $label, $marker]) {
    foreach ([1, 3] as $uid) {
        [$status, $wire] = ft_test_request("agent_jobs.php?id=1&job=$id", 'GET', null, $cookies[$uid]);
        ft_same(200, $status, "$label job detail");
        $command = json_decode($wire, true, 16, JSON_THROW_ON_ERROR)['job']['command'];
        ft_same($label, $command['label'], 'non-script label');
        ft_check(array_key_exists('text', $command), 'non-script text field present');
        ft_same($uid === 1 ? "Write-Output $marker" : null, $command['text'], 'non-script text visibility');
        if ($uid === 3) {
            ft_check(!str_contains($wire, 'Write-Output') && !str_contains($wire, $marker), "no $label payload in technician response");
        }
    }
}
echo "PASS  tool actions and Westy repairs expose no command text to technicians\n";

// Link each job to a real run and target. Deliberately keep its payload different from the frozen script.
$run = $db->prepare("INSERT INTO script_runs
    (tenant_id,created_by,creator_snapshot_json,request_key,request_sha256,script_name,script_description,
     script_version,script_language,script_platform,script_risk,script_sha256,approval_fingerprint,approval_snapshot_json,
     script_body,selection_json,target_count,offline_policy,phase,expires_at,admission_actor_json)
    VALUES(?,?,JSON_OBJECT(),UUID(),REPEAT('a',64),'Drive report','Fixture',1,'powershell','windows','low',
           ?,REPEAT('b',64),JSON_OBJECT(),?,JSON_OBJECT(),1,'wait','all',DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR),JSON_OBJECT())");
$target = $db->prepare("INSERT INTO script_run_targets
    (run_id,tenant_id,agent_id,client_id_snapshot,agent_uid_snapshot,computer_name,client_name,credential_sha256,job_id)
    SELECT ?,tenant_id,id,client_id,agent_uid,'Computer','Example',REPEAT('c',64),? FROM agents WHERE id=?");
$link = $db->prepare('UPDATE jobs SET script_run_id=? WHERE id=?');
$frozen = "Write-Output 'frozen script'\n";
$limit = str_repeat('é', 19999) . '界';
foreach ([[$saved, 1, $frozen], [$long, 1, $limit . 'x'], [$foreign, 2, 'foreign-script-marker']] as [$id, $tenant, $body]) {
    $run->execute([$tenant, $tenant, hash('sha256', $body), $body]);
    $runId = (int)$db->lastInsertId();
    $link->execute([$runId, $id]);
    $target->execute([$runId, $id, $tenant]);
}
$db->exec("INSERT INTO users(id,tenant_id,username,password_hash,role) VALUES(4,1,'four','','admin')");
$sid = bin2hex(random_bytes(16));
core_test_put("$app/sess_$sid", 'uid|' . serialize(4) . 'auth_origin|' . serialize('local'));
$cookies[4] = ["Cookie: EIGHTWEST_RMM=$sid"];
foreach ([1 => 'creator', 4 => 'other admin', 3 => 'technician'] as $uid => $viewer) {
    foreach ([$saved => $frozen, $long => $limit] as $id => $expected) {
        [$status, $wire] = ft_test_request("agent_jobs.php?id=1&job=$id", 'GET', null, $cookies[$uid]);
        ft_same(200, $status, "$viewer reads the script job");
        $command = json_decode($wire, true, 16, JSON_THROW_ON_ERROR)['job']['command'];
        ft_same('script', $command['kind'], "$viewer sees a saved run");
        ft_same('Drive report', $command['label'], "$viewer sees the name");
        ft_same('low', $command['risk'], "$viewer sees the risk");
        ft_same($expected, $command['text'], "$viewer sees the frozen body");
        ft_same($id === $long, $command['truncated'], "$viewer sees truncation at 20,000 characters");
        ft_check(!str_contains($wire, 'job-marker-'), 'no text from the job payload');
    }
    foreach ([1, 2] as $agent) {
        [$status, $wire] = ft_test_request("agent_jobs.php?id=$agent&job=$foreign", 'GET', null, $cookies[$uid]);
        ft_same(404, $status, "$viewer cannot see another tenant's script job");
        ft_check(!str_contains($wire, 'foreign-script-marker'), 'no foreign script text');
    }
    echo "PASS  $viewer sees the frozen script for this tenant only\n";
}
