<?php
/** Synthetic Windows agents, real mints and the ordinary one-job poll. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require __DIR__ . '/job_delivery_mysql_fixture.php';
require_once $root . '/lib/tools.php';
$CONFIG['tools'] = ['enabled' => true];

[$isolate, $lift] = array_keys(mp_isolation_actions());
$caps = json_encode([mp_isolation_required_capability($isolate), 'powershell_jobs', 'rustdesk_remote_in']);
$p->prepare('UPDATE agents SET capabilities_json=? WHERE tenant_id=? AND id IN (1,4,16)')->execute([$caps, 1]);
// The poll locks automation provenance even for a manual job.
$p->exec('ALTER TABLE agents ADD COLUMN site_id INT NULL, ADD COLUMN group_id INT NULL');
$p->exec("ALTER TABLE tenants ADD COLUMN name VARCHAR(80) NOT NULL DEFAULT 'Synthetic tenant'");
$p->exec('CREATE TABLE automations(id INT UNSIGNED PRIMARY KEY,tenant_id INT UNSIGNED,is_enabled INT,match_severity VARCHAR(20),scope_type VARCHAR(20),scope_id INT)');
$p->exec('CREATE TABLE automation_runs(id INT UNSIGNED PRIMARY KEY,automation_id INT UNSIGNED,agent_id INT UNSIGNED,job_id INT UNSIGNED,alert_id INT)');
$p->exec('CREATE TABLE automation_v2_policies(automation_id INT UNSIGNED PRIMARY KEY)');
$p->exec('CREATE TABLE alerts(id INT UNSIGNED PRIMARY KEY,agent_id INT UNSIGNED,status VARCHAR(20),rule_key VARCHAR(50),metric_key VARCHAR(50),instance VARCHAR(50),severity VARCHAR(20))');
$p->exec('CREATE TABLE automation_run_outcomes(automation_run_id INT UNSIGNED PRIMARY KEY,outcome_state VARCHAR(30),created_at DATETIME,approval_fingerprint CHAR(64),trigger_rule_key VARCHAR(50),trigger_metric_key VARCHAR(50),trigger_instance VARCHAR(50),verification_timeout_min INT)');
$p->exec('CREATE TABLE tool_actions(id VARCHAR(64) PRIMARY KEY, tenant_id INT, is_enabled INT, tier VARCHAR(32),
    job_type VARCHAR(64), params_schema JSON, payload_tmpl TEXT)');
$p->exec('CREATE TABLE tool_invocations(id INT AUTO_INCREMENT PRIMARY KEY, action_id VARCHAR(64), agent_id INT,
    params_json JSON, tier VARCHAR(32), blast_radius INT, requested_by VARCHAR(64), status VARCHAR(32),
    approved_by INT, decided_at DATETIME, reason TEXT, job_id INT)');
foreach ([$isolate, $lift] as $type) {
    $p->prepare("INSERT INTO tool_actions VALUES (?,1,1,'destructive',?,'{}','')")->execute([$type, $type]);
}

function iq_dispatch(string $type, string $path, int $agent = 1): int
{
    global $p;
    $pushes = 0;
    $tool = isset(mp_isolation_actions()[$type]) ? $type : null;
    $r = mp_job_dispatch_rt($p, $agent, 7, $type, $type === 'powershell' ? 'Get-Date' : '',
        ['tool_action_id' => $tool], static fn() => true,
        static function () use (&$pushes) { $pushes++; return ['delivered' => true]; }, static fn() => true);
    $q = $p->prepare('SELECT status, delivered_via, tool_action_id FROM jobs WHERE agent_id=? AND id=?');
    $q->execute([$agent, $r['job_id']]);
    $rt = $path === 'realtime';
    au_check($r['path'] === $path && $pushes === (int)$rt && $r['via'] === ($rt ? 'realtime' : 'poll')
        && $q->fetch(PDO::FETCH_NUM) === [$rt ? 'running' : 'queued', $r['via'], $tool], "$type on $agent via $path");
    return $r['job_id'];
}

function iq_poll(array $ids): void
{
    foreach ($ids as $id) {
        $r = au_page('api/jobs.php', ['method' => 'GET', 'auth' => 'synthetic-token-1']);
        au_check(($r['job']['id'] ?? null) === $id, "ordinary poll returns job $id in order");
    }
}

$clear = $p->prepare('DELETE FROM jobs WHERE agent_id=?');
$first = mp_job_insert($p, 1, 7, $isolate, '');
iq_poll([$first, iq_dispatch($lift, 'queued_behind')]);
$clear->execute([1]);
$first = iq_dispatch($isolate, 'realtime');
$p->prepare('UPDATE jobs SET picked_at=NOW()-INTERVAL 1 DAY WHERE agent_id=? AND id=?')->execute([1, $first]);
$second = iq_dispatch($lift, 'queued_behind');
mp_job_active_tenant_effect($p, 1, $first, static fn(PDO $db) => mp_job_demote_to_poll($db, $first));
iq_poll([$first, $second]);
$clear->execute([1]);
$shell = mp_job_insert($p, 1, 7, 'powershell', 'Get-Date');
$restart = mp_job_insert($p, 1, 7, 'restart', '');
$first = mp_job_insert($p, 1, 7, $lift, '');
iq_poll([$shell, $restart, $first, iq_dispatch($isolate, 'queued_behind')]);
$clear->execute([1]);

foreach (['done', 'error', 'expired'] as $status) jrc_insert(1, $isolate, '', $status);
iq_dispatch($lift, 'realtime');
$clear->execute([1]);
jrc_insert(16, $isolate, '', 'queued');
iq_dispatch($lift, 'realtime');
$clear->execute([1]);
$clear->execute([16]);
jrc_insert(20, $isolate, '', 'queued');
iq_dispatch($lift, 'realtime');
$clear->execute([1]);
jrc_insert(1, 'restart', '', 'queued');
iq_dispatch($isolate, 'realtime');
$clear->execute([1]);
jrc_insert(1, $isolate, '', 'queued');
iq_dispatch('restart', 'realtime');
iq_dispatch('rustdesk_update', 'realtime');
$clear->execute([1]);

// Hold only the computer lock so the competing mint gets past the tenant lock.
// Publish the earlier running row while the second connection waits on that computer.
$p->beginTransaction();
$p->prepare('SELECT id FROM agents WHERE tenant_id=? AND id=? FOR UPDATE')->execute([1, 1]);
$worker = <<<'PHP'
require $argv[1] . '/lib/tools.php';
tenant_bind(1);
$db = db();
$db->exec('SET SESSION innodb_lock_wait_timeout=10');
echo $db->query('SELECT CONNECTION_ID()')->fetchColumn(), PHP_EOL;
$result = mp_job_dispatch_rt($db, 1, 7, $argv[2], '', ['tool_action_id' => $argv[2]],
    static fn() => true, static fn() => throw new RuntimeException('unexpected push'), static fn() => true);
echo json_encode($result, JSON_THROW_ON_ERROR);
PHP;
$child = proc_open([PHP_BINARY, '-r', $worker, $root, $lift], [1 => ['pipe','w'], 2 => STDERR], $pipes);
if (!is_resource($child)) throw new RuntimeException('Could not start concurrent mint');
try {
    $connection = (int)fgets($pipes[1]);
    $query = $p->prepare('SELECT INFO FROM information_schema.PROCESSLIST WHERE ID=? AND DB=?');
    $deadline = microtime(true) + 5;
    do {
        $query->execute([$connection, $schema]);
        $sql = (string)$query->fetchColumn();
        if (preg_match('/FROM agents\s+WHERE id.*FOR UPDATE/is', $sql)) break;
        usleep(20000);
    } while (microtime(true) < $deadline);
    au_check(str_contains($sql, 'FROM agents') && proc_get_status($child)['running'], 'second mint waits on computer lock');
    jrc_insert(1, $isolate, '', 'running', 'realtime', 'NOW()');
    $p->commit();
} finally {
    if ($p->inTransaction()) $p->rollBack();
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $exit = proc_close($child);
}
$result = json_decode($output, true);
au_check($exit === 0 && ($result['path'] ?? '') === 'queued_behind' && $result['via'] === 'poll',
    'waiting mint sees the committed running action and queues');
$clear->execute([1]);

$adminUser = ['id' => 7, 'role' => 'admin', 'username' => 'Synthetic'];
$denied = tool_invoke($isolate, 1, [], $adminUser, true);
au_check(!$denied['ok'] && $denied['code'] === 409 && str_contains($denied['error'], 'offline'), 'offline isolate refused');
$accepted = tool_invoke($lift, 1, [], $adminUser, true);
$audit = $p->prepare("SELECT detail FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='tool_action' ORDER BY id DESC LIMIT 1");
$audit->execute([1, 1]);
au_check($accepted['ok'] && $accepted['via'] === 'poll' && $accepted['notice'] === mp_isolation_wait_notice($lift, 'poll')
    && str_contains((string)$audit->fetchColumn(), 'note=queued_offline_lift'), 'offline lift keeps its audit note and notice');
iq_poll([$accepted['job_id']]);

// A guarded shell still reserves its execution and never reaches the push path.
$p->exec('ALTER TABLE clients ADD COLUMN suite_customer_id VARCHAR(64) NULL');
$p->exec('CREATE TABLE repair_executions(generation INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT, agent_id INT,
    client_id INT, customer_id VARCHAR(64), job_id INT, owner_token VARCHAR(128), owner_kind VARCHAR(32),
    subject_id INT, session_id INT, script_sha256 CHAR(64), approval_fingerprint CHAR(64),
    expires_at DATETIME, delivered_at DATETIME NULL, refused_at DATETIME NULL)');
jrc_insert(4, $isolate, '', 'queued');
$guarded = iq_dispatch('powershell', 'poll', 4);
$receipt = $p->prepare('SELECT owner_kind FROM repair_executions WHERE tenant_id=? AND agent_id=? AND job_id=?');
$receipt->execute([1, 4, $guarded]);
au_check($receipt->fetchColumn() === 'operator', 'guarded shell has its operator reservation');
echo "Isolation queue order MySQL: $checks checks passed\n";
