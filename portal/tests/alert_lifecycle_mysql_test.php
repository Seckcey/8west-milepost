<?php
/** Real InnoDB regression: retired telemetry, concurrent incidents/reminders, and fake transports. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

function load_alert_fixture(string $root): PDO
{
    global $CONFIG;
    require $root . '/lib/alerts.php';
    require $root . '/lib/alert_reminders.php';
    define('MP_ALERTS_DISPATCH_SEAM_ONLY', true);
    require $root . '/cron/alerts_dispatch.php';
    tenant_bind(1);
    return db();
}

function delivery_candidate(PDO $p, int $id): array
{
    $st = $p->prepare('SELECT d.*,a.agent_id,a.severity,a.metric_key,a.instance,a.message,a.opened_at,
        ag.hostname,ag.display_name FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id
        JOIN agents ag ON ag.id=a.agent_id WHERE d.id=?');
    $st->execute([$id]);
    return $st->fetch(PDO::FETCH_ASSOC);
}

function fake_dispatch(PDO $p, int $id, string $root, bool $success = true): ?string
{
    $sender = static function () use ($root, $success): bool {
        file_put_contents($root . '/transport-calls', ($success ? 'sent' : 'failed') . "\n", FILE_APPEND | LOCK_EX);
        usleep(30000);
        return $success;
    };
    return mp_alert_dispatch_candidate($p, 1, delivery_candidate($p, $id), gmdate('Y-m-d H:i:s'), time(), 3, 'https://example.test', $sender, $sender);
}

if (($argv[1] ?? '') === '--worker') {
    $root = $argv[2];
    $p = load_alert_fixture($root);
    $deadline = microtime(true) + 15;
    file_put_contents($root . '/ready-' . getmypid(), 'ready');
    while (!is_file($root . '/go')) {
        if (microtime(true) > $deadline) throw new RuntimeException('worker barrier timeout');
        usleep(10000);
    }
    switch ($argv[3]) {
        case 'evaluate':
            alerts_evaluate($p, 1, [['disk_pct', 'E:', 96]], gmdate('Y-m-d H:i:s'));
            break;
        case 'offline': alerts_sweep_offline($p, gmdate('Y-m-d H:i:s')); break;
        case 'remind':
            mp_alert_remind_candidate($p, 1, (int)$argv[4], mp_reminder_config(['escalation' => ['after_min' => 5, 'repeat_min' => 60]]), time());
            break;
        case 'dispatch': fake_dispatch($p, (int)$argv[4], $root); break;
        default: throw new RuntimeException('unknown worker');
    }
    exit(0);
}

$host = getenv('MILEPOST_TEST_DB_HOST');
$base = getenv('MILEPOST_TEST_DB_NAME');
if (!$host || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/', (string)$base)
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES') exit(2);
$schema = $base . '_alerts_' . bin2hex(random_bytes(3));
$root = sys_get_temp_dir() . '/mp-alert-lifecycle-' . bin2hex(random_bytes(6));
foreach (['lib', 'config', 'cron'] as $dir) mkdir($root . '/' . $dir, 0700, true);
// Real writers and tenant locks; omit unrelated integration hooks. No network transport is loaded.
foreach (['bootstrap.php', 'tenancy.php', 'policy.php', 'alerts.php', 'alert_ignore.php', 'alert_rule_keys.php', 'alert_dependency.php', 'bitdefender_cut_off.php', 'alert_reminders.php',
    'baseline_repair.php','baseline_alerts.php','self_healing.php','script_runs.php'] as $file) {
    copy(__DIR__ . '/../lib/' . $file, $root . '/lib/' . $file);
}
copy(__DIR__ . '/../cron/alerts_dispatch.php', $root . '/cron/alerts_dispatch.php');
file_put_contents($root . '/lib/svc_notify.php', '<?php function svc_notify_alert_event(PDO $p,int $id,string $event): void { $GLOBALS["test_svc_events"][]=[$id,$event]; }');
// The repair recorder is unrelated to this fixture and must not read or write repair evidence.
file_put_contents($root . '/lib/repair_observation.php', '<?php function repair_observation_record(PDO $p,int $id,string $rule,string $level,?float $value,string $at): void {}');
$config = ['db' => ['host' => $host, 'port' => (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306), 'name' => $schema,
    'user' => getenv('MILEPOST_TEST_DB_USER') ?: 'root', 'pass' => getenv('MILEPOST_TEST_DB_PASS') ?: '', 'charset' => 'utf8mb4'],
    'alerts' => ['enabled' => true, 'email_to' => ['nobody@example.test']], 'tenancy' => ['mode' => 'pool']];
file_put_contents($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';');
$admin = new PDO('mysql:host=' . $host . ';port=' . $config['db']['port'], $config['db']['user'], $config['db']['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$admin->exec('CREATE DATABASE `' . $schema . '`');
register_shutdown_function(static function () use ($admin, $schema, $root): void {
    $admin->exec('DROP DATABASE IF EXISTS `' . $schema . '`');
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) { $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname()); }
    rmdir($root);
});
$admin->exec('USE `' . $schema . '`');
foreach ([
    'CREATE TABLE tenants (id INT PRIMARY KEY,status VARCHAR(20),slug VARCHAR(40))',
    'CREATE TABLE agents (id INT PRIMARY KEY,tenant_id INT,client_id INT,site_id INT,group_id INT,hostname VARCHAR(80),display_name VARCHAR(80),is_archived INT DEFAULT 0,last_seen_at DATETIME)',
    'CREATE TABLE alerts (id BIGINT PRIMARY KEY AUTO_INCREMENT,agent_id INT,rule_key VARCHAR(190),metric_key VARCHAR(64),instance VARCHAR(190),severity VARCHAR(20),status VARCHAR(20),compare_op VARCHAR(10),threshold DOUBLE,trigger_value DOUBLE,last_val DOUBLE,message VARCHAR(255),opened_at DATETIME,resolved_at DATETIME,acked_at DATETIME,acked_by INT)',
    'CREATE TABLE alert_state (agent_id INT,rule_key VARCHAR(190),breach_level VARCHAR(20),breach_since DATETIME,clear_since DATETIME,last_val DOUBLE,last_eval_at DATETIME,PRIMARY KEY(agent_id,rule_key))',
    'CREATE TABLE alert_ignores (id INT PRIMARY KEY,tenant_id INT,scope VARCHAR(12),agent_id INT,client_id INT,alert_id BIGINT,rule_key VARCHAR(190),restored_at DATETIME)',
    'CREATE TABLE alert_deliveries (id BIGINT PRIMARY KEY AUTO_INCREMENT,tenant_id INT,alert_id BIGINT,event VARCHAR(20),channel VARCHAR(20),target VARCHAR(255),status VARCHAR(20),last_error VARCHAR(255),next_try_at DATETIME,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,sent_at DATETIME,attempts INT DEFAULT 0)',
] as $sql) $admin->exec($sql . ' ENGINE=InnoDB');
$admin->exec("INSERT INTO tenants VALUES(1,'active','first'),(2,'active','second');
    INSERT INTO agents VALUES(1,1,NULL,NULL,NULL,'retired-test','Retired test',1,UTC_TIMESTAMP()),(2,2,NULL,NULL,NULL,'foreign-test','Foreign test',0,UTC_TIMESTAMP())");
$p = load_alert_fixture($root);
$checks = 0;
function check_alert(bool $ok, string $name): void
{
    global $checks;
    if (!$ok) throw new RuntimeException($name);
    $checks++;
    echo "ok - $name\n";
}
function count_alert(PDO $p, string $where = '1=1'): int { return (int)$p->query('SELECT COUNT(*) FROM alerts WHERE ' . $where)->fetchColumn(); }
function parallel_alert(string $root, string $mode, int $id = 0): void
{
    @unlink($root . '/go');
    foreach (glob($root . '/ready-*') as $ready) unlink($ready);
    $workers = [];
    for ($i = 0; $i < 4; $i++) {
        $pipes = [];
        $process = proc_open([PHP_BINARY, __FILE__, '--worker', $root, $mode, (string)$id], [0 => ['pipe','r'], 1 => ['pipe','w'], 2 => ['pipe','w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('worker start failed');
        fclose($pipes[0]);
        $workers[] = [$process, $pipes];
    }
    $deadline = microtime(true) + 10;
    while (count(glob($root . '/ready-*')) !== 4) {
        if (microtime(true) > $deadline) break;
        usleep(10000);
    }
    touch($root . '/go');
    foreach ($workers as [$process, $pipes]) {
        $out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]); fclose($pipes[2]);
        if (proc_close($process) !== 0) throw new RuntimeException('child failed: ' . $out . $err);
    }
}

// Exact production failure: retired telemetry, followed by the minute's retired-alert cleanup.
for ($i = 0; $i < 10; $i++) {
    alerts_evaluate($p, 1, [['disk_pct','E:',88.09], ['disk_free_gb','E:',0.1]], gmdate('Y-m-d H:i:s'));
    alerts_sweep_offline($p, gmdate('Y-m-d H:i:s'));
}
check_alert(count_alert($p) === 0 && (int)$p->query('SELECT COUNT(*) FROM alert_deliveries')->fetchColumn() === 0, 'retired telemetry cannot repeat the open-cleanup-email cycle');
alerts_evaluate($p, 2, [['disk_pct','E:',99]], gmdate('Y-m-d H:i:s'));
check_alert(count_alert($p) === 0, 'foreign device cannot be evaluated from this tenant');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=1');
parallel_alert($root, 'evaluate');
check_alert(count_alert($p) === 1 && (int)$p->query('SELECT COUNT(*) FROM alert_deliveries')->fetchColumn() === 1, 'parallel callbacks create one durable incident and one open delivery');
$alertId = (int)$p->query('SELECT id FROM alerts')->fetchColumn();
$deliveryId = (int)$p->query('SELECT id FROM alert_deliveries')->fetchColumn();
parallel_alert($root, 'dispatch', $deliveryId);
check_alert(file_get_contents($root . '/transport-calls') === "sent\n", 'parallel and restarted dispatch sends an outbox row once');
check_alert(fake_dispatch($p, $deliveryId, $root) === null, 'sent row is not retried');

$p->exec("UPDATE alerts SET opened_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=$alertId;
    UPDATE alert_deliveries SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE alert_id=$alertId");
parallel_alert($root, 'remind', $alertId);
check_alert((int)$p->query('SELECT COUNT(*) FROM alert_deliveries')->fetchColumn() === 2, 'parallel reminder schedulers enqueue one due reminder');
$rcfg = mp_reminder_config(['escalation' => ['after_min'=>5,'repeat_min'=>60]]);
check_alert(!mp_alert_remind_candidate($p,1,$alertId,$rcfg,time()+3590), 'reminder remains bounded for the configured hour');
$p->exec("UPDATE alerts SET status='acked' WHERE id=$alertId");
check_alert(!mp_alert_remind_candidate($p,1,$alertId,$rcfg,time()+7200), 'acknowledgement stops reminders');
$p->exec("UPDATE alerts SET status='open' WHERE id=$alertId; UPDATE agents SET is_archived=1 WHERE id=1");
check_alert(!mp_alert_remind_candidate($p,1,$alertId,$rcfg,time()+7200), 'archived device stops reminders');
$queued = (int)$p->query('SELECT MAX(id) FROM alert_deliveries')->fetchColumn();
check_alert(fake_dispatch($p,$queued,$root) === 'skipped' && file_get_contents($root . '/transport-calls') === "sent\n", 'already queued mail for archived device is terminalized without transport');
alert_enqueue($p,$alertId,'open');
check_alert((int)$p->query('SELECT COUNT(*) FROM alert_deliveries')->fetchColumn() === 2, 'direct enqueue cannot bypass retired-device fence');
alerts_sweep_offline($p,gmdate('Y-m-d H:i:s'));
check_alert(count_alert($p,"status='resolved'") === 1, 'retired cleanup closes the old incident quietly');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=1');
alerts_evaluate($p,1,[['disk_pct','E:',96]],gmdate('Y-m-d H:i:s'));
check_alert(count_alert($p) === 2 && count_alert($p,"status='open'") === 1, 'restored device starts one new incident');
$queued = (int)$p->query('SELECT MAX(id) FROM alert_deliveries')->fetchColumn();
check_alert(fake_dispatch($p,$queued,$root,false) === 'retry', 'transport failure enters bounded retry');
check_alert(fake_dispatch($p,$queued,$root) === null, 'retry cannot run before its backoff');
$p->exec("UPDATE alert_deliveries SET next_try_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE id=$queued");
parallel_alert($root,'dispatch',$queued);
check_alert(file_get_contents($root . '/transport-calls') === "sent\nfailed\nsent\n", 'concurrent retry accepts one successful transport');
alerts_evaluate($p,1,[['disk_pct','E:',40]],gmdate('Y-m-d H:i:s'));
check_alert(count_alert($p,"status='open'") === 0 && (int)$p->query("SELECT COUNT(*) FROM alert_deliveries WHERE event='resolve'")->fetchColumn() === 1, 'genuine recovery resolves once and queues recovery');
parallel_alert($root,'evaluate');
check_alert(count_alert($p) === 3 && count_alert($p,"status='open'") === 1, 'genuine new breach rearms exactly once');

$queued = (int)$p->query('SELECT MAX(id) FROM alert_deliveries')->fetchColumn();
$p->exec('UPDATE agents SET tenant_id=2 WHERE id=1');
check_alert(fake_dispatch($p,$queued,$root) === 'skipped', 'stale outbox ownership cannot send after device moves tenants');
$p->exec('UPDATE agents SET tenant_id=1 WHERE id=1');
alerts_evaluate($p,1,[['disk_pct','E:',40]],gmdate('Y-m-d H:i:s'));
$before = count_alert($p);
$p->exec("CREATE TRIGGER fail_alert_enqueue BEFORE INSERT ON alert_deliveries FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='fixture enqueue failure'");
$failed = false;
try { alerts_evaluate($p,1,[['disk_pct','E:',96]],gmdate('Y-m-d H:i:s')); } catch (PDOException $e) { $failed=true; }
check_alert($failed && count_alert($p) === $before, 'failed enqueue rolls back incident creation instead of leaving partial state');
$p->exec('DROP TRIGGER fail_alert_enqueue');
// A caller may already have a REPEATABLE READ snapshot (native telemetry does). Locked reads
// must observe the other callback's newly committed incident rather than create a duplicate.
$p->beginTransaction();
count_alert($p);
parallel_alert($root,'evaluate');
alerts_evaluate($p,1,[['disk_pct','E:',96]],gmdate('Y-m-d H:i:s'));
$p->commit();
check_alert(count_alert($p) === $before+1, 'preexisting transaction snapshot still sees the committed incident under lock');

$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 4 DAY WHERE id=1');
parallel_alert($root,'offline');
check_alert(count_alert($p,"rule_key='offline'") === 1, 'concurrent offline sweeps create one incident');
require_once __DIR__.'/fixtures/alert_functions.php';
$humanMetric = alert_test_human_metric();
$p->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,last_seen_at) VALUES
    (3,1,7,'ignored-offline',NULL),(4,1,7,'client-peer',UTC_TIMESTAMP());
    INSERT INTO alert_ignores(id,tenant_id,scope,agent_id,client_id,alert_id,rule_key) VALUES
    (1,1,'device',3,NULL,NULL,'offline'),(2,1,'client',NULL,7,NULL,'disk_pct:C:'),
    (3,1,'once',3,NULL,501,'cpu'),(4,1,'device',3,NULL,NULL,'isolated_device_silent'),
    (5,1,'device',3,NULL,NULL,'$humanMetric'),(6,2,'device',4,NULL,NULL,'mem'),
    (7,1,'device',3,NULL,NULL,'disk_pct:C:');
    INSERT INTO alerts(id,agent_id,rule_key,metric_key,status) VALUES
    (500,3,'disk_pct:C:','disk_pct','open'),(501,3,'cpu','cpu','open'),(502,4,'disk_pct:C:','disk_pct','acked'),
    (503,3,'isolated_device_silent','host_isolation','open'),(504,3,'$humanMetric','$humanMetric','acked'),
    (505,2,'disk_pct:C:','disk_pct','open'),(506,4,'mem','mem','open'),(507,4,'disk_pct:c:','disk_pct','open')");
$deliveriesBefore = (int)$p->query('SELECT COUNT(*) FROM alert_deliveries')->fetchColumn();
$eventsBefore = $GLOBALS['test_svc_events'];
$sweep = alerts_sweep_offline($p,gmdate('Y-m-d H:i:s'));
check_alert($sweep === ['opened'=>0,'resolved'=>2] && count_alert($p,"agent_id=3 AND rule_key='offline'")===0,'offline device ignore prevents opening and legacy housekeeping closes only its matches');
check_alert(count_alert($p,"id IN (500,502) AND status='resolved' AND resolved_at IS NOT NULL")===2,'legacy open and acknowledged client matches are resolved');
check_alert(count_alert($p,"id IN (501,503,505,506,507) AND status='open'")===5 && count_alert($p,"id=504 AND status='acked'")===1,'once, exemptions, case-distinct rules and tenant boundaries survive housekeeping');
check_alert((int)$p->query('SELECT COUNT(*) FROM alert_deliveries')->fetchColumn()===$deliveriesBefore
    && $GLOBALS['test_svc_events']===$eventsBefore,'housekeeping enqueues no delivery and emits no service event');
check_alert(alerts_sweep_offline($p,gmdate('Y-m-d H:i:s'))===['opened'=>0,'resolved'=>0],'another sweep leaves ignored and closed occurrences alone');

require_once $root . '/lib/baseline_repair.php';
$p->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,is_archived) VALUES
    (10,1,80,'baseline-open',0),(11,1,80,'baseline-device-ignore',0),(12,1,81,'baseline-client-ignore',0),
    (13,1,80,'baseline-archived',1),(14,2,82,'baseline-transferred',0);
    INSERT INTO alert_ignores(id,tenant_id,scope,agent_id,client_id,rule_key) VALUES
    (10,1,'device',11,NULL,'baseline:cpu'),(11,1,'client',NULL,81,'baseline:cpu'),(12,2,'device',14,NULL,'baseline:cpu');
    UPDATE agents SET tenant_id=1,client_id=80 WHERE id=14 AND tenant_id=2");
$at = gmdate('Y-m-d H:i:s');
$openBaseline = static fn(int $agentId): bool => mp_baseline_alert_open($p, [
    'agent_id' => $agentId, 'metric' => 'cpu', 'current' => 92.5, 'expected' => 35.0,
    'band_lo' => 20.0, 'band_hi' => 50.0, 'sigma' => 6.0,
], 'warning', $at);
$eventOffset = count($GLOBALS['test_svc_events']);
check_alert($openBaseline(10), 'an unblocked baseline anomaly opens an incident');
check_alert(!$openBaseline(10), 'a second baseline decision finds the already-open incident');
check_alert(!$openBaseline(11), 'a device ignore on the baseline rule blocks opening');
check_alert(!$openBaseline(12), 'a client ignore on the baseline rule blocks opening');
check_alert(!$openBaseline(13), 'an archived computer cannot open a baseline incident');
check_alert($openBaseline(14), "the previous tenant's ignore cannot block a baseline alert after transfer");

$rows = $p->query("SELECT a.id,a.agent_id,a.rule_key,a.metric_key,a.status,d.tenant_id,d.event,d.channel,d.status AS delivery_status
    FROM alerts a LEFT JOIN alert_deliveries d ON d.alert_id=a.id
    WHERE a.agent_id IN (10,11,12,13,14) ORDER BY a.id,d.id")->fetchAll(PDO::FETCH_ASSOC);
check_alert(array_map('intval', array_column($rows, 'agent_id')) === [10, 14],
    'only the two admitted computers have an incident and each has one delivery');
foreach ($rows as $row) {
    check_alert($row['rule_key'] === 'baseline:cpu' && $row['metric_key'] === 'cpu' && $row['status'] === 'open'
        && (int)$row['tenant_id'] === 1 && $row['event'] === 'open' && $row['channel'] === 'email' && $row['delivery_status'] === 'pending',
        'the baseline incident has its own pending open delivery in the current tenant');
}
check_alert(array_slice($GLOBALS['test_svc_events'], $eventOffset) === [[(int)$rows[0]['id'], 'opened'], [(int)$rows[1]['id'], 'opened']],
    'each new baseline incident emits its own service event once and the blocked decisions emit nothing');

$p->exec("UPDATE tenants SET status='suspended' WHERE id=1");
$denied = false;
try { alerts_evaluate($p,1,[['disk_pct','E:',99]],gmdate('Y-m-d H:i:s')); } catch (TenantLifecycleInvalid $e) { $denied=true; }
check_alert($denied, 'suspended tenant is refused before state writes');
echo "PASS alert lifecycle MySQL: $checks checks\n";
