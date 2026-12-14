<?php
/** Run the real rollout cron in the disposable repair MySQL fixture, one process per tick. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP', true);
require __DIR__ . '/repair_execution_mysql_test.php';
mp_test_execute_sql_file($p, mp_test_migration('2026-08-10_phase7_t6_tenant_settings.sql'));

$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
mp_test_execute_sql_file($p, mp_test_migration('2026-07-02_phase3_patch_rollout.sql'));
$p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1');
foreach (['2026-07-02_phase3_patch.sql', '2026-07-02_phase3_winget.sql', '2026-07-02_phase3_winget_rollout.sql',
          '2026-08-12_phase3_recurring_patch_plans.sql'] as $migration) {
    mp_test_execute_sql_file($p, mp_test_migration($migration));
}
$p->exec('ALTER TABLE agents ADD heartbeat_secs INT NOT NULL DEFAULT 60');
$metricsSchema = 'CREATE TABLE agent_metrics_latest (agent_id INT UNSIGNED PRIMARY KEY,uptime_secs BIGINT UNSIGNED,sampled_at DATETIME) ENGINE=InnoDB';
$p->exec($metricsSchema);
$p->exec('INSERT INTO clients(id,tenant_id) VALUES(3,1)');
$p->prepare('INSERT INTO policies(id,tenant_id,doc_json) VALUES(2,1,?)')->execute([json_encode([
    'patch_settings' => ['winget' => ['auto_upgrade' => true], 'reboot' => ['grace_min' => 0]],
], JSON_THROW_ON_ERROR)]);
$p->exec("INSERT INTO policy_assignments VALUES(2,1,2,'client',3,100,1)");
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status)
          VALUES(1,1,'client',3,'[\"broad\"]','running')");

$agent = $p->prepare("INSERT INTO agents(id,tenant_id,client_id,os_name,agent_version,last_seen_at,capabilities_json)
                      VALUES(?,1,3,'Windows 11 Pro','1.24.0',UTC_TIMESTAMP(),?)");
$inventory = $p->prepare("INSERT INTO inventory(agent_id,data_json,updated_at)
    SELECT id,JSON_OBJECT('system',JSON_OBJECT('os',os_name)),UTC_TIMESTAMP() FROM agents WHERE tenant_id=1 AND id=?");
$scan = $p->prepare('INSERT INTO agent_patch_status(agent_id,last_scan_at,pending_json) VALUES(?,UTC_TIMESTAMP(),?)');
$appScan = $p->prepare('INSERT INTO agent_app_updates(agent_id,last_scan_at,apps_json) VALUES(?,UTC_TIMESTAMP(),?)');
$kbs = [['kb' => 'KB5000001', 'classification' => 'SecurityUpdates']];
$apps = [['id' => 'Example.App']];
$capabilities = ['powershell_jobs', 'action_patch_install', 'action_patch_reboot'];
// Computer 15 repeats the mixed case without WinGet support. Its Windows update must still proceed.
$offers = [11 => [$kbs, $apps], 12 => [$kbs, []], 13 => [[], $apps], 14 => [$kbs, $apps], 15 => [$kbs, $apps]];
foreach ($offers as $id => [$kbOffer, $appOffer]) {
    $agent->execute([$id, json_encode($id === 15 ? $capabilities : [...$capabilities, 'action_winget_install'])]);
    $inventory->execute([$id]);
    $scan->execute([$id, json_encode($kbOffer)]);
    $appScan->execute([$id, json_encode($appOffer)]);
}
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() - INTERVAL 1 DAY WHERE id=14');

mkdir($root . '/cron', 0700);
copy(__DIR__ . '/../cron/patch_rollout.php', $root . '/cron/patch_rollout.php');
file_put_contents($root . '/tick.php', <<<'PHP'
<?php
require __DIR__ . '/lib/bootstrap.php';
$GLOBALS['CONFIG']['patch'] = ['enabled' => true];
$GLOBALS['CONFIG']['winget'] = ['enabled' => true];
// Inject one named storage failure on the real cron connection. All other SQL and transactions run normally.
if (($fault = $argv[1] ?? '') !== '') {
    class HoldFixtureStatement extends PDOStatement {
        public static bool $fired = false;
        protected function __construct(private string $fault) {}
        public function execute(?array $params = null): bool {
            $args = $params ?? [];
            $calls = array_column(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), 'function');
            $hit = match ($this->fault) {
                'history_read' => in_array('patch_rollout_hold_latest', $calls, true) && in_array('rollout#3 %', $args, true),
                'observer_refusal' => in_array('patch_rollout_hold_observe', $calls, true)
                    && in_array('patch_rollout_target_hold', $args, true) && (int)($args[2] ?? 0) === 52,
                'step_refusal' => in_array('rollout_online', $calls, true) && (int)($args[0] ?? 0) === 52,
            };
            if ($hit) {
                self::$fired = true;
                if (str_ends_with($this->fault, '_refusal')) throw new TenantNotScoped($this->fault);
                throw new PDOException($this->fault);
            }
            return parent::execute($params);
        }
    }
    db()->setAttribute(PDO::ATTR_STATEMENT_CLASS, [HoldFixtureStatement::class, [$fault]]);
    register_shutdown_function(static function () use ($fault): void {
        if (!HoldFixtureStatement::$fired) { fwrite(STDERR, "Fixture did not exercise $fault\n"); exit(3); }
    });
}
require __DIR__ . '/cron/patch_rollout.php';
PHP);
$failedTicks = 0;
$tick = static function (string $fault = '', int $expectedExit = 0) use ($root, &$failedTicks): void {
    $proc = proc_open([PHP_BINARY, $root . '/tick.php', $fault], [STDIN, STDOUT, STDERR], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Rollout cron could not start');
    $exit = proc_close($proc);
    if ($exit !== $expectedExit) {
        if ($exit !== 0) ++$failedTicks;
        throw new RuntimeException("Rollout cron exited $exit, expected $expectedExit ($fault)");
    }
};
$target = static function (int $agentId) use ($p): array {
    $st = $p->prepare('SELECT * FROM patch_rollout_targets WHERE rollout_id=1 AND agent_id=?');
    $st->execute([$agentId]);
    return $st->fetch(PDO::FETCH_ASSOC);
};
$jobs = static function (int $agentId) use ($p): array {
    $st = $p->prepare('SELECT job_type FROM jobs WHERE agent_id=? ORDER BY id');
    $st->execute([$agentId]);
    return $st->fetchAll(PDO::FETCH_COLUMN);
};

$tick();
$tick();
foreach ([11, 12, 15] as $id) {
    $t = $target($id);
    check($jobs($id) === ['patch_install'] && $t['state'] === 'installing' && (int)$t['attempts'] === 1
        && (int)$t['install_job_id'] > 0 && $t['kb_list'] === 'KB5000001' && $t['app_list'] === '' && $t['winget_job_id'] === null,
        "two ticks without windows send exactly one Windows update for computer $id");
}
check($jobs(13) === [] && $target(13)['state'] === 'pending', 'an apps-only computer stays pending without a window');
check($jobs(14) === [] && $target(14)['state'] === 'pending', 'an offline computer stays pending without a job');

// The same restart wait applies before and during a maintenance window.
$p->exec("UPDATE jobs SET status='done', picked_at=UTC_TIMESTAMP() - INTERVAL 3 MINUTE,
          finished_at=UTC_TIMESTAMP() - INTERVAL 2 MINUTE WHERE agent_id=11 AND job_type='patch_install'");
$p->exec("UPDATE agent_patch_status SET pending_json='[]',last_scan_at=UTC_TIMESTAMP() - INTERVAL 1 HOUR,reboot_pending=1 WHERE agent_id=11");
$tick();
$tick();
require_once $root . '/lib/patch.php';
$deadlines = $p->query("SELECT DATE_ADD(finished_at, INTERVAL 6 HOUR) AS scan_until
    FROM jobs WHERE agent_id=11 AND job_type='patch_install'")->fetch(PDO::FETCH_ASSOC);
$wait = patch_rollout_hold_latest($p, 1)[11];
check($wait['state'] === 'held' && $wait['reason'] === 'scan_wait' && $wait['until'] === $deadlines['scan_until'],
    'a stale scan waits until six hours after the actual install completion');
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP() WHERE agent_id=11');
$p->exec("UPDATE policies SET doc_json=JSON_SET(doc_json,'$.patch_settings.reboot.grace_min',60) WHERE id=2 AND tenant_id=1");
$tick();
$wait = patch_rollout_hold_latest($p, 1)[11];
check($wait['state'] === 'held' && $wait['reason'] === 'restart_person' && $wait['until'] === null,
    'a legacy rule cannot set a deadline for a personal restart');
$p->exec("UPDATE policies SET doc_json=JSON_SET(doc_json,'$.patch_settings.reboot.grace_min',0) WHERE id=2 AND tenant_id=1");
$tick();
$t = $target(11);
check($t['state'] === 'installed' && $t['reboot_job_id'] === null && $t['last_error'] === '' && $jobs(11) === ['patch_install'],
    'the installed computer waits for a person even after a fresh scan and zero grace');
$restartWait = patch_rollout_hold_latest($p, 1)[11];
check($restartWait === $wait, 'the next tick preserves the original personal restart hold and its start time');

$p->exec("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled,purpose)
          VALUES(1,1,'client',3,UTC_TIMESTAMP() - INTERVAL 1 HOUR,UTC_TIMESTAMP() + INTERVAL 1 HOUR,'none',1,'restarts_only')");
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$p->exec('DROP TABLE agent_metrics_latest');
$tick();
$t = $target(14);
check($jobs(14) === ['patch_install', 'winget_install'] && $t['state'] === 'installing'
    && (int)$t['install_job_id'] > 0 && (int)$t['winget_job_id'] > (int)$t['install_job_id']
    && $t['kb_list'] === 'KB5000001' && $t['app_list'] === 'Example.App' && (int)$t['attempts'] === 1,
    'the newly online computer gets both tracks once, Windows first, inside its client window');
check($jobs(13) === ['winget_install'] && $target(13)['state'] === 'installing', 'the apps-only computer proceeds in the window');
check($jobs(11) === ['patch_install'] && $target(11)['reboot_job_id'] === null && $target(11)['app_list'] === ''
    && patch_rollout_hold_latest($p, 1)[11] === $restartWait, 'no restart or skipped app inside the window, even without metrics storage');
$p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');
$p->exec($metricsSchema);
$p->exec('UPDATE patch_rollouts SET max_failure_pct=100 WHERE id=1');
foreach (range(21, 30) as $id) {
    $agent->execute([$id, json_encode([...$capabilities, 'patch_scan'])]);
    $inventory->execute([$id]);
    $scan->execute([$id, json_encode($kbs)]);
}
$tick();
$p->exec("UPDATE jobs SET status='done', created_at=UTC_TIMESTAMP() - INTERVAL 9 HOUR, queued_at=UTC_TIMESTAMP() - INTERVAL 9 HOUR,
          picked_at=UTC_TIMESTAMP() - INTERVAL 9 HOUR, finished_at=UTC_TIMESTAMP() - INTERVAL 8 HOUR
          WHERE agent_id BETWEEN 21 AND 30 AND job_type='patch_install'");
$p->exec("UPDATE agent_patch_status SET pending_json='[]', last_scan_at=UTC_TIMESTAMP() - INTERVAL 7 HOUR, reboot_pending=1
          WHERE agent_id BETWEEN 21 AND 30");
// Also cover recent installs where the sample is missing or stale.
$p->exec("UPDATE jobs SET picked_at=UTC_TIMESTAMP() - INTERVAL 8 MINUTE, finished_at=UTC_TIMESTAMP() - INTERVAL 6 MINUTE
          WHERE agent_id IN (25,27,30) AND job_type='patch_install'");
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP() - INTERVAL 5 MINUTE WHERE agent_id IN (25,27,30)');
$tick();
$sampleTime = time();
$sample = $p->prepare('INSERT INTO agent_metrics_latest(agent_id,uptime_secs,sampled_at) VALUES(?,?,FROM_UNIXTIME(?))');
$sample->execute([21, 60, $sampleTime]);
$sample->execute([22, 60, $sampleTime]);
$sample->execute([23, 86400, $sampleTime]);           // Fresh evidence of a boot before the install.
$sample->execute([24, 86400, $sampleTime - 1800]);    // Stale evidence with no proof of a restart.
$sample->execute([25, 86400, $sampleTime - 300]);
$sample->execute([26, 6 * 3600 - 1800, $sampleTime - 1800]);  // An older sample proves a boot six hours ago.
$sample->execute([27, null, $sampleTime]);
$sample->execute([28, 60, $sampleTime]);
$sample->execute([29, 60, $sampleTime]);
$sample->execute([30, 86400, $sampleTime - 300]);
// A scan already in progress for 22 must be allowed to finish.
mp_job_insert($p, 22, null, 'patch_scan', '', ['status' => 'running']);
$historical = mp_job_insert($p, 28, null, 'patch_scan', '');
$p->prepare("UPDATE jobs SET status='error', created_at=FROM_UNIXTIME(?), finished_at=FROM_UNIXTIME(?) WHERE id=?")
    ->execute([$sampleTime - 3600, $sampleTime - 300, $historical]);
// The cron can also reuse an open scan queued before the boot.
$reused = mp_job_insert($p, 29, null, 'patch_scan', '');
$p->prepare('UPDATE jobs SET created_at=FROM_UNIXTIME(?) WHERE id=?')->execute([$sampleTime - 3600, $reused]);
$p->exec("ALTER TABLE audit_log ADD CONSTRAINT reject_restart_rescan CHECK (agent_id <> 21 OR action <> 'patch_scan')");
check(denied($tick) && $jobs(21) === ['patch_install'] && $target(21)['state'] === 'installed',
    'a failed rescan audit rolls back the scan and leaves the installed target eligible for retry');
$p->exec('ALTER TABLE audit_log DROP CHECK reject_restart_rescan');
$tick();
$tick();
foreach ([21, 22] as $id) {
    $t = $target($id);
    check($jobs($id) === ['patch_install', 'patch_scan'] && $t['state'] === 'installed'
        && $t['reboot_job_id'] === null && $t['reboot_scan_job_id'] === null,
        "person_restarted_no_restart_job_and_one_rescan: computer $id waits for its single scan across two ticks");
}
$audits = $p->query("SELECT agent_id,detail FROM audit_log WHERE tenant_id=1 AND agent_id IN (21,22) AND action='patch_scan'")
    ->fetchAll(PDO::FETCH_ASSOC);
$queuedScan = (int)$p->query("SELECT id FROM jobs WHERE agent_id=21 AND job_type='patch_scan'")->fetchColumn();
check(count($audits) === 1 && (int)$audits[0]['agent_id'] === 21
    && $audits[0]['detail'] === "Computer already restarted after updates. Queued patch scan job #$queuedScan.",
    'only the newly queued patch scan gets one audit entry with its job and restart reason');
foreach ([23,24,25,27,30] as $id) check($jobs($id) === ['patch_install'] && $target($id)['reboot_job_id'] === null
    && $target($id)['state'] === 'installed', "no proven boot on $id leaves the install waiting");
check($jobs(26) === ['patch_install','patch_scan'] && $target(26)['state'] === 'installed'
    && patch_rollout_hold_latest($p,1)[26]['reason'] === 'restart_scan', 'a boot six hours ago still gets one scan');
$p->exec("UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE id=26");
$p->exec("UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 3 DAY, picked_at=UTC_TIMESTAMP()-INTERVAL 3 DAY,
    finished_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE agent_id IN (23,26) AND job_type='patch_install'");
$p->exec("UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 40 HOUR WHERE agent_id IN (23,26)");
$p->exec("UPDATE agent_metrics_latest SET uptime_secs=4*86400 WHERE agent_id=23");
$p->exec("UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE agent_id=26");

$p->exec("UPDATE jobs SET status='done', finished_at=UTC_TIMESTAMP() WHERE agent_id IN (21,22) AND job_type='patch_scan'");
$tick();
foreach ([21,22] as $id) check($jobs($id) === ['patch_install','patch_scan'] && $target($id)['state'] === 'installed',
    'a completed scan waiting for its report does not queue another scan');
$report = $p->prepare('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP(), reboot_pending=? WHERE agent_id=?');
$report->execute([0, 21]);
$report->execute([1, 22]);
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP() - INTERVAL 901 SECOND WHERE agent_id=25');
// Age the install by one cron interval, then deliver another sample of the same age for each computer.
$p->exec("UPDATE jobs SET picked_at=picked_at - INTERVAL 15 MINUTE, finished_at=finished_at - INTERVAL 15 MINUTE
          WHERE agent_id IN (27,30) AND job_type='patch_install'");
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP() WHERE agent_id=27');
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP() - INTERVAL 300 SECOND WHERE agent_id=30');
$p->exec("UPDATE jobs SET status='error', finished_at=UTC_TIMESTAMP() WHERE agent_id=28 AND job_type='patch_scan' AND status='queued'");
$p->prepare("UPDATE jobs SET status='expired', finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$reused]);
$tick();
check($target(21)['state'] === 'verified' && $jobs(21) === ['patch_install', 'patch_scan'], 'rescan_clears_flag_target_verified');
check($target(22)['state'] === 'verified' && $jobs(22) === ['patch_install','patch_scan'], 'a post-boot scan outweighs a lingering flag');
foreach ([25,27,30] as $id) check($jobs($id) === ['patch_install'], 'a later stale or incomplete reading cannot start a restart');
check($jobs(26) === ['patch_install','patch_scan'] && $target(26)['state'] === 'installed'
    && $target(26)['last_error'] === '', 'a day offline after restarting is still a wait');
check($target(23)['state'] === 'installed' && $jobs(23) === ['patch_install'] && patch_rollout_get(1)['status'] === 'running',
    'days waiting for a personal restart do not count as a failure');
$tick();
foreach ([28 => ['patch_install','patch_scan','patch_scan'], 29 => ['patch_install','patch_scan']] as $id => $expectedJobs) {
    $t = $target($id);
    check($t['state'] === 'installed' && $t['last_error'] === ''
        && $t['reboot_job_id'] === null && $t['reboot_scan_job_id'] === null && $jobs($id) === $expectedJobs,
        "a failed or expired rescan on $id waits for a report without another job");
}
$report->execute([0,28]);
$report->execute([0,29]);
$tick();
foreach ([28,29] as $id) check($target($id)['state'] === 'verified', 'a later report settles a failed or expired rescan');
check($failedTicks === 1, 'the intentionally rejected rescan audit was the only nonzero exit outside the injected fault cases');

// One plan crosses two clients. Each blocked computer has a real approved update to install.
$p->exec('ALTER TABLE clients ADD UNIQUE KEY uq_hold_fixture_client(tenant_id,id)');
$p->exec('INSERT INTO clients(id,tenant_id) VALUES(4,1),(5,1)');
mp_test_execute_sql_file($p, mp_test_migration('2026-11-19_client_autonomy.sql'));
$pauseUntil = gmdate('Y-m-d H:i:s', time() + 86400);
$p->prepare('UPDATE client_autonomy_policies SET updates_paused_at=UTC_TIMESTAMP(),updates_paused_until=?
    WHERE tenant_id=1 AND client_id=5')->execute([$pauseUntil]);
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status) VALUES(2,1,'group',501,'[\"broad\"]','running')");
foreach ([41=>4, 42=>5, 43=>4] as $id => $client) {
    $p->prepare("INSERT INTO agents(id,tenant_id,client_id,group_id,os_name,agent_version,last_seen_at,capabilities_json)
        VALUES(?,1,?,501,'Windows 11 Pro','1.24.0',UTC_TIMESTAMP(),?)")->execute([$id, $client, json_encode($capabilities)]);
    $inventory->execute([$id]);
    $scan->execute([$id, json_encode($kbs)]);
}
$p->exec('UPDATE agents SET last_seen_at=NULL WHERE id=41');
repair_test_seed_unknown_job($p, 51000, 43, 'synthetic past delivery');
$expiry = $p->prepare('SELECT DATE_ADD(finished_at, INTERVAL ? DAY) FROM jobs WHERE id=51000');
$expiry->execute([repair_execution_hold_days()]);
$expectedHolds = [41=>['offline',null], 42=>['updates_paused',$pauseUntil], 43=>['earlier_command',$expiry->fetchColumn()]];
$events = static function () use ($p): array {
    return $p->query("SELECT tenant_id,agent_id,detail FROM audit_log WHERE action='patch_rollout_target_hold'
        AND detail LIKE 'rollout#2 %' ORDER BY agent_id,id")->fetchAll(PDO::FETCH_ASSOC);
};
$tick();
$firstHolds = $events();
check(count($firstHolds) === 3, 'exactly three computer holds recorded on the first tick');
foreach ($firstHolds as $row) {
    $id = (int)$row['agent_id'];
    $event = json_decode(substr($row['detail'], strlen('rollout#2 ')), true, 512, JSON_THROW_ON_ERROR);
    check((int)$row['tenant_id'] === 1 && $event['state'] === 'held' && [$event['reason'],$event['until']] === $expectedHolds[$id],
        "computer $id records its actual gate and UTC deadline for tenant 1");
    unset($expectedHolds[$id]);
}
check(!$expectedHolds, 'each computer has its own hold');
$tick();
check($events() === $firstHolds, 'an unchanged tick produces no additional hold events');
$p->exec('UPDATE client_autonomy_policies SET updates_paused_at=NULL,updates_paused_until=NULL WHERE tenant_id=1 AND client_id=5');
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND group_id=501');
$tick();
$after = $events();
check(count($after) === 5 && $jobs(43) === ['powershell'], 'the fenced computer stays held while its peers resume');
foreach ([41=>1,42=>3] as $id=>$index) {
    $event = json_decode(substr($after[$index]['detail'], strlen('rollout#2 ')), true, 512, JSON_THROW_ON_ERROR);
    check((int)$after[$index]['agent_id'] === $id && (int)$after[$index]['tenant_id'] === 1
        && $event['state'] === 'resumed' && $event['result'] === 'install started' && $jobs($id) === ['patch_install'],
        "computer $id resumes with its actual install job");
}
// A transaction-losing error must roll back the job, while an ordinary audit outage must let it proceed.
$p->exec('UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 40 DAY, finished_at=UTC_TIMESTAMP()-INTERVAL 40 DAY WHERE id=51000');
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND id=43');
$p->exec("CREATE TRIGGER hold_fixture_deadlock BEFORE INSERT ON audit_log FOR EACH ROW
    BEGIN IF NEW.agent_id=43 AND NEW.action='patch_rollout_target_hold' THEN
        SIGNAL SQLSTATE '40001' SET MESSAGE_TEXT='Synthetic serialization failure'; END IF; END");
check(denied($tick) && $jobs(43) === ['powershell'], 'serialization failure propagates and rolls back the install');
$p->exec('DROP TRIGGER hold_fixture_deadlock');
$p->exec("CREATE TRIGGER hold_fixture_outage BEFORE INSERT ON audit_log FOR EACH ROW
    BEGIN IF NEW.agent_id=43 AND NEW.action='patch_rollout_target_hold' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic audit outage'; END IF; END");
$tick();
check($jobs(43) === ['powershell','patch_install'] && $events() === $after, 'an ordinary audit failure neither blocks the install nor claims a release');
$p->exec('DROP TRIGGER hold_fixture_outage');

// Two equivalent fleets give a control for a failed history read. Each has work, an offline PC and a compliant PC.
$p->exec("UPDATE patch_rollouts SET status='halted' WHERE tenant_id=1 AND id IN (1,2)");
$caseAgent = $p->prepare("INSERT INTO agents(id,tenant_id,client_id,group_id,os_name,agent_version,last_seen_at,capabilities_json)
    VALUES(?,1,4,?,'Windows 11 Pro','1.24.0',UTC_TIMESTAMP(),?)");
foreach ([3=>51,4=>61] as $planId=>$base) {
    $p->prepare("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status)
        VALUES(?,1,'group',?,'[\"broad\"]','running')")->execute([$planId,500 + $planId]);
    foreach (range($base, $base + 2) as $id) {
        $caseAgent->execute([$id,500 + $planId,json_encode($capabilities)]);
        $inventory->execute([$id]);
        $scan->execute([$id,json_encode($id === $base + 2 ? [] : $kbs)]);
        $appScan->execute([$id,'[]']);
    }
}
$p->exec('UPDATE agents SET last_seen_at=NULL WHERE id IN (52,62)');
$tick('history_read');
$decisions = $p->prepare('SELECT t.state,t.kb_list,t.app_list,t.attempts,j.job_type,j.payload,j.status
    FROM patch_rollout_targets t LEFT JOIN jobs j ON j.agent_id=t.agent_id WHERE t.rollout_id=? ORDER BY t.agent_id,j.id');
$decisions->execute([3]);
$withoutHistory = $decisions->fetchAll(PDO::FETCH_ASSOC);
$decisions->execute([4]);
check($withoutHistory === $decisions->fetchAll(PDO::FETCH_ASSOC)
    && array_column($withoutHistory,'state') === ['installing','pending','verified'] && $jobs(51) === ['patch_install'],
    'history read failure preserves the same targets, decisions and jobs as the healthy control');
$holdCount = $p->prepare("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND action='patch_rollout_target_hold' AND detail LIKE ?");
$holdCount->execute(['rollout#3 %']);
check((int)$holdCount->fetchColumn() === 0 && (patch_rollout_hold_latest($p, 4)[62]['reason'] ?? null) === 'offline',
    'unavailable history writes nothing even when the equivalent control observes a new hold');

$caseAgent->execute([54,503,json_encode($capabilities)]);
$inventory->execute([54]);
$scan->execute([54,json_encode($kbs)]);
$tick('observer_refusal', 1);
check($jobs(54) === [] && (int)$p->query('SELECT COUNT(*) FROM patch_rollout_targets WHERE rollout_id=3 AND agent_id=54')->fetchColumn() === 0
    && patch_rollout_hold_latest($p, 3) === [], 'a tenant refusal from the observer fails and rolls back the rollout transaction');
$p->exec("UPDATE patch_rollout_targets SET state='failed' WHERE rollout_id=3 AND agent_id=53");
$p->exec('UPDATE patch_rollouts SET max_failure_pct=0 WHERE tenant_id=1 AND id=3');
$tick('step_refusal', 1);
check($jobs(52) === [] && $jobs(54) === ['patch_install']
    && $p->query('SELECT status FROM patch_rollouts WHERE tenant_id=1 AND id=3')->fetchColumn() === 'halted',
    'a tenant refusal in the step counts as a failure but commits the other computer and the halt verdict');

// Use separate plans to exercise each stored rule and the real halt threshold.
$startPlan = static function (int $group, string $policy, array $members, array $mixed = [], string $ring = 'broad') use (
    $p, $caseAgent, $inventory, $capabilities, $scan, $appScan, $kbs, $apps
): void {
    $tenant = tenant_require();
    tenant_query($p, 'INSERT INTO policies(id,tenant_id,doc_json) VALUES(?,?,?)', [$group, $tenant, json_encode([
        'patch_settings'=>['reboot'=>['policy'=>$policy,'grace_min'=>0], 'winget'=>['auto_upgrade'=>true]],
    ], JSON_THROW_ON_ERROR)]);
    tenant_query($p, "INSERT INTO policy_assignments(id,tenant_id,policy_id,scope_type,scope_id,priority,is_enabled)
        VALUES(?,?,?,'group',?,100,1)", [$group,$tenant,$group,$group]);
    foreach ($members as $id) {
        $caseAgent->execute([$id,$group,json_encode([...$capabilities, 'patch_scan', 'action_winget_install'])]);
        $inventory->execute([$id]);
        $scan->execute([$id,json_encode($kbs)]);
        $withApps = in_array($id, $mixed, true);
        $appScan->execute([$id,json_encode($withApps ? $apps : [])]);
        if ($withApps) s1_fixture_install_window($p, true, $id);
    }
    mp_active_tenant_write($p, $tenant, static function (PDO $pdo) use ($group, $tenant, $ring): void {
        tenant_query($pdo, "INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status,advance_after_min,max_failure_pct)
            VALUES(?,?,'group',?,?,'running',0,100)", [$group,$tenant,$group,json_encode([$ring])]);
    });
};
$resultTarget = static fn(int $id): array => tenant_query($p, 'SELECT t.* FROM patch_rollout_targets t
    JOIN patch_rollouts r ON r.id=t.rollout_id JOIN agents a ON a.id=t.agent_id AND a.tenant_id=r.tenant_id
    WHERE r.tenant_id=? AND t.agent_id=?', [tenant_require(),$id])->fetch(PDO::FETCH_ASSOC);
$jobResult = static function (int $id, string $type, string $status, string $output = '', int $minutesAgo = 30) use ($p): void {
    $update = tenant_query($p, script_runs_legacy_sql($p, "UPDATE jobs j JOIN agents a ON a.id=j.agent_id
        JOIN patch_rollout_targets t ON t.agent_id=a.id JOIN patch_rollouts r ON r.id=t.rollout_id AND a.tenant_id=r.tenant_id
        SET j.status=?, j.output=?, j.picked_at=UTC_TIMESTAMP()-INTERVAL ? MINUTE,
            j.finished_at=IF(?='running',NULL,UTC_TIMESTAMP()-INTERVAL ? MINUTE)
        WHERE r.tenant_id=? AND j.agent_id=? AND j.job_type=? AND j.status IN ('queued','running')/*script_run_legacy*/", 'j'),
        [$status,$output,$minutesAgo+5,$status,$minutesAgo,tenant_require(),$id,$type]);
    if ($update->rowCount() !== 1) throw new RuntimeException("Expected one open $type for $id");
};

$startPlan(705, 'if_required', range(701,708), [704,705,706,707,708]);
$tick();
$noMatch = 'Install found no matching updates for 1 requested update(s).';
foreach ([701,702,705] as $id) $jobResult($id, 'patch_install', 'error', $noMatch);
patch_upsert_status(701, ['pending'=>[]]);
foreach ([703,704] as $id) $jobResult($id, 'patch_install', 'error', 'WUA scan timed out');
$jobResult(704, 'winget_install', 'running');
$jobResult(706, 'patch_install', 'running');
$jobResult(706, 'winget_install', 'expired');
$jobResult(707, 'patch_install', 'error', 'Install failed');
$jobResult(708, 'winget_install', 'error', 'App failed');
$links = [];
foreach ([704,705,706] as $id) $links[$id] = $resultTarget($id);
$tick();
foreach ([701,702] as $id) check($resultTarget($id)['state'] === 'installed', "no-match waits for scan verification on $id");
foreach ($links as $id=>$before) {
    $after = $resultTarget($id);
    check($after['state'] === 'installing' && $before['install_job_id'] === $after['install_job_id']
        && $before['winget_job_id'] === $after['winget_job_id'] && $jobs($id) === ['patch_install','winget_install'],
        "both links survive while the other track is queued or running on $id");
}
check($resultTarget(707)['state'] === 'failed' && $resultTarget(708)['state'] === 'failed',
    'a plain error on either track fails immediately despite a queued peer');
$retryPending = static function (int $id, array $expectedJobs) use ($resultTarget, $jobs, $p): void {
    $t = $resultTarget($id);
    check($t['state'] === 'pending' && (int)$t['attempts'] === 1 && $t['install_job_id'] === null && $t['winget_job_id'] === null
        && $t['kb_list'] === '' && $t['app_list'] === '' && str_starts_with($t['last_error'], 'Will retry: ')
        && $jobs($id) === $expectedJobs && patch_failed_install_metric($p, $id, patch_status($id)['pending_json'], time()) === 0,
        "retry on $id is visible for a tick without a failure or a replacement job");
};
$retryPending(703, ['patch_install']);
$jobResult(704, 'winget_install', 'done');
$jobResult(705, 'winget_install', 'done');
$jobResult(706, 'patch_install', 'done');
$p->exec("UPDATE agent_app_updates SET apps_json='[]', last_scan_at=UTC_TIMESTAMP() WHERE agent_id IN (704,705)");
foreach ([705,706] as $id) patch_upsert_status($id, ['pending'=>[]]);
$tick();
check($resultTarget(701)['state'] === 'verified' && $resultTarget(702)['state'] === 'failed'
    && $resultTarget(702)['last_error'] === 'updates still pending after install',
    'the fresh scan decides both no-match outcomes');
check($resultTarget(705)['state'] === 'installed', 'the no-match can advance once the app finishes');
$retryPending(704, ['patch_install','winget_install']);
$retryPending(706, ['patch_install','winget_install']);
check($jobs(703) === ['patch_install','patch_install'] && (int)$resultTarget(703)['attempts'] === 2
    && $resultTarget(703)['state'] === 'installing' && $resultTarget(703)['last_error'] === '',
    'the next tick starts exactly one second attempt and clears the retry notice');
$jobResult(703, 'patch_install', 'error', 'WUA scan timed out');
$tick();
check($resultTarget(703)['state'] === 'failed' && $resultTarget(703)['last_error'] === 'WU install: WUA scan timed out'
    && $jobs(703) === ['patch_install','patch_install'], 'the second timeout fails without a third attempt');
check($resultTarget(705)['state'] === 'verified' && $jobs(704) === ['patch_install','winget_install','patch_install']
    && $jobs(706) === ['patch_install','winget_install','winget_install'], 'a retry uses only offers still present after both jobs end');
foreach ([703,707] as $id) {
    patch_upsert_status($id, ['pending'=>$kbs, 'reboot_pending'=>true]);
    s1_fixture_install_window($p,true,$id);
}

// Exercise the same disclosure a technician opens, including the history left after a hold ends.
$p->exec('ALTER TABLE agents ADD display_name VARCHAR(128), ADD hostname VARCHAR(128)');
mkdir($root . '/public', 0700);
copy(__DIR__ . '/../public/patch_rollout_holds.php', $root . '/public/patch_rollout_holds.php');
copy(__DIR__ . '/westy_s1_fixture.php', $root . '/fixture_user.php');
file_put_contents($root . '/holds.php', <<<'PHP'
<?php
require __DIR__ . '/fixture_user.php';
require __DIR__ . '/lib/patch.php';
tenant_bind(1);
$GLOBALS['s1_fixture_user'] = ['id'=>1, 'role'=>'tech', 'tenant_id'=>1];
$_SERVER['REQUEST_METHOD'] = 'GET';
$_GET = ['id'=>$argv[1]];
require __DIR__ . '/public/patch_rollout_holds.php';
PHP);
$waitingRows = static function (int $plan) use ($root): array {
    $proc = proc_open([PHP_BINARY, $root . '/holds.php', (string)$plan], [STDIN, ['pipe','w'], STDERR], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Could not start hold disclosure');
    $body = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($proc) !== 0) throw new RuntimeException('Hold disclosure failed');
    $reply = json_decode($body, true, 512, JSON_THROW_ON_ERROR);
    check($reply['ok'] && $reply['rollout']['id'] === $plan, 'hold disclosure returned the requested plan');
    return array_column($reply['computers'], null, 'agent_id');
};

$controlled = [711,712,713];
$personal = [721,722];
$startPlan(715, 'if_required', [...$controlled,714]);
$startPlan(725, 'never', [...$personal,723]);
foreach ($personal as $id) s1_fixture_install_window($p, true, $id);
$tick();
foreach ([...$controlled,714,...$personal,723] as $id) {
    $jobResult($id, 'patch_install', 'done', 'Install succeeded. REBOOT REQUIRED');
    $p->prepare('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE, reboot_pending=1 WHERE agent_id=?')
        ->execute([$id]);
}
patch_upsert_status(723, ['pending'=>[], 'reboot_pending'=>true]);
$sample->execute([714, 300, time()]);
s1_fixture_install_window($p, true, 714);
$tick();
$tick();
foreach ($controlled as $id) {
    check($resultTarget($id)['state'] === 'installed' && $jobs($id) === ['patch_install']
        && patch_rollout_hold_latest($p,715)[$id]['reason'] === 'restart_person', "a listed update waits on $id");
}
require_once $root . '/lib/alerts.php';
check(patch_rollout_restart_waiting($p,715) === 4, 'the count follows the scan flag until the post-boot scan');
check($resultTarget(723)['state'] === 'installed' && $jobs(723) === ['patch_install'],
    'a positive flag still waits when the requested updates are gone');
$rows = $waitingRows(725);
foreach ($personal as $id) {
    check($rows[$id]['state'] === 'installed' && $rows[$id]['hold']['code'] === 'restart_person'
        && $rows[$id]['hold']['until'] === null && $rows[$id]['resumed'] === null && $jobs($id) === ['patch_install'],
        "even an open window leaves $id waiting for a person");
}
check(patch_rollout_get(725)['status'] === 'running' && patch_rollout_restart_waiting($p,725) === 3,
    'personal restarts keep a one-time plan open and appear in the count');
patch_upsert_status(723, ['pending'=>[], 'reboot_pending'=>false]);
check($jobs(714) === ['patch_install','patch_scan'], 'a boot in a window requests a scan');
patch_upsert_status(714, ['pending'=>$kbs, 'reboot_pending'=>true]);
$jobResult(714, 'patch_scan', 'done', '', 0);
foreach ($controlled as $id) s1_fixture_install_window($p, true, $id);
foreach ($personal as $id) $sample->execute([$id, 300, time()]);
$tick();
check($resultTarget(714)['state'] === 'installed' && $jobs(714) === ['patch_install','patch_scan','patch_scan'],
    'a still-listed KB after a proven boot gets one confirmation scan instead of a second restart');
$jobResult(714, 'patch_scan', 'done', '', 0);
patch_upsert_status(714, ['pending'=>$kbs, 'reboot_pending'=>true]);
$tick();
check($resultTarget(723)['state'] === 'verified' && $jobs(723) === ['patch_install'],
    'without boot readings a clean background scan completes the update');
check($resultTarget(714)['state'] === 'failed' && $resultTarget(714)['last_error'] === 'updates still pending after restart'
    && $jobs(714) === ['patch_install','patch_scan','patch_scan'], 'a still-listed KB after a proven boot never triggers a second restart');
$rows = $waitingRows(725);
foreach ($personal as $id) {
    check($jobs($id) === ['patch_install','patch_scan'] && $resultTarget($id)['reboot_job_id'] === null
        && $rows[$id]['hold']['code'] === 'restart_scan' && $rows[$id]['resumed'] === null,
        "boot evidence clears the personal hold and queues just one scan on $id");
    patch_upsert_status($id, ['pending'=>$id === 721 ? [] : $kbs, 'reboot_pending'=>false]);
    $jobResult($id, 'patch_scan', 'done', '', 0);
}
$tick();
$rows = $waitingRows(725);
check((int)patch_status(721)['reboot_pending'] === 0 && $resultTarget(721)['state'] === 'verified'
    && $rows[721]['hold'] === null && $rows[721]['state'] === 'verified' && $jobs(721) === ['patch_install','patch_scan'],
    'the clean post-boot report clears the restart flag and verifies the personal restart');
check((int)patch_status(722)['reboot_pending'] === 0 && $resultTarget(722)['state'] === 'installed'
    && $jobs(722) === ['patch_install','patch_scan','patch_scan'], 'the first personal restart scan gets one confirmation');
$jobResult(722, 'patch_scan', 'done', '', 0);
patch_upsert_status(722, ['pending'=>$kbs, 'reboot_pending'=>false]);
$tick();
$rows = $waitingRows(725);
check((int)patch_status(722)['reboot_pending'] === 0 && $resultTarget(722)['state'] === 'failed'
    && $rows[722]['hold'] === null && $rows[722]['state'] === 'failed' && $jobs(722) === ['patch_install','patch_scan','patch_scan']
    && $resultTarget(722)['last_error'] === 'updates still pending after restart'
    && patch_rollout_get(725)['status'] === 'completed', 'the personal restart plan finishes after the confirmation report');
$tick();
$servers = [731,732,733];
$startPlan(735, 'force', $servers, [], 'server');
foreach ([734=>'',740=>null] as $id=>$caption) {
    $caseAgent->execute([$id,735,json_encode($capabilities)]);
    $inventory->execute([$id]);
    $p->prepare('UPDATE agents SET os_name=? WHERE tenant_id=? AND id=?')->execute([$caption,tenant_require(),$id]);
}
foreach ($servers as $id) {
    $p->prepare('UPDATE agents SET os_name=? WHERE tenant_id=? AND id=?')->execute([$id === 733 ? '  wInDoWs ' : 'Windows Server 2022',tenant_require(),$id]);
    s1_fixture_install_window($p, true, $id);
    $effective = patch_settings_for_agent($id);
    check($effective['ring'] === 'server' && !isset($effective['reboot']), 'the server ring remains independent of a stored force rule');
}
check(patch_ring_agents(['scope_type'=>'group','scope_id'=>735,'schedule_id'=>1], 'broad') === [],
    'weekly workstation enrollment skips the fallback and servers');
$tick();
foreach ($servers as $id) {
    $jobResult($id, 'patch_install', 'done');
    patch_upsert_status($id, ['pending'=>$id === 731 ? $kbs : [], 'reboot_pending'=>true]);
}
$tick();
$tick();
$rows = $waitingRows(735);
foreach ($servers as $id) {
    check($resultTarget($id)['state'] === 'installed' && $jobs($id) === ['patch_install']
        && $rows[$id]['hold']['code'] === 'restart_person', 'a server waits for a person even inside a window, with or without listed KBs');
}
check(patch_rollout_restart_waiting($p,735) === 3, 'the count includes servers waiting for a person');
foreach ($servers as $id) {
    $sample->execute([$id,300,time()]);
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>true]);
}
$tick();
foreach ($servers as $id) check($resultTarget($id)['state'] === 'verified' && $jobs($id) === ['patch_install'],
    'the post-boot scan clears the personal hold even with a lingering restart flag');
check(patch_rollout_get(735)['status'] === 'completed', 'an admin-started server plan finishes after the personal boot');

$people = [736,737,738];
$startPlan(739,'force',$people);
$p->exec("UPDATE agents SET os_name='Windows 11 New Edition' WHERE tenant_id=1 AND id=736");
$p->exec("UPDATE inventory SET data_json=JSON_OBJECT('system',JSON_OBJECT('os','Windows Server 2022')) WHERE agent_id=737");
$p->exec('DELETE FROM inventory WHERE agent_id=738');
foreach ($people as $id) {
    s1_fixture_install_window($p,true,$id);
    $effective = patch_settings_for_agent($id);
    check($effective['ring'] === 'broad' && !isset($effective['reboot']) && !isset($effective['restart_requires_person']),
        'an unconfirmed workstation keeps its update stage and needs a person to restart');
}
$enrolled = patch_ring_agents(['scope_type'=>'group','scope_id'=>739,'schedule_id'=>1], 'broad');
sort($enrolled);
check($enrolled === $people, 'workstations with unlisted editions remain enrolled in recurring updates');
$tick();
foreach ($people as $id) {
    $jobResult($id,'patch_install','done');
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>true]);
}
$tick();
$tick();
$rows = $waitingRows(739);
foreach ($people as $id) {
    check($jobs($id) === ['patch_install'] && $rows[$id]['hold']['code'] === 'restart_person',
        'an unconfirmed workstation installs updates and waits for a person inside a window');
    $sample->execute([$id,300,time()]);
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>false]);
}
$tick();
check(patch_rollout_get(739)['status'] === 'completed', 'a personal restart finishes the update plan');

$startPlan(745, 'force', [741,742]);
$startPlan(746, 'force', [743,744]);
$startPlan(755, 'never', [751]);
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo): void {
    tenant_query($pdo,'UPDATE patch_rollouts SET max_failure_pct=20 WHERE tenant_id=? AND id=745',[tenant_require()]);
});
$tick();
foreach ([741,742,743,744,751] as $id) {
    s1_fixture_install_window($p,true,$id);
    $jobResult($id,'patch_install','error',match ($id) {
        741 => 'Install failed', 742 => 'WUA scan timed out', default => $noMatch,
    });
    patch_upsert_status($id,['pending'=>$id === 744 ? [] : $kbs,'reboot_pending'=>true]);
}
patch_upsert_status(751,['pending'=>[['kb'=>'KB5000001','classification'=>'Updates']],'reboot_pending'=>true]);
$tick();
check($resultTarget(741)['state'] === 'failed' && $resultTarget(742)['state'] === 'pending'
    && patch_rollout_get(745)['status'] === 'running', 'the real retry beside one failure at twenty percent does not halt');
$tick();
check($resultTarget(742)['state'] === 'pending' && $jobs(742) === ['patch_install'], 'a retry waits for the restart flag to clear');
patch_upsert_status(742,['pending'=>$kbs,'reboot_pending'=>false]);
$tick();
check($resultTarget(742)['state'] === 'installing', 'the live plan starts its second attempt on a later tick');
foreach ([743,751] as $id) {
    check($resultTarget($id)['state'] === 'failed' && $jobs($id) === ['patch_install'],
        'an unrelated restart flag cannot rescue a no-match job or hold it for a person');
}
check($resultTarget(744)['state'] === 'verified' && $jobs(744) === ['patch_install'], 'nothing installed means no restart even on a clean scan');
$jobResult(742,'patch_install','error','WUA scan timed out');
patch_upsert_status(742,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
$tick();
check($resultTarget(741)['state'] === 'failed' && $resultTarget(742)['state'] === 'failed'
    && $jobs(741) === ['patch_install'] && $jobs(742) === ['patch_install','patch_install'],
    'failed and twice timed out computers never get a restart despite a pending flag');
check(patch_rollout_get(705)['status'] === 'running' && $jobs(703) === ['patch_install','patch_install']
    && $jobs(707) === ['patch_install','winget_install'], 'the same failures stay terminal over later ticks in a running plan');

$startPlan(765, 'never', [761,762]);
$startPlan(766, 'never', [763]);
tenant_query($p,"DELETE FROM policy_assignments WHERE tenant_id=? AND scope_type='group' AND scope_id=765",[tenant_require()]);
$tick();
foreach ([761,762,763] as $id) {
    s1_fixture_install_window($p,true,$id);
    $jobResult($id,'patch_install','done','',90);
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>true]);
}
$tick();
$tick();
foreach ([761,762,763] as $id) check($jobs($id) === ['patch_install'] && $resultTarget($id)['state'] === 'installed'
    && !isset(patch_settings_for_agent($id)['reboot']), 'missing and legacy policies both leave restart to a person');

$verificationCases = [769,770,771,772,773,774,776,777,778,779,780,782];
$startPlan(775,'force',$verificationCases);
$tick();
foreach ($verificationCases as $id) {
    s1_fixture_install_window($p,true,$id);
    $verificationError = in_array($id,[770,773,774],true);
    $jobResult($id,'patch_install',$verificationError ? 'error' : 'done',
        'Install succeeded for 1 update(s).' . ($verificationError ? ' Verification failed: timed out' : ' REBOOT REQUIRED.'));
    patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>$id >= 776]);
    if ($verificationError) $p->prepare('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE agent_id=?')->execute([$id]);
}
$tick();
$tick();
$tick();
foreach ([769,770,771,772,773,774] as $id) {
    check($resultTarget($id)['state'] === 'installed' && $jobs($id) === ['patch_install','patch_scan'],
        'uncertain verification queues a single scan without reinstalling or restarting');
}
foreach ([769,770,771,772,773] as $id) {
    $jobResult($id,'patch_scan','done','',0);
    patch_upsert_status($id,['pending'=>in_array($id,[769,770,772],true) ? $kbs : [],'reboot_pending'=>$id === 772]);
}
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 9 HOUR WHERE agent_id=774');
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 8 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 7 HOUR
    WHERE agent_id=? AND job_type='patch_install'/*script_run_legacy*/"))->execute([774]);
foreach ([776,777,778,779,780,782] as $id) {
    $sample->execute([$id,300,time()]);
    patch_upsert_status($id,['pending'=>in_array($id,[777,780],true) ? $kbs : [],'reboot_pending'=>false]);
}
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE, reboot_pending=1 WHERE agent_id=782');
$tick();
check($resultTarget(769)['state'] === 'failed' && $resultTarget(769)['last_error'] === 'updates still pending after install'
    && $jobs(769) === ['patch_install','patch_scan'], 'the install message alone cannot restart after another negative flag');
check($resultTarget(770)['state'] === 'failed' && $resultTarget(770)['last_error'] === 'updates still pending after install'
    && $jobs(770) === ['patch_install','patch_scan'], 'a failed verification lets the next scan decide without a retry');
check($resultTarget(771)['state'] === 'verified' && $resultTarget(773)['state'] === 'verified'
    && $jobs(771) === ['patch_install','patch_scan'] && $jobs(773) === ['patch_install','patch_scan'],
    'a clean confirmation settles both the delayed marker and failed verification');
check($jobs(772) === ['patch_install','patch_scan'] && $resultTarget(772)['state'] === 'installed', 'a later positive flag waits for a person');
check($resultTarget(774)['state'] === 'failed' && $jobs(774) === ['patch_install','patch_scan'],
    'the verification wait ends by six hours even with an open scan');
foreach ([776,778,779] as $id) check($resultTarget($id)['state'] === 'verified' && $jobs($id) === ['patch_install'],
    'a clean post-boot report verifies without another scan');
foreach ([777,780] as $id) check($resultTarget($id)['state'] === 'installed' && $jobs($id) === ['patch_install','patch_scan'],
    'Windows still finishing after a boot gets one confirmation');
$jobResult(782,'patch_scan','done','',0);
patch_upsert_status(782,['pending'=>$kbs,'reboot_pending'=>false]);
$jobResult(780,'patch_scan','done','',0);
patch_upsert_status(780,['pending'=>$kbs,'reboot_pending'=>false]);
$jobResult(777,'patch_scan','done','',0);
patch_upsert_status(777,['pending'=>[],'reboot_pending'=>false]);
$tick();
check($resultTarget(777)['state'] === 'verified' && $jobs(777) === ['patch_install','patch_scan'],
    'a later clear report verifies without repeating the restart');
check($resultTarget(780)['state'] === 'failed' && $resultTarget(780)['last_error'] === 'updates still pending after restart'
    && $jobs(780) === ['patch_install','patch_scan'], 'two post-boot reports still listing a KB exhaust verification');
check($resultTarget(782)['state'] === 'installed' && $jobs(782) === ['patch_install','patch_scan','patch_scan'],
    'a scan requested after the boot is the first report');

$startPlan(795,'force',[791,792,793]);
$tick();
foreach ([791,792,793] as $id) {
    $jobResult($id,'patch_install','done');
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>true]);
    s1_fixture_install_window($p,true,$id);
}
$tick();
$otherInstall = (int)$resultTarget(793)['install_job_id'];
$wrongType = mp_job_insert($p,792,null,'patch_scan','');
$jobResult(792,'patch_scan','done');
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo) use ($otherInstall,$wrongType): void {
    foreach ([791=>$otherInstall,792=>$wrongType] as $id=>$job) {
        tenant_query($pdo,"UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id SET t.install_job_id=?
            WHERE r.tenant_id=? AND r.id=795 AND t.agent_id=? AND t.state='installed'",[$job,tenant_require(),$id]);
    }
});
$tick();
foreach ([791,792] as $id) check($resultTarget($id)['state'] === 'failed' && !in_array('restart',$jobs($id),true),
    'another computer or another job type cannot supply install evidence');

// Run the actual poll and by-id endpoints against the same database as the cron ticks.
mkdir($root.'/public/api',0700);
copy(__DIR__.'/../public/api/jobs.php',$root.'/public/api/jobs.php');
file_put_contents($root.'/claim.php', <<<'PHP'
<?php
require __DIR__.'/fixture_user.php';
require __DIR__.'/lib/patch.php';
$_SERVER['REQUEST_METHOD']='GET';
$_SERVER['HTTP_AUTHORIZATION']='Bearer synthetic-claim-'.$argv[1];
if (isset($argv[2])) $_GET['job_id']=$argv[2];
require __DIR__.'/public/api/jobs.php';
PHP);
$poll = static function (int $id, ?int $rt = null) use ($p,$root): ?array {
    $p->prepare('UPDATE agents SET auth_token_hash=? WHERE tenant_id=? AND id=?')
        ->execute([hash('sha256','synthetic-claim-'.$id),tenant_require(),$id]);
    $cmd = [PHP_BINARY,$root.'/claim.php',(string)$id];
    if ($rt !== null) {
        $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET status='running',delivered_via='realtime',picked_at=UTC_TIMESTAMP()
            WHERE id=? AND agent_id=? AND status='queued'/*script_run_legacy*/"))->execute([$rt,$id]);
        $cmd[] = (string)$rt;
    }
    $proc = proc_open($cmd,[STDIN,['pipe','w'],STDERR],$pipes);
    if (!is_resource($proc)) throw new RuntimeException('Cannot start claim');
    $body = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $reply = json_decode($body,true,512,JSON_THROW_ON_ERROR);
    check(proc_close($proc) === 0 && !empty($reply['ok']) && array_key_exists('job',$reply),'authenticated claim returns a job decision');
    return $reply['job'];
};
$jobRow = static function (int $id,int $job) use ($p): array {
    $q = $p->prepare("SELECT j.status,j.created_at,j.payload,j.output FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.job_type='restart'");
    $q->execute([tenant_require(),$id,$job]);
    return $q->fetch(PDO::FETCH_ASSOC);
};
// App offers and Windows restart markers are separate reports.
$appOnly = [811,812,813,814];
$startPlan(815,'force',$appOnly,$appOnly);
$p->exec("UPDATE agent_patch_status SET pending_json='[]',reboot_pending=1,last_scan_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR
    WHERE agent_id IN (811,812,813,814)");
// This report must still predate pickup when the install is aged past the scan deadline.
$p->exec("UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 9 HOUR WHERE agent_id=813");
$tick();
foreach ($appOnly as $id) $jobResult($id,'winget_install','done');
$p->exec("UPDATE agent_app_updates SET apps_json='[]',last_scan_at=UTC_TIMESTAMP() WHERE agent_id IN (811,812,813,814)");
$ageApp = $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 490 MINUTE,
    queued_at=UTC_TIMESTAMP()-INTERVAL 490 MINUTE,picked_at=UTC_TIMESTAMP()-INTERVAL 8 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 7 HOUR
    WHERE agent_id=? AND job_type='winget_install'/*script_run_legacy*/"));
// Give the positive report a post-install timestamp before cron decides whether to request a scan.
$ageApp->execute([814]);
$tick();
$tick();
$tick();
foreach ([811,812,813] as $id) check($jobs($id) === ['winget_install','patch_scan'] && $resultTarget($id)['state'] === 'installed',
    'an old Windows flag triggers one scan and no restart for an app-only target');
foreach ([811,812] as $id) {
    $jobResult($id,'patch_scan','done','',0);
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>$id === 812]);
}
$ageApp->execute([813]);
$tick();
check($resultTarget(811)['state'] === 'verified' && $jobs(811) === ['winget_install','patch_scan'],'a cleared marker verifies the app');
check($jobs(812) === ['winget_install','patch_scan'] && $resultTarget(812)['state'] === 'installed','a fresh positive marker waits for a person');
check($resultTarget(813)['state'] === 'verified' && $jobs(813) === ['winget_install','patch_scan'],
    'a verified app with no Windows report settles without restarting at the deadline');
check(!$resultTarget(814)['reboot_job_id'] && $jobs(814) === ['winget_install'] && $resultTarget(814)['state'] === 'installed',
    'a two-hour-old positive Windows report after app installation began waits for a person');

$startPlan(825,'force',[821,822]);
$tick();
foreach ([821,822] as $id) {
    $jobResult($id,'patch_install','done','Install succeeded for 1 update. REBOOT REQUIRED.');
    patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>false]);
}
// Only the next report may resolve a failed confirmation.
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 10 MINUTE WHERE agent_id IN (821,822)');
$tick();
$tick();
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 7 MINUTE,queued_at=UTC_TIMESTAMP()-INTERVAL 7 MINUTE
    WHERE agent_id IN (?,?) AND job_type='patch_scan'/*script_run_legacy*/"))->execute([821,822]);
foreach ([821,822] as $id) $jobResult($id,'patch_scan',$id === 821 ? 'error' : 'expired','',1);
$tick();
foreach ([821,822] as $id) check($resultTarget($id)['state'] === 'installed' && $jobs($id) === ['patch_install','patch_scan'],
    'a failed confirmation waits for another report without another job or halt');
patch_upsert_status(821,['pending'=>[],'reboot_pending'=>false]);
patch_upsert_status(822,['pending'=>$kbs,'reboot_pending'=>false]);
$tick();
check($resultTarget(821)['state'] === 'verified' && $resultTarget(822)['last_error'] === 'updates still pending after install',
    'the next readable report decides both confirmation outcomes');

// Previously linked jobs are swept even when the computer is offline.
$startPlan(835,'force',[831,832,833,834,836]);
$startPlan(845,'force',[841]);
$tick();
foreach ([831,832,833,836,841] as $id) {
    $jobResult($id,'patch_install','done');
    $p->prepare('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 10 MINUTE,reboot_pending=1 WHERE agent_id=?')->execute([$id]);
}
$tick();
mp_active_tenant_write($p,tenant_require(),static function(PDO $pdo) use ($resultTarget): void {
    foreach ([831,832,836,841] as $id) {
        $target = $resultTarget($id);
        $payload = ['warning_seconds'=>300,'comment'=>'Legacy update restart'];
        if ($id !== 832) $payload['patch_rollout_target_id'] = (int)$target['id'];
        $job = mp_job_insert($pdo,$id,1,'restart',json_encode($payload));
        $pdo->prepare(script_runs_legacy_sql($pdo,"UPDATE jobs SET created_by=NULL WHERE id=? AND agent_id=?/*script_run_legacy*/"))
            ->execute([$job,$id]);
        tenant_query($pdo,"UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.reboot_job_id=? WHERE r.tenant_id=? AND t.agent_id=? AND t.id=? AND t.state='installed'",
            [$job,tenant_require(),$id,$target['id']]);
    }
    $first = mp_job_insert($pdo,836,null,'patch_scan','');
    tenant_query($pdo,"UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id SET t.reboot_scan_job_id=?
        WHERE r.tenant_id=? AND t.agent_id=836 AND r.id=835",[$first,tenant_require()]);
    tenant_query($pdo,"UPDATE patch_rollouts SET status='halted' WHERE tenant_id=? AND id=845",[tenant_require()]);
});
$jobResult(836,'restart','done','',15);
$jobResult(836,'patch_scan','done','',0);
$sample->execute([836,300,time()]);
patch_upsert_status(836,['pending'=>$kbs,'reboot_pending'=>false]);
$old = [];
foreach ([831,832,841] as $id) $old[$id] = (int)$resultTarget($id)['reboot_job_id'];
$p->exec("UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE id IN (831,832)");
$tick();
check($resultTarget(836)['state'] === 'installed' && $jobs(836) === ['patch_install','restart','patch_scan','patch_scan'],
    'the old post-restart scan is the first report, so a listed update needs a separate confirmation');
$jobResult(836,'patch_scan','done','',0);
patch_upsert_status(836,['pending'=>[],'reboot_pending'=>false]);
check((int)$resultTarget(841)['reboot_job_id'] === $old[841] && $poll(841) === null,
    'a halted run is untouched by cron and its queued job is refused at pickup');
foreach ($old as $id=>$job) {
    $row = $jobRow($id,$job);
    check($row['status'] === 'expired' && $row['output'] === PATCH_RESTART_OFF && !$resultTarget($id)['reboot_job_id']
        && $resultTarget($id)['state'] === 'installed', 'old restart expires without failing the target');
}
foreach ([831,832,833,834,841] as $id) s1_fixture_install_window($p,true,$id);
for ($i=0; $i<3; ++$i) {
    $tick();
    foreach ([831,832,833,841] as $id) check($poll($id) === null && !$resultTarget($id)['reboot_job_id'],
        'no delivery or re-mint inside a window');
}
check($resultTarget(836)['state'] === 'verified', 'a clean confirmation finishes the historical install');
check($resultTarget(834)['state'] === 'installing' && $jobs(834) === ['patch_install'], 'an existing install retains its link');

// A person's restart can finish shortly before the computer boots and the next plan starts.
$beforeInstall = [851,852,853,854];
$afterInstall = [855,856];
$startPlan(859,'force',[...$beforeInstall,...$afterInstall]);
$buttonTime = $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET status='done',exit_code=0,
    picked_at=FROM_UNIXTIME(?),finished_at=FROM_UNIXTIME(?)
    WHERE agent_id=? AND id=? AND job_type='restart' AND created_by IS NOT NULL/*script_run_legacy*/"));
$button = static function (int $id, int $at) use ($p,$poll,$buttonTime): int {
    $job = mp_job_insert($p,$id,1,'restart','');
    check(($poll($id)['id'] ?? null) === $job, 'a person can restart before the maintenance window');
    $buttonTime->execute([$at-1,$at,$id,$job]);
    return $job;
};
$buttons = [];
foreach ($beforeInstall as $id) $buttons[$id] = $button($id,time());
$tick();
$at = time();
foreach ($beforeInstall as $id) {
    check($jobs($id) === ['restart'] && $resultTarget($id)['state'] === 'pending',
        'an install cannot begin during the button countdown');
    $buttonTime->execute([$at-3601,$at-3600,$id,$buttons[$id]]);
    if ($id <= 852) $sample->execute([$id,3600-70-120,$at-120]);
    patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>false]);
}
$tick();
foreach ([...$beforeInstall,...$afterInstall] as $id) {
    check($resultTarget($id)['state'] === 'installing','a later boot or scan releases the install');
    // One button boot falls inside the normal two-minute margin after the install.
    $jobResult($id,'patch_install','done','',$id === 855 ? 2 : 30);
    $p->prepare('UPDATE agent_patch_status SET reboot_pending=1,last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=?')
        ->execute([$at-($id === 855 ? 100 : 900),$id]);
}
$tick();
foreach ($afterInstall as $id) $button($id,$at-90);
$tick();
foreach ([...$beforeInstall,...$afterInstall] as $id) s1_fixture_install_window($p,true,$id);
$tick();
foreach ($afterInstall as $id) check($jobs($id) === ['patch_install','restart'] && !$resultTarget($id)['reboot_job_id'],
    'a button restart after the install never causes a plan restart');
$sample->execute([855,20,$at]);
foreach ($afterInstall as $id) patch_upsert_status($id,['pending'=>[],'reboot_pending'=>$id === 855]);
$tick();
foreach ($beforeInstall as $id) check($poll($id) === null && $jobs($id) === ['restart','patch_install']
    && $resultTarget($id)['state'] === 'installed','the earlier button restart cannot finish the later install');
foreach ($afterInstall as $id) check($resultTarget($id)['state'] === 'verified' && $poll($id) === null
    && $jobs($id) === ['patch_install','restart'],'a personal restart after the install finishes the plan without a second restart');

$startPlan(865,'force',[861,862,863,864,866],[863,866]);
foreach ([861,862,863,864,866] as $id) patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>true]);
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE agent_id IN (864,866)');
$sample->execute([864,300,time()]);
$tick();
$tick();
check(patch_rollout_restart_waiting($p,865) === 3, 'pending waits count while apps are installing separately');
check($jobs(864) === ['patch_scan'] && patch_rollout_hold_latest($p,865)[864]['reason'] === 'restart_scan',
    'a pending computer gets only one scan after boot');
foreach ([861,862] as $id) check($jobs($id) === [] && patch_rollout_hold_latest($p,865)[$id]['reason'] === 'restart_person',
    'a later run never reinstalls a restart-pending update');
check($jobs(863) === ['winget_install'], 'a restart wait permits the app upgrade alone');
$jobResult(863,'winget_install','done');
$jobResult(866,'winget_install','done');
$p->exec("UPDATE agent_app_updates SET apps_json='[]',last_scan_at=UTC_TIMESTAMP() WHERE agent_id IN (863,866)");
$more = [...$kbs,['kb'=>'KB5000002','classification'=>'CriticalUpdates']];
foreach ([862,863] as $id) patch_upsert_status($id,['pending'=>$more,'reboot_pending'=>true]);
$tick();
$tick();
check($jobs(866) === ['winget_install'] && $resultTarget(866)['state'] === 'pending'
    && patch_rollout_hold_latest($p,865)[866]['reason'] === 'restart_person',
    'a verified app hands the computer back to the Windows wait without requesting a scan before a boot');
check($jobs(863) === ['winget_install'] && $resultTarget(863)['state'] === 'pending' && $jobs(862) === [],
    'neither a newer Windows update nor a finished app can bypass the restart wait');
patch_upsert_status(861,['pending'=>[],'reboot_pending'=>false]);
foreach ([862,863] as $id) patch_upsert_status($id,['pending'=>$more,'reboot_pending'=>false]);
$tick();
$tick();
check($resultTarget(861)['state'] === 'verified' && !$jobs(861), 'a clean scan settles a later run without reinstalling');
check($jobs(862) === ['patch_install'] && $jobs(863) === ['winget_install','patch_install']
    && $resultTarget(863)['kb_list'] === 'KB5000001,KB5000002', 'the held Windows track starts once after restart');

$startPlan(879,'never',[871,872,873,874,875,876]);
foreach ([871=>'queued',872=>'running',873=>'done',874=>'queued',875=>'running',876=>'done'] as $id=>$state) {
    $buttonId = mp_job_insert($p,$id,1,'restart','');
    $stamp = gmdate('Y-m-d H:i:s',time()-($id >= 874 ? 25*3600 : 60));
    $p->prepare('UPDATE jobs SET status=?,created_at=?,queued_at=?,picked_at=?,finished_at=? WHERE id=? AND agent_id=?')
        ->execute([$state,$stamp,$stamp,$state === 'queued' ? null : $stamp,$state === 'done' ? $stamp : null,$buttonId,$id]);
}
$tick();
foreach ([871,872,873] as $id) check($jobs($id) === ['restart'] && $resultTarget($id)['state'] === 'pending'
    && patch_rollout_hold_latest($p,879)[$id]['reason'] === 'restart_busy', 'a recent restart or its countdown holds the install');
foreach ([874,875,876] as $id) check($jobs($id) === ['restart','patch_install'] && $resultTarget($id)['state'] === 'installing',
    'a day-old restart no longer holds the install');

mp_test_execute_sql_file($p, mp_test_migration('2026-11-21_patch_pending_since.sql'));
$startPlan(889,'never',[881,882,883,884]);
foreach ([881,882,883,884] as $id) patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>true]);
$p->exec('UPDATE agent_patch_status SET reboot_pending_since=UTC_TIMESTAMP()-INTERVAL 2 HOUR,
    last_scan_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE agent_id BETWEEN 881 AND 884');
$sample->execute([881,600,time()]);
$sample->execute([883,10800,time()]);
$sample->execute([884,null,time()]);
$tick();
check($jobs(881) === ['patch_scan'], 'the scan before the restart cannot release the Windows wait');
$jobResult(881,'patch_scan','done','',1);
foreach ([881,882,883,884] as $id) patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
check($jobs(881) === ['patch_scan','patch_install'] && $resultTarget(881)['state'] === 'installing',
    'a scan after a proven restart releases an approved update even if the flag remains set');
foreach ([882,883,884] as $id) check(!$jobs($id) && $resultTarget($id)['state'] === 'pending',
    'missing, pre-wait or unreadable boot evidence cannot release a pending flag');
$jobResult(881,'patch_install','error','Install timed out',1);
$tick();
patch_upsert_status(881,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
$tick();
check($jobs(881) === ['patch_scan','patch_install'] && $resultTarget(881)['state'] === 'pending'
    && (int)$resultTarget(881)['attempts'] === 1, 'one boot cannot release repeated attempts under a stuck flag');
$p->exec('UPDATE patch_rollout_targets SET updated_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE WHERE agent_id=881');
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP(),uptime_secs=300 WHERE agent_id=881');
patch_upsert_status(881,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
check($jobs(881) === ['patch_scan','patch_install','patch_install'] && (int)$resultTarget(881)['attempts'] === 2,
    'a different proven restart permits the single timeout retry');

// A stop cannot consume the personal boot that releases the next install.
mp_test_execute_sql_file($p, mp_test_migration('2026-12-14_tenant_update_stop.sql'));
$startPlan(899,'never',[891]);
patch_upsert_status(891,['pending'=>$kbs,'reboot_pending'=>true]);
$p->exec('UPDATE agent_patch_status SET reboot_pending_since=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE agent_id=891');
$tick();
check(patch_rollout_hold_latest($p,899)[891]['reason']==='restart_person', 'the computer is waiting for its user');
$p->exec('UPDATE tenant_settings SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1');
$tick();
$sample->execute([891,600,time()]);
patch_upsert_status(891,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
check($jobs(891)===[] && $resultTarget(891)['state']==='pending' && (int)$resultTarget(891)['attempts']===0
    && patch_rollout_get(899)['status']==='running', 'a stop holds even a proven boot without failing or halting');
$p->exec('UPDATE tenant_settings SET updates_stopped_at=NULL WHERE tenant_id=1');
$tick();
check($jobs(891)===['patch_install'] && $resultTarget(891)['state']==='installing', 'resume uses the proven boot once');
$jobResult(891,'patch_install','error','Install timed out',1);
$tick();
patch_upsert_status(891,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
check($jobs(891)===['patch_install'] && $resultTarget(891)['state']==='pending' && (int)$resultTarget(891)['attempts']===1
    && patch_rollout_get(899)['status']==='running', 'resume does not permit a second attempt on the same boot');

echo "Patch rollout install MySQL checks passed\n";
