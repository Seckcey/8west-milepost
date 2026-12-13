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
                'policy_read' => in_array('policy_load_assignments', $calls, true),
                'history_read' => in_array('patch_rollout_hold_latest', $calls, true) && in_array('rollout#3 %', $args, true),
                'post_mint_read', 'post_mint_refusal' => in_array('patch_rollout_hold_target', $calls, true)
                    && in_array('patch_target_step', $calls, true) && (int)end($args) === 11,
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

// A successful KB install and a fresh scan that requires a restart reach the real restart decision.
$p->exec("UPDATE jobs SET status='done', picked_at=UTC_TIMESTAMP() - INTERVAL 3 MINUTE,
          finished_at=UTC_TIMESTAMP() - INTERVAL 2 MINUTE WHERE agent_id=11 AND job_type='patch_install'");
$p->exec("UPDATE agent_patch_status SET pending_json='[]',last_scan_at=UTC_TIMESTAMP() - INTERVAL 1 HOUR,reboot_pending=1 WHERE agent_id=11");
$tick();
$tick();
require_once $root . '/lib/patch.php';
$deadlines = $p->query("SELECT DATE_ADD(finished_at, INTERVAL 6 HOUR) AS scan_until, DATE_ADD(finished_at, INTERVAL 60 MINUTE) AS grace_until
    FROM jobs WHERE agent_id=11 AND job_type='patch_install'")->fetch(PDO::FETCH_ASSOC);
$wait = patch_rollout_hold_latest($p, 1)[11];
check($wait['state'] === 'held' && $wait['reason'] === 'scan_wait' && $wait['until'] === $deadlines['scan_until'],
    'a stale scan waits until six hours after the actual install completion');
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP() WHERE agent_id=11');
$p->exec("UPDATE policies SET doc_json=JSON_SET(doc_json,'$.patch_settings.reboot.grace_min',60) WHERE id=2 AND tenant_id=1");
$tick();
$wait = patch_rollout_hold_latest($p, 1)[11];
check($wait['state'] === 'held' && $wait['reason'] === 'restart_grace' && $wait['until'] === $deadlines['grace_until'],
    'the restart grace deadline uses the same completion and policy as the mint');
$p->exec("UPDATE policies SET doc_json=JSON_SET(doc_json,'$.patch_settings.reboot.grace_min',0) WHERE id=2 AND tenant_id=1");
$tick();
$t = $target(11);
check($t['state'] === 'installed' && $t['reboot_job_id'] === null && $t['last_error'] === '' && $jobs(11) === ['patch_install'],
    'the installed computer waits for a restart window even after a fresh scan and zero grace');
$restartWait = patch_rollout_hold_latest($p, 1)[11];
check($restartWait['state'] === 'held' && $restartWait['reason'] === 'restart_window', 'a declined mint is observed as a restart wait');

$p->exec("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled,purpose)
          VALUES(1,1,'client',3,UTC_TIMESTAMP() - INTERVAL 1 HOUR,UTC_TIMESTAMP() + INTERVAL 1 HOUR,'none',1,'restarts_only')");
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=3');
$p->exec('DROP TABLE agent_metrics_latest');
$tick('post_mint_refusal', 1);
check($jobs(11) === ['patch_install'] && $target(11)['reboot_job_id'] === null,
    'a tenant refusal during post-mint observation rolls the restart back');
$tick('post_mint_read');
check($jobs(11) === ['patch_install','restart'] && (int)$target(11)['reboot_job_id'] > 0
    && patch_rollout_hold_latest($p, 1)[11] === $restartWait,
    'an ordinary post-mint read failure commits the linked restart without inventing a release');
$tick();
$t = $target(14);
check($jobs(14) === ['patch_install', 'winget_install'] && $t['state'] === 'installing'
    && (int)$t['install_job_id'] > 0 && (int)$t['winget_job_id'] > (int)$t['install_job_id']
    && $t['kb_list'] === 'KB5000001' && $t['app_list'] === 'Example.App' && (int)$t['attempts'] === 1,
    'the newly online computer gets both tracks once, Windows first, inside its client window');
check($jobs(13) === ['winget_install'] && $target(13)['state'] === 'installing', 'the apps-only computer proceeds in the window');
check($jobs(11) === ['patch_install', 'restart'] && (int)$target(11)['reboot_job_id'] > 0 && $target(11)['app_list'] === '',
    'the window releases the restart without adding the skipped app to this plan');
$restartResult = patch_rollout_hold_latest($p, 1)[11];
check($restartResult['state'] === 'resumed' && $restartResult['result'] === 'restart queued', 'a linked restart is queued until pickup');

// Deliver that exact restart with the telemetry table still missing.
require_once $root . '/lib/job_rt_claim.php';
$restartId = (int)$target(11)['reboot_job_id'];
$tokenHash = hash('sha256', 'rollout-install-fixture');
$p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');
$p->prepare('UPDATE agents SET auth_token_hash=? WHERE id=11')->execute([$tokenHash]);
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE
    WHERE agent_id=11 AND id=? AND job_type='restart'/*script_run_legacy*/"))->execute([$restartId]);
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP() WHERE agent_id=11');
$p->prepare("UPDATE jobs SET status='running', delivered_via='realtime', picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$restartId]);
$delivery = mp_job_rt_claim($p, ['id'=>11, 'auth_token_hash'=>$tokenHash], 1, $restartId, time());
check($delivery['reason'] === 'ok' && ($delivery['job']['id'] ?? null) === $restartId,
    'without the metrics table the tick exits zero, mints a restart, and the real claim delivers it after a newer scan');
$p->exec($metricsSchema);

// The three expected target failures must not halt this fixture's rollout.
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
// A possible wait for 25, 27 and 30 starts within the first 15 minutes after installation.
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
check($jobs(23) === ['patch_install', 'restart'] && (int)$target(23)['reboot_job_id'] > 0, 'no_fresh_boot_mints_restart_as_today');
check($jobs(24) === ['patch_install', 'restart'] && (int)$target(24)['reboot_job_id'] > 0, 'stale_metrics_mints_restart_as_today');
check($jobs(25) === ['patch_install'] && $target(25)['reboot_job_id'] === null, 'recent_stale_sample_waits_then_mints: 300 seconds waits');
$nullUptimeRestart = (int)$target(27)['reboot_job_id'];
check($nullUptimeRestart > 0 && $jobs(27) === ['patch_install', 'restart'], 'a fresh null uptime never delays a restart');
check($jobs(30) === ['patch_install'] && $target(30)['reboot_job_id'] === null, 'a recent stale sample waits inside the install deadline');
$t = $target(26);
check($jobs(26) === ['patch_install'] && $t['state'] === 'failed' && $t['reboot_job_id'] === null
    && $t['last_error'] === 'no patch scan received after the computer was restarted', 'no_scan_six_hours_after_boot_fails_target');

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
check((int)$target(22)['reboot_job_id'] > 0 && $jobs(22) === ['patch_install', 'patch_scan', 'restart'], 'rescan_still_pending_mints_restart');
check((int)$target(25)['reboot_job_id'] > 0 && $jobs(25) === ['patch_install', 'restart'], 'recent_stale_sample_waits_then_mints: 901 seconds mints');
check((int)$target(27)['reboot_job_id'] === $nullUptimeRestart && $jobs(27) === ['patch_install', 'restart'],
    'a second fresh null uptime one cron interval later leaves exactly the original restart');
check((int)$target(30)['reboot_job_id'] > 0 && $jobs(30) === ['patch_install', 'restart'], 'another recent stale sample cannot extend the install deadline');
$tick();
foreach ([28 => ['patch_install','patch_scan','patch_scan'], 29 => ['patch_install','patch_scan']] as $id => $expectedJobs) {
    $t = $target($id);
    check($t['state'] === 'failed' && $t['last_error'] === 'patch scan after the restart did not complete'
        && $t['reboot_job_id'] === null && $t['reboot_scan_job_id'] === null && $jobs($id) === $expectedJobs,
        "a failed or expired rescan fails computer $id without requeuing it or counting an earlier boot's failure");
}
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

// Keep the retry, automatic restart and personal restart plans independent.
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
        && patch_rollout_hold_latest($p, 715)[$id]['reason'] === 'restart_window',
        "a still-listed KB waits for a restart window on $id");
}
require_once $root . '/lib/alerts.php';
$windows = tenant_query($p, 'SELECT * FROM maintenance_windows WHERE tenant_id=? AND is_enabled=1', [tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
check(patch_restart_waiting_count($p, patch_rollout_get(715), $windows, time()) === 3, 'three computers need a restart window');
check($resultTarget(723)['state'] === 'verified' && $jobs(723) === ['patch_install'],
    'never with all requested updates gone can verify without a restart');
$rows = $waitingRows(725);
foreach ($personal as $id) {
    check($rows[$id]['state'] === 'installed' && $rows[$id]['hold']['code'] === 'restart_person'
        && $rows[$id]['hold']['until'] === null && $rows[$id]['resumed'] === null && $jobs($id) === ['patch_install'],
        "even an open window leaves $id waiting for a person");
}
check(patch_rollout_get(725)['status'] === 'running' && patch_restart_waiting_count($p, patch_rollout_get(725), [], time()) === 0,
    'personal restarts keep a one-time plan running without inflating the maintenance-window count');

check($jobs(714) === ['patch_install','patch_scan'], 'a boot before minting takes precedence over the open window');
patch_upsert_status(714, ['pending'=>$kbs, 'reboot_pending'=>true]);
$jobResult(714, 'patch_scan', 'done', '', 0);
foreach ($controlled as $id) s1_fixture_install_window($p, true, $id);
foreach ($personal as $id) $sample->execute([$id, 300, time()]);
$tick();
check($resultTarget(714)['state'] === 'installed' && $jobs(714) === ['patch_install','patch_scan','patch_scan'],
    'a still-listed KB after a proven boot gets one confirmation scan instead of a second restart');
$jobResult(714, 'patch_scan', 'done', '', 0);
patch_upsert_status(714, ['pending'=>$kbs, 'reboot_pending'=>true]);
foreach ($controlled as $id) {
    check((int)$resultTarget($id)['reboot_job_id'] > 0 && $jobs($id) === ['patch_install','restart'],
        "the window releases exactly one linked restart for $id");
    $jobResult($id, 'restart', 'done', '', 12);
}
$tick();
check($resultTarget(714)['state'] === 'failed' && $resultTarget(714)['last_error'] === 'updates still pending after restart'
    && $jobs(714) === ['patch_install','patch_scan','patch_scan'], 'a still-listed KB after a proven boot never triggers a second restart');
$rows = $waitingRows(725);
foreach ($personal as $id) {
    check($jobs($id) === ['patch_install','patch_scan'] && $resultTarget($id)['reboot_job_id'] === null
        && $rows[$id]['hold'] === null && $rows[$id]['resumed']['result'] === 'installed, waiting for scan',
        "boot evidence clears the personal hold and queues just one scan on $id");
    patch_upsert_status($id, ['pending'=>$id === 721 ? [] : $kbs, 'reboot_pending'=>false]);
    $jobResult($id, 'patch_scan', 'done', '', 0);
}
foreach ($controlled as $id) {
    check((int)$resultTarget($id)['reboot_scan_job_id'] > 0 && $jobs($id) === ['patch_install','restart','patch_scan'],
        "controlled restart on $id is followed by a linked scan");
    patch_upsert_status($id, ['pending'=>$id === 711 ? [] : $kbs, 'reboot_pending'=>$id === 713]);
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
foreach ($controlled as $id) {
    check($resultTarget($id)['state'] === 'installed', "a report alone cannot settle the linked scan on $id");
    $jobResult($id, 'patch_scan', 'done', '', 0);
}
$tick();
check($resultTarget(711)['state'] === 'verified', 'a clean scan verifies the controlled restart');
$rows = $waitingRows(725);
check((int)patch_status(722)['reboot_pending'] === 0 && $resultTarget(722)['state'] === 'failed'
    && $rows[722]['hold'] === null && $rows[722]['state'] === 'failed' && $jobs(722) === ['patch_install','patch_scan','patch_scan']
    && $resultTarget(722)['last_error'] === 'updates still pending after restart'
    && patch_rollout_get(725)['status'] === 'completed', 'the personal restart plan finishes after the confirmation report');
$tick();
foreach ([712,713] as $id) {
    check($resultTarget($id)['state'] === 'installed' && $jobs($id) === ['patch_install','restart','patch_scan','patch_scan'],
        'only one confirmation is queued while Windows finishes after boot');
    $jobResult($id, 'patch_scan', 'done', '', 0);
    patch_upsert_status($id, ['pending'=>$kbs, 'reboot_pending'=>$id === 713]);
}
$tick();
foreach ([712,713] as $id) {
    check($resultTarget($id)['state'] === 'failed' && $resultTarget($id)['last_error'] === 'updates still pending after restart'
        && $jobs($id) === ['patch_install','restart','patch_scan','patch_scan'], "a remaining KB on $id fails without a second restart");
}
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
    check($effective['ring'] === 'server' && $effective['reboot']['policy'] === 'never', 'server OS overrides force');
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
check(patch_restart_waiting_count($p, patch_rollout_get(735), [], time()) === 0, 'servers never wait for an automatic restart window');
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
    check($effective['ring'] === 'broad' && $effective['reboot']['policy'] === 'never' && $effective['restart_requires_person'],
        'an unconfirmed workstation keeps its update stage and needs a person to restart');
}
$enrolled = patch_ring_agents(['scope_type'=>'group','scope_id'=>739,'schedule_id'=>1], 'broad');
sort($enrolled);
check($enrolled === $people, 'the automatic restart test does not remove workstations from recurring updates');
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
check($resultTarget(742)['state'] === 'installing', 'the live plan starts its second attempt on a later tick');
foreach ([743,751] as $id) {
    check($resultTarget($id)['state'] === 'failed' && $jobs($id) === ['patch_install'],
        'an unrelated restart flag cannot rescue a no-match job or hold it for a person');
}
check($resultTarget(744)['state'] === 'verified' && $jobs(744) === ['patch_install'], 'nothing installed means no restart even on a clean scan');
$jobResult(742,'patch_install','error','WUA scan timed out');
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
$tick('policy_read');
check($jobs(761) === ['patch_install'] && $resultTarget(761)['state'] === 'installed'
    && patch_rollout_hold_latest($p,765)[761]['reason'] === 'restart_policy','a failed assignment read cannot grant the floor');
check($jobs(763) === ['patch_install'] && $resultTarget(763)['state'] === 'installed',
    'a read failure cannot turn a real never rule into an automatic restart');
$shell = 62000;
repair_test_seed_unknown_job($p,$shell,762,'Synthetic prior admin job',60,1);
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET status='running',finished_at=NULL,picked_at=UTC_TIMESTAMP() WHERE id=? AND agent_id=?/*script_run_legacy*/"))
    ->execute([$shell,762]);
$tick();
check($jobs(761) === ['patch_install','restart'] && patch_settings_for_agent(761)['reboot']['policy'] === 'if_required',
    'a readable empty assignment set keeps the default restart');
check($jobs(763) === ['patch_install'] && $resultTarget(763)['state'] === 'verified', 'the restored never rule applies normally');
check($jobs(762) === ['patch_install','powershell'] && patch_rollout_hold_latest($p,765)[762]['reason'] === 'restart_busy',
    'the busy mint hold appears in the real tick');
$jobResult(762,'powershell','done');
$restart = (int)$resultTarget(761)['reboot_job_id'];
$p->prepare(script_runs_legacy_sql($p,'UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE id=? AND agent_id=?/*script_run_legacy*/'))
    ->execute([$restart,761]);
patch_upsert_status(761,['pending'=>[],'reboot_pending'=>false]);
$tick();
check($resultTarget(761)['state'] === 'installed' && (int)$resultTarget(761)['reboot_job_id'] === $restart,
    'a clear flag alone does not forget a queued restart');
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo) use ($restart): void {
    $q=$pdo->prepare(script_runs_legacy_sql($pdo,'SELECT id,payload FROM jobs WHERE id=? AND agent_id=?/*script_run_legacy*/ FOR UPDATE'));
    $q->execute([$restart,761]);
    check(!patch_restart_claim_allowed($pdo,761,$q->fetch(PDO::FETCH_ASSOC)), 'claim cancels the no-longer-required restart');
});
$tick();
check($resultTarget(761)['state'] === 'verified' && $resultTarget(761)['reboot_job_id'] === null
    && $jobs(761) === ['patch_install','restart'], 'verification follows claim release without another restart');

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
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 8 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 7 HOUR
    WHERE agent_id=? AND job_type='patch_install'/*script_run_legacy*/"))->execute([774]);
foreach ([776,777,778,779,780,782] as $id) {
    $jobResult($id,'restart',match ($id) {778=>'expired',779,780=>'done',default=>'error'},'Shutdown already scheduled',12);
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
check($jobs(772) === ['patch_install','patch_scan','restart'], 'only a later positive flag allows the restart');
check($resultTarget(774)['state'] === 'failed' && $jobs(774) === ['patch_install','patch_scan'],
    'the verification wait ends by six hours even with an open scan');
check($resultTarget(776)['state'] === 'verified' && $jobs(776) === ['patch_install','restart'],
    'a clean post-boot report outweighs the restart error');
foreach ([778,779] as $id) check($resultTarget($id)['state'] === 'verified' && $jobs($id) === ['patch_install','restart'],
    'a clean post-boot report settles a completed or expired restart without another scan');
check($resultTarget(777)['state'] === 'installed' && $jobs(777) === ['patch_install','restart','patch_scan'],
    'Windows still finishing after a boot gets one confirmation despite a restart error');
check($resultTarget(780)['state'] === 'installed' && $jobs(780) === ['patch_install','restart','patch_scan'],
    'an early post-boot report also gets a single confirmation after a successful restart job');
$jobResult(782,'patch_scan','done','',0);
patch_upsert_status(782,['pending'=>$kbs,'reboot_pending'=>false]);
$jobResult(780,'patch_scan','done','',0);
patch_upsert_status(780,['pending'=>$kbs,'reboot_pending'=>false]);
$jobResult(777,'patch_scan','done','',0);
patch_upsert_status(777,['pending'=>[],'reboot_pending'=>false]);
$tick();
check($resultTarget(777)['state'] === 'verified' && $jobs(777) === ['patch_install','restart','patch_scan'],
    'a later clear report verifies without repeating the restart');
check($resultTarget(780)['state'] === 'failed' && $resultTarget(780)['last_error'] === 'updates still pending after restart'
    && $jobs(780) === ['patch_install','restart','patch_scan'], 'two post-boot reports still listing a KB exhaust verification');
check($resultTarget(782)['state'] === 'installed' && $jobs(782) === ['patch_install','restart','patch_scan','patch_scan'],
    'a scan requested after the boot is the first report even when shutdown returned an error');

// Two plans can reach the same installed state before either gets a window.
$startPlan(785,'if_required',[781]);
$tick();
$jobResult(781,'patch_install','done');
patch_upsert_status(781,['pending'=>$kbs,'reboot_pending'=>true]);
$tick();
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo): void {
    tenant_query($pdo,"INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status,advance_after_min,max_failure_pct)
        VALUES(786,?,'group',785,JSON_ARRAY('broad'),'running',0,100)",[tenant_require()]);
    tenant_query($pdo,"INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,install_job_id,kb_list)
        SELECT 786,t.agent_id,t.ring,t.state,t.install_job_id,t.kb_list FROM patch_rollout_targets t
        JOIN patch_rollouts r ON r.id=t.rollout_id WHERE r.tenant_id=? AND r.id=785 AND t.agent_id=781",[tenant_require()]);
});
s1_fixture_install_window($p,true,781);
$tick();
check($jobs(781) === ['patch_install','restart'], 'the real cron creates one restart across two plans');
$jobResult(781,'restart','done','',12);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 20 MINUTE WHERE agent_id=?')->execute([781]);
$tick();
check(count(array_keys($jobs(781),'restart',true)) === 1, 'without a new sample neither plan repeats the command');
$sample->execute([781,180,time()]);
patch_upsert_status(781,['pending'=>[],'reboot_pending'=>false]);
if (in_array('patch_scan',$jobs(781),true)) $jobResult(781,'patch_scan','done','',0);
$tick();
$settled = tenant_query($p,"SELECT t.state FROM patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
    WHERE r.tenant_id=? AND r.id IN (785,786) AND t.agent_id=781",[tenant_require()])->fetchAll(PDO::FETCH_COLUMN);
check($settled === ['verified','verified'] && count(array_keys($jobs(781),'restart',true)) === 1,
    'one boot and a clean scan settle both targets');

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
$ageRestart = $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET created_at=FROM_UNIXTIME(?)
    WHERE id=? AND agent_id=? AND job_type='restart'/*script_run_legacy*/"));
$agents = [801,802,803,804,806,807];
$startPlan(805,'force',$agents);
tenant_query($p,"UPDATE policies SET doc_json=JSON_SET(doc_json,'$.patch_settings.reboot.prompt_user',0)
    WHERE tenant_id=? AND id=805",[tenant_require()]);
$tick();
$at = time();
foreach ($agents as $id) {
    s1_fixture_install_window($p,true,$id);
    $jobResult($id,'patch_install','done');
    $p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?), reboot_pending=1 WHERE agent_id=?')->execute([$at-900,$id]);
    if ($id !== 804) $sample->execute([$id,86400,$at-90]);
}
$tick();
$tick();
$restartIds = [];
foreach ($agents as $id) {
    $rid = $restartIds[$id] = (int)$resultTarget($id)['reboot_job_id'];
    $ageRestart->execute([$at-30,$rid,$id]);
    check($rid > 0 && json_decode($jobRow($id,$rid)['payload'],true)['warning_seconds'] === 300,
        'the stored opt-out cannot shorten the five-minute warning');
}
foreach ([801,802,803] as $id) {
    $rid = $restartIds[$id];
    $before = $jobRow($id,$rid);
    if ($id === 803) {
        $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=803 AND tenant_id=1');
        $tick();
        $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=803 AND tenant_id=1');
    }
    check($poll($id,$id === 802 ? $rid : null) === null && $jobRow($id,$rid) === $before,
        'the first request after a personal restart keeps the original queue time and returns nothing');
    $queued = $waitingRows(805)[$id];
    check($queued['hold']['code'] === 'restart_queued' && $queued['resumed'] === null
        && str_contains($queued['hold']['reason'],'confirm it has not already restarted'),
        'a queued restart waiting for proof is shown even without a previous hold');
    $tick();
    check($poll($id) === null && $jobs($id) === ['patch_install','restart'],'ticks and polls do not move the evidence threshold');
    $p->prepare('UPDATE agent_metrics_latest SET uptime_secs=?,sampled_at=FROM_UNIXTIME(?) WHERE agent_id=?')
        ->execute([$id === 803 ? 15 : 60,$at,$id]);
    check($poll($id,$id === 802 ? $rid : null) === null && $jobRow($id,$rid)['output'] === PATCH_RESTART_ALREADY_DONE,
        'a boot just before mint or during the disconnect retires the restart without delivery');
    patch_upsert_status($id,['pending'=>[],'reboot_pending'=>$id === 803]);
    $tick();
    $tick();
    check($resultTarget($id)['state'] === 'verified' && $jobs($id) === ['patch_install','restart'] && $poll($id) === null,
        'one personal boot settles the target without re-minting even when the restart marker lingers');
}
$rid = $restartIds[804];
$ageRestart->execute([$at-360,$rid,804]);
$before = $jobRow(804,$rid);
$tick();
$tick();
check($jobs(804) === ['patch_install','restart','patch_scan'] && $jobRow(804,$rid) === $before,
    'a computer without metrics gets one scan and keeps its original restart');
check(($poll(804)['job_type'] ?? null) === 'patch_scan' && $poll(804) === null && $jobRow(804,$rid) === $before,
    'the evidence scan can start and finish first');
$jobResult(804,'patch_scan','done','',0);
patch_upsert_status(804,['pending'=>$kbs,'reboot_pending'=>true]);
check(($poll(804)['id'] ?? null) === $rid && $poll(804) === null,'the newer scan releases the original restart just once');
$p->prepare('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP() WHERE agent_id=?')->execute([806]);
check(($poll(806,$restartIds[806])['id'] ?? null) === $restartIds[806],'a normal later heartbeat allows real-time delivery');

// A second plan must not start an install during the first plan's countdown.
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo): void {
    tenant_query($pdo,"INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status,advance_after_min)
        VALUES(808,?,'device',807,JSON_ARRAY('broad'),'running',0)",[tenant_require()]);
});
$tick();
check($jobs(807) === ['patch_install','restart'] && patch_rollout_hold_latest($p,808)[807]['reason'] === 'restart_busy',
    'a queued restart holds the second plan before it mints an install');
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP() WHERE agent_id=807');
check(($poll(807)['id'] ?? null) === $restartIds[807],'the second plan has left the restart free to proceed');
$tick();
check($jobs(807) === ['patch_install','restart'],'the running restart also prevents installation');
$jobResult(807,'restart','done','',0);
$tick();
check($jobs(807) === ['patch_install','restart'],'a finished restart without newer evidence still holds installs');
$job = $restartIds[807];
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 12 MINUTE,finished_at=UTC_TIMESTAMP()-INTERVAL 11 MINUTE
    WHERE agent_id=? AND id=?/*script_run_legacy*/"))->execute([807,$job]);
$p->exec('UPDATE agent_metrics_latest SET sampled_at=UTC_TIMESTAMP(),uptime_secs=180 WHERE agent_id=807');
patch_upsert_status(807,['pending'=>[['kb'=>'KB5000002','classification'=>'SecurityUpdates']],'reboot_pending'=>false]);
$tick();
check($jobs(807) === ['patch_install','restart','patch_install'],'new boot evidence lets the second plan install the next update');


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
check($jobs(812) === ['winget_install','patch_scan','restart'],'a fresh positive marker permits the restart');
check($resultTarget(813)['state'] === 'verified' && $jobs(813) === ['winget_install','patch_scan'],
    'a verified app with no Windows report settles without restarting at the deadline');
$appRestart = (int)$resultTarget(814)['reboot_job_id'];
check($appRestart > 0 && $jobs(814) === ['winget_install','restart'],
    'a two-hour-old positive Windows report after app installation began permits one restart to be queued');
check($poll(814) === null && $jobRow(814,$appRestart)['status'] === 'queued',
    'that report predates the queued restart and cannot authorize delivery');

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

// Rows left by an earlier release must pass the same window and evidence checks.
$startPlan(835,'force',[831,832,833,834]);
$startPlan(845,'force',[841]);
$tick();
foreach ([831,832,833,841] as $id) {
    $jobResult($id,'patch_install','done');
    $p->prepare('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 10 MINUTE,reboot_pending=1 WHERE agent_id=?')->execute([$id]);
}
$tick();
mp_active_tenant_write($p,tenant_require(),static function(PDO $pdo) use ($resultTarget): void {
    foreach ([831,832,841] as $id) {
        $target = $resultTarget($id);
        $payload = ['warning_seconds'=>300,'comment'=>PATCH_RESTART_COMMENT];
        if ($id !== 832) $payload['patch_rollout_target_id'] = (int)$target['id'];
        $job = mp_job_insert($pdo,$id,null,'restart',json_encode($payload));
        tenant_query($pdo,"UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id
            SET t.reboot_job_id=? WHERE r.tenant_id=? AND t.agent_id=? AND t.id=? AND t.state='installed'",
            [$job,tenant_require(),$id,$target['id']]);
    }
    tenant_query($pdo,"UPDATE patch_rollouts SET status='halted' WHERE tenant_id=? AND id=845",[tenant_require()]);
});
foreach ([831,832,841] as $id) {
    $job = (int)$resultTarget($id)['reboot_job_id'];
    check($poll($id,$id === 832 ? $job : null) === null && $jobRow($id,$job)['output'] === PATCH_RESTART_HELD,
        'both old queue formats are released outside the window');
}
for ($i=0; $i<3; ++$i) {
    $tick();
    foreach ([831,832,833,841] as $id) check($poll($id) === null && !$resultTarget($id)['reboot_job_id'],
        'no delivery or re-mint while the window stays closed');
    check($resultTarget(834)['state'] === 'installing' && $jobs(834) === ['patch_install'],'an existing install keeps its link');
}
foreach ([831,832,833,834,841] as $id) s1_fixture_install_window($p,true,$id);
$p->exec("UPDATE agents SET os_name='Windows' WHERE tenant_id=1 AND id=833");
$tick();
$tick();
foreach ([831,832] as $id) {
    $job = (int)$resultTarget($id)['reboot_job_id'];
    check($job > 0 && $poll($id) === null && $jobRow($id,$job)['status'] === 'queued','a new window alone cannot deliver the replacement');
    $ageRestart->execute([time()-60,$job,$id]);
    patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>$id === 831]);
    $delivered = $poll($id);
    check($id === 831 ? ($delivered['id'] ?? null) === $job : $delivered === null && $jobRow($id,$job)['output'] === PATCH_RESTART_ALREADY_DONE,
        'only a later positive report releases a replacement inside the window');
}
check($jobs(833) === ['patch_install'] && $jobs(834) === ['patch_install'] && $poll(841) === null
    && patch_rollout_get(845)['status'] === 'halted' && $jobs(841) === ['patch_install','restart'],
    'unknown OS, in-flight install and halted plan have no new restart in the window');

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
    $p->prepare('UPDATE agent_patch_status SET reboot_pending=1,last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=?')
        ->execute([$at-($id <= 852 ? 4200 : 2700),$id]);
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
    'a button restart after the install blocks mint until newer evidence arrives');
$sample->execute([855,20,$at]);
foreach ($afterInstall as $id) patch_upsert_status($id,['pending'=>[],'reboot_pending'=>$id === 855]);
foreach ($beforeInstall as $id) {
    $rid = (int)$resultTarget($id)['reboot_job_id'];
    check($rid > 0 && $jobs($id) === ['restart','patch_install','restart'],'the window admits one rollout restart');
    $ageRestart->execute([$at-60,$rid,$id]);
    if ($id <= 852) {
        $p->prepare('UPDATE agent_metrics_latest SET sampled_at=FROM_UNIXTIME(?),uptime_secs=? WHERE agent_id=?')
            ->execute([$at,3600-70,$id]);
    } else {
        patch_upsert_status($id,['pending'=>$kbs,'reboot_pending'=>true]);
    }
    check(($poll($id,$id % 2 === 0 ? $rid : null)['id'] ?? null) === $rid,
        'poll and real-time agree with mint about a button restart before the install');
}
$tick();
$tick();
foreach ($beforeInstall as $id) check($poll($id) === null && $jobs($id) === ['restart','patch_install','restart'],
    'a later tick and poll never repeat the automatic restart');
foreach ($afterInstall as $id) check($resultTarget($id)['state'] === 'verified' && $poll($id) === null
    && $jobs($id) === ['patch_install','restart'],'a personal restart after the install finishes the plan without a second restart');

echo "Patch rollout install MySQL checks passed\n";
