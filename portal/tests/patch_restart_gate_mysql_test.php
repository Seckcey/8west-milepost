<?php
/** Check both real claim handlers against historical restart jobs in disposable MySQL. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP', true);
require __DIR__ . '/repair_execution_mysql_test.php';
require_once $root . '/lib/patch_restart_gate.php';
require_once $root . '/lib/patch.php';
require_once $root . '/lib/alerts.php';
require_once $root . '/lib/jobs.php';

// Fresh HTTP requests require tenant 1 to have the house slug in pool mode.
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
mp_test_execute_sql_file($p, mp_test_migration('2026-07-02_phase3_patch_rollout.sql'));
mp_test_execute_sql_file($p, mp_test_migration('2026-07-02_phase3_winget_rollout.sql'));
$p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1');
$p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');
$p->prepare("UPDATE agents SET os_name='Windows 11 Pro', capabilities_json=?, auth_token_hash=? WHERE id=1")
    ->execute([json_encode(['powershell_jobs','action_patch_reboot','action_patch_install','action_winget_install']), hash('sha256', 'patch-fixture')]);
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,name,ring_order,status) VALUES(1,1,'fixture','[\"broad\"]','running')");
$p->exec("INSERT INTO patch_rollout_targets(id,rollout_id,agent_id,state) VALUES(1,1,1,'installed')");

mkdir($root . '/public/api', 0700, true);
copy(__DIR__ . '/../public/patches_action.php', $root . '/public/patches_action.php');
copy(__DIR__ . '/../public/api/jobs.php', $root . '/public/api/jobs.php');
copy(__DIR__ . '/westy_s1_fixture.php', $root . '/fixture_user.php');
file_put_contents($root . '/request.php', <<<'PHP'
<?php
require __DIR__ . '/fixture_user.php';
require __DIR__ . '/lib/patch.php';
tenant_bind(1);
$GLOBALS['CONFIG']['patch'] = ['enabled' => true];
ob_start();
register_shutdown_function(static function (): void {
    $body = ob_get_clean();
    echo json_encode([http_response_code() ?: 200, json_decode($body, true)]);
});
if (in_array($argv[1], ['create', 'delete'], true)) {
    $GLOBALS['s1_fixture_user'] = ['id' => 1, 'role' => 'admin'];
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_POST = ['csrf'=>'synthetic-s1-csrf'] + ($argv[1] === 'create'
        ? ['action'=>'rollout_create','window_id'=>$argv[2]] : ['action'=>'rollout_delete','id'=>$argv[2]]);
    require __DIR__ . '/public/patches_action.php';
} else {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer patch-fixture';
    if ($argv[1] === 'rt') $_GET['job_id'] = $argv[2];
    require __DIR__ . '/public/api/jobs.php';
}
PHP);
$request = static function (string $action, string $arg = '') use ($root): array {
    $proc = proc_open([PHP_BINARY, $root . '/request.php', $action, $arg],
        [STDIN, ['pipe','w'], STDERR], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Fixture request unavailable');
    $body = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($proc) !== 0) throw new RuntimeException('Fixture request failed');
    return json_decode($body, true, 512, JSON_THROW_ON_ERROR);
};
$claim = static function (string $route = 'poll', int $job = 0) use ($request): ?array {
    [$status, $reply] = $request($route, (string)$job);
    check($status === 200 && ($reply['ok'] ?? null) === true && array_key_exists('job', $reply), 'claim returns a job decision');
    return $reply['job'];
};
if (defined('PATCH_STOP_TEST_FIXTURE')) return;
$p->exec('CREATE TABLE agent_patch_status(agent_id INT UNSIGNED PRIMARY KEY,reboot_pending TINYINT NOT NULL,last_scan_at DATETIME NOT NULL)');
$p->exec('INSERT INTO agent_patch_status VALUES(1,1,UTC_TIMESTAMP() - INTERVAL 10 MINUTE)');
$p->exec('CREATE TABLE agent_metrics_latest (agent_id INT UNSIGNED PRIMARY KEY,uptime_secs BIGINT UNSIGNED,sampled_at DATETIME) ENGINE=InnoDB');
$now = time();
$window = static function (int $id, int $tenant, string $scope, ?int $owner, int $from, int $end,
                          string $recurrence = 'none', int $enabled = 1) use ($p): void {
    $p->prepare('INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
                 VALUES(?,?,?,?,?,?,?,?)')
        ->execute([$id,$tenant,$scope,$owner,gmdate('Y-m-d H:i:s',$from),gmdate('Y-m-d H:i:s',$end),$recurrence,$enabled]);
};
$target = static fn(): array => $p->query('SELECT state,last_error,reboot_job_id FROM patch_rollout_targets WHERE id=1')->fetch();
$count = static fn(): int => (int)$p->query("SELECT COUNT(*) FROM jobs WHERE job_type='restart'")->fetchColumn();
$waiting = static function (string $message) use ($target): void {
    $t = $target();
    check($t['state'] === 'installed' && $t['last_error'] === '' && $t['reboot_job_id'] === null, $message);
};
$wuJob = mp_job_insert($p, 1, null, 'patch_install', 'KB5000001');
$appJob = mp_job_insert($p, 1, null, 'winget_install', 'Example.App');
$finishInstall = $p->prepare("UPDATE jobs SET status='done', picked_at=FROM_UNIXTIME(?), finished_at=FROM_UNIXTIME(?) WHERE id=?");
$finishInstall->execute([$now - 5700, $now - 5400, $wuJob]);
$finishInstall->execute([$now - 3900, $now - 3600, $appJob]);
$p->prepare("UPDATE patch_rollout_targets SET kb_list='KB5000001', install_job_id=?, app_list='Example.App', winget_job_id=? WHERE id=1")
    ->execute([$wuJob, $appJob]);
if (defined('MW_PURPOSE_TEST_FIXTURE')) return;
foreach ([null,0] as $creator) {
    $rejected = false;
    try { mp_job_insert($p, 1, $creator, 'restart', ''); }
    catch (InvalidArgumentException $e) { $rejected = true; }
    check($rejected && $count() === 0, 'a restart must have a positive creator');
}
$seed = static function (string $payload, bool $creator = false) use ($p): int {
    $id = mp_job_insert($p, 1, 1, 'restart', $payload);
    if (!$creator) $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET created_by=NULL
        WHERE id=? AND agent_id=1 AND job_type='restart'/*script_run_legacy*/"))->execute([$id]);
    return $id;
};
$link = $p->prepare('UPDATE patch_rollout_targets SET reboot_job_id=? WHERE agent_id=1');
$old = $seed('');
$link->execute([$old]);
$p->exec('ALTER TABLE patch_rollout_targets ADD CONSTRAINT reject_restart_clear CHECK (reboot_job_id IS NOT NULL)');
[$code, $failure] = $request('poll');
check($code === 503 && empty($failure['job']), 'a storage error while clearing the link returns no payload');
check((int)$target()['reboot_job_id'] === $old && $p->query('SELECT status FROM jobs WHERE id=' . $old)->fetchColumn() === 'queued',
    'the refused claim rolls back both writes');
$p->exec('ALTER TABLE patch_rollout_targets DROP CHECK reject_restart_clear');
check($claim() === null, 'the retried poll refuses the old restart');
$waiting('the refusal clears the link and preserves the installed target');
mp_active_tenant_write($p,1,static function (PDO $pdo) use ($old): void {
    check(!patch_restart_claim_allowed($pdo,1,['id'=>$old]), 'a closed restart cannot be claimed again');
});
$held = $p->prepare('SELECT status, output FROM jobs WHERE id=?');
$asRealtime = $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET status='running', delivered_via='realtime',picked_at=UTC_TIMESTAMP()
    WHERE id=? AND agent_id=1/*script_run_legacy*/"));
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,name,ring_order,status) VALUES(2,1,'second','[\"broad\"]','halted')");
$p->exec("INSERT INTO patch_rollout_targets(id,rollout_id,agent_id,state) VALUES(2,2,1,'installed')");
require_once $root . '/lib/script_catalog.php';
$deferred = array_column(mp_builtin_script_catalog(), 'body', 'key')['fix_restart_deferred'];
$overdue = array_column(mp_builtin_script_catalog(), 'body', 'key')['fix_restart_overdue'];
$saved = static fn(string $body): string => str_replace("\n", " \t\r\n", str_replace("\r\n", "\n", $body))."\r\n ";
mp_test_execute_sql_file($p, mp_test_migration('2026-07-29_phase6a_script_signal.sql'));
foreach (['poll','rt'] as $route) {
    $id = mp_job_insert($p,1,1,'powershell',$deferred);
    if ($route === 'rt') $asRealtime->execute([$id]);
    check($claim($route,$id)['id'] === $id, "$route still lets a person use the deferred tool");
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$id]);
    $id = mp_job_insert($p,1,1,'powershell',$saved($deferred));
    if ($route === 'rt') $asRealtime->execute([$id]);
    check($claim($route,$id)['id'] === $id, "$route preserves a person's saved deferred restart");
    $p->prepare("UPDATE jobs SET status='done',exit_code=0,finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$id]);
    $id = mp_job_insert($p,1,1,'powershell',$deferred);
    $p->prepare('UPDATE jobs SET payload=? WHERE id=?')->execute([$overdue,$id]);
    if ($route === 'rt') $asRealtime->execute([$id]);
    check($claim($route,$id) === null && (int)$p->query("SELECT COUNT(*) FROM repair_executions
        WHERE job_id=$id AND refused_at IS NOT NULL AND delivered_at IS NULL")->fetchColumn() === 1
        && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='repair_refused' AND detail LIKE 'job=$id %'")->fetchColumn() === 1,
        "$route preserves the repair refusal and its audit");
    foreach ([[null,$saved($deferred)], [null,$overdue], [1,$overdue], [1,$saved($overdue)]] as [$creator,$body]) {
        $id = $seed('',true);
        $p->prepare("UPDATE jobs SET created_by=?,job_type='powershell',payload=? WHERE id=?")->execute([$creator,$body,$id]);
        if ($route === 'rt') $asRealtime->execute([$id]);
        check($claim($route,$id) === null, "$route refuses restricted scripts without a repair receipt");
        $held->execute([$id]);
        $closed = $held->fetch();
        check($closed['status'] === 'expired' && $closed['output'] === PATCH_RESTART_OFF, "$route restart gate expires the script itself");
    }
    $id = $seed('',true);
    $p->prepare("UPDATE jobs SET created_by=0 WHERE id=?")->execute([$id]);
    if ($route === 'rt') $asRealtime->execute([$id]);
    check($claim($route,$id) === null, "$route refuses a zero creator");
    $held->execute([$id]);
    check($held->fetch()['status'] === 'expired', "$route expires a restart with no real creator");
    foreach (['powershell','cmd'] as $type) {
        foreach ([null,0] as $creator) {
            $id = $seed('',true);
            $p->prepare("UPDATE jobs SET created_by=?, job_type=?, payload=? WHERE id=?")->execute([$creator,$type,$deferred,$id]);
            if ($type === 'powershell' && $creator === null) {
                $p->beginTransaction();
                $p->prepare('INSERT INTO automation_runs(automation_id,alert_id,agent_id,job_id) VALUES(1,1,1,?)')->execute([$id]);
                $run = (int)$p->lastInsertId();
                check(self_healing_v2_outcome_reserve($p,$run,['approval_fingerprint'=>hash('sha256',$deferred)]), 'reserve historical outcome');
                $p->commit();
            } elseif ($type === 'cmd' && $creator === null) {
                $p->prepare('INSERT INTO script_dispatch_links(job_id,schedule_id,script_id,agent_id) VALUES(?,1,1,1)')->execute([$id]);
            }
            if ($route === 'rt') $asRealtime->execute([$id]);
            check($claim($route,$id) === null, "$route refuses a legacy unattended deferred restart via $type");
            $held->execute([$id]);
            check($held->fetch()['status'] === 'expired', "$route expires the deferred restart without an error");
            if ($type === 'powershell' && $creator === null) {
                check((int)$p->query("SELECT COUNT(*) FROM automation_run_outcomes WHERE automation_run_id=$run
                    AND outcome_state='failed' AND reason_code='job_expired' AND terminal_at IS NOT NULL")->fetchColumn() === 1,
                    "$route settles the automation at pickup");
                $p->exec("DELETE FROM automation_run_outcomes WHERE automation_run_id=$run");
                $p->exec("DELETE FROM automation_runs WHERE id=$run");
            } elseif ($type === 'cmd' && $creator === null) {
                check($p->query("SELECT j.status FROM script_dispatch_links l JOIN jobs j ON j.id=l.job_id AND j.agent_id=l.agent_id
                    WHERE l.schedule_id=1 AND j.id=$id AND j.finished_at IS NOT NULL")->fetchColumn() === 'expired',
                    "$route leaves the schedule linked to a finished job");
            }
        }
    }
    foreach ([
        ['{"patch_rollout_target_id":1}',false,false],
        ['{"patch_rollout_target_id":null}',true,false],
        ['{"warning_seconds":300,"comment":"Legacy update restart"}',false,false],
        ['',false,false], ['',false,true], ['',true,true],
    ] as [$payload,$creator,$linked]) {
        $id = $seed($payload,$creator);
        if ($linked) $link->execute([$id]);
        if ($route === 'rt') $asRealtime->execute([$id]);
        [$code,$response] = $request($route,(string)$id);
        check($code === 200 && $response['ok'] && $response['job'] === null, "$route refuses an old restart");
        if ($route === 'rt') check($response['reason'] === 'restart_refused', 'real-time refusal reason');
        $held->execute([$id]);
        check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_OFF], "$route commits expiry even with no delivery");
        $waiting("$route preserves the installed target");
        check(!(int)$p->query('SELECT COUNT(*) FROM patch_rollout_targets WHERE reboot_job_id IS NOT NULL')->fetchColumn(),
            "$route releases every link");
    }
    foreach (['Windows 11 Pro','Windows Server 2022 Standard','Windows'] as $os) {
        $p->prepare('UPDATE agents SET os_name=? WHERE id=1')->execute([$os]);
        $id = $seed('',true);
        if ($route === 'rt') $asRealtime->execute([$id]);
        $manual = $claim($route,$id);
        check($manual['id'] === $id && $manual['job_type'] === 'restart' && $manual['payload'] === '',
            "$route delivers a button restart on $os");
    }
}
$window(5, 2, 'global', null, $now-60, $now+1000);
$before = (int)$p->query('SELECT COUNT(*) FROM patch_rollouts')->fetchColumn();
foreach (['999999','5'] as $wid) {
    [$code, $reply] = $request('create', $wid);
    check($code === 404 && $reply['error'] === 'scope or maintenance window not found', 'invalid or foreign window returns the schedule 404');
    check((int)$p->query('SELECT COUNT(*) FROM patch_rollouts')->fetchColumn() === $before, '404 creates no rollout');
}
[$code, $created] = $request('create', '');
check($code === 200 && $created['ok'] && $p->query('SELECT window_id FROM patch_rollouts ORDER BY id DESC LIMIT 1')->fetchColumn() === null,
    'empty window input still creates a draft with NULL window');

$p->exec('INSERT INTO agent_metrics_latest VALUES(1,60,UTC_TIMESTAMP())');
$p->exec('INSERT INTO agent_metrics_latest VALUES(2,60,UTC_TIMESTAMP())');
$noEvidence = ['state'=>'unknown', 'boot_ts'=>null, 'sample_ts'=>null];
check(patch_restart_boot_state($p, 2, $now - 600, $now) === $noEvidence, 'another tenant cannot supply boot evidence');
$p->exec('UPDATE agents SET is_archived=1 WHERE id=1');
check(patch_restart_boot_state($p, 1, $now - 600, $now) === $noEvidence, 'an archived computer cannot supply boot evidence');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=1');
$tagged = $seed('{"patch_rollout_target_id":1}');
$legacy = $seed('{"comment":"Legacy update restart"}');
$p->exec('DELETE FROM patch_rollouts WHERE id=1');
foreach ([$tagged, $legacy] as $orphan) {
    check($claim() === null, 'a deleted plan cannot turn a current or legacy rollout restart into a manual job');
    $held->execute([$orphan]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_OFF], 'the orphan was closed');
}
$p->exec("INSERT INTO patch_rollouts(id,name,ring_order) VALUES(20,'older plan','[\"broad\"]')");
$blank = $seed('');
$p->prepare("INSERT INTO patch_rollout_targets(rollout_id,agent_id,state,reboot_job_id) VALUES(20,1,'installed',?)")->execute([$blank]);
[$code, $reply] = $request('delete', '20');
$held->execute([$blank]);
check($code === 200 && $reply['ok'] && $held->fetch() === ['status'=>'expired','output'=>'Restart cancelled: update plan deleted'],
    'deleting a plan closes its pre-warning blank restart before the target link disappears');

$p->exec('DROP TABLE agent_metrics_latest');
$logFile = $root . '/restart-lookup.log';
$previousLog = ini_set('error_log', $logFile);
try {
    check(patch_restart_boot_state($p, 1, $now - 3600, $now) === $noEvidence, 'a failed metrics lookup returns unknown without a sample');
    check(is_file($logFile) && count(file($logFile, FILE_IGNORE_NEW_LINES)) === 1, 'one failed lookup writes one log line');
    $serialization = new PDOException('fixture transaction was rolled back', 40001);
    $deadlockPdo = new class($serialization) extends PDO {
        public function __construct(private PDOException $failure) {}
        public function prepare(string $query, array $options = []): PDOStatement|false { throw $this->failure; }
    };
    $caught = null;
    try { patch_restart_boot_state($deadlockPdo, 1, $now - 3600, $now); }
    catch (PDOException $e) { $caught = $e; }
    check($caught === $serialization, 'SQLSTATE 40001 escapes the optional evidence lookup');
} finally { ini_set('error_log', $previousLog); }
echo "Patch restart MySQL checks passed\n";
