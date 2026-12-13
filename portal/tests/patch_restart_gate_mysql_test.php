<?php
/** Real rollout mint and both HTTP claim handlers, using the disposable repair MySQL fixture. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_QUEUE_TEST_BOOTSTRAP', true);
require __DIR__ . '/repair_execution_mysql_test.php';
require_once $root . '/lib/patch_restart_gate.php';
require_once $root . '/lib/patch.php';
require_once $root . '/lib/alerts.php';
require_once $root . '/lib/jobs.php';
mp_test_execute_sql_file($p, mp_test_migration('2026-08-10_phase7_t6_tenant_settings.sql'));

// Fresh HTTP requests require tenant 1 to have the house slug in pool mode.
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
mp_test_execute_sql_file($p, mp_test_migration('2026-07-02_phase3_patch_rollout.sql'));
mp_test_execute_sql_file($p, mp_test_migration('2026-07-02_phase3_winget_rollout.sql'));
$p->exec('ALTER TABLE patch_rollouts ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1');
$p->exec('ALTER TABLE agents ADD auth_token_hash CHAR(64) NULL');
$p->prepare("UPDATE agents SET os_name='Windows 11 Pro', capabilities_json=?, auth_token_hash=? WHERE id=1")
    ->execute([json_encode(['powershell_jobs','action_patch_reboot','action_patch_install','action_winget_install']), hash('sha256', 'patch-fixture')]);
$snapshot = static fn(string $caption): string => json_encode(['system'=>['os'=>$caption]], JSON_THROW_ON_ERROR);
$setInventory = static function (?string $json) use ($p): void {
    if ($json === null) {
        $p->exec('DELETE FROM inventory WHERE agent_id=1');
        return;
    }
    $p->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) VALUES(1,?,UTC_TIMESTAMP())
        ON DUPLICATE KEY UPDATE data_json=?, updated_at=UTC_TIMESTAMP()')->execute([$json,$json]);
};
$setInventory($snapshot('Windows 11 Pro'));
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
$viewWaits = static function (int $at) use ($p): int {
    $ro = $p->query('SELECT * FROM patch_rollouts WHERE id=1')->fetch();
    $windows = $p->query('SELECT * FROM maintenance_windows WHERE tenant_id=1 AND is_enabled=1')->fetchAll();
    return patch_restart_waiting_count($p, $ro, $windows, $at);
};
$now = time();
$window = static function (int $id, int $tenant, string $scope, ?int $owner, int $from, int $end,
                          string $recurrence = 'none', int $enabled = 1) use ($p): void {
    $p->prepare('INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
                 VALUES(?,?,?,?,?,?,?,?)')
        ->execute([$id,$tenant,$scope,$owner,gmdate('Y-m-d H:i:s',$from),gmdate('Y-m-d H:i:s',$end),$recurrence,$enabled]);
};
$mint = static function (int $at) use ($p): void {
    mp_active_tenant_write($p, 1, static function (PDO $p) use ($at): void {
        patch_restart_mint($p, 1, 1, 1, 'force', $at - 3600, 60, $at, static fn(): int => $at);
    });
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
$mint($now);
$waiting('force without windows waits without a target error');
check($count() === 0, 'no restart was queued');
$window(2, 1, 'client', 9, $now-60, $now+1000);
$window(3, 1, 'device', 2, $now-60, $now+1000);
$mint($now);
check($count() === 0 && $viewWaits($now) === 1, 'unrelated client and device windows cannot admit the job or hide the wait');

$window(4, 1, 'global', null, $now-60, $now+1000, 'none', 0);
$window(5, 2, 'global', null, $now-60, $now+1000);
$window(6, 1, 'global', null, $now-60, $now+419);
$selectWindow = $p->prepare('UPDATE patch_rollouts SET window_id=? WHERE id=1');
foreach ([4,5,6] as $wid) {
    $selectWindow->execute([$wid]);
    $mint($now);
    check($count() === 0, "disabled, foreign or short explicit window $wid refused");
}
$selectWindow->execute([null]);
$window(7, 1, 'client', 1, $now-2000, $now-900);
$p->exec('ALTER TABLE patch_rollout_targets ADD CONSTRAINT reject_restart_link CHECK (reboot_job_id IS NULL)');
mp_active_tenant_write($p, 1, static function () use ($mint, $now): void {
    check(denied(static fn() => $mint($now-1800)), 'failed target association propagates to the tick');
});
check($count() === 0, 'the outer tick can commit after a link failure without leaving a deliverable restart');
$p->exec('ALTER TABLE patch_rollout_targets DROP CHECK reject_restart_link');
check($viewWaits($now-1800) === 0, 'the progress message clears inside the covering client window');
$mint($now-1800);
$mint($now-1800);
$old = (int)$target()['reboot_job_id'];
check($old > 0 && $count() === 1, 'two steps in a covering client window mint exactly one linked job');
$p->exec('ALTER TABLE patch_rollout_targets ADD CONSTRAINT reject_restart_clear CHECK (reboot_job_id IS NOT NULL)');
[$code, $failure] = $request('poll');
check($code === 503 && empty($failure['job']), 'a storage error while clearing the link returns no payload');
check((int)$target()['reboot_job_id'] === $old && $p->query('SELECT status FROM jobs WHERE id=' . $old)->fetchColumn() === 'queued',
    'the refused claim rolls back both writes');
$p->exec('ALTER TABLE patch_rollout_targets DROP CHECK reject_restart_clear');
check($claim() === null, 'a poll after the original window receives nothing');
$held = $p->prepare('SELECT status, output FROM jobs WHERE id=?');
$held->execute([$old]);
check($held->fetch() === ['status'=>'expired','output'=>'Restart held: outside the maintenance window'], 'held job is terminal with fixed output');
$waiting('outside claim clears the link and preserves the installed target');

$window(8, 1, 'device', 1, $now-30, $now+1800);
$mint($now);
$new = (int)$target()['reboot_job_id'];
$jobState = static function (int $id) use ($p): array {
    $q = $p->prepare('SELECT status,created_at,picked_at,delivered_via FROM jobs WHERE id=? AND agent_id=1');
    $q->execute([$id]);
    return $q->fetch(PDO::FETCH_ASSOC);
};
$ageJob = $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET created_at=FROM_UNIXTIME(?)
    WHERE id=? AND agent_id=?/*script_run_legacy*/"));
$ageJob->execute([$now-90,$new,1]);
$original = $jobState($new);
check($new > $old && $count() === 2 && $claim() === null && $jobState($new) === $original,
    'a later window mints one restart but no evidence leaves it queued');
check((int)$p->query('SELECT COUNT(*) FROM agent_metrics_latest')->fetchColumn() === 0 && (int)$target()['reboot_job_id'] === $new,
    'claim_no_metrics_waits: the unchanged queued restart stays linked');
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-30]);
$delivered = $claim();
check($delivered['id'] === $new && $delivered['job_type'] === 'restart', 'the real poll delivers that job after a pending scan');
check($claim() === null && $claim('rt', $new) === null, 'a running poll restart is never handed out again');

$asRealtime = $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET status='running', delivered_via='realtime',picked_at=UTC_TIMESTAMP()
    WHERE id=? AND agent_id=1/*script_run_legacy*/"));
$asRealtime->execute([$new]);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now - 5000]);
$sample = $p->prepare('INSERT INTO agent_metrics_latest VALUES(1,?,FROM_UNIXTIME(?))
    ON DUPLICATE KEY UPDATE uptime_secs=VALUES(uptime_secs), sampled_at=VALUES(sampled_at)');
$sample->execute([4500, $now-95]);
check($claim('rt',$new) === null && $jobState($new) === $original, 'claim_no_fresh_boot_waits: even a recent pre-queue sample returns the same job to polling');
$sample->execute([null,$now]);
check($claim() === null && $jobState($new) === $original, 'an unreadable post-queue sample cannot deliver');
$sample->execute([4500,$now]);
$asRealtime->execute([$new]);
check(($claim('rt',$new)['id'] ?? null) === $new, 'a post-queue sample showing the boot predates the later install permits delivery');
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');
$p->prepare('UPDATE agent_patch_status s JOIN jobs j ON j.id=? AND j.agent_id=s.agent_id
    SET s.reboot_pending=0, s.last_scan_at=j.created_at WHERE s.agent_id=1')->execute([$new]);
check($claim('rt',$new) === null && $jobState($new) === $original, 'a scan at queue time can neither cancel nor release the job');
$asRealtime->execute([$new]);
$p->exec('UPDATE agent_patch_status SET reboot_pending=1, last_scan_at=UTC_TIMESTAMP() - INTERVAL 10 MINUTE WHERE agent_id=1');
$p->exec('UPDATE maintenance_windows SET is_enabled=0');
check($claim('rt', $new) === null, 'a running realtime restart cannot bypass the window');
$waiting('by-ID refusal releases the same target');
$p->exec('UPDATE maintenance_windows SET is_enabled=1 WHERE id=8');
$mint($now);
$postBoot = (int)$target()['reboot_job_id'];
$ageJob->execute([$now-180,$postBoot,1]);
$sample->execute([120, $now]);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now - 60]);
check($claim() === null && $jobState($postBoot)['status'] === 'expired', 'a proven boot outweighs a newer still-pending scan');
$waiting('a proven boot releases the installed target');
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');
$p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP()-INTERVAL 10 MINUTE WHERE agent_id=1');
$mint($now);
$p->prepare('UPDATE maintenance_windows SET ends_at=? WHERE id=8')->execute([gmdate('Y-m-d H:i:s', $now+220)]);
check($viewWaits($now) === 1 && $claim() === null, 'a queued 300-second warning is held when 220 seconds remain');
$waiting('insufficient warning time leaves the target available');
$p->exec('UPDATE maintenance_windows SET is_enabled=0 WHERE id=8');

$first = strtotime('2026-11-02 23:55:00 UTC');
foreach (['daily'=>1, 'weekly'=>7] as $recurrence => $days) {
    $wid = 10+$days;
    $window($wid, 1, 'global', null, $first, $first+1320, $recurrence);
    $selectWindow->execute([$wid]);
    $at = $first + $days*86400 + 420;
    $before = $count();
    $mint($at);
    check($count() === $before+1 && (int)$target()['reboot_job_id'] > 0, "$recurrence occurrence across midnight covers the warning");
    $p->prepare('UPDATE maintenance_windows SET is_enabled=0 WHERE id=?')->execute([$wid]);
    check($claim() === null, 'disabled recurring occurrence is refused on delivery');
}

$manual = mp_job_insert($p, 1, 1, 'restart', '');
check($claim()['id'] === $manual, 'manual restart with no window is delivered');
$finish = $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET status='done', exit_code=0, finished_at=UTC_TIMESTAMP()
    WHERE id=? AND agent_id=?/*script_run_legacy*/"));
$finish->execute([$manual,1]);
// Reuse the original install but keep button results inside the busy check's lookback.
$retireManual = $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET picked_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,
    finished_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR
    WHERE id=? AND agent_id=1 AND job_type='restart' AND created_by IS NOT NULL/*script_run_legacy*/"));
$retireManual->execute([$manual]);
$before = (int)$p->query('SELECT COUNT(*) FROM patch_rollouts')->fetchColumn();
foreach (['999999','5'] as $wid) {
    [$code, $reply] = $request('create', $wid);
    check($code === 404 && $reply['error'] === 'scope or maintenance window not found', 'invalid or foreign window returns the schedule 404');
    check((int)$p->query('SELECT COUNT(*) FROM patch_rollouts')->fetchColumn() === $before, '404 creates no rollout');
}
[$code, $created] = $request('create', '');
check($code === 200 && $created['ok'] && $p->query('SELECT window_id FROM patch_rollouts ORDER BY id DESC LIMIT 1')->fetchColumn() === null,
    'empty window input still creates a draft with NULL window');

$selectWindow->execute([8]);
$p->prepare('UPDATE maintenance_windows SET is_enabled=1, ends_at=? WHERE id=8')->execute([gmdate('Y-m-d H:i:s', $now+1800)]);

$setOs = $p->prepare('UPDATE agents SET os_name=? WHERE tenant_id=? AND id=?');
$realtime = $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET status='running', delivered_via='realtime', picked_at=UTC_TIMESTAMP()
    WHERE id=? AND agent_id=? AND status='queued'/*script_run_legacy*/"));
foreach (['poll','rt'] as $route) {
    $mint($now);
    $jobId = (int)$target()['reboot_job_id'];
    if ($route === 'rt') $realtime->execute([$jobId,1]);
    $setOs->execute(['  wInDoWs ',tenant_require(),1]);
    check($jobId > 0 && $claim($route,$jobId) === null, "the fallback OS blocks $route delivery");
    $held->execute([$jobId]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_PERSON], 'the fallback waits for a person');
    $mint($now);
    $waiting('the fallback cannot mint another restart');
    $manual = mp_job_insert($p,1,1,'restart','');
    check($claim()['id'] === $manual, 'a person can restart a computer reporting the fallback');
    $finish->execute([$manual,1]);
    $retireManual->execute([$manual]);
    $setOs->execute(['Microsoft Windows 11 Pro',tenant_require(),1]);
}
$mint($now);
$short = (int)$target()['reboot_job_id'];
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET payload=JSON_SET(payload,'$.warning_seconds',30)
    WHERE id=? AND agent_id=?/*script_run_legacy*/"))->execute([$short,1]);
check($short > 0 && $claim() === null, 'a legacy short warning is held even with time left');
check($jobState($short)['status'] === 'expired' && $count() > 0, 'a short warning ends without delivery');
$held->execute([$short]);
check($held->fetch()['output'] === PATCH_RESTART_WARNING_HELD,'a short warning is not misreported as a closed window');
$waiting('the target is available for a full warning');
$windowEnd = $p->prepare('UPDATE maintenance_windows SET ends_at=FROM_UNIXTIME(?) WHERE tenant_id=? AND id=8');
$windowEnd->execute([$now+899,tenant_require()]);
$mint($now);
check($viewWaits($now) === 1 && !$target()['reboot_job_id'], 'warning plus 599 seconds cannot cover mint');
$windowEnd->execute([$now+900,tenant_require()]);
$mint($now);
$edge = (int)$target()['reboot_job_id'];
$ageJob->execute([$now-900,$edge,1]);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-30]);
check($edge > 0 && $viewWaits($now) === 0, 'warning plus 600 seconds covers mint and progress');
$claimAt = static function (int $at) use ($p,$edge): bool {
    return mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo) use ($edge,$at): bool {
        $job = $pdo->prepare(script_runs_legacy_sql($pdo, 'SELECT id,payload FROM jobs WHERE id=? AND agent_id=?/*script_run_legacy*/ FOR UPDATE'));
        $job->execute([$edge,1]);
        return patch_restart_claim_allowed($pdo,1,$job->fetch(PDO::FETCH_ASSOC),static fn(): int => $at);
    });
};
check($claimAt($now), 'the exact warning plus 600 boundary permits hand-out');
check(!$claimAt($now+1), 'one second later the same hand-out is refused');
$waiting('the short window releases the installed target');
$windowEnd->execute([$now+3600,tenant_require()]);
$queued = mp_job_insert($p,1,1,'patch_install','KB5000001');
$mint($now);
$waiting('another queued job prevents a restart mint');
$ageJob->execute([$now-43201,$queued,1]);
$mint($now);
$deferred = (int)$target()['reboot_job_id'];
check($deferred > 0, 'a queued install older than twelve hours no longer blocks');
$finish->execute([$queued,1]);
$queued = mp_job_insert($p,1,1,'winget_install','Example.App');
check(($claim()['id'] ?? null) === $queued, 'a queued app install is still delivered while the restart is refused');
check($jobState($deferred)['status'] === 'expired', 'the restart is held when an install is queued behind it');
$finish->execute([$queued,1]);
$waiting('a queued job does not fail the installed target');
$manualRecent = mp_job_insert($p,1,1,'restart','');
check(($claim()['id'] ?? null) === $manualRecent,'manual restart is exempt from the evidence gate');
$finish->execute([$manualRecent,1]);
$mint($now);
$waiting('a just-finished personal restart blocks mint without evidence');
$p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET picked_at=FROM_UNIXTIME(?),finished_at=FROM_UNIXTIME(?)
    WHERE id=? AND agent_id=1 AND job_type='restart'/*script_run_legacy*/"))->execute([$now-900,$now-180,$manualRecent]);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-300]);
$sample->execute([5,$now-165]);
check(patch_restart_busy($p,1,0,$now-165,true), 'a clock discrepancy cannot release an install during the button warning');
$sample->execute([60,$now-300]);
$mint($now);
$waiting('a sample from before the personal restart finished cannot release its hold');
$sample->execute([110,$now]);
check(!patch_restart_busy($p,1,0,$now,true), 'a boot 70 seconds after the button is proof the countdown ended');
$sample->execute([30,$now]);
$mint($now);
check((int)$target()['reboot_job_id'] > 0 && $claim() === null,'later proof releases the busy hold and retires the obsolete command');
$waiting('a personal restart is never followed by another hand-out');
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');
$pickup = $p->prepare(script_runs_legacy_sql($p, "UPDATE jobs SET status=?, picked_at=FROM_UNIXTIME(?), created_at=FROM_UNIXTIME(?), exit_code=NULL
    WHERE id=? AND agent_id=?/*script_run_legacy*/"));
$pickup->execute(['expired',$now-180,$now-181,$manualRecent,1]);
$sample->execute([110,$now]);
check(patch_restart_busy($p,1,0,$now,true), 'a restart without a result keeps the full boot margin');
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');
$finish->execute([$manualRecent,1]);
$retireManual->execute([$manualRecent]);
$busyHeld = static function (int $jobId) use ($held,$waiting): void {
    $held->execute([$jobId]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_BUSY], 'busy claim expires with the specific hold');
    $waiting('busy claim leaves installed, unlinked and without error');
};
foreach (['patch_install','winget_install','powershell'] as $type) {
    if ($type === 'powershell') {
        $blocker = 61000;
        repair_test_seed_unknown_job($p,$blocker,1,'Synthetic prior admin job',7200,1);
    } else {
        $blocker = mp_job_insert($p,1,1,$type,$type === 'patch_install' ? 'KB5000001' : 'Example.App');
    }
    $pickup->execute(['running',$now-7200,$now-7300,$blocker,1]);
    $before = $count();
    $mint($now);
    check($count() === $before, "a two-hour $type still blocks mint");
    $manualBusy = mp_job_insert($p,1,1,'restart','');
    check($claim()['id'] === $manualBusy, "a person can restart during $type");
    $finish->execute([$manualBusy,1]);
    $retireManual->execute([$manualBusy]);
    $mint($now);
    check($count() === $before+1, "poll expiry without a result still blocks for $type");
    foreach (['poll','rt'] as $route) {
        $finish->execute([$blocker,1]);
        $before = $count();
        $mint($now);
        $mint($now);
        $jobId = (int)$target()['reboot_job_id'];
        check($jobId > 0 && $count() === $before+1, "ending $type releases exactly one restart");
        if ($route === 'rt') $realtime->execute([$jobId,1]);
        $pickup->execute(['running',$now-60,$now-120,$blocker,1]);
        check($claim($route,$jobId) === null, "$type blocks $route delivery");
        $busyHeld($jobId);
    }
    $finish->execute([$blocker,1]);
}
$pickup->execute(['running',null,$now-7200,$blocker,1]);
$sample->execute([null,$now]);
$mint($now);
check(!$target()['reboot_job_id'], 'missing pickup uses creation and an unreadable sample cannot clear a blocker');
$pickup->execute(['expired',$now-7200,$now-7300,$blocker,1]);
$mint($now);
check(!$target()['reboot_job_id'], 'two hours after pickup an expired row without a result still blocks');
$sample->execute([7080,$now]);
$mint($now);
check(!$target()['reboot_job_id'], 'a boot at the clock margin is not proof that the job ended');
$sample->execute([300,$now]);
$mint($now);
check((int)$target()['reboot_job_id'] > 0, 'a proven boot after pickup clears the expired blocker');
check($claim() === null, 'boot evidence also retires the obsolete restart');
$pickup->execute(['running',$now-600,$now-650,$blocker,1]);
$mint($now);
check((int)$target()['reboot_job_id'] > 0, 'the same boot clears a running row picked up before it');
check($claim() === null, 'the obsolete restart is never delivered');
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');
$pickup->execute(['running',$now-43201,$now-43202,$blocker,1]);
$mint($now);
check((int)$target()['reboot_job_id'] > 0, 'a running job older than twelve hours no longer blocks');
$finish->execute([$blocker,1]);
$windowEnd->execute([$now+899,tenant_require()]);
check($claim() === null, 'the real poll refuses a short warning window');
$windowEnd->execute([$now+3600,tenant_require()]);

// An older deployment could have queued both before either was handed out.
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo): void {
    tenant_query($pdo,"INSERT INTO patch_rollouts(id,tenant_id,name,ring_order,status,window_id)
        VALUES(31,?,'other plan',JSON_ARRAY('broad'),'running',8)",[tenant_require()]);
    tenant_query($pdo,"INSERT INTO patch_rollout_targets(id,rollout_id,agent_id,state)
        SELECT 31,r.id,a.id,'installed' FROM patch_rollouts r JOIN agents a ON a.tenant_id=r.tenant_id
        WHERE r.tenant_id=? AND r.id=31 AND a.id=1",[tenant_require()]);
});
$otherMint = static function () use ($p,$now): void {
    mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo) use ($now): void {
        patch_restart_mint($pdo,31,31,1,'force',$now-3600,0,$now,static fn(): int => $now);
    });
};
$before = $count();
$mint($now);
$otherMint();
check($count() === $before+1, 'two running plans share one open restart');
$firstRestart = (int)$target()['reboot_job_id'];
$ageJob->execute([$now-900,$firstRestart,1]);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-600]);
check($claim() === null && $jobState($firstRestart)['status'] === 'queued','an old positive scan from before a disconnect is too stale');
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-30]);
check($claim()['id'] === $firstRestart, 'the first plan hands out its restart');
$finish->execute([$firstRestart,1]);
$otherMint();
check($count() === $before+1, 'job completion without fresh evidence does not admit a second restart');
$pickup->execute(['done',$now-90,$now-100,$firstRestart,1]);
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-30]);
$otherMint();
check($count() === $before+1, 'a still-pending scan during the warning is not proof of a restart');
$p->prepare('UPDATE agent_patch_status SET last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now-600]);
$duplicate = mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo): int {
    $job = mp_job_insert($pdo,1,null,'restart',json_encode(['warning_seconds'=>300,'patch_rollout_target_id'=>31]));
    tenant_query($pdo,'UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id SET t.reboot_job_id=?
        WHERE r.tenant_id=? AND t.id=31 AND t.agent_id=1',[$job,tenant_require()]);
    return $job;
});
check($claim() === null, 'immediately after boot, before the first sample, the older duplicate is never delivered');
$held->execute([$duplicate]);
check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_BUSY], 'the duplicate waits for new evidence');
$expiry = patch_rollout_restart_expiries($p,31,[['target_id'=>31,'agent_id'=>1,'since'=>gmdate('Y-m-d H:i:s',$now-60)]]);
check(($expiry[1]['kind'] ?? '') === 'busy', 'the tagged job gives the waiting list the busy reason');
$pickup->execute(['done',$now-43201,$now-43202,$firstRestart,1]);
$otherMint();
check($count() === $before+3, 'a restart that never happened has a bounded hold');
$windowEnd->execute([$now+899,tenant_require()]);
check($claim() === null, 'close the second plan restart without delivery');
$windowEnd->execute([$now+3600,tenant_require()]);
mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo): void {
    tenant_query($pdo,"UPDATE patch_rollout_targets t JOIN patch_rollouts r ON r.id=t.rollout_id SET t.reboot_job_id=NULL
        WHERE r.tenant_id=? AND t.id=1 AND t.agent_id=1 AND t.state='installed'",[tenant_require()]);
});
foreach (['poll','rt'] as $route) {
    $mint($now);
    $jobId = (int)$target()['reboot_job_id'];
    check($jobId > 0, 'force still mints for the workstation in its window');
    if ($route === 'rt') $realtime->execute([$jobId,1]);
    // The OS can change after minting, even in the same maintenance window.
    $setOs->execute(['Windows Server 2022',tenant_require(),1]);
    check($viewWaits($now+3600) === 0, 'a queued server restart is not waiting on a window');
    check($claim($route, $jobId) === null, "$route withholds an existing restart from a server");
    $held->execute([$jobId]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_PERSON], "$route records a personal restart hold");
    $waiting("$route releases the server without failing the install");
    $expiry = patch_rollout_restart_expiries($p, 1, [['target_id'=>1,'agent_id'=>1,'since'=>gmdate('Y-m-d H:i:s',$now-60)]]);
    check($expiry[1]['kind'] === 'person', 'the waiting list can distinguish a server from a closed window');
    $outcome = patch_hold_restart_outcome(['state'=>'resumed','result'=>'restart sent','observed_at'=>gmdate('Y-m-d H:i:s',$now-60)],
        'installed', false, $expiry[1]);
    check($outcome['hold']['reason'] === 'restart_person', 'the server waits for a person inside its maintenance window');
    $before = $count();
    $mint($now);
    check($count() === $before, 'a stale force decision cannot mint a server restart in an open window');
    $manual = mp_job_insert($p, 1, 1, 'restart', '');
    check($claim()['id'] === $manual, 'an administrator can still restart a server');
    $finish->execute([$manual,1]);
    $retireManual->execute([$manual]);
    if ($route === 'rt') {
        $manualRt = mp_job_insert($p, 1, 1, 'restart', '');
        $realtime->execute([$manualRt,1]);
        check($claim('rt', $manualRt)['id'] === $manualRt, 'the realtime route also delivers a manual server restart');
        $finish->execute([$manualRt,1]);
        $retireManual->execute([$manualRt]);
    }
    $anonymous = mp_job_insert($p, 1, null, 'restart', '');
    check($claim() === null, 'an untagged job without a creator cannot restart a server');
    $held->execute([$anonymous]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_PERSON], 'a missing creator does not prove a manual restart');
    $setOs->execute(['Windows 11 Pro',tenant_require(),1]);
    $mint($now);
    $unknownJob = (int)$target()['reboot_job_id'];
    if ($route === 'rt') $realtime->execute([$unknownJob,1]);
    $setOs->execute([null,tenant_require(),1]);
    check($unknownJob > 0 && $claim($route, $unknownJob) === null, "$route cannot deliver after the OS disappears");
    $held->execute([$unknownJob]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_PERSON], "$route preserves the hold through platform refusal");
    $waiting("$route releases an unknown computer without failing the install");
    $setOs->execute(['Windows 11 Pro',tenant_require(),1]);
}
$mint($now);
$jobId = (int)$target()['reboot_job_id'];
$setOs->execute([null,tenant_require(),1]);
mp_active_tenant_write($p, tenant_require(), static function (PDO $pdo) use ($jobId): void {
    $job = $pdo->prepare(script_runs_legacy_sql($pdo, 'SELECT id,payload FROM jobs WHERE id=? AND agent_id=?/*script_run_legacy*/ FOR UPDATE'));
    $job->execute([$jobId,1]);
    check(!patch_restart_claim_allowed($pdo,1,$job->fetch(PDO::FETCH_ASSOC)), 'an unreadable OS cannot admit a queued restart');
});
$waiting('missing OS releases the target without failure');
$before = $count();
$mint($now);
check($count() === $before, 'missing OS cannot mint a restart');
$setOs->execute(['Windows 11 Pro',tenant_require(),1]);

$beforeBoot = $p->prepare('UPDATE jobs SET created_at=UTC_TIMESTAMP() - INTERVAL 5 MINUTE WHERE id=?');
$pending = $p->prepare('UPDATE agent_patch_status SET reboot_pending=1, last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1');
foreach (['boot after job', 'job during reboot', 'later scan cleared'] as $evidence) {
    foreach (['poll', 'rt'] as $route) {
        $pending->execute([$now - 600]);
        $p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');
        if ($evidence === 'job during reboot') $sample->execute([86400, $now - 150]);
        $mint($now);
        $jobId = (int)$target()['reboot_job_id'];
        // The reboot is at -120s. For the mid-reboot job, its first post-boot sample arrives after mint.
        $created = $evidence === 'job during reboot' ? $now - 60 : $now - 300;
        $p->prepare('UPDATE jobs SET created_at=FROM_UNIXTIME(?) WHERE id=?')->execute([$created, $jobId]);
        if ($evidence === 'later scan cleared') {
            $p->prepare('UPDATE agent_patch_status SET reboot_pending=0, last_scan_at=FROM_UNIXTIME(?) WHERE agent_id=1')->execute([$now]);
        } else {
            $sample->execute([120, $now]);
        }
        if ($route === 'rt') {
            $p->prepare("UPDATE jobs SET status='running', delivered_via='realtime', picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$jobId]);
        }
        check($jobId > 0 && $claim($route, $jobId) === null, "claim_person_restarted_expires_and_unlinks: $route withholds the job ($evidence)");
        $held->execute([$jobId]);
        check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_ALREADY_DONE], "$route records the already-restarted reason ($evidence)");
        $waiting("$route unlinks the expired restart and leaves the target installed ($evidence)");
    }
}
$pending->execute([$now - 600]);
$p->exec('INSERT INTO agent_metrics_latest VALUES(1,60,UTC_TIMESTAMP())');
$p->exec('INSERT INTO agent_metrics_latest VALUES(2,60,UTC_TIMESTAMP())');
$noEvidence = ['state'=>'unknown', 'boot_ts'=>null, 'sample_ts'=>null];
check(patch_restart_boot_state($p, 2, $now - 600, $now) === $noEvidence, 'another tenant cannot supply boot evidence');
$p->exec('UPDATE agents SET is_archived=1 WHERE id=1');
check(patch_restart_boot_state($p, 1, $now - 600, $now) === $noEvidence, 'an archived computer cannot supply boot evidence');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=1');
$manualAfterBoot = mp_job_insert($p, 1, 1, 'restart', '');
$beforeBoot->execute([$manualAfterBoot]);
check(($claim()['id'] ?? null) === $manualAfterBoot, 'admin_restart_unaffected_by_boot_evidence');
$finish->execute([$manualAfterBoot,1]);
$retireManual->execute([$manualAfterBoot]);
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');

// Linked jobs from before the payload tag still follow their original window check.
$legacyPayload = json_encode(['warning_seconds'=>300, 'comment'=>PATCH_RESTART_COMMENT]);
$linkedLegacy = mp_job_insert($p, 1, null, 'restart', $legacyPayload);
$beforeBoot->execute([$linkedLegacy]);
$p->prepare('UPDATE patch_rollout_targets SET reboot_job_id=? WHERE id=1')->execute([$linkedLegacy]);
check($claim() === null && $jobState($linkedLegacy)['status'] === 'queued', 'a linked legacy restart also needs new evidence');
$pending->execute([$now-30]);
check(($claim()['id'] ?? null) === $linkedLegacy, 'a linked legacy untagged restart can be delivered with fresh evidence');
$pickup->execute(['done',$now-43201,$now-43202,$linkedLegacy,1]);
$p->prepare('UPDATE patch_rollout_targets SET reboot_job_id=NULL WHERE id=1 AND reboot_job_id=?')->execute([$linkedLegacy]);
$p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=1');

$pro = 'Microsoft Windows 11 Pro';
$p->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) VALUES(2,?,UTC_TIMESTAMP())')->execute([$snapshot($pro)]);
check(patch_restart_inventory_captions($p,2) === [] && !isset(patch_restart_inventory_captions($p)[2]),
    'neither a device nor a fleet lookup exposes another tenant inventory');
$cases = [];
foreach (['Home','Home N','Home Single Language','Pro','Pro N','Pro for Workstations','Pro Education',
          'Education','Education N','Enterprise','Enterprise N','Enterprise LTSC 2021','Enterprise LTSB 2016',
          'IoT Enterprise','IoT Enterprise LTSC','IoT Enterprise LTSC 2024','Business','SE'] as $edition) {
    $cases[$edition] = [" Microsoft®  wInDoWs™  11 $edition ", $snapshot("Windows 10 $edition"), true];
}
foreach (['Windows', '', null, 'Microsoft Windows 12 Pro','Windows 11 Enterprise multi-session',
          'Windows Server 2022 Standard','Windows 11 Professionnel','macOS','Windows 11 New Edition'] as $i=>$caption) {
    $cases["stored $i"] = [$caption, $snapshot($pro), false];
    $cases["inventory $i"] = [$pro, json_encode(['system'=>['os'=>$caption]], JSON_THROW_ON_ERROR), false];
}
foreach (['absent'=>null, 'corrupt'=>'{', 'no caption'=>'{"system":{}}', 'wrong type'=>'{"system":{"os":["Windows 11 Pro"]}}'] as $label=>$json) {
    $cases[$label] = [$pro,$json,false];
}
$cases['read failure'] = [$pro,$snapshot($pro),false];
$cases['legacy'] = [$pro,$snapshot('Windows Server 2022 Standard'),false];
foreach ($cases as $label=>[$stored,$inventory,$automatic]) {
    foreach (['poll','rt'] as $route) {
        $setOs->execute([$automatic ? $stored : $pro,tenant_require(),1]);
        $setInventory($automatic ? $inventory : $snapshot($pro));
        $mint($now);
        $id = (int)$target()['reboot_job_id'];
        check($id > 0, "$label has a valid restart before $route pickup");
        $ageJob->execute([$now-90,$id,1]);
        if ($label === 'legacy') {
            $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET payload=? WHERE id=? AND agent_id=1
                AND job_type='restart'/*script_run_legacy*/"))->execute([$legacyPayload,$id]);
        }
        $pending->execute([$now-10]);
        if ($route === 'rt') $realtime->execute([$id,1]);
        $setOs->execute([$stored,tenant_require(),1]);
        $setInventory($inventory);
        if ($label === 'read failure') $p->exec('RENAME TABLE inventory TO unavailable_inventory');
        try {
            if ($route === 'poll') {
                check($viewWaits($now+3600) === (int)$automatic, "queued window count uses both captions: $label");
            }
            $delivered = $claim($route,$id);
            if ($automatic) {
                check(($delivered['id'] ?? null) === $id, "$route delivers a known edition: $label");
                $pickup->execute(['done',$now-43201,$now-43202,$id,1]);
                $p->prepare('UPDATE patch_rollout_targets SET reboot_job_id=NULL WHERE id=1 AND reboot_job_id=?')->execute([$id]);
            } else {
                check($delivered === null, "$route withholds a changed caption: $label");
                $held->execute([$id]);
                check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_PERSON], "$route person hold: $label");
                $waiting("$route releases the target: $label");
                $before = $count();
                $mint($now);
                check($count() === $before, "force cannot mint for $label");
                $waiting("no failure after refused mint for $label");
                check($viewWaits($now+3600) === 0, "a cached rule cannot turn a personal hold into a window wait: $label");
            }

            // The restart gate never adds a restriction to a person's button. The platform contract still applies.
            $setOs->execute([$pro,tenant_require(),1]);
            $manual = mp_job_insert($p,1,1,'restart','');
            $setOs->execute([$stored,tenant_require(),1]);
            if ($route === 'rt') $realtime->execute([$manual,1]);
            if (mp_platform_from_os_name((string)$stored) === 'windows') {
                check(($claim($route,$manual)['id'] ?? null) === $manual, "$route manual restart for $label");
            } else {
                mp_active_tenant_write($p,tenant_require(),static function (PDO $pdo) use ($manual,$label): void {
                    check(patch_restart_claim_allowed($pdo,1,['id'=>$manual,'payload'=>'']), "manual gate for $label");
                });
            }
            $pickup->execute(['done',$now-43201,$now-43202,$manual,1]);
        } finally {
            if ($label === 'read failure') $p->exec('RENAME TABLE unavailable_inventory TO inventory');
        }
    }
}
$setOs->execute([$pro,tenant_require(),1]);
$setInventory($snapshot($pro));
$mint($now);
$tagged = (int)$target()['reboot_job_id'];
// The old cron minted this exact payload with no creating user or durable payload tag.
$legacy = mp_job_insert($p, 1, null, 'restart', $legacyPayload);
$p->exec('DELETE FROM patch_rollouts WHERE id=1');
foreach ([$tagged, $legacy] as $orphan) {
    check($claim() === null, 'a deleted plan cannot turn a current or legacy rollout restart into a manual job');
    $held->execute([$orphan]);
    check($held->fetch() === ['status'=>'expired','output'=>PATCH_RESTART_HELD], 'the orphan was closed');
}
$p->exec("INSERT INTO patch_rollouts(id,name,ring_order) VALUES(20,'older plan','[\"broad\"]')");
$blank = mp_job_insert($p, 1, null, 'restart', '');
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
