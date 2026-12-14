<?php
/** Disposable database, real rollout tick, staff POSTs and agent claims. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('PATCH_STOP_TEST_FIXTURE', true);
require __DIR__ . '/patch_restart_gate_mysql_test.php';
require_once $root . '/lib/client_autonomy.php';
mp_test_execute_sql_file($p, mp_test_migration('2026-08-10_phase7_t6_tenant_settings.sql'));

$q = static function (string $sql, array $args = []) use ($p): PDOStatement {
    $stmt = $p->prepare($sql);
    $stmt->execute($args);
    return $stmt;
};
$p->exec("ALTER TABLE clients ADD name VARCHAR(80) DEFAULT '', ADD UNIQUE KEY uq_fixture_client(tenant_id,id)");
$p->exec('ALTER TABLE agents ADD heartbeat_secs INT NOT NULL DEFAULT 60');
foreach (['2026-11-17_westy_tenant_sponsors.sql','2026-11-19_client_autonomy.sql','2026-07-02_phase3_patch.sql',
          '2026-07-02_phase3_winget.sql','2026-08-12_phase3_recurring_patch_plans.sql','2026-12-01_patch_schedule_is_default.sql'] as $migration) {
    mp_test_execute_sql_file($p, mp_test_migration($migration));
}
$p->exec('CREATE TABLE agent_metrics_latest (agent_id INT UNSIGNED PRIMARY KEY,uptime_secs BIGINT UNSIGNED,sampled_at DATETIME)');
$p->exec("INSERT INTO users VALUES (3,1,1,'tech','ask'),(4,2,1,'admin','ask'),(5,1,0,'admin','ask')");
$p->exec("ALTER TABLE users ADD full_name VARCHAR(80) DEFAULT '', ADD username VARCHAR(80) DEFAULT ''");
$p->exec("UPDATE users SET full_name='Operator A' WHERE tenant_id=1 AND id=3");
$p->exec("UPDATE patch_rollouts SET status='draft',scope_type='device',scope_id=1 WHERE tenant_id=1 AND id=1");
$p->exec("UPDATE patch_rollout_targets SET ring='broad',kb_list='KB7000001' WHERE rollout_id=1");
$p->exec("INSERT INTO agent_patch_status(agent_id,last_scan_at,pending_json,reboot_pending) VALUES(1,UTC_TIMESTAMP(),'[]',1)");
$p->exec('DELETE FROM tenant_settings WHERE tenant_id=1');
$p->exec("INSERT INTO tenant_settings(tenant_id,alert_email_to) VALUES(2,'preserved')");

copy(__DIR__ . '/../public/patch_stop_action.php', $root . '/public/patch_stop_action.php');
copy(__DIR__ . '/../public/agent.php', $root . '/public/agent.php');
file_put_contents($root . '/staff.php', <<<'PHP'
<?php
require __DIR__ . '/lib/bootstrap.php';
require_once __DIR__ . '/lib/tenancy.php';
tenant_bind(1);
$GLOBALS['CONFIG']['patch'] = ['enabled'=>true];
$GLOBALS['CONFIG']['realtime'] = ['enabled'=>false];
// Use the real CSRF check renamed by the shared synthetic sign-in fixture.
function current_user(): ?array { return $GLOBALS['fixtureActor']; }
function csrf_check(): void {
    session_start_secure();
    $_SESSION['csrf'] = 'fixture-token';
    s1_unused_csrf_check();
}
[$script, $uid, $action, $data, $method] = $argv;
$GLOBALS['fixtureActor'] = !$uid ? null : ['tenant_id'=>1, 'id'=>(int)$uid, 'role'=>$uid === '3' ? 'tech' : 'admin'];
$_SERVER['REQUEST_METHOD'] = $method;
$_POST = ['action'=>$action] + json_decode($data, true, 512, JSON_THROW_ON_ERROR);
if (!isset($_POST['csrf'])) unset($_POST['csrf']);
$_GET['id'] = 1;
ob_start();
register_shutdown_function(static function (): void {
    $body = ob_get_clean();
    echo json_encode([http_response_code() ?: 200, $_SESSION['mp_flash'] ?? json_decode($body, true)]);
});
require __DIR__ . match ($action) {
    'patch_install','queue_job' => '/public/agent.php',
    'schedule_toggle','rollout_status' => '/public/patches_action.php',
    default => '/public/patch_stop_action.php',
};
PHP);
$post = static function (int $uid, string $action, array $args = [], string $method = 'POST') use ($root): array {
    $data = json_encode($args + ['csrf'=>'fixture-token'], JSON_THROW_ON_ERROR);
    $proc = proc_open([PHP_BINARY, $root . '/staff.php', (string)$uid, $action, $data, $method], [STDIN,['pipe','w'],STDERR], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Could not start staff request');
    $body = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($proc) !== 0) throw new RuntimeException('Staff request failed');
    return json_decode($body, true, 512, JSON_THROW_ON_ERROR);
};
$jobs = static fn(): int => (int)$q('SELECT COUNT(*) FROM jobs')->fetchColumn();
$empty = ['stopped_at'=>null,'stopped_by'=>null,'blocked_kbs'=>[]];
check(patch_tenant_stop($p) === $empty, 'before migration no stop or KB is inferred');
foreach (['stop','block'] as $action) {
    [$code,$reply] = $post(3, $action, ['kb'=>'7000001']);
    check($code === 409 && !$reply['ok'] && str_contains($reply['error'], 'database'), "before migration $action explicitly refuses");
}
check($post(0,'stop')[0] === 401 && $post(3,'stop',[],'GET')[0] === 405, 'signed-out and GET requests refused');
check($post(3,'stop',['csrf'=>null])[0] === 403, 'missing CSRF refused');
for ($passNo = 0; $passNo < 2; ++$passNo) {
    mp_test_execute_sql_file($p, mp_test_migration('2026-12-14_tenant_update_stop.sql'));
}
check($jobs() === 0 && patch_tenant_stop($p) === $empty && patch_rollout_get(1)['status'] === 'draft'
    && $q('SELECT alert_email_to FROM tenant_settings WHERE tenant_id=2')->fetchColumn() === 'preserved',
    'two migration passes preserve existing settings and start no work');
check($post(4,'stop')[0] === 403 && $post(5,'stop')[0] === 403, 'foreign and inactive actors refused under lock');
$p->exec("ALTER TABLE tenant_settings ADD CONSTRAINT refuse_stop_save CHECK (updates_stopped_at IS NULL)");
[$saveStatus,$saveFailure] = $post(3,'stop');
check($saveStatus===503 && !$saveFailure['ok'] && str_contains($saveFailure['error'],'not stopped')
    && patch_tenant_stop($p)===$empty,'a failed save explicitly reports that updates were not stopped');
$p->exec('ALTER TABLE tenant_settings DROP CHECK refuse_stop_save');
foreach (['','KB','KB123','KB12345678901','KB7000001,KB7000002',"700\n0001",' KB 7000001', ['7000001']] as $bad) {
    [$code,$reply] = $post(3,'block',['kb'=>$bad]);
    check($code >= 400 && $code < 500 && !empty($reply['error']), 'malformed KB refused with an explanation');
}
check($post(3,'block',['kb'=>'7000001','note'=>'Review first'])[0] === 200
    && patch_tenant_stop($p)['blocked_kbs'] === ['KB7000001'], 'a tech can create the first settings row and block a bare KB number');
$stored = json_decode($q('SELECT patch_blocked_kbs FROM tenant_settings WHERE tenant_id=1')->fetchColumn(), true, 512, JSON_THROW_ON_ERROR);
check($stored[0]['by'] === 3 && $stored[0]['note'] === 'Review first' && patch_hold_timestamp($stored[0]['at']), 'block records actor, note and UTC');
check($post(1,'block',['kb'=>'KB7000001'])[0] === 200 && patch_tenant_stop($p)['blocked_kbs'] === ['KB7000001'],
    'a repeated block keeps one entry');
check($post(1,'unblock',['kb'=>'7000001x'])[0] === 400 && patch_tenant_stop($p)['blocked_kbs'] === ['KB7000001'],
    'an invalid unblock cannot remove a valid block');
$full = array_map(static fn(int $n): array => ['kb'=>'KB' . $n] + $stored[0], range(7000001,7000050));
$q('UPDATE tenant_settings SET patch_blocked_kbs=? WHERE tenant_id=1', [json_encode($full)]);
check($post(3,'block',['kb'=>'7000051'])[0] === 409 && count(patch_tenant_stop($p)['blocked_kbs']) === 50, 'the block list is capped at 50');
$q('UPDATE tenant_settings SET patch_blocked_kbs=? WHERE tenant_id=1', [json_encode($stored)]);
check($post(3,'unblock',['kb'=>'KB7000001'])[0] === 403 && $post(3,'resume')[0] === 403, 'a tech cannot unblock or resume');
check($post(1,'unblock',['kb'=>'KB7000001'])[0] === 200 && patch_tenant_stop($p) === $empty, 'administrator can unblock');
foreach (['kb0123'=>'KB0123', ' Kb123456 '=>'KB123456', 'KB12345678'=>'KB12345678',
          "7000001\n"=>'KB7000001', ' 7000001'=>'KB7000001', 'kB0123456789'=>'KB0123456789'] as $input=>$canonical) {
    check($post(3,'block',['kb'=>$input])[0] === 200 && patch_tenant_stop($p)['blocked_kbs'] === [$canonical]
        && $post(1,'unblock',['kb'=>strtolower($canonical)])[0] === 200 && patch_tenant_stop($p) === $empty,
        "$canonical survives block, storage and unblock");
}

$target = static fn(int $id): array => $q('SELECT * FROM patch_rollout_targets WHERE agent_id=?', [$id])->fetch();
$status = static fn(int $id): string => $q('SELECT status FROM jobs WHERE id=?', [$id])->fetchColumn();
$jobUpdate = static function (int $id, string $set) use ($p, $q): void {
    $q(script_runs_legacy_sql($p, "UPDATE jobs SET $set WHERE id=?/*script_run_legacy*/"), [$id]);
};
$agent = static function (int $id, ?int $client = 1) use ($q): void {
    $q("INSERT INTO agents(id,tenant_id,client_id,os_name,agent_version,last_seen_at,capabilities_json)
        SELECT ?,tenant_id,?,os_name,agent_version,UTC_TIMESTAMP(),capabilities_json FROM agents WHERE id=1", [$id,$client]);
};
$queued = static function (int $id, string $kb, int $run = 3) use ($p, $q): int {
    $job = mp_job_insert($p, $id, null, 'patch_install', $kb);
    $q("INSERT INTO patch_rollout_targets(rollout_id,agent_id,ring,state,kb_list,install_job_id,attempts)
        VALUES(?,?,'broad','installing',?,?,1)", [$run,$id,$kb,$job]);
    return $job;
};
$p->exec("INSERT INTO patch_rollout_schedules(id,tenant_id,scope_type,scope_id,ring_order)
    VALUES(1,1,'device',61,JSON_ARRAY('broad'))");
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,schedule_id,ring_order,status)
    VALUES(2,2,'device',2,NULL,JSON_ARRAY('broad'),'paused'),(3,1,'device',61,1,JSON_ARRAY('broad'),'running')");
$p->exec("UPDATE agents SET capabilities_json=JSON_ARRAY('powershell_jobs','action_patch_install') WHERE id=2");
tenant_unbind();
try { $foreign = tenant_scope(2, static fn(): int => $queued(2, 'KB7000001', 2)); }
finally { tenant_bind(1); }
$agent(61, null);
$install = $queued(61, 'KB7000001');
$winget = mp_job_insert($p, 61, null, 'winget_install', 'Example.App');
$q("UPDATE patch_rollout_targets SET winget_job_id=?,app_list='Example.App' WHERE agent_id=61", [$winget]);
$p->exec("UPDATE patch_rollouts SET status='running' WHERE id=1 AND tenant_id=1");
$running = mp_job_insert($p, 1, null, 'patch_install', 'KB7000001');
$q("UPDATE patch_rollout_targets SET state='installing',install_job_id=?,attempts=1 WHERE id=1", [$running]);
check($claim()['id'] === $running, 'the real polling claim wins before Stop');
$p->exec("ALTER TABLE patch_rollout_targets ADD CONSTRAINT stop_fixture_reject_clear CHECK (state<>'pending')");
$stopAudit = static fn() => $q("SELECT user_id,action,detail FROM audit_log WHERE tenant_id=1
    AND action IN ('patch_stop_all','patch_stop_cancellations') ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
$priorStops = count($stopAudit());
[$code,$failedStop] = $post(3,'stop');
check($code === 200 && $failedStop['ok'] && $failedStop['cancellation_failed'] && !isset($failedStop['installs'])
    && patch_tenant_stop($p)['stopped_by'] === 3 && str_contains($failedStop['warning'],'refused at pickup')
    && $status($install) === 'queued' && $status($winget) === 'queued',
    'a failed unlink preserves the stop and rolls back only the cancellations');
[$code,$failedBlock] = $post(3,'block',['kb'=>'7000001']);
check($code === 200 && $failedBlock['cancellation_failed'] && patch_tenant_stop($p)['blocked_kbs'] === ['KB7000001']
    && !isset($failedBlock['installs']) && $status($install)==='queued','a failed sweep leaves the block active too');
$display=patch_stop_display_state($p,patch_stop_settings($p));
check($display['stopped_name']==='Operator A' && $display['blocks']['KB7000001']['by_name']==='Operator A'
    && $display['stopped_at'] && $display['blocks']['KB7000001']['at'],'the stop and block retain their staff names and times');
$post(1,'unblock',['kb'=>'7000001']);
$p->exec('ALTER TABLE patch_rollout_targets DROP CHECK stop_fixture_reject_clear');
[$code,$reply] = $post(3,'stop');
check($code === 200 && $reply['ok'] && patch_tenant_stop($p)['stopped_by'] === 3, 'technician stops all updates');
check($reply['installs'] === 2 && $reply['installs_running'] === 1
    && $reply['computer_ids'] === ['installs'=>[61],'installs_running'=>[1]],
    'counts reflect changed jobs, with distinct computer ids and separate in-flight work');
check($status($install) === 'expired' && $status($winget) === 'expired' && $target(61)['state'] === 'pending'
    && $target(61)['install_job_id'] === null && $target(61)['winget_job_id'] === null && (int)$target(61)['attempts'] === 0,
    'fully cancelled scheduled target without a client gets its attempt back');
check($status($running) === 'running' && (int)$target(1)['install_job_id'] === $running, 'pickup wins before Stop');
check(patch_stop_live_work($p) === ['installs_running'=>[1]],'on reload only work that has not finished is reported');
tenant_unbind();
try { check(tenant_scope(2, static fn(): array => patch_tenant_stop($p)) === $empty && $status($foreign) === 'queued',
    'second tenant settings and open job untouched'); }
finally { tenant_bind(1); }
$actor = ['id'=>1,'tenant_id'=>1,'role'=>'admin'];
$agent(73);
$orphan = $queued(73,'KB7000001');
$p->exec("DELETE FROM patch_rollout_targets WHERE rollout_id=3 AND agent_id=73");
$lost = patch_tenant_stop_set($p,$actor);
check($lost['installs']===1 && $lost['computer_ids']['installs']===[73] && $status($orphan)==='expired',
    'a plan job with no remaining target is still cancelled and counted');
$again = patch_tenant_stop_set($p,$actor);
check($again['installs'] === 0 && $again['computer_ids']['installs_running'] === [1],
    'a second stop never reports the first cancellations again');
$history = array_slice($stopAudit(),$priorStops);
check(array_column($history,'action')===['patch_stop_all','patch_stop_cancellations','patch_stop_cancellations']
    && array_map('intval',array_column($history,'user_id'))===[3,3,1]
    && str_contains($history[1]['detail'],'installs=2 ') && str_contains($history[2]['detail'],'installs=1 '),
    'one stop and two successful cancellation retries are attributed once, with no entry for the empty retry');
check(patch_client_block_reason($p,0,time()) === 'updates_stopped_all', 'a clientless computer sees the stop');

mkdir($root . '/cron', 0700);
copy(__DIR__ . '/../cron/patch_rollout.php', $root . '/cron/patch_rollout.php');
file_put_contents($root . '/tick.php', <<<'PHP'
<?php
require __DIR__ . '/lib/bootstrap.php';
$GLOBALS['CONFIG']['patch'] = ['enabled'=>true];
require __DIR__ . '/cron/patch_rollout.php';
PHP);
$tick = static function (int $expected = 0) use ($root): void {
    $proc = proc_open([PHP_BINARY, $root . '/tick.php'], [STDIN,STDOUT,STDERR], $pipes);
    if (!is_resource($proc) || proc_close($proc) !== $expected) throw new RuntimeException('Unexpected rollout tick result');
};
$offer = static function (int $agent, array $kbs) use ($q): void {
    $items = array_map(static fn(string $kb): array => ['kb'=>$kb,'classification'=>'SecurityUpdates'], $kbs);
    $q('INSERT INTO agent_patch_status(agent_id,last_scan_at,pending_json) VALUES(?,UTC_TIMESTAMP(),?)',
        [$agent,json_encode($items)]);
};
$offer(61,['KB7000001','KB7000002']);
$agent(64);
$offer(64,['KB7000001']);
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status)
    VALUES(4,1,'device',64,JSON_ARRAY('broad'),'running')");
$jobUpdate($running, "status='done',picked_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,finished_at=UTC_TIMESTAMP()-INTERVAL 90 MINUTE");
check(patch_stop_live_work($p)['installs_running']===[], 'a completed install leaves the live list');
$p->exec("INSERT INTO patch_rollout_schedules(tenant_id,scope_type,ring_order,recurrence,at_time,is_enabled)
    VALUES(1,'global',JSON_ARRAY('broad'),'daily','00:00:00',1)");
$p->exec('CREATE TABLE sites(id INT UNSIGNED PRIMARY KEY, client_id INT UNSIGNED NOT NULL)');
$p->exec('CREATE TABLE device_groups(id INT UNSIGNED PRIMARY KEY, client_id INT UNSIGNED NOT NULL)');
$p->exec('INSERT INTO sites VALUES(1,1)');
$p->exec('INSERT INTO device_groups VALUES(1,1)');
foreach (['client','site','group','device'] as $scope) {
    $q("INSERT INTO patch_rollout_schedules(tenant_id,scope_type,scope_id,ring_order,recurrence,at_time,is_enabled)
        VALUES(1,?,1,JSON_ARRAY('broad'),'daily','00:00:00',1)", [$scope]);
}
$before = $jobs();
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,ring_order,status)
    VALUES(89,1,'device',61,JSON_ARRAY('broad'),'draft')");
[$code,$started]=$post(1,'rollout_status',['id'=>89,'to'=>'running']);
check($code===200 && $started['ok'] && str_contains($started['warning'],'resumed') && patch_rollout_get(89)['status']==='running',
    'starting a plan is allowed and explains the stop');
$post(1,'rollout_status',['id'=>89,'to'=>'halted']);
[$code,$enabled]=$post(1,'schedule_toggle',['id'=>1,'enabled'=>1]);
check($code===200 && $enabled['enabled'] && str_contains($enabled['warning'],'resumed') && $jobs()===$before,
    'enabling a schedule is allowed and queues nothing during a stop');
$post(1,'schedule_toggle',['id'=>1,'enabled'=>0]);
$tick();
$tick();
check($jobs() === $before && $target(1)['state'] === 'installed' && $target(1)['reboot_job_id'] === null
    && $target(61)['state'] === 'pending' && $target(64)['state'] === 'pending',
    'stopped scheduled and one-time plans wait while a previously picked-up install finishes without a restart');
check(patch_rollout_hold_latest($p,1)[1]['reason'] === 'restart_person'
    && patch_rollout_hold_latest($p,3)[61]['reason'] === 'updates_stopped_all'
    && patch_rollout_get(1)['status'] === 'running', 'the completed install waits for its user while pending installs show the stop');
check((int)$q('SELECT COUNT(*) FROM patch_rollouts WHERE tenant_id=1 AND schedule_id IS NOT NULL')->fetchColumn() === 1
    && $q("SELECT last_run_at FROM patch_rollout_schedules WHERE tenant_id=1 AND scope_type='global'")->fetchColumn() !== null,
    'a stopped global schedule consumes its slot without creating a plan');
check((int)$q('SELECT COUNT(*) FROM patch_rollout_schedules WHERE tenant_id=1 AND is_enabled=1 AND last_run_at IS NOT NULL')->fetchColumn() === 5,
    'the tenant stop consumes the slot for every scope');
$p->exec("UPDATE patch_rollout_schedules SET is_enabled=0 WHERE tenant_id=1");
check($post(3,'block',['kb'=>'KB7000001'])[0] === 200 && patch_tenant_stop($p)['stopped_at'] !== null, 'block does not resume');
check($post(1,'resume')[0] === 200 && $jobs() === $before && patch_tenant_stop($p)['blocked_kbs'] === ['KB7000001'],
    'administrator resume preserves the block and creates no job');
$tick();
check($jobs() === $before + 1 && $target(61)['kb_list'] === 'KB7000002' && $target(61)['state'] === 'installing'
    && $target(64)['state'] === 'pending' && $target(1)['reboot_job_id'] === null,
    'only the unblocked KB runs on the next tick');
check(patch_rollout_hold_latest($p,4)[64]['reason'] === 'kb_blocked' && patch_rollout_hold_latest($p,1)[1]['reason'] === 'restart_person',
    'a blocked-only offer is never verified and an installed update still waits for the user');
$allowed = (int)$target(61)['install_job_id'];
$agent(65);
$badInstall = $queued(65, 'KB7000002,KB7000003');
$agent(70);
$cancelledWu = $queued(70, 'KB7000005');
$activeApp = mp_job_insert($p,70,null,'winget_install','Example.App');
$q("UPDATE patch_rollout_targets SET winget_job_id=?,app_list='Example.App' WHERE agent_id=70", [$activeApp]);
$jobUpdate($activeApp, "status='running',picked_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR");
$p->exec("INSERT INTO agent_patch_status(agent_id,last_scan_at,pending_json,reboot_pending)
    VALUES(70,UTC_TIMESTAMP(),'[]',1)");
$p->exec("INSERT INTO agent_app_updates(agent_id,last_scan_at,apps_json) VALUES(70,UTC_TIMESTAMP(),'[]')");
$partial = patch_kb_block($p, $actor, '7000006', 'Review');
check($partial['installs'] === 0 && $partial['installs_running'] === 0, 'an unrelated KB leaves a mixed target alone');
$partial = patch_kb_block($p, $actor, '7000005', 'Review');
check($partial['installs'] === 1 && $partial['computer_ids']['installs_running'] === [70]
    && $status($cancelledWu) === 'expired' && $status($activeApp) === 'running', 'only the unpicked Windows job is cancelled');
$jobUpdate($activeApp, "status='done',finished_at=UTC_TIMESTAMP()-INTERVAL 90 MINUTE");
$report = patch_kb_block($p, $actor, '7000003', 'Review');
check($report['installs'] === 1 && $report['computer_ids']['installs'] === [65] && $status($badInstall) === 'expired'
    && $status($allowed) === 'queued', 'blocking a KB cancels exactly the affected queued targets');
$post(1,'unblock',['kb'=>'7000001']);
$p->exec('UPDATE patch_rollouts SET ring_started_at=UTC_TIMESTAMP()-INTERVAL 5 DAY WHERE tenant_id=1 AND id=3');
$tick();
check($target(1)['state'] === 'installed' && (int)$target(64)['install_job_id'] > 0,
    'unblocking allows the pending install while the other computer waits for its user');
check($target(70)['kb_list']==='KB7000005' && patch_rollout_hold_latest($p,3)[70]['reason']==='kb_blocked',
    'the cancelled Windows job identifies the block even before the next scan');
$p->exec("UPDATE agent_patch_status SET pending_json=JSON_ARRAY(JSON_OBJECT('kb','KB7000005','classification','SecurityUpdates')),
    last_scan_at=UTC_TIMESTAMP() WHERE agent_id=70");
$tick();
check(patch_rollout_hold_latest($p,3)[70]['reason'] === 'kb_blocked',
    'finishing the app preserves the block on its cancelled Windows sibling');
check(patch_rollout_get(3)['ring_started_at']!==null && $target(70)['state']==='pending'
    && (int)$target(70)['attempts']===0, 'a finished app leaves its blocked Windows sibling pending without resetting the soak');
$post(1,'unblock',['kb'=>'7000005']);
$tick();
check($target(70)['state']==='pending' && (int)$target(70)['attempts']===0,
    'a stop-cancelled Windows track keeps its automatic retry when its app sibling has settled');

$p->exec("UPDATE tenant_settings SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1");
[, $flash] = $post(1,'patch_install',['kb'=>['KB7000003']]);
check($flash[0] === 'err' && str_contains($flash[1],'KB7000003'), 'manual install identifies the blocked KB');
[, $flash] = $post(1,'patch_install',['kb'=>['KB7000002']]);
$manualInstall = $claim();
check($flash[0] === 'ok' && $manualInstall['payload'] === 'KB7000002', 'manual single-computer install still works during Stop');
$jobUpdate($manualInstall['id'], "status='done',finished_at=UTC_TIMESTAMP()");
$beforeBlock = mp_job_insert($p,1,1,'patch_install','KB7000002,KB700004');
[, $busyFlash]=$post(1,'patch_install',['kb'=>['KB7000002']]);
check($busyFlash[0]==='err' && str_contains($busyFlash[1],'already queued or running'),'a busy manual install keeps the specific explanation');
$p->exec('INSERT INTO agents(id,tenant_id,os_name,agent_version,last_seen_at,capabilities_json)
    SELECT 72,tenant_id,os_name,agent_version,UTC_TIMESTAMP(),capabilities_json FROM agents WHERE tenant_id=2 AND id=2');
tenant_unbind();
try { $manualForeign = tenant_scope(2, static fn(): int => mp_job_insert($p,72,4,'patch_install','KB700004')); }
finally { tenant_bind(1); }
$manualReport = patch_kb_block($p,$actor,' kb700004 ','');
check($claim() === null && $status($beforeBlock) === 'expired' && $status($manualForeign) === 'queued'
    && $manualReport['installs'] === 1 && $manualReport['computer_ids']['installs'] === [1]
    && str_contains($q('SELECT output FROM jobs WHERE id=?', [$beforeBlock])->fetchColumn(), 'KB700004'),
    'a block cancels a queued manual install and reports the affected KB');
$stale = mp_job_insert($p,1,1,'patch_install','KB700004');
check($claim() === null && $status($stale) === 'expired',
    'a manual job left queued by an older block is closed at poll');
$manualPicked = mp_job_insert($p,1,1,'patch_install','KB7000004');
$jobUpdate($manualPicked, "status='running',delivered_via='realtime',picked_at=UTC_TIMESTAMP()");
$pickedReport = patch_kb_block($p,$actor,'KB7000004','');
check($claim('rt',$manualPicked) === null && $status($manualPicked) === 'running' && $pickedReport['installs'] === 0,
    'a block withholds an install on realtime pickup without claiming cancellation');
$jobUpdate($manualPicked, "status='done',finished_at=UTC_TIMESTAMP()");
$p->exec("UPDATE tenant_settings SET updates_stopped_at=NULL WHERE tenant_id=1");
// Client controls use the same cancellation path, including when only one track has started.
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = ['csrf'=>'synthetic-s1-csrf'];
$GLOBALS['s1_fixture_user'] = $actor;
$agent(67);
$inFlight = $queued(67,'KB7000002');
$jobUpdate($inFlight, "status='running',picked_at=UTC_TIMESTAMP()");
$sibling = mp_job_insert($p, 67, null, 'winget_install', 'Example.App');
$q("UPDATE patch_rollout_targets SET winget_job_id=?, app_list='Example.App' WHERE agent_id=67", [$sibling]);
$paused = client_updates_pause($p,1,null);
check($paused['cancellations']['installs']===2 && $paused['cancellations']['computer_ids']['installs']===[64,67]
    && $paused['cancellations']['computer_ids']['installs_running']===[67]
    && str_contains(patch_stop_client_message($paused['cancellations']),'#67'), 'pause reports only work it changed and the active computer');
check($status($sibling) === 'expired' && $status($inFlight) === 'running' && (int)$target(67)['install_job_id'] === $inFlight
    && $target(67)['state'] === 'installing' && (int)$target(67)['attempts'] === 1 && $target(67)['winget_job_id'] === null
    && $status($allowed) === 'queued', 'client pause preserves pickups and unassigned computers');
client_updates_resume($p,1,(int)$paused['revision']);
$agent(68);
$queuedWithPickup = $queued(68,'KB7000002');
$jobUpdate($queuedWithPickup, 'picked_at=UTC_TIMESTAMP()');
$agent(69);
$unpicked = $queued(69,'KB7000002');
$stopped = client_updates_stop($p,1);
foreach (['client_updates_pause','client_updates_stop'] as $action) {
    $detail=json_decode($q('SELECT detail FROM audit_log WHERE tenant_id=1 AND action=? ORDER BY id DESC LIMIT 1',[$action])->fetchColumn(),true);
    check($detail['installs']===($action==='client_updates_pause'?2:1)
        && $detail['installs_running']>=1, 'client audit records the actual changes for '.$action);
}
check($stopped['cancellations']['computer_ids']['installs_running']===[67,68], 'client stop reports both computers that already started');
check($status($unpicked) === 'expired'
    && $status($queuedWithPickup) === 'queued' && (int)$target(68)['install_job_id'] === $queuedWithPickup
    && $status($allowed) === 'queued', 'client stop never cancels a queued row with a pickup stamp');
client_updates_resume($p,1,(int)$stopped['revision']);
foreach (['patch_stop_all','patch_resume_all','patch_kb_block','patch_kb_unblock'] as $event) {
    check((int)$q('SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND action=? AND user_id IN (1,3)', [$event])->fetchColumn() > 0,
        "$event has a tenant and a staff actor");
}

$p->exec("UPDATE patch_rollouts SET status='paused' WHERE tenant_id=1 AND id IN (3,4)");
$busy = mp_job_insert($p,1,1,'patch_install','KB765432');
$post(3,'block',['kb'=>'Kb765432']);
check($status($busy) === 'expired', 'the six-digit block removes the unpicked manual install');
foreach (['client_stopped','updates_stopped_all','updates_paused','kb_blocked'] as $why) {
    if ($why==='updates_stopped_all') $p->exec('UPDATE tenant_settings SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1');
    if ($why==='client_stopped') $p->exec('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1');
    if ($why==='updates_paused') $p->exec('UPDATE client_autonomy_policies SET updates_paused_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1');
    $kb = $why==='kb_blocked' ? 'KB7000003' : 'KB7000001';
    $job = mp_job_insert($p,1,null,'patch_install',$kb);
    $q("UPDATE patch_rollout_targets SET state='installing',attempts=1,install_job_id=?,kb_list=? WHERE id=1",[$job,$kb]);
    $route = $why==='updates_paused' ? 'rt' : 'poll';
    if ($route==='rt') $jobUpdate($job,"status='running',delivered_via='realtime',picked_at=UTC_TIMESTAMP()");
    check($claim($route,$job)===null && $status($job)==='expired' && $target(1)['state']==='pending'
        && $target(1)['install_job_id']===null && (int)$target(1)['attempts']===0
        && patch_rollout_hold_latest($p,1)[1]['reason']===$why, 'claim closes the plan job and refunds its attempt for '.$why);
    if ($why==='kb_blocked') check($target(1)['kb_list']===$kb && str_contains($q('SELECT output FROM jobs WHERE id=?',[$job])->fetchColumn(),$kb),
        'the waiting row and closed job can name the blocked KB even after the scan changes');
    $p->exec('UPDATE tenant_settings SET updates_stopped_at=NULL WHERE tenant_id=1');
    $p->exec('UPDATE client_autonomy_policies SET updates_paused_at=NULL,stopped_at=NULL WHERE tenant_id=1 AND client_id=1');
    check($claim()===null && $claim('rt',$job)===null,'the old install cannot start on resume');
}
$lostJob = mp_job_insert($p,1,null,'patch_install','KB7000001');
check($claim()===null && $status($lostJob)==='expired', 'a deleted plan cannot leave a delivery behind');
$p->exec('UPDATE agents SET client_id=NULL WHERE tenant_id=1 AND id=1');
$moved=mp_job_insert($p,1,null,'patch_install','KB7000001');
$q("UPDATE patch_rollout_targets SET state='installing',attempts=1,install_job_id=?,kb_list='KB7000001' WHERE id=1",[$moved]);
$p->exec('UPDATE client_autonomy_policies SET updates_stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1');
$p->exec('UPDATE agents SET client_id=1 WHERE tenant_id=1 AND id=1');
check($claim()===null && $status($moved)==='expired' && $target(1)['state']==='pending'
    && patch_rollout_hold_latest($p,1)[1]['reason']==='updates_stopped','pickup uses the stopped client the computer joined');
$p->exec('UPDATE client_autonomy_policies SET updates_stopped_at=NULL WHERE tenant_id=1 AND client_id=1');
$q("UPDATE patch_rollout_targets SET state='installed',install_job_id=?,kb_list='KB7000001' WHERE id=1",[$running]);

$p->exec("UPDATE patch_rollouts SET status='paused' WHERE tenant_id=1 AND id=1");
foreach ([74=>'canary',75=>'early',76=>'broad'] as $device=>$stageName) {
    $agent($device);
    $offer($device,['KB7000002']);
    $q('UPDATE agents SET site_id=1 WHERE tenant_id=1 AND id=?',[$device]);
    $q('INSERT INTO policies(id,tenant_id,doc_json) VALUES(?,1,?)',[$device,json_encode(['patch_settings'=>['ring'=>$stageName]])]);
    $q("INSERT INTO policy_assignments VALUES(?,1,?,'device',?,100,1)",[$device,$device,$device]);
}
$p->exec("INSERT INTO patch_rollout_schedules(id,tenant_id,scope_type,scope_id,ring_order)
    VALUES(90,1,'site',1,JSON_ARRAY('canary','early','broad'))");
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,schedule_id,ring_order,status,current_ring,ring_started_at)
    VALUES(90,1,'site',1,90,JSON_ARRAY('canary','early','broad'),'running','canary',UTC_TIMESTAMP()-INTERVAL 5 DAY)");
$post(3,'stop');
$tick(); $tick(); $tick();
check(patch_rollout_get(90)['current_ring']==='canary' && $target(74)['state']==='pending','a long workspace stop cannot walk through stages');
$post(1,'resume');
$tick();
check($target(74)['state']==='installing' && patch_rollout_get(90)['current_ring']==='canary'
    && (int)$q('SELECT COUNT(*) FROM jobs WHERE agent_id IN (75,76)')->fetchColumn()===0,
    'only the test stage installs after resume');
$post(3,'block',['kb'=>'7000002']);
$tick();
check($target(74)['state']==='pending' && patch_rollout_get(90)['current_ring']==='canary'
    && patch_rollout_get(90)['ring_started_at']!==null && patch_rollout_hold_latest($p,90)[74]['reason']==='kb_blocked',
    'the canary block is visible while the fresh soak runs');
$post(1,'unblock',['kb'=>'7000002']);
$p->exec('UPDATE agent_patch_status SET reboot_pending=1 WHERE agent_id=74');
$post(3,'stop');
$p->exec('UPDATE patch_rollouts SET ring_started_at=UTC_TIMESTAMP()-INTERVAL 5 DAY WHERE id=90 AND tenant_id=1');
$tick();
check(patch_rollout_get(90)['current_ring']==='canary' && patch_rollout_get(90)['ring_started_at']===null,
    'a stop holds a recurring stage even when its only computer needs a personal restart');
$post(1,'resume');
$tick();
check(patch_rollout_get(90)['current_ring']==='canary' && patch_rollout_hold_latest($p,90)[74]['reason']==='restart_person',
    'a fresh soak begins with the computer still waiting');
$p->exec('UPDATE patch_rollouts SET ring_started_at=UTC_TIMESTAMP()-INTERVAL 5 DAY WHERE id=90 AND tenant_id=1');
$tick();
check(patch_rollout_get(90)['current_ring']==='early' && $target(74)['state']==='pending',
    'the personal wait alone never holds the next recurring stage after its soak');
$p->exec("UPDATE patch_rollouts SET status='paused' WHERE tenant_id=1 AND id=90");
$p->exec('UPDATE agent_patch_status SET reboot_pending=0 WHERE agent_id=74');
$p->exec("UPDATE agent_patch_status SET pending_json=JSON_ARRAY_APPEND(pending_json,'$',JSON_OBJECT('kb','KB7000008','classification','SecurityUpdates'))
    WHERE agent_id=76");
$post(3,'block',['kb'=>'7000002']);
$p->exec("INSERT INTO patch_rollouts(id,tenant_id,scope_type,scope_id,schedule_id,ring_order,status,current_ring,ring_started_at)
    VALUES(91,1,'site',1,90,JSON_ARRAY('canary','early','broad'),'running','canary',UTC_TIMESTAMP()-INTERVAL 5 DAY)");
$tick();
check(patch_rollout_get(91)['current_ring']==='early' && patch_rollout_hold_latest($p,91)[74]['reason']==='kb_blocked',
    'a blocked update on the test computer does not freeze later stages');
$p->exec('UPDATE patch_rollouts SET ring_started_at=UTC_TIMESTAMP()-INTERVAL 5 DAY WHERE id=91 AND tenant_id=1');
$tick(); $tick();
check(patch_rollout_get(91)['current_ring']==='broad' && patch_rollout_hold_latest($p,91)[75]['reason']==='kb_blocked'
    && $q("SELECT payload FROM jobs WHERE agent_id IN (75,76) AND job_type='patch_install'")->fetchAll(PDO::FETCH_COLUMN)===['KB7000008'],
    'later stages skip the same blocked KB and install only the other update');
$p->exec("UPDATE patch_rollouts SET status='paused' WHERE tenant_id=1 AND id=91");
$p->exec("UPDATE patch_rollouts SET status='running' WHERE tenant_id=1 AND id=1");

$p->exec("UPDATE tenant_settings SET patch_blocked_kbs='{}' WHERE tenant_id=1");
$before = $jobs();
$tick(1);
check($jobs() === $before, 'unreadable blocks prevent cron delivery');
$brokenInstall = mp_job_insert($p,1,null,'patch_install','KB7000002');
check($request('poll')[0] === 503 && $status($brokenInstall) === 'queued', 'install pickup also fails closed');
[, $flash] = $post(1,'patch_install',['kb'=>['KB7000002']]);
check($flash[0] === 'err' && $jobs() === $before + 1, 'manual install refuses unreadable block storage');
$p->exec('UPDATE tenant_settings SET patch_blocked_kbs=NULL WHERE tenant_id=1');
$p->exec('RENAME TABLE tenant_settings TO unavailable_settings');
check(denied(static fn() => patch_tenant_stop($p)) && $request('poll')[0] === 503, 'a missing table is not a missing column');
$p->exec('RENAME TABLE unavailable_settings TO tenant_settings');
echo "Update stop checks passed\n";
