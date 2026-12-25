<?php
/** What the background job moves on by itself: a collection of logs and the check after an uninstall. Nothing is ever sent twice. */
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_agent_fixture.php';
$checks = 0;
$same = static function (mixed $expected, mixed $actual, string $label) use (&$checks): void { ft_same($expected, $actual, $label); $checks++; };
[$pdo, $app, $gateway] = bd_agent_test_portal([]);
require_once "$app/fake_gateway.php";
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_agent_view.php";
require_once "$app/lib/bitdefender_agent_follow.php";
require_once "$app/bitdefender_action_fixture.php";
tenant_bind(1);
$pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(9,1,'Cedar')");
foreach ([[10, 1], [13, 1], [20, 2]] as $computer) bd_agent_test_computer($pdo, ...$computer);
$ref = bd_agent_test_ref(...);
bd_agent_test_records($pdo, '8west', $gateway, 1, [1 => 10, 3 => 13]);
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);
$count = static fn(string $table, string $where = '1=1'): int => (int)$one("SELECT COUNT(*) FROM $table WHERE $where");
$admin = ['id' => 1, 'username' => 'one', 'full_name' => 'Avery Quinn', 'role' => 'admin'];
$put = static fn(object $g) => core_test_put("$app/gateway.state", serialize($g));
$gate = static fn(): object => unserialize(file_get_contents("$app/gateway.state"));
/** Change the Gateway's state. */
$tell = static function (callable $change) use ($put, $gate): void { $g = $gate(); $change($g); $put($g); };
/** What it was asked since the last time. */
$asked = static function () use ($tell): array { $was = []; $tell(static function (object $g) use (&$was): void { $was = $g->asked; $g->asked = []; }); return $was; };
$sent = static fn(): int => count($gate()->sent);
$clear = static function () use ($pdo, $put, $ref): void {
    foreach (['bitdefender_agent_work', 'file_transfers', 'bitdefender_actions', 'jobs'] as $table) $pdo->exec("DELETE FROM $table");
    $pdo->exec("UPDATE users SET role='admin', is_active=1 WHERE id IN (1,2,4)");
    $put(bd_agent_test_gateway([$ref(1) => [], $ref(2) => [], $ref(3) => ['name' => 'PC-13'], $ref(5) => ['name' => 'PC-20']]));
};
$clear();
/** One run of the background job, a while later. */
$pass = static function (string $slug = '8west') use ($pdo, $gateway): array {
    bd_agent_test_due($pdo);
    $actions = mp_bd_actions_pass($pdo, $slug, $gateway, hrtime(true) + 60 * 1_000_000_000);
    $follow = mp_bd_uninstall_follow($pdo);
    return ['checked' => $actions['checked'], 'begun' => $follow['begun'], 'refused' => $follow['refused'], 'failed' => $follow['failed']]
        + ['work' => mp_bd_agent_work_pass($pdo, mp_bd_agent_logs_collect($pdo, $slug, $gateway), hrtime(true) + 60 * 1_000_000_000)];
};
$work = static fn(string $kind = 'logs', int $agent = 10): ?array => mp_bd_agent_work_latest($pdo, $agent, $kind);
$answer = static fn(string $output, string $kind = 'logs') => bd_agent_test_answers($pdo, $work($kind), $output);
$is = static fn(string $kind = 'logs'): array => [$work($kind)['step'], $work($kind)['reason'], $work($kind)['ended_at'] !== null];
/** A collection that is about to ask Bitdefender. */
$collecting = static function () use ($clear, $pdo, $admin, $pass, $answer): void {
    $clear();
    ft_same(true, mp_bd_agent_work_start($pdo, $admin, ['id' => 10], 'logs')['ok'], 'a collection begins');
    $pass();
    $answer('{"v":1,"ok":true,"free":9000000000}');
};

/* ── A collection from the first folder to the file ── */
$collecting();
$same(['prepare', '', false], $is(), 'the folder is being made');
$same([0, []], [$sent(), $asked()], 'nothing is sent yet');
$pass();
$same([['collect', '', false], 1, ['GET control', 'POST act']], [$is(), $sent(), $asked()], 'then Bitdefender is asked, once');
$action = mp_bd_action_row($pdo, (int)$work()['action_id']);
$same(['collect_logs', $ref(1), '10', '1', 'Avery Quinn', '{"computer_name":"PC-10"}'], [$action['kind'], $action['target_ref'], (string)$action['agent_id'], (string)$action['requested_by'], $action['requested_name'], $action['request_json']],
    'for this record, in the name of who asked');
$same(['type' => 'milepost_user', 'id' => '1', 'role' => 'admin'], $gate()->sent[0]['act']['actor'], 'Bitdefender learns who it was');
$pass();
$pass();
$same([['collect', '', false], 1], [$is(), $sent()], 'it is followed, not repeated');
$tell(static fn(object $g) => bd_agent_test_ends($g, 'succeeded'));
$pass();
$same('find', $work()['step'], 'the file is looked for');
$answer('{"v":1,"ok":true,"file":"ST_PC-10.zip","bytes":2097152}');
$pass();
$same('fetch', $work()['step'], 'and fetched');
bd_agent_test_fetched($pdo, $work());
$pass();
$answer('{"v":1,"ok":true,"deleted":true}');
$pass();
$same([['ready', '', true], 1], [$is(), $sent()], 'until it is here');
$pass();
$same([1, 1, []], [$count('bitdefender_agent_work'), $count('bitdefender_actions'), array_diff($asked(), ['GET control', 'POST act', 'GET receipt'])], 'and then nothing more happens');

/* ── It ended between asking and writing that down ── */
$collecting();
$pass();
$first = (int)$work()['action_id'];
$pdo->exec('UPDATE bitdefender_agent_work SET action_id=NULL');
$tell(static fn(object $g) => $g->can = ['collect_logs' => 'in_progress']);   // that is our own
$pass();
$same([$first, 1, 1], [(int)$work()['action_id'], $sent(), $count('bitdefender_actions')], 'the change that was sent is found again');
// The process ended before anything was sent: only the row is there.
$collecting();
$pass();
$pdo->exec("UPDATE bitdefender_agent_work SET action_id=NULL");
$pdo->exec("UPDATE bitdefender_actions SET state='sending', action_ref='', created_at=created_at - INTERVAL 1 SECOND, reason=''");
$pdo->exec("UPDATE bitdefender_agent_work SET step_at=step_at - INTERVAL 5 SECOND");
$tell(static fn(object $g) => $g->actions = []);
$pass();
$same([1, 1], [$sent(), $count('bitdefender_actions')], 'a row that says "sending" is never sent again');
// The page and the job at the same moment: both found nothing, and the other one asks while this one reads. Bitdefender's name for the computer changed in between.
$collecting();
$pdo->exec("UPDATE bitdefender_agent_work SET step='collect', job_id=NULL");
$form = mp_bd_agent_logs_form($work(), 0);
$tell(static function (object $g) use ($form, $ref): void {
    $g->computers[$ref(1)] = ['name' => 'PC-10-NEW'];
    $g->during = ["INSERT INTO bitdefender_actions(tenant_id,client_id,agent_id,customer_id,kind,subject,target_ref,request_json,idempotency_key,open_key,action_ref,state,requested_by,requested_name,created_at)
        VALUES(1,1,10,'" . bd_agent_test_customer(1) . "','collect_logs','PC-10','" . $ref(1) . "','{\"computer_name\":\"PC-10\"}','mpa_$form','collect_logs:" . $ref(1) . "','cac_" . str_repeat('9', 32) . "','running',1,'Avery Quinn',UTC_TIMESTAMP())"];
});
$pass();
$same([0, 1, (int)$one('SELECT id FROM bitdefender_actions')], [$sent(), $count('bitdefender_actions'), (int)$work()['action_id']], 'the second one takes the change of the first and sends nothing');

// It was refused, and the process ended before that was written down: the refusal still ends it.
$collecting();
$tell(static fn(object $g) => $g->fail = ['act' => [409, 'computer_changed']]);
$pass();
$pdo->exec("UPDATE bitdefender_agent_work SET step='collect', reason='', action_id=NULL, ended_at=NULL, open_key='logs:10', step_at=step_at - INTERVAL 1 SECOND");
$tell(static fn(object $g) => $g->fail = []);
$pass();
$same([['failed', 'collect_refused', true], 0, 1], [$is(), $sent(), $count('bitdefender_actions')], 'a refusal nobody read yet is not asked again');
// Bitdefender or the Gateway did not take it, or Bitdefender tried. The reason says which; the time may be missing for both.
foreach ([['null', 'refused_busy', 'collect_refused'], ['"2026-12-24T10:00:00Z"', 'refused_right', 'collect_refused'], ['null', 'task_failed', 'collect_failed']] as [$at, $reason, $why]) {
    $collecting();
    $pass();
    $pdo->exec("UPDATE bitdefender_actions SET state='failed', reason='$reason', settled_at=UTC_TIMESTAMP(), open_key=NULL, result_json='{\"sent_at\":$at}'");
    $pass();
    $same(['failed', $why, true], $is(), "$reason, sent at $at");
}

/* ── A new name at Bitdefender ── */
$collecting();
$tell(static fn(object $g) => $g->fail = ['act' => [409, 'computer_changed']]);
$pass();
$same([['failed', 'collect_refused', true], 'computer_changed'], [$is(), $one('SELECT reason FROM bitdefender_actions')], 'the name changed at the last moment: it ends, with the reason');
$before = $count('bitdefender_actions');
$pass();
$same([$before, true], [$count('bitdefender_actions'), str_contains(mp_bd_agent_logs_text($work(), mp_bd_action_row($pdo, (int)$work()['action_id'])), MP_BD_ACTION_REASONS['computer_changed'])], 'it is not tried again, and the page says why');

/* ── Off for Bitdefender, and again later ── */
$collecting();
$tell(static fn(object $g) => $g->fail = ['act' => [409, 'computer_offline']]);
$pass();
$same([['collect', 'bitdefender_offline', false], null, 'refused'], [$is(), $work()['action_id'], $one('SELECT state FROM bitdefender_actions')], 'it waits');
$pass();
$same([2, 2], [$count('bitdefender_actions'), $count('bitdefender_actions', "idempotency_key<>'' AND state='refused'")], 'each time it is asked with a form of its own');
$tell(static function (object $g): void { $g->fail = []; $g->sent = []; });
$pass();
$same([['collect', '', false], 1, 3], [$is(), $sent(), $count('bitdefender_actions')], 'and once the computer is back, it is sent');
$pass();
$same(1, $sent(), 'once');

/* ── Not asked at all, and tried again ── */
foreach (['Bitdefender does not answer' => [static fn(object $g) => $g->down = true, static fn(object $g) => $g->down = false],
    'another change is under way' => [static fn(object $g) => $g->can = ['collect_logs' => 'in_progress'], static fn(object $g) => $g->can = []]] as $what => [$breaks, $mends]) {
    $collecting();
    $tell($breaks);
    $pass();
    $same([['collect', 'bitdefender_unavailable', false], 0, 0], [$is(), $sent(), $count('bitdefender_actions')], $what);
    $tell($mends);
    $pass();
    $same([['collect', '', false], 1], [$is(), $sent()], "$what: later it is sent");
}
$collecting();
$tell(static fn(object $g) => $g->during = bd_agent_test_moves(1, 2));
$pass();
$same([['collect', 'bitdefender_unavailable', false], 0, 0], [$is(), $sent(), $count('bitdefender_actions')], 'the list is refreshed while Bitdefender answers: nothing is sent');
$pass();
$same([1, $ref(2)], [$sent(), $one('SELECT target_ref FROM bitdefender_actions')], 'the next time it is asked for the record it is now');
bd_agent_test_records($pdo, '8west', $gateway, 1, [1 => 10, 3 => 13]);
$collecting();
$tell(static fn(object $g) => $g->during = ["UPDATE agents SET client_id=2, tenant_id=2 WHERE id=10"]);
$pass();
$same([0, 0], [$sent(), $count('bitdefender_actions')], 'another client has the computer by now: nothing is sent');
$pdo->exec('UPDATE agents SET client_id=1, tenant_id=1 WHERE id=10');
$collecting();
bd_agent_test_records($pdo, '8west', $gateway, 1, [3 => 13]);
for ($i = 0; $i < 20; $i++) $pass();
$same([['failed', 'bitdefender_unavailable', true], 0], [$is(), $sent()], 'a computer without a record ends some time');
bd_agent_test_records($pdo, '8west', $gateway, 1, [1 => 10, 3 => 13]);

/* ── Whoever asked may not any more ── */
foreach (["role='tech'", 'is_active=0'] as $change) {
    $collecting();
    $pdo->exec("UPDATE users SET $change WHERE id=1");
    $pass();
    $same([['failed', 'not_admin', true], 0], [$is(), $sent()], "$change: it ends and nothing is sent");
}
$collecting();
$tell(static fn(object $g) => $g->during = ["UPDATE users SET role='tech' WHERE id=1"]);
$pass();
$same([0, 0], [$sent(), $count('bitdefender_actions')], 'also when that happens while Bitdefender answers');
$clear();

/* ── An uninstall ── */
/** An uninstall Bitdefender has taken. */
$uninstalled = static function (int $agent = 10, int $record = 1, ?array $user = null) use ($pdo, $gateway, $admin, $ref, $tell): int {
    $row = mp_bd_action_ask($pdo, '8west', $gateway, $user ?? $admin, ['kind' => 'uninstall', 'client' => ['id' => 1, 'suite_customer_id' => bd_agent_test_customer(1)], 'agent_id' => $agent, 'subject' => "PC-$agent",
        'target_ref' => $ref($record), 'request' => ['computer_name' => "PC-$agent"]])['row'];
    ft_same('running', $row['state'], 'fixture: the uninstall is under way');
    return (int)$row['id'];
};
$id = $uninstalled();
$pdo->exec("UPDATE bitdefender_actions SET state='sending'");
$same([0, null], [mp_bd_uninstall_follow($pdo)['begun'], $work('removal')], 'while it is being sent nothing begins');
$pdo->exec("UPDATE bitdefender_actions SET state='running'");
$run = $pass();
$same([1, $id, 1, 'check'], [$run['begun'], (int)$work('removal')['action_id'], (int)$work('removal')['requested_by'], $work('removal')['step']], 'once it is sent our Agent looks: Bitdefender may never confirm it');
$same(1, $count('jobs', "job_type='powershell'"), 'with one job');
$answer('{"v":1,"ok":true,"installed":true}', 'removal');
$pass();
$same(['check', 'still_installed', false], $is('removal'), 'still there: it looks again');
$pass();
$answer('{"v":1,"ok":true,"installed":false}', 'removal');
$pass();
$same([['removed', '', true], 'running'], [$is('removal'), $one('SELECT state FROM bitdefender_actions')], 'gone, whatever Bitdefender says');
$same([0, 1, 1], [$pass()['begun'], $count('bitdefender_agent_work'), $sent()], 'it is checked once, and the uninstall was sent once');
// The background job stood still. What counts is when the computer answered.
$clear();
$uninstalled();
$pass();
$answer('{"v":1,"ok":true,"installed":false}', 'removal');
$pdo->exec("UPDATE jobs SET finished_at='2026-12-20 09:00:00'");
$pass();
$same(['removed', '2026-12-20 09:00:00'], [$work('removal')['step'], $work('removal')['ended_at']], 'gone at the time the computer said so');

foreach (['refused', 'failed'] as $state) {
    $clear();
    $uninstalled();
    $pass();
    $pdo->exec("UPDATE bitdefender_actions SET state='$state', settled_at=UTC_TIMESTAMP(), open_key=NULL");
    $pass();
    $same(['not_confirmed', 'not_uninstalled', true], $is('removal'), "$state after all: there is nothing to look for");
}
$clear();
$uninstalled();
$pdo->exec("UPDATE bitdefender_actions SET state='unknown', reason='not_confirmed', settled_at=UTC_TIMESTAMP(), open_key=NULL");
$same([1, 'check'], [$pass()['begun'], $work('removal')['step']], 'one that Bitdefender never confirmed is looked after too');

/* ── A check that can not begin ── */
foreach (['not_admin' => "UPDATE users SET role='tech' WHERE id=1", 'not_supported' => "UPDATE agents SET capabilities_json='[]' WHERE id=10", 'computer_moved' => 'UPDATE agents SET is_archived=1 WHERE id=10',
    'moved to another client' => 'UPDATE agents SET client_id=9 WHERE id=10'] as $reason => $change) {
    $clear();
    $uninstalled();
    $tell(static fn(object $g) => bd_agent_test_ends($g, 'succeeded'));
    $pdo->exec($change);
    $same([0, 1], [($run = $pass())['begun'], $run['refused']], "$reason: it can not begin");
    $same(['not_confirmed', $reason === 'moved to another client' ? 'computer_moved' : $reason, true],
        [$one('SELECT step FROM bitdefender_agent_work'), $one('SELECT reason FROM bitdefender_agent_work'), $one('SELECT ended_at FROM bitdefender_agent_work') !== null], 'that is written down');
    $same([0, 0, 1, 0], [($run = $pass())['begun'], $run['refused'], $count('bitdefender_agent_work'), $count('jobs')], 'and not tried again');
    $pdo->exec("UPDATE agents SET is_archived=0, client_id=1, capabilities_json='[\"powershell_jobs\",\"file_transfer\"]' WHERE id=10");
}
$clear();
$uninstalled();
$pdo->exec("UPDATE bitdefender_actions SET state='failed', settled_at=UTC_TIMESTAMP()");
$same([0, 0], [mp_bd_uninstall_follow($pdo)['begun'], $count('bitdefender_agent_work')], 'an uninstall that failed is not followed');
$pdo->exec("UPDATE bitdefender_actions SET state='done', created_at=UTC_TIMESTAMP() - INTERVAL 31 DAY");
$same([0, 0], [mp_bd_uninstall_follow($pdo)['begun'], $count('bitdefender_agent_work')], 'nor an old one');

// The computer goes to another client between the look at the list and the moment the check begins.
$clear();
$uninstalled(13, 3);
$uninstalled(10, 1);
$pdo->exec("UPDATE bitdefender_actions SET state='running'");
$pdo->exec('CREATE TRIGGER moves AFTER INSERT ON bitdefender_agent_work FOR EACH ROW UPDATE agents SET client_id=9 WHERE id=13');
$same([1, 1], [($run = mp_bd_uninstall_follow($pdo))['begun'], $run['refused']], 'one begins, and then the other computer is not that client\'s any more');
$pdo->exec('DROP TRIGGER moves');
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=13');
$same(['not_confirmed', 'computer_moved', '1'], array_values(li_test_row($pdo, 'SELECT step, reason, CONCAT(client_id) FROM bitdefender_agent_work WHERE agent_id=13', [])), 'no check for the new client');

/* ── One bad row, and an earlier check that is still open ── */
$clear();
$uninstalled(10, 1);
$tell(static fn(object $g) => bd_agent_test_ends($g, 'succeeded'));
$uninstalled(13, 3);
$tell(static fn(object $g) => bd_agent_test_ends($g, 'succeeded'));
$pdo->exec("UPDATE bitdefender_actions SET state='done', settled_at=UTC_TIMESTAMP()");
$pdo->exec("CREATE TRIGGER broken BEFORE INSERT ON bitdefender_agent_work FOR EACH ROW IF NEW.agent_id=13 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='private'; END IF");
$log = ini_set('error_log', "$app/quiet.log");
$same(['begun' => 1, 'refused' => 0, 'failed' => 1], mp_bd_uninstall_follow($pdo), 'one that breaks does not keep the other waiting');
ini_set('error_log', (string)$log);
$same([true, false], [str_contains(file_get_contents("$app/quiet.log"), 'could not begin'), str_contains(file_get_contents("$app/quiet.log"), 'private')], 'and the log says so, without details');
$pdo->exec('DROP TRIGGER broken');
$same(1, mp_bd_uninstall_follow($pdo)['begun'], 'the next run begins it');
$open = (int)$work('removal')['id'];
$pdo->exec('UPDATE bitdefender_actions SET agent_id=10');
$same([['begun' => 0, 'refused' => 0, 'failed' => 0], $open], [mp_bd_uninstall_follow($pdo), (int)$work('removal')['id']], 'while an earlier check of the same computer is open, the next one waits');

$pdo->exec('DELETE FROM bitdefender_agent_work');
$last = (int)$one('SELECT MAX(id) FROM bitdefender_actions');
$same([1, $last, 0], [mp_bd_uninstall_follow($pdo)['begun'], (int)$work('removal')['action_id'], (static function () use ($pdo): int { $pdo->exec("UPDATE bitdefender_agent_work SET ended_at=UTC_TIMESTAMP(), open_key=NULL"); return mp_bd_uninstall_follow($pdo)['begun']; })()],
    'only the last uninstall of a computer is checked, never an earlier one after it');
$pdo->exec('DELETE FROM bitdefender_agent_work');
$same(['begun' => 0, 'refused' => 0, 'failed' => 0], mp_bd_uninstall_follow($pdo, hrtime(true)), 'without time left it begins nothing');
// Someone holds the tenant: it waits a few seconds and not most of a minute.
$other = new PDO('mysql:host=' . getenv('MILEPOST_TEST_DB_HOST') . ';port=' . (getenv('MILEPOST_TEST_DB_PORT') ?: 3306) . ';charset=utf8mb4;dbname=' . $one('SELECT DATABASE()'),
    getenv('MILEPOST_TEST_DB_USER'), (string)getenv('MILEPOST_TEST_DB_PASS'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$other->beginTransaction();
$other->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
$log = ini_set('error_log', "$app/quiet.log");
$began = hrtime(true);
$held = mp_bd_uninstall_follow($pdo);
ini_set('error_log', (string)$log);
$other->rollBack();
$same([0, 1, true], [$held['begun'], $held['failed'], hrtime(true) - $began < 15 * 1_000_000_000], 'a lock does not hold the background job up');

/* ── Two tenants ── */
$clear();
$uninstalled();
$tell(static fn(object $g) => bd_agent_test_ends($g, 'succeeded'));
$pdo->exec("UPDATE bitdefender_actions SET state='done', settled_at=UTC_TIMESTAMP()");
bd_agent_test_as(2, static function () use ($pdo, $pass, $same, $count): void {
    $same([0, 0], [$pass('two')['begun'], $count('bitdefender_agent_work')], "another tenant's run leaves it alone");
});
$pass();
$same([1, 1], [$count('bitdefender_agent_work', 'tenant_id=1'), $count('bitdefender_agent_work')], 'its own does not');
$clear();
$bo = ['id' => 2, 'username' => 'two', 'full_name' => 'Bo Lind', 'role' => 'admin'];
bd_agent_test_as(2, static function () use ($pdo, $gateway, $bo, $pass, $same, $sent): void {
    bd_agent_test_records($pdo, 'two', $gateway, 2, [5 => 20]);
    ft_same(true, mp_bd_agent_work_start($pdo, $bo, ['id' => 20], 'logs')['ok'], 'a collection of the other tenant');
    $pass('two');
    bd_agent_test_answers($pdo, mp_bd_agent_work_latest($pdo, 20, 'logs'), '{"v":1,"ok":true,"free":9000000000}');
});
$pass();
$same([0, 0], [$sent(), $count('bitdefender_actions')], 'the first tenant asks nothing for it');
bd_agent_test_as(2, static fn(): array => $pass('two'));
$same([1, '2', '2', bd_agent_test_customer(2)], [$sent(), (string)$one('SELECT tenant_id FROM bitdefender_actions'), (string)$one('SELECT requested_by FROM bitdefender_actions'), $one('SELECT customer_id FROM bitdefender_actions')], 'its own run does');

/* ── The job itself, as one process ── */
$collecting();
$settings = require "$app/config/config.php";
$settings['security_gateway']['tenant_slugs'] = $settings['security_gateway']['customer_tenant_slugs'] = ['8west'];
core_test_put("$app/config/config.php", '<?php return ' . var_export($settings, true) . ';');
core_test_put("$app/cron/bitdefender_status_refresh.php", file_get_contents(__DIR__ . '/../cron/bitdefender_status_refresh.php'));
$job = static function () use ($app, $pdo): array {
    bd_agent_test_due($pdo);
    $process = proc_open([PHP_BINARY, '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', "error_log=$app/job.log", '-d', "auto_prepend_file=$app/fake_gateway.php", "$app/cron/bitdefender_status_refresh.php"],
        [['file', '/dev/null', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
    [$out, $err] = [stream_get_contents($pipes[1]), stream_get_contents($pipes[2])];
    return [proc_close($process), $out . $err . @file_get_contents("$app/job.log")];
};
[$exit, $said] = $job();
$same([0, ['collect', '', false], 1], [$exit, $is(), $sent()], "the job asks for the logs: $said");
$job();
$same(1, $sent(), 'once');
$uninstall = $uninstalled(13, 3);
$tell(static fn(object $g) => bd_agent_test_ends($g, 'succeeded'));
[$exit, $said] = $job();
$same([0, $uninstall, true], [$exit, (int)$work('removal', 13)['action_id'], str_contains($said, ' checks_begun=1')], "and begins the check after an uninstall, and says so: $said");
$same(['collect_logs', 'uninstall'], array_map(static fn(array $sent): string => $sent['act']['action'], $gate()->sent), 'it sent nothing itself but the logs');
echo "PASS bitdefender agent follow ($checks checks)\n";
