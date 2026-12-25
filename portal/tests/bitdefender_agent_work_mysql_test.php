<?php
/** Our own Agent's part of a change at Bitdefender: one job, one transfer and one question at a time, and it waits for a computer that is off. */
declare(strict_types=1);
if (($argv[1] ?? '') === '--step') {
    // A second page or the background job, in a process of its own.
    [, , $app, $id, $now, $asked] = $argv;
    require_once "$app/lib/bootstrap.php";
    require_once "$app/lib/bitdefender_agent_work.php";
    tenant_bind(1);
    $row = mp_bd_agent_work_step(db(), ['id' => (int)$id], static function (array $row) use ($asked): array {
        file_put_contents($asked, 'x', FILE_APPEND);
        usleep(400000);
        return ['id' => 77, 'state' => 'running', 'reason' => '', 'settled_at' => null];
    }, (int)$now);
    exit($row['step'] . "\n");
}
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$store = core_test_root() . '/store';
mkdir($store, 0700);
[$pdo, $app] = computer_test_portal([], ['file_transfer' => ['storage_dir' => $store]]);
mkdir("$app/public");
$pdo->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$pdo->exec("ALTER TABLE agents ADD isolated TINYINT NOT NULL DEFAULT 0");
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_agent_work.php";
tenant_bind(1);
ft_same(null, mp_bd_agent_work_latest($pdo, 1, 'logs'), 'before the migration there is nothing');
ft_same(['moved' => 0, 'ended' => 0, 'failed' => 0, 'left' => 0], mp_bd_agent_work_pass($pdo, static fn() => null, PHP_INT_MAX), 'and nothing to do');
foreach (['2026-12-10_file_transfers.sql', '2026-12-24_bitdefender_actions.sql', '2026-12-24_bitdefender_agent_work.sql', '2026-12-24_bitdefender_agent_work.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec("UPDATE agents SET capabilities_json='[\"powershell_jobs\",\"file_transfer\"]'");

$admin = ['id' => 1];
$agent = ['id' => 1];
$now = time();
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);
$seen = static function (bool $on = true) use ($pdo, &$now): void { $pdo->prepare('UPDATE agents SET last_seen_at=? WHERE id=1')->execute([gmdate('Y-m-d H:i:s', $on ? $now : $now - 86400)]); };
/** Time goes by. The computer is on, unless it is said that it is off. */
$later = static function (int $seconds, bool $on = true) use (&$now, $seen): void { $now += $seconds; $seen($on); };
$action = ['id' => 77, 'state' => 'running', 'reason' => '', 'settled_at' => null];
$asked = [];
$collect = static function (array $row) use (&$action, &$asked): ?array { $asked[] = $row['action_id']; return $action; };
$step = static function (array $row) use ($pdo, $collect, &$now): array { return mp_bd_agent_work_step($pdo, $row, $collect, $now); };
$jobs = static fn(): int => (int)$one("SELECT COUNT(*) FROM jobs WHERE job_type='powershell'");
$transfers = static fn(): int => (int)$one('SELECT COUNT(*) FROM file_transfers');
/** The Agent's answer to the job a row waits for. */
$answer = static function (array $row, string $output, ?int $exit = 0, string $status = 'done', bool $picked = true) use ($pdo): void {
    $pdo->prepare('UPDATE jobs SET status=?, exit_code=?, output=?, picked_at=IF(?, UTC_TIMESTAMP(), NULL) WHERE id=?')->execute([$status, $exit, $output, (int)$picked, $row['job_id']]);
};
$fetched = static function (array $row, string $state = 'ready', ?string $reason = null) use ($pdo): void {
    $pdo->prepare('UPDATE file_transfers SET state=?, reason_code=? WHERE id=?')->execute([$state, $reason, $row['transfer_id']]);
    $pdo->prepare("UPDATE jobs SET status='done' WHERE id=(SELECT job_id FROM file_transfers WHERE id=?)")->execute([$row['transfer_id']]);
};
$clear = static function () use ($pdo, &$action, &$asked, &$now, $seen): void {
    foreach (['bitdefender_agent_work', 'file_transfers', 'jobs'] as $table) $pdo->exec("DELETE FROM $table");
    $pdo->exec("UPDATE users SET role='admin' WHERE id=1");
    $action = ['id' => 77, 'state' => 'running', 'reason' => '', 'settled_at' => null];
    $asked = [];
    $now = time();
    $seen();
};
/** It begins by the real clock, which may have moved on. */
$start = static function (array $user, array $agent, string $kind = 'logs', ?int $actionId = null) use ($pdo, &$now): array {
    $begun = mp_bd_agent_work_start($pdo, $user, $agent, $kind, $actionId);
    $now = max($now, time());
    return $begun;
};
$file = '{"v":1,"ok":true,"file":"ST_PC-1_2026.zip","bytes":123}';
/** A new collection, brought up to this step. */
$at = static function (string $goal) use ($start, $clear, $step, $answer, $later, $file, &$action, $admin, $agent): array {
    $clear();
    $row = $step($start($admin, $agent)['row']);
    if ($goal === 'prepare') return $row;
    $answer($row, '{"v":1,"ok":true,"free":9000000000}');
    $later(20);
    $row = $step($row);
    if ($goal === 'collect') return $row;
    $action = ['state' => 'done', 'settled_at' => gmdate('Y-m-d H:i:s')] + $action;
    $later(30);
    $row = $step($row);
    if ($goal === 'find') return $row;
    $answer($row, $file);
    $later(20);
    return $step($row);
};
$is = static fn(array $row): array => [$row['step'], $row['reason'], $row['ended_at'] !== null, $row['open_key'] !== null];

/* ── Who may, and for which computer ── */
ft_same('not_admin', $start(['id' => 3, 'role' => 'admin'], $agent)['reason'], 'the role comes from the database');
ft_same('not_admin', $start(['id' => 2], $agent)['reason'], 'nobody of another tenant');
ft_same('not_found', $start($admin, ['id' => 2])['reason'], "not another tenant's computer");
foreach (["os_name='Ubuntu'" => 'not_supported', "capabilities_json='[]'" => 'not_supported', 'is_archived=1' => 'not_found', "capabilities_json='[\"powershell_jobs\"]'" => 'agent_not_ready'] as $change => $reason) {
    $pdo->beginTransaction();
    $pdo->exec("UPDATE agents SET $change WHERE id=1");
    $got = $start($admin, $agent);
    ft_same([false, null], [$got['ok'], $got['row']], $change);
    if ($reason !== 'agent_not_ready') ft_same($reason, $got['reason'], $change);
    else ft_check(in_array($got['reason'], ['agent_not_ready', 'agent_too_old'], true), $change);
    $pdo->rollBack();
}
$CONFIG['file_transfer']['enabled'] = false;
ft_same('transfers_off', $start($admin, $agent)['reason'], 'nothing to fetch it with');
ft_same(true, $start($admin, $agent, 'removal')['ok'], 'which a check does not need');
unset($CONFIG['file_transfer']['enabled']);
ft_same(0, $jobs(), 'and nothing was sent');

/* ── From the folder to the file ── */
$clear();
$first = $start($admin, $agent);
$row = $first['row'];
ft_same([true, '', 'prepare', 'logs:1', 1], [$first['ok'], $first['reason'], $row['step'], $row['open_key'], (int)$row['requested_by']], 'started');
$second = $start($admin, $agent);
ft_same([false, 'busy', $row['id']], [$second['ok'], $second['reason'], $second['row']['id']], 'a second one is not, and gets the first');
$row = $step($row);
$job = li_test_row($pdo, 'SELECT * FROM jobs WHERE id=?', [$row['job_id']]);
ft_same(['powershell', 'queued', 'poll', 1, mp_bd_agent_script('prepare')], [$job['job_type'], $job['status'], $job['delivered_via'], (int)$job['created_by'], $job['payload']], 'one fixed script, for the admin');
ft_same($row, $step($row), 'not again before it is time');
$answer($row, '{"v":1,"ok":true,"free":9000000000}');
$later(20);
$row = $step($row);
ft_same([['collect', '', false, true], 77, [null]], [$is($row), (int)$row['action_id'], $asked], 'Bitdefender is asked at once, once');
$later(20);
$row = $step($row);
ft_same(['collect', [null, 77]], [$row['step'], $asked], 'then only how that one stands');
$action = ['state' => 'done', 'settled_at' => gmdate('Y-m-d H:i:s')] + $action;
$later(20);
$row = $step($row);
ft_same(['find', mp_bd_agent_script('find')], [$row['step'], $one('SELECT payload FROM jobs WHERE id=?', [$row['job_id']])], 'then the file is looked for');
$answer($row, $file);
$later(20);
$row = $step($row);
$transfer = li_test_row($pdo, 'SELECT * FROM file_transfers WHERE id=?', [$row['transfer_id']]);
ft_same(['fetch', 'ST_PC-1_2026.zip', 123], [$row['step'], $row['file_name'], (int)$row['file_bytes']], 'its name and size');
ft_same([1, 1, 'pull', MP_BD_LOG_FOLDER . '\ST_PC-1_2026.zip'], [(int)$transfer['agent_id'], (int)$transfer['requester_id'], $transfer['direction'], $transfer['remote_path']], 'the ordinary transfer, for the admin');
$fetched($row);
$later(20);
$row = $step($row);
ft_same(['clean', $transfer['id'], mp_bd_agent_script('delete', ['file' => 'ST_PC-1_2026.zip'])], [$row['step'], $row['transfer_id'], $one('SELECT payload FROM jobs WHERE id=?', [$row['job_id']])], 'then the copy goes');
$answer($row, '{"v":1,"ok":true,"deleted":true}');
$later(20);
$row = $step($row);
ft_same([['ready', '', true, false], $transfer['id'], 3, 1], [$is($row), $row['transfer_id'], $jobs(), $transfers()], 'ready: three jobs, one transfer');
ft_same($row, $step($row), 'and over');
ft_same($row, mp_bd_agent_work_latest($pdo, 1, 'logs'), 'the page finds it');
ft_same(true, $start($admin, $agent)['ok'], 'now another one may begin');
$written = $pdo->query("SELECT CONCAT(user_id, ' ', agent_id, ' ', SUBSTRING_INDEX(detail, ' ', -1)) FROM audit_log WHERE action='queue_job' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
ft_same(['1 1 bitdefender_step=prepare', '1 1 bitdefender_step=find', '1 1 bitdefender_step=clean'], $written, 'each script that was sent is written down, without the name of the file');

/* ── 1. Off, or off halfway: it waits and says so ── */
$clear();
$seen(false);
$row = $step($start($admin, $agent)['row']);
ft_same([['prepare', 'offline', false, true], 0], [$is($row), $jobs()], 'off: nothing is queued');
$later(3 * 86400, false);
$row = $step($row);
ft_same(['prepare', 'offline', false, true], $is($row), 'three days later still');
$later(61);
$row = $step($row);
ft_same([['prepare', '', false, true], 1], [$is($row), $jobs()], 'on again: now');
for ($n = 0; $n < 5; $n++) {
    $answer($row, '', null, 'expired', false);
    $later(30, false);
    $row = $step($row);
    ft_same([['prepare', 'offline', false, true], 0], [$is($row), (int)$row['tries']], 'off before it was picked up: not an attempt');
    $later(400);
    $row = $step($row);
    ft_check($row['job_id'] !== null, 'and queued again');
}
$row = $at('prepare');
$answer($row, '{"v":1,"ok":true,"free":9000000000}');
$later(20, false);
$row = $step($row);
ft_same([['collect', 'offline', false, true], []], [$is($row), $asked], 'off before Bitdefender was asked: it is not asked yet');
$row = $at('collect');
$later(3600, false);
ft_same(['collect', 'offline', false, true], $is($step($row)), 'off while Bitdefender works on it');
$row = $at('collect');
$action = ['state' => 'refused', 'reason' => 'computer_offline', 'settled_at' => gmdate('Y-m-d H:i:s')] + $action;
$later(30);
$row = $step($row);
ft_same([['collect', 'bitdefender_offline', false, true], null], [$is($row), $row['action_id']], 'off for Bitdefender: nothing was sent, so it may be asked again later');
$row = $at('find');
$answer($row, '{"v":1,"ok":true,"file":"ST_PC-1_2026.zip","bytes":123}');
$later(20, false);
$row = $step($row);
ft_same([['fetch', 'offline', false, true], 0], [$is($row), $transfers()], 'off before the file was fetched');
$later(86400, false);
$row = $step($row);
$later(61);
$row = $step($row);
ft_same([['fetch', '', false, true], 1], [$is($row), $transfers()], 'a day later it is fetched');
for ($n = 0; $n < 4; $n++) {
    $fetched($row, 'failed', 'stalled');
    $later(1800, false);
    $row = $step($row);
    ft_same([['fetch', 'offline', false, true], null], [$is($row), $row['transfer_id']], 'off halfway through the file');
    $later(61);
    $row = $step($row);
    ft_check($row['transfer_id'] !== null, 'begins again');
}
$clear();
$seen(false);
$row = $step($start($admin, $agent, 'removal')['row']);
ft_same([['check', 'offline', false, true], 0], [$is($row), $jobs()], 'off is never "removed"');
$later(8 * 86400, false);
ft_same(['not_confirmed', 'waited_too_long', true, false], $is($step($row)), 'after a week it is not confirmed');

/* ── 2. Two tabs, or a page and the background job, at once ── */
$clear();
$row = $start($admin, $agent)['row'];
$stale = $row;
$step($row);
$now += 5;
$step($stale);
ft_same(1, $jobs(), 'an old page makes no second job');
$both = static function (int $id) use ($app, &$now): string {
    $marks = core_test_root() . '/asked_' . bin2hex(random_bytes(4));
    file_put_contents($marks, '');
    $running = [];
    for ($n = 0; $n < 5; $n++) $running[] = [proc_open([PHP_BINARY, __FILE__, '--step', $app, (string)$id, (string)$now, $marks], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes), $pipes];
    foreach ($running as [$process, $pipes]) {
        $said = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        ft_same(0, proc_close($process), 'a process of its own: ' . $said);
    }
    return file_get_contents($marks);
};
$clear();
$both((int)$start($admin, $agent)['row']['id']);
ft_same(1, $jobs(), 'five at once: one job');
$row = $at('prepare');
$answer($row, '{"v":1,"ok":true,"free":9000000000}');
$later(20);
ft_same('x', $both((int)$row['id']), 'five at once: Bitdefender is asked once');
ft_same([77, 'collect'], [(int)mp_bd_agent_work_latest($pdo, 1, 'logs')['action_id'], mp_bd_agent_work_latest($pdo, 1, 'logs')['step']], 'and its answer is kept');
$row = $at('find');
$answer($row, $file);
$later(20);
$both((int)$row['id']);
ft_same(1, $transfers(), 'five at once: one transfer');
$row = $at('prepare');
$answer($row, '{"v":1,"ok":true,"free":9000000000}');
$later(20);
$inside = 0;
mp_bd_agent_work_step($pdo, $row, static function (array $row) use ($pdo, $collect, &$now, &$inside): ?array {
    $inside++;
    mp_bd_agent_work_step($pdo, $row, static function () use (&$inside): ?array { $inside++; return null; }, $now + 1);
    ft_same([true, true, false], [mp_bd_agent_work_attach($pdo, (int)$row['id'], 80), mp_bd_agent_work_attach($pdo, (int)$row['id'], 80), mp_bd_agent_work_attach($pdo, (int)$row['id'], 81)], 'one change belongs to it');
    return ['id' => 80, 'state' => 'running', 'reason' => '', 'settled_at' => null];
}, $now);
ft_same([1, 80], [$inside, (int)mp_bd_agent_work_latest($pdo, 1, 'logs')['action_id']], 'nobody else asks while it is asked');

/* ── 3. No admin any more ── */
foreach (["role='tech'", 'is_active=0'] as $change) {
    $row = $at('find');
    $answer($row, $file);
    $pdo->exec("UPDATE users SET $change WHERE id=1");
    $later(20);
    ft_same([['failed', 'not_admin', true, false], 0], [$is($step($row)), $transfers()], "$change: nothing is fetched");
    $pdo->exec("UPDATE users SET role='admin', is_active=1 WHERE id=1");
}
$row = $at('fetch');
$fetched($row, 'failed', 'requester_inactive');
$later(20);
ft_same(['failed', 'not_admin', true, false], $is($step($row)), 'also when the transfer noticed it first');
$clear();
$row = $step($start($admin, $agent, 'removal')['row']);
$pdo->exec("UPDATE users SET role='tech' WHERE id=1");
$later(400);
ft_same(['not_confirmed', 'not_admin', true, false], $is($step($row)), 'nor is anything else asked in their name');

/* ── 4. A log that can't be fetched ── */
$row = $at('find');
$answer($row, '{"v":1,"ok":true,"file":"big.zip","bytes":104857601}');
$later(20);
$row = $step($row);
ft_same([['too_big', '', true, false], 'big.zip', 104857601, 0], [$is($row), $row['file_name'], (int)$row['file_bytes'], $transfers()], 'over 100 MB: its name is kept for the path');
$row = $at('find');
$answer($row, '{"v":1,"ok":true,"file":"full.zip","bytes":104857600}');
$later(20);
ft_same('fetch', $step($row)['step'], 'exactly 100 MB is fetched');
$name = str_repeat('a', 200) . '.zip';
ft_same(false, ft_pull_path(MP_BD_LOG_FOLDER . '\\' . $name), 'a name that is too long to fetch');
$row = $at('find');
$answer($row, '{"v":1,"ok":true,"file":"' . $name . '","bytes":5}');
$later(20);
$row = $step($row);
ft_same([['failed', 'name_refused', true, false], $name, 0], [$is($row), $row['file_name'], $transfers()], 'is kept for the path, too');
foreach (['{"v":1,"ok":true,"file":"empty.zip","bytes":0}' => ['empty_file', 'empty.zip'], '{"v":1,"ok":false,"reason":"no_file"}' => ['no_file', null], '{"v":1,"ok":false,"reason":"file_busy"}' => ['file_busy', null]] as $output => [$reason, $name]) {
    $row = $at('find');
    for ($n = 1; $n <= 3; $n++) {
        $answer($row, $output);
        $later(130);
        $row = $step($row);
        if ($n === 3) break;
        ft_same(['find', $reason, false, true], $is($row), "$reason: looks again");
        $later(130);
        $row = $step($row);
    }
    ft_same([['failed', $reason, true, false], $name, 0], [$is($row), $row['file_name'], $transfers()], "$reason: ends after three looks");
}
foreach (['too_large' => ['too_big', ''], 'not_found' => ['failed', 'no_file'], 'is_a_link' => ['failed', 'file_refused'], 'cancelled' => ['failed', 'cancelled']] as $reason => $end) {
    $row = $at('fetch');
    $fetched($row, 'failed', $reason);
    $later(20);
    ft_same([...$end, true, false], $is($step($row)), "the transfer said $reason");
}

/* ── The computer or the store is busy ── */
$clear();
$other = mp_job_insert($pdo, 1, 1, 'powershell', 'Get-Date', ['status' => 'queued', 'delivered_via' => 'poll', 'execution' => ['kind' => 'operator', 'subject_id' => 1]]);
$row = $step($start($admin, $agent)['row']);
$busy = $row['reason'] === 'busy';
ft_check($busy || $row['job_id'] !== null, 'another command never makes it fail');
$pdo->prepare("UPDATE jobs SET status='done' WHERE id=?")->execute([$other]);
$block = static function () use ($pdo): void {
    for ($n = 0; $n < 4; $n++) $pdo->prepare("INSERT INTO file_transfers(tenant_id,direction,state,file_name,storage_name,expires_at) VALUES(1,'push','queued','x',?,UTC_TIMESTAMP()+INTERVAL 1 DAY)")->execute([bin2hex(random_bytes(16))]);
};
$free = static fn(): int|false => $pdo->exec("DELETE FROM file_transfers WHERE direction='push'");
foreach (['four transfers (429)' => [$block, $free], 'one of this computer (409)' => [static fn() => $pdo->prepare("INSERT INTO file_transfers(tenant_id,agent_id,direction,state,file_name,storage_name,expires_at)
    VALUES(1,1,'push','queued','x',?,UTC_TIMESTAMP()+INTERVAL 1 DAY)")->execute([bin2hex(random_bytes(16))]), $free]] as $what => [$block, $free]) {
    foreach ([true, false] as $clears) {
        $row = $at('find');
        $answer($row, $file);
        $block();
        $before = $transfers();
        $later(20);
        $row = $step($row);
        for ($n = 0; $n < 28; $n++) {
            ft_same([['fetch', 'transfer_busy', false, true], $before], [$is($row), $transfers()], "$what: waits, and leaves nothing behind");
            $later(61);
            $row = $step($row);
        }
        if ($clears) $free();
        $later(180);
        $row = $step($row);
        ft_same($clears ? ['fetch', '', false, true] : ['failed', 'transfer_busy', true, false], $is($row), $clears ? "$what: then it is fetched" : "$what: for half an hour");
    }
}

/* ── A job without an answer, or with somebody else's ── */
$row = $at('prepare');
for ($n = 1; $n <= 3; $n++) {
    $answer($row, '', null, 'expired');
    $later(130);
    $row = $step($row);
    if ($n < 3) {
        ft_same([['prepare', 'no_answer', false, true], $n], [$is($row), (int)$row['tries']], "attempt $n");
        $later(130);
        $row = $step($row);
        ft_same($n + 1, $jobs(), 'is made again');
    }
}
ft_same([['failed', 'no_answer', true, false], 3], [$is($row), $jobs()], 'twice, not more');
foreach (["payload=CONCAT(payload,' ')", 'created_by=3', "job_type='cmd'"] as $change) {
    $clear();
    $row = $step($start($admin, $agent, 'removal')['row']);
    $answer($row, '{"v":1,"ok":true,"installed":false}');
    $pdo->prepare("UPDATE jobs SET $change WHERE id=?")->execute([$row['job_id']]);
    $later(20);
    ft_same(['check', 'no_answer', false, true], $is($step($row)), "not our job ($change): not our answer");
}
foreach (['folder_link', 'folder_rights'] as $reason) {
    $row = $at('prepare');
    $answer($row, '{"v":1,"ok":false,"reason":"' . $reason . '"}');
    $later(20);
    ft_same([['failed', $reason, true, false], []], [$is($step($row)), $asked], "$reason: Bitdefender is not asked");
}
$row = $at('prepare');
$answer($row, '{"v":1,"ok":true,"free":1000}');
$later(20);
ft_same(['failed', 'low_space', true, false], $is($step($row)), 'no room for logs');
$row = $at('fetch');
$fetched($row);
$later(20);
$row = $step($row);
for ($n = 0; $n < 3; $n++) {
    $answer($row, '{"v":1,"ok":false,"reason":"file_busy"}');
    $later(130);
    $row = $step($row);
    ft_check($row['transfer_id'] !== null, 'the file is still there to download');
    if ($n < 2) { $later(130); $row = $step($row); }
}
ft_same(['ready', 'copy_left', true, false], $is($row), "ready, even if the copy couldn't be deleted");

/* ── What Bitdefender says ── */
foreach ([['refused', 'refused_other', 'collect_refused'], ['failed', 'x', 'collect_failed'], ['unknown', '', 'collect_unknown']] as [$state, $why, $reason]) {
    $row = $at('collect');
    $action = ['state' => $state, 'reason' => $why, 'settled_at' => gmdate('Y-m-d H:i:s')] + $action;
    $later(30);
    ft_same(['failed', $reason, true, false], $is($step($row)), "Bitdefender: $state");
}
foreach (['sending', 'running', 'accepted', 'working', 'unknown'] as $state) {
    $row = $at('collect');
    $action = ['state' => $state] + $action;
    $later(30);
    ft_same(['collect', '', false, true], $is($step($row)), "$state is not the end");
}
$row = $at('prepare');
$answer($row, '{"v":1,"ok":true,"free":9000000000}');
$action = null;
$later(20);
$row = $step($row);
for ($n = 1; $n < 15; $n++) {
    ft_same(['collect', 'bitdefender_unavailable', false, true], $is($row), 'could not be asked');
    $later(121);
    $row = $step($row);
}
ft_same([['failed', 'bitdefender_unavailable', true, false], 15], [$is($row), count($asked)], 'for half an hour');
$row = $at('collect');
$later(30);
$row = mp_bd_agent_work_step($pdo, $row, static fn() => throw new RuntimeException('secret'), $now);
ft_same([['collect', 'bitdefender_unavailable', false, true], 77], [$is($row), (int)$row['action_id']], 'one that was asked for is followed, whatever happens');

/* ── Gone from the computer ── */
$clear();
$row = $step($start($admin, $agent, 'removal', 12)['row']);
ft_same([12, mp_bd_agent_script('removal')], [(int)$row['action_id'], $one('SELECT payload FROM jobs WHERE id=?', [$row['job_id']])], 'the check of one uninstall');
$born = strtotime($row['created_at'] . ' UTC');
$looks = [];
for ($n = 0; $n < 16; $n++) {
    $answer($row, $n === 3 ? '{"v":1,"ok":false,"reason":"unreadable"}' : '{"v":1,"ok":true,"installed":true}');
    $later(10);
    $row = $step($row);
    ft_same(['check', $n === 3 ? 'unreadable' : 'still_installed', false, true], $is($row), 'still there, or not known');
    $looks[] = strtotime($row['next_at'] . ' UTC') - $now;
    $now = strtotime($row['next_at'] . ' UTC');
    $seen();
    $row = $step($row);
}
ft_check($looks[0] === 300 && $looks[10] === 300 && end($looks) === 3600, 'every 5 minutes, then every hour');
$answer($row, '{"v":1,"ok":true,"installed":false}');
$later(20);
ft_same(['removed', '', true, false], $is($step($row)), 'gone');

/* ── Moved, and the other tenant ── */
$row = $at('find');
$pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(5,1,'Five')");
$pdo->exec('UPDATE agents SET client_id=5 WHERE id=1');
$answer($row, $file);
$later(20);
ft_same([['failed', 'computer_moved', true, false], 0], [$is($step($row)), $transfers()], 'the computer belongs to another client now');
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=1');
$row = $at('find');
$answer($row, $file);
$later(20);
tenant_unbind();
tenant_bind(2);
ft_same(null, mp_bd_agent_work_latest($pdo, 1, 'logs'), 'the other tenant sees nothing');
ft_same([$row, false, 0], [$step($row), mp_bd_agent_work_attach($pdo, (int)$row['id'], 5), mp_bd_agent_work_pass($pdo, $collect, PHP_INT_MAX, $now)['moved']], 'and moves nothing');
tenant_unbind();
tenant_bind(1);
ft_same([$row, 0], [mp_bd_agent_work_latest($pdo, 1, 'logs'), $transfers()], 'it is as it was');

/* ── The background job ── */
ft_same(['moved' => 0, 'ended' => 0, 'failed' => 0, 'left' => 1], mp_bd_agent_work_pass($pdo, $collect, 0, $now), 'no time left');
ft_same(['moved' => 1, 'ended' => 0, 'failed' => 0, 'left' => 0], mp_bd_agent_work_pass($pdo, $collect, PHP_INT_MAX, $now), 'one step on');
ft_same(['moved' => 0, 'ended' => 0, 'failed' => 0, 'left' => 0], mp_bd_agent_work_pass($pdo, $collect, PHP_INT_MAX, $now), 'and not again at once');
echo "bitdefender_agent_work_mysql_test: OK\n";
