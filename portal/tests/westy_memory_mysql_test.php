<?php
/**
 * The memory test on MySQL: the real driver, approval, job queue and follow-up. The AI, the computer and the mail server are synthetic.
 * Nothing leaves without a person's approval, one computer has one test, and every way it can end is said on the case once.
 */
declare(strict_types=1);
define('WESTY_S3_TEST_BOOTSTRAP', true);
define('WESTY_CASE_LOG_RESET_TEST', true);
require __DIR__ . '/westy_s1_mysql_test.php';
require_once $root . '/lib/westy_memory_follow.php';
require_once $root . '/lib/westy_case_log.php';
set_exception_handler(static function (Throwable $e) use ($p): void {
    if ($p->inTransaction()) $p->rollBack();
    foreach (['SELECT id,status,problem FROM westy_diag_sessions ORDER BY id DESC LIMIT 1', 'SELECT id,seq,class,decision,LEFT(explanation,60) e,LEFT(script,60) s,job_id FROM westy_diag_probes ORDER BY id DESC LIMIT 2', 'SELECT action,detail FROM audit_log ORDER BY id DESC LIMIT 6', 'SELECT * FROM westy_memory_tests ORDER BY id DESC LIMIT 1'] as $sql)
        try { echo json_encode($p->query($sql)->fetchAll(PDO::FETCH_ASSOC)), "\n"; } catch (PDOException) {}
    echo 'FAIL ', $e::class, ': ', $e->getMessage(), ' (', basename($e->getFile()), ':', $e->getLine(), ")\n"; exit(1); });
$p->exec('ALTER TABLE users ADD email VARCHAR(190)');
$p->exec('CREATE TABLE IF NOT EXISTS agent_metrics_latest (agent_id INT PRIMARY KEY, uptime_secs BIGINT, sampled_at DATETIME)');
$GLOBALS['CONFIG']['alerts'] = ['email_to' => ['alerts@example.invalid']];
$GLOBALS['CONFIG']['base_url'] = 'https://portal.example.invalid';

$one = static fn(string $sql, array $args = []): mixed => (static function () use ($p, $sql, $args) { $st = $p->prepare($sql); $st->execute($args); return $st->fetchColumn(); })();
$row = static fn(): array => $p->query('SELECT * FROM westy_memory_tests ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
$jobs = static fn(string $which): int => (int)$one('SELECT COUNT(*) FROM jobs WHERE payload=?', [westy_memory_script($which)]);
$script = westy_memory_script('schedule');
$ask = '[{"check":"memory_test"}]';

/* Before the migration */
check(westy_memory_state($p, 3) === null && westy_memory_open($p, 3) === null && westy_memory_public($p, 1) === null && westy_memory_tick($p) === ['moved' => 0, 'errors' => 0], 'without the table nothing is offered and nothing breaks');
$p->exec('ALTER TABLE clients ADD UNIQUE KEY uq_test_client_tenant (tenant_id, id), ADD UNIQUE KEY uq_test_tenant_client (id, tenant_id)');
mp_test_execute_sql_file($p, mp_test_migration('2026-11-19_client_autonomy.sql'));
$migration = mp_test_migration('2026-12-28_westy_memory_tests.sql');
mp_test_execute_sql_file($p, $migration);
mp_test_execute_sql_file($p, $migration);
check(westy_memory_state($p, 3) === '', 'the migration runs twice, and then the test is offered');

$reset = static function () use ($p, $resetS1): void {
    $p->exec('DELETE FROM westy_memory_tests');
    $p->exec('DELETE FROM audit_log');
    $resetS1();
    $p->exec("UPDATE users SET westy_permission='auto', email=CONCAT('person',id,'@example.invalid') WHERE id IN (1,2)");
    $p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP(), is_archived=0, client_id=1 WHERE id=3');
    $p->exec('DELETE FROM agent_metrics_latest WHERE agent_id=3');
};
/** What the computer says to the job that is out now. $output null: it never picked it up. */
$reply = static function (?array $said, string $which) use ($p, $row, $finish, &$claim): void {
    $id = (int)$row()['job_id'];
    check($id > 0 && $p->query("SELECT payload FROM jobs WHERE id=$id")->fetchColumn() === westy_memory_script($which), "the computer gets the script: $which");
    $output = $said === [] ? 'no answer' : json_encode(($said ?? []) + ['check' => "memory_test_$which", 'now_utc' => gmdate('Y-m-d H:i:s'), 'booted' => '2026-12-01 08:00:00', 'not_read' => [], 'left_out' => (object)[]]);
    if ($said === null) { $p->exec("UPDATE jobs SET status='expired', finished_at=UTC_TIMESTAMP() WHERE id=$id"); }
    elseif ($which === 'schedule') { $finish(3, $claim(), 0, null, $output); }
    else {
        $p->prepare("UPDATE jobs SET status='done', exit_code=0, picked_at=UTC_TIMESTAMP(), finished_at=UTC_TIMESTAMP(), output=? WHERE id=?")->execute([$output, $id]);
    }
    if ($said === null) $p->exec("UPDATE repair_executions SET refused_at=UTC_TIMESTAMP() WHERE job_id=$id");
};
$mails = [];
$mail = static function (array $to, string $subject, string $body, ?string &$error) use (&$mails): bool { $mails[] = [$to, $subject, $body]; return true; };
$now = time();
$tick = static function (int $later = 0) use ($p, $mail, &$now): array {
    $p->exec("UPDATE agents SET last_seen_at='" . westy_memory_time($now + $later) . "' WHERE id=3");
    return westy_memory_tick($p, $now + $later, $mail);
};
$claim = static function () use ($system): array {
    $got = $system(3, 'terminal_poll', ['runtime' => ENDPOINT_TERMINAL_RUNTIME, 'tty_supported' => false])['terminal'] ?? null;
    check(is_array($got), 'the computer gets a command of the case');
    return $got;
};
$facts = static fn(): string => json_encode(['schema' => 1, 'stage' => 'assess', 'observed_at' => gmdate('c'), 'os' => ['name' => 'Windows 11 Pro', 'build' => 26200, 'product_type' => 1, 'last_boot' => gmdate('c', time() - 3600)],
    'hardware' => ['memory_bytes' => 17179869184, 'system_disk_bytes' => 512000000000, 'system_disk_free_bytes' => 100000000000, 'tpm_version' => '2.0', 'secure_boot_enabled' => true, 'disks' => []],
    'interactive_user_present' => false, 'reboot_pending' => false, 'update_scan' => ['state' => 'complete', 'installer_busy' => false, 'total' => 0, 'remaining' => 0, 'updates' => []]]);
/** Westy asks in a queue case, a person approves, and the job is out. */
$approved = static function (string $power = 'no') use ($p, $reset, $startS1, $propose, $ask, $script, $finish, $claim, $facts, &$now): array {
    $reset();
    // An automatic case first reads the state of the computer. Then the AI asks for the memory test, and a second one reviews it.
    $GLOBALS['queue_provider_reply'] = ['ok' => true, 'data' => ['decision' => 'ordinary', 'reason' => 'Synthetic review', 'what_it_does' => 'Reads state', 'can_restart_or_sign_out' => 'no', 'power_reason' => 'none']];
    $queue = $startS1();
    westy_queue_tick($p);
    $finish(3, $claim(), 0, null, $facts());
    $propose($ask, 'ordinary', null, $power);
    westy_queue_tick($p);
    $sid = (int)queue_item($queue)['session_id'];
    $probe = westy_diag_probe_pending($p, $sid);
    check($probe !== null && $probe['script'] === $script && $probe['class'] === 'mutating' && $probe['explanation'] === WESTY_MEMORY_CARD, 'at the highest level a person is still asked, in our words');
    check((int)$p->query('SELECT COUNT(*) FROM westy_memory_tests')->fetchColumn() === 0 && (int)$p->query('SELECT COUNT(*) FROM jobs WHERE payload LIKE ' . $p->quote('%memory_test_schedule%'))->fetchColumn() === 0, 'and nothing is sent before');
    s0_fixture_approve_pending($p, $sid);
    $now = time();
    return [$queue, $sid];
};
$scheduled = static function () use ($approved, $reply, $tick, $row): array {
    $case = $approved();
    $reply(['result' => 'scheduled'], 'schedule');
    $tick();
    check($row()['step'] === 'waiting' && $row()['set_at'] !== null && strtotime($row()['cancel_at']) - strtotime($row()['looked_at']) === 604800, 'scheduled: it waits for a restart, 7 days');
    return $case;
};

/* Who may let it out */
[$queue, $sid] = $approved();
$r = $row();
check($r['step'] === 'sending' && (int)$r['approved_by'] === 1 && (int)$r['agent_id'] === 3 && (int)$r['session_id'] === $sid && $r['case_id'] !== null && $r['open_key'] === '3', 'the row is saved with its job');
check($one('SELECT impact FROM westy_queue_approvals WHERE session_id=? ORDER BY id DESC LIMIT 1', [$sid]) === WESTY_MEMORY_CARD, 'the alert queue shows the same words');
check(westy_memory_open($p, 3) !== null && str_contains((string)westy_memory_state($p, 3), 'do not ask for another one'), 'Westy is told that there is one');
$reset();
$session = westy_diag_session_create($p, 1, 1, 3, 'Synthetic memory case', 'auto');
foreach (['auto', 'pending', 'denied'] as $decision) {
    $probe = westy_diag_probe_add($p, $session, (int)$one('SELECT COALESCE(MAX(seq),0)+1 FROM westy_diag_probes WHERE session_id=?', [$session]), 'Synthetic', 'Synthetic', $script, 'mutating', $decision === 'auto' ? 'auto' : 'pending');
    if ($decision === 'denied') $p->exec("UPDATE westy_diag_probes SET decision='denied' WHERE id=" . (int)$probe['id']);
    $why = null;
    try { mp_active_tenant_write($p, 1, static fn() => mp_job_insert($p, 3, 1, 'powershell', $script, ['status' => 'queued', 'delivered_via' => 'poll', 'execution' => ['kind' => 'westy', 'subject_id' => (int)$probe['id'], 'probe_id' => (int)$probe['id'], 'session_id' => $session]])); }
    catch (Throwable $e) { $why = $e; }
    check($why !== null && $jobs('schedule') === 0 && (int)$one('SELECT COUNT(*) FROM westy_memory_tests') === 0, "a probe that is $decision lets nothing out");
    $p->exec("UPDATE westy_diag_probes SET decision='denied' WHERE session_id=$session");
}

/* Refused by the computer. The second AI may also say that it can restart the computer: a person is asked all the same. */
$approved('yes');
$reply(['result' => 'bitlocker'], 'schedule');
$tick();
$r = $row();
check($r['step'] === 'ended' && $r['outcome'] === 'not_scheduled' && $r['reason'] === 'bitlocker' && $r['open_key'] === null && $r['next_at'] === null, 'BitLocker: it ends, and nothing follows');
check(str_contains(westy_memory_words($r)[1], 'BitLocker is on') && westy_memory_state($p, 3) === '', 'the page says why');
$approved();
$reply(null, 'schedule');
check(westy_memory_open($p, 3) === null, 'never picked up: another one may be asked for');
$tick();
check($row()['outcome'] === 'not_scheduled' && $row()['reason'] === 'not_sent', 'and it ends');

/* No answer: nobody knows whether it is set, so the computer is asked. Nothing is taken away: it may be somebody else's. */
$lost = static function (array $said) use ($approved, $reply, $tick, $row, $jobs): void {
    $approved();
    $reply([], 'schedule');
    $tick();
    check($row()['step'] === 'checking' && $jobs('read') === 1 && $jobs('cancel') === 0, 'a lost answer: Milepost looks, and takes nothing away');
    $reply($said + ['signed_in' => true, 'results' => []], 'read');
    $tick(60);
};
$again = static function (array $said, int $at) use ($reply, $tick, $row): void {
    check($row()['step'] === 'checking' && $row()['job_id'] === null, 'it is not over yet');
    $tick($at);
    $reply($said + ['start' => 'none', 'signed_in' => true, 'results' => []], 'read');
    $tick($at + 60);
};
$lost(['start' => 'none']);
$again([], 1000);
check($row()['outcome'] === 'not_scheduled' && $row()['reason'] === 'no_answer' && $row()['told_at'] !== null, 'it is not set and nobody restarted: the case is told');
$lost(['start' => 'test']);
check($row()['step'] === 'waiting' && $row()['set_at'] !== null && strtotime($row()['cancel_at']) - strtotime($row()['created_at']) === 604800, 'it is set after all: it is followed like any other');
$lost(['start' => 'none', 'booted' => gmdate('Y-m-d H:i:s', time() + 3000), 'results' => [['at' => gmdate('Y-m-d H:i:s', time() + 3100), 'id' => 1102], ['at' => '2026-01-01 00:00:00', 'id' => 1101]]]);
check($row()['outcome'] === 'errors' && (int)$row()['event_id'] === 1102, 'it ran before Milepost looked: the errors are not lost');
$lost(['start' => 'none', 'booted' => gmdate('Y-m-d H:i:s', time() + 3000)]);
check($row()['step'] === 'reading' && $row()['set_at'] !== null, 'it was restarted and there is no result yet: Milepost looks again');
// Fast startup: the boot time is the old one, and nobody has signed in yet.
$lost(['start' => 'none', 'signed_in' => false]);
check($row()['reason'] === 'nobody_signed_in' && str_contains(westy_memory_words($row())[1], 'signs in'), 'nobody signed in: a result can still come');
$again(['signed_in' => false], 4000);
$again(['results' => [['at' => gmdate('Y-m-d H:i:s', time() + 7000), 'id' => 1102]]], 8000);
check($row()['outcome'] === 'errors', 'somebody signed in: the errors are found');
$lost(['start' => 'none', 'signed_in' => false]);
$again(['signed_in' => false], 604800 + 60);
check($row()['outcome'] === 'not_scheduled' && westy_memory_words($row())[0] === 'Memory test not confirmed', 'nobody signs in for 7 days: it ends, and nobody says that it never ran');
$approved();
$reply([], 'schedule');
westy_memory_tick($p, $now + 700000, $mail);
check($row()['step'] === 'checking' && $row()['reason'] === 'offline', 'the computer is off for longer than 7 days');
$tick(700100);
$reply(['start' => 'none', 'signed_in' => false, 'results' => []], 'read');
$tick(700200);
$again(['results' => [['at' => gmdate('Y-m-d H:i:s', time() + 704000), 'id' => 1102]]], 704000);
check($row()['outcome'] === 'errors', 'it comes back, somebody signs in later, and the errors are found');
// The computer's clock is an hour behind. A result from before the approval stays old.
$lost(['start' => 'none', 'now_utc' => gmdate('Y-m-d H:i:s', time() - 3600), 'results' => [['at' => gmdate('Y-m-d H:i:s', time() - 3700), 'id' => 1101]]]);
$again(['now_utc' => gmdate('Y-m-d H:i:s', time() - 3600 + 1000), 'results' => [['at' => gmdate('Y-m-d H:i:s', time() - 3700), 'id' => 1101]]], 1000);
check($row()['outcome'] === 'not_scheduled', 'a wrong clock turns no old result into a new one');
// The computer kept its boot time in all three, as it does with fast startup.
foreach ([['canceled', 'canceled', null], ['gone', 'not_scheduled', []], ['gone', 'errors', [['at' => gmdate('Y-m-d H:i:s', time() + 3100), 'id' => 1102]]]] as [$result, $outcome, $events]) {
    [, $sid] = $approved();
    $reply([], 'schedule');
    $GLOBALS['CONFIG']['ai_staff'] = ['enabled' => false];
    $tick();
    check($row()['step'] === 'checking' && $row()['reason'] === 'stopped' && $jobs('read') === 0 && westy_memory_public($p, $sid)['can_cancel'] === true, 'while Westy is stopped it waits, and a person can cancel');
    check(westy_memory_cancel($p, (int)$row()['id'], $sid, 2) === null, 'canceled by a person');
    $tick(60);
    $reply(['result' => $result], 'cancel');
    $tick(120);
    unset($GLOBALS['CONFIG']['ai_staff']);
    if ($events !== null) {
        check($row()['step'] === 'checking', 'it is not set any more: the results are looked at before it ends');
        $tick(600);
        $reply(['start' => 'none', 'signed_in' => true, 'results' => $events], 'read');
        $tick(660);
        if ($events === []) $again([], 1600);
    }
    check($row()['outcome'] === $outcome, "the computer says $result: $outcome");
}
$approved();
$reply(['result' => 'scheduled', 'now_utc' => '2026-02-31 08:00:00'], 'schedule');
check($tick()['errors'] === 0 && $row()['step'] === 'checking', 'a time that does not exist is no answer, and breaks nothing');

/* The full run */
$mails = [];
[, $sid] = $scheduled();
$tick(3600);
check($jobs('read') === 0, 'no restart: the computer is left alone');
$sample = static fn(int $at, int $uptime) => $p->prepare('REPLACE INTO agent_metrics_latest (agent_id, uptime_secs, sampled_at) VALUES (3,?,?)')->execute([$uptime, westy_memory_time($at)]);
$sample($now + 7000, 100);
$tick(7200);
check($jobs('read') === 1, 'after a restart Milepost looks');
$reply(['start' => 'none', 'signed_in' => false, 'results' => []], 'read');
$tick(7260);
check($row()['step'] === 'reading' && $row()['reason'] === 'nobody_signed_in' && str_contains(westy_memory_words($row())[1], 'signs in'), 'no result until somebody signs in');
$tick(7500);
check($jobs('read') === 1, 'it waits before it looks again');
$tick(7600);
$reply(['start' => 'none', 'signed_in' => true, 'results' => [['at' => westy_memory_time($now + 7100), 'id' => 1101], ['at' => '2026-01-01 00:00:00', 'id' => 1102]]], 'read');
$tick(7700);
$r = $row();
check($r['step'] === 'ended' && $r['outcome'] === 'passed' && (int)$r['event_id'] === 1101 && $r['told_at'] !== null && $r['next_at'] === null && $mails === [], 'passed: the case is told, nobody gets an email');
$said = $p->query("SELECT * FROM westy_case_log_entries WHERE case_id=" . $p->quote($r['case_id']))->fetchAll(PDO::FETCH_ASSOC);
check(count(array_filter($said, static fn(array $e): bool => str_contains(json_encode($e), 'No memory errors found'))) === 1, 'the result is in the case log once');
$tick(9000);
check((int)$one("SELECT COUNT(*) FROM audit_log WHERE action='westy_memory_test'") === 1 && str_contains((string)westy_memory_state($p, 3), 'No memory errors found'), 'once, and Westy knows it in the next case');

/* Errors: a person gets an email */
$scheduled();
$sample($now + 7000, 100);
$tick(7200);
$reply(['start' => 'none', 'signed_in' => true, 'results' => [['at' => westy_memory_time($now + 7100), 'id' => 1102]]], 'read');
$tick(7300);
$tick(7400);
check($row()['outcome'] === 'errors' && $row()['mail_state'] === 'sent' && count($mails) === 1 && $mails[0][0] === ['person1@example.invalid'] && str_contains($mails[0][1], 'Memory errors found'), 'errors: one email to who approved it');
check(str_contains($mails[0][2], '/westy_diag.php?session=') && !str_contains($mails[0][2], '<'), 'with a link to the case');

/* 7 days without a restart */
[, $sid] = $scheduled();
$tick(604800 + 60);
check($row()['step'] === 'canceling' && $row()['cancel_for'] === 'expired' && $jobs('cancel') === 1, 'after 7 days the setting is taken away');
$reply(['result' => 'canceled'], 'cancel');
$tick(604800 + 120);
check($row()['outcome'] === 'expired', 'and it ends');
[, $sid] = $scheduled();
$tick(604800 + 60);
$out = $row()['job_id'];
check(westy_memory_cancel($p, (int)$row()['id'], $sid, 2) === null && $row()['job_id'] === $out && $row()['cancel_for'] === 'canceled', 'a person cancels while Milepost does: the command that is out stays the one');
$reply(['result' => 'canceled'], 'cancel');
$tick(604800 + 120);
check($row()['outcome'] === 'canceled' && $jobs('cancel') === 1, 'and its answer counts, once');
$scheduled();
$tick(604800 + 60);
$reply(['result' => 'gone'], 'cancel');
$tick(604800 + 120);
check($row()['step'] === 'reading', 'the setting is gone already: it ran, so the result is read');

/* No result is never a pass */
$scheduled();
$sample($now + 7000, 100);
$tick(7200);
for ($at = 7300; $row()['step'] !== 'ended' && $at < 200000; $at += 14400) {
    if ($row()['job_id'] !== null) $reply(['start' => 'none', 'signed_in' => true, 'results' => []], 'read');
    $tick($at);
}
check($row()['outcome'] === 'not_found' && $jobs('read') < 14, 'a day after somebody signed in there is no result: ' . $jobs('read'));

/* Cancel by a person */
[, $sid] = $scheduled();
$id = (int)$row()['id'];
check(westy_memory_cancel($p, $id, $sid + 999, 2) !== null && $row()['step'] === 'waiting', 'only from its own case');
check(westy_memory_public($p, $sid)['can_cancel'] === true && westy_memory_cancel($p, $id, $sid, 2) === null && westy_memory_cancel($p, $id, $sid, 2) === null, 'a technician cancels, a second click changes nothing');
$GLOBALS['CONFIG']['ai_staff'] = ['enabled' => false];
$tick(60);
check($jobs('cancel') === 1 && (int)$one('SELECT created_by FROM jobs WHERE id=?', [$row()['job_id']]) === 2, 'also while Westy is stopped, in that name');
unset($GLOBALS['CONFIG']['ai_staff']);
$reply(['result' => 'canceled'], 'cancel');
$tick(120);
check($row()['outcome'] === 'canceled' && westy_memory_public($p, $sid)['can_cancel'] === false && westy_memory_cancel($p, $id, $sid, 2) !== null, 'canceled');

/* Stop, offline, moved */
$scheduled();
$sample($now + 7000, 100);
$GLOBALS['CONFIG']['ai_staff'] = ['enabled' => false];
$tick(7200);
check($jobs('read') === 0 && $row()['step'] === 'waiting' && $row()['reason'] === 'stopped', 'Stop: nothing is sent, and the test is not forgotten');
unset($GLOBALS['CONFIG']['ai_staff']);
check($p->exec('UPDATE client_autonomy_policies SET stopped_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=1') === 1, 'a policy to stop');
$tick(7600);
check($jobs('read') === 0 && $row()['reason'] === 'stopped', 'the same when Westy is stopped for this client');
$tick(WESTY_MEMORY_GIVE_UP_SECONDS + 100);
check($row()['step'] !== 'ended' && $row()['reason'] === 'stopped', 'a Stop of 90 days forgets nothing');
$p->exec('UPDATE westy_memory_tests SET next_at=NOW() - INTERVAL 1 DAY, step=\'waiting\', cancel_for=\'\'');
$p->exec('UPDATE client_autonomy_policies SET stopped_at=NULL');
westy_memory_tick($p, $now + 8000, $mail);
check($jobs('read') === 0 && $row()['reason'] === 'offline', 'a computer that is off is no failure');
$tick(8100);
check($jobs('read') === 1, 'it goes on when both are over');
$p->exec('UPDATE agents SET client_id=2 WHERE id=3');
$reply(['start' => 'none', 'signed_in' => true, 'results' => [['at' => westy_memory_time($now + 7100), 'id' => 1102]]], 'read');
$tick(8200);
check($row()['outcome'] === 'left' && $row()['event_id'] === null && $row()['mail_state'] === '', 'a computer that went to another client: its answer is not read');
$p->exec('UPDATE agents SET client_id=1 WHERE id=3');

$scheduled();
westy_memory_tick($p, $now + WESTY_MEMORY_GIVE_UP_SECONDS + 100, $mail);
check($row()['outcome'] === 'unreachable', 'a computer that was not seen for 90 days is no longer followed');

/* A computer that answers, but not in a way that can be used */
$scheduled();
$GLOBALS['CONFIG']['ai_staff'] = ['enabled' => false];
$long = WESTY_MEMORY_GIVE_UP_SECONDS + 100;
$tick($long);
check($row()['step'] === 'canceling' && $row()['reason'] === 'stopped', 'stopped for 90 days');
unset($GLOBALS['CONFIG']['ai_staff']);
$tick($long + 400);
$reply([], 'cancel');
$tick($long + 460);
check($row()['step'] === 'canceling' && $row()['reason'] === 'no_answer' && (int)$row()['looks'] === 1, 'one failed reply after a long Stop: it is tried again');
$tick($long + 4100);
$reply(['result' => 'canceled'], 'cancel');
$tick($long + 4160);
check($row()['outcome'] === 'expired', 'and the next one cancels the test');
$scheduled();
$tick(604800 + 60);
$p->exec("UPDATE westy_memory_tests SET looks=" . (WESTY_MEMORY_FAILED_REPLIES - 1) . " WHERE step='canceling'");
$reply([], 'cancel');
$tick(604800 + 120);
check($row()['outcome'] === 'unreachable', 'after 90 days of failed replies it ends');

/* One at a time */
[$queue, $sid] = $scheduled();
$p->exec("UPDATE westy_diag_sessions SET status='active' WHERE id=$sid");
$other = westy_diag_session_create($p, 1, 1, 3, 'Synthetic second case', 'auto');
$probe = westy_diag_probe_add($p, $other, 1, 'Synthetic', 'Synthetic', $script, 'mutating', 'pending');
$p->exec("UPDATE westy_diag_probes SET decision='approved' WHERE id=" . (int)$probe['id']);
$refused = false;
$p->beginTransaction();
try { westy_memory_begin($p, 3, 999999, 1, ['kind' => 'westy', 'subject_id' => (int)$probe['id'], 'session_id' => $other]); } catch (WestyMemoryRefused) { $refused = true; }
$p->rollBack();
check($refused, 'a second test on the same computer is refused');
foreach (["step='ended'", "open_key=NULL", "outcome='passed'"] as $change) {
    $held = false;
    try { $p->exec("UPDATE westy_memory_tests SET $change WHERE step='waiting'"); } catch (PDOException) { $held = true; }
    check($held, "the table refuses half an end: $change");
}
echo "westy_memory_mysql_test: OK\n";
