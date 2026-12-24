<?php
/** Changes at Bitdefender: asked for once, followed until they are settled, written down and mailed once. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
function ft_true(bool $so, string $what): void { ft_same(true, $so, $what); }
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'], 'customer_actions_key_id' => 'changer', 'customer_actions_hmac_secret' => bin2hex(random_bytes(32)),
    'customer_isolation_enabled' => true, 'customer_exclusions_enabled' => true];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway, 'base_url' => 'https://portal.example.invalid', 'alerts' => ['email_to' => ['alerts@example.test']]]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-24_bitdefender_actions.sql', '2026-12-24_bitdefender_actions.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$pdo->prepare("UPDATE clients SET name='Acme', suite_customer_id=? WHERE id=1")->execute([$customer(1)]);
$pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
    VALUES(10,1,1,UUID(),?,'PC-10','Windows 11','1.32.0','[]',UTC_TIMESTAMP(),0)")->execute([bin2hex(random_bytes(32))]);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_actions.php";
require_once "$app/lib/bitdefender_cut_off.php";
require_once __DIR__ . '/bitdefender_action_fixture.php';
$raw = cfg('security_gateway');
tenant_bind(1);
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);
$admin = ['id' => 1, 'role' => 'admin', 'username' => 'boss', 'full_name' => 'The Boss'];
$ep = 'ep_' . str_repeat('1', 32);
$client = ['id' => 1, 'suite_customer_id' => $customer(1)];
$new = static fn(): object => (object)['computers' => [$ep => []], 'actions' => [], 'rules' => [], 'asked' => [], 'sent' => [], 'fail' => []];
$g = $new();
$ask = static function (string $kind, array $spec = [], ?array $as = null, ?array $config = null) use (&$g, $pdo, $raw, $admin, $client, $ep): array {
    return mp_bd_action_ask($pdo, '8west', $config ?? $raw, $as ?? $admin, $spec + ['kind' => $kind, 'client' => $client, 'agent_id' => 10, 'subject' => 'PC-10', 'target_ref' => $ep,
        'request' => ['computer_name' => 'PC-10']], bd_test_action_gateway($g));
};
$check = static function (array $row, ?int $now = null) use (&$g, $pdo, $raw): array { return mp_bd_action_check($pdo, '8west', $raw, $row, bd_test_action_gateway($g), $now); };
$mails = [];
$pass = static function (?int $now = null, bool $works = true) use (&$g, &$mails, $pdo, $raw): array {
    return mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, bd_test_action_gateway($g), static function (array $to, string $subject, string $body) use (&$mails, $works): bool {
        if ($works) $mails[] = [$to, $subject, $body];
        return $works;
    }, $now);
};
$audits = static fn(string $action): int => (int)$one('SELECT COUNT(*) FROM audit_log WHERE action=?', [$action]);
$clear = static function () use (&$g, &$mails, $new, $pdo): void { $pdo->exec('DELETE FROM bitdefender_actions'); $pdo->exec("DELETE FROM audit_log WHERE action LIKE 'bitdefender_change%'"); $g = $new(); $mails = []; };

/* ── Who may, and when it is on ── */
foreach (['customer_isolation_enabled' => 1, 'customer_companies_enabled' => false, 'customer_actions_key_id' => 'reader', 'customer_actions_hmac_secret' => $raw['hmac_secret'],
    'customer_tenant_slugs' => []] as $key => $value) {
    ft_same(null, mp_bd_actions_config('8west', [$key => $value] + $raw, 'isolation'), "off: $key");
}
ft_same(null, mp_bd_actions_config('8west', ['customer_isolation_enabled' => false] + $raw, 'isolation'), 'the switch of one kind');
ft_true(mp_bd_actions_config('8west', ['customer_isolation_enabled' => false] + $raw, 'exclusions') !== null, 'does not switch off another');
ft_true(!$ask('isolate', [], null, ['customer_isolation_enabled' => false] + $raw)['ok'], 'nothing while it is off');
ft_true(!$ask('isolate', [], ['id' => 3, 'role' => 'admin'] + $admin)['ok'], 'the role comes from the database, not from the caller');
ft_same([0, []], [(int)$one('SELECT COUNT(*) FROM bitdefender_actions'), $g->sent], 'and nothing was written or sent');

/* ── Asked for, taken, done ── */
$answer = $ask('isolate');
$row = $answer['row'];
ft_same([true, 'running', 'Cut off from the network: on its way. Bitdefender has not confirmed it yet.'], [$answer['ok'], $row['state'], $answer['text']], 'Bitdefender has it');
$sent = $g->sent[0]['act'];
ft_same(['isolate', 'PC-10', $row['idempotency_key'], ['type' => 'milepost_user', 'id' => '1', 'role' => 'admin'], '', null],
    [$sent['action'], $sent['computer_name'], $sent['idempotency_key'], $sent['actor'], $sent['module'], $sent['enabled']], 'what was sent');
ft_same(false, $ask('isolate')['ok'], 'the same is not asked for twice');
ft_same(1, count($g->sent), 'nor sent twice');
$kept = $g->actions;
$reconnect = $ask('reconnect');
$g->actions = $kept;   // as if nobody had
ft_same(true, $reconnect['ok'], 'reconnecting never waits for it');
$pdo->prepare('DELETE FROM bitdefender_actions WHERE id=?')->execute([$reconnect['row']['id']]);
ft_same('running', $check($row)['state'], 'still running');
$key = $row['idempotency_key'];
$g->actions[$key] = ['requested_at' => '2026-12-01T10:57:00+01:00', 'sent_at' => '2026-12-01T10:57:01+01:00', 'completed_at' => '2026-12-01T10:58:00.5+01:00'] + bd_test_action_ended($g->actions[$key], 'succeeded');   // long before Milepost asks
$row = $check($row);
ft_same(['done', 'PC-10 was cut off from the network. Bitdefender confirmed it at 2026-12-01 09:58 UTC.', null, true], [$row['state'], mp_bd_action_text($row), $row['open_key'], $row['held_at'] !== null], 'done');
ft_same([2, 1], [$audits('bitdefender_change_asked'), $audits('bitdefender_change_result')], 'written down once each');
$check(['settled_at' => null, 'state' => 'running'] + $row);
ft_same(1, $audits('bitdefender_change_result'), 'a second look at a settled one writes nothing');
ft_same(['since' => '2026-12-01 09:58:00', 'sure' => true, 'clock' => 'confirmed'], mp_bd_cut_off_computers($pdo)[10], 'the offline alert knows');

/* ── One email ── */
ft_same(1, $pass()['mailed'], 'an email');
ft_same(0, $pass()['mailed'], 'one, not two');
ft_same([['alerts@example.test'], 'Bitdefender: Cut off from the network'], array_slice($mails[0], 0, 2), 'to the alert address');
foreach (['PC-10 was cut off from the network. Bitdefender confirmed it at 2026-12-01 09:58 UTC.', 'Client: Acme', 'Asked for by: The Boss', 'https://portal.example.invalid/agent.php?id=10'] as $text) ft_true(str_contains($mails[0][2], $text), $text);

/* ── Reconnected in GravityZone, and here ── */
$again = static function () use ($pdo, $pass): void { $pdo->exec('UPDATE bitdefender_actions SET held_at = held_at - INTERVAL 11 MINUTE'); $pass(); };
$pass();
ft_same(0, count(array_keys($g->asked, 'GET control')), 'just confirmed: not asked again yet');
$g->computers[$ep] = ['isolated' => true];
$again();
ft_same(null, $one('SELECT ended_at FROM bitdefender_actions WHERE kind=?', ['isolate']), 'Bitdefender says it still is');
$g->computers[$ep] = ['isolated' => null];
$again();
ft_same(null, $one('SELECT ended_at FROM bitdefender_actions WHERE kind=?', ['isolate']), 'not saying is not "no"');
$g->computers[$ep] = ['isolated' => false];
$again();
ft_true($one('SELECT ended_at FROM bitdefender_actions WHERE kind=?', ['isolate']) !== null, 'reconnected in GravityZone');
ft_same([], mp_bd_cut_off_computers($pdo), 'and no longer an excuse for being offline');
$clear();
$row = $ask('isolate')['row'];
$g->actions[$row['idempotency_key']] = bd_test_action_ended($g->actions[$row['idempotency_key']], 'unknown', 'not_confirmed');
$row = $check($row);
ft_same(['unknown', true, true], [$row['state'], $row['settled_at'] !== null, isset(mp_bd_cut_off_computers($pdo)[10])], 'never confirmed: it may be cut off');
$g->computers[$ep] = ['isolated' => false];
$pass();
ft_same([], mp_bd_cut_off_computers($pdo), 'until Bitdefender says that it is not');
$clear();
$ask('isolate');
$back = $ask('reconnect')['row'];
$later = $ask('reconnect', ['target_ref' => 'ep_' . str_repeat('2', 32)])['row'];
$g->actions[$back['idempotency_key']] = bd_test_action_ended($g->actions[$back['idempotency_key']], 'succeeded', '', false);
ft_same('done', $check($back)['state'], 'reconnected here');
ft_same([], mp_bd_cut_off_computers($pdo), 'ends the cut-off, also one whose outcome was open');
ft_same('running', mp_bd_action_row($pdo, (int)$later['id'])['state'], 'of this computer only');

/* ── Refused, failed, lost ── */
$clear();
$g->fail['act'] = [409, 'computer_changed'];
$answer = $ask('isolate');
ft_same([false, 'refused', 'computer_changed'], [$answer['ok'], $answer['row']['state'], $answer['row']['reason']], 'refused');
ft_true(str_contains($answer['text'], 'another name at Bitdefender'), 'with its reason');
$g->fail['act'] = [409, 'something_new'];
ft_true(!str_contains($ask('isolate')['text'], 'something_new'), 'a reason Milepost does not know is not shown');
ft_same(0, $pass()['mailed'], 'nothing was sent to Bitdefender: no email');
$clear();
$g->next = ['state' => 'failed', 'progress' => '', 'reason' => 'refused_right', 'final' => true, 'completed_at' => bd_test_time()];
$answer = $ask('isolate');
ft_same([false, 'failed'], [$answer['ok'], $answer['row']['state']], 'Bitdefender refused it');
$pass();
ft_same('Bitdefender: Cut off from the network (not done)', $mails[0][1], 'the email says so');
$clear();
$g->lose = true;
$row = $ask('isolate')['row'];
ft_same(['unknown', null, ''], [$row['state'], $row['settled_at'], $row['action_ref']], 'a lost answer is not known');
ft_true(isset(mp_bd_cut_off_computers($pdo)[10]) && !mp_bd_cut_off_computers($pdo)[10]['sure'], 'and the offline alert says it is not confirmed');
$row = $check($row);
ft_same(['running', 1], [$row['state'], count($g->sent)], 'found again by its key, not sent again');
$clear();
$g->fail['act'] = [502, null];
$row = $ask('isolate')['row'];
ft_same('unknown', $row['state'], 'a proxy that fails says nothing');
unset($g->fail['act']);
ft_same('unknown', $check($row)['state'], 'no receipt this soon proves nothing');
ft_same([false, true], [$ask('isolate')['ok'], $ask('reconnect')['ok']], 'the same waits until that is known, the opposite does not');
$row = $check($row, time() + 130);
ft_same(['refused', 'not_sent'], [$row['state'], $row['reason']], 'two minutes later it does');
$clear();
$row = $ask('isolate')['row'];
$g->fail['receipt'] = [503, 'service_failure'];
ft_same(['running', 'running'], [$check($row)['state'], $check($row, time() + 80000)['state']], 'a Gateway that is away changes nothing');
ft_true(str_contains(mp_bd_action_text(mp_bd_action_row($pdo, (int)$row['id'])), "can't get news about it"), 'but the page says that there is no news');
$pass(time() + 1000);
ft_same('Bitdefender: Cut off from the network (not confirmed)', $mails[0][1] ?? null, 'after a quarter of an hour the email goes out, and says that nobody knows');
$row = $check($row, time() + 90100);
ft_same(['unknown', true], [$row['state'], $row['settled_at'] !== null], 'after a day nobody asks any more');
$pass(time() + 90200);
ft_same(1, count($mails), 'still one email');
$clear();
$ask('isolate');
$g->fail['receipt'] = [200, null];
$pass(time() + 1000, false); $pass(time() + 1100, false); $pass(time() + 1300, false); $pass(time() + 1600, false); $pass(time() + 1900, false);
ft_same(3, (int)$one('SELECT mail_tries FROM bitdefender_actions'), 'an email that fails is tried three times');

/* ── The one email says what is so when it goes out ── */
foreach (['taken' => [false, ' (not done yet)'], 'done in between' => [true, '']] as $what => [$ended, $mark]) {
    $clear();
    $row = $ask('isolate')['row'];
    if ($ended) $g->actions[$row['idempotency_key']] = bd_test_action_ended($g->actions[$row['idempotency_key']], 'succeeded');
    $pass(time() + 1000);
    ft_same([1, 'Bitdefender: Cut off from the network' . $mark], [count($mails), $mails[0][1] ?? null], "late: $what");
}
$clear();
$ask('isolate'); $ask('reconnect');
$tried = 0;
mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, bd_test_action_gateway($g), static function () use (&$tried): bool { $tried++; return false; }, time() + 1000);
ft_same(1, $tried, 'when the mail service fails, the others wait for the next run');
$clear();
foreach (['1', '2', '3'] as $n) $ask('reconnect', ['target_ref' => 'ep_' . str_repeat($n, 32)]);
foreach ($g->actions as $name => $receipt) $g->actions[$name] = bd_test_action_ended($receipt, 'succeeded', '', false);
foreach ($pdo->query('SELECT id FROM bitdefender_actions LIMIT 2')->fetchAll(PDO::FETCH_COLUMN) as $id) $check(mp_bd_action_row($pdo, (int)$id));
$tried = 0;
mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, bd_test_action_gateway($g), static function () use (&$tried): bool { $tried++; return false; });
ft_same([1, 0], [$tried, (int)$one('SELECT COUNT(*) FROM bitdefender_actions WHERE settled_at IS NULL')], 'one try in a run, also for what settles in it');

/* ── A late email about something that was reversed since, and reversed again ── */
$clear();
$row = $ask('isolate')['row'];
$g->actions[$row['idempotency_key']] = bd_test_action_ended($g->actions[$row['idempotency_key']], 'succeeded');
$check($row);
$back = $ask('reconnect')['row'];
$g->actions[$back['idempotency_key']] = bd_test_action_ended($g->actions[$back['idempotency_key']], 'succeeded', '', false);
$check($back);
$third = $ask('isolate')['row'];
$g->actions[$third['idempotency_key']] = bd_test_action_ended($g->actions[$third['idempotency_key']], 'succeeded');
$check($third);
foreach ([$row, $back, $third] as $n => $asked) $pdo->prepare('UPDATE bitdefender_actions SET result_json = JSON_SET(result_json, "$.completed_at", ?) WHERE id = ?')->execute(["2026-12-01T10:0$n:30Z", $asked['id']]);
$pass();
ft_same(['PC-10 was cut off from the network. Bitdefender confirmed it at 2026-12-01 10:00 UTC.', 'PC-10 was connected to the network again. Bitdefender confirmed it at 2026-12-01 10:01 UTC.',
    'PC-10 was cut off from the network. Bitdefender confirmed it at 2026-12-01 10:02 UTC.'], array_map(static fn(array $mail): string => strtok($mail[2], "\n"), $mails), 'says what happened then, not how it is now');

/* ── Cut off again right after a reconnect ── */
$clear();
$old = $ask('isolate')['row'];
$back = $ask('reconnect')['row'];
$g->actions[$back['idempotency_key']] = bd_test_action_ended($g->actions[$back['idempotency_key']], 'succeeded', '', false);
$check($back);
ft_same([true, true], [mp_bd_action_open(mp_bd_action_row($pdo, (int)$old['id'])), $ask('isolate')['ok']], 'the earlier one, whose receipt was not read again yet, does not stand in the way');
ft_same(['unknown', 'superseded'], [$check($old)['state'], mp_bd_action_row($pdo, (int)$old['id'])['reason']], 'and ends by its receipt');

/* ── The same form twice, two people, and news that crosses ── */
$clear();
$form = mp_bd_action_form();
$row = $ask('isolate', ['form' => $form])['row'];
$g->actions[$row['idempotency_key']] = bd_test_action_ended($g->actions[$row['idempotency_key']], 'succeeded');
$check($row);
$answer = $ask('isolate', ['form' => $form]);
ft_same([1, true, $row['id'], 'done'], [count($g->sent), $answer['ok'], $answer['row']['id'], $answer['row']['state']], 'a form sent again after it was done gets what came of it');
ft_true(str_contains($answer['text'], 'already sent at') && str_contains($answer['text'], 'What came of it then: PC-10 was cut off'), 'as something of then');
$answer = $ask('isolate', ['form' => $form, 'request' => ['computer_name' => 'PC-11']]);
ft_same([false, null, 1], [$answer['ok'], $answer['row'], count($g->sent)], 'the same form for something else is refused, and not told that it worked');
ft_same([false, false, true], [mp_bd_action_form_valid('x'), mp_bd_action_form_valid(strtoupper($form)), mp_bd_action_form_valid($form)], 'what a form is called');
$clear();
$g->lose = true;
$stale = $ask('isolate')['row'];
$g->lose = false;
ft_same('running', $check($stale)['state'], 'one of two finds its receipt');
$g->fail['by-key'] = [503, 'busy'];
$row = $check($stale);
ft_same(['running', true], [$row['state'], $row['action_ref'] !== ''], 'the other one, without an answer, does not undo that');
$clear();
$g->fail['receipt'] = [503, 'busy'];
$first = $ask('isolate')['row'];
$other = $ask('reconnect')['row'];
$pdo->prepare('UPDATE bitdefender_actions SET checked_at = checked_at + INTERVAL 1 MINUTE WHERE id = ?')->execute([$first['id']]);
$g->asked = [];
mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, static function (string $url) use (&$urls): array { $urls[] = basename($url); return ['status' => 0, 'error' => 'timeout', 'body' => '']; }, static fn(): bool => true);
ft_same([$other['action_ref'], $first['action_ref']], $urls, 'what was asked about longest ago comes first');
ft_same([1, 1], array_map('intval', array_values(li_test_row($pdo, "SELECT COUNT(*) n, SUM(user_id = 1) u FROM audit_log WHERE action = 'bitdefender_change_asked' AND detail LIKE '%change=reconnect%'", []))), 'the request has the person');
$g->fail = [];
$g->actions[$other['idempotency_key']] = bd_test_action_ended($g->actions[$other['idempotency_key']], 'succeeded', '', false);
$check($other);
ft_same(['user_id' => null, 'ip' => ''], li_test_row($pdo, "SELECT user_id, ip FROM audit_log WHERE action = 'bitdefender_change_result'", []), 'what came of it has nobody, and no address');

/* ── Someone else's receipt is no answer ── */
$clear();
$g->next = ['correlation_id' => 'mpa_' . str_repeat('f', 32)];
$g->actions = [];
$row = $ask('isolate')['row'];
ft_same('running', $row['state'], 'its own');
$g->actions[$row['idempotency_key']]['endpoint_ref'] = 'ep_' . str_repeat('9', 32);
$g->actions[$row['idempotency_key']] = bd_test_action_ended($g->actions[$row['idempotency_key']], 'succeeded');
ft_same('running', $check($row)['state'], "another computer's does not count");

/* ── Exclusions ── */
$clear();
$rule = ['agent_id' => null, 'subject' => 'Example.Alert', 'target_ref' => '', 'request' => ['alert' => 'Example.Alert', 'customers' => [$customer(1)], 'client_ids' => [1]]];
$answer = $ask('exclusion_add', $rule);
ft_same(['done', 'Example.Alert was excluded. Milepost saw it at ' . substr($answer['row']['settled_at'], 0, 16) . ' UTC. When Bitdefender confirmed it is not known.'], [$answer['row']['state'], $answer['text']], 'excluded');
ft_same(['alert', 'customers', 'correlation_id', 'actor'], array_keys($g->sent[0]['add']), 'the path is not ours to choose');
$ref = $answer['row']['action_ref'];
$g->hidden = true;
ft_same([true, false, true], [$ask('exclusion_add', $rule)['ok'], $ask('exclusion_add', $rule)['ok'], $ask('exclusion_add', ['request' => ['customers' => [$customer(2)]] + $rule['request']] + $rule)['ok']], 'the same alert for another client does not wait');
$g->hidden = false;
$g->asked = [];
$pass();
ft_same(['GET rules'], array_values(array_unique($g->asked)), 'two on their way');
ft_same(1, count($g->asked), 'are answered by one list');
$pdo->exec("UPDATE bitdefender_actions SET state = 'unknown', settled_at = NULL WHERE state <> 'refused'");
$late = $pdo->query('SELECT id FROM bitdefender_actions WHERE settled_at IS NULL')->fetchAll(PDO::FETCH_COLUMN);
$kept = $g->rules;
$g->rules = [bd_test_rule(8, 'Example.Alert', [$customer(1), $customer(2)])];
$slow = bd_test_action_gateway($g);
mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 17_000_000_000, static function (...$a) use ($slow): array { sleep(4); return $slow(...$a); }, static fn(): bool => true);
ft_same([3, 0], [count($late), (int)$one('SELECT COUNT(*) FROM bitdefender_actions WHERE settled_at IS NULL')], 'also when it took most of the time');
$g->rules = $kept;
$pdo->exec('DELETE FROM bitdefender_actions');
$g->created = false; $mails = [];
$answer = $ask('exclusion_add', $rule);
$pass();
ft_same([true, 'done', 'Example.Alert was already excluded for these clients. Nothing was changed.', 0], [$answer['ok'], $answer['row']['state'], $answer['text'], count($mails)], 'one that was there already changed nothing: no email');
$g->created = true;
$g->fail['add'] = [409, 'refused_by_bitdefender'];
ft_true(str_contains($ask('exclusion_add', $rule)['text'], 'may already be there'), 'a rule with this name, not listed yet');
unset($g->fail['add']);
$pdo->exec('DELETE FROM bitdefender_actions');
$g->lose = true;
$gone = $ask('exclusion_remove', ['target_ref' => $ref] + $rule)['row'];
ft_same('unknown', $gone['state'], 'a lost answer');
ft_same('done', $check($gone)['state'], 'the list says that it is gone');
$g->lose = false; $g->hidden = true;
$row = $ask('exclusion_add', $rule)['row'];
$row = $check($row);
ft_same(['unknown', 'not_listed'], [$row['state'], $row['reason']], 'made but not seen');
$row = $check($row, time() + 901);
ft_same([true, true], [$row['settled_at'] !== null, str_contains(mp_bd_action_text($row), 'does not show in the list')], 'after a while Milepost says so');
$g->rules = [bd_test_rule(5, 'Example.Alert', [$customer(1)], ['active' => false])];
ft_same(false, mp_bd_exclusion_covers($g->rules, 'Example.Alert', [$customer(1)]), 'a rule that is off covers nothing');
foreach (['a*', "a'b", ' a', 'a ', '', 'a…', "a\nb", str_repeat('a', 201)] as $bad) ft_true(!mp_bd_exclusion_alert_valid($bad), 'no rule for ' . json_encode($bad));

/* ── A long list ── */
$long = [];
for ($n = 1; $n <= 300; $n++) $long[] = bd_test_rule($n, 'Example.Alert', array_map($customer, range(1, 100)));
$body = json_encode(bd_test_rules($long));
$list = mp_bd_exclusions_read('8west', $raw, static fn(string $url, array $headers, int $seconds, int $max): array => ['status' => 200, 'error' => strlen($body) > $max ? 'response_too_large' : '', 'body' => $body]);
ft_same([true, true, 300], [strlen($body) > MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES, $list['ok'], count($list['data'] ?? [])], 'many rules for many clients are more than other answers may be');

/* ── Closed answers ── */
$read = static function (array $answer) use ($raw, $ep, $customer): array {
    return mp_bd_control_read('8west', $customer(1), $ep, $raw, static fn(): array => ['status' => 200, 'error' => '', 'body' => json_encode($answer)]);
};
$binding = ['tenant' => '8west', 'customer_id' => $customer(1), 'company_ref' => 'cmp_' . sprintf('%032d', 1), 'mapping_revision' => 1];
ft_same(true, $read(bd_test_control($binding, $ep))['ok'], 'a computer');
foreach (['another client' => ['binding' => ['customer_id' => $customer(2)] + $binding], 'one more key' => ['more' => 1], 'old' => ['observed_at' => bd_test_time(2000)], 'a replay' => ['source_mode' => 'replay']] as $what => $set) {
    ft_same(false, $read($set + bd_test_control($binding, $ep))['ok'], $what);
}
ft_same(false, $read(bd_test_control($binding, 'ep_' . str_repeat('3', 32)))['ok'], 'another computer');
ft_same(false, $read(bd_test_control($binding, $ep, ['isolated' => 'yes']))['ok'], 'a state that is none');

/* ── A client that is deleted ── */
$clear();
$pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(40,1,'Gone')");
$row = $ask('exclusion_add', ['client' => ['id' => 40, 'suite_customer_id' => $customer(1)]] + $rule)['row'];
$pdo->exec('DELETE FROM clients WHERE id = 40');
ft_same([null, 'done'], [($row = mp_bd_action_row($pdo, (int)$row['id']))['client_id'], $row['state']], 'what was done stays written down');
$clear();

/* ── Before the migration, and other tenants ── */
$row = $ask('isolate')['row'];
$pdo->exec("INSERT INTO tenants(id,slug,name,status) VALUES(77,'other','Other','active')");
$pdo->exec('UPDATE bitdefender_actions SET tenant_id = 77');
ft_same([null, null, []], [mp_bd_action_row($pdo, (int)$row['id']), mp_bd_action_latest($pdo, 10, ['isolate']), mp_bd_cut_off_computers($pdo)], "another tenant's is not seen");
ft_same([0, 'running'], [$pass(time() + 90100)['checked'], $one('SELECT state FROM bitdefender_actions WHERE id=?', [$row['id']])], 'nor touched');
$pdo->exec('DROP TABLE bitdefender_actions');
ft_same([[], null, 0], [mp_bd_cut_off_computers($pdo), mp_bd_action_latest($pdo, 10, ['isolate']), $pass()['checked']], 'nothing breaks before the migration');
echo "PASS bitdefender actions\n";
