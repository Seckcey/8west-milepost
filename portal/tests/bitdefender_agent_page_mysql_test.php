<?php
/** The page of Bitdefender's agent on a computer, as people open it: modules, logs, uninstall. Cutting off is switched off all the time. */
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_agent_fixture.php';
$checks = 0;
$same = static function (mixed $expected, mixed $actual, string $label) use (&$checks): void { ft_same($expected, $actual, $label); $checks++; };
$has = static function (string $html, array $with, array $without, string $label) use (&$checks): void {
    foreach ($with as $text) if (!str_contains($html, $text)) throw new RuntimeException("$label: missing \"$text\" in " . substr(trim(preg_replace('/\s+/', ' ', strip_tags($html, '<form><input><h2>'))), -2500));
    foreach ($without as $text) if (str_contains($html, $text)) throw new RuntimeException("$label: must not have \"$text\"");
    $checks++;
};
[$pdo, $app, $gateway] = bd_agent_test_portal(['bitdefender_agent', 'agent', 'file_transfer_api']);
require_once "$app/fake_gateway.php";
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_agent_view.php";
require_once "$app/lib/bitdefender_agent_follow.php";
require_once "$app/bitdefender_action_fixture.php";
tenant_bind(1);
foreach ([[10, 1, '<b>Desk</b>', 'Windows 11 Pro', 0], [11, 1, '', 'Windows Server 2022', 0], [12, 1, '', 'Windows 11 Pro', 1], [13, 1, '', 'Windows 11 Pro', 0], [20, 2, '', 'Windows 11 Pro', 0]] as $computer) bd_agent_test_computer($pdo, ...$computer);
$ref = bd_agent_test_ref(...);
$records = static fn(array $map, array $ago = [], array $more = []) => bd_agent_test_records($pdo, '8west', $gateway, 1, $map, $ago, $more);
$records([1 => 10, 3 => 11]);
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);
$rows = static fn(): int => (int)$one('SELECT COUNT(*) FROM bitdefender_actions');
$work = static fn(string $kind = 'logs'): ?array => mp_bd_agent_work_latest($pdo, 10, $kind);
$clear = static function () use ($pdo): void { foreach (['bitdefender_agent_work', 'file_transfers', 'bitdefender_actions', 'jobs'] as $table) $pdo->exec("DELETE FROM $table"); };

$csrf = bin2hex(random_bytes(32));
$cookies = [];
foreach ([1, 3, 4] as $uid) {
    $sid = bin2hex(random_bytes(16));
    $cookies[$uid] = ['Cookie: EIGHTWEST_RMM=' . $sid];
    core_test_put("$app/sess_$sid", serialize(['uid' => $uid, 'auth_origin' => 'local', 'csrf' => $csrf]));
}
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'session.serialize_handler=php_serialize', '-d', 'opcache.enable=0']);
$settings = ['base_url' => "https://$address"] + require "$app/config/config.php";
$with = static fn(array $change, array $more = []) => core_test_put("$app/config/settings.json", json_encode(['security_gateway' => $change + $gateway] + $more + $settings, JSON_THROW_ON_ERROR));
$with([]);
core_test_put("$app/config/config.php", '<?php return json_decode((string)file_get_contents(__DIR__ . "/settings.json"), true);');
$fresh = static fn(): object => bd_agent_test_gateway([$ref(1) => [], $ref(2) => [], $ref(3) => ['name' => 'PC-11', 'server' => true]]);
$g = $fresh();
/** One request, and after it what the Gateway was asked. */
$send = static function (int $uid, string $route, ?array $post = null) use (&$g, $app, $cookies): array {
    $g->asked = $g->sent = [];
    core_test_put("$app/gateway.state", serialize($g));
    $answer = ft_test_request($route, $post === null ? 'GET' : 'POST', $post === null ? null : http_build_query($post), [...$cookies[$uid], 'Content-Type: application/x-www-form-urlencoded']);
    $g = unserialize(file_get_contents("$app/gateway.state"));
    $problems = trim((string)@file_get_contents("$app/php-errors"));
    if ($answer[0] === 500 || $problems !== '') throw new RuntimeException("$route: $answer[0] " . substr($answer[1], 0, 300) . "\n" . substr($problems, 0, 3000));
    return $answer;
};
$page = 'bitdefender_agent.php?id=10';
$section = static fn(int $uid = 1, int $id = 10): string => $send($uid, "bitdefender_agent.php?id=$id&client=1&fragment=1")[1];
$token = static fn(): string => bin2hex(random_bytes(16));
/** What the page would send for this computer as Bitdefender describes it now. */
$module = static function (string $name = 'firewall', string $enabled = '0') use (&$g, $csrf, $token, $ref): array {
    $states = array_map(static fn(string $module): array => ['name' => $module, 'state' => $g->modules[$module] ?? bd_test_module_states()[$module]], MP_BD_CONTROL_MODULES);
    return ['csrf' => $csrf, 'form' => $token(), 'action' => 'module_change', 'client' => '1', 'record' => $ref(1), 'computer_name' => 'PC-10', 'module' => $name, 'enabled' => $enabled, 'seen' => mp_bd_agent_seen($states)];
};
$uninstall = static fn(string $typed = 'PC-10', string $successor = 'none'): array => ['csrf' => $csrf, 'form' => $token(), 'action' => 'uninstall', 'client' => '1', 'record' => $ref(1), 'computer_name' => 'PC-10', 'typed_name' => $typed, 'successor' => $successor];
$logs = static fn(int $last = 0): array => ['csrf' => $csrf, 'action' => 'logs', 'client' => '1', 'record' => $ref(1), 'last' => (string)$last];
/** This request is refused: nothing is sent or saved, and the page says why. */
$refused = static function (array $post, string $why, string $label, int $saved = 0, int $id = 10) use ($send, $has, $same, $rows, &$g): void {
    $same([303, 0, $saved], [$send(1, "bitdefender_agent.php?id=$id", $post)[0], count($g->sent), $rows()], $label);
    $has($send(1, "bitdefender_agent.php?id=$id")[1], [e($why), 'othing was sent'], [], "$label, and the page says why");
};

/* ── Who may ── */
[$status, $html] = $send(1, $page);
$same([200, []], [$status, $g->asked], 'the page opens without asking Bitdefender');
$has($html, ['data-bd-action-src="bitdefender_agent.php?id=10&amp;client=1&amp;fragment=1"', '&lt;b&gt;Desk&lt;/b&gt;', 'Acme'], ['<b>Desk', 'data-bd-action-form'], 'it says which computer, and has no form yet');
foreach (['a technician' => [3, 'id=10'], "another tenant's computer" => [1, 'id=20'], 'archived' => [1, 'id=12'], 'no such computer' => [1, 'id=99'],
    'more in the address' => [1, 'id=10&more=1'], 'another fragment' => [1, 'id=10&fragment=2']] as $what => [$uid, $query]) {
    foreach ([null, $module(), $logs(), $uninstall()] as $post) $same([404, [], 0], [$send($uid, "bitdefender_agent.php?$query", $post)[0], $g->asked, $rows()], $what);
}
$same(null, bd_agent_test_as(2, static fn(): ?array => mp_bd_isolation_computer($pdo, '10')), "nor for another tenant's administrator");   // who signs in only through 8 West ID
$with(array_fill_keys(['customer_modules_enabled', 'customer_logs_enabled', 'customer_uninstall_enabled'], false));
$same([404, 404], [$send(1, $page)[0], $send(1, $page, $module())[0]], 'all three switched off');
$has($send(1, 'agent.php?id=10')[1], ['</html>'], ['id="bitdefender-agent"'], 'and no card');
$with([]);
$has($send(1, 'agent.php?id=10')[1], ['id="bitdefender-agent"', '<h3>Bitdefender on this computer</h3>', 'See its modules, collect logs, uninstall.', 'Open Bitdefender on this computer', 'href="bitdefender_agent.php?id=10"'], ['id="bitdefender-network"'], 'the way in is on the page of the computer');
$has($send(3, 'agent.php?id=10')[1], ['</html>'], ['id="bitdefender-agent"'], 'not for a technician');
[$status, $html, $headers] = $send(1, "$page&client=1&fragment=1");
$same([200, 'bitdefender-agent', ['GET control']], [$status, $headers['x-milepost-fragment'] ?? null, $g->asked], 'the section asks once');
$parts = ['modules' => ['>Modules</h2>', $module()], 'logs' => ["Bitdefender's logs</h2>", $logs()], 'uninstall' => ['Uninstall Bitdefender</h2>', $uninstall()]];
$at = array_map(static fn(array $part): int|false => strpos($html, $part[0]), $parts);
$same(true, $at['modules'] !== false && $at['modules'] < $at['logs'] && $at['logs'] < $at['uninstall'], 'the three parts in their order');
foreach ($parts as $part => [$heading, $post]) {
    $with(["customer_{$part}_enabled" => false]);
    $has($section(), array_column(array_diff_key($parts, [$part => 1]), 0), [$heading], "$part switched off");
    $same([400, [], 0, null], [$send(1, $page, $post)[0], $g->asked, $rows(), $work()], "$part switched off: its form is refused");
    $with([]);
    foreach ([[403, array_diff_key($post, ['csrf' => 1])], [403, ['csrf' => 'wrong'] + $post], [400, $post + ['more' => '1']], [400, array_slice($post, 0, -1)]] as [$expected, $bad]) {
        $same([$expected, [], 0, null], [$send(1, $page, $bad)[0], $g->asked, $rows(), $work()], "$part: a wrong form changes nothing");
    }
}
foreach ([['module' => 'other'], ['enabled' => '2'], ['form' => 'x']] as $bad) $same([400, []], [$send(1, $page, $bad + $module())[0], $g->asked], 'nor one with a wrong value');

// Before the migration ran, what needs our Agent is not offered. Modules need only Bitdefender.
$pdo->exec('RENAME TABLE bitdefender_agent_work TO away');
$has($section(), ['>Modules</h2>'], ["Bitdefender's logs</h2>", 'Uninstall Bitdefender</h2>'], 'without the table only modules');
foreach ([$logs(), $uninstall()] as $post) $same([400, [], 0], [$send(1, $page, $post)[0], $g->asked, $rows()], 'without the table: its form is refused');
$has($send(1, 'agent.php?id=10')[1], ['id="bitdefender-agent"', 'See its modules.'], ['collect logs', 'uninstall.'], 'the card too');
$pdo->exec('RENAME TABLE away TO bitdefender_agent_work');
// The page was open in the background while someone moved the computer to another client: nothing of that one comes under the old name.
$g->asked = [];
foreach (['client=2&', ''] as $was) {
    [$status, $html, $headers] = $send(1, "$page&{$was}fragment=1");
    $same([200, 'bitdefender-agent', []], [$status, $headers['x-milepost-fragment'] ?? '', $g->asked], 'the section says so, and Bitdefender is not asked');
    $has($html, ['By now this computer belongs to another client.', 'href="bitdefender_agent.php?id=10"', 'role="alert"'], ['<form', 'data-bd-a', '<h2'], 'and has nothing to press');
}
// The same for a form.
foreach (['modules' => $module(), 'logs' => $logs(), 'uninstall' => $uninstall()] as $part => $post) {
    $refused(['client' => '2'] + $post, 'belongs to another client', "$part: a form of an earlier client");
    $refused(['record' => $ref(2)] + $post, 'another record at Bitdefender', "$part: a form of another record");
    $same([[], null], [$g->asked, $work()], "$part: nothing began");
}

/* ── No answer, no record ── */
$g->down = true;
$same([303, 0], [$send(1, $page, $module())[0], $rows()], 'Bitdefender does not answer: nothing is sent');
$has($send(1, $page)[1], ['Milepost could not read from Bitdefender', 'Nothing was sent.'], [], 'and the page says so');
$same([503, false], [($answer = $send(1, "$page&client=1&fragment=1"))[0], str_contains($answer[1], 'data-bd-action-form')], 'without an answer there is no form');
$g->down = false;
$records([3 => 11]);
$has($send(1, $page)[1], ['does not know which record'], ['data-bd-action-src', '>Modules</h2>'], 'no record: it says so and asks nobody');
$same([303, [], 0, null], [$send(1, $page, $logs())[0], $g->asked, $rows(), $work()], 'and nothing begins');
$send(1, $page);
$records([1 => 10, 3 => 11]);

/* ── Modules ── */
// As nearly every computer is: a module that Milepost never changes is off. It may be not installed, so nothing can be changed.
$unreadable = e(MP_BD_ACTION_REASONS['modules_unreadable']);
foreach (["by the Gateway's word" => ['modules_unreadable', []], "by the modules' states" => ['', ['user_control' => 'disabled', 'power_user' => 'disabled']]] as $what => [$can, $states]) {
    [$g->can, $g->modules] = [['set_module' => $can], $states];
    $html = $section();
    $has($html, ["<p class=\"bd-notice\">$unreadable</p>", 'id="bd-modules"', '<strong>Firewall</strong>', '<strong>User control</strong>', 'Off can also mean that a module is not installed.', 'id="bd-collect-logs"', 'id="bd-do-uninstall"'],
        ['id="bd-switch-', '<details', '<th scope="col">Change</th>', 'Milepost never changes this one'], "the list without a switch, $what");
    $same([1, 16, 32], [substr_count($html, $unreadable), substr_count($html, 'data-label="State"'), substr_count(substr($html, strpos($html, 'id="bd-modules"'), strpos($html, "Bitdefender's logs</h2>") - strpos($html, 'id="bd-modules"')), '<td')], "it is said once, $what");
    $refused($module(), MP_BD_ACTION_REASONS['modules_unreadable'], "nor may one be sent, $what");
}
$g->can = [];
$g->modules = ['device_control' => 'disabled'];
$html = $section();
$has($html, ['Here you can only switch <a href="#bd-module-device_control">Device control</a> on.', 'id="bd-switch-device_control"', 'Device control: Off → On.', e("Can't be changed here now."), 'Without it the computer would have no protection.'], [$unreadable, 'id="bd-switch-firewall"'], 'while one is off, only that one can be switched');
$refused($module(), MP_BD_ACTION_REASONS['modules_unreadable'], 'and no other one may be sent');
$g->modules = ['encryption' => 'unknown'];
$has($section(), ['id="bd-switch-firewall"'], [$unreadable, 'Off can also mean'], 'with nothing off there is no word about it');
$g->modules = [];
$has($section(), ['Firewall: On → Off.</strong> Milepost asks Bitdefender to change only this module.', 'Not known', 'Without it the computer would have no protection.', 'id="bd-switch-firewall"', 'newest version', 'ask for a restart'],
    ['id="bd-switch-antimalware"', 'id="bd-switch-power_user"', 'id="bd-switch-content_control"', $unreadable, 'endpoint'], 'each module, what changes, and why another one can not');
foreach (['another state' => [['modules' => ['device_control' => 'disabled']], [], 'By now the modules at Bitdefender are not as you saw them.'],
    'another record' => [[], ['record' => $ref(2)], 'another record at Bitdefender'], 'another name' => [[], ['computer_name' => 'PC-99'], MP_BD_ACTION_REASONS['computer_changed']],
    'the wrong direction' => [[], ['enabled' => '1'], 'This change is not possible now.'], 'antimalware' => [[], ['module' => 'antimalware'], 'Milepost never changes this one.'],
    'content control' => [[], ['module' => 'content_control'], "This belongs to Bitdefender's web protection."], 'power user' => [[], ['module' => 'power_user'], 'With it on, the person at the computer'], 'busy at Bitdefender' => [['can' => ['set_module' => 'in_progress']], [], MP_BD_ACTION_MODULE_WAITS]] as $what => [$state, $post, $why]) {
    $post += $module();
    $before = clone $g;
    foreach ($state as $key => $value) $g->$key = $value;
    $refused($post, $why, $what);
    [$g->modules, $g->can] = [$before->modules, $before->can];
}
$g->during = bd_agent_test_moves(1, 2);
$refused($module(), 'another record at Bitdefender', 'the list is refreshed while Bitdefender answers');
$records([1 => 10, 3 => 11]);
$g->during = ['UPDATE agents SET is_archived=1 WHERE id=10'];
$same([303, 0], [$send(1, $page, $module())[0], $rows()], 'archived while Bitdefender answers');
$pdo->exec('UPDATE agents SET is_archived=0 WHERE id=10');
$send(1, $page);
$html = $section(1, 11);
$has($html, ['Modules are not changed on a server here', e(mp_bd_uninstall_reason_text('server'))], ['id="bd-switch-', 'id="bd-do-uninstall"'], 'a server has neither form');
$refused(['record' => $ref(3), 'computer_name' => 'PC-11'] + $module(), 'Modules are not changed on a server here', 'nor may one be sent for it', 0, 11);
$refused(['record' => $ref(3), 'computer_name' => 'PC-11', 'typed_name' => 'PC-11'] + $uninstall(), mp_bd_uninstall_reason_text('server'), 'a server is not uninstalled', 0, 11);
$g->computers[$ref(1)] = ['server' => true];
$refused($module(), 'Modules are not changed on a server here', "a server by Bitdefender's word");
$refused($uninstall(), mp_bd_uninstall_reason_text('server'), "and it is not uninstalled by Bitdefender's word");
$g->computers[$ref(1)] = [];

$g->modules = ['edr_sensor' => 'disabled'];
$has($section(), [e("know the client's Bitdefender plan")], ['id="bd-switch-edr_sensor"'], 'EDR without a known plan');
$refused($module('edr_sensor', '1'), "know the client's Bitdefender plan", 'can not be switched on');
$g->plan = 'mspSecurePlus';
$has($section(), ['id="bd-switch-edr_sensor"'], [], 'with a plan that includes it');
$same([303, ['GET control', 'GET plan', 'POST act'], ['edr_sensor', true]], [$send(1, $page, $module('edr_sensor', '1'))[0], $g->asked, [$g->sent[0]['act']['module'], $g->sent[0]['act']['enabled']]], 'it can');
$clear();
$g = $fresh();

// Installed again by hand, and both records are linked. A change goes only to the one the computer has now.
$online = ['online_state' => 'online', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z'), 'last_seen_at' => null];
$records([1 => 10, 2 => 10, 3 => 11], [1 => 86400], [2 => $online]);
$has($section(), ['name="record" value="' . $ref(2) . '"', 'id="bd-switch-firewall"'], ['value="' . $ref(1) . '"'], 'the new record, although Bitdefender gives only the old one a time');
$refused($module(), MP_BD_AGENT_MOVED, 'a form for the old record');
$refused($uninstall(), MP_BD_AGENT_MOVED, 'nor is that one uninstalled');
$same([303, $ref(2)], [$send(1, $page, ['record' => $ref(2)] + $module())[0], $one('SELECT target_ref FROM bitdefender_actions')], 'one for the new record is sent');
$clear();
$g = $fresh();
$records([1 => 10, 2 => 10, 3 => 11], [], [1 => $online, 2 => $online]);
$has($section(), ['more than one record of this computer'], ['id="bd-switch-', 'id="bd-do-uninstall"', 'id="bd-collect-logs"'], 'it can not be told which one is current');
foreach ([1, 2] as $n) foreach ([$module(), $uninstall(), $logs()] as $post) $refused(['record' => $ref($n)] + $post, 'more than one record of this computer', "then nothing goes to record $n");
$records([1 => 10, 3 => 11]);

$form = $module();
[$status, , $headers] = $send(1, $page, $form);
$same([303, $page, ['GET control', 'POST act'], 1, 1], [$status, $headers['location'] ?? null, $g->asked, count($g->sent), $rows()], 'read again, then sent once');
$row = mp_bd_action_latest($pdo, 10, ['set_module']);
$same(['set_module', 'running', $ref(1), 'firewall', false], [$row['kind'], $row['state'], $row['target_ref'], $g->sent[0]['act']['module'], $g->sent[0]['act']['enabled']], 'what was asked for');
$same([303, 0, 1], [$send(1, $page, $form)[0], count($g->sent), $rows()], 'the same form again sends nothing');
$has($section(), ['Switch Firewall off: on its way.', 'data-bd-again="5"'], ['id="bd-switch-'], 'on its way');
$same(['GET receipt'], $g->asked, 'only the receipt is asked for');
// The answer was lost, and Bitdefender would allow a change. Milepost would not take it.
[$was, $g->down] = [$g->actions, false];
$pdo->exec("UPDATE bitdefender_actions SET state='unknown'");
$g->fail = ['receipt' => [503, 'unavailable']];
$has($section(), ['it is not known yet whether this was done', '>Modules</h2>', 'does not know yet whether the change above was done', 'Waiting for the change above.', 'data-bd-again="30"'], ['id="bd-switch-', '<details'], 'while the last one is not known, the list has no form');
$g->fail = [];
$pdo->exec("UPDATE bitdefender_actions SET state='unknown', reason='not_confirmed', settled_at=UTC_TIMESTAMP()");
$has($section(), ['could not find out', 'ask for the same one again: Switch Firewall off.', 'for up to 30 days', 'id="bd-switch-firewall"'], [], 'nobody knows what came of it: how to go on');
// Someone else asks for another module, and it is refused because of that one.
$first = (int)$one('SELECT MAX(id) FROM bitdefender_actions');
$pdo->exec("INSERT INTO bitdefender_actions(tenant_id,client_id,agent_id,customer_id,kind,subject,target_ref,request_json,idempotency_key,state,reason,requested_by,requested_name,created_at,settled_at)
    SELECT tenant_id,client_id,agent_id,customer_id,kind,subject,target_ref,JSON_SET(request_json,'$.module','device_control'),UUID(),'refused','in_progress',4,'Robin Vale',created_at,settled_at FROM bitdefender_actions WHERE id=$first");
$has($section(), ['Switch Firewall off: Milepost could not find out', 'ask for the same one again: Switch Firewall off.', 'Switch Device control off: not done.', e(MP_BD_ACTION_MODULE_WAITS)], [], 'both are shown, so it is clear which one to repeat');
$g->modules = ['user_control' => 'disabled'];
$has($section(), ['Switch Firewall off: Milepost could not find out', 'Switch Device control off: not done. ' . MP_BD_AGENT_MODULE_WAITED, $unreadable], ['ask for the same', 'ask for it again', 'id="bd-switch-'], 'but nobody is told to repeat what is refused here now');
$g->modules = [];
$pdo->exec("UPDATE bitdefender_actions SET reason='modules_unreadable' WHERE id>$first");
$has($section(), ['Switch Device control off: not done.'], ['Switch Firewall off:', 'ask for the same one again'], 'a refusal for another reason is not about the earlier one');
$pdo->exec("UPDATE bitdefender_actions SET reason='in_progress' WHERE id>$first");
$pdo->exec("UPDATE bitdefender_actions SET settled_at=UTC_TIMESTAMP() - INTERVAL 31 DAY WHERE id=$first");
$has($section(), ['Switch Device control off: not done.', 'If the list does not show this one and you still want it, ask for it again.'], ['Switch Firewall off:', 'ask for the same one again', 'ask for the same change again'], 'nor after 30 days, when it holds nothing back any more');
$pdo->exec("DELETE FROM bitdefender_actions WHERE id>$first");
$has($section(), ['Switch Firewall off: Milepost could not find out'], ['ask for the same one again', 'for up to 30 days'], 'then nobody is told to switch it off again');
$pdo->prepare("UPDATE bitdefender_actions SET settled_at=UTC_TIMESTAMP(), result_json=? WHERE id=$first")->execute([json_encode(['completed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 31 * 86400)])]);
$has($section(), ['could not find out'], ['ask for the same one again'], "the time that counts is the Gateway's");
$pdo->exec("UPDATE bitdefender_actions SET result_json=NULL WHERE id=$first");
$pdo->exec("INSERT INTO bitdefender_actions(tenant_id,client_id,agent_id,customer_id,kind,subject,target_ref,request_json,idempotency_key,state,reason,requested_by,requested_name,created_at,settled_at)
    SELECT tenant_id,client_id,agent_id,customer_id,kind,subject,target_ref,JSON_SET(request_json,'$.module','device_control'),UUID(),'refused','in_progress',4,'Robin Vale',created_at,settled_at FROM bitdefender_actions WHERE id=$first");
$pdo->exec("UPDATE bitdefender_actions SET state='done', settled_at=UTC_TIMESTAMP() WHERE id=$first");
$has($section(), ['Switch Device control off: not done.'], ['Switch Firewall off:', 'Firewall was switched'], 'one that is over is not');
$pdo->exec("DELETE FROM bitdefender_actions WHERE id>$first");
$pdo->exec("UPDATE bitdefender_actions SET state='running', reason='', settled_at=NULL");
$has($send(1, 'agent.php?id=10')[1], ['Switch Firewall off: on its way.'], [], 'the card knows it');
$g->modules = ['firewall' => 'disabled', 'device_control' => 'disabled'];
bd_agent_test_ends($g, 'succeeded', '', $g->modules + bd_test_module_states());
$has($section(), ['Firewall was switched off', 'Bitdefender reported before and after: Firewall: On → Off.', 'Changed too, although nobody asked for it:</strong> Device control: On → Off.', 'Avery Quinn'],
    ['data-bd-again', 'Antimalware: On →'], 'what was reported before and after, only the differences');
$same(['GET receipt', 'GET control'], $g->asked, 'and the computer is read again');
$has($send(1, 'agent.php?id=10')[1], ['See its modules, collect logs, uninstall.'], ['Firewall was'], 'what is over is not on the card');
$before = $g->actions;
$pdo->exec("UPDATE bitdefender_actions SET state='running', settled_at=NULL, result_json=NULL, open_key='set_module:x'");
bd_agent_test_ends($g, 'failed', 'other_modules_changed', $g->modules + bd_test_module_states());
$has($section(), [e(mp_bd_action_reason_text('other_modules_changed')), 'before and after: Firewall: On → Off.', 'Changed too, although nobody asked for it:</strong> Device control: On → Off.'], ['Firewall: On, not changed'],
    'Bitdefender calls it failed because another module changed as well: both are shown');
$g->actions = $before;
$pdo->exec("UPDATE bitdefender_actions SET state='done', reason=''");

// Only what was asked for the record it is now. One for another record hides nothing and is not shown.
$insert = $pdo->prepare("INSERT INTO bitdefender_actions(tenant_id,client_id,agent_id,customer_id,kind,subject,target_ref,request_json,idempotency_key,state,reason,requested_by,requested_name,created_at,settled_at)
    SELECT tenant_id,client_id,agent_id,customer_id,kind,subject,?,?,?,?,reason,requested_by,requested_name,created_at,settled_at FROM bitdefender_actions WHERE id=?");
$insert->execute([$ref(2), json_encode(['computer_name' => 'PC-10', 'module' => 'device_control', 'enabled' => true]), 'mpa_' . $token(), 'done', $row['id']]);
$has($section(), ['Firewall was switched off'], ['Device control was'], 'a newer change of another record');
$clear();
$g = $fresh();

/* ── Logs ── */
$has($section(), ['id="bd-collect-logs"', 'name="last" value="0"'], ['data-bd-again'], 'the start of a collection');
$g->can = ['collect_logs' => 'computer_offline'];
$has($section(), ['id="bd-collect-logs"', 'Bitdefender says that the computer is offline now'], [], 'also while the computer is off');
$g->can = ['collect_logs' => 'disabled'];
$has($section(), [e(mp_bd_action_reason_text('disabled'))], ['id="bd-collect-logs"'], 'not when Bitdefender does not allow it');
$g->can = [];
$with([], ['file_transfer' => ['enabled' => false] + $settings['file_transfer']]);
$has($section(), ['File transfer is switched off'], ['id="bd-collect-logs"'], 'nor without file transfer');
$with([]);
foreach (['too old' => ["agent_version='0.0.1'", 'agent_too_old'], 'without word that it can' => ["capabilities_json='[\"powershell_jobs\"]'", 'agent_not_ready'], 'without commands' => ["capabilities_json='[]'", 'not_supported']] as $what => [$change, $why]) {
    $pdo->exec("UPDATE agents SET $change WHERE id=10");
    $has($section(), [e(MP_BD_AGENT_WORK_REASONS[$why])], ['id="bd-collect-logs"'], "an Agent $what: it is not offered");
    $pdo->exec("UPDATE agents SET agent_version='9.9.9', capabilities_json='[\"powershell_jobs\",\"file_transfer\"]' WHERE id=10");
}
$same([303, [], 0], [$send(1, $page, $logs())[0], $g->asked, $rows()], 'it begins, and Bitdefender is not asked yet');
$row = $work();
$same(['prepare', 1], [$row['step'], (int)$row['requested_by']], 'in the name of who pressed');
$same(["client=1 work={$row['id']}", '1', '10', 1], array_values(li_test_row($pdo, "SELECT detail, CONCAT(user_id), CONCAT(agent_id), ip <> '' FROM audit_log WHERE action='bitdefender_logs_asked'", [])), 'and it is in the audit log at once');
$send(1, $page, $logs());
$has($send(1, $page)[1], ['Nothing was started twice.'], [], 'the same form again');
$send(1, $page, $logs((int)$row['id']));
$has($send(1, $page)[1], ['Nothing was started twice.'], [], 'nor a new one while it is under way');
$same(1, (int)$one('SELECT COUNT(*) FROM bitdefender_agent_work'), 'one collection');
$has($section(4), ['makes an empty folder', 'Asked for by Avery Quinn', 'data-bd-again="30"'], ['id="bd-collect-logs"'], 'another administrator sees it');
$same([null, []], [$work()['job_id'], $g->asked], 'and moves nothing');
$has($section(), ['makes an empty folder', 'data-bd-again="10"'], ['id="bd-collect-logs"'], 'whoever asked moves it on');
$same([true, []], [$work()['job_id'] !== null, $g->asked], 'with a job, and Bitdefender is not asked meanwhile');
$has($send(1, 'agent.php?id=10')[1], ['makes an empty folder'], [], 'the card knows it');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() - INTERVAL 1 DAY WHERE id=10');
$pdo->exec("UPDATE jobs SET status='expired'");
bd_agent_test_due($pdo);
$has($section(), ['The computer is off, or not connected to Milepost. Milepost goes on by itself; you can leave this page.'], ['data-bd-again'], 'a computer that is off: it waits, and the page does not ask all the time');
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=10');
/** The computer answers, and whoever asked looks at the page. */
$goes = static function (string $output) use ($pdo, $work, $section): string { bd_agent_test_answers($pdo, $work(), $output); bd_agent_test_due($pdo); return $section(); };
bd_agent_test_due($pdo);
$section();
$has($goes('{"v":1,"ok":true,"free":9000000000}'), ['Bitdefender has the request. It begins when the computer picks it up.'], ['Bitdefender collects its logs'], 'then Bitdefender has it');
$same([1, 'collect_logs', 'running'], [count($g->sent), $g->sent[0]['act']['action'], $one('SELECT state FROM bitdefender_actions')], 'it was asked once');
$key = array_key_last($g->actions);
$g->actions[$key]['progress'] = 'working';
bd_agent_test_due($pdo);
$has($section(), ['Bitdefender collects its logs'], [], 'and collects');
$g->actions[$key]['progress'] = '';
bd_agent_test_due($pdo);
$has($section(), ['has not said yet whether the computer began'], ['Bitdefender collects its logs', 'when the computer picks it up'], 'Bitdefender does not always say how far it is');
$g->actions[$key]['progress'] = 'working';
bd_agent_test_due($pdo);
$section();
// Bitdefender can't be asked for a while.
$g->fail = ['receipt' => [503, 'unavailable']];
bd_agent_test_due($pdo);
$has($section(), ["can&#039;t get news about this from Bitdefender right now, and goes on trying. The last it heard: Bitdefender collects its logs"], ['>Bitdefender collects its logs'], 'then it is only the last that was heard');
$has($send(1, 'agent.php?id=10')[1], ["can&#039;t get news about this from Bitdefender right now"], [], 'also on the card');
$g->fail = [];
bd_agent_test_due($pdo);
$has($section(), ['Bitdefender collects its logs'], ["can&#039;t get news"], 'until it can be asked again');
// Its answer was lost. Whether Bitdefender has it is not known.
[$g->fail, $told] = [['receipt' => [503, 'unavailable']], $one('SELECT result_json FROM bitdefender_actions')];
$pdo->exec("UPDATE bitdefender_actions SET state='unknown', result_json=NULL");
$has($section(), ['is finding out whether it accepted that'], ['Bitdefender collects its logs'], 'not known: it does not say that Bitdefender does it');
$g->fail = [];
$pdo->prepare("UPDATE bitdefender_actions SET state='running', result_json=?")->execute([$told]);
$pdo->exec("UPDATE bitdefender_actions SET state='done'");
$has($send(1, 'agent.php?id=10')[1], ['Bitdefender has collected its logs. Milepost gets the file next.'], ['Bitdefender collects its logs'], 'collected, and nobody has gone on with it yet');
$pdo->exec("UPDATE bitdefender_actions SET state='running'");
bd_agent_test_ends($g, 'succeeded');
bd_agent_test_due($pdo);
$has($section(), ['looks for the file'], [], 'then the file is looked for');
$has($goes('{"v":1,"ok":true,"file":"ST_PC-10.zip","bytes":2097152}'), ['copies the file'], [], 'and copied');
bd_agent_test_fetched($pdo, $work());
// A real file, as the Agent would have sent it.
$bytes = str_repeat('logs', 524288);
$file = li_test_row($pdo, 'SELECT * FROM file_transfers WHERE id=' . (int)$work()['transfer_id'], []);
file_put_contents(ft_file_path($file, true), $bytes);
chmod(ft_file_path($file), 0600);
$pdo->prepare('UPDATE file_transfers SET stored_bytes=file_bytes, sha256=? WHERE id=?')->execute([hash('sha256', $bytes), $file['id']]);
bd_agent_test_due($pdo);
$has($section(), ['id="bd-logs-download"', 'Download ST_PC-10.zip (2.0 MB)', 'deletes the copy'], [], 'it can be downloaded while the copy is being deleted');
$has($goes('{"v":1,"ok":true,"deleted":true}'), ['Milepost has the logs.', 'action="file_transfer_api.php"', 'name="transfer" value="' . $work()['transfer_id'] . '"', 'id="bd-collect-logs"', 'name="last" value="' . $work()['id'] . '"'],
    ['data-bd-again', 'copy is still on the computer'], 'the logs are here');
// The form as the page has it, by whoever asked and by nobody else.
preg_match('~<form method="post" action="(file_transfer_api\.php)" id="bd-logs-download">(.*?)</form>~s', $section(), $form);
preg_match_all('~name="([a-z]+)" value="([^"]*)"~', $form[2] ?? '', $fields);
$fields = array_combine($fields[1], $fields[2]);
[$status, $body, $headers] = $send(1, $form[1], $fields);
$same([200, hash('sha256', $bytes), true], [$status, hash('sha256', $body), str_contains($headers['content-disposition'] ?? '', 'ST_PC-10.zip')], 'the button downloads the file');
// Someone else collects them again. This file stays where the person who asked for it finds it.
$pdo->exec("INSERT INTO bitdefender_agent_work(tenant_id,client_id,agent_id,kind,step,step_at,reason,requested_by,created_at,updated_at,next_at,ended_at) SELECT tenant_id,client_id,agent_id,kind,'failed',step_at,'no_file',4,created_at,updated_at,next_at,ended_at FROM bitdefender_agent_work WHERE kind='logs'");
$has($section(), ['There is no file with logs', 'The logs you collected before are still here too:', 'id="bd-logs-earlier"', 'name="transfer" value="' . $file['id'] . '"'], ['id="bd-logs-download"'], 'an earlier file can still be downloaded');
$has($section(4), ['There is no file with logs'], ['bd-logs-earlier'], 'only by whoever asked for it');
$pdo->exec("DELETE FROM bitdefender_agent_work WHERE reason='no_file'");
$same([404, 403], [$send(4, $form[1], $fields)[0], $send(1, $form[1], ['csrf' => 'x'] + $fields)[0]], 'not for another administrator, nor without the token');
$same(1, $rows(), 'one change at Bitdefender in all');
$send(1, $page, $logs());
$has($send(1, $page)[1], ['Nothing was started twice.'], [], 'the form of before, after it is over');
$same(1, (int)$one('SELECT COUNT(*) FROM bitdefender_agent_work'), 'begins no second collection');
$has($section(4), ['Only Avery Quinn can download it', 'id="bd-collect-logs"'], ['id="bd-logs-download"'], 'another administrator reads who has it');
$g->down = true;
$has($section(), ['id="bd-logs-download"'], ['id="bd-collect-logs"', 'data-bd-action-form'], 'what Milepost has already does not depend on Bitdefender');
$g->down = false;
$state = $work();
$set = static function (array $change) use ($pdo, $state): void {
    $change += $state;
    $pdo->prepare('UPDATE bitdefender_agent_work SET step=?, reason=?, file_name=?, file_bytes=?, ended_at=? WHERE id=?')->execute([$change['step'], $change['reason'], $change['file_name'], $change['file_bytes'], $change['ended_at'], $state['id']]);
};
$where = MP_BD_LOG_FOLDER . '\\ST_PC-10.zip';
$set(['reason' => 'copy_left']);
$has($section(), ['A copy is still on the computer', $where, 'id="bd-logs-download"'], [], 'a copy that stayed, and where');
$set(['step' => 'too_big', 'file_bytes' => 209715200]);
$has($section(), ['too big for Milepost to copy', $where, '200 MB', 'id="bd-collect-logs"'], [], 'too big: size and path');
$set(['step' => 'failed', 'reason' => 'name_refused']);
$has($section(), [MP_BD_AGENT_WORK_REASONS['name_refused'], $where, '2.0 MB'], [], 'a name Milepost may not fetch: size and path');
$set(['step' => 'failed', 'reason' => 'folder_link']);
foreach (['transfer_failed', 'cancelled', 'transfer_busy'] as $why) {
    $set(['step' => 'failed', 'reason' => $why]);
    $has($section(), [$where, 'Copy it first: collecting the logs again deletes this file', 'id="bd-collect-logs"'], [], "$why: where the only file is, before another collection deletes it");
}
$set(['step' => 'failed', 'reason' => 'no_file']);
$has($section(), ['Milepost did not get the logs.', e(MP_BD_AGENT_WORK_REASONS['no_file'])], [$where], 'without a file there is no path');
$set(['step' => 'failed', 'reason' => 'folder_link', 'file_name' => null]);
$has($section(), ['Milepost did not get the logs.', e(MP_BD_AGENT_WORK_REASONS['folder_link'])], [$where], 'nor when none was found');
$set([]);
$pdo->exec('UPDATE file_transfers SET created_at=created_at - INTERVAL 25 HOUR, expires_at=expires_at - INTERVAL 25 HOUR');
$has($section(), ['deleted them after 24 hours', 'id="bd-collect-logs"'], ['id="bd-logs-download"', 'Milepost has the logs.'], 'after 24 hours it is gone, and one can begin again');
$same(404, $send(1, 'file_transfer_api.php', $fields)[0], 'nor can it be downloaded');
// The collection of an earlier client is not shown, and is not in the way.
$pdo->exec('UPDATE bitdefender_agent_work SET client_id=2');
$has($section(), ['id="bd-collect-logs"', 'name="last" value="0"'], ['Asked for by'], "another client's collection is not shown");
$same([303, 2], [$send(1, $page, $logs())[0], (int)$one('SELECT COUNT(*) FROM bitdefender_agent_work')], 'and a new one begins');

/* ── Every reason has a sentence of its own ── */
$source = file_get_contents(__DIR__ . '/../lib/bitdefender_agent_work.php') . file_get_contents(__DIR__ . '/../lib/bitdefender_agent_scripts.php');
preg_match_all("/'([a-z]+(?:_[a-z]+)*)'/", $source, $found);
$known = array_keys(MP_BD_AGENT_WORK_REASONS);
$used = array_values(array_unique([...array_intersect($found[1], $known), ...MP_BD_AGENT_REFUSALS]));
preg_match_all("/mp_bd_agent_work_(?:end|wait|again)\([^;\n]*?'([a-z]+(?:_[a-z]+)*)'(?:, \d+)?\)/", $source, $direct);
preg_match_all("/(?:\\\$no\(|'reason' => |\\\$reason = |\? |: )'([a-z]+(?:_[a-z]+)+)'/", $source, $more);
$steps = ['prepare', 'collect', 'find', 'fetch', 'clean', 'ready', 'too_big', 'failed', 'check', 'removed', 'not_confirmed', 'step_at', 'created_at', 'too_old'];
$missing = array_values(array_diff([...$direct[1], ...$more[1], ...MP_BD_AGENT_REFUSALS], $known, $steps));
$same([], $missing, 'every reason the work can carry is known to the page');
$same([], array_values(array_diff($known, $used)), 'and it has none that nothing uses');
$same(count(MP_BD_AGENT_WORK_REASONS), count(array_unique(MP_BD_AGENT_WORK_REASONS)), 'each has a sentence of its own');
foreach (MP_BD_AGENT_WORK_REASONS as $reason => $text) {
    if (!str_ends_with($text, '.') || preg_match('/endpoint|—|_/', $text)) throw new RuntimeException("The sentence of $reason");
    foreach (['collect', 'failed'] as $step) $has(mp_bd_agent_logs_text(['step' => $step, 'reason' => $reason], null), [$text], [], "$step because of $reason");
}
$has(mp_bd_agent_logs_text(['step' => 'failed', 'reason' => 'collect_refused'], ['reason' => 'computer_changed']), [MP_BD_ACTION_REASONS['computer_changed']], [], "and Bitdefender's own reason with it");
foreach (['prepare', 'collect', 'find', 'fetch', 'clean', 'check'] as $step) $has(MP_BD_AGENT_WORK_STEPS[$step], ['.'], [], "a sentence for $step");
$clear();
$g = $fresh();

/* ── Uninstall ── */
$has($section(), ['name="successor" value="none"', 'id="bd-do-uninstall"', "Type the computer's name to confirm: <strong>PC-10</strong>", 'does not protect PC-10 any more', "The client's bill in Coastmark does not change", "You can't take it back here"], ["client's included protection.</strong>"], 'what it means, and a name to type');
$refused($uninstall('PC-11'), 'The name you typed is not PC-10.', 'another name typed');
$refused($uninstall(''), 'The name you typed is not PC-10.', 'no name typed');
$refused(['record' => $ref(2)] + $uninstall(), 'another record at Bitdefender', 'another record than the person saw');
$refused(['computer_name' => 'PC-99'] + $uninstall(), MP_BD_ACTION_REASONS['computer_changed'], 'another name than the person saw');
$g->during = bd_agent_test_moves(1, 2);
$refused($uninstall(), 'another record at Bitdefender', 'the list is refreshed while Bitdefender answers');
$records([1 => 10, 3 => 11]);
$g->can = ['uninstall' => 'in_progress'];
$has($section(), [e(MP_BD_ACTION_REASONS['in_progress'])], ['id="bd-do-uninstall"'], 'Bitdefender does not allow it now');
$refused($uninstall(), MP_BD_ACTION_REASONS['in_progress'], 'and it is not sent');
$g->can = ['uninstall' => 'already_so'];
$already = mp_bd_action_reason_text('already_so', 'uninstall');
$same(false, $already === mp_bd_action_reason_text('already_so'), 'an uninstall has its own sentence for this');
$has($section(), [e($already)], ['id="bd-do-uninstall"'], 'one was sent already, from here or not: no form');
$refused($uninstall(), $already, 'and no second one');
$g->can = [];
// What Milepost knows by itself may change while Bitdefender answers.
$g->during = ["UPDATE agents SET os_name='Windows' WHERE id=10"];
$refused($uninstall(), mp_bd_uninstall_reason_text('edition_unknown'), 'a reason that appears between opening and sending');
$has($section(), [e(mp_bd_uninstall_reason_text('edition_unknown'))], ['id="bd-do-uninstall"'], 'then there is no form');
$pdo->exec("UPDATE agents SET os_name='Windows 11 Pro' WHERE id=10");
// The rules themselves have a test of their own. Here: whatever they answer is what the page does.
$path = "$app/lib/bitdefender_uninstall_rules.php";
$rules = file_get_contents($path);
core_test_put($path, str_replace('function mp_bd_uninstall_check(', "function mp_bd_uninstall_check(PDO \$pdo, array \$agent, array \$raw): array { return json_decode(file_get_contents(__DIR__ . '/../rule.json'), true); }\nfunction unused_mp_bd_uninstall_check(", $rules, $count));
$same(1, $count, 'the answer of the rules is set');
$rule = static fn(string $reason, ?array $replacement = null, bool $place = false) => core_test_put("$app/rule.json", json_encode(['ok' => $reason === 'ok', 'reason' => $reason, 'place' => $place, 'replacement' => $replacement]));
$other = ['agent_id' => 13, 'name' => 'New <i>one</i>', 'state' => 'proposed'];
$body = substr($rules, (int)strpos($rules, 'function mp_bd_uninstall_reason_text'));
preg_match_all("/^\s+'([a-z_]+)' =>/m", $body, $reasons);
$reasons = array_diff($reasons[1], ['ok']);
$same(true, count($reasons) >= 9, 'the reasons were found');
foreach ($reasons as $reason) {
    $rule($reason, null, str_starts_with($reason, 'place') || $reason === 'replacement_first');
    $why = mp_bd_uninstall_reason_text($reason);
    $has($section(), [e($why)], ['id="bd-do-uninstall"'], "refused: $reason");
    $refused($uninstall(), $why, "not sent: $reason");
}
$rule('ok', $other, true);
$has($section(), ['id="bd-do-uninstall"', "client's included protection.</strong>", 'New &lt;i&gt;one&lt;/i&gt;', 'Whoever recorded the replacement opens', 'presses Install replacement', 'Finish replacement', 'name="successor" value="place:13"'], ['<i>one'], 'with an included place: what comes next');
foreach (['none', 'place:', 'place:11'] as $seen) $refused($uninstall('PC-10', $seen), MP_BD_AGENT_OTHER_SUCCESSOR, "another replacement than the person saw: $seen");
core_test_put("$app/rule.json", json_encode(['ok' => true, 'reason' => 'ok', 'place' => false, 'replacement' => null, 'doubts' => $doubts = [['agent_id' => 11, 'name' => 'Old <b>desk</b>', 'paid' => true], ['agent_id' => 13, 'name' => '', 'paid' => false]]]));
$has($section(), ['id="bd-do-uninstall"', 'Staff called a record of Old &lt;b&gt;desk&lt;/b&gt; at Bitdefender an old one of this computer. It has a paid Secure Plus order.', 'a record of another computer at', "client's included protection.</strong> If both are the same computer"], ['<b>desk'], 'a computer that may be the same one is named');
$saw = mp_bd_agent_successor(['place' => false, 'doubts' => $doubts]);
$has($section(), ['name="successor" value="' . $saw . '"'], [], 'the form knows what it warned about');
foreach (['none', mp_bd_agent_successor(['place' => false, 'doubts' => [$doubts[1]]]), mp_bd_agent_successor(['place' => false, 'doubts' => [['paid' => false] + $doubts[0], $doubts[1]]])] as $seen) {
    $refused($uninstall('PC-10', $seen), MP_BD_AGENT_OTHER_SUCCESSOR, 'another warning than the person saw');
}
$same([303, 'uninstall'], [$send(1, $page, $uninstall('PC-10', $saw))[0], $g->sent[0]['act']['action']], 'whoever saw it may go on');
$clear();
$g = $fresh();
$rule('ok');
$form = $uninstall(' pc-10 ');
$same([303, ['GET control', 'POST act'], 'uninstall', 1], [$send(1, $page, $form)[0], $g->asked, $g->sent[0]['act']['action'], $rows()], 'sent once');
$same([303, 0, 1], [$send(1, $page, $form)[0], count($g->sent), $rows()], 'the same form again sends nothing');
$refused($uninstall(), 'never asks twice', 'nor does a new one', 1);
$has($section(), ['Being uninstalled', '<strong>At Bitdefender:</strong>', '<strong>On the computer:</strong>', 'has not checked yet', 'data-bd-again="5"'], ['id="bd-do-uninstall"', '>Modules</h2>', 'id="bd-collect-logs"', '>Removed</span>'], 'under way');
$pdo->exec('UPDATE bitdefender_actions SET created_at=created_at - INTERVAL 10 MINUTE');
$has($section(), ['Being uninstalled', 'data-bd-again="60"'], [], 'after some minutes the page asks less often');
$pdo->exec('UPDATE bitdefender_actions SET created_at=created_at + INTERVAL 10 MINUTE');
bd_agent_test_ends($g, 'succeeded');
$has($section(), ['Removal not confirmed yet', 'has not checked yet', 'Treat this computer as unprotected from now on.', 'Once this page says Removed, ', 'install Bitdefender again', 'data-bd-again="60"'], ['>Removed</span>', 'id="bd-do-uninstall"'], "Bitdefender's word alone is not enough");
$same(['begun' => 1, 'refused' => 0, 'failed' => 0], mp_bd_uninstall_follow($pdo), 'the background job begins the check');
$has($section(), ['looks whether Bitdefender is still', 'data-bd-again="10"'], ['>Removed</span>'], 'our Agent looks');
bd_agent_test_answers($pdo, $work('removal'), '{"v":1,"ok":true,"installed":true}');
bd_agent_test_due($pdo);
$has($section(), ['Removal not confirmed yet', 'Bitdefender is still installed on the computer.', 'you can leave this page', 'data-bd-again="60"'], ['>Removed</span>'], 'still installed: the page looks again too');
$pdo->exec("UPDATE bitdefender_agent_work SET reason='offline'");
$has($section(4), ['Waiting for this computer: it is off'], ['>Removed</span>'], 'the computer is off');
$pdo->exec("UPDATE bitdefender_agent_work SET step='not_confirmed', reason='waited_too_long', ended_at=UTC_TIMESTAMP(), open_key=NULL");
$has($section(), ['Not confirmed. It was not done within 7 days. Look on the computer itself.', 'Once you have seen on the computer that it is gone, ', '>Removal not confirmed</span>'], ['>Removed</span>', 'data-bd-again', 'Removal not confirmed yet'], 'never confirmed');
$pdo->exec("UPDATE bitdefender_actions SET state='unknown', reason='not_confirmed'");
$rule('ok', $other, true);
foreach ([[1 => 10, 3 => 11], [3 => 11]] as $map) {
    $records($map);
    $has($section(), ['>Removal not confirmed</span>', "Neither Bitdefender nor Milepost's Agent could confirm", 'Once you have seen on the computer that it is gone, go on with', 'New &lt;i&gt;one&lt;/i&gt;', 'press Install replacement there'], ['Removal not confirmed yet', 'Install Bitdefender again', '>Removed</span>'],
        'neither ever confirmed it: what comes next is still there');
}
$has($send(1, $page)[1], ['>Removal not confirmed</span>', 'go on with'], ['Install Bitdefender again'], 'also when the page is only opened and Bitdefender has no record any more');
$records([1 => 10, 3 => 11]);
$rule('ok');
$pdo->exec("UPDATE bitdefender_actions SET state='done', reason=''");
$pdo->exec("UPDATE bitdefender_agent_work SET step='check', reason='', ended_at=NULL, open_key='removal:10', job_id=NULL");
bd_agent_test_due($pdo);
$section();
bd_agent_test_answers($pdo, $work('removal'), '{"v":1,"ok":true,"installed":false}');
bd_agent_test_due($pdo);
$has($section(), ['>Removed</span>', 'Bitdefender does not protect this computer any more.', 'did not find Bitdefender'], ['Removal not confirmed yet', 'Treat this computer', 'data-bd-again', 'Once this page says'], 'removed, with both');
// Bitdefender has not confirmed it, and may never do so. Our Agent looked, and that is what counts.
foreach (["state='running', settled_at=NULL" => 'At Bitdefender:</strong> On its way.', "state='unknown', settled_at=NULL" => 'Milepost keeps asking', "state='unknown', reason='not_confirmed'" => 'could not find out'] as $change => $says) {
    $pdo->exec("UPDATE bitdefender_actions SET $change");
    $g->asked = [];
    $g->fail = ['receipt' => [503, 'unavailable']];
    $has($section(), ['>Removed</span>', $says, 'Bitdefender does not protect this computer any more.', 'Install Bitdefender again'], ['Being uninstalled', 'Removal not confirmed yet', 'Treat this computer', '>Modules</h2>', 'id="bd-do-uninstall"', 'data-bd-again="5"'], "removed, while it is $change at Bitdefender");
    $same(false, in_array('GET control', $g->asked, true), 'and nobody asks about the computer itself');
    $has($send(1, 'agent.php?id=10')[1], ['id="bitdefender-agent"'], ['Uninstall Bitdefender: '], 'nor does the card say that it is under way');
    $g->fail = [];
    $pdo->exec("UPDATE bitdefender_actions SET state='done', reason='', settled_at=UTC_TIMESTAMP()");
}
// Two people pressed at the same moment: the second request was refused, and the first one is still what counts.
$insert->execute([$ref(1), '{"computer_name":"PC-10"}', 'mpa_' . $token(), 'refused', $work('removal')['action_id']]);
$pdo->exec("UPDATE bitdefender_actions SET reason='already_so' WHERE state='refused'");
$has($section(), ['>Removed</span>'], ['id="bd-do-uninstall"', e($already)], 'a refused second request hides nothing');
$pdo->exec("DELETE FROM bitdefender_actions WHERE state='refused'");
$pdo->exec("UPDATE bitdefender_actions SET state='unknown', reason=''");
$rule('ok', $other, true);
$has($section(), ['>Removed</span>', 'Bitdefender may still list this computer for a while.'], ['id="bd-do-uninstall"'], 'with a replacement: Bitdefender may not let it go yet');
$pdo->exec("UPDATE bitdefender_actions SET state='done'");
$has($section(), ['Go on with', 'bitdefender.php', 'New &lt;i&gt;one&lt;/i&gt;', 'Whoever recorded it has to press'], ['Install Bitdefender again', 'may still list'], 'with a replacement: the way to it');
foreach (['job_created' => ['press Finish replacement there', 'press Install replacement'], 'failed' => ['has to be recorded there again first', 'press Install replacement']] as $state => [$says, $not]) {
    $rule('ok', ['state' => $state] + $other, true);
    $has($section(), ['Go on with', $says], [$not], "with a replacement that is $state: what is next there");
}
$rule('replacement_protected', ['state' => 'protected'] + $other, true);
$has($section(), ['>Removed</span>', 'New &lt;i&gt;one&lt;/i&gt; was recorded to take its place, but has Bitdefender', 'Record another computer'], ['press Install replacement', 'Go on with'], 'with one that got Bitdefender in another way: another computer has to be recorded');
$rule('ok', $other, true);
$records([3 => 11]);
$has($send(1, $page)[1], ['>Removed</span>', 'Go on with', 'New &lt;i&gt;one&lt;/i&gt;'], ['Install Bitdefender again', 'data-bd-action-src'], 'also when the page is only opened and Bitdefender has no record any more');
$rule('replacement_first', null, true);
$has($send(1, $page)[1], ["can't get the client's included protection back", 'Record which computer takes its place'], ['Install Bitdefender again'], 'nor is it offered again without a replacement');
$records([1 => 10, 3 => 11]);
$rule('ok');
$records([3 => 11]);
$has($section(), ['>Removed</span>'], ['does not know which record', '>Modules</h2>'], 'Bitdefender has no record of it any more: it still says what came of it');
$records([2 => 10, 3 => 11], [2 => 86400]);
$has($section(), ['>Removed</span>'], ['id="bd-do-uninstall"', '>Modules</h2>'], 'only an earlier record is left, not seen since: it is not taken for the computer');
$refused(['record' => $ref(2)] + $uninstall(), 'never asks twice', 'and nothing is sent for that one', 1);
$pdo->exec("UPDATE bitdefender_actions SET state='unknown', reason=''");
$has($section(), ['>Removed</span>'], ['id="bd-do-uninstall"'], "also when only our Agent says that it is gone");
$pdo->exec("UPDATE bitdefender_agent_work SET step='not_confirmed' WHERE kind='removal'");
$has($section(), ['id="bd-do-uninstall"', '>Modules</h2>'], ['>Removed</span>'], 'an uninstall nobody confirmed says nothing about another record');
$pdo->exec("UPDATE bitdefender_agent_work SET step='removed' WHERE kind='removal'");
$records([1 => 10, 3 => 11], [1 => -60]);
$has($section(), ['>Modules</h2>'], ['>Removed</span>'], 'Bitdefender has seen the same record since: it was installed again by hand');
$pdo->exec("UPDATE bitdefender_actions SET state='done'");
$records([2 => 10, 3 => 11], [2 => -60]);
$has($section(), ['id="bd-do-uninstall"', '>Modules</h2>'], ['>Removed</span>'], 'Bitdefender has seen another record since: it was installed again by hand');
$online = ['online_state' => 'online', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 60), 'last_seen_at' => null];
$records([2 => 10, 3 => 11], [], [2 => $online]);
$has($section(), ['id="bd-do-uninstall"'], ['>Removed</span>'], 'also when it is online and Bitdefender has no other time for it');
$records([1 => 10, 3 => 11], [], [1 => $online]);
$has($section(), ['>Removed</span>'], ['id="bd-do-uninstall"'], 'the record that was uninstalled can stay online there for a while');
$records([1 => 10, 2 => 10, 3 => 11], [1 => 86400], [2 => $online]);
$has($section(), ['id="bd-do-uninstall"', 'name="record" value="' . $ref(2) . '"'], ['>Removed</span>', 'value="' . $ref(1) . '"'], 'both linked, the new one online: it is back, and everything is about the new record');
$ended = $work('removal')['ended_at'];
// Our Agent saw 30 minutes ago that it is gone. Someone installed it again by hand, Bitdefender saw the new record 10 minutes ago, and then
// the computer went off. Bitdefender goes on calling the removed record online. Nothing goes to either until it can be told.
$pdo->exec("UPDATE bitdefender_agent_work SET ended_at=UTC_TIMESTAMP() - INTERVAL 30 MINUTE WHERE kind='removal'");
$still = ['online_state' => 'online', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z'), 'last_seen_at' => null];
$off = ['online_state' => 'offline', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z')];
foreach ([[1 => 10, 2 => 10, 3 => 11], [2 => 10, 1 => 10, 3 => 11]] as $order) {
    $records($order, [2 => 600], [1 => $still, 2 => $off]);
    $has($section(), ['more than one record of this computer'], ['id="bd-switch-', 'id="bd-do-uninstall"', 'id="bd-collect-logs"', '>Removed</span>'], 'removed, installed again by hand and off: it can not be told which one is current');
    $same([], $g->asked, 'and Bitdefender is asked about neither');
    foreach ([1, 2] as $n) foreach ([$module(), $uninstall(), $logs()] as $post) $refused(['record' => $ref($n)] + $post, 'more than one record of this computer', "nothing goes to record $n", 1);
}
// Our Agent looked two hours ago, Milepost read it only now, and Bitdefender has seen the computer an hour ago.
$pdo->exec("UPDATE bitdefender_agent_work SET ended_at=UTC_TIMESTAMP() - INTERVAL 2 HOUR WHERE kind='removal'");
$records([2 => 10, 3 => 11], [2 => 3600]);
$has($section(), ['id="bd-do-uninstall"'], ['>Removed</span>'], 'a contact after our Agent looked counts');
$pdo->prepare("UPDATE bitdefender_agent_work SET ended_at=? WHERE kind='removal'")->execute([$ended]);
$records([1 => 10, 3 => 11]);
// The list ran out: a later installation by hand would not show.
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL 3 DAY, attempted_at=attempted_at - INTERVAL 3 DAY WHERE kind='computers'");
$has($send(1, $page)[1], ['>Was removed</span>', "can't tell whether Bitdefender was installed again since"], ['>Removed</span>', 'does not protect this computer any more'], 'without a current list it is told as of then');
$records([1 => 10, 3 => 11]);
$pdo->exec("UPDATE bitdefender_saved_status SET failed_at=UTC_TIMESTAMP() WHERE kind='computers'");
$has($section(), ['>Was removed</span>', "can't tell whether Bitdefender was installed again since"], ['>Removed</span>', 'does not protect this computer any more'], 'nor after a look at the list that failed');
$records([1 => 10, 3 => 11]);
// Installed again by hand, and nobody has linked the new record yet.
$records([4 => 10, 3 => 11], [4 => -60]);
$pdo->exec("DELETE FROM bitdefender_match_decisions WHERE endpoint_ref='" . $ref(4) . "'");
$has($section(), ['>Was removed</span>', 'Bitdefender has seen a computer with this name since.'], ['>Removed</span>', 'does not protect this computer any more', 'Install Bitdefender again'], 'a record with its name has been seen since');
$pdo->exec("UPDATE bitdefender_saved_status SET payload=REPLACE(payload, 'PC-10', 'PC-77') WHERE kind='computers'");
$has($section(), ['>Removed</span>'], ['has seen a computer with this name'], 'one with another name says nothing');
$records([1 => 10, 3 => 11]);
// Two uninstalls, checked in the wrong order: each has its own check.
$pdo->exec("INSERT INTO bitdefender_agent_work(tenant_id,client_id,agent_id,kind,step,step_at,action_id,requested_by,created_at,updated_at,next_at,ended_at) SELECT tenant_id,client_id,agent_id,kind,'not_confirmed',step_at,1,requested_by,created_at,updated_at,next_at,ended_at FROM bitdefender_agent_work WHERE kind='removal'");
$has($section(), ['>Removed</span>'], [], 'the check of another uninstall does not hide this one');
// The client bought Secure Plus later, and that was installed.
$pdo->exec('CREATE TABLE IF NOT EXISTS customer_security_installations (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT, agent_id INT, state VARCHAR(32), endpoint_ref VARCHAR(36), created_at DATETIME)');
$pdo->exec("INSERT INTO customer_security_installations(tenant_id,agent_id,state,created_at) VALUES(1,10,'installed',UTC_TIMESTAMP() + INTERVAL 1 MINUTE)");
$rule('paid_order');
$has($section(), [e(mp_bd_uninstall_reason_text('paid_order'))], ['>Removed</span>', 'id="bd-do-uninstall"'], 'a paid installation since: the uninstall is over, and the order stands in the way of another one');
$rule('ok');
$pdo->exec('DROP TABLE customer_security_installations');
$has($section(), ['>Removed</span>'], [], 'without one it is not');
$pdo->exec("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,created_at,updated_at)
    VALUES(1,10,'pkg_x','x','succeeded','c','k',1,REPEAT('a',64),UTC_TIMESTAMP() + INTERVAL 1 MINUTE,UTC_TIMESTAMP())");
$has($section(), ['id="bd-do-uninstall"'], ['>Removed</span>'], 'installed again since: the uninstall is over');
echo "PASS bitdefender agent page ($checks checks)\n";
