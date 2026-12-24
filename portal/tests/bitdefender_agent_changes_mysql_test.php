<?php
/** Three changes of Bitdefender's agent on one computer: a module, uninstall and logs. What is sent, what comes back and what is said about it. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
function ft_true(bool $so, string $what): void { ft_same(true, $so, $what); }
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'], 'customer_actions_key_id' => 'changer', 'customer_actions_hmac_secret' => bin2hex(random_bytes(32)),
    'customer_modules_enabled' => true, 'customer_uninstall_enabled' => true, 'customer_logs_enabled' => true];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway, 'base_url' => 'https://portal.example.invalid', 'alerts' => ['email_to' => ['alerts@example.test']]]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-24_bitdefender_actions.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');
$customer = '00000001-89ab-4def-8123-456789abcdef';
$pdo->prepare("UPDATE clients SET name='Acme', suite_customer_id=? WHERE id=1")->execute([$customer]);
$pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
    VALUES(10,1,1,UUID(),?,'PC-10','Windows 11','1.32.0','[]',UTC_TIMESTAMP(),0)")->execute([bin2hex(random_bytes(32))]);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_actions.php";
require_once __DIR__ . '/bitdefender_action_fixture.php';
$raw = cfg('security_gateway');
tenant_bind(1);
$admin = ['id' => 1, 'role' => 'admin', 'username' => 'boss', 'full_name' => 'The Boss'];
$ep = 'ep_' . str_repeat('1', 32);
$new = static fn(): object => (object)['computers' => [$ep => []], 'actions' => [], 'rules' => [], 'asked' => [], 'sent' => [], 'fail' => []];
$g = $new();
$mails = [];
$off = ['module' => 'firewall', 'enabled' => false];
$ask = static function (string $kind, array $request = [], ?array $config = null) use (&$g, $pdo, $raw, $admin, $customer, $ep): array {
    return mp_bd_action_ask($pdo, '8west', $config ?? $raw, $admin, ['kind' => $kind, 'client' => ['id' => 1, 'suite_customer_id' => $customer], 'agent_id' => 10,
        'subject' => 'PC-10', 'target_ref' => $ep, 'request' => ['computer_name' => 'PC-10'] + $request], bd_test_action_gateway($g));
};
$check = static function (array $row, ?int $now = null) use (&$g, $pdo, $raw): array { return mp_bd_action_check($pdo, '8west', $raw, $row, bd_test_action_gateway($g), $now); };
$pass = static function (?int $now = null) use (&$g, &$mails, $pdo, $raw): array {
    return mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, bd_test_action_gateway($g), static function (array $to, string $subject, string $body) use (&$mails): bool {
        $mails[] = [$subject, strtok($body, "\n"), $body];
        return true;
    }, $now);
};
$audits = static fn(): array => $pdo->query("SELECT action, detail FROM audit_log WHERE action LIKE 'bitdefender_change%' ORDER BY id")->fetchAll(PDO::FETCH_NUM);
$clear = static function () use (&$g, &$mails, $new, $pdo): void { $pdo->exec('DELETE FROM bitdefender_actions'); $pdo->exec("DELETE FROM audit_log WHERE action LIKE 'bitdefender_change%'"); $g = $new(); $mails = []; };
/** Bitdefender says what came of one. $after: the modules that are not on by then, for a change of a module. */
$ends = static function (array $row, string $state, string $reason = '', ?array $after = null) use (&$g): void {
    $ended = bd_test_action_ended($g->actions[$row['idempotency_key']], $state, $reason, false);
    if ($after !== null) $ended['after'] = ['isolated' => false, 'modules' => array_replace(array_fill_keys(MP_BD_CONTROL_MODULES, 'enabled'), $after)];
    $g->actions[$row['idempotency_key']] = $ended;
};

/* ── A switch for each ── */
$requests = ['set_module' => $off, 'uninstall' => [], 'collect_logs' => []];
$switches = ['set_module' => 'customer_modules_enabled', 'uninstall' => 'customer_uninstall_enabled', 'collect_logs' => 'customer_logs_enabled'];
$none = array_fill_keys(array_values($switches), false);
foreach ($switches as $kind => $switch) {
    foreach ($requests as $other => $request) {
        $answer = $ask($other, $request, [$switch => true] + $none + $raw);
        ft_same($kind === $other, $answer['ok'], "$switch and $other");
        ft_same($kind === $other ? 1 : 0, count($g->sent), "$switch: what was sent for $other");
        $clear();
    }
    ft_same([false, []], [$ask($kind, $requests[$kind], [$switch => 1] + $raw)['ok'], $g->sent], "$switch is on only when it is true");
}
ft_same(false, $ask('uninstall', [], $none + ['customer_uninstall_moves_enabled' => true] + $raw)['ok'], 'the switch for included places allows nothing by itself');
$clear();

/* ── What is sent ── */
foreach ([['set_module', $off, 'firewall', false], ['set_module', ['module' => 'edr_sensor', 'enabled' => true], 'edr_sensor', true], ['uninstall', [], '', null], ['collect_logs', [], '', null]]
    as [$kind, $request, $module, $enabled]) {
    $answer = $ask($kind, $request);
    $key = $answer['row']['idempotency_key'];
    ft_same([['act' => ['action' => $kind, 'computer_name' => 'PC-10', 'idempotency_key' => $key, 'correlation_id' => $key,
        'actor' => ['type' => 'milepost_user', 'id' => '1', 'role' => 'admin'], 'module' => $module, 'enabled' => $enabled]]], $g->sent, "the body for $kind, as in the contract");
    ft_same([true, 'running'], [$answer['ok'], $answer['row']['state']], "$kind is running");
    ft_same(false, $ask($kind, $request)['ok'], "$kind is not asked for twice");
    ft_same(1, count($g->sent), "nor sent twice: $kind");
    $clear();
}

/* ── Done ── */
$cases = [
    ['set_module', $off, ['firewall' => 'disabled'], 'Switch Firewall off', 'PC-10: Firewall was switched off.'],
    ['set_module', ['module' => 'edr_sensor', 'enabled' => true], [], 'Switch EDR sensor on', 'PC-10: EDR sensor was switched on.'],
    ['uninstall', [], null, 'Uninstall Bitdefender', "PC-10 was taken off the client's list at Bitdefender, and Bitdefender made the uninstall task. A computer that is off gets the task later."],
    ['collect_logs', [], null, "Collect Bitdefender's logs", "Bitdefender finished collecting its logs on PC-10. Whether Milepost got the file is on the page of this computer."],
];
foreach ($cases as [$kind, $request, $after, $label, $done]) {
    $row = $ask($kind, $request)['row'];
    ft_same("$label: on its way. Bitdefender has not confirmed it yet.", mp_bd_action_text($row), "$kind while it runs");
    $ends($row, 'succeeded', '', $after);
    $row = $check($row);
    ft_same(['done', '', null, true, null], [$row['state'], $row['reason'], $row['open_key'], $row['settled_at'] !== null, $row['held_at']], "$kind is done");
    $done .= ' Bitdefender confirmed it at ' . substr(mp_bd_action_confirmed($row)[0], 0, 16) . ' UTC.';
    ft_same($done, mp_bd_action_text($row), "$kind: only what the answer proves");
    $pass();
    ft_same([["Bitdefender: $label", $done]], array_map(static fn(array $mail): array => array_slice($mail, 0, 2), $mails), "$kind: one email");
    foreach (["What: $label - PC-10", 'Client: Acme', 'Asked for by: The Boss', 'https://portal.example.invalid/bitdefender_agent.php?id=10'] as $line) ft_true(str_contains($mails[0][2], $line), "$kind: $line");
    $which = $request === [] ? '' : ' module=' . $request['module'] . ' to=' . ($request['enabled'] ? 'on' : 'off');
    ft_same([['bitdefender_change_asked', "client=1 change=$kind state=sending$which"], ['bitdefender_change_result', "client=1 change=$kind state=done$which ref={$row['action_ref']}"]],
        $audits(), "$kind is written down");
    $clear();
}

/* ── The page can compare the modules before and after ── */
$row = $ask('set_module', $off)['row'];
$ends($row, 'failed', 'other_modules_changed', ['firewall' => 'disabled', 'device_control' => 'disabled']);
$row = $check($row);
ft_same(['failed', 'other_modules_changed'], [$row['state'], $row['reason']], 'other modules changed too');
$result = json_decode($row['result_json'], true);
ft_same(['firewall' => 'disabled', 'device_control' => 'disabled'], array_diff_assoc($result['after']['modules'], $result['before']['modules']), 'which ones is saved');
ft_same('Switch Firewall off: done, but not only that. Other modules changed too. Compare what was on before and after.', mp_bd_action_text($row), 'and said');
$pass();
ft_same(['Bitdefender: Switch Firewall off (other modules changed too)', 'This was done, but not only that. Other modules changed too. Compare what was on before and after.'], array_slice($mails[0], 0, 2), 'also in the email');
ft_same("client=1 change=set_module state=failed module=firewall to=off reason=other_modules_changed ref={$row['action_ref']}", $audits()[1][1], 'and in the audit log');
$clear();
$row = $ask('set_module', $off)['row'];
$ends($row, 'succeeded', '', ['firewall' => 'disabled']);
unset($g->actions[$row['idempotency_key']]['after']['modules']['firewall']);
ft_same('running', $check($row)['state'], 'an answer without one of the modules is no answer');
$ends($row, 'succeeded', '', ['firewall' => 'disabled']);
$g->actions[$row['idempotency_key']]['module'] = 'device_control';
ft_same('running', $check($row)['state'], 'nor is one about another module');
$clear();

/* ── Not known ── */
foreach ($requests as $kind => $request) {
    $row = $ask($kind, $request)['row'];
    $g->actions[$row['idempotency_key']] = ['state' => 'unknown', 'progress' => '', 'reason' => 'no_answer'] + $g->actions[$row['idempotency_key']];
    $row = $check($row);
    ft_same(['unknown', null], [$row['state'], $row['settled_at']], "$kind: not known yet");
    ft_true(str_ends_with(mp_bd_action_text($row), ": it is not known yet whether this was done. Milepost keeps asking, and doesn't send it again."), "$kind says so");
    $ends($row, 'unknown', 'not_confirmed');
    $row = $check($row);
    ft_same(['unknown', true], [$row['state'], $row['settled_at'] !== null], "$kind: never confirmed");
    ft_true(str_ends_with(mp_bd_action_text($row), ': Milepost could not find out whether this was done. Bitdefender did not confirm it in time.'), "$kind says that too");
    $pass();
    ft_true(str_ends_with($mails[0][0], ' (not confirmed)'), "$kind: the email does not call it done");
    ft_same(1, count($g->sent), "$kind was sent once");
    $clear();
}

/* ── A lost answer ── */
foreach ($requests as $kind => $request) {
    $g->lose = true;
    $row = $ask($kind, $request)['row'];
    ft_same(['unknown', null, ''], [$row['state'], $row['settled_at'], $row['action_ref']], "$kind: the answer was lost");
    $pass();
    $row = mp_bd_action_row($pdo, (int)$row['id']);
    ft_same(['running', true], [$row['state'], $row['action_ref'] !== ''], "$kind: found by its key");
    $pass();
    ft_same([1, 1], [count($g->sent), count($g->actions)], "$kind was not sent again");
    $clear();
    $g->fail['act'] = [502, null];
    $row = $ask($kind, $request)['row'];
    unset($g->fail['act']);
    $row = $check($row, time() + 130);
    ft_same(['refused', 'not_sent', []], [$row['state'], $row['reason'], $g->sent], "$kind never arrived, and is not sent by itself");
    $clear();
}

/* ── Refused ── */
foreach ([['set_module', $off, 'modules_unreadable'], ['set_module', $off, 'module_not_changeable'], ['uninstall', [], 'server_not_allowed'], ['collect_logs', [], 'computer_offline'], ['uninstall', [], 'in_progress']]
    as [$kind, $request, $reason]) {
    $g->fail['act'] = [409, $reason];
    $answer = $ask($kind, $request);
    ft_same([false, 'refused', $reason], [$answer['ok'], $answer['row']['state'], $answer['row']['reason']], "$kind: $reason");
    ft_true(str_ends_with($answer['text'], ': not done. ' . MP_BD_ACTION_REASONS[$reason]), "$reason has a sentence");
    ft_same(0, $pass()['mailed'], "$reason: nothing happened, so no email");
    $clear();
}
$g->fail['act'] = [409, 'already_so'];
ft_same('Uninstall Bitdefender: not done. An uninstall was already sent, and what came of it is not known. A computer that was off may still do it. Look in GravityZone.',
    $ask('uninstall')['text'], 'a second uninstall is never sent, and the page says why');
$clear();
echo "PASS bitdefender agent changes\n";
