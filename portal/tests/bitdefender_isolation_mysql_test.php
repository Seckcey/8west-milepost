<?php
/** Cutting a computer off the network: which record at Bitdefender it is, the page as people open it, its card, and what the offline alert says. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$checks = 0;
$same = static function (mixed $expected, mixed $actual, string $label) use (&$checks): void { ft_same($expected, $actual, $label); $checks++; };
$has = static function (string $html, array $with, array $without, string $label) use (&$checks): void {
    foreach ($with as $text) if (!str_contains($html, $text)) throw new RuntimeException("$label: missing \"$text\" in " . substr(trim(preg_replace('/\s+/', ' ', strip_tags($html, '<form><input><h2>'))), -1500));
    foreach ($without as $text) if (str_contains($html, $text)) throw new RuntimeException("$label: must not have \"$text\"");
    $checks++;
};
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'], 'customer_actions_key_id' => 'changer', 'customer_actions_hmac_secret' => bin2hex(random_bytes(32)),
    'customer_isolation_enabled' => true];
[$pdo, $app] = computer_test_portal(['bitdefender_isolate', 'agent'], ['security_gateway' => $gateway, 'alerts' => ['enabled' => true, 'email_to' => ['desk@example.invalid']]]);
foreach (glob(__DIR__ . '/../lib/tenant_ai/*.php') as $file) core_test_put("$app/lib/tenant_ai/" . basename($file), file_get_contents($file));
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql', '2026-12-23_bitdefender_saved_status.sql',
    '2026-12-24_bitdefender_actions.sql', '2026-07-01_phase2_alerting.sql', '2026-07-01_phase2_maint_webhook.sql', '2026-07-01_phase2_telemetry.sql', '2026-07-03_phase4_scripts_automations.sql',
    '2026-07-29_phase6a_script_signal.sql', '2026-08-21_self_healing_v2.sql', '2026-09-22_alert_ignores.sql', '2026-11-16_cron_heartbeats.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-06-30_phase1_realtime.sql'))) as $sql) if (preg_match('/^CREATE TABLE IF NOT EXISTS agent_metrics_latest\b/im', $sql)) $pdo->exec($sql);
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');
foreach (['automations', 'scripts'] as $table) $pdo->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED DEFAULT 1");
foreach (['alert_deliveries', 'maintenance_windows'] as $table) $pdo->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1");
$pdo->exec("ALTER TABLE maintenance_windows ADD purpose ENUM('quiet_hours','restarts_only') NOT NULL DEFAULT 'quiet_hours'");
$pdo->exec('ALTER TABLE agents ADD site_id INT UNSIGNED, ADD group_id INT UNSIGNED, ADD isolated TINYINT DEFAULT 0');
$pdo->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$pdo->exec('CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)');
$pdo->exec('CREATE TABLE policies(id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, doc_json JSON)');
$pdo->exec('CREATE TABLE policy_assignments(id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, policy_id INT UNSIGNED, scope_type VARCHAR(20), scope_id INT UNSIGNED, priority INT, is_enabled TINYINT)');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$ep = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$cmp = 'cmp_' . sprintf('%032d', 1);
foreach ([1, 2] as $id) $pdo->prepare('UPDATE clients SET name=?, suite_customer_id=? WHERE id=?')->execute([$id === 1 ? 'Acme' : 'Birch', $customer($id), $id]);
$agent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,display_name,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
    VALUES(?,1,1,UUID(),?,?,?,'Windows 11','1.32.0','[]',UTC_TIMESTAMP(),?)");
foreach ([[10, '<b>Desk</b>', 0], [11, '', 0], [12, '', 1]] as [$id, $shown, $archived]) $agent->execute([$id, bin2hex(random_bytes(32)), "PC-$id", $shown, $archived]);

$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
$same(1, $count, 'the pages ask the Gateway of this test');
core_test_put("$app/bitdefender_action_fixture.php", file_get_contents(__DIR__ . '/bitdefender_action_fixture.php'));
core_test_put("$app/fake_gateway.php", <<<'PHP_FAKE'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method = 'GET', string $body = ''): array
{
    require_once __DIR__ . '/bitdefender_action_fixture.php';
    $g = unserialize((string)file_get_contents(__DIR__ . '/gateway.state'));
    $answer = bd_test_action_gateway($g)($url, $headers, $timeout, $max, $method, $body);
    file_put_contents(__DIR__ . '/gateway.state', serialize($g));
    return $g->down ? ['status' => 0, 'error' => 'timeout', 'body' => ''] : $answer;
}
PHP_FAKE);
require_once "$app/fake_gateway.php";
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_threat_actions.php";
require_once "$app/lib/alerts.php";
require_once "$app/lib/operator_language.php";
require_once "$app/bitdefender_action_fixture.php";
tenant_bind(1);
$raw = cfg('security_gateway');
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);
$rows = static fn(): int => (int)$one('SELECT COUNT(*) FROM bitdefender_actions');

/* ── Which record it is ── */
$record = static fn(): array => mp_bd_isolation_record($pdo, '8west', $raw, mp_bd_isolation_computer($pdo, '10'));
$list = static function (array $seen) use ($pdo, $raw, $ep, $cmp): void {   // the saved list: record => seen how many seconds ago
    $now = time();
    $ticket = mp_bd_saved_begin($pdo, mp_bd_saved_source('8west', $raw), 1, 'computers');
    mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'company_ref' => $cmp,
        'data' => array_map(static fn(int $n): array => ['endpoint_ref' => $ep($n), 'name' => 'PC-10', 'last_seen_at' => gmdate('Y-m-d\TH:i:s\Z', $now - $seen[$n])], array_keys($seen))]);
};
$link = static fn(int $n) => $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,10,1,?,?,'same_computer')")->execute([$cmp, $ep($n)]);
$has($record()['why'], ['no current list'], [], 'nothing is saved yet');
mp_bd_saved_finish($pdo, mp_bd_saved_begin($pdo, mp_bd_saved_source('8west', $raw), 1, 'computers'), ['state' => 'not_connected']);
$has($record()['why'], ['not connected to a Bitdefender company', 'Client setup'], ['every few minutes'], 'waiting does not connect a client');
$list([1 => 60]);
$same(null, $record()['ref'], 'the same name alone is not enough');
$has($record()['why'], ['does not know which record'], [], 'and the page says why');
$link(1);
$same(['linked' => [$ep(1)], 'ref' => $ep(1), 'why' => ''], array_diff_key($record(), ['current' => 0, 'records' => 0, 'named' => 0]), 'linked');
// Was there any contact since a moment: what the page of an uninstall asks.
$now = time();
$put = static function (array $records) use ($pdo, $raw, $cmp): void {
    mp_bd_saved_finish($pdo, mp_bd_saved_begin($pdo, mp_bd_saved_source('8west', $raw), 1, 'computers'), ['state' => 'ok', 'company_ref' => $cmp, 'data' => $records]);
};
$at = static fn(int $ago): string => gmdate('Y-m-d\TH:i:s\Z', $now - $ago);
$put([['endpoint_ref' => $ep(1), 'name' => 'PC-10', 'online_state' => 'online', 'observed_at' => $at(10), 'last_seen_at' => null],
    ['endpoint_ref' => $ep(3), 'name' => 'Front desk', 'fqdn' => 'pc-10.example.test', 'online_state' => 'online', 'observed_at' => $at(10), 'last_seen_at' => $at(9000)],
    ['endpoint_ref' => $ep(4), 'name' => 'pc-10', 'online_state' => 'offline', 'observed_at' => $at(10), 'last_seen_at' => $at(500)],
    ['endpoint_ref' => $ep(5), 'name' => 'PC-100', 'fqdn' => 'pc-100.example.test', 'online_state' => 'online', 'observed_at' => $at(10), 'last_seen_at' => $at(10)]]);
['records' => $mine, 'named' => $named, 'current' => $current] = $record();
$same([true, [['ref' => $ep(1), 'seen' => 0, 'online' => $now - 10]], [['ref' => $ep(3), 'seen' => $now - 9000, 'online' => $now - 10], ['ref' => $ep(4), 'seen' => $now - 500, 'online' => 0]]],
    [$current, $mine, $named], 'its own record, and those with its name, also by DNS');
$same([true, false, true], [mp_bd_isolation_back($mine, $ep(2), $now - 60), mp_bd_isolation_back($mine, $ep(1), $now - 60), mp_bd_isolation_back($mine, $ep(1), $now - 3700)],
    'online now is contact; for the record that was uninstalled only after an hour');
$same([true, false, false], [mp_bd_isolation_back([$named[1]], $ep(1), $now - 600), mp_bd_isolation_back([$named[1]], $ep(1), $now - 400), mp_bd_isolation_back([], $ep(1), 0)], 'one that is off counts by when it was seen');
$pdo->exec("UPDATE bitdefender_saved_status SET failed_at=UTC_TIMESTAMP() WHERE kind='computers'");
$same([false, [$ep(1)]], [$record()['current'], $record()['linked']], 'after a look that failed the list is not current');
$list([1 => 60]);
$link(2);
$list([1 => 9000, 2 => 60]);
$same($ep(2), $record()['ref'], 'of two records the one last seen');
$list([1 => 60, 2 => 9000]);
$same($ep(1), $record()['ref'], 'whichever comes first in the list');
$list([1 => 500, 2 => 500]);
$same(null, $record()['ref'], 'seen at the same moment: neither');
$has($record()['why'], ['more than one record'], [], 'and why');
/* Bitdefender was installed again by hand: the old record and the new one x staff's answer about the old one x the list x its order. */
$says = $pdo->prepare('UPDATE bitdefender_match_decisions SET decision=? WHERE endpoint_ref=?');
foreach ([   // old and new: [online, seen how many seconds ago or null], and which one the computer has now
    'the new one online, without a time' => [[false, 86400], [true, null], 2],
    'the new one online and seen later' => [[false, 86400], [true, 60], 2],
    'the new one is off by now' => [[false, 86400], [false, 600], 2],
    'the old one still called online, the new one seen later' => [[true, 3600], [true, 60], 2],
    'the old one still called online, the new one without a time' => [[true, 3600], [true, null], null],
    'the old one online, but the new one seen later' => [[true, 86400], [false, 60], null],
    'none online, the new one without a time' => [[false, 86400], [false, null], null],
    'none online and no times' => [[false, null], [false, null], null],
    'both online without a time' => [[true, null], [true, null], null],
    'seen at the same moment' => [[false, 500], [false, 500], null],
    'the old one is in use again' => [[true, 60], [false, 86400], 1],
    // Uninstalled, installed again by hand, and the computer went off within the hour. Bitdefender goes on calling the removed one online.
    'the removed one still called online without a time, the new one seen ten minutes ago and off' => [[true, null], [false, 600], null],
    'the same with the last time of the removed one' => [[true, 1800], [false, 600], null],
    'the same almost an hour after the new one was seen' => [[true, null], [false, 3500], null],
    'the same, and Bitdefender has no time for the new one' => [[true, null], [false, null], null],
    'the same with a time only for the removed one' => [[true, 1800], [false, null], null],
    'the old one still online long after the new one was seen' => [[true, null], [false, 7200], 1],
    'the new one online without a time, the old one seen ten minutes ago' => [[false, 600], [true, null], null],
    'the new one online, no time for the old one' => [[false, null], [true, 60], null],
    'seen at the same moment, one of them online' => [[false, 60], [true, 60], null],
] as $what => [$old, $new, $now2]) foreach (['same_computer', 'old_record'] as $answer) foreach ([true, false] as $hasList) foreach ([false, true] as $turned) {
    $two = [];
    foreach ([1 => $old, 2 => $new] as $n => [$online, $ago]) $two[] = ['endpoint_ref' => $ep($n), 'name' => 'PC-10', 'online_state' => $online ? 'online' : 'offline', 'observed_at' => $at(0), 'last_seen_at' => $ago === null ? null : $at($ago)];
    $put($turned ? array_reverse($two) : $two);
    $says->execute([$answer, $ep(1)]);
    if (!$hasList) $pdo->exec('UPDATE bitdefender_saved_status SET source_hash = REVERSE(source_hash)');
    $is = !$hasList ? null : ($answer === 'old_record' ? 2 : $now2);
    $counts = [$answer === 'same_computer' && in_array($is, [null, 1], true), in_array($is, [null, 2], true)];
    $found = $record();
    $same([$is === null ? null : $ep($is), $is === null, $counts], [$found['ref'], $found['why'] !== '', [mp_bd_isolation_counts($pdo, 10, $ep(1)), mp_bd_isolation_counts($pdo, 10, $ep(2))]],
        "$what; staff on the old one: $answer; list: " . ($hasList ? 'yes' : 'no') . ($turned ? ', turned' : ''));
    if (!$hasList) $pdo->exec('UPDATE bitdefender_saved_status SET source_hash = REVERSE(source_hash)');
}
$pdo->exec("UPDATE bitdefender_match_decisions SET decision='same_computer'");
$pdo->prepare('DELETE FROM bitdefender_match_decisions WHERE endpoint_ref=?')->execute([$ep(2)]);
$list([1 => 60]);

/* ── Why a request is not sent ── */
$binding = ['tenant' => '8west', 'customer_id' => $customer(1), 'company_ref' => $cmp, 'mapping_revision' => 1];
$live = static fn(array $computer = [], array $can = []): array => bd_test_control($binding, $ep(1), $computer, $can);
$refusal = static fn(array $live, array $post = [], string $os = 'Windows 11', string $kind = 'isolate'): ?string => mp_bd_isolation_refusal($kind, $live, ['os_name' => $os], $post + ['record' => $ep(1), 'computer_name' => 'PC-10']);
$same(null, $refusal($live(['name' => 'pc-10'])), 'the computer the person saw');
$same(MP_BD_ACTION_REASONS['computer_changed'], $refusal($live(['name' => 'PC-99'])), 'another name by now');
$has((string)$refusal($live(), ['record' => $ep(2)]), ['another record at Bitdefender'], [], 'another record than the person saw');
$same(MP_BD_ACTION_REASONS['in_progress'], $refusal($live([], ['isolate' => 'in_progress'])), "the Gateway's reason");
foreach (['by its word' => [$live(['server' => true]), 'Windows 11'], 'by ours' => [$live(), 'Windows Server 2022']] as $what => [$server, $os]) {
    $has((string)$refusal($server, [], $os), ['Type its name, PC-10,'], [], "a server $what");
    $same([false, null], [$refusal($server, ['typed_name' => 'PC-11'], $os) === null, $refusal($server, ['typed_name' => ' pc-10 '], $os)], "only its own name will do ($what)");
}
$same(null, $refusal($live(['server' => true, 'isolated' => true]), [], 'Windows 11', 'reconnect'), 'reconnecting a server needs no name');

/* ── The page for real ── */
$csrf = bin2hex(random_bytes(32));
$cookies = [];
foreach ([1, 3] as $uid) {
    $sid = bin2hex(random_bytes(16));
    $cookies[$uid] = ['Cookie: EIGHTWEST_RMM=' . $sid];
    core_test_put("$app/sess_$sid", serialize(['uid' => $uid, 'auth_origin' => 'local', 'csrf' => $csrf]));
}
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'session.serialize_handler=php_serialize']);
$settings = ['base_url' => "https://$address"] + require "$app/config/config.php";
$with = static fn(array $change) => core_test_put("$app/config/settings.json", json_encode(['security_gateway' => $change + $gateway] + $settings, JSON_THROW_ON_ERROR));
$with([]);
core_test_put("$app/config/config.php", '<?php return json_decode((string)file_get_contents(__DIR__ . "/settings.json"), true);');
$g = (object)['computers' => [$ep(1) => []], 'actions' => [], 'rules' => [], 'asked' => [], 'sent' => [], 'fail' => [], 'down' => false];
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
$page = 'bitdefender_isolate.php?id=10';
$form = ['csrf' => $csrf, 'form' => str_repeat('a', 32), 'action' => 'isolate', 'record' => $ep(1), 'computer_name' => 'PC-10'];
[$status, $html] = $send(1, $page);
$same([200, []], [$status, $g->asked], 'the page opens without asking Bitdefender');
$has($html, ['data-bd-action-src="bitdefender_isolate.php?id=10&amp;fragment=1"', '&lt;b&gt;Desk&lt;/b&gt;', 'Acme'], ['<b>Desk', 'data-bd-action-form'], 'it says which computer, and has no form yet');
[$status, $html, $headers] = $send(3, "$page&fragment=1");
$same([200, 'bitdefender-isolation', ['GET control']], [$status, $headers['x-milepost-fragment'] ?? null, $g->asked], 'the section asks once');
$has($html, ['Not cut off', 'Only an administrator can'], ['<form'], 'a technician sees the state and no form');
$same([403, [], 0], [$send(3, $page, $form)[0], $g->asked, $rows()], 'and may not send one');
$has($send(1, "$page&fragment=1")[1], ['id="bd-do-isolate"', 'name="csrf" value="' . $csrf . '"', 'name="computer_name" value="PC-10"'], ['id="bd-do-reconnect"', 'name="typed_name"'], 'an administrator gets the form');
foreach ([[403, array_diff_key($form, ['csrf' => 1])], [403, ['csrf' => 'wrong'] + $form], [400, $form + ['more' => '1']], [400, ['form' => 'x'] + $form]] as [$expected, $post]) $same([$expected, [], 0], [$send(1, $page, $post)[0], $g->asked, $rows()], 'a wrong form changes nothing');
foreach (['another tenant' => 'id=2', 'archived' => 'id=12', 'more in the address' => 'id=10&more=1', 'another fragment' => 'id=10&fragment=2'] as $what => $query) {
    $same([404, 404, []], [$send(1, "bitdefender_isolate.php?$query")[0], $send(1, "bitdefender_isolate.php?$query", $form)[0], $g->asked], $what);
}
$with(['customer_isolation_enabled' => false]);
$same([404, 404, 0], [$send(1, $page)[0], $send(1, $page, $form)[0], $rows()], 'switched off');
$with([]);

$g->down = true;
$same([303, ['GET control'], 0], [$send(1, $page, $form)[0], $g->asked, $rows()], 'Bitdefender does not answer: nothing is sent');
$has($send(1, $page)[1], ['Milepost could not read from Bitdefender', 'Nothing was sent.'], [], 'and the page says so');
$has($send(1, $page)[1], [], ['Nothing was sent.'], 'once');
$same([503, false], [($answer = $send(1, "$page&fragment=1"))[0], str_contains($answer[1], '<form')], 'without an answer there is no form');
$g->down = false;

$has($send(1, 'agent.php?id=10')[1], ['id="bitdefender-network"', 'Cut off from the network…', 'href="bitdefender_isolate.php?id=10"'], [], 'the way in is on the page of the computer');
$has($send(3, 'agent.php?id=10')[1], ['id="bitdefender-network"', 'Check whether it is cut off'], ['Cut off from the network…'], 'a technician can look: someone may have cut it off in GravityZone');

[$status, , $headers] = $send(1, $page, $form);
$same([303, $page, ['GET control', 'POST act'], 1], [$status, $headers['location'] ?? null, $g->asked, count($g->sent)], 'read again, then sent once');
$row = mp_bd_action_latest($pdo, 10, MP_BD_ISOLATION_KINDS);
$same([1, 'isolate', 'running', $ep(1), '<b>Desk</b>'], [$rows(), $row['kind'], $row['state'], $row['target_ref'], $row['subject']], 'and written down');
$has($send(1, "$page&fragment=1")[1], ['Being cut off', 'data-bd-again="5"', 'data-bd-action-src=', 'id="bd-do-reconnect"', 'name="computer_name" value="PC-10"'], ['id="bd-do-isolate"'], 'on its way, and it can be taken back');
$same(['GET receipt'], $g->asked, 'only the receipt is asked for');
$drawn = new DOMDocument();
@$drawn->loadHTML($send(1, "$page&fragment=1")[1]);
$fields = [];
foreach ($drawn->getElementsByTagName('input') as $input) $fields[$input->getAttribute('name')] = $input->getAttribute('value');
$before = [$g, $pdo->query('SELECT * FROM bitdefender_actions')->fetchAll(PDO::FETCH_ASSOC)];
$same([303, ['GET control', 'POST act'], 'reconnect'], [$send(1, $page, $fields)[0], $g->asked, $g->sent[0]['act']['action'] ?? null], 'the form that is drawn takes it back');
$send(1, "$page&fragment=1");
mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, bd_test_action_gateway($g), static fn(): bool => true);
$same([['isolate', 'unknown', 'superseded'], ['reconnect', 'running', '']], $pdo->query('SELECT kind, state, reason FROM bitdefender_actions ORDER BY id')->fetchAll(PDO::FETCH_NUM), 'one request, and the earlier one is over');
$g = $before[0];
$pdo->exec("DELETE FROM bitdefender_actions WHERE kind = 'reconnect'");
$pdo->exec("UPDATE bitdefender_actions SET state = 'running', reason = '', settled_at = NULL, result_json = NULL, mailed_at = NULL, held_at = NULL, ended_at = NULL");

$key = $row['idempotency_key'];
$g->actions[$key] = bd_test_action_ended($g->actions[$key], 'succeeded');
$g->computers[$ep(1)] = ['isolated' => true];
$has($send(1, "$page&fragment=1")[1], ['Cut off from the network</span>', 'Cut off from the network since', 'id="bd-do-reconnect"'], ['id="bd-do-isolate"', 'data-bd-again'], 'cut off');
$same([['GET receipt', 'GET control'], 'done', null], [$g->asked, ...array_values(li_test_row($pdo, 'SELECT state, ended_at FROM bitdefender_actions', []))], 'by its own word');
$same([303, 0, 1], [$send(1, $page, ['typed_name' => ''] + $form)[0], count($g->sent), $rows()], 'the same form again, for a computer that is cut off: nothing is sent');
$g->computers[$ep(1)] = ['isolated' => false];
$same([303, 0, 1], [$send(1, $page, $form)[0], count($g->sent), $rows()], 'nor after someone reconnected it');
$has($send(1, $page)[1], ['role="alert">This form was already sent at', 'nothing was sent again'], [], 'and the page says that this was asked before');
$g->computers[$ep(1)] = ['isolated' => true];

/* ── The change is over, but the computer can't be read ── */
$pdo->exec("UPDATE bitdefender_actions SET state = 'failed', reason = 'task_failed'");
$g->fail['control'] = [503, 'busy'];
[$status, $html] = $send(1, "$page&fragment=1");
$same(503, $status, 'no answer about the computer');
$has($html, ['The Security Gateway is busy', '<p role="status">The last request. Cut off from the network: not done.'], ['Being cut off', 'data-bd-again', '<form'], 'what came of the request is still told');
$pdo->exec("UPDATE bitdefender_actions SET state = 'done', reason = ''");
$has($send(1, "$page&fragment=1")[1], ['<p role="status">Milepost&#039;s own record: Cut off from the network since'], [], 'also when it worked');
$pdo->exec("UPDATE bitdefender_actions SET kind = 'reconnect'");
$has($send(1, "$page&fragment=1")[1], ['The Security Gateway is busy', '<p role="status">The last request. &lt;b&gt;Desk&lt;/b&gt; was connected to the network again.'], [], 'and that it was reconnected');
$pdo->exec("UPDATE bitdefender_actions SET kind = 'isolate'");
$g->fail = [];
$pdo->exec("UPDATE bitdefender_actions SET state = 'failed', reason = 'task_failed'");
$has($send(1, "$page&fragment=1")[1], ['<h2><span class="tag tag-st-open">Cut off from the network</span></h2>', 'role="status">The last request. Cut off from the network: not done.', 'Asked for at '], [], 'cut off in GravityZone after a request that did not work: that is told as the last request, with its time');
$pdo->exec("UPDATE bitdefender_actions SET state = 'done', reason = ''");

/* ── Linked to another record by now ── */
$pdo->exec("UPDATE bitdefender_actions SET target_ref = '{$ep(2)}'");
$same([null, null, []], [...array_values(mp_bd_isolation_known($pdo, 10)), mp_bd_cut_off_computers($pdo)], 'a cut-off of another record says nothing about this computer');
$has($send(1, 'agent.php?id=10')[1], ['Cut off from the network…'], ['Cut off from the network since', 'Reconnect…'], 'nor on its page');
$pdo->exec("UPDATE bitdefender_actions SET target_ref = '{$ep(1)}'");
$same($ep(1), mp_bd_isolation_ref($pdo, 10), 'its record now');
$knows = static fn(): array => [mp_bd_isolation_ref($pdo, 10), mp_bd_isolation_known($pdo, 10)['row'] !== null, mp_bd_isolation_known($pdo, 10)['cut'] !== null, isset(mp_bd_cut_off_computers($pdo)[10])];
$same([$ep(1), true, true, true], $knows(), 'its own cut-off');

/* ── Whether a record counts: staff's answer x the list x the switch ── */
$settings = $CONFIG['security_gateway'];
foreach ([   // staff's answer => [with a list, without one]
    'same_computer' => [true, true],
    'old_record' => [false, false],
    'none' => [false, true],   // on the list only a finished installation or an answer links it
] as $answer => $counts) {
    $pdo->exec('DELETE FROM bitdefender_match_decisions');
    if ($answer !== 'none') $link(1);
    $pdo->prepare('UPDATE bitdefender_match_decisions SET decision = ?')->execute([$answer]);
    foreach ([true, false] as $hasList) {
        if (!$hasList) $pdo->exec('UPDATE bitdefender_saved_status SET source_hash = REVERSE(source_hash)');
        foreach ([true, false] as $on) {
            $CONFIG['security_gateway'] = ['customer_isolation_enabled' => $on] + $settings;
            $want = $counts[$hasList ? 0 : 1];
            $same([$want, $want, $want, $want], [mp_bd_isolation_counts($pdo, 10, $ep(1)), ...array_slice($knows(), 1)],
                "staff: $answer, list: " . ($hasList ? 'yes' : 'no') . ', switched ' . ($on ? 'on' : 'off'));
        }
        if (!$hasList) $pdo->exec('UPDATE bitdefender_saved_status SET source_hash = REVERSE(source_hash)');
    }
}
$CONFIG['security_gateway'] = $settings;
$pdo->exec('DELETE FROM bitdefender_match_decisions');
$link(1);
$pdo->exec("UPDATE bitdefender_match_decisions SET decision = 'old_record'");
$pdo->exec('UPDATE agents SET client_id = 2 WHERE id = 10');
$same([null, false, false, false], $knows(), 'nor after the computer moved to a client without a list');
$pdo->exec('UPDATE agents SET client_id = 1 WHERE id = 10');
$pdo->exec("UPDATE bitdefender_match_decisions SET decision = 'same_computer'");
$same([$ep(1), true, true, true], $knows(), 'as before');
$same(null, mp_bd_isolation_ref($pdo, 999), 'no such computer');

/* ── Asked at 09:57, confirmed at 09:58, read at 10:05: each time says which one it is ── */
$kept = li_test_row($pdo, 'SELECT * FROM bitdefender_actions', []);
$clocks = static function (string $result) use ($pdo, $send, $page, $form, $ep, &$g): array {
    $pdo->prepare("UPDATE bitdefender_actions SET created_at='2026-12-01 09:57:00', settled_at='2026-12-01 10:05:00', result_json=?")->execute([$result]);
    $known = mp_bd_isolation_known($pdo, 10);
    ob_start();
    mp_bd_isolation_card(['id' => 10], $known, true);
    $card = (string)ob_get_clean();
    ob_start();   // a reconnect that did not work after it
    mp_bd_isolation_card(['id' => 10], ['row' => ['kind' => 'reconnect', 'state' => 'failed', 'reason' => 'task_failed', 'created_at' => '2026-12-01 10:30:00', 'settled_at' => '2026-12-01 10:40:00'] + $known['row'], 'cut' => $known['cut']], true);
    $still = (string)ob_get_clean();
    $g->computers[$ep(1)] = ['isolated' => false];
    $send(1, $page, $form);
    $g->computers[$ep(1)] = ['isolated' => true];
    return ['card' => $card, 'still' => $still, 'mail' => mp_bd_action_message($known['row'], ['Acme'], '')[1], 'again' => $send(1, $page)[1], 'alert' => (string)mp_bd_cut_off_offline($known['cut'], null)];
};
$told = $clocks('{"progress":"","completed_at":"2026-12-01T10:58:00+01:00"}');
$has($told['card'], ['Cut off from the network since Dec 1, 2026 09:58 UTC, by '], ['10:05', '09:57'], 'the card: confirmed');
$has($told['still'], ['Cut off from the network since Dec 1, 2026 09:58 UTC. Reconnect to the network: not done.', 'Asked for at Dec 1, 2026 10:30 UTC.'], ['10:05', '10:40'], 'with a request after it: confirmed, and asked');
$has($told['mail'], ['Bitdefender confirmed it at 2026-12-01 09:58 UTC.', 'Asked for at: 2026-12-01 09:57:00 UTC'], ['10:05'], 'the email: confirmed, and asked');
$has($told['again'], ['This form was already sent at 2026-12-01 09:57 UTC', 'Bitdefender confirmed it at 2026-12-01 09:58 UTC.'], ['2026-12-01 10:05'], 'the same form again: asked, and confirmed');
$has($told['alert'], ['on purpose (Dec 1, 09:58 UTC).'], [], 'the offline alert: confirmed');
$told = $clocks('{"progress":""}');
$has($told['card'], ['Milepost saw it at Dec 1, 2026 10:05 UTC; when Bitdefender confirmed it is not known'], ['since'], 'without the time of the confirmation: read, and it says so');
$has($told['still'], ['Milepost saw it at Dec 1, 2026 10:05 UTC; when Bitdefender confirmed it is not known'], ['since'], 'also with a request after it');
foreach (['mail', 'again'] as $where) $has($told[$where], ['Milepost saw it at 2026-12-01 10:05 UTC. When Bitdefender confirmed it is not known.'], ['Bitdefender confirmed it at'], "also in: $where");
$has($told['alert'], ['on purpose (Milepost saw it Dec 1, 10:05 UTC; when it was confirmed is not known).'], [], 'and in the offline alert');
$pdo->prepare('UPDATE bitdefender_actions SET created_at=?, settled_at=?, result_json=?')->execute([$kept['created_at'], $kept['settled_at'], $kept['result_json']]);

/* ── On its way, with and without news ── */
$draws = static function (string $reason) use ($pdo): string {
    $row = ['state' => 'running', 'reason' => $reason, 'settled_at' => null, 'result_json' => '{"progress":"queued"}'] + mp_bd_action_latest($pdo, 10, MP_BD_ISOLATION_KINDS);
    ob_start();
    mp_bd_isolation_render(['agent' => ['id' => 10, 'hostname' => 'PC-10', 'os_name' => 'Windows 11'], 'record' => ['ref' => $row['target_ref'], 'why' => ''], 'row' => $row, 'live' => [], 'refusal' => null, 'admin' => false, 'csrf' => 'x', 'now' => time()]);
    return (string)ob_get_clean();
};
$has($draws(''), ['Being cut off', 'The computer has not picked it up yet.'], [], 'its last word');
$has($draws('no_lookup'), ['Being cut off', "can&#039;t get news about it right now"], ['has not picked it up yet'], 'which may be out of date without news');

/* ── The card ── */
$card = static function (?array $row, bool $admin, ?array $cut = null): string { ob_start(); mp_bd_isolation_card(['id' => 10], ['row' => $row, 'cut' => $cut], $admin); return (string)ob_get_clean(); };
$row = mp_bd_action_latest($pdo, 10, MP_BD_ISOLATION_KINDS);
$has($card(null, false), ['Check whether it is cut off', 'an administrator can have Bitdefender cut'], ['Cut off from the network…'], 'a technician gets the way to its state');
$cut = mp_bd_isolation_known($pdo, 10)['cut'];
$same(true, $cut['sure'], 'the record says that it is cut off');
$has($card(['requested_name' => '<i>x</i>'] + $row, true, $cut), ['Cut off from the network since', '&lt;i&gt;x', 'Reconnect…'], ['<i>x'], 'since when, by whom, and the way back');
$has($card($row, false, $cut), ['Cut off from the network since', 'Check whether it is cut off'], ['Reconnect…'], 'a technician may look');
$has($card(['kind' => 'reconnect', 'state' => 'failed', 'reason' => 'task_failed'] + $row, true, $cut), ['Cut off from the network since', 'Reconnect to the network: not done.', 'Reconnect…'], ['Cut off from the network…'], 'a reconnect that did not work: it is still cut off');
$has($send(1, 'agent.php?id=10')[1], ['id="bitdefender-network"', 'Reconnect…'], [], 'also on the page of the computer');
$with(['customer_isolation_enabled' => false]);
$has($send(1, 'agent.php?id=10')[1], ['</html>'], ['id="bitdefender-network"'], 'not while it is switched off');
$with([]);
$threat = mp_bd_threat_actions($pdo, '8west', $raw, ['role' => 'admin'], ['id' => 10]);
$same([true, 'isolate'], [$threat['isolation'], $threat['known']['row']['kind']], 'a threat on this computer knows it');
ob_start();
mp_bd_threat_actions_render(['actions' => $threat, 'agent' => ['id' => 10], 'incident' => null, 'details' => null]);
$has((string)ob_get_clean(), ['Stop it from spreading', 'Cut off from the network since', 'Reconnect…'], [], 'and offers the way back');
$same(null, mp_bd_threat_actions($pdo, '8west', ['customer_isolation_enabled' => false] + $raw, ['role' => 'admin'], ['id' => 10]), 'nothing while it is switched off');

/* ── Offline on purpose ── */
$pdo->exec('UPDATE agents SET last_seen_at = UTC_TIMESTAMP() - INTERVAL 4 DAY WHERE id IN (10, 11)');
alerts_sweep_offline($pdo, gmdate('Y-m-d H:i:s'));
$alert = static fn(int $id): string => (string)$one("SELECT message FROM alerts WHERE agent_id=? AND rule_key='offline'", [$id]);
$has($alert(10), ['cut off from the network on purpose'], [], 'the alert says it was cut off on purpose');
$has($alert(11), ['Offline'], ['cut off'], 'another computer is just offline');
$words = static fn(string $message): array => mp_operator_alert_language(['rule_key' => 'offline', 'metric_key' => 'offline', 'message' => $message]);
$same(['This computer was cut off from the network on purpose', 'This computer has not checked in'], [$words($alert(10))['title'], $words($alert(11))['title']], 'also in the words people read first');
$same(false, str_contains($alert(10), 'Reconnect'), 'an email about the end of it gives no order');
$has($words($alert(10))['summary'], ['can not check in while it is cut off'], ['Until it is reconnected'], 'which is also true after it was resolved');
$pending = (string)mp_bd_cut_off_offline(['since' => '2026-12-01 10:00:00', 'sure' => false], null);
$same(['This computer may be cut off from the network on purpose', true], [$words($pending)['title'], str_contains($pending, 'Dec 1, 10:00 UTC')], 'one that is not confirmed');
$same(null, mp_bd_cut_off_offline(['since' => '2026-12-01 10:00:00', 'sure' => true], '2026-12-01 12:00:00'), 'nor one that reported long after it was cut off');

$pdo->exec("UPDATE bitdefender_actions SET ended_at = UTC_TIMESTAMP()");
alerts_sweep_offline($pdo, gmdate('Y-m-d H:i:s'));
$has($alert(10), ['Offline — last seen'], ['cut off'], 'the open alert no longer says so once it is reconnected');
$pdo->exec("UPDATE bitdefender_actions SET ended_at = NULL");
alerts_sweep_offline($pdo, gmdate('Y-m-d H:i:s'));
$has($alert(10), ['cut off from the network on purpose'], [], 'and an alert that was open already learns it');
$same(1, (int)$one("SELECT COUNT(*) FROM alerts WHERE agent_id=10 AND rule_key='offline'"), 'it is the same alert');
$same([null, 'Offline — last seen 9m ago'], [mp_bd_cut_off_message('Offline — last seen 5m ago', ['since' => '2026-12-01 10:00:00', 'sure' => false], '2026-12-01 09:00:00', 'x'),
    mp_bd_cut_off_message('Offline — someone asked Bitdefender', null, null, 'Offline — last seen 9m ago')], 'one that was offline before someone asked keeps its own reason');

/* ── Reconnected in GravityZone ── */
$g->computers[$ep(1)] = ['isolated' => false];
$has($send(3, "$page&fragment=1")[1], ['Not cut off'], ['Cut off from the network since'], 'Bitdefender says that it is not cut off');
$same([true, 1], [$one('SELECT ended_at FROM bitdefender_actions') !== null, $rows()], 'and the request is over');

/* ── What it looks like ── */
$draw = static function (array $live, string $os = 'Windows 11') use ($ep): string {
    ob_start();
    mp_bd_isolation_render(['agent' => ['id' => 10, 'hostname' => 'PC-10', 'display_name' => 'Front desk', 'os_name' => $os], 'record' => ['ref' => $ep(1), 'why' => ''], 'row' => null, 'live' => $live, 'refusal' => null, 'admin' => true, 'csrf' => 'x', 'now' => time()]);
    return (string)ob_get_clean();
};
$bad = '"><script>alert(1)</script>';
foreach ([false, null] as $isolated) $has($draw($live(['name' => $bad, 'operating_system' => $bad, 'server' => true, 'isolated' => $isolated])), ['&quot;&gt;&lt;script&gt;', 'name="typed_name"'], ['<script', '"">'], 'a hostile name is only text');
$has($draw($live()), ['<h3>Cut off Front desk (PC-10)</h3>', 'Ask Westy first, unless it is urgent.', "Milepost's Agent goes offline too."], ['name="typed_name"'], 'what to know before');
$has($draw($live(), 'Windows Server 2022'), ['This is a server.', 'Type its name at Bitdefender, PC-10, to confirm'], [], 'a server asks for its name');
$has($draw($live(['isolated' => null], ['isolate' => 'state_unreadable', 'reconnect' => 'state_unreadable'])), ["Can't tell"], ['<form', 'Not cut off'], 'not known is not "no"');
echo "PASS bitdefender isolation ($checks checks)\n";
