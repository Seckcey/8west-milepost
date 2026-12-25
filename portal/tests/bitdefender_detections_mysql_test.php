<?php
/** Detections: the saved list for all clients, for one and for one computer, whose computer it is, and what is not known. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_detection_fixture.php';
[$pdo, $app] = computer_test_portal([]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');   // as in production
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$pdo->prepare('UPDATE clients SET name=?, suite_customer_id=? WHERE id=1')->execute(['Acme', $customer(1)]);
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=2')->execute([$customer(2)]);   // the other tenant's
$pdo->prepare("INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(3,1,'Birch',?),(4,1,'Cedar',NULL)")->execute([$customer(3)]);
$ep = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$agent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,display_name,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
    VALUES(?,?,?,UUID(),?,?,?,'Windows 11','1.32.0',JSON_ARRAY(),UTC_TIMESTAMP(),0)");
foreach ([[11, 1, 1, 'Front desk'], [12, 1, 1, ''], [22, 2, 2, 'Foreign desk'], [30, 1, 3, '']] as [$id, $tenant, $client, $shown]) $agent->execute([$id, $tenant, $client, bin2hex(random_bytes(32)), "HOST-$id", $shown]);
$answer = $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,?,?,?,?,'same_computer')");
foreach ([[11, 1, 1, 11], [12, 1, 1, 12], [30, 3, 3, 30]] as [$id, $client, $of, $record]) $answer->execute([$id, $client, $company($of), $ep($record)]);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_detections.php";
$source = mp_bd_saved_source('8west', ['base_url' => 'https://gateway.example.invalid']);
tenant_bind(1);
$clock = time();   // once: everything here is saved and shown at this second, however long it takes
$save = static function (int $client, string $kind, array $data, string $state = 'ok') use ($pdo, $source, $company, $clock): void {
    $ticket = mp_bd_saved_begin($pdo, $source, $client, $kind, 0, $clock);
    ft_same(true, mp_bd_saved_finish($pdo, $ticket, ['state' => $state, 'company_ref' => $company($client), 'data' => $data], $clock), "$kind of client $client are saved");
};
$fails = static function (int $client) use ($pdo, $source, $clock): void {
    mp_bd_saved_finish($pdo, mp_bd_saved_begin($pdo, $source, $client, 'detections', 0, $clock), ['failure' => 'busy'], $clock);
};
$stamp = static fn(int $ago): string => gmdate('Y-m-d\TH:i:s\Z', $clock - $ago);
$delivery = static fn(array $over = []): array => bd_test_delivery($over + ['checked_at' => $stamp(60), 'since' => $stamp(172800)]);
$detections = static function (int $client, array $items, array $over = []) use ($save, $delivery): void {
    foreach ($items as $item) ft_check(mp_bd_detection_valid($item), 'a detection as the Gateway gives it: ' . json_encode($item));
    $save($client, 'detections', $over + ['delivery' => $delivery(), 'total' => count($items), 'items' => $items]);
};
$computers = static fn(int $client, int ...$records) => $save($client, 'computers', array_map(static fn(int $n): array => ['endpoint_ref' => $ep($n), 'name' => "BD-$n"], $records));
$ago = static fn(int $seconds): array => ['at' => $stamp($seconds)];
$on = static fn(string $name, int ...$records): array => ['computer' => ['name' => $name, 'endpoint_refs' => array_map($ep, $records)]];
$clients = [['id' => 1, 'name' => 'Acme', 'suite_customer_id' => $customer(1)], ['id' => 2, 'name' => 'Two', 'suite_customer_id' => $customer(2)],
    ['id' => 3, 'name' => 'Birch', 'suite_customer_id' => $customer(3)], ['id' => 4, 'name' => 'Cedar', 'suite_customer_id' => null]];
$list = static fn(int $client = 0, array $view = [], ?array $agent = null, ?int $now = null): array => mp_bd_detections($pdo, $source, $clients, $client, $view + ['kind' => '', 'q' => '', 'page' => 1], $agent, $now ?? $clock);
$numbers = static fn(array $list): array => array_map(static fn(array $row): int => (int)hexdec(substr($row['detection']['detection_ref'], -8)), $list['rows']);
$drawn = static function (array $list, int $client, array $view = [], ?int $now = null) use ($clock): string {
    ob_start();
    mp_bd_detections_render_results($list, $view + ['kind' => '', 'q' => '', 'page' => 1], $client, [1 => 'Acme', 3 => 'Birch', 4 => 'Cedar'], $now ?? $clock);
    return (string)ob_get_clean();
};
$desk = static fn(int $id): array => ['id' => $id, 'display_name' => "Desk $id", 'hostname' => ''];

$companies = static function (bool $first, bool $third, ?int $at = null) use ($pdo, $source, $customer, $company, $clock): void {
    $at ??= $clock;
    $known = $bindings = [];
    foreach ([1 => $first, 3 => $third] as $client => $available) {
        $known[$company($client)] = ['company_ref' => $company($client), 'display_name' => "Company $client", 'verified_at' => gmdate('Y-m-d\TH:i:s\Z', $clock), 'available' => $available];
        $bindings[$customer($client)] = ['customer_id' => $customer($client), 'company_ref' => $company($client), 'mapping_revision' => 1];
    }
    $pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='companies'");
    ft_same(true, mp_bd_saved_finish($pdo, mp_bd_saved_begin($pdo, $source, 0, 'companies', 0, $at), ['state' => 'ok', 'data' => ['companies' => $known, 'bindings' => $bindings, 'assigned' => []]], $at), 'the company list is saved');
};
$companies(true, true);

/* ── The other tenant has some too ── */
tenant_unbind();
tenant_scope(2, static fn() => $detections(2, [bd_test_detection(201, ['name' => 'Foreign.Sample'])]));
tenant_bind(1);

/* ── All clients, one, one computer ── */
ft_same([[1, 2, 3], 0, null], [$list()['unknown']['unread'], $list()['answered'], $list()['delivery']], 'nothing was read yet');
$computers(1, 11, 12, 13);
$computers(3, 30);
$detections(1, [bd_test_detection(101, $ago(300) + $on('BD-11', 11)),
    bd_test_detection(102, $ago(100) + $on('BD-11', 99, 11) + ['kind' => 'phishing', 'name' => 'fraud', 'object' => 'login.bad.example', 'outcome' => 'blocked']),
    bd_test_detection(103, $ago(9000) + $on('BD-12', 12, 98) + ['kind' => 'ransomware', 'name' => 'remote', 'object' => '', 'amount' => 12, 'outcome' => 'reported']),
    bd_test_detection(104, $ago(86400) + $on('BD-13', 13)),
    bd_test_detection(105, $ago(90000) + $on('BD-BOTH', 11, 12)),
    bd_test_detection(106, $ago(90001) + $on('BD-30', 30)),
    bd_test_detection(107, $ago(90002) + $on('NOBODY') + ['outcome' => 'present'])]);
$detections(3, [bd_test_detection(301, $ago(200) + $on('BD-30', 30))]);
$all = $list();
ft_same([102, 301, 101, 103, 104, 105, 106, 107], $numbers($all), 'the newest first, whichever client it was at');
ft_same(['' => 8, 'malware' => 6, 'phishing' => 1, 'ransomware' => 1], $all['counts'], 'counted by kind');
ft_same([[4], [2], 2, 2], [$all['unknown']['not_connected'], $all['unknown']['unread'], $all['answered'], $all['covered']], 'another tenant\'s client is not known here, even when somebody names it');
ft_check(!str_contains($drawn($all, 0), 'Foreign') && $list(2)['rows'] === [] && $list(2)['answered'] === 0, 'and nothing of it is shown');
tenant_unbind();
tenant_scope(2, static fn() => ft_same([[201], [1, 3]], [$numbers($list()), $list()['unknown']['unread']], 'which sees its own and nothing of this one'));
tenant_bind(1);
$whose = array_column(array_map(static fn(array $row): array => [$row['detection']['detection_ref'], $row['agent']['id'] ?? null], $all['rows']), 1, 0);
$agentOf = static fn(int $n): ?int => $whose['det_' . sprintf('%032x', $n)];
ft_same([11, 11, 12, 30], [$agentOf(101), $agentOf(102), $agentOf(103), $agentOf(301)], 'a computer is known by either of its two references');
ft_same([null, null, null, null], array_map($agentOf, [104, 105, 106, 107]), 'not without a link, not when the two name different computers, not by another client\'s, and not without a reference');
$html = $drawn($all, 0);
ft_check(substr_count($html, 'href="agent.php?id=11">Front desk</a>') === 2 && str_contains($html, 'data-label="Computer">BD-13 <small>No matching computer known in Milepost</small>') && substr_count($html, 'href="agent.php') === 4, 'the known ones are links, the others are not');
ft_same([[102, 101, 103, 104, 105, 106, 107], [301]], [$numbers($list(1)), $numbers($list(3))], 'one client\'s own');
ft_same([[102, 101], true, ['' => 2, 'malware' => 1, 'phishing' => 1, 'ransomware' => 0]], [$numbers($list(1, [], $desk(11))), $list(1, [], $desk(11))['placed'], $list(1, [], $desk(11))['counts']], 'one computer\'s own, with its own counts');
ft_same([], $numbers($list(1, [], $desk(30))), 'never another client\'s');

/* ── Filter, search and pages ── */
ft_same([[102], [103], [301, 101, 104, 105, 106, 107]], array_map(static fn(string $kind): array => $numbers($list(view: ['kind' => $kind])), ['phishing', 'ransomware', 'malware']), 'one kind');
ft_same(8, $list(view: ['kind' => 'phishing'])['counts'][''], 'the counts stay');
foreach (['BIRCH' => [301], 'front desk' => [102, 101], 'host-12' => [103], 'bd-13' => [104], 'login.bad' => [102], 'fraud page' => [102], 'ransomware' => [103], 'malware.104' => [104], 'sample101.exe' => [101], 'to quarantine' => [301, 101, 104, 105, 106], 'BLOCKED' => [102], 'Only reported' => [103], 'still there' => [107], 'nothing like this' => []] as $q => $found) {
    ft_same($found, $numbers($list(view: ['q' => (string)$q])), "a search for $q");
}
ft_same([101], $numbers($list(1, ['kind' => 'malware', 'q' => 'front desk'])), 'a kind and a search together');
ft_same([2, 1, 0], [$list()['look'], $list(view: ['kind' => 'ransomware'])['look'], $list(view: ['q' => 'blocked'])['look']], 'how many of them someone should look at');
$detections(3, array_map(static fn(int $n): array => bd_test_detection($n, $ago($n * 60)), range(1, 120)));
$last = $list(3, ['page' => 3]);
ft_same([3, 3, 120, range(101, 120)], [$last['page'], $last['pages'], $last['matches'], $numbers($last)], 'pages of 50');
ft_same(3, $list(3, ['page' => 9])['page'], 'a page that does not exist is the last one');

/* ── 200 of many, and 30 days ── */
$many = array_map(static fn(int $n): array => bd_test_detection($n, $ago($n * 60)), range(1, 200));
$detections(3, $many, ['total' => 3412]);
ft_same([3 => [3412, 200]], $list(3)['cut'], 'a list that was cut');
ft_check(str_contains($drawn($list(3), 3), 'The newest 200 of 3,412 detections are here.'), 'says so');
ft_check(str_contains($drawn($list(3, ['kind' => 'phishing']), 3, ['kind' => 'phishing']), 'Milepost has received more than are listed.'), 'and nothing of one kind in it is not "none"');
$day = 86400;
$detections(3, [bd_test_detection(1, $ago(30 * $day)), bd_test_detection(2, $ago(30 * $day + 1))], ['total' => 900]);
ft_same([[1], 1, []], [$numbers($list(3)), $list(3)['counts'][''], $list(3)['cut']], 'one older than 30 days is not drawn or counted, and what the list left out is older still');
$next = $clock + 1;
ft_same([[], 0], [$numbers($list(3, now: $next)), $list(3, now: $next)['counts']['']], 'also when it became too old after it was saved');

/* ── What is not known is never "none" ── */
$detections(3, []);
$said = static fn(array $list, int $client, array $view = [], ?int $now = null): string => preg_match('~<p class="bd-empty" data-bd-computer-count>(.*?)</p>~s', $drawn($list, $client, $view, $now), $m) === 1 ? html_entity_decode(strip_tags($m[1]), ENT_QUOTES) : '';
$since = mp_bd_workspace_time($delivery()['since']);
ft_same("No detections received since $since.", $said($list(3), 3), 'none, and since when that is so');
ft_same('No detections match your search. Clear the search', $said($list(3, ['q' => 'x']), 3, ['q' => 'x']), 'a search in a list that is known');
$later = $clock + 7200;
ft_check(str_starts_with($said($list(3, now: $later), 3, [], $later), 'No detections at the last check that worked, 2 hours ago (') && $list(3, now: $later)['delivery']['current'] === false, 'two hours later that is no longer known');
$tooLate = $clock + 90000;
ft_same([[3], 0, null, ''], [$list(3, now: $tooLate)['unknown']['expired'], $list(3, now: $tooLate)['answered'], $list(3, now: $tooLate)['delivery'], $said($list(3, now: $tooLate), 3, [], $tooLate)], 'nor anything after a day');
$fails(3);
ft_check(str_starts_with($said($list(3), 3), 'No detections at the last check that worked, ') && isset($list(3)['failed'][3]), 'nor after a check that failed');
// The last answer had one that is older than 30 days an hour later.
$aged = 'detections from the last 30 days are saved here. Newer ones may be missing.';
$hour = $clock + 3600;
$detections(1, []);
$detections(3, [bd_test_detection(1, $ago(30 * $day - 3000))]);
ft_same("No detections received since $since.", $said($list(3, now: $hour), 3, [], $hour), 'a list that is current has everything');
$fails(3);
ft_same([[1], "No $aged"], [$numbers($list(3)), $said($list(3, now: $hour), 3, [], $hour)], 'after a check that failed the page does not say that there were none');
ft_same(["No $aged", "No malware $aged"], [$said($list(now: $hour), 0, [], $hour), $said($list(3, ['kind' => 'malware'], now: $hour), 3, ['kind' => 'malware'], $hour)], 'nor for all clients, nor of one kind');
/* ── That Bitdefender sends is known for three hours ── */
$set = static fn(int $age, string $state = 'on') => $detections(3, [], ['delivery' => $delivery(['state' => $state, 'checked_at' => $stamp($age), 'since' => $stamp(5 * 86400)])]);
$set(10800, 'off');
ft_same('off', $list(3)['delivery']['state'], 'three hours after the check it is, also when it does not send');
$set(10800);
ft_same(['on', 'No detections received since ' . mp_bd_workspace_time($stamp(5 * 86400)) . '.'], [$list(3)['delivery']['state'], $said($list(3), 3)], 'three hours after the check it is');
foreach ([[10801, $clock, 'on'], [10800, $clock + 1, 'on'], [10801, $clock, 'off'], [10800, $clock + 1, 'off']] as [$age, $at, $state]) {
    $set($age, $state);
    ft_same(['unknown', "No detections are listed here. That doesn't mean that Bitdefender found nothing."], [$list(3, now: $at)['delivery']['state'], $said($list(3, now: $at), 3, [], $at)], 'a second later it is not, and nothing is no good news');
    ft_check(str_contains($drawn($list(3, now: $at), 3, [], $at), 'Milepost can&#039;t tell whether Bitdefender is still sending detections.'), 'which the page says');
}
foreach (['off', 'unknown'] as $state) {
    $detections(3, [], ['delivery' => $delivery(['state' => $state, 'since' => null])]);
    ft_same("No detections are listed here. That doesn't mean that Bitdefender found nothing.", $said($list(3), 3), "nor while Bitdefender's sending is $state");
}
// The newest answer says whether Bitdefender sends: here client 3's, which is not client 1's.
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at = checked_at - INTERVAL 60 SECOND WHERE kind='detections' AND scope_id=1");
ft_same(['unknown', 'on'], [$list()['delivery']['state'], $list(1)['delivery']['state']], 'for all clients the newest answer counts');
$save(3, 'detections', [], 'not_connected');
ft_same([[3, 4], 0], [array_values(array_unique([...$list(3)['unknown']['not_connected'], ...$list(4)['unknown']['not_connected']])), $list(3)['answered']], 'a client that is not connected');
ft_same([[], []], [$list(3)['failed'], $list(4)['failed']], 'and nothing failed');
$fails(3);
$pdo->exec("INSERT INTO bitdefender_saved_status(tenant_id,scope_id,kind,client_id,customer_id,source_hash,state,failed_at,failure_code) SELECT 1,4,kind,4,'',source_hash,state,failed_at,failure_code FROM bitdefender_saved_status WHERE kind='detections' AND scope_id=3");
$html = $drawn($list(3), 3);
ft_check(str_contains($html, 'This client is not connected to a Bitdefender company yet.') && str_contains($html, 'data-bd-failed>The last try, less than a minute ago (') && !str_contains($html, 'The earlier answer is shown.'), 'when a later check fails, the page says that too');
ft_same([[3], []], [array_keys($list()['failed']), $list(4)['failed']], 'but not of a client that has no customer identity');

/* ── A computer whose record is not known ── */
$agent->execute([15, 1, 1, bin2hex(random_bytes(32)), 'HOST-15', 'Desk 15']);
ft_same([false, []], [$list(1, [], $desk(15))['placed'], $numbers($list(1, [], $desk(15)))], 'nobody knows its record');
$html = $drawn($list(1, [], $desk(15)), 1);
ft_check(str_contains($html, 'can&#039;t match Desk 15 to a computer in Bitdefender') && !str_contains($html, 'No detections'), 'so the page says nothing about it');
$detections(1, []);
ft_same([true, 'No detections are listed for this computer.'], [$list(1, [], $desk(11))['placed'], $said($list(1, [], $desk(11)), 1)], 'a computer that is known and has none');
$pdo->exec("UPDATE bitdefender_saved_status SET checked_at = checked_at - INTERVAL 7200 SECOND WHERE kind='computers' AND scope_id=1");
ft_check(str_contains($said($list(1, [], $desk(11)), 1), "Milepost last read this client's computers 2 hours ago ("), 'whose records are from an older list');

/* ── A client whose company is not available gets no new ones ── */
$computers(1, 11, 12, 13);
$detections(1, [bd_test_detection(1, $ago(60) + $on('BD-12', 12))]);
$detections(3, []);
$companies(true, true);
ft_same([[], "No detections received since $since."], [$list()['review'], $said($list(3), 3)], 'both are available');
$companies(true, false);
$notNone = "No detections are listed here. That doesn't mean that Bitdefender found nothing.";
ft_same([[3], [3], []], [$list()['review'], $list(3)['review'], $list(1)['review']], 'one is not');
$html = $drawn($list(3), 3);
ft_check(str_contains($html, '<p class="bd-notice">New detections don&#039;t reach Milepost for this client. ') && str_contains($html, 'href="bitdefender.php?tab=setup&amp;client_id=3">Open Client setup</a>') && $said($list(3), 3) === $notNone, 'its own page says so, and an empty list is no good news');
ft_same(['Nothing found among the detections listed here. Clear the search', $notNone], [$said($list(3, ['q' => 'x']), 3, ['q' => 'x']), $said($list(view: ['kind' => 'phishing']), 0, ['kind' => 'phishing']) === str_replace('No ', 'No phishing ', $notNone) ? $notNone : ''], 'nor in a search or for all clients');
$companies(false, false);
$html = $drawn($list(1), 1);
ft_same([[1], true, true], [$numbers($list(1)), str_contains($html, 'New detections don&#039;t reach Milepost'), str_contains($html, 'data-bd-detection-row')], 'what is saved stays');
ft_same($notNone, $said($list(1, [], $desk(11)), 1), 'one of its computers without any');
$html = $drawn($list(), 0);
ft_same([[1], true], [$numbers($list()), str_contains($html, '<p>No new detections, Bitdefender company not available: Acme, Birch.</p>')], 'all clients: they are named, above the list');
$save(3, 'detections', [], 'not_connected');
ft_same([], $list(3)['review'], 'one that is not connected has its own notice');

/* ── Nor is anything promised while nobody knows whether it is available ── */
$detections(3, []);
$cant = "Milepost can&#039;t tell right now whether Bitdefender still sends detections for ";
foreach ([
    'too old' => static fn() => $companies(false, false, $clock - 86401),
    'never read' => static fn() => $pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='companies'"),
    'without the company' => static function () use ($pdo, $companies, $clock): void {
        // Older than the answers, which say themselves whose they are.
        $companies(true, true, $clock - 60);
        $pdo->exec("UPDATE bitdefender_saved_status SET payload = JSON_SET(payload, '$.d.companies', JSON_OBJECT(), '$.d.bindings', JSON_OBJECT()) WHERE kind='companies'");
    }] as $why => $happens) {
    $happens();
    foreach ([1 => 'this client.', 3 => 'this client.', 0 => 'every client.'] as $client => $for) {
        $html = $drawn($list($client), $client);
        ft_same([1, false, $client === 3 ? [] : [1]], [substr_count($html, '<p class="bd-notice">' . $cant . $for . '</p>'), str_contains($html, 'company not available') || str_contains($html, 'company is not available'), $numbers($list($client))], "the company list is $why: client $client");
    }
    ft_same([$notNone, $notNone], [$said($list(3), 3), $said($list(1, [], $desk(11)), 1)], "and nothing is no good news: $why");
    ft_check(str_contains($said($list(view: ['kind' => 'phishing']), 0, ['kind' => 'phishing']), "That doesn't mean that Bitdefender found nothing."), "nor for all clients: $why");
}
ft_same([], $list(4)['unsure'], 'not for a client without a connection');
$save(3, 'detections', [], 'not_connected');
ft_same([[], [1]], [$list(3)['unsure'], $list()['unsure']], 'nor for one that is not connected');
$detections(3, [], ['delivery' => $delivery(['state' => 'unknown', 'since' => null])]);
$html = $drawn($list(3), 3);
ft_same([1, 0], [substr_count($html, 'Milepost can&#039;t tell whether Bitdefender is still sending detections.'), substr_count($html, $cant)], 'and it is said once');
$companies(true, true);
ft_same([], $list()['unsure'], 'a list that is current has everybody');

/* ── The number beside a computer is what the tab shows for it ── */
$beside = static function (int $client, bool $on = true, ?int $now = null) use ($pdo, $source, $clients, $clock): array {
    $rows = mp_bd_saved_computers($pdo, $source, $clients, $client, true, [], $now ?? $clock, false, $on)['rows'];
    $out = array_column(array_map(static fn(array $row): array => [$row['agent']['id'], [$row['detections'], $row['detections_more'], $row['detections_at']]], $rows), 1, 0);
    ksort($out);
    return array_intersect_key($out, [11 => 1, 12 => 1, 15 => 1, 30 => 1]);
};
$computers(1, 11, 12, 13);
$computers(3, 30);
$detections(1, [bd_test_detection(1, $ago(60) + $on('BD-11', 11)), bd_test_detection(2, $ago(120) + $on('BD-11', 99, 11)), bd_test_detection(3, $ago(180) + $on('BD-12', 12, 98)),
    bd_test_detection(4, $ago(240) + $on('BD-BOTH', 11, 12)), bd_test_detection(5, $ago(300) + $on('BD-30', 30)), bd_test_detection(6, $ago(30 * $day) + $on('BD-11', 11)), bd_test_detection(7, $ago(30 * $day + 1) + $on('BD-11', 11))]);
$detections(3, [bd_test_detection(1, $ago(60) + $on('BD-30', 30))]);
ft_same([11 => [3, false, null], 12 => [1, false, null], 15 => [0, false, null]], $beside(1), 'by either reference, of the last 30 days, and none that could be on two computers');
ft_same([11 => 3, 12 => 1, 15 => 0, 30 => 1], array_map(static fn(array $one): int => $one[0], $beside(0)), 'also among all clients');
foreach ([[1, 11], [1, 12], [1, 15], [3, 30]] as [$client, $id]) ft_same($list($client, [], $desk($id))['matches'], $beside($client)[$id][0], "as many as the tab shows for $id");
ft_same([11 => 2, 12 => 1, 15 => 0], array_map(static fn(array $one): int => $one[0], $beside(1, now: $clock + 1)), 'a second later one is too old');
ft_same([11 => [0, false, null], 12 => [0, false, null], 15 => [0, false, null]], $beside(1, false), 'nothing at all while events are off');
$detections(1, [bd_test_detection(1, $ago(60) + $on('BD-11', 11))], ['total' => 900]);
ft_same([1, true, null], $beside(1)[11], 'at least so many when the list was cut');
ft_same([1, true, $clock], $beside(1, now: $later)[11], 'an old one has its time');
$fails(1);
ft_same([1, true, $clock], $beside(1)[11], 'and one whose last check failed');
ft_same(0, $beside(1, now: $tooLate)[11][0], 'nothing after a day');
echo "PASS bitdefender detections\n";
