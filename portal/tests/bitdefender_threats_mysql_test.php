<?php
/** Threats: what is saved of a client's incidents, the list for all clients and for one, and the count beside a computer. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'], 'customer_incidents_enabled' => true];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');   // as in production
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$pdo->prepare('UPDATE clients SET name=?, suite_customer_id=? WHERE id=1')->execute(['Acme', $customer(1)]);
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=2')->execute([$customer(2)]);
$pdo->prepare("INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(3,1,'Birch',?),(4,1,'Cedar',NULL)")->execute([$customer(3)]);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_saved_refresh.php";
require_once "$app/lib/bitdefender_threats.php";
$raw = cfg('security_gateway');
$source = mp_bd_saved_source('8west', $raw);
tenant_bind(1);
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);

/* ── A Gateway that answers from this state and counts what it is asked ── */
$g = (object)['incidents' => [1 => [bd_test_incident(1), bd_test_extended(2)], 3 => []], 'computers' => [1 => [], 3 => []], 'mapped' => [1 => 1, 3 => 3], 'fail' => [], 'over' => [], 'asked' => []];
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($g, $customer, $company): array {
    $route = basename($url);
    $about = preg_match('~/customers/0*(\d+)-~', $url, $m) ? (int)$m[1] : 0;
    $g->asked[] = "$method $about $route";
    $refuse = static fn(int $status, string $reason): array => ['status' => $status, 'error' => '', 'body' => json_encode(['error' => ['message' => 'refused', 'reason' => $reason]])];
    if (isset($g->fail[$route])) return $refuse(...$g->fail[$route]);
    $now = gmdate('Y-m-d\TH:i:s\Z');
    $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data)];
    if ($route === 'customer-companies') {
        $companies = $bindings = [];
        foreach ($g->mapped as $client => $n) {
            $companies[] = ['company_ref' => $company($n), 'display_name' => "Company $n", 'verified_at' => $now, 'available' => true];
            $bindings[] = ['customer_id' => $customer($client), 'company_ref' => $company($n), 'mapping_revision' => 1, 'created_at' => $now];
        }
        return $ok(['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => $now], 'companies' => $companies, 'bindings' => $bindings]);
    }
    if (!isset($g->mapped[$about])) return $refuse(409, 'not_mapped');
    $binding = ['tenant' => '8west', 'customer_id' => $customer($about), 'company_ref' => $company($g->mapped[$about]), 'mapping_revision' => 1];
    return match ($route) {
        'incidents' => $ok(bd_test_incident_list($binding, $g->incidents[$about], $g->over)),
        'status-computers' => $ok(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => $now, 'items' => $g->computers[$about]]),
    };
};
$refresh = static fn(int $client, string $kind = 'incidents', ?int $minAge = 0): string => mp_bd_saved_refresh($pdo, '8west', $raw, $client, $kind, $minAge, $transport)['result'];
$read = static fn(int $client, ?int $now = null): ?array => mp_bd_saved_read($pdo, $source, [$client], ['incidents'], $now)[$client]['incidents'] ?? null;
$due = static fn(int $client): int => (int)$one("SELECT TIMESTAMPDIFF(SECOND, checked_at, due_at) FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=?", [$client]);

/* ── What is saved ── */
$refresh(0, 'companies');
ft_same('saved', $refresh(1), 'the list is saved');
ft_same(['ok', 'current', ['open_total' => 2, 'total' => 2, 'items' => $g->incidents[1]]], [$read(1)['state'], $read(1)['level'], $read(1)['payload']], 'as it was answered');
ft_same($company(1), $read(1)['company_ref'], 'the answer remembers whose it is');
// Only what the list shows is stored, whatever a read may one day return beside it.
$ticket = mp_bd_saved_begin($pdo, $source, 1, 'incidents');
mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'company_ref' => $company(1), 'data' => ['open_total' => 1, 'total' => 1, 'nodes' => ['Private command'],
    'items' => [bd_test_incident(1) + ['command' => 'Private command', 'user' => 'EXAMPLE\\private']]]]);
$stored = $one("SELECT payload FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=1");
ft_same(['v' => 1, 'd' => ['open_total' => 1, 'total' => 1, 'items' => [bd_test_incident(1)]]], json_decode($stored, true), 'nothing beyond the list is stored');
$g->asked = [];
ft_same(['result' => 'saved', 'calls' => 2], mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'incidents', 0, $transport), 'two calls at Bitdefender');
ft_same(['GET 1 incidents'], $g->asked, 'one question');

/* ── When it is asked again: by the next run, however far into its own run the last one was ── */
foreach ([0 => 300, 2 => 300, 90 => 300, 240 => 300, 241 => 600, 299 => 600] as $into => $next) ft_same(1800000000 + $next, mp_bd_saved_next('incidents', 1800000000 + $into), "$into seconds into a run");
ft_same(1800000690, mp_bd_saved_next('computers', 1800000090), 'the other questions keep their time');
$run = intdiv(time(), MP_BD_SAVED_RUN_SECONDS) * MP_BD_SAVED_RUN_SECONDS - 3600;
$ask = static function (string $kind, int $now) use ($pdo, $source, $company): void {
    $ticket = mp_bd_saved_begin($pdo, $source, 1, $kind, null, $now);
    ft_same(true, isset($ticket['owner']), "$kind may be asked");
    mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'company_ref' => $company(1), 'data' => $kind === 'computers' ? [] : ['open_total' => 0, 'total' => 0, 'items' => []]], $now + 1);
};
$asks = static fn(int $now): array => array_values(array_intersect(['computers', 'incidents'], array_column(array_filter(mp_bd_saved_due($pdo, '8west', $raw, $now), static fn(array $q): bool => $q[0] === 1), 1)));
$pdo->exec('UPDATE bitdefender_saved_status SET due_at = NULL WHERE scope_id = 1');
foreach (['computers', 'incidents'] as $kind) $ask($kind, $run + 90);
ft_same([[], ['incidents']], [$asks($run + 299), $asks($run + 300)], 'the next run asks for the incidents, and not yet for the computers');
$ask('incidents', $run + 390);
ft_same([['incidents'], ['computers', 'incidents']], [$asks($run + 600), $asks($run + 900)], 'so does the one after it');
$refresh(1);

/* ── Answers that are no list ── */
ft_same('saved', $refresh(3), 'a client without incidents');
ft_same(['ok', []], [$read(3)['state'], $read(3)['payload']['items']], 'has an empty list');
$g->fail = ['incidents' => [409, 'incidents_refused']];
ft_same('saved', $refresh(3), 'a client that Milepost may not read');
ft_same(['refused', null, 'current', '', null], [$read(3)['state'], $read(3)['payload'], $read(3)['level'], $read(3)['failure_code'], $read(3)['failed_at']], 'is an answer and no failure');
ft_same([21600, 'ok'], [$due(3), $one("SELECT state FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=3")], 'asked again after six hours, in a state the table knows');
ft_same('current', $read(3, time() + 21600)['level'], 'and not late before that');
ft_same('recent', $refresh(3, minAge: null), 'the background check waits');
sleep(1);
$refresh(0, 'companies');
ft_same('refused', $read(3)['state'], 'a newer company list with the same company leaves it');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='companies'");
$refresh(3);
ft_same([600, 'refused'], [$due(3), $read(3)['state']], 'a refusal from before the first company list, whose company nobody knows, is asked again soon');
sleep(1);
$refresh(0, 'companies');
ft_same(['none', true], [$read(3)['state'], in_array([3, 'incidents'], mp_bd_saved_due($pdo, '8west', $raw, time() + 600), true)], 'because the list makes it count no more');
$refresh(3);
$g->mapped[3] = 7;
sleep(1);
$refresh(0, 'companies');
ft_same('none', $read(3)['state'], 'one with another company does not');
$g->mapped[3] = 3;
$g->fail = [];
ft_same('saved', $refresh(3), 'someone may ask again at any time');
ft_same([true, 'ok'], [$due(3) <= 360, $read(3)['state']], 'and then it is an ordinary list again');
$g->fail = ['incidents' => [503, 'busy']];
ft_same(['failed', 'ok', 'busy'], [$refresh(3), $read(3)['state'], $read(3)['failure_code']], 'a failure leaves the list');
$g->fail = [];
$refresh(3);
unset($g->mapped[3]);
ft_same(['saved', 'not_connected'], [$refresh(3), $read(3)['state']], 'a client that is not connected');
$refresh(0, 'companies');
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = NULL WHERE kind='incidents'");
$g->asked = [];
$pass = mp_bd_saved_pass($pdo, '8west', $raw, PHP_INT_MAX, $transport, static fn(): int => 0, static fn(int $ns): null => null);
ft_check(in_array('GET 1 incidents', $g->asked, true) && !in_array('GET 3 incidents', $g->asked, true), 'the background check asks for every connected client');
$g->mapped[3] = 3;
$refresh(0, 'companies');
$refresh(3);

/* ── The switch ── */
$never = static function (): array { throw new LogicException('Bitdefender was asked'); };
$off = ['customer_incidents_enabled' => 'true'] + $raw;
ft_same('off', mp_bd_saved_refresh($pdo, '8west', $off, 1, 'incidents', 0, $never)['result'], 'switched off, nobody is asked');
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = NULL WHERE kind='incidents'");
ft_same([], array_filter(mp_bd_saved_due($pdo, '8west', $off, time()), static fn(array $q): bool => $q[1] === 'incidents'), 'nor by the background check');
ft_same('off', mp_bd_saved_visit($pdo, '8west', $off, 'threats', 1, true, $never)['result'], 'nor by a visit');
$pdo->exec("UPDATE bitdefender_saved_status SET attempted_at = attempted_at - INTERVAL 200 SECOND WHERE kind='incidents'");
$g->asked = [];
ft_same(['saved', ['GET 1 incidents']], [mp_bd_saved_visit($pdo, '8west', $raw, 'threats', 1, false, $transport)['result'], $g->asked], 'a visit asks for one client');
ft_same('off', mp_bd_saved_visit($pdo, '8west', $raw, 'threats', 0, true, $never)['result'], 'and never sweeps over all of them');
tenant_unbind();
tenant_scope(2, static fn() => ft_same([], mp_bd_saved_read($pdo, $source, null, ['incidents']), 'another tenant sees nothing'));
tenant_bind(1);
/* ── The list: all clients, one, one computer ── */
$ep = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$agent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,display_name,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
    VALUES(?,1,?,UUID(),?,?,?,'Windows 11','1.32.0',JSON_ARRAY(),UTC_TIMESTAMP(),0)");
foreach ([[11, 1, 'Front desk'], [12, 1, ''], [30, 3, '']] as [$id, $client, $shown]) $agent->execute([$id, $client, bin2hex(random_bytes(32)), "HOST-$id", $shown]);
$answer = $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,?,?,?,?,'same_computer')");
foreach ([[11, 1, 1, 11], [12, 1, 1, 12], [30, 3, 3, 30]] as [$id, $client, $of, $record]) $answer->execute([$id, $client, $company($of), $ep($record)]);
$endpoint = static fn(int $n): array => ['tenant_id' => '8west', 'provider' => 'bitdefender', 'endpoint_ref' => $ep($n), 'name' => "BD-$n", 'fqdn' => "bd-$n.example.invalid", 'machine_type' => 'computer',
    'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current', 'policy' => ['state' => 'applied', 'name' => 'Policy'],
    'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'enabled'),
    'license_state' => 'active', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no'], 'observed_at' => gmdate('Y-m-d\TH:i:s\Z')];
$g->computers = [1 => [$endpoint(11), $endpoint(12), $endpoint(13)], 3 => [$endpoint(30)]];
$on = static fn(int $n): array => ['computer' => ['endpoint_ref' => $ep($n), 'name' => "BD-$n"]];
$g->incidents = [1 => [bd_test_incident(101, ['score' => 40, 'changed_at' => '2026-12-21T10:00:00Z'] + $on(11)), bd_test_incident(102, ['score' => 90, 'status' => 'in_progress', 'name' => 'Ransom.Sample'] + $on(11)),
        bd_test_incident(103, ['score' => null, 'status' => 'unknown'] + $on(12)), bd_test_incident(104, ['score' => 99, 'status' => 'closed', 'closed_at' => '2026-12-21T09:30:00Z'] + $on(12)),
        bd_test_incident(105, ['score' => 40, 'changed_at' => '2026-12-21T11:00:00Z'] + $on(13)), bd_test_extended(106, ['name' => '', 'attack_types' => ['Lateral Movement']]),
        bd_test_incident(107, ['score' => 30] + $on(30))],
    3 => [bd_test_incident(301, ['score' => 95] + $on(30))]];
foreach ([1, 3] as $client) ft_same(['saved', 'saved'], [$refresh($client), $refresh($client, 'computers')], "client $client is read");
$clients = [['id' => 1, 'name' => 'Acme', 'suite_customer_id' => $customer(1)], ['id' => 3, 'name' => 'Birch', 'suite_customer_id' => $customer(3)], ['id' => 4, 'name' => 'Cedar', 'suite_customer_id' => null]];
$list = static fn(int $client = 0, array $view = [], ?array $agent = null, ?int $now = null): array => mp_bd_threats($pdo, $source, $clients, $client, $view + ['state' => '', 'q' => '', 'page' => 1], $agent, $now);
$numbers = static fn(array $list): array => array_map(static fn(array $row): int => $row['incident']['number'], $list['rows']);
$all = $list();
ft_same([301, 102, 106, 105, 101, 107, 103], $numbers($all), 'the worst first, then the latest change, and what has no score last');
ft_same([104, ['open' => 7, 'all' => 8]], [$numbers($list(view: ['state' => 'all']))[7], $all['counts']], 'all of them: the closed one after the open ones');
ft_same([[4], 2, 2, []], [$all['unknown']['not_connected'], $all['answered'], $all['covered'], $all['failed']], 'who answered and who could not');
$agents = array_column(array_map(static fn(array $row): array => [$row['incident']['number'], $row['agent']['id'] ?? null, $row['client']], $all['rows']), null, 0);
ft_same([[301, 30, 'Birch'], [102, 11, 'Acme'], [105, null, 'Acme'], [106, null, 'Acme'], [107, null, 'Acme']], [$agents[301], $agents[102], $agents[105], $agents[106], $agents[107]],
    'a computer only where the client\'s own list and link name it: another client\'s computer is never one');
ft_same([[102, 106, 105, 101, 107, 103], [301]], [$numbers($list(1)), $numbers($list(3))], 'one client\'s own');
ft_same([102, 101], $numbers($list(1, [], ['id' => 11])), 'one computer\'s own');
foreach (['ransom' => [102], 'BIRCH' => [301], 'bd-13' => [105], 'front desk' => [102, 101], 'host-12' => [103], 'lateral' => [106], '301' => [301], 'nothing like this' => []] as $q => $found) ft_same($found, $numbers($list(view: ['q' => (string)$q])), "a search for $q");
$many = array_map(static fn(int $n): array => bd_test_incident($n), range(1, 120));
$g->incidents[3] = $many;
$g->over = ['open_total' => 412, 'total' => 900];
$refresh(3);
$g->over = [];
$cut = $list(3, ['page' => 3]);
$sought = $list(3, ['q' => 'nothing like this']);
ft_same([3, 3, 20, 120, [3 => [412, 120]], true], [$cut['page'], $cut['pages'], count($cut['rows']), $cut['matches'], $cut['cut'], $cut['more']], 'pages of 50, and a list that was cut says so');
ft_same(3, $list(3, ['page' => 9])['page'], 'a page that does not exist is the last one');

/* ── What is not known is never "none" ── */
$drawn = static function (array $list, int $client, string $search = '', ?int $now = null): string {
    ob_start();
    mp_bd_threats_render_results($list, ['state' => '', 'q' => $search, 'page' => 1], $client, [1 => 'Acme', 3 => 'Birch', 4 => 'Cedar'], $now ?? time());
    return (string)ob_get_clean();
};
$g->incidents[3] = [];
$refresh(3);
ft_check(str_contains($drawn($sought, 3, 'nothing like this'), 'Nothing found among the threats listed here. Bitdefender has more open threats than are listed.'), 'a search in a list that was cut');
$search = static fn(int $client): string => $drawn($list($client, ['q' => 'nothing like this']), $client, 'nothing like this');
ft_check(str_contains($search(3), 'No threats match your search.'), 'a search in one that is known');
$html = $search(0);
ft_check(str_contains($html, 'Nothing found among the threats listed here.') && !str_contains($html, 'No threats match'), 'a search among clients of whom one is not known');
ft_check(str_contains($drawn($list(3), 3), 'No open threats.'), 'a client that answered with none');
$html = $drawn($list(3, now: time() + 7200), 3, now: time() + 7200);
ft_check(str_contains($html, 'No open threats at the last check that worked, 2 hours ago (') && !str_contains($html, 'No open threats.') && str_contains($html, 'This check is older than usual.'), 'two hours later that is no longer known');
$g->fail = ['incidents' => [503, 'busy']];
$refresh(3);
$html = $drawn($list(3), 3);
ft_check(str_contains($html, 'No open threats at the last check that worked, less than a minute ago (') && !str_contains($html, 'No open threats.') && str_contains($html, 'Bitdefender was busy'), 'nor after a check that failed');
$some = $list();
ft_same([true, [3]], [$some['since'] !== null, array_keys($some['failed'])], 'nor among all clients');
$g->fail = [];
$refresh(3);
ft_same(null, $list()['since'], 'until it works again');
ft_same([[4], false], [$list(4)['unknown']['not_connected'], str_contains($drawn($list(4), 4), 'No open threats')], 'a client that is not connected');
$g->fail = ['incidents' => [409, 'incidents_refused']];
$refresh(3);
ft_same([[3], 0, false], [$list(3)['unknown']['refused'], $list(3)['answered'], str_contains($drawn($list(3), 3), 'No open threats')], 'one that may not be read');
$g->fail = ['incidents' => [503, 'busy']];
$refresh(1);
ft_same([true, 6], [$list(1)['failed'][1]['shown'], $list(1)['counts']['open']], 'a failed check leaves the earlier list and says so');
$g->fail = [];
$later = time() + 90000;
ft_same([[1], 0, []], [$list(1, now: $later)['unknown']['expired'], $list(1, now: $later)['answered'], $list(1, now: $later)['rows']], 'one that is too old');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=3");
ft_same([3], $list(3)['unknown']['unread'], 'one that was never read');

/* ── The count beside a computer ── */
$counts = static fn(int $client, bool $threats = true): array => array_column(array_map(static fn(array $row): array => [$row['agent']['id'], $row['threats']],
    mp_bd_saved_computers($pdo, $source, $clients, $client, true, [], null, $threats)['rows']), 1, 0);
$sorted = static function (array $counts): array { ksort($counts); return $counts; };
ft_same([11 => 2, 12 => 1], array_intersect_key($sorted($counts(1)), [11 => 0, 12 => 0]), 'open ones on a linked computer');
ft_same([2, 0], [$counts(0)[11], $counts(0)[30]], 'also among all clients; what is not known counts nothing');
ft_same([0], array_values(array_unique($counts(1, false))), 'and nothing at all while the switch is off');

/* ── Bitdefender keeps the earlier record of a computer after a new installation ── */
[$had, $threatsBefore] = [$g->computers[1], $g->incidents[1]];
$answer->execute([11, 1, $company(1), $ep(16)]);
$g->computers[1][] = ['online_state' => 'offline', 'last_seen_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 864000)] + $endpoint(16);
$g->incidents[1][] = bd_test_incident(110, ['score' => 20] + $on(16));
$both = static fn(): array => [$counts(1)[11], $counts(1)[12], $numbers($list(1, [], ['id' => 11])), $list(1, [], ['id' => 11])['placed']];
ft_same(['saved', 'saved', [3, 1, [102, 101, 110], true]], [$refresh(1), $refresh(1, 'computers'), $both()], 'a threat on that one was on this computer too');
$answer->execute([12, 1, $company(1), $ep(16)]);
ft_same([2, 1, [102, 101], true], $both(), 'what two computers claim is nobody\'s, and each keeps its own');
$pdo->prepare("UPDATE bitdefender_match_decisions SET decision='old_record' WHERE agent_id=11 AND endpoint_ref=?")->execute([$ep(16)]);
ft_same([2, 2, [102, 101], true], $both(), 'until staff say that it is not the one');
$pdo->prepare('DELETE FROM bitdefender_match_decisions WHERE endpoint_ref=?')->execute([$ep(16)]);
[$g->computers[1], $g->incidents[1]] = [$had, $threatsBefore];

/* ── Whose computer it is: a name alone never says so ── */
foreach ([14, 15] as $id) $agent->execute([$id, 1, bin2hex(random_bytes(32)), 'SHARED-NAME', "Desk $id"]);
// An earlier version kept a shared name as the link, before anything proved it.
$pdo->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,endpoint_ref,match_confidence)
    VALUES(1,14,?,'Sample','awaiting_enrollment',UUID(),UUID(),1,SHA2(UUID(),256),?,'high')")->execute(['pkg_' . str_repeat('a', 32), $ep(14)]);
$g->computers[1][] = ['name' => 'SHARED-NAME'] + $endpoint(14);
$g->incidents[1] = [bd_test_incident(108, $on(14))];
ft_same(['saved', 'saved'], [$refresh(1), $refresh(1, 'computers')], 'a threat on the record of two computers with one name');
$whose = static fn(): array => [$list(1)['rows'][0]['agent']['id'] ?? null, $counts(1)[14], $counts(1)[15], $numbers($list(1, [], ['id' => 14])), $numbers($list(1, [], ['id' => 15]))];
ft_same([null, 0, 0, [], []], $whose(), 'belongs to neither of them');
$installation = $pdo->prepare('UPDATE bitdefender_deployments SET state=?, match_confidence=? WHERE agent_id=14');
foreach ([['awaiting_enrollment', 'confirmed'], ['succeeded', 'high']] as $proof) {
    $installation->execute($proof);
    ft_same([14, 1, 0, [108], []], $whose(), 'until it is proven: ' . implode(', ', $proof));
}
$pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,14,1,?,?,'old_record')")->execute([$company(1), $ep(14)]);
ft_same([null, 0, 0, [], []], $whose(), 'or staff say that it is an old record after all');
$pdo->exec('ALTER TABLE bitdefender_match_decisions RENAME COLUMN decided_at TO unreadable');
ft_same([[null, 0, 0, [], []], [108]], [$whose(), $numbers($list(1))], 'while nobody can read what they said, it is no computer\'s either, and the client\'s list still has it');
$pdo->exec('ALTER TABLE bitdefender_match_decisions RENAME COLUMN unreadable TO decided_at');
$pdo->exec('DELETE FROM bitdefender_match_decisions WHERE agent_id=14');

/* ── A computer whose record is not known ── */
$desk = static fn(int $id): array => ['id' => $id, 'display_name' => "Desk $id", 'hostname' => ''];
ft_same([true, false], [$list(1, [], $desk(14))['placed'], $list(1, [], $desk(15))['placed']], 'only a proven record says whose threats these are');
$html = $drawn($list(1, [], $desk(15)), 1);
ft_check(str_contains($html, 'which Bitdefender record belongs to Desk 15') && !str_contains($html, 'No open threats'), 'the page says that it does not know');
$g->incidents[1] = [];
$refresh(1);
ft_same([true, false], [$list(1, [], $desk(14))['placed'], $list(1, [], $desk(15))['placed']], 'also when the client has no threats at all');
ft_check(str_contains($drawn($list(1, [], $desk(14)), 1), 'No open threats are listed for this computer.</p>'), 'a computer that is known and has none');
// Which records are its own comes from the list of computers, and that one is older than the check for threats.
$aged = $pdo->prepare("UPDATE bitdefender_saved_status SET checked_at = checked_at + INTERVAL ? SECOND WHERE kind='computers' AND scope_id=1");
$aged->execute([-7200]);
$html = $drawn($list(1, [], $desk(14)), 1);
ft_check(str_contains($html, 'No open threats are listed for this computer. Milepost last read this client&#039;s computers 2 hours ago (') && str_contains($html, '), so a threat may be missing here. To be sure, choose Show all of this client.')
    && !str_contains($html, 'at the last check that worked') && !str_contains($html, 'older than usual'), 'then the page does not say when there were none');
ft_check(str_contains($drawn($list(1, ['q' => 'nothing like this'], $desk(14)), 1, 'nothing like this'), 'Nothing found among the threats listed here.'), 'nor that a search found everything');
ft_check(str_contains($drawn($list(1), 1), 'No open threats.'), 'for the whole client the list of computers does not matter');
$aged->execute([7200]);
$g->incidents[1] = [bd_test_incident(108, $on(14)), bd_test_incident(109, $on(14))];
$g->over = ['open_total' => 412, 'total' => 900];
$refresh(1);
$g->over = [];

/* ── The count says how good it is ── */
$beside = static function (?int $now = null) use ($pdo, $source, $clients): array {
    foreach (mp_bd_saved_computers($pdo, $source, $clients, 1, true, [], $now, true)['rows'] as $row) if ($row['agent']['id'] == 14) return [$row['threats'], $row['threats_more'], $row['threats_at']];
};
$checked = $read(1)['checked_at'];
ft_same([2, true, null], $beside(), 'a list that was cut holds at least these');
$refresh(1);
ft_same([2, false, null], $beside(), 'a whole and current one needs no words');
$checked = $read(1)['checked_at'];
ft_same([2, false, $checked], $beside(time() + 7200), 'an old one has its time');
$g->fail = ['incidents' => [503, 'busy']];
$refresh(1);
ft_same([2, false, $checked], $beside(), 'and so has one whose last check failed');
$g->fail = [];
$refresh(1);
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='computers' AND scope_id=1");
ft_same([false, []], [$list(1, [], $desk(14))['placed'], $list(1, [], $desk(14))['rows']], 'without the client\'s computers nobody can say whose they are');
ft_same([108, 109], $numbers($list(1)), 'and the client\'s own list still has them');

/* ── Bitdefender gives one list at a time, so one run asks a few clients and the next run goes on ── */
$add = $pdo->prepare('INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(?,1,?,?)');
foreach (range(39, 49) as $n) {
    $add->execute([$n, "Client $n", $customer($n)]);
    if ($n > 39) $g->mapped[$n] = $n;   // 39 is not connected: nobody is asked about it, so it takes no one's turn
    $g->incidents[$n] = $g->computers[$n] = [];
}
$refresh(0, 'companies');
$refresh(3);
$clock = 0;
$takes = ['incidents' => 20];
$slow = static function (string $url, mixed ...$rest) use ($transport, &$clock, &$takes): array {
    $answer = $transport($url, ...$rest);
    if ($answer['status'] !== 409) $clock += ($takes[basename($url)] ?? 0) * 1_000_000_000;   // that one the Gateway knows itself
    return $answer;
};
$pass = static function (int $seconds = 240) use ($pdo, $raw, $slow, $g, &$clock): array {
    $clock = 0;
    $g->asked = [];
    $total = mp_bd_saved_pass($pdo, '8west', $raw, $seconds * 1_000_000_000, $slow, static function () use (&$clock): int { return $clock; }, static function (int $ns) use (&$clock): void { $clock += $ns; });
    return [array_map(static fn(string $line): int => (int)explode(' ', $line)[1], array_values(array_filter($g->asked, static fn(string $line): bool => str_ends_with($line, ' incidents')))), $total];
};
$pdo->exec('UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() + INTERVAL 1 DAY');
[$clientsAsked, $total] = $pass();
ft_same([range(40, 47), 2, 0], [$clientsAsked, $total['left'], $total['failed']], 'ten clients: eight in this run, two are left');
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL 10 SECOND WHERE kind='incidents' AND scope_id BETWEEN 40 AND 47");
[$clientsAsked, $total] = $pass();
ft_same([[48, 49, ...range(40, 45)], 2], [$clientsAsked, $total['left']], 'the next run begins with those two');

/* ── The pause between two lists is used for the other questions ── */
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = CASE WHEN scope_id IN (40,41) AND kind='incidents' THEN UTC_TIMESTAMP() - INTERVAL 1000 SECOND
    WHEN scope_id IN (40,41) AND kind='computers' THEN UTC_TIMESTAMP() - INTERVAL 10 SECOND ELSE UTC_TIMESTAMP() + INTERVAL 1 DAY END");
$g->asked = [];
mp_bd_saved_pass($pdo, '8west', $raw, PHP_INT_MAX, $transport, static fn(): int => 0, static fn(int $ns): null => null);
ft_same(['GET 40 incidents', 'GET 40 status-computers', 'GET 41 status-computers', 'GET 41 incidents'], $g->asked, 'the second list waits, the computers do not');
$dueAgain = static fn() => $pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL IF(kind='incidents', 1000, 10) SECOND WHERE scope_id IN (40,41) AND kind IN ('incidents','computers')");
// Somebody else had a list a moment ago, so the Gateway waited before it asked for this one. The next one is as far away as ever.
$dueAgain();
$takes = ['incidents' => 14, 'status-computers' => 2];
$pass();
ft_same(['GET 40 incidents', 'GET 40 status-computers', 'GET 41 status-computers', 'GET 41 incidents'], $g->asked, 'also when the first one had to wait');
// What goes first must have time enough, or the list has its turn after all.
$g->computers[41] = array_map($endpoint, range(2001, 2240));
$refresh(41, 'computers');
$dueAgain();
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() + INTERVAL 1 DAY WHERE scope_id=40 AND kind='computers'");
$takes = ['incidents' => 1];
[$clientsAsked, $total] = $pass(60);
ft_same([[40, 41], ['GET 40 incidents', 'GET 41 incidents'], 1], [$clientsAsked, $g->asked, $total['left']], 'too many computers for the rest of this run do not end it');
$g->computers[41] = [];
$refresh(41, 'computers');

/* ── Without a company list the Gateway says who is not connected. That costs no call and no one's turn ── */
foreach (range(31, 38) as $n) $add->execute([$n, "Client $n", $customer($n)]);
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='companies'");
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = IF(kind='incidents' AND scope_id BETWEEN 40 AND 49, UTC_TIMESTAMP() - INTERVAL 10 SECOND, UTC_TIMESTAMP() + INTERVAL 1 DAY)");
$g->fail = ['customer-companies' => [503, 'busy']];
$takes = ['incidents' => 20];
[$clientsAsked, $total] = $pass();
$g->fail = [];
ft_same([[...range(31, 38), ...range(40, 47)], 8, 2], [$clientsAsked, $total['incidents'], $total['left']], 'eight that are not connected go first, and eight connected ones are asked all the same');
ft_same(['result' => 'saved', 'calls' => 0], mp_bd_saved_refresh($pdo, '8west', $raw, 31, 'incidents', 0, $transport), 'no call');
$refresh(0, 'companies');
$pdo->exec('DELETE FROM clients WHERE id BETWEEN 31 AND 38');
$pdo->exec('DELETE FROM bitdefender_saved_status WHERE scope_id BETWEEN 31 AND 38');
$pdo->exec('UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() + INTERVAL 1 DAY');

/* ── Questions that fail slowly leave time for the others ── */
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() - INTERVAL IF(kind='incidents', 1000, 10) SECOND WHERE scope_id BETWEEN 40 AND 49 AND kind='incidents' OR scope_id = 40 AND kind='computers'");
$g->fail = ['incidents' => [503, 'provider_timeout']];
[$clientsAsked, $total] = $pass();
$g->fail = [];
ft_same([8, 8, 8 * 9 + 2, true], [count($clientsAsked), $total['failed'], $total['calls'], in_array('GET 40 status-computers', $g->asked, true)], 'each counts as the most calls the Gateway makes for it');
echo "PASS bitdefender threats\n";
