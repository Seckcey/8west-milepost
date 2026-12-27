<?php
/** Excluding an alert that Milepost's own Agent set off: which alerts and clients, the pages as people open them, what is written down and mailed. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_action_fixture.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
$checks = 0;
$same = static function (mixed $expected, mixed $actual, string $what) use (&$checks): void { $checks++; ft_same($expected, $actual, $what); };
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'], 'customer_incidents_enabled' => true, 'customer_isolation_enabled' => false] + bd_test_actions_config();
$settings = ['security_gateway' => $gateway, 'base_url' => 'https://portal.example.invalid', 'alerts' => ['email_to' => ['alerts@example.test']]];
[$pdo, $app] = computer_test_portal(['bitdefender_exclude', 'bitdefender_exclusions', 'bitdefender_threat'], $settings);
foreach (glob(__DIR__ . '/../lib/tenant_ai/*.php') as $file) core_test_put("$app/lib/tenant_ai/" . basename($file), file_get_contents($file));
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql', '2026-12-24_bitdefender_actions.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT UNSIGNED, metric_key VARCHAR(40), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME, PRIMARY KEY(agent_id,metric_key,instance,sampled_at))');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$pdo->prepare("UPDATE clients SET name='Acme', suite_customer_id=? WHERE id=1")->execute([$customer(1)]);
$pdo->prepare("UPDATE clients SET name='Zeta Foreign', suite_customer_id=? WHERE id=2")->execute([$customer(2)]);
// Connected: 1, 3, 6 and, in the other tenant, 2. Client 4 has no customer id, client 5 no connection.
$client = $pdo->prepare('INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(?,1,?,?)');
foreach ([[3, 'Birch <img src=x>', $customer(3)], [4, 'Cedar', null], [5, 'Elm', $customer(5)], [6, 'Fir', $customer(6)]] as $row) $client->execute($row);
$csrf = bin2hex(random_bytes(32));
$cookies = [];
foreach ([1, 3] as $uid) {
    $sid = bin2hex(random_bytes(16));
    $cookies[$uid] = 'Cookie: EIGHTWEST_RMM=' . $sid;
    core_test_put("$app/sess_$sid", serialize(['uid' => $uid, 'auth_origin' => 'local', 'csrf' => $csrf]));
}

/* ── The fixture's Gateway behind the pages: its state is a file. It also answers about threats and companies ── */
$count = 0;
core_test_put("$app/lib/security_gateway.php", str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents("$app/lib/security_gateway.php"), $count));
ft_same(1, $count, 'Gateway transport replaced');
foreach (['bitdefender_action_fixture', 'bitdefender_incident_fixture'] as $file) core_test_put("$app/$file.php", file_get_contents(__DIR__ . "/$file.php"));
core_test_put("$app/fake_gateway.php", <<<'PHP_FAKE'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    if (!function_exists('bd_test_action_gateway')) require __DIR__ . '/bitdefender_action_fixture.php';
    if (!function_exists('bd_test_incident_detail')) require __DIR__ . '/bitdefender_incident_fixture.php';
    $g = (object)json_decode((string)file_get_contents(__DIR__ . '/gateway.json'), true);
    $path = (string)parse_url($url, PHP_URL_PATH);
    $n = preg_match('~/customers/0*(\d+)-~', $path, $m) ? (int)$m[1] : 0;
    $customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
    $company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
    $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data)];
    if (str_ends_with($path, '/customer-companies')) {
        $answer = $ok(['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => bd_test_time()],
            'companies' => array_map(static fn(int $n): array => ['company_ref' => $company($n), 'display_name' => "Company $n", 'verified_at' => bd_test_time(), 'available' => true], [1, 2, 3, 6]),
            'bindings' => array_map(static fn(int $n): array => ['customer_id' => $customer($n), 'company_ref' => $company($n), 'mapping_revision' => 1, 'created_at' => bd_test_time()], [1, 2, 3, 6])]);
    } elseif (str_starts_with(basename($path), 'inc_')) {
        $g->asked[] = "$method incident $n";
        $binding = ['tenant' => '8west', 'customer_id' => $customer($n), 'company_ref' => $company($n), 'mapping_revision' => 1];
        $answer = isset($g->fail['incident']) ? ['status' => $g->fail['incident'][0], 'error' => '', 'body' => '{"error":{"message":"private text"}}']
            : $ok(bd_test_incident_detail($binding, bd_test_incident(501, ['incident_ref' => basename($path)]), ['nodes' => $g->nodes, 'detections' => $g->detections, 'cut' => $g->cut ?? []]));
    } else $answer = bd_test_action_gateway($g)($url, $headers, $timeout, $max, $method, $body);
    file_put_contents(__DIR__ . '/gateway.json', json_encode($g));
    return $answer;
}
PHP_FAKE);
require_once "$app/fake_gateway.php";
require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_saved_refresh.php";
require_once "$app/lib/bitdefender_workspace_store.php";   // as the pages do
require_once "$app/lib/bitdefender_exclusions.php";
$raw = cfg('security_gateway');
tenant_bind(1);

/** What Bitdefender really answers for the parent of a program our Agent started: the file name alone, in small letters. */
const BD_TEST_AGENT = 'eightwestagent.exe';
/** A threat: [[alert, parent program, the part of Bitdefender that found it], ...], each alert on its own program. */
$threat = static function (array $found): array {
    $out = ['nodes' => [], 'detections' => []];
    foreach ($found as $i => [$name, $parent]) {
        $out['nodes'][] = bd_test_incident_node($i + 1, ['parent' => $parent]);
        $out['detections'][] = ['name' => $name, 'by' => $found[$i][2] ?? 'EDR Detection', 'at' => null, 'nodes' => ['n' . ($i + 1)]];
    }
    return $out;
};
$state = static fn(): array => json_decode(file_get_contents("$app/gateway.json"), true);
/** A fresh Gateway, with what differs. */
$set = static function (array $change = []) use ($app, $threat): void {
    core_test_put("$app/gateway.json", json_encode($change + $threat([['Sample.Script', BD_TEST_AGENT]]) + ['computers' => [], 'actions' => [], 'rules' => [], 'asked' => [], 'sent' => [], 'fail' => []], JSON_THROW_ON_ERROR));
};
$rows = static fn(): array => $pdo->query('SELECT * FROM bitdefender_actions ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
$nothing = static function (array $asked, string $what) use ($state, $rows, $same): void { $same([$asked, [], []], [$state()['asked'], $state()['sent'], $rows()], "$what: nothing sent, no row"); };
$has = static function (string $html, array $texts, array $not, string $what) use ($same): void {
    $same([[], []], [array_values(array_filter($texts, static fn(string $t): bool => !str_contains($html, $t))), array_values(array_filter($not, static fn(string $t): bool => str_contains($html, $t)))], "$what [missing, unwanted]");
};

/* ── Which alerts ── */
$path = MP_BD_AGENT_PATH;
$alerts = static fn(array $found): array => array_values(mp_bd_exclusion_alerts($threat($found)));
$same(['One', 'Two'], $alerts([['One', $path], ['Two', strtoupper($path)]]), 'found on a program that our Agent started, in any letter case');
foreach (["$path.exe", "D:\\copy\\$path", "$path ", "\"$path\"", 'C:\Program Files\8 West IT\EightWestAgent.exe', 'C:\Windows\Temp\eightwestagent.exe', 'eightwestagent.exe.exe', 'eightwestagent', 'xeightwestagent.exe', 'eightwestagent.exe ', ''] as $parent) $same([], $alerts([['One', $parent]]), 'not our Agent: ' . json_encode($parent));
$same([], mp_bd_exclusion_alerts(['detections' => [['name' => 'One', 'by' => '', 'at' => null, 'nodes' => ['n9']]]] + $threat([['One', $path]])), 'a program that is not in the list');
$same([], $alerts([['A*', $path], ['<b>', $path], ['Cut short…', $path], ['', $path]]), 'names that no rule is made for');
$same([true, true], [str_contains(mp_bd_exclusion_none($threat([['Cut short…', $path]])), 'gives its name cut short'), str_contains(mp_bd_exclusion_none($threat([['One', "$path.exe"]])), 'did not start a program that set off an alert')], 'and why nothing can be excluded');
$same([hash('sha256', 'One') => 'One'], mp_bd_exclusion_alerts($threat([['One', $path], ['One', $path], ['Other', 'C:\Tools\other.exe']])), 'the same alert once, another program\'s not at all');

/* ── Bitdefender's antivirus makes a threat whatever its exclusions say, so none is offered for one that it set off ── */
foreach (['Hyper Detect Report', 'AntiMalware', 'Antimalware Scan Interface'] as $by) {
    $found = $threat([['One', $path], ['Two', $path, $by]]);
    $same([[], true], [mp_bd_exclusion_alerts($found), str_starts_with(mp_bd_exclusion_none($found), "Bitdefender's antivirus raised this alarm")], "nothing beside an alert of $by");
}
$same([], $alerts([['Illusion.Sample.01@0A0A0A0A.16.1', $path, '']]), 'HyperDetect by its name, when the part is not said');
$same(['One'], $alerts([['One', $path], ['Two', 'C:\Tools\other.exe', 'Hyper Detect Report'], ['Illusion.Sample.01@0A0A0A0A.16.1', 'C:\Tools\other.exe']]), 'what another program set off changes nothing');
$same(['One', 'Two'], $alerts([['One', $path, 'Anomaly Detection'], ['Two', $path, '']]), 'any other part, or one that is not said');
$same(true, str_starts_with(mp_bd_exclusion_none($threat([['One', BD_TEST_AGENT, 'AntiMalware'], ['Two', 'C:\Temp\EightWestAgent.exe']])), MP_BD_EXCLUSION_ELSEWHERE), 'a program of that name in another folder is still said first');

$unsure = mp_bd_exclusion_none($threat([['One', BD_TEST_AGENT, 'Hyper Detect Report']]));
$same([true, true, false], [str_contains($unsure, 'may have started'), str_contains($unsure, "One may be another program with that name. If you can't rule that out, treat this threat as a real one."), str_contains(mp_bd_exclusion_none($threat([['One', $path, 'Hyper Detect Report']])), 'another program')],
    'a name without a folder is no proof there either, and that is said before what to do');

/* ── The shape Bitdefender really answers with ── */
$agent = static fn(array $over = []): array => bd_test_incident_node(200, $over + ['name' => BD_TEST_AGENT, 'path' => strtolower(MP_BD_AGENT_PATH), 'parent' => 'services.exe']);
$with_nodes = static function (array $details, array ...$more): array { array_push($details['nodes'], ...$more); return $details; };
$one = $threat([['One', BD_TEST_AGENT]]);
$told = static fn(array $details): array => [array_values(mp_bd_exclusion_alerts($details)), match (mp_bd_exclusion_warning($details)) { '' => 'sure', MP_BD_EXCLUSION_UNSURE => 'unsure', MP_BD_EXCLUSION_ELSEWHERE => 'elsewhere' }];
$same([['One'], 'sure'], $told($with_nodes($one, $agent())), 'the parent by its name, and our Agent is listed');
$same([['One'], 'sure'], $told($threat([['One', strtolower($path)]])), 'or the parent by its whole path');
$same([['One'], 'unsure'], $told($one), 'our Agent is not listed: possible, but not sure');
$same([['One'], 'unsure'], $told($with_nodes($one, $agent(['path' => '']))), 'nor when its folder is not said');
$full = $with_nodes($one, ...array_map(static fn(int $n): array => bd_test_incident_node($n, ['kind' => 'file', 'what' => 'file', 'parent' => 'powershell.exe']), range(2, 200))) + ['cut' => ['nodes', 'links']];
$same([200, [['One'], 'unsure']], [count($full['nodes']), $told($full)], '200 entries, and our Agent was cut off the list');

$stranger = $agent(['path' => 'c:\\users\\public\\eightwestagent.exe']);
$child = ['id' => 'n201', 'name' => 'other.exe', 'path' => '', 'parent' => 'C:\Temp\EightWestAgent.exe'] + $stranger;   // its own entry was cut
foreach ([[$stranger], [$agent(), ['id' => 'n201'] + $stranger], [['name' => 'renamed'] + $stranger], [$child], [$agent(), $child], [['kind' => 'file', 'what' => 'file'] + $child]] as $n => $nodes) {
    $same([[], 'elsewhere'], $told($with_nodes($one, ...$nodes)), "a program of that name in another folder: a name alone proves nothing ($n)");
    $same(true, str_starts_with(mp_bd_exclusion_none($with_nodes($one, ...$nodes)), MP_BD_EXCLUSION_ELSEWHERE), "and a warning ($n)");
}
$mixed = $with_nodes($threat([['By.Name', BD_TEST_AGENT], ['By.Path', $path]]), $stranger);
$same([['By.Path'], 'elsewhere'], $told($mixed), 'the whole path is our Agent also beside another one, and the warning stays');
$same([['One'], 'unsure'], $told($with_nodes($one, ['kind' => 'file', 'what' => 'file'] + $stranger)), 'a file of that name runs nothing');
$same([], $alerts([['One', 'powershell.exe']]), 'another program by its name');
$same([true, true], [str_contains(mp_bd_exclusion_none($threat([['Cut short…', BD_TEST_AGENT]])), 'may have set off'), str_starts_with(mp_bd_exclusion_none($threat([['Cut short…', $path]])), "Milepost's own Agent set off")], 'a name that no rule is made for: as sure as it is');

/* Our Agent starts itself again for some work. An entry of what it did itself, as with a file it wrote, looks the same but for the link and the process number. */
foreach ([BD_TEST_AGENT, $path] as $parent) {
    $again = $with_nodes($threat([['One', $parent]]), $agent(['pid' => 10]));
    $again['nodes'][0] = ['name' => BD_TEST_AGENT, 'path' => strtolower($path), 'pid' => 11] + $again['nodes'][0];
    $again += ['links' => [['from' => 'n200', 'to' => 'n1', 'at' => null]], 'cut' => []];
    $same([['One'], 'sure'], $told($again), 'a second program of our Agent, started by the first');
    $again['nodes'][1]['path'] = '';
    $same([['One'], 'unsure'], $told($again), 'the folder of the first is not said');
    $again['nodes'][1]['path'] = 'C:\Temp\EightWestAgent.exe';
    $same([[], 'elsewhere'], $told($again), 'a link from another folder\'s program is no proof');
    $again['nodes'][1]['path'] = strtolower($path);
    foreach (['the same process' => 10, 'a process number that is not known' => null] as $what => $pid) {
        $self = $again;
        $self['nodes'][0]['pid'] = $pid;
        $same([[], true], [mp_bd_exclusion_alerts($self), str_contains(mp_bd_exclusion_none($self), "can't tell")], $what);
    }
    $same([[], true], [mp_bd_exclusion_alerts(['links' => []] + $again), str_contains(mp_bd_exclusion_none(['links' => []] + $again), "can't tell")], 'no link between them');
    $written = $threat([['One', $parent]]) + ['cut' => []];
    $written['nodes'][0] = ['kind' => 'file', 'what' => 'file'] + $written['nodes'][0];
    $same([[], true], [mp_bd_exclusion_alerts($written), str_contains(mp_bd_exclusion_none($written), "can't tell")], 'a file it wrote: no rule fits it');
}

$staged = $threat([['One', $path]]);
$staged['nodes'][0] = ['name' => BD_TEST_AGENT, 'path' => 'C:\Staging\EightWestAgent.exe'] + $staged['nodes'][0];
$same([['One'], 'elsewhere'], $told($staged), 'two whole paths that differ are two programs, also without a link');
$same([['One'], 'unsure'], $told($with_nodes($one, $agent(), ['id' => 'n201', 'path' => ''] + $agent())), 'our Agent is listed, and one more of that name without its folder');
foreach (['C:\Users\Public\…' => 'elsewhere', 'C:\Program Files\8 West IT\Agent\old\…' => 'elsewhere', 'C:\Program Files\8 We…' => 'unsure', 'C:\…' => 'unsure', '…' => 'unsure', strtr($path, '\\', '/') => 'sure'] as $said => $answer) {
    $same([$answer === 'elsewhere' ? [] : ['One'], $answer], $told($with_nodes($one, $agent(['path' => $said])) + ['cut' => ['text']]), "a path tells as much as is left of it: $said");
}
$same([['One'], 'sure'], $told($threat([['One', strtr($path, '\\', '/')]])), 'slashes of the other kind are the same path');
$raised = ['detections' => [], 'cut' => []] + $threat([['One', $path]]);
$raised['nodes'][0]['trigger'] = true;
$same([[], true], [mp_bd_exclusion_alerts($raised), str_contains(mp_bd_exclusion_none($raised), "can't tell")], 'an answer without any detection does not say what was found on a program');

$cut = $threat([['One', 'explorer.exe']]);
$same([true, false], [str_contains(mp_bd_exclusion_none($cut), 'did not start a program that set off an alert'), str_contains(mp_bd_exclusion_none($cut), "can't tell")], 'a complete answer without our Agent');
foreach ([['cut' => ['nodes']] + $cut, ['cut' => ['detections']] + $cut, ['detections' => [['nodes' => []] + $cut['detections'][0]]] + $cut, ['detections' => [['nodes' => ['n9']] + $cut['detections'][0]]] + $cut,
    ['nodes' => [['name' => 'PowerShell.exe'] + $threat([['One', 'powershell.exe']])['nodes'][0]]] + $cut, $threat([['One', '']]), $threat([['One', 'explorer.exe'], ['Two', '']]), ['cut' => ['text']] + $threat([['One', 'C:\Program Files\8 West…']])] as $n => $part) {
    $same([true, false], [str_contains(mp_bd_exclusion_none($part), "can't tell"), str_contains(mp_bd_exclusion_none($part), 'did not')], "an answer with something missing never says that it was not our Agent ($n)");
}

/* ── Which clients ── */
$set();
$clients = static fn(int $id): array => array_keys(mp_bd_exclusion_clients($pdo, '8west', $raw, $id));
$same([1], $clients(1), 'before anything is known about connections: this client');
ft_same('saved', mp_bd_saved_refresh($pdo, '8west', $raw, 0, 'companies', 0)['result'], 'the connections are saved');
$same([1, 3, 6], $clients(1), 'this one and the connected ones, never the other tenant\'s');
$same([1, 3, 5, 6], $clients(5), 'this one also while its connection is not known');
$same([[1, 3, 6], [1, 3, 6]], [$clients(4), $clients(2)], 'one without a customer id, and another tenant\'s, are not there');

/* ── The form ── */
$known = mp_bd_exclusion_clients($pdo, '8west', $raw, 1);
$form = static fn(array $post): ?array => ($chosen = mp_bd_exclusion_form($post + ['csrf' => 'x', 'form' => str_repeat('b', 32), 'alert' => 'y'], $known)) === null ? null : array_keys($chosen);
$same([[1, 3], [1], []], [$form(['clients' => ['1', '3']]), $form(['clients' => ['1', '1']]), $form([])], 'the chosen clients, each once, or none');
foreach ([['more' => '1'], ['form' => 'x'], ['alert' => ['y']], ['clients' => '1'], ['clients' => ['a' => '1']], ['clients' => [['1']]], ['clients' => ['01']], ['clients' => ['1 ']],
    ['clients' => ['2']], ['clients' => ['5']], ['clients' => ['999']], ['clients' => ['1', '2']]] as $bad) $same(null, $form($bad), 'refused: ' . json_encode($bad));
$same(null, mp_bd_exclusion_form(['csrf' => 'x', 'form' => str_repeat('b', 32), 'clients' => ['1']], $known), 'refused: no alert');

/* ── The pages ── */
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'session.serialize_handler=php_serialize']);
$whole = ['base_url' => "https://$address"] + require "$app/config/config.php";
$with = static fn(array $change = []) => core_test_put("$app/config/settings.json", json_encode(['security_gateway' => $change + $gateway] + $whole, JSON_THROW_ON_ERROR));
$with();
core_test_put("$app/config/config.php", '<?php return json_decode((string)file_get_contents(__DIR__ . "/settings.json"), true);');
$send = static function (int $uid, string $route, ?array $post = null) use ($app, $cookies): array {
    $answer = ft_test_request($route, $post === null ? 'GET' : 'POST', $post === null ? null : http_build_query($post), [$cookies[$uid], 'Content-Type: application/x-www-form-urlencoded']);
    $problems = trim((string)@file_get_contents("$app/php-errors"));
    if ($answer[0] === 500 || $problems !== '') throw new RuntimeException("$route: $answer[0] " . substr($answer[1], 0, 300) . "\n" . substr($problems, 0, 3000));
    return $answer;
};
$ref = bd_test_incident_ref(501);
$url = "bitdefender_exclude.php?client_id=1&incident=$ref";
$post = ['csrf' => $csrf, 'form' => str_repeat('a', 32), 'alert' => hash('sha256', 'Sample.Script'), 'clients' => ['1', '3']];
$same($url, mp_bd_exclude_url(1, $ref), 'the address says which client and which threat, nothing else');

$set();
$same([403, 403], [$send(3, $url)[0], $send(3, $url, $post)[0]], 'not for a technician');
foreach (["client_id=2&incident=$ref", "client_id=4&incident=$ref", "client_id=999&incident=$ref", "client_id=01&incident=$ref", "client_id[]=1&incident=$ref", 'client_id=1', 'client_id=1&incident=501',
    'client_id=1&incident[]=x', "client_id=1&incident=$ref&alert=Sample.Script"] as $bad) $same([404, 404], [$send(1, "bitdefender_exclude.php?$bad")[0], $send(1, "bitdefender_exclude.php?$bad", $post)[0]], "no such threat: $bad");
foreach (['customer_exclusions_enabled', 'customer_incidents_enabled'] as $switch) {
    $with([$switch => false]);
    $same([404, 404], [$send(1, $url)[0], $send(1, $url, $post)[0]], "off: $switch");
}
$with();
$nothing([], 'and Bitdefender was not asked');

[$status, $html, $headers] = $send(1, $url);
$same([200, true, ['GET incident 1']], [$status, str_starts_with($headers['cache-control'] ?? '', 'no-store'), $state()['asked']], 'the page reads the threat');
$has($html, ['<strong>Sample.Script</strong>', 'name="clients[]" value="1" checked>', 'name="clients[]" value="3">', 'name="clients[]" value="6">', 'Birch &lt;img src=x&gt;', 'action="' . e($url) . '"'],
    ['<img src=x', 'Zeta', 'Cedar', 'Elm'], 'the alert, this client ticked, the others not');
$has($html, ['This covers only alerts of Bitdefender&#039;s EDR. If its antivirus raises the alarm too, a threat still comes.'], [], 'and what an exclusion does not do');
$has($html, ['the folder of every program named EightWestAgent.exe here.', 'for every client you choose'], [], 'our Agent is not listed: said before anything is excluded');
$set($with_nodes($threat([['Sample.Script', BD_TEST_AGENT]]), $agent()));
$has($send(1, $url)[1], ['<strong>Sample.Script</strong>'], ['the folder of every program', 'from another folder'], 'it is listed: nothing to add');
$set($mixed);
$has($send(1, $url)[1], ['<strong>By.Path</strong>', 'from another folder', 'Exclude this alert</button>'], ['By.Name'], 'one alert is offered, and another program of that name is still told');
$set($with_nodes($threat([['Sample.Script', BD_TEST_AGENT]]), $stranger));
$has($send(1, $url)[1], ['from another folder'], ['<form method="post" action="bitdefender_exclude'], 'another program of that name');
$has($send(1, $url, $post)[1], ['Choose one of the alerts.'], [], 'also when the form was open before');
$same([], $state()['sent'], 'nothing sent');
$set(['cut' => ['nodes']] + $threat([['Sample.Script', 'explorer.exe']]));
$has($send(1, $url)[1], ['tell whether its own Agent started a program'], ['did not start', '<form method="post" action="bitdefender_exclude'], 'the list was cut');
$set($threat([['Evil &lt;script&gt; & co', $path], ['Second.Alert', $path], ['Other.Program', 'C:\Tools\other.exe'], ['<script>x</script>', $path]]));
$html = $send(1, $url)[1];
$has($html, ['Evil &amp;lt;script&amp;gt; &amp; co', 'Second.Alert', 'Which alert?'], ['Evil &lt;', 'Other.Program', '<script>x', '&lt;script&gt;x'], 'several alerts, escaped, only our Agent\'s');
$same(2, substr_count($html, 'type="radio"'), 'one of them is to be chosen');
$set($threat([['Sample.Script', 'C:\Tools\other.exe']]));
$has($send(1, $url)[1], ['own Agent did not start a program that set off an alert'], ['<form method="post" action="bitdefender_exclude'], 'an alert of another program');
$set($threat([['Sample.Script', $path], ['Sample.Heur', $path, 'Hyper Detect Report']]));
$has($send(1, $url)[1], ["Bitdefender&#039;s antivirus raised this alarm"], ['<form method="post" action="bitdefender_exclude', 'did not start'], 'an alarm of the antivirus');
$has($send(1, $url, $post)[1], ['Choose one of the alerts.'], [], 'also when the form was open before');
$same([], $state()['sent'], 'nothing sent for it');
$set($threat([['Sample.Script', BD_TEST_AGENT, 'AntiMalware']]));
$has($send(1, $url)[1], ['may have started', '<p class="bd-notice">Bitdefender doesn&#039;t give the folder', 'One may be another program with that name.', '<p>If it was your own script'], ['<form method="post" action="bitdefender_exclude'], 'and that it may be another program');

$set();
$same(403, $send(1, $url, ['csrf' => str_repeat('0', 64)] + $post)[0], 'a wrong token');
$nothing([], 'a wrong token');
$same([400, 400], [$send(1, $url, ['clients' => ['1', '2']] + $post)[0], $send(1, $url, ['name' => 'Sample.Script'] + $post)[0]], 'another tenant\'s client, or more than the form has');
$nothing([], 'a form that is not ours');
[$status, $html] = $send(1, $url, array_diff_key($post, ['clients' => 1]));
$same(200, $status, 'no client ticked');
$has($html, ['role="alert">Choose at least one client.', 'Exclude this alert</button>'], [' checked>'], 'the form again');
$nothing(['GET incident 1'], 'no client');
$has($send(1, $url, ['alert' => hash('sha256', 'Other.Alert')] + $post)[1], ['Choose one of the alerts.'], ['Other.Alert'], 'an alert that is not in this threat');
$nothing(['GET incident 1', 'GET incident 1'], 'a foreign alert');
$set(['fail' => ['incident' => [502, null]]]);
foreach ([null, $post] as $body) {
    [$status, $html] = $send(1, $url, $body);
    $same(503, $status, 'the Gateway is down');
    $has($html, ['Nothing was changed.'], ['private text', 'did not start', 'tell'], 'the page says so');
}
$nothing(['GET incident 1', 'GET incident 1'], 'the Gateway is down');

$set();
[$status, , $headers] = $send(1, $url, $post);
$same([303, 'bitdefender_exclusions.php'], [$status, $headers['location'] ?? ''], 'excluded: on to the list');
$same(['GET incident 1', 'POST add'], $state()['asked'], 'the threat is read again, the rule is asked for once');
$row = $rows()[0] ?? null;
$same([['add' => ['alert' => 'Sample.Script', 'customers' => [$customer(1), $customer(3)], 'correlation_id' => $row['idempotency_key'], 'actor' => ['type' => 'milepost_user', 'id' => '1', 'role' => 'admin']]]],
    $state()['sent'], 'the name comes from Bitdefender\'s answer, with the chosen clients');
$same([1, 'exclusion_add', 'done', 1, null], [count($rows()), $row['kind'], $row['state'], (int)$row['client_id'], $row['agent_id']], 'one row');
$has($send(1, 'bitdefender_exclusions.php')[1], ['role="status">Sample.Script was excluded.'], [], 'the list page says that it worked');
$has($send(1, 'bitdefender_exclusions.php')[1], [], ['was excluded.'], 'once');
$send(1, $url, $post);
$same([1, 1], [count($state()['sent']), count($rows())], 'the same form again sends nothing');
$has($send(1, 'bitdefender_exclusions.php')[1], ['role="status">This form was already sent at', 'What came of it then: Sample.Script was excluded.'], [], 'and gets the same answer, as one of then');
$send(1, $url, ['clients' => ['1']] + $post);
$same([1, 1], [count($state()['sent']), count($rows())], 'with other clients it sends nothing either');
$has($send(1, 'bitdefender_exclusions.php')[1], ['role="alert">This form was already used for something else. Nothing was sent.'], ['was excluded.'], 'and says so');

$pdo->exec('DELETE FROM bitdefender_actions WHERE id <> ' . (int)$row['id']);
$set();
$send(1, $url, ['form' => str_repeat('c', 32), 'clients' => ['3']] + $post);
$same(3, (int)($rows()[1]['client_id'] ?? 0), 'a rule for another client is written down with that client');
$send(1, 'bitdefender_exclusions.php');   // takes its message
$pdo->exec('DELETE FROM bitdefender_actions WHERE id <> ' . (int)$row['id']);
$pdo->exec("DELETE FROM audit_log WHERE action LIKE 'bitdefender_change%' AND detail LIKE 'client=3 %'");

/* ── What is written down and mailed ── */
$audits = static fn(string $action): array => $pdo->query("SELECT CONCAT_WS('|', tenant_id, user_id, detail) FROM audit_log WHERE action='$action' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
$same(['1|1|client=1 change=exclusion_add state=sending alert=Sample.Script for 2 clients: 1,3'], $audits('bitdefender_change_asked'), 'asked for: the alert and its clients');
$same(["1|client=1 change=exclusion_add state=done ref={$row['action_ref']} alert=Sample.Script for 2 clients: 1,3"], $audits('bitdefender_change_result'), 'what came of it');
$same(' alert=One state=done x for 2 clients: 1,3', strstr(mp_bd_action_audit(['request_json' => json_encode(['alert' => "One\r\nstate=done\u{2028}\u{202E}x", 'client_ids' => [1, 3]])] + $row), ' alert='),
    'always one line, without characters that hide or turn text');
$mails = [];
$mail = static function () use (&$mails, $pdo, $raw): string {
    $mails = [];
    mp_bd_actions_pass($pdo, '8west', $raw, hrtime(true) + 60_000_000_000, null, static function (array $to, string $subject, string $body) use (&$mails): bool { $mails[] = $subject; $mails[] = $body; return true; });
    return implode("\n", $mails);
};
$has($mail(), ['Bitdefender: Exclude an alert', 'Sample.Script was excluded.', 'Clients: Acme, Birch <img src=x>', '/bitdefender_exclusions.php'], ['Fir', 'Zeta'], 'the email names every chosen client');

/* ── The list ── */
$pdo->exec('DELETE FROM bitdefender_actions');
$rule = static fn(int $n, string $alert, array $clients, array $over = []): array => bd_test_rule($n, $alert, array_map($customer, $clients), $over);
$rules = array_column([$rule(50, 'Sample.Script', [1, 3]), $rule(51, 'Foreign.Only', [2]), $rule(52, 'Theirs.Alert', [1, 2, 99], ['ours' => false, 'name' => '<script>bad()</script>', 'description' => '<img src=y onerror=bad()>']),
    $rule(53, 'Odd &lt;b&gt;', [6], ['active' => false]), $rule(54, 'By.Hand', [], ['applies_to' => 'unknown'])], null, 'rule_ref');
$dead = array_column([$rule(60, 'Illusion.Sample.01@0A0A0A0A.16.1', [1, 3]), $rule(61, 'Illusion.Sample.02@0B0B0B0B.16.1', [1], ['active' => false]), $rule(62, 'Illusion.Sample.03@0C0C0C0C.16.1', [1], ['ours' => false, 'name' => 'By hand'])], null, 'rule_ref');
$xr = static fn(int $n): string => 'xr_' . sprintf('%032d', $n);
$list = 'bitdefender_exclusions.php';
$set(['rules' => $rules]);
[$status, $html] = $send(1, $list);
$same([200, []], [$status, $state()['asked']], 'opens without asking Bitdefender');
$has($html, ['data-bd-action-src="bitdefender_exclusions.php?fragment=1"', '?live=1', 'bitdefender.php?tab=threats&amp;client_id=0">← Threats'], ['No exclusions.', 'Sample.Script'], 'its script asks for the list');
$with(['customer_incidents_enabled' => false]);
$has($send(1, $list)[1], ['bitdefender.php?tab=computers&amp;client_id=0">← Protection'], ['Threats</a>'], 'without the pages of threats it leads back to one that is there');
$with();
[$status, $part, $headers] = $send(1, "$list?fragment=1");
$same([200, 'bitdefender-exclusions', ['GET rules']], [$status, $headers['x-milepost-fragment'] ?? '', $state()['asked']], 'the list: one question');
$same(true, str_starts_with(trim($part), '<section id="bd-exclusions">') && str_ends_with(trim($part), '</section>'), 'that part alone');
[$ours, $others] = explode('Other exclusions in GravityZone (1)', $part) + [1 => ''];
$has($ours, ["Alerts from Milepost's own Agent (4)", 'Sample.Script', 'Acme and Birch &lt;img src=x&gt;', '1 client that is not in Milepost', 'Odd &amp;lt;b&amp;gt;', 'Switched off', 'value="' . $xr(50) . '"',
    'It is also for a client that is not in Milepost. Remove it in GravityZone.'], ['Theirs.Alert', $xr(51)], 'ours, to remove, but not one for a client this tenant does not have');
$has(strstr($ours, 'By.Hand') ?: '', ['<dd>Not known. Look in GravityZone.</dd>', 'value="' . $xr(54) . '"', 'Remove this exclusion'], [], 'one of our shape whose clients nobody knows, also to remove');
$has($others, ['&lt;script&gt;bad()&lt;/script&gt;', '&lt;img src=y onerror=bad()&gt;', 'Acme and 2 clients that are not in Milepost', '<dt>Alert</dt><dd>Theirs.Alert</dd>', '<dt>Rule: Process.Parent.FullPathName is</dt>'], ['Rule: Alert.Name', 'Sample.Script', '<form', 'Remove this exclusion', $xr(52)], 'others, only shown');
$has($part, [], ['<script', '<img', 'Zeta', $customer(2), $customer(99)], 'nothing unescaped, no other tenant\'s client');
$has($part, ['Bitdefender can report this alert again for Acme'], ['Has no effect'], 'and none of them is for its antivirus');
$set(['rules' => $dead]);
[$ours, $others] = explode('Other exclusions in GravityZone (1)', $send(1, "$list?fragment=1")[1]) + [1 => ''];
[, $on, $off] = explode('Illusion.Sample.0', $ours) + ['', '', ''];
$has($on, ['Has no effect', 'Bitdefender still makes threats from this one. You can remove it.', 'This exclusion has no effect. Bitdefender reports the same as before when you remove it.', 'Remove this exclusion'], ['can report this alert again', 'Switched off'], 'one for an alert of the antivirus has no effect');
$has($off, ['Switched off', 'It is switched off, so'], ['Has no effect', 'can report this alert again'], 'one that is switched off says only that');
$has($others, ['Illusion.Sample.03@0C0C0C0C.16.1', 'Has no effect'], ['Remove this exclusion', 'You can remove it.'], 'the same for one that someone made in GravityZone');
$has($send(3, "$list?fragment=1")[1], ['Has no effect'], ['You can remove it.'], 'a technician is not told to remove it');
$set(['rules' => $rules]);
$has($send(1, "$list?live=1")[1], ['Sample.Script', '</html>'], ['data-bd-action-src'], 'the whole page without a script');
$has($send(3, "$list?fragment=1")[1], ['Sample.Script', 'Theirs.Alert'], ['<form', 'rule_ref', 'Remove…'], 'a technician only reads');
$set(['rules' => $rules]);
$same(403, $send(3, $list, ['csrf' => $csrf, 'form' => bin2hex(random_bytes(16)), 'rule_ref' => $xr(50)])[0], 'and removes nothing');
$same([403, 400, 400, 404, 404], [$send(1, $list, ['csrf' => 'x', 'form' => bin2hex(random_bytes(16)), 'rule_ref' => $xr(50)])[0], $send(1, $list, ['csrf' => $csrf, 'form' => bin2hex(random_bytes(16)), 'rule_ref' => 'xr_1'])[0], $send(1, $list, ['csrf' => $csrf, 'form' => bin2hex(random_bytes(16)), 'rule_ref' => $xr(50), 'alert' => 'x'])[0],
    $send(1, "$list?fragment=2")[0], $send(1, "$list?alert=x")[0]], 'a wrong token, form or address');
$with(['customer_exclusions_enabled' => false]);
$same([404, 404], [$send(1, $list)[0], $send(1, $list, ['csrf' => $csrf, 'form' => bin2hex(random_bytes(16)), 'rule_ref' => $xr(50)])[0]], 'switched off');
$with();
$nothing([], 'none of these');
$set();
$same(2, substr_count($send(1, "$list?fragment=1")[1], 'No exclusions.'), 'none at all is said only after an answer');
foreach ([[503, 'busy'], [502, null]] as $fail) foreach (['fragment', 'live'] as $way) {
    $set(['rules' => $rules, 'fail' => ['rules' => $fail]]);
    [$status, $html] = $send(1, "$list?$way=1");
    $same(503, $status, "a read that failed ($way)");
    $has($html, ['This does not mean that there are none.'], ['No exclusions.', 'private text', "Alerts from Milepost's own Agent ("], 'is not an empty list');
}

$set(['rules' => $rules]);
$has($send(1, "$list?fragment=1")[1], [], ['Another exclusion in this list'], 'no two rules for the same');
$set(['rules' => $rules + [$xr(55) => $rule(55, 'Sample.Script', [3], ['other_companies' => 1])]]);
$has($send(1, "$list?fragment=1")[1], ['Another exclusion in this list is for the same alert', 'stays excluded for Birch', 'Birch &lt;img src=x&gt; and 1 company that is not connected to Milepost'], [], 'what stays when one of two is removed');
$ask = static function (array $over, array $others = []) use ($rule, $xr): string {
    $one = $rule(60, 'Sample.Overlap', [1, 2], $over);
    ob_start();
    mp_bd_exclusion_rule_render($one, ['rules' => [$one, ...$others], 'names' => [sprintf('%08d-89ab-4def-8123-456789abcdef', 1) => 'Acme', sprintf('%08d-89ab-4def-8123-456789abcdef', 2) => 'Birch'], 'admin' => true, 'csrf' => 'x']);
    return (string)ob_get_clean();
};
$has($ask([]), ['report this alert again for Acme and Birch.</p>'], ['stays excluded'], 'it is reported again for both');
$has($ask([], [$rule(61, 'Sample.Overlap', [2])]), ['report this alert again for Acme.</p>', 'stays excluded for Birch.</p>'], [], 'each client is named once');
$has($ask([], [$rule(61, 'Sample.Overlap', [1, 2])]), ['stays excluded for Acme and Birch.</p>'], ['report this alert again'], 'nothing changes for either');
$has($ask(['active' => false]), ['It is switched off, so Bitdefender reports the same as before'], ['report this alert again'], 'one that is switched off');

/* ── Removing ── */
$remove = static function (int $n) use ($send, $list, $csrf, $xr, $same): string {
    [$status, , $headers] = $send(1, $list, ['csrf' => $csrf, 'form' => bin2hex(random_bytes(16)), 'rule_ref' => $xr($n)]);
    $same([303, $list], [$status, $headers['location'] ?? ''], "rule $n: back to the list");
    return $send(1, $list)[1];
};
$set(['rules' => $rules]);
$has($remove(52), ['role="alert">' . e(MP_BD_ACTION_REASONS['exclusion_not_ours'])], [], 'one that someone made in GravityZone');
$has($remove(51), ['role="alert">This exclusion is also for a client that is not in Milepost.'], ['Zeta'], 'one for another tenant\'s client');
$has($remove(99), ['role="alert">' . e(MP_BD_ACTION_REASONS['exclusion_not_listed'])], [], 'one that is gone');
$nothing(['GET rules', 'GET rules', 'GET rules'], 'not ours, not only for our clients, or gone');
$set(['rules' => $rules, 'fail' => ['rules' => [503, 'busy']]]);
$has($remove(50), ['role="alert">Milepost could not read the exclusions from Bitdefender. Nothing was changed.'], [], 'the list can not be read');
$nothing(['GET rules'], 'an unread list');
$set(['rules' => $rules, 'fail' => ['rules' => [409, 'refused_right']]]);
$has($remove(50), [e(MP_BD_ACTION_REASONS['refused_right']) . ' Nothing was changed.'], ['Try again.</p>'], 'Bitdefender does not let us read it');
$set(['rules' => $rules]);
$has($remove(50), ['role="status">This exclusion of Sample.Script was removed.'], [], 'removed');
$row = $rows()[0];
$same([['GET rules', 'POST remove'], [['remove' => ['correlation_id' => $row['idempotency_key'], 'actor' => ['type' => 'milepost_user', 'id' => '1', 'role' => 'admin']]]]], [$state()['asked'], $state()['sent']], 'the list first, then one change');
$same([1, $xr(50), 'done', false], [(int)$row['client_id'], $row['target_ref'], $row['state'], isset($state()['rules'][$xr(50)])], 'that rule is gone');
$has($mail(), ['Bitdefender: Remove an exclusion', 'Clients: Acme, Birch <img src=x>'], ['Zeta'], 'an email about it');
foreach ([54 => 'By.Hand'] as $n => $alert) {
    $pdo->exec("DELETE FROM audit_log WHERE action LIKE 'bitdefender_change%'");
    $has($remove($n), ["role=\"status\">This exclusion of $alert was removed."], ['Zeta'], "$alert names no client Milepost knows");
    $last = $rows()[count($rows()) - 1];
    $same([null, $alert, 'done', false], [$last['client_id'], $last['subject'], $last['state'], isset($state()['rules'][$xr($n)])], 'it has no client and is gone too');
    $same(["1|change=exclusion_remove state=done alert=$alert for 0 clients: "], $audits('bitdefender_change_result'), 'written down without a client');
    $has($mail(), ['Client: not known in Milepost', $alert], ['Zeta', $customer(2)], 'the email says so');
}
$same(2, count($state()['sent']), 'each was sent once');
$set(['rules' => [$xr(55) => $rule(55, 'Sample.Script', [3], ['other_companies' => 1])]]);
$pdo->exec("DELETE FROM audit_log WHERE action LIKE 'bitdefender_change%'");
$remove(55);
$same(['1|client=3 change=exclusion_remove state=done alert=Sample.Script for 1 client and 1 other company: 3'], $audits('bitdefender_change_result'), 'companies that are no client here are counted');
$has($mail(), ['Clients: Birch <img src=x>, 1 other company'], [], 'also in the email');

/* ── On their way ── */
$pdo->exec('DELETE FROM bitdefender_actions');
$set(['hidden' => true]);
$send(1, $url, $post);
$send(1, $list);
$has($send(3, $list)[1], ['<strong>Sample.Script</strong>: Exclude an alert: it is not known yet'], [], 'one that is not confirmed stands above the list');
$open = static fn(): array => array_column(mp_bd_actions_unsettled($pdo, MP_BD_EXCLUSION_KINDS), 'subject');
$same(['Sample.Script'], $open(), 'open');
$pdo->exec("UPDATE bitdefender_actions SET kind='isolate'");
$same([], $open(), 'a change of a computer is not one of them');
$pdo->exec("UPDATE bitdefender_actions SET kind='exclusion_add', tenant_id=2");
$same([], $open(), 'nor another tenant\'s');
$pdo->exec('UPDATE bitdefender_actions SET tenant_id=1, settled_at=UTC_TIMESTAMP()');
$same([], $open(), 'nor a settled one');

/* ── The threat's own page ── */
$page = "bitdefender_threat.php?client_id=1&incident=$ref";
$link = 'href="' . e($url) . '"';
$set();
$has($send(1, "$page&fragment=1")[1], [$link, 'own Agent may have set off an alert here.', 'the folder of every program'], ['did not start'], 'an administrator can exclude our Agent\'s alert');
$set($with_nodes($threat([['Sample.Script', BD_TEST_AGENT]]), $agent()));
$has($send(1, "$page&fragment=1")[1], [$link, 'own Agent set off an alert here.'], ['the folder of every program', 'may have'], 'and it is listed');
$set($mixed);
$has($send(1, "$page&fragment=1")[1], [$link, 'from another folder'], ['may have'], 'another program of that name is told beside the alert that can be excluded');
$set();
$has($send(3, "$page&fragment=1")[1], ['Sample.Script'], ['bitdefender_exclude.php', 'False alarm from Milepost?'], 'a technician can not');
$has($send(1, $page)[1], [], ['bitdefender_exclude.php'], 'nor anybody before Bitdefender answered');
$set($threat([['Sample.Script', "$path.exe"]]));
$has($send(1, "$page&fragment=1")[1], ['own Agent did not start a program that set off an alert here'], ['bitdefender_exclude.php'], 'an alert of another program');
$with(['customer_exclusions_enabled' => false]);
$has($send(1, "$page&fragment=1")[1], ['Sample.Script'], ['bitdefender_exclu'], 'nothing while it is switched off');
echo "PASS bitdefender exclusions ($checks checks)\n";
