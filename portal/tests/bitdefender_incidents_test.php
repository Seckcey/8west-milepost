<?php
/** One client's incidents as the Security Gateway answers them: the contract's edges, whose they are, the refusals and the words. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_incidents.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
$checks = 0;
function inc_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }

$raw = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'key_id' => 'reader', 'hmac_secret' => str_repeat('r', 32), 'tenant_slugs' => ['tenant-a', 'tenant-b'],
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['tenant-a'], 'customer_incidents_enabled' => true];
$uuid = '01234567-89ab-4def-8123-456789abcdef';
$other = '11234567-89ab-4def-8123-456789abcdef';
$binding = ['tenant' => 'tenant-a', 'customer_id' => $uuid, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1];
$ref = bd_test_incident_ref(7);
$asked = $limits = [];
$answer = ['status' => 200, 'body' => ''];
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$asked, &$answer, &$limits): array {
    $asked[] = "$method $url$body";
    $limits[] = $timeout;
    return $answer + ['error' => ''];
};
$list = static function (array $data) use (&$answer, $raw, $uuid, $transport): array {
    $answer = ['status' => 200, 'body' => json_encode($data)];
    return mp_bd_incidents_read('tenant-a', $uuid, $raw, $transport);
};
$one = static function (array $data) use (&$answer, $raw, $uuid, $ref, $transport): array {
    $answer = ['status' => 200, 'body' => json_encode($data)];
    return mp_bd_incident_read('tenant-a', $uuid, $ref, $raw, $transport);
};

/* ── The switch ── */
inc_check(mp_bd_incidents_config('tenant-a', $raw) !== null, 'switched on for this tenant');
foreach ([false, 1, 'true', null] as $value) inc_check(mp_bd_incidents_config('tenant-a', ['customer_incidents_enabled' => $value] + $raw) === null, 'only a literal true switches it on');
inc_check(mp_bd_incidents_config('tenant-b', $raw) === null && mp_bd_incidents_config('tenant-a', ['customer_companies_enabled' => false] + $raw) === null, 'nor for a tenant without client connections');
$off = array_diff_key($raw, ['customer_incidents_enabled' => 1]);
inc_check(mp_bd_incidents_read('tenant-a', $uuid, $off, $transport)['ok'] === false && mp_bd_incident_read('tenant-a', $uuid, $ref, $off, $transport)['ok'] === false && $asked === [], 'switched off, nobody is asked');

/* ── The two routes ── */
$root = "https://gateway.example.invalid/v1/tenants/tenant-a/customers/$uuid/incidents";
inc_check($list(bd_test_incident_list($binding, [bd_test_incident(7)]))['ok'] && $one(bd_test_incident_detail($binding, bd_test_incident(7)))['ok'], 'both answers are read');
inc_check($asked === ["GET $root", "GET $root/$ref"], 'a plain GET each');
$page = preg_match('/controller\.abort\(\), (\d+)\)/', (string)file_get_contents(__DIR__ . '/../public/assets/js/bitdefender-panel.js'), $m) === 1 ? (int)$m[1] / 1000 : 0;
inc_check($limits[1] > 45 && $limits[1] < $page, "one incident: longer than the 45 seconds the Gateway may take, and less than the $page seconds the page waits");
$asked = [];
foreach (['', 'inc_', 'inc_' . str_repeat('A', 32), 'inc_' . str_repeat('a', 31), $ref . '/x', "$ref\n", 'ep_' . str_repeat('a', 32)] as $bad) {
    inc_check(mp_bd_incident_read('tenant-a', $uuid, $bad, $raw, $transport)['ok'] === false, 'not a reference');
}
inc_check(mp_bd_incidents_read('tenant-a', 'nobody', $raw, $transport)['ok'] === false && $asked === [], 'what is malformed is not asked');

/* ── The list ── */
$items = [bd_test_incident(1), bd_test_extended(2), bd_test_incident(3, ['score' => null, 'computer_count' => null, 'name' => '', 'attack_types' => [], 'status' => 'closed', 'closed_at' => '2026-12-22T00:00:00+01:00'])];
$read = $list(bd_test_incident_list($binding, $items, ['open_total' => 412, 'total' => 900]));
inc_check($read['ok'] && $read['data'] === ['open_total' => 412, 'total' => 900, 'items' => $items] && $read['binding'] === $binding, 'the list as it was sent, with whose it is');
inc_check($list(bd_test_incident_list($binding, []))['ok'], 'an empty list is an answer');
inc_check($list(bd_test_incident_list($binding, array_map(static fn(int $n): array => bd_test_incident($n), range(1, 400))))['ok'], '300 open ones and the 100 that changed last');
$refused = static fn(array $data): bool => $list($data) === ['ok' => false, 'error' => 'invalid_response'];
inc_check($refused(bd_test_incident_list($binding, array_map(static fn(int $n): array => bd_test_incident($n), range(1, 401)))), 'more than that is not the contract');
foreach (['tenant' => 'tenant-b', 'customer_id' => $other, 'company_ref' => 'cmp_x', 'mapping_revision' => 2] as $key => $value) {
    inc_check($refused(bd_test_incident_list([$key => $value] + $binding, [bd_test_incident(1)])), "an answer about another $key");
}
foreach ([['source_mode' => 'mock'], ['observed_at' => gmdate('c', time() - 1000)], ['open_total' => -1], ['total' => '3'], ['items' => ['x' => 1]], ['extra' => 1]] as $change) {
    inc_check($refused(bd_test_incident_list($binding, [], $change)), 'an answer outside the contract: ' . key($change));
}
inc_check($refused(array_diff_key(bd_test_incident_list($binding, []), ['total' => 1])), 'a key that is missing');
inc_check($refused(bd_test_incident_list($binding, [bd_test_incident(1), bd_test_incident(1)])), 'the same incident twice');

/* ── One value outside the contract refuses the whole answer ── */
$bad = [['incident_ref' => 'inc_1'], ['number' => -1], ['number' => '7'], ['kind' => 'cloud'], ['status' => 'new'], ['action' => 'none'], ['score' => 0], ['score' => 101], ['score' => 5.5],
    ['priority' => ''], ['name' => str_repeat('a', 201)], ['name' => "a\nb"], ['name' => "a\u{202E}b"], ['name' => "a\u{200B}b"], ['name' => "a\u{061C}b"], ['name' => null], ['attack_types' => ['a', 'b', 'c', 'd', 'e', 'f']],
    ['attack_types' => [str_repeat('a', 61)]], ['attack_types' => ['x' => 'a']], ['created_at' => null], ['changed_at' => 'yesterday'], ['changed_at' => '2026-12-21 09:30:00'], ['closed_at' => ''],
    ['computer' => ['endpoint_ref' => 'ep_1', 'name' => 'PC']], ['computer' => ['endpoint_ref' => 'ep_' . str_repeat('a', 32), 'name' => str_repeat('a', 256)]],
    ['computer' => ['endpoint_ref' => 'ep_' . str_repeat('a', 32), 'name' => 'PC', 'ip' => '192.0.2.1']], ['computer_count' => -1], ['part_of' => ['inc_1']],
    ['part_of' => array_map('bd_test_incident_ref', range(1, 6))], ['raw_id' => 'x']];
foreach ($bad as $n => $change) inc_check($refused(bd_test_incident_list($binding, [bd_test_incident(2), bd_test_incident(1, $change)])), "bad item $n: " . key($change));
inc_check($list(bd_test_incident_list($binding, [bd_test_incident(1, ['computer' => null]), bd_test_incident(2)]))['ok'], 'one whose computer Bitdefender does not name costs nobody the list');
inc_check($refused(bd_test_incident_list($binding, [bd_test_extended(1, ['computer' => bd_test_incident(1)['computer']])])), 'an extended incident has no one computer');
$most = bd_test_incident(1, ['name' => str_repeat('é', 100), 'attack_types' => array_fill(0, 5, str_repeat('a', 60)), 'score' => 100, 'number' => 0,
    'computer' => ['endpoint_ref' => 'ep_' . str_repeat('a', 32), 'name' => str_repeat('a', 255)], 'part_of' => array_map('bd_test_incident_ref', range(1, 5))]);
inc_check($list(bd_test_incident_list($binding, [$most]))['data']['items'] === [$most], 'the longest values the contract allows');
inc_check($list(bd_test_incident_list($binding, [bd_test_incident(1, ['name' => 'invoice[U+202E]fdp.exe', 'score' => 1])]))['ok'], 'a direction mark that was written out');
$answer = ['status' => 200, 'body' => str_replace('PC-1', "PC-\xff", json_encode(bd_test_incident_list($binding, [bd_test_incident(1)])))];
inc_check(mp_bd_incidents_read('tenant-a', $uuid, $raw, $transport)['ok'] === false, 'text that is no UTF-8');

/* ── One incident ── */
$node = bd_test_incident_node(2, ['trigger' => true, 'command' => str_repeat('c', 2000), 'path' => str_repeat('p', 1024), 'parent' => 'C:\\Windows\\explorer.exe', 'user' => 'EXAMPLE\\pat',
    'pid' => 0, 'size' => 1, 'port' => 443, 'sha256' => str_repeat('0', 64), 'address' => str_repeat('a', 1000), 'registry_path' => 'HKLM', 'registry_value' => 'Run', 'registry_data' => 'x', 'done' => ['quarantined', 'stop_failed']]);
$full = ['summary' => array_fill(0, 20, str_repeat('s', 1000)), 'cause' => ['Because.'], 'techniques' => array_fill(0, 60, ['tactic' => 'Execution', 'code' => 'T1059', 'name' => 'Command and Scripting Interpreter']),
    'nodes' => [bd_test_incident_node(1, ['at' => null]), $node], 'links' => [['from' => 'n1', 'to' => 'n2', 'at' => null], ['from' => 'n2', 'to' => 'n1', 'at' => '2026-12-21T09:00:00Z']],
    'detections' => [['name' => 'Sample', 'by' => 'Advanced Threat Control', 'at' => null, 'nodes' => ['n2']]], 'cut' => ['nodes', 'links', 'text']];
$read = $one(bd_test_incident_detail($binding, bd_test_incident(7), $full));
inc_check($read['ok'] && $read['data'] === ['incident' => bd_test_incident(7)] + $full, 'the details as they were sent');
$bad = [['summary' => array_fill(0, 21, 's')], ['summary' => [str_repeat('s', 1001)]], ['cause' => 'text'], ['techniques' => array_fill(0, 61, ['tactic' => 'a', 'code' => 'b', 'name' => 'c'])],
    ['techniques' => [['tactic' => str_repeat('a', 81), 'code' => '', 'name' => '']]], ['techniques' => [['tactic' => '', 'code' => str_repeat('a', 21), 'name' => '']]], ['techniques' => [['tactic' => 'a', 'code' => 'b']]],
    ['nodes' => array_map(static fn(int $n): array => bd_test_incident_node($n), range(1, 201))], ['nodes' => [bd_test_incident_node(1), bd_test_incident_node(1)]],
    ['links' => [['from' => 'x', 'to' => 'n1', 'at' => null]]], ['links' => [['from' => 'n1', 'to' => 'n1']]], ['links' => array_fill(0, 401, ['from' => 'n1', 'to' => 'n2', 'at' => null])],
    ['detections' => [['name' => str_repeat('a', 201), 'by' => '', 'at' => null, 'nodes' => []]]], ['detections' => [['name' => '', 'by' => '', 'at' => null, 'nodes' => array_fill(0, 21, 'n1')]]],
    ['detections' => array_fill(0, 201, ['name' => 'a', 'by' => '', 'at' => null, 'nodes' => []])], ['cut' => ['everything']], ['cut' => ['text', 'text']], ['provider' => 'x'],
    ['incident' => bd_test_incident(8)], ['incident' => []], ['binding' => ['customer_id' => $other] + $binding]];
foreach ([['id' => 'm1'], ['kind' => 'cloud'], ['what' => 'Has Spaces'], ['what' => ''], ['name' => str_repeat('a', 256)], ['trigger' => 1], ['at' => 'now'], ['path' => str_repeat('a', 1025)], ['parent' => null],
    ['command' => str_repeat('a', 2001)], ['command' => "a\u{2066}b"], ['user' => str_repeat('a', 256)], ['pid' => -1], ['size' => '1'], ['port' => 1.5], ['sha256' => 'abc'], ['sha256' => str_repeat('A', 64)],
    ['address' => str_repeat('a', 1001)], ['registry_path' => str_repeat('a', 1025)], ['registry_value' => str_repeat('a', 256)], ['registry_data' => str_repeat('a', 1001)], ['done' => ['deleted']], ['mac' => 'x']] as $change) {
    $bad[] = ['nodes' => [bd_test_incident_node(1, $change)]];
}
foreach ($bad as $n => $change) {
    inc_check($one(bd_test_incident_detail($binding, bd_test_incident(7), $change)) === ['ok' => false, 'error' => 'invalid_response'], "bad detail $n: " . json_encode(array_map(static fn(mixed $v): string => substr((string)json_encode($v), 0, 60), $change)));
}

/* ── The refusals ── */
foreach ([[409, 'incidents_refused'], [404, 'incident_not_listed'], [409, 'not_mapped'], [502, 'provider_timeout'], [409, 'busy']] as [$status, $reason]) {
    $answer = ['status' => $status, 'body' => json_encode(['error' => ['message' => 'Refused <b>text</b>', 'reason' => $reason]])];
    inc_check(mp_bd_incidents_read('tenant-a', $uuid, $raw, $transport)['reason'] === $reason && mp_bd_incident_read('tenant-a', $uuid, $ref, $raw, $transport)['reason'] === $reason, "the reason $reason is known");
}
$answer['body'] = json_encode(['error' => ['message' => 'x', 'reason' => 'something_new']]);
inc_check(mp_bd_incidents_read('tenant-a', $uuid, $raw, $transport)['reason'] === 'unrecognized', 'a reason nobody knows is not repeated');
foreach (['incidents_refused', 'incident_not_listed'] as $reason) inc_check(mp_bd_customer_failure(['reason' => $reason]) === 'unavailable', 'neither says that the client is not connected');

/* ── The words ── */
$words = [];
foreach ([null, 1, 50, 51, 75, 76, 100] as $score) $words[] = mp_bd_incident_severity($score);
inc_check($words === ['Not rated', 'Low', 'Low', 'Medium', 'Medium', 'High', 'High'], 'how bad: ' . implode(' ', $words));
inc_check(array_map('mp_bd_incident_action', ['blocked', 'partially_blocked', 'reported', 'unknown']) === ['Blocked', 'Partly blocked', 'Only reported', 'Not known'], 'what was done');
inc_check(array_map('mp_bd_incident_status', MP_BD_INCIDENT_STATUSES) === ['Open', 'In progress', 'Closed', 'False alarm', 'Closed by Bitdefender', 'Not known'], 'where it stands');
inc_check(array_map(static fn(string $status): bool => mp_bd_incident_is_open(['status' => $status]), MP_BD_INCIDENT_STATUSES) === [true, true, false, false, false, true], 'one whose status nobody knows is not called done');
inc_check(mp_bd_incident_title(bd_test_incident(1)) === 'Sample.Detection.1' && mp_bd_incident_title(bd_test_incident(1, ['name' => '', 'attack_types' => ['Malware', '', 'Exploit']])) === 'Malware, Exploit'
    && mp_bd_incident_title(bd_test_incident(1, ['name' => ' ', 'attack_types' => []])) === 'Suspicious activity', 'what it was');
echo "ok - $checks incident checks passed\n";
