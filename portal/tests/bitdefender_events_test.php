<?php
/** The marks and the detections as the Security Gateway answers them: the contract's edges, whose they are and the switch. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_events.php';
require_once __DIR__ . '/bitdefender_detection_fixture.php';
$checks = 0;
function ev_check(bool $ok, string $what): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); } $checks++; }

$raw = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'key_id' => 'reader', 'hmac_secret' => str_repeat('r', 32), 'tenant_slugs' => ['tenant-a', 'tenant-b'],
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['tenant-a'], 'customer_events_enabled' => true];
$uuid = '01234567-89ab-4def-8123-456789abcdef';
$other = '11234567-89ab-4def-8123-456789abcdef';
$binding = ['tenant' => 'tenant-a', 'customer_id' => $uuid, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1];
$now = time();   // once, so that no result depends on the second in which a step runs
$stamp = static fn(int $ago): string => gmdate('Y-m-d\TH:i:s\Z', $now - $ago);
$ep = static fn(int $n): string => 'ep_' . sprintf('%032d', $n);
$asked = [];
$answer = ['status' => 200, 'body' => ''];
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$asked, &$answer): array {
    $asked[] = "$method $url$body";
    return $answer + ['error' => ''];
};
$list = static function (array $data) use (&$answer, $raw, $uuid, $transport): array {
    $answer = ['status' => 200, 'body' => json_encode($data)];
    return mp_bd_detections_read('tenant-a', $uuid, $raw, $transport);
};
$marks = static function (array $over = []) use (&$answer, $raw, $uuid, $transport, $stamp): array {
    $answer = ['status' => 200, 'body' => json_encode(array_replace(['tenant' => 'tenant-a', 'source_mode' => 'live', 'observed_at' => $stamp(0), 'delivery' => bd_test_delivery(),
        'items' => [['customer_id' => $uuid, 'incidents_at' => $stamp(9), 'detections_at' => null]]], $over))];
    return mp_bd_event_marks_read('tenant-a', $raw, $transport);
};
$invalid = ['ok' => false, 'error' => 'invalid_response'];

/* ── The switch ── */
ev_check(mp_bd_events_config('tenant-a', $raw) !== null, 'switched on for this tenant');
foreach ([false, 1, 'true', null] as $value) ev_check(mp_bd_events_config('tenant-a', ['customer_events_enabled' => $value] + $raw) === null, 'only a literal true switches it on');
ev_check(mp_bd_events_config('tenant-b', $raw) === null && mp_bd_events_config('tenant-a', ['customer_companies_enabled' => false] + $raw) === null, 'nor for a tenant without client connections');
$off = array_diff_key($raw, ['customer_events_enabled' => 1]);
ev_check(!mp_bd_detections_read('tenant-a', $uuid, $off, $transport)['ok'] && !mp_bd_event_marks_read('tenant-a', $off, $transport)['ok']
    && !mp_bd_event_marks_read('tenant-b', $raw, $transport)['ok'] && !mp_bd_detections_read('tenant-a', 'nobody', $raw, $transport)['ok'] && $asked === [], 'then nobody is asked, nor about a malformed client');

/* ── The two routes ── */
$items = [bd_test_detection(1), bd_test_detection(2, ['kind' => 'phishing', 'name' => 'fraud', 'object' => 'login.example', 'outcome' => 'blocked', 'amount' => 3]),
    bd_test_detection(3, ['kind' => 'ransomware', 'computer' => ['name' => '', 'endpoint_refs' => []], 'name' => '', 'object' => '', 'amount' => 0])];
$sent = bd_test_detection_list($binding, $items, ['total' => 3412]);
$read = $list($sent);
ev_check($read['ok'] && $read['data'] === ['delivery' => $sent['delivery'], 'total' => 3412, 'items' => $items] && $read['binding'] === $binding, 'the detections as they were sent, with whose they are');
$read = $marks();
ev_check($read['ok'] && $read['data']['items'] === [['customer_id' => $uuid, 'incidents_at' => $stamp(9), 'detections_at' => null]] && $read['data']['delivery']['state'] === 'on', 'the marks as they were sent');
$root = 'https://gateway.example.invalid/v1/tenants/tenant-a';
ev_check($asked === ["GET $root/customers/$uuid/detections", "GET $root/event-marks"], 'a plain GET each: ' . implode(' ', $asked));

/* ── The keys: one that is missing, too much or another name refuses the whole answer ── */
$refused = static fn(array $data): bool => $list($data) === $invalid;
$sent = bd_test_detection_list($binding, [bd_test_detection(2), bd_test_detection(1)]);
$paths = ['the answer' => [], 'delivery' => ['delivery'], 'binding' => ['binding'], 'an item' => ['items', 1], 'a computer' => ['items', 1, 'computer']];
foreach ($paths as $what => $path) {
    $at = $sent;
    foreach ($path as $step) $at = $at[$step];
    $with = static function (array $value) use ($sent, $path): array {
        $place = &$sent;
        foreach ($path as $step) $place = &$place[$step];
        $place = $value;
        return $sent;
    };
    ev_check($list($with($at))['ok'], "$what as it is");
    foreach (array_keys($at) as $key) {
        ev_check($refused($with(array_diff_key($at, [$key => 1]))), "$what without $key");
        ev_check($refused($with(array_diff_key($at, [$key => 1]) + ["{$key}x" => $at[$key]])), "$what with another name for $key");
    }
    ev_check($refused($with($at + ['path' => 'C:\\Users'])), "$what with one more key");
}
foreach (['tenant' => 'tenant-b', 'customer_id' => $other, 'company_ref' => 'cmp_x', 'mapping_revision' => 2] as $key => $value) {
    ev_check($refused(bd_test_detection_list([$key => $value] + $binding, $items)), "an answer about another $key");
}
foreach ([['source_mode' => 'mock'], ['observed_at' => $stamp(1000)], ['kept_days' => 31], ['kept_days' => '30'], ['total' => -1], ['total' => '3'], ['total' => 1], ['items' => ['x' => $items[0]]], ['items' => null],
    ['items' => [$items[0], $items[0]]], ['delivery' => null], ['delivery' => bd_test_delivery(['state' => 'paused'])], ['delivery' => bd_test_delivery(['since' => null])],
    ['delivery' => bd_test_delivery(['checked_at' => null])], ['delivery' => bd_test_delivery(['state' => 'off', 'since' => 'today'])]] as $n => $change) {
    ev_check($refused(array_replace(bd_test_detection_list($binding, [bd_test_detection(1), bd_test_detection(2)]), $change)), "outside the contract $n: " . key($change));
}
foreach (['off', 'unknown'] as $state) ev_check($list(bd_test_detection_list($binding, [], ['delivery' => ['state' => $state, 'checked_at' => null, 'since' => null]]))['data']['delivery']['state'] === $state, "an empty list while the sending is $state");
$many = static fn(int $n): array => bd_test_detection_list($binding, array_map(static fn(int $i): array => bd_test_detection($i), range(1, $n)));
ev_check($list($many(200))['ok'] && $refused($many(201)), 'at most 200');

/* ── The values of one detection ── */
$bad = [['detection_ref' => 'det_1'], ['detection_ref' => 'inc_' . str_repeat('a', 32)], ['kind' => 'incident'], ['kind' => 'Malware'], ['at' => null], ['at' => '2026-12-21 09:30:00'], ['computer' => null],
    ['computer' => ['name' => str_repeat('a', 256), 'endpoint_refs' => []]], ['computer' => ['name' => null, 'endpoint_refs' => []]], ['computer' => ['name' => 'PC', 'endpoint_refs' => ['ep_1']]],
    ['computer' => ['name' => 'PC', 'endpoint_refs' => [$ep(1), $ep(2), $ep(3)]]], ['computer' => ['name' => 'PC', 'endpoint_refs' => ['a' => $ep(1)]]], ['name' => str_repeat('a', 201)], ['name' => "a\nb"], ['name' => "a\u{202E}b"],
    ['name' => null], ['object' => str_repeat('a', 256)], ['object' => "a\u{200B}b"], ['object' => 7], ['outcome' => 'removed'], ['outcome' => ''], ['amount' => -1], ['amount' => '3'], ['amount' => 1.5]];
foreach ($bad as $n => $change) ev_check($refused(bd_test_detection_list($binding, [bd_test_detection(2), bd_test_detection(1, $change)])), "bad item $n: " . key($change));
$most = bd_test_detection(1, ['computer' => ['name' => str_repeat('a', 255), 'endpoint_refs' => [$ep(1), $ep(2)]], 'name' => str_repeat('é', 100), 'object' => str_repeat('a', 255)]);
ev_check($list(bd_test_detection_list($binding, [$most]))['data']['items'] === [$most], 'the longest values the contract allows');
foreach (MP_BD_DETECTION_OUTCOMES as $outcome) ev_check($list(bd_test_detection_list($binding, [bd_test_detection(1, ['outcome' => $outcome])]))['ok'], "the outcome $outcome");
$answer = ['status' => 200, 'body' => str_replace('PC-1', "PC-\xff", json_encode(bd_test_detection_list($binding, [bd_test_detection(1)])))];
ev_check(!mp_bd_detections_read('tenant-a', $uuid, $raw, $transport)['ok'], 'text that is no UTF-8');

/* ── The marks ── */
$mark = ['customer_id' => $uuid, 'incidents_at' => $stamp(3), 'detections_at' => $stamp(2)];
ev_check($marks(['items' => []])['ok'] && $marks(['items' => [$mark, ['customer_id' => $other] + $mark]])['ok'], 'nothing changed, or something at two clients');
foreach ([['tenant' => 'tenant-b'], ['tenant' => null], ['source_mode' => 'mock'], ['observed_at' => $stamp(1000)], ['delivery' => []], ['extra' => 1], ['items' => ['x' => $mark]], ['items' => [$mark, $mark]],
    ['items' => [$mark, []]], ['items' => [$mark, ['customer_id' => 'x'] + $mark]], ['items' => [$mark, ['customer_id' => $other, 'incidents_at' => null]]], ['items' => [$mark, ['customer_id' => $other, 'company_ref' => 'x'] + $mark]],
    ['items' => [['incidents_at' => 'now'] + $mark]], ['items' => [['detections_at' => 5] + $mark]], ['items' => [['detections_at' => $stamp(-60)] + $mark]], ['items' => [['incidents_at' => $stamp(-60)] + $mark]]] as $n => $change) {
    ev_check($marks($change) === $invalid, "marks outside the contract $n: " . key($change));
}
$marks();
$answer['body'] = json_encode(array_diff_key(json_decode($answer['body'], true), ['tenant' => 1]));
ev_check(mp_bd_event_marks_read('tenant-a', $raw, $transport) === $invalid, 'marks that don\'t say whose they are');

/* ── The refusals ── */
foreach ([403 => 'forbidden', 503 => 'gateway_unavailable'] as $status => $error) {
    $answer = ['status' => $status, 'body' => '{"error":{"message":"Refused <b>text</b>"}}'];
    ev_check(mp_bd_event_marks_read('tenant-a', $raw, $transport) === ['ok' => false, 'error' => $error] && mp_bd_detections_read('tenant-a', $uuid, $raw, $transport) === ['ok' => false, 'error' => $error], "status $status, without its text");
}
$answer = ['status' => 409, 'body' => '{"error":{"message":"x","reason":"not_mapped"}}'];
ev_check(mp_bd_detections_read('tenant-a', $uuid, $raw, $transport)['reason'] === 'not_mapped', 'a client that is not connected is told apart');
echo "ok - $checks event checks passed\n";
