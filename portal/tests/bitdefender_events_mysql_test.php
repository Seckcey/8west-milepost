<?php
/** Events from Bitdefender: which clients a mark has read again and in what order, the job every minute, and what is deleted. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
require_once __DIR__ . '/bitdefender_detection_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west', 'two'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west', 'two'], 'customer_incidents_enabled' => true, 'customer_events_enabled' => true];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway]);
mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-23_bitdefender_saved_status.sql'));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');   // as in production
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(3,1,'Birch'),(5,1,'Elm')");
foreach ([1, 2, 3, 5] as $id) $pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=?')->execute([$customer($id), $id]);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_deploy_store.php";
require_once "$app/lib/bitdefender_saved_refresh.php";
$raw = cfg('security_gateway');
$source = mp_bd_saved_source('8west', $raw);
$stamp = static fn(int $at): string => gmdate('Y-m-d\TH:i:s\Z', $at);

/* ── A Gateway that answers from this state, takes its time on this clock, and counts what it is asked ── */
$clock = 0;
// What is saved gets its time from the same clock. It begins with an even minute at least two minutes ago, so that every time in here
// is past for the Gateway's answers, and no result depends on when or how fast this runs.
$now = (intdiv(time(), 120) - 1) * 120;
$time = static function () use (&$clock, $now): int { return $now + intdiv($clock, 1_000_000_000); };
// marks: client => [incidents, detections], as Unix times. A mark from the future is not known yet. takes: seconds for a route. at: what happens when a question arrives.
// next: the second from which Bitdefender gives the next list of incidents, or null when that takes no time. total: a client's incidents. done: when lists arrived. new: from when on a client's lists have incident 901.
$g = (object)['marks' => [], 'fail' => [], 'takes' => [], 'asked' => [], 'when' => [], 'timeouts' => [], 'at' => [], 'mapped' => [1, 2, 3, 5], 'slug' => null, 'next' => null, 'total' => [], 'done' => [], 'new' => []];
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($g, &$clock, $time, $customer, $company, $stamp): array {
    $route = basename($url);
    $slug = explode('/', explode('/tenants/', $url)[1])[0];
    $about = preg_match('~/customers/0*(\d+)-~', $url, $m) ? (int)$m[1] : 0;
    $asked = $about > 0 ? "$about $route" : "$slug $route";
    $g->asked[] = $asked;
    $g->when[] = intdiv($clock, 1_000_000_000);
    $g->timeouts[] = $timeout;
    if (isset($g->at[$asked])) { $then = $g->at[$asked]; unset($g->at[$asked]); $then(); }
    if ($method !== 'GET') throw new LogicException('not a read');
    $takes = $g->takes[$route] ?? 0;
    if ($route === 'incidents' && $g->next !== null) {
        // As the Gateway does it: 300 a list, 21 seconds from one list to the next, and a second until it is there.
        $begun = $end = intdiv($clock, 1_000_000_000);
        for ($lists = ($g->total[$about] ?? 1) > 300 ? 2 : 1; $lists > 0; $lists--) {
            $end = max($end, $g->next);
            if ($end - $begun < $timeout) $g->next = $end + 21;
            $end++;
        }
        $takes = $end - $begun;
        if ($takes <= $timeout) $g->done[] = $end;
    }
    $new = $time() >= ($g->new[$about] ?? PHP_INT_MAX);
    $clock += min($takes, $timeout) * 1_000_000_000;
    if ($takes > $timeout) return ['status' => 0, 'body' => '', 'error' => 'transport_error'];
    if (isset($g->fail[$route])) return ['status' => $g->fail[$route], 'error' => '', 'body' => '{"error":{"message":"private"}}'];
    $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data)];
    $at = static fn(?int $when): ?string => $when === null || $when > $time() ? null : $stamp($when);
    if ($route === 'event-marks') {
        $items = [];
        foreach ($g->marks as $client => [$incidents, $detections]) $items[] = ['customer_id' => $customer($client), 'incidents_at' => $at($incidents), 'detections_at' => $at($detections)];
        return $ok(['tenant' => $g->slug ?? $slug, 'source_mode' => 'live', 'observed_at' => $stamp(time()), 'delivery' => bd_test_delivery(), 'items' => $items]);
    }
    if (!in_array($about, $g->mapped, true)) return ['status' => 409, 'error' => '', 'body' => '{"error":{"message":"refused","reason":"not_mapped"}}'];
    $binding = ['tenant' => $slug, 'customer_id' => $customer($about), 'company_ref' => $company($about), 'mapping_revision' => 1];
    return match ($route) {
        'detections' => $ok(bd_test_detection_list($binding, [bd_test_detection($about)])),
        'incidents' => $ok(bd_test_incident_list($binding, [bd_test_incident($about), ...($new ? [bd_test_incident(901)] : [])], ['total' => $g->total[$about] ?? 1])),
    };
};
$tick = static function () use (&$clock): int { return $clock; };
$sleep = static function (int $ns) use (&$clock): void { $clock += $ns; };
$reset = static function (int $second = 0) use ($g, &$clock): void { $clock = $second * 1_000_000_000; $g->asked = $g->when = $g->timeouts = []; };
/** One pass of the bound tenant: what it asked beside the marks, and what it counted. */
$pass = static function (array $with = [], int $seconds = 57, string $slug = '8west') use ($pdo, $raw, $transport, $tick, $time, $g, $reset): array {
    $reset();
    $total = mp_bd_events_pass($pdo, $slug, $with + $raw, $seconds * 1_000_000_000, $transport, $tick, $time);
    return [array_values(array_filter($g->asked, static fn(string $asked): bool => !str_ends_with($asked, 'event-marks'))), $total];
};
$row = static fn(int $client, string $kind): ?array => li_test_row($pdo, 'SELECT * FROM bitdefender_saved_status WHERE scope_id=? AND kind=?', [$client, $kind]);
/** When this question was asked and answered last, and when and why it failed. */
$set = static fn(int $client, string $kind, int $attempted, ?int $checked = null, ?int $failed = null, string $code = '') => $pdo->prepare('UPDATE bitdefender_saved_status
    SET attempted_at=FROM_UNIXTIME(?), checked_at=FROM_UNIXTIME(?), failed_at=FROM_UNIXTIME(?), failure_code=? WHERE scope_id=? AND kind=?')->execute([$attempted, $checked ?? $attempted, $failed, $code, $client, $kind]);
$pdo->exec("SET time_zone = '+00:00'");
$never = static function (): array { throw new LogicException('the Gateway was asked'); };
tenant_bind(1);

/* ── What a mark has read again, and in what order ── */
$g->marks = [1 => [$now - 40, $now - 35], 5 => [$now - 50, null], 3 => [null, $now - 45], 2 => [$now - 60, $now - 60], 9 => [$now - 60, $now - 60]];
[$asked, $total] = $pass();
ft_same(['3 detections', '1 detections', '5 incidents', '1 incidents'], $asked, 'all detections before all incidents, the oldest mark first; the client of another tenant and one nobody knows are left out');
ft_same(['marks' => 1, 'unread' => 0, 'saved' => 4, 'failed' => 0, 'skipped' => 0, 'left' => 0], $total, 'and it says so');
ft_same(0, (int)li_test_row($pdo, 'SELECT COUNT(*) n FROM bitdefender_saved_status WHERE scope_id NOT IN (1,3,5) OR tenant_id<>1', [])['n'], 'nothing is saved about those two');
$answer = mp_bd_saved_read($pdo, $source, [1], ['detections'])[1]['detections'];
ft_same(['ok', 'current', $company(1), ['delivery', 'total', 'items'], 'PC-1'], [$answer['state'], $answer['level'], $answer['company_ref'], array_keys($answer['payload']), $answer['payload']['items'][0]['computer']['name']], 'the detections are saved');
ft_same(600, strtotime($row(1, 'detections')['due_at']) - strtotime($row(1, 'detections')['checked_at']), 'and asked again after ten minutes anyway');
ft_same([], $pass()[0], 'the same marks have nothing read again');

/* ── The second of the mark ── */
$g->marks = [1 => [$now - 20, null]];
$set(1, 'incidents', $now - 19);
ft_same([], $pass()[0], 'an answer from after the mark is new enough');
$set(1, 'incidents', $now - 20);
ft_same(['1 incidents'], $pass()[0], 'one from the same second is read once more');
ft_same([], $pass()[0], 'and only once');
$set(1, 'incidents', $now - 21);
ft_same(['1 incidents'], $pass()[0], 'one from before the mark is read again');
$set(1, 'incidents', $now - 15, $now - 300);
ft_same([], $pass()[0], 'nor is it asked when someone began after the mark and has no answer yet');

/* ── The Gateway stores a detection up to 30 seconds after the time of its mark ── */
$g->marks = [1 => [null, $now - 100]];
$set(1, 'detections', $now - 71);
ft_same(['1 detections'], $pass()[0], 'an answer 29 seconds after the mark may be without it');
ft_same([], $pass()[0], 'the next one is not');
// A mark is without its fraction of a second, so the 30th second after it may still be too early.
$set(1, 'detections', $now - 70);
ft_same(['1 detections'], $pass()[0], 'one 30 seconds after it may be too');
$set(1, 'detections', $now - 69);
ft_same([], $pass()[0], 'but not one 31 seconds after it');
$set(1, 'detections', $now - 71, $now - 300);
ft_same(['1 detections'], $pass()[0], 'one that began too early and has no answer yet is asked again too');
$g->marks = [1 => [null, $now - 5]];
ft_same([['1 detections'], ['1 detections']], [$pass()[0], $pass()[0]], 'until then it is asked every time, however recent the last answer is');

/* ── After a failure the 5-minute check takes over ── */
$g->marks = [1 => [null, $now - 20]];
$set(1, 'detections', $now - 300);
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = UTC_TIMESTAMP() + INTERVAL 200 SECOND WHERE kind='detections' AND scope_id=1");
$before = $row(1, 'detections');
$g->fail = ['detections' => 503];
[$asked, $total] = $pass();
ft_same([['1 detections'], 1], [$asked, $total['failed']], 'one try');
$after = $row(1, 'detections');
ft_same([$before['payload'], $before['checked_at'], $before['due_at'], '0'], [$after['payload'], $after['checked_at'], $after['due_at'], (string)$after['failures']], 'the answer stays, and the 5-minute check comes at its own time');
ft_check($after['failed_at'] !== null, 'the page can say that it failed');
$g->fail = [];
ft_same([], $pass()[0], 'no second try');
$set(1, 'detections', $now - 20, $now - 300, $now - 20);
ft_same([], $pass()[0], 'not even when it failed in the second of the mark');
$g->marks = [1 => [null, $now - 19]];
ft_same(['1 detections'], $pass()[0], 'a newer mark has it asked again');

/* ── What only ran out of time is tried again, behind everything that was not tried yet ── */
$slow = static fn(int $client, string $kind, int $at) => $set($client, $kind, $at, $now - 900, $at, 'slow');
$g->marks = [1 => [$now - 60, $now - 90], 3 => [$now - 50, null], 5 => [$now - 40, null]];
$slow(1, 'detections', $now - 20);
$slow(1, 'incidents', $now - 30);
$slow(5, 'incidents', $now - 35);
ft_same(['3 incidents', '5 incidents', '1 incidents', '1 detections'], $pass()[0], 'and there the one whose try is longest ago goes first');
ft_same([], $pass()[0], 'each until it is answered');
foreach (['incidents' => 0, 'detections' => 1] as $kind => $place) {
    foreach ([[119, 'slow', ["1 $kind"]], [120, 'slow', []], [119, 'busy', []]] as [$age, $code, $again]) {
        $g->marks = [1 => array_replace([null, null], [$place => $now - $age])];
        $set(1, $kind, $now - 60, $now - 900, $now - 30, $code);
        ft_same($again, $pass()[0], "$kind: $code, and the mark is $age seconds old");
    }
}
$g->marks = [1 => [$now - 60, null], 3 => [$now - 50, null]];
$slow(1, 'incidents', $now - 30);
$set(3, 'incidents', $now - 300);
$g->at = ['3 incidents' => static fn() => ft_same('saved', mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'incidents', 0, $transport, time: $time)['result'], 'a visit reads client 1')];
[$asked, $total] = $pass();
ft_same([['3 incidents', '1 incidents'], 1, 1], [$asked, $total['saved'], $total['skipped']], 'not when somebody read it since the list was made');
// The time limit is a real one, so this one really takes three seconds.
$g->marks = [1 => [null, $now - 60]];
$set(1, 'detections', $now - 300);
$g->fail = ['detections' => 503];
$g->at = ['1 detections' => static fn() => usleep(3_100_000)];
ft_same([1, 'slow'], [$pass(seconds: 3)[1]['failed'], $row(1, 'detections')['failure_code']], 'one that ran out of time');
$g->fail = [];
ft_same(['1 detections'], $pass()[0], 'is tried again');

/* ── The 5-minute check and this job ask once ── */
$g->marks = [1 => [$now - 20, $now - 40], 3 => [null, $now - 50]];
foreach ([[1, 'detections'], [1, 'incidents'], [3, 'detections']] as [$client, $kind]) $set($client, $kind, $now - 300);
$ticket = mp_bd_saved_begin($pdo, $source, 1, 'incidents', 0, $now - 25);
[$asked, $total] = $pass();
ft_same([['3 detections', '1 detections'], 1], [$asked, $total['skipped']], 'what somebody asks right now is not asked a second time');
mp_bd_saved_finish($pdo, $ticket, ['failure' => 'busy'], $now);
$set(1, 'incidents', $now - 25);
ft_same(['1 incidents'], $pass()[0], 'but afterwards, because that one began before the mark');
$set(1, 'detections', $now - 300);
$set(3, 'detections', $now - 300);
$g->at = ['3 detections' => static fn() => ft_same('saved', mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'detections', 0, $transport, time: $time)['result'], 'a visit reads client 1')];
[$asked, $total] = $pass();
ft_same([['3 detections', '1 detections'], 1, 1], [$asked, $total['saved'], $total['skipped']], 'nor what somebody else read since the list was made');

/* ── Who is not connected, and a client connected a moment ago ── */
$set(3, 'detections', $now - 300);
$g->mapped = [1, 2, 5];
ft_same(['3 detections'], $pass()[0], 'the Gateway says that');
ft_same('not_connected', mp_bd_saved_read($pdo, $source, [3], ['detections'])[3]['detections']['state'], 'and that is an answer');
$g->mapped = [1, 2, 3, 5];
$ticket = mp_bd_saved_begin($pdo, $source, 0, 'companies', 0, $now);
mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'data' => ['companies' => [], 'bindings' => [], 'assigned' => []]], $now);
$set(3, 'detections', $now - 300);
$pass();
ft_same('ok', $row(3, 'detections')['state'], 'the saved company list doesn\'t decide it: the mark is newer');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='companies'");
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=3')->execute([$customer(7)]);
$g->marks = [7 => [null, $now - 50]];
$g->mapped[] = 7;
ft_same(['7 detections'], $pass()[0], 'an answer about another customer identity counts for nothing');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=3')->execute([$customer(3)]);

/* ── The deadline holds, however slow the Gateway is ── */
$old = static fn() => $pdo->exec('UPDATE bitdefender_saved_status SET attempted_at = attempted_at - INTERVAL 1 HOUR, checked_at = checked_at - INTERVAL 1 HOUR, failed_at = NULL, refresh_owner = NULL');
$g->marks = [1 => [$now - 50, $now - 50], 3 => [$now - 40, $now - 40], 5 => [$now - 45, null]];
foreach ([1, 3, 5] as $client) foreach (['detections', 'incidents'] as $kind) mp_bd_saved_refresh($pdo, '8west', $raw, $client, $kind, 0, $transport, time: $time);
$old();
$g->takes = ['incidents' => 20];
[$asked, $total] = $pass();
ft_same([['1 detections', '3 detections', '1 incidents', '5 incidents'], 1], [$asked, $total['left']], 'two clients wait for their turn at Bitdefender, the third doesn\'t fit any more');
ft_same([['3 incidents'], 0], [$pass()[0], $pass()[1]['left']], 'and is the first of the next run');
$g->takes = [];
// A client with more than 300 incidents needs two lists, and the second one waits for its turn too.
$g->marks = [1 => [$now - 50, null]];
foreach ([[301, null, 23, 0], [301, null, 22, 1], [301, 10, 34, 0], [301, 10, 33, 1], [301, 21, 23, 0], [300, 10, 23, 0], [300, null, 22, 1]] as [$incidents, $other, $seconds, $waits]) {
    $old();
    $pdo->exec("UPDATE bitdefender_saved_status SET payload = JSON_SET(payload, '$.d.total', $incidents) WHERE kind='incidents' AND scope_id=1");
    if ($other !== null) $set(5, 'incidents', $now - $other);
    [$asked, $total] = $pass(seconds: $seconds);
    ft_same([$waits === 0 ? ['1 incidents'] : [], $waits], [$asked, $total['left']], "$incidents incidents, $seconds seconds left, and the last list was " . ($other ?? 'more than 100') . ' seconds ago');
}
$g->marks = [1 => [$now - 50, $now - 50], 3 => [$now - 40, $now - 40], 5 => [$now - 45, null]];
$old();
$g->takes = ['detections' => 500];
[$asked, $total] = $pass(seconds: 40);
ft_same([40, ['1 detections'], 1, 4], [intdiv($clock, 1_000_000_000), $asked, $total['failed'], $total['left']], 'one that doesn\'t answer ends with the time');
ft_same([10, 40], $g->timeouts, 'it is told how much is left');
$old();
$g->takes = ['event-marks' => 500];
[$asked, $total] = $pass(seconds: 40);
ft_same([10, [], 1, 0], [intdiv($clock, 1_000_000_000), $asked, $total['unread'], $total['marks']], 'the marks have ten seconds');
$pass(seconds: 4);
ft_same([4, [4]], [intdiv($clock, 1_000_000_000), $g->timeouts], 'or what is left');
$pass(seconds: 0);
ft_same([], $g->asked, 'and are not asked for without time');
$g->takes = [];

/* ── The switches ── */
$old();
foreach ([['customer_events_enabled' => false], ['customer_events_enabled' => 1], ['customer_companies_enabled' => false], ['customer_tenant_slugs' => ['two']]] as $off) {
    ft_same([[], ['marks' => 0, 'unread' => 0, 'saved' => 0, 'failed' => 0, 'skipped' => 0, 'left' => 0], []], [...$pass($off), $g->asked], 'switched off: no request at all, ' . key($off));
}
ft_same(['1 detections', '3 detections'], $pass(['customer_incidents_enabled' => false])[0], 'without Threats only the detections');
$off = ['customer_events_enabled' => false] + $raw;
$pdo->exec('UPDATE bitdefender_saved_status SET due_at = NULL, attempted_at = NULL');
ft_check($row(1, 'detections')['payload'] !== null, 'an old answer is there');
ft_same(['result' => 'off', 'checked_at' => null, 'failure' => ''], mp_bd_saved_visit($pdo, '8west', $off, 'detections', 1, true, $never), 'a visit asks nobody and says nothing about it');
$kinds = static fn(array $with): array => array_values(array_unique(array_column(mp_bd_saved_due($pdo, '8west', $with, time()), 1)));
ft_same([true, false], [in_array('detections', $kinds($raw), true), in_array('detections', $kinds($off), true)], 'and the 5-minute check leaves it out');
$reset();
ft_same(['saved', ['1 detections']], [mp_bd_saved_visit($pdo, '8west', $raw, 'detections', 1, true, $transport)['result'], $g->asked], 'switched on, Check now asks for this client only');
ft_same('off', mp_bd_saved_visit($pdo, '8west', $raw, 'detections', 0, true, $never)['result'], 'and never sweeps over all of them');

/* ── The 5-minute check asks for them too, which costs no call at Bitdefender ── */
$only = ['customer_incidents_enabled' => false] + $raw;
$pdo->exec("UPDATE bitdefender_saved_status SET due_at = IF(kind='detections', NULL, UTC_TIMESTAMP() + INTERVAL 1 DAY)");
foreach ([[], ['detections' => 403]] as $g->fail) {
    $reset();
    $pdo->exec("UPDATE bitdefender_saved_status SET due_at = NULL WHERE kind='detections'");
    $calls = [];
    foreach ([1, 3, 5] as $client) $calls[] = mp_bd_saved_refresh($pdo, '8west', $only, $client, 'detections', null, $transport, time: $time);
    ft_same([array_fill(0, 3, ['result' => $g->fail === [] ? 'saved' : 'failed', 'calls' => 0]), ['1 detections', '3 detections', '5 detections']], [$calls, $g->asked], 'each client once, and nothing beside it');
}
ft_same([0, 300], [mp_bd_saved_calls('detections', 900, 200), strtotime($row(1, 'detections')['due_at'] . ' UTC') - $now], 'one that failed waits as every other question');
$g->fail = [];
tenant_unbind();

/* ── The job: a pass over both tenants every 15 seconds ── */
$slugs = static fn(int $tenant): ?string => [1 => '8west', 2 => 'two'][$tenant] ?? null;
$run = static function (array $with = [], int $second = 0) use ($pdo, $raw, $slugs, $transport, $tick, $sleep, $time, $reset, $g): array {
    $reset($second);
    $total = mp_bd_events_run($pdo, $with + $raw, $slugs, $transport, $tick, $sleep, $time);
    return [array_values(array_filter(array_map(static fn(string $asked, int $when): string => "$when $asked", $g->asked, $g->when), static fn(string $line): bool => !str_ends_with($line, 'marks'))), $total];
};
$marksAt = static fn(string $slug): array => array_values(array_intersect_key($g->when, array_filter($g->asked, static fn(string $asked): bool => $asked === "$slug event-marks")));
$pdo->exec('DELETE FROM bitdefender_saved_status');
$g->marks = [];
$total = $run()[1];
ft_same([[0, 15, 30, 45], [0, 15, 30, 45], 8, 0], [$marksAt('8west'), $marksAt('two'), $total['marks'], $total['failed_tenants']], 'both are asked four times');
ft_check($clock <= 50 * 1_000_000_000, 'and the next run can begin');
$g->marks = [1 => [$now + 5, $now + 5], 2 => [$now + 5, $now + 5]];
[$asked] = $run();
sort($asked);
ft_same(['15 1 detections', '15 1 incidents', '15 2 detections', '15 2 incidents', '30 1 detections', '30 2 detections', '45 1 detections', '45 2 detections'], $asked,
    'what arrives between two questions is read 15 seconds later, for each tenant its own client, and detections until the Gateway has surely stored them');
ft_same([], $run(second: 60)[0], 'then not any more');
ft_same([['tenant_id' => 1, 'scope_id' => 1], ['tenant_id' => 2, 'scope_id' => 2]], array_map(static fn(array $r): array => array_map('intval', $r),
    $pdo->query('SELECT DISTINCT tenant_id, scope_id FROM bitdefender_saved_status ORDER BY 1, 2')->fetchAll(PDO::FETCH_ASSOC)), 'and saved under that tenant');
$g->marks = [1 => [$now - 1, null], 3 => [$now - 1, null], 5 => [$now - 1, null], 2 => [null, $now - 1]];
$pdo->exec('DELETE FROM bitdefender_saved_status');
$g->takes = ['incidents' => 21];
[$asked, $total] = $run();
ft_same([['0 1 incidents', '21 3 incidents', '42 2 detections'], 0], [$asked, $total['failed']], 'three lists do not fit into one run');
ft_check($clock <= 57 * 1_000_000_000 && $total['left'] === 1, 'the third is left, and the run ends in time: ' . $clock / 1e9);
ft_same(['60 5 incidents'], $run(second: 60)[0], 'the next run begins with it');
// Client 1 has 301 incidents, so it needs two lists. What the job does with one event: when it asks, and how many seconds after the event
// its incident is saved, or null when it is not.
$g->takes = [];
$minute = static function (int $event, int $next = 0, array $lately = [], array $fail = []) use ($g, $pdo, $raw, $transport, $time, $reset, $run, $set, $now): array {
    $pdo->exec('DELETE FROM bitdefender_saved_status');
    [$g->marks, $g->next, $g->total, $g->new, $g->fail] = [[], null, [1 => 301], [], []];
    $reset();
    foreach ([1, 3] as $client) tenant_scope(1, static fn() => mp_bd_saved_refresh($pdo, '8west', $raw, $client, 'incidents', 0, $transport, time: $time));
    foreach ([1, 3] as $client) $set($client, 'incidents', $now + ($lately[$client] ?? -600));
    [$g->marks, $g->next, $g->done, $g->new, $g->fail] = [[1 => [$now + $event, null]], $next, [], [1 => $now + $event], $fail];
    $saved = $pdo->prepare("SELECT JSON_SEARCH(payload, 'one', ?) IS NOT NULL FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=1");
    $asked = [];
    foreach ([0, 60] as $second) {
        $asked = [...$asked, ...$run(second: $second)[0]];
        $saved->execute([bd_test_incident_ref(901)]);
        if ((int)$saved->fetchColumn() === 1) return [$asked[0], end($g->done) - $event];
    }
    return [$asked[0] ?? null, null];
};
ft_same(['15 1 incidents', 32], $minute(5), 'nobody else asks for lists: the same run has both');
ft_same(['60 1 incidents', 51], $minute(31), 'noticed at 45, which is too late for both, so the next run begins with it');
ft_same(['60 1 incidents', 57], $minute(25, 46, [3 => 25]), 'somebody else\'s list at 25: noticed at 30, the second one would come too late');
ft_same(['60 1 incidents', 57], $minute(25, 45, [1 => 3]), 'the 5-minute check took this client\'s two at 3 and 24');
$longest = 0;
foreach (range(0, 59) as $event) $longest = max($longest, $minute($event)[1] ?? PHP_INT_MAX);
ft_check($longest <= 60, "whenever it happens, as long as nobody else asks: $longest seconds");
ft_same(['15 1 incidents', null], $minute(5, fail: ['incidents' => 503]), 'an answer that is an error saves nothing');
$g->fail = $g->new = [];
[$g->next, $g->total] = [null, []];
// A client whose question needs two lists: 42 seconds, which only the beginning of a run has.
$pdo->exec('DELETE FROM bitdefender_saved_status');
$g->marks = [1 => [$now + 10, null], 3 => [$now + 10, null]];
$g->takes = ['incidents' => 42];
[$asked, $total] = $run(second: 15);
ft_same([['15 1 incidents'], 1], [$asked, $total['left']], 'the first client');
$set(1, 'incidents', $now + 15, $now - 900, $now + 57, 'slow');
ft_same([['60 3 incidents'], 1], [($next = $run(second: 60))[0], $next[1]['left']], 'when it ran out of time, the other client has the next run');
ft_same(['120 1 incidents'], $run(second: 120)[0], 'and then it is its turn again, before its mark is two minutes old');
$g->takes = [];
$g->slug = '8west';
$pdo->exec('DELETE FROM bitdefender_saved_status');
[$asked, $total] = $run();
ft_same([[], 4, 4], [preg_grep('/ 2 \w+$/', $asked), $total['marks'], $total['unread']], 'another tenant\'s marks are refused');
$g->slug = null;
$log = "$app/events-log";
$logged = ini_set('error_log', $log);
$g->fail = ['event-marks' => 503];
$total = $run()[1];
ini_set('error_log', (string)$logged);
ft_same([0, 8, 1], [$total['marks'], $total['unread'], substr_count((string)file_get_contents($log), 'Bitdefender events: the Security Gateway did not say what changed.')], 'marks that can\'t be read are logged once in a run');
ft_check(!str_contains((string)file_get_contents($log), 'private'), 'without the Gateway\'s text');
$g->fail = [];
$total = $run(['customer_events_enabled' => false])[1];
ft_same([[], 0, 0], [$g->asked, $clock, array_sum($total)], 'switched off, the run is over at once');
foreach ([0 => ['8west', 'two'], 59 => ['8west', 'two'], 60 => ['two', '8west'], 120 => ['8west', 'two']] as $at => $order) ft_same($order, mp_bd_saved_turns(['8west', 'two'], $at, 60), "after $at seconds: who is first");

/* ── Saved detections are deleted after two days ── */
$pdo->exec('DELETE FROM bitdefender_saved_status');
$pdo->exec("UPDATE tenants SET status='suspended' WHERE id=2");
$put = $pdo->prepare('INSERT INTO bitdefender_saved_status(tenant_id,scope_id,kind,client_id,state,checked_at,failed_at) VALUES(?,?,?,?,?,FROM_UNIXTIME(?),FROM_UNIXTIME(?))');
$rows = static fn(): array => $pdo->query("SELECT CONCAT_WS(' ', tenant_id, scope_id, kind) FROM bitdefender_saved_status ORDER BY tenant_id, scope_id, kind")->fetchAll(PDO::FETCH_COLUMN);
$fill = static function () use ($pdo, $put): void {
    $pdo->exec('DELETE FROM bitdefender_saved_status');
    $age = time() - 172800;
    foreach ([[1, 1, 'detections', $age - 3600, null], [1, 1, 'incidents', $age - 3600, null], [1, 1, 'computers', $age - 3600, null], [1, 3, 'detections', $age + 3600, null],
        [1, 5, 'detections', null, $age - 3600], [2, 2, 'detections', $age - 3600, null]] as [$tenant, $client, $kind, $checked, $failed]) $put->execute([$tenant, $client, $kind, $client, $checked === null ? 'none' : 'ok', $checked, $failed]);
};
$stays = ['1 1 computers', '1 1 incidents', '1 3 detections', '1 5 detections'];
$fill();
ft_same([2, $stays, 0], [mp_bd_detections_delete_old($pdo), $rows(), mp_bd_detections_delete_old($pdo)], 'of every tenant, also a suspended one, and nothing but detections');

/* ── The two jobs as processes ── */
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
core_test_put("$app/fake_gateway.php", <<<'PHP_FAKE'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    file_put_contents(__DIR__ . '/gateway.log', "$method " . explode('/tenants/', $url)[1] . "\n", FILE_APPEND);
    if (!str_ends_with($url, '/event-marks') || is_file(__DIR__ . '/down')) return ['status' => 503, 'error' => '', 'body' => '{"error":{"message":"private"}}'];
    $now = gmdate('Y-m-d\TH:i:s\Z');
    return ['status' => 200, 'error' => '', 'body' => json_encode(['tenant' => explode('/', explode('/tenants/', $url)[1])[0], 'source_mode' => 'live', 'observed_at' => $now,
        'delivery' => ['state' => 'unknown', 'checked_at' => null, 'since' => null], 'items' => []])];
}
PHP_FAKE);
// One pass, so that nobody waits.
$path = "$app/lib/bitdefender_events.php";
core_test_put($path, str_replace('MP_BD_EVENTS_MARKS_SECONDS = 50;', 'MP_BD_EVENTS_MARKS_SECONDS = 1;', file_get_contents($path), $count));
ft_same(1, $count, 'one pass only');
foreach (['bitdefender_events', 'bitdefender_status_refresh'] as $job) core_test_put("$app/cron/$job.php", file_get_contents(__DIR__ . "/../cron/$job.php"));
$process = static function (string $job) use ($app): array {
    @unlink("$app/gateway.log");
    $process = proc_open([PHP_BINARY, '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', "error_log=$app/php-errors", '-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'opcache.enable=0', "$app/cron/$job.php"],
        [['file', '/dev/null', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
    [$out, $err] = [stream_get_contents($pipes[1]), stream_get_contents($pipes[2])];
    return [proc_close($process), $out . preg_replace('/^CRON_HEARTBEAT[^\n]*\n/m', '', $err), is_file("$app/gateway.log") ? file("$app/gateway.log", FILE_IGNORE_NEW_LINES) : []];
};
ft_same([0, "Bitdefender events: marks=1 unread=0 saved=0 failed=0 skipped=0 left=0 failed_tenants=0\n", ['GET 8west/event-marks']], $process('bitdefender_events'), 'the job asks for the active tenant and says what it did');
$pdo->query("SELECT GET_LOCK('milepost:bd-events', 0)")->fetchColumn();
ft_same([0, "Bitdefender events: the previous run is still working.\n", []], $process('bitdefender_events'), 'a second one leaves at once and asks nothing');
$pdo->query("SELECT RELEASE_LOCK('milepost:bd-events')")->fetchColumn();
$pdo->query("SELECT GET_LOCK('milepost:bd-status-refresh', 0)")->fetchColumn();
ft_same(1, count($process('bitdefender_events')[2]), 'the 5-minute check does not stop it');
$pdo->query("SELECT RELEASE_LOCK('milepost:bd-status-refresh')")->fetchColumn();
core_test_put("$app/down", '1');
[$exit, $said] = $process('bitdefender_events');
ft_same([1, false], [$exit, str_contains($said, 'private')], 'a run without any marks is a problem: ' . $said);
$settings = require "$app/config/config.php";
$settings['security_gateway']['customer_events_enabled'] = false;
core_test_put("$app/config/config.php", '<?php return ' . var_export($settings, true) . ';');
ft_same([0, "Bitdefender events disabled.\n", []], $process('bitdefender_events'), 'switched off, it asks nobody');
$fill();
[, $said, $asked] = $process('bitdefender_status_refresh');
ft_check(str_contains($said, ' deleted=2 '), 'switched off, the 5-minute check still deletes: ' . $said);
ft_same([[], []], [array_diff($stays, $rows()), preg_grep('~/(detections|event-marks)$~', $asked)], 'only what is too old, and it asks for none');
// A client's packages were read a moment ago, so that nothing but the deleting can be a problem of the job.
foreach ([0, 1] as $blocked) {
    $fill();
    $put->execute([1, 5, 'packages', 5, 'ok', time(), null]);
    if ($blocked === 1) $pdo->exec("CREATE TRIGGER no_delete BEFORE DELETE ON bitdefender_saved_status FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'private'");
    [$exit, $said, $asked] = $process('bitdefender_status_refresh');
    ft_same([$blocked, $blocked === 0, true, false], [$exit, str_contains($said, ' deleted=2 '), $asked !== [], str_contains($said . file_get_contents("$app/php-errors"), 'private')],
        "a failure of the deleting ($blocked) does not keep the statuses from being checked, and shows: $said");
}
$pdo->exec('DROP TRIGGER no_delete');
$reader = $settings['security_gateway'];
$disabled = [0, "Bitdefender status checks disabled.\n", []];
foreach ([['enabled' => false], ['base_url' => 'http://gateway.example.invalid']] as $change) {
    core_test_put("$app/config/config.php", '<?php return ' . var_export(['security_gateway' => $change + $reader] + $settings, true) . ';');
    $fill();
    ft_same([$disabled, $stays], [$process('bitdefender_status_refresh'), $rows()], 'without a usable Gateway connection they are deleted too: ' . key($change));
}
$pdo->exec('RENAME TABLE bitdefender_saved_status TO not_there_yet');
ft_same($disabled, $process('bitdefender_status_refresh'), 'before the migration there is nothing to delete');
echo "PASS bitdefender events\n";
