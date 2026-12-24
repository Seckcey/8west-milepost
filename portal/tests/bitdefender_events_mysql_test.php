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
// marks: client => [incidents, detections], as Unix times. later: the marks after the first seconds. takes: seconds for a route. at: what happens when a question arrives.
$g = (object)['marks' => [], 'fail' => [], 'takes' => [], 'asked' => [], 'when' => [], 'timeouts' => [], 'at' => [], 'mapped' => [1, 2, 3, 5], 'slug' => null, 'later' => null];
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($g, &$clock, $customer, $company, $stamp): array {
    $route = basename($url);
    $slug = explode('/', explode('/tenants/', $url)[1])[0];
    $about = preg_match('~/customers/0*(\d+)-~', $url, $m) ? (int)$m[1] : 0;
    if ($g->later !== null && $clock > 0) [$g->marks, $g->later] = [$g->later, null];
    $asked = $about > 0 ? "$about $route" : "$slug $route";
    $g->asked[] = $asked;
    $g->when[] = intdiv($clock, 1_000_000_000);
    $g->timeouts[] = $timeout;
    if (isset($g->at[$asked])) { $then = $g->at[$asked]; unset($g->at[$asked]); $then(); }
    if ($method !== 'GET') throw new LogicException('not a read');
    $takes = $g->takes[$route] ?? 0;
    $clock += min($takes, $timeout) * 1_000_000_000;
    if ($takes > $timeout) return ['status' => 0, 'body' => '', 'error' => 'transport_error'];
    if (isset($g->fail[$route])) return ['status' => $g->fail[$route], 'error' => '', 'body' => '{"error":{"message":"private"}}'];
    $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data)];
    $at = static fn(?int $time): ?string => $time === null ? null : $stamp($time);
    if ($route === 'event-marks') {
        $items = [];
        foreach ($g->marks as $client => [$incidents, $detections]) $items[] = ['customer_id' => $customer($client), 'incidents_at' => $at($incidents), 'detections_at' => $at($detections)];
        return $ok(['tenant' => $g->slug ?? $slug, 'source_mode' => 'live', 'observed_at' => $stamp(time()), 'delivery' => bd_test_delivery(), 'items' => $items]);
    }
    if (!in_array($about, $g->mapped, true)) return ['status' => 409, 'error' => '', 'body' => '{"error":{"message":"refused","reason":"not_mapped"}}'];
    $binding = ['tenant' => $slug, 'customer_id' => $customer($about), 'company_ref' => $company($about), 'mapping_revision' => 1];
    return match ($route) {
        'detections' => $ok(bd_test_detection_list($binding, [bd_test_detection($about)])),
        'incidents' => $ok(bd_test_incident_list($binding, [bd_test_incident($about)])),
    };
};
$tick = static function () use (&$clock): int { return $clock; };
$sleep = static function (int $ns) use (&$clock): void { $clock += $ns; };
$reset = static function () use ($g, &$clock): void { $clock = 0; $g->asked = $g->when = $g->timeouts = []; };
/** One pass of the bound tenant: what it asked beside the marks, and what it counted. */
$pass = static function (array $with = [], int $seconds = 57, string $slug = '8west') use ($pdo, $raw, $transport, $tick, $g, $reset): array {
    $reset();
    $total = mp_bd_events_pass($pdo, $slug, $with + $raw, $seconds * 1_000_000_000, $transport, $tick);
    return [array_values(array_filter($g->asked, static fn(string $asked): bool => !str_ends_with($asked, 'event-marks'))), $total];
};
$row = static fn(int $client, string $kind): ?array => li_test_row($pdo, 'SELECT * FROM bitdefender_saved_status WHERE scope_id=? AND kind=?', [$client, $kind]);
/** When this question was asked and answered last, and when it failed. */
$set = static fn(int $client, string $kind, int $attempted, ?int $checked = null, ?int $failed = null) => $pdo->prepare('UPDATE bitdefender_saved_status
    SET attempted_at=FROM_UNIXTIME(?), checked_at=FROM_UNIXTIME(?), failed_at=FROM_UNIXTIME(?) WHERE scope_id=? AND kind=?')->execute([$attempted, $checked ?? $attempted, $failed, $client, $kind]);
$pdo->exec("SET time_zone = '+00:00'");
$never = static function (): array { throw new LogicException('the Gateway was asked'); };
$now = time();
tenant_bind(1);

/* ── What a mark has read again, and in what order ── */
$g->marks = [1 => [$now - 40, $now - 20], 5 => [$now - 50, null], 3 => [null, $now - 30], 2 => [$now - 60, $now - 60], 9 => [$now - 60, $now - 60]];
[$asked, $total] = $pass();
ft_same(['3 detections', '1 detections', '5 incidents', '1 incidents'], $asked, 'all detections before all incidents, the oldest mark first; the client of another tenant and one nobody knows are left out');
ft_same(['marks' => 1, 'unread' => 0, 'saved' => 4, 'failed' => 0, 'skipped' => 0, 'left' => 0], $total, 'and it says so');
ft_same(0, (int)li_test_row($pdo, 'SELECT COUNT(*) n FROM bitdefender_saved_status WHERE scope_id NOT IN (1,3,5) OR tenant_id<>1', [])['n'], 'nothing is saved about those two');
$answer = mp_bd_saved_read($pdo, $source, [1], ['detections'])[1]['detections'];
ft_same(['ok', 'current', $company(1), ['delivery', 'total', 'items'], 'PC-1'], [$answer['state'], $answer['level'], $answer['company_ref'], array_keys($answer['payload']), $answer['payload']['items'][0]['computer']['name']], 'the detections are saved');
ft_same(600, strtotime($row(1, 'detections')['due_at']) - strtotime($row(1, 'detections')['checked_at']), 'and asked again after ten minutes anyway');
ft_same([], $pass()[0], 'the same marks have nothing read again');

/* ── The second of the mark ── */
$g->marks = [1 => [null, $now - 20]];
$set(1, 'detections', $now - 19);
ft_same([], $pass()[0], 'an answer from after the mark is new enough');
$set(1, 'detections', $now - 20);
ft_same(['1 detections'], $pass()[0], 'one from the same second is read once more');
ft_same([], $pass()[0], 'and only once');
$set(1, 'detections', $now - 21);
ft_same(['1 detections'], $pass()[0], 'one from before the mark is read again');
$set(1, 'detections', $now - 15, $now - 300);
ft_same([], $pass()[0], 'nor is it asked when someone began after the mark and has no answer yet');

/* ── After a failure the 5-minute check takes over ── */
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

/* ── The 5-minute check and this job ask once ── */
$now = time();   // somebody holds a question for two minutes at most
$g->marks = [1 => [$now - 20, $now - 20], 3 => [null, $now - 30]];
foreach ([[1, 'detections'], [1, 'incidents'], [3, 'detections']] as [$client, $kind]) $set($client, $kind, $now - 300);
$ticket = mp_bd_saved_begin($pdo, $source, 1, 'incidents', 0, $now - 25);
[$asked, $total] = $pass();
ft_same([['3 detections', '1 detections'], 1], [$asked, $total['skipped']], 'what somebody asks right now is not asked a second time');
mp_bd_saved_finish($pdo, $ticket, ['failure' => 'busy']);
$set(1, 'incidents', $now - 25);
ft_same(['1 incidents'], $pass()[0], 'but afterwards, because that one began before the mark');
$set(1, 'detections', $now - 300);
$set(3, 'detections', $now - 300);
$g->at = ['3 detections' => static fn() => ft_same('saved', mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'detections', 0, $transport)['result'], 'a visit reads client 1')];
[$asked, $total] = $pass();
ft_same([['3 detections', '1 detections'], 1, 1], [$asked, $total['saved'], $total['skipped']], 'nor what somebody else read since the list was made');

/* ── Who is not connected, and a client connected a moment ago ── */
$set(3, 'detections', $now - 300);
$g->mapped = [1, 2, 5];
ft_same(['3 detections'], $pass()[0], 'the Gateway says that');
ft_same('not_connected', mp_bd_saved_read($pdo, $source, [3], ['detections'])[3]['detections']['state'], 'and that is an answer');
$g->mapped = [1, 2, 3, 5];
$ticket = mp_bd_saved_begin($pdo, $source, 0, 'companies');
mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'data' => ['companies' => [], 'bindings' => [], 'assigned' => []]]);
$set(3, 'detections', $now - 300);
$pass();
ft_same('ok', $row(3, 'detections')['state'], 'the saved company list doesn\'t decide it: the mark is newer');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE kind='companies'");
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=3')->execute([$customer(7)]);
$g->marks = [7 => [null, $now - 30]];
$g->mapped[] = 7;
ft_same(['7 detections'], $pass()[0], 'an answer about another customer identity counts for nothing');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=3')->execute([$customer(3)]);

/* ── The deadline holds, however slow the Gateway is ── */
$old = static fn() => $pdo->exec('UPDATE bitdefender_saved_status SET attempted_at = attempted_at - INTERVAL 1 HOUR, checked_at = checked_at - INTERVAL 1 HOUR, failed_at = NULL, refresh_owner = NULL');
$g->marks = [1 => [$now - 20, $now - 20], 3 => [$now - 10, $now - 10], 5 => [$now - 15, null]];
foreach ([1, 3, 5] as $client) foreach (['detections', 'incidents'] as $kind) mp_bd_saved_refresh($pdo, '8west', $raw, $client, $kind, 0, $transport);
$old();
$g->takes = ['incidents' => 20];
[$asked, $total] = $pass();
ft_same([['1 detections', '3 detections', '1 incidents', '5 incidents'], 1], [$asked, $total['left']], 'two clients wait for their turn at Bitdefender, the third doesn\'t fit any more');
ft_same([['3 incidents'], 0], [$pass()[0], $pass()[1]['left']], 'and is the first of the next run');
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
    foreach ([1, 3, 5] as $client) $calls[] = mp_bd_saved_refresh($pdo, '8west', $only, $client, 'detections', null, $transport);
    ft_same([array_fill(0, 3, ['result' => $g->fail === [] ? 'saved' : 'failed', 'calls' => 0]), ['1 detections', '3 detections', '5 detections']], [$calls, $g->asked], 'each client once, and nothing beside it');
}
ft_same([0, true], [mp_bd_saved_calls('detections', 900, 200), strtotime($row(1, 'detections')['due_at'] . ' UTC') - time() > 290], 'one that failed waits as every other question');
$g->fail = [];
tenant_unbind();

/* ── The job: a pass over both tenants every 15 seconds ── */
$slugs = static fn(int $tenant): ?string => [1 => '8west', 2 => 'two'][$tenant] ?? null;
$run = static function (array $with = []) use ($pdo, $raw, $slugs, $transport, $tick, $sleep, $reset, $g): array {
    $reset();
    $total = mp_bd_events_run($pdo, $with + $raw, $slugs, $transport, $tick, $sleep);
    return [array_values(array_filter(array_map(static fn(string $asked, int $when): string => "$when $asked", $g->asked, $g->when), static fn(string $line): bool => !str_ends_with($line, 'marks'))), $total];
};
$marksAt = static fn(string $slug): array => array_values(array_intersect_key($g->when, array_filter($g->asked, static fn(string $asked): bool => $asked === "$slug event-marks")));
$pdo->exec('DELETE FROM bitdefender_saved_status');
$g->marks = [];
$total = $run()[1];
ft_same([[0, 15, 30, 45], [0, 15, 30, 45], 8, 0], [$marksAt('8west'), $marksAt('two'), $total['marks'], $total['failed_tenants']], 'both are asked four times');
ft_check($clock <= 50 * 1_000_000_000, 'and the next run can begin');
$g->later = [1 => [$now - 5, $now - 5], 2 => [$now - 5, $now - 5]];
[$asked] = $run();
sort($asked);
ft_same(['15 1 detections', '15 1 incidents', '15 2 detections', '15 2 incidents'], $asked, 'what arrives between two questions is read 15 seconds later, for each tenant its own client');
ft_same([['tenant_id' => 1, 'scope_id' => 1], ['tenant_id' => 2, 'scope_id' => 2]], array_map(static fn(array $r): array => array_map('intval', $r),
    $pdo->query('SELECT DISTINCT tenant_id, scope_id FROM bitdefender_saved_status ORDER BY 1, 2')->fetchAll(PDO::FETCH_ASSOC)), 'and saved under that tenant');
$g->marks = [1 => [$now, null], 3 => [$now, null], 5 => [$now, null], 2 => [null, $now]];
$pdo->exec('DELETE FROM bitdefender_saved_status');
$g->takes = ['incidents' => 21];
[$asked, $total] = $run();
ft_same([2, 1, 0], [count(array_filter($asked, static fn(string $line): bool => str_ends_with($line, 'incidents'))), count(preg_grep('/ 2 detections$/', $asked)), $total['failed']], 'three lists do not fit into one run: ' . implode(', ', $asked));
ft_check($clock <= 57 * 1_000_000_000 && $total['left'] === 1, 'the third is left, and the run ends in time: ' . $clock / 1e9);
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
    foreach ([[1, 1, 'detections', $age - 60, null], [1, 1, 'incidents', $age - 60, null], [1, 1, 'computers', $age - 60, null], [1, 3, 'detections', $age + 60, null],
        [1, 5, 'detections', null, $age - 60], [2, 2, 'detections', $age - 60, null]] as [$tenant, $client, $kind, $checked, $failed]) $put->execute([$tenant, $client, $kind, $client, $checked === null ? 'none' : 'ok', $checked, $failed]);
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
echo "PASS bitdefender events\n";
