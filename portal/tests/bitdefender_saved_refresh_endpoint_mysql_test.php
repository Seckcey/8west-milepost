<?php
/** Who may ask for newer saved status, what that asks Bitdefender, and the background job as one process. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west']];
[$pdo, $app, $cookies] = computer_test_portal(['bitdefender_refresh'], ['security_gateway' => $gateway]);
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-23_bitdefender_saved_status.sql'));
$customer = '01234567-89ab-4def-8123-456789abcdef';
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customer]);
$pdo->exec("INSERT INTO inventory(agent_id,data_json,updated_at) VALUES(1,'{\"software\":[{\"name\":\"Norton 360\"}]}',UTC_TIMESTAMP() - INTERVAL 1 HOUR)");
$csrf = str_repeat('c', 64);
foreach ([1, 3] as $uid) {
    $sid = bin2hex(random_bytes(16));
    $cookies[$uid] = ['Cookie: EIGHTWEST_RMM=' . $sid];
    core_test_put("$app/sess_$sid", serialize(['uid' => $uid, 'auth_origin' => 'local', 'csrf' => $csrf]));
}
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
core_test_put("$app/binding.json", json_encode(['tenant' => '8west', 'customer_id' => $customer, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1]));
core_test_put("$app/fake_gateway.php", <<<'PHP_FAKE'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    $binding = json_decode(file_get_contents(__DIR__ . '/binding.json'), true);
    file_put_contents(__DIR__ . '/gateway.log', "$method " . basename($url) . "\n", FILE_APPEND);
    file_put_contents(__DIR__ . '/tenants.log', explode('/', explode('/tenants/', $url)[1])[0] . "\n", FILE_APPEND);
    if (is_file(__DIR__ . '/slow')) sleep(2);
    if (is_file(__DIR__ . '/busy')) return ['status' => 409, 'error' => '', 'body' => '{"error":{"message":"private provider text","reason":"busy"}}'];
    $now = gmdate('Y-m-d\TH:i:s\Z');
    $data = match (basename($url)) {
        'status-computers' => ['binding' => $binding, 'source_mode' => 'live', 'observed_at' => $now, 'items' => []],
        'endpoints' => ['items' => [], 'count' => 0, 'limit' => 500],
        'customer-companies' => ['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => $now],
            'companies' => [['company_ref' => $binding['company_ref'], 'display_name' => 'Company', 'verified_at' => $now, 'available' => true]],
            'bindings' => [['customer_id' => $binding['customer_id'], 'company_ref' => $binding['company_ref'], 'mapping_revision' => 1, 'created_at' => $now]]],
        default => null,
    };
    return $data === null ? ['status' => 404, 'error' => '', 'body' => '{"error":{"message":"no"}}'] : ['status' => 200, 'error' => '', 'body' => json_encode($data)];
}
PHP_FAKE);
$prepend = ['-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'session.serialize_handler=php_serialize', '-d', 'opcache.enable=0'];
putenv('PHP_CLI_SERVER_WORKERS=4');
$address = ft_test_http_start($app, $prepend);
$asked = static function () use ($app): array {
    $log = is_file("$app/gateway.log") ? file("$app/gateway.log", FILE_IGNORE_NEW_LINES) : [];
    @unlink("$app/gateway.log");
    return $log;
};
$form = ['Content-Type: application/x-www-form-urlencoded'];
$post = static function (int $uid, array $fields, ?string $token = null) use ($app, $cookies, $csrf, $form): array {
    [$status, $body, $headers] = ft_test_request('bitdefender_refresh.php', 'POST', http_build_query(['csrf' => $token ?? $csrf] + $fields), [...$cookies[$uid], ...$form]);
    ft_check(str_starts_with($headers['cache-control'] ?? '', 'no-store'), 'never cached');
    $answer = json_decode($body, true);
    if ($status >= 500 || ($status === 200 && !is_array($answer))) throw new RuntimeException("Answer $status: $body\n" . @file_get_contents("$app/php-errors"));
    return [$status, $answer, $body];
};
$computers = ['tab' => 'computers', 'client_id' => '1'];

/* ── Who may ask ── */
ft_same(401, ft_test_request('bitdefender_refresh.php', 'POST', '', $form)[0], 'signed out');
[$status, , $headers] = ft_test_request('bitdefender_refresh.php?tab=computers&client_id=1', 'GET', null, $cookies[3]);
ft_same([405, 'POST'], [$status, $headers['allow'] ?? ''], 'reading the address asks nothing');
ft_same(403, $post(3, $computers, 'wrong')[0], 'without this session\'s token');
foreach ([['tab' => 'deployments', 'client_id' => '1'], ['tab' => 'other', 'client_id' => '1'], ['tab' => ['computers'], 'client_id' => '1'], ['client_id' => '1'],
    ['tab' => 'computers'], ['tab' => 'computers', 'client_id' => '-1'], ['tab' => 'computers', 'client_id' => '01'], ['tab' => 'computers', 'client_id' => ['1']]] as $bad) {
    ft_same(400, $post(3, $bad)[0], 'an invalid request');
}
ft_same(404, $post(3, ['client_id' => '2'] + $computers)[0], 'another tenant\'s client');
ft_same(404, $post(3, ['client_id' => '999'] + $computers)[0], 'no such client');
ft_same([], $asked(), 'none of these reached Bitdefender');

/* ── What it asks ── */
[$status, $answer] = $post(3, $computers);
ft_same([200, 'saved', 'failure'], [$status, $answer['result'], array_key_last($answer)], 'a technician may ask');
ft_same(['result', 'checked_at', 'failure'], array_keys($answer), 'only this is told');
ft_check(abs(strtotime($answer['checked_at']) - time()) < 10, 'with the time of the check');
ft_same(['GET status-computers', 'GET summary', 'GET endpoints'], $asked(), 'the client first, then what the tab shows of the account');
ft_same('recent', $post(1, ['tab' => 'computers', 'client_id' => '1'])[1]['result'], 'an administrator right after it');
$asked();
$pdo->exec("UPDATE bitdefender_saved_status SET attempted_at=attempted_at - INTERVAL 60 SECOND, checked_at=checked_at - INTERVAL 60 SECOND");
ft_same(['recent', []], [$post(3, $computers)[1]['result'], $asked()], 'a visit within two minutes asks nothing');
ft_same('saved', $post(3, $computers + ['now' => '1'])[1]['result'], 'Check now does');
$asked();
$post(3, $computers + ['now' => '1']);
ft_same([], $asked(), 'but not twice in a row');
$post(3, ['tab' => 'setup', 'client_id' => '0']);
ft_same(['GET customer-companies'], $asked(), 'Client setup asks for the companies; what is switched off is not asked');
ft_same(0, (int)$pdo->query("SELECT COUNT(*) FROM bitdefender_saved_status WHERE tenant_id<>1 OR scope_id NOT IN (0,1)")->fetchColumn(), 'nothing else was touched');
ft_same(['off', null, ''], array_values($post(3, ['tab' => 'products', 'client_id' => '1'])[1]), 'a switched off tab says so');

/* ── A failure ── */
$pdo->exec("UPDATE bitdefender_saved_status SET attempted_at=attempted_at - INTERVAL 200 SECOND, checked_at=checked_at - INTERVAL 200 SECOND");
$before = (string)$pdo->query("SELECT checked_at FROM bitdefender_saved_status WHERE kind='computers'")->fetchColumn();
core_test_put("$app/busy", '1');
[$status, $answer, $body] = $post(3, $computers);
ft_same([200, 'failed', 'busy'], [$status, $answer['result'], $answer['failure']], 'a failure is told');
ft_same($before, gmdate('Y-m-d H:i:s', strtotime($answer['checked_at'])), 'with the time of the last answer');
ft_check(!str_contains($body, 'private'), 'and nothing of the provider\'s text');
unlink("$app/busy");
$asked();

/* ── The session is free while Bitdefender is slow ── */
$pdo->exec("UPDATE bitdefender_saved_status SET attempted_at=attempted_at - INTERVAL 200 SECOND");
core_test_put("$app/slow", '1');
$body = http_build_query(['csrf' => $csrf] + $computers);
$slow = stream_socket_client("tcp://$address");
fwrite($slow, "POST /bitdefender_refresh.php HTTP/1.1\r\nHost: test\r\nX-Forwarded-Proto: https\r\n{$cookies[3][0]}\r\n{$form[0]}\r\nContent-Length: " . strlen($body) . "\r\nConnection: close\r\n\r\n$body");
for ($i = 0; $i < 200 && !is_file("$app/gateway.log"); $i++) { usleep(20000); clearstatcache(); }
$started = hrtime(true);
ft_same(400, $post(3, ['tab' => 'other', 'client_id' => '1'])[0], 'the same person\'s next request');
ft_check((hrtime(true) - $started) / 1e9 < 1.5, 'does not wait for Bitdefender');
ft_check(str_contains((string)stream_get_contents($slow), '"result"'), 'the slow one ends too');
fclose($slow);
unlink("$app/slow");

/* ── The background job ── */
$pdo->exec('DELETE FROM bitdefender_saved_status');
$asked();
$run = static function () use ($app, $prepend): array {
    $process = proc_open([PHP_BINARY, '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', "error_log=$app/php-errors", ...$prepend, "$app/cron/bitdefender_status_refresh.php"],
        [['file', '/dev/null', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
    [$out, $err] = [stream_get_contents($pipes[1]), stream_get_contents($pipes[2])];
    return [proc_close($process), $out . preg_replace('/^CRON_HEARTBEAT[^\n]*\n/m', '', $err)];
};
$job = file_get_contents(__DIR__ . '/../cron/bitdefender_status_refresh.php');
core_test_put("$app/cron/bitdefender_status_refresh.php", $job);
[$exit, $said] = $run();
ft_same(0, $exit, 'the job ends well: ' . $said);
ft_check(preg_match('/^Bitdefender status: software=1 saved=\d+ failed=1 skipped=0 calls=\d+ left=0 incidents=0 failed_tenants=0\n$/D', $said) === 1, 'and says what it did: ' . $said);
$log = $asked();
sort($log);
ft_same(['GET customer-companies', 'GET endpoints', 'GET status-computers', 'GET summary'], $log, 'each question once, all of them reads');
ft_same(0, (int)$pdo->query('SELECT COUNT(*) FROM jobs')->fetchColumn(), 'no job was made');
ft_same([0, []], [$run()[0], $asked()], 'nothing is due in the next run');
$again = 'UPDATE bitdefender_saved_status SET due_at=UTC_TIMESTAMP() WHERE failed_at IS NOT NULL';
$pdo->exec($again);
[$exit, $said] = $run();
ft_same([0, true], [$exit, str_contains($said, ' saved=0 failed=1 ')], 'a question that fails every time is not a problem of the job: ' . $said);
$pdo->exec('UPDATE bitdefender_saved_status SET checked_at=checked_at - INTERVAL 31 MINUTE');
$pdo->exec($again);
ft_same(1, $run()[0], 'half an hour without any answer is one');
$asked();
[$exit, $said] = $run();
ft_same([1, true, []], [$exit, str_contains($said, ' saved=0 failed=0 '), $asked()], 'and stays one while every question waits after its failures: ' . $said);
$pdo->exec('DELETE FROM bitdefender_saved_status');
$pdo->query("SELECT GET_LOCK('milepost:bd-status-refresh', 0)")->fetchColumn();
ft_same([0, "Bitdefender status: the previous run is still working.\n"], $run(), 'a second run leaves at once');
ft_same([], $asked(), 'and asks nothing');
$pdo->query("SELECT RELEASE_LOCK('milepost:bd-status-refresh')")->fetchColumn();
core_test_put("$app/busy", '1');
ft_same(1, $run()[0], 'when nothing can be read the job reports a problem');
unlink("$app/busy");

/* ── One tenant with much to ask must not take the time of the others in every run ── */
$settings = require "$app/config/config.php";
$own = file_get_contents("$app/config/config.php");
$settings['security_gateway']['tenant_slugs'] = ['two', 'gone', '8west'];
core_test_put("$app/config/config.php", '<?php return ' . var_export($settings, true) . ';');
foreach ([0 => ['8west', 'two'], 300 => ['two', '8west'], 599 => ['two', '8west'], 600 => ['8west', 'two']] as $at => $order) {
    core_test_put("$app/cron/bitdefender_status_refresh.php", str_replace('time()', (string)$at, $job, $count));
    ft_same(1, $count, 'the job looks at the clock once');
    $pdo->exec('DELETE FROM bitdefender_saved_status');
    @unlink("$app/tenants.log");
    $said = $run()[1];
    ft_same($order, array_values(array_unique(file("$app/tenants.log", FILE_IGNORE_NEW_LINES))), "after $at seconds: who is asked first ($said)");
}
// The alerts for threats break for the tenant that comes first.
$path = "$app/lib/bitdefender_threat_alerts.php";
$sweep = file_get_contents($path);
core_test_put($path, str_replace('function mp_bd_threat_alerts_sweep(', "function mp_bd_threat_alerts_sweep(PDO \$pdo, mixed ...\$any): array { file_put_contents(__DIR__ . '/../swept.log', tenant_require() . \"\\n\", FILE_APPEND);
    if (tenant_require() === 1) throw new LogicException('private'); return unused_mp_bd_threat_alerts_sweep(\$pdo, ...\$any); }\nfunction unused_mp_bd_threat_alerts_sweep(", $sweep, $count));
ft_same(1, $count, 'the alerts break');
core_test_put("$app/cron/bitdefender_status_refresh.php", str_replace('time()', '0', $job));
$pdo->exec('DELETE FROM bitdefender_saved_status');
[$exit, $said] = $run();
ft_same([1, ['1', '2']], [$exit, file("$app/swept.log", FILE_IGNORE_NEW_LINES)], "the other tenant still gets its turn: $said");
ft_check(str_contains($said, ' failed_tenants=1') && !str_contains($said, 'private'), "and the job says so: $said");
ft_same(['1', '2'], array_map('strval', $pdo->query('SELECT DISTINCT tenant_id FROM bitdefender_saved_status WHERE checked_at IS NOT NULL ORDER BY tenant_id')->fetchAll(PDO::FETCH_COLUMN)), 'what both tenants asked is saved');
core_test_put($path, $sweep);
core_test_put("$app/cron/bitdefender_status_refresh.php", $job);
$settings['security_gateway']['tenant_slugs'] = ['gone'];
core_test_put("$app/config/config.php", '<?php return ' . var_export($settings, true) . ';');
ft_same([0, "Bitdefender status: software=0 saved=0 failed=0 skipped=0 calls=0 left=0 incidents=0 failed_tenants=0\n"], $run(), 'nothing to ask for anyone is no problem');
core_test_put("$app/config/config.php", $own);
$asked();

/* ── What breaks on our own side is in the log, without any detail ── */
$path = "$app/lib/bitdefender_customers.php";
core_test_put($path, str_replace('function mp_bd_customer_read(', "function mp_bd_customer_read(mixed ...\$any): array { throw new LogicException('private'); }\nfunction unused_mp_bd_customer_read(", file_get_contents($path), $count));
ft_same(1, $count, 'the company list breaks');
$pdo->exec("CREATE TRIGGER broken BEFORE UPDATE ON bitdefender_saved_status FOR EACH ROW
    IF NEW.kind = 'account_computers' AND NEW.checked_at IS NOT NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'private'; END IF");
$pdo->exec('DELETE FROM bitdefender_saved_status');
@unlink("$app/php-errors");
ft_check(str_contains($said = $run()[1], ' saved=1 failed=3 '), "the other questions are still asked: $said");
$log = (string)@file_get_contents("$app/php-errors");
ft_same([true, true, false], [str_contains($log, 'Bitdefender status "companies" could not be checked. LogicException'),
    str_contains($log, 'Bitdefender status "account_computers" could not be saved. PDOException'), str_contains($log, 'private')], "the log names the question and the kind of error: $log");
echo "PASS bitdefender saved refresh endpoint and job\n";
