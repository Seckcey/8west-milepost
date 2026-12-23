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
ft_same(240, $due(1), 'every run of the background check asks again');
ft_same($company(1), $read(1)['company_ref'], 'the answer remembers whose it is');
// Only what the list shows is stored, whatever a read may one day return beside it.
$ticket = mp_bd_saved_begin($pdo, $source, 1, 'incidents');
mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'company_ref' => $company(1), 'data' => ['open_total' => 1, 'total' => 1, 'nodes' => ['Private command'],
    'items' => [bd_test_incident(1) + ['command' => 'Private command', 'user' => 'EXAMPLE\\private']]]]);
$stored = $one("SELECT payload FROM bitdefender_saved_status WHERE kind='incidents' AND scope_id=1");
ft_same(['v' => 1, 'd' => ['open_total' => 1, 'total' => 1, 'items' => [bd_test_incident(1)]]], json_decode($stored, true), 'nothing beyond the list is stored');
$g->asked = [];
ft_same(['result' => 'saved', 'calls' => 3], mp_bd_saved_refresh($pdo, '8west', $raw, 1, 'incidents', 0, $transport), 'three calls at Bitdefender');
ft_same(['GET 1 incidents'], $g->asked, 'one question');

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
$g->mapped[3] = 7;
sleep(1);
$refresh(0, 'companies');
ft_same('none', $read(3)['state'], 'one with another company does not');
$g->mapped[3] = 3;
$g->fail = [];
ft_same('saved', $refresh(3), 'someone may ask again at any time');
ft_same([240, 'ok'], [$due(3), $read(3)['state']], 'and then it is an ordinary list again');
$g->fail = ['incidents' => [409, 'busy']];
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
echo "PASS bitdefender threats\n";
