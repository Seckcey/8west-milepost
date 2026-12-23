<?php
/** One review and one submission for up to ten computers of one client, against the real ledger, jobs and audit log, and the page with real sessions. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['8west'], 'deploy_enabled' => true, 'deploy_key_id' => 'deployer',
    'deploy_hmac_secret' => bin2hex(random_bytes(32))];
[$pdo, $app] = computer_test_portal(['bitdefender_group'], ['security_gateway' => $gateway, 'customer_protection' => [
    'enabled' => true, 'bridge_key' => bin2hex(random_bytes(32)), 'gateway' => ['origin' => $gateway['base_url'],
        'key_id' => 'milepost-customer-allocations', 'secret' => bin2hex(random_bytes(32))]]]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql',
    '2026-10-15_customer_benefit_protection.sql', '2026-10-19_customer_protection_replacements.sql',
    '2026-10-21_customer_protection_replacement_prepares.sql', '2026-12-07_bitdefender_provision_requests.sql',
    '2026-12-08_bitdefender_client_protection.sql', '2026-12-22_bitdefender_install_recovery.sql'] as $migration) {
    mp_test_execute_sql_file($pdo, mp_test_migration($migration));
}
$customerId = '01234567-89ab-4def-8123-456789abcdef';
$otherCustomerId = '11234567-89ab-4def-8123-456789abcdef';
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customerId]);
$pdo->prepare("INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(4,1,'Four',?)")->execute([$otherCustomerId]);
$pdo->exec('CREATE TABLE managed_customer_identity_bindings(tenant_id INT, suite_customer_id CHAR(36), identity_tenant_slug VARCHAR(63))');
$pdo->prepare("INSERT INTO managed_customer_identity_bindings VALUES(1,?,'sample-id')")->execute([$customerId]);
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT, metric_key VARCHAR(64), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME)');
$pdo->exec('CREATE TABLE customer_security_orders(id INT, tenant_id INT, agent_id INT, device_identity_sha256 CHAR(64),
    superseded_by_id INT, state VARCHAR(32))');
$insert = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at)
    VALUES(?,1,?,UUID(),?,?,?,'1.32.0',JSON_ARRAY('bitdefender_install'),UTC_TIMESTAMP())");
foreach (range(10, 79) as $id) {
    $os = [69 => 'Windows', 72 => 'Windows Server 2022 Standard'][$id] ?? 'Microsoft Windows 11 Pro';
    $insert->execute([$id, $id === 71 ? 4 : 1, bin2hex(random_bytes(32)), "Sample-$id", $os]);
}
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=70');

// Only the Gateway is replaced. It counts every read and has no answer for anything but the client's two lists.
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
$calls = $posted = [];
core_test_put("$app/gateway.php", <<<'PHP'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    global $calls, $posted, $binding, $packages, $endpoints, $down;
    $calls[] = $method . ' ' . basename($url);
    if ($method !== 'GET') $posted[] = $url;
    if (in_array(basename($url), $down, true)) return ['status' => 504, 'error' => '', 'body' => '{"error":{"message":"refused"}}'];
    if ($method !== 'GET' || !str_contains($url, $binding['customer_id'])) throw new RuntimeException('Unexpected Gateway call');
    $items = ['packages' => $packages, 'endpoints' => $endpoints][basename($url)] ?? throw new RuntimeException('Unexpected Gateway read');
    return ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $binding, 'source_mode' => 'live',
        'observed_at' => gmdate('c'), 'items' => $items], JSON_THROW_ON_ERROR)];
}
PHP);
// Another person's request at the same time: a process with its own session and database connection.
core_test_put("$app/worker.php", <<<'PHP'
<?php
foreach (unserialize(file_get_contents($argv[1])) as $name => $value) $$name = $value;
$_SESSION = $session;
$calls = $posted = [];
require __DIR__ . '/gateway.php';
require_once __DIR__ . '/lib/bootstrap.php';
require_once __DIR__ . '/lib/bitdefender_group_install.php';
require_once __DIR__ . '/lib/bitdefender_workspace.php';
tenant_bind(1);
$pdo = db();
echo 'READY ', $pdo->query('SELECT CONNECTION_ID()')->fetchColumn(), "\n";
fgets(STDIN);
$from = microtime(true);
$result = bd_group_handle_request($pdo, $user, 1, $post);
echo json_encode(['from' => $from, 'to' => microtime(true), 'result' => $result], JSON_THROW_ON_ERROR), "\n";
PHP);
$errors = "$app/errors.log";
ini_set('error_log', $errors);
require "$app/gateway.php";
require_once "$app/lib/bitdefender_group_view.php";
$binding = ['tenant' => '8west', 'customer_id' => $customerId, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1];
$modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled');
$modules['antimalware'] = 'enabled';
$package = bd_customer_package(['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Sample AV',
    'description' => 'Fixture', 'platform' => 'windows', 'modules' => $modules, 'removes_competitors' => 'unknown',
    'warnings' => [], 'observed_at' => gmdate('c'), 'facts_hash' => str_repeat('a', 64)]);
$packages = [$package];
$endpoints = $down = [];
$endpoint = static fn(string $letter, string $name): array => ['tenant_id' => '8west', 'provider' => 'bitdefender',
    'endpoint_ref' => 'ep_' . str_repeat($letter, 32), 'name' => $name, 'fqdn' => strtolower($name) . '.example.invalid', 'machine_type' => 'computer',
    'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current',
    'policy' => ['state' => 'applied'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => $modules,
    'license_state' => 'unknown', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no'],
    'observed_at' => gmdate('c')];
$admin = ['id' => 1, 'role' => 'admin'];
$tech = ['id' => 3, 'role' => 'tech'];
$_SESSION = [];
$shown = [];
tenant_bind(1);

$one = static fn(string $sql, array $args = []): mixed => ($row = li_test_row($pdo, $sql, $args)) === null ? null : reset($row);
$counts = static fn(): array => array_map(static fn(string $table): int => (int)$one("SELECT COUNT(*) FROM $table"),
    ['bitdefender_deployments', 'jobs', 'bitdefender_customer_deployments', 'bitdefender_match_reviews']);
$requests = static fn(int $id): int => (int)$one("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND agent_id=? AND action='bitdefender_deploy_request'", [$id]);
/** The audited reason, from the last submission only. */
$seen = 0;
$refusal = static function (?int $id) use ($one, &$seen): ?string {
    return $one("SELECT detail FROM audit_log WHERE tenant_id=1 AND agent_id <=> ? AND action='bitdefender_deploy_refused' AND id > ? ORDER BY id DESC LIMIT 1", [$id, $seen]);
};
$newest = static fn(): int => (int)$one('SELECT COALESCE(MAX(id), 0) FROM audit_log');
$installs = static fn(int $id): int => (int)$one('SELECT COUNT(*) FROM bitdefender_deployments WHERE tenant_id=1 AND agent_id=?', [$id]);
/** Its installations that have their own job and receipt. */
$complete = static fn(int $id): int => (int)$one("SELECT COUNT(*) FROM bitdefender_deployments d
    JOIN jobs j ON j.id=d.job_id AND j.agent_id=d.agent_id AND j.job_type='bitdefender_install'
    JOIN bitdefender_customer_deployments c ON c.deployment_id=d.id AND c.job_id=j.id AND c.tenant_id=d.tenant_id
    WHERE d.tenant_id=1 AND d.agent_id=?", [$id]);
/** What the page will do: read, then keep the review in the session. */
$look = static function (array $ids, array $user) use ($pdo, &$shown): array {
    $shown[] = $view = bd_group_review_context($pdo, $user, 1, $ids);
    return $view;
};
$keep = static fn(array $view, ?int $now = null): string => bd_customer_group_review($_SESSION, $view['binding'], $view['packages'], $view['computers'], $now);
$review = static function (array $ids, array $user) use ($look, $keep): array {
    $view = $look($ids, $user);
    ft_same([null, $ids, []], [$view['error'], array_keys($view['computers']), $view['refused']], 'every chosen computer is in the review');
    return ['review_token' => $keep($view), 'agent_ids' => array_map('strval', $ids), 'package_ref' => $view['packages'][0]['package_ref']];
};
$submit = static function (array $post, array $user, int $client = 1) use ($pdo, $newest, &$shown, &$seen): array {
    $seen = $newest();
    $shown[] = $result = bd_group_handle_request($pdo, $user, $client, $post);
    return $result;
};
/** agent id => did it start, or is it recorded already */
$lines = static fn(array $result): array => array_map(static fn(array $line): bool => $line['ok'], array_column($result['computers'], null, 'agent_id'));
/** The computers this review started earlier. */
$recorded = static fn(array $result): array => array_column(array_filter($result['computers'], static fn(array $line): bool => $line['outcome'] === 'recorded'), 'agent_id');
$cases = 0;
$passed = static function (string $label) use (&$cases): void { $cases++; echo "PASS  $label\n"; };
$creates = static function (int $expected, callable $step, string $label) use ($counts): mixed {
    $before = $counts();
    $result = $step();
    ft_same(array_map(static fn(int $n): int => $n + $expected, $before), $counts(), $label);
    return $result;
};

/** The same submission from another process. It waits for a line on its input. */
$start = static function (array $post, array $user) use ($app, $errors): array {
    global $binding, $packages, $endpoints, $down;
    $session = $_SESSION;
    $file = "$app/request-" . bin2hex(random_bytes(8));
    core_test_put($file, serialize(compact('binding', 'packages', 'endpoints', 'down', 'session', 'user', 'post')));
    $process = proc_open([PHP_BINARY, '-d', 'xdebug.mode=off', '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', "error_log=$errors", "$app/worker.php", $file],
        [['pipe', 'r'], ['pipe', 'w'], ['file', $errors, 'a']], $pipes);
    stream_set_timeout($pipes[1], 60);
    ft_same(1, preg_match('/^READY (\d+)$/', (string)fgets($pipes[1]), $connection), 'the other process is ready');
    return [$process, $pipes, (int)$connection[1]];
};
$until = static function (callable $done, string $label): void {
    for ($try = 0; $try < 300 && !$done(); $try++) usleep(100000);
    ft_check($done(), $label);
};
/** What it answered, when it is done. */
$answer = static function (array $person): array {
    [$process, $pipes] = $person;
    $answer = json_decode((string)fgets($pipes[1]), true, 16, JSON_THROW_ON_ERROR);
    array_map(fclose(...), $pipes);
    ft_same(0, proc_close($process), 'the other process ended well');
    return $answer;
};

/* ── Five computers, one submission ── */
$five = range(10, 14);
$calls = [];
$post = $creates(0, static fn() => $review($five, $tech), 'a review creates nothing');
ft_same(['GET packages', 'GET endpoints'], $calls, 'the review reads each list once');
ft_same(['package_ref' => $package['package_ref'], 'why' => 'only'], end($shown)['standard_package'], 'and says which package is the standard one');
$calls = [];
$result = $creates(5, static fn() => $submit($post, $tech), 'five approvals, jobs, receipts and kept reviews');
ft_same(['GET packages', 'GET endpoints'], $calls, 'the submission reads each list once and asks for no link');
ft_same([null, array_fill_keys($five, true), []], [$result['error'], $lines($result), $recorded($result)], 'five started');
ft_same('Sample-10', $result['computers'][0]['name'], 'the line names its computer');
$rows = $pdo->query("SELECT d.agent_id, d.id, d.job_id, d.idempotency_key, d.correlation_id, d.requested_by, d.state FROM bitdefender_deployments d
    JOIN jobs j ON j.id=d.job_id AND j.agent_id=d.agent_id AND j.job_type='bitdefender_install'
    JOIN bitdefender_customer_deployments c ON c.deployment_id=d.id AND c.job_id=j.id AND c.tenant_id=d.tenant_id AND c.client_id=1
    JOIN bitdefender_match_reviews r ON r.review_key=d.idempotency_key AND r.tenant_id=d.tenant_id ORDER BY d.agent_id")->fetchAll(PDO::FETCH_ASSOC);
ft_same($five, array_map('intval', array_column($rows, 'agent_id')), 'each computer has its own linked records');
foreach (['id', 'job_id', 'idempotency_key', 'correlation_id'] as $column) ft_same(5, count(array_unique(array_column($rows, $column))), "five different values in $column");
foreach ($rows as $row) {
    ft_same(['authorized', 3], [$row['state'], (int)$row['requested_by']], 'approved by the technician');
    $audit = li_test_row($pdo, "SELECT user_id, detail FROM audit_log WHERE agent_id=? AND action='bitdefender_deploy_request'", [$row['agent_id']]);
    ft_same([3, "deployment={$row['id']} job={$row['job_id']} package={$package['package_ref']} removes_competitors=unknown basis=staff_direct role=tech"],
        [(int)$audit['user_id'], $audit['detail']], 'its own audit line, like one computer');
}
$passed('five computers, five separate installations');
$again = $creates(0, static fn() => $submit($post, $tech), 'the same review twice creates nothing');
ft_same([array_fill_keys($five, true), $five], [$lines($again), $recorded($again)], 'the second click reads as recorded, not as a failure and not as started');
ft_same(array_fill_keys($five, 1), array_combine($five, array_map($requests, $five)), 'still one audit line per computer');
// The computer took its job and failed meanwhile. The old review must not start it a second time.
$pdo->exec("UPDATE bitdefender_deployments SET state='failed', state_reason='download_failed' WHERE agent_id=12");
ft_same($five, $recorded($creates(0, static fn() => $submit($post, $tech), 'the same review never starts a failed one again')), 'nor does it say so');
$passed('the same review twice');

/* ── The process dies after two, then the review is sent again ── */
$next = range(15, 19);
$post = $review($next, $admin);
// The third computer's job is saved so slowly that the process can be killed right there.
$pdo->exec('CREATE TRIGGER test_slow BEFORE INSERT ON jobs FOR EACH ROW BEGIN IF NEW.agent_id=17 THEN DO SLEEP(300); END IF; END');
$asleep = static fn(): mixed => $one("SELECT id FROM information_schema.processlist WHERE db=DATABASE() AND state='User sleep'");
$creates(2, static function () use ($pdo, $start, $until, $asleep, $post, $admin): void {
    [$process, $pipes] = $start($post, $admin);
    fwrite($pipes[0], "go\n");
    $until(static fn(): bool => $asleep() !== null, 'the third one is being saved');
    proc_terminate($process, 9);
    $pdo->exec('KILL ' . (int)$asleep());
    array_map(fclose(...), $pipes);
    proc_close($process);
    $until(static fn(): bool => $asleep() === null, 'the database gave up on it');
}, 'two were saved, and nothing of the third');
$pdo->exec('DROP TRIGGER test_slow');
ft_same([1, 1, 0, 0, 0], array_map($requests, $next), 'both with their audit line');
$result = $creates(3, static fn() => $submit($post, $admin), 'only the missing three');
ft_same([array_fill_keys($next, true), [15, 16]], [$lines($result), $recorded($result)], 'all five are recorded, two of them earlier');
ft_same([1, 1, 1, 1, 1], array_map($requests, $next), 'one audit line each');
$passed('a submission whose process died after two');

/* ── One refusal, two failures ── */
$set = range(20, 24);
$post = $review($set, $tech);
$pdo->exec("UPDATE agents SET agent_version='1.24.0' WHERE id=22");
$pdo->exec("CREATE TRIGGER test_broken BEFORE INSERT ON jobs FOR EACH ROW
    BEGIN IF NEW.agent_id=21 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='https://private.example.invalid/broken'; END IF; END");
$pdo->exec("CREATE TRIGGER test_no_audit BEFORE INSERT ON audit_log FOR EACH ROW
    BEGIN IF NEW.agent_id=23 AND NEW.action='bitdefender_deploy_request' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='https://private.example.invalid/broken'; END IF; END");
$result = $creates(2, static fn() => $submit($post, $tech), 'the others start');
ft_same([20 => true, 21 => false, 22 => false, 23 => false, 24 => true], $lines($result), 'one line each');
ft_same(['reason=create_failed', 'reason=agent_version_unsupported', 'reason=create_failed'], array_map($refusal, [21, 22, 23]), 'own reasons in the audit log');
ft_same([0, 0], [$installs(23), $requests(23)], 'no installation without its audit line');
ft_same([bd_deploy_reason_text('create_failed'), bd_deploy_reason_text('agent_version_unsupported')],
    [$result['computers'][1]['message'], $result['computers'][2]['message']], 'own reasons on the page');
foreach (['test_broken', 'test_no_audit'] as $trigger) $pdo->exec("DROP TRIGGER $trigger");
$pdo->exec("UPDATE agents SET agent_version='1.32.0' WHERE id=22");
$result = $creates(3, static fn() => $submit($post, $tech), 'sent again, only the three missing ones start');
ft_same(array_fill_keys($set, true), $lines($result), 'all five are recorded');
ft_same([1, 1, 1, 1, 1], array_map($requests, $set), 'one audit line each');
// A failure outside the creation itself: Milepost cannot write down that this computer's job expired.
$pdo->exec("UPDATE jobs SET status='expired' WHERE agent_id=21");
$pdo->exec("CREATE TRIGGER test_broken BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
    BEGIN IF NEW.agent_id=21 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='https://private.example.invalid/broken'; END IF; END");
$result = $creates(0, static fn() => $submit($post, $tech), 'nothing new');
ft_same(['reason=create_failed', false], [$refusal(21), $pdo->inTransaction()], 'it is refused and leaves nothing open');
ft_same([20 => true, 21 => false, 22 => true, 23 => true, 24 => true], $lines($result), 'the ones after it still get their answer');
$pdo->exec('DROP TRIGGER test_broken');
$passed('one refused and two failed, the others start');

/* ── Two technicians ── */
$first = $review([25, 26, 27], $admin);
$second = $review([26, 27, 28], $tech);
$creates(3, static fn() => $submit($first, $admin), 'the first starts three');
$result = $creates(1, static fn() => $submit($second, $tech), 'the second starts the rest');
ft_same([26 => false, 27 => false, 28 => true], $lines($result), 'shared computers are refused');
ft_same(['reason=deployment_in_flight', 1, 1], [$refusal(26), $installs(26), $installs(27)], 'one open installation per computer');
$passed('two people with overlapping choices, one after the other');
// Now at the same moment. Each job takes a while to save, so both are in the middle of it.
$first = $review([50, 51, 52], $admin);
$second = $review([53, 52, 51], $tech);
$pdo->exec('CREATE TRIGGER test_slow BEFORE INSERT ON jobs FOR EACH ROW BEGIN DO SLEEP(0.3); END');
$seen = $newest();
$both = $creates(4, static function () use ($start, $answer, $first, $second, $admin, $tech): array {
    $people = [$start($first, $admin), $start($second, $tech)];
    foreach ($people as [, $pipes]) fwrite($pipes[0], "go\n");
    return array_map($answer, $people);
}, 'four computers, four installations');
$pdo->exec('DROP TRIGGER test_slow');
ft_check(max(array_column($both, 'from')) < min(array_column($both, 'to')), 'both ran at the same time');
[$byAdmin, $byTech] = [$lines($both[0]['result']), $lines($both[1]['result'])];
ft_same([true, true], [$byAdmin[50], $byTech[53]], 'each starts the one that only they chose');
ft_same([1, 1, 1, 1], array_map($complete, range(50, 53)), 'each computer has its own job and receipt');
foreach ([51, 52] as $id) {
    ft_same([1, 1, 1], [(int)$byAdmin[$id] + (int)$byTech[$id], $installs($id), $requests($id)], "one of them starts $id");
    ft_same('reason=deployment_in_flight', $refusal($id), "the other is refused $id");
}
$passed('two people with overlapping choices, at the same moment');

/* ── Not part of a group ── */
$hex = static fn(int $length): string => substr(bin2hex(random_bytes(32)), 0, $length);
/** A member of this client asks for included protection on this computer. */
$asks = static fn(int $id) => $pdo->prepare("INSERT INTO customer_benefit_owner_requests (tenant_id, client_id, customer_id, agent_id, identity_tenant,
    member_subject, member_session_version, member_role, computer, candidates_sha256, reference, request_hash, created_at)
    VALUES (1, 1, ?, ?, 'sample-id', 't1u42', '1.1', 'client_owner', 'new_computer', ?, ?, ?, UTC_TIMESTAMP())")
    ->execute([$customerId, $id, $hex(64), $hex(32), $hex(64)]);
$asks(73);
// The steps of a replacement need a whole chain of protection records, so only the rows that name its two computers are made.
$pdo->exec('SET FOREIGN_KEY_CHECKS=0');
$pdo->prepare("INSERT INTO customer_protection_replacement_steps (step_id, tenant_id, tenant_key, client_id, customer_id, identity_tenant, member_subject,
    step_request_key, head_revision, protection_resource_id, root_intent_id, root_request_key, root_allocation_id, from_intent_id, from_allocation_id,
    from_device_identity_sha256, from_agent_id, new_intent_id, new_device_identity_sha256, new_agent_id, company_ref, mapping_revision, package_ref,
    package_facts_hash, review_reference, review_expires_at, requested_by, requester_role, scope_sha256, created_at)
    VALUES (?,1,'8west',1,?,'sample-id','t1u42',?,1,?,?,?,?,?,?,?,74,?,?,75,?,1,?,?,?,UTC_TIMESTAMP(),1,'admin',?,UTC_TIMESTAMP())")
    ->execute([$hex(32), $customerId, $hex(32), $hex(32), $hex(32), $hex(32), $hex(32), $hex(32), $hex(32), $hex(64), $hex(32), $hex(64),
        $binding['company_ref'], $package['package_ref'], $hex(64), 'bdc-' . $hex(32), $hex(64)]);
$pdo->exec('SET FOREIGN_KEY_CHECKS=1');
$earlier = $pdo->prepare("INSERT INTO bitdefender_deployments (tenant_id, agent_id, package_ref, package_name, removes_competitors, state, state_reason,
    correlation_id, idempotency_key, requested_by, ticket_hash, endpoint_ref, match_confidence, created_at, updated_at)
    VALUES (1,?,?,'Sample AV','unknown',?,?,?,?,1,?,?,'high',UTC_TIMESTAMP(),UTC_TIMESTAMP())");
$old = static fn(int $id, string $state, string $reason, ?string $letter) => $earlier->execute([$id, $package['package_ref'], $state, $reason,
    'corr-' . $hex(32), 'idem-' . $hex(32), $hex(64), $letter === null ? null : 'ep_' . str_repeat($letter, 32)]);
$old(76, 'pending_verification', 'result_missing', null);
$old(77, 'succeeded', '', 'd');
$endpoints = [$endpoint('e', 'Sample-78')];
$reasons = [2 => 'group_other_client', 70 => 'endpoint_archived', 71 => 'group_other_client', 72 => 'group_server', 73 => 'group_included',
    74 => 'group_included', 75 => 'group_included', 76 => 'deployment_in_flight', 77 => 'group_old_record', 78 => 'match_needs_answer'];
$calls = [];
$view = $creates(0, static fn() => $look(array_keys($reasons), $tech), 'nothing is created by looking');
ft_same($reasons, array_map(static fn(array $line): string => $line['reason'], $view['refused']), 'each has its own reason in the review');
ft_same([], $view['computers'], 'none of them can be installed');
ft_same(['GET packages', 'GET endpoints'], $calls, 'no computer causes a read of its own');
foreach ($view['refused'] as $id => $line) {
    ft_check($line['message'] !== '' && $line['message'] !== bd_deploy_reason_text('nothing-known'), "a sentence for {$line['reason']}");
    ft_same($id === 2, $line['agent'] === null, 'a computer of another account stays unnamed');
}
// The same computers in a submission: the review was made for them while each was still an ordinary computer.
$entry = static fn(int $id): array => ['owner' => ['id' => $id, 'tenant_id' => 1, 'client_id' => 1, 'suite_customer_id' => $customerId, 'is_archived' => 0],
    'basis' => 'staff_direct', 'evidence' => bd_match_evidence($pdo, ['id' => $id, 'hostname' => "Sample-$id"], $binding['company_ref'], [])];
$computers = [];
foreach ([79, ...array_keys(array_slice($reasons, 1, null, true))] as $id) $computers[$id] = $entry($id);
$forged = ['review_token' => bd_customer_group_review($_SESSION, $binding, $packages, $computers), 'package_ref' => $package['package_ref'],
    'agent_ids' => array_map('strval', [...array_keys($reasons)])];
$calls = [];
$result = $creates(0, static fn() => $submit($forged, $tech), 'none of them starts');
ft_same(array_fill_keys(array_keys($reasons), false), $lines($result), 'ten refusals');
ft_same(['GET packages', 'GET endpoints'], $calls, 'and still two reads');
foreach ($reasons as $id => $reason) ft_same("reason=$reason", $refusal($id === 2 ? null : $id), "audited reason of $id");
ft_same([79 => true], $lines($creates(1, static fn() => $submit(['agent_ids' => ['79']] + $forged, $tech), 'the ordinary one starts')), 'not a refusal of everything');
$result = $creates(0, static fn() => $submit(['agent_ids' => ['30']] + $forged, $tech), 'a computer nobody reviewed');
ft_same([[30 => false], 'reason=review_changed'], [$lines($result), $refusal(30)], 'needs a review first');
$endpoints = [];
// The agent could not read which Windows this is, and included protection does not work for this client at the moment.
$pdo->exec('DELETE FROM managed_customer_identity_bindings');
$computers = [69 => $entry(69), 73 => $entry(73)];
$forged = ['review_token' => bd_customer_group_review($_SESSION, $binding, $packages, $computers), 'agent_ids' => ['69', '73']] + $forged;
$view = $look([69, 73, 46], $tech);
ft_same([[46], ['group_server', 'group_included']], [array_keys($view['computers']), array_column($view['refused'], 'reason')], 'what nobody can rule out stays out');
$creates(0, static fn() => $submit($forged, $tech), 'neither starts');
ft_same(['reason=group_server', 'reason=group_included'], [$refusal(69), $refusal(73)], 'with the same reasons');
// Another member asks while the group is being installed. The group has looked already and waits for the lock of that request.
$post = $review([54, 55], $tech);
$seen = $newest();
$result = $creates(1, static function () use ($pdo, $one, $start, $answer, $until, $asks, $post, $tech): array {
    $person = $start($post, $tech);
    $pdo->beginTransaction();
    $pdo->query('SELECT status FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
    $asks(54);
    fwrite($person[1][0], "go\n");
    $until(static fn(): bool => (int)$one("SELECT COUNT(*) FROM performance_schema.data_lock_waits w
        JOIN performance_schema.data_locks l ON l.ENGINE_LOCK_ID=w.BLOCKING_ENGINE_LOCK_ID
        JOIN information_schema.innodb_trx waiting ON waiting.trx_id=w.REQUESTING_ENGINE_TRANSACTION_ID
        JOIN information_schema.innodb_trx holding ON holding.trx_id=w.BLOCKING_ENGINE_TRANSACTION_ID
        WHERE waiting.trx_mysql_thread_id=? AND holding.trx_mysql_thread_id=CONNECTION_ID() AND l.OBJECT_NAME='tenants'", [$person[2]]) > 0,
        'the group waits for the account, which the request holds');
    $pdo->commit();
    return $answer($person)['result'];
}, 'only the other computer starts');
ft_same([[54 => false, 55 => true], 'reason=group_included', 0], [$lines($result), $refusal(54), $installs(54)], 'the request that was first counts');
$pdo->prepare("INSERT INTO managed_customer_identity_bindings VALUES(1,?,'sample-id')")->execute([$customerId]);
$passed('computers that are not part of a group');

/* ── Its last installation failed, and only this client's own list matters ── */
$post = $review([12], $tech);
$pdo->exec("UPDATE bitdefender_deployments SET endpoint_ref='ep_" . str_repeat('9', 32) . "', match_confidence='high' WHERE agent_id=12");
$calls = [];
ft_same([12], array_keys($look([12], $tech)['computers']), 'a record that is gone from the only list it was in needs no other look');
ft_same(['GET packages', 'GET endpoints'], $calls, 'and no read of its own');
$pdo->prepare('UPDATE bitdefender_customer_deployments SET customer_id=? WHERE deployment_id=(SELECT id FROM bitdefender_deployments WHERE agent_id=12)')->execute([$otherCustomerId]);
ft_same('group_old_record', $look([12], $tech)['refused'][12]['reason'] ?? null, 'a record of a former client has to be looked up there');
$passed('earlier records');

/* ── The records of one computer cannot be read ── */
$columns = implode(',', array_column($pdo->query('SHOW COLUMNS FROM bitdefender_deployments')->fetchAll(PDO::FETCH_ASSOC), 'Field'));
$pdo->exec('RENAME TABLE bitdefender_deployments TO test_deployments');
// "12x" is no JSON, so reading this one row is an error.
$pdo->exec('CREATE VIEW bitdefender_deployments AS SELECT ' . str_replace('package_name', "IF(agent_id=12,JSON_LENGTH(CONCAT(agent_id,'x')),package_name) AS package_name", $columns)
    . ' FROM test_deployments');
$view = $look([42, 12, 43], $tech);
ft_same([[42, 43], [12 => 'customer_evidence_unavailable']], [array_keys($view['computers']), array_map(static fn(array $line): string => $line['reason'], $view['refused'])],
    'only that computer is left out');
$pdo->exec('DROP VIEW bitdefender_deployments');
$pdo->exec('RENAME TABLE test_deployments TO bitdefender_deployments');
$passed('one unreadable computer does not stop the review');

/* ── The whole request ── */
$refused = static function (array $post, array $user, string $reason, int $client = 1) use ($creates, $submit, $refusal, $passed): void {
    $result = $creates(0, static fn() => $submit($post, $user, $client), "$reason creates nothing");
    ft_same([bd_deploy_reason_text($reason), []], [$result['error'], $result['computers']], "one answer for $reason");
    ft_same("reason=$reason", $refusal(null), "audited $reason");
    $passed("$reason refuses the whole request");
};
$post = $review(range(30, 39), $tech);
$eleven = range(30, 40);
$calls = [];
$refused(['agent_ids' => array_map('strval', $eleven)] + $post, $tech, 'group_too_many');
ft_same([bd_deploy_reason_text('group_too_many'), []], [($view = $look($eleven, $tech))['error'], $view['computers']], 'no review of eleven either');
foreach ([['30', 'x'], '30', ['30', ['31']], ['0']] as $ids) $refused(['agent_ids' => $ids] + $post, $tech, 'form_invalid');
$refused(['agent_ids' => []] + $post, $tech, 'group_none');
$refused(array_diff_key($post, ['agent_ids' => 1]), $tech, 'group_none');
$refused($post, ['role' => 'viewer'] + $tech, 'role_not_allowed');
$refused(['review_token' => str_repeat('a', 48)] + $post, $tech, 'review_expired');
$view = $look([30, 31], $tech);
$refused(['review_token' => $keep($view, time() - 901)] + $post, $tech, 'review_expired');
$refused(['package_ref' => 'pkg_x'] + $post, $tech, 'package_ref_invalid');
foreach (['replaces_agent_id' => '31', 'action' => 'install_computer', 'confirm' => bd_deploy_confirmation()] as $field => $value) $refused($post + [$field => $value], $tech, 'form_invalid');
$refused($post, $tech, 'form_invalid', 4);
$single = bd_customer_review($_SESSION, $view['computers'][30]['owner'], $binding, $packages, basis: 'staff_direct', evidence: $view['computers'][30]['evidence']);
$refused(['review_token' => $single, 'agent_ids' => ['30', '31']] + $post, $tech, 'review_expired');
ft_same([], $calls = array_slice($calls, 2), 'none of these asks Bitdefender anything');

/* ── Everything is checked again after the click ── */
$each = static function (string $reason, array $user, string $label) use (&$post, $creates, $submit, $lines, $refusal, $passed): void {
    $result = $creates(0, static fn() => $submit($post, $user), $label);
    ft_same(array_fill_keys(range(30, 39), false), $lines($result), "$label: ten refusals");
    foreach (range(30, 39) as $id) ft_same("reason=$reason", $refusal($id), "$label: reason of $id");
    $passed($label);
};
$packages = [['facts_hash' => str_repeat('b', 64)] + $package];
$each('review_changed', $tech, 'a package that changed');
$packages = [['package_ref' => 'pkg_' . str_repeat('b', 32), 'name' => 'Another'] + $package];
$each('package_not_offered', $tech, 'a package that is gone');
$packages = [$package];
$down = ['endpoints'];
$each('customer_gateway_unavailable', $tech, 'a list nobody could read');
$down = [];
$pdo->exec('UPDATE users SET is_active=0 WHERE id=3');
$each('customer_authorization_changed', $tech, 'a person whose rights were taken away');
$pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
$pdo->exec('UPDATE agents SET client_id=4 WHERE id=30');
$pdo->exec("UPDATE agents SET hostname='Renamed' WHERE id=31");
$result = $creates(8, static fn() => $submit($post, $tech), 'the untouched eight start');
ft_same(['reason=group_other_client', 'reason=review_changed'], [$refusal(30), $refusal(31)], 'moved and renamed computers need a new review');
$passed('ten at a time, less the two that changed');

/* ── A paid order holds a computer ── */
$post = $review([47, 48], $tech);
$pdo->exec('DROP TABLE customer_security_orders');
mp_test_execute_sql_file($pdo, mp_test_migration('2026-10-03_customer_security_orders.sql'));
$pdo->prepare("INSERT INTO customer_security_orders(tenant_id,client_id,agent_id,customer_id,identity_tenant_slug,issuer_subject,issuer_session_version,issuer_role,
    device_identity_sha256,reference,request_hash,state,created_at,expires_at,accepted_at,commercial_reference,commercial_receipt_hash)
    VALUES(1,1,47,?,'sample','t1u1','1.1','client_owner',REPEAT('a',64),REPEAT('b',32),REPEAT('c',64),'accepted',UTC_TIMESTAMP(),UTC_TIMESTAMP()+INTERVAL 5 MINUTE,
    UTC_TIMESTAMP(),REPEAT('d',32),REPEAT('e',64))")->execute([$customerId]);
$pdo->prepare("INSERT INTO customer_security_installations(tenant_id,order_id,agent_id,package_ref,package_facts_hash,ticket_hash,state,created_at,updated_at)
    VALUES(1,?,47,?,REPEAT('a',64),REPEAT('b',64),'queued',UTC_TIMESTAMP(),UTC_TIMESTAMP())")->execute([$pdo->lastInsertId(), $package['package_ref']]);
$result = $creates(1, static fn() => $submit($post, $tech), 'only the other one starts');
ft_same([[47 => false, 48 => true], 'reason=deployment_in_flight'], [$lines($result), $refusal(47)], 'with the reason, not as a failure');
ft_same('deployment_in_flight', $look([47], $tech)['refused'][47]['reason'] ?? null, 'a review says it before the click');
$pdo->exec("UPDATE customer_security_installations SET state='refused' WHERE agent_id=47");
ft_same([47], array_keys($look([47], $tech)['computers']), 'afterwards it can be chosen');
$passed('a computer that a paid order holds');

/* ── The page, with real sessions ── */
$pdo->exec('CREATE TABLE IF NOT EXISTS inventory(agent_id INT UNSIGNED PRIMARY KEY, data_json JSON, updated_at DATETIME)');
$pdo->prepare('INSERT INTO inventory(agent_id,data_json,updated_at) VALUES(57,?,UTC_TIMESTAMP())')->execute([json_encode(['software' => [['name' => 'Sophos Endpoint Agent']]])]);
$pdo->exec("UPDATE agents SET display_name='Front <b>desk</b>' WHERE id=56");
$pdo->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE id=58');
// The Gateway notes whether the person's session is free while it answers. Something else can happen meanwhile.
core_test_put("$app/page.php", <<<'PHP'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    $state = unserialize(file_get_contents(__DIR__ . '/page-state'));
    $list = basename($url);
    $session = @fopen(__DIR__ . '/sess_' . $_COOKIE['EIGHTWEST_RMM'], 'r');
    file_put_contents(__DIR__ . '/page-calls', "$method $list" . ($session === false || flock($session, LOCK_EX | LOCK_NB) ? '' : ' while the session is held') . "\n", FILE_APPEND);
    if ($session !== false) fclose($session);
    require_once __DIR__ . '/meanwhile.php';
    if ($method !== 'GET' || !isset($state[$list])) return ['status' => 504, 'error' => '', 'body' => '{"error":{"message":"refused"}}'];
    return ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $state['binding'], 'source_mode' => 'live',
        'observed_at' => gmdate('c'), 'items' => $state[$list]], JSON_THROW_ON_ERROR)];
}
PHP);
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/page.php", '-d', 'session.serialize_handler=php_serialize']);
$signIn = static function (int $uid) use ($app): array {
    $sid = bin2hex(random_bytes(16));
    core_test_put("$app/sess_$sid", serialize(['uid' => $uid, 'auth_origin' => 'local', 'csrf' => $csrf = bin2hex(random_bytes(32))]));
    return ['file' => "$app/sess_$sid", 'cookie' => "Cookie: EIGHTWEST_RMM=$sid", 'csrf' => $csrf];
};
$kept = static fn(array $person): array => is_file($person['file']) ? unserialize(file_get_contents($person['file']), ['allowed_classes' => false]) : [];
$visit = static function (string $route, array $person, ?array $form = null, string $meanwhile = '', array $lists = []) use ($app, $binding, $package, &$shown): array {
    core_test_put("$app/page-state", serialize($lists + ['binding' => $binding, 'packages' => [$package], 'endpoints' => []]));
    core_test_put("$app/meanwhile.php", "<?php\n$meanwhile");
    core_test_put("$app/page-calls", '');
    $answer = ft_test_request($route, $form === null ? 'GET' : 'POST', $form === null ? null : http_build_query($form + ['csrf' => $person['csrf']]),
        [$person['cookie'], 'Content-Type: application/x-www-form-urlencoded']);
    // The frame around it has ordinary links of its own.
    $found = preg_match('~<section id="group-installation".*?</section>~s', $answer[1], $section);
    if ($form === null && $answer[0] === 200) ft_same(1, $found, 'the review is on the page');
    $shown[] = [$section[0] ?? '', $answer[2]['location'] ?? ''];
    return [...$answer, file("$app/page-calls", FILE_IGNORE_NEW_LINES)];
};
$both = ['GET packages', 'GET endpoints'];
$person = $signIn(3);
[$status, $html, $headers, $calls] = $creates(0, static fn() => $visit(bd_group_url(1, [56, 57, 58, 72]), $person), 'opening the review creates nothing');
ft_same([200, $both, true], [$status, $calls, str_contains($headers['cache-control'], 'no-store')], 'it reads each list once, and other pages do not wait for it');
preg_match_all('/name="agent_ids\[\]" value="(\d+)"( checked)?>/', $html, $boxes, PREG_SET_ORDER);
ft_same([56 => true, 57 => false, 58 => true], array_map(static fn(array $box): bool => isset($box[2]), array_column($boxes, null, 1)), 'the one with other antivirus starts without a tick');
foreach (['Front &lt;b&gt;desk&lt;/b&gt;', 'Milepost left 1 computer unticked because it already has another antivirus.', '<small>Has Sophos Endpoint Agent.</small>', 'Offline.', 'Sample AV', e(bd_deploy_reason_text('group_server')),
    e(bd_customer_install_url(1, 72))] as $text) ft_check(str_contains($html, $text), "the page says $text");
ft_same(1, preg_match('/name="review_token" value="([a-f0-9]{48})"/', $html, $token), 'one review');
ft_same([56, 57, 58], array_keys($kept($person)['bd_customer_reviews'][$token[1]]['computers'] ?? []), 'the session keeps the three that can be installed');
$passed('the review page');

$form = ['review_token' => $token[1], 'package_ref' => $package['package_ref'], 'agent_ids' => ['56', '58']];
$list = bd_group_url(1);
$to = mp_bd_workspace_url('computers', 1);
$results = static function () use ($kept, &$person): array {
    $session = $kept($person);
    return bd_group_take_results($session, 1, 1);
};
foreach ([[$list, ['csrf' => str_repeat('0', 64)], 403, null], [$list, ['agent_ids' => []], 303, 'group_none'], [$list, ['replaces_agent_id' => '57'], 303, 'form_invalid'],
    [bd_group_url(4), [], 303, null]] as [$where, $change, $expected, $reason]) {
    $said = count($results());
    [$status, , , $calls] = $creates(0, static fn() => $visit($where, $person, $change + $form), 'nothing is created');
    ft_same([$expected, [], $reason === null ? [] : [bd_deploy_reason_text($reason)]], [$status, $calls, array_column(array_slice($results(), $said), 'error')], 'and Bitdefender is not asked');
}
$session = $kept($person);
ft_same([bd_deploy_reason_text('form_invalid')], array_column(bd_group_take_results($session, 1, 4), 'error'), "this client's review on another client's page is refused there");
$passed('a wrong form token, no computer ticked, a field that does not belong there, another client');
foreach ([2 => 'they start', 0 => 'sent again it adds nothing'] as $new => $label) {
    [$status, , $headers, $calls] = $creates($new, static fn() => $visit($list, $person, $form), $label);
    ft_same([303, $to, $both], [$status, $headers['location'], $calls], 'back to the client');
    $all = $results();
    $last = end($all);
    ft_same([null, [56 => true, 58 => true], $new === 0 ? [56, 58] : []], [$last['error'], $lines($last), $recorded($last)], "$label, and the result waits for this client");
}
ft_same([1, 0, 1], [$complete(56), $installs(57), $complete(58)], 'only the ticked computers');
$passed('the confirmation');

$waiting = static fn(): int => count(array_filter(glob("$app/sess_*"), static fn(string $file): bool => str_contains(file_get_contents($file), 'bd_group_results')));
$end = ['signed out' => "@unlink(__DIR__ . '/sess_' . \$_COOKIE['EIGHTWEST_RMM']);", 'without rights' => "db()->exec('UPDATE users SET is_active=0 WHERE id=3');"];
foreach ($end as $label => $meanwhile) {
    $person = $signIn(3);
    [$status, $html, , $calls] = $creates(0, static fn() => $visit(bd_group_url(1, [59, 60]), $person, null, $meanwhile), "$label during the review");
    ft_same([403, false, $both, false], [$status, str_contains($html, 'review_token'), $calls, isset($kept($person)['bd_customer_reviews'])], "$label: no review is shown or kept");
    $pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
    $person = $signIn(3);
    [, $html] = $visit(bd_group_url(1, [59, 60]), $person);
    ft_same(1, preg_match('/name="review_token" value="([a-f0-9]{48})"/', $html, $token), 'a review');
    $seen = $newest();
    $before = $waiting();
    [$status] = $creates(0, static fn() => $visit($list, $person, ['review_token' => $token[1], 'agent_ids' => ['59', '60']] + $form, $meanwhile), "$label during the installation");
    ft_same([403, $before], [$status, $waiting()], "$label: no session gets a result");
    ft_same(array_fill(0, 2, 'reason=customer_authorization_changed'), [$refusal(59), $refusal(60)], "$label: nothing starts");
    $pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
    $passed("$label while Bitdefender answers");
}

[$status, $html, , $calls] = $visit(bd_group_url(1, [59]), $person = $signIn(1), null, '', ['endpoints' => null]);
ft_same([200, true, false], [$status, str_contains($html, e(bd_deploy_reason_text('customer_gateway_unavailable'))), str_contains($html, '<form method="post" action="bitdefender_group')], 'an unread list offers nothing');
$route = bd_group_url(1, [59]);
foreach ([[bd_group_url(2, [59]), $person, 404], ["$route&agent_id=59", $person, 404], ['bitdefender_group.php', $person, 404],
    [$route, ['cookie' => 'Cookie: EIGHTWEST_RMM=' . str_repeat('0', 32)] + $person, 302]] as $try => [$address_of, $who, $expected]) {
    [$status, , , $calls] = $visit($address_of, $who);
    ft_same([$expected, []], [$status, $calls], "refused before Bitdefender is asked, try $try");
}
ft_same(405, ft_test_request($route, 'PUT', '', [$person['cookie']])[0], 'only GET and POST');
$passed('who may open it, and for which client');

/* ── No private data where it does not belong ── */
$tickets = array_map(static fn(string $payload): string => json_decode($payload, true)['ticket'], $pdo->query('SELECT payload FROM jobs')->fetchAll(PDO::FETCH_COLUMN));
ft_check(count($tickets) > 20 && !in_array('', $tickets, true), 'every job has its one-time ticket');
$database = '';
foreach (['bitdefender_deployments', 'bitdefender_deployment_events', 'bitdefender_customer_deployments', 'bitdefender_match_reviews', 'audit_log'] as $table) {
    $database .= json_encode($pdo->query("SELECT * FROM $table")->fetchAll(PDO::FETCH_ASSOC), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
}
$log = (string)file_get_contents($errors);
ft_check(str_contains($log, 'PDOException'), 'the failed creation left its class in the log');
$places = ['database' => $database, 'session' => json_encode($_SESSION, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
    'page sessions' => implode("\n", array_map(file_get_contents(...), glob("$app/sess_*"))),
    'answers' => json_encode($shown, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 'log' => $log, 'page log' => implode("\n", ft_test_errors($app))];
$payloads = implode("\n", $pdo->query('SELECT payload FROM jobs')->fetchAll(PDO::FETCH_COLUMN));
foreach ($places + ['jobs' => $payloads] as $place => $text) ft_check(preg_match('~https?:|installation_link|setupdownloader~i', $text) === 0, "no link in the $place");
foreach ($places as $place => $text) foreach ($tickets as $ticket) ft_check(!str_contains($text, $ticket), "no ticket in the $place");
ft_check($posted === [], 'nothing was ever posted to the Gateway');
$passed('no link was asked for, and neither a link nor a ticket is in the database, the session, the answers or the log');
echo "\nBITDEFENDER GROUP INSTALL TESTS PASSED ($cases cases)\n";
