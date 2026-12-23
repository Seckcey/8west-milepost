<?php
/** One review and one submission for up to ten computers of one client, against the real ledger, jobs and audit log. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['8west'], 'deploy_enabled' => true, 'deploy_key_id' => 'deployer',
    'deploy_hmac_secret' => bin2hex(random_bytes(32))];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway, 'customer_protection' => [
    'enabled' => true, 'bridge_key' => bin2hex(random_bytes(32)), 'gateway' => ['origin' => $gateway['base_url'],
        'key_id' => 'milepost-customer-allocations', 'secret' => bin2hex(random_bytes(32))]]]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql',
    '2026-10-15_customer_benefit_protection.sql', '2026-10-19_customer_protection_replacements.sql',
    '2026-10-21_customer_protection_replacement_prepares.sql', '2026-12-22_bitdefender_install_recovery.sql'] as $migration) {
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
    $insert->execute([$id, $id === 71 ? 4 : 1, bin2hex(random_bytes(32)), "Sample-$id", $id === 72 ? 'Windows Server 2022 Standard' : 'Windows 11']);
}
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=70');

// Only the Gateway is replaced. It counts every read and has no answer for anything but the client's two lists.
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
$calls = $posted = [];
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
$errors = "$app/errors.log";
ini_set('error_log', $errors);
require_once "$app/lib/bitdefender_group_install.php";
require_once "$app/lib/bitdefender_workspace.php";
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
$refusal = static fn(?int $id): ?string => $one("SELECT detail FROM audit_log WHERE tenant_id=1 AND agent_id <=> ? AND action='bitdefender_deploy_refused' ORDER BY id DESC LIMIT 1", [$id]);
$installs = static fn(int $id): int => (int)$one('SELECT COUNT(*) FROM bitdefender_deployments WHERE tenant_id=1 AND agent_id=?', [$id]);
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
$submit = static function (array $post, array $user) use ($pdo, &$shown): array {
    $shown[] = $result = bd_group_handle_request($pdo, $user, $post);
    return $result;
};
/** agent id => did it start, or is it recorded already */
$lines = static fn(array $result): array => array_map(static fn(array $line): bool => $line['ok'], array_column($result['computers'], null, 'agent_id'));
$cases = 0;
$passed = static function (string $label) use (&$cases): void { $cases++; echo "PASS  $label\n"; };
$creates = static function (int $expected, callable $step, string $label) use ($counts): mixed {
    $before = $counts();
    $result = $step();
    ft_same(array_map(static fn(int $n): int => $n + $expected, $before), $counts(), $label);
    return $result;
};

/* ── Five computers, one submission ── */
$five = range(10, 14);
$calls = [];
$post = $creates(0, static fn() => $review($five, $tech), 'a review creates nothing');
ft_same(['GET packages', 'GET endpoints'], $calls, 'the review reads each list once');
$calls = [];
$result = $creates(5, static fn() => $submit($post, $tech), 'five approvals, jobs, receipts and kept reviews');
ft_same(['GET packages', 'GET endpoints'], $calls, 'the submission reads each list once and asks for no link');
ft_same([null, array_fill_keys($five, true)], [$result['error'], $lines($result)], 'five started');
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
ft_same(array_fill_keys($five, true), $lines($again), 'the second click reads as recorded, not as a failure');
ft_same(array_fill_keys($five, 1), array_combine($five, array_map($requests, $five)), 'still one audit line per computer');
// The computer took its job and failed meanwhile. The old review must not start it a second time.
$pdo->exec("UPDATE bitdefender_deployments SET state='failed', state_reason='download_failed' WHERE agent_id=12");
$creates(0, static fn() => $submit($post, $tech), 'the same review never starts a failed one again');
$passed('the same review twice');

/* ── Broken off after two, then sent again ── */
$six = range(15, 19);
$post = $review($six, $admin);
$creates(2, static fn() => $submit(['agent_ids' => ['15', '16']] + $post, $admin), 'it broke off after two');
$result = $creates(3, static fn() => $submit($post, $admin), 'only the missing three');
ft_same(array_fill_keys($six, true), $lines($result), 'all five are recorded');
$passed('a review that broke off after two');

/* ── One refusal, one failure ── */
$set = range(20, 24);
$post = $review($set, $tech);
$pdo->exec("UPDATE agents SET agent_version='1.24.0' WHERE id=22");
$pdo->exec("CREATE TRIGGER test_broken BEFORE INSERT ON jobs FOR EACH ROW
    BEGIN IF NEW.agent_id=21 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='https://private.example.invalid/broken'; END IF; END");
$result = $creates(3, static fn() => $submit($post, $tech), 'the others start');
ft_same([20 => true, 21 => false, 22 => false, 23 => true, 24 => true], $lines($result), 'one line each');
ft_same(['reason=create_failed', 'reason=agent_version_unsupported'], [$refusal(21), $refusal(22)], 'own reasons in the audit log');
ft_same([bd_deploy_reason_text('create_failed'), bd_deploy_reason_text('agent_version_unsupported')],
    [$result['computers'][1]['message'], $result['computers'][2]['message']], 'own reasons on the page');
$pdo->exec('DROP TRIGGER test_broken');
$pdo->exec("UPDATE agents SET agent_version='1.32.0' WHERE id=22");
$result = $creates(2, static fn() => $submit($post, $tech), 'sent again, only the two missing ones start');
ft_same(array_fill_keys($set, true), $lines($result), 'all five are recorded');
// A failure outside the creation itself: Milepost cannot write down that this computer's job expired.
$pdo->exec("UPDATE jobs SET status='expired' WHERE agent_id=21");
$pdo->exec("CREATE TRIGGER test_broken BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
    BEGIN IF NEW.agent_id=21 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='https://private.example.invalid/broken'; END IF; END");
$result = $creates(0, static fn() => $submit($post, $tech), 'nothing new');
ft_same(['reason=create_failed', false], [$refusal(21), $pdo->inTransaction()], 'it is refused and leaves nothing open');
ft_same([20 => true, 21 => false, 22 => true, 23 => true, 24 => true], $lines($result), 'the ones after it still get their answer');
$pdo->exec('DROP TRIGGER test_broken');
$passed('one refused and one failed, the others start');

/* ── Two technicians ── */
$first = $review([25, 26, 27], $admin);
$second = $review([26, 27, 28], $tech);
$creates(3, static fn() => $submit($first, $admin), 'the first starts three');
$result = $creates(1, static fn() => $submit($second, $tech), 'the second starts the rest');
ft_same([26 => false, 27 => false, 28 => true], $lines($result), 'shared computers are refused');
ft_same(['reason=deployment_in_flight', 1, 1], [$refusal(26), $installs(26), $installs(27)], 'one open installation per computer');
$passed('two people with overlapping choices');

/* ── Not part of a group ── */
$pdo->exec("INSERT INTO customer_benefit_owner_requests (tenant_id, client_id, customer_id, agent_id, identity_tenant, member_subject,
    member_session_version, member_role, computer, candidates_sha256, reference, request_hash, created_at)
    VALUES (1, 1, '$customerId', 73, 'sample-id', 't1u42', '1.1', 'client_owner', 'new_computer', '" . str_repeat('a', 64) . "', '"
    . str_repeat('b', 32) . "', '" . str_repeat('c', 64) . "', UTC_TIMESTAMP())");
// The steps of a replacement need a whole chain of protection records, so only the rows that name its two computers are made.
$pdo->exec('SET FOREIGN_KEY_CHECKS=0');
$hex = static fn(int $length): string => substr(bin2hex(random_bytes(32)), 0, $length);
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
$passed('computers that are not part of a group');

/* ── Its last installation failed, and only this client's own list matters ── */
$post = $review([12], $tech);
$pdo->exec("UPDATE bitdefender_deployments SET endpoint_ref='ep_" . str_repeat('9', 32) . "', match_confidence='high' WHERE agent_id=12");
ft_same([12], array_keys($look([12], $tech)['computers']), 'a record that is gone from the only list it was in needs no other look');
$pdo->prepare('UPDATE bitdefender_customer_deployments SET customer_id=? WHERE deployment_id=(SELECT id FROM bitdefender_deployments WHERE agent_id=12)')->execute([$otherCustomerId]);
ft_same('group_old_record', $look([12], $tech)['refused'][12]['reason'] ?? null, 'a record of a former client has to be looked up there');
$passed('earlier records');

/* ── The whole request ── */
$refused = static function (array $post, array $user, string $reason) use ($creates, $submit, $refusal, $passed): void {
    $result = $creates(0, static fn() => $submit($post, $user), "$reason creates nothing");
    ft_same([bd_deploy_reason_text($reason), []], [$result['error'], $result['computers']], "one answer for $reason");
    ft_same("reason=$reason", $refusal(null), "audited $reason");
    $passed("$reason refuses the whole request");
};
$post = $review(range(30, 39), $tech);
$eleven = range(30, 40);
$calls = [];
$refused(['agent_ids' => array_map('strval', $eleven)] + $post, $tech, 'group_too_many');
ft_same([bd_deploy_reason_text('group_too_many'), []], [($view = $look($eleven, $tech))['error'], $view['computers']], 'no review of eleven either');
foreach ([[], ['30', 'x'], '30', ['30', ['31']], ['0']] as $ids) $refused(['agent_ids' => $ids] + $post, $tech, 'form_invalid');
$refused($post, ['role' => 'viewer'] + $tech, 'role_not_allowed');
$refused(['review_token' => str_repeat('a', 48)] + $post, $tech, 'review_expired');
$view = $look([30, 31], $tech);
$refused(['review_token' => $keep($view, time() - 901)] + $post, $tech, 'review_expired');
$refused(['package_ref' => 'pkg_x'] + $post, $tech, 'package_ref_invalid');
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
    'page' => json_encode($shown, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 'log' => $log];
$payloads = implode("\n", $pdo->query('SELECT payload FROM jobs')->fetchAll(PDO::FETCH_COLUMN));
foreach ($places + ['jobs' => $payloads] as $place => $text) ft_check(preg_match('~https?:|installation_link|setupdownloader~i', $text) === 0, "no link in the $place");
foreach ($places as $place => $text) foreach ($tickets as $ticket) ft_check(!str_contains($text, $ticket), "no ticket in the $place");
ft_check($posted === [], 'nothing was ever posted to the Gateway');
$passed('no link and no ticket in the database, the session, the page or the log');
echo "\nBITDEFENDER GROUP INSTALL TESTS PASSED ($cases cases)\n";
