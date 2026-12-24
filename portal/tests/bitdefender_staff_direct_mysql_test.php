<?php
/** Real handler, customer requests, ledgers, jobs and audits in a disposable two-tenant portal. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_form_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['8west'], 'deploy_enabled' => true, 'deploy_key_id' => 'deployer',
    'deploy_hmac_secret' => bin2hex(random_bytes(32))];
[$pdo, $app] = computer_test_portal(['bitdefender', 'bitdefender_review', 'logout'], ['security_gateway' => $gateway, 'customer_protection' => [
    'enabled' => true, 'bridge_key' => bin2hex(random_bytes(32)), 'gateway' => ['origin' => $gateway['base_url'],
        'key_id' => 'milepost-customer-allocations', 'secret' => bin2hex(random_bytes(32))]]]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql',
    '2026-10-15_customer_benefit_protection.sql', '2026-12-22_bitdefender_install_recovery.sql'] as $migration) {
    mp_test_execute_sql_file($pdo, mp_test_migration($migration));
}
$customerId = '01234567-89ab-4def-8123-456789abcdef';
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customerId]);
$pdo->exec('CREATE TABLE managed_customer_identity_bindings(tenant_id INT, suite_customer_id CHAR(36), identity_tenant_slug VARCHAR(63))');
$pdo->prepare("INSERT INTO managed_customer_identity_bindings VALUES(1,?,'sample-id')")->execute([$customerId]);
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT, metric_key VARCHAR(64), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME)');
$pdo->exec('CREATE TABLE customer_security_orders(id INT, tenant_id INT, agent_id INT, device_identity_sha256 CHAR(64),
    superseded_by_id INT, state VARCHAR(32))');
$insert = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at)
    VALUES(?,1,1,UUID(),?,?,'Windows 11','1.32.0',JSON_ARRAY('bitdefender_install'),UTC_TIMESTAMP())");
foreach (range(10, 28) as $id) $insert->execute([$id, bin2hex(random_bytes(32)), "Sample-$id"]);

// Only replace the remote dependencies. Serve normal package and endpoint reads, count even caught outages.
foreach (['customer_portal.php' => 'mp_cp_authorized', 'security_gateway.php' => 'mp_security_gateway_transport'] as $file => $fn) {
    $path = "$app/lib/$file";
    core_test_put($path, str_replace("function $fn(", "function unused_$fn(", file_get_contents($path), $count));
    ft_same(1, $count, "fixture boundary $fn");
}
$feedCalls = $allocationCalls = 0;
$memberActive = false;
function mp_cp_authorized(array $principal): void
{
    global $feedCalls, $memberActive;
    $feedCalls++;
    if (!$memberActive) throw new CustomerPortalRefused('identity_unavailable', 403);
}
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    global $allocationCalls, $binding, $package;
    if ($method !== 'GET' || str_ends_with($url, '/allocations')) {
        $allocationCalls++;
        throw new RuntimeException('Allocation transport unavailable');
    }
    if (!in_array(basename($url), ['packages', 'endpoints'], true)) throw new RuntimeException('Unexpected read');
    return ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $binding, 'source_mode' => 'live',
        'observed_at' => gmdate('c'), 'items' => str_ends_with($url, '/packages') ? [$package] : []], JSON_THROW_ON_ERROR)];
}
require_once "$app/lib/bitdefender_deploy_store.php";
require_once "$app/lib/bitdefender_workspace.php";
require_once "$app/lib/customer_portal.php";
require_once "$app/lib/customer_device_operations.php";
$binding = ['tenant' => '8west', 'customer_id' => $customerId, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1];
$modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled');
$modules['antimalware'] = 'enabled';
$package = bd_customer_package(['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Sample AV',
    'description' => 'Fixture', 'platform' => 'windows', 'modules' => $modules, 'removes_competitors' => 'unknown',
    'warnings' => [], 'observed_at' => gmdate('c'), 'facts_hash' => str_repeat('a', 64)]);
$admin = ['id' => 1, 'role' => 'admin'];
$tech = ['id' => 3, 'role' => 'tech'];
$_SESSION = [];
$agent = static fn(int $id) => li_test_row($pdo, 'SELECT * FROM agents WHERE tenant_id=1 AND id=?', [$id]);
$review = static function (int $id, string $basis, ?int $now = null) use ($pdo, $binding, $package, $agent): array {
    $owner = bd_customer_agent_owner($pdo, $id);
    $token = bd_customer_review($_SESSION, $owner, $binding, [$package], $now, $basis, bd_match_evidence($pdo, $agent($id), $binding['company_ref'], []));
    return ['action' => 'install_computer', 'review_token' => $token, 'package_ref' => $package['package_ref'],
        'confirm' => 'INSTALL BITDEFENDER'];
};
$request = static function (int $id) use ($pdo, $customerId): void {
    $scope = ['provider_slug' => '8west', 'customer_id' => $customerId, 'identity_tenant_slug' => 'sample-id',
        'role' => 'client_owner', 'subject' => 't1u42', 'session_version' => '1.1'];
    $secret = bin2hex(random_bytes(32));
    tenant_unbind();
    try {
        $result = mp_cbp_owner_request($pdo, ['secret' => $secret, 'provider_slugs' => ['8west']], $scope,
            ['device_reference' => mp_cp_device_reference($id, ['tenant_id' => 1] + $scope, $secret),
                'computer' => 'new_computer', 'same_as_device_reference' => null, 'request_key' => bin2hex(random_bytes(16))],
            time(), static function (): void {});
        ft_same('recorded', $result['state'], "owner request $id");
    } finally { tenant_bind(1); }
};
$install = static fn(int $id, array $user, array $post) => bd_deploy_handle_request($pdo, $agent($id), $user, $post);
$audit = static fn(int $id) => li_test_row($pdo, 'SELECT action,detail,user_id FROM audit_log
    WHERE tenant_id=1 AND agent_id=? ORDER BY id DESC LIMIT 1', [$id]);
$counts = static fn() => array_map(static fn(string $table) => (int)$pdo->query("SELECT COUNT(*) FROM $table")->fetchColumn(),
    ['bitdefender_deployments', 'jobs', 'bitdefender_customer_deployments', 'customer_benefit_protection_intents',
        'customer_physical_bindings', 'customer_physical_binding_aliases']);
$cases = 0;
$passed = static function (string $label) use (&$cases): void {
    $cases++;
    echo "PASS  $label\n";
};
$refuse = static function (int $id, array $user, array $post, string $reason) use ($counts, $install, $audit, $passed): void {
    $before = $counts();
    ft_same('err', $install($id, $user, $post)[0], $reason);
    $row = $audit($id);
    ft_same('bitdefender_deploy_refused', $row['action'], "refusal audit $id");
    ft_same("reason=$reason", $row['detail'], "refusal reason $id");
    ft_same($before, $counts(), "no writes to either install path on $reason");
    $passed("$reason on computer $id");
};
tenant_bind(1);
foreach ([10 => $admin, 11 => $tech] as $id => $user) {
    $post = $review($id, 'staff_direct');
    // Simulate stale session authority in both directions. The live role must win in the audit.
    $sessionUser = ['role' => $id === 10 ? 'tech' : 'admin'] + $user;
    $answer = $install($id, $sessionUser, $post);
    ft_same(['ok', 'started'], [$answer[0], $answer[2]], "install $id");
    $row = li_test_row($pdo, "SELECT d.id,d.job_id FROM bitdefender_deployments d
        JOIN jobs j ON j.id=d.job_id AND j.agent_id=d.agent_id AND j.job_type='bitdefender_install'
        JOIN bitdefender_customer_deployments c ON c.deployment_id=d.id AND c.tenant_id=d.tenant_id AND c.job_id=j.id
        WHERE d.tenant_id=1 AND d.agent_id=? AND d.requested_by=? AND c.customer_id=?", [$id, $user['id'], $customerId]);
    ft_check(is_array($row), "linked deployment, job and receipt $id");
    $entry = $audit($id);
    ft_same('bitdefender_deploy_request', $entry['action'], 'success audit');
    ft_same($user['id'], (int)$entry['user_id'], 'requester');
    ft_same("deployment={$row['id']} job={$row['job_id']} package={$package['package_ref']} removes_competitors=unknown basis=staff_direct role={$user['role']}",
        $entry['detail'], 'live role');
    ft_same(['ok', 'This installation was already started. Nothing was started twice.', 'recorded'],
        $install($id, $user, $post), 'exact retry');
    $n = $id - 9;
    ft_same([$n, $n, $n, 0, 0, 0], $counts(), 'one ordinary seat per computer, no intent, binding or alias');
    ft_same([0, 0], [$feedCalls, $allocationCalls], 'staff install and retry never call feed or allocation');
    $passed("staff install and retry as {$user['role']}");
}
$post = $review(12, 'staff_direct');
foreach (['viewer', 'client'] as $role) $refuse(12, ['role' => $role] + $tech, $post, 'role_not_allowed');
foreach (['a wrong value' => ['confirm' => 'install bitdefender'], 'no value' => ['confirm' => null], 'an empty value' => ['confirm' => '']] as $label => $sent) {
    $refuse(12, $admin, array_filter($sent + $post, static fn(?string $value): bool => $value !== null), 'confirmation_mismatch');
    ft_same('The installation was not confirmed. Open the page again and press the confirm button.',
        $install(12, $admin, array_filter($sent + $post, static fn(?string $value): bool => $value !== null))[1], "$label asks nobody to type");
}
$refuse(12, $tech, $review(12, 'staff_direct', time() - 901), 'review_expired');
$refuse(12, $tech, ['action' => 'replacement_propose', 'replaces_agent_id' => '10'] + $post, 'replacement_not_included');
$pdo->exec('UPDATE users SET is_active=0 WHERE tenant_id=1 AND id=3');
$refuse(12, $tech, $post, 'customer_authorization_changed');
$pdo->exec('UPDATE users SET is_active=1 WHERE tenant_id=1 AND id=3');
$settings = $CONFIG['customer_protection'];
unset($CONFIG['customer_protection']['gateway']);
$refuse(12, $tech, $post, 'benefit_refused sub=protection_unavailable');
$CONFIG['customer_protection'] = $settings;
$post = $review(13, 'staff_direct');
$request(13);
$refuse(13, $tech, $post, 'review_changed');
$request(14);
$post = $review(14, 'included');
$pdo->exec('UPDATE customer_benefit_owner_requests SET superseded_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND agent_id=14');
$refuse(14, $admin, $post, 'review_changed');

$customer = ['binding' => $binding, 'client_id' => 1, 'owner' => bd_customer_agent_owner($pdo, 15), 'basis' => 'staff_direct'];
ft_same('staff_direct', mp_cbp_install_basis($pdo, $agent(15), $customer), 'initial check');
$post = $review(15, 'staff_direct');
$snapshot = bd_customer_live_review($_SESSION, $post['review_token'], null);
ft_check(is_array($snapshot) && ($snapshot['basis'] ?? null) === 'staff_direct', 'staff review exists before the late request');
// Keep an earlier snapshot on the staff connection while the owner commits on the other one.
$staff = db();
$staff->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
$staff->beginTransaction();
try {
    ft_same(0, (int)$staff->query('SELECT COUNT(*) FROM customer_benefit_owner_requests WHERE tenant_id=1 AND agent_id=15')->fetchColumn(),
        'before the customer request');
    $request(15);
    bd_deploy_create($staff, 15, $package, 3, $snapshot['idempotency_key'], $snapshot['correlation_id'], $customer);
    throw new RuntimeException('late request was ignored');
} catch (MpBitdefenderDeployRefused $e) {
    ft_same('customer_request_changed', $e->getMessage(), 'insert recheck');
    ft_same(0, (int)$staff->query('SELECT COUNT(*) FROM bitdefender_deployments WHERE tenant_id=1 AND agent_id=15')->fetchColumn(),
        'no insert even before the caller rolls back');
} finally {
    $staff->rollBack();
}
ft_same([2, 2, 2, 0, 0, 0], $counts(), 'late request wrote no deployment or intent');
$passed('request between confirm and insert');
$request(10);
$refuse(10, $tech, $review(10, 'included'), 'deployment_in_flight');
ft_same([0, 0], [$feedCalls, $allocationCalls], 'later request cannot allocate over a staff install');
$request(16);
$refuse(16, $tech, $review(16, 'included'), 'benefit_refused sub=benefit_member_unresolved');
ft_same([1, 0], [$feedCalls, $allocationCalls], 'revoked member never downgraded');
$memberActive = true;
$request(17);
$result = $install(17, $tech, $review(17, 'included'));
ft_same([2, 1], [$feedCalls, $allocationCalls], 'included path checked member and tried allocation once');
ft_same([2, 2, 2, 1, 1, 1], $counts(), 'allocation outage leaves only included intent, binding and alias');
ft_same('bitdefender_benefit_request', $audit(17)['action'], 'included audit');
$intent = $pdo->query('SELECT intent_id FROM customer_benefit_protection_intents WHERE tenant_id=1 AND agent_id=17')->fetchColumn();
ft_same("intent=$intent package={$package['package_ref']} removes_competitors=unknown", $audit(17)['detail'], 'unchanged included audit');
ft_same('err', $result[0], 'unknown allocation remains unresolved');
$passed('included protection stays included through a Gateway outage');

$CONFIG['customer_protection']['enabled'] = false;
ft_same('ok', $install(18, $admin, $review(18, 'ordinary'))[0], 'ordinary install');
$row = bd_deploy_latest_for_agent($pdo, 18);
ft_same("deployment={$row['id']} job={$row['job_id']} package={$package['package_ref']} removes_competitors=unknown role=admin",
    $audit(18)['detail'], 'the ordinary audit names the role too');
$passed('ordinary audit with the role');
// While included protection is off, a request decides nothing for one computer. A group leaves that computer out all the same.
$post = $review(23, 'ordinary');
$snapshot = bd_customer_live_review($_SESSION, $post['review_token'], null);
$customer = ['binding' => $binding, 'client_id' => 1, 'owner' => bd_customer_agent_owner($pdo, 23), 'basis' => 'ordinary'];
$create = static fn(array $extra): array => bd_deploy_create($staff, 23, $package, 3, $snapshot['idempotency_key'], $snapshot['correlation_id'], $customer + $extra);
$before = $counts();
$staff->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
$staff->beginTransaction();
try {
    ft_same(0, (int)$staff->query('SELECT COUNT(*) FROM customer_benefit_owner_requests WHERE tenant_id=1 AND agent_id=23')->fetchColumn(),
        'before the customer request');
    $request(23);
    try {
        $create(['group' => true]);
        throw new RuntimeException('late request was ignored');
    } catch (MpBitdefenderDeployRefused $e) {
        ft_same('group_included', $e->getMessage(), 'insert recheck of a group');
    }
    ft_same(0, (int)$staff->query('SELECT COUNT(*) FROM bitdefender_deployments WHERE tenant_id=1 AND agent_id=23')->fetchColumn(), 'no insert for the group');
    ft_check($create([])['deployment_id'] > 0, 'by itself it is an ordinary installation, as before');
} finally {
    $staff->rollBack();
}
ft_same($before, $counts(), 'nothing is left of either');
$passed('request between confirm and insert of a group, with included protection off');

// The HTTP process loads its own enabled settings. Exercise the real pages, session review,
// form validation and install handler. Only the remote catalogue and identity services are local.
$reviewUrl = static fn(int $client, int $id): string => "bitdefender_review.php?client_id=$client&agent_id=$id";
$CONFIG['customer_protection'] = $settings;
$request(20);
$pdo->exec("INSERT INTO clients(id,tenant_id,name,suite_customer_id)
    VALUES(3,1,'Unbound','11234567-89ab-4def-8123-456789abcdef')");
$pdo->exec('UPDATE agents SET client_id=3 WHERE tenant_id=1 AND id=21');
core_test_put("$app/catalogue.json", json_encode([$binding, $package], JSON_THROW_ON_ERROR));
core_test_put("$app/page-fixture.php", <<<'PHP'
<?php
require_once __DIR__ . '/lib/bootstrap.php';
if (is_file(__DIR__ . '/missing-settings')) unset($CONFIG['customer_protection']['gateway']);
if (is_file(__DIR__ . '/client-admin')) $CONFIG['security_gateway'] += json_decode(file_get_contents(__DIR__ . '/client-admin'), true);
/** Hold the request at the step a test named, until the test releases it. */
function hold_at(string $step): void
{
    if (!is_file(__DIR__ . "/hold-$step")) return;
    rename(__DIR__ . "/hold-$step", __DIR__ . '/held');
    for ($i = 0; $i < 400 && is_file(__DIR__ . '/held'); $i++) { usleep(20000); clearstatcache(); }
}
function unexpected_service(): never
{
    file_put_contents(__DIR__ . '/unexpected-service', 'called');
    throw new RuntimeException('Unexpected allocation or member check');
}
function mp_cp_authorized(): void
{
    if (!is_file(__DIR__ . '/member-active')) unexpected_service();
    hold_at('member');
}
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    $route = basename(parse_url($url, PHP_URL_PATH));
    if ($method !== 'GET') {
        hold_at('change');
        if ($route !== 'allocations' || !is_file(__DIR__ . '/allocation')) unexpected_service();
        $outcome = file_get_contents(__DIR__ . '/allocation');
        $key = json_decode($body, true)['allocation_request_key'];
        [$allocation, $resource] = [md5("allocation $key"), md5("resource $key")];   // the same answer for the same request
        if ($outcome === 'started') {
            // The real Gateway has Milepost create the job before it answers.
            $intent = tenant_query(db(), 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND allocation_request_key = ?', [tenant_require(), $key])->fetch();
            mp_cbp_bridge_dispatch(db(), mp_cbp_bridge_request(json_encode(['version' => 1, 'action' => 'start', 'tenant_key' => '8west', 'customer_id' => $intent['customer_id'],
                'allocation_request_key' => $key, 'allocation_id' => $allocation, 'protection_resource_id' => $resource, 'device_identity_sha256' => $intent['device_identity_sha256'],
                'request_sha256' => $intent['request_sha256'], 'allocation_revision' => '2', 'lease_expires_at' => time() + 50,
                'intent_revision' => (string)$intent['intent_revision']], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)), time(), true);
            hold_at('answer');
        }
        return ['status' => $outcome === 'refused' ? 422 : 200, 'error' => '', 'body' => json_encode(['allocation_request_key' => $key, 'allocation' => ['allocation_id' => $allocation,
            'canonical_allocation_request_key' => $outcome === 'shared' ? str_repeat('2', 32) : $key, 'allocation_revision' => '3',
            'state' => match ($outcome) { 'started' => 'started', 'refused', 'refused before' => 'rejected', default => 'active' }, 'allocation_unit' => 'household_device', 'offer_key' => 'home_family_care_2',
            'authority_basis' => 'trial', 'lease_expires_at' => time() + 50, 'protection_resource_id' => $resource]], JSON_THROW_ON_ERROR)];
    }
    hold_at($route);
    [$binding, $package] = json_decode(file_get_contents(__DIR__ . '/catalogue.json'), true, 16, JSON_THROW_ON_ERROR);
    $at = gmdate('c');
    $company = ['company_ref' => $binding['company_ref']];
    $admin = is_file(__DIR__ . '/client-admin') ? match ($route) {
        'customer-companies' => ['source_mode' => 'live', 'connection' => ['display_name' => 'Sample', 'verified_at' => $at],
            'companies' => [$company + ['display_name' => 'One', 'verified_at' => $at, 'available' => true]],
            'bindings' => [$company + ['customer_id' => $binding['customer_id'], 'mapping_revision' => 1, 'created_at' => $at]]],
        'subscription' => ['binding' => $binding, 'source_mode' => 'live', 'changeable_to' => [],
            'subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => $at]],
        'provisions' => ['operations' => []],
        default => null,
    } : null;
    if ($admin !== null) return ['status' => 200, 'error' => '', 'body' => json_encode($admin, JSON_THROW_ON_ERROR)];
    if (!preg_match('~/customers/([a-f0-9-]{36})/(packages|endpoints)$~D', $url, $match)) {
        return ['status' => 503, 'error' => '', 'body' => ''];
    }
    $binding['customer_id'] = $match[1];
    return ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $binding, 'source_mode' => 'live',
        'observed_at' => gmdate('c'), 'items' => $match[2] === 'packages' ? [$package] : []], JSON_THROW_ON_ERROR)];
}
PHP);
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/page-fixture.php", '-d', 'session.serialize_handler=php_serialize']);
$notice = "This client uses 8 West ID and has not asked for included protection on this computer. This is a staff installation. It does not use the client's included protection.";
foreach ([19 => 'staff_direct', 20 => 'included', 21 => 'ordinary', 22 => null] as $id => $expected) {
    if ($expected === null) core_test_put("$app/missing-settings", '1');
    $sid = bin2hex(random_bytes(16));
    $session = "$app/sess_$sid";
    core_test_put($session, serialize(['uid' => 3, 'auth_origin' => 'local']));
    $cookie = ["Cookie: EIGHTWEST_RMM=$sid"];
    $url = bd_customer_install_url($id === 21 ? 3 : 1, $id);
    $route = explode('#', $url)[0];
    $before = $counts();
    [$status, $html] = ft_test_request($route, 'GET', null, $cookie);
    ft_same([200, false, false], [$status, str_contains($html, 'name="review_token"'), str_contains($html, 'data-bd-install-form')],
        "the page itself offers no installation of $id");
    [$status, $html] = ft_test_request($reviewUrl($id === 21 ? 3 : 1, $id), 'GET', null, $cookie);
    ft_same(200, $status, "live review $id");
    ft_same($before, $counts(), 'review alone never installs');
    $state = unserialize(file_get_contents($session), ['allowed_classes' => false]);
    ft_check(is_array($state) && ($state['uid'] ?? null) === 3, 'read the signed-in technician session');
    ft_check(str_contains($html, 'id="client-installation"'), "installation section rendered for $id");
    $notes = $expected === 'staff_direct' ? 1 : 0;
    ft_same($notes, substr_count($html, 'data-bd-basis="staff_direct"'), "notice count $id");
    ft_same($notes, substr_count(html_entity_decode($html, ENT_QUOTES), $notice), "notice text $id");
    if ($expected === null) {
        $reason = e(mp_cbp_reason_text('protection_unavailable'));
        ft_check(str_contains($html, '<p role="alert" class="alert">' . $reason . '</p>'), 'missing settings show the plain reason');
        ft_check(!str_contains($html, 'data-bd-install-form') && !str_contains($html, 'name="confirm"')
            && !str_contains($html, 'name="review_token"') && empty($state['bd_customer_reviews']), 'no form or review issued');
        $passed('settings unavailable while drawing the installation page');
        continue;
    }
    ft_check(str_contains($html, 'data-bd-install-form="' . $id . '"'), "confirmation form for $id");
    ft_same(1, preg_match('/name="review_token" value="([a-f0-9]{48})"/', $html, $token), "review token on page $id");
    ft_same($expected, $state['bd_customer_reviews'][$token[1]]['basis'] ?? null, "explicit basis in session for $id");
    $issued = bd_customer_live_review($state, $token[1], null);
    ft_same($expected, $issued['basis'] ?? null, "page issued the right basis for $id");
    ft_same($id, (int)$issued['owner']['id'], 'review is for the selected computer');
    if ($expected === 'staff_direct') {
        // What the browser sends when someone presses the button, and nothing they would have to type.
        ft_check(bd_test_button_confirms($html, 'install_computer', "Install on Sample-$id"), 'the button alone confirms');
        $body = http_build_query(bd_test_form($html, 'install_computer')['fields']);
        [$status, , $headers] = ft_test_request($route, 'POST', $body, ['Content-Type: application/x-www-form-urlencoded', ...$cookie]);
        ft_same(303, $status, 'review confirmation redirects');
        ft_same(mp_bd_workspace_url('computers', 1), $headers['location'], 'on to the list, where the installation is followed');
        $entry = $audit($id);
        ft_same('bitdefender_deploy_request', $entry['action'], 'page token starts the reviewed install');
        ft_check(str_ends_with($entry['detail'], ' basis=staff_direct role=tech'), 'staff installation from the page');
        ft_same([4, 4, 4, 1, 1, 1], $counts(), 'one job and receipt, no new included protection records');
    }
    $passed("installation page and issued review for $expected");
}
ft_check(!file_exists("$app/unexpected-service"), 'page reviews and staff confirmation need no member check or allocation');

// Someone signs out, or the browser's session becomes another person's, while Bitdefender or 8 West ID still
// answers. One server holds the request; the real sign-out page runs on the other.
unlink("$app/missing-settings");
$holding = $address;
$free = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/page-fixture.php", '-d', 'session.serialize_handler=php_serialize']);
$signIn = static function (int $user) use ($app): array {
    $sid = bin2hex(random_bytes(16));
    $csrf = bin2hex(random_bytes(32));
    core_test_put("$app/sess_$sid", serialize(['uid' => $user, 'auth_origin' => 'local', 'csrf' => $csrf]));
    return [["Cookie: EIGHTWEST_RMM=$sid"], $csrf, "$app/sess_$sid"];
};
$signOut = static function (array $cookie, string $file) use ($free, $holding): void {
    $GLOBALS['address'] = $free;
    try { $status = ft_test_request('logout.php', 'GET', null, $cookie)[0]; } finally { $GLOBALS['address'] = $holding; }
    clearstatcache();
    ft_same([302, false], [$status, is_file($file)], 'signed out on the real page');
};
$nobody = static function (): void {};
$submit = static function (string $step, string $route, array $form, array $cookie, callable $meanwhile) use ($app, $holding): int {
    touch("$app/hold-$step");
    $body = http_build_query($form);
    $socket = stream_socket_client("tcp://$holding", $errno, $error, 5);
    stream_set_timeout($socket, 30);
    fwrite($socket, "POST /$route HTTP/1.1\r\nHost: $holding\r\nConnection: close\r\nX-Forwarded-Proto: https\r\n{$cookie[0]}\r\n"
        . "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " . strlen($body) . "\r\n\r\n$body");
    for ($i = 0; $i < 400 && !is_file("$app/held"); $i++) { usleep(20000); clearstatcache(); }
    ft_check(is_file("$app/held"), "the request waits at $step");
    $meanwhile();
    unlink("$app/held");
    ft_check(preg_match('~^HTTP/\S+ (\d+)~', (string)stream_get_contents($socket), $status) === 1, "an answer after $step");
    return (int)$status[1];
};
$reviewed = static function (int $id) use ($signIn, $reviewUrl): array {
    [$cookie, $csrf, $file] = $signIn(3);
    $route = explode('#', bd_customer_install_url(1, $id))[0];
    [$status, $html] = ft_test_request($reviewUrl(1, $id), 'GET', null, $cookie);
    ft_same([200, 1, 1], [$status, preg_match('/name="review_token" value="([a-f0-9]{48})"/', $html, $token),
        preg_match('/name="package_ref" value="([^"]+)"/', $html, $ref)], "a review of $id");
    return [$route, ['action' => 'install_computer', 'csrf' => $csrf, 'review_token' => $token[1], 'package_ref' => $ref[1],
        'confirm' => 'INSTALL BITDEFENDER'], $cookie, $file];
};
core_test_put("$app/member-active", '1');
/** The signed-in people whose session still holds what became of a request. */
$told = static fn(string $notice): array => array_values(array_filter(array_map(static fn(string $file): ?int => str_contains($data = file_get_contents($file), $notice)
    ? (int)(unserialize($data)['uid'] ?? 0) : null, glob("$app/sess_*")), is_int(...)));
$before = $counts();
foreach (['endpoints' => 12, 'member' => 20] as $step => $id) {
    foreach (['a sign-out' => $signOut, 'another person in the session' => static fn(array $cookie, string $file) =>
        core_test_put($file, serialize(['uid' => 1, 'auth_origin' => 'local']))] as $label => $change) {
        [$route, $form, $cookie, $file] = $reviewed($id);
        $status = $submit($step, $route, $form, $cookie, static fn() => $change($cookie, $file));
        ft_same([403, 'bitdefender_deploy_refused', 'reason=customer_authorization_changed', 3],
            [$status, $audit($id)['action'], $audit($id)['detail'], (int)$audit($id)['user_id']], "$label at $step");
        ft_same([], $told('bd_install_notice'), "$label at $step tells nobody else about it");
        ft_same($before, $counts(), "$label at $step starts nothing");
        ft_check(!file_exists("$app/unexpected-service"), "$label at $step asks for no allocation");
        $passed("$label during the installation request ($step)");
    }
}
[$route, $form, $cookie] = $reviewed(12);
ft_same(303, $submit('endpoints', $route, $form, $cookie, $nobody), 'the same wait without a change');
ft_same('bitdefender_deploy_request', $audit(12)['action'], 'starts the installation');
$passed('a slow answer alone changes nothing');

// Included protection can need no installation of its own. The list then says why, and never that one started.
foreach ([20 => ['active', 'This computer already has its included protection. Nothing new was started.'],
    24 => ['shared', 'This computer already uses its household&#039;s included protection. Nothing new was started.'], 25 => ['started', null]] as $id => [$outcome, $why]) {
    core_test_put("$app/allocation", $outcome);
    if ($id !== 20) $request($id);   // only now: each allocation asks the customer again which computers are new
    [$route, $form, $cookie] = $reviewed($id);
    $jobs = $counts()[1];
    [$status, , $headers] = ft_test_request($route, 'POST', http_build_query($form), ['Content-Type: application/x-www-form-urlencoded', ...$cookie]);
    ft_same([303, mp_bd_workspace_url('computers', 1), $jobs + ($why === null ? 1 : 0)], [$status, $headers['location'] ?? '', $counts()[1]], "$outcome goes on in the list");
    $html = ft_test_request(mp_bd_workspace_url('computers', 1), 'GET', null, $cookie)[1];
    ft_same($why === null, str_contains($html, "<strong>Installation started on Sample-$id.</strong>"), "what the list says first when the allocation is $outcome");
    if ($why !== null) {
        ft_check(str_contains($html, '<strong>No new installation started.</strong>') && str_contains($html, "<strong>Sample-$id</strong>: $why")
            && !str_contains($html, 'Installation started'), "why nothing started when the allocation is $outcome");
    }
    $passed("the list tells the truth about an allocation that is $outcome");
}
// Refused before its start. The same form again (the back button) gets the stored refusal, which starts nothing either.
$request(28);
[$route, $form, $cookie] = $reviewed(28);
$jobs = $counts()[1];
foreach (['refused', 'refused before'] as $outcome) {
    core_test_put("$app/allocation", $outcome);
    [$status, , $headers] = ft_test_request($route, 'POST', http_build_query($form), ['Content-Type: application/x-www-form-urlencoded', ...$cookie]);
    ft_same([303, bd_customer_install_url(1, 28), $jobs], [$status, $headers['location'] ?? '', $counts()[1]], "$outcome goes back to the computer");
    $html = ft_test_request(explode('#', bd_customer_install_url(1, 28))[0], 'GET', null, $cookie)[1];
    ft_check(str_contains($html, 'The installation was refused before it started. Nothing was sent to this computer. Ask an administrator to check this client&#039;s plan and package in Client setup.')
        && !str_contains($html, 'Installation started'), "$outcome says what to do and starts nothing");
}
$list = ft_test_request(mp_bd_workspace_url('computers', 1), 'GET', null, $cookie);
ft_check($list[0] === 200 && str_contains($list[1], 'Sample-28') && !str_contains($list[1], 'Installation started on Sample-28'), 'the list of the client is as before');
core_test_put("$app/allocation", 'started');
[$route, $form, $cookie] = $reviewed(28);   // the page offers the installation again
[$status, , $headers] = ft_test_request($route, 'POST', http_build_query($form), ['Content-Type: application/x-www-form-urlencoded', ...$cookie]);
ft_same([303, mp_bd_workspace_url('computers', 1), $jobs + 1], [$status, $headers['location'] ?? '', $counts()[1]], 'after the correction a new review starts normally');
$passed('a refused request starts nothing and blocks nothing');
// The same form twice at the same time: the second is answered while the first still waits for the Gateway, before or after its job was created.
foreach (['change' => 26, 'answer' => 27] as $step => $id) {
    $request($id);
    [$route, $form, $cookie] = $reviewed($id);
    $jobs = $counts()[1];
    $twice = static function () use ($free, $holding, $route, $form, $cookie): void {
        $GLOBALS['address'] = $free;
        try { $status = ft_test_request($route, 'POST', http_build_query($form), ['Content-Type: application/x-www-form-urlencoded', ...$cookie])[0]; } finally { $GLOBALS['address'] = $holding; }
        ft_same(303, $status, 'the second of two is answered first');
    };
    ft_same([303, $jobs + 1], [$submit($step, $route, $form, $cookie, $twice), $counts()[1]], "two confirmations at the same time make one job ($step)");
    $html = ft_test_request(mp_bd_workspace_url('computers', 1), 'GET', null, $cookie)[1];
    ft_same([1, 1], [substr_count($html, "<strong>Installation started on Sample-$id.</strong>"), substr_count($html, '1 was already started by this review.')], "and the list tells of one new installation ($step)");
    $passed("two confirmations at the same time ($step)");
}
unlink("$app/allocation");

foreach (['2026-12-07_bitdefender_provision_requests.sql', '2026-12-08_bitdefender_client_protection.sql'] as $migration) {
    mp_test_execute_sql_file($pdo, mp_test_migration($migration));
}
core_test_put("$app/client-admin", json_encode(['customer_auto_provision_enabled' => true, 'customer_provisioning_enabled' => true,
    'customer_provisioning_key_id' => 'provisioner', 'customer_provisioning_hmac_secret' => bin2hex(random_bytes(32)),
    'customer_mapping_enabled' => true, 'customer_mapping_key_id' => 'mapper', 'customer_mapping_hmac_secret' => bin2hex(random_bytes(32))]));
$route = mp_bd_workspace_url('setup', 1);
$edr = static fn(): mixed => $pdo->query('SELECT edr_mode FROM bitdefender_client_protection WHERE tenant_id=1 AND client_id=1')->fetchColumn();
[$cookie, $csrf, $file] = $signIn(1);
$form = ['action' => 'set_edr_choice', 'csrf' => $csrf, 'edr' => 'off'];
ft_same([403, false], [$submit('subscription', $route, $form, $cookie, static fn() => $signOut($cookie, $file)), $edr()], 'EDR choice after a sign-out');
[$cookie, $csrf] = $signIn(1);
ft_same([303, 'off'], [$submit('subscription', $route, ['csrf' => $csrf] + $form, $cookie, $nobody), $edr()], 'EDR choice of a signed-in admin');
$passed('a sign-out during the plan read saves no EDR choice');
$connect = static function (int $user) use ($signIn, $route, $binding, $app): array {
    [$cookie, $csrf] = $signIn($user);
    $status = ft_test_request($route, 'POST', http_build_query(['action' => 'connect_client', 'csrf' => $csrf,
        'company_ref' => $binding['company_ref'], 'confirmation' => MP_BD_CUSTOMER_CONFIRMATION]),
        ['Content-Type: application/x-www-form-urlencoded', ...$cookie])[0];
    clearstatcache();
    return [$status, is_file("$app/unexpected-service")];
};
ft_same([403, false], $connect(3), 'a technician connects no company');
ft_same([303, true], $connect(1), 'a signed-in admin\'s connection is sent at once');
$passed('only an administrator connects a company, and nothing is asked first');
[$cookie, $csrf, $file] = $signIn(1);
$known = $told('bd_provision_notice');
ft_same([403, $known], [$submit('change', $route, ['action' => 'connect_client', 'csrf' => $csrf, 'company_ref' => $binding['company_ref'], 'confirmation' => MP_BD_CUSTOMER_CONFIRMATION],
    $cookie, static fn() => core_test_put($file, serialize(['uid' => 3, 'auth_origin' => 'local']))), $told('bd_provision_notice')], 'another person in the session is not told about the connection');
$passed('what became of a client setup is told to the administrator who asked, or to nobody');
ft_same(37, $cases, 'all staff install cases ran');
echo "$cases staff install cases ran and passed\n";
