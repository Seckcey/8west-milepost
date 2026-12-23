<?php
/** Real installation POSTs and redirects in a private loopback portal with an in-memory SQLite computer. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';
require_once __DIR__ . '/../lib/bitdefender_workspace.php';

$app = core_test_root() . '/app';
// Substitute the database, signed-in technician, catalogue, benefit decision and audit sink.
// Keep the POST handler, CSRF, review expiry, refusal and session code real.
$replace = ['bootstrap.php' => ['db', 'audit'], 'auth.php' => ['require_login', 'current_user'],
    'customer_benefit_protection.php' => ['mp_cbp_context'], 'bitdefender_deploy_store.php' => ['bd_deploy_page_context']];
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    $name = basename($file);
    $source = file_get_contents($file);
    foreach ($replace[$name] ?? [] as $fn) {
        $source = str_replace("function $fn(", "function unused_$fn(", $source, $count);
        ft_same(1, $count, "fixture boundary $fn");
    }
    core_test_put("$app/lib/$name", $source);
}
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'deploy_enabled' => true, 'deploy_key_id' => 'deploy', 'deploy_hmac_secret' => bin2hex(random_bytes(32))];
core_test_put("$app/config/config.php", '<?php return ' . var_export(['security_gateway' => $gateway], true) . ';');
foreach (['bitdefender', 'agent', 'agent_bitdefender'] as $page) {
    core_test_put("$app/public/$page.php", file_get_contents(__DIR__ . "/../public/$page.php"));
}
core_test_put("$app/public/install-view.php", <<<'PHP'
<?php
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_panel.php';
require_once __DIR__ . '/../lib/bitdefender_customer_install_view.php';
require_login();
$context = bd_deploy_page_context();
$context['packages'] = [];
$sentence = mp_cbp_reason_text('benefit_member_unresolved');
header('X-Expected-Message: ' . rawurlencode($sentence));
bd_customer_install_render(['installationAgent' => ['id' => 7, 'display_name' => 'Sample', 'os_name' => 'Windows'],
    'installationContext' => $context, 'installationReview' => 'sample', 'client' => ['name' => 'Sample'],
    'installationReplacement' => ['enabled' => true, 'step' => ['state' => 'prepared', 'step_ref' => str_repeat('e', 32)]],
    'installationFlash' => $_SESSION['bd_install_notice']['flash']]);
PHP);
core_test_put("$app/fixture.php", <<<'PHP'
<?php
function db(): PDO
{
    static $db;
    if ($db) return $db;
    $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $db->exec("CREATE TABLE tenants(id,slug,status,name);
        INSERT INTO tenants VALUES(1,'8west','active','Sample IT');
        CREATE TABLE clients(id INTEGER,tenant_id INTEGER,name,suite_customer_id);
        INSERT INTO clients VALUES(1,1,'Sample',NULL);
        CREATE TABLE agents(id INTEGER,tenant_id INTEGER,client_id INTEGER,hostname,display_name,os_name,
            agent_version,capabilities_json,last_seen_at,is_archived);
        INSERT INTO agents VALUES(7,1,1,'Sample','Sample','Windows','1.32.0',NULL,NULL,0);
        CREATE TABLE users(id INTEGER,tenant_id INTEGER,role,is_active);
        INSERT INTO users VALUES(3,1,'tech',1);
        CREATE TABLE audit_log(tenant_id,user_id,agent_id,action,detail,ip,created_at)");
    return $db;
}
function require_login(): array
{
    session_start_secure();
    tenant_bind(1);
    return ['id' => 3, 'tenant_id' => 1, 'role' => 'tech'];
}
function current_user(): ?array
{
    $user = require_login();
    // The case where someone else signed in while the request was waiting: the row read first is still user 3.
    $_SESSION['uid'] = $_SESSION['test_other_user'] ?? $user['id'];
    return $user;
}
function audit($user, $agent, $action, $detail = ''): void
{
    if ($action === 'bitdefender_deploy_refused') file_put_contents(__DIR__ . '/refusal', $detail);
}
function mp_cbp_context(): array
{
    if (!empty($_SESSION['test_benefit_context'])) return [];
    throw new MpCbpRefused('benefit_member_unresolved');
}
function bd_deploy_page_context(...$ignored): array
{
    $customer = '00000000-0000-4000-8000-000000000001';
    $deployment = isset($_GET['state']) ? ['state' => $_GET['state'], 'state_reason' => '',
        'package_name' => 'Sample', 'created_at' => '2026-12-19 12:00:00'] : null;
    return ['customer' => str_contains($_SERVER['SCRIPT_NAME'], 'agent_bitdefender') ? null : [
        'owner' => ['id' => 7, 'tenant_id' => 1, 'client_id' => 1, 'suite_customer_id' => $customer],
        'binding' => ['tenant' => '8west', 'customer_id' => $customer, 'mapping_revision' => 1, 'company_ref' => 'cmp_' . str_repeat('a', 32)], 'evidence' => null],
        'deployment' => $deployment, 'history' => [], 'provider_endpoint' => null, 'catalogue_error' => null,
        'may_request' => true, 'eligibility' => ['ok' => true, 'reason' => ''],
        'packages' => [['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Sample', 'facts_hash' => 'sample']]];
}
PHP);
core_test_put("$app/public/panel.php", <<<'PHP'
<?php
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_panel.php';
$user = require_login();
if (isset($_GET['unknown_refusal'])) {
    echo bd_deploy_refuse(['id' => 3], ['id' => 7], 'unrecognized')[1];
    exit;
}
echo bd_deploy_render_panel(['customer' => null] + bd_deploy_page_context(), csrf_token(), ['id' => 7, 'os_name' => 'Windows'], null, $user);
PHP);
putenv('MILEPOST_TEST_HTTP_BIND=127.0.0.1');
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/fixture.php", '-d', 'session.serialize_handler=php_serialize']);
$pass = $fail = 0;
foreach (['expired review' => 7, 'bad CSRF' => 7, 'unknown agent' => 99] as $case => $agent) {
    $sid = bin2hex(random_bytes(16));
    $csrf = bin2hex(random_bytes(32));
    $token = bin2hex(random_bytes(24));
    $session = "$app/sess_$sid";
    core_test_put($session, serialize(['csrf' => $csrf, 'bd_customer_reviews' => [
        $token => ['expires' => time() + ($case === 'expired review' ? -1 : 900)],
    ]]));
    $post = ['csrf' => $case === 'bad CSRF' ? 'wrong' : $csrf, 'action' => 'install_computer',
        'review_token' => $token, 'package_ref' => 'pkg_' . str_repeat('a', 32), 'confirm' => 'INSTALL BITDEFENDER'];
    $url = bd_customer_install_url(1, $agent);
    [$status, $body, $headers] = ft_test_request(explode('#', $url)[0], 'POST', http_build_query($post),
        ['Content-Type: application/x-www-form-urlencoded', "Cookie: EIGHTWEST_RMM=$sid"]);
    $notice = unserialize(file_get_contents($session), ['allowed_classes' => false])['bd_install_notice'] ?? null;
    $text = is_string($notice) ? $notice : ($notice['flash'][1] ?? '');
    $ok = $status === 303 && ($headers['location'] ?? '') === $url && trim($body) !== 'Unavailable'
        && trim($text) !== '' && trim($text) !== 'Unavailable';
    if ($case === 'expired review') {
        $ok = $ok && $text === 'That review expired. Reviews last 15 minutes. Review the installation again.';
    }
    if ($ok) { $pass++; echo "PASS  $case redirects with a notice\n"; }
    else { $fail++; echo "FAIL  $case needs a 303 and a visible notice (HTTP $status)\n"; }
}
function refusal_check(bool $ok, string $case): void
{
    global $pass, $fail;
    if ($ok) { $pass++; echo "PASS  $case\n"; }
    else { $fail++; echo "FAIL  $case\n"; }
}
$cookie = ["Cookie: EIGHTWEST_RMM=$sid"];
$headers = ['Content-Type: application/x-www-form-urlencoded', ...$cookie];
core_test_put($session, serialize(['csrf' => $csrf]));
[$status] = ft_test_request(explode('#', bd_customer_install_url(1, 99))[0], 'POST',
    http_build_query(['csrf' => 'wrong'] + $post), $headers);
refusal_check($status === 403 && !isset(unserialize(file_get_contents($session), ['allowed_classes' => false])['bd_install_notice']),
    'an invalid form for a missing computer does not set a session notice');
$customer = '00000000-0000-4000-8000-000000000001';
core_test_put($session, serialize(['csrf' => $csrf, 'bd_customer_reviews' => [$token => [
    'expires' => time() + 900, 'owner' => ['id' => 7, 'tenant_id' => 1, 'client_id' => 1, 'suite_customer_id' => $customer],
    'binding' => ['tenant' => '8west', 'customer_id' => $customer, 'mapping_revision' => 1, 'company_ref' => 'cmp_' . str_repeat('a', 32)],
    'packages' => [['package_ref' => $post['package_ref'], 'facts_hash' => 'sample']],
]]]));
[$status] = ft_test_request(explode('#', bd_customer_install_url(1, 7))[0], 'POST', http_build_query($post), $headers);
refusal_check($status === 303 && file_get_contents("$app/refusal") === 'reason=benefit_refused sub=benefit_member_unresolved',
    'benefit refusal records its precise sub-reason');
$before = time();
[$status, $html, $response] = ft_test_request('install-view.php', 'GET', null, $cookie);
$sentence = rawurldecode($response['x-expected-message'] ?? '');
refusal_check($status === 200 && $sentence !== '' && preg_match('/<p role="alert" class="alert">([^<]+)<\/p>/', $html, $match)
    && html_entity_decode($match[1], ENT_QUOTES) === $sentence && strpos($html, 'role="alert"') < strpos($html, '<dl'),
    'installation starts with the full benefit refusal in an error alert');
refusal_check(str_contains($html, 'data-bd-install-form="7"'), 'client installation form opens progress');
refusal_check(preg_match_all('/<form[^>]*data-bd-install-form="7"[^>]*data-bd-since="(\d+)"/', $html, $times) === 2
    && min($times[1]) >= $before && max($times[1]) <= time(), 'client and replacement forms carry the server render time');

// Pass the context gate and reach the real intent check. The review has no confirmation receipt key.
$state = unserialize(file_get_contents($session), ['allowed_classes' => false]);
$state['test_benefit_context'] = true;
core_test_put($session, serialize($state));
$installUrl = explode('#', bd_customer_install_url(1, 7))[0];
[$status] = ft_test_request($installUrl, 'POST', http_build_query($post), $headers);
refusal_check($status === 303 && file_get_contents("$app/refusal") === 'reason=benefit_refused sub=customer_request_changed',
    'benefit refusal inside the request preserves the specific reason');
$state['test_other_user'] = 4;
unset($state['bd_install_notice']);
core_test_put($session, serialize($state));
[$status] = ft_test_request($installUrl, 'POST', http_build_query($post), $headers);
refusal_check($status === 403 && file_get_contents("$app/refusal") === 'reason=customer_authorization_changed',
    'a session that belongs to someone else after the wait installs nothing');
[$computerStatus] = ft_test_request('agent.php?id=7', 'POST', http_build_query(['csrf' => $csrf, 'action' => 'bitdefender_deploy', 'confirm' => 'wrong']), $headers);
refusal_check($computerStatus === 403 && array_intersect_key(unserialize(file_get_contents($session), ['allowed_classes' => false]), ['bd_install_notice' => 1, 'bd_deploy_notice' => 1]) === [],
    'and is told nothing about it, on neither page');
unset($state['test_other_user']);
core_test_put($session, serialize($state));
$proposal = ['action' => 'replacement_propose', 'replaces_agent_id' => '6'] + $post;
[$status] = ft_test_request($installUrl, 'POST', http_build_query($proposal), $headers);
refusal_check($status === 303 && file_get_contents("$app/refusal") === 'reason=benefit_refused sub=replacement_not_admitted',
    'a disabled replacement proposal preserves the specific reason');

$post = ['csrf' => $csrf, 'action' => 'bitdefender_deploy', 'confirm' => 'wrong'];
[$status, , $response] = ft_test_request('agent.php?id=7', 'POST', http_build_query($post), $headers);
$notice = unserialize(file_get_contents($session), ['allowed_classes' => false])['bd_deploy_notice'] ?? [];
$sentence = 'The installation was not confirmed. Open the page again and press the confirm button.';
refusal_check(in_array($status, [302, 303], true) && ($response['location'] ?? '') === 'agent.php?id=7&tab=actions#bitdefender-deploy'
    && str_contains(json_encode($notice), $sentence) && file_get_contents("$app/refusal") === 'reason=confirmation_mismatch',
    'computer refusal returns to the panel and preserves the ordinary audit detail');
foreach ([1, 0] as $count) {
    $before = time();
    [$status, $html] = ft_test_request('agent_bitdefender.php?id=7', 'GET', null, $cookie);
    refusal_check(preg_match('/<form[^>]*data-bd-install-form="7"[^>]*data-bd-since="(\d+)"/', $html, $time)
        && $time[1] >= $before && $time[1] <= time(), 'computer installation form carries the server render time');
    refusal_check($status === 200 && substr_count($html, $sentence) === $count
        && (!$count || preg_match('/id="bitdefender-deploy".*role="status"[^>]*>' . preg_quote($sentence, '/') . '/s', $html)),
        "panel renders the refusal $count times");
}
foreach (['', 'installing', 'failed', 'succeeded', 'unknown', 'canceled'] as $state) {
    [$status, $html] = ft_test_request('panel.php' . ($state ? "?state=$state" : ''), 'GET', null, $cookie);
    refusal_check($status === 200 && str_contains($html, 'data-bd-install-form="7"')
        && str_contains($html, 'Watch progress') === ($state === 'installing'), "install form and watch link for state '$state'");
}
[$status, $html] = ft_test_request('panel.php?unknown_refusal=1', 'GET', null, $cookie);
refusal_check($status === 200 && $html === 'This computer cannot receive a Bitdefender deployment right now.',
    'an unmapped refusal still reports the refusal');
foreach (ft_test_errors($app) as $error) { $fail++; echo "FAIL  fixture: $error\n"; }
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
