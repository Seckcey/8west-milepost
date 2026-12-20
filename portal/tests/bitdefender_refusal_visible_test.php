<?php
/** Real installation POSTs and redirects in a private loopback portal with an in-memory SQLite computer. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';
require_once __DIR__ . '/../lib/bitdefender_workspace.php';

$app = core_test_root() . '/app';
// Substitute only the database, signed-in technician and package catalogue in the disposable copy.
// Keep the POST handler, CSRF, review expiry, refusal and session code real.
$replace = ['bootstrap.php' => 'db', 'auth.php' => 'require_login', 'bitdefender_deploy_store.php' => 'bd_deploy_page_context'];
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    $name = basename($file);
    $source = file_get_contents($file);
    if (isset($replace[$name])) {
        $fn = $replace[$name];
        $source = str_replace("function $fn(", "function unused_$fn(", $source, $count);
        ft_same(1, $count, "fixture boundary $fn");
    }
    core_test_put("$app/lib/$name", $source);
}
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'deploy_enabled' => true, 'deploy_key_id' => 'deploy', 'deploy_hmac_secret' => bin2hex(random_bytes(32))];
core_test_put("$app/config/config.php", '<?php return ' . var_export(['security_gateway' => $gateway], true) . ';');
core_test_put("$app/public/bitdefender.php", file_get_contents(__DIR__ . '/../public/bitdefender.php'));
core_test_put("$app/fixture.php", <<<'PHP'
<?php
function db(): PDO
{
    static $db;
    if ($db) return $db;
    $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $db->exec("CREATE TABLE tenants(id,slug,status);
        INSERT INTO tenants VALUES(1,'8west','active');
        CREATE TABLE clients(id INTEGER,tenant_id INTEGER,name,suite_customer_id);
        INSERT INTO clients VALUES(1,1,'Sample',NULL);
        CREATE TABLE agents(id INTEGER,tenant_id INTEGER,client_id INTEGER,hostname,display_name,os_name,
            agent_version,capabilities_json,last_seen_at,is_archived);
        INSERT INTO agents VALUES(7,1,1,'Sample','Sample','Windows','1.32.0',NULL,NULL,0);
        CREATE TABLE audit_log(tenant_id,user_id,agent_id,action,detail,ip,created_at)");
    return $db;
}
function require_login(): array
{
    session_start_secure();
    tenant_bind(1);
    return ['id' => 3, 'tenant_id' => 1, 'role' => 'tech'];
}
function bd_deploy_page_context(): array
{
    return ['customer' => ['owner' => ['id' => 7, 'tenant_id' => 1, 'client_id' => 1], 'binding' => []],
        'eligibility' => ['ok' => true, 'reason' => ''], 'packages' => [['package_ref' => 'pkg_' . str_repeat('a', 32)]]];
}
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
foreach (ft_test_errors($app) as $error) { $fail++; echo "FAIL  fixture: $error\n"; }
echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
