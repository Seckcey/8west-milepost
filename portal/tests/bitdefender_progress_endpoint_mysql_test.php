<?php
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'deploy_enabled' => true, 'deploy_key_id' => 'deploy', 'deploy_hmac_secret' => bin2hex(random_bytes(32))];
[$db, $app, $cookies] = computer_test_portal(['bitdefender_progress', 'bitdefender_progress_view'], ['security_gateway' => $gateway]);
foreach (['customer', 'staff'] as $index) {
    foreach (["$index-index.json", 'help-manifest.json'] as $file) {
        $path = "resources/help/$index/$file";
        core_test_put("$app/$path", file_get_contents(__DIR__ . "/../$path"));
    }
}
// Record attempts even when the caller catches the transport exception.
$path = "$app/lib/security_gateway.php";
$source = preg_replace('/function mp_security_gateway_(?:protection_)?transport\([^)]*\): array\s*\{/',
    '$0' . "\n" . 'file_put_contents(APP_ROOT . "/gateway-called", "called"); throw new RuntimeException("Unexpected gateway read");',
    file_get_contents($path), -1, $count);
ft_same(2, $count, 'both gateway transports intercepted');
core_test_put($path, $source);
mp_test_execute_sql_file($db, mp_test_migration('2026-09-11_bitdefender_deployments.sql'));
$created = time() - 120;
$insert = $db->prepare('INSERT INTO bitdefender_deployments
    (id,tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)');
foreach ([1, 2] as $tenant) {
    $insert->execute([$tenant, $tenant, $tenant, 'pkg_' . str_repeat('a', 32), 'Sample', 'awaiting_enrollment',
        "sample-$tenant", "install-$tenant", $tenant, bin2hex(random_bytes(32)), gmdate('Y-m-d H:i:s', $created)]);
}
$db->exec("INSERT INTO bitdefender_deployment_events(tenant_id,deployment_id,from_state,to_state,source)
    VALUES (1,1,'installing','awaiting_enrollment','agent')");
$address = ft_test_http_start($app, ['-d', 'session.serialize_handler=php']);
$read = static fn(string $query, int $uid = 3) =>
    ft_test_request("bitdefender_progress.php?$query", 'GET', null, $cookies[$uid] ?? []);
foreach ([3 => 'technician', 1 => 'admin'] as $uid => $role) {
    [$status, $body, $headers] = $read('id=1', $uid);
    ft_same(200, $status, "$role reads progress");
    ft_check(str_contains($headers['cache-control'] ?? '', 'no-store'), 'no-store');
    $view = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
    ft_same(true, $view['found'], 'deployment found');
    ft_same(1, $view['deployment']['id'], 'local deployment');
    ft_same('agent', $view['events'][0]['source'], 'history included');
}
ft_same(401, $read('id=1', 0)[0], 'signed out');
ft_same(404, $read('id=2')[0], 'other tenant');
foreach ([5 => true, 6 => false] as $offset => $found) {
    [$status, $body] = $read('id=1&since=' . ($created + $offset));
    ft_same(200, $status, 'filtered read');
    ft_same($found, json_decode($body, true, 16, JSON_THROW_ON_ERROR)['found'], "since offset $offset");
}
foreach (['id=1', 'id=1&since=' . $created] as $query) {
    $url = "bitdefender_progress_view.php?$query";
    [$status, , $headers] = ft_test_request($url, 'GET', null, []);
    ft_same(302, $status, 'signed out page redirects to sign-in');
    ft_same('login.php?return=' . rawurlencode($url), $headers['location'], 'sign-in preserves the window URL');
    [$status, $body, $headers] = ft_test_request($url, 'GET', null, $cookies[3]);
    ft_same(200, $status, 'technician opens progress window');
    ft_check(str_contains($headers['cache-control'] ?? '', 'no-store'), 'window no-store');
    ft_check(preg_match('~<header>\s*<h1>Bitdefender installation</h1>\s*<a class="mp-help-link" target="_blank" rel="noopener" href="help.php#mp-bitdefender-install"~', $body) === 1,
        'installation guide opens separately beside the popup heading');
    ft_check(str_contains($body, 'bitdefender-progress.js'), 'standalone window loads progress script');
}
ft_same(404, ft_test_request('bitdefender_progress_view.php?id=2', 'GET', null, $cookies[3])[0], 'other tenant window');
ft_check(!file_exists("$app/gateway-called"), 'progress never calls the gateway');
echo "PASS  scoped Bitdefender progress, history, cache policy and start time without gateway reads\n";
