<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_customers.php';
$checks = 0;
function bd_customer_check(bool $ok, string $message): void { global $checks; if (!$ok) { fwrite(STDERR, "FAIL: $message\n"); exit(1); } $checks++; }
$config = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'key_id' => 'reader', 'hmac_secret' => str_repeat('r', 32), 'tenant_slugs' => ['tenant-a'],
    'customer_companies_enabled' => true, 'customer_mapping_enabled' => true, 'customer_tenant_slugs' => ['tenant-a'],
    'customer_mapping_key_id' => 'client-mapper', 'customer_mapping_hmac_secret' => str_repeat('m', 32)];
$uuid = '01234567-89ab-4def-8123-456789abcdef'; $ref = 'cmp_' . str_repeat('a', 32); $refB = 'cmp_' . str_repeat('b', 32);
$now = time(); $timestamp = gmdate('c', $now);
$catalogue = ['source_mode' => 'live', 'connection' => ['display_name' => 'Example MSP', 'verified_at' => $timestamp],
    'companies' => [['company_ref' => $ref, 'display_name' => 'Customer A', 'verified_at' => $timestamp, 'available' => true]], 'bindings' => []];
$binding = ['customer_id' => $uuid, 'company_ref' => $ref, 'mapping_revision' => 1, 'created_at' => $timestamp];
$client = ['id' => 21, 'suite_customer_id' => $uuid]; $admin = ['id' => 7, 'role' => 'admin'];
$input = ['company_ref' => $ref, 'confirmation' => MP_BD_CUSTOMER_CONFIRMATION];
$calls = [];
$readTransport = static function ($url, $headers, $timeout, $max, $method, $body) use (&$calls, $catalogue): array {
    $calls[] = compact('url','headers','timeout','max','method','body'); return ['status' => 200, 'body' => json_encode($catalogue), 'error' => ''];
};
$writeTransport = static function ($url, $headers, $timeout, $max, $method, $body) use (&$calls, $binding): array {
    $calls[] = compact('url','headers','timeout','max','method','body'); return ['status' => 200, 'body' => json_encode(['binding' => $binding, 'duplicate' => false]), 'error' => ''];
};
bd_customer_check(mp_bd_customer_config([]) === null, 'feature defaults off');
bd_customer_check(mp_bd_customer_deployment_pending($config, 'tenant-a'), 'new company mode blocks legacy account deployment');
bd_customer_check(!mp_bd_customer_deployment_pending($config, 'tenant-b') && !mp_bd_customer_deployment_pending([], 'tenant-a'), 'legacy pilot remains unchanged outside the new tenant gate');
bd_customer_check(mp_bd_customer_config($config, true) !== null, 'complete separate configuration');
foreach (['customer_companies_enabled', 'customer_mapping_enabled'] as $flag) {
    $bad = $config; $bad[$flag] = 'true'; bd_customer_check(mp_bd_customer_config($bad, true) === null, 'literal-true gate ' . $flag);
}
foreach ([[], ['tenant-b'], ['tenant-a','tenant-a'], [['tenant-a']]] as $tenants) {
    $bad = $config; $bad['customer_tenant_slugs'] = $tenants; bd_customer_check(mp_bd_customer_config($bad) === null, 'explicit unique scoped tenant list');
}
foreach (['', 'action_', 'deploy_'] as $prefix) {
    $bad = $config; $bad[$prefix . 'key_id'] = $bad['customer_mapping_key_id']; bd_customer_check(mp_bd_customer_config($bad, true) === null, 'identity not reused ' . $prefix);
    $bad = $config; $bad[$prefix . 'hmac_secret'] = $bad['customer_mapping_hmac_secret']; bd_customer_check(mp_bd_customer_config($bad, true) === null, 'secret not reused ' . $prefix);
}
$form = $input + ['csrf' => str_repeat('c',64), 'action' => 'connect_client'];
bd_customer_check(mp_bd_customer_form_valid($form, ['csrf' => str_repeat('c',64)]), 'matching session form');
foreach ([[], ['csrf' => ''], ['csrf' => []], ['csrf' => str_repeat('d',64)]] as $session) bd_customer_check(!mp_bd_customer_form_valid($form, $session), 'missing or invalid session token rejected');
$bad = $form; $bad['csrf'] = []; bd_customer_check(!mp_bd_customer_form_valid($bad, ['csrf' => str_repeat('c',64)]), 'array CSRF refused');
$bad = $form; $bad['customer_id'] = $uuid; bd_customer_check(!mp_bd_customer_form_valid($bad, ['csrf' => str_repeat('c',64)]), 'browser cannot supply customer UUID');
bd_customer_check(mp_bd_customer_read('tenant-a', $config, $readTransport, $now)['ok'], 'read catalogue accepted');
bd_customer_check($calls[0]['method'] === 'GET' && str_ends_with($calls[0]['url'], '/v1/tenants/tenant-a/customer-companies'), 'exact reader route');
bd_customer_check($calls[0]['timeout'] === 15 && mp_security_gateway_config($config)['timeout_seconds'] === 5, 'hierarchy proof has a bounded budget without slowing normal reader requests');
bd_customer_check(!mp_bd_customer_read('tenant-b', $config, $readTransport)['ok'] && count($calls) === 1, 'foreign tenant never reaches transport');
$normalized = mp_bd_customer_catalogue($catalogue, $now);
bd_customer_check($normalized !== null && $normalized['companies'][$ref]['available'], 'fresh verified company available');
$boundCalls = [];
$boundTransport = static function ($url, $headers, $timeout, $max, $method) use (&$boundCalls, &$status, &$list): array {
    $boundCalls[] = [$method, basename($url)];
    return ['status' => $status, 'body' => json_encode($list), 'error' => ''];
};
bd_customer_check(mp_bd_customer_bound_from(null, 'bad') === false && mp_bd_customer_bound_from(null, $uuid) === null,
    'only an invalid identity proves disconnection without a catalogue');
$otherTenant = ['tenant_slugs' => ['tenant-a', 'tenant-b'], 'customer_tenant_slugs' => ['tenant-b']];
foreach ([['bad', []], [$uuid, ['customer_companies_enabled' => false]], [$uuid, $otherTenant]] as [$id, $overrides]) {
    bd_customer_check(mp_bd_customer_bound('tenant-a', $id, $overrides + $config, $boundTransport, $now) === false
        && $boundCalls === [], 'local disconnection needs no read');
}
foreach ([[503, null], [409, null], [200, false], [200, true]] as [$status, $expected]) {
    $boundCalls = [];
    $list = ['bindings' => $expected ? [$binding] : []] + $catalogue;
    $validated = $status === 200 ? mp_bd_customer_catalogue($list, $now) : null;
    bd_customer_check(mp_bd_customer_bound_from($validated, $uuid) === $expected, 'use only validated links');
    bd_customer_check(mp_bd_customer_bound('tenant-a', $uuid, $config, $boundTransport, $now) === $expected
        && $boundCalls === [['GET', 'customer-companies']], "one companies read, HTTP $status");
}
$status = 200;
foreach (['mock' => ['source_mode' => 'mock'] + $catalogue,
    'orphan' => ['bindings' => [['company_ref' => $refB] + $binding]] + $catalogue] as $case => $list) {
    $boundCalls = [];
    bd_customer_check(mp_bd_customer_catalogue($list, $now) === null
        && mp_bd_customer_bound('tenant-a', $uuid, $config, $boundTransport, $now) === null
        && $boundCalls === [['GET', 'customer-companies']], "HTTP 200 with $case catalogue leaves the link unknown");
}
foreach (['mock', ''] as $source) { $bad = $catalogue; $bad['source_mode'] = $source; bd_customer_check(mp_bd_customer_catalogue($bad, $now) === null, 'source evidence preserved'); }
foreach (['external_company_id', 'credential', 'installation_link'] as $key) {
    $bad = $catalogue; $bad['companies'][0][$key] = 'private'; bd_customer_check(mp_bd_customer_catalogue($bad, $now) === null, 'private extra field rejected');
}
$bad = $catalogue; $bad['companies'][] = $bad['companies'][0]; bd_customer_check(mp_bd_customer_catalogue($bad, $now) === null, 'duplicate company ref rejected');
foreach ([$now - 901, $now + 20] as $at) {
    $bad = $catalogue; $bad['companies'][0]['verified_at'] = gmdate('c', $at); bd_customer_check(!mp_bd_customer_catalogue($bad, $now)['companies'][$ref]['available'], 'stale or future evidence unavailable');
}
$bad = $catalogue; $bad['bindings'] = [$binding, $binding]; bd_customer_check(mp_bd_customer_catalogue($bad, $now) === null, 'duplicate binding refused');
$bad = $catalogue; $bad['bindings'] = [$binding]; $bad['bindings'][0]['company_ref'] = $refB; bd_customer_check(mp_bd_customer_catalogue($bad, $now) === null, 'orphan binding refused');
foreach (['', '1', strtoupper($uuid)] as $invalid) bd_customer_check(!mp_bd_customer_uuid_valid($invalid), 'customer ID canonical');
foreach (['tech', 'client', ''] as $role) { $user = $admin; $user['role'] = $role; bd_customer_check(!mp_bd_customer_connect('tenant-a', $client, $user, $input, $config, $writeTransport)['ok'] && count($calls) === 1, 'non-admin never reaches write'); }
$bad = $input; $bad['confirmation'] = 'yes'; bd_customer_check(!mp_bd_customer_connect('tenant-a', $client, $admin, $bad, $config, $writeTransport)['ok'], 'exact confirmation required');
$bad = $input; $bad['actor'] = $admin; bd_customer_check(!mp_bd_customer_connect('tenant-a', $client, $admin, $bad, $config, $writeTransport)['ok'], 'browser cannot supply actor');
bd_customer_check(!mp_security_gateway_request('tenant-a', 'customer_binding', mp_security_gateway_config($config), $writeTransport, null, null, $uuid, $input)['ok'], 'reader cannot PUT');
$generic = mp_security_gateway_config($config); $generic['can_mutate'] = true;
bd_customer_check(!mp_security_gateway_request('tenant-a', 'customer_binding', $generic, $writeTransport, null, null, $uuid, $input)['ok'], 'generic action permission cannot PUT company mapping');
bd_customer_check(mp_bd_customer_connect('tenant-a', $client, $admin, $input, $config, $writeTransport)['ok'], 'mapping accepted');
$sent = $calls[array_key_last($calls)]; $body = json_decode($sent['body'], true);
bd_customer_check($sent['method'] === 'PUT' && str_ends_with($sent['url'], '/customers/' . $uuid . '/company'), 'server-owned UUID in exact PUT path');
bd_customer_check(in_array('X-8West-Key-Id: client-mapper', $sent['headers'], true) && in_array('Content-Type: application/json', $sent['headers'], true), 'dedicated signed JSON mapping request');
bd_customer_check($body['actor'] === ['type' => 'milepost_user','id' => '7','role' => 'admin'] && $body['company_ref'] === $ref, 'actor derived from authenticated user');
$wrongTransport = static function () use ($binding): array { $wrong = $binding; $wrong['customer_id'] = '11234567-89ab-4def-8123-456789abcdef'; return ['status' => 200, 'body' => json_encode(['binding' => $wrong, 'duplicate' => false]), 'error' => '']; };
bd_customer_check(!mp_bd_customer_connect('tenant-a', $client, $admin, $input, $config, $wrongTransport)['ok'], 'wrong customer acknowledgement refused');
require_once __DIR__ . '/../lib/bitdefender_workspace.php';
require_once __DIR__ . '/../lib/bitdefender_customer_view.php';
function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
function csrf_token(): string { return str_repeat('c', 64); }
$model = ['customerVisible' => true, 'customerCanMap' => true, 'clientId' => 21,
    'client' => $client + ['name' => '<script>client</script>'], 'customerCatalogue' => $normalized];
$render = static function(array $m): string { ob_start(); mp_bd_customer_render($m); return ob_get_clean(); };
$html = $render($model);
bd_customer_check(str_contains($html, 'Connect client') && str_contains($html, 'name="company_ref"'), 'admin can choose verified company');
bd_customer_check(!str_contains($html, '<script>') && str_contains($html, '&lt;script&gt;'), 'client names are escaped');
bd_customer_check(!str_contains($html, $uuid) && !str_contains($html, 'name="actor"'), 'customer identity and actor stay out of form');
$off = $model; $off['customerVisible'] = false; bd_customer_check($render($off) === '', 'off gate hides new controls');
$tech = $model; $tech['customerCanMap'] = false; bd_customer_check(!str_contains($render($tech), '<form'), 'tech cannot render a mapping form');
$missing = $model; unset($missing['client']['suite_customer_id']); bd_customer_check(!str_contains($render($missing), '<form') && str_contains($render($missing), 'identity is not ready'), 'missing shared identity blocks mapping');
$linked = $catalogue; $linked['bindings'] = [$binding]; $connected = $model; $connected['customerCatalogue'] = mp_bd_customer_catalogue($linked, $now);
bd_customer_check(str_contains($render($connected), 'Connected and verified') && !str_contains($render($connected), '<form'), 'saved mapping cannot silently reassign');
$linked['companies'][0]['available'] = false; $connected['customerCatalogue'] = mp_bd_customer_catalogue($linked, $now);
bd_customer_check(str_contains($render($connected), 'Connection needs review'), 'unavailable company never appears verified');
$other = $binding; $other['customer_id'] = '11234567-89ab-4def-8123-456789abcdef'; $linked = $catalogue; $linked['bindings'] = [$other]; $taken = $model; $taken['customerCatalogue'] = mp_bd_customer_catalogue($linked, $now);
bd_customer_check(!str_contains($render($taken), '<form') && str_contains($render($taken), 'There is no free Bitdefender company to choose.'), 'another client company is not offered');
$directoryClients = [
    ['id' => 21, 'name' => 'Customer <A>', 'suite_customer_id' => $uuid],
    ['id' => 22, 'name' => 'Customer B', 'suite_customer_id' => '11234567-89ab-4def-8123-456789abcdef'],
    ['id' => 23, 'name' => 'Setup needed', 'suite_customer_id' => null],
];
$linked = $catalogue; $linked['bindings'] = [$binding];
$directoryData = mp_bd_customer_catalogue($linked, $now);
$directory = mp_bd_customer_directory($directoryClients, $directoryData);
bd_customer_check(array_column($directory['rows'], 'state') === ['connected', 'not_connected', 'setup_needed'], 'directory distinguishes mapped, unmapped and missing identity');
bd_customer_check($directory['connected'] === 1 && $directory['needs_setup'] === 2, 'connection counts do not imply protection counts');
bd_customer_check(!str_contains(json_encode($directory), $uuid) && !str_contains(json_encode($directory), $ref), 'directory contains display evidence, not customer UUIDs or provider references');
$unavailable = mp_bd_customer_directory($directoryClients, null);
bd_customer_check($unavailable['connected'] === 0 && $unavailable['rows'][0]['state'] === 'unavailable', 'read failure never claims unmapped or connected');
$stale = $linked; $stale['companies'][0]['verified_at'] = gmdate('c', $now - 901);
$staleDirectory = mp_bd_customer_directory($directoryClients, mp_bd_customer_catalogue($stale, $now));
bd_customer_check($staleDirectory['connected'] === 0 && $staleDirectory['rows'][0]['state'] === 'needs_review', 'stale mapped company requires review');
$directoryModel = ['customerVisible' => true, 'customerCanMap' => true, 'client' => null,
    'clients' => $directoryClients, 'customerCatalogue' => $directoryData];
$html = $render($directoryModel);
bd_customer_check(str_contains($html, '<a href="bitdefender.php?tab=setup&amp;client_id=22">Connect Bitdefender</a>') && str_contains($html, '<a href="bitdefender.php?tab=setup&amp;client_id=23">Review setup</a>'), 'unmapped client has a direct scoped connection action');
bd_customer_check(str_contains($html, '<a href="bitdefender.php?tab=computers&amp;client_id=21">View packages &amp; computers</a>'), 'a connected client opens its computers');
bd_customer_check(str_contains($html, 'Customer &lt;A&gt;') && !str_contains($html, 'Customer <A>'), 'directory escapes client names');
bd_customer_check(!str_contains($html, '<form') && !str_contains($html, $uuid), 'directory provides navigation only and cannot submit bulk mappings');
$directoryModel['customerCanMap'] = false; $html = $render($directoryModel);
bd_customer_check(!str_contains($html, 'Connect Bitdefender') && !str_contains($html, 'Add a Milepost client'), 'read-only staff see review actions without write controls');
$unread = ['customerCatalogue' => null, 'catalogueNote' => 'Not <checked> yet.'];
bd_customer_check(str_contains($render($unread + $directoryModel), 'Not &lt;checked&gt; yet.') && str_contains($render($unread + $model), 'Not &lt;checked&gt; yet.')
    && !str_contains($render($unread + $model), '<form'), 'an unread company list says why, and nothing can be chosen from it');
bd_customer_check(str_contains($render($model), 'Company missing from the list?') && str_contains($render($model), 'press Check now'), 'unmapped client has actionable company preparation and refresh guidance');
bd_customer_check(str_contains($render($model), 'method="post" action="bitdefender.php?tab=setup&amp;client_id=21"') && str_contains($render($model), '<a href="bitdefender.php?tab=setup&amp;client_id=0">'), 'the connection form and the way back stay in Client setup');
$connected['customerCatalogue'] = $directoryData;
bd_customer_check(str_contains($render($connected), 'tab=products&amp;client_id=21') && str_contains($render($connected), '<a href="bitdefender.php?tab=computers&amp;client_id=21">Choose a computer</a>'), 'verified connection offers its own packages and computers');
$many = array_fill(0, 1001, $directoryClients[1]);
bd_customer_check(count(mp_bd_customer_directory($many, $directoryData)['rows']) === 1000 && mp_bd_customer_directory($many, $directoryData)['truncated'], 'directory bounds and labels displayed counts');

echo "BITDEFENDER CUSTOMER TESTS PASSED ($checks checks)\n";
