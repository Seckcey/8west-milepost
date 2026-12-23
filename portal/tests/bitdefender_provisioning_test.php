<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit;
require_once __DIR__.'/../lib/bitdefender_provisioning.php';
$n=0;
function provision_check(bool $ok,string $name): void {global $n;$n++;if(!$ok)throw new RuntimeException($name);}
$raw=['enabled'=>true,'base_url'=>'https://gateway.example.test','key_id'=>'reader','hmac_secret'=>str_repeat('r',32),'tenant_slugs'=>['tenant-a'],
 'customer_companies_enabled'=>true,'customer_tenant_slugs'=>['tenant-a'],'customer_provisioning_enabled'=>true,'customer_provisioning_key_id'=>'creator','customer_provisioning_hmac_secret'=>str_repeat('p',32)];
$config=mp_bd_provision_config($raw);
provision_check($config!==null && $config['can_mutate']===false,'narrow write identity');
$bad=$raw;$bad['customer_provisioning_enabled']=false;provision_check(mp_bd_provision_config($bad)===null,'default off');
$bad=$raw;$bad['customer_provisioning_hmac_secret']=$raw['hmac_secret'];provision_check(mp_bd_provision_config($bad)===null,'reader key cannot become writer');
$admin=['id'=>7,'role'=>'admin'];
$input=['kind'=>'company','name'=>'New Client','protection_model'=>'mspSecurePlus','confirmation'=>'CREATE BITDEFENDER CLIENT'];
$payload=mp_bd_provision_payload($input,$admin);
provision_check($payload!==null && $payload['actor']['role']==='admin','company payload');
provision_check(mp_bd_provision_payload($input,['id'=>7,'role'=>'tech'])===null,'tech denied');
$bad=$input;$bad['confirmation']='yes';provision_check(mp_bd_provision_payload($bad,$admin)===null,'exact confirmation');
$bad=$input;$bad['protection_model']='unapproved';provision_check(mp_bd_provision_payload($bad,$admin)===null,'closed product vocabulary');
$bad=$input;$bad['name']=['array'];provision_check(mp_bd_provision_payload($bad,$admin)===null,'malformed name rejected');
$package=['kind'=>'package','name'=>'Client Windows','modules'=>['antimalware','edrSensor'],'remove_competitors'=>'1','confirmation'=>'CREATE BITDEFENDER PACKAGE'];
$p=mp_bd_provision_payload($package,$admin);
provision_check($p!==null && count($p['modules'])===8 && $p['modules']['edrSensor']===true && $p['modules']['firewall']===false,'all modules explicit');
provision_check($p['remove_competitors']===true && $p['scan_before_install']===false,'installation choices explicit');
$bad=$package;$bad['modules'][]='uninstallPassword';provision_check(mp_bd_provision_payload($bad,$admin)===null,'unsupported modules rejected');
$bad=$package;$bad['modules']=['edrSensor'];provision_check(mp_bd_provision_payload($bad,$admin)===null,'antimalware required');
$uuid='01234567-89ab-4def-8123-456789abcdef';
$op=['operation_ref'=>'op_'.str_repeat('a',32),'customer_id'=>$uuid,'kind'=>'company','name'=>'New Client','state'=>'created','created_at'=>'2026-09-22T12:00:00Z','updated_at'=>'2026-09-22T12:00:00Z'];
provision_check(mp_bd_provision_operation($op,$uuid)!==null,'operation decoded');
$bad=$op;$bad['external_id']='private';provision_check(mp_bd_provision_operation($bad,$uuid)===null,'provider ids cannot escape');
provision_check(mp_bd_provision_operation($op,'11234567-89ab-4def-8123-456789abcdef')===null,'foreign operation rejected');
$failed = array_replace($op, ['kind' => 'package', 'state' => 'failed', 'error_code' => 'provider_rejected_creation']);
provision_check(mp_bd_provision_operation($failed, $uuid) === $failed, 'legacy failed receipt without detail');
foreach (['provider_rejected_parameters', 'provider_rejected_access', 'provider_rejected_request',
    'provider_rejected_rate_limit', 'provider_rejected_creation'] as $code) {
    $detailed = $failed + ['rejection_code' => $code];
    provision_check(mp_bd_provision_operation($detailed, $uuid) === $detailed, 'allowlisted package rejection ' . $code);
}
foreach (['other', 'Provider_rejected_parameters', '', null, false, 1, ['provider_rejected_parameters']] as $invalid) {
    provision_check(mp_bd_provision_operation($failed + ['rejection_code' => $invalid], $uuid) === null, 'invalid rejection detail');
}
$detailed = $failed + ['rejection_code' => 'provider_rejected_parameters'];
foreach ([$failed, $detailed] as $receipt) {
    provision_check(mp_bd_provision_operation(array_replace($receipt, ['error_code' => 'provider_rejected_parameters']), $uuid) === null,
        'the parameter rejection is never a valid error_code');
}
foreach (['creating', 'created', 'succeeded', 'unknown'] as $state) {
    provision_check(mp_bd_provision_operation(array_replace($detailed, ['state' => $state]), $uuid) === null,
        'rejection detail is invalid on ' . $state);
}
provision_check(mp_bd_provision_operation(array_replace($detailed, ['kind' => 'company']), $uuid) === null,
    'rejection detail is invalid on a company');
$calls=0;
$transport=static function($url,$headers,$timeout,$max,$method,$body)use(&$calls,$op){$calls++;provision_check($method==='POST' && str_ends_with($url,'/company'),'fixed create route');return ['status'=>200,'body'=>json_encode(['operation'=>$op]),'error'=>''];};
$result=mp_security_gateway_request('tenant-a','customer_create',$config,$transport,null,null,$uuid,$payload);
provision_check($result['ok'] && $calls===1,'one signed request');
$reader=mp_security_gateway_config($raw);
provision_check(!mp_security_gateway_request('tenant-a','customer_create',$reader,$transport,null,null,$uuid,$payload)['ok'] && $calls===1,'reader sends no mutation');
provision_check(!mp_security_gateway_request('tenant-b','customer_create',$config,$transport,null,null,$uuid,$payload)['ok'] && $calls===1,'cross tenant sends no request');
foreach (['customer_provisions' => ['GET', 'provisions', null], 'customer_package_create' => ['POST', 'packages', $p]] as $route => [$method, $suffix, $body]) {
    $sent = [];
    $capture = static function ($url, $headers, $timeout, $max, $verb, $bytes) use (&$sent): array {
        $sent = [$url, $verb, $bytes, $headers];
        return ['status' => 200, 'body' => '{"operations":[]}', 'error' => ''];
    };
    $result = mp_security_gateway_request('tenant-a', $route, $config, $capture, 1800000000, str_repeat('a', 32), $uuid, $body);
    $target = '/v1/tenants/tenant-a/customers/' . $uuid . '/' . $suffix . '?rejection_detail=1';
    $signature = mp_security_gateway_sign($config['hmac_secret'], $method, $target, '1800000000', str_repeat('a', 32), $sent[2]);
    provision_check($result['ok'] && $sent[0] === $config['base_url'] . $target && $sent[1] === $method
        && in_array('X-8West-Signature: ' . $signature, $sent[3], true)
        && $sent[2] === ($body === null ? '' : json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)),
        'signs the opt-in query on the provisions read and package create with their original bodies');
}

// Exercise Protection's history read and manual create in both orders, including a cold manual POST.
$manualOp = array_replace($op, ['kind' => 'package', 'state' => 'created', 'name' => $package['name']]);
$legacyQueryRefusal = '{"error":{"message":"query strings are not accepted"}}' . "\n";
foreach ([['GET', 'POST'], ['POST', 'GET']] as $order) {
    $legacyConfig = ['base_url' => 'https://legacy-' . strtolower($order[0]) . '.example.test'] + $config;
    $requests = []; $nonces = [];
    $legacy = static function ($url, $headers, $timeout, $max, $method, $body) use (
        $legacyConfig, $uuid, $p, $manualOp, $legacyQueryRefusal, &$requests, &$nonces
    ): array {
        $path = parse_url($url, PHP_URL_PATH);
        $query = parse_url($url, PHP_URL_QUERY);
        $target = $path . ($query === null ? '' : '?' . $query);
        $requests[] = [$method, $query];
        $fields = [];
        foreach ($headers as $header) {
            [$key, $value] = explode(': ', $header, 2);
            $fields[$key] = $value;
        }
        $nonce = $fields['X-8West-Nonce'];
        $signature = mp_security_gateway_sign($legacyConfig['hmac_secret'], $method, $target, $fields['X-8West-Timestamp'], $nonce, $body);
        provision_check(!in_array($nonce, $nonces, true) && $signature === $fields['X-8West-Signature'], 'each target has its own signed request');
        $nonces[] = $nonce;
        provision_check($path === '/v1/tenants/tenant-a/customers/' . $uuid . ($method === 'GET' ? '/provisions' : '/packages')
            && $body === ($method === 'GET' ? '' : json_encode($p, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)),
            'legacy retry preserves method, customer and exact body including the manual correlation ID');
        if ($query !== null) return ['status' => 400, 'body' => $legacyQueryRefusal, 'error' => ''];
        $data = $method === 'GET' ? ['operations' => [$manualOp]] : ['operation' => $manualOp];
        return ['status' => 200, 'body' => json_encode($data, JSON_THROW_ON_ERROR), 'error' => ''];
    };
    foreach ($order as $method) {
        if ($method === 'GET') {
            $list = mp_bd_provision_operations('tenant-a', $uuid, $legacyConfig, $legacy);
            provision_check($list['ok'] && $list['data']['operations'] === [$manualOp], 'Protection receives the validated creation list');
        } else {
            $create = mp_bd_provision_create('tenant-a', $uuid, 'package', $legacyConfig, $p, $legacy);
            provision_check($create['ok'] && $create['data']['operation'] === $manualOp
                && str_starts_with(mp_bd_provision_status($create['data']['operation']['state']), 'Created in Bitdefender'),
                'manual package creation receives its creation notice on the old contract');
        }
    }
    provision_check($requests === [[$order[0], 'rejection_detail=1'], [$order[0], null], [$order[1], null]],
        'the old query refusal disables the query across both routes on this gateway');
}
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';
require_once __DIR__ . '/page_head_standin.php';
function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
function csrf_token(): string { return str_repeat('c', 64); }
eval(tabs_source());
$client = ['id' => 6, 'name' => 'New Client', 'suite_customer_id' => $uuid];
$companyRef = 'cmp_' . str_repeat('b', 32);
ob_start();
$saved = static fn(array $payload): array => ['state' => 'ok', 'level' => 'current', 'checked_at' => time(), 'failed_at' => null, 'failure_code' => '', 'payload' => $payload];
mp_bd_workspace_render(['query' => ['tab' => 'setup'], 'user' => $admin, 'clientId' => 6, 'client' => $client, 'clients' => [$client], 'now' => time(), 'csrf' => csrf_token(),
    'connected' => true, 'customerVisible' => true, 'customerCanMap' => true, 'canProvision' => true, 'autoVisible' => false, 'autoRequests' => [], 'edrChoice' => null,
    'companies' => $saved(['bindings' => [$uuid => ['company_ref' => $companyRef]], 'assigned' => [$companyRef => true],
        'companies' => [$companyRef => ['display_name' => $client['name'], 'available' => true, 'verified_at' => gmdate('c')]]]),
    'plan' => null, 'creations' => $saved($list['data']['operations']),
    'notice' => ['ok' => true, 'message' => mp_bd_provision_status($create['data']['operation']['state'])]]);
$html = ob_get_clean();
provision_check(str_contains($html, '<summary>Creation results</summary>') && str_contains($html, '<strong>Client Windows</strong>')
    && str_contains($html, 'role="status">Created in Bitdefender') && str_contains($html, 'placeholder="CREATE BITDEFENDER PACKAGE"')
    && str_contains($html, 'action="bitdefender_provision.php"'),
    'Client setup renders legacy history, the manual creation notice and the package form');
provision_check(mp_bd_provision_status('unknown') === 'Not known whether this was created. Check Bitdefender before you create another.'
    && mp_bd_provision_status('anything else') === mp_bd_provision_status('unknown'), 'an unknown outcome says what to do first');
foreach ([400 => 2, 403 => 1, 429 => 1, 503 => 1] as $status => $expected) {
    $attempts = 0;
    $refuse = static function () use (&$attempts, $status, $legacyQueryRefusal): array {
        ++$attempts;
        return ['status' => $status, 'body' => $legacyQueryRefusal, 'error' => ''];
    };
    $failedCreate = mp_bd_provision_create('tenant-a', $uuid, 'package', ['base_url' => "https://refused-$status.example.test"] + $config, $p, $refuse);
    provision_check(!$failedCreate['ok'] && $attempts === $expected, 'only the opted-in 400 repeats a create, once');
}
$currentGateway = ['base_url' => 'https://current.example.test'] + $config;
foreach (['{"error":{"message":"invalid provisioning request"}}',
    '{"error":{"message":"query strings are not accepted","reason":"invalid_request"}}',
    '{"error":{"message":"query strings are not accepted"},"detail":null}',
    '{"error":{"message":"invalid provisioning request","message":"query strings are not accepted"}}',
    'query strings are not accepted', ''] as $body400) {
    $requests = [];
    $validation = static function ($url, $headers, $timeout, $max, $method) use (&$requests, $body400): array {
        $requests[] = [$method, parse_url($url, PHP_URL_QUERY)];
        return $method === 'POST' ? ['status' => 400, 'body' => $body400, 'error' => '']
            : ['status' => 200, 'body' => '{"operations":[]}', 'error' => ''];
    };
    $failedCreate = mp_bd_provision_create('tenant-a', $uuid, 'package', $currentGateway, $p, $validation);
    $nextRead = mp_bd_provision_operations('tenant-a', $uuid, $currentGateway, $validation);
    provision_check($failedCreate === ['ok' => false, 'error' => 'invalid_request'] && $nextRead['ok']
        && $requests === [['POST', 'rejection_detail=1'], ['GET', 'rejection_detail=1']],
        'a validation 400 returns invalid_request after one send and the next read still requests detail');
}
$now=time();
$review=['operation_ref'=>'op_'.str_repeat('a',32),'binding'=>['tenant'=>'tenant-a','customer_id'=>$uuid,'company_ref'=>'cmp_'.str_repeat('b',32),'mapping_revision'=>1],
 'package_ref'=>'pkg_'.str_repeat('c',32),'evidence'=>['name'=>'Synthetic Windows','description'=>'','product_type'=>0,'modules'=>array_fill_keys(array_keys(MP_BD_PROVISION_MODULES),false),'remove_competitors'=>true,'scan_before_install'=>false],
 'unknown_modules'=>['edrSensor'],'facts_hash'=>str_repeat('d',64),'reviewed_at'=>gmdate('Y-m-d\TH:i:s\Z',$now),'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',$now+300)];
$review['evidence']['modules']['antimalware']=true;$review['evidence']['modules']['edrSensor']=null;
provision_check(mp_bd_provision_review($review,'tenant-a',$uuid,$review['operation_ref'],$now)!==null,'unreported EDR remains null in bounded review');
foreach (['foreign','raw-id','false-inference','wrong-expiry','missing-enabled'] as $case) {
    $bad=$review;
    if ($case==='foreign') $bad['binding']['tenant']='tenant-b';
    if ($case==='raw-id') $bad['external_id']='PRIVATE_PROVIDER_ID';
    if ($case==='false-inference') $bad['evidence']['modules']['edrSensor']=false;
    if ($case==='wrong-expiry') $bad['expires_at']=gmdate('Y-m-d\TH:i:s\Z',$now+600);
    if ($case==='missing-enabled') $bad['evidence']['modules']['antimalware']=null;
    provision_check(mp_bd_provision_review($bad,'tenant-a',$uuid,$review['operation_ref'],$now)===null,'review rejects '.$case);
}
$owner=['tenant_id'=>1,'tenant_slug'=>'tenant-a','client_id'=>6,'customer_id'=>$uuid,'user_id'=>7,'operation_ref'=>$review['operation_ref']];
$session=['csrf'=>str_repeat('e',64)];$token=mp_bd_provision_review_token($session,$review,$owner,$now);
$post=['csrf'=>$session['csrf'],'client_id'=>'6','kind'=>'package','operation_ref'=>$review['operation_ref'],'review_token'=>$token,'confirmation'=>'LINK EXISTING BITDEFENDER PACKAGE','acknowledge_unknown'=>'1'];
foreach (['expired','tech','other-user','other-client','csrf','no-ack','wrong-token','wrong-confirm','injected-package'] as $case) {
    $s=$session;$p=$post;$o=$owner;$u=$admin;$at=$now;
    if ($case==='expired') $at+=300;
    if ($case==='tech') $u['role']='tech';
    if ($case==='other-user') $u['id']=8;
    if ($case==='other-client') $o['client_id']=7;
    if ($case==='csrf') $p['csrf']='wrong';
    if ($case==='no-ack') unset($p['acknowledge_unknown']);
    if ($case==='wrong-token') $p['review_token']=str_repeat('0',64);
    if ($case==='wrong-confirm') $p['confirmation']='yes';
    if ($case==='injected-package') $p['package_ref']='pkg_'.str_repeat('f',32);
    provision_check(mp_bd_provision_adoption_payload($s,$p,$o,$u,$at)===null,'adoption rejects '.$case);
}
$adopt=mp_bd_provision_adoption_payload($session,$post,$owner,$admin,$now);
provision_check($adopt!==null && $adopt['unknown_modules']===['edrSensor'] && $adopt['package_ref']===$review['package_ref'],'server-owned reviewed facts only');
provision_check(mp_bd_provision_adoption_payload($session,$post,$owner,$admin,$now)===null,'review token is one-use');
provision_check(!array_key_exists('unknown_settings', $adopt), 'legacy adoption omits the field the legacy gateway never sent');
$known = $review;
$known['unknown_modules'] = [];
$known['evidence']['modules']['edrSensor'] = false;
$readReview = static function (array $wireReview) use ($config, $uuid, $review, $adopt): array {
    $transport = static fn() => ['status' => 200, 'error' => '',
        'body' => json_encode(['review' => $wireReview], JSON_THROW_ON_ERROR)];
    return mp_security_gateway_request('tenant-a', 'customer_provision_review', $config, $transport, null, null,
        $uuid . '/' . $review['operation_ref'], ['actor' => $adopt['actor']]);
};
foreach ([$review, $known + ['unknown_settings' => []], $review + ['unknown_settings' => ['description']]] as $valid) {
    $response = $readReview($valid);
    provision_check($response['ok'] && mp_bd_provision_review($response['data']['review'], 'tenant-a', $uuid,
        $review['operation_ref'], $now) === $valid, 'legacy, empty and populated JSON lists survive the transport');
}
foreach ([
    ['unknown_settings', (object)[], $known],
    ['unknown_settings', (object)['description', 'scan_before_install'], $known],
    ['unknown_modules', (object)[], $known],
    ['unknown_modules', (object)['edrSensor'], $review],
] as [$field, $object, $valid]) {
    $valid[$field] = $object;
    provision_check($readReview($valid) === ['ok' => false, 'error' => 'invalid_response'],
        'a JSON object cannot supply the review list ' . $field);
}
foreach ([[], ['description'], ['scan_before_install'], ['description', 'scan_before_install']] as $settings) {
    $r = $known + ['unknown_settings' => $settings];
    provision_check(mp_bd_provision_review($r, 'tenant-a', $uuid, $r['operation_ref'], $now) === $r, 'preserve the exact settings list');
    $s = ['csrf' => $post['csrf']];
    $p = $post;
    $p['review_token'] = mp_bd_provision_review_token($s, $r, $owner, $now);
    unset($p['acknowledge_unknown']);
    provision_check(mp_bd_provision_adoption_payload($s, $p + ['unknown_settings' => []], $owner, $admin, $now) === null,
        'the browser cannot override reviewed settings');
    if ($settings !== []) {
        provision_check(mp_bd_provision_adoption_payload($s, $p, $owner, $admin, $now) === null, 'unknown settings alone require acknowledgement');
        $p['acknowledge_unknown'] = '1';
    }
    $payload = mp_bd_provision_adoption_payload($s, $p, $owner, $admin, $now);
    provision_check($payload !== null && $payload['unknown_settings'] === $settings && $payload['facts_hash'] === $r['facts_hash'],
        'adoption echoes the exact server-owned list and hash, including an empty list');
}
foreach ([null, false, 'description', ['description' => 'description'], ['description', 'description'],
    ['scan_before_install', 'description'], ['remove_competitors'], [42], [[]]] as $badSettings) {
    provision_check(mp_bd_provision_review($review + ['unknown_settings' => $badSettings], 'tenant-a', $uuid, $review['operation_ref'], $now) === null,
        'reject malformed, duplicated, unordered or unsupported settings');
}
foreach (['description' => 'A requested description', 'scan_before_install' => true] as $key => $nonDefault) {
    $r = $review + ['unknown_settings' => [$key]];
    $r['evidence'][$key] = $nonDefault;
    provision_check(mp_bd_provision_review($r, 'tenant-a', $uuid, $r['operation_ref'], $now) === null, 'an unreported setting requires default evidence');
    $r['unknown_settings'] = [];
    provision_check(mp_bd_provision_review($r, 'tenant-a', $uuid, $r['operation_ref'], $now) === $r, 'reported non-default settings remain valid');
}
$refusals = [
    'package_not_found' => 'Bitdefender did not find a package with the requested name.',
    'package_name_ambiguous' => 'More than one package has the requested name.',
    'package_settings_mismatch' => 'The package settings could not be matched to the original request.',
    'package_modules_mismatch' => 'The package protection modules could not be matched to the original request.',
    'package_catalogue_mismatch' => 'The package details do not match the client catalogue.',
    'account_changed' => 'The GravityZone account or company connection has changed.',
    'operation_not_reviewable' => 'This creation request is no longer available for review.',
];
$fallback = 'A single matching package could not be verified for this request. It may have changed, required settings may be unreported, or this result may already have been linked. Check the creation result and existing packages.';
foreach ($refusals + ['unrecognized' => $fallback, '' => $fallback] as $reason => $message) {
    $body = ['error' => ['message' => 'PRIVATE-PROVIDER-TEXT']];
    if ($reason !== '') $body['error']['reason'] = $reason;
    $refusalTransport = static fn() => ['status' => 409, 'error' => '', 'body' => json_encode($body, JSON_THROW_ON_ERROR)];
    foreach (['customer_provision_review' => ['actor' => $adopt['actor']], 'customer_provision_adopt' => $adopt] as $route => $request) {
        $result = mp_security_gateway_request('tenant-a', $route, $config, $refusalTransport, null, null,
            $uuid . '/' . $review['operation_ref'], $request);
        provision_check(!$result['ok'] && $result['error'] === 'conflict'
            && ($result['reason'] ?? null) === (isset($refusals[$reason]) ? $reason : null)
            && !str_contains(json_encode($result), 'PRIVATE'), 'only fixed refusal codes cross the transport for ' . $route);
        provision_check(mp_bd_provision_review_message($result['reason'] ?? null) === $message, 'specific or legacy refusal message');
    }
}
$misplaced = static fn() => ['status' => 409, 'error' => '',
    'body' => '{"error":{"message":"PRIVATE","reason":42},"reason":"account_changed"}'];
provision_check(mp_security_gateway_request('tenant-a', 'customer_provision_review', $config, $misplaced, null, null,
    $uuid . '/' . $review['operation_ref'], ['actor' => $adopt['actor']]) === ['ok' => false, 'error' => 'conflict'],
    'a top-level code cannot supply a missing or malformed error.reason');
$pending=$op;$pending['kind']='package';$pending['object_ref']=$review['package_ref'];$pending['error_code']='package_verification_pending';
provision_check(mp_bd_provision_operation($pending,$uuid)!==null && str_contains(mp_bd_provision_status('created','package_verification_pending'),'pending'),'linked is not verified ready');
foreach (['review','adopt'] as $action) {
    $route='customer_provision_'.$action;$path=mp_security_gateway_route('tenant-a',$route,$uuid.'/'.$review['operation_ref']);
    provision_check($path!==null && str_ends_with($path['path'],'/'.$action),'fixed recovery route');
    provision_check(mp_security_gateway_route('tenant-a',$route,$uuid.'/'.$review['operation_ref'].'/extra')===null,'path injection blocked');
    $before=$calls;
    provision_check(!mp_security_gateway_request('tenant-a',$route,$reader,$transport,null,null,$uuid.'/'.$review['operation_ref'],$adopt)['ok'] && $calls===$before,'reader cannot recover receipt');
}
echo "BITDEFENDER PROVISIONING TESTS PASSED: $n checks\n";
