<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_customers.php';
require_once __DIR__ . '/bitdefender_customer_deployment.php';

const MP_BD_PROVISION_MODULES = ['antimalware'=>'Antimalware','advancedThreatControl'=>'Advanced Threat Control','advancedAntiExploit'=>'Advanced Anti-Exploit','networkAttackDefense'=>'Network Attack Defense','firewall'=>'Firewall','contentControl'=>'Web protection','deviceControl'=>'Device Control','edrSensor'=>'EDR Sensor'];

function mp_bd_provision_config(array $raw): ?array
{
    $config = mp_bd_customer_config($raw);
    if ($config === null || ($raw['customer_provisioning_enabled'] ?? null) !== true) return null;
    $key = $raw['customer_provisioning_key_id'] ?? null;
    $secret = $raw['customer_provisioning_hmac_secret'] ?? null;
    if (!is_string($key) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D',$key) !== 1
        || !is_string($secret) || strlen($secret)<32 || strlen($secret)>256 || preg_match('/[\x00-\x1F\x7F]/',$secret)) return null;
    foreach (['','action_','deploy_','customer_mapping_'] as $prefix) {
        if ($key === ($raw[$prefix.'key_id'] ?? '') || hash_equals((string)($raw[$prefix.'hmac_secret'] ?? ''),$secret)) return null;
    }
    $config['key_id']=$key; $config['hmac_secret']=$secret;
    $config['can_mutate']=false;
    $config['post_routes']=['customer_create','customer_package_create','customer_provision_reconcile','customer_provision_review','customer_provision_adopt'];
    $config['timeout_seconds']=90;
    return $config;
}

function mp_bd_provision_payload(array $input,array $user): ?array
{
    if (($user['role'] ?? '') !== 'admin' || (int)($user['id'] ?? 0)<=0) return null;
    foreach (['kind','name','confirmation'] as $key) if (!is_string($input[$key] ?? null)) return null;
    foreach (['description','protection_model'] as $key) if (isset($input[$key]) && !is_string($input[$key])) return null;
    $kind=$input['kind']; $name=trim($input['name']);
    if ($name==='' || strlen($name)>255 || preg_match('/[\x00-\x1F\x7F]/',$name)) return null;
    $out=['name'=>$name,'description'=>'','protection_model'=>'','modules'=>(object)[],
        'remove_competitors'=>false,'scan_before_install'=>false,
        'actor'=>['type'=>'milepost_user','id'=>(string)(int)$user['id'],'role'=>'admin'],
        'correlation_id'=>'mp-provision-'.bin2hex(random_bytes(12)),'confirmation'=>$input['confirmation']];
    if ($kind==='company') {
        if (mb_strlen($name)>64 || $input['confirmation']!=='CREATE BITDEFENDER CLIENT'
            || !in_array($input['protection_model'] ?? '',['mspSecureEssentials','mspSecure','mspSecurePlus','mspSecureExtra'],true)) return null;
        $out['protection_model']=$input['protection_model'];
    } elseif ($kind==='package') {
        if ($input['confirmation']!=='CREATE BITDEFENDER PACKAGE') return null;
        $description=trim($input['description'] ?? '');
        if (strlen($description)>255 || preg_match('/[\x00-\x1F\x7F]/',$description)) return null;
        $selected=$input['modules'] ?? [];
        if (!is_array($selected) || !array_is_list($selected)) return null;
        foreach ($selected as $module) if (!is_string($module) || !isset(MP_BD_PROVISION_MODULES[$module])) return null;
        if (!in_array('antimalware',$selected,true)) return null;
        $out['description']=$description; $out['modules']=[];
        foreach (MP_BD_PROVISION_MODULES as $module=>$label) $out['modules'][$module]=in_array($module,$selected,true);
        foreach (['remove_competitors','scan_before_install'] as $key) {
            if (isset($input[$key]) && $input[$key]!=='1') return null;
            $out[$key]=isset($input[$key]);
        }
    } else return null;
    return $out;
}

function mp_bd_provision_operation(mixed $raw,string $customer): ?array
{
    if (!is_array($raw) || !mp_security_gateway_keys_exact($raw,['operation_ref','customer_id','kind','name','state','created_at','updated_at'],['error_code','object_ref','rejection_code'])
        || ($raw['customer_id'] ?? '')!==$customer || !is_string($raw['operation_ref']) || preg_match('/^op_[a-f0-9]{32}$/D',$raw['operation_ref'])!==1
        || !in_array($raw['kind'],['company','package'],true) || !in_array($raw['state'],['creating','created','succeeded','failed','unknown'],true)
        || !is_string($raw['name']) || strlen($raw['name'])>255
        || mp_security_gateway_timestamp($raw['created_at'])===null || mp_security_gateway_timestamp($raw['updated_at'])===null) return null;
    if (isset($raw['object_ref']) && !mp_security_gateway_reference_valid($raw['object_ref'],$raw['kind']==='company'?'company':'package')) return null;
    if (array_key_exists('rejection_code', $raw) && ($raw['kind'] !== 'package' || $raw['state'] !== 'failed'
        || !in_array($raw['rejection_code'], ['provider_rejected_parameters', 'provider_rejected_access',
            'provider_rejected_request', 'provider_rejected_rate_limit', 'provider_rejected_creation'], true))) return null;
    if (isset($raw['error_code']) && !in_array($raw['error_code'],['creation_outcome_unknown','provider_rejected_creation','audit_unavailable','package_verification_pending'],true)) return null;
    if (($raw['error_code'] ?? '')==='package_verification_pending' && ($raw['kind']!=='package' || $raw['state']!=='created' || !isset($raw['object_ref']))) return null;
    return $raw;
}

function mp_bd_provision_status(string $state, string $errorCode = ''): string
{
    if ($state==='created' && $errorCode==='package_verification_pending') return 'An administrator linked the existing package. Its full settings verification is still pending.';
    return match($state) {
        'succeeded'=>'Verified and ready',
        'created'=>'Created in Bitdefender; verification or connection still pending',
        'creating'=>'Creation submitted; refresh to check the result',
        'failed'=>'Creation was not accepted. Review the connection and product, then submit the form again to retry',
        default=>'Not known whether this was created. Check Bitdefender before you create another.',
    };
}

/** Return the validated history for this customer to both Protection and the worker. */
function mp_bd_provision_operations(string $slug, string $customer, array $config, ?callable $transport = null): array
{
    $result = mp_security_gateway_request($slug, 'customer_provisions', $config, $transport, null, null, $customer);
    if (!$result['ok']) return $result;
    $ops = $result['data']['operations'] ?? null;
    if (!is_array($ops) || !array_is_list($ops) || count($ops) > 100) return ['ok' => false, 'error' => 'receipt_unavailable'];
    foreach ($ops as $op) {
        if (mp_bd_provision_operation($op, $customer) === null) return ['ok' => false, 'error' => 'receipt_unavailable'];
    }
    return $result;
}

function mp_bd_provision_create(string $slug, string $customer, string $kind, array $config, array $payload, ?callable $transport = null): array
{
    if (!in_array($kind, ['company', 'package'], true)) return ['ok' => false, 'error' => 'invalid_request'];
    $route = $kind === 'company' ? 'customer_create' : 'customer_package_create';
    $result = mp_security_gateway_request($slug, $route, $config, $transport, null, null, $customer, $payload);
    if (!$result['ok']) return $result;
    $op = mp_bd_provision_operation($result['data']['operation'] ?? null, $customer);
    return ($op['kind'] ?? null) === $kind ? $result : ['ok' => false, 'error' => 'receipt_unavailable'];
}

function mp_bd_provision_review(mixed $raw, string $tenant, string $customer, string $operation, ?int $now = null): ?array
{
    $now ??= time();
    if (!is_array($raw) || !mp_security_gateway_keys_exact($raw,['operation_ref','binding','package_ref','evidence','unknown_modules','facts_hash','reviewed_at','expires_at'],['unknown_settings'])
        || $raw['operation_ref']!==$operation || !bd_customer_binding_valid($raw['binding'])
        || $raw['binding']['tenant']!==$tenant || $raw['binding']['customer_id']!==$customer
        || !mp_security_gateway_reference_valid($raw['package_ref'],'package')
        || !is_string($raw['facts_hash']) || preg_match('/^[a-f0-9]{64}$/D',$raw['facts_hash'])!==1) return null;
    $atText=mp_security_gateway_timestamp($raw['reviewed_at']); $expiresText=mp_security_gateway_timestamp($raw['expires_at']);
    if ($atText===null || $expiresText===null) return null;
    $at=strtotime($atText); $expires=strtotime($expiresText);
    if ($at>$now+5 || $expires<=$now || $expires-$at!==300) return null;
    $e=$raw['evidence'];
    if (!is_array($e) || !mp_security_gateway_keys_exact($e,['name','description','product_type','modules','remove_competitors','scan_before_install'])
        || !is_string($e['name']) || $e['name']==='' || strlen($e['name'])>255 || preg_match('/[\x00-\x1F\x7F]/',$e['name'])
        || !is_string($e['description']) || strlen($e['description'])>255 || preg_match('/[\x00-\x1F\x7F]/',$e['description'])
        || $e['product_type']!==0 || !is_bool($e['remove_competitors']) || !is_bool($e['scan_before_install'])
        || !is_array($e['modules']) || !mp_security_gateway_keys_exact($e['modules'],array_keys(MP_BD_PROVISION_MODULES))
        || !is_array($raw['unknown_modules']) || !array_is_list($raw['unknown_modules'])) return null;
    $unknown=[];
    foreach (MP_BD_PROVISION_MODULES as $module=>$label) {
        $value=$e['modules'][$module];
        if ($value===null) $unknown[]=$module;
        elseif (!is_bool($value)) return null;
    }
    if ($unknown!==$raw['unknown_modules'] || $e['modules']['antimalware']!==true) return null;
    if (array_key_exists('unknown_settings', $raw)) {
        $settings = $raw['unknown_settings'];
        if (!is_array($settings) || !array_is_list($settings)) return null;
        $expected = [];
        foreach (['description' => '', 'scan_before_install' => false] as $setting => $default) {
            if ($e[$setting] === $default && in_array($setting, $settings, true)) $expected[] = $setting;
        }
        if ($settings !== $expected) return null;
    }
    return $raw;
}

function mp_bd_provision_review_message(mixed $reason, string $fallback = 'A single matching package could not be verified for this request. It may have changed, required settings may be unreported, or this result may already have been linked. Check the creation result and existing packages.'): string
{
    return is_string($reason) ? (MP_SECURITY_GATEWAY_REVIEW_REFUSALS[$reason] ?? $fallback) : $fallback;
}

function mp_bd_provision_review_token(array &$session, array $review, array $owner, ?int $now = null): string
{
    $now ??= time();
    $token=bin2hex(random_bytes(32));
    // One active review per session; switching client/user invalidates the old form.
    $session['bd_provision_review']=['token'=>$token,'review'=>$review,'owner'=>$owner,'expires'=>min($now+300,strtotime($review['expires_at']))];
    return $token;
}

function mp_bd_provision_adoption_payload(array &$session, array $post, array $owner, array $user, ?int $now = null): ?array
{
    $now ??= time();
    $saved=$session['bd_provision_review'] ?? null;
    if (($user['role'] ?? '')!=='admin' || (int)($user['id'] ?? 0)<=0 || ($owner['user_id'] ?? null)!==(int)$user['id']
        || !is_array($saved) || ($saved['owner'] ?? null)!==$owner || !is_int($saved['expires'] ?? null) || $saved['expires']<=$now
        || !mp_security_gateway_keys_exact($post,['csrf','client_id','kind','operation_ref','review_token','confirmation'],['acknowledge_unknown'])
        || !is_string($post['csrf']) || !is_string($session['csrf'] ?? null) || !hash_equals($session['csrf'],$post['csrf'])
        || !is_string($post['review_token']) || !hash_equals($saved['token'],$post['review_token'])
        || !is_string($post['client_id']) || $post['client_id']!==(string)($owner['client_id'] ?? '')
        || $post['kind']!=='package' || $post['operation_ref']!==($owner['operation_ref'] ?? '')
        || $post['confirmation']!=='LINK EXISTING BITDEFENDER PACKAGE') return null;
    $r=mp_bd_provision_review($saved['review'],$owner['tenant_slug'],$owner['customer_id'],$owner['operation_ref'],$now);
    if ($r===null || (($r['unknown_modules']!==[] || !empty($r['unknown_settings'])) && ($post['acknowledge_unknown'] ?? '')!=='1')
        || (isset($post['acknowledge_unknown']) && $post['acknowledge_unknown']!=='1')) return null;
    unset($session['bd_provision_review']); // A lost HTTP response cannot replay this form.
    $payload = ['binding'=>$r['binding'],'package_ref'=>$r['package_ref'],'facts_hash'=>$r['facts_hash'],'reviewed_at'=>$r['reviewed_at'],
        'unknown_modules'=>$r['unknown_modules'],'actor'=>['type'=>'milepost_user','id'=>(string)(int)$user['id'],'role'=>'admin'],
        'correlation_id'=>'mp-adopt-'.bin2hex(random_bytes(12)),'confirmation'=>$post['confirmation']];
    if (array_key_exists('unknown_settings', $r)) $payload['unknown_settings'] = $r['unknown_settings'];
    return $payload;
}

function mp_bd_provision_render(array $m,string $kind): void
{
    if (($m['canProvision'] ?? false)!==true || ($m['client'] ?? null)===null) return;
    $client=$m['client']; $isCompany=$kind==='company';
    $title=$isCompany?'Create in GravityZone & Connect':'Create package';
    $confirmation=$isCompany?'CREATE BITDEFENDER CLIENT':'CREATE BITDEFENDER PACKAGE';
    ?>
    <details class="bd-provision"><summary class="btn-primary"><?= e($title) ?></summary>
    <form method="post" action="bitdefender_provision.php" class="bd-company-form">
      <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="client_id" value="<?= (int)$client['id'] ?>"><input type="hidden" name="kind" value="<?= e($kind) ?>">
      <p><?= $isCompany?'Create a managed customer company and connect it to this Milepost client.':'Create an installation package for this client. It becomes available after Bitdefender confirms it.' ?></p>
      <label><?= $isCompany?'Company name':'Package name' ?><input name="name" required maxlength="<?= $isCompany?64:255 ?>" value="<?= e($client['name'].($isCompany?'':' - Windows')) ?>"></label>
      <?php if ($isCompany): ?>
      <label>Monthly protection product<select name="protection_model" required><option value="mspSecureEssentials">Secure Essentials</option><option value="mspSecure">Secure</option><option value="mspSecurePlus" selected>Secure Plus</option><option value="mspSecureExtra">Secure Extra</option></select></label>
      <p class="bd-help">Uses the partner's monthly subscription pool. Usage is billed under your Bitdefender agreement. The product must be available on your partner account.</p>
      <?php else: ?>
      <label>Description<input name="description" maxlength="255"></label>
      <fieldset><legend>Protection modules</legend><?php foreach(MP_BD_PROVISION_MODULES as $key=>$label): ?><label><input type="checkbox" name="modules[]" value="<?= e($key) ?>"<?= in_array($key,['antimalware','advancedThreatControl','advancedAntiExploit','networkAttackDefense','edrSensor'],true)?' checked':'' ?>> <?= e($label) ?></label><?php endforeach; ?></fieldset>
      <label><input type="checkbox" name="remove_competitors" value="1"> Remove competing antivirus during installation</label>
      <label><input type="checkbox" name="scan_before_install" value="1"> Scan before installation</label>
      <p class="bd-help">Antimalware is required. Select EDR Sensor for EDR coverage. Creating a package does not install it; choose a computer and review installation separately.</p>
      <?php endif; ?>
      <label>Type <?= e($confirmation) ?> to confirm<input name="confirmation" required autocomplete="off" placeholder="<?= e($confirmation) ?>"></label>
      <button class="btn-primary" type="submit"><?= e($title) ?></button>
    </form></details>
    <?php
}
