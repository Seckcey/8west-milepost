<?php
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
$CONFIG = ['tenancy' => ['mode' => 'pool']];
if (!defined('MP_SQL_NOT_AN_ALIAS')) {
    preg_match('/^const MP_SQL_NOT_AN_ALIAS = \[(.*?)\];/ms', (string)file_get_contents(__DIR__ . '/../lib/tenancy.php'), $match);
    preg_match_all("/'([A-Z_]+)'/", $match[1], $words); define('MP_SQL_NOT_AN_ALIAS', $words[1]);
}
require_once __DIR__ . '/../lib/bitdefender_reconcile_worker.php';
// Execute the real SQL with only MySQL's locking suffix removed. Linux CI separately executes
// the real DDL and MySQL tests; this fixture exercises application transactions and boundaries.
class CustomerFixturePDO extends PDO {
    public ?Throwable $choiceReadError = null;

    public function prepare(string $query, array $options = []): PDOStatement|false {
        if ($this->choiceReadError !== null && str_contains($query, 'bitdefender_client_protection')) {
            throw $this->choiceReadError;
        }
        return parent::prepare(str_replace(' FOR UPDATE', '', $query), $options);
    }
}
function customer_check(bool $ok, string $name): void { global $checks; if (!$ok) throw new RuntimeException($name); $checks++; }
$checks = 0;
$pdo = new CustomerFixturePDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->sqliteCreateFunction('NOW', static fn(): string => gmdate('Y-m-d H:i:s'));
$pdo->sqliteCreateFunction('ADDTIME', static fn(?string $at, string $add): ?string => $at === null ? null : gmdate('Y-m-d H:i:s', strtotime("$at UTC") + strtotime("1970-01-01 $add UTC")));
$pdo->exec('CREATE TABLE tenants (id INTEGER PRIMARY KEY, slug TEXT, status TEXT)');
$pdo->exec('CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, suite_customer_id TEXT, name TEXT)');
$pdo->exec('CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, is_archived INTEGER, hostname TEXT, display_name TEXT, os_name TEXT, agent_version TEXT, capabilities_json TEXT)');
$pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER, role TEXT, is_active INTEGER)');
$pdo->exec("CREATE TABLE jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER, created_by INTEGER, job_type TEXT, payload TEXT, status TEXT DEFAULT 'queued', queued_at TEXT, picked_at TEXT, finished_at TEXT, exit_code INTEGER, output TEXT)");
$pdo->exec("CREATE TABLE bitdefender_deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, agent_id INTEGER, package_ref TEXT, package_name TEXT, removes_competitors TEXT, state TEXT, state_reason TEXT, job_id INTEGER, correlation_id TEXT, idempotency_key TEXT, requested_by INTEGER, ticket_hash TEXT, link_issued_at TEXT, link_delivered_at TEXT, installer_exit_code INTEGER, endpoint_ref TEXT, match_confidence TEXT, created_at TEXT, updated_at TEXT, UNIQUE(tenant_id,idempotency_key))");
$pdo->exec("CREATE UNIQUE INDEX deployment_one_active ON bitdefender_deployments(tenant_id,agent_id) WHERE state NOT IN ('succeeded','failed','canceled','unknown')");
$pdo->exec('CREATE TABLE bitdefender_customer_deployments (tenant_id INTEGER, deployment_id INTEGER, client_id INTEGER, job_id INTEGER, tenant_slug TEXT, customer_id TEXT, company_ref TEXT, mapping_revision INTEGER, package_facts TEXT, created_at TEXT, PRIMARY KEY(tenant_id,deployment_id), UNIQUE(tenant_id,job_id))');
$pdo->exec('CREATE TABLE bitdefender_deployment_events (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, deployment_id INTEGER, from_state TEXT, to_state TEXT, reason_code TEXT, actor_user_id INTEGER, source TEXT, occurred_at TEXT)');
$uuid = '01234567-89ab-4def-8123-456789abcdef';
$uuid2 = '11234567-89ab-4def-8123-456789abcdef';
$pdo->exec("INSERT INTO tenants VALUES (7,'tenant-a','active'),(8,'tenant-b','active')");
$pdo->exec("INSERT INTO clients VALUES (21,7,'$uuid','North'),(22,7,'$uuid2','South'),(23,8,'$uuid','Foreign')");
$pdo->exec("INSERT INTO users VALUES (7,7,'admin',1),(8,8,'admin',1)");
$pdo->exec("INSERT INTO agents VALUES (11,7,21,0,'TEST-PC','','Windows 11','1.25.2','[\"bitdefender_install\"]'),(12,7,22,0,'OTHER-PC','','Windows 11','1.25.2','[\"bitdefender_install\"]'),(13,8,23,0,'TEST-PC','','Windows 11','1.25.2','[\"bitdefender_install\"]')");
tenant_bind(7);
$binding = ['tenant'=>'tenant-a','customer_id'=>$uuid,'company_ref'=>'cmp_'.str_repeat('a',32),'mapping_revision'=>1];
$modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled'); $modules['antimalware']='enabled';
$package = ['package_ref'=>'pkg_'.str_repeat('a',32),'name'=>'AV package','description'=>'Fixture','platform'=>'windows','modules'=>$modules,'removes_competitors'=>'unknown','warnings'=>[],'observed_at'=>gmdate('c'),'facts_hash'=>str_repeat('a',64)];
$package=bd_customer_package($package); $modules=$package['modules'];
customer_check(bd_customer_package($package) !== null, 'fresh complete package accepted');
$old=$package; $old['observed_at']=gmdate('c',time()-901);
customer_check(bd_customer_package($old)===null,'stale package refused');
$owner=bd_customer_agent_owner($pdo,11);
$goodRead = ['ok' => true, 'binding' => $binding, 'data' => []];
$conflict = ['ok' => false, 'error' => 'conflict'];
$outage = ['ok' => false, 'error' => 'transport_error'];
$otherCompany = array_replace($goodRead, ['binding' => array_replace($binding, ['company_ref' => 'cmp_' . str_repeat('b', 32)])]);
foreach ([null, true, false] as $bound) {
    $reason = $bound === false ? 'customer_company_not_linked' : 'customer_gateway_unavailable';
    customer_check(bd_customer_evidence_reason($owner, $conflict, $goodRead, $bound) === $reason, 'package conflict needs link evidence');
    customer_check(bd_customer_evidence_reason($owner, $outage, $conflict, $bound) === $reason, 'endpoint conflict needs link evidence');
    customer_check(bd_customer_evidence_reason(null, $conflict, $conflict, $bound) === 'customer_evidence_unavailable', 'missing owner wins');
    customer_check(bd_customer_evidence_reason($owner, $outage, $goodRead, $bound) === 'customer_gateway_unavailable'
        && bd_customer_evidence_reason($owner, $goodRead, $outage, $bound) === 'customer_gateway_unavailable',
        'link evidence cannot override an outage on either read');
    customer_check(bd_customer_evidence_reason($owner, $goodRead, $otherCompany, $bound) === 'customer_mapping_changed',
        'link evidence cannot override a binding mismatch');
    customer_check(bd_customer_evidence_reason($owner, $goodRead, $goodRead, $bound) === null,
        'matching successful reads suffice regardless of link evidence');
}
// The Gateway's own reason decides. Only not_mapped, or no reason and a verified list without the client, means "not linked".
foreach (['not_mapped' => 'customer_company_not_linked', 'authorization_changed' => 'customer_mapping_changed',
    'package_changed' => 'customer_package_changed', 'busy' => 'customer_gateway_busy', 'provider_timeout' => 'customer_gateway_slow',
    'evidence_stale' => 'customer_gateway_unavailable', 'connection_required' => 'customer_gateway_unavailable',
    'conflict' => 'customer_gateway_unavailable', 'service_failure' => 'customer_gateway_unavailable'] as $why => $reason) {
    foreach ([null, true, false] as $bound) {
        foreach (['conflict', 'gateway_unavailable'] as $error) {
            $refused = ['ok' => false, 'error' => $error, 'reason' => $why];
            customer_check(bd_customer_evidence_reason($owner, $refused, $goodRead, $bound) === $reason
                && bd_customer_evidence_reason($owner, $goodRead, $refused, $bound) === $reason, "Gateway reason $why is $reason");
        }
    }
}
$answer = static fn(string $body, int $status = 409): array => mp_security_gateway_request('tenant-a', 'customer_endpoints',
    ['base_url' => 'https://gateway.example.test', 'key_id' => 'k', 'hmac_secret' => str_repeat('s', 32), 'timeout_seconds' => 5,
        'tenant_slugs' => ['tenant-a']],
    static fn(): array => ['status' => $status, 'error' => '', 'body' => $body], null, null, $uuid);
customer_check($answer('{"error":{"message":"private text","reason":"busy"}}') === ['ok' => false, 'error' => 'conflict', 'reason' => 'busy'],
    'the closed reason is kept and the message is dropped');
foreach (['package_changed' => 'customer_package_changed', 'authorization_changed' => 'customer_mapping_changed'] as $why => $reason) {
    foreach ([409, 502] as $status) {
        customer_check(bd_customer_evidence_reason($owner, $answer('{"error":{"message":"private text","reason":"' . $why . '"}}', $status), $goodRead) === $reason,
            "$why means the same with HTTP $status");
    }
}
foreach (['', '{}', 'x', '{"error":"busy"}'] as $body) {
    customer_check($answer($body) === ['ok' => false, 'error' => 'conflict'], 'a missing reason stays missing');
}
foreach (['{"error":{"reason":"private-code"}}', '{"error":{"reason":["busy"]}}'] as $body) {
    $new = $answer($body);
    customer_check($new === ['ok' => false, 'error' => 'conflict', 'reason' => 'unrecognized'] && !mp_bd_customer_failure_ambiguous($new)
        && mp_bd_customer_failure($new, false) === 'unavailable', 'an unknown reason is neither repeated nor read as "not connected"');
}
// The background check's cheaper question about one client's computers: the same answer from another address.
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.test', 'tenant_slugs' => ['tenant-a'], 'customer_tenant_slugs' => ['tenant-a'],
    'customer_companies_enabled' => true, 'key_id' => 'reader', 'hmac_secret' => str_repeat('s', 32)];
$statusRead = static function (int $status, array $body) use ($gateway, $uuid, &$statusUrl): array {
    return bd_customer_read('tenant-a', $uuid, 'status_computers', $gateway, static function (string $url, array $headers, int $timeout, int $max, string $method) use ($status, $body, &$statusUrl): array {
        $statusUrl = "$method $url";
        return ['status' => $status, 'error' => '', 'body' => json_encode($body)];
    });
};
$computers = ['binding' => $binding, 'source_mode' => 'live', 'observed_at' => gmdate('c'), 'items' => []];
customer_check($statusRead(200, $computers) === ['ok' => true, 'data' => [], 'binding' => $binding, 'observed_at' => $computers['observed_at']]
    && $statusUrl === "GET https://gateway.example.test/v1/tenants/tenant-a/customers/$uuid/status-computers", 'the same answer from its own address');
customer_check($statusRead(200, ['binding' => ['customer_id' => $uuid2] + $binding] + $computers) === ['ok' => false, 'error' => 'invalid_response'], 'another customer\'s answer is refused');
customer_check($statusRead(409, ['error' => ['message' => 'x', 'reason' => 'busy']]) === ['ok' => false, 'error' => 'conflict', 'reason' => 'busy'], 'with the same reasons');
customer_check($statusRead(404, ['error' => ['message' => 'not found']]) === ['ok' => false, 'error' => 'not_found'], 'an older Gateway does not know the address');
customer_check(bd_customer_evidence_reason($owner, $outage, $goodRead) === 'customer_gateway_unavailable'
    && bd_customer_evidence_reason($owner, $goodRead, $outage) === 'customer_gateway_unavailable', 'either unavailable read identifies the gateway');
customer_check(bd_customer_evidence_reason($owner, $goodRead, $otherCompany) === 'customer_mapping_changed', 'successful reads from different companies require a fresh mapping review');
customer_check(bd_customer_evidence_reason(null, $conflict, $outage) === 'customer_evidence_unavailable', 'missing ownership takes precedence over the reads');
customer_check(bd_customer_evidence_reason($owner, $goodRead, $goodRead) === null, 'matching successful reads have no evidence refusal');
$session=[]; $token=bd_customer_review($session,$owner,$binding,[$package]);
$review=bd_customer_review_selection($session,$token,$owner,$binding,$package);
customer_check($review!==null,'review freezes exact computer and package');
$post=['csrf'=>str_repeat('a',64),'action'=>'install_computer','review_token'=>$token,'package_ref'=>$package['package_ref'],'confirm'=>'INSTALL BITDEFENDER'];
customer_check(bd_customer_install_form_valid($post,['csrf'=>$post['csrf']]),'valid scoped installation form');
foreach ([[],['csrf'=>''],['csrf'=>str_repeat('b',64)]] as $csrfSession) customer_check(!bd_customer_install_form_valid($post,$csrfSession),'missing or mismatched CSRF refused');
$badPost=$post;$badPost['confirm']=[];
customer_check(!bd_customer_install_form_valid($badPost,['csrf'=>$post['csrf']]),'non-scalar confirmation refused before provider read');
$badPost=$post;$badPost['customer_id']=$uuid;
customer_check(!bd_customer_install_form_valid($badPost,['csrf'=>$post['csrf']]),'browser cannot override customer identity');
// A replacement is never an ordinary install: the install form cannot carry one, and its own forms are separate.
$badPost=$post;$badPost['replaces_agent_id']='12';
customer_check(!bd_customer_install_form_valid($badPost,['csrf'=>$post['csrf']]),'the install form cannot name a replaced computer');
$proposal=['csrf'=>$post['csrf'],'action'=>'replacement_propose','review_token'=>$token,'package_ref'=>$package['package_ref'],'confirm'=>'INSTALL BITDEFENDER','replaces_agent_id'=>'12'];
customer_check(mp_cprp_form_valid($proposal,['csrf'=>$post['csrf']]) && !bd_customer_install_form_valid($proposal,['csrf'=>$post['csrf']])
    && !mp_cprp_form_valid($post,['csrf'=>$post['csrf']]),'the replacement proposal and the install form never validate as each other');
$changed=$package; $changed['facts_hash']=str_repeat('b',64);
customer_check(bd_customer_review_selection($session,$token,$owner,$binding,$changed)===null,'changed package requires fresh review');
customer_check(bd_customer_review_selection($session,$token,bd_customer_agent_owner($pdo,12),$binding,$package)===null,'review cannot move to another client computer');
customer_check(bd_customer_review_selection($session,$token,$owner,$binding,$package,time()+901)===null,'expired review refused');
$expires = $review['expires'];
customer_check(bd_customer_review_refusal($session, $token, $expires + 1) === 'review_expired', 'expired review has its own refusal code');
customer_check(bd_customer_review_refusal([], $token, $expires) === 'review_expired'
    && bd_customer_review_refusal($session, null, $expires) === 'review_expired'
    && bd_customer_review_refusal($session, [], $expires) === 'review_expired', 'unknown, missing or malformed token identifies an unavailable review');
customer_check(bd_customer_review_selection($session, $token, $owner, $binding, $changed, $expires) === null
    && bd_customer_review_refusal($session, $token, $expires) === 'review_changed', 'a changed package on a still-live review is distinguishable from expiry');
$customer=['binding'=>$binding,'client_id'=>21];
$created=bd_deploy_create($pdo,11,$package,7,$review['idempotency_key'],$review['correlation_id'],$customer);
$deployment=bd_deploy_by_id($pdo,$created['deployment_id']);
customer_check($deployment['state']==='authorized','real create mints receipt and authorizes');
$duplicate=bd_deploy_create($pdo,11,$package,7,$review['idempotency_key'],$review['correlation_id'],$customer);
customer_check($duplicate['duplicate'] && $duplicate['job_id']===$created['job_id'] && (int)$pdo->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===1,'exact retry creates one canonical job');
try { bd_deploy_create($pdo,11,$changed,7,$review['idempotency_key'],$review['correlation_id'],$customer); throw new RuntimeException('substitution accepted'); }
catch (MpBitdefenderDeployRefused $e) { customer_check($e->getMessage()==='customer_request_changed','same key cannot substitute package facts'); }
$receipt=bd_customer_receipt($pdo,$deployment);
customer_check($receipt['binding']===$binding && $receipt['package']['modules']===$modules,'durable receipt retains identity and module facts');
$reordered=$package;$reordered['modules']=array_reverse($modules,true);
$pdo->prepare('UPDATE bitdefender_customer_deployments SET package_facts=?')->execute([json_encode($reordered)]);
customer_check(bd_customer_receipt($pdo,$deployment)['package']['modules']===$modules,'stored JSON object ordering cannot change semantic package facts');
$readPackages=static fn($t,$u):array=>['ok'=>true,'binding'=>$binding,'data'=>[$package]];
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,$readPackages)['ok'],'claim accepts fresh matching job and binding');
$payload=(string)$pdo->query('SELECT payload FROM jobs')->fetchColumn();
$wire=json_decode($payload,true); customer_check(array_keys($wire)===['deployment_id','package_ref','ticket'],'existing strict agent payload remains unchanged');
$wire['package_ref']='pkg_'.str_repeat('f',32); $pdo->prepare('UPDATE jobs SET payload=?')->execute([json_encode($wire)]);
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,$readPackages)['error']==='customer_request_changed','claim rejects tampered package payload');
$pdo->prepare('UPDATE jobs SET payload=?')->execute([$payload]);
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,static fn()=>['ok'=>false])['retryable'],'provider outage leaves claim retryable');
$badBinding=$binding;$badBinding['mapping_revision']=2;
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,static fn()=>['ok'=>true,'binding'=>$badBinding,'data'=>[$package]])['error']==='customer_mapping_changed','claim rejects stale mapping');
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,static fn()=>['ok'=>true,'binding'=>$binding,'data'=>[$changed]])['error']==='customer_package_changed','claim rejects changed package facts');
$pdo->exec('UPDATE users SET is_active=0 WHERE id=7');
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,$readPackages)['error']==='customer_authorization_changed','claim checks current operator authority');
$pdo->exec('UPDATE users SET is_active=1 WHERE id=7');
foreach (["role='viewer'",'tenant_id=8','is_active=0'] as $mutation) {
    $pdo->exec('UPDATE users SET '.$mutation.' WHERE id=7');
    customer_check(bd_customer_validate_job($pdo,$deployment,[],false,$readPackages)['error']==='customer_authorization_changed','queued customer request refuses revoked or foreign operator');
    $legacy=$deployment;$legacy['idempotency_key']='idem-'.str_repeat('a',32);
    customer_check(!bd_customer_validate_job($pdo,$legacy,[])['ok'],'legacy request also refuses revoked or foreign operator');
    try { bd_deploy_create($pdo,11,$package,7,$review['idempotency_key'],$review['correlation_id'],$customer); throw new RuntimeException('revoked retry accepted'); }
    catch (MpBitdefenderDeployRefused $e) { customer_check($e->getMessage()==='customer_authorization_changed','revoked retry cannot create or authorize a job'); }
    $pdo->exec("UPDATE users SET role='admin',tenant_id=7,is_active=1 WHERE id=7");
}
$pdo->exec("UPDATE users SET role='tech' WHERE id=7");
customer_check(bd_customer_validate_job($pdo,$deployment,[],false,$readPackages)['actor']===['id'=>7,'role'=>'tech'],'claim uses actual technician authority');
customer_check(bd_deploy_current_actor($pdo,999)===null && bd_deploy_current_actor($pdo,8)===null,'missing and foreign identities refused');
$pdo->exec("UPDATE users SET role='admin' WHERE id=7");
foreach (['client_id=22','is_archived=1','tenant_id=8'] as $mutation) {
    $pdo->exec('UPDATE agents SET '.$mutation.' WHERE id=11');
    customer_check(bd_customer_validate_job($pdo,$deployment,[],false,$readPackages)['error']==='customer_ownership_changed','claim and delivery reject '.$mutation);
    $pdo->exec('UPDATE agents SET client_id=21,is_archived=0,tenant_id=7 WHERE id=11');
}
$config=['enabled'=>true,'base_url'=>'https://gateway.example.invalid','key_id'=>'reader','hmac_secret'=>str_repeat('r',32),'tenant_slugs'=>['tenant-a'],
    'customer_companies_enabled'=>true,'customer_tenant_slugs'=>['tenant-a'],'deploy_enabled'=>true,'deploy_key_id'=>'deployer','deploy_hmac_secret'=>str_repeat('d',32)];
$otherPackage = ['package_ref' => 'pkg_' . str_repeat('b',32), 'name' => 'North - Windows - EDR on (2)'] + $package;
$pdo->exec('CREATE TABLE bitdefender_provision_requests (tenant_id INTEGER, client_id INTEGER, kind TEXT, state TEXT, PRIMARY KEY(tenant_id,client_id,kind))');
$pdo->exec("INSERT INTO bitdefender_provision_requests VALUES (7,21,'company','queued'),(7,22,'package','submitted'),(8,21,'package','queued')");
$pdo->exec("INSERT INTO agents VALUES (14,7,21,0,'NEW-PC','','Windows 11','1.25.2','[\"bitdefender_install\"]')");
$pdo->exec('ALTER TABLE agents ADD COLUMN last_seen_at TEXT');
$pdo->exec('ALTER TABLE agents ADD COLUMN heartbeat_secs INTEGER DEFAULT 60');
$pdo->exec('CREATE TABLE inventory (agent_id INTEGER PRIMARY KEY, data_json TEXT, updated_at TEXT)');
$pdo->exec('CREATE TABLE agent_metric_samples (agent_id INTEGER, metric_key TEXT, instance TEXT, value REAL, sampled_at TEXT)');
$newAgent = $pdo->query('SELECT * FROM agents WHERE id=14')->fetch();
require_once __DIR__ . '/../lib/bitdefender_protection_store.php';
$pdo->prepare('INSERT INTO inventory VALUES (?, ?, ?)')->execute([14,
    json_encode(['software' => [['name' => 'Sophos Endpoint Agent'], ['name' => 'Unrelated application']]]), gmdate('Y-m-d H:i:s')]);
$sample = $pdo->prepare("INSERT INTO agent_metric_samples VALUES (?, 'av_rtp_enabled', '', ?, ?)");
$sample->execute([14, 1, gmdate('Y-m-d H:i:s', time() - 120)]);
$sample->execute([14, 0, gmdate('Y-m-d H:i:s')]);
$local = mp_bd_protection_local($pdo, 21, 14);
customer_check(array_keys($local['agents']) === [14] && (int)$local['evidence'][14]['defender']['rtp'] === 0
    && array_values($local['evidence'][14]['software']) === ['Sophos Endpoint Agent'], 'only the latest Defender sample and recognized software leave the local reader');
customer_check(mp_bd_protection_local($pdo, 22, 14)['agents'] === [] && mp_bd_protection_local($pdo, 23)['agents'] === []
    && mp_bd_protection_local($pdo, 0)['agents'] === [], 'another client, another tenant and the unassigned group cannot widen the selection');
$visible = [$package, $otherPackage];
$calls = [];
$pickerTransport = static function ($url, $headers, $timeout, $max, $method, $body) use ($binding, &$visible, &$calls): array {
    $calls[] = basename($url);
    if (str_ends_with($url, '/summary')) return ['status' => 503, 'error' => '', 'body' => ''];
    $items = str_ends_with($url, '/packages') ? $visible : [];
    return ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => gmdate('c'), 'items' => $items])];
};
$picker = static fn() => bd_deploy_page_context($pdo, $newAgent, ['id'=>7,'role'=>'tech'], $config, $pickerTransport);
$fullCatalogue = static fn(array $context): bool => $context['customer']['client_id'] === 21 && $context['may_request']
    && $context['current_package_name'] === null && $context['package_preparing'] === false
    && array_column($context['packages'], 'package_ref') === [$package['package_ref'], $otherPackage['package_ref']];
$firstPanel = $picker();
customer_check($calls === ['packages', 'endpoints'], 'the panel reuses the customer report without reading the account summary or endpoints');
customer_check($fullCatalogue($firstPanel), 'a missing choice table still offers every package in the bound customer catalogue');
$automaticPackage = ['package_ref' => 'pkg_' . str_repeat('c',32), 'name' => 'North - Windows'] + $package;
/** No package is standard, neither the only one nor the one with the automatic name. */
$noStandard = static function () use ($picker, $package, $automaticPackage, &$visible): bool {
    [$before, $found] = [$visible, []];
    foreach ([[$package], [$package, $automaticPackage]] as $visible) $found[] = $picker()['standard_package'];
    $visible = $before;
    return $found === [null, null];
};
customer_check($noStandard(), 'without the choice table none of them is the standard one');
customer_check($firstPanel['protection']['key'] === 'unprotected' && $firstPanel['protection']['av_status'] === 'seen',
    'the readable customer report and local Sophos evidence suffice');
$company = ['company_ref' => $binding['company_ref'], 'display_name' => 'North', 'verified_at' => gmdate('c'), 'available' => true];
$link = ['customer_id' => $uuid, 'company_ref' => $binding['company_ref'], 'mapping_revision' => 1, 'created_at' => gmdate('c')];
foreach ([
    [409, 409, true, 'customer_gateway_unavailable'], [409, 409, false, 'customer_company_not_linked'],
    [409, 200, true, 'customer_gateway_unavailable'], [200, 409, true, 'customer_gateway_unavailable'],
] as [$packagesCode, $endpointsCode, $linked, $reason]) {
    $resources = [];
    $interrupted = static function ($url) use (&$resources, $packagesCode, $endpointsCode, $linked, $company, $link, $binding, $package): array {
        $resources[] = $resource = basename($url);
        if ($resource === 'summary') return ['status' => 503, 'error' => '', 'body' => ''];
        if ($resource === 'customer-companies') {
            $data = ['source_mode' => 'live', 'connection' => ['display_name' => 'Example MSP', 'verified_at' => gmdate('c')],
                'companies' => [$company], 'bindings' => $linked ? [$link] : []];
            return ['status' => 200, 'error' => '', 'body' => json_encode($data)];
        }
        $packages = $resource === 'packages';
        return ['status' => $packages ? $packagesCode : $endpointsCode, 'error' => '', 'body' => json_encode([
            'binding' => $binding, 'source_mode' => 'live', 'observed_at' => gmdate('c'), 'items' => $packages ? [$package] : []])];
    };
    $panel = bd_deploy_page_context($pdo, $newAgent, ['id'=>7,'role'=>'tech'], $config, $interrupted);
    $expectedReads = ['packages', 'endpoints', 'customer-companies'];
    if ($endpointsCode !== 200) $expectedReads[] = 'summary';
    customer_check($resources === $expectedReads && $panel['eligibility']['reason'] === $reason
        && !$panel['may_request'] && $panel['packages'] === [] && $panel['customer'] === null,
        'one companies read after a conflict explains the refusal without offering an install');
    customer_check($panel['protection']['key'] === ($linked && $endpointsCode !== 200 ? 'unknown' : 'unprotected')
        && $panel['protection']['may_install'] === ($endpointsCode === 200),
        'a linked interruption stays unknown, and local software alone cannot authorize installation');
    $resources = [];
    $explained = bd_customer_read_explained('tenant-a', $uuid, 'endpoints', $config, $interrupted);
    customer_check($resources === ($endpointsCode === 200 ? ['endpoints'] : ['endpoints', 'customer-companies'])
        && ($explained['reason'] ?? null) === ($linked || $endpointsCode === 200 ? null : 'not_mapped') && $explained['ok'] === ($endpointsCode === 200),
        'a refusal without a reason means "no company" only when the companies list proves it');
    $resources = [];
    $panel = bd_deploy_page_context($pdo, $newAgent, ['id'=>7,'role'=>'tech'], $config, $interrupted, clientBound: false);
    customer_check(!in_array('customer-companies', $resources, true) && $panel['eligibility']['reason'] === 'customer_company_not_linked',
        'caller already established there is no link');
}
$calls = [];
$panel = bd_deploy_page_context($pdo, $newAgent, ['id'=>7,'role'=>'tech'], $config, $pickerTransport,
    clientRead: $conflict, protection: mp_bd_protection_status(['report' => ['state' => 'unavailable']]), clientBound: null);
customer_check($calls === ['packages'] && $panel['eligibility']['reason'] === 'customer_gateway_unavailable' && !$panel['may_request'],
    'the client page already tried the catalogue, even when its result is unknown');
$placeholder = mp_bd_protection_local($pdo, 21, 11, receiptOnly: true);
customer_check($placeholder['links'] === [] && $placeholder['receipt']['state'] === bd_deploy_latest_for_agent($pdo, 11)['state'],
    'the placeholder only reads the latest receipt for this computer');

// An already queued install keeps its receipt, even after the current package changes for new reviews.
$pdo->exec('CREATE TABLE bitdefender_client_protection (tenant_id INTEGER, client_id INTEGER, edr_mode TEXT, package_generation INTEGER, current_package_name TEXT, retired_package_names TEXT, updated_by INTEGER)');
$pdo->prepare('INSERT INTO bitdefender_client_protection VALUES (7,21,?,1,?,?,7)')->execute(['on', $otherPackage['name'], json_encode([$package['name']])]);
$pdo->choiceReadError = new PDOException('choice table read denied');
customer_check($fullCatalogue($picker()), 'an unreadable choice table keeps the same customer catalogue available');
customer_check($noStandard(), 'an unreadable choice makes none of them the standard one');
foreach ([new TenantScopeMissing(), new TenantNotScoped()] as $scopeError) {
    $pdo->choiceReadError = $scopeError;
    try {
        $picker();
        throw new RuntimeException('install context swallowed ' . get_class($scopeError));
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        customer_check($e === $scopeError, 'the choice read preserves ' . get_class($scopeError));
    }
}
$pdo->choiceReadError = null;
$visible = [$package];
$context = $picker();
customer_check($context['may_request'] && !$context['package_preparing'] && array_column($context['packages'], 'name') === [$package['name']],
    'a company request or another client or tenant package request cannot announce a replacement');
$pdo->exec("INSERT INTO bitdefender_provision_requests VALUES (7,21,'package','queued')");
$context = $picker();
customer_check($context['may_request'] && $context['package_preparing'] && array_column($context['packages'], 'name') === [$package['name']],
    'the earlier package is still selectable until the confirmed successor appears');
$earlierReview = bd_customer_review($session, $context['customer']['owner'], $binding, $context['packages']);
foreach (['submitted' => true, 'needs_admin' => false, 'done' => false] as $state => $preparing) {
    $pdo->prepare("UPDATE bitdefender_provision_requests SET state=? WHERE tenant_id=7 AND client_id=21 AND kind='package'")->execute([$state]);
    $context = $picker();
    customer_check($context['package_preparing'] === $preparing && $context['may_request'] && $context['current_package_name'] === null
        && array_column($context['packages'], 'name') === [$package['name']], 'missing successor with package queue state ' . $state);
}
$visible[] = $otherPackage;
$context = $picker();
$latestReview = bd_customer_review($session, $context['customer']['owner'], $binding, $context['packages']);
customer_check($context['current_package_name'] === $otherPackage['name'] && !$context['package_preparing']
    && array_column($context['packages'], 'name') === [$otherPackage['name']]
    && bd_customer_review_selection($session, $latestReview, $context['customer']['owner'], $binding, $package) === null
    && bd_customer_review_selection($session, $earlierReview, $context['customer']['owner'], $binding, $package) !== null
    && !in_array($post['package_ref'], array_column($context['packages'], 'package_ref'), true),
    'even a ref from a valid older review is absent from the fresh POST catalogue');
customer_check($context['standard_package'] === ['package_ref' => $otherPackage['package_ref'], 'why' => 'recorded'], 'the recorded package is the standard one');
$pdo->exec('CREATE TEMP TABLE kept AS SELECT * FROM bitdefender_client_protection');
$pdo->exec('DELETE FROM bitdefender_client_protection');
$visible[] = $automaticPackage;
customer_check($picker()['standard_package'] === ['package_ref' => $automaticPackage['package_ref'], 'why' => 'automatic'], 'without a choice it is the one Milepost named after the client');
$visible = [$package];
customer_check($picker()['standard_package'] === ['package_ref' => $package['package_ref'], 'why' => 'only'], 'or the only one there is');
$pdo->exec("UPDATE bitdefender_provision_requests SET state='submitted' WHERE tenant_id=7 AND client_id=21 AND kind='package'");
$context = $picker();
customer_check([$context['standard_package'], $context['package_preparing']] === [null, false], 'but not while Milepost makes the first one');
$pdo->exec('ALTER TABLE bitdefender_provision_requests RENAME TO queue_away');
customer_check($noStandard(), 'an unreadable queue makes none of them the standard one');
$pdo->exec('ALTER TABLE queue_away RENAME TO bitdefender_provision_requests');
$pdo->exec("UPDATE bitdefender_provision_requests SET state='done' WHERE tenant_id=7 AND client_id=21 AND kind='package'");
$visible = [$package, $otherPackage];
customer_check($picker()['standard_package'] === null, 'with several others a person picks one');
$pdo->exec('INSERT INTO bitdefender_client_protection SELECT * FROM kept');
$pdo->exec('DROP TABLE kept');
$pdo->exec('DROP TABLE bitdefender_provision_requests');
$context = $picker();
customer_check($context['current_package_name'] === $otherPackage['name'] && $context['package_preparing'] === false
    && array_column($context['packages'], 'name') === [$otherPackage['name']]
    && $context['standard_package'] === ['package_ref' => $otherPackage['package_ref'], 'why' => 'recorded'], 'losing queue storage still honors the confirmed choice and retired package list');
customer_check(bd_customer_validate_job($pdo, $deployment, [], false, $readPackages)['ok'], 'retirement preserves the original queued job and its package receipt');
customer_check(bd_deploy_consume_ticket($pdo,$deployment['id'],11,$created['ticket']),'private ticket delivered once');
customer_check(!bd_deploy_consume_ticket($pdo,$deployment['id'],11,$created['ticket']),'ticket replay refused');
bd_deploy_walk($pdo,$deployment['id'],'awaiting_enrollment','','agent');
$deployment=bd_deploy_by_id($pdo,$deployment['id']);
$agent=$pdo->query('SELECT * FROM agents WHERE id=11')->fetch();
$detail=['endpoint_ref'=>'ep_'.str_repeat('a',32),'name'=>'TEST-PC','fqdn'=>'test-pc.example.invalid','milepost_linked'=>false,'milepost_agent_id'=>null,
    'detail_state'=>'complete','observed_at'=>gmdate('c'),'protection_state'=>'attention_required','policy'=>['state'=>'applied'],
    'security_agent'=>['product_version'=>'8.test'],'modules'=>$modules,'license_state'=>'unknown','online_state'=>'online'];
// No stored owner and no advertised install capability, so neither customer nor legacy mode reads a provider.
$panelAgent = ['id' => 99, 'client_id' => 21, 'os_name' => 'Windows 11', 'capabilities_json' => '[]'];
$mayReviewClient = static fn(string $role, array $raw): ?bool =>
    bd_deploy_page_context($pdo, $panelAgent, ['id' => 7, 'role' => $role], $raw)['may_review_client'] ?? null;
customer_check($mayReviewClient('admin', $config) === true && $mayReviewClient('tech', $config) === true,
    'both roles admitted to Protection can review a client in their tenant');
customer_check($mayReviewClient('viewer', $config) === false, 'a viewer has no client review link');
customer_check($mayReviewClient('admin', array_replace($config, ['customer_companies_enabled' => false])) === false
    && $mayReviewClient('tech', array_replace($config, ['tenant_slugs' => ['tenant-a', 'tenant-b'], 'customer_tenant_slugs' => ['tenant-b']])) === false,
    'a disabled customer path or a path belonging only to another tenant offers no review link');
$wireDetail=$detail+['tenant_id'=>'tenant-a','provider'=>'bitdefender','machine_type'=>'computer','product_outdated'=>false,'malware'=>['detected_last_24h'=>'no','infected'=>'no']];
$wireDetail['security_agent']['signatures_outdated']='no';
$catalogue=['binding'=>$binding,'source_mode'=>'live','observed_at'=>gmdate('c'),'items'=>[$wireDetail]];
$transport=static function($url,$headers,$timeout,$max,$method,$body)use(&$catalogue,$uuid):array{
    customer_check(str_contains($url,'/customers/'.$uuid.'/') && $method==='GET' && $body==='','transport uses the scoped read route');
    return ['status'=>200,'body'=>json_encode($catalogue),'error'=>''];
};
customer_check(bd_customer_read('tenant-a',$uuid,'endpoints',$config,$transport)['ok'],'actual endpoint wire envelope normalizes');
$catalogue['items'][0]['endpoint_ref']=[];
customer_check(!bd_customer_read('tenant-a',$uuid,'endpoints',$config,$transport)['ok'],'malformed provider reference refused without a type error');
$catalogue['items']=[$wireDetail];$catalogue['items'][0]['tenant_id']='tenant-b';
customer_check(!bd_customer_read('tenant-a',$uuid,'endpoints',$config,$transport)['ok'],'transport rejects cross-tenant endpoint');
$catalogue['items']=[$package];
customer_check(bd_customer_read('tenant-a',$uuid,'packages',$config,$transport)['ok'],'actual package wire envelope normalizes');
$catalogue['items'][0]['installation_link']='https://download.example.invalid/private-fixture';
customer_check(!bd_customer_read('tenant-a',$uuid,'packages',$config,$transport)['ok'],'private link cannot enter listing');
$linkBody=['binding'=>$binding,'package'=>$package,'installation_link'=>'https://download.example.invalid/private-fixture'];
$linkTransport=static function($url,$headers,$timeout,$max,$method,$body)use(&$linkBody,$binding,$package,$deployment):array{
    $request=json_decode($body,true);
    customer_check($method==='POST' && str_ends_with($url,'/customers/'.$binding['customer_id'].'/packages/'.$package['package_ref'].'/installation-link')
        && $request['actor']===['type'=>'milepost_user','id'=>'7','role'=>'tech'] && $request['binding']===$binding && $request['package_facts_hash']===$package['facts_hash']
        && $request['agent_id']===(int)$deployment['agent_id'] && $request['job_id']===(int)$deployment['job_id'],'private issuance carries exact customer package and job');
    return ['status'=>200,'body'=>json_encode($linkBody),'error'=>''];
};
customer_check(bd_customer_installation_link($deployment,$receipt,$config,['id'=>7,'role'=>'tech'],$linkTransport)['ok'],'private issuance accepts matching immediate response');
$linkBody['binding']['company_ref']='cmp_'.str_repeat('f',32);
customer_check(!bd_customer_installation_link($deployment,$receipt,$config,['id'=>7,'role'=>'tech'],$linkTransport)['ok'],'private issuance refuses another company');
$linkBody['binding']=$binding;$linkBody['package']['facts_hash']=str_repeat('f',64);
customer_check(!bd_customer_installation_link($deployment,$receipt,$config,['id'=>7,'role'=>'tech'],$linkTransport)['ok'],'private issuance refuses changed package');
customer_check(bd_customer_evidence_ready($detail,$package),'AV-only installation can be confirmed without EDR or a false licensing claim');
$stale=$detail;$stale['observed_at']=gmdate('c',time()-901);
customer_check(!bd_customer_evidence_ready($stale,$package),'stale detail cannot complete');
$edr=$package;$edr['modules']['edr_sensor']='enabled';
customer_check(!bd_customer_evidence_ready($detail,$edr),'selected EDR must be confirmed');
customer_check(bd_deploy_agent_steps('installing','modules_active')===[],'agent cannot report provider module success');
$readInventory=static fn($t,$u):array=>['ok'=>true,'binding'=>$binding,'data'=>[$detail]];
$unavailable=bd_customer_reconcile($pdo,$agent,$deployment,'tenant-a',static fn()=>['ok'=>false],[]);
customer_check($unavailable['advanced']===[] && $unavailable['deployment']['state']==='awaiting_enrollment','outage preserves pending receipt');
$done=bd_worker_run_tenant($pdo,'tenant-a',static fn()=>throw new RuntimeException('legacy endpoint route used'),40,$readInventory);
customer_check($done['advanced']===3 && bd_deploy_by_id($pdo,$deployment['id'])['state']==='succeeded','background worker matches and completes through selected modules');
$historic=bd_deploy_by_id($pdo,$deployment['id']);
$current=bd_customer_current_endpoint($pdo,$historic,$receipt,'tenant-a',[],$readInventory);
customer_check($current['ok'] && $current['data']['license_state']==='unknown','current license is separate from successful receipt');
$pdo->exec('UPDATE agents SET client_id=22 WHERE id=11');
customer_check(array_column(mp_bd_workspace_deployments($pdo,21),'id')===[$deployment['id']] && mp_bd_workspace_deployments($pdo,22)===[],'moved computer history stays with original client');
customer_check(!bd_customer_current_endpoint($pdo,$historic,$receipt,'tenant-a',[],$readInventory)['ok'],'old company evidence not shown for moved computer');
customer_check(bd_deploy_by_id($pdo,$deployment['id'])['state']==='succeeded','historical result is preserved after move');
$pdo->exec('UPDATE agents SET client_id=21 WHERE id=11');
$jobCount=(int)$pdo->query('SELECT COUNT(*) FROM jobs')->fetchColumn();
customer_check($jobCount===1,'page reads and background reconciliation never create installations');
$pdo->exec("UPDATE users SET role='tech' WHERE id=7");
$next=bd_deploy_create($pdo,11,$package,7,'bdc-'.str_repeat('e',32),'corr-'.str_repeat('e',32),$customer);
bd_deploy_consume_ticket($pdo,$next['deployment_id'],11,$next['ticket']);
bd_deploy_walk($pdo,$next['deployment_id'],'awaiting_enrollment','','agent');
$pending=bd_deploy_by_id($pdo,$next['deployment_id']);
$candidate=$detail;$candidate['endpoint_ref']='ep_'.str_repeat('b',32);
$candidate2=$candidate;$candidate2['endpoint_ref']='ep_'.str_repeat('c',32);
$ambiguousRead=static fn()=>['ok'=>true,'binding'=>$binding,'data'=>[$candidate,$candidate2]];
$ambiguous=bd_customer_reconcile($pdo,$agent,$pending,'tenant-a',$ambiguousRead,[]);
customer_check($ambiguous['advanced']===[] && empty($ambiguous['deployment']['endpoint_ref']) && count($ambiguous['choices'])===2,'ambiguous customer inventory requires operator selection');
$admin=['id'=>7,'role'=>'tech'];
customer_check((int)$pdo->query('SELECT COUNT(*) FROM jobs')->fetchColumn()===$jobCount+1,'technician explicit request creates exactly one selected computer job');
customer_check(bd_customer_confirm_match($pdo,$agent,$pending,$admin,'ep_'.str_repeat('f',32),'tenant-a',[],$ambiguousRead)[0]==='err','match cannot select an endpoint absent from current company');
$pdo->exec('UPDATE users SET is_active=0 WHERE id=7');
customer_check(bd_customer_confirm_match($pdo,$agent,$pending,$admin,$candidate['endpoint_ref'],'tenant-a',[],$ambiguousRead)[0]==='err','match rechecks operator authority');
$pdo->exec('UPDATE users SET is_active=1 WHERE id=7');
customer_check(bd_customer_confirm_match($pdo,$agent,$pending,$admin,$candidate['endpoint_ref'],'tenant-a',[],static fn()=>['ok'=>true,'binding'=>$badBinding,'data'=>[$candidate]])[0]==='err','match refuses changed customer binding');
customer_check(bd_customer_confirm_match($pdo,$agent,$pending,$admin,$candidate['endpoint_ref'],'tenant-a',[],$ambiguousRead)[0]==='ok','technician can resolve a current offered ambiguity');
$pdo->exec('UPDATE agents SET client_id=22 WHERE id=11');
$asked=[];$presentRead=static function(string $t,string $u)use(&$asked):array{$asked[]=$u;return ['ok'=>false];};
bd_worker_run_tenant($pdo,'tenant-a',static fn()=>throw new RuntimeException('legacy route used'),40,$presentRead);
$moved=bd_deploy_by_id($pdo,$pending['id']);
customer_check([$moved['state'],$moved['state_reason']]===['pending_verification','customer_ownership_changed'] && $asked===[$uuid2],
    'a moved computer whose installer may have run stays reserved, and only its present client is read');
$pdo->exec("UPDATE bitdefender_deployments SET state='authorized',link_delivered_at=NULL WHERE id=".(int)$pending['id']);
bd_worker_run_tenant($pdo,'tenant-a',static fn()=>throw new RuntimeException('legacy route used'),40,$presentRead);
customer_check(bd_deploy_by_id($pdo,$pending['id'])['state']==='failed' && $asked===[$uuid2],'without a delivered link a moved computer is free again, and no client is read');
customer_check(bd_deploy_by_id($pdo,$historic['id'])['state']==='succeeded','containment does not rewrite historical success');
tenant_unbind();tenant_bind(8);
customer_check(bd_deploy_by_id($pdo,$deployment['id'])===null && mp_bd_workspace_deployments($pdo,0)===[],'other tenant cannot read receipts');
tenant_unbind();
echo "BITDEFENDER CUSTOMER DEPLOYMENT TESTS PASSED ($checks checks)\n";
