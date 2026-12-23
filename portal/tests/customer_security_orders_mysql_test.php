<?php
/** Real scoped database and authorization feed; only remote order services are synthetic. */
declare(strict_types=1);
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
require __DIR__.'/repair_execution_mysql_test.php';
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec("ALTER TABLE clients ADD name VARCHAR(128) DEFAULT 'Synthetic business',ADD notes TEXT");
$p->exec('ALTER TABLE agents ADD agent_uid CHAR(36),ADD hostname VARCHAR(128) DEFAULT "Synthetic computer",ADD display_name VARCHAR(128) DEFAULT ""');
$p->exec('CREATE TABLE managed_customer_identity_bindings (tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))');
$p->prepare('INSERT INTO managed_customer_identity_bindings VALUES(1,?,?)')->execute([$customer,'alpha']);
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-10-02_westy_alert_queue.sql'));
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-09-11_bitdefender_deployments.sql'));
require_once __DIR__.'/sql_file.php';
$sql=file_get_contents(__DIR__.'/../db/migrations/2026-10-03_customer_security_orders.sql');
$statements=mp_test_sql_statements($sql);
mp_test_execute_sql($p,$sql);
check((int)$p->query('SELECT (SELECT COUNT(*) FROM customer_security_orders)+(SELECT COUNT(*) FROM customer_security_installations)+(SELECT COUNT(*) FROM customer_security_agent_locks)')->fetchColumn()===0,
    'order migration creates empty order tables');
$found=$p->query("SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema=DATABASE() AND trigger_name LIKE 'cso\\_guard\\_%'")->fetchAll(PDO::FETCH_COLUMN);sort($found);
check($found===['cso_guard_customer_install_insert','cso_guard_customer_job_insert','cso_guard_customer_job_update','cso_guard_installation_facts',
    'cso_guard_legacy_install_insert','cso_guard_legacy_install_update','cso_guard_order_facts'],'order migration installs every guard trigger');
$GLOBALS['CONFIG']['customer_portal']=['enabled'=>true,'secret'=>str_repeat('e',64),'provider_slugs'=>['8west']];
$GLOBALS['CONFIG']['customer_security_orders']=['enabled'=>true,'tenant_key'=>'8west',
    'gateway'=>['origin'=>'https://gateway.example.test','key_id'=>'orders','secret'=>str_repeat('g',64)],
    'coastmark'=>['origin'=>'https://billing.example.test','secret'=>str_repeat('b',64)]];
$GLOBALS['CONFIG']['suite_sso']=['issuer'=>'https://identity.invalid','authorization_feed_secret'=>str_repeat('f',64),
    'revocation_url'=>'https://identity.invalid/suite-revocations.php','revocation_cache_path'=>$root.'/feed.json','session_version_mode'=>'strict'];
require $root.'/lib/customer_security_installations.php';
function order_feed(bool $allow=true,string $session='1.1',string $subject='t10u12'):void {
    global $root;
    $body=json_encode(['generated_at'=>gmdate('Y-m-d\TH:i:s\Z'),'count'=>0,'revoked'=>[],
        'authorization_count'=>$allow?1:0,'authorizations'=>$allow?[['sub'=>$subject,'session_version'=>$session]]:[]]);
    if(!suite_revocation_write_cache($root.'/feed.json',time(),$body,hash_hmac('sha256',$body,str_repeat('f',64))))throw new RuntimeException('Feed fixture');
}
function order_device():array {
    global $p,$customer;
    static $next=3;$id=$next++;
    $p->prepare("INSERT INTO agents (id,tenant_id,client_id,agent_uid,os_name,capabilities_json,agent_version,last_seen_at,presence)
        VALUES(?,1,1,?,'Windows 11','[\"bitdefender_install\"]','1.25.2',UTC_TIMESTAMP(),'online')")
        ->execute([$id,sprintf('11111111-1111-4111-8111-%012d',$id)]);
    return ['id'=>$id,'reference'=>$id.':'.hash_hmac('sha256','device:1:'.$customer.':'.$id,str_repeat('e',64))];
}
$s=['tenant_id'=>1,'client_id'=>1,'provider_slug'=>'8west','customer_id'=>$customer,'identity_tenant_slug'=>'alpha',
    'subject'=>'t10u12','session_version'=>'1.1','role'=>'client_owner'];
$remote=(object)['calls'=>[],'quotes'=>[],'receipts'=>[],'stages'=>[],'after'=>null,'billing'=>true,'endpoints'=>[],'mdr'=>'unknown','service'=>'active'];
$fixture=json_decode(file_get_contents(__DIR__.'/fixtures/customer_orders/coastmark_secure_plus_v1.json'),true,16,JSON_THROW_ON_ERROR);
$transport=static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)use($remote,$fixture):array {
    $r=json_decode($body,true,16,JSON_THROW_ON_ERROR);$scope=$r['scope'];$now=gmdate('Y-m-d\TH:i:s\Z');
    $service=str_contains($url,'gateway.')?'gateway':'coastmark'; $action=$service==='gateway'?basename($url):$r['action'];
    $remote->calls[]=$service.':'.$action;
    if ($service==='gateway' && $action==='plan') {
        $modules=[];foreach(['antimalware','advancedThreatControl','advancedAntiExploit','networkAttackDefense','firewall','contentControl','deviceControl','edrSensor'] as $name) $modules[$name]=$name!=='deviceControl';
        $out=['plan'=>['version'=>1,'reference'=>bin2hex(random_bytes(16)),'scope'=>$scope,'profile'=>'secure-plus-windows-v1',
            'company_name'=>'8 West '.$scope['customer_id'],'company_ref'=>'','mapping_revision'=>0,'create_company'=>true,
            'package'=>['name'=>'8 West Secure Plus '.$scope['customer_id'],'description'=>'Customer-approved Secure Plus for managed Windows computers',
                'modules'=>$modules,'remove_competitors'=>false,'scan_before_install'=>true],
            'package_ref'=>'','package_facts_hash'=>'','create_package'=>true,'provider_fingerprint'=>str_repeat('a',64),
            'observed_at'=>$now,'expires_at'=>$remote->expires??gmdate('Y-m-d\TH:i:s\Z',time()+600),'hash'=>str_repeat('f',64)]];
    } elseif ($service==='coastmark' && $action==='quote') {
        if (!$remote->billing) $out=['ok'=>true,'state'=>'billing_setup_required','fulfillment_authorized'=>false];
        else {
            $key=$r['input']['request_key'];
            if(!isset($remote->quotes[$key])) {
                $q=['version'=>1,'reference'=>bin2hex(random_bytes(16)),'scope'=>$scope,'offer'=>$fixture['quote']['offer'],
                    'fulfillment_spec_sha256'=>$r['input']['fulfillment_spec_sha256'],'created_at'=>$now,'expires_at'=>$remote->expires??gmdate('Y-m-d\TH:i:s\Z',time()+600)];
                $q['quote_hash']=mp_cso_digest($q);$remote->quotes[$key]=$q;
            }
            $out=['ok'=>true,'state'=>'review_required','quote'=>$remote->quotes[$key],'fulfillment_authorized'=>false];
        }
    } elseif ($service==='coastmark' && $action==='accept') {
        $key=$r['input']['request_key'];$q=$remote->quotes[$key];
        if (!isset($remote->receipts[$key])) {
            $o=['version'=>1,'reference'=>bin2hex(random_bytes(16)),'state'=>'accepted','accepted_at'=>$now,'quote'=>$q];
            $o['receipt_sha256']=mp_cso_digest($o);$o['signature']=str_repeat('d',64);$remote->receipts[$key]=$o;
        }
        $out=['ok'=>true,'state'=>'accepted','order'=>$remote->receipts[$key],'fulfillment_authorized'=>true];
    } elseif ($service==='coastmark' && $action==='status') {
        $found=null;foreach($remote->receipts as $receipt)if($receipt['reference']===$r['input']['reference'])$found=$receipt;
        if ($found===null)throw new RuntimeException('Synthetic receipt missing');
        $out=['ok'=>true,'state'=>'accepted','order'=>$found,'fulfillment_authorized'=>true];
    } elseif ($service==='gateway' && $action==='fulfill') {
        $ref=$r['receipt']['reference'];$stage=($remote->stages[$ref]??'')==='company_ready'?'ready':'company_ready';$remote->stages[$ref]=$stage;
        $out=['operation'=>['reference'=>$ref,'stage'=>$stage,'company_ref'=>'cmp_'.str_repeat('a',32),
            'created_at'=>$now,'updated_at'=>substr($now,0,19).sprintf('.%09dZ',count($remote->calls))]];
        if ($stage==='ready')$out['operation']+=['package_ref'=>'pkg_'.str_repeat('b',32),'package_facts_hash'=>str_repeat('c',64)];
    } elseif ($service==='gateway' && in_array($action,['validate-installation','status','installation-evidence'],true)) {
        $ref=$r['receipt']['reference'];
        $out=['operation'=>['reference'=>$ref,'stage'=>$remote->stages[$ref]??'unknown','company_ref'=>'cmp_'.str_repeat('a',32),
            'package_ref'=>'pkg_'.str_repeat('b',32),'package_facts_hash'=>str_repeat('c',64),'created_at'=>$now,'updated_at'=>$now]];
        if($action==='installation-evidence') {
            $out['endpoints']=['binding'=>['tenant'=>'8west','customer_id'=>$scope['customer_id'],'company_ref'=>'cmp_'.str_repeat('a',32),'mapping_revision'=>1],
                'source_mode'=>'live','observed_at'=>$now,'items'=>$remote->endpoints];
            foreach($out['endpoints']['items'] as &$item)$item['observed_at']=$now;unset($item);
            $out['license']=['source_mode'=>'live','observed_at'=>$now,'secure_plus'=>true,'edr_available'=>true,'mdr_service_state'=>$remote->service,'mdr_enrollment_state'=>$remote->mdr];
        }
    } elseif ($service==='gateway' && $action==='installation-link') {
        $out=['installation_url'=>'https://download.invalid/customer-private-never-persist'];
    } else throw new RuntimeException('Unexpected synthetic service route');
    if (is_callable($remote->after)) { $hook=$remote->after;$remote->after=null;$hook($service,$action); }
    return ['status'=>200,'body'=>json_encode($out,JSON_THROW_ON_ERROR),'error'=>''];
};
order_feed();tenant_bind(1);$device=order_device();
$otherProvider=$s;$otherProvider['provider_slug']='another';
check(denied(fn()=>mp_cso_dispatch($p,$otherProvider,'security_orders',['device_reference'=>$device['reference']],$transport))
    && $remote->calls===[],'generic provider portal eligibility cannot enable commercial ordering');
$input=['request_key'=>bin2hex(random_bytes(16)),'device_reference'=>$device['reference']];
$review=mp_cso_review($p,$s,$input,$transport);
check($review['state']==='review' && $review['can_approve'],'current real customer gets exact review');
check($review['offer']['unit_price_cents']===1500 && $p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()==0,'review creates no command');
$again=mp_cso_review($p,$s,$input,$transport);
check($again['reference']===$review['reference'] && count($remote->calls)===2,'repeat review preserves exact service requests');
$bad=$s;$bad['role']='client_admin';check(denied(fn()=>mp_cso_accept($p,$bad,['reference'=>$review['reference'],'approval_fingerprint'=>$review['approval_fingerprint']],$transport)),'changed eligible role cannot approve');
$bad=$input;$bad['device_reference']=order_device()['reference'];check(denied(fn()=>mp_cso_review($p,$s,$bad,$transport)),'same request key cannot substitute device');
$approval=['reference'=>$review['reference'],'approval_fingerprint'=>$review['approval_fingerprint']];
$accepted=mp_cso_accept($p,$s,$approval,$transport);
check($accepted['state']==='accepted' && count($remote->receipts)===1,'exact commercial acceptance recorded');
check($p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()==0,'acceptance itself cannot install');
mp_cso_accept($p,$s,$approval,$transport);
check(count(array_filter($remote->calls,fn($v)=>$v==='coastmark:accept'))===1,'accepted local replay never repeats commercial call');
$first=mp_cso_fulfill($p,$s,$review['reference'],$transport);$second=mp_cso_fulfill($p,$s,$review['reference'],$transport);
check($first['gateway_stage']==='company_ready' && $second['gateway_stage']==='ready','each fresh submission advances one provider stage');
$calls=count($remote->calls);mp_cso_fulfill($p,$s,$review['reference'],$transport);
check(count($remote->calls)===$calls,'ready replay never repeats provider progression');
check(denied(fn()=>$p->exec("UPDATE customer_security_orders SET issuer_role='client_admin' WHERE id=1")),'database pins actual customer actor');
check(denied(fn()=>$p->exec("UPDATE customer_security_orders SET expires_at=expires_at+INTERVAL 1 MINUTE WHERE id=1")),'database forbids extending approval');
$device2=order_device();$review2=mp_cso_review($p,$s,['request_key'=>bin2hex(random_bytes(16)),'device_reference'=>$device2['reference']],$transport);
mp_cso_accept($p,$s,['reference'=>$review2['reference'],'approval_fingerprint'=>$review2['approval_fingerprint']],$transport);
$before=count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill'));
$remote->after=static function()use($p,$device2):void { $p->prepare('UPDATE agents SET client_id=NULL WHERE id=?')->execute([$device2['id']]); };
check(denied(fn()=>mp_cso_fulfill($p,$s,$review2['reference'],$transport)),'ownership change during commercial lookup refuses fulfillment');
check(count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill'))===$before,'reassigned device never reaches provider mutation');
order_feed(false);check(denied(fn()=>mp_cso_fulfill($p,$s,$review['reference'],$transport)),'current issuer revocation fences accepted order');order_feed();
$remote->billing=false;$device3=order_device();$blocked=mp_cso_review($p,$s,['request_key'=>bin2hex(random_bytes(16)),'device_reference'=>$device3['reference']],$transport);
check($blocked['state']==='needs_review' && $blocked['error_code']==='billing_setup_required' && !$blocked['can_approve'],'missing billing mapping creates no authority');
check($p->query('SELECT COUNT(*) FROM customer_security_installations')->fetchColumn()==0,'commercial service cannot create installer ledger');
$remote->billing=true;
$installed=mp_csi_install($p,$s,$approval,$transport);
check($installed['installation']['state']==='queued' && !$installed['can_install'],'separate explicit install mints one queued receipt');
$job=$p->query('SELECT * FROM jobs WHERE agent_id='.$device['id'])->fetch(PDO::FETCH_ASSOC);
$payload=json_decode($job['payload'],true);
check($job['created_by']===null && $job['job_type']==='bitdefender_install' && $job['delivered_via']==='poll'
    && array_keys($payload)===['deployment_id','package_ref','ticket'],'typed native payload has real customer provenance and no URL');
$calls=count($remote->calls);mp_csi_install($p,$s,$approval,$transport);
check($p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()==1 && count($remote->calls)===$calls,'repeat install returns its one job without external request');
check(denied(fn()=>mp_job_insert($p,$device['id'],null,'bitdefender_install',$job['payload'])),'generic mint cannot omit customer provenance');
check(denied(fn()=>$p->prepare("INSERT INTO jobs(agent_id,created_by,job_type,payload)VALUES(?,1,'powershell','competing script')")->execute([$device['id']])),
    'database fences old runtime script insertion while installation is unresolved');
check(denied(fn()=>$p->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,correlation_id,idempotency_key,requested_by,ticket_hash)
    VALUES(1,?,'pkg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','Legacy package','synthetic-correlation','synthetic-idempotency',1,?)")
    ->execute([$device['id'],str_repeat('a',64)])),'actual legacy staff INSERT cannot bypass customer reservation');
$i=mp_csi_for_job($p,$device['id'],(int)$job['id']);
check(denied(fn()=>mp_csi_link($p,$i,['job_id'=>(int)$job['id'],'action'=>'link','ticket'=>$payload['ticket']],$transport)),'unclaimed job cannot fetch link');
$claimed=mp_active_tenant_write($p,1,static function()use($p,$i,$job,$transport):bool {
    $ok=mp_csi_claim($p,$i,$job,$transport);
    if($ok)$p->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=? AND status='queued'")->execute([$job['id']]);
    return $ok;
});
check($claimed && count(array_filter($remote->calls,fn($v)=>$v==='gateway:installation-link'))===0,'claim validates current license/package without reading a URL');
$i=mp_csi_for_job($p,$device['id'],(int)$job['id']);
$stage=mp_csi_report($p,$i,['job_id'=>(int)$job['id'],'action'=>'progress','outcome'=>'ok','stage'=>'downloading']);
check($stage['state']==='claimed','early agent progress cannot consume ticket or skip delivery');
// The provider has 65 seconds for a paid order. No answer in that time delivers nothing and leaves the order as it was.
$limit=null;
$silent=static function(string $url,array $headers,int $timeout,...$rest)use($transport,&$limit):array {
    if(!str_ends_with($url,'installation-link'))return $transport($url,$headers,$timeout,...$rest);
    $limit=$timeout;return ['status'=>0,'error'=>'timeout','body'=>''];
};
$asked=['job_id'=>(int)$job['id'],'action'=>'link','ticket'=>$payload['ticket']];
check(denied(fn()=>mp_csi_link($p,$i,$asked,$silent)) && $limit===65 && mp_csi_for_job($p,$device['id'],(int)$job['id'])['link_delivered_at']===null
    && mp_csi_for_job($p,$device['id'],(int)$job['id'])['state']==='claimed','a provider that never answers a paid order hands over nothing');
// Longer than the agent waits. A paid order keeps its own time limits.
$slowly=static function(string $url,...$rest)use($transport):array { if(str_ends_with($url,'installation-link'))sleep(31);return $transport($url,...$rest); };
$response=mp_csi_link($p,$i,['job_id'=>(int)$job['id'],'action'=>'link','ticket'=>$payload['ticket']],$slowly);
check($response['installation_link']==='https://download.invalid/customer-private-never-persist','private URL returned only to claimed exact ticket');
check($p->query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='bitdefender_install_exchanges'")->fetchColumn()==0,
    'a paid order receives its one link after a slow answer, without the staff installation tables or their time limits');
$calls=count($remote->calls);
check(denied(fn()=>mp_csi_link($p,$i,['job_id'=>(int)$job['id'],'action'=>'link','ticket'=>$payload['ticket']],$transport)) && count($remote->calls)===$calls,'used ticket replay cannot reach provider');
$i=mp_csi_for_job($p,$device['id'],(int)$job['id']);
$result=mp_csi_report($p,$i,['job_id'=>(int)$job['id'],'action'=>'progress','outcome'=>'ok','exit_code'=>0,'reboot_pending'=>false]);
check($result['state']==='awaiting_verification','installer exit zero is not provider protection evidence');
mp_csi_job_result($p,$i,['status'=>'done','exit_code'=>0],'outcome=ok https://download.invalid/customer-private-never-persist');
$stored=$p->query('SELECT output FROM jobs WHERE id='.(int)$job['id'])->fetchColumn();
check(!str_contains($stored,'download.invalid') && !str_contains($stored,'outcome='),'poll result output never stores raw native text or URL');
$p->prepare('UPDATE jobs SET output=? WHERE id=?')->execute(['https://download.invalid/customer-private-never-persist',$job['id']]);
check(!str_contains($p->query('SELECT output FROM jobs WHERE id='.(int)$job['id'])->fetchColumn(),'download.invalid'),'database also sanitizes rollback-runtime job output');
check(denied(fn()=>$p->prepare("UPDATE jobs SET payload='changed' WHERE id=?")->execute([$job['id']])),'database pins customer job payload');
check(denied(fn()=>$p->prepare('UPDATE customer_security_installations SET ticket_hash=? WHERE id=?')->execute([str_repeat('a',64),$i['id']])),'database pins one-shot installation evidence');
$p->prepare('UPDATE agents SET client_id=NULL WHERE id=?')->execute([$device['id']]);
$changed=mp_csi_report($p,$i,['job_id'=>(int)$job['id'],'action'=>'progress','outcome'=>'ok','exit_code'=>0]);
check($changed['state']==='unknown','late result after customer move retains unresolved installation fence');
$p->prepare('UPDATE agents SET client_id=1 WHERE id=?')->execute([$device['id']]);
$changed=mp_csi_report($p,$i,['job_id'=>(int)$job['id'],'action'=>'progress','outcome'=>'ok','exit_code'=>0]);
check($changed['state']==='unknown','restored ownership cannot clear an uncertain install with a repeated report');
$listing=mp_cso_list($p,$s,$device['reference']);$json=json_encode($listing);
check(count($listing['items'])===1 && $listing['items'][0]['device_reference']===$device['reference'],'receipt history is scoped to the selected device before its limit');
check(denied(fn()=>mp_cso_list($p,$s,$device['id'].':'.str_repeat('0',64))),'forged selected-device history refused');
check(!str_contains($json,'ticket') && !str_contains($json,'pkg_') && !str_contains($json,'download.invalid'),'customer order listing is a closed non-secret projection');
$remote->endpoints=[['tenant_id'=>'8west','provider'=>'bitdefender','endpoint_ref'=>'ep_'.str_repeat('1',32),'milepost_linked'=>false,
    'name'=>'Synthetic computer','machine_type'=>'computer','protection_state'=>'agent_current','product_outdated'=>false,'observed_at'=>gmdate('Y-m-d\TH:i:s\Z'),
    'detail_state'=>'complete','online_state'=>'online','policy'=>['state'=>'applied'],'security_agent'=>['signatures_outdated'=>'no'],
    'modules'=>array_fill_keys(['antimalware','advanced_threat_control','advanced_anti_exploit','network_attack_defense','firewall','content_control','device_control','edr_sensor'],'enabled'),
    'license_state'=>'active','malware'=>['detected_last_24h'=>'no','infected'=>'no']]];
$evidence=mp_csi_reconcile($p,$s,$review['reference'],$transport);
check($evidence['installation']['state']==='unknown' && $evidence['installation']['protection']==='unknown','duplicate computer names cannot borrow provider evidence');
$p->prepare("UPDATE agents SET hostname='Unique synthetic computer' WHERE id=?")->execute([$device['id']]);
$remote->endpoints[0]['name']='Unique synthetic computer';
$evidence=mp_csi_reconcile($p,$s,$review['reference'],$transport);
check($evidence['installation']['state']==='installed' && $evidence['installation']['protection']==='current' && $evidence['installation']['mdr']==='unknown',
    'unique complete provider evidence resolves installation without inventing MDR enrollment');
$remote->mdr='active';$remote->endpoints[0]['modules']['edr_sensor']='disabled';
$evidence=mp_csi_reconcile($p,$s,$review['reference'],$transport);
check($evidence['installation']['protection']==='attention' && $evidence['installation']['mdr']==='active','changed protection and separately active MDR remain distinct');
$remote->service='inactive';$evidence=mp_csi_reconcile($p,$s,$review['reference'],$transport);
check($evidence['installation']['mdr']==='unknown','inactive service cannot appear as active MDR');
$remote->endpoints[0]['tenant_id']='another';
check(denied(fn()=>mp_csi_reconcile($p,$s,$review['reference'],$transport)),'other customer provider evidence refused before persistence');
check(count(array_filter($remote->calls,fn($v)=>$v==='gateway:installation-link'))===1,'all provider reconciliation is read-only with no second link');
require __DIR__.'/customer_security_order_race_scenarios.php';
require __DIR__.'/customer_security_order_api_scenarios.php';
require __DIR__.'/customer_security_order_recovery_scenarios.php';
// P6 (A58/A62/A65/A66/A73; proposals R15.4, R18.4, R20.3, R22): the sidecar wait re-runs the existing current checks
// before every new effect; an unknown or refused Coastmark answer keeps ONE original association key; the finalizer
// records only the durable original answer and Coastmark's FIRST accepted assertion.
// The suites above made most of this client's 20 reviews per hour. Age their synthetic rows by two hours by
// briefly dropping the order guard trigger and then restoring its exact statement from the migration file.
$orderGuard=null;foreach($statements as $statement)if(str_contains($statement,'TRIGGER IF NOT EXISTS cso_guard_order_facts '))$orderGuard=$statement;
check(is_string($orderGuard),'exact order guard statement found');
$p->exec('DROP TRIGGER cso_guard_order_facts');
$p->exec('UPDATE customer_security_orders SET created_at=created_at-INTERVAL 2 HOUR,expires_at=expires_at-INTERVAL 2 HOUR WHERE tenant_id=1 AND client_id=1');
$p->exec($orderGuard);
check((int)$p->query("SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema=DATABASE() AND trigger_name='cso_guard_order_facts'")->fetchColumn()===1,'order guard restored after aging the earlier synthetic orders');
// Both P6 migrations as plain SQL. The association ledger names its original order row, so it requires the
// order ledger restored just above.
mp_test_execute_sql_file($p,mp_test_migration('2026-10-15_customer_benefit_protection.sql'));
mp_test_execute_sql_file($p,mp_test_migration('2026-10-18_customer_security_order_associations.sql'));
$p6Rows=0;foreach(['customer_benefit_owner_requests','customer_physical_bindings','customer_physical_binding_aliases','customer_physical_observations',
    'customer_benefit_protection_intents','customer_benefit_protection_events','customer_security_order_associations','customer_security_order_association_assertions'] as $table)
    $p6Rows+=(int)$p->query('SELECT COUNT(*) FROM '.$table)->fetchColumn();
check($p6Rows===0,'both P6 migrations create empty tables');
$found=$p->query("SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema=DATABASE() AND event_object_table IN ('customer_benefit_owner_requests','customer_physical_bindings','customer_physical_binding_aliases','customer_physical_observations','customer_benefit_protection_intents','customer_benefit_protection_events')")->fetchAll(PDO::FETCH_COLUMN);sort($found);
check($found===['cbor_retained','cbor_supersede_only','cbpe_append_only','cbpe_retained','cbpi_facts_immutable','cbpi_insert_event','cbpi_retained','cbpi_update_event','cpb_immutable','cpb_retained','cpba_retained','cpba_supersede_only','cpo_append_only','cpo_retained'],
    'benefit protection migration installs every retention and immutability guard');
$s=['tenant_id'=>1,'client_id'=>1,'provider_slug'=>'8west','customer_id'=>$customer,'identity_tenant_slug'=>'alpha',
    'subject'=>'t10u12','session_version'=>'1.1','role'=>'client_owner'];
order_feed();tenant_bind(1);$remote->after=null;$remote->billing=true;unset($remote->expires);
$baseTransport=$transport;$sidecars=[];$during=null;$lostAssociate=false;$assertions=[];$gatewayBodies=[];
$cmRequests=[];$cmBodies=[];$cmAssociations=[];$cmDuring=null;$cmMutate=null;
$transport=static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)
    use($baseTransport,$remote,&$sidecars,&$during,&$lostAssociate,&$assertions,&$gatewayBodies,&$cmRequests,&$cmBodies,&$cmAssociations,&$cmDuring,&$cmMutate):array {
    $r=json_decode($body,true,16,JSON_THROW_ON_ERROR);
    if (str_ends_with($url,'/physical-binding-sidecars')) {
        $sidecars[]=$r;
        if ($during!==null) { $hook=$during;$during=null;$hook(); }
        return ['status'=>200,'body'=>json_encode(['recorded'=>true,'sidecar_sha256'=>hash('sha256',$body)],JSON_THROW_ON_ERROR),'error'=>''];
    }
    if (str_ends_with($url,'/security-orders/association-assertion')) {
        // Gateway signs only for an order fenced on a BOUND sidecar, with that sidecar's original request key, and
        // with a fresh time and nonce on every call for the same immutable claim.
        $gatewayBodies[]=$body;$bound=null;foreach($sidecars as $sc)if($sc['order_reference']===$r['receipt']['reference'])$bound=$sc;
        if (($bound['binding_state']??null)!=='bound') return ['status'=>404,'body'=>'{"error":"not found"}','error'=>''];
        $ref=$r['receipt']['reference'];$scope=$r['scope'];
        $a=['version'=>1,'issuer'=>'security-gateway','audience'=>'coastmark-commercial-association','purpose'=>'customer-order-allocation-association',
            'key_id'=>'synthetic-association','tenant_key'=>$scope['tenant_key'],'customer_id'=>$scope['customer_id'],'identity_tenant_slug'=>$scope['identity_tenant_slug'],
            'allocation_id'=>substr(hash('sha256','claim:'.$ref),0,32),'allocation_request_key'=>$ref,'allocation_revision'=>'1','claim_state'=>'committing',
            'protection_resource_id'=>substr(hash('sha256','resource:'.$ref),0,32),'resource_evidence_revision'=>'1','agent_id'=>$scope['agent_id'],
            'device_identity_sha256'=>$scope['device_identity_sha256'],'benefit_source'=>'commercial_order','order_reference'=>$ref,
            'order_request_key'=>$bound['order_request_key'],'receipt_sha256'=>$r['receipt']['receipt_sha256'],'issued_at'=>(string)time(),
            'expires_at'=>(string)(time()+60),'nonce'=>bin2hex(random_bytes(16)),'signature'=>str_repeat('a',64)];
        $assertions[]=$a;
        return ['status'=>200,'body'=>json_encode(['claim_assertion'=>$a],JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),'error'=>''];
    }
    if (($r['action']??null)==='associate') {
        // Coastmark keeps the FIRST association per key, bound to the FIRST accepted assertion, and replays it with the
        // ORIGINAL signed order for a same-binding refreshed envelope (Support 282-299, Feature 110-114).
        $in=$r['input'];$a=$in['claim_assertion'];$cmRequests[]=$r;$cmBodies[]=$body;
        $cmAssociations[$in['association_request_key']]??=['association_reference'=>bin2hex(random_bytes(16)),
            'association_request_key'=>$in['association_request_key'],'order_reference'=>$in['order_reference'],'order_request_key'=>$in['order_request_key'],
            'receipt_sha256'=>$in['receipt_sha256'],'allocation_id'=>$a['allocation_id'],'allocation_request_key'=>$a['allocation_request_key'],
            'allocation_revision'=>$a['allocation_revision'],'protection_resource_id'=>$a['protection_resource_id'],
            'resource_evidence_revision'=>$a['resource_evidence_revision'],
            'claim_assertion_sha256'=>hash('sha256',json_encode($a,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR)),
            'created_at'=>(string)time()];
        if ($cmDuring!==null) { $hook=$cmDuring;$cmDuring=null;$hook(); }
        if ($lostAssociate) { $lostAssociate=false; return ['status'=>0,'body'=>'','error'=>'timeout']; }
        $order=null;foreach($remote->receipts as $o)if($o['reference']===$in['order_reference'])$order=$o;
        $out=['ok'=>true,'version'=>2,'state'=>'associated','association'=>$cmAssociations[$in['association_request_key']],
            'order'=>$order,'fulfillment_authorized'=>false];
        if ($cmMutate!==null) { $mutate=$cmMutate;$cmMutate=null;$out=$mutate($out); }
        return ['status'=>200,'body'=>json_encode($out,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),'error'=>''];
    }
    return $baseTransport($url,$headers,$timeout,$max,$method,$body);
};
$physical=['enabled'=>true,'key_id'=>'milepost-customer-physical-sidecar','secret'=>str_repeat('p',64)];
$GLOBALS['CONFIG']['customer_security_orders']['physical_binding']=$physical;
// Block-local shorthand over the existing helpers only: an accepted order on a computer whose M1 owner request,
// binding and alias are seeded (stand-ins for R12's portal action and staff install, which have no fixture here).
$boundOrder=static function(int $expiresIn=0)use($p,$s,$customer,$remote,&$transport):array {
    if($expiresIn>0)$remote->expires=gmdate('Y-m-d\TH:i:s\Z',time()+$expiresIn);
    $d=order_device();$tag=(string)$d['id'];$binding=substr(hash('sha256','binding:'.$tag),0,32);
    $p->prepare("INSERT INTO customer_benefit_owner_requests (tenant_id,client_id,customer_id,agent_id,identity_tenant,member_subject,member_session_version,member_role,computer,candidates_sha256,reference,request_hash,created_at)
        VALUES (1,1,?,?,'alpha','t10u12','1.1','client_owner','new_computer',?,?,?,UTC_TIMESTAMP())")
        ->execute([$customer,$d['id'],str_repeat('0',64),substr(hash('sha256','request:'.$tag),0,32),hash('sha256','request:'.$tag)]);
    $request=(int)$p->lastInsertId();
    $p->prepare("INSERT INTO customer_physical_bindings (binding_id,tenant_id,client_id,customer_id,binding_sha256,evidence_kind,owner_request_id,created_by_user_id,created_by_role,created_at)
        VALUES (?,1,1,?,?,'owner_declared_new_computer',?,1,'admin',UTC_TIMESTAMP())")->execute([$binding,$customer,hash('sha256','milepost-physical-binding-v1'.chr(10).$binding),$request]);
    $p->prepare("INSERT INTO customer_physical_binding_aliases (tenant_id,binding_id,agent_id,agent_uid_sha256,evidence_kind,owner_request_id,attested_by_user_id,attested_by_role,created_at)
        VALUES (1,?,?,?,'owner_declared_new_computer',?,1,'admin',UTC_TIMESTAMP())")->execute([$binding,$d['id'],hash('sha256',sprintf('11111111-1111-4111-8111-%012d',$d['id'])),$request]);
    $review=mp_cso_review($p,$s,['request_key'=>bin2hex(random_bytes(16)),'device_reference'=>$d['reference']],$transport);
    mp_cso_accept($p,$s,['reference'=>$review['reference'],'approval_fingerprint'=>$review['approval_fingerprint']],$transport);
    unset($remote->expires);
    return mp_cso_get($p,$s,$review['reference']);
};
$associationOf=static fn(array $o):array=>$p->query("SELECT * FROM customer_security_order_associations WHERE tenant_id=1 AND commercial_reference='".$o['commercial_reference']."'")->fetchAll(PDO::FETCH_ASSOC);
$retainedOf=static fn(array $a):array=>$p->query('SELECT assertion_sha256,assertion_json FROM customer_security_order_association_assertions WHERE tenant_id=1 AND association_id='.(int)$a['id'].' ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
$effects=static fn():array=>[count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill')),count(array_filter($remote->calls,fn($v)=>$v==='gateway:installation-link')),
    (int)$p->query('SELECT COUNT(*) FROM customer_security_installations')->fetchColumn(),(int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()];

// Order U (R15.4(g)): an accepted order on a computer with no alias, sent here while this customer has no binding at
// all (customer_unbound) and again after Order W binds another computer (unresolved). Its own capture keeps both off
// $sidecars.
$ud=order_device();$ur=mp_cso_review($p,$s,['request_key'=>bin2hex(random_bytes(16)),'device_reference'=>$ud['reference']],$transport);
mp_cso_accept($p,$s,['reference'=>$ur['reference'],'approval_fingerprint'=>$ur['approval_fingerprint']],$transport);$uo=mp_cso_get($p,$s,$ur['reference']);
$usent=[];$uCapture=static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)use(&$usent):array {
    $usent[]=json_decode($body,true,16,JSON_THROW_ON_ERROR);
    return ['status'=>200,'body'=>json_encode(['recorded'=>true,'sidecar_sha256'=>hash('sha256',$body)],JSON_THROW_ON_ERROR),'error'=>''];
};
mp_cso_physical_send($p,mp_cso_config(),1,static fn():array=>mp_cso_current($p,$s,$uo['reference']),$uCapture);

// Order W (A62/A65 #4/A66 #4): Coastmark records the association but its answer is lost. Every later attempt carries
// a fresh Gateway envelope for the same claim under the SAME key; each refused answer stays pending with no new
// effect; the complete original replay is recorded with Coastmark's FIRST accepted, retained assertion.
$w=$boundOrder();$lostAssociate=true;
$first=mp_cso_fulfill($p,$s,$w['reference'],$transport);
$pending=$associationOf($w);$wkey=$pending[0]['association_request_key']??null;$outer=mp_cso_order_scope($w);$original=$remote->receipts[$w['reference']];
check($first['gateway_stage']==='company_ready' && count($sidecars)===1 && $sidecars[0]['binding_state']==='bound'
    && $sidecars[0]['order_request_key']===$w['reference'] && count($assertions)===1 && count($cmRequests)===1 && count($cmAssociations)===1
    && count($pending)===1 && $pending[0]['state']==='pending' && $pending[0]['association_reference']===null && $pending[0]['claim_assertion_sha256']===null,
    'an unknown Coastmark answer leaves the fulfilled order with one pending association key');
check($gatewayBodies[0]===json_encode(['scope'=>$outer,'plan_reference'=>$w['plan_reference'],'receipt'=>$original],JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR)
    && $cmBodies[0]===json_encode(['version'=>2,'action'=>'associate','scope'=>$outer,'input'=>['association_request_key'=>$wkey,
        'order_reference'=>$w['commercial_reference'],'order_request_key'=>$w['reference'],'receipt_sha256'=>$w['commercial_receipt_hash'],
        'claim_assertion'=>$assertions[0]]],JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),
    'captured Gateway and Coastmark bodies are the exact original bytes, version 2 only for associate');
$before=$effects();
foreach([
    'an extra nested field'=>static function(array $o):array { $o['association']['extra']='x';return $o; },
    'a missing nested field'=>static function(array $o):array { unset($o['association']['created_at']);return $o; },
    'a numeric created_at'=>static function(array $o):array { $o['association']['created_at']=(int)$o['association']['created_at'];return $o; },
    'a created_at above int64'=>static function(array $o):array { $o['association']['created_at']='9223372036854775808';return $o; },
    'a changed quote with the same receipt hash'=>static function(array $o):array { $o['order']['quote']['offer']['unit_price_cents']=1;return $o; },
    'a changed scope with the same receipt hash'=>static function(array $o):array { $o['order']['quote']['scope']['subject']='t10u13';return $o; },
    'another order with the same receipt hash'=>static function(array $o):array { $o['order']['reference']=str_repeat('0',32);return $o; },
    'a changed signature with the same receipt hash'=>static function(array $o):array { $o['order']['signature']=str_repeat('e',64);return $o; },
    'another association key'=>static function(array $o):array { $o['association']['association_request_key']=str_repeat('0',32);return $o; },
    'a successor request key'=>static function(array $o):array { $o['association']['order_request_key']=str_repeat('0',32);return $o; },
    'a changed claim revision'=>static function(array $o):array { $o['association']['allocation_revision']='2';return $o; },
    'an assertion hash never relayed'=>static function(array $o):array { $o['association']['claim_assertion_sha256']=str_repeat('0',64);return $o; },
    'authorized fulfilment'=>static function(array $o):array { $o['fulfillment_authorized']=true;return $o; },
] as $name=>$mutation){
    $cmMutate=$mutation;$sent=count($cmRequests);
    mp_cso_refresh($p,$s,$w['reference'],$transport);
    $now=$associationOf($w);
    check($cmMutate===null && count($cmRequests)===$sent+1 && $cmRequests[$sent]['input']['association_request_key']===$wkey
        && count($now)===1 && $now[0]['state']==='pending' && $now[0]['association_reference']===null && $now[0]['claim_assertion_sha256']===null
        && $effects()===$before,'a refused answer with '.$name.' stays pending under the original key with no new effect');
}
mp_cso_refresh($p,$s,$w['reference'],$transport);
$done=$associationOf($w);$kept=$retainedOf($done[0]);
check(count($done)===1 && $done[0]['state']==='associated' && $done[0]['association_request_key']===$wkey
    && $done[0]['association_reference']===$cmAssociations[$wkey]['association_reference'] && count($cmAssociations)===1
    && count($kept)===15 && count(array_unique(array_column($kept,'assertion_sha256')))===15
    && $kept[0]['assertion_json']===json_encode($assertions[0],JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR)
    && $cmAssociations[$wkey]['claim_assertion_sha256']===$kept[0]['assertion_sha256'] && $done[0]['claim_assertion_sha256']===$kept[0]['assertion_sha256']
    && $effects()===$before,'the complete original replay records the FIRST retained assertion, never a refreshed envelope');
check(count(array_unique(array_map(static fn(array $q):string=>json_encode([$q['scope'],$q['input']['association_request_key'],$q['input']['order_reference'],
    $q['input']['order_request_key'],$q['input']['receipt_sha256'],$q['input']['claim_assertion']['allocation_id'],
    $q['input']['claim_assertion']['protection_resource_id']],JSON_THROW_ON_ERROR),$cmRequests)))===1 && count($cmRequests)===15,
    'every attempt resent the original scope, key, order reference, request key, receipt and claim');
$counts=[count($sidecars),count($assertions),count($cmRequests)];mp_cso_refresh($p,$s,$w['reference'],$transport);
check([count($sidecars),count($assertions),count($cmRequests)]===$counts,'an associated order sends no further assertion or association');

// R15.4(g): the exact typed sidecar field set from server-held rows; the binding fields are all "" unless bound.
$sidecarKeys=['version','contract','tenant_key','customer_id','plan_reference','order_reference','order_request_key','receipt_sha256','agent_id',
    'legacy_device_identity_sha256','binding_state','binding_namespace','binding_id','binding_sha256','binding_revision','same_device_evidence',
    'owner_request_reference','observed_at'];
$sidecarOf=static fn(array $sc,array $o,string $state):bool=>array_keys($sc)===$sidecarKeys && $sc['version']===1
    && $sc['contract']===MP_CSO_PHYSICAL_CONTRACT && $sc['tenant_key']==='8west' && $sc['customer_id']===$o['customer_id']
    && $sc['plan_reference']===$o['plan_reference'] && $sc['order_reference']===$o['commercial_reference'] && $sc['order_request_key']===$o['reference']
    && $sc['receipt_sha256']===$o['commercial_receipt_hash'] && $sc['agent_id']===(int)$o['agent_id']
    && $sc['legacy_device_identity_sha256']===$o['device_identity_sha256'] && $sc['binding_state']===$state && is_int($sc['observed_at']);
$wbinding=substr(hash('sha256','binding:'.(string)$w['agent_id']),0,32);
check($sidecarOf($sidecars[0],$w,'bound') && $sidecars[0]['binding_namespace']==='milepost-physical-binding-v1' && $sidecars[0]['binding_id']===$wbinding
    && $sidecars[0]['binding_sha256']===hash('sha256','milepost-physical-binding-v1'.chr(10).$wbinding) && $sidecars[0]['binding_revision']==='1'
    && $sidecars[0]['same_device_evidence']==='owner_declared_new_computer'
    && $sidecars[0]['owner_request_reference']===substr(hash('sha256','request:'.(string)$w['agent_id']),0,32),
    'a bound sidecar carries the exact typed field set, its binding and the alias count as revision');
mp_cso_physical_send($p,mp_cso_config(),1,static fn():array=>mp_cso_current($p,$s,$uo['reference']),$uCapture);
$unbound=static fn(array $sc):bool=>[$sc['binding_namespace'],$sc['binding_id'],$sc['binding_sha256'],$sc['binding_revision'],
    $sc['same_device_evidence'],$sc['owner_request_reference']]===['','','','','',''];
check(count($usent)===2 && $sidecarOf($usent[0],$uo,'customer_unbound') && $unbound($usent[0])
    && $sidecarOf($usent[1],$uo,'unresolved') && $unbound($usent[1]),
    'a computer without an alias is customer_unbound before any binding of its customer and unresolved after one, with no binding field');
// A sidecar answer that is not the exact recorded hash of the sent body refuses, and fulfil is never requested.
$fulfils=count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill'));$before=$effects();
foreach([
    'a wrong sidecar hash'=>[static fn(string $body):array=>['status'=>200,'body'=>json_encode(['recorded'=>true,'sidecar_sha256'=>str_repeat('0',64)],JSON_THROW_ON_ERROR),'error'=>''],
        'order_evidence_unavailable'],
    'an extra key'=>[static fn(string $body):array=>['status'=>200,'body'=>json_encode(['recorded'=>true,'sidecar_sha256'=>hash('sha256',$body),'extra'=>true],JSON_THROW_ON_ERROR),'error'=>''],
        'order_evidence_unavailable'],
    'a non-200 status'=>[static fn(string $body):array=>['status'=>503,'body'=>json_encode(['recorded'=>true,'sidecar_sha256'=>hash('sha256',$body)],JSON_THROW_ON_ERROR),'error'=>''],
        'order_service_unavailable'],
    'a transport error'=>[static function(string $body):array { throw new RuntimeException('synthetic sidecar transport failure'); },'order_service_unavailable'],
] as $name=>[$reply,$reason]){
    $replied=0;
    $refusing=static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)use($transport,$reply,&$replied):array {
        if (!str_ends_with($url,'/physical-binding-sidecars')) return $transport($url,$headers,$timeout,$max,$method,$body);
        $replied++;return $reply($body);
    };
    $why=null;try { mp_cso_fulfill($p,$s,$uo['reference'],$refusing); } catch (CustomerPortalRefused $refusal) { $why=$refusal->reason; }
    check($why===$reason && $replied===1 && count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill'))===$fulfils
        && $p->query('SELECT gateway_stage FROM customer_security_orders WHERE id='.(int)$uo['id'])->fetchColumn()===null && $effects()===$before,
        'a sidecar answer with '.$name.' refuses and sends no fulfil request');
}

// Order F (A65 #1): post-wait revocation and reassignment, another order's retained assertion, and a failed result
// write. Each leaves the ORIGINAL key pending; the next reconciliation records the original answer.
$f=$boundOrder();$lostAssociate=true;mp_cso_fulfill($p,$s,$f['reference'],$transport);
$fkey=$associationOf($f)[0]['association_request_key'];$before=$effects();
foreach([
    'revoked'=>[static function():void { order_feed(false); },static function():void { order_feed(); }],
    'reassigned'=>[static function()use($p,$f):void { $p->prepare('UPDATE agents SET client_id=NULL WHERE id=?')->execute([$f['agent_id']]); },
        static function()use($p,$f):void { $p->prepare('UPDATE agents SET client_id=1 WHERE id=?')->execute([$f['agent_id']]); }],
] as $case=>[$change,$restore]){
    $cmDuring=$change;$sent=count($cmRequests);
    $refused=denied(fn()=>mp_cso_refresh($p,$s,$f['reference'],$transport));$restore();$now=$associationOf($f);
    check($refused && $cmDuring===null && count($cmRequests)===$sent+1 && $now[0]['state']==='pending' && $now[0]['association_reference']===null
        && $now[0]['association_request_key']===$fkey && $effects()===$before,'an actor '.$case.' during the Coastmark wait records no association');
}
$cmMutate=static function(array $o)use($kept):array { $o['association']['claim_assertion_sha256']=$kept[0]['assertion_sha256'];return $o; };
mp_cso_refresh($p,$s,$f['reference'],$transport);$now=$associationOf($f);
check($cmMutate===null && $now[0]['state']==='pending' && $now[0]['claim_assertion_sha256']===null,"another order's retained assertion never finalizes this key");
$p->exec("CREATE TRIGGER csoa_test_result_write BEFORE UPDATE ON customer_security_order_associations FOR EACH ROW
    BEGIN IF NEW.state='associated' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Synthetic association result write failure'; END IF; END");
$sent=count($cmRequests);$refused=denied(fn()=>mp_cso_associate($p,$s,$f['reference'],$transport));
$view=mp_cso_refresh($p,$s,$f['reference'],$transport);$now=$associationOf($f);
check($refused && count($cmRequests)===$sent+2 && $view['reference']===$f['reference'] && !$p->inTransaction()
    && $now[0]['state']==='pending' && $now[0]['association_reference']===null && $now[0]['claim_assertion_sha256']===null && $effects()===$before,
    'a failed result write is never reported as associated and leaves the original key pending');
$p->exec('DROP TRIGGER csoa_test_result_write');
mp_cso_refresh($p,$s,$f['reference'],$transport);$fdone=$associationOf($f);
check($fdone[0]['state']==='associated' && $fdone[0]['association_request_key']===$fkey
    && $fdone[0]['association_reference']===$cmAssociations[$fkey]['association_reference']
    && $fdone[0]['claim_assertion_sha256']===$retainedOf($fdone[0])[0]['assertion_sha256'],'the next reconciliation records the original answer');

// Order C (A65 #1): two finalizers of ONE original key. The second runs to completion while the first waits on
// Coastmark; the first then re-reads the durable winner and returns the same original answer.
$c=$boundOrder();$lostAssociate=true;mp_cso_fulfill($p,$s,$c['reference'],$transport);
$second=null;$cmDuring=static function()use($p,$s,$c,&$transport,&$second):void { $second=mp_cso_associate($p,$s,$c['reference'],$transport); };
$firstResult=mp_cso_associate($p,$s,$c['reference'],$transport);
$cdone=$associationOf($c);$ckey=$cdone[0]['association_request_key'];$ckept=$retainedOf($cdone[0]);
check($cmDuring===null && $second===['state'=>'associated','association_reference'=>$cmAssociations[$ckey]['association_reference']]
    && $firstResult===$second && count($cdone)===1 && count($ckept)===3 && $cdone[0]['claim_assertion_sha256']===$ckept[0]['assertion_sha256'],
    'concurrent finalizers both return the one durable original association');

// Order Z (A73): the same race on two real PHP processes, each on its own MySQL connection, in the existing race
// fixture. Each retains its own freshly signed envelope under the ONE original key, both meet at Coastmark, and both
// finalize: one durable association results and both return it.
$z=$boundOrder();$lostAssociate=true;mp_cso_fulfill($p,$s,$z['reference'],$transport);
$zpending=$associationOf($z)[0];$zkey=$zpending['association_request_key'];$zfirst=$assertions[count($assertions)-1];$zslots=[];
foreach(['1','2'] as $slot){ $fresh=$zfirst;$fresh['nonce']=bin2hex(random_bytes(16));$zslots[$slot]=['association-assertion'=>['claim_assertion'=>$fresh]]; }
$zanswer=['ok'=>true,'version'=>2,'state'=>'associated','association'=>$cmAssociations[$zkey],'order'=>$remote->receipts[$z['reference']],'fulfillment_authorized'=>false];
$zresults=order_race(['id'=>(int)$z['agent_id']],['reference'=>$z['reference']],'associate',['responses'=>['associate'=>$zanswer],'slots'=>$zslots]);
$zdone=$associationOf($z);$zkept=$retainedOf($zdone[0]);
check(count($zresults)===2 && $zresults[0]===['ok'=>true,'state'=>'associated','association_reference'=>$cmAssociations[$zkey]['association_reference']]
    && $zresults[1]===$zresults[0] && count($zdone)===1 && $zdone[0]['id']===$zpending['id'] && $zdone[0]['state']==='associated'
    && $zdone[0]['association_request_key']===$zkey && count($zkept)===3 && count(array_unique(array_column($zkept,'assertion_sha256')))===3
    && $zdone[0]['claim_assertion_sha256']===$zkept[0]['assertion_sha256'] && $zkept[0]['assertion_sha256']===$cmAssociations[$zkey]['claim_assertion_sha256'],
    'two real connections finalize one original key once and both return the durable original association');

// Order X: the physical channel OFF sends nothing; a durable answer this finalizer did not receive is never
// overwritten or reported.
$x=$boundOrder();$lostAssociate=true;mp_cso_fulfill($p,$s,$x['reference'],$transport);
$xpending=$associationOf($x)[0];$xfirst=$retainedOf($xpending)[0]['assertion_sha256'];
unset($GLOBALS['CONFIG']['customer_security_orders']['physical_binding']);
$counts=[count($sidecars),count($assertions),count($cmRequests)];mp_cso_refresh($p,$s,$x['reference'],$transport);
check([count($sidecars),count($assertions),count($cmRequests)]===$counts && $associationOf($x)[0]['state']==='pending',
    'with the physical channel OFF nothing is sent and the original key stays pending');
$GLOBALS['CONFIG']['customer_security_orders']['physical_binding']=$physical;
$cmDuring=static function()use($p,$xpending,$xfirst):void {
    $p->prepare("UPDATE customer_security_order_associations SET state='associated',association_reference=?,claim_assertion_sha256=?,associated_at=UTC_TIMESTAMP()
        WHERE tenant_id=1 AND id=?")->execute([str_repeat('0',32),$xfirst,$xpending['id']]);
};
$refused=denied(fn()=>mp_cso_associate($p,$s,$x['reference'],$transport));$xnow=$associationOf($x);
check($refused && $cmDuring===null && $xnow[0]['association_reference']===str_repeat('0',32) && $xnow[0]['claim_assertion_sha256']===$xfirst,
    'a finalizer never overwrites or reports a durable answer it did not receive');

// Order E: the review expires while the finalizer waits on Coastmark. Begun work is still correlated, with no fresh
// execution-expiry requirement (as mp_cso_refresh).
$e=$boundOrder(8);$lostAssociate=true;mp_cso_fulfill($p,$s,$e['reference'],$transport);
$cmDuring=static function()use($e):void { sleep(max(0,strtotime($e['expires_at'].' UTC')-time()+1)); };
$view=mp_cso_refresh($p,$s,$e['reference'],$transport);$edone=$associationOf($e);
check($cmDuring===null && $view['expired'] && $edone[0]['state']==='associated',
    'review expiry during the Coastmark wait does not block correlation of begun work');

// Order R (A62/A69): a reviewed recovery successor retries the ROOT order's association under the root's ONE key,
// with the root row's reference as order_request_key; the superseded root can no longer drive it.
$rt=$boundOrder();$lostAssociate=true;mp_cso_fulfill($p,$s,$rt['reference'],$transport);
$rpending=$associationOf($rt);$rkey=$rpending[0]['association_request_key']??null;$keys=count($cmAssociations);
check(count($rpending)===1 && $rpending[0]['state']==='pending' && (int)$rpending[0]['root_order_id']===(int)$rt['id']
    && end($cmRequests)['input']['order_request_key']===$rt['reference'],'the lost root answer leaves the root key pending');
$rsent=[count($sidecars),count($cmRequests)];
$successor=recovery_review(['reference'=>mp_cso_projection($rt,$s,time())['device_reference']]);recovery_approve($successor);
$rs=mp_cso_get($p,$s,$successor['reference']);$rroot=mp_cso_get($p,$s,$rt['reference']);
check($rs['state']==='accepted' && (int)$rs['commercial_root_id']===(int)$rt['id'] && (int)$rroot['superseded_by_id']===(int)$rs['id']
    && $rs['commercial_reference']===$rt['commercial_reference'] && count($sidecars)===$rsent[0]+1
    && end($sidecars)['plan_reference']===$rs['plan_reference'] && end($sidecars)['order_request_key']===$rt['reference']
    && count($cmRequests)===$rsent[1] && $associationOf($rt)===$rpending,
    'the approved successor sends its sidecar with the root request key and sends no association');
$sent=count($cmRequests);$signed=count($assertions);$before=$effects();
check(denied(fn()=>mp_cso_associate($p,$s,$rt['reference'],$transport)) && count($cmRequests)===$sent && count($assertions)===$signed,
    'the superseded root can no longer drive its association');
$rresult=mp_cso_associate($p,$s,$rs['reference'],$transport);$rdone=$associationOf($rt);$rretry=$cmRequests[$sent]['input']??[];
check($rresult===['state'=>'associated','association_reference'=>$cmAssociations[$rkey]['association_reference']] && count($cmRequests)===$sent+1
    && ($rretry['association_request_key']??null)===$rkey && ($rretry['order_request_key']??null)===$rt['reference']
    && ($rretry['order_reference']??null)===$rt['commercial_reference'] && ($rretry['receipt_sha256']??null)===$rt['commercial_receipt_hash']
    && ($rretry['claim_assertion']['order_request_key']??null)===$rt['reference'] && count($cmAssociations)===$keys
    && count($rdone)===1 && $rdone[0]['id']===$rpending[0]['id'] && $rdone[0]['state']==='associated'
    && (int)$rdone[0]['root_order_id']===(int)$rt['id'] && count($retainedOf($rdone[0]))===2
    && $rdone[0]['claim_assertion_sha256']===$retainedOf($rdone[0])[0]['assertion_sha256']
    && $associationOf($rs)===$rdone && $effects()===$before,
    'the successor retry records the root key with the root request key and the FIRST retained assertion, with no new effect');

// A58: fulfil re-runs mp_cso_current after the sidecar wait; nothing is sent to fulfil.
foreach(['revoked','reassigned','expired'] as $case){
    if($case==='expired')$remote->expires=gmdate('Y-m-d\TH:i:s\Z',time()+4);
    $dd=order_device();$dr=mp_cso_review($p,$s,['request_key'=>bin2hex(random_bytes(16)),'device_reference'=>$dd['reference']],$transport);
    mp_cso_accept($p,$s,['reference'=>$dr['reference'],'approval_fingerprint'=>$dr['approval_fingerprint']],$transport);unset($remote->expires);
    $drow=mp_cso_get($p,$s,$dr['reference']);
    $during=match($case){
        'revoked'=>static function():void { order_feed(false); },
        'reassigned'=>static function()use($p,$dd):void { $p->prepare('UPDATE agents SET client_id=NULL WHERE id=?')->execute([$dd['id']]); },
        'expired'=>static function()use($drow):void { sleep(max(0,strtotime($drow['expires_at'].' UTC')-time()+1)); },
    };
    $fulfils=count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill'));$sentSidecars=count($sidecars);
    $refused=denied(fn()=>mp_cso_fulfill($p,$s,$dr['reference'],$transport));order_feed();
    check($refused && $during===null && count($sidecars)===$sentSidecars+1
        && count(array_filter($remote->calls,fn($v)=>$v==='gateway:fulfill'))===$fulfils
        && $p->query('SELECT gateway_stage FROM customer_security_orders WHERE id='.(int)$drow['id'])->fetchColumn()===null,
        'fulfil re-checks after the sidecar wait: '.$case.' sends no fulfil request');
}

// A58: installation link re-runs the locked $check after the sidecar wait; no link, no ticket consumed.
foreach(['revoked','reassigned','expired'] as $case){
    if($case==='expired')$remote->expires=gmdate('Y-m-d\TH:i:s\Z',time()+10);
    [$ld,$la]=order_ready_fixture();unset($remote->expires);mp_csi_install($p,$s,$la,$transport);
    $lj=$p->query('SELECT * FROM jobs WHERE agent_id='.$ld['id'])->fetch(PDO::FETCH_ASSOC);$lt=json_decode($lj['payload'],true)['ticket'];
    $li=mp_csi_for_job($p,$ld['id'],(int)$lj['id']);
    mp_active_tenant_write($p,1,static function()use($p,$li,$lj,$transport):bool {
        $ok=mp_csi_claim($p,$li,$lj,$transport);
        if($ok)$p->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=? AND status='queued'")->execute([$lj['id']]);
        return $ok;
    });
    $li=mp_csi_for_job($p,$ld['id'],(int)$lj['id']);
    $lrow=$p->query('SELECT * FROM customer_security_orders WHERE id='.(int)$li['order_id'])->fetch(PDO::FETCH_ASSOC);
    $during=match($case){
        'revoked'=>static function():void { order_feed(false); },
        'reassigned'=>static function()use($p,$ld):void { $p->prepare('UPDATE agents SET client_id=NULL WHERE id=?')->execute([$ld['id']]); },
        'expired'=>static function()use($lrow):void { sleep(max(0,strtotime($lrow['expires_at'].' UTC')-time()+1)); },
    };
    $links=count(array_filter($remote->calls,fn($v)=>$v==='gateway:installation-link'));$sentSidecars=count($sidecars);
    $refused=denied(fn()=>mp_csi_link($p,$li,['job_id'=>(int)$lj['id'],'action'=>'link','ticket'=>$lt],$transport));order_feed();
    $after=mp_csi_for_job($p,$ld['id'],(int)$lj['id']);
    check($refused && $li['state']==='claimed' && $during===null && count($sidecars)===$sentSidecars+1
        && count(array_filter($remote->calls,fn($v)=>$v==='gateway:installation-link'))===$links
        && $after['state']==='claimed' && $after['link_delivered_at']===null,
        'installation link re-checks after the sidecar wait: '.$case.' sends no link and consumes no ticket');
}
check(in_array('customer_security_order_associations',tenant_scoped_tables(),true) && in_array('customer_security_order_association_assertions',tenant_scoped_tables(),true)
    && denied(fn()=>tenant_query($p,'SELECT COUNT(*) FROM customer_security_order_association_assertions',[])),
    'both association tables are tenant scoped and an unscoped read is refused at the seam');

// A105/A107: a benefit start checks its review window and the Gateway lease on a clock read AFTER its intent and alias
// locks. The canonical owner request, selected intent (current admin, exact package) and Gateway bridge start run on
// the real schema; the start runs in its own PHP process and connection while the independent $other holds the intent
// or the alias row until a short review or lease has ended, the fixture being otherwise fresh and valid. Nothing is
// created. The same waits with a still-valid review and lease create exactly one job. A holder that takes the tenant
// row first, as every canonical intent and alias writer does, is ordered before the start reads its clock at all.
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-09-14_bitdefender_customer_deployments.sql'));
$p->exec('ALTER TABLE agents ADD enrolled_at DATETIME NULL');
require_once $root.'/lib/bitdefender_deploy_store.php';
$GLOBALS['CONFIG']['customer_protection']=['enabled'=>true,'bridge_key'=>str_repeat('ab',32),
    'gateway'=>['origin'=>'https://gateway.example.test','key_id'=>'milepost-customer-allocations','secret'=>str_repeat('k',40)]];
$benefitCustomer=['binding'=>['tenant'=>'8west','customer_id'=>$customer,'company_ref'=>'cmp_'.str_repeat('a',32),'mapping_revision'=>1],'client_id'=>1];
$benefitIntent=static function(int $reviewFor)use($p,$s,$benefitCustomer):array {
    order_feed();$d=order_device();$agent=$p->query('SELECT * FROM agents WHERE id='.(int)$d['id'])->fetch(PDO::FETCH_ASSOC);
    $p->beginTransaction();
    try { mp_cbp_record_owner_request($p,$s,$agent,'new_computer',null,bin2hex(random_bytes(16)),time());$p->commit(); }
    catch(Throwable $e){ if($p->inTransaction())$p->rollBack();throw $e; }
    $package=bd_customer_package(['package_ref'=>'pkg_'.str_repeat('b',32),'name'=>'8 West protection','description'=>'Synthetic package',
        'platform'=>'windows','modules'=>['antimalware'=>'enabled','edr_sensor'=>'disabled','advanced_threat_control'=>'disabled',
            'advanced_anti_exploit'=>'disabled','network_attack_defense'=>'disabled','firewall'=>'disabled','content_control'=>'disabled',
            'device_control'=>'disabled'],'removes_competitors'=>'unknown','warnings'=>[],'observed_at'=>gmdate('c'),'facts_hash'=>str_repeat('c',64)]);
    if($package===null)throw new RuntimeException('Synthetic benefit package refused');
    $review=['expires'=>time()+$reviewFor,'idempotency_key'=>'bdc-'.bin2hex(random_bytes(16)),'correlation_id'=>mp_security_gateway_intent_id('corr')];
    return mp_cbp_record_intent($p,mp_cbp_context($p,$agent,$benefitCustomer),$agent,['id'=>1],$benefitCustomer,$package,$review,time());
};
$benefitStart=static fn(array $bi,int $lease):string=>json_encode(['version'=>1,'action'=>'start','tenant_key'=>'8west',
    'customer_id'=>$bi['customer_id'],'allocation_request_key'=>$bi['allocation_request_key'],
    'allocation_id'=>substr(hash('sha256','allocation:'.$bi['intent_id']),0,32),'protection_resource_id'=>substr(hash('sha256','resource:'.$bi['intent_id']),0,32),
    'device_identity_sha256'=>$bi['device_identity_sha256'],'request_sha256'=>$bi['request_sha256'],'allocation_revision'=>'2',
    'lease_expires_at'=>$lease,'intent_revision'=>(string)$bi['intent_revision']],JSON_UNESCAPED_SLASHES);
// [deployments, jobs, customer receipts, deployment events, intent history rows, intent disposition] for one intent.
$benefitEffects=static function(array $bi)use($p):array {
    $agent=(int)$bi['agent_id'];$intent=$p->quote($bi['intent_id']);
    return [(int)$p->query("SELECT COUNT(*) FROM bitdefender_deployments WHERE agent_id=$agent")->fetchColumn(),
        (int)$p->query("SELECT COUNT(*) FROM jobs WHERE agent_id=$agent")->fetchColumn(),
        (int)$p->query("SELECT COUNT(*) FROM bitdefender_customer_deployments c JOIN jobs j ON j.id=c.job_id WHERE j.agent_id=$agent")->fetchColumn(),
        (int)$p->query("SELECT COUNT(*) FROM bitdefender_deployment_events e JOIN bitdefender_deployments d ON d.id=e.deployment_id WHERE d.agent_id=$agent")->fetchColumn(),
        (int)$p->query("SELECT COUNT(*) FROM customer_benefit_protection_events WHERE intent_id=$intent")->fetchColumn(),
        (string)$p->query("SELECT disposition FROM customer_benefit_protection_intents WHERE intent_id=$intent")->fetchColumn()];
};
$holdIntent=static fn(array $bi):array=>[['SELECT intent_id FROM customer_benefit_protection_intents WHERE tenant_id=1 AND intent_id=? FOR UPDATE',[$bi['intent_id']]]];
$holdAlias=static fn(array $bi):array=>[['SELECT id FROM customer_physical_binding_aliases WHERE tenant_id=1 AND id=? FOR UPDATE',[(int)$bi['physical_binding_revision']]]];
$holdTenant=static fn(array $bi):array=>[['SELECT status FROM tenants WHERE id=1 FOR UPDATE',[]],...$holdIntent($bi)];
foreach([
    'the intent row held past a short lease'=>['customer_benefit_protection_intents',$holdIntent,'lease','benefit_lease_expired'],
    'the intent row held past a short review'=>['customer_benefit_protection_intents',$holdIntent,'review','customer_request_changed'],
    'the alias row held past a short lease'=>['customer_physical_binding_aliases',$holdAlias,'lease','benefit_lease_expired'],
    'the alias row held past a short review'=>['customer_physical_binding_aliases',$holdAlias,'review','customer_request_changed'],
    'the intent row held while the review and lease stay valid'=>['customer_benefit_protection_intents',$holdIntent,'none',null],
    'the alias row held while the review and lease stay valid'=>['customer_physical_binding_aliases',$holdAlias,'none',null],
    'the tenant row held first, past a short lease (canonical serialization)'=>['tenants',$holdTenant,'lease','benefit_lease_expired'],
] as $name=>[$table,$hold,$short,$reason]){
    $bi=$benefitIntent($short==='review'?8:900);
    $lease=$short==='lease'?time()+MP_CBP_START_MARGIN+8:time()+120;
    $deadline=match($short){'review'=>strtotime($bi['review_expires_at'].' UTC'),'lease'=>$lease-MP_CBP_START_MARGIN,default=>time()+8};
    check($bi['disposition']==='recorded' && $benefitEffects($bi)===[0,0,0,0,1,'recorded'],'a fresh valid benefit intent before the wait: '.$name);
    $held=order_held_start($other,$hold($bi),$table,$benefitStart($bi,$lease),$deadline);
    $after=$benefitEffects($bi);
    check($held['observed']<$deadline && ($reason===null
        ? $held['ok']===true && $held['disposition']==='job_created' && $after===[1,1,1,1,2,'job_created']
        : $held['ok']===false && $held['reason']===$reason && $after===[0,0,0,0,1,'recorded']),
        ($reason===null?'exactly one job after ':'no deployment, job, customer receipt or start event after ').$name);
}
// A staff installation an earlier version closed as failed, although its computer had said that the installer finished. The next
// paid installer waits until that is settled. A paid job that is already on its way keeps its own rules.
$closed=order_device();
$p->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,correlation_id,idempotency_key,requested_by,ticket_hash,state,state_reason,link_delivered_at,installer_exit_code)
    VALUES(1,?,'pkg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','Staff package','synthetic-closed','synthetic-closed',1,?,'failed','installer_exit_nonzero',UTC_TIMESTAMP()-INTERVAL 9 DAY,5)")
    ->execute([$closed['id'],str_repeat('b',64)]);
$closedId=(int)$p->lastInsertId();
$free=static function(?int $own=null)use($p,$closed):bool {
    $p->beginTransaction();
    try { mp_csi_idle($p,(int)$closed['id'],$own);return true; }
    catch(CustomerPortalRefused $e) { check($e->getMessage()==='installation_busy','the refusal names the reason');return false; }
    finally { $p->rollBack(); }
};
check($free(),'a proven staff failure leaves the computer free for a paid installation');
$p->prepare("INSERT INTO bitdefender_deployment_events(tenant_id,deployment_id,from_state,to_state,source) VALUES(1,?,'installing','awaiting_enrollment','agent')")->execute([$closedId]);
check(!$free() && $free(PHP_INT_MAX),'one its own history contradicts does not, and a paid job already on its way keeps its rules');
// Bitdefender confirmed this paid installation. That also answers for an installer that was started before it, not for a later one.
$paid=$p->query("SELECT agent_id,link_delivered_at FROM customer_security_installations WHERE state='installed' AND tenant_id=1 ORDER BY id LIMIT 1")->fetch(PDO::FETCH_ASSOC);
foreach(['- INTERVAL 1 DAY'=>false,'+ INTERVAL 1 MINUTE'=>true] as $when=>$open) {
    $p->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,correlation_id,idempotency_key,requested_by,ticket_hash,state,state_reason,link_delivered_at,installer_exit_code)
        VALUES(1,?,'pkg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','Staff package',?,?,1,?,'failed','installer_timeout',? $when,-777)")
        ->execute([$paid['agent_id'],"synthetic-paid-$open","synthetic-paid-$open",str_repeat($open?'c':'d',64),$paid['link_delivered_at']]);
    check((bd_deploy_unproven_ending($p,(int)$paid['agent_id'])!==null)===$open,$open?'a later staff installation without proof still holds the computer':'an earlier one is settled by the paid installation');
}
unset($GLOBALS['CONFIG']['customer_protection']);
unset($GLOBALS['CONFIG']['customer_security_orders']['physical_binding']);$transport=$baseTransport;
echo "PASS customer security order MySQL authority and commercial progression: $pass assertions\n";
