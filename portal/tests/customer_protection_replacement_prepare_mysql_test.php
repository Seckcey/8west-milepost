<?php
/** Real MySQL conserved-unit replacement preparation: the plain-SQL migration, the staff paths, the bridge reads and an independent connection. */
declare(strict_types=1);
// One case needs a session id. PHP lets a script set one after its first output only without cookies.
ini_set('session.use_cookies','0');
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
require __DIR__.'/repair_execution_mysql_test.php';
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec("ALTER TABLE clients ADD name VARCHAR(128) DEFAULT 'Synthetic business',ADD notes TEXT");
$p->exec('ALTER TABLE agents ADD agent_uid CHAR(36),ADD hostname VARCHAR(128) DEFAULT "Synthetic computer",ADD display_name VARCHAR(128) DEFAULT "",ADD enrolled_at DATETIME NULL');
$p->exec('CREATE TABLE managed_customer_identity_bindings (tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))');
$p->prepare('INSERT INTO managed_customer_identity_bindings VALUES(1,?,?)')->execute([$customer,'alpha']);
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-10-02_westy_alert_queue.sql'));
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-09-11_bitdefender_deployments.sql'));
require_once __DIR__.'/sql_file.php';
mp_test_execute_sql_file($p,mp_test_migration('2026-10-03_customer_security_orders.sql'));
$p->exec(file_get_contents(__DIR__.'/../db/migrations/2026-09-14_bitdefender_customer_deployments.sql'));
mp_test_execute_sql_file($p,mp_test_migration('2026-10-15_customer_benefit_protection.sql'));
mp_test_execute_sql_file($p,mp_test_migration('2026-10-19_customer_protection_replacements.sql'));

// 1. The prepare migration as plain SQL: three empty tables, their six guards and tenant scope.
mp_test_execute_sql_file($p,mp_test_migration('2026-10-21_customer_protection_replacement_prepares.sql'));
$prepareTables=['customer_protection_replacement_steps','customer_protection_replacement_heads','customer_protection_replacement_step_events'];
$prepareRows=0;foreach($prepareTables as $table)$prepareRows+=(int)$p->query('SELECT COUNT(*) FROM '.$table)->fetchColumn();
check($prepareRows===0,'the prepare migration installs three empty tables');
$found=$p->query("SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema=DATABASE() AND event_object_table IN ('".implode("','",$prepareTables)."')")->fetchAll(PDO::FETCH_COLUMN);sort($found);
check($found===['cprh_immutable','cprh_retained','cprs_immutable','cprs_retained','cprse_append_only','cprse_retained'],'the prepare migration installs exactly its six guards');
foreach($prepareTables as $table) {
    check(in_array($table,tenant_scoped_tables(),true) && denied(fn()=>tenant_query($p,'SELECT COUNT(*) FROM '.$table,[])),
        'tenant scoped and an unscoped read is refused at the seam: '.$table);
}

// 2. Canonical fixtures: the actual owner requests, intents, physical bindings and the Gateway's typed start.
require_once $root.'/lib/bitdefender_deploy_store.php';
require_once $root.'/lib/bitdefender_reconcile_worker.php';
require_once $root.'/lib/bitdefender_customer_install_view.php';
require_once __DIR__.'/bitdefender_form_fixture.php';
$bridgeKeyHex=str_repeat('ab',32); $bridgeKey=(string)hex2bin($bridgeKeyHex);
$GLOBALS['CONFIG']['customer_protection']=['enabled'=>true,'bridge_key'=>$bridgeKeyHex,'replacement_enabled'=>true,
    'gateway'=>['origin'=>'https://gateway.example.test','key_id'=>'milepost-customer-allocations','secret'=>str_repeat('k',40)]];
// Bitdefender's lists of the client come from here. Every installation reads them again first.
mp_test_execute_sql_file($p,mp_test_migration('2026-12-22_bitdefender_install_recovery.sql'));
$GLOBALS['CONFIG']['security_gateway']=['enabled'=>true,'base_url'=>'https://links.example.test','tenant_slugs'=>['8west'],'key_id'=>'reader',
    'hmac_secret'=>str_repeat('a1',32),'customer_companies_enabled'=>true,'customer_tenant_slugs'=>['8west'],'deploy_enabled'=>true,
    'deploy_key_id'=>'deployer','deploy_hmac_secret'=>str_repeat('b2',32),'staff_install_workflow'=>true];
if(!function_exists('csrf_token')) { function csrf_token():string { return str_repeat('a',64); } }
// A second current admin of the same tenant: a different staff member, never the proposer's authority.
$p->exec("INSERT INTO users VALUES (2,1,1,'admin','auto')");
$benefitCustomer=['binding'=>['tenant'=>'8west','customer_id'=>$customer,'company_ref'=>'cmp_'.str_repeat('a',32),'mapping_revision'=>1],'client_id'=>1];
$s=['tenant_id'=>1,'client_id'=>1,'provider_slug'=>'8west','customer_id'=>$customer,'identity_tenant_slug'=>'alpha',
    'subject'=>'t10u12','session_version'=>'1.1','role'=>'client_owner'];
$authorized=static function(array $principal):void {};
$package=bd_customer_package(['package_ref'=>'pkg_'.str_repeat('b',32),'name'=>'8 West protection','description'=>'Synthetic package',
    'platform'=>'windows','modules'=>['antimalware'=>'enabled','edr_sensor'=>'disabled','advanced_threat_control'=>'disabled',
        'advanced_anti_exploit'=>'disabled','network_attack_defense'=>'disabled','firewall'=>'disabled','content_control'=>'disabled',
        'device_control'=>'disabled'],'removes_competitors'=>'unknown','warnings'=>[],'observed_at'=>gmdate('c'),'facts_hash'=>str_repeat('c',64)]);
check($package!==null,'the synthetic reviewed package is a valid customer package');
$device=static function()use($p,$s):array {
    static $next=3;$id=$next++;
    $p->prepare("INSERT INTO agents (id,tenant_id,client_id,agent_uid,os_name,capabilities_json,agent_version,last_seen_at,presence,enrolled_at)
        VALUES(?,1,1,?,'Windows 11','[\"bitdefender_install\"]','1.25.2',UTC_TIMESTAMP(),'online',UTC_TIMESTAMP())")
        ->execute([$id,sprintf('22222222-2222-4222-8222-%012d',$id)]);
    $agent=$p->query('SELECT * FROM agents WHERE id='.$id)->fetch(PDO::FETCH_ASSOC);
    $p->beginTransaction();
    try { mp_cbp_record_owner_request($p,$s,$agent,'new_computer',null,bin2hex(random_bytes(16)),time());$p->commit(); }
    catch(Throwable $e){ if($p->inTransaction())$p->rollBack();throw $e; }
    return $agent;
};
/** A computer with a name of its own, by which Bitdefender's record of it can be matched. */
$named=static function(string $name)use($p,$device):array {
    $agent=$device();
    $p->prepare('UPDATE agents SET hostname=? WHERE id=?')->execute([$name,(int)$agent['id']]);
    return ['hostname'=>$name]+$agent;
};
$review=static fn(int $for=900):array=>['expires'=>time()+$for,'idempotency_key'=>'bdc-'.bin2hex(random_bytes(16)),'correlation_id'=>mp_security_gateway_intent_id('corr')];
$context=static fn(array $agent):array=>mp_cbp_context($p,$agent,$benefitCustomer,$authorized);
$intentRow=static fn(string $id):array=>$p->query('SELECT * FROM customer_benefit_protection_intents WHERE intent_id='.$p->quote($id))->fetch(PDO::FETCH_ASSOC);
$intentOf=static fn(array $agent):array=>$p->query('SELECT * FROM customer_benefit_protection_intents WHERE agent_id='.(int)$agent['id'].' ORDER BY created_at DESC, intent_id LIMIT 1')->fetch(PDO::FETCH_ASSOC);
// One started ORIGINAL unit: the canonical intent and the Gateway's typed start under its committing lease.
$originalUnit=static function(?callable $as=null)use($p,$device,$context,$benefitCustomer,$package,$review,$intentRow,$customer):array {
    $agent=$device();
    $intent=mp_cbp_record_intent($p,$context($agent),$agent,['id'=>1],$as===null?$benefitCustomer:$as($agent),$package,$review(),time());
    $start=json_encode(['version'=>1,'action'=>'start','tenant_key'=>'8west','customer_id'=>$customer,'allocation_request_key'=>$intent['allocation_request_key'],
        'allocation_id'=>bin2hex(random_bytes(16)),'protection_resource_id'=>bin2hex(random_bytes(16)),'device_identity_sha256'=>$intent['device_identity_sha256'],
        'request_sha256'=>$intent['request_sha256'],'allocation_revision'=>'2','lease_expires_at'=>time()+120,'intent_revision'=>(string)$intent['intent_revision']],
        JSON_UNESCAPED_SLASHES);
    mp_cbp_bridge_dispatch($p,mp_cbp_bridge_request($start),time(),true);
    return [$agent,$intentRow((string)$intent['intent_id'])];
};
$propose=static fn(array $newAgent,mixed $replaces,?array $customer=null):array=>mp_cprp_handle_propose($p,$context($newAgent),$newAgent,['id'=>1],$customer??$benefitCustomer,$package,$review(),$replaces);
$count=static fn(string $table):int=>(int)$p->query('SELECT COUNT(*) FROM '.$table)->fetchColumn();
$jobs=static fn(array $agent):int=>(int)$p->query('SELECT COUNT(*) FROM jobs WHERE agent_id='.(int)$agent['id'])->fetchColumn();
$latestStep=static fn(array $newAgent):array|false=>$p->query('SELECT * FROM customer_protection_replacement_steps WHERE new_agent_id='.(int)$newAgent['id'].' ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);

// The synthetic Security Gateway: the reconcile, prepare and finalize routes over a fake transport. It
// reads each step back through the REAL bridge (replacement-prepare-read / replacement-read-v2) and
// signs with the bridge key, exactly as the Gateway composition does; nothing here is a real supplier.
// 'lists' is what Bitdefender says about the client at that moment, 'proved' whether it proves the rest of a move, 'done' the finished moves.
$gw=['revision'=>[],'state'=>[],'proved'=>true,'done'=>[],'reconcile'=>200,'prepare'=>200,'grant'=>null,'calls'=>[],'commit'=>null,
    'lists'=>['status'=>200,'binding'=>$benefitCustomer['binding'],'packages'=>[$package],'endpoints'=>[]]];
$transport=static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)use(&$gw,$p,$customer,$bridgeKey):array {
    $gw['calls'][]=$method.' '.parse_url($url,PHP_URL_PATH);
    $in=json_decode($body,true);
    if($method==='GET') {
        check(preg_match('#^https://links\.example\.test/v1/tenants/8west/customers/([a-f0-9-]{36})/(packages|endpoints)$#D',$url,$m)===1,'only the two lists of one client are read: '.$url);
        if($gw['lists']['status']!==200)return ['status'=>$gw['lists']['status'],'error'=>'','body'=>''];
        return ['status'=>200,'error'=>'','body'=>json_encode(['binding'=>['customer_id'=>$m[1]]+$gw['lists']['binding'],'source_mode'=>'live','observed_at'=>gmdate('c'),
            'items'=>array_map(static fn(array $item):array=>['observed_at'=>gmdate('c')]+$item,$gw['lists'][$m[2]])],JSON_UNESCAPED_SLASHES)];
    }
    check(str_starts_with($url,'https://gateway.example.test/v1/tenants/8west/customers/'.$customer.'/') && $method==='POST'
        && in_array('X-8West-Key-Id: milepost-customer-allocations',$headers,true),'every change is asked for by Milepost\'s own signed customer-allocations POST');
    preg_match('#/allocations/([a-f0-9]{32})/([a-z-]+)$#',(string)parse_url($url,PHP_URL_PATH),$m);
    $view=static fn(string $id,string $state,string $revision,string $key,string $resource):array=>['allocation_id'=>$id,'canonical_allocation_request_key'=>$key,
        'allocation_revision'=>$revision,'state'=>$state,'allocation_unit'=>'household_device','offer_key'=>'home_family_care_2','authority_basis'=>'trial',
        'lease_expires_at'=>time()+60,'protection_resource_id'=>$resource];
    if($m[2]==='reconcile'){
        $gw['revision'][$m[1]]??='2';
        $resource=(string)($p->query('SELECT protection_resource_id FROM customer_protection_replacement_steps WHERE from_allocation_id='.$p->quote($m[1]).' ORDER BY id DESC LIMIT 1')->fetchColumn()
            ?:$p->query('SELECT protection_resource_id FROM customer_benefit_protection_intents WHERE allocation_id='.$p->quote($m[1]))->fetchColumn());
        return ['status'=>$gw['reconcile'],'error'=>'','headers'=>[],'body'=>json_encode(['allocation_request_key'=>$in['allocation_request_key'],
            'allocation'=>$view($m[1],$gw['state'][$m[1]]??'active',$gw['revision'][$m[1]],$in['allocation_request_key'],$resource)],JSON_UNESCAPED_SLASHES)];
    }
    $rootKey=(string)$p->query('SELECT root_request_key FROM customer_protection_replacement_steps WHERE step_request_key='.$p->quote($in['request_key']))->fetchColumn();
    $stepId=(string)$p->query('SELECT step_id FROM customer_protection_replacement_steps WHERE step_request_key='.$p->quote($in['request_key']))->fetchColumn();
    if($m[2]==='replacement-prepare'){
        if($gw['prepare']!==200)return ['status'=>$gw['prepare'],'error'=>'','headers'=>[],'body'=>'{"error":"refused"}'];
        $read=mp_cbp_bridge_dispatch($p,mp_cbp_bridge_request(json_encode(['version'=>1,'action'=>'replacement-prepare-read','tenant_key'=>'8west',
            'customer_id'=>$customer,'allocation_request_key'=>$rootKey,'relationship_ref'=>$in['relationship_ref']],JSON_UNESCAPED_SLASHES)),time(),false);
        $v=$read['step'];$observed=time();
        $grant=['version'=>1,'aud'=>'milepost-replacement-start','purpose'=>'customer-protection-replacement-prepare','tenant_key'=>'8west',
            'customer_id'=>$customer,'identity_tenant'=>$v['identity_tenant'],'member_subject'=>$v['member_subject'],'root_allocation_id'=>$v['root_allocation_id'],
            'root_intent_id'=>$v['root_intent_id'],'root_request_key'=>$v['root_request_key'],'protection_resource_id'=>$v['protection_resource_id'],
            'current_allocation_id'=>$m[1],'current_allocation_revision'=>$in['current_revision'],'from_intent_id'=>$v['from_intent_id'],
            'old_device_identity_sha256'=>$v['from_device_identity_sha256'],'new_intent_id'=>$v['new_intent_id'],'new_device_identity_sha256'=>$v['new_device_identity_sha256'],
            'relationship_ref'=>$v['step_id'],'relationship_revision'=>$v['head_revision'],'scope_sha256'=>$v['scope_sha256'],'package_ref'=>$v['package_ref'],
            'package_facts_sha256'=>$v['package_facts_hash'],'review_reference'=>$v['review_reference'],'requested_by'=>$v['requested_by'],
            'requester_role'=>$v['requester_role'],'authority_basis'=>'trial','authority_reference'=>str_repeat('a',32),'authority_revision'=>'1',
            'lease_expires_at'=>$observed+60,'old_evidence_revision'=>(string)(count($gw['calls'])+1),'old_evidence_sha256'=>hash('sha256',$v['step_id'].count($gw['calls'])),
            'observed_at'=>$observed,'expires_at'=>$observed+25];
        foreach(($gw['grant']??[]) as $k=>$value)$grant[$k]=$value;
        $bytes=json_encode($grant,JSON_UNESCAPED_SLASHES);
        return ['status'=>200,'error'=>'','body'=>$bytes,'headers'=>['x-8w-replacement-prepare-signature'=>mp_cprp_mac($bridgeKey,MP_CPRP_PREPARE_CONTEXT,$bytes)]];
    }
    // replacements: finalize the step from its v2 read and sign the result.
    $read=mp_cbp_bridge_dispatch($p,mp_cbp_bridge_request(json_encode(['version'=>1,'action'=>'replacement-read-v2','tenant_key'=>'8west',
        'customer_id'=>$customer,'allocation_request_key'=>$rootKey,'relationship_ref'=>$stepId],JSON_UNESCAPED_SLASHES)),time(),false);
    check($read['step']['state']==='job_created' && $read['job']!==null,'finalization reads the step and its consumed grant');
    // The real Gateway looks at the request key before the revision. A try without proof marks the old allocation unresolved and raises its revision.
    if(!isset($gw['done'][$in['request_key']])) {
        if($in['old_revision']!==$gw['revision'][$m[1]])return ['status'=>409,'error'=>'','headers'=>[],'body'=>'{"error":"stale"}'];
        // It also needs the NEW computer's own installation: its link delivered, its success reported, and its matched record complete at Bitdefender.
        $installed=$read['new_intent']['deployment'];
        $records=array_column($gw['lists']['endpoints'],null,'endpoint_ref');
        $moves=$gw['proved'] && $installed['link_delivered'] && in_array($installed['match_confidence'],['high','confirmed'],true)
            && in_array($installed['state'],['awaiting_enrollment','policy_applied','edr_active','modules_active','succeeded'],true)
            && ($records[$installed['endpoint_ref']]['detail_state']??null)==='complete' && $records[$installed['endpoint_ref']]['security_agent']['product_version']!=='';
        if($moves || ($gw['state'][$m[1]]??'active')==='active')$gw['revision'][$m[1]]=(string)((int)$gw['revision'][$m[1]]+1);
        $gw['state'][$m[1]]=$moves?'replaced':'unresolved';
        if(!$moves)return ['status'=>409,'error'=>'','headers'=>[],'body'=>'{"error":"unproven"}'];
        $gw['done'][$in['request_key']]=true;
    }
    $gw['commit']??=bin2hex(random_bytes(16));
    $bytes=json_encode(['replacement_request_key'=>$in['request_key'],
        'old_allocation'=>$view($m[1],'replaced','3',$read['step']['root_request_key'],$read['step']['protection_resource_id']),
        'allocation'=>$view($gw['commit'],'active','3',$in['request_key'],$read['step']['protection_resource_id'])],JSON_UNESCAPED_SLASHES);
    return ['status'=>200,'error'=>'','body'=>$bytes,'headers'=>['x-8w-replacement-commit-signature'=>mp_cprp_mac($bridgeKey,MP_CPRP_COMMIT_CONTEXT,$bytes)]];
};

[$agentA,$rootA]=$originalUnit();
check($rootA['disposition']==='job_created' && $rootA['allocation_id']!==null,'the ROOT unit was started by the Gateway\'s typed start on computer A');

// 3. Record: one NEW intent and one immutable step, no job and no Gateway call.
$agentB=$named('Computer B');
[$level,$message,$intentB]=$propose($agentB,(string)$agentA['id']);
$stepB=$latestStep($agentB);
check(str_starts_with($message,'Recorded. Nothing was installed. Next: press Install replacement below. '),'what is next while the old computer was cleared by hand');
check($level==='ok' && $intentB!==null && $jobs($agentB)===0 && $gw['calls']===[],'the proposal records the request only: no job and no Gateway call: '.$message);
check($stepB['from_intent_id']===$rootA['intent_id'] && $stepB['root_intent_id']===$rootA['intent_id'] && $stepB['from_allocation_id']===$rootA['allocation_id']
    && $stepB['predecessor_step_id']===null && (int)$stepB['head_revision']===1 && $stepB['review_reference']===$intentRow((string)$intentB)['confirmation_receipt_ref']
    && $stepB['scope_sha256']===mp_cprp_scope_sha256($stepB),'the first step moves the ROOT unit from its own leaf');
$head=mp_cprp_head($p,(string)$rootA['protection_resource_id']);
check((int)$head['head_revision']===1 && $head['pending_step_id']===$stepB['step_id'] && $head['current_intent_id']===$rootA['intent_id'],'head revision 1 names the pending step');

// 4. INSTALL refusals create nothing.
$gw['prepare']=409;
[$level]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check($level==='err' && $jobs($agentB)===0 && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='proposed','an OLD computer not proved free grants nothing and creates no job');
$gw['prepare']=200;$gw['grant']=['current_allocation_revision'=>'9'];
[$level]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check($level==='err' && $jobs($agentB)===0,'a grant for another leaf revision is never consumed');
$gw['grant']=['expires_at'=>time()-1,'observed_at'=>time()-20];
[$level]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check($level==='err' && $jobs($agentB)===0,'an expired grant is never consumed');
$gw['grant']=null;
[$level]=mp_cprp_handle_install($p,$agentA,['id'=>1],$stepB['step_id'],$transport);
check($level==='err' && $jobs($agentA)===1,'a step is installed only from its own NEW computer');
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=false;
[$level]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=true;
check($level==='err' && $jobs($agentB)===0,'replacement admission off: no INSTALL');

// One actual requester: B never submits A's step, and the SAME caller is locked again after the Gateway waits.
$gw['calls']=[];
[$level,$message]=mp_cprp_handle_install($p,$agentB,['id'=>2],$stepB['step_id'],$transport);
check($level==='err' && $message===mp_cprp_reason_text('replacement_other_requester') && $gw['calls']===[] && $jobs($agentB)===0
    && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='proposed','A proposes and B submits: refused before any Gateway call, no job');
// Each wait below is the injected Gateway prepare call: the change lands after the grant, before the locked write.
$during=static fn(callable $change):callable=>static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)use($transport,$change):array {
    $r=$transport($url,$headers,$timeout,$max,$method,$body);
    if(str_ends_with((string)parse_url($url,PHP_URL_PATH),'/replacement-prepare'))$change();
    return $r;
};
$deployments=$count('bitdefender_deployments');
foreach(["UPDATE users SET is_active=0 WHERE id=1"=>'revoked',"UPDATE users SET role='viewer' WHERE id=1"=>'demoted'] as $change=>$label) {
    [$level,$message]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$during(static fn()=>$other->exec($change)));
    $p->exec("UPDATE users SET is_active=1,role='admin' WHERE id=1");
    check($level==='err' && $message===mp_cprp_reason_text('customer_authorization_changed') && $jobs($agentB)===0 && $count('bitdefender_deployments')===$deployments
        && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='proposed' && $intentRow((string)$intentB)['disposition']==='recorded',
        'the same INSTALL caller '.$label.' during the Gateway wait: no deployment, job or installation handoff');
}
// The account stays an active admin, but the person signed out, or the session became someone else's, during the wait.
session_id('replacement-caller');
foreach(['signed out'=>static function():void{$GLOBALS['s1_fixture_user']=null;},'another person'=>static function():void{$_SESSION['uid']=2;}] as $label=>$change) {
    $GLOBALS['s1_fixture_user']=['id'=>1];$_SESSION=['uid'=>1];
    [$level,$message]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$during($change));
    check($level==='err' && $message===mp_cprp_reason_text('customer_authorization_changed') && $jobs($agentB)===0 && $count('bitdefender_deployments')===$deployments
        && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='proposed',$label.' during the Gateway wait: no deployment or job');
}
session_id('');$GLOBALS['s1_fixture_user']=null;$_SESSION=[];
// Replacement admission switched off through the supported configuration seam during the same wait: no new effect.
[$level,$message]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],
    $during(static function():void { $GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=false; }));
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=true;
check($level==='err' && $message===mp_cprp_reason_text('replacement_not_admitted') && $jobs($agentB)===0 && $count('bitdefender_deployments')===$deployments
    && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='proposed','replacement admission off during the INSTALL wait: no job, deployment or event');

// 4b. The review of the NEW computer, as its page draws it, is the same as for any other installation. It is read again before a recorded
//     replacement is installed, whatever an earlier review showed. No refusal reaches the OLD computer's protection.
$reviewPage=static function(array $agent,int $user=1,?string $token=null)use($p,$transport):string {
    $seen=bd_deploy_page_context($p,$agent,['id'=>$user,'role'=>'admin'],null,$transport,protection:[]);
    ob_start();
    bd_customer_install_render(['clientId'=>(int)$agent['client_id'],'client'=>['name'=>'Synthetic business'],'installationAgent'=>$agent,'installationContext'=>$seen,
        'installationReview'=>$token,'installationReplacement'=>$seen['customer']===null?null:mp_cprp_view($p,$agent,$seen['customer'],$user,$seen['packages'])]);
    return (string)ob_get_clean();
};
$usual=$gw['lists'];
$sameName=['tenant_id'=>'8west','provider'=>'bitdefender','endpoint_ref'=>'ep_'.str_repeat('d',32),'name'=>(string)$agentB['hostname'],'fqdn'=>'','machine_type'=>'computer',
    'milepost_linked'=>false,'milepost_agent_id'=>null,'detail_state'=>'complete','protection_state'=>'agent_current','policy'=>['state'=>'applied'],
    'security_agent'=>['product_version'=>'8.test','signatures_outdated'=>'no'],'modules'=>$package['modules'],'license_state'=>'active','product_outdated'=>false,
    'online_state'=>'online','malware'=>['detected_last_24h'=>'no','infected'=>'no']];
/** The installer reports success, Bitdefender lists the computer, and its page matches the two. Returns that installation. */
$arrives=static function(array $agent)use($p,&$gw,$reviewPage,$sameName):array {
    $deployment=bd_deploy_latest_for_agent($p,(int)$agent['id']);
    $p->exec("UPDATE jobs SET status='done',exit_code=0,output='outcome=ok' WHERE id=".(int)$deployment['job_id']);
    $record=['endpoint_ref'=>'ep_'.substr(hash('sha256','record of '.$deployment['id']),0,32),'name'=>$agent['hostname']]+$sameName;
    $gw['lists']['endpoints']=[$record];
    $reviewPage($agent);
    $deployment=bd_deploy_by_id($p,(int)$deployment['id']);
    check([$deployment['state'],$deployment['match_confidence'],$deployment['endpoint_ref']]===['succeeded','high',$record['endpoint_ref']],
        $agent['hostname'].': its installation succeeded and is matched at Bitdefender');
    return $deployment;
};
$earlier=bd_test_form($reviewPage($agentB),'replacement_install');
check($earlier!==null && $earlier['buttons']===['Install replacement on '.($agentB['display_name']?:$agentB['hostname'])],'the review offers the recorded replacement');
$another=$reviewPage($agentB,2);
check(bd_test_form($another,'replacement_install')===null && str_contains($another,e(mp_cprp_reason_text('replacement_other_requester'))),
    'someone else is told who can install it, without a button');
$gw['lists']=['endpoints'=>[$sameName]]+$usual;
$asks=$reviewPage($agentB);
check(str_contains($asks,'Is this the same computer?') && str_contains($asks,'Replacement recorded. Not installed yet.') && bd_test_form($asks,'replacement_install')===null,
    'a computer with the same name appeared since: the question, and nothing to install before it is answered');
foreach(['a computer with the same name appeared since'=>[['endpoints'=>[$sameName]],'match_needs_answer'],
    'the recorded package changed'=>[['packages'=>[['facts_hash'=>str_repeat('e',64)]+$package]],'customer_package_changed'],
    'the recorded package is gone'=>[['packages'=>[['package_ref'=>'pkg_'.str_repeat('e',32)]+$package]],'customer_package_changed'],
    'the client has no package'=>[['packages'=>[]],'no_package_available'],
    'the client is connected to another company'=>[['binding'=>['company_ref'=>'cmp_'.str_repeat('e',32)]+$usual['binding']],'customer_mapping_changed'],
    'the client has another kind of connection than Milepost knows'=>[['binding'=>['mapping_revision'=>2]+$usual['binding']],'customer_gateway_unavailable'],
    'Bitdefender\'s lists cannot be read'=>[['status'=>503],'customer_gateway_unavailable']] as $label=>[$now,$reason]) {
    $gw['lists']=$now+$usual;
    $fresh=$reviewPage($agentB);
    check(bd_test_form($fresh,'replacement_install')===null && ($reason!=='customer_package_changed' || str_contains($fresh,e(mp_cprp_reason_text($reason)))),$label.': a fresh review has no button for it');
    $gw['calls']=[];
    [$level,$message]=mp_cprp_handle_post($p,$agentB,['id'=>1],$earlier['fields'],null,$transport);
    check([$level,$message]===['err',mp_cprp_reason_text($reason)] && preg_grep('/^POST /',$gw['calls'])===[] && $jobs($agentB)===0
        && $count('bitdefender_deployments')===$deployments && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='proposed',$label.': '.$message);
}
$gw['lists']=$usual;

// 4c. What was recorded belongs to one client with one company. A computer that is somewhere else by now shows nothing of it.
$elsewhere='44444444-4444-4444-8444-444444444444';
$viewed=static fn(array $change=[]):array=>mp_cprp_view($p,$agentB,array_replace_recursive($benefitCustomer,$change),1,[$package]);
foreach([['client_id'=>4],['binding'=>['customer_id'=>$elsewhere]],['binding'=>['company_ref'=>'cmp_'.str_repeat('e',32)]],['binding'=>['mapping_revision'=>2]]] as $change) {
    check($viewed($change)['step']===null,'nothing recorded is shown for '.json_encode($change));
}
check($viewed()['step']['step_ref']===$stepB['step_id'],'the client it was recorded for still sees it');
check(array_column($viewed()['candidates'],'agent_id')===[(int)$agentA['id']]
    && $viewed(['binding'=>['customer_id'=>$elsewhere]])['candidates']===[],'and only its own computers can be replaced');
$p->prepare('INSERT INTO clients (id,tenant_id,suite_customer_id) VALUES (4,1,?)')->execute([$elsewhere]);
$p->exec('UPDATE agents SET client_id=4 WHERE id='.(int)$agentB['id']);
$gw['lists']=['binding'=>['company_ref'=>'cmp_'.str_repeat('e',32)]+$usual['binding'],'packages'=>[['name'=>'Another package']+$package]]+$usual;
$moved=$reviewPage(['client_id'=>4]+$agentB);
$p->exec('UPDATE agents SET client_id=1 WHERE id='.(int)$agentB['id']);
$gw['lists']=$usual;
check(str_contains($moved,'<h2>Install Bitdefender on ') && !str_contains($moved,'eplacement') && !str_contains($moved,'8 West protection'),
    'the review of a computer that moved to another client says nothing about the first one');

// 5. INSTALL: a fresh grant, then the one canonical job for the CURRENT leaf's allocation and the ROOT resource.
// Through the real form and its dispatch: the confirmation comes before any Gateway call.
$gw['calls']=[];
ob_start();
bd_customer_replacement_render(['installationAgent'=>$agentB,'installationReplacement'=>$viewed()],['may_request'=>true,'packages'=>[$package]]);
$installForm=bd_test_form($installHtml=(string)ob_get_clean(),'replacement_install')['fields'];
check(str_contains($installHtml,'<strong>8 West protection</strong>') && str_contains($installHtml,bd_install_package_text($package)),
    'the form names the recorded package and what it does');
foreach([['confirm'=>'install'],['confirm'=>'']] as $wrong) {
    [$level,$message]=mp_cprp_handle_post($p,$agentB,['id'=>1],$wrong+$installForm,null,$transport);
    check($level==='err' && $gw['calls']===[] && $jobs($agentB)===0 && $message==='The installation was not confirmed. Open the page again and press the confirm button.',
        'INSTALL without the confirmation of the button calls nothing: '.$message);
}
$unconfirmed=$installForm;unset($unconfirmed['confirm']);
check(mp_cprp_form_valid($installForm,['csrf'=>$installForm['csrf']]) && !mp_cprp_form_valid($unconfirmed,['csrf'=>$installForm['csrf']]),
    'the page refuses an INSTALL form that carries no confirmation');
$audits=$count('audit_log');
[$level,$message]=mp_cprp_handle_post($p,$agentB,['id'=>1],$installForm,null,$transport);
$events=mp_cprp_events($p,$stepB['step_id']);
$newB=$intentRow((string)$intentB);
check($level==='ok' && $jobs($agentB)===1 && array_column($events,'event_kind')===['proposed','prepared','job_created'],'one job after the fresh grant: '.$message);
$installAudit=$p->query('SELECT user_id,action FROM audit_log ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
check((int)bd_deploy_by_id($p,(int)$newB['deployment_id'])['requested_by']===1 && array_map('intval',array_column(array_slice($events,1),'actor_user_id'))===[1,1]
    && $count('audit_log')===$audits+1 && (int)$installAudit['user_id']===1 && $installAudit['action']==='bitdefender_benefit_replacement_install',
    'the same requester A names both events, the job\'s deployment (replayed at the first link) and the INSTALL audit');
check($gw['calls']===array_map(static fn(string $call):string=>strtr($call,[' '=>' /v1/tenants/8west/customers/'.$customer.'/','LEAF'=>'allocations/'.$rootA['allocation_id']]),
    ['GET packages','GET endpoints','POST LEAF/reconcile','POST LEAF/replacement-prepare']),'INSTALL reviews the computer, reads back the leaf, then prepares, nothing else');
check($newB['disposition']==='job_created' && $newB['allocation_id']===$rootA['allocation_id'] && $newB['protection_resource_id']===$rootA['protection_resource_id'],
    'the NEW job carries the current leaf allocation and the ROOT resource, never a new unit');
check($events[2]['current_allocation_revision']==='2' && (int)$events[2]['expires_at']-(int)$events[2]['observed_at']<=30 && (int)$events[2]['deployment_id']===(int)$newB['deployment_id'],
    'the consumed grant digests, leaf revision and window are retained with the job');
[$level]=mp_cprp_handle_install($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check($level==='err' && $jobs($agentB)===1,'a second INSTALL of the same step creates nothing');

// 6. The first link: a fresh grant outside the locks, rechecked under the handoff transaction.
$deploymentB=bd_deploy_by_id($p,(int)$newB['deployment_id']);
// The staff workflow is for ordinary staff installs only: a replacement's link request never carries it.
require_once $root.'/lib/bitdefender_link_exchange.php';
$jobB=$p->query('SELECT id,payload FROM jobs WHERE id='.(int)$deploymentB['job_id'])->fetch(PDO::FETCH_ASSOC);
$p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=".(int)$jobB['id']);
$p->exec("ALTER TABLE agents ADD auth_token_hash CHAR(64) NOT NULL DEFAULT '".str_repeat('7',64)."'");
$ticketB=json_decode($jobB['payload'],true)['ticket'];
$keyB=$p->query('SELECT * FROM agents WHERE id='.(int)$agentB['id'])->fetch(PDO::FETCH_ASSOC);
$reservedB=bd_link_reserve($p,$keyB,(int)$jobB['id'],(int)$deploymentB['id'],$ticketB,true);
check($reservedB['workflow']==='' && $reservedB['benefit']!==null && $p->query('SELECT workflow FROM bitdefender_install_exchanges WHERE deployment_id='.(int)$deploymentB['id'])->fetchColumn()==='',
    'a replacement never asks for the staff workflow, even when it is switched on');
// The whole exchange with a Gateway that answers slowly: a grant that runs out during the wait hands over nothing.
$linkBodies=[];
$linkDelay=12;
$linkTransport=static function(string $url,array $headers,int $timeout,int $max,string $method,string $body)use($transport,$benefitCustomer,$package,&$linkBodies,&$linkDelay):array {
    if(!str_ends_with($url,'/installation-link'))return $transport($url,$headers,$timeout,$max,$method,$body);
    $linkBodies[]=json_decode($body,true);
    sleep(min($timeout,$linkDelay));
    if($linkDelay>$timeout)return ['status'=>0,'error'=>'timeout','body'=>''];
    return ['status'=>200,'error'=>'','body'=>json_encode(['binding'=>$benefitCustomer['binding'],'package'=>['observed_at'=>gmdate('c')]+$package,
        'installation_link'=>'https://download.example.test/replacement'])];
};
$gw['grant']=['expires_at'=>time()+10];
$exchangeB=static fn():string=>bd_link_exchange($p,$keyB,(int)$jobB['id'],$deploymentB,$ticketB,$GLOBALS['CONFIG']['security_gateway'],$linkTransport);
check(denied($exchangeB) && count($linkBodies)===1 && !isset($linkBodies[0]['workflow']) && bd_deploy_by_id($p,(int)$newB['deployment_id'])['link_delivered_at']===null
    && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='job_created','a replacement grant that expires during the link request delivers no link');
$gw['grant']=null;
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL WHERE id=".(int)$jobB['id']);
// Replacement admission switched off during the link's Gateway wait: the handoff recheck refuses, nothing is linked.
$link=mp_cprp_link_prepare($p,mp_cprp_link_step($p,$deploymentB),
    $during(static function():void { $GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=false; }));
$p->beginTransaction(); $refused=denied(fn()=>mp_cprp_link_recheck($p,$link)); $p->rollBack();
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=true;
check($refused && array_column(mp_cprp_events($p,$stepB['step_id']),'event_kind')===['proposed','prepared','job_created']
    && bd_deploy_by_id($p,(int)$newB['deployment_id'])['link_delivered_at']===null,'replacement admission off during the first link\'s wait: no link_prepared and no handoff');
$link=mp_cprp_link_prepare($p,mp_cprp_link_step($p,$deploymentB),$transport);
// The grant lasts 30 seconds. A Gateway answer that comes later than that hands over nothing.
$slow=$link;$slow['prepared']['grant']['expires_at']=time();
$p->beginTransaction();$refused=denied(fn()=>mp_cprp_link_recheck($p,$slow));$p->rollBack();
check($refused && bd_deploy_by_id($p,(int)$newB['deployment_id'])['link_delivered_at']===null,'an expired replacement grant delivers no link');
// Finish pressed before the computer fetched its installation: the Gateway is not asked, so the old allocation stays as the link needs it.
$gw['calls']=[];
[$level,$message]=mp_cprp_handle_finalize($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check([$level,$message,$gw['calls']]===['err',mp_cprp_reason_text('replacement_unproven'),[]],'Finish replacement before the installation asks nobody');
$p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=".(int)$jobB['id']);
$p->exec('UPDATE bitdefender_install_exchanges SET contacted_at=UTC_TIMESTAMP()-INTERVAL 121 SECOND WHERE deployment_id='.(int)$deploymentB['id']);
check($exchangeB()==='https://download.example.test/replacement' && bd_deploy_by_id($p,(int)$newB['deployment_id'])['state']==='delivered'
    && !isset($linkBodies[1]['workflow']) && $linkBodies[0]===$linkBodies[1],'a fresh grant delivers the same request\'s link within its own time limits');
check(array_column(mp_cprp_events($p,$stepB['step_id']),'event_kind')===['proposed','prepared','job_created','link_prepared'],'the first link records its own fresh grant');
check(denied(fn()=>mp_cprp_link_prepare($p,mp_cprp_link_step($p,$deploymentB),$transport)),'only the first link is re-prepared');
check(mp_cprp_link_step($p,bd_deploy_by_id($p,(int)$rootA['deployment_id']))===null,'any other deployment is not a replacement job');

// 7. Finish: the signed Gateway result moves the unit; the head now names B's intent and the successor.
// Two tries without proof, then a move whose answer is lost: each try asks for the present revision and keeps its own request key.
$arrives($agentB);
$gw['proved']=false;$gw['calls']=[];
foreach(['3','3'] as $revision) {
    [$level,$message]=mp_cprp_handle_finalize($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
    check([$level,$message]===['err',mp_cprp_reason_text('replacement_unproven')] && $gw['revision'][$rootA['allocation_id']]===$revision
        && $gw['state'][$rootA['allocation_id']]==='unresolved' && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='job_created','a try without proof moves nothing');
}
check(array_map(static fn(string $call):string=>basename($call),$gw['calls'])===['reconcile','replacements','reconcile','replacements'],'the present revision is read before each try, and nothing else is asked');
$gw['reconcile']=503;$gw['calls']=[];
[$level,$message]=mp_cprp_handle_finalize($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check([$level,$message,count($gw['calls'])]===['err',mp_cprp_reason_text('replacement_outcome_unknown'),1],'without the present revision nothing is finished');
$gw['reconcile']=200;$gw['proved']=true;
$lostAnswer=static function(string $url,mixed ...$rest)use($transport):array { $answer=$transport($url,...$rest);return str_ends_with($url,'/replacements')?throw new RuntimeException('connection reset'):$answer; };
[$level,$message]=mp_cprp_handle_finalize($p,$agentB,['id'=>1],$stepB['step_id'],$lostAnswer);
check([$level,$message]===['err',mp_cprp_reason_text('replacement_outcome_unknown')] && $gw['state'][$rootA['allocation_id']]==='replaced'
    && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='job_created','the Gateway finished, and only its answer was lost');
[$level,$message]=mp_cprp_handle_finalize($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
$head=mp_cprp_head($p,(string)$rootA['protection_resource_id']);
$successorB=$gw['commit'];
check($level==='ok' && mp_cprp_state(mp_cprp_events($p,$stepB['step_id']))==='completed' && (int)$head['head_revision']===2
    && $head['current_intent_id']===$newB['intent_id'] && $head['current_allocation_id']===$successorB && $head['pending_step_id']===null
    && $head['completed_step_id']===$stepB['step_id'],'the signed commit moves the same unit to B: '.$message);
[$level]=mp_cprp_handle_finalize($p,$agentB,['id'=>1],$stepB['step_id'],$transport);
check($level==='ok' && $count('customer_protection_replacement_heads')===2,'finishing again changes nothing');

// 8. A → B → C: the next transfer moves the SAME unit from its current leaf; a job-less pending step is withdrawn.
$gw['commit']=null;
$agentC=$device();
[$level]=$propose($agentC,(string)$agentB['id']);
$stepC=$latestStep($agentC);
check($level==='ok' && $stepC['predecessor_step_id']===$stepB['step_id'] && $stepC['from_intent_id']===$newB['intent_id']
    && $stepC['from_allocation_id']===$successorB && $stepC['root_request_key']===$rootA['allocation_request_key'] && (int)$stepC['head_revision']===3,
    'the second step moves the unit from B with the root unchanged');
[$level]=$propose($agentC,(string)$agentA['id']);
check($level==='err' && $count('customer_protection_replacement_steps')===2,'a computer that no longer holds the current leaf has nothing to move');
$movable=array_column(mp_cprp_view($p,$agentC,$benefitCustomer,1,[$package])['candidates'],'agent_id');
check(in_array((int)$agentB['id'],$movable,true) && !in_array((int)$agentA['id'],$movable,true),'and is not offered as an old computer any more');
$agentD=$named('Computer D');
$byHand=$GLOBALS['CONFIG']['security_gateway'];
$GLOBALS['CONFIG']['security_gateway']=['customer_uninstall_enabled'=>true,'customer_uninstall_moves_enabled'=>true]+$byHand;
[$level,$message]=$propose($agentD,(string)$agentB['id']);
$GLOBALS['CONFIG']['security_gateway']=$byHand;
check(str_starts_with($message,'Recorded. Nothing was installed. Next: uninstall Bitdefender from the old computer, then press Install replacement below. '),'and when Milepost can uninstall it');
$stepD=$latestStep($agentD);
check($level==='ok' && mp_cprp_state(mp_cprp_events($p,$stepC['step_id']))==='withdrawn' && mp_cprp_head($p,(string)$rootA['protection_resource_id'])['pending_step_id']===$stepD['step_id'],
    'a newer proposal withdraws the job-less pending step: '.$message);
[$level]=mp_cprp_handle_install($p,$agentC,['id'=>1],$stepC['step_id'],$transport);
check($level==='err' && $jobs($agentC)===0,'a withdrawn step is never installed');
[$level]=mp_cprp_handle_install($p,$agentD,['id'=>1],$stepD['step_id'],$transport);
check($level==='ok' && $jobs($agentD)===1 && $intentOf($agentD)['allocation_id']===$successorB,'D\'s job carries B\'s successor allocation (the current leaf)');
// A Gateway that never answers D's link request: given up inside the agent's 30 seconds, nothing handed over, the reason stays.
$deploymentD=bd_deploy_by_id($p,(int)$intentOf($agentD)['deployment_id']);
$jobD=$p->query('SELECT * FROM jobs WHERE id='.(int)$deploymentD['job_id'])->fetch(PDO::FETCH_ASSOC);
$p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=".(int)$jobD['id']);
$keyD=$p->query('SELECT * FROM agents WHERE id='.(int)$agentD['id'])->fetch(PDO::FETCH_ASSOC);
$exchangeD=static fn(callable $transport):string=>bd_link_exchange($p,$keyD,(int)$jobD['id'],$deploymentD,json_decode($jobD['payload'],true)['ticket'],$GLOBALS['CONFIG']['security_gateway'],$transport);
// Both Gateway answers came within their own limits, but together they took longer than the agent waits.
$linkDelay=13;
$slowGrant=static function(string $url,mixed ...$rest)use($linkTransport):array { if(str_ends_with($url,'/replacement-prepare'))sleep(17);return $linkTransport($url,...$rest); };
$asked=count($linkBodies);
check(denied(fn()=>$exchangeD($slowGrant)) && count($linkBodies)===$asked+1,'a link that would reach a computer that gave up is not handed over');
$lateD=bd_deploy_by_id($p,(int)$deploymentD['id']);
check([$lateD['state'],$lateD['state_reason'],$lateD['link_delivered_at']]===['failed','link_unavailable',null]
    && array_column(mp_cprp_events($p,$stepD['step_id']),'event_kind')===['proposed','prepared','job_created'],'and neither the installation nor the replacement step says that it was');
// The same installation once more, as if nothing had been asked yet.
$p->exec("UPDATE bitdefender_deployments SET state='authorized',state_reason='' WHERE id=".(int)$deploymentD['id']);
$p->exec('DELETE FROM bitdefender_install_exchanges WHERE deployment_id='.(int)$deploymentD['id']);
$linkDelay=40;$began=hrtime(true);
check(denied(fn()=>$exchangeD($linkTransport)) && (hrtime(true)-$began)/1e9<24,'a silent Gateway is given up before the agent gives up');
$p->exec("UPDATE jobs SET status='error',exit_code=1,output='outcome=link_unavailable' WHERE id=".(int)$jobD['id']);
bd_deploy_recover_from_job($p,bd_deploy_by_id($p,(int)$deploymentD['id']));
$endedD=bd_deploy_by_id($p,(int)$deploymentD['id']);
check($endedD['state']==='failed' && $endedD['link_delivered_at']===null,'no link left Milepost and the agent\'s later result changes nothing: '.$endedD['state_reason']);
// That installation is over for certain. D's page says so, and the same replacement is recorded there again and installed.
$failedText=static fn(array $agent):string=>e('The installation on '.($agent['display_name']?:$agent['hostname']).' failed or was canceled, so it did not move the included protection.');
$seen=$reviewPage($agentD,1,str_repeat('b',48));
check(str_contains($seen,$failedText($agentD).' You can record the replacement again.') && bd_test_form($seen,'replacement_finalize')===null
    && bd_test_button_confirms($seen,'replacement_propose','Record replacement') && str_contains($seen,'<option value="'.$agentB['id'].'">'),'the page of the new computer says that it failed and offers to record it again');
$failedD=$stepD;
[$level,$message]=$propose($agentD,(string)$agentB['id']);
$stepD=$latestStep($agentD);
check($level==='ok' && $stepD['step_id']!==$failedD['step_id'] && mp_cprp_state(mp_cprp_events($p,$failedD['step_id']))==='withdrawn'
    && mp_cprp_head($p,(string)$rootA['protection_resource_id'])['pending_step_id']===$stepD['step_id'],'a newer record withdraws the one whose installation failed: '.$message);
$gw['calls']=[];
[$level,$message]=mp_cprp_handle_finalize($p,$agentD,['id'=>1],$failedD['step_id'],$transport);
check([$level,$message,$gw['calls']]===['err',mp_cprp_reason_text('replacement_not_pending'),[]],'which can never be finished, and nobody is asked');
[$level,$message]=mp_cprp_handle_install($p,$agentD,['id'=>1],$stepD['step_id'],$transport);
check($level==='ok' && $jobs($agentD)===2,'the same computer gets its second installation: '.$message);
$agentE=$device();
[$level,$message]=$propose($agentE,(string)$agentB['id']);
check([$level,$message]===['err',mp_cprp_reason_text('replacement_pending')] && $jobs($agentE)===0 && $latestStep($agentE)===false,'a pending step whose installation is on its way blocks any other proposal');
// Refused, so nothing of it is kept that the five-minute job could send to the Gateway as an ordinary request.
[$level]=mp_cprp_handle_propose($p,$context($agentE),$agentE,['id'=>1],$benefitCustomer,$package,$review(2),(string)$agentB['id']);
sleep(3);
$gw['calls']=[];
$ran=bd_worker_confirm_included($p,$transport);
check($level==='err' && [$ran['asked'],$gw['calls']]===[0,[]],'a refused proposal is never sent to the Gateway');
check((int)$p->query('SELECT COUNT(*) FROM customer_benefit_protection_intents WHERE agent_id='.(int)$agentE['id'])->fetchColumn()===0,'and leaves no request behind');
/** The computer fetches its installation, as it does through bd_install.php. */
$fetches=static function(array $agent)use($p,$linkTransport):string {
    $deployment=bd_deploy_latest_for_agent($p,(int)$agent['id']);
    $job=$p->query('SELECT * FROM jobs WHERE id='.(int)$deployment['job_id'])->fetch(PDO::FETCH_ASSOC);
    $p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=".(int)$job['id']);
    $key=$p->query('SELECT * FROM agents WHERE id='.(int)$agent['id'])->fetch(PDO::FETCH_ASSOC);
    return bd_link_exchange($p,$key,(int)$job['id'],$deployment,json_decode($job['payload'],true)['ticket'],$GLOBALS['CONFIG']['security_gateway'],$linkTransport);
};
/** Its result, and what became of the installation. */
$reports=static function(array $agent,string $outcome)use($p):array {
    $deployment=bd_deploy_latest_for_agent($p,(int)$agent['id']);
    $p->exec("UPDATE jobs SET status='error',exit_code=1,output='outcome=$outcome' WHERE id=".(int)$deployment['job_id']);
    bd_deploy_recover_from_job($p,bd_deploy_by_id($p,(int)$deployment['id']));
    return array_intersect_key(bd_deploy_by_id($p,(int)$deployment['id']),['state'=>1,'state_reason'=>1]);
};
$linkDelay=0;
check($fetches($agentD)==='https://download.example.test/replacement','and fetches it');
[$level,$message]=mp_cprp_handle_finalize($p,$agentD,['id'=>1],$stepD['step_id'],$transport);
check([$level,$message]===['err',mp_cprp_reason_text('replacement_unproven')],'a link alone proves no installation');
check((int)$arrives($agentD)['id']===(int)$intentRow($stepD['new_intent_id'])['deployment_id'] && $stepD['new_intent_id']!==$failedD['new_intent_id'],'its second installation is the one of the second record');
// The begun step D is finished and read back with replacement admission off: OFF stops only NEW effects.
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=false;
[$level]=mp_cprp_handle_finalize($p,$agentD,['id'=>1],$stepD['step_id'],$transport);
$head=mp_cprp_head($p,(string)$rootA['protection_resource_id']);
check($level==='ok' && $head['current_intent_id']===$intentOf($agentD)['intent_id'] && $head['root_intent_id']===$rootA['intent_id'] && (int)$head['head_revision']===6,
    'the unit moved B → D with replacement admission off; the root and every revision are retained');
$v2=mp_cbp_bridge_dispatch($p,mp_cbp_bridge_request(json_encode(['version'=>1,'action'=>'replacement-read-v2','tenant_key'=>'8west','customer_id'=>$customer,
    'allocation_request_key'=>$rootA['allocation_request_key'],'relationship_ref'=>$stepB['step_id']],JSON_UNESCAPED_SLASHES)),time(),false);
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=true;
check($v2['step']['state']==='completed' && $v2['completion']['allocation_id']===$successorB,'the completed first step still reads back by the root key, replacement admission off');
$agentE=$device();
[$level,$message]=$propose($agentE,(string)$agentD['id']);
check($level==='ok' && $latestStep($agentE)['from_intent_id']===$stepD['new_intent_id'],'the computer that needed two installations can be replaced itself one day: '.$message);

// 8b. The other way: the link is refused, the installation fails, and the protection moves to another computer instead.
[$agentX,$rootX]=$originalUnit();$agentY=$named('Computer Y');$gw['commit']=null;$gw['lists']=$usual;
$installs=static fn(array $agent):array=>mp_cprp_handle_install($p,$agent,['id'=>1],$latestStep($agent)['step_id'],$transport);
$offers=static fn(array $agent):bool=>in_array((int)$agentX['id'],array_column(mp_cprp_view($p,$agent,$benefitCustomer,1,[$package])['candidates'],'agent_id'),true);
check($propose($agentY,(string)$agentX['id'])[0]==='ok' && $installs($agentY)[0]==='ok','recorded and installed on Y');
$agentZ=$device();
$gw['prepare']=409;
check(denied(fn()=>$fetches($agentY)) && [$offers($agentY),$offers($agentZ),$propose($agentZ,(string)$agentX['id'])[1],$propose($agentY,(string)$agentX['id'])[1]]
    ===[false,false,mp_cprp_reason_text('replacement_pending'),mp_cprp_reason_text('replacement_started')],'its link is refused; until the installation is over, nothing else can be recorded');
$gw['prepare']=200;
check($reports($agentY,'link_unavailable')['state']==='failed' && $offers($agentY) && $offers($agentZ),'it is over, and the old computer can be chosen again on both');
$stepY=$latestStep($agentY);
check($propose($agentZ,(string)$agentX['id'])[0]==='ok' && mp_cprp_state(mp_cprp_events($p,$stepY['step_id']))==='withdrawn' && $installs($agentZ)[0]==='ok'
    && $fetches($agentZ)==='https://download.example.test/replacement','the same protection is installed on Z');
// The installer ran there. While nobody knows how it ended, that installation keeps the protection and its computer.
check($reports($agentZ,'unknown_error')===['state'=>'pending_verification','state_reason'=>'unknown_error'] && !$offers($agentY)
    && [$propose($agentY,(string)$agentX['id'])[1],$propose($agentZ,(string)$agentX['id'])[1]]===[mp_cprp_reason_text('replacement_pending'),mp_cprp_reason_text('replacement_started')]
    && !str_contains($reviewPage($agentZ),$failedText($agentZ)) && bd_test_form($reviewPage($agentZ),'replacement_finalize')!==null,'an unclear end blocks as before');
check($reports($agentZ,'installer_exit_nonzero')['state']==='failed' && $offers($agentZ) && str_contains($reviewPage($agentZ),$failedText($agentZ)),'the installer itself says that it failed: now it is over');
$stepZ=$latestStep($agentZ);
check($propose($agentY,(string)$agentX['id'])[0]==='ok' && mp_cprp_state(mp_cprp_events($p,$stepZ['step_id']))==='withdrawn' && $installs($agentY)[0]==='ok'
    && $fetches($agentY)==='https://download.example.test/replacement','back to Y, with a second installation');
$gw['calls']=[];
[$level]=mp_cprp_handle_finalize($p,$agentZ,['id'=>1],$stepZ['step_id'],$transport);
check($level==='err' && $gw['calls']===[],'the withdrawn one is never finished, although its link was delivered');
$arrives($agentY);
[$level,$message]=mp_cprp_handle_finalize($p,$agentY,['id'=>1],$latestStep($agentY)['step_id'],$transport);
$gw['lists']=$usual;
check($level==='ok' && mp_cprp_head($p,(string)$rootX['protection_resource_id'])['current_intent_id']===$latestStep($agentY)['new_intent_id'],'and the protection moves to Y: '.$message);

// 9. A unit with a legacy immediate relationship is never adopted.
[$agentF,$rootF]=$originalUnit(); $agentG=$device();
$legacyIntent=mp_cbp_record_intent($p,$context($agentG),$agentG,['id'=>1],$benefitCustomer,$package,$review(),time());
$p->prepare("INSERT INTO customer_protection_replacements (replacement_id,tenant_id,tenant_key,client_id,customer_id,identity_tenant,member_subject,
    replacement_request_key,original_intent_id,original_request_key,original_allocation_id,original_protection_resource_id,old_physical_binding_id,
    old_physical_binding_revision,old_device_identity_sha256,old_agent_id,old_deployment_id,new_intent_id,new_physical_binding_id,new_physical_binding_revision,
    new_device_identity_sha256,new_agent_id,company_ref,mapping_revision,package_ref,package_facts_hash,confirmation_receipt_ref,requested_by,requester_role,
    scope_sha256,relationship_revision,created_at)
    SELECT ?,o.tenant_id,'8west',o.client_id,o.customer_id,o.identity_tenant,o.member_subject,?,o.intent_id,o.allocation_request_key,o.allocation_id,
    o.protection_resource_id,o.physical_binding_id,o.physical_binding_revision,o.device_identity_sha256,o.agent_id,o.deployment_id,n.intent_id,
    n.physical_binding_id,n.physical_binding_revision,n.device_identity_sha256,n.agent_id,o.company_ref,1,n.package_ref,n.package_facts_hash,
    n.confirmation_receipt_ref,1,'admin',?,1,UTC_TIMESTAMP() FROM customer_benefit_protection_intents o JOIN customer_benefit_protection_intents n
    ON n.intent_id=? WHERE o.intent_id=?")->execute([bin2hex(random_bytes(16)),bin2hex(random_bytes(16)),str_repeat('f',64),$legacyIntent['intent_id'],$rootF['intent_id']]);
$agentH=$device();
[$level]=$propose($agentH,(string)$agentF['id']);
check($level==='err' && $latestStep($agentH)===false && mp_cprp_head($p,(string)$rootF['protection_resource_id'])===null,'a legacy relationship is history, never adopted');

// 10. The immediate replacement path (relationship and job in one step, no current check) no longer exists.
check(!function_exists('mp_cpr_handle_request') && !function_exists('mp_cpr_record') && !function_exists('mp_cpr_original_intent'),
    'the immediate replacement path no longer exists');

// 11. An independent connection: a held ROOT unit makes a proposal wait and write nothing; retained rows cannot change.
[$agentJ,$rootJ]=$originalUnit(); $agentK=$device();
$other->beginTransaction();
$other->prepare('SELECT intent_id FROM customer_benefit_protection_intents WHERE tenant_id=1 AND intent_id=? FOR UPDATE')->execute([$rootJ['intent_id']]);
$p->exec('SET innodb_lock_wait_timeout=1');
[$level]=$propose($agentK,(string)$agentJ['id']);
$p->exec('SET innodb_lock_wait_timeout=50');
$other->rollBack();
check($level==='err' && mp_cprp_head($p,(string)$rootJ['protection_resource_id'])===null,'while another connection holds the root unit the proposal writes no step');
$agentL=$device();
[$level]=$propose($agentL,(string)$agentJ['id']);
check($level==='ok' && (int)mp_cprp_head($p,(string)$rootJ['protection_resource_id'])['head_revision']===1,'after the holder releases it, exactly one step and head revision');
check(denied(fn()=>$other->exec("INSERT INTO customer_protection_replacement_heads (tenant_id,tenant_key,client_id,customer_id,protection_resource_id,head_revision,
    root_intent_id,root_request_key,root_allocation_id,current_intent_id,current_allocation_id,created_at) SELECT tenant_id,tenant_key,client_id,customer_id,
    protection_resource_id,head_revision,root_intent_id,root_request_key,root_allocation_id,current_intent_id,current_allocation_id,created_at
    FROM customer_protection_replacement_heads WHERE protection_resource_id=".$other->quote($rootJ['protection_resource_id']))),
    'a second head at the same revision (a lost compare-and-set) is refused');
foreach(['UPDATE customer_protection_replacement_steps SET requested_by=2','DELETE FROM customer_protection_replacement_steps',
    'UPDATE customer_protection_replacement_heads SET head_revision=head_revision+10','DELETE FROM customer_protection_replacement_heads',
    'UPDATE customer_protection_replacement_step_events SET grant_sha256=NULL','DELETE FROM customer_protection_replacement_step_events'] as $statement) {
    check(denied(fn()=>$other->exec($statement)),'retained replacement facts cannot change: '.$statement);
}
check(denied(fn()=>$other->exec("INSERT INTO customer_protection_replacement_step_events (tenant_id,step_id,event_kind,created_at)
    VALUES (1,".$other->quote($stepD['step_id']).",'job_created',UTC_TIMESTAMP())")),'a job event without its consumed grant is refused by the schema');

// 12. The locked proposal record rechecks replacement admission: switched off after the outer check, no step is written.
[$agentM,$rootM]=$originalUnit(); $agentN=$device(); $ctxN=$context($agentN);
$leafM=mp_cprp_leaf_intent($p,$ctxN,(int)$agentM['id']);
$intentN=mp_cbp_record_intent($p,$ctxN,$agentN,['id'=>1],$benefitCustomer,$package,$review(),time());
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=false;
$refused=denied(fn()=>mp_cprp_record_step($p,$ctxN,$leafM,$intentN,['id'=>1],time()));
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=true;
check($refused && $latestStep($agentN)===false && mp_cprp_head($p,(string)$rootM['protection_resource_id'])===null,
    'replacement admission off before the locked proposal record: no step and no head revision');
$stepN=mp_cprp_record_step($p,$ctxN,$leafM,$intentN,['id'=>1],time());
check($stepN['new_intent_id']===$intentN['intent_id'] && (int)mp_cprp_head($p,(string)$rootM['protection_resource_id'])['head_revision']===1,
    'the same record with replacement admission on writes one step and head revision');

// 13. The proof CHECKs are NULL-total (MySQL accepts a CHECK that is UNKNOWN). Each refusal leaves every other field valid.
$deploymentD=(int)$intentOf($agentD)['deployment_id'];
$grantProof=['current_allocation_revision'=>'2','grant_sha256'=>str_repeat('a',64),'old_evidence_revision'=>'1','old_evidence_sha256'=>str_repeat('b',64),
    'observed_at'=>1700000010,'expires_at'=>1700000040];
$jobProof=$grantProof+['deployment_id'=>$deploymentD];
$completionProof=['allocation_id'=>str_repeat('c',32),'allocation_revision'=>'3','commit_sha256'=>str_repeat('d',64)];
$eventAccepted=static function(string $kind,array $facts)use($other,$stepD):bool {
    $row=['tenant_id'=>1,'step_id'=>$stepD['step_id'],'event_kind'=>$kind]+$facts+['created_at'=>gmdate('Y-m-d H:i:s')];
    $other->beginTransaction();
    try {
        $other->prepare('INSERT INTO customer_protection_replacement_step_events ('.implode(',',array_keys($row)).') VALUES ('
            .implode(',',array_fill(0,count($row),'?')).')')->execute(array_values($row));
        return true;
    } catch(PDOException) { return false; } finally { $other->rollBack(); }
};
check($eventAccepted('proposed',[]) && $eventAccepted('withdrawn',[]) && $eventAccepted('prepared',$grantProof) && $eventAccepted('job_created',$jobProof)
    && $eventAccepted('link_prepared',$jobProof) && $eventAccepted('completed',$completionProof),'every valid proof and non-proof event shape is accepted');
check(!$eventAccepted('completed',[]),'a completed event with all proof missing is refused');
foreach(array_keys($completionProof) as $field) check(!$eventAccepted('completed',[$field=>null]+$completionProof),'a completed event without '.$field.' is refused');
foreach(['prepared'=>$grantProof,'job_created'=>$jobProof,'link_prepared'=>$jobProof] as $kind=>$proof) {
    check(!$eventAccepted($kind,array_intersect_key($proof,['deployment_id'=>true])),'a '.$kind.' event with all grant proof missing is refused');
    foreach(array_keys($grantProof) as $field) check(!$eventAccepted($kind,[$field=>null]+$proof),'a '.$kind.' event with a partial grant (no '.$field.') is refused');
}
check(array_column(mp_cprp_events($p,$stepD['step_id']),'event_kind')===['proposed','prepared','job_created','link_prepared','completed'],'the probes left the history unchanged');

// 13b. The 15 minutes of a recorded replacement are over. Its page says so and lets someone record it again, and that one is installed.
[$agentX]=$originalUnit();$agentY=$device();
$short=$review(5);   // with one second, a slow machine finds it over before it is recorded
[$level]=mp_cprp_handle_propose($p,$context($agentY),$agentY,['id'=>1],$benefitCustomer,$package,$short,(string)$agentX['id']);
$late=$latestStep($agentY);
while(time()<$short['expires'])usleep(100000);
$over=$reviewPage($agentY,1,str_repeat('b',48));
check($level==='ok' && bd_test_form($over,'replacement_install')===null && str_contains($over,e(mp_cprp_reason_text('replacement_expired')))
    && bd_test_button_confirms($over,'replacement_propose','Record replacement') && str_contains($over,'<option value="'.$agentX['id'].'">'),'after 15 minutes the page says why and offers to record it again');
$gw['calls']=[];
[$level,$message]=mp_cprp_handle_install($p,$agentY,['id'=>1],$late['step_id'],$transport);
check([$level,$message,$gw['calls']]===['err',mp_cprp_reason_text('replacement_expired'),[]] && $jobs($agentY)===0,'a page opened before says the same, and nobody is asked: '.$message);
[$level]=$propose($agentY,(string)$agentX['id']);
$again=$latestStep($agentY);
check($level==='ok' && $again['step_id']!==$late['step_id'] && mp_cprp_state(mp_cprp_events($p,$late['step_id']))==='withdrawn'
    && mp_cprp_state(mp_cprp_events($p,$again['step_id']))==='proposed','recorded again on the same computer, it replaces the earlier record');
$sent=bd_test_form($reviewPage($agentY,1,str_repeat('b',48)),'replacement_install')['fields'];
[$level,$message]=mp_cprp_handle_post($p,$agentY,['id'=>1],$sent,null,$transport);
check($sent['step_ref']===$again['step_id'] && $level==='ok' && $jobs($agentY)===1,'and this one is installed: '.$message);

// 13b2. Recorded on Y, then on Z, then it was Y after all: Y's page has the form again, and what it sends is installed there.
[$agentX]=$originalUnit();$agentY=$device();
[$first]=$propose($agentY,(string)$agentX['id']);
$agentZ=$device();
[$level]=$propose($agentZ,(string)$agentX['id']);
$offered=$reviewPage($agentY,1,str_repeat('b',48));
check([$first,$level]===['ok','ok'] && mp_cprp_state(mp_cprp_events($p,$latestStep($agentY)['step_id']))==='withdrawn' && bd_test_form($offered,'replacement_install')===null
    && bd_test_button_confirms($offered,'replacement_propose','Record replacement') && str_contains($offered,'<option value="'.$agentX['id'].'">'),'the computer whose replacement was withdrawn can be recorded again');
$fields=bd_test_form($offered,'replacement_propose')['fields'];
check(mp_cprp_form_valid(['replaces_agent_id'=>(string)$agentX['id']]+$fields,['csrf'=>csrf_token()]) && $fields['package_ref']===$package['package_ref'],'with a complete form of its own');
[$level,$message]=$propose($agentY,(string)$agentX['id']);
check($level==='ok' && mp_cprp_state(mp_cprp_events($p,$latestStep($agentZ)['step_id']))==='withdrawn','which withdraws the other one: '.$message);
$sent=bd_test_form($reviewPage($agentY,1,str_repeat('b',48)),'replacement_install')['fields'];
[$level,$message]=mp_cprp_handle_post($p,$agentY,['id'=>1],$sent,null,$transport);
check($level==='ok' && $jobs($agentY)===1 && $jobs($agentZ)===0,'and only there it is installed: '.$message);
$late=$reviewPage($agentZ,1,str_repeat('b',48));
check(str_contains($late,'This replacement was withdrawn by a newer one.') && !str_contains($late,'record it again') && !str_contains($late,'<option value="'.$agentX['id'].'">'),
    'once that installation started, the other page no longer offers what can only be refused');

// 13c. Recorded for the wrong old computer first, then for the right one: the record made last for this computer counts, whoever still has the earlier page.
[$agentX]=$originalUnit();[$right]=$originalUnit();$agentY=$device();
foreach(['Wrong desk'=>$agentX,'Right desk'=>$right] as $name=>$old) $p->prepare('UPDATE agents SET display_name=? WHERE id=?')->execute([$name,(int)$old['id']]);
[$level]=$propose($agentY,(string)$agentX['id']);
$seen=$reviewPage($agentY,1,str_repeat('b',48));
$early=bd_test_form($seen,'replacement_install')['fields'];
check(str_contains($seen,' replaces Wrong desk. Nothing is installed yet. Next is step 3.') && bd_test_button_confirms($seen,'replacement_propose','Record replacement')
    && str_contains($seen,'<option value="'.(int)$right['id'].'">Right desk</option>'),'whoever recorded it sees which computer it names, and can choose another one there at once');
$corrected=['replaces_agent_id'=>(string)$right['id']]+bd_test_form($seen,'replacement_propose')['fields'];
[$changed]=$propose($agentY,$corrected['replaces_agent_id']);
check(mp_cprp_form_valid($corrected,['csrf'=>csrf_token()]) && str_contains($reviewPage($agentY),' replaces Right desk. Nothing is installed yet. Next is step 3.'),'the form of that page records it');
$gw['calls']=[];
[$refused,$message]=mp_cprp_handle_post($p,$agentY,['id'=>1],$early,null,$transport);
check([$level,$changed,$refused,$message,$gw['calls']]===['ok','ok','err',mp_cprp_reason_text('replacement_not_pending'),[]] && $jobs($agentY)===0,
    'the page from before the change installs nothing, and nobody is asked: '.$message);
$sent=bd_test_form($reviewPage($agentY),'replacement_install')['fields'];
[$refused,$message]=mp_cprp_handle_install($p,$agentY,['id'=>1],$sent['step_ref'],$during(static function()use($propose,$agentY,$agentX):void{$propose($agentY,(string)$agentX['id']);}));
check($refused==='err' && $message===mp_cprp_reason_text('replacement_not_pending') && $jobs($agentY)===0,'nor one that is recorded anew while the Gateway answers');
[$changed]=$propose($agentY,(string)$right['id']);
[$level,$message]=mp_cprp_handle_post($p,$agentY,['id'=>1],bd_test_form($reviewPage($agentY),'replacement_install')['fields'],null,$transport);
check([$changed,$level]===['ok','ok'] && $jobs($agentY)===1 && (int)$latestStep($agentY)['from_agent_id']===(int)$right['id'],'the last one is installed, for the computer it names: '.$message);
$agentZ=$device();
[$level]=$propose($agentZ,(string)$agentX['id']);
check($level==='ok' && bd_test_form($reviewPage($agentZ),'replacement_install')!==null,'the protection nobody moved can still move to another computer');

// 13d. The installation started while a colleague's correction still waited for Bitdefender's lists. The started one keeps this computer's page and its button.
[$agentX]=$originalUnit();[$right,$rootRight]=$originalUnit();$agentY=$device();
[$level]=$propose($agentY,(string)$agentX['id']);
[$began]=mp_cprp_handle_post($p,$agentY,['id'=>1],bd_test_form($reviewPage($agentY),'replacement_install')['fields'],null,$transport);
$begun=$latestStep($agentY);
[$refused,$message]=mp_cprp_handle_propose($p,$context($agentY),$agentY,['id'=>2],$benefitCustomer,$package,$review(),(string)$right['id']);
check([$level,$began,$refused,$message]===['ok','ok','err',mp_cprp_reason_text('replacement_started')] && $latestStep($agentY)['step_id']===$begun['step_id']
    && mp_cprp_head($p,(string)$rootRight['protection_resource_id'])===null,'a started replacement is never covered by another record: '.$message);
check(bd_test_form($reviewPage($agentY,2),'replacement_finalize')['fields']['step_ref']===$begun['step_id'],'and its page still finishes it');

// 14. Staff answered that a Bitdefender record is an old one, and the request was recorded. Whatever that approval rested on must still hold at its start.
$record='ep_'.str_repeat('a',32);
$seen=static fn(array $agent):array=>$benefitCustomer+['evidence'=>bd_match_evidence($p,$agent,$benefitCustomer['binding']['company_ref'],[$record])];
$answer=static function(array $agent,string $decision,int $ago,?string $about=null)use($p,$benefitCustomer,$record):void {
    $p->prepare('REPLACE INTO bitdefender_match_decisions (tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision,decided_by,decided_at) VALUES (1,?,1,?,?,?,1,?)')
        ->execute([$agent['id'],$benefitCustomer['binding']['company_ref'],$about??$record,$decision,gmdate('Y-m-d H:i:s',time()-$ago)]);
};
$startIncluded=static function(array $agent,callable $meanwhile,bool $kept=true)use($p,$context,$package,$review,$customer,$seen):?string {
    $intent=mp_cbp_record_intent($p,$context($agent),$agent,['id'=>1],$seen($agent),$package,$review(),time());
    if(!$kept) $p->prepare('DELETE FROM bitdefender_match_reviews WHERE review_key=?')->execute([$intent['confirmation_receipt_ref']]);
    $meanwhile();
    $start=json_encode(['version'=>1,'action'=>'start','tenant_key'=>'8west','customer_id'=>$customer,'allocation_request_key'=>$intent['allocation_request_key'],
        'allocation_id'=>bin2hex(random_bytes(16)),'protection_resource_id'=>bin2hex(random_bytes(16)),'device_identity_sha256'=>$intent['device_identity_sha256'],
        'request_sha256'=>$intent['request_sha256'],'allocation_revision'=>'2','lease_expires_at'=>time()+120,'intent_revision'=>(string)$intent['intent_revision']],
        JSON_UNESCAPED_SLASHES);
    try { mp_cbp_bridge_dispatch($p,mp_cbp_bridge_request($start),time(),true);return null; }
    catch(MpCbpRefused $e){ return $e->reason; }
};
$agentP=$device();$answer($agentP,'old_record',60);
check($startIncluded($agentP,static fn()=>$answer($agentP,'same_computer',0))==='review_changed' && $jobs($agentP)===0,
    'an answer changed after the included request was recorded: the Gateway\'s start creates no job');
$agentQ=$device();$answer($agentQ,'old_record',60);
check($startIncluded($agentQ,static function():void {})===null && $jobs($agentQ)===1,'an answer given before the included request does not stop it');
// The record that was open when this was approved turns out to be another computer, or this computer got another name.
$agentT=$device();$elsewhere=$device();
check($startIncluded($agentT,static fn()=>$answer($elsewhere,'same_computer',0))==='review_changed' && $jobs($agentT)===0,
    'an answer about another computer changed after the included request was recorded: no job');
$agentU=$device();
check($startIncluded($agentU,static fn()=>$p->exec("UPDATE agents SET hostname='Renamed' WHERE id=".(int)$agentU['id']))==='review_changed' && $jobs($agentU)===0,
    'a computer renamed after the included request was recorded: no job');
$p->exec('UPDATE bitdefender_match_decisions SET decided_at=decided_at-INTERVAL 1 MINUTE');
$agentV=$device();
check($startIncluded($agentV,static function():void {},false)===null && $jobs($agentV)===1,'a request from before the upgrade starts while nobody answers anything');
$agentW=$device();
check($startIncluded($agentW,static fn()=>$answer($elsewhere,'old_record',0),false)==='review_changed' && $jobs($agentW)===0,'and not after any later answer in that company');
[$agentR]=$originalUnit($seen);$agentS=$device();$answer($agentS,'old_record',60);
[$level]=$propose($agentS,(string)$agentR['id'],$seen($agentS));$stepS=$latestStep($agentS);
$starts=static fn():array=>mp_cprp_handle_install($p,$agentS,['id'=>1],$stepS['step_id'],$transport);
foreach(['its own answer'=>[$agentS,'same_computer','old_record'],'an answer about another computer'=>[$elsewhere,'same_computer','old_record']] as $label=>[$who,$changed,$back]) {
    $answer($who,$changed,0);
    $fresh=$reviewPage($agentS,1,str_repeat('b',48));
    check(bd_test_form($fresh,'replacement_install')===null && str_contains($fresh,e(mp_cprp_reason_text('review_changed'))) && bd_test_form($fresh,'replacement_propose')!==null,
        $label.' changed after the replacement was recorded: the page says so and offers to record it again');
    $gw['calls']=[];
    [$refused,$message]=$starts();
    check($level==='ok' && $refused==='err' && $message===mp_cprp_reason_text('review_changed') && $gw['calls']===[] && $jobs($agentS)===0
        && mp_cprp_state(mp_cprp_events($p,$stepS['step_id']))==='proposed','an earlier page: no job, and nobody is asked');
    $answer($who,$back,60);
}
// Without any new answer: this computer has another name now, so the review was about something else. An answer about a record it never saw changes nothing.
$answer($elsewhere,'same_computer',0,'ep_'.str_repeat('b',32));
check(bd_test_form($reviewPage($agentS),'replacement_install')!==null,'an answer about a record this review never saw does not stop it');
$p->exec("UPDATE agents SET hostname='Renamed' WHERE id=".(int)$agentS['id']);
$gw['calls']=[];
[$refused,$message]=$starts();
check([$refused,$message,$gw['calls']]===['err',mp_cprp_reason_text('review_changed'),[]] && $jobs($agentS)===0,'a computer renamed after the replacement was recorded: no job, and nobody is asked');
$p->exec("UPDATE agents SET hostname='Synthetic computer' WHERE id=".(int)$agentS['id']);
[$level]=$starts();
check($level==='ok' && $jobs($agentS)===1,'the same replacement starts while the answers stand');

// 15. The five-minute job confirms an allocation while Bitdefender is still there, so that it can be replaced one day.
[,$rootK]=$originalUnit($seen);
$p->exec("UPDATE bitdefender_deployments SET state='succeeded',link_delivered_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()+INTERVAL 1 SECOND WHERE id=".(int)$rootK['deployment_id']);
$p->exec("UPDATE bitdefender_deployments SET state='succeeded' WHERE id IN (".(int)$newB['deployment_id'].','.(int)$intentOf($agentD)['deployment_id'].')');
$p->exec("UPDATE customer_benefit_protection_intents SET intent_revision=intent_revision+1,updated_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE intent_id IN ("
    .$p->quote($newB['intent_id']).','.$p->quote($intentOf($agentD)['intent_id']).')');
$everything=static fn():array=>[$count('jobs'),$p->query('SELECT id,state,updated_at FROM bitdefender_deployments ORDER BY id')->fetchAll(PDO::FETCH_NUM),$count('customer_protection_replacement_step_events')];
$unchanged=$everything();$gw['calls']=[];$gw['reconcile']=202;
check(bd_worker_confirm_included($p,$transport)===['asked'=>1,'confirmed'=>0] && $gw['calls']===['POST /v1/tenants/8west/customers/'.$customer.'/allocations/'.$rootK['allocation_id'].'/reconcile']
    && $intentRow($rootK['intent_id'])['gateway_outcome']==='pending','one whose installation succeeded is asked about; a computer that took over another one\'s protection never');
$p->exec("UPDATE customer_benefit_protection_intents SET intent_revision=intent_revision+1,updated_at=UTC_TIMESTAMP()-INTERVAL 61 MINUTE WHERE intent_id=".$p->quote($rootK['intent_id']));
$gw['reconcile']=200;
check(bd_worker_confirm_included($p,$transport)===['asked'=>1,'confirmed'=>1] && $intentRow($rootK['intent_id'])['gateway_outcome']==='active'
    && bd_worker_confirm_included($p,$transport)===['asked'=>0,'confirmed'=>0] && $everything()===$unchanged,'confirmed an hour later, once, and no installation was started or changed');
unset($GLOBALS['CONFIG']['customer_protection']);
echo "PASS customer protection replacement prepare MySQL: $pass assertions\n";
