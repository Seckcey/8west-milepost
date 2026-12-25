<?php
/** Real MySQL: may Milepost uninstall Bitdefender from a computer? The records come from the same functions that write them in production. */
declare(strict_types=1);
define('WESTY_QUEUE_TEST_BOOTSTRAP',true);
require __DIR__.'/repair_execution_mysql_test.php';
$p->exec("UPDATE tenants SET slug='8west' WHERE id=1");
$p->exec("ALTER TABLE clients ADD name VARCHAR(128) DEFAULT 'Synthetic business',ADD notes TEXT");
$p->exec('ALTER TABLE agents ADD agent_uid CHAR(36),ADD hostname VARCHAR(128) DEFAULT "Synthetic computer",ADD display_name VARCHAR(128) DEFAULT "",ADD enrolled_at DATETIME NULL');
$p->exec('CREATE TABLE managed_customer_identity_bindings (tenant_id INT UNSIGNED,suite_customer_id CHAR(36),identity_tenant_slug VARCHAR(63))');
$p->prepare('INSERT INTO managed_customer_identity_bindings VALUES(1,?,?)')->execute([$customer,'alpha']);
foreach(['2026-10-02_westy_alert_queue','2026-09-11_bitdefender_deployments','2026-10-03_customer_security_orders','2026-09-14_bitdefender_customer_deployments',
    '2026-10-15_customer_benefit_protection','2026-10-19_customer_protection_replacements','2026-10-21_customer_protection_replacement_prepares','2026-12-22_bitdefender_install_recovery'] as $file) {
    mp_test_execute_sql_file($p,mp_test_migration($file.'.sql'));
}
require_once $root.'/lib/bitdefender_uninstall_rules.php';
$GLOBALS['CONFIG']['customer_protection']=['enabled'=>true,'bridge_key'=>str_repeat('ab',32),'replacement_enabled'=>true,
    'gateway'=>['origin'=>'https://gateway.example.test','key_id'=>'milepost-customer-allocations','secret'=>str_repeat('k',40)]];
$GLOBALS['CONFIG']['security_gateway']=[];
$elsewhere='44444444-4444-4444-8444-444444444444';
$p->prepare("INSERT INTO clients (id,tenant_id,suite_customer_id) VALUES (4,1,?),(5,1,'')")->execute([$elsewhere]);

// ---- what production would have written ---------------------------------------------------------
$benefitCustomer=['binding'=>['tenant'=>'8west','customer_id'=>$customer,'company_ref'=>'cmp_'.str_repeat('a',32),'mapping_revision'=>1],'client_id'=>1];
$scope=['tenant_id'=>1,'client_id'=>1,'provider_slug'=>'8west','customer_id'=>$customer,'identity_tenant_slug'=>'alpha','subject'=>'t10u12','session_version'=>'1.1','role'=>'client_owner'];
$package=bd_customer_package(['package_ref'=>'pkg_'.str_repeat('b',32),'name'=>'8 West protection','description'=>'Synthetic package',
    'platform'=>'windows','modules'=>['antimalware'=>'enabled','edr_sensor'=>'disabled','advanced_threat_control'=>'disabled',
        'advanced_anti_exploit'=>'disabled','network_attack_defense'=>'disabled','firewall'=>'disabled','content_control'=>'disabled',
        'device_control'=>'disabled'],'removes_competitors'=>'unknown','warnings'=>[],'observed_at'=>gmdate('c'),'facts_hash'=>str_repeat('c',64)]);
$agentRow=static fn(int $id):array=>$p->query('SELECT * FROM agents WHERE id='.$id)->fetch(PDO::FETCH_ASSOC);
$computer=static function(string $name='Synthetic computer',string $os='Microsoft Windows 11 Pro')use($p):int {
    static $next=100;$id=$next++;
    $p->prepare("INSERT INTO agents (id,tenant_id,client_id,agent_uid,hostname,os_name,capabilities_json,agent_version,last_seen_at,presence,enrolled_at)
        VALUES(?,1,1,?,?,?,'[\"bitdefender_install\"]','1.25.2',UTC_TIMESTAMP(),'online',UTC_TIMESTAMP())")
        ->execute([$id,sprintf('22222222-2222-4222-8222-%012d',$id),$name,$os]);
    return $id;
};
$asks=static function(int $id,?string $sameAs=null)use($p,$scope,$agentRow):void {
    mp_active_tenant_write($p,1,static fn():array=>mp_cbp_record_owner_request($p,$scope,$agentRow($id),$sameAs===null?'new_computer':'same_computer',$sameAs,bin2hex(random_bytes(16)),time()));
};
$review=static fn(int $for=900):array=>['expires'=>time()+$for,'idempotency_key'=>'bdc-'.bin2hex(random_bytes(16)),'correlation_id'=>mp_security_gateway_intent_id('corr')];
$context=static fn(int $id):array=>mp_cbp_context($p,$agentRow($id),$benefitCustomer,static function(array $principal):void {});
$intentRow=static fn(string $id):array=>$p->query('SELECT * FROM customer_benefit_protection_intents WHERE intent_id='.$p->quote($id))->fetch(PDO::FETCH_ASSOC);
/** A request for included protection that has not started. */
$request=static function(int $id,?string $sameAs=null,?array $at=null)use($p,$asks,$context,$agentRow,$benefitCustomer,$package,$review):array {
    $asks($id,$sameAs);
    return mp_cbp_record_intent($p,$context($id),$agentRow($id),['id'=>1],$benefitCustomer,$package,$at??$review(),time());
};
/** What the Gateway answered to whoever asked before the start. */
$answers=static function(array $intent,string $status,?array $allocation=null)use($p,$intentRow):array {
    mp_cbp_record_outcome($p,['disposition'=>'recorded']+$intentRow((string)$intent['intent_id']),['status'=>$status,'allocation'=>$allocation],time());
    return $intentRow((string)$intent['intent_id']);
};
$allocation=static fn():array=>['allocation_id'=>bin2hex(random_bytes(16)),'protection_resource_id'=>bin2hex(random_bytes(16))];
/** The Gateway's typed start: the one job of a request. */
$starts=static function(array $intent)use($p,$customer,$allocation,$intentRow):array {
    mp_cbp_bridge_dispatch($p,mp_cbp_bridge_request(json_encode(['version'=>1,'action'=>'start','tenant_key'=>'8west','customer_id'=>$customer,
        'allocation_request_key'=>$intent['allocation_request_key']]+$allocation()+['device_identity_sha256'=>$intent['device_identity_sha256'],
        'request_sha256'=>$intent['request_sha256'],'allocation_revision'=>'2','lease_expires_at'=>time()+120,'intent_revision'=>(string)$intent['intent_revision']],JSON_UNESCAPED_SLASHES)),time(),true);
    return $intentRow((string)$intent['intent_id']);
};
$deployment=static function(int $id,string $state,string $more='')use($p):void { $p->exec("UPDATE bitdefender_deployments SET state='$state'$more WHERE id=$id"); };
$installed=",link_delivered_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,installer_exit_code=0";
/** A computer that holds a place, installed and confirmed. */
$place=static function(string $name='Synthetic computer')use($computer,$request,$starts,$answers,$deployment,$installed):array {
    $id=$computer($name);
    $intent=$starts($request($id));
    $deployment((int)$intent['deployment_id'],'succeeded',$installed);
    return [$id,$answers($intent,'active')];
};
$records=static function(int $old,int $new,?array $at=null)use($p,$context,$agentRow,$benefitCustomer,$package,$review):array {
    [$level,$message]=mp_cprp_handle_propose($p,$context($new),$agentRow($new),['id'=>1],$benefitCustomer,$package,$at??$review(),(string)$old);
    check($level==='ok','fixture: the replacement is recorded: '.$message);
    return mp_cprp_step($p,(string)mp_cprp_last_recorded($p,$new));
};
/** The locked part of mp_cprp_handle_install, after the Gateway's grant. Returns the installation. */
$installs=static function(array $step)use($p,$intentRow,$customer):int {
    $new=$intentRow((string)$step['new_intent_id']);$now=time();
    $facts=['current_allocation_revision'=>'2','grant_sha256'=>str_repeat('d',64),'old_evidence_revision'=>'1','old_evidence_sha256'=>str_repeat('e',64),'observed_at'=>$now,'expires_at'=>$now+30];
    return mp_active_tenant_write($p,1,static function()use($p,$step,$new,$facts,$now,$customer):int {
        mp_cprp_append($p,$step,'prepared',$facts,1,$now);
        $made=bd_deploy_create($p,(int)$step['new_agent_id'],json_decode((string)$new['package_facts'],true),1,(string)$step['review_reference'],(string)$new['correlation_id'],
            ['binding'=>['tenant'=>'8west','customer_id'=>$customer,'company_ref'=>(string)$new['company_ref'],'mapping_revision'=>1],'client_id'=>1,'reviewed_at'=>(string)$new['created_at']],
            ['intent_id'=>(string)$new['intent_id'],'intent_revision'=>(string)$new['intent_revision'],'allocation_id'=>(string)$step['from_allocation_id'],
                'protection_resource_id'=>(string)$step['protection_resource_id'],'lease_expires_at'=>$now+30]);
        mp_cprp_append($p,$step,'job_created',$facts+['deployment_id'=>(int)$made['deployment_id']],1,$now);
        return (int)$made['deployment_id'];
    });
};
/** The locked part of mp_cprp_handle_finalize. */
$finishes=static function(array $step)use($p,$intentRow):void {
    mp_active_tenant_write($p,1,static function()use($p,$step,$intentRow):void {
        $head=mp_cprp_head($p,(string)$step['protection_resource_id']);$allocation=bin2hex(random_bytes(16));
        mp_cprp_append($p,$step,'completed',['allocation_id'=>$allocation,'allocation_revision'=>'3','commit_sha256'=>str_repeat('f',64)],1,time());
        mp_cprp_head_append($p,$intentRow((string)$step['root_intent_id']),(int)$head['head_revision']+1,(string)$step['new_intent_id'],$allocation,null,(string)$step['step_id'],time());
    });
};
$order=static function(int $id,string $state,array $more=[],int $tenant=1)use($p,$customer,$agentRow):int {
    $paid=$state==='accepted'||isset($more['commercial_root_id']);
    $row=$more+['tenant_id'=>$tenant,'client_id'=>1,'agent_id'=>$id,'customer_id'=>$customer,'identity_tenant_slug'=>'alpha','issuer_subject'=>'t10u12','issuer_session_version'=>'1.1',
        'issuer_role'=>'client_owner','device_identity_sha256'=>hash('sha256',strtolower((string)$agentRow($id)['agent_uid'])),'reference'=>bin2hex(random_bytes(16)),
        'request_hash'=>bin2hex(random_bytes(32)),'state'=>$state,'commercial_reference'=>$paid?bin2hex(random_bytes(16)):null,'commercial_receipt_hash'=>$paid?str_repeat('e',64):null,
        'created_at'=>gmdate('Y-m-d H:i:s'),'expires_at'=>gmdate('Y-m-d H:i:s',time()+300),'accepted_at'=>$paid?gmdate('Y-m-d H:i:s'):null];
    $p->prepare('INSERT INTO customer_security_orders ('.implode(',',array_keys($row)).') VALUES ('.implode(',',array_fill(0,count($row),'?')).')')->execute(array_values($row));
    return (int)$p->lastInsertId();
};
$aliasOf=static fn(int $id):string=>(string)$p->query('SELECT binding_id FROM customer_physical_binding_aliases WHERE agent_id='.$id)->fetchColumn();
/** The same physical computer enrolls again; its owner says so and a request binds it. The earlier enrollment is archived. */
$enrollsAgain=static function(int $old)use($p,$computer,$aliasOf):array {
    $p->exec('UPDATE agents SET is_archived=1 WHERE id='.$old);
    return [$computer('Enrolled again'),$aliasOf($old)];
};

// ---- the questions ------------------------------------------------------------------------------
$moves=['customer_uninstall_moves_enabled'=>true];
$check=static fn(int $id,?array $raw=null):array=>mp_bd_uninstall_check($p,['id'=>$id],$raw??$moves);
$reason=static function(int $id,?array $raw=null)use($check):string {
    $answer=$check($id,$raw);
    check(array_keys($answer)===['ok','reason','place','replacement','doubts'] && $answer['ok']===($answer['reason']==='ok'),'allowed only for the reason ok: '.$answer['reason']);
    return $answer['reason'];
};
$is=static function(string $expected,int $id,string $label,?array $raw=null)use($reason):void { $got=$reason($id,$raw); check($got===$expected,"$label: $expected".($got===$expected?'':", got $got")); };

// 1. Nothing speaks against it.
$plain=$computer();
check($check($plain)===['ok'=>true,'reason'=>'ok','place'=>false,'replacement'=>null,'doubts'=>[]] && $check($plain,[])['ok'],'a computer without a place or an order: allowed, with or without the switch for moves');

// 2. Only a desktop edition of Windows that is known, read fresh. Whatever the caller still remembers does not count.
foreach(['Microsoft Windows Server 2022 Standard'=>'server','Windows Server 2025 Datacenter'=>'server','Windows'=>'edition_unknown',''=>'edition_unknown',
    'macOS 26.1'=>'edition_unknown','Ubuntu 24.04'=>'edition_unknown','Windows 10 Pro'=>'ok'] as $os=>$expected) {
    $is($expected,$computer(os:(string)$os),$os===''?'no edition':(string)$os);
}
$server=$computer(os:'Windows Server 2019');
check(mp_bd_uninstall_check($p,['id'=>$server,'os_name'=>'Windows 11'],$moves)['reason']==='server','the edition is read again');
$gone=$computer();$p->exec('UPDATE agents SET is_archived=1 WHERE id='.$gone);
$foreign=$computer();$p->exec('UPDATE agents SET tenant_id=2 WHERE id='.$foreign);
foreach(['archived'=>$gone,'of another tenant'=>$foreign,'unknown'=>99999,'no id'=>0] as $which=>$id) check(denied(fn()=>$check($id)),"a computer that is $which is never permission");

// 3. An installation: every state that still holds the computer, and one that nothing proves over.
$ordinary=static function(int $id,string $state,string $more='')use($p,$package,$review,$deployment):int {
    $asked=$review();
    $p->prepare("INSERT INTO bitdefender_deployments (tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash) VALUES (1,?,?,?,'canceled',?,?,1,?)")
        ->execute([$id,$package['package_ref'],$package['name'],$asked['correlation_id'],$asked['idempotency_key'],bin2hex(random_bytes(32))]);
    $made=(int)$p->lastInsertId();$deployment($made,$state,$more);return $made;
};
$busy=$computer();$made=$ordinary($busy,'requested');
foreach(array_diff(bd_deploy_states(),bd_deploy_terminal_states()) as $state) { $deployment($made,$state);$is('installing',$busy,"an installation that is $state"); }
$deployment($made,'succeeded',$installed);$is('ok',$busy,'an installation that succeeded');
$ordinary($busy,'failed');$is('ok',$busy,'one that failed before its link left');
$unproven=$computer();$made=$ordinary($unproven,'unknown',",link_delivered_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR");
$is('installing',$unproven,'one whose link left and that nothing proves over');
$ordinary($unproven,'succeeded',$installed);$is('ok',$unproven,'until Bitdefender settled a later one');
$deployment($made,'canceled',",link_delivered_at=UTC_TIMESTAMP()-INTERVAL 5 MINUTE");
$is('installing',$unproven,'but not while the earlier installer could still be running');

// 4. A paid order: its installation first, then the order itself, for good.
$paying=$computer();$paid=$order($paying,'accepted');
$p->prepare("INSERT INTO customer_security_installations(tenant_id,order_id,agent_id,package_ref,package_facts_hash,ticket_hash,state,created_at,updated_at)
    VALUES(1,?,?,?,REPEAT('a',64),REPEAT('b',64),'queued',UTC_TIMESTAMP(),UTC_TIMESTAMP())")->execute([$paid,$paying,$package['package_ref']]);
$is('installing',$paying,'a paid installation that is open');
$p->exec("UPDATE customer_security_installations SET state='refused' WHERE agent_id=$paying");
$is('paid_order',$paying,'an accepted order');
$accepting=$computer();$order($accepting,'accepting');$is('paid_order',$accepting,'an order that is being accepted');
foreach(['planning','review','needs_review'] as $state) { $id=$computer();$order($id,$state);$is('ok',$id,"an order nobody accepted: $state"); }
// Another setup of the same paid order replaces the first one and can end in review. The client still pays.
$again=$computer();$first=$order($again,'accepted');$second=$order($again,'accepting',['commercial_root_id'=>$first,'predecessor_id'=>$first]);
$p->exec("UPDATE customer_security_orders SET superseded_by_id=$second WHERE id=$first");
$is('paid_order',$again,'a new setup of a paid order');
$p->exec("UPDATE customer_security_orders SET state='needs_review' WHERE id=$second");
$is('paid_order',$again,'and one that ended in review');
// The order names an earlier enrollment of the same physical computer.
$before=$computer();$request($before,null,$review());
$p->exec("UPDATE customer_benefit_protection_intents SET gateway_outcome='refused',intent_revision=intent_revision+1 WHERE agent_id=$before");
[$now,$binding]=$enrollsAgain($before);
$request($now,$binding);
$p->exec("UPDATE customer_benefit_protection_intents SET gateway_outcome='refused',intent_revision=intent_revision+1 WHERE agent_id=$now");
$is('ok',$now,'enrolled again, without an order');
$order($before,'accepted');
$is('paid_order',$now,'an order on an earlier enrollment of the same physical computer');

// Enrolled again, and nobody asked for anything since: only the record at Bitdefender ties the two together.
$underRecord=static function(int $old,string $how)use($p):string {
    $ref='ep_'.bin2hex(random_bytes(16));
    if($how==='installation') $p->exec("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,endpoint_ref,created_at,updated_at)
        VALUES(1,$old,'pkg_x','x','succeeded','".bin2hex(random_bytes(8))."','".bin2hex(random_bytes(8))."',1,'".bin2hex(random_bytes(32))."','$ref',UTC_TIMESTAMP(),UTC_TIMESTAMP())");
    else $p->exec("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,$old,1,'cmp_x','$ref','same_computer')");
    $p->exec("UPDATE agents SET is_archived=1 WHERE id=$old");
    return $ref;
};
$with=static fn(int $id,?string $ref):string=>mp_bd_uninstall_check($p,['id'=>$id],$moves,$ref)['reason'];
foreach(['installation','answer'] as $how) {
    $old=$computer();$order($old,'accepted');$ref=$underRecord($old,$how);$now=$computer();
    check($with($now,$ref)==='paid_order',"a paid order of an earlier enrollment with the same record, by its $how");
    check($with($now,'ep_'.str_repeat('0',32))==='ok','not with another record');
    [$old]=$place();$ref=$underRecord($old,$how);$now=$computer();
    check($with($now,$ref)==='place_unclear',"an included place of an earlier enrollment with the same record, by its $how");
    $old=$computer();$ref=$underRecord($old,$how);
    check($with($computer(),$ref)==='ok',"an earlier enrollment that had neither, by its $how");
}

// Bitdefender was installed again since, which made another record. Both are written down for the new enrollment.
$answered=static function(int $id,string $ref,string $decision)use($p):void { $p->exec("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,$id,1,'cmp_x','$ref','$decision')"); };
$doubts=static fn(int $id,?string $ref=null):array=>mp_bd_uninstall_check($p,['id'=>$id],$moves,$ref)['doubts'];
foreach(['paid_order','place_unclear'] as $reason) {
    if($reason==='paid_order') { $old=$computer();$order($old,'accepted'); } else [$old]=$place();
    $first=$underRecord($old,'answer');$now=$computer();$second='ep_'.bin2hex(random_bytes(16));
    $answered($now,$first,'same_computer');$answered($now,$second,'same_computer');
    check($with($now,$second)===$reason,"$reason: found by the earlier record");
    check($with($now,null)===$reason,'and without a current one');
    $p->exec("UPDATE agents SET is_archived=1 WHERE id=$now");
    $third=$computer();$answered($third,$second,'same_computer');
    check($with($third,$second)===$reason,'also when it enrolled once more since');
}
// Another computer with the same name: staff said that its record is an old one, and linked the right one. Nothing of it is this computer's.
// It may still be the same computer, so whoever uninstalls reads about it.
foreach([true,false] as $paid) {
    if($paid) { $old=$computer('Reception');$order($old,'accepted'); } else [$old]=$place('Reception');
    $first=$underRecord($old,$paid?'installation':'answer');$now=$computer('Reception');$second='ep_'.bin2hex(random_bytes(16));
    $answered($now,$first,'old_record');$answered($now,$second,'same_computer');
    check($with($now,$second)==='ok','a rejected record brings no order and no place with it');
    check($doubts($now,$second)===[['agent_id'=>$old,'name'=>'Reception','paid'=>$paid]],'but it is named');
    foreach([$now,$old] as $moved) {
        $p->exec("UPDATE agents SET client_id=4 WHERE id=$moved");
        check($doubts($now,$second)===[],'not after one of the two went to another client');
        $p->exec("UPDATE agents SET client_id=1 WHERE id=$moved");
    }
    // The order or place belongs to an enrollment before that one, and only confirmed records tie those two together.
    $between=$computer('Reception');$middle='ep_'.bin2hex(random_bytes(16));
    $answered($between,$first,'same_computer');$answered($between,$middle,'same_computer');
    $p->exec("UPDATE agents SET is_archived=1 WHERE id=$between");
    $last=$computer('Reception');$newest='ep_'.bin2hex(random_bytes(16));
    $answered($last,$middle,'old_record');$answered($last,$newest,'same_computer');
    check($with($last,$newest)==='ok' && $doubts($last,$newest)===[['agent_id'=>$between,'name'=>'Reception','paid'=>$paid]],'one enrollment further back it is still named, once');
    $p->exec("UPDATE agents SET client_id=4 WHERE id=$old");
    check($doubts($last,$newest)===[],'but not what an enrollment has that is another client\'s by now');
    $p->exec("UPDATE agents SET client_id=1 WHERE id=$old");
}
// The computer with the order or place went to another client itself, and was replaced there. What it had stayed with the first client.
foreach([true,false] as $paid) {
    if($paid) { $old=$computer();$order($old,'accepted'); } else [$old]=$place();
    $record=$underRecord($old,'answer');$now=$computer();$current='ep_'.bin2hex(random_bytes(16));
    $answered($now,$record,'old_record');$answered($now,$current,'same_computer');
    check(array_column($doubts($now,$current),'agent_id')===[$old],'with the first client the warning names it');
    $p->exec("UPDATE agents SET client_id=4 WHERE id IN ($old,$now)");$p->exec("UPDATE bitdefender_match_decisions SET client_id=4 WHERE agent_id IN ($old,$now)");
    check($with($now,$current)==='ok' && $doubts($now,$current)===[],'with the other client nothing is said about it');
}
// The same computer enrolled twice, as its owner confirmed. The newer enrollment went to another client; the order or place stayed with the first one.
foreach([true,false] as $paid) {
    if($paid) $request($old=$computer()); else [$old]=$place();
    [$again,$binding]=$enrollsAgain($old);$request($again,$binding);
    $p->exec("UPDATE customer_benefit_protection_intents SET gateway_outcome='refused',intent_revision=intent_revision+1 WHERE agent_id=$again".($paid?" OR agent_id=$old":''));
    if($paid) $order($old,'accepted');
    $record=$underRecord($again,'answer');$now=$computer();$current='ep_'.bin2hex(random_bytes(16));
    $answered($now,$record,'old_record');$answered($now,$current,'same_computer');
    check($doubts($now,$current)===[['agent_id'=>$again,'name'=>'Enrolled again','paid'=>$paid]],'the client of the order or place: the warning finds it by the physical computer');
    $p->exec("UPDATE agents SET client_id=4 WHERE id IN ($again,$now)");$p->exec("UPDATE bitdefender_match_decisions SET client_id=4 WHERE agent_id IN ($again,$now)");
    check($with($now,$current)==='ok' && $doubts($now,$current)===[],'another client: nothing is said about what the first one has');
    $p->exec("UPDATE bitdefender_match_decisions SET decision='same_computer' WHERE agent_id=$now AND endpoint_ref='$record'");
    check($with($now,$current)===($paid?'paid_order':'place_unclear'),'but once it is known to be the same computer, it still stands in the way of an uninstall');
}
$old=$computer();$first=$underRecord($old,'answer');$now=$computer();$answered($now,$first,'old_record');
check($with($now,null)==='ok' && $doubts($now)===[],'a rejected record of a computer that had neither says nothing');
// What another computer's staff called old is not that computer's.
$old=$computer();$order($old,'accepted');$ref='ep_'.bin2hex(random_bytes(16));$answered($old,$ref,'old_record');$now=$computer();$answered($now,$ref,'same_computer');
check($with($now,$ref)==='ok','a record that is not the paid computer');

// 5. A request for included protection that has not started is no place yet, but it may become one.
$asked=$computer();$asks($asked);$is('ok',$asked,'the client only asked for it');
$intent=$request($computer());$id=(int)$intent['agent_id'];
$is('place_unclear',$id,'a request recorded and pending');
$answers($intent,'unknown');$is('place_unclear',$id,'a request with an unknown outcome');
$answers($intent,'refused');$is('ok',$id,'a request that was refused');
$answers($intent,'conflict');$is('place_unclear',$id,'a request that conflicts with one Milepost does not know');
$answers($intent,'shared',$allocation());$is('place_unclear',$id,'a place at the Gateway without a record of its installation here');
$short=$review(2);$intent=$request($computer(),null,$short);$id=(int)$intent['agent_id'];
$is('place_unclear',$id,'a request inside its review');
while(time()<=$short['expires'])usleep(200000);
$is('ok',$id,'after its review nothing can start any more');
$intent=$request($computer());$p->exec("UPDATE customer_benefit_protection_intents SET disposition='start_closed',intent_revision=intent_revision+1 WHERE intent_id=".$p->quote($intent['intent_id']));
$is('ok',(int)$intent['agent_id'],'a request that was closed before its start');

// 6. A place: first the Gateway confirms it. Then only the move matters.
$id=$computer('Old desk');$intent=$starts($request($id));
$is('installing',$id,'a place whose installation runs');
$deployment((int)$intent['deployment_id'],'succeeded',$installed);
$is('place_not_confirmed',$id,'a place whose confirmation is pending');
foreach(['started','unknown','refused'] as $status) { $answers($intent,$status);$is('place_not_confirmed',$id,"a place that is $status"); }
$is('place_not_confirmed',$id,'and that comes before the switch',[]);
$answers($intent,'active');
$oldDesk=$id;$oldIntent=$intentRow((string)$intent['intent_id']);
check($check($oldDesk)===['ok'=>false,'reason'=>'replacement_first','place'=>true,'replacement'=>null,'doubts'=>[]],'a confirmed place without a recorded replacement');
// Without the second switch Milepost never uninstalls where a place is, recorded replacement or not.
$off=[[],['customer_uninstall_enabled'=>true],['customer_uninstall_moves_enabled'=>1],['customer_uninstall_moves_enabled'=>'true'],['customer_uninstall_moves_enabled'=>false]];
foreach($off as $raw) $is('place_by_hand',$oldDesk,'a place, with '.json_encode($raw),$raw);

// 7. A recorded replacement allows it, until its installation starts.
$newDesk=$computer('New <desk>');$asks($newDesk);
$step=$records($oldDesk,$newDesk);
$recorded=static fn(string $state)=>['agent_id'=>$newDesk,'name'=>'New <desk>','state'=>$state];
check($check($oldDesk)===['ok'=>true,'reason'=>'ok','place'=>true,'replacement'=>$recorded('proposed'),'doubts'=>[]],'a recorded replacement: allowed, and it names the new computer');
foreach($off as $raw) check($check($oldDesk,$raw)===['ok'=>false,'reason'=>'place_by_hand','place'=>true,'replacement'=>null,'doubts'=>[]],'recorded, with '.json_encode($raw).': by hand');
$is('replacement_target',$newDesk,'the new computer of a recorded replacement');
$is('replacement_target',$newDesk,'whatever the switch for moves says',[]);
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=false;
$is('replacement_first',$oldDesk,'replacements are switched off, so the place could not move');
$GLOBALS['CONFIG']['customer_protection']['replacement_enabled']=true;
foreach(['is archived'=>'is_archived=1','belongs to another client'=>'client_id=4'] as $which=>$change) {
    $p->exec("UPDATE agents SET $change WHERE id=$newDesk");
    $is('replacement_first',$oldDesk,"the new computer $which");
    $p->exec("UPDATE agents SET is_archived=0,client_id=1 WHERE id=$newDesk");
}
$p->exec("UPDATE agents SET display_name='Reception' WHERE id=$newDesk");
check($check($oldDesk)['replacement']['name']==='Reception','the name people gave it');
$p->exec("UPDATE agents SET display_name='' WHERE id=$newDesk");
$made=$installs($step);
check($check($oldDesk)===['ok'=>false,'reason'=>'installing','place'=>true,'replacement'=>$recorded('job_created'),'doubts'=>[]],'its installation is under way: not any more');
$is('installing',$newDesk,'and the new computer installs');
$p->exec("UPDATE agents SET is_archived=1 WHERE id=$newDesk");
check($check($oldDesk)===['ok'=>false,'reason'=>'installing','place'=>true,'replacement'=>array_replace($recorded('job_created'),['name'=>'']),'doubts'=>[]],'also when its computer is not known any more');
$p->exec("UPDATE agents SET is_archived=0 WHERE id=$newDesk");
$deployment($made,'failed');
check($check($oldDesk)===['ok'=>true,'reason'=>'ok','place'=>true,'replacement'=>$recorded('failed'),'doubts'=>[]],'the installation failed for certain: allowed again');
$is('ok',$newDesk,'and the new computer has no place');
$step=$records($oldDesk,$newDesk);$is('ok',$oldDesk,'recorded again');
$made=$installs($step);$deployment($made,'succeeded',$installed);
$is('installing',$oldDesk,'installed there, but not finished');
$is('replacement_target',$newDesk,'the new computer until it is finished');

// 8. Finished: the place is with the new computer. The move confirmed it, although the Gateway is never asked about that request.
$finishes($step);
check($check($oldDesk)===['ok'=>true,'reason'=>'ok','place'=>false,'replacement'=>null,'doubts'=>[]],'the old computer has no place any more');
check($intentRow((string)$step['new_intent_id'])['gateway_outcome']==='pending','fixture: the request of the new computer stays pending');
$is('replacement_first',$newDesk,'the new computer has it, confirmed by the move');
$is('place_by_hand',$newDesk,'and by hand without the switch',[]);
$third=$computer('Third desk');$asks($third);$short=$review(3);$records($newDesk,$third,$short);
$is('ok',$newDesk,'and it can move on');
$is('replacement_target',$third,'to the next one');

// 9. The 15 minutes. The old computer may need longer to uninstall; the new one is free again.
while(time()<=$short['expires'])usleep(200000);
$is('ok',$newDesk,'a record that ran out still says which computer takes the place');
$is('ok',$third,'but nothing can be installed with it');

// 10. A record that was replaced by a newer one does not count.
[$wrong]=$place('Wrong desk');[$right]=$place('Right desk');
$fourth=$computer('Fourth desk');$asks($fourth);
$records($wrong,$fourth);$is('ok',$wrong,'recorded by mistake');
$records($right,$fourth);
$is('ok',$right,'the corrected old computer');
$is('replacement_first',$wrong,'the one recorded by mistake is not replaced any more');
$fifth=$computer('Fifth desk');$asks($fifth);
$records($right,$fifth);
$is('ok',$fourth,'its replacement was withdrawn by another one');
check($check($right)['replacement']['agent_id']===$fifth,'the newest record names the new computer');

// Its client bought Secure Plus for the new computer meanwhile.
[$old]=$place();$new=$computer('Paid desk');$asks($new);$records($old,$new);$is('ok',$old,'recorded');
$order($new,'accepted');$is('replacement_protected',$old,'the new computer has a paid order since');

// Someone installed Bitdefender on the new computer in another way.
foreach(['installation','answer'] as $how) {
    [$old]=$place();$new=$computer('Sixth desk');$asks($new);$records($old,$new);
    $is('ok',$old,'recorded');
    $underRecord($new,$how);
    $p->exec("UPDATE agents SET is_archived=0 WHERE id=$new");
    foreach(['bitdefender_deployments'=>'created_at','bitdefender_match_decisions'=>'decided_at'] as $table=>$at) $p->exec("UPDATE $table SET $at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE agent_id=$new");
    $is('ok',$old,"an earlier $how is no obstacle");
    foreach(['bitdefender_deployments'=>'created_at','bitdefender_match_decisions'=>'decided_at'] as $table=>$at) $p->exec("UPDATE $table SET $at=UTC_TIMESTAMP()+INTERVAL 1 MINUTE WHERE agent_id=$new");
    $is('replacement_protected',$old,"the new computer has Bitdefender since, by its $how");
}

// It is being installed there in another way, and waits for a restart.
[$old]=$place();$new=$computer('Seventh desk');$asks($new);$records($old,$new);$is('ok',$old,'recorded');
$p->exec("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,created_at,updated_at)
    VALUES(1,$new,'pkg_x','x','reboot_required','".bin2hex(random_bytes(8))."','".bin2hex(random_bytes(8))."',1,'".bin2hex(random_bytes(32))."',UTC_TIMESTAMP(),UTC_TIMESTAMP())");
$is('replacement_protected',$old,'another installation on the new computer has not ended');

// 11. A place that Milepost cannot move is never "none".
foreach(['of an earlier client'=>4,'of a client without an account'=>5] as $which=>$client) {
    [$id]=$place();$p->exec("UPDATE agents SET client_id=$client WHERE id=$id");
    $is('place_unclear',$id,"a place $which");
}
[$before,$intent]=$place();[$now,$binding]=$enrollsAgain($before);
$again=$request($now,$binding);$answers($again,'refused');
$is('place_unclear',$now,'a place of an earlier enrollment, whatever became of the request of this one');
$answers($again,'shared',$intent);
$is('place_unclear',$now,'a place of an earlier enrollment of the same physical computer');
$p->exec("UPDATE agents SET is_archived=0 WHERE id=$before");
$is('place_unclear',$before,'and the earlier enrollment itself');
[$two,$intent]=$place();
$second=$request($two);$is('place_unclear',$two,'a place, and another request that may still start');
$answers($second,'shared',$intent);
$is('replacement_first',$two,'a repeated request that the Gateway answered with the same place');
$third=$request($two);$answers($third,'conflict');$is('replacement_first',$two,'or refused beside it');
$fourthRequest=$starts($request($two));$deployment((int)$fourthRequest['deployment_id'],'succeeded',$installed);$answers($fourthRequest,'active');
$is('place_unclear',$two,'two places on one computer');

// 12. Rows of another tenant say nothing about this computer.
$p->exec("INSERT INTO clients (id,tenant_id,suite_customer_id) VALUES (9,2,'55555555-5555-4555-8555-555555555555')");
[$source,$intent]=$place();
$quiet=$computer();
$order($quiet,'accepted',['client_id'=>9],2);
$p->exec("INSERT INTO bitdefender_deployments (tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash)
    VALUES (2,$quiet,'{$package['package_ref']}','Other','installing','corr-other-tenant','bdc-other-tenant-key',1,REPEAT('9',64))");
foreach(["'recorded','pending',NULL,NULL"=>'pending',"'job_created','active',deployment_id,job_id"=>'active'] as $values=>$which) {
    $p->exec("INSERT INTO customer_benefit_protection_intents (intent_id,tenant_id,tenant_key,client_id,customer_id,identity_tenant,member_subject,allocation_request_key,request_sha256,
            physical_binding_id,physical_binding_revision,device_identity_sha256,agent_id,requested_by,requester_role,company_ref,mapping_revision,package_ref,package_facts_hash,package_facts,
            review_expires_at,confirmation_receipt_ref,correlation_id,owner_request_id,allocation_id,protection_resource_id,intent_revision,created_at,updated_at,disposition,gateway_outcome,deployment_id,job_id)
        SELECT MD5(RAND()),2,tenant_key,9,customer_id,identity_tenant,member_subject,MD5(RAND()),request_sha256,physical_binding_id,physical_binding_revision,device_identity_sha256,$quiet,
            requested_by,requester_role,company_ref,mapping_revision,package_ref,package_facts_hash,package_facts,review_expires_at,CONCAT('bdc-',MD5(RAND())),correlation_id,owner_request_id,
            allocation_id,protection_resource_id,1,created_at,updated_at,$values FROM customer_benefit_protection_intents WHERE intent_id=".$p->quote($intent['intent_id']));
}
check((int)$p->query("SELECT COUNT(*) FROM customer_benefit_protection_intents WHERE tenant_id=2 AND agent_id=$quiet")->fetchColumn()===2,'fixture: another tenant has rows with the same computer number');
check($check($quiet)===['ok'=>true,'reason'=>'ok','place'=>false,'replacement'=>null,'doubts'=>[]],'and they change nothing');

// 13. Asking writes nothing and takes no lock.
$tables=['jobs','bitdefender_deployments','customer_benefit_protection_intents','customer_protection_replacement_steps','customer_protection_replacement_step_events','customer_protection_replacement_heads','customer_security_orders','audit_log'];
$sums=static fn():array=>$p->query('CHECKSUM TABLE '.implode(',',$tables))->fetchAll(PDO::FETCH_KEY_PAIR);
$unchanged=$sums();
$other->beginTransaction();
foreach(["SELECT * FROM agents WHERE id=$right FOR UPDATE","SELECT * FROM customer_benefit_protection_intents WHERE agent_id=$right FOR UPDATE",'SELECT * FROM tenants WHERE id=1 FOR UPDATE'] as $lock) $other->query($lock)->fetchAll();
$is('ok',$right,'while someone else holds the computer');
$other->rollBack();
check($sums()===$unchanged && !$p->inTransaction(),'nothing was written');

// 14. A portal without these tables has no places and no orders. Any other database error is no answer at all.
$child=static function(int $id)use($root,$moves):string {
    $code='require '.var_export($root.'/lib/bitdefender_uninstall_rules.php',true).';tenant_bind(1);$GLOBALS["CONFIG"]["customer_protection"]='.var_export($GLOBALS['CONFIG']['customer_protection'],true)
        .';try{echo mp_bd_uninstall_check(db(),["id"=>'.$id.'],'.var_export($moves,true).')["reason"];}catch(Throwable $e){echo get_class($e);}';
    $run=proc_open([PHP_BINARY,'-r',$code],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
    $said=stream_get_contents($pipes[1]);proc_close($run);return trim((string)$said);
};
$without=static function(array $hidden,callable $ask)use($p):void {
    foreach($hidden as $table)$p->exec("RENAME TABLE $table TO hidden_$table");
    try { $ask(); } finally { foreach(array_reverse($hidden) as $table)$p->exec("RENAME TABLE hidden_$table TO $table"); }
};
check([$child($right),$child($paying)]===['ok','paid_order'],'a process of its own gives the same answers');
$without(['customer_security_installations','customer_security_orders'],static fn()=>check([$child($paying),$child($wrong)]===['ok','replacement_first'],'no paid orders here'));
$without(['customer_benefit_protection_intents'],static fn()=>check([$child($wrong),$child($paying)]===['ok','paid_order'],'no included protection here'));
$without(['customer_protection_replacement_step_events'],static fn()=>check($child($right)==='replacement_first','no replacements here: a place stays a place'));
$without(['customer_physical_binding_aliases'],static fn()=>check($child($plain)==='PDOException','a database error is thrown, never read as none'));

// 15. Every reason has its own sentence with a next step, and an unknown one never reads as permission.
$reasons=['server','edition_unknown','installing','paid_order','replacement_target','place_not_confirmed','place_unclear','place_by_hand','replacement_first','replacement_protected','ok'];
$texts=array_map(static fn(string $reason):string=>mp_bd_uninstall_reason_text($reason),$reasons);
check(count(array_unique($texts))===count($reasons) && !in_array(mp_bd_uninstall_reason_text('something_new'),$texts,true) && str_starts_with(mp_bd_uninstall_reason_text('something_new'),"Milepost can't uninstall"),'a sentence each, and one for anything else');
foreach([...$texts,mp_bd_uninstall_reason_text('installing','B'),mp_bd_uninstall_reason_text('ok','B')] as $text) {
    check(preg_match('/ - |\x{2013}|\x{2014}|_/u',$text)===0 && str_ends_with($text,'.'),'plain words: '.$text);
}
foreach($reasons as $i=>$reason) check($reason==='ok' || preg_match('/\b(Ask|ask|Keep|Wait|wait|Finish|Open|First|Remove|Record)\b/',$texts[$i])===1,"$reason says what to do next");
$text=mp_bd_uninstall_reason_text('paid_order');
check(str_contains($text,'may go on paying') && str_contains($text,"can't end the order") && str_contains($text,'Ask 8 West before you remove'),'a paid order: who pays, what Milepost cannot do, and whom to ask');
$text=mp_bd_uninstall_reason_text('place_by_hand');
check(str_contains($text,'Remove Bitdefender on the computer itself.') && str_contains($text,'record of this one'),'by hand: where, and why');
check(str_contains(mp_bd_uninstall_reason_text('installing','New <desk>'),'New <desk>') && str_contains(mp_bd_uninstall_reason_text('installing',''),'another computer') && str_contains(mp_bd_uninstall_reason_text('installing'),'on this computer'),
    'which computer the installation is on');
check(str_contains(mp_bd_uninstall_reason_text('ok','New <desk>'),'New <desk>') && str_contains(mp_bd_uninstall_reason_text('ok','New <desk>'),'only when you press Finish replacement'),'and that the uninstall moves nothing');
unset($GLOBALS['CONFIG']['customer_protection']);
echo "PASS Bitdefender uninstall rules MySQL: $pass assertions\n";
