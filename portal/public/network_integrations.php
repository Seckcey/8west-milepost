<?php
/** Administrator-only, client-scoped Network Integrations & Secrets page. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/client_dashboard.php';
require_once __DIR__ . '/../lib/snmp_client_secrets.php';
require_once __DIR__ . '/../lib/snmp_client_presentation.php';
require_once __DIR__ . '/../lib/snmp_health_assignment.php';
require_once __DIR__ . '/../lib/snmp_network_alerts.php';
require_once __DIR__ . '/../lib/snmp_network_rules.php';
require_once __DIR__ . '/../lib/snmp_interfaces.php';
require_once __DIR__ . '/../lib/snmp_lldp_topology.php';
require_once __DIR__ . '/../lib/snmp_topology_presentation.php';
require_once __DIR__ . '/../lib/network_map_store.php';
require_once __DIR__ . '/../lib/network_map_edits_store.php';
require_once __DIR__ . '/../lib/network_map_presentation.php';
require_once __DIR__ . '/../lib/snmp_monitoring_gate_notice.php';
enforce_https();

$rawQuery=array_key_exists('QUERY_STRING',$_SERVER)?(string)$_SERVER['QUERY_STRING']:null;
$clientId=client_dashboard_requested_id($_GET,$rawQuery);
$returnTo=$clientId===null?null:network_integrations_return_path($clientId);
$user=require_admin($returnTo);

function network_integrations_unavailable(array$user):void
{
    http_response_code(404);layout_header('Network integrations unavailable',$user,false);
    echo '<div class="page-head"><h2>Network integrations unavailable</h2><a class="btn-ghost" href="clients.php">Back to clients</a></div>';
    echo '<div class="mp-panel is-info" role="status"><div class="mp-panel-title">This client integration page is not available.</div></div>';
    layout_footer();exit;
}
if($clientId===null)network_integrations_unavailable($user);
$client=client_dashboard_find_client(db(),$clientId);if($client===null)network_integrations_unavailable($user);

$flash=$_SESSION['mp_flash']??null;unset($_SESSION['mp_flash']);
$redirect=static function()use($clientId):never{header('Location: '.network_integrations_return_path($clientId));exit;};

if(($_SERVER['REQUEST_METHOD']??'')==='POST'){
    csrf_check();$action=(string)($_POST['action']??'');$safeAudit='';
    try{
        if($action==='create_credential'){
            $id=snmp_client_credential_create(db(),tenant_require(),$clientId,(int)$user['id'],$_POST);
            $safeAudit="client#$clientId credential#$id";$_SESSION['mp_flash']=['ok','SNMP login saved. Milepost cannot display the password after it is saved.'];
        }elseif($action==='rotate_credential'){
            $id=(int)($_POST['credential_id']??0);
            snmp_client_credential_rotate(db(),tenant_require(),$clientId,$id,(int)$user['id'],$_POST['password']??null,$_POST['password_confirm']??null);
            $safeAudit="client#$clientId credential#$id";$_SESSION['mp_flash']=['ok','Password updated. Test the connection again before using this login.'];
        }elseif($action==='disable_credential'){
            $id=(int)($_POST['credential_id']??0);snmp_client_credential_disable(db(),tenant_require(),$clientId,$id,(int)$user['id']);
            $safeAudit="client#$clientId credential#$id";$_SESSION['mp_flash']=['ok','SNMP login disabled.'];
        }elseif($action==='create_profile'){
            $id=snmp_client_profile_create(db(),tenant_require(),$clientId,(int)$user['id'],$_POST);
            $safeAudit="client#$clientId profile#$id";$_SESSION['mp_flash']=['ok','Device or network saved. Ongoing monitoring is still off.'];
        }elseif($action==='bind_profile'){
            $profileId=(int)($_POST['profile_id']??0);$credentialId=(int)($_POST['credential_id']??0);$agentId=(int)($_POST['agent_id']??0);
            snmp_client_profile_bind(db(),tenant_require(),$clientId,$profileId,$credentialId,$agentId,(int)$user['id']);
            $safeAudit="client#$clientId credential#$credentialId profile#$profileId agent#$agentId";
            $_SESSION['mp_flash']=['ok','Setup saved. Ongoing monitoring is still off.'];
        }elseif($action==='test_credential'){
            $profileId=(int)($_POST['profile_id']??0);$credentialId=(int)($_POST['credential_id']??0);$agentId=(int)($_POST['agent_id']??0);
            $testId=snmp_client_credential_test_queue(db(),tenant_require(),$clientId,$profileId,$credentialId,$agentId,(int)$user['id'],$_POST['target']??null);
            $target=snmp_client_secret_target($_POST['target']??null)??'';$safeAudit="client#$clientId credential#$credentialId profile#$profileId agent#$agentId test#$testId target=$target";
            $_SESSION['mp_flash']=['ok','Connection test started. This may take up to a minute.'];
        }elseif($action==='cancel_test'){
            $testId=(int)($_POST['test_id']??0);snmp_client_credential_test_cancel(db(),tenant_require(),$clientId,$testId,(int)$user['id']);
            $safeAudit="client#$clientId test#$testId";$_SESSION['mp_flash']=['ok','Connection test cancelled.'];
        }elseif($action==='retire_device'){
            $deviceId=(int)($_POST['device_id']??0);
            $result=snmp_network_device_retire(db(),tenant_require(),$clientId,$deviceId);
            $safeAudit="client#$clientId network-device#$deviceId alert_resolved=".($result['alert_resolved']?'1':'0');
            $_SESSION['mp_flash']=['ok',$result['changed']
                ?'Network device retired. Monitoring and availability alerts remain off; history was retained.'
                :'That network device was already retired.'];
        }elseif($action==='save_network_rule'){
            $target=trim((string)($_POST['interface_target']??''));
            if(preg_match('/^([1-9][0-9]*):([1-9][0-9]*)$/D',$target,$targetParts)!==1)
                throw new DomainException('Choose one saved interface.');
            $threshold=trim((string)($_POST['threshold_value']??''));
            $clearThreshold=trim((string)($_POST['clear_threshold_value']??''));
            $input=[
                'device_id'=>(int)$targetParts[1],
                'if_index'=>(int)$targetParts[2],
                'rule_kind'=>(string)($_POST['rule_kind']??''),
                'direction'=>(string)($_POST['direction']??''),
                'severity'=>(string)($_POST['severity']??''),
                'threshold_value'=>$threshold===''?null:$threshold,
                'clear_threshold_value'=>$clearThreshold===''?null:$clearThreshold,
                'sustain_count'=>(int)($_POST['sustain_count']??0),
                'clear_count'=>(int)($_POST['clear_count']??0),
                'is_enabled'=>isset($_POST['is_enabled']),
                'notifications_enabled'=>isset($_POST['notifications_enabled']),
            ];
            if(snmp_network_rule_policy_sanitize($input)===null)
                throw new DomainException('Enter a valid rule. Link-down rules use Any direction and blank thresholds; numeric rules require a lower clear threshold.');
            $saved=snmp_network_rule_policy_save(
                db(),tenant_require(),$clientId,$input,(int)$user['id']
            );
            $safeAudit="client#$clientId network-rule#".(int)$saved['id']
                .' network-device#'.$input['device_id'].' ifIndex='.$input['if_index']
                .' kind='.$input['rule_kind'].' direction='.$input['direction'];
            $_SESSION['mp_flash']=['ok',$saved['created']
                ?'Interface alert rule saved. It remains governed by the default-off global rule gate.'
                :'Interface alert rule updated. Any incompatible active incident was safely closed.'];
        }else throw new DomainException('Unknown action.');
        audit((int)$user['id'],null,'snmp_client_'.$action,$safeAudit);
    }catch(DomainException$e){$_SESSION['mp_flash']=['err',$e->getMessage()];}
    catch(PDOException$e){
        $_SESSION['mp_flash']=['err',(($e->errorInfo[0]??'')==='23000')
            ?'That label, profile, binding, or active test already exists.'
            :'Network setup is not ready, or Milepost could not save this request.'];
    }catch(Throwable$e){$_SESSION['mp_flash']=['err','Milepost could not save this network setup request.'];}
    if(isset($_POST['password'])&&is_string($_POST['password'])&&function_exists('sodium_memzero'))@sodium_memzero($_POST['password']);
    if(isset($_POST['password_confirm'])&&is_string($_POST['password_confirm'])&&function_exists('sodium_memzero'))@sodium_memzero($_POST['password_confirm']);
    $redirect();
}

$schemaReady=true;$healthSchemaReady=true;$data=['credentials'=>[],'profiles'=>[],'sites'=>[],'agents'=>[],'tests'=>[],'receipts'=>[],'devices'=>[],'health_states'=>[],'network_alert_states'=>[],'interface_snapshot'=>['schema_available'=>false,'history_schema_available'=>false,'devices'=>[]],'network_rule_snapshot'=>['schema_available'=>false,'policies'=>[]],'lldp_snapshot'=>['schema_available'=>false,'devices'=>[]]];
try{$data=snmp_client_secret_page_data(db(),tenant_require(),$clientId);}catch(Throwable$e){if(snmp_client_secret_schema_missing($e))$schemaReady=false;else throw$e;}
if($schemaReady){
    try{$data['health_states']=snmp_health_client_states(db(),tenant_require(),$clientId);}
    catch(Throwable$e){if(snmp_client_secret_schema_missing($e))$healthSchemaReady=false;else throw$e;}
}
$data['network_alert_schema_ready']=snmp_network_alerts_schema_available(db());
$data['network_alert_runtime_on']=snmp_network_alerts_enabled();
if($data['network_alert_schema_ready']){
    $data['network_alert_states']=snmp_network_alert_client_states(db(),tenant_require(),$clientId);
}
$data['interface_snapshot']=$schemaReady
    ?snmp_interface_client_snapshot(db(),tenant_require(),$clientId)
    :['schema_available'=>false,'history_schema_available'=>false,'devices'=>[]];
$data['interface_runtime_device_ids']=snmp_interface_client_runtime_device_ids(
    db(),tenant_require(),$clientId
);
$data['network_rule_snapshot']=snmp_network_rule_client_snapshot(
    db(),tenant_require(),$clientId
);
$data['network_rule_runtime_on']=snmp_network_rules_enabled();
$data['lldp_snapshot']=$schemaReady
    ?snmp_lldp_client_snapshot(db(),tenant_require(),$clientId)
    :['schema_available'=>false,'devices'=>[]];
$data['lldp_runtime_device_ids']=snmp_lldp_client_runtime_device_ids(
    db(),tenant_require(),$clientId
);
// The diagram is drawn from the same snapshots this page already read; it makes no further query.
$data['topology']=snmp_topology_build(
    is_array($data['devices']??null)?$data['devices']:[],$data['lldp_snapshot'],$data['interface_snapshot'],
    $data['lldp_runtime_device_ids']
);
// The automatic map: saved, rebuilt first when missing or old. Until its migration is applied it is
// 'unavailable' and the page keeps the SNMP diagram above.
$data+=network_map_card_data(db(),tenant_require(),$clientId);
$data['monitoring_ready']=snmp_health_runtime_ready(null,db());
$data['monitoring_gate_notice']=snmp_monitoring_gate_notice($user,tenant_require(),$clientId);
$csrf=csrf_token();
// The client's crumb and row of tabs lead the page, with Network marked (lib/client_dashboard.php).
$data['client_lead']=client_dashboard_lead($user,$client,'network_integrations.php?id='.$clientId);
layout_header('Network monitoring - '.(string)$client['name'],$user,false);
render_snmp_client_page($client,$clientId,$data,$csrf,$schemaReady,$flash,$healthSchemaReady);
layout_footer();
