<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/auth.php';
require_once __DIR__.'/../lib/bitdefender_workspace_store.php';
require_once __DIR__.'/../lib/bitdefender_provisioning.php';
require_once __DIR__.'/../lib/bitdefender_saved_status.php';
enforce_https(); $user=require_login();
if (($_SERVER['REQUEST_METHOD'] ?? '')!=='POST') {http_response_code(405);exit('POST required');}
csrf_check();
if (($user['role'] ?? '')!=='admin') {http_response_code(403);exit('Administrator access required');}
$tid=tenant_require(); $clientId=(int)($_POST['client_id'] ?? 0); $client=null;
foreach(mp_bd_workspace_clients(db()) as $candidate) if ((int)$candidate['id']===$clientId) $client=$candidate;
if ($client===null || !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)) {http_response_code(404);exit('Client unavailable');}
$raw=cfg('security_gateway',[]); $config=is_array($raw)?mp_bd_provision_config($raw):null;
$slug=bd_deploy_tenant_slug(db(),$tid);
if ($config===null || $slug===null || !mp_security_gateway_tenant_allowed($slug,$config)) {http_response_code(403);exit('Creation is not enabled for this tenant');}
$payload=mp_bd_provision_payload($_POST,$user);
$kind=($_POST['kind'] ?? '')==='company'?'company':'package';
$operation=null; $message='Check the form fields and type the exact confirmation.';
$adoption=null;
if (isset($_POST['review_token'])) {
    $owner=['tenant_id'=>$tid,'tenant_slug'=>$slug,'client_id'=>$clientId,'customer_id'=>$client['suite_customer_id'],'user_id'=>(int)$user['id'],'operation_ref'=>$_POST['operation_ref'] ?? null];
    $adoption=mp_bd_provision_adoption_payload($_SESSION,$_POST,$owner,$user);
    if ($adoption===null) { http_response_code(409); exit('This review is unavailable or expired. Open a fresh package review.'); }
}
// Bitdefender can take a while to answer. The person's other pages must not wait for it.
tenant_bind($tid); session_write_close();
if ($adoption!==null) {
    $result=mp_security_gateway_request($slug,'customer_provision_adopt',$config,null,null,null,$client['suite_customer_id'].'/'.$owner['operation_ref'],$adoption);
    $operation=$result['ok']?mp_bd_provision_operation($result['data']['operation'] ?? null,$client['suite_customer_id']):null;
    $message=$operation!==null?mp_bd_provision_status($operation['state'],$operation['error_code'] ?? ''):
        mp_bd_provision_review_message($result['reason'] ?? null, 'The link could not be confirmed. Check the existing result before opening another review. No package creation or installation was requested.');
} elseif (isset($_POST['operation_ref']) && is_string($_POST['operation_ref']) && preg_match('/^op_[a-f0-9]{32}$/D',$_POST['operation_ref'])===1) {
    $result=mp_security_gateway_request($slug,'customer_provision_reconcile',$config,null,null,null,$client['suite_customer_id'].'/'.$_POST['operation_ref'],
        ['actor'=>['type'=>'milepost_user','id'=>(string)(int)$user['id'],'role'=>'admin'],'correlation_id'=>'mp-recheck-'.bin2hex(random_bytes(12))]);
    $operation=$result['ok']?mp_bd_provision_operation($result['data']['operation'] ?? null,$client['suite_customer_id']):null;
    $message=$operation!==null?mp_bd_provision_status($operation['state'],$operation['error_code'] ?? ''):'The result could not be checked. No new creation was requested.';
} elseif ($payload!==null) {
    $result=mp_bd_provision_create($slug,$client['suite_customer_id'],$kind,$config,$payload);
    $operation=$result['data']['operation'] ?? null;
    $message=$operation!==null?mp_bd_provision_status($operation['state'],$operation['error_code'] ?? ''):(($result['error'] ?? '')==='conflict'?'A company, package, or previous creation already exists with this identity. Review the existing result.':'Creation could not be confirmed. Refresh the operation status before trying the same request again.');
    if ($operation!==null) audit((int)$user['id'],null,'bitdefender_'.$kind.'_create',$operation['operation_ref'].' '.$operation['state']);
}
// A verified company connects its client, so nothing saved for that client counts any more. Otherwise the results stay and are asked again.
$company=($operation['kind'] ?? $kind)==='company';
if ($company && ($operation['state'] ?? '')==='succeeded') mp_bd_saved_forget(db(),$clientId);
else {
    mp_bd_saved_ask_again(db(),$clientId,['creations','packages']);
    if ($company) mp_bd_saved_ask_again(db(),0,['companies']);
}
bd_session_reopen(db(),$user,['admin']);
$_SESSION['bd_provision_notice']=['tenant_id'=>$tid,'client_id'=>$clientId,'ok'=>$operation!==null,'message'=>$message];
header('Location: '.mp_bd_workspace_url('setup',$clientId),true,303);
