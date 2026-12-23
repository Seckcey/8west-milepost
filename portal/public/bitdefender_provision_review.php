<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/render.php';
require_once __DIR__.'/../lib/bitdefender_workspace_store.php';
require_once __DIR__.'/../lib/bitdefender_provisioning.php';
enforce_https(); $user=require_login();
if (($_SERVER['REQUEST_METHOD'] ?? '')!=='GET') { header('Allow: GET'); http_response_code(405); exit('GET required'); }
if (($user['role'] ?? '')!=='admin') { http_response_code(403); exit('Administrator access required'); }
header('Cache-Control: no-store, private');
$tid=tenant_require();
$clientText=$_GET['client_id'] ?? null; $ref=$_GET['operation_ref'] ?? null;
if (!is_string($clientText) || preg_match('/^[1-9][0-9]{0,9}$/D',$clientText)!==1 || !is_string($ref) || preg_match('/^op_[a-f0-9]{32}$/D',$ref)!==1) { http_response_code(404); exit('Review unavailable'); }
$clientId=(int)$clientText; $client=null;
foreach (mp_bd_workspace_clients(db()) as $candidate) if ((int)$candidate['id']===$clientId) $client=$candidate;
if ($client===null || !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)) { http_response_code(404); exit('Client unavailable'); }
$raw=cfg('security_gateway',[]); $config=is_array($raw)?mp_bd_provision_config($raw):null;
$slug=bd_deploy_tenant_slug(db(),$tid);
if ($config===null || $slug===null || !mp_security_gateway_tenant_allowed($slug,$config)) { http_response_code(403); exit('Package recovery is unavailable'); }
// Bitdefender can take a while to answer. The person's other pages must not wait for it.
tenant_bind($tid); session_write_close();
$result=mp_security_gateway_request($slug,'customer_provision_review',$config,null,null,null,$client['suite_customer_id'].'/'.$ref,
    ['actor'=>['type'=>'milepost_user','id'=>(string)(int)$user['id'],'role'=>'admin'],'correlation_id'=>'mp-review-'.bin2hex(random_bytes(12))]);
$review=$result['ok']?mp_bd_provision_review($result['data']['review'] ?? null,$slug,$client['suite_customer_id'],$ref):null;
// The form needs the session again, and only someone who is still an administrator may have it.
session_start_secure(); header('Cache-Control: no-store, private');
if (!bd_request_still_allowed(db(),$user,['admin'])) { http_response_code(403); exit('Administrator access required'); }
$token=null;
if ($review!==null) {
    $owner=['tenant_id'=>$tid,'tenant_slug'=>$slug,'client_id'=>$clientId,'customer_id'=>$client['suite_customer_id'],'user_id'=>(int)$user['id'],'operation_ref'=>$ref];
    $token=mp_bd_provision_review_token($_SESSION,$review,$owner);
}
// The form carries a one-time review_token for this package, so the page draws the secret-page shell
// (self-only policy, no Westy, no search, nothing cached). The form posts to bitdefender_provision.php.
layout_header('Review existing Bitdefender package',$user,false,true);
?>
<?php mp_page_head('Review existing package for ' . (string)$client['name'], [
    'crumbs' => [['Protection', 'bitdefender.php'], ['Client setup', mp_bd_workspace_url('setup', $clientId)]],
]); ?>
<section class="card">
  <?php if ($review===null): ?>
    <p role="status"><?= e(mp_bd_provision_review_message($result['reason'] ?? null)) ?></p>
  <?php else: $evidence=$review['evidence']; $unknownSettings=$review['unknown_settings'] ?? []; ?>
    <h2><?= e($evidence['name']) ?></h2>
    <p>The original creation outcome is unknown. These are fresh facts from an existing package in this client's connected company. Linking it records your choice; it does not prove which request created it.</p>
    <p>Description: <?= e(in_array('description', $unknownSettings, true) ? 'Not reported by Bitdefender' : ($evidence['description']===''?'None':$evidence['description'])) ?></p>
    <p>Product: Detection and prevention</p>
    <table class="grid"><thead><tr><th>Module</th><th>Provider reports</th></tr></thead><tbody>
      <?php foreach (MP_BD_PROVISION_MODULES as $module=>$label): $value=$evidence['modules'][$module]; ?>
      <tr><td><?= e($label) ?></td><td><?= $value===null?'Unknown':($value?'Enabled':'Disabled') ?></td></tr>
      <?php endforeach; ?>
    </tbody></table>
    <p>Remove competing antivirus during installation: <strong><?= $evidence['remove_competitors']?'Yes':'No' ?></strong></p>
    <p>Scan before installation: <strong><?= in_array('scan_before_install', $unknownSettings, true) ? 'Not reported by Bitdefender' : ($evidence['scan_before_install']?'Yes':'No') ?></strong></p>
    <p>All reported settings match the original request. Requested enabled modules must be reported as enabled. Any module shown as unknown was requested disabled, but the provider has not confirmed that setting.</p>
    <p>The package will remain pending full verification while any requested setting is unreported. Installation remains a separate action for a selected computer with its own package review.</p>
    <form method="post" action="bitdefender_provision.php">
      <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
      <input type="hidden" name="client_id" value="<?= $clientId ?>">
      <input type="hidden" name="kind" value="package">
      <input type="hidden" name="operation_ref" value="<?= e($ref) ?>">
      <input type="hidden" name="review_token" value="<?= e($token) ?>">
      <?php if ($review['unknown_modules']!==[] || $unknownSettings!==[]): ?><label class="check"><input type="checkbox" name="acknowledge_unknown" value="1" required> I understand that Bitdefender has not verified the unreported modules or settings.</label><?php endif; ?>
      <label>Type LINK EXISTING BITDEFENDER PACKAGE to confirm<input name="confirmation" required autocomplete="off"></label>
      <button class="btn-primary" type="submit">Link this existing package</button>
    </form>
  <?php endif; ?>
</section>
<?php layout_footer(true); ?>
