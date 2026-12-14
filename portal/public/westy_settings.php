<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/render.php';
require_once __DIR__.'/../lib/help_page.php';
require_once __DIR__.'/../lib/westy_capability_policy.php';
require_once __DIR__.'/../lib/westy_diag_driver.php';
require_once __DIR__.'/../lib/westy_sponsor.php';
require_once __DIR__.'/../lib/ai_staff.php';
enforce_https();$user=require_login();
if(!in_array($user['role']??'',['admin','tech'],true)){http_response_code(403);exit('MSP staff access is required.');}
$isAdmin=$user['role']==='admin';
$error=null;$saved=false;$resumed=false;$sponsorSaved=false;$staffSaved=false;$policy=westy_policy_read(db());
if(($_SERVER['REQUEST_METHOD']??'')==='POST'){
    csrf_check();
    $lock=null;
    try{
        if(in_array($_POST['action']??null,['ai_staff_setup','ai_staff_stop','ai_staff_resume','ai_staff_caps'],true)){
            ai_staff_settings_post(db());$staffSaved=true;
        }else{
        $lock=diag_lock(db(),'queue');
        if($lock===null)throw new RuntimeException('Westy is updating its queue. Try again shortly.');
        if(!$isAdmin){throw new RuntimeException('An MSP administrator manages these settings.');
        }elseif(in_array($_POST['action']??null,['sponsor_accept','sponsor_withdraw'],true)){
            westy_sponsor_settings_post(db());$sponsorSaved=true;
        }else{
        $revision=$_POST['revision']??'';
        if(!is_string($revision)||!preg_match('/^[0-9]{1,12}$/D',$revision))throw new InvalidArgumentException('Reload the current settings before saving.');
        if(($_POST['action']??'save')==='resume'){
            westy_intake_resume(db(),(int)$user['id'],(int)$revision);$resumed=true;
        }elseif(($_POST['action']??'save')==='save'){
        $selected=$_POST['capabilities']??[];
        if(!is_array($selected)||!array_is_list($selected)||count(array_filter($selected,'is_string'))!==count($selected)
            ||array_diff($selected,array_keys(westy_capability_catalog()))||count($selected)!==count(array_unique($selected)))throw new InvalidArgumentException('Choose only the listed capabilities.');
        $values=array_fill_keys(array_keys(westy_capability_catalog()),false);
        foreach($selected as $key)$values[$key]=true;
        $policy=westy_policy_save(db(),(int)$user['id'],(int)$revision,$values);$saved=true;
        }else throw new InvalidArgumentException('Choose a listed action.');
        }
        }
    }catch(InvalidArgumentException|RuntimeException $e){$error=$e instanceof PDOException?'Settings could not be saved. Reload and try again.':$e->getMessage();$policy=westy_policy_read(db());}
    finally{diag_unlock(db(),$lock);}
}
$intake=$policy===null?null:westy_intake_state(db());
$sponsor=westy_sponsor_active(db());$sponsorName=null;
if($sponsor)$sponsorName=tenant_query(db(),"SELECT COALESCE(NULLIF(full_name,''),username) FROM users WHERE tenant_id=? AND id=?",[tenant_require(),$sponsor['user_id']])->fetchColumn();
$assistantApproval=function_exists('ai_assistant_approval_state')?ai_assistant_approval_state():null;
$staffInstalled=false;$staffRows=[];$staffSetupMissing=false;$staffCaps=null;$staffSpend=null;$staffClients=[];$staffError=null;
try{
    $staffInstalled=ai_staff_installed(db());
    if($staffInstalled){
        $staffRows=tenant_query(db(),'SELECT m.*,u.username AS stopped_name FROM ai_staff_members m LEFT JOIN users u ON u.tenant_id=m.tenant_id AND u.id=m.stopped_by WHERE m.tenant_id=? ORDER BY m.id',[tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
        $staffSetupMissing=$isAdmin && array_diff(array_keys(ai_staff_roles(db())),array_column($staffRows,'role_key'));
        if($staffRows){
            $staffCaps=ai_staff_caps(db());$staffSpend=ai_staff_spend_totals(db(),'',null);
            $staffClients=tenant_query(db(),'SELECT l.client_id,c.name, SUM(COALESCE(l.cost_micro_usd,l.reserve_micro_usd)) AS spent FROM ai_spend_ledger l LEFT JOIN clients c ON c.id=l.client_id AND c.tenant_id=l.tenant_id WHERE l.tenant_id=? AND l.session_id IS NOT NULL AND l.created_at>=? GROUP BY l.client_id,c.name ORDER BY l.client_id',[tenant_require(),gmdate('Y-m-01').' 00:00:00'])->fetchAll(PDO::FETCH_ASSOC);
        }
    }
}catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;$staffError='AI staff storage or caps could not be read. Unattended work is held until this is corrected.';}
layout_header('Westy settings',$user);
?>
<div class="westy-capabilities">
<?php mp_page_head('Westy settings', [
    'summary' => 'Set what Westy may do for this workspace.',
    'actions' => function () use ($user): void { ?>
        <a class="btn-ghost" href="work_queue.php">View work queue</a>
        <?= mp_help_link($user, 'mp-westy-settings') ?>
    <?php },
]); ?>
<?php if($saved):?><p class="alert alert-ok" role="status">Westy settings saved. New work and command delivery use these restrictions.</p><?php endif;?>
<?php if($resumed):?><p class="alert alert-ok" role="status">Automatic alert investigation resumed. New eligible alerts can enter the queue.</p><?php endif;?>
<?php if($sponsorSaved):?><p class="alert alert-ok" role="status">Sponsor responsibility updated. Pending actions will recheck the current sponsor.</p><?php endif;?>
<?php if($staffSaved):?><p class="alert alert-ok" role="status">AI staff settings saved. Resuming a role leaves stopped queues and alert investigation stopped.</p><?php endif;?>
<?php if($error!==null):?><div class="alert" role="alert"><p><?= e($error) ?></p><a class="btn-ghost" href="westy_settings.php">Reload current settings</a></div><?php endif;?>
<div class="mp-callout"><div><strong>Westy always asks before deleting, restarting or doing anything it can't prove is safe.</strong><p>Turning something on here never skips that.</p></div></div>
<p class="muted">Capabilities need a supported, connected computer, current access and the required service setup. Existing personal “Ask first” choices remain in effect. <a href="account.php#westy">My preferences</a>.</p>
<section class="card settings-section" id="ai-staff"><h2>AI Staff</h2>
<p>AI staff act on behalf of the person responsible for the case. <a href="#sponsor">Review the MSP sponsor</a>.</p>
<?php if($staffError!==null):?><p class="alert"><?= e($staffError) ?></p><?php elseif(!$staffInstalled):?><p>The AI staff migration is not installed.</p><?php else:?>
<?php if((int)(ai_config()['rate_limit']??20)<=0):?><p class="alert">AI staff cannot make model calls or start automatic queues while the assistant rate limit is zero or negative. An administrator must configure a positive rate limit.</p><?php endif;?>
<?php if(!$staffRows):?><p>An administrator must set up AI staff before unattended work can continue.</p><?php endif;?>
<?php if($staffSetupMissing):?><form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="ai_staff_setup"><button class="btn-primary" type="submit">Set up AI staff</button></form><?php endif;?>
<?php if($staffRows):?>
<table class="grid" data-phone="stack"><thead><tr><th>Name</th><th>Role</th><th>Status</th><th>Stopped by / UTC time</th><th>Controls</th></tr></thead><tbody>
<?php foreach($staffRows as $member):?><tr><td><?= e($member['display_name']) ?></td><td><?= e(ai_staff_roles()[$member['role_key']]) ?></td><td><?= e($member['status']) ?></td><td><?= e((string)($member['stopped_name']??$member['stopped_by']??'')) ?> <?= e((string)($member['stopped_at']??'')) ?></td><td>
<form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="ai_staff_id" value="<?= (int)$member['id'] ?>"><input type="hidden" name="action" value="ai_staff_stop"><button class="btn-ghost" type="submit">Stop</button></form>
<?php if($isAdmin&&$member['status']!=='active'):?><form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="ai_staff_id" value="<?= (int)$member['id'] ?>"><input type="hidden" name="action" value="ai_staff_resume"><button class="btn-ghost" type="submit">Resume</button></form><?php endif;?></td></tr><?php endforeach;?></tbody></table>
<p>Stopping L1 Technician stops unattended delivery and asks the current queue to stop. Dispatcher Stop prevents new automatic queues. Stopping the Runbook Reviewer pauses new runbook reviews. To restart intake, resume L1 Technician and Dispatcher, wait for the queue to finish stopping, then click “Resume alert investigation” below.</p>
<?php if($staffCaps!==null):?><div class="card"><strong>MSP spend today (UTC)</strong><p>$<?= e(number_format($staffSpend['tenant_day_micro_usd']/1000000,6)) ?> / $<?= e(number_format($staffCaps['tenant_day_micro_usd']/1000000,2)) ?></p><p>Unknown usage counts at its full reservation.</p></div>
<?php foreach($staffClients as $client):?><div class="card"><strong><?= e((string)($client['name']??'Unassigned client')) ?> — this month (UTC)</strong><p>$<?= e(number_format((int)$client['spent']/1000000,6)) ?> / $<?= e(number_format($staffCaps['client_month_micro_usd']/1000000,2)) ?></p></div><?php endforeach;?>
<?php if($isAdmin):?><form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="ai_staff_caps"><fieldset><legend>AI staff caps</legend><p>Spend caps are in US dollars, up to $1,000. The server configuration may set lower caps than these. Zero stops that spending or those fixes.</p>
<?php foreach(['case_micro_usd'=>'Spend per case','client_month_micro_usd'=>'Spend per client per month','tenant_day_micro_usd'=>'Spend per MSP per day','device_day_actions'=>'Fixes per computer per day','client_day_actions'=>'Fixes per client per day','tenant_day_actions'=>'Fixes per MSP per day'] as $key=>$label):?><?php if(str_ends_with($key,'_micro_usd')):?><label><?= e($label) ?> ($)<input type="number" name="<?= e(substr($key,0,-10).'_usd') ?>" min="0" max="1000" step="0.01" required value="<?= e(number_format($staffCaps[$key]/1000000,2,'.','')) ?>"></label><?php else:?><label><?= e($label) ?><input type="number" name="<?= e($key) ?>" min="0" max="10000" step="1" required value="<?= (int)$staffCaps[$key] ?>"></label><?php endif;?><?php endforeach;?></fieldset><button class="btn-primary" type="submit">Save AI staff caps</button></form><?php endif;?>
<?php endif;?><?php endif;?><?php endif;?>
</section>
<section class="card settings-section" id="sponsor"><h2>Sponsor</h2>
<?php if($sponsor):?><p><?= e((string)$sponsorName) ?> accepted responsibility for unattended Westy work at <?= e($sponsor['accepted_at']) ?> UTC.</p>
<?php else:?><p>There is no active sponsor. Automatic alert queues still open with an administrator as case owner, but every action waits for a named person's approval. Personal Auto preferences do not sponsor unattended work.</p><?php endif;?>
<p>Accepting makes you responsible for unattended work within the MSP settings and reviewed action rules. You can accept only for yourself. Any administrator can withdraw the sponsorship.</p>
<?php if($isAdmin):?>
<form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="sponsor_accept"><button class="btn-primary" type="submit">Accept responsibility as sponsor</button></form>
<?php if($sponsor):?><form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="sponsor_withdraw"><button class="btn-ghost" type="submit">Withdraw sponsorship</button></form><?php endif;?>
<?php endif;?>
</section>
<?php if($isAdmin):?>
<?php if($policy===null):?><p class="alert" role="alert">The capability settings migration has not been installed. Existing settings remain active.</p><?php else:?>
<?php if($intake['stopped']):?><section class="card settings-section"><h2>Alert investigation is stopped</h2><p>Saving capability settings leaves this Stop decision in place. Resume when the current queue has finished stopping. Stopped, deferred and previously attempted items will not restart automatically.</p><form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="resume"><input type="hidden" name="revision" value="<?= (int)$intake['revision'] ?>"><button class="btn-primary" type="submit">Resume alert investigation</button></form></section><?php endif;?>
<?php
// Presentation only: the catalog and stored policy remain the source of labels, help and checked states.
$capabilityCatalog=westy_capability_catalog();
$capabilityGroups=[
    'Look'=>['diagnostics','automatic_diagnostics','alert_automation','network_topology'],
    'Updates'=>['automatic_updates'],
    'Fix'=>['low_risk_actions','temporary_cleanup','component_cleanup','print_repair','shell_commands','file_access','system_tools'],
    'Use the screen'=>['screen_read','computer_use'],
];
?>
<form method="post" class="card settings-section"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="revision" value="<?= (int)$policy['revision'] ?>">
<?php foreach($capabilityGroups as $heading=>$keys):?>
<fieldset class="westy-capability-group"><legend><?= e($heading) ?></legend>
<?php foreach($keys as $key):$description=$capabilityCatalog[$key];?><label class="check settings-check"><input type="checkbox" name="capabilities[]" value="<?= e($key) ?>"<?= $policy['capabilities'][$key]?' checked':'' ?> aria-labelledby="capability-label-<?= e($key) ?>" aria-describedby="capability-help-<?= e($key) ?>"><span><strong id="capability-label-<?= e($key) ?>"><?= e($description['label']) ?></strong><span class="muted small" id="capability-help-<?= e($key) ?>"><?= e($description['help']) ?></span></span></label><?php endforeach;?>
</fieldset>
<?php endforeach;?>
<p class="muted">Restrictions take effect before new commands are delivered. A command already delivered may still be running; its outcome must be reconciled before conflicting work.</p>
<div class="settings-actions"><button class="btn-primary" type="submit">Save Westy settings</button><button class="btn-ghost" type="reset">Cancel changes</button></div></form>
<?php endif;?>
<?php endif;?>
<?php if($isAdmin):?><section class="card settings-section"><h2>AI provider and model</h2><p>Manage your workspace’s AI connection in 8 West ID.</p><a class="btn-ghost" href="https://id.8westit.com/ai-settings.php">Open AI settings in 8 West ID</a>
<?php if($assistantApproval!==null&&($assistantApproval['state']??'')!=='approved'):?><p>Your recorded assistant review does not currently permit this configuration. If you changed its provider, model or reasoning effort, review the current configuration. Existing restrictions remain in place until that review.</p><a class="btn-ghost" href="automation_approvals.php?focus=assistant#assistant">Review current assistant configuration</a><?php endif;?></section><?php endif;?>
</div>
<?php layout_footer(); ?>
