<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/render.php';
require_once __DIR__.'/../lib/help_page.php';
require_once __DIR__.'/../lib/client_dashboard.php';
require_once __DIR__.'/../lib/client_autonomy.php';
require_once __DIR__.'/../lib/patch_schedule.php';
enforce_https();
$user=require_login();
if(!in_array($user['role']??null,['admin','tech'],true)){http_response_code(403);exit('Staff access required.');}
$clientId=client_autonomy_requested_id($_GET,$_SERVER['QUERY_STRING']??null);
$client=$clientId===null?null:client_autonomy_find(db(),$clientId);
if(!$client){http_response_code(404);layout_header('Client unavailable',$user);echo '<p>Client unavailable.</p>';layout_footer();exit;}
$admin=$user['role']==='admin';$error=null;$advancedPostError=false;
$text=static function(string $key,string $default=''):string{
    $value=$_POST[$key]??$default;
    if(!is_string($value))throw new DomainException('Reload the form and try again.');
    return $value;
};
if(($_SERVER['REQUEST_METHOD']??'')==='POST'){
    csrf_check();
    $action='';
    try{
        $action=$text('action');
        if($action!=='westy_off'){
            $revision=filter_var($text('revision',$action==='westy_on'?'':'0'),FILTER_VALIDATE_INT,['options'=>['min_range'=>0]]);
            if($revision===false)throw new DomainException('Reload the form before saving.');
        }
        $message='Client settings saved.';
        switch($action){
            case 'westy_on':
                client_autonomy_westy_on(db(),$clientId,$revision);
                $message='Westy is on for this client.';break;
            case 'westy_off':
                client_autonomy_westy_off(db(),$clientId);
                $message='Westy is off for this client.';break;
            case 'recipe_allow':client_autonomy_recipe_allow(db(),$clientId,$revision,$text('catalog_key'),$text('reason'));break;
            case 'recipe_stop':client_autonomy_recipe_stop(db(),$clientId,$revision,$text('catalog_key'),$text('reason'));break;
            case 'levels':
                $levels=[];foreach(westy_autonomy_columns() as $class=>$column)$levels[$class]=$text($column);
                client_autonomy_save_levels(db(),$clientId,$revision,$levels,$text('reason'));break;
            case 'stop':client_autonomy_stop(db(),$clientId);break;
            case 'resume':client_autonomy_resume(db(),$clientId,$revision);break;
            case 'updates_pause':
                $saved=client_updates_pause(db(),$clientId,client_autonomy_date($text('until'),true));
                $message='Updates paused. '.patch_stop_client_message($saved['cancellations']);break;
            case 'updates_stop':
                $saved=client_updates_stop(db(),$clientId);
                $message='Updates stopped. '.patch_stop_client_message($saved['cancellations']);break;
            case 'updates_resume':client_updates_resume(db(),$clientId,$revision);break;
            case 'update_time_zone':
                if (!isset($_POST['update_time_zone'])) throw new DomainException('Choose an update time zone.');
                client_update_time_zone_set(db(), $clientId, $text('update_time_zone'));break;
            case 'consent_add':
                $classes=$_POST['classes']??[];
                if(!is_array($classes)||array_filter($classes,static fn($v):bool=>!is_string($v)))throw new DomainException('Choose listed kinds of work.');
                client_autonomy_consent_add(db(),$clientId,$text('signer_name'),$text('signer_email'),$classes,
                    client_autonomy_date($text('effective')),client_autonomy_date($text('expires'),true));break;
            case 'consent_revoke':
                $consent=filter_var($text('consent_id'),FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
                if($consent===false)throw new DomainException('Choose a listed consent record.');
                client_autonomy_consent_revoke(db(),$clientId,$consent);break;
            default:throw new DomainException('Choose a listed action.');
        }
        $_SESSION['mp_flash']=['ok',$message];
        header('Location: client_autonomy.php?id='.$clientId);exit;
    }catch(DomainException $e){if($e->getCode()===404)http_response_code(404);$error=$e->getMessage();}
    catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;$error='These settings could not be saved. Reload and try again.';}
    $advancedPostError=!in_array($action,['westy_on','westy_off'],true);
}
$flash=$_SESSION['mp_flash']??null;unset($_SESSION['mp_flash']);
$available=true;$installed=false;$row=null;$sponsor=null;$sponsorName='';$evidence=[];$effective=[];
$recipeRows=[];$recipeAllows=[];$summary=null;
$levelLabels=client_autonomy_level_labels();
$limitLabels=CLIENT_AUTONOMY_LIMIT_LABELS;
try{
    $read=westy_client_policy_row(db(),$clientId);$installed=$read['installed'];$row=$read['row'];
    if($installed){
        $sponsor=westy_sponsor_active(db());
        if($sponsor)$sponsorName=tenant_query(db(),"SELECT COALESCE(NULLIF(full_name,''),username) FROM users WHERE tenant_id=? AND id=?",
            [tenant_require(),$sponsor['user_id']])->fetchColumn()?:'MSP administrator';
        require_once __DIR__.'/../lib/script_catalog.php';
        foreach (mp_builtin_script_catalog() as $entry) {
            $key=$entry['key'];
            if (!in_array($key,WESTY_ALLOW_RECIPES,true) || !isset(MP_SCRIPT_CATALOG_PINS[$key])) continue;
            $decision=westy_recipe_allow_decision(db(),$clientId,$key);
            $recipeAllows[$key]=$decision['state']==='allowed';
            $state='Not allowed';
            if ($decision['state']==='changed') $state='Needs a new decision: this fix changed';
            if ($decision['state']==='allowed') {
                $name=tenant_query(db(),"SELECT COALESCE(NULLIF(full_name,''),username) FROM users WHERE tenant_id=? AND id=?",
                    [tenant_require(),$decision['user_id']])->fetchColumn() ?: 'MSP administrator';
                $state='Allowed by '.$name.' on '.$decision['created_at'].' UTC';
            }
            $recipeRows[$key]=[$entry['name'],$entry['description'],$state];
        }
        $evidence=client_autonomy_consents(db(),$clientId);
        foreach(westy_autonomy_classes() as $class){
            $effective[$class]=client_autonomy_display_level(db(),$row,$class);
        }
        $summary=client_autonomy_westy_summary(db(),$clientId,$row,recipeAllows:$recipeAllows,effective:$effective);
    }
}catch(Throwable $e){if(westy_stop_retryable_database_error($e))throw $e;$available=false;$error='These settings could not be read. Reload and try again.';}
$autonomyReady = $available && $installed;
$zoneInstalled = array_key_exists('update_time_zone', $client);
$currentZone = $client['update_time_zone'] ?? null;
$showPreview = ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && array_key_exists('preview_zone', $_GET);
$proposedZone = $showPreview ? $_GET['preview_zone'] : $currentZone;
if ($proposedZone === 'UTC') $proposedZone = '';
$zoneError = null;
$zonePreviews = null;
if ($autonomyReady && $zoneInstalled && $showPreview) {
    if (!patch_schedule_zone_valid($proposedZone)) {
        $zoneError = 'Time zone not recognised.';
    } else {
        require_once __DIR__.'/../lib/patch.php';
        try {
            $now = time();
            $schedules = patch_rollout_schedules_list($clientId);
            $zonePreviews = [];
            foreach ($schedules as $schedule) {
                $zonePreviews[] = [
                    'name'=>$schedule['name'], 'enabled'=>(bool)$schedule['is_enabled'],
                    'current'=>patch_schedule_preview($schedule, $now, $currentZone),
                    'proposed'=>patch_schedule_preview($schedule, $now, $proposedZone),
                ];
            }
        } catch (PDOException $e) {
            if (westy_stop_retryable_database_error($e)) throw $e;
            error_log('[milepost] Update schedule list unavailable for tenant '.tenant_require().' client '.$clientId);
            $zoneError = 'Next run unavailable. Reload to preview the schedules.';
        }
    }
}
$revision=(int)($row['revision']??0);
$advancedOpen=$advancedPostError || array_key_exists('preview_zone',$_GET) || ($summary['state']??null)==='custom';
layout_header('Autonomy',$user);
?>
<?= client_dashboard_lead($user, $client, 'client_autonomy.php?id=' . $clientId) ?>
<?php mp_page_head('Autonomy', [
    'summary' => 'Choose how much Westy may do for this client without a person approving each action.',
    'actions' => mp_help_link_action(mp_help_link($user, 'mp-autonomy')),
]); ?>
<?php if($error): ?><div class="alert" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if($flash): ?><div class="alert alert-ok" role="status"><?= e($flash[1]) ?></div><?php endif; ?>
<section class="card"><h2>Westy fixes alerts automatically</h2>
<?php if ($autonomyReady): ?>
<p><strong><?= e(ucfirst($summary['state'])) ?></strong></p>
<?php if ($summary['fixed'] !== null): ?>
<p>Fixed <?= e((string)$summary['fixed']) ?> this week; <?php if ($summary['need'] === 0): ?>nothing needs you.<?php else: ?><?= e((string)$summary['need']) ?> <?= $summary['need'] === 1 ? 'needs' : 'need' ?> you because <?= e($summary['reason']) ?>.<?php endif; ?></p>
<?php endif; ?>
<?php if ($summary['held'] !== null): ?><p>On, but automatic fixes are limited: <?= e($summary['held']) ?>.</p><?php endif; ?>
<?php if ($admin || $summary['state'] !== 'off'): ?>
<form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
<?php if ($admin && $summary['state'] !== 'on'): ?>
<input type="hidden" name="revision" value="<?= e((string)$revision) ?>">
<button type="submit" class="btn-primary" name="action" value="westy_on" data-confirm="Turn Westy on?"
 data-confirm-body="Westy will run every tested fix on this client's computers without asking first, and record each one. Windows updates and commands Westy writes itself stay as set under Advanced.">Turn on</button>
<?php endif; ?>
<?php if ($summary['state'] !== 'off'): ?>
<button type="submit" name="action" value="westy_off" data-confirm="Turn Westy off?"
 data-confirm-body="Westy will ask a person before any change on this client's computers, including updates and its own commands. Fixes waiting to start are cancelled. Checks that only read still run.">Turn off</button>
<?php endif; ?></form>
<?php endif; ?>
<?php elseif ($available): ?><p>Autonomy settings are not installed yet. Westy continues to use the existing settings.</p>
<?php else: ?><p>The switch is unavailable until this client's settings can be read.</p><?php endif; ?>
</section>
<details<?= $advancedOpen ? ' open' : '' ?>><summary>Advanced</summary>
<?php if ($autonomyReady): ?>
<section class="card"><h2>Responsibility</h2>
<?php if($sponsor): ?><p>Active sponsor: <?= e($sponsorName) ?>. Responsibility accepted <?= e($sponsor['accepted_at']) ?> UTC.</p>
<?php else: ?><p>There is no active sponsor. Until someone accepts responsibility, nothing above today's usual level is in force, whatever is saved below.</p><?php endif; ?>
<p><a href="westy_settings.php">Review the sponsor and MSP settings</a>.</p>
<?php if($row===null): ?><p>This client uses the existing defaults. Viewing this page does not save or raise any level.</p><?php endif; ?>
</section>
<form method="post" class="card">
<input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="revision" value="<?= e((string)$revision) ?>"><input type="hidden" name="action" value="levels">
<h2>Kinds of work</h2>
<p>These levels are for work Westy does by itself. In a technician's own chat, Westy always asks before running a command it wrote itself. Westy also asks before running its own commands in a queue a person starts by hand. Each action still needs the required access and an available computer, and stays within the action and spending limits.</p>
<div class="table-wrap"><table data-phone="stack"><thead><tr><th>Work</th><th>Saved level</th><th>Effective level</th></tr></thead><tbody>
<?php foreach(client_autonomy_labels() as $class=>[$label,$meaning]):
    $column=westy_autonomy_columns()[$class];$stored=$row[$column]??westy_autonomy_defaults()[$class];$current=$effective[$class]; ?>
<tr><th><label for="<?= e($column) ?>"><?= e($label) ?></label><p class="muted small"><?= e($meaning) ?></p></th>
<td><select name="<?= e($column) ?>" id="<?= e($column) ?>" <?= $admin?'':'disabled' ?>>
<?php foreach($levelLabels as $value=>$words): ?><option value="<?= e($value) ?>" <?= $value===$stored?'selected':'' ?> <?= !$admin&&array_search($value,westy_autonomy_levels(),true)>array_search($stored,westy_autonomy_levels(),true)?'disabled':'' ?>><?= e($words) ?></option><?php endforeach; ?>
</select></td><td><?= e($levelLabels[$current['level']]) ?>
<?php if($current['level']!==$stored): ?><p class="muted small"><?php $reasons=[];foreach($current['limits'] as $key=>$limit)if($limit===$current['level'])$reasons[]=$limitLabels[$key]??'A current limit';echo e(implode('. ',array_unique($reasons))); ?>.</p><?php endif; ?></td></tr>
<?php endforeach; ?></tbody></table></div>
<p><strong>When Westy works by itself, setting Commands Westy writes itself to Automatic unless the reviewer refuses lets it run its own commands on this client's computers as SYSTEM, with full Windows system access, without a person approving each command.</strong> If the reviewer puts a command on hold or is unavailable, a technician must decide. If the reviewer refuses, the command is blocked.</p>
<p>Windows and driver updates also need Automatic Windows and driver updates turned on in <a href="westy_settings.php">Westy settings</a>. Updates start from a case; this does not schedule updates across every computer.</p>
<?php if(!$admin): ?><p>You can stop work and pause updates. An MSP administrator can change levels and resume work.</p><?php endif; ?>
<?php if($admin): ?>
<label for="reason">Reason for changing these levels</label><input id="reason" name="reason" maxlength="255" required>
<button class="btn-primary" type="submit">Save levels</button>
<?php endif; ?>
</form>
<?php if ($recipeRows): ?>
<section class="card"><h2>Fixes that may run by themselves</h2>
<?php foreach ($recipeRows as $key=>[$name,$description,$state]): ?>
<form method="post">
<input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="revision" value="<?= e((string)$revision) ?>">
<input type="hidden" name="catalog_key" value="<?= e($key) ?>">
<h3><?= e($name) ?></h3><p><?= e($description) ?></p><p><?= e($state) ?></p>
<?php if($state==='Not allowed'): ?><p class="muted small"><?= e($limitLabels['allow']) ?>.</p><?php endif; ?>
<label for="reason-<?= e($key) ?>">Reason (required to allow this fix)</label>
<input id="reason-<?= e($key) ?>" name="reason" maxlength="255">
<?php if($admin): ?><button type="submit" name="action" value="recipe_allow">Allow</button><?php endif; ?>
<button type="submit" name="action" value="recipe_stop" data-confirm="Stop allowing this fix?"
 data-confirm-body="Runs of this fix that are waiting to start will be cancelled, including one you started yourself.">Stop allowing</button>
</form>
<?php endforeach; ?>
</section>
<?php endif; ?>
<section class="card"><h2>Stop work for this client</h2>
<p><?= ($row['stopped_at']??null)!==null?'Westy is stopped for this client.':'Westy can work within the levels above.' ?> Stop blocks new deliveries, including approved actions. A command already running may continue; its result is still recorded.</p>
<form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="revision" value="<?= e((string)$revision) ?>">
<button name="action" value="stop" type="submit">Stop Westy for this client</button>
<?php if($admin&&($row['stopped_at']??null)!==null): ?><button name="action" value="resume" type="submit">Resume Westy for this client</button><?php endif; ?></form>
</section>
<section class="card"><h2>Windows and driver updates</h2>
<?php if(($row['updates_stopped_at']??null)!==null): ?><p>Updates are stopped.</p><?php endif; ?>
<?php if(($row['updates_paused_at']??null)!==null): ?><p>Pause recorded <?= e($row['updates_paused_at']) ?> UTC. <?= ($row['updates_paused_until']??null)===null?'It lasts until an administrator resumes updates.':'It ends '.e($row['updates_paused_until']).' UTC; an expired pause no longer holds updates.' ?></p><?php endif; ?>
<form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="revision" value="<?= e((string)$revision) ?>">
<label for="until">Pause until (UTC, optional)</label><input type="datetime-local" id="until" name="until"><p class="muted small">Leave blank to pause until an administrator resumes updates.</p>
<button name="action" value="updates_pause" type="submit">Pause updates</button><button name="action" value="updates_stop" type="submit">Stop updates</button>
<?php if($admin): ?><button name="action" value="updates_resume" type="submit">Resume updates</button><?php endif; ?></form>
</section>
<?php endif; ?>
<section class="card"><h2>Update time zone</h2>
<?php if (!$autonomyReady): ?>
<p>The update schedule preview is unavailable until this client's autonomy settings can be read.</p>
<?php elseif (!$zoneInstalled): ?>
<p>Recurring updates use UTC. Time zone settings are not installed yet.</p>
<?php else: ?>
<p>Current time zone: <strong><?= e(patch_schedule_zone_valid($currentZone) ? ($currentZone ?: 'UTC (current default)') : 'Time zone not recognised') ?></strong>.</p>
<p>Changing this zone keeps the scheduled clock time for this client's recurring updates. Maintenance windows and all-computer schedules use UTC.</p>
<form method="get" action="client_autonomy.php">
<input type="hidden" name="id" value="<?= e((string)$clientId) ?>">
<label for="preview-zone">Time zone for recurring updates</label>
<select id="preview-zone" name="preview_zone">
<?php if (!patch_schedule_zone_valid($proposedZone)): ?><option selected disabled>Choose a time zone</option><?php endif; ?>
<option value="" <?= $proposedZone === null || $proposedZone === '' ? 'selected' : '' ?>>UTC (current default)</option>
<?php foreach (array_diff(DateTimeZone::listIdentifiers(), ['UTC']) as $identifier): ?>
<option value="<?= e($identifier) ?>" <?= $identifier === $proposedZone ? 'selected' : '' ?>><?= e($identifier) ?></option>
<?php endforeach; ?>
</select>
<button type="submit">Preview</button>
</form>
<?php if ($zoneError !== null): ?><p role="alert"><?= e($zoneError) ?></p>
<?php elseif ($zonePreviews !== null): ?>
<?php if (!$zonePreviews): ?><p>This client has no recurring update schedules.</p>
<?php else: ?>
<div class="table-wrap"><table data-phone="stack"><thead><tr><th scope="col">Schedule</th><th scope="col">Current next run</th><th scope="col">Next run in proposed zone</th></tr></thead><tbody>
<?php foreach ($zonePreviews as $item): ?>
<tr><th scope="row"><?= e($item['name']) ?><?= $item['enabled'] ? '' : ' (off, times shown if enabled)' ?></th>
<?php foreach ([$item['current'], $item['proposed']] as $preview): ?>
<td><?php if ($preview['next_run_at'] === null): ?><?= e($preview['next_run_status']) ?>
<?php else: ?><?= e($preview['next_run_local']) ?>
<?php if ($preview['time_zone'] !== 'UTC'): ?><br><?= e($preview['next_run_at']) ?> UTC<?php endif; ?>
<?php endif; ?></td>
<?php endforeach; ?></tr>
<?php endforeach; ?></tbody></table></div>
<?php endif; ?>
<?php if ($admin): ?>
<form method="post" action="client_autonomy.php?id=<?= e((string)$clientId) ?>">
<input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
<input type="hidden" name="action" value="update_time_zone">
<input type="hidden" name="update_time_zone" value="<?= e($proposedZone) ?>">
<button type="submit">Save <?= e($proposedZone ?: 'UTC (current default)') ?></button>
</form>
<?php else: ?><p>An MSP administrator can save this change.</p><?php endif; ?>
<?php endif; endif; ?>
</section>
<?php if ($autonomyReady): ?>
<section class="card"><h2>Consent records</h2><p>These optional records keep evidence of an agreement. They do not change Westy's permissions. Only a document fingerprint is kept; the document itself is not stored.</p>
<?php if(!$evidence): ?><p>No consent records.</p><?php else: ?><div class="table-wrap"><table data-phone="stack"><thead><tr><th>Signer</th><th>Work</th><th>Dates (UTC)</th><th>Document fingerprint</th><th>Status</th></tr></thead><tbody>
<?php foreach($evidence as $record): ?><tr><td><?= e($record['signer_name']) ?></td><td><?php $names=[];foreach(json_decode($record['classes'],true,8,JSON_THROW_ON_ERROR) as $class)$names[]=client_autonomy_labels()[$class][0]??'Unknown work';echo e(implode(', ',$names)); ?></td>
<td><?= e($record['effective_at']) ?> to <?= e($record['expires_at']??'No end date') ?></td><td><code><?= e($record['document_sha256']) ?></code></td><td><?= $record['revoked_at']===null?'Recorded':'Revoked' ?>
<?php if($admin&&$record['revoked_at']===null): ?><form method="post"><input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="consent_revoke"><input type="hidden" name="consent_id" value="<?= e((string)$record['id']) ?>"><button type="submit">Revoke record</button></form><?php endif; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?>
<?php if($admin): ?><form method="post" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="consent_add"><input type="hidden" name="MAX_FILE_SIZE" value="<?= e((string)CLIENT_AUTONOMY_UPLOAD_MAX) ?>">
<label for="signer-name">Signer name</label><input id="signer-name" name="signer_name" maxlength="128" required>
<label for="signer-email">Signer email (optional; only its fingerprint is kept)</label><input id="signer-email" name="signer_email" type="email" maxlength="254">
<fieldset><legend>Kinds of work named in the agreement</legend><?php foreach(client_autonomy_labels() as $class=>[$label]): ?><label><input type="checkbox" name="classes[]" value="<?= e($class) ?>"> <?= e($label) ?></label><?php endforeach; ?></fieldset>
<label for="document">Document (up to 20 MB)</label><input id="document" type="file" name="document" required>
<label for="effective">Start date and time (UTC)</label><input id="effective" name="effective" type="datetime-local" required>
<label for="expires">End date and time (UTC, optional)</label><input id="expires" name="expires" type="datetime-local">
<button type="submit">Record consent evidence</button></form><?php endif; ?></section>
<?php endif; ?>
</details>
<?php layout_footer(); ?>
