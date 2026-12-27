<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/script_run_web.php';
$user = script_run_web_user();
require_once __DIR__ . '/../lib/help_page.php';
$pdo = db(); $error = ''; $review = null; $selected = []; $clientId = 0; $scriptId = 0; $agents = []; $scripts = []; $clients = [];
try {
    script_run_require_creation($pdo);
    $isPost = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST';
    if ($isPost) csrf_check();
    $input = $isPost ? $_POST : $_GET;
    $action = $isPost ? ($input['action'] ?? 'choose') : 'choose';
    if (!is_string($action) || !in_array($action, ['choose','review','latest'],true)) throw new InvalidArgumentException('Invalid review request.');
    $scriptId = empty($input['script']) ? 0 : script_run_id($input['script']);
    $clientId = empty($input['client']) ? 0 : script_run_id($input['client']);
    if (isset($input['computers'])) {
        if (!$isPost || !is_array($input['computers'])) throw new InvalidArgumentException('Choose computers from the list.');
        $selected = script_run_target_ids($input['computers']);
        // A foreign ID or mixed-client selection refuses as a whole, never a valid subset.
        $bindings = [];
        foreach ($selected as $id) {
            $query=$pdo->prepare('SELECT client_id FROM agents WHERE tenant_id=? AND id=? AND is_archived=0');
            $query->execute([tenant_require(),$id]);
            $row=$query->fetch(PDO::FETCH_ASSOC);
            if (!$row) throw new ScriptRunRefused('The selection is unavailable. Choose computers again.');
            $bindings[] = (int)$row['client_id'];
        }
        if (count(array_unique($bindings)) !== 1 || !$bindings[0] || ($clientId && $clientId !== $bindings[0])) {
            throw new ScriptRunRefused('Choose computers belonging to one client for each run. Clear the selection and choose one client.');
        }
        $clientId = $bindings[0];
    }
    if ($action === 'review' || $action === 'latest') {
        $source = null; $sourceRevision = null;
        if ($action === 'latest') {
            $source = script_run_id($input['source'] ?? null);
            $sourceRevision = script_run_id($input['revision'] ?? null);
            $old = script_run_snapshot($pdo,$source);
            if (!$old['can_latest']) throw new ScriptRunRefused('There is no changed version to continue with. Refresh the earlier run.');
            $remaining = array_values(array_filter($old['targets'],static fn(array $t): bool => $t['state'] === 'pending' && $t['sent_at'] === null));
            $selected = array_map('intval',array_column($remaining,'agent_id'));
            $clientId = (int)$remaining[0]['client_id_snapshot']; $scriptId = (int)$old['run']['script_id'];
            $options = script_run_options(['offline_policy'=>$old['run']['offline_policy'],
                'concurrency_limit'=>(int)$old['run']['concurrency_limit']]);
        } else {
            if (!$selected) throw new InvalidArgumentException('Select between 1 and 500 computers.');
            $options = script_run_options(['offline_policy'=>$input['offline_policy'] ?? 'wait',
                'concurrency_limit'=>script_run_id($input['concurrency_limit'] ?? '10'),
                'deadline_seconds'=>script_run_id($input['deadline_seconds'] ?? '86400'),
                'pilot_agent_id'=>empty($input['pilot_agent_id']) ? null : script_run_id($input['pilot_agent_id'])]);
        }
        $review = script_run_prepare($pdo,(int)$user['id'],script_run_id($scriptId),script_run_id($clientId),$selected,
            $options,script_run_presence($selected),$source,$sourceRevision);
        session_start_secure(); script_run_save_review($_SESSION,$review);
    } else {
        $clients = tenant_query($pdo,'SELECT id,name FROM clients WHERE tenant_id=? ORDER BY name',[tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
        $scripts = tenant_query($pdo,"SELECT * FROM scripts WHERE (tenant_id=? OR tenant_id IS NULL) AND language IN ('powershell','cmd') ORDER BY name",
            [tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
        foreach ($scripts as &$script) $script['approved'] = automation_approval_script_state($script,
            automation_approval_decisions_for('script',(int)$script['id'])) === MP_APPROVAL_APPROVED;
        unset($script);
        if ($clientId) {
            $query=$pdo->prepare('SELECT * FROM agents WHERE tenant_id=? AND client_id=? AND is_archived=0 ORDER BY hostname,id');
            $query->execute([tenant_require(),$clientId]);
            $agents=$query->fetchAll(PDO::FETCH_ASSOC);
        }
    }
} catch (ScriptRunNotFound $e) { http_response_code(404); $error=$e->getMessage(); }
catch (InvalidArgumentException|ScriptRunRefused $e) { http_response_code(409); $error=$e->getMessage(); }
catch (ScriptRunUnavailable $e) { http_response_code(503); $error=$e->getMessage(); }
catch (Throwable $e) { http_response_code(503); $error='Could not load this review. Try again; no new run was created.'; }
$headActions = mp_help_link_action(mp_help_link($user, 'mp-run-script'));
script_run_web_head($review ? 'Review your run' : 'Choose computers', $user, 'Run an approved saved script on computers belonging to one client.', actions: $headActions, allowApiRequests: true);
$csrf = csrf_token();
?>
<div class="sr-page" data-script-run-new>
<?php if ($error): ?><div class="alert alert-error" role="alert"><?= e($error) ?></div><p><a class="btn btn-ghost" href="script_run_new.php">Choose again</a> <a href="script_runs.php">Script runs</a> <a href="automation_approvals.php">Approvals</a></p>
<?php elseif ($review): $runnable=array_values(array_filter($review['preview_targets'],static fn(array $t): bool=>$t['state']==='pending')); ?>
<section class="card sr-card">
  <h2><?= e($review['script']['script_name']) ?></h2>
  <p><?= count($review['targets']) ?> <?= count($review['targets']) === 1 ? 'computer' : 'computers' ?> selected at <?= e($review['targets'][0]['client_name']) ?>. <strong><?= count($runnable) ?> can run this script.</strong></p>
  <p>Version <?= (int)$review['script']['script_version'] ?>. Runs with administrator rights.</p>
  <?php if ($review['previous_script']): ?><div class="sr-notice" role="note">Use the latest version: version <?= (int)$review['previous_script']['script_version'] ?> → <?= (int)$review['script']['script_version'] ?>. This creates a new run and closes only the earlier run’s work that has never been sent. Already-sent work keeps its original version and results.</div>
  <div class="sr-compare"><?php script_run_script_details($review['previous_script'],'Previous version — exact text'); script_run_script_details($review['script'],'Latest approved version — exact text'); ?></div>
  <?php else: script_run_script_details($review['script']); endif; ?>
  <dl class="sr-facts">
    <div><dt>Offline computers</dt><dd><?= $review['options']['offline_policy']==='wait'?'Wait for them to check in':'Skip those offline when the run is created' ?></dd></div>
    <div><dt>Send waiting work within</dt><dd><?= e([3600=>'1 hour',14400=>'4 hours',86400=>'24 hours',604800=>'7 days'][$review['options']['deadline_seconds']]) ?> of starting the run</dd></div>
    <div><dt>Sending at a time</dt><dd>Up to <?= (int)$review['options']['concurrency_limit'] ?> computers</dd></div>
  </dl>
  <p>Connectivity can change before you start. A computer included while online can still receive its script later, before the deadline. Scripts already sent may start or finish later.</p>
  <p>Sending pauses after 3 failed or unknown results, or 20% of evaluated outcomes, whichever happens first. An early first failure can pause the run. You can review and resume.</p>
  <ul class="sr-review-list"><?php foreach ($review['preview_targets'] as $target): ?><li><b><?= e($target['computer_name'] ?: 'Computer') ?></b> — <?= $target['state']==='skipped'?'Skipped: '.e(script_run_reason($target['reason_code'])):($review['options']['pilot_agent_id'] === (int)$target['agent_id']?'First computer':($target['online']?'Online':'Waiting for check-in')) ?></li><?php endforeach; ?></ul>
  <form method="post" action="api/script_runs.php" class="sr-actions" data-sr-create>
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="create">
    <input type="hidden" name="request_key" value="<?= e($review['key']) ?>"><input type="hidden" name="request_hash" value="<?= e($review['hash']) ?>">
    <a class="btn btn-ghost" href="script_run_new.php?script=<?= $scriptId ?>&amp;client=<?= $clientId ?>">Back to selection</a>
    <button class="btn btn-primary"><?= $review['options']['pilot_agent_id'] === null ? 'Run on '.count($runnable).(count($runnable) === 1 ? ' computer' : ' computers') : 'Run on the first computer' ?></button>
  </form>
  <p class="muted small">This review expires in ten minutes.</p>
</section>
<?php else: ?>
<form method="post" class="sr-toolbar">
  <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="choose">
  <?php foreach($selected as $selectedId): ?><input type="hidden" name="computers[]" value="<?= $selectedId ?>"><?php endforeach; ?>
  <label>Saved script<select name="script" required><option value="">Choose a script</option><?php foreach($scripts as $s): ?><option value="<?= (int)$s['id'] ?>" <?= $scriptId===(int)$s['id']?'selected':'' ?> <?= !$s['approved']?'disabled':'' ?>><?= e($s['name']) ?><?= !$s['approved']?' — needs approval':'' ?></option><?php endforeach; ?></select></label>
  <label>Client<select name="client" required><option value="">Choose one client</option><?php foreach($clients as $c): ?><option value="<?= (int)$c['id'] ?>" <?= $clientId===(int)$c['id']?'selected':'' ?>><?= e($c['name']) ?></option><?php endforeach; ?></select></label>
  <button class="btn btn-ghost">Show computers</button>
</form>
<p>Only approved PowerShell and Command Prompt scripts can run here. <a href="automation_approvals.php">Review approvals</a>.</p>
<?php if ($agents && $scriptId): $live=script_run_presence(array_map('intval',array_column($agents,'id'))); $language='powershell'; foreach($scripts as $s) if((int)$s['id']===$scriptId) $language=$s['language']; ?>
<form method="post" data-sr-selection>
  <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="review"><input type="hidden" name="script" value="<?= $scriptId ?>"><input type="hidden" name="client" value="<?= $clientId ?>">
  <div class="sr-toolbar"><label>Filter computers<input type="search" data-sr-search placeholder="Computer name or system"></label><label>Status<select data-sr-presence><option value="">All</option><option value="1">Online</option><option value="0">Offline</option></select></label><button type="button" class="btn btn-ghost" data-sr-clear>Clear selection</button></div>
  <p role="status" aria-live="polite" data-sr-count>Select between 1 and 500 computers. Hidden selections stay selected.</p>
  <table class="grid sr-table"><thead><tr><th><label><input type="checkbox" data-sr-select-all> Select matching computers</label></th><th>Computer</th><th>System</th><th>Availability</th></tr></thead><tbody>
  <?php foreach($agents as $a): $decision=mp_agent_job_decision($a,$language); $online=agent_is_online_with_presence($a,$live); $name=($a['display_name'] ?? '') ?: $a['hostname']; ?>
  <tr data-sr-choice data-search="<?= e($name.' '.$a['os_name']) ?>" data-online="<?= $online?'1':'0' ?>"><td data-label="Select"><input type="checkbox" name="computers[]" value="<?= (int)$a['id'] ?>" aria-label="Select <?= e($name) ?>" <?= in_array((int)$a['id'],$selected,true)?'checked':'' ?>></td><td data-label="Computer"><b><?= e($name) ?></b></td><td data-label="System"><?= e($a['os_name']) ?></td><td data-label="Availability"><?= $online?'Online':'Offline — waits for check-in' ?><?php if (!$decision['ok']): ?><span class="sr-reason"><?= e(script_run_reason($decision['reason'])) ?>. Will be skipped.</span><?php endif; ?></td></tr>
  <?php endforeach; ?></tbody></table>
  <fieldset class="sr-options"><legend>Run options</legend>
    <label>Offline computers<select name="offline_policy"><option value="wait">Wait for offline computers</option><option value="skip">Skip those offline when created</option></select></label>
    <label>Send waiting work within<select name="deadline_seconds"><option value="3600">1 hour</option><option value="14400">4 hours</option><option value="86400" selected>24 hours</option><option value="604800">7 days</option></select></label>
    <label>Try on one computer first<select name="pilot_agent_id"><option value="">Send to all selected computers</option><?php foreach($agents as $a): if(!mp_agent_job_decision($a,$language)['ok']) continue; ?><option value="<?= (int)$a['id'] ?>"><?= e(($a['display_name'] ?? '') ?: $a['hostname']) ?></option><?php endforeach; ?></select></label>
    <label>Send at a time<input type="number" name="concurrency_limit" min="1" max="25" value="10" required></label>
  </fieldset>
  <p>Choosing a first computer holds the rest until you review its result and release them. Include that computer in your selection.</p>
  <button class="btn btn-primary">Review run</button>
</form>
<?php else: ?><div class="sr-empty">Choose a script and client to see their computers.</div><?php endif; ?>
<?php endif; ?></div>
<script src="assets/script-runs.js?v=<?= e(MP_ASSET_VER) ?>-sr1" defer></script>
<?php layout_footer(true); ?>
