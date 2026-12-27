<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/script_run_web.php';
$user=script_run_web_user(); $error=''; $data=null;
try { $id=script_run_id($_GET['id'] ?? null); $data=script_run_snapshot(db(),$id); }
catch(ScriptRunNotFound|InvalidArgumentException $e) { http_response_code(404); $error='Run not found.'; }
catch(Throwable $e) { http_response_code(503); $error='Could not load these results. Try refreshing this page.'; }
script_run_web_head($data?$data['run']['script_name']:'Script run',$user, allowApiRequests: true);
if(!$data) { echo '<p role="alert">'.e($error).'</p>'; layout_footer(true); exit; }
$r=$data['run']; $totals=$data['totals']; $csrf=csrf_token(); $creator=json_decode($r['creator_snapshot_json'],true) ?: [];
$admission=json_decode($r['admission_actor_json'],true) ?: [];
$confirmations=script_run_control_confirmations($r,$data['targets']);
?>
<div class="sr-page" data-script-run="<?= $id ?>" data-active="<?= $data['active']?'1':'0' ?>">
<section class="card sr-card">
  <p>Started by <?= e($creator['display_name'] ?: 'Administrator') ?> · <time data-sr-time datetime="<?= e(str_replace(' ','T',$r['created_at']).'Z') ?>"><?= e($r['created_at']) ?> UTC</time></p>
  <p><?= (int)$r['target_count'] ?> <?= (int)$r['target_count'] === 1 ? 'computer' : 'computers' ?> selected. Version <?= (int)$r['script_version'] ?>. Stop sending <time data-sr-time datetime="<?= e(str_replace(' ','T',$r['expires_at']).'Z') ?>"><?= e($r['expires_at']) ?> UTC</time>.</p>
  <h2 data-sr-status><?= e($data['status']) ?></h2>
  <div class="sr-totals" aria-label="Run totals"><?php foreach(['succeeded'=>'Succeeded','failed'=>'Failed','unknown'=>'Unknown','pending'=>'Waiting to send','sent'=>'Sent, awaiting result','skipped'=>'Skipped','not_started'=>'Not started','received'=>'Results received'] as $key=>$label): ?><div><strong data-sr-total="<?= $key ?>"><?= (int)$totals[$key] ?></strong><span><?= e($label) ?></span></div><?php endforeach; ?></div>
  <p class="sr-notice" data-sr-pause-note <?= $r['paused_at']===null?'hidden':'' ?>>Paused. Review failed and unknown results before sending to the remaining computers. Already-sent work may still finish.</p>
  <p data-sr-floor><?= (int)$r['resume_sample_floor']>0?'After resuming or releasing, sending pauses again after 3 new unknown results, or after '.(int)$r['resume_sample_floor'].' failed or unknown results meet the pause threshold.':'Sending pauses at 3 failed or unknown results, or 20% of evaluated outcomes. An early first failure can pause the run.' ?></p>
  <p data-sr-epoch>Since the last review: <?= (int)$data['epoch']['failed'] ?> failed, <?= (int)$data['epoch']['unknown'] ?> unknown, <?= (int)$data['epoch']['received'] ?> results received.</p>
  <p class="muted">Started by <?= e($creator['display_name'] ?: 'Administrator') ?>. Current person sending: <span data-sr-admission-name><?= e($admission['display_name'] ?: 'Administrator') ?></span>. Each person’s own Allow or Deny setting applies to each computer.</p>
  <section class="sr-notice" data-sr-pilot <?= $data['pilot']?'':'hidden' ?>><h3>First computer</h3>
    <p><strong data-sr-pilot-name><?= e($data['pilot']['name'] ?? '') ?></strong> — <span data-sr-pilot-result><?= e($data['pilot']['label'] ?? '') ?></span></p>
    <p data-sr-pilot-reason><?= e($data['pilot']['reason'] ?? '') ?></p>
    <a data-sr-pilot-output <?= !empty($data['pilot']['output_available'])?'':'hidden' ?> href="script_run_output.php?id=<?= $id ?>&amp;computer=<?= (int)($data['pilot']['agent_id'] ?? 0) ?>">View the first computer’s output</a>
    <p data-sr-pilot-wait <?= in_array($r['phase'],['pilot','awaiting_release'],true) && $totals['pending']>0?'':'hidden' ?>>The remaining computers wait for you to review the first computer’s result and choose Run on the remaining computers. This also resumes paused sending.</p>
  </section>
  <?php if (!script_runs_enabled()): ?><div class="sr-notice">Sending is currently disabled. You can still read results and cancel remaining work.</div><?php endif; ?>
  <div class="sr-actions">
  <?php foreach(['resume'=>'Resume remaining computers','release'=>'Run on the remaining computers','pause'=>'Pause sending','cancel'=>'Cancel remaining work'] as $action=>$label): ?>
    <form method="post" action="api/script_runs.php" data-sr-control="<?= $action ?>" <?= !$data['can_'.$action]?'hidden':'' ?>
      <?php if (isset($confirmations[$action])): ?>data-confirm="<?= e($confirmations[$action]) ?>" data-confirm-body="Already-sent scripts will not be sent again. The original sending deadline still applies." data-confirm-ok="<?= e($label) ?>"
      <?php elseif ($action==='cancel'): ?>data-confirm="Cancel remaining work?" data-confirm-body="Only work that has not been sent is cancelled. Already-sent scripts may still start or finish later." data-confirm-ok="Cancel remaining work" data-confirm-danger<?php endif; ?>>
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="<?= $action ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="revision" value="<?= (int)$r['revision'] ?>">
      <?php if ($action==='release'): ?><label class="sr-ack"><input type="checkbox" name="acknowledge" value="1"> I reviewed the first computer’s result, including any failure or unknown outcome.</label><?php endif; ?>
      <button class="btn <?= in_array($action,['resume','release'],true)?'btn-primary':($action==='cancel'?'btn-danger':'btn-ghost') ?>" <?= in_array($action,['resume','release'],true)&&!script_runs_enabled()?'disabled':'' ?>><?= e($label) ?></button>
    </form>
  <?php endforeach; ?>
    <form method="post" action="script_run_new.php" data-sr-latest <?= !$data['can_latest']?'hidden':'' ?>><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="latest"><input type="hidden" name="source" value="<?= $id ?>"><input type="hidden" name="revision" value="<?= (int)$r['revision'] ?>"><button class="btn btn-ghost" <?= !script_runs_enabled()?'disabled':'' ?>>Use the latest version</button></form>
  </div>
  <p role="status" aria-live="polite" data-sr-refresh-status>Results loaded.</p><p><button type="button" class="btn-sm btn-ghost" data-sr-refresh>Refresh results</button> <a href="script_run.php?id=<?= $id ?>">Reload page</a></p>
</section>
<section class="card sr-card">
  <div class="sr-toolbar"><label>Results<select data-sr-result-filter><?php foreach(['all'=>'All results','failed'=>'Failed','unknown'=>'Unknown','waiting'=>'Waiting','succeeded'=>'Succeeded','skipped'=>'Skipped','not_started'=>'Not started'] as $value=>$label): ?><option value="<?= $value ?>"><?= e($label) ?></option><?php endforeach; ?></select></label><label>Filter computers<input type="search" data-sr-result-search></label>
    <a class="btn btn-ghost" data-sr-export href="script_run_export.php?id=<?= $id ?>&amp;filter=all">Export all results</a>
  </div>
  <table class="grid sr-table"><thead><tr><th>Computer</th><th>Client</th><th>Result</th><th>Exit</th><th>Output</th></tr></thead><tbody data-sr-results><?php script_run_rows($data['rows'],$id); ?></tbody></table>
  <p data-sr-empty hidden>No computers match this filter.</p>
</section>
<details class="sr-details"><summary>What sent, unknown and cancelled mean</summary><p>Sent means the job was handed to the computer. It may be waiting for other work. After six minutes without a result we show Unknown and free a sending slot; the script may still start or finish later. Cancel only prevents work that has not been sent.</p><p>A missing exit code is unknown, not success. Unknown results are never repeated automatically.</p></details>
<?php script_run_script_details($r); ?>
<section class="card sr-card"><h2>History</h2>
<?php if($r['retry_of_run_id']): ?><p>Continued from <a href="script_run.php?id=<?= (int)$r['retry_of_run_id'] ?>">the earlier run</a>.</p><?php endif; ?>
<p>Created <time data-sr-time datetime="<?= e(str_replace(' ','T',$r['created_at']).'Z') ?>"><?= e($r['created_at']) ?> UTC</time>.</p>
<?php foreach(['paused_at'=>'Sending paused','resumed_at'=>'Sending resumed','released_at'=>'Remaining computers released','cancel_requested_at'=>'Remaining work cancelled','closed_at'=>'Sending closed','settled_at'=>'Results settled'] as $field=>$label): if($r[$field]): ?><p><?= e($label) ?> <time data-sr-time datetime="<?= e(str_replace(' ','T',$r[$field]).'Z') ?>"><?= e($r[$field]) ?> UTC</time>.</p><?php endif; endforeach; ?>
<?php foreach($data['history'] as $next): ?><p><a href="script_run.php?id=<?= (int)$next['id'] ?>">Continued with a newer version</a> · <?= e($next['created_at']) ?> UTC</p><?php endforeach; ?>
</section>
</div>
<script src="assets/script-runs.js?v=<?= e(MP_ASSET_VER) ?>-sr1" defer></script>
<?php layout_footer(true); ?>
