<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/script_run_web.php';
require_once __DIR__ . '/../lib/job_command_view.php';
$user=script_run_web_user(); $row=null; $error='';
try { $id=script_run_id($_GET['id'] ?? null); $agentId=script_run_id($_GET['computer'] ?? null); $row=script_run_output(db(),$id,$agentId); }
catch(InvalidArgumentException|ScriptRunNotFound $e) { http_response_code(404); $error='Output not found.'; }
catch(Throwable $e) { http_response_code(503); $error='Could not load this output. Refresh this page to try again.'; }
$output = $row ? ($row['output'] ?? ($row['output_job_id'] !== null ? 'No output received yet.' : ($row['sent_at'] ? 'Output no longer available' : 'No script has been sent.'))) : '';
if(($_GET['download'] ?? '')==='1') {
    if(!$row) { header('Content-Type: text/plain; charset=utf-8'); echo $error; exit; }
    header('Content-Type: text/plain; charset=utf-8'); header('Content-Disposition: attachment; filename="script-run-'.$id.'-computer-'.$agentId.'.txt"');
    echo $output; exit;
}
script_run_web_head('Script output',$user);
?>
<div class="sr-page"><p><a href="script_run.php?id=<?= (int)($id ?? 0) ?>">Back to results</a></p>
<?php if($row): ?><h2><?= e($row['computer_name']) ?></h2><p><?= e($row['script_name']) ?></p><p>Sent: <?= e($row['sent_at'] ?? 'Not sent') ?><?= $row['sent_at']?' UTC':'' ?> · Finished: <?= e($row['finished_at'] ?? 'No result yet') ?><?= $row['finished_at']?' UTC':'' ?> · Exit: <?= $row['exit_code']===null?'Not reported':(int)$row['exit_code'] ?></p>
<?php if(($note=mp_job_launch_note($row['launch']))!==null): ?><p class="muted"><?= e($note) ?></p><?php endif; ?>
<p><button type="button" class="btn btn-ghost" data-sr-copy>Copy output</button> <a class="btn btn-ghost" href="script_run_output.php?id=<?= $id ?>&amp;computer=<?= $agentId ?>&amp;download=1">Download output</a><span role="status" data-sr-copy-status></span></p>
<pre class="sr-output" data-sr-output-text><?= e($output) ?></pre><p class="muted">The computer may truncate long output; any truncation marker is preserved.</p>
<?php else: ?><p role="alert"><?= e($error) ?></p><?php endif; ?></div>
<script src="assets/script-runs.js?v=<?= e(MP_ASSET_VER) ?>-sr1" defer></script>
<?php layout_footer(true); ?>
