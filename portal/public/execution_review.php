<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/render.php';
require_once __DIR__.'/../lib/execution_review.php';
enforce_https();
$user = require_admin();
if ($_SERVER['REQUEST_METHOD']==='POST') csrf_check();
$pdo = db();
$id = filter_var($_GET['id'] ?? null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
if (!$id) { http_response_code(404); exit('Computer not found.'); }
$csrf = csrf_token();
$url = 'execution_review.php?id='.$id;
$owner = [tenant_require(),(int)$user['id'],$id];
$forms = array_filter($_SESSION['execution_forms'] ?? [],static fn(array $f):bool=>$f['expires']>time());
$flashKey = implode('-',$owner);
$results = $_SESSION['execution_results'][$flashKey]['results'] ?? [];
$labels = $_SESSION['execution_results'][$flashKey]['labels'] ?? [];
unset($_SESSION['execution_results'][$flashKey]);
$heading=static fn(array $item):string=>$item['type'].($item['kind']==='native'?'':' #'.$item['ref']);

if ($_SERVER['REQUEST_METHOD']==='POST') {
    $key = is_string($_POST['review_token'] ?? null) ? $_POST['review_token'] : '';
    $form = $forms[$key] ?? null;
    unset($forms[$key]);
    $_SESSION['execution_forms']=$forms;
    $step = $_POST['step'] ?? null;
    $tokens = is_string($_POST['tokens'] ?? null) ? explode(',',$_POST['tokens']) : [];
    $results = ['changed'];
    $labels = [];
    if ($form && $owner===$form['owner'] && $step===$form['step'] && $tokens) {
        $selection = $form['selection'];
        $subset = array_intersect_key($selection['items'],array_flip($tokens));
        if ($step==='review' && array_keys($subset)===$tokens && count(array_unique(array_column($subset,'can')))===1
            && execution_review_agent($pdo,$id,false)) {
            $selection['items']=$subset;
            $_SESSION['execution_pending'][$flashKey]=$selection;
            header('Location: '.$url.'&review=1',true,303);
            exit;
        }
        if ($step==='confirm' && ($_POST['confirm'] ?? null)==='1' && array_keys($selection['items'])===$tokens) {
            try {
                $results=execution_review_apply($pdo,$id,(int)$user['id'],$selection);
                $labels=$form['labels'] ?? [];
            } catch (Throwable $e) {
                // A failed commit acknowledgement cannot establish the outcome. Read the list again.
                $results=['changed'];
            }
        }
    }
}

// A valid confirmation must reach the locked access check even if the computer
// was archived after preview. Never render a missing, foreign or archived device.
$agent=execution_review_agent($pdo,$id,false);
if (!$agent) { http_response_code(404); exit('Computer not found.'); }
if ($_SERVER['REQUEST_METHOD']==='POST') {
    $_SESSION['execution_results'][$flashKey]=compact('results','labels');
    header('Location: '.$url,true,303);
    exit;
}

try {
    $view=execution_review_collect($pdo,$agent,false);
} catch (Throwable $e) {
    http_response_code(503);
    exit('Could not load these commands. Try refreshing this page.');
}
$items=$view['items'];
$pending=$_SESSION['execution_pending'][$flashKey] ?? null;
unset($_SESSION['execution_pending'][$flashKey]);
$confirming=false;
if (($_GET['review'] ?? null)==='1' && $pending) {
    if ($pending['scope']!==$view['scope']) $results=['access'];
    elseif (array_diff(array_keys($view['waiting']),$pending['waiting'])) $results=['waiting'];
    else {
        $wanted=array_keys($pending['items']);
        try {
            $selection=execution_review_selection($view,$wanted);
            if ($selection['items']!==$pending['items']) throw new InvalidArgumentException();
            $items=array_filter($items,static fn(array $item):bool=>isset($selection['items'][$item['token']]));
            $confirming=true;
        } catch (InvalidArgumentException $e) { $results=['changed']; }
    }
}

$groups=['close'=>[],'cancel'=>[]];
$all=[];
foreach ($items as $item) {
    if ($item['can']===null) continue;
    $groups[$item['can']][]=$item['token'];
    $all[]=$item['token'];
}
$key=bin2hex(random_bytes(24));
if ($all) {
    $forms[$key]=['owner'=>$owner,'expires'=>time()+900,'step'=>$confirming?'confirm':'review',
        'selection'=>execution_review_selection($view,$all)];
    // Keep display labels separate from the selection used to authorize the action.
    if ($confirming) {
        foreach ($items as $item) $forms[$key]['labels'][$item['token']]=$heading($item);
    }
}
$_SESSION['execution_forms']=array_slice($forms,-12,null,true);
$renderForm=static function(array $tokens,string $label)use($key,$csrf,$url,$confirming):void {
    ?>
    <form method="post" action="<?= e($url) ?>">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="review_token" value="<?= e($key) ?>">
      <input type="hidden" name="step" value="<?= e($confirming?'confirm':'review') ?>">
      <input type="hidden" name="tokens" value="<?= e(implode(',',$tokens)) ?>">
      <?php if ($confirming): ?>
        <label class="check"><input type="checkbox" name="confirm" value="1" required><span>I understand.</span></label>
      <?php endif; ?>
      <button type="submit" class="btn-primary"><?= e($label) ?></button>
      <?php if ($confirming): ?><a class="btn-ghost" href="<?= e($url) ?>">Go back</a><?php endif; ?>
    </form>
    <?php
};
$date=static function(string $utc,bool $short=false):string {
    $instant=westy_workflow_utc($utc);
    return $instant===null?'unknown time':gmdate($short?'j M Y':'j M Y H:i',$instant);
};
$name=(string)($agent['display_name'] ?: $agent['hostname']);
$title='Old commands on '.$name;
layout_header($title, $user, false, true);
mp_page_head($title,[
    'crumbs'=>[['Clients & computers','clients.php'],[$name,'agent.php?id='.$id]],
    'summary'=>$confirming?'':'These commands were sent to this computer, or were waiting to be sent. Milepost never got a result. New scripts are stopped until each one is dealt with.',
]);
$counts=array_count_values($results);
$closed=$counts['closed'] ?? 0;
$cancelled=$counts['cancelled'] ?? 0;
if ($closed || $cancelled): ?>
  <div class="alert alert-ok" role="status">
    <?php if ($closed): ?><?= e($closed===1?'1 command closed as ended, result unknown.':$closed.' commands closed as ended, result unknown.') ?><?php endif; ?>
    <?php if ($cancelled): ?><?= e($cancelled===1?'1 command cancelled. It was never sent.':$cancelled.' commands cancelled. They were never sent.') ?><?php endif; ?>
    Nothing was sent to this computer.
    <?php if (!$items): ?>Nothing else is stopping new work here.<?php endif; ?>
  </div>
<?php endif;
$refusals=[
    'picked'=>'Not cancelled. The computer picked this command up while you were on this page. It is running now.',
    'no_restart'=>'Not closed. The computer has not restarted since this command was sent.',
    'no_reading'=>'Not closed. Milepost has no fresh reading from this computer right now. Try again in a minute.',
    'changed'=>'Not done. This changed since the page loaded. Check the list again.',
    'access'=>"Not done. Your admin access or this computer's client changed. Reload the page.",
    'waiting'=>'A saved run started waiting since you opened this page. Check the list, then confirm again.',
];
foreach ($results as $token=>$result) if (isset($refusals[$result])): ?>
  <div role="alert" class="alert">
    <?php if (isset($labels[$token]) && !in_array($result,['access','waiting'],true)): ?><strong><?= e($labels[$token]) ?></strong><?php endif; ?>
    <?= e($refusals[$result]) ?>
  </div>
<?php if (in_array($result,['access','waiting'],true)) break; endif; ?>
<?php if ($confirming): ?><h2>Please confirm</h2><?php endif; ?>
<?php if ($items && $view['waiting']): ?>
  <section class="card">
    <h2>Saved runs waiting</h2>
    <p>These saved runs are waiting for this computer. They will start once nothing is blocking it.</p>
    <p>Open a run and choose Cancel remaining work to stop it on every computer still waiting for it.</p>
    <ul>
    <?php foreach ($view['waiting'] as $runId=>$run): ?>
      <li><a href="<?= e('script_run.php?id='.$runId) ?>"><?= e($run['name']) ?></a>
        — Started<?php if ($run['person']!==''): ?> by <?= e($run['person']) ?><?php endif; ?> on <?= e($date($run['when'])) ?> UTC</li>
    <?php endforeach; ?>
    </ul>
  </section>
<?php endif; ?>
<?php if (!$items && !$closed && !$cancelled): ?>
  <p class="card">Nothing here needs review. No old command is stopping new work on this computer.</p>
<?php endif; ?>
<?php if ($items): ?><p class="muted">All times are UTC.</p><?php endif; ?>
<?php if (!$confirming && (count($groups['close'])>1 || count($groups['cancel'])>1)): ?>
  <div class="card row-actions">
    <?php foreach (['close'=>'Close all that can be closed','cancel'=>'Cancel all that were never sent'] as $action=>$label): ?>
      <?php if (count($groups[$action])>1) $renderForm($groups[$action],$label.' ('.count($groups[$action]).')'); ?>
    <?php endforeach; ?>
  </div>
<?php endif; ?>
<?php foreach ($items as $item):
    $line=match ($item['kind']) {
        'queued'=>'Waiting since '.$date($item['since'],true).'. It was never sent to this computer.',
        'native'=>($item['started']?'Started ':'Waiting since ').$date($item['since']).'.'
            .($item['why']==='progress'?'':' No result came back.'),
        'delivered'=>'Sent '.$date($item['since']).'. No result came back.',
        default=>($item['sent']?'Sent ':'Waiting since ').$date($item['since']).'.',
    };
    $reason=match ($item['why']) {
        'ready'=>'This computer restarted on '.$date($item['boot']).', after this command was sent. A restart ends any command that was still running.',
        'no_restart'=>"This computer has not restarted since this command was sent. Milepost can't be sure the command has stopped. Restart the computer (use Restart, not Shut down), wait a few minutes, then open this page again.",
        'offline'=>'This computer is offline. Milepost needs a live reading from it to check for a restart. Try again when it is online.',
        'no_reading'=>"Milepost has no restart time for this computer, so this command can't be closed here yet. Contact 8 West.",
        'stale_reading'=>'Milepost has no fresh reading from this computer right now. Try again in a minute.',
        'automatic'=>'Milepost closes this one by itself a few minutes after the computer restarts and checks in.',
        'native_automatic'=>'Milepost closes this Companion command by itself a few minutes after the computer restarts and checks in.',
        'open_case'=>'This command belongs to an open Westy case. Finish or hand off the case first.',
        'progress'=>'This command is still in progress. Nothing to do here.',
        'saved'=>'This belongs to a saved run. Open the run and choose Cancel remaining work to stop it on every computer still waiting for it.',
        'unsent'=>'',
        default=>'Contact 8 West.',
    };
?>
  <section class="card">
    <h2><?= e($heading($item)) ?></h2>
    <p><?= e($line) ?></p>
    <?php if ($reason!==''): ?><p><?= e($reason) ?></p><?php endif; ?>
    <?php if (!$confirming && $item['can']!==null) $renderForm([$item['token']],$item['can']==='close'?'Close this command':'Cancel'); ?>
  </section>
<?php endforeach; ?>
<?php if ($confirming): ?>
  <section class="card">
    <?php if ($groups['close']): ?>
      <div>You are recording that these commands ended and that the result is unknown. Milepost does not know if they worked. Nothing is sent to the computer.</div>
    <?php else: ?>
      <div>These commands will never be sent. Nothing is sent to the computer.</div>
    <?php endif; ?>
    <p>After this, new work can start on this computer: scheduled scripts, automations that are switched on, Westy, and the client's own Westy requests. Old commands are not sent again.</p>
    <?php $renderForm($all,($groups['close']?'Close ':'Cancel ').count($all).(count($all)===1?' command':' commands')); ?>
  </section>
<?php endif; ?>
<?php layout_footer(true); ?>
