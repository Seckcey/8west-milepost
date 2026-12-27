<?php
/** Pure UI contracts; no connection, server or computer execution. */
declare(strict_types=1);
if(PHP_SAPI!=='cli')exit(2);
require_once __DIR__.'/../lib/script_run_lifecycle.php';
// Evaluate the actual definitions without their runtime dependency includes. These
// checks call only pure functions or render through the shell stand-in below;
// the MySQL suite loads the complete real libraries.
foreach(['script_run_create.php','script_run_view.php','script_run_web.php'] as $file) {
    $source=file_get_contents(__DIR__.'/../lib/'.$file);
    $source=preg_replace('/^require_once[^\n]*$/m','',$source);
    eval(substr($source,5));
}
$checks=0;
function sru_check(bool $ok,string $label):void { global $checks; if(!$ok)throw new RuntimeException($label);$checks++; }
$run=['phase'=>'all','paused_at'=>null,'pilot_agent_id'=>null];
$target=['agent_id'=>1,'computer_name'=>'<script>alert(1)</script>','client_name'=>'Synthetic',
    'state'=>'pending','reason_code'=>'','sent_at'=>null,'finished_at'=>null,'result_received_at'=>null,'exit_code'=>null,'output_available'=>0];
foreach(['pending'=>'waiting','sent'=>'waiting','succeeded'=>'succeeded','failed'=>'failed','unknown'=>'unknown',
    'skipped'=>'skipped','not_started'=>'not_started']as$state=>$category) {
    $v=script_run_target_view($run,array_replace($target,['state'=>$state]));
    sru_check($v['category']===$category && $v['exit']===null,$state.' keeps evidence and NULL exit');
}
sru_check(script_run_target_view($run,array_replace($target,['state'=>'unavailable','sent_at'=>'2026-11-16 00:00:00']))['category']==='unknown','delivered unavailable is unknown');
sru_check(script_run_target_view($run,array_replace($target,['state'=>'unavailable']))['category']==='not_started','never-delivered unavailable is not started');
sru_check(script_run_target_view($run,array_replace($target,['state'=>'succeeded','exit_code'=>'0']))['exit']===0,'zero exit remains a number');
sru_check(str_contains(script_run_target_view($run,array_replace($target,['state'=>'unknown','result_received_at'=>'2026-11-16 00:00:00']))['label'],'without an exit code'),'NULL-exit receipt is not success');
sru_check(str_contains(script_run_target_view(array_replace($run,['paused_at'=>'2026-11-16']),$target)['label'],'paused'),'pause is visible');
foreach (['pilot','awaiting_release'] as $phase)
    sru_check(script_run_target_view(array_replace($run,['phase'=>$phase,'pilot_agent_id'=>2]),$target)['label']==='Waiting for you to run it on the rest','first computer remainder uses plain words');
foreach(['execution_guard_deny','script_version_changed','script_review_required','computer_busy','stopped','credential_changed']as$reason)
    sru_check(script_run_reason($reason)!=='' && script_run_reason($reason)!==$reason,'plain reason '.$reason);
foreach(['=cmd()', '+cmd()', '-cmd()', '@cmd()', "\tformula", "\rformula", "\nformula",
    '＝SUM(A1:A2)', '＋cmd()', '－cmd()', '＠cmd()']as$text) {
    sru_check(script_run_csv_text($text)==="'".$text,'formula neutralized: '.json_encode($text));
    sru_check(script_run_csv_text(script_run_csv_text($text))==="'".$text,'formula guard does not add a second apostrophe');
}
foreach (['Cedar, "Studio"', '', 'Office ＋ laptop', 'Room ＝ 2', 'Ｃｅｄａｒ'] as $text)
    sru_check(script_run_csv_text($text)===$text,'ordinary CSV data preserved for fputcsv');

sru_check([script_run_computers(0),script_run_computers(1),script_run_computers(2)]===['0 computers','1 computer','2 computers'],'one computer has singular wording');
foreach (['script_run.php'=>1,'script_run_new.php'=>3] as $file=>$times) {
    $source=file_get_contents(__DIR__.'/../public/'.$file);
    sru_check(substr_count($source,'script_run_computers(')===$times && preg_match('/(\?>|\'|") computers( selected|<|\')/',$source)===0,$file.': every count of computers is worded there');
}
$controlTargets=[];
foreach (['pending','pending','sent','succeeded','failed','unknown','skipped','not_started','unavailable'] as $index=>$state)
    $controlTargets[]=array_replace($target,['agent_id'=>$index+1,'state'=>$state]);
foreach (['all','rest','awaiting_release'] as $phase) {
    $questions=script_run_control_confirmations(array_replace($run,['phase'=>$phase]),$controlTargets);
    sru_check($questions===['resume'=>'Resume sending to 2 computers?','release'=>'Run on the remaining 2 computers?'],
        $phase.': confirmations count only never-sent pending computers');
}
$questions=script_run_control_confirmations(array_replace($run,['phase'=>'pilot','pilot_agent_id'=>2]),$controlTargets);
sru_check($questions['resume']==='Resume sending to 1 computer?','resuming the first computer does not promise to send to the rest');
$questions=script_run_control_confirmations($run,[$target]);
sru_check($questions===['resume'=>'Resume sending to 1 computer?','release'=>'Run on the remaining 1 computer?'],'one pending computer has singular wording');
$questions=script_run_control_confirmations($run,[]);
sru_check($questions===['resume'=>'Resume sending to 0 computers?','release'=>'Run on the remaining 0 computers?'],'no pending work has no sending count');
$largeTargets=[];
for($i=1;$i<=500;$i++)$largeTargets[]=array_replace($target,['agent_id'=>$i,'state'=>$i===1?'succeeded':'pending']);
$questions=script_run_control_confirmations(array_replace($run,['phase'=>'awaiting_release','pilot_agent_id'=>1]),$largeTargets);
sru_check($questions['release']==='Run on the remaining 499 computers?','maximum first computer release excludes the completed computer');
$public=script_run_public_snapshot(['run'=>array_replace($run,['admission_actor_json'=>'{}','revision'=>3,'resume_sample_floor'=>0]),
    'targets'=>$controlTargets,'totals'=>['pending'=>2]]);
sru_check($public['confirmations']===['resume'=>'Resume sending to 2 computers?','release'=>'Run on the remaining 2 computers?']
    && !isset($public['run']) && !isset($public['targets']),'refresh carries current confirmation counts without private target details');
$options=script_run_options([]);
$targets=[['agent_id'=>1,'compatible'=>true,'online'=>false,'compatibility_reason'=>''],
    ['agent_id'=>2,'compatible'=>false,'online'=>true,'compatibility_reason'=>'platform_not_allowed']];
$initial=script_run_initial_targets($targets,$options);
sru_check($initial[0]['state']==='pending'&&$initial[1]['state']==='skipped','offline wait and incompatible accounting');
try{script_run_initial_targets($targets,script_run_options(['offline_policy'=>'skip']));throw new LogicException('zero runnable accepted');}catch(ScriptRunRefused $e){$checks++;}
try{script_run_initial_targets($targets,script_run_options(['pilot_agent_id'=>2]));throw new LogicException('incompatible pilot accepted');}catch(ScriptRunRefused $e){$checks++;}
$session=[];
for($i=0;$i<6;$i++)script_run_save_review($session,['key'=>(string)$i,'valid_until'=>time()+600]);
sru_check(count($session['script_run_reviews'])===4,'session bounded');
script_run_save_review($session,['key'=>'expired','valid_until'=>time()-1]);
script_run_save_review($session,['key'=>'current','valid_until'=>time()+600]);
sru_check(!isset($session['script_run_reviews']['expired']),'expired review evicted');

// Exercise the actual shared head with the real page-head/tab components. Only
// layout_header() is a recorder; these calls need no config, session or database.
require_once __DIR__.'/page_head_standin.php';
eval(page_head_source());
const MP_ASSET_VER = 'synthetic';
function e(mixed $value): string { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); }
function layout_header(...$args): void { $GLOBALS['sru_shell_calls'][] = $args; }
$reader = ['id'=>7,'tenant_id'=>1,'role'=>'admin'];
foreach (['Script runs'=>false,'Script output'=>false,'Choose computers'=>true,'Review your run'=>true,'Script run'=>true] as $title=>$usesApi) {
    ob_start();
    if ($usesApi) script_run_web_head($title.' <test>', $reader, 'A & B', allowApiRequests: true);
    else script_run_web_head($title.' <test>', $reader, 'A & B');
    $head = ob_get_clean();
    $expected = [$title.' <test>', $reader, false, true];
    if ($usesApi) $expected = array_merge($expected, ['', 'api/script_runs.php']);
    sru_check(end($GLOBALS['sru_shell_calls']) === $expected, $title.': shared sensitive shell and explicit API option');
    sru_check(substr_count($head, '<h1>') === 1 && str_contains($head, '<h1>'.$title.' &lt;test&gt;</h1>')
        && str_contains($head, '<p class="page-sub">A &amp; B</p>'), $title.': one escaped shared heading and summary');
    sru_check(str_contains($head, '<nav class="seg mp-tabs" aria-label="Scripts and fixes">')
        && str_contains($head, '<a class="seg-btn is-on" href="script_runs.php" aria-current="page">Script runs</a>'),
        $title.': shared script tabs select Script runs');
}

// The render-only adapter must retain index metadata instead of bypassing readiness.
require_once __DIR__.'/screens_gallery_db.php';
$schema=new MpgSchema();
$schema->apply('CREATE TABLE gallery_index_test (id INT PRIMARY KEY, state VARCHAR(12), KEY idx_state (state,id))');
$schema->apply('ALTER TABLE gallery_index_test ADD INDEX idx_id (id), RENAME INDEX idx_state TO idx_state_new');
$schema->apply('ALTER TABLE gallery_index_test RENAME COLUMN state TO outcome');
sru_check($schema->tables['gallery_index_test']['indexes']['idx_state_new']===['outcome','id'],'gallery retains ordered ordinary indexes through rename');
$schema->apply('ALTER TABLE gallery_index_test DROP INDEX idx_id');
sru_check(!isset($schema->tables['gallery_index_test']['indexes']['idx_id']),'gallery removes dropped index metadata');
echo 'script run UI: '.$checks." checks passed\n";
