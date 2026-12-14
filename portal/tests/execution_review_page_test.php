<?php
/** Run the actual controller, role and CSRF checks in isolated CLI requests.
 * Only login identity and the surrounding navigation are fixture boundaries. */
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
define('EXECUTION_REVIEW_PAGE_FIXTURE',true);
require __DIR__.'/execution_review_mysql_test.php';
review_wait($p,651);
review_wait($p,652,2);
review_wait($p,653,1,3);
review_wait($p,655,reason:'');
$p->exec("UPDATE script_runs SET creator_snapshot_json='{}' WHERE id=655");
if (!is_dir($root.'/public')) mkdir($root.'/public');
copy(__DIR__.'/../public/execution_review.php',$root.'/public/execution_review.php');
file_put_contents($root.'/lib/render.php', <<<'PHP'
<?php
require_once __DIR__.'/auth.php';
function current_user(): array { return $_SESSION['fixture_user']; }
function csrf_check(): void { s1_unused_csrf_check(); }
function layout_header(string $title, array $user, bool $counts, bool $private): void {
    if (!$private) throw new RuntimeException('A review must be private');
}
function mp_page_head(string $title,array $options): void { echo e($title),e($options['summary']); }
function layout_footer(bool $private): void {}
tenant_bind(1);
register_shutdown_function(static function():void {
    echo "\nREQUEST ",json_encode([http_response_code()?:200,$_SESSION],JSON_THROW_ON_ERROR);
});
PHP);
$session=['csrf'=>'sample-csrf'];
$request=static function(?array $post=null,int $aid=501,string $role='admin',bool $review=false)use(&$session,$root):array{
    $session['fixture_user']=['role'=>$role,'id'=>$role==='admin'?1:501,'tenant_id'=>1];
    $env=['method'=>$post===null?'GET':'POST','get'=>['id'=>(string)$aid,'review'=>$review?'1':'0'],
        'post'=>$post??[],'session'=>$session];
    $proc=proc_open([PHP_BINARY,'-d','session.save_path='.$root,__DIR__.'/run_page.php',$root.'/public/execution_review.php',
        base64_encode(json_encode($env,JSON_THROW_ON_ERROR))],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    fclose($pipes[0]);
    [$html,$meta]=explode("\nREQUEST ",fence_cron_result([$proc,$pipes]),2);
    [$status,$session]=json_decode($meta,true,flags:JSON_THROW_ON_ERROR);
    foreach (['private payload','private output','private effect','private script','Sample run 652','Sample run 653','Other tenant','Review <sample>'] as $private) {
        if (str_contains($html,$private)) throw new RuntimeException('Review leaked protected text');
    }
    return [$status,$html];
};
check($request(null,501,'tech')[0]===403,'technician refused');
check($request(null,502)[0]===404,'foreign computer not found');
$p->exec('UPDATE agents SET is_archived=1 WHERE id=501');
check($request()[0]===404,'archived computer not found');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=501');
check($request(['step'=>'confirm','confirm'=>'1'])[0]===403,'CSRF required');
$field=static function(string $html,string $name):string{
    if (!preg_match('/name="'.$name.'" value="([^"]+)"/',$html,$m)) throw new RuntimeException('Missing '.$name);
    return $m[1];
};
$review=static function()use($request,$field):array{
    [$status,$html]=$request();
    check($status===200 && str_contains($html,'Old commands on Review &lt;sample&gt;') && str_contains($html,'Close all that can be closed (2)'),'admin mixed list');
    $post=['step'=>'review','csrf'=>'sample-csrf','review_token'=>$field($html,'review_token'),'tokens'=>$field($html,'tokens')];
    check($request($post)[0]===303,'review redirects to a read-only confirmation');
    [$status,$confirm]=$request(null,501,'admin',true);
    check(str_contains($html,'These commands were sent to this computer') && !str_contains($confirm,'These commands were sent to this computer'),
        'only the list shows the introduction');
    check(substr_count($html,'class="card row-actions"')===1 && !str_contains($html,'Cancel all that were never sent')
        && !str_contains($confirm,'class="card row-actions"'),'one bulk card for the available action on the list');
    foreach ([$html,$confirm] as $screen) {
        check(!str_contains($screen,'Started by Administrator'),'missing creator name never implies an administrator');
        check(preg_match('~<h2>PowerShell command #51001</h2>\s*<p>Sent [^<]+\. No result came back\.</p>~',$screen)
            && preg_match('~<h2>Westy Companion command</h2>\s*<p>Started [^<]+\. No result came back\.</p>~',$screen),
            'descriptive headings and separate delivery sentences');
        foreach (['<h2>Saved runs waiting</h2>','These saved runs are waiting for this computer. They will start once nothing is blocking it.',
            'Sample run 655','Started on 3 Jan 2026 11:30 UTC',
            'Sample run 651','Sample operator','3 Jan 2026 11:30','script_run.php?id=651','every computer',
            'Westy Companion command','PowerShell command','Open a run and choose Cancel remaining work'] as $text) check(str_contains($screen,$text),'both screens show '.$text);
    }
    check($status===200 && str_contains($confirm,'Please confirm') && str_contains($confirm,'Close 2 commands')
        && str_contains($confirm,'I understand.') && str_contains($confirm,'Nothing is sent to the computer.'),'exact confirmation');
    check(str_contains($confirm,'<label class="check"><input type="checkbox" name="confirm" value="1" required><span>I understand.</span></label>'),
        'one clickable checkbox and label');
    return ['step'=>'confirm','csrf'=>'sample-csrf','review_token'=>$field($confirm,'review_token'),'tokens'=>$field($confirm,'tokens')];
};
[, $initial]=$request();
$request(['step'=>'confirm','csrf'=>'sample-csrf','review_token'=>$field($initial,'review_token'),
    'tokens'=>$field($initial,'tokens'),'confirm'=>'1']);
check(review_audits($p)===0,'cannot skip the confirmation screen');
$post=$review();
$request($post);
check(review_audits($p)===0,'missing checkbox writes nothing');
$post=$review()+['confirm'=>'1'];
$request(array_replace($post,['tokens'=>explode(',',$post['tokens'])[0]]));
check(review_audits($p)===0,'changing the reviewed set writes nothing');
$post=$review()+['confirm'=>'1'];
$p->exec('UPDATE agents SET is_archived=1 WHERE id=501');
check($request($post)[0]===404 && review_audits($p)===0
    && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND agent_id=501 AND user_id=1
        AND action='execution_review_refused' AND detail='refused=2 reasons=access'")->fetchColumn()===1,
    'a valid confirmation after archiving records one refusal without exposing the computer');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=501');
$post=$review()+['confirm'=>'1'];
review_wait($p,654);
$request($post);
check(review_audits($p)===0 && str_contains($request()[1],'A saved run started waiting since you opened this page. Check the list, then confirm again.'),'new wait refuses confirmation');
$post=$review()+['confirm'=>'1'];
check($request($post)[0]===303 && review_audits($p)===2 && str_contains($request()[1],'2 commands closed as ended, result unknown.'),'personal confirmation records exact items');
[, $empty]=$request();
check(str_contains($empty,'Nothing here needs review.') && !str_contains($empty,'Saved runs waiting')
    && !str_contains($empty,'Sample run 651') && !str_contains($empty,'class="card row-actions"'),'empty list hides waiting runs and bulk controls');
$request($post);
check(review_audits($p)===2,'one-use review cannot be replayed');
repair_test_seed_unknown_job($p,51010,501,'private payload');
$p->exec("UPDATE jobs SET status='running',finished_at=NULL WHERE id=51010");
check(preg_match('~<h2>PowerShell command #51010</h2>\s*<p>Sent ~',$request()[1])===1,'in-progress row says when it was sent');
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL WHERE id=51010");
[, $young]=$request();
check(str_contains($young,'This command is still in progress. Nothing to do here.') && !str_contains($young,'name="review_token"'),
    'no review button for a newly queued command');
$p->exec("UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 2 DAY WHERE id=51010");
$p->exec('UPDATE jobs SET script_run_id=651 WHERE id=51010');
check(str_contains($request()[1],'This belongs to a saved run. Open the run and choose Cancel remaining work to stop it on every computer still waiting for it.'),
    'saved work points at the actual run control');
$p->exec('UPDATE jobs SET script_run_id=NULL WHERE id=51010');
[, $list]=$request();
check(preg_match('~<h2>PowerShell command #51010</h2>\s*<p>Waiting since [^<]+\. It was never sent to this computer\.</p>~',$list)===1,
    'distinguishes the unsent row');
$request(['step'=>'review','csrf'=>'sample-csrf','review_token'=>$field($list,'review_token'),'tokens'=>$field($list,'tokens')]);
[, $confirm]=$request(null,501,'admin',true);
check(str_contains($confirm,'These commands will never be sent. Nothing is sent to the computer.')
    && str_contains($confirm,'Cancel 1 command') && review_audits($p)===2,'cancel also requires review');
review_wait($p,656,reason:'computer_busy');
$request(['step'=>'confirm','confirm'=>'1','csrf'=>'sample-csrf','review_token'=>$field($confirm,'review_token'),'tokens'=>$field($confirm,'tokens')]);
[, $list]=$request();
check(str_contains($list,'A saved run started waiting since you opened this page. Check the list, then confirm again.')
    && str_contains($list,'Sample run 656') && review_audits($p)===2
    && $p->query('SELECT status FROM jobs WHERE id=51010')->fetchColumn()==='queued','new queue-only wait stops cancellation');
$request(['step'=>'review','csrf'=>'sample-csrf','review_token'=>$field($list,'review_token'),'tokens'=>$field($list,'tokens')]);
[, $confirm]=$request(null,501,'admin',true);
check(str_contains($confirm,'Sample run 656'),'queue-only wait is visible before confirming again');
$request(['step'=>'confirm','confirm'=>'1','csrf'=>'sample-csrf','review_token'=>$field($confirm,'review_token'),'tokens'=>$field($confirm,'tokens')]);
check(str_contains($request()[1],'1 command cancelled. It was never sent.') && review_audits($p)===3,'one confirmed cancellation');
